#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "hoi4_bench.h"
#include "hoi4_sigs.h"
#include "hoi4_startup.h"
#include "hoi4_save_accel.h"
#include "hoi4_mp_accel.h"
#include "hoi4_frame_gov.h"
#include "hoi4_threadpool.h"
#include "hoi4_sim_accel.h"
#include "hoi4_supply_pwch.h"
#include "hoi4_kswi_jit.h"
#include "hoi4_jzmc_accel.h"
#include "hoi4_unit_ai_accel.h"
#include "hoi4_render_accel.h"
#include "hoi4_late_accel.h"
#include "hoi4_lpt_sched.h"
#include "hoi4_version.h"
#include "hook_util.h"
#include "slab_alloc.h"
#include "os_tune.h"
#include "fpu_guard.h"
#include "async_log.h"
#include "x64_len_dec.h"
#include "zlib_ng_bridge.h"
#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace hoi4_bench {

namespace {

using FnHourlyTick = void(__fastcall*)(void* game_state);
FnHourlyTick g_orig_hourly_tick = nullptr;

bool     g_log_bench       = true;
uint32_t g_auto_exit_hours = 0;
char     g_dll_dir[MAX_PATH]{};
uint32_t g_csv_ch          = eng::log::kInvalidChannel;
bool     g_drain_started   = false;
void   (*g_on_first_tick)() = nullptr;

double   g_plugin_init_ms  = 0.0;
double   g_first_tick_ms   = 0.0;
double   g_last_tick_ms    = 0.0;

std::atomic<uint64_t> g_total_hours{0};
double   g_total_tick_work_ms = 0.0;
double   g_max_hour_ms        = 0.0;

int      g_day_hour_cnt    = 0;
double   g_day_work_ms     = 0.0;
double   g_day_start_ms    = 0.0;
uint64_t g_total_days      = 0;
constexpr size_t kMaxDaySamples = 20000u;
double   g_day_wall_samples[kMaxDaySamples]{};
double   g_day_work_samples[kMaxDaySamples]{};
std::atomic<size_t> g_day_sample_count{0};
std::atomic<bool>   g_summary_written{false};
char     g_summary_buf[16384]{};

void __fastcall DetourHourlyTick(void* game_state) {
    eng::fpu::EnsureDeterministicMxcsr();
    if (!g_drain_started) {
        g_drain_started = true;
        if (g_on_first_tick) {
            g_on_first_tick();
        }
        eng::log::StartBackgroundDrainThread();
    }
    hoi4_sim::PollGameWorldLifecycle(game_state);
    hoi4_sim::RefreshModifierShadowIfNeeded();

    const double t0 = hoi4_frame::NowMs();
    if (g_first_tick_ms <= 0.0) {
        g_first_tick_ms = t0;
        g_day_start_ms  = t0;
    }

    hoi4_tp::SetHourlyTickActive(true);
    g_orig_hourly_tick(game_state);
    hoi4_tp::SetHourlyTickActive(false);
    hoi4_accel::BumpFlagContainerEpoch();
    hoi4_sim::NotifyHourlyTickSimCaches();

    const double t1 = hoi4_frame::NowMs();
    const double work_ms = (t1 > t0) ? (t1 - t0) : 0.0;
    g_last_tick_ms = t1;

    hoi4_frame::NotifyHourlyTick(t0, t1);

    const uint64_t hrs = g_total_hours.fetch_add(1, std::memory_order_relaxed) + 1;
    g_total_tick_work_ms += work_ms;
    if (work_ms > g_max_hour_ms) g_max_hour_ms = work_ms;

    g_day_work_ms += work_ms;
    ++g_day_hour_cnt;
    if (g_day_hour_cnt >= 24) {
        ++g_total_days;
        const double day_wall_ms = (t1 > g_day_start_ms) ? (t1 - g_day_start_ms) : g_day_work_ms;
        const size_t n = g_day_sample_count.load(std::memory_order_relaxed);
        if (n < kMaxDaySamples) {
            g_day_wall_samples[n] = day_wall_ms;
            g_day_work_samples[n] = g_day_work_ms;
            g_day_sample_count.store(n + 1u, std::memory_order_release);
        }
        if (g_log_bench && g_csv_ch != eng::log::kInvalidChannel) {
            char line[128];
            _snprintf_s(line, sizeof(line), _TRUNCATE, "%llu,%.3f,%.3f",
                        static_cast<unsigned long long>(g_total_days), day_wall_ms, g_day_work_ms);
            eng::log::AppendLine(g_csv_ch, line);
        }
        g_day_hour_cnt = 0;
        g_day_work_ms  = 0.0;
        g_day_start_ms = t1;
    }

    if (g_auto_exit_hours > 0 && hrs >= g_auto_exit_hours) {
        hoi4_save::FlushSaveSpoolBarrier();
        WriteSummaryReport(g_dll_dir, "auto_exit_hours reached", false);
        eng::log::FlushAll();
        ExitProcess(0);
    }
}

void ComputeP50P95InPlace(double* vals, size_t n, double& out_p50, double& out_p95) noexcept {
    if (!vals || n == 0u) {
        out_p50 = 0.0;
        out_p95 = 0.0;
        return;
    }
    const size_t idx95 = (std::min)(static_cast<size_t>(0.95 * static_cast<double>(n - 1u)), n - 1u);
    const size_t idx50 = (std::min)(static_cast<size_t>(0.50 * static_cast<double>(n - 1u)), idx95);
    std::nth_element(vals, vals + idx95, vals + n);
    out_p95 = vals[idx95];
    if (idx50 < idx95) {
        std::nth_element(vals, vals + idx50, vals + idx95);
    }
    out_p50 = vals[idx50];
}

struct SummaryWriter {
    char*  buf = nullptr;
    size_t cap = 0u;
    size_t pos = 0u;

    void AppendFmt(const char* fmt, ...) noexcept {
        if (!buf || pos + 1u >= cap) return;
        va_list ap;
        va_start(ap, fmt);
        const int n = _vsnprintf_s(buf + pos, cap - pos, _TRUNCATE, fmt, ap);
        va_end(ap);
        if (n > 0) {
            pos += static_cast<size_t>(n);
        } else if (n < 0) {
            pos = cap - 1u;
            buf[pos] = '\0';
        }
    }
};

}

bool InitHourlyBench(uintptr_t host_base, const BenchConfig& cfg, double plugin_init_ms) {
    g_summary_written.store(false, std::memory_order_relaxed);
    g_day_sample_count.store(0u, std::memory_order_relaxed);
    g_log_bench       = cfg.log_bench;
    g_auto_exit_hours = cfg.auto_exit_hours;
    g_plugin_init_ms  = plugin_init_ms;
    g_on_first_tick   = cfg.on_first_tick;
    strncpy_s(g_dll_dir, sizeof(g_dll_dir), cfg.dll_dir ? cfg.dll_dir : "", _TRUNCATE);

    if (g_log_bench && g_dll_dir[0]) {
        char csv_path[MAX_PATH]{};
        _snprintf_s(csv_path, sizeof(csv_path), _TRUNCATE, "%shoi4_perf_accel_days.csv", g_dll_dir);
        DeleteFileA(csv_path);
        g_csv_ch = eng::log::RegisterChannel(csv_path);
        if (g_csv_ch != eng::log::kInvalidChannel) {
            eng::log::AppendLine(g_csv_ch, "day,wall_ms,hourly_work_ms");
        }
    }

    const auto& s = hoi4_sigs::g_sigs;
    if (!s.rva_hourly_tick || s.near_hourly_tick < 5) return false;

    const uintptr_t addr = host_base + s.rva_hourly_tick;
    const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
    void* orig = nullptr;
    if (!eng::patch::InstallInlineAuto("HOI4_CHourlyTick",
                                       addr,
                                       s.near_hourly_tick,
                                       abs_len ? abs_len : 14,
                                       reinterpret_cast<void*>(&DetourHourlyTick),
                                       &orig)) {
        return false;
    }
    g_orig_hourly_tick = reinterpret_cast<FnHourlyTick>(orig);
    return true;
}

void WriteSummaryReport(const char* dll_dir, const char* pe_summary, bool process_terminating) {
    if (!dll_dir || !dll_dir[0]) return;
    if (g_summary_written.exchange(true, std::memory_order_acq_rel)) return;
    char path[MAX_PATH]{};
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%shoi4_perf_accel_summary.txt", dll_dir);

    SummaryWriter out{g_summary_buf, sizeof(g_summary_buf), 0u};

    const auto slab = eng::slab::GetSlabStats();
    const auto tp   = hoi4_tp::GetThreadPoolStats();
    const auto fg   = hoi4_frame::GetFrameGovStats();
    const auto sim  = hoi4_sim::GetSimAccelStats();
    const auto& topo = eng::os::GetTopologyInfo();
    const auto& s   = hoi4_sigs::g_sigs;
    const uint64_t hrs = g_total_hours.load(std::memory_order_relaxed);
    const double startup_s = (g_first_tick_ms > g_plugin_init_ms)
        ? (g_first_tick_ms - g_plugin_init_ms) / 1000.0 : 0.0;
    const double sim_wall_s = (g_last_tick_ms > g_first_tick_ms)
        ? (g_last_tick_ms - g_first_tick_ms) / 1000.0 : 0.0;

    out.AppendFmt("=== %s v%s Summary ===\r\n", HOI4_PERF_PRODUCT_NAME, HOI4_PERF_VERSION_STR);
    out.AppendFmt("PE        : %s (ts=0x%08X img=0x%X, sig_solve=%.2fms%s)\r\n",
            pe_summary ? pe_summary : "hoi4.exe",
            s.pe_timestamp, s.pe_size_of_image, s.solve_ms,
            s.from_disk_cache ? " [disk_cache]" : " [cold_0rva]");
    out.AppendFmt("Topology  : %s\r\n", topo.summary);
    out.AppendFmt("Startup   : %.2fs (DLL attach -> first HourlyTick)\r\n", startup_s);
    out.AppendFmt("Sim Hours : %llu hours (%llu days) in %.2fs wall (%.2f days/sec, %.2f ms/hr work, max=%.2f ms)\r\n",
            static_cast<unsigned long long>(hrs),
            static_cast<unsigned long long>(g_total_days),
            sim_wall_s,
            (sim_wall_s > 0.01) ? (static_cast<double>(g_total_days) / sim_wall_s) : 0.0,
            (hrs > 0) ? (g_total_tick_work_ms / static_cast<double>(hrs)) : 0.0,
            g_max_hour_ms);
    const size_t sample_cnt = (std::min)(g_day_sample_count.load(std::memory_order_acquire), kMaxDaySamples);
    if (sample_cnt > 0u) {
        double wall_p50 = 0.0, wall_p95 = 0.0;
        double work_p50 = 0.0, work_p95 = 0.0;
        ComputeP50P95InPlace(g_day_wall_samples, sample_cnt, wall_p50, wall_p95);
        ComputeP50P95InPlace(g_day_work_samples, sample_cnt, work_p50, work_p95);
        out.AppendFmt("Day Wall  : p50=%.2fms | p95=%.2fms | work_p50=%.2fms | work_p95=%.2fms\r\n",
                wall_p50, wall_p95, work_p50, work_p95);
    }
    out.AppendFmt("Slab/mi   : active=%d peak_commit=%lluMB\r\n",
            slab.active ? 1 : 0,
            static_cast<unsigned long long>(slab.peak_commit_mb));
    out.AppendFmt("ThreadPool: wait_hook=%d init_hook=%d worker_hook=%d scout_hook=%d hw_stub=%d | normal %d->%d low %d->%d | pin(P=%u E=%u)\r\n",
            tp.task_wait_hooked ? 1 : 0,
            tp.task_init_hooked ? 1 : 0,
            tp.worker_entry_hooked ? 1 : 0,
            tp.worker_scout_hooked ? 1 : 0,
            tp.hourly_wait_stub ? 1 : 0,
            tp.init_normal_orig, tp.init_normal_clamped,
            tp.init_low_orig, tp.init_low_clamped,
            tp.workers_pinned_perf, tp.workers_pinned_eff);
    out.AppendFmt("TaskWait  : calls=%llu fast=%llu spin=%llu yields=%llu | waitpkg=%d(spins=%llu) fast_pop=%d(hits=%llu)\r\n",
            static_cast<unsigned long long>(tp.wait_calls),
            static_cast<unsigned long long>(tp.wait_fast_hits),
            static_cast<unsigned long long>(tp.wait_spin_hits),
            static_cast<unsigned long long>(tp.wait_yield_loops),
            tp.waitpkg_active ? 1 : 0,
            static_cast<unsigned long long>(tp.waitpkg_spins),
            tp.fast_pop_enabled ? 1 : 0,
            static_cast<unsigned long long>(tp.fast_pop_hits));
    out.AppendFmt("FrameGov  : render_hook=%d gmap_hook=%d anim_hook=%d sgui_hook=%d present_hook=%d | renders=%llu skip_fg=%llu skip_bg=%llu | gmap=%llu skip=%llu anim_skip=%llu sgui=%llu(skip=%llu) | presents=%llu vsync_skip=%llu\r\n",
            fg.render_hooked ? 1 : 0,
            fg.gmap_hooked ? 1 : 0,
            fg.anim_hooked ? 1 : 0,
            fg.scripted_gui_hooked ? 1 : 0,
            fg.present_hooked ? 1 : 0,
            static_cast<unsigned long long>(fg.render_calls),
            static_cast<unsigned long long>(fg.render_skipped_fg),
            static_cast<unsigned long long>(fg.render_skipped_bg),
            static_cast<unsigned long long>(fg.gmap_calls),
            static_cast<unsigned long long>(fg.gmap_skipped),
            static_cast<unsigned long long>(fg.anim_skipped),
            static_cast<unsigned long long>(fg.scripted_gui_calls),
            static_cast<unsigned long long>(fg.scripted_gui_skipped),
            static_cast<unsigned long long>(fg.present_calls),
            static_cast<unsigned long long>(fg.present_vsync_skipped));
    const auto zng  = ckit::zng::GetZlibBridgeStats();
    const auto st   = hoi4_startup::GetStartupAccelStats(process_terminating);
    const auto sv   = hoi4_save::GetSaveAccelStats();
    const auto mp   = hoi4_mp::GetMpAccelStats(process_terminating);
    out.AppendFmt("Startup   : vfs_neg=%llu(attr=%llu ff_neg=%llu ff_ex=%llu dirs=%u) | shd_lk=%d(hits=%llu) | tex_neg=%d(hits=%llu) | shader_cache=%d(hit=%llu miss=%llu) | physfs_clamp=%d(calls=%llu saved=%.1fMB) | prefetch(files=%llu bytes=%.1fMB time=%.1fms)\r\n",
            static_cast<unsigned long long>(st.vfs_neg_create_hits),
            static_cast<unsigned long long>(st.vfs_getattr_hits),
            static_cast<unsigned long long>(st.vfs_findfirst_neg_hits),
            static_cast<unsigned long long>(st.vfs_findfirst_upgraded),
            st.vfs_cached_dirs,
            st.shader_lookup_hooked ? 1 : 0,
            static_cast<unsigned long long>(st.shader_lookup_hits),
            st.tex_neg_hooked ? 1 : 0,
            static_cast<unsigned long long>(st.tex_neg_hits),
            st.shader_cache_active ? 1 : 0,
            static_cast<unsigned long long>(st.shader_hits),
            static_cast<unsigned long long>(st.shader_misses),
            st.physfs_buf_hooked ? 1 : 0,
            static_cast<unsigned long long>(st.physfs_clamped_calls),
            static_cast<double>(st.physfs_bytes_saved) / (1024.0 * 1024.0),
            static_cast<unsigned long long>(st.prefetch_files_warmed),
            static_cast<double>(st.prefetch_bytes_warmed) / (1024.0 * 1024.0),
            static_cast<double>(st.prefetch_elapsed_us) / 1000.0);
    out.AppendFmt("SaveSpool : active=%d hooks=%u | commits=%llu ok=%llu fail=%llu | last(raw=%.1fMB handoff=%.2fms disk=%.1fms) | barriers=%llu\r\n",
            sv.active ? 1 : 0,
            sv.hooks_installed,
            static_cast<unsigned long long>(sv.commits_submitted),
            static_cast<unsigned long long>(sv.commits_completed),
            static_cast<unsigned long long>(sv.commits_failed),
            static_cast<double>(sv.last_raw_bytes) / (1024.0 * 1024.0),
            static_cast<double>(sv.last_handoff_us) / 1000.0,
            static_cast<double>(sv.last_disk_commit_us) / 1000.0,
            static_cast<unsigned long long>(sv.barrier_flushes));
    out.AppendFmt("MpTransfer: active=%d hooks=%u max_win=%u | xfers(start=%llu done=%llu) | chunks=%llu ack_refill=%llu retx=%llu bp=%llu pace=%llu steam_pkt=%llu\r\n",
            mp.active ? 1 : 0,
            mp.hooks_installed,
            mp.configured_max_window,
            static_cast<unsigned long long>(mp.transfers_started),
            static_cast<unsigned long long>(mp.transfers_completed),
            static_cast<unsigned long long>(mp.chunks_dispatched),
            static_cast<unsigned long long>(mp.ack_immediate_refills),
            static_cast<unsigned long long>(mp.timeout_retransmits),
            static_cast<unsigned long long>(mp.backpressure_pauses),
            static_cast<unsigned long long>(mp.pacing_defers),
            static_cast<unsigned long long>(mp.steam_packets_sent));
    out.AppendFmt("SimAccel  : mod=%d arr8=%u varmap=%d/%d/%d sift=%d+%d air=%d sparse=%d leaf=%u frustum=%d script=%d trade=%d gauss=%u sup=%u w6=%u w7=%u w9=%u w10=%u w11=%u w12=%u w14=%u w15=%u w16_17=%u erms=%u w18_19=%u stubs=%u w20=%u w22=%u w23=%u w25=%u w26=%u w27=%u late=%u gui_null_rescued=%llu resets=%llu (0-atomic)\r\n",
            sim.mod_get_hooked ? 1 : 0,
            sim.array_insert_hooked,
            sim.varmap_find_hooked ? 1 : 0,
            sim.varmap_ins_hooked ? 1 : 0,
            sim.varmap_emp_hooked ? 1 : 0,
            sim.supply_sift_hooked ? 1 : 0,
            sim.supply_sift2_hooked ? 1 : 0,
            sim.air_invert_hooked ? 1 : 0,
            sim.sparse_rem_hooked ? 1 : 0,
            sim.leaf_fast_hooked,
            sim.frustum_cull_hooked ? 1 : 0,
            sim.script_val_hooked ? 1 : 0,
            sim.rel_trade_hooked ? 1 : 0,
            sim.gauss_score_hooked,
            sim.supply_help_hooked,
            sim.wave6_hooked,
            sim.wave7_hooked,
            sim.wave9_hooked,
            sim.wave10_hooked,
            sim.wave11_hooked,
            sim.wave12_hooked,
            sim.wave14_hooked,
            sim.wave15_hooked,
            sim.wave16_17_hooked,
            sim.erms_patches,
            sim.wave18_19_hooked,
            sim.wx_micro_stubs,
            sim.wave20_hooked,
            sim.wave22_hooked,
            sim.wave23_hooked,
            sim.wave25_hooked,
            sim.wave26_hooked,
            sim.wave27_hooked,
            sim.late_game_hooked,
            static_cast<unsigned long long>(sim.cgui_null_rescued),
            static_cast<unsigned long long>(sim.lifecycle_world_resets));
    out.AppendFmt("JIT/Par   : formula_jit=%d (compiled=%llu) | bool_trig_jit=%u (compiled=%llu) | par_render_sort=%d | peace_area_saved=%llu\r\n",
            sim.formula_jit_hooked ? 1 : 0,
            static_cast<unsigned long long>(sim.formula_jit_count),
            sim.bool_trig_jit_hooked,
            static_cast<unsigned long long>(sim.bool_trig_jit_count),
            sim.par_render_sort_hooked ? 1 : 0,
            static_cast<unsigned long long>(sim.peace_area_rebuilds_saved));
    hoi4_accel::SupplyPwchStats spw{};
    hoi4_accel::KswiJitStats ksw{};
    hoi4_accel::JzmcAccelStats jzm{};
    hoi4_accel::UnitAiAccelStats uai{};
    hoi4_accel::RenderAccelStats rnd{};
    hoi4_accel::GetSupplyPwchStats(spw);
    hoi4_accel::GetKswiJitStats(ksw);
    hoi4_accel::GetJzmcAccelStats(jzm);
    hoi4_accel::GetUnitAiAccelStats(uai);
    hoi4_accel::GetRenderAccelStats(rnd);
    out.AppendFmt("SupplyPWCH: hooks=%u | dijk(hit=%llu miss=%llu) rail_skip=%llu nav_skip=%llu tls_memo=%llu hub_hoist=%llu sparse_ret=%llu/%llu\r\n",
            sim.supply_pwch_hooked,
            static_cast<unsigned long long>(spw.dijkstra_hits),
            static_cast<unsigned long long>(spw.dijkstra_misses),
            static_cast<unsigned long long>(spw.rail_hash_skips),
            static_cast<unsigned long long>(spw.naval_scatter_skips),
            static_cast<unsigned long long>(spw.tls_memo_hits),
            static_cast<unsigned long long>(spw.hub_hoist_hits),
            static_cast<unsigned long long>(spw.sparse_retain_resets),
            static_cast<unsigned long long>(spw.sparse_retain_reuses));
    out.AppendFmt("KSWI/L2JIT: hooks=%u | l2(hit=%llu comp=%llu inl=%llu) flag(hit=%llu miss=%llu) idea_sse2=%llu trade_coal=%llu(fl=%llu) meta_skip=%llu\r\n",
            sim.kswi_jit_hooked,
            static_cast<unsigned long long>(ksw.l2_jit_hits),
            static_cast<unsigned long long>(ksw.l2_jit_compiled),
            static_cast<unsigned long long>(ksw.l2_jit_leaves_inlined),
            static_cast<unsigned long long>(ksw.flag_kswi_hits),
            static_cast<unsigned long long>(ksw.flag_kswi_misses),
            static_cast<unsigned long long>(ksw.idea_sse2_hits),
            static_cast<unsigned long long>(ksw.trade_coalesce_saved),
            static_cast<unsigned long long>(ksw.trade_coalesce_flushes),
            static_cast<unsigned long long>(ksw.meta_scope_bypasses));
    out.AppendFmt("JZMC/Var  : hooks=%u | shadow(hit=%llu zero=%llu) rng_rej=%llu sse2=%llu dyn_skip=%llu sv(gc=%llu clr=%llu ext=%llu) strh=%llu trd=%llu\r\n",
            sim.jzmc_accel_hooked,
            static_cast<unsigned long long>(jzm.jzmc_shadow_hits),
            static_cast<unsigned long long>(jzm.jzmc_zero_rejects),
            static_cast<unsigned long long>(jzm.mod_range_rejects),
            static_cast<unsigned long long>(jzm.mod_sse2_hits),
            static_cast<unsigned long long>(jzm.dyn_mod_notooltip_skips),
            static_cast<unsigned long long>(jzm.sv_get_create_stack_hits),
            static_cast<unsigned long long>(jzm.sv_clear_stack_hits),
            static_cast<unsigned long long>(jzm.sv_eval_ext_hits),
            static_cast<unsigned long long>(jzm.strhash_cache_hits),
            static_cast<unsigned long long>(jzm.trade_scan_fast_hits));
    out.AppendFmt("UnitAiFast: hooks=%u | ai_role=%llu diplo_skip=%llu reinf=%llu attr=%llu(prng_skip=%llu) nav_spot=%llu comp0=%llu tf_wx=%llu uaf_fix=%llu\r\n",
            sim.unit_ai_accel_hooked,
            static_cast<unsigned long long>(uai.ai_role_cache_hits),
            static_cast<unsigned long long>(uai.diplo_empty_skips),
            static_cast<unsigned long long>(uai.reinf_fast_calls),
            static_cast<unsigned long long>(uai.attrition_fast_calls),
            static_cast<unsigned long long>(uai.attrition_prng_skips),
            static_cast<unsigned long long>(uai.naval_spot_skips),
            static_cast<unsigned long long>(uai.comp_zero_alloc_hits),
            static_cast<unsigned long long>(uai.tf_mod_weather_skips),
            static_cast<unsigned long long>(uai.army_loop_uaf_rescues));
    out.AppendFmt("RenderFast: hooks=%u | r2d=%llu(leaf_skip=%llu) qt_skip=%llu att_node_hit=%llu dec_bkt=%llu loc_h=%llu ovl=%llu bdr(arg3=%llu hl=%llu)\r\n",
            sim.render_accel_hooked,
            static_cast<unsigned long long>(rnd.render2d_calls),
            static_cast<unsigned long long>(rnd.render2d_leaf_skips),
            static_cast<unsigned long long>(rnd.quadtree_empty_skip),
            static_cast<unsigned long long>(rnd.att_node_hit),
            static_cast<unsigned long long>(rnd.dec_cat_bucket_hits),
            static_cast<unsigned long long>(rnd.loc_hash_hits),
            static_cast<unsigned long long>(rnd.overlay_gather_hits),
            static_cast<unsigned long long>(rnd.bdr_arg3_skip),
            static_cast<unsigned long long>(rnd.bdr_hl_fast));
    const auto lat = hoi4_sim::GetLateAccelStats();
    const auto lpt = hoi4_sim::GetLptSchedStats();
    out.AppendFmt("LateSim   : hooks=%u | sup(l6=%llu l4=%llu lrst=%llu) scope_noop=%llu mct_static=%llu | lxd_army=%llu lxd_air=%llu trade_lpt=%llu land_astar_fast=%llu\r\n",
            lat.hooks_installed,
            static_cast<unsigned long long>(lat.sup_l6_batches),
            static_cast<unsigned long long>(lat.sup_l4_batches),
            static_cast<unsigned long long>(lat.sup_lrst_batches),
            static_cast<unsigned long long>(lat.scope_tree_noop),
            static_cast<unsigned long long>(lat.mct_static_fast),
            static_cast<unsigned long long>(lat.lxd_army_batches),
            static_cast<unsigned long long>(lat.lxd_air_batches),
            static_cast<unsigned long long>(lpt.trade_lpt_dispatches),
            static_cast<unsigned long long>(lat.land_astar_fast));
    out.AppendFmt("Combat/Sup: org_scope_skip=%llu frt_dbg_skip=%llu refptr=%u/2 openlist=%u/5 sup_ctry2=%llu eq_chain=%llu str_ratio=%llu\r\n",
            static_cast<unsigned long long>(lat.org_scope_skip),
            static_cast<unsigned long long>(lat.frt_dbg_skip),
            lat.refptr_patched,
            lat.openlist_patched,
            static_cast<unsigned long long>(lat.sup_ctry2_fast),
            static_cast<unsigned long long>(lat.eq_chain_fast),
            static_cast<unsigned long long>(lat.str_ratio_fast));
    out.AppendFmt("Path/Prod : rvm_fast=%llu log_skip=%llu(buf=%llu) sp_comp=%llu sp_tgt=%llu sp_memo=%llu wake_fix=%llu np_pre=%llu sts_fast=%llu prod_memo=%llu(vtc=%llu) sfc=%llu arena_z=%llu\r\n",
            static_cast<unsigned long long>(jzm.rvm_fast_hits),
            static_cast<unsigned long long>(st.log_flush_skipped),
            static_cast<unsigned long long>(st.log_buf_applied),
            static_cast<unsigned long long>(sim.e3_sp_comp_rejects),
            static_cast<unsigned long long>(sim.e3_sp_tgt_rejects),
            static_cast<unsigned long long>(sim.e3_sp_memo_hits),
            static_cast<unsigned long long>(tp.worker_wake_n_fixed),
            static_cast<unsigned long long>(sim.e3_np_pre_rejects),
            static_cast<unsigned long long>(sim.e3_sts_fast_hits),
            static_cast<unsigned long long>(lat.prod_memo_hits),
            static_cast<unsigned long long>(lat.prod_vtc_hits),
            static_cast<unsigned long long>(lat.supply_flow_fast),
            static_cast<unsigned long long>(lat.arena_zero_fast));
    out.AppendFmt("Trade/Nav : trade_bm=%llu(n=%u) t48_empty=%llu wake0=%llu(casc=%llu) sup_lam=%llu score_fast=%llu sp_neg=%llu nav_memo=%llu nav_reg=%llu d2_lut=%llu can_prod=%llu\r\n",
            static_cast<unsigned long long>(jzm.trade_bm_hits),
            jzm.trade_bm_last_n,
            static_cast<unsigned long long>(sim.e4_t48_empty_hits),
            static_cast<unsigned long long>(tp.worker_wake0_fixed),
            static_cast<unsigned long long>(tp.worker_cascade_wakes),
            static_cast<unsigned long long>(lat.e4_sup_lambda_batches),
            static_cast<unsigned long long>(sim.e4_score_fast_hits),
            static_cast<unsigned long long>(spw.sparse_retain_neg_hits),
            static_cast<unsigned long long>(sim.e4_nav_memo_hits),
            static_cast<unsigned long long>(sim.e4_nav_reg_rejects),
            static_cast<unsigned long long>(sim.e4_d2_lut_hits),
            static_cast<unsigned long long>(lat.e4_can_produce_fast));
    out.AppendFmt("Mod/Air   : hooks=%u | mod_add=%d(batch=%llu keys=%llu sgl=%llu copy_sc=%d:%llu) memcmp=%d | rmv=%llu str_cap=%llu ab_met=%llu air_sc=%llu col_w=%llu\r\n",
            lat.e5_hooks_installed + (jzm.e5_mod_add_hooked ? 1u : 0u) + (jzm.e6_mod_copy_scaled_hooked ? 1u : 0u),
            jzm.e5_mod_add_hooked ? 1 : 0,
            static_cast<unsigned long long>(jzm.e5_mod_add_batch_hits),
            static_cast<unsigned long long>(jzm.e5_mod_add_keys_merged),
            static_cast<unsigned long long>(jzm.e5_mod_add_single_fast),
            jzm.e6_mod_copy_scaled_hooked ? 1 : 0,
            static_cast<unsigned long long>(jzm.e6_mod_copy_scaled_fast),
            lat.e5_crt_memcmp_hooked ? 1 : 0,
            static_cast<unsigned long long>(lat.e5_route_minvals_fast),
            static_cast<unsigned long long>(lat.e5_unit_str_cap_fast),
            static_cast<unsigned long long>(lat.e5_airbase_metric_fast),
            static_cast<unsigned long long>(lat.e5_calc_air_score_fast),
            static_cast<unsigned long long>(lat.e5_collect_wings_fast));
    out.AppendFmt("zlib-ng   : hooks=%u (def=%d inf=%d crc32=%d adler32=%d) | def_inits=%llu inf_inits=%llu\r\n",
            zng.hooks_installed,
            zng.deflate_active ? 1 : 0,
            zng.inflate_active ? 1 : 0,
            zng.crc32_active ? 1 : 0,
            zng.adler32_active ? 1 : 0,
            static_cast<unsigned long long>(zng.deflate_inits),
            static_cast<unsigned long long>(zng.inflate_inits));

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD written = 0u;
        if (out.pos > 0u) {
            (void)WriteFile(hf, out.buf, static_cast<DWORD>(out.pos), &written, nullptr);
        }
        CloseHandle(hf);
    }
}

}
