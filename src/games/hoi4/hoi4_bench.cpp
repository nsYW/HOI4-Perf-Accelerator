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
#include "hoi4_version.h"
#include "hook_util.h"
#include "slab_alloc.h"
#include "os_tune.h"
#include "async_log.h"
#include "x64_len_dec.h"
#include "zlib_ng_bridge.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <vector>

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

// 24-hour daily aggregation
int      g_day_hour_cnt    = 0;
double   g_day_work_ms     = 0.0;
double   g_day_start_ms    = 0.0;
uint64_t g_total_days      = 0;
std::vector<double> g_day_wall_samples;
std::vector<double> g_day_work_samples;

void __fastcall DetourHourlyTick(void* game_state) {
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
        if (g_day_wall_samples.size() < 20000) {
            g_day_wall_samples.push_back(day_wall_ms);
            g_day_work_samples.push_back(g_day_work_ms);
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
        WriteSummaryReport(g_dll_dir, "auto_exit_hours reached");
        eng::log::FlushAll();
        ExitProcess(0);
    }
}

double Percentile(std::vector<double> vals, double p) {
    if (vals.empty()) return 0.0;
    std::sort(vals.begin(), vals.end());
    const size_t idx = static_cast<size_t>(p * static_cast<double>(vals.size() - 1));
    return vals[std::min(idx, vals.size() - 1)];
}

} // namespace

bool InitHourlyBench(uintptr_t host_base, const BenchConfig& cfg, double plugin_init_ms) {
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

void WriteSummaryReport(const char* dll_dir, const char* pe_summary) {
    if (!dll_dir || !dll_dir[0]) return;
    char path[MAX_PATH]{};
    _snprintf_s(path, sizeof(path), _TRUNCATE, "%shoi4_perf_accel_summary.txt", dll_dir);

    FILE* fp = nullptr;
    if (fopen_s(&fp, path, "w") != 0 || !fp) return;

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

    fprintf(fp, "=== %s v%s Summary ===\n", HOI4_PERF_PRODUCT_NAME, HOI4_PERF_VERSION_STR);
    fprintf(fp, "PE        : %s (ts=0x%08X img=0x%X, sig_solve=%.2fms%s)\n",
            pe_summary ? pe_summary : "hoi4.exe",
            s.pe_timestamp, s.pe_size_of_image, s.solve_ms,
            s.from_disk_cache ? " [disk_cache]" : " [cold_0rva]");
    fprintf(fp, "Topology  : %s\n", topo.summary);
    fprintf(fp, "Startup   : %.2fs (DLL attach -> first HourlyTick)\n", startup_s);
    fprintf(fp, "Sim Hours : %llu hours (%llu days) in %.2fs wall (%.2f days/sec, %.2f ms/hr work, max=%.2f ms)\n",
            static_cast<unsigned long long>(hrs),
            static_cast<unsigned long long>(g_total_days),
            sim_wall_s,
            (sim_wall_s > 0.01) ? (static_cast<double>(g_total_days) / sim_wall_s) : 0.0,
            (hrs > 0) ? (g_total_tick_work_ms / static_cast<double>(hrs)) : 0.0,
            g_max_hour_ms);
    if (!g_day_wall_samples.empty()) {
        fprintf(fp, "Day Wall  : p50=%.2fms | p95=%.2fms | work_p50=%.2fms | work_p95=%.2fms\n",
                Percentile(g_day_wall_samples, 0.50),
                Percentile(g_day_wall_samples, 0.95),
                Percentile(g_day_work_samples, 0.50),
                Percentile(g_day_work_samples, 0.95));
    }
    fprintf(fp, "Slab/mi   : active=%d peak_commit=%lluMB\n",
            slab.active ? 1 : 0,
            static_cast<unsigned long long>(slab.peak_commit_mb));
    fprintf(fp, "ThreadPool: wait_hook=%d init_hook=%d worker_hook=%d scout_hook=%d hw_stub=%d | normal %d->%d low %d->%d | pin(P=%u E=%u)\n",
            tp.task_wait_hooked ? 1 : 0,
            tp.task_init_hooked ? 1 : 0,
            tp.worker_entry_hooked ? 1 : 0,
            tp.worker_scout_hooked ? 1 : 0,
            tp.hourly_wait_stub ? 1 : 0,
            tp.init_normal_orig, tp.init_normal_clamped,
            tp.init_low_orig, tp.init_low_clamped,
            tp.workers_pinned_perf, tp.workers_pinned_eff);
    fprintf(fp, "TaskWait  : calls=%llu fast=%llu spin=%llu yields=%llu | waitpkg=%d(spins=%llu) fast_pop=%d(hits=%llu)\n",
            static_cast<unsigned long long>(tp.wait_calls),
            static_cast<unsigned long long>(tp.wait_fast_hits),
            static_cast<unsigned long long>(tp.wait_spin_hits),
            static_cast<unsigned long long>(tp.wait_yield_loops),
            tp.waitpkg_active ? 1 : 0,
            static_cast<unsigned long long>(tp.waitpkg_spins),
            tp.fast_pop_enabled ? 1 : 0,
            static_cast<unsigned long long>(tp.fast_pop_hits));
    fprintf(fp, "FrameGov  : render_hook=%d gmap_hook=%d anim_hook=%d sgui_hook=%d present_hook=%d | renders=%llu skip_fg=%llu skip_bg=%llu | gmap=%llu skip=%llu anim_skip=%llu sgui=%llu(skip=%llu) | presents=%llu vsync_skip=%llu\n",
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
    const auto st   = hoi4_startup::GetStartupAccelStats();
    const auto sv   = hoi4_save::GetSaveAccelStats();
    const auto mp   = hoi4_mp::GetMpAccelStats();
    fprintf(fp, "Startup   : vfs_neg=%llu(attr=%llu ff_neg=%llu ff_ex=%llu dirs=%u) | shd_lk=%d(hits=%llu) | tex_neg=%d(hits=%llu) | shader_cache=%d(hit=%llu miss=%llu) | physfs_clamp=%d(calls=%llu saved=%.1fMB) | prefetch(files=%llu bytes=%.1fMB time=%.1fms)\n",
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
    fprintf(fp, "SaveSpool : active=%d hooks=%u | commits=%llu ok=%llu fail=%llu | last(raw=%.1fMB handoff=%.2fms disk=%.1fms) | barriers=%llu\n",
            sv.active ? 1 : 0,
            sv.hooks_installed,
            static_cast<unsigned long long>(sv.commits_submitted),
            static_cast<unsigned long long>(sv.commits_completed),
            static_cast<unsigned long long>(sv.commits_failed),
            static_cast<double>(sv.last_raw_bytes) / (1024.0 * 1024.0),
            static_cast<double>(sv.last_handoff_us) / 1000.0,
            static_cast<double>(sv.last_disk_commit_us) / 1000.0,
            static_cast<unsigned long long>(sv.barrier_flushes));
    fprintf(fp, "MpTransfer: active=%d hooks=%u max_win=%u | xfers(start=%llu done=%llu) | chunks=%llu ack_refill=%llu retx=%llu bp=%llu steam_pkt=%llu\n",
            mp.active ? 1 : 0,
            mp.hooks_installed,
            mp.configured_max_window,
            static_cast<unsigned long long>(mp.transfers_started),
            static_cast<unsigned long long>(mp.transfers_completed),
            static_cast<unsigned long long>(mp.chunks_dispatched),
            static_cast<unsigned long long>(mp.ack_immediate_refills),
            static_cast<unsigned long long>(mp.timeout_retransmits),
            static_cast<unsigned long long>(mp.backpressure_pauses),
            static_cast<unsigned long long>(mp.steam_packets_sent));
    fprintf(fp, "SimAccel  : mod=%d arr8=%u varmap=%d/%d/%d sift=%d+%d air=%d sparse=%d leaf=%u frustum=%d script=%d trade=%d gauss=%u sup=%u w6=%u w7=%u w9=%u w10=%u w11=%u w12=%u w14=%u w15=%u w16_17=%u erms=%u w18_19=%u stubs=%u w20=%u w22=%u w23=%u w25=%u w26=%u w27=%u late=%u gui_null_rescued=%llu resets=%llu (0-atomic)\n",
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
    fprintf(fp, "JIT/Par   : formula_jit=%d (compiled=%llu) | bool_trig_jit=%u (compiled=%llu) | par_render_sort=%d | peace_area_saved=%llu\n",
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
    fprintf(fp, "SupplyPWCH: hooks=%u | dijk(hit=%llu miss=%llu) rail_skip=%llu nav_skip=%llu tls_memo=%llu hub_hoist=%llu sparse_ret=%llu/%llu\n",
            sim.supply_pwch_hooked,
            static_cast<unsigned long long>(spw.dijkstra_hits),
            static_cast<unsigned long long>(spw.dijkstra_misses),
            static_cast<unsigned long long>(spw.rail_hash_skips),
            static_cast<unsigned long long>(spw.naval_scatter_skips),
            static_cast<unsigned long long>(spw.tls_memo_hits),
            static_cast<unsigned long long>(spw.hub_hoist_hits),
            static_cast<unsigned long long>(spw.sparse_retain_resets),
            static_cast<unsigned long long>(spw.sparse_retain_reuses));
    fprintf(fp, "KSWI/L2JIT: hooks=%u | l2(hit=%llu comp=%llu inl=%llu) flag(hit=%llu miss=%llu) idea_sse2=%llu trade_coal=%llu(fl=%llu) meta_skip=%llu\n",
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
    fprintf(fp, "JZMC/Var  : hooks=%u | shadow(hit=%llu zero=%llu) rng_rej=%llu sse2=%llu dyn_skip=%llu sv(gc=%llu clr=%llu ext=%llu) strh=%llu trd=%llu\n",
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
    fprintf(fp, "UnitAiFast: hooks=%u | ai_role=%llu diplo_skip=%llu reinf=%llu attr=%llu(prng_skip=%llu) nav_spot=%llu comp0=%llu tf_wx=%llu uaf_fix=%llu\n",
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
    fprintf(fp, "RenderFast: hooks=%u | r2d=%llu(leaf_skip=%llu) dec_bkt=%llu loc_h=%llu ovl=%llu\n",
            sim.render_accel_hooked,
            static_cast<unsigned long long>(rnd.render2d_calls),
            static_cast<unsigned long long>(rnd.render2d_leaf_skips),
            static_cast<unsigned long long>(rnd.dec_cat_bucket_hits),
            static_cast<unsigned long long>(rnd.loc_hash_hits),
            static_cast<unsigned long long>(rnd.overlay_gather_hits));
    fprintf(fp, "zlib-ng   : hooks=%u (def=%d inf=%d crc32=%d adler32=%d) | def_inits=%llu inf_inits=%llu\n",
            zng.hooks_installed,
            zng.deflate_active ? 1 : 0,
            zng.inflate_active ? 1 : 0,
            zng.crc32_active ? 1 : 0,
            zng.adler32_active ? 1 : 0,
            static_cast<unsigned long long>(zng.deflate_inits),
            static_cast<unsigned long long>(zng.inflate_inits));
    fclose(fp);
}

uint64_t GetTotalHoursSimulated() noexcept {
    return g_total_hours.load(std::memory_order_relaxed);
}

} // namespace hoi4_bench
