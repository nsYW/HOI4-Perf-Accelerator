#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "hoi4_version.h"
#include "hoi4_sigs.h"
#include "hoi4_startup.h"
#include "hoi4_save_accel.h"
#include "hoi4_mp_accel.h"
#include "hoi4_threadpool.h"
#include "hoi4_frame_gov.h"
#include "hoi4_sim_accel.h"
#include "hoi4_collapse_accel.h"
#include "hoi4_kswi_jit.h"
#include "hoi4_bench.h"
#include "cpu_features.h"
#include "os_tune.h"
#include "async_log.h"
#include "compat_shield.h"
#include "config_ini.h"
#include "crash_dump.h"
#include "deferred_mt_init.h"
#include "health_report.h"
#include "hook_util.h"
#include "slab_alloc.h"
#include "large_page_alloc.h"
#include "mimalloc.h"
#include "physfs_vfs_cache.h"
#include "zlib_ng_bridge.h"
#include "jit_x64.h"
#include <cstdio>
#include <cstring>

namespace {

bool g_initialized = false;
std::atomic<bool> g_in_dllmain_attach{false};
char g_dll_dir[MAX_PATH]{};
char g_pe_summary[256]{};
uint32_t g_log_ch = eng::log::kInvalidChannel;
ckit::vfs::PhysfsVfsCache* g_startup_vfs_cache = nullptr;

void ReclaimStartupVfsOnFirstTick() {
    hoi4_sim::SetCollapseMainThreadId(GetCurrentThreadId());
    hoi4_startup::OnFirstGameplayTick();
    if (g_startup_vfs_cache) {
        g_startup_vfs_cache->ReclaimAfterStartup();
    }
    ckit::vfs::DetachStartupSeqReadHintIat();
    ckit::vfs::DetachStartupFindFirstAccelIat();
}

void GetDllDirectory(HMODULE hMod, char* out, size_t out_sz) {
    char path[MAX_PATH]{};
    GetModuleFileNameA(hMod, path, MAX_PATH);
    char* slash = strrchr(path, '\\');
    if (slash) *(slash + 1) = '\0';
    else path[0] = '\0';
    strncpy_s(out, out_sz, path, _TRUNCATE);
}

void GetDllDirectoryW(HMODULE hMod, wchar_t* out, size_t out_sz) {
    wchar_t path[4096]{};
    GetModuleFileNameW(hMod, path, 4096);
    wchar_t* slash = wcsrchr(path, L'\\');
    if (slash) *(slash + 1) = L'\0';
    else path[0] = L'\0';
    wcsncpy_s(out, out_sz, path, _TRUNCATE);
}

void LogLine(const char* msg) {
    if (g_log_ch != eng::log::kInvalidChannel) {
        eng::log::AppendLine(g_log_ch, msg);
    }
}

bool ReadIniBoolCompat(const eng::ini::IniDoc& ini, const char* sec, const char* new_key, const char* old_key, bool def) {
    if (ini.HasKey(sec, new_key)) return ini.GetBool(sec, new_key, def);
    if (ini.HasKey(sec, old_key)) return ini.GetBool(sec, old_key, def);
    return def;
}

void InitPlugin(HMODULE hMod, bool outside_loader_lock) {
    if (g_initialized) return;
    g_initialized = true;

    GetDllDirectory(hMod, g_dll_dir, sizeof(g_dll_dir));
    wchar_t wdir[4096]{};
    GetDllDirectoryW(hMod, wdir, 4096);

    wchar_t wini[4096]{};
    _snwprintf_s(wini, 4096, _TRUNCATE, L"%shoi4_perf_accel.ini", wdir);
    eng::ini::IniDoc ini_doc;
    ini_doc.LoadFromFileW(wini);

    if (!ini_doc.GetBool("general", "enabled", true)) {
        return;
    }

    uintptr_t hoi4_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    if (!hoi4_base) return;

    char host_path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, host_path, MAX_PATH);
    const char* exe_name = strrchr(host_path, '\\');
    exe_name = exe_name ? (exe_name + 1) : host_path;
    if (_stricmp(exe_name, "hoi4.exe") != 0) {
        return;
    }

    eng::log::InitAsyncLogger();
    char log_path[MAX_PATH]{};
    _snprintf_s(log_path, sizeof(log_path), _TRUNCATE, "%shoi4_perf_accel.log", g_dll_dir);
    DeleteFileA(log_path);
    g_log_ch = eng::log::RegisterChannel(log_path);

    eng::os::InitOsTune();
    auto pe_id = eng::compat::InitCompatShield(hoi4_base, reinterpret_cast<uintptr_t>(hMod), "hoi4_perf_accel.dll");
    _snprintf_s(g_pe_summary, sizeof(g_pe_summary), _TRUNCATE,
                "hoi4.exe(img=0x%X, ts=0x%08X)", pe_id.size_of_image, pe_id.timestamp);

    char msg[512];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[INIT] %s v%s | %s | mode=%s | %s",
                HOI4_PERF_PRODUCT_NAME, HOI4_PERF_VERSION_STR,
                g_pe_summary,
                outside_loader_lock ? "deferred_mt" : "dllmain_sync",
                eng::os::GetTopologyInfo().summary);
    LogLine(msg);

    bool crash_dump_armed = false;
    if (outside_loader_lock && ini_doc.GetBool("general", "crash_dump", true)) {
        wchar_t dump_dir[4096]{};
        _snwprintf_s(dump_dir, 4096, _TRUNCATE, L"%sdumps", wdir);
        eng::diag::CrashDumpConfig cd_cfg{};
        cd_cfg.dump_dir           = dump_dir;
        cd_cfg.file_prefix        = L"hoi4_perf_accel";
        cd_cfg.log_path           = log_path;
        cd_cfg.host_base          = hoi4_base;
        cd_cfg.self_base          = reinterpret_cast<uintptr_t>(hMod);
        cd_cfg.plugin_label       = HOI4_PERF_VERSION_STR;
        cd_cfg.max_retained_dumps = 5u;
        cd_cfg.write_triage_txt   = true;
        crash_dump_armed = eng::diag::InstallCrashDumpHandler(cd_cfg);
    }

    const uint8_t body_contract_mode = static_cast<uint8_t>(
        ini_doc.GetIntClamped("general", "body_contract_mode", 1, 0, 2));
    if (!hoi4_sigs::ResolveHoi4Sigs(hoi4_base, true, wdir, hoi4_sigs::g_sigs, body_contract_mode, outside_loader_lock)) {
        LogLine("[ERR ] 0-RVA semantic resolution failed for hoi4.exe; plugin staying inactive.");
        eng::log::FlushAll();
        wchar_t health_path[4096]{};
        _snwprintf_s(health_path, 4096, _TRUNCATE, L"%shealth.json", wdir);
        eng::diag::HealthReport hr{};
        hr.game               = "hoi4";
        hr.plugin_version     = HOI4_PERF_VERSION_STR;
        hr.init_mode          = outside_loader_lock ? "deferred_mt" : "dllmain_sync";
        hr.host_pe_summary    = g_pe_summary;
        hr.pe_timestamp       = pe_id.timestamp;
        hr.pe_size_of_image   = pe_id.size_of_image;
        hr.parallel_sig_solve = outside_loader_lock;
        hr.foreign_modules    = eng::compat::GetDetectedForeignModsSummary();
        hr.ini_had_bom        = ini_doc.HadBom();
        hr.crash_dump_armed   = crash_dump_armed;
        hr.degraded_reason    = "sig_resolution_failed";
        eng::diag::WriteHealthReportJson(health_path, hr);
        return;
    }

    const auto& s = hoi4_sigs::g_sigs;
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[SIGS] Resolved in %.2fms (%s): w0(heap=0x%X wait=0x%X tick=0x%X) w1-3(mod=0x%X vm=0x%X/0x%X/0x%X arr8=%u sift=0x%X/0x%X air=0x%X sp=0x%X) w4-6(frust=0x%X sv=0x%X/0x%X trade=0x%X gauss=0x%X/0x%X rh24=0x%X a4=0x%X tree=0x%X mot=0x%X snd=0x%X usup=0x%X vclr=0x%X) w7-9(sqrt=0x%X memo=0x%X rsz=0x%X ref=0x%X/0x%X h8=0x%X ctrl=0x%X/0x%X dijk=0x%X/0x%X nav=0x%X/0x%X sres=0x%X hact=0x%X)",
                s.solve_ms, s.from_disk_cache ? "disk_cache" : "cold_0rva",
                s.rva_crt_heap_ptr, s.rva_task_wait, s.rva_hourly_tick,
                s.rva_modifier_get_value, s.rva_var_map_find, s.rva_varmap_get_or_ins, s.rva_varmap_try_emplace,
                s.array_insert_8_count, s.rva_supply_heap_sift, s.rva_supply_heap_sift2,
                s.rva_strategic_air_upd, s.rva_sparse_remove_all,
                s.rva_frustum_cull, s.rva_script_val_eval, s.rva_sv_formula_eval, s.rva_rel_can_trade,
                s.rva_gauss_series, s.rva_score_eval, s.rva_rh24_try_emplace, s.rva_arr4_push_back,
                s.rva_tree48_clear, s.rva_supply_motor_fac, s.rva_sound_fade_upd,
                s.rva_unit_supply_scan, s.rva_varmap_clear,
                s.rva_fixed_sqrt, s.rva_supply_memo_lookup, s.rva_arr4_resize,
                s.rva_missing_ref_lookup, s.rva_resource_calc, s.rva_heap8_sift_down,
                s.rva_state_ctrl_match, s.rva_tag_is_same,
                s.rva_supply_dijkstra1, s.rva_supply_dijkstra2,
                s.rva_naval_astar, s.rva_naval_can_traverse,
                s.rva_state_res_output, s.rva_has_active_res);
    LogLine(msg);
    if (s.body_contracts_checked > 0u) {
        if (s.body_contracts_slept > 0u) {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                        "[CONTRACT] Auto-sleep guard (mode=%u): %u/%u verified, %u safely sleeping [%s]",
                        static_cast<unsigned>(body_contract_mode),
                        s.body_contracts_checked - s.body_contracts_slept,
                        s.body_contracts_checked,
                        s.body_contracts_slept,
                        s.body_contract_slept_names);
        } else {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                        "[CONTRACT] Auto-sleep guard (mode=%u): %u/%u verified (0 slept)",
                        static_cast<unsigned>(body_contract_mode),
                        s.body_contracts_checked, s.body_contracts_checked);
        }
        LogLine(msg);
    }
    if (s.auto_wildcard_rescued > 0u) {
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                    "[SIGS] AutoWildcard fallback active: auto_wildcard_rescued=%u",
                    s.auto_wildcard_rescued);
        LogLine(msg);
    }
    if (s.override_active) {
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                    "[OVERRIDE] hoi4_overrides.json active: syms=%u offs=%u disabled=%u hash=0x%016llX%s%s%s",
                    s.override_syms_applied, s.override_offs_applied, s.override_disabled_count,
                    static_cast<unsigned long long>(s.override_hash),
                    s.override_summary[0] ? " [" : "",
                    s.override_summary,
                    s.override_summary[0] ? "]" : "");
        LogLine(msg);
    }

    auto sub_disabled = [](const char* primary, const char* alias = nullptr) noexcept -> bool {
        if (hoi4_sigs::IsSubsystemForceDisabled("all")) return true;
        if (primary && hoi4_sigs::IsSubsystemForceDisabled(primary)) return true;
        if (alias && hoi4_sigs::IsSubsystemForceDisabled(alias)) return true;
        return false;
    };

    const bool pin_hybrid = ini_doc.GetBool("threadpool", "pin_hybrid_cores", true);
    if (!sub_disabled("threadpool") && pin_hybrid && eng::os::IsAsymmetricTopology()) {
        eng::os::SteerSimThreadToPerfCores(true);
    }
    if (!sub_disabled("threadpool") &&
        ini_doc.GetBool("threadpool", "anti_bg_throttle", true) &&
        !eng::os::GetTopologyInfo().is_wine_proton) {
        eng::os::DisableBackgroundTimerThrottleAndBoostPriority();
    }

    bool slab_ok = false;
    if (!sub_disabled("slab", "mimalloc") &&
        ini_doc.GetBool("memory", "mimalloc_slab", true)) {
        if (engine_core::TryEnableLockMemoryPrivilege()) {
            mi_option_set(mi_option_allow_large_os_pages, 1);
        }
        if (s.rva_crt_heap_ptr && s.iat_heap_alloc && s.iat_heap_free && s.iat_heap_realloc && s.iat_heap_size) {
            eng::slab::SlabBinding bind{};
            bind.host_base            = hoi4_base;
            bind.host_name            = "hoi4.exe";
            bind.log_tag              = "hoi4";
            bind.rva_crt_heap_ptr     = s.rva_crt_heap_ptr;
            bind.rva_iat_heap_alloc   = s.iat_heap_alloc;
            bind.rva_iat_heap_free    = s.iat_heap_free;
            bind.rva_iat_heap_realloc = s.iat_heap_realloc;
            bind.rva_iat_heap_size    = s.iat_heap_size;
            slab_ok = eng::slab::InitSlabAllocator(bind, log_path);
        } else {
            slab_ok = eng::slab::InitSlabAllocatorAutoIat(hoi4_base, "hoi4.exe", "hoi4", log_path);
        }
    }

    bool vfs_ok = false;
    bool seq_ok = false;
    bool ff_ok  = false;
    if (!sub_disabled("vfs", "startup") &&
        ini_doc.GetBool("loading", "startup_vfs_cache", true)) {
        if (sub_disabled("bench") || s.rva_hourly_tick == 0u || s.near_hourly_tick < 5u) {
            LogLine("[STARTUP] hourly_tick unavailable -> disabling startup_vfs_cache to prevent memory retention");
        } else {
            g_startup_vfs_cache = new ckit::vfs::PhysfsVfsCache();
            ckit::vfs::VfsPathPolicy pol{};
            char game_dir[MAX_PATH]{};
            strncpy_s(game_dir, sizeof(game_dir), host_path, _TRUNCATE);
            if (char* sl = strrchr(game_dir, '\\')) *(sl + 1) = '\0';
            pol.game_dir_lower     = game_dir;
            pol.workshop_marker    = "\\workshop\\content\\394360\\";
            pol.user_mod_marker    = "\\hearts of iron iv\\mod\\";
            pol.user_root_marker   = "\\hearts of iron iv\\";
            pol.allow_readonly_dds = true;
            g_startup_vfs_cache->Configure(pol);
            vfs_ok = ckit::vfs::InstallStartupFileAttrCacheIat(hoi4_base, g_startup_vfs_cache, true);
            if (ini_doc.GetBool("loading", "startup_seq_read_hint", true)) {
                seq_ok = ckit::vfs::InstallStartupSeqReadHintIat(hoi4_base, g_startup_vfs_cache, true);
            }
            if (ini_doc.GetBool("loading", "startup_findfirst_accel", true)) {
                ff_ok = ckit::vfs::InstallStartupFindFirstAccelIat(hoi4_base, g_startup_vfs_cache, true);
            }
        }
    }

    ckit::jit::SetJitCodeAnchor(hoi4_base);
    eng::patch::InitNearPool(hoi4_base);
    eng::patch::BeginHookBatch();

    char host_exe_dir[MAX_PATH]{};
    strncpy_s(host_exe_dir, sizeof(host_exe_dir), host_path, _TRUNCATE);
    if (char* sl = strrchr(host_exe_dir, '\\')) *(sl + 1) = '\0';
    hoi4_startup::StartupAccelConfig st_cfg{};
    st_cfg.shader_disk_cache      = ini_doc.GetBool("loading", "shader_disk_cache", true);
    st_cfg.shader_lookup_cache    = ini_doc.GetBool("loading", "shader_lookup_cache", true);
    st_cfg.texture_neg_cache      = ini_doc.GetBool("loading", "texture_neg_cache", true);
    st_cfg.physfs_adaptive_buffer = ini_doc.GetBool("loading", "physfs_adaptive_buffer", true);
    st_cfg.buffered_file_logger   = ini_doc.GetBool("loading", "buffered_file_logger", true);
    st_cfg.startup_prefetch       = ini_doc.GetBool("loading", "startup_prefetch", true);
    st_cfg.dll_dir_a              = g_dll_dir;
    st_cfg.dll_dir_w              = wdir;
    st_cfg.host_exe_dir_a         = host_exe_dir;
    st_cfg.log_path_a             = log_path;
    st_cfg.pe_timestamp           = s.pe_timestamp;
    st_cfg.pe_size_of_image       = s.pe_size_of_image;
    st_cfg.vfs_cache              = g_startup_vfs_cache;
    const bool startup_ok = sub_disabled("startup")
        ? false
        : hoi4_startup::InitStartupAccel(hoi4_base, st_cfg);

    hoi4_save::SaveAccelConfig save_cfg{};
    save_cfg.async_save_spool     = ini_doc.GetBool("saving", "async_save_spool", true);
    save_cfg.skip_set_buffer_hook = startup_ok && hoi4_startup::GetStartupAccelStats().physfs_buf_hooked;
    save_cfg.is_mp_active_fn      = &hoi4_frame::IsMpTransferRecentlyActive;
    const bool save_ok = sub_disabled("save")
        ? false
        : hoi4_save::InitSaveAccel(hoi4_base, save_cfg);

    hoi4_mp::MpAccelConfig mp_cfg{};
    mp_cfg.enabled                = ini_doc.GetBool("mp_transfer", "mp_transfer_accel", true);
    mp_cfg.max_in_flight_chunks   = static_cast<uint32_t>(ini_doc.GetInt("mp_transfer", "mp_max_in_flight_chunks", 48));
    mp_cfg.init_in_flight_chunks  = static_cast<uint32_t>(ini_doc.GetInt("mp_transfer", "mp_init_in_flight_chunks", 32));
    mp_cfg.immediate_ack_refill   = ini_doc.GetBool("mp_transfer", "mp_immediate_ack_refill", true);
    mp_cfg.bbr_pacing             = ini_doc.GetBool("mp_transfer", "mp_bbr_pacing", true);
    mp_cfg.retransmit_timeout_sec = static_cast<double>(ini_doc.GetInt("mp_transfer", "mp_retransmit_timeout_sec", 10));
    mp_cfg.mp_activity_cb         = &hoi4_frame::NotifyMpTransferActive;
    const bool mp_ok = sub_disabled("mp")
        ? false
        : hoi4_mp::InitMpAccel(hoi4_base, mp_cfg);

    hoi4_tp::ThreadPoolConfig tp_cfg{};
    tp_cfg.task_wait_backoff   = ini_doc.GetBool("threadpool", "task_wait_backoff", true);
    tp_cfg.worker_scout_yield  = ini_doc.GetBool("threadpool", "worker_scout_yield", true);
    tp_cfg.worker_spin_hold_us = static_cast<uint32_t>(ini_doc.GetInt("threadpool", "worker_spin_hold_us", 0));
    tp_cfg.normal_worker_cap   = static_cast<int32_t>(ini_doc.GetInt("threadpool", "normal_worker_cap", 0));
    tp_cfg.low_worker_cap      = static_cast<int32_t>(ini_doc.GetInt("threadpool", "low_worker_cap", 0));
    tp_cfg.pin_hybrid_cores      = pin_hybrid;
    tp_cfg.worker_wake_n_fix     = ini_doc.GetBool("threadpool", "worker_wake_n_fix", true);
    tp_cfg.worker_wake_storm_fix = ini_doc.GetBool("threadpool", "worker_wake_storm_fix", true);
    tp_cfg.worker_wake_cascade   = ini_doc.GetBool("threadpool", "worker_wake_cascade", true);
    const bool tp_ok = sub_disabled("threadpool")
        ? false
        : hoi4_tp::InitThreadPoolAccel(hoi4_base, tp_cfg, g_log_ch);

    hoi4_frame::FrameGovConfig fg_cfg{};
    fg_cfg.fg_speed5_decouple    = ini_doc.GetBool("frame_governor", "fg_speed5_decouple", true);
    fg_cfg.fg_speed5_render_ms   = static_cast<double>(ini_doc.GetInt("frame_governor", "fg_speed5_render_ms", 16));
    fg_cfg.fg_idle_grace_ms      = static_cast<uint32_t>(ini_doc.GetInt("frame_governor", "fg_idle_grace_ms", 200));
    fg_cfg.bg_render_interval_ms = static_cast<double>(ini_doc.GetInt("frame_governor", "bg_render_interval_ms", 350));
    fg_cfg.startup_skip_vsync    = ini_doc.GetBool("frame_governor", "startup_skip_vsync", true);
    fg_cfg.menu_fps_cap          = static_cast<uint32_t>(ini_doc.GetInt("frame_governor", "menu_fps_cap", 60));
    const bool fg_ok = sub_disabled("frame_gov", "frame_governor")
        ? false
        : hoi4_frame::InitFrameGovernor(hoi4_base, fg_cfg);

    hoi4_sim::SimAccelConfig sim_cfg{};
    sim_cfg.modifier_getvalue_accel = ini_doc.GetBool("sim_accel", "modifier_getvalue_accel", true);
    sim_cfg.array_insert_memmove    = ini_doc.GetBool("sim_accel", "array_insert_memmove", true);
    sim_cfg.varmap_find_accel       = ini_doc.GetBool("sim_accel", "varmap_find_accel", true);
    sim_cfg.supply_heap_floyd_sift  = ini_doc.GetBool("sim_accel", "supply_heap_floyd_sift", true);
    sim_cfg.strategic_air_invert    = ini_doc.GetBool("sim_accel", "strategic_air_invert", true);
    sim_cfg.sparse_remove_o1        = ini_doc.GetBool("sim_accel", "sparse_remove_o1", true);
    sim_cfg.varmap_write_fastpath   = ini_doc.GetBool("sim_accel", "varmap_write_fastpath", true);
    sim_cfg.leaf_assert_bypass      = ini_doc.GetBool("sim_accel", "leaf_assert_bypass", true);
    sim_cfg.frustum_cull_simd       = ini_doc.GetBool("sim_accel", "frustum_cull_simd", true);
    sim_cfg.script_const_fastpath   = ini_doc.GetBool("sim_accel", "script_const_fastpath", true);
    sim_cfg.rel_can_trade_hoist     = ini_doc.GetBool("sim_accel", "rel_can_trade_hoist", true);
    sim_cfg.gauss_score_closedform  = ini_doc.GetBool("sim_accel", "gauss_score_closedform", true);
    sim_cfg.supply_helpers_accel    = ini_doc.GetBool("sim_accel", "supply_helpers_accel", true);
    sim_cfg.tree48_clear_iterative  = ini_doc.GetBool("sim_accel", "tree48_clear_iterative", true);
    sim_cfg.supply_motor_simd       = ini_doc.GetBool("sim_accel", "supply_motor_simd", true);
    sim_cfg.sound_fade_leaf         = ini_doc.GetBool("sim_accel", "sound_fade_leaf", true);
    sim_cfg.unit_supply_shadow_scan = ini_doc.GetBool("sim_accel", "unit_supply_shadow_scan", true);
    sim_cfg.varmap_clear_sso        = ini_doc.GetBool("sim_accel", "varmap_clear_sso", true);
    sim_cfg.fixed_sqrt_tls_memo     = ini_doc.GetBool("sim_accel", "fixed_sqrt_tls_memo", true);
    sim_cfg.supply_memo_fastpath    = ini_doc.GetBool("sim_accel", "supply_memo_fastpath", true);
    sim_cfg.arr4_resize_sse2        = ini_doc.GetBool("sim_accel", "arr4_resize_sse2", true);
    sim_cfg.missing_ref_copy_fix    = ini_doc.GetBool("sim_accel", "missing_ref_copy_fix", true);
    sim_cfg.heap8_sift_and_tag_eq   = ini_doc.GetBool("sim_accel", "heap8_sift_and_tag_eq", true);
    sim_cfg.supply_dijkstra_engine  = ini_doc.GetBool("sim_accel", "supply_dijkstra_engine", true);
    sim_cfg.naval_astar_engine      = ini_doc.GetBool("sim_accel", "naval_astar_engine", true);
    sim_cfg.main_spike_leaves       = ini_doc.GetBool("sim_accel", "main_spike_leaves", true);
    sim_cfg.state_astar_engine      = ini_doc.GetBool("sim_accel", "state_astar_engine", true);
    sim_cfg.overlord_stack_accel    = ini_doc.GetBool("sim_accel", "overlord_stack_accel", true);
    sim_cfg.supply_motor_bsearch    = ini_doc.GetBool("sim_accel", "supply_motor_bsearch", true);
    sim_cfg.airbase_fused_update    = ini_doc.GetBool("sim_accel", "airbase_fused_update", true);
    sim_cfg.state_trade_hash_sync   = ini_doc.GetBool("sim_accel", "state_trade_hash_sync", true);
    sim_cfg.sort16_fill16_simd      = ini_doc.GetBool("sim_accel", "sort16_fill16_simd", true);
    sim_cfg.wave11_final_sweep         = ReadIniBoolCompat(ini_doc, "sim_accel", "airbase_state_supply_sweep", "wave11_final_sweep", true);
    sim_cfg.hash_and_mp_accel          = ini_doc.GetBool("sim_accel", "hash_and_mp_accel", true);
    sim_cfg.formula_micro_jit          = ini_doc.GetBool("sim_accel", "formula_micro_jit", true);
    sim_cfg.bool_trigger_micro_jit     = ini_doc.GetBool("sim_accel", "bool_trigger_micro_jit", true);
    sim_cfg.parallel_render_sort       = ini_doc.GetBool("sim_accel", "parallel_render_sort", true);
    sim_cfg.wave14_deep_sweep          = ReadIniBoolCompat(ini_doc, "sim_accel", "token_seqlock_and_hashed_str", "wave14_deep_sweep", true);
    sim_cfg.peace_and_area_accel       = ini_doc.GetBool("sim_accel", "peace_and_area_accel", true);
    sim_cfg.wave16_17_spikes_workers   = ReadIniBoolCompat(ini_doc, "sim_accel", "resource_leaves_and_workers", "wave16_17_spikes_workers", true);
    sim_cfg.wave18_19_all_tiers        = ReadIniBoolCompat(ini_doc, "sim_accel", "script_varmap_weather_frustum", "wave18_19_all_tiers", true);
    sim_cfg.wave20_self_and_workers    = ReadIniBoolCompat(ini_doc, "sim_accel", "trade_naval_rail_frontline", "wave20_self_and_workers", true);
    sim_cfg.wave27_stutter_and_workers = ReadIniBoolCompat(ini_doc, "sim_accel", "stutter_and_worker_opts", "wave27_stutter_and_workers", true);
    sim_cfg.rvm_fast_opt               = ReadIniBoolCompat(ini_doc, "sim_accel", "varmap_inline_fast", "wave_e3_rvm_fast", true);
    sim_cfg.state_path_opt             = ReadIniBoolCompat(ini_doc, "sim_accel", "state_path_opt", "wave_e3_state_path_opt", true);
    sim_cfg.naval_path_opt             = ReadIniBoolCompat(ini_doc, "sim_accel", "naval_path_opt", "wave_e3_naval_path_opt", true);
    sim_cfg.state_trade_opt            = ReadIniBoolCompat(ini_doc, "sim_accel", "state_trade_opt", "wave_e3_state_trade_opt", true);
    sim_cfg.prod_arena_opt             = ReadIniBoolCompat(ini_doc, "sim_accel", "prod_and_arena_opt", "wave_e3_prod_arena_opt", true);
    sim_cfg.trade_bitmatrix_opt        = ReadIniBoolCompat(ini_doc, "sim_accel", "trade_bitmatrix_opt", "wave_e4_trade_bitmatrix", true);
    sim_cfg.tree48_empty_fast          = ReadIniBoolCompat(ini_doc, "sim_accel", "tree48_empty_fast", "wave_e4_tree48_empty_fast", true);
    sim_cfg.supply_lambdas_opt         = ReadIniBoolCompat(ini_doc, "sim_accel", "supply_lambda_batch", "wave_e4_sup_lambdas", true);
    sim_cfg.score_accum_opt            = ReadIniBoolCompat(ini_doc, "sim_accel", "supply_score_accum_opt", "wave_e4_score_accum_opt", true);
    sim_cfg.naval_memo_bfs_opt         = ReadIniBoolCompat(ini_doc, "sim_accel", "naval_path_memo_opt", "wave_e4_naval_opt", true);
    sim_cfg.map_dist_d2_lut            = ReadIniBoolCompat(ini_doc, "sim_accel", "map_distance_lut_opt", "wave_e4_d2_lut", true);
    sim_cfg.scriptval_micro_opt        = ReadIniBoolCompat(ini_doc, "sim_accel", "scriptval_micro_opts", "wave_e4_scriptval_opt", true);
    sim_cfg.can_produce_opt            = ReadIniBoolCompat(ini_doc, "sim_accel", "can_produce_inline_opt", "wave_e4_can_produce_opt", true);
    sim_cfg.mod_add_batch_opt          = ReadIniBoolCompat(ini_doc, "sim_accel", "mod_add_batch_opt", "wave_e5_mod_add_batch", true);
    sim_cfg.crt_memcmp_sse2            = ReadIniBoolCompat(ini_doc, "sim_accel", "crt_memcmp_sse2_opt", "wave_e5_crt_memcmp", true);
    sim_cfg.sim_leaf_inlines           = ReadIniBoolCompat(ini_doc, "sim_accel", "sim_leaf_fastpaths", "wave_e5_sim_leaves", true);
    sim_cfg.air_hotspot_opt            = ReadIniBoolCompat(ini_doc, "sim_accel", "air_score_and_wings_opt", "wave_e5_air_hotspots", true);
    sim_cfg.lpt_static_shadow_steal = ini_doc.GetBool("threadpool", "lpt_static_shadow_steal", true);
    sim_cfg.enable_late_accel       = !sub_disabled("late_accel");
    sim_cfg.enable_lpt_sched        = !sub_disabled("lpt_sched", "threadpool");
    sim_cfg.enable_collapse_accel   = !sub_disabled("collapse");
    sim_cfg.enable_supply_pwch      = !sub_disabled("supply", "supply_pwch");
    sim_cfg.enable_kswi_jit         = !sub_disabled("kswi_jit", "script_accel");
    sim_cfg.enable_jzmc_accel       = !sub_disabled("jzmc", "script_accel");
    sim_cfg.enable_unit_ai_accel    = !sub_disabled("unit_ai");
    sim_cfg.enable_render_accel     = !sub_disabled("render");
    if (sub_disabled("supply")) {
        sim_cfg.supply_heap_floyd_sift  = false;
        sim_cfg.supply_helpers_accel    = false;
        sim_cfg.supply_motor_simd       = false;
        sim_cfg.unit_supply_shadow_scan = false;
        sim_cfg.supply_memo_fastpath    = false;
        sim_cfg.supply_dijkstra_engine  = false;
        sim_cfg.supply_motor_bsearch    = false;
        sim_cfg.supply_lambdas_opt      = false;
        sim_cfg.score_accum_opt         = false;
    }
    if (sub_disabled("script_accel")) {
        sim_cfg.script_const_fastpath  = false;
        sim_cfg.varmap_find_accel      = false;
        sim_cfg.varmap_write_fastpath  = false;
        sim_cfg.varmap_clear_sso       = false;
        sim_cfg.formula_micro_jit      = false;
        sim_cfg.bool_trigger_micro_jit = false;
        sim_cfg.rvm_fast_opt           = false;
        sim_cfg.scriptval_micro_opt    = false;
    }
    if (sub_disabled("render")) {
        sim_cfg.frustum_cull_simd    = false;
        sim_cfg.parallel_render_sort = false;
    }
    sim_cfg.mp_activity_cb          = &hoi4_frame::NotifyMpTransferActive;
    sim_cfg.is_ecore_fn             = &hoi4_tp::IsCurrentThreadECoreWorker;
    sim_cfg.get_pool_split_fn       = &hoi4_tp::GetWorkerPoolSplit;
    const bool sim_ok = sub_disabled("sim_cache", "sim_accel")
        ? false
        : hoi4_sim::InitSimAccel(hoi4_base, sim_cfg);

    uint32_t zng_hooks = 0u;
    if (!sub_disabled("zlib", "compression") &&
        ini_doc.GetBool("compression", "zlib_ng_bridge", true)) {
        ckit::zng::ZlibTargetAddresses za{};
        if (s.rva_zlib_deflate_init2) za.deflate_init2 = hoi4_base + s.rva_zlib_deflate_init2;
        if (s.rva_zlib_deflate)       za.deflate       = hoi4_base + s.rva_zlib_deflate;
        if (s.rva_zlib_deflate_end)   za.deflate_end   = hoi4_base + s.rva_zlib_deflate_end;
        if (s.rva_zlib_deflate_reset) za.deflate_reset = hoi4_base + s.rva_zlib_deflate_reset;
        if (s.rva_zlib_inflate_init2) za.inflate_init2 = hoi4_base + s.rva_zlib_inflate_init2;
        if (s.rva_zlib_inflate_init)  za.inflate_init  = hoi4_base + s.rva_zlib_inflate_init;
        if (s.rva_zlib_inflate)       za.inflate       = hoi4_base + s.rva_zlib_inflate;
        if (s.rva_zlib_inflate_end)   za.inflate_end   = hoi4_base + s.rva_zlib_inflate_end;
        if (s.rva_zlib_inflate_reset) za.inflate_reset = hoi4_base + s.rva_zlib_inflate_reset;
        if (s.rva_zlib_crc32_little)  za.crc32         = hoi4_base + s.rva_zlib_crc32_little;
        if (s.rva_zlib_adler32)       za.adler32       = hoi4_base + s.rva_zlib_adler32;
        ckit::zng::ZlibBridgeConfig zcfg{};
        zcfg.deflate_level_cap     = static_cast<int32_t>(ini_doc.GetInt("compression", "deflate_level_cap", 0));
        zcfg.require_inflate_reset = true;
        zng_hooks = ckit::zng::InstallZlibNgBridgeHooks(za, zcfg);
    }

    hoi4_bench::BenchConfig b_cfg{};
    b_cfg.log_bench       = ini_doc.GetBool("general", "log_bench", true);
    b_cfg.auto_exit_hours = static_cast<uint32_t>(ini_doc.GetInt("general", "auto_exit_hours", 0));
    b_cfg.dll_dir         = g_dll_dir;
    b_cfg.on_first_tick   = &ReclaimStartupVfsOnFirstTick;
    const bool bench_ok = sub_disabled("bench")
        ? false
        : hoi4_bench::InitHourlyBench(hoi4_base, b_cfg, hoi4_frame::NowMs());

    eng::patch::EndHookBatch();
    eng::patch::SealNearPool();

    const size_t n_conflicts = eng::patch::GetHookConflictCount();
    for (size_t ci = 0; ci < n_conflicts; ++ci) {
        eng::patch::HookConflict cf{};
        if (eng::patch::GetHookConflict(ci, &cf)) {
            char cmsg[320]{};
            _snprintf_s(cmsg, sizeof(cmsg), _TRUNCATE,
                        "[WARN] [HOOK-GUARD] Skipped overlapping hook '%s' (RVA 0x%llX, len %zu): overlaps active '%s' (RVA 0x%llX, len %zu)",
                        cf.rejected_name ? cf.rejected_name : "<unnamed>",
                        static_cast<unsigned long long>(cf.rejected_addr >= hoi4_base ? (cf.rejected_addr - hoi4_base) : cf.rejected_addr),
                        cf.rejected_len,
                        cf.existing_name ? cf.existing_name : "<unnamed>",
                        static_cast<unsigned long long>(cf.existing_addr >= hoi4_base ? (cf.existing_addr - hoi4_base) : cf.existing_addr),
                        cf.existing_len);
            LogLine(cmsg);
        }
    }
    if (ini_doc.HadBom()) {
        LogLine("[INI ] Stripped UTF-8/UTF-16 BOM from hoi4_perf_accel.ini automatically.");
    }
    char unk_keys[320]{};
    const size_t unk_n = ini_doc.FormatUnknownKeys(unk_keys, sizeof(unk_keys));
    if (unk_n > 0u) {
        char umsg[420]{};
        _snprintf_s(umsg, sizeof(umsg), _TRUNCATE,
                    "[WARN] [INI] %zu unrecognized key(s) in hoi4_perf_accel.ini: %s",
                    unk_n, unk_keys);
        LogLine(umsg);
    }

    const auto hst = eng::patch::GetHookStats();
    const auto sst = hoi4_startup::GetStartupAccelStats();
    const auto mst = hoi4_mp::GetMpAccelStats();
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[READY] %s v%s active: mimalloc=%d vfs=%d seq=%d ff=%d startup=%d(shd=%d shd_lk=%d tex=%d pfs=%d pref=%d/%d) save_spool=%d mp_accel=%d(hooks=%u win=%u) zng=%u tp=%d frame_gov=%d sim=%d bench=%d | struct_off=%u/%u | hooks(near5=%zu abs14=%zu patch=%zu wx_sealed=%d)",
                HOI4_PERF_PRODUCT_NAME, HOI4_PERF_VERSION_STR,
                slab_ok ? 1 : 0, vfs_ok ? 1 : 0, seq_ok ? 1 : 0, ff_ok ? 1 : 0, startup_ok ? 1 : 0,
                sst.shader_cache_active ? 1 : 0, sst.shader_lookup_hooked ? 1 : 0, sst.tex_neg_hooked ? 1 : 0,
                sst.physfs_buf_hooked ? 1 : 0,
                sst.prefetch_armed ? 1 : 0, sst.prefetch_learning ? 1 : 0,
                save_ok ? 1 : 0,
                mp_ok ? 1 : 0, mst.hooks_installed, mst.configured_max_window,
                zng_hooks,
                tp_ok ? 1 : 0, fg_ok ? 1 : 0, sim_ok ? 1 : 0, bench_ok ? 1 : 0,
                s.struct_offsets_resolved, 6u,
                hst.inline_near5_hooks, hst.inline_abs14_hooks, hst.code_bytes_patches, hst.pool_is_wx_sealed ? 1 : 0);
    LogLine(msg);
    {
        wchar_t health_path[4096]{};
        _snwprintf_s(health_path, 4096, _TRUNCATE, L"%shealth.json", wdir);
        eng::diag::HealthReport hr{};
        hr.game                       = "hoi4";
        hr.plugin_version             = HOI4_PERF_VERSION_STR;
        hr.init_mode                  = outside_loader_lock ? "deferred_mt" : "dllmain_sync";
        hr.host_pe_summary            = g_pe_summary;
        hr.pe_timestamp               = pe_id.timestamp;
        hr.pe_size_of_image           = pe_id.size_of_image;
        hr.parallel_sig_solve         = outside_loader_lock;
        hr.sig_from_cache             = s.from_disk_cache;
        hr.sig_solve_ms               = s.solve_ms;
        hr.body_contracts_checked     = s.body_contracts_checked;
        hr.body_contracts_slept       = s.body_contracts_slept;
        hr.body_contracts_slept_names = s.body_contract_slept_names;
        hr.hooks_near5                = hst.inline_near5_hooks;
        hr.hooks_abs14                = hst.inline_abs14_hooks;
        hr.hooks_patches              = hst.code_bytes_patches;
        hr.hooks_wx_sealed            = hst.pool_is_wx_sealed;
        hr.hook_conflicts             = eng::patch::GetHookConflictCount();
        hr.foreign_modules            = eng::compat::GetDetectedForeignModsSummary();
        hr.ini_had_bom                = ini_doc.HadBom();
        hr.ini_unknown_key_count      = unk_n;
        hr.ini_unknown_keys           = unk_keys;
        hr.crash_dump_armed           = crash_dump_armed;
        hr.slab_active                = slab_ok;
        eng::diag::WriteHealthReportJson(health_path, hr);
    }
    eng::log::FlushAll();
}

void DeferredInitEntry(void* ctx) {
    const bool outside_loader_lock = !g_in_dllmain_attach.load(std::memory_order_acquire);
    InitPlugin(reinterpret_cast<HMODULE>(ctx), outside_loader_lock);
}

void ShutdownPlugin(bool process_terminating) {
    eng::startup::CancelDeferredStartup();
    if (!g_initialized) return;
    eng::diag::UninstallCrashDumpHandler(process_terminating);
    if (process_terminating) {
        eng::log::NotifyProcessTerminating();
    }
    hoi4_save::ShutdownSaveAccel(process_terminating);
    hoi4_mp::ShutdownMpAccel();
    hoi4_bench::WriteSummaryReport(g_dll_dir, g_pe_summary);
    eng::log::FlushAll();
    hoi4_startup::ShutdownStartupAccel(process_terminating);
    if (!process_terminating) {
        eng::patch::UninstallAllHooks();
        ckit::vfs::DetachStartupFileAttrCacheIat();
        ckit::vfs::DetachStartupSeqReadHintIat();
        ckit::vfs::DetachStartupFindFirstAccelIat();
        delete g_startup_vfs_cache;
        g_startup_vfs_cache = nullptr;
        ckit::jit::ShutdownJit(false);
        hoi4_accel::ShutdownKswiJit(false);
        eng::slab::ShutdownSlabAllocator();
    }
    eng::compat::ShutdownCompatShield(process_terminating);
    eng::log::ShutdownAsyncLogger(process_terminating);
}

}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        wchar_t host_w[MAX_PATH]{};
        GetModuleFileNameW(nullptr, host_w, MAX_PATH);
        const wchar_t* exe_w = wcsrchr(host_w, L'\\');
        exe_w = exe_w ? (exe_w + 1) : host_w;
        if (_wcsicmp(exe_w, L"hoi4.exe") == 0) {
            g_in_dllmain_attach.store(true, std::memory_order_release);
            const bool scheduled = eng::startup::ScheduleDeferredStartup(&DeferredInitEntry, hinstDLL);
            g_in_dllmain_attach.store(false, std::memory_order_release);
            if (!scheduled) {
                InitPlugin(hinstDLL, false);
            }
        }
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        ShutdownPlugin(lpvReserved != nullptr);
    }
    return TRUE;
}
