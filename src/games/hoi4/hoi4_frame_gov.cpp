#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "hoi4_frame_gov.h"
#include "hoi4_sigs.h"
#include "frame_governor_core.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include <atomic>
#include <cstdio>
#include <cstring>

namespace hoi4_frame {

namespace {

FrameGovConfig          g_cfg{};
ckit::frame::GovernorCore g_gov{};

using FnIdlerRender         = void(__fastcall*)(void* idler);
using FnGMapUpdate          = void(__fastcall*)(void* gmap, void* camera, float dt, void* idler, uint8_t flag);
using FnEntityAnimUpdate    = void(__fastcall*)(void* gmap, float dt);
using FnSwapChainPresent    = uint8_t(__fastcall*)(void* d3d_dev);
using FnScriptedWinMgrUpd   = void(__fastcall*)(void* mgr);

FnIdlerRender       g_orig_render               = nullptr;
FnGMapUpdate        g_orig_gmap_update          = nullptr;
FnEntityAnimUpdate  g_orig_anim_update          = nullptr;
FnSwapChainPresent  g_orig_present              = nullptr;
FnScriptedWinMgrUpd g_orig_scripted_win_mgr_upd = nullptr;

constexpr double kScriptedGuiMaxStaleMs = 100.0;
constexpr double kSguiToGmapLatchMs     = 50.0;
constexpr double kGmapToAnimLatchMs     = 100.0;
constexpr double kGmapToRenderLatchMs   = 150.0;

uint32_t g_off_present_vsync = 0;

std::atomic<bool>     g_seen_first_tick{false};
std::atomic<bool>     g_speed5_active{false};
std::atomic<uint64_t> g_last_render_bits{0};
std::atomic<uint64_t> g_last_mp_xfer_tick_ms{0};

double g_prev_tick_start_ms     = 0.0;
double g_prev_tick_end_ms       = 0.0;
double g_ema_period_ms          = 300.0;
int    g_fast_streak            = 0;
bool   g_skip_render_this_frame = false;
double g_skip_render_stamp_ms   = 0.0;
bool   g_skip_was_bg            = false;
bool   g_sgui_decision_valid    = false;
double g_sgui_decision_ms       = 0.0;
bool   g_sgui_skip_frame        = false;
bool   g_sgui_skip_was_bg       = false;
double g_last_sgui_update_ms    = 0.0;
float  g_accum_gmap_dt          = 0.0f;
float  g_accum_anim_dt          = 0.0f;

alignas(64) std::atomic<uint64_t> g_render_calls{0};
alignas(64) std::atomic<uint64_t> g_render_skipped_fg{0};
alignas(64) std::atomic<uint64_t> g_render_skipped_bg{0};
alignas(64) std::atomic<uint64_t> g_gmap_calls{0};
alignas(64) std::atomic<uint64_t> g_gmap_skipped{0};
alignas(64) std::atomic<uint64_t> g_anim_skipped{0};
alignas(64) std::atomic<uint64_t> g_present_calls{0};
alignas(64) std::atomic<uint64_t> g_present_vsync_skipped{0};
alignas(64) std::atomic<uint64_t> g_scripted_gui_calls{0};
alignas(64) std::atomic<uint64_t> g_scripted_gui_skipped{0};

bool g_render_hooked       = false;
bool g_gmap_hooked         = false;
bool g_anim_hooked         = false;
bool g_present_hooked      = false;
bool g_scripted_gui_hooked = false;

uint64_t DblToBits(double d) noexcept {
    uint64_t u = 0;
    std::memcpy(&u, &d, sizeof(u));
    return u;
}

double BitsToDbl(uint64_t u) noexcept {
    double d = 0.0;
    std::memcpy(&d, &u, sizeof(d));
    return d;
}

inline bool ShouldSkipVisualFrame(double now_ms, bool& out_is_bg) noexcept {
    out_is_bg = false;
    if (!g_seen_first_tick.load(std::memory_order_relaxed) ||
        IsMpTransferRecentlyActive() ||
        !g_gov.IsSimRecentlyActive(now_ms, 900.0)) {
        return false;
    }
    const bool is_fg = g_gov.IsProcessForeground(true);
    if (!is_fg) {
        const double last_r = BitsToDbl(g_last_render_bits.load(std::memory_order_relaxed));
        const double dt = now_ms - last_r;
        if (last_r > 0.0 && dt >= 0.0 && dt < g_cfg.bg_render_interval_ms) {
            out_is_bg = true;
            return true;
        }
        return false;
    }
    if (g_cfg.fg_speed5_decouple && g_speed5_active.load(std::memory_order_relaxed)) {
        return g_gov.ShouldSkipForegroundVisuals(now_ms);
    }
    return false;
}

void __fastcall DetourScriptedWindowMgrUpdate(void* mgr) {
    g_scripted_gui_calls.fetch_add(1, std::memory_order_relaxed);
    const double now_ms = g_gov.NowMs();
    bool is_bg = false;
    const bool want_skip_visual = ShouldSkipVisualFrame(now_ms, is_bg);

    g_sgui_decision_valid = true;
    g_sgui_decision_ms    = now_ms;
    g_sgui_skip_frame     = want_skip_visual;
    g_sgui_skip_was_bg    = is_bg;

    const bool within_stale_cap =
        (g_last_sgui_update_ms > 0.0) &&
        (now_ms >= g_last_sgui_update_ms) &&
        ((now_ms - g_last_sgui_update_ms) < kScriptedGuiMaxStaleMs);

    if (want_skip_visual && within_stale_cap) {
        g_scripted_gui_skipped.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    g_orig_scripted_win_mgr_upd(mgr);
    g_last_sgui_update_ms = now_ms;
}

void __fastcall DetourGraphicalMapUpdate(void* gmap, void* camera, float dt, void* idler, uint8_t flag) {
    g_gmap_calls.fetch_add(1, std::memory_order_relaxed);
    const double now_ms = g_gov.NowMs();
    bool is_bg = false;
    bool skip = false;
    if (g_sgui_decision_valid) {
        g_sgui_decision_valid = false;
        const double latch_age = now_ms - g_sgui_decision_ms;
        if (latch_age >= 0.0 && latch_age < kSguiToGmapLatchMs) {
            is_bg = g_sgui_skip_was_bg;
            skip  = g_sgui_skip_frame && !IsMpTransferRecentlyActive();
        } else {
            skip = ShouldSkipVisualFrame(now_ms, is_bg);
        }
    } else {
        skip = ShouldSkipVisualFrame(now_ms, is_bg);
    }

    if (skip) {
        g_accum_gmap_dt += dt;
        if (g_accum_gmap_dt > 0.1f) g_accum_gmap_dt = 0.1f;
        g_skip_render_this_frame = (g_render_hooked || g_anim_hooked);
        g_skip_render_stamp_ms   = now_ms;
        g_skip_was_bg            = is_bg;
        g_gmap_skipped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_skip_render_this_frame = false;
    const float use_dt = dt + g_accum_gmap_dt;
    g_accum_gmap_dt = 0.0f;
    g_orig_gmap_update(gmap, camera, use_dt, idler, flag);
}

void __fastcall DetourEntityAnimUpdate(void* gmap, float dt) {
    if (g_gmap_hooked && g_skip_render_this_frame) {
        const double now_ms = g_gov.NowMs();
        const double age = now_ms - g_skip_render_stamp_ms;
        if (age >= 0.0 && age < kGmapToAnimLatchMs) {
            if (!g_render_hooked) {
                g_skip_render_this_frame = false;
            }
            g_accum_anim_dt += dt;
            if (g_accum_anim_dt > 0.1f) g_accum_anim_dt = 0.1f;
            g_anim_skipped.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        g_skip_render_this_frame = false;
    }
    const float use_dt = dt + g_accum_anim_dt;
    g_accum_anim_dt = 0.0f;
    g_orig_anim_update(gmap, use_dt);
}

void __fastcall DetourInGameIdlerRender(void* idler) {
    g_render_calls.fetch_add(1, std::memory_order_relaxed);

    if (g_gmap_hooked && g_skip_render_this_frame) {
        g_skip_render_this_frame = false;
        const double now_ms = g_gov.NowMs();
        const double age = now_ms - g_skip_render_stamp_ms;
        if (age >= 0.0 && age < kGmapToRenderLatchMs) {
            if (g_skip_was_bg) g_render_skipped_bg.fetch_add(1, std::memory_order_relaxed);
            else               g_render_skipped_fg.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }

    if (!g_gmap_hooked) {
        const double now_ms = g_gov.NowMs();
        bool is_bg = false;
        if (ShouldSkipVisualFrame(now_ms, is_bg)) {
            if (is_bg) g_render_skipped_bg.fetch_add(1, std::memory_order_relaxed);
            else       g_render_skipped_fg.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }

    g_orig_render(idler);
    const double done_ms = g_gov.NowMs();
    g_last_render_bits.store(DblToBits(done_ms), std::memory_order_relaxed);
    g_gov.NotifyRenderCompletedAt(done_ms);
}

struct VsyncRestoreGuard {
    uint8_t* ptr;
    uint8_t  orig;
    VsyncRestoreGuard(uint8_t* p, uint8_t o) noexcept : ptr(p), orig(o) {}
    ~VsyncRestoreGuard() noexcept { *ptr = orig; }
    VsyncRestoreGuard(const VsyncRestoreGuard&) = delete;
    VsyncRestoreGuard& operator=(const VsyncRestoreGuard&) = delete;
};

uint8_t __fastcall DetourSwapChainPresent(void* d3d_dev) {
    g_present_calls.fetch_add(1, std::memory_order_relaxed);

    bool skip_vsync = false;
    if (d3d_dev && g_off_present_vsync != 0) {
        if (IsMpTransferRecentlyActive()) {
            skip_vsync = true;
        } else if (g_cfg.startup_skip_vsync && !g_seen_first_tick.load(std::memory_order_relaxed)) {
            skip_vsync = true;
        } else if (g_cfg.fg_speed5_decouple &&
                   g_speed5_active.load(std::memory_order_relaxed)) {
            const double now_ms = g_gov.NowMs();
            if (g_gov.IsSimRecentlyActive(now_ms, 900.0)) {
                skip_vsync = true;
            }
        }
    }

    if (skip_vsync) {
        auto* vsync_byte = reinterpret_cast<uint8_t*>(d3d_dev) + g_off_present_vsync;
        const uint8_t orig = *vsync_byte;
        if (orig != 0) {
            *vsync_byte = 0;
            VsyncRestoreGuard guard{ vsync_byte, orig };
            const uint8_t ret = g_orig_present(d3d_dev);
            g_present_vsync_skipped.fetch_add(1, std::memory_order_relaxed);
            return ret;
        }
    }
    return g_orig_present(d3d_dev);
}

}

bool InitFrameGovernor(uintptr_t host_base, const FrameGovConfig& cfg) {
    g_cfg = cfg;

    ckit::frame::GovernorPolicy pol{};
    pol.unthrottle_background = true;
    pol.speed5_governor       = cfg.fg_speed5_decouple;
    pol.fg_speed5_decouple    = cfg.fg_speed5_decouple;
    pol.fg_speed5_render_ms   = cfg.fg_speed5_render_ms;
    pol.bg_render_interval_ms = cfg.bg_render_interval_ms;
    pol.fg_idle_grace_ms      = cfg.fg_idle_grace_ms;
    pol.idle_input_grace_ms   = cfg.fg_idle_grace_ms;
    g_gov.Init(pol);

    if (!cfg.fg_speed5_decouple && cfg.bg_render_interval_ms <= 0.0 && !cfg.startup_skip_vsync) {
        return false;
    }

    const auto& s = hoi4_sigs::g_sigs;
    bool any = false;

    if (s.rva_ingame_idler_rndr && s.near_ingame_idler_rndr >= 5) {
        const uintptr_t addr = host_base + s.rva_ingame_idler_rndr;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_CInGameIdler_Render",
                                          addr,
                                          s.near_ingame_idler_rndr,
                                          abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourInGameIdlerRender),
                                          &orig)) {
            g_orig_render = reinterpret_cast<FnIdlerRender>(orig);
            g_render_hooked = true;
            any = true;
        }
    }

    if (s.rva_scripted_win_mgr_upd && s.near_scripted_win_mgr_upd >= 5) {
        const uintptr_t addr = host_base + s.rva_scripted_win_mgr_upd;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_CScriptedWindowMgr_Update",
                                          addr,
                                          s.near_scripted_win_mgr_upd,
                                          abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourScriptedWindowMgrUpdate),
                                          &orig)) {
            g_orig_scripted_win_mgr_upd = reinterpret_cast<FnScriptedWinMgrUpd>(orig);
            g_scripted_gui_hooked = true;
            any = true;
        }
    }

    if (s.rva_gmap_update && s.near_gmap_update >= 5) {
        const uintptr_t addr = host_base + s.rva_gmap_update;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_CGraphicalMap_Update",
                                          addr,
                                          s.near_gmap_update,
                                          abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourGraphicalMapUpdate),
                                          &orig)) {
            g_orig_gmap_update = reinterpret_cast<FnGMapUpdate>(orig);
            g_gmap_hooked = true;
            any = true;
        }
    }

    if (s.rva_entity_anim_update && s.near_entity_anim_update >= 5) {
        const uintptr_t addr = host_base + s.rva_entity_anim_update;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_CEntityAnim_Update",
                                          addr,
                                          s.near_entity_anim_update,
                                          abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourEntityAnimUpdate),
                                          &orig)) {
            g_orig_anim_update = reinterpret_cast<FnEntityAnimUpdate>(orig);
            g_anim_hooked = true;
            any = true;
        }
    }

    if ((cfg.startup_skip_vsync || cfg.fg_speed5_decouple) &&
        s.rva_swapchain_present && s.near_swapchain_present >= 5 && s.off_present_vsync != 0) {
        g_off_present_vsync = s.off_present_vsync;
        const uintptr_t addr = host_base + s.rva_swapchain_present;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_SwapChain_Present",
                                          addr,
                                          s.near_swapchain_present,
                                          abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourSwapChainPresent),
                                          &orig)) {
            g_orig_present = reinterpret_cast<FnSwapChainPresent>(orig);
            g_present_hooked = true;
            any = true;
        }
    }

    return any;
}

void NotifyHourlyTick(double start_ms, double end_ms) noexcept {
    g_seen_first_tick.store(true, std::memory_order_relaxed);
    g_gov.NotifySimActiveAt(end_ms);

    if (g_prev_tick_start_ms > 0.0) {
        const double period_ms = start_ms - g_prev_tick_start_ms;
        if (period_ms <= 0.0) {
            return;
        }
        const double work_ms = end_ms - start_ms;
        const double gap_ms  = start_ms - g_prev_tick_end_ms;
        if (period_ms >= 2500.0 && gap_ms > 200.0) {
            g_ema_period_ms = 300.0;
            g_fast_streak   = 0;
            g_speed5_active.store(false, std::memory_order_relaxed);
        } else {
            const double clamped_period = (period_ms < 2500.0) ? period_ms : 2500.0;
            g_ema_period_ms = g_ema_period_ms * 0.75 + clamped_period * 0.25;

            const bool fast_now =
                (g_ema_period_ms < 170.0) ||
                (work_ms >= 45.0 && gap_ms <= 35.0) ||
                (work_ms >= 500.0 && gap_ms <= 200.0);
            if (fast_now) {
                if (g_fast_streak < 8) ++g_fast_streak;
            } else {
                g_fast_streak = 0;
            }
            g_speed5_active.store(g_fast_streak >= 3, std::memory_order_relaxed);
        }
    }

    g_prev_tick_start_ms = start_ms;
    g_prev_tick_end_ms   = end_ms;
}

void NotifyMpTransferActive() noexcept {
    g_last_mp_xfer_tick_ms.store(GetTickCount64(), std::memory_order_relaxed);
}

bool IsMpTransferRecentlyActive() noexcept {
    const uint64_t last = g_last_mp_xfer_tick_ms.load(std::memory_order_relaxed);
    if (last == 0ULL) return false;
    return (GetTickCount64() - last) <= 3000ULL;
}

double NowMs() noexcept {
    return g_gov.NowMs();
}

FrameGovStats GetFrameGovStats() {
    FrameGovStats st{};
    st.render_calls          = g_render_calls.load(std::memory_order_relaxed);
    st.render_skipped_fg     = g_render_skipped_fg.load(std::memory_order_relaxed);
    st.render_skipped_bg     = g_render_skipped_bg.load(std::memory_order_relaxed);
    st.gmap_calls            = g_gmap_calls.load(std::memory_order_relaxed);
    st.gmap_skipped          = g_gmap_skipped.load(std::memory_order_relaxed);
    st.anim_skipped          = g_anim_skipped.load(std::memory_order_relaxed);
    st.present_calls         = g_present_calls.load(std::memory_order_relaxed);
    st.present_vsync_skipped = g_present_vsync_skipped.load(std::memory_order_relaxed);
    st.render_hooked         = g_render_hooked;
    st.gmap_hooked           = g_gmap_hooked;
    st.anim_hooked           = g_anim_hooked;
    st.present_hooked        = g_present_hooked;
    st.scripted_gui_calls    = g_scripted_gui_calls.load(std::memory_order_relaxed);
    st.scripted_gui_skipped  = g_scripted_gui_skipped.load(std::memory_order_relaxed);
    st.scripted_gui_hooked   = g_scripted_gui_hooked;
    return st;
}

bool RunFrameGovernorUnitTests() {
    // Save/restore global state
    const FrameGovConfig saved_cfg       = g_cfg;
    const auto saved_orig_present        = g_orig_present;
    const auto saved_orig_gmap           = g_orig_gmap_update;
    const auto saved_orig_anim           = g_orig_anim_update;
    const auto saved_orig_render         = g_orig_render;
    const uint32_t saved_off_vsync       = g_off_present_vsync;
    const bool saved_seen_first          = g_seen_first_tick.load(std::memory_order_relaxed);
    const bool saved_speed5              = g_speed5_active.load(std::memory_order_relaxed);
    const uint64_t saved_last_render     = g_last_render_bits.load(std::memory_order_relaxed);
    const uint64_t saved_mp_xfer         = g_last_mp_xfer_tick_ms.load(std::memory_order_relaxed);
    const double saved_prev_start        = g_prev_tick_start_ms;
    const double saved_prev_end          = g_prev_tick_end_ms;
    const double saved_ema               = g_ema_period_ms;
    const int    saved_streak            = g_fast_streak;
    const bool   saved_skip_render       = g_skip_render_this_frame;
    const double saved_skip_stamp        = g_skip_render_stamp_ms;
    const bool   saved_skip_was_bg       = g_skip_was_bg;
    const bool   saved_sgui_valid        = g_sgui_decision_valid;
    const double saved_sgui_ms           = g_sgui_decision_ms;
    const bool   saved_sgui_skip         = g_sgui_skip_frame;
    const bool   saved_sgui_bg           = g_sgui_skip_was_bg;
    const float  saved_accum_gmap        = g_accum_gmap_dt;
    const float  saved_accum_anim        = g_accum_anim_dt;
    const bool   saved_gmap_hooked       = g_gmap_hooked;
    const bool   saved_anim_hooked       = g_anim_hooked;
    const bool   saved_render_hooked     = g_render_hooked;
    const uint64_t saved_gmap_calls      = g_gmap_calls.load(std::memory_order_relaxed);
    const uint64_t saved_gmap_skipped    = g_gmap_skipped.load(std::memory_order_relaxed);
    const uint64_t saved_anim_skipped    = g_anim_skipped.load(std::memory_order_relaxed);
    const uint64_t saved_render_calls    = g_render_calls.load(std::memory_order_relaxed);
    const uint64_t saved_render_skip_fg  = g_render_skipped_fg.load(std::memory_order_relaxed);
    const uint64_t saved_render_skip_bg  = g_render_skipped_bg.load(std::memory_order_relaxed);

    auto restore = [&]() noexcept {
        g_cfg = saved_cfg;
        g_orig_present = saved_orig_present;
        g_orig_gmap_update = saved_orig_gmap;
        g_orig_anim_update = saved_orig_anim;
        g_orig_render = saved_orig_render;
        g_off_present_vsync = saved_off_vsync;
        g_seen_first_tick.store(saved_seen_first, std::memory_order_relaxed);
        g_speed5_active.store(saved_speed5, std::memory_order_relaxed);
        g_last_render_bits.store(saved_last_render, std::memory_order_relaxed);
        g_last_mp_xfer_tick_ms.store(saved_mp_xfer, std::memory_order_relaxed);
        g_prev_tick_start_ms     = saved_prev_start;
        g_prev_tick_end_ms       = saved_prev_end;
        g_ema_period_ms          = saved_ema;
        g_fast_streak            = saved_streak;
        g_skip_render_this_frame = saved_skip_render;
        g_skip_render_stamp_ms   = saved_skip_stamp;
        g_skip_was_bg            = saved_skip_was_bg;
        g_sgui_decision_valid    = saved_sgui_valid;
        g_sgui_decision_ms       = saved_sgui_ms;
        g_sgui_skip_frame        = saved_sgui_skip;
        g_sgui_skip_was_bg       = saved_sgui_bg;
        g_accum_gmap_dt          = saved_accum_gmap;
        g_accum_anim_dt          = saved_accum_anim;
        g_gmap_hooked            = saved_gmap_hooked;
        g_anim_hooked            = saved_anim_hooked;
        g_render_hooked          = saved_render_hooked;
        g_gmap_calls.store(saved_gmap_calls, std::memory_order_relaxed);
        g_gmap_skipped.store(saved_gmap_skipped, std::memory_order_relaxed);
        g_anim_skipped.store(saved_anim_skipped, std::memory_order_relaxed);
        g_render_calls.store(saved_render_calls, std::memory_order_relaxed);
        g_render_skipped_fg.store(saved_render_skip_fg, std::memory_order_relaxed);
        g_render_skipped_bg.store(saved_render_skip_bg, std::memory_order_relaxed);
    };

    // 1. E-BUG-07: NotifyHourlyTick activates Speed-5 on fast ticks, ignores <= 0 delta,
    //    clears Speed-5 + decays EMA on Speed-1/pause (period_ms >= 2500.0 && gap_ms > 200.0),
    //    and preserves Speed-5 on CPU-bound slow hosts (period_ms >= 2500.0 && gap_ms <= 200.0).
    g_prev_tick_start_ms = 0.0;
    g_prev_tick_end_ms   = 0.0;
    g_ema_period_ms      = 300.0;
    g_fast_streak        = 0;
    g_speed5_active.store(false, std::memory_order_relaxed);
    g_last_mp_xfer_tick_ms.store(0ULL, std::memory_order_relaxed);

    double t = 1000.0;
    for (int i = 0; i < 8; ++i) {
        NotifyHourlyTick(t, t + 10.0);
        t += 40.0;
    }
    if (!g_speed5_active.load(std::memory_order_relaxed)) {
        printf("[FAIL] FrameGov E-BUG-07: expected Speed-5 active after fast ticks\n");
        restore();
        return false;
    }

    // Duplicate/non-positive period must NOT corrupt streak or prev_start
    const double prev_ema_before = g_ema_period_ms;
    const int prev_streak_before = g_fast_streak;
    NotifyHourlyTick(t - 40.0, t - 35.0);
    if (g_ema_period_ms != prev_ema_before || g_fast_streak != prev_streak_before) {
        printf("[FAIL] FrameGov E-BUG-07: non-positive period mutated streak/EMA\n");
        restore();
        return false;
    }

    // Speed-1 / pause tick (period_ms >= 2500.0 && gap_ms > 200.0) must deactivate Speed-5 and reset EMA
    NotifyHourlyTick(t + 3000.0, t + 3010.0);
    if (g_speed5_active.load(std::memory_order_relaxed) || g_fast_streak != 0 || g_ema_period_ms < 250.0) {
        printf("[FAIL] FrameGov E-BUG-07: Speed-5 stayed latched on period >= 2500ms (active=%d streak=%d ema=%.1f)\n",
               g_speed5_active.load() ? 1 : 0, g_fast_streak, g_ema_period_ms);
        restore();
        return false;
    }

    // Slow-CPU / late-game Speed-5 (work_ms=3000ms, gap_ms=20ms -> period_ms=3020ms >= 2500ms) must activate Speed-5
    double ts = 20000.0;
    for (int i = 0; i < 5; ++i) {
        NotifyHourlyTick(ts, ts + 3000.0);
        ts += 3020.0;
    }
    if (!g_speed5_active.load(std::memory_order_relaxed)) {
        printf("[FAIL] FrameGov slow-CPU Speed-5 failed to activate when work=3000ms gap=20ms (streak=%d)\n",
               g_fast_streak);
        restore();
        return false;
    }

    // 2. E-BUG-09: startup_skip_vsync=true + fg_speed5_decouple=false must NOT strip VSync during Speed-5;
    //    and RAII guard must restore *vsync_byte even if g_orig_present throws.
    ckit::frame::GovernorPolicy pol{};
    pol.fg_speed5_decouple    = false;
    pol.bg_render_interval_ms = 350.0;
    g_gov.Init(pol);
    g_cfg.startup_skip_vsync  = true;
    g_cfg.fg_speed5_decouple  = false;
    g_off_present_vsync       = 0x10u;
    g_seen_first_tick.store(true, std::memory_order_relaxed);
    g_speed5_active.store(true, std::memory_order_relaxed);
    g_gov.NotifySimActiveAt(g_gov.NowMs());

    alignas(16) uint8_t fake_dev[0x40]{};
    fake_dev[0x10] = 1u;
    static uint8_t s_seen_vsync_val = 0xFFu;
    g_orig_present = +[](void* dev) noexcept -> uint8_t {
        s_seen_vsync_val = reinterpret_cast<uint8_t*>(dev)[0x10];
        return 1u;
    };
    (void)DetourSwapChainPresent(fake_dev);
    if (s_seen_vsync_val != 1u || fake_dev[0x10] != 1u) {
        printf("[FAIL] FrameGov E-BUG-09: stripped VSync when fg_speed5_decouple=0 (seen=%u after=%u)\n",
               s_seen_vsync_val, fake_dev[0x10]);
        restore();
        return false;
    }

    // Now enable fg_speed5_decouple=true and throw inside g_orig_present -> *vsync_byte must be restored!
    g_cfg.fg_speed5_decouple = true;
    g_orig_present = +[](void* dev) -> uint8_t {
        s_seen_vsync_val = reinterpret_cast<uint8_t*>(dev)[0x10];
        throw 42;
    };
    bool caught = false;
    try {
        (void)DetourSwapChainPresent(fake_dev);
    } catch (int) {
        caught = true;
    }
    if (!caught || s_seen_vsync_val != 0u || fake_dev[0x10] != 1u) {
        printf("[FAIL] FrameGov E-BUG-09: RAII VSync restore failed on exception (caught=%d seen=%u after=%u)\n",
               caught ? 1 : 0, s_seen_vsync_val, fake_dev[0x10]);
        restore();
        return false;
    }

    // 3. E-BUG-21: background check must not skip when now_ms < last_r (negative dt)
    g_last_render_bits.store(DblToBits(5000.0), std::memory_order_relaxed);
    g_gov.NotifySimActiveAt(4900.0);
    g_cfg.bg_render_interval_ms = 350.0;
    g_cfg.fg_speed5_decouple    = false;
    bool is_bg = false;
    if (ShouldSkipVisualFrame(4900.0, is_bg) && is_bg) {
        printf("[FAIL] FrameGov E-BUG-21: skipped background frame when now_ms < last_r\n");
        restore();
        return false;
    }

    // 4. Lockstep GMap/Anim/Render skip across slow-CPU mid-frame gaps (>8ms)
    {
        static uint32_t s_orig_gmap_called = 0u;
        static uint32_t s_orig_anim_called = 0u;
        static uint32_t s_orig_rndr_called = 0u;
        s_orig_gmap_called = 0u;
        s_orig_anim_called = 0u;
        s_orig_rndr_called = 0u;
        g_orig_gmap_update = +[](void*, void*, float, void*, uint8_t) noexcept { ++s_orig_gmap_called; };
        g_orig_anim_update = +[](void*, float) noexcept { ++s_orig_anim_called; };
        g_orig_render      = +[](void*) noexcept { ++s_orig_rndr_called; };
        g_gmap_hooked      = true;
        g_anim_hooked      = true;
        g_render_hooked    = true;
        g_last_mp_xfer_tick_ms.store(0ULL, std::memory_order_relaxed);
        const double now = g_gov.NowMs();
        g_sgui_decision_valid = true;
        g_sgui_decision_ms    = now - 20.0;
        g_sgui_skip_frame     = true;
        g_sgui_skip_was_bg    = false;
        g_skip_render_this_frame = false;
        DetourGraphicalMapUpdate(nullptr, nullptr, 0.016f, nullptr, 0u);
        g_skip_render_stamp_ms = g_gov.NowMs() - 25.0;
        DetourEntityAnimUpdate(nullptr, 0.016f);
        g_skip_render_stamp_ms = g_gov.NowMs() - 35.0;
        DetourInGameIdlerRender(nullptr);
        if (s_orig_gmap_called != 0u || s_orig_anim_called != 0u || s_orig_rndr_called != 0u ||
            g_skip_render_this_frame) {
            printf("[FAIL] FrameGov lockstep skip broke across slow-CPU frame gap (gmap=%u anim=%u rndr=%u flag=%d)\n",
                   s_orig_gmap_called, s_orig_anim_called, s_orig_rndr_called, g_skip_render_this_frame ? 1 : 0);
            restore();
            return false;
        }
    }

    restore();
    printf("[PASS] FrameGovernor unit tests (E-BUG-07 Speed-1/pause decay + slow-CPU Speed-5, E-BUG-09 VSync gating & RAII restore, E-BUG-21 monotonic guard, lockstep skip)\n");
    return true;
}

}
