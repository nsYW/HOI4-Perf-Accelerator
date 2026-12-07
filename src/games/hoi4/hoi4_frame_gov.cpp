#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "hoi4_frame_gov.h"
#include "hoi4_sigs.h"
#include "frame_governor_core.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include <atomic>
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

uint32_t g_off_present_vsync = 0;

std::atomic<bool>     g_seen_first_tick{false};
std::atomic<bool>     g_speed5_active{false};
std::atomic<uint64_t> g_last_render_bits{0};
std::atomic<uint64_t> g_last_mp_xfer_tick_ms{0};

// Tick cadence tracking & per-frame ScriptedGUI/GMap/Anim/Render lockstep sync (main thread only)
double g_prev_tick_start_ms     = 0.0;
double g_prev_tick_end_ms       = 0.0;
double g_ema_period_ms          = 300.0;
int    g_fast_streak            = 0;
bool   g_skip_render_this_frame = false;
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
        if (last_r > 0.0 && (now_ms - last_r) < g_cfg.bg_render_interval_ms) {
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

// CScriptedWindowManager::v[7] ("scripted_gui.window") — pure UI visibility/dirty evaluation.
// Executes inside CInGameIdler::v[4] BEFORE CGraphicalMap::Update, so this hook evaluates and
// latches the frame's skip decision for lockstep downstream stages. Skipping leaves [this+0x68]
// stale so the next unskipped frame automatically sets bDirty=1 with zero lost updates.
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

// CGraphicalMap::Update — runs map visual update + frustum cull worker dispatch.
// Synchronizing this with FrameGovernor ensures skipped Speed-5 frames skip scripted GUI,
// map visual update, entity anim, and Render() in 1:1 lockstep while accumulating dt cleanly
// onto the next rendered frame (0ms wake on any mouse/key input).
void __fastcall DetourGraphicalMapUpdate(void* gmap, void* camera, float dt, void* idler, uint8_t flag) {
    g_gmap_calls.fetch_add(1, std::memory_order_relaxed);
    const double now_ms = g_gov.NowMs();
    bool is_bg = false;
    bool skip = false;
    if (g_sgui_decision_valid) {
        g_sgui_decision_valid = false;
        const double latch_age = now_ms - g_sgui_decision_ms;
        if (latch_age >= 0.0 && latch_age < 25.0) {
            is_bg = g_sgui_skip_was_bg;
            skip  = g_sgui_skip_frame && (is_bg || !g_gov.HasPendingUserInputMessage());
        } else {
            skip = ShouldSkipVisualFrame(now_ms, is_bg);
        }
    } else {
        skip = ShouldSkipVisualFrame(now_ms, is_bg);
    }

    if (skip) {
        g_accum_gmap_dt += dt;
        if (g_accum_gmap_dt > 0.1f) g_accum_gmap_dt = 0.1f;
        g_skip_render_this_frame = true;
        g_skip_was_bg            = is_bg;
        g_gmap_skipped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_skip_render_this_frame = false;
    const float use_dt = dt + g_accum_gmap_dt;
    g_accum_gmap_dt = 0.0f;
    g_orig_gmap_update(gmap, camera, use_dt, idler, flag);
}

// CEntityAnim::Update (0x002B6AC0) — drives 0x22F5370 (Main#2 1.81s, 3D attachment animation).
// Called by CInGameIdler::v[4] right after CGraphicalMap::Update; skipped in 1:1 lockstep on skipped frames!
void __fastcall DetourEntityAnimUpdate(void* gmap, float dt) {
    if (g_gmap_hooked && g_skip_render_this_frame) {
        g_accum_anim_dt += dt;
        if (g_accum_anim_dt > 0.1f) g_accum_anim_dt = 0.1f;
        g_anim_skipped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    const float use_dt = dt + g_accum_anim_dt;
    g_accum_anim_dt = 0.0f;
    g_orig_anim_update(gmap, use_dt);
}

void __fastcall DetourInGameIdlerRender(void* idler) {
    g_render_calls.fetch_add(1, std::memory_order_relaxed);

    if (g_gmap_hooked && g_skip_render_this_frame) {
        g_skip_render_this_frame = false;
        if (g_skip_was_bg) g_render_skipped_bg.fetch_add(1, std::memory_order_relaxed);
        else               g_render_skipped_fg.fetch_add(1, std::memory_order_relaxed);
        return;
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

uint8_t __fastcall DetourSwapChainPresent(void* d3d_dev) {
    g_present_calls.fetch_add(1, std::memory_order_relaxed);

    bool skip_vsync = false;
    if (d3d_dev && g_off_present_vsync != 0) {
        if (IsMpTransferRecentlyActive()) {
            // Uncap 60 Hz VSync during MP save transfer/hotjoin so CTransfer pumps chunks at full wire rate!
            skip_vsync = true;
        } else if (g_cfg.startup_skip_vsync && !g_seen_first_tick.load(std::memory_order_relaxed)) {
            skip_vsync = true;
        } else if ((g_cfg.startup_skip_vsync || g_cfg.fg_speed5_decouple) &&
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
            const uint8_t ret = g_orig_present(d3d_dev);
            *vsync_byte = orig;
            g_present_vsync_skipped.fetch_add(1, std::memory_order_relaxed);
            return ret;
        }
    }
    return g_orig_present(d3d_dev);
}

} // namespace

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
        const double work_ms   = end_ms - start_ms;
        const double gap_ms    = start_ms - g_prev_tick_end_ms;

        if (period_ms > 0.0 && period_ms < 2500.0) {
            g_ema_period_ms = g_ema_period_ms * 0.75 + period_ms * 0.25;
        }

        // Speed 4 is capped at ~200ms/hour (5 ticks/sec). Speed 5 is uncapped
        // either rolling period < 170ms/hr, OR late-game CPU-bound ticks with high duty cycle.
        const bool fast_now = (g_ema_period_ms < 170.0) || (work_ms >= 45.0 && gap_ms <= 35.0);
        if (fast_now) {
            if (g_fast_streak < 8) ++g_fast_streak;
        } else {
            g_fast_streak = 0;
        }
        g_speed5_active.store(g_fast_streak >= 3, std::memory_order_relaxed);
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

} // namespace hoi4_frame
