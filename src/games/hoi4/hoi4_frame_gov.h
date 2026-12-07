#pragma once
#include <cstdint>

namespace hoi4_frame {

struct FrameGovConfig {
    bool     fg_speed5_decouple    = true;
    double   fg_speed5_render_ms   = 16.0;
    uint32_t fg_idle_grace_ms      = 0u;
    double   bg_render_interval_ms = 350.0;
    bool     startup_skip_vsync    = true;
};

struct FrameGovStats {
    uint64_t render_calls          = 0;
    uint64_t render_skipped_fg     = 0;
    uint64_t render_skipped_bg     = 0;
    uint64_t gmap_calls            = 0;
    uint64_t gmap_skipped          = 0;
    uint64_t anim_skipped          = 0;
    uint64_t present_calls         = 0;
    uint64_t present_vsync_skipped = 0;
    bool     render_hooked         = false;
    bool     gmap_hooked           = false;
    bool     anim_hooked           = false;
    bool     present_hooked        = false;
    uint64_t scripted_gui_calls    = 0;
    uint64_t scripted_gui_skipped  = 0;
    bool     scripted_gui_hooked   = false;
};

bool InitFrameGovernor(uintptr_t host_base, const FrameGovConfig& cfg);

// Called by hoi4_bench on every CHourlyTick to track simulation liveness & Speed-5 cadence.
void NotifyHourlyTick(double start_ms, double end_ms) noexcept;

// Called by MP CSendChunk / CTransfer::ReceiveChunk hooks to unthrottle VSync during
// active multiplayer save transfers / hotjoins (100% vanilla-peer wire-compatible!).
void NotifyMpTransferActive() noexcept;

bool IsMpTransferRecentlyActive() noexcept;

double NowMs() noexcept;

FrameGovStats GetFrameGovStats();

} // namespace hoi4_frame
