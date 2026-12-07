#pragma once
// -----------------------------------------------------------------------------
// HOI4-Perf-Accelerator: 60 FPS Render, Decision UI & Localisation Acceleration
//
// 1. CGraphics::Render2dTree single-pass iterative pre-order DFS
// 2. Persistent epoch-invalidated Decision category alert bucket index
// 3. CLocalisation::FindByHash wait-free O(1) flat hash table
// 4. GatherOverlayGuiObjs 2-stage software-prefetched reverse scan
//
// Baseline x86-64 C++20 (SSE2-only, /fp:precise), bit-exact, zero heap leaks.
// -----------------------------------------------------------------------------

#include <cstdint>

namespace hoi4_sigs {
struct ResolvedSigs;
} // namespace hoi4_sigs

namespace hoi4_accel {

struct RenderAccelStats {
    uint32_t hooks_installed = 0;
    uint32_t hooks_failed    = 0;
    uint64_t render2d_calls      = 0;
    uint64_t render2d_leaf_skips = 0;
    uint64_t quadtree_calls      = 0;
    uint64_t quadtree_empty_skip = 0;
    uint64_t dec_cat_bucket_hits = 0;
    uint64_t overlay_gather_hits = 0;
    uint64_t loc_hash_hits       = 0;
};

// Installs the 60 FPS render, decision UI, localisation, and overlay hooks
// using validated RVAs and dynamically extracted callees/globals.
void InstallRenderAccelHooks(uintptr_t base,
                             const hoi4_sigs::ResolvedSigs& sigs,
                             uint32_t& hooks_installed,
                             uint32_t& hooks_failed) noexcept;

// Resets session-scoped caches on campaign load / session reset.
void OnRenderAccelSessionReset() noexcept;

// Aggregates lock-free per-thread telemetry counters into `out`.
void GetRenderAccelStats(RenderAccelStats& out) noexcept;

// Comprehensive offline bit-exact unit test suite covering all active paths.
bool RunRenderAccelUnitTests() noexcept;

} // namespace hoi4_accel
