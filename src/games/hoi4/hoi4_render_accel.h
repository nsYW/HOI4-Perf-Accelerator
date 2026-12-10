#pragma once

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

void InstallRenderAccelHooks(uintptr_t base,
                             const hoi4_sigs::ResolvedSigs& sigs,
                             uint32_t& hooks_installed,
                             uint32_t& hooks_failed) noexcept;

void OnRenderAccelSessionReset() noexcept;

void GetRenderAccelStats(RenderAccelStats& out) noexcept;

bool RunRenderAccelUnitTests() noexcept;

} // namespace hoi4_accel
