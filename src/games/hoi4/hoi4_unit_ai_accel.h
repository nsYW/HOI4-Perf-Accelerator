#pragma once
// -----------------------------------------------------------------------------
// HOI4-Perf-Accelerator: Serial Simulation, AI Role Scorer, Scripted Diplomacy,
// Reinforcement, Attrition, Naval Spotting & Task-Force Composition Accelerators
//
// Baseline x86-64 (SSE2-only), thread-safe, 100% bit-exact, zero heap leaks.
// -----------------------------------------------------------------------------

#include <cstdint>

namespace hoi4_sigs {
struct ResolvedSigs;
} // namespace hoi4_sigs

namespace hoi4_accel {

struct UnitAiAccelStats {
    uint32_t hooks_installed = 0;
    uint32_t hooks_failed    = 0;
    uint64_t ai_role_cache_hits   = 0;
    uint64_t diplo_empty_skips    = 0;
    uint64_t reinf_fast_calls     = 0;
    uint64_t attrition_fast_calls = 0;
    uint64_t attrition_prng_skips = 0;
    uint64_t naval_spot_skips     = 0;
    uint64_t comp_zero_alloc_hits = 0;
    uint64_t tf_mod_weather_skips = 0;
    uint64_t army_loop_uaf_rescues = 0;
};

void InstallUnitAiAccelHooks(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs,
                             uint32_t& hooks_installed, uint32_t& hooks_failed) noexcept;
void OnUnitAiSessionReset() noexcept;
void GetUnitAiAccelStats(UnitAiAccelStats& out) noexcept;
bool RunUnitAiAccelUnitTests() noexcept;

} // namespace hoi4_accel
