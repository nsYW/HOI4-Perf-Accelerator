#pragma once

#include <cstdint>

namespace hoi4_sigs {
struct ResolvedSigs;
}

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

struct FindReinfTfHelperRvas {
    uint32_t arr_init_rva    = 0u;
    uint32_t get_comp_rva    = 0u;
    uint32_t fleet_dis_rva   = 0u;
    uint32_t fleet_tfs_rva   = 0u;
    uint32_t assert_rva      = 0u;
    uint32_t assert_call_rva = 0u;
    uint32_t auto_reinf_rva  = 0u;
    uint32_t get_orders_rva  = 0u;
    uint32_t overlap_rva     = 0u;
    uint32_t is_empty_rva    = 0u;
};

void InstallUnitAiAccelHooks(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs,
                             uint32_t& hooks_installed, uint32_t& hooks_failed) noexcept;
void OnUnitAiSessionReset() noexcept;
void GetUnitAiAccelStats(UnitAiAccelStats& out) noexcept;
bool VerifyAiRoleScorerOffsetsOffline(uintptr_t base,
                                      uint32_t fn_rva,
                                      uint32_t& out_dlc_flag_off,
                                      uint32_t& out_tmpl_flag_off) noexcept;
bool ExtractFindReinfTfHelpersOffline(uintptr_t base,
                                      uint32_t fn_rva,
                                      FindReinfTfHelperRvas& out) noexcept;
bool RunUnitAiAccelUnitTests() noexcept;

}
