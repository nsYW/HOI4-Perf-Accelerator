#pragma once
// Dynamic Modifier AddToModifier, Zero-Alloc ScriptVar & Extended ScriptValEval,
// CPdxStringHashMap TLS Cache, and Canonical L1D-First TradeEligibleScan Fast-Path.

#include <cstdint>

namespace hoi4_sigs {
struct ResolvedSigs;
} // namespace hoi4_sigs

namespace hoi4_accel {

struct JzmcAccelStats {
    uint64_t jzmc_shadow_hits        = 0u;
    uint64_t jzmc_zero_rejects       = 0u;
    uint64_t mod_range_rejects       = 0u;
    uint64_t mod_sse2_hits           = 0u;
    uint64_t dyn_mod_notooltip_skips = 0u;
    uint64_t sv_get_create_stack_hits = 0u;
    uint64_t sv_clear_stack_hits     = 0u;
    uint64_t sv_eval_ext_hits        = 0u;
    uint64_t strhash_cache_hits      = 0u;
    uint64_t trade_scan_fast_hits    = 0u;
};

// CModifier::Clear, CModifier::~CModifier, CDynamicModifierContainer::AddToModifier,
// CScriptedValue::GetOrCreateVariable, CScriptedValue::ClearVariable) and binds
// read-only runtime pointers from ResolvedSigs.
void InstallJzmcAccelHooks(uintptr_t base,
                           const hoi4_sigs::ResolvedSigs& sigs,
                           uint32_t& hooks_installed,
                           uint32_t& hooks_failed) noexcept;

void OnJzmcSessionReset() noexcept;

void GetJzmcAccelStats(JzmcAccelStats& out) noexcept;

// Returns true and writes exact result to `*out_val` when resolved by J-ZMC
// shadow, range-reject, or SSE2 small-array scan (size <= 8); returns false to
// fall back to the caller's branchless binary search / slow DLC path.
bool TryJzmcModifierGetValue(const void* mod, uint32_t mod_id, int64_t* out_val) noexcept;

// `sz > 8` slow path (caller already verified `sz > 8`, `data != nullptr`, and
// `data[0].id <= mod_id <= data[sz - 1].id`). Zero redundant Tier 2/3 checks.
bool TryJzmcShadowOnly(const void* mod_raw, uint32_t mod_id, int64_t* out_val) noexcept;

// CCountry::CalcModifier, CModifier::AddSingle, CModifier::Clear, ~CModifier).
void PublishJzmcModifierShadow(const void* mod) noexcept;
void InvalidateJzmcModifierShadow(const void* mod) noexcept;

bool TryFastScriptValEvalExt(const uint8_t* sv,
                             int64_t* out,
                             void* a3,
                             void* a4,
                             uint8_t a5) noexcept;

// Caches string -> Hash61 only; always walks the live bucket chain.
bool TryFastStrHashMapFind(const void* map, const void* key_str, void** out_result) noexcept;

bool TryFastTradeEligibleScan(void* ctx_raw, const int32_t* range) noexcept;

bool RunJzmcAccelUnitTests() noexcept;

} // namespace hoi4_accel
