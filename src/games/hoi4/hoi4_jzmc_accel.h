#pragma once
// -----------------------------------------------------------------------------
// HOI4-Perf-Accelerator: Module D — J-ZMC Modifier Shadow, Non-Tooltip
// Dynamic Modifier AddToModifier, Zero-Alloc ScriptVar & Extended ScriptValEval,
// CPdxStringHashMap TLS Cache, and Canonical L1D-First TradeEligibleScan Fast-Path.
//
// Baseline x86-64 (SSE2-only), thread-safe, 100% bit-exact, zero heap leaks.
// -----------------------------------------------------------------------------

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

// Installs all Module D inline hooks (CCountry::CalcModifier, CModifier::AddSingle,
// CModifier::Clear, CModifier::~CModifier, CDynamicModifierContainer::AddToModifier,
// CScriptedValue::GetOrCreateVariable, CScriptedValue::ClearVariable) and binds
// read-only runtime pointers from ResolvedSigs.
void InstallJzmcAccelHooks(uintptr_t base,
                           const hoi4_sigs::ResolvedSigs& sigs,
                           uint32_t& hooks_installed,
                           uint32_t& hooks_failed) noexcept;

// Clears all session-scoped shadows/caches on campaign load / world reset.
void OnJzmcSessionReset() noexcept;

// Aggregates lock-free per-thread telemetry counters into `out`.
void GetJzmcAccelStats(JzmcAccelStats& out) noexcept;

// -----------------------------------------------------------------------------
// D1: J-ZMC 1 KB Modifier Shadow + Range-Reject & Baseline SSE2 Small-Mod Scan
// -----------------------------------------------------------------------------
// Evaluates CModifier::GetValue(mod, mod_id) -> 64-bit fixed-point value.
// Returns true and writes exact result to `*out_val` when resolved by J-ZMC
// shadow, range-reject, or SSE2 small-array scan (size <= 8); returns false to
// fall back to the caller's branchless binary search / slow DLC path.
bool TryJzmcModifierGetValue(const void* mod, uint32_t mod_id, int64_t* out_val) noexcept;

// Fast Tier-1 J-ZMC shadow-only lookup for DetourModifierGetValue's outlined
// `sz > 8` slow path (caller already verified `sz > 8`, `data != nullptr`, and
// `data[0].id <= mod_id <= data[sz - 1].id`). Zero redundant Tier 2/3 checks.
bool TryJzmcShadowOnly(const void* mod_raw, uint32_t mod_id, int64_t* out_val) noexcept;

// Manual shadow publish / invalidate hooks (also invoked automatically by
// CCountry::CalcModifier, CModifier::AddSingle, CModifier::Clear, ~CModifier).
void PublishJzmcModifierShadow(const void* mod) noexcept;
void InvalidateJzmcModifierShadow(const void* mod) noexcept;

// -----------------------------------------------------------------------------
// D2: Extended Zero-Alloc CScriptedValue::Evaluate Fast-Path
// -----------------------------------------------------------------------------
// Covers static & dynamic-prefix (@TAG/@STATE/@NUMBER) & array-index (^num/^i)
// variables, `a5 != 0` special tokens, constant `?default` (`*(sv+0x48)`), and
// 16K immutable FNV-1a pre-hash + dyn_map negative bitmask.
// Returns true and writes `*out` when handled bit-identically; false to fall back.
bool TryFastScriptValEvalExt(const uint8_t* sv,
                             int64_t* out,
                             void* a3,
                             void* a4,
                             uint8_t a5) noexcept;

// -----------------------------------------------------------------------------
// D3: CPdxStringHashMap::Find 64-Entry Direct-Mapped TLS Hash61 Cache
// -----------------------------------------------------------------------------
// Caches only pure immutable string -> Hash61 mappings (never raw value pointers)
// and always walks the live bucket chain. Returns true and writes exact lookup
// result (including nullptr on miss) to `*out_result`; returns false only on
// degenerate/null map inputs.
bool TryFastStrHashMapFind(const void* map, const void* key_str, void** out_result) noexcept;

// -----------------------------------------------------------------------------
// D4: TradeEligibleScan Canonical Per-Country Cache + L1D-First Partner Filter
// -----------------------------------------------------------------------------
// Exact drop-in fast-path matching DetourTradeEligibleScan(ctx_raw, range).
// Returns true if executed completely, false if required runtime globals are unbound.
bool TryFastTradeEligibleScan(void* ctx_raw, const int32_t* range) noexcept;

// Comprehensive offline bit-exact unit test suite covering D1, D2, D3, and D4.
bool RunJzmcAccelUnitTests() noexcept;

} // namespace hoi4_accel
