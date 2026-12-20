#pragma once

#include <cstdint>

namespace hoi4_sigs {
struct ResolvedSigs;
}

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
    uint64_t rvm_fast_hits           = 0u;
    uint64_t strhash_cache_hits      = 0u;
    uint64_t trade_scan_fast_hits    = 0u;
    uint64_t trade_bm_hits           = 0u;
    uint32_t trade_bm_last_n         = 0u;
    uint64_t e5_mod_add_batch_hits   = 0u;
    uint64_t e5_mod_add_keys_merged  = 0u;
    uint64_t e5_mod_add_single_fast  = 0u;
    bool     e5_mod_add_hooked       = false;
    uint64_t e6_mod_copy_scaled_fast = 0u;
    bool     e6_mod_copy_scaled_hooked = false;
};

void InstallJzmcAccelHooks(uintptr_t base,
                           const hoi4_sigs::ResolvedSigs& sigs,
                           uint32_t& hooks_installed,
                           uint32_t& hooks_failed) noexcept;

void SetRvmFastEnabled(bool enabled) noexcept;
void SetTradeBitmatrixEnabled(bool enabled) noexcept;
void SetScriptValOptEnabled(bool enabled) noexcept;
void SetModAddBatchEnabled(bool enabled) noexcept;
uint8_t* ResolveVarMapFastForDetour(const uint8_t* sv, void* scope_ctx) noexcept;

void OnJzmcSessionReset() noexcept;
void RefreshJzmcModFlagsIfNeeded() noexcept;
void BumpTradeCanonEpoch() noexcept;

void GetJzmcAccelStats(JzmcAccelStats& out) noexcept;

bool TryJzmcModifierGetValue(const void* mod, uint32_t mod_id, int64_t* out_val) noexcept;

bool TryJzmcShadowOnly(const void* mod_raw, uint32_t mod_id, int64_t* out_val) noexcept;

void PublishJzmcModifierShadow(const void* mod) noexcept;
void InvalidateJzmcModifierShadow(const void* mod) noexcept;

bool TryFastScriptValEvalExt(const uint8_t* sv,
                             int64_t* out,
                             void* a3,
                             void* a4,
                             uint8_t a5) noexcept;

bool TryFastStrHashMapFind(const void* map, const void* key_str, void** out_result) noexcept;

bool TryFastTradeEligibleScan(void* ctx_raw, const int32_t* range) noexcept;

void BeginTradeScanWorkerBatch(void* ctx_raw) noexcept;
void EndTradeScanWorkerBatch(void* ctx_raw) noexcept;

struct ScopedTradeScanWorkerBatch {
    void* ctx = nullptr;
    explicit ScopedTradeScanWorkerBatch(void* c) noexcept : ctx(c) {
        if (ctx) BeginTradeScanWorkerBatch(ctx);
    }
    ~ScopedTradeScanWorkerBatch() noexcept {
        if (ctx) EndTradeScanWorkerBatch(ctx);
    }
    ScopedTradeScanWorkerBatch(const ScopedTradeScanWorkerBatch&) = delete;
    ScopedTradeScanWorkerBatch& operator=(const ScopedTradeScanWorkerBatch&) = delete;
};

bool BeginTradeTiBitmatrix() noexcept;
void EndTradeTiBitmatrix(bool owned) noexcept;

struct ScopedTradeTiBitmatrix {
    bool owned = false;
    ScopedTradeTiBitmatrix() noexcept : owned(BeginTradeTiBitmatrix()) {}
    ~ScopedTradeTiBitmatrix() noexcept { EndTradeTiBitmatrix(owned); }
    ScopedTradeTiBitmatrix(const ScopedTradeTiBitmatrix&) = delete;
    ScopedTradeTiBitmatrix& operator=(const ScopedTradeTiBitmatrix&) = delete;
};

bool RunJzmcAccelUnitTests() noexcept;

}
