#pragma once

#include <cstdint>

namespace hoi4_sigs {
struct ResolvedSigs;
}

namespace hoi4_accel {

struct KswiJitStats {
    uint64_t l2_jit_hits           = 0;
    uint64_t l2_jit_compiled       = 0;
    uint64_t l2_jit_leaves_inlined = 0;
    uint64_t flag_kswi_hits        = 0;
    uint64_t flag_kswi_misses      = 0;
    uint64_t idea_sse2_hits        = 0;
    uint64_t trade_coalesce_saved  = 0;
    uint64_t trade_coalesce_flushes = 0;
    uint64_t meta_scope_bypasses   = 0;
};

// Installs K-SWI FlagContainer, CHasIdeaTrigger SSE2, and S-FOLD Offsite Trade hooks,
// and initializes the Layer-2 W^X Bool-Trigger JIT tables/context from resolved signatures.
void InstallKswiJitHooks(uintptr_t base,
                         const hoi4_sigs::ResolvedSigs& sigs,
                         uint32_t& hooks_installed,
                         uint32_t& hooks_failed);

void OnKswiJitSessionReset();

void GetKswiJitStats(KswiJitStats& out);

// 65,536-slot 4-way Layer-2 W^X flattening JIT, falling back to `orig_fn` when uncompilable
// or when profiler/trigger logging is enabled.
uint8_t EvalBoolTriggerL2Jit(void* self,
                             void* scope,
                             uint8_t mode,
                             uint8_t (__fastcall* orig_fn)(void*, void*));

void BumpFlagContainerEpoch();

void FlushDeferredCountryTrades();

// UpdateCountryTrade calls are only eligible for S-FOLD coalescing inside this scope.
void EnterOffsiteBuildingEffectScope() noexcept;
void ExitOffsiteBuildingEffectScope() noexcept;

struct ScopedOffsiteBuildingEffect {
    bool active;
    explicit ScopedOffsiteBuildingEffect(bool enable = true) noexcept : active(enable) {
        if (active) EnterOffsiteBuildingEffectScope();
    }
    ~ScopedOffsiteBuildingEffect() noexcept {
        if (active) ExitOffsiteBuildingEffectScope();
    }
    ScopedOffsiteBuildingEffect(const ScopedOffsiteBuildingEffect&) = delete;
    ScopedOffsiteBuildingEffect& operator=(const ScopedOffsiteBuildingEffect&) = delete;
};

// Heap-allocated dynamic triggers/formulas created by meta_trigger/meta_effect are destroyed right
// after evaluation and must never be cached by address in JIT / Idea / Formula pointer tables.
bool IsInMetaEvalScope() noexcept;
void EnterMetaEvalScope() noexcept;
void ExitMetaEvalScope() noexcept;

struct ScopedMetaEval {
    ScopedMetaEval() noexcept { EnterMetaEvalScope(); }
    ~ScopedMetaEval() noexcept { ExitMetaEvalScope(); }
    ScopedMetaEval(const ScopedMetaEval&) = delete;
    ScopedMetaEval& operator=(const ScopedMetaEval&) = delete;
};

bool IsOffsiteBuildingEffect(void* effect_ptr);

void ShutdownKswiJit(bool process_terminating = false) noexcept;

bool RunKswiJitUnitTests();

} // namespace hoi4_accel
