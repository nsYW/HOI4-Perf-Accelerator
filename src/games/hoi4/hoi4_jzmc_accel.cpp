#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>

#include "hoi4_jzmc_accel.h"
#include "hoi4_sigs.h"
#include "hoi4_late_accel.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "bit_matrix.h"
#include "exact_fixed_math.h"
#include "robin_hood_flat.h"
#include "script_var_fast.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace hoi4_accel {
namespace {

// =============================================================================
// Lock-Free Per-Thread Telemetry Shards (Zero Cross-Core Cache-Line Bouncing)
// =============================================================================
constexpr uint32_t kStatShards = 128u;

struct alignas(64) JzmcStatShard {
    std::atomic<uint64_t> jzmc_shadow_hits{0u};
    std::atomic<uint64_t> jzmc_zero_rejects{0u};
    std::atomic<uint64_t> mod_range_rejects{0u};
    std::atomic<uint64_t> mod_sse2_hits{0u};
    std::atomic<uint64_t> dyn_mod_notooltip_skips{0u};
    std::atomic<uint64_t> sv_get_create_stack_hits{0u};
    std::atomic<uint64_t> sv_clear_stack_hits{0u};
    std::atomic<uint64_t> sv_eval_ext_hits{0u};
    std::atomic<uint64_t> strhash_cache_hits{0u};
    std::atomic<uint64_t> trade_scan_fast_hits{0u};
};

alignas(64) JzmcStatShard g_stat_shards[kStatShards]{};
std::atomic<uint32_t>     g_next_stat_shard{0u};
thread_local uint32_t     t_stat_shard_id = 0xFFFFFFFFu;

__forceinline JzmcStatShard& LocalStats() noexcept {
    uint32_t id = t_stat_shard_id;
    if (id == 0xFFFFFFFFu) {
        id = g_next_stat_shard.fetch_add(1u, std::memory_order_relaxed) & (kStatShards - 1u);
        t_stat_shard_id = id;
    }
    return g_stat_shards[id];
}

__forceinline void IncStat(std::atomic<uint64_t>& counter) noexcept {
    counter.store(counter.load(std::memory_order_relaxed) + 1u, std::memory_order_relaxed);
}

// =============================================================================
// Global Epochs & Shared Binary Types
// =============================================================================
alignas(64) std::atomic<uint32_t> g_session_epoch{1u};
alignas(64) std::atomic<uint64_t> g_varmap_epoch{1u};

struct ModEntry {
    uint32_t id;
    uint32_t pad;
    int64_t  val;
};
static_assert(sizeof(ModEntry) == 16u);

struct CModifierView {
    const ModEntry* data; // +0x00
    int32_t         cap;  // +0x08
    int32_t         size; // +0x0C
};

struct StringViewArg {
    const char* ptr;
    uint64_t    len;
};
static_assert(sizeof(StringViewArg) == 16u);

struct RobinHoodVarMap {
    uint64_t pad0;
    uint8_t* buckets;
    uint32_t count;
    int32_t  mask;
    uint8_t  max_psl;
};

struct TradePairItem24 {
    void*    other_ptr;
    void*    self_ptr;
    uint8_t* route;
};
static_assert(sizeof(TradePairItem24) == 24u);

// Baseline x86-64 SWAR 64-bit popcount (no hardware POPCNT ISA required).
__forceinline uint32_t Popcnt64Swar(uint64_t x) noexcept {
    x -= (x >> 1u) & 0x5555555555555555ULL;
    x = (x & 0x3333333333333333ULL) + ((x >> 2u) & 0x3333333333333333ULL);
    x = (x + (x >> 4u)) & 0x0F0F0F0F0F0F0F0FULL;
    return static_cast<uint32_t>((x * 0x0101010101010101ULL) >> 56u);
}

__forceinline uint32_t HashPtrU32(uintptr_t ptr, uint32_t mask) noexcept {
    return static_cast<uint32_t>((static_cast<uint64_t>(ptr) * 0x9E3779B97F4A7C15ULL) >> 48u) & mask;
}

__forceinline bool InstallOneInlineHook(uintptr_t base,
                                        const char* name,
                                        uint32_t rva,
                                        uint8_t near_len,
                                        void* detour,
                                        void** orig_out,
                                        uint32_t& hooks_installed,
                                        uint32_t& hooks_failed) noexcept {
    if (!rva || near_len < 5u) {
        return false;
    }
    const uintptr_t addr = base + rva;
    const size_t abs_len = sig_x64::AutoComputeNearLen(
        reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
    if (!eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, orig_out)) {
        ++hooks_failed;
        return false;
    }
    ++hooks_installed;
    return true;
}

// =============================================================================
// D1: J-ZMC 512B Modifier Shadow + Range-Reject + SSE2 Small Scan + AddToModifier
// =============================================================================
using FnGetDlcMask       = uint32_t(__fastcall*)();
using FnCountryCalcMod   = void(__fastcall*)(uint8_t* ctry);
using FnModAddSingle     = void(__fastcall*)(uint8_t* mod, const ModEntry* pair, int64_t scale);
using FnModClear         = void(__fastcall*)(uint8_t* mod);
using FnModDtor          = void(__fastcall*)(uint8_t* mod);
using FnDynModAddTo      = void(__fastcall*)(uint8_t* container, uint8_t* dst_wrapper);
using FnModIsEmpty       = uint8_t(__fastcall*)(const uint8_t* mod);
using FnModAddModifier   = void(__fastcall*)(uint8_t* dst_mod, const uint8_t* src_wrapper, int64_t scale, int32_t scope_mask, const void* name_opt);
using FnScopeCtor        = void*(__fastcall*)(void* scope);
using FnScopeDtor        = void(__fastcall*)(void* scope);
using FnScopeSetCountry  = void(__fastcall*)(void* scope, const void* tag_ptr, uint8_t flag);
using FnScopeSetPtr      = void(__fastcall*)(void* scope, const void* obj_ptr, uint8_t flag);
using FnScopeSetI32      = void(__fastcall*)(void* scope, int32_t val, uint8_t flag);
using FnScopeSetU64      = void(__fastcall*)(void* scope, uint64_t val, uint8_t flag);
using FnScriptValEval    = int64_t*(__fastcall*)(const uint8_t* sv, int64_t* out, void* a3, void* a4, uint8_t a5);

constexpr uint32_t kMaxCachedModIds   = 4096u;
constexpr uint32_t kShadowSlots       = 1024u;
constexpr uint32_t kShadowMask        = kShadowSlots - 1u;
constexpr uint32_t kShadowProbe       = 4u;
constexpr uint32_t kCountryModOffset  = 0x5B8u;

const uint8_t* const* g_mod_def_db_slot   = nullptr;
FnGetDlcMask const*   g_dlc_mask_fn_slot  = nullptr;

FnCountryCalcMod      g_orig_ctry_calc_mod = nullptr;
FnModAddSingle        g_orig_mod_add_single = nullptr;
FnModClear            g_orig_mod_clear     = nullptr;
FnModDtor             g_orig_mod_dtor      = nullptr;
FnDynModAddTo         g_orig_dyn_mod_add_to = nullptr;

// Dynamically verified helper pointers for CDynamicModifierContainer::AddToModifier
FnScopeCtor           g_fn_scope_ctor      = nullptr;
FnScopeDtor           g_fn_scope_dtor      = nullptr;
FnScopeSetCountry     g_fn_scope_set_ctry  = nullptr;
FnScopeSetPtr         g_fn_scope_set_ptr10 = nullptr;
FnScopeSetI32         g_fn_scope_set_i32   = nullptr;
FnScopeSetU64         g_fn_scope_set_u64   = nullptr;
FnModIsEmpty          g_fn_mod_is_empty    = nullptr;
FnModAddModifier      g_fn_mod_add_mod     = nullptr;
FnModAddSingle        g_fn_mod_add_single  = nullptr;
FnScriptValEval       g_fn_eval_sv         = nullptr;
bool                  g_dyn_mod_fast_ready = false;

// L1-resident modifier flag shadow (bit 7 = valid, bit 0 = DLC allowed, bit 1 = clamp [0, 100000]).
alignas(64) uint8_t           g_mod_flags[kMaxCachedModIds]{};
alignas(64) std::atomic_flag  g_mod_flags_reset_lock = ATOMIC_FLAG_INIT;
std::atomic<const uint8_t*>   g_cached_db_ptr{nullptr};
std::atomic<uint32_t>         g_cached_dlc_mask{0xFFFFFFFFu};

// Separate L1-resident 8 KB tag array so non-country modifiers reject in 1 L1 cache line.
alignas(64) std::atomic<uintptr_t> g_shadow_keys[kShadowSlots]{};
alignas(64) std::atomic_flag       g_shadow_write_lock = ATOMIC_FLAG_INIT;
std::atomic<uint32_t>              g_shadow_active_hint{0u};

struct alignas(64) JzmcShadowSlot {
    std::atomic<uint32_t>  seq{0u};        // odd = mutating, even = stable
    std::atomic<uintptr_t> slot_key{0u};
    uint32_t               valid         = 0u;
    int32_t                snap_size     = 0;
    const ModEntry*        snap_data     = nullptr;
    uint32_t               min_id        = 0xFFFFFFFFu;
    uint32_t               max_id        = 0u;
    uint8_t                has_high_id   = 0u;
    uint8_t                unique_sorted = 0u;
    uint16_t               pad_hdr       = 0u;
    alignas(64) uint64_t   presence[64]{};    // 512 bytes: bitmask for mod_id in [0, 4096)
    alignas(64) uint16_t   word_prefix[64]{}; // 128 bytes: cumulative popcount before presence[w]
};

alignas(64) JzmcShadowSlot g_shadow_slots[kShadowSlots]{};

__forceinline void LockShadowWriter() noexcept {
    for (;;) {
        if (!g_shadow_write_lock.test_and_set(std::memory_order_acquire)) {
            return;
        }
        while (g_shadow_write_lock.test(std::memory_order_relaxed)) {
            _mm_pause();
        }
    }
}

__forceinline void UnlockShadowWriter() noexcept {
    g_shadow_write_lock.clear(std::memory_order_release);
}

__declspec(noinline) bool PopulateAndApplyModFlagSlow(
    uint32_t id, int64_t raw_val, int64_t* out_val) noexcept {
    const uint8_t* const db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!db) {
        return false;
    }

    const FnGetDlcMask dlc_fn = g_dlc_mask_fn_slot ? *g_dlc_mask_fn_slot : nullptr;
    const uint32_t cur_dlc = dlc_fn ? dlc_fn() : 0u;

    // Refresh flag cache cleanly if g_ModDefDB pointer or DLC mask changed.
    const uint8_t* const prev_db = g_cached_db_ptr.load(std::memory_order_acquire);
    const uint32_t prev_dlc = g_cached_dlc_mask.load(std::memory_order_relaxed);
    if (prev_db != db || prev_dlc != cur_dlc) {
        while (g_mod_flags_reset_lock.test_and_set(std::memory_order_acquire)) {
            _mm_pause();
        }
        if (g_cached_db_ptr.load(std::memory_order_relaxed) != db ||
            g_cached_dlc_mask.load(std::memory_order_relaxed) != cur_dlc) {
            for (uint32_t i = 0u; i < kMaxCachedModIds; ++i) {
                std::atomic_ref<uint8_t>(g_mod_flags[i]).store(0u, std::memory_order_relaxed);
            }
            g_cached_dlc_mask.store(cur_dlc, std::memory_order_relaxed);
            g_cached_db_ptr.store(db, std::memory_order_release);
        }
        g_mod_flags_reset_lock.clear(std::memory_order_release);
    }

    const uint8_t* const def = db + static_cast<int64_t>(id) * 0x78LL;
    const uint32_t req_dlc = *reinterpret_cast<const uint32_t*>(def + 0x68);
    const bool allowed = (req_dlc == 0u) || ((cur_dlc & req_dlc) != 0u);
    const uint32_t raw_flags = *reinterpret_cast<const uint32_t*>(def + 0x60);
    const bool clamp = ((raw_flags >> 4u) & 1u) != 0u;

    if (id < kMaxCachedModIds) {
        const uint8_t fl = static_cast<uint8_t>(0x80u | (allowed ? 0x01u : 0x00u) | (clamp ? 0x02u : 0x00u));
        std::atomic_ref<uint8_t>(g_mod_flags[id]).store(fl, std::memory_order_relaxed);
    }

    if (!allowed) {
        *out_val = 0LL;
        return true;
    }
    if (clamp) {
        if (raw_val < 0LL) raw_val = 0LL;
        else if (raw_val > 100000LL) raw_val = 100000LL;
    }
    *out_val = raw_val;
    return true;
}

__forceinline bool ApplyModFlagsExact(uint32_t id, int64_t raw_val, int64_t* out_val) noexcept {
    if (id < kMaxCachedModIds) {
        const uint8_t fl = std::atomic_ref<uint8_t>(g_mod_flags[id]).load(std::memory_order_relaxed);
        if ((fl & 0x80u) != 0u) {
            if ((fl & 0x01u) == 0u) {
                *out_val = 0LL;
                return true;
            }
            if ((fl & 0x02u) != 0u) {
                if (raw_val < 0LL) raw_val = 0LL;
                else if (raw_val > 100000LL) raw_val = 100000LL;
            }
            *out_val = raw_val;
            return true;
        }
    }
    return PopulateAndApplyModFlagSlow(id, raw_val, out_val);
}

void PublishShadowInternal(const CModifierView* mod) noexcept {
    if (!mod) return;
    const int32_t sz = mod->size;
    const ModEntry* const data = mod->data;
    if (sz < 0 || sz > 65535 || (sz > 0 && !data)) {
        InvalidateJzmcModifierShadow(mod);
        return;
    }

    uint64_t bits[64]{};
    uint16_t prefix[64]{};
    uint32_t min_id = 0xFFFFFFFFu;
    uint32_t max_id = 0u;
    uint8_t  has_high = 0u;
    uint8_t  uniq_sorted = 1u;

    if (sz > 0) {
        min_id = data[0].id;
        max_id = data[sz - 1].id;
        uint32_t prev_id = 0u;
        for (int32_t i = 0; i < sz; ++i) {
            const uint32_t id = data[i].id;
            if (i > 0 && id <= prev_id) {
                uniq_sorted = 0u;
            }
            prev_id = id;
            if (id < kMaxCachedModIds) {
                bits[id >> 6u] |= (1ULL << (id & 63u));
            } else {
                has_high = 1u;
                uniq_sorted = 0u;
            }
        }
        if (uniq_sorted != 0u) {
            uint16_t acc = 0u;
            for (uint32_t w = 0u; w < 64u; ++w) {
                prefix[w] = acc;
                acc = static_cast<uint16_t>(acc + Popcnt64Swar(bits[w]));
            }
            if (static_cast<int32_t>(acc) != sz) {
                uniq_sorted = 0u;
            }
        }
    }

    const uintptr_t key = reinterpret_cast<uintptr_t>(mod);
    const uint32_t s0 = HashPtrU32(key, kShadowMask);

    LockShadowWriter();
    uint32_t chosen = s0;
    uint32_t first_free = 0xFFFFFFFFu;
    for (uint32_t p = 0u; p < kShadowProbe; ++p) {
        const uint32_t idx = (s0 + p) & kShadowMask;
        const uintptr_t cur = g_shadow_keys[idx].load(std::memory_order_relaxed);
        if (cur == key) {
            chosen = idx;
            first_free = 0xFFFFFFFEu;
            break;
        }
        if (first_free == 0xFFFFFFFFu && (cur == 0u || g_shadow_slots[idx].valid == 0u)) {
            first_free = idx;
        }
    }
    if (first_free < kShadowSlots) {
        chosen = first_free;
    }

    JzmcShadowSlot& slot = g_shadow_slots[chosen];
    const uint32_t sq = slot.seq.load(std::memory_order_relaxed);
    slot.seq.store(sq + 1u, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acq_rel);

    slot.slot_key.store(key, std::memory_order_relaxed);
    std::atomic_ref<uint32_t>(slot.valid).store(1u, std::memory_order_relaxed);
    std::atomic_ref<int32_t>(slot.snap_size).store(sz, std::memory_order_relaxed);
    std::atomic_ref<const ModEntry*>(slot.snap_data).store(data, std::memory_order_relaxed);
    std::atomic_ref<uint32_t>(slot.min_id).store(min_id, std::memory_order_relaxed);
    std::atomic_ref<uint32_t>(slot.max_id).store(max_id, std::memory_order_relaxed);
    std::atomic_ref<uint8_t>(slot.has_high_id).store(has_high, std::memory_order_relaxed);
    std::atomic_ref<uint8_t>(slot.unique_sorted).store(uniq_sorted, std::memory_order_relaxed);
    for (uint32_t w = 0u; w < 64u; ++w) {
        std::atomic_ref<uint64_t>(slot.presence[w]).store(bits[w], std::memory_order_relaxed);
        std::atomic_ref<uint16_t>(slot.word_prefix[w]).store(prefix[w], std::memory_order_relaxed);
    }

    slot.seq.store(sq + 2u, std::memory_order_release);
    g_shadow_keys[chosen].store(key, std::memory_order_release);
    if (g_shadow_active_hint.load(std::memory_order_relaxed) == 0u) {
        g_shadow_active_hint.store(1u, std::memory_order_release);
    }
    UnlockShadowWriter();
}

void InvalidateShadowInternal(const void* mod) noexcept {
    if (!mod || g_shadow_active_hint.load(std::memory_order_relaxed) == 0u) {
        return;
    }
    const uintptr_t key = reinterpret_cast<uintptr_t>(mod);
    const uint32_t s0 = HashPtrU32(key, kShadowMask);

    // Lock-free 1-cache-line fast reject for temporary / non-country modifiers.
    bool found_any = false;
    for (uint32_t p = 0u; p < kShadowProbe; ++p) {
        if (g_shadow_keys[(s0 + p) & kShadowMask].load(std::memory_order_acquire) == key) {
            found_any = true;
            break;
        }
    }
    if (!found_any) {
        return;
    }

    LockShadowWriter();
    for (uint32_t p = 0u; p < kShadowProbe; ++p) {
        const uint32_t idx = (s0 + p) & kShadowMask;
        if (g_shadow_keys[idx].load(std::memory_order_relaxed) == key) {
            JzmcShadowSlot& slot = g_shadow_slots[idx];
            const uint32_t sq = slot.seq.load(std::memory_order_relaxed);
            slot.seq.store(sq + 1u, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acq_rel);
            std::atomic_ref<uint32_t>(slot.valid).store(0u, std::memory_order_relaxed);
            std::atomic_ref<const ModEntry*>(slot.snap_data).store(nullptr, std::memory_order_relaxed);
            std::atomic_ref<int32_t>(slot.snap_size).store(0, std::memory_order_relaxed);
            slot.seq.store(sq + 2u, std::memory_order_release);
        }
    }
    UnlockShadowWriter();
}

void __fastcall DetourCountryCalcModifier(uint8_t* ctry) noexcept {
    if (ctry) {
        InvalidateShadowInternal(ctry + kCountryModOffset);
    }
    g_orig_ctry_calc_mod(ctry);
    if (ctry) {
        PublishShadowInternal(reinterpret_cast<const CModifierView*>(ctry + kCountryModOffset));
    }
}

void __fastcall DetourModifierAddSingle(uint8_t* mod, const ModEntry* pair, int64_t scale) noexcept {
    if (mod) {
        InvalidateShadowInternal(mod);
    }
    g_orig_mod_add_single(mod, pair, scale);
}

void __fastcall DetourModifierClear(uint8_t* mod) noexcept {
    if (mod) {
        InvalidateShadowInternal(mod);
    }
    g_orig_mod_clear(mod);
}

void __fastcall DetourModifierDtor(uint8_t* mod) noexcept {
    if (mod) {
        InvalidateShadowInternal(mod);
    }
    g_orig_mod_dtor(mod);
}

// Helper for CDynamicModifierContainer::AddToModifier scope target binding
__forceinline void BindContainerScopeTarget(void* scope, const uint8_t* container) noexcept {
    const uint8_t* const p08 = *reinterpret_cast<const uint8_t* const*>(container + 0x08);
    if (p08 != nullptr) {
        g_fn_scope_set_ctry(scope, p08 + 8, 1u);
        return;
    }
    const uint8_t* const p10 = *reinterpret_cast<const uint8_t* const*>(container + 0x10);
    if (p10 != nullptr) {
        g_fn_scope_set_ptr10(scope, p10, 1u);
        return;
    }
    const int32_t v18 = *reinterpret_cast<const int32_t*>(container + 0x18);
    if (v18 > 0) {
        g_fn_scope_set_i32(scope, v18, 1u);
        return;
    }
    const int32_t v1c = *reinterpret_cast<const int32_t*>(container + 0x1C);
    const int32_t v20 = *reinterpret_cast<const int32_t*>(container + 0x20);
    if (v1c != 0 || v20 != 0) {
        uint64_t pair64 = 0u;
        std::memcpy(&pair64, container + 0x1C, sizeof(pair64));
        g_fn_scope_set_u64(scope, pair64, 1u);
    }
}

void __fastcall DetourDynModAddToModifier(uint8_t* container, uint8_t* dst_wrapper) noexcept {
    const uint8_t* const db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!container || !dst_wrapper || !g_dyn_mod_fast_ready || !db) {
        g_orig_dyn_mod_add_to(container, dst_wrapper);
        return;
    }

    container[0x40] = 0u;
    const int32_t count = *reinterpret_cast<const int32_t*>(container + 0x34);
    if (count <= 0) {
        return;
    }

    const bool need_breakdown = (*reinterpret_cast<const int32_t*>(dst_wrapper + 0xBC) > 0);

    alignas(16) uint8_t scope_root[0xC0]{};
    alignas(16) uint8_t scope_cur[0xC0]{};
    g_fn_scope_ctor(scope_root);
    BindContainerScopeTarget(scope_root, container);

    g_fn_scope_ctor(scope_cur);
    *reinterpret_cast<void**>(scope_cur + 0x18) = scope_root;

    uint8_t* entry = *reinterpret_cast<uint8_t* const*>(container + 0x28);
    uint8_t* const end = entry + static_cast<ptrdiff_t>(count) * 0x40;
    uint8_t* const dst_mod = dst_wrapper + 0x10;

    using FnTrigEvalV3 = uint8_t(__fastcall*)(const uint8_t* trig, void* scope);

    for (; entry != end; entry += 0x40) {
        const uint8_t* const def = *reinterpret_cast<const uint8_t* const*>(entry + 0x18);
        const int32_t n_vals = *reinterpret_cast<const int32_t*>(def + 0x1C4);
        if (need_breakdown && n_vals > 0) {
            // Breakdown mode (dst_wrapper+0xBC > 0) with dynamic scripted values:
            // delegate only this single entry to vanilla before evaluating trig->v[3]
            // or g_fn_eval_sv to avoid double evaluation while preserving tooltips.
            alignas(16) uint8_t single_c[0x48]{};
            std::memcpy(single_c, container, 0x28u);
            *reinterpret_cast<uint8_t**>(single_c + 0x28) = entry;
            *reinterpret_cast<int32_t*>(single_c + 0x30)  = 1;
            *reinterpret_cast<int32_t*>(single_c + 0x34)  = 1;
            single_c[0x40] = 0u;
            g_orig_dyn_mod_add_to(single_c, dst_wrapper);
            continue;
        }

        const int32_t e08 = *reinterpret_cast<const int32_t*>(entry + 0x08);
        if (e08 > 0) {
            g_fn_scope_set_ctry(scope_cur, entry + 0x08, 1u);
        } else {
            const int32_t e0c = *reinterpret_cast<const int32_t*>(entry + 0x0C);
            if (e0c > 0) {
                g_fn_scope_set_i32(scope_cur, e0c, 1u);
            } else {
                BindContainerScopeTarget(scope_cur, container);
            }
        }

        const uint8_t* const trig = def + 0xA0;
        if (*reinterpret_cast<const int32_t*>(trig + 0x14) != 0) {
            const void* const* const vt = *reinterpret_cast<const void* const* const*>(trig);
            const uint8_t ok = reinterpret_cast<FnTrigEvalV3>(vt[3])(trig, scope_cur);
            if (ok == 0u) {
                entry[0x20] = 0u;
                if (n_vals > 0) {
                    int64_t* const cache = *reinterpret_cast<int64_t* const*>(entry + 0x28);
                    std::memset(cache, 0, static_cast<size_t>(n_vals) * sizeof(int64_t));
                }
                IncStat(LocalStats().dyn_mod_notooltip_skips);
                continue;
            }
        }

        entry[0x20] = 1u;
        if (g_fn_mod_is_empty(def + 0x108) == 0u) {
            g_fn_mod_add_mod(dst_mod, def + 0xF8, 100000LL, -1, nullptr);
        }
        if (!need_breakdown && n_vals > 0) {
            const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(def + 0x1B8);
            int64_t* const cache = *reinterpret_cast<int64_t* const*>(entry + 0x28);
            for (int32_t j = 0; j < n_vals; ++j) {
                const uint8_t* const item = arr + static_cast<ptrdiff_t>(j) * 0xD8;
                int64_t val = 0LL;
                g_fn_eval_sv(item + 8, &val, scope_cur, nullptr, 0u);
                cache[j] = val;
                if (val != 0LL) {
                    const uint32_t id = *reinterpret_cast<const uint32_t*>(item);
                    if (*reinterpret_cast<const int32_t*>(
                            db + static_cast<int64_t>(id) * 0x78LL + 0x64) != 0) {
                        ModEntry pair{};
                        pair.id  = id;
                        pair.pad = 0u;
                        pair.val = val;
                        g_fn_mod_add_single(dst_mod, &pair, 100000LL);
                    }
                }
            }
        }
        IncStat(LocalStats().dyn_mod_notooltip_skips);
    }

    g_fn_scope_dtor(scope_cur);
    g_fn_scope_dtor(scope_root);
}

// Dynamically extract and cross-verify CDynamicModifierContainer::AddToModifier helper calls.
bool ExtractDynModAddToHelpers(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    if (!sigs.rva_dyn_mod_add_to || !sigs.rva_scope_set_ctry || !sigs.rva_scope_dtor ||
        !sigs.rva_weather_mod_add || !sigs.rva_script_val_eval || !sigs.rva_mod_add_single) {
        return false;
    }

    const uint8_t* const fn = reinterpret_cast<const uint8_t*>(base + sigs.rva_dyn_mod_add_to);
    const uintptr_t want_set_ctry = base + sigs.rva_scope_set_ctry;
    const uintptr_t want_dtor     = base + sigs.rva_scope_dtor;
    const uintptr_t want_add_mod  = base + sigs.rva_weather_mod_add;
    const uintptr_t want_eval_sv  = base + sigs.rva_script_val_eval;
    const uintptr_t want_add_sgl  = base + sigs.rva_mod_add_single;

    // Single continuous instruction-boundary decode pass over [0..0x520] so `off` never lands mid-instruction.
    uintptr_t pro_calls[8]{};
    uint32_t pro_cnt = 0u;
    uintptr_t prev_call = 0u;
    uintptr_t found_is_empty = 0u;
    bool seen_eval_sv = false;
    bool seen_add_sgl = false;
    bool seen_dtor    = false;
    bool seen_bc_chk  = false;

    size_t off = 0u;
    while (off < 0x520u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, 0x520u - off);
        if (ins.len == 0u) break;
        if (ins.disp_size == 4u && ins.disp32 == 0xBC) {
            seen_bc_chk = true;
        }
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = reinterpret_cast<uintptr_t>(fn + off + ins.len) +
                                  static_cast<ptrdiff_t>(ins.rel32);
            if (off < 0xF0u && pro_cnt < 8u) {
                pro_calls[pro_cnt++] = tgt;
            }
            if (tgt == want_add_mod && prev_call != 0u && found_is_empty == 0u) {
                found_is_empty = prev_call;
            }
            if (tgt == want_eval_sv) seen_eval_sv = true;
            if (tgt == want_add_sgl) seen_add_sgl = true;
            if (tgt == want_dtor)    seen_dtor    = true;
            prev_call = tgt;
        }
        if (fn[off] == 0xC3u && seen_dtor) {
            break;
        }
        off += ins.len;
    }

    if (pro_cnt < 6u) return false;
    if (pro_calls[1] != want_set_ctry) return false;
    if (pro_calls[5] != pro_calls[0]) return false;
    if (!found_is_empty || !seen_eval_sv || !seen_add_sgl || !seen_dtor || !seen_bc_chk) {
        return false;
    }

    g_fn_scope_ctor      = reinterpret_cast<FnScopeCtor>(pro_calls[0]);
    g_fn_scope_set_ctry  = reinterpret_cast<FnScopeSetCountry>(pro_calls[1]);
    g_fn_scope_set_ptr10 = reinterpret_cast<FnScopeSetPtr>(pro_calls[2]);
    g_fn_scope_set_i32   = reinterpret_cast<FnScopeSetI32>(pro_calls[3]);
    g_fn_scope_set_u64   = reinterpret_cast<FnScopeSetU64>(pro_calls[4]);
    g_fn_scope_dtor      = reinterpret_cast<FnScopeDtor>(want_dtor);
    g_fn_mod_is_empty    = reinterpret_cast<FnModIsEmpty>(found_is_empty);
    g_fn_mod_add_mod     = reinterpret_cast<FnModAddModifier>(want_add_mod);
    g_fn_mod_add_single  = reinterpret_cast<FnModAddSingle>(want_add_sgl);
    g_fn_eval_sv         = reinterpret_cast<FnScriptValEval>(want_eval_sv);
    g_dyn_mod_fast_ready = true;
    return true;
}

// =============================================================================
// D2: Zero-Alloc ScriptVar + Extended ScriptValEval + 16K Immutable Pre-Hash
// =============================================================================
using FnGetTempVarMap     = const uint8_t*(__fastcall*)();
using FnResolveVarMap     = uint8_t*(__fastcall*)(
    const uint8_t* sv, void* scope_ctx, int32_t* out_a, int32_t* out_b,
    void* p1, void* p2, void* p3, void* p4, void* p5, void* p6);
using FnVarMapGetOrIns    = int64_t*(__fastcall*)(uint8_t* vmap, const StringViewArg* key, int64_t default_val);
using FnVarMapClearArr    = void(__fastcall*)(uint8_t* vmap, const StringViewArg* key);
using FnSvGetOrCreateVar  = int64_t*(__fastcall*)(const uint8_t* sv, uint8_t* pVars, void* scope, const uint8_t* idx_sv);
using FnSvClearVar        = void(__fastcall*)(const uint8_t* sv, void* scope, const uint8_t* idx_sv);
using FnSvSpecialToken    = void*(__fastcall*)(const uint8_t* sv, void* scope);
using FnSvConvertToken    = int64_t*(__fastcall*)(int64_t* out, void* tok);

const uint32_t*    g_hoi4_tls_index_slot    = nullptr;
const uint8_t*     g_trig_log_flag_slot     = nullptr;
FnGetTempVarMap    g_fn_get_temp_varmap     = nullptr;
FnResolveVarMap    g_fn_resolve_varmap      = nullptr;
FnVarMapGetOrIns   g_fn_varmap_get_or_ins   = nullptr;
FnVarMapClearArr   g_fn_varmap_clear_arr    = nullptr;
FnSvSpecialToken   g_fn_sv_special_token    = nullptr;
FnSvConvertToken   g_fn_sv_convert_token    = nullptr;

FnSvGetOrCreateVar g_orig_sv_get_or_create  = nullptr;
FnSvClearVar       g_orig_sv_clear_var      = nullptr;

__forceinline const uint8_t* GetTempVarMapFast() noexcept {
    if (g_hoi4_tls_index_slot != nullptr) {
        const uint8_t* const tls_base =
            reinterpret_cast<const uint8_t* const*>(__readgsqword(0x58))[*g_hoi4_tls_index_slot];
        if (tls_base && tls_base[0x20E8] != 0u) {
            return tls_base + 0x30;
        }
    }
    return g_fn_get_temp_varmap ? g_fn_get_temp_varmap() : nullptr;
}

__forceinline const uint8_t* ProbeVarMapWithHash(
    const RobinHoodVarMap* map, const char* key_ptr, uint64_t key_len64, uint32_t h) noexcept {
    if (!map || !map->buckets) return nullptr;
    const int64_t mask = static_cast<int64_t>(map->mask);
    const int64_t idx  = mask & static_cast<int64_t>(static_cast<int32_t>(h));
    const uint8_t* b = map->buckets + idx * 0x30;
    uint32_t psl = 1u;
    if (static_cast<uint32_t>(b[4]) >= psl) {
        do {
            const uint64_t blen = *reinterpret_cast<const uint64_t*>(b + 0x18);
            if (blen == key_len64) {
                if (key_len64 == 0ULL) return b;
                const uint64_t bcap = *reinterpret_cast<const uint64_t*>(b + 0x20);
                const char* const bptr = (bcap > 0xFu)
                    ? *reinterpret_cast<const char* const*>(b + 0x08)
                    : reinterpret_cast<const char*>(b + 0x08);
                if (algo::SwarStrEq(key_ptr, bptr, static_cast<size_t>(key_len64))) {
                    return b;
                }
            }
            b += 0x30;
            ++psl;
        } while (psl <= static_cast<uint32_t>(b[4]));
    }
    return nullptr;
}

// Registry of up to 8 static per-scope dyn_map pointers (vm + 0x30) for O(1) negative bitmask.
constexpr uint32_t kMaxDynMaps = 8u;

struct DynMapRegEntry {
    std::atomic<uintptr_t> ptr{0u};
    std::atomic<uintptr_t> buckets{0u};
    std::atomic<uint64_t>  size{0u};
};

alignas(64) DynMapRegEntry   g_dyn_maps[kMaxDynMaps]{};
alignas(64) std::atomic_flag g_dyn_map_lock = ATOMIC_FLAG_INIT;

// Returns bit index [0..7] if dyn_map matches its registered (ptr, buckets, size), or -1 if unindexed/mutated.
__forceinline int32_t ResolveDynMapBit(const uint8_t* dyn_map) noexcept {
    const uintptr_t p = reinterpret_cast<uintptr_t>(dyn_map);
    const uintptr_t b = *reinterpret_cast<const uintptr_t*>(dyn_map + 0x18);
    const uint64_t  s = *reinterpret_cast<const uint64_t*>(dyn_map + 0x10);
    for (uint32_t i = 0u; i < kMaxDynMaps; ++i) {
        const uintptr_t cur = g_dyn_maps[i].ptr.load(std::memory_order_acquire);
        if (cur == p) {
            if (g_dyn_maps[i].buckets.load(std::memory_order_relaxed) == b &&
                g_dyn_maps[i].size.load(std::memory_order_relaxed) == s) {
                return static_cast<int32_t>(i);
            }
            return -1; // dyn_map mutated/rehashed -> bypass bitmask safely
        }
        if (cur == 0u) break;
    }
    if (!g_dyn_map_lock.test_and_set(std::memory_order_acquire)) {
        int32_t slot = -1;
        for (uint32_t i = 0u; i < kMaxDynMaps; ++i) {
            const uintptr_t cur = g_dyn_maps[i].ptr.load(std::memory_order_relaxed);
            if (cur == p) {
                slot = (g_dyn_maps[i].buckets.load(std::memory_order_relaxed) == b &&
                        g_dyn_maps[i].size.load(std::memory_order_relaxed) == s)
                           ? static_cast<int32_t>(i)
                           : -1;
                break;
            }
            if (cur == 0u) {
                g_dyn_maps[i].buckets.store(b, std::memory_order_relaxed);
                g_dyn_maps[i].size.store(s, std::memory_order_relaxed);
                g_dyn_maps[i].ptr.store(p, std::memory_order_release);
                slot = static_cast<int32_t>(i);
                break;
            }
        }
        g_dyn_map_lock.clear(std::memory_order_release);
        return slot;
    }
    return -1;
}

// 16K-entry lock-free write-once-per-session immutable CScriptedValue FNV-1a pre-hash + dyn_map negative bitmask.
constexpr uint32_t kSvPrehashSlots  = 16384u;
constexpr uint32_t kSvPrehashMask   = kSvPrehashSlots - 1u;
constexpr uint64_t kSvPrehashMaxKey = 32ULL;

struct alignas(64) SvPrehashSlot {
    std::atomic<uint32_t> state{0u};        // 0 = empty, 1 = busy, >=2 = published_epoch_tag
    std::atomic<uint32_t> dyn_neg_mask{0u}; // bit d = 1 => base_name proven absent in g_dyn_maps[d]
    uint32_t              fnv32    = 0u;
    uint32_t              base_len = 0u;
    const uint8_t*        sv_ptr   = nullptr;
    const char*           base_ptr = nullptr;
    char                  key_copy[kSvPrehashMaxKey]{};
};
static_assert(sizeof(SvPrehashSlot) == 64u);

alignas(64) SvPrehashSlot g_sv_prehash_tbl[kSvPrehashSlots]{};

__forceinline SvPrehashSlot* LookupOrPublishSvPrehash(
    const uint8_t* sv, const char* base_ptr, uint64_t base_len,
    uint32_t& out_fnv32, uint32_t& out_ep_tag) noexcept {
    const uint32_t ep_tag = (g_session_epoch.load(std::memory_order_acquire) & 0x3FFFFFFFu) + 2u;
    out_ep_tag = ep_tag;
    if (base_len > kSvPrehashMaxKey) {
        out_fnv32 = algo::Fnv1a32(base_ptr, static_cast<size_t>(base_len));
        return nullptr;
    }

    const uint32_t idx = HashPtrU32(reinterpret_cast<uintptr_t>(sv), kSvPrehashMask);
    SvPrehashSlot& s = g_sv_prehash_tbl[idx];

    const uint32_t st = s.state.load(std::memory_order_acquire);
    if (st == ep_tag) {
        if (s.sv_ptr == sv &&
            s.base_ptr == base_ptr &&
            s.base_len == static_cast<uint32_t>(base_len) &&
            algo::SwarStrEq(base_ptr, s.key_copy, static_cast<size_t>(base_len))) {
            out_fnv32 = s.fnv32;
            return &s;
        }
        // Hash collision or SSO/LIFO key-content change -> compute inline without overwriting.
        out_fnv32 = algo::Fnv1a32(base_ptr, static_cast<size_t>(base_len));
        return nullptr;
    }

    const uint32_t h = algo::Fnv1a32(base_ptr, static_cast<size_t>(base_len));
    out_fnv32 = h;

    // Claim slot if empty or from an older session epoch (never steal an active slot or busy slot).
    if (st != 1u) {
        uint32_t expected = st;
        if (s.state.compare_exchange_strong(expected, 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            s.sv_ptr   = sv;
            s.base_ptr = base_ptr;
            s.base_len = static_cast<uint32_t>(base_len);
            s.fnv32    = h;
            if (base_len > 0ULL) {
                std::memcpy(s.key_copy, base_ptr, static_cast<size_t>(base_len));
            }
            s.dyn_neg_mask.store(0u, std::memory_order_relaxed);
            s.state.store(ep_tag, std::memory_order_release);
            return &s;
        }
    }
    return nullptr;
}

// Shared zero-alloc stack variable name builder (returns false if len >= 240 or dynamic prefix unsupported).
__forceinline bool BuildVarNameOnStack(const uint8_t* sv,
                                       void* scope_ctx,
                                       const uint8_t* idx_sv_arg,
                                       char (&name_buf)[256],
                                       const char*& out_ptr,
                                       uint64_t& out_len,
                                       bool& out_is_static_base) noexcept {
    const uint64_t base_len = *reinterpret_cast<const uint64_t*>(sv + 0x80);
    if (base_len == 0ULL || base_len >= 192ULL) {
        return false;
    }
    const uint64_t base_cap = *reinterpret_cast<const uint64_t*>(sv + 0x88);
    const char* const base_ptr = (base_cap > 0xFu)
        ? *reinterpret_cast<const char* const*>(sv + 0x70)
        : reinterpret_cast<const char*>(sv + 0x70);
    if (!base_ptr) {
        return false;
    }

    const uint8_t* const prefix_sv = *reinterpret_cast<const uint8_t* const*>(sv + 0x90);
    const uint8_t* const idx_sv = idx_sv_arg
        ? idx_sv_arg
        : *reinterpret_cast<const uint8_t* const*>(sv + 0xA0);

    if (prefix_sv == nullptr && idx_sv == nullptr) {
        out_ptr            = base_ptr;
        out_len            = base_len;
        out_is_static_base = true;
        return true;
    }

    size_t pos = static_cast<size_t>(base_len);
    std::memcpy(name_buf, base_ptr, pos);

    if (prefix_sv != nullptr) {
        size_t pfx_len = 0u;
        if (!hoi4_sim::TryFormatDynamicVarPrefix(
                prefix_sv, scope_ctx, name_buf + pos, 240u - pos - 24u, pfx_len)) {
            return false;
        }
        pos += pfx_len;
    }

    if (idx_sv != nullptr) {
        if (pos + 16u >= 240u) {
            return false;
        }
        name_buf[pos++] = '^';
        if (idx_sv[0x98] != 0u) {
            name_buf[pos++] = 'n';
            name_buf[pos++] = 'u';
            name_buf[pos++] = 'm';
        } else {
            int64_t idx_fp = 0LL;
            if (idx_sv[9] != 0u) {
                idx_fp = *reinterpret_cast<const int64_t*>(idx_sv + 0x40);
            } else if (g_fn_eval_sv != nullptr) {
                g_fn_eval_sv(idx_sv, &idx_fp, scope_ctx, nullptr, 0u);
            } else {
                return false;
            }
            pos += algo::FormatInt32Decimal(
                name_buf + pos, static_cast<int32_t>(algo::FixedDiv100kExact(idx_fp)));
        }
    }

    if (pos >= 240u) {
        return false;
    }
    name_buf[pos]      = '\0';
    out_ptr            = name_buf;
    out_len            = static_cast<uint64_t>(pos);
    out_is_static_base = false;
    return true;
}

int64_t* __fastcall DetourSvGetOrCreateVar(
    const uint8_t* sv, uint8_t* pVars, void* scope, const uint8_t* idx_sv) noexcept {
    if (!sv || !pVars || !g_fn_varmap_get_or_ins ||
        sv[9] != 0u || sv[0x0A] != 0u || sv[0x0B] != 0u ||
        (g_trig_log_flag_slot && *g_trig_log_flag_slot != 0u)) {
        return g_orig_sv_get_or_create(sv, pVars, scope, idx_sv);
    }

    char name_buf[256];
    const char* nptr = nullptr;
    uint64_t    nlen = 0ULL;
    bool        is_static = false;
    if (!BuildVarNameOnStack(sv, scope, idx_sv, name_buf, nptr, nlen, is_static)) {
        return g_orig_sv_get_or_create(sv, pVars, scope, idx_sv);
    }

    int64_t def_val = 0LL;
    const uint8_t* const def_sv = *reinterpret_cast<const uint8_t* const*>(sv + 0x48);
    if (def_sv != nullptr) {
        if (def_sv[9] != 0u) {
            def_val = *reinterpret_cast<const int64_t*>(def_sv + 0x40);
        } else if (g_fn_eval_sv != nullptr) {
            g_fn_eval_sv(def_sv, &def_val, scope, nullptr, 0u);
        } else {
            return g_orig_sv_get_or_create(sv, pVars, scope, idx_sv);
        }
    }

    const StringViewArg key{ nptr, nlen };
    int64_t* const res = g_fn_varmap_get_or_ins(pVars, &key, def_val);
    IncStat(LocalStats().sv_get_create_stack_hits);
    return res;
}

void __fastcall DetourSvClearVar(const uint8_t* sv, void* scope, const uint8_t* idx_sv) noexcept {
    if (!sv || !g_fn_resolve_varmap || !g_fn_varmap_clear_arr ||
        (g_trig_log_flag_slot && *g_trig_log_flag_slot != 0u)) {
        g_orig_sv_clear_var(sv, scope, idx_sv);
        return;
    }

    int32_t out_a = 0, out_b = 0;
    uint64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0, p6 = 0;
    uint8_t* const vm = g_fn_resolve_varmap(
        sv, scope, &out_a, &out_b, &p1, &p2, &p3, &p4, &p5, &p6);
    if (vm == nullptr) {
        g_orig_sv_clear_var(sv, scope, idx_sv);
        return;
    }

    char name_buf[256];
    const char* nptr = nullptr;
    uint64_t    nlen = 0ULL;
    bool        is_static = false;
    if (!BuildVarNameOnStack(sv, scope, idx_sv, name_buf, nptr, nlen, is_static)) {
        g_orig_sv_clear_var(sv, scope, idx_sv);
        return;
    }

    const StringViewArg key{ nptr, nlen };
    g_fn_varmap_clear_arr(vm, &key);
    IncStat(LocalStats().sv_clear_stack_hits);
}

void ExtractSpecialTokenConverter(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    if (!sigs.rva_script_val_eval || !sigs.rva_sv_special_token) return;
    const uint8_t* const fn = reinterpret_cast<const uint8_t*>(base + sigs.rva_script_val_eval);
    const uintptr_t want_tok = base + sigs.rva_sv_special_token;
    size_t off = 0u;
    bool found_tok = false;
    size_t tok_end = 0u;
    while (off < 0x800u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, 0x800u - off);
        if (ins.len == 0u) break;
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = reinterpret_cast<uintptr_t>(fn + off + ins.len) +
                                  static_cast<ptrdiff_t>(ins.rel32);
            if (!found_tok) {
                if (tgt == want_tok) {
                    found_tok = true;
                    tok_end = off + ins.len;
                }
            } else if (off - tok_end <= 24u) {
                g_fn_sv_convert_token = reinterpret_cast<FnSvConvertToken>(tgt);
                return;
            } else {
                break;
            }
        }
        off += ins.len;
    }
}

// =============================================================================
// D3: CPdxStringHashMap::Find 64-Entry Direct-Mapped TLS Hash61 Cache
// =============================================================================
constexpr uint32_t kStrHashCacheSlots  = 64u;
constexpr uint32_t kStrHashCacheMask   = kStrHashCacheSlots - 1u;
constexpr size_t   kStrHashCacheMaxKey = 48u;

struct alignas(64) StrHashCacheEntry {
    uint32_t key_len_plus1; // 0 = empty, else key_len + 1
    uint32_t hash61;
    uint32_t sample0;
    uint32_t sample1;
    char     key_copy[kStrHashCacheMaxKey];
};
static_assert(sizeof(StrHashCacheEntry) == 64u);

struct StrHashTlsCache {
    StrHashCacheEntry slots[kStrHashCacheSlots]{};
};

thread_local StrHashTlsCache t_strhash_cache{};

__forceinline uint32_t Hash61Exact(const char* s) noexcept {
    // Exact replica of HOI4 0x02552350: h = 0; while (*p) h = (h + (int8_t)*p++) * 0x3D;
    uint32_t h = 0u;
    const char* p = s;
    for (;;) {
        const uint8_t ch = static_cast<uint8_t>(*p++);
        if (ch == 0u) break;
        h = static_cast<uint32_t>(static_cast<int32_t>(h) + static_cast<int32_t>(static_cast<int8_t>(ch))) * 0x3Du;
    }
    return h;
}

// =============================================================================
// D4: TradeEligibleScan Per-Country BitMatrix512 Row + 3-Stage MLP Prefetch
// =============================================================================
using FnArr24Resize = void(__fastcall*)(uint8_t* arr, int32_t new_size);

const uint8_t* const* g_gamestate_slot    = nullptr;
uint32_t              g_off_gs_tag_to_idx = 0u;
uint32_t              g_off_gs_countries  = 0u;
FnArr24Resize         g_fn_arr24_resize   = nullptr;

struct TradeScanTlsState {
    std::vector<TradePairItem24> local_items;
    eng::algo::BitMatrix         row_bits; // 2 rows x 512 cols (row 0 = seen, row 1 = can_trade)
    bool                         initialized = false;

    void Prepare() {
        if (!initialized) {
            local_items.reserve(256u);
            row_bits.Resize(2u, 512u);
            initialized = true;
        }
        local_items.clear();
    }
};

thread_local TradeScanTlsState t_trade_tls{};

__forceinline uint8_t EvalCanTradeRelation(const uint8_t* rel,
                                           uint32_t c_raw,
                                           int32_t c_ti_cnt,
                                           const int64_t* c_ti_arr,
                                           uint32_t o_raw,
                                           int32_t o_idx,
                                           const uint32_t* tag_to_idx,
                                           const uint8_t* const* all_countries) noexcept {
    if (!rel) return 0u;
    const uint64_t block_flags =
        *reinterpret_cast<const uint64_t*>(rel + 0x2F8) |
        *reinterpret_cast<const uint64_t*>(rel + 0x260) |
        *reinterpret_cast<const uint64_t*>(rel + 0x268);
    if (block_flags != 0ULL) {
        return 0u;
    }
    const uint8_t* const war = *reinterpret_cast<const uint8_t* const*>(rel + 0x2E8);
    if (war && war[0x49] == 0u) {
        return 0u;
    }
    const uint32_t owner_raw = *reinterpret_cast<const uint32_t*>(rel + 0x50);
    int32_t ti_cnt = c_ti_cnt;
    const int64_t* ti_arr = c_ti_arr;
    if (owner_raw != c_raw) {
        const int32_t owner_idx = (owner_raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[owner_raw]);
        const uint8_t* const owner_ctry = all_countries[owner_idx];
        ti_cnt = *reinterpret_cast<const int32_t*>(owner_ctry + 0xFC);
        ti_arr = *reinterpret_cast<const int64_t* const*>(owner_ctry + 0xF0);
    }
    if (ti_cnt == 0) {
        return 0u;
    }
    const uint8_t* const tgt_obj = *reinterpret_cast<const uint8_t* const*>(rel + 0x1F0);
    const uint8_t* const tgt_tag = *reinterpret_cast<const uint8_t* const*>(tgt_obj + 0x2D0);
    const uint32_t tgt_raw = *reinterpret_cast<const uint32_t*>(tgt_tag + 8);
    const int32_t tgt_idx = (tgt_raw == o_raw)
        ? o_idx
        : ((tgt_raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[tgt_raw]));
    return (ti_arr[tgt_idx] > 0LL) ? 1u : 0u;
}

} // namespace

// =============================================================================
// Public API Implementations
// =============================================================================

void PublishJzmcModifierShadow(const void* mod) noexcept {
    PublishShadowInternal(reinterpret_cast<const CModifierView*>(mod));
}

void InvalidateJzmcModifierShadow(const void* mod) noexcept {
    InvalidateShadowInternal(mod);
}

bool TryJzmcModifierGetValue(const void* mod_raw, uint32_t mod_id, int64_t* out_val) noexcept {
    if (!mod_raw || !out_val) return false;
    const auto* const mod = reinterpret_cast<const CModifierView*>(mod_raw);
    const int32_t sz = mod->size;
    if (sz <= 0) {
        *out_val = 0LL;
        return true;
    }
    const ModEntry* const data = mod->data;
    if (!data) {
        *out_val = 0LL;
        return true;
    }

    // Tier 1: Lock-free J-ZMC 512B bitmask + O(1) SWAR-rank shadow lookup (CCountry+0x5B8)
    if (g_shadow_active_hint.load(std::memory_order_relaxed) != 0u) {
        const uintptr_t key = reinterpret_cast<uintptr_t>(mod);
        const uint32_t s0 = HashPtrU32(key, kShadowMask);
        for (uint32_t p = 0u; p < kShadowProbe; ++p) {
            const uint32_t idx = (s0 + p) & kShadowMask;
            if (g_shadow_keys[idx].load(std::memory_order_acquire) != key) {
                continue;
            }
            const JzmcShadowSlot& slot = g_shadow_slots[idx];
            const uint32_t sq1 = slot.seq.load(std::memory_order_acquire);
            if ((sq1 & 1u) != 0u) break;

            const uintptr_t c_key  = slot.slot_key.load(std::memory_order_relaxed);
            const uint32_t  c_val  = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(slot.valid)).load(std::memory_order_relaxed);
            const int32_t   c_sz   = std::atomic_ref<int32_t>(const_cast<int32_t&>(slot.snap_size)).load(std::memory_order_relaxed);
            const ModEntry* c_data = std::atomic_ref<const ModEntry*>(const_cast<const ModEntry*&>(slot.snap_data)).load(std::memory_order_relaxed);
            const uint32_t  c_min  = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(slot.min_id)).load(std::memory_order_relaxed);
            const uint32_t  c_max  = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(slot.max_id)).load(std::memory_order_relaxed);

            if (c_key == key && c_val != 0u && c_data == data && c_sz == sz) {
                if (mod_id < c_min || mod_id > c_max) {
                    std::atomic_thread_fence(std::memory_order_acquire);
                    if (slot.seq.load(std::memory_order_relaxed) == sq1) {
                        *out_val = 0LL;
                        IncStat(LocalStats().jzmc_zero_rejects);
                        return true;
                    }
                    break;
                }
                if (mod_id < kMaxCachedModIds) {
                    const uint32_t w = mod_id >> 6u;
                    const uint64_t bit_mask = 1ULL << (mod_id & 63u);
                    const uint64_t word = std::atomic_ref<uint64_t>(const_cast<uint64_t&>(slot.presence[w])).load(std::memory_order_relaxed);
                    if ((word & bit_mask) == 0ULL) {
                        std::atomic_thread_fence(std::memory_order_acquire);
                        if (slot.seq.load(std::memory_order_relaxed) == sq1) {
                            *out_val = 0LL;
                            IncStat(LocalStats().jzmc_zero_rejects);
                            return true;
                        }
                        break;
                    }
                    const uint8_t uniq = std::atomic_ref<uint8_t>(const_cast<uint8_t&>(slot.unique_sorted)).load(std::memory_order_relaxed);
                    const uint16_t wp  = std::atomic_ref<uint16_t>(const_cast<uint16_t&>(slot.word_prefix[w])).load(std::memory_order_relaxed);
                    std::atomic_thread_fence(std::memory_order_acquire);
                    if (slot.seq.load(std::memory_order_relaxed) == sq1 && uniq != 0u) {
                        const uint32_t rank = static_cast<uint32_t>(wp) + Popcnt64Swar(word & (bit_mask - 1ULL));
                        if (rank < static_cast<uint32_t>(sz) && data[rank].id == mod_id) {
                            if (ApplyModFlagsExact(mod_id, data[rank].val, out_val)) {
                                IncStat(LocalStats().jzmc_shadow_hits);
                                return true;
                            }
                            return false;
                        }
                    }
                }
            }
            break;
        }
    }

    // Tier 2: Universal sorted range-reject for ALL CModifier instances
    if (mod_id < data[0].id || mod_id > data[sz - 1].id) {
        *out_val = 0LL;
        IncStat(LocalStats().mod_range_rejects);
        return true;
    }

    // Tier 3: Universal baseline SSE2 4-wide linear scan for small CModifiers (size <= 8)
    if (sz <= 8) {
        const __m128i v_id = _mm_set1_epi32(static_cast<int32_t>(mod_id));
        int32_t i = 0;
        for (; i + 4 <= sz; i += 4) {
            const ModEntry* const p = data + i;
            const __m128i e0   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 0));
            const __m128i e1   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 1));
            const __m128i e2   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 2));
            const __m128i e3   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 3));
            const __m128i id01 = _mm_unpacklo_epi32(e0, e1);
            const __m128i id23 = _mm_unpacklo_epi32(e2, e3);
            const __m128i ids  = _mm_unpacklo_epi64(id01, id23);
            const int mask = _mm_movemask_epi8(_mm_cmpeq_epi32(ids, v_id));
            if (mask != 0) {
                unsigned long bit_pos = 0u;
                _BitScanForward(&bit_pos, static_cast<unsigned long>(mask));
                const int32_t hit_idx = i + static_cast<int32_t>(bit_pos >> 2u);
                if (ApplyModFlagsExact(mod_id, data[hit_idx].val, out_val)) {
                    IncStat(LocalStats().mod_sse2_hits);
                    return true;
                }
                return false;
            }
        }
        for (; i < sz; ++i) {
            if (data[i].id == mod_id) {
                if (ApplyModFlagsExact(mod_id, data[i].val, out_val)) {
                    IncStat(LocalStats().mod_sse2_hits);
                    return true;
                }
                return false;
            }
        }
        *out_val = 0LL;
        IncStat(LocalStats().mod_sse2_hits);
        return true;
    }

    return false;
}

bool TryFastScriptValEvalExt(const uint8_t* sv,
                             int64_t* out,
                             void* a3,
                             void* a4,
                             uint8_t a5) noexcept {
    if (!sv || !out) return false;
    if (g_trig_log_flag_slot && *g_trig_log_flag_slot != 0u) return false;

    // Only handle variable-lookup AST nodes (constants/random/formulas handled by caller).
    if (sv[9] != 0u || sv[11] != 0u ||
        *reinterpret_cast<const uint64_t*>(sv + 0xA8) != 0ULL ||
        sv[0x0A] != 0u ||
        *reinterpret_cast<const uint32_t*>(sv + 0x34) != 0x4C17u ||
        *reinterpret_cast<const uint32_t*>(sv + 0x38) != 0x4C17u) {
        return false;
    }

    const bool is_temp_only = (sv[0x0E] != 0u);
    const uint8_t* const def_sv = *reinterpret_cast<const uint8_t* const*>(sv + 0x48);
    if (def_sv != nullptr && def_sv[9] == 0u) {
        return false; // Bail to vanilla so non-constant / RNG ?default expressions preserve exact parity
    }
    if (is_temp_only && def_sv != nullptr) {
        return false; // Conservative bail on rare temp-only + ?default combination
    }
    if (a5 != 0u && g_fn_sv_special_token == nullptr) {
        return false;
    }

    const bool check_temp = is_temp_only || (*reinterpret_cast<const int32_t*>(sv + 0x64) == 0);
    const bool can_scope  = (!is_temp_only && g_fn_resolve_varmap != nullptr);
    if (!check_temp && !can_scope) {
        return false;
    }

    char name_buf[256];
    const char* nptr = nullptr;
    uint64_t    nlen = 0ULL;
    bool        is_static_base = false;
    if (!BuildVarNameOnStack(sv, a3, reinterpret_cast<const uint8_t*>(a4),
                             name_buf, nptr, nlen, is_static_base)) {
        return false;
    }

    const uint64_t base_len = *reinterpret_cast<const uint64_t*>(sv + 0x80);
    const uint64_t base_cap = *reinterpret_cast<const uint64_t*>(sv + 0x88);
    const char* const base_ptr = (base_cap > 0xFu)
        ? *reinterpret_cast<const char* const*>(sv + 0x70)
        : reinterpret_cast<const char*>(sv + 0x70);
    if (!base_ptr) {
        return false;
    }

    // 16K immutable CScriptedValue FNV-1a pre-hash + dyn_map negative bitmask slot
    uint32_t base_hash = 0u;
    uint32_t pre_ep_tag = 0u;
    SvPrehashSlot* const pre_slot = LookupOrPublishSvPrehash(sv, base_ptr, base_len, base_hash, pre_ep_tag);

    uint32_t hash_val = 0u;
    bool has_hash = false;
    if (is_static_base) {
        hash_val = base_hash;
        has_hash = true;
    }

    // Step 1: Temp variable map check (when temp-only or scope chain empty)
    if (check_temp) {
        const uint8_t* const tmap = GetTempVarMapFast();
        if (tmap == nullptr) {
            return false;
        }
        if (*reinterpret_cast<const int32_t*>(tmap + 0x20) > 0) {
            if (!has_hash) {
                hash_val = algo::Fnv1a32(nptr, static_cast<size_t>(nlen));
                has_hash = true;
            }
            const uint8_t* const hit = ProbeVarMapWithHash(
                reinterpret_cast<const RobinHoodVarMap*>(tmap + 0x10), nptr, nlen, hash_val);
            if (hit != nullptr) {
                *out = *reinterpret_cast<const int64_t*>(hit + 0x28);
                IncStat(LocalStats().sv_eval_ext_hits);
                return true;
            }
        }
        if (is_temp_only) {
            *out = 0LL;
            IncStat(LocalStats().sv_eval_ext_hits);
            return true;
        }
    }

    if (!can_scope) {
        return false;
    }

    // Step 2: Resolve scope CVariableMap + check immutable dyn_map negative bitmask
    int32_t out_a = 0, out_b = 0;
    uint64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0, p6 = 0;
    const uint8_t* const vm = g_fn_resolve_varmap(
        sv, a3, &out_a, &out_b, &p1, &p2, &p3, &p4, &p5, &p6);

    if (vm != nullptr) {
        const uint8_t* const dyn_map = *reinterpret_cast<const uint8_t* const*>(vm + 0x30);
        if (dyn_map != nullptr) {
            const int32_t dbit = ResolveDynMapBit(dyn_map);
            bool proven_absent = false;
            if (dbit >= 0 && pre_slot != nullptr &&
                pre_slot->state.load(std::memory_order_acquire) == pre_ep_tag &&
                pre_slot->sv_ptr == sv &&
                pre_slot->base_len == static_cast<uint32_t>(base_len) &&
                algo::SwarStrEq(base_ptr, pre_slot->key_copy, static_cast<size_t>(base_len))) {
                const uint32_t mask = pre_slot->dyn_neg_mask.load(std::memory_order_relaxed);
                if ((mask & (1u << static_cast<uint32_t>(dbit))) != 0u) {
                    proven_absent = true;
                }
            }
            if (!proven_absent) {
                if (algo::MsvcUnorderedMapFindFnv1a(dyn_map, base_ptr, base_len) != nullptr) {
                    return false; // Dynamic built-in variable -> vanilla evaluator
                }
                if (dbit >= 0 && pre_slot != nullptr &&
                    pre_slot->state.load(std::memory_order_acquire) == pre_ep_tag &&
                    pre_slot->sv_ptr == sv &&
                    pre_slot->base_len == static_cast<uint32_t>(base_len) &&
                    algo::SwarStrEq(base_ptr, pre_slot->key_copy, static_cast<size_t>(base_len))) {
                    pre_slot->dyn_neg_mask.fetch_or(1u << static_cast<uint32_t>(dbit), std::memory_order_relaxed);
                }
            }
        }
    }

    // Step 3: Special token resolution (`a5 != 0`, runs for both vm == nullptr and dyn_map miss)
    if (a5 != 0u) {
        void* const tok = g_fn_sv_special_token(sv, a3);
        if (tok != nullptr) {
            if (!g_fn_sv_convert_token) {
                return false;
            }
            g_fn_sv_convert_token(out, tok);
            IncStat(LocalStats().sv_eval_ext_hits);
            return true;
        }
    }

    // Step 4: Scope variable map direct Robin-Hood probe (always live, immune to unhooked mutators)
    if (vm != nullptr && *reinterpret_cast<const int32_t*>(vm + 0x20) > 0) {
        if (!has_hash) {
            hash_val = algo::Fnv1a32(nptr, static_cast<size_t>(nlen));
            has_hash = true;
        }
        const uint8_t* const hit = ProbeVarMapWithHash(
            reinterpret_cast<const RobinHoodVarMap*>(vm + 0x10), nptr, nlen, hash_val);
        if (hit != nullptr) {
            *out = *reinterpret_cast<const int64_t*>(hit + 0x28);
            IncStat(LocalStats().sv_eval_ext_hits);
            return true;
        }
    }

    // Step 5: Miss -> return constant `?default` (`*(sv + 0x48)`) or 0
    if (def_sv != nullptr) {
        *out = *reinterpret_cast<const int64_t*>(def_sv + 0x40);
        IncStat(LocalStats().sv_eval_ext_hits);
        return true;
    }

    *out = 0LL;
    IncStat(LocalStats().sv_eval_ext_hits);
    return true;
}

bool TryFastStrHashMapFind(const void* map_raw, const void* key_str_raw, void** out_result) noexcept {
    if (!map_raw || !key_str_raw || !out_result) return false;
    const auto* const map     = reinterpret_cast<const uint8_t*>(map_raw);
    const auto* const key_str = reinterpret_cast<const uint8_t*>(key_str_raw);

    const uint32_t cap = *reinterpret_cast<const uint32_t*>(map + 4);
    const uint8_t* const* const buckets = *reinterpret_cast<const uint8_t* const* const*>(map + 8);
    if (cap == 0u || !buckets) {
        return false;
    }

    const uint64_t key_len = *reinterpret_cast<const uint64_t*>(key_str + 0x10);
    const uint64_t key_cap = *reinterpret_cast<const uint64_t*>(key_str + 0x18);
    const char* const kptr = (key_cap > 0xFu)
        ? *reinterpret_cast<const char* const*>(key_str)
        : reinterpret_cast<const char*>(key_str);
    if (!kptr) {
        return false;
    }

    // 64-entry direct-mapped TLS cache of pure immutable (string -> Hash61) only; NEVER caches raw void*!
    uint32_t h = 0u;
    if (key_len <= kStrHashCacheMaxKey) {
        uint32_t sample0 = 0u;
        uint32_t sample1 = 0u;
        if (key_len >= 8ULL) {
            std::memcpy(&sample0, kptr, 4u);
            std::memcpy(&sample1, kptr + key_len - 4u, 4u);
        } else if (key_len >= 4ULL) {
            std::memcpy(&sample0, kptr, 4u);
            sample1 = static_cast<uint32_t>(static_cast<uint8_t>(kptr[key_len - 1u]));
        } else if (key_len > 0ULL) {
            sample0 = static_cast<uint32_t>(static_cast<uint8_t>(kptr[0]));
            sample1 = static_cast<uint32_t>(static_cast<uint8_t>(kptr[key_len - 1u]));
        }
        const uint64_t mix =
            (key_len * 0x9E3779B97F4A7C15ULL) ^
            (static_cast<uint64_t>(sample0) | (static_cast<uint64_t>(sample1) << 32u));
        const uint32_t slot_idx =
            static_cast<uint32_t>((mix * 0x9E3779B97F4A7C15ULL) >> 58u) & kStrHashCacheMask;

        StrHashCacheEntry& e = t_strhash_cache.slots[slot_idx];
        const uint32_t len_tag = static_cast<uint32_t>(key_len) + 1u;
        if (e.key_len_plus1 == len_tag &&
            e.sample0 == sample0 &&
            e.sample1 == sample1 &&
            algo::SwarStrEq(kptr, e.key_copy, static_cast<size_t>(key_len))) {
            h = e.hash61;
            IncStat(LocalStats().strhash_cache_hits);
        } else {
            h = Hash61Exact(kptr);
            e.key_len_plus1 = len_tag;
            e.hash61        = h;
            e.sample0       = sample0;
            e.sample1       = sample1;
            if (key_len > 0ULL) {
                std::memcpy(e.key_copy, kptr, static_cast<size_t>(key_len));
            }
        }
    } else {
        h = Hash61Exact(kptr);
    }

    // Always walk the live bucket chain (0 UAF risk on mutable maps)
    const uint32_t bidx = ((cap & (cap - 1u)) == 0u) ? (h & (cap - 1u)) : (h % cap);
    const uint8_t* node = buckets[bidx];
    void* found = nullptr;

    while (node != nullptr) {
        uint8_t* const val = *reinterpret_cast<uint8_t* const*>(node);
        const uint8_t* const s = val + 0x10;
        const uint64_t slen = *reinterpret_cast<const uint64_t*>(s + 0x10);
        if (slen == key_len) {
            if (key_len == 0ULL) {
                found = val;
                break;
            }
            const uint64_t scap = *reinterpret_cast<const uint64_t*>(s + 0x18);
            const char* const sptr = (scap > 0xFu)
                ? *reinterpret_cast<const char* const*>(s)
                : reinterpret_cast<const char*>(s);
            if (algo::SwarStrEq(sptr, kptr, static_cast<size_t>(key_len))) {
                found = val;
                break;
            }
        }
        node = *reinterpret_cast<const uint8_t* const*>(node + 8);
    }

    *out_result = found;
    return true;
}

bool TryFastTradeEligibleScan(void* ctx_raw, const int32_t* range) noexcept {
    if (!ctx_raw || !range || !g_gamestate_slot || !g_fn_arr24_resize ||
        !g_off_gs_tag_to_idx || !g_off_gs_countries) {
        return false;
    }

    const int32_t start_i = range[0];
    const int32_t end_i   = range[1];
    if (start_i == end_i) {
        IncStat(LocalStats().trade_scan_fast_hits);
        return true;
    }

    const uint8_t* const gs = *g_gamestate_slot;
    if (!gs) return false;

    auto* const ctx = reinterpret_cast<uint8_t*>(ctx_raw);
    const uint8_t* const* const countries_src =
        *reinterpret_cast<const uint8_t* const* const*>(*reinterpret_cast<const uint8_t* const*>(ctx + 0x00));
    uint8_t* const out_arr = *reinterpret_cast<uint8_t* const*>(ctx + 0x08);
    uint8_t* const r13_obj = *reinterpret_cast<uint8_t* const*>(ctx + 0x10);
    auto* const spinlock   = *reinterpret_cast<std::atomic<int32_t>* const*>(ctx + 0x18);

    void* const* const ptr_tbl =
        *reinterpret_cast<void* const* const*>(*reinterpret_cast<const uint8_t* const*>(r13_obj + 0x00));
    auto* const total_cnt_atom = *reinterpret_cast<std::atomic<int32_t>* const*>(r13_obj + 0x08);

    const uint32_t* const tag_to_idx = *reinterpret_cast<const uint32_t* const*>(gs + g_off_gs_tag_to_idx);
    const uint8_t* const* const all_countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_off_gs_countries);

    TradeScanTlsState& tls = t_trade_tls;
    int32_t total_matched = 0;

    try {
        tls.Prepare();

        for (int32_t i = start_i; i != end_i; ++i) {
            const uint8_t* const ctry = countries_src[i];
            const uint32_t c_raw = *reinterpret_cast<const uint32_t*>(ctry + 8);
            const int32_t  c_idx = (c_raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[c_raw]);
            void* const self_ptr = ptr_tbl[c_idx];
            if (!self_ptr) continue;

            const uint8_t* const sub = *reinterpret_cast<const uint8_t* const*>(ctry + 0x11F8);
            const int32_t rcnt = *reinterpret_cast<const int32_t*>(sub + 0x794);
            if (rcnt <= 0) continue;

            uint8_t* const* const routes = *reinterpret_cast<uint8_t* const* const*>(sub + 0x788);
            const uint8_t* const dip     = *reinterpret_cast<const uint8_t* const*>(ctry + 0xF88);
            const uint8_t* const* const rels = *reinterpret_cast<const uint8_t* const* const*>(dip + 8);

            const int32_t        c_ti_cnt = *reinterpret_cast<const int32_t*>(ctry + 0xFC);
            const int64_t* const c_ti_arr = *reinterpret_cast<const int64_t* const*>(ctry + 0xF0);

            // Clear per-country 512-bit seen & can_trade BitMatrix rows (128 bytes in L1D)
            tls.row_bits.ClearAll();

            // Prime 3-stage deep MLP prefetch pipeline
            const int32_t p8_lim = (rcnt < 8) ? rcnt : 8;
            for (int32_t p = 0; p < p8_lim; ++p) {
                if (uint8_t* const rp = routes[p]) {
                    _mm_prefetch(reinterpret_cast<const char*>(rp), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(rp + 0x40), _MM_HINT_T0);
                }
            }
            uint64_t prime_seen[8]{};
            const int32_t p5_lim = (rcnt < 5) ? rcnt : 5;
            for (int32_t p = 0; p < p5_lim; ++p) {
                if (uint8_t* const rp = routes[p]) {
                    const uint32_t oraw = *reinterpret_cast<const uint32_t*>(rp + 0x34);
                    const int32_t  oidx = (oraw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[oraw]);
                    if (static_cast<uint32_t>(oidx) < 512u) {
                        const uint32_t w = static_cast<uint32_t>(oidx) >> 6u;
                        const uint64_t bit = 1ULL << (static_cast<uint32_t>(oidx) & 63u);
                        if ((prime_seen[w] & bit) != 0ULL) continue;
                        prime_seen[w] |= bit;
                    }
                    if (oidx >= 0) {
                        if (const uint8_t* const relp = rels[oidx]) {
                            _mm_prefetch(reinterpret_cast<const char*>(relp + 0x2E8), _MM_HINT_T0);
                            _mm_prefetch(reinterpret_cast<const char*>(relp + 0x260), _MM_HINT_T0);
                            _mm_prefetch(reinterpret_cast<const char*>(relp + 0x50),  _MM_HINT_T0);
                            _mm_prefetch(reinterpret_cast<const char*>(relp + 0x1F0), _MM_HINT_T0);
                        }
                    }
                }
            }

            int32_t last_o_idx = -1;
            uint8_t last_can   = 0u;

            for (int32_t k = 0; k < rcnt; ++k) {
                // Stage 0 (k+8): prefetch future CTradeRoute
                if (k + 8 < rcnt) {
                    if (uint8_t* const r8 = routes[k + 8]) {
                        _mm_prefetch(reinterpret_cast<const char*>(r8), _MM_HINT_T0);
                        _mm_prefetch(reinterpret_cast<const char*>(r8 + 0x40), _MM_HINT_T0);
                    }
                }
                // Stage 1 (k+5): prefetch CDiplomaticRelation lines only for uncached partners
                if (k + 5 < rcnt) {
                    if (uint8_t* const r5 = routes[k + 5]) {
                        const uint32_t o5_raw = *reinterpret_cast<const uint32_t*>(r5 + 0x34);
                        const int32_t  o5_idx = (o5_raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[o5_raw]);
                        if (o5_idx >= 0 &&
                            (static_cast<uint32_t>(o5_idx) >= 512u ||
                             !tls.row_bits.TestUnchecked(0u, static_cast<size_t>(o5_idx)))) {
                            if (const uint8_t* const rel5 = rels[o5_idx]) {
                                _mm_prefetch(reinterpret_cast<const char*>(rel5 + 0x2E8), _MM_HINT_T0);
                                _mm_prefetch(reinterpret_cast<const char*>(rel5 + 0x260), _MM_HINT_T0);
                                _mm_prefetch(reinterpret_cast<const char*>(rel5 + 0x50),  _MM_HINT_T0);
                                _mm_prefetch(reinterpret_cast<const char*>(rel5 + 0x1F0), _MM_HINT_T0);
                            }
                        }
                    }
                }
                // Stage 2 (k+2): prefetch war[0x49] & tgt_obj[0x2D0] only for uncached non-blocked relations
                if (k + 2 < rcnt && c_ti_cnt != 0) {
                    if (uint8_t* const r2 = routes[k + 2]) {
                        const uint32_t o2_raw = *reinterpret_cast<const uint32_t*>(r2 + 0x34);
                        const int32_t  o2_idx = (o2_raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[o2_raw]);
                        if (o2_idx >= 0 &&
                            (static_cast<uint32_t>(o2_idx) >= 512u ||
                             !tls.row_bits.TestUnchecked(0u, static_cast<size_t>(o2_idx)))) {
                            if (const uint8_t* const rel2 = rels[o2_idx]) {
                                const uint64_t bf2 =
                                    *reinterpret_cast<const uint64_t*>(rel2 + 0x2F8) |
                                    *reinterpret_cast<const uint64_t*>(rel2 + 0x260) |
                                    *reinterpret_cast<const uint64_t*>(rel2 + 0x268);
                                if (bf2 == 0ULL) {
                                    if (const uint8_t* const w2 = *reinterpret_cast<const uint8_t* const*>(rel2 + 0x2E8)) {
                                        _mm_prefetch(reinterpret_cast<const char*>(w2 + 0x40), _MM_HINT_T0);
                                    }
                                    if (const uint8_t* const t2 = *reinterpret_cast<const uint8_t* const*>(rel2 + 0x1F0)) {
                                        _mm_prefetch(reinterpret_cast<const char*>(t2 + 0x2D0), _MM_HINT_T0);
                                    }
                                }
                            }
                        }
                    }
                }

                // Stage 3 (k): evaluate with BitMatrix512 row memoization
                uint8_t* const route = routes[k];
                if (!route) continue;
                const uint32_t o_raw = *reinterpret_cast<const uint32_t*>(route + 0x34);
                const int32_t  o_idx = (o_raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[o_raw]);

                uint8_t can_trade = 0u;
                if (static_cast<uint32_t>(o_idx) < 512u) {
                    const size_t col = static_cast<size_t>(o_idx);
                    if (tls.row_bits.TestUnchecked(0u, col)) {
                        can_trade = tls.row_bits.TestUnchecked(1u, col) ? 1u : 0u;
                    } else {
                        can_trade = EvalCanTradeRelation(
                            rels[o_idx], c_raw, c_ti_cnt, c_ti_arr, o_raw, o_idx, tag_to_idx, all_countries);
                        tls.row_bits.Set(0u, col);
                        if (can_trade != 0u) {
                            tls.row_bits.Set(1u, col);
                        }
                    }
                } else if (o_idx == last_o_idx) {
                    can_trade = last_can;
                } else {
                    can_trade = EvalCanTradeRelation(
                        rels[o_idx], c_raw, c_ti_cnt, c_ti_arr, o_raw, o_idx, tag_to_idx, all_countries);
                    last_o_idx = o_idx;
                    last_can   = can_trade;
                }

                if (can_trade == 0u) continue;

                ++total_matched;
                if (route[0x78] == 0u) continue;

                void* const other_ptr = ptr_tbl[o_idx];
                if (!other_ptr) {
                    route[0x78] = 0u;
                    continue;
                }
                tls.local_items.push_back(TradePairItem24{ other_ptr, self_ptr, route });
            }
        }
    } catch (...) {
        tls.local_items.clear();
        return false;
    }

    if (total_matched != 0) {
        total_cnt_atom->fetch_add(total_matched, std::memory_order_acq_rel);
    }

    const int32_t local_cnt = static_cast<int32_t>(tls.local_items.size());
    if (local_cnt > 0) {
        for (;;) {
            if (spinlock->load(std::memory_order_relaxed) == 0) {
                int32_t exp = 0;
                if (spinlock->compare_exchange_weak(exp, 1, std::memory_order_acquire, std::memory_order_relaxed)) {
                    break;
                }
            }
            _mm_pause();
        }
        const int32_t old_sz = *reinterpret_cast<const int32_t*>(out_arr + 0x0C);
        g_fn_arr24_resize(out_arr, old_sz + local_cnt);
        auto* const dst_base = *reinterpret_cast<TradePairItem24* const*>(out_arr);
        std::memcpy(dst_base + old_sz, tls.local_items.data(),
                    static_cast<size_t>(local_cnt) * sizeof(TradePairItem24));
        spinlock->store(0, std::memory_order_release);
    }

    IncStat(LocalStats().trade_scan_fast_hits);
    return true;
}

void InstallJzmcAccelHooks(uintptr_t base,
                           const hoi4_sigs::ResolvedSigs& sigs,
                           uint32_t& hooks_installed,
                           uint32_t& hooks_failed) noexcept {
    // Bind read-only runtime pointers from ResolvedSigs
    g_mod_def_db_slot    = sigs.rva_mod_def_db_ptr  ? reinterpret_cast<const uint8_t* const*>(base + sigs.rva_mod_def_db_ptr)  : nullptr;
    g_dlc_mask_fn_slot   = sigs.rva_dlc_mask_fn_ptr ? reinterpret_cast<FnGetDlcMask const*>(base + sigs.rva_dlc_mask_fn_ptr)   : nullptr;
    g_hoi4_tls_index_slot = sigs.rva_hoi4_tls_index ? reinterpret_cast<const uint32_t*>(base + sigs.rva_hoi4_tls_index)        : nullptr;
    g_trig_log_flag_slot = sigs.rva_trig_log_flag   ? reinterpret_cast<const uint8_t*>(base + sigs.rva_trig_log_flag)          : nullptr;
    g_fn_get_temp_varmap = sigs.rva_get_temp_varmap ? reinterpret_cast<FnGetTempVarMap>(base + sigs.rva_get_temp_varmap)       : nullptr;
    g_fn_resolve_varmap  = sigs.rva_resolve_varmap  ? reinterpret_cast<FnResolveVarMap>(base + sigs.rva_resolve_varmap)        : nullptr;
    g_fn_varmap_get_or_ins = sigs.rva_varmap_get_or_ins ? reinterpret_cast<FnVarMapGetOrIns>(base + sigs.rva_varmap_get_or_ins) : nullptr;
    g_fn_varmap_clear_arr  = sigs.rva_varmap_clear_arr  ? reinterpret_cast<FnVarMapClearArr>(base + sigs.rva_varmap_clear_arr)  : nullptr;
    g_fn_sv_special_token  = sigs.rva_sv_special_token  ? reinterpret_cast<FnSvSpecialToken>(base + sigs.rva_sv_special_token)  : nullptr;
    g_fn_eval_sv         = sigs.rva_script_val_eval ? reinterpret_cast<FnScriptValEval>(base + sigs.rva_script_val_eval)       : nullptr;

    g_gamestate_slot     = sigs.rva_gamestate_ptr ? reinterpret_cast<const uint8_t* const*>(base + sigs.rva_gamestate_ptr) : nullptr;
    g_off_gs_tag_to_idx  = sigs.off_gs_tag_to_idx;
    g_off_gs_countries   = sigs.off_gs_countries;
    g_fn_arr24_resize    = sigs.rva_arr24_resize ? reinterpret_cast<FnArr24Resize>(base + sigs.rva_arr24_resize) : nullptr;

    ExtractSpecialTokenConverter(base, sigs);

    // D1: J-ZMC Modifier Shadow lifecycle hooks (require all 4 hooks for strict coherency!)
    if (sigs.rva_ctry_calc_modifier && sigs.near_ctry_calc_modifier >= 5u &&
        sigs.rva_mod_add_single && sigs.near_mod_add_single >= 5u &&
        sigs.rva_mod_clear && sigs.near_mod_clear >= 5u &&
        sigs.rva_mod_dtor && sigs.near_mod_dtor >= 5u) {
        // Install invalidators FIRST so no published shadow can ever miss a mutation!
        const bool ok_add = InstallOneInlineHook(
            base, "HOI4_JZMC_ModAddSingle", sigs.rva_mod_add_single, sigs.near_mod_add_single,
            reinterpret_cast<void*>(&DetourModifierAddSingle),
            reinterpret_cast<void**>(&g_orig_mod_add_single),
            hooks_installed, hooks_failed);
        const bool ok_clr = InstallOneInlineHook(
            base, "HOI4_JZMC_ModClear", sigs.rva_mod_clear, sigs.near_mod_clear,
            reinterpret_cast<void*>(&DetourModifierClear),
            reinterpret_cast<void**>(&g_orig_mod_clear),
            hooks_installed, hooks_failed);
        const bool ok_dtor = InstallOneInlineHook(
            base, "HOI4_JZMC_ModDtor", sigs.rva_mod_dtor, sigs.near_mod_dtor,
            reinterpret_cast<void*>(&DetourModifierDtor),
            reinterpret_cast<void**>(&g_orig_mod_dtor),
            hooks_installed, hooks_failed);
        if (ok_add && ok_clr && ok_dtor) {
            InstallOneInlineHook(
                base, "HOI4_JZMC_CountryCalcModifier", sigs.rva_ctry_calc_modifier, sigs.near_ctry_calc_modifier,
                reinterpret_cast<void*>(&DetourCountryCalcModifier),
                reinterpret_cast<void**>(&g_orig_ctry_calc_mod),
                hooks_installed, hooks_failed);
        }
    }

    // D1: Non-Tooltip CDynamicModifierContainer::AddToModifier (only hook if all helpers verified!)
    if (sigs.rva_dyn_mod_add_to && sigs.near_dyn_mod_add_to >= 5u &&
        ExtractDynModAddToHelpers(base, sigs)) {
        InstallOneInlineHook(
            base, "HOI4_JZMC_DynModAddTo", sigs.rva_dyn_mod_add_to, sigs.near_dyn_mod_add_to,
            reinterpret_cast<void*>(&DetourDynModAddToModifier),
            reinterpret_cast<void**>(&g_orig_dyn_mod_add_to),
            hooks_installed, hooks_failed);
    }

    // D2: Zero-Alloc Stack CScriptedValue::GetOrCreateVariable & ClearVariable
    if (sigs.rva_sv_get_or_create_var && sigs.near_sv_get_or_create_var >= 5u &&
        g_fn_varmap_get_or_ins != nullptr) {
        InstallOneInlineHook(
            base, "HOI4_JZMC_SvGetOrCreateVar", sigs.rva_sv_get_or_create_var, sigs.near_sv_get_or_create_var,
            reinterpret_cast<void*>(&DetourSvGetOrCreateVar),
            reinterpret_cast<void**>(&g_orig_sv_get_or_create),
            hooks_installed, hooks_failed);
    }
    if (sigs.rva_sv_clear_var && sigs.near_sv_clear_var >= 5u &&
        g_fn_resolve_varmap != nullptr && g_fn_varmap_clear_arr != nullptr) {
        InstallOneInlineHook(
            base, "HOI4_JZMC_SvClearVar", sigs.rva_sv_clear_var, sigs.near_sv_clear_var,
            reinterpret_cast<void*>(&DetourSvClearVar),
            reinterpret_cast<void**>(&g_orig_sv_clear_var),
            hooks_installed, hooks_failed);
    }
}

void OnJzmcSessionReset() noexcept {
    // 1. Invalidate all J-ZMC modifier shadows under writer lock + seqlock
    LockShadowWriter();
    for (uint32_t i = 0u; i < kShadowSlots; ++i) {
        JzmcShadowSlot& slot = g_shadow_slots[i];
        const uint32_t sq = slot.seq.load(std::memory_order_relaxed);
        slot.seq.store(sq + 1u, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        g_shadow_keys[i].store(0u, std::memory_order_relaxed);
        slot.slot_key.store(0u, std::memory_order_relaxed);
        std::atomic_ref<uint32_t>(slot.valid).store(0u, std::memory_order_relaxed);
        std::atomic_ref<const ModEntry*>(slot.snap_data).store(nullptr, std::memory_order_relaxed);
        std::atomic_ref<int32_t>(slot.snap_size).store(0, std::memory_order_relaxed);
        slot.seq.store(sq + 2u, std::memory_order_release);
    }
    g_shadow_active_hint.store(0u, std::memory_order_release);
    UnlockShadowWriter();

    // 2. Clear modifier definition flags cache (thread-safe under reset lock)
    while (g_mod_flags_reset_lock.test_and_set(std::memory_order_acquire)) {
        _mm_pause();
    }
    for (uint32_t i = 0u; i < kMaxCachedModIds; ++i) {
        std::atomic_ref<uint8_t>(g_mod_flags[i]).store(0u, std::memory_order_relaxed);
    }
    g_cached_db_ptr.store(nullptr, std::memory_order_release);
    g_cached_dlc_mask.store(0xFFFFFFFFu, std::memory_order_release);
    g_mod_flags_reset_lock.clear(std::memory_order_release);

    // 3. Clear registered dyn_map descriptors
    while (g_dyn_map_lock.test_and_set(std::memory_order_acquire)) {
        _mm_pause();
    }
    for (uint32_t i = 0u; i < kMaxDynMaps; ++i) {
        g_dyn_maps[i].ptr.store(0u, std::memory_order_relaxed);
        g_dyn_maps[i].buckets.store(0u, std::memory_order_relaxed);
        g_dyn_maps[i].size.store(0u, std::memory_order_relaxed);
    }
    g_dyn_map_lock.clear(std::memory_order_release);

    // 4. O(1) invalidate 16K SvPrehash table and bump telemetry epoch
    g_session_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_varmap_epoch.fetch_add(1u, std::memory_order_acq_rel);
}

void BumpVarMapEpoch() noexcept {
    g_varmap_epoch.fetch_add(1u, std::memory_order_release);
}

void GetJzmcAccelStats(JzmcAccelStats& out) noexcept {
    out = JzmcAccelStats{};
    for (uint32_t i = 0u; i < kStatShards; ++i) {
        const JzmcStatShard& s = g_stat_shards[i];
        out.jzmc_shadow_hits         += s.jzmc_shadow_hits.load(std::memory_order_relaxed);
        out.jzmc_zero_rejects        += s.jzmc_zero_rejects.load(std::memory_order_relaxed);
        out.mod_range_rejects        += s.mod_range_rejects.load(std::memory_order_relaxed);
        out.mod_sse2_hits            += s.mod_sse2_hits.load(std::memory_order_relaxed);
        out.dyn_mod_notooltip_skips  += s.dyn_mod_notooltip_skips.load(std::memory_order_relaxed);
        out.sv_get_create_stack_hits += s.sv_get_create_stack_hits.load(std::memory_order_relaxed);
        out.sv_clear_stack_hits      += s.sv_clear_stack_hits.load(std::memory_order_relaxed);
        out.sv_eval_ext_hits         += s.sv_eval_ext_hits.load(std::memory_order_relaxed);
        out.strhash_cache_hits       += s.strhash_cache_hits.load(std::memory_order_relaxed);
        out.trade_scan_fast_hits     += s.trade_scan_fast_hits.load(std::memory_order_relaxed);
    }
}

// =============================================================================
// Offline Bit-Exact Verification Suite (D1 + D2 + D3 + D4)
// =============================================================================
bool RunJzmcAccelUnitTests() noexcept {
    // Save & restore any bound globals so offline test is strictly isolated.
    const auto saved_db_slot   = g_mod_def_db_slot;
    const auto saved_dlc_slot  = g_dlc_mask_fn_slot;

    // --- Test 1: D1 J-ZMC 512B shadow + range-reject + SSE2 small scan + clamp/DLC parity ---
    {
        static uint32_t s_fake_dlc = 0x05u;
        static const FnGetDlcMask s_fake_dlc_fn = +[]() noexcept -> uint32_t { return s_fake_dlc; };
        std::vector<uint8_t> fake_db(1024u * 0x78u, 0u);
        // ID 10: normal (no DLC, no clamp)
        // ID 20: clamped [0, 100000] (bit 4 in flags+0x60)
        *reinterpret_cast<uint32_t*>(fake_db.data() + 20u * 0x78u + 0x60u) = (1u << 4u);
        // ID 30: requires DLC bit 0x02 (not owned -> must return 0!)
        *reinterpret_cast<uint32_t*>(fake_db.data() + 30u * 0x78u + 0x68u) = 0x02u;
        // ID 400: requires DLC bit 0x04 (owned) + clamped
        *reinterpret_cast<uint32_t*>(fake_db.data() + 400u * 0x78u + 0x60u) = (1u << 4u);
        *reinterpret_cast<uint32_t*>(fake_db.data() + 400u * 0x78u + 0x68u) = 0x04u;

        const uint8_t* db_ptr = fake_db.data();
        g_mod_def_db_slot  = &db_ptr;
        g_dlc_mask_fn_slot = &s_fake_dlc_fn;
        OnJzmcSessionReset();

        // 1a. Large modifier with J-ZMC shadow published
        ModEntry large_entries[12]{
            { 10u, 0u, -50000LL },
            { 20u, 0u, 250000LL },  // clamps to 100000
            { 30u, 0u, 77777LL },   // DLC blocked -> 0
            { 65u, 0u, 12345LL },
            { 128u, 0u, -1LL },
            { 200u, 0u, 5000000000LL }, // > INT32_MAX (64-bit check!)
            { 255u, 0u, 1LL },
            { 300u, 0u, 2LL },
            { 350u, 0u, 3LL },
            { 400u, 0u, -999LL },   // clamps to 0
            { 500u, 0u, 42LL },
            { 900u, 0u, 999LL }
        };
        CModifierView mv_large{ large_entries, 16, 12 };
        PublishJzmcModifierShadow(&mv_large);

        int64_t v = -1LL;
        if (!TryJzmcModifierGetValue(&mv_large, 10u, &v) || v != -50000LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 20u, &v) || v != 100000LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 30u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 200u, &v) || v != 5000000000LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 400u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 900u, &v) || v != 999LL) return false;
        // Misses inside and outside range
        if (!TryJzmcModifierGetValue(&mv_large, 5u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 999u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 129u, &v) || v != 0LL) return false;

        // Mutation invalidation check
        InvalidateJzmcModifierShadow(&mv_large);
        if (TryJzmcModifierGetValue(&mv_large, 200u, &v)) return false; // sz=12 > 8, no shadow -> must fall back!
        if (!TryJzmcModifierGetValue(&mv_large, 5u, &v) || v != 0LL) return false; // universal range reject still hits!

        // 1b. Small modifier (size <= 8) baseline SSE2 4-wide scan without J-ZMC shadow
        for (int32_t sz = 1; sz <= 8; ++sz) {
            CModifierView mv_small{ large_entries, 16, sz };
            for (int32_t k = 0; k < sz; ++k) {
                int64_t got = -1LL;
                if (!TryJzmcModifierGetValue(&mv_small, large_entries[k].id, &got)) return false;
                int64_t exp = large_entries[k].val;
                if (large_entries[k].id == 20u) exp = 100000LL;
                if (large_entries[k].id == 30u) exp = 0LL;
                if (got != exp) return false;
            }
            int64_t miss_v = -1LL;
            if (!TryJzmcModifierGetValue(&mv_small, 15u, &miss_v) || miss_v != 0LL) return false;
        }
    }

    // --- Test 2: D3 CPdxStringHashMap::Find 64-entry TLS Hash61 cache + live bucket mutation safety ---
    {
        alignas(8) uint8_t val1[0x40]{};
        alignas(8) uint8_t val2[0x40]{};
        alignas(8) uint8_t val3[0x40]{};
        auto init_sso = [](uint8_t* str_addr, const char* s) {
            const size_t n = std::strlen(s);
            std::memset(str_addr, 0, 32u);
            std::memcpy(str_addr, s, n);
            *reinterpret_cast<uint64_t*>(str_addr + 0x10) = static_cast<uint64_t>(n);
            *reinterpret_cast<uint64_t*>(str_addr + 0x18) = 15ULL;
        };
        init_sso(val1 + 0x10, "GFX_btn_ok");
        init_sso(val2 + 0x10, "GFX_btn_no");
        init_sso(val3 + 0x10, "GFX_btn_ok");

        const uint32_t cap = 16u;
        const uint8_t* buckets[16]{};
        alignas(8) uint8_t node1[16]{};
        alignas(8) uint8_t node2[16]{};
        *reinterpret_cast<uint8_t**>(node1) = val1;
        *reinterpret_cast<uint8_t**>(node2) = val2;
        const uint32_t b1 = Hash61Exact("GFX_btn_ok") & 15u;
        const uint32_t b2 = Hash61Exact("GFX_btn_no") & 15u;
        buckets[b1] = node1;
        if (b2 == b1) {
            *reinterpret_cast<uint8_t**>(node1 + 8) = node2;
        } else {
            buckets[b2] = node2;
        }

        alignas(8) uint8_t fake_map[0x28]{};
        *reinterpret_cast<uint32_t*>(fake_map + 0) = 2u;
        *reinterpret_cast<uint32_t*>(fake_map + 4) = cap;
        *reinterpret_cast<const uint8_t* const**>(fake_map + 8) = buckets;

        alignas(8) uint8_t k_ok[32]{}, k_no[32]{}, k_miss[32]{};
        init_sso(k_ok, "GFX_btn_ok");
        init_sso(k_no, "GFX_btn_no");
        init_sso(k_miss, "GFX_missing");

        void* res = nullptr;
        // Miss + TLS Hash61 populate + TLS Hash61 hit
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != val1) return false;
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != val1) return false;
        if (!TryFastStrHashMapFind(fake_map, k_no, &res) || res != val2) return false;
        if (!TryFastStrHashMapFind(fake_map, k_miss, &res) || res != nullptr) return false;
        if (!TryFastStrHashMapFind(fake_map, k_miss, &res) || res != nullptr) return false;

        // Replace node1's value in-place WITHOUT changing map size or bucket head -> MUST see val3!
        *reinterpret_cast<uint8_t**>(node1) = val3;
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != val3) return false;

        // Delete node1 from live bucket WITHOUT changing map size -> MUST immediately return nullptr!
        buckets[b1] = (b2 == b1) ? node2 : nullptr;
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != nullptr) return false;

        // Delete chained tail node (head & map size unchanged) -> MUST immediately return nullptr!
        *reinterpret_cast<uint8_t**>(node1) = val1;
        *reinterpret_cast<uint8_t**>(node1 + 8) = node2;
        buckets[b2] = node1;
        if (!TryFastStrHashMapFind(fake_map, k_no, &res) || res != val2) return false;
        *reinterpret_cast<uint8_t**>(node1 + 8) = nullptr;
        if (!TryFastStrHashMapFind(fake_map, k_no, &res) || res != nullptr) return false;
    }

    // --- Test 3: D2 SvPrehashSlot SSO key-content change (ABA) & non-constant ?default bail ---
    {
        alignas(16) uint8_t fake_sv[0xB0]{};
        char* const sso_buf = reinterpret_cast<char*>(fake_sv + 0x70);
        std::memcpy(sso_buf, "alpha_var", 10u);

        uint32_t h1 = 0u, ep1 = 0u;
        SvPrehashSlot* const s1 = LookupOrPublishSvPrehash(fake_sv, sso_buf, 9ULL, h1, ep1);
        if (!s1 || h1 != algo::Fnv1a32("alpha_var", 9u)) return false;

        // Same key -> hits cached slot and returns exact hash
        uint32_t h1_again = 0u, ep1_again = 0u;
        SvPrehashSlot* const s1_again = LookupOrPublishSvPrehash(fake_sv, sso_buf, 9ULL, h1_again, ep1_again);
        if (s1_again != s1 || h1_again != h1 || ep1_again != ep1) return false;

        // Mutate SSO bytes IN-PLACE at exact same (sv, base_ptr, base_len) -> MUST NOT return stale hash!
        std::memcpy(sso_buf, "omega_var", 10u);
        uint32_t h2 = 0u, ep2 = 0u;
        SvPrehashSlot* const s2 = LookupOrPublishSvPrehash(fake_sv, sso_buf, 9ULL, h2, ep2);
        const uint32_t exp_h2 = algo::Fnv1a32("omega_var", 9u);
        if (s2 != nullptr || h2 != exp_h2 || h2 == h1) return false;

        // Long key (> 32 bytes) -> bypasses cache cleanly and computes exact FNV-1a
        const char* const long_key = "this_scripted_variable_name_exceeds_thirty_two_bytes";
        uint32_t h_long = 0u, ep_long = 0u;
        SvPrehashSlot* const s_long = LookupOrPublishSvPrehash(
            fake_sv, long_key, std::strlen(long_key), h_long, ep_long);
        if (s_long != nullptr || h_long != algo::Fnv1a32(long_key, std::strlen(long_key))) return false;

        // Non-constant ?default (`def_sv[9] == 0`) -> TryFastScriptValEvalExt MUST bail to vanilla!
        alignas(16) uint8_t eval_sv[0xB0]{};
        alignas(16) uint8_t dyn_def_sv[0x50]{};
        *reinterpret_cast<uint32_t*>(eval_sv + 0x34) = 0x4C17u;
        *reinterpret_cast<uint32_t*>(eval_sv + 0x38) = 0x4C17u;
        *reinterpret_cast<const uint8_t**>(eval_sv + 0x48) = dyn_def_sv;
        dyn_def_sv[9] = 0u; // non-constant / RNG expression
        int64_t eval_out = 0LL;
        if (TryFastScriptValEvalExt(eval_sv, &eval_out, nullptr, nullptr, 0u)) return false;

        const uint64_t vep1 = g_varmap_epoch.load(std::memory_order_acquire);
        BumpVarMapEpoch();
        if (g_varmap_epoch.load(std::memory_order_acquire) != vep1 + 1u) return false;
    }

    // --- Test 4: D4 BitMatrix512 row deduplication sanity ---
    {
        eng::algo::BitMatrix bm(2u, 512u);
        bm.Set(0u, 17u);
        bm.Set(1u, 17u);
        bm.Set(0u, 300u);
        if (!bm.TestUnchecked(0u, 17u) || !bm.TestUnchecked(1u, 17u)) return false;
        if (!bm.TestUnchecked(0u, 300u) || bm.TestUnchecked(1u, 300u)) return false;
        if (bm.TestUnchecked(0u, 18u)) return false;
    }

    OnJzmcSessionReset();
    g_mod_def_db_slot  = saved_db_slot;
    g_dlc_mask_fn_slot = saved_dlc_slot;
    return true;
}

} // namespace hoi4_accel
