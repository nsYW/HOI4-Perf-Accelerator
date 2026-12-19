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
#include "exact_fixed_math.h"
#include "amac_prefetch.h"
#include "robin_hood_flat.h"
#include "script_var_fast.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace hoi4_accel {
namespace {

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
    std::atomic<uint64_t> rvm_fast_hits{0u};
    std::atomic<uint64_t> strhash_cache_hits{0u};
    std::atomic<uint64_t> trade_scan_fast_hits{0u};
    std::atomic<uint64_t> trade_bm_hits{0u};
    std::atomic<uint64_t> e5_mod_add_batch_hits{0u};
    std::atomic<uint64_t> e5_mod_add_keys_merged{0u};
    std::atomic<uint64_t> e5_mod_add_single_fast{0u};
    std::atomic<uint64_t> e6_mod_copy_scaled_fast{0u};
};

alignas(64) JzmcStatShard g_stat_shards[kStatShards]{};
std::atomic<uint32_t>     g_next_stat_shard{0u};
thread_local JzmcStatShard* t_stat_shard_ptr = nullptr;
thread_local uint32_t       t_shadow_hit_batch  = 0u;
thread_local uint32_t       t_zero_reject_batch = 0u;

__forceinline JzmcStatShard& LocalStats() noexcept {
    JzmcStatShard* p = t_stat_shard_ptr;
    if (!p) {
        const uint32_t id = g_next_stat_shard.fetch_add(1u, std::memory_order_relaxed) & (kStatShards - 1u);
        p = &g_stat_shards[id];
        t_stat_shard_ptr = p;
    }
    return *p;
}

__forceinline void IncStat(std::atomic<uint64_t>& counter) noexcept {
    counter.store(counter.load(std::memory_order_relaxed) + 1u, std::memory_order_relaxed);
}

__forceinline void IncShadowHitBatched() noexcept {
    if (++t_shadow_hit_batch >= 64u) {
        auto& c = LocalStats().jzmc_shadow_hits;
        c.store(c.load(std::memory_order_relaxed) + 64u, std::memory_order_relaxed);
        t_shadow_hit_batch = 0u;
    }
}

__forceinline void IncZeroRejectBatched() noexcept {
    if (++t_zero_reject_batch >= 64u) {
        auto& c = LocalStats().jzmc_zero_rejects;
        c.store(c.load(std::memory_order_relaxed) + 64u, std::memory_order_relaxed);
        t_zero_reject_batch = 0u;
    }
}

__forceinline void FlushLocalShadowBatches() noexcept {
    if (t_shadow_hit_batch != 0u) {
        auto& c = LocalStats().jzmc_shadow_hits;
        c.store(c.load(std::memory_order_relaxed) + t_shadow_hit_batch, std::memory_order_relaxed);
        t_shadow_hit_batch = 0u;
    }
    if (t_zero_reject_batch != 0u) {
        auto& c = LocalStats().jzmc_zero_rejects;
        c.store(c.load(std::memory_order_relaxed) + t_zero_reject_batch, std::memory_order_relaxed);
        t_zero_reject_batch = 0u;
    }
}

alignas(64) std::atomic<uint32_t> g_session_epoch{1u};

struct ModEntry {
    uint32_t id;
    uint32_t pad;
    int64_t  val;
};
static_assert(sizeof(ModEntry) == 16u);

struct CModifierView {
    const ModEntry* data;
    int32_t         cap;
    int32_t         size;
};

struct CModifierMutable {
    ModEntry* data;
    int32_t   cap;
    int32_t   size;
    void*     allocator;  // +0x10 (IAllocator*: vtable[1]=Alloc(alloc, bytes, align), vtable[2]=Free(alloc, ptr))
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

using FnGetDlcMask       = uint32_t(__fastcall*)();
using FnCountryCalcMod   = void(__fastcall*)(uint8_t* ctry);
using FnModAddSingle     = void(__fastcall*)(uint8_t* mod, const ModEntry* pair, int64_t scale);
using FnModClear         = void(__fastcall*)(uint8_t* mod);
using FnModDtor          = void(__fastcall*)(uint8_t* mod);
using FnDynModAddTo      = void(__fastcall*)(uint8_t* container, uint8_t* dst_wrapper);
using FnModIsEmpty         = uint8_t(__fastcall*)(const uint8_t* mod);
using FnModAddModifier     = void(__fastcall*)(uint8_t* dst_mod, const uint8_t* src_wrapper, int64_t scale, int32_t scope_mask, const void* name_opt);
using FnModCreateBreakdown = uint8_t*(__fastcall*)(uint8_t* dst_mod, const uint8_t* src_wrapper, int32_t depth, int64_t scale_pos, int64_t scale_neg);
using FnStdStrAssign       = void*(__fastcall*)(void* dst_str, const char* src_ptr, uint64_t src_len);
using FnModPushChild       = void(__fastcall*)(void* child_arr, uint8_t** child_ptr_slot);
using FnModCopyScaled      = void(__fastcall*)(uint8_t* dst_mod, const uint8_t* src_mod, int32_t depth, uint8_t keep_child_depth, int64_t scale_pos, int64_t scale_neg);
using FnModChildrenResize  = void(__fastcall*)(void* child_arr, int32_t new_size, uint8_t** fill_val);
using FnScopeCtor        = void*(__fastcall*)(void* scope);
using FnScopeDtor        = void(__fastcall*)(void* scope);
using FnScopeSetCountry  = void(__fastcall*)(void* scope, const void* tag_ptr, uint8_t flag);
using FnScopeSetPtr      = void(__fastcall*)(void* scope, const void* obj_ptr, uint8_t flag);
using FnScopeSetI32      = void(__fastcall*)(void* scope, int32_t val, uint8_t flag);
using FnScopeSetU64      = void(__fastcall*)(void* scope, uint64_t val, uint8_t flag);
using FnScriptValEval    = int64_t*(__fastcall*)(const uint8_t* sv, int64_t* out, void* a3, void* a4, uint8_t a5);

constexpr uint32_t kMaxCachedModIds   = 8192u;
constexpr uint32_t kPresenceWords     = kMaxCachedModIds / 64u;
constexpr uint32_t kShadowSlots       = 4096u;
constexpr uint32_t kShadowMask        = kShadowSlots - 1u;
constexpr uint32_t kShadowProbe       = 4u;
constexpr uint32_t kCountryModOffset  = 0x5B8u;

const uint8_t* const* g_mod_def_db_slot   = nullptr;
FnGetDlcMask const*   g_dlc_mask_fn_slot  = nullptr;

FnCountryCalcMod      g_orig_ctry_calc_mod = nullptr;
FnModAddSingle        g_orig_mod_add_single = nullptr;
FnModAddModifier      g_orig_mod_add_mod   = nullptr;
FnModClear            g_orig_mod_clear     = nullptr;
FnModDtor             g_orig_mod_dtor      = nullptr;
FnDynModAddTo         g_orig_dyn_mod_add_to = nullptr;
FnModCreateBreakdown  g_fn_mod_create_breakdown = nullptr;
FnStdStrAssign        g_fn_std_str_assign  = nullptr;
FnModPushChild        g_fn_mod_push_child  = nullptr;
FnModCopyScaled       g_orig_mod_copy_scaled = nullptr;
FnModChildrenResize   g_fn_mod_children_resize = nullptr;
bool                  g_e5_mod_add_hooked  = false;
bool                  g_e5_mod_add_batch_enabled = true;
bool                  g_e6_mod_breakdown_ready = false;
bool                  g_e6_mod_copy_scaled_hooked = false;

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

alignas(64) uint8_t               g_mod_flags[kMaxCachedModIds]{};
alignas(64) uint32_t              g_mod_scope_mask[kMaxCachedModIds]{};
alignas(64) std::atomic_flag      g_mod_flags_reset_lock = ATOMIC_FLAG_INIT;
std::atomic<const uint8_t*>       g_cached_db_ptr{nullptr};

constexpr uint32_t kShadowLockStripes = 64u;
constexpr uint32_t kShadowLockMask    = kShadowLockStripes - 1u;
static_assert((kShadowSlots & (kShadowProbe - 1u)) == 0u, "kShadowSlots must be multiple of kShadowProbe");

struct alignas(64) ShadowStripeLock {
    std::atomic_flag flag = ATOMIC_FLAG_INIT;
};
static_assert(sizeof(ShadowStripeLock) == 64u, "ShadowStripeLock must occupy one 64B cache line");

alignas(64) std::atomic<uintptr_t> g_shadow_keys[kShadowSlots]{};
alignas(64) ShadowStripeLock       g_shadow_write_locks[kShadowLockStripes]{};
alignas(64) std::atomic<uint32_t>  g_shadow_active_hint{0u};

constexpr uint32_t kPresenceWordsPerLine = 6u;
constexpr uint32_t kPresenceLines = (kPresenceWords + kPresenceWordsPerLine - 1u) / kPresenceWordsPerLine;

struct alignas(64) JzmcPresenceLine {
    uint64_t presence[kPresenceWordsPerLine]{};
    uint16_t word_prefix[kPresenceWordsPerLine]{};
    uint32_t pad = 0u;
};
static_assert(sizeof(JzmcPresenceLine) == 64u, "JzmcPresenceLine must occupy one 64B cache line");

struct alignas(64) JzmcShadowSlot {
    std::atomic<uint32_t>  seq{0u};
    uint32_t               valid         = 0u;
    std::atomic<uintptr_t> slot_key{0u};
    const ModEntry*        snap_data     = nullptr;
    int32_t                snap_size     = 0;
    uint32_t               min_id        = 0xFFFFFFFFu;
    uint32_t               max_id        = 0u;
    uint32_t               active_words  = 0u;
    uint8_t                has_high_id   = 0u;
    uint8_t                unique_sorted = 0u;
    uint16_t               pad_hdr       = 0u;
    alignas(64) JzmcPresenceLine lines[kPresenceLines]{};
};

alignas(64) JzmcShadowSlot g_shadow_slots[kShadowSlots]{};

__forceinline uint32_t ShadowBucketBase(uintptr_t key) noexcept {
    return HashPtrU32(key, kShadowMask) & ~(kShadowProbe - 1u);
}

__forceinline uint32_t ShadowStripeForBase(uint32_t s0) noexcept {
    return (s0 >> 2u) & kShadowLockMask;
}

__forceinline void LockAtomicFlagTtas(std::atomic_flag& f) noexcept {
    for (;;) {
        if (!f.test_and_set(std::memory_order_acquire)) {
            return;
        }
        while (f.test(std::memory_order_relaxed)) {
            _mm_pause();
        }
    }
}

__forceinline void LockShadowStripe(uint32_t stripe) noexcept {
    LockAtomicFlagTtas(g_shadow_write_locks[stripe].flag);
}

__forceinline void UnlockShadowStripe(uint32_t stripe) noexcept {
    g_shadow_write_locks[stripe].flag.clear(std::memory_order_release);
}

// Packed bit layout of g_mod_flags[id] (DB-invariant; independent of cur_dlc):
//   0x80: populated valid bit for g_cached_db_ptr
//   0x10: has_req_dlc (def[0x68] != 0u; requires live (*g_dlc_mask_fn_slot)() check on slow path)
//   0x01: unconditionally allowed (def[0x68] == 0u; ~95%+ of modifiers)
//   0x02: clamp [0, 100000] (raw_x60 bit 4)
//   0x04: raw_x60 bit 1 (CopyScaled combined-scale bit)
//   0x08: raw_x60 bit 2 (CopyScaled non-neg-scale bit)
__declspec(noinline) bool PopulateModDefEntrySlow(
    const uint8_t* db,
    uint32_t id,
    uint8_t& out_fl,
    uint32_t& out_scope_mask,
    uint32_t* out_req_dlc = nullptr) noexcept {
    if (!db) {
        return false;
    }
    const uint8_t* const def  = db + static_cast<int64_t>(static_cast<int32_t>(id)) * 0x78LL;
    const uint32_t raw_x60    = *reinterpret_cast<const uint32_t*>(def + 0x60);
    const uint32_t scope_mask = *reinterpret_cast<const uint32_t*>(def + 0x64);
    const uint32_t req_dlc    = *reinterpret_cast<const uint32_t*>(def + 0x68);
    const uint8_t fl = static_cast<uint8_t>(
        0x80u |
        (req_dlc != 0u ? 0x10u : 0x01u) |
        (((raw_x60 >> 4u) & 1u) != 0u ? 0x02u : 0x00u) |
        ((raw_x60 & 2u) != 0u ? 0x04u : 0x00u) |
        ((raw_x60 & 4u) != 0u ? 0x08u : 0x00u));

    if (id < kMaxCachedModIds) {
        const bool need_reset = (g_cached_db_ptr.load(std::memory_order_acquire) != db);
        const bool need_store = need_reset ||
            ((std::atomic_ref<uint8_t>(g_mod_flags[id]).load(std::memory_order_acquire) & 0x80u) == 0u);
        if (need_store) {
            LockAtomicFlagTtas(g_mod_flags_reset_lock);
            if (g_cached_db_ptr.load(std::memory_order_relaxed) != db) {
                g_cached_db_ptr.store(nullptr, std::memory_order_release);
                for (uint32_t i = 0u; i < kMaxCachedModIds; ++i) {
                    std::atomic_ref<uint8_t>(g_mod_flags[i]).store(0u, std::memory_order_relaxed);
                }
                g_cached_db_ptr.store(db, std::memory_order_release);
            }
            std::atomic_ref<uint32_t>(g_mod_scope_mask[id]).store(scope_mask, std::memory_order_relaxed);
            std::atomic_ref<uint8_t>(g_mod_flags[id]).store(fl, std::memory_order_release);
            g_mod_flags_reset_lock.clear(std::memory_order_release);
        }
    }

    out_fl         = fl;
    out_scope_mask = scope_mask;
    if (out_req_dlc) {
        *out_req_dlc = req_dlc;
    }
    return true;
}

__declspec(noinline) bool PopulateAndApplyModFlagSlow(
    uint32_t id, int64_t raw_val, int64_t* out_val) noexcept {
    const uint8_t* const db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    if (!db) {
        return false;
    }

    uint8_t fl = 0u;
    uint32_t scope_mask = 0u;
    uint32_t req_dlc = 0u;
    if (!PopulateModDefEntrySlow(db, id, fl, scope_mask, &req_dlc)) {
        return false;
    }

    if (req_dlc != 0u) {
        const FnGetDlcMask dlc_fn = g_dlc_mask_fn_slot ? *g_dlc_mask_fn_slot : nullptr;
        const uint32_t cur_dlc = dlc_fn ? dlc_fn() : 0u;
        if ((cur_dlc & req_dlc) == 0u) {
            *out_val = 0LL;
            return true;
        }
    }
    if ((fl & 0x02u) != 0u) {
        if (raw_val < 0LL) raw_val = 0LL;
        else if (raw_val > 100000LL) raw_val = 100000LL;
    }
    *out_val = raw_val;
    return true;
}

__forceinline bool ApplyModFlagsExact(uint32_t id, int64_t raw_val, int64_t* out_val) noexcept {
    if (id < kMaxCachedModIds && g_mod_def_db_slot) {
        const uint8_t* const db = *g_mod_def_db_slot;
        if (db && db == g_cached_db_ptr.load(std::memory_order_acquire)) {
            const uint8_t fl = std::atomic_ref<uint8_t>(g_mod_flags[id]).load(std::memory_order_acquire);
            if ((fl & 0x91u) == 0x81u) {
                if ((fl & 0x02u) != 0u) {
                    if (raw_val < 0LL) raw_val = 0LL;
                    else if (raw_val > 100000LL) raw_val = 100000LL;
                }
                *out_val = raw_val;
                return true;
            }
        }
    }
    return PopulateAndApplyModFlagSlow(id, raw_val, out_val);
}

__declspec(noinline) uint32_t LookupModScopeMaskSlow(const uint8_t* db, uint32_t id) noexcept {
    uint8_t fl_out = 0u;
    uint32_t sm_out = 0u;
    if (PopulateModDefEntrySlow(db, id, fl_out, sm_out)) {
        return sm_out;
    }
    return *reinterpret_cast<const uint32_t*>(
        db + static_cast<int64_t>(static_cast<int32_t>(id)) * 0x78LL + 0x64LL);
}

__forceinline uint32_t LookupModScopeMaskFast(const uint8_t* db, uint32_t id) noexcept {
    if (id < kMaxCachedModIds && db == g_cached_db_ptr.load(std::memory_order_acquire)) {
        const uint8_t fl = std::atomic_ref<uint8_t>(g_mod_flags[id]).load(std::memory_order_acquire);
        if ((fl & 0x80u) != 0u) {
            return std::atomic_ref<uint32_t>(g_mod_scope_mask[id]).load(std::memory_order_relaxed);
        }
    }
    return LookupModScopeMaskSlow(db, id);
}

__declspec(noinline) uint8_t LookupModCopyFlagsSlow(const uint8_t* db, uint32_t id) noexcept {
    uint8_t fl_out = 0u;
    uint32_t sm_out = 0u;
    if (PopulateModDefEntrySlow(db, id, fl_out, sm_out)) {
        return fl_out;
    }
    const uint32_t raw_x60 = *reinterpret_cast<const uint32_t*>(
        db + static_cast<int64_t>(static_cast<int32_t>(id)) * 0x78LL + 0x60LL);
    return static_cast<uint8_t>(((raw_x60 & 2u) != 0u ? 0x04u : 0x00u) |
                                ((raw_x60 & 4u) != 0u ? 0x08u : 0x00u));
}

__forceinline uint8_t LookupModCopyFlagsFast(const uint8_t* db, uint32_t id) noexcept {
    if (id < kMaxCachedModIds && db == g_cached_db_ptr.load(std::memory_order_acquire)) {
        const uint8_t fl = std::atomic_ref<uint8_t>(g_mod_flags[id]).load(std::memory_order_acquire);
        if ((fl & 0x80u) != 0u) {
            return fl;
        }
    }
    return LookupModCopyFlagsSlow(db, id);
}

void PublishShadowInternal(const CModifierView* mod) noexcept {
    if (!mod) return;
    const int32_t sz = mod->size;
    const ModEntry* const data = mod->data;
    if (sz < 0 || sz > 65535 || (sz > 0 && !data)) {
        InvalidateJzmcModifierShadow(mod);
        return;
    }

    uint64_t bits[kPresenceWords];
    uint16_t prefix[kPresenceWords];
    uint32_t min_id = 0xFFFFFFFFu;
    uint32_t max_id = 0u;
    uint32_t active_words = 0u;
    uint8_t  has_high = 0u;
    uint8_t  uniq_sorted = 1u;

    if (sz > 0) {
        min_id = data[0].id;
        max_id = data[sz - 1].id;
        for (int32_t i = 0; i < sz; ++i) {
            const uint32_t id = data[i].id;
            if (id < kMaxCachedModIds) {
                const uint32_t w1 = (id >> 6u) + 1u;
                if (w1 > active_words) active_words = w1;
            }
        }
        if (active_words > 0u) {
            std::memset(bits, 0, static_cast<size_t>(active_words) * sizeof(uint64_t));
        }

        int32_t low_count = 0;
        uint32_t prev_id = 0u;
        for (int32_t i = 0; i < sz; ++i) {
            const uint32_t id = data[i].id;
            if (i > 0 && id <= prev_id) {
                uniq_sorted = 0u;
            }
            prev_id = id;
            if (id < kMaxCachedModIds) {
                bits[id >> 6u] |= (1ULL << (id & 63u));
                ++low_count;
            } else {
                has_high = 1u;
            }
        }
        if (uniq_sorted != 0u && active_words > 0u) {
            uint16_t acc = 0u;
            for (uint32_t w = 0u; w < active_words; ++w) {
                prefix[w] = acc;
                acc = static_cast<uint16_t>(acc + Popcnt64Swar(bits[w]));
            }
            if (static_cast<int32_t>(acc) != low_count) {
                uniq_sorted = 0u;
            }
        }
    }

    const uintptr_t key = reinterpret_cast<uintptr_t>(mod);
    const uint32_t s0 = ShadowBucketBase(key);
    const uint32_t stripe = ShadowStripeForBase(s0);

    LockShadowStripe(stripe);
    uint32_t chosen = s0;
    uint32_t first_free = 0xFFFFFFFFu;
    for (uint32_t p = 0u; p < kShadowProbe; ++p) {
        const uint32_t idx = s0 + p;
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
    std::atomic_ref<uint32_t>(slot.active_words).store(active_words, std::memory_order_relaxed);
    std::atomic_ref<uint8_t>(slot.has_high_id).store(has_high, std::memory_order_relaxed);
    std::atomic_ref<uint8_t>(slot.unique_sorted).store(uniq_sorted, std::memory_order_relaxed);
    for (uint32_t w = 0u; w < active_words; ++w) {
        const uint32_t blk = w / kPresenceWordsPerLine;
        const uint32_t sub = w - blk * kPresenceWordsPerLine;
        std::atomic_ref<uint64_t>(slot.lines[blk].presence[sub]).store(bits[w], std::memory_order_relaxed);
        std::atomic_ref<uint16_t>(slot.lines[blk].word_prefix[sub]).store(
            (uniq_sorted != 0u) ? prefix[w] : 0u, std::memory_order_relaxed);
    }

    slot.seq.store(sq + 2u, std::memory_order_release);
    g_shadow_keys[chosen].store(key, std::memory_order_release);
    if (g_shadow_active_hint.load(std::memory_order_relaxed) == 0u) {
        g_shadow_active_hint.store(1u, std::memory_order_release);
    }
    UnlockShadowStripe(stripe);
}

void InvalidateShadowInternal(const void* mod) noexcept {
    if (!mod || g_shadow_active_hint.load(std::memory_order_relaxed) == 0u) {
        return;
    }
    const uintptr_t key = reinterpret_cast<uintptr_t>(mod);
    const uint32_t s0 = ShadowBucketBase(key);

    bool found_any = false;
    for (uint32_t p = 0u; p < kShadowProbe; ++p) {
        if (g_shadow_keys[s0 + p].load(std::memory_order_acquire) == key) {
            found_any = true;
            break;
        }
    }
    if (!found_any) {
        return;
    }

    const uint32_t stripe = ShadowStripeForBase(s0);
    LockShadowStripe(stripe);
    for (uint32_t p = 0u; p < kShadowProbe; ++p) {
        const uint32_t idx = s0 + p;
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
    UnlockShadowStripe(stripe);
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

__forceinline int64_t AddWrap64(int64_t a, int64_t b) noexcept {
    return static_cast<int64_t>(static_cast<uint64_t>(a) + static_cast<uint64_t>(b));
}

__forceinline int64_t FixedMulDiv100kExact(int64_t scale, int64_t val) noexcept {
    if (scale == 100000LL &&
        static_cast<uint64_t>(val) + 92233720368547ULL <= 184467440737094ULL) {
        return val;
    }
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(scale) * static_cast<uint64_t>(val));
    return prod / 100000LL;
}

__forceinline int32_t ModGrowCapacity(int32_t cur_cap, int32_t min_cap) noexcept {
    const int32_t grown = static_cast<int32_t>(static_cast<float>(cur_cap) * 1.5f);
    return (min_cap > grown) ? min_cap : grown;
}

__forceinline ModEntry* PdxAllocModEntries(void* allocator, int32_t cap) noexcept {
    using FnAlloc = void*(__fastcall*)(void* alloc, size_t bytes, size_t align);
    void* const* const vt = *reinterpret_cast<void* const* const*>(allocator);
    return reinterpret_cast<ModEntry*>(
        reinterpret_cast<FnAlloc>(vt[1])(allocator, static_cast<size_t>(cap) * sizeof(ModEntry), 8u));
}

__forceinline void PdxFreeModEntries(void* allocator, ModEntry* ptr) noexcept {
    using FnFree = void(__fastcall*)(void* alloc, void* p);
    void* const* const vt = *reinterpret_cast<void* const* const*>(allocator);
    reinterpret_cast<FnFree>(vt[2])(allocator, ptr);
}

__forceinline int32_t ModLowerBoundU32(const ModEntry* data, int32_t lo, int32_t hi, uint32_t target_id) noexcept {
    int32_t base = lo;
    int32_t n = hi - lo;
    while (n > 0) {
        const int32_t half = n >> 1;
        const int32_t mid = base + half;
        if (data[mid].id < target_id) {
            base = mid + 1;
            n -= half + 1;
        } else {
            n = half;
        }
    }
    return base;
}

__forceinline bool InsertSingleModEntryFast(CModifierMutable* dst, int32_t pos, uint32_t id, int64_t delta) noexcept {
    const int32_t n = dst->size;
    if (n < dst->cap) {
        ModEntry* const data = dst->data;
        if (pos < n) {
            std::memmove(data + pos + 1, data + pos, static_cast<size_t>(n - pos) * sizeof(ModEntry));
        }
        data[pos].id  = id;
        data[pos].pad = 0u;
        data[pos].val = delta;
        dst->size = n + 1;
        return true;
    }
    const int32_t new_cap = ModGrowCapacity(dst->cap, n + 1);
    ModEntry* const new_buf = PdxAllocModEntries(dst->allocator, new_cap);
    if (!new_buf) return false;
    ModEntry* const old_data = dst->data;
    if (pos > 0) {
        std::memcpy(new_buf, old_data, static_cast<size_t>(pos) * sizeof(ModEntry));
    }
    new_buf[pos].id  = id;
    new_buf[pos].pad = 0u;
    new_buf[pos].val = delta;
    if (pos < n) {
        std::memcpy(new_buf + pos + 1, old_data + pos, static_cast<size_t>(n - pos) * sizeof(ModEntry));
    }
    dst->size = 0;
    if (old_data) {
        PdxFreeModEntries(dst->allocator, old_data);
    }
    dst->data = new_buf;
    dst->cap  = new_cap;
    dst->size = n + 1;
    return true;
}

void __fastcall DetourModifierAddSingle(uint8_t* mod, const ModEntry* pair, int64_t scale) noexcept {
    if (g_e5_mod_add_batch_enabled && mod && pair) {
        const uint8_t* const db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
        auto* const dst = reinterpret_cast<CModifierMutable*>(mod);
        if (db && dst->allocator && dst->size >= 0 && dst->cap >= dst->size &&
            (dst->size == 0 || dst->data != nullptr)) {
            const uint32_t id = pair->id;
            const uint32_t flags = LookupModScopeMaskFast(db, id);
            const uint32_t dmask = *reinterpret_cast<const uint32_t*>(mod + 0xA8);
            if ((flags & dmask) == 0u) {
                return;
            }
            InvalidateShadowInternal(mod);
            const int64_t delta = FixedMulDiv100kExact(scale, pair->val);
            const int32_t n = dst->size;
            const int32_t pos = ModLowerBoundU32(dst->data, 0, n, id);
            if (pos < n && dst->data[pos].id == id) {
                dst->data[pos].val = AddWrap64(dst->data[pos].val, delta);
                IncStat(LocalStats().e5_mod_add_single_fast);
                return;
            }
            if (InsertSingleModEntryFast(dst, pos, id, delta)) {
                IncStat(LocalStats().e5_mod_add_single_fast);
                return;
            }
        }
    }
    if (mod) {
        InvalidateShadowInternal(mod);
    }
    g_orig_mod_add_single(mod, pair, scale);
}

__declspec(noinline) ModEntry* AcquireLargeMergeBuf(int32_t src_cnt) noexcept {
    static thread_local std::vector<ModEntry> t_large_merge_buf;
    try {
        if (t_large_merge_buf.size() < static_cast<size_t>(src_cnt)) {
            t_large_merge_buf.resize(static_cast<size_t>(src_cnt));
        }
        return t_large_merge_buf.data();
    } catch (...) {
        return nullptr;
    }
}

__declspec(noinline) int32_t SortAndDedupModEntriesSlow(ModEntry* entries, int32_t m) noexcept {
    std::sort(entries, entries + m, [](const ModEntry& a, const ModEntry& b) noexcept {
        return a.id < b.id;
    });
    int32_t uniq = 0;
    for (int32_t i = 0; i < m; ++i) {
        if (uniq > 0 && entries[uniq - 1].id == entries[i].id) {
            entries[uniq - 1].val = AddWrap64(entries[uniq - 1].val, entries[i].val);
        } else {
            entries[uniq++] = entries[i];
        }
    }
    return uniq;
}

__forceinline void RunModifierBreakdownEpilogue(
    uint8_t* dst_mod, const uint8_t* src_wrapper, int32_t breakdown_depth,
    int64_t scale, const void* name_opt) noexcept {
    uint8_t* child = g_fn_mod_create_breakdown(
        dst_mod, src_wrapper, breakdown_depth - 1, 100000LL, scale);
    if (name_opt != nullptr) {
        uint8_t* const child_name = child + 0x58;
        if (child_name != reinterpret_cast<const uint8_t*>(name_opt)) {
            const auto* const ns = reinterpret_cast<const uint8_t*>(name_opt);
            const uint64_t nlen = *reinterpret_cast<const uint64_t*>(ns + 0x10);
            const uint64_t ncap = *reinterpret_cast<const uint64_t*>(ns + 0x18);
            const char* const nptr = (ncap > 0xFu)
                ? *reinterpret_cast<const char* const*>(ns)
                : reinterpret_cast<const char*>(ns);
            g_fn_std_str_assign(child_name, nptr, nlen);
        }
    }
    g_fn_mod_push_child(dst_mod + 0x18, &child);
}

void __fastcall DetourModifierAddModifier(
    uint8_t* dst_mod, const uint8_t* src_wrapper, int64_t scale, int32_t scope_mask, const void* name_opt) noexcept {
    if (!g_e5_mod_add_batch_enabled || !dst_mod || !src_wrapper) {
        if (dst_mod) {
            InvalidateShadowInternal(dst_mod);
        }
        g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
        return;
    }

    const uint32_t src_x88 = *reinterpret_cast<const uint32_t*>(src_wrapper + 0x88);
    const uint32_t src_x34 = *reinterpret_cast<const uint32_t*>(src_wrapper + 0x34);
    const int32_t  src_cnt = *reinterpret_cast<const int32_t*>(src_wrapper + 0x1C);
    if (src_x88 == 0u && src_x34 == 0u && src_cnt == 0) {
        return;
    }
    if (src_cnt < 0) {
        InvalidateShadowInternal(dst_mod);
        g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
        return;
    }

    const int32_t breakdown_depth = *reinterpret_cast<const int32_t*>(dst_mod + 0xAC);
    if (breakdown_depth > 0 && !g_e6_mod_breakdown_ready) {
        InvalidateShadowInternal(dst_mod);
        g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
        return;
    }

    const uint32_t smask = static_cast<uint32_t>(scope_mask);
    const uint32_t dmask = *reinterpret_cast<const uint32_t*>(dst_mod + 0xA8);

    if (src_cnt > 0 && smask != 0u && dmask != 0u) {
        const uint8_t* const db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
        const ModEntry* const src_data = *reinterpret_cast<const ModEntry* const*>(src_wrapper + 0x10);
        auto* const dst = reinterpret_cast<CModifierMutable*>(dst_mod);
        if (!db || !src_data || !dst->allocator || dst->size < 0 || dst->cap < dst->size ||
            (dst->size > 0 && !dst->data)) {
            InvalidateShadowInternal(dst_mod);
            g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
            return;
        }

        // Filter matching keys into a small 512B stack buffer (zero __chkstk!) BEFORE touching dst.
        constexpr int32_t kStackCap = 32;
        ModEntry stack_buf[kStackCap];
        ModEntry* filtered = stack_buf;
        if (src_cnt > kStackCap) {
            filtered = AcquireLargeMergeBuf(src_cnt);
            if (!filtered) {
                InvalidateShadowInternal(dst_mod);
                g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
                return;
            }
        }

        int32_t m = 0;
        bool strictly_sorted = true;
        uint32_t prev_id = 0u;
        for (int32_t i = 0; i < src_cnt; ++i) {
            const uint32_t id = src_data[i].id;
            const uint32_t flags = LookupModScopeMaskFast(db, id);
            if ((flags & smask) == 0u || (flags & dmask) == 0u) {
                continue;
            }
            if (m > 0 && id <= prev_id) {
                strictly_sorted = false;
            }
            prev_id = id;
            filtered[m].id  = id;
            filtered[m].pad = 0u;
            filtered[m].val = FixedMulDiv100kExact(scale, src_data[i].val);
            ++m;
        }

        if (m > 0) {
            if (!strictly_sorted) {
                m = SortAndDedupModEntriesSlow(filtered, m);
            }

            InvalidateShadowInternal(dst_mod);
            auto& st = LocalStats();
            IncStat(st.e5_mod_add_batch_hits);
            st.e5_mod_add_keys_merged.store(
                st.e5_mod_add_keys_merged.load(std::memory_order_relaxed) + static_cast<uint64_t>(m),
                std::memory_order_relaxed);

            const int32_t n = dst->size;
            if (n == 0) {
                if (dst->cap < m) {
                    const int32_t new_cap = ModGrowCapacity(dst->cap, m);
                    ModEntry* const new_buf = PdxAllocModEntries(dst->allocator, new_cap);
                    if (!new_buf) {
                        g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
                        return;
                    }
                    ModEntry* const old_data = dst->data;
                    if (old_data) {
                        PdxFreeModEntries(dst->allocator, old_data);
                    }
                    dst->data = new_buf;
                    dst->cap  = new_cap;
                }
                std::memcpy(dst->data, filtered, static_cast<size_t>(m) * sizeof(ModEntry));
                dst->size = m;
            } else if (m == 1) {
                const int32_t pos = ModLowerBoundU32(dst->data, 0, n, filtered[0].id);
                if (pos < n && dst->data[pos].id == filtered[0].id) {
                    dst->data[pos].val = AddWrap64(dst->data[pos].val, filtered[0].val);
                } else if (!InsertSingleModEntryFast(dst, pos, filtered[0].id, filtered[0].val)) {
                    g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
                    return;
                }
            } else {
                ModEntry* const data = dst->data;
                // Determine if growth may be needed BEFORE mutating existing dst entries so OOM can fall back cleanly.
                // Stash matched dst indices on the stack (when m <= kMatchIdxCap) so in-place apply does zero duplicate lookups.
                constexpr int32_t kMatchIdxCap = 256;
                int32_t match_idx[kMatchIdxCap];
                bool have_match_idx = false;
                bool need_grow = false;
                int32_t new_size_grow = n;
                if (n + m > dst->cap) {
                    int32_t new_cnt_est = 0;
                    const bool record_idx = (m <= kMatchIdxCap);
                    if (n <= m * 4) {
                        int32_t i = 0;
                        for (int32_t k = 0; k < m; ++k) {
                            const uint32_t kid = filtered[k].id;
                            while (i < n && data[i].id < kid) ++i;
                            if (i < n && data[i].id == kid) {
                                if (record_idx) match_idx[k] = i;
                                ++i;
                            } else {
                                if (record_idx) match_idx[k] = -1;
                                ++new_cnt_est;
                            }
                        }
                    } else {
                        int32_t lo = 0;
                        for (int32_t k = 0; k < m; ++k) {
                            const uint32_t kid = filtered[k].id;
                            const int32_t pos = ModLowerBoundU32(data, lo, n, kid);
                            if (pos < n && data[pos].id == kid) {
                                if (record_idx) match_idx[k] = pos;
                                lo = pos + 1;
                            } else {
                                if (record_idx) match_idx[k] = -1;
                                ++new_cnt_est;
                                lo = pos;
                            }
                        }
                    }
                    have_match_idx = record_idx;
                    if (n + new_cnt_est > dst->cap) {
                        need_grow = true;
                        new_size_grow = n + new_cnt_est;
                    }
                }

                if (need_grow) {
                    const int32_t new_cap = ModGrowCapacity(dst->cap, new_size_grow);
                    ModEntry* const new_buf = PdxAllocModEntries(dst->allocator, new_cap);
                    if (!new_buf) {
                        // dst is completely unmodified -> safe fallback to vanilla without calling g_orig_mod_add_single or re-scaling.
                        g_orig_mod_add_mod(dst_mod, src_wrapper, scale, scope_mask, name_opt);
                        return;
                    }
                    int32_t i = 0;
                    int32_t k = 0;
                    int32_t w = 0;
                    while (i < n && k < m) {
                        if (data[i].id < filtered[k].id) {
                            new_buf[w++] = data[i++];
                        } else if (filtered[k].id < data[i].id) {
                            new_buf[w++] = filtered[k++];
                        } else {
                            new_buf[w].id  = data[i].id;
                            new_buf[w].pad = 0u;
                            new_buf[w].val = AddWrap64(data[i].val, filtered[k].val);
                            ++w;
                            ++i;
                            ++k;
                        }
                    }
                    if (i < n) {
                        std::memcpy(new_buf + w, data + i, static_cast<size_t>(n - i) * sizeof(ModEntry));
                        w += (n - i);
                    } else if (k < m) {
                        std::memcpy(new_buf + w, filtered + k, static_cast<size_t>(m - k) * sizeof(ModEntry));
                        w += (m - k);
                    }
                    dst->size = 0;
                    if (data) {
                        PdxFreeModEntries(dst->allocator, data);
                    }
                    dst->data = new_buf;
                    dst->cap  = new_cap;
                    dst->size = w;
                } else {
                    int32_t new_cnt = 0;
                    if (have_match_idx) {
                        for (int32_t k = 0; k < m; ++k) {
                            const int32_t idx = match_idx[k];
                            if (idx >= 0) {
                                data[idx].val = AddWrap64(data[idx].val, filtered[k].val);
                            } else {
                                if (new_cnt != k) {
                                    filtered[new_cnt] = filtered[k];
                                }
                                ++new_cnt;
                            }
                        }
                    } else if (n <= m * 4) {
                        int32_t i = 0;
                        for (int32_t k = 0; k < m; ++k) {
                            const uint32_t kid = filtered[k].id;
                            while (i < n && data[i].id < kid) {
                                ++i;
                            }
                            if (i < n && data[i].id == kid) {
                                data[i].val = AddWrap64(data[i].val, filtered[k].val);
                                ++i;
                            } else {
                                filtered[new_cnt++] = filtered[k];
                            }
                        }
                    } else {
                        int32_t lo = 0;
                        for (int32_t k = 0; k < m; ++k) {
                            const uint32_t kid = filtered[k].id;
                            const int32_t pos = ModLowerBoundU32(data, lo, n, kid);
                            if (pos < n && data[pos].id == kid) {
                                data[pos].val = AddWrap64(data[pos].val, filtered[k].val);
                                lo = pos + 1;
                            } else {
                                filtered[new_cnt++] = filtered[k];
                                lo = pos;
                            }
                        }
                    }

                    if (new_cnt > 0) {
                        const int32_t new_size = n + new_cnt;
                        int32_t i = n - 1;
                        int32_t j = new_cnt - 1;
                        int32_t w = new_size - 1;
                        while (j >= 0) {
                            if (i >= 0 && data[i].id > filtered[j].id) {
                                data[w--] = data[i--];
                            } else {
                                data[w--] = filtered[j--];
                            }
                        }
                        dst->size = new_size;
                    }
                }
            }
        }
    }

    if (breakdown_depth > 0) {
        RunModifierBreakdownEpilogue(dst_mod, src_wrapper, breakdown_depth, scale, name_opt);
    }
}

void __fastcall DetourModifierCopyScaled(
    uint8_t* dst_mod, const uint8_t* src_mod, int32_t depth,
    uint8_t keep_child_depth, int64_t scale_pos, int64_t scale_neg) noexcept {
    if (!g_e5_mod_add_batch_enabled || !dst_mod || !src_mod || dst_mod == src_mod ||
        (scale_pos == 100000LL && scale_neg == 100000LL)) {
        if (dst_mod) {
            InvalidateShadowInternal(dst_mod);
        }
        g_orig_mod_copy_scaled(dst_mod, src_mod, depth, keep_child_depth, scale_pos, scale_neg);
        return;
    }

    auto* const dst = reinterpret_cast<CModifierMutable*>(dst_mod);
    const auto* const src = reinterpret_cast<const CModifierView*>(src_mod);
    const uint8_t* const db = g_mod_def_db_slot ? *g_mod_def_db_slot : nullptr;
    const int32_t src_cnt = src->size;
    const int32_t src_child_cnt = *reinterpret_cast<const int32_t*>(src_mod + 0x24);
    const bool need_children = (src_child_cnt > 0 && (keep_child_depth != 0u || depth > 0));

    if (!db || !g_fn_std_str_assign ||
        dst->size != 0 || *reinterpret_cast<const int32_t*>(dst_mod + 0x24) != 0 ||
        !dst->allocator || dst->cap < 0 || (dst->cap > 0 && !dst->data) ||
        src_cnt < 0 || (src_cnt > 0 && !src->data) ||
        (need_children && (!g_fn_mod_children_resize || !g_fn_mod_create_breakdown))) {
        InvalidateShadowInternal(dst_mod);
        g_orig_mod_copy_scaled(dst_mod, src_mod, depth, keep_child_depth, scale_pos, scale_neg);
        return;
    }

    const int32_t req = (src_cnt < 4) ? 4 : src_cnt;
    if (dst->cap < req) {
        const int32_t new_cap = ModGrowCapacity(dst->cap, req);
        ModEntry* const new_buf = PdxAllocModEntries(dst->allocator, new_cap);
        if (!new_buf) {
            InvalidateShadowInternal(dst_mod);
            g_orig_mod_copy_scaled(dst_mod, src_mod, depth, keep_child_depth, scale_pos, scale_neg);
            return;
        }
        ModEntry* const old_data = dst->data;
        if (old_data) {
            PdxFreeModEntries(dst->allocator, old_data);
        }
        dst->data = new_buf;
        dst->cap  = new_cap;
    }

    InvalidateShadowInternal(dst_mod);

    if (src_cnt > 0) {
        const ModEntry* const src_data = src->data;
        const int64_t combined = FixedMulDiv100kExact(scale_pos, scale_neg);
        ModEntry* const dst_data = dst->data;
        uint32_t prev_id = 0u;
        for (int32_t i = 0; i < src_cnt; ++i) {
            const uint32_t id  = src_data[i].id;
            if (i > 0 && id <= prev_id) {
                // dst->size is still 0, so dst remains a valid empty CModifier for vanilla fallback.
                g_orig_mod_copy_scaled(dst_mod, src_mod, depth, keep_child_depth, scale_pos, scale_neg);
                return;
            }
            prev_id = id;
            const int64_t  val = src_data[i].val;
            const uint8_t  cfl = LookupModCopyFlagsFast(db, id);
            const int64_t s = ((cfl & 0x04u) != 0u)
                ? combined
                : (((cfl & 0x08u) != 0u || val >= 0LL) ? scale_pos : combined);
            dst_data[i].id  = id;
            dst_data[i].pad = 0u;
            dst_data[i].val = FixedMulDiv100kExact(s, val);
        }
        dst->size = src_cnt;
    }

    {
        const uint8_t* const src_str = src_mod + 0x48;
        const uint64_t slen = *reinterpret_cast<const uint64_t*>(src_str + 0x10);
        const uint64_t scap = *reinterpret_cast<const uint64_t*>(src_str + 0x18);
        const char* const sptr = (scap > 0xFu)
            ? *reinterpret_cast<const char* const*>(src_str)
            : reinterpret_cast<const char*>(src_str);
        g_fn_std_str_assign(dst_mod + 0x48, sptr, slen);
    }
    *reinterpret_cast<int32_t*>(dst_mod + 0xAC)  = depth;
    *reinterpret_cast<uint32_t*>(dst_mod + 0xA8) = *reinterpret_cast<const uint32_t*>(src_mod + 0xA8);
    *reinterpret_cast<int32_t*>(dst_mod + 0x24)  = 0;

    if (need_children) {
        uint8_t* zero_ptr = nullptr;
        g_fn_mod_children_resize(dst_mod + 0x18, src_child_cnt, &zero_ptr);
        for (int32_t k = 0; k < src_child_cnt; ++k) {
            uint8_t* const* const src_ch = *reinterpret_cast<uint8_t* const* const*>(src_mod + 0x18);
            uint8_t* const csrc = src_ch[k];
            const int32_t cdepth = (keep_child_depth != 0u)
                ? *reinterpret_cast<const int32_t*>(csrc + 0xBC)
                : (depth - 1);
            uint8_t* const cnew = g_fn_mod_create_breakdown(dst_mod, csrc, cdepth, scale_pos, scale_neg);
            uint8_t** const dst_ch = *reinterpret_cast<uint8_t** const*>(dst_mod + 0x18);
            dst_ch[k] = cnew;
        }
    }

    IncStat(LocalStats().e6_mod_copy_scaled_fast);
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
                    if (LookupModScopeMaskFast(db, id) != 0u) {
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

bool               g_e3_rvm_fast_enabled    = true;
bool               g_e4_trade_bitmatrix     = true;
bool               g_e4_scriptval_opt       = true;
bool               g_rvm_fast_ready         = false;
uint32_t           g_rvm_tok_20             = 0u;
uint32_t           g_rvm_tok_18             = 0u;
uint32_t           g_rvm_tok_28             = 0u;
const uint8_t* const* g_gamestate_slot      = nullptr;
uint32_t              g_off_gs_tag_to_idx   = 0u;
uint32_t              g_off_gs_countries    = 0u;

__declspec(noinline) uint8_t* CallVanillaResolveVarMap(const uint8_t* sv, void* scope_ctx) noexcept {
    if (!g_fn_resolve_varmap) return nullptr;
    int32_t out_a = 0, out_b = 0;
    uint64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0, p6 = 0;
    return g_fn_resolve_varmap(sv, scope_ctx, &out_a, &out_b, &p1, &p2, &p3, &p4, &p5, &p6);
}

__forceinline uint8_t* InlineResolveVarMapFast(const uint8_t* sv, void* scope_ctx) noexcept {
    if (!g_e3_rvm_fast_enabled || !g_rvm_fast_ready || !g_gamestate_slot) {
        return CallVanillaResolveVarMap(sv, scope_ctx);
    }
    const uint8_t* const gs = *g_gamestate_slot;
    if (!gs) {
        return CallVanillaResolveVarMap(sv, scope_ctx);
    }

    if (sv[0x0C] != 0u) {
        IncStat(LocalStats().rvm_fast_hits);
        return *reinterpret_cast<uint8_t* const*>(gs + 0x980);
    }

    if (*reinterpret_cast<const int32_t*>(sv + 0x18) > 0 ||
        *reinterpret_cast<const uint64_t*>(sv + 0x20) != 0ULL) {
        return CallVanillaResolveVarMap(sv, scope_ctx);
    }

    const int32_t exp_sid = *reinterpret_cast<const int32_t*>(sv + 0x28);
    if (exp_sid > 0) {
        const int32_t scnt = *reinterpret_cast<const int32_t*>(gs + 0x2D4);
        if (exp_sid < scnt) {
            const uint8_t* const st = (*reinterpret_cast<const uint8_t* const* const*>(gs + 0x2C8))[exp_sid];
            if (st != nullptr) {
                IncStat(LocalStats().rvm_fast_hits);
                return *reinterpret_cast<uint8_t* const*>(st + 0x7F8);
            }
        }
        return CallVanillaResolveVarMap(sv, scope_ctx);
    }

    if (*reinterpret_cast<const int32_t*>(sv + 0x2C) != 0 ||
        *reinterpret_cast<const int32_t*>(sv + 0x30) != 0 ||
        *reinterpret_cast<const uint64_t*>(sv + 0x50) != 0ULL ||
        *reinterpret_cast<const int32_t*>(sv + 0x10) != 0 ||
        scope_ctx == nullptr) {
        return CallVanillaResolveVarMap(sv, scope_ctx);
    }

    const uint8_t* target = static_cast<const uint8_t*>(scope_ctx);
    const int32_t chain_cnt = *reinterpret_cast<const int32_t*>(sv + 0x64);
    if (chain_cnt > 0) {
        const uint32_t* const chain = *reinterpret_cast<const uint32_t* const*>(sv + 0x58);
        if (!chain) return CallVanillaResolveVarMap(sv, scope_ctx);
        const uint32_t t20 = g_rvm_tok_20;
        const uint32_t t18 = g_rvm_tok_18;
        const uint32_t t28 = g_rvm_tok_28;
        for (int32_t i = 0; i < chain_cnt; ++i) {
            const uint32_t tok = chain[i];
            if (tok == t20)      target = *reinterpret_cast<const uint8_t* const*>(target + 0x20);
            else if (tok == t18) target = *reinterpret_cast<const uint8_t* const*>(target + 0x18);
            else if (tok == t28) target = *reinterpret_cast<const uint8_t* const*>(target + 0x28);
            else return CallVanillaResolveVarMap(sv, scope_ctx);
            if (!target) return CallVanillaResolveVarMap(sv, scope_ctx);
        }
    }

    const int32_t ctag = *reinterpret_cast<const int32_t*>(target + 0x08);
    if (ctag > 0) {
        if (g_off_gs_tag_to_idx != 0u && g_off_gs_countries != 0u) {
            const int32_t tag_cnt = *reinterpret_cast<const int32_t*>(gs + g_off_gs_tag_to_idx + 0x0Cu);
            if (ctag < tag_cnt) {
                const int32_t* const tag_to_idx = *reinterpret_cast<const int32_t* const*>(gs + g_off_gs_tag_to_idx);
                if (tag_to_idx) {
                    const int32_t idx = tag_to_idx[ctag];
                    const int32_t ctry_cnt = *reinterpret_cast<const int32_t*>(gs + g_off_gs_countries + 0x0Cu);
                    if (idx >= 0 && idx < ctry_cnt) {
                        const uint8_t* const* const countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_off_gs_countries);
                        if (countries) {
                            const uint8_t* const ctry = countries[idx];
                            if (ctry != nullptr) {
                                IncStat(LocalStats().rvm_fast_hits);
                                return *reinterpret_cast<uint8_t* const*>(ctry + 0x218);
                            }
                        }
                    }
                }
            }
        }
        return CallVanillaResolveVarMap(sv, scope_ctx);
    }

    const int32_t sid = *reinterpret_cast<const int32_t*>(target + 0xA8);
    if (sid > 0) {
        const int32_t scnt = *reinterpret_cast<const int32_t*>(gs + 0x2D4);
        if (sid < scnt) {
            const uint8_t* const st = (*reinterpret_cast<const uint8_t* const* const*>(gs + 0x2C8))[sid];
            if (st != nullptr) {
                IncStat(LocalStats().rvm_fast_hits);
                return *reinterpret_cast<uint8_t* const*>(st + 0x7F8);
            }
        }
        return CallVanillaResolveVarMap(sv, scope_ctx);
    }

    return CallVanillaResolveVarMap(sv, scope_ctx);
}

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

__forceinline uint32_t Fnv1a32Continue(uint32_t h, const char* p, size_t len) noexcept {
    for (size_t i = 0u; i < len; ++i) {
        h = (h ^ static_cast<uint8_t>(p[i])) * 0x01000193u;
    }
    return h;
}

__forceinline const uint8_t* ProbeVarMapWithHash(
    const RobinHoodVarMap* map, const char* key_ptr, uint64_t key_len64, uint32_t h) noexcept {
    if (!map || !map->buckets || map->mask < 0) return nullptr;
    const int64_t mask = static_cast<int64_t>(map->mask);
    const int64_t idx  = mask & static_cast<int64_t>(static_cast<int32_t>(h));
    const uint8_t* b = map->buckets + idx * 0x30;
    uint32_t psl = 1u;
    if (b[4] != 0xFFu && static_cast<uint32_t>(b[4]) >= psl) {
        const bool hash_first = g_e4_scriptval_opt;
        do {
            if (!hash_first || *reinterpret_cast<const uint32_t*>(b) == h) {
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
            }
            b += 0x30;
            ++psl;
        } while (b[4] != 0xFFu && psl <= static_cast<uint32_t>(b[4]));
    }
    return nullptr;
}

constexpr uint32_t kMaxDynMaps = 8u;

struct DynMapRegEntry {
    std::atomic<uintptr_t> ptr{0u};
    std::atomic<uintptr_t> buckets{0u};
    std::atomic<uint64_t>  size{0u};
};

alignas(64) DynMapRegEntry   g_dyn_maps[kMaxDynMaps]{};
alignas(64) std::atomic_flag g_dyn_map_lock = ATOMIC_FLAG_INIT;

thread_local uintptr_t t_last_dyn_map = 0u;
thread_local uintptr_t t_last_dyn_b   = 0u;
thread_local uint64_t  t_last_dyn_s   = 0u;
thread_local uint32_t  t_last_dyn_ep  = 0u;
thread_local int32_t   t_last_dyn_bit = -1;

__forceinline int32_t ResolveDynMapBit(const uint8_t* dyn_map, uint32_t expected_ep = 0u) noexcept {
    const uintptr_t p = reinterpret_cast<uintptr_t>(dyn_map);
    const uintptr_t b = *reinterpret_cast<const uintptr_t*>(dyn_map + 0x18);
    const uint64_t  s = *reinterpret_cast<const uint64_t*>(dyn_map + 0x10);
    const uint32_t  ep = g_session_epoch.load(std::memory_order_acquire);
    if (expected_ep != 0u && ep != expected_ep) {
        return -1;
    }
    if (g_e4_scriptval_opt &&
        p == t_last_dyn_map && b == t_last_dyn_b && s == t_last_dyn_s && ep == t_last_dyn_ep) {
        return t_last_dyn_bit;
    }
    for (uint32_t i = 0u; i < kMaxDynMaps; ++i) {
        const uintptr_t cur = g_dyn_maps[i].ptr.load(std::memory_order_acquire);
        if (cur == p) {
            const uintptr_t cb = g_dyn_maps[i].buckets.load(std::memory_order_relaxed);
            const uint64_t  cs = g_dyn_maps[i].size.load(std::memory_order_relaxed);
            if (g_session_epoch.load(std::memory_order_acquire) != ep) {
                return -1;
            }
            if (cb == b && cs == s) {
                t_last_dyn_map = p;
                t_last_dyn_b   = b;
                t_last_dyn_s   = s;
                t_last_dyn_ep  = ep;
                t_last_dyn_bit = static_cast<int32_t>(i);
                return static_cast<int32_t>(i);
            }
            return -1;
        }
        if (cur == 0u) break;
    }
    if (!g_dyn_map_lock.test(std::memory_order_relaxed) &&
        !g_dyn_map_lock.test_and_set(std::memory_order_acquire)) {
        int32_t slot = -1;
        if (g_session_epoch.load(std::memory_order_acquire) == ep) {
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
        }
        g_dyn_map_lock.clear(std::memory_order_release);
        if (slot >= 0) {
            t_last_dyn_map = p;
            t_last_dyn_b   = b;
            t_last_dyn_s   = s;
            t_last_dyn_ep  = ep;
            t_last_dyn_bit = slot;
        }
        return slot;
    }
    return -1;
}

constexpr uint32_t kSvPrehashSlots    = 16384u;
constexpr uint32_t kSvPrehashMask     = kSvPrehashSlots - 1u;
constexpr uint64_t kSvPrehashMaxKey   = 96ULL;
constexpr size_t   kSvPrehashKeyWords = static_cast<size_t>(kSvPrehashMaxKey / 8ULL);

// epoch_and_mask packs:
//   upper 32 bits: state (0 = empty, 1 = writer-locked seqlock, >=2 = ep_tag)
//   lower 32 bits: dyn_neg_mask (updated via CAS requiring upper 32 bits == expected ep_tag)
struct alignas(64) SvPrehashSlot {
    std::atomic<uint64_t> epoch_and_mask{0ULL};
    uint32_t              fnv32    = 0u;
    uint32_t              base_len = 0u;
    const uint8_t*        sv_ptr   = nullptr;
    const char*           base_ptr = nullptr;
    uint64_t              key_words[kSvPrehashKeyWords]{};
};
static_assert(sizeof(SvPrehashSlot) == 128u);

alignas(64) SvPrehashSlot g_sv_prehash_tbl[kSvPrehashSlots]{};

__forceinline void StorePrehashKeyAtomic(uint64_t (&dst)[kSvPrehashKeyWords],
                                         const char* src,
                                         size_t len) noexcept {
    const size_t full_words = len >> 3u;
    for (size_t i = 0u; i < full_words; ++i) {
        uint64_t w = 0ULL;
        std::memcpy(&w, src + i * 8u, 8u);
        std::atomic_ref<uint64_t>(dst[i]).store(w, std::memory_order_relaxed);
    }
    const size_t rem = len & 7u;
    if (rem != 0u) {
        uint64_t w = 0ULL;
        std::memcpy(&w, src + full_words * 8u, rem);
        std::atomic_ref<uint64_t>(dst[full_words]).store(w, std::memory_order_relaxed);
    }
}

__forceinline bool EqPrehashKeyAtomic(const uint64_t (&stored)[kSvPrehashKeyWords],
                                      const char* key,
                                      size_t len) noexcept {
    const size_t full_words = len >> 3u;
    for (size_t i = 0u; i < full_words; ++i) {
        uint64_t a = 0ULL;
        std::memcpy(&a, key + i * 8u, 8u);
        const uint64_t b = std::atomic_ref<uint64_t>(const_cast<uint64_t&>(stored[i])).load(std::memory_order_relaxed);
        if (a != b) return false;
    }
    const size_t rem = len & 7u;
    if (rem != 0u) {
        uint64_t a = 0ULL;
        std::memcpy(&a, key + full_words * 8u, rem);
        const uint64_t b = std::atomic_ref<uint64_t>(const_cast<uint64_t&>(stored[full_words])).load(std::memory_order_relaxed);
        const uint64_t mask = (1ULL << (rem * 8u)) - 1ULL;
        if ((a & mask) != (b & mask)) return false;
    }
    return true;
}

__forceinline bool SetSvPrehashDynNegBits(SvPrehashSlot* slot, uint32_t expected_ep_tag, uint32_t bits) noexcept {
    if (!slot || expected_ep_tag < 2u || bits == 0u) return false;
    const uint64_t tag64 = static_cast<uint64_t>(expected_ep_tag);
    const uint64_t bits64 = static_cast<uint64_t>(bits);
    uint64_t cur = slot->epoch_and_mask.load(std::memory_order_acquire);
    while ((cur >> 32u) == tag64) {
        if ((cur & bits64) == bits64) return true;
        if (slot->epoch_and_mask.compare_exchange_weak(
                cur, cur | bits64, std::memory_order_acq_rel, std::memory_order_acquire)) {
            return true;
        }
    }
    return false;
}

__forceinline SvPrehashSlot* LookupOrPublishSvPrehash(
    const uint8_t* sv, const char* base_ptr, uint64_t base_len,
    uint32_t& out_fnv32, uint32_t& out_ep_tag, uint32_t& out_dyn_neg_mask,
    uint32_t* out_raw_epoch = nullptr) noexcept {
    const uint32_t raw_ep = g_session_epoch.load(std::memory_order_acquire);
    const uint32_t ep_tag = (raw_ep & 0x3FFFFFFFu) + 2u;
    if (out_raw_epoch) *out_raw_epoch = raw_ep;
    out_ep_tag = ep_tag;
    out_dyn_neg_mask = 0u;
    if (base_len > kSvPrehashMaxKey) {
        out_fnv32 = algo::Fnv1a32(base_ptr, static_cast<size_t>(base_len));
        return nullptr;
    }

    const uint32_t idx = HashPtrU32(reinterpret_cast<uintptr_t>(sv), kSvPrehashMask);
    SvPrehashSlot& s = g_sv_prehash_tbl[idx];

    const uint64_t em1 = s.epoch_and_mask.load(std::memory_order_acquire);
    const uint32_t st  = static_cast<uint32_t>(em1 >> 32u);
    if (st == ep_tag) {
        const uint8_t* c_sv   = std::atomic_ref<const uint8_t*>(s.sv_ptr).load(std::memory_order_relaxed);
        const char*    c_bp   = std::atomic_ref<const char*>(s.base_ptr).load(std::memory_order_relaxed);
        const uint32_t c_blen = std::atomic_ref<uint32_t>(s.base_len).load(std::memory_order_relaxed);
        const uint32_t c_fnv  = std::atomic_ref<uint32_t>(s.fnv32).load(std::memory_order_relaxed);
        const bool hdr_match  = (c_sv == sv && c_bp == base_ptr && c_blen == static_cast<uint32_t>(base_len));
        const bool key_match  = hdr_match && EqPrehashKeyAtomic(s.key_words, base_ptr, static_cast<size_t>(base_len));
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t em2 = s.epoch_and_mask.load(std::memory_order_relaxed);
        if (static_cast<uint32_t>(em2 >> 32u) == ep_tag) {
            if (key_match) {
                out_fnv32        = c_fnv;
                out_dyn_neg_mask = static_cast<uint32_t>(em2);
                return &s;
            }
            out_fnv32 = algo::Fnv1a32(base_ptr, static_cast<size_t>(base_len));
            return nullptr;
        }
        // Concurrent reclaim/reset raced with our read: compute exact hash without publishing.
        out_fnv32 = algo::Fnv1a32(base_ptr, static_cast<size_t>(base_len));
        return nullptr;
    }

    const uint32_t h = algo::Fnv1a32(base_ptr, static_cast<size_t>(base_len));
    out_fnv32 = h;

    if (st != 1u) {
        uint64_t expected = em1;
        if (s.epoch_and_mask.compare_exchange_strong(
                expected, (1ULL << 32u), std::memory_order_acq_rel, std::memory_order_relaxed)) {
            std::atomic_ref<const uint8_t*>(s.sv_ptr).store(sv, std::memory_order_relaxed);
            std::atomic_ref<const char*>(s.base_ptr).store(base_ptr, std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(s.base_len).store(static_cast<uint32_t>(base_len), std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(s.fnv32).store(h, std::memory_order_relaxed);
            if (base_len > 0ULL) {
                StorePrehashKeyAtomic(s.key_words, base_ptr, static_cast<size_t>(base_len));
            }
            s.epoch_and_mask.store(static_cast<uint64_t>(ep_tag) << 32u, std::memory_order_release);
            return &s;
        }
    }
    return nullptr;
}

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

__declspec(noinline) int64_t* DetourSvGetOrCreateVarDynamic(
    const uint8_t* sv, uint8_t* pVars, void* scope, const uint8_t* idx_sv) noexcept {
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

int64_t* __fastcall DetourSvGetOrCreateVar(
    const uint8_t* sv, uint8_t* pVars, void* scope, const uint8_t* idx_sv) noexcept {
    if (!sv || !pVars || !g_fn_varmap_get_or_ins ||
        sv[9] != 0u || sv[0x0A] != 0u || sv[0x0B] != 0u ||
        (g_trig_log_flag_slot && *g_trig_log_flag_slot != 0u)) {
        return g_orig_sv_get_or_create(sv, pVars, scope, idx_sv);
    }

    const uint8_t* const prefix_sv = *reinterpret_cast<const uint8_t* const*>(sv + 0x90);
    const uint8_t* const eff_idx   = idx_sv ? idx_sv : *reinterpret_cast<const uint8_t* const*>(sv + 0xA0);
    if (prefix_sv != nullptr || eff_idx != nullptr) {
        return DetourSvGetOrCreateVarDynamic(sv, pVars, scope, idx_sv);
    }

    const uint64_t base_len = *reinterpret_cast<const uint64_t*>(sv + 0x80);
    if (base_len == 0ULL || base_len >= 192ULL) {
        return g_orig_sv_get_or_create(sv, pVars, scope, idx_sv);
    }
    const uint64_t base_cap = *reinterpret_cast<const uint64_t*>(sv + 0x88);
    const char* const base_ptr = (base_cap > 0xFu)
        ? *reinterpret_cast<const char* const*>(sv + 0x70)
        : reinterpret_cast<const char*>(sv + 0x70);
    if (!base_ptr) {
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

    const StringViewArg key{ base_ptr, base_len };
    int64_t* const res = g_fn_varmap_get_or_ins(pVars, &key, def_val);
    IncStat(LocalStats().sv_get_create_stack_hits);
    return res;
}

__declspec(noinline) void DetourSvClearVarDynamic(
    const uint8_t* sv, uint8_t* vm, void* scope, const uint8_t* idx_sv) noexcept {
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

void __fastcall DetourSvClearVar(const uint8_t* sv, void* scope, const uint8_t* idx_sv) noexcept {
    if (!sv || !g_fn_resolve_varmap || !g_fn_varmap_clear_arr ||
        (g_trig_log_flag_slot && *g_trig_log_flag_slot != 0u)) {
        g_orig_sv_clear_var(sv, scope, idx_sv);
        return;
    }

    uint8_t* const vm = InlineResolveVarMapFast(sv, scope);
    if (vm == nullptr) {
        g_orig_sv_clear_var(sv, scope, idx_sv);
        return;
    }

    const uint8_t* const prefix_sv = *reinterpret_cast<const uint8_t* const*>(sv + 0x90);
    const uint8_t* const eff_idx   = idx_sv ? idx_sv : *reinterpret_cast<const uint8_t* const*>(sv + 0xA0);
    if (prefix_sv != nullptr || eff_idx != nullptr) {
        DetourSvClearVarDynamic(sv, vm, scope, idx_sv);
        return;
    }

    const uint64_t base_len = *reinterpret_cast<const uint64_t*>(sv + 0x80);
    if (base_len == 0ULL || base_len >= 192ULL) {
        g_orig_sv_clear_var(sv, scope, idx_sv);
        return;
    }
    const uint64_t base_cap = *reinterpret_cast<const uint64_t*>(sv + 0x88);
    const char* const base_ptr = (base_cap > 0xFu)
        ? *reinterpret_cast<const char* const*>(sv + 0x70)
        : reinterpret_cast<const char*>(sv + 0x70);
    if (!base_ptr) {
        g_orig_sv_clear_var(sv, scope, idx_sv);
        return;
    }

    const StringViewArg key{ base_ptr, base_len };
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

constexpr uint32_t kStrHashCacheSlots  = 64u;
constexpr uint32_t kStrHashCacheMask   = kStrHashCacheSlots - 1u;
constexpr size_t   kStrHashCacheMaxKey = 48u;

struct alignas(64) StrHashCacheEntry {
    uint32_t key_len_plus1;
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
    uint32_t h = 0u;
    const char* p = s;
    for (;;) {
        const uint8_t ch = static_cast<uint8_t>(*p++);
        if (ch == 0u) break;
        h = static_cast<uint32_t>(static_cast<int32_t>(h) + static_cast<int32_t>(static_cast<int8_t>(ch))) * 0x3Du;
    }
    return h;
}

using FnArr24Resize = void(__fastcall*)(uint8_t* arr, int32_t new_size);

FnArr24Resize         g_fn_arr24_resize   = nullptr;

constexpr uint32_t kTradeCanonSlots = 2048u;

struct alignas(64) TradeCanonSlot {
    std::atomic<uint32_t> seq{0u}; // odd = writing, even = stable
    uint32_t              c_raw         = 0u;
    uint64_t              epoch_and_cnt = 0ULL;
    const void*           rels_ptr      = nullptr;
    const void*           dip_ptr       = nullptr;
    uint32_t              canon_meta    = 0u;
    uint32_t              pad_          = 0u;
};
static_assert(sizeof(TradeCanonSlot) == 64u, "TradeCanonSlot must occupy one 64B cache line");

alignas(64) TradeCanonSlot        g_trade_canon[kTradeCanonSlots]{};

constexpr uint32_t kTradeBmMaxCountries = 2048u;
constexpr uint32_t kTradeBmMaxWords     = kTradeBmMaxCountries / 64u;

struct alignas(64) TradeTiBitmatrixState {
    // Low 2 bits: 0 = inactive, 1 = building, 2 = active.
    // Bits [31:2]: active reader reference count.
    std::atomic<uint32_t>   state{0u};
    uint32_t                num_countries = 0u;
    uint32_t                row_words     = 0u;
    const uint8_t* const*   all_countries = nullptr;
    const uint64_t*         ti_pos_ptr    = nullptr;
    const uint8_t*          ti_any_ptr    = nullptr;
    std::vector<uint64_t>   ti_pos;
    std::vector<uint8_t>    ti_any;
    std::vector<uint64_t>   row_major;
};

alignas(64) TradeTiBitmatrixState g_trade_ti_bm{};
alignas(64) std::atomic<uint32_t> g_trade_bm_last_n{0u};

struct TradeBmReaderGuard {
    bool pinned = false;
    ~TradeBmReaderGuard() noexcept {
        if (pinned) {
            g_trade_ti_bm.state.fetch_sub(4u, std::memory_order_release);
        }
    }
};

struct TradeScanTlsState {
    std::vector<TradePairItem24> local_items;
    void*                        batch_ctx       = nullptr;
    int32_t                      batch_matched   = 0;
    bool                         initialized     = false;
    bool                         batch_bm_pinned = false;

    ~TradeScanTlsState() noexcept {
        if (batch_bm_pinned) {
            batch_bm_pinned = false;
            g_trade_ti_bm.state.fetch_sub(4u, std::memory_order_release);
        }
    }

    void EnsureInit() {
        if (!initialized) {
            local_items.reserve(512u);
            initialized = true;
        }
    }

    void Prepare() {
        EnsureInit();
        local_items.clear();
    }
};

thread_local TradeScanTlsState t_trade_tls{};

void FlushTradeScanItems(void* ctx_raw,
                         int32_t total_matched,
                         std::vector<TradePairItem24>& items) noexcept {
    if (!ctx_raw || !g_fn_arr24_resize) {
        items.clear();
        return;
    }
    auto* const ctx      = reinterpret_cast<uint8_t*>(ctx_raw);
    uint8_t* const out_arr = *reinterpret_cast<uint8_t* const*>(ctx + 0x08);
    uint8_t* const r13_obj = *reinterpret_cast<uint8_t* const*>(ctx + 0x10);
    auto* const spinlock   = *reinterpret_cast<std::atomic<int32_t>* const*>(ctx + 0x18);
    auto* const total_cnt_atom = *reinterpret_cast<std::atomic<int32_t>* const*>(r13_obj + 0x08);

    if (total_matched != 0) {
        total_cnt_atom->fetch_add(total_matched, std::memory_order_acq_rel);
    }

    const int32_t local_cnt = static_cast<int32_t>(items.size());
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
        std::memcpy(dst_base + old_sz, items.data(),
                    static_cast<size_t>(local_cnt) * sizeof(TradePairItem24));
        spinlock->store(0, std::memory_order_release);
        items.clear();
    }
}

struct TradeCanonInfo {
    bool    dip_ok     = false;
    bool    full_canon = false;
    bool    skip_self  = false;
    int32_t canon_lo   = 0;
    int32_t canon_hi   = 0;
};

__forceinline int32_t SafeTradeTagToIdx(uint32_t raw_tag,
                                          const int32_t* tag_to_idx,
                                          int32_t tag_cnt) noexcept {
    if (raw_tag == 0u) return 0;
    if (!tag_to_idx || tag_cnt <= 0 || raw_tag >= static_cast<uint32_t>(tag_cnt)) {
        return -1;
    }
    return tag_to_idx[raw_tag];
}

__forceinline TradeCanonInfo QueryTradeCountryCanon(int32_t c_idx,
                                                    uint32_t c_raw,
                                                    const uint8_t* dip,
                                                    const uint8_t* const* rels,
                                                    int32_t rel_cnt,
                                                    const int32_t* tag_to_idx,
                                                    int32_t tag_cnt,
                                                    uint32_t cur_epoch) noexcept {
    TradeCanonInfo info{};
    if (static_cast<uint32_t>(c_idx) >= kTradeCanonSlots || !dip || !rels || rel_cnt <= 0) {
        return info;
    }
    const uint64_t want_ec =
        (static_cast<uint64_t>(cur_epoch) << 32u) | static_cast<uint32_t>(rel_cnt);
    TradeCanonSlot& slot = g_trade_canon[static_cast<uint32_t>(c_idx)];
    const uint32_t s1 = slot.seq.load(std::memory_order_acquire);
    if ((s1 & 1u) == 0u) {
        const uint64_t    ec   = std::atomic_ref<uint64_t>(slot.epoch_and_cnt).load(std::memory_order_relaxed);
        const void*       rp   = std::atomic_ref<const void*>(slot.rels_ptr).load(std::memory_order_relaxed);
        const void*       dp   = std::atomic_ref<const void*>(slot.dip_ptr).load(std::memory_order_relaxed);
        const uint32_t    cr   = std::atomic_ref<uint32_t>(slot.c_raw).load(std::memory_order_relaxed);
        const uint32_t    meta = std::atomic_ref<uint32_t>(slot.canon_meta).load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        if (slot.seq.load(std::memory_order_relaxed) == s1 &&
            ec == want_ec && rp == rels && dp == dip && cr == c_raw) {
            info.dip_ok     = true;
            info.canon_hi   = static_cast<int32_t>(meta & 0xFFFFu);
            info.canon_lo   = static_cast<int32_t>((meta >> 16u) & 1u);
            info.skip_self  = ((meta >> 17u) & 1u) != 0u;
            info.full_canon = ((meta >> 18u) & 1u) != 0u;
            return info;
        }
    }

    const uint8_t* const dip_ctry = *reinterpret_cast<const uint8_t* const*>(dip + 0x2D0);
    if (!dip_ctry) return info;
    const uint32_t dip_raw = *reinterpret_cast<const uint32_t*>(dip_ctry + 8);
    const int32_t  dip_idx = SafeTradeTagToIdx(dip_raw, tag_to_idx, tag_cnt);
    if (dip_idx != c_idx) return info;

    bool saw_null_rel = false;
    auto is_k_canon_or_null = [&](int32_t k) noexcept -> bool {
        const uint8_t* const rel = rels[k];
        if (!rel) {
            saw_null_rel = true;
            return true;
        }
        const uint32_t r_raw = *reinterpret_cast<const uint32_t*>(rel + 0x50);
        const int32_t  r_idx = SafeTradeTagToIdx(r_raw, tag_to_idx, tag_cnt);
        return (r_idx == k) && (*reinterpret_cast<const uint8_t* const*>(rel + 0x1F0) == dip);
    };

    const int32_t scan_lim = (rel_cnt < 65535) ? rel_cnt : 65535;
    const int32_t lo       = is_k_canon_or_null(0) ? 0 : 1;
    bool skip_self         = false;
    int32_t hi             = lo;
    for (int32_t k = lo; k < scan_lim; ++k) {
        if (is_k_canon_or_null(k)) {
            hi = k + 1;
        } else if (k == c_idx && !skip_self) {
            skip_self = true;
            hi = k + 1;
        } else {
            break;
        }
    }
    const bool full_canon = (lo == 0 && hi == rel_cnt && !skip_self);
    const uint32_t meta =
        (static_cast<uint32_t>(hi) & 0xFFFFu) |
        (static_cast<uint32_t>(lo & 1) << 16u) |
        (skip_self ? (1u << 17u) : 0u) |
        (full_canon ? (1u << 18u) : 0u);

    // Never publish entries relying on rels[k] == nullptr (avoids both stale partial cache
    // and wasted LOCK CMPXCHG + seqlock write).
    if (!saw_null_rel) {
        uint32_t exp_seq = slot.seq.load(std::memory_order_relaxed);
        if ((exp_seq & 1u) == 0u &&
            slot.seq.compare_exchange_strong(
                exp_seq, exp_seq + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            std::atomic_ref<uint64_t>(slot.epoch_and_cnt).store(want_ec, std::memory_order_relaxed);
            std::atomic_ref<const void*>(slot.rels_ptr).store(rels, std::memory_order_relaxed);
            std::atomic_ref<const void*>(slot.dip_ptr).store(dip, std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(slot.c_raw).store(c_raw, std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(slot.canon_meta).store(meta, std::memory_order_relaxed);
            slot.seq.store(exp_seq + 2u, std::memory_order_release);
        }
    }

    info.dip_ok     = true;
    info.full_canon = full_canon;
    info.skip_self  = skip_self;
    info.canon_lo   = lo;
    info.canon_hi   = hi;
    return info;
}

__forceinline uint8_t EvalCanTradeRelation(const uint8_t* rel,
                                           uint32_t c_raw,
                                           int32_t c_idx,
                                           uint32_t o_raw,
                                           int32_t o_idx,
                                           const int32_t* tag_to_idx,
                                           int32_t tag_cnt,
                                           const uint8_t* const* all_countries,
                                           int32_t ctry_cnt,
                                           const uint64_t* bm_ti_pos = nullptr,
                                           uint32_t bm_n = 0u,
                                           uint32_t bm_words = 0u) noexcept {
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
    const int32_t  owner_idx = (owner_raw == o_raw)
        ? o_idx
        : SafeTradeTagToIdx(owner_raw, tag_to_idx, tag_cnt);
    if (owner_idx < 0) return 0u;
    const uint8_t* const tgt_obj = *reinterpret_cast<const uint8_t* const*>(rel + 0x1F0);
    if (!tgt_obj) {
        return 0u;
    }
    const uint8_t* const tgt_tag = *reinterpret_cast<const uint8_t* const*>(tgt_obj + 0x2D0);
    if (!tgt_tag) {
        return 0u;
    }
    const uint32_t tgt_raw = *reinterpret_cast<const uint32_t*>(tgt_tag + 8);
    const int32_t  tgt_idx = (tgt_raw == c_raw)
        ? c_idx
        : SafeTradeTagToIdx(tgt_raw, tag_to_idx, tag_cnt);
    if (tgt_idx < 0) return 0u;
    if (bm_ti_pos &&
        static_cast<uint32_t>(tgt_idx) < bm_n &&
        static_cast<uint32_t>(owner_idx) < bm_n) {
        const uint64_t* const row =
            bm_ti_pos + static_cast<size_t>(static_cast<uint32_t>(tgt_idx)) * bm_words;
        return ((row[static_cast<uint32_t>(owner_idx) >> 6u] &
                 (1ULL << (static_cast<uint32_t>(owner_idx) & 63u))) != 0ULL) ? 1u : 0u;
    }
    if (!all_countries || owner_idx >= ctry_cnt) {
        return 0u;
    }
    const uint8_t* const owner_ctry = all_countries[owner_idx];
    if (!owner_ctry) {
        return 0u;
    }
    const int32_t ti_cnt = *reinterpret_cast<const int32_t*>(owner_ctry + 0xFC);
    if (ti_cnt <= 0) {
        return 0u;
    }
    const int64_t* const ti_arr = *reinterpret_cast<const int64_t* const*>(owner_ctry + 0xF0);
    if (!ti_arr) {
        return 0u;
    }
    if (static_cast<uint32_t>(tgt_idx) >= static_cast<uint32_t>(ti_cnt)) {
        return 0u;
    }
    return (ti_arr[tgt_idx] > 0LL) ? 1u : 0u;
}

}

void PublishJzmcModifierShadow(const void* mod) noexcept {
    PublishShadowInternal(reinterpret_cast<const CModifierView*>(mod));
}

void InvalidateJzmcModifierShadow(const void* mod) noexcept {
    InvalidateShadowInternal(mod);
}

bool TryJzmcShadowOnly(const void* mod_raw, uint32_t mod_id, int64_t* out_val) noexcept {
    if (mod_id >= kMaxCachedModIds || g_shadow_active_hint.load(std::memory_order_relaxed) == 0u) {
        return false;
    }
    const auto* const mod = reinterpret_cast<const CModifierView*>(mod_raw);
    const uintptr_t key = reinterpret_cast<uintptr_t>(mod);
    const uint32_t s0 = ShadowBucketBase(key);
    for (uint32_t p = 0u; p < kShadowProbe; ++p) {
        const uint32_t idx = s0 + p;
        if (g_shadow_keys[idx].load(std::memory_order_acquire) != key) {
            continue;
        }
        const JzmcShadowSlot& slot = g_shadow_slots[idx];
        const uint32_t sq1 = slot.seq.load(std::memory_order_acquire);
        if ((sq1 & 1u) != 0u) return false;

        const uintptr_t c_key  = slot.slot_key.load(std::memory_order_relaxed);
        const uint32_t  c_val  = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(slot.valid)).load(std::memory_order_relaxed);
        const int32_t   c_sz   = std::atomic_ref<int32_t>(const_cast<int32_t&>(slot.snap_size)).load(std::memory_order_relaxed);
        const ModEntry* c_data = std::atomic_ref<const ModEntry*>(const_cast<const ModEntry*&>(slot.snap_data)).load(std::memory_order_relaxed);
        const uint32_t  c_aw   = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(slot.active_words)).load(std::memory_order_relaxed);

        const int32_t sz = mod->size;
        const ModEntry* const data = mod->data;
        if (c_key == key && c_val != 0u && c_data == data && c_sz == sz) {
            const uint32_t w = mod_id >> 6u;
            if (w >= c_aw) {
                std::atomic_thread_fence(std::memory_order_acquire);
                if (slot.seq.load(std::memory_order_relaxed) == sq1) {
                    *out_val = 0LL;
                    IncZeroRejectBatched();
                    return true;
                }
                return false;
            }
            const uint64_t bit_mask = 1ULL << (mod_id & 63u);
            const uint32_t blk = w / kPresenceWordsPerLine;
            const uint32_t sub = w - blk * kPresenceWordsPerLine;
            const JzmcPresenceLine& line = slot.lines[blk];
            const uint64_t word = std::atomic_ref<uint64_t>(const_cast<uint64_t&>(line.presence[sub])).load(std::memory_order_relaxed);
            if ((word & bit_mask) == 0ULL) {
                std::atomic_thread_fence(std::memory_order_acquire);
                if (slot.seq.load(std::memory_order_relaxed) == sq1) {
                    *out_val = 0LL;
                    IncZeroRejectBatched();
                    return true;
                }
                return false;
            }
            const uint8_t  uniq = std::atomic_ref<uint8_t>(const_cast<uint8_t&>(slot.unique_sorted)).load(std::memory_order_relaxed);
            const uint16_t wp   = std::atomic_ref<uint16_t>(const_cast<uint16_t&>(line.word_prefix[sub])).load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (slot.seq.load(std::memory_order_relaxed) == sq1 && uniq != 0u) {
                const uint32_t rank = static_cast<uint32_t>(wp) + Popcnt64Swar(word & (bit_mask - 1ULL));
                if (rank < static_cast<uint32_t>(sz) && data[rank].id == mod_id) {
                    if (ApplyModFlagsExact(mod_id, data[rank].val, out_val)) {
                        IncShadowHitBatched();
                        return true;
                    }
                    return false;
                }
            }
        }
        return false;
    }
    return false;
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

    if (g_shadow_active_hint.load(std::memory_order_relaxed) != 0u) {
        const uintptr_t key = reinterpret_cast<uintptr_t>(mod);
        const uint32_t s0 = ShadowBucketBase(key);
        for (uint32_t p = 0u; p < kShadowProbe; ++p) {
            const uint32_t idx = s0 + p;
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
            const uint32_t  c_aw   = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(slot.active_words)).load(std::memory_order_relaxed);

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
                    if (w >= c_aw) {
                        std::atomic_thread_fence(std::memory_order_acquire);
                        if (slot.seq.load(std::memory_order_relaxed) == sq1) {
                            *out_val = 0LL;
                            IncStat(LocalStats().jzmc_zero_rejects);
                            return true;
                        }
                        break;
                    }
                    const uint64_t bit_mask = 1ULL << (mod_id & 63u);
                    const uint32_t blk = w / kPresenceWordsPerLine;
                    const uint32_t sub = w - blk * kPresenceWordsPerLine;
                    const JzmcPresenceLine& line = slot.lines[blk];
                    const uint64_t word = std::atomic_ref<uint64_t>(const_cast<uint64_t&>(line.presence[sub])).load(std::memory_order_relaxed);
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
                    const uint16_t wp  = std::atomic_ref<uint16_t>(const_cast<uint16_t&>(line.word_prefix[sub])).load(std::memory_order_relaxed);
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

    if (mod_id < data[0].id || mod_id > data[sz - 1].id) {
        *out_val = 0LL;
        IncStat(LocalStats().mod_range_rejects);
        return true;
    }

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

__forceinline bool TryFastScriptValEvalCore(const uint8_t* sv,
                                            int64_t* out,
                                            void* a3,
                                            uint8_t a5,
                                            bool is_temp_only,
                                            bool check_temp,
                                            bool can_scope,
                                            const uint8_t* def_sv,
                                            const char* base_ptr,
                                            uint64_t base_len,
                                            const char* nptr,
                                            uint64_t nlen,
                                            bool is_static_base) noexcept {
    uint32_t base_hash = 0u;
    uint32_t pre_ep_tag = 0u;
    uint32_t dyn_neg_mask = 0u;
    uint32_t pre_raw_ep = 0u;
    SvPrehashSlot* const pre_slot = LookupOrPublishSvPrehash(
        sv, base_ptr, base_len, base_hash, pre_ep_tag, dyn_neg_mask, &pre_raw_ep);

    uint32_t hash_val = 0u;
    bool has_hash = false;
    if (is_static_base) {
        hash_val = base_hash;
        has_hash = true;
    }

    if (check_temp) {
        const uint8_t* const tmap = GetTempVarMapFast();
        if (tmap == nullptr) {
            return false;
        }
        if (*reinterpret_cast<const int32_t*>(tmap + 0x20) > 0) {
            if (!has_hash) {
                hash_val = (g_e4_scriptval_opt && nlen >= base_len)
                    ? Fnv1a32Continue(base_hash, nptr + base_len, static_cast<size_t>(nlen - base_len))
                    : algo::Fnv1a32(nptr, static_cast<size_t>(nlen));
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

    const uint8_t* const vm = InlineResolveVarMapFast(sv, a3);

    if (vm != nullptr) {
        const uint8_t* const dyn_map = *reinterpret_cast<const uint8_t* const*>(vm + 0x30);
        if (dyn_map != nullptr) {
            const int32_t dbit = ResolveDynMapBit(dyn_map, pre_raw_ep);
            const bool proven_absent =
                (dbit >= 0 && pre_slot != nullptr && ((dyn_neg_mask & (1u << static_cast<uint32_t>(dbit))) != 0u));
            if (!proven_absent) {
                if (algo::MsvcUnorderedMapFindFnv1a(dyn_map, base_ptr, base_len) != nullptr) {
                    return false;
                }
                if (dbit >= 0 && pre_slot != nullptr) {
                    (void)SetSvPrehashDynNegBits(pre_slot, pre_ep_tag, 1u << static_cast<uint32_t>(dbit));
                }
            }
        }
    }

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

    if (vm != nullptr && *reinterpret_cast<const int32_t*>(vm + 0x20) > 0) {
        if (!has_hash) {
            hash_val = (g_e4_scriptval_opt && nlen >= base_len)
                ? Fnv1a32Continue(base_hash, nptr + base_len, static_cast<size_t>(nlen - base_len))
                : algo::Fnv1a32(nptr, static_cast<size_t>(nlen));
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

    if (def_sv != nullptr) {
        *out = *reinterpret_cast<const int64_t*>(def_sv + 0x40);
        IncStat(LocalStats().sv_eval_ext_hits);
        return true;
    }

    *out = 0LL;
    IncStat(LocalStats().sv_eval_ext_hits);
    return true;
}

__declspec(noinline) bool TryFastScriptValEvalDynamic(const uint8_t* sv,
                                                      int64_t* out,
                                                      void* a3,
                                                      void* a4,
                                                      uint8_t a5,
                                                      bool is_temp_only,
                                                      bool check_temp,
                                                      bool can_scope,
                                                      const uint8_t* def_sv,
                                                      const char* base_ptr,
                                                      uint64_t base_len) noexcept {
    char name_buf[256];
    const char* nptr = nullptr;
    uint64_t    nlen = 0ULL;
    bool        is_static_base = false;
    if (!BuildVarNameOnStack(sv, a3, reinterpret_cast<const uint8_t*>(a4),
                             name_buf, nptr, nlen, is_static_base)) {
        return false;
    }
    return TryFastScriptValEvalCore(sv, out, a3, a5, is_temp_only, check_temp, can_scope,
                                    def_sv, base_ptr, base_len, nptr, nlen, is_static_base);
}

bool TryFastScriptValEvalExt(const uint8_t* sv,
                             int64_t* out,
                             void* a3,
                             void* a4,
                             uint8_t a5) noexcept {
    if (!sv || !out) return false;
    if (g_trig_log_flag_slot && *g_trig_log_flag_slot != 0u) return false;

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
        return false;
    }
    if (is_temp_only && def_sv != nullptr) {
        return false;
    }
    if (a5 != 0u && g_fn_sv_special_token == nullptr) {
        return false;
    }

    const bool has_explicit_scope =
        sv[0x0C] != 0u ||
        *reinterpret_cast<const int32_t*>(sv + 0x10) != 0 ||
        *reinterpret_cast<const int32_t*>(sv + 0x18) > 0 ||
        *reinterpret_cast<const uint64_t*>(sv + 0x20) != 0ULL ||
        *reinterpret_cast<const int32_t*>(sv + 0x28) > 0 ||
        *reinterpret_cast<const int32_t*>(sv + 0x2C) != 0 ||
        *reinterpret_cast<const int32_t*>(sv + 0x30) != 0 ||
        *reinterpret_cast<const uint64_t*>(sv + 0x50) != 0ULL ||
        *reinterpret_cast<const int32_t*>(sv + 0x64) != 0;
    const bool check_temp = is_temp_only || !has_explicit_scope;
    const bool can_scope  = (!is_temp_only && g_fn_resolve_varmap != nullptr);
    if (!check_temp && !can_scope) {
        return false;
    }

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
    const uint8_t* const idx_sv = a4
        ? reinterpret_cast<const uint8_t*>(a4)
        : *reinterpret_cast<const uint8_t* const*>(sv + 0xA0);

    if (prefix_sv == nullptr && idx_sv == nullptr) {
        return TryFastScriptValEvalCore(sv, out, a3, a5, is_temp_only, check_temp, can_scope,
                                        def_sv, base_ptr, base_len, base_ptr, base_len, true);
    }

    return TryFastScriptValEvalDynamic(sv, out, a3, a4, a5, is_temp_only, check_temp, can_scope,
                                       def_sv, base_ptr, base_len);
}

void SetRvmFastEnabled(bool enabled) noexcept {
    g_e3_rvm_fast_enabled = enabled;
}

void SetTradeBitmatrixEnabled(bool enabled) noexcept {
    g_e4_trade_bitmatrix = enabled;
}

void SetScriptValOptEnabled(bool enabled) noexcept {
    g_e4_scriptval_opt = enabled;
}

void SetModAddBatchEnabled(bool enabled) noexcept {
    g_e5_mod_add_batch_enabled = enabled;
}

uint8_t* ResolveVarMapFastForDetour(const uint8_t* sv, void* scope_ctx) noexcept {
    return InlineResolveVarMapFast(sv, scope_ctx);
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
    uint8_t* const r13_obj = *reinterpret_cast<uint8_t* const*>(ctx + 0x10);

    void* const* const ptr_tbl =
        *reinterpret_cast<void* const* const*>(*reinterpret_cast<const uint8_t* const*>(r13_obj + 0x00));

    const int32_t* const tag_to_idx = *reinterpret_cast<const int32_t* const*>(gs + g_off_gs_tag_to_idx);
    const int32_t        tag_cnt    = *reinterpret_cast<const int32_t*>(gs + g_off_gs_tag_to_idx + 0x0Cu);
    const uint8_t* const* const all_countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_off_gs_countries);
    const int32_t        ctry_cnt   = *reinterpret_cast<const int32_t*>(gs + g_off_gs_countries + 0x0Cu);
    const uint32_t cur_epoch = g_session_epoch.load(std::memory_order_acquire);

    TradeScanTlsState& tls = t_trade_tls;
    const bool in_batch = (tls.batch_ctx == ctx_raw);
    const size_t saved_items_sz = in_batch ? tls.local_items.size() : 0u;
    int32_t total_matched = 0;

    TradeBmReaderGuard bm_guard{};
    bool bm_pinned = (in_batch && tls.batch_bm_pinned);
    if (!bm_pinned && g_e4_trade_bitmatrix) {
        uint32_t st = g_trade_ti_bm.state.load(std::memory_order_acquire);
        while ((st & 3u) == 2u) {
            if (g_trade_ti_bm.state.compare_exchange_weak(
                    st, st + 4u, std::memory_order_acq_rel, std::memory_order_acquire)) {
                bm_guard.pinned = true;
                bm_pinned = true;
                break;
            }
        }
    }
    const bool bm_active =
        bm_pinned &&
        g_trade_ti_bm.all_countries == all_countries;
    const uint32_t        bm_n     = bm_active ? g_trade_ti_bm.num_countries : 0u;
    const uint32_t        bm_words = bm_active ? g_trade_ti_bm.row_words : 0u;
    const uint64_t* const bm_pos   = bm_active ? g_trade_ti_bm.ti_pos_ptr : nullptr;
    const uint8_t*  const bm_any   = bm_active ? g_trade_ti_bm.ti_any_ptr : nullptr;

    try {
        if (in_batch) {
            tls.EnsureInit();
        } else {
            tls.Prepare();
        }

        for (int32_t i = start_i; i != end_i; ++i) {
            const uint8_t* const ctry = countries_src[i];
            if (!ctry) continue;
            const uint32_t c_raw = *reinterpret_cast<const uint32_t*>(ctry + 8);
            const int32_t  c_idx = SafeTradeTagToIdx(c_raw, tag_to_idx, tag_cnt);
            if (c_idx < 0 || c_idx >= ctry_cnt) continue;
            void* const self_ptr = ptr_tbl[c_idx];
            if (!self_ptr) continue;

            const uint8_t* const sub = *reinterpret_cast<const uint8_t* const*>(ctry + 0x11F8);
            if (!sub) continue;
            const int32_t rcnt = *reinterpret_cast<const int32_t*>(sub + 0x794);
            if (rcnt <= 0) continue;

            uint8_t* const* const routes = *reinterpret_cast<uint8_t* const* const*>(sub + 0x788);
            const uint8_t* const dip     = *reinterpret_cast<const uint8_t* const*>(ctry + 0xF88);
            if (!routes || !dip) continue;
            const uint8_t* const* const rels = *reinterpret_cast<const uint8_t* const* const*>(dip + 8);
            const int32_t rel_cnt        = *reinterpret_cast<const int32_t*>(dip + 0x14);

            const TradeCanonInfo canon = QueryTradeCountryCanon(
                c_idx, c_raw, dip, rels, rel_cnt, tag_to_idx, tag_cnt, cur_epoch);
            const bool bm_row_ready = bm_active && (static_cast<uint32_t>(c_idx) < bm_n);
            if (bm_active) {
                IncStat(LocalStats().trade_bm_hits);
            }

            if (canon.dip_ok && canon.canon_hi > canon.canon_lo) {
                if (bm_row_ready && canon.full_canon &&
                    bm_any[static_cast<uint32_t>(c_idx)] == 0u &&
                    rel_cnt <= static_cast<int32_t>(bm_n)) {
                    continue;
                }

                const int32_t p8_lim = (rcnt < 8) ? rcnt : 8;
                for (int32_t p = 0; p < p8_lim; ++p) {
                    if (uint8_t* const rp = routes[p]) {
                        _mm_prefetch(reinterpret_cast<const char*>(rp), _MM_HINT_T0);
                    }
                }

                const uint64_t* const row_ti = bm_row_ready
                    ? (bm_pos + static_cast<size_t>(static_cast<uint32_t>(c_idx)) * bm_words)
                    : nullptr;
                uint64_t rel_seen[kTradeBmMaxWords];
                uint64_t rel_ok[kTradeBmMaxWords];
                const uint32_t rel_cap_n = (static_cast<uint32_t>(rel_cnt) < kTradeBmMaxCountries)
                    ? static_cast<uint32_t>(rel_cnt)
                    : kTradeBmMaxCountries;
                const uint32_t rel_words = (rel_cap_n + 63u) >> 6u;
                const bool use_rel_cache = (rcnt > 2) && (rel_words > 0u);
                if (use_rel_cache) {
                    std::memset(rel_seen, 0, static_cast<size_t>(rel_words) * sizeof(uint64_t));
                    std::memset(rel_ok,   0, static_cast<size_t>(rel_words) * sizeof(uint64_t));
                }

                for (int32_t k = 0; k < rcnt; ++k) {
                    if (k + 8 < rcnt) {
                        if (uint8_t* const r8 = routes[k + 8]) {
                            _mm_prefetch(reinterpret_cast<const char*>(r8), _MM_HINT_T0);
                        }
                    }

                    uint8_t* const route = routes[k];
                    if (!route) continue;
                    const uint32_t o_raw = *reinterpret_cast<const uint32_t*>(route + 0x34);
                    const int32_t  o_idx = SafeTradeTagToIdx(o_raw, tag_to_idx, tag_cnt);
                    if (o_idx < 0 || static_cast<uint32_t>(o_idx) >= static_cast<uint32_t>(rel_cnt)) {
                        continue;
                    }

                    const bool o_canon =
                        (o_idx >= canon.canon_lo) &&
                        (o_idx < canon.canon_hi) &&
                        (!canon.skip_self || o_idx != c_idx);

                    if (!o_canon) {
                        if (!EvalCanTradeRelation(
                                rels[o_idx], c_raw, c_idx, o_raw, o_idx, tag_to_idx, tag_cnt,
                                all_countries, ctry_cnt, bm_pos, bm_n, bm_words)) {
                            continue;
                        }
                    } else {
                        if (row_ti && static_cast<uint32_t>(o_idx) < bm_n) {
                            const uint32_t w   = static_cast<uint32_t>(o_idx) >> 6u;
                            const uint64_t bit = 1ULL << (static_cast<uint32_t>(o_idx) & 63u);
                            if ((row_ti[w] & bit) == 0ULL) continue;
                        } else {
                            if (!all_countries || o_idx >= ctry_cnt) continue;
                            const uint8_t* const other_ctry = all_countries[o_idx];
                            if (!other_ctry) continue;
                            const int32_t o_ti_cnt = *reinterpret_cast<const int32_t*>(other_ctry + 0xFC);
                            if (static_cast<uint32_t>(c_idx) >= static_cast<uint32_t>(o_ti_cnt)) continue;
                            const int64_t* const o_ti_arr = *reinterpret_cast<const int64_t* const*>(other_ctry + 0xF0);
                            if (!o_ti_arr || o_ti_arr[c_idx] <= 0LL) continue;
                        }

                        bool rel_pass = false;
                        if (use_rel_cache && static_cast<uint32_t>(o_idx) < rel_cap_n) {
                            const uint32_t rw   = static_cast<uint32_t>(o_idx) >> 6u;
                            const uint64_t rbit = 1ULL << (static_cast<uint32_t>(o_idx) & 63u);
                            if ((rel_seen[rw] & rbit) != 0ULL) {
                                rel_pass = ((rel_ok[rw] & rbit) != 0ULL);
                            } else {
                                rel_seen[rw] |= rbit;
                                const uint8_t* const rel = rels[o_idx];
                                if (rel) {
                                    const uint64_t block_flags =
                                        *reinterpret_cast<const uint64_t*>(rel + 0x2F8) |
                                        *reinterpret_cast<const uint64_t*>(rel + 0x260) |
                                        *reinterpret_cast<const uint64_t*>(rel + 0x268);
                                    if (block_flags == 0ULL) {
                                        const uint8_t* const war = *reinterpret_cast<const uint8_t* const*>(rel + 0x2E8);
                                        if (!war || war[0x49] != 0u) {
                                            rel_pass = true;
                                            rel_ok[rw] |= rbit;
                                        }
                                    }
                                }
                            }
                        } else {
                            const uint8_t* const rel = rels[o_idx];
                            if (rel) {
                                const uint64_t block_flags =
                                    *reinterpret_cast<const uint64_t*>(rel + 0x2F8) |
                                    *reinterpret_cast<const uint64_t*>(rel + 0x260) |
                                    *reinterpret_cast<const uint64_t*>(rel + 0x268);
                                if (block_flags == 0ULL) {
                                    const uint8_t* const war = *reinterpret_cast<const uint8_t* const*>(rel + 0x2E8);
                                    rel_pass = (!war || war[0x49] != 0u);
                                }
                            }
                        }
                        if (!rel_pass) continue;
                    }

                    ++total_matched;
                    if (route[0x78] == 0u) continue;
                    if (o_idx >= ctry_cnt) {
                        route[0x78] = 0u;
                        continue;
                    }

                    void* const other_ptr = ptr_tbl[o_idx];
                    if (!other_ptr) {
                        route[0x78] = 0u;
                        continue;
                    }
                    tls.local_items.push_back(TradePairItem24{ other_ptr, self_ptr, route });
                }
            } else {
                const int32_t p8_lim = (rcnt < 8) ? rcnt : 8;
                for (int32_t p = 0; p < p8_lim; ++p) {
                    if (uint8_t* const rp = routes[p]) {
                        _mm_prefetch(reinterpret_cast<const char*>(rp), _MM_HINT_T0);
                    }
                }
                for (int32_t k = 0; k < rcnt; ++k) {
                    if (k + 8 < rcnt) {
                        if (uint8_t* const r8 = routes[k + 8]) {
                            _mm_prefetch(reinterpret_cast<const char*>(r8), _MM_HINT_T0);
                        }
                    }

                    uint8_t* const route = routes[k];
                    if (!route) continue;
                    const uint32_t o_raw = *reinterpret_cast<const uint32_t*>(route + 0x34);
                    const int32_t  o_idx = SafeTradeTagToIdx(o_raw, tag_to_idx, tag_cnt);

                    if (!rels || o_idx < 0 || static_cast<uint32_t>(o_idx) >= static_cast<uint32_t>(rel_cnt) ||
                        !EvalCanTradeRelation(
                            rels[o_idx], c_raw, c_idx, o_raw, o_idx, tag_to_idx, tag_cnt,
                            all_countries, ctry_cnt, bm_pos, bm_n, bm_words)) {
                        continue;
                    }

                    ++total_matched;
                    if (route[0x78] == 0u) continue;
                    if (o_idx >= ctry_cnt) {
                        route[0x78] = 0u;
                        continue;
                    }

                    void* const other_ptr = ptr_tbl[o_idx];
                    if (!other_ptr) {
                        route[0x78] = 0u;
                        continue;
                    }
                    tls.local_items.push_back(TradePairItem24{ other_ptr, self_ptr, route });
                }
            }
        }
    } catch (...) {
        if (in_batch) {
            tls.local_items.resize(saved_items_sz);
        } else {
            tls.local_items.clear();
        }
        return false;
    }

    if (in_batch) {
        tls.batch_matched += total_matched;
        IncStat(LocalStats().trade_scan_fast_hits);
        return true;
    }

    FlushTradeScanItems(ctx_raw, total_matched, tls.local_items);
    IncStat(LocalStats().trade_scan_fast_hits);
    return true;
}

void BeginTradeScanWorkerBatch(void* ctx_raw) noexcept {
    if (!ctx_raw) return;
    TradeScanTlsState& tls = t_trade_tls;
    if (tls.batch_ctx != nullptr) return;
    try {
        tls.Prepare();
    } catch (...) {
        return;
    }
    tls.batch_ctx       = ctx_raw;
    tls.batch_matched   = 0;
    tls.batch_bm_pinned = false;
    if (g_e4_trade_bitmatrix) {
        uint32_t st = g_trade_ti_bm.state.load(std::memory_order_acquire);
        while ((st & 3u) == 2u) {
            if (g_trade_ti_bm.state.compare_exchange_weak(
                    st, st + 4u, std::memory_order_acq_rel, std::memory_order_acquire)) {
                tls.batch_bm_pinned = true;
                break;
            }
        }
    }
}

void EndTradeScanWorkerBatch(void* ctx_raw) noexcept {
    if (!ctx_raw) return;
    TradeScanTlsState& tls = t_trade_tls;
    if (tls.batch_ctx != ctx_raw) return;
    if (tls.batch_bm_pinned) {
        tls.batch_bm_pinned = false;
        g_trade_ti_bm.state.fetch_sub(4u, std::memory_order_release);
    }
    const int32_t matched = tls.batch_matched;
    tls.batch_ctx     = nullptr;
    tls.batch_matched = 0;
    FlushTradeScanItems(ctx_raw, matched, tls.local_items);
}

__forceinline uint32_t Pack4Int64PosSse2(const int64_t* p, const __m128i zero) noexcept {
    const __m128i a   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
    const __m128i b   = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 2));
    const __m128i los = _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b), _MM_SHUFFLE(2, 0, 2, 0)));
    const __m128i his = _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b), _MM_SHUFFLE(3, 1, 3, 1)));
    const __m128i gt_hi  = _mm_cmpgt_epi32(his, zero);
    const __m128i eq_hi  = _mm_cmpeq_epi32(his, zero);
    const __m128i eq_lo  = _mm_cmpeq_epi32(los, zero);
    const __m128i pos_lo = _mm_andnot_si128(eq_lo, eq_hi);
    const __m128i pos    = _mm_or_si128(gt_hi, pos_lo);
    return static_cast<uint32_t>(_mm_movemask_ps(_mm_castsi128_ps(pos)));
}

__forceinline uint64_t Transpose8x8Bits(uint64_t x) noexcept {
    uint64_t t = (x ^ (x >> 7u)) & 0x00AA00AA00AA00AAULL;
    x = x ^ t ^ (t << 7u);
    t = (x ^ (x >> 14u)) & 0x0000CCCC0000CCCCULL;
    x = x ^ t ^ (t << 14u);
    t = (x ^ (x >> 28u)) & 0x00000000F0F0F0F0ULL;
    x = x ^ t ^ (t << 28u);
    return x;
}

void BuildTradeTiBitmatrixFast(const uint8_t* const* all_countries,
                               uint32_t n,
                               uint32_t words,
                               uint64_t* row_major,
                               uint64_t* ti_pos,
                               uint8_t* ti_any) noexcept {
    const uint32_t n_pad8 = (n + 7u) & ~7u;
    const size_t rm_words = static_cast<size_t>(n_pad8) * static_cast<size_t>(words);
    const size_t dst_words = static_cast<size_t>(n) * static_cast<size_t>(words);
    std::memset(row_major, 0, rm_words * sizeof(uint64_t));
    std::memset(ti_pos, 0, dst_words * sizeof(uint64_t));

    const __m128i zero = _mm_setzero_si128();

    for (uint32_t o = 0u; o < n; ++o) {
        if (o + 2u < n) {
            if (const uint8_t* const c2 = all_countries[o + 2u]) {
                _mm_prefetch(reinterpret_cast<const char*>(c2 + 0xF0), _MM_HINT_T0);
            }
        }
        if (o + 1u < n) {
            if (const uint8_t* const c1 = all_countries[o + 1u]) {
                if (const int64_t* const a1 = *reinterpret_cast<const int64_t* const*>(c1 + 0xF0)) {
                    _mm_prefetch(reinterpret_cast<const char*>(a1), _MM_HINT_T0);
                }
            }
        }

        const uint8_t* const other_ctry = all_countries[o];
        if (!other_ctry) continue;
        const int32_t o_ti_cnt = *reinterpret_cast<const int32_t*>(other_ctry + 0xFC);
        if (o_ti_cnt <= 0) continue;
        const int64_t* const o_ti_arr = *reinterpret_cast<const int64_t* const*>(other_ctry + 0xF0);
        if (!o_ti_arr) continue;

        const uint32_t lim = (static_cast<uint32_t>(o_ti_cnt) < n) ? static_cast<uint32_t>(o_ti_cnt) : n;
        uint64_t* const dst_row = row_major + static_cast<size_t>(o) * static_cast<size_t>(words);

        uint32_t c = 0u;
        uint32_t w = 0u;
        for (; c + 64u <= lim; c += 64u, ++w) {
            const int64_t* const p = o_ti_arr + c;
            uint64_t word = 0ULL;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p +  0u, zero)) <<  0u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p +  4u, zero)) <<  4u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p +  8u, zero)) <<  8u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 12u, zero)) << 12u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 16u, zero)) << 16u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 20u, zero)) << 20u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 24u, zero)) << 24u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 28u, zero)) << 28u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 32u, zero)) << 32u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 36u, zero)) << 36u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 40u, zero)) << 40u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 44u, zero)) << 44u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 48u, zero)) << 48u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 52u, zero)) << 52u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 56u, zero)) << 56u;
            word |= static_cast<uint64_t>(Pack4Int64PosSse2(p + 60u, zero)) << 60u;
            dst_row[w] = word;
        }
        if (c < lim) {
            uint64_t word = 0ULL;
            uint32_t shift = 0u;
            for (; c + 4u <= lim; c += 4u, shift += 4u) {
                word |= static_cast<uint64_t>(Pack4Int64PosSse2(o_ti_arr + c, zero)) << shift;
            }
            for (; c < lim; ++c, ++shift) {
                if (o_ti_arr[c] > 0LL) {
                    word |= (1ULL << shift);
                }
            }
            dst_row[w] = word;
        }
    }

    const size_t row_bytes = static_cast<size_t>(words) * 8u;
    const uint32_t num_bytes = (n + 7u) >> 3u;
    const auto* const rm_bytes  = reinterpret_cast<const uint8_t*>(row_major);
    auto* const       dst_bytes = reinterpret_cast<uint8_t*>(ti_pos);

    for (uint32_t cb = 0u; cb < num_bytes; ++cb) {
        const uint32_t c0 = cb << 3u;
        const uint32_t c_rem = n - c0;
        const uint32_t c_cnt = (c_rem < 8u) ? c_rem : 8u;
        uint64_t any_acc = 0ULL;

        for (uint32_t ob = 0u; ob < num_bytes; ++ob) {
            const size_t base_off = static_cast<size_t>(ob << 3u) * row_bytes + cb;
            const uint64_t x =
                (static_cast<uint64_t>(rm_bytes[base_off + 0u * row_bytes]) <<  0u) |
                (static_cast<uint64_t>(rm_bytes[base_off + 1u * row_bytes]) <<  8u) |
                (static_cast<uint64_t>(rm_bytes[base_off + 2u * row_bytes]) << 16u) |
                (static_cast<uint64_t>(rm_bytes[base_off + 3u * row_bytes]) << 24u) |
                (static_cast<uint64_t>(rm_bytes[base_off + 4u * row_bytes]) << 32u) |
                (static_cast<uint64_t>(rm_bytes[base_off + 5u * row_bytes]) << 40u) |
                (static_cast<uint64_t>(rm_bytes[base_off + 6u * row_bytes]) << 48u) |
                (static_cast<uint64_t>(rm_bytes[base_off + 7u * row_bytes]) << 56u);
            if (x == 0ULL) continue;

            const uint64_t y = Transpose8x8Bits(x);
            any_acc |= y;

            uint8_t* const d0 = dst_bytes + static_cast<size_t>(c0) * row_bytes + ob;
            if (c_cnt == 8u) {
                d0[0u * row_bytes] = static_cast<uint8_t>(y >>  0u);
                d0[1u * row_bytes] = static_cast<uint8_t>(y >>  8u);
                d0[2u * row_bytes] = static_cast<uint8_t>(y >> 16u);
                d0[3u * row_bytes] = static_cast<uint8_t>(y >> 24u);
                d0[4u * row_bytes] = static_cast<uint8_t>(y >> 32u);
                d0[5u * row_bytes] = static_cast<uint8_t>(y >> 40u);
                d0[6u * row_bytes] = static_cast<uint8_t>(y >> 48u);
                d0[7u * row_bytes] = static_cast<uint8_t>(y >> 56u);
            } else {
                for (uint32_t j = 0u; j < c_cnt; ++j) {
                    d0[static_cast<size_t>(j) * row_bytes] = static_cast<uint8_t>(y >> (j * 8u));
                }
            }
        }

        for (uint32_t j = 0u; j < c_cnt; ++j) {
            ti_any[c0 + j] = (((any_acc >> (j * 8u)) & 0xFFULL) != 0ULL) ? 1u : 0u;
        }
    }
}

bool BeginTradeTiBitmatrix() noexcept {
    if (!g_e4_trade_bitmatrix || !g_gamestate_slot || !g_off_gs_countries) {
        return false;
    }
    const uint8_t* const gs = *g_gamestate_slot;
    if (!gs) return false;
    const uint8_t* const* const all_countries =
        *reinterpret_cast<const uint8_t* const* const*>(gs + g_off_gs_countries);
    const int32_t ctry_cnt =
        *reinterpret_cast<const int32_t*>(gs + g_off_gs_countries + 0x0Cu);
    if (ctry_cnt > 0) {
        g_trade_bm_last_n.store(static_cast<uint32_t>(ctry_cnt), std::memory_order_relaxed);
    }
    if (!all_countries || ctry_cnt <= 0 ||
        static_cast<uint32_t>(ctry_cnt) > kTradeBmMaxCountries) {
        return false;
    }

    uint32_t expected = 0u;
    if (!g_trade_ti_bm.state.compare_exchange_strong(
            expected, 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        return false;
    }

    const uint32_t n = static_cast<uint32_t>(ctry_cnt);
    const uint32_t n_pad8 = (n + 7u) & ~7u;
    const uint32_t words = (n + 63u) >> 6u;
    const size_t total_words = static_cast<size_t>(n) * static_cast<size_t>(words);
    const size_t rm_words    = static_cast<size_t>(n_pad8) * static_cast<size_t>(words);
    try {
        if (g_trade_ti_bm.ti_pos.size() < total_words) {
            g_trade_ti_bm.ti_pos.resize(total_words);
        }
        if (g_trade_ti_bm.ti_any.size() < static_cast<size_t>(n)) {
            g_trade_ti_bm.ti_any.resize(static_cast<size_t>(n));
        }
        if (g_trade_ti_bm.row_major.size() < rm_words) {
            g_trade_ti_bm.row_major.resize(rm_words);
        }
    } catch (...) {
        g_trade_ti_bm.state.store(0u, std::memory_order_release);
        return false;
    }

    uint64_t* const ti_pos    = g_trade_ti_bm.ti_pos.data();
    uint8_t*  const ti_any    = g_trade_ti_bm.ti_any.data();
    uint64_t* const row_major = g_trade_ti_bm.row_major.data();

    BuildTradeTiBitmatrixFast(all_countries, n, words, row_major, ti_pos, ti_any);

    g_trade_ti_bm.all_countries = all_countries;
    g_trade_ti_bm.ti_pos_ptr    = ti_pos;
    g_trade_ti_bm.ti_any_ptr    = ti_any;
    g_trade_ti_bm.num_countries = n;
    g_trade_ti_bm.row_words     = words;
    g_trade_ti_bm.state.store(2u, std::memory_order_release);
    return true;
}

void EndTradeTiBitmatrix(bool owned) noexcept {
    if (!owned) return;
    g_trade_ti_bm.state.fetch_and(~3u, std::memory_order_acq_rel);
    while ((g_trade_ti_bm.state.load(std::memory_order_acquire) >> 2u) != 0u) {
        _mm_pause();
    }
}

void InstallJzmcAccelHooks(uintptr_t base,
                           const hoi4_sigs::ResolvedSigs& sigs,
                           uint32_t& hooks_installed,
                           uint32_t& hooks_failed) noexcept {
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
    g_rvm_tok_20         = sigs.rvm_tok_20;
    g_rvm_tok_18         = sigs.rvm_tok_18;
    g_rvm_tok_28         = sigs.rvm_tok_28;
    g_rvm_fast_ready     = (g_gamestate_slot != nullptr &&
                            g_rvm_tok_20 != 0u && g_rvm_tok_18 != 0u && g_rvm_tok_28 != 0u);

    ExtractSpecialTokenConverter(base, sigs);

    if (sigs.rva_ctry_calc_modifier && sigs.near_ctry_calc_modifier >= 5u &&
        sigs.rva_mod_add_single && sigs.near_mod_add_single >= 5u &&
        sigs.rva_mod_clear && sigs.near_mod_clear >= 5u &&
        sigs.rva_mod_dtor && sigs.near_mod_dtor >= 5u) {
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

    if (sigs.rva_dyn_mod_add_to && sigs.near_dyn_mod_add_to >= 5u &&
        ExtractDynModAddToHelpers(base, sigs)) {
        InstallOneInlineHook(
            base, "HOI4_JZMC_DynModAddTo", sigs.rva_dyn_mod_add_to, sigs.near_dyn_mod_add_to,
            reinterpret_cast<void*>(&DetourDynModAddToModifier),
            reinterpret_cast<void**>(&g_orig_dyn_mod_add_to),
            hooks_installed, hooks_failed);
    }

    g_fn_mod_create_breakdown = (sigs.rva_mod_create_breakdown && sigs.near_mod_create_breakdown >= 5u)
        ? reinterpret_cast<FnModCreateBreakdown>(base + sigs.rva_mod_create_breakdown) : nullptr;
    g_fn_std_str_assign = (sigs.rva_std_str_assign && sigs.near_std_str_assign >= 5u)
        ? reinterpret_cast<FnStdStrAssign>(base + sigs.rva_std_str_assign) : nullptr;
    g_fn_mod_push_child = (sigs.rva_mod_push_child && sigs.near_mod_push_child >= 5u)
        ? reinterpret_cast<FnModPushChild>(base + sigs.rva_mod_push_child) : nullptr;
    g_fn_mod_children_resize = sigs.rva_mod_children_resize
        ? reinterpret_cast<FnModChildrenResize>(base + sigs.rva_mod_children_resize) : nullptr;
    g_e6_mod_breakdown_ready = (g_fn_mod_create_breakdown != nullptr &&
                                g_fn_std_str_assign != nullptr &&
                                g_fn_mod_push_child != nullptr);

    if (g_e5_mod_add_batch_enabled && sigs.rva_weather_mod_add && sigs.near_weather_mod_add >= 5u &&
        g_mod_def_db_slot != nullptr) {
        if (InstallOneInlineHook(
                base, "HOI4_E5_ModAddModifier", sigs.rva_weather_mod_add, sigs.near_weather_mod_add,
                reinterpret_cast<void*>(&DetourModifierAddModifier),
                reinterpret_cast<void**>(&g_orig_mod_add_mod),
                hooks_installed, hooks_failed)) {
            g_e5_mod_add_hooked = true;
        }
    }

    if (g_e5_mod_add_batch_enabled && sigs.rva_mod_copy_scaled && sigs.near_mod_copy_scaled >= 5u &&
        g_mod_def_db_slot != nullptr && g_fn_std_str_assign != nullptr) {
        if (InstallOneInlineHook(
                base, "HOI4_E6_ModCopyScaled", sigs.rva_mod_copy_scaled, sigs.near_mod_copy_scaled,
                reinterpret_cast<void*>(&DetourModifierCopyScaled),
                reinterpret_cast<void**>(&g_orig_mod_copy_scaled),
                hooks_installed, hooks_failed)) {
            g_e6_mod_copy_scaled_hooked = true;
        }
    }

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
    // C-BUG-2: Increment g_session_epoch BEFORE clearing g_dyn_maps so workers
    // cannot register a new dyn_map under an epoch that still has stale dyn_neg_mask bits.
    LockAtomicFlagTtas(g_dyn_map_lock);
    g_session_epoch.fetch_add(1u, std::memory_order_acq_rel);
    for (uint32_t i = 0u; i < kMaxDynMaps; ++i) {
        g_dyn_maps[i].ptr.store(0u, std::memory_order_relaxed);
        g_dyn_maps[i].buckets.store(0u, std::memory_order_relaxed);
        g_dyn_maps[i].size.store(0u, std::memory_order_relaxed);
    }
    g_session_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_dyn_map_lock.clear(std::memory_order_release);

    for (uint32_t s = 0u; s < kShadowLockStripes; ++s) {
        LockShadowStripe(s);
    }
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
        std::atomic_ref<uint32_t>(slot.active_words).store(0u, std::memory_order_relaxed);
        slot.seq.store(sq + 2u, std::memory_order_release);
    }
    g_shadow_active_hint.store(0u, std::memory_order_release);
    for (uint32_t s = kShadowLockStripes; s > 0u; --s) {
        UnlockShadowStripe(s - 1u);
    }

    LockAtomicFlagTtas(g_mod_flags_reset_lock);
    g_cached_db_ptr.store(nullptr, std::memory_order_release);
    for (uint32_t i = 0u; i < kMaxCachedModIds; ++i) {
        std::atomic_ref<uint8_t>(g_mod_flags[i]).store(0u, std::memory_order_relaxed);
    }
    g_mod_flags_reset_lock.clear(std::memory_order_release);
}

void GetJzmcAccelStats(JzmcAccelStats& out) noexcept {
    FlushLocalShadowBatches();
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
        out.rvm_fast_hits            += s.rvm_fast_hits.load(std::memory_order_relaxed);
        out.strhash_cache_hits       += s.strhash_cache_hits.load(std::memory_order_relaxed);
        out.trade_scan_fast_hits     += s.trade_scan_fast_hits.load(std::memory_order_relaxed);
        out.trade_bm_hits            += s.trade_bm_hits.load(std::memory_order_relaxed);
        out.e5_mod_add_batch_hits    += s.e5_mod_add_batch_hits.load(std::memory_order_relaxed);
        out.e5_mod_add_keys_merged   += s.e5_mod_add_keys_merged.load(std::memory_order_relaxed);
        out.e5_mod_add_single_fast   += s.e5_mod_add_single_fast.load(std::memory_order_relaxed);
        out.e6_mod_copy_scaled_fast  += s.e6_mod_copy_scaled_fast.load(std::memory_order_relaxed);
    }
    out.trade_bm_last_n = g_trade_bm_last_n.load(std::memory_order_relaxed);
    out.e5_mod_add_hooked = g_e5_mod_add_hooked;
    out.e6_mod_copy_scaled_hooked = g_e6_mod_copy_scaled_hooked;
}

bool RunJzmcAccelUnitTests() noexcept {
    const auto saved_db_slot   = g_mod_def_db_slot;
    const auto saved_dlc_slot  = g_dlc_mask_fn_slot;

    {
        static uint32_t s_fake_dlc = 0x05u;
        static uint32_t s_dlc_calls = 0u;
        s_fake_dlc = 0x05u;
        s_dlc_calls = 0u;
        static const FnGetDlcMask s_fake_dlc_fn = +[]() noexcept -> uint32_t {
            ++s_dlc_calls;
            return s_fake_dlc;
        };
        std::vector<uint8_t> fake_db(1024u * 0x78u, 0u);
        *reinterpret_cast<uint32_t*>(fake_db.data() + 20u * 0x78u + 0x60u) = (1u << 4u);
        *reinterpret_cast<uint32_t*>(fake_db.data() + 30u * 0x78u + 0x68u) = 0x02u;
        *reinterpret_cast<uint32_t*>(fake_db.data() + 400u * 0x78u + 0x60u) = (1u << 4u);
        *reinterpret_cast<uint32_t*>(fake_db.data() + 400u * 0x78u + 0x68u) = 0x04u;

        const uint8_t* db_ptr = fake_db.data();
        g_mod_def_db_slot  = &db_ptr;
        g_dlc_mask_fn_slot = &s_fake_dlc_fn;
        OnJzmcSessionReset();

        ModEntry large_entries[12]{
            { 10u, 0u, -50000LL },
            { 20u, 0u, 250000LL },
            { 30u, 0u, 77777LL },
            { 65u, 0u, 12345LL },
            { 128u, 0u, -1LL },
            { 200u, 0u, 5000000000LL },
            { 255u, 0u, 1LL },
            { 300u, 0u, 2LL },
            { 350u, 0u, 3LL },
            { 400u, 0u, -999LL },
            { 500u, 0u, 42LL },
            { 900u, 0u, 999LL }
        };
        CModifierView mv_large{ large_entries, 16, 12 };
        PublishJzmcModifierShadow(&mv_large);

        int64_t v = -1LL;
        if (!TryJzmcModifierGetValue(&mv_large, 10u, &v) || v != -50000LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 20u, &v) || v != 100000LL) return false;
        // Zero-DLC-call fast path: req_dlc==0 modifiers must never invoke (*g_dlc_mask_fn_slot)().
        const uint32_t calls_before_zero_dlc = s_dlc_calls;
        if (!TryJzmcModifierGetValue(&mv_large, 10u, &v) || v != -50000LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 20u, &v) || v != 100000LL) return false;
        if (s_dlc_calls != calls_before_zero_dlc) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 30u, &v) || v != 0LL) return false;
        // C-BUG-5: Changing cur_dlc without OnJzmcSessionReset() must invalidate cached mod_id 30u.
        s_fake_dlc = 0x07u;
        if (!TryJzmcModifierGetValue(&mv_large, 30u, &v) || v != 77777LL) return false;
        s_fake_dlc = 0x05u;
        if (!TryJzmcModifierGetValue(&mv_large, 30u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 200u, &v) || v != 5000000000LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 400u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 900u, &v) || v != 999LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 5u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 999u, &v) || v != 0LL) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 129u, &v) || v != 0LL) return false;

        InvalidateJzmcModifierShadow(&mv_large);
        if (TryJzmcModifierGetValue(&mv_large, 200u, &v)) return false;
        if (!TryJzmcModifierGetValue(&mv_large, 5u, &v) || v != 0LL) return false;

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

        std::vector<uint8_t> big_db(10000u * 0x78u, 0u);
        *reinterpret_cast<uint32_t*>(big_db.data() + 5000u * 0x78u + 0x60u) = (1u << 4u);
        const uint8_t* big_db_ptr = big_db.data();
        g_mod_def_db_slot = &big_db_ptr;
        OnJzmcSessionReset();

        ModEntry mixed_entries[12]{
            { 10u,   0u, 111LL },
            { 64u,   0u, 222LL },
            { 1000u, 0u, 333LL },
            { 4095u, 0u, 444LL },
            { 4096u, 0u, 555LL },
            { 5000u, 0u, 150000LL },
            { 7000u, 0u, 777LL },
            { 8191u, 0u, 888LL },
            { 8192u, 0u, 999LL },
            { 9000u, 0u, 1010LL },
            { 9500u, 0u, 1111LL },
            { 9900u, 0u, 1212LL }
        };
        CModifierView mv_mixed{ mixed_entries, 16, 12 };
        PublishJzmcModifierShadow(&mv_mixed);

        JzmcAccelStats st_before{};
        GetJzmcAccelStats(st_before);

        int64_t mv_out = -1LL;
        if (!TryJzmcShadowOnly(&mv_mixed, 5000u, &mv_out) || mv_out != 100000LL) return false;
        if (!TryJzmcShadowOnly(&mv_mixed, 8191u, &mv_out) || mv_out != 888LL) return false;
        if (!TryJzmcShadowOnly(&mv_mixed, 4096u, &mv_out) || mv_out != 555LL) return false;
        if (!TryJzmcShadowOnly(&mv_mixed, 4999u, &mv_out) || mv_out != 0LL) return false;
        if (TryJzmcShadowOnly(&mv_mixed, 8192u, &mv_out)) return false;
        if (TryJzmcShadowOnly(&mv_mixed, 9500u, &mv_out)) return false;
        if (TryJzmcModifierGetValue(&mv_mixed, 9500u, &mv_out)) return false;

        JzmcAccelStats st_after{};
        GetJzmcAccelStats(st_after);
        if (st_after.jzmc_shadow_hits < st_before.jzmc_shadow_hits + 3u) return false;
        if (st_after.jzmc_zero_rejects < st_before.jzmc_zero_rejects + 1u) return false;

        g_mod_def_db_slot = &db_ptr;
    }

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
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != val1) return false;
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != val1) return false;
        if (!TryFastStrHashMapFind(fake_map, k_no, &res) || res != val2) return false;
        if (!TryFastStrHashMapFind(fake_map, k_miss, &res) || res != nullptr) return false;
        if (!TryFastStrHashMapFind(fake_map, k_miss, &res) || res != nullptr) return false;

        *reinterpret_cast<uint8_t**>(node1) = val3;
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != val3) return false;

        buckets[b1] = (b2 == b1) ? node2 : nullptr;
        if (!TryFastStrHashMapFind(fake_map, k_ok, &res) || res != nullptr) return false;

        *reinterpret_cast<uint8_t**>(node1) = val1;
        *reinterpret_cast<uint8_t**>(node1 + 8) = node2;
        buckets[b2] = node1;
        if (!TryFastStrHashMapFind(fake_map, k_no, &res) || res != val2) return false;
        *reinterpret_cast<uint8_t**>(node1 + 8) = nullptr;
        if (!TryFastStrHashMapFind(fake_map, k_no, &res) || res != nullptr) return false;
    }

    {
        alignas(16) uint8_t fake_sv[0xB0]{};
        char* const sso_buf = reinterpret_cast<char*>(fake_sv + 0x70);
        std::memcpy(sso_buf, "alpha_var", 10u);

        uint32_t h1 = 0u, ep1 = 0u, neg1 = 0u;
        SvPrehashSlot* const s1 = LookupOrPublishSvPrehash(fake_sv, sso_buf, 9ULL, h1, ep1, neg1);
        if (!s1 || h1 != algo::Fnv1a32("alpha_var", 9u) || neg1 != 0u) return false;

        if (!SetSvPrehashDynNegBits(s1, ep1, 0x5u)) return false;
        // C-BUG-2: Stale ep_tag CAS must be rejected without poisoning dyn_neg_mask.
        if (SetSvPrehashDynNegBits(s1, ep1 + 1u, 0x8u)) return false;
        uint32_t h1_again = 0u, ep1_again = 0u, neg1_again = 0u;
        SvPrehashSlot* const s1_again = LookupOrPublishSvPrehash(fake_sv, sso_buf, 9ULL, h1_again, ep1_again, neg1_again);
        if (s1_again != s1 || h1_again != h1 || ep1_again != ep1 || neg1_again != 0x5u) return false;

        std::memcpy(sso_buf, "omega_var", 10u);
        uint32_t h2 = 0u, ep2 = 0u, neg2 = 0u;
        SvPrehashSlot* const s2 = LookupOrPublishSvPrehash(fake_sv, sso_buf, 9ULL, h2, ep2, neg2);
        const uint32_t exp_h2 = algo::Fnv1a32("omega_var", 9u);
        if (s2 != nullptr || h2 != exp_h2 || h2 == h1 || neg2 != 0u) return false;

        const char* const long_key = "this_scripted_variable_name_exceeds_thirty_two_bytes";
        uint32_t h_long = 0u, ep_long = 0u, neg_long = 0u;
        SvPrehashSlot* const s_long = LookupOrPublishSvPrehash(
            fake_sv, long_key, std::strlen(long_key), h_long, ep_long, neg_long);
        if (s_long != nullptr || h_long != algo::Fnv1a32(long_key, std::strlen(long_key))) return false;

        alignas(16) uint8_t fake_sv_long[0xB0]{};
        uint32_t h_l2 = 0u, ep_l2 = 0u, neg_l2 = 0u;
        SvPrehashSlot* const s_l2 = LookupOrPublishSvPrehash(
            fake_sv_long, long_key, std::strlen(long_key), h_l2, ep_l2, neg_l2);
        if (!s_l2 || h_l2 != algo::Fnv1a32(long_key, std::strlen(long_key))) return false;
        uint32_t h_l2_hit = 0u, ep_l2_hit = 0u, neg_l2_hit = 0u;
        SvPrehashSlot* const s_l2_hit = LookupOrPublishSvPrehash(
            fake_sv_long, long_key, std::strlen(long_key), h_l2_hit, ep_l2_hit, neg_l2_hit);
        if (s_l2_hit != s_l2 || h_l2_hit != h_l2) return false;

        const char* const full_dyn = "my_long_mod_var_prefix_GER^12";
        const size_t base_l = 16u;
        const uint32_t h_base = algo::Fnv1a32(full_dyn, base_l);
        const uint32_t h_cont = Fnv1a32Continue(h_base, full_dyn + base_l, std::strlen(full_dyn) - base_l);
        if (h_cont != algo::Fnv1a32(full_dyn, std::strlen(full_dyn))) return false;

        {
            constexpr int32_t kVmMask = 7;
            alignas(64) uint8_t vm_b[(kVmMask + 4) * 0x30]{};
            const char* vk = "e4_var_key";
            const uint32_t vh = algo::Fnv1a32(vk, 10u);
            uint8_t* vb = vm_b + (static_cast<int64_t>(static_cast<int32_t>(vh)) & kVmMask) * 0x30;
            *reinterpret_cast<uint32_t*>(vb + 0x00) = vh;
            vb[4] = 1u;
            std::memcpy(vb + 8, vk, 11u);
            *reinterpret_cast<uint64_t*>(vb + 0x18) = 10ULL;
            *reinterpret_cast<uint64_t*>(vb + 0x20) = 15ULL;
            *reinterpret_cast<int64_t*>(vb + 0x28)  = 4242LL;
            RobinHoodVarMap vmap{ 0u, vm_b, 1u, kVmMask, 1u };
            if (ProbeVarMapWithHash(&vmap, vk, 10ULL, vh) != vb) return false;
            *reinterpret_cast<uint32_t*>(vb + 0x00) = vh ^ 1u;
            if (ProbeVarMapWithHash(&vmap, vk, 10ULL, vh) != nullptr) return false;
            // C-BUG-15: Negative mask and 0xFF end-sentinel must terminate safely.
            RobinHoodVarMap neg_vmap{ 0u, vm_b, 1u, -1, 1u };
            if (ProbeVarMapWithHash(&neg_vmap, vk, 10ULL, vh) != nullptr) return false;
            vb[4] = 0xFFu;
            *reinterpret_cast<uint32_t*>(vb + 0x00) = vh;
            if (ProbeVarMapWithHash(&vmap, vk, 10ULL, vh) != nullptr) return false;
        }
        {
            alignas(16) uint8_t fake_dyn_map[0x40]{};
            *reinterpret_cast<uint64_t*>(fake_dyn_map + 0x10)  = 7ULL;
            *reinterpret_cast<uintptr_t*>(fake_dyn_map + 0x18) = 0x12340000ULL;
            const int32_t db0 = ResolveDynMapBit(fake_dyn_map);
            const int32_t db1 = ResolveDynMapBit(fake_dyn_map);
            if (db0 < 0 || db1 != db0) return false;
            *reinterpret_cast<uint64_t*>(fake_dyn_map + 0x10) = 8ULL;
            if (ResolveDynMapBit(fake_dyn_map) != -1) return false;
        }

        alignas(16) uint8_t eval_sv[0xB0]{};
        alignas(16) uint8_t dyn_def_sv[0x50]{};
        *reinterpret_cast<uint32_t*>(eval_sv + 0x34) = 0x4C17u;
        *reinterpret_cast<uint32_t*>(eval_sv + 0x38) = 0x4C17u;
        *reinterpret_cast<const uint8_t**>(eval_sv + 0x48) = dyn_def_sv;
        dyn_def_sv[9] = 0u;
        int64_t eval_out = 0LL;
        if (TryFastScriptValEvalExt(eval_sv, &eval_out, nullptr, nullptr, 0u)) return false;
    }

    {
        const auto saved_gs_slot    = g_gamestate_slot;
        const auto saved_off_tag    = g_off_gs_tag_to_idx;
        const auto saved_off_ctry   = g_off_gs_countries;
        const auto saved_arr24_rsz  = g_fn_arr24_resize;

        static std::vector<TradePairItem24> s_out_vec;
        s_out_vec.clear();
        struct FakeArr24 {
            TradePairItem24* data;
            int32_t          cap;
            int32_t          size;
        };
        static FnArr24Resize s_fake_rsz = +[](uint8_t* arr_raw, int32_t new_sz) noexcept {
            auto* a = reinterpret_cast<FakeArr24*>(arr_raw);
            s_out_vec.resize(static_cast<size_t>(new_sz));
            a->data = s_out_vec.data();
            a->cap  = new_sz;
            a->size = new_sz;
        };

        uint32_t tag_to_idx[8]{ 0u, 1u, 2u, 3u, 0u, 0u, 0u, 0u };
        alignas(16) uint8_t ctry0[0x1210]{};
        alignas(16) uint8_t ctry1[0x1210]{};
        alignas(16) uint8_t ctry2[0x1210]{};
        alignas(16) uint8_t ctry3[0x1210]{};
        *reinterpret_cast<uint32_t*>(ctry1 + 8) = 1u;
        *reinterpret_cast<uint32_t*>(ctry2 + 8) = 2u;
        *reinterpret_cast<uint32_t*>(ctry3 + 8) = 3u;

        int64_t ti2[4]{ 0LL, 500LL, 0LL, 0LL };
        int64_t ti3[4]{ 0LL, 0LL,   0LL, 0LL };
        *reinterpret_cast<int32_t*>(ctry1 + 0xFC) = 0;
        *reinterpret_cast<int64_t**>(ctry1 + 0xF0) = nullptr;
        *reinterpret_cast<int32_t*>(ctry2 + 0xFC) = 4;
        *reinterpret_cast<int64_t**>(ctry2 + 0xF0) = ti2;
        *reinterpret_cast<int32_t*>(ctry3 + 0xFC) = 4;
        *reinterpret_cast<int64_t**>(ctry3 + 0xF0) = ti3;

        alignas(16) uint8_t dip1[0x2E0]{};
        *reinterpret_cast<uint8_t**>(dip1 + 0x2D0) = ctry1;
        alignas(16) uint8_t rel0[0x310]{}, rel1[0x310]{}, rel2[0x310]{}, rel3[0x310]{};
        auto init_rel = [&](uint8_t* r, uint32_t partner_raw) {
            *reinterpret_cast<uint32_t*>(r + 0x50) = partner_raw;
            *reinterpret_cast<uint8_t**>(r + 0x1F0) = dip1;
        };
        init_rel(rel0, 0u);
        init_rel(rel1, 1u);
        init_rel(rel2, 2u);
        init_rel(rel3, 3u);
        const uint8_t* rels1[4]{ rel0, rel1, rel2, rel3 };
        *reinterpret_cast<const uint8_t* const**>(dip1 + 8) = rels1;
        *reinterpret_cast<int32_t*>(dip1 + 0x14) = 4;
        *reinterpret_cast<uint8_t**>(ctry1 + 0xF88) = dip1;

        alignas(16) uint8_t route_to_2[0x80]{};
        alignas(16) uint8_t route_to_3[0x80]{};
        *reinterpret_cast<uint32_t*>(route_to_2 + 0x34) = 2u;
        route_to_2[0x78] = 1u;
        *reinterpret_cast<uint32_t*>(route_to_3 + 0x34) = 3u;
        route_to_3[0x78] = 1u;
        uint8_t* routes1[2]{ route_to_2, route_to_3 };
        alignas(16) uint8_t sub1[0x7A0]{};
        *reinterpret_cast<uint8_t***>(sub1 + 0x788) = routes1;
        *reinterpret_cast<int32_t*>(sub1 + 0x794) = 2;
        *reinterpret_cast<uint8_t**>(ctry1 + 0x11F8) = sub1;

        const uint8_t* all_ctrys[4]{ ctry0, ctry1, ctry2, ctry3 };
        alignas(16) uint8_t fake_gs[0x400]{};
        *reinterpret_cast<const uint32_t**>(fake_gs + 0x340) = tag_to_idx;
        *reinterpret_cast<int32_t*>(fake_gs + 0x34C) = 8;
        *reinterpret_cast<const uint8_t* const**>(fake_gs + 0x310) = all_ctrys;
        *reinterpret_cast<int32_t*>(fake_gs + 0x31C) = 4;
        const uint8_t* gs_ptr = fake_gs;

        g_gamestate_slot    = &gs_ptr;
        g_off_gs_tag_to_idx = 0x340u;
        g_off_gs_countries  = 0x310u;
        g_fn_arr24_resize   = s_fake_rsz;
        OnJzmcSessionReset();

        const uint8_t* src_ctrys[1]{ ctry1 };
        const uint8_t* const* src_hdr = src_ctrys;
        FakeArr24 out_arr{};
        void* ptr_tbl[4]{ nullptr, reinterpret_cast<void*>(0x1111u), reinterpret_cast<void*>(0x2222u), reinterpret_cast<void*>(0x3333u) };
        void* const* ptr_tbl_hdr = ptr_tbl;
        std::atomic<int32_t> total_atom{0};
        struct FakeR13 {
            void* const* const* ptr_tbl_ptr;
            std::atomic<int32_t>* total_ptr;
        } r13_obj{ &ptr_tbl_hdr, &total_atom };
        std::atomic<int32_t> spin{0};
        struct FakeCtx {
            const uint8_t* const* const* src_ptr;
            FakeArr24* out_ptr;
            FakeR13* r13_ptr;
            std::atomic<int32_t>* lock_ptr;
        } ctx{ &src_hdr, &out_arr, &r13_obj, &spin };
        const int32_t rng[2]{ 0, 1 };

        if (!TryFastTradeEligibleScan(&ctx, rng)) return false;
        if (total_atom.load() != 1 || out_arr.size != 1 || s_out_vec[0].route != route_to_2) return false;
        if (!TryFastTradeEligibleScan(&ctx, rng)) return false;
        if (total_atom.load() != 2 || out_arr.size != 2 || s_out_vec[1].route != route_to_2) return false;

        *reinterpret_cast<uint64_t*>(rel2 + 0x260) = 1ULL;
        if (!TryFastTradeEligibleScan(&ctx, rng)) return false;
        if (total_atom.load() != 2 || out_arr.size != 2) return false;

        *reinterpret_cast<uint64_t*>(rel2 + 0x260) = 0ULL;
        rels1[3] = nullptr;
        OnJzmcSessionReset();
        if (!TryFastTradeEligibleScan(&ctx, rng)) return false;
        if (total_atom.load() != 3 || out_arr.size != 3 || s_out_vec[2].route != route_to_2) return false;

        rels1[3] = rel3;
        OnJzmcSessionReset();
        {
            uint8_t route_to_2_dup[0x80]{};
            *reinterpret_cast<uint32_t*>(route_to_2_dup + 0x34) = 2u;
            route_to_2_dup[0x78] = 1u;
            uint8_t* routes1_dup[3]{ route_to_2, route_to_3, route_to_2_dup };
            *reinterpret_cast<uint8_t***>(sub1 + 0x788) = routes1_dup;
            *reinterpret_cast<int32_t*>(sub1 + 0x794) = 3;

            total_atom.store(0);
            s_out_vec.clear();
            out_arr = FakeArr24{};
            const uint32_t canon_seq_before_p1 = g_trade_canon[1].seq.load(std::memory_order_acquire);
            {
                ScopedTradeTiBitmatrix bm_guard;
                if (!bm_guard.owned) return false;
                if (!TryFastTradeEligibleScan(&ctx, rng)) return false;
            }
            const uint32_t canon_seq_after_p1 = g_trade_canon[1].seq.load(std::memory_order_acquire);
            if (canon_seq_after_p1 != canon_seq_before_p1 + 2u ||
                g_trade_ti_bm.state.load(std::memory_order_acquire) != 0u ||
                total_atom.load() != 2 || out_arr.size != 2 ||
                s_out_vec[0].route != route_to_2 || s_out_vec[1].route != route_to_2_dup) {
                return false;
            }

            // Back-to-back bitmatrix pass (with hoisted worker-batch pin) must hit g_trade_canon[1] with 0 republish.
            ti2[1] = 0LL;
            total_atom.store(0);
            s_out_vec.clear();
            out_arr = FakeArr24{};
            {
                ScopedTradeTiBitmatrix bm_guard;
                if (!bm_guard.owned) return false;
                ScopedTradeScanWorkerBatch worker_batch(&ctx);
                if (!TryFastTradeEligibleScan(&ctx, rng)) return false;
            }
            if (g_trade_canon[1].seq.load(std::memory_order_acquire) != canon_seq_after_p1 ||
                g_trade_ti_bm.state.load(std::memory_order_acquire) != 0u ||
                total_atom.load() != 0 || out_arr.size != 0) {
                return false;
            }
            ti2[1] = 500LL;

            rels1[0] = nullptr;
            OnJzmcSessionReset();
            total_atom.store(0);
            s_out_vec.clear();
            out_arr = FakeArr24{};
            {
                JzmcAccelStats bm_st0{}, bm_st1{};
                GetJzmcAccelStats(bm_st0);
                ScopedTradeTiBitmatrix bm_guard;
                if (!bm_guard.owned) return false;
                if (!TryFastTradeEligibleScan(&ctx, rng)) return false;
                GetJzmcAccelStats(bm_st1);
                if (bm_st1.trade_bm_hits <= bm_st0.trade_bm_hits) return false;
            }
            if (total_atom.load() != 2 || out_arr.size != 2) return false;
            rels1[0] = rel0;

            {
                constexpr int32_t kBigN = 600;
                std::vector<uint32_t> big_t2i(static_cast<size_t>(kBigN));
                for (int32_t idx = 0; idx < kBigN; ++idx) big_t2i[static_cast<size_t>(idx)] = static_cast<uint32_t>(idx);
                std::vector<const uint8_t*> big_all(static_cast<size_t>(kBigN), nullptr);
                std::vector<void*> big_ptrs(static_cast<size_t>(kBigN), nullptr);
                std::vector<int64_t> ti590(static_cast<size_t>(kBigN), 0LL);
                ti590[550] = 420LL;

                alignas(16) uint8_t c550[0x1208]{};
                alignas(16) uint8_t c590[0x1208]{};
                *reinterpret_cast<uint32_t*>(c550 + 8) = 550u;
                *reinterpret_cast<uint32_t*>(c590 + 8) = 590u;
                *reinterpret_cast<int64_t**>(c590 + 0xF0) = ti590.data();
                *reinterpret_cast<int32_t*>(c590 + 0xFC)  = kBigN;
                big_all[550] = c550;
                big_all[590] = c590;
                big_ptrs[550] = reinterpret_cast<void*>(0x5500u);
                big_ptrs[590] = reinterpret_cast<void*>(0x5900u);

                alignas(16) uint8_t dip550[0x300]{};
                *reinterpret_cast<uint8_t**>(dip550 + 0x2D0) = c550;
                alignas(16) uint8_t rel590[0x320]{};
                *reinterpret_cast<uint32_t*>(rel590 + 0x50)  = 590u;
                *reinterpret_cast<uint8_t**>(rel590 + 0x1F0) = dip550;
                std::vector<const uint8_t*> big_rels(static_cast<size_t>(kBigN), nullptr);
                big_rels[590] = rel590;
                *reinterpret_cast<const uint8_t***>(dip550 + 8) = big_rels.data();
                *reinterpret_cast<int32_t*>(dip550 + 0x14)      = kBigN;
                *reinterpret_cast<uint8_t**>(c550 + 0xF88)      = dip550;

                alignas(16) uint8_t r_to_590[0x80]{};
                *reinterpret_cast<uint32_t*>(r_to_590 + 0x34) = 590u;
                r_to_590[0x78] = 1u;
                uint8_t* routes550[1]{ r_to_590 };
                alignas(16) uint8_t sub550[0x7A0]{};
                *reinterpret_cast<uint8_t***>(sub550 + 0x788) = routes550;
                *reinterpret_cast<int32_t*>(sub550 + 0x794)   = 1;
                *reinterpret_cast<uint8_t**>(c550 + 0x11F8)   = sub550;

                alignas(16) uint8_t big_gs[0x400]{};
                *reinterpret_cast<const uint32_t**>(big_gs + 0x340) = big_t2i.data();
                *reinterpret_cast<int32_t*>(big_gs + 0x34C) = kBigN;
                *reinterpret_cast<const uint8_t* const**>(big_gs + 0x310) = big_all.data();
                *reinterpret_cast<int32_t*>(big_gs + 0x31C) = kBigN;
                const uint8_t* saved_local_gs = gs_ptr;
                gs_ptr = big_gs;
                OnJzmcSessionReset();

                const uint8_t* big_src[1]{ c550 };
                const uint8_t* const* big_src_hdr = big_src;
                void* const* big_ptrs_hdr = big_ptrs.data();
                total_atom.store(0);
                s_out_vec.clear();
                out_arr = FakeArr24{};
                FakeR13 big_r13{ &big_ptrs_hdr, &total_atom };
                FakeCtx big_ctx{ &big_src_hdr, &out_arr, &big_r13, &spin };

                JzmcAccelStats st_b0{}, st_b1{};
                GetJzmcAccelStats(st_b0);
                {
                    ScopedTradeTiBitmatrix big_bm;
                    if (!big_bm.owned) { gs_ptr = saved_local_gs; return false; }
                    if (!TryFastTradeEligibleScan(&big_ctx, rng)) { gs_ptr = saved_local_gs; return false; }
                }
                GetJzmcAccelStats(st_b1);
                gs_ptr = saved_local_gs;
                if (st_b1.trade_bm_last_n != static_cast<uint32_t>(kBigN) ||
                    st_b1.trade_bm_hits <= st_b0.trade_bm_hits ||
                    total_atom.load() != 1 || out_arr.size != 1 || s_out_vec[0].route != r_to_590) {
                    return false;
                }
            }
        }

        g_gamestate_slot    = saved_gs_slot;
        g_off_gs_tag_to_idx = saved_off_tag;
        g_off_gs_countries  = saved_off_ctry;
        g_fn_arr24_resize   = saved_arr24_rsz;
    }

    {
        const auto saved_gs_slot    = g_gamestate_slot;
        const auto saved_off_tag    = g_off_gs_tag_to_idx;
        const auto saved_off_ctry   = g_off_gs_countries;
        const auto saved_rvm_fn     = g_fn_resolve_varmap;
        const auto saved_e3_en      = g_e3_rvm_fast_enabled;
        const auto saved_e3_ready   = g_rvm_fast_ready;
        const auto saved_t20        = g_rvm_tok_20;
        const auto saved_t18        = g_rvm_tok_18;
        const auto saved_t28        = g_rvm_tok_28;

        static int32_t s_rvm_fallback_calls = 0;
        static uint8_t s_vm_global[0x40]{};
        static uint8_t s_vm_state[0x40]{};
        static uint8_t s_vm_ctry[0x40]{};
        static uint8_t s_vm_fallback[0x40]{};
        s_rvm_fallback_calls = 0;

        g_fn_resolve_varmap = +[](const uint8_t*, void*, int32_t*, int32_t*,
                                  void*, void*, void*, void*, void*, void*) noexcept -> uint8_t* {
            ++s_rvm_fallback_calls;
            return s_vm_fallback;
        };
        g_e3_rvm_fast_enabled = true;
        g_rvm_fast_ready      = true;
        g_rvm_tok_20 = 0x298Fu;
        g_rvm_tok_18 = 0x2C94u;
        g_rvm_tok_28 = 0x2C95u;

        auto* fake_ctry = new uint8_t[0x300]{};
        *reinterpret_cast<uint8_t**>(fake_ctry + 0x218) = s_vm_ctry;
        auto* fake_st   = new uint8_t[0x820]{};
        *reinterpret_cast<uint8_t**>(fake_st + 0x7F8)   = s_vm_state;

        const uint8_t* all_ctrys[4]{ nullptr, fake_ctry, nullptr, nullptr };
        const uint8_t* all_states[4]{ nullptr, fake_st, nullptr, nullptr };
        int32_t t2i[4]{ 0, 1, -1, 99 };
        auto* fake_gs = new uint8_t[0xA00]{};
        *reinterpret_cast<const uint8_t* const**>(fake_gs + 0x2C8) = all_states;
        *reinterpret_cast<int32_t*>(fake_gs + 0x2D4)               = 4;
        *reinterpret_cast<const uint8_t* const**>(fake_gs + 0x310) = all_ctrys;
        *reinterpret_cast<int32_t*>(fake_gs + 0x31C)               = 4;
        *reinterpret_cast<const int32_t**>(fake_gs + 0x340)        = t2i;
        *reinterpret_cast<int32_t*>(fake_gs + 0x34C)               = 4;
        *reinterpret_cast<uint8_t**>(fake_gs + 0x980)              = s_vm_global;
        const uint8_t* gs_ptr = fake_gs;

        g_gamestate_slot    = &gs_ptr;
        g_off_gs_tag_to_idx = 0x340u;
        g_off_gs_countries  = 0x310u;

        alignas(16) uint8_t sv_glob[0xB0]{};
        sv_glob[0x0C] = 1u;
        uint8_t* r_glob = InlineResolveVarMapFast(sv_glob, nullptr);

        alignas(16) uint8_t sv_st[0xB0]{};
        *reinterpret_cast<int32_t*>(sv_st + 0x28) = 1;
        uint8_t* r_st = InlineResolveVarMapFast(sv_st, nullptr);

        alignas(16) uint8_t scope_ctry[0xC0]{};
        *reinterpret_cast<uint32_t*>(scope_ctry + 0x08) = 1u;
        alignas(16) uint8_t scope_root[0xC0]{};
        *reinterpret_cast<uint8_t**>(scope_root + 0x18) = scope_ctry;
        uint32_t chain_toks[1]{ 0x2C94u };
        alignas(16) uint8_t sv_chain[0xB0]{};
        *reinterpret_cast<uint32_t**>(sv_chain + 0x58) = chain_toks;
        *reinterpret_cast<int32_t*>(sv_chain + 0x64)   = 1;
        uint8_t* r_chain = InlineResolveVarMapFast(sv_chain, scope_root);

        alignas(16) uint8_t scope_st[0xC0]{};
        *reinterpret_cast<int32_t*>(scope_st + 0xA8) = 1;
        alignas(16) uint8_t sv_sc_st[0xB0]{};
        uint8_t* r_sc_st = InlineResolveVarMapFast(sv_sc_st, scope_st);

        alignas(16) uint8_t sv_ctry_exp[0xB0]{};
        *reinterpret_cast<int32_t*>(sv_ctry_exp + 0x18) = 1;
        uint8_t* r_exp_fb = InlineResolveVarMapFast(sv_ctry_exp, scope_root);

        // C-BUG-1: Invalid / negative-mapped / OOB country tags must fall back safely.
        alignas(16) uint8_t scope_bad_neg[0xC0]{};
        *reinterpret_cast<int32_t*>(scope_bad_neg + 0x08) = 2; // t2i[2] == -1
        uint8_t* r_bad_neg = InlineResolveVarMapFast(sv_sc_st, scope_bad_neg);
        alignas(16) uint8_t scope_bad_oob[0xC0]{};
        *reinterpret_cast<int32_t*>(scope_bad_oob + 0x08) = 3; // t2i[3] == 99 >= ctry_cnt
        uint8_t* r_bad_oob = InlineResolveVarMapFast(sv_sc_st, scope_bad_oob);
        alignas(16) uint8_t scope_bad_tag[0xC0]{};
        *reinterpret_cast<int32_t*>(scope_bad_tag + 0x08) = 10; // ctag >= tag_cnt
        uint8_t* r_bad_tag = InlineResolveVarMapFast(sv_sc_st, scope_bad_tag);

        // C-BUG-11: Unrecognized scope-chain token must fall back to vanilla.
        uint32_t bad_tok[1]{ 0xDEADu };
        alignas(16) uint8_t sv_bad_chain[0xB0]{};
        *reinterpret_cast<uint32_t**>(sv_bad_chain + 0x58) = bad_tok;
        *reinterpret_cast<int32_t*>(sv_bad_chain + 0x64)   = 1;
        uint8_t* r_bad_chain = InlineResolveVarMapFast(sv_bad_chain, scope_root);

        delete[] fake_ctry;
        delete[] fake_st;
        delete[] fake_gs;
        g_gamestate_slot      = saved_gs_slot;
        g_off_gs_tag_to_idx   = saved_off_tag;
        g_off_gs_countries    = saved_off_ctry;
        g_fn_resolve_varmap   = saved_rvm_fn;
        g_e3_rvm_fast_enabled = saved_e3_en;
        g_rvm_fast_ready      = saved_e3_ready;
        g_rvm_tok_20          = saved_t20;
        g_rvm_tok_18          = saved_t18;
        g_rvm_tok_28          = saved_t28;

        if (r_glob != s_vm_global || r_st != s_vm_state || r_chain != s_vm_ctry ||
            r_sc_st != s_vm_state || r_exp_fb != s_vm_fallback ||
            r_bad_neg != s_vm_fallback || r_bad_oob != s_vm_fallback ||
            r_bad_tag != s_vm_fallback || r_bad_chain != s_vm_fallback ||
            s_rvm_fallback_calls != 5) {
            return false;
        }
    }

    {
        struct FakeAlloc {
            void* const* vt;
        };
        static auto fake_alloc = +[](void*, size_t bytes, size_t) noexcept -> void* {
            return new uint8_t[bytes];
        };
        static auto fake_free = +[](void*, void* p) noexcept {
            delete[] reinterpret_cast<uint8_t*>(p);
        };
        static void* const kFakeAllocVt[3] = {
            nullptr,
            reinterpret_cast<void*>(fake_alloc),
            reinterpret_cast<void*>(fake_free)
        };
        FakeAlloc alloc{ kFakeAllocVt };

        std::vector<uint8_t> fake_db(256u * 0x78u, 0u);
        for (uint32_t id = 0u; id < 256u; ++id) {
            uint32_t fl = (id % 3u == 0u) ? 0x03u : ((id % 3u == 1u) ? 0x01u : 0x02u);
            *reinterpret_cast<uint32_t*>(fake_db.data() + id * 0x78u + 0x64u) = fl;
        }
        const uint8_t* db_ptr = fake_db.data();
        const auto prev_orig_add = g_orig_mod_add_mod;
        const auto prev_orig_sgl = g_orig_mod_add_single;
        const bool prev_e5_en    = g_e5_mod_add_batch_enabled;
        static int s_orig_add_calls = 0;
        s_orig_add_calls = 0;
        g_orig_mod_add_mod = +[](uint8_t*, const uint8_t*, int64_t, int32_t, const void*) noexcept {
            ++s_orig_add_calls;
        };
        g_mod_def_db_slot = &db_ptr;
        g_e5_mod_add_batch_enabled = true;

        auto make_mod = [&](uint8_t buf[0xB8], uint32_t dmask, int32_t bd_depth) {
            std::memset(buf, 0, 0xB8u);
            auto* m = reinterpret_cast<CModifierMutable*>(buf);
            m->allocator = &alloc;
            *reinterpret_cast<uint32_t*>(buf + 0xA8) = dmask;
            *reinterpret_cast<int32_t*>(buf + 0xAC)  = bd_depth;
        };
        auto free_mod = [&](uint8_t buf[0xB8]) {
            auto* m = reinterpret_cast<CModifierMutable*>(buf);
            if (m->data) fake_free(&alloc, m->data);
            m->data = nullptr;
            m->cap  = 0;
            m->size = 0;
        };

        alignas(16) uint8_t dst_buf[0xB8]{};
        alignas(16) uint8_t src_wrap[0x90]{};
        make_mod(dst_buf, 0x02u, 0);
        ModEntry src_items[5] = {
            { 1u, 0u, 100000LL },
            { 2u, 0u, 200000LL },
            { 3u, 0u, 300000LL },
            { 6u, 0u, 0LL },
            { 9u, 0u, -500000LL }
        };
        *reinterpret_cast<const ModEntry**>(src_wrap + 0x10) = src_items;
        *reinterpret_cast<int32_t*>(src_wrap + 0x1C) = 5;

        DetourModifierAddModifier(dst_buf, src_wrap, 50000LL, 0x01, nullptr);
        auto* dm = reinterpret_cast<CModifierMutable*>(dst_buf);
        if (dm->size != 3 ||
            dm->data[0].id != 3u || dm->data[0].val != 150000LL ||
            dm->data[1].id != 6u || dm->data[1].val != 0LL ||
            dm->data[2].id != 9u || dm->data[2].val != -250000LL) {
            free_mod(dst_buf);
            return false;
        }

        ModEntry src_items2[6] = {
            { 0u, 0u, 10000LL },
            { 3u, 0u, 50000LL },
            { 12u, 0u, 40000LL },
            { 6u, 0u, -10000LL },
            { 12u, 0u, 60000LL },
            { 15u, 0u, 70000LL }
        };
        *reinterpret_cast<const ModEntry**>(src_wrap + 0x10) = src_items2;
        *reinterpret_cast<int32_t*>(src_wrap + 0x1C) = 6;
        DetourModifierAddModifier(dst_buf, src_wrap, 100000LL, 0x03, nullptr);
        if (dm->size != 6 ||
            dm->data[0].id != 0u  || dm->data[0].val != 10000LL ||
            dm->data[1].id != 3u  || dm->data[1].val != 200000LL ||
            dm->data[2].id != 6u  || dm->data[2].val != -10000LL ||
            dm->data[3].id != 9u  || dm->data[3].val != -250000LL ||
            dm->data[4].id != 12u || dm->data[4].val != 100000LL ||
            dm->data[5].id != 15u || dm->data[5].val != 70000LL) {
            free_mod(dst_buf);
            return false;
        }

        alignas(16) uint8_t alias_wrap[0xC8]{};
        make_mod(alias_wrap + 0x10, 0x03u, 0);
        auto* am = reinterpret_cast<CModifierMutable*>(alias_wrap + 0x10);
        ModEntry seed[3] = { { 3u, 0u, 100000LL }, { 6u, 0u, -200000LL }, { 9u, 0u, 300000LL } };
        *reinterpret_cast<const ModEntry**>(src_wrap + 0x10) = seed;
        *reinterpret_cast<int32_t*>(src_wrap + 0x1C) = 3;
        DetourModifierAddModifier(alias_wrap + 0x10, src_wrap, 100000LL, 0x03, nullptr);
        DetourModifierAddModifier(alias_wrap + 0x10, alias_wrap, 100000LL, 0x03, nullptr);
        if (am->size != 3 ||
            am->data[0].val != 200000LL ||
            am->data[1].val != -400000LL ||
            am->data[2].val != 600000LL) {
            free_mod(dst_buf);
            free_mod(alias_wrap + 0x10);
            return false;
        }

        const auto saved_bd_fn   = g_fn_mod_create_breakdown;
        const auto saved_str_fn  = g_fn_std_str_assign;
        const auto saved_push_fn = g_fn_mod_push_child;
        const auto saved_rsz_fn  = g_fn_mod_children_resize;
        const auto saved_cs_orig = g_orig_mod_copy_scaled;
        const bool saved_bd_rdy  = g_e6_mod_breakdown_ready;

        g_e6_mod_breakdown_ready = false;
        *reinterpret_cast<int32_t*>(alias_wrap + 0x10 + 0xAC) = 1;
        DetourModifierAddModifier(alias_wrap + 0x10, src_wrap, 100000LL, 0x03, nullptr);
        if (s_orig_add_calls != 1) {
            g_e6_mod_breakdown_ready = saved_bd_rdy;
            free_mod(dst_buf);
            free_mod(alias_wrap + 0x10);
            return false;
        }

        static int s_bd_calls = 0;
        static int32_t s_bd_last_depth = -99;
        static int64_t s_bd_last_spos = 0, s_bd_last_sneg = 0;
        static int s_str_calls = 0;
        static char s_str_last[64]{};
        static uint64_t s_str_last_len = 0;
        static int s_push_calls = 0;
        static uint8_t* s_push_last_child = nullptr;
        static alignas(16) uint8_t s_mock_child[0xC0]{};
        s_bd_calls = 0; s_str_calls = 0; s_push_calls = 0;
        s_bd_last_depth = -99; s_bd_last_spos = 0; s_bd_last_sneg = 0;
        s_push_last_child = nullptr;
        std::memset(s_str_last, 0, sizeof(s_str_last));
        std::memset(s_mock_child, 0, sizeof(s_mock_child));

        g_fn_mod_create_breakdown = +[](uint8_t*, const uint8_t*, int32_t depth, int64_t sp, int64_t sn) noexcept -> uint8_t* {
            ++s_bd_calls;
            s_bd_last_depth = depth;
            s_bd_last_spos  = sp;
            s_bd_last_sneg  = sn;
            return s_mock_child;
        };
        g_fn_std_str_assign = +[](void*, const char* ptr, uint64_t len) noexcept -> void* {
            ++s_str_calls;
            s_str_last_len = len;
            const size_t cp = (len < sizeof(s_str_last) - 1u) ? static_cast<size_t>(len) : (sizeof(s_str_last) - 1u);
            if (ptr && cp > 0u) std::memcpy(s_str_last, ptr, cp);
            s_str_last[cp] = '\0';
            return nullptr;
        };
        g_fn_mod_push_child = +[](void*, uint8_t** child_slot) noexcept {
            ++s_push_calls;
            s_push_last_child = child_slot ? *child_slot : nullptr;
        };
        g_e6_mod_breakdown_ready = true;

        alignas(16) uint8_t fake_name_sso[0x20]{};
        std::memcpy(fake_name_sso, "test_bd", 8u);
        *reinterpret_cast<uint64_t*>(fake_name_sso + 0x10) = 7ULL;
        *reinterpret_cast<uint64_t*>(fake_name_sso + 0x18) = 15ULL;

        JzmcAccelStats st_e6_0{}, st_e6_1{};
        GetJzmcAccelStats(st_e6_0);
        DetourModifierAddModifier(alias_wrap + 0x10, src_wrap, 50000LL, 0x03, fake_name_sso);
        GetJzmcAccelStats(st_e6_1);
        if (s_orig_add_calls != 1 ||
            st_e6_1.e5_mod_add_batch_hits != st_e6_0.e5_mod_add_batch_hits + 1u ||
            am->size != 3 ||
            am->data[0].val != 250000LL ||
            am->data[1].val != -500000LL ||
            am->data[2].val != 750000LL ||
            s_bd_calls != 1 || s_bd_last_depth != 0 || s_bd_last_spos != 100000LL || s_bd_last_sneg != 50000LL ||
            s_str_calls != 1 || s_str_last_len != 7ULL || std::strcmp(s_str_last, "test_bd") != 0 ||
            s_push_calls != 1 || s_push_last_child != s_mock_child) {
            g_fn_mod_create_breakdown = saved_bd_fn;
            g_fn_std_str_assign       = saved_str_fn;
            g_fn_mod_push_child       = saved_push_fn;
            g_fn_mod_children_resize  = saved_rsz_fn;
            g_orig_mod_copy_scaled    = saved_cs_orig;
            g_e6_mod_breakdown_ready  = saved_bd_rdy;
            free_mod(dst_buf);
            free_mod(alias_wrap + 0x10);
            return false;
        }

        alignas(16) uint8_t empty_wrap[0x90]{};
        DetourModifierAddModifier(alias_wrap + 0x10, empty_wrap, 100000LL, 0x03, nullptr);
        if (s_bd_calls != 1) {
            g_fn_mod_create_breakdown = saved_bd_fn; g_fn_std_str_assign = saved_str_fn;
            g_fn_mod_push_child = saved_push_fn; g_fn_mod_children_resize = saved_rsz_fn;
            g_orig_mod_copy_scaled = saved_cs_orig; g_e6_mod_breakdown_ready = saved_bd_rdy;
            free_mod(dst_buf); free_mod(alias_wrap + 0x10);
            return false;
        }
        *reinterpret_cast<uint32_t*>(empty_wrap + 0x88) = 1u;
        DetourModifierAddModifier(alias_wrap + 0x10, empty_wrap, 100000LL, 0x03, nullptr);
        if (s_bd_calls != 2 || s_push_calls != 2) {
            g_fn_mod_create_breakdown = saved_bd_fn; g_fn_std_str_assign = saved_str_fn;
            g_fn_mod_push_child = saved_push_fn; g_fn_mod_children_resize = saved_rsz_fn;
            g_orig_mod_copy_scaled = saved_cs_orig; g_e6_mod_breakdown_ready = saved_bd_rdy;
            free_mod(dst_buf); free_mod(alias_wrap + 0x10);
            return false;
        }

        // Tight-cap overlapping merge (n + m > cap, n + new_cnt_est <= cap): exercises both
        // linear (n <= m*4) and binary-search (n > m*4) match_idx reuse with zero reallocation.
        {
            auto test_tight_cap = [&](int32_t init_n, int32_t cap_n) noexcept -> bool {
                alignas(16) uint8_t t_dst[0xB8]{};
                alignas(16) uint8_t t_wrap[0x90]{};
                make_mod(t_dst, 0x03u, 0);
                auto* tm = reinterpret_cast<CModifierMutable*>(t_dst);
                tm->data = PdxAllocModEntries(tm->allocator, cap_n);
                tm->cap  = cap_n;
                tm->size = init_n;
                if (!tm->data) return false;
                for (int32_t k = 0; k < init_n; ++k) {
                    tm->data[k] = ModEntry{ static_cast<uint32_t>(k * 6), 0u, static_cast<int64_t>(k + 1) * 1000LL };
                }
                ModEntry* const orig_ptr = tm->data;
                // 2 overlapping keys (0, 6) + 1 new key (3) -> n + m > cap_n, but n + 1 == cap_n
                ModEntry t_src[3] = {
                    { 0u, 0u, 500LL },
                    { 3u, 0u, 777LL },
                    { 6u, 0u, 250LL }
                };
                *reinterpret_cast<const ModEntry**>(t_wrap + 0x10) = t_src;
                *reinterpret_cast<int32_t*>(t_wrap + 0x1C) = 3;
                DetourModifierAddModifier(t_dst, t_wrap, 100000LL, 0x03, nullptr);
                const bool ok =
                    (tm->data == orig_ptr) &&
                    (tm->size == init_n + 1) &&
                    (tm->data[0].id == 0u && tm->data[0].val == 1500LL) &&
                    (tm->data[1].id == 3u && tm->data[1].val == 777LL) &&
                    (tm->data[2].id == 6u && tm->data[2].val == 2250LL) &&
                    (tm->data[init_n].id == static_cast<uint32_t>((init_n - 1) * 6) &&
                     tm->data[init_n].val == static_cast<int64_t>(init_n) * 1000LL);
                free_mod(t_dst);
                return ok;
            };
            if (!test_tight_cap(4, 5) || !test_tight_cap(16, 17)) {
                g_fn_mod_create_breakdown = saved_bd_fn; g_fn_std_str_assign = saved_str_fn;
                g_fn_mod_push_child = saved_push_fn; g_fn_mod_children_resize = saved_rsz_fn;
                g_orig_mod_copy_scaled = saved_cs_orig; g_e6_mod_breakdown_ready = saved_bd_rdy;
                free_mod(dst_buf); free_mod(alias_wrap + 0x10);
                return false;
            }
        }

        ModEntry big_src[48]{};
        for (int32_t k = 0; k < 48; ++k) {
            big_src[k] = ModEntry{ static_cast<uint32_t>(k * 3), 0u, static_cast<int64_t>(k + 1) * 100000LL };
        }
        alignas(16) uint8_t big_dst[0xB8]{};
        alignas(16) uint8_t big_wrap[0x90]{};
        make_mod(big_dst, 0x03u, 0);
        *reinterpret_cast<const ModEntry**>(big_wrap + 0x10) = big_src;
        *reinterpret_cast<int32_t*>(big_wrap + 0x1C) = 48;
        DetourModifierAddModifier(big_dst, big_wrap, 100000LL, 0x03, nullptr);
        auto* bdm = reinterpret_cast<CModifierMutable*>(big_dst);
        bool big_ok = (bdm->size == 48);
        for (int32_t k = 0; big_ok && k < 48; ++k) {
            if (bdm->data[k].id != static_cast<uint32_t>(k * 3) ||
                bdm->data[k].val != static_cast<int64_t>(k + 1) * 100000LL) {
                big_ok = false;
            }
        }
        free_mod(big_dst);
        if (!big_ok) {
            g_fn_mod_create_breakdown = saved_bd_fn; g_fn_std_str_assign = saved_str_fn;
            g_fn_mod_push_child = saved_push_fn; g_fn_mod_children_resize = saved_rsz_fn;
            g_orig_mod_copy_scaled = saved_cs_orig; g_e6_mod_breakdown_ready = saved_bd_rdy;
            free_mod(dst_buf); free_mod(alias_wrap + 0x10);
            return false;
        }

        {
            static int s_cs_orig_calls = 0;
            static int s_cs_rsz_calls  = 0;
            static uint8_t* s_cs_child_arr[4]{};
            s_cs_orig_calls = 0;
            s_cs_rsz_calls  = 0;
            g_orig_mod_copy_scaled = +[](uint8_t*, const uint8_t*, int32_t, uint8_t, int64_t, int64_t) noexcept {
                ++s_cs_orig_calls;
            };
            g_fn_mod_children_resize = +[](void* arr_raw, int32_t new_sz, uint8_t** fill) noexcept {
                ++s_cs_rsz_calls;
                *reinterpret_cast<uint8_t***>(arr_raw) = s_cs_child_arr;
                *reinterpret_cast<int32_t*>(reinterpret_cast<uint8_t*>(arr_raw) + 0x0C) = new_sz;
                for (int32_t k = 0; k < new_sz && k < 4; ++k) {
                    s_cs_child_arr[k] = fill ? *fill : nullptr;
                }
            };

            *reinterpret_cast<uint32_t*>(fake_db.data() + 10u * 0x78u + 0x60u) = 0u;
            *reinterpret_cast<uint32_t*>(fake_db.data() + 11u * 0x78u + 0x60u) = 0u;
            *reinterpret_cast<uint32_t*>(fake_db.data() + 12u * 0x78u + 0x60u) = 2u;
            *reinterpret_cast<uint32_t*>(fake_db.data() + 13u * 0x78u + 0x60u) = 4u;
            *reinterpret_cast<uint32_t*>(fake_db.data() + 14u * 0x78u + 0x60u) = 6u;
            // In-place mock DB mutation requires cache reset.
            OnJzmcSessionReset();

            ModEntry cs_src_entries[5] = {
                { 10u, 0u,  200000LL },
                { 11u, 0u, -200000LL },
                { 12u, 0u,  200000LL },
                { 13u, 0u, -200000LL },
                { 14u, 0u,  200000LL }
            };
            alignas(16) uint8_t cs_src[0xB8]{};
            alignas(16) uint8_t cs_dst[0xB8]{};
            make_mod(cs_src, 0x07u, 2);
            make_mod(cs_dst, 0x00u, 9);
            auto* csm = reinterpret_cast<CModifierMutable*>(cs_src);
            csm->data = cs_src_entries;
            csm->cap  = 5;
            csm->size = 5;
            std::memcpy(cs_src + 0x48, "cs_name", 8u);
            *reinterpret_cast<uint64_t*>(cs_src + 0x48 + 0x10) = 7ULL;
            *reinterpret_cast<uint64_t*>(cs_src + 0x48 + 0x18) = 15ULL;

            alignas(16) uint8_t fake_csrc[0xC8]{};
            *reinterpret_cast<int32_t*>(fake_csrc + 0xBC) = 5;
            uint8_t* src_children[1]{ fake_csrc };
            *reinterpret_cast<uint8_t***>(cs_src + 0x18) = src_children;
            *reinterpret_cast<int32_t*>(cs_src + 0x24)   = 1;

            s_bd_calls = 0;
            s_str_calls = 0;
            DetourModifierCopyScaled(cs_dst, cs_src, 2, 0u, 120000LL, 50000LL);
            auto* cdm = reinterpret_cast<CModifierMutable*>(cs_dst);
            const bool cs_ok =
                (s_cs_orig_calls == 0) &&
                (cdm->size == 5) &&
                (cdm->data[0].id == 10u && cdm->data[0].val ==  240000LL) &&
                (cdm->data[1].id == 11u && cdm->data[1].val == -120000LL) &&
                (cdm->data[2].id == 12u && cdm->data[2].val ==  120000LL) &&
                (cdm->data[3].id == 13u && cdm->data[3].val == -240000LL) &&
                (cdm->data[4].id == 14u && cdm->data[4].val ==  120000LL) &&
                (*reinterpret_cast<int32_t*>(cs_dst + 0xAC) == 2) &&
                (*reinterpret_cast<uint32_t*>(cs_dst + 0xA8) == 0x07u) &&
                (s_str_calls == 1 && std::strcmp(s_str_last, "cs_name") == 0) &&
                (s_cs_rsz_calls == 1 && s_bd_calls == 1 && s_bd_last_depth == 1 && s_cs_child_arr[0] == s_mock_child);

            DetourModifierCopyScaled(cs_dst, cs_src, 0, 0u, 120000LL, 50000LL);
            cdm->size = 0;
            // C-BUG-12: dst_mod + 0x24 still has 1 breakdown child -> must fall back, not leak.
            DetourModifierCopyScaled(cs_dst, cs_src, 0, 0u, 120000LL, 50000LL);
            *reinterpret_cast<int32_t*>(cs_dst + 0x24) = 0;
            DetourModifierCopyScaled(cs_dst, cs_src, 0, 0u, 100000LL, 100000LL);
            ModEntry unsort_src[2] = { { 20u, 0u, 100LL }, { 10u, 0u, 200LL } };
            csm->data = unsort_src;
            csm->size = 2;
            DetourModifierCopyScaled(cs_dst, cs_src, 0, 0u, 100000LL, 50000LL);

            free_mod(cs_dst);
            if (!cs_ok || s_cs_orig_calls != 4) {
                g_fn_mod_create_breakdown = saved_bd_fn; g_fn_std_str_assign = saved_str_fn;
                g_fn_mod_push_child = saved_push_fn; g_fn_mod_children_resize = saved_rsz_fn;
                g_orig_mod_copy_scaled = saved_cs_orig; g_e6_mod_breakdown_ready = saved_bd_rdy;
                free_mod(dst_buf); free_mod(alias_wrap + 0x10);
                return false;
            }
        }

        g_fn_mod_create_breakdown = saved_bd_fn;
        g_fn_std_str_assign       = saved_str_fn;
        g_fn_mod_push_child       = saved_push_fn;
        g_fn_mod_children_resize  = saved_rsz_fn;
        g_orig_mod_copy_scaled    = saved_cs_orig;
        g_e6_mod_breakdown_ready  = saved_bd_rdy;

        ModEntry sgl_new{ 4u, 0u, 123456LL };
        *reinterpret_cast<uint32_t*>(dst_buf + 0xA8) = 0x03u;
        DetourModifierAddSingle(dst_buf, &sgl_new, 100000LL);
        DetourModifierAddSingle(dst_buf, &sgl_new, 50000LL);
        if (dm->size != 7 || dm->data[2].id != 4u || dm->data[2].val != 185184LL) {
            free_mod(dst_buf);
            free_mod(alias_wrap + 0x10);
            return false;
        }

        // C-BUG-4: OOM growth with g_orig_mod_add_single == nullptr must leave dst intact and call g_orig_mod_add_mod.
        {
            static auto fail_alloc = +[](void*, size_t, size_t) noexcept -> void* { return nullptr; };
            static void* const kFailAllocVt[3] = {
                nullptr,
                reinterpret_cast<void*>(fail_alloc),
                reinterpret_cast<void*>(fake_free)
            };
            FakeAlloc oom_alloc{ kFailAllocVt };
            alignas(16) uint8_t oom_dst[0xB8]{};
            make_mod(oom_dst, 0x03u, 0);
            auto* om = reinterpret_cast<CModifierMutable*>(oom_dst);
            ModEntry init_e[2] = { { 3u, 0u, 100LL }, { 6u, 0u, 200LL } };
            om->data      = init_e;
            om->cap       = 2;
            om->size      = 2;
            om->allocator = &oom_alloc;

            ModEntry oom_src[3] = { { 3u, 0u, 50LL }, { 9u, 0u, 1000000000000000LL }, { 12u, 0u, 70LL } };
            alignas(16) uint8_t oom_wrap[0x90]{};
            *reinterpret_cast<const ModEntry**>(oom_wrap + 0x10) = oom_src;
            *reinterpret_cast<int32_t*>(oom_wrap + 0x1C) = 3;

            g_orig_mod_add_single = nullptr;
            const int before_oom_fb = s_orig_add_calls;
            DetourModifierAddModifier(oom_dst, oom_wrap, 100000LL, 0x03, nullptr);
            if (s_orig_add_calls != before_oom_fb + 1 ||
                om->size != 2 || om->data[0].val != 100LL || om->data[1].val != 200LL) {
                free_mod(dst_buf);
                free_mod(alias_wrap + 0x10);
                g_orig_mod_add_mod         = prev_orig_add;
                g_orig_mod_add_single      = prev_orig_sgl;
                g_e5_mod_add_batch_enabled = prev_e5_en;
                return false;
            }
        }

        free_mod(dst_buf);
        free_mod(alias_wrap + 0x10);
        g_orig_mod_add_mod         = prev_orig_add;
        g_orig_mod_add_single      = prev_orig_sgl;
        g_e5_mod_add_batch_enabled = prev_e5_en;
    }

    {
        const int64_t edge_vals[16] = {
            0LL, 1LL, -1LL, INT64_MAX,
            INT64_MIN, INT64_MIN + 1LL, 0x100000000LL, -0x100000000LL,
            0xFFFFFFFFLL, -0xFFFFFFFFLL, 0x80000000LL, -0x80000000LL,
            0x7FFFFFFFLL, -0x7FFFFFFFLL, 0x0000000100000001LL, static_cast<int64_t>(0xFFFFFFFF00000001ULL)
        };
        const __m128i zero = _mm_setzero_si128();
        for (int b = 0; b < 16; b += 4) {
            const uint32_t got = Pack4Int64PosSse2(edge_vals + b, zero);
            uint32_t exp = 0u;
            for (int k = 0; k < 4; ++k) {
                if (edge_vals[b + k] > 0LL) exp |= (1u << k);
            }
            if (got != exp) return false;
        }

        const uint32_t test_ns[] = { 1u, 7u, 8u, 9u, 63u, 64u, 65u, 513u };
        uint64_t rng = 0xD1B54A32D192ED03ULL;
        auto next_u64 = [&]() noexcept -> uint64_t {
            rng ^= rng >> 12u;
            rng ^= rng << 25u;
            rng ^= rng >> 27u;
            return rng * 0x2545F4914F6CDD1DULL;
        };
        for (uint32_t n : test_ns) {
            const uint32_t words  = (n + 63u) >> 6u;
            const uint32_t n_pad8 = (n + 7u) & ~7u;
            std::vector<std::vector<uint8_t>> ctry_objs(n);
            std::vector<std::vector<int64_t>> ti_vecs(n);
            std::vector<const uint8_t*> all_ptrs(n, nullptr);

            for (uint32_t o = 0u; o < n; ++o) {
                if ((o % 37u) == 13u) {
                    all_ptrs[o] = nullptr;
                    continue;
                }
                ctry_objs[o].assign(0x110u, 0u);
                const uint32_t cnt = ((o % 29u) == 5u) ? (n / 2u) : n;
                ti_vecs[o].resize(cnt, 0LL);
                for (uint32_t c = 0u; c < cnt; ++c) {
                    const uint64_t r = next_u64();
                    if ((c % 19u) == 0u) {
                        ti_vecs[o][c] = 0LL;
                    } else if ((r & 7u) == 0u) {
                        ti_vecs[o][c] = edge_vals[(r >> 3u) & 15u];
                    } else if ((r & 3u) == 1u) {
                        ti_vecs[o][c] = static_cast<int64_t>(r & 0x7FFFFFFFFFFFFFFFULL);
                    } else {
                        ti_vecs[o][c] = -static_cast<int64_t>((r & 0x7FFFULL) + 1ULL);
                    }
                }
                *reinterpret_cast<const int64_t**>(ctry_objs[o].data() + 0xF0) = ti_vecs[o].empty() ? nullptr : ti_vecs[o].data();
                *reinterpret_cast<int32_t*>(ctry_objs[o].data() + 0xFC) = static_cast<int32_t>(cnt);
                all_ptrs[o] = ctry_objs[o].data();
            }

            std::vector<uint64_t> rm(static_cast<size_t>(n_pad8) * words, 0xAAULL);
            std::vector<uint64_t> fast_pos(static_cast<size_t>(n) * words, 0x55ULL);
            std::vector<uint8_t>  fast_any(n, 0xFFu);
            BuildTradeTiBitmatrixFast(all_ptrs.data(), n, words, rm.data(), fast_pos.data(), fast_any.data());

            std::vector<uint64_t> ref_pos(static_cast<size_t>(n) * words, 0ULL);
            std::vector<uint8_t>  ref_any(n, 0u);
            for (uint32_t o = 0u; o < n; ++o) {
                if (!all_ptrs[o]) continue;
                const int32_t cnt = *reinterpret_cast<const int32_t*>(all_ptrs[o] + 0xFC);
                if (cnt <= 0) continue;
                const int64_t* arr = *reinterpret_cast<const int64_t* const*>(all_ptrs[o] + 0xF0);
                if (!arr) continue;
                const uint32_t lim = (static_cast<uint32_t>(cnt) < n) ? static_cast<uint32_t>(cnt) : n;
                const uint32_t w = o >> 6u;
                const uint64_t bit = 1ULL << (o & 63u);
                for (uint32_t c = 0u; c < lim; ++c) {
                    if (arr[c] > 0LL) {
                        ref_pos[static_cast<size_t>(c) * words + w] |= bit;
                        ref_any[c] = 1u;
                    }
                }
            }
            if (fast_pos != ref_pos || fast_any != ref_any) {
                return false;
            }
        }

        {
            int32_t t2i[4]{ 0, 1, 2, 3 };
            alignas(16) uint8_t c1[0x20]{};
            *reinterpret_cast<uint32_t*>(c1 + 8) = 1u;
            alignas(16) uint8_t dip[0x2E0]{};
            *reinterpret_cast<uint8_t**>(dip + 0x2D0) = c1;
            alignas(16) uint8_t r0[0x200]{}, r1[0x200]{}, r2[0x200]{}, r3[0x200]{};
            *reinterpret_cast<uint32_t*>(r0 + 0x50) = 0u; *reinterpret_cast<uint8_t**>(r0 + 0x1F0) = dip;
            *reinterpret_cast<uint32_t*>(r1 + 0x50) = 1u; *reinterpret_cast<uint8_t**>(r1 + 0x1F0) = dip;
            *reinterpret_cast<uint32_t*>(r2 + 0x50) = 2u; *reinterpret_cast<uint8_t**>(r2 + 0x1F0) = dip;
            *reinterpret_cast<uint32_t*>(r3 + 0x50) = 3u; *reinterpret_cast<uint8_t**>(r3 + 0x1F0) = dip;
            const uint8_t* rels_null[4]{ nullptr, nullptr, r2, r3 };
            OnJzmcSessionReset();
            const uint32_t sep = g_session_epoch.load(std::memory_order_acquire);
            const uint32_t seq_null0 = g_trade_canon[1].seq.load(std::memory_order_acquire);
            const TradeCanonInfo ci = QueryTradeCountryCanon(
                1, 1u, dip, rels_null, 4, t2i, 4, sep);
            if (!ci.dip_ok || !ci.full_canon || ci.canon_lo != 0 || ci.canon_hi != 4 || ci.skip_self) {
                return false;
            }
            // saw_null_rel must skip g_trade_canon publication altogether (0 LOCK CMPXCHG / seqlock writes).
            if (g_trade_canon[1].seq.load(std::memory_order_acquire) != seq_null0) {
                return false;
            }
            // C-BUG-9: Because rels had nullptr entries, mutating r3 without resetting epoch must still be observed.
            *reinterpret_cast<uint32_t*>(r3 + 0x50) = 2u;
            const TradeCanonInfo ci_bad = QueryTradeCountryCanon(
                1, 1u, dip, rels_null, 4, t2i, 4, sep);
            if (!ci_bad.dip_ok || ci_bad.full_canon || ci_bad.canon_hi != 3 ||
                g_trade_canon[1].seq.load(std::memory_order_acquire) != seq_null0) {
                return false;
            }
            // !saw_null_rel must publish once under g_session_epoch and hit on subsequent queries.
            *reinterpret_cast<uint32_t*>(r3 + 0x50) = 3u;
            const uint8_t* rels_full[4]{ r0, r1, r2, r3 };
            const TradeCanonInfo ci_full1 = QueryTradeCountryCanon(
                1, 1u, dip, rels_full, 4, t2i, 4, sep);
            const uint32_t seq_full1 = g_trade_canon[1].seq.load(std::memory_order_acquire);
            const TradeCanonInfo ci_full2 = QueryTradeCountryCanon(
                1, 1u, dip, rels_full, 4, t2i, 4, sep);
            if (!ci_full1.dip_ok || !ci_full1.full_canon || !ci_full2.dip_ok || !ci_full2.full_canon ||
                seq_full1 != seq_null0 + 2u ||
                g_trade_canon[1].seq.load(std::memory_order_acquire) != seq_full1) {
                return false;
            }
        }
    }

    OnJzmcSessionReset();
    g_mod_def_db_slot  = saved_db_slot;
    g_dlc_mask_fn_slot = saved_dlc_slot;
    return true;
}

}
