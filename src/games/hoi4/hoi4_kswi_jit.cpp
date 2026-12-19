#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>

#include "hoi4_kswi_jit.h"
#include "hoi4_sigs.h"
#include "bool_dag_fold.h"
#include "correlated_predicate_opt.h"
#include "flag_container_index.h"
#include "hook_util.h"
#include "sig_engine.h"
#include "x64_len_dec.h"
#include "x64_trigger_asm.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace hoi4_accel {

namespace {

using FnBoolTrigEval      = uint8_t(__fastcall*)(void* self, void* scope);
using FnTrigOpt           = uint8_t(__fastcall*)(void* self);
using FnFlagFind          = const uint8_t*(__fastcall*)(const uint8_t* container, uint32_t flag_id);
using FnFlagAdd           = void*(__fastcall*)(uint8_t* container, uint32_t flag_id);
using FnFlagRem           = void(__fastcall*)(uint8_t* arr, int32_t idx);
using FnHasIdeaTrig       = uint8_t(__fastcall*)(const uint8_t* self, void* scope);
using FnIdeaIsCharToken   = uint8_t(__fastcall*)(const void* idea_db, const void* token_ptr);
using FnOnActionsFire     = void(__fastcall*)(void* mgr, void* on_action, void* scope, uint8_t flag);
using FnForEachScopeExec  = void(__fastcall*)(void* self, void* scope);
using FnUpdateCountryTrade = void(__fastcall*)(void* country);

uintptr_t             g_host_lo              = 0u;
uintptr_t             g_host_hi              = 0u;
const uint8_t* const* g_gamestate_slot       = nullptr;
const uint8_t* const* g_country_tag_mgr_slot = nullptr;
const uint8_t*        g_prof_enabled_slot    = nullptr;
const uint8_t*        g_trig_log_slot        = nullptr;
const uint32_t*       g_hoi4_tls_index_slot  = nullptr;

uint32_t g_off_gs_tag_to_idx     = 0u;
uint32_t g_off_gs_countries      = 0u;
uint32_t g_off_country_tech      = 0u;
uint32_t g_off_tech_id           = 0u;
uint32_t g_off_ctech_entries_ptr = 0u;
uint32_t g_off_ctech_entries_cnt = 0u;
uint32_t g_off_entry_status      = 0u;

uintptr_t g_addr_trigger_is_valid   = 0u;
uintptr_t g_addr_trig_ret_false     = 0u;
uintptr_t g_addr_trig_req_zero      = 0u;
uintptr_t g_addr_and_trig_eval      = 0u;
uintptr_t g_addr_nor_trig_eval      = 0u;
uintptr_t g_addr_or_trig_eval       = 0u;
uintptr_t g_addr_scripted_trig_eval = 0u;
uintptr_t g_addr_has_tech_eval      = 0u;
uintptr_t g_addr_is_neighbor_eval   = 0u;
uintptr_t g_addr_has_war_with_eval  = 0u;
uintptr_t g_addr_is_major_eval      = 0u;
uintptr_t g_addr_has_gov_eval       = 0u;
uintptr_t g_addr_orig_tag_eval      = 0u;
uintptr_t g_addr_tag_eval           = 0u;
uintptr_t g_addr_has_idea_eval      = 0u;

uintptr_t g_add_offsite_bldg_vtbl = 0u;
uintptr_t g_add_offsite_bldg_v13  = 0u;

FnFlagFind           g_orig_flag_find            = nullptr;
FnFlagAdd            g_orig_flag_add             = nullptr;
FnFlagRem            g_orig_flag_rem             = nullptr;
FnHasIdeaTrig        g_orig_has_idea_trig        = nullptr;
FnIdeaIsCharToken    g_fn_idea_is_char_token     = nullptr;
FnOnActionsFire      g_orig_on_actions_fire      = nullptr;
FnForEachScopeExec   g_orig_foreach_scope_exec   = nullptr;
FnUpdateCountryTrade g_orig_update_country_trade = nullptr;

using FnMetaTrigEval = uint8_t(__fastcall*)(void*, void*);
using FnMetaTrigTt1  = uint64_t(__fastcall*)(void*, void*, void*, uint64_t, uint64_t, uint64_t, uint64_t);
using FnMetaTrigTt2  = uint64_t(__fastcall*)(void*, void*, void*, uint64_t, uint64_t, uint64_t);
using FnMetaEffExec  = uint64_t(__fastcall*)(void*, void*);
using FnMetaEffTt    = uint64_t(__fastcall*)(void*, void*, void*, uint64_t);

FnMetaTrigEval g_orig_meta_trig_eval = nullptr;
FnMetaTrigTt1  g_orig_meta_trig_tt1  = nullptr;
FnMetaTrigTt2  g_orig_meta_trig_tt2  = nullptr;
FnMetaEffExec  g_orig_meta_eff_exec  = nullptr;
FnMetaEffTt    g_orig_meta_eff_tt    = nullptr;

thread_local uint32_t t_meta_eval_depth = 0u;

bool g_flag_mutators_hooked      = false;
bool g_trade_coalesce_active     = false;
bool g_meta_eval_guards_installed = false;

template <typename T>
struct alignas(64) PaddedAtomic {
    std::atomic<T> val;
    constexpr PaddedAtomic() noexcept : val(T{}) {}
    constexpr explicit PaddedAtomic(T init) noexcept : val(init) {}
    T load(std::memory_order mo = std::memory_order_seq_cst) const noexcept { return val.load(mo); }
    void store(T x, std::memory_order mo = std::memory_order_seq_cst) noexcept { val.store(x, mo); }
    T fetch_add(T x, std::memory_order mo = std::memory_order_seq_cst) noexcept { return val.fetch_add(x, mo); }
    T fetch_sub(T x, std::memory_order mo = std::memory_order_seq_cst) noexcept { return val.fetch_sub(x, mo); }
};
static_assert(sizeof(PaddedAtomic<uint64_t>) == 64u, "PaddedAtomic<uint64_t> must occupy a full 64B cache line");
static_assert(sizeof(PaddedAtomic<uint32_t>) == 64u, "PaddedAtomic<uint32_t> must occupy a full 64B cache line");

PaddedAtomic<uint32_t> g_session_epoch{1u};
PaddedAtomic<uint64_t> g_flag_epoch{1u};
PaddedAtomic<uint32_t> g_flag_writers{0u};

PaddedAtomic<uint64_t> g_stat_l2_jit_hits{0u};
PaddedAtomic<uint64_t> g_stat_l2_jit_compiled{0u};
PaddedAtomic<uint64_t> g_stat_l2_jit_leaves_inlined{0u};
PaddedAtomic<uint64_t> g_stat_l2_jit_reordered{0u};
PaddedAtomic<uint64_t> g_stat_flag_kswi_hits{0u};
PaddedAtomic<uint64_t> g_stat_flag_kswi_misses{0u};
PaddedAtomic<uint64_t> g_stat_idea_sse2_hits{0u};
PaddedAtomic<uint64_t> g_stat_trade_coalesce_saved{0u};
PaddedAtomic<uint64_t> g_stat_trade_coalesce_flushes{0u};
PaddedAtomic<uint64_t> g_stat_meta_scope_bypasses{0u};

__forceinline void IncL2JitHits256() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_stat_l2_jit_hits.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 257u) {
        g_stat_l2_jit_hits.fetch_add(256u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

__forceinline void IncTradeCoalesceFlushes() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_stat_trade_coalesce_flushes.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        g_stat_trade_coalesce_flushes.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

__forceinline void IncTradeCoalesceSaved() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_stat_trade_coalesce_saved.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        g_stat_trade_coalesce_saved.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

__forceinline void IncMetaScopeBypasses() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n <= 2u) {
        g_stat_meta_scope_bypasses.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 66u) {
        g_stat_meta_scope_bypasses.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 2u;
    }
}

uint8_t __fastcall DetourMetaTrigEval(void* self, void* scope) {
    ScopedMetaEval guard;
    return g_orig_meta_trig_eval(self, scope);
}

uint64_t __fastcall DetourMetaTrigTt1(void* a1, void* a2, void* a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6, uint64_t a7) {
    ScopedMetaEval guard;
    return g_orig_meta_trig_tt1(a1, a2, a3, a4, a5, a6, a7);
}

uint64_t __fastcall DetourMetaTrigTt2(void* a1, void* a2, void* a3, uint64_t a4,
                                      uint64_t a5, uint64_t a6) {
    ScopedMetaEval guard;
    return g_orig_meta_trig_tt2(a1, a2, a3, a4, a5, a6);
}

uint64_t __fastcall DetourMetaEffExec(void* self, void* scope) {
    ScopedMetaEval guard;
    return g_orig_meta_eff_exec(self, scope);
}

uint64_t __fastcall DetourMetaEffTt(void* a1, void* a2, void* a3, uint64_t a4) {
    ScopedMetaEval guard;
    return g_orig_meta_eff_tt(a1, a2, a3, a4);
}

__forceinline bool IsPointerOnCurrentStack(uintptr_t p) noexcept {
    const uintptr_t stack_hi = static_cast<uintptr_t>(__readgsqword(0x08));
    const uintptr_t stack_lo = static_cast<uintptr_t>(__readgsqword(0x10));
    return p >= stack_lo && p < stack_hi;
}

__forceinline bool IsValidHostCodePtr(uintptr_t p) noexcept {
    if (p < 0x10000ULL) return false;
    if (g_host_hi > g_host_lo) {
        return p >= g_host_lo && p < g_host_hi;
    }
    return true;
}

__forceinline const uint8_t* InlineResolveCountry(const uint8_t* gs, int32_t raw_tag) noexcept {
    if (!gs || raw_tag <= 0 || !g_off_gs_tag_to_idx || !g_off_gs_countries) return nullptr;
    const int32_t tag_cnt = *reinterpret_cast<const int32_t*>(gs + g_off_gs_tag_to_idx + 0x0Cu);
    if (raw_tag >= tag_cnt) return nullptr;
    const auto* tag_to_idx = *reinterpret_cast<const int32_t* const*>(gs + g_off_gs_tag_to_idx);
    if (!tag_to_idx) return nullptr;
    const int32_t idx = tag_to_idx[raw_tag];
    const int32_t ctry_cnt = *reinterpret_cast<const int32_t*>(gs + g_off_gs_countries + 0x0Cu);
    if (idx < 0 || idx >= ctry_cnt) return nullptr;
    const auto* const* countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_off_gs_countries);
    return countries ? countries[idx] : nullptr;
}

uint8_t __fastcall ScanPtrArraySse2U8(const void* const* arr, int32_t count, const void* target) noexcept {
    if (!arr || count <= 0) return 0u;
    const uint64_t key = reinterpret_cast<uint64_t>(target);
    const __m128i needle = _mm_set1_epi64x(static_cast<long long>(key));
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const __m128i v0  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i v1  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 2));
        const __m128i c0  = _mm_cmpeq_epi32(v0, needle);
        const __m128i c1  = _mm_cmpeq_epi32(v1, needle);
        const __m128i eq0 = _mm_and_si128(c0, _mm_shuffle_epi32(c0, _MM_SHUFFLE(2, 3, 0, 1)));
        const __m128i eq1 = _mm_and_si128(c1, _mm_shuffle_epi32(c1, _MM_SHUFFLE(2, 3, 0, 1)));
        if (_mm_movemask_epi8(_mm_or_si128(eq0, eq1)) != 0) {
            return 1u;
        }
    }
    for (; i + 2 <= count; i += 2) {
        const __m128i v  = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i c  = _mm_cmpeq_epi32(v, needle);
        const __m128i eq = _mm_and_si128(c, _mm_shuffle_epi32(c, _MM_SHUFFLE(2, 3, 0, 1)));
        if (_mm_movemask_epi8(eq) != 0) {
            return 1u;
        }
    }
    if (i < count && arr[i] == target) {
        return 1u;
    }
    return 0u;
}

bool InstallOneHook(uintptr_t base,
                    const char* name,
                    uint32_t rva,
                    uint8_t near_len_hint,
                    void* detour,
                    void** out_orig,
                    uint32_t& installed,
                    uint32_t& failed) noexcept {
    if (!rva || !detour || !out_orig) return false;
    const uintptr_t target = base + rva;
    size_t near_len = near_len_hint;
    if (near_len < 5u) {
        near_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(target), 64u, 5u);
    }
    size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(target), 64u, 14u);
    if (near_len < 5u && abs_len < 14u) {
        ++failed;
        return false;
    }
    if (!perf_hook::InstallInlineAuto(name, target, near_len, abs_len, detour, out_orig)) {
        ++failed;
        return false;
    }
    ++installed;
    return true;
}

void ResolveAddOffsiteBuildingEffectRtti(uintptr_t base) noexcept {
    g_add_offsite_bldg_vtbl = 0u;
    g_add_offsite_bldg_v13  = 0u;
    if (!base) return;

    sig_engine::PeView pe{};
    if (!pe.InitFromMappedImage(base, true)) return;
    if (!pe.data.ptr || !pe.rdata.ptr) return;

    static constexpr char kPrefix[] = ".?AVCAddOffsiteBuildingEffect@";
    static constexpr size_t kPrefixLen = sizeof(kPrefix) - 1u;

    const uint8_t* const data_ptr = pe.data.ptr;
    const uint32_t data_sz = pe.data.SpanSize();
    if (data_sz < kPrefixLen + 16u) return;

    uint32_t td_rva = 0u;
    for (uint32_t i = 16u; i + kPrefixLen <= data_sz; ++i) {
        if (data_ptr[i] == '.' && std::memcmp(data_ptr + i, kPrefix, kPrefixLen) == 0) {
            td_rva = pe.data.va + (i - 16u);
            break;
        }
    }
    if (!td_rva) return;

    const uint8_t* const rdata_ptr = pe.rdata.ptr;
    const uint32_t rdata_sz = pe.rdata.SpanSize();
    if (rdata_sz < 24u) return;

    uint32_t col_rva = 0u;
    for (uint32_t off = 0u; off + 24u <= rdata_sz; off += 4u) {
        uint32_t sig = 0u, voff = 0u, cdoff = 0u, ptd = 0u, pself = 0u;
        std::memcpy(&sig,   rdata_ptr + off + 0u,  4u);
        std::memcpy(&voff,  rdata_ptr + off + 4u,  4u);
        std::memcpy(&cdoff, rdata_ptr + off + 8u,  4u);
        std::memcpy(&ptd,   rdata_ptr + off + 12u, 4u);
        std::memcpy(&pself, rdata_ptr + off + 20u, 4u);
        if (sig == 1u && voff == 0u && cdoff == 0u && ptd == td_rva && pself == pe.rdata.va + off) {
            col_rva = pe.rdata.va + off;
            break;
        }
    }
    if (!col_rva) return;

    const uint64_t col_va = static_cast<uint64_t>(base) + col_rva;
    for (uint32_t off = 0u; off + 16u * 8u <= rdata_sz; off += 8u) {
        uint64_t slot = 0u;
        std::memcpy(&slot, rdata_ptr + off, 8u);
        if (slot == col_va) {
            const uintptr_t vtbl = reinterpret_cast<uintptr_t>(rdata_ptr + off + 8u);
            const uintptr_t v13  = *reinterpret_cast<const uintptr_t*>(vtbl + 13u * sizeof(uintptr_t));
            if (IsValidHostCodePtr(v13)) {
                g_add_offsite_bldg_vtbl = vtbl;
                g_add_offsite_bldg_v13  = v13;
                break;
            }
        }
    }
}

ckit::jit::DualMapWxCodeSlabPool g_l2_slab_pool;

void* CommitL2JitCode(const uint8_t* code_bytes, size_t len, bool is_leaf) {
    return g_l2_slab_pool.Commit(code_bytes, len, is_leaf);
}

using L2Asm = ckit::jit::CompactX64Asm;

bool IsRetFalseStub(uintptr_t fn) noexcept {
    if (!IsValidHostCodePtr(fn)) return false;
    if (g_addr_trig_ret_false != 0u && fn == g_addr_trig_ret_false) return true;
    const auto* p = reinterpret_cast<const uint8_t*>(fn);
    return ((p[0] == 0x32u || p[0] == 0x30u || p[0] == 0x33u || p[0] == 0x31u) &&
            p[1] == 0xC0u && p[2] == 0xC3u);
}

bool IsReqZeroStub(uintptr_t fn) noexcept {
    if (!IsValidHostCodePtr(fn)) return false;
    if (g_addr_trig_req_zero != 0u && fn == g_addr_trig_req_zero) return true;
    const auto* p = reinterpret_cast<const uint8_t*>(fn);
    return ((p[0] == 0x33u || p[0] == 0x31u) && p[1] == 0xC0u && p[2] == 0xC3u);
}

bool IsReqCountryStub(uintptr_t fn) noexcept {
    if (!IsValidHostCodePtr(fn)) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(fn);
    return p[0] == 0xB8u && p[1] == 0x04u && p[2] == 0x00u &&
           p[3] == 0x00u && p[4] == 0x00u && p[5] == 0xC3u;
}

bool HasStaticTagTargetLayout170(uintptr_t v23_fn) noexcept {
    if (!IsValidHostCodePtr(v23_fn)) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(v23_fn);
    static constexpr uint8_t kAddRcx170[7] = { 0x48u, 0x81u, 0xC1u, 0x70u, 0x01u, 0x00u, 0x00u };
    for (size_t i = 0u; i + sizeof(kAddRcx170) <= 48u; ++i) {
        if (p[i] == 0x48u && std::memcmp(p + i, kAddRcx170, sizeof(kAddRcx170)) == 0) {
            return true;
        }
    }
    return false;
}

bool TryResolveStaticTagTarget(const uint8_t* leaf,
                               uintptr_t v23_fn,
                               uint32_t& out_tag) noexcept {
    if (!g_country_tag_mgr_slot || !g_gamestate_slot) return false;
    const uint8_t* const mgr = *g_country_tag_mgr_slot;
    if (!mgr || !*g_gamestate_slot) return false;
    if (!HasStaticTagTargetLayout170(v23_fn)) return false;

    const int32_t mgr_id = *reinterpret_cast<const int32_t*>(leaf + 0x170);
    const uint64_t dyn_p = *reinterpret_cast<const uint64_t*>(leaf + 0x178);
    if (mgr_id <= 0 || dyn_p != 0ULL) return false;

    const int32_t mgr_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x3C);
    const auto* mgr_tags  = *reinterpret_cast<const uint32_t* const*>(mgr + 0x30);
    if (!mgr_tags || mgr_id >= mgr_cnt) return false;

    const uint32_t tag = mgr_tags[mgr_id];
    if (tag == 0u || tag > 0x1FFFFFFFu) return false;

    out_tag = tag;
    return true;
}

struct ColdFallbackStub {
    uint32_t  entry_lbl;
    uintptr_t child_ptr;
    uintptr_t v3_fn;
    uint32_t  true_lbl;
    uint32_t  false_lbl;
};

struct L2CompileCtx {
    struct ChildInfo {
        const uint8_t* ptr;
        uintptr_t      vt;
        uintptr_t      v2;
        uintptr_t      v3;
    };

    L2Asm                          a;
    std::vector<ColdFallbackStub>  cold_stubs;
    const uint64_t*                root_pass_masks   = nullptr;
    uint32_t                       root_sample_count = 0u;
    uint32_t                       nodes_emitted     = 0u;
    uint32_t                       leaves_inlined    = 0u;
    uint32_t                       nodes_reordered   = 0u;
    bool                           needs_country     = false;

    static constexpr uint32_t kMaxDepth        = 6u;
    static constexpr uint32_t kMaxFlattenDepth = 4u;
    static constexpr uint32_t kMaxNodes        = 64u;

    struct FoldedChildrenResult {
        ChildInfo                 items[ckit::jit::kMaxBoolExprNodes]{};
        int32_t                   count       = 0;
        ckit::jit::FoldResultKind kind        = ckit::jit::FoldResultKind::kEvalList;
        bool                      did_flatten = false;
        bool                      did_dedup   = false;
    };

    static uint64_t MakePureLeafCanonicalKey(uintptr_t vt, uint64_t payload_key) noexcept {
        const uint64_t vt_id = (g_host_lo != 0u && vt >= g_host_lo)
                                   ? static_cast<uint64_t>(vt - g_host_lo)
                                   : static_cast<uint64_t>(vt);
        uint64_t h = 0xCBF29CE484222325ULL;
        h ^= vt_id;
        h *= 0x100000001B3ULL;
        h ^= payload_key;
        h *= 0x100000001B3ULL;
        h ^= h >> 30;
        h *= 0xBF58476D1CE4E5B9ULL;
        h ^= h >> 27;
        h *= 0x94D049BB133111EBULL;
        h ^= h >> 31;
        return (h != 0ULL) ? h : 1ULL;
    }

    uint32_t ClassifyPureLeafCost(const uint8_t* leaf,
                                  uintptr_t vt,
                                  uintptr_t v2,
                                  uintptr_t v3,
                                  uint64_t* out_canonical_key = nullptr) const noexcept {
        if (out_canonical_key) *out_canonical_key = 0u;
        if (!needs_country || !g_gamestate_slot || !g_off_gs_tag_to_idx || !g_off_gs_countries ||
            !IsRetFalseStub(v2) || g_addr_trigger_is_valid == 0u || v3 != g_addr_trigger_is_valid) {
            return 0u;
        }
        const uintptr_t v22 = *reinterpret_cast<const uintptr_t*>(vt + 0xB0u);
        if (v22 == 0u) return 0u;

        if (v22 == g_addr_is_major_eval) {
            const uint8_t expected = *reinterpret_cast<const uint8_t*>(leaf + 0x58);
            if (out_canonical_key) *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(expected));
            return 2u;
        }
        if (v22 == g_addr_tag_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return 0u;
            if (out_canonical_key) *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(target_tag));
            return 4u;
        }
        if (v22 == g_addr_orig_tag_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return 0u;
            if (out_canonical_key) *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(target_tag));
            return 5u;
        }
        if (v22 == g_addr_has_gov_eval) {
            const uint8_t* const ideo = *reinterpret_cast<const uint8_t* const*>(leaf + 0x58);
            if (reinterpret_cast<uintptr_t>(ideo) < 0x10000ULL) return 0u;
            const int32_t expected_id = *reinterpret_cast<const int32_t*>(ideo + 0x08);
            if (out_canonical_key) {
                *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(static_cast<uint32_t>(expected_id)));
            }
            return 6u;
        }
        if (v22 == g_addr_is_neighbor_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return 0u;
            if (out_canonical_key) *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(target_tag));
            return 7u;
        }
        if (v22 == g_addr_has_tech_eval) {
            if (!g_off_country_tech || !g_off_tech_id || !g_off_ctech_entries_ptr ||
                !g_off_ctech_entries_cnt || !g_off_entry_status) {
                return 0u;
            }
            const uint8_t* const tech = *reinterpret_cast<const uint8_t* const*>(leaf + 0x68);
            if (reinterpret_cast<uintptr_t>(tech) < 0x10000ULL) return 0u;
            if (*reinterpret_cast<const uint8_t*>(tech + 0x40) == 0u) return 0u;
            const int32_t tech_id = *reinterpret_cast<const int32_t*>(tech + g_off_tech_id);
            if (tech_id < 1 || tech_id > 65535) return 0u;
            if (out_canonical_key) {
                *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(static_cast<uint32_t>(tech_id)));
            }
            return 8u;
        }
        if (v22 == g_addr_has_war_with_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return 0u;
            if (out_canonical_key) *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(target_tag));
            return 10u;
        }
        if (v22 == g_addr_has_idea_eval && g_fn_idea_is_char_token != nullptr) {
            const uint8_t* const gs = *g_gamestate_slot;
            if (!gs) return 0u;
            const void* const idea_db = *reinterpret_cast<const void* const*>(gs + 0x6A8);
            if (!idea_db) return 0u;
            if (g_fn_idea_is_char_token(idea_db, leaf + 0xA0) != 0u) return 0u;
            if (*reinterpret_cast<const int8_t*>(leaf + 0x198) != 1) return 0u;
            const uint8_t* const idea_ptr = *reinterpret_cast<const uint8_t* const*>(leaf + 0xC8);
            if (reinterpret_cast<uintptr_t>(idea_ptr) < 0x10000ULL || idea_ptr[0x38] == 0u) return 0u;
            if (out_canonical_key) {
                *out_canonical_key = MakePureLeafCanonicalKey(vt, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(idea_ptr)));
            }
            return 24u;
        }
        return 0u;
    }

    static ckit::jit::BoolOp ModeToBoolOp(uint8_t bmode) noexcept {
        if (bmode == 0u) return ckit::jit::BoolOp::kAnd;
        if (bmode == 1u) return ckit::jit::BoolOp::kNor;
        return ckit::jit::BoolOp::kOr;
    }

    bool IsFlattenableChildCombinator(const uint8_t* ch,
                                      uintptr_t ch_vt,
                                      uintptr_t ch_v2,
                                      uintptr_t ch_v3,
                                      uint8_t parent_bmode,
                                      uint8_t& out_ch_bmode) const noexcept {
        if (!IsRetFalseStub(ch_v2) || g_addr_trigger_is_valid == 0u || ch_v3 != g_addr_trigger_is_valid) {
            return false;
        }
        const uintptr_t ch_v14 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0x70u);
        const uintptr_t ch_v22 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0xB0u);
        if (!IsReqZeroStub(ch_v14) || (*reinterpret_cast<const uint32_t*>(ch + 0x24) & 0x800u) != 0u) {
            return false;
        }
        if (parent_bmode == 0u) {
            if (g_addr_and_trig_eval != 0u && ch_v22 == g_addr_and_trig_eval) {
                out_ch_bmode = 0u;
                return true;
            }
        } else {
            if (g_addr_or_trig_eval != 0u && ch_v22 == g_addr_or_trig_eval) {
                out_ch_bmode = 2u;
                return true;
            }
        }
        return false;
    }

    uint16_t BuildBoolExprSubtree(ckit::jit::BoolExprTree& tree,
                                  ChildInfo* pool,
                                  uint32_t& pool_cnt,
                                  const uint8_t* node,
                                  uint8_t bmode,
                                  uint32_t sub_depth,
                                  bool& did_flatten) const noexcept {
        const int32_t count = *reinterpret_cast<const int32_t*>(node + 0x14);
        if (count < 0 || count > static_cast<int32_t>(ckit::jit::kMaxBoolExprNodes)) {
            return ckit::jit::kInvalidBoolNode;
        }
        if (count == 0) {
            return tree.AddOp(ModeToBoolOp(bmode), nullptr, 0u, true, 0u);
        }
        const auto* const* arr = *reinterpret_cast<const uint8_t* const* const*>(node + 0x08);
        if (reinterpret_cast<uintptr_t>(arr) < 0x10000ULL) {
            return ckit::jit::kInvalidBoolNode;
        }

        uint16_t child_nodes[ckit::jit::kMaxBoolExprNodes]{};
        for (int32_t i = 0; i < count; ++i) {
            const uint8_t* ch = arr[i];
            if (!ch || reinterpret_cast<uintptr_t>(ch) < 0x10000ULL) return ckit::jit::kInvalidBoolNode;
            if (IsPointerOnCurrentStack(reinterpret_cast<uintptr_t>(ch))) return ckit::jit::kInvalidBoolNode;
            const uintptr_t ch_vt = *reinterpret_cast<const uintptr_t*>(ch);
            if (ch_vt < 0x10000ULL) return ckit::jit::kInvalidBoolNode;
            const uintptr_t ch_v2 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0x10u);
            const uintptr_t ch_v3 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0x18u);
            if (!IsValidHostCodePtr(ch_v2) || !IsValidHostCodePtr(ch_v3)) return ckit::jit::kInvalidBoolNode;

            uint8_t ch_bmode = 0u;
            bool expanded = false;
            if (sub_depth < kMaxFlattenDepth && ch != node &&
                IsFlattenableChildCombinator(ch, ch_vt, ch_v2, ch_v3, bmode, ch_bmode)) {
                const int32_t sub_cnt    = *reinterpret_cast<const int32_t*>(ch + 0x14);
                const uint32_t rem_nodes = ckit::jit::kMaxBoolExprNodes - tree.node_count;
                const uint32_t rem_edges = ckit::jit::kMaxBoolExprEdges - tree.edge_count;
                const uint32_t rem_pool  = ckit::jit::kMaxBoolExprNodes - pool_cnt;
                const uint32_t sib_res   = static_cast<uint32_t>(count - i);
                if (sub_cnt >= 0 &&
                    static_cast<uint32_t>(sub_cnt) + sib_res + 1u <= rem_nodes &&
                    static_cast<uint32_t>(sub_cnt) + static_cast<uint32_t>(count) <= rem_edges &&
                    static_cast<uint32_t>(sub_cnt) + sib_res <= rem_pool) {
                    const uint32_t snap_nodes = tree.node_count;
                    const uint32_t snap_edges = tree.edge_count;
                    const uint32_t snap_pool  = pool_cnt;
                    const bool     snap_ovf   = tree.overflowed;
                    const bool     snap_flat  = did_flatten;
                    const uint16_t sub_idx = BuildBoolExprSubtree(
                        tree, pool, pool_cnt, ch, ch_bmode, sub_depth + 1u, did_flatten);
                    if (sub_idx != ckit::jit::kInvalidBoolNode && !tree.overflowed) {
                        child_nodes[i] = sub_idx;
                        did_flatten    = true;
                        expanded       = true;
                    } else {
                        tree.node_count = snap_nodes;
                        tree.edge_count = snap_edges;
                        tree.overflowed = snap_ovf;
                        pool_cnt        = snap_pool;
                        did_flatten     = snap_flat;
                    }
                }
            }

            if (!expanded) {
                if (pool_cnt >= ckit::jit::kMaxBoolExprNodes) {
                    return ckit::jit::kInvalidBoolNode;
                }
                const uint32_t leaf_id = pool_cnt++;
                pool[leaf_id] = { ch, ch_vt, ch_v2, ch_v3 };

                uint64_t canon_key = 0u;
                const uint32_t w   = ClassifyPureLeafCost(ch, ch_vt, ch_v2, ch_v3, &canon_key);
                const bool is_pure = (w > 0u);
                const uint16_t lf_idx = tree.AddLeaf(
                    leaf_id,
                    is_pure ? canon_key : 0u,
                    is_pure ? static_cast<uint16_t>(w) : 16u,
                    is_pure,
                    false);
                if (lf_idx == ckit::jit::kInvalidBoolNode) {
                    return ckit::jit::kInvalidBoolNode;
                }
                child_nodes[i] = lf_idx;
            }
        }

        return tree.AddOp(ModeToBoolOp(bmode), child_nodes, static_cast<uint32_t>(count), true, 0u);
    }

    bool FoldBoolNode(const uint8_t* node, uint8_t bmode, FoldedChildrenResult& out) const noexcept {
        out = FoldedChildrenResult{};
        if (!node || reinterpret_cast<uintptr_t>(node) < 0x10000ULL ||
            IsPointerOnCurrentStack(reinterpret_cast<uintptr_t>(node))) {
            return false;
        }
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(node);
        if (vt < 0x10000ULL) return false;
        const uintptr_t v2 = *reinterpret_cast<const uintptr_t*>(vt + 0x10u);
        const uintptr_t v3 = *reinterpret_cast<const uintptr_t*>(vt + 0x18u);
        if (!IsValidHostCodePtr(v2) || !IsValidHostCodePtr(v3)) return false;

        const int32_t raw_cnt = *reinterpret_cast<const int32_t*>(node + 0x14);
        if (raw_cnt < 0 || raw_cnt > static_cast<int32_t>(ckit::jit::kMaxBoolExprNodes)) {
            return false;
        }

        ckit::jit::BoolExprTree tree{};
        ChildInfo pool[ckit::jit::kMaxBoolExprNodes]{};
        uint32_t pool_cnt = 0u;
        bool did_flatten  = false;
        const uint16_t root_idx = BuildBoolExprSubtree(tree, pool, pool_cnt, node, bmode, 0u, did_flatten);
        if (root_idx == ckit::jit::kInvalidBoolNode || tree.overflowed) {
            return false;
        }

        const ckit::jit::FoldedBoolPlan plan =
            ckit::jit::FlattenAndFoldBoolExpr(tree, root_idx, kMaxFlattenDepth);
        if (plan.overflowed) {
            return false;
        }

        out.kind        = plan.kind;
        out.did_flatten = did_flatten;
        if (plan.kind == ckit::jit::FoldResultKind::kConstTrue ||
            plan.kind == ckit::jit::FoldResultKind::kConstFalse) {
            out.count     = 0;
            out.did_dedup = (pool_cnt > 0u);
            return true;
        }
        if (plan.force_short_circuit_tail || plan.count > ckit::jit::kMaxBoolExprNodes) {
            return false;
        }

        const bool expect_single_nor_inv =
            (bmode == 1u && plan.count == 1u && plan.eval_op == ckit::jit::BoolOp::kAnd);
        for (uint32_t i = 0u; i < plan.count; ++i) {
            const ckit::jit::FoldedBoolItem& it = plan.items[i];
            if (it.kind != ckit::jit::FoldItemKind::kLeaf || it.leaf_id >= pool_cnt) {
                return false;
            }
            if (it.invert != expect_single_nor_inv) {
                return false;
            }
            out.items[i] = pool[it.leaf_id];
        }
        out.count     = static_cast<int32_t>(plan.count);
        out.did_dedup = (plan.count < pool_cnt);
        return true;
    }

    __declspec(noinline)
    bool ScheduleBoolChildrenSampledSlow(int32_t count,
                                         uint8_t bmode,
                                         const algo_core::PredicatePurity* purity,
                                         const uint32_t* weights,
                                         uint32_t* out_order) const noexcept {
        const uint64_t* surv_ptr = nullptr;
        const uint32_t  surv_cnt = (root_sample_count <= algo_core::CorrelatedProfileRing::kRingSize)
                                       ? root_sample_count
                                       : algo_core::CorrelatedProfileRing::kRingSize;
        uint64_t        surv_buf[algo_core::CorrelatedProfileRing::kRingSize]{};
        if (bmode == 0u) {
            surv_ptr = root_pass_masks;
        } else {
            for (uint32_t t = 0u; t < surv_cnt; ++t) {
                surv_buf[t] = ~root_pass_masks[t];
            }
            surv_ptr = surv_buf;
        }

        if (!algo_core::ScheduleConjunctionWithPurityLattice(
                static_cast<uint32_t>(count), purity, nullptr, surv_ptr, surv_cnt, weights, out_order, 4u)) {
            for (int32_t i = 0; i < count; ++i) out_order[i] = static_cast<uint32_t>(i);
            return false;
        }

        uint64_t seen = 0ULL;
        bool reordered = false;
        for (int32_t i = 0; i < count; ++i) {
            const uint32_t idx = out_order[i];
            if (idx >= static_cast<uint32_t>(count) || ((seen >> idx) & 1ULL) != 0ULL ||
                (purity[i] != algo_core::PredicatePurity::P0_StrictPure && idx != static_cast<uint32_t>(i))) {
                for (int32_t j = 0; j < count; ++j) out_order[j] = static_cast<uint32_t>(j);
                return false;
            }
            seen |= (1ULL << idx);
            if (idx != static_cast<uint32_t>(i)) reordered = true;
        }
        return reordered;
    }

    __declspec(noinline)
    bool ScheduleBoolChildren(const ChildInfo* children,
                              int32_t count,
                              uint8_t bmode,
                              bool use_root_samples,
                              uint32_t* out_order) const noexcept {
        for (int32_t i = 0; i < count; ++i) {
            out_order[i] = static_cast<uint32_t>(i);
        }
        if (count <= 1 || count > static_cast<int32_t>(kMaxNodes)) {
            return false;
        }

        algo_core::PredicatePurity purity[kMaxNodes]{};
        uint32_t weights[kMaxNodes]{};
        for (int32_t i = 0; i < count; ++i) {
            const uint32_t w = ClassifyPureLeafCost(children[i].ptr, children[i].vt, children[i].v2, children[i].v3);
            if (w > 0u) {
                purity[i]  = algo_core::PredicatePurity::P0_StrictPure;
                weights[i] = w;
            } else {
                purity[i]  = algo_core::PredicatePurity::P2_TempWriteBarrier;
                weights[i] = 16u;
            }
        }

        const bool has_samples = use_root_samples && root_pass_masks != nullptr && root_sample_count > 0u;
        if (!has_samples) {
            // C-PERF-5: Without correlation samples, stably insertion-sort each contiguous
            // P0_StrictPure segment by static weight in-place (0 DP stack, handles seg_len > 12).
            bool reordered = false;
            int32_t pos = 0;
            while (pos < count) {
                if (purity[pos] != algo_core::PredicatePurity::P0_StrictPure) {
                    ++pos;
                    continue;
                }
                int32_t end = pos + 1;
                while (end < count && purity[end] == algo_core::PredicatePurity::P0_StrictPure) {
                    ++end;
                }
                if ((end - pos) >= 2) {
                    for (int32_t i = pos + 1; i < end; ++i) {
                        const uint32_t key_idx = out_order[i];
                        const uint32_t key_w   = weights[key_idx];
                        int32_t j = i - 1;
                        while (j >= pos && weights[out_order[j]] > key_w) {
                            out_order[j + 1] = out_order[j];
                            --j;
                        }
                        out_order[j + 1] = key_idx;
                    }
                    for (int32_t i = pos; i < end; ++i) {
                        if (out_order[i] != static_cast<uint32_t>(i)) {
                            reordered = true;
                        }
                    }
                }
                pos = end;
            }
            return reordered;
        }

        bool has_reorderable_seg = false;
        int32_t pos = 0;
        while (pos < count) {
            if (purity[pos] != algo_core::PredicatePurity::P0_StrictPure) {
                ++pos;
                continue;
            }
            int32_t end = pos + 1;
            while (end < count && purity[end] == algo_core::PredicatePurity::P0_StrictPure) {
                ++end;
            }
            if ((end - pos) >= 2) {
                has_reorderable_seg = true;
                break;
            }
            pos = end;
        }
        if (!has_reorderable_seg) {
            return false;
        }

        return ScheduleBoolChildrenSampledSlow(count, bmode, purity, weights, out_order);
    }

    uint32_t AddColdV3(uintptr_t child_ptr, uintptr_t v3_fn, uint32_t true_lbl, uint32_t false_lbl) {
        const uint32_t lbl = a.NewLabel();
        cold_stubs.push_back({lbl, child_ptr, v3_fn, true_lbl, false_lbl});
        return lbl;
    }

    bool ScanNeedsCountry(const uint8_t* node, uint32_t depth, uint32_t& budget) const noexcept {
        if (!node || reinterpret_cast<uintptr_t>(node) < 0x10000ULL || depth > kMaxDepth || budget == 0u) {
            return false;
        }
        if (IsPointerOnCurrentStack(reinterpret_cast<uintptr_t>(node))) return false;
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(node);
        if (vt < 0x10000ULL) return false;
        const uintptr_t v3  = *reinterpret_cast<const uintptr_t*>(vt + 0x18u);
        const uintptr_t v22 = *reinterpret_cast<const uintptr_t*>(vt + 0xB0u);
        --budget;

        if ((v22 == g_addr_and_trig_eval || v22 == g_addr_nor_trig_eval || v22 == g_addr_or_trig_eval) &&
            v22 != 0u && (*reinterpret_cast<const uint32_t*>(node + 0x24) & 0x800u) == 0u) {
            const int32_t cnt = *reinterpret_cast<const int32_t*>(node + 0x14);
            const auto* const* arr = *reinterpret_cast<const uint8_t* const* const*>(node + 0x08);
            if (cnt > 0 && cnt <= static_cast<int32_t>(kMaxNodes) && reinterpret_cast<uintptr_t>(arr) >= 0x10000ULL) {
                for (int32_t i = 0; i < cnt && budget > 0u; ++i) {
                    if (ScanNeedsCountry(arr[i], depth + 1u, budget)) return true;
                }
            }
            return false;
        }
        if (v22 == g_addr_scripted_trig_eval && v22 != 0u && v3 == g_addr_trigger_is_valid) {
            const uint8_t* inner = *reinterpret_cast<const uint8_t* const*>(node + 0x60);
            return ScanNeedsCountry(inner, depth + 1u, budget);
        }
        if (v3 == g_addr_trigger_is_valid && v22 != 0u) {
            if (v22 == g_addr_has_tech_eval || v22 == g_addr_is_neighbor_eval ||
                v22 == g_addr_has_war_with_eval || v22 == g_addr_is_major_eval ||
                v22 == g_addr_has_gov_eval || v22 == g_addr_orig_tag_eval ||
                v22 == g_addr_tag_eval || v22 == g_addr_has_idea_eval) {
                return true;
            }
        }
        return false;
    }

    void EmitResolveTargetTagAndAlive(uint32_t target_tag, uint32_t cold_lbl) {
        a.CmpMem32Imm32(L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu),
                        static_cast<int32_t>(target_tag));
        a.EmitJcc(L2Asm::CC_LE, cold_lbl);
        a.MovR64Mem(L2Asm::RAX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
        a.B(0x48u, 0x85u, 0xC0u);
        a.EmitJcc(L2Asm::CC_E, cold_lbl);
        a.MovR32Mem(L2Asm::RCX, L2Asm::RAX, static_cast<int32_t>(target_tag * 4u));
        a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries + 0x0Cu));
        a.B(0x85u, 0xD2u);
        a.EmitJcc(L2Asm::CC_LE, cold_lbl);
        a.B(0x39u, 0xD1u);
        a.EmitJcc(L2Asm::CC_AE, cold_lbl);
        a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries));
        a.B(0x48u, 0x85u, 0xD2u);
        a.EmitJcc(L2Asm::CC_E, cold_lbl);
        a.B(0x48u, 0x8Bu, 0x14u, 0xCAu);
        a.B(0x48u, 0x85u, 0xD2u);
        a.EmitJcc(L2Asm::CC_E, cold_lbl);
        a.CmpMem32Imm32(L2Asm::RDX, 0x484, 0);
        a.EmitJcc(L2Asm::CC_LE, cold_lbl);
    }

    bool TryEmitInlinedLeaf(const uint8_t* leaf,
                            uintptr_t vt,
                            uintptr_t v3,
                            uintptr_t v22,
                            uint32_t true_lbl,
                            uint32_t false_lbl) {
        if (!needs_country || !g_gamestate_slot || !g_off_gs_tag_to_idx || !g_off_gs_countries ||
            v3 != g_addr_trigger_is_valid || v22 == 0u) {
            return false;
        }
        const uintptr_t leaf_u = reinterpret_cast<uintptr_t>(leaf);

        if (v22 == g_addr_is_major_eval) {
            const uint8_t expected = *reinterpret_cast<const uint8_t*>(leaf + 0x58);
            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.CmpMem8Imm8(L2Asm::RSI, 0x145A, expected);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        if (v22 == g_addr_has_tech_eval) {
            if (!g_off_country_tech || !g_off_tech_id || !g_off_ctech_entries_ptr ||
                !g_off_ctech_entries_cnt || !g_off_entry_status) {
                return false;
            }
            const uint8_t* const tech = *reinterpret_cast<const uint8_t* const*>(leaf + 0x68);
            if (reinterpret_cast<uintptr_t>(tech) < 0x10000ULL) return false;
            if (*reinterpret_cast<const uint8_t*>(tech + 0x40) == 0u) return false;
            const int32_t tech_id = *reinterpret_cast<const int32_t*>(tech + g_off_tech_id);
            if (tech_id < 1 || tech_id > 65535) return false;
            const int32_t idx = tech_id - 1;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, static_cast<int32_t>(g_off_country_tech));
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.CmpMem32Imm32(L2Asm::RAX, static_cast<int32_t>(g_off_ctech_entries_cnt), idx);
            a.EmitJcc(L2Asm::CC_LE, false_lbl);
            a.MovR64Mem(L2Asm::RCX, L2Asm::RAX, static_cast<int32_t>(g_off_ctech_entries_ptr));
            a.B(0x48u, 0x85u, 0xC9u);
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RCX, idx * 8);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.CmpMem32Imm32(L2Asm::RAX, static_cast<int32_t>(g_off_entry_status), 4);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        if (v22 == g_addr_has_gov_eval) {
            const uint8_t* const ideo = *reinterpret_cast<const uint8_t* const*>(leaf + 0x58);
            if (reinterpret_cast<uintptr_t>(ideo) < 0x10000ULL) return false;
            const int32_t expected_id = *reinterpret_cast<const int32_t*>(ideo + 0x08);

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0xF90);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0xD0);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0x18);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.CmpMem32Imm32(L2Asm::RAX, 0x08, expected_id);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        if (v22 == g_addr_is_neighbor_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl);
            a.MovR32Mem(L2Asm::RAX, L2Asm::RSI, 0x107C);
            a.B(0x39u, 0xC8u);
            a.EmitJcc(L2Asm::CC_LE, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0x1070);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x80u, 0x3Cu, 0x08u, 0x00u);
            a.EmitJcc(L2Asm::CC_NE, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        if (v22 == g_addr_has_war_with_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0xF88);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR32Mem(L2Asm::RDX, L2Asm::RAX, 0x14);
            a.B(0x39u, 0xCAu);
            a.EmitJcc(L2Asm::CC_LE, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0x08);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x48u, 0x8Bu, 0x04u, 0xC8u);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0x2E8);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.CmpMem8Imm8(L2Asm::RAX, 0x49, 0u);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        if (v22 == g_addr_orig_tag_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl    = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            const uint32_t have_tgt_l  = a.NewLabel();
            const uint32_t have_src_l  = a.NewLabel();

            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl);

            a.MovR32Mem(L2Asm::RCX, L2Asm::RDX, 0x130C);
            a.B(0x85u, 0xC9u);
            a.EmitJcc(L2Asm::CC_G, have_tgt_l);
            a.MovR32Mem(L2Asm::RCX, L2Asm::RDX, 0x08);
            a.Bind(have_tgt_l);

            a.MovR32Mem(L2Asm::RAX, L2Asm::RSI, 0x130C);
            a.B(0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_G, have_src_l);
            a.MovR32Mem(L2Asm::RAX, L2Asm::RSI, 0x08);
            a.Bind(have_src_l);

            a.B(0x39u, 0xC8u);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.B(0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.B(0x85u, 0xC9u);
            a.EmitJcc(L2Asm::CC_E, false_lbl);

            a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu));
            a.B(0x85u, 0xD2u);
            a.EmitJcc(L2Asm::CC_LE, cold_lbl);
            a.B(0x39u, 0xD0u);
            a.EmitJcc(L2Asm::CC_AE, cold_lbl);
            a.B(0x39u, 0xD1u);
            a.EmitJcc(L2Asm::CC_AE, cold_lbl);
            a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
            a.B(0x48u, 0x85u, 0xD2u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x8Bu, 0x04u, 0x82u);
            a.B(0x8Bu, 0x0Cu, 0x8Au);
            a.B(0x39u, 0xC8u);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        if (v22 == g_addr_tag_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xDBu);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.CmpMem64Zero(L2Asm::RBX, 0x60);
            a.EmitJcc(L2Asm::CC_NE, cold_lbl);
            a.CmpMem64Zero(L2Asm::RBX, 0x50);
            a.EmitJcc(L2Asm::CC_NE, cold_lbl);
            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl);

            a.MovR32Mem(L2Asm::RAX, L2Asm::RBX, 0x08);
            a.B(0x3Du); a.I32(static_cast<int32_t>(target_tag));
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu));
            a.B(0x39u, 0xD0u);
            a.EmitJcc(L2Asm::CC_AE, cold_lbl);
            a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
            a.B(0x48u, 0x85u, 0xD2u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x8Bu, 0x04u, 0x82u);
            a.B(0x39u, 0xC8u);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        if (v22 == g_addr_has_idea_eval && g_fn_idea_is_char_token != nullptr) {
            const uint8_t* const gs = *g_gamestate_slot;
            if (!gs) return false;
            const void* const idea_db = *reinterpret_cast<const void* const*>(gs + 0x6A8);
            if (!idea_db) return false;
            if (g_fn_idea_is_char_token(idea_db, leaf + 0xA0) != 0u) return false;
            if (*reinterpret_cast<const int8_t*>(leaf + 0x198) != 1) return false;
            const uint8_t* const idea_ptr = *reinterpret_cast<const uint8_t* const*>(leaf + 0xC8);
            if (reinterpret_cast<uintptr_t>(idea_ptr) < 0x10000ULL || idea_ptr[0x38] == 0u) return false;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u);
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0xF90);
            a.B(0x48u, 0x85u, 0xC0u);
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.MovR32Mem(L2Asm::RDX, L2Asm::RAX, 0x5C);
            a.B(0x85u, 0xD2u);
            a.EmitJcc(L2Asm::CC_LE, false_lbl);
            a.MovR64Mem(L2Asm::RCX, L2Asm::RAX, 0x50);
            a.MovR64Imm64(L2Asm::R8, reinterpret_cast<uint64_t>(idea_ptr));
            a.MovR64Imm64(L2Asm::RAX, reinterpret_cast<uint64_t>(&ScanPtrArraySse2U8));
            a.B(0xFFu, 0xD0u);
            a.B(0x84u, 0xC0u);
            a.EmitJcc(L2Asm::CC_NE, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        return false;
    }

    bool EmitNode(const uint8_t* node,
                  uint32_t true_lbl,
                  uint32_t false_lbl,
                  uint32_t depth,
                  bool is_root_bool,
                  uint8_t root_mode,
                  const FoldedChildrenResult* pre_folded = nullptr) {
        if (!node || reinterpret_cast<uintptr_t>(node) < 0x10000ULL) return false;
        if (IsPointerOnCurrentStack(reinterpret_cast<uintptr_t>(node))) return false;
        if (nodes_emitted >= kMaxNodes) return false;

        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(node);
        if (vt < 0x10000ULL) return false;

        const uintptr_t v2  = *reinterpret_cast<const uintptr_t*>(vt + 0x10u);
        const uintptr_t v3  = *reinterpret_cast<const uintptr_t*>(vt + 0x18u);
        const uintptr_t v14 = *reinterpret_cast<const uintptr_t*>(vt + 0x70u);
        const uintptr_t v22 = *reinterpret_cast<const uintptr_t*>(vt + 0xB0u);
        if (!IsValidHostCodePtr(v3) || !IsValidHostCodePtr(v2)) return false;

        bool is_bool = is_root_bool;
        uint8_t bmode = root_mode;
        if (!is_bool && depth < kMaxDepth && v3 == g_addr_trigger_is_valid && IsReqZeroStub(v14) &&
            (*reinterpret_cast<const uint32_t*>(node + 0x24) & 0x800u) == 0u) {
            if (g_addr_and_trig_eval && v22 == g_addr_and_trig_eval)      { is_bool = true; bmode = 0u; }
            else if (g_addr_nor_trig_eval && v22 == g_addr_nor_trig_eval) { is_bool = true; bmode = 1u; }
            else if (g_addr_or_trig_eval && v22 == g_addr_or_trig_eval)   { is_bool = true; bmode = 2u; }
        }

        if (is_bool) {
            FoldedChildrenResult local_folded{};
            const FoldedChildrenResult* folded = pre_folded;
            if (!folded && FoldBoolNode(node, bmode, local_folded)) {
                folded = &local_folded;
            }

            const ChildInfo* emit_children = nullptr;
            ChildInfo raw_children[kMaxNodes]{};
            int32_t count = 0;
            bool samples_aligned = is_root_bool;

            if (folded) {
                if (folded->kind == ckit::jit::FoldResultKind::kConstTrue) {
                    a.EmitJmp(true_lbl);
                    return true;
                }
                if (folded->kind == ckit::jit::FoldResultKind::kConstFalse) {
                    a.EmitJmp(false_lbl);
                    return true;
                }
                emit_children   = folded->items;
                count           = folded->count;
                samples_aligned = is_root_bool && !folded->did_flatten && !folded->did_dedup;
            } else {
                count = *reinterpret_cast<const int32_t*>(node + 0x14);
                if (count <= 0) {
                    a.EmitJmp((bmode == 2u) ? false_lbl : true_lbl);
                    return true;
                }
                if (count > static_cast<int32_t>(kMaxNodes)) return false;
                const auto* const* arr = *reinterpret_cast<const uint8_t* const* const*>(node + 0x08);
                if (reinterpret_cast<uintptr_t>(arr) < 0x10000ULL) return false;
                for (int32_t i = 0; i < count; ++i) {
                    const uint8_t* ch = arr[i];
                    if (!ch || reinterpret_cast<uintptr_t>(ch) < 0x10000ULL) return false;
                    if (IsPointerOnCurrentStack(reinterpret_cast<uintptr_t>(ch))) return false;
                    const uintptr_t ch_vt = *reinterpret_cast<const uintptr_t*>(ch);
                    if (ch_vt < 0x10000ULL) return false;
                    const uintptr_t ch_v2 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0x10u);
                    const uintptr_t ch_v3 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0x18u);
                    if (!IsValidHostCodePtr(ch_v2) || !IsValidHostCodePtr(ch_v3)) return false;
                    raw_children[i] = {ch, ch_vt, ch_v2, ch_v3};
                }
                emit_children = raw_children;
            }

            if (nodes_emitted + static_cast<uint32_t>(count) > kMaxNodes) {
                if (!is_root_bool) {
                    ++nodes_emitted;
                    a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
                    a.B(0x48u, 0x89u, 0xDAu);
                    a.MovR64Imm64(L2Asm::RAX, v22);
                    a.B(0xFFu, 0xD0u);
                    a.B(0x84u, 0xC0u);
                    a.EmitJcc(L2Asm::CC_NE, true_lbl);
                    a.EmitJmp(false_lbl);
                    return true;
                }
                return false;
            }

            uint32_t order[kMaxNodes]{};
            if (ScheduleBoolChildren(emit_children, count, bmode, samples_aligned, order)) {
                ++nodes_reordered;
            }

            for (int32_t slot_i = 0; slot_i < count; ++slot_i) {
                const ChildInfo& ci = emit_children[order[slot_i]];
                const uint8_t* ch   = ci.ptr;
                const uintptr_t ch_v2 = ci.v2;
                const uintptr_t ch_v3 = ci.v3;

                const bool is_last = (slot_i + 1 == count);
                const uint32_t next_lbl = is_last ? ((bmode == 2u) ? false_lbl : true_lbl) : a.NewLabel();

                if (IsRetFalseStub(ch_v2)) {
                    uint32_t ch_t = 0u;
                    uint32_t ch_f = 0u;
                    if (bmode == 0u) {
                        ch_t = next_lbl;
                        ch_f = false_lbl;
                    } else if (bmode == 1u) {
                        ch_t = false_lbl;
                        ch_f = next_lbl;
                    } else {
                        ch_t = true_lbl;
                        ch_f = next_lbl;
                    }
                    if (!EmitNode(ch, ch_t, ch_f, depth + 1u, false, 0u)) return false;
                } else {
                    ++nodes_emitted;
                    a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(ch));
                    a.B(0x48u, 0x89u, 0xDAu);
                    a.MovR64Imm64(L2Asm::RAX, ch_v3);
                    a.B(0xFFu, 0xD0u);
                    a.B(0x84u, 0xC0u);
                    if (bmode == 0u) {
                        a.EmitJcc(L2Asm::CC_NE, next_lbl);
                    } else {
                        a.EmitJcc(L2Asm::CC_E, next_lbl);
                    }
                    a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(ch));
                    a.MovR64Imm64(L2Asm::RAX, ch_v2);
                    a.B(0xFFu, 0xD0u);
                    a.B(0x84u, 0xC0u);
                    const uint32_t short_lbl = (bmode == 2u) ? true_lbl : false_lbl;
                    a.EmitJcc(L2Asm::CC_E, short_lbl);
                    if (is_last) {
                        a.EmitJmp(next_lbl);
                    }
                }

                if (!is_last) {
                    a.Bind(next_lbl);
                }
            }
            return true;
        }

        if (depth < kMaxDepth && g_addr_scripted_trig_eval && v22 == g_addr_scripted_trig_eval &&
            v3 == g_addr_trigger_is_valid && IsReqZeroStub(v14)) {
            const uint8_t* const inner = *reinterpret_cast<const uint8_t* const*>(node + 0x60);
            const uint8_t expected = *reinterpret_cast<const uint8_t*>(node + 0x58);
            if (reinterpret_cast<uintptr_t>(inner) >= 0x10000ULL &&
                !IsPointerOnCurrentStack(reinterpret_cast<uintptr_t>(inner)) &&
                (expected == 0u || expected == 1u) &&
                (*reinterpret_cast<const uint32_t*>(inner + 0x24) & 0x800u) == 0u) {
                const uint32_t sub_t = (expected == 1u) ? true_lbl : false_lbl;
                const uint32_t sub_f = (expected == 1u) ? false_lbl : true_lbl;
                const size_t   snap_code      = a.code.size();
                const size_t   snap_labels    = a.labels.size();
                const size_t   snap_fixups    = a.fixups.size();
                const size_t   snap_cold      = cold_stubs.size();
                const uint32_t snap_nodes     = nodes_emitted;
                const uint32_t snap_leaves    = leaves_inlined;
                const uint32_t snap_reordered = nodes_reordered;
                if (EmitNode(inner, sub_t, sub_f, depth + 1u, false, 0u)) {
                    return true;
                }
                a.code.resize(snap_code);
                a.labels.resize(snap_labels);
                a.fixups.resize(snap_fixups);
                cold_stubs.resize(snap_cold);
                nodes_emitted   = snap_nodes;
                leaves_inlined  = snap_leaves;
                nodes_reordered = snap_reordered;
            }
        }

        ++nodes_emitted;
        if (TryEmitInlinedLeaf(node, vt, v3, v22, true_lbl, false_lbl)) {
            return true;
        }

        if (g_addr_trigger_is_valid && v3 == g_addr_trigger_is_valid && IsValidHostCodePtr(v22)) {
            if (IsReqZeroStub(v14)) {
                a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
                a.B(0x48u, 0x89u, 0xDAu);
                a.MovR64Imm64(L2Asm::RAX, v22);
                a.B(0xFFu, 0xD0u);
                a.B(0x84u, 0xC0u);
                a.EmitJcc(L2Asm::CC_NE, true_lbl);
                a.EmitJmp(false_lbl);
                return true;
            }
            if (IsReqCountryStub(v14)) {
                const uint32_t cold_lbl = AddColdV3(reinterpret_cast<uintptr_t>(node), v3, true_lbl, false_lbl);
                a.B(0x48u, 0x85u, 0xDBu);
                a.EmitJcc(L2Asm::CC_E, cold_lbl);
                a.CmpMem32Imm32(L2Asm::RBX, 0x08, 0);
                a.EmitJcc(L2Asm::CC_LE, cold_lbl);
                a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
                a.B(0x48u, 0x89u, 0xDAu);
                a.MovR64Imm64(L2Asm::RAX, v22);
                a.B(0xFFu, 0xD0u);
                a.B(0x84u, 0xC0u);
                a.EmitJcc(L2Asm::CC_NE, true_lbl);
                a.EmitJmp(false_lbl);
                return true;
            }
        }

        a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
        a.B(0x48u, 0x89u, 0xDAu);
        a.MovR64Imm64(L2Asm::RAX, v3);
        a.B(0xFFu, 0xD0u);
        a.B(0x84u, 0xC0u);
        a.EmitJcc(L2Asm::CC_NE, true_lbl);
        a.EmitJmp(false_lbl);
        return true;
    }
};

FnBoolTrigEval CompileBoolTriggerL2(const uint8_t* root,
                                    uint8_t mode,
                                    uint32_t& out_leaves_inlined,
                                    const uint64_t* root_pass_masks = nullptr,
                                    uint32_t root_sample_count = 0u,
                                    uint32_t* out_nodes_reordered = nullptr) {
    out_leaves_inlined = 0u;
    if (out_nodes_reordered) *out_nodes_reordered = 0u;
    if (!root || mode > 2u) return nullptr;

    L2CompileCtx ctx;
    ctx.a.code.reserve(256u);
    ctx.root_pass_masks   = root_pass_masks;
    ctx.root_sample_count = root_sample_count;

    uint32_t scan_budget = L2CompileCtx::kMaxNodes;
    ctx.needs_country = (g_gamestate_slot != nullptr) && ctx.ScanNeedsCountry(root, 0u, scan_budget);

    L2CompileCtx::FoldedChildrenResult root_folded{};
    const bool root_fold_ok = ctx.FoldBoolNode(root, mode, root_folded);
    if (root_fold_ok &&
        (root_folded.kind == ckit::jit::FoldResultKind::kConstTrue ||
         root_folded.kind == ckit::jit::FoldResultKind::kConstFalse)) {
        ctx.a.B(0xF3u, 0x0Fu, 0x1Eu, 0xFAu); // endbr64 (Intel CET/IBT safe)
        if (root_folded.kind == ckit::jit::FoldResultKind::kConstTrue) {
            ctx.a.B(0xB8u); ctx.a.I32(1);
        } else {
            ctx.a.B(0x31u, 0xC0u);
        }
        ctx.a.B(0xC3u);
        void* const rx = CommitL2JitCode(ctx.a.code.data(), ctx.a.code.size(), true);
        if (!rx) return nullptr;
        return reinterpret_cast<FnBoolTrigEval>(rx);
    }

    ctx.a.EmitPrologue();

    if (ctx.needs_country && g_off_gs_tag_to_idx && g_off_gs_countries) {
        const uint32_t skip_ctry = ctx.a.NewLabel();
        ctx.a.B(0x48u, 0x85u, 0xDBu); // test rbx, rbx
        ctx.a.EmitJcc(L2Asm::CC_E, skip_ctry);
        ctx.a.MovR64Imm64(L2Asm::RAX, reinterpret_cast<uint64_t>(g_gamestate_slot));
        ctx.a.MovR64Mem(L2Asm::RDI, L2Asm::RAX, 0);
        ctx.a.B(0x48u, 0x85u, 0xFFu);
        ctx.a.EmitJcc(L2Asm::CC_E, skip_ctry);
        ctx.a.MovR32Mem(L2Asm::RAX, L2Asm::RBX, 0x08);
        ctx.a.B(0x85u, 0xC0u);
        ctx.a.EmitJcc(L2Asm::CC_LE, skip_ctry);
        ctx.a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu));
        ctx.a.B(0x85u, 0xD2u);
        ctx.a.EmitJcc(L2Asm::CC_LE, skip_ctry);
        ctx.a.B(0x39u, 0xD0u);
        ctx.a.EmitJcc(L2Asm::CC_AE, skip_ctry);
        ctx.a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
        ctx.a.B(0x48u, 0x85u, 0xD2u);
        ctx.a.EmitJcc(L2Asm::CC_E, skip_ctry);
        ctx.a.B(0x8Bu, 0x04u, 0x82u);
        ctx.a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries + 0x0Cu));
        ctx.a.B(0x85u, 0xD2u);
        ctx.a.EmitJcc(L2Asm::CC_LE, skip_ctry);
        ctx.a.B(0x39u, 0xD0u);
        ctx.a.EmitJcc(L2Asm::CC_AE, skip_ctry);
        ctx.a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries));
        ctx.a.B(0x48u, 0x85u, 0xD2u);
        ctx.a.EmitJcc(L2Asm::CC_E, skip_ctry);
        ctx.a.B(0x48u, 0x8Bu, 0x34u, 0xC2u);
        ctx.a.Bind(skip_ctry);
    }

    const uint32_t true_lbl  = ctx.a.NewLabel();
    const uint32_t false_lbl = ctx.a.NewLabel();
    const uint32_t epi_lbl   = ctx.a.NewLabel();

    if (!ctx.EmitNode(root, true_lbl, false_lbl, 0u, true, mode, root_fold_ok ? &root_folded : nullptr)) {
        return nullptr;
    }

    ctx.a.Bind(true_lbl);
    ctx.a.B(0xB8u); ctx.a.I32(1);
    ctx.a.EmitJmp(epi_lbl);

    ctx.a.Bind(false_lbl);
    ctx.a.B(0x31u, 0xC0u);

    ctx.a.Bind(epi_lbl);
    ctx.a.EmitEpilogue();

    for (const ColdFallbackStub& st : ctx.cold_stubs) {
        ctx.a.Bind(st.entry_lbl);
        ctx.a.MovR64Imm64(L2Asm::RCX, st.child_ptr);
        ctx.a.B(0x48u, 0x89u, 0xDAu);
        ctx.a.MovR64Imm64(L2Asm::RAX, st.v3_fn);
        ctx.a.B(0xFFu, 0xD0u);
        ctx.a.B(0x84u, 0xC0u);
        ctx.a.EmitJcc(L2Asm::CC_NE, st.true_lbl);
        ctx.a.EmitJmp(st.false_lbl);
    }

    if (!ctx.a.ResolveFixups()) return nullptr;
    void* const rx = CommitL2JitCode(ctx.a.code.data(), ctx.a.code.size(), false);
    if (!rx) return nullptr;

    out_leaves_inlined = ctx.leaves_inlined;
    if (out_nodes_reordered) *out_nodes_reordered = ctx.nodes_reordered;
    return reinterpret_cast<FnBoolTrigEval>(rx);
}

constexpr size_t   kL2Sets          = 16384u;
constexpr size_t   kL2SetMask       = kL2Sets - 1u;
constexpr size_t   kL2Ways          = 4u;
constexpr uint16_t kL2HotThreshold  = 10u;
constexpr size_t   kL2StripeCount   = 64u;
constexpr size_t   kL2StripeMask    = kL2StripeCount - 1u;

struct L2JitEntry {
    std::atomic<uint32_t>  seq{0u};      // seqlock: odd = writer active, even = stable
    uint32_t               count          = 0u;
    std::atomic<uintptr_t> code_ptr{0u};
    uintptr_t              self_ptr       = 0u;
    uintptr_t              arr_ptr        = 0u;
    uint64_t               child_fp       = 0u; // child ptr + vtable + first 16B payload fingerprint (ABA shield)
    uint32_t               epoch_and_mode = 0u;
    uint32_t               pad_           = 0u;
};

struct alignas(64) L2JitSet {
    L2JitEntry ways[kL2Ways]{};
};

struct L2HotFilterMG2 {
    std::atomic<uint64_t> slot[2]{};

    static constexpr uint64_t kCountMask = 0xFFFFULL;
    static constexpr uint64_t TagOf(uintptr_t sp) noexcept {
        return (static_cast<uint64_t>(sp) >> 3) << 16;
    }

    void Reset() noexcept {
        slot[0].store(0ULL, std::memory_order_relaxed);
        slot[1].store(0ULL, std::memory_order_relaxed);
    }

    void SeedHotForTest(uintptr_t sp, uint16_t hits) noexcept {
        slot[0].store(TagOf(sp) | static_cast<uint64_t>(hits), std::memory_order_relaxed);
        slot[1].store(0ULL, std::memory_order_relaxed);
    }

    uint16_t RecordAndCheck(uintptr_t sp, uint16_t threshold) noexcept {
        const uint64_t tag = TagOf(sp);
        uint64_t v0 = slot[0].load(std::memory_order_relaxed);
        if ((v0 & ~kCountMask) == tag) {
            uint16_t c = static_cast<uint16_t>(v0 & kCountMask);
            if (c < 0xFFFFu) ++c;
            const uint64_t next = (c >= threshold) ? 0ULL : (tag | static_cast<uint64_t>(c));
            slot[0].compare_exchange_weak(v0, next, std::memory_order_relaxed, std::memory_order_relaxed);
            return c;
        }
        uint64_t v1 = slot[1].load(std::memory_order_relaxed);
        if ((v1 & ~kCountMask) == tag) {
            uint16_t c = static_cast<uint16_t>(v1 & kCountMask);
            if (c < 0xFFFFu) ++c;
            const uint64_t next = (c >= threshold) ? 0ULL : (tag | static_cast<uint64_t>(c));
            slot[1].compare_exchange_weak(v1, next, std::memory_order_relaxed, std::memory_order_relaxed);
            return c;
        }
        if (v0 == 0ULL) {
            slot[0].compare_exchange_weak(v0, tag | 1ULL, std::memory_order_relaxed, std::memory_order_relaxed);
            return 1u;
        }
        if (v1 == 0ULL) {
            slot[1].compare_exchange_weak(v1, tag | 1ULL, std::memory_order_relaxed, std::memory_order_relaxed);
            return 1u;
        }
        const uint16_t c0 = static_cast<uint16_t>(v0 & kCountMask);
        const uint16_t c1 = static_cast<uint16_t>(v1 & kCountMask);
        const int victim = (c0 <= c1) ? 0 : 1;
        uint64_t vv = (victim == 0) ? v0 : v1;
        const uint16_t vc = static_cast<uint16_t>(vv & kCountMask);
        const uint64_t next = (vc <= 1u) ? (tag | 1ULL) : ((vv & ~kCountMask) | static_cast<uint64_t>(vc - 1u));
        slot[victim].compare_exchange_weak(vv, next, std::memory_order_relaxed, std::memory_order_relaxed);
        return (vc <= 1u) ? 1u : 0u;
    }
};
static_assert(sizeof(L2HotFilterMG2) == 16u, "L2HotFilterMG2 must stay 16 bytes");

struct alignas(64) L2StripeLock {
    SRWLOCK lock = SRWLOCK_INIT;
};

struct alignas(64) L2InflightSlot {
    volatile uint32_t     depth = 0u;
    std::atomic<uint32_t> state{0u}; // 0 = free, 1 = active
    uint32_t              owner_tid = 0u;
};
static_assert(sizeof(L2InflightSlot) == 64u, "L2InflightSlot must occupy a full 64B cache line");

constexpr size_t kL2InflightSlots = 256u;

L2JitSet               g_l2_table[kL2Sets]{};
L2HotFilterMG2         g_l2_hot_filter[kL2Sets]{};
L2StripeLock           g_l2_stripe_locks[kL2StripeCount]{};
L2InflightSlot         g_l2_inflight_slots[kL2InflightSlots]{};
PaddedAtomic<uint32_t> g_l2_inflight_overflow{0u};
PaddedAtomic<uint32_t> g_l2_quiescing{0u};
thread_local L2InflightSlot* t_l2_inflight_slot = nullptr;
thread_local uint32_t        t_l2_inflight_overflow_depth = 0u;

__declspec(noinline)
L2InflightSlot* AcquireL2InflightSlotSlow() noexcept {
    struct TlsSlotReleaser {
        L2InflightSlot* slot = nullptr;
        ~TlsSlotReleaser() noexcept {
            if (slot) {
                slot->depth = 0u;
                _ReadWriteBarrier();
                slot->owner_tid = 0u;
                slot->state.store(0u, std::memory_order_release);
                t_l2_inflight_slot = nullptr;
                slot = nullptr;
            }
        }
    };
    static thread_local TlsSlotReleaser t_releaser{};
    if (t_releaser.slot) {
        t_l2_inflight_slot = t_releaser.slot;
        return t_releaser.slot;
    }

    const uint32_t tid = GetCurrentThreadId();
    const size_t start = (static_cast<size_t>(tid) * 2654435761u) & (kL2InflightSlots - 1u);
    for (size_t i = 0u; i < kL2InflightSlots; ++i) {
        L2InflightSlot& s = g_l2_inflight_slots[(start + i) & (kL2InflightSlots - 1u)];
        uint32_t expected = 0u;
        if (s.state.load(std::memory_order_relaxed) == 0u &&
            s.state.compare_exchange_strong(expected, 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            s.owner_tid = tid;
            s.depth = 0u;
            _ReadWriteBarrier();
            t_releaser.slot = &s;
            t_l2_inflight_slot = &s;
            return &s;
        }
    }
    return nullptr;
}

using FnFlushProcessWriteBuffers = void(WINAPI*)();

bool IssueProcessWriteBarrier() noexcept {
    static std::atomic<uintptr_t> s_fn_addr{0u};
    uintptr_t fn = s_fn_addr.load(std::memory_order_acquire);
    if (fn == 0u) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        FARPROC p = k32 ? GetProcAddress(k32, "FlushProcessWriteBuffers") : nullptr;
        fn = p ? reinterpret_cast<uintptr_t>(p) : 1u;
        s_fn_addr.store(fn, std::memory_order_release);
    }
    if (fn > 1u) {
        reinterpret_cast<FnFlushProcessWriteBuffers>(fn)();
        return true;
    }
    std::atomic_thread_fence(std::memory_order_seq_cst);
    return false;
}

struct ScopedL2JitInflight {
    L2InflightSlot* slot       = nullptr;
    uint32_t        prev_depth = 0u;
    bool            active     = false;
    bool            used_ovf   = false;

    __forceinline ScopedL2JitInflight() noexcept {
        L2InflightSlot* s = t_l2_inflight_slot;
        if (!s) {
            s = AcquireL2InflightSlotSlow();
        }
        if (s) {
            slot = s;
            const uint32_t d = s->depth;
            prev_depth = d;
            s->depth = d + 1u;
            _ReadWriteBarrier();
            active = true;
        } else {
            if (t_l2_inflight_overflow_depth == 0u) {
                g_l2_inflight_overflow.fetch_add(1u, std::memory_order_seq_cst);
            }
            ++t_l2_inflight_overflow_depth;
            used_ovf = true;
            active = true;
        }
    }

    __forceinline void Release() noexcept {
        if (!active) return;
        active = false;
        if (!used_ovf) {
            _ReadWriteBarrier();
            slot->depth = prev_depth;
        } else {
            if (--t_l2_inflight_overflow_depth == 0u) {
                g_l2_inflight_overflow.fetch_sub(1u, std::memory_order_release);
            }
        }
    }

    __forceinline ~ScopedL2JitInflight() noexcept {
        Release();
    }

    ScopedL2JitInflight(const ScopedL2JitInflight&) = delete;
    ScopedL2JitInflight& operator=(const ScopedL2JitInflight&) = delete;
};

bool DrainL2JitInflight(uint32_t max_ms) noexcept {
    if ((t_l2_inflight_slot && t_l2_inflight_slot->depth != 0u) ||
        t_l2_inflight_overflow_depth != 0u) {
        return false;
    }
    if (!IssueProcessWriteBarrier()) {
        return false;
    }
    const ULONGLONG start_tick = GetTickCount64();
    for (uint32_t iter = 0u; ; ++iter) {
        bool any_active = (g_l2_inflight_overflow.load(std::memory_order_acquire) != 0u);
        if (!any_active) {
            for (size_t s = 0u; s < kL2InflightSlots; ++s) {
                if (g_l2_inflight_slots[s].depth != 0u) {
                    any_active = true;
                    break;
                }
            }
        }
        if (!any_active) {
            std::atomic_thread_fence(std::memory_order_acquire);
            return true;
        }
        if (iter < 64u) {
            _mm_pause();
        } else if (iter < 256u) {
            SwitchToThread();
        } else {
            if (GetTickCount64() - start_tick >= static_cast<ULONGLONG>(max_ms)) {
                return false;
            }
            Sleep(1u);
        }
    }
}

__forceinline size_t HashL2Set(uintptr_t self_ptr, uint8_t mode) noexcept {
    const uint64_t x = (static_cast<uint64_t>(self_ptr) >> 4) ^ (static_cast<uint64_t>(mode) * 0x517CC1B727220A95ULL);
    return static_cast<size_t>((x * 0x9E3779B97F4A7C15ULL) >> 50) & kL2SetMask;
}

__forceinline void MixFp64(uint64_t& h, uint64_t v) noexcept {
    h ^= v;
    h *= 0x100000001B3ULL;
}

__forceinline bool ComputeTriggerShallowFingerprint(uintptr_t self_vt,
                                                    const uint8_t* const* arr,
                                                    int32_t count,
                                                    uint64_t& out_fp) noexcept {
    if (self_vt < 0x10000ULL || !arr || count <= 0 || count > static_cast<int32_t>(L2CompileCtx::kMaxNodes)) {
        return false;
    }
    const uintptr_t stack_hi = static_cast<uintptr_t>(__readgsqword(0x08));
    const uintptr_t stack_lo = static_cast<uintptr_t>(__readgsqword(0x10));

    const uint8_t* const c0 = arr[0];
    const uintptr_t c0u = reinterpret_cast<uintptr_t>(c0);
    if (c0u < 0x10000ULL || (c0u >= stack_lo && c0u < stack_hi)) {
        return false;
    }
    const uintptr_t c0_vt = *reinterpret_cast<const uintptr_t*>(c0);
    if (c0_vt < 0x10000ULL) {
        return false;
    }
    const uint64_t c0_p1 = *reinterpret_cast<const uint64_t*>(c0 + 8u);
    const uint64_t c0_p2 = *reinterpret_cast<const uint64_t*>(c0 + 16u);

    const uint8_t* const c_last = arr[count - 1];
    const uintptr_t clu = reinterpret_cast<uintptr_t>(c_last);
    if (clu < 0x10000ULL || (clu >= stack_lo && clu < stack_hi)) {
        return false;
    }

    uint64_t h = 0xCBF29CE484222325ULL ^
                 (static_cast<uint64_t>(static_cast<uint32_t>(count)) * 0x9E3779B97F4A7C15ULL);
    MixFp64(h, static_cast<uint64_t>(self_vt));
    MixFp64(h, static_cast<uint64_t>(c0u));
    MixFp64(h, static_cast<uint64_t>(c0_vt));
    MixFp64(h, c0_p1);
    MixFp64(h, c0_p2);
    MixFp64(h, static_cast<uint64_t>(clu));
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 31;
    out_fp = (h != 0ULL) ? h : 1ULL;
    return true;
}

bool FingerprintTriggerNode(const uint8_t* c,
                            uintptr_t stack_lo,
                            uintptr_t stack_hi,
                            uint32_t depth,
                            uint32_t& budget,
                            uint64_t& h) noexcept {
    if (budget == 0u) {
        MixFp64(h, 0x5452554E43415445ULL);
        return true;
    }
    --budget;
    const uintptr_t cu = reinterpret_cast<uintptr_t>(c);
    if (cu < 0x10000ULL || (cu >= stack_lo && cu < stack_hi)) {
        return false;
    }
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(c);
    if (vt < 0x10000ULL) {
        return false;
    }
    const uint64_t p1 = *reinterpret_cast<const uint64_t*>(c + 8u);
    const uint64_t p2 = *reinterpret_cast<const uint64_t*>(c + 16u);
    MixFp64(h, static_cast<uint64_t>(cu));
    MixFp64(h, static_cast<uint64_t>(vt));
    MixFp64(h, p1);
    MixFp64(h, p2);

    if (g_addr_trigger_is_valid != 0u) {
        const uintptr_t v3  = *reinterpret_cast<const uintptr_t*>(vt + 0x18u);
        const uintptr_t v22 = *reinterpret_cast<const uintptr_t*>(vt + 0xB0u);
        if (v3 == g_addr_trigger_is_valid && v22 != 0u) {
            if (v22 == g_addr_and_trig_eval || v22 == g_addr_nor_trig_eval || v22 == g_addr_or_trig_eval) {
                const uint32_t flags24 = *reinterpret_cast<const uint32_t*>(c + 0x24u);
                MixFp64(h, static_cast<uint64_t>(flags24));
                if (depth < L2CompileCtx::kMaxDepth && (flags24 & 0x800u) == 0u) {
                    const int32_t sub_cnt = *reinterpret_cast<const int32_t*>(c + 0x14u);
                    const auto* const* sub_arr = *reinterpret_cast<const uint8_t* const* const*>(c + 0x08u);
                    MixFp64(h, static_cast<uint64_t>(static_cast<uint32_t>(sub_cnt)));
                    MixFp64(h, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(sub_arr)));
                    if (sub_cnt < 0) {
                        return false;
                    }
                    if (sub_cnt > 0 && sub_cnt <= static_cast<int32_t>(L2CompileCtx::kMaxNodes)) {
                        if (reinterpret_cast<uintptr_t>(sub_arr) < 0x10000ULL) {
                            return false;
                        }
                        for (int32_t i = 0; i < sub_cnt; ++i) {
                            if (!FingerprintTriggerNode(sub_arr[i], stack_lo, stack_hi, depth + 1u, budget, h)) {
                                return false;
                            }
                        }
                    }
                }
            } else if (v22 == g_addr_scripted_trig_eval) {
                const uint8_t expected = *reinterpret_cast<const uint8_t*>(c + 0x58u);
                const uint8_t* const inner = *reinterpret_cast<const uint8_t* const*>(c + 0x60u);
                MixFp64(h, static_cast<uint64_t>(expected));
                MixFp64(h, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(inner)));
                if (depth < L2CompileCtx::kMaxDepth &&
                    reinterpret_cast<uintptr_t>(inner) >= 0x10000ULL &&
                    !(reinterpret_cast<uintptr_t>(inner) >= stack_lo &&
                      reinterpret_cast<uintptr_t>(inner) < stack_hi)) {
                    const uint32_t inner_flags24 = *reinterpret_cast<const uint32_t*>(inner + 0x24u);
                    MixFp64(h, static_cast<uint64_t>(inner_flags24));
                    if (!FingerprintTriggerNode(inner, stack_lo, stack_hi, depth + 1u, budget, h)) {
                        return false;
                    }
                }
            } else if (v22 == g_addr_is_major_eval) {
                MixFp64(h, static_cast<uint64_t>(*reinterpret_cast<const uint8_t*>(c + 0x58u)));
            } else if (v22 == g_addr_has_gov_eval) {
                const uint8_t* const ideo = *reinterpret_cast<const uint8_t* const*>(c + 0x58u);
                MixFp64(h, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ideo)));
                if (reinterpret_cast<uintptr_t>(ideo) >= 0x10000ULL) {
                    MixFp64(h, static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(ideo + 0x08u)));
                }
            } else if (v22 == g_addr_has_tech_eval) {
                const uint8_t* const tech = *reinterpret_cast<const uint8_t* const*>(c + 0x68u);
                MixFp64(h, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tech)));
                if (reinterpret_cast<uintptr_t>(tech) >= 0x10000ULL) {
                    MixFp64(h, static_cast<uint64_t>(*reinterpret_cast<const uint8_t*>(tech + 0x40u)));
                    if (g_off_tech_id != 0u) {
                        MixFp64(h, static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(tech + g_off_tech_id)));
                    }
                }
            } else if (v22 == g_addr_is_neighbor_eval || v22 == g_addr_has_war_with_eval ||
                       v22 == g_addr_orig_tag_eval || v22 == g_addr_tag_eval) {
                const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
                if (HasStaticTagTargetLayout170(v23)) {
                    MixFp64(h, static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(c + 0x170u)));
                    MixFp64(h, *reinterpret_cast<const uint64_t*>(c + 0x178u));
                }
            } else if (v22 == g_addr_has_idea_eval) {
                uint64_t tok0 = 0ULL;
                std::memcpy(&tok0, c + 0xA0u, sizeof(tok0));
                const uint8_t* const idea = *reinterpret_cast<const uint8_t* const*>(c + 0xC8u);
                MixFp64(h, static_cast<uint64_t>(*reinterpret_cast<const uint8_t*>(c + 0x198u)));
                MixFp64(h, tok0);
                MixFp64(h, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(idea)));
                if (reinterpret_cast<uintptr_t>(idea) >= 0x10000ULL) {
                    MixFp64(h, static_cast<uint64_t>(idea[0x38u]));
                }
            }
        }
    }
    return true;
}

__forceinline bool ComputeTriggerChildFingerprint(const uint8_t* const* arr,
                                                  int32_t count,
                                                  uint64_t& out_fp) noexcept {
    if (!arr || count <= 0 || count > static_cast<int32_t>(L2CompileCtx::kMaxNodes)) {
        return false;
    }
    const uintptr_t stack_hi = static_cast<uintptr_t>(__readgsqword(0x08));
    const uintptr_t stack_lo = static_cast<uintptr_t>(__readgsqword(0x10));
    uint64_t h = 0xCBF29CE484222325ULL ^
                 (static_cast<uint64_t>(static_cast<uint32_t>(count)) * 0x9E3779B97F4A7C15ULL);
    uint32_t budget = 128u;
    for (int32_t i = 0; i < count; ++i) {
        if (!FingerprintTriggerNode(arr[i], stack_lo, stack_hi, 0u, budget, h)) {
            return false;
        }
    }
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 31;
    out_fp = (h != 0ULL) ? h : 1ULL;
    return true;
}

uint8_t EvalBoolTriggerHoisted(const uint8_t* const* arr, int32_t count, uint8_t mode, void* scope) noexcept {
    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* const ch = arr[i];
        const auto* const vt = *reinterpret_cast<const uintptr_t* const*>(ch);
        const uint8_t ev = reinterpret_cast<FnBoolTrigEval>(vt[3])(const_cast<uint8_t*>(ch), scope);
        if (mode == 0u) {
            if (!ev && !reinterpret_cast<FnTrigOpt>(vt[2])(const_cast<uint8_t*>(ch))) return 0u;
        } else if (mode == 1u) {
            if (ev && !reinterpret_cast<FnTrigOpt>(vt[2])(const_cast<uint8_t*>(ch))) return 0u;
        } else {
            if (ev && !reinterpret_cast<FnTrigOpt>(vt[2])(const_cast<uint8_t*>(ch))) return 1u;
        }
    }
    return (mode == 2u) ? 0u : 1u;
}

__declspec(noinline)
uint8_t EvalBoolTriggerL2Cold(void* self,
                              void* scope,
                              uint8_t mode,
                              FnBoolTrigEval orig_fn,
                              size_t set_idx,
                              uintptr_t arr,
                              int32_t count,
                              uint32_t cur_epoch,
                              uint64_t cur_fp) {
    const uintptr_t sp = reinterpret_cast<uintptr_t>(self);
    L2HotFilterMG2& hf = g_l2_hot_filter[set_idx];
    const uint16_t hits = hf.RecordAndCheck(sp, kL2HotThreshold);
    if (hits >= kL2HotThreshold) {
        const uint32_t em = (cur_epoch << 2) | (static_cast<uint32_t>(mode) & 3u);
        FnBoolTrigEval compiled_fn = nullptr;

        SRWLOCK& stripe_lock = g_l2_stripe_locks[set_idx & kL2StripeMask].lock;
        AcquireSRWLockExclusive(&stripe_lock);
        const uint32_t lock_epoch = g_session_epoch.load(std::memory_order_acquire);
        if (lock_epoch == cur_epoch && g_l2_quiescing.load(std::memory_order_acquire) == 0u) {
            L2JitSet& set = g_l2_table[set_idx];
            int empty_way     = -1;
            int stale_aba_way = -1;
            int sentinel_way  = -1;
            int found_way     = -1;
            for (int w = 0; w < static_cast<int>(kL2Ways); ++w) {
                L2JitEntry& way = set.ways[w];
                const uintptr_t cp     = way.code_ptr.load(std::memory_order_relaxed);
                const uint32_t  w_em   = std::atomic_ref<uint32_t>(way.epoch_and_mode).load(std::memory_order_relaxed);
                const uintptr_t w_self = std::atomic_ref<uintptr_t>(way.self_ptr).load(std::memory_order_relaxed);
                const uintptr_t w_arr  = std::atomic_ref<uintptr_t>(way.arr_ptr).load(std::memory_order_relaxed);
                const uint32_t  w_cnt  = std::atomic_ref<uint32_t>(way.count).load(std::memory_order_relaxed);
                const uint64_t  w_fp   = std::atomic_ref<uint64_t>(way.child_fp).load(std::memory_order_relaxed);
                if (cp == 0u) {
                    if (empty_way < 0) empty_way = w;
                } else if (w_em != em && (w_em >> 2) != cur_epoch) {
                    if (empty_way < 0) empty_way = w;
                } else if (w_self == sp && w_arr == arr &&
                           w_cnt == static_cast<uint32_t>(count) &&
                           w_em == em) {
                    if (w_fp == cur_fp) {
                        found_way = w;
                        break;
                    }
                    // Address recycled with different children (ABA): reclaim this stale slot.
                    if (stale_aba_way < 0) stale_aba_way = w;
                } else if (cp == 1u && sentinel_way < 0) {
                    sentinel_way = w;
                }
            }

            if (found_way >= 0) {
                const uintptr_t cp = set.ways[found_way].code_ptr.load(std::memory_order_relaxed);
                if (cp > 1u) compiled_fn = reinterpret_cast<FnBoolTrigEval>(cp);
            } else {
                const int target_way = (stale_aba_way >= 0) ? stale_aba_way
                                     : ((empty_way >= 0) ? empty_way : sentinel_way);
                if (target_way >= 0) {
                    uint32_t inlined   = 0u;
                    uint32_t reordered = 0u;
                    uint64_t deep_fp_before = 0u;
                    const auto* const arr_p = reinterpret_cast<const uint8_t* const*>(arr);
                    if (ComputeTriggerChildFingerprint(arr_p, count, deep_fp_before)) {
                        compiled_fn = CompileBoolTriggerL2(
                            reinterpret_cast<const uint8_t*>(self), mode, inlined, nullptr, 0u, &reordered);
                        if (compiled_fn) {
                            const uintptr_t cur_vt = *reinterpret_cast<const uintptr_t*>(self);
                            uint64_t verify_shallow = 0u;
                            uint64_t deep_fp_after  = 0u;
                            const bool fp_stable =
                                ComputeTriggerShallowFingerprint(cur_vt, arr_p, count, verify_shallow) &&
                                (verify_shallow == cur_fp) &&
                                ComputeTriggerChildFingerprint(arr_p, count, deep_fp_after) &&
                                (deep_fp_after == deep_fp_before);
                            if (!fp_stable) {
                                compiled_fn = nullptr;
                            }
                        }
                    }
                    if (compiled_fn || empty_way >= 0 || stale_aba_way >= 0) {
                        L2JitEntry& slot = set.ways[target_way];
                        slot.seq.fetch_add(1u, std::memory_order_acq_rel);
                        slot.code_ptr.store(0u, std::memory_order_release);
                        std::atomic_ref<uintptr_t>(slot.self_ptr).store(sp, std::memory_order_relaxed);
                        std::atomic_ref<uintptr_t>(slot.arr_ptr).store(arr, std::memory_order_relaxed);
                        std::atomic_ref<uint32_t>(slot.count).store(static_cast<uint32_t>(count), std::memory_order_relaxed);
                        std::atomic_ref<uint64_t>(slot.child_fp).store(cur_fp, std::memory_order_relaxed);
                        std::atomic_ref<uint32_t>(slot.epoch_and_mode).store(em, std::memory_order_relaxed);
                        if (compiled_fn) {
                            slot.code_ptr.store(reinterpret_cast<uintptr_t>(compiled_fn), std::memory_order_release);
                            g_stat_l2_jit_compiled.fetch_add(1u, std::memory_order_relaxed);
                            if (inlined > 0u) {
                                g_stat_l2_jit_leaves_inlined.fetch_add(inlined, std::memory_order_relaxed);
                            }
                            if (reordered > 0u) {
                                g_stat_l2_jit_reordered.fetch_add(reordered, std::memory_order_relaxed);
                            }
                        } else {
                            slot.code_ptr.store(1u, std::memory_order_release);
                        }
                        slot.seq.fetch_add(1u, std::memory_order_release);
                    }
                }
            }
        }
        ReleaseSRWLockExclusive(&stripe_lock);

        if (compiled_fn) {
            ScopedL2JitInflight cold_inflight;
            if (g_l2_quiescing.load(std::memory_order_acquire) == 0u &&
                g_session_epoch.load(std::memory_order_acquire) == cur_epoch) {
                IncL2JitHits256();
                return compiled_fn(self, scope);
            }
        }
    }

    if (orig_fn) return orig_fn(self, scope);
    return EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
}

using eng::algo::FlagHashEntry;
using eng::algo::FlagContainerSlot;
using FlagContainerTlsCache = eng::algo::FlagContainerTlsCache<16u>;
using eng::algo::FlagLinearScan;
using eng::algo::RebuildFlagSlot;
using eng::algo::ProbeFlagSlot;

struct FlagSlotContentGuard {
    uint32_t id_first = 0u;
    uint32_t id_mid   = 0u;
    uint32_t id_last  = 0u;
};

thread_local FlagContainerTlsCache t_flag_cache{};
thread_local FlagSlotContentGuard  t_flag_guards[FlagContainerTlsCache::kNumSlots]{};

__forceinline uint32_t ReadFlagEntryIdAt(const uint8_t* data, int32_t idx) noexcept {
    return *reinterpret_cast<const uint32_t*>(data + static_cast<size_t>(idx) * 0x30u + 0x08u);
}

__declspec(noinline)
const uint8_t* RebuildAndProbeFlagSlotCold(FlagContainerTlsCache& cache,
                                           uintptr_t cptr,
                                           const uint8_t* data,
                                           int32_t count,
                                           uint64_t epoch,
                                           uint32_t flag_id) noexcept {
    const uint64_t lm = ++cache.local_misses;
    if ((lm & 63u) == 1u) {
        g_stat_flag_kswi_misses.fetch_add((lm == 1u) ? 1u : 64u, std::memory_order_relaxed);
    }
    const uint32_t victim = cache.next_victim++ & (FlagContainerTlsCache::kNumSlots - 1u);
    try {
        if (!RebuildFlagSlot(cache.slots[victim], cptr, data, count, epoch)) {
            return FlagLinearScan(data, count, flag_id);
        }
    } catch (...) {
        cache.slots[victim].container_ptr = 0u;
        cache.slots[victim].epoch         = 0u;
        return FlagLinearScan(data, count, flag_id);
    }
    // C-BUG-8: Verify no concurrent flag mutation overlapped the snapshot/rebuild before committing slot.
    t_flag_guards[victim].id_first = ReadFlagEntryIdAt(data, 0);
    t_flag_guards[victim].id_mid   = ReadFlagEntryIdAt(data, count >> 1);
    t_flag_guards[victim].id_last  = ReadFlagEntryIdAt(data, count - 1);
    if (g_flag_writers.load(std::memory_order_acquire) != 0u ||
        g_flag_epoch.load(std::memory_order_acquire) != epoch) {
        cache.slots[victim].container_ptr = 0u;
        cache.slots[victim].epoch         = 0u;
        return FlagLinearScan(data, count, flag_id);
    }
    const uint8_t* const res = ProbeFlagSlot(cache.slots[victim], data, count, flag_id);
    if (g_flag_writers.load(std::memory_order_acquire) != 0u ||
        g_flag_epoch.load(std::memory_order_acquire) != epoch) {
        cache.slots[victim].container_ptr = 0u;
        cache.slots[victim].epoch         = 0u;
        return FlagLinearScan(data, count, flag_id);
    }
    return res;
}

const uint8_t* __fastcall DetourFlagContainerFind(const uint8_t* container, uint32_t flag_id) noexcept {
    if (!container) return nullptr;
    // C-BUG-8: Snapshot writers & epoch BEFORE reading container's count/data.
    const uint32_t writers1 = g_flag_writers.load(std::memory_order_acquire);
    const uint64_t epoch    = g_flag_epoch.load(std::memory_order_acquire);
    const int32_t  count    = *reinterpret_cast<const int32_t*>(container + 0x14);
    if (count <= 0) return nullptr;
    const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(container + 0x08);
    if (!data) return nullptr;

    if (count < 16 || !g_flag_mutators_hooked || count > 16384 || writers1 != 0u) {
        return FlagLinearScan(data, count, flag_id);
    }

    const uintptr_t cptr = reinterpret_cast<uintptr_t>(container);
    FlagContainerTlsCache& cache = t_flag_cache;

    for (uint32_t i = 0u; i < FlagContainerTlsCache::kNumSlots; ++i) {
        const FlagContainerSlot& sl = cache.slots[i];
        if (sl.container_ptr == cptr && sl.data_ptr == data && sl.count == count && sl.epoch == epoch) {
            const FlagSlotContentGuard& g = t_flag_guards[i];
            if (g.id_first == ReadFlagEntryIdAt(data, 0) &&
                g.id_mid   == ReadFlagEntryIdAt(data, count >> 1) &&
                g.id_last  == ReadFlagEntryIdAt(data, count - 1)) {
                const uint8_t* const res = ProbeFlagSlot(sl, data, count, flag_id);
                if (g_flag_writers.load(std::memory_order_acquire) == 0u &&
                    g_flag_epoch.load(std::memory_order_acquire) == epoch) {
                    const uint64_t lh = ++cache.local_hits;
                    if ((lh & 63u) == 1u) {
                        g_stat_flag_kswi_hits.fetch_add((lh == 1u) ? 1u : 64u, std::memory_order_relaxed);
                    }
                    return res;
                }
                return FlagLinearScan(data, count, flag_id);
            }
            cache.slots[i].container_ptr = 0u;
            cache.slots[i].epoch         = 0u;
            break;
        }
    }

    return RebuildAndProbeFlagSlotCold(cache, cptr, data, count, epoch, flag_id);
}

void* __fastcall DetourFlagContainerAdd(uint8_t* container, uint32_t flag_id) noexcept {
    g_flag_writers.fetch_add(1u, std::memory_order_acq_rel);
    const void* old_data = container ? *reinterpret_cast<const void* const*>(container + 0x08) : nullptr;
    const int32_t old_cnt = container ? *reinterpret_cast<const int32_t*>(container + 0x14) : 0;
    void* const res = g_orig_flag_add(container, flag_id);
    if (container) {
        const void* new_data = *reinterpret_cast<const void* const*>(container + 0x08);
        const int32_t new_cnt = *reinterpret_cast<const int32_t*>(container + 0x14);
        if (new_data != old_data || new_cnt != old_cnt) {
            g_flag_epoch.fetch_add(1u, std::memory_order_acq_rel);
        }
    }
    g_flag_writers.fetch_sub(1u, std::memory_order_release);
    return res;
}

void __fastcall DetourFlagContainerRem(uint8_t* arr, int32_t idx) noexcept {
    g_flag_writers.fetch_add(1u, std::memory_order_acq_rel);
    g_orig_flag_rem(arr, idx);
    g_flag_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_flag_writers.fetch_sub(1u, std::memory_order_release);
}

struct IdeaClassEntry {
    uintptr_t   trig_ptr    = 0u;
    const void* idea_db     = nullptr;
    const void* static_idea = nullptr;
    uint64_t    tok0        = 0u;
    uint32_t    epoch       = 0u;
    uint8_t     kind        = 0u;
    int8_t      flag_198    = 0;
    uint8_t     pad_[2]{};
};

struct IdeaClassTlsCache {
    static constexpr size_t kSlots = 2048u;
    static constexpr size_t kMask  = kSlots - 1u;
    IdeaClassEntry entries[kSlots]{};
    uint64_t       local_hits = 0u;
};

thread_local IdeaClassTlsCache t_idea_cache{};

uint8_t __fastcall DetourHasIdeaTriggerEval(const uint8_t* self, void* scope) noexcept {
    if (!self || !scope || !g_gamestate_slot || !g_fn_idea_is_char_token || t_meta_eval_depth != 0u) {
        if (t_meta_eval_depth != 0u) {
            IncMetaScopeBypasses();
        }
        return g_orig_has_idea_trig(self, scope);
    }
    const uint8_t* const gs = *g_gamestate_slot;
    if (!gs) return g_orig_has_idea_trig(self, scope);
    const void* const idea_db = *reinterpret_cast<const void* const*>(gs + 0x6A8);
    if (!idea_db) return g_orig_has_idea_trig(self, scope);

    const uintptr_t tp    = reinterpret_cast<uintptr_t>(self);
    const uint32_t  epoch = g_session_epoch.load(std::memory_order_acquire);
    const size_t    idx   = static_cast<size_t>(((tp >> 4) * 0x9E3779B97F4A7C15ULL) >> 53) & IdeaClassTlsCache::kMask;
    IdeaClassEntry& slot  = t_idea_cache.entries[idx];

    uint64_t cur_tok0 = 0ULL;
    std::memcpy(&cur_tok0, self + 0xA0, sizeof(cur_tok0));
    const int8_t cur_f198 = *reinterpret_cast<const int8_t*>(self + 0x198);
    const void* const cur_p = *reinterpret_cast<const void* const*>(self + 0xC8);

    uint8_t kind = 0u;
    const void* idea_ptr = nullptr;
    if (slot.trig_ptr == tp && slot.idea_db == idea_db && slot.epoch == epoch &&
        slot.tok0 == cur_tok0 && slot.flag_198 == cur_f198 && slot.static_idea == cur_p &&
        (slot.kind != 1u || (cur_f198 == 1 && cur_p != nullptr))) {
        kind     = slot.kind;
        idea_ptr = (kind == 1u) ? slot.static_idea : nullptr;
    } else {
        const uint8_t is_char = g_fn_idea_is_char_token(idea_db, self + 0xA0);
        if (is_char == 0u && cur_f198 == 1) {
            const auto* const p = reinterpret_cast<const uint8_t*>(cur_p);
            if (reinterpret_cast<uintptr_t>(p) >= 0x10000ULL && p[0x38] != 0u) {
                kind     = 1u;
                idea_ptr = p;
            } else {
                kind = 2u;
            }
        } else {
            kind = 2u;
        }
        if (!IsPointerOnCurrentStack(tp)) {
            slot.trig_ptr    = tp;
            slot.idea_db     = idea_db;
            slot.static_idea = cur_p;
            slot.tok0        = cur_tok0;
            slot.epoch       = epoch;
            slot.kind        = kind;
            slot.flag_198    = cur_f198;
        }
    }

    if (kind != 1u || !idea_ptr) {
        return g_orig_has_idea_trig(self, scope);
    }

    const int32_t raw_tag = *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(scope) + 0x08);
    const uint8_t* const country = InlineResolveCountry(gs, raw_tag);
    if (!country) {
        return g_orig_has_idea_trig(self, scope);
    }

    const uint64_t ih = ++t_idea_cache.local_hits;
    if ((ih & 63u) == 1u) {
        g_stat_idea_sse2_hits.fetch_add((ih == 1u) ? 1u : 64u, std::memory_order_relaxed);
    }

    const uint8_t* const politics = *reinterpret_cast<const uint8_t* const*>(country + 0xF90);
    if (!politics) return 0u;
    const int32_t count = *reinterpret_cast<const int32_t*>(politics + 0x5C);
    if (count <= 0) return 0u;
    const void* const* const arr = *reinterpret_cast<const void* const* const*>(politics + 0x50);
    return ScanPtrArraySse2U8(arr, count, idea_ptr);
}

struct TradeCoalesceTls {
    static constexpr uint32_t kCap = 64u;
    uint32_t depth    = 0u;
    bool     flushing = false;
    uint32_t count    = 0u;
    void*    pending[kCap]{};
};

thread_local TradeCoalesceTls t_trade_coal{};
thread_local uint32_t         t_in_offsite_bldg = 0u;

__declspec(noinline)
void FlushDeferredCountryTradesImpl(TradeCoalesceTls* tls) {
    if (!tls || tls->count == 0u || tls->flushing || !g_orig_update_country_trade) return;

    void* local[TradeCoalesceTls::kCap];
    const uint32_t n = tls->count;
    std::memcpy(local, tls->pending, static_cast<size_t>(n) * sizeof(void*));
    tls->count    = 0u;
    tls->flushing = true;
    IncTradeCoalesceFlushes();

    __try {
        for (uint32_t i = 0u; i < n; ++i) {
            g_orig_update_country_trade(local[i]);
        }
    } __finally {
        tls->flushing = false;
    }
}

void RunOnActionsFireGuarded(void* mgr, void* on_action, void* scope, uint8_t flag, TradeCoalesceTls* tls) {
    ++tls->depth;
    __try {
        g_orig_on_actions_fire(mgr, on_action, scope, flag);
    } __finally {
        if (--tls->depth == 0u) {
            if (!AbnormalTermination()) {
                FlushDeferredCountryTradesImpl(tls);
            } else {
                tls->count = 0u;
            }
        }
    }
}

void RunForEachScopeGuarded(void* self, void* scope, TradeCoalesceTls* tls) {
    ++tls->depth;
    __try {
        g_orig_foreach_scope_exec(self, scope);
    } __finally {
        if (--tls->depth == 0u) {
            if (!AbnormalTermination()) {
                FlushDeferredCountryTradesImpl(tls);
            } else {
                tls->count = 0u;
            }
        }
    }
}

void __fastcall DetourOnActionsFire(void* mgr, void* on_action, void* scope, uint8_t flag) {
    if (!g_trade_coalesce_active) {
        g_orig_on_actions_fire(mgr, on_action, scope, flag);
        return;
    }
    RunOnActionsFireGuarded(mgr, on_action, scope, flag, &t_trade_coal);
}

void __fastcall DetourForEachScopeEffExec(void* self, void* scope) {
    if (!g_trade_coalesce_active) {
        g_orig_foreach_scope_exec(self, scope);
        return;
    }
    RunForEachScopeGuarded(self, scope, &t_trade_coal);
}

void __fastcall DetourUpdateCountryTrade(void* country) {
    TradeCoalesceTls& tls = t_trade_coal;
    if (!country || !g_trade_coalesce_active ||
        tls.depth == 0u || t_in_offsite_bldg == 0u || tls.flushing ||
        !g_orig_update_country_trade) {
        if (tls.count > 0u) {
            FlushDeferredCountryTradesImpl(&tls);
        }
        if (g_orig_update_country_trade) {
            g_orig_update_country_trade(country);
        }
        return;
    }

    for (uint32_t i = 0u; i < tls.count; ++i) {
        if (tls.pending[i] == country) {
            IncTradeCoalesceSaved();
            return;
        }
    }

    if (tls.count >= TradeCoalesceTls::kCap) {
        FlushDeferredCountryTradesImpl(&tls);
    }
    tls.pending[tls.count++] = country;
}

}

void InstallKswiJitHooks(uintptr_t base,
                         const hoi4_sigs::ResolvedSigs& sigs,
                         uint32_t& hooks_installed,
                         uint32_t& hooks_failed) {
    g_host_lo = base;
    g_host_hi = (sigs.pe_size_of_image != 0u) ? (base + sigs.pe_size_of_image) : 0u;

    g_gamestate_slot       = sigs.rva_gamestate_ptr     ? reinterpret_cast<const uint8_t* const*>(base + sigs.rva_gamestate_ptr)     : nullptr;
    g_country_tag_mgr_slot = sigs.rva_country_tag_mgr   ? reinterpret_cast<const uint8_t* const*>(base + sigs.rva_country_tag_mgr)   : nullptr;
    g_prof_enabled_slot    = sigs.rva_prof_enabled_flag ? reinterpret_cast<const uint8_t*>(base + sigs.rva_prof_enabled_flag)        : nullptr;
    g_trig_log_slot        = sigs.rva_trig_log_flag     ? reinterpret_cast<const uint8_t*>(base + sigs.rva_trig_log_flag)            : nullptr;
    g_hoi4_tls_index_slot  = sigs.rva_hoi4_tls_index    ? reinterpret_cast<const uint32_t*>(base + sigs.rva_hoi4_tls_index)          : nullptr;

    g_off_gs_tag_to_idx     = sigs.off_gs_tag_to_idx;
    g_off_gs_countries      = sigs.off_gs_countries;
    g_off_country_tech      = sigs.off_country_tech;
    g_off_tech_id           = sigs.off_tech_id;
    g_off_ctech_entries_ptr = sigs.off_ctech_entries_ptr;
    g_off_ctech_entries_cnt = sigs.off_ctech_entries_cnt;
    g_off_entry_status      = sigs.off_entry_status;

    g_addr_trigger_is_valid   = sigs.rva_trigger_is_valid       ? (base + sigs.rva_trigger_is_valid)       : 0u;
    g_addr_trig_ret_false     = sigs.rva_trig_ret_false         ? (base + sigs.rva_trig_ret_false)         : 0u;
    g_addr_trig_req_zero      = sigs.rva_trig_req_zero          ? (base + sigs.rva_trig_req_zero)          : 0u;
    g_addr_and_trig_eval      = sigs.rva_and_trig_eval          ? (base + sigs.rva_and_trig_eval)          : 0u;
    g_addr_nor_trig_eval      = sigs.rva_nor_trig_eval          ? (base + sigs.rva_nor_trig_eval)          : 0u;
    g_addr_or_trig_eval       = sigs.rva_or_trig_eval           ? (base + sigs.rva_or_trig_eval)           : 0u;
    g_addr_scripted_trig_eval = sigs.rva_scripted_trig_eval     ? (base + sigs.rva_scripted_trig_eval)     : 0u;
    g_addr_has_tech_eval      = sigs.rva_has_tech_trig_eval     ? (base + sigs.rva_has_tech_trig_eval)     : 0u;
    g_addr_is_neighbor_eval   = sigs.rva_is_neighbor_trig_eval  ? (base + sigs.rva_is_neighbor_trig_eval)  : 0u;
    g_addr_has_war_with_eval  = sigs.rva_has_war_with_trig_eval ? (base + sigs.rva_has_war_with_trig_eval) : 0u;
    g_addr_is_major_eval      = sigs.rva_is_major_trig_eval     ? (base + sigs.rva_is_major_trig_eval)     : 0u;
    g_addr_has_gov_eval       = sigs.rva_has_gov_trig_eval      ? (base + sigs.rva_has_gov_trig_eval)      : 0u;
    g_addr_orig_tag_eval      = sigs.rva_orig_tag_trig_eval     ? (base + sigs.rva_orig_tag_trig_eval)     : 0u;
    g_addr_tag_eval           = sigs.rva_tag_trig_eval          ? (base + sigs.rva_tag_trig_eval)          : 0u;
    g_addr_has_idea_eval      = sigs.rva_has_idea_trig_eval     ? (base + sigs.rva_has_idea_trig_eval)     : 0u;
    g_fn_idea_is_char_token   = sigs.rva_idea_is_char_token     ? reinterpret_cast<FnIdeaIsCharToken>(base + sigs.rva_idea_is_char_token) : nullptr;

    ResolveAddOffsiteBuildingEffectRtti(base);

    g_flag_mutators_hooked = false;
    if (sigs.rva_flag_container_find && sigs.rva_flag_container_add && sigs.rva_flag_container_rem) {
        const bool ok_add = InstallOneHook(base, "HOI4_FlagContainerAdd",
                                           sigs.rva_flag_container_add, sigs.near_flag_container_add,
                                           reinterpret_cast<void*>(&DetourFlagContainerAdd),
                                           reinterpret_cast<void**>(&g_orig_flag_add),
                                           hooks_installed, hooks_failed);
        const bool ok_rem = InstallOneHook(base, "HOI4_FlagContainerRem",
                                           sigs.rva_flag_container_rem, sigs.near_flag_container_rem,
                                           reinterpret_cast<void*>(&DetourFlagContainerRem),
                                           reinterpret_cast<void**>(&g_orig_flag_rem),
                                           hooks_installed, hooks_failed);
        if (ok_add && ok_rem) {
            g_flag_mutators_hooked = true;
            InstallOneHook(base, "HOI4_FlagContainerFind",
                           sigs.rva_flag_container_find, sigs.near_flag_container_find,
                           reinterpret_cast<void*>(&DetourFlagContainerFind),
                           reinterpret_cast<void**>(&g_orig_flag_find),
                           hooks_installed, hooks_failed);
        }
    }

    if (sigs.rva_has_idea_trig_eval && sigs.rva_idea_is_char_token &&
        sigs.rva_tag_get_country && sigs.rva_gamestate_ptr) {
        InstallOneHook(base, "HOI4_HasIdeaTriggerEval",
                       sigs.rva_has_idea_trig_eval, sigs.near_has_idea_trig_eval,
                       reinterpret_cast<void*>(&DetourHasIdeaTriggerEval),
                       reinterpret_cast<void**>(&g_orig_has_idea_trig),
                       hooks_installed, hooks_failed);
    }

    g_trade_coalesce_active = false;
    if (sigs.rva_update_country_trade && (sigs.rva_on_actions_fire || sigs.rva_foreach_scope_eff_exec)) {
        const bool ok_trade = InstallOneHook(base, "HOI4_UpdateCountryTrade",
                                             sigs.rva_update_country_trade, sigs.near_update_country_trade,
                                             reinterpret_cast<void*>(&DetourUpdateCountryTrade),
                                             reinterpret_cast<void**>(&g_orig_update_country_trade),
                                             hooks_installed, hooks_failed);
        if (ok_trade) {
            bool any_scope = false;
            if (sigs.rva_on_actions_fire) {
                any_scope |= InstallOneHook(base, "HOI4_OnActionsFire",
                                            sigs.rva_on_actions_fire, sigs.near_on_actions_fire,
                                            reinterpret_cast<void*>(&DetourOnActionsFire),
                                            reinterpret_cast<void**>(&g_orig_on_actions_fire),
                                            hooks_installed, hooks_failed);
            }
            if (sigs.rva_foreach_scope_eff_exec) {
                any_scope |= InstallOneHook(base, "HOI4_ForEachScopeEffExec",
                                            sigs.rva_foreach_scope_eff_exec, sigs.near_foreach_scope_eff_exec,
                                            reinterpret_cast<void*>(&DetourForEachScopeEffExec),
                                            reinterpret_cast<void**>(&g_orig_foreach_scope_exec),
                                            hooks_installed, hooks_failed);
            }
            g_trade_coalesce_active = any_scope;
        }
    }

    InstallMetaEvalGuardHooks(base, sigs, hooks_installed, hooks_failed);
}

void InstallMetaEvalGuardHooks(uintptr_t base,
                               const hoi4_sigs::ResolvedSigs& sigs,
                               uint32_t& hooks_installed,
                               uint32_t& hooks_failed) {
    if (g_meta_eval_guards_installed || !base) return;
    g_meta_eval_guards_installed = true;

    if (sigs.rva_meta_trig_eval && sigs.near_meta_trig_eval >= 5u) {
        InstallOneHook(base, "HOI4_MetaTriggerEval",
                       sigs.rva_meta_trig_eval, sigs.near_meta_trig_eval,
                       reinterpret_cast<void*>(&DetourMetaTrigEval),
                       reinterpret_cast<void**>(&g_orig_meta_trig_eval),
                       hooks_installed, hooks_failed);
    }
    if (sigs.rva_meta_trig_tt1 && sigs.near_meta_trig_tt1 >= 5u) {
        InstallOneHook(base, "HOI4_MetaTriggerTt1",
                       sigs.rva_meta_trig_tt1, sigs.near_meta_trig_tt1,
                       reinterpret_cast<void*>(&DetourMetaTrigTt1),
                       reinterpret_cast<void**>(&g_orig_meta_trig_tt1),
                       hooks_installed, hooks_failed);
    }
    if (sigs.rva_meta_trig_tt2 && sigs.near_meta_trig_tt2 >= 5u) {
        InstallOneHook(base, "HOI4_MetaTriggerTt2",
                       sigs.rva_meta_trig_tt2, sigs.near_meta_trig_tt2,
                       reinterpret_cast<void*>(&DetourMetaTrigTt2),
                       reinterpret_cast<void**>(&g_orig_meta_trig_tt2),
                       hooks_installed, hooks_failed);
    }
    if (sigs.rva_meta_eff_exec && sigs.near_meta_eff_exec >= 5u) {
        InstallOneHook(base, "HOI4_MetaEffectExec",
                       sigs.rva_meta_eff_exec, sigs.near_meta_eff_exec,
                       reinterpret_cast<void*>(&DetourMetaEffExec),
                       reinterpret_cast<void**>(&g_orig_meta_eff_exec),
                       hooks_installed, hooks_failed);
    }
    if (sigs.rva_meta_eff_tt && sigs.near_meta_eff_tt >= 5u) {
        InstallOneHook(base, "HOI4_MetaEffectTt",
                       sigs.rva_meta_eff_tt, sigs.near_meta_eff_tt,
                       reinterpret_cast<void*>(&DetourMetaEffTt),
                       reinterpret_cast<void**>(&g_orig_meta_eff_tt),
                       hooks_installed, hooks_failed);
    }
}

void OnKswiJitSessionReset() {
    if (t_trade_coal.depth > 0u) {
        FlushDeferredCountryTradesImpl(&t_trade_coal);
    } else {
        t_trade_coal.count = 0u;
    }

    g_flag_epoch.fetch_add(1u, std::memory_order_acq_rel);

    g_l2_quiescing.fetch_add(1u, std::memory_order_seq_cst);
    for (size_t st = 0u; st < kL2StripeCount; ++st) {
        AcquireSRWLockExclusive(&g_l2_stripe_locks[st].lock);
    }
    const uint32_t next_epoch = (g_session_epoch.load(std::memory_order_relaxed) + 1u) & 0x3FFFFFFFu;
    g_session_epoch.store((next_epoch == 0u) ? 1u : next_epoch, std::memory_order_release);
    for (size_t s = 0u; s < kL2Sets; ++s) {
        g_l2_hot_filter[s].Reset();
        for (size_t w = 0u; w < kL2Ways; ++w) {
            L2JitEntry& slot = g_l2_table[s].ways[w];
            slot.seq.fetch_add(1u, std::memory_order_acq_rel);
            slot.code_ptr.store(0u, std::memory_order_release);
            std::atomic_ref<uintptr_t>(slot.self_ptr).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uintptr_t>(slot.arr_ptr).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(slot.count).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uint64_t>(slot.child_fp).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(slot.epoch_and_mode).store(0u, std::memory_order_relaxed);
            slot.seq.fetch_add(1u, std::memory_order_release);
        }
    }
    // C-BUG-13: Reclaim W^X code slabs once all in-flight JIT calls drain.
    if (DrainL2JitInflight(200u)) {
        g_l2_slab_pool.ReleaseAll();
    }
    for (size_t st = kL2StripeCount; st-- > 0u;) {
        ReleaseSRWLockExclusive(&g_l2_stripe_locks[st].lock);
    }
    g_l2_quiescing.fetch_sub(1u, std::memory_order_release);
}

void GetKswiJitStats(KswiJitStats& out) {
    out.l2_jit_hits            = g_stat_l2_jit_hits.load(std::memory_order_relaxed);
    out.l2_jit_compiled        = g_stat_l2_jit_compiled.load(std::memory_order_relaxed);
    out.l2_jit_leaves_inlined  = g_stat_l2_jit_leaves_inlined.load(std::memory_order_relaxed);
    out.flag_kswi_hits         = g_stat_flag_kswi_hits.load(std::memory_order_relaxed);
    out.flag_kswi_misses       = g_stat_flag_kswi_misses.load(std::memory_order_relaxed);
    out.idea_sse2_hits         = g_stat_idea_sse2_hits.load(std::memory_order_relaxed);
    out.trade_coalesce_saved   = g_stat_trade_coalesce_saved.load(std::memory_order_relaxed);
    out.trade_coalesce_flushes = g_stat_trade_coalesce_flushes.load(std::memory_order_relaxed);
    out.meta_scope_bypasses    = g_stat_meta_scope_bypasses.load(std::memory_order_relaxed);
    out.l2_jit_reordered       = g_stat_l2_jit_reordered.load(std::memory_order_relaxed);
}

bool IsInMetaEvalScope() noexcept {
    return t_meta_eval_depth != 0u;
}

void EnterMetaEvalScope() noexcept {
    ++t_meta_eval_depth;
}

void ExitMetaEvalScope() noexcept {
    if (t_meta_eval_depth > 0u) {
        --t_meta_eval_depth;
    }
}

uint8_t EvalBoolTriggerL2Jit(void* self,
                             void* scope,
                             uint8_t mode,
                             uint8_t (__fastcall* orig_fn)(void*, void*)) {
    FlushDeferredCountryTrades();

    if (!self || mode > 2u) {
        return orig_fn ? orig_fn(self, scope) : 0u;
    }

    if (t_meta_eval_depth != 0u) {
        IncMetaScopeBypasses();
        return orig_fn ? orig_fn(self, scope)
                       : EvalBoolTriggerHoisted(
                             *reinterpret_cast<const uint8_t* const* const*>(reinterpret_cast<const uint8_t*>(self) + 0x08),
                             *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(self) + 0x14),
                             mode, scope);
    }

    const auto* const s = reinterpret_cast<const uint8_t*>(self);
    const int32_t count = *reinterpret_cast<const int32_t*>(s + 0x14);
    if (count <= 0) {
        return (mode == 2u) ? 0u : 1u;
    }

    const uintptr_t sp      = reinterpret_cast<uintptr_t>(self);
    const uintptr_t self_vt = *reinterpret_cast<const uintptr_t*>(s);
    const uintptr_t arr     = *reinterpret_cast<const uintptr_t*>(s + 0x08);
    if (IsPointerOnCurrentStack(sp) ||
        (*reinterpret_cast<const uint32_t*>(s + 0x24) & 0x800u) != 0u ||
        self_vt < 0x10000ULL ||
        arr < 0x10000ULL) {
        return orig_fn ? orig_fn(self, scope)
                       : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
    }

    if ((g_prof_enabled_slot && *g_prof_enabled_slot != 0u) ||
        (g_trig_log_slot && *g_trig_log_slot != 0u)) {
        return orig_fn ? orig_fn(self, scope)
                       : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
    }

    if (g_hoi4_tls_index_slot) {
        const uint32_t tls_idx = *g_hoi4_tls_index_slot;
        const auto* const tls_base = reinterpret_cast<const uint8_t* const*>(__readgsqword(0x58))[tls_idx];
        if (!tls_base || tls_base[0x28] == 0u) {
            return orig_fn ? orig_fn(self, scope)
                           : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
        }
    }

    if (g_l2_quiescing.load(std::memory_order_relaxed) != 0u) {
        return orig_fn ? orig_fn(self, scope)
                       : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
    }

    uint64_t cur_fp = 0u;
    if (!ComputeTriggerShallowFingerprint(self_vt, reinterpret_cast<const uint8_t* const*>(arr), count, cur_fp)) {
        return orig_fn ? orig_fn(self, scope)
                       : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
    }

    const size_t    set_idx = HashL2Set(sp, mode);
    const L2JitSet& set     = g_l2_table[set_idx];

    uint32_t cur_epoch = 0u;
    bool saw_empty     = false;
    bool saw_stale_aba = false;
    {
        ScopedL2JitInflight inflight_guard;
        if (g_l2_quiescing.load(std::memory_order_acquire) != 0u) {
            inflight_guard.Release();
            return orig_fn ? orig_fn(self, scope)
                           : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
        }

        cur_epoch = g_session_epoch.load(std::memory_order_acquire);
        const uint32_t em = (cur_epoch << 2) | (static_cast<uint32_t>(mode) & 3u);

        for (size_t w = 0u; w < kL2Ways; ++w) {
            const L2JitEntry& e = set.ways[w];
            const uint32_t s0 = e.seq.load(std::memory_order_acquire);
            if ((s0 & 1u) != 0u) {
                continue;
            }
            const uintptr_t fn     = e.code_ptr.load(std::memory_order_acquire);
            const uintptr_t e_self = std::atomic_ref<uintptr_t>(const_cast<uintptr_t&>(e.self_ptr)).load(std::memory_order_relaxed);
            const uintptr_t e_arr  = std::atomic_ref<uintptr_t>(const_cast<uintptr_t&>(e.arr_ptr)).load(std::memory_order_relaxed);
            const uint32_t  e_cnt  = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(e.count)).load(std::memory_order_relaxed);
            const uint64_t  e_fp   = std::atomic_ref<uint64_t>(const_cast<uint64_t&>(e.child_fp)).load(std::memory_order_relaxed);
            const uint32_t  e_em   = std::atomic_ref<uint32_t>(const_cast<uint32_t&>(e.epoch_and_mode)).load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (e.seq.load(std::memory_order_relaxed) != s0) {
                continue;
            }
            if (fn == 0u || (e_em >> 2) != cur_epoch) {
                saw_empty = true;
                continue;
            }
            if (fn == 1u) {
                saw_empty = true;
            }
            if (e_self == sp && e_arr == arr &&
                e_cnt == static_cast<uint32_t>(count) && e_em == em) {
                if (e_fp != cur_fp) {
                    saw_stale_aba = true;
                    continue;
                }
                if (fn > 1u) {
                    thread_local uint64_t t_l2_hits = 0u;
                    const uint64_t lh = ++t_l2_hits;
                    if ((lh & 1023u) == 1u) {
                        g_stat_l2_jit_hits.fetch_add((lh == 1u) ? 1u : 1024u, std::memory_order_relaxed);
                    }
                    return reinterpret_cast<FnBoolTrigEval>(fn)(self, scope);
                }
                inflight_guard.Release();
                return orig_fn ? orig_fn(self, scope)
                               : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
            }
        }
    }

    if (saw_empty || saw_stale_aba) {
        return EvalBoolTriggerL2Cold(self, scope, mode, orig_fn, set_idx, arr, count, cur_epoch, cur_fp);
    }
    return orig_fn ? orig_fn(self, scope)
                   : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
}

void BumpFlagContainerEpoch() {
    g_flag_epoch.fetch_add(1u, std::memory_order_release);
}

void FlushDeferredCountryTrades() {
    if (t_trade_coal.count != 0u) {
        FlushDeferredCountryTradesImpl(&t_trade_coal);
    }
}

void EnterOffsiteBuildingEffectScope() noexcept {
    ++t_in_offsite_bldg;
}

void ExitOffsiteBuildingEffectScope() noexcept {
    if (t_in_offsite_bldg > 0u) {
        --t_in_offsite_bldg;
    }
}

bool IsOffsiteBuildingEffect(void* effect_ptr) {
    if (!effect_ptr || !g_add_offsite_bldg_v13) return false;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(effect_ptr);
    if (vtbl < 0x10000ULL) return false;
    if (vtbl == g_add_offsite_bldg_vtbl) return true;
    return *reinterpret_cast<const uintptr_t*>(vtbl + 13u * sizeof(uintptr_t)) == g_add_offsite_bldg_v13;
}

void ShutdownKswiJit(bool process_terminating) noexcept {
    if (process_terminating) return;

    // Permanently enter quiescing state so no new thread enters JIT code during/after unload.
    g_l2_quiescing.fetch_add(1u, std::memory_order_seq_cst);
    for (size_t st = 0u; st < kL2StripeCount; ++st) {
        AcquireSRWLockExclusive(&g_l2_stripe_locks[st].lock);
    }
    const uint32_t next_epoch = (g_session_epoch.load(std::memory_order_relaxed) + 1u) & 0x3FFFFFFFu;
    g_session_epoch.store((next_epoch == 0u) ? 1u : next_epoch, std::memory_order_release);
    for (size_t s = 0u; s < kL2Sets; ++s) {
        g_l2_hot_filter[s].Reset();
        for (size_t w = 0u; w < kL2Ways; ++w) {
            L2JitEntry& slot = g_l2_table[s].ways[w];
            slot.seq.fetch_add(1u, std::memory_order_acq_rel);
            slot.code_ptr.store(0u, std::memory_order_release);
            std::atomic_ref<uintptr_t>(slot.self_ptr).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uintptr_t>(slot.arr_ptr).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(slot.count).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uint64_t>(slot.child_fp).store(0u, std::memory_order_relaxed);
            std::atomic_ref<uint32_t>(slot.epoch_and_mode).store(0u, std::memory_order_relaxed);
            slot.seq.fetch_add(1u, std::memory_order_release);
        }
    }
    // C-BUG-10: Drain all in-flight JIT executions before unmapping RX slabs.
    if (DrainL2JitInflight(500u)) {
        g_l2_slab_pool.ReleaseAll();
    }
    for (size_t st = kL2StripeCount; st-- > 0u;) {
        ReleaseSRWLockExclusive(&g_l2_stripe_locks[st].lock);
    }
}

namespace {

std::vector<void*> g_test_trade_order;
void __fastcall MockOrigUpdateCountryTrade(void* c) noexcept {
    g_test_trade_order.push_back(c);
}

uint8_t __fastcall MockRetFalse(void*) noexcept { return 0u; }
uint8_t __fastcall MockReqZero(void*) noexcept { return 0u; }

struct MockLeaf {
    void**  vtable;
    uint8_t result;
    int*    eval_counter;
};

uint8_t __fastcall MockLeafEval(void* self, void*) noexcept {
    auto* m = reinterpret_cast<MockLeaf*>(self);
    if (m->eval_counter) ++(*m->eval_counter);
    return m->result;
}

int g_mock_v3_calls = 0;
uint8_t __fastcall MockTriggerIsValid(void*, void*) noexcept { ++g_mock_v3_calls; return 0u; }
uint8_t __fastcall MockAndRootV22(void*, void*) noexcept     { return 10u; }
uint8_t __fastcall MockNorRootV22(void*, void*) noexcept     { return 18u; }
uint8_t __fastcall MockOrRootV22(void*, void*) noexcept      { return 19u; }
uint8_t __fastcall MockNeighborV22(void*, void*) noexcept    { return 11u; }
uint8_t __fastcall MockHasWarV22(void*, void*) noexcept      { return 12u; }
uint8_t __fastcall MockOrigTagV22(void*, void*) noexcept     { return 13u; }
uint8_t __fastcall MockTagV22(void*, void*) noexcept         { return 14u; }
uint8_t __fastcall MockHasTechV22(void*, void*) noexcept     { return 15u; }
uint8_t __fastcall MockIsMajorV22(void*, void*) noexcept     { return 16u; }
uint8_t __fastcall MockHasIdeaV22(void*, void*) noexcept     { return 17u; }
uint8_t __fastcall MockIdeaNotCharToken(const void*, const void*) noexcept { return 0u; }

alignas(16) const uint8_t kMockV23AddRcx170[16] = {
    0x48u, 0x81u, 0xC1u, 0x70u, 0x01u, 0x00u, 0x00u, 0xC3u
};

}

bool RunKswiJitUnitTests() {
    {
        void* arr[20]{};
        for (int i = 0; i < 20; ++i) {
            arr[i] = reinterpret_cast<void*>(static_cast<uintptr_t>(0x100000ULL + static_cast<uintptr_t>(i) * 0x100ULL));
        }
        for (int n = 0; n <= 20; ++n) {
            if (ScanPtrArraySse2U8(arr, n, reinterpret_cast<void*>(0xDEAD0000ULL)) != 0u) return false;
            for (int k = 0; k < n; ++k) {
                if (ScanPtrArraySse2U8(arr, n, arr[k]) != 1u) return false;
            }
        }
    }

    {
        struct alignas(8) MockFlagEntry { uint8_t raw[0x30]; };
        std::vector<MockFlagEntry> entries(32);
        for (uint32_t i = 0u; i < 32u; ++i) {
            std::memset(entries[i].raw, 0, sizeof(entries[i].raw));
            const uint32_t fid = (i == 25u) ? 700u : (100u + i * 3u);
            std::memcpy(entries[i].raw + 0x08, &fid, 4u);
        }
        alignas(8) uint8_t container[0x20]{};
        const uint8_t* data_p = entries[0].raw;
        const int32_t cnt = 32;
        std::memcpy(container + 0x08, &data_p, 8u);
        std::memcpy(container + 0x14, &cnt, 4u);

        const bool prev_mut = g_flag_mutators_hooked;
        g_flag_mutators_hooked = true;

        if (DetourFlagContainerFind(container, 700u) != entries[25].raw) {
            g_flag_mutators_hooked = prev_mut;
            return false;
        }
        if (DetourFlagContainerFind(container, 999999u) != nullptr) {
            g_flag_mutators_hooked = prev_mut;
            return false;
        }
        const uint32_t new_fid = 888u;
        std::memcpy(entries[25].raw + 0x08, &new_fid, 4u);
        BumpFlagContainerEpoch();
        if (DetourFlagContainerFind(container, 700u) != nullptr ||
            DetourFlagContainerFind(container, 888u) != entries[25].raw) {
            g_flag_mutators_hooked = prev_mut;
            return false;
        }
        g_flag_mutators_hooked = prev_mut;
    }

    {
        const auto prev_orig = g_orig_update_country_trade;
        const bool prev_act  = g_trade_coalesce_active;
        g_orig_update_country_trade = &MockOrigUpdateCountryTrade;
        g_trade_coalesce_active     = true;
        g_test_trade_order.clear();

        void* cA = reinterpret_cast<void*>(0x11110000ULL);
        void* cB = reinterpret_cast<void*>(0x22220000ULL);
        void* cC = reinterpret_cast<void*>(0x33330000ULL);
        void* cD = reinterpret_cast<void*>(0x44440000ULL);

        ++t_trade_coal.depth;
        DetourUpdateCountryTrade(cD);
        bool scope_ok = (g_test_trade_order.size() == 1u && g_test_trade_order[0] == cD);
        g_test_trade_order.clear();

        {
            ScopedOffsiteBuildingEffect offsite_scope(true);
            DetourUpdateCountryTrade(cA);
            DetourUpdateCountryTrade(cB);
            DetourUpdateCountryTrade(cA);
            DetourUpdateCountryTrade(cC);
            DetourUpdateCountryTrade(cB);
            scope_ok = scope_ok && g_test_trade_order.empty();
        }
        DetourUpdateCountryTrade(cD);
        --t_trade_coal.depth;
        FlushDeferredCountryTrades();

        g_orig_update_country_trade = prev_orig;
        g_trade_coalesce_active     = prev_act;

        if (!scope_ok ||
            g_test_trade_order.size() != 4u ||
            g_test_trade_order[0] != cA ||
            g_test_trade_order[1] != cB ||
            g_test_trade_order[2] != cC ||
            g_test_trade_order[3] != cD) {
            return false;
        }
    }

    {
        void* leaf_vt[24]{};
        leaf_vt[2]  = reinterpret_cast<void*>(&MockRetFalse);
        leaf_vt[3]  = reinterpret_cast<void*>(&MockLeafEval);
        leaf_vt[14] = reinterpret_cast<void*>(&MockReqZero);
        leaf_vt[22] = reinterpret_cast<void*>(&MockLeafEval);

        int eval_cnt_0 = 0;
        int eval_cnt_1 = 0;
        auto* leaf0 = new MockLeaf{leaf_vt, 0u, &eval_cnt_0};
        auto* leaf1 = new MockLeaf{leaf_vt, 1u, &eval_cnt_1};
        auto* children = new void*[2]{leaf0, leaf1};

        auto* root = new uint8_t[0x40]{};
        void* root_vt[24]{};
        root_vt[2]  = reinterpret_cast<void*>(&MockRetFalse);
        root_vt[3]  = reinterpret_cast<void*>(&MockLeafEval);
        root_vt[14] = reinterpret_cast<void*>(&MockReqZero);
        root_vt[22] = reinterpret_cast<void*>(&MockLeafEval);
        *reinterpret_cast<void***>(root + 0x00) = root_vt;
        *reinterpret_cast<void***>(root + 0x08) = children;
        *reinterpret_cast<int32_t*>(root + 0x14) = 2;

        const uintptr_t prev_lo = g_host_lo;
        const uintptr_t prev_hi = g_host_hi;
        g_host_lo = 0u;
        g_host_hi = 0u;

        uint8_t and_res = 1u;
        for (int iter = 0; iter < 12; ++iter) {
            eval_cnt_0 = 0;
            eval_cnt_1 = 0;
            and_res = EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr);
            if (and_res != 0u || eval_cnt_0 != 1 || eval_cnt_1 != 0) {
                g_host_lo = prev_lo;
                g_host_hi = prev_hi;
                delete[] root; delete[] children; delete leaf0; delete leaf1;
                return false;
            }
        }
        leaf0->result = 1u;
        eval_cnt_0 = 0;
        eval_cnt_1 = 0;
        const uint8_t and_true = EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr);
        const uint8_t or_true  = EvalBoolTriggerL2Jit(root, nullptr, 2u, nullptr);
        const uint8_t nor_false = EvalBoolTriggerL2Jit(root, nullptr, 1u, nullptr);

        // Verify W^X RX protection on allocated slab
        const bool wx_ok = g_l2_slab_pool.VerifyCurrentSlabRxProtection();

        OnKswiJitSessionReset();
        g_host_lo = prev_lo;
        g_host_hi = prev_hi;
        delete[] root;
        delete[] children;
        delete leaf0;
        delete leaf1;

        if (and_true != 1u || or_true != 1u || nor_false != 0u || !wx_ok) {
            return false;
        }
    }

    {
        const uintptr_t prev_lo = g_host_lo;
        const uintptr_t prev_hi = g_host_hi;
        const auto prev_gs      = g_gamestate_slot;
        const auto prev_mgr     = g_country_tag_mgr_slot;
        const auto prev_v3      = g_addr_trigger_is_valid;
        const auto prev_and     = g_addr_and_trig_eval;
        const auto prev_nbr     = g_addr_is_neighbor_eval;
        const auto prev_war     = g_addr_has_war_with_eval;
        const auto prev_orig    = g_addr_orig_tag_eval;
        const auto prev_tag     = g_addr_tag_eval;
        const auto prev_tech    = g_addr_has_tech_eval;
        const uint32_t prev_off_tag     = g_off_gs_tag_to_idx;
        const uint32_t prev_off_ctry    = g_off_gs_countries;
        const uint32_t prev_off_ctech   = g_off_country_tech;
        const uint32_t prev_off_tid     = g_off_tech_id;
        const uint32_t prev_off_eptr    = g_off_ctech_entries_ptr;
        const uint32_t prev_off_ecnt    = g_off_ctech_entries_cnt;
        const uint32_t prev_off_estat   = g_off_entry_status;

        g_off_gs_tag_to_idx     = 0x340u;
        g_off_gs_countries      = 0x310u;
        g_off_country_tech      = 0xF60u;
        g_off_tech_id           = 0x38u;
        g_off_ctech_entries_ptr = 0x88u;
        g_off_ctech_entries_cnt = 0x94u;
        g_off_entry_status      = 0x170u;

        g_host_lo                = 0u;
        g_host_hi                = 0u;
        g_addr_trigger_is_valid  = reinterpret_cast<uintptr_t>(&MockTriggerIsValid);
        g_addr_and_trig_eval     = reinterpret_cast<uintptr_t>(&MockAndRootV22);
        g_addr_is_neighbor_eval  = reinterpret_cast<uintptr_t>(&MockNeighborV22);
        g_addr_has_war_with_eval = reinterpret_cast<uintptr_t>(&MockHasWarV22);
        g_addr_orig_tag_eval     = reinterpret_cast<uintptr_t>(&MockOrigTagV22);
        g_addr_tag_eval          = reinterpret_cast<uintptr_t>(&MockTagV22);
        g_addr_has_tech_eval     = reinterpret_cast<uintptr_t>(&MockHasTechV22);

        uint32_t mgr_tags[8]{ 0u, 1u, 2u, 5u, 6u, 0u, 0u, 0u };
        auto* fake_mgr = new uint8_t[0x60]{};
        *reinterpret_cast<uint32_t**>(fake_mgr + 0x30) = mgr_tags;
        *reinterpret_cast<int32_t*>(fake_mgr + 0x3C)   = 8;
        const uint8_t* mgr_ptr = fake_mgr;
        g_country_tag_mgr_slot = &mgr_ptr;

        auto* war_obj   = new uint8_t[0x60]{};
        war_obj[0x49]   = 0u;
        auto* war_rel   = new uint8_t[0x300]{};
        *reinterpret_cast<uint8_t**>(war_rel + 0x2E8) = war_obj;
        uint8_t* rel_arr[4]{ nullptr, nullptr, war_rel, nullptr };
        auto* diplo_mgr = new uint8_t[0x20]{};
        *reinterpret_cast<uint8_t***>(diplo_mgr + 0x08) = rel_arr;
        *reinterpret_cast<int32_t*>(diplo_mgr + 0x14)   = 4;

        uint8_t nbr_bytes[4]{ 0u, 0u, 1u, 0u };

        auto* tech_def   = new uint8_t[0x50]{};
        *reinterpret_cast<int32_t*>(tech_def + g_off_tech_id) = 1;
        tech_def[0x40]   = 1u;
        auto* tech_entry = new uint8_t[0x180]{};
        *reinterpret_cast<int32_t*>(tech_entry + g_off_entry_status) = 4;
        uint8_t* tech_entries[4]{ tech_entry, nullptr, nullptr, nullptr };
        auto* tech_mgr   = new uint8_t[0xA0]{};
        *reinterpret_cast<uint8_t***>(tech_mgr + g_off_ctech_entries_ptr) = tech_entries;
        *reinterpret_cast<int32_t*>(tech_mgr + g_off_ctech_entries_cnt)   = 4;

        auto* ctry_src   = new uint8_t[0x1500]{};
        auto* ctry_tgt_a = new uint8_t[0x1500]{};
        auto* ctry_tgt_b = new uint8_t[0x1500]{};
        *reinterpret_cast<int32_t*>(ctry_src + 0x08)    = 1;
        *reinterpret_cast<int32_t*>(ctry_src + 0x484)   = 1;
        *reinterpret_cast<uint8_t**>(ctry_src + g_off_country_tech) = tech_mgr;
        *reinterpret_cast<uint8_t**>(ctry_src + 0xF88)  = diplo_mgr;
        *reinterpret_cast<uint8_t**>(ctry_src + 0x1070) = nbr_bytes;
        *reinterpret_cast<int32_t*>(ctry_src + 0x107C)  = 4;

        *reinterpret_cast<int32_t*>(ctry_tgt_a + 0x08)  = 5;
        *reinterpret_cast<int32_t*>(ctry_tgt_a + 0x484) = 1;
        *reinterpret_cast<int32_t*>(ctry_tgt_b + 0x08)  = 6;
        *reinterpret_cast<int32_t*>(ctry_tgt_b + 0x484) = 1;

        uint8_t* countries[4]{ nullptr, ctry_src, ctry_tgt_a, ctry_tgt_b };
        int32_t  tag_to_idx[8]{ 0, 1, 0, 0, 0, 2, 3, 0 };
        auto* fake_gs = new uint8_t[0x400]{};
        *reinterpret_cast<uint8_t***>(fake_gs + g_off_gs_countries)        = countries;
        *reinterpret_cast<int32_t*>(fake_gs + g_off_gs_countries + 0x0Cu)  = 4;
        *reinterpret_cast<int32_t**>(fake_gs + g_off_gs_tag_to_idx)        = tag_to_idx;
        *reinterpret_cast<int32_t*>(fake_gs + g_off_gs_tag_to_idx + 0x0Cu) = 8;
        const uint8_t* gs_ptr = fake_gs;
        g_gamestate_slot = &gs_ptr;

        auto make_tag_leaf = [&](void* v22_fn, void* vt_out[24]) -> uint8_t* {
            vt_out[2]  = reinterpret_cast<void*>(&MockRetFalse);
            vt_out[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
            vt_out[14] = reinterpret_cast<void*>(&MockReqZero);
            vt_out[22] = v22_fn;
            vt_out[23] = const_cast<uint8_t*>(kMockV23AddRcx170);
            auto* lf = new uint8_t[0x190]{};
            *reinterpret_cast<void***>(lf)           = vt_out;
            *reinterpret_cast<int32_t*>(lf + 0x170)  = 3;
            *reinterpret_cast<uint64_t*>(lf + 0x178) = 0ULL;
            return lf;
        };

        void* vt_nbr[24]{};  uint8_t* lf_nbr  = make_tag_leaf(reinterpret_cast<void*>(&MockNeighborV22), vt_nbr);
        void* vt_war[24]{};  uint8_t* lf_war  = make_tag_leaf(reinterpret_cast<void*>(&MockHasWarV22), vt_war);
        void* vt_orig[24]{}; uint8_t* lf_orig = make_tag_leaf(reinterpret_cast<void*>(&MockOrigTagV22), vt_orig);
        void* vt_tag[24]{};  uint8_t* lf_tag  = make_tag_leaf(reinterpret_cast<void*>(&MockTagV22), vt_tag);

        void* vt_tech[24]{};
        vt_tech[2]  = reinterpret_cast<void*>(&MockRetFalse);
        vt_tech[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
        vt_tech[14] = reinterpret_cast<void*>(&MockReqZero);
        vt_tech[22] = reinterpret_cast<void*>(&MockHasTechV22);
        auto* lf_tech = new uint8_t[0x80]{};
        *reinterpret_cast<void***>(lf_tech)          = vt_tech;
        *reinterpret_cast<uint8_t**>(lf_tech + 0x68) = tech_def;

        auto compile_single = [&](uint8_t* lf, uint32_t& out_inl) -> FnBoolTrigEval {
            auto* ch = new void*[1]{ lf };
            auto* rt = new uint8_t[0x40]{};
            void* rvt[24]{};
            rvt[2]  = reinterpret_cast<void*>(&MockRetFalse);
            rvt[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
            rvt[14] = reinterpret_cast<void*>(&MockReqZero);
            rvt[22] = reinterpret_cast<void*>(&MockAndRootV22);
            *reinterpret_cast<void***>(rt + 0x00) = rvt;
            *reinterpret_cast<void***>(rt + 0x08) = ch;
            *reinterpret_cast<int32_t*>(rt + 0x14) = 1;
            FnBoolTrigEval fn = CompileBoolTriggerL2(rt, 0u, out_inl);
            delete[] rt;
            delete[] ch;
            return fn;
        };

        uint32_t inl_nbr = 0u, inl_war = 0u, inl_orig = 0u, inl_tag = 0u, inl_tech = 0u;
        FnBoolTrigEval fn_nbr  = compile_single(lf_nbr,  inl_nbr);
        FnBoolTrigEval fn_war  = compile_single(lf_war,  inl_war);
        FnBoolTrigEval fn_orig = compile_single(lf_orig, inl_orig);
        FnBoolTrigEval fn_tag  = compile_single(lf_tag,  inl_tag);
        FnBoolTrigEval fn_tech = compile_single(lf_tech, inl_tech);

        alignas(8) uint8_t scope_src[0x80]{};
        *reinterpret_cast<int32_t*>(scope_src + 0x08) = 1;
        alignas(8) uint8_t scope_tgt_b[0x80]{};
        *reinterpret_cast<int32_t*>(scope_tgt_b + 0x08) = 6;

        bool dyn_ok = (fn_nbr && fn_war && fn_orig && fn_tag && fn_tech &&
                       inl_nbr == 1u && inl_war == 1u && inl_orig == 1u && inl_tag == 1u && inl_tech == 1u);
        if (dyn_ok) {
            dyn_ok = dyn_ok && (fn_nbr(nullptr, scope_src) == 1u);
            dyn_ok = dyn_ok && (fn_war(nullptr, scope_src) == 1u);
            dyn_ok = dyn_ok && (fn_tag(nullptr, scope_tgt_b) == 0u);
            dyn_ok = dyn_ok && (fn_orig(nullptr, scope_tgt_b) == 0u);

            tag_to_idx[5] = 3;
            dyn_ok = dyn_ok && (fn_nbr(nullptr, scope_src) == 0u);
            dyn_ok = dyn_ok && (fn_war(nullptr, scope_src) == 0u);
            dyn_ok = dyn_ok && (fn_tag(nullptr, scope_tgt_b) == 1u);
            dyn_ok = dyn_ok && (fn_orig(nullptr, scope_tgt_b) == 1u);

            nbr_bytes[3] = 1u;
            rel_arr[3]   = war_rel;
            dyn_ok = dyn_ok && (fn_nbr(nullptr, scope_src) == 1u);
            dyn_ok = dyn_ok && (fn_war(nullptr, scope_src) == 1u);

            g_mock_v3_calls = 0;
            dyn_ok = dyn_ok && (fn_tech(nullptr, scope_src) == 1u) && (g_mock_v3_calls == 0);
            *reinterpret_cast<uint8_t***>(tech_mgr + g_off_ctech_entries_ptr) = nullptr;
            dyn_ok = dyn_ok && (fn_tech(nullptr, scope_src) == 0u) && (g_mock_v3_calls == 0);
            *reinterpret_cast<uint8_t**>(ctry_src + g_off_country_tech) = nullptr;
            dyn_ok = dyn_ok && (fn_tech(nullptr, scope_src) == 0u) && (g_mock_v3_calls == 1);

            // C-BUG-3: Passing scope == nullptr to compiled country/tag/tech JIT functions must
            // safely divert to cold_lbl (MockTriggerIsValid) without dereferencing RBX.
            g_mock_v3_calls = 0;
            dyn_ok = dyn_ok && (fn_nbr(nullptr, nullptr) == 0u) && (g_mock_v3_calls == 1);
            dyn_ok = dyn_ok && (fn_tag(nullptr, nullptr) == 0u) && (g_mock_v3_calls == 2);
            dyn_ok = dyn_ok && (fn_tech(nullptr, nullptr) == 0u) && (g_mock_v3_calls == 3);
        }

        OnKswiJitSessionReset();
        g_host_lo                = prev_lo;
        g_host_hi                = prev_hi;
        g_gamestate_slot         = prev_gs;
        g_country_tag_mgr_slot   = prev_mgr;
        g_addr_trigger_is_valid  = prev_v3;
        g_addr_and_trig_eval     = prev_and;
        g_addr_is_neighbor_eval  = prev_nbr;
        g_addr_has_war_with_eval = prev_war;
        g_addr_orig_tag_eval     = prev_orig;
        g_addr_tag_eval          = prev_tag;
        g_addr_has_tech_eval     = prev_tech;
        g_off_gs_tag_to_idx      = prev_off_tag;
        g_off_gs_countries       = prev_off_ctry;
        g_off_country_tech       = prev_off_ctech;
        g_off_tech_id            = prev_off_tid;
        g_off_ctech_entries_ptr  = prev_off_eptr;
        g_off_ctech_entries_cnt  = prev_off_ecnt;
        g_off_entry_status       = prev_off_estat;

        delete[] lf_nbr; delete[] lf_war; delete[] lf_orig; delete[] lf_tag; delete[] lf_tech;
        delete[] fake_gs; delete[] ctry_src; delete[] ctry_tgt_a; delete[] ctry_tgt_b;
        delete[] tech_mgr; delete[] tech_entry; delete[] tech_def;
        delete[] diplo_mgr; delete[] war_rel; delete[] war_obj; delete[] fake_mgr;

        if (!dyn_ok) {
            return false;
        }
    }

    {
        OnKswiJitSessionReset();
        const uintptr_t prev_lo = g_host_lo;
        const uintptr_t prev_hi = g_host_hi;
        const uintptr_t prev_v3 = g_addr_trigger_is_valid;
        const uintptr_t prev_rf = g_addr_trig_ret_false;
        const uintptr_t prev_rz = g_addr_trig_req_zero;
        g_host_lo = 0u;
        g_host_hi = 0u;
        g_addr_trigger_is_valid = reinterpret_cast<uintptr_t>(&MockLeafEval);
        g_addr_trig_ret_false   = reinterpret_cast<uintptr_t>(&MockRetFalse);
        g_addr_trig_req_zero    = reinterpret_cast<uintptr_t>(&MockReqZero);

        static void* kChildVtbl[24]{};
        kChildVtbl[2]  = reinterpret_cast<void*>(&MockRetFalse);
        kChildVtbl[3]  = reinterpret_cast<void*>(&MockLeafEval);
        kChildVtbl[14] = reinterpret_cast<void*>(&MockReqZero);
        kChildVtbl[22] = reinterpret_cast<void*>(&MockLeafEval);

        alignas(16) auto* heap_nor = new uint8_t[0x40]{};
        alignas(16) auto* heap_arr = new uint8_t*[2]{};
        auto* child_a = new MockLeaf{kChildVtbl, 0u, nullptr};
        auto* child_b = new MockLeaf{kChildVtbl, 1u, nullptr};

        heap_arr[0] = reinterpret_cast<uint8_t*>(child_a);
        *reinterpret_cast<void**>(heap_nor)            = kChildVtbl;
        *reinterpret_cast<uint8_t***>(heap_nor + 0x08) = heap_arr;
        *reinterpret_cast<int32_t*>(heap_nor + 0x14)   = 1;

        const size_t hot_set = HashL2Set(reinterpret_cast<uintptr_t>(heap_nor), 1u);
        g_l2_hot_filter[hot_set].SeedHotForTest(reinterpret_cast<uintptr_t>(heap_nor), kL2HotThreshold + 4u);

        {
            L2HotFilterMG2 mg{};
            const uintptr_t ptr_a = 0x10000000ULL;
            bool promoted = false;
            for (uint32_t iter = 0u; iter < 32u; ++iter) {
                const uint16_t h = mg.RecordAndCheck(ptr_a, kL2HotThreshold);
                if (h >= kL2HotThreshold) { promoted = true; break; }
                const uintptr_t cold = 0x20000000ULL + static_cast<uintptr_t>(iter) * 0x40ULL;
                (void)mg.RecordAndCheck(cold, kL2HotThreshold);
            }
            if (!promoted) return false;
        }

        const uint64_t comp_before = g_stat_l2_jit_compiled.load(std::memory_order_relaxed);
        const uint64_t byp_before  = g_stat_meta_scope_bypasses.load(std::memory_order_relaxed);
        bool meta_ok = true;
        {
            ScopedMetaEval meta_guard;
            if (!IsInMetaEvalScope()) meta_ok = false;
            const uint8_t r1 = EvalBoolTriggerL2Jit(heap_nor, nullptr, 1u, nullptr);
            heap_arr[0] = reinterpret_cast<uint8_t*>(child_b);
            const uint8_t r2 = EvalBoolTriggerL2Jit(heap_nor, nullptr, 1u, nullptr);
            if (r1 != 1u || r2 != 0u) meta_ok = false;
        }
        if (IsInMetaEvalScope()) meta_ok = false;
        const uint64_t comp_after_meta = g_stat_l2_jit_compiled.load(std::memory_order_relaxed);
        const uint64_t byp_after_meta  = g_stat_meta_scope_bypasses.load(std::memory_order_relaxed);
        if (comp_after_meta != comp_before || byp_after_meta < byp_before + 2u) {
            meta_ok = false;
        }

        const uint8_t r3 = EvalBoolTriggerL2Jit(heap_nor, nullptr, 1u, nullptr);
        const uint64_t comp_after_normal = g_stat_l2_jit_compiled.load(std::memory_order_relaxed);
        if (r3 != 0u || comp_after_normal != comp_before + 1u) {
            meta_ok = false;
        }

        OnKswiJitSessionReset();
        g_host_lo               = prev_lo;
        g_host_hi               = prev_hi;
        g_addr_trigger_is_valid = prev_v3;
        g_addr_trig_ret_false   = prev_rf;
        g_addr_trig_req_zero    = prev_rz;
        delete[] heap_nor;
        delete[] heap_arr;
        delete child_a;
        delete child_b;

        if (!meta_ok) {
            return false;
        }
    }

    if (!RunL2JitTransientAbaRegressionTest()) {
        return false;
    }

    return true;
}

bool RunL2JitTransientAbaRegressionTest() {
    OnKswiJitSessionReset();
    const uintptr_t prev_lo = g_host_lo;
    const uintptr_t prev_hi = g_host_hi;
    const uintptr_t prev_v3 = g_addr_trigger_is_valid;
    const uintptr_t prev_rf = g_addr_trig_ret_false;
    const uintptr_t prev_rz = g_addr_trig_req_zero;

    g_host_lo               = 0u;
    g_host_hi               = 0u;
    g_addr_trigger_is_valid = reinterpret_cast<uintptr_t>(&MockLeafEval);
    g_addr_trig_ret_false   = reinterpret_cast<uintptr_t>(&MockRetFalse);
    g_addr_trig_req_zero    = reinterpret_cast<uintptr_t>(&MockReqZero);

    struct AbaNode {
        void**   vtable;
        uint64_t payload0;
        uint64_t payload1;
        int*     counter;
        uint8_t  ret_val;
    };

    static auto eval_old = +[](void* self, void*) noexcept -> uint8_t {
        auto* n = reinterpret_cast<AbaNode*>(self);
        if (n->counter) ++(*n->counter);
        return n->ret_val;
    };
    static auto eval_new = +[](void* self, void*) noexcept -> uint8_t {
        auto* n = reinterpret_cast<AbaNode*>(self);
        if (n->counter) ++(*n->counter);
        return 1u;
    };
    static int s_bypass_calls = 0;
    static auto orig_bypass_fn = +[](void*, void*) noexcept -> uint8_t {
        ++s_bypass_calls;
        return 1u;
    };

    void* vtbl_old[24]{};
    vtbl_old[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vtbl_old[3]  = reinterpret_cast<void*>(eval_old);
    vtbl_old[14] = reinterpret_cast<void*>(&MockReqZero);
    vtbl_old[22] = reinterpret_cast<void*>(eval_old);

    void* vtbl_new[24]{};
    vtbl_new[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vtbl_new[3]  = reinterpret_cast<void*>(eval_new);
    vtbl_new[14] = reinterpret_cast<void*>(&MockReqZero);
    vtbl_new[22] = reinterpret_cast<void*>(eval_new);

    int old_calls = 0;
    int new_calls = 0;
    int c1_calls  = 0;

    auto* child_old = new AbaNode{vtbl_old, 0x11111111ULL, 0x22222222ULL, &old_calls, 0u};
    auto* child_new = new AbaNode{vtbl_old, 0x11111111ULL, 0x22222222ULL, &new_calls, 1u};
    auto* child_1   = new AbaNode{vtbl_old, 0x33333333ULL, 0x44444444ULL, &c1_calls,  1u};
    auto* children  = new void*[2]{child_old, child_1};

    auto* root = new uint8_t[0x40]{};
    *reinterpret_cast<void***>(root + 0x00) = vtbl_old;
    *reinterpret_cast<void***>(root + 0x08) = children;
    *reinterpret_cast<int32_t*>(root + 0x14) = 2;

    const uint64_t comp0 = g_stat_l2_jit_compiled.load(std::memory_order_relaxed);
    bool ok = true;

    for (int i = 0; i < 12; ++i) {
        if (EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr) != 0u) ok = false;
    }
    if (g_stat_l2_jit_compiled.load(std::memory_order_relaxed) != comp0 + 1u) {
        ok = false;
    }

    old_calls = 0;
    new_calls = 0;
    children[0] = child_new;
    if (EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr) != 1u || old_calls != 0 || new_calls != 1) {
        ok = false;
    }

    old_calls = 0;
    children[0] = child_old;
    child_old->vtable = vtbl_new;
    if (EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr) != 1u || old_calls != 1) {
        ok = false;
    }

    child_old->vtable   = vtbl_old;
    child_old->ret_val  = 1u;
    child_old->payload0 = 0xDEADBEEFCAFEBABEULL;
    old_calls = 0;
    c1_calls  = 0;
    for (int i = 0; i < 12; ++i) {
        if (EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr) != 1u) ok = false;
    }
    child_old->payload1 = 0x5555AAAA5555AAAAULL;
    child_old->ret_val  = 0u;
    if (EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr) != 0u) {
        ok = false;
    }

    s_bypass_calls = 0;
    children[0] = reinterpret_cast<void*>(0x1000ULL);
    if (EvalBoolTriggerL2Jit(root, nullptr, 0u, orig_bypass_fn) != 1u || s_bypass_calls != 1) {
        ok = false;
    }

    // C-BUG-7: Deep subtree & leaf payload (+0x58) fingerprint regression checks.
    {
        const auto saved_and   = g_addr_and_trig_eval;
        const auto saved_major = g_addr_is_major_eval;
        g_addr_trigger_is_valid = reinterpret_cast<uintptr_t>(&MockTriggerIsValid);
        g_addr_and_trig_eval    = reinterpret_cast<uintptr_t>(&MockAndRootV22);
        g_addr_is_major_eval    = reinterpret_cast<uintptr_t>(&MockIsMajorV22);

        void* vt_maj[24]{};
        vt_maj[2]  = reinterpret_cast<void*>(&MockRetFalse);
        vt_maj[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
        vt_maj[14] = reinterpret_cast<void*>(&MockReqZero);
        vt_maj[22] = reinterpret_cast<void*>(&MockIsMajorV22);

        void* vt_and_t[24]{};
        vt_and_t[2]  = reinterpret_cast<void*>(&MockRetFalse);
        vt_and_t[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
        vt_and_t[14] = reinterpret_cast<void*>(&MockReqZero);
        vt_and_t[22] = reinterpret_cast<void*>(&MockAndRootV22);

        auto* maj = new uint8_t[0x70]{};
        *reinterpret_cast<void***>(maj) = vt_maj;
        maj[0x58] = 1u;

        auto* inner_ch = new void*[1]{ maj };
        auto* inner = new uint8_t[0x40]{};
        *reinterpret_cast<void***>(inner + 0x00) = vt_and_t;
        *reinterpret_cast<void***>(inner + 0x08) = inner_ch;
        *reinterpret_cast<int32_t*>(inner + 0x14) = 1;

        auto* outer_ch = new void*[1]{ inner };
        uint64_t fp1 = 0u, fp2 = 0u, fp3 = 0u;
        if (!ComputeTriggerChildFingerprint(reinterpret_cast<const uint8_t* const*>(outer_ch), 1, fp1)) {
            ok = false;
        }
        // Mutating nested grandchild payload at +0x58 must change the fingerprint.
        maj[0x58] = 0u;
        if (!ComputeTriggerChildFingerprint(reinterpret_cast<const uint8_t* const*>(outer_ch), 1, fp2) ||
            fp2 == fp1) {
            ok = false;
        }
        // Replacing grandchild pointer inside inner_ch must also change the fingerprint.
        auto* maj2 = new uint8_t[0x70]{};
        *reinterpret_cast<void***>(maj2) = vt_maj;
        maj2[0x58] = 0u;
        inner_ch[0] = maj2;
        if (!ComputeTriggerChildFingerprint(reinterpret_cast<const uint8_t* const*>(outer_ch), 1, fp3) ||
            fp3 == fp2) {
            ok = false;
        }

        // Valid large trees (>128 nodes) must NOT be falsely rejected by deep cold fingerprint budget.
        {
            std::vector<uint8_t*> sub_nodes;
            std::vector<void**>   sub_arrs;
            auto* big_top = new void*[4]{};
            for (int g = 0; g < 4; ++g) {
                auto* sa = new void*[40]{};
                for (int k = 0; k < 40; ++k) {
                    sa[k] = maj;
                }
                auto* sn = new uint8_t[0x40]{};
                *reinterpret_cast<void***>(sn + 0x00) = vt_and_t;
                *reinterpret_cast<void***>(sn + 0x08) = sa;
                *reinterpret_cast<int32_t*>(sn + 0x14) = 40;
                big_top[g] = sn;
                sub_nodes.push_back(sn);
                sub_arrs.push_back(sa);
            }
            uint64_t fp_big = 0u;
            if (!ComputeTriggerChildFingerprint(reinterpret_cast<const uint8_t* const*>(big_top), 4, fp_big) ||
                fp_big == 0u) {
                ok = false;
            }
            delete[] big_top;
            for (void** sa : sub_arrs) delete[] sa;
            for (uint8_t* sn : sub_nodes) delete[] sn;
        }

        // Re-entrant nested ScopedL2JitInflight tracking must preserve depth across nesting.
        {
            ScopedL2JitInflight outer_g;
            if (DrainL2JitInflight(5u)) ok = false;
            {
                ScopedL2JitInflight inner_g;
                if (DrainL2JitInflight(5u)) ok = false;
            }
            if (DrainL2JitInflight(5u)) ok = false;
        }
        if (!DrainL2JitInflight(50u)) ok = false;

        delete[] maj2;
        delete[] outer_ch;
        delete[] inner;
        delete[] inner_ch;
        delete[] maj;
        g_addr_and_trig_eval = saved_and;
        g_addr_is_major_eval = saved_major;
    }

    // C-BUG-6: DetourHasIdeaTriggerEval ABA payload check (+0x198 and +0xC8).
    {
        const auto saved_gs   = g_gamestate_slot;
        const auto saved_tok  = g_fn_idea_is_char_token;
        const auto saved_orig = g_orig_has_idea_trig;
        const uint32_t saved_ot = g_off_gs_tag_to_idx;
        const uint32_t saved_oc = g_off_gs_countries;

        static int s_orig_idea_calls = 0;
        s_orig_idea_calls = 0;
        g_orig_has_idea_trig = +[](const uint8_t*, void*) noexcept -> uint8_t {
            ++s_orig_idea_calls;
            return 0u;
        };
        g_fn_idea_is_char_token = &MockIdeaNotCharToken;
        g_off_gs_tag_to_idx     = 0x340u;
        g_off_gs_countries      = 0x310u;

        auto* idea_a = new uint8_t[0x50]{};
        auto* idea_b = new uint8_t[0x50]{};
        idea_a[0x38] = 1u;
        idea_b[0x38] = 1u;
        void* pol_ideas[2]{ idea_a, nullptr };
        auto* pol = new uint8_t[0xE0]{};
        *reinterpret_cast<void***>(pol + 0x50) = pol_ideas;
        *reinterpret_cast<int32_t*>(pol + 0x5C) = 1;

        auto* ctry = new uint8_t[0x1000]{};
        *reinterpret_cast<uint8_t**>(ctry + 0xF90) = pol;
        uint8_t* ctry_arr[2]{ nullptr, ctry };
        int32_t t2i[4]{ 0, 1, 0, 0 };
        auto* idb = new uint8_t[0x20]{};
        auto* fgs = new uint8_t[0x700]{};
        *reinterpret_cast<uint8_t***>(fgs + g_off_gs_countries)        = ctry_arr;
        *reinterpret_cast<int32_t*>(fgs + g_off_gs_countries + 0x0Cu)  = 2;
        *reinterpret_cast<int32_t**>(fgs + g_off_gs_tag_to_idx)        = t2i;
        *reinterpret_cast<int32_t*>(fgs + g_off_gs_tag_to_idx + 0x0Cu) = 4;
        *reinterpret_cast<uint8_t**>(fgs + 0x6A8)                      = idb;
        const uint8_t* fgs_ptr = fgs;
        g_gamestate_slot = &fgs_ptr;

        auto* trig = new uint8_t[0x1B0]{};
        *reinterpret_cast<uint8_t**>(trig + 0xC8) = idea_a;
        *reinterpret_cast<int8_t*>(trig + 0x198)  = 1;
        alignas(8) uint8_t sc[0x40]{};
        *reinterpret_cast<int32_t*>(sc + 0x08) = 1;

        if (DetourHasIdeaTriggerEval(trig, sc) != 1u) ok = false;
        // Recycle same trigger address with different static_idea -> must NOT return stale 1.
        *reinterpret_cast<uint8_t**>(trig + 0xC8) = idea_b;
        if (DetourHasIdeaTriggerEval(trig, sc) != 0u) ok = false;
        // Recycle same trigger address as dynamic (+0x198 == 0) -> must delegate to orig.
        *reinterpret_cast<int8_t*>(trig + 0x198) = 0;
        if (DetourHasIdeaTriggerEval(trig, sc) != 0u || s_orig_idea_calls != 1) ok = false;

        delete[] trig; delete[] fgs; delete[] idb; delete[] ctry; delete[] pol;
        delete[] idea_a; delete[] idea_b;
        g_gamestate_slot        = saved_gs;
        g_fn_idea_is_char_token = saved_tok;
        g_orig_has_idea_trig    = saved_orig;
        g_off_gs_tag_to_idx     = saved_ot;
        g_off_gs_countries      = saved_oc;
    }

    OnKswiJitSessionReset();
    g_host_lo               = prev_lo;
    g_host_hi               = prev_hi;
    g_addr_trigger_is_valid = prev_v3;
    g_addr_trig_ret_false   = prev_rf;
    g_addr_trig_req_zero    = prev_rz;

    delete[] root;
    delete[] children;
    delete child_old;
    delete child_new;
    delete child_1;
    return ok;
}

bool RunKswiPurityLatticeJitTest() {
    OnKswiJitSessionReset();
    const uintptr_t prev_lo         = g_host_lo;
    const uintptr_t prev_hi         = g_host_hi;
    const auto      prev_gs         = g_gamestate_slot;
    const auto      prev_mgr        = g_country_tag_mgr_slot;
    const auto      prev_v3         = g_addr_trigger_is_valid;
    const auto      prev_rf         = g_addr_trig_ret_false;
    const auto      prev_rz         = g_addr_trig_req_zero;
    const auto      prev_and        = g_addr_and_trig_eval;
    const auto      prev_war        = g_addr_has_war_with_eval;
    const auto      prev_tag        = g_addr_tag_eval;
    const auto      prev_tech       = g_addr_has_tech_eval;
    const auto      prev_major      = g_addr_is_major_eval;
    const auto      prev_idea       = g_addr_has_idea_eval;
    const auto      prev_char_tok   = g_fn_idea_is_char_token;
    const uint32_t  prev_off_tag    = g_off_gs_tag_to_idx;
    const uint32_t  prev_off_ctry   = g_off_gs_countries;
    const uint32_t  prev_off_ctech  = g_off_country_tech;
    const uint32_t  prev_off_tid    = g_off_tech_id;
    const uint32_t  prev_off_eptr   = g_off_ctech_entries_ptr;
    const uint32_t  prev_off_ecnt   = g_off_ctech_entries_cnt;
    const uint32_t  prev_off_estat  = g_off_entry_status;

    g_off_gs_tag_to_idx     = 0x340u;
    g_off_gs_countries      = 0x310u;
    g_off_country_tech      = 0xF60u;
    g_off_tech_id           = 0x38u;
    g_off_ctech_entries_ptr = 0x88u;
    g_off_ctech_entries_cnt = 0x94u;
    g_off_entry_status      = 0x170u;

    g_host_lo                = 0u;
    g_host_hi                = 0u;
    g_addr_trigger_is_valid  = reinterpret_cast<uintptr_t>(&MockTriggerIsValid);
    g_addr_trig_ret_false    = reinterpret_cast<uintptr_t>(&MockRetFalse);
    g_addr_trig_req_zero     = reinterpret_cast<uintptr_t>(&MockReqZero);
    g_addr_and_trig_eval     = reinterpret_cast<uintptr_t>(&MockAndRootV22);
    g_addr_has_war_with_eval = reinterpret_cast<uintptr_t>(&MockHasWarV22);
    g_addr_tag_eval          = reinterpret_cast<uintptr_t>(&MockTagV22);
    g_addr_has_tech_eval     = reinterpret_cast<uintptr_t>(&MockHasTechV22);
    g_addr_is_major_eval     = reinterpret_cast<uintptr_t>(&MockIsMajorV22);
    g_addr_has_idea_eval     = reinterpret_cast<uintptr_t>(&MockHasIdeaV22);
    g_fn_idea_is_char_token  = &MockIdeaNotCharToken;

    uint32_t mgr_tags[8]{ 0u, 1u, 2u, 5u, 6u, 0u, 0u, 0u };
    auto* fake_mgr = new uint8_t[0x60]{};
    *reinterpret_cast<uint32_t**>(fake_mgr + 0x30) = mgr_tags;
    *reinterpret_cast<int32_t*>(fake_mgr + 0x3C)   = 8;
    const uint8_t* mgr_ptr = fake_mgr;
    g_country_tag_mgr_slot = &mgr_ptr;

    auto* war_obj = new uint8_t[0x60]{};
    war_obj[0x49] = 0u;
    auto* war_rel = new uint8_t[0x300]{};
    *reinterpret_cast<uint8_t**>(war_rel + 0x2E8) = war_obj;
    uint8_t* rel_arr[4]{ nullptr, nullptr, war_rel, nullptr };
    auto* diplo_mgr = new uint8_t[0x20]{};
    *reinterpret_cast<uint8_t***>(diplo_mgr + 0x08) = rel_arr;
    *reinterpret_cast<int32_t*>(diplo_mgr + 0x14)   = 4;

    auto* idea_def = new uint8_t[0x50]{};
    idea_def[0x38] = 1u;
    void* idea_arr[4]{ idea_def, nullptr, nullptr, nullptr };
    auto* politics = new uint8_t[0xE0]{};
    *reinterpret_cast<void***>(politics + 0x50) = idea_arr;
    *reinterpret_cast<int32_t*>(politics + 0x5C) = 1;

    auto* tech_def = new uint8_t[0x50]{};
    *reinterpret_cast<int32_t*>(tech_def + g_off_tech_id) = 1;
    tech_def[0x40] = 1u;
    auto* tech_entry = new uint8_t[0x180]{};
    *reinterpret_cast<int32_t*>(tech_entry + g_off_entry_status) = 4;
    uint8_t* tech_entries[4]{ tech_entry, nullptr, nullptr, nullptr };
    auto* tech_mgr = new uint8_t[0xA0]{};
    *reinterpret_cast<uint8_t***>(tech_mgr + g_off_ctech_entries_ptr) = tech_entries;
    *reinterpret_cast<int32_t*>(tech_mgr + g_off_ctech_entries_cnt)   = 4;

    auto* ctry_src = new uint8_t[0x1500]{};
    auto* ctry_tgt = new uint8_t[0x1500]{};
    *reinterpret_cast<int32_t*>(ctry_src + 0x08)    = 1;
    *reinterpret_cast<int32_t*>(ctry_src + 0x484)   = 1;
    ctry_src[0x145A]                                = 1u;
    *reinterpret_cast<uint8_t**>(ctry_src + g_off_country_tech) = tech_mgr;
    *reinterpret_cast<uint8_t**>(ctry_src + 0xF88)  = diplo_mgr;
    *reinterpret_cast<uint8_t**>(ctry_src + 0xF90)  = politics;

    *reinterpret_cast<int32_t*>(ctry_tgt + 0x08)    = 5;
    *reinterpret_cast<int32_t*>(ctry_tgt + 0x484)   = 1;
    ctry_tgt[0x145A]                                = 1u;
    *reinterpret_cast<uint8_t**>(ctry_tgt + g_off_country_tech) = tech_mgr;
    *reinterpret_cast<uint8_t**>(ctry_tgt + 0xF88)  = diplo_mgr;
    *reinterpret_cast<uint8_t**>(ctry_tgt + 0xF90)  = politics;

    uint8_t* countries[4]{ nullptr, ctry_src, ctry_tgt, nullptr };
    int32_t  tag_to_idx[8]{ 0, 1, 0, 0, 0, 2, 0, 0 };
    auto* fake_idea_db = new uint8_t[0x20]{};
    auto* fake_gs = new uint8_t[0x700]{};
    *reinterpret_cast<uint8_t***>(fake_gs + g_off_gs_countries)        = countries;
    *reinterpret_cast<int32_t*>(fake_gs + g_off_gs_countries + 0x0Cu)  = 4;
    *reinterpret_cast<int32_t**>(fake_gs + g_off_gs_tag_to_idx)        = tag_to_idx;
    *reinterpret_cast<int32_t*>(fake_gs + g_off_gs_tag_to_idx + 0x0Cu) = 8;
    *reinterpret_cast<uint8_t**>(fake_gs + 0x6A8)                      = fake_idea_db;
    const uint8_t* gs_ptr = fake_gs;
    g_gamestate_slot = &gs_ptr;

    void* vt_idea[24]{};
    vt_idea[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_idea[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_idea[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_idea[22] = reinterpret_cast<void*>(&MockHasIdeaV22);
    auto* lf_idea = new uint8_t[0x1A0]{};
    *reinterpret_cast<void***>(lf_idea)         = vt_idea;
    *reinterpret_cast<uint8_t**>(lf_idea + 0xC8) = idea_def;
    *reinterpret_cast<int8_t*>(lf_idea + 0x198)  = 1;

    void* vt_major[24]{};
    vt_major[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_major[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_major[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_major[22] = reinterpret_cast<void*>(&MockIsMajorV22);
    auto* lf_major = new uint8_t[0x70]{};
    *reinterpret_cast<void***>(lf_major) = vt_major;
    lf_major[0x58] = 1u;

    void* vt_barrier[24]{};
    vt_barrier[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_barrier[3]  = reinterpret_cast<void*>(&MockLeafEval);
    vt_barrier[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_barrier[22] = reinterpret_cast<void*>(&MockLeafEval);
    int barrier_calls = 0;
    auto* lf_barrier = new MockLeaf{vt_barrier, 1u, &barrier_calls};

    auto make_tag_leaf = [&](void* v22_fn, void* vt_out[24]) -> uint8_t* {
        vt_out[2]  = reinterpret_cast<void*>(&MockRetFalse);
        vt_out[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
        vt_out[14] = reinterpret_cast<void*>(&MockReqZero);
        vt_out[22] = v22_fn;
        vt_out[23] = const_cast<uint8_t*>(kMockV23AddRcx170);
        auto* lf = new uint8_t[0x190]{};
        *reinterpret_cast<void***>(lf)           = vt_out;
        *reinterpret_cast<int32_t*>(lf + 0x170)  = 3;
        *reinterpret_cast<uint64_t*>(lf + 0x178) = 0ULL;
        return lf;
    };
    void* vt_war[24]{}; uint8_t* lf_war = make_tag_leaf(reinterpret_cast<void*>(&MockHasWarV22), vt_war);
    void* vt_tag[24]{}; uint8_t* lf_tag = make_tag_leaf(reinterpret_cast<void*>(&MockTagV22), vt_tag);

    void* vt_tech[24]{};
    vt_tech[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_tech[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_tech[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_tech[22] = reinterpret_cast<void*>(&MockHasTechV22);
    auto* lf_tech = new uint8_t[0x80]{};
    *reinterpret_cast<void***>(lf_tech)          = vt_tech;
    *reinterpret_cast<uint8_t**>(lf_tech + 0x68) = tech_def;

    void* root_vt[24]{};
    root_vt[2]  = reinterpret_cast<void*>(&MockRetFalse);
    root_vt[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    root_vt[14] = reinterpret_cast<void*>(&MockReqZero);
    root_vt[22] = reinterpret_cast<void*>(&MockAndRootV22);

    bool ok = true;

    {
        auto* ch5 = new void*[5]{ lf_idea, lf_major, lf_barrier, lf_war, lf_tag };
        auto* rt5 = new uint8_t[0x40]{};
        *reinterpret_cast<void***>(rt5 + 0x00) = root_vt;
        *reinterpret_cast<void***>(rt5 + 0x08) = ch5;
        *reinterpret_cast<int32_t*>(rt5 + 0x14) = 5;

        L2CompileCtx probe_ctx;
        probe_ctx.needs_country = true;
        L2CompileCtx::ChildInfo ci[5]{};
        for (int i = 0; i < 5; ++i) {
            const auto* p = reinterpret_cast<const uint8_t*>(ch5[i]);
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(p);
            ci[i] = { p, vt, *reinterpret_cast<const uintptr_t*>(vt + 0x10u), *reinterpret_cast<const uintptr_t*>(vt + 0x18u) };
        }
        uint32_t ord[5]{};
        const bool did_reord = probe_ctx.ScheduleBoolChildren(ci, 5, 0u, false, ord);
        if (!did_reord || ord[0] != 1u || ord[1] != 0u || ord[2] != 2u || ord[3] != 4u || ord[4] != 3u) {
            ok = false;
        }

        uint32_t inl_and = 0u, reord_and = 0u;
        uint32_t inl_nor = 0u, reord_nor = 0u;
        uint32_t inl_or  = 0u, reord_or  = 0u;
        FnBoolTrigEval fn_and = CompileBoolTriggerL2(rt5, 0u, inl_and, nullptr, 0u, &reord_and);
        FnBoolTrigEval fn_nor = CompileBoolTriggerL2(rt5, 1u, inl_nor, nullptr, 0u, &reord_nor);
        FnBoolTrigEval fn_or  = CompileBoolTriggerL2(rt5, 2u, inl_or,  nullptr, 0u, &reord_or);
        if (!fn_and || !fn_nor || !fn_or ||
            inl_and != 4u || inl_nor != 4u || inl_or != 4u ||
            reord_and != 1u || reord_nor != 1u || reord_or != 1u) {
            ok = false;
        }

        uint8_t scope[0x80]{};
        if (ok) {
            for (uint32_t mask = 0u; mask < 32u; ++mask) {
                const bool b_idea = (mask & 1u) != 0u;
                const bool b_maj  = (mask & 2u) != 0u;
                const bool b_bar  = (mask & 4u) != 0u;
                const bool b_war  = (mask & 8u) != 0u;
                const bool b_tag  = (mask & 16u) != 0u;

                *reinterpret_cast<int32_t*>(politics + 0x5C) = b_idea ? 1 : 0;
                ctry_src[0x145A] = b_maj ? 1u : 0u;
                ctry_tgt[0x145A] = b_maj ? 1u : 0u;
                lf_barrier->result = b_bar ? 1u : 0u;
                war_obj[0x49] = b_war ? 0u : 1u;
                *reinterpret_cast<int32_t*>(scope + 0x08) = b_tag ? 5 : 1;

                const uint8_t want_and = (b_idea && b_maj && b_bar && b_war && b_tag) ? 1u : 0u;
                const uint8_t want_or  = (b_idea || b_maj || b_bar || b_war || b_tag) ? 1u : 0u;
                const uint8_t want_nor = (want_or == 0u) ? 1u : 0u;

                barrier_calls = 0;
                const uint8_t got_and = fn_and(nullptr, scope);
                const int bar_and = barrier_calls;

                barrier_calls = 0;
                const uint8_t got_nor = fn_nor(nullptr, scope);
                const int bar_nor = barrier_calls;

                barrier_calls = 0;
                const uint8_t got_or = fn_or(nullptr, scope);
                const int bar_or = barrier_calls;

                if (got_and != want_and || got_nor != want_nor || got_or != want_or) {
                    ok = false;
                    break;
                }
                // Barrier preservation: barrier runs iff prefix (idea, major) did not short-circuit.
                const int exp_bar_and = (b_idea && b_maj) ? 1 : 0;
                const int exp_bar_or  = (!b_idea && !b_maj) ? 1 : 0;
                if (bar_and != exp_bar_and || bar_or != exp_bar_or || bar_nor != exp_bar_or) {
                    ok = false;
                    break;
                }
            }
        }

        delete[] rt5;
        delete[] ch5;
    }

    {
        auto* ch3 = new void*[3]{ lf_major, lf_tag, lf_tech };
        auto* rt3 = new uint8_t[0x40]{};
        *reinterpret_cast<void***>(rt3 + 0x00) = root_vt;
        *reinterpret_cast<void***>(rt3 + 0x08) = ch3;
        *reinterpret_cast<int32_t*>(rt3 + 0x14) = 3;

        uint64_t samples[100]{};
        for (uint32_t t = 0u; t < 100u; ++t) {
            uint64_t m = 0ULL;
            if (t < 98u) m |= 1ULL << 0;
            if (t < 5u)  m |= 1ULL << 1;
            if (t < 98u) m |= 1ULL << 2;
            samples[t] = m;
        }

        L2CompileCtx probe_ctx;
        probe_ctx.needs_country     = true;
        probe_ctx.root_pass_masks   = samples;
        probe_ctx.root_sample_count = 100u;
        L2CompileCtx::ChildInfo ci[3]{};
        for (int i = 0; i < 3; ++i) {
            const auto* p = reinterpret_cast<const uint8_t*>(ch3[i]);
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(p);
            ci[i] = { p, vt, *reinterpret_cast<const uintptr_t*>(vt + 0x10u), *reinterpret_cast<const uintptr_t*>(vt + 0x18u) };
        }
        uint32_t ord[3]{};
        const bool did_reord = probe_ctx.ScheduleBoolChildren(ci, 3, 0u, true, ord);
        if (!did_reord || ord[0] != 1u || ord[1] != 0u || ord[2] != 2u) {
            ok = false;
        }

        const uint32_t w[3] = { 2u, 4u, 8u };
        auto eval_sample_cost = [&](const uint32_t order_arr[3]) -> uint64_t {
            uint64_t total = 0ULL;
            for (uint32_t t = 0u; t < 100u; ++t) {
                for (uint32_t k = 0u; k < 3u; ++k) {
                    const uint32_t idx = order_arr[k];
                    total += w[idx];
                    if (((samples[t] >> idx) & 1ULL) == 0ULL) break;
                }
            }
            return total;
        };
        const uint32_t orig_ord[3] = { 0u, 1u, 2u };
        if (eval_sample_cost(ord) >= eval_sample_cost(orig_ord)) {
            ok = false;
        }

        uint32_t inl3 = 0u, reord3 = 0u;
        FnBoolTrigEval fn3 = CompileBoolTriggerL2(rt3, 0u, inl3, samples, 100u, &reord3);
        if (!fn3 || inl3 != 3u || reord3 != 1u) {
            ok = false;
        }
        uint8_t scope[0x80]{};
        if (ok) {
            for (uint32_t mask = 0u; mask < 8u; ++mask) {
                const bool b_maj  = (mask & 1u) != 0u;
                const bool b_tag  = (mask & 2u) != 0u;
                const bool b_tech = (mask & 4u) != 0u;
                ctry_src[0x145A] = b_maj ? 1u : 0u;
                ctry_tgt[0x145A] = b_maj ? 1u : 0u;
                *reinterpret_cast<int32_t*>(scope + 0x08) = b_tag ? 5 : 1;
                *reinterpret_cast<int32_t*>(tech_entry + g_off_entry_status) = b_tech ? 4 : 0;
                const uint8_t want = (b_maj && b_tag && b_tech) ? 1u : 0u;
                if (fn3(nullptr, scope) != want) {
                    ok = false;
                    break;
                }
            }
        }

        delete[] rt3;
        delete[] ch3;
    }

    {
        auto* ch_eq = new void*[3]{ lf_major, lf_major, lf_major };
        auto* rt_eq = new uint8_t[0x40]{};
        *reinterpret_cast<void***>(rt_eq + 0x00) = root_vt;
        *reinterpret_cast<void***>(rt_eq + 0x08) = ch_eq;
        *reinterpret_cast<int32_t*>(rt_eq + 0x14) = 3;
        uint32_t inl_eq = 0u, reord_eq = 0u;
        FnBoolTrigEval fn_eq = CompileBoolTriggerL2(rt_eq, 0u, inl_eq, nullptr, 0u, &reord_eq);
        if (!fn_eq || inl_eq != 1u || reord_eq != 0u) ok = false;
        delete[] rt_eq;
        delete[] ch_eq;

        auto* lf_major0 = new uint8_t[0x70]{};
        *reinterpret_cast<void***>(lf_major0) = vt_major;
        lf_major0[0x58] = 0u;
        auto* ch_dist = new void*[2]{ lf_major, lf_major0 };
        auto* rt_dist = new uint8_t[0x40]{};
        *reinterpret_cast<void***>(rt_dist + 0x00) = root_vt;
        *reinterpret_cast<void***>(rt_dist + 0x08) = ch_dist;
        *reinterpret_cast<int32_t*>(rt_dist + 0x14) = 2;
        uint32_t inl_dist = 0u, reord_dist = 0u;
        FnBoolTrigEval fn_dist = CompileBoolTriggerL2(rt_dist, 0u, inl_dist, nullptr, 0u, &reord_dist);
        if (!fn_dist || inl_dist != 2u || reord_dist != 0u) ok = false;
        delete[] rt_dist;
        delete[] ch_dist;
        delete[] lf_major0;

        auto* ch_bar = new void*[3]{ lf_idea, lf_barrier, lf_major };
        auto* rt_bar = new uint8_t[0x40]{};
        *reinterpret_cast<void***>(rt_bar + 0x00) = root_vt;
        *reinterpret_cast<void***>(rt_bar + 0x08) = ch_bar;
        *reinterpret_cast<int32_t*>(rt_bar + 0x14) = 3;
        uint32_t inl_bar = 0u, reord_bar = 0u;
        FnBoolTrigEval fn_bar = CompileBoolTriggerL2(rt_bar, 0u, inl_bar, nullptr, 0u, &reord_bar);
        if (!fn_bar || inl_bar != 2u || reord_bar != 0u) ok = false;
        delete[] rt_bar;
        delete[] ch_bar;

        // C-PERF-5: Pure segment longer than 12 (16 leaves) must still stably sort by weight when unsampled.
        L2CompileCtx long_ctx;
        long_ctx.needs_country = true;
        L2CompileCtx::ChildInfo ci16[16]{};
        const uint8_t* ptrs16[16] = {
            lf_idea, lf_war, lf_tech, lf_tag, lf_major, lf_idea, lf_war, lf_tech,
            lf_tag, lf_major, lf_idea, lf_war, lf_tech, lf_tag, lf_major, lf_idea
        };
        for (int i = 0; i < 16; ++i) {
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(ptrs16[i]);
            ci16[i] = { ptrs16[i], vt, *reinterpret_cast<const uintptr_t*>(vt + 0x10u), *reinterpret_cast<const uintptr_t*>(vt + 0x18u) };
        }
        uint32_t ord16[16]{};
        if (!long_ctx.ScheduleBoolChildren(ci16, 16, 0u, false, ord16)) {
            ok = false;
        } else {
            uint32_t prev_w = 0u;
            for (int i = 0; i < 16; ++i) {
                const uint32_t w = long_ctx.ClassifyPureLeafCost(
                    ci16[ord16[i]].ptr, ci16[ord16[i]].vt, ci16[ord16[i]].v2, ci16[ord16[i]].v3);
                if (w < prev_w) ok = false;
                prev_w = w;
            }
        }
    }

    OnKswiJitSessionReset();
    g_host_lo                = prev_lo;
    g_host_hi                = prev_hi;
    g_gamestate_slot         = prev_gs;
    g_country_tag_mgr_slot   = prev_mgr;
    g_addr_trigger_is_valid  = prev_v3;
    g_addr_trig_ret_false    = prev_rf;
    g_addr_trig_req_zero     = prev_rz;
    g_addr_and_trig_eval     = prev_and;
    g_addr_has_war_with_eval = prev_war;
    g_addr_tag_eval          = prev_tag;
    g_addr_has_tech_eval     = prev_tech;
    g_addr_is_major_eval     = prev_major;
    g_addr_has_idea_eval     = prev_idea;
    g_fn_idea_is_char_token  = prev_char_tok;
    g_off_gs_tag_to_idx      = prev_off_tag;
    g_off_gs_countries       = prev_off_ctry;
    g_off_country_tech       = prev_off_ctech;
    g_off_tech_id            = prev_off_tid;
    g_off_ctech_entries_ptr  = prev_off_eptr;
    g_off_ctech_entries_cnt  = prev_off_ecnt;
    g_off_entry_status       = prev_off_estat;

    delete[] lf_idea; delete[] lf_major; delete lf_barrier;
    delete[] lf_war; delete[] lf_tag; delete[] lf_tech;
    delete[] fake_gs; delete[] fake_idea_db; delete[] ctry_src; delete[] ctry_tgt;
    delete[] tech_mgr; delete[] tech_entry; delete[] tech_def;
    delete[] politics; delete[] idea_def;
    delete[] diplo_mgr; delete[] war_rel; delete[] war_obj; delete[] fake_mgr;
    return ok;
}

bool RunKswiBoolDagFoldJitTest() {
    OnKswiJitSessionReset();
    const uintptr_t prev_lo         = g_host_lo;
    const uintptr_t prev_hi         = g_host_hi;
    const auto      prev_gs         = g_gamestate_slot;
    const auto      prev_v3         = g_addr_trigger_is_valid;
    const auto      prev_rf         = g_addr_trig_ret_false;
    const auto      prev_rz         = g_addr_trig_req_zero;
    const auto      prev_and        = g_addr_and_trig_eval;
    const auto      prev_nor        = g_addr_nor_trig_eval;
    const auto      prev_or         = g_addr_or_trig_eval;
    const auto      prev_major      = g_addr_is_major_eval;
    const auto      prev_idea       = g_addr_has_idea_eval;
    const auto      prev_char_tok   = g_fn_idea_is_char_token;
    const uint32_t  prev_off_tag    = g_off_gs_tag_to_idx;
    const uint32_t  prev_off_ctry   = g_off_gs_countries;

    g_off_gs_tag_to_idx     = 0x340u;
    g_off_gs_countries      = 0x310u;
    g_host_lo               = 0u;
    g_host_hi               = 0u;
    g_addr_trigger_is_valid = reinterpret_cast<uintptr_t>(&MockTriggerIsValid);
    g_addr_trig_ret_false   = reinterpret_cast<uintptr_t>(&MockRetFalse);
    g_addr_trig_req_zero    = reinterpret_cast<uintptr_t>(&MockReqZero);
    g_addr_and_trig_eval    = reinterpret_cast<uintptr_t>(&MockAndRootV22);
    g_addr_nor_trig_eval    = reinterpret_cast<uintptr_t>(&MockNorRootV22);
    g_addr_or_trig_eval     = reinterpret_cast<uintptr_t>(&MockOrRootV22);
    g_addr_is_major_eval    = reinterpret_cast<uintptr_t>(&MockIsMajorV22);
    g_addr_has_idea_eval    = reinterpret_cast<uintptr_t>(&MockHasIdeaV22);
    g_fn_idea_is_char_token = &MockIdeaNotCharToken;

    auto* idea_def = new uint8_t[0x50]{};
    idea_def[0x38] = 1u;
    void* idea_arr[4]{ idea_def, nullptr, nullptr, nullptr };
    auto* politics = new uint8_t[0xE0]{};
    *reinterpret_cast<void***>(politics + 0x50) = idea_arr;
    *reinterpret_cast<int32_t*>(politics + 0x5C) = 1;

    auto* ctry_src = new uint8_t[0x1500]{};
    *reinterpret_cast<int32_t*>(ctry_src + 0x08)  = 1;
    *reinterpret_cast<int32_t*>(ctry_src + 0x484) = 1;
    ctry_src[0x145A]                              = 1u;
    *reinterpret_cast<uint8_t**>(ctry_src + 0xF90) = politics;

    uint8_t* countries[4]{ nullptr, ctry_src, nullptr, nullptr };
    int32_t  tag_to_idx[8]{ 0, 1, 0, 0, 0, 0, 0, 0 };
    auto* fake_idea_db = new uint8_t[0x20]{};
    auto* fake_gs      = new uint8_t[0x700]{};
    *reinterpret_cast<uint8_t***>(fake_gs + g_off_gs_countries)        = countries;
    *reinterpret_cast<int32_t*>(fake_gs + g_off_gs_countries + 0x0Cu)  = 4;
    *reinterpret_cast<int32_t**>(fake_gs + g_off_gs_tag_to_idx)        = tag_to_idx;
    *reinterpret_cast<int32_t*>(fake_gs + g_off_gs_tag_to_idx + 0x0Cu) = 8;
    *reinterpret_cast<uint8_t**>(fake_gs + 0x6A8)                      = fake_idea_db;
    const uint8_t* gs_ptr = fake_gs;
    g_gamestate_slot      = &gs_ptr;

    void* vt_major[24]{};
    vt_major[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_major[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_major[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_major[22] = reinterpret_cast<void*>(&MockIsMajorV22);
    auto* lf_a1 = new uint8_t[0x70]{};
    auto* lf_a2 = new uint8_t[0x70]{};
    *reinterpret_cast<void***>(lf_a1) = vt_major;
    *reinterpret_cast<void***>(lf_a2) = vt_major;
    lf_a1[0x58] = 1u;
    lf_a2[0x58] = 1u;

    void* vt_idea[24]{};
    vt_idea[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_idea[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_idea[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_idea[22] = reinterpret_cast<void*>(&MockHasIdeaV22);
    auto* lf_b1 = new uint8_t[0x1A0]{};
    auto* lf_b2 = new uint8_t[0x1A0]{};
    *reinterpret_cast<void***>(lf_b1)          = vt_idea;
    *reinterpret_cast<uint8_t**>(lf_b1 + 0xC8) = idea_def;
    *reinterpret_cast<int8_t*>(lf_b1 + 0x198)  = 1;
    *reinterpret_cast<void***>(lf_b2)          = vt_idea;
    *reinterpret_cast<uint8_t**>(lf_b2 + 0xC8) = idea_def;
    *reinterpret_cast<int8_t*>(lf_b2 + 0x198)  = 1;

    struct MutatingBarrier {
        void**   vtable;
        uint8_t  result;
        int*     calls;
        uint8_t* mutate_byte;
        uint8_t  mutate_val;
    };
    static auto eval_mut_bar = +[](void* self, void*) noexcept -> uint8_t {
        auto* m = reinterpret_cast<MutatingBarrier*>(self);
        if (m->calls) ++(*m->calls);
        if (m->mutate_byte) *m->mutate_byte = m->mutate_val;
        return m->result;
    };
    void* vt_bar[24]{};
    vt_bar[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_bar[3]  = reinterpret_cast<void*>(eval_mut_bar);
    vt_bar[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_bar[22] = reinterpret_cast<void*>(eval_mut_bar);
    int bar_calls = 0;
    auto* lf_bar = new MutatingBarrier{ vt_bar, 1u, &bar_calls, nullptr, 0u };

    void* vt_and[24]{};
    vt_and[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_and[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_and[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_and[22] = reinterpret_cast<void*>(&MockAndRootV22);

    void* vt_nor[24]{};
    vt_nor[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_nor[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_nor[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_nor[22] = reinterpret_cast<void*>(&MockNorRootV22);

    void* vt_or[24]{};
    vt_or[2]  = reinterpret_cast<void*>(&MockRetFalse);
    vt_or[3]  = reinterpret_cast<void*>(&MockTriggerIsValid);
    vt_or[14] = reinterpret_cast<void*>(&MockReqZero);
    vt_or[22] = reinterpret_cast<void*>(&MockOrRootV22);

    auto make_comb = [](void** vt, void** arr, int32_t cnt) -> uint8_t* {
        auto* n = new uint8_t[0x40]{};
        *reinterpret_cast<void***>(n + 0x00) = vt;
        *reinterpret_cast<void***>(n + 0x08) = arr;
        *reinterpret_cast<int32_t*>(n + 0x14) = cnt;
        return n;
    };

    uint8_t scope[0x80]{};
    *reinterpret_cast<int32_t*>(scope + 0x08) = 1;
    bool ok = true;

    {
        auto* inner_ch = new void*[2]{ lf_b1, lf_a2 };
        auto* inner_nd = make_comb(vt_and, inner_ch, 2);
        auto* outer_ch = new void*[2]{ lf_a1, inner_nd };
        auto* outer_nd = make_comb(vt_and, outer_ch, 2);

        uint32_t inl = 0u, reord = 0u;
        FnBoolTrigEval fn = CompileBoolTriggerL2(outer_nd, 0u, inl, nullptr, 0u, &reord);
        if (!fn || inl != 2u) {
            ok = false;
        }
        for (uint32_t m = 0u; m < 4u && ok; ++m) {
            const bool ba = (m & 1u) != 0u;
            const bool bb = (m & 2u) != 0u;
            ctry_src[0x145A] = ba ? 1u : 0u;
            *reinterpret_cast<int32_t*>(politics + 0x5C) = bb ? 1 : 0;
            const uint8_t want = (ba && bb) ? 1u : 0u;
            if (fn(nullptr, scope) != want) ok = false;
        }
        delete[] outer_nd; delete[] outer_ch; delete[] inner_nd; delete[] inner_ch;
    }

    {
        auto* inner_ch = new void*[2]{ lf_a1, lf_b2 };
        auto* inner_nd = make_comb(vt_and, inner_ch, 2);
        auto* outer_ch = new void*[2]{ lf_b1, inner_nd };
        auto* outer_nd = make_comb(vt_and, outer_ch, 2);

        uint32_t inl = 0u, reord = 0u;
        FnBoolTrigEval fn = CompileBoolTriggerL2(outer_nd, 0u, inl, nullptr, 0u, &reord);
        if (!fn || inl != 2u || reord != 1u) {
            ok = false;
        }
        for (uint32_t m = 0u; m < 4u && ok; ++m) {
            const bool ba = (m & 1u) != 0u;
            const bool bb = (m & 2u) != 0u;
            ctry_src[0x145A] = ba ? 1u : 0u;
            *reinterpret_cast<int32_t*>(politics + 0x5C) = bb ? 1 : 0;
            const uint8_t want = (ba && bb) ? 1u : 0u;
            if (fn(nullptr, scope) != want) ok = false;
        }
        delete[] outer_nd; delete[] outer_ch; delete[] inner_nd; delete[] inner_ch;
    }

    {
        auto* inner_ch = new void*[2]{ lf_bar, lf_a2 };
        auto* inner_nd = make_comb(vt_and, inner_ch, 2);
        auto* outer_ch = new void*[2]{ lf_a1, inner_nd };
        auto* outer_nd = make_comb(vt_and, outer_ch, 2);

        uint32_t inl = 0u, reord = 0u;
        FnBoolTrigEval fn = CompileBoolTriggerL2(outer_nd, 0u, inl, nullptr, 0u, &reord);
        if (!fn || inl != 2u || reord != 0u) {
            ok = false;
        }
        lf_bar->mutate_byte = nullptr;
        for (uint32_t m = 0u; m < 4u && ok; ++m) {
            const bool ba  = (m & 1u) != 0u;
            const bool bar = (m & 2u) != 0u;
            ctry_src[0x145A] = ba ? 1u : 0u;
            lf_bar->result   = bar ? 1u : 0u;
            bar_calls        = 0;
            const uint8_t got  = fn(nullptr, scope);
            const uint8_t want = (ba && bar) ? 1u : 0u;
            const int exp_bar  = ba ? 1 : 0;
            if (got != want || bar_calls != exp_bar) ok = false;
        }
        if (ok) {
            ctry_src[0x145A]    = 1u;
            lf_bar->result      = 1u;
            lf_bar->mutate_byte = &ctry_src[0x145A];
            lf_bar->mutate_val  = 0u;
            bar_calls           = 0;
            const uint8_t got   = fn(nullptr, scope);
            lf_bar->mutate_byte = nullptr;
            if (got != 0u || bar_calls != 1) ok = false;
        }
        delete[] outer_nd; delete[] outer_ch; delete[] inner_nd; delete[] inner_ch;
    }

    {
        auto* inner_ch = new void*[2]{ lf_a2, lf_bar };
        auto* inner_nd = make_comb(vt_and, inner_ch, 2);
        auto* outer_ch = new void*[2]{ lf_a1, inner_nd };
        auto* outer_nd = make_comb(vt_and, outer_ch, 2);

        uint32_t inl = 0u, reord = 0u;
        FnBoolTrigEval fn = CompileBoolTriggerL2(outer_nd, 0u, inl, nullptr, 0u, &reord);
        if (!fn || inl != 1u || reord != 0u) {
            ok = false;
        }
        for (uint32_t m = 0u; m < 4u && ok; ++m) {
            const bool ba  = (m & 1u) != 0u;
            const bool bar = (m & 2u) != 0u;
            ctry_src[0x145A] = ba ? 1u : 0u;
            lf_bar->result   = bar ? 1u : 0u;
            bar_calls        = 0;
            const uint8_t got  = fn(nullptr, scope);
            const uint8_t want = (ba && bar) ? 1u : 0u;
            const int exp_bar  = ba ? 1 : 0;
            if (got != want || bar_calls != exp_bar) ok = false;
        }
        delete[] outer_nd; delete[] outer_ch; delete[] inner_nd; delete[] inner_ch;
    }

    {
        auto* inner_ch = new void*[2]{ lf_b1, lf_a2 };
        auto* inner_or = make_comb(vt_or, inner_ch, 2);
        auto* outer_ch = new void*[2]{ lf_a1, inner_or };
        auto* outer_or  = make_comb(vt_or, outer_ch, 2);
        auto* outer_nor = make_comb(vt_nor, outer_ch, 2);

        uint32_t inl_or = 0u, inl_nor = 0u;
        FnBoolTrigEval fn_or  = CompileBoolTriggerL2(outer_or,  2u, inl_or);
        FnBoolTrigEval fn_nor = CompileBoolTriggerL2(outer_nor, 1u, inl_nor);
        if (!fn_or || !fn_nor || inl_or != 2u || inl_nor != 2u) {
            ok = false;
        }
        for (uint32_t m = 0u; m < 4u && ok; ++m) {
            const bool ba = (m & 1u) != 0u;
            const bool bb = (m & 2u) != 0u;
            ctry_src[0x145A] = ba ? 1u : 0u;
            *reinterpret_cast<int32_t*>(politics + 0x5C) = bb ? 1 : 0;
            const uint8_t want_or  = (ba || bb) ? 1u : 0u;
            const uint8_t want_nor = (want_or == 0u) ? 1u : 0u;
            if (fn_or(nullptr, scope) != want_or || fn_nor(nullptr, scope) != want_nor) {
                ok = false;
            }
        }
        delete[] outer_nor; delete[] outer_or; delete[] outer_ch; delete[] inner_or; delete[] inner_ch;
    }

    {
        auto* empty_and = make_comb(vt_and, nullptr, 0);
        auto* empty_or  = make_comb(vt_or, nullptr, 0);
        auto* ch_and    = new void*[2]{ empty_and, empty_and };
        auto* ch_or     = new void*[2]{ empty_or, empty_or };
        auto* rt_and    = make_comb(vt_and, ch_and, 2);
        auto* rt_or     = make_comb(vt_or, ch_or, 2);
        auto* rt_nor    = make_comb(vt_nor, ch_or, 2);

        uint32_t i0 = 99u, i1 = 99u, i2 = 99u;
        FnBoolTrigEval f_and = CompileBoolTriggerL2(rt_and, 0u, i0);
        FnBoolTrigEval f_or  = CompileBoolTriggerL2(rt_or,  2u, i1);
        FnBoolTrigEval f_nor = CompileBoolTriggerL2(rt_nor, 1u, i2);
        if (!f_and || !f_or || !f_nor || i0 != 0u || i1 != 0u || i2 != 0u ||
            f_and(nullptr, scope) != 1u || f_or(nullptr, scope) != 0u || f_nor(nullptr, scope) != 1u) {
            ok = false;
        }
        // C-BUG-16: Constant-folded leaf functions must begin with endbr64 (F3 0F 1E FA).
        if (f_and) {
            const auto* code = reinterpret_cast<const uint8_t*>(f_and);
            if (code[0] != 0xF3u || code[1] != 0x0Fu || code[2] != 0x1Eu || code[3] != 0xFAu) {
                ok = false;
            }
        }
        delete[] rt_nor; delete[] rt_or; delete[] rt_and;
        delete[] ch_or; delete[] ch_and; delete[] empty_or; delete[] empty_and;
    }

    OnKswiJitSessionReset();
    g_host_lo               = prev_lo;
    g_host_hi               = prev_hi;
    g_gamestate_slot        = prev_gs;
    g_addr_trigger_is_valid = prev_v3;
    g_addr_trig_ret_false   = prev_rf;
    g_addr_trig_req_zero    = prev_rz;
    g_addr_and_trig_eval    = prev_and;
    g_addr_nor_trig_eval    = prev_nor;
    g_addr_or_trig_eval     = prev_or;
    g_addr_is_major_eval    = prev_major;
    g_addr_has_idea_eval    = prev_idea;
    g_fn_idea_is_char_token = prev_char_tok;
    g_off_gs_tag_to_idx     = prev_off_tag;
    g_off_gs_countries      = prev_off_ctry;

    delete lf_bar; delete[] lf_a1; delete[] lf_a2; delete[] lf_b1; delete[] lf_b2;
    delete[] fake_gs; delete[] fake_idea_db; delete[] ctry_src; delete[] politics; delete[] idea_def;
    return ok;
}

}
