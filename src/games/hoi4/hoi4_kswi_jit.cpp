#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>

#include "hoi4_kswi_jit.h"
#include "hoi4_sigs.h"
#include "compat_shield.h"
#include "hook_util.h"
#include "kswi_bitset.h"
#include "sig_engine.h"
#include "virtual_arena.h"
#include "x64_len_dec.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace hoi4_accel {

namespace {

// ============================================================================
// Common Helpers, Function Signatures & Shared Runtime State
// ============================================================================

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

using FnRtlAddGrowableFunctionTable    = DWORD(NTAPI*)(PVOID*, PRUNTIME_FUNCTION, DWORD, DWORD, ULONG_PTR, ULONG_PTR);
using FnRtlGrowFunctionTable           = VOID(NTAPI*)(PVOID, DWORD);
using FnRtlDeleteGrowableFunctionTable = VOID(NTAPI*)(PVOID);

// Host PE bounds & resolved game globals
uintptr_t             g_host_lo              = 0u;
uintptr_t             g_host_hi              = 0u;
const uint8_t* const* g_gamestate_slot       = nullptr;
const uint8_t* const* g_country_tag_mgr_slot = nullptr;
const uint8_t*        g_prof_enabled_slot    = nullptr;
const uint8_t*        g_trig_log_slot        = nullptr;
const uint32_t*       g_hoi4_tls_index_slot  = nullptr;

// Resolved struct offsets (with verified defaults)
uint32_t g_off_gs_tag_to_idx     = 0x340u;
uint32_t g_off_gs_countries      = 0x310u;
uint32_t g_off_country_tech      = 0xF60u;
uint32_t g_off_tech_id           = 0x38u;
uint32_t g_off_ctech_entries_ptr = 0x88u;
uint32_t g_off_ctech_entries_cnt = 0x94u;
uint32_t g_off_entry_status      = 0x170u;

// Resolved trigger vtable entry points for Layer-2 JIT matching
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

// Resolved CAddOffsiteBuildingEffect identity (RTTI)
uintptr_t g_add_offsite_bldg_vtbl = 0u;
uintptr_t g_add_offsite_bldg_v13  = 0u;

// Original hooked function trampolines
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

bool g_flag_mutators_hooked  = false;
bool g_trade_coalesce_active = false;

// Global epochs & telemetry counters (cache-line isolated to prevent cross-core false sharing)
alignas(64) std::atomic<uint32_t> g_session_epoch{1u};
alignas(64) std::atomic<uint64_t> g_flag_epoch{1u};

alignas(64) std::atomic<uint64_t> g_stat_l2_jit_hits{0u};
alignas(64) std::atomic<uint64_t> g_stat_l2_jit_compiled{0u};
alignas(64) std::atomic<uint64_t> g_stat_l2_jit_leaves_inlined{0u};
alignas(64) std::atomic<uint64_t> g_stat_flag_kswi_hits{0u};
alignas(64) std::atomic<uint64_t> g_stat_flag_kswi_misses{0u};
alignas(64) std::atomic<uint64_t> g_stat_idea_sse2_hits{0u};
alignas(64) std::atomic<uint64_t> g_stat_trade_coalesce_saved{0u};
alignas(64) std::atomic<uint64_t> g_stat_trade_coalesce_flushes{0u};
alignas(64) std::atomic<uint64_t> g_stat_meta_scope_bypasses{0u};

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
    if (!gs || raw_tag <= 0) return nullptr;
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

// Baseline SSE2 pointer array scan (ZERO SSE4.1, ZERO AVX2, unaligned loads only)
uint8_t __fastcall ScanPtrArraySse2U8(const void* const* arr, int32_t count, const void* target) noexcept {
    if (!arr || count <= 0) return 0u;
    const uint64_t key = reinterpret_cast<uint64_t>(target);
    const __m128i needle = _mm_set1_epi64x(static_cast<long long>(key));
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 2));
        const int m0 = _mm_movemask_epi8(_mm_cmpeq_epi32(v0, needle));
        const int m1 = _mm_movemask_epi8(_mm_cmpeq_epi32(v1, needle));
        if ((m0 & 0x00FF) == 0x00FF || (m0 & 0xFF00) == 0xFF00 ||
            (m1 & 0x00FF) == 0x00FF || (m1 & 0xFF00) == 0xFF00) {
            return 1u;
        }
    }
    for (; i + 2 <= count; i += 2) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i));
        const int m = _mm_movemask_epi8(_mm_cmpeq_epi32(v, needle));
        if ((m & 0x00FF) == 0x00FF || (m & 0xFF00) == 0xFF00) {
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

// Dynamically resolves CAddOffsiteBuildingEffect vtable & v[13] via MSVC x64 RTTI prefix scan
// (handles anonymous namespace hash changes across game builds with zero hardcoded RVAs).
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

    // Locate MSVC x64 RTTICompleteObjectLocator (24 bytes):
    // +0x00 signature==1, +0x04 offset==0, +0x08 cdOffset==0, +0x0C pTypeDescriptor==td_rva, +0x14 pSelf==col_rva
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

// ============================================================================
// C1. Layer-2 W^X Bool-Trigger JIT (65,536-slot 4-Way + Flattening + 8 Leaves)
// ============================================================================

bool NeedsJccErratumPad() noexcept {
    static std::atomic<int> s_needs{-1};
    const int cached = s_needs.load(std::memory_order_acquire);
    if (cached >= 0) return cached != 0;
    int regs[4]{};
    __cpuidex(regs, 0, 0);
    char vendor[13]{};
    std::memcpy(vendor + 0, &regs[1], 4);
    std::memcpy(vendor + 4, &regs[3], 4);
    std::memcpy(vendor + 8, &regs[2], 4);
    bool needs = false;
    if (std::strcmp(vendor, "GenuineIntel") == 0 && regs[0] >= 1) {
        __cpuidex(regs, 1, 0);
        const uint32_t eax = static_cast<uint32_t>(regs[0]);
        const uint32_t fam = (eax >> 8) & 0xFu;
        const uint32_t mod = ((eax >> 4) & 0xFu) | (((eax >> 16) & 0xFu) << 4);
        if (fam == 6u && (mod == 0x4Eu || mod == 0x55u || mod == 0x5Eu || mod == 0x8Eu ||
                          mod == 0x9Eu || mod == 0xA5u || mod == 0xA6u)) {
            needs = true;
        }
    }
    s_needs.store(needs ? 1 : 0, std::memory_order_release);
    return needs;
}

struct L2JitSlab {
    eng::mem::WxDualMap mem{};
    uint8_t*            rw_base = nullptr;
    uint8_t*            rx_base = nullptr;
    size_t              cap     = 0u;
    size_t              used    = 0u;

    PVOID               grow_tbl        = nullptr;
    RUNTIME_FUNCTION*   rf_arr          = nullptr;
    DWORD               rf_cnt          = 0u;
    DWORD               rf_max          = 0u;
    uint32_t            unwind_l2_rva   = 0u;
    uint32_t            unwind_leaf_rva = 0u;
};

struct UnwindInfoL2 {
    uint8_t  ver_flags;
    uint8_t  prolog_sz;
    uint8_t  code_cnt;
    uint8_t  frame_reg;
    uint16_t codes[4];
};

struct UnwindInfoLeaf {
    uint8_t ver_flags;
    uint8_t prolog_sz;
    uint8_t code_cnt;
    uint8_t frame_reg;
};

constexpr size_t kL2SlabBytes      = 4u * 1024u * 1024u;
constexpr size_t kL2MaxSlabs       = 12u;
constexpr DWORD  kL2MaxFuncsPerSlab = 16384u;

FnRtlAddGrowableFunctionTable    g_l2_rtl_add_gft  = nullptr;
FnRtlGrowFunctionTable           g_l2_rtl_grow_gft = nullptr;
FnRtlDeleteGrowableFunctionTable g_l2_rtl_del_gft  = nullptr;
bool                             g_l2_rtl_probed   = false;

SRWLOCK                 g_l2_slab_lock = SRWLOCK_INIT;
L2JitSlab*              g_l2_cur_slab  = nullptr;
std::vector<L2JitSlab*> g_l2_all_slabs;

void EnsureL2UnwindApisLocked() noexcept {
    if (g_l2_rtl_probed) return;
    g_l2_rtl_probed = true;
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    if (hNt) {
        g_l2_rtl_add_gft  = reinterpret_cast<FnRtlAddGrowableFunctionTable>(GetProcAddress(hNt, "RtlAddGrowableFunctionTable"));
        g_l2_rtl_grow_gft = reinterpret_cast<FnRtlGrowFunctionTable>(GetProcAddress(hNt, "RtlGrowFunctionTable"));
        g_l2_rtl_del_gft  = reinterpret_cast<FnRtlDeleteGrowableFunctionTable>(GetProcAddress(hNt, "RtlDeleteGrowableFunctionTable"));
    }
}

inline uint16_t MakeUnwindCode(uint8_t prolog_off, uint8_t op, uint8_t info) noexcept {
    return static_cast<uint16_t>(prolog_off) |
           static_cast<uint16_t>((op & 0x0Fu) << 8) |
           static_cast<uint16_t>((info & 0x0Fu) << 12);
}

L2JitSlab* CreateNewL2SlabLocked(size_t min_bytes) {
    if (g_l2_all_slabs.size() >= kL2MaxSlabs) return nullptr;
    const size_t sz = (min_bytes > kL2SlabBytes) ? ((min_bytes + 65535u) & ~size_t(65535u)) : kL2SlabBytes;
    auto* slab = new L2JitSlab();

    eng::mem::WxDualMap reg{};
    // Strict W^X dual-mapping: PAGE_READWRITE + PAGE_EXECUTE_READ (zero RWX, zero VirtualProtect race!)
    if (!eng::mem::AllocWxDualMap(sz, true, reg, true) || !reg.rx_base || !reg.rw_base || !reg.wx_dual) {
        delete slab;
        return nullptr;
    }

    slab->mem     = reg;
    slab->rw_base = reg.rw_base;
    slab->rx_base = reg.rx_base;
    slab->cap     = reg.size;

    // Matches L2 prologue: endbr64(4); push rbx(5); push rsi(6); push rdi(7); sub rsp, 0x20(11)
    UnwindInfoL2 uil2{};
    uil2.ver_flags = 1u;
    uil2.prolog_sz = 11u;
    uil2.code_cnt  = 4u;
    uil2.frame_reg = 0u;
    uil2.codes[0]  = MakeUnwindCode(11u, 2u, (0x20u / 8u) - 1u); // UWOP_ALLOC_SMALL 0x20
    uil2.codes[1]  = MakeUnwindCode(7u,  0u, 7u);                // UWOP_PUSH_NONVOL RDI
    uil2.codes[2]  = MakeUnwindCode(6u,  0u, 6u);                // UWOP_PUSH_NONVOL RSI
    uil2.codes[3]  = MakeUnwindCode(5u,  0u, 3u);                // UWOP_PUSH_NONVOL RBX

    UnwindInfoLeaf uileaf{};
    uileaf.ver_flags = 1u;
    uileaf.prolog_sz = 0u;
    uileaf.code_cnt  = 0u;
    uileaf.frame_reg = 0u;

    slab->unwind_l2_rva = 0u;
    std::memcpy(slab->rw_base + 0u, &uil2, sizeof(uil2));
    slab->unwind_leaf_rva = 16u;
    std::memcpy(slab->rw_base + 16u, &uileaf, sizeof(uileaf));
    slab->used = 32u;

    eng::compat::RegisterSelfCodeRange(reinterpret_cast<uintptr_t>(slab->rx_base), slab->cap);

    EnsureL2UnwindApisLocked();
    if (g_l2_rtl_add_gft) {
        slab->rf_arr = new RUNTIME_FUNCTION[kL2MaxFuncsPerSlab]{};
        slab->rf_max = kL2MaxFuncsPerSlab;
        slab->rf_cnt = 0u;
        const uintptr_t rx_u = reinterpret_cast<uintptr_t>(slab->rx_base);
        if (g_l2_rtl_add_gft(&slab->grow_tbl, slab->rf_arr, 0u, slab->rf_max, rx_u, rx_u + slab->cap) != 0u) {
            delete[] slab->rf_arr;
            slab->rf_arr   = nullptr;
            slab->grow_tbl = nullptr;
        }
    }

    g_l2_all_slabs.push_back(slab);
    return slab;
}

void* CommitL2JitCode(const uint8_t* code_bytes, size_t len, bool is_leaf) {
    if (!code_bytes || len == 0u) return nullptr;
    AcquireSRWLockExclusive(&g_l2_slab_lock);
    size_t aligned = g_l2_cur_slab ? ((g_l2_cur_slab->used + 31u) & ~size_t(31u)) : 0u;
    if (!g_l2_cur_slab || aligned + len > g_l2_cur_slab->cap ||
        (g_l2_cur_slab->grow_tbl && g_l2_cur_slab->rf_cnt >= g_l2_cur_slab->rf_max)) {
        g_l2_cur_slab = CreateNewL2SlabLocked(len + 128u);
        if (!g_l2_cur_slab) {
            ReleaseSRWLockExclusive(&g_l2_slab_lock);
            return nullptr;
        }
        aligned = (g_l2_cur_slab->used + 31u) & ~size_t(31u);
    }

    uint8_t* const rw_dst = g_l2_cur_slab->rw_base + aligned;
    uint8_t* const rx_dst = g_l2_cur_slab->rx_base + aligned;
    std::memcpy(rw_dst, code_bytes, len);
    g_l2_cur_slab->used = aligned + len;
    FlushInstructionCache(GetCurrentProcess(), rx_dst, len);

    if (g_l2_cur_slab->grow_tbl && g_l2_cur_slab->rf_arr && g_l2_cur_slab->rf_cnt < g_l2_cur_slab->rf_max) {
        RUNTIME_FUNCTION& rf = g_l2_cur_slab->rf_arr[g_l2_cur_slab->rf_cnt++];
        rf.BeginAddress = static_cast<DWORD>(aligned);
        rf.EndAddress   = static_cast<DWORD>(aligned + len);
        rf.UnwindData   = is_leaf ? g_l2_cur_slab->unwind_leaf_rva : g_l2_cur_slab->unwind_l2_rva;
        if (g_l2_rtl_grow_gft) {
            g_l2_rtl_grow_gft(g_l2_cur_slab->grow_tbl, g_l2_cur_slab->rf_cnt);
        }
    }

    ReleaseSRWLockExclusive(&g_l2_slab_lock);
    return rx_dst;
}

// Compact x86-64 emitter with rel32 labels, cold block out-of-line stubs, and JCC erratum mitigation.
struct L2Asm {
    static constexpr uint8_t RAX = 0u;
    static constexpr uint8_t RCX = 1u;
    static constexpr uint8_t RDX = 2u;
    static constexpr uint8_t RBX = 3u;
    static constexpr uint8_t RSI = 6u;
    static constexpr uint8_t RDI = 7u;
    static constexpr uint8_t R8  = 8u;

    static constexpr uint8_t CC_E  = 0x84u; // jz / je
    static constexpr uint8_t CC_NE = 0x85u; // jnz / jne
    static constexpr uint8_t CC_AE = 0x83u; // jae / jnb (unsigned >=)
    static constexpr uint8_t CC_LE = 0x8Eu; // jle (signed <=)
    static constexpr uint8_t CC_G  = 0x8Fu; // jg  (signed >)

    struct Fixup {
        size_t   disp32_off;
        uint32_t label_id;
    };

    std::vector<uint8_t> code;
    std::vector<size_t>  labels;
    std::vector<Fixup>   fixups;
    bool                 pad_jcc_erratum = NeedsJccErratumPad();
    bool                 failed          = false;

    static constexpr size_t kUnbound = ~size_t(0u);

    uint32_t NewLabel() {
        const uint32_t id = static_cast<uint32_t>(labels.size());
        labels.push_back(kUnbound);
        return id;
    }

    void Bind(uint32_t lbl) {
        if (lbl < labels.size()) {
            labels[lbl] = code.size();
        }
    }

    void B(uint8_t b0) { code.push_back(b0); }
    void B(uint8_t b0, uint8_t b1) { code.push_back(b0); code.push_back(b1); }
    void B(uint8_t b0, uint8_t b1, uint8_t b2) { code.push_back(b0); code.push_back(b1); code.push_back(b2); }
    void B(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) {
        code.push_back(b0); code.push_back(b1); code.push_back(b2); code.push_back(b3);
    }
    void B(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4) {
        code.push_back(b0); code.push_back(b1); code.push_back(b2); code.push_back(b3); code.push_back(b4);
    }

    void I32(int32_t v) {
        const uint32_t u = static_cast<uint32_t>(v);
        B(static_cast<uint8_t>(u & 0xFFu),
          static_cast<uint8_t>((u >> 8) & 0xFFu),
          static_cast<uint8_t>((u >> 16) & 0xFFu),
          static_cast<uint8_t>((u >> 24) & 0xFFu));
    }

    void U64(uint64_t u) {
        I32(static_cast<int32_t>(u & 0xFFFFFFFFu));
        I32(static_cast<int32_t>(u >> 32));
    }

    void GuardJccBoundary(size_t insn_len) {
        if (!pad_jcc_erratum) return;
        const size_t pos = code.size();
        const size_t end = pos + insn_len;
        if ((end & 31u) == 0u || ((pos >> 5) != ((end - 1u) >> 5))) {
            size_t pad = 32u - (pos & 31u);
            while (pad > 0u) {
                B(0x90u);
                --pad;
            }
        }
    }

    void EmitJmp(uint32_t lbl) {
        GuardJccBoundary(5u);
        B(0xE9u);
        fixups.push_back({code.size(), lbl});
        I32(0);
    }

    void EmitJcc(uint8_t cc2, uint32_t lbl) {
        GuardJccBoundary(6u);
        B(0x0Fu, cc2);
        fixups.push_back({code.size(), lbl});
        I32(0);
    }

    bool ResolveFixups() {
        if (failed) return false;
        for (const Fixup& fx : fixups) {
            if (fx.label_id >= labels.size() || labels[fx.label_id] == kUnbound) {
                failed = true;
                return false;
            }
            const intptr_t rel = static_cast<intptr_t>(labels[fx.label_id]) -
                                 static_cast<intptr_t>(fx.disp32_off + 4u);
            if (rel < -2147483647LL || rel > 2147483647LL) {
                failed = true;
                return false;
            }
            const int32_t r32 = static_cast<int32_t>(rel);
            std::memcpy(code.data() + fx.disp32_off, &r32, 4u);
        }
        return true;
    }

    // Emits REX (if needed) + op + ModRM + disp for base in {RAX,RCX,RDX,RBX,RSI,RDI,R8} (never RSP/RBP)
    void EmitRmDisp(bool rex_w, uint8_t op, uint8_t reg_field, uint8_t base, int32_t disp) {
        const uint8_t rex = static_cast<uint8_t>(
            (rex_w ? 0x48u : 0x40u) | ((reg_field >> 3) << 2) | (base >> 3));
        if (rex != 0x40u) B(rex);
        B(op);
        const uint8_t r3 = static_cast<uint8_t>((reg_field & 7u) << 3);
        const uint8_t b3 = static_cast<uint8_t>(base & 7u);
        if (disp == 0) {
            B(static_cast<uint8_t>(0x00u | r3 | b3));
        } else if (disp >= -128 && disp <= 127) {
            B(static_cast<uint8_t>(0x40u | r3 | b3), static_cast<uint8_t>(static_cast<int8_t>(disp)));
        } else {
            B(static_cast<uint8_t>(0x80u | r3 | b3));
            I32(disp);
        }
    }

    void MovR64Imm64(uint8_t dst, uint64_t imm) {
        const uint8_t rex = static_cast<uint8_t>(0x48u | (dst >> 3));
        B(rex, static_cast<uint8_t>(0xB8u + (dst & 7u)));
        U64(imm);
    }

    void MovR64Mem(uint8_t dst, uint8_t base, int32_t disp) {
        EmitRmDisp(true, 0x8Bu, dst, base, disp);
    }

    void MovR32Mem(uint8_t dst, uint8_t base, int32_t disp) {
        EmitRmDisp(false, 0x8Bu, dst, base, disp);
    }

    void CmpMem32Imm32(uint8_t base, int32_t disp, int32_t imm) {
        if (imm >= -128 && imm <= 127) {
            EmitRmDisp(false, 0x83u, 7u, base, disp);
            B(static_cast<uint8_t>(static_cast<int8_t>(imm)));
        } else {
            EmitRmDisp(false, 0x81u, 7u, base, disp);
            I32(imm);
        }
    }

    void CmpMem64Zero(uint8_t base, int32_t disp) {
        EmitRmDisp(true, 0x83u, 7u, base, disp);
        B(0x00u);
    }

    void CmpMem8Imm8(uint8_t base, int32_t disp, uint8_t imm) {
        EmitRmDisp(false, 0x80u, 7u, base, disp);
        B(imm);
    }

    void EmitPrologue() {
        B(0xF3u, 0x0Fu, 0x1Eu, 0xFAu); // endbr64 (4)
        B(0x53u);                      // push rbx (5)
        B(0x56u);                      // push rsi (6)
        B(0x57u);                      // push rdi (7)
        B(0x48u, 0x83u, 0xECu, 0x20u); // sub rsp, 0x20 (11)
        B(0x48u, 0x89u, 0xD3u);        // mov rbx, rdx (scope)
        B(0x31u, 0xF6u);               // xor esi, esi (CCountry* = nullptr)
        B(0x31u, 0xFFu);               // xor edi, edi (CGameState* = nullptr)
    }

    void EmitEpilogue() {
        B(0x48u, 0x83u, 0xC4u, 0x20u); // add rsp, 0x20
        B(0x5Fu);                      // pop rdi
        B(0x5Eu);                      // pop rsi
        B(0x5Bu);                      // pop rbx
        B(0xC3u);                      // ret
    }
};

// Inspects tiny vtable stub bytes to verify exact behavior without hardcoding extra RVAs.
bool IsRetFalseStub(uintptr_t fn) noexcept {
    if (fn == 0u) return false;
    if (g_addr_trig_ret_false != 0u && fn == g_addr_trig_ret_false) return true;
    const auto* p = reinterpret_cast<const uint8_t*>(fn);
    // xor al, al; ret (32 C0 C3 / 30 C0 C3) or xor eax, eax; ret (33 C0 C3 / 31 C0 C3)
    return ((p[0] == 0x32u || p[0] == 0x30u || p[0] == 0x33u || p[0] == 0x31u) &&
            p[1] == 0xC0u && p[2] == 0xC3u);
}

bool IsReqZeroStub(uintptr_t fn) noexcept {
    if (fn == 0u) return false;
    if (g_addr_trig_req_zero != 0u && fn == g_addr_trig_req_zero) return true;
    const auto* p = reinterpret_cast<const uint8_t*>(fn);
    return ((p[0] == 0x33u || p[0] == 0x31u) && p[1] == 0xC0u && p[2] == 0xC3u);
}

bool IsReqCountryStub(uintptr_t fn) noexcept {
    if (fn < 0x10000ULL) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(fn);
    // mov eax, 4; ret -> B8 04 00 00 00 C3
    return p[0] == 0xB8u && p[1] == 0x04u && p[2] == 0x00u &&
           p[3] == 0x00u && p[4] == 0x00u && p[5] == 0xC3u;
}

// Verifies v[23] contains `add rcx, 0x170` (48 81 C1 70 01 00 00) within first 48 bytes.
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

// Resolves immutable static country tag ID at leaf + 0x170 during JIT compilation.
// Does NOT bake tag_to_idx[tag] — country index resolution always happens at runtime.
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
    L2Asm                          a;
    std::vector<ColdFallbackStub>  cold_stubs;
    uint32_t                       nodes_emitted  = 0u;
    uint32_t                       leaves_inlined = 0u;
    bool                           needs_country  = false;

    static constexpr uint32_t kMaxDepth = 6u;
    static constexpr uint32_t kMaxNodes = 64u;

    uint32_t AddColdV3(uintptr_t child_ptr, uintptr_t v3_fn, uint32_t true_lbl, uint32_t false_lbl) {
        const uint32_t lbl = a.NewLabel();
        cold_stubs.push_back({lbl, child_ptr, v3_fn, true_lbl, false_lbl});
        return lbl;
    }

    // Pre-scan to see if any flattened leaf will use hoisted CCountry* in rsi / CGameState* in rdi.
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

    // Resolves immutable `target_tag` -> runtime `target_idx` in RCX (zero-extended)
    // and live `CCountry*` in RDX (`[rdx + 0x484] > 0`), else jumps to `cold_lbl`.
    // Requires RDI = non-null CGameState*. Clobbers ONLY RAX, RCX, RDX.
    void EmitResolveTargetTagAndAlive(uint32_t target_tag, uint32_t cold_lbl) {
        a.CmpMem32Imm32(L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu),
                        static_cast<int32_t>(target_tag));
        a.EmitJcc(L2Asm::CC_LE, cold_lbl);
        a.MovR64Mem(L2Asm::RAX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
        a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
        a.EmitJcc(L2Asm::CC_E, cold_lbl);
        a.MovR32Mem(L2Asm::RCX, L2Asm::RAX, static_cast<int32_t>(target_tag * 4u)); // ecx = tag_to_idx[target_tag]
        a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries + 0x0Cu));
        a.B(0x85u, 0xD2u); // test edx, edx
        a.EmitJcc(L2Asm::CC_LE, cold_lbl);
        a.B(0x39u, 0xD1u); // cmp ecx, edx
        a.EmitJcc(L2Asm::CC_AE, cold_lbl);
        a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries));
        a.B(0x48u, 0x85u, 0xD2u); // test rdx, rdx
        a.EmitJcc(L2Asm::CC_E, cold_lbl);
        a.B(0x48u, 0x8Bu, 0x14u, 0xCAu); // mov rdx, [rdx + rcx*8]
        a.B(0x48u, 0x85u, 0xD2u); // test rdx, rdx
        a.EmitJcc(L2Asm::CC_E, cold_lbl);
        a.CmpMem32Imm32(L2Asm::RDX, 0x484, 0);
        a.EmitJcc(L2Asm::CC_LE, cold_lbl);
    }

    // Attempts to inline one of the 8 verified pure read-only leaf triggers.
    bool TryEmitInlinedLeaf(const uint8_t* leaf,
                            uintptr_t vt,
                            uintptr_t v3,
                            uintptr_t v22,
                            uint32_t true_lbl,
                            uint32_t false_lbl) {
        if (!needs_country || !g_gamestate_slot || v3 != g_addr_trigger_is_valid || v22 == 0u) {
            return false;
        }
        const uintptr_t leaf_u = reinterpret_cast<uintptr_t>(leaf);

        // 1. CIsMajorTrigger (0x03FA290): country->+0x145A == *(uint8_t*)(leaf + 0x58)
        if (v22 == g_addr_is_major_eval) {
            const uint8_t expected = *reinterpret_cast<const uint8_t*>(leaf + 0x58);
            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.CmpMem8Imm8(L2Asm::RSI, 0x145A, expected);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        // 2. CHasTechTrigger (0x03F7720): tech = *(leaf+0x68), [tech+0x40]!=0, entry = [tm+0x88][id-1], [entry+0x170]==4
        if (v22 == g_addr_has_tech_eval) {
            const uint8_t* const tech = *reinterpret_cast<const uint8_t* const*>(leaf + 0x68);
            if (reinterpret_cast<uintptr_t>(tech) < 0x10000ULL) return false;
            if (*reinterpret_cast<const uint8_t*>(tech + 0x40) == 0u) return false;
            const int32_t tech_id = *reinterpret_cast<const int32_t*>(tech + g_off_tech_id);
            if (tech_id < 1 || tech_id > 65535) return false;
            const int32_t idx = tech_id - 1;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, static_cast<int32_t>(g_off_country_tech));
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.CmpMem32Imm32(L2Asm::RAX, static_cast<int32_t>(g_off_ctech_entries_cnt), idx);
            a.EmitJcc(L2Asm::CC_LE, false_lbl); // entries_cnt <= idx -> not researched
            a.MovR64Mem(L2Asm::RCX, L2Asm::RAX, static_cast<int32_t>(g_off_ctech_entries_ptr));
            a.B(0x48u, 0x85u, 0xC9u); // test rcx, rcx
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RCX, idx * 8);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.CmpMem32Imm32(L2Asm::RAX, static_cast<int32_t>(g_off_entry_status), 4);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        // 3. CHasGovernmentTrigger (0x03F4C20): static ideology = *(leaf+0x58) -> [pol+0xD0]->+0x18->+0x08 == [ideo+0x08]
        if (v22 == g_addr_has_gov_eval) {
            const uint8_t* const ideo = *reinterpret_cast<const uint8_t* const*>(leaf + 0x58);
            if (reinterpret_cast<uintptr_t>(ideo) < 0x10000ULL) return false;
            const int32_t expected_id = *reinterpret_cast<const int32_t*>(ideo + 0x08);

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0xF90);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0xD0);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0x18);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.CmpMem32Imm32(L2Asm::RAX, 0x08, expected_id);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        // 4. CIsNeighborOfTrigger (0x03FA2C0): [country+0x107C]>target_idx && byte [[country+0x1070]+target_idx] != 0
        if (v22 == g_addr_is_neighbor_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl); // rcx = runtime target_idx, rdx = target_country
            a.MovR32Mem(L2Asm::RAX, L2Asm::RSI, 0x107C);
            a.B(0x39u, 0xC8u); // cmp eax, ecx
            a.EmitJcc(L2Asm::CC_LE, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0x1070);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x80u, 0x3Cu, 0x08u, 0x00u); // cmp byte ptr [rax + rcx], 0
            a.EmitJcc(L2Asm::CC_NE, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        // 5. CHasWarWithTrigger (0x03F82B0): rel=[[country+0xF88]+8][target_idx]; w=[rel+0x2E8]; w && [w+0x49]==0
        if (v22 == g_addr_has_war_with_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl); // rcx = runtime target_idx, rdx = target_country
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0xF88);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR32Mem(L2Asm::RDX, L2Asm::RAX, 0x14);
            a.B(0x39u, 0xCAu); // cmp edx, ecx
            a.EmitJcc(L2Asm::CC_LE, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0x08);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x48u, 0x8Bu, 0x04u, 0xC8u); // mov rax, [rax + rcx*8]
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RAX, 0x2E8);
            a.B(0x48u, 0x85u, 0xC0u); // test rax, rax
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.CmpMem8Imm8(L2Asm::RAX, 0x49, 0u);
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        // 6. COriginalTagTrigger (0x03FB750): IsSameCountry(orig(src_country), orig(tgt_country))
        if (v22 == g_addr_orig_tag_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl    = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            const uint32_t have_tgt_l  = a.NewLabel();
            const uint32_t have_src_l  = a.NewLabel();

            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl); // rdx = runtime target_country

            // ecx = (rdx->+0x130C > 0) ? rdx->+0x130C : rdx->+0x08
            a.MovR32Mem(L2Asm::RCX, L2Asm::RDX, 0x130C);
            a.B(0x85u, 0xC9u); // test ecx, ecx
            a.EmitJcc(L2Asm::CC_G, have_tgt_l);
            a.MovR32Mem(L2Asm::RCX, L2Asm::RDX, 0x08);
            a.Bind(have_tgt_l);

            // eax = (rsi->+0x130C > 0) ? rsi->+0x130C : rsi->+0x08
            a.MovR32Mem(L2Asm::RAX, L2Asm::RSI, 0x130C);
            a.B(0x85u, 0xC0u); // test eax, eax
            a.EmitJcc(L2Asm::CC_G, have_src_l);
            a.MovR32Mem(L2Asm::RAX, L2Asm::RSI, 0x08);
            a.Bind(have_src_l);

            // Fast equality check
            a.B(0x39u, 0xC8u); // cmp eax, ecx
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.B(0x85u, 0xC0u); // test eax, eax
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.B(0x85u, 0xC9u); // test ecx, ecx
            a.EmitJcc(L2Asm::CC_E, false_lbl);

            // Resolve tag_to_idx[eax] == tag_to_idx[ecx] (exact IsSameCountry)
            a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu));
            a.B(0x85u, 0xD2u); // test edx, edx
            a.EmitJcc(L2Asm::CC_LE, cold_lbl);
            a.B(0x39u, 0xD0u); // cmp eax, edx
            a.EmitJcc(L2Asm::CC_AE, cold_lbl);
            a.B(0x39u, 0xD1u); // cmp ecx, edx
            a.EmitJcc(L2Asm::CC_AE, cold_lbl);
            a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
            a.B(0x48u, 0x85u, 0xD2u); // test rdx, rdx
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x8Bu, 0x04u, 0x82u); // mov eax, [rdx + rax*4]
            a.B(0x8Bu, 0x0Cu, 0x8Au); // mov ecx, [rdx + rcx*4]
            a.B(0x39u, 0xC8u);        // cmp eax, ecx
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        // 7. CTagTrigger (0x03FCCB0): plain country scope (scope+0x60==0 && scope+0x50==0 && scope+0x08>0)
        if (v22 == g_addr_tag_eval) {
            const uintptr_t v23 = *reinterpret_cast<const uintptr_t*>(vt + 0xB8u);
            uint32_t target_tag = 0u;
            if (!TryResolveStaticTagTarget(leaf, v23, target_tag)) return false;

            const uint32_t cold_lbl = AddColdV3(leaf_u, v3, true_lbl, false_lbl);
            a.CmpMem64Zero(L2Asm::RBX, 0x60);
            a.EmitJcc(L2Asm::CC_NE, cold_lbl);
            a.CmpMem64Zero(L2Asm::RBX, 0x50);
            a.EmitJcc(L2Asm::CC_NE, cold_lbl);
            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi (implies scope+8 > 0 and rdi != null)
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            EmitResolveTargetTagAndAlive(target_tag, cold_lbl); // ecx = runtime target_idx

            a.MovR32Mem(L2Asm::RAX, L2Asm::RBX, 0x08);
            a.B(0x3Du); a.I32(static_cast<int32_t>(target_tag)); // cmp eax, target_tag
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu));
            a.B(0x39u, 0xD0u); // cmp eax, edx
            a.EmitJcc(L2Asm::CC_AE, cold_lbl);
            a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
            a.B(0x48u, 0x85u, 0xD2u); // test rdx, rdx
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.B(0x8Bu, 0x04u, 0x82u); // mov eax, [rdx + rax*4]
            a.B(0x39u, 0xC8u);        // cmp eax, ecx (compare against runtime target_idx!)
            a.EmitJcc(L2Asm::CC_E, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        // 8. Static CHasIdeaTrigger (0x03F4CD0): non-char static idea (byte[+0x198]==1, idea->+0x38!=0)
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
            a.B(0x48u, 0x85u, 0xF6u); // test rsi, rsi
            a.EmitJcc(L2Asm::CC_E, cold_lbl);
            a.MovR64Mem(L2Asm::RAX, L2Asm::RSI, 0xF90); // CPolitics*
            a.B(0x48u, 0x85u, 0xC0u);                   // test rax, rax
            a.EmitJcc(L2Asm::CC_E, false_lbl);
            a.MovR32Mem(L2Asm::RDX, L2Asm::RAX, 0x5C);  // count
            a.B(0x85u, 0xD2u);                          // test edx, edx
            a.EmitJcc(L2Asm::CC_LE, false_lbl);
            a.MovR64Mem(L2Asm::RCX, L2Asm::RAX, 0x50);  // arr
            a.MovR64Imm64(L2Asm::R8, reinterpret_cast<uint64_t>(idea_ptr));
            a.MovR64Imm64(L2Asm::RAX, reinterpret_cast<uint64_t>(&ScanPtrArraySse2U8));
            a.B(0xFFu, 0xD0u);                          // call rax
            a.B(0x84u, 0xC0u);                          // test al, al
            a.EmitJcc(L2Asm::CC_NE, true_lbl);
            a.EmitJmp(false_lbl);
            ++leaves_inlined;
            return true;
        }

        return false;
    }

    // Emits a single child node strictly in-order, jumping to `true_lbl` or `false_lbl`.
    bool EmitNode(const uint8_t* node, uint32_t true_lbl, uint32_t false_lbl, uint32_t depth, bool is_root_bool, uint8_t root_mode) {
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

        // Check if this node is a flattenable boolean composite (AND / NOR / OR)
        bool is_bool = is_root_bool;
        uint8_t bmode = root_mode;
        if (!is_bool && depth < kMaxDepth && v3 == g_addr_trigger_is_valid && IsReqZeroStub(v14) &&
            (*reinterpret_cast<const uint32_t*>(node + 0x24) & 0x800u) == 0u) {
            if (g_addr_and_trig_eval && v22 == g_addr_and_trig_eval)      { is_bool = true; bmode = 0u; }
            else if (g_addr_nor_trig_eval && v22 == g_addr_nor_trig_eval) { is_bool = true; bmode = 1u; }
            else if (g_addr_or_trig_eval && v22 == g_addr_or_trig_eval)   { is_bool = true; bmode = 2u; }
        }

        if (is_bool) {
            const int32_t count = *reinterpret_cast<const int32_t*>(node + 0x14);
            if (count <= 0) {
                a.EmitJmp((bmode == 2u) ? false_lbl : true_lbl);
                return true;
            }
            if (count > static_cast<int32_t>(kMaxNodes)) return false;
            const auto* const* arr = *reinterpret_cast<const uint8_t* const* const*>(node + 0x08);
            if (reinterpret_cast<uintptr_t>(arr) < 0x10000ULL) return false;
            if (nodes_emitted + static_cast<uint32_t>(count) > kMaxNodes) {
                // Too large to flatten inner composite — emit direct call if non-root
                if (!is_root_bool) {
                    ++nodes_emitted;
                    a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
                    a.B(0x48u, 0x89u, 0xDAu); // mov rdx, rbx
                    a.MovR64Imm64(L2Asm::RAX, v22);
                    a.B(0xFFu, 0xD0u);        // call rax
                    a.B(0x84u, 0xC0u);        // test al, al
                    a.EmitJcc(L2Asm::CC_NE, true_lbl);
                    a.EmitJmp(false_lbl);
                    return true;
                }
                return false;
            }

            // Emit children strictly left-to-right (0 .. count-1)
            for (int32_t i = 0; i < count; ++i) {
                const uint8_t* ch = arr[i];
                if (!ch || reinterpret_cast<uintptr_t>(ch) < 0x10000ULL) return false;
                if (IsPointerOnCurrentStack(reinterpret_cast<uintptr_t>(ch))) return false;
                const uintptr_t ch_vt = *reinterpret_cast<const uintptr_t*>(ch);
                if (ch_vt < 0x10000ULL) return false;
                const uintptr_t ch_v2 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0x10u);
                const uintptr_t ch_v3 = *reinterpret_cast<const uintptr_t*>(ch_vt + 0x18u);
                if (!IsValidHostCodePtr(ch_v2) || !IsValidHostCodePtr(ch_v3)) return false;

                const bool is_last = (i + 1 == count);
                const uint32_t next_lbl = is_last ? ((bmode == 2u) ? false_lbl : true_lbl) : a.NewLabel();

                if (IsRetFalseStub(ch_v2)) {
                    // v[2] statically returns false: elide v[2] call completely!
                    uint32_t ch_t = 0u;
                    uint32_t ch_f = 0u;
                    if (bmode == 0u) { // AND: true -> next, false -> false_lbl
                        ch_t = next_lbl;
                        ch_f = false_lbl;
                    } else if (bmode == 1u) { // NOR: true -> false_lbl, false -> next
                        ch_t = false_lbl;
                        ch_f = next_lbl;
                    } else { // OR: true -> true_lbl, false -> next
                        ch_t = true_lbl;
                        ch_f = next_lbl;
                    }
                    if (!EmitNode(ch, ch_t, ch_f, depth + 1u, false, 0u)) return false;
                } else {
                    // Rare custom v[2] (optional child): preserve exact vanilla semantics
                    ++nodes_emitted;
                    a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(ch));
                    a.B(0x48u, 0x89u, 0xDAu); // mov rdx, rbx
                    a.MovR64Imm64(L2Asm::RAX, ch_v3);
                    a.B(0xFFu, 0xD0u);        // call v[3]
                    a.B(0x84u, 0xC0u);        // test al, al
                    if (bmode == 0u) {
                        a.EmitJcc(L2Asm::CC_NE, next_lbl);
                    } else {
                        a.EmitJcc(L2Asm::CC_E, next_lbl);
                    }
                    a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(ch));
                    a.MovR64Imm64(L2Asm::RAX, ch_v2);
                    a.B(0xFFu, 0xD0u);        // call v[2]
                    a.B(0x84u, 0xC0u);        // test al, al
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

        // Flatten CScriptedTrigger (0x1441970): inner->v[3](inner, scope) == byte [this+0x58]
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
                const size_t   snap_code   = a.code.size();
                const size_t   snap_labels = a.labels.size();
                const size_t   snap_fixups = a.fixups.size();
                const size_t   snap_cold   = cold_stubs.size();
                const uint32_t snap_nodes  = nodes_emitted;
                const uint32_t snap_leaves = leaves_inlined;
                if (EmitNode(inner, sub_t, sub_f, depth + 1u, false, 0u)) {
                    return true;
                }
                a.code.resize(snap_code);
                a.labels.resize(snap_labels);
                a.fixups.resize(snap_fixups);
                cold_stubs.resize(snap_cold);
                nodes_emitted  = snap_nodes;
                leaves_inlined = snap_leaves;
            }
        }

        // Try inlining one of the 8 verified pure read-only leaf triggers
        ++nodes_emitted;
        if (TryEmitInlinedLeaf(node, vt, v3, v22, true_lbl, false_lbl)) {
            return true;
        }

        // Direct v[22] elision of CTrigger::IsValid (v[3]) when statically proven safe!
        if (g_addr_trigger_is_valid && v3 == g_addr_trigger_is_valid && IsValidHostCodePtr(v22)) {
            if (IsReqZeroStub(v14)) {
                a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
                a.B(0x48u, 0x89u, 0xDAu); // mov rdx, rbx
                a.MovR64Imm64(L2Asm::RAX, v22);
                a.B(0xFFu, 0xD0u);        // call v[22] directly!
                a.B(0x84u, 0xC0u);        // test al, al
                a.EmitJcc(L2Asm::CC_NE, true_lbl);
                a.EmitJmp(false_lbl);
                return true;
            }
            if (IsReqCountryStub(v14)) {
                const uint32_t cold_lbl = AddColdV3(reinterpret_cast<uintptr_t>(node), v3, true_lbl, false_lbl);
                a.CmpMem32Imm32(L2Asm::RBX, 0x08, 0);
                a.EmitJcc(L2Asm::CC_LE, cold_lbl);
                a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
                a.B(0x48u, 0x89u, 0xDAu); // mov rdx, rbx
                a.MovR64Imm64(L2Asm::RAX, v22);
                a.B(0xFFu, 0xD0u);        // call v[22] directly!
                a.B(0x84u, 0xC0u);        // test al, al
                a.EmitJcc(L2Asm::CC_NE, true_lbl);
                a.EmitJmp(false_lbl);
                return true;
            }
        }

        // General devirtualized fallback: call v[3](node, scope)
        a.MovR64Imm64(L2Asm::RCX, reinterpret_cast<uint64_t>(node));
        a.B(0x48u, 0x89u, 0xDAu); // mov rdx, rbx
        a.MovR64Imm64(L2Asm::RAX, v3);
        a.B(0xFFu, 0xD0u);        // call v[3]
        a.B(0x84u, 0xC0u);        // test al, al
        a.EmitJcc(L2Asm::CC_NE, true_lbl);
        a.EmitJmp(false_lbl);
        return true;
    }
};

FnBoolTrigEval CompileBoolTriggerL2(const uint8_t* root, uint8_t mode, uint32_t& out_leaves_inlined) {
    out_leaves_inlined = 0u;
    if (!root || mode > 2u) return nullptr;

    L2CompileCtx ctx;
    ctx.a.code.reserve(256u);

    uint32_t scan_budget = L2CompileCtx::kMaxNodes;
    ctx.needs_country = (g_gamestate_slot != nullptr) && ctx.ScanNeedsCountry(root, 0u, scan_budget);

    ctx.a.EmitPrologue();

    if (ctx.needs_country) {
        // Hoist CGameState* -> rdi and CCountry* -> rsi ONCE at entry (safe on non-country scopes: leaves rsi = 0)
        const uint32_t skip_ctry = ctx.a.NewLabel();
        ctx.a.MovR64Imm64(L2Asm::RAX, reinterpret_cast<uint64_t>(g_gamestate_slot));
        ctx.a.MovR64Mem(L2Asm::RDI, L2Asm::RAX, 0); // rdi = *g_gamestate_slot
        ctx.a.B(0x48u, 0x85u, 0xFFu);               // test rdi, rdi
        ctx.a.EmitJcc(L2Asm::CC_E, skip_ctry);
        ctx.a.MovR32Mem(L2Asm::RAX, L2Asm::RBX, 0x08); // eax = scope->country_tag
        ctx.a.B(0x85u, 0xC0u);                         // test eax, eax
        ctx.a.EmitJcc(L2Asm::CC_LE, skip_ctry);
        ctx.a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx + 0x0Cu));
        ctx.a.B(0x85u, 0xD2u);                         // test edx, edx
        ctx.a.EmitJcc(L2Asm::CC_LE, skip_ctry);
        ctx.a.B(0x39u, 0xD0u);                         // cmp eax, edx
        ctx.a.EmitJcc(L2Asm::CC_AE, skip_ctry);
        ctx.a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_tag_to_idx));
        ctx.a.B(0x48u, 0x85u, 0xD2u);                  // test rdx, rdx
        ctx.a.EmitJcc(L2Asm::CC_E, skip_ctry);
        ctx.a.B(0x8Bu, 0x04u, 0x82u);                  // mov eax, [rdx + rax*4]
        ctx.a.MovR32Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries + 0x0Cu));
        ctx.a.B(0x85u, 0xD2u);                         // test edx, edx
        ctx.a.EmitJcc(L2Asm::CC_LE, skip_ctry);
        ctx.a.B(0x39u, 0xD0u);                         // cmp eax, edx
        ctx.a.EmitJcc(L2Asm::CC_AE, skip_ctry);
        ctx.a.MovR64Mem(L2Asm::RDX, L2Asm::RDI, static_cast<int32_t>(g_off_gs_countries));
        ctx.a.B(0x48u, 0x85u, 0xD2u);                  // test rdx, rdx
        ctx.a.EmitJcc(L2Asm::CC_E, skip_ctry);
        ctx.a.B(0x48u, 0x8Bu, 0x34u, 0xC2u);           // mov rsi, [rdx + rax*8]
        ctx.a.Bind(skip_ctry);
    }

    const uint32_t true_lbl  = ctx.a.NewLabel();
    const uint32_t false_lbl = ctx.a.NewLabel();
    const uint32_t epi_lbl   = ctx.a.NewLabel();

    if (!ctx.EmitNode(root, true_lbl, false_lbl, 0u, true, mode)) {
        return nullptr;
    }

    ctx.a.Bind(true_lbl);
    ctx.a.B(0xB8u); ctx.a.I32(1); // mov eax, 1
    ctx.a.EmitJmp(epi_lbl);

    ctx.a.Bind(false_lbl);
    ctx.a.B(0x31u, 0xC0u);        // xor eax, eax

    ctx.a.Bind(epi_lbl);
    ctx.a.EmitEpilogue();

    // Emit out-of-line cold fallback stubs after the epilogue
    for (const ColdFallbackStub& st : ctx.cold_stubs) {
        ctx.a.Bind(st.entry_lbl);
        ctx.a.MovR64Imm64(L2Asm::RCX, st.child_ptr);
        ctx.a.B(0x48u, 0x89u, 0xDAu); // mov rdx, rbx
        ctx.a.MovR64Imm64(L2Asm::RAX, st.v3_fn);
        ctx.a.B(0xFFu, 0xD0u);        // call v[3]
        ctx.a.B(0x84u, 0xC0u);        // test al, al
        ctx.a.EmitJcc(L2Asm::CC_NE, st.true_lbl);
        ctx.a.EmitJmp(st.false_lbl);
    }

    if (!ctx.a.ResolveFixups()) return nullptr;
    void* const rx = CommitL2JitCode(ctx.a.code.data(), ctx.a.code.size(), false);
    if (!rx) return nullptr;

    out_leaves_inlined = ctx.leaves_inlined;
    return reinterpret_cast<FnBoolTrigEval>(rx);
}

// 65,536-slot 4-way set-associative table (16,384 sets × 4 ways)
constexpr size_t   kL2Sets          = 16384u;
constexpr size_t   kL2SetMask       = kL2Sets - 1u;
constexpr size_t   kL2Ways          = 4u;
constexpr uint16_t kL2HotThreshold  = 8u;

struct L2JitEntry {
    std::atomic<uint32_t>  seq{0u};      // seqlock: odd = writer active, even = stable
    uint32_t               count          = 0u;
    std::atomic<uintptr_t> code_ptr{0u}; // 0 = empty, 1 = uncompilable sentinel, >1 = RX fn
    uintptr_t              self_ptr       = 0u;
    uintptr_t              arr_ptr        = 0u;
    uint32_t               epoch_and_mode = 0u;
    uint32_t               pad_           = 0u;
};

struct alignas(64) L2JitSet {
    L2JitEntry ways[kL2Ways]{};
};

L2JitSet                          g_l2_table[kL2Sets]{};
alignas(64) std::atomic<uint16_t> g_l2_set_hits[kL2Sets]{};
SRWLOCK                           g_l2_table_lock = SRWLOCK_INIT;

__forceinline size_t HashL2Set(uintptr_t self_ptr, uint8_t mode) noexcept {
    const uint64_t x = (static_cast<uint64_t>(self_ptr) >> 4) ^ (static_cast<uint64_t>(mode) * 0x517CC1B727220A95ULL);
    return static_cast<size_t>((x * 0x9E3779B97F4A7C15ULL) >> 50) & kL2SetMask;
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
                              uint32_t cur_epoch) {
    const uint16_t hits = g_l2_set_hits[set_idx].fetch_add(1u, std::memory_order_relaxed) + 1u;
    if (hits >= kL2HotThreshold) {
        const uintptr_t sp = reinterpret_cast<uintptr_t>(self);
        const uint32_t  em = (cur_epoch << 2) | (static_cast<uint32_t>(mode) & 3u);
        FnBoolTrigEval  compiled_fn = nullptr;

        AcquireSRWLockExclusive(&g_l2_table_lock);
        const uint32_t lock_epoch = g_session_epoch.load(std::memory_order_acquire);
        if (lock_epoch == cur_epoch) {
            L2JitSet& set = g_l2_table[set_idx];
            int empty_way = -1;
            int found_way = -1;
            for (int w = 0; w < static_cast<int>(kL2Ways); ++w) {
                const uintptr_t cp = set.ways[w].code_ptr.load(std::memory_order_relaxed);
                if (cp == 0u) {
                    if (empty_way < 0) empty_way = w;
                } else if (set.ways[w].epoch_and_mode != em && (set.ways[w].epoch_and_mode >> 2) != cur_epoch) {
                    // Safe to reclaim stale-epoch slot (reset only happens on session boundary)
                    if (empty_way < 0) empty_way = w;
                } else if (set.ways[w].self_ptr == sp && set.ways[w].arr_ptr == arr &&
                           set.ways[w].count == static_cast<uint32_t>(count) &&
                           set.ways[w].epoch_and_mode == em) {
                    found_way = w;
                    break;
                }
            }

            if (found_way >= 0) {
                const uintptr_t cp = set.ways[found_way].code_ptr.load(std::memory_order_relaxed);
                if (cp > 1u) compiled_fn = reinterpret_cast<FnBoolTrigEval>(cp);
            } else if (empty_way >= 0) {
                uint32_t inlined = 0u;
                compiled_fn = CompileBoolTriggerL2(reinterpret_cast<const uint8_t*>(self), mode, inlined);
                L2JitEntry& slot = set.ways[empty_way];
                slot.seq.fetch_add(1u, std::memory_order_acq_rel);
                slot.code_ptr.store(0u, std::memory_order_release);
                slot.self_ptr       = sp;
                slot.arr_ptr        = arr;
                slot.count          = static_cast<uint32_t>(count);
                slot.epoch_and_mode = em;
                if (compiled_fn) {
                    slot.code_ptr.store(reinterpret_cast<uintptr_t>(compiled_fn), std::memory_order_release);
                    g_stat_l2_jit_compiled.fetch_add(1u, std::memory_order_relaxed);
                    if (inlined > 0u) {
                        g_stat_l2_jit_leaves_inlined.fetch_add(inlined, std::memory_order_relaxed);
                    }
                } else {
                    slot.code_ptr.store(1u, std::memory_order_release);
                }
                slot.seq.fetch_add(1u, std::memory_order_release);
            }
        }
        ReleaseSRWLockExclusive(&g_l2_table_lock);

        if (compiled_fn) {
            g_stat_l2_jit_hits.fetch_add(1u, std::memory_order_relaxed);
            return compiled_fn(self, scope);
        }
    }

    if (orig_fn) return orig_fn(self, scope);
    return EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
}

// ============================================================================
// C2. K-SWI FlagContainerIndex on CFlagContainer::Find (0x00D21700)
// ============================================================================

struct FlagHashEntry {
    uint32_t flag_id;
    int32_t  index; // -1 = empty
};

struct FlagContainerSlot {
    uintptr_t                  container_ptr = 0u;
    const uint8_t*             data_ptr      = nullptr;
    int32_t                    count         = 0;
    uint64_t                   epoch         = 0u;
    uint32_t                   mask          = 0u;
    eng::algo::Bitset256       bloom{};
    std::vector<FlagHashEntry> table;
};

struct FlagContainerTlsCache {
    static constexpr uint32_t kNumSlots = 16u;
    FlagContainerSlot slots[kNumSlots]{};
    uint32_t          next_victim = 0u;
    uint64_t          local_hits  = 0u;
    uint64_t          local_misses = 0u;
};

thread_local FlagContainerTlsCache t_flag_cache{};

__forceinline uint64_t MixFlagId64(uint32_t id) noexcept {
    uint64_t x = static_cast<uint64_t>(id) * 0x9E3779B97F4A7C15ULL;
    x ^= (x >> 30);
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= (x >> 27);
    return x;
}

__forceinline const uint8_t* FlagLinearScan(const uint8_t* data, int32_t count, uint32_t flag_id) noexcept {
    const uint8_t* p = data + 0x08;
    for (int32_t i = 0; i < count; ++i) {
        if (*reinterpret_cast<const uint32_t*>(p) == flag_id) {
            return data + static_cast<size_t>(i) * 0x30u;
        }
        p += 0x30u;
    }
    return nullptr;
}

void RebuildFlagSlot(FlagContainerSlot& slot,
                     uintptr_t container_ptr,
                     const uint8_t* data,
                     int32_t count,
                     uint64_t epoch) {
    uint32_t cap = 64u;
    const uint32_t min_cap = static_cast<uint32_t>(count) * 2u + 1u;
    while (cap < min_cap && cap < 65536u) {
        cap <<= 1u;
    }
    slot.table.assign(cap, FlagHashEntry{0u, -1});
    slot.bloom.Clear();
    slot.mask          = cap - 1u;
    slot.container_ptr = container_ptr;
    slot.data_ptr      = data;
    slot.count         = count;
    slot.epoch         = epoch;

    const uint32_t mask = slot.mask;
    FlagHashEntry* const tbl = slot.table.data();
    const uint8_t* p = data + 0x08;
    for (int32_t i = 0; i < count; ++i) {
        const uint32_t fid = *reinterpret_cast<const uint32_t*>(p);
        p += 0x30u;
        const uint64_t h = MixFlagId64(fid);
        slot.bloom.BloomInsert(h);
        uint32_t pos = static_cast<uint32_t>(h) & mask;
        while (tbl[pos].index >= 0) {
            if (tbl[pos].flag_id == fid) {
                goto next_flag; // Preserve first-match semantics on duplicate flag IDs
            }
            pos = (pos + 1u) & mask;
        }
        tbl[pos].flag_id = fid;
        tbl[pos].index   = i;
    next_flag:;
    }
}

__forceinline const uint8_t* ProbeFlagSlot(const FlagContainerSlot& slot,
                                           const uint8_t* data,
                                           int32_t count,
                                           uint32_t flag_id) noexcept {
    const uint64_t h = MixFlagId64(flag_id);
    if (!slot.bloom.BloomMayContain(h)) {
        return nullptr;
    }
    const uint32_t mask = slot.mask;
    const FlagHashEntry* const tbl = slot.table.data();
    uint32_t pos = static_cast<uint32_t>(h) & mask;
    while (tbl[pos].index >= 0) {
        if (tbl[pos].flag_id == flag_id) {
            const int32_t idx = tbl[pos].index;
            if (idx >= 0 && idx < count) {
                const uint8_t* const entry = data + static_cast<size_t>(idx) * 0x30u;
                if (*reinterpret_cast<const uint32_t*>(entry + 0x08) == flag_id) {
                    return entry;
                }
            }
            return FlagLinearScan(data, count, flag_id);
        }
        pos = (pos + 1u) & mask;
    }
    return nullptr;
}

const uint8_t* __fastcall DetourFlagContainerFind(const uint8_t* container, uint32_t flag_id) noexcept {
    if (!container) return nullptr;
    const int32_t count = *reinterpret_cast<const int32_t*>(container + 0x14);
    if (count <= 0) return nullptr;
    const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(container + 0x08);
    if (!data) return nullptr;

    if (count < 16 || !g_flag_mutators_hooked || count > 16384) {
        return FlagLinearScan(data, count, flag_id);
    }

    const uintptr_t cptr = reinterpret_cast<uintptr_t>(container);
    const uint64_t epoch = g_flag_epoch.load(std::memory_order_acquire);
    FlagContainerTlsCache& cache = t_flag_cache;

    for (uint32_t i = 0u; i < FlagContainerTlsCache::kNumSlots; ++i) {
        const FlagContainerSlot& sl = cache.slots[i];
        if (sl.container_ptr == cptr && sl.data_ptr == data && sl.count == count && sl.epoch == epoch) {
            const uint64_t lh = ++cache.local_hits;
            if ((lh & 63u) == 1u) {
                g_stat_flag_kswi_hits.fetch_add((lh == 1u) ? 1u : 64u, std::memory_order_relaxed);
            }
            return ProbeFlagSlot(sl, data, count, flag_id);
        }
    }

    const uint64_t lm = ++cache.local_misses;
    if ((lm & 63u) == 1u) {
        g_stat_flag_kswi_misses.fetch_add((lm == 1u) ? 1u : 64u, std::memory_order_relaxed);
    }
    const uint32_t victim = cache.next_victim++ & (FlagContainerTlsCache::kNumSlots - 1u);
    try {
        RebuildFlagSlot(cache.slots[victim], cptr, data, count, epoch);
    } catch (...) {
        cache.slots[victim].container_ptr = 0u;
        cache.slots[victim].epoch         = 0u;
        return FlagLinearScan(data, count, flag_id);
    }
    return ProbeFlagSlot(cache.slots[victim], data, count, flag_id);
}

void* __fastcall DetourFlagContainerAdd(uint8_t* container, uint32_t flag_id) noexcept {
    const void* old_data = container ? *reinterpret_cast<const void* const*>(container + 0x08) : nullptr;
    const int32_t old_cnt = container ? *reinterpret_cast<const int32_t*>(container + 0x14) : 0;
    void* const res = g_orig_flag_add(container, flag_id);
    if (container) {
        const void* new_data = *reinterpret_cast<const void* const*>(container + 0x08);
        const int32_t new_cnt = *reinterpret_cast<const int32_t*>(container + 0x14);
        if (new_data != old_data || new_cnt != old_cnt) {
            g_flag_epoch.fetch_add(1u, std::memory_order_release);
        }
    }
    return res;
}

void __fastcall DetourFlagContainerRem(uint8_t* arr, int32_t idx) noexcept {
    g_orig_flag_rem(arr, idx);
    g_flag_epoch.fetch_add(1u, std::memory_order_release);
}

// ============================================================================
// C3. CHasIdeaTrigger::v[22] (0x003F4CD0) SSE2 Static-Idea Fast-Path
// ============================================================================

struct IdeaClassEntry {
    uintptr_t   trig_ptr    = 0u;
    const void* idea_db     = nullptr;
    const void* static_idea = nullptr;
    uint32_t    epoch       = 0u;
    uint8_t     kind        = 0u; // 0 = empty, 1 = static regular idea, 2 = dynamic/char idea
    uint8_t     pad_[3]{};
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
            g_stat_meta_scope_bypasses.fetch_add(1u, std::memory_order_relaxed);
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

    uint8_t kind = 0u;
    const void* idea_ptr = nullptr;
    if (slot.trig_ptr == tp && slot.idea_db == idea_db && slot.epoch == epoch) {
        kind     = slot.kind;
        idea_ptr = slot.static_idea;
    } else {
        const uint8_t is_char = g_fn_idea_is_char_token(idea_db, self + 0xA0);
        if (is_char == 0u && *reinterpret_cast<const int8_t*>(self + 0x198) == 1) {
            const uint8_t* const p = *reinterpret_cast<const uint8_t* const*>(self + 0xC8);
            if (reinterpret_cast<uintptr_t>(p) >= 0x10000ULL && p[0x38] != 0u) {
                kind     = 1u;
                idea_ptr = p;
            } else {
                kind = 2u;
            }
        } else {
            kind = 2u;
        }
        // Only cache non-stack trigger instances
        if (!IsPointerOnCurrentStack(tp)) {
            slot.trig_ptr    = tp;
            slot.idea_db     = idea_db;
            slot.static_idea = idea_ptr;
            slot.epoch       = epoch;
            slot.kind        = kind;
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

// ============================================================================
// C4. S-FOLD Offsite Building Trade Coalescer (UpdateCountryTrade 0x00F8B180)
// ============================================================================

struct TradeCoalesceTls {
    static constexpr uint32_t kCap = 64u;
    uint32_t depth    = 0u;
    bool     flushing = false;
    uint32_t count    = 0u;
    void*    pending[kCap]{};
};

thread_local TradeCoalesceTls t_trade_coal{};
thread_local uint32_t         t_in_offsite_bldg = 0u;

void FlushDeferredCountryTradesImpl(TradeCoalesceTls* tls) {
    if (!tls || tls->count == 0u || tls->flushing || !g_orig_update_country_trade) return;

    void* local[TradeCoalesceTls::kCap];
    const uint32_t n = tls->count;
    std::memcpy(local, tls->pending, static_cast<size_t>(n) * sizeof(void*));
    tls->count    = 0u;
    tls->flushing = true;
    g_stat_trade_coalesce_flushes.fetch_add(1u, std::memory_order_relaxed);

    __try {
        // Exact FIFO insertion order for 100% determinism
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
            g_stat_trade_coalesce_saved.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
    }

    if (tls.count >= TradeCoalesceTls::kCap) {
        FlushDeferredCountryTradesImpl(&tls);
    }
    tls.pending[tls.count++] = country;
}

} // namespace

// ============================================================================
// Public API Implementations
// ============================================================================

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

    g_off_gs_tag_to_idx     = sigs.off_gs_tag_to_idx     ? sigs.off_gs_tag_to_idx     : 0x340u;
    g_off_gs_countries      = sigs.off_gs_countries      ? sigs.off_gs_countries      : 0x310u;
    g_off_country_tech      = sigs.off_country_tech      ? sigs.off_country_tech      : 0xF60u;
    g_off_tech_id           = sigs.off_tech_id           ? sigs.off_tech_id           : 0x38u;
    g_off_ctech_entries_ptr = sigs.off_ctech_entries_ptr ? sigs.off_ctech_entries_ptr : 0x88u;
    g_off_ctech_entries_cnt = sigs.off_ctech_entries_cnt ? sigs.off_ctech_entries_cnt : 0x94u;
    g_off_entry_status      = sigs.off_entry_status      ? sigs.off_entry_status      : 0x170u;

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

    // C2: K-SWI FlagContainer hooks (install mutators first so zero stale hits are ever possible)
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

    // C3: CHasIdeaTrigger::v[22] SSE2 static-idea fast-path
    if (sigs.rva_has_idea_trig_eval && sigs.rva_idea_is_char_token &&
        sigs.rva_tag_get_country && sigs.rva_gamestate_ptr) {
        InstallOneHook(base, "HOI4_HasIdeaTriggerEval",
                       sigs.rva_has_idea_trig_eval, sigs.near_has_idea_trig_eval,
                       reinterpret_cast<void*>(&DetourHasIdeaTriggerEval),
                       reinterpret_cast<void**>(&g_orig_has_idea_trig),
                       hooks_installed, hooks_failed);
    }

    // C4: S-FOLD Offsite Building Trade Coalescer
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

    // C5: CMetaTrigger / CMetaEffect transient-AST scope guards (prevents ABA/UAF in pointer-keyed JIT/Idea/Formula caches)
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
    // Discard/flush any pending coalesced trades safely
    if (t_trade_coal.depth > 0u) {
        FlushDeferredCountryTradesImpl(&t_trade_coal);
    } else {
        t_trade_coal.count = 0u;
    }

    // Bump global epochs to invalidate L2 JIT slots, Flag K-SWI TLS caches, and Idea TLS caches
    g_flag_epoch.fetch_add(1u, std::memory_order_release);

    AcquireSRWLockExclusive(&g_l2_table_lock);
    const uint32_t next_epoch = (g_session_epoch.load(std::memory_order_relaxed) + 1u) & 0x3FFFFFFFu;
    g_session_epoch.store((next_epoch == 0u) ? 1u : next_epoch, std::memory_order_release);
    for (size_t s = 0u; s < kL2Sets; ++s) {
        g_l2_set_hits[s].store(0u, std::memory_order_relaxed);
        for (size_t w = 0u; w < kL2Ways; ++w) {
            L2JitEntry& slot = g_l2_table[s].ways[w];
            slot.seq.fetch_add(1u, std::memory_order_acq_rel);
            slot.code_ptr.store(0u, std::memory_order_release);
            slot.self_ptr       = 0u;
            slot.arr_ptr        = 0u;
            slot.count          = 0u;
            slot.epoch_and_mode = 0u;
            slot.seq.fetch_add(1u, std::memory_order_release);
        }
    }
    ReleaseSRWLockExclusive(&g_l2_table_lock);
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

    // Never read or populate pointer-keyed L2 JIT cache inside CMetaTrigger / CMetaEffect:
    // transient heap-allocated child triggers are destroyed immediately after evaluation and
    // LIFO allocators (mimalloc) immediately recycle their addresses on the next while_loop step.
    if (t_meta_eval_depth != 0u) {
        g_stat_meta_scope_bypasses.fetch_add(1u, std::memory_order_relaxed);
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

    const uintptr_t sp  = reinterpret_cast<uintptr_t>(self);
    const uintptr_t arr = *reinterpret_cast<const uintptr_t*>(s + 0x08);
    // Guard against stack-allocated or dynamic meta-trigger instances (flag 0x800 at +0x24)
    if (IsPointerOnCurrentStack(sp) ||
        (*reinterpret_cast<const uint32_t*>(s + 0x24) & 0x800u) != 0u ||
        arr < 0x10000ULL) {
        return orig_fn ? orig_fn(self, scope)
                       : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
    }

    // Fall back to original whenever profiler or trigger debug logging is active
    if ((g_prof_enabled_slot && *g_prof_enabled_slot != 0u) ||
        (g_trig_log_slot && *g_trig_log_slot != 0u)) {
        return orig_fn ? orig_fn(self, scope)
                       : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
    }

    // Ensure outer CScopeGuard is active before bypassing child CTrigger::IsValid (v[3])
    if (g_hoi4_tls_index_slot) {
        const uint32_t tls_idx = *g_hoi4_tls_index_slot;
        const auto* const tls_base = reinterpret_cast<const uint8_t* const*>(__readgsqword(0x58))[tls_idx];
        if (!tls_base || tls_base[0x28] == 0u) {
            return orig_fn ? orig_fn(self, scope)
                           : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
        }
    }

    const uint32_t cur_epoch = g_session_epoch.load(std::memory_order_acquire);
    const uint32_t em        = (cur_epoch << 2) | (static_cast<uint32_t>(mode) & 3u);
    const size_t   set_idx   = HashL2Set(sp, mode);
    const L2JitSet& set      = g_l2_table[set_idx];

    bool saw_empty = false;
    for (size_t w = 0u; w < kL2Ways; ++w) {
        const L2JitEntry& e = set.ways[w];
        const uint32_t s0 = e.seq.load(std::memory_order_acquire);
        if ((s0 & 1u) != 0u) {
            continue;
        }
        const uintptr_t fn     = e.code_ptr.load(std::memory_order_acquire);
        const uintptr_t e_self = e.self_ptr;
        const uintptr_t e_arr  = e.arr_ptr;
        const uint32_t  e_cnt  = e.count;
        const uint32_t  e_em   = e.epoch_and_mode;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (e.seq.load(std::memory_order_relaxed) != s0) {
            continue;
        }
        if (fn == 0u || (e_em >> 2) != cur_epoch) {
            saw_empty = true;
            continue;
        }
        if (e_self == sp && e_arr == arr &&
            e_cnt == static_cast<uint32_t>(count) && e_em == em) {
            if (fn > 1u) {
                thread_local uint64_t t_l2_hits = 0u;
                const uint64_t lh = ++t_l2_hits;
                if ((lh & 1023u) == 1u) {
                    g_stat_l2_jit_hits.fetch_add((lh == 1u) ? 1u : 1024u, std::memory_order_relaxed);
                }
                return reinterpret_cast<FnBoolTrigEval>(fn)(self, scope);
            }
            // Non-compilable sentinel (1u)
            return orig_fn ? orig_fn(self, scope)
                           : EvalBoolTriggerHoisted(reinterpret_cast<const uint8_t* const*>(arr), count, mode, scope);
        }
    }

    if (saw_empty) {
        return EvalBoolTriggerL2Cold(self, scope, mode, orig_fn, set_idx, arr, count, cur_epoch);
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

    // Invalidate all L2 JIT slots under table lock BEFORE releasing W^X code slabs
    AcquireSRWLockExclusive(&g_l2_table_lock);
    const uint32_t next_epoch = (g_session_epoch.load(std::memory_order_relaxed) + 1u) & 0x3FFFFFFFu;
    g_session_epoch.store((next_epoch == 0u) ? 1u : next_epoch, std::memory_order_release);
    for (size_t s = 0u; s < kL2Sets; ++s) {
        g_l2_set_hits[s].store(0u, std::memory_order_relaxed);
        for (size_t w = 0u; w < kL2Ways; ++w) {
            L2JitEntry& slot = g_l2_table[s].ways[w];
            slot.seq.fetch_add(1u, std::memory_order_acq_rel);
            slot.code_ptr.store(0u, std::memory_order_release);
            slot.self_ptr       = 0u;
            slot.arr_ptr        = 0u;
            slot.count          = 0u;
            slot.epoch_and_mode = 0u;
            slot.seq.fetch_add(1u, std::memory_order_release);
        }
    }
    ReleaseSRWLockExclusive(&g_l2_table_lock);

    std::vector<L2JitSlab*> slabs;
    AcquireSRWLockExclusive(&g_l2_slab_lock);
    slabs.swap(g_l2_all_slabs);
    g_l2_cur_slab = nullptr;
    ReleaseSRWLockExclusive(&g_l2_slab_lock);

    for (L2JitSlab* slab : slabs) {
        if (!slab) continue;
        if (slab->grow_tbl && g_l2_rtl_del_gft) {
            g_l2_rtl_del_gft(slab->grow_tbl);
            slab->grow_tbl = nullptr;
        }
        delete[] slab->rf_arr;
        slab->rf_arr = nullptr;
        eng::mem::FreeWxDualMap(slab->mem);
        delete slab;
    }
}

// ============================================================================
// Offline Deterministic Unit Tests
// ============================================================================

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
uint8_t __fastcall MockNeighborV22(void*, void*) noexcept    { return 11u; }
uint8_t __fastcall MockHasWarV22(void*, void*) noexcept      { return 12u; }
uint8_t __fastcall MockOrigTagV22(void*, void*) noexcept     { return 13u; }
uint8_t __fastcall MockTagV22(void*, void*) noexcept         { return 14u; }
uint8_t __fastcall MockHasTechV22(void*, void*) noexcept     { return 15u; }

alignas(16) const uint8_t kMockV23AddRcx170[16] = {
    0x48u, 0x81u, 0xC1u, 0x70u, 0x01u, 0x00u, 0x00u, 0xC3u
};

} // namespace

bool RunKswiJitUnitTests() {
    // 1. Test SSE2 pointer array scan (lengths 0..19, hits at every lane & misses)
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

    // 2. Test K-SWI FlagContainerFind (small <16 & large >=16, epoch invalidation, first-match)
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
        // Mutate + bump epoch and verify zero stale hits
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

    // 3. Test S-FOLD Trade Coalescer strict offsite-effect scoping, FIFO order & deduplication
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
        // Outside CAddOffsiteBuildingEffect scope: MUST execute immediately (never defer)
        DetourUpdateCountryTrade(cD);
        bool scope_ok = (g_test_trade_order.size() == 1u && g_test_trade_order[0] == cD);
        g_test_trade_order.clear();

        // Inside CAddOffsiteBuildingEffect scope: defer & deduplicate in FIFO order
        {
            ScopedOffsiteBuildingEffect offsite_scope(true);
            DetourUpdateCountryTrade(cA);
            DetourUpdateCountryTrade(cB);
            DetourUpdateCountryTrade(cA); // deduped
            DetourUpdateCountryTrade(cC);
            DetourUpdateCountryTrade(cB); // deduped
            scope_ok = scope_ok && g_test_trade_order.empty();
        }
        // Non-offsite call while pending items exist: must flush pending FIFO first, then run cD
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

    // 4. Test Layer-2 W^X JIT compilation, W^X protection, AND/NOR/OR short-circuit & evaluation order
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

        // Warm up past threshold and run JITted AND (mode=0): leaf0=0 short-circuits before leaf1!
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
        // Flip leaf0=1: now evaluates both leaf0 and leaf1 -> AND=1, OR=1, NOR=0
        leaf0->result = 1u;
        eval_cnt_0 = 0;
        eval_cnt_1 = 0;
        const uint8_t and_true = EvalBoolTriggerL2Jit(root, nullptr, 0u, nullptr);
        const uint8_t or_true  = EvalBoolTriggerL2Jit(root, nullptr, 2u, nullptr);
        const uint8_t nor_false = EvalBoolTriggerL2Jit(root, nullptr, 1u, nullptr);

        // Verify W^X RX protection on allocated slab
        bool wx_ok = true;
        AcquireSRWLockShared(&g_l2_slab_lock);
        if (g_l2_cur_slab && g_l2_cur_slab->rx_base) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(g_l2_cur_slab->rx_base, &mbi, sizeof(mbi))) {
                wx_ok = (mbi.Protect == PAGE_EXECUTE_READ);
            }
        }
        ReleaseSRWLockShared(&g_l2_slab_lock);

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

    // 5. Test runtime tag_to_idx mutation across all 4 static tag leaves + CHasTechTrigger null guards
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
        war_obj[0x49]   = 0u; // active war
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
        int32_t  tag_to_idx[8]{ 0, 1, 0, 0, 0, 2, 3, 0 }; // tag 5 -> idx 2, tag 6 -> idx 3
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
            *reinterpret_cast<int32_t*>(lf + 0x170)  = 3; // mgr_tags[3] == tag 5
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
            // Initial state: tag_to_idx[5] == 2 (ctry_tgt_a), tag_to_idx[6] == 3 (ctry_tgt_b)
            dyn_ok = dyn_ok && (fn_nbr(nullptr, scope_src) == 1u);
            dyn_ok = dyn_ok && (fn_war(nullptr, scope_src) == 1u);
            dyn_ok = dyn_ok && (fn_tag(nullptr, scope_tgt_b) == 0u);
            dyn_ok = dyn_ok && (fn_orig(nullptr, scope_tgt_b) == 0u);

            // Mutate tag_to_idx[5] = 3 mid-campaign WITHOUT recompiling JIT!
            tag_to_idx[5] = 3;
            dyn_ok = dyn_ok && (fn_nbr(nullptr, scope_src) == 0u);
            dyn_ok = dyn_ok && (fn_war(nullptr, scope_src) == 0u);
            dyn_ok = dyn_ok && (fn_tag(nullptr, scope_tgt_b) == 1u);
            dyn_ok = dyn_ok && (fn_orig(nullptr, scope_tgt_b) == 1u);

            // Update neighbor/war arrays for new index 3 -> JIT reflects immediately
            nbr_bytes[3] = 1u;
            rel_arr[3]   = war_rel;
            dyn_ok = dyn_ok && (fn_nbr(nullptr, scope_src) == 1u);
            dyn_ok = dyn_ok && (fn_war(nullptr, scope_src) == 1u);

            // Verify CHasTechTrigger normal hit + null entries_ptr (false) + null country_tech (cold fallback)
            g_mock_v3_calls = 0;
            dyn_ok = dyn_ok && (fn_tech(nullptr, scope_src) == 1u) && (g_mock_v3_calls == 0);
            *reinterpret_cast<uint8_t***>(tech_mgr + g_off_ctech_entries_ptr) = nullptr;
            dyn_ok = dyn_ok && (fn_tech(nullptr, scope_src) == 0u) && (g_mock_v3_calls == 0);
            *reinterpret_cast<uint8_t**>(ctry_src + g_off_country_tech) = nullptr;
            dyn_ok = dyn_ok && (fn_tech(nullptr, scope_src) == 0u) && (g_mock_v3_calls == 1);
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

        delete[] lf_nbr; delete[] lf_war; delete[] lf_orig; delete[] lf_tag; delete[] lf_tech;
        delete[] fake_gs; delete[] ctry_src; delete[] ctry_tgt_a; delete[] ctry_tgt_b;
        delete[] tech_mgr; delete[] tech_entry; delete[] tech_def;
        delete[] diplo_mgr; delete[] war_rel; delete[] war_obj; delete[] fake_mgr;

        if (!dyn_ok) {
            return false;
        }
    }

    // 7. Meta-trigger / Meta-effect transient heap AST ABA-reuse guard test
    // Reproduces Expert AI 5.0's while_loop_effect + meta_trigger pattern where mimalloc LIFO
    // recycles the exact same heap address for self & child array across iterations.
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
        auto* child_a = new MockLeaf{kChildVtbl, 0u, nullptr}; // iter 1: child returns 0 -> NOR returns 1
        auto* child_b = new MockLeaf{kChildVtbl, 1u, nullptr}; // iter 2: recycled slot returns 1 -> NOR returns 0

        heap_arr[0] = reinterpret_cast<uint8_t*>(child_a);
        *reinterpret_cast<void**>(heap_nor)            = kChildVtbl;
        *reinterpret_cast<uint8_t***>(heap_nor + 0x08) = heap_arr;
        *reinterpret_cast<int32_t*>(heap_nor + 0x14)   = 1;

        // Pre-heat the exact L2 set so any unguarded call compiles immediately
        const size_t hot_set = HashL2Set(reinterpret_cast<uintptr_t>(heap_nor), 1u);
        g_l2_set_hits[hot_set].store(kL2HotThreshold + 4u, std::memory_order_relaxed);

        const uint64_t comp_before = g_stat_l2_jit_compiled.load(std::memory_order_relaxed);
        const uint64_t byp_before  = g_stat_meta_scope_bypasses.load(std::memory_order_relaxed);
        bool meta_ok = true;
        {
            ScopedMetaEval meta_guard;
            if (!IsInMetaEvalScope()) meta_ok = false;
            const uint8_t r1 = EvalBoolTriggerL2Jit(heap_nor, nullptr, 1u, nullptr);
            // Simulate mimalloc LIFO recycling heap_nor + heap_arr with new child_b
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

        // Outside ScopedMetaEval, normal permanent heap trigger still compiles & hits L2 JIT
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

    return true;
}

} // namespace hoi4_accel
