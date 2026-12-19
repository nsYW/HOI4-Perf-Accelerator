#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>

#include "hoi4_unit_ai_accel.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "x64_len_dec.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace hoi4_accel {
namespace {

constexpr uint32_t kMdStatShards = 128u;

struct alignas(64) MdStatShard {
    std::atomic<uint64_t> ai_role_cache_hits{0u};
    std::atomic<uint64_t> diplo_empty_skips{0u};
    std::atomic<uint64_t> reinf_fast_calls{0u};
    std::atomic<uint64_t> attrition_fast_calls{0u};
    std::atomic<uint64_t> attrition_prng_skips{0u};
    std::atomic<uint64_t> comp_zero_alloc_hits{0u};
    uint64_t              pad_[2]{};
};
static_assert(sizeof(MdStatShard) == 64u);

alignas(64) MdStatShard   g_md_stat_shards[kMdStatShards]{};
alignas(64) MdStatShard   g_md_overflow_shard{};
std::atomic<uint64_t>     g_md_shard_mask[2]{ {0ULL}, {0ULL} };

struct TlsMdShardHandle {
    MdStatShard* shard       = nullptr;
    int32_t      slot_idx    = -1;
    bool         is_overflow = false;

    ~TlsMdShardHandle() noexcept {
        if (slot_idx >= 0) {
            const uint32_t word = static_cast<uint32_t>(slot_idx) >> 6u;
            const uint64_t bit  = 1ULL << (static_cast<uint32_t>(slot_idx) & 63u);
            g_md_shard_mask[word].fetch_and(~bit, std::memory_order_release);
            slot_idx = -1;
            shard    = nullptr;
        }
    }
};
thread_local TlsMdShardHandle t_md_shard_handle{};

// Atomic telemetry counters updated by near-stubs (LOCK INC) or parallel workers.
alignas(64) std::atomic<uint64_t> g_naval_spot_skips{0u};
alignas(64) std::atomic<uint64_t> g_army_loop_uaf_rescues{0u};
static_assert(std::atomic<uint64_t>::is_always_lock_free && sizeof(std::atomic<uint64_t>) == 8u);

std::atomic<uint32_t>     g_md_hooks_installed{0u};
std::atomic<uint32_t>     g_md_hooks_failed{0u};
alignas(64) std::atomic<uint32_t> g_md_session_epoch{1u};

__declspec(noinline) TlsMdShardHandle& InitLocalStatsSlow() noexcept {
    for (uint32_t w = 0u; w < 2u; ++w) {
        uint64_t cur = g_md_shard_mask[w].load(std::memory_order_acquire);
        while (~cur != 0ULL) {
            unsigned long bit_idx = 0u;
            _BitScanForward64(&bit_idx, ~cur);
            const uint64_t desired = cur | (1ULL << bit_idx);
            if (g_md_shard_mask[w].compare_exchange_weak(
                    cur, desired, std::memory_order_acq_rel, std::memory_order_acquire)) {
                const uint32_t id = (w << 6u) + static_cast<uint32_t>(bit_idx);
                t_md_shard_handle.shard       = &g_md_stat_shards[id];
                t_md_shard_handle.slot_idx    = static_cast<int32_t>(id);
                t_md_shard_handle.is_overflow = false;
                return t_md_shard_handle;
            }
        }
    }
    t_md_shard_handle.shard       = &g_md_overflow_shard;
    t_md_shard_handle.slot_idx    = -1;
    t_md_shard_handle.is_overflow = true;
    return t_md_shard_handle;
}

__forceinline TlsMdShardHandle& LocalStatsHandle() noexcept {
    if (t_md_shard_handle.shard == nullptr) {
        return InitLocalStatsSlow();
    }
    return t_md_shard_handle;
}

__forceinline void AddStat(const TlsMdShardHandle& h,
                           std::atomic<uint64_t> MdStatShard::* field,
                           uint64_t delta) noexcept {
    std::atomic<uint64_t>& counter = h.shard->*field;
    if (h.is_overflow) {
        counter.fetch_add(delta, std::memory_order_relaxed);
    } else {
        counter.store(counter.load(std::memory_order_relaxed) + delta, std::memory_order_relaxed);
    }
}

__forceinline void IncStatField(std::atomic<uint64_t> MdStatShard::* field) noexcept {
    AddStat(LocalStatsHandle(), field, 1u);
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
        g_md_hooks_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    ++hooks_installed;
    g_md_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

__forceinline int64_t MulDiv100000(int64_t a, int64_t b) noexcept {
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(b));
    return prod / 100000LL;
}

__forceinline bool MemEquals(const uint8_t* p, const uint8_t* pat, size_t n) noexcept {
    return std::memcmp(p, pat, n) == 0;
}

__forceinline bool EquipPoolDataAllZeroSse2(const uint8_t* data, int32_t n) noexcept {
    if (n <= 0 || data == nullptr) {
        return true;
    }
    if (*reinterpret_cast<const int64_t*>(data + 8) != 0LL) {
        return false;
    }
    if (n == 1) {
        return true;
    }
    int32_t i = 1;
    const __m128i zero = _mm_setzero_si128();
    for (; i + 1 < n; i += 2) {
        const __m128i e0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + static_cast<size_t>(i) * 16u));
        const __m128i e1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + static_cast<size_t>(i + 1) * 16u));
        const __m128i amts = _mm_unpackhi_epi64(e0, e1);
        const __m128i eq = _mm_cmpeq_epi32(amts, zero);
        if (_mm_movemask_epi8(eq) != 0xFFFF) {
            return false;
        }
    }
    if (i < n) {
        if (*reinterpret_cast<const int64_t*>(data + static_cast<size_t>(i) * 16u + 8u) != 0LL) {
            return false;
        }
    }
    return true;
}

using FnAiRoleTemplateScore = void*(__fastcall*)(uint8_t* self,
                                                 uint8_t* role,
                                                 double* out_best_score,
                                                 uint8_t ignore_role_tags,
                                                 void* debug_log_vec,
                                                 double* out_template_score);
using FnPtrToPtr            = void*(__fastcall*)(void*);
using FnPtrToU8Ptr          = uint8_t*(__fastcall*)(void*);
using FnVtbl0RetPtr         = void*(__fastcall*)(void*);
using FnVtbl9RetU8          = uint8_t(__fastcall*)(void*);
using FnIsTmplUsable        = uint8_t(__fastcall*)(void* validator, void* tmpl, uint8_t flag);
using FnRoleEntryAllowed    = uint8_t(__fastcall*)(void* entry, void* ctry_tag);
using FnRoleEntryScoreFp    = int64_t*(__fastcall*)(void* entry, int64_t* out, void* arg);

FnAiRoleTemplateScore g_orig_ai_role_template_score = nullptr;
FnPtrToPtr            g_fn_ai_get_tag               = nullptr;
FnPtrToU8Ptr          g_fn_ai_get_country           = nullptr;
FnPtrToPtr            g_fn_ai_get_owner_sub         = nullptr;
FnPtrToU8Ptr          g_fn_ai_get_dlc_state         = nullptr;
FnPtrToU8Ptr          g_fn_ai_get_tmpl_tags         = nullptr;
FnIsTmplUsable        g_fn_ai_is_tmpl_usable        = nullptr;
FnRoleEntryAllowed    g_fn_ai_role_allowed          = nullptr;
FnRoleEntryScoreFp    g_fn_ai_role_ctry_weight      = nullptr;
FnRoleEntryScoreFp    g_fn_ai_role_tmpl_score       = nullptr;
float                 g_ai_role_fp_scale            = 100000.0f;

struct AiRoleScoringCallbacks {
    void*   ctx = nullptr;
    uint8_t (*v9_enabled)(void* entry, void* ctx) noexcept = nullptr;
    uint8_t (*is_allowed)(void* entry, void* ctry_tag, void* ctx) noexcept = nullptr;
    int64_t (*ctry_weight)(void* entry, void* ctry_tag, void* ctx) noexcept = nullptr;
    int64_t (*tmpl_score)(void* entry, void* tmpl, void* ctx) noexcept = nullptr;
    uint8_t (*has_tag_overlap)(void* tmpl, const int32_t* role_tags, int32_t role_tag_cnt, void* ctx) noexcept = nullptr;
    uint8_t (*is_tmpl_usable)(void* validator, void* tmpl, void* ctx) noexcept = nullptr;
};

void* ScoreAiRoleTemplatesLazy(uint8_t* const* templates,
                               int32_t template_cnt,
                               const int32_t* role_tags,
                               int32_t role_tag_cnt,
                               uint8_t* const* role_entries,
                               int32_t role_entry_cnt,
                               void* ctry_tag,
                               void* tmpl_validator,
                               float fp_scale,
                               uint8_t ignore_role_tags,
                               uint32_t tmpl_flag_off,
                               double* out_best_score,
                               double* out_template_score,
                               const AiRoleScoringCallbacks& cb,
                               uint64_t* out_cache_hits) noexcept {
    if (template_cnt <= 0 || role_entry_cnt <= 0) {
        return nullptr;
    }

    constexpr int32_t kStackCacheCap = 256;
    uint8_t stack_states[kStackCacheCap];
    double  stack_d1[kStackCacheCap];
    double  stack_d3[kStackCacheCap];

    struct RoleCacheTls {
        std::vector<uint8_t> states;
        std::vector<double>  d1;
        std::vector<double>  d3;
        bool                 busy = false;
    };
    thread_local RoleCacheTls tls_cache;
    std::vector<uint8_t> fallback_states;
    std::vector<double>  fallback_d1;
    std::vector<double>  fallback_d3;

    struct TlsBusyGuard {
        bool* flag = nullptr;
        ~TlsBusyGuard() noexcept {
            if (flag != nullptr) {
                *flag = false;
            }
        }
    } tls_guard{};

    uint8_t* states = nullptr;
    double*  d1_arr = nullptr;
    double*  d3_arr = nullptr;
    if (role_entry_cnt <= kStackCacheCap) {
        states = stack_states;
        d1_arr = stack_d1;
        d3_arr = stack_d3;
    } else if (!tls_cache.busy) {
        tls_cache.busy = true;
        tls_guard.flag = &tls_cache.busy;
        const size_t need = static_cast<size_t>(role_entry_cnt);
        if (tls_cache.states.size() < need) {
            tls_cache.states.resize(need);
            tls_cache.d1.resize(need);
            tls_cache.d3.resize(need);
        }
        states = tls_cache.states.data();
        d1_arr = tls_cache.d1.data();
        d3_arr = tls_cache.d3.data();
    } else {
        const size_t need = static_cast<size_t>(role_entry_cnt);
        fallback_states.resize(need);
        fallback_d1.resize(need);
        fallback_d3.resize(need);
        states = fallback_states.data();
        d1_arr = fallback_d1.data();
        d3_arr = fallback_d3.data();
    }
    std::memset(states, 0, static_cast<size_t>(role_entry_cnt));

    uint64_t local_hits = 0u;
    uint8_t bl = ignore_role_tags;
    uint64_t tested_mask[4]{};

    for (;;) {
        void* best_tmpl = nullptr;
        double best_score = 0.0;

        for (int32_t ti = 0; ti < template_cnt; ++ti) {
            if (bl != 0u && ti < 256 &&
                (tested_mask[ti >> 6] & (1ULL << (ti & 63))) != 0ULL) {
                continue;
            }
            uint8_t* const tmpl = templates[ti];
            if (bl == 0u) {
                if (cb.has_tag_overlap(tmpl, role_tags, role_tag_cnt, cb.ctx) == 0u) {
                    continue;
                }
                if (ti < 256) {
                    tested_mask[ti >> 6] |= (1ULL << (ti & 63));
                }
            }
            if (cb.is_tmpl_usable(tmpl_validator, tmpl, cb.ctx) == 0u) {
                continue;
            }
            if (tmpl[tmpl_flag_off] != 0u) {
                continue;
            }

            for (int32_t ki = 0; ki < role_entry_cnt; ++ki) {
                uint8_t* const entry = role_entries[ki];
                uint8_t st = states[ki];

                if (st == 0u) {
                    if (cb.v9_enabled(entry, cb.ctx) == 0u ||
                        cb.is_allowed(entry, ctry_tag, cb.ctx) == 0u) {
                        states[ki] = 1u;
                        continue;
                    }
                    const int64_t raw1 = cb.ctry_weight(entry, ctry_tag, cb.ctx);
                    const float f1 = static_cast<float>(raw1) / fp_scale;
                    const double d1 = static_cast<double>(f1);
                    if (d1 <= 0.0) {
                        states[ki] = 1u;
                        continue;
                    }
                    const int64_t raw3 = *reinterpret_cast<const int64_t*>(entry + 0x230);
                    const float f3 = static_cast<float>(raw3) / fp_scale;
                    d1_arr[ki] = d1;
                    d3_arr[ki] = static_cast<double>(f3);
                    states[ki] = 2u;
                } else {
                    ++local_hits;
                    if (st == 1u) {
                        continue;
                    }
                }

                const int64_t raw2 = cb.tmpl_score(entry, tmpl, cb.ctx);
                const float f2 = static_cast<float>(raw2) / fp_scale;
                const double d2 = static_cast<double>(f2);
                if (d2 <= 0.0) {
                    continue;
                }

                const double score = (d2 * d1_arr[ki]) * d3_arr[ki];
                if (score > best_score || best_tmpl == nullptr) {
                    best_score = score;
                    best_tmpl = tmpl;
                    *out_best_score = score;
                    if (out_template_score != nullptr) {
                        *out_template_score = d2;
                    }
                }
            }
        }

        if (best_tmpl != nullptr) {
            if (out_cache_hits != nullptr) {
                *out_cache_hits += local_hits;
            }
            return best_tmpl;
        }
        if (bl != 0u) {
            if (out_cache_hits != nullptr) {
                *out_cache_hits += local_hits;
            }
            return nullptr;
        }
        bl = 1u;
    }
}

uint8_t LiveAiV9Enabled(void* entry, void*) noexcept {
    void* const* vtbl = *reinterpret_cast<void* const* const*>(entry);
    return reinterpret_cast<FnVtbl9RetU8>(vtbl[9])(entry);
}

uint8_t LiveAiIsAllowed(void* entry, void* ctry_tag, void*) noexcept {
    return g_fn_ai_role_allowed(entry, ctry_tag);
}

int64_t LiveAiCtryWeight(void* entry, void* ctry_tag, void*) noexcept {
    int64_t tmp = 0LL;
    return *g_fn_ai_role_ctry_weight(entry, &tmp, ctry_tag);
}

int64_t LiveAiTmplScore(void* entry, void* tmpl, void*) noexcept {
    int64_t tmp = 0LL;
    return *g_fn_ai_role_tmpl_score(entry, &tmp, tmpl);
}

uint8_t LiveAiHasTagOverlap(void* tmpl, const int32_t* role_tags, int32_t role_tag_cnt, void*) noexcept {
    const uint8_t* const arr = g_fn_ai_get_tmpl_tags(tmpl);
    const int32_t* const t_data = *reinterpret_cast<const int32_t* const*>(arr);
    const int32_t t_cnt = *reinterpret_cast<const int32_t*>(arr + 0x0C);
    if (t_cnt <= 0 || role_tag_cnt <= 0) {
        return 0u;
    }
    for (int32_t i = 0; i < t_cnt; ++i) {
        const int32_t tv = t_data[i];
        for (int32_t j = 0; j < role_tag_cnt; ++j) {
            if (role_tags[j] == tv) {
                return 1u;
            }
        }
    }
    return 0u;
}

uint8_t LiveAiIsTmplUsable(void* validator, void* tmpl, void*) noexcept {
    return g_fn_ai_is_tmpl_usable(validator, tmpl, 0u);
}

uint32_t g_off_ai_dlc_flag  = 0xBE0u;
uint32_t g_off_ai_tmpl_flag = 0x42Cu;

void* __fastcall DetourAiRoleTemplateScore(uint8_t* self,
                                           uint8_t* role,
                                           double* out_best_score,
                                           uint8_t ignore_role_tags,
                                           void* debug_log_vec,
                                           double* out_template_score) noexcept {
    if (debug_log_vec != nullptr) {
        return g_orig_ai_role_template_score(
            self, role, out_best_score, ignore_role_tags, debug_log_vec, out_template_score);
    }

    void* const owner = *reinterpret_cast<void**>(self + 8);
    void* const* owner_vtbl = *reinterpret_cast<void* const* const*>(owner);
    void* const obj1 = reinterpret_cast<FnVtbl0RetPtr>(owner_vtbl[1])(owner);
    void* const ctry_tag = g_fn_ai_get_tag(obj1);
    uint8_t* const ctry = g_fn_ai_get_country(ctry_tag);
    void* const tmpl_validator = *reinterpret_cast<void**>(ctry + 0xF68);

    void* const owner_sub = g_fn_ai_get_owner_sub(obj1);
    uint8_t* const dlc_state = g_fn_ai_get_dlc_state(owner_sub);
    if (!dlc_state || *reinterpret_cast<const uint64_t*>(dlc_state + g_off_ai_dlc_flag) == 0ULL) {
        return g_orig_ai_role_template_score(
            self, role, out_best_score, ignore_role_tags, debug_log_vec, out_template_score);
    }

    uint8_t* const* const templates = *reinterpret_cast<uint8_t* const* const*>(self + 0x370);
    const int32_t template_cnt = *reinterpret_cast<const int32_t*>(self + 0x37C);
    const int32_t* const role_tags = *reinterpret_cast<const int32_t* const*>(role + 0x30);
    const int32_t role_tag_cnt = *reinterpret_cast<const int32_t*>(role + 0x3C);
    uint8_t* const* const role_entries = *reinterpret_cast<uint8_t* const* const*>(role + 0x1A8);
    const int32_t role_entry_cnt = *reinterpret_cast<const int32_t*>(role + 0x1B4);

    static constexpr AiRoleScoringCallbacks kLiveCb{
        nullptr,
        &LiveAiV9Enabled,
        &LiveAiIsAllowed,
        &LiveAiCtryWeight,
        &LiveAiTmplScore,
        &LiveAiHasTagOverlap,
        &LiveAiIsTmplUsable
    };

    uint64_t hits = 0u;
    void* const res = ScoreAiRoleTemplatesLazy(
        templates, template_cnt, role_tags, role_tag_cnt,
        role_entries, role_entry_cnt, ctry_tag, tmpl_validator,
        g_ai_role_fp_scale, ignore_role_tags, g_off_ai_tmpl_flag,
        out_best_score, out_template_score, kLiveCb, &hits);
    if (hits != 0u) {
        AddStat(LocalStatsHandle(), &MdStatShard::ai_role_cache_hits, hits);
    }
    return res;
}

struct AiRoleScorerBindings {
    uint32_t           off_dlc_flag        = 0u;
    uint32_t           off_tmpl_flag       = 0u;
    float              fp_scale            = 100000.0f;
    FnPtrToPtr         fn_get_tag          = nullptr;
    FnPtrToU8Ptr       fn_get_country      = nullptr;
    FnPtrToPtr         fn_get_owner_sub    = nullptr;
    FnPtrToU8Ptr       fn_get_dlc_state    = nullptr;
    FnPtrToU8Ptr       fn_get_tmpl_tags    = nullptr;
    FnIsTmplUsable     fn_is_tmpl_usable   = nullptr;
    FnRoleEntryAllowed fn_role_allowed     = nullptr;
    FnRoleEntryScoreFp fn_role_ctry_weight = nullptr;
    FnRoleEntryScoreFp fn_role_tmpl_score  = nullptr;
};

bool ExtractAiRoleScorerHelpers(uintptr_t base, uint32_t fn_rva, AiRoleScorerBindings& out) noexcept {
    out = AiRoleScorerBindings{};
    if (!fn_rva) return false;
    uint8_t code[0x360]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t calls[16]{};
    uint32_t call_offs[16]{};
    uint32_t call_n = 0u;
    uint32_t fp_const_rva = 0u;
    bool seen_v9_call = false;
    uint32_t dec_tmpl_flag = 0u;
    bool seen_cvtsi230 = false;
    uint32_t dec_dlc_flag = 0u;
    bool seen_ctry_f68 = false;
    bool seen_self_370 = false;
    bool seen_self_370_lea = false;
    bool seen_self_37c = false;
    bool seen_role_1a8 = false;
    bool seen_role_1a8_lea = false;
    bool seen_role_1b4 = false;

    size_t off = 0u;
    while (off < sizeof(code)) {
        if (code[off] == 0xCCu && (off + 1u >= sizeof(code) || code[off + 1u] == 0xCCu)) {
            break;
        }
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) {
            break;
        }
        const uint8_t* p = code + off;
        if (ins.disp_size == 4u) {
            if (ins.disp32 == 0xF68) {
                seen_ctry_f68 = true;
            } else if (ins.disp32 == 0x370) {
                seen_self_370 = true;
                if (p[ins.opcode_off] == 0x8Du) seen_self_370_lea = true;
            } else if (ins.disp32 == 0x37C) {
                seen_self_37c = true;
            } else if (ins.disp32 == 0x1A8) {
                seen_role_1a8 = true;
                if (p[ins.opcode_off] == 0x8Du) seen_role_1a8_lea = true;
            } else if (ins.disp32 == 0x1B4) {
                seen_role_1b4 = true;
            }
        }
        // cmp qword ptr [rax+disp32], r12 -> 4C 39 A0 <disp32> right after calls[3] (dlc_state)
        if (!dec_dlc_flag && call_n == 4u && ins.len == 7u &&
            p[0] == 0x4Cu && p[1] == 0x39u && p[2] == 0xA0u &&
            ins.disp32 >= 0xB80 && ins.disp32 <= 0xC80 && (ins.disp32 & 7) == 0) {
            dec_dlc_flag = static_cast<uint32_t>(ins.disp32);
        }
        if (!fp_const_rva && ins.len == 9u && ins.has_rip_rel &&
            p[0] == 0xF3u && p[1] == 0x44u && p[2] == 0x0Fu && p[3] == 0x10u && p[4] == 0x15u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), fp_const_rva);
        }
        if (!dec_tmpl_flag && ins.len == 8u && p[0] == 0x41u && p[1] == 0x80u && p[2] == 0xBEu &&
            ins.disp32 >= 0x424 && ins.disp32 <= 0x448 && p[7] == 0x00u) {
            dec_tmpl_flag = static_cast<uint32_t>(ins.disp32);
        }
        if (ins.len == 3u && p[0] == 0xFFu && p[1] == 0x50u && p[2] == 0x48u) {
            seen_v9_call = true;
        }
        if (ins.len == 9u && p[0] == 0xF3u && p[1] == 0x48u && p[2] == 0x0Fu &&
            p[3] == 0x2Au && p[4] == 0x83u && ins.disp32 == 0x230) {
            seen_cvtsi230 = true;
        }
        if (ins.is_direct_call_rel32 && call_n < 16u) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(p, ins.len, fn_rva + static_cast<uint32_t>(off), tgt)) {
                calls[call_n] = tgt;
                call_offs[call_n] = static_cast<uint32_t>(off);
                ++call_n;
            }
        }
        off += ins.len;
    }

    if (call_n < 9u || !fp_const_rva || !seen_v9_call || !dec_tmpl_flag || !seen_cvtsi230 || !dec_dlc_flag) {
        return false;
    }
    if (!seen_ctry_f68 || !seen_self_370 || !(seen_self_37c || seen_self_370_lea) ||
        !seen_role_1a8 || !(seen_role_1b4 || seen_role_1a8_lea)) {
        return false;
    }
    if (!(call_offs[5] < call_offs[6] && call_offs[6] < call_offs[7] && call_offs[7] < call_offs[8])) {
        return false;
    }

    float scale_val = 0.0f;
    if (!eng::patch::SafeReadBytes(base + fp_const_rva, &scale_val, sizeof(scale_val)) ||
        scale_val <= 0.0f) {
        return false;
    }

    out.off_dlc_flag        = dec_dlc_flag;
    out.off_tmpl_flag       = dec_tmpl_flag;
    out.fp_scale            = scale_val;
    out.fn_get_tag          = reinterpret_cast<FnPtrToPtr>(base + calls[0]);
    out.fn_get_country      = reinterpret_cast<FnPtrToU8Ptr>(base + calls[1]);
    out.fn_get_owner_sub    = reinterpret_cast<FnPtrToPtr>(base + calls[2]);
    out.fn_get_dlc_state    = reinterpret_cast<FnPtrToU8Ptr>(base + calls[3]);
    out.fn_get_tmpl_tags    = reinterpret_cast<FnPtrToU8Ptr>(base + calls[4]);
    out.fn_is_tmpl_usable   = reinterpret_cast<FnIsTmplUsable>(base + calls[5]);
    out.fn_role_allowed     = reinterpret_cast<FnRoleEntryAllowed>(base + calls[6]);
    out.fn_role_ctry_weight = reinterpret_cast<FnRoleEntryScoreFp>(base + calls[7]);
    out.fn_role_tmpl_score  = reinterpret_cast<FnRoleEntryScoreFp>(base + calls[8]);
    return true;
}

void CommitAiRoleScorerBindings(const AiRoleScorerBindings& b) noexcept {
    g_off_ai_dlc_flag        = b.off_dlc_flag;
    g_off_ai_tmpl_flag       = b.off_tmpl_flag;
    g_ai_role_fp_scale       = b.fp_scale;
    g_fn_ai_get_tag          = b.fn_get_tag;
    g_fn_ai_get_country      = b.fn_get_country;
    g_fn_ai_get_owner_sub    = b.fn_get_owner_sub;
    g_fn_ai_get_dlc_state    = b.fn_get_dlc_state;
    g_fn_ai_get_tmpl_tags    = b.fn_get_tmpl_tags;
    g_fn_ai_is_tmpl_usable   = b.fn_is_tmpl_usable;
    g_fn_ai_role_allowed     = b.fn_role_allowed;
    g_fn_ai_role_ctry_weight = b.fn_role_ctry_weight;
    g_fn_ai_role_tmpl_score  = b.fn_role_tmpl_score;
}

using FnScriptedDiploV34 = uint8_t(__fastcall*)(const uint8_t* action);
using FnScriptedDiploV39 = uint8_t(__fastcall*)(const uint8_t* action, void* tooltip, void* a3, void* a4);
using FnScriptedDiploV60 = uint8_t(__fastcall*)(const uint8_t* action);

FnScriptedDiploV34 g_orig_diplo_v34 = nullptr;
FnScriptedDiploV39 g_orig_diplo_v39 = nullptr;
FnScriptedDiploV60 g_orig_diplo_v60 = nullptr;

uint32_t g_diplo_v34_off_def = 0u;
uint32_t g_diplo_v34_off_cnt = 0u;

uint32_t g_diplo_v39_off_def = 0u;
uint32_t g_diplo_v39_off_cnt = 0u;

uint32_t g_diplo_v60_off_def  = 0u;
uint32_t g_diplo_v60_off_cost = 0u;
uint32_t g_diplo_v60_off_cp   = 0u;
uint32_t g_diplo_v60_off_cnt  = 0u;

uint8_t __fastcall DetourScriptedDiploV34(const uint8_t* action) noexcept {
    if (action == nullptr) {
        return g_orig_diplo_v34(action);
    }
    const uint8_t* const def = *reinterpret_cast<const uint8_t* const*>(action + g_diplo_v34_off_def);
    if (def != nullptr && *reinterpret_cast<const int32_t*>(def + g_diplo_v34_off_cnt) == 0) {
        IncStatField(&MdStatShard::diplo_empty_skips);
        return 1u;
    }
    return g_orig_diplo_v34(action);
}

uint8_t __fastcall DetourScriptedDiploV39(const uint8_t* action,
                                          void* tooltip,
                                          void* a3,
                                          void* a4) noexcept {
    if (action == nullptr || tooltip != nullptr) {
        return g_orig_diplo_v39(action, tooltip, a3, a4);
    }
    const uint8_t* const def = *reinterpret_cast<const uint8_t* const*>(action + g_diplo_v39_off_def);
    if (def != nullptr && *reinterpret_cast<const int32_t*>(def + g_diplo_v39_off_cnt) == 0) {
        IncStatField(&MdStatShard::diplo_empty_skips);
        return 1u;
    }
    return g_orig_diplo_v39(action, tooltip, a3, a4);
}

uint8_t __fastcall DetourScriptedDiploV60(const uint8_t* action) noexcept {
    if (action == nullptr) {
        return g_orig_diplo_v60(action);
    }
    const uint8_t* const def = *reinterpret_cast<const uint8_t* const*>(action + g_diplo_v60_off_def);
    if (def != nullptr && *reinterpret_cast<const int32_t*>(def + g_diplo_v60_off_cnt) == 0) {
        const uint8_t* const cost_sv = def + g_diplo_v60_off_cost;
        const uint8_t* const cp_sv   = def + g_diplo_v60_off_cp;
        if (cost_sv[9] != 0u && *reinterpret_cast<const int64_t*>(cost_sv + 0x40) <= 0LL &&
            cp_sv[9]   != 0u && *reinterpret_cast<const int64_t*>(cp_sv   + 0x40) <= 0LL) {
            IncStatField(&MdStatShard::diplo_empty_skips);
            return 1u;
        }
    }
    return g_orig_diplo_v60(action);
}

bool ExtractDiploDefAndCnt(uintptr_t base,
                           uint32_t fn_rva,
                           size_t scan_len,
                           uint32_t& out_off_def,
                           uint32_t& out_off_cnt) noexcept {
    out_off_def = 0u;
    out_off_cnt = 0u;
    if (!fn_rva || scan_len == 0u || scan_len > 0x500u) return false;

    DWORD64 img_base = 0u;
    if (const PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(base + fn_rva, &img_base, nullptr)) {
        const uintptr_t fn_end = static_cast<uintptr_t>(img_base) + rf->EndAddress;
        if (fn_end > base + fn_rva) {
            const size_t pdata_len = static_cast<size_t>(fn_end - (base + fn_rva));
            if (pdata_len < scan_len) {
                scan_len = pdata_len;
            }
        }
    }

    uint8_t code[0x500]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, scan_len)) {
        return false;
    }

    size_t off = 0u;
    bool saw_ret = false;
    while (off < scan_len) {
        if (code[off] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, scan_len - off);
        if (ins.len == 0u || off + ins.len > scan_len) break;
        const uint8_t* p = code + off;
        if (p[0] == 0xC3u || p[0] == 0xC2u) {
            saw_ret = true;
        }
        if (p[0] == 0x48u && p[1] == 0x8Bu && (p[2] == 0x4Bu || p[2] == 0x8Bu) && ins.disp32 > 0) {
            const size_t next_off = off + ins.len;
            if (next_off < scan_len) {
                const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(code + next_off, scan_len - next_off);
                const uint8_t* q = code + next_off;
                if (ins2.len > 0u && q[0] == 0x83u && (q[1] == 0x79u || q[1] == 0xB9u) &&
                    ins2.imm_size == 1u && q[ins2.imm_off] == 0x00u && ins2.disp32 > 0) {
                    const size_t jcc_off = next_off + ins2.len;
                    const bool has_jcc = (jcc_off < scan_len) &&
                        (code[jcc_off] == 0x74u || code[jcc_off] == 0x75u ||
                         (jcc_off + 1u < scan_len && code[jcc_off] == 0x0Fu &&
                          (code[jcc_off + 1u] == 0x84u || code[jcc_off + 1u] == 0x85u)));
                    if (has_jcc && !saw_ret) {
                        out_off_def = static_cast<uint32_t>(ins.disp32);
                        out_off_cnt = static_cast<uint32_t>(ins2.disp32);
                        return true;
                    }
                    return false;
                }
            }
        }
        off += ins.len;
    }
    return false;
}

bool ExtractDiploV60Layout(uintptr_t base, uint32_t fn_rva) noexcept {
    if (!fn_rva) return false;
    uint8_t code[0x160]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t off_def = 0u;
    uint32_t off_cost = 0u;
    uint32_t off_cp = 0u;
    uint32_t off_cnt = 0u;
    uint32_t eval_sv_rva = 0u;

    size_t off = 0u;
    while (off < sizeof(code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        const uint8_t* p = code + off;
        if (!off_def && p[0] == 0x48u && p[1] == 0x8Bu && (p[2] == 0x5Bu || p[2] == 0x9Bu) && ins.disp32 > 0) {
            off_def = static_cast<uint32_t>(ins.disp32);
        } else if (off_def && p[0] == 0x48u && p[1] == 0x8Du && (p[2] == 0x4Bu || p[2] == 0x8Bu) && ins.disp32 > 0) {
            if (!off_cost) {
                off_cost = static_cast<uint32_t>(ins.disp32);
            } else if (!off_cp) {
                off_cp = static_cast<uint32_t>(ins.disp32);
            }
        } else if (off_cost && !eval_sv_rva && ins.is_direct_call_rel32) {
            sig_x64::ExtractCallRel32Target(p, ins.len, fn_rva + static_cast<uint32_t>(off), eval_sv_rva);
        } else if (off_cp && !off_cnt && p[0] == 0x83u && (p[1] == 0x7Bu || p[1] == 0xBBu) &&
                   ins.imm_size == 1u && p[ins.imm_off] == 0x00u && ins.disp32 > 0) {
            off_cnt = static_cast<uint32_t>(ins.disp32);
        }
        off += ins.len;
    }

    if (!off_def || !off_cost || !off_cp || !off_cnt || !eval_sv_rva) {
        return false;
    }

    uint8_t sv_code[0x80]{};
    size_t sv_len = sizeof(sv_code);
    if (!eng::patch::SafeReadBytes(base + eval_sv_rva, sv_code, sv_len)) {
        sv_len = 0x60u;
        if (!eng::patch::SafeReadBytes(base + eval_sv_rva, sv_code, sv_len)) {
            return false;
        }
    }

    const bool has_abs14_hook =
        (sv_len >= 14u && sv_code[0] == 0xFFu && sv_code[1] == 0x25u &&
         sv_code[2] == 0x00u && sv_code[3] == 0x00u &&
         sv_code[4] == 0x00u && sv_code[5] == 0x00u);
    const bool has_near5_hook = (sv_len >= 5u && sv_code[0] == 0xE9u);

    bool saw_const_flag9 = false;
    bool saw_const_val40 = false;
    if (!has_abs14_hook) {
        size_t soff = 0u;
        while (soff < sv_len) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(sv_code + soff, sv_len - soff);
            if (ins.len == 0u || soff + ins.len > sv_len) break;
            const uint8_t* q = sv_code + soff;
            if (ins.len == 4u &&
                ((q[0] == 0x44u && q[1] == 0x38u && q[2] == 0x71u && q[3] == 0x09u) ||
                 (q[0] == 0x80u && q[1] == 0x79u && q[2] == 0x09u && q[3] == 0x00u))) {
                saw_const_flag9 = true;
            }
            if (ins.len == 4u && q[0] == 0x48u && q[1] == 0x8Bu && q[2] == 0x41u && q[3] == 0x40u) {
                saw_const_val40 = true;
            }
            soff += ins.len;
        }
    }
    if ((!saw_const_flag9 || !saw_const_val40) && (has_abs14_hook || has_near5_hook)) {
        const size_t scan_start = has_abs14_hook ? 0x0Eu : 0x05u;
        for (size_t i = scan_start; i + 4u <= sv_len; ++i) {
            const uint8_t* q = sv_code + i;
            if ((q[0] == 0x44u && q[1] == 0x38u && q[2] == 0x71u && q[3] == 0x09u) ||
                (q[0] == 0x80u && q[1] == 0x79u && q[2] == 0x09u && q[3] == 0x00u)) {
                saw_const_flag9 = true;
            }
            if (q[0] == 0x48u && q[1] == 0x8Bu && q[2] == 0x41u && q[3] == 0x40u) {
                saw_const_val40 = true;
            }
        }
    }
    if (!saw_const_flag9 || !saw_const_val40) {
        return false;
    }

    g_diplo_v60_off_def  = off_def;
    g_diplo_v60_off_cost = off_cost;
    g_diplo_v60_off_cp   = off_cp;
    g_diplo_v60_off_cnt  = off_cnt;
    return true;
}

using FnReinfHourlyUpd    = void(__fastcall*)(uint8_t* self);
using FnReinfCanUpdate    = uint8_t(__fastcall*)(void* owner);
using FnReinfGetCountry   = void*(__fastcall*)(const void* tag_ptr);
using FnReinfGetLogistics = void*(__fastcall*)(void* country);
using FnReinfCheckEmpty   = int32_t(__fastcall*)(void* sub_3d0);
using FnReinfOnEmpty      = void(__fastcall*)(void* mgr, void* rdi);
using FnReinfMidUpdate    = void(__fastcall*)(void* rdi);
using FnReinfDeliverUpg   = void(__fastcall*)(void* unit, void* upg_item, uint8_t flag);
using FnReinfDeliverLogi  = void(__fastcall*)(void* logistics, void* pool);
using FnReinfDeliverUnit  = void(__fastcall*)(void* unit, void* pool, uint8_t flag);
using FnReinfResetReq     = void(__fastcall*)(void* req, uint8_t flag);
using FnSortedEquipRatio  = int64_t*(__fastcall*)(const void* staged, int64_t* out, const void* req);
using FnScalarDtor        = void(__fastcall*)(void* obj, uint32_t flags);
using FnVoidVtblCall      = void(__fastcall*)(void* obj);

FnReinfHourlyUpd    g_orig_reinf_hourly_upd   = nullptr;
FnReinfCanUpdate    g_fn_reinf_can_update     = nullptr;
FnReinfGetCountry   g_fn_reinf_get_country    = nullptr;
FnReinfGetLogistics g_fn_reinf_get_logistics  = nullptr;
FnReinfCheckEmpty   g_fn_reinf_check_empty    = nullptr;
FnReinfOnEmpty      g_fn_reinf_on_empty       = nullptr;
FnReinfMidUpdate    g_fn_reinf_mid_update     = nullptr;
FnReinfDeliverUpg   g_fn_reinf_deliver_upg    = nullptr;
FnReinfDeliverLogi  g_fn_reinf_deliver_logi   = nullptr;
FnReinfDeliverUnit  g_fn_reinf_deliver_unit   = nullptr;
FnReinfResetReq     g_fn_reinf_reset_req      = nullptr;
FnSortedEquipRatio  g_fn_reinf_equip_ratio16  = nullptr;

const uint8_t* const* g_reinf_gamestate_slot  = nullptr;
const int64_t*        g_reinf_max_dur_ptr     = nullptr;
const int64_t*        g_reinf_step_ptr        = nullptr;
const uint8_t*        g_reinf_assert_enabled  = nullptr;
uint32_t              g_off_reinf_req_tick    = 0xA0u;
uint32_t              g_off_reinf_gs_tick     = 0x468u;
bool                  g_reinf_mp_skip_verified = false;

struct ManpowerEntry {
    int32_t tag;
    int32_t val;
};
static_assert(sizeof(ManpowerEntry) == 8u);

__forceinline bool HasZeroManpowerDeficit(const uint8_t* unit) noexcept {
    if (unit == nullptr) {
        return false;
    }
    const uint8_t* const mp_pool = unit + 0x3D0;
    const int32_t max_cnt = *reinterpret_cast<const int32_t*>(mp_pool + 0x3C);
    if (max_cnt <= 0) {
        return true;
    }
    if (max_cnt == 1) {
        const ManpowerEntry* const max_arr =
            *reinterpret_cast<const ManpowerEntry* const*>(mp_pool + 0x30);
        if (max_arr == nullptr) {
            return false;
        }
        const int32_t m_tag = max_arr[0].tag;
        const int32_t m_val = max_arr[0].val;
        const int32_t cur_cnt = *reinterpret_cast<const int32_t*>(mp_pool + 0x1C);
        if (cur_cnt <= 0) {
            return m_val <= 0;
        }
        const ManpowerEntry* const cur_arr =
            *reinterpret_cast<const ManpowerEntry* const*>(mp_pool + 0x10);
        if (cur_arr != nullptr && cur_arr[0].tag == m_tag) {
            const int32_t diff = static_cast<int32_t>(
                static_cast<uint32_t>(m_val) - static_cast<uint32_t>(cur_arr[0].val));
            return diff <= 0;
        }
    }
    return false;
}

void __fastcall DetourReinforceHourlyUpdate(uint8_t* self) noexcept {
    if (*g_reinf_assert_enabled != 0u) {
        g_orig_reinf_hourly_upd(self);
        return;
    }

    IncStatField(&MdStatShard::reinf_fast_calls);

    uint8_t* const rdi = self + 0x10;
    const int32_t req_cnt = *reinterpret_cast<const int32_t*>(self + 0x44);
    const int32_t upg_cnt = *reinterpret_cast<const int32_t*>(self + 0xC4);

    if (req_cnt == 0 && upg_cnt == 0 && g_reinf_mp_skip_verified) {
        const uint8_t* const mp_unit = *reinterpret_cast<const uint8_t* const*>(rdi + 0x20);
        if (HasZeroManpowerDeficit(mp_unit)) {
            return;
        }
    }

    if (g_fn_reinf_can_update(*reinterpret_cast<void**>(self + 8)) == 0u) {
        return;
    }

    uint8_t delivered_any = 0u;

    if (req_cnt > 0) {
        uint8_t* const arr_hdr = rdi + 0x28;
        const int32_t init_n = *reinterpret_cast<const int32_t*>(arr_hdr + 0x0C);
        if (init_n > 0) {
            uint8_t** const init_data = *reinterpret_cast<uint8_t***>(arr_hdr);
            if (init_data != nullptr && init_data[0] != nullptr) {
                const uint8_t* const p0 = init_data[0];
                _mm_prefetch(reinterpret_cast<const char*>(p0), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(p0 + 0x40), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(p0 + 0x80), _MM_HINT_T0);
            }
        }

        const int64_t max_dur = *g_reinf_max_dur_ptr;
        const int64_t step = *g_reinf_step_ptr;
        uint8_t* const unit = *reinterpret_cast<uint8_t**>(rdi + 0x20);
        int64_t dur = *reinterpret_cast<const int64_t*>(unit + 0x48);
        if (dur < 100000LL) {
            dur = 100000LL;
        } else if (dur > max_dur) {
            dur = max_dur;
        }

        const uint8_t* const gs = *g_reinf_gamestate_slot;
        const int32_t cur_tick = *reinterpret_cast<const int32_t*>(gs + g_off_reinf_gs_tick);
        void* logistics = nullptr;

        for (int32_t i = 0;; ++i) {
            const int32_t cur_n = *reinterpret_cast<const int32_t*>(arr_hdr + 0x0C);
            if (i >= cur_n) {
                break;
            }
            uint8_t** const data = *reinterpret_cast<uint8_t***>(arr_hdr);
            if (data == nullptr) {
                break;
            }
            if (i + 1 < cur_n) {
                const uint8_t* const p1 = data[i + 1];
                if (p1 != nullptr) {
                    _mm_prefetch(reinterpret_cast<const char*>(p1 + 0x80), _MM_HINT_T0);
                    const void* const p1_pool_data =
                        *reinterpret_cast<const void* const*>(p1 + 0x80);
                    if (p1_pool_data != nullptr) {
                        _mm_prefetch(reinterpret_cast<const char*>(p1_pool_data), _MM_HINT_T0);
                    }
                }
            }
            if (i + 2 < cur_n) {
                const uint8_t* const p2 = data[i + 2];
                if (p2 != nullptr) {
                    _mm_prefetch(reinterpret_cast<const char*>(p2), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(p2 + 0x40), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(p2 + 0x80), _MM_HINT_T0);
                }
            }
            uint8_t* const req = data[i];
            bool remove_req = false;

            if (req == nullptr) {
                remove_req = true;
            } else {
                const int32_t state = *reinterpret_cast<const int32_t*>(req + 0x20);
                if (state == 0) {
                    if (cur_tick >= *reinterpret_cast<const int32_t*>(req + g_off_reinf_req_tick)) {
                        const int32_t staged_n = *reinterpret_cast<const int32_t*>(req + 0x38 + 0x14);
                        const int32_t need_n   = *reinterpret_cast<const int32_t*>(req + 0x78 + 0x14);
                        if (staged_n > 0 && need_n > 0) {
                            int64_t ratio = 0LL;
                            g_fn_reinf_equip_ratio16(req + 0x38, &ratio, req + 0x78);
                            if (ratio > 0LL) {
                                *reinterpret_cast<int32_t*>(req + 0x20) = 1;
                            }
                        }
                    }
                } else if (state == 1) {
                    *reinterpret_cast<int64_t*>(req + 0x30) = dur;
                    int64_t prog = *reinterpret_cast<int64_t*>(req + 0x28) + step;
                    if (prog >= dur) {
                        prog = dur;
                        *reinterpret_cast<int32_t*>(req + 0x20) = 2;
                    }
                    *reinterpret_cast<int64_t*>(req + 0x28) = prog;
                } else if (state == 2) {
                    if (logistics == nullptr) {
                        void* const ctry = g_fn_reinf_get_country(unit + 0x1D8);
                        logistics = g_fn_reinf_get_logistics(ctry);
                    }
                    g_fn_reinf_deliver_logi(logistics, req + 0x38);
                    g_fn_reinf_deliver_unit(*reinterpret_cast<void**>(rdi + 0x20), req + 0x38, 0u);
                    delivered_any = 1u;

                    int64_t ratio = 0LL;
                    const int32_t staged_n = *reinterpret_cast<const int32_t*>(req + 0x38 + 0x14);
                    const int32_t need_n   = *reinterpret_cast<const int32_t*>(req + 0x78 + 0x14);
                    if (staged_n > 0 && need_n > 0) {
                        g_fn_reinf_equip_ratio16(req + 0x38, &ratio, req + 0x78);
                    }
                    if (ratio >= 100000LL) {
                        remove_req = true;
                    } else {
                        g_fn_reinf_reset_req(req, 0u);
                    }
                }

                if (!remove_req) {
                    const uint8_t* const pool = req + 0x78;
                    const int32_t pool_n = *reinterpret_cast<const int32_t*>(pool + 0x14);
                    if (pool_n <= 0) {
                        remove_req = true;
                    } else {
                        const uint8_t* const pool_data = *reinterpret_cast<const uint8_t* const*>(pool + 8);
                        if (EquipPoolDataAllZeroSse2(pool_data, pool_n)) {
                            remove_req = true;
                        }
                    }
                }
            }

            if (remove_req) {
                const int32_t cur_sz = *reinterpret_cast<const int32_t*>(arr_hdr + 0x0C);
                uint8_t** const cur_data = *reinterpret_cast<uint8_t***>(arr_hdr);
                if (cur_sz > 0 && i >= 0 && i < cur_sz && cur_data != nullptr) {
                    cur_data[i] = cur_data[cur_sz - 1];
                    *reinterpret_cast<int32_t*>(arr_hdr + 0x0C) = cur_sz - 1;
                    --i;
                }
                if (req != nullptr) {
                    void* const* vtbl = *reinterpret_cast<void* const* const*>(req);
                    reinterpret_cast<FnScalarDtor>(vtbl[0])(req, 1u);
                }
            }
        }

        if (*reinterpret_cast<const int32_t*>(rdi + 0x34) == 0) {
            uint8_t* const u2 = *reinterpret_cast<uint8_t**>(rdi + 0x20);
            if (g_fn_reinf_check_empty(u2 + 0x3D0) <= 0) {
                g_fn_reinf_on_empty(*reinterpret_cast<void**>(rdi + 0x40), rdi);
            }
        }
    }

    const uint8_t* const mp_unit = *reinterpret_cast<const uint8_t* const*>(rdi + 0x20);
    if (!g_reinf_mp_skip_verified || !HasZeroManpowerDeficit(mp_unit)) {
        g_fn_reinf_mid_update(rdi);
    }

    uint8_t upg_delivered = 0u;
    const int32_t cur_upg_cnt = *reinterpret_cast<const int32_t*>(self + 0xC4);
    if (cur_upg_cnt > 0) {
        const int64_t max_dur = *g_reinf_max_dur_ptr;
        const int64_t step = *g_reinf_step_ptr;
        const uint8_t* const upg_unit = *reinterpret_cast<const uint8_t* const*>(self + 0x90);
        int64_t upg_dur = *reinterpret_cast<const int64_t*>(upg_unit + 0x48);
        if (upg_dur < 100000LL) {
            upg_dur = 100000LL;
        } else if (upg_dur > max_dur) {
            upg_dur = max_dur;
        }

        for (intptr_t idx = static_cast<intptr_t>(cur_upg_cnt - 1); idx >= 0; --idx) {
            const int32_t live_upg_cnt = *reinterpret_cast<const int32_t*>(self + 0xC4);
            if (live_upg_cnt <= 0) {
                break;
            }
            if (idx >= static_cast<intptr_t>(live_upg_cnt)) {
                idx = static_cast<intptr_t>(live_upg_cnt - 1);
            }
            uint8_t** const upg_data = *reinterpret_cast<uint8_t***>(self + 0xB8);
            if (upg_data == nullptr) {
                break;
            }
            if (idx >= 2) {
                uint8_t* const p2 = upg_data[idx - 2];
                if (p2 != nullptr) {
                    _mm_prefetch(reinterpret_cast<const char*>(p2), _MM_HINT_T0);
                }
            }
            uint8_t* const item = upg_data[idx];
            if (item == nullptr) {
                continue;
            }
            const int32_t st = *reinterpret_cast<const int32_t*>(item + 8);
            if (st == 1) {
                *reinterpret_cast<int64_t*>(item + 0x18) = upg_dur;
                int64_t prog = *reinterpret_cast<int64_t*>(item + 0x10) + step;
                if (prog >= upg_dur) {
                    prog = upg_dur;
                    *reinterpret_cast<int32_t*>(item + 8) = 2;
                }
                *reinterpret_cast<int64_t*>(item + 0x10) = prog;
            } else if (st == 2) {
                upg_delivered = 1u;
                g_fn_reinf_deliver_upg(*reinterpret_cast<void**>(self + 0x90), item + 0x20, 0u);
                const int32_t cur_sz = *reinterpret_cast<const int32_t*>(self + 0xC4);
                uint8_t** const cur_data = *reinterpret_cast<uint8_t***>(self + 0xB8);
                if (cur_sz > 0 && idx >= 0 && idx < static_cast<intptr_t>(cur_sz) && cur_data != nullptr) {
                    cur_data[idx] = cur_data[cur_sz - 1];
                    *reinterpret_cast<int32_t*>(self + 0xC4) = cur_sz - 1;
                }
                void* const* vtbl = *reinterpret_cast<void* const* const*>(item);
                reinterpret_cast<FnScalarDtor>(vtbl[0])(item, 1u);
            }
        }
    }

    if ((upg_delivered | delivered_any) != 0u) {
        void* const owner = *reinterpret_cast<void**>(self + 8);
        void* const* vtbl = *reinterpret_cast<void* const* const*>(owner);
        reinterpret_cast<FnVoidVtblCall>(vtbl[0xB0 / 8])(owner);
    }
}

bool VerifyManpowerPoolLayout(uintptr_t base, uint32_t mid_upd_rva) noexcept {
    if (!mid_upd_rva) return false;
    uint8_t code[0x240]{};
    if (!eng::patch::SafeReadBytes(base + mid_upd_rva, code, sizeof(code))) {
        return false;
    }

    bool saw_unit20 = false;
    bool saw_pool3d0 = false;
    bool saw_max_cnt3c = false;
    bool saw_max_arr30 = false;
    bool prev_lea_pool = false;
    uint32_t get_max_rva = 0u;
    uint32_t get_cur_rva = 0u;

    size_t off = 0u;
    while (off < sizeof(code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        const uint8_t* p = code + off;

        if (ins.len == 4u && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x49u && p[3] == 0x20u) {
            saw_unit20 = true;
        }
        if (ins.len == 7u && p[0] == 0x4Cu && p[1] == 0x8Du && p[2] == 0xA9u && ins.disp32 == 0x3D0) {
            saw_pool3d0 = true;
        }
        if (ins.len == 4u && p[0] == 0x45u && p[1] == 0x39u && p[2] == 0x7Du && p[3] == 0x3Cu) {
            saw_max_cnt3c = true;
        }
        if (ins.len == 4u && p[0] == 0x49u && p[1] == 0x8Bu && p[2] == 0x4Du && p[3] == 0x30u) {
            saw_max_arr30 = true;
        }
        if (ins.len == 7u && p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x8Bu && ins.disp32 == 0x3D0) {
            prev_lea_pool = true;
        } else if (prev_lea_pool && ins.is_direct_call_rel32) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(p, ins.len, mid_upd_rva + static_cast<uint32_t>(off), tgt)) {
                if (!get_max_rva) {
                    get_max_rva = tgt;
                } else if (!get_cur_rva) {
                    const size_t next_off = off + ins.len;
                    if (next_off + 2u <= sizeof(code) &&
                        code[next_off] == 0x2Bu && code[next_off + 1u] == 0xF8u) {
                        get_cur_rva = tgt;
                    }
                }
            }
            prev_lea_pool = false;
        } else {
            prev_lea_pool = false;
        }
        off += ins.len;
    }

    if (!saw_unit20 || !saw_pool3d0 || !saw_max_cnt3c || !saw_max_arr30 ||
        !get_max_rva || !get_cur_rva) {
        return false;
    }

    auto verify_pool_getter = [&](uint32_t fn_rva, uint8_t off_arr, uint8_t off_cnt) noexcept -> bool {
        uint8_t gc[0x90]{};
        if (!eng::patch::SafeReadBytes(base + fn_rva, gc, sizeof(gc))) {
            return false;
        }
        bool saw_arr = false;
        bool saw_cnt = false;
        bool saw_stride8 = false;
        bool saw_val4 = false;
        size_t goff = 0u;
        while (goff < sizeof(gc)) {
            const sig_x64::InsnInfo gins = sig_x64::DecodeInsn(gc + goff, sizeof(gc) - goff);
            if (gins.len == 0u || goff + gins.len > sizeof(gc)) break;
            const uint8_t* q = gc + goff;
            if (gins.len == 4u && q[0] == 0x48u && q[1] == 0x8Bu && q[2] == 0x7Eu && q[3] == off_arr) {
                saw_arr = true;
            }
            if (gins.len == 4u && q[0] == 0x48u && q[1] == 0x63u && q[2] == 0x4Eu && q[3] == off_cnt) {
                saw_cnt = true;
            }
            if (gins.len == 4u && q[0] == 0x48u && q[1] == 0x8Du && q[2] == 0x34u && q[3] == 0xCFu) {
                saw_stride8 = true;
            }
            if (gins.len == 3u && q[0] == 0x8Bu && q[1] == 0x47u && q[2] == 0x04u) {
                saw_val4 = true;
            }
            goff += gins.len;
        }
        return saw_arr && saw_cnt && saw_stride8 && saw_val4;
    };

    return verify_pool_getter(get_max_rva, 0x30u, 0x3Cu) &&
           verify_pool_getter(get_cur_rva, 0x10u, 0x1Cu);
}

bool ExtractReinforceHelpers(uintptr_t base,
                             const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    const uint32_t fn_rva = sigs.rva_reinforce_hourly_upd;
    if (!fn_rva) return false;

    uint8_t code[0x240]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t calls[12]{};
    uint32_t call_n = 0u;
    uint32_t max_dur_rva = 0u;
    uint32_t step_rva = 0u;

    size_t off = 0u;
    while (off < sizeof(code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        const uint8_t* p = code + off;
        if (!max_dur_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x48u && p[1] == 0x3Bu && p[2] == 0x1Du) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), max_dur_rva);
        }
        if (!step_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x4Cu && p[1] == 0x8Bu && p[2] == 0x05u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), step_rva);
        }
        if (ins.is_direct_call_rel32 && call_n < 12u) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(p, ins.len, fn_rva + static_cast<uint32_t>(off), tgt)) {
                calls[call_n++] = tgt;
            }
        }
        off += ins.len;
    }

    if (call_n < 8u || !max_dur_rva || !step_rva) {
        return false;
    }

    const uint32_t upd_equip_rva = calls[3];
    if (sigs.rva_reinforce_upd_equip != 0u && sigs.rva_reinforce_upd_equip != upd_equip_rva) {
        return false;
    }

    uint8_t eq_code[0x340]{};
    if (!eng::patch::SafeReadBytes(base + upd_equip_rva, eq_code, sizeof(eq_code))) {
        return false;
    }

    uint32_t assert_rva = 0u;
    uint32_t gs_rva = 0u;
    uint32_t off_req_tick = 0u;
    uint32_t off_gs_tick = 0u;
    uint32_t ratio_rva = 0u;
    uint32_t deliver_logi_rva = 0u;
    uint32_t deliver_unit_rva = 0u;
    uint32_t reset_req_rva = 0u;

    size_t eoff = 0u;
    uint32_t prev_ins_tag = 0u;
    while (eoff < sizeof(eq_code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(eq_code + eoff, sizeof(eq_code) - eoff);
        if (ins.len == 0u || eoff + ins.len > sizeof(eq_code)) break;
        const uint8_t* p = eq_code + eoff;

        if (!assert_rva && ins.len == 6u && ins.has_rip_rel && p[0] == 0x38u && p[1] == 0x05u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, upd_equip_rva + static_cast<uint32_t>(eoff), assert_rva);
        }
        if (!gs_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x05u && eoff + 20u < sizeof(eq_code)) {
            const uint8_t* q = eq_code + eoff + 7u;
            if (q[0] == 0x8Bu && q[1] == 0x8Eu && q[6] == 0x39u && q[7] == 0x88u) {
                uint32_t d1 = 0u, d2 = 0u;
                std::memcpy(&d1, q + 2u, 4u);
                std::memcpy(&d2, q + 8u, 4u);
                if (d1 >= 0x80u && d1 <= 0x200u && (d1 & 3u) == 0u &&
                    d2 >= 0x200u && d2 <= 0x1000u && (d2 & 3u) == 0u) {
                    sig_x64::ExtractRipRelTarget(p, ins.len, upd_equip_rva + static_cast<uint32_t>(eoff), gs_rva);
                    off_req_tick = d1;
                    off_gs_tick  = d2;
                }
            }
        }

        if (ins.is_direct_call_rel32) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(p, ins.len, upd_equip_rva + static_cast<uint32_t>(eoff), tgt)) {
                if (prev_ins_tag == 1u && !ratio_rva) {
                    ratio_rva = tgt;
                } else if (prev_ins_tag == 2u && !deliver_logi_rva) {
                    deliver_logi_rva = tgt;
                } else if (prev_ins_tag == 3u && !deliver_unit_rva) {
                    deliver_unit_rva = tgt;
                } else if (prev_ins_tag == 4u && !reset_req_rva) {
                    reset_req_rva = tgt;
                }
            }
            prev_ins_tag = 0u;
        } else {
            if (ins.len == 5u && p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x54u && p[3] == 0x24u && p[4] == 0x30u) {
                prev_ins_tag = 1u;
            } else if (ins.len == 4u && p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x56u && p[3] == 0x38u) {
                prev_ins_tag = 2u;
            } else if (ins.len == 4u && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x49u && p[3] == 0x20u) {
                prev_ins_tag = 3u;
            } else if (ins.len == 3u && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0xCEu &&
                       eoff >= 2u && eq_code[eoff - 2u] == 0x33u && eq_code[eoff - 1u] == 0xD2u) {
                prev_ins_tag = 4u;
            } else {
                prev_ins_tag = 0u;
            }
        }
        eoff += ins.len;
    }

    if (!assert_rva || !gs_rva || !off_req_tick || !off_gs_tick ||
        !ratio_rva || !deliver_logi_rva || !deliver_unit_rva || !reset_req_rva) {
        return false;
    }
    if (sigs.rva_gamestate_ptr != 0u && sigs.rva_gamestate_ptr != gs_rva) {
        return false;
    }
    if (sigs.rva_sorted_equip_ratio16 != 0u && sigs.rva_sorted_equip_ratio16 != ratio_rva) {
        return false;
    }

    g_fn_reinf_can_update    = reinterpret_cast<FnReinfCanUpdate>(base + calls[0]);
    g_fn_reinf_get_country   = reinterpret_cast<FnReinfGetCountry>(base + calls[1]);
    g_fn_reinf_get_logistics = reinterpret_cast<FnReinfGetLogistics>(base + calls[2]);
    g_fn_reinf_check_empty   = reinterpret_cast<FnReinfCheckEmpty>(base + calls[4]);
    g_fn_reinf_on_empty      = reinterpret_cast<FnReinfOnEmpty>(base + calls[5]);
    g_fn_reinf_mid_update    = reinterpret_cast<FnReinfMidUpdate>(base + calls[6]);
    g_fn_reinf_deliver_upg   = reinterpret_cast<FnReinfDeliverUpg>(base + calls[7]);
    g_fn_reinf_equip_ratio16 = reinterpret_cast<FnSortedEquipRatio>(base + ratio_rva);
    g_fn_reinf_deliver_logi  = reinterpret_cast<FnReinfDeliverLogi>(base + deliver_logi_rva);
    g_fn_reinf_deliver_unit  = reinterpret_cast<FnReinfDeliverUnit>(base + deliver_unit_rva);
    g_fn_reinf_reset_req     = reinterpret_cast<FnReinfResetReq>(base + reset_req_rva);

    g_reinf_max_dur_ptr      = reinterpret_cast<const int64_t*>(base + max_dur_rva);
    g_reinf_step_ptr         = reinterpret_cast<const int64_t*>(base + step_rva);
    g_reinf_gamestate_slot   = reinterpret_cast<const uint8_t* const*>(base + gs_rva);
    g_reinf_assert_enabled   = reinterpret_cast<const uint8_t*>(base + assert_rva);
    g_off_reinf_req_tick     = off_req_tick;
    g_off_reinf_gs_tick      = off_gs_tick;
    g_reinf_mp_skip_verified = VerifyManpowerPoolLayout(base, calls[6]);
    return true;
}

using FnArmyApplyAttrition  = void(__fastcall*)(uint8_t* army);
using FnAttrTagCheck        = uint8_t(__fastcall*)(const void* tag_ptr);
using FnAttrTagGetIndex     = int32_t(__fastcall*)(const void* tag_ptr);
using FnAttrGetTracker      = void*(__fastcall*)(void* mgr, void* theatre);
using FnAttrCheckType       = uint8_t(__fastcall*)(void* army);
using FnAttrRemoveEquip     = void(__fastcall*)(void* pool, void* equip_type, int64_t amount_fp);
using FnAttrRecordLoss      = void(__fastcall*)(void* tracker, int32_t loss_type, void* equip_type, int32_t lost_cnt);
using FnAttrGetCombatSide   = const uint8_t*(__fastcall*)(void* side_obj);
using FnAttrGetCombatLog    = void*(__fastcall*)(void* side_obj);
using FnAttrRecordCombatLoss = void(__fastcall*)(void* combat_log, void* equip_type, int32_t loss_type, int64_t per_combat);

FnArmyApplyAttrition   g_orig_army_apply_attrition   = nullptr;
FnAttrTagCheck         g_fn_attr_tag_check           = nullptr;
FnAttrTagGetIndex      g_fn_attr_tag_get_index       = nullptr;
FnAttrGetTracker       g_fn_attr_get_tracker         = nullptr;
FnAttrCheckType        g_fn_attr_check_type          = nullptr;
FnAttrRemoveEquip      g_fn_attr_remove_equip        = nullptr;
FnAttrRecordLoss       g_fn_attr_record_loss         = nullptr;
FnAttrGetCombatSide    g_fn_attr_get_combat_side     = nullptr;
FnAttrGetCombatLog     g_fn_attr_get_combat_log      = nullptr;
FnAttrRecordCombatLoss g_fn_attr_record_combat_loss  = nullptr;

const int64_t*        g_attr_mult_global             = nullptr;
const int64_t*        g_attr_decay_global            = nullptr;
const int64_t*        g_attr_loss_coeff_ptr          = nullptr;
const uint8_t* const* g_attr_gamestate_slot          = nullptr;
const uint8_t*        g_attr_log_flag                = nullptr;
const uint8_t*        g_attr_desync_rec_flag         = nullptr;
const uint8_t*        g_attr_assert_enabled          = nullptr;
uint32_t*             g_attr_rand_count_ptr          = nullptr;
const uint32_t*       g_attr_rand_seed_ptr           = nullptr;

uint32_t              g_off_attr_equip_rel           = 0x308u;
uint32_t              g_off_attr_sub138_rel          = 0x2B0u;
bool                  g_attr_inline_tag_ok           = false;
uint32_t              g_attr_off_tag_map             = 0x340u;
uint32_t              g_attr_off_player_cnt          = 0x104u;
uint32_t              g_attr_off_players_ptr         = 0xF8u;
uint32_t              g_attr_off_player_tag          = 0x70u;
uint32_t              g_attr_player_stride           = 0xA0u;

__forceinline int32_t TagGetIndexInline(const uint8_t* gs, int32_t raw_tag, bool& out_oob) noexcept {
    out_oob = false;
    if (raw_tag == 0) {
        return 0;
    }
    if (gs == nullptr) {
        out_oob = true;
        return 0;
    }
    const int32_t* const tag_map =
        *reinterpret_cast<const int32_t* const*>(gs + g_attr_off_tag_map);
    const int32_t tag_cnt =
        *reinterpret_cast<const int32_t*>(gs + g_attr_off_tag_map + 0x0Cu);
    if (tag_map == nullptr || raw_tag < 0 || raw_tag >= tag_cnt) {
        out_oob = true;
        return 0;
    }
    return tag_map[static_cast<intptr_t>(raw_tag)];
}

__forceinline bool IsPlayerCountryInline(const uint8_t* gs,
                                         int32_t query_tag,
                                         int32_t& out_cidx,
                                         bool& out_cidx_valid,
                                         bool& out_oob) noexcept {
    out_cidx_valid = false;
    out_oob = false;
    if (gs == nullptr) {
        out_oob = true;
        return false;
    }
    const int32_t player_cnt = *reinterpret_cast<const int32_t*>(gs + g_attr_off_player_cnt);
    if (player_cnt <= 0) {
        return false;
    }
    const uint8_t* const players_base =
        *reinterpret_cast<const uint8_t* const*>(gs + g_attr_off_players_ptr);
    if (players_base == nullptr) {
        return false;
    }
    const int32_t* tag_map = nullptr;
    int32_t tag_cnt = 0;
    int32_t query_idx = 0;

    for (int32_t i = 0; i < player_cnt; ++i) {
        const uint8_t* const entry_tag_ptr =
            players_base + static_cast<size_t>(g_attr_off_player_tag) +
            static_cast<size_t>(i) * static_cast<size_t>(g_attr_player_stride);
        const int32_t entry_tag = *reinterpret_cast<const int32_t*>(entry_tag_ptr);
        if (entry_tag == query_tag) {
            return true;
        }
        if (entry_tag != 0 && query_tag != 0) {
            if (tag_map == nullptr) {
                tag_map = *reinterpret_cast<const int32_t* const*>(gs + g_attr_off_tag_map);
                tag_cnt = *reinterpret_cast<const int32_t*>(gs + g_attr_off_tag_map + 0x0Cu);
                if (tag_map == nullptr || query_tag < 0 || query_tag >= tag_cnt) {
                    out_oob = true;
                    return false;
                }
                query_idx = tag_map[static_cast<intptr_t>(query_tag)];
                out_cidx = query_idx;
                out_cidx_valid = true;
            }
            if (entry_tag < 0 || entry_tag >= tag_cnt) {
                out_oob = true;
                return false;
            }
            if (tag_map[static_cast<intptr_t>(entry_tag)] == query_idx) {
                return true;
            }
        }
    }
    return false;
}

__forceinline int64_t EvalCounterPrng100000(uint32_t seed, uint32_t count) noexcept {
    uint32_t ecx = seed - (count * 0x4AD685B3u);
    uint32_t edx = (ecx >> 8u) ^ ecx;
    edx += 0x68E31DA4u;
    uint32_t eax = (edx << 8u) ^ edx;
    ecx = eax * 0x1B56C4E9u;
    eax = (ecx >> 8u) ^ ecx;
    ecx = eax * 0x92D68CA2u;
    uint32_t r8d = ((ecx >> 8u) ^ ecx) & 0x7FFFFFFFu;
    return static_cast<int64_t>(r8d % 100000u);
}

__forceinline int32_t ComputeExactAttritionLostCount(int64_t base,
                                                     int64_t rel,
                                                     int32_t count,
                                                     uint32_t rand_seed,
                                                     uint32_t& rand_cnt,
                                                     bool& skipped_prng) noexcept {
    if (base == 0LL || rel >= 100000LL) {
        ++rand_cnt;
        skipped_prng = true;
        return 0;
    }

    const int64_t unrel = 100000LL - rel;
    const int64_t rate = MulDiv100000(unrel, base);
    int64_t loss_fp = (static_cast<uint64_t>(rate) <= 100000ULL &&
                       static_cast<uint32_t>(count) <= 100000u)
        ? (rate * static_cast<int64_t>(count))
        : MulDiv100000(rate, static_cast<int64_t>(count) * 100000LL);

    if (static_cast<uint64_t>(loss_fp) < 100000ULL) {
        const uint32_t cur_cnt = rand_cnt;
        ++rand_cnt;
        if (loss_fp == 0LL) {
            skipped_prng = true;
            return 0;
        }
        skipped_prng = false;
        const int64_t rng_fp = EvalCounterPrng100000(rand_seed, cur_cnt);
        return (loss_fp > rng_fp) ? 1 : 0;
    }

    const int64_t count_fp = static_cast<int64_t>(count) * 100000LL;
    const int64_t whole = static_cast<int64_t>(static_cast<int32_t>(loss_fp / 100000LL));
    const int64_t frac = loss_fp - whole * 100000LL;

    const uint32_t cur_cnt = rand_cnt;
    ++rand_cnt;

    if (frac <= 0LL) {
        skipped_prng = true;
    } else {
        skipped_prng = false;
        const int64_t rng_fp = EvalCounterPrng100000(rand_seed, cur_cnt);
        if (frac > rng_fp) {
            loss_fp += 100000LL;
        }
    }
    if (loss_fp > count_fp) {
        loss_fp = count_fp;
    }
    return static_cast<int32_t>(loss_fp / 100000LL);
}

struct AttrTrackerMru {
    const uint8_t* mgr     = nullptr;
    const uint8_t* theatre = nullptr;
    void*          entry   = nullptr;
    int32_t        idx     = -1;
    uint32_t       epoch   = 0u;
};

thread_local AttrTrackerMru t_attr_tracker_mru{};

__forceinline void* LookupTrackerFast(uint8_t* mgr, uint8_t* theatre) noexcept {
    const uint64_t target_handle = *reinterpret_cast<const uint64_t*>(theatre + 8);
    if (target_handle != 0ULL) {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(mgr + 0x14);
        uint8_t* const* const entries = *reinterpret_cast<uint8_t* const* const*>(mgr + 8);
        const uint32_t cur_epoch = g_md_session_epoch.load(std::memory_order_relaxed);

        if (t_attr_tracker_mru.epoch == cur_epoch &&
            t_attr_tracker_mru.mgr == mgr &&
            t_attr_tracker_mru.theatre == theatre &&
            t_attr_tracker_mru.idx >= 0 &&
            t_attr_tracker_mru.idx < cnt &&
            entries[t_attr_tracker_mru.idx] == t_attr_tracker_mru.entry &&
            *reinterpret_cast<const uint64_t*>(
                static_cast<const uint8_t*>(t_attr_tracker_mru.entry) + 0xE0) == target_handle) {
            return t_attr_tracker_mru.entry;
        }

        for (int32_t i = 0; i < cnt; ++i) {
            uint8_t* const e = entries[i];
            if (e != nullptr && *reinterpret_cast<const uint64_t*>(e + 0xE0) == target_handle) {
                t_attr_tracker_mru.mgr     = mgr;
                t_attr_tracker_mru.theatre = theatre;
                t_attr_tracker_mru.entry   = e;
                t_attr_tracker_mru.idx     = i;
                t_attr_tracker_mru.epoch   = cur_epoch;
                return e;
            }
        }
    }

    void* const res = g_fn_attr_get_tracker(mgr, theatre);
    if (res != nullptr && target_handle != 0ULL) {
        const int32_t new_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x14);
        if (new_cnt > 0) {
            uint8_t* const* const entries = *reinterpret_cast<uint8_t* const* const*>(mgr + 8);
            if (entries[new_cnt - 1] == res) {
                t_attr_tracker_mru.mgr     = mgr;
                t_attr_tracker_mru.theatre = theatre;
                t_attr_tracker_mru.entry   = res;
                t_attr_tracker_mru.idx     = new_cnt - 1;
                t_attr_tracker_mru.epoch   = g_md_session_epoch.load(std::memory_order_relaxed);
            }
        }
    }
    return res;
}

void __fastcall DetourArmyApplyAttrition(uint8_t* army) noexcept {
    if (army == nullptr) {
        return;
    }
    const uint8_t* const rh = *reinterpret_cast<const uint8_t* const*>(army + 0x478);
    if (rh != nullptr) {
        _mm_prefetch(reinterpret_cast<const char*>(rh), _MM_HINT_T0);
        _mm_prefetch(reinterpret_cast<const char*>(rh + 0x40), _MM_HINT_T0);
        _mm_prefetch(reinterpret_cast<const char*>(rh + 0xC0), _MM_HINT_T0);
    }

    const int64_t attr = *reinterpret_cast<const int64_t*>(army + 0x438);
    if (attr <= 0LL) {
        return;
    }

    const uint8_t* const eq_vec_pf = *reinterpret_cast<const uint8_t* const*>(army + 0x368);
    if (eq_vec_pf != nullptr) {
        _mm_prefetch(reinterpret_cast<const char*>(eq_vec_pf), _MM_HINT_T0);
    }

    const uint8_t* const combat_sub = *reinterpret_cast<const uint8_t* const*>(army + 0x3B8);
    if (combat_sub != nullptr && combat_sub[0x234] != 0u) {
        return;
    }

    if (*g_attr_log_flag != 0u || *g_attr_desync_rec_flag != 0u || *g_attr_assert_enabled != 0u) {
        g_orig_army_apply_attrition(army);
        return;
    }

    const TlsMdShardHandle& stats_h = LocalStatsHandle();
    AddStat(stats_h, &MdStatShard::attrition_fast_calls, 1u);

    const int64_t attr_mult = (*reinterpret_cast<const int32_t*>(army + 0x20C) > 0)
        ? *g_attr_mult_global
        : 100000LL;

    const int64_t decay = MulDiv100000(attr, *g_attr_decay_global);
    int64_t v428 = *reinterpret_cast<int64_t*>(army + 0x428) - decay;
    *reinterpret_cast<int64_t*>(army + 0x428) = v428;
    if (*reinterpret_cast<int64_t*>(army + 0x420) < 0LL) {
        *reinterpret_cast<int64_t*>(army + 0x420) = 0LL;
    }
    if (v428 < 0LL) {
        *reinterpret_cast<int64_t*>(army + 0x428) = 0LL;
    }

    void* tracker = nullptr;
    uint8_t* const theatre = *reinterpret_cast<uint8_t**>(army + 0xC0);
    if (theatre != nullptr) {
        const uint8_t* const tag_ptr = (*reinterpret_cast<const int32_t*>(army + 0x1DC) > 0)
            ? (army + 0x1DC)
            : (army + 0x1D8);
        const uint8_t* const gs = g_attr_gamestate_slot ? *g_attr_gamestate_slot : nullptr;
        if (gs != nullptr) {
            const bool all_tracked = (*reinterpret_cast<const int32_t*>(gs + 0x520) <= 0);
            uint8_t* const* const mgrs = *reinterpret_cast<uint8_t* const* const*>(gs + 0x880);
            bool need_tracker = all_tracked;
            int32_t cidx = 0;
            bool cidx_valid = false;
            bool inline_oob = false;
            if (g_attr_inline_tag_ok) {
                const int32_t raw_tag = *reinterpret_cast<const int32_t*>(tag_ptr);
                if (!need_tracker) {
                    need_tracker = IsPlayerCountryInline(gs, raw_tag, cidx, cidx_valid, inline_oob);
                    if (inline_oob) {
                        need_tracker = (g_fn_attr_tag_check(tag_ptr) != 0u);
                        cidx_valid = false;
                    }
                }
                if (need_tracker && !cidx_valid) {
                    bool idx_oob = false;
                    cidx = TagGetIndexInline(gs, raw_tag, idx_oob);
                    if (idx_oob) {
                        cidx = (raw_tag == 0) ? 0 : g_fn_attr_tag_get_index(tag_ptr);
                    }
                }
            } else if (all_tracked || g_fn_attr_tag_check(tag_ptr) != 0u) {
                need_tracker = true;
                cidx = (*reinterpret_cast<const int32_t*>(tag_ptr) == 0)
                    ? 0
                    : g_fn_attr_tag_get_index(tag_ptr);
            }
            if (need_tracker && mgrs != nullptr && cidx >= 0) {
                uint8_t* const mgr = mgrs[cidx];
                if (mgr != nullptr) {
                    tracker = LookupTrackerFast(mgr, theatre);
                }
            }
        }
    }

    const int32_t equip_cnt = *reinterpret_cast<const int32_t*>(army + 0x374);
    if (equip_cnt <= 0) {
        return;
    }

    const int64_t loss_coeff = *g_attr_loss_coeff_ptr;
    uint32_t rand_cnt = *g_attr_rand_count_ptr;
    const int64_t base = MulDiv100000(MulDiv100000(attr, attr_mult), loss_coeff);

    const uint8_t* eq_vec = *reinterpret_cast<const uint8_t* const*>(army + 0x368);

    if (base == 0LL) {
        uint32_t active_slots = 0u;
        for (int32_t i = 0; i < equip_cnt; ++i) {
            const int64_t amt_fp = *reinterpret_cast<const int64_t*>(
                eq_vec + static_cast<size_t>(i) * 16u + 8u);
            active_slots += static_cast<uint32_t>(amt_fp >= 100000LL);
        }
        if (active_slots != 0u) {
            *g_attr_rand_count_ptr = rand_cnt + active_slots;
            AddStat(stats_h, &MdStatShard::attrition_prng_skips, active_slots);
        }
        return;
    }

    const uint32_t rand_seed = *g_attr_rand_seed_ptr;
    bool has_rel_bonus = false;
    int64_t rel_bonus = 100000LL;
    int32_t loss_type = 1;
    bool loss_type_computed = false;
    uint64_t local_prng_skips = 0u;

    constexpr int32_t kCombatLogStackCap = 16;
    void* combat_logs_cache[kCombatLogStackCap]{};
    int32_t cached_c_cnt = 0;
    uint8_t* const* cached_c_ptr = nullptr;
    bool combat_logs_valid = false;

    for (int32_t i = 0; i < equip_cnt; ++i) {
        if (i + 2 < equip_cnt) {
            const uint8_t* const pf_slot = eq_vec + static_cast<size_t>(i + 2) * 16u;
            if (*reinterpret_cast<const int64_t*>(pf_slot + 8) >= 100000LL) {
                const uint8_t* const pf_et = *reinterpret_cast<const uint8_t* const*>(pf_slot);
                if (pf_et != nullptr) {
                    _mm_prefetch(reinterpret_cast<const char*>(pf_et + g_off_attr_equip_rel), _MM_HINT_T0);
                }
            }
        }

        const uint8_t* const slot_ptr = eq_vec + static_cast<size_t>(i) * 16u;
        const int64_t amt_fp = *reinterpret_cast<const int64_t*>(slot_ptr + 8);
        if (amt_fp < 100000LL) {
            continue;
        }
        const int32_t count = static_cast<int32_t>(amt_fp / 100000LL);
        if (count < 1) {
            continue;
        }

        if (!has_rel_bonus) {
            const uint8_t* const sub138 = *reinterpret_cast<const uint8_t* const*>(army + 0x138);
            if (sub138 != nullptr) {
                rel_bonus = *reinterpret_cast<const int64_t*>(sub138 + g_off_attr_sub138_rel) + 100000LL;
            }
            has_rel_bonus = true;
        }

        uint8_t* const equip_type = *reinterpret_cast<uint8_t* const*>(slot_ptr);
        int64_t eq_rel = *reinterpret_cast<const int64_t*>(equip_type + g_off_attr_equip_rel);
        if (eq_rel > 100000LL) {
            eq_rel = 100000LL;
        }
        const int64_t rel = MulDiv100000(eq_rel, rel_bonus);

        bool skipped = false;
        const int32_t lost_count = ComputeExactAttritionLostCount(
            base, rel, count, rand_seed, rand_cnt, skipped);
        if (skipped) {
            ++local_prng_skips;
        }
        if (lost_count <= 0) {
            continue;
        }

        if (!loss_type_computed) {
            if (*reinterpret_cast<const int32_t*>(army + 0x1B4) > 0) {
                loss_type = 2;
            } else if (tracker != nullptr && g_fn_attr_check_type(army) != 0u) {
                loss_type = 3;
            } else {
                loss_type = 1;
            }
            loss_type_computed = true;
        }

        *g_attr_rand_count_ptr = rand_cnt;

        const int64_t lost_fp = static_cast<int64_t>(lost_count) * 100000LL;
        g_fn_attr_remove_equip(army + 0x348, equip_type, lost_fp);
        eq_vec = *reinterpret_cast<const uint8_t* const*>(army + 0x368);
        if (tracker != nullptr) {
            g_fn_attr_record_loss(tracker, loss_type, equip_type, lost_count);
        }

        const int32_t c_cnt = *reinterpret_cast<const int32_t*>(army + 0x1B4);
        if (c_cnt > 0) {
            const int64_t denom = static_cast<int64_t>(c_cnt) * 100000LL;
            int64_t per_combat = 0xFFFFFFFFLL;
            if (denom != 0LL &&
                (static_cast<uint64_t>(lost_fp) + 0x7FFFFFFFFFFFFFFEULL <= 0xFFFFFFFFFFFFFFFCULL)) {
                per_combat = static_cast<int64_t>(static_cast<uint64_t>(lost_fp) * 100000ULL) / denom;
            }

            uint8_t* const* const combats = *reinterpret_cast<uint8_t* const* const*>(army + 0x1A8);
            auto resolve_combat_log = [&](uint8_t* combat) noexcept -> void* {
                void* const side28 = *reinterpret_cast<void**>(combat + 0x28);
                const uint8_t* const side_arr = g_fn_attr_get_combat_side(side28);
                const int32_t side_n = *reinterpret_cast<const int32_t*>(side_arr + 0x0C);
                bool in_side28 = false;
                if (side_n > 0) {
                    const uint8_t* const* const sdata = *reinterpret_cast<const uint8_t* const* const*>(side_arr);
                    for (int32_t si = 0; si < side_n; ++si) {
                        if (sdata[si] == army) {
                            in_side28 = true;
                            break;
                        }
                    }
                }
                void* const side_obj = in_side28
                    ? *reinterpret_cast<void**>(combat + 0x28)
                    : *reinterpret_cast<void**>(combat + 0x30);
                return g_fn_attr_get_combat_log(side_obj);
            };

            if (c_cnt <= kCombatLogStackCap && combats != nullptr) {
                if (!combat_logs_valid || cached_c_cnt != c_cnt || cached_c_ptr != combats) {
                    for (int32_t ci = 0; ci < c_cnt; ++ci) {
                        combat_logs_cache[ci] = resolve_combat_log(combats[ci]);
                    }
                    cached_c_cnt = c_cnt;
                    cached_c_ptr = combats;
                    combat_logs_valid = true;
                }
                for (int32_t ci = 0; ci < c_cnt; ++ci) {
                    g_fn_attr_record_combat_loss(combat_logs_cache[ci], equip_type, loss_type, per_combat);
                }
            } else if (combats != nullptr) {
                for (int32_t ci = 0; ci < c_cnt; ++ci) {
                    void* const combat_log = resolve_combat_log(combats[ci]);
                    g_fn_attr_record_combat_loss(combat_log, equip_type, loss_type, per_combat);
                }
            }
        }

        rand_cnt = *g_attr_rand_count_ptr;
    }

    *g_attr_rand_count_ptr = rand_cnt;
    if (local_prng_skips != 0u) {
        AddStat(stats_h, &MdStatShard::attrition_prng_skips, local_prng_skips);
    }
}

bool VerifyInlineTagHelpers(uintptr_t base,
                            uint32_t gs_rva,
                            uint32_t tag_check_rva,
                            uint32_t tag_idx_rva) noexcept {
    if (!gs_rva || !tag_check_rva || !tag_idx_rva) return false;

    uint8_t idx_code[0xE0]{};
    if (!eng::patch::SafeReadBytes(base + tag_idx_rva, idx_code, sizeof(idx_code))) {
        return false;
    }
    bool saw_idx_gs = false;
    uint32_t off_tag_map = 0u;
    bool saw_idx_load = false;
    size_t ioff = 0u;
    while (ioff < sizeof(idx_code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(idx_code + ioff, sizeof(idx_code) - ioff);
        if (ins.len == 0u || ioff + ins.len > sizeof(idx_code)) break;
        const uint8_t* p = idx_code + ioff;
        if (ins.len == 7u && ins.has_rip_rel && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x0Du) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractRipRelTarget(p, ins.len, tag_idx_rva + static_cast<uint32_t>(ioff), tgt) &&
                tgt == gs_rva) {
                saw_idx_gs = true;
            }
        }
        if (saw_idx_gs && !off_tag_map && ins.len == 7u &&
            p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x81u && ins.disp32 > 0) {
            off_tag_map = static_cast<uint32_t>(ins.disp32);
        }
        if (off_tag_map && ins.len == 3u && p[0] == 0x8Bu && p[1] == 0x04u && p[2] == 0x90u) {
            saw_idx_load = true;
        }
        ioff += ins.len;
    }
    if (!saw_idx_gs || !off_tag_map || !saw_idx_load) {
        return false;
    }

    uint8_t chk_code[0x180]{};
    if (!eng::patch::SafeReadBytes(base + tag_check_rva, chk_code, sizeof(chk_code))) {
        return false;
    }
    bool saw_chk_gs = false;
    uint32_t off_player_cnt = 0u;
    uint32_t off_players_ptr = 0u;
    uint32_t off_player_tag = 0u;
    uint32_t player_stride = 0u;
    uint32_t tag_eq_rva = 0u;

    size_t coff = 0u;
    while (coff < sizeof(chk_code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(chk_code + coff, sizeof(chk_code) - coff);
        if (ins.len == 0u || coff + ins.len > sizeof(chk_code)) break;
        const uint8_t* p = chk_code + coff;
        if (ins.len == 7u && ins.has_rip_rel && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x2Du) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractRipRelTarget(p, ins.len, tag_check_rva + static_cast<uint32_t>(coff), tgt) &&
                tgt == gs_rva) {
                saw_chk_gs = true;
            }
        } else if (saw_chk_gs) {
            if (!off_player_cnt && ins.len == 7u &&
                p[0] == 0x48u && p[1] == 0x63u && p[2] == 0xB5u && ins.disp32 > 0) {
                off_player_cnt = static_cast<uint32_t>(ins.disp32);
            }
            if (!off_players_ptr && ins.len == 7u &&
                p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x8Du && ins.disp32 > 0) {
                off_players_ptr = static_cast<uint32_t>(ins.disp32);
            }
            if (off_players_ptr && !off_player_tag && ins.len == 4u &&
                p[0] == 0x48u && p[1] == 0x83u && p[2] == 0xC1u && p[3] > 0u) {
                off_player_tag = static_cast<uint32_t>(p[3]);
            }
            if (off_player_tag && !tag_eq_rva && ins.is_direct_call_rel32) {
                sig_x64::ExtractCallRel32Target(p, ins.len, tag_check_rva + static_cast<uint32_t>(coff), tag_eq_rva);
            }
            if (tag_eq_rva && !player_stride && ins.len == 7u &&
                p[0] == 0x48u && p[1] == 0x81u && p[2] == 0xC7u) {
                int32_t stride_s = 0;
                std::memcpy(&stride_s, p + 3, 4u);
                if (stride_s > 0) {
                    player_stride = static_cast<uint32_t>(stride_s);
                }
            }
        }
        coff += ins.len;
    }
    if (!saw_chk_gs || !off_player_cnt || !off_players_ptr || !off_player_tag ||
        !tag_eq_rva || !player_stride) {
        return false;
    }

    uint8_t eq_code[0x150]{};
    if (!eng::patch::SafeReadBytes(base + tag_eq_rva, eq_code, sizeof(eq_code))) {
        return false;
    }
    bool saw_eq_gs = false;
    bool saw_eq_map = false;
    bool saw_eq_cmp1 = false;
    bool saw_eq_cmp2 = false;
    size_t eoff = 0u;
    while (eoff < sizeof(eq_code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(eq_code + eoff, sizeof(eq_code) - eoff);
        if (ins.len == 0u || eoff + ins.len > sizeof(eq_code)) break;
        const uint8_t* p = eq_code + eoff;
        if (ins.len == 7u && ins.has_rip_rel && p[0] == 0x4Cu && p[1] == 0x8Bu && p[2] == 0x05u) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractRipRelTarget(p, ins.len, tag_eq_rva + static_cast<uint32_t>(eoff), tgt) &&
                tgt == gs_rva) {
                saw_eq_gs = true;
            }
        }
        if (saw_eq_gs && ins.len == 7u && p[0] == 0x4Du && p[1] == 0x8Bu && p[2] == 0x80u &&
            static_cast<uint32_t>(ins.disp32) == off_tag_map) {
            saw_eq_map = true;
        }
        if (saw_eq_map && ins.len == 4u &&
            p[0] == 0x41u && p[1] == 0x8Bu && p[2] == 0x0Cu && p[3] == 0xB8u) {
            saw_eq_cmp1 = true;
        }
        if (saw_eq_cmp1 && ins.len == 4u &&
            p[0] == 0x41u && p[1] == 0x39u && p[2] == 0x0Cu && p[3] == 0x90u) {
            saw_eq_cmp2 = true;
        }
        eoff += ins.len;
    }
    if (!saw_eq_gs || !saw_eq_map || !saw_eq_cmp1 || !saw_eq_cmp2) {
        return false;
    }

    g_attr_off_tag_map     = off_tag_map;
    g_attr_off_player_cnt  = off_player_cnt;
    g_attr_off_players_ptr = off_players_ptr;
    g_attr_off_player_tag  = off_player_tag;
    g_attr_player_stride   = player_stride;
    g_attr_inline_tag_ok   = true;
    return true;
}

bool ExtractAttritionHelpers(uintptr_t base, uint32_t fn_rva) noexcept {
    if (!fn_rva) return false;
    uint8_t code[0x398]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t mult_rva = 0u;
    uint32_t decay_rva = 0u;
    uint32_t log_flag_rva = 0u;
    uint32_t assert_rva = 0u;
    uint32_t gs_rva = 0u;

    uint32_t tag_check_rva = 0u;
    uint32_t tag_idx_rva = 0u;
    uint32_t get_tracker_rva = 0u;
    uint32_t in_combat_rva = 0u;
    uint32_t check_type_rva = 0u;
    uint32_t lambda_rva = 0u;
    bool seen_gs_520 = false;
    bool seen_gs_880 = false;

    size_t off = 0u;
    while (off < sizeof(code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        const uint8_t* p = code + off;

        if (!mult_rva && ins.len == 8u && ins.has_rip_rel &&
            p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0x4Fu && p[3] == 0x05u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), mult_rva);
        }
        if (!decay_rva && ins.len == 8u && ins.has_rip_rel &&
            p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0xAFu && p[3] == 0x0Du) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), decay_rva);
        }
        if (ins.len == 6u && ins.has_rip_rel && p[0] == 0x38u && p[1] == 0x1Du) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), tgt)) {
                if (!log_flag_rva) {
                    log_flag_rva = tgt;
                } else if (!assert_rva) {
                    assert_rva = tgt;
                }
            }
        }
        if (!gs_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x2Du) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), gs_rva);
        }
        if (gs_rva && ins.disp_size == 4u) {
            if (ins.disp32 == 0x520) seen_gs_520 = true;
            if (ins.disp32 == 0x880) seen_gs_880 = true;
        }
        if (gs_rva && ins.is_direct_call_rel32) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(p, ins.len, fn_rva + static_cast<uint32_t>(off), tgt)) {
                if (!tag_check_rva)        tag_check_rva = tgt;
                else if (!tag_idx_rva)     tag_idx_rva = tgt;
                else if (!get_tracker_rva) get_tracker_rva = tgt;
                else if (!in_combat_rva)   in_combat_rva = tgt;
                else if (!check_type_rva)  check_type_rva = tgt;
                else if (!lambda_rva)      lambda_rva = tgt;
            }
        }
        off += ins.len;
    }

    if (!mult_rva || !decay_rva || !log_flag_rva || !assert_rva || !gs_rva ||
        !seen_gs_520 || !seen_gs_880 ||
        !tag_check_rva || !tag_idx_rva || !get_tracker_rva || !in_combat_rva ||
        !check_type_rva || !lambda_rva) {
        return false;
    }

    uint8_t ic_bytes[11]{};
    static constexpr uint8_t kInCombatPat[11] = {
        0x83, 0xB9, 0xB4, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x9F, 0xC0, 0xC3
    };
    if (!eng::patch::SafeReadBytes(base + in_combat_rva, ic_bytes, sizeof(ic_bytes)) ||
        !MemEquals(ic_bytes, kInCombatPat, sizeof(kInCombatPat))) {
        return false;
    }

    uint8_t lam_code[0x240]{};
    if (!eng::patch::SafeReadBytes(base + lambda_rva, lam_code, sizeof(lam_code))) {
        return false;
    }
    uint32_t lam_calls[10]{};
    uint32_t lam_n = 0u;
    uint32_t eq_rel_off = 0u;
    uint32_t sub138_rel_off = 0u;
    size_t loff = 0u;
    while (loff < sizeof(lam_code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(lam_code + loff, sizeof(lam_code) - loff);
        if (ins.len == 0u || loff + ins.len > sizeof(lam_code)) break;
        const uint8_t* lp = lam_code + loff;
        if (!eq_rel_off && ins.len == 7u && lp[0] == 0x49u && lp[1] == 0x8Bu && lp[2] == 0x86u) {
            uint32_t d = 0u;
            std::memcpy(&d, lp + 3u, 4u);
            if (d >= 0x240u && d <= 0x480u) eq_rel_off = d;
        }
        if (eq_rel_off && !sub138_rel_off && ins.len == 7u && lp[0] == 0x48u && lp[1] == 0x8Bu && lp[2] == 0x81u) {
            uint32_t d = 0u;
            std::memcpy(&d, lp + 3u, 4u);
            if (d >= 0x200u && d <= 0x400u) sub138_rel_off = d;
        }
        if (ins.is_direct_call_rel32 && lam_n < 10u) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(lam_code + loff, ins.len, lambda_rva + static_cast<uint32_t>(loff), tgt)) {
                lam_calls[lam_n++] = tgt;
            }
        }
        loff += ins.len;
    }
    if (lam_n < 7u || !eq_rel_off || !sub138_rel_off) {
        return false;
    }
    const uint32_t prng_rva = lam_calls[0];
    const uint32_t calc_loss_rva = lam_calls[1];

    uint8_t cl_code[0xE0]{};
    if (!eng::patch::SafeReadBytes(base + calc_loss_rva, cl_code, sizeof(cl_code))) {
        return false;
    }
    uint32_t loss_coeff_rva = 0u;
    size_t coff = 0u;
    while (coff < sizeof(cl_code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(cl_code + coff, sizeof(cl_code) - coff);
        if (ins.len == 0u || coff + ins.len > sizeof(cl_code)) break;
        const uint8_t* p = cl_code + coff;
        if (ins.len == 8u && ins.has_rip_rel &&
            p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0xAFu && p[3] == 0x15u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, calc_loss_rva + static_cast<uint32_t>(coff), loss_coeff_rva);
            break;
        }
        coff += ins.len;
    }
    if (!loss_coeff_rva) {
        return false;
    }

    uint8_t prng_code[0x1E0]{};
    if (!eng::patch::SafeReadBytes(base + prng_rva, prng_code, sizeof(prng_code))) {
        return false;
    }
    uint32_t rand_cnt_rva = 0u;
    uint32_t rand_seed_rva = 0u;
    uint32_t desync_rec_rva = 0u;
    bool seen_store_cnt = false;
    bool saw_c1 = false, saw_c2 = false, saw_c3 = false, saw_c4 = false;

    size_t poff = 0u;
    while (poff < sizeof(prng_code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(prng_code + poff, sizeof(prng_code) - poff);
        if (ins.len == 0u || poff + ins.len > sizeof(prng_code)) break;
        const uint8_t* p = prng_code + poff;

        if (!rand_cnt_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x44u && p[1] == 0x8Bu && p[2] == 0x0Du) {
            sig_x64::ExtractRipRelTarget(p, ins.len, prng_rva + static_cast<uint32_t>(poff), rand_cnt_rva);
        }
        if (rand_cnt_rva && !rand_seed_rva && ins.len == 6u && ins.has_rip_rel &&
            p[0] == 0x8Bu && p[1] == 0x0Du) {
            sig_x64::ExtractRipRelTarget(p, ins.len, prng_rva + static_cast<uint32_t>(poff), rand_seed_rva);
        }
        if (ins.len == 7u && ins.has_rip_rel && p[0] == 0x44u && p[1] == 0x89u && p[2] == 0x0Du) {
            uint32_t st_rva = 0u;
            if (sig_x64::ExtractRipRelTarget(p, ins.len, prng_rva + static_cast<uint32_t>(poff), st_rva) &&
                st_rva == rand_cnt_rva) {
                seen_store_cnt = true;
            }
        }
        if (ins.imm_size == 4u) {
            uint32_t imm = 0u;
            std::memcpy(&imm, p + ins.imm_off, 4u);
            if (imm == 0x4AD685B3u) saw_c1 = true;
            else if (imm == 0x68E31DA4u) saw_c2 = true;
            else if (imm == 0x1B56C4E9u) saw_c3 = true;
            else if (imm == 0x92D68CA2u) saw_c4 = true;
        }
        if (seen_store_cnt && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x80u && p[1] == 0x3Du && p[6] == 0x00u) {
            uint32_t fl_rva = 0u;
            if (sig_x64::ExtractRipRelTarget(p, ins.len, prng_rva + static_cast<uint32_t>(poff), fl_rva)) {
                if (fl_rva != log_flag_rva && !desync_rec_rva) {
                    desync_rec_rva = fl_rva;
                }
            }
        }
        poff += ins.len;
    }

    if (!rand_cnt_rva || !rand_seed_rva || !desync_rec_rva || !seen_store_cnt ||
        !saw_c1 || !saw_c2 || !saw_c3 || !saw_c4) {
        return false;
    }

    g_off_attr_equip_rel         = eq_rel_off;
    g_off_attr_sub138_rel        = sub138_rel_off;
    g_attr_mult_global           = reinterpret_cast<const int64_t*>(base + mult_rva);
    g_attr_decay_global          = reinterpret_cast<const int64_t*>(base + decay_rva);
    g_attr_loss_coeff_ptr        = reinterpret_cast<const int64_t*>(base + loss_coeff_rva);
    g_attr_gamestate_slot        = reinterpret_cast<const uint8_t* const*>(base + gs_rva);
    g_attr_log_flag              = reinterpret_cast<const uint8_t*>(base + log_flag_rva);
    g_attr_desync_rec_flag       = reinterpret_cast<const uint8_t*>(base + desync_rec_rva);
    g_attr_assert_enabled        = reinterpret_cast<const uint8_t*>(base + assert_rva);
    g_attr_rand_count_ptr        = reinterpret_cast<uint32_t*>(base + rand_cnt_rva);
    g_attr_rand_seed_ptr         = reinterpret_cast<const uint32_t*>(base + rand_seed_rva);

    g_fn_attr_tag_check          = reinterpret_cast<FnAttrTagCheck>(base + tag_check_rva);
    g_fn_attr_tag_get_index      = reinterpret_cast<FnAttrTagGetIndex>(base + tag_idx_rva);
    g_fn_attr_get_tracker        = reinterpret_cast<FnAttrGetTracker>(base + get_tracker_rva);
    g_fn_attr_check_type         = reinterpret_cast<FnAttrCheckType>(base + check_type_rva);
    g_fn_attr_remove_equip       = reinterpret_cast<FnAttrRemoveEquip>(base + lam_calls[2]);
    g_fn_attr_record_loss        = reinterpret_cast<FnAttrRecordLoss>(base + lam_calls[3]);
    g_fn_attr_get_combat_side    = reinterpret_cast<FnAttrGetCombatSide>(base + lam_calls[4]);
    g_fn_attr_get_combat_log     = reinterpret_cast<FnAttrGetCombatLog>(base + lam_calls[5]);
    g_fn_attr_record_combat_loss = reinterpret_cast<FnAttrRecordCombatLoss>(base + lam_calls[6]);

    g_attr_inline_tag_ok = false;
    VerifyInlineTagHelpers(base, gs_rva, tag_check_rva, tag_idx_rva);
    return true;
}

bool ExtractOosLogFlagsFromCall(uintptr_t base,
                                uint32_t oos_fn_rva,
                                uintptr_t& out_assert_addr,
                                uintptr_t& out_log_addr,
                                uintptr_t& out_desync_addr) noexcept {
    out_assert_addr = 0u;
    out_log_addr = 0u;
    out_desync_addr = 0u;
    if (!oos_fn_rva) return false;

    uint8_t code[0x160]{};
    if (!eng::patch::SafeReadBytes(base + oos_fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t assert_rva = 0u;
    uint32_t log_rva = 0u;
    uint32_t desync_rva = 0u;

    size_t off = 0u;
    while (off < sizeof(code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        const uint8_t* p = code + off;
        if (!assert_rva && ins.len == 6u && ins.has_rip_rel && p[0] == 0x38u && p[1] == 0x05u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, oos_fn_rva + static_cast<uint32_t>(off), assert_rva);
        }
        if (assert_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x80u && p[1] == 0x3Du && p[6] == 0x00u) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractRipRelTarget(p, ins.len, oos_fn_rva + static_cast<uint32_t>(off), tgt)) {
                if (!log_rva) {
                    log_rva = tgt;
                } else if (!desync_rva && tgt != log_rva) {
                    desync_rva = tgt;
                }
            }
        }
        off += ins.len;
    }

    if (!assert_rva || !log_rva || !desync_rva) {
        return false;
    }
    out_assert_addr = base + assert_rva;
    out_log_addr    = base + log_rva;
    out_desync_addr = base + desync_rva;
    return true;
}

bool InstallNavalSpotSkipStubs(uintptr_t base,
                               const hoi4_sigs::ResolvedSigs& sigs,
                               uint32_t& hooks_installed,
                               uint32_t& hooks_failed) noexcept {
    const uint32_t start_rva = sigs.rva_naval_spot_start;
    const uint32_t end_rva   = sigs.rva_naval_spot_end;
    if (!start_rva || !end_rva || end_rva <= start_rva + 16u || (end_rva - start_rva) > 0x200u) {
        return false;
    }

    static constexpr uint8_t kExpStart[7] = {0x48, 0x8B, 0x5E, 0x08, 0x45, 0x33, 0xC0};
    uint8_t block[0x200]{};
    const size_t block_len = static_cast<size_t>(end_rva - start_rva);
    if (!eng::patch::SafeReadBytes(base + start_rva, block, block_len) ||
        !MemEquals(block, kExpStart, sizeof(kExpStart))) {
        return false;
    }

    uint32_t oos_log_fn_rva = 0u;
    bool seen_500 = false;
    bool seen_r13_magic = false;
    size_t off = 0u;
    while (off < block_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(block + off, block_len - off);
        if (ins.len == 0u || off + ins.len > block_len) break;
        const uint8_t* p = block + off;
        if (ins.len == 10u && p[0] == 0x49u && p[1] == 0xBDu) {
            uint64_t imm = 0ULL;
            std::memcpy(&imm, p + 2, 8u);
            if (imm == 0x29F16B11C6D1E109ULL) {
                seen_r13_magic = true;
            }
        }
        if (ins.len == 6u && p[0] == 0x41u && p[1] == 0xB8u &&
            p[2] == 0x00u && p[3] == 0x05u && p[4] == 0x00u && p[5] == 0x00u) {
            seen_500 = true;
        } else if (seen_500 && !oos_log_fn_rva && ins.is_direct_call_rel32) {
            sig_x64::ExtractCallRel32Target(p, ins.len, start_rva + static_cast<uint32_t>(off), oos_log_fn_rva);
        }
        off += ins.len;
    }

    if (!seen_r13_magic || !oos_log_fn_rva) {
        return false;
    }

    uintptr_t assert_addr = 0u;
    uintptr_t log_addr = 0u;
    uintptr_t desync_addr = 0u;
    if (!ExtractOosLogFlagsFromCall(base, oos_log_fn_rva, assert_addr, log_addr, desync_addr)) {
        return false;
    }

    static constexpr uint8_t kExpEnd[4] = {0x0F, 0xB6, 0x5E, 0x30};
    uint8_t end_bytes[4]{};
    if (!eng::patch::SafeReadBytes(base + end_rva, end_bytes, sizeof(end_bytes)) ||
        !MemEquals(end_bytes, kExpEnd, sizeof(kExpEnd))) {
        return false;
    }

    const uintptr_t site = base + start_rva;
    const uintptr_t back = site + 7u;
    const uintptr_t skip_dst = base + end_rva;

    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 128u, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }

    const int64_t rel_to_stub = static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub)) -
                                static_cast<int64_t>(site + 5u);
    if (rel_to_stub < -0x7FFF0000LL || rel_to_stub > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }

    uint8_t* p = stub;
    auto emit_bytes = [&](const uint8_t* b, size_t n) {
        std::memcpy(p, b, n);
        p += n;
    };
    auto emit_mov_rax_imm64 = [&](uintptr_t v) {
        p[0] = 0x48u; p[1] = 0xB8u;
        std::memcpy(p + 2, &v, 8u);
        p += 10u;
    };

    uint8_t* jcc_noskip[5]{};
    size_t jcc_noskip_n = 0u;
    uint8_t* jcc_doskip[2]{};
    size_t jcc_doskip_n = 0u;

    const uintptr_t flag_addrs[3] = {log_addr, desync_addr, assert_addr};
    for (size_t fi = 0u; fi < 3u; ++fi) {
        emit_mov_rax_imm64(flag_addrs[fi]);
        p[0] = 0x80u; p[1] = 0x38u; p[2] = 0x00u; p += 3u;
        p[0] = 0x75u; p[1] = 0x00u;
        jcc_noskip[jcc_noskip_n++] = p;
        p += 2u;
    }

    static constexpr uint8_t kCmpInReg[4] = {0x80, 0x7E, 0x30, 0x00};
    emit_bytes(kCmpInReg, sizeof(kCmpInReg));
    p[0] = 0x74u; p[1] = 0x00u;
    jcc_doskip[jcc_doskip_n++] = p;
    p += 2u;

    static constexpr uint8_t kLoadType[3] = {0x8B, 0x46, 0x14};
    emit_bytes(kLoadType, sizeof(kLoadType));
    p[0] = 0x83u; p[1] = 0xF8u; p[2] = 0x01u; p += 3u;
    p[0] = 0x74u; p[1] = 0x00u;
    jcc_noskip[jcc_noskip_n++] = p;
    p += 2u;

    p[0] = 0x83u; p[1] = 0xF8u; p[2] = 0x03u; p += 3u;
    p[0] = 0x75u; p[1] = 0x00u;
    jcc_doskip[jcc_doskip_n++] = p;
    p += 2u;

    static constexpr uint8_t kCheckCombat[11] = {
        0x48, 0x8B, 0x46, 0x08,
        0x83, 0xB8, 0xB4, 0x01, 0x00, 0x00, 0x00
    };
    emit_bytes(kCheckCombat, sizeof(kCheckCombat));
    p[0] = 0x7Eu; p[1] = 0x00u;
    jcc_noskip[jcc_noskip_n++] = p;
    p += 2u;

    uint8_t* const lbl_doskip = p;
    emit_mov_rax_imm64(reinterpret_cast<uintptr_t>(&g_naval_spot_skips));
    p[0] = 0xF0u; p[1] = 0x48u; p[2] = 0xFFu; p[3] = 0x00u; p += 4u;
    static constexpr uint8_t kSetSkipRegs[14] = {
        0x49, 0xBD, 0x09, 0xE1, 0xD1, 0xC6, 0x11, 0x6B, 0xF1, 0x29,
        0x31, 0xFF,
        0x31, 0xD2
    };
    emit_bytes(kSetSkipRegs, sizeof(kSetSkipRegs));
    const int64_t rel_skip = static_cast<int64_t>(skip_dst) -
                             static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 5u);
    if (rel_skip < -0x7FFF0000LL || rel_skip > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }
    p[0] = 0xE9u;
    const int32_t rs32 = static_cast<int32_t>(rel_skip);
    std::memcpy(p + 1, &rs32, 4u);
    p += 5u;

    uint8_t* const lbl_noskip = p;
    emit_bytes(kExpStart, sizeof(kExpStart));
    const int64_t rel_back = static_cast<int64_t>(back) -
                             static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 5u);
    if (rel_back < -0x7FFF0000LL || rel_back > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }
    p[0] = 0xE9u;
    const int32_t rb32 = static_cast<int32_t>(rel_back);
    std::memcpy(p + 1, &rb32, 4u);
    p += 5u;

    for (size_t i = 0u; i < jcc_doskip_n; ++i) {
        const ptrdiff_t d = lbl_doskip - (jcc_doskip[i] + 2);
        if (d < -128 || d > 127) {
            eng::patch::SealNearPool();
            return false;
        }
        jcc_doskip[i][1] = static_cast<uint8_t>(static_cast<int8_t>(d));
    }
    for (size_t i = 0u; i < jcc_noskip_n; ++i) {
        const ptrdiff_t d = lbl_noskip - (jcc_noskip[i] + 2);
        if (d < -128 || d > 127) {
            eng::patch::SealNearPool();
            return false;
        }
        jcc_noskip[i][1] = static_cast<uint8_t>(static_cast<int8_t>(d));
    }

    if (!eng::patch::SealNearPool()) {
        return false;
    }

    uint8_t patch_start[7] = {0xE9, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90};
    const int32_t rstub32 = static_cast<int32_t>(rel_to_stub);
    std::memcpy(patch_start + 1, &rstub32, 4u);
    if (!eng::patch::InstallCodeBytesPatch("HOI4_NavalSpotSkipStart", site, kExpStart, patch_start, sizeof(kExpStart))) {
        ++hooks_failed;
        g_md_hooks_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    ++hooks_installed;
    g_md_hooks_installed.fetch_add(1u, std::memory_order_relaxed);

    const uint32_t mid_rva = sigs.rva_naval_spot_mid;
    if (mid_rva > start_rva && mid_rva + 5u < end_rva) {
        static constexpr uint8_t kExpMid[5] = {0x66, 0x0F, 0x7F, 0x75, 0x97};
        uint8_t mid_bytes[5]{};
        if (eng::patch::SafeReadBytes(base + mid_rva, mid_bytes, sizeof(mid_bytes)) &&
            MemEquals(mid_bytes, kExpMid, sizeof(kExpMid))) {
            const uintptr_t mid_site = base + mid_rva;
            bool mid_near = false;
            auto* mstub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(mid_site, 48u, &mid_near));
            if (mstub && mid_near) {
                const int64_t rel_to_mstub = static_cast<int64_t>(reinterpret_cast<uintptr_t>(mstub)) -
                                             static_cast<int64_t>(mid_site + 5u);
                if (rel_to_mstub >= -0x7FFF0000LL && rel_to_mstub <= 0x7FFF0000LL) {
                    uint8_t* mp = mstub;
                    mp[0] = 0x83u; mp[1] = 0x7Eu; mp[2] = 0x14u; mp[3] = 0x01u; mp += 4u;
                    mp[0] = 0x74u; mp[1] = 0x00u;
                    uint8_t* const j_noskip_mid = mp;
                    mp += 2u;

                    const uintptr_t cnt_addr = reinterpret_cast<uintptr_t>(&g_naval_spot_skips);
                    mp[0] = 0x48u; mp[1] = 0xB8u; std::memcpy(mp + 2, &cnt_addr, 8u); mp += 10u;
                    mp[0] = 0xF0u; mp[1] = 0x48u; mp[2] = 0xFFu; mp[3] = 0x00u; mp += 4u;
                    mp[0] = 0x31u; mp[1] = 0xD2u; mp += 2u;
                    const int64_t m_rel_skip = static_cast<int64_t>(skip_dst) -
                                               static_cast<int64_t>(reinterpret_cast<uintptr_t>(mp) + 5u);
                    mp[0] = 0xE9u;
                    const int32_t mrs32 = static_cast<int32_t>(m_rel_skip);
                    std::memcpy(mp + 1, &mrs32, 4u);
                    mp += 5u;

                    uint8_t* const lbl_noskip_mid = mp;
                    std::memcpy(mp, kExpMid, sizeof(kExpMid)); mp += sizeof(kExpMid);
                    const int64_t m_rel_back = static_cast<int64_t>(mid_site + 5u) -
                                               static_cast<int64_t>(reinterpret_cast<uintptr_t>(mp) + 5u);
                    mp[0] = 0xE9u;
                    const int32_t mrb32 = static_cast<int32_t>(m_rel_back);
                    std::memcpy(mp + 1, &mrb32, 4u);

                    const ptrdiff_t md = lbl_noskip_mid - (j_noskip_mid + 2);
                    if (md >= -128 && md <= 127 &&
                        m_rel_skip >= -0x7FFF0000LL && m_rel_skip <= 0x7FFF0000LL &&
                        m_rel_back >= -0x7FFF0000LL && m_rel_back <= 0x7FFF0000LL) {
                        j_noskip_mid[1] = static_cast<uint8_t>(static_cast<int8_t>(md));
                        if (eng::patch::SealNearPool()) {
                            uint8_t patch_mid[5] = {0xE9, 0x00, 0x00, 0x00, 0x00};
                            const int32_t rm32 = static_cast<int32_t>(rel_to_mstub);
                            std::memcpy(patch_mid + 1, &rm32, 4u);
                            if (eng::patch::InstallCodeBytesPatch("HOI4_NavalSpotSkipMid", mid_site, kExpMid, patch_mid, sizeof(kExpMid))) {
                                ++hooks_installed;
                                g_md_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
                            } else {
                                ++hooks_failed;
                                g_md_hooks_failed.fetch_add(1u, std::memory_order_relaxed);
                            }
                        }
                    } else {
                        eng::patch::SealNearPool();
                    }
                } else {
                    eng::patch::SealNearPool();
                }
            } else {
                eng::patch::SealNearPool();
            }
        }
    }

    return true;
}

struct CompEntry {
    int32_t f0;
    int32_t f4;
    int32_t f8;
    int32_t count;
};
static_assert(sizeof(CompEntry) == 16u);

constexpr int32_t kCompStackCap = 64;

__forceinline void CompSubtractInPlace(CompEntry* scratch,
                                       int32_t lhs_n,
                                       const CompEntry* rhs_data,
                                       int32_t rhs_n) noexcept {
    if (lhs_n <= 0 || rhs_n <= 0 || scratch == nullptr || rhs_data == nullptr) {
        return;
    }
    bool lhs_sorted = true;
    for (int32_t i = 1; i < lhs_n; ++i) {
        if (scratch[i].f0 < scratch[i - 1].f0) {
            lhs_sorted = false;
            break;
        }
    }
    int32_t l_cursor = 0;
    int32_t prev_rf0 = rhs_data[0].f0;
    bool rhs_sorted = true;
    for (int32_t ri = 0; ri < rhs_n; ++ri) {
        const CompEntry& r = rhs_data[ri];
        if (r.f0 < prev_rf0) {
            rhs_sorted = false;
        }
        prev_rf0 = r.f0;

        int32_t li = 0;
        if (lhs_sorted && rhs_sorted) {
            while (l_cursor < lhs_n && scratch[l_cursor].f0 < r.f0) {
                ++l_cursor;
            }
            li = l_cursor;
        }
        int32_t consumed = 0;
        for (; li < lhs_n; ++li) {
            CompEntry& s = scratch[li];
            if (lhs_sorted && s.f0 > r.f0) break;
            if (r.f0 != s.f0) continue;
            if (r.f8 != -1 && s.f4 != r.f8) continue;
            if (r.f4 != 0 && s.f4 != 0 && r.f4 != s.f4) continue;
            const int32_t rem = r.count - consumed;
            const int32_t take = (s.count < rem) ? s.count : rem;
            s.count -= take;
            consumed += take;
            if (consumed >= r.count) break;
        }
    }
}

__forceinline bool HasAnySubtractRemainingStack(const CompEntry* lhs_data,
                                                int32_t lhs_n,
                                                const CompEntry* rhs_data,
                                                int32_t rhs_n) noexcept {
    if (lhs_n <= 0 || lhs_data == nullptr) {
        return false;
    }
    if (rhs_n <= 0 || rhs_data == nullptr) {
        for (int32_t i = 0; i < lhs_n; ++i) {
            if (lhs_data[i].count > 0) {
                return true;
            }
        }
        return false;
    }
    CompEntry scratch[kCompStackCap];
    std::memcpy(scratch, lhs_data, static_cast<size_t>(lhs_n) * sizeof(CompEntry));
    CompSubtractInPlace(scratch, lhs_n, rhs_data, rhs_n);
    for (int32_t i = 0; i < lhs_n; ++i) {
        if (scratch[i].count > 0) {
            return true;
        }
    }
    return false;
}

__forceinline bool HasMissingOverlapStack(const CompEntry* desired_data,
                                          int32_t desired_n,
                                          const CompEntry* current_data,
                                          int32_t current_n,
                                          const CompEntry* avail_data,
                                          int32_t avail_n) noexcept {
    if (desired_n <= 0 || avail_n <= 0) {
        return false;
    }
    CompEntry scratch[kCompStackCap];
    std::memcpy(scratch, desired_data, static_cast<size_t>(desired_n) * sizeof(CompEntry));
    CompSubtractInPlace(scratch, desired_n, current_data, current_n);

    int32_t m_cnt = 0;
    for (int32_t i = 0; i < desired_n; ++i) {
        if (scratch[i].count > 0) {
            scratch[m_cnt++] = scratch[i];
        }
    }
    if (m_cnt == 0) {
        return false;
    }

    int32_t wild_cnt = 0;
    int32_t wild_role = -1;
    int32_t mi = 0;
    int32_t ai = 0;

    while (mi < m_cnt && ai < avail_n) {
        const CompEntry& m = scratch[mi];
        const CompEntry& a = avail_data[ai];
        const bool m_lt_a = (m.f0 != a.f0) ? (m.f0 < a.f0) : (m.f4 < a.f4);
        if (m_lt_a) {
            if (m.f4 == 0) {
                wild_cnt = m.count;
                wild_role = m.f0;
            }
            ++mi;
            continue;
        }
        const bool a_lt_m = (a.f0 != m.f0) ? (a.f0 < m.f0) : (a.f4 < m.f4);
        if (a_lt_m) {
            if (wild_cnt > 0 && a.f0 == wild_role) {
                const int32_t take = (wild_cnt < a.count) ? wild_cnt : a.count;
                if (take != 0) {
                    return true;
                }
                wild_cnt -= take;
            }
            ++ai;
            continue;
        }
        if (m.count >= a.count) {
            if (a.count != 0) {
                return true;
            }
        } else {
            return true;
        }
        ++ai;
    }

    if (wild_cnt > 0 && wild_role > 0) {
        while (ai < avail_n && wild_cnt > 0 && avail_data[ai].f0 == wild_role) {
            const int32_t take = (wild_cnt < avail_data[ai].count) ? wild_cnt : avail_data[ai].count;
            if (take != 0) {
                return true;
            }
            wild_cnt -= take;
            ++ai;
        }
    }
    return false;
}

using FnTfCompSubtract   = uint8_t*(__fastcall*)(const uint8_t* lhs, uint8_t* out, const uint8_t* rhs);
using FnPdxArrInit       = void(__fastcall*)(void* arr);
using FnTfCompEmplace    = int32_t*(__fastcall*)(void* arr, const CompEntry* key, const int32_t* init_val);
using FnTfCheckComp      = void(__fastcall*)(uint8_t* mission);
using FnTfGetCompHolder  = uint8_t*(__fastcall*)(void* tf);
using FnFindReinfTf      = void*(__fastcall*)(uint8_t* out_arr, const uint8_t* fleets_arr, uint8_t* src_tf);
using FnFleetIsDisabled  = uint8_t(__fastcall*)(void* fleet);
using FnFleetGetTfs      = const uint8_t*(__fastcall*)(void* fleet);
using FnTfIsAutoReinf    = uint8_t(__fastcall*)(void* tf);
using FnTfGetOrders      = const uint8_t*(__fastcall*)(void* tf);
using FnTfCompOverlap    = uint8_t*(__fastcall*)(const uint8_t* dst_holder, uint8_t* out_comp, const uint8_t* avail_comp);
using FnTfCompIsEmpty    = uint8_t(__fastcall*)(const uint8_t* comp);
using FnPdxAllocAlloc    = void*(__fastcall*)(void* alloc, size_t bytes, size_t align);
using FnPdxAllocFree     = void(__fastcall*)(void* alloc, void* ptr);

FnTfCompSubtract  g_orig_tf_comp_subtract    = nullptr;
void*             g_tf_comp_vtable           = nullptr;
FnPdxArrInit      g_fn_comp_pdx_arr_init     = nullptr;
FnTfCompEmplace   g_fn_comp_emplace          = nullptr;

FnTfCheckComp     g_orig_tf_check_comp       = nullptr;
FnTfGetCompHolder g_fn_check_tf_get_comp     = nullptr;

FnFindReinfTf     g_orig_find_reinf_tf       = nullptr;
FnPdxArrInit      g_fn_frt_pdx_arr_init      = nullptr;
FnTfGetCompHolder g_fn_frt_tf_get_comp       = nullptr;
FnFleetIsDisabled g_fn_frt_fleet_is_disabled = nullptr;
FnFleetGetTfs     g_fn_frt_fleet_get_tfs     = nullptr;
FnTfIsAutoReinf   g_fn_frt_tf_is_auto_reinf  = nullptr;
FnTfGetOrders     g_fn_frt_tf_get_orders     = nullptr;
FnTfCompOverlap   g_fn_frt_comp_overlap      = nullptr;
FnTfCompIsEmpty   g_fn_frt_comp_is_empty     = nullptr;
const uint8_t*    g_frt_assert_enabled       = nullptr;

uint8_t* __fastcall DetourTfCompSubtract(const uint8_t* lhs, uint8_t* out, const uint8_t* rhs) noexcept {
    const int32_t lhs_n = *reinterpret_cast<const int32_t*>(lhs + 0x14);
    if (lhs_n > kCompStackCap) {
        return g_orig_tf_comp_subtract(lhs, out, rhs);
    }

    IncStatField(&MdStatShard::comp_zero_alloc_hits);

    CompEntry scratch[kCompStackCap];
    if (lhs_n > 0) {
        const CompEntry* const lhs_data = *reinterpret_cast<const CompEntry* const*>(lhs + 0x08);
        std::memcpy(scratch, lhs_data, static_cast<size_t>(lhs_n) * sizeof(CompEntry));
        const int32_t rhs_n = *reinterpret_cast<const int32_t*>(rhs + 0x14);
        if (rhs_n > 0) {
            const CompEntry* const rhs_data = *reinterpret_cast<const CompEntry* const*>(rhs + 0x08);
            CompSubtractInPlace(scratch, lhs_n, rhs_data, rhs_n);
        }
    }

    *reinterpret_cast<void**>(out) = g_tf_comp_vtable;
    g_fn_comp_pdx_arr_init(out + 0x08);
    g_fn_comp_pdx_arr_init(out + 0x20);
    g_fn_comp_pdx_arr_init(out + 0x38);
    g_fn_comp_pdx_arr_init(out + 0x50);

    for (int32_t i = 0; i < lhs_n; ++i) {
        const int32_t c = scratch[i].count;
        if (c > 0) {
            const int32_t zero_val = 0;
            int32_t* const slot = g_fn_comp_emplace(out + 0x08, &scratch[i], &zero_val);
            *slot = c;
        }
    }
    return out;
}

void __fastcall DetourTfCheckComp(uint8_t* mission) noexcept {
    uint8_t* const tf = *reinterpret_cast<uint8_t**>(mission + 8);
    if (*reinterpret_cast<const int32_t*>(tf + 0x4A4) != 0) {
        return;
    }

    const uint8_t* const comp_holder = g_fn_check_tf_get_comp(tf);
    const uint8_t* const lhs = comp_holder + 0x70;
    const uint8_t* const rhs = comp_holder + 0x08;
    const int32_t lhs_n = *reinterpret_cast<const int32_t*>(lhs + 0x14);
    if (lhs_n <= kCompStackCap) {
        const CompEntry* const lhs_data = *reinterpret_cast<const CompEntry* const*>(lhs + 0x08);
        const int32_t rhs_n = *reinterpret_cast<const int32_t*>(rhs + 0x14);
        const CompEntry* const rhs_data = *reinterpret_cast<const CompEntry* const*>(rhs + 0x08);
        if (!HasAnySubtractRemainingStack(lhs_data, lhs_n, rhs_data, rhs_n)) {
            IncStatField(&MdStatShard::comp_zero_alloc_hits);
            return;
        }
    }
    g_orig_tf_check_comp(mission);
}

__forceinline void DestroyTempComp(uint8_t* comp) noexcept {
    static constexpr uint32_t kArrOffs[4] = {0x50u, 0x38u, 0x20u, 0x08u};
    for (uint32_t off : kArrOffs) {
        void* const ptr = *reinterpret_cast<void**>(comp + off);
        if (ptr != nullptr) {
            *reinterpret_cast<int32_t*>(comp + off + 0x0C) = 0;
            void* const alloc = *reinterpret_cast<void**>(comp + off + 0x10);
            void* const* vtbl = *reinterpret_cast<void* const* const*>(alloc);
            reinterpret_cast<FnPdxAllocFree>(vtbl[2])(alloc, ptr);
            *reinterpret_cast<void**>(comp + off) = nullptr;
            *reinterpret_cast<int32_t*>(comp + off + 0x08) = 0;
        }
    }
}

__forceinline void PushPtrToPdxArr(uint8_t* arr, void* val) noexcept {
    int32_t sz = *reinterpret_cast<int32_t*>(arr + 0x0C);
    const int32_t cap = *reinterpret_cast<int32_t*>(arr + 0x08);
    if (sz == cap) {
        const int32_t min_cap = sz + 1;
        const int32_t grown = static_cast<int32_t>(static_cast<float>(cap) * 1.5f);
        const int32_t new_cap = (min_cap > grown) ? min_cap : grown;
        void* const alloc = *reinterpret_cast<void**>(arr + 0x10);
        void* const* vtbl = *reinterpret_cast<void* const* const*>(alloc);
        void** const new_buf = static_cast<void**>(
            reinterpret_cast<FnPdxAllocAlloc>(vtbl[1])(alloc, static_cast<size_t>(new_cap) * 8u, 8u));
        new_buf[sz] = val;
        void* const old_buf = *reinterpret_cast<void**>(arr);
        if (sz > 0) {
            std::memcpy(new_buf, old_buf, static_cast<size_t>(sz) * 8u);
        }
        *reinterpret_cast<int32_t*>(arr + 0x0C) = 0;
        if (old_buf != nullptr) {
            reinterpret_cast<FnPdxAllocFree>(vtbl[2])(alloc, old_buf);
        }
        *reinterpret_cast<void***>(arr) = new_buf;
        *reinterpret_cast<int32_t*>(arr + 0x08) = new_cap;
        *reinterpret_cast<int32_t*>(arr + 0x0C) = sz + 1;
    } else {
        void** const buf = *reinterpret_cast<void***>(arr);
        buf[sz] = val;
        *reinterpret_cast<int32_t*>(arr + 0x0C) = sz + 1;
    }
}

void* __fastcall DetourFindReinfTf(uint8_t* out_arr,
                                    const uint8_t* fleets_arr,
                                    uint8_t* src_tf) noexcept {
    if (*g_frt_assert_enabled != 0u) {
        return g_orig_find_reinf_tf(out_arr, fleets_arr, src_tf);
    }

    g_fn_frt_pdx_arr_init(out_arr);

    const uint8_t* const avail_comp = g_fn_frt_tf_get_comp(src_tf) + 0x70;
    const CompEntry* const avail_data = *reinterpret_cast<const CompEntry* const*>(avail_comp + 0x08);
    const int32_t avail_n = *reinterpret_cast<const int32_t*>(avail_comp + 0x14);
    if (avail_n <= 0 || avail_data == nullptr) {
        return out_arr;
    }

    void* const* const fleets = *reinterpret_cast<void* const* const*>(fleets_arr);
    const int32_t fleet_cnt = *reinterpret_cast<const int32_t*>(fleets_arr + 0x0C);
    uint64_t zero_alloc_hits = 0u;

    for (int32_t fi = 0; fi < fleet_cnt; ++fi) {
        void* const fleet = fleets[fi];
        if (g_fn_frt_fleet_is_disabled(fleet) != 0u) {
            continue;
        }
        const uint8_t* const tf_arr = g_fn_frt_fleet_get_tfs(fleet);
        uint8_t* const* const tfs = *reinterpret_cast<uint8_t* const* const*>(tf_arr);
        const int32_t tf_cnt = *reinterpret_cast<const int32_t*>(tf_arr + 0x0C);

        for (int32_t ti = 0; ti < tf_cnt; ++ti) {
            uint8_t* const tf = tfs[ti];
            if (tf == src_tf) {
                continue;
            }
            if (*reinterpret_cast<const int32_t*>(tf + 0x374) == 8) {
                continue;
            }
            if (g_fn_frt_tf_is_auto_reinf(tf) == 0u) {
                continue;
            }
            const uint8_t* const orders = g_fn_frt_tf_get_orders(tf);
            if (*reinterpret_cast<const int32_t*>(orders + 0x0C) != 0) {
                continue;
            }

            const uint8_t* const dst_holder = g_fn_frt_tf_get_comp(tf);
            const uint8_t* const dst_desired = dst_holder + 0x08;
            const uint8_t* const dst_current = dst_holder + 0x70;
            const int32_t desired_n = *reinterpret_cast<const int32_t*>(dst_desired + 0x14);

            bool has_overlap = false;
            if (desired_n <= kCompStackCap) {
                const CompEntry* const d_data = *reinterpret_cast<const CompEntry* const*>(dst_desired + 0x08);
                const CompEntry* const c_data = *reinterpret_cast<const CompEntry* const*>(dst_current + 0x08);
                const int32_t current_n = *reinterpret_cast<const int32_t*>(dst_current + 0x14);
                has_overlap = HasMissingOverlapStack(d_data, desired_n, c_data, current_n, avail_data, avail_n);
                ++zero_alloc_hits;
            } else {
                alignas(16) uint8_t tmp_comp[0x68]{};
                g_fn_frt_comp_overlap(dst_holder, tmp_comp, avail_comp);
                has_overlap = (g_fn_frt_comp_is_empty(tmp_comp) == 0u);
                DestroyTempComp(tmp_comp);
            }

            if (has_overlap) {
                PushPtrToPdxArr(out_arr, tf);
            }
        }
    }

    if (zero_alloc_hits != 0u) {
        AddStat(LocalStatsHandle(), &MdStatShard::comp_zero_alloc_hits, zero_alloc_hits);
    }
    return out_arr;
}

bool ExtractTfCompSubtractHelpers(uintptr_t base, uint32_t fn_rva) noexcept {
    if (!fn_rva) return false;
    uint8_t code[0x190]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t arr_init_rva = 0u;
    uint32_t vtbl_rva = 0u;
    uint32_t emplace_rva = 0u;

    size_t off = 0u;
    while (off < sizeof(code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        const uint8_t* p = code + off;
        if (ins.is_direct_call_rel32) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(p, ins.len, fn_rva + static_cast<uint32_t>(off), tgt)) {
                if (!arr_init_rva) {
                    arr_init_rva = tgt;
                } else if (vtbl_rva && tgt != arr_init_rva && !emplace_rva) {
                    emplace_rva = tgt;
                }
            }
        }
        if (!vtbl_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x05u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), vtbl_rva);
        }
        off += ins.len;
    }

    if (!arr_init_rva || !vtbl_rva || !emplace_rva) {
        return false;
    }
    g_tf_comp_vtable       = reinterpret_cast<void*>(base + vtbl_rva);
    g_fn_comp_pdx_arr_init = reinterpret_cast<FnPdxArrInit>(base + arr_init_rva);
    g_fn_comp_emplace      = reinterpret_cast<FnTfCompEmplace>(base + emplace_rva);
    return true;
}

bool ExtractTfCheckCompHelpers(uintptr_t base, uint32_t fn_rva, uint32_t expected_sub_rva) noexcept {
    if (!fn_rva) return false;
    uint8_t code[0x60]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t get_comp_rva = 0u;
    uint32_t sub_rva = 0u;
    bool seen_tf_4a4 = false;
    bool seen_off70  = false;
    bool seen_off08  = false;
    size_t off = 0u;
    while (off < sizeof(code)) {
        if (code[off] == 0xCCu && (off + 1u >= sizeof(code) || code[off + 1u] == 0xCCu)) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        if (!get_comp_rva && ins.disp_size == 4u && ins.disp32 == 0x4A4) {
            seen_tf_4a4 = true;
        }
        if (get_comp_rva && ins.disp_size == 1u) {
            if (ins.disp32 == 0x70) seen_off70 = true;
            if (ins.disp32 == 0x08) seen_off08 = true;
        }
        if (ins.is_direct_call_rel32) {
            uint32_t tgt = 0u;
            if (sig_x64::ExtractCallRel32Target(code + off, ins.len, fn_rva + static_cast<uint32_t>(off), tgt)) {
                if (!get_comp_rva)      get_comp_rva = tgt;
                else if (!sub_rva)      { sub_rva = tgt; break; }
            }
        }
        off += ins.len;
    }

    if (!seen_tf_4a4 || !seen_off70 || !seen_off08 || !get_comp_rva || !sub_rva) return false;
    if (expected_sub_rva != 0u && sub_rva != expected_sub_rva) return false;

    g_fn_check_tf_get_comp = reinterpret_cast<FnTfGetCompHolder>(base + get_comp_rva);
    return true;
}

bool ExtractFindReinfTfHelpersPure(uintptr_t base,
                                   uint32_t fn_rva,
                                   FindReinfTfHelperRvas& out) noexcept {
    out = FindReinfTfHelperRvas{};
    if (!fn_rva) return false;
    uint8_t code[0x240]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    uint32_t arr_init_rva = 0u;
    uint32_t get_comp_rva = 0u;
    uint32_t fleet_dis_rva = 0u;
    uint32_t fleet_tfs_rva = 0u;
    uint32_t assert_rva = 0u;
    uint32_t assert_call_rva = 0u;
    uint32_t auto_reinf_rva = 0u;
    uint32_t get_orders_rva = 0u;
    uint32_t overlap_rva = 0u;
    uint32_t is_empty_rva = 0u;
    bool seen_tf_374_load = false;
    size_t tf_374_off = 0u;
    bool seen_tf_type_cmp8 = false;
    bool seen_dst_get_comp = false;

    size_t off = 0u;
    while (off < sizeof(code)) {
        if (code[off] == 0xCCu && (off + 1u >= sizeof(code) || code[off + 1u] == 0xCCu)) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;
        const uint8_t* p = code + off;

        if (fleet_tfs_rva && !assert_rva && ins.len == 7u && ins.has_rip_rel &&
            p[0] == 0x80u && p[1] == 0x3Du && p[6] == 0x00u) {
            sig_x64::ExtractRipRelTarget(p, ins.len, fn_rva + static_cast<uint32_t>(off), assert_rva);
        }
        if (fleet_tfs_rva && !seen_tf_type_cmp8) {
            if (ins.disp_size == 4u && ins.disp32 == 0x374) {
                if ((ins.imm_size == 1u && p[ins.imm_off] == 0x08u) ||
                    (ins.imm_size == 4u && sig_x64::ReadS32(p + ins.imm_off) == 8)) {
                    seen_tf_type_cmp8 = true;
                } else {
                    seen_tf_374_load = true;
                    tf_374_off = off;
                }
            } else if (seen_tf_374_load && off <= tf_374_off + 16u &&
                       ((ins.imm_size == 1u && p[ins.imm_off] == 0x08u) ||
                        (ins.imm_size == 4u && sig_x64::ReadS32(p + ins.imm_off) == 8))) {
                seen_tf_type_cmp8 = true;
            }
        }
        if (ins.is_direct_call_rel32) {
            uint32_t tgt = 0u;
            if (!sig_x64::ExtractCallRel32Target(p, ins.len, fn_rva + static_cast<uint32_t>(off), tgt) ||
                tgt == 0u) {
                return false;
            }
            if (!arr_init_rva) {
                arr_init_rva = tgt;
            } else if (!get_comp_rva) {
                get_comp_rva = tgt;
            } else if (!fleet_dis_rva) {
                fleet_dis_rva = tgt;
            } else if (!fleet_tfs_rva) {
                fleet_tfs_rva = tgt;
            } else if (!seen_tf_type_cmp8) {
                if (assert_rva && !assert_call_rva) {
                    assert_call_rva = tgt;
                }
            } else {
                if (!assert_call_rva) {
                    return false;
                }
                if (tgt == assert_call_rva) {
                    // Skip 2nd (and any subsequent) PDX_ASSERT call after cmp [tf+0x374], 8.
                } else if (!auto_reinf_rva) {
                    if (tgt == get_comp_rva) return false;
                    auto_reinf_rva = tgt;
                } else if (!get_orders_rva) {
                    if (tgt == get_comp_rva) return false;
                    get_orders_rva = tgt;
                } else if (!seen_dst_get_comp) {
                    if (tgt != get_comp_rva) return false;
                    seen_dst_get_comp = true;
                } else if (!overlap_rva) {
                    if (tgt == get_comp_rva) return false;
                    overlap_rva = tgt;
                } else if (!is_empty_rva) {
                    if (tgt == get_comp_rva) return false;
                    is_empty_rva = tgt;
                    break;
                }
            }
        }
        off += ins.len;
    }

    if (!seen_tf_type_cmp8 || !seen_dst_get_comp ||
        !arr_init_rva || !get_comp_rva || !fleet_dis_rva || !fleet_tfs_rva ||
        !assert_rva || !assert_call_rva ||
        !auto_reinf_rva || !get_orders_rva || !overlap_rva || !is_empty_rva) {
        return false;
    }

    const uint32_t pre_helpers[4] = {
        arr_init_rva, get_comp_rva, fleet_dis_rva, fleet_tfs_rva
    };
    const uint32_t post_helpers[5] = {
        auto_reinf_rva, get_orders_rva, get_comp_rva, overlap_rva, is_empty_rva
    };
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (pre_helpers[i] == assert_call_rva) return false;
        for (uint32_t j = i + 1u; j < 4u; ++j) {
            if (pre_helpers[i] == pre_helpers[j]) return false;
        }
    }
    for (uint32_t i = 0u; i < 5u; ++i) {
        if (post_helpers[i] == assert_call_rva) return false;
        for (uint32_t j = i + 1u; j < 5u; ++j) {
            if (post_helpers[i] == post_helpers[j]) return false;
        }
    }

    out.arr_init_rva    = arr_init_rva;
    out.get_comp_rva    = get_comp_rva;
    out.fleet_dis_rva   = fleet_dis_rva;
    out.fleet_tfs_rva   = fleet_tfs_rva;
    out.assert_rva      = assert_rva;
    out.assert_call_rva = assert_call_rva;
    out.auto_reinf_rva  = auto_reinf_rva;
    out.get_orders_rva  = get_orders_rva;
    out.overlap_rva     = overlap_rva;
    out.is_empty_rva    = is_empty_rva;
    return true;
}

bool ExtractFindReinfTfHelpers(uintptr_t base, uint32_t fn_rva) noexcept {
    FindReinfTfHelperRvas rvas{};
    if (!ExtractFindReinfTfHelpersPure(base, fn_rva, rvas)) {
        return false;
    }

    g_fn_frt_pdx_arr_init      = reinterpret_cast<FnPdxArrInit>(base + rvas.arr_init_rva);
    g_fn_frt_tf_get_comp       = reinterpret_cast<FnTfGetCompHolder>(base + rvas.get_comp_rva);
    g_fn_frt_fleet_is_disabled = reinterpret_cast<FnFleetIsDisabled>(base + rvas.fleet_dis_rva);
    g_fn_frt_fleet_get_tfs     = reinterpret_cast<FnFleetGetTfs>(base + rvas.fleet_tfs_rva);
    g_fn_frt_tf_is_auto_reinf  = reinterpret_cast<FnTfIsAutoReinf>(base + rvas.auto_reinf_rva);
    g_fn_frt_tf_get_orders     = reinterpret_cast<FnTfGetOrders>(base + rvas.get_orders_rva);
    g_fn_frt_comp_overlap      = reinterpret_cast<FnTfCompOverlap>(base + rvas.overlap_rva);
    g_fn_frt_comp_is_empty     = reinterpret_cast<FnTfCompIsEmpty>(base + rvas.is_empty_rva);
    g_frt_assert_enabled       = reinterpret_cast<const uint8_t*>(base + rvas.assert_rva);
    return true;
}

bool InstallTfModWeatherSkipStub(uintptr_t base,
                                 const hoi4_sigs::ResolvedSigs& sigs,
                                 uint32_t& hooks_installed,
                                 uint32_t& hooks_failed) noexcept {
    const uint32_t fn_rva = sigs.rva_tf_get_mod_value;
    if (!fn_rva) return false;

    uint8_t code[0x240]{};
    if (!eng::patch::SafeReadBytes(base + fn_rva, code, sizeof(code))) {
        return false;
    }

    static constexpr uint8_t kExpSite[8] = {0x48, 0x8B, 0xD8, 0x48, 0x8D, 0x54, 0x24, 0x78};
    static constexpr uint8_t kFollow[4]  = {0x48, 0x8B, 0xCD, 0xE8};
    static constexpr uint8_t kAddRsi[3]  = {0x48, 0x01, 0x16};

    uint32_t site_off = 0u;
    uint32_t skip_off = 0u;

    size_t off = 0u;
    bool prev_was_call = false;
    while (off + 0x40u < sizeof(code)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, sizeof(code) - off);
        if (ins.len == 0u || off + ins.len > sizeof(code)) break;

        if (prev_was_call && MemEquals(code + off, kExpSite, sizeof(kExpSite)) &&
            MemEquals(code + off + 8u, kFollow, sizeof(kFollow))) {
            size_t scan = off + 16u;
            const size_t scan_end = (off + 0x48u < sizeof(code)) ? (off + 0x48u) : sizeof(code);
            while (scan + 3u <= scan_end) {
                const sig_x64::InsnInfo s = sig_x64::DecodeInsn(code + scan, scan_end - scan);
                if (s.len == 0u) break;
                if (s.len == 3u && MemEquals(code + scan, kAddRsi, sizeof(kAddRsi))) {
                    site_off = static_cast<uint32_t>(off);
                    skip_off = static_cast<uint32_t>(scan + 3u);
                    break;
                }
                scan += s.len;
            }
            if (site_off != 0u) break;
        }
        prev_was_call = ins.is_direct_call_rel32;
        off += ins.len;
    }

    if (!site_off || !skip_off) {
        return false;
    }

    const uintptr_t site = base + fn_rva + site_off;
    const uintptr_t back = site + 8u;
    const uintptr_t skip_dst = base + fn_rva + skip_off;

    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 64u, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }

    const int64_t rel_to_stub = static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub)) -
                                static_cast<int64_t>(site + 5u);
    if (rel_to_stub < -0x7FFF0000LL || rel_to_stub > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }

    uint8_t* p = stub;
    p[0] = 0x48u; p[1] = 0x83u; p[2] = 0x38u; p[3] = 0x00u; p += 4u;
    p[0] = 0x75u; p[1] = 0x00u;
    uint8_t* const j_noskip = p;
    p += 2u;

    const int64_t rel_skip = static_cast<int64_t>(skip_dst) -
                             static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 5u);
    if (rel_skip < -0x7FFF0000LL || rel_skip > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }
    p[0] = 0xE9u;
    const int32_t rs32 = static_cast<int32_t>(rel_skip);
    std::memcpy(p + 1, &rs32, 4u);
    p += 5u;

    uint8_t* const lbl_noskip = p;
    std::memcpy(p, kExpSite, sizeof(kExpSite)); p += sizeof(kExpSite);
    const int64_t rel_back = static_cast<int64_t>(back) -
                             static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 5u);
    if (rel_back < -0x7FFF0000LL || rel_back > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }
    p[0] = 0xE9u;
    const int32_t rb32 = static_cast<int32_t>(rel_back);
    std::memcpy(p + 1, &rb32, 4u);

    const ptrdiff_t d = lbl_noskip - (j_noskip + 2);
    if (d < -128 || d > 127) {
        eng::patch::SealNearPool();
        return false;
    }
    j_noskip[1] = static_cast<uint8_t>(static_cast<int8_t>(d));

    if (!eng::patch::SealNearPool()) {
        return false;
    }

    uint8_t patch_bytes[8] = {0xE9, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90};
    const int32_t r32 = static_cast<int32_t>(rel_to_stub);
    std::memcpy(patch_bytes + 1, &r32, 4u);
    if (!eng::patch::InstallCodeBytesPatch("HOI4_TfModWeatherSkip", site, kExpSite, patch_bytes, sizeof(kExpSite))) {
        ++hooks_failed;
        g_md_hooks_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    ++hooks_installed;
    g_md_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

using FnUnitHourlyV18    = void(__fastcall*)(uint8_t* unit);
using FnUnitIsInCombat   = uint8_t(__fastcall*)(const uint8_t* unit);

uint32_t         g_army_loop_off_data       = 0x290u;
uint32_t         g_army_loop_off_size       = 0x29Cu;
uint32_t         g_army_loop_off_v18        = 0x90u;
uint32_t         g_army_loop_off_combat_cnt = 0x1328u;
FnUnitIsInCombat g_fn_army_loop_in_combat   = nullptr;

void __fastcall SafeCountryArmyHourlyLoop(uint8_t* country) noexcept {
    if (country == nullptr) {
        return;
    }
    const int32_t orig_n = *reinterpret_cast<const int32_t*>(country + g_army_loop_off_size);
    if (orig_n <= 0) {
        return;
    }

    uint8_t* const* const initial_data =
        *reinterpret_cast<uint8_t* const* const*>(country + g_army_loop_off_data);
    bool rescued_this_call = false;
    const size_t vtbl_idx = static_cast<size_t>(g_army_loop_off_v18) / sizeof(void*);
    const FnUnitIsInCombat fn_in_combat = g_fn_army_loop_in_combat;
    int32_t* const combat_cnt_ptr = reinterpret_cast<int32_t*>(country + g_army_loop_off_combat_cnt);

    for (int32_t i = 0; i < orig_n; ++i) {
        const int32_t cur_n = *reinterpret_cast<const int32_t*>(country + g_army_loop_off_size);
        if (i >= cur_n) {
            break;
        }
        uint8_t* const* const data =
            *reinterpret_cast<uint8_t* const* const*>(country + g_army_loop_off_data);
        if (data == nullptr) {
            break;
        }
        if (data != initial_data && !rescued_this_call) {
            rescued_this_call = true;
            g_army_loop_uaf_rescues.fetch_add(1u, std::memory_order_relaxed);
        }
        uint8_t* const unit = data[i];
        if (unit == nullptr) {
            continue;
        }
        void* const* const vtbl = *reinterpret_cast<void* const* const*>(unit);
        reinterpret_cast<FnUnitHourlyV18>(vtbl[vtbl_idx])(unit);
        if (fn_in_combat != nullptr && fn_in_combat(unit) != 0u) {
            ++(*combat_cnt_ptr);
        }
    }
}

bool InstallArmyLoopUafShieldStub(uintptr_t base,
                                  const hoi4_sigs::ResolvedSigs& sigs,
                                  uint32_t& hooks_installed,
                                  uint32_t& hooks_failed) noexcept {
    const uint32_t site_rva = sigs.rva_country_army_loop;
    if (!site_rva) {
        return false;
    }

    uint8_t code[0x60]{};
    if (!eng::patch::SafeReadBytes(base + site_rva, code, sizeof(code))) {
        return false;
    }

    if (code[0] != 0x48u || code[1] != 0x8Bu || code[2] != 0xB3u ||
        code[7] != 0x48u || code[8] != 0x63u || code[9] != 0x83u ||
        code[14] != 0x4Cu || code[15] != 0x8Du || code[16] != 0x34u || code[17] != 0xC6u ||
        code[18] != 0x49u || code[19] != 0x3Bu || code[20] != 0xF6u ||
        code[21] != 0x74u) {
        return false;
    }

    int32_t off_data_s = 0;
    int32_t off_size_s = 0;
    std::memcpy(&off_data_s, code + 3, 4u);
    std::memcpy(&off_size_s, code + 10, 4u);
    const uint8_t je_rel8 = code[22];
    const size_t resume_off = 23u + static_cast<size_t>(je_rel8);
    if (off_data_s <= 0 || off_size_s <= 0 || resume_off <= 23u || resume_off >= sizeof(code)) {
        return false;
    }

    uint32_t off_v18 = 0u;
    uint32_t in_combat_rva = 0u;
    uint32_t off_combat_cnt = 0u;
    size_t off = 23u;
    while (off < resume_off) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, resume_off - off);
        if (ins.len == 0u || off + ins.len > resume_off) {
            break;
        }
        const uint8_t* const p = code + off;
        if (!off_v18 && ins.len == 6u && p[0] == 0xFFu && p[1] == 0x90u && ins.disp32 > 0 && (ins.disp32 & 7) == 0) {
            off_v18 = static_cast<uint32_t>(ins.disp32);
        }
        if (off_v18 && !in_combat_rva && ins.is_direct_call_rel32) {
            sig_x64::ExtractCallRel32Target(p, ins.len, site_rva + static_cast<uint32_t>(off), in_combat_rva);
        }
        if (in_combat_rva && !off_combat_cnt && ins.len == 6u && p[0] == 0xFFu && p[1] == 0x83u && ins.disp32 > 0) {
            off_combat_cnt = static_cast<uint32_t>(ins.disp32);
        }
        off += ins.len;
    }

    if (!off_v18 || !in_combat_rva || !off_combat_cnt) {
        return false;
    }

    const uintptr_t site = base + site_rva;
    const uintptr_t resume_dst = site + resume_off;

    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 48u, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }

    const int64_t rel_to_stub = static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub)) -
                                static_cast<int64_t>(site + 5u);
    if (rel_to_stub < -0x7FFF0000LL || rel_to_stub > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }

    g_army_loop_off_data       = static_cast<uint32_t>(off_data_s);
    g_army_loop_off_size       = static_cast<uint32_t>(off_size_s);
    g_army_loop_off_v18        = off_v18;
    g_army_loop_off_combat_cnt = off_combat_cnt;
    g_fn_army_loop_in_combat   = reinterpret_cast<FnUnitIsInCombat>(base + in_combat_rva);

    uint8_t* p = stub;
    // Inline fast-skip for zero-army countries (D2-OPT-06):
    // cmp dword ptr [rbx + off_size_s], 0; jle lbl_resume (+15 bytes over mov/movabs/call)
    p[0] = 0x83u; p[1] = 0xBBu;
    std::memcpy(p + 2u, &off_size_s, 4u);
    p[6] = 0x00u;
    p += 7u;
    p[0] = 0x7Eu; p[1] = 0x0Fu; p += 2u;

    p[0] = 0x48u; p[1] = 0x89u; p[2] = 0xD9u; p += 3u;
    const uintptr_t helper_va = reinterpret_cast<uintptr_t>(&SafeCountryArmyHourlyLoop);
    p[0] = 0x48u; p[1] = 0xB8u; std::memcpy(p + 2, &helper_va, 8u); p += 10u;
    p[0] = 0xFFu; p[1] = 0xD0u; p += 2u;

    const int64_t rel_resume = static_cast<int64_t>(resume_dst) -
                               static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 5u);
    if (rel_resume < -0x7FFF0000LL || rel_resume > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }
    p[0] = 0xE9u;
    const int32_t rres32 = static_cast<int32_t>(rel_resume);
    std::memcpy(p + 1, &rres32, 4u);

    if (!eng::patch::SealNearPool()) {
        return false;
    }

    uint8_t exp_site[7]{};
    std::memcpy(exp_site, code, 7u);
    uint8_t patch_site[7] = {0xE9, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90};
    const int32_t rstub32 = static_cast<int32_t>(rel_to_stub);
    std::memcpy(patch_site + 1, &rstub32, 4u);
    if (!eng::patch::InstallCodeBytesPatch("HOI4_ArmyLoopUafShield", site, exp_site, patch_site, sizeof(patch_site))) {
        ++hooks_failed;
        g_md_hooks_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    ++hooks_installed;
    g_md_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

int64_t RefCounterPrng100000Magic(uint32_t seed, uint32_t count) noexcept {
    const uint32_t mul1 = count * 0x4AD685B3u;
    uint32_t ecx = seed - mul1;
    uint32_t edx = (ecx >> 8u) ^ ecx;
    edx += 0x68E31DA4u;
    uint32_t eax = (edx << 8u) ^ edx;
    ecx = eax * 0x1B56C4E9u;
    eax = (ecx >> 8u) ^ ecx;
    ecx = eax * 0x92D68CA2u;
    uint32_t r8d = ((ecx >> 8u) ^ ecx) & 0x7FFFFFFFu;
    const uint32_t hi = static_cast<uint32_t>((static_cast<uint64_t>(r8d) * 0x4F8B588FULL) >> 32u);
    uint32_t q = (((r8d - hi) >> 1u) + hi) >> 16u;
    uint32_t rem = r8d - q * 100000u;
    return static_cast<int64_t>(static_cast<int32_t>(rem));
}

int32_t RefAttritionLostCount(int64_t army_attr,
                              int64_t attr_mult,
                              int64_t loss_coeff,
                              int64_t rel,
                              int32_t count,
                              uint32_t rand_seed,
                              uint32_t& rand_cnt) noexcept {
    const int64_t rng_fp = RefCounterPrng100000Magic(rand_seed, rand_cnt);
    ++rand_cnt;
    const int64_t count_fp = static_cast<int64_t>(count) * 100000LL;
    const int64_t clamped_rel = (rel < 100000LL) ? rel : 100000LL;
    const int64_t unrel = 100000LL - clamped_rel;
    const int64_t t1 = MulDiv100000(army_attr, attr_mult);
    const int64_t base = MulDiv100000(t1, loss_coeff);
    const int64_t rate = MulDiv100000(unrel, base);
    int64_t loss_fp = MulDiv100000(rate, count_fp);
    const int64_t whole = static_cast<int64_t>(static_cast<int32_t>(loss_fp / 100000LL));
    const int64_t frac = loss_fp - whole * 100000LL;
    if (frac > rng_fp) {
        loss_fp += 100000LL;
    }
    if (loss_fp > count_fp) {
        loss_fp = count_fp;
    }
    return static_cast<int32_t>(loss_fp / 100000LL);
}

std::vector<CompEntry> RefCompSubtract(const std::vector<CompEntry>& lhs,
                                       const std::vector<CompEntry>& rhs) {
    std::vector<CompEntry> s = lhs;
    for (const CompEntry& r : rhs) {
        int32_t consumed = 0;
        for (CompEntry& e : s) {
            if (r.f0 != e.f0) continue;
            if (r.f8 != -1 && e.f4 != r.f8) continue;
            if (r.f4 != 0 && e.f4 != 0 && r.f4 != e.f4) continue;
            const int32_t rem = r.count - consumed;
            const int32_t take = (e.count < rem) ? e.count : rem;
            e.count -= take;
            consumed += take;
            if (consumed >= r.count) break;
        }
    }
    std::vector<CompEntry> out;
    for (const CompEntry& e : s) {
        if (e.count > 0) {
            out.push_back(e);
        }
    }
    return out;
}

bool RefHasMissingOverlap(const std::vector<CompEntry>& desired,
                          const std::vector<CompEntry>& current,
                          const std::vector<CompEntry>& avail) {
    const std::vector<CompEntry> missing = RefCompSubtract(desired, current);
    std::vector<int32_t> inserted;
    int32_t wild_cnt = 0;
    int32_t wild_role = -1;
    size_t mi = 0u, ai = 0u;
    while (mi < missing.size() && ai < avail.size()) {
        const CompEntry& m = missing[mi];
        const CompEntry& a = avail[ai];
        const bool m_lt_a = (m.f0 != a.f0) ? (m.f0 < a.f0) : (m.f4 < a.f4);
        if (m_lt_a) {
            if (m.f4 == 0) {
                wild_cnt = m.count;
                wild_role = m.f0;
            }
            ++mi;
            continue;
        }
        const bool a_lt_m = (a.f0 != m.f0) ? (a.f0 < m.f0) : (a.f4 < m.f4);
        if (a_lt_m) {
            if (wild_cnt > 0 && a.f0 == wild_role) {
                const int32_t take = (wild_cnt < a.count) ? wild_cnt : a.count;
                wild_cnt -= take;
                inserted.push_back(take);
            }
            ++ai;
            continue;
        }
        int32_t diff = m.count - a.count;
        if (diff >= 0) {
            inserted.push_back(a.count);
        } else {
            int32_t out_c = m.count;
            if (wild_cnt > 0 && a.f0 == wild_role) {
                const int32_t need = -diff;
                const int32_t extra = (need < wild_cnt) ? need : wild_cnt;
                wild_cnt -= extra;
                out_c += extra;
            }
            inserted.push_back(out_c);
        }
        ++ai;
    }
    if (wild_cnt > 0 && wild_role > 0) {
        while (ai < avail.size() && wild_cnt > 0 && avail[ai].f0 == wild_role) {
            const int32_t take = (wild_cnt < avail[ai].count) ? wild_cnt : avail[ai].count;
            inserted.push_back(take);
            wild_cnt -= take;
            ++ai;
        }
    }
    for (int32_t v : inserted) {
        if (v != 0) return true;
    }
    return false;
}

bool TestCounterPrngAndAttrition() noexcept {
    uint32_t state = 0x13579BDFu;
    for (int i = 0; i < 1000; ++i) {
        state = state * 1664525u + 1013904223u;
        const uint32_t seed = state;
        const uint32_t cnt = (state >> 11u) ^ static_cast<uint32_t>(i * 7919);
        const int64_t got = EvalCounterPrng100000(seed, cnt);
        const int64_t ref = RefCounterPrng100000Magic(seed, cnt);
        if (got != ref || got < 0LL || got >= 100000LL) {
            return false;
        }
    }

    struct AttrCase {
        int64_t attr;
        int64_t mult;
        int64_t coeff;
        int64_t rel;
        int32_t count;
    };
    static constexpr AttrCase kCases[] = {
        {0LL,       100000LL, 10000LL, 80000LL, 10},
        {50000LL,   100000LL, 10000LL, 100000LL, 10},
        {50000LL,   100000LL, 10000LL, 125000LL, 10},
        {100000LL,  100000LL, 100000LL, 0LL, 5},
        {1000000LL, 500000LL, 200000LL, 0LL, 3},
        {12345LL,   100000LL, 10000LL, 75000LL, 1},
        {33333LL,   120000LL, 15000LL, 81234LL, 42},
        {99999LL,   100000LL, 10000LL, -20000LL, 7},
        {100000LL,  100000LL, 10000LL, 50000LL, 1000},
        {10000LL,   100000LL, 10000LL, 90000LL, 150000},
        {100000LL,  100000LL, 10000LL, 0LL, 100000},
        {100000LL,  100000LL, 100000LL, 0LL, 100000},
        {-50000LL,  100000LL, 100000LL, 0LL, 5},
    };

    for (const AttrCase& tc : kCases) {
        for (uint32_t trial = 0u; trial < 32u; ++trial) {
            const uint32_t seed = 0xDEADBEEFu ^ (trial * 0x9E3779B9u);
            uint32_t cnt_fast = trial * 17u;
            uint32_t cnt_ref  = trial * 17u;
            const int64_t base = MulDiv100000(MulDiv100000(tc.attr, tc.mult), tc.coeff);
            bool skipped = false;
            const int32_t got = ComputeExactAttritionLostCount(base, tc.rel, tc.count, seed, cnt_fast, skipped);
            const int32_t ref = RefAttritionLostCount(tc.attr, tc.mult, tc.coeff, tc.rel, tc.count, seed, cnt_ref);
            if (got != ref || cnt_fast != cnt_ref) {
                return false;
            }
            if ((tc.attr == 0LL || tc.rel >= 100000LL) && !skipped) {
                return false;
            }
        }
    }

    uint32_t rng = 0xA5A5F00Du;
    auto next_u32 = [&]() noexcept -> uint32_t {
        rng = rng * 1664525u + 1013904223u;
        return rng;
    };
    for (int i = 0; i < 1024; ++i) {
        const uint32_t mode = next_u32() & 7u;
        int64_t attr = static_cast<int64_t>(next_u32() % 200000u);
        int64_t mult = 100000LL + static_cast<int64_t>(next_u32() % 100000u);
        int64_t coeff = 10000LL + static_cast<int64_t>(next_u32() % 90000u);
        int64_t rel = static_cast<int64_t>(next_u32() % 120000u) - 10000LL;
        int32_t count = static_cast<int32_t>((next_u32() % 500u) + 1u);
        if (mode == 0u) {
            attr = 0LL;
        } else if (mode == 1u) {
            attr = static_cast<int64_t>((next_u32() % 5000u) + 1u);
            count = static_cast<int32_t>((next_u32() % 10u) + 1u);
        } else if (mode == 2u) {
            attr = 500000LL + static_cast<int64_t>(next_u32() % 500000u);
            coeff = 100000LL;
            count = static_cast<int32_t>((next_u32() % 200u) + 5u);
        } else if (mode == 3u) {
            count = 100001 + static_cast<int32_t>(next_u32() % 50000u);
        } else if (mode == 4u) {
            attr = -static_cast<int64_t>((next_u32() % 100000u) + 1u);
        }

        const uint32_t seed = next_u32();
        const uint32_t init_cnt = next_u32() & 0xFFFFu;
        uint32_t cnt_fast = init_cnt;
        uint32_t cnt_ref  = init_cnt;
        const int64_t base = MulDiv100000(MulDiv100000(attr, mult), coeff);
        bool skipped = false;
        const int32_t got = ComputeExactAttritionLostCount(base, rel, count, seed, cnt_fast, skipped);
        const int32_t ref = RefAttritionLostCount(attr, mult, coeff, rel, count, seed, cnt_ref);
        if (got != ref || cnt_fast != cnt_ref) {
            return false;
        }
    }

    static constexpr int64_t kSubOneAmts[] = {-1000000LL, -100000LL, -1LL, 0LL, 1LL, 50000LL, 99999LL};
    for (int64_t amt_fp : kSubOneAmts) {
        if (!(amt_fp < 100000LL)) return false;
        if (static_cast<int32_t>(amt_fp / 100000LL) >= 1) return false;
    }
    static_assert(static_cast<int32_t>(100000LL / 100000LL) == 1, "Fixed-point unit scale check");
    return true;
}

bool TestHasZeroManpowerDeficit() noexcept {
    alignas(16) uint8_t unit_buf[0x440]{};
    uint8_t* const mp_pool = unit_buf + 0x3D0;

    auto set_pool = [&](const ManpowerEntry* cur_arr, int32_t cur_cnt,
                        const ManpowerEntry* max_arr, int32_t max_cnt) noexcept {
        *reinterpret_cast<const ManpowerEntry**>(mp_pool + 0x10) = cur_arr;
        *reinterpret_cast<int32_t*>(mp_pool + 0x1C) = cur_cnt;
        *reinterpret_cast<const ManpowerEntry**>(mp_pool + 0x30) = max_arr;
        *reinterpret_cast<int32_t*>(mp_pool + 0x3C) = max_cnt;
    };

    if (HasZeroManpowerDeficit(nullptr)) return false;

    set_pool(nullptr, 0, nullptr, 0);
    if (!HasZeroManpowerDeficit(unit_buf)) return false;

    const ManpowerEntry max_10k[1] = {{7, 10000}};
    const ManpowerEntry cur_10k[1] = {{7, 10000}};
    set_pool(cur_10k, 1, max_10k, 1);
    if (!HasZeroManpowerDeficit(unit_buf)) return false;

    const ManpowerEntry cur_12k[1] = {{7, 12000}};
    set_pool(cur_12k, 1, max_10k, 1);
    if (!HasZeroManpowerDeficit(unit_buf)) return false;

    const ManpowerEntry cur_two[2] = {{7, 10000}, {9, 500}};
    set_pool(cur_two, 2, max_10k, 1);
    if (!HasZeroManpowerDeficit(unit_buf)) return false;

    const ManpowerEntry cur_9999[1] = {{7, 9999}};
    set_pool(cur_9999, 1, max_10k, 1);
    if (HasZeroManpowerDeficit(unit_buf)) return false;

    set_pool(nullptr, 0, max_10k, 1);
    if (HasZeroManpowerDeficit(unit_buf)) return false;

    const ManpowerEntry max_zero[1] = {{7, 0}};
    set_pool(nullptr, 0, max_zero, 1);
    if (!HasZeroManpowerDeficit(unit_buf)) return false;

    const ManpowerEntry cur_other[1] = {{9, 10000}};
    set_pool(cur_other, 1, max_10k, 1);
    if (HasZeroManpowerDeficit(unit_buf)) return false;

    const ManpowerEntry max_two[2] = {{7, 6000}, {9, 4000}};
    const ManpowerEntry cur_two_full[2] = {{7, 6000}, {9, 4000}};
    const ManpowerEntry cur_two_def[2]  = {{7, 6000}, {9, 3500}};
    set_pool(cur_two_full, 2, max_two, 2);
    if (HasZeroManpowerDeficit(unit_buf)) return false;
    set_pool(cur_two_def, 2, max_two, 2);
    if (HasZeroManpowerDeficit(unit_buf)) return false;

    return true;
}

bool TestCompSubtractAndOverlap() noexcept {
    const std::vector<std::pair<std::vector<CompEntry>, std::vector<CompEntry>>> sub_cases = {
        {{}, {{1, 0, -1, 5}}},
        {{{1, 2, -1, 3}}, {}},
        {{{1, 2, -1, 3}, {1, 5, -1, 4}}, {{1, 0, -1, 5}}},
        {{{1, 2, -1, 3}, {1, 5, -1, 4}}, {{1, 0, 5, 10}}},
        {{{1, 0, -1, 6}}, {{1, 3, -1, 4}}},
        {{{1, 2, -1, -2}, {1, 2, -1, 5}}, {{1, 2, -1, 3}}},
        {{{1, 2, -1, 0}, {2, 0, -1, 1}}, {{1, 2, -1, 5}, {2, 0, -1, 1}}},
        {{{1, 2, -1, 10}, {2, 3, -1, 2}}, {{1, 2, -1, 10}, {2, 4, -1, 5}}},
        // Unsorted lhs/rhs fallback parity tests (D2-OPT-03)
        {{{5, 1, -1, 4}, {2, 0, -1, 3}, {5, 2, -1, 2}}, {{5, 0, -1, 5}, {2, 0, -1, 2}}},
        {{{1, 1, -1, 4}, {3, 2, -1, 5}, {5, 0, -1, 3}}, {{5, 0, -1, 2}, {1, 1, -1, 4}, {3, 2, -1, 1}}},
    };

    for (const auto& [lhs, rhs] : sub_cases) {
        const auto ref = RefCompSubtract(lhs, rhs);
        const bool ref_any = !ref.empty();
        const bool got_any = HasAnySubtractRemainingStack(
            lhs.empty() ? nullptr : lhs.data(), static_cast<int32_t>(lhs.size()),
            rhs.empty() ? nullptr : rhs.data(), static_cast<int32_t>(rhs.size()));
        if (got_any != ref_any) {
            return false;
        }
        CompEntry scratch[kCompStackCap]{};
        if (!lhs.empty()) {
            std::memcpy(scratch, lhs.data(), lhs.size() * sizeof(CompEntry));
        }
        CompSubtractInPlace(
            scratch, static_cast<int32_t>(lhs.size()),
            rhs.empty() ? nullptr : rhs.data(), static_cast<int32_t>(rhs.size()));
        std::vector<CompEntry> got;
        for (size_t i = 0u; i < lhs.size(); ++i) {
            if (scratch[i].count > 0) got.push_back(scratch[i]);
        }
        if (got.size() != ref.size()) return false;
        for (size_t i = 0u; i < got.size(); ++i) {
            if (std::memcmp(&got[i], &ref[i], sizeof(CompEntry)) != 0) return false;
        }
    }

    uint32_t rng = 0x517CC1B7u;
    auto next_u32 = [&]() noexcept -> uint32_t {
        rng = rng * 1664525u + 1013904223u;
        return rng;
    };
    auto make_sorted_comp = [&](int max_len) {
        std::vector<CompEntry> v;
        const int len = static_cast<int>(next_u32() % static_cast<uint32_t>(max_len + 1));
        int32_t cur_f0 = 1;
        int32_t cur_f4 = 0;
        for (int i = 0; i < len; ++i) {
            const uint32_t step = next_u32() % 4u;
            if (step == 0u) {
                ++cur_f4;
            } else {
                cur_f0 += static_cast<int32_t>(step);
                cur_f4 = static_cast<int32_t>(next_u32() % 3u);
            }
            const int32_t f8 = (next_u32() % 4u == 0u) ? cur_f4 : -1;
            const int32_t c = static_cast<int32_t>(next_u32() % 6u);
            v.push_back(CompEntry{cur_f0, cur_f4, f8, c});
        }
        return v;
    };

    for (int t = 0; t < 200; ++t) {
        const auto desired = make_sorted_comp(12);
        const auto current = make_sorted_comp(12);
        const auto avail   = make_sorted_comp(12);
        const bool ref = RefHasMissingOverlap(desired, current, avail);
        const bool got = HasMissingOverlapStack(
            desired.empty() ? nullptr : desired.data(), static_cast<int32_t>(desired.size()),
            current.empty() ? nullptr : current.data(), static_cast<int32_t>(current.size()),
            avail.empty()   ? nullptr : avail.data(),   static_cast<int32_t>(avail.size()));
        if (got != ref) {
            return false;
        }
    }
    return true;
}

bool TestRoleEntryCacheLazyHoist() noexcept {
    struct MockTmpl {
        uint8_t pad[0x450]{};
        int32_t tag = 0;
        uint8_t usable = 1u;
        int32_t id = 0;
    };
    struct MockEntry {
        uint8_t pad[0x240]{};
        uint8_t v9 = 1u;
        uint8_t allowed = 1u;
        int64_t weight = 0LL;
        int32_t id = 0;
    };
    struct MockCtx {
        int32_t eval_calls = 0;
        int64_t score_for(int32_t eid, int32_t tid) const noexcept {
            if (tid == 0) return 0LL;
            return static_cast<int64_t>(((eid * 37 + tid * 53) % 1000) + 1) * 100LL;
        }
    };

    auto run_case = [](int32_t num_entries, uint32_t tmpl_flag_off) -> bool {
        std::vector<MockTmpl> tmpls(4);
        std::vector<uint8_t*> tmpl_ptrs(4);
        for (int32_t i = 0; i < 4; ++i) {
            tmpls[i].id = i;
            tmpls[i].tag = (i == 0) ? 77 : 99;
            tmpls[i].usable = (i == 1) ? 0u : 1u;
            tmpls[i].pad[tmpl_flag_off] = (i == 2) ? 1u : 0u;
            tmpl_ptrs[i] = reinterpret_cast<uint8_t*>(&tmpls[i]);
        }

        std::vector<MockEntry> entries(static_cast<size_t>(num_entries));
        std::vector<uint8_t*> entry_ptrs(static_cast<size_t>(num_entries));
        for (int32_t k = 0; k < num_entries; ++k) {
            entries[static_cast<size_t>(k)].id = k;
            entries[static_cast<size_t>(k)].v9 = (k % 5 == 0) ? 0u : 1u;
            entries[static_cast<size_t>(k)].allowed = (k % 7 == 0) ? 0u : 1u;
            entries[static_cast<size_t>(k)].weight = (k % 11 == 0) ? 0LL : static_cast<int64_t>(k + 1) * 12345LL;
            *reinterpret_cast<int64_t*>(entries[static_cast<size_t>(k)].pad + 0x230) =
                static_cast<int64_t>((k % 13) + 1) * 10000LL;
            entry_ptrs[static_cast<size_t>(k)] = reinterpret_cast<uint8_t*>(&entries[static_cast<size_t>(k)]);
        }

        const int32_t role_tags[1] = {77};
        MockCtx ctx{};
        AiRoleScoringCallbacks cb{};
        cb.ctx = &ctx;
        cb.v9_enabled = [](void* e, void* c) noexcept -> uint8_t {
            ++static_cast<MockCtx*>(c)->eval_calls;
            return static_cast<const MockEntry*>(e)->v9;
        };
        cb.is_allowed = [](void* e, void*, void*) noexcept -> uint8_t {
            return static_cast<const MockEntry*>(e)->allowed;
        };
        cb.ctry_weight = [](void* e, void*, void*) noexcept -> int64_t {
            return static_cast<const MockEntry*>(e)->weight;
        };
        cb.tmpl_score = [](void* e, void* t, void* c) noexcept -> int64_t {
            return static_cast<const MockCtx*>(c)->score_for(
                static_cast<const MockEntry*>(e)->id,
                static_cast<const MockTmpl*>(t)->id);
        };
        cb.has_tag_overlap = [](void* t, const int32_t* rt, int32_t rc, void*) noexcept -> uint8_t {
            const int32_t tag = static_cast<const MockTmpl*>(t)->tag;
            for (int32_t i = 0; i < rc; ++i) {
                if (rt[i] == tag) return 1u;
            }
            return 0u;
        };
        cb.is_tmpl_usable = [](void*, void* t, void*) noexcept -> uint8_t {
            return static_cast<const MockTmpl*>(t)->usable;
        };

        double got_best = -1.0;
        double got_tscore = -1.0;
        uint64_t cache_hits = 0u;
        void* const got_ptr = ScoreAiRoleTemplatesLazy(
            tmpl_ptrs.data(), 4, role_tags, 1,
            entry_ptrs.data(), num_entries,
            nullptr, nullptr, 100000.0f, 0u, tmpl_flag_off,
            &got_best, &got_tscore, cb, &cache_hits);

        double ref_best = -1.0;
        double ref_tscore = -1.0;
        void* ref_ptr = nullptr;
        for (uint8_t bl = 0u; bl <= 1u && ref_ptr == nullptr; ++bl) {
            double best_sc = 0.0;
            for (int32_t ti = 0; ti < 4; ++ti) {
                uint8_t* const tmpl = tmpl_ptrs[static_cast<size_t>(ti)];
                if (bl == 0u && cb.has_tag_overlap(tmpl, role_tags, 1, &ctx) == 0u) continue;
                if (cb.is_tmpl_usable(nullptr, tmpl, &ctx) == 0u) continue;
                if (tmpl[tmpl_flag_off] != 0u) continue;
                for (int32_t ki = 0; ki < num_entries; ++ki) {
                    uint8_t* const entry = entry_ptrs[static_cast<size_t>(ki)];
                    const auto* me = reinterpret_cast<const MockEntry*>(entry);
                    if (me->v9 == 0u) continue;
                    if (me->allowed == 0u) continue;
                    const double d1 = static_cast<double>(static_cast<float>(me->weight) / 100000.0f);
                    if (d1 <= 0.0) continue;
                    const double d2 = static_cast<double>(static_cast<float>(ctx.score_for(ki, ti)) / 100000.0f);
                    if (d2 <= 0.0) continue;
                    const int64_t raw3 = *reinterpret_cast<const int64_t*>(entry + 0x230);
                    const double d3 = static_cast<double>(static_cast<float>(raw3) / 100000.0f);
                    const double sc = (d2 * d1) * d3;
                    if (sc > best_sc || ref_ptr == nullptr) {
                        best_sc = sc;
                        ref_ptr = tmpl;
                        ref_best = sc;
                        ref_tscore = d2;
                    }
                }
            }
        }

        if (got_ptr != ref_ptr || got_ptr != tmpl_ptrs[3]) return false;
        if (std::memcmp(&got_best, &ref_best, sizeof(double)) != 0) return false;
        if (std::memcmp(&got_tscore, &ref_tscore, sizeof(double)) != 0) return false;
        if (ctx.eval_calls != num_entries) return false;
        // Pass-1 evaluates ti=0 (all misses); Pass-2 skips ti=0 via tested_mask and evaluates ti=3 (1x hits).
        if (cache_hits != static_cast<uint64_t>(num_entries)) return false;
        return true;
    };

    // Also verify role_entry_cnt == 0 early exit (D2-OPT-04)
    {
        double best = -1.0, tscore = -1.0;
        uint64_t hits = 0u;
        AiRoleScoringCallbacks dummy_cb{};
        if (ScoreAiRoleTemplatesLazy(nullptr, 4, nullptr, 0, nullptr, 0,
                                     nullptr, nullptr, 100000.0f, 0u, 0x42Cu,
                                     &best, &tscore, dummy_cb, &hits) != nullptr) {
            return false;
        }
    }

    return run_case(16, 0x424u) && run_case(16, 0x42Cu) && run_case(300, 0x42Cu);
}

bool TestEquipPoolIsAllZeroSse2() noexcept {
    struct PoolItem {
        uint64_t equip_ptr;
        int64_t  amount;
    };
    static_assert(sizeof(PoolItem) == 16u);

    static constexpr int32_t kSizes[] = {0, 1, 2, 3, 7, 8, 15, 16, 17};
    for (int32_t sz : kSizes) {
        std::vector<PoolItem> items(static_cast<size_t>(sz));
        for (int32_t i = 0; i < sz; ++i) {
            items[static_cast<size_t>(i)].equip_ptr = 0x123456789ABCDEF0ULL + static_cast<uint64_t>(i);
            items[static_cast<size_t>(i)].amount = 0LL;
        }
        const uint8_t* ptr = items.empty() ? nullptr : reinterpret_cast<const uint8_t*>(items.data());
        if (!EquipPoolDataAllZeroSse2(ptr, sz)) {
            return false;
        }
        for (int32_t pos = 0; pos < sz; ++pos) {
            items[static_cast<size_t>(pos)].amount = 1LL;
            if (EquipPoolDataAllZeroSse2(ptr, sz)) return false;
            items[static_cast<size_t>(pos)].amount = (1LL << 40);
            if (EquipPoolDataAllZeroSse2(ptr, sz)) return false;
            items[static_cast<size_t>(pos)].amount = -1LL;
            if (EquipPoolDataAllZeroSse2(ptr, sz)) return false;
            items[static_cast<size_t>(pos)].amount = 0LL;
        }
    }
    if (!EquipPoolDataAllZeroSse2(nullptr, 4)) {
        return false;
    }
    return true;
}

bool TestArmyLoopUafShield() noexcept {
    struct FakeCountry {
        uint8_t pad0[0x290]{};
        uint8_t** data = nullptr;
        int32_t cap = 0;
        int32_t size = 0;
        uint8_t pad1[0x1328 - 0x2A0]{};
        int32_t combat_cnt = 0;
    };

    struct FakeUnit {
        void* const* vtbl = nullptr;
        FakeCountry* owner = nullptr;
        int32_t id = 0;
        uint8_t in_combat = 0;
        int32_t calls = 0;
        bool trigger_realloc = false;
        uint8_t** old_buf_out = nullptr;
    };

    static auto v18_fn = [](uint8_t* raw_unit) noexcept {
        auto* u = reinterpret_cast<FakeUnit*>(raw_unit);
        ++u->calls;
        if (u->trigger_realloc && u->owner != nullptr) {
            uint8_t** const old_buf = u->owner->data;
            auto** const new_buf = new uint8_t*[9]{};
            for (int32_t k = 0; k < u->owner->size; ++k) {
                new_buf[k] = old_buf[k];
            }
            new_buf[u->owner->size] = old_buf[0];
            u->owner->data = new_buf;
            u->owner->cap  = 9;
            u->owner->size = 7;
            static constexpr char kPoison[48] = "cy_effectiveness_max_array^num\0poison_uaf_test!";
            std::memcpy(old_buf, kPoison, sizeof(kPoison));
            if (u->old_buf_out != nullptr) {
                *u->old_buf_out = reinterpret_cast<uint8_t*>(old_buf);
            }
        }
    };
    static auto in_combat_fn = [](const uint8_t* raw_unit) noexcept -> uint8_t {
        return reinterpret_cast<const FakeUnit*>(raw_unit)->in_combat;
    };

    static void* fake_vtbl[20]{};
    fake_vtbl[0x90 / 8] = reinterpret_cast<void*>(static_cast<FnUnitHourlyV18>(v18_fn));

    const uint32_t saved_d = g_army_loop_off_data;
    const uint32_t saved_s = g_army_loop_off_size;
    const uint32_t saved_v = g_army_loop_off_v18;
    const uint32_t saved_c = g_army_loop_off_combat_cnt;
    const FnUnitIsInCombat saved_fn = g_fn_army_loop_in_combat;
    const uint64_t saved_rescues = g_army_loop_uaf_rescues.load(std::memory_order_relaxed);

    g_army_loop_off_data        = 0x290u;
    g_army_loop_off_size        = 0x29Cu;
    g_army_loop_off_v18         = 0x90u;
    g_army_loop_off_combat_cnt  = 0x1328u;
    g_fn_army_loop_in_combat    = static_cast<FnUnitIsInCombat>(in_combat_fn);
    g_army_loop_uaf_rescues.store(0u, std::memory_order_relaxed);

    FakeCountry ctry{};
    FakeUnit units[6]{};
    uint8_t* old_buf_saved = nullptr;
    ctry.data = new uint8_t*[6]{};
    ctry.cap = 6;
    ctry.size = 6;
    for (int32_t i = 0; i < 6; ++i) {
        units[i].vtbl = fake_vtbl;
        units[i].owner = &ctry;
        units[i].id = i;
        units[i].in_combat = (i % 2 == 0) ? 1u : 0u;
        units[i].trigger_realloc = (i == 2);
        units[i].old_buf_out = &old_buf_saved;
        ctry.data[i] = reinterpret_cast<uint8_t*>(&units[i]);
    }

    SafeCountryArmyHourlyLoop(reinterpret_cast<uint8_t*>(&ctry));

    bool ok = (ctry.combat_cnt == 3) && (g_army_loop_uaf_rescues.load(std::memory_order_relaxed) == 1u);
    for (int32_t i = 0; i < 6; ++i) {
        if (units[i].calls != 1) {
            ok = false;
        }
    }

    delete[] ctry.data;
    delete[] reinterpret_cast<uint8_t**>(old_buf_saved);

    g_army_loop_off_data        = saved_d;
    g_army_loop_off_size        = saved_s;
    g_army_loop_off_v18         = saved_v;
    g_army_loop_off_combat_cnt  = saved_c;
    g_fn_army_loop_in_combat    = saved_fn;
    g_army_loop_uaf_rescues.store(saved_rescues, std::memory_order_relaxed);
    return ok;
}

}

void InstallUnitAiAccelHooks(uintptr_t base,
                            const hoi4_sigs::ResolvedSigs& sigs,
                            uint32_t& hooks_installed,
                            uint32_t& hooks_failed) noexcept {
    if (sigs.rva_ai_role_template_score != 0u && sigs.near_ai_role_template_score >= 5u) {
        AiRoleScorerBindings ai_bindings{};
        if (ExtractAiRoleScorerHelpers(base, sigs.rva_ai_role_template_score, ai_bindings)) {
            CommitAiRoleScorerBindings(ai_bindings);
            InstallOneInlineHook(
                base, "HOI4_AiRoleTemplateScore",
                sigs.rva_ai_role_template_score, sigs.near_ai_role_template_score,
                reinterpret_cast<void*>(&DetourAiRoleTemplateScore),
                reinterpret_cast<void**>(&g_orig_ai_role_template_score),
                hooks_installed, hooks_failed);
        }
    }

    if (sigs.rva_scripted_diplo_v34 != 0u && sigs.near_scripted_diplo_v34 >= 5u) {
        if (ExtractDiploDefAndCnt(base, sigs.rva_scripted_diplo_v34, 0xA0u,
                                  g_diplo_v34_off_def, g_diplo_v34_off_cnt)) {
            InstallOneInlineHook(
                base, "HOI4_ScriptedDiploV34",
                sigs.rva_scripted_diplo_v34, sigs.near_scripted_diplo_v34,
                reinterpret_cast<void*>(&DetourScriptedDiploV34),
                reinterpret_cast<void**>(&g_orig_diplo_v34),
                hooks_installed, hooks_failed);
        }
    }
    if (sigs.rva_scripted_diplo_v39 != 0u && sigs.near_scripted_diplo_v39 >= 5u) {
        if (ExtractDiploDefAndCnt(base, sigs.rva_scripted_diplo_v39, 0x420u,
                                  g_diplo_v39_off_def, g_diplo_v39_off_cnt)) {
            InstallOneInlineHook(
                base, "HOI4_ScriptedDiploV39",
                sigs.rva_scripted_diplo_v39, sigs.near_scripted_diplo_v39,
                reinterpret_cast<void*>(&DetourScriptedDiploV39),
                reinterpret_cast<void**>(&g_orig_diplo_v39),
                hooks_installed, hooks_failed);
        }
    }
    if (sigs.rva_scripted_diplo_v60 != 0u && sigs.near_scripted_diplo_v60 >= 5u) {
        if (ExtractDiploV60Layout(base, sigs.rva_scripted_diplo_v60)) {
            InstallOneInlineHook(
                base, "HOI4_ScriptedDiploV60",
                sigs.rva_scripted_diplo_v60, sigs.near_scripted_diplo_v60,
                reinterpret_cast<void*>(&DetourScriptedDiploV60),
                reinterpret_cast<void**>(&g_orig_diplo_v60),
                hooks_installed, hooks_failed);
        }
    }

    if (sigs.rva_reinforce_hourly_upd != 0u && sigs.near_reinforce_hourly_upd >= 5u) {
        if (ExtractReinforceHelpers(base, sigs)) {
            InstallOneInlineHook(
                base, "HOI4_ReinforceHourlyUpdate",
                sigs.rva_reinforce_hourly_upd, sigs.near_reinforce_hourly_upd,
                reinterpret_cast<void*>(&DetourReinforceHourlyUpdate),
                reinterpret_cast<void**>(&g_orig_reinf_hourly_upd),
                hooks_installed, hooks_failed);
        }
    }

    if (sigs.rva_army_apply_attrition != 0u && sigs.near_army_apply_attrition >= 5u) {
        if (ExtractAttritionHelpers(base, sigs.rva_army_apply_attrition)) {
            InstallOneInlineHook(
                base, "HOI4_ArmyApplyAttrition",
                sigs.rva_army_apply_attrition, sigs.near_army_apply_attrition,
                reinterpret_cast<void*>(&DetourArmyApplyAttrition),
                reinterpret_cast<void**>(&g_orig_army_apply_attrition),
                hooks_installed, hooks_failed);
        }
    }

    InstallNavalSpotSkipStubs(base, sigs, hooks_installed, hooks_failed);

    if (sigs.rva_tf_comp_subtract != 0u && sigs.near_tf_comp_subtract >= 5u) {
        if (ExtractTfCompSubtractHelpers(base, sigs.rva_tf_comp_subtract)) {
            InstallOneInlineHook(
                base, "HOI4_TfCompSubtract",
                sigs.rva_tf_comp_subtract, sigs.near_tf_comp_subtract,
                reinterpret_cast<void*>(&DetourTfCompSubtract),
                reinterpret_cast<void**>(&g_orig_tf_comp_subtract),
                hooks_installed, hooks_failed);
        }
    }
    if (sigs.rva_tf_check_comp != 0u && sigs.near_tf_check_comp >= 5u) {
        if (ExtractTfCheckCompHelpers(base, sigs.rva_tf_check_comp, sigs.rva_tf_comp_subtract)) {
            InstallOneInlineHook(
                base, "HOI4_TfCheckComp",
                sigs.rva_tf_check_comp, sigs.near_tf_check_comp,
                reinterpret_cast<void*>(&DetourTfCheckComp),
                reinterpret_cast<void**>(&g_orig_tf_check_comp),
                hooks_installed, hooks_failed);
        }
    }
    if (sigs.rva_find_reinf_tf != 0u && sigs.near_find_reinf_tf >= 5u) {
        if (ExtractFindReinfTfHelpers(base, sigs.rva_find_reinf_tf)) {
            InstallOneInlineHook(
                base, "HOI4_FindReinfTf",
                sigs.rva_find_reinf_tf, sigs.near_find_reinf_tf,
                reinterpret_cast<void*>(&DetourFindReinfTf),
                reinterpret_cast<void**>(&g_orig_find_reinf_tf),
                hooks_installed, hooks_failed);
        }
    }
    InstallTfModWeatherSkipStub(base, sigs, hooks_installed, hooks_failed);

    InstallArmyLoopUafShieldStub(base, sigs, hooks_installed, hooks_failed);
}

void OnUnitAiSessionReset() noexcept {
    g_md_session_epoch.fetch_add(1u, std::memory_order_release);
}

void GetUnitAiAccelStats(UnitAiAccelStats& out) noexcept {
    out = UnitAiAccelStats{};
    out.hooks_installed = g_md_hooks_installed.load(std::memory_order_relaxed);
    out.hooks_failed    = g_md_hooks_failed.load(std::memory_order_relaxed);
    auto accum_shard = [&](const MdStatShard& s) noexcept {
        out.ai_role_cache_hits   += s.ai_role_cache_hits.load(std::memory_order_relaxed);
        out.diplo_empty_skips    += s.diplo_empty_skips.load(std::memory_order_relaxed);
        out.reinf_fast_calls     += s.reinf_fast_calls.load(std::memory_order_relaxed);
        out.attrition_fast_calls += s.attrition_fast_calls.load(std::memory_order_relaxed);
        out.attrition_prng_skips += s.attrition_prng_skips.load(std::memory_order_relaxed);
        out.comp_zero_alloc_hits += s.comp_zero_alloc_hits.load(std::memory_order_relaxed);
    };
    for (uint32_t i = 0u; i < kMdStatShards; ++i) {
        accum_shard(g_md_stat_shards[i]);
    }
    accum_shard(g_md_overflow_shard);
    out.naval_spot_skips      = g_naval_spot_skips.load(std::memory_order_relaxed);
    out.tf_mod_weather_skips  = 0u;
    out.army_loop_uaf_rescues = g_army_loop_uaf_rescues.load(std::memory_order_relaxed);
}

bool VerifyAiRoleScorerOffsetsOffline(uintptr_t base,
                                      uint32_t fn_rva,
                                      uint32_t& out_dlc_flag_off,
                                      uint32_t& out_tmpl_flag_off) noexcept {
    out_dlc_flag_off  = 0u;
    out_tmpl_flag_off = 0u;
    AiRoleScorerBindings bindings{};
    if (!ExtractAiRoleScorerHelpers(base, fn_rva, bindings)) {
        return false;
    }
    out_dlc_flag_off  = bindings.off_dlc_flag;
    out_tmpl_flag_off = bindings.off_tmpl_flag;
    return true;
}

bool ExtractFindReinfTfHelpersOffline(uintptr_t base,
                                      uint32_t fn_rva,
                                      FindReinfTfHelperRvas& out) noexcept {
    return ExtractFindReinfTfHelpersPure(base, fn_rva, out);
}

bool RunUnitAiAccelUnitTests() noexcept {
    if (!TestCounterPrngAndAttrition()) return false;
    if (!TestHasZeroManpowerDeficit())  return false;
    if (!TestCompSubtractAndOverlap())  return false;
    if (!TestRoleEntryCacheLazyHoist()) return false;
    if (!TestEquipPoolIsAllZeroSse2())  return false;
    if (!TestArmyLoopUafShield())       return false;
    return true;
}

}
