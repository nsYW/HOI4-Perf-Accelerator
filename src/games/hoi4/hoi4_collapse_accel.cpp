#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "hoi4_collapse_accel.h"
#include "hoi4_sigs.h"
#include "batch_coalescer.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "pair_scan.h"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <emmintrin.h>
#include <vector>

namespace hoi4_sim {

namespace {

using FnVoid          = void(*)();
using FnEventImm      = void(__fastcall*)(void* evt, void* scope);
using FnSelectOpt     = uint64_t(__fastcall*)(void* cmd, void* a2, void* a3, void* a4);
using FnCAreaAddProv  = void(__fastcall*)(uint8_t* area, void* prov);
using FnCAreaProvReg  = void(__fastcall*)(void* prov, void* area);
using FnCAreaArrPush  = void(__fastcall*)(void* arr, void* const* elem_ptr);
using FnCAreaMatch    = void(__fastcall*)(uint8_t* existing_areas, void* mgr, uint8_t* new_entries);
using FnCAreaAlt      = void*(__fastcall*)(void* key_ptr, void* mgr);
using FnCommonPair16  = uint8_t(__fastcall*)(const uint8_t* obj_a, const uint8_t* arr_b);
using FnHasSpecRel    = uint8_t(__fastcall*)(const uint8_t* dip, const uint32_t* tag_ptr, int32_t reason, uint8_t check_allies);
using FnHasAccessTo   = uint8_t(__fastcall*)(const uint8_t* dip, const uint32_t* tag_ptr);
using FnHasWargoal    = uint8_t(__fastcall*)(const uint32_t* my_tag, const uint32_t* other_tag);
using FnTagGetCountry = CollapseAccelContext::FnTagGetCountry;
using FnPreFlush      = CollapseAccelContext::FnPreFlush;

FnVoid          g_fn_begin_bundle           = nullptr;
FnVoid          g_fn_end_bundle             = nullptr;
const int32_t*  g_theatre_refcount          = nullptr;
const int32_t*  g_theatre_refcount2         = nullptr;
FnPreFlush      g_pre_theatre_flush         = nullptr;
FnEventImm      g_orig_event_exec_immediate = nullptr;
FnSelectOpt     g_orig_select_event_option  = nullptr;

FnCAreaAddProv  g_orig_carea_add_prov       = nullptr;
FnCAreaProvReg  g_fn_carea_prov_reg         = nullptr;
FnCAreaArrPush  g_fn_carea_arr_push         = nullptr;
const uint8_t*  g_carea_dirty_guard         = nullptr;
uint8_t*        g_carea_dirty_flag          = nullptr;

FnCAreaMatch    g_orig_carea_match          = nullptr;
FnCAreaAlt      g_fn_carea_resolve_alt      = nullptr;
FnCommonPair16  g_orig_common_pair16        = nullptr;

FnHasSpecRel    g_orig_has_special_rel      = nullptr;
FnHasAccessTo   g_orig_has_access_to        = nullptr;
FnHasWargoal    g_orig_has_wargoal          = nullptr;

const uint8_t* const* g_gamestate_slot      = nullptr;
FnTagGetCountry       g_fn_tag_get_country  = nullptr;
uint32_t              g_off_gs_tag_to_idx   = 0u;
uint32_t              g_off_ctry_access_mgr = 0u;
uint32_t              g_off_access_list[5]{};

std::atomic<uint32_t> g_main_tid{0u};
uint32_t              g_hooks_installed     = 0u;

thread_local bool t_in_end_bundle = false;

bool CanEnterTheatreBundle() noexcept {
    const uint32_t mtid = g_main_tid.load(std::memory_order_relaxed);
    if (mtid == 0u || GetCurrentThreadId() != mtid) return false;
    if (t_in_end_bundle) return false;
    if (!g_gamestate_slot || !(*g_gamestate_slot)) return false;
    if (!g_theatre_refcount || !g_theatre_refcount2) return false;

    const int32_t cur1 = *g_theatre_refcount;
    const int32_t cur2 = *g_theatre_refcount2;
    if (cur1 < 0 || cur1 > 4096 || cur2 < 0 || cur2 > 4096) return false;

    const uint8_t locked1 = *(reinterpret_cast<const uint8_t*>(g_theatre_refcount) + 5u);
    const uint8_t locked2 = *(reinterpret_cast<const uint8_t*>(g_theatre_refcount2) + 5u);
    if (locked1 != 0u || locked2 != 0u) return false;
    return true;
}

void EndBundleGuarded() {
    t_in_end_bundle = true;
    __try {
        const bool can_end = g_fn_end_bundle && g_gamestate_slot && *g_gamestate_slot &&
                             g_theatre_refcount && g_theatre_refcount2 &&
                             *g_theatre_refcount > 0 && *g_theatre_refcount2 > 0;
        if (can_end) {
            const bool will_flush = g_pre_theatre_flush &&
                                    (*g_theatre_refcount <= 1 || *g_theatre_refcount2 <= 1);
            if (will_flush) {
                __try {
                    g_pre_theatre_flush();
                } __finally {
                    if (g_gamestate_slot && *g_gamestate_slot &&
                        *g_theatre_refcount > 0 && *g_theatre_refcount2 > 0) {
                        g_fn_end_bundle();
                    }
                }
            } else {
                g_fn_end_bundle();
            }
        }
    } __finally {
        t_in_end_bundle = false;
    }
}

struct EventImmArgs {
    void* evt;
    void* scope;
};

void CallOrigEventImm(void* raw) {
    auto* a = static_cast<EventImmArgs*>(raw);
    g_orig_event_exec_immediate(a->evt, a->scope);
}

void __fastcall DetourEventExecImmediate(void* evt, void* scope) {
    EventImmArgs args{ evt, scope };
    RunWithCollapseTheatreBundle(&CallOrigEventImm, &args);
}

struct SelectOptArgs {
    void* cmd;
    void* a2;
    void* a3;
    void* a4;
};

uint64_t CallOrigSelectOpt(void* raw) {
    auto* a = static_cast<SelectOptArgs*>(raw);
    return g_orig_select_event_option(a->cmd, a->a2, a->a3, a->a4);
}

uint64_t __fastcall DetourSelectEventOption(void* cmd, void* a2, void* a3, void* a4) {
    SelectOptArgs args{ cmd, a2, a3, a4 };
    return RunWithCollapseTheatreBundleU64(&CallOrigSelectOpt, &args);
}

[[nodiscard]] inline int32_t FindPtrSse2Unrolled(const void* const* arr,
                                                 int32_t count,
                                                 const void* needle) noexcept {
    if (!arr || count <= 0) return -1;
    const uintptr_t target = reinterpret_cast<uintptr_t>(needle);
    const __m128i v_target = _mm_set1_epi64x(static_cast<long long>(target));

    int32_t i = 0;
    for (; i + 8 <= count; i += 8) {
        const __m128i c0 = _mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i)), v_target);
        const __m128i c1 = _mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 2)), v_target);
        const __m128i c2 = _mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 4)), v_target);
        const __m128i c3 = _mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i + 6)), v_target);
        const __m128i m0 = _mm_and_si128(c0, _mm_shuffle_epi32(c0, _MM_SHUFFLE(2, 3, 0, 1)));
        const __m128i m1 = _mm_and_si128(c1, _mm_shuffle_epi32(c1, _MM_SHUFFLE(2, 3, 0, 1)));
        const __m128i m2 = _mm_and_si128(c2, _mm_shuffle_epi32(c2, _MM_SHUFFLE(2, 3, 0, 1)));
        const __m128i m3 = _mm_and_si128(c3, _mm_shuffle_epi32(c3, _MM_SHUFFLE(2, 3, 0, 1)));
        const __m128i any = _mm_or_si128(_mm_or_si128(m0, m1), _mm_or_si128(m2, m3));
        if (_mm_movemask_epi8(any) != 0) {
            const int k0 = _mm_movemask_epi8(m0);
            if (k0 != 0) return (k0 & 0x00FF) ? i : (i + 1);
            const int k1 = _mm_movemask_epi8(m1);
            if (k1 != 0) return (k1 & 0x00FF) ? (i + 2) : (i + 3);
            const int k2 = _mm_movemask_epi8(m2);
            if (k2 != 0) return (k2 & 0x00FF) ? (i + 4) : (i + 5);
            const int k3 = _mm_movemask_epi8(m3);
            return (k3 & 0x00FF) ? (i + 6) : (i + 7);
        }
    }
    for (; i + 2 <= count; i += 2) {
        const __m128i c = _mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(arr + i)), v_target);
        const int mask = _mm_movemask_epi8(c);
        if ((mask & 0x00FF) == 0x00FF) return i;
        if ((mask & 0xFF00) == 0xFF00) return i + 1;
    }
    if (i < count && arr[i] == needle) return i;
    return -1;
}

[[nodiscard]] inline uint32_t HashPairKey64(uint64_t k0, uint64_t k1) noexcept {
    uint64_t h = k0 * 0x9E3779B97F4A7C15ull ^ (k1 * 0xBF58476D1CE4E5B9ull);
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ull;
    h ^= h >> 27;
    return static_cast<uint32_t>(h ^ (h >> 32));
}

class CappedPairKeyIndex {
public:
    static constexpr uint32_t kMinCap = 64u;
    static constexpr uint32_t kMaxCap = 131072u;

    struct Slot {
        uint64_t k0  = 0u;
        uint64_t k1  = 0u;
        int32_t  val = -1;
        uint32_t gen = 0u;
    };

    ~CappedPairKeyIndex() noexcept {
        std::free(slots_);
    }

    bool Reset(uint32_t expected_entries) noexcept {
        uint32_t need = kMinCap;
        const uint64_t target = static_cast<uint64_t>(expected_entries) * 2ull + 8ull;
        while (need < kMaxCap && static_cast<uint64_t>(need) < target) {
            need <<= 1;
        }
        if (static_cast<uint64_t>(need) < target) {
            return false;
        }
        if (cap_ < need) {
            auto* next = static_cast<Slot*>(std::calloc(need, sizeof(Slot)));
            if (!next) {
                return false;
            }
            std::free(slots_);
            slots_ = next;
            cap_   = need;
            mask_  = need - 1u;
            gen_   = 1u;
            return true;
        }
        mask_ = need - 1u;
        ++gen_;
        if (gen_ == 0u) {
            for (uint32_t i = 0u; i < cap_; ++i) {
                slots_[i].gen = 0u;
            }
            gen_ = 1u;
        }
        return true;
    }

    bool InsertFirst(uint64_t k0, uint64_t k1, int32_t val) noexcept {
        if (!slots_ || gen_ == 0u) return false;
        uint32_t idx = HashPairKey64(k0, k1) & mask_;
        for (uint32_t p = 0u; p <= mask_; ++p) {
            Slot& s = slots_[idx];
            if (s.gen != gen_) {
                s.k0  = k0;
                s.k1  = k1;
                s.val = val;
                s.gen = gen_;
                return true;
            }
            if (s.k0 == k0 && s.k1 == k1) {
                return true;
            }
            idx = (idx + 1u) & mask_;
        }
        return false;
    }

    [[nodiscard]] int32_t Find(uint64_t k0, uint64_t k1) const noexcept {
        if (!slots_ || gen_ == 0u) return -1;
        uint32_t idx = HashPairKey64(k0, k1) & mask_;
        for (uint32_t p = 0u; p <= mask_; ++p) {
            const Slot& s = slots_[idx];
            if (s.gen != gen_) return -1;
            if (s.k0 == k0 && s.k1 == k1) return s.val;
            idx = (idx + 1u) & mask_;
        }
        return -1;
    }

private:
    Slot*    slots_ = nullptr;
    uint32_t cap_   = 0u;
    uint32_t mask_  = 0u;
    uint32_t gen_   = 0u;
};

template <typename Finder>
void RunCAreaMatchLoop(uint8_t* existing_areas,
                       void* mgr,
                       uint8_t* new_data,
                       Finder&& find_key) {
    using FnDeletingDtor = void(__fastcall*)(void*, int32_t);
    int32_t i = 0;
    for (;;) {
        const int32_t sz = *reinterpret_cast<const int32_t*>(existing_areas + 0x0C);
        if (i >= sz) break;
        uint8_t** const data = *reinterpret_cast<uint8_t***>(existing_areas);
        if (!data) break;
        uint8_t* const area = data[i];
        if (!area) {
            ++i;
            continue;
        }
        const uint64_t ptr70 = *reinterpret_cast<const uint64_t*>(area + 0x70);
        int32_t match = find_key(ptr70, 0u);
        if (match < 0) {
            void* const alt = g_fn_carea_resolve_alt(reinterpret_cast<void*>(ptr70), mgr);
            if (alt) {
                match = find_key(0u, reinterpret_cast<uint64_t>(alt));
            }
        }
        if (match >= 0) {
            uint8_t* const slot = new_data + static_cast<size_t>(match) * 0xC0u;
            auto** const slot_area = reinterpret_cast<uint8_t**>(slot + 0x10);
            if (*slot_area != nullptr) {
                int32_t& cur_sz = *reinterpret_cast<int32_t*>(existing_areas + 0x0C);
                uint8_t** const cur_data = *reinterpret_cast<uint8_t***>(existing_areas);
                if (cur_data && cur_sz > 0 && i < cur_sz) {
                    uint8_t* const dead = cur_data[i];
                    cur_data[i] = cur_data[cur_sz - 1];
                    --cur_sz;
                    if (dead) {
                        auto* const* vtbl = *reinterpret_cast<FnDeletingDtor* const*>(dead);
                        vtbl[0](dead, 1);
                    }
                }
                continue;
            }
            *slot_area = area;
        }
        ++i;
    }
}

template <uint32_t kCap>
__declspec(noinline) bool MatchCAreaEntriesStackHash(uint8_t* existing_areas,
                                                     void* mgr,
                                                     uint8_t* new_data,
                                                     int32_t n_new) {
    static_assert((kCap & (kCap - 1u)) == 0u && kCap >= 64u);
    constexpr uint32_t kMask = kCap - 1u;
    uint64_t keys[kCap][2];
    int32_t  vals[kCap];
    uint64_t occ[kCap / 64u]{};

    for (int32_t j = 0; j < n_new; ++j) {
        const uint8_t* const entry = new_data + static_cast<size_t>(j) * 0xC0u;
        uint64_t k0 = 0u, k1 = 0u;
        std::memcpy(&k0, entry, 8u);
        std::memcpy(&k1, entry + 8u, 8u);
        uint32_t idx = HashPairKey64(k0, k1) & kMask;
        bool inserted = false;
        for (uint32_t p = 0u; p < kCap; ++p) {
            const uint64_t bit = 1ULL << (idx & 63u);
            if ((occ[idx >> 6] & bit) == 0ULL) {
                occ[idx >> 6] |= bit;
                keys[idx][0] = k0;
                keys[idx][1] = k1;
                vals[idx]    = j;
                inserted     = true;
                break;
            }
            if (keys[idx][0] == k0 && keys[idx][1] == k1) {
                inserted = true;
                break;
            }
            idx = (idx + 1u) & kMask;
        }
        if (!inserted) return false;
    }

    auto find_key = [&](uint64_t k0, uint64_t k1) noexcept -> int32_t {
        uint32_t idx = HashPairKey64(k0, k1) & kMask;
        for (uint32_t p = 0u; p < kCap; ++p) {
            const uint64_t bit = 1ULL << (idx & 63u);
            if ((occ[idx >> 6] & bit) == 0ULL) return -1;
            if (keys[idx][0] == k0 && keys[idx][1] == k1) return vals[idx];
            idx = (idx + 1u) & kMask;
        }
        return -1;
    };

    RunCAreaMatchLoop(existing_areas, mgr, new_data, find_key);
    return true;
}

void __fastcall DetourCAreaAddProvince(uint8_t* area, void* prov) {
    if (!area) return;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(area + 0x2C);
    if (cnt > 0) {
        void* const* arr = *reinterpret_cast<void* const* const*>(area + 0x20);
        if (arr && FindPtrSse2Unrolled(arr, cnt, prov) >= 0) {
            return;
        }
    }
    g_fn_carea_prov_reg(prov, area);
    void* prov_copy = prov;
    g_fn_carea_arr_push(area + 0x20, &prov_copy);
    area[0x7D] = 1u;
    if (g_carea_dirty_guard && *g_carea_dirty_guard != 0u && g_carea_dirty_flag) {
        *g_carea_dirty_flag = 1u;
    }
}

void __fastcall DetourCAreaMatchEntries(uint8_t* existing_areas, void* mgr, uint8_t* new_entries) {
    if (!existing_areas || !new_entries) {
        g_orig_carea_match(existing_areas, mgr, new_entries);
        return;
    }
    const int32_t n_areas = *reinterpret_cast<const int32_t*>(existing_areas + 0x0C);
    if (n_areas <= 0) return;

    const int32_t n_new = *reinterpret_cast<const int32_t*>(new_entries + 0x0C);
    if (n_new < 16) {
        g_orig_carea_match(existing_areas, mgr, new_entries);
        return;
    }

    uint8_t* const new_data = *reinterpret_cast<uint8_t**>(new_entries);
    uint8_t* const* const areas_data = *reinterpret_cast<uint8_t* const**>(existing_areas);
    if (!new_data || !areas_data) {
        g_orig_carea_match(existing_areas, mgr, new_entries);
        return;
    }

    if (n_new <= 64) {
        if (MatchCAreaEntriesStackHash<128u>(existing_areas, mgr, new_data, n_new)) {
            return;
        }
        g_orig_carea_match(existing_areas, mgr, new_entries);
        return;
    }
    if (n_new <= 256) {
        if (MatchCAreaEntriesStackHash<512u>(existing_areas, mgr, new_data, n_new)) {
            return;
        }
        g_orig_carea_match(existing_areas, mgr, new_entries);
        return;
    }

    thread_local bool t_in_match = false;
    if (t_in_match) {
        g_orig_carea_match(existing_areas, mgr, new_entries);
        return;
    }

    thread_local CappedPairKeyIndex t_idx;
    if (!t_idx.Reset(static_cast<uint32_t>(n_new))) {
        g_orig_carea_match(existing_areas, mgr, new_entries);
        return;
    }

    struct ReentryReset {
        bool& f;
        explicit ReentryReset(bool& flag) noexcept : f(flag) { f = true; }
        ~ReentryReset() noexcept { f = false; }
    } rguard(t_in_match);

    for (int32_t j = 0; j < n_new; ++j) {
        const uint8_t* const entry = new_data + static_cast<size_t>(j) * 0xC0u;
        uint64_t k0 = 0u, k1 = 0u;
        std::memcpy(&k0, entry, 8u);
        std::memcpy(&k1, entry + 8u, 8u);
        if (!t_idx.InsertFirst(k0, k1, j)) {
            g_orig_carea_match(existing_areas, mgr, new_entries);
            return;
        }
    }

    RunCAreaMatchLoop(existing_areas, mgr, new_data, [&](uint64_t k0, uint64_t k1) noexcept -> int32_t {
        return t_idx.Find(k0, k1);
    });
}

uint8_t __fastcall DetourCAreaHasCommonPair16(const uint8_t* obj_a, const uint8_t* arr_b) {
    if (!obj_a || !arr_b) return 0u;
    const int32_t nb = *reinterpret_cast<const int32_t*>(arr_b + 0x0C);
    if (nb <= 0) return 0u;
    const int32_t na = *reinterpret_cast<const int32_t*>(obj_a + 0x54);
    if (na <= 0) return 0u;
    const void* const pa = *reinterpret_cast<const void* const*>(obj_a + 0x48);
    const void* const pb = *reinterpret_cast<const void* const*>(arr_b);
    if (!pa || !pb) return 0u;

    const int32_t small_n = (na <= nb) ? na : nb;
    if (small_n > 256) {
        thread_local bool t_in_pair16 = false;
        if (!t_in_pair16) {
            thread_local CappedPairKeyIndex t_pair16_idx;
            if (t_pair16_idx.Reset(static_cast<uint32_t>(small_n))) {
                struct Pair16Guard {
                    bool& f;
                    explicit Pair16Guard(bool& flag) noexcept : f(flag) { f = true; }
                    ~Pair16Guard() noexcept { f = false; }
                } guard(t_in_pair16);

                const auto* const small_arr = static_cast<const uint8_t*>((na <= nb) ? pa : pb);
                const auto* const large_arr = static_cast<const uint8_t*>((na <= nb) ? pb : pa);
                const int32_t large_n = (na <= nb) ? nb : na;

                bool all_ok = true;
                for (int32_t i = 0; i < small_n; ++i) {
                    uint64_t k0 = 0u, k1 = 0u;
                    std::memcpy(&k0, small_arr + static_cast<size_t>(i) * 16u, 8u);
                    std::memcpy(&k1, small_arr + static_cast<size_t>(i) * 16u + 8u, 8u);
                    if (!t_pair16_idx.InsertFirst(k0, k1, i)) {
                        all_ok = false;
                        break;
                    }
                }
                if (all_ok) {
                    for (int32_t j = 0; j < large_n; ++j) {
                        uint64_t k0 = 0u, k1 = 0u;
                        std::memcpy(&k0, large_arr + static_cast<size_t>(j) * 16u, 8u);
                        std::memcpy(&k1, large_arr + static_cast<size_t>(j) * 16u + 8u, 8u);
                        if (t_pair16_idx.Find(k0, k1) >= 0) return 1u;
                    }
                    return 0u;
                }
            }
        }
    }
    return eng::algo::HasCommonPair16Sse2(pa, na, pb, nb) ? 1u : 0u;
}

uint8_t __fastcall DetourDiploHasSpecialRel(const uint8_t* dip,
                                            const uint32_t* tag_ptr,
                                            int32_t reason,
                                            uint8_t check_allies) {
    if (!dip || !tag_ptr) {
        return g_orig_has_special_rel(dip, tag_ptr, reason, check_allies);
    }
    const int32_t cnt      = *reinterpret_cast<const int32_t*>(dip + 0x3CC);
    const int32_t ally_cnt = check_allies ? *reinterpret_cast<const int32_t*>(dip + 0x3E4) : 0;
    if (cnt <= 0 && ally_cnt <= 0) return 0u;

    const uint8_t* gs = g_gamestate_slot ? *g_gamestate_slot : nullptr;
    if (!gs || !g_off_gs_tag_to_idx || !g_fn_tag_get_country) {
        return g_orig_has_special_rel(dip, tag_ptr, reason, check_allies);
    }
    const int32_t* tag_to_idx = *reinterpret_cast<const int32_t* const*>(gs + g_off_gs_tag_to_idx);
    const int32_t  tag_cnt    = *reinterpret_cast<const int32_t*>(gs + g_off_gs_tag_to_idx + 0x0Cu);
    if (!tag_to_idx || tag_cnt <= 0) {
        return g_orig_has_special_rel(dip, tag_ptr, reason, check_allies);
    }

    const uint32_t target_tag = *tag_ptr;
    int32_t target_idx = 0;
    if (target_tag != 0u) {
        const int32_t st = static_cast<int32_t>(target_tag);
        if (st < 0 || st >= tag_cnt) {
            return g_orig_has_special_rel(dip, tag_ptr, reason, check_allies);
        }
        target_idx = tag_to_idx[st];
    }

    bool oob = false;
    auto map_tag = [tag_to_idx, tag_cnt, &oob](uint32_t t) noexcept -> int32_t {
        if (t == 0u) return 0;
        const int32_t st = static_cast<int32_t>(t);
        if (st < 0 || st >= tag_cnt) {
            oob = true;
            return 0;
        }
        return tag_to_idx[st];
    };

    if (cnt > 0) {
        const void* arr = *reinterpret_cast<const void* const*>(dip + 0x3C0);
        const bool hit = eng::algo::ContainsSortedComposite12Branchless(
            arr, static_cast<size_t>(cnt), reason, target_idx, map_tag);
        if (oob) {
            return g_orig_has_special_rel(dip, tag_ptr, reason, check_allies);
        }
        if (hit) return 1u;
    }

    if (ally_cnt > 0) {
        const uint32_t* allies = *reinterpret_cast<const uint32_t* const*>(dip + 0x3D8);
        if (!allies) {
            return g_orig_has_special_rel(dip, tag_ptr, reason, check_allies);
        }
        for (int32_t i = 0; i < ally_cnt; ++i) {
            const uint8_t* ally_ctry = g_fn_tag_get_country(&allies[i]);
            if (!ally_ctry) continue;
            const uint8_t* ally_dip = *reinterpret_cast<const uint8_t* const*>(ally_ctry + 0xF88);
            if (!ally_dip) continue;
            const int32_t acnt = *reinterpret_cast<const int32_t*>(ally_dip + 0x3CC);
            if (acnt <= 0) continue;
            const void* aarr = *reinterpret_cast<const void* const*>(ally_dip + 0x3C0);
            const bool ahit = eng::algo::ContainsSortedComposite12Branchless(
                aarr, static_cast<size_t>(acnt), reason, target_idx, map_tag);
            if (oob) {
                return g_orig_has_special_rel(dip, tag_ptr, reason, check_allies);
            }
            if (ahit) return 1u;
        }
    }
    return 0u;
}

uint8_t __fastcall DetourDiploHasAccessTo(const uint8_t* dip, const uint32_t* tag_ptr) {
    if (!dip) return 0u;
    if (*reinterpret_cast<const int32_t*>(dip + 0x74) <= 0) {
        return 0u;
    }
    return g_orig_has_access_to(dip, tag_ptr);
}

uint8_t __fastcall DetourDiploHasWargoalAction(const uint32_t* my_tag, const uint32_t* other_tag) {
    if (my_tag && g_fn_tag_get_country) {
        const uint8_t* ctry = g_fn_tag_get_country(my_tag);
        if (ctry) {
            const uint8_t* mgr = *reinterpret_cast<const uint8_t* const*>(ctry + g_off_ctry_access_mgr);
            if (mgr) {
                bool any_non_empty = false;
                for (int i = 0; i < 5; ++i) {
                    if (*reinterpret_cast<const int32_t*>(mgr + g_off_access_list[i] + 0x0C) > 0) {
                        any_non_empty = true;
                        break;
                    }
                }
                if (!any_non_empty) return 0u;
            }
        }
    }
    return g_orig_has_wargoal(my_tag, other_tag);
}

bool InstallOneHook(uintptr_t host_base,
                    const char* name,
                    uint32_t rva,
                    uint8_t near_len,
                    void* detour,
                    void** orig_out) noexcept {
    if (!rva || near_len < 5u) return false;
    const uintptr_t addr = host_base + rva;
    const size_t abs_len = sig_x64::AutoComputeNearLen(
        reinterpret_cast<const uint8_t*>(addr), 24, 14);
    if (!eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, orig_out)) {
        return false;
    }
    ++g_hooks_installed;
    return true;
}

}

void SetCollapseMainThreadId(uint32_t tid) noexcept {
    if (tid != 0u) {
        g_main_tid.store(tid, std::memory_order_relaxed);
    }
}

void RunWithCollapseTheatreBundle(void (*body)(void*), void* ctx) {
    if (!g_fn_begin_bundle || !g_fn_end_bundle || !CanEnterTheatreBundle()) {
        body(ctx);
        return;
    }
    g_fn_begin_bundle();
    __try {
        body(ctx);
    } __finally {
        EndBundleGuarded();
    }
}

uint64_t RunWithCollapseTheatreBundleU64(uint64_t (*body)(void*), void* ctx) {
    if (!g_fn_begin_bundle || !g_fn_end_bundle || !CanEnterTheatreBundle()) {
        return body(ctx);
    }
    g_fn_begin_bundle();
    uint64_t ret = 0u;
    __try {
        ret = body(ctx);
    } __finally {
        EndBundleGuarded();
    }
    return ret;
}

bool InitCollapseAccel(uintptr_t host_base, const CollapseAccelContext& ctx) {
    const auto& s = hoi4_sigs::g_sigs;
    g_gamestate_slot     = ctx.gamestate_slot;
    g_fn_tag_get_country = ctx.tag_get_country_fn;
    g_pre_theatre_flush  = ctx.pre_theatre_flush_fn;
    g_off_gs_tag_to_idx  = ctx.off_gs_tag_to_idx;
    if (ctx.main_thread_id != 0u) {
        g_main_tid.store(ctx.main_thread_id, std::memory_order_relaxed);
    }
    g_hooks_installed = 0u;

    if (s.rva_theatre_begin_bundle && s.rva_theatre_end_bundle &&
        s.rva_theatre_batch_refcount && s.rva_theatre_batch_refcount2) {
        g_fn_begin_bundle   = reinterpret_cast<FnVoid>(host_base + s.rva_theatre_begin_bundle);
        g_fn_end_bundle     = reinterpret_cast<FnVoid>(host_base + s.rva_theatre_end_bundle);
        g_theatre_refcount  = reinterpret_cast<const int32_t*>(host_base + s.rva_theatre_batch_refcount);
        g_theatre_refcount2 = reinterpret_cast<const int32_t*>(host_base + s.rva_theatre_batch_refcount2);

        InstallOneHook(host_base, "HOI4_EventExecImmediate",
                       s.rva_event_exec_immediate, s.near_event_exec_immediate,
                       reinterpret_cast<void*>(&DetourEventExecImmediate),
                       reinterpret_cast<void**>(&g_orig_event_exec_immediate));
        InstallOneHook(host_base, "HOI4_SelectEventOption",
                       s.rva_select_event_option, s.near_select_event_option,
                       reinterpret_cast<void*>(&DetourSelectEventOption),
                       reinterpret_cast<void**>(&g_orig_select_event_option));
    }

    if (s.rva_carea_add_province && s.near_carea_add_province >= 5 &&
        s.rva_carea_prov_register && s.rva_carea_arr_push &&
        s.rva_carea_dirty_guard && s.rva_carea_dirty_flag) {
        g_fn_carea_prov_reg = reinterpret_cast<FnCAreaProvReg>(host_base + s.rva_carea_prov_register);
        g_fn_carea_arr_push = reinterpret_cast<FnCAreaArrPush>(host_base + s.rva_carea_arr_push);
        g_carea_dirty_guard = reinterpret_cast<const uint8_t*>(host_base + s.rva_carea_dirty_guard);
        g_carea_dirty_flag  = reinterpret_cast<uint8_t*>(host_base + s.rva_carea_dirty_flag);
        InstallOneHook(host_base, "HOI4_CAreaAddProvince",
                       s.rva_carea_add_province, s.near_carea_add_province,
                       reinterpret_cast<void*>(&DetourCAreaAddProvince),
                       reinterpret_cast<void**>(&g_orig_carea_add_prov));
    }
    if (s.rva_carea_match_entries && s.near_carea_match_entries >= 5 && s.rva_carea_resolve_alt) {
        g_fn_carea_resolve_alt = reinterpret_cast<FnCAreaAlt>(host_base + s.rva_carea_resolve_alt);
        InstallOneHook(host_base, "HOI4_CAreaMatchEntries",
                       s.rva_carea_match_entries, s.near_carea_match_entries,
                       reinterpret_cast<void*>(&DetourCAreaMatchEntries),
                       reinterpret_cast<void**>(&g_orig_carea_match));
    }
    if (s.rva_carea_has_common_pair16 && s.near_carea_has_common_pair16 >= 5) {
        InstallOneHook(host_base, "HOI4_CAreaHasCommonPair16",
                       s.rva_carea_has_common_pair16, s.near_carea_has_common_pair16,
                       reinterpret_cast<void*>(&DetourCAreaHasCommonPair16),
                       reinterpret_cast<void**>(&g_orig_common_pair16));
    }

    if (s.rva_diplo_has_special_rel && s.near_diplo_has_special_rel >= 5 &&
        g_gamestate_slot && g_off_gs_tag_to_idx && g_fn_tag_get_country) {
        InstallOneHook(host_base, "HOI4_DiploHasSpecialRel",
                       s.rva_diplo_has_special_rel, s.near_diplo_has_special_rel,
                       reinterpret_cast<void*>(&DetourDiploHasSpecialRel),
                       reinterpret_cast<void**>(&g_orig_has_special_rel));
    }
    if (s.rva_diplo_has_access_to && s.near_diplo_has_access_to >= 5) {
        InstallOneHook(host_base, "HOI4_DiploHasAccessTo",
                       s.rva_diplo_has_access_to, s.near_diplo_has_access_to,
                       reinterpret_cast<void*>(&DetourDiploHasAccessTo),
                       reinterpret_cast<void**>(&g_orig_has_access_to));
    }
    if (s.rva_diplo_has_wargoal_action && s.near_diplo_has_wargoal_action >= 5 &&
        s.off_ctry_access_mgr && g_fn_tag_get_country) {
        bool offs_ok = true;
        for (int i = 0; i < 5; ++i) {
            if (s.off_access_list[i] == 0u) offs_ok = false;
            g_off_access_list[i] = s.off_access_list[i];
        }
        g_off_ctry_access_mgr = s.off_ctry_access_mgr;
        if (offs_ok) {
            InstallOneHook(host_base, "HOI4_DiploHasWargoalAction",
                           s.rva_diplo_has_wargoal_action, s.near_diplo_has_wargoal_action,
                           reinterpret_cast<void*>(&DetourDiploHasWargoalAction),
                           reinterpret_cast<void**>(&g_orig_has_wargoal));
        }
    }

    return g_hooks_installed > 0u;
}

bool RunCollapseAccelUnitTests() {
    const void* ptrs[9] = {
        reinterpret_cast<const void*>(0x1001ull),
        reinterpret_cast<const void*>(0x2002ull),
        reinterpret_cast<const void*>(0x3003ull),
        reinterpret_cast<const void*>(0x4004ull),
        reinterpret_cast<const void*>(0x3003ull),
        reinterpret_cast<const void*>(0x5005ull),
        reinterpret_cast<const void*>(0x6006ull),
        reinterpret_cast<const void*>(0x7007ull),
        reinterpret_cast<const void*>(0x8008ull),
    };
    if (eng::algo::FindPtrSse2(ptrs, 9, reinterpret_cast<const void*>(0x1001ull)) != 0) return false;
    if (eng::algo::FindPtrSse2(ptrs, 9, reinterpret_cast<const void*>(0x3003ull)) != 2) return false;
    if (eng::algo::FindPtrSse2(ptrs, 9, reinterpret_cast<const void*>(0x8008ull)) != 8) return false;
    if (eng::algo::FindPtrSse2(ptrs, 9, reinterpret_cast<const void*>(0x9999ull)) != -1) return false;
    if (eng::algo::FindPtrSse2(ptrs, 0, reinterpret_cast<const void*>(0x1001ull)) != -1) return false;
    if (eng::algo::FindPtrSse2(nullptr, 4, reinterpret_cast<const void*>(0x1001ull)) != -1) return false;

    eng::algo::PairKeyIndex idx;
    if (idx.Find(1u, 2u) != -1) return false;
    if (idx.InsertFirst(1u, 2u, 0)) return false;
    if (!idx.Reset(64u)) return false;
    if (!idx.InsertFirst(0x1111ull, 0x2222ull, 7)) return false;
    if (!idx.InsertFirst(0x1111ull, 0x2222ull, 99)) return false;
    if (!idx.InsertFirst(0x3333ull, 0ull, 12)) return false;
    if (idx.Find(0x1111ull, 0x2222ull) != 7) return false;
    if (idx.Find(0x3333ull, 0ull) != 12) return false;
    if (idx.Find(0x4444ull, 0ull) != -1) return false;
    if (!idx.Reset(64u)) return false;
    if (idx.Find(0x1111ull, 0x2222ull) != -1) return false;

    eng::algo::PairKeyIndex small_idx;
    if (!small_idx.Reset(1u)) return false;
    for (uint32_t i = 0u; i < eng::algo::PairKeyIndex::kMinCap; ++i) {
        if (!small_idx.InsertFirst(i + 1u, 0u, static_cast<int32_t>(i))) return false;
    }
    if (small_idx.InsertFirst(99999u, 0u, 999)) return false;
    if (small_idx.Find(99999u, 0u) != -1) return false;

    struct Pair16 { uint64_t a, b; };
    std::vector<Pair16> pa(32), pb(32);
    for (uint64_t i = 0; i < 32; ++i) {
        pa[static_cast<size_t>(i)] = { i + 100u, i * 3u + 1u };
        pb[static_cast<size_t>(i)] = { i + 500u, i * 5u + 2u };
    }
    if (eng::algo::HasCommonPair16Sse2(pa.data(), 5, pb.data(), 5)) return false;
    if (eng::algo::HasCommonPair16Sse2(pa.data(), 32, pb.data(), 32)) return false;
    pb[4] = pa[3];
    if (!eng::algo::HasCommonPair16Sse2(pa.data(), 5, pb.data(), 5)) return false;
    pb[4] = { 999u, 999u };
    pb[27] = pa[19];
    if (!eng::algo::HasCommonPair16Sse2(pa.data(), 32, pb.data(), 32)) return false;

    struct Entry12 { int32_t primary; uint32_t tag; int32_t val; };
    static const int32_t kMap[8] = { 0, 50, 10, 40, 20, 30, 60, 5 };
    auto map_fn = [](uint32_t t) noexcept -> int32_t { return t < 8u ? kMap[t] : 0; };
    const Entry12 tbl[5] = {
        { 9,  7u, 1 },
        { 9,  2u, 2 },
        { 9,  1u, 3 },
        { 10, 4u, 4 },
        { 11, 6u, 5 },
    };
    if (!eng::algo::ContainsSortedComposite12Branchless(tbl, 5, 9,  kMap[7], map_fn)) return false;
    if (!eng::algo::ContainsSortedComposite12Branchless(tbl, 5, 9,  kMap[1], map_fn)) return false;
    if (!eng::algo::ContainsSortedComposite12Branchless(tbl, 5, 10, kMap[4], map_fn)) return false;
    if (!eng::algo::ContainsSortedComposite12Branchless(tbl, 5, 11, kMap[6], map_fn)) return false;
    if (eng::algo::ContainsSortedComposite12Branchless(tbl, 5, 9,  kMap[4], map_fn)) return false;
    if (eng::algo::ContainsSortedComposite12Branchless(tbl, 5, 10, kMap[6], map_fn)) return false;
    if (eng::algo::ContainsSortedComposite12Branchless(tbl, 0, 9,  kMap[7], map_fn)) return false;

    static int s_depth = 0;
    static int s_flushes = 0;
    s_depth = 0;
    s_flushes = 0;
    auto begin_fn = []() { ++s_depth; };
    auto end_fn   = []() { if (--s_depth == 0) ++s_flushes; };
    {
        ckit::batch::NativeScopeGuard g1(begin_fn, end_fn);
        {
            ckit::batch::NativeScopeGuard g2(begin_fn, end_fn);
            if (s_depth != 2 || s_flushes != 0) return false;
        }
        if (s_depth != 1 || s_flushes != 0) return false;
    }
    if (s_depth != 0 || s_flushes != 1) return false;

    // Test FindPtrSse2Unrolled across sizes 0..17
    {
        const void* big_ptrs[17]{};
        for (int32_t i = 0; i < 17; ++i) {
            big_ptrs[i] = reinterpret_cast<const void*>(static_cast<uintptr_t>(0x10000ull + static_cast<uintptr_t>(i) * 0x101ull));
        }
        for (int32_t sz = 0; sz <= 17; ++sz) {
            for (int32_t k = 0; k < sz; ++k) {
                if (FindPtrSse2Unrolled(big_ptrs, sz, big_ptrs[k]) != k) return false;
            }
            if (FindPtrSse2Unrolled(big_ptrs, sz, reinterpret_cast<const void*>(0x999999ull)) != -1) return false;
        }
        if (FindPtrSse2Unrolled(ptrs, 9, reinterpret_cast<const void*>(0x3003ull)) != 2) return false;
        if (FindPtrSse2Unrolled(nullptr, 4, reinterpret_cast<const void*>(0x1001ull)) != -1) return false;
    }

    // Test CappedPairKeyIndex grow/shrink and InsertFirst semantics
    {
        CappedPairKeyIndex cidx;
        if (!cidx.Reset(512u)) return false;
        for (int32_t i = 0; i < 400; ++i) {
            if (!cidx.InsertFirst(static_cast<uint64_t>(i + 1), 0u, i)) return false;
        }
        if (cidx.Find(250u, 0u) != 249) return false;
        if (!cidx.Reset(20u)) return false;
        if (cidx.Find(250u, 0u) != -1) return false;
        if (!cidx.InsertFirst(77u, 88u, 5)) return false;
        if (!cidx.InsertFirst(77u, 88u, 99)) return false;
        if (cidx.Find(77u, 88u) != 5) return false;
    }

    // Test DetourCAreaMatchEntries inline forward swap-remove order (D2-BUG-02)
    {
        struct FakeArea {
            void* const* vtbl;
            uint8_t pad[0x68]{};
            uint64_t key70;
            int32_t id;
        };
        static_assert(offsetof(FakeArea, key70) == 0x70u);

        static int32_t s_deleted_ids[8]{};
        static int32_t s_deleted_cnt = 0;
        s_deleted_cnt = 0;
        static auto fake_dtor = +[](void* raw, int32_t) noexcept {
            auto* a = reinterpret_cast<FakeArea*>(raw);
            if (s_deleted_cnt < 8) s_deleted_ids[s_deleted_cnt++] = a->id;
        };
        static void* const kFakeVtbl[1] = { reinterpret_cast<void*>(fake_dtor) };

        FakeArea a[5]{};
        // A0(k=100), A1(k=100 collides), A2(k=200), A3(k=300), A4(k=200 collides with A2)
        // Inline forward swap-remove:
        // i=0: A0 claims slot for k=100
        // i=1: A1 collides -> swap A4 into slot 1, delete A1 -> [A0, A4, A2, A3]
        // i=1: A4 claims slot for k=200!
        // i=2: A2 collides with A4 -> swap A3 into slot 2, delete A2 -> [A0, A4, A3]
        // i=2: A3 claims slot for k=300!
        const uint64_t keys[5] = { 100u, 100u, 200u, 300u, 200u };
        uint8_t* area_ptrs[5]{};
        for (int i = 0; i < 5; ++i) {
            a[i].vtbl  = kFakeVtbl;
            a[i].key70 = keys[i];
            a[i].id    = i;
            area_ptrs[i] = reinterpret_cast<uint8_t*>(&a[i]);
        }

        alignas(8) uint8_t existing_hdr[0x18]{};
        *reinterpret_cast<uint8_t***>(existing_hdr) = area_ptrs;
        *reinterpret_cast<int32_t*>(existing_hdr + 0x0C) = 5;

        std::vector<uint8_t> entries(16u * 0xC0u, 0u);
        for (int j = 0; j < 16; ++j) {
            uint64_t k0 = (j == 0) ? 100u : (j == 1) ? 200u : (j == 2) ? 300u : static_cast<uint64_t>(1000 + j);
            std::memcpy(entries.data() + static_cast<size_t>(j) * 0xC0u, &k0, 8u);
        }
        alignas(8) uint8_t new_hdr[0x18]{};
        *reinterpret_cast<uint8_t**>(new_hdr) = entries.data();
        *reinterpret_cast<int32_t*>(new_hdr + 0x0C) = 16;

        const auto saved_alt = g_fn_carea_resolve_alt;
        g_fn_carea_resolve_alt = +[](void*, void*) noexcept -> void* { return nullptr; };
        DetourCAreaMatchEntries(existing_hdr, nullptr, new_hdr);
        g_fn_carea_resolve_alt = saved_alt;

        const int32_t rem_sz = *reinterpret_cast<const int32_t*>(existing_hdr + 0x0C);
        const uint8_t* slot1_area = *reinterpret_cast<uint8_t* const*>(entries.data() + 1u * 0xC0u + 0x10u);
        if (rem_sz != 3 ||
            area_ptrs[0] != reinterpret_cast<uint8_t*>(&a[0]) ||
            area_ptrs[1] != reinterpret_cast<uint8_t*>(&a[4]) ||
            area_ptrs[2] != reinterpret_cast<uint8_t*>(&a[3]) ||
            slot1_area != reinterpret_cast<uint8_t*>(&a[4]) ||
            s_deleted_cnt != 2 || s_deleted_ids[0] != 1 || s_deleted_ids[1] != 2) {
            return false;
        }
    }

    // Test EndBundleGuarded re-entrancy & underflow guards (D2-BUG-04)
    {
        const auto saved_end = g_fn_end_bundle;
        const auto saved_pre = g_pre_theatre_flush;
        const auto saved_rc1 = g_theatre_refcount;
        const auto saved_rc2 = g_theatre_refcount2;
        const auto saved_gs  = g_gamestate_slot;

        static int32_t s_rc1 = 0, s_rc2 = 0;
        static int32_t s_end_calls = 0;
        static bool s_reentry_blocked = false;
        static const uint8_t s_dummy_gs_byte = 1u;
        static const uint8_t* s_dummy_gs_ptr = &s_dummy_gs_byte;

        g_gamestate_slot    = &s_dummy_gs_ptr;
        g_theatre_refcount  = &s_rc1;
        g_theatre_refcount2 = &s_rc2;
        g_fn_end_bundle     = +[]() { --s_rc1; --s_rc2; ++s_end_calls; };
        g_pre_theatre_flush = +[]() { s_reentry_blocked = t_in_end_bundle; };

        // Case 1: refcounts == 0 -> must NOT underflow or call g_fn_end_bundle
        s_rc1 = 0; s_rc2 = 0; s_end_calls = 0; s_reentry_blocked = false;
        EndBundleGuarded();
        bool ok = (s_rc1 == 0 && s_rc2 == 0 && s_end_calls == 0);

        // Case 2: refcounts == 1 -> pre-flush runs with t_in_end_bundle == true, then end_bundle once
        s_rc1 = 1; s_rc2 = 1; s_end_calls = 0; s_reentry_blocked = false;
        EndBundleGuarded();
        ok = ok && (s_rc1 == 0 && s_rc2 == 0 && s_end_calls == 1 && s_reentry_blocked && !t_in_end_bundle);

        g_fn_end_bundle     = saved_end;
        g_pre_theatre_flush = saved_pre;
        g_theatre_refcount  = saved_rc1;
        g_theatre_refcount2 = saved_rc2;
        g_gamestate_slot    = saved_gs;
        if (!ok) return false;
    }

    return true;
}

}
