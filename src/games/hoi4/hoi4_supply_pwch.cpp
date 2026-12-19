#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <emmintrin.h>
#include <intrin.h>

#include "hoi4_supply_pwch.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "supply_witness.h"
#include "mimalloc.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <vector>

namespace hoi4_accel {

namespace {

constexpr uint32_t kMaxCountries        = 2048u;
constexpr uint32_t kMaxProvinces        = 65536u;
constexpr int32_t  kMaxDijkProvs        = 65530;
constexpr uint32_t kMaxNavalRegions     = 8192u;
constexpr uint32_t kSparseTableSize     = 4096u;
constexpr uint32_t kSparseWays          = 4u;
constexpr uint32_t kSparseNumSets       = kSparseTableSize / kSparseWays;
constexpr uint32_t kSparseSetMask       = kSparseNumSets - 1u;
constexpr uint32_t kMaxAllyTagIdx       = 4096u;
constexpr int64_t  kMemoSentinel        = -100000LL;
constexpr uint32_t kTlsMemoDefaultCap   = 32768u;
constexpr uint32_t kTlsMemoMaxCap       = 65536u;

const uint8_t* const* g_gamestate_slot        = nullptr;
uint32_t              g_off_gs_tag_to_idx     = 0u;
const void*           g_pdx_new_del_alloc     = nullptr;
const void*           g_small_alloc_vtbl      = nullptr;

const uint8_t* const* g_dijk_sea_dist_ptr     = nullptr;
const int64_t*        g_dijk_hub_cost_a       = nullptr;
const int64_t*        g_dijk_hub_cost_b       = nullptr;
const int64_t*        g_dijk_naval_mul        = nullptr;
const int64_t*        g_dijk_naval_add        = nullptr;
const int64_t*        g_dijk_naval_min        = nullptr;

SupplyPwchContext::FnDijkCalcHubCost g_fn_calc_hub_cost   = nullptr;
SupplyPwchContext::FnArr4PushBack    g_fn_arr4_push       = nullptr;
SupplyPwchContext::FnArr4Resize      g_fn_arr4_resize     = nullptr;
SupplyPwchContext::FnRH24TryEmplace  g_fn_rh24_emplace    = nullptr;
SupplyPwchContext::FnRH12TryEmplace  g_fn_rh12_emplace    = nullptr;
SupplyPwchContext::FnGaussMulLeaf    g_fn_gauss_mul_leaf  = nullptr;
SupplyPwchContext::FnSparseLookup    g_fn_sparse_lookup   = nullptr;
SupplyPwchContext::FnScoreEmplace16  g_fn_score_emplace16 = nullptr;
bool                                 g_sparse_lookup_hooked          = false;
bool                                 g_supply_prov_range_dtor_hooked = false;
bool                                 g_update_supply_hooked          = false;
bool                                 g_rebuild_rail_hooked           = false;

using FnUpdateSupply        = void(__fastcall*)(uint8_t* supply_sys, uint8_t bIncremental);
using FnRebuildHubRail      = void(__fastcall*)(int32_t prov_u, uint8_t* inner_map);
using FnSupplyNonLocalRoute = void(__fastcall*)(uint8_t* ctry_supply, uint8_t* supply_sys,
                                                uint8_t* ctry_ctx, void* all_ctry_supplies);
using FnSupplyHubProvDist   = void(__fastcall*)(uint8_t* self, uint8_t* hub,
                                                const uint8_t* item, const uint8_t* hub_cache,
                                                const uint8_t* arg5_ctx);
using FnSupplyHubAllyMotor  = void(__fastcall*)(uint8_t* ctry_supply, const uint8_t* ctry_ctx);

FnUpdateSupply        g_orig_update_supply        = nullptr;
FnRebuildHubRail      g_orig_rebuild_hub_rail     = nullptr;
FnSupplyNonLocalRoute g_orig_supply_nonlocal      = nullptr;
FnSupplyHubProvDist   g_orig_supply_hub_prov_dist = nullptr;
FnSupplyHubAllyMotor  g_orig_supply_hub_ally_mot  = nullptr;

alignas(64) std::atomic<uint64_t> g_session_epoch{1u};
std::atomic<uint64_t>             g_supply_full_reset_epoch{1u};
std::atomic<uint64_t>             g_supply_tick_epoch{1u};
std::atomic<uint64_t>             g_global_rail_epoch{1u};
std::atomic<uint64_t>             g_rail_presence_epoch{1u};

alignas(64) std::atomic<uint32_t> g_hooks_installed{0u};
std::atomic<uint32_t>             g_hooks_failed{0u};

alignas(64) std::atomic<uint64_t> g_stat_dijk_hits{0u};
alignas(64) std::atomic<uint64_t> g_stat_dijk_misses{0u};
alignas(64) std::atomic<uint64_t> g_stat_dijk_replays{0u};
alignas(64) std::atomic<uint64_t> g_stat_rail_skips{0u};
alignas(64) std::atomic<uint64_t> g_stat_rail_changes{0u};
alignas(64) std::atomic<uint64_t> g_stat_full_resets{0u};
alignas(64) std::atomic<uint64_t> g_stat_naval_skips{0u};
alignas(64) std::atomic<uint64_t> g_stat_naval_misses{0u};
alignas(64) std::atomic<uint64_t> g_stat_memo_hits{0u};
alignas(64) std::atomic<uint64_t> g_stat_memo_misses{0u};
alignas(64) std::atomic<uint64_t> g_stat_memo_fallbacks{0u};
alignas(64) std::atomic<uint64_t> g_stat_hub_hoist_hits{0u};
alignas(64) std::atomic<uint64_t> g_stat_hub_hoist_misses{0u};
alignas(64) std::atomic<uint64_t> g_stat_ally_motor_calls{0u};
alignas(64) std::atomic<uint64_t> g_stat_ally_motor_prereserves{0u};
alignas(64) std::atomic<uint64_t> g_stat_sparse_retain_resets{0u};
alignas(64) std::atomic<uint64_t> g_stat_sparse_retain_reuses{0u};
alignas(64) std::atomic<uint64_t> g_stat_sparse_retain_trimmed{0u};
alignas(64) std::atomic<uint64_t> g_stat_sparse_neg_hits{0u};

template <uint32_t BatchSize = 64u>
__forceinline void IncBatched(std::atomic<uint64_t>& global_cnt, uint32_t& tls_cnt) noexcept {
    const uint32_t n = ++tls_cnt;
    if (n == 1u) {
        global_cnt.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= BatchSize + 1u) {
        global_cnt.fetch_add(BatchSize, std::memory_order_relaxed);
        tls_cnt = 1u;
    }
}

__forceinline void IncSparseNegHitBatched() noexcept {
    thread_local uint32_t t_cnt = 0u;
    IncBatched<64u>(g_stat_sparse_neg_hits, t_cnt);
}

__forceinline void IncDijkMissBatched() noexcept {
    thread_local uint32_t t_cnt = 0u;
    IncBatched<64u>(g_stat_dijk_misses, t_cnt);
}

__forceinline uint32_t SupplyMurmur32(uint32_t x) noexcept {
    x = (x ^ (x >> 16)) * 0x45D9F3Bu;
    x = (x ^ (x >> 16)) * 0x45D9F3Bu;
    return x ^ (x >> 16);
}

__forceinline uint64_t HashMix64(uint64_t h, uint64_t v) noexcept {
    v ^= v >> 30;
    v *= 0xBF58476D1CE4E5B9ULL;
    v ^= v >> 27;
    v *= 0x94D049BB133111EBULL;
    v ^= v >> 31;
    h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
    return h;
}

__forceinline uint64_t PackSignedPair64(int32_t a, int32_t b) noexcept {
    const uint64_t ua = static_cast<uint64_t>(static_cast<uint32_t>(a) ^ 0x80000000u);
    const uint64_t ub = static_cast<uint64_t>(static_cast<uint32_t>(b) ^ 0x80000000u);
    return (ua << 32) | ub;
}

struct PairI32 {
    int32_t first;
    int32_t second;
};
static_assert(sizeof(PairI32) == 8);

struct PairMotor8 {
    uint32_t key;
    uint8_t  val;
    uint8_t  pad[3];
};
static_assert(sizeof(PairMotor8) == 8);

struct SupplyScoreItem16 {
    uint16_t w0;
    uint16_t w2;
    uint32_t pad4;
    int64_t  v8;
};
static_assert(sizeof(SupplyScoreItem16) == 16);

struct TryEmplaceResult {
    uint8_t* bucket;
    uint8_t  inserted;
    uint8_t  pad[7];
};

using FnPdxAlloc      = void*(__fastcall*)(void* alloc, size_t bytes, size_t align);
using FnPdxAllocFree  = void(__fastcall*)(void* alloc, void* ptr);

__forceinline void FastPdxAllocFree(void* alloc, void* ptr) noexcept {
    if (!ptr || !alloc) return;
    if (alloc == g_pdx_new_del_alloc) {
        if (mi_is_in_heap_region(ptr)) {
            mi_free(ptr);
            return;
        }
    } else if (g_small_alloc_vtbl &&
               *reinterpret_cast<const void* const*>(alloc) == g_small_alloc_vtbl) {
        if (ptr == reinterpret_cast<uint8_t*>(alloc) + 8) {
            return;
        }
        if (*reinterpret_cast<const void* const*>(
                reinterpret_cast<const uint8_t*>(alloc) + 0x88) == g_pdx_new_del_alloc &&
            mi_is_in_heap_region(ptr)) {
            mi_free(ptr);
            return;
        }
    }
    const auto vfree = (*reinterpret_cast<const FnPdxAllocFree* const*>(alloc))[2];
    vfree(alloc, ptr);
}

__forceinline uint32_t ResolveCountryIdxInternal(const uint8_t* ctry_ctx) noexcept {
    if (!ctry_ctx || !g_gamestate_slot) return UINT32_MAX;
    const uint8_t* const gs = *g_gamestate_slot;
    if (!gs || g_off_gs_tag_to_idx == 0u) return UINT32_MAX;
    const uint8_t* const ctry = *reinterpret_cast<const uint8_t* const*>(ctry_ctx + 0x78);
    if (!ctry) return UINT32_MAX;
    const uint32_t raw_tag = *reinterpret_cast<const uint32_t*>(ctry + 0x08);
    if (raw_tag == 0u) return 0u;
    const auto* const tag_to_idx = *reinterpret_cast<const uint32_t* const*>(gs + g_off_gs_tag_to_idx);
    if (!tag_to_idx) return UINT32_MAX;
    return tag_to_idx[raw_tag];
}

__forceinline int64_t InlineCalcHubCost(const uint8_t* r12_sys, uint64_t pair_u64) noexcept {
    const uint8_t* const buckets = *reinterpret_cast<const uint8_t* const*>(r12_sys + 0x90);
    if (!buckets) return 0LL;
    const int32_t  mask    = *reinterpret_cast<const int32_t*>(r12_sys + 0x9C);
    if (mask < 0) return 0LL;
    const uint8_t  max_psl = r12_sys[0xA0];
    const uint32_t lo      = static_cast<uint32_t>(pair_u64 & 0xFFFFFFFFULL);
    const uint32_t hi      = static_cast<uint32_t>(pair_u64 >> 32);
    const int32_t  h       = static_cast<int32_t>(lo * 13u + hi);
    const int64_t  idx     = static_cast<int64_t>(h) & static_cast<int64_t>(mask);

    const uint8_t* b = buckets + idx * 0x18;
    uint8_t psl = 1u;
    if (b[4] != 0xFFu && b[4] >= psl) {
        do {
            if (*reinterpret_cast<const uint32_t*>(b + 0x08) == lo &&
                *reinterpret_cast<const uint32_t*>(b + 0x0C) == hi) {
                const int64_t end_idx = static_cast<int64_t>(mask) + 1LL + static_cast<int64_t>(max_psl);
                const uint8_t* const end_b = buckets + end_idx * 0x18;
                if (b == end_b) return 0LL;
                return *reinterpret_cast<const int64_t*>(b + 0x10);
            }
            b += 0x18;
            ++psl;
        } while (b[4] != 0xFFu && psl <= b[4]);
    }
    return 0LL;
}

__forceinline bool OuterRailGraphContains(const uint8_t* r8_graph, int32_t prov_u) noexcept {
    const uint8_t* const g_buckets = *reinterpret_cast<const uint8_t* const*>(r8_graph + 0xF0);
    if (!g_buckets) return false;
    const int32_t g_mask    = *reinterpret_cast<const int32_t*>(r8_graph + 0xFC);
    if (g_mask < 0) return false;
    const uint8_t g_max_psl = r8_graph[0x100];
    const uint8_t* const g_end = g_buckets +
        (static_cast<int64_t>(g_mask) + 1LL + static_cast<int64_t>(g_max_psl)) * 0x30LL;

    const uint32_t h_u  = SupplyMurmur32(static_cast<uint32_t>(prov_u));
    const int64_t g_idx = static_cast<int64_t>(g_mask) & static_cast<int64_t>(static_cast<int32_t>(h_u));
    const uint8_t* gb   = g_buckets + g_idx * 0x30LL;
    uint8_t psl = 1u;
    if (gb[4] != 0xFFu && gb[4] >= psl) {
        do {
            if (*reinterpret_cast<const int32_t*>(gb + 8) == prov_u) {
                return gb != g_end;
            }
            gb += 0x30;
            ++psl;
        } while (gb[4] != 0xFFu && psl <= gb[4]);
    }
    return false;
}

struct RailBucketDigest {
    uint64_t h1      = 0u;
    uint64_t h2      = 0u;
    uint32_t occ_cnt = 0u;
};

struct alignas(64) RailBucketTrack {
    uint64_t              h1         = 0u;
    uint64_t              h2         = 0u;
    uint32_t              occ_cnt    = 0u;
    uint32_t              pad        = 0u;
    uint64_t              full_epoch = 0u;
    std::atomic<uint64_t> ver{0u};
};

RailBucketTrack g_rail_tracks[kMaxProvinces]{};

RailBucketDigest HashInnerRailMap(const uint8_t* inner_map) noexcept {
    RailBucketDigest out{};
    if (!inner_map) return out;
    const uint8_t* const ibase = *reinterpret_cast<const uint8_t* const*>(inner_map + 0x08);
    const int32_t        isize = *reinterpret_cast<const int32_t*>(inner_map + 0x10);
    if (!ibase || isize <= 0) return out;
    const int32_t imask = *reinterpret_cast<const int32_t*>(inner_map + 0x14);
    const uint8_t imaxp = inner_map[0x18];
    if (imask < 0) return out;

    const int64_t total_slots = static_cast<int64_t>(imask) + 1LL + static_cast<int64_t>(imaxp);
    const uint8_t* const iend = ibase + total_slots * 0xA0LL;

    uint64_t h1 = 0x243F6A8885A308D3ULL;
    uint64_t h2 = 0x13198A2E03707344ULL;
    uint32_t occ = 0u;
    const uint32_t target_occ = static_cast<uint32_t>(isize);

    for (const uint8_t* edge = ibase; edge < iend; edge += 0xA0) {
        _mm_prefetch(reinterpret_cast<const char*>(edge + 0x140), _MM_HINT_T0);
        _mm_prefetch(reinterpret_cast<const char*>(edge + 0x1C0), _MM_HINT_T0);
        if (edge[4] == 0u) continue;
        ++occ;
        const uint16_t v       = *reinterpret_cast<const uint16_t*>(edge + 0x92);
        const int64_t  cap     = *reinterpret_cast<const int64_t*>(edge + 0x80);
        const uint8_t  hops    = edge[0x1C];
        const uint8_t  fl96    = static_cast<uint8_t>(edge[0x96] & 0x1Fu);
        const uint8_t  fl98    = (edge[0x98] != 0u) ? 1u : 0u;
        const uint8_t  fl99    = (edge[0x99] != 0u) ? 1u : 0u;
        const int32_t  req_cnt = *reinterpret_cast<const int32_t*>(edge + 0x54);

        const uint64_t meta = static_cast<uint64_t>(v) |
                              (static_cast<uint64_t>(hops) << 16) |
                              (static_cast<uint64_t>(fl96) << 24) |
                              (static_cast<uint64_t>(fl98) << 30) |
                              (static_cast<uint64_t>(fl99) << 31) |
                              (static_cast<uint64_t>(static_cast<uint32_t>(req_cnt)) << 32);
        h1 = HashMix64(h1, meta);
        h1 = HashMix64(h1, static_cast<uint64_t>(cap));
        h2 = HashMix64(h2, static_cast<uint64_t>(cap) ^ (meta * 0x9E3779B97F4A7C15ULL));

        if (req_cnt > 0) {
            const int32_t* const reqs = *reinterpret_cast<const int32_t* const*>(edge + 0x48);
            if (reqs) {
                int32_t k = 0;
                for (; k + 1 < req_cnt; k += 2) {
                    const uint64_t rp = static_cast<uint64_t>(static_cast<uint32_t>(reqs[k])) |
                                        (static_cast<uint64_t>(static_cast<uint32_t>(reqs[k + 1])) << 32);
                    h1 = HashMix64(h1, rp);
                    h2 = HashMix64(h2, rp ^ static_cast<uint64_t>(k));
                }
                if (k < req_cnt) {
                    const uint64_t rp = static_cast<uint64_t>(static_cast<uint32_t>(reqs[k]));
                    h1 = HashMix64(h1, rp);
                    h2 = HashMix64(h2, rp ^ static_cast<uint64_t>(k));
                }
            }
        }
        if (occ == target_occ) break;
    }

    out.h1      = h1;
    out.h2      = h2;
    out.occ_cnt = occ;
    return out;
}

void RecordRebuiltHubRailDigest(int32_t prov_u, const uint8_t* inner_map) noexcept {
    if (static_cast<uint32_t>(prov_u) >= kMaxProvinces) {
        g_global_rail_epoch.fetch_add(1u, std::memory_order_release);
        g_rail_presence_epoch.fetch_add(1u, std::memory_order_release);
        g_stat_rail_changes.fetch_add(1u, std::memory_order_relaxed);
        return;
    }

    const uint64_t cur_full = g_supply_full_reset_epoch.load(std::memory_order_acquire);
    const RailBucketDigest after = HashInnerRailMap(inner_map);
    RailBucketTrack& tr = g_rail_tracks[static_cast<uint32_t>(prov_u)];

    if (tr.full_epoch == cur_full &&
        tr.occ_cnt == after.occ_cnt &&
        tr.h1 == after.h1 &&
        tr.h2 == after.h2) {
        thread_local uint32_t t_rail_skips = 0u;
        IncBatched<64u>(g_stat_rail_skips, t_rail_skips);
        return;
    }

    const bool presence_changed = (tr.full_epoch != cur_full) || ((tr.occ_cnt == 0u) != (after.occ_cnt == 0u));
    tr.h1         = after.h1;
    tr.h2         = after.h2;
    tr.occ_cnt    = after.occ_cnt;
    tr.full_epoch = cur_full;
    tr.ver.fetch_add(1u, std::memory_order_release);
    g_global_rail_epoch.fetch_add(1u, std::memory_order_release);
    if (presence_changed) {
        g_rail_presence_epoch.fetch_add(1u, std::memory_order_release);
    }
    g_stat_rail_changes.fetch_add(1u, std::memory_order_relaxed);
}

void __fastcall DetourUpdateSupply(uint8_t* supply_sys, uint8_t bIncremental) noexcept {
    g_supply_tick_epoch.fetch_add(1u, std::memory_order_acq_rel);
    if (bIncremental == 0u) {
        g_supply_full_reset_epoch.fetch_add(1u, std::memory_order_acq_rel);
        g_global_rail_epoch.fetch_add(1u, std::memory_order_acq_rel);
        g_rail_presence_epoch.fetch_add(1u, std::memory_order_acq_rel);
        g_stat_full_resets.fetch_add(1u, std::memory_order_relaxed);
    }
    g_orig_update_supply(supply_sys, bIncremental);
}

void __fastcall DetourRebuildHubRailGraph(int32_t prov_u, uint8_t* inner_map) noexcept {
    g_orig_rebuild_hub_rail(prov_u, inner_map);
    RecordRebuiltHubRailDigest(prov_u, inner_map);
}

struct DijkHubInputRec {
    int32_t  hub_idx;
    int32_t  prov_id;
    int32_t  hub_type;
    uint8_t  is_local;
    uint8_t  pad[3];
    int64_t  base10;
    int64_t  old48;
    int64_t  naval_cap_in;
};

struct DijkHubOutputRec {
    int32_t  hub_idx;
    int32_t  prov_id;
    int32_t  hub_type;
    int32_t  f90;
    int32_t  f94;
    int32_t  pad;
    int64_t  f18;
    int64_t  f20;
    int64_t  f38;
    int64_t  f40;
    int64_t  f48;
    int64_t  f78;
    int64_t  f88;
    int64_t  f98;
};

struct DijkNavalHubInputRec {
    int32_t hub_idx;
    int32_t prov_id;
    int64_t naval_cap_in;
    int64_t old48;
};

struct DijkNavalPortStateRec {
    uint16_t prov_id;
    int16_t  z230;
    int16_t  z248;
    uint16_t reg260;
};

struct DijkRailWitnessRec {
    uint16_t prov_u;
    uint16_t pad[3];
    uint64_t ver;
};

struct DijkRh24SlotRec {
    uint32_t slot_idx;
    uint32_t hash;
    uint8_t  psl;
    uint8_t  pad[3];
    int32_t  key;
    int64_t  val;
};

struct DijkRh12SlotRec {
    uint32_t slot_idx;
    uint8_t  psl;
    uint8_t  pad[3];
    int32_t  key;
    int32_t  val;
};

struct alignas(64) CountryDijkPwc {
    std::atomic<uint8_t> busy{0u};
    bool                 valid                 = false;
    bool                 is_mode2              = false;
    bool                 any_settled_naval_hub = false;
    bool                 used_naval_csr        = false;
    bool                 rh24_direct_ok        = false;
    bool                 rh12_direct_ok        = false;
    bool                 all_hub_costs_zero    = false;

    uint64_t             session_epoch         = 0u;
    uint64_t             full_reset_epoch      = 0u;
    uint64_t             saved_global_rail_ep  = 0u;
    uint64_t             saved_presence_ep     = 0u;
    const uint8_t*       r8_graph              = nullptr;
    int32_t              outer_graph_size      = 0;
    int32_t              num_provs             = 0;
    uint8_t              start_node[32]{};

    const uint8_t*       sea_obj               = nullptr;
    int64_t              hub_cost_a            = 0;
    int64_t              hub_cost_b            = 0;
    int64_t              naval_mul             = 0;
    int64_t              naval_add             = 0;
    int64_t              naval_min             = 0;

    std::vector<int32_t>               sys_arr160;
    std::vector<PairI32>               hub_map;
    std::vector<DijkHubInputRec>       hub_inputs;
    std::vector<PairI32>               nav_list1;
    std::vector<int32_t>               nav_list2;
    std::vector<DijkNavalHubInputRec>  naval_hub_inputs;
    std::vector<DijkNavalPortStateRec> naval_port_states;

    std::vector<DijkRailWitnessRec>    witness_rail_present;
    std::vector<uint16_t>              witness_rail_absent;
    std::vector<uint16_t>              witness_req_zero;
    std::vector<uint16_t>              witness_req_nonzero;

    int32_t                            settled_count = 0;
    int32_t                            rh24_mask     = 0;
    int32_t                            rh24_size     = 0;
    uint8_t                            rh24_max_psl  = 0u;
    int32_t                            rh12_mask     = 0;
    int32_t                            rh12_size     = 0;
    uint8_t                            rh12_max_psl  = 0u;

    std::vector<int32_t>               arr148_hits;
    std::vector<DijkHubOutputRec>      hub_outputs;
    std::vector<DijkRh24SlotRec>       rh24_slots;
    std::vector<DijkRh12SlotRec>       rh12_slots;
};

std::atomic<CountryDijkPwc*> g_dijk_pwc[kMaxCountries][2]{};

CountryDijkPwc* GetOrCreateDijkPwc(uint32_t cidx, bool is_mode2) noexcept {
    if (cidx >= kMaxCountries) return nullptr;
    const uint32_t m = is_mode2 ? 1u : 0u;
    CountryDijkPwc* cur = g_dijk_pwc[cidx][m].load(std::memory_order_acquire);
    if (cur) return cur;
    CountryDijkPwc* fresh = nullptr;
    try {
        fresh = new CountryDijkPwc();
    } catch (...) {
        return nullptr;
    }
    CountryDijkPwc* expected = nullptr;
    if (!g_dijk_pwc[cidx][m].compare_exchange_strong(
            expected, fresh, std::memory_order_acq_rel, std::memory_order_acquire)) {
        delete fresh;
        return expected;
    }
    return fresh;
}

struct BusyGuard {
    std::atomic<uint8_t>* flag = nullptr;
    bool acquired = false;
    explicit BusyGuard(std::atomic<uint8_t>& f) noexcept : flag(&f) {
        acquired = (flag->exchange(1u, std::memory_order_acquire) == 0u);
    }
    ~BusyGuard() noexcept {
        if (acquired && flag) {
            flag->store(0u, std::memory_order_release);
        }
    }
    BusyGuard(const BusyGuard&) = delete;
    BusyGuard& operator=(const BusyGuard&) = delete;
};

struct TlsDijkCaptureBuf {
    uint32_t                           cidx                  = UINT32_MAX;
    bool                               is_mode2              = false;
    bool                               any_settled_naval_hub = false;
    bool                               used_naval_csr        = false;
    uint64_t                           session_epoch         = 0u;
    uint64_t                           full_reset_epoch      = 0u;
    uint64_t                           saved_global_rail_ep  = 0u;
    uint64_t                           saved_presence_ep     = 0u;
    const uint8_t*                     r8_graph              = nullptr;
    int32_t                            outer_graph_size      = 0;
    int32_t                            num_provs             = 0;
    uint8_t                            start_node[32]{};
    const uint8_t*                     sea_obj               = nullptr;
    int64_t                            hub_cost_a            = 0;
    int64_t                            hub_cost_b            = 0;
    int64_t                            naval_mul             = 0;
    int64_t                            naval_add             = 0;
    int64_t                            naval_min             = 0;

    const uint8_t*                     hubs_base             = nullptr;
    int32_t                            total_hubs            = 0;

    std::vector<int32_t>               sys_arr160;
    std::vector<PairI32>               hub_map;
    std::vector<DijkHubInputRec>       hub_inputs;
    std::vector<int32_t>               settled_local_hubs;
    std::vector<int32_t>               arr148_hits;
    std::vector<DijkRailWitnessRec>    witness_rail_present;
    std::vector<uint16_t>              witness_rail_absent;
    std::vector<uint16_t>              witness_req_zero;
    std::vector<uint16_t>              witness_req_nonzero;
    std::vector<uint16_t>              settled_naval_provs;

    std::vector<PairI32>               nav_list1;
    std::vector<int32_t>               nav_list2;
    std::vector<DijkNavalHubInputRec>  pre_naval_hub_inputs;

    eng::algo::FlatGenMemo<uint8_t>    dedup_zero;
    eng::algo::FlatGenMemo<uint8_t>    dedup_nonzero;
    eng::algo::FlatGenMemo<uint8_t>    dedup_port;
    eng::algo::FlatGenMemo<uint8_t>    dedup_nhub;
    eng::algo::FlatGenMemo<uint8_t>    dedup_hub;
};

thread_local TlsDijkCaptureBuf t_dijk_cap;

__forceinline int64_t EvalHubCostExact(const uint8_t* r12_sys, uint64_t pair_u64) noexcept {
    if (g_fn_calc_hub_cost && *reinterpret_cast<const uint8_t* const*>(r12_sys + 0x90) == nullptr) {
        int64_t buf = 0;
        return *g_fn_calc_hub_cost(r12_sys, &buf, pair_u64);
    }
    return InlineCalcHubCost(r12_sys, pair_u64);
}

struct alignas(64) CountryNavalCache {
    std::atomic<uint8_t> busy{0u};
    bool                 valid            = false;
    uint8_t              avoid_elem_bytes = 0u;
    uint64_t             session_epoch    = 0u;
    uint64_t             full_reset_epoch = 0u;
    const void*          pz_ptr           = nullptr;
    int32_t              pz_cnt           = 0;
    const void*          pa_ptr           = nullptr;
    int32_t              pa_cnt           = 0;
    uint32_t             num_regions      = 0u;
    std::vector<uint8_t> last_zone_bytes;
    std::vector<uint8_t> last_avoid_bytes;
    std::vector<int32_t> last_port_provs;
};

std::atomic<CountryNavalCache*> g_naval_cache[kMaxCountries]{};

CountryNavalCache* GetOrCreateNavalCache(uint32_t cidx) noexcept {
    if (cidx >= kMaxCountries) return nullptr;
    CountryNavalCache* cur = g_naval_cache[cidx].load(std::memory_order_acquire);
    if (cur) return cur;
    CountryNavalCache* fresh = nullptr;
    try {
        fresh = new CountryNavalCache();
    } catch (...) {
        return nullptr;
    }
    CountryNavalCache* expected = nullptr;
    if (!g_naval_cache[cidx].compare_exchange_strong(
            expected, fresh, std::memory_order_acq_rel, std::memory_order_acquire)) {
        delete fresh;
        return expected;
    }
    return fresh;
}

bool TrySkipNavalSupplyScatterImpl(void* work_raw,
                                   const void* region_zone,
                                   size_t zone_elem_bytes,
                                   const void* region_avoid,
                                   size_t avoid_elem_bytes,
                                   uint32_t num_regions,
                                   uint32_t cidx) noexcept {
    if (!g_update_supply_hooked || !work_raw || !region_zone || !region_avoid ||
        num_regions == 0u || num_regions > kMaxNavalRegions ||
        cidx >= kMaxCountries) {
        return false;
    }

    auto* const work = reinterpret_cast<uint8_t*>(work_raw);
    int16_t* const pz_ptr = *reinterpret_cast<int16_t* const*>(work + 0x230);
    const int32_t  pz_cnt = *reinterpret_cast<const int32_t*>(work + 0x23C);
    int16_t* const pa_ptr = *reinterpret_cast<int16_t* const*>(work + 0x248);
    const int32_t  pa_cnt = *reinterpret_cast<const int32_t*>(work + 0x254);
    if (!pz_ptr || pz_cnt <= 0 || !pa_ptr || pa_cnt <= 0) {
        return false;
    }

    CountryNavalCache* const c = GetOrCreateNavalCache(cidx);
    if (!c) return false;
    BusyGuard guard(c->busy);
    if (!guard.acquired) return false;

    const uint64_t cur_sess = g_session_epoch.load(std::memory_order_acquire);
    const uint64_t cur_full = g_supply_full_reset_epoch.load(std::memory_order_acquire);
    const size_t   z_bytes  = static_cast<size_t>(num_regions) * zone_elem_bytes;
    const size_t   a_bytes  = static_cast<size_t>(num_regions) * avoid_elem_bytes;

    const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(work + 0xB8);
    const int32_t        node_cnt   = *reinterpret_cast<const int32_t*>(work + 0xC4);
    if (node_cnt < 0 || node_cnt > 16384) {
        c->valid = false;
        g_stat_naval_misses.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    if (c->valid &&
        c->avoid_elem_bytes == static_cast<uint8_t>(avoid_elem_bytes) &&
        c->session_epoch == cur_sess &&
        c->full_reset_epoch == cur_full &&
        c->pz_ptr == pz_ptr && c->pz_cnt == pz_cnt &&
        c->pa_ptr == pa_ptr && c->pa_cnt == pa_cnt &&
        c->num_regions == num_regions &&
        c->last_zone_bytes.size() == z_bytes &&
        c->last_avoid_bytes.size() == a_bytes &&
        std::memcmp(c->last_zone_bytes.data(), region_zone, z_bytes) == 0 &&
        std::memcmp(c->last_avoid_bytes.data(), region_avoid, a_bytes) == 0) {
        for (int32_t old_np : c->last_port_provs) {
            if (old_np >= 0) {
                if (old_np < pz_cnt) pz_ptr[old_np] = static_cast<int16_t>(-1);
                if (old_np < pa_cnt) pa_ptr[old_np] = static_cast<int16_t>(-1);
            }
        }
        try {
            c->last_port_provs.clear();
            if (nodes_base && node_cnt > 0) {
                const uint8_t* cur = nodes_base;
                const uint8_t* const end = cur + static_cast<int64_t>(node_cnt) * 0xE8LL;
                for (; cur != end; cur += 0xE8) {
                    const int32_t t = *reinterpret_cast<const int32_t*>(cur + 0x08);
                    if (((t - 3) & ~2) != 0) continue;
                    c->last_port_provs.push_back(*reinterpret_cast<const int32_t*>(cur + 0x04));
                }
            }
        } catch (...) {
            c->last_port_provs.clear();
            c->valid = false;
            return false;
        }
        thread_local uint32_t t_nav_skips = 0u;
        IncBatched<64u>(g_stat_naval_skips, t_nav_skips);
        return true;
    }

    try {
        c->last_zone_bytes.resize(z_bytes);
        c->last_avoid_bytes.resize(a_bytes);
        std::memcpy(c->last_zone_bytes.data(), region_zone, z_bytes);
        std::memcpy(c->last_avoid_bytes.data(), region_avoid, a_bytes);
        c->last_port_provs.clear();
        if (nodes_base && node_cnt > 0) {
            const uint8_t* cur = nodes_base;
            const uint8_t* const end = cur + static_cast<int64_t>(node_cnt) * 0xE8LL;
            for (; cur != end; cur += 0xE8) {
                const int32_t t = *reinterpret_cast<const int32_t*>(cur + 0x08);
                if (((t - 3) & ~2) != 0) continue;
                c->last_port_provs.push_back(*reinterpret_cast<const int32_t*>(cur + 0x04));
            }
        }
        c->avoid_elem_bytes = static_cast<uint8_t>(avoid_elem_bytes);
        c->session_epoch    = cur_sess;
        c->full_reset_epoch = cur_full;
        c->pz_ptr           = pz_ptr;
        c->pz_cnt           = pz_cnt;
        c->pa_ptr           = pa_ptr;
        c->pa_cnt           = pa_cnt;
        c->num_regions      = num_regions;
        c->valid            = true;
    } catch (...) {
        c->valid = false;
    }
    g_stat_naval_misses.fetch_add(1u, std::memory_order_relaxed);
    return false;
}

struct TlsSupplyMemoState {
    std::vector<uint32_t> stamps;
    std::vector<int64_t>  vals;
    uint32_t              cap        = 0u;
    uint32_t              gen        = 0u;
    uint32_t              depth      = 0u;
    bool                  bypassed   = false;
    const void*           bound_map  = nullptr;
    uint64_t              local_hits = 0u;
    uint64_t              local_miss = 0u;

    bool Activate(uint32_t want_cap) noexcept {
        if (want_cap < kTlsMemoDefaultCap) want_cap = kTlsMemoDefaultCap;
        if (want_cap > kTlsMemoMaxCap)     want_cap = kTlsMemoMaxCap;
        if (cap < want_cap) {
            try {
                stamps.assign(want_cap, 0u);
                vals.resize(want_cap);
            } catch (...) {
                stamps.clear();
                vals.clear();
                cap = 0u;
                gen = 0u;
                return false;
            }
            cap = want_cap;
            gen = 1u;
        } else {
            ++gen;
            if (gen == 0u) {
                std::memset(stamps.data(), 0, static_cast<size_t>(cap) * sizeof(uint32_t));
                gen = 1u;
            }
        }
        bound_map  = nullptr;
        bypassed   = false;
        local_hits = 0u;
        local_miss = 0u;
        return true;
    }
};

thread_local TlsSupplyMemoState t_tls_memo;

struct TlsSupplyMemoScope {
    bool is_root = false;

    explicit TlsSupplyMemoScope(uint32_t hint_provs = kTlsMemoDefaultCap) noexcept {
        TlsSupplyMemoState& s = t_tls_memo;
        ++s.depth;
        if (s.depth == 1u) {
            is_root = true;
            if (!s.Activate(hint_provs)) {
                s.bypassed = true;
            }
        }
    }

    ~TlsSupplyMemoScope() noexcept {
        TlsSupplyMemoState& s = t_tls_memo;
        if (is_root) {
            if (s.local_hits != 0u) {
                g_stat_memo_hits.fetch_add(s.local_hits, std::memory_order_relaxed);
                s.local_hits = 0u;
            }
            if (s.local_miss != 0u) {
                g_stat_memo_misses.fetch_add(s.local_miss, std::memory_order_relaxed);
                s.local_miss = 0u;
            }
            s.bound_map = nullptr;
            s.bypassed  = false;
        }
        if (s.depth > 0u) --s.depth;
    }

    TlsSupplyMemoScope(const TlsSupplyMemoScope&) = delete;
    TlsSupplyMemoScope& operator=(const TlsSupplyMemoScope&) = delete;
};

void __fastcall DetourSupplyNonLocalRoute(
    uint8_t* ctry_supply, uint8_t* supply_sys, uint8_t* ctry_ctx, void* all_ctry_supplies) noexcept {
    uint32_t hint = kTlsMemoDefaultCap;
    if (g_gamestate_slot) {
        if (const uint8_t* const gs = *g_gamestate_slot) {
            const int32_t nprovs = *reinterpret_cast<const int32_t*>(gs + 0x2BC);
            if (nprovs > 0) {
                const uint32_t want = static_cast<uint32_t>(nprovs) + 1u;
                hint = std::clamp<uint32_t>(want, kTlsMemoDefaultCap, kTlsMemoMaxCap);
            }
        }
    }
    TlsSupplyMemoScope scope(hint);
    g_orig_supply_nonlocal(ctry_supply, supply_sys, ctry_ctx, all_ctry_supplies);
}

void ReservePairMotor8(uint8_t* arr_hdr, int32_t need_cap) noexcept {
    const int32_t cap = *reinterpret_cast<const int32_t*>(arr_hdr + 0x08);
    if (need_cap <= cap) return;
    int32_t new_cap = static_cast<int32_t>(static_cast<float>(cap) * 1.5f);
    if (new_cap < need_cap) new_cap = need_cap;

    void* const alloc = *reinterpret_cast<void* const*>(arr_hdr + 0x10);
    if (!alloc) return;
    auto* const vtbl = *reinterpret_cast<void* const* const*>(alloc);
    auto* const new_buf = static_cast<PairMotor8*>(
        reinterpret_cast<FnPdxAlloc>(vtbl[1])(alloc, static_cast<size_t>(new_cap) * 8u, 4u));
    if (!new_buf) return;

    const int32_t sz = *reinterpret_cast<const int32_t*>(arr_hdr + 0x0C);
    PairMotor8* const old_buf = *reinterpret_cast<PairMotor8* const*>(arr_hdr + 0x00);
    if (sz > 0 && old_buf) {
        std::memcpy(new_buf, old_buf, static_cast<size_t>(sz) * 8u);
    }
    *reinterpret_cast<int32_t*>(arr_hdr + 0x0C) = 0;
    if (old_buf) {
        FastPdxAllocFree(alloc, old_buf);
    }
    *reinterpret_cast<PairMotor8**>(arr_hdr + 0x00) = new_buf;
    *reinterpret_cast<int32_t*>(arr_hdr + 0x08)     = new_cap;
    *reinterpret_cast<int32_t*>(arr_hdr + 0x0C)     = sz;
}

__forceinline int32_t FindPairMotor8Key(const PairMotor8* data, int32_t sz, uint32_t key) noexcept {
    int32_t i = 0;
    if (sz >= 8) {
        const __m128i vkey = _mm_set1_epi32(static_cast<int>(key));
        for (; i + 3 < sz; i += 4) {
            const __m128i v0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i));
            const __m128i v1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i + 2));
            const int m0 = _mm_movemask_epi8(_mm_cmpeq_epi32(v0, vkey)) & 0x0F0F;
            const int m1 = _mm_movemask_epi8(_mm_cmpeq_epi32(v1, vkey)) & 0x0F0F;
            if ((m0 | m1) != 0) {
                if (m0 & 0x000F) return i;
                if (m0 & 0x0F00) return i + 1;
                if (m1 & 0x000F) return i + 2;
                return i + 3;
            }
        }
    }
    for (; i < sz; ++i) {
        if (data[i].key == key) return i;
    }
    return -1;
}

__forceinline uint8_t* GetOrInsertPairMotor8(
    uint8_t* arr_hdr, uint32_t key, int32_t min_grow_extra = 1, bool* out_grew = nullptr) noexcept {
    PairMotor8* data = *reinterpret_cast<PairMotor8* const*>(arr_hdr + 0x00);
    const int32_t sz = *reinterpret_cast<const int32_t*>(arr_hdr + 0x0C);
    if (sz > 0 && data) {
        const int32_t idx = FindPairMotor8Key(data, sz, key);
        if (idx >= 0) {
            return &data[idx].val;
        }
    }
    if (sz >= *reinterpret_cast<const int32_t*>(arr_hdr + 0x08)) {
        const int32_t grow_extra = (min_grow_extra > 1) ? min_grow_extra : 1;
        ReservePairMotor8(arr_hdr, sz + grow_extra);
        data = *reinterpret_cast<PairMotor8* const*>(arr_hdr + 0x00);
        if (!data || sz >= *reinterpret_cast<const int32_t*>(arr_hdr + 0x08)) {
            return nullptr;
        }
        if (out_grew) *out_grew = true;
    }
    data[sz].key    = key;
    data[sz].val    = 0u;
    data[sz].pad[0] = 0u;
    data[sz].pad[1] = 0u;
    data[sz].pad[2] = 0u;
    *reinterpret_cast<int32_t*>(arr_hdr + 0x0C) = sz + 1;
    return &data[sz].val;
}

__forceinline bool PairMotor8Equal(const PairMotor8* a, const PairMotor8* b, int32_t count) noexcept {
    for (int32_t i = 0; i < count; ++i) {
        if (a[i].key != b[i].key || a[i].val != b[i].val) return false;
    }
    return true;
}

struct TlsHubProvHoist {
    const void*             last_hub        = nullptr;
    const void*             last_hub_data   = nullptr;
    int32_t                 last_hub_cnt    = -1;
    int32_t                 last_cache_cnt  = -1;
    uint64_t                last_tick_epoch = 0u;
    uint64_t                last_sess_epoch = 0u;
    std::vector<PairMotor8> last_cache_snap;
    uint32_t                batch_hits      = 0u;
    uint32_t                batch_misses    = 0u;
};

thread_local TlsHubProvHoist t_hub_hoist;

void __fastcall DetourSupplyHubProvDist(
    uint8_t* rcx_self,
    uint8_t* rdx_hub,
    const uint8_t* r8_item,
    const uint8_t* r9_cache,
    const uint8_t* arg5_ctx) noexcept {
    if (!g_fn_gauss_mul_leaf || !g_fn_sparse_lookup || !g_fn_score_emplace16 ||
        !rdx_hub || !r8_item || !r9_cache || !arg5_ctx) {
        if (g_orig_supply_hub_prov_dist) {
            g_orig_supply_hub_prov_dist(rcx_self, rdx_hub, r8_item, r9_cache, arg5_ctx);
        }
        return;
    }

    int64_t val_out = 0;
    g_fn_gauss_mul_leaf(rcx_self, &val_out, rdx_hub, r8_item);

    const int32_t cache_cnt = *reinterpret_cast<const int32_t*>(r9_cache + 0x14);
    if (cache_cnt > 0) {
        const auto* const cache_data = *reinterpret_cast<const PairMotor8* const*>(r9_cache + 0x08);
        const void* const hub_data   = *reinterpret_cast<const void* const*>(rdx_hub + 0x60);
        const int32_t     hub_cnt    = *reinterpret_cast<const int32_t*>(rdx_hub + 0x6C);
        const uint64_t    cur_tick   = g_supply_tick_epoch.load(std::memory_order_relaxed);
        const uint64_t    cur_sess   = g_session_epoch.load(std::memory_order_relaxed);

        TlsHubProvHoist& hh = t_hub_hoist;
        bool hoist_hit = false;
        if (g_update_supply_hooked &&
            hh.last_hub == rdx_hub &&
            hh.last_hub_data == hub_data &&
            hh.last_hub_cnt == hub_cnt &&
            hh.last_cache_cnt == cache_cnt &&
            hh.last_tick_epoch == cur_tick &&
            hh.last_sess_epoch == cur_sess &&
            cache_data != nullptr &&
            hh.last_cache_snap.size() == static_cast<size_t>(cache_cnt) &&
            PairMotor8Equal(hh.last_cache_snap.data(), cache_data, cache_cnt)) {
            hoist_hit = true;
        }

        if (hoist_hit) {
            IncBatched<256u>(g_stat_hub_hoist_hits, hh.batch_hits);
        } else if (cache_data != nullptr) {
            uint8_t* const motor_arr = rdx_hub + 0x60;
            for (int32_t i = 0; i < cache_cnt; ++i) {
                uint8_t* const slot = GetOrInsertPairMotor8(motor_arr, cache_data[i].key, cache_cnt - i);
                if (!slot) continue;
                const uint8_t incoming = cache_data[i].val;
                if (incoming > *slot) {
                    *slot = incoming;
                }
            }
            if (g_update_supply_hooked && cache_cnt <= 256) {
                try {
                    hh.last_cache_snap.resize(static_cast<size_t>(cache_cnt));
                    for (int32_t i = 0; i < cache_cnt; ++i) {
                        hh.last_cache_snap[static_cast<size_t>(i)] =
                            PairMotor8{ cache_data[i].key, cache_data[i].val, {0u, 0u, 0u} };
                    }
                    hh.last_hub        = rdx_hub;
                    hh.last_hub_data   = *reinterpret_cast<const void* const*>(motor_arr + 0x00);
                    hh.last_hub_cnt    = *reinterpret_cast<const int32_t*>(motor_arr + 0x0C);
                    hh.last_cache_cnt  = cache_cnt;
                    hh.last_tick_epoch = cur_tick;
                    hh.last_sess_epoch = cur_sess;
                } catch (...) {
                    hh.last_hub = nullptr;
                }
            } else {
                hh.last_hub = nullptr;
            }
            IncBatched<64u>(g_stat_hub_hoist_misses, hh.batch_misses);
        }
    }

    if (val_out > 0) {
        uint8_t* const ctry_supply = *reinterpret_cast<uint8_t* const*>(arg5_ctx + 0x00);
        const int32_t  prov_id     = *reinterpret_cast<const int32_t*>(r8_item + 0x00);
        uint8_t* const sparse_obj  = ctry_supply + 0x40;
        const int32_t* const imap  = *reinterpret_cast<const int32_t* const*>(sparse_obj);
        const int32_t  slot        = imap[prov_id];
        uint8_t* const elem = (slot >= 0)
            ? (*reinterpret_cast<uint8_t* const*>(sparse_obj + 0x18) + static_cast<int64_t>(slot) * 0xD8LL)
            : g_fn_sparse_lookup(sparse_obj, prov_id);

        const uint16_t* const w0 = *reinterpret_cast<const uint16_t* const*>(arg5_ctx + 0x08);
        const uint16_t* const w2 = reinterpret_cast<const uint16_t*>(arg5_ctx + 0x10);
        uint8_t* const arr30     = elem + 0x30;
        const int32_t  sz30      = *reinterpret_cast<const int32_t*>(arr30 + 0x0C);
        const int32_t  cap30     = *reinterpret_cast<const int32_t*>(arr30 + 0x08);
        if (sz30 != cap30) {
            auto* const dst = *reinterpret_cast<SupplyScoreItem16* const*>(arr30) + sz30;
            dst->w0 = *w0;
            dst->w2 = *w2;
            dst->v8 = val_out;
            *reinterpret_cast<int32_t*>(arr30 + 0x0C) = sz30 + 1;
        } else {
            g_fn_score_emplace16(arr30, w0, w2, &val_out);
        }
    }
}

__forceinline const uint8_t* InlineBSearch40(const uint8_t* base, int32_t n, int32_t k0, int32_t k1) noexcept {
    const uint8_t* const end = base + static_cast<ptrdiff_t>(n) * 40;
    if (n <= 0 || !base) return end;

    const uint64_t target = PackSignedPair64(k0, k1);
    size_t len = static_cast<size_t>(n);
    while (len > 0u) {
        const size_t half = len >> 1;
        const uint8_t* const mid = base + half * 40u;
        const uint64_t mk = PackSignedPair64(
            *reinterpret_cast<const int32_t*>(mid + 0),
            *reinterpret_cast<const int32_t*>(mid + 4));
        const bool less = (mk < target);
        base = less ? (mid + 40u) : base;
        len  = less ? (len - half - 1u) : half;
    }
    if (base != end) {
        const uint64_t bk = PackSignedPair64(
            *reinterpret_cast<const int32_t*>(base + 0),
            *reinterpret_cast<const int32_t*>(base + 4));
        if (bk == target) return base;
    }
    return end;
}

struct TlsAllyMotorScratch {
    std::vector<int32_t>            ally_indices;
    eng::algo::FlatGenMemo<int32_t> pos_map;
    eng::algo::FlatGenMemo<uint8_t> new_seen;
    eng::algo::FlatGenMemo<uint8_t> ally_present;
};

thread_local TlsAllyMotorScratch t_ally_motor;

void __fastcall DetourSupplyHubAllyMotor(uint8_t* rcx_ctry_supply, const uint8_t* rdx_ctry_ctx) noexcept {
    if (!rcx_ctry_supply || !rdx_ctry_ctx) {
        if (g_orig_supply_hub_ally_mot) g_orig_supply_hub_ally_mot(rcx_ctry_supply, rdx_ctry_ctx);
        return;
    }
    const int32_t hub_cnt = *reinterpret_cast<const int32_t*>(rcx_ctry_supply + 0xC4);
    if (hub_cnt <= 0) return;

    const int32_t ally_cnt = *reinterpret_cast<const int32_t*>(rcx_ctry_supply + 0xF4);
    if (ally_cnt <= 0) return;

    if (!g_gamestate_slot || !(*g_gamestate_slot) || g_off_gs_tag_to_idx == 0u) {
        if (g_orig_supply_hub_ally_mot) g_orig_supply_hub_ally_mot(rcx_ctry_supply, rdx_ctry_ctx);
        return;
    }
    const uint8_t* const gs = *g_gamestate_slot;
    const auto* const tag_to_idx = *reinterpret_cast<const uint32_t* const*>(gs + g_off_gs_tag_to_idx);
    if (!tag_to_idx) {
        if (g_orig_supply_hub_ally_mot) g_orig_supply_hub_ally_mot(rcx_ctry_supply, rdx_ctry_ctx);
        return;
    }

    const uint32_t* const ally_tags = *reinterpret_cast<const uint32_t* const*>(rcx_ctry_supply + 0xE8);
    uint8_t* const        hubs_base = *reinterpret_cast<uint8_t* const*>(rcx_ctry_supply + 0xB8);
    if (!ally_tags || !hubs_base) return;

    TlsAllyMotorScratch& sc = t_ally_motor;
    try {
        sc.ally_indices.resize(static_cast<size_t>(ally_cnt));
    } catch (...) {
        if (g_orig_supply_hub_ally_mot) g_orig_supply_hub_ally_mot(rcx_ctry_supply, rdx_ctry_ctx);
        return;
    }

    int32_t max_aidx = 0;
    bool all_small = true;
    for (int32_t a = 0; a < ally_cnt; ++a) {
        const uint32_t raw = ally_tags[a];
        const int32_t aidx = (raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[raw]);
        sc.ally_indices[static_cast<size_t>(a)] = aidx;
        if (aidx < 0 || aidx >= static_cast<int32_t>(kMaxAllyTagIdx)) {
            all_small = false;
        } else if (aidx > max_aidx) {
            max_aidx = aidx;
        }
    }

    const uint8_t* const bsearch_hdr = rdx_ctry_ctx + 0x188;
    const uint8_t* const bs_base     = *reinterpret_cast<const uint8_t* const*>(bsearch_hdr + 0x00);
    const int32_t        bs_cnt      = *reinterpret_cast<const int32_t*>(bsearch_hdr + 0x0C);
    const uint8_t* const bs_end      = bs_base + static_cast<ptrdiff_t>(bs_cnt) * 40;

    uint64_t prereserves = 0u;
    uint8_t* hub = hubs_base;
    uint8_t* const hubs_end = hubs_base + static_cast<int64_t>(hub_cnt) * 0xE8LL;

    for (; hub != hubs_end; hub += 0xE8) {
        const int32_t k0 = *reinterpret_cast<const int32_t*>(hub + 0x04);
        const int32_t k1 = *reinterpret_cast<const int32_t*>(hub + 0x08);
        const uint8_t* const hit = InlineBSearch40(bs_base, bs_cnt, k0, k1);

        const PairMotor8* r15_data = nullptr;
        int32_t           r15_sz   = 0;
        if (hit != bs_end) {
            const uint8_t* const r15 = hit + 0x10;
            r15_data = *reinterpret_cast<const PairMotor8* const*>(r15 + 0x00);
            r15_sz   = *reinterpret_cast<const int32_t*>(r15 + 0x0C);
        }

        uint8_t* const motor_arr = hub + 0x60;
        PairMotor8*    mdata     = *reinterpret_cast<PairMotor8* const*>(motor_arr + 0x00);
        int32_t        msz       = *reinterpret_cast<const int32_t*>(motor_arr + 0x0C);
        const int32_t  mcap      = *reinterpret_cast<const int32_t*>(motor_arr + 0x08);

        uint32_t need_dim = 0u;
        bool use_flat = all_small;
        if (use_flat) {
            need_dim = static_cast<uint32_t>(max_aidx) + 1u;
            for (int32_t i = 0; i < msz; ++i) {
                const uint32_t k = mdata[i].key;
                if (k >= kMaxAllyTagIdx) {
                    use_flat = false;
                    break;
                }
                if (k + 1u > need_dim) need_dim = k + 1u;
            }
            if (use_flat) {
                if (!sc.pos_map.Reset(need_dim) || !sc.new_seen.Reset(need_dim)) {
                    use_flat = false;
                }
            }
        }

        if (use_flat) {
            for (int32_t i = 0; i < msz; ++i) {
                int32_t dummy = 0;
                if (!sc.pos_map.TryGet(mdata[i].key, dummy)) {
                    sc.pos_map.Put(mdata[i].key, i);
                }
            }
            int32_t missing = 0;
            for (int32_t a = 0; a < ally_cnt; ++a) {
                const uint32_t aidx = static_cast<uint32_t>(sc.ally_indices[static_cast<size_t>(a)]);
                int32_t dummy = 0;
                if (!sc.pos_map.TryGet(aidx, dummy) && sc.new_seen.MarkOnce(aidx)) {
                    ++missing;
                }
            }
            if (missing > 0 && msz + missing > mcap) {
                ReservePairMotor8(motor_arr, msz + missing);
                mdata = *reinterpret_cast<PairMotor8* const*>(motor_arr + 0x00);
                if (!mdata || *reinterpret_cast<const int32_t*>(motor_arr + 0x08) < msz + missing) {
                    if (g_orig_supply_hub_ally_mot) g_orig_supply_hub_ally_mot(rcx_ctry_supply, rdx_ctry_ctx);
                    return;
                }
                ++prereserves;
            }

            bool use_linear_r15 = false;
            if (r15_sz > 0 && r15_data != nullptr && ally_cnt > 1) {
                int32_t log_r15 = 1;
                for (int32_t t = r15_sz; t > 1; t >>= 1) ++log_r15;
                if (static_cast<int64_t>(r15_sz) < static_cast<int64_t>(ally_cnt) * static_cast<int64_t>(log_r15) &&
                    sc.ally_present.Reset(need_dim)) {
                    use_linear_r15 = true;
                }
            }

            if (use_linear_r15) {
                for (int32_t a = 0; a < ally_cnt; ++a) {
                    const uint32_t aidx_u32 = static_cast<uint32_t>(sc.ally_indices[static_cast<size_t>(a)]);
                    int32_t pos = -1;
                    if (!sc.pos_map.TryGet(aidx_u32, pos)) {
                        pos = msz++;
                        mdata[pos].key    = aidx_u32;
                        mdata[pos].val    = 0u;
                        mdata[pos].pad[0] = 0u;
                        mdata[pos].pad[1] = 0u;
                        mdata[pos].pad[2] = 0u;
                        *reinterpret_cast<int32_t*>(motor_arr + 0x0C) = msz;
                        sc.pos_map.Put(aidx_u32, pos);
                    }
                    sc.ally_present.Put(aidx_u32, 1u);
                }
                int32_t prev_r15_idx = INT32_MIN;
                for (int32_t r = 0; r < r15_sz; ++r) {
                    const uint32_t r_raw = r15_data[r].key;
                    const int32_t  r_idx = (r_raw == 0u) ? 0 : static_cast<int32_t>(tag_to_idx[r_raw]);
                    if (r_idx == prev_r15_idx) continue;
                    prev_r15_idx = r_idx;
                    if (static_cast<uint32_t>(r_idx) < need_dim) {
                        uint8_t is_ally = 0u;
                        if (sc.ally_present.TryGet(static_cast<uint32_t>(r_idx), is_ally)) {
                            int32_t pos = -1;
                            if (sc.pos_map.TryGet(static_cast<uint32_t>(r_idx), pos)) {
                                const uint8_t rv = r15_data[r].val;
                                if (rv > mdata[pos].val) {
                                    mdata[pos].val = rv;
                                }
                            }
                        }
                    }
                }
            } else {
                for (int32_t a = 0; a < ally_cnt; ++a) {
                    const uint32_t raw_ally = ally_tags[a];
                    const int32_t  aidx_i32 = sc.ally_indices[static_cast<size_t>(a)];
                    const uint32_t aidx_u32 = static_cast<uint32_t>(aidx_i32);

                    int32_t pos = -1;
                    if (!sc.pos_map.TryGet(aidx_u32, pos)) {
                        pos = msz++;
                        mdata[pos].key    = aidx_u32;
                        mdata[pos].val    = 0u;
                        mdata[pos].pad[0] = 0u;
                        mdata[pos].pad[1] = 0u;
                        mdata[pos].pad[2] = 0u;
                        *reinterpret_cast<int32_t*>(motor_arr + 0x0C) = msz;
                        sc.pos_map.Put(aidx_u32, pos);
                    }

                    if (r15_sz > 0 && r15_data != nullptr) {
                        const PairMotor8* cur = r15_data;
                        const PairMotor8* const end = r15_data + r15_sz;
                        size_t len = static_cast<size_t>(r15_sz);
                        while (len > 0u) {
                            const size_t half = len >> 1;
                            const uint32_t mid_raw = cur[half].key;
                            bool less = false;
                            if (mid_raw != raw_ally) {
                                const int32_t mid_idx = (mid_raw == 0u)
                                    ? 0 : static_cast<int32_t>(tag_to_idx[mid_raw]);
                                less = (mid_idx < aidx_i32);
                            }
                            cur = less ? (cur + half + 1u) : cur;
                            len = less ? (len - half - 1u) : half;
                        }
                        if (cur != end) {
                            bool matched = (raw_ally == cur->key);
                            if (!matched) {
                                const int32_t cur_idx = (cur->key == 0u)
                                    ? 0 : static_cast<int32_t>(tag_to_idx[cur->key]);
                                matched = (aidx_i32 >= cur_idx);
                            }
                            if (matched && cur->val > mdata[pos].val) {
                                mdata[pos].val = cur->val;
                            }
                        }
                    }
                }
            }
        } else {
            for (int32_t a = 0; a < ally_cnt; ++a) {
                const uint32_t raw_ally = ally_tags[a];
                const int32_t  aidx_i32 = sc.ally_indices[static_cast<size_t>(a)];
                bool grew = false;
                uint8_t* const slot = GetOrInsertPairMotor8(
                    motor_arr, static_cast<uint32_t>(aidx_i32), ally_cnt - a, &grew);
                if (grew) ++prereserves;
                if (!slot) continue;
                if (r15_sz > 0 && r15_data != nullptr) {
                    const PairMotor8* cur = r15_data;
                    const PairMotor8* const end = r15_data + r15_sz;
                    size_t len = static_cast<size_t>(r15_sz);
                    while (len > 0u) {
                        const size_t half = len >> 1;
                        const uint32_t mid_raw = cur[half].key;
                        bool less = false;
                        if (mid_raw != raw_ally) {
                            const int32_t mid_idx = (mid_raw == 0u)
                                ? 0 : static_cast<int32_t>(tag_to_idx[mid_raw]);
                            less = (mid_idx < aidx_i32);
                        }
                        cur = less ? (cur + half + 1u) : cur;
                        len = less ? (len - half - 1u) : half;
                    }
                    if (cur != end) {
                        bool matched = (raw_ally == cur->key);
                        if (!matched) {
                            const int32_t cur_idx = (cur->key == 0u)
                                ? 0 : static_cast<int32_t>(tag_to_idx[cur->key]);
                            matched = (aidx_i32 >= cur_idx);
                        }
                        if (matched && cur->val > *slot) {
                            *slot = cur->val;
                        }
                    }
                }
            }
        }
    }

    thread_local uint32_t t_ally_calls = 0u;
    IncBatched<64u>(g_stat_ally_motor_calls, t_ally_calls);
    if (prereserves != 0u) {
        g_stat_ally_motor_prereserves.fetch_add(prereserves, std::memory_order_relaxed);
    }
}

struct alignas(64) SparseRetainSlot {
    std::atomic<uint8_t>   state{0u};
    std::atomic<uint32_t>  seq{0u};
    std::atomic<uintptr_t> sparse_ptr{0u};
    std::atomic<uint8_t*>  dense_ptr{nullptr};
    std::atomic<int32_t>   dense_cap{0};
    std::atomic<int32_t>   retained_hwm{0};
    std::atomic<uint64_t>  session_epoch{0u};
};

struct alignas(64) SparseSetGen {
    std::atomic<uint64_t> gen{1u};
};
static_assert(sizeof(SparseSetGen) == 64u, "SparseSetGen must occupy one 64B cache line");

SparseRetainSlot g_sparse_retain_tbl[kSparseTableSize]{};
alignas(64) SparseSetGen g_sparse_set_gen[kSparseNumSets]{};
alignas(64) std::atomic<int32_t>  g_sparse_retain_active_cnt{0};

__forceinline uint32_t HashPtrU32(uintptr_t p) noexcept {
    uint64_t x = static_cast<uint64_t>(p) >> 4;
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCDULL;
    x ^= x >> 33;
    return static_cast<uint32_t>(x);
}

__forceinline uint32_t SparseSetIdx(uintptr_t sparse_ptr) noexcept {
    return HashPtrU32(sparse_ptr) & kSparseSetMask;
}

__forceinline uint32_t SparseSetBaseIdx(uintptr_t sparse_ptr) noexcept {
    return SparseSetIdx(sparse_ptr) << 2u;
}

__forceinline uint32_t SparseSetIdxOfSlot(const SparseRetainSlot* slot) noexcept {
    return static_cast<uint32_t>(slot - g_sparse_retain_tbl) >> 2u;
}

SparseRetainSlot* FindActiveSparseSlotLocked(uintptr_t sparse_ptr) noexcept {
    if (sparse_ptr == 0u) return nullptr;
    if (g_sparse_retain_active_cnt.load(std::memory_order_acquire) <= 0) return nullptr;
    const uint32_t base_idx = SparseSetBaseIdx(sparse_ptr);
    for (uint32_t w = 0u; w < kSparseWays; ++w) {
        SparseRetainSlot& s = g_sparse_retain_tbl[base_idx + w];
        for (uint32_t spin = 0u; ; ++spin) {
            const uint8_t st = s.state.load(std::memory_order_acquire);
            if (st == 0u) {
                break;
            }
            if (st == 1u) {
                if (spin < 64u) {
                    _mm_pause();
                } else {
                    SwitchToThread();
                }
                continue;
            }
            if (s.sparse_ptr.load(std::memory_order_relaxed) != sparse_ptr) {
                break;
            }
            uint8_t exp = 2u;
            if (s.state.compare_exchange_strong(exp, 1u, std::memory_order_acq_rel, std::memory_order_acquire)) {
                if (s.sparse_ptr.load(std::memory_order_relaxed) == sparse_ptr) {
                    return &s;
                }
                s.state.store(2u, std::memory_order_release);
                break;
            }
            if (exp == 0u) {
                break;
            }
            if (spin < 64u) {
                _mm_pause();
            } else {
                SwitchToThread();
            }
        }
    }
    return nullptr;
}

SparseRetainSlot* FindOrClaimSparseSlotLocked(uintptr_t sparse_ptr, bool& out_was_active) noexcept {
    out_was_active = false;
    if (sparse_ptr == 0u) return nullptr;
    const uint32_t base_idx = SparseSetBaseIdx(sparse_ptr);
    uint32_t first_free = UINT32_MAX;
    bool saw_busy = false;

    for (uint32_t w = 0u; w < kSparseWays; ++w) {
        const uint32_t idx = base_idx + w;
        SparseRetainSlot& s = g_sparse_retain_tbl[idx];
        bool resolved = false;
        for (uint32_t retry = 0u; retry < 96u; ++retry) {
            const uint8_t st = s.state.load(std::memory_order_acquire);
            if (st == 0u) {
                if (first_free == UINT32_MAX) first_free = idx;
                resolved = true;
                break;
            }
            if (st == 1u) {
                if (retry < 64u) {
                    _mm_pause();
                } else {
                    SwitchToThread();
                }
                continue;
            }
            if (s.sparse_ptr.load(std::memory_order_relaxed) != sparse_ptr) {
                resolved = true;
                break;
            }
            uint8_t exp = 2u;
            if (s.state.compare_exchange_strong(exp, 1u, std::memory_order_acq_rel, std::memory_order_acquire)) {
                if (s.sparse_ptr.load(std::memory_order_relaxed) == sparse_ptr) {
                    out_was_active = true;
                    return &s;
                }
                s.state.store(2u, std::memory_order_release);
                resolved = true;
                break;
            }
            if (exp == 0u) {
                if (first_free == UINT32_MAX) first_free = idx;
                resolved = true;
                break;
            }
            if (retry < 64u) {
                _mm_pause();
            } else {
                SwitchToThread();
            }
        }
        if (!resolved) {
            saw_busy = true;
        }
    }

    if (saw_busy) {
        return nullptr;
    }

    if (first_free != UINT32_MAX) {
        SparseRetainSlot& s = g_sparse_retain_tbl[first_free];
        uint8_t exp = 0u;
        if (s.state.compare_exchange_strong(exp, 1u, std::memory_order_acq_rel, std::memory_order_acquire)) {
            const uint32_t seq0 = s.seq.load(std::memory_order_relaxed);
            s.seq.store(seq0 + 1u, std::memory_order_release);
            s.dense_ptr.store(nullptr, std::memory_order_relaxed);
            s.dense_cap.store(0, std::memory_order_relaxed);
            s.retained_hwm.store(0, std::memory_order_relaxed);
            s.session_epoch.store(0u, std::memory_order_relaxed);
            s.sparse_ptr.store(sparse_ptr, std::memory_order_relaxed);
            s.seq.store(seq0 + 2u, std::memory_order_release);
            return &s;
        }
    }
    for (uint32_t w = 0u; w < kSparseWays; ++w) {
        const uint32_t idx = base_idx + w;
        SparseRetainSlot& s = g_sparse_retain_tbl[idx];
        const uint8_t st = s.state.load(std::memory_order_acquire);
        if (st == 1u) {
            return nullptr;
        }
        if (st == 0u) {
            uint8_t exp = 0u;
            if (s.state.compare_exchange_strong(exp, 1u, std::memory_order_acq_rel, std::memory_order_acquire)) {
                const uint32_t seq0 = s.seq.load(std::memory_order_relaxed);
                s.seq.store(seq0 + 1u, std::memory_order_release);
                s.dense_ptr.store(nullptr, std::memory_order_relaxed);
                s.dense_cap.store(0, std::memory_order_relaxed);
                s.retained_hwm.store(0, std::memory_order_relaxed);
                s.session_epoch.store(0u, std::memory_order_relaxed);
                s.sparse_ptr.store(sparse_ptr, std::memory_order_relaxed);
                s.seq.store(seq0 + 2u, std::memory_order_release);
                return &s;
            }
        }
    }
    return nullptr;
}

__forceinline void ClearLockedSparseSlot(SparseRetainSlot* slot, bool dec_active) noexcept {
    const uint32_t set_idx = SparseSetIdxOfSlot(slot);
    const uint32_t seq0 = slot->seq.load(std::memory_order_relaxed);
    slot->seq.store(seq0 + 1u, std::memory_order_release);
    slot->retained_hwm.store(0, std::memory_order_relaxed);
    slot->dense_cap.store(0, std::memory_order_relaxed);
    slot->dense_ptr.store(nullptr, std::memory_order_relaxed);
    slot->session_epoch.store(0u, std::memory_order_relaxed);
    slot->sparse_ptr.store(0u, std::memory_order_relaxed);
    slot->seq.store(seq0 + 2u, std::memory_order_release);
    slot->state.store(0u, std::memory_order_release);
    if (dec_active) {
        g_sparse_retain_active_cnt.fetch_sub(1, std::memory_order_release);
        g_sparse_set_gen[set_idx].gen.fetch_add(1u, std::memory_order_acq_rel);
    }
}

__forceinline void DestroySparseElemInner(uint8_t* elem) noexcept {
    void* const p30 = *reinterpret_cast<void**>(elem + 0x30);
    if (p30) {
        *reinterpret_cast<int32_t*>(elem + 0x3C) = 0;
        FastPdxAllocFree(*reinterpret_cast<void**>(elem + 0x40), p30);
        *reinterpret_cast<void**>(elem + 0x30)   = nullptr;
        *reinterpret_cast<int32_t*>(elem + 0x38) = 0;
    }
    void* const p18 = *reinterpret_cast<void**>(elem + 0x18);
    if (p18) {
        *reinterpret_cast<int32_t*>(elem + 0x24) = 0;
        FastPdxAllocFree(*reinterpret_cast<void**>(elem + 0x28), p18);
        *reinterpret_cast<void**>(elem + 0x18)   = nullptr;
        *reinterpret_cast<int32_t*>(elem + 0x20) = 0;
    }
}

bool InstallOneHook(uintptr_t base,
                    const char* name,
                    uint32_t rva,
                    uint8_t near_len,
                    void* detour,
                    void** orig_out,
                    uint32_t& installed,
                    uint32_t& failed) noexcept {
    if (rva == 0u || near_len < 5u) {
        return false;
    }
    const uintptr_t addr = base + rva;
    const size_t abs_len = sig_x64::AutoComputeNearLen(
        reinterpret_cast<const uint8_t*>(addr), 24, 14);
    if (!eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, orig_out)) {
        ++failed;
        g_hooks_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    ++installed;
    g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

}

void InstallSupplyPwchHooks(uintptr_t base,
                            const hoi4_sigs::ResolvedSigs& sigs,
                            const SupplyPwchContext& ctx,
                            uint32_t& hooks_installed,
                            uint32_t& hooks_failed) noexcept {
    if (base == 0u) return;

    g_gamestate_slot    = sigs.rva_gamestate_ptr ? reinterpret_cast<const uint8_t* const*>(base + sigs.rva_gamestate_ptr) : nullptr;
    g_off_gs_tag_to_idx = sigs.off_gs_tag_to_idx;
    g_pdx_new_del_alloc = sigs.rva_pdx_new_del_alloc ? reinterpret_cast<const void*>(base + sigs.rva_pdx_new_del_alloc) : nullptr;
    g_small_alloc_vtbl  = sigs.rva_small_alloc_vtbl ? reinterpret_cast<const void*>(base + sigs.rva_small_alloc_vtbl) : nullptr;

    g_dijk_sea_dist_ptr = sigs.rva_dijk_sea_dist_ptr ? reinterpret_cast<const uint8_t* const*>(base + sigs.rva_dijk_sea_dist_ptr) : nullptr;
    g_dijk_hub_cost_a   = sigs.rva_dijk_hub_cost_a ? reinterpret_cast<const int64_t*>(base + sigs.rva_dijk_hub_cost_a) : nullptr;
    g_dijk_hub_cost_b   = sigs.rva_dijk_hub_cost_b ? reinterpret_cast<const int64_t*>(base + sigs.rva_dijk_hub_cost_b) : nullptr;
    g_dijk_naval_mul    = sigs.rva_dijk_naval_mul ? reinterpret_cast<const int64_t*>(base + sigs.rva_dijk_naval_mul) : nullptr;
    g_dijk_naval_add    = sigs.rva_dijk_naval_add ? reinterpret_cast<const int64_t*>(base + sigs.rva_dijk_naval_add) : nullptr;
    g_dijk_naval_min    = sigs.rva_dijk_naval_min ? reinterpret_cast<const int64_t*>(base + sigs.rva_dijk_naval_min) : nullptr;

    g_fn_calc_hub_cost = ctx.calc_hub_cost_fn ? ctx.calc_hub_cost_fn
        : (sigs.rva_dijk_calc_hub_cost ? reinterpret_cast<SupplyPwchContext::FnDijkCalcHubCost>(base + sigs.rva_dijk_calc_hub_cost) : nullptr);
    g_fn_arr4_push = ctx.arr4_push_fn ? ctx.arr4_push_fn
        : (sigs.rva_arr4_push_back ? reinterpret_cast<SupplyPwchContext::FnArr4PushBack>(base + sigs.rva_arr4_push_back) : nullptr);
    g_fn_arr4_resize = ctx.arr4_resize_fn ? ctx.arr4_resize_fn
        : (sigs.rva_arr4_resize ? reinterpret_cast<SupplyPwchContext::FnArr4Resize>(base + sigs.rva_arr4_resize) : nullptr);
    g_fn_rh24_emplace = ctx.rh24_emplace_fn ? ctx.rh24_emplace_fn
        : (sigs.rva_rh24_try_emplace ? reinterpret_cast<SupplyPwchContext::FnRH24TryEmplace>(base + sigs.rva_rh24_try_emplace) : nullptr);
    g_fn_rh12_emplace = ctx.rh12_emplace_fn ? ctx.rh12_emplace_fn
        : (sigs.rva_rh12_try_emplace ? reinterpret_cast<SupplyPwchContext::FnRH12TryEmplace>(base + sigs.rva_rh12_try_emplace) : nullptr);
    g_fn_gauss_mul_leaf = ctx.gauss_mul_leaf_fn ? ctx.gauss_mul_leaf_fn
        : (sigs.rva_gauss_mul_leaf ? reinterpret_cast<SupplyPwchContext::FnGaussMulLeaf>(base + sigs.rva_gauss_mul_leaf) : nullptr);
    g_fn_sparse_lookup = ctx.sparse_lookup_fn ? ctx.sparse_lookup_fn
        : (sigs.rva_sparse_lookup ? reinterpret_cast<SupplyPwchContext::FnSparseLookup>(base + sigs.rva_sparse_lookup) : nullptr);
    g_fn_score_emplace16 = ctx.score_emplace16_fn ? ctx.score_emplace16_fn
        : (sigs.rva_sup_score_emplace16 ? reinterpret_cast<SupplyPwchContext::FnScoreEmplace16>(base + sigs.rva_sup_score_emplace16) : nullptr);
    g_sparse_lookup_hooked          = ctx.sparse_lookup_hooked;
    g_supply_prov_range_dtor_hooked = ctx.supply_prov_range_dtor_hooked;

    g_update_supply_hooked = InstallOneHook(base, "HOI4_SupplyUpdateMain",
                   sigs.rva_supply_update_main, sigs.near_supply_update_main,
                   reinterpret_cast<void*>(&DetourUpdateSupply),
                   reinterpret_cast<void**>(&g_orig_update_supply),
                   hooks_installed, hooks_failed);

    g_rebuild_rail_hooked = InstallOneHook(base, "HOI4_RebuildHubRailGraph",
                   sigs.rva_rebuild_hub_rail, sigs.near_rebuild_hub_rail,
                   reinterpret_cast<void*>(&DetourRebuildHubRailGraph),
                   reinterpret_cast<void**>(&g_orig_rebuild_hub_rail),
                   hooks_installed, hooks_failed);

    InstallOneHook(base, "HOI4_SupplyNonLocalRoute",
                   sigs.rva_supply_nonlocal_route, sigs.near_supply_nonlocal_route,
                   reinterpret_cast<void*>(&DetourSupplyNonLocalRoute),
                   reinterpret_cast<void**>(&g_orig_supply_nonlocal),
                   hooks_installed, hooks_failed);

    if (g_fn_gauss_mul_leaf && g_fn_sparse_lookup && g_fn_score_emplace16) {
        InstallOneHook(base, "HOI4_SupplyHubProvDist",
                       sigs.rva_supply_hub_prov_dist, sigs.near_supply_hub_prov_dist,
                       reinterpret_cast<void*>(&DetourSupplyHubProvDist),
                       reinterpret_cast<void**>(&g_orig_supply_hub_prov_dist),
                       hooks_installed, hooks_failed);
    }

    if (g_gamestate_slot && g_off_gs_tag_to_idx) {
        InstallOneHook(base, "HOI4_SupplyHubAllyMotor",
                       sigs.rva_supply_hub_ally_motor, sigs.near_supply_hub_ally_motor,
                       reinterpret_cast<void*>(&DetourSupplyHubAllyMotor),
                       reinterpret_cast<void**>(&g_orig_supply_hub_ally_mot),
                       hooks_installed, hooks_failed);
    }
}

void InstallSupplyPwchHooks(uintptr_t base,
                            const hoi4_sigs::ResolvedSigs& sigs,
                            uint32_t& hooks_installed,
                            uint32_t& hooks_failed) noexcept {
    SupplyPwchContext empty_ctx{};
    InstallSupplyPwchHooks(base, sigs, empty_ctx, hooks_installed, hooks_failed);
}

void OnSupplyPwchSessionReset() noexcept {
    for (uint32_t set_idx = 0u; set_idx < kSparseNumSets; ++set_idx) {
        g_sparse_set_gen[set_idx].gen.fetch_add(1u, std::memory_order_acq_rel);
    }

    g_session_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_supply_full_reset_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_supply_tick_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_global_rail_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_rail_presence_epoch.fetch_add(1u, std::memory_order_acq_rel);
}

int32_t GetSparseRetainActiveCountForTest() noexcept {
    return g_sparse_retain_active_cnt.load(std::memory_order_acquire);
}

uint64_t GetSparseSetGenSumForTest() noexcept {
    uint64_t sum = 0ULL;
    for (uint32_t set_idx = 0u; set_idx < kSparseNumSets; ++set_idx) {
        sum += g_sparse_set_gen[set_idx].gen.load(std::memory_order_acquire);
    }
    return sum;
}

void GetSupplyPwchStats(SupplyPwchStats& out) noexcept {
    out.hooks_installed        = g_hooks_installed.load(std::memory_order_relaxed);
    out.hooks_failed           = g_hooks_failed.load(std::memory_order_relaxed);
    out.dijkstra_hits          = g_stat_dijk_hits.load(std::memory_order_relaxed);
    out.dijkstra_misses        = g_stat_dijk_misses.load(std::memory_order_relaxed);
    out.dijkstra_replays       = g_stat_dijk_replays.load(std::memory_order_relaxed);
    out.rail_hash_skips        = g_stat_rail_skips.load(std::memory_order_relaxed);
    out.rail_hash_changes      = g_stat_rail_changes.load(std::memory_order_relaxed);
    out.full_supply_resets     = g_stat_full_resets.load(std::memory_order_relaxed);
    out.naval_scatter_skips    = g_stat_naval_skips.load(std::memory_order_relaxed);
    out.naval_scatter_misses   = g_stat_naval_misses.load(std::memory_order_relaxed);
    out.tls_memo_hits          = g_stat_memo_hits.load(std::memory_order_relaxed);
    out.tls_memo_misses        = g_stat_memo_misses.load(std::memory_order_relaxed);
    out.tls_memo_fallbacks     = g_stat_memo_fallbacks.load(std::memory_order_relaxed);
    out.hub_hoist_hits         = g_stat_hub_hoist_hits.load(std::memory_order_relaxed);
    out.hub_hoist_misses       = g_stat_hub_hoist_misses.load(std::memory_order_relaxed);
    out.ally_motor_calls       = g_stat_ally_motor_calls.load(std::memory_order_relaxed);
    out.ally_motor_prereserves = g_stat_ally_motor_prereserves.load(std::memory_order_relaxed);
    out.sparse_retain_resets   = g_stat_sparse_retain_resets.load(std::memory_order_relaxed);
    out.sparse_retain_reuses   = g_stat_sparse_retain_reuses.load(std::memory_order_relaxed);
    out.sparse_retain_trimmed  = g_stat_sparse_retain_trimmed.load(std::memory_order_relaxed);
    out.sparse_retain_neg_hits = g_stat_sparse_neg_hits.load(std::memory_order_relaxed);
}

bool TryReplaySupplyDijkstraWitness(bool is_mode2,
                                    uint8_t* r14_out,
                                    const uint8_t* r8_graph,
                                    const uint8_t* r12_sys,
                                    const uint8_t* r9_start,
                                    int32_t num_provs) noexcept {
    if (!g_update_supply_hooked || !g_rebuild_rail_hooked ||
        !r14_out || !r8_graph || !r12_sys || !r9_start ||
        num_provs <= 0 || num_provs > kMaxDijkProvs) {
        return false;
    }

    if (*reinterpret_cast<const int32_t*>(r14_out + 0x10) != 0 ||
        *reinterpret_cast<const int32_t*>(r14_out + 0x30) != 0) {
        return false;
    }

    const uint32_t cidx = ResolveCountryIdxInternal(r12_sys);
    if (cidx >= kMaxCountries) return false;

    CountryDijkPwc* const slot = g_dijk_pwc[cidx][is_mode2 ? 1u : 0u].load(std::memory_order_acquire);
    if (!slot) {
        IncDijkMissBatched();
        return false;
    }
    BusyGuard guard(slot->busy);
    if (!guard.acquired || !slot->valid) {
        IncDijkMissBatched();
        return false;
    }

    const uint64_t cur_sess = g_session_epoch.load(std::memory_order_acquire);
    const uint64_t cur_full = g_supply_full_reset_epoch.load(std::memory_order_acquire);
    if (slot->session_epoch != cur_sess ||
        slot->full_reset_epoch != cur_full ||
        slot->is_mode2 != is_mode2 ||
        slot->num_provs != num_provs ||
        slot->r8_graph != r8_graph) {
        IncDijkMissBatched();
        return false;
    }

    uint8_t norm_start[32];
    std::memcpy(norm_start, r9_start, 32u);
    norm_start[0x1E] = 0u;
    norm_start[0x1F] = 0u;
    if (std::memcmp(slot->start_node, norm_start, 32u) != 0) {
        IncDijkMissBatched();
        return false;
    }

    const uint8_t* const cur_sea   = g_dijk_sea_dist_ptr ? *g_dijk_sea_dist_ptr : nullptr;
    const int64_t        cur_hca   = g_dijk_hub_cost_a   ? *g_dijk_hub_cost_a   : 0LL;
    const int64_t        cur_hcb   = g_dijk_hub_cost_b   ? *g_dijk_hub_cost_b   : 0LL;
    const int64_t        cur_nmul  = g_dijk_naval_mul    ? *g_dijk_naval_mul    : 0LL;
    const int64_t        cur_nadd  = g_dijk_naval_add    ? *g_dijk_naval_add    : 0LL;
    const int64_t        cur_nmin  = g_dijk_naval_min    ? *g_dijk_naval_min    : 0LL;
    if (slot->sea_obj != cur_sea || slot->hub_cost_a != cur_hca || slot->hub_cost_b != cur_hcb ||
        slot->naval_mul != cur_nmul || slot->naval_add != cur_nadd || slot->naval_min != cur_nmin) {
        IncDijkMissBatched();
        return false;
    }

    const int32_t* const sys_arr160 = *reinterpret_cast<const int32_t* const*>(r12_sys + 0x160);
    const int32_t        sys_cnt160 = *reinterpret_cast<const int32_t*>(r12_sys + 0x16C);
    if (sys_cnt160 < 0 || static_cast<size_t>(sys_cnt160) != slot->sys_arr160.size()) {
        IncDijkMissBatched();
        return false;
    }
    if (sys_cnt160 > 0 &&
        (!sys_arr160 || std::memcmp(sys_arr160, slot->sys_arr160.data(),
                                    static_cast<size_t>(sys_cnt160) * sizeof(int32_t)) != 0)) {
        IncDijkMissBatched();
        return false;
    }

    const auto* const hmap       = *reinterpret_cast<const PairI32* const*>(r14_out + 0x2C0);
    const int32_t     hub_cnt    = *reinterpret_cast<const int32_t*>(r14_out + 0x2CC);
    uint8_t* const    hubs       = *reinterpret_cast<uint8_t* const*>(r14_out + 0xB8);
    const int32_t     total_hubs = *reinterpret_cast<const int32_t*>(r14_out + 0xC4);
    if (hub_cnt < 0 || total_hubs < 0 || static_cast<size_t>(hub_cnt) != slot->hub_map.size()) {
        IncDijkMissBatched();
        return false;
    }
    if (hub_cnt > 0) {
        if (!hmap || !hubs ||
            std::memcmp(hmap, slot->hub_map.data(), static_cast<size_t>(hub_cnt) * sizeof(PairI32)) != 0) {
            IncDijkMissBatched();
            return false;
        }
        for (const DijkHubInputRec& hi : slot->hub_inputs) {
            if (hi.hub_idx < 0 || hi.hub_idx >= total_hubs) {
                IncDijkMissBatched();
                return false;
            }
            const uint8_t* const h = hubs + static_cast<int64_t>(hi.hub_idx) * 0xE8LL;
            if (*reinterpret_cast<const int32_t*>(h + 0x04) != hi.prov_id ||
                *reinterpret_cast<const int32_t*>(h + 0x08) != hi.hub_type ||
                *reinterpret_cast<const int64_t*>(h + 0x10) != hi.base10 ||
                *reinterpret_cast<const int64_t*>(h + 0x48) != hi.old48) {
                IncDijkMissBatched();
                return false;
            }
            const uint8_t is_loc = (*reinterpret_cast<const int32_t*>(h + 0x80) <= 0) ? 1u : 0u;
            if (is_loc != hi.is_local) {
                IncDijkMissBatched();
                return false;
            }
            if (hi.hub_type == 3 && *reinterpret_cast<const int64_t*>(h + 0x50) != hi.naval_cap_in) {
                IncDijkMissBatched();
                return false;
            }
        }
    }

    const uint8_t* const cost_buckets = *reinterpret_cast<const uint8_t* const*>(r12_sys + 0x90);
    const int32_t        cost_size    = *reinterpret_cast<const int32_t*>(r12_sys + 0x98);
    if (!(slot->all_hub_costs_zero && cost_buckets != nullptr && cost_size == 0)) {
        for (const DijkHubOutputRec& ho : slot->hub_outputs) {
            const uint64_t pair_u64 = static_cast<uint64_t>(static_cast<uint32_t>(ho.prov_id)) |
                                      (static_cast<uint64_t>(static_cast<uint32_t>(ho.hub_type)) << 32);
            if (EvalHubCostExact(r12_sys, pair_u64) != ho.f48) {
                IncDijkMissBatched();
                return false;
            }
        }
    }

    if (slot->any_settled_naval_hub) {
        const auto* const    nav1 = *reinterpret_cast<const PairI32* const*>(r14_out + 0x2F0);
        const int32_t        nc1  = *reinterpret_cast<const int32_t*>(r14_out + 0x2FC);
        const int32_t* const nav2 = *reinterpret_cast<const int32_t* const*>(r14_out + 0x278);
        const int32_t        nc2  = *reinterpret_cast<const int32_t*>(r14_out + 0x284);
        if (nc1 < 0 || nc2 < 0 ||
            static_cast<size_t>(nc1) != slot->nav_list1.size() ||
            static_cast<size_t>(nc2) != slot->nav_list2.size()) {
            IncDijkMissBatched();
            return false;
        }
        if (nc1 > 0 && (!nav1 || std::memcmp(nav1, slot->nav_list1.data(),
                                             static_cast<size_t>(nc1) * sizeof(PairI32)) != 0)) {
            IncDijkMissBatched();
            return false;
        }
        if (nc2 > 0 && (!nav2 || std::memcmp(nav2, slot->nav_list2.data(),
                                             static_cast<size_t>(nc2) * sizeof(int32_t)) != 0)) {
            IncDijkMissBatched();
            return false;
        }
        if (!slot->naval_hub_inputs.empty()) {
            if (!hubs) {
                IncDijkMissBatched();
                return false;
            }
            for (const DijkNavalHubInputRec& nhi : slot->naval_hub_inputs) {
                if (nhi.hub_idx < 0 || nhi.hub_idx >= total_hubs) {
                    IncDijkMissBatched();
                    return false;
                }
                const uint8_t* const nh = hubs + static_cast<int64_t>(nhi.hub_idx) * 0xE8LL;
                if (*reinterpret_cast<const int32_t*>(nh + 0x04) != nhi.prov_id ||
                    *reinterpret_cast<const int64_t*>(nh + 0x50) != nhi.naval_cap_in ||
                    *reinterpret_cast<const int64_t*>(nh + 0x48) != nhi.old48) {
                    IncDijkMissBatched();
                    return false;
                }
            }
        }
        const int16_t* const  arr230     = *reinterpret_cast<const int16_t* const*>(r14_out + 0x230);
        const int32_t         arr230_cnt = *reinterpret_cast<const int32_t*>(r14_out + 0x23C);
        const int16_t* const  arr248     = *reinterpret_cast<const int16_t* const*>(r14_out + 0x248);
        const int32_t         arr248_cnt = *reinterpret_cast<const int32_t*>(r14_out + 0x254);
        const uint16_t* const arr260     = *reinterpret_cast<const uint16_t* const*>(r14_out + 0x260);
        const int32_t         arr260_cnt = *reinterpret_cast<const int32_t*>(r14_out + 0x26C);
        if (!slot->naval_port_states.empty() &&
            (!arr230 || !arr248 || arr230_cnt <= 0 || arr248_cnt <= 0)) {
            IncDijkMissBatched();
            return false;
        }
        for (const DijkNavalPortStateRec& ps : slot->naval_port_states) {
            if (static_cast<int32_t>(ps.prov_id) >= arr230_cnt ||
                static_cast<int32_t>(ps.prov_id) >= arr248_cnt) {
                IncDijkMissBatched();
                return false;
            }
            const int16_t z230 = arr230[ps.prov_id];
            const int16_t z248 = arr248[ps.prov_id];
            if (z230 != ps.z230 || z248 != ps.z248) {
                IncDijkMissBatched();
                return false;
            }
            const int16_t z = (z230 >= 0) ? z230 : z248;
            if (z >= 0) {
                if (!arr260 || static_cast<int32_t>(z) >= arr260_cnt ||
                    arr260[static_cast<uint16_t>(z)] != ps.reg260) {
                    IncDijkMissBatched();
                    return false;
                }
            }
        }
    }

    const uint64_t cur_pres_ep = g_rail_presence_epoch.load(std::memory_order_acquire);
    const uint64_t cur_rail_ep = g_global_rail_epoch.load(std::memory_order_acquire);
    const int32_t  cur_osize   = *reinterpret_cast<const int32_t*>(r8_graph + 0xF8);
    if (slot->saved_global_rail_ep != cur_rail_ep ||
        slot->saved_presence_ep != cur_pres_ep ||
        slot->outer_graph_size != cur_osize) {
        for (const DijkRailWitnessRec& rw : slot->witness_rail_present) {
            if (g_rail_tracks[rw.prov_u].ver.load(std::memory_order_acquire) != rw.ver) {
                IncDijkMissBatched();
                return false;
            }
        }
        if (slot->saved_presence_ep != cur_pres_ep || slot->outer_graph_size != cur_osize) {
            for (const DijkRailWitnessRec& rw : slot->witness_rail_present) {
                if (!OuterRailGraphContains(r8_graph, static_cast<int32_t>(rw.prov_u))) {
                    IncDijkMissBatched();
                    return false;
                }
            }
            for (uint16_t abs_u : slot->witness_rail_absent) {
                if (OuterRailGraphContains(r8_graph, static_cast<int32_t>(abs_u))) {
                    IncDijkMissBatched();
                    return false;
                }
            }
        }
    }

    const uint8_t* const allow_arr = *reinterpret_cast<const uint8_t* const*>(r14_out + 0xD0);
    if (!slot->witness_req_zero.empty() || !slot->witness_req_nonzero.empty()) {
        if (!allow_arr) {
            IncDijkMissBatched();
            return false;
        }
        for (uint16_t p : slot->witness_req_zero) {
            if (allow_arr[p] != 0u) {
                IncDijkMissBatched();
                return false;
            }
        }
        for (uint16_t p : slot->witness_req_nonzero) {
            if (allow_arr[p] == 0u) {
                IncDijkMissBatched();
                return false;
            }
        }
    }

    if (!slot->arr148_hits.empty() && !g_fn_arr4_push) {
        IncDijkMissBatched();
        return false;
    }

    uint8_t* const rh24_buckets = *reinterpret_cast<uint8_t* const*>(r14_out + 0x08);
    const int32_t  rh24_mask    = *reinterpret_cast<const int32_t*>(r14_out + 0x14);
    const uint8_t  rh24_maxp    = r14_out[0x18];
    const bool     use_rh24_dir = slot->rh24_direct_ok && rh24_buckets != nullptr &&
                                  rh24_mask == slot->rh24_mask && rh24_maxp == slot->rh24_max_psl;
    if (!use_rh24_dir && !slot->rh24_slots.empty()) {
        IncDijkMissBatched();
        return false;
    }

    uint8_t* const rh12_buckets = *reinterpret_cast<uint8_t* const*>(r14_out + 0x28);
    const int32_t  rh12_mask    = *reinterpret_cast<const int32_t*>(r14_out + 0x34);
    const uint8_t  rh12_maxp    = r14_out[0x38];
    const bool     use_rh12_dir = slot->rh12_direct_ok && rh12_buckets != nullptr &&
                                  rh12_mask == slot->rh12_mask && rh12_maxp == slot->rh12_max_psl;
    if (!use_rh12_dir && !slot->rh12_slots.empty()) {
        IncDijkMissBatched();
        return false;
    }

    slot->saved_global_rail_ep = cur_rail_ep;
    slot->saved_presence_ep    = cur_pres_ep;
    slot->outer_graph_size     = cur_osize;

    *reinterpret_cast<int32_t*>(r14_out + 0x154) = 0;
    *reinterpret_cast<int32_t*>(r14_out + 0x144) = slot->settled_count;

    for (int32_t u_i32 : slot->arr148_hits) {
        g_fn_arr4_push(r14_out + 0x148, &u_i32);
    }

    for (const DijkHubOutputRec& ho : slot->hub_outputs) {
        uint8_t* const h = hubs + static_cast<int64_t>(ho.hub_idx) * 0xE8LL;
        *reinterpret_cast<int64_t*>(h + 0x18) = ho.f18;
        *reinterpret_cast<int64_t*>(h + 0x20) = ho.f20;
        *reinterpret_cast<int64_t*>(h + 0x38) = ho.f38;
        *reinterpret_cast<int64_t*>(h + 0x40) = ho.f40;
        *reinterpret_cast<int64_t*>(h + 0x48) = ho.f48;
        *reinterpret_cast<int64_t*>(h + 0x78) = ho.f78;
        *reinterpret_cast<int64_t*>(h + 0x88) = ho.f88;
        *reinterpret_cast<int32_t*>(h + 0x90) = ho.f90;
        *reinterpret_cast<int32_t*>(h + 0x94) = ho.f94;
        *reinterpret_cast<int64_t*>(h + 0x98) = ho.f98;
    }

    if (use_rh24_dir) {
        for (const DijkRh24SlotRec& r : slot->rh24_slots) {
            uint8_t* const b = rh24_buckets + static_cast<int64_t>(r.slot_idx) * 0x18LL;
            *reinterpret_cast<uint32_t*>(b + 0x00) = r.hash;
            b[4] = r.psl;
            *reinterpret_cast<int32_t*>(b + 0x08) = r.key;
            *reinterpret_cast<int64_t*>(b + 0x10) = r.val;
        }
        *reinterpret_cast<int32_t*>(r14_out + 0x10) = slot->rh24_size;
    }

    if (use_rh12_dir) {
        for (const DijkRh12SlotRec& r : slot->rh12_slots) {
            uint8_t* const b = rh12_buckets + static_cast<int64_t>(r.slot_idx) * 12LL;
            b[0] = r.psl;
            *reinterpret_cast<int32_t*>(b + 0x04) = r.key;
            *reinterpret_cast<int32_t*>(b + 0x08) = r.val;
        }
        *reinterpret_cast<int32_t*>(r14_out + 0x30) = slot->rh12_size;
    }

    thread_local uint32_t t_dijk_hits = 0u;
    const uint32_t dh = ++t_dijk_hits;
    if (dh == 1u) {
        g_stat_dijk_hits.fetch_add(1u, std::memory_order_relaxed);
        g_stat_dijk_replays.fetch_add(1u, std::memory_order_relaxed);
    } else if (dh >= 65u) {
        g_stat_dijk_hits.fetch_add(64u, std::memory_order_relaxed);
        g_stat_dijk_replays.fetch_add(64u, std::memory_order_relaxed);
        t_dijk_hits = 1u;
    }
    return true;
}

bool DijkWitnessCapture::Begin(bool is_mode2,
                               uint8_t* r14_out,
                               const uint8_t* r8_graph,
                               const uint8_t* r12_sys,
                               const uint8_t* r9_start,
                               int32_t num_provs) noexcept {
    active_ = false;
    if (!g_update_supply_hooked || !g_rebuild_rail_hooked ||
        !r14_out || !r8_graph || !r12_sys || !r9_start ||
        num_provs <= 0 || num_provs > kMaxDijkProvs) {
        return false;
    }

    if (*reinterpret_cast<const int32_t*>(r14_out + 0x10) != 0 ||
        *reinterpret_cast<const int32_t*>(r14_out + 0x30) != 0) {
        return false;
    }

    const uint32_t cidx = ResolveCountryIdxInternal(r12_sys);
    if (cidx >= kMaxCountries) return false;

    const int32_t hub_cnt    = *reinterpret_cast<const int32_t*>(r14_out + 0x2CC);
    const int32_t sys_cnt    = *reinterpret_cast<const int32_t*>(r12_sys + 0x16C);
    const int32_t total_hubs = *reinterpret_cast<const int32_t*>(r14_out + 0xC4);
    const int32_t nc1        = *reinterpret_cast<const int32_t*>(r14_out + 0x2FC);
    const int32_t nc2        = *reinterpret_cast<const int32_t*>(r14_out + 0x284);
    if (hub_cnt < 0 || hub_cnt > 16384 ||
        sys_cnt < 0 || sys_cnt > 16384 ||
        total_hubs < 0 || total_hubs > 32768 ||
        nc1 < 0 || nc2 < 0 || (nc1 + nc2) > 16384) {
        return false;
    }

    TlsDijkCaptureBuf& cap = t_dijk_cap;
    const uint32_t pdim = static_cast<uint32_t>(num_provs);
    if (!cap.dedup_zero.Reset(pdim) || !cap.dedup_nonzero.Reset(pdim) || !cap.dedup_port.Reset(pdim)) {
        return false;
    }

    cap.cidx                  = cidx;
    cap.is_mode2              = is_mode2;
    cap.any_settled_naval_hub = false;
    cap.used_naval_csr        = false;
    cap.session_epoch         = g_session_epoch.load(std::memory_order_acquire);
    cap.full_reset_epoch      = g_supply_full_reset_epoch.load(std::memory_order_acquire);
    cap.saved_global_rail_ep  = g_global_rail_epoch.load(std::memory_order_acquire);
    cap.saved_presence_ep     = g_rail_presence_epoch.load(std::memory_order_acquire);
    cap.r8_graph              = r8_graph;
    cap.outer_graph_size      = *reinterpret_cast<const int32_t*>(r8_graph + 0xF8);
    cap.num_provs             = num_provs;
    std::memcpy(cap.start_node, r9_start, 32u);
    cap.start_node[0x1E]      = 0u;
    cap.start_node[0x1F]      = 0u;
    cap.sea_obj               = g_dijk_sea_dist_ptr ? *g_dijk_sea_dist_ptr : nullptr;
    cap.hub_cost_a            = g_dijk_hub_cost_a   ? *g_dijk_hub_cost_a   : 0LL;
    cap.hub_cost_b            = g_dijk_hub_cost_b   ? *g_dijk_hub_cost_b   : 0LL;
    cap.naval_mul             = g_dijk_naval_mul    ? *g_dijk_naval_mul    : 0LL;
    cap.naval_add             = g_dijk_naval_add    ? *g_dijk_naval_add    : 0LL;
    cap.naval_min             = g_dijk_naval_min    ? *g_dijk_naval_min    : 0LL;

    try {
        cap.sys_arr160.resize(static_cast<size_t>(sys_cnt));
        if (sys_cnt > 0) {
            const int32_t* const s160 = *reinterpret_cast<const int32_t* const*>(r12_sys + 0x160);
            if (!s160) return false;
            std::memcpy(cap.sys_arr160.data(), s160, static_cast<size_t>(sys_cnt) * sizeof(int32_t));
        }

        cap.hub_map.resize(static_cast<size_t>(hub_cnt));
        cap.hub_inputs.clear();
        const uint8_t* const hubs = *reinterpret_cast<const uint8_t* const*>(r14_out + 0xB8);
        cap.hubs_base  = hubs;
        cap.total_hubs = total_hubs;
        if (hub_cnt > 0) {
            const auto* const hmap = *reinterpret_cast<const PairI32* const*>(r14_out + 0x2C0);
            if (!hmap || !hubs || total_hubs <= 0) return false;
            if (!cap.dedup_hub.Reset(static_cast<uint32_t>(total_hubs))) return false;
            std::memcpy(cap.hub_map.data(), hmap, static_cast<size_t>(hub_cnt) * sizeof(PairI32));
        }

        cap.nav_list1.clear();
        cap.nav_list2.clear();
        cap.pre_naval_hub_inputs.clear();
        if ((nc1 + nc2) > 0) {
            const auto* const    nav1 = *reinterpret_cast<const PairI32* const*>(r14_out + 0x2F0);
            const int32_t* const nav2 = *reinterpret_cast<const int32_t* const*>(r14_out + 0x278);
            if ((nc1 > 0 && !nav1) || (nc2 > 0 && !nav2) || !hubs || total_hubs <= 0) {
                return false;
            }
            if (nc1 > 0) {
                cap.nav_list1.assign(nav1, nav1 + nc1);
            }
            if (nc2 > 0) {
                cap.nav_list2.assign(nav2, nav2 + nc2);
            }
            if (!cap.dedup_nhub.Reset(static_cast<uint32_t>(total_hubs))) {
                return false;
            }
            auto snap_nhub = [&](int32_t nh_idx) {
                if (nh_idx < 0 || nh_idx >= total_hubs) return;
                if (!cap.dedup_nhub.MarkOnce(static_cast<uint32_t>(nh_idx))) return;
                const uint8_t* const nh = hubs + static_cast<int64_t>(nh_idx) * 0xE8LL;
                cap.pre_naval_hub_inputs.push_back(DijkNavalHubInputRec{
                    nh_idx,
                    *reinterpret_cast<const int32_t*>(nh + 0x04),
                    *reinterpret_cast<const int64_t*>(nh + 0x50),
                    *reinterpret_cast<const int64_t*>(nh + 0x48)
                });
            };
            for (const PairI32& p : cap.nav_list1) snap_nhub(p.second);
            for (int32_t nh_idx : cap.nav_list2)   snap_nhub(nh_idx);
        }

        cap.settled_local_hubs.clear();
        cap.arr148_hits.clear();
        cap.witness_rail_present.clear();
        cap.witness_rail_absent.clear();
        cap.witness_req_zero.clear();
        cap.witness_req_nonzero.clear();
        cap.settled_naval_provs.clear();
    } catch (...) {
        return false;
    }

    active_ = true;
    return true;
}

void DijkWitnessCapture::NoteSettledLocalHub(int32_t hub_idx, bool pushed_arr148, int32_t prov_u) noexcept {
    if (!active_) return;
    TlsDijkCaptureBuf& cap = t_dijk_cap;
    if (!cap.hubs_base || hub_idx < 0 || hub_idx >= cap.total_hubs) {
        active_ = false;
        return;
    }
    try {
        if (cap.dedup_hub.MarkOnce(static_cast<uint32_t>(hub_idx))) {
            const uint8_t* const h = cap.hubs_base + static_cast<int64_t>(hub_idx) * 0xE8LL;
            DijkHubInputRec rec{};
            rec.hub_idx      = hub_idx;
            rec.prov_id      = *reinterpret_cast<const int32_t*>(h + 0x04);
            rec.hub_type     = *reinterpret_cast<const int32_t*>(h + 0x08);
            rec.is_local     = (*reinterpret_cast<const int32_t*>(h + 0x80) <= 0) ? 1u : 0u;
            rec.base10       = *reinterpret_cast<const int64_t*>(h + 0x10);
            rec.old48        = *reinterpret_cast<const int64_t*>(h + 0x48);
            rec.naval_cap_in = (rec.hub_type == 3) ? *reinterpret_cast<const int64_t*>(h + 0x50) : 0LL;
            cap.hub_inputs.push_back(rec);
        }
        cap.settled_local_hubs.push_back(hub_idx);
        if (pushed_arr148) {
            cap.arr148_hits.push_back(prov_u);
        }
    } catch (...) {
        active_ = false;
    }
}

void DijkWitnessCapture::NoteSettledNonLocalHub(int32_t hub_idx) noexcept {
    if (!active_) return;
    TlsDijkCaptureBuf& cap = t_dijk_cap;
    if (!cap.hubs_base || hub_idx < 0 || hub_idx >= cap.total_hubs) {
        active_ = false;
        return;
    }
    try {
        if (cap.dedup_hub.MarkOnce(static_cast<uint32_t>(hub_idx))) {
            const uint8_t* const h = cap.hubs_base + static_cast<int64_t>(hub_idx) * 0xE8LL;
            DijkHubInputRec rec{};
            rec.hub_idx      = hub_idx;
            rec.prov_id      = *reinterpret_cast<const int32_t*>(h + 0x04);
            rec.hub_type     = *reinterpret_cast<const int32_t*>(h + 0x08);
            rec.is_local     = (*reinterpret_cast<const int32_t*>(h + 0x80) <= 0) ? 1u : 0u;
            rec.base10       = *reinterpret_cast<const int64_t*>(h + 0x10);
            rec.old48        = *reinterpret_cast<const int64_t*>(h + 0x48);
            rec.naval_cap_in = (rec.hub_type == 3) ? *reinterpret_cast<const int64_t*>(h + 0x50) : 0LL;
            cap.hub_inputs.push_back(rec);
        }
    } catch (...) {
        active_ = false;
    }
}

void DijkWitnessCapture::NoteRailLookup(uint16_t u, bool found_outer) noexcept {
    if (!active_) return;
    try {
        if (found_outer) {
            const uint64_t ver = g_rail_tracks[u].ver.load(std::memory_order_acquire);
            t_dijk_cap.witness_rail_present.push_back(DijkRailWitnessRec{u, {0u, 0u, 0u}, ver});
        } else {
            t_dijk_cap.witness_rail_absent.push_back(u);
        }
    } catch (...) {
        active_ = false;
    }
}

void DijkWitnessCapture::NoteAllowBlocked(int32_t req_prov) noexcept {
    if (!active_) return;
    if (req_prov < 0 || req_prov >= t_dijk_cap.num_provs) {
        active_ = false;
        return;
    }
    if (t_dijk_cap.dedup_zero.MarkOnce(static_cast<uint32_t>(req_prov))) {
        try {
            t_dijk_cap.witness_req_zero.push_back(static_cast<uint16_t>(req_prov));
        } catch (...) {
            active_ = false;
        }
    }
}

void DijkWitnessCapture::NoteAllowPassed(int32_t req_prov) noexcept {
    if (!active_) return;
    if (req_prov < 0 || req_prov >= t_dijk_cap.num_provs) {
        active_ = false;
        return;
    }
    if (t_dijk_cap.dedup_nonzero.MarkOnce(static_cast<uint32_t>(req_prov))) {
        try {
            t_dijk_cap.witness_req_nonzero.push_back(static_cast<uint16_t>(req_prov));
        } catch (...) {
            active_ = false;
        }
    }
}

void DijkWitnessCapture::NoteNavalHubSettled(uint16_t u, bool used_naval_csr) noexcept {
    if (!active_) return;
    t_dijk_cap.any_settled_naval_hub = true;
    if (used_naval_csr) {
        t_dijk_cap.used_naval_csr = true;
    }
    try {
        t_dijk_cap.settled_naval_provs.push_back(u);
    } catch (...) {
        active_ = false;
    }
}

void DijkWitnessCapture::Commit(uint8_t* r14_out,
                                const uint8_t* /*r8_graph*/,
                                const uint8_t* /*r12_sys*/,
                                int32_t settled_count) noexcept {
    if (!active_ || !r14_out) return;
    active_ = false;

    TlsDijkCaptureBuf& cap = t_dijk_cap;
    if (g_session_epoch.load(std::memory_order_acquire) != cap.session_epoch ||
        g_supply_full_reset_epoch.load(std::memory_order_acquire) != cap.full_reset_epoch) {
        return;
    }

    CountryDijkPwc* const slot = GetOrCreateDijkPwc(cap.cidx, cap.is_mode2);
    if (!slot) return;
    BusyGuard guard(slot->busy);
    if (!guard.acquired) return;

    const uint8_t* const hubs = *reinterpret_cast<const uint8_t* const*>(r14_out + 0xB8);

    try {
        slot->valid                 = false;
        slot->is_mode2              = cap.is_mode2;
        slot->any_settled_naval_hub = cap.any_settled_naval_hub;
        slot->used_naval_csr        = cap.used_naval_csr;
        slot->session_epoch         = cap.session_epoch;
        slot->full_reset_epoch      = cap.full_reset_epoch;
        slot->saved_global_rail_ep  = cap.saved_global_rail_ep;
        slot->saved_presence_ep     = cap.saved_presence_ep;
        slot->r8_graph              = cap.r8_graph;
        slot->outer_graph_size      = cap.outer_graph_size;
        slot->num_provs             = cap.num_provs;
        std::memcpy(slot->start_node, cap.start_node, 32u);
        slot->sea_obj               = cap.sea_obj;
        slot->hub_cost_a            = cap.hub_cost_a;
        slot->hub_cost_b            = cap.hub_cost_b;
        slot->naval_mul             = cap.naval_mul;
        slot->naval_add             = cap.naval_add;
        slot->naval_min             = cap.naval_min;

        slot->sys_arr160            = cap.sys_arr160;
        slot->hub_map               = cap.hub_map;
        slot->hub_inputs            = cap.hub_inputs;
        slot->witness_rail_present  = cap.witness_rail_present;
        slot->witness_rail_absent   = cap.witness_rail_absent;
        slot->witness_req_zero      = cap.witness_req_zero;
        slot->witness_req_nonzero   = cap.witness_req_nonzero;
        slot->settled_count         = settled_count;
        slot->arr148_hits           = cap.arr148_hits;

        slot->hub_outputs.clear();
        slot->hub_outputs.reserve(cap.settled_local_hubs.size());
        if (!cap.settled_local_hubs.empty() && !hubs) return;
        bool all_zero = true;
        for (int32_t hidx : cap.settled_local_hubs) {
            const uint8_t* const h = hubs + static_cast<int64_t>(hidx) * 0xE8LL;
            DijkHubOutputRec ho{};
            ho.hub_idx  = hidx;
            ho.prov_id  = *reinterpret_cast<const int32_t*>(h + 0x04);
            ho.hub_type = *reinterpret_cast<const int32_t*>(h + 0x08);
            ho.f18      = *reinterpret_cast<const int64_t*>(h + 0x18);
            ho.f20      = *reinterpret_cast<const int64_t*>(h + 0x20);
            ho.f38      = *reinterpret_cast<const int64_t*>(h + 0x38);
            ho.f40      = *reinterpret_cast<const int64_t*>(h + 0x40);
            ho.f48      = *reinterpret_cast<const int64_t*>(h + 0x48);
            ho.f78      = *reinterpret_cast<const int64_t*>(h + 0x78);
            ho.f88      = *reinterpret_cast<const int64_t*>(h + 0x88);
            ho.f90      = *reinterpret_cast<const int32_t*>(h + 0x90);
            ho.f94      = *reinterpret_cast<const int32_t*>(h + 0x94);
            ho.f98      = *reinterpret_cast<const int64_t*>(h + 0x98);
            if (ho.f48 != 0LL) all_zero = false;
            slot->hub_outputs.push_back(ho);
        }
        slot->all_hub_costs_zero = all_zero;

        slot->nav_list1.clear();
        slot->nav_list2.clear();
        slot->naval_hub_inputs.clear();
        slot->naval_port_states.clear();
        if (cap.any_settled_naval_hub) {
            slot->nav_list1        = cap.nav_list1;
            slot->nav_list2        = cap.nav_list2;
            slot->naval_hub_inputs = cap.pre_naval_hub_inputs;

            const int16_t* const  arr230     = *reinterpret_cast<const int16_t* const*>(r14_out + 0x230);
            const int32_t         arr230_cnt = *reinterpret_cast<const int32_t*>(r14_out + 0x23C);
            const int16_t* const  arr248     = *reinterpret_cast<const int16_t* const*>(r14_out + 0x248);
            const int32_t         arr248_cnt = *reinterpret_cast<const int32_t*>(r14_out + 0x254);
            const uint16_t* const arr260     = *reinterpret_cast<const uint16_t* const*>(r14_out + 0x260);
            const int32_t         arr260_cnt = *reinterpret_cast<const int32_t*>(r14_out + 0x26C);
            if (!arr230 || !arr248 || arr230_cnt <= 0 || arr248_cnt <= 0) return;

            bool port_bounds_ok = true;
            auto record_port = [&](int32_t pid) {
                if (pid < 0 || pid >= cap.num_provs) return;
                if (!cap.dedup_port.MarkOnce(static_cast<uint32_t>(pid))) return;
                if (pid >= arr230_cnt || pid >= arr248_cnt) {
                    port_bounds_ok = false;
                    return;
                }
                const int16_t z230 = arr230[pid];
                const int16_t z248 = arr248[pid];
                const int16_t z    = (z230 >= 0) ? z230 : z248;
                if (z >= 0 && (!arr260 || static_cast<int32_t>(z) >= arr260_cnt)) {
                    port_bounds_ok = false;
                    return;
                }
                const uint16_t reg = (z >= 0) ? arr260[static_cast<uint16_t>(z)] : 0u;
                slot->naval_port_states.push_back(DijkNavalPortStateRec{
                    static_cast<uint16_t>(pid), z230, z248, reg
                });
            };
            for (uint16_t u : cap.settled_naval_provs) {
                record_port(static_cast<int32_t>(u));
            }
            if (cap.used_naval_csr) {
                for (const DijkNavalHubInputRec& nhi : cap.pre_naval_hub_inputs) {
                    record_port(nhi.prov_id);
                }
            }
            if (!port_bounds_ok) return;
        }

        slot->rh24_slots.clear();
        slot->rh24_direct_ok = false;
        {
            const uint8_t* const buckets = *reinterpret_cast<const uint8_t* const*>(r14_out + 0x08);
            const int32_t        sz      = *reinterpret_cast<const int32_t*>(r14_out + 0x10);
            const int32_t        mask    = *reinterpret_cast<const int32_t*>(r14_out + 0x14);
            const uint8_t        maxp    = r14_out[0x18];
            slot->rh24_size    = sz;
            slot->rh24_mask    = mask;
            slot->rh24_max_psl = maxp;
            if (sz == 0) {
                slot->rh24_direct_ok = true;
            } else if (buckets && sz > 0 && mask >= 0) {
                const uint32_t total = static_cast<uint32_t>(mask) + 1u + static_cast<uint32_t>(maxp);
                slot->rh24_slots.reserve(static_cast<size_t>(sz));
                for (uint32_t i = 0u; i < total; ++i) {
                    const uint8_t* const b = buckets + static_cast<int64_t>(i) * 0x18LL;
                    if (b[4] != 0u) {
                        slot->rh24_slots.push_back(DijkRh24SlotRec{
                            i,
                            *reinterpret_cast<const uint32_t*>(b + 0x00),
                            b[4],
                            {0u, 0u, 0u},
                            *reinterpret_cast<const int32_t*>(b + 0x08),
                            *reinterpret_cast<const int64_t*>(b + 0x10)
                        });
                    }
                }
                if (static_cast<int32_t>(slot->rh24_slots.size()) != sz) {
                    return;
                }
                slot->rh24_direct_ok = true;
            } else {
                return;
            }
        }

        slot->rh12_slots.clear();
        slot->rh12_direct_ok = false;
        {
            const uint8_t* const buckets = *reinterpret_cast<const uint8_t* const*>(r14_out + 0x28);
            const int32_t        sz      = *reinterpret_cast<const int32_t*>(r14_out + 0x30);
            const int32_t        mask    = *reinterpret_cast<const int32_t*>(r14_out + 0x34);
            const uint8_t        maxp    = r14_out[0x38];
            slot->rh12_size    = sz;
            slot->rh12_mask    = mask;
            slot->rh12_max_psl = maxp;
            if (sz == 0) {
                slot->rh12_direct_ok = true;
            } else if (buckets && sz > 0 && mask >= 0) {
                const uint32_t total = static_cast<uint32_t>(mask) + 1u + static_cast<uint32_t>(maxp);
                slot->rh12_slots.reserve(static_cast<size_t>(sz));
                for (uint32_t i = 0u; i < total; ++i) {
                    const uint8_t* const b = buckets + static_cast<int64_t>(i) * 12LL;
                    if (b[0] != 0u) {
                        slot->rh12_slots.push_back(DijkRh12SlotRec{
                            i, b[0], {0u, 0u, 0u},
                            *reinterpret_cast<const int32_t*>(b + 0x04),
                            *reinterpret_cast<const int32_t*>(b + 0x08)
                        });
                    }
                }
                if (static_cast<int32_t>(slot->rh12_slots.size()) != sz) {
                    return;
                }
                slot->rh12_direct_ok = true;
            } else {
                return;
            }
        }

        slot->valid = true;
    } catch (...) {
        slot->valid = false;
    }
}

uint32_t ResolveSupplyCountryIndex(const void* ctry_ctx) noexcept {
    return ResolveCountryIdxInternal(reinterpret_cast<const uint8_t*>(ctry_ctx));
}

bool TrySkipNavalSupplyScatter(void* work,
                               const int16_t* region_zone,
                               const int16_t* region_avoid,
                               uint32_t num_regions,
                               uint32_t cidx) noexcept {
    return TrySkipNavalSupplyScatterImpl(
        work, region_zone, sizeof(int16_t), region_avoid, sizeof(int16_t), num_regions, cidx);
}

bool TrySkipNavalSupplyScatter(void* work,
                               const uint16_t* region_zone,
                               const uint8_t* region_avoid,
                               uint32_t num_regions,
                               uint32_t cidx) noexcept {
    return TrySkipNavalSupplyScatterImpl(
        work, region_zone, sizeof(uint16_t), region_avoid, sizeof(uint8_t), num_regions, cidx);
}

bool TryTlsSupplyMemoProbe(const void* memo_map, uint32_t key, int64_t& out_val) noexcept {
    if (!memo_map) return false;
    TlsSupplyMemoState& s = t_tls_memo;
    if (s.depth != 1u || s.bypassed || s.bound_map != memo_map || key >= s.cap) {
        return false;
    }
    if (s.stamps[key] == s.gen) {
        const int64_t v = s.vals[key];
        if (v != kMemoSentinel) {
            ++s.local_hits;
            out_val = v;
            return true;
        }
    }
    return false;
}

bool TryTlsSupplyMemoLookup(void* memo_map, uint32_t key, int64_t** out_slot) noexcept {
    if (!memo_map || !out_slot) return false;
    TlsSupplyMemoState& s = t_tls_memo;
    if (s.depth != 1u || s.bypassed) return false;

    if (s.bound_map == nullptr) {
        const auto* const m = reinterpret_cast<const uint8_t*>(memo_map);
        const int32_t m_sz   = *reinterpret_cast<const int32_t*>(m + 0x10);
        const int32_t m_mask = *reinterpret_cast<const int32_t*>(m + 0x14);
        if (m_sz != 0 || m_mask != 0) {
            s.bypassed = true;
            g_stat_memo_fallbacks.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        s.bound_map = memo_map;
    } else if (s.bound_map != memo_map) {
        return false;
    }

    if (key >= s.cap) {
        s.bypassed = true;
        g_stat_memo_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    if (s.stamps[key] == s.gen) {
        ++s.local_hits;
        *out_slot = &s.vals[key];
        return true;
    }

    ++s.local_miss;
    s.stamps[key] = s.gen;
    s.vals[key]   = kMemoSentinel;
    *out_slot     = &s.vals[key];
    return true;
}

namespace {

void CleanupTrackedSparseSlotOnReject(uint8_t* self) noexcept {
    if (!self || g_sparse_retain_active_cnt.load(std::memory_order_acquire) <= 0) return;
    SparseRetainSlot* const slot = FindActiveSparseSlotLocked(reinterpret_cast<uintptr_t>(self));
    if (!slot) return;
    const uint64_t cur_sess   = g_session_epoch.load(std::memory_order_acquire);
    const uint64_t slot_sess  = slot->session_epoch.load(std::memory_order_relaxed);
    uint8_t* const prev_dense = slot->dense_ptr.load(std::memory_order_relaxed);
    const int32_t  prev_hwm   = slot->retained_hwm.load(std::memory_order_relaxed);
    uint8_t* const dense      = *reinterpret_cast<uint8_t* const*>(self + 0x18);
    const int32_t  cap        = *reinterpret_cast<const int32_t*>(self + 0x20);
    const int32_t  n          = *reinterpret_cast<const int32_t*>(self + 0x24);
    if (slot_sess == cur_sess && dense != nullptr && dense == prev_dense &&
        prev_hwm > 0 && cap >= prev_hwm) {
        const int32_t start_j = (n >= 0 && n <= prev_hwm) ? n : 0;
        for (int32_t j = start_j; j < prev_hwm; ++j) {
            DestroySparseElemInner(dense + static_cast<int64_t>(j) * 0xD8LL);
        }
    }
    ClearLockedSparseSlot(slot, true);
}

}

bool TryFastRetainResetSparseData(void* sparse_data) noexcept {
    if (!sparse_data) {
        return false;
    }
    auto* const self = reinterpret_cast<uint8_t*>(sparse_data);
    if (!g_sparse_lookup_hooked || !g_supply_prov_range_dtor_hooked ||
        !g_gamestate_slot || !(*g_gamestate_slot) ||
        !g_fn_arr4_resize || !g_pdx_new_del_alloc || !g_small_alloc_vtbl) {
        CleanupTrackedSparseSlotOnReject(self);
        return false;
    }

    int32_t* const idx_map  = *reinterpret_cast<int32_t* const*>(self + 0x00);
    uint8_t* const dense    = *reinterpret_cast<uint8_t* const*>(self + 0x18);
    const int32_t  cap      = *reinterpret_cast<const int32_t*>(self + 0x20);
    const int32_t  n        = *reinterpret_cast<const int32_t*>(self + 0x24);
    if (!idx_map || n < 0 || cap < 0 || n > cap || cap > 65536 || (n > 0 && !dense)) {
        CleanupTrackedSparseSlotOnReject(self);
        return false;
    }

    bool was_active = false;
    SparseRetainSlot* const slot = FindOrClaimSparseSlotLocked(reinterpret_cast<uintptr_t>(self), was_active);
    if (!slot) {
        CleanupTrackedSparseSlotOnReject(self);
        return false;
    }

    const uint64_t cur_sess   = g_session_epoch.load(std::memory_order_acquire);
    const uint64_t prev_sess  = slot->session_epoch.load(std::memory_order_relaxed);
    uint8_t* const prev_dense = slot->dense_ptr.load(std::memory_order_relaxed);
    int32_t        prev_hwm   = (prev_dense == dense && dense != nullptr && prev_sess == cur_sess)
                                    ? slot->retained_hwm.load(std::memory_order_relaxed)
                                    : 0;
    if (prev_hwm < 0 || prev_hwm > cap) prev_hwm = 0;

    int32_t new_hwm = n;
    for (int32_t i = 0; i < n; ++i) {
        uint8_t* const elem = dense + static_cast<int64_t>(i) * 0xD8LL;
        if (i + 2 < n) {
            _mm_prefetch(reinterpret_cast<const char*>(elem + 2 * 0xD8), _MM_HINT_T0);
        }
        const uint16_t k = *reinterpret_cast<const uint16_t*>(elem + 0x00);
        idx_map[k] = -1;

        const bool alloc_ok =
            (*reinterpret_cast<const void* const*>(elem + 0x28) == g_pdx_new_del_alloc) &&
            (*reinterpret_cast<const void* const*>(elem + 0x40) == elem + 0x48) &&
            (*reinterpret_cast<const void* const*>(elem + 0x48) == g_small_alloc_vtbl) &&
            (*reinterpret_cast<const void* const*>(elem + 0xD0) == g_pdx_new_del_alloc);
        if (!alloc_ok) {
            const int32_t destroy_end = (prev_hwm > n) ? prev_hwm : n;
            for (int32_t j = i; j < destroy_end; ++j) {
                uint8_t* const ej = dense + static_cast<int64_t>(j) * 0xD8LL;
                if (j < n) {
                    idx_map[*reinterpret_cast<const uint16_t*>(ej + 0x00)] = -1;
                }
                DestroySparseElemInner(ej);
            }
            new_hwm = i;
            prev_hwm = i;
            break;
        }

        if (*reinterpret_cast<const int32_t*>(elem + 0x20) > 4096) {
            void* const p18 = *reinterpret_cast<void**>(elem + 0x18);
            if (p18) {
                FastPdxAllocFree(*reinterpret_cast<void**>(elem + 0x28), p18);
                *reinterpret_cast<void**>(elem + 0x18)   = nullptr;
                *reinterpret_cast<int32_t*>(elem + 0x20) = 0;
            }
        }
        void* const p30 = *reinterpret_cast<void**>(elem + 0x30);
        if (p30 != elem + 0x50 && *reinterpret_cast<const int32_t*>(elem + 0x38) > 256) {
            if (p30) {
                FastPdxAllocFree(*reinterpret_cast<void**>(elem + 0x40), p30);
            }
            *reinterpret_cast<void**>(elem + 0x30)   = elem + 0x50;
            *reinterpret_cast<int32_t*>(elem + 0x38) = 8;
        }

        *reinterpret_cast<uint64_t*>(elem + 0x00) = 0ULL;
        *reinterpret_cast<uint64_t*>(elem + 0x08) = 0ULL;
        *reinterpret_cast<int64_t*>(elem + 0x10)  = -1LL;
        *reinterpret_cast<int32_t*>(elem + 0x24)  = 0;
        *reinterpret_cast<int32_t*>(elem + 0x3C)  = 0;
    }

    if (prev_hwm > new_hwm && dense != nullptr) {
        for (int32_t j = new_hwm; j < prev_hwm; ++j) {
            DestroySparseElemInner(dense + static_cast<int64_t>(j) * 0xD8LL);
        }
        g_stat_sparse_retain_trimmed.fetch_add(
            static_cast<uint64_t>(prev_hwm - new_hwm), std::memory_order_relaxed);
    }

    if (new_hwm > 0 && dense != nullptr) {
        const uint32_t seq0 = slot->seq.load(std::memory_order_relaxed);
        slot->seq.store(seq0 + 1u, std::memory_order_release);
        slot->dense_ptr.store(dense, std::memory_order_relaxed);
        slot->dense_cap.store(cap, std::memory_order_relaxed);
        slot->retained_hwm.store(new_hwm, std::memory_order_relaxed);
        slot->session_epoch.store(cur_sess, std::memory_order_relaxed);
        slot->seq.store(seq0 + 2u, std::memory_order_release);
        slot->state.store(2u, std::memory_order_release);
        if (!was_active) {
            g_sparse_retain_active_cnt.fetch_add(1, std::memory_order_release);
            g_sparse_set_gen[SparseSetIdxOfSlot(slot)].gen.fetch_add(1u, std::memory_order_acq_rel);
        }
    } else {
        ClearLockedSparseSlot(slot, was_active);
    }

    *reinterpret_cast<int32_t*>(self + 0x24) = 0;
    *reinterpret_cast<int32_t*>(self + 0x3C) = 0;
    *reinterpret_cast<int32_t*>(self + 0x54) = 0;

    const uint8_t* const gs = *g_gamestate_slot;
    const int32_t neg1 = -1;
    g_fn_arr4_resize(self + 0x48, *reinterpret_cast<const int32_t*>(gs + 0x2D4), &neg1);
    *reinterpret_cast<int32_t*>(self + 0x6C) = 0;
    g_fn_arr4_resize(self + 0x60, *reinterpret_cast<const int32_t*>(gs + 0x2EC), &neg1);
    *reinterpret_cast<int32_t*>(self + 0x3C) = 0;

    thread_local uint32_t t_sp_resets = 0u;
    IncBatched<64u>(g_stat_sparse_retain_resets, t_sp_resets);
    return true;
}

struct SparseTlsCacheEntry {
    uintptr_t ptr      = 0u;
    uint64_t  set_gen  = 0u;
    int32_t   slot_idx = -1;
};

bool TryFastInitRetainedSparseSlot(void* sparse_data, int32_t sz, int32_t key) noexcept {
    if (!sparse_data || sz < 0) return false;
    if (g_sparse_retain_active_cnt.load(std::memory_order_acquire) <= 0) {
        IncSparseNegHitBatched();
        return false;
    }

    auto* const self  = reinterpret_cast<uint8_t*>(sparse_data);
    uint8_t* const dense = *reinterpret_cast<uint8_t* const*>(self + 0x18);
    if (!dense) return false;

    const uintptr_t self_u   = reinterpret_cast<uintptr_t>(self);
    const uint64_t  cur_sess = g_session_epoch.load(std::memory_order_acquire);

    thread_local SparseTlsCacheEntry t_sp_cache[2]{};
    thread_local uint8_t t_sp_rr = 0u;

    const SparseRetainSlot* found = nullptr;
    for (uint32_t c = 0u; c < 2u; ++c) {
        SparseTlsCacheEntry& e = t_sp_cache[c];
        if (e.ptr == self_u) {
            if (e.slot_idx >= 0) {
                const SparseRetainSlot& s = g_sparse_retain_tbl[static_cast<uint32_t>(e.slot_idx)];
                if (s.state.load(std::memory_order_acquire) == 2u &&
                    s.sparse_ptr.load(std::memory_order_relaxed) == self_u) {
                    found = &s;
                    break;
                }
                e.ptr = 0u;
            } else {
                const uint32_t set_idx = SparseSetIdx(self_u);
                if (e.set_gen == g_sparse_set_gen[set_idx].gen.load(std::memory_order_acquire)) {
                    IncSparseNegHitBatched();
                    return false;
                }
                e.ptr = 0u;
            }
        }
    }

    if (!found) {
        const uint32_t set_idx  = SparseSetIdx(self_u);
        const uint32_t base_idx = set_idx << 2u;
        const uint64_t gen_before = g_sparse_set_gen[set_idx].gen.load(std::memory_order_acquire);
        bool saw_busy_timeout = false;
        int32_t found_idx = -1;
        for (uint32_t w = 0u; w < kSparseWays; ++w) {
            const uint32_t idx = base_idx + w;
            const SparseRetainSlot& s = g_sparse_retain_tbl[idx];
            bool resolved = false;
            for (uint32_t retry = 0u; retry < 64u; ++retry) {
                const uint8_t st = s.state.load(std::memory_order_acquire);
                if (st == 1u) {
                    _mm_pause();
                    continue;
                }
                resolved = true;
                if (st == 2u && s.sparse_ptr.load(std::memory_order_relaxed) == self_u) {
                    found = &s;
                    found_idx = static_cast<int32_t>(idx);
                }
                break;
            }
            if (found) break;
            if (!resolved) saw_busy_timeout = true;
        }

        if (!found) {
            if (!saw_busy_timeout &&
                g_sparse_set_gen[set_idx].gen.load(std::memory_order_acquire) == gen_before) {
                t_sp_rr ^= 1u;
                t_sp_cache[t_sp_rr] = SparseTlsCacheEntry{ self_u, gen_before, -1 };
            }
            IncSparseNegHitBatched();
            return false;
        }
        t_sp_rr ^= 1u;
        t_sp_cache[t_sp_rr] = SparseTlsCacheEntry{ self_u, 0u, found_idx };
    }

    const uint32_t seq1 = found->seq.load(std::memory_order_acquire);
    if ((seq1 & 1u) != 0u || found->state.load(std::memory_order_acquire) != 2u) {
        return false;
    }
    const uintptr_t sp_ptr = found->sparse_ptr.load(std::memory_order_relaxed);
    const uint64_t  s_ep   = found->session_epoch.load(std::memory_order_relaxed);
    const uint8_t*  d_ptr  = found->dense_ptr.load(std::memory_order_relaxed);
    const int32_t   hwm    = found->retained_hwm.load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (found->seq.load(std::memory_order_relaxed) != seq1 ||
        found->state.load(std::memory_order_relaxed) != 2u) {
        return false;
    }
    if (sp_ptr != self_u || s_ep != cur_sess || d_ptr != dense || sz >= hwm) {
        return false;
    }

    uint8_t* const elem = dense + static_cast<int64_t>(sz) * 0xD8LL;
    *reinterpret_cast<uint64_t*>(elem + 0x00) = static_cast<uint64_t>(static_cast<uint16_t>(key));
    *reinterpret_cast<uint64_t*>(elem + 0x08) = 0ULL;
    *reinterpret_cast<int64_t*>(elem + 0x10)  = -1LL;
    *reinterpret_cast<int32_t*>(elem + 0x24)  = 0;
    *reinterpret_cast<int32_t*>(elem + 0x3C)  = 0;

    thread_local uint32_t t_sp_reuses = 0u;
    IncBatched<64u>(g_stat_sparse_retain_reuses, t_sp_reuses);
    return true;
}

void OnSparseMapGrowing(void* sparse_data) noexcept {
    if (!sparse_data) return;
    SparseRetainSlot* const slot = FindActiveSparseSlotLocked(reinterpret_cast<uintptr_t>(sparse_data));
    if (!slot) return;
    ClearLockedSparseSlot(slot, true);
}

int32_t ExpandSparseRangeDtorEnd(uint8_t** arr_slot, int32_t begin_idx, int32_t end_idx) noexcept {
    if (!arr_slot || begin_idx < 0 || reinterpret_cast<uintptr_t>(arr_slot) < 0x18u) {
        return end_idx;
    }
    const uintptr_t sparse_ptr = reinterpret_cast<uintptr_t>(arr_slot) - 0x18u;
    SparseRetainSlot* const slot = FindActiveSparseSlotLocked(sparse_ptr);
    if (!slot) return end_idx;

    if (slot->dense_ptr.load(std::memory_order_relaxed) != *arr_slot) {
        slot->state.store(2u, std::memory_order_release);
        return end_idx;
    }

    const int32_t hwm     = slot->retained_hwm.load(std::memory_order_relaxed);
    const int32_t new_end = (hwm > end_idx) ? hwm : end_idx;
    if (begin_idx == 0) {
        ClearLockedSparseSlot(slot, true);
    } else {
        const int32_t rem_hwm = (hwm < begin_idx) ? hwm : begin_idx;
        if (rem_hwm > 0) {
            const uint32_t seq0 = slot->seq.load(std::memory_order_relaxed);
            slot->seq.store(seq0 + 1u, std::memory_order_release);
            slot->retained_hwm.store(rem_hwm, std::memory_order_relaxed);
            slot->seq.store(seq0 + 2u, std::memory_order_release);
            slot->state.store(2u, std::memory_order_release);
        } else {
            ClearLockedSparseSlot(slot, true);
        }
    }
    return new_end;
}

namespace {

struct MockAllocator {
    struct Vtbl {
        void* dtor;
        FnPdxAlloc alloc;
        FnPdxAllocFree free_fn;
    };
    const Vtbl* vtbl = nullptr;
    int32_t alloc_count = 0;
    int32_t free_count  = 0;

    static void* __fastcall DoAlloc(void* self, size_t bytes, size_t /*align*/) noexcept {
        auto* a = reinterpret_cast<MockAllocator*>(self);
        ++a->alloc_count;
        return std::malloc(bytes ? bytes : 8u);
    }
    static void __fastcall DoFree(void* self, void* ptr) noexcept {
        if (!ptr) return;
        auto* a = reinterpret_cast<MockAllocator*>(self);
        ++a->free_count;
        std::free(ptr);
    }
    static const Vtbl& GetVtbl() noexcept {
        static const Vtbl v{ nullptr, &DoAlloc, &DoFree };
        return v;
    }
    MockAllocator() noexcept : vtbl(&GetVtbl()) {}
};

struct MockSmallAllocVtbl {
    void* dtor;
    FnPdxAlloc alloc;
    FnPdxAllocFree free_fn;
};

static int32_t g_mock_small_frees = 0;
static void* __fastcall MockSmallAlloc(void* /*self*/, size_t bytes, size_t /*align*/) noexcept {
    return std::malloc(bytes ? bytes : 16u);
}
static void __fastcall MockSmallFree(void* self, void* ptr) noexcept {
    if (!ptr || ptr == reinterpret_cast<uint8_t*>(self) + 8) return;
    ++g_mock_small_frees;
    std::free(ptr);
}

static void __fastcall MockArr4Resize(void* arr, int32_t new_size, const int32_t* fill_val) noexcept {
    auto* hdr = reinterpret_cast<uint8_t*>(arr);
    int32_t* data = *reinterpret_cast<int32_t**>(hdr + 0x00);
    const int32_t old_sz = *reinterpret_cast<int32_t*>(hdr + 0x0C);
    if (new_size > old_sz && data) {
        for (int32_t i = old_sz; i < new_size; ++i) data[i] = *fill_val;
    }
    *reinterpret_cast<int32_t*>(hdr + 0x0C) = new_size;
}

static void* __fastcall MockArr4Push(void* arr, const int32_t* val) noexcept {
    auto* hdr = reinterpret_cast<uint8_t*>(arr);
    int32_t* data = *reinterpret_cast<int32_t**>(hdr + 0x00);
    int32_t sz = *reinterpret_cast<int32_t*>(hdr + 0x0C);
    data[sz] = *val;
    *reinterpret_cast<int32_t*>(hdr + 0x0C) = sz + 1;
    return &data[sz];
}

static int64_t* __fastcall MockGaussMulLeaf(
    const uint8_t* /*self*/, int64_t* out, const void* /*hub*/, const uint8_t* item) noexcept {
    *out = *reinterpret_cast<const int64_t*>(item + 0x08) * 2LL;
    return out;
}

static uint8_t* __fastcall MockSparseLookup(uint8_t* obj, int32_t key) noexcept {
    int32_t* imap = *reinterpret_cast<int32_t**>(obj);
    int32_t slot = imap[key];
    if (slot < 0) {
        slot = *reinterpret_cast<int32_t*>(obj + 0x24);
        imap[key] = slot;
        *reinterpret_cast<int32_t*>(obj + 0x24) = slot + 1;
    }
    return *reinterpret_cast<uint8_t**>(obj + 0x18) + static_cast<int64_t>(slot) * 0xD8LL;
}

static void* __fastcall MockScoreEmplace16(
    uint8_t* arr, const uint16_t* w0, const uint16_t* w2, const int64_t* v8) noexcept {
    int32_t sz = *reinterpret_cast<int32_t*>(arr + 0x0C);
    auto* dst = *reinterpret_cast<SupplyScoreItem16**>(arr) + sz;
    dst->w0 = *w0;
    dst->w2 = *w2;
    dst->v8 = *v8;
    *reinterpret_cast<int32_t*>(arr + 0x0C) = sz + 1;
    return dst;
}

}

bool RunSupplyPwchUnitTests() {
    const auto saved_gs_slot    = g_gamestate_slot;
    const auto saved_off_tag    = g_off_gs_tag_to_idx;
    const auto saved_new_del    = g_pdx_new_del_alloc;
    const auto saved_small_vtbl = g_small_alloc_vtbl;
    const auto saved_arr4_push  = g_fn_arr4_push;
    const auto saved_arr4_resz  = g_fn_arr4_resize;
    const auto saved_gauss      = g_fn_gauss_mul_leaf;
    const auto saved_sparse_lk  = g_fn_sparse_lookup;
    const auto saved_score_emp  = g_fn_score_emplace16;
    const auto saved_sea_ptr    = g_dijk_sea_dist_ptr;
    const auto saved_hca        = g_dijk_hub_cost_a;
    const auto saved_hcb        = g_dijk_hub_cost_b;
    const auto saved_nmul       = g_dijk_naval_mul;
    const auto saved_nadd       = g_dijk_naval_add;
    const auto saved_nmin       = g_dijk_naval_min;
    const auto saved_sp_lk_hk   = g_sparse_lookup_hooked;
    const auto saved_rng_dt_hk  = g_supply_prov_range_dtor_hooked;
    const auto saved_upd_sup_hk = g_update_supply_hooked;
    const auto saved_reb_rl_hk  = g_rebuild_rail_hooked;

    auto restore_globals = [&]() noexcept {
        g_gamestate_slot                = saved_gs_slot;
        g_off_gs_tag_to_idx             = saved_off_tag;
        g_pdx_new_del_alloc             = saved_new_del;
        g_small_alloc_vtbl              = saved_small_vtbl;
        g_fn_arr4_push                  = saved_arr4_push;
        g_fn_arr4_resize                = saved_arr4_resz;
        g_fn_gauss_mul_leaf             = saved_gauss;
        g_fn_sparse_lookup              = saved_sparse_lk;
        g_fn_score_emplace16            = saved_score_emp;
        g_dijk_sea_dist_ptr             = saved_sea_ptr;
        g_dijk_hub_cost_a               = saved_hca;
        g_dijk_hub_cost_b               = saved_hcb;
        g_dijk_naval_mul                = saved_nmul;
        g_dijk_naval_add                = saved_nadd;
        g_dijk_naval_min                = saved_nmin;
        g_sparse_lookup_hooked          = saved_sp_lk_hk;
        g_supply_prov_range_dtor_hooked = saved_rng_dt_hk;
        g_update_supply_hooked          = saved_upd_sup_hk;
        g_rebuild_rail_hooked           = saved_reb_rl_hk;
        OnSupplyPwchSessionReset();
    };

    OnSupplyPwchSessionReset();

    alignas(64) uint8_t fake_gs[0x400]{};
    uint32_t fake_tag_to_idx[64]{};
    for (uint32_t i = 0; i < 64u; ++i) fake_tag_to_idx[i] = i;
    *reinterpret_cast<uint32_t**>(fake_gs + 0x340) = fake_tag_to_idx;
    *reinterpret_cast<int32_t*>(fake_gs + 0x2D4)   = 8;
    *reinterpret_cast<int32_t*>(fake_gs + 0x2EC)   = 8;
    const uint8_t* gs_ptr = fake_gs;

    MockAllocator mock_alloc;
    static const MockSmallAllocVtbl kMockSmallVtbl{ nullptr, &MockSmallAlloc, &MockSmallFree };
    const uint8_t* fake_sea = nullptr;
    int64_t c_zero = 0LL;

    g_gamestate_slot     = &gs_ptr;
    g_off_gs_tag_to_idx  = 0x340u;
    g_pdx_new_del_alloc  = &mock_alloc;
    g_small_alloc_vtbl   = &kMockSmallVtbl;
    g_fn_arr4_push       = &MockArr4Push;
    g_fn_arr4_resize     = &MockArr4Resize;
    g_fn_gauss_mul_leaf  = &MockGaussMulLeaf;
    g_fn_sparse_lookup   = &MockSparseLookup;
    g_fn_score_emplace16 = &MockScoreEmplace16;
    g_dijk_sea_dist_ptr  = &fake_sea;
    g_dijk_hub_cost_a    = &c_zero;
    g_dijk_hub_cost_b    = &c_zero;
    g_dijk_naval_mul     = &c_zero;
    g_dijk_naval_add     = &c_zero;
    g_dijk_naval_min     = &c_zero;
    g_update_supply_hooked = true;
    g_rebuild_rail_hooked  = true;

    {
        alignas(64) uint8_t r14[0x320]{};
        alignas(64) uint8_t r8_graph[0x120]{};
        alignas(64) uint8_t r12_sys[0x180]{};
        alignas(64) uint8_t fake_ctry[0x20]{};
        *reinterpret_cast<uint32_t*>(fake_ctry + 0x08) = 7u;
        *reinterpret_cast<uint8_t**>(r12_sys + 0x78)   = fake_ctry;

        alignas(64) uint8_t chc_buckets[9 * 0x18]{};
        *reinterpret_cast<uint8_t**>(r12_sys + 0x90) = chc_buckets;
        *reinterpret_cast<int32_t*>(r12_sys + 0x9C)  = 7;
        r12_sys[0xA0] = 1u;
        chc_buckets[3 * 0x18 + 4] = 1u;
        *reinterpret_cast<uint32_t*>(chc_buckets + 3 * 0x18 + 0x08) = 10u;
        *reinterpret_cast<uint32_t*>(chc_buckets + 3 * 0x18 + 0x0C) = 1u;
        *reinterpret_cast<int64_t*>(chc_buckets + 3 * 0x18 + 0x10)  = 5000LL;

        int32_t s160[1] = { 10 };
        *reinterpret_cast<int32_t**>(r12_sys + 0x160) = s160;
        *reinterpret_cast<int32_t*>(r12_sys + 0x16C)  = 1;

        alignas(64) uint8_t rh24_b[10 * 0x18]{};
        alignas(64) uint8_t rh12_b[10 * 12]{};
        *reinterpret_cast<uint8_t**>(r14 + 0x08) = rh24_b;
        *reinterpret_cast<int32_t*>(r14 + 0x14)  = 7;
        r14[0x18] = 2u;
        *reinterpret_cast<uint8_t**>(r14 + 0x28) = rh12_b;
        *reinterpret_cast<int32_t*>(r14 + 0x34)  = 7;
        r14[0x38] = 2u;

        alignas(64) uint8_t hubs[0xE8]{};
        *reinterpret_cast<int32_t*>(hubs + 0x04) = 10;
        *reinterpret_cast<int32_t*>(hubs + 0x08) = 1;
        *reinterpret_cast<int64_t*>(hubs + 0x10) = 100000LL;
        *reinterpret_cast<int64_t*>(hubs + 0x48) = 0LL;
        *reinterpret_cast<int32_t*>(hubs + 0x80) = 0;
        *reinterpret_cast<uint8_t**>(r14 + 0xB8) = hubs;
        *reinterpret_cast<int32_t*>(r14 + 0xC4)  = 1;

        PairI32 hmap[1] = { { 10, 0 } };
        *reinterpret_cast<PairI32**>(r14 + 0x2C0) = hmap;
        *reinterpret_cast<int32_t*>(r14 + 0x2CC)  = 1;

        uint8_t allow[32]{};
        allow[10] = 1u;
        allow[11] = 1u;
        allow[12] = 0u;
        allow[25] = 0u;
        *reinterpret_cast<uint8_t**>(r14 + 0xD0) = allow;

        int32_t arr148_buf[8]{};
        *reinterpret_cast<int32_t**>(r14 + 0x148) = arr148_buf;
        *reinterpret_cast<int32_t*>(r14 + 0x150)  = 8;

        alignas(64) uint8_t inner_edges[4 * 0xA0]{};
        int32_t edge_reqs[1] = { 11 };
        inner_edges[0 * 0xA0 + 4] = 1u;
        *reinterpret_cast<uint16_t*>(inner_edges + 0x92) = 11u;
        *reinterpret_cast<int64_t*>(inner_edges + 0x80)  = 50000LL;
        *reinterpret_cast<int32_t**>(inner_edges + 0x48) = edge_reqs;
        *reinterpret_cast<int32_t*>(inner_edges + 0x54)  = 1;
        alignas(64) uint8_t inner_hdr[0x20]{};
        *reinterpret_cast<uint8_t**>(inner_hdr + 0x08) = inner_edges;
        *reinterpret_cast<int32_t*>(inner_hdr + 0x10)  = 1;
        *reinterpret_cast<int32_t*>(inner_hdr + 0x14)  = 1;
        inner_hdr[0x18] = 1u;

        RecordRebuiltHubRailDigest(10, inner_hdr);
        const uint64_t ep_after_first = g_global_rail_epoch.load(std::memory_order_acquire);
        RecordRebuiltHubRailDigest(10, inner_hdr);
        if (g_global_rail_epoch.load(std::memory_order_acquire) != ep_after_first) {
            restore_globals();
            return false;
        }

        uint8_t start_node[32]{};
        *reinterpret_cast<int64_t*>(start_node + 0x00)  = 100000LL;
        *reinterpret_cast<uint16_t*>(start_node + 0x18) = 10u;
        start_node[0x1E] = 0xABu;
        start_node[0x1F] = 0xCDu;

        *reinterpret_cast<int32_t*>(r14 + 0x10) = 1;
        {
            DijkWitnessCapture bad_cap;
            if (bad_cap.Begin(false, r14, r8_graph, r12_sys, start_node, 32)) {
                restore_globals();
                return false;
            }
        }
        *reinterpret_cast<int32_t*>(r14 + 0x10) = 0;

        if (TryReplaySupplyDijkstraWitness(false, r14, r8_graph, r12_sys, start_node, 32)) {
            restore_globals();
            return false;
        }

        DijkWitnessCapture cap;
        if (!cap.Begin(false, r14, r8_graph, r12_sys, start_node, 32)) {
            restore_globals();
            return false;
        }
        cap.NoteSettledLocalHub(0, true, 10);
        cap.NoteRailLookup(10u, true);
        cap.NoteAllowPassed(11);
        cap.NoteAllowBlocked(12);

        *reinterpret_cast<int64_t*>(hubs + 0x18) = 100000LL;
        *reinterpret_cast<int64_t*>(hubs + 0x20) = 0LL;
        *reinterpret_cast<int64_t*>(hubs + 0x38) = 195000LL;
        *reinterpret_cast<int64_t*>(hubs + 0x40) = 195000LL;
        *reinterpret_cast<int64_t*>(hubs + 0x48) = 5000LL;
        *reinterpret_cast<int64_t*>(hubs + 0x78) = 100000LL;
        *reinterpret_cast<int64_t*>(hubs + 0x88) = 1234LL;
        *reinterpret_cast<int32_t*>(hubs + 0x90) = 2;
        *reinterpret_cast<int32_t*>(hubs + 0x94) = 3;
        *reinterpret_cast<int64_t*>(hubs + 0x98) = 777LL;
        arr148_buf[0] = 10;
        *reinterpret_cast<int32_t*>(r14 + 0x154) = 1;
        *reinterpret_cast<int32_t*>(r14 + 0x144) = 2;
        const uint32_t exp_rh24_hash = SupplyMurmur32(11u);
        *reinterpret_cast<uint32_t*>(rh24_b + 2 * 0x18 + 0x00) = exp_rh24_hash;
        rh24_b[2 * 0x18 + 4] = 1u;
        *reinterpret_cast<int32_t*>(rh24_b + 2 * 0x18 + 0x08) = 11;
        *reinterpret_cast<int64_t*>(rh24_b + 2 * 0x18 + 0x10) = 50000LL;
        *reinterpret_cast<int32_t*>(r14 + 0x10) = 1;
        rh12_b[4 * 12 + 0] = 1u;
        *reinterpret_cast<int32_t*>(rh12_b + 4 * 12 + 0x04) = 11;
        *reinterpret_cast<int32_t*>(rh12_b + 4 * 12 + 0x08) = 10;
        *reinterpret_cast<int32_t*>(r14 + 0x30) = 1;

        cap.Commit(r14, r8_graph, r12_sys, 2);

        auto reset_dijk_outputs = [&]() {
            std::memset(rh24_b, 0, sizeof(rh24_b));
            std::memset(rh12_b, 0, sizeof(rh12_b));
            *reinterpret_cast<int32_t*>(r14 + 0x10)  = 0;
            *reinterpret_cast<int32_t*>(r14 + 0x30)  = 0;
            *reinterpret_cast<int32_t*>(r14 + 0x144) = 0;
            *reinterpret_cast<int32_t*>(r14 + 0x154) = 0;
            arr148_buf[0] = 0;
            *reinterpret_cast<int64_t*>(hubs + 0x18) = 0;
            *reinterpret_cast<int64_t*>(hubs + 0x38) = 0;
            *reinterpret_cast<int64_t*>(hubs + 0x48) = 0;
            *reinterpret_cast<int64_t*>(hubs + 0x98) = 0;
        };

        reset_dijk_outputs();
        allow[25] = 1u;
        start_node[0x1E] = 0x55u;
        start_node[0x1F] = 0xEEu;
        if (!TryReplaySupplyDijkstraWitness(false, r14, r8_graph, r12_sys, start_node, 32)) {
            restore_globals();
            return false;
        }
        if (*reinterpret_cast<int32_t*>(r14 + 0x144) != 2 ||
            *reinterpret_cast<int32_t*>(r14 + 0x154) != 1 || arr148_buf[0] != 10 ||
            *reinterpret_cast<int64_t*>(hubs + 0x38) != 195000LL ||
            *reinterpret_cast<int64_t*>(hubs + 0x48) != 5000LL ||
            *reinterpret_cast<int64_t*>(hubs + 0x98) != 777LL ||
            *reinterpret_cast<int32_t*>(r14 + 0x10) != 1 ||
            *reinterpret_cast<uint32_t*>(rh24_b + 2 * 0x18 + 0x00) != exp_rh24_hash ||
            *reinterpret_cast<int64_t*>(rh24_b + 2 * 0x18 + 0x10) != 50000LL ||
            *reinterpret_cast<int32_t*>(r14 + 0x30) != 1 ||
            *reinterpret_cast<int32_t*>(rh12_b + 4 * 12 + 0x08) != 10) {
            restore_globals();
            return false;
        }

        reset_dijk_outputs();
        allow[12] = 1u;
        if (TryReplaySupplyDijkstraWitness(false, r14, r8_graph, r12_sys, start_node, 32)) {
            restore_globals();
            return false;
        }
        allow[12] = 0u;

        *reinterpret_cast<int64_t*>(inner_edges + 0x80) = 60000LL;
        RecordRebuiltHubRailDigest(10, inner_hdr);
        if (g_global_rail_epoch.load(std::memory_order_acquire) == ep_after_first) {
            restore_globals();
            return false;
        }
        reset_dijk_outputs();
        if (TryReplaySupplyDijkstraWitness(false, r14, r8_graph, r12_sys, start_node, 32)) {
            restore_globals();
            return false;
        }
    }

    {
        alignas(64) uint8_t work[0x320]{};
        int16_t pz[16]{};
        int16_t pa[16]{};
        for (int i = 0; i < 16; ++i) { pz[i] = -1; pa[i] = -1; }
        *reinterpret_cast<int16_t**>(work + 0x230) = pz;
        *reinterpret_cast<int32_t*>(work + 0x23C)  = 16;
        *reinterpret_cast<int16_t**>(work + 0x248) = pa;
        *reinterpret_cast<int32_t*>(work + 0x254)  = 16;

        alignas(64) uint8_t hubs[2 * 0xE8]{};
        *reinterpret_cast<int32_t*>(hubs + 0 * 0xE8 + 0x04) = 5;
        *reinterpret_cast<int32_t*>(hubs + 0 * 0xE8 + 0x08) = 3;
        *reinterpret_cast<int32_t*>(hubs + 1 * 0xE8 + 0x04) = 6;
        *reinterpret_cast<int32_t*>(hubs + 1 * 0xE8 + 0x08) = 5;
        *reinterpret_cast<uint8_t**>(work + 0xB8) = hubs;
        *reinterpret_cast<int32_t*>(work + 0xC4)  = 2;

        int16_t rz[4] = { -1, 2, 2, -1 };
        int16_t ra[4] = { -1, -1, 3, -1 };

        if (TrySkipNavalSupplyScatter(work, rz, ra, 4u, 9u)) {
            restore_globals();
            return false;
        }
        pz[5] = 2; pz[6] = 2; pa[6] = 3;

        *reinterpret_cast<int32_t*>(work + 0xC4) = 1;
        if (!TrySkipNavalSupplyScatter(work, rz, ra, 4u, 9u)) {
            restore_globals();
            return false;
        }
        if (pz[6] != -1 || pa[6] != -1) {
            restore_globals();
            return false;
        }

        rz[1] = 4;
        if (TrySkipNavalSupplyScatter(work, rz, ra, 4u, 9u)) {
            restore_globals();
            return false;
        }
    }

    {
        alignas(64) uint8_t fake_rh[0x28]{};
        TlsSupplyMemoScope scope(1024u);

        int64_t* slot1 = nullptr;
        if (!TryTlsSupplyMemoLookup(fake_rh, 42u, &slot1) || !slot1 || *slot1 != kMemoSentinel) {
            restore_globals();
            return false;
        }
        *slot1 = 123456LL;

        int64_t probed = 0;
        if (!TryTlsSupplyMemoProbe(fake_rh, 42u, probed) || probed != 123456LL) {
            restore_globals();
            return false;
        }

        int64_t* slot2 = nullptr;
        if (!TryTlsSupplyMemoLookup(fake_rh, 42u, &slot2) || slot2 != slot1 || *slot2 != 123456LL) {
            restore_globals();
            return false;
        }

        int64_t* slot_oor = nullptr;
        if (TryTlsSupplyMemoLookup(fake_rh, 999999u, &slot_oor)) {
            restore_globals();
            return false;
        }
        if (TryTlsSupplyMemoLookup(fake_rh, 42u, &slot2)) {
            restore_globals();
            return false;
        }
    }

    {
        alignas(64) uint8_t ctry_sup[0x320]{};
        alignas(64) uint8_t ctry_ctx[0x200]{};
        alignas(64) uint8_t hub[0xE8]{};
        *reinterpret_cast<int32_t*>(hub + 0x04) = 10;
        *reinterpret_cast<int32_t*>(hub + 0x08) = 1;
        *reinterpret_cast<void**>(hub + 0x70)   = &mock_alloc;

        *reinterpret_cast<uint8_t**>(ctry_sup + 0xB8) = hub;
        *reinterpret_cast<int32_t*>(ctry_sup + 0xC4)  = 1;

        uint32_t allies[3] = { 5u, 2u, 9u };
        *reinterpret_cast<uint32_t**>(ctry_sup + 0xE8) = allies;
        *reinterpret_cast<int32_t*>(ctry_sup + 0xF4)   = 3;

        PairMotor8 r15_elems[2] = { { 2u, 1u, {0,0,0} }, { 5u, 2u, {0,0,0} } };
        alignas(64) uint8_t e40[40]{};
        *reinterpret_cast<int32_t*>(e40 + 0x00)       = 10;
        *reinterpret_cast<int32_t*>(e40 + 0x04)       = 1;
        *reinterpret_cast<PairMotor8**>(e40 + 0x10)   = r15_elems;
        *reinterpret_cast<int32_t*>(e40 + 0x1C)       = 2;
        *reinterpret_cast<uint8_t**>(ctry_ctx + 0x188) = e40;
        *reinterpret_cast<int32_t*>(ctry_ctx + 0x194)  = 1;

        const int32_t allocs_before = mock_alloc.alloc_count;
        DetourSupplyHubAllyMotor(ctry_sup, ctry_ctx);
        const int32_t allocs_delta = mock_alloc.alloc_count - allocs_before;
        const auto* const mdata = *reinterpret_cast<const PairMotor8* const*>(hub + 0x60);
        const int32_t     msz   = *reinterpret_cast<const int32_t*>(hub + 0x6C);
        if (allocs_delta != 1 || msz != 3 ||
            mdata[0].key != 5u || mdata[0].val != 2u ||
            mdata[1].key != 2u || mdata[1].val != 1u ||
            mdata[2].key != 9u || mdata[2].val != 0u) {
            if (mdata) FastPdxAllocFree(&mock_alloc, const_cast<PairMotor8*>(mdata));
            restore_globals();
            return false;
        }

        int32_t sp_imap[16];
        for (int i = 0; i < 16; ++i) sp_imap[i] = -1;
        alignas(64) uint8_t sp_dense[4 * 0xD8]{};
        for (int s = 0; s < 4; ++s) {
            uint8_t* el = sp_dense + s * 0xD8;
            *reinterpret_cast<void**>(el + 0x30)   = el + 0x50;
            *reinterpret_cast<int32_t*>(el + 0x38) = 8;
        }
        *reinterpret_cast<int32_t**>(ctry_sup + 0x40) = sp_imap;
        *reinterpret_cast<uint8_t**>(ctry_sup + 0x58) = sp_dense;

        PairMotor8 hc_entries[1] = { { 9u, 3u, {0,0,0} } };
        alignas(64) uint8_t hub_cache[0x20]{};
        *reinterpret_cast<PairMotor8**>(hub_cache + 0x08) = hc_entries;
        *reinterpret_cast<int32_t*>(hub_cache + 0x14)     = 1;

        uint16_t w0_val = 4u;
        alignas(8) uint8_t arg5[0x18]{};
        *reinterpret_cast<uint8_t**>(arg5 + 0x00)        = ctry_sup;
        *reinterpret_cast<const uint16_t**>(arg5 + 0x08) = &w0_val;
        *reinterpret_cast<uint16_t*>(arg5 + 0x10)        = 7u;

        alignas(8) uint8_t item1[16]{};
        *reinterpret_cast<int32_t*>(item1 + 0x00) = 3;
        *reinterpret_cast<int64_t*>(item1 + 0x08) = 500LL;
        DetourSupplyHubProvDist(nullptr, hub, item1, hub_cache, arg5);

        alignas(8) uint8_t item2[16]{};
        *reinterpret_cast<int32_t*>(item2 + 0x00) = 4;
        *reinterpret_cast<int64_t*>(item2 + 0x08) = 700LL;
        DetourSupplyHubProvDist(nullptr, hub, item2, hub_cache, arg5);

        hc_entries[0].val = 5u;
        alignas(8) uint8_t item3[16]{};
        *reinterpret_cast<int32_t*>(item3 + 0x00) = 5;
        *reinterpret_cast<int64_t*>(item3 + 0x08) = 900LL;
        DetourSupplyHubProvDist(nullptr, hub, item3, hub_cache, arg5);

        const auto* const mdata2 = *reinterpret_cast<const PairMotor8* const*>(hub + 0x60);
        const auto* const sc0 = reinterpret_cast<const SupplyScoreItem16*>(sp_dense + 0 * 0xD8 + 0x50);
        const auto* const sc1 = reinterpret_cast<const SupplyScoreItem16*>(sp_dense + 1 * 0xD8 + 0x50);
        const auto* const sc2 = reinterpret_cast<const SupplyScoreItem16*>(sp_dense + 2 * 0xD8 + 0x50);
        const bool b4_ok = (mdata2[2].val == 5u && sc0->v8 == 1000LL && sc1->v8 == 1400LL && sc2->v8 == 1800LL);
        FastPdxAllocFree(&mock_alloc, const_cast<PairMotor8*>(mdata2));
        if (!b4_ok) {
            restore_globals();
            return false;
        }
    }

    {
        g_mock_small_frees = 0;
        const int32_t frees_start = mock_alloc.free_count;

        alignas(64) uint8_t sparse[0x78]{};
        int32_t imap[16];
        for (int i = 0; i < 16; ++i) imap[i] = -1;
        alignas(64) uint8_t dense[4 * 0xD8]{};
        int32_t state_heads[8]{};
        int32_t reg_heads[8]{};

        *reinterpret_cast<int32_t**>(sparse + 0x00) = imap;
        *reinterpret_cast<uint8_t**>(sparse + 0x18) = dense;
        *reinterpret_cast<int32_t*>(sparse + 0x20)  = 4;
        *reinterpret_cast<int32_t*>(sparse + 0x24)  = 3;
        *reinterpret_cast<int32_t**>(sparse + 0x48) = state_heads;
        *reinterpret_cast<int32_t*>(sparse + 0x50)  = 8;
        *reinterpret_cast<int32_t**>(sparse + 0x60) = reg_heads;
        *reinterpret_cast<int32_t*>(sparse + 0x68)  = 8;

        void* p18_0 = MockAllocator::DoAlloc(&mock_alloc, 64u, 8u);
        void* p18_1 = MockAllocator::DoAlloc(&mock_alloc, 64u, 8u);
        void* p18_2 = MockAllocator::DoAlloc(&mock_alloc, 64u, 8u);
        void* p30_1 = MockSmallAlloc(nullptr, 256u, 8u);

        void* p18_arr[3] = { p18_0, p18_1, p18_2 };
        uint16_t prov_arr[3] = { 2u, 5u, 7u };
        for (int s = 0; s < 3; ++s) {
            uint8_t* el = dense + s * 0xD8;
            *reinterpret_cast<uint16_t*>(el + 0x00)    = prov_arr[s];
            *reinterpret_cast<void**>(el + 0x18)       = p18_arr[s];
            *reinterpret_cast<int32_t*>(el + 0x20)     = 4;
            *reinterpret_cast<int32_t*>(el + 0x24)     = 2;
            *reinterpret_cast<const void**>(el + 0x28) = &mock_alloc;
            *reinterpret_cast<void**>(el + 0x30)       = (s == 1) ? p30_1 : (el + 0x50);
            *reinterpret_cast<int32_t*>(el + 0x38)     = (s == 1) ? 16 : 8;
            *reinterpret_cast<int32_t*>(el + 0x3C)     = 3;
            *reinterpret_cast<void**>(el + 0x40)       = el + 0x48;
            *reinterpret_cast<const void**>(el + 0x48) = &kMockSmallVtbl;
            *reinterpret_cast<const void**>(el + 0xD0) = &mock_alloc;
        }
        imap[2] = 0;
        imap[5] = 1;
        imap[7] = 2;

        g_sparse_lookup_hooked          = false;
        g_supply_prov_range_dtor_hooked = true;
        if (TryFastRetainResetSparseData(sparse)) {
            restore_globals();
            return false;
        }
        g_sparse_lookup_hooked          = true;
        g_supply_prov_range_dtor_hooked = false;
        if (TryFastRetainResetSparseData(sparse)) {
            restore_globals();
            return false;
        }
        g_supply_prov_range_dtor_hooked = true;

        if (!TryFastRetainResetSparseData(sparse)) {
            restore_globals();
            return false;
        }
        if (mock_alloc.free_count != frees_start || g_mock_small_frees != 0 ||
            imap[2] != -1 || imap[5] != -1 || imap[7] != -1 ||
            *reinterpret_cast<int32_t*>(sparse + 0x24) != 0 ||
            state_heads[0] != -1 || reg_heads[7] != -1) {
            restore_globals();
            return false;
        }

        if (!TryFastInitRetainedSparseSlot(sparse, 0, 9)) {
            restore_globals();
            return false;
        }
        uint8_t* el0 = dense;
        if (*reinterpret_cast<uint16_t*>(el0 + 0x00) != 9u ||
            *reinterpret_cast<void**>(el0 + 0x18) != p18_0 ||
            *reinterpret_cast<int32_t*>(el0 + 0x20) != 4 ||
            *reinterpret_cast<int32_t*>(el0 + 0x24) != 0) {
            restore_globals();
            return false;
        }
        imap[9] = 0;
        *reinterpret_cast<int32_t*>(sparse + 0x24) = 1;

        const int32_t part_end = ExpandSparseRangeDtorEnd(
            reinterpret_cast<uint8_t**>(sparse + 0x18), 2, 2);
        if (part_end != 3) {
            restore_globals();
            return false;
        }
        DestroySparseElemInner(dense + 2 * 0xD8);
        if (mock_alloc.free_count != frees_start + 1 ||
            TryFastInitRetainedSparseSlot(sparse, 2, 11)) {
            restore_globals();
            return false;
        }

        if (!TryFastRetainResetSparseData(sparse)) {
            restore_globals();
            return false;
        }
        if (mock_alloc.free_count != frees_start + 2 || g_mock_small_frees != 1) {
            restore_globals();
            return false;
        }

        const int32_t eff_end = ExpandSparseRangeDtorEnd(
            reinterpret_cast<uint8_t**>(sparse + 0x18), 0, 0);
        if (eff_end != 1) {
            restore_globals();
            return false;
        }
        DestroySparseElemInner(dense + 0 * 0xD8);
        if (mock_alloc.free_count != frees_start + 3) {
            restore_globals();
            return false;
        }
        if (ExpandSparseRangeDtorEnd(reinterpret_cast<uint8_t**>(sparse + 0x18), 0, 0) != 0) {
            restore_globals();
            return false;
        }

        {
            *reinterpret_cast<uint16_t*>(dense + 0x00) = 5u;
            *reinterpret_cast<void**>(dense + 0x18) = mock_alloc.DoAlloc(&mock_alloc, 64, 8);
            *reinterpret_cast<int32_t*>(dense + 0x20) = 4;
            *reinterpret_cast<void**>(dense + 0x28) = &mock_alloc;
            *reinterpret_cast<void**>(dense + 0x30) = dense + 0x50;
            *reinterpret_cast<int32_t*>(dense + 0x38) = 8;
            *reinterpret_cast<void**>(dense + 0x40) = dense + 0x48;
            *reinterpret_cast<const void**>(dense + 0x48) = &kMockSmallVtbl;
            *reinterpret_cast<void**>(dense + 0xD0) = &mock_alloc;
            *reinterpret_cast<int32_t*>(sparse + 0x24) = 1;
            if (!TryFastRetainResetSparseData(sparse) ||
                g_sparse_retain_active_cnt.load(std::memory_order_acquire) != 1) {
                restore_globals();
                return false;
            }
            const uint64_t gen_before = GetSparseSetGenSumForTest();
            OnSupplyPwchSessionReset();
            if (g_sparse_retain_active_cnt.load(std::memory_order_acquire) != 1 ||
                GetSparseSetGenSumForTest() != gen_before + kSparseNumSets ||
                TryFastInitRetainedSparseSlot(sparse, 0, 5) ||
                ExpandSparseRangeDtorEnd(reinterpret_cast<uint8_t**>(sparse + 0x18), 0, 0) != 1 ||
                g_sparse_retain_active_cnt.load(std::memory_order_acquire) != 0) {
                restore_globals();
                return false;
            }
            DestroySparseElemInner(dense + 0 * 0xD8);
        }

        {
            alignas(64) uint8_t unreg_sp[0x80]{};
            alignas(64) uint8_t unreg_dense[0xD8]{};
            *reinterpret_cast<uint8_t**>(unreg_sp + 0x18) = unreg_dense;
            if (TryFastInitRetainedSparseSlot(unreg_sp, 0, 1)) {
                restore_globals();
                return false;
            }
            *reinterpret_cast<uint16_t*>(dense + 0x00) = 3u;
            *reinterpret_cast<void**>(dense + 0x18) = mock_alloc.DoAlloc(&mock_alloc, 64, 8);
            *reinterpret_cast<int32_t*>(dense + 0x20) = 4;
            *reinterpret_cast<void**>(dense + 0x28) = &mock_alloc;
            *reinterpret_cast<void**>(dense + 0x30) = dense + 0x50;
            *reinterpret_cast<int32_t*>(dense + 0x38) = 8;
            *reinterpret_cast<void**>(dense + 0x40) = dense + 0x48;
            *reinterpret_cast<const void**>(dense + 0x48) = &kMockSmallVtbl;
            *reinterpret_cast<void**>(dense + 0xD0) = &mock_alloc;
            *reinterpret_cast<int32_t*>(sparse + 0x24) = 1;
            if (!TryFastRetainResetSparseData(sparse)) {
                restore_globals();
                return false;
            }
            if (TryFastInitRetainedSparseSlot(unreg_sp, 0, 1) ||
                TryFastInitRetainedSparseSlot(unreg_sp, 0, 1)) {
                restore_globals();
                return false;
            }
            if (!TryFastInitRetainedSparseSlot(sparse, 0, 4)) {
                restore_globals();
                return false;
            }
            if (ExpandSparseRangeDtorEnd(reinterpret_cast<uint8_t**>(sparse + 0x18), 0, 0) != 1) {
                restore_globals();
                return false;
            }
            DestroySparseElemInner(dense);

            {
                for (int32_t j = 0; j < 2; ++j) {
                    uint8_t* el = dense + j * 0xD8;
                    std::memset(el, 0, 0xD8u);
                    *reinterpret_cast<uint16_t*>(el + 0x00) = static_cast<uint16_t>(j + 1);
                    *reinterpret_cast<void**>(el + 0x18) = mock_alloc.DoAlloc(&mock_alloc, 64, 8);
                    *reinterpret_cast<int32_t*>(el + 0x20) = 4;
                    *reinterpret_cast<void**>(el + 0x28) = &mock_alloc;
                    *reinterpret_cast<void**>(el + 0x30) = el + 0x50;
                    *reinterpret_cast<int32_t*>(el + 0x38) = 8;
                    *reinterpret_cast<void**>(el + 0x40) = el + 0x48;
                    *reinterpret_cast<const void**>(el + 0x48) = &kMockSmallVtbl;
                    *reinterpret_cast<void**>(el + 0xD0) = &mock_alloc;
                }
                *reinterpret_cast<int32_t*>(sparse + 0x24) = 2;
                if (!TryFastRetainResetSparseData(sparse)) { restore_globals(); return false; }

                if (!TryFastInitRetainedSparseSlot(sparse, 0, 1)) { restore_globals(); return false; }
                if (TryFastInitRetainedSparseSlot(unreg_sp, 0, 1)) { restore_globals(); return false; }

                const uint32_t sp_set = SparseSetIdx(reinterpret_cast<uintptr_t>(sparse));
                const uint64_t gen_before_steady = g_sparse_set_gen[sp_set].gen.load(std::memory_order_acquire);
                *reinterpret_cast<int32_t*>(sparse + 0x24) = 2;
                if (!TryFastRetainResetSparseData(sparse)) { restore_globals(); return false; }
                if (g_sparse_set_gen[sp_set].gen.load(std::memory_order_acquire) != gen_before_steady) {
                    restore_globals();
                    return false;
                }
                if (!TryFastInitRetainedSparseSlot(sparse, 1, 2)) { restore_globals(); return false; }

                OnSparseMapGrowing(sparse);
                if (TryFastInitRetainedSparseSlot(sparse, 0, 1)) { restore_globals(); return false; }
                DestroySparseElemInner(dense + 0 * 0xD8);
                DestroySparseElemInner(dense + 1 * 0xD8);

                alignas(64) int32_t unreg_imap[16];
                for (int i = 0; i < 16; ++i) unreg_imap[i] = -1;
                unreg_imap[1] = 0;
                *reinterpret_cast<int32_t**>(unreg_sp + 0x00) = unreg_imap;
                *reinterpret_cast<int32_t*>(unreg_sp + 0x0C)  = 16;
                *reinterpret_cast<uint8_t**>(unreg_sp + 0x18) = unreg_dense;
                *reinterpret_cast<int32_t*>(unreg_sp + 0x20)  = 1;
                *reinterpret_cast<int32_t*>(unreg_sp + 0x24)  = 1;
                std::memset(unreg_dense, 0, 0xD8u);
                *reinterpret_cast<uint16_t*>(unreg_dense + 0x00) = 1u;
                *reinterpret_cast<void**>(unreg_dense + 0x18) = mock_alloc.DoAlloc(&mock_alloc, 64, 8);
                *reinterpret_cast<int32_t*>(unreg_dense + 0x20) = 4;
                *reinterpret_cast<void**>(unreg_dense + 0x28) = &mock_alloc;
                *reinterpret_cast<void**>(unreg_dense + 0x30) = unreg_dense + 0x50;
                *reinterpret_cast<int32_t*>(unreg_dense + 0x38) = 8;
                *reinterpret_cast<void**>(unreg_dense + 0x40) = unreg_dense + 0x48;
                *reinterpret_cast<const void**>(unreg_dense + 0x48) = &kMockSmallVtbl;
                *reinterpret_cast<void**>(unreg_dense + 0xD0) = &mock_alloc;

                if (!TryFastRetainResetSparseData(unreg_sp)) { restore_globals(); return false; }
                if (!TryFastInitRetainedSparseSlot(unreg_sp, 0, 1)) { restore_globals(); return false; }

                if (ExpandSparseRangeDtorEnd(reinterpret_cast<uint8_t**>(unreg_sp + 0x18), 0, 0) != 1) {
                    restore_globals();
                    return false;
                }
                DestroySparseElemInner(unreg_dense);
                if (TryFastInitRetainedSparseSlot(unreg_sp, 0, 1)) { restore_globals(); return false; }

                // B2-BUG-2 regression: rejecting a tracked slot destroys [n, prev_hwm) and clears slot
                std::memset(unreg_dense, 0, 0xD8u);
                *reinterpret_cast<uint16_t*>(unreg_dense + 0x00) = 1u;
                *reinterpret_cast<void**>(unreg_dense + 0x18) = mock_alloc.DoAlloc(&mock_alloc, 64, 8);
                *reinterpret_cast<int32_t*>(unreg_dense + 0x20) = 4;
                *reinterpret_cast<void**>(unreg_dense + 0x28) = &mock_alloc;
                *reinterpret_cast<void**>(unreg_dense + 0x30) = unreg_dense + 0x50;
                *reinterpret_cast<int32_t*>(unreg_dense + 0x38) = 8;
                *reinterpret_cast<void**>(unreg_dense + 0x40) = unreg_dense + 0x48;
                *reinterpret_cast<const void**>(unreg_dense + 0x48) = &kMockSmallVtbl;
                *reinterpret_cast<void**>(unreg_dense + 0xD0) = &mock_alloc;
                *reinterpret_cast<int32_t*>(unreg_sp + 0x20) = 1;
                *reinterpret_cast<int32_t*>(unreg_sp + 0x24) = 1;
                if (!TryFastRetainResetSparseData(unreg_sp)) { restore_globals(); return false; }
                const int32_t frees_before_rej = mock_alloc.free_count;
                *reinterpret_cast<int32_t*>(unreg_sp + 0x20) = 70000; // exceeds 65536 -> rejected
                if (TryFastRetainResetSparseData(unreg_sp)) { restore_globals(); return false; }
                if (mock_alloc.free_count != frees_before_rej + 1 ||
                    g_sparse_retain_active_cnt.load(std::memory_order_acquire) != 0) {
                    restore_globals();
                    return false;
                }
            }
        }
    }

    // B2-BUG-3 + B2-OPT-1 regression: outer rail removal detection & mode1/mode2 coexistence
    {
        OnSupplyPwchSessionReset();
        alignas(64) uint8_t r14[0x320]{};
        alignas(64) uint8_t r8_graph[0x120]{};
        alignas(64) uint8_t r12_sys[0x180]{};
        alignas(64) uint8_t fake_ctry[0x20]{};
        *reinterpret_cast<uint32_t*>(fake_ctry + 0x08) = 12u;
        *reinterpret_cast<uint8_t**>(r12_sys + 0x78)   = fake_ctry;

        alignas(64) uint8_t chc_buckets[9 * 0x18]{};
        *reinterpret_cast<uint8_t**>(r12_sys + 0x90) = chc_buckets;
        *reinterpret_cast<int32_t*>(r12_sys + 0x98)  = 0;
        *reinterpret_cast<int32_t*>(r12_sys + 0x9C)  = 7;
        r12_sys[0xA0] = 1u;

        alignas(64) uint8_t rh24_b[10 * 0x18]{};
        alignas(64) uint8_t rh12_b[10 * 12]{};
        *reinterpret_cast<uint8_t**>(r14 + 0x08) = rh24_b;
        *reinterpret_cast<int32_t*>(r14 + 0x14)  = 7;
        r14[0x18] = 2u;
        *reinterpret_cast<uint8_t**>(r14 + 0x28) = rh12_b;
        *reinterpret_cast<int32_t*>(r14 + 0x34)  = 7;
        r14[0x38] = 2u;

        // Outer rail graph containing prov 10
        alignas(64) uint8_t outer_b[10 * 0x30]{};
        outer_b[9 * 0x30 + 4] = 0xFFu;
        const uint32_t h10 = SupplyMurmur32(10u) & 7u;
        outer_b[h10 * 0x30 + 4] = 1u;
        *reinterpret_cast<int32_t*>(outer_b + h10 * 0x30 + 8) = 10;
        *reinterpret_cast<uint8_t**>(r8_graph + 0xF0) = outer_b;
        *reinterpret_cast<int32_t*>(r8_graph + 0xF8)  = 1;
        *reinterpret_cast<int32_t*>(r8_graph + 0xFC)  = 7;
        r8_graph[0x100] = 1u;

        uint8_t start_node[32]{};
        *reinterpret_cast<uint16_t*>(start_node + 0x18) = 10u;

        DijkWitnessCapture cap1, cap2;
        if (!cap1.Begin(false, r14, r8_graph, r12_sys, start_node, 32)) { restore_globals(); return false; }
        cap1.NoteRailLookup(10u, true);
        cap1.Commit(r14, r8_graph, r12_sys, 1);

        if (!cap2.Begin(true, r14, r8_graph, r12_sys, start_node, 32)) { restore_globals(); return false; }
        cap2.NoteRailLookup(10u, true);
        cap2.Commit(r14, r8_graph, r12_sys, 2);

        // Both mode 1 and mode 2 must hit without evicting each other (B2-OPT-1)
        if (!TryReplaySupplyDijkstraWitness(false, r14, r8_graph, r12_sys, start_node, 32) ||
            *reinterpret_cast<int32_t*>(r14 + 0x144) != 1 ||
            !TryReplaySupplyDijkstraWitness(true, r14, r8_graph, r12_sys, start_node, 32) ||
            *reinterpret_cast<int32_t*>(r14 + 0x144) != 2) {
            restore_globals();
            return false;
        }

        // Remove outer rail bucket 10 without bumping g_rail_tracks[10].ver (B2-BUG-3)
        outer_b[h10 * 0x30 + 4] = 0u;
        *reinterpret_cast<int32_t*>(r8_graph + 0xF8) = 0;
        if (TryReplaySupplyDijkstraWitness(false, r14, r8_graph, r12_sys, start_node, 32)) {
            restore_globals();
            return false;
        }
    }

    restore_globals();
    return true;
}

}
