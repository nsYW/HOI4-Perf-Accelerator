#pragma once
#include <cstdint>

namespace hoi4_sigs {
struct ResolvedSigs;
}

namespace hoi4_accel {

// Live telemetry counters for Module B (Supply P-WCH / S-FOLD / Zero-Churn Heap Killers).
struct SupplyPwchStats {
    uint32_t hooks_installed       = 0u;
    uint32_t hooks_failed          = 0u;

    // B1: Per-Country Supply Dijkstra P-WCH Witness Cache + Rail Graph Content Hash
    uint64_t dijkstra_hits         = 0u;
    uint64_t dijkstra_misses       = 0u;
    uint64_t dijkstra_replays      = 0u;
    uint64_t rail_hash_skips       = 0u;
    uint64_t rail_hash_changes     = 0u;
    uint64_t full_supply_resets    = 0u;

    // B2: UpdateNavalSupplyZones Output-Diff Scatter Skip
    uint64_t naval_scatter_skips   = 0u;
    uint64_t naval_scatter_misses  = 0u;

    // B3: TLS FlatGenMemo on SupplyNonLocalRoute / SupplyMemoLookup
    uint64_t tls_memo_hits         = 0u;
    uint64_t tls_memo_misses       = 0u;
    uint64_t tls_memo_fallbacks    = 0u;

    // B4: S-FOLD Hoist on SupplyHubProvDist + Pre-Reserve/Inline on SupplyHubAllyMotor
    uint64_t hub_hoist_hits        = 0u;
    uint64_t hub_hoist_misses      = 0u;
    uint64_t ally_motor_calls      = 0u;
    uint64_t ally_motor_prereserves = 0u;

    // B5: Capacity-Retaining ResetSparseData Buffer Pool
    uint64_t sparse_retain_resets  = 0u;
    uint64_t sparse_retain_reuses  = 0u;
    uint64_t sparse_retain_trimmed = 0u;
};

// Optional fast-path callback overrides supplied by hoi4_sim_accel.cpp (any nullptr
// member is automatically resolved from `base + sigs.rva_*` inside InstallSupplyPwchHooks).
struct SupplyPwchContext {
    using FnDijkCalcHubCost   = int64_t*(__fastcall*)(const uint8_t* r12_sys, int64_t* out, uint64_t pair_u64);
    using FnArr4PushBack      = void*(__fastcall*)(void* arr, const int32_t* val);
    using FnArr4Resize        = void(__fastcall*)(void* arr, int32_t new_size, const int32_t* fill_val);
    using FnRH24TryEmplace    = void*(__fastcall*)(void* map, void* out_res, uint32_t hash,
                                                   const int32_t* key, const uint64_t* val);
    using FnRH12TryEmplace    = void*(__fastcall*)(void* map, void* out_res, uint32_t hash,
                                                   const int32_t* key, const int32_t* val);
    using FnGaussMulLeaf      = int64_t*(__fastcall*)(const uint8_t* self, int64_t* out,
                                                      const void* hub, const uint8_t* item);
    using FnSparseLookup      = uint8_t*(__fastcall*)(uint8_t* obj, int32_t key);
    using FnScoreEmplace16    = void*(__fastcall*)(uint8_t* arr, const uint16_t* w0,
                                                   const uint16_t* w2, const int64_t* v8);

    FnDijkCalcHubCost calc_hub_cost_fn   = nullptr;
    FnArr4PushBack    arr4_push_fn       = nullptr;
    FnArr4Resize      arr4_resize_fn     = nullptr;
    FnRH24TryEmplace  rh24_emplace_fn    = nullptr;
    FnRH12TryEmplace  rh12_emplace_fn    = nullptr;
    FnGaussMulLeaf    gauss_mul_leaf_fn  = nullptr;
    FnSparseLookup    sparse_lookup_fn   = nullptr;
    FnScoreEmplace16  score_emplace16_fn = nullptr;
    bool              sparse_lookup_hooked          = false;
    bool              supply_prov_range_dtor_hooked = false;
};

// Installs all Module B hooks (UpdateSupply, RebuildHubRailGraph, SupplyNonLocalRoute,
// SupplyHubProvDist, SupplyHubAllyMotor) using eng::patch::InstallInlineAuto.
void InstallSupplyPwchHooks(uintptr_t base,
                            const hoi4_sigs::ResolvedSigs& sigs,
                            const SupplyPwchContext& ctx,
                            uint32_t& hooks_installed,
                            uint32_t& hooks_failed) noexcept;

void InstallSupplyPwchHooks(uintptr_t base,
                            const hoi4_sigs::ResolvedSigs& sigs,
                            uint32_t& hooks_installed,
                            uint32_t& hooks_failed) noexcept;

// Call on world load / new game / save reload to atomically invalidate all supply caches.
void OnSupplyPwchSessionReset() noexcept;

void GetSupplyPwchStats(SupplyPwchStats& out) noexcept;

// -----------------------------------------------------------------------------
// B1: P-WCH Per-Country Supply Dijkstra Witness Replay & Capture APIs
// -----------------------------------------------------------------------------

// Attempts O(witness) verification & bit-exact replay of RunSupplyDijkstra<IsMode2>.
// Returns true iff ALL inputs and minimal witnesses match bit-identically and all outputs
// (settled_count, arr148, 10 hub fields, RH24, RH12) have been restored into `r14_out`.
bool TryReplaySupplyDijkstraWitness(bool is_mode2,
                                    uint8_t* r14_out,
                                    const uint8_t* r8_graph,
                                    const uint8_t* r12_sys,
                                    const uint8_t* r9_start,
                                    int32_t num_provs) noexcept;

// Lightweight RAII/stack handle backed by TLS buffers (0 heap allocations per miss once warm)
// used by RunSupplyDijkstra<IsMode2> on a witness miss to capture exact minimal witnesses.
class DijkWitnessCapture {
public:
    DijkWitnessCapture() noexcept = default;

    // Captures pre-Dijkstra immutable inputs (start_node, hub_map, pre-Dijkstra hub fields,
    // sys_arr160, rail graph epochs). Returns false if capture is disabled/ineligible.
    bool Begin(bool is_mode2,
               uint8_t* r14_out,
               const uint8_t* r8_graph,
               const uint8_t* r12_sys,
               const uint8_t* r9_start,
               int32_t num_provs) noexcept;

    // Records a settled local hub (hub != nullptr && *(int32_t*)(hub + 0x80) <= 0).
    void NoteSettledLocalHub(int32_t hub_idx, bool pushed_arr148, int32_t prov_u) noexcept;

    // Records whether settled node `u` had a bucket in `r8_graph->+0xF0`.
    void NoteRailLookup(uint16_t u, bool found_outer) noexcept;

    // Records the first blocking province `req_prov` where `allow_arr[req_prov] == 0`.
    void NoteAllowBlocked(int32_t req_prov) noexcept;

    // Records an allowed province `req_prov` where `allow_arr[req_prov] != 0`.
    void NoteAllowPassed(int32_t req_prov) noexcept;

    // Records that settled node `u` is a naval hub (`hub->+0x08 == 3`), and whether naval CSR ran.
    void NoteNavalHubSettled(uint16_t u, bool used_naval_csr) noexcept;

    // Captures finalized outputs (10 hub fields, RH24/RH12 slots, naval port states) and commits.
    void Commit(uint8_t* r14_out,
                const uint8_t* r8_graph,
                const uint8_t* r12_sys,
                int32_t settled_count) noexcept;

    [[nodiscard]] bool IsActive() const noexcept { return active_; }

private:
    bool active_ = false;
};

// -----------------------------------------------------------------------------
// B2: P-WCH Output-Diff Scatter Skip for DetourUpdateNavalSupplyZones (0x012B82A0)
// -----------------------------------------------------------------------------

// Resolves country index `cidx` from `CCountryCtx* arg_rdx` (`arg_rdx+0x78 -> +0x08`).
// Returns UINT32_MAX if unresolved/out-of-range.
uint32_t ResolveSupplyCountryIndex(const void* ctry_ctx) noexcept;

// Call AFTER Loops 2-4 compute TLS `region_zone[0..num_regions)` & `region_avoid[0..num_regions)`
// and BEFORE the two 26KB `memset`s + sea-province scatters!
// - Returns true: `prov_zone` & `prov_avoid` sea provinces are already 100% byte-identical
//   (any removed coastal port provinces from previous tick are cleared to -1 automatically).
//   Caller skips both 26KB `memset`s and all sea-province scatters, proceeding directly to Loop 5!
// - Returns false: cache updated with current `(region_zone, region_avoid, buffer ptrs/counts)`.
//   Caller executes both `memset`s + sea-province scatters + Loop 5 normally.
bool TrySkipNavalSupplyScatter(void* work,
                               const int16_t* region_zone,
                               const int16_t* region_avoid,
                               uint32_t num_regions,
                               uint32_t cidx) noexcept;

// Overload accepting uint16_t* / uint8_t* (for callers passing unsigned zone buffers or tests).
bool TrySkipNavalSupplyScatter(void* work,
                               const uint16_t* region_zone,
                               const uint8_t* region_avoid,
                               uint32_t num_regions,
                               uint32_t cidx) noexcept;

// -----------------------------------------------------------------------------
// B3: 30.9 GB Heap Killer — TLS FlatGenMemo for SupplyMemoLookup / SupplyProvCollect
// -----------------------------------------------------------------------------

// Fast read-only probe for DetourSupplyProvCollect (0x012BCEE0).
// Returns true iff TLS memo is bound to `memo_map` and `key` has a finalized value (`!= -100000LL`).
bool TryTlsSupplyMemoProbe(const void* memo_map, uint32_t key, int64_t& out_val) noexcept;

// Fast O(1) get-or-insert slot for DetourSupplyMemoLookup (0x012AF0C0).
// Returns true iff TLS memo owns `memo_map` and `key` is in range: `*out_slot` points directly
// to the thread-local `int64_t` slot (initialized to `-100000LL` on first insert in this call).
// Returns false -> caller falls back to original RobinHoodMap24 seamlessly.
bool TryTlsSupplyMemoLookup(void* memo_map, uint32_t key, int64_t** out_slot) noexcept;

// -----------------------------------------------------------------------------
// B5: 150-185 GB Heap Killer — Capacity-Retaining ResetSparseData & SparseLookup
// -----------------------------------------------------------------------------

// Call at entry to DetourResetSparseData (0x0157F950).
// Retains inner `+0x18` and `+0x30` capacities in-place for slots [0..n), clears `idx_map`
// and scalar fields, resets `dense.size = 0`, and resizes `state_heads`/`region_heads`.
// Trims excess retained tail `[n..old_hwm)` cleanly via HOI4's allocator when a country shrinks.
// Returns true if reset completed; false -> caller runs original DetourResetSparseData path.
bool TryFastRetainResetSparseData(void* sparse_data) noexcept;

// Call inside DetourSparseIndexedLookup (0x0157E400) when `slot < 0 && sz < cap`, BEFORE
// zero-initializing `elem = dense + sz * 0xD8`.
// Returns true iff slot `sz` holds valid retained inner buffers: header scalars are initialized
// identically to fresh ctor while preserving `(p18, cap18, alloc18)` and `(p30, cap30, alloc30)`.
// Caller then links `state_heads`/`region_heads` and returns `elem`.
bool TryFastInitRetainedSparseSlot(void* sparse_data, int32_t sz, int32_t key) noexcept;

// Call inside DetourSparseIndexedLookup RIGHT BEFORE calling `g_orig_sparse_lookup` on `sz == cap`.
// Clears our retained tracking for `sparse_data` (all [0..hwm) are already live in [0..sz), so
// vanilla growth moves and destroys 100% of them with zero leaks).
void OnSparseMapGrowing(void* sparse_data) noexcept;

// Call at entry to DetourSupplyProvRangeDtor (0x00F48CA0).
// If `arr_slot` belongs to a tracked `CSupplySparseMap` with `retained_hwm > end_idx`, returns
// `retained_hwm` and clears tracking so the destructor frees 100% of retained tail buffers!
int32_t ExpandSparseRangeDtorEnd(uint8_t** arr_slot, int32_t begin_idx, int32_t end_idx) noexcept;

// Offline bit-exact unit test suite covering B1, B2, B3, B4, B5 (callable from test_hoi4_offline).
bool RunSupplyPwchUnitTests();

} // namespace hoi4_accel
