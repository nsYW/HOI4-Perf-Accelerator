#pragma once
#include <cstdint>

namespace hoi4_sim {

struct SimAccelConfig {
    bool modifier_getvalue_accel = true; // L1 1B/ID flag shadow CModifier::GetValue
    bool array_insert_memmove    = true; // Replace 2-pass scalar std::rotate with inline shift/memmove
    bool varmap_find_accel       = true; // Fast unrolled FNV-1a + inline SWAR CVariableMap::Find
    bool supply_heap_floyd_sift  = true; // Floyd Hole-Sift on both SupplyHeap::SiftDown #1 & #2
    bool strategic_air_invert    = true; // S-FOLD loop inversion on CStrategicAir::HourlyUpdateThreadedInternal
    bool sparse_remove_o1        = true; // O(N)->O(1) sparse-set swap-remove on 0x00D584A0 (#1 Spike-Self!)
    bool varmap_write_fastpath   = true; // Fast existing-key SWAR path on CVariableMap::InsertOrGetValue + TryEmplace
    bool leaf_assert_bypass      = true; // Zero-frame leaf fastpaths (Tag, TradeInf, SparseLookup, IsAtWar)
    bool frustum_cull_simd       = true; // 4-wide SSE2 branchless frustum culling + 64x batched atomics (21.1s!)
    bool script_const_fastpath   = true; // Zero-frame constant-literal fastpath on CScriptedValue::Evaluate (#1 Spike!)
    bool rel_can_trade_hoist     = true; // Hoist L1 checks + fuse 3 calls in CRelation::CanTrade (21.1s incl!)
    bool gauss_score_closedform  = true; // O(N)->O(1) Gauss series + inlined ScoreEval (14.1s W#5!)
    bool supply_helpers_accel    = true; // Full RH24 RobinHood displacement + Arr4PushBack leaf
    bool tree48_clear_iterative  = true; // Iterative RB-tree teardown + direct mi_free (10.14s M+W!)
    bool supply_motor_simd       = true; // Single-pass SSE2 SupplyMotorizationFactor (5.15s double-scan!)
    bool sound_fade_leaf         = true; // Zero-frame leaf fastpath SoundFadeUpdate (4.97s Main #3!)
    bool unit_supply_shadow_scan = true; // Inlined L1 modifier-shadow UnitNeedSupplyScan (4.21s Main #5!)
    bool varmap_clear_sso        = true; // Inlined SSO CVariableMap::Clear + direct mi_free (2.59s Main!)
    bool fixed_sqrt_tls_memo     = true; // 1024-entry L1 TLS exact memo cache on CFixedPoint::Sqrt (8.86s!)
    bool supply_memo_fastpath    = true; // 0-push inline RH24 probe on SupplyMemoLookup (21.96s incl!)
    bool arr4_resize_sse2        = true; // 0-push 4x SSE2 fill on CPdxArray<int32>::Resize (4.23s!)
    bool missing_ref_copy_fix    = true; // Fix missing-& heap-copy bug (0xD13620) + ResourceCalc (6.11s!)
    bool heap8_sift_and_tag_eq   = true; // Heap8 Hole-Sift + StateControllerMatch + Tag::IsSameCountry
    bool supply_dijkstra_engine  = true; // 4-ary indexed heap + 16B key + sea-CSR SupplyDijkstra #1 & #2
    bool naval_astar_engine      = true; // Zero-alloc TLS 4-ary indexed A* FindNavalPath + CanTraverse (10.7s Main!)
    bool main_spike_leaves       = true; // 0-push StateResOutput (Spike#1) + HasActiveResItem (Main#15)
    bool state_astar_engine      = true; // Zero-alloc TLS gen-stamped FindStatePath A* + 6-cycle sqrtsd (11.6s!)
    bool overlord_stack_accel    = true; // Stack-chain FindWarOverlord + FindAllyOverlord (0-alloc, 7.4s+!)
    bool supply_motor_bsearch    = true; // SupplyMotorReq hoisted/inlined + branchless 64b BSearch40 (10.7s!)
    bool airbase_fused_update    = true; // Single-pass fused AirBaseUpdate + BSR (eliminates 2x wing scan, 6.8s!)
    bool state_trade_hash_sync   = true; // O(S) hash-set StateTradeSync (kills O(S^2) Main#4 + Spike#6!)
    bool sort16_fill16_simd      = true; // SortItem16 + SSE2 FillU16 + 0-idiv RingBufAccum64 + GaussMulLeaf
    bool wave11_final_sweep      = true; // AirBaseCountSum + StateGetModVal + StateGetResBase + ResetSupplyWork/Sparse
    bool hash_and_mp_accel       = true; // 4x ILP MurmurHash3 + Fast MD5::transform + MP CSendChunk/ReceiveChunk VSync unthrottle
    bool formula_micro_jit       = true; // W^X x86-64 Micro-JIT for CScriptedValueFormula::Evaluate (0x0059A130)
    bool bool_trigger_micro_jit  = true; // W^X x86-64 Micro-JIT for CAndTrigger/CNorTrigger/COrTrigger (84.3s Incl!)
    bool parallel_render_sort    = true; // O(N) Radix + Deterministic ParPool SortRenderKeys16 (11.5s Main#4!)
    bool wave14_deep_sweep       = true; // SeqLock GetTokenString (14.6s) + 23x FindByHashedStr + FlipDir + SupplyPar + BlockOrder
    bool peace_and_area_accel    = true; // Peace Conference Area-Rebuild Batching + RegisterProvinces + SupplyParallelScoreAccum (21.8s!)
    bool wave16_17_spikes_workers = true; // Spike#1/#4 Resource leaves + Sqrt/Dist/Emplace16 + CanPass/CanNavalAdj + 3x ERMS + Heap32 Floyd-Sift
    bool wave18_19_all_tiers      = true; // Script/VarMap zero-malloc freeze killers + Zero-IDIV Weather + Leaves + Startup Pair Pre-Filter + Worker3 SSE2 Frustum + RH160
    bool wave20_self_and_workers  = true; // TradeEligibleScan per-country cache + BuildingHealthRatio 0-div + SupplyScore Hub-Memo + Naval Static CSR + Dijkstra Active-Port Shrink
    bool wave27_stutter_and_workers = true; // SSE2 Delete2DObject/RemovePtrArr + Inlined IsAnyCountryWithRelState2 + GetProvEdgeTarget + 64-bit FindSortedEntry12
    void (*mp_activity_cb)()     = nullptr;
    bool (*is_ecore_fn)() noexcept = nullptr;
};

struct SimAccelStats {
    bool     mod_get_hooked      = false;
    bool     varmap_find_hooked  = false;
    uint32_t array_insert_hooked = 0;
    bool     supply_sift_hooked  = false;
    bool     supply_sift2_hooked = false;
    bool     air_invert_hooked   = false;
    bool     sparse_rem_hooked   = false;
    bool     varmap_ins_hooked   = false;
    bool     varmap_emp_hooked   = false;
    uint32_t leaf_fast_hooked    = 0;
    bool     frustum_cull_hooked = false;
    bool     script_val_hooked   = false;
    bool     rel_trade_hooked    = false;
    uint32_t gauss_score_hooked  = 0;
    uint32_t supply_help_hooked  = 0;
    uint32_t wave6_hooked        = 0;
    uint32_t wave7_hooked        = 0;
    uint32_t wave9_hooked        = 0;
    uint32_t wave10_hooked       = 0;
    uint32_t wave11_hooked       = 0;
    uint32_t wave12_hooked       = 0;
    bool     formula_jit_hooked  = false;
    uint64_t formula_jit_count   = 0;
    uint32_t bool_trig_jit_hooked = 0;
    uint64_t bool_trig_jit_count  = 0;
    bool     par_render_sort_hooked = false;
    uint32_t wave14_hooked       = 0;
    uint32_t wave15_hooked       = 0;
    uint64_t peace_area_rebuilds_saved = 0;
    uint32_t wave16_17_hooked    = 0;
    uint32_t erms_patches        = 0;
    uint32_t wave18_19_hooked    = 0;
    uint32_t wx_micro_stubs      = 0;
    uint32_t wave20_hooked       = 0;
    uint32_t wave22_hooked       = 0;
    uint32_t wave23_hooked       = 0;
    uint32_t wave25_hooked       = 0;
    uint32_t wave26_hooked       = 0;
    uint32_t wave27_hooked       = 0;
    uint32_t late_game_hooked    = 0;
    uint32_t lpt_sched_hooked    = 0;
    uint32_t supply_pwch_hooked  = 0;
    uint32_t kswi_jit_hooked     = 0;
    uint32_t jzmc_accel_hooked   = 0;
    uint32_t unit_ai_accel_hooked = 0;
    uint32_t render_accel_hooked = 0;
    uint64_t cgui_null_rescued   = 0;
    uint64_t lifecycle_world_resets = 0;
};

bool InitSimAccel(uintptr_t host_base, const SimAccelConfig& cfg);

// Refreshes the L1 CModifierDefinition flag shadow if g_ModDefDB or active DLC mask changed.
void RefreshModifierShadowIfNeeded() noexcept;

// Polls CGameState* via SessionLifecycleBus to invalidate read-only caches on campaign reload.
void PollGameWorldLifecycle(void* game_state) noexcept;

SimAccelStats GetSimAccelStats();

// Offline unit tests (100% bit-exact parity verification)
bool RunSimAccelUnitTests();

} // namespace hoi4_sim
