#pragma once
#include <cstdint>
#include <cstddef>

namespace hoi4_sigs {

constexpr size_t kMaxArrayInsertSites = 4;
constexpr size_t kMaxFindHashStrSites = 24;

struct ResolvedSigs {
    // PE identity
    uint32_t pe_timestamp     = 0;
    uint32_t pe_size_of_image = 0;
    uint32_t pe_checksum      = 0;
    bool     from_disk_cache  = false;
    double   solve_ms         = 0.0;

    // IAT slots (kernel32.dll)
    uint32_t iat_heap_alloc       = 0;
    uint32_t iat_heap_free        = 0;
    uint32_t iat_heap_realloc     = 0;
    uint32_t iat_heap_size        = 0;
    uint32_t iat_switch_to_thread = 0;

    // Global data RVAs
    uint32_t rva_crt_heap_ptr     = 0;
    uint32_t rva_mod_def_db_ptr   = 0; // g_ModDefDB* (CModifierDefinition array ptr)
    uint32_t rva_dlc_mask_fn_ptr  = 0; // g_GetDlcMask* (uint32(*)())
    uint32_t rva_gamestate_ptr    = 0; // g_GameState* (0x033E3B30)
    uint32_t rva_gauss_a_ptr      = 0; // GaussSeries global A
    uint32_t rva_gauss_b_ptr      = 0; // GaussSeries global B (step_dec)
    uint32_t rva_gauss_c_ptr      = 0; // GaussSeries global C (rate)
    uint32_t rva_score_day_ptr    = 0; // ScoreEval global int32 day
    uint32_t rva_score_mul_ptr    = 0; // ScoreEval global int64 mul
    uint32_t rva_supply_motor_ptr = 0; // SupplyMotorFactor global int64 scale (0x033E9208)
    uint32_t rva_hoi4_op_delete   = 0; // hoi4 operator delete(void*, size_t) (0x025A39E8)
    uint32_t rva_sound_set_flag   = 0; // SoundFade callee #2 (0x02301640)
    uint32_t rva_sound_get_inner  = 0; // SoundFade callee #3 inner (0x024340C0)
    uint32_t rva_sound_destroy    = 0; // SoundFade callee #4 (0x022FEC00)
    uint32_t rva_sv_formula_eval  = 0; // CScriptedValueFormula::Evaluate (0x0059A130)
    uint32_t rva_dijk_sea_dist_ptr  = 0; // SupplyDijkstra sea distance matrix ptr (0x033EDB80)
    uint32_t rva_dijk_hub_cost_a    = 0; // SupplyDijkstra hub cost factor A (0x033E96B0)
    uint32_t rva_dijk_hub_cost_b    = 0; // SupplyDijkstra hub cost factor B (0x033E9778)
    uint32_t rva_dijk_naval_mul     = 0; // SupplyDijkstra naval cap mul (0x033E65C8)
    uint32_t rva_dijk_naval_add     = 0; // SupplyDijkstra naval cap add (0x033E6508)
    uint32_t rva_dijk_naval_min     = 0; // SupplyDijkstra naval cap min (0x033E6438)
    uint32_t rva_dijk_calc_hub_cost = 0; // SupplyDijkstra calc hub cost leaf (0x012B9B30)
    uint32_t rva_rh12_try_emplace   = 0; // RobinHood12::TryEmplace (0x001CC300)
    uint32_t rva_naval_reconstruct  = 0; // FindNavalPath ReconstructPath (0x013E4340)
    uint32_t rva_naval_canal_ok     = 0; // CanNavalPathTraverse IsCanalAllowed (0x015E6800)
    uint32_t rva_naval_has_port     = 0; // CanNavalPathTraverse HasNavalBase (0x00EF0E80)
    uint32_t rva_game_static_ptr    = 0; // g_GameStatic* (0x033E3950) (0x001F18C0)

    uint32_t rva_task_wait          = 0; // CTask::Wait
    uint32_t rva_task_add_worker    = 0; // CTaskManager::AddWorker
    uint32_t rva_worker_entry       = 0; // CTaskManager::WorkerEntry
    uint32_t rva_task_init_base     = 0; // CTaskManager::InitBase
    uint32_t rva_task_init          = 0; // CTaskManager::Init
    uint32_t rva_hourly_tick        = 0; // CHourlyTick
    uint32_t rva_ingame_idler_vtbl  = 0; // CInGameIdler vtable
    uint32_t rva_ingame_idler_upd   = 0; // CInGameIdler::v[4]
    uint32_t rva_ingame_idler_rndr  = 0; // CInGameIdler::v[29]
    uint32_t rva_swapchain_present  = 0; // CD3D11Device::Present

    uint32_t rva_modifier_get_value = 0; // CModifier::GetValue (8/8 mods!)
    uint32_t rva_var_map_find       = 0; // CVariableMap::Find (TNO/MD #2!)
    uint32_t rva_array_insert_8[kMaxArrayInsertSites]{}; // CPdxArray<Pair8>::InsertAt (3-reversal rotate fix!)
    uint32_t array_insert_8_count   = 0;

    uint32_t rva_worker_try_pop     = 0; // CTaskManager::TryPopOrSleep (0x0255D2A0, #1 Worker!)
    uint32_t rva_supply_heap_sift   = 0; // Supply BinaryHeap::SiftDown #1 (0x012AE9F0)
    uint32_t rva_strategic_air_upd  = 0; // CStrategicAirManager::HourlyUpdateThreadedInternal (0x00CC6090)

    uint32_t rva_supply_heap_sift2  = 0; // Supply BinaryHeap::SiftDown #2 (0x012AE830, SupplyBFS twin)
    uint32_t rva_sparse_remove_all  = 0; // SparseSet::RemoveAll (0x00D584A0, #1 Spike-Self O(N)->O(1)!)
    uint32_t rva_varmap_try_emplace = 0; // CVariableMap::TryEmplace (0x00C1B610, #3 Spike-Self)
    uint32_t rva_varmap_get_or_ins  = 0; // CVariableMap::InsertOrGetValue (0x00C1D310, #5 Spike-Self)
    uint32_t rva_tag_get_index      = 0; // CCountryTag::GetIndex (0x00C0A4E0, 9.86s leaf fastpath)
    uint32_t rva_tag_get_country    = 0; // CCountryTag::GetCountry (0x00C09940, 11.10s leaf fastpath)
    uint32_t rva_tag_get_country2   = 0; // CCountryTag::GetCountry const (0x00C093E0, 1565 callers)
    uint32_t rva_trade_influence    = 0; // GetCachedTradeInfluence (0x007354C0, 14.42s leaf fastpath)

    uint32_t rva_frustum_cull       = 0; // MapGraph::FrustumCullRange (0x00BA6870, 21.1s #2 Worker!)
    uint32_t rva_script_val_eval    = 0; // CScriptedValue::Evaluate (0x0058D2C0, #1 Spike-Self!)
    uint32_t rva_sparse_lookup      = 0; // SparseIndexedLookup (0x0157E400, 7.5s M+W!)
    uint32_t rva_is_at_war_with     = 0; // CCountry::IsAtWarWith (0x00749580, 5.8s W!)

    uint32_t rva_rel_can_trade      = 0; // CRelation::CanTrade (0x00D81720, 2.29x speedup!)
    uint32_t rva_gauss_series       = 0; // FixedPoint GaussSeries (0x0157ED20, 5.53x O(1)!)
    uint32_t rva_score_eval         = 0; // SupplyScoreEval (0x019DC560, 1.90x speedup!)
    uint32_t rva_rh24_try_emplace   = 0; // RobinHood24::TryEmplace (0x0033E850)
    uint32_t rva_arr4_push_back     = 0; // CPdxArray<int32>::PushBack (0x0012E0D0, x6 Supply!)

    uint32_t rva_tree48_clear       = 0; // std::_Tree<Node48>::clear (0x001B5BD0)
    uint32_t rva_supply_motor_fac   = 0; // GetSupplyMotorizationFactor (0x019DCD60)
    uint32_t rva_sound_fade_upd     = 0; // SoundFadeUpdate (0x013239A0)
    uint32_t rva_unit_supply_scan   = 0; // UnitNeedSupplyScan (0x00A250E0)
    uint32_t rva_varmap_clear       = 0; // CVariableMap::Clear (0x00C1D710)

    uint32_t rva_fixed_sqrt         = 0; // CFixedPoint::Sqrt (0x02579040)
    uint32_t rva_supply_memo_lookup = 0; // SupplyMemoLookup (0x012AF0C0)
    uint32_t rva_arr4_resize        = 0; // CPdxArray<int32>::Resize (0x00204D60)
    uint32_t rva_missing_ref_lookup = 0; // MissingRefCopy bug (0x00D13620)
    uint32_t rva_resource_calc      = 0; // ResourceCalc (0x01208710)
    uint32_t rva_heap8_sift_down    = 0; // BinaryHeap8::SiftDown #3 (0x013E4210)
    uint32_t rva_state_ctrl_match   = 0; // StateControllerMatch (0x00D16290)
    uint32_t rva_tag_is_same        = 0; // CCountryTag::IsSameCountry (0x00C0A340)
    uint32_t rva_supply_dijkstra1   = 0; // SupplyDijkstra #1 (0x012A11E0)
    uint32_t rva_supply_dijkstra2   = 0; // SupplyDijkstra #2 (0x0129FE60)

    uint32_t rva_naval_astar        = 0; // FindNavalPath A* (0x013E86B0)
    uint32_t rva_naval_can_traverse = 0; // CanNavalPathTraverse (0x013E4490)
    uint32_t rva_state_res_output   = 0; // StateResourceOutputCalc (0x00D15F80)
    uint32_t rva_has_active_res     = 0; // HasActiveResourceItem (0x00A27500)

    uint32_t rva_find_state_path    = 0; // FindStatePath A* (0x00CFD2F0)
    uint32_t rva_find_war_overlord  = 0; // FindWarOverlord (0x015E5F90)
    uint32_t rva_find_ally_overlord = 0; // FindAllyOverlord (0x015E6170)
    uint32_t rva_supply_motor_req   = 0; // SupplyMotorReq (0x012C0970)
    uint32_t rva_bsearch40          = 0; // BSearch40 (0x0129FD80)
    uint32_t rva_airbase_update     = 0; // AirBaseUpdate (0x00CB6B00)
    uint32_t rva_state_trade_sync   = 0; // StateTradeSync (0x00D1B810)
    uint32_t rva_sort_item16        = 0; // SortItem16 (0x00F3E5E0)
    uint32_t rva_fill_u16           = 0; // FillU16 (0x012A87E0)
    uint32_t rva_ringbuf_accum64    = 0; // RingBufAccum64 (0x015B5D70)
    uint32_t rva_gauss_mul_leaf     = 0; // GaussMulLeaf (0x00F48F10)
    uint32_t rva_state_path_recon   = 0; // helper: StatePathReconstruct (0x00D08700)
    uint32_t rva_is_allied_slow     = 0; // helper: IsAlliedSlow (0x00749680)
    uint32_t rva_air_wing_check1    = 0; // helper: AirWingCheck1 (0x00B64060)
    uint32_t rva_air_wing_check2    = 0; // helper: AirWingCheck2 (0x01008580)
    uint32_t rva_air_wing_check3    = 0; // helper: AirWingCheck3 (0x01008470)
    uint32_t rva_air_wing_stat      = 0; // helper: AirWingStat (0x00FE73D0)
    uint32_t rva_air_table_ptr      = 0; // global: AirMissionTablePtr (0x033ED5B0)
    uint32_t rva_air_mult_ptr       = 0; // global: AirMissionMultPtr (0x033EB4C8)
    uint32_t rva_hoi4_op_new        = 0; // helper: hoi4 operator new (0x025A39AC)
    uint32_t rva_trade_item_ctor    = 0; // helper: StateTradeItem ctor (0x00D05FE0)
    uint32_t rva_trade_entry_dtor   = 0; // helper: TradeEntry dtor (0x00D16180)
    uint32_t rva_trade_arr_erase    = 0; // helper: TradeArr erase (0x00D1F460)

    uint32_t rva_airbase_count_sum  = 0; // AirBaseCountSum (0x00CAC980)
    uint32_t rva_state_get_mod_val  = 0; // StateGetModVal (0x00A25A10)
    uint32_t rva_state_get_res_base = 0; // StateGetResBase (0x00A26730)
    uint32_t rva_reset_supply_work  = 0; // ResetSupplyWork (0x012B1160)
    uint32_t rva_reset_sparse_data  = 0; // ResetSparseData (0x0157F950)
    uint32_t rva_sparse_clear_arr   = 0; // helper: 0x00F4A800
    uint32_t rva_supply_clear_b8    = 0; // helper: 0x00F4A830
    uint32_t rva_supply_clear_2a8   = 0; // helper: 0x00A437A0

    uint32_t rva_zlib_deflate_init2 = 0; // zlib 1.2.8 deflateInit2_ (0x024CD100)
    uint32_t rva_zlib_deflate       = 0; // zlib 1.2.8 deflate (0x024CC6B0)
    uint32_t rva_zlib_deflate_end   = 0; // zlib 1.2.8 deflateEnd (0x024CD030)
    uint32_t rva_zlib_deflate_reset = 0; // zlib 1.2.8 deflateReset (0x024CD380)
    uint32_t rva_zlib_inflate_init2 = 0; // zlib 1.2.8 inflateInit2_ (0x024CF820)
    uint32_t rva_zlib_inflate_init  = 0; // zlib 1.2.8 inflateInit_ (0x024CF980)
    uint32_t rva_zlib_inflate       = 0; // zlib 1.2.8 inflate (0x024CDFA0)
    uint32_t rva_zlib_inflate_end   = 0; // zlib 1.2.8 inflateEnd (0x024CF7C0)
    uint32_t rva_zlib_inflate_reset = 0; // zlib 1.2.8 inflateReset (0x024CFAA0, libpng multi-chunk!)
    uint32_t rva_zlib_crc32_little  = 0; // zlib 1.2.8 crc32_little (0x024E0B20)
    uint32_t rva_zlib_adler32       = 0; // zlib 1.2.8 adler32 (0x024E0830)
    uint32_t rva_md5_transform      = 0; // MD5::transform (0x0257A830)
    uint32_t rva_murmurhash3_stream = 0; // MurmurHash3_stream (0x02576930, 1.47s Startup!)
    uint32_t rva_mp_send_chunk      = 0; // CSendChunk::Execute (0x023617E0)
    uint32_t rva_mp_recv_chunk      = 0; // CTransfer::ReceiveChunk (0x02360E90)

    uint32_t rva_sv_guard_ctor      = 0; // CScopeGuard::ctor (0x0058A330)
    uint32_t rva_sv_guard_dtor      = 0; // CScopeGuard::dtor (0x0058A740)
    uint32_t rva_and_trig_eval      = 0; // CAndTrigger::Evaluate (0x00592FB0, 84.3s Incl!)
    uint32_t rva_nor_trig_eval      = 0; // CNorTrigger::Evaluate (0x00593030)
    uint32_t rva_or_trig_eval       = 0; // COrTrigger::Evaluate (0x005930B0)
    uint32_t rva_sort_render16      = 0; // SortRenderKeys16 (0x00BA4540, 11.5s Main#4, Parallel+Radix!)

    uint32_t rva_get_token_str      = 0; // GetTokenString (0x025424A0, 14.6s MD lock contention!)
    uint32_t rva_grow_str_table     = 0; // GrowStrTable (0x02543EC0)
    uint32_t rva_tok_init_flag      = 0; // g_tok_init_flag (0x03695A00)
    uint32_t rva_tok_max_idx        = 0; // g_tok_max_idx (0x03695A04)
    uint32_t rva_tok_empty_str      = 0; // g_tok_empty_str (0x03145B68)
    uint32_t rva_tok_rwlock         = 0; // g_tok_rwlock (0x03695A28)
    uint32_t rva_tok_str_table      = 0; // g_tok_str_table (0x03695A30)
    uint32_t rva_flip_dir           = 0; // FlipDir (0x00122310, 5.97s Worker!)
    uint32_t rva_sup_par_reset      = 0; // SupplyParallelReset (0x00F50E10, 3.16s Self!)
    uint32_t rva_sup_par_merge      = 0; // SupplyParallelMerge (0x00F50BE0, 3.78s Self!)
    uint32_t rva_sup_arr_ins1       = 0; // SupplyMerge InsertRange #1 (0x003201B0)
    uint32_t rva_sup_arr_ins2       = 0; // SupplyMerge InsertRange #2 (0x0018E790)
    uint32_t rva_has_block_order    = 0; // HasBlockingUnitOrder (0x00DA7BB0, 0.85s Main!)
    uint32_t rva_find_hash_str[kMaxFindHashStrSites]{}; // 23x FindByHashedString twins (8.13s+ M+W+Startup!)
    uint32_t find_hash_str_count    = 0;

    uint32_t rva_peace_apply_treaty  = 0; // CPeaceConference::ApplyTreaty (0x00EB5020, "PEACE_TREATY_THREAT")
    uint32_t rva_peace_return_occ    = 0; // Peace_ReturnOccupiedStates (0x00EBEEB0, called 6x in ApplyTreaty)
    uint32_t rva_peace_on_actions    = 0; // Peace_OnActions (0x00EB7C00, flush before mod scripts)
    uint32_t rva_state_return_occ    = 0; // CState::ReturnOccupiedProvinces (0x00A29F70)
    uint32_t rva_state_set_ctrl      = 0; // CState::SetController (0x00A2A4C0, " NewController:")
    uint32_t rva_enemies_rebuild_dty = 0; // CEnemiesArea::RebuildDirtyAreas (0x00D5CFD0)
    uint32_t rva_enemies_reg_provs   = 0; // CEnemiesArea::RegisterProvinces (0x00D5BB80, #1 Peace Self + #9 Spike!)
    uint32_t rva_arr8_push_back      = 0; // CPdxArray<void*>::PushBack helper (0x00121DF0)
    uint32_t rva_sup_par_score_accum = 0; // SupplyParallelScoreAccum (0x00F50AB0, 6.76s Self + 15.06s ScoreEval!)

    uint32_t rva_state_get_res_amt   = 0; // CState::GetResourceAmount (0x00A1EFA0, Spike#1 1096ms + Main#6 1.34s!)
    uint32_t mod_local_res_factor_id = 0; // Extracted local_resources_factor modifier ID (0x223)
    uint32_t rva_state_res_export    = 0; // StateResourceExportCalc (0x00D0DE80, Spike#4 489ms!)
    uint32_t rva_state_extra_res_fn  = 0; // Helper 0x00A26D20 called by StateResourceExportCalc
    uint32_t rva_fixed_sqrt_wrap     = 0; // CFixedPoint::Sqrt wrapper (0x025767D0, Worker#20 3.74s!)
    uint32_t rva_map_get_dist        = 0; // CMap::GetDistance (0x00AB3DE0, Worker#14 3.09s!)
    uint32_t rva_sup_score_emplace16 = 0; // SupplyScoreEmplace16 (0x0129A290, Worker#15 3.04s!)
    uint32_t rva_heap32_sift_down    = 0; // Heap32::SiftDown (0x01AA2460, Worker#25 2.55s in HeapPath4 17.5s!)
    uint32_t rva_can_pass_state_own  = 0; // CanPassStateOwner (0x00D0B5D0, Worker#9 5.01s!)
    uint32_t rva_can_naval_sup_adj   = 0; // CanNavalSupplyAdj (0x00D0B200, 10.28s Incl in Supply 0x012B82A0!)
    uint32_t rva_adj_get_edge        = 0; // 0x00E94800
    uint32_t rva_adj_can_pass_a      = 0; // 0x015E67A0
    uint32_t rva_adj_get_strat_navy  = 0; // 0x007426C0
    uint32_t rva_adj_check_sea_1     = 0; // 0x0108D630
    uint32_t rva_adj_check_sea_2     = 0; // 0x0108D1B0
    uint32_t rva_adj_check_rule      = 0; // 0x00E9D300
    uint32_t rva_adj_can_pass_b      = 0; // 0x015E67D0
    uint32_t rva_sup_naval_rail      = 0; // SupplyNavalRail (0x012B82A0, Worker#1 20.14s Self / 35.63s Incl!)
    uint32_t rva_sup_erms_site[3]{};      // 3x rep stosw (0xFFFF) -> ERMS rep stosb in-place sites in 0x012B82A0

    uint32_t ally_rel_type_id        = 0; // Extracted alliance relation type ID (0x30D1)
    uint32_t rva_weather_hourly_math = 0; // WeatherHourlyMath (0x00FA70B0, Worker#13 3.24s IDIV!)
    uint32_t rva_weather_const_sub   = 0; // Global int64 subtract constant (0x033F15F0)
    uint32_t rva_weather_const_mul   = 0; // Global int64 scale constant (0x0312FEB8)
    uint32_t rva_weather_log_flag    = 0; // Global debug log flag (0x035067FA)
    uint32_t rva_weather_mod_clear   = 0; // 0x005A03F0
    uint32_t rva_weather_mod_getdef  = 0; // 0x0059F500
    uint32_t rva_weather_mod_add     = 0; // 0x0059F890
    uint32_t rva_sup_unit_weight     = 0; // SupplyUnitWeightLoop (0x013571F0, Worker#16 2.75s!)
    uint32_t rva_sup_unit_weight_mul = 0; // Global int64 multiplier (0x033EA420)
    uint32_t rva_sup_prov_collect    = 0; // SupplyProvMemoCollect (0x012BCEE0, Worker#19 1.89s!)
    uint32_t rva_air_wing_flag_sum   = 0; // AirWingFlagSum (0x0073C170, Worker#23 1.76s!)
    uint32_t rva_air_get_bases_list  = 0; // 0x00742560
    uint32_t rva_entity_dirty_check  = 0; // EntityDirtyFlagCheck (0x00E68BA0, Main#7 1.21s!)
    uint32_t rva_entity_chk_fn1      = 0; // 0x00C55720
    uint32_t rva_entity_chk_fn2      = 0; // 0x00DDDCA0
    uint32_t rva_entity_chk_fn3      = 0; // 0x00C593E0
    uint32_t rva_burning_toggle      = 0; // BurningDamagedToggle (0x013237E0, Main#11 1.05s!)
    uint32_t rva_burning_set_on      = 0; // 0x016F8370
    uint32_t rva_burning_anim_fn1    = 0; // 0x02301DE0
    uint32_t rva_burning_anim_fn2    = 0; // 0x02301640
    uint32_t rva_burning_idle_str    = 0; // "idle" rdata string (0x029EAC0C)
    uint32_t rva_get_temp_varmap     = 0; // GetTempVarMap TLS (0x00597B90)
    uint32_t rva_varmap_get_var      = 0; // VarMap::GetVariable (0x00C1F580, 5.57s!)
    uint32_t rva_varmap_has_var      = 0; // VarMap::HasVariable (0x00C20420, 2.02s!)
    uint32_t rva_rh160_try_emplace   = 0; // HeapPath4 RH160::TryEmplace (0x01AA1DB0, inside 18s HeapPath4!)
    uint32_t rva_startup_pair_loop   = 0; // Startup#2 O(N^2) pair loop entry (0x00AB8E90, 9.09s!)
    uint32_t rva_startup_pair_cont   = 0; // Startup#2 O(N^2) pair loop continue (0x00AB906C)
    uint32_t rva_w3_frustum_loop     = 0; // Worker#3 scalar frustum loop (0x01312DC0, 10.43s!)
    uint32_t rva_w3_frustum_cull     = 0; // Worker#3 frustum cull exit (0x01312ED8)
    uint32_t rva_w3_frustum_pass     = 0; // Worker#3 frustum pass exit (0x01312E5C)

    uint32_t rva_gmap_update         = 0; // CGraphicalMap::Update (0x00BAD5C0, 23s Main + 13s Worker#3!)
    uint32_t rva_trade_eligible_scan = 0; // TradeEligibleScan (0x001DDC50, 17.12s incl RelCanTrade!)
    uint32_t rva_arr24_resize        = 0; // CPdxArray<Item24>::Resize (0x00205160)
    uint32_t rva_bldg_health_ratio   = 0; // BuildingHealthRatio (0x00F09710, 3.40s #1 callee of HeapPath4!)

    uint32_t rva_entity_anim_update  = 0; // CEntityAnim::Update (0x002B6AC0, drives 0x22F5370 Main#2 1.81s!)
    uint32_t rva_str_hashmap_find    = 0; // CPdxStringHashMap::Find (0x00A8AAF0, 1.12s Main#12+Startup IDIV!)

    uint32_t rva_switch_to_thread_thunk = 0; // SwitchToThread IAT jmp thunk (0x025A6E48)
    uint32_t rva_hourly_wait_yield      = 0; // WaitForParallelHourlyTick yield call (0x001EE8CF, 7.62s Main!)
    uint32_t rva_pdx_new_del_alloc      = 0; // CPdxNewDeleteAllocator singleton (0x03103000)
    uint32_t rva_small_alloc_vtbl       = 0; // CPdxSmallBufferAllocator<8> vtable (0x029F4FC0)
    uint32_t rva_prov_get_dist          = 0; // CProvince::GetDistance (0x00EF0B80)
    uint32_t rva_sup_dist_mul_ptr       = 0; // Supply dist multiplier global (0x033E9848)
    uint32_t rva_update_naval_zones     = 0; // UpdateNavalSupplyZones (0x012B82A0, 16.71s!)
    uint32_t rva_get_naval_access       = 0; // CCountry::GetNavalAccess (0x007426C0)
    uint32_t rva_can_pass_naval_reg     = 0; // CanPassNavalRegion (0x00D0B200)
    uint32_t rva_rail_river_dijk        = 0; // RailRiverDijkstra / HeapPath4 (0x01AA2EB0, 8.91s!)
    uint32_t rva_rail_res_arr_ctor      = 0; // RailRouteResult array ctor (0x00C40F40)
    uint32_t rva_rail_res_assign        = 0; // RailRouteResult copy-assign (0x01AA23C0)
    uint32_t rva_river_mgr_ptr          = 0; // RiverGraph global ptr (0x033EDB80)
    uint32_t rva_river_lvl_ptr          = 0; // River supply level global (0x033E7C98)
    uint32_t rva_rail_cap_g1            = 0; // RailCapHelper dmg coeff global (0x033E6348)
    uint32_t rva_rail_cap_g2            = 0; // RailCapHelper base coeff global (0x033E6288)
    uint32_t rva_rail_cap_g3            = 0; // RailCapHelper offset global (0x033E61D8)

    uint32_t rva_supply_prov_range_dtor = 0; // SupplySparseProvData range dtor (0x00F48CA0, 2.32s Worker!)
    uint32_t rva_supply_obj_e8_dtor     = 0; // Supply 0xE8 struct scalar deleting dtor (0x00F44E00, 2.55s Worker!)
    uint32_t rva_supply_obj_60_dtor     = 0; // Supply 0x60 struct dtor (0x0155FD60, 1.39s Worker!)
    uint32_t rva_gs_find_int32_arr      = 0; // GameState::FindInt32InArray (0x001F0B80, 1.93s Worker!)
    uint32_t rva_rh24_pair64_find       = 0; // Pair64 Robin-Hood HashMap Find (0x02286020, 1.65s Worker!)
    uint32_t rva_clear_ctry_slot_f0     = 0; // ClearCountrySlotF0 (0x00CAE990, 0.61s Main!)

    static constexpr size_t kMaxFindObjById8Sites = 4;
    uint32_t rva_find_obj_by_id8[kMaxFindObjById8Sites]{}; // FindById8 linear scan clones (0x00AD3220 11.59s MD, 0x00B15720, 0x00B37A60)
    uint32_t find_obj_by_id8_count      = 0;
    uint32_t rva_trigger_is_valid       = 0; // CTrigger::IsValid / CAndTrigger::v[3] (0x00595530, 4.50s self / 89.89s incl!)
    uint32_t rva_acquire_temp_varmap    = 0; // AcquireTempVarMap TLS helper (0x005990F0, 2.05s!)
    uint32_t rva_sorted_equip_ratio16   = 0; // SortedEquipRatio stride-16 (0x01099840, 1.63s Main!)
    uint32_t rva_sorted_equip_ratio24   = 0; // SortedEquipRatio stride-24 twin (0x01099740)
    uint32_t rva_decision_visible       = 0; // Decision::Visible (0x0105BF80, 5.08s MD!)
    uint32_t rva_prof_enabled_flag      = 0; // CScopedProfiler global enable byte (0x03697B42)
    uint32_t rva_trig_log_flag          = 0; // Trigger debug log global byte (0x03697C9B)
    uint32_t rva_check_scope_valid      = 0; // CTrigger::CheckScopeValid (0x00597C40)
    uint32_t rva_hoi4_tls_index         = 0; // hoi4.exe _tls_index (0x03699F28)
    uint32_t rva_decision_nochecks      = 0; // decision_nochecks global byte (0x033E3F38)
    uint32_t rva_scope_ctor             = 0; // CTriggerScope::Ctor (0x0057CF70)
    uint32_t rva_scope_set_ctry         = 0; // CTriggerScope::SetCountry (0x00582B30)
    uint32_t rva_scope_dtor             = 0; // CTriggerScope::Dtor (0x0057D7B0)

    uint32_t rva_has_war_between_provs  = 0; // HasWarBetweenProvinces SIDE1/SIDE2 (0x015E8160, 7.91s W + 0.43s M!)
    uint32_t rva_subunit_matches_list   = 0; // SubUnit::MatchesList (0x00A56F50, 3.18s W!)
    uint32_t rva_cat_id_to_mask         = 0; // CategoryIdToBitmask (0x0100FE70)
    uint32_t rva_subunit_cat_mask       = 0; // SubUnit::GetCategoryMask (0x00CF4BC0)
    uint32_t rva_decision_available     = 0; // Decision::Available (0x0105BD40, 2.06s W + Main#1 callee!)
    uint32_t dec_can_take_mod_id        = 0; // CanTakeDecisions modifier ID (0x22A)
    uint32_t rva_supply_max_prov_val    = 0; // SupplyMaxProvVal leaf (0x012B9910, 2.02s W!)
    uint32_t rva_update_front_flags     = 0; // UpdateFrontFlags (0x016C5450, 1.18s Main#5!)

    uint32_t rva_delete_2d_object       = 0; // Delete2DObject (0x022A3890, #1 Spike-Self 193.7ms + #2 Main 1.80s!)
    uint32_t rva_unregister_2d_obj      = 0; // helper: Unregister2DObject (0x02320020)
    uint32_t rva_remove_ptr_arr         = 0; // CPdxArray<void*>::RemoveAll (0x001D23A0)
    uint32_t rva_any_ctry_rel_state2    = 0; // IsAnyCountryWithRelState2 (0x01B3A6D0, #3 Worker 3.05s!)
    uint32_t rva_get_prov_edge_target   = 0; // GetProvEdgeTarget (0x00EF3E50, #14 Worker 1.30s!)
    uint32_t rva_find_sorted_entry12    = 0; // FindSortedEntry12 (0x013741A0, #22 Worker 0.97s!)
    uint32_t rva_get_or_load_shader     = 0; // CGraphics::GetOrLoadShader (0x0248FB90, startup mutex contention)
    uint32_t rva_open_texture_file      = 0; // OpenTextureFile (0x0248DFF0, startup texture probe negative cache)
    uint32_t rva_msvc_str_dtor          = 0; // std::string::~string helper (0x001205C0, for by-value std::string args)
    uint32_t rva_update_2d_tree         = 0; // Update2DTreeTransform (0x023205D0, #3 Main 201B recursive GUI walk)

    // Multiplayer file-transfer sender/transport acceleration (100% vanilla-peer wire-compatible)
    uint32_t rva_mp_send_chunks         = 0; // CSendFileTransfer::SendPendingChunks (0x02362B50, v[15])
    uint32_t rva_mp_on_chunk_rx         = 0; // CSendFileTransfer::OnChunkReceived (0x02361FF0)
    uint32_t rva_mp_start_transfer      = 0; // CSendFileTransfer::StartTransfer (0x023625C0, v[11])
    uint32_t rva_mp_transfer_dtor       = 0; // CSendFileTransfer::scalar_deleting_dtor (0x02360C30, v[0])
    uint32_t rva_mp_op_new              = 0; // Game CRT operator new (0x025A39AC, extracted from SendPendingChunks)
    uint32_t rva_mp_send_chunk_ctor     = 0; // CSendChunk::ctor (0x02360920)
    uint32_t rva_mp_post_command        = 0; // CSession::PostCommand (0x022C79F0)
    uint32_t rva_mp_steam_send_pkt      = 0; // CSteamNetwork::SendPacket (0x0246FE80)
    uint32_t rva_locked_remove_ptr      = 0; // LockedSwapRemovePtr (0x00599040, #1 Main startup linear ptr scan)
    uint32_t rva_locked_rem_lock        = 0; // helper: lock_guard::ctor (0x005927D0)
    uint32_t rva_locked_rem_unlock      = 0; // helper: mutex unlock (0x0255A2F0)
    uint32_t rva_locked_rem_mtx         = 0; // helper: global mutex (.data 0x033E49C0)

    // Effect Script Engine, Array Fast-Path, Late-Game Equipment Pools & CGui Null-Crash Shield
    uint32_t rva_effect_execute         = 0; // CEffect::Execute / CScriptedEffectTemplate::v[12] (0x00585F50)
    uint32_t rva_effect_check_scope     = 0; // helper: CEffect::CheckScopeValid (0x00588D80)
    uint32_t rva_effect_log_slot        = 0; // helper: global effect-log enable byte (0x03697C9B)
    uint32_t rva_effect_list_exec       = 0; // CScriptedEffectTemplate::v[13] sequential executor (0x005866A0)
    uint32_t rva_build_var_name         = 0; // CScriptedValue::BuildVariableName (0x0058DB20, ^num / ^i)
    uint32_t rva_resolve_varmap         = 0; // helper: CScriptedValue::ResolveVarMap (0x0058AB60)
    uint32_t rva_is_in_array_trig       = 0; // CIsInArrayTrigger::v[22] (0x003F9880)
    uint32_t rva_cgui_cleanup           = 0; // CGui::CleanupDeletedGuiObjects (0x022C0160, null-safe crash shield)
    uint32_t rva_cgui_post_cleanup      = 0; // helper: CGui post-cleanup call (0x022A2C10)
    uint32_t rva_equip_is_all_zero      = 0; // CEquipmentStockpile::IsAllZero (0x0109A290, #18 Main)
    uint32_t rva_equip_get_amount       = 0; // CEquipmentStockpile::GetAmount (0x010980F0, #19 Main / #11 Spike)
    uint32_t rva_country_tag_mgr        = 0; // helper: global CCountryTagManager* (0x033E5708, for @TAG fastpath)
    uint32_t rva_order_get_root         = 0; // COrder::GetRootGroup (0x00C47060, dead O(N^2) assert + RWLock)
    uint32_t rva_order_get_parent       = 0; // COrder::GetParentGroup (0x00C46A70, twin RWLock cached ptr)
    uint32_t rva_order_update_cache     = 0; // helper: COrder::UpdateGroupCache (0x00C4B450)
    uint32_t rva_rwlock_wlock           = 0; // helper: SpinRWLock::WriteLock (0x0256D370)
    uint32_t rva_rwlock_wunlock         = 0; // helper: SpinRWLock::WriteUnlock (0x0256D460)
    uint32_t rva_order_find_owner       = 0; // COrderGroupList::FindOwnerOf (0x00C46E10, SSE2 ptr scan)
    uint32_t rva_accum_subunit_stats    = 0; // AccumulateSubUnitStats (0x014CB050, 78-stat SSE2 zero-skip)
    uint32_t rva_land_astar_zero_loop   = 0; // Land A* 330KB scalar zero loop (0x00E9DC06, 31B -> ERMS patch)
    uint32_t rva_tshare_v16             = 0; // CTechnologySharing::v[16] (0x00DEF0F0, count researched members)
    uint32_t rva_railway_astar          = 0; // Monthly Railway A* (0x00F058F0, FindRailwayPath callee)
    uint32_t rva_parfor_ai_update       = 0; // AIUpdate ParallelFor wrapper (0x001CDBA0)
    uint32_t rva_lambda_ai_update       = 0; // AIUpdate worker lambda (0x0020CDB0)
    uint32_t rva_parfor_ctry_hourly     = 0; // CountryHourly ParallelFor wrapper (0x001CEC70)
    uint32_t rva_lambda_ctry_hourly     = 0; // CountryHourly worker lambda (0x0020D290)
    uint32_t rva_fn_ctry_hourly_body    = 0; // helper: CountryHourly per-country body (0x00746B80)
    uint32_t rva_parfor_ctry_daily      = 0; // CountryDaily ParallelFor wrapper (0x001D0B70)
    uint32_t rva_lambda_ctry_daily      = 0; // CountryDaily worker lambda (0x0020DA00)
    uint32_t rva_fn_ctry_daily_body     = 0; // helper: CountryDaily per-country body (0x0074E8F0)
    uint32_t rva_parfor_sup_ctry        = 0; // SupplyPerCountry ParallelFor wrapper (0x00F39FB0)
    uint32_t rva_lambda_sup_ctry        = 0; // SupplyPerCountry worker lambda (0x00F50A10)
    uint32_t rva_fn_sup_ctry_body       = 0; // helper: SupplyPerCountry per-country body (0x012C1F30)

    // Scripted event/collapse theatre batching, CArea rebuild & diplomacy target collection
    uint32_t rva_theatre_begin_bundle    = 0; // CTheatreManager::BeginBundle
    uint32_t rva_theatre_end_bundle      = 0; // CTheatreManager::EndBundle
    uint32_t rva_theatre_batch_refcount  = 0; // global int32 CTheatreManager Conquer bundle refcount
    uint32_t rva_theatre_batch_refcount2 = 0; // global int32 CTheatreManager Relation bundle refcount
    uint32_t rva_event_exec_immediate   = 0; // CEvent::ExecuteImmediate
    uint32_t rva_select_event_option    = 0; // CSelectEventOptionCommand::Execute
    uint32_t rva_carea_add_province     = 0; // CArea::AddProvince
    uint32_t rva_carea_prov_register    = 0; // helper: register CArea on CProvince
    uint32_t rva_carea_arr_push         = 0; // helper: CPdxArray<CProvince*>::PushBack
    uint32_t rva_carea_dirty_guard      = 0; // global uint8 guard for CArea dirty flag
    uint32_t rva_carea_dirty_flag       = 0; // global uint8 CArea dirty flag
    uint32_t rva_carea_match_entries    = 0; // CArea 192B-stride match & prune
    uint32_t rva_carea_resolve_alt      = 0; // helper: alternate area-key resolver
    uint32_t rva_carea_has_common_pair16= 0; // 16-byte border pair intersection leaf
    uint32_t rva_diplo_has_special_rel  = 0; // CDiplomacy::HasSpecialRel
    uint32_t rva_diplo_has_access_to    = 0; // CDiplomacy::HasAccessTo
    uint32_t rva_diplo_has_wargoal_action = 0; // HasWarGoalOrSpecialAccess

    // ScriptedGUI lockstep throttle, P-WCH v2.0 threadpool/LPT, Supply Witness, K-SWI, J-ZMC & S-FOLD
    uint32_t rva_scripted_win_mgr_upd    = 0; // CScriptedWindowManager::v[7] (scripted_gui.window)
    uint32_t rva_localq_try_pop          = 0; // helper: LocalQ::TryPop
    uint32_t rva_globalq_try_pop         = 0; // helper: GlobalQ::TryPop
    uint32_t rva_worker_wake             = 0; // helper: WorkerWake
    uint32_t rva_parfor_sup_nonlocal     = 0; // Supply NonLocal/Dijkstra ParallelFor
    uint32_t rva_lambda_sup_nonlocal     = 0; // Supply NonLocal/Dijkstra worker lambda
    uint32_t rva_fb_sup_nonlocal         = 0; // Supply NonLocal/Dijkstra fallback
    uint32_t rva_parfor_ctry_daily2      = 0; // country.daily_parallel ParallelFor
    uint32_t rva_lambda_ctry_daily2      = 0; // country.daily_parallel worker lambda
    uint32_t rva_fb_ctry_daily2          = 0; // country.daily_parallel fallback
    uint32_t rva_parfor_active_ctry      = 0; // Active countries ParallelFor
    uint32_t rva_lambda_active_ctry      = 0; // Active countries worker lambda
    uint32_t rva_fb_active_ctry          = 0; // Active countries fallback
    uint32_t rva_parfor_trade_p2         = 0; // Trade Phase 2 ParallelFor
    uint32_t rva_lambda_trade_p2         = 0; // Trade Phase 2 worker lambda
    uint32_t rva_fb_trade_p2             = 0; // Trade Phase 2 fallback
    uint32_t rva_parfor_sup_score        = 0; // Supply score flow ParallelFor
    uint32_t rva_lambda_sup_score        = 0; // Supply score flow worker lambda
    uint32_t rva_fb_sup_score            = 0; // Supply score flow fallback
    uint32_t rva_parfor_sup_rail         = 0; // Supply rail rebuild ParallelFor
    uint32_t rva_lambda_sup_rail         = 0; // Supply rail rebuild worker lambda (target body)
    uint32_t rva_fb_sup_rail             = 0; // Supply rail rebuild fallback
    uint32_t rva_supply_update_main      = 0; // CSupplySystem::UpdateSupply
    uint32_t rva_supply_nonlocal_route   = 0; // Supply NonLocal + Dijkstra driver
    uint32_t rva_rebuild_hub_rail        = 0; // RebuildHubRailGraph (unique caller of RailRiverDijkstra)
    uint32_t rva_supply_hub_prov_dist    = 0; // SupplyHubProvDist (idempotent hub+0x60 hoist)
    uint32_t rva_supply_hub_ally_motor   = 0; // SupplyHubAllyMotor (pre-reserve + TagToIndex inline)
    uint32_t rva_trig_ret_false          = 0; // helper: CTrigger::v[2] xor al,al; ret
    uint32_t rva_trig_req_zero           = 0; // helper: CTrigger::v[14] xor eax,eax; ret
    uint32_t rva_scripted_trig_eval      = 0; // CScriptedTrigger::v[22]
    uint32_t rva_has_idea_trig_eval      = 0; // CHasIdeaTrigger::v[22]
    uint32_t rva_idea_is_char_token      = 0; // helper: IdeaDB IsCharacterAdvisorToken
    uint32_t rva_ctry_flag_trig_eval     = 0; // CCountryFlagTrigger::v[22]
    uint32_t rva_glob_flag_trig_eval     = 0; // CGlobalFlagTrigger::v[22]
    uint32_t rva_flag_container_find     = 0; // CFlagContainer::Find
    uint32_t rva_flag_container_add      = 0; // CFlagContainer::GetOrAdd
    uint32_t rva_flag_container_rem      = 0; // CPdxArray<SFlagEntry>::SwapRemoveAt
    uint32_t rva_has_tech_trig_eval      = 0; // CHasTechTrigger::v[22]
    uint32_t rva_is_neighbor_trig_eval   = 0; // CIsNeighborOfTrigger::v[22]
    uint32_t rva_has_war_with_trig_eval  = 0; // CHasWarWithTrigger::v[22]
    uint32_t rva_is_major_trig_eval      = 0; // CIsMajorTrigger::v[22]
    uint32_t rva_has_gov_trig_eval       = 0; // CHasGovernmentTrigger::v[22]
    uint32_t rva_orig_tag_trig_eval      = 0; // COriginalTagTrigger::v[22]
    uint32_t rva_tag_trig_eval           = 0; // CTagTrigger::v[22]
    uint32_t rva_on_actions_fire         = 0; // COnActions::FireOnAction
    uint32_t rva_foreach_scope_eff_exec  = 0; // CForEachScopeEffect::v[13]
    uint32_t rva_update_country_trade    = 0; // UpdateCountryTrade (5-stage CTradeManager rebuild)
    uint32_t rva_sv_get_or_create_var    = 0; // CScriptedValue::GetOrCreateVariable
    uint32_t rva_sv_clear_var            = 0; // CScriptedValue::ClearVariable
    uint32_t rva_varmap_clear_arr        = 0; // helper: CVariableMap::ClearArray
    uint32_t rva_sv_special_token        = 0; // helper: CScriptedValue::EvalSpecialToken
    uint32_t rva_ctry_calc_modifier      = 0; // CCountry::CalcModifier
    uint32_t rva_dyn_mod_add_to          = 0; // CDynamicModifierContainer::AddToModifier
    uint32_t rva_mod_add_single          = 0; // CModifier::AddSingle
    uint32_t rva_mod_clear               = 0; // CModifier::Clear
    uint32_t rva_mod_dtor                = 0; // CModifier::~CModifier

    // Additional skewed ParallelFor LPT sites (AI v[3] + 4 Supply barriers)
    uint32_t rva_parfor_ai_update_v3     = 0; // CCountryAI::v[3] ParallelFor
    uint32_t rva_lambda_ai_update_v3     = 0;
    uint32_t rva_parfor_sup_consumer     = 0; // Supply consumer demand ParallelFor
    uint32_t rva_lambda_sup_consumer     = 0;
    uint32_t rva_parfor_sup_prov         = 0; // Supply province pass ParallelFor
    uint32_t rva_lambda_sup_prov         = 0;
    uint32_t rva_parfor_sup_hub          = 0; // Supply hub pass ParallelFor
    uint32_t rva_lambda_sup_hub          = 0;
    uint32_t rva_parfor_sup_ctry2        = 0; // Supply country pass 2 ParallelFor
    uint32_t rva_lambda_sup_ctry2        = 0;

    // AI straggler, serial Army/Navy & composition hooks
    uint32_t rva_ai_role_template_score  = 0; // CAIMilitary/Role template scorer
    uint32_t rva_scripted_diplo_v34      = 0; // CScriptedDiplomaticAction::v[34] IsVisible
    uint32_t rva_scripted_diplo_v39      = 0; // CScriptedDiplomaticAction::v[39] IsSelectable
    uint32_t rva_scripted_diplo_v60      = 0; // CScriptedDiplomaticAction::v[60] IsAllowed
    uint32_t rva_reinforce_hourly_upd    = 0; // CReinforcementHandler::HourlyUpdate
    uint32_t rva_reinforce_upd_equip     = 0; // CReinforcementHandler::UpdateEquipmentRequests
    uint32_t rva_army_apply_attrition    = 0; // CArmy::ApplyAttrition
    uint32_t rva_naval_mission_hourly    = 0; // CNavalMission::HourlyUpdate
    uint32_t rva_naval_spot_start        = 0; // Mid-function spotting block start
    uint32_t rva_naval_spot_mid          = 0; // Mid-function sub-spotting block start
    uint32_t rva_naval_spot_end          = 0; // Mid-function spotting block end
    uint32_t rva_is_oos_log_enabled      = 0; // Helper: IsOosLogEnabled
    uint32_t rva_tf_comp_subtract        = 0; // CTaskForceComposition::Subtract
    uint32_t rva_find_reinf_tf           = 0; // FindReinforceableTaskForces
    uint32_t rva_tf_check_comp           = 0; // CNavalMission task-force comp check
    uint32_t rva_tf_get_mod_value        = 0; // CTaskForce::GetModifierValue

    // 60 FPS Render2dTree, EntityQuadTree & Decision UI hooks
    uint32_t rva_render_2d_tree          = 0; // CGraphics::Render2dTree
    uint32_t rva_gui_global_ptr          = 0; // Global CGui* slot
    uint32_t rva_ptr_arr_push_back       = 0; // CPdxArray<void*>::PushBack
    uint32_t rva_entity_quadtree_upd     = 0; // CEntityQuadTree::Update
    uint32_t rva_decision_cat_list_upd   = 0; // Decision category list update
    uint32_t rva_decision_cat_alert_upd  = 0; // Decision category alert update
    uint32_t rva_gather_overlay_gui      = 0; // CGraphics gather overlay GUI objects
    uint32_t rva_dec_mgr_rebuild         = 0; // CDecisionManager::RebuildAvailableDecisions
    uint32_t rva_dec_mgr_clear           = 0; // CDecisionManager::Clear
    uint32_t rva_dec_mgr_dtor            = 0; // CDecisionManager::~CDecisionManager
    uint32_t rva_loc_find_by_hash        = 0; // CLocalisation::FindByHash
    uint32_t rva_loc_mutator1            = 0; // CLocalisation table mutator 1
    uint32_t rva_loc_mutator2            = 0; // CLocalisation table mutator 2
    uint32_t rva_loc_mutator3            = 0; // CLocalisation table mutator 3
    uint32_t rva_country_army_loop       = 0; // CCountry::HourlyUpdateUnits army range-for UAF shield site
    uint32_t rva_meta_trig_eval          = 0; // CMetaTrigger::v[22] Evaluate (transient heap AST guard)
    uint32_t rva_meta_trig_tt1           = 0; // CMetaTrigger::v[11] GetTooltip
    uint32_t rva_meta_trig_tt2           = 0; // CMetaTrigger::v[12] GetTooltip2
    uint32_t rva_meta_eff_exec           = 0; // CMetaEffect::v[13] Execute (transient heap AST guard)
    uint32_t rva_meta_eff_tt             = 0; // CMetaEffect::v[8] GetTooltip

    // Dynamically extracted struct offsets (0 = unresolved -> hook disabled safely)
    uint32_t off_task_impl              = 0; // CTask -> task_impl* (0x18)
    uint32_t off_task_state             = 0; // task_impl -> state byte (0x60)
    uint32_t off_worker_priority        = 0; // WorkerCtx -> priority int32 (0x3C)
    uint32_t off_present_vsync          = 0; // CD3D11Device -> bVSync byte (0x50)
    uint32_t off_gs_tag_to_idx          = 0; // CGameState -> tag_to_index* (0x340)
    uint32_t off_gs_countries           = 0; // CGameState -> countries** (0x310)
    uint32_t off_tshare_members_ptr     = 0; // CTechnologySharing -> _Members.data (0x18)
    uint32_t off_tshare_members_cnt     = 0; // CTechnologySharing -> _Members.size (0x24)
    uint32_t off_country_tech           = 0; // CCountry -> CCountryTechnology* (0xF60)
    uint32_t off_tech_id                = 0; // CTechnology -> 1-based id (0x38)
    uint32_t off_ctech_entries_ptr      = 0; // CCountryTechnology -> _Entries.data (0x88)
    uint32_t off_ctech_entries_cnt      = 0; // CCountryTechnology -> _Entries.size (0x94)
    uint32_t off_entry_excl_ptr         = 0; // CTechEntry -> _ExclusiveTechs.data (0xC8)
    uint32_t off_entry_excl_cnt         = 0; // CTechEntry -> _ExclusiveTechs.size (0xD4)
    uint32_t off_entry_status           = 0; // CTechEntry -> status int32 (0x170)
    uint32_t off_entry_techdef          = 0; // CTechEntry -> CTechnology* (0x160)
    uint32_t off_entry_level            = 0; // CTechEntry -> _nLevel int32 (0x174)
    uint32_t off_techdef_maxlvl         = 0; // CTechnology -> _nMaxLevel int32 (0x3DC)
    uint32_t off_ctry_access_mgr        = 0; // CCountry -> access/wargoal manager ptr
    uint32_t off_access_list[5]{};           // 5 CPdxArray offsets inside access/wargoal manager

    // Pre-computed safe prologue hook lengths (via sig_x64::AutoComputeNearLen)
    uint8_t  near_task_wait         = 0;
    uint8_t  near_worker_entry      = 0;
    uint8_t  near_task_init         = 0;
    uint8_t  near_hourly_tick       = 0;
    uint8_t  near_ingame_idler_rndr = 0;
    uint8_t  near_swapchain_present = 0;
    uint8_t  near_modifier_get_val  = 0;
    uint8_t  near_var_map_find      = 0;
    uint8_t  near_array_insert_8[kMaxArrayInsertSites]{};
    uint8_t  near_worker_try_pop    = 0;
    uint8_t  near_supply_heap_sift  = 0;
    uint8_t  near_strategic_air_upd = 0;
    uint8_t  near_supply_heap_sift2 = 0;
    uint8_t  near_sparse_remove_all = 0;
    uint8_t  near_varmap_try_empl   = 0;
    uint8_t  near_varmap_get_or_ins = 0;
    uint8_t  near_tag_get_index     = 0;
    uint8_t  near_tag_get_country   = 0;
    uint8_t  near_tag_get_country2  = 0;
    uint8_t  near_trade_influence   = 0;
    uint8_t  near_frustum_cull      = 0;
    uint8_t  near_script_val_eval   = 0;
    uint8_t  near_sparse_lookup     = 0;
    uint8_t  near_is_at_war_with    = 0;
    uint8_t  near_rel_can_trade     = 0;
    uint8_t  near_gauss_series      = 0;
    uint8_t  near_score_eval        = 0;
    uint8_t  near_rh24_try_emplace  = 0;
    uint8_t  near_arr4_push_back    = 0;
    uint8_t  near_tree48_clear      = 0;
    uint8_t  near_supply_motor_fac  = 0;
    uint8_t  near_sound_fade_upd    = 0;
    uint8_t  near_unit_supply_scan  = 0;
    uint8_t  near_varmap_clear      = 0;
    uint8_t  near_fixed_sqrt        = 0;
    uint8_t  near_supply_memo_lk    = 0;
    uint8_t  near_arr4_resize       = 0;
    uint8_t  near_missing_ref_lk    = 0;
    uint8_t  near_resource_calc     = 0;
    uint8_t  near_heap8_sift_down   = 0;
    uint8_t  near_state_ctrl_match  = 0;
    uint8_t  near_tag_is_same       = 0;
    uint8_t  near_supply_dijkstra1  = 0;
    uint8_t  near_supply_dijkstra2  = 0;
    uint8_t  near_naval_astar       = 0;
    uint8_t  near_naval_can_trav    = 0;
    uint8_t  near_state_res_output  = 0;
    uint8_t  near_has_active_res    = 0;
    uint8_t  near_find_state_path   = 0;
    uint8_t  near_find_war_overlord = 0;
    uint8_t  near_find_ally_overlord = 0;
    uint8_t  near_supply_motor_req  = 0;
    uint8_t  near_bsearch40         = 0;
    uint8_t  near_airbase_update    = 0;
    uint8_t  near_state_trade_sync  = 0;
    uint8_t  near_sort_item16       = 0;
    uint8_t  near_fill_u16          = 0;
    uint8_t  near_ringbuf_accum64   = 0;
    uint8_t  near_gauss_mul_leaf    = 0;
    uint8_t  near_airbase_count_sum = 0;
    uint8_t  near_state_get_mod_val = 0;
    uint8_t  near_state_get_res_base = 0;
    uint8_t  near_reset_supply_work = 0;
    uint8_t  near_reset_sparse_data = 0;
    uint8_t  near_md5_transform     = 0;
    uint8_t  near_murmurhash3_stream = 0;
    uint8_t  near_mp_send_chunk     = 0;
    uint8_t  near_mp_recv_chunk     = 0;
    uint8_t  near_sv_formula_eval   = 0;
    uint8_t  near_and_trig_eval     = 0;
    uint8_t  near_nor_trig_eval     = 0;
    uint8_t  near_or_trig_eval      = 0;
    uint8_t  near_sort_render16     = 0;
    uint8_t  near_get_token_str     = 0;
    uint8_t  near_grow_str_table    = 0;
    uint8_t  near_flip_dir          = 0;
    uint8_t  near_sup_par_reset     = 0;
    uint8_t  near_sup_par_merge     = 0;
    uint8_t  near_has_block_order   = 0;
    uint8_t  near_find_hash_str[kMaxFindHashStrSites]{};
    uint8_t  near_peace_apply_treaty  = 0;
    uint8_t  near_peace_return_occ    = 0;
    uint8_t  near_peace_on_actions    = 0;
    uint8_t  near_state_return_occ    = 0;
    uint8_t  near_state_set_ctrl      = 0;
    uint8_t  near_enemies_rebuild_dty = 0;
    uint8_t  near_enemies_reg_provs   = 0;
    uint8_t  near_sup_par_score_accum = 0;
    uint8_t  near_state_get_res_amt   = 0;
    uint8_t  near_state_res_export    = 0;
    uint8_t  near_fixed_sqrt_wrap     = 0;
    uint8_t  near_map_get_dist        = 0;
    uint8_t  near_sup_score_emplace16 = 0;
    uint8_t  near_heap32_sift_down    = 0;
    uint8_t  near_can_pass_state_own  = 0;
    uint8_t  near_can_naval_sup_adj   = 0;
    uint8_t  erms_site_len[3]{};
    uint8_t  near_is_allied_slow      = 0;
    uint8_t  near_weather_hourly      = 0;
    uint8_t  near_sup_unit_weight     = 0;
    uint8_t  near_sup_prov_collect    = 0;
    uint8_t  near_air_wing_flag_sum   = 0;
    uint8_t  near_entity_dirty_check  = 0;
    uint8_t  near_burning_toggle      = 0;
    uint8_t  near_varmap_get_var      = 0;
    uint8_t  near_varmap_has_var      = 0;
    uint8_t  near_rh160_try_emplace   = 0;
    uint8_t  near_gmap_update         = 0;
    uint8_t  near_trade_eligible_scan = 0;
    uint8_t  near_bldg_health_ratio   = 0;
    uint8_t  near_entity_anim_update  = 0;
    uint8_t  near_str_hashmap_find    = 0;
    uint8_t  near_update_naval_zones  = 0;
    uint8_t  near_rail_river_dijk     = 0;
    uint8_t  near_supply_prov_range_dtor = 0;
    uint8_t  near_supply_obj_e8_dtor     = 0;
    uint8_t  near_supply_obj_60_dtor     = 0;
    uint8_t  near_gs_find_int32_arr      = 0;
    uint8_t  near_rh24_pair64_find       = 0;
    uint8_t  near_clear_ctry_slot_f0     = 0;
    uint8_t  near_find_obj_by_id8[kMaxFindObjById8Sites]{};
    uint8_t  near_trigger_is_valid       = 0;
    uint8_t  near_acquire_temp_varmap    = 0;
    uint8_t  near_sorted_equip_ratio16   = 0;
    uint8_t  near_sorted_equip_ratio24   = 0;
    uint8_t  near_decision_visible       = 0;
    uint8_t  near_has_war_between_provs  = 0;
    uint8_t  near_subunit_matches_list   = 0;
    uint8_t  near_sv_guard_ctor          = 0;
    uint8_t  near_sv_guard_dtor          = 0;
    uint8_t  near_decision_available     = 0;
    uint8_t  near_supply_max_prov_val    = 0;
    uint8_t  near_update_front_flags     = 0;
    uint8_t  near_delete_2d_object       = 0;
    uint8_t  near_remove_ptr_arr         = 0;
    uint8_t  near_any_ctry_rel_state2    = 0;
    uint8_t  near_get_prov_edge_target   = 0;
    uint8_t  near_find_sorted_entry12    = 0;
    uint8_t  near_get_or_load_shader     = 0;
    uint8_t  near_open_texture_file      = 0;
    uint8_t  near_update_2d_tree         = 0;
    uint8_t  near_mp_send_chunks         = 0;
    uint8_t  near_mp_on_chunk_rx         = 0;
    uint8_t  near_mp_start_transfer      = 0;
    uint8_t  near_mp_transfer_dtor       = 0;
    uint8_t  near_mp_steam_send_pkt      = 0;
    uint8_t  near_locked_remove_ptr      = 0;
    uint8_t  near_effect_execute         = 0;
    uint8_t  near_effect_list_exec       = 0;
    uint8_t  near_build_var_name         = 0;
    uint8_t  near_is_in_array_trig       = 0;
    uint8_t  near_cgui_cleanup           = 0;
    uint8_t  near_equip_is_all_zero      = 0;
    uint8_t  near_equip_get_amount       = 0;
    uint8_t  near_order_get_root         = 0;
    uint8_t  near_order_get_parent       = 0;
    uint8_t  near_order_find_owner       = 0;
    uint8_t  near_accum_subunit_stats    = 0;
    uint8_t  near_tshare_v16             = 0;
    uint8_t  near_railway_astar          = 0;
    uint8_t  near_parfor_ai_update       = 0;
    uint8_t  near_lambda_ai_update       = 0;
    uint8_t  near_parfor_ctry_hourly     = 0;
    uint8_t  near_lambda_ctry_hourly     = 0;
    uint8_t  near_parfor_ctry_daily      = 0;
    uint8_t  near_lambda_ctry_daily      = 0;
    uint8_t  near_parfor_sup_ctry        = 0;
    uint8_t  near_lambda_sup_ctry        = 0;
    uint8_t  near_event_exec_immediate   = 0;
    uint8_t  near_select_event_option    = 0;
    uint8_t  near_carea_add_province     = 0;
    uint8_t  near_carea_match_entries    = 0;
    uint8_t  near_carea_has_common_pair16= 0;
    uint8_t  near_diplo_has_special_rel  = 0;
    uint8_t  near_diplo_has_access_to    = 0;
    uint8_t  near_diplo_has_wargoal_action = 0;
    uint8_t  near_scripted_win_mgr_upd   = 0;
    uint8_t  near_parfor_sup_nonlocal    = 0;
    uint8_t  near_lambda_sup_nonlocal    = 0;
    uint8_t  near_parfor_ctry_daily2     = 0;
    uint8_t  near_lambda_ctry_daily2     = 0;
    uint8_t  near_parfor_active_ctry     = 0;
    uint8_t  near_lambda_active_ctry     = 0;
    uint8_t  near_parfor_trade_p2        = 0;
    uint8_t  near_lambda_trade_p2        = 0;
    uint8_t  near_parfor_sup_score       = 0;
    uint8_t  near_lambda_sup_score       = 0;
    uint8_t  near_parfor_sup_rail        = 0;
    uint8_t  near_lambda_sup_rail        = 0;
    uint8_t  near_supply_update_main     = 0;
    uint8_t  near_supply_nonlocal_route  = 0;
    uint8_t  near_rebuild_hub_rail       = 0;
    uint8_t  near_supply_hub_prov_dist   = 0;
    uint8_t  near_supply_hub_ally_motor  = 0;
    uint8_t  near_has_idea_trig_eval     = 0;
    uint8_t  near_flag_container_find    = 0;
    uint8_t  near_flag_container_add     = 0;
    uint8_t  near_flag_container_rem     = 0;
    uint8_t  near_on_actions_fire        = 0;
    uint8_t  near_foreach_scope_eff_exec = 0;
    uint8_t  near_update_country_trade   = 0;
    uint8_t  near_sv_get_or_create_var   = 0;
    uint8_t  near_sv_clear_var           = 0;
    uint8_t  near_ctry_calc_modifier     = 0;
    uint8_t  near_dyn_mod_add_to         = 0;
    uint8_t  near_mod_add_single         = 0;
    uint8_t  near_mod_clear              = 0;
    uint8_t  near_mod_dtor               = 0;
    uint8_t  near_parfor_ai_update_v3    = 0;
    uint8_t  near_lambda_ai_update_v3    = 0;
    uint8_t  near_parfor_sup_consumer    = 0;
    uint8_t  near_lambda_sup_consumer    = 0;
    uint8_t  near_parfor_sup_prov        = 0;
    uint8_t  near_lambda_sup_prov        = 0;
    uint8_t  near_parfor_sup_hub         = 0;
    uint8_t  near_lambda_sup_hub         = 0;
    uint8_t  near_parfor_sup_ctry2       = 0;
    uint8_t  near_lambda_sup_ctry2       = 0;
    uint8_t  near_ai_role_template_score = 0;
    uint8_t  near_scripted_diplo_v34     = 0;
    uint8_t  near_scripted_diplo_v39     = 0;
    uint8_t  near_scripted_diplo_v60     = 0;
    uint8_t  near_reinforce_hourly_upd   = 0;
    uint8_t  near_army_apply_attrition   = 0;
    uint8_t  near_tf_comp_subtract       = 0;
    uint8_t  near_find_reinf_tf          = 0;
    uint8_t  near_tf_check_comp          = 0;
    uint8_t  near_tf_get_mod_value       = 0;
    uint8_t  near_render_2d_tree         = 0;
    uint8_t  near_entity_quadtree_upd    = 0;
    uint8_t  near_decision_cat_list_upd  = 0;
    uint8_t  near_decision_cat_alert_upd = 0;
    uint8_t  near_gather_overlay_gui     = 0;
    uint8_t  near_dec_mgr_rebuild        = 0;
    uint8_t  near_dec_mgr_clear          = 0;
    uint8_t  near_dec_mgr_dtor           = 0;
    uint8_t  near_loc_find_by_hash       = 0;
    uint8_t  near_loc_mutator1           = 0;
    uint8_t  near_loc_mutator2           = 0;
    uint8_t  near_loc_mutator3           = 0;
    uint8_t  near_meta_trig_eval         = 0;
    uint8_t  near_meta_trig_tt1          = 0;
    uint8_t  near_meta_trig_tt2          = 0;
    uint8_t  near_meta_eff_exec          = 0;
    uint8_t  near_meta_eff_tt            = 0;

    bool     struct_layout_ok            = false;
    uint32_t struct_offsets_resolved     = 0;
    uint32_t body_contracts_checked      = 0;
    uint32_t body_contracts_slept        = 0;
    char     body_contract_slept_names[256]{};

    bool IsCoreReady() const noexcept {
        return iat_heap_alloc != 0 && rva_task_wait != 0 && rva_hourly_tick != 0;
    }
};

bool ResolveHoi4Sigs(uintptr_t module_base,
                     bool is_live_relocated,
                     const wchar_t* cache_dir,
                     ResolvedSigs& out,
                     uint8_t body_contract_mode = 1u);

bool DumpHoi4BodyContractsHeader(uintptr_t module_base,
                                 bool is_live_relocated,
                                 const ResolvedSigs& s,
                                 const char* out_header_path);

extern ResolvedSigs g_sigs;

} // namespace hoi4_sigs
