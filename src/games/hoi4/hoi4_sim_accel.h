#pragma once
#include <cstdint>

namespace hoi4_sim {

struct SimAccelConfig {
    bool modifier_getvalue_accel = true;
    bool array_insert_memmove    = true;
    bool varmap_find_accel       = true;
    bool supply_heap_floyd_sift  = true;
    bool strategic_air_invert    = true;
    bool sparse_remove_o1        = true;
    bool varmap_write_fastpath   = true;
    bool leaf_assert_bypass      = true;
    bool frustum_cull_simd       = true;
    bool script_const_fastpath   = true;
    bool rel_can_trade_hoist     = true;
    bool gauss_score_closedform  = true;
    bool supply_helpers_accel    = true;
    bool tree48_clear_iterative  = true;
    bool supply_motor_simd       = true;
    bool sound_fade_leaf         = true;
    bool unit_supply_shadow_scan = true;
    bool varmap_clear_sso        = true;
    bool fixed_sqrt_tls_memo     = true;
    bool supply_memo_fastpath    = true;
    bool arr4_resize_sse2        = true;
    bool missing_ref_copy_fix    = true;
    bool heap8_sift_and_tag_eq   = true;
    bool supply_dijkstra_engine  = true;
    bool naval_astar_engine      = true;
    bool main_spike_leaves       = true;
    bool state_astar_engine      = true;
    bool overlord_stack_accel    = true;
    bool supply_motor_bsearch    = true;
    bool airbase_fused_update    = true;
    bool state_trade_hash_sync   = true;
    bool sort16_fill16_simd      = true;
    bool wave11_final_sweep      = true;
    bool hash_and_mp_accel       = true;
    bool formula_micro_jit       = true;
    bool bool_trigger_micro_jit  = true;
    bool parallel_render_sort    = true;
    bool wave14_deep_sweep       = true;
    bool peace_and_area_accel    = true;
    bool wave16_17_spikes_workers = true;
    bool wave18_19_all_tiers      = true;
    bool wave20_self_and_workers  = true;
    bool wave27_stutter_and_workers = true;
    bool lpt_static_shadow_steal    = true;
    bool rvm_fast_opt               = true;
    bool state_path_opt             = true;
    bool naval_path_opt             = true;
    bool state_trade_opt            = true;
    bool prod_arena_opt             = true;
    bool trade_bitmatrix_opt        = true;
    bool tree48_empty_fast          = true;
    bool supply_lambdas_opt         = true;
    bool score_accum_opt            = true;
    bool naval_memo_bfs_opt         = true;
    bool map_dist_d2_lut            = true;
    bool scriptval_micro_opt        = true;
    bool can_produce_opt            = true;
    bool mod_add_batch_opt          = true;
    bool crt_memcmp_sse2            = true;
    bool sim_leaf_inlines           = true;
    bool air_hotspot_opt            = true;
    bool enable_late_accel          = true;
    bool enable_lpt_sched           = true;
    bool enable_collapse_accel      = true;
    bool enable_supply_pwch         = true;
    bool enable_kswi_jit            = true;
    bool enable_jzmc_accel          = true;
    bool enable_unit_ai_accel       = true;
    bool enable_render_accel        = true;
    void (*mp_activity_cb)()     = nullptr;
    bool (*is_ecore_fn)() noexcept = nullptr;
    void (*get_pool_split_fn)(uint32_t& out_p_slots, uint32_t& out_e_slots) noexcept = nullptr;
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
    uint64_t e3_sp_comp_rejects  = 0;
    uint64_t e3_sp_tgt_rejects   = 0;
    uint64_t e3_sp_memo_hits     = 0;
    uint64_t e3_np_pre_rejects   = 0;
    uint64_t e3_sts_fast_hits    = 0;
    uint64_t e4_t48_empty_hits   = 0;
    uint64_t e4_score_fast_hits  = 0;
    uint64_t e4_nav_memo_hits    = 0;
    uint64_t e4_nav_reg_rejects  = 0;
    uint64_t e4_d2_lut_hits      = 0;
};

bool InitSimAccel(uintptr_t host_base, const SimAccelConfig& cfg);

void RefreshModifierShadowIfNeeded() noexcept;

void PollGameWorldLifecycle(void* game_state) noexcept;

void PollCurrentGameWorldLifecycle() noexcept;

void NotifyHourlyTickSimCaches() noexcept;

SimAccelStats GetSimAccelStats();

bool RunSimAccelUnitTests();

bool RunIntraHourNavalPortParityTest();
bool RunSameAddressReloadLifecycleTest();
bool RunMpOosRegressionUnitTests();

}
