#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <emmintrin.h>

#include "hoi4_late_accel.h"
#include "hoi4_kswi_jit.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "robin_hood_flat.h"
#include "script_var_fast.h"
#include "exact_fixed_math.h"
#include "gui_null_shield.h"
#include "rwlock_cached_ptr.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace hoi4_sim {
namespace {

using FnBuildVarName     = uint8_t*(__fastcall*)(const uint8_t* sv, uint8_t* out_std_str, void* scope_ctx, const uint8_t* idx_sv);
using FnIsInArrayTrig    = uint8_t(__fastcall*)(const uint8_t* self, void* scope);
using FnEffectExecute    = void(__fastcall*)(const uint8_t* eff, void* scope);
using FnEffectCheckScope = uint8_t(__fastcall*)(const uint8_t* eff, void* scope);
using FnCGuiPostCleanup  = void(__fastcall*)(void* sub_obj);
using FnRWLockOp         = void(__fastcall*)(void* lock_ptr);
using FnOrderUpdateCache = void(__fastcall*)(void* order_obj);
using FnTechSharingV16   = int32_t(__fastcall*)(const uint8_t* self, const uint8_t* tech);
using FnRailEdgePred     = uint8_t(__fastcall*)(const uint8_t* cur_prov, const uint8_t* next_prov, void* ctx);
using FnRailEdgeCost     = int64_t*(__fastcall*)(int64_t* out_cost, const uint8_t* cur_prov, const uint8_t* next_prov, void* ctx, int64_t* inout_heur_scale);
using FnRailOnSuccess    = void(__fastcall*)(void* ctx, int64_t total_g);
using FnRailwayAStar     = uint8_t(__fastcall*)(
    void* stack_alloc_slot, const uint8_t* starts_arr, const uint8_t* target_prov, void* out_path,
    int32_t max_prov_id, int32_t max_depth, void* ctx,
    FnRailEdgePred edge_pred, FnRailEdgeCost edge_cost, FnRailOnSuccess on_success);

using FnSupParLambda       = void(__fastcall*)(void* task_wrap);
using FnSupLambda6Callee   = uint8_t(__fastcall*)(uint8_t* node);
using FnSupLambda4Callee   = void(__fastcall*)(uint8_t* data_elem, const uint8_t* sup_obj, uint8_t* node);
using FnSupLambdaRstCallee = void(__fastcall*)(uint8_t* data_elem);
using FnClearScopeTree     = void(__fastcall*)(uint8_t* self, uint8_t hard_delete);
using FnClearScopeAppend   = void(__fastcall*)(uint8_t* pool_arr, int32_t insert_pos, uint8_t* const* src, int32_t count);
using FnMatchesCtryTag     = uint8_t*(__fastcall*)(uint8_t* self, const uint32_t* query);
using FnMctScopeCtor       = void*(__fastcall*)(void* scope_buf);
using FnMctScopeDtor       = void(__fastcall*)(void* scope_buf);
using FnMctEvalDynTag      = void*(__fastcall*)(uint8_t* dyn_obj, void* out_tag, void* scope, uint8_t flag);
using FnMctResolveTag      = void*(__fastcall*)(uint8_t* tag_obj, void* out_tag, void* scope, uint8_t flag);
using FnMctTagIdx          = uint32_t(__fastcall*)(const uint32_t* tag_ptr);

using FnCaseInsensRHLookup = uint8_t**(__fastcall*)(const uint8_t* table, uint8_t** out_iter, const uint8_t* key_view);
using FnGradBorderFill     = void(__fastcall*)(const uint8_t* self, const int32_t* range);
using FnGradGetProvVCall   = const uint8_t*(__fastcall*)(void* map_sub, int32_t prov_id);
using FnSupNodeStableSort  = void(__fastcall*)(const uint8_t* const* const* ctx_ptr, const int32_t* range);

using FnVoidThis           = void(__fastcall*)(uint8_t* obj);
using FnStratAirRangeBody  = void(__fastcall*)(void* cap_ptr, const int32_t* range);
using FnLandAStar          = uint8_t(__fastcall*)(void* pathfinder, void* out_path, const uint8_t* query);
using FnLandPrecheck       = uint8_t(__fastcall*)(void* pathfinder, const uint8_t* query);
using FnLandBuildMode5     = void(__fastcall*)(const uint32_t* tag_pair, const uint8_t* goal_prov, void* out_arr);
using FnLandProvGetCtrl    = uint32_t*(__fastcall*)(const uint8_t* prov, uint32_t* out_tag);
using FnLandTagIsSame      = uint8_t(__fastcall*)(const uint32_t* tag_ptr, int32_t other_raw);
using FnLandCanPassEdge    = uint8_t(__fastcall*)(void* pathfinder, const uint8_t* cur_prov, const uint8_t* next_prov,
                                                  const uint8_t* edge, const uint8_t* query);
using FnLandCanPassCase2   = uint8_t(__fastcall*)(void* pathfinder, const uint8_t* next_prov, const uint8_t* query);
using FnLandCalcCase3      = int64_t*(__fastcall*)(void* pathfinder, int64_t* out_val, const uint32_t* tag_ptr, const uint8_t* next_prov);
using FnLandGetCtryRaw     = uint8_t*(__fastcall*)(const uint32_t* raw_tag_ptr);
using FnLandGetTagIdx      = uint32_t(__fastcall*)(const uint32_t* raw_tag_ptr);
using FnLandIsAtWar        = uint8_t(__fastcall*)(const uint8_t* country, const uint32_t* tag_pair);
using FnLandProvCase3      = uint8_t(__fastcall*)(const uint8_t* next_prov, int32_t flag);
using FnLandStratSpeed     = int64_t*(__fastcall*)(int64_t* out_spd, const uint8_t* cur_prov, const uint8_t* next_prov, int32_t flag);
using FnLandRelCanUse      = uint8_t(__fastcall*)(const uint8_t* rel);
using FnLandReconstruct    = void(__fastcall*)(const void* goal_node, const void* nodes_base, void* out_path);

using FnSupCtry2Prov       = void(__fastcall*)(uint8_t* self);
using FnSupCtry2Helper     = void(__fastcall*)(void* ctx, uint8_t* slot);
using FnEquipValidChain    = uint8_t(__fastcall*)(const uint8_t* equip, void* country);
using FnEqScopeCtor        = void*(__fastcall*)(void* scope);
using FnEqScopeSetCtry     = void(__fastcall*)(void* scope, void* country, uint8_t flag);
using FnEqScopeDtor        = void(__fastcall*)(void* scope);
using FnCalcStrengthRatio  = int64_t*(__fastcall*)(const uint8_t* obj, int64_t* out);

using FnProdHourlyUpdate   = void(__fastcall*)(uint8_t* prod);
using FnProdEqValid        = uint8_t(__fastcall*)(const void* eq, const void* ctry_tag);
using FnProdRemoveLines    = void(__fastcall*)(uint8_t* prod, const void* span, uint8_t flag);
using FnProdVoid           = void(__fastcall*)(uint8_t* prod);
using FnProdFlag           = void(__fastcall*)(uint8_t* prod, uint8_t flag);
using FnRTDynamicCast      = void*(__fastcall*)(void* ptr, int32_t vfdelta, void* src_td, void* dst_td, int32_t is_ref);
using FnProdGetTag         = void*(__fastcall*)(void* rsi_obj);
using FnProdCanBuild       = uint8_t(__fastcall*)(void* ctry, void* tag, void* r8_obj);
using FnProdRemoveBld      = void(__fastcall*)(uint8_t* prod, void* bld_line);
using FnProdGetCtry        = uint8_t*(__fastcall*)(void* tag);
using FnProdMakeKey        = void*(__fastcall*)(void* rsi_obj, void* out_buf);
using FnProdAddBld         = void(__fastcall*)(void* prod2, uint8_t a2, void* r8_key, int32_t r9d, uint8_t a5, uint8_t a6);
using FnSupplyFlowCollect  = int64_t*(__fastcall*)(int64_t* out_sum, void* unused_rdx, void* country, uint8_t* out_arr);
using FnSfcGetLists        = uint8_t*(__fastcall*)(void* country);
using FnSfcTagIdx          = int32_t(__fastcall*)(const void* tag_ptr);
using FnArenaAlloc40Zero   = void*(__fastcall*)(uint8_t** arena_slot, void** out_span, int32_t count);

LateAccelContext        g_ctx{};
const uint8_t* const*   g_country_tag_mgr_slot  = nullptr;

FnBuildVarName          g_orig_build_var_name   = nullptr;
FnIsInArrayTrig         g_orig_is_in_array_trig = nullptr;
FnEffectExecute         g_orig_effect_execute   = nullptr;
FnEffectCheckScope      g_fn_effect_check_scope = nullptr;
const uint8_t*          g_effect_log_slot       = nullptr;
const void*             g_addr_effect_execute   = nullptr;
FnCGuiPostCleanup       g_fn_cgui_post_cleanup  = nullptr;

FnRWLockOp              g_fn_rwlock_wlock       = nullptr;
FnRWLockOp              g_fn_rwlock_wunlock     = nullptr;
FnOrderUpdateCache      g_fn_order_update_cache = nullptr;
FnTechSharingV16        g_orig_tshare_v16            = nullptr;
FnRailwayAStar          g_orig_railway_astar         = nullptr;

FnSupParLambda          g_orig_sup_lambda6           = nullptr;
FnSupLambda6Callee      g_fn_sup_lambda6_callee      = nullptr;
bool                    g_sup_l6_inline_ok           = false;
FnSupParLambda          g_orig_sup_lambda4           = nullptr;
FnSupLambda4Callee      g_fn_sup_lambda4_callee      = nullptr;
FnSupParLambda          g_orig_sup_lambda_rst        = nullptr;
FnSupLambdaRstCallee    g_fn_sup_lambda_rst_callee   = nullptr;
FnClearScopeTree        g_orig_clear_scope_tree      = nullptr;
FnClearScopeAppend      g_fn_clear_scope_tree_append = nullptr;
FnMatchesCtryTag        g_orig_matches_ctry_tag      = nullptr;
FnMctScopeCtor          g_fn_mct_scope_ctor          = nullptr;
FnMctScopeDtor          g_fn_mct_scope_dtor          = nullptr;
FnMctEvalDynTag         g_fn_mct_eval_dyn_tag        = nullptr;
FnMctResolveTag         g_fn_mct_resolve_tag         = nullptr;
FnMctTagIdx             g_fn_mct_tag_idx             = nullptr;

FnCaseInsensRHLookup    g_orig_ci_rh_lookup          = nullptr;
const int32_t*          g_crt_locale_changed_slot    = nullptr;
FnGradBorderFill        g_orig_grad_border_fill      = nullptr;
FnSupNodeStableSort     g_orig_sup_node_stable_sort  = nullptr;

FnSupParLambda          g_orig_army_member_lambda    = nullptr;
FnSupParLambda          g_orig_strat_air_lambda      = nullptr;
FnStratAirRangeBody     g_fn_strat_air_callee        = nullptr;

FnLandAStar             g_orig_land_astar            = nullptr;
FnLandPrecheck          g_fn_land_precheck           = nullptr;
FnLandBuildMode5        g_fn_land_build_mode5        = nullptr;
FnLandProvGetCtrl       g_fn_land_prov_get_ctrl      = nullptr;
FnLandTagIsSame         g_fn_land_tag_is_same        = nullptr;
FnLandCanPassEdge       g_fn_land_can_pass0          = nullptr;
FnLandCanPassEdge       g_fn_land_can_pass1          = nullptr;
FnLandCanPassCase2      g_fn_land_can_pass2_extra    = nullptr;
FnLandCalcCase3         g_fn_land_calc_case3         = nullptr;
FnLandGetCtryRaw        g_fn_land_get_ctry_raw       = nullptr;
FnLandGetTagIdx         g_fn_land_get_tag_idx        = nullptr;
FnLandIsAtWar           g_fn_land_is_at_war          = nullptr;
FnLandProvCase3         g_fn_land_prov_case3         = nullptr;
FnLandStratSpeed        g_fn_land_strat_speed        = nullptr;
FnLandRelCanUse         g_fn_land_rel_can_use        = nullptr;
FnLandReconstruct       g_fn_land_reconstruct        = nullptr;
void*                   g_land_default_alloc         = nullptr;
const int64_t*          g_land_strat_speed_mul       = nullptr;
const int32_t*          g_land_mode5_war_mul         = nullptr;

FnSupCtry2Prov          g_orig_sup_ctry2_prov        = nullptr;
FnSupCtry2Helper        g_fn_sup_ctry2_helper        = nullptr;
const int64_t*          g_sup_ctry2_mul_slot         = nullptr;
FnEquipValidChain       g_orig_equip_valid_chain     = nullptr;
FnEqScopeCtor           g_fn_eq_scope_ctor           = nullptr;
FnEqScopeSetCtry        g_fn_eq_scope_set_ctry       = nullptr;
FnEqScopeDtor           g_fn_eq_scope_dtor           = nullptr;
FnCalcStrengthRatio     g_orig_calc_strength_ratio   = nullptr;

uint32_t                g_e2_refptr_patched          = 0u;
uint32_t                g_e2_openlist_patched        = 0u;
struct alignas(64) E2SkipShard {
    std::atomic<uint64_t> count{0u};
    uint64_t pad[7]{};
};
static_assert(sizeof(E2SkipShard) == 64u, "E2SkipShard must be 64B");
static_assert(std::atomic<uint64_t>::is_always_lock_free && sizeof(std::atomic<uint64_t>) == 8u);
constexpr size_t kE2OrgSkipShardCount = 64u;
E2SkipShard             g_e2_org_skip_shards[kE2OrgSkipShardCount]{};
alignas(64) std::atomic<uint64_t> g_e2_frt_dbg_skip{0u};
alignas(64) std::atomic<uint64_t> g_e2_sup_ctry2_fast{0u};
alignas(64) std::atomic<uint64_t> g_e2_eq_chain_fast{0u};
alignas(64) std::atomic<uint64_t> g_e2_str_ratio_fast{0u};

FnProdHourlyUpdate      g_orig_prod_hourly_update    = nullptr;
const int64_t*          g_prod_scale_global          = nullptr;
FnProdEqValid           g_fn_prod_eq_valid           = nullptr;
FnProdRemoveLines       g_fn_prod_remove_lines       = nullptr;
FnProdVoid              g_fn_prod_ee2d10             = nullptr;
FnProdVoid              g_fn_prod_ee7e60             = nullptr;
FnProdFlag              g_fn_prod_ee3510             = nullptr;
FnRTDynamicCast         g_fn_prod_rtdyncast          = nullptr;
void*                   g_prod_td_src                = nullptr;
void*                   g_prod_td_dst                = nullptr;
FnProdGetTag            g_fn_prod_get_tag            = nullptr;
FnProdCanBuild          g_fn_prod_can_build          = nullptr;
FnProdRemoveBld         g_fn_prod_remove_bld         = nullptr;
FnProdGetCtry           g_fn_prod_get_ctry           = nullptr;
FnProdMakeKey           g_fn_prod_make_key           = nullptr;
FnProdAddBld            g_fn_prod_add_bld            = nullptr;

FnSupplyFlowCollect     g_orig_supply_flow_collect   = nullptr;
FnSfcGetLists           g_fn_sfc_get_lists           = nullptr;
FnSfcTagIdx             g_fn_sfc_tag_idx             = nullptr;
const int64_t*          g_sfc_mul_slot               = nullptr;
const float*            g_sfc_grow_factor            = nullptr;

FnArenaAlloc40Zero      g_orig_arena_alloc40_zero    = nullptr;
const uint8_t*          g_arena_assert_enabled       = nullptr;

template <typename T>
struct alignas(64) PaddedAtomicLate {
    std::atomic<T> val;
    constexpr explicit PaddedAtomicLate(T init = T{}) noexcept : val(init) {}
    T load(std::memory_order mo = std::memory_order_seq_cst) const noexcept { return val.load(mo); }
    T fetch_add(T x, std::memory_order mo = std::memory_order_seq_cst) noexcept { return val.fetch_add(x, mo); }
};
static_assert(sizeof(PaddedAtomicLate<uint64_t>) == 64u, "PaddedAtomicLate must be 64B");

PaddedAtomicLate<uint64_t> g_e3_prod_memo_hits{0u};
PaddedAtomicLate<uint64_t> g_e3_prod_vtc_hits{0u};
PaddedAtomicLate<uint64_t> g_e3_supply_flow_fast{0u};
PaddedAtomicLate<uint64_t> g_e3_arena_zero_fast{0u};

__forceinline void IncE3SupplyFlowFast() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_e3_supply_flow_fast.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        g_e3_supply_flow_fast.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

__forceinline void IncE3ArenaZeroFast() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_e3_arena_zero_fast.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        g_e3_arena_zero_fast.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

using FnSupLambdaDeref       = uint8_t*(__fastcall*)(uint8_t* const* slot);
using FnSupLambdaCtry1       = void(__fastcall*)(uint8_t* obj);
using FnSupLambdaCtryUpd     = void(__fastcall*)(uint8_t* sub, uint8_t* elem);
using FnSupLambdaPmC1        = uint8_t*(__fastcall*)(void* mgr, int64_t prov_id);
using FnSupLambdaPmMod       = int64_t*(__fastcall*)(const void* mod, int64_t* out, uint32_t mod_id);
using FnSupLambdaPmC2        = int64_t*(__fastcall*)(const void* state, int64_t* out, const void* arg3,
                                                     uint32_t mod_id, uint64_t a5, uint32_t a6, uint64_t a7);
using FnSupLambdaPmC3        = uint8_t*(__fastcall*)(void* mgr, int32_t reg_id);
using FnProdLineCanProduce   = uint8_t(__fastcall*)(const uint8_t* prod_line, void* tag);

FnSupParLambda        g_orig_sup_lambda_sort       = nullptr;
FnSupNodeStableSort   g_fn_e4_sup_sort_callee      = nullptr;
FnSupParLambda        g_orig_sup_lambda_ctry_prov  = nullptr;
FnSupLambdaDeref      g_fn_e4_sup_deref            = nullptr;
FnSupLambdaCtry1      g_fn_e4_sup_d10_c1           = nullptr;
FnSupLambdaCtry1      g_fn_e4_sup_d10_c2           = nullptr;
FnSupParLambda        g_orig_sup_lambda_ctry_upd   = nullptr;
FnSupLambdaCtryUpd    g_fn_e4_sup_2c0_c            = nullptr;
FnSupParLambda        g_orig_sup_lambda_prov_mod   = nullptr;
FnSupLambdaPmC1       g_fn_e4_sup_pm_c1            = nullptr;
FnSupLambdaPmMod      g_fn_e4_sup_pm_mod           = nullptr;
FnSupLambdaPmC2       g_fn_e4_sup_pm_c2            = nullptr;
FnSupLambdaPmC3       g_fn_e4_sup_pm_c3            = nullptr;
uint32_t              g_e4_sup_pm_mod_id           = 0x236u;
const uint8_t*        g_e4_assert_enabled_slot     = nullptr;

FnProdLineCanProduce  g_orig_prod_line_can_produce = nullptr;
FnEquipValidChain     g_fn_e4_equip_valid_chain    = nullptr;

alignas(64) std::atomic<uint64_t> g_e4_sup_lambda_batches{0u};
alignas(64) std::atomic<uint64_t> g_e4_can_produce_fast{0u};
uint32_t                          g_e5_hooks_installed = 0u;
bool                              g_e5_crt_memcmp_hooked = false;
alignas(64) std::atomic<uint64_t> g_e5_route_minvals_fast{0u};
alignas(64) std::atomic<uint64_t> g_e5_unit_str_cap_fast{0u};
alignas(64) std::atomic<uint64_t> g_e5_airbase_metric_fast{0u};
alignas(64) std::atomic<uint64_t> g_e5_calc_air_score_fast{0u};
alignas(64) std::atomic<uint64_t> g_e5_collect_wings_fast{0u};

struct TechSharingOffsets {
    uint32_t members_ptr = 0u;
    uint32_t members_cnt = 0u;
    uint32_t country_tech = 0u;
    uint32_t tech_id = 0u;
    uint32_t entries_ptr = 0u;
    uint32_t entries_cnt = 0u;
    uint32_t excl_ptr = 0u;
    uint32_t excl_cnt = 0u;
    uint32_t entry_status = 0u;
    uint32_t entry_techdef = 0u;
    uint32_t entry_level = 0u;
    uint32_t techdef_maxlvl = 0u;
};
TechSharingOffsets      g_ts_off{};

uint32_t                g_off_equip_arch        = 0x538u;
int32_t                 g_accum_stat_count      = 0x4E;
uint32_t                g_hooks_installed       = 0u;
uint32_t                g_erms_patches          = 0u;
uint32_t                g_wx_micro_stubs        = 0u;

alignas(64) std::atomic<uint64_t> g_cgui_null_rescued{0u};
alignas(64) std::atomic<uint64_t> g_sup_l6_batches{0u};
alignas(64) std::atomic<uint64_t> g_sup_l4_batches{0u};
alignas(64) std::atomic<uint64_t> g_sup_lrst_batches{0u};
alignas(64) std::atomic<uint64_t> g_scope_tree_noop{0u};
alignas(64) std::atomic<uint64_t> g_mct_static_fast{0u};
alignas(64) std::atomic<uint64_t> g_lxd_army_batches{0u};
alignas(64) std::atomic<uint64_t> g_lxd_air_batches{0u};
alignas(64) std::atomic<uint64_t> g_land_astar_fast{0u};

struct RobinHoodVarMap {
    uint64_t pad0;
    uint8_t* buckets;
    uint32_t count;
    int32_t  mask;
    uint8_t  max_psl;
};

__forceinline uint8_t* ProbeVarMapWithHash(
    const RobinHoodVarMap* map, const char* key_ptr, uint64_t key_len64, uint32_t h) noexcept {
    if (!map || !map->buckets) return nullptr;
    const int64_t mask = static_cast<int64_t>(map->mask);
    const int64_t idx  = mask & static_cast<int64_t>(static_cast<int32_t>(h));
    uint8_t* b = map->buckets + idx * 0x30;
    uint32_t psl = 1u;
    if (static_cast<uint32_t>(b[4]) >= psl) {
        do {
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
            b += 0x30;
            ++psl;
        } while (psl <= static_cast<uint32_t>(b[4]));
    }
    return nullptr;
}

__forceinline const uint8_t* GetTempVarMapFast() noexcept {
    if (g_ctx.tls_index_slot != nullptr) {
        const uint8_t* const tls_base =
            reinterpret_cast<const uint8_t* const*>(__readgsqword(0x58))[*g_ctx.tls_index_slot];
        if (tls_base && tls_base[0x20E8] != 0u) {
            return tls_base + 0x30;
        }
    }
    return g_ctx.get_temp_vm_fn ? g_ctx.get_temp_vm_fn() : nullptr;
}

__forceinline int64_t FixedDiv100k(int64_t x) noexcept {
    return eng::algo::FixedDiv100kExact(x);
}

uint8_t* __fastcall DetourBuildVarName(
    const uint8_t* sv, uint8_t* out_std_str, void* scope_ctx, const uint8_t* idx_sv) noexcept {
    const uint64_t base_len = *reinterpret_cast<const uint64_t*>(sv + 0x80);
    if (base_len > 192ULL) {
        return g_orig_build_var_name(sv, out_std_str, scope_ctx, idx_sv);
    }

    const uint64_t base_cap = *reinterpret_cast<const uint64_t*>(sv + 0x88);
    const char* const base_ptr = (base_cap > 0xFu)
        ? *reinterpret_cast<const char* const*>(sv + 0x70)
        : reinterpret_cast<const char*>(sv + 0x70);

    char buf[256];
    size_t pos = static_cast<size_t>(base_len);
    if (pos != 0u) {
        std::memcpy(buf, base_ptr, pos);
    }

    const uint8_t* const prefix_sv = *reinterpret_cast<const uint8_t* const*>(sv + 0x90);
    if (prefix_sv != nullptr) {
        size_t pfx_len = 0u;
        if (!TryFormatDynamicVarPrefix(prefix_sv, scope_ctx, buf + pos, sizeof(buf) - pos - 32u, pfx_len)) {
            return g_orig_build_var_name(sv, out_std_str, scope_ctx, idx_sv);
        }
        pos += pfx_len;
    }

    if (idx_sv != nullptr) {
        buf[pos++] = '^';
        if (idx_sv[0x98] != 0u) {
            buf[pos++] = 'n';
            buf[pos++] = 'u';
            buf[pos++] = 'm';
        } else {
            int64_t idx_fp = 0LL;
            if (idx_sv[9] != 0u) {
                idx_fp = *reinterpret_cast<const int64_t*>(idx_sv + 0x40);
            } else if (g_ctx.eval_sv_fn != nullptr) {
                g_ctx.eval_sv_fn(idx_sv, &idx_fp, scope_ctx, nullptr, 0u);
            } else {
                return g_orig_build_var_name(sv, out_std_str, scope_ctx, idx_sv);
            }
            pos += algo::FormatInt32Decimal(buf + pos, static_cast<int32_t>(FixedDiv100k(idx_fp)));
        }
    }

    if (algo::ConstructMsvcStringFast(out_std_str, buf, pos, g_ctx.op_new_fn)) {
        return out_std_str;
    }
    return g_orig_build_var_name(sv, out_std_str, scope_ctx, idx_sv);
}

uint8_t __fastcall DetourIsInArrayTrigger(const uint8_t* self, void* scope) noexcept {
    int64_t fp_size = 0LL;
    g_ctx.eval_sv_fn(self + 0x128, &fp_size, scope, nullptr, 0u);
    const int32_t n = static_cast<int32_t>(FixedDiv100k(fp_size));
    if (n <= 0) {
        return 0u;
    }

    int64_t target = 0LL;
    g_ctx.eval_sv_fn(self + 0x1F8, &target, scope, nullptr, 0u);

    const uint8_t* const arr_sv = self + 0x58;
    if (arr_sv[9] == 0u && arr_sv[11] == 0u &&
        *reinterpret_cast<const uint64_t*>(arr_sv + 0xA8) == 0ULL &&
        *reinterpret_cast<const uint32_t*>(arr_sv + 0x34) == 0x4C17u &&
        *reinterpret_cast<const uint32_t*>(arr_sv + 0x38) == 0x4C17u &&
        arr_sv[0x0A] == 0u &&
        *reinterpret_cast<const uint64_t*>(arr_sv + 0x48) == 0ULL) {
        const uint64_t base_len = *reinterpret_cast<const uint64_t*>(arr_sv + 0x80);
        const bool is_temp_only = (arr_sv[0x0E] != 0u);
        if (base_len > 0ULL && base_len <= 108ULL && (is_temp_only || g_ctx.resolve_vm_fn != nullptr)) {
            const uint64_t base_cap = *reinterpret_cast<const uint64_t*>(arr_sv + 0x88);
            const char* const base_ptr = (base_cap > 0xFu)
                ? *reinterpret_cast<const char* const*>(arr_sv + 0x70)
                : reinterpret_cast<const char*>(arr_sv + 0x70);

            char buf[160];
            size_t prefix_pos = static_cast<size_t>(base_len);
            std::memcpy(buf, base_ptr, prefix_pos);

            const uint8_t* const prefix_sv = *reinterpret_cast<const uint8_t* const*>(arr_sv + 0x90);
            if (prefix_sv != nullptr) {
                size_t pfx_len = 0u;
                if (!TryFormatDynamicVarPrefix(prefix_sv, scope, buf + prefix_pos, sizeof(buf) - prefix_pos - 24u, pfx_len)) {
                    return g_orig_is_in_array_trig(self, scope);
                }
                prefix_pos += pfx_len;
            }
            buf[prefix_pos++] = '^';

            const bool has_explicit_scope =
                arr_sv[0x0C] != 0u ||
                *reinterpret_cast<const int32_t*>(arr_sv + 0x10) != 0 ||
                *reinterpret_cast<const int32_t*>(arr_sv + 0x18) > 0 ||
                *reinterpret_cast<const uint64_t*>(arr_sv + 0x20) != 0ULL ||
                *reinterpret_cast<const int32_t*>(arr_sv + 0x28) > 0 ||
                *reinterpret_cast<const int32_t*>(arr_sv + 0x2C) != 0 ||
                *reinterpret_cast<const int32_t*>(arr_sv + 0x30) != 0 ||
                *reinterpret_cast<const uint64_t*>(arr_sv + 0x50) != 0ULL ||
                *reinterpret_cast<const int32_t*>(arr_sv + 0x64) != 0;
            const bool check_temp = is_temp_only || !has_explicit_scope;
            const uint8_t* const tmap = check_temp ? GetTempVarMapFast() : nullptr;
            if (check_temp && tmap == nullptr) {
                return g_orig_is_in_array_trig(self, scope);
            }
            const bool tmap_has_entries = (tmap != nullptr && *reinterpret_cast<const int32_t*>(tmap + 0x20) > 0);

            const uint8_t* vm = nullptr;
            if (!is_temp_only) {
                int32_t out_a = 0, out_b = 0;
                uint64_t p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0, p6 = 0;
                vm = g_ctx.resolve_vm_fn(arr_sv, scope, &out_a, &out_b, &p1, &p2, &p3, &p4, &p5, &p6);
                if (vm != nullptr) {
                    const uint8_t* const dyn_map = *reinterpret_cast<const uint8_t* const*>(vm + 0x30);
                    if (algo::MsvcUnorderedMapFindFnv1a(dyn_map, base_ptr, base_len) != nullptr) {
                        return g_orig_is_in_array_trig(self, scope);
                    }
                }
            }
            const bool vm_has_entries = (vm != nullptr && *reinterpret_cast<const int32_t*>(vm + 0x20) > 0);
            if (!tmap_has_entries && !vm_has_entries) {
                return (target == 0LL) ? 1u : 0u;
            }

            const uint32_t prefix_hash = algo::Fnv1a32(buf, prefix_pos);
            const RobinHoodVarMap* const tmap_rh = tmap_has_entries ? reinterpret_cast<const RobinHoodVarMap*>(tmap + 0x10) : nullptr;
            const RobinHoodVarMap* const vm_rh   = vm_has_entries ? reinterpret_cast<const RobinHoodVarMap*>(vm + 0x10) : nullptr;

            for (int32_t i = 0; i < n; ++i) {
                const size_t dlen = algo::FormatInt32Decimal(buf + prefix_pos, i);
                uint32_t h = prefix_hash;
                for (size_t k = 0u; k < dlen; ++k) {
                    h = (h ^ static_cast<uint8_t>(buf[prefix_pos + k])) * 0x01000193u;
                }
                const uint64_t full_len = static_cast<uint64_t>(prefix_pos + dlen);
                int64_t val = 0LL;
                bool found = false;
                if (tmap_rh != nullptr) {
                    const uint8_t* const hit = ProbeVarMapWithHash(tmap_rh, buf, full_len, h);
                    if (hit != nullptr) {
                        val = *reinterpret_cast<const int64_t*>(hit + 0x28);
                        found = true;
                    }
                }
                if (!found && vm_rh != nullptr) {
                    const uint8_t* const hit = ProbeVarMapWithHash(vm_rh, buf, full_len, h);
                    if (hit != nullptr) {
                        val = *reinterpret_cast<const int64_t*>(hit + 0x28);
                    }
                }
                if (val == target) {
                    return 1u;
                }
            }
            return 0u;
        }
    }

    return g_orig_is_in_array_trig(self, scope);
}

void __fastcall DetourEffectExecute(const uint8_t* eff, void* scope) noexcept {
    const bool is_offsite = eff && hoi4_accel::IsOffsiteBuildingEffect(const_cast<uint8_t*>(eff));
    if (!is_offsite) {
        hoi4_accel::FlushDeferredCountryTrades();
    }
    hoi4_accel::ScopedOffsiteBuildingEffect offsite_guard(is_offsite);

    const uint8_t* const gs = *g_ctx.gamestate_slot;
    if (!eff || !scope || !gs || *g_ctx.prof_enabled_slot != 0u || *g_effect_log_slot != 0u || gs[0xA3A] != 0u) {
        g_orig_effect_execute(eff, scope);
        return;
    }

    using FnGetEffScopeMask = uint32_t(__fastcall*)(const uint8_t*);
    const void* const* const vt = *reinterpret_cast<const void* const* const*>(eff);
    const uint32_t req = reinterpret_cast<FnGetEffScopeMask>(vt[19])(eff);
    if (req != 0u) {
        const auto* const sc = reinterpret_cast<const uint8_t*>(scope);
        bool ok = false;
        if ((req & 2u) != 0u && *reinterpret_cast<const int32_t*>(sc + 0xA8) > 0) ok = true;
        else if ((req & 4u) != 0u && *reinterpret_cast<const int32_t*>(sc + 8) > 0) ok = true;
        else if ((req & 0x40u) != 0u && *reinterpret_cast<const void* const*>(sc + 0x48) != nullptr) ok = true;
        else ok = (g_fn_effect_check_scope(eff, scope) != 0u);
        if (!ok) {
            g_orig_effect_execute(eff, scope);
            return;
        }
    }

    const auto eval13 = reinterpret_cast<FnEffectExecute>(vt[13]);
    const uint32_t tls_idx = *g_ctx.tls_index_slot;
    auto* const tls_base = reinterpret_cast<uint8_t**>(__readgsqword(0x58))[tls_idx];
    if (tls_base[0x28] != 0u) {
        eval13(eff, scope);
        return;
    }

    alignas(8) uint8_t guard[0x20]{};
    g_ctx.sv_guard_ctor_fn(guard, scope, 1u);
    eval13(eff, scope);
    if (guard[0] != 0u) {
        if (*reinterpret_cast<const uint64_t*>(guard + 8) == 0ULL) {
            tls_base[0x28] = 0u;
        } else {
            g_ctx.sv_guard_dtor_fn(guard);
        }
    }
}

void __fastcall DetourScriptedEffectList(const uint8_t* self, void* scope) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x14);
    if (count <= 0) return;
    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* const ch = (*reinterpret_cast<const uint8_t* const* const*>(self + 8))[i];
        const void* const fn12 = (*reinterpret_cast<const void* const* const*>(ch))[12];
        if (fn12 == g_addr_effect_execute) {
            DetourEffectExecute(ch, scope);
        } else {
            hoi4_accel::FlushDeferredCountryTrades();
            reinterpret_cast<FnEffectExecute>(fn12)(ch, scope);
        }
    }
}

uint8_t __fastcall DetourEquipPoolIsAllZero(const uint8_t* arr) noexcept {
    const int32_t n = *reinterpret_cast<const int32_t*>(arr + 0x14);
    if (n <= 0) return 1u;
    const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(arr + 8);
    return algo::SimdPair16AllZeroSecond_SSE2(data, n) ? 1u : 0u;
}

int64_t* __fastcall DetourEquipPoolGetAmount(
    const uint8_t* arr, int64_t* out, const uint8_t* equip_type) noexcept {
    const uint8_t* const arch = *reinterpret_cast<const uint8_t* const*>(equip_type + g_off_equip_arch);
    if (arch && arch[0x10] != 0u) {
        const int32_t n = *reinterpret_cast<const int32_t*>(arr + 0x14);
        if (n > 0) {
            const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(arr + 8);
            int64_t found_val = 0LL;
            if (algo::SimdPair16FindFirst_SSE2(data, n, arch, found_val)) {
                *out = found_val;
                return out;
            }
        }
    }
    *out = 0LL;
    return out;
}

constexpr ckit::gui::GuiCleanupLayout kHoi4GuiLayout{
    0x100u, 0x10Cu, 0xE8u, 0xF4u, 0xB8u, 0x161u, 0x162u, 0x75u, 0x04u, 7u
};

void __fastcall DetourCleanupDeletedGuiObjects(uint8_t* gui) {
    ckit::gui::CleanupDeletedGuiObjectsSafe(gui, kHoi4GuiLayout, g_fn_cgui_post_cleanup, g_cgui_null_rescued);
}

void* __fastcall DetourOrderGetRootGroup(uint8_t* order) noexcept {
    return ckit::sync::ReadDirtyCachedPtrLockFree(
        order,
        order + 0x10,
        order + 0x28,
        reinterpret_cast<void**>(order + 0x20),
        g_fn_rwlock_wlock,
        g_fn_order_update_cache,
        g_fn_rwlock_wunlock);
}

void* __fastcall DetourOrderGetParentGroup(uint8_t* order) noexcept {
    return ckit::sync::ReadDirtyCachedPtrLockFree(
        order,
        order + 0x10,
        order + 0x28,
        reinterpret_cast<void**>(order + 0x18),
        g_fn_rwlock_wlock,
        g_fn_order_update_cache,
        g_fn_rwlock_wunlock);
}

const uint8_t* __fastcall DetourOrderFindOwner(const uint8_t* list_arr, const void* target_order) noexcept {
    const int32_t n_groups = *reinterpret_cast<const int32_t*>(list_arr + 0x0C);
    if (n_groups <= 0) return nullptr;
    const uint8_t* const* const groups = *reinterpret_cast<const uint8_t* const* const*>(list_arr);
    for (int32_t g = 0; g < n_groups; ++g) {
        const uint8_t* const grp = groups[g];
        const int32_t m = *reinterpret_cast<const int32_t*>(grp + 0x21C);
        if (m <= 0) continue;
        void* const* const items = *reinterpret_cast<void* const* const*>(grp + 0x210);
        if (algo::SimdFindPtr64_SSE2(items, m, target_order) < m) {
            return grp;
        }
    }
    return nullptr;
}

void __fastcall DetourAccumSubUnitStats(
    int64_t* dst_base,
    const int64_t* mod_base,
    const int64_t* src_base,
    int64_t scale_a,
    int64_t scale_b,
    uint8_t take_max,
    uint8_t skip_stat3,
    uint8_t allow_stat3e,
    int32_t div_count) noexcept {
    int64_t* const dst_stats = dst_base + 12;
    const int64_t* const mod_stats = mod_base + 12;
    const int64_t stat45_mult = dst_base[2];

    const int32_t n_stats = g_accum_stat_count;
    const bool    v1202   = (n_stats == 0x4F);
    const int32_t idx_3e  = v1202 ? 0x3F : 0x3E;
    const int32_t idx_41  = v1202 ? 0x42 : 0x41;
    const int32_t idx_45  = v1202 ? 0x46 : 0x45;

    auto process_one = [&](int32_t i) noexcept {
        const int64_t r9 = src_base[i];
        if (r9 == 0LL) return;
        if (i == idx_3e && allow_stat3e == 0u) return;
        if (i == 3 && skip_stat3 != 0u) return;

        int64_t v = FixedDiv100k((mod_stats[i] + 100000LL) * scale_a);
        if (i == idx_3e) {
            v = FixedDiv100k(v * scale_b);
        } else {
            if (v1202 && i == 0x3D) {
                v = FixedDiv100k((mod_stats[0x3E] + 100000LL) * v);
            }
            if (i == idx_45) {
                v = FixedDiv100k(v * stat45_mult);
            } else if (i == 0x10) {
            } else if (i == idx_41) {
                const int64_t den = static_cast<int64_t>(div_count) * 100000LL;
                if (den != 0LL && (static_cast<uint64_t>(v) + 0x7FFFFFFFFFFFFFFEULL) <= 0xFFFFFFFFFFFFFFFCULL) {
                    v = static_cast<int64_t>(static_cast<uint64_t>(v) * 100000ULL) / den;
                } else {
                    v = 0xFFFFFFFFLL;
                }
            } else {
                v = FixedDiv100k(v * scale_b);
            }
        }

        const int64_t d = FixedDiv100k(v * r9);
        if (take_max != 0u) {
            if (dst_stats[i] < d) {
                dst_stats[i] = d;
            }
        } else {
            dst_stats[i] += d;
        }
    };

    int32_t i = 0;
    for (; i + 4 <= n_stats; i += 4) {
        if (!algo::SimdAnyNonZero4Int64_SSE2(src_base + i)) continue;
        process_one(i);
        process_one(i + 1);
        process_one(i + 2);
        process_one(i + 3);
    }
    for (; i < n_stats; ++i) {
        process_one(i);
    }
}

int32_t __fastcall DetourTechSharingCountResearched(const uint8_t* self, const uint8_t* tech) noexcept {
    const int32_t n = *reinterpret_cast<const int32_t*>(self + g_ts_off.members_cnt);
    if (n <= 0) return 0;

    const uint32_t* const members = *reinterpret_cast<const uint32_t* const*>(self + g_ts_off.members_ptr);
    const uint8_t* const gs       = g_ctx.gamestate_slot ? *g_ctx.gamestate_slot : nullptr;
    if (!members || !tech || !gs) {
        return g_orig_tshare_v16 ? g_orig_tshare_v16(self, tech) : 0;
    }

    const int32_t slot = *reinterpret_cast<const int32_t*>(tech + g_ts_off.tech_id) - 1;
    if (slot < 0) return 0;

    const uint32_t* const tag_to_idx      = *reinterpret_cast<const uint32_t* const*>(gs + g_ctx.off_gs_tag_to_idx);
    const int32_t         t2i_cnt         = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_tag_to_idx + 0x0Cu);
    const uint8_t* const* const countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_ctx.off_gs_countries);
    const int32_t         ctry_cnt        = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_countries + 0x0Cu);
    if (!tag_to_idx || !countries || ctry_cnt <= 0) {
        return g_orig_tshare_v16 ? g_orig_tshare_v16(self, tech) : 0;
    }

    const uint32_t off_ctech  = g_ts_off.country_tech;
    const uint32_t off_eptr   = g_ts_off.entries_ptr;
    const uint32_t off_ecnt   = g_ts_off.entries_cnt;
    const uint32_t off_xptr   = g_ts_off.excl_ptr;
    const uint32_t off_xcnt   = g_ts_off.excl_cnt;
    const uint32_t off_xst    = g_ts_off.entry_status;
    const uint32_t off_tdef   = g_ts_off.entry_techdef;
    const uint32_t off_lvl    = g_ts_off.entry_level;
    const uint32_t off_maxlvl = g_ts_off.techdef_maxlvl;

    int32_t count = 0;
    for (int32_t i = 0; i < n; ++i) {
        const uint32_t raw = members[i];
        int32_t cidx = 0;
        if (raw != 0u) {
            if (t2i_cnt <= 0 || raw >= static_cast<uint32_t>(t2i_cnt)) continue;
            cidx = static_cast<int32_t>(tag_to_idx[raw]);
        }
        if (cidx < 0 || cidx >= ctry_cnt) continue;
        const uint8_t* const ctry = countries[cidx];
        if (!ctry) continue;
        const uint8_t* const ctech = *reinterpret_cast<const uint8_t* const*>(ctry + off_ctech);
        if (!ctech) continue;
        if (slot >= *reinterpret_cast<const int32_t*>(ctech + off_ecnt)) continue;
        const uint8_t* const* const entries = *reinterpret_cast<const uint8_t* const* const*>(ctech + off_eptr);
        const uint8_t* const entry = entries ? entries[slot] : nullptr;
        if (!entry) continue;

        const int32_t xcnt = *reinterpret_cast<const int32_t*>(entry + off_xcnt);
        if (xcnt > 0) {
            const uint8_t* const* const xarr = *reinterpret_cast<const uint8_t* const* const*>(entry + off_xptr);
            bool all_blocked = (xarr != nullptr);
            if (all_blocked) {
                for (int32_t k = 0; k < xcnt; ++k) {
                    const uint8_t* const xent = xarr[k];
                    if (!xent) {
                        all_blocked = false;
                        break;
                    }
                    const int32_t st = *reinterpret_cast<const int32_t*>(xent + off_xst);
                    if (st != 6 && st != 1) {
                        all_blocked = false;
                        break;
                    }
                }
            }
            if (all_blocked) continue;
        }

        const uint8_t* const tdef = *reinterpret_cast<const uint8_t* const*>(entry + off_tdef);
        if (!tdef) {
            return g_orig_tshare_v16 ? g_orig_tshare_v16(self, tech) : count;
        }
        if (*reinterpret_cast<const int32_t*>(entry + off_lvl) >=
            *reinterpret_cast<const int32_t*>(tdef + off_maxlvl)) {
            ++count;
        }
    }
    return count;
}

struct RailPathNode40 {
    int64_t         f;
    int64_t         g;
    const uint8_t*  prov;
    RailPathNode40* parent;
    int32_t         depth;
    uint32_t        pad;
};
static_assert(sizeof(RailPathNode40) == 40);

struct RailHeapEntry16 {
    int64_t  f;
    int32_t  id;
    uint32_t pad;
};
static_assert(sizeof(RailHeapEntry16) == 16);

struct RailPathTls {
    RailPathNode40*  nodes      = nullptr;
    uint32_t*        node_gen   = nullptr;
    uint32_t*        vis_gen    = nullptr;
    uint32_t*        closed_gen = nullptr;
    int32_t*         node_dist  = nullptr;
    int32_t          node_cap   = 0;
    uint32_t         gen        = 0u;
    RailHeapEntry16* heap       = nullptr;
    int32_t          heap_cap   = 0;
    bool             in_use     = false;

    ~RailPathTls() noexcept {
        std::free(nodes);
        std::free(node_gen);
        std::free(vis_gen);
        std::free(closed_gen);
        std::free(node_dist);
        std::free(heap);
    }

    __declspec(noinline) bool GrowNodes(int32_t need) noexcept {
        int32_t nc = (node_cap > 0) ? node_cap : 16384;
        while (nc < need) {
            if (nc > (1 << 20)) return false;
            nc <<= 1;
        }
        auto* nn = static_cast<RailPathNode40*>(std::malloc(static_cast<size_t>(nc) * sizeof(RailPathNode40)));
        auto* ng = static_cast<uint32_t*>(std::calloc(static_cast<size_t>(nc), sizeof(uint32_t)));
        auto* vg = static_cast<uint32_t*>(std::calloc(static_cast<size_t>(nc), sizeof(uint32_t)));
        auto* cg = static_cast<uint32_t*>(std::calloc(static_cast<size_t>(nc), sizeof(uint32_t)));
        auto* nd = static_cast<int32_t*>(std::malloc(static_cast<size_t>(nc) * sizeof(int32_t)));
        if (!nn || !ng || !vg || !cg || !nd) {
            std::free(nn);
            std::free(ng);
            std::free(vg);
            std::free(cg);
            std::free(nd);
            return false;
        }
        std::free(nodes);
        std::free(node_gen);
        std::free(vis_gen);
        std::free(closed_gen);
        std::free(node_dist);
        nodes      = nn;
        node_gen   = ng;
        vis_gen    = vg;
        closed_gen = cg;
        node_dist  = nd;
        node_cap   = nc;
        gen        = 0u;
        return true;
    }

    __declspec(noinline) bool GrowHeap(int32_t need) noexcept {
        int32_t nc = (heap_cap > 0) ? (heap_cap << 1) : 1024;
        while (nc < need) {
            if (nc > (1 << 22)) return false;
            nc <<= 1;
        }
        auto* nh = static_cast<RailHeapEntry16*>(
            std::realloc(heap, static_cast<size_t>(nc) * sizeof(RailHeapEntry16)));
        if (!nh) return false;
        heap     = nh;
        heap_cap = nc;
        return true;
    }

    __forceinline uint32_t NextGen() noexcept {
        if (++gen == 0u) {
            std::memset(node_gen, 0, static_cast<size_t>(node_cap) * sizeof(uint32_t));
            std::memset(vis_gen, 0, static_cast<size_t>(node_cap) * sizeof(uint32_t));
            std::memset(closed_gen, 0, static_cast<size_t>(node_cap) * sizeof(uint32_t));
            gen = 1u;
        }
        return gen;
    }
};

thread_local RailPathTls t_rail_path_tls;

uint8_t __fastcall DetourRailwayAStar(
    void* stack_alloc_slot,
    const uint8_t* starts_arr,
    const uint8_t* target_prov,
    void* out_path,
    int32_t max_prov_id,
    int32_t max_depth,
    void* ctx,
    FnRailEdgePred edge_pred,
    FnRailEdgeCost edge_cost,
    FnRailOnSuccess on_success) noexcept {
    if (!starts_arr || !target_prov) return 0u;
    const int32_t n_starts = *reinterpret_cast<const int32_t*>(starts_arr + 0x0C);
    if (n_starts <= 0) return 0u;

    auto fallback = [&]() noexcept -> uint8_t {
        return g_orig_railway_astar
            ? g_orig_railway_astar(stack_alloc_slot, starts_arr, target_prov, out_path,
                                   max_prov_id, max_depth, ctx, edge_pred, edge_cost, on_success)
            : 0u;
    };

    if (max_prov_id <= 0 || max_prov_id > (1 << 20) ||
        !edge_pred || !edge_cost ||
        !g_ctx.sea_dist_slot || !*g_ctx.sea_dist_slot ||
        !g_ctx.get_prov_edge_target_fn || !g_ctx.state_path_recon_fn) {
        return fallback();
    }

    const uint8_t* const tgt_def = *reinterpret_cast<const uint8_t* const*>(target_prov + 0xB8);
    const uint8_t* const* const st_begin = *reinterpret_cast<const uint8_t* const* const*>(starts_arr);
    if (!tgt_def) return fallback();
    if (!st_begin) return 0u;

    RailPathTls& tls = t_rail_path_tls;
    if (tls.in_use) {
        return fallback();
    }
    struct InUseGuard {
        bool& flag;
        ~InUseGuard() noexcept { flag = false; }
    };
    tls.in_use = true;
    InUseGuard guard{ tls.in_use };

    if (max_prov_id > tls.node_cap && !tls.GrowNodes(max_prov_id)) {
        return fallback();
    }
    if (tls.heap_cap < n_starts + 64 && !tls.GrowHeap(n_starts + 64)) {
        return fallback();
    }

    const uint32_t cur_gen       = tls.NextGen();
    RailPathNode40* const nodes  = tls.nodes;
    uint32_t* const node_gen     = tls.node_gen;
    uint32_t* const vis_gen      = tls.vis_gen;
    uint32_t* const closed_gen   = tls.closed_gen;
    int32_t* const node_dist     = tls.node_dist;

    const int32_t map_w          = *reinterpret_cast<const int32_t*>((*g_ctx.sea_dist_slot) + 0x40);
    const int32_t half_w         = map_w / 2;
    const int32_t neg_half_w     = -half_w;
    const int32_t tgt_x          = *reinterpret_cast<const int32_t*>(tgt_def + 0xB8);
    const int32_t tgt_y          = *reinterpret_cast<const int32_t*>(tgt_def + 0xBC);
    const int32_t depth_lim      = (max_depth > 0) ? max_depth : 0x7FFFFFFF;

    int32_t heap_sz = 0;
    for (int32_t i = 0; i < n_starts; ++i) {
        const uint8_t* const s = st_begin[i];
        if (!s) continue;
        const int32_t sid = *reinterpret_cast<const int32_t*>(s + 0xA4);
        if (sid < 0 || sid >= max_prov_id) return fallback();
        if (vis_gen[sid] == cur_gen) continue;

        vis_gen[sid]      = cur_gen;
        node_gen[sid]     = cur_gen;
        nodes[sid].f      = 0LL;
        nodes[sid].g      = 0LL;
        nodes[sid].prov   = s;
        nodes[sid].parent = nullptr;
        nodes[sid].depth  = 0;

        if (heap_sz >= tls.heap_cap && !tls.GrowHeap(heap_sz + 1)) {
            return fallback();
        }
        RailHeapEntry16* const h = tls.heap;
        int32_t cur = heap_sz++;
        h[cur].f  = 0LL;
        h[cur].id = sid;
        while (cur > 0) {
            const int32_t par = (cur - 1) >> 1;
            if (h[par].f < h[cur].f) break;
            const RailHeapEntry16 tmp = h[cur];
            h[cur] = h[par];
            h[par] = tmp;
            cur = par;
        }
    }

    constexpr int64_t kInfCost = 0x53E2D620FB40LL;
    while (heap_sz > 0) {
        RailHeapEntry16* const h = tls.heap;
        const int64_t popped_f = h[0].f;
        const int32_t cur_id   = h[0].id;
        --heap_sz;
        if (heap_sz > 0) {
            const RailHeapEntry16 hole = h[heap_sz];
            const int64_t hf = hole.f;
            int32_t p = 0;
            for (;;) {
                const int32_t l = (p << 1) + 1;
                if (l >= heap_sz) break;
                const int32_t r = l + 1;
                const int64_t lf = h[l].f;
                if (r < heap_sz) {
                    const int64_t rf = h[r].f;
                    if (hf < lf && hf < rf) break;
                    const int32_t best = (lf < rf) ? l : r;
                    h[p] = h[best];
                    p = best;
                } else {
                    if (hf < lf) break;
                    h[p] = h[l];
                    p = l;
                    break;
                }
            }
            h[p] = hole;
        }

        if (closed_gen[cur_id] == cur_gen) continue;
        RailPathNode40* const cur_node = &nodes[cur_id];
        if (popped_f != cur_node->f) continue;
        const uint8_t* const cur_prov  = cur_node->prov;
        if (!cur_prov) continue;
        if (cur_prov == target_prov) {
            if (out_path) g_ctx.state_path_recon_fn(cur_node, out_path, 1);
            if (on_success) on_success(ctx, cur_node->g);
            return 1u;
        }
        closed_gen[cur_id] = cur_gen;
        if (cur_node->depth >= depth_lim) continue;

        vis_gen[cur_id] = cur_gen;
        const uint8_t* const cur_def = *reinterpret_cast<const uint8_t* const*>(cur_prov + 0xB8);
        if (!cur_def) continue;
        const int32_t deg            = *reinterpret_cast<const int32_t*>(cur_def + 0x7C);
        const int32_t depth_next     = cur_node->depth + 1;

        for (int32_t e = 0; e < deg; ++e) {
            const uint8_t* const next_prov =
                static_cast<const uint8_t*>(g_ctx.get_prov_edge_target_fn(cur_prov, e));
            if (!next_prov) continue;
            const int32_t vid = *reinterpret_cast<const int32_t*>(next_prov + 0xA4);
            if (vid < 0 || vid >= max_prov_id) return fallback();
            if (vis_gen[vid] == cur_gen) continue;
            if (!edge_pred(cur_prov, next_prov, ctx)) continue;

            int64_t heur_scale = 100000LL;
            int64_t ecost      = 0LL;
            edge_cost(&ecost, cur_prov, next_prov, ctx, &heur_scale);
            if (ecost < 0LL) continue;

            RailPathNode40* const vn = &nodes[vid];
            const bool is_new   = (node_gen[vid] != cur_gen) || (vn->prov == nullptr);
            const int64_t old_g = is_new ? kInfCost : vn->g;
            const int64_t g_next = cur_node->g + ecost;
            if (g_next >= old_g) continue;

            int32_t dist = 0;
            if (is_new) {
                const uint8_t* const ndef = *reinterpret_cast<const uint8_t* const*>(next_prov + 0xB8);
                if (!ndef) continue;
                int32_t dx = tgt_x - *reinterpret_cast<const int32_t*>(ndef + 0xB8);
                int32_t dy = tgt_y - *reinterpret_cast<const int32_t*>(ndef + 0xBC);
                if (map_w > 0) {
                    if (dx < neg_half_w) dx += map_w;
                    if (dx > half_w)     dx -= map_w;
                }
                const uint32_t ud2 = static_cast<uint32_t>(dx) * static_cast<uint32_t>(dx) +
                                     static_cast<uint32_t>(dy) * static_cast<uint32_t>(dy);
                const int32_t d2   = static_cast<int32_t>(ud2);
                dist = (d2 <= 1) ? d2 : static_cast<int32_t>(algo::ExactISqrt32(ud2));
                node_dist[vid] = dist;
            } else {
                dist = node_dist[vid];
            }
            const int64_t h_val = FixedDiv100k(static_cast<int64_t>(dist) * 100000LL * heur_scale);

            node_gen[vid] = cur_gen;
            vn->parent    = cur_node;
            vn->g         = g_next;
            vn->prov      = next_prov;
            vn->f         = g_next + h_val;
            vn->depth     = depth_next;

            if (heap_sz >= tls.heap_cap && !tls.GrowHeap(heap_sz + 1)) {
                return fallback();
            }
            RailHeapEntry16* const hp = tls.heap;
            int32_t cur = heap_sz++;
            hp[cur].f  = vn->f;
            hp[cur].id = vid;
            while (cur > 0) {
                const int32_t par = (cur - 1) >> 1;
                if (hp[par].f < hp[cur].f) break;
                const RailHeapEntry16 tmp = hp[cur];
                hp[cur] = hp[par];
                hp[par] = tmp;
                cur = par;
            }
        }
    }
    return 0u;
}

void __fastcall DetourSupplyLambda6(void* task_wrap) {
    auto* const ctx = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step = (stride > 0) ? stride : 1;
    if (total >= 256) {
        int32_t want = total >> 6;
        if (want > 64) want = 64;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    const int32_t* const idx_arr = *reinterpret_cast<const int32_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x28));
    const uint8_t* const sup_obj = *reinterpret_cast<const uint8_t* const*>(ctx + 0x30);
    uint8_t* const* const nodes  = *reinterpret_cast<uint8_t* const* const*>(sup_obj + 0x108);
    uint8_t* const out_flags     = *reinterpret_cast<uint8_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x38));
    const bool inline_ok         = g_sup_l6_inline_ok;
    uint64_t batches = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        for (int32_t i = idx; i < end; ++i) {
            if (i + 4 < end) {
                const int32_t pf_id = idx_arr[i + 4];
                _mm_prefetch(reinterpret_cast<const char*>(nodes[pf_id]), _MM_HINT_T0);
            }
            const int32_t prov_id = idx_arr[i];
            uint8_t* const node = nodes[prov_id];
            uint8_t flag_val = 0u;
            if (inline_ok && node) {
                const uint8_t* const prov = *reinterpret_cast<const uint8_t* const*>(node + 0x78u);
                if (*reinterpret_cast<const int32_t*>(prov + 0x484u) > 0) {
                    flag_val = 0u;
                } else if (*reinterpret_cast<const int32_t*>(node + 0xB8u) <= 0) {
                    flag_val = 1u;
                } else {
                    flag_val = static_cast<uint8_t>(g_fn_sup_lambda6_callee(node) ^ 1u);
                }
            } else {
                flag_val = static_cast<uint8_t>(g_fn_sup_lambda6_callee(node) ^ 1u);
            }
            out_flags[prov_id] = flag_val;
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_sup_l6_batches.fetch_add(batches, std::memory_order_relaxed);
}

void __fastcall DetourSupplyLambda4(void* task_wrap) {
    auto* const ctx = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step = (stride > 0) ? stride : 1;
    if (total >= 256) {
        int32_t want = total >> 7;
        if (want > 16) want = 16;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    const int32_t* const idx_arr = *reinterpret_cast<const int32_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x28));
    const uint8_t* const sup_obj = *reinterpret_cast<const uint8_t* const*>(ctx + 0x30);
    uint8_t* const* const nodes  = *reinterpret_cast<uint8_t* const* const*>(sup_obj + 0x108);
    uint8_t* const data_arr      = *reinterpret_cast<uint8_t* const*>(sup_obj + 0x120);
    uint64_t batches = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        for (int32_t i = idx; i < end; ++i) {
            if (i + 1 < end) {
                const int64_t pf_id = idx_arr[i + 1];
                _mm_prefetch(reinterpret_cast<const char*>(data_arr + static_cast<size_t>(pf_id) * 0x320u), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(nodes[pf_id]), _MM_HINT_T0);
            }
            const int64_t prov_id = idx_arr[i];
            g_fn_sup_lambda4_callee(data_arr + static_cast<size_t>(prov_id) * 0x320u, sup_obj, nodes[prov_id]);
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_sup_l4_batches.fetch_add(batches, std::memory_order_relaxed);
}

void __fastcall DetourSupplyLambdaResetNodes(void* task_wrap) {
    auto* const ctx = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step = (stride > 0) ? stride : 1;
    if (total >= 256) {
        int32_t want = total >> 7;
        if (want > 16) want = 16;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    uint8_t* const data_arr = *reinterpret_cast<uint8_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x28));
    uint64_t batches = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        for (int32_t i = idx; i < end; ++i) {
            if (i + 1 < end) {
                _mm_prefetch(reinterpret_cast<const char*>(data_arr + static_cast<size_t>(i + 1) * 0x320u), _MM_HINT_T0);
            }
            g_fn_sup_lambda_rst_callee(data_arr + static_cast<size_t>(i) * 0x320u);
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_sup_lrst_batches.fetch_add(batches, std::memory_order_relaxed);
}

void __fastcall DetourClearScopeTreeNode(uint8_t* self, uint8_t hard_delete) {
    if (hard_delete != 0u) {
        g_orig_clear_scope_tree(self, hard_delete);
        return;
    }
    const int32_t cnt = *reinterpret_cast<const int32_t*>(self + 0x24u);
    if (cnt <= 0) {
        static thread_local uint32_t tl_noop = 0u;
        if ((++tl_noop & 4095u) == 0u) {
            g_scope_tree_noop.fetch_add(4096u, std::memory_order_relaxed);
        }
        return;
    }

    uint8_t* const* const children = *reinterpret_cast<uint8_t* const* const*>(self + 0x18u);
    for (int32_t i = 0; i < cnt; ++i) {
        uint8_t* const child = children[i];
        if (*reinterpret_cast<const int32_t*>(child + 0x34u) > 0) {
            DetourClearScopeTreeNode(child + 0x10u, 0u);
        } else {
            static thread_local uint32_t tl_leaf = 0u;
            if ((++tl_leaf & 4095u) == 0u) {
                g_scope_tree_noop.fetch_add(4096u, std::memory_order_relaxed);
            }
        }
        *reinterpret_cast<int32_t*>(child + 0x1Cu) = 0;
    }

    uint8_t** const pool_data = *reinterpret_cast<uint8_t***>(self + 0x30u);
    const int32_t pool_cap    = *reinterpret_cast<const int32_t*>(self + 0x38u);
    const int32_t pool_sz     = *reinterpret_cast<const int32_t*>(self + 0x3Cu);
    if (pool_data != nullptr && pool_sz >= 0 && pool_cap >= pool_sz && (pool_cap - pool_sz) >= cnt) {
        std::memcpy(pool_data + static_cast<size_t>(pool_sz),
                    children,
                    static_cast<size_t>(cnt) * sizeof(void*));
        *reinterpret_cast<int32_t*>(self + 0x3Cu) = pool_sz + cnt;
    } else {
        g_fn_clear_scope_tree_append(self + 0x30u, pool_sz, children, cnt);
    }
    *reinterpret_cast<int32_t*>(self + 0x24u) = 0;
}

uint8_t* __fastcall DetourFindTargetEntryByCountryTag(uint8_t* self, const uint32_t* query) {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x4B4u);
    if (count <= 0) return nullptr;

    const uint32_t q_tag = query[0];
    const uint32_t q_idx = query[1];
    const uint8_t* const gs = (g_ctx.gamestate_slot && g_ctx.off_gs_tag_to_idx) ? *g_ctx.gamestate_slot : nullptr;
    const uint32_t* const tag_to_idx = gs ? *reinterpret_cast<const uint32_t* const*>(gs + g_ctx.off_gs_tag_to_idx) : nullptr;
    const int32_t t2i_cnt = gs ? *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_tag_to_idx + 0x0Cu) : 0;
    alignas(8) uint8_t scope_buf[0xC0];
    uint32_t fast_hits = 0u;

    for (int32_t i = 0; i < count; ++i) {
        uint8_t* const arr   = *reinterpret_cast<uint8_t* const*>(self + 0x4A8u);
        uint8_t* const entry = arr + static_cast<size_t>(i) * 0x220u;
        if (i + 1 < count) {
            _mm_prefetch(reinterpret_cast<const char*>(entry + 0x220u + 0x198u), _MM_HINT_T0);
        }

        const int32_t tag_id  = *reinterpret_cast<const int32_t*>(entry + 0x198u);
        const void*   var_ptr = *reinterpret_cast<const void* const*>(entry + 0x1A0u);
        const bool    has_tag = (tag_id > 0) || (var_ptr != nullptr);
        uint64_t      tmp_buf = 0ULL;

        if (!has_tag && *reinterpret_cast<const uint8_t*>(entry + 0xD0u) != 0u) {
            void* const sc = g_fn_mct_scope_ctor(scope_buf);
            g_fn_mct_eval_dyn_tag(entry + 0xC8u, &tmp_buf, sc, 0u);
            g_fn_mct_scope_dtor(scope_buf);
        } else if (var_ptr == nullptr) {
            g_fn_mct_resolve_tag(entry + 0x198u, &tmp_buf, nullptr, 0u);
            ++fast_hits;
        } else {
            void* const sc = g_fn_mct_scope_ctor(scope_buf);
            g_fn_mct_resolve_tag(entry + 0x198u, &tmp_buf, sc, 0u);
            g_fn_mct_scope_dtor(scope_buf);
        }

        const uint32_t resolved_tag = static_cast<uint32_t>(tmp_buf);
        bool match = (q_tag == resolved_tag);
        if (!match && q_tag != 0u && resolved_tag != 0u) {
            const uint32_t resolved_idx =
                (tag_to_idx != nullptr && resolved_tag < static_cast<uint32_t>(t2i_cnt))
                    ? tag_to_idx[resolved_tag]
                    : g_fn_mct_tag_idx(reinterpret_cast<const uint32_t*>(&tmp_buf));
            match = (q_idx == resolved_idx);
        }
        if (match) {
            if (fast_hits) {
                static thread_local uint32_t tl_mct = 0u;
                tl_mct += fast_hits;
                if (tl_mct >= 4096u) {
                    g_mct_static_fast.fetch_add(tl_mct, std::memory_order_relaxed);
                    tl_mct = 0u;
                }
            }
            return *reinterpret_cast<uint8_t* const*>(self + 0x4A8u) + static_cast<size_t>(i) * 0x220u;
        }
    }

    if (fast_hits) {
        static thread_local uint32_t tl_mct = 0u;
        tl_mct += fast_hits;
        if (tl_mct >= 4096u) {
            g_mct_static_fast.fetch_add(tl_mct, std::memory_order_relaxed);
            tl_mct = 0u;
        }
    }
    return nullptr;
}

__forceinline bool AsciiCaseInsensitiveEqNulStop(const char* a, const char* b, size_t n) noexcept {
    auto fold_upper_swar = [](uint64_t w) noexcept -> uint64_t {
        const uint64_t lo = w & 0x7F7F7F7F7F7F7F7FULL;
        const uint64_t is_upper =
            (lo + 0x3F3F3F3F3F3F3F3FULL) &
            ~(lo + 0x2525252525252525ULL) &
            ~w &
            0x8080808080808080ULL;
        return w | (is_upper >> 2u);
    };
    size_t i = 0u;
    while (i + 8u <= n) {
        uint64_t w1 = 0ULL;
        uint64_t w2 = 0ULL;
        std::memcpy(&w1, a + i, 8u);
        std::memcpy(&w2, b + i, 8u);
        const bool has_nul = (((w1 - 0x0101010101010101ULL) & ~w1 & 0x8080808080808080ULL) != 0ULL);
        if (has_nul) {
            break;
        }
        const uint64_t diff = w1 ^ w2;
        if (diff != 0ULL) {
            if ((diff & ~0x2020202020202020ULL) != 0ULL) {
                return false;
            }
            if (fold_upper_swar(w1) != fold_upper_swar(w2)) {
                return false;
            }
        }
        i += 8u;
    }
    for (; i < n; ++i) {
        uint32_t c1 = static_cast<uint8_t>(a[i]);
        uint32_t c2 = static_cast<uint8_t>(b[i]);
        if (static_cast<uint32_t>(c1 - 0x41u) <= 0x19u) c1 += 0x20u;
        if (static_cast<uint32_t>(c2 - 0x41u) <= 0x19u) c2 += 0x20u;
        if (c1 != c2) return false;
        if (c1 == 0u) return true;
    }
    return true;
}

uint8_t** __fastcall DetourCaseInsensitiveRHLookup(
    const uint8_t* table, uint8_t** out_iter, const uint8_t* key_view) noexcept {
    if (g_crt_locale_changed_slot == nullptr || *g_crt_locale_changed_slot != 0) {
        return g_orig_ci_rh_lookup(table, out_iter, key_view);
    }
    const char* const key_ptr  = *reinterpret_cast<const char* const*>(key_view);
    const uint64_t key_len64   = *reinterpret_cast<const uint64_t*>(key_view + 8);
    if (key_ptr == nullptr || key_len64 > 0x7FFFFFFFULL) {
        return g_orig_ci_rh_lookup(table, out_iter, key_view);
    }

    uint32_t h = 0x811C9DC5u;
    const int32_t hash_len = static_cast<int32_t>(key_len64);
    const uint8_t* const p = reinterpret_cast<const uint8_t*>(key_ptr);
    int32_t i = 0;
    for (; i + 4 <= hash_len; i += 4) {
        uint32_t w = 0u;
        std::memcpy(&w, p + i, 4u);
        uint32_t c0 = w & 0xFFu;         if (static_cast<uint32_t>(c0 - 0x41u) <= 0x19u) c0 += 0x20u;
        h = (h ^ c0) * 0x01000193u;
        uint32_t c1 = (w >> 8) & 0xFFu;  if (static_cast<uint32_t>(c1 - 0x41u) <= 0x19u) c1 += 0x20u;
        h = (h ^ c1) * 0x01000193u;
        uint32_t c2 = (w >> 16) & 0xFFu; if (static_cast<uint32_t>(c2 - 0x41u) <= 0x19u) c2 += 0x20u;
        h = (h ^ c2) * 0x01000193u;
        uint32_t c3 = (w >> 24);         if (static_cast<uint32_t>(c3 - 0x41u) <= 0x19u) c3 += 0x20u;
        h = (h ^ c3) * 0x01000193u;
    }
    for (; i < hash_len; ++i) {
        uint32_t c = p[i];
        if (static_cast<uint32_t>(c - 0x41u) <= 0x19u) c += 0x20u;
        h = (h ^ c) * 0x01000193u;
    }

    uint8_t* const buckets = *reinterpret_cast<uint8_t* const*>(table + 0x08);
    if (!buckets) {
        return g_orig_ci_rh_lookup(table, out_iter, key_view);
    }
    const int32_t mask     = *reinterpret_cast<const int32_t*>(table + 0x14);
    const int64_t idx      = static_cast<int64_t>(mask) & static_cast<int64_t>(static_cast<int32_t>(h));
    uint8_t* b             = buckets + idx * 0x30;
    _mm_prefetch(reinterpret_cast<const char*>(b), _MM_HINT_T0);

    uint8_t psl = 1u;
    if (b[4] >= psl) {
        do {
            const uint64_t blen = *reinterpret_cast<const uint64_t*>(b + 0x18);
            if (blen == key_len64) {
                const uint64_t bcap = *reinterpret_cast<const uint64_t*>(b + 0x20);
                const char* const bptr = (bcap > 0xFu)
                    ? *reinterpret_cast<const char* const*>(b + 0x08)
                    : reinterpret_cast<const char*>(b + 0x08);
                if (bptr == nullptr) {
                    return g_orig_ci_rh_lookup(table, out_iter, key_view);
                }
                if (AsciiCaseInsensitiveEqNulStop(key_ptr, bptr, static_cast<size_t>(key_len64))) {
                    *out_iter = b;
                    return out_iter;
                }
            }
            b += 0x30;
            ++psl;
        } while (psl <= b[4]);
    }

    const uint32_t max_psl = static_cast<uint32_t>(table[0x18]);
    const int32_t end_idx  = static_cast<int32_t>(static_cast<uint32_t>(mask) + max_psl + 1u);
    *out_iter = buckets + static_cast<int64_t>(end_idx) * 0x30;
    return out_iter;
}

struct GradBorderTlsScratch {
    uint16_t*       cell_gen     = nullptr;
    size_t          cell_gen_cap = 0u;
    const uint8_t** cell_ptrs    = nullptr;
    size_t          cell_ptr_cap = 0u;
    uint16_t        gen_epoch    = 0u;

    ~GradBorderTlsScratch() noexcept {
        std::free(cell_gen);
        std::free(cell_ptrs);
    }

    bool Ensure(size_t need_cells, size_t need_ptrs) noexcept {
        if (cell_gen_cap < need_cells) {
            auto* const p = static_cast<uint16_t*>(std::calloc(need_cells, sizeof(uint16_t)));
            if (!p) return false;
            std::free(cell_gen);
            cell_gen     = p;
            cell_gen_cap = need_cells;
            gen_epoch    = 0u;
        }
        if (cell_ptr_cap < need_ptrs) {
            auto* const p = static_cast<const uint8_t**>(std::malloc(need_ptrs * sizeof(const uint8_t*)));
            if (!p) return false;
            std::free(cell_ptrs);
            cell_ptrs    = p;
            cell_ptr_cap = need_ptrs;
        }
        return true;
    }

    uint16_t NextGenBase() noexcept {
        if (gen_epoch >= 65534u) {
            std::memset(cell_gen, 0, cell_gen_cap * sizeof(uint16_t));
            gen_epoch = 0u;
        }
        gen_epoch = static_cast<uint16_t>(gen_epoch + 2u);
        return gen_epoch;
    }
};
thread_local GradBorderTlsScratch t_grad_border_tls;

void __fastcall DetourGradientBorderFill(const uint8_t* self, const int32_t* range) noexcept {
    const float param_28 = *reinterpret_cast<const float*>(self + 0x28);
    const float param_2c = *reinterpret_cast<const float*>(self + 0x2C);
    const float total    = param_2c + param_28;
    if (!(total > 0.0f)) {
        return;
    }

    const int32_t start_idx = range[0];
    const int32_t end_idx   = range[1];
    if (start_idx == end_idx) {
        return;
    }

    const uint8_t* const grid          = *reinterpret_cast<const uint8_t* const*>(self + 0x10);
    const uint8_t* const cells_arr_obj = *reinterpret_cast<const uint8_t* const*>(self + 0x18);
    const uint8_t* const tex           = *reinterpret_cast<const uint8_t* const*>(self + 0x20);
    if (!grid || !cells_arr_obj || !tex) {
        g_orig_grad_border_fill(self, range);
        return;
    }
    uint8_t* const tex_pixels = *reinterpret_cast<uint8_t* const*>(tex + 0x40);
    if (*reinterpret_cast<const uint64_t*>(tex + 0x78) != 0ULL || tex_pixels == nullptr) {
        g_orig_grad_border_fill(self, range);
        return;
    }

    const int32_t tile_w    = *reinterpret_cast<const int32_t*>(grid + 0x30);
    const int32_t tile_h    = *reinterpret_cast<const int32_t*>(grid + 0x34);
    const int32_t grid_cols = *reinterpret_cast<const int32_t*>(grid + 0x38);
    const int32_t grid_rows = *reinterpret_cast<const int32_t*>(grid + 0x3C);
    if (tile_w <= 0 || tile_w > 32767 || tile_h <= 0 || tile_h > 32767 ||
        grid_cols <= 0 || grid_rows <= 0) {
        g_orig_grad_border_fill(self, range);
        return;
    }
    const int64_t total_grid_cells = static_cast<int64_t>(grid_cols) * static_cast<int64_t>(grid_rows);
    if (total_grid_cells <= 0 || total_grid_cells > (1LL << 24)) {
        g_orig_grad_border_fill(self, range);
        return;
    }

    const float r_scaled = std::sqrt(total) * 3.0f;
    const int32_t rx32   = static_cast<int32_t>(r_scaled / static_cast<float>(tile_w) + 1.0f);
    const int32_t ry32   = static_cast<int32_t>(r_scaled / static_cast<float>(tile_h) + 1.0f);
    const int32_t rx     = static_cast<int16_t>(rx32);
    const int32_t ry     = static_cast<int16_t>(ry32);
    if (rx < 0 || ry < 0 || rx > 128 || ry > 128) {
        g_orig_grad_border_fill(self, range);
        return;
    }

    const int32_t max_nbrs    = (2 * rx + 1) * (2 * ry + 1);
    const float cell_diag_sq  = static_cast<float>(tile_w * tile_w) + static_cast<float>(tile_h * tile_h);
    const float param_30      = *reinterpret_cast<const float*>(self + 0x30);
    const int32_t tex_pitch   = *reinterpret_cast<const int32_t*>(tex + 0x34);
    const int32_t tex_height  = *reinterpret_cast<const int32_t*>(tex + 0x38);
    const int32_t param28_i32 = static_cast<int32_t>(param_28);

    const uint8_t* const cells_base = *reinterpret_cast<const uint8_t* const*>(cells_arr_obj);
    if (!cells_base) {
        g_orig_grad_border_fill(self, range);
        return;
    }

    const bool tw_pow2 = (tile_w & (tile_w - 1)) == 0;
    const bool th_pow2 = (tile_h & (tile_h - 1)) == 0;
    unsigned long tw_shift = 0u, th_shift = 0u;
    if (tw_pow2) _BitScanForward(&tw_shift, static_cast<unsigned long>(tile_w));
    if (th_pow2) _BitScanForward(&th_shift, static_cast<unsigned long>(tile_h));
    const int32_t tw_mask = tile_w - 1;

    auto div_w_nonneg = [&](int32_t v) noexcept -> int32_t {
        return (tw_pow2 && v >= 0) ? (v >> tw_shift) : (v / tile_w);
    };
    auto mod_w_nonneg = [&](int32_t v) noexcept -> int32_t {
        return (tw_pow2 && v >= 0) ? (v & tw_mask) : (v % tile_w);
    };
    auto div_h_nonneg = [&](int32_t v) noexcept -> int32_t {
        return (th_pow2 && v >= 0) ? (v >> th_shift) : (v / tile_h);
    };

    auto& tls = t_grad_border_tls;
    const size_t active_sz = static_cast<size_t>(total_grid_cells) + 2u;
    if (!tls.Ensure(active_sz, static_cast<size_t>(max_nbrs))) {
        g_orig_grad_border_fill(self, range);
        return;
    }
    const uint16_t gen_inactive     = tls.NextGenBase();
    const uint16_t gen_active       = static_cast<uint16_t>(gen_inactive + 1u);
    uint16_t* const cell_gen        = tls.cell_gen;
    const uint8_t** const cell_ptrs = tls.cell_ptrs;

    const uint8_t* const prov_ids_obj = *reinterpret_cast<const uint8_t* const*>(self + 0x00);
    const int32_t* const prov_ids     = *reinterpret_cast<const int32_t* const*>(prov_ids_obj);
    uint8_t* const map_sub            = *reinterpret_cast<uint8_t* const*>(self + 0x08) + 8;
    const auto get_prov_fn            = (*reinterpret_cast<FnGradGetProvVCall* const*>(map_sub))[0];

    int32_t ncells = 0;

    for (int32_t pi = start_idx; pi != end_idx; ++pi) {
        const uint8_t* const prov     = get_prov_fn(map_sub, prov_ids[pi]);
        const uint8_t* const prov_def = *reinterpret_cast<const uint8_t* const*>(prov + 0xB8);

        const int32_t min_x = *reinterpret_cast<const int32_t*>(prov_def + 0x88);
        const int32_t min_y = *reinterpret_cast<const int32_t*>(prov_def + 0x8C);
        const int32_t box_w = *reinterpret_cast<const int32_t*>(prov_def + 0x90);
        const int32_t box_h = *reinterpret_cast<const int32_t*>(prov_def + 0x94);

        const int32_t y0 = div_h_nonneg(min_y);
        const int32_t x0 = div_w_nonneg(min_x);
        const int32_t y1 = div_h_nonneg(min_y + box_h);
        const int32_t x1 = div_w_nonneg(min_x + box_w);

        const int32_t cy_lo = (y0 > 0) ? y0 : 0;
        const int32_t cy_hi = (y1 < grid_rows - 1) ? y1 : (grid_rows - 1);
        const int32_t cx_lo = (x0 > 0) ? x0 : 0;
        const int32_t cx_hi = (x1 < grid_cols - 1) ? x1 : (grid_cols - 1);

        for (int32_t gy = cy_lo; gy <= cy_hi; ++gy) {
            const int32_t ny_lo = (gy - ry > 0) ? (gy - ry) : 0;
            const int32_t ny_hi = (gy + ry < grid_rows - 1) ? (gy + ry) : (grid_rows - 1);
            uint16_t* const gen_row = cell_gen + static_cast<int64_t>(gy) * grid_cols;
            for (int32_t gx = cx_lo; gx <= cx_hi; ++gx) {
                if (gen_row[gx] >= gen_inactive) continue;
                const int32_t nx_lo = (gx - rx > 0) ? (gx - rx) : 0;
                const int32_t nx_hi = (gx + rx < grid_cols - 1) ? (gx + rx) : (grid_cols - 1);
                uint16_t tag = gen_inactive;
                for (int32_t ny = ny_lo; ny <= ny_hi && tag == gen_inactive; ++ny) {
                    const uint8_t* cell = cells_base + (static_cast<int64_t>(ny) * grid_cols + nx_lo) * 24;
                    for (int32_t nx = nx_lo; nx <= nx_hi; ++nx, cell += 24) {
                        if (*reinterpret_cast<const int32_t*>(cell + 0x0C) != 0) {
                            tag = gen_active;
                            break;
                        }
                    }
                }
                gen_row[gx] = tag;
            }
        }

        int32_t cached_gx = -1;
        int32_t cached_gy = -1;
        ncells = 0;

        const int32_t scan_cnt      = *reinterpret_cast<const int32_t*>(prov_def + 0x64);
        const uint8_t* const scans  = *reinterpret_cast<const uint8_t* const*>(prov_def + 0x58);
        if (scan_cnt <= 0) continue;

        for (int32_t si = 0; si < scan_cnt; ++si) {
            const uint8_t* const sc = scans + static_cast<int64_t>(si) * 6;
            const int16_t start_x16 = *reinterpret_cast<const int16_t*>(sc + 0);
            const int16_t y16       = *reinterpret_cast<const int16_t*>(sc + 2);
            const uint16_t slen     = *reinterpret_cast<const uint16_t*>(sc + 4);
            if (slen == 0u) continue;

            const int32_t py = static_cast<int32_t>(y16);
            const int32_t sx = static_cast<int32_t>(start_x16);
            const int32_t gy_row = div_h_nonneg(py);
            const int32_t gx0    = div_w_nonneg(sx);

            int32_t start_cell_idx = -1;
            if (gx0 >= 0 && gx0 < grid_cols && gy_row >= 0 && gy_row < grid_rows) {
                start_cell_idx = gy_row * grid_cols + gx0;
            }
            if (start_cell_idx < 0 || start_cell_idx >= total_grid_cells) {
                const int32_t rem_range[2] = { pi, end_idx };
                g_orig_grad_border_fill(self, rem_range);
                return;
            }

            int32_t rem_x = mod_w_nonneg(sx);
            uint16_t* active_ptr = cell_gen + start_cell_idx;
            uint8_t* const tex_row = tex_pixels + static_cast<int64_t>(tex_height - py - 1) * tex_pitch;

            const bool simple_x = (sx >= 0 && sx + static_cast<int32_t>(slen) <= 32767);
            int32_t cur_gx   = gx0;
            int32_t cur_modx = rem_x;

            for (uint32_t dx_i = 0u; dx_i < static_cast<uint32_t>(slen); ++dx_i) {
                const int16_t px16 = static_cast<int16_t>(start_x16 + static_cast<int16_t>(dx_i));
                const int32_t px   = static_cast<int32_t>(px16);

                if (rem_x > tile_w) {
                    rem_x -= tile_w;
                    ++active_ptr;
                }

                uint8_t out_alpha = 0u;
                if (*active_ptr == gen_active) {
                    const int32_t gx = simple_x ? cur_gx : div_w_nonneg(px);
                    const int32_t gy = gy_row;

                    if (gx != cached_gx || gy != cached_gy) {
                        cached_gx = gx;
                        cached_gy = gy;
                        ncells = 0;
                        const int32_t ny_lo = (gy - ry > 0) ? (gy - ry) : 0;
                        const int32_t ny_hi = (gy + ry < grid_rows - 1) ? (gy + ry) : (grid_rows - 1);
                        const int32_t nx_lo = (gx - rx > 0) ? (gx - rx) : 0;
                        const int32_t nx_hi = (gx + rx < grid_cols - 1) ? (gx + rx) : (grid_cols - 1);
                        for (int32_t ny = ny_lo; ny <= ny_hi; ++ny) {
                            const uint8_t* cell = cells_base + (static_cast<int64_t>(ny) * grid_cols + nx_lo) * 24;
                            for (int32_t nx = nx_lo; nx <= nx_hi; ++nx, cell += 24) {
                                if (*reinterpret_cast<const int32_t*>(cell + 0x0C) != 0) {
                                    cell_ptrs[ncells++] = cell;
                                }
                            }
                        }
                    }

                    if (ncells > 0) {
                        float best_d2 = 3.4028234663852886e+38f;
                        const __m128i vpx = _mm_set1_epi32(px);
                        const __m128i vpy = _mm_set1_epi32(py);
                        __m128 vbest   = _mm_set1_ps(best_d2);
                        __m128 vthresh = _mm_set1_ps(best_d2 + cell_diag_sq);

                        for (int32_t ci = 0; ci < ncells; ++ci) {
                            const uint8_t* const cell = cell_ptrs[ci];
                            const int16_t* const pts  = *reinterpret_cast<const int16_t* const*>(cell);
                            const int32_t cnt         = *reinterpret_cast<const int32_t*>(cell + 0x0C);
                            int32_t j = 0;
                            for (; j + 4 <= cnt; j += 4) {
                                const __m128i raw = _mm_loadu_si128(reinterpret_cast<const __m128i*>(pts + j * 2));
                                const __m128i vx  = _mm_srai_epi32(_mm_slli_epi32(raw, 16), 16);
                                const __m128i vy  = _mm_srai_epi32(raw, 16);
                                const __m128 fdx  = _mm_cvtepi32_ps(_mm_sub_epi32(vx, vpx));
                                const __m128 fdy  = _mm_cvtepi32_ps(_mm_sub_epi32(vy, vpy));
                                const __m128 d2   = _mm_add_ps(_mm_mul_ps(fdy, fdy), _mm_mul_ps(fdx, fdx));
                                const int lt = _mm_movemask_ps(_mm_cmplt_ps(d2, vbest));
                                const int gt = _mm_movemask_ps(_mm_cmpgt_ps(d2, vthresh));
                                if ((lt | gt) == 0) continue;
                                if (lt == 0) goto next_cell_h1;
                                float d2_arr[4];
                                _mm_storeu_ps(d2_arr, d2);
                                for (int k = 0; k < 4; ++k) {
                                    const float cur = d2_arr[k];
                                    if (cur < best_d2) {
                                        best_d2 = cur;
                                        if (best_d2 <= 0.5f) goto done_dist_h1;
                                    } else if (cur > best_d2 + cell_diag_sq) {
                                        goto next_cell_h1;
                                    }
                                }
                                vbest   = _mm_set1_ps(best_d2);
                                vthresh = _mm_set1_ps(best_d2 + cell_diag_sq);
                            }
                            for (; j < cnt; ++j) {
                                const float fdx = static_cast<float>(static_cast<int32_t>(pts[j * 2]) - px);
                                const float fdy = static_cast<float>(static_cast<int32_t>(pts[j * 2 + 1]) - py);
                                const float cur = fdy * fdy + fdx * fdx;
                                if (cur < best_d2) {
                                    best_d2 = cur;
                                    if (best_d2 <= 0.5f) goto done_dist_h1;
                                    vbest   = _mm_set1_ps(best_d2);
                                    vthresh = _mm_set1_ps(best_d2 + cell_diag_sq);
                                } else if (cur > best_d2 + cell_diag_sq) {
                                    break;
                                }
                            }
                        next_cell_h1:;
                            if (best_d2 <= 0.5f) break;
                        }
                    done_dist_h1:;

                        const float dist = std::sqrt(best_d2);
                        int32_t alpha = 0;
                        if (param_28 >= dist) {
                            const uint32_t d_u8 = static_cast<uint8_t>(static_cast<int32_t>(dist));
                            alpha = 255 - static_cast<int32_t>(d_u8);
                        } else {
                            const float scaled = (dist - param_28) * param_30 * 255.0f;
                            alpha = 255 - static_cast<int32_t>(scaled) - param28_i32;
                        }
                        alpha -= 8;
                        if (alpha < 0) alpha = 0;
                        else if (alpha > 255) alpha = 255;
                        out_alpha = static_cast<uint8_t>(alpha);
                    }
                }

                tex_row[px] = out_alpha;
                ++rem_x;
                if (simple_x) {
                    if (++cur_modx == tile_w) {
                        cur_modx = 0;
                        ++cur_gx;
                    }
                }
            }
        }
    }
}

size_t EmitSupplyDistIdivStubBytes(
    uint8_t* buf, size_t cap, uintptr_t stub_addr,
    uintptr_t nonlast_target, uintptr_t last_target) noexcept {
    if (!buf || cap < 112u) return 0u;
    size_t pos = 0u;
    auto emit = [&](const uint8_t* src, size_t n) noexcept {
        std::memcpy(buf + pos, src, n);
        pos += n;
    };
    auto emit_rel32_jmp = [&](uintptr_t target) noexcept -> bool {
        const int64_t rel = static_cast<int64_t>(target) - static_cast<int64_t>(stub_addr + pos + 5u);
        if (rel < -0x7FFF0000LL || rel > 0x7FFF0000LL) return false;
        buf[pos] = 0xE9u;
        const int32_t r32 = static_cast<int32_t>(rel);
        std::memcpy(buf + pos + 1u, &r32, 4u);
        pos += 5u;
        return true;
    };
    auto patch_rel8 = [&](size_t disp_pos, size_t target_pos) noexcept -> bool {
        const int64_t rel = static_cast<int64_t>(target_pos) - static_cast<int64_t>(disp_pos + 1u);
        if (rel < -128 || rel > 127) return false;
        buf[disp_pos] = static_cast<uint8_t>(static_cast<int8_t>(rel));
        return true;
    };

    static constexpr uint8_t kChkLast[] = {
        0x49, 0x8D, 0x43, 0x18,
        0x48, 0x3B, 0x44, 0x24, 0x68,
        0x75, 0x00
    };
    emit(kChkLast, sizeof(kChkLast));
    const size_t disp_not_last = pos - 1u;

    static constexpr uint8_t kSetR15[] = { 0x4C, 0x8B, 0xFF };
    emit(kSetR15, sizeof(kSetR15));
    if (!emit_rel32_jmp(last_target)) return 0u;

    const size_t lbl_not_last = pos;
    static constexpr uint8_t kSentinel[] = {
        0x49, 0x8B, 0x4B, 0x08,
        0x48, 0xB8, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
        0x48, 0x03, 0xC1,
        0x48, 0x83, 0xF8, 0xFC,
        0x77, 0x00
    };
    emit(kSentinel, sizeof(kSentinel));
    const size_t disp_is_sentinel = pos - 1u;

    static constexpr uint8_t kZeroChk[] = {
        0x48, 0x85, 0xC9,
        0x74, 0x00
    };
    emit(kZeroChk, sizeof(kZeroChk));
    const size_t disp_zero_done = pos - 1u;

    static constexpr uint8_t kMulAnd32Chk[] = {
        0x48, 0x69, 0xC1, 0xA0, 0x86, 0x01, 0x00,
        0x4C, 0x8B, 0xC0,
        0x4D, 0x09, 0xF0,
        0x49, 0xC1, 0xE8, 0x20,
        0x75, 0x00
    };
    emit(kMulAnd32Chk, sizeof(kMulAnd32Chk));
    const size_t disp_chk_pow2 = pos - 1u;

    static constexpr uint8_t kDiv32[] = {
        0x31, 0xD2,
        0x41, 0xF7, 0xF6,
        0x89, 0xC1,
        0xEB, 0x00
    };
    emit(kDiv32, sizeof(kDiv32));
    const size_t disp_div32_done = pos - 1u;

    const size_t lbl_chk_pow2 = pos;
    static constexpr uint8_t kPow2[] = {
        0x48, 0x85, 0xC0,
        0x78, 0x00,
        0x4D, 0x8D, 0x46, 0xFF,
        0x4D, 0x85, 0xC6,
        0x75, 0x00,
        0x49, 0x0F, 0xBC, 0xCE,
        0x48, 0xD3, 0xE8,
        0x48, 0x8B, 0xC8,
        0xEB, 0x00
    };
    const size_t disp_neg_slow   = pos + 4u;
    const size_t disp_npow2_slow = pos + 13u;
    emit(kPow2, sizeof(kPow2));
    const size_t disp_pow2_done = pos - 1u;

    const size_t lbl_slow_idiv = pos;
    static constexpr uint8_t kSlowIdiv[] = {
        0x48, 0x99,
        0x49, 0xF7, 0xFE,
        0x48, 0x8B, 0xC8,
        0xEB, 0x00
    };
    emit(kSlowIdiv, sizeof(kSlowIdiv));
    const size_t disp_slow_done = pos - 1u;

    const size_t lbl_is_sentinel = pos;
    static constexpr uint8_t kMovSent[] = { 0xB9, 0xFF, 0xFF, 0xFF, 0xFF };
    emit(kMovSent, sizeof(kMovSent));

    const size_t lbl_done_nonlast = pos;
    if (!emit_rel32_jmp(nonlast_target)) return 0u;

    if (!patch_rel8(disp_not_last, lbl_not_last) ||
        !patch_rel8(disp_is_sentinel, lbl_is_sentinel) ||
        !patch_rel8(disp_zero_done, lbl_done_nonlast) ||
        !patch_rel8(disp_chk_pow2, lbl_chk_pow2) ||
        !patch_rel8(disp_div32_done, lbl_done_nonlast) ||
        !patch_rel8(disp_neg_slow, lbl_slow_idiv) ||
        !patch_rel8(disp_npow2_slow, lbl_slow_idiv) ||
        !patch_rel8(disp_pow2_done, lbl_done_nonlast) ||
        !patch_rel8(disp_slow_done, lbl_done_nonlast)) {
        return 0u;
    }
    return pos;
}

bool InstallSupplyDistIdivStub(
    uintptr_t host_base, uint32_t rva_loop, uint32_t rva_nonlast, uint32_t rva_last) noexcept {
    if (!rva_loop || !rva_nonlast || !rva_last) return false;
    const uintptr_t site    = host_base + rva_loop;
    const uintptr_t nonlast = host_base + rva_nonlast;
    const uintptr_t last    = host_base + rva_last;
    static constexpr uint8_t kExp14[14] = {
        0x49, 0x8B, 0x4B, 0x08,
        0x48, 0xB8, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F
    };

    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 128u, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }
    const size_t nbytes = EmitSupplyDistIdivStubBytes(
        stub, 128u, reinterpret_cast<uintptr_t>(stub), nonlast, last);
    if (nbytes == 0u) {
        eng::patch::SealNearPool();
        return false;
    }
    const bool ok = eng::patch::InstallRawNear5Jump("HOI4_SupDistIdivLoop", site, kExp14, sizeof(kExp14), stub);
    if (!ok) eng::patch::SealNearPool();
    return ok;
}

struct SupSortItem24 {
    uint32_t f0;
    uint32_t f4;
    uint64_t f8;
    int32_t  tag;
    uint32_t f14;
};
static_assert(sizeof(SupSortItem24) == 24u, "SupSortItem24 must be 24B");

struct SupSortItem16 {
    uint16_t w0;
    uint16_t w2;
    uint32_t f4;
    int64_t  val8;
};
static_assert(sizeof(SupSortItem16) == 16u, "SupSortItem16 must be 16B");

struct SupSortTlsScratch {
    SupSortItem24* tmp24     = nullptr;
    int32_t*       idx24     = nullptr;
    int32_t*       idx24_tmp = nullptr;
    size_t         cap24     = 0u;
    SupSortItem16* tmp16     = nullptr;
    size_t         cap16     = 0u;

    ~SupSortTlsScratch() noexcept {
        std::free(tmp24);
        std::free(idx24);
        std::free(idx24_tmp);
        std::free(tmp16);
    }

    bool Ensure24(size_t nu) noexcept {
        if (cap24 >= nu) return true;
        auto* t = static_cast<SupSortItem24*>(std::malloc(nu * sizeof(SupSortItem24)));
        auto* i = static_cast<int32_t*>(std::malloc(nu * sizeof(int32_t)));
        auto* it = static_cast<int32_t*>(std::malloc(nu * sizeof(int32_t)));
        if (!t || !i || !it) {
            std::free(t);
            std::free(i);
            std::free(it);
            return false;
        }
        std::free(tmp24);
        std::free(idx24);
        std::free(idx24_tmp);
        tmp24     = t;
        idx24     = i;
        idx24_tmp = it;
        cap24     = nu;
        return true;
    }

    bool Ensure16(size_t nu) noexcept {
        if (cap16 >= nu) return true;
        auto* t = static_cast<SupSortItem16*>(std::malloc(nu * sizeof(SupSortItem16)));
        if (!t) return false;
        std::free(tmp16);
        tmp16 = t;
        cap16 = nu;
        return true;
    }
};
thread_local SupSortTlsScratch t_sup_sort_tls;

__forceinline bool LessSupItem24(
    const SupSortItem24& a, int32_t ai, const SupSortItem24& b, int32_t bi) noexcept {
    if (ai != bi) return ai < bi;
    if (a.f0 != b.f0) return a.f0 < b.f0;
    return a.f4 < b.f4;
}

__forceinline bool LessSupItem16(const SupSortItem16& a, const SupSortItem16& b) noexcept {
    const uint32_t ka = (static_cast<uint32_t>(a.w0) << 16) | a.w2;
    const uint32_t kb = (static_cast<uint32_t>(b.w0) << 16) | b.w2;
    if (ka != kb) return ka < kb;
    return a.val8 < b.val8;
}

void StableSortSupItems24(SupSortItem24* arr, int32_t n, const int32_t* tag_to_idx) noexcept {
    if (n <= 1) return;
    if (n <= 32) {
        int32_t idx[32];
        idx[0] = (arr[0].tag == 0) ? 0 : tag_to_idx[arr[0].tag];
        bool sorted = true;
        for (int32_t i = 1; i < n; ++i) {
            idx[i] = (arr[i].tag == 0) ? 0 : tag_to_idx[arr[i].tag];
            if (LessSupItem24(arr[i], idx[i], arr[i - 1], idx[i - 1])) {
                sorted = false;
            }
        }
        if (sorted) return;
        for (int32_t i = 1; i < n; ++i) {
            const SupSortItem24 v = arr[i];
            const int32_t vi      = idx[i];
            int32_t j = i;
            while (j > 0 && LessSupItem24(v, vi, arr[j - 1], idx[j - 1])) {
                arr[j] = arr[j - 1];
                idx[j] = idx[j - 1];
                --j;
            }
            arr[j] = v;
            idx[j] = vi;
        }
        return;
    }

    auto& tls = t_sup_sort_tls;
    const size_t nu = static_cast<size_t>(n);
    if (!tls.Ensure24(nu)) {
        // Zero-alloc stable fallback under OOM (D1-BUG-05)
        for (int32_t i = 1; i < n; ++i) {
            const SupSortItem24 v = arr[i];
            const int32_t vi      = (v.tag == 0) ? 0 : tag_to_idx[v.tag];
            int32_t j = i;
            while (j > 0) {
                const int32_t pj = (arr[j - 1].tag == 0) ? 0 : tag_to_idx[arr[j - 1].tag];
                if (!LessSupItem24(v, vi, arr[j - 1], pj)) break;
                arr[j] = arr[j - 1];
                --j;
            }
            arr[j] = v;
        }
        return;
    }
    int32_t* idx = tls.idx24;
    idx[0] = (arr[0].tag == 0) ? 0 : tag_to_idx[arr[0].tag];
    bool sorted = true;
    for (int32_t i = 1; i < n; ++i) {
        idx[i] = (arr[i].tag == 0) ? 0 : tag_to_idx[arr[i].tag];
        if (LessSupItem24(arr[i], idx[i], arr[i - 1], idx[i - 1])) {
            sorted = false;
        }
    }
    if (sorted) return;

    constexpr int32_t kRun = 16;
    for (int32_t base = 0; base < n; base += kRun) {
        const int32_t hi = (base + kRun < n) ? (base + kRun) : n;
        for (int32_t i = base + 1; i < hi; ++i) {
            const SupSortItem24 v = arr[i];
            const int32_t vi      = idx[i];
            int32_t j = i;
            while (j > base && LessSupItem24(v, vi, arr[j - 1], idx[j - 1])) {
                arr[j] = arr[j - 1];
                idx[j] = idx[j - 1];
                --j;
            }
            arr[j] = v;
            idx[j] = vi;
        }
    }

    SupSortItem24* src_v = arr;
    SupSortItem24* dst_v = tls.tmp24;
    int32_t*       src_i = idx;
    int32_t*       dst_i = tls.idx24_tmp;

    for (int32_t width = kRun; width < n; width <<= 1) {
        for (int32_t lo = 0; lo < n; lo += (width << 1)) {
            const int32_t mid = (lo + width < n) ? (lo + width) : n;
            const int32_t hi  = (lo + (width << 1) < n) ? (lo + (width << 1)) : n;
            int32_t l = lo, r = mid, o = lo;
            if (mid < hi && !LessSupItem24(src_v[mid], src_i[mid], src_v[mid - 1], src_i[mid - 1])) {
                std::memcpy(dst_v + lo, src_v + lo, static_cast<size_t>(hi - lo) * sizeof(SupSortItem24));
                std::memcpy(dst_i + lo, src_i + lo, static_cast<size_t>(hi - lo) * sizeof(int32_t));
                continue;
            }
            while (l < mid && r < hi) {
                if (LessSupItem24(src_v[r], src_i[r], src_v[l], src_i[l])) {
                    dst_v[o] = src_v[r];
                    dst_i[o] = src_i[r];
                    ++r;
                } else {
                    dst_v[o] = src_v[l];
                    dst_i[o] = src_i[l];
                    ++l;
                }
                ++o;
            }
            if (l < mid) {
                std::memcpy(dst_v + o, src_v + l, static_cast<size_t>(mid - l) * sizeof(SupSortItem24));
                std::memcpy(dst_i + o, src_i + l, static_cast<size_t>(mid - l) * sizeof(int32_t));
            } else if (r < hi) {
                std::memcpy(dst_v + o, src_v + r, static_cast<size_t>(hi - r) * sizeof(SupSortItem24));
                std::memcpy(dst_i + o, src_i + r, static_cast<size_t>(hi - r) * sizeof(int32_t));
            }
        }
        std::swap(src_v, dst_v);
        std::swap(src_i, dst_i);
    }

    if (src_v != arr) {
        std::memcpy(arr, src_v, nu * sizeof(SupSortItem24));
    }
}

void StableSortSupItems16(SupSortItem16* arr, int32_t n) noexcept {
    if (n <= 1) return;
    bool sorted = true;
    for (int32_t i = 1; i < n; ++i) {
        if (LessSupItem16(arr[i], arr[i - 1])) {
            sorted = false;
            break;
        }
    }
    if (sorted) return;

    if (n <= 32) {
        for (int32_t i = 1; i < n; ++i) {
            const SupSortItem16 v = arr[i];
            int32_t j = i;
            while (j > 0 && LessSupItem16(v, arr[j - 1])) {
                arr[j] = arr[j - 1];
                --j;
            }
            arr[j] = v;
        }
        return;
    }

    auto& tls = t_sup_sort_tls;
    const size_t nu = static_cast<size_t>(n);
    if (!tls.Ensure16(nu)) {
        for (int32_t i = 1; i < n; ++i) {
            const SupSortItem16 v = arr[i];
            int32_t j = i;
            while (j > 0 && LessSupItem16(v, arr[j - 1])) {
                arr[j] = arr[j - 1];
                --j;
            }
            arr[j] = v;
        }
        return;
    }

    constexpr int32_t kRun = 16;
    for (int32_t base = 0; base < n; base += kRun) {
        const int32_t hi = (base + kRun < n) ? (base + kRun) : n;
        for (int32_t i = base + 1; i < hi; ++i) {
            const SupSortItem16 v = arr[i];
            int32_t j = i;
            while (j > base && LessSupItem16(v, arr[j - 1])) {
                arr[j] = arr[j - 1];
                --j;
            }
            arr[j] = v;
        }
    }

    SupSortItem16* src = arr;
    SupSortItem16* dst = tls.tmp16;
    for (int32_t width = kRun; width < n; width <<= 1) {
        for (int32_t lo = 0; lo < n; lo += (width << 1)) {
            const int32_t mid = (lo + width < n) ? (lo + width) : n;
            const int32_t hi  = (lo + (width << 1) < n) ? (lo + (width << 1)) : n;
            int32_t l = lo, r = mid, o = lo;
            if (mid < hi && !LessSupItem16(src[mid], src[mid - 1])) {
                std::memcpy(dst + lo, src + lo, static_cast<size_t>(hi - lo) * sizeof(SupSortItem16));
                continue;
            }
            while (l < mid && r < hi) {
                if (LessSupItem16(src[r], src[l])) {
                    dst[o++] = src[r++];
                } else {
                    dst[o++] = src[l++];
                }
            }
            if (l < mid) {
                std::memcpy(dst + o, src + l, static_cast<size_t>(mid - l) * sizeof(SupSortItem16));
            } else if (r < hi) {
                std::memcpy(dst + o, src + r, static_cast<size_t>(hi - r) * sizeof(SupSortItem16));
            }
        }
        std::swap(src, dst);
    }

    if (src != arr) {
        std::memcpy(arr, src, nu * sizeof(SupSortItem16));
    }
}

void __fastcall DetourSupplyNodeStableSort(
    const uint8_t* const* const* ctx_ptr, const int32_t* range) noexcept {
    int32_t cur       = range[0];
    const int32_t end = range[1];
    if (cur == end) return;

    if (!g_ctx.gamestate_slot || !g_ctx.off_gs_tag_to_idx) {
        g_orig_sup_node_stable_sort(ctx_ptr, range);
        return;
    }
    const uint8_t* const gs = *g_ctx.gamestate_slot;
    if (!gs) {
        g_orig_sup_node_stable_sort(ctx_ptr, range);
        return;
    }
    const int32_t* const tag_to_idx = *reinterpret_cast<const int32_t* const*>(gs + g_ctx.off_gs_tag_to_idx);
    if (!tag_to_idx) {
        g_orig_sup_node_stable_sort(ctx_ptr, range);
        return;
    }

    const uint8_t* const owner_obj = **ctx_ptr;
    uint8_t* const node_arr        = *reinterpret_cast<uint8_t* const*>(owner_obj + 0x138);

    for (; cur != end; ++cur) {
        uint8_t* const elem = node_arr + static_cast<int64_t>(cur) * 0xD8;

        const int32_t cnt24 = *reinterpret_cast<const int32_t*>(elem + 0x24);
        if (cnt24 > 1) {
            auto* const arr24 = *reinterpret_cast<SupSortItem24* const*>(elem + 0x18);
            StableSortSupItems24(arr24, cnt24, tag_to_idx);
        }

        const int32_t cnt16 = *reinterpret_cast<const int32_t*>(elem + 0x3C);
        if (cnt16 > 1) {
            auto* const arr16 = *reinterpret_cast<SupSortItem16* const*>(elem + 0x30);
            StableSortSupItems16(arr16, cnt16);
        }
    }
}

void __fastcall DetourArmyMemberLambda(void* task_wrap) {
    auto* const ctx      = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step         = (stride > 0) ? stride : 1;
    if (total >= 64) {
        int32_t want = total >> 6;
        const int32_t cap = (total >= 512) ? 16 : 8;
        if (want > cap) want = cap;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    const auto fn          = *reinterpret_cast<const FnVoidThis*>(ctx + 0x30);
    const int64_t this_adj = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(ctx + 0x38));
    uint64_t batches       = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        for (int32_t i = idx; i < end; ++i) {
            uint8_t* const* const arr = *reinterpret_cast<uint8_t* const* const*>(
                *reinterpret_cast<const uint8_t* const*>(ctx + 0x28));
            if (i + 2 < end) {
                _mm_prefetch(reinterpret_cast<const char*>(arr[i + 2] + this_adj), _MM_HINT_T0);
            }
            fn(arr[i] + this_adj);
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_lxd_army_batches.fetch_add(batches, std::memory_order_relaxed);
}

void __fastcall DetourStratAirLambda(void* task_wrap) {
    auto* const ctx      = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step         = (stride > 0) ? stride : 1;
    if (total >= 64) {
        int32_t want = total >> 5;
        if (want > 8) want = 8;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    void* const cap_ptr = ctx + 0x28;
    uint64_t batches    = 0u;

    do {
        ++batches;
        const int32_t end   = (idx + step < total) ? (idx + step) : total;
        const int32_t rng[2] = { idx, end };
        g_fn_strat_air_callee(cap_ptr, rng);
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_lxd_air_batches.fetch_add(batches, std::memory_order_relaxed);
}

struct LandNode24 {
    uint16_t prov_id;
    uint16_t parent_id;
    uint32_t pad;
    int64_t  f;
    int64_t  g;
};
static_assert(sizeof(LandNode24) == 24u, "LandNode24 must match vanilla 24B layout");

struct LandHeapItem16 {
    int64_t  f;
    uint32_t prov_id;
    uint32_t pad;
};
static_assert(sizeof(LandHeapItem16) == 16u, "LandHeapItem16 must be 16B");

struct LandAStarTlsState {
    uint32_t*       closed_gen = nullptr;
    uint32_t*       node_gen   = nullptr;
    LandNode24*     nodes      = nullptr;
    size_t          node_cap   = 0u;
    LandHeapItem16* heap       = nullptr;
    int32_t         heap_sz    = 0;
    int32_t         heap_cap   = 0;
    uint32_t        gen        = 0u;
    bool            in_use     = false;

    ~LandAStarTlsState() noexcept {
        std::free(closed_gen);
        std::free(node_gen);
        std::free(nodes);
        std::free(heap);
    }

    __declspec(noinline) bool EnsureCapacity(size_t n) noexcept {
        if (node_cap < n) {
            auto* cg = static_cast<uint32_t*>(std::calloc(n, sizeof(uint32_t)));
            auto* ng = static_cast<uint32_t*>(std::calloc(n, sizeof(uint32_t)));
            auto* nd = static_cast<LandNode24*>(std::malloc(n * sizeof(LandNode24)));
            if (!cg || !ng || !nd) {
                std::free(cg);
                std::free(ng);
                std::free(nd);
                return false;
            }
            std::free(closed_gen);
            std::free(node_gen);
            std::free(nodes);
            closed_gen = cg;
            node_gen   = ng;
            nodes      = nd;
            node_cap   = n;
            gen        = 0u;
        }
        if (heap_cap < 1024) {
            if (!GrowHeap(1024)) return false;
        }
        return true;
    }

    __declspec(noinline) bool GrowHeap(int32_t need) noexcept {
        int32_t nc = (heap_cap > 0) ? (heap_cap << 1) : 1024;
        while (nc < need) {
            if (nc > (1 << 22)) return false;
            nc <<= 1;
        }
        auto* nh = static_cast<LandHeapItem16*>(
            std::realloc(heap, static_cast<size_t>(nc) * sizeof(LandHeapItem16)));
        if (!nh) return false;
        heap     = nh;
        heap_cap = nc;
        return true;
    }

    uint32_t NextGen() noexcept {
        ++gen;
        if (gen == 0u) {
            std::memset(closed_gen, 0, node_cap * sizeof(uint32_t));
            std::memset(node_gen, 0, node_cap * sizeof(uint32_t));
            gen = 1u;
        }
        return gen;
    }
};
thread_local LandAStarTlsState t_land_astar_tls;

struct LandMode5Arr {
    void**  data;
    int32_t cap;
    int32_t size;
    void*   alloc;
};

__forceinline bool LandHeapPush(LandAStarTlsState& tls, int64_t f, uint32_t pid) noexcept {
    if (tls.heap_sz >= tls.heap_cap && !tls.GrowHeap(tls.heap_sz + 1)) {
        return false;
    }
    int32_t idx = tls.heap_sz++;
    LandHeapItem16* const d = tls.heap;
    d[idx] = LandHeapItem16{ f, pid, 0u };
    while (idx > 0) {
        const int32_t par = (idx - 1) >> 1;
        if (d[par].f < d[idx].f) break;
        const LandHeapItem16 tmp = d[par];
        d[par] = d[idx];
        d[idx] = tmp;
        idx = par;
    }
    return true;
}

__forceinline LandHeapItem16 LandHeapPop(LandAStarTlsState& tls) noexcept {
    LandHeapItem16* const d = tls.heap;
    const LandHeapItem16 top = d[0];
    const int32_t sz = --tls.heap_sz;
    if (sz <= 0) {
        return top;
    }
    d[0] = d[sz];
    int32_t cur = 0;
    for (;;) {
        const int32_t l = cur * 2 + 1;
        if (l >= sz) break;
        const int32_t r = l + 1;
        if (r < sz) {
            const int64_t pf = d[cur].f;
            const int64_t lf = d[l].f;
            const int64_t rf = d[r].f;
            if (pf < lf && pf < rf) break;
            const int32_t pick = (lf < rf) ? l : r;
            const LandHeapItem16 tmp = d[cur];
            d[cur] = d[pick];
            d[pick] = tmp;
            cur = pick;
        } else {
            if (d[cur].f < d[l].f) break;
            const LandHeapItem16 tmp = d[cur];
            d[cur] = d[l];
            d[l] = tmp;
            break;
        }
    }
    return top;
}

uint8_t __fastcall DetourLandAStar(void* pathfinder, void* out_path, const uint8_t* query) noexcept {
    if (!pathfinder || !query || !g_fn_land_precheck || !g_ctx.gamestate_slot || !g_ctx.off_gs_tag_to_idx || !g_ctx.off_gs_countries ||
        *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(pathfinder) + 0x48) != 1) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    if (g_fn_land_precheck(pathfinder, query) == 0u) {
        return 0u;
    }

    const uint8_t* const gs = *g_ctx.gamestate_slot;
    if (!gs) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    const int32_t num_provs = *reinterpret_cast<const int32_t*>(gs + 0x2BC);
    const uint8_t* const start_prov = *reinterpret_cast<const uint8_t* const*>(query + 0x10);
    const uint8_t* const goal_prov  = *reinterpret_cast<const uint8_t* const*>(query + 0x18);
    if (num_provs <= 0 || num_provs > 65535 || !start_prov || !goal_prov) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    const int32_t start_id = *reinterpret_cast<const int32_t*>(start_prov + 0xA4);
    const int32_t goal_id  = *reinterpret_cast<const int32_t*>(goal_prov + 0xA4);
    if (static_cast<uint32_t>(start_id) >= static_cast<uint32_t>(num_provs) ||
        static_cast<uint32_t>(goal_id) >= static_cast<uint32_t>(num_provs)) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    LandAStarTlsState& tls = t_land_astar_tls;
    if (tls.in_use) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    struct InUseGuard {
        bool& flag;
        ~InUseGuard() noexcept { flag = false; }
    };
    tls.in_use = true;
    InUseGuard in_use_guard{ tls.in_use };

    const uint32_t* const tag_to_idx = *reinterpret_cast<const uint32_t* const*>(gs + g_ctx.off_gs_tag_to_idx);
    const int32_t t2i_cnt = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_tag_to_idx + 0x0Cu);
    const uint8_t* const* const all_countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_ctx.off_gs_countries);
    const int32_t ctry_cnt = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_countries + 0x0Cu);
    if (!tag_to_idx || t2i_cnt <= 0 || !all_countries || ctry_cnt <= 0) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    auto get_tag_idx = [&](uint32_t raw_tag) noexcept -> uint32_t {
        if (raw_tag == 0u) return 0u;
        if (raw_tag < static_cast<uint32_t>(t2i_cnt)) return tag_to_idx[raw_tag];
        return g_fn_land_get_tag_idx ? g_fn_land_get_tag_idx(&raw_tag) : 0xFFFFFFFFu;
    };
    auto get_country_by_raw = [&](const uint32_t* raw_ptr) noexcept -> const uint8_t* {
        const uint32_t idx = get_tag_idx(*raw_ptr);
        if (idx < static_cast<uint32_t>(ctry_cnt)) return all_countries[idx];
        return g_fn_land_get_ctry_raw ? g_fn_land_get_ctry_raw(raw_ptr) : nullptr;
    };

    const uint8_t* const unit = *reinterpret_cast<const uint8_t* const*>(query + 0x08);
    if (!unit) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }
    const uint32_t unit_tag_raw = *reinterpret_cast<const uint32_t*>(unit + 0x1E0);
    const uint32_t unit_tag_pair[2] = { unit_tag_raw, get_tag_idx(unit_tag_raw) };
    const uint8_t* const unit_ctry = (unit_tag_pair[1] < static_cast<uint32_t>(ctry_cnt))
        ? all_countries[unit_tag_pair[1]]
        : (g_fn_land_get_ctry_raw ? g_fn_land_get_ctry_raw(&unit_tag_raw) : nullptr);
    if (!unit_ctry) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }
    const uint8_t* const unit_dip = *reinterpret_cast<const uint8_t* const*>(unit_ctry + 0xF88);

    if (!tls.EnsureCapacity(static_cast<size_t>(num_provs))) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    const uint32_t gen = tls.NextGen();
    uint32_t* const closed_gen = tls.closed_gen;
    uint32_t* const node_gen   = tls.node_gen;
    LandNode24* const nodes    = tls.nodes;
    tls.heap_sz = 0;

    using FnGetProvsWrap = const uint8_t* const* const*(__fastcall*)(void* gs_sub);
    void* const gs_sub = const_cast<uint8_t*>(gs + 8);
    const auto get_provs_fn = (*reinterpret_cast<const FnGetProvsWrap* const*>(gs_sub))[2];
    const uint8_t* const* const provs = *get_provs_fn(gs_sub);

    const uint8_t* const goal_def  = *reinterpret_cast<const uint8_t* const*>(goal_prov + 0xB8);
    const int32_t goal_x           = *reinterpret_cast<const int32_t*>(goal_def + 0xB0);
    const int32_t goal_y           = *reinterpret_cast<const int32_t*>(goal_def + 0xB4);
    const uint32_t* const avoid_p  = *reinterpret_cast<const uint32_t* const*>(query + 0x20);
    const int32_t avoid_raw        = static_cast<int32_t>(*avoid_p);
    const int32_t mode             = *reinterpret_cast<const int32_t*>(query);
    const uint8_t strat_redep      = query[0x2D];
    const int64_t heur_mul         = (strat_redep != 0u) ? 50000LL : 125000LL;
    const int32_t map_w            = *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(pathfinder) + 0x4C);
    const int32_t map_half         = map_w / 2;

    node_gen[start_id] = gen;
    nodes[start_id] = LandNode24{ static_cast<uint16_t>(start_id), 0u, 0u, 0LL, 0LL };
    if (!LandHeapPush(tls, 0LL, static_cast<uint32_t>(start_id))) {
        return g_orig_land_astar(pathfinder, out_path, query);
    }

    LandMode5Arr mode5_arr{ nullptr, 0, 0, g_land_default_alloc };
    struct Mode5Guard {
        LandMode5Arr& arr;
        ~Mode5Guard() noexcept {
            if (arr.data && arr.alloc) {
                using FnAllocFree = void(__fastcall*)(void* alloc, void* ptr);
                const auto free_fn = (*reinterpret_cast<const FnAllocFree* const*>(arr.alloc))[2];
                free_fn(arr.alloc, arr.data);
            }
        }
    };
    Mode5Guard mode5_guard{ mode5_arr };

    // Hoisted search-invariant state (D1-OPT-01)
    bool unit_has_army = false;
    if (strat_redep != 0u) {
        using FnGetArmy = void*(__fastcall*)(const uint8_t* u);
        const auto get_army_fn = (*reinterpret_cast<const FnGetArmy* const*>(unit))[0x40u / 8u];
        unit_has_army = (get_army_fn(unit) != nullptr);
    }

    const bool mode3_is_type1 = (mode == 3 && *reinterpret_cast<const int32_t*>(unit + 8) == 1);
    int64_t mode3_lim = 0LL;
    bool mode3_lim_valid = false;

    uint32_t m5_u1d8_pair[2]{ 0u, 0u };
    const uint8_t* m5_u1d8_ctry = nullptr;
    uint32_t m5_goal_pair[2]{ 0u, 0u };
    int8_t m5_goal_war_state = -1;
    if (mode == 5) {
        g_fn_land_build_mode5(unit_tag_pair, goal_prov, &mode5_arr);
        const uint32_t u1d8_raw = *reinterpret_cast<const uint32_t*>(unit + 0x1D8);
        m5_u1d8_pair[0] = u1d8_raw;
        m5_u1d8_pair[1] = get_tag_idx(u1d8_raw);
        m5_u1d8_ctry = (m5_u1d8_pair[1] < static_cast<uint32_t>(ctry_cnt))
            ? all_countries[m5_u1d8_pair[1]]
            : (g_fn_land_get_ctry_raw ? g_fn_land_get_ctry_raw(&u1d8_raw) : nullptr);
        const uint32_t g_raw = *reinterpret_cast<const uint32_t*>(goal_prov + 0x188);
        m5_goal_pair[0] = g_raw;
        m5_goal_pair[1] = get_tag_idx(g_raw);
    }

    struct CtrlCostCacheSlot {
        uint32_t raw       = 0u;
        bool     valid     = false;
        bool     same_ctrl = false;
        bool     can_use   = false;
    };
    CtrlCostCacheSlot ctrl_cache[2]{};
    uint32_t ctrl_cache_next = 0u;

    uint8_t found_result = 0u;
    const int64_t strat_mul = *g_land_strat_speed_mul;
    const int64_t mode5_mul = static_cast<int64_t>(*g_land_mode5_war_mul);

    while (tls.heap_sz > 0) {
        const LandHeapItem16 top = LandHeapPop(tls);
        const int32_t cur_id = static_cast<int32_t>(top.prov_id);
        if (closed_gen[cur_id] == gen) continue;
        const uint8_t* const cur_prov = provs[cur_id];

        if (cur_id == goal_id) {
            if (out_path != nullptr) {
                const int32_t out_sz = *reinterpret_cast<const int32_t*>(reinterpret_cast<const uint8_t*>(out_path) + 0x0C);
                if (out_sz != 0) {
                    const int32_t* const out_d = *reinterpret_cast<const int32_t* const*>(out_path);
                    if (out_d[0] == cur_id) {
                        found_result = 0u;
                        break;
                    }
                }
                g_fn_land_reconstruct(&nodes[cur_id], nodes, out_path);
            }
            found_result = 1u;
            break;
        }

        closed_gen[cur_id] = gen;

        if (avoid_raw > 0) {
            uint32_t tmp_ctrl = 0u;
            const uint32_t* const cp = g_fn_land_prov_get_ctrl(cur_prov, &tmp_ctrl);
            const uint32_t ctrl_raw = *cp;
            const uint32_t av_u32   = *avoid_p;
            if (av_u32 == ctrl_raw ||
                (av_u32 != 0u && ctrl_raw != 0u &&
                 g_fn_land_tag_is_same(avoid_p, static_cast<int32_t>(ctrl_raw)) != 0u)) {
                continue;
            }
        }

        const uint8_t* const cur_def = *reinterpret_cast<const uint8_t* const*>(cur_prov + 0xB8);
        const int32_t deg            = *reinterpret_cast<const int32_t*>(cur_def + 0x7C);
        if (deg <= 0) continue;
        const uint8_t* const edges_base = *reinterpret_cast<const uint8_t* const*>(cur_def + 0x70);
        const int64_t cur_g = nodes[cur_id].g;
        int8_t m5_cur_war_state = -1;

        for (int32_t ei = 0; ei < deg; ++ei) {
            const uint8_t* const edge = edges_base + static_cast<size_t>(ei) * 0x30u;
            const int32_t nbr_id = *reinterpret_cast<const int32_t*>(edge + 8);
            if (static_cast<uint32_t>(nbr_id) >= static_cast<uint32_t>(num_provs)) continue;
            if (closed_gen[nbr_id] == gen) continue;

            const uint8_t* const next_prov = provs[nbr_id];
            bool can_pass = false;
            switch (mode) {
                case 0:
                    can_pass = (g_fn_land_can_pass0(pathfinder, cur_prov, next_prov, edge, query) != 0u);
                    break;
                case 1:
                    can_pass = (g_fn_land_can_pass1(pathfinder, cur_prov, next_prov, edge, query) != 0u);
                    break;
                case 2:
                    can_pass = (g_fn_land_can_pass0(pathfinder, cur_prov, next_prov, edge, query) != 0u) &&
                               (g_fn_land_can_pass2_extra(pathfinder, next_prov, query) != 0u);
                    break;
                case 3:
                    if (g_fn_land_can_pass0(pathfinder, cur_prov, next_prov, edge, query) != 0u) {
                        if (next_prov == goal_prov) {
                            can_pass = true;
                        } else if (mode3_is_type1) {
                            int64_t val = 0LL;
                            g_fn_land_calc_case3(pathfinder, &val, reinterpret_cast<const uint32_t*>(unit + 0x1E0), next_prov);
                            if (!mode3_lim_valid) {
                                using FnUnitLimit = int64_t*(__fastcall*)(const uint8_t* u, int64_t* out);
                                const auto lim_fn = (*reinterpret_cast<const FnUnitLimit* const*>(unit))[0xF8u / 8u];
                                int64_t lim_buf = 0LL;
                                mode3_lim = *lim_fn(unit, &lim_buf);
                                mode3_lim_valid = true;
                            }
                            can_pass = (val <= mode3_lim);
                        } else {
                            const uint32_t n_raw = *reinterpret_cast<const uint32_t*>(next_prov + 0x188);
                            const uint32_t n_pair[2] = { n_raw, get_tag_idx(n_raw) };
                            if (g_fn_land_is_at_war(unit_ctry, n_pair) == 0u &&
                                g_fn_land_prov_case3(next_prov, 1) == 0u) {
                                can_pass = true;
                            }
                        }
                    }
                    break;
                case 4:
                    if (g_fn_land_can_pass0(pathfinder, cur_prov, next_prov, edge, query) != 0u) {
                        if (next_prov == goal_prov) {
                            can_pass = true;
                        } else {
                            const uint8_t* const ndef = *reinterpret_cast<const uint8_t* const*>(next_prov + 0xB8);
                            if ((ndef[0xD2] & 1u) == 0u) {
                                can_pass = true;
                            } else {
                                uint32_t tmp_c = 0u;
                                const int32_t ctrl = *reinterpret_cast<const int32_t*>(g_fn_land_prov_get_ctrl(next_prov, &tmp_c));
                                can_pass = (ctrl > 0);
                            }
                        }
                    }
                    break;
                case 5:
                    if (g_fn_land_can_pass0(pathfinder, cur_prov, next_prov, edge, query) != 0u) {
                        if (m5_goal_war_state < 0) {
                            m5_goal_war_state = (m5_u1d8_ctry != nullptr && g_fn_land_is_at_war(m5_u1d8_ctry, m5_goal_pair) != 0u) ? 1 : 0;
                        }
                        if (m5_goal_war_state == 0 ||
                            *reinterpret_cast<void* const*>(cur_prov + 0xD0) == *reinterpret_cast<void* const*>(next_prov + 0xD0)) {
                            can_pass = true;
                        } else {
                            if (m5_cur_war_state < 0) {
                                const uint8_t* const cur_ctry = get_country_by_raw(reinterpret_cast<const uint32_t*>(cur_prov + 0x188));
                                m5_cur_war_state = (cur_ctry != nullptr && g_fn_land_is_at_war(cur_ctry, m5_u1d8_pair) != 0u) ? 1 : 0;
                            }
                            const uint8_t* const nxt_ctry = get_country_by_raw(reinterpret_cast<const uint32_t*>(next_prov + 0x188));
                            const uint8_t nxt_war = (nxt_ctry != nullptr) ? g_fn_land_is_at_war(nxt_ctry, m5_u1d8_pair) : 0u;
                            if (m5_cur_war_state != 0) {
                                can_pass = (nxt_war != 0u);
                            } else if (nxt_war == 0u) {
                                can_pass = true;
                            } else {
                                void* const want_st = *reinterpret_cast<void* const*>(next_prov + 0xD0);
                                for (int32_t mi = 0; mi < mode5_arr.size; ++mi) {
                                    if (mode5_arr.data[mi] == want_st) {
                                        can_pass = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    break;
                default:
                    can_pass = false;
                    break;
            }
            if (!can_pass) continue;

            int64_t edge_cost = *reinterpret_cast<const int64_t*>(edge + 0x18);
            if (edge_cost == 0LL) continue;

            if (unit_has_army) {
                int64_t spd_raw = 0LL;
                const int64_t base_spd = *g_fn_land_strat_speed(&spd_raw, cur_prov, next_prov, 0);
                const int64_t speed = FixedDiv100k(base_spd * strat_mul);
                if (speed != 0LL) {
                    const uint64_t chk = static_cast<uint64_t>(edge_cost) + 0x7FFFFFFFFFFFFFFEULL;
                    if (chk > 0xFFFFFFFFFFFFFFFCULL) {
                        edge_cost = static_cast<int64_t>(0xFFFFFFFFu);
                    } else {
                        edge_cost = (edge_cost * 100000LL) / speed;
                    }
                }
            }

            const int64_t base_cost = edge_cost;
            uint32_t nbr_ctrl_tmp = 0u;
            const uint32_t nbr_ctrl_raw = *g_fn_land_prov_get_ctrl(next_prov, &nbr_ctrl_tmp);

            bool same_ctrl = false;
            bool can_use   = false;
            if (ctrl_cache[0].valid && ctrl_cache[0].raw == nbr_ctrl_raw) {
                same_ctrl = ctrl_cache[0].same_ctrl;
                can_use   = ctrl_cache[0].can_use;
            } else if (ctrl_cache[1].valid && ctrl_cache[1].raw == nbr_ctrl_raw) {
                same_ctrl = ctrl_cache[1].same_ctrl;
                can_use   = ctrl_cache[1].can_use;
            } else {
                const uint32_t nbr_ctrl_idx = get_tag_idx(nbr_ctrl_raw);
                const uint32_t nbr_ctrl_pair[2] = { nbr_ctrl_raw, nbr_ctrl_idx };
                same_ctrl = (nbr_ctrl_raw == unit_tag_pair[0]) ||
                    (nbr_ctrl_raw != 0u && unit_tag_pair[0] != 0u && nbr_ctrl_idx == unit_tag_pair[1]);
                if (!same_ctrl) {
                    can_use = (g_fn_land_is_at_war(unit_ctry, nbr_ctrl_pair) != 0u);
                    if (!can_use && unit_dip != nullptr && nbr_ctrl_idx < static_cast<uint32_t>(ctry_cnt)) {
                        const uint8_t* const* const rels = *reinterpret_cast<const uint8_t* const* const*>(unit_dip + 8);
                        if (rels != nullptr && rels[nbr_ctrl_idx] != nullptr) {
                            can_use = (g_fn_land_rel_can_use(rels[nbr_ctrl_idx]) != 0u);
                        }
                    }
                }
                CtrlCostCacheSlot& cs = ctrl_cache[ctrl_cache_next & 1u];
                cs.raw       = nbr_ctrl_raw;
                cs.valid     = true;
                cs.same_ctrl = same_ctrl;
                cs.can_use   = can_use;
                ++ctrl_cache_next;
            }
            if (!same_ctrl) {
                if (can_use) {
                    if (mode == 5) {
                        edge_cost = mode5_mul * base_cost;
                    }
                } else {
                    edge_cost += edge_cost;
                }
            }

            const int64_t new_g = cur_g + edge_cost;
            int64_t h = 0LL;
            if (node_gen[nbr_id] == gen) {
                if (new_g >= nodes[nbr_id].g) continue;
                h = nodes[nbr_id].f - nodes[nbr_id].g;
            } else {
                const uint8_t* const ndef = *reinterpret_cast<const uint8_t* const*>(next_prov + 0xB8);
                int32_t dx = goal_x - *reinterpret_cast<const int32_t*>(ndef + 0xB0);
                const int32_t dy = goal_y - *reinterpret_cast<const int32_t*>(ndef + 0xB4);
                if (dx < -map_half)      dx += map_w;
                else if (dx > map_half)  dx -= map_w;
                const int32_t d2 = dx * dx + dy * dy;
                const double d2f = static_cast<double>(d2);
                const int32_t dist_i = static_cast<int32_t>(std::sqrt(d2f));
                h = (dist_i >= 0 && dist_i <= 46340)
                    ? (static_cast<int64_t>(dist_i) * heur_mul)
                    : FixedDiv100k((static_cast<int64_t>(dist_i) * 100000LL) * heur_mul);
                node_gen[nbr_id] = gen;
                nodes[nbr_id].prov_id = static_cast<uint16_t>(nbr_id);
            }

            nodes[nbr_id].parent_id = static_cast<uint16_t>(cur_id);
            nodes[nbr_id].g = new_g;
            nodes[nbr_id].f = new_g + h;
            if (!LandHeapPush(tls, new_g + h, static_cast<uint32_t>(static_cast<uint16_t>(nbr_id)))) {
                return g_orig_land_astar(pathfinder, out_path, query);
            }
        }
    }

    static thread_local uint32_t tl_land_hits = 0u;
    if ((++tl_land_hits & 31u) == 0u) {
        g_land_astar_fast.fetch_add(32u, std::memory_order_relaxed);
    }
    return found_result;
}

bool ValidateAndBindLandAStar(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_land_astar || s.near_land_astar < 5u ||
        !g_ctx.gamestate_slot || !g_ctx.off_gs_tag_to_idx || !g_ctx.off_gs_countries) {
        return false;
    }

    const uintptr_t fn_va = host_base + s.rva_land_astar;
    constexpr size_t kScanLen = 0xDE0u;
    uint8_t fn[kScanLen]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, kScanLen)) {
        return false;
    }

    auto read_call_at = [&](size_t start, size_t end, std::vector<uintptr_t>& out_calls) {
        for (size_t off = start; off < end;) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, end - off);
            if (ins.len == 0u) break;
            if (ins.is_direct_call_rel32) {
                const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
                out_calls.push_back(tgt);
            }
            off += ins.len;
        }
    };

    std::vector<uintptr_t> tmp;
    read_call_at(0u, 0x60u, tmp);
    if (tmp.empty()) return false;
    const uintptr_t addr_precheck = tmp[0];

    uintptr_t addr_def_alloc   = 0u;
    uintptr_t addr_build_mode5 = 0u;
    uintptr_t addr_prov_ctrl   = 0u;
    uintptr_t addr_tag_same    = 0u;
    uintptr_t addr_strat_spd   = 0u;
    uintptr_t addr_strat_mul   = 0u;
    uintptr_t addr_mode5_mul   = 0u;
    uintptr_t addr_reconstruct = 0u;
    uint32_t  jt_rva           = 0u;
    size_t    off_closed_set   = 0u;
    size_t    off_strat_mul    = 0u;

    for (size_t off = 0u; off + 16u < kScanLen;) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, kScanLen - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = fn + off;

        if (!addr_build_mode5 && ins.len == 5u &&
            p[0] == 0x41u && p[1] == 0x83u && p[2] == 0x3Cu && p[3] == 0x24u && p[4] == 0x05u) {
            for (size_t b = (off >= 24u ? off - 24u : 0u); b + 7u <= off; ++b) {
                if (fn[b] == 0x48u && fn[b + 1u] == 0x8Du && fn[b + 2u] == 0x05u) {
                    int32_t disp = 0;
                    std::memcpy(&disp, fn + b + 3u, 4u);
                    addr_def_alloc = (fn_va + b + 7u) + static_cast<ptrdiff_t>(disp);
                }
            }
            tmp.clear();
            read_call_at(off + 5u, std::min<size_t>(off + 40u, kScanLen), tmp);
            if (!tmp.empty()) addr_build_mode5 = tmp[0];
        }

        if (!off_closed_set && ins.len == 5u &&
            p[0] == 0x43u && p[1] == 0xC6u && p[2] == 0x04u && p[3] == 0x0Fu && p[4] == 0x01u) {
            off_closed_set = off;
            tmp.clear();
            read_call_at(off + 5u, std::min<size_t>(off + 0x55u, kScanLen), tmp);
            if (tmp.size() >= 2u) {
                addr_prov_ctrl = tmp[0];
                addr_tag_same  = tmp[1];
            }
        }

        if (!jt_rva && ins.len == 8u &&
            p[0] == 0x41u && p[1] == 0x8Bu && p[2] == 0x8Cu && p[3] == 0x82u) {
            std::memcpy(&jt_rva, p + 4u, 4u);
        }

        if (!addr_strat_mul && ins.len == 8u &&
            p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0xAFu && p[3] == 0x0Du) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 4u, 4u);
            addr_strat_mul = (fn_va + off + 8u) + static_cast<ptrdiff_t>(disp);
            off_strat_mul  = off;
            if (off >= 8u && fn[off - 8u] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, fn + off - 7u, 4u);
                addr_strat_spd = (fn_va + off - 3u) + static_cast<ptrdiff_t>(rel);
            }
        }

        if (!addr_mode5_mul && off_strat_mul != 0u && ins.len == 7u &&
            p[0] == 0x48u && p[1] == 0x63u && p[2] == 0x1Du) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 3u, 4u);
            addr_mode5_mul = (fn_va + off + 7u) + static_cast<ptrdiff_t>(disp);
        }

        if (!addr_reconstruct && ins.is_direct_call_rel32 && off + 7u <= kScanLen &&
            p[5] == 0xB3u && p[6] == 0x01u) {
            addr_reconstruct = (fn_va + off + 5u) + static_cast<ptrdiff_t>(ins.rel32);
        }

        off += ins.len;
    }

    if (!addr_precheck || !addr_def_alloc || !addr_build_mode5 || !addr_prov_ctrl || !addr_tag_same ||
        !jt_rva || !addr_strat_spd || !addr_strat_mul || !addr_mode5_mul || !addr_reconstruct) {
        return false;
    }

    uint32_t jt[6]{};
    if (!eng::patch::SafeReadBytes(host_base + jt_rva, jt, sizeof(jt))) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        if (jt[i] < s.rva_land_astar || jt[i] >= s.rva_land_astar + kScanLen) return false;
    }

    auto calls_in_case = [&](int ci, size_t max_len) -> std::vector<uintptr_t> {
        std::vector<uintptr_t> v;
        const size_t st = jt[ci] - s.rva_land_astar;
        const size_t en = std::min<size_t>(st + max_len, kScanLen);
        read_call_at(st, en, v);
        return v;
    };

    const auto c0 = calls_in_case(0, 0x20u);
    const auto c1 = calls_in_case(1, 0x20u);
    const auto c2 = calls_in_case(2, 0x40u);
    const auto c3 = calls_in_case(3, 0xD0u);
    if (c0.size() < 1u || c1.size() < 1u || c2.size() < 2u || c3.size() < 6u) {
        return false;
    }
    if (c2[0] != c0[0] || c3[0] != c0[0]) {
        return false;
    }

    const uintptr_t addr_can_pass0  = c0[0];
    const uintptr_t addr_can_pass1  = c1[0];
    const uintptr_t addr_can_pass2x = c2[1];
    const uintptr_t addr_calc_case3 = c3[1];
    const uintptr_t addr_get_ctry   = c3[2];
    const uintptr_t addr_get_tidx   = c3[3];
    const uintptr_t addr_is_at_war  = c3[4];
    const uintptr_t addr_prov_case3 = c3[5];

    uintptr_t addr_rel_can_use = 0u;
    tmp.clear();
    read_call_at(off_strat_mul, std::min<size_t>(off_strat_mul + 0x150u, kScanLen), tmp);
    for (size_t i = 0u; i + 1u < tmp.size(); ++i) {
        if (tmp[i] == addr_is_at_war) {
            addr_rel_can_use = tmp[i + 1u];
            break;
        }
    }
    if (!addr_rel_can_use) {
        return false;
    }

    if (commit) {
        g_fn_land_precheck        = reinterpret_cast<FnLandPrecheck>(addr_precheck);
        g_fn_land_build_mode5     = reinterpret_cast<FnLandBuildMode5>(addr_build_mode5);
        g_fn_land_prov_get_ctrl   = reinterpret_cast<FnLandProvGetCtrl>(addr_prov_ctrl);
        g_fn_land_tag_is_same     = reinterpret_cast<FnLandTagIsSame>(addr_tag_same);
        g_fn_land_can_pass0       = reinterpret_cast<FnLandCanPassEdge>(addr_can_pass0);
        g_fn_land_can_pass1       = reinterpret_cast<FnLandCanPassEdge>(addr_can_pass1);
        g_fn_land_can_pass2_extra = reinterpret_cast<FnLandCanPassCase2>(addr_can_pass2x);
        g_fn_land_calc_case3      = reinterpret_cast<FnLandCalcCase3>(addr_calc_case3);
        g_fn_land_get_ctry_raw    = reinterpret_cast<FnLandGetCtryRaw>(addr_get_ctry);
        g_fn_land_get_tag_idx     = reinterpret_cast<FnLandGetTagIdx>(addr_get_tidx);
        g_fn_land_is_at_war       = reinterpret_cast<FnLandIsAtWar>(addr_is_at_war);
        g_fn_land_prov_case3      = reinterpret_cast<FnLandProvCase3>(addr_prov_case3);
        g_fn_land_strat_speed     = reinterpret_cast<FnLandStratSpeed>(addr_strat_spd);
        g_fn_land_rel_can_use     = reinterpret_cast<FnLandRelCanUse>(addr_rel_can_use);
        g_fn_land_reconstruct     = reinterpret_cast<FnLandReconstruct>(addr_reconstruct);
        g_land_default_alloc      = reinterpret_cast<void*>(addr_def_alloc);
        g_land_strat_speed_mul    = reinterpret_cast<const int64_t*>(addr_strat_mul);
        g_land_mode5_war_mul      = reinterpret_cast<const int32_t*>(addr_mode5_mul);
    }
    return true;
}

size_t EmitOrgRegainScopeSkipStubBytes(
    uint8_t* out, size_t cap, uintptr_t stub_base,
    uintptr_t skip_dst, uintptr_t resume_dst, uint8_t mod_id, uintptr_t shards_addr) noexcept {
    if (!out || cap < 160u || mod_id > 0x7Fu) return 0u;
    size_t pos = 0u;
    auto emit = [&](const uint8_t* b, size_t n) noexcept -> bool {
        if (pos + n > cap) return false;
        std::memcpy(out + pos, b, n);
        pos += n;
        return true;
    };
    auto emit_jmp32 = [&](uintptr_t target) noexcept -> bool {
        if (pos + 5u > cap) return false;
        const int64_t rel = static_cast<int64_t>(target) - static_cast<int64_t>(stub_base + pos + 5u);
        if (rel < -0x7FFF0000LL || rel > 0x7FFF0000LL) return false;
        out[pos] = 0xE9u;
        const int32_t r32 = static_cast<int32_t>(rel);
        std::memcpy(out + pos + 1u, &r32, 4u);
        pos += 5u;
        return true;
    };

    static constexpr uint8_t kHead[] = {
        0x8B, 0x83, 0xBC, 0x07, 0x00, 0x00,
        0x85, 0xC0,
        0x7E, 0x00
    };
    if (!emit(kHead, sizeof(kHead))) return 0u;
    const size_t fix_jle_skip = pos - 1u;

    static constexpr uint8_t kOuterInit[] = {
        0x4C, 0x8B, 0x83, 0xB0, 0x07, 0x00, 0x00,
        0x41, 0x89, 0xC1
    };
    if (!emit(kOuterInit, sizeof(kOuterInit))) return 0u;
    const size_t lbl_outer = pos;

    static constexpr uint8_t kOuterBody1[] = {
        0x49, 0x8B, 0x50, 0x18,
        0x48, 0x85, 0xD2,
        0x74, 0x00
    };
    if (!emit(kOuterBody1, sizeof(kOuterBody1))) return 0u;
    const size_t fix_je_next = pos - 1u;

    static constexpr uint8_t kOuterBody2[] = {
        0x44, 0x8B, 0x9A, 0xC4, 0x01, 0x00, 0x00,
        0x45, 0x85, 0xDB,
        0x7E, 0x00
    };
    if (!emit(kOuterBody2, sizeof(kOuterBody2))) return 0u;
    const size_t fix_jle_next = pos - 1u;

    static constexpr uint8_t kInnerInit[] = {
        0x4C, 0x8B, 0x92, 0xB8, 0x01, 0x00, 0x00
    };
    if (!emit(kInnerInit, sizeof(kInnerInit))) return 0u;
    const size_t lbl_inner = pos;

    const uint8_t kCmpMod[] = {
        0x41, 0x83, 0x3A, mod_id,
        0x74, 0x00
    };
    if (!emit(kCmpMod, sizeof(kCmpMod))) return 0u;
    const size_t fix_je_need = pos - 1u;

    static constexpr uint8_t kInnerStep[] = {
        0x49, 0x81, 0xC2, 0xD8, 0x00, 0x00, 0x00,
        0x41, 0xFF, 0xCB,
        0x75, 0x00
    };
    if (!emit(kInnerStep, sizeof(kInnerStep))) return 0u;
    {
        const int64_t back = static_cast<int64_t>(lbl_inner) - static_cast<int64_t>(pos);
        if (back < -128 || back > 127) return 0u;
        out[pos - 1u] = static_cast<uint8_t>(static_cast<int8_t>(back));
    }

    const size_t lbl_next_outer = pos;
    {
        const int64_t d1 = static_cast<int64_t>(lbl_next_outer) - static_cast<int64_t>(fix_je_next + 1u);
        const int64_t d2 = static_cast<int64_t>(lbl_next_outer) - static_cast<int64_t>(fix_jle_next + 1u);
        if (d1 < -128 || d1 > 127 || d2 < -128 || d2 > 127) return 0u;
        out[fix_je_next]  = static_cast<uint8_t>(static_cast<int8_t>(d1));
        out[fix_jle_next] = static_cast<uint8_t>(static_cast<int8_t>(d2));
    }

    static constexpr uint8_t kOuterStep[] = {
        0x49, 0x83, 0xC0, 0x40,
        0x41, 0xFF, 0xC9,
        0x75, 0x00
    };
    if (!emit(kOuterStep, sizeof(kOuterStep))) return 0u;
    {
        const int64_t back = static_cast<int64_t>(lbl_outer) - static_cast<int64_t>(pos);
        if (back < -128 || back > 127) return 0u;
        out[pos - 1u] = static_cast<uint8_t>(static_cast<int8_t>(back));
    }

    const size_t lbl_skip_scope = pos;
    {
        const int64_t d0 = static_cast<int64_t>(lbl_skip_scope) - static_cast<int64_t>(fix_jle_skip + 1u);
        if (d0 < -128 || d0 > 127) return 0u;
        out[fix_jle_skip] = static_cast<uint8_t>(static_cast<int8_t>(d0));
    }
    if (shards_addr != 0u) {
        static constexpr uint8_t kShardHead[] = {
            0x65, 0x8B, 0x04, 0x25, 0x48, 0x00, 0x00, 0x00,
            0xC1, 0xE8, 0x02,
            0x83, 0xE0, 0x3F,
            0x48, 0xC1, 0xE0, 0x06,
            0x48, 0xBA
        };
        if (!emit(kShardHead, sizeof(kShardHead))) return 0u;
        if (pos + 13u > cap) return 0u;
        std::memcpy(out + pos, &shards_addr, 8u);
        pos += 8u;
        static constexpr uint8_t kShardInc[] = { 0xF0, 0x48, 0xFF, 0x04, 0x02 };
        if (!emit(kShardInc, sizeof(kShardInc))) return 0u;
    }
    if (!emit_jmp32(skip_dst)) return 0u;

    const size_t lbl_need_scope = pos;
    {
        const int64_t dn = static_cast<int64_t>(lbl_need_scope) - static_cast<int64_t>(fix_je_need + 1u);
        if (dn < -128 || dn > 127) return 0u;
        out[fix_je_need] = static_cast<uint8_t>(static_cast<int8_t>(dn));
    }
    static constexpr uint8_t kOrigLea[] = { 0x48, 0x8D, 0x8D, 0xB0, 0x05, 0x00, 0x00 };
    if (!emit(kOrigLea, sizeof(kOrigLea))) return 0u;
    if (!emit_jmp32(resume_dst)) return 0u;
    return pos;
}

bool InstallOrgRegainScopeSkipStub(
    uintptr_t host_base, uint32_t rva_site, uint32_t rva_skip, uint32_t mod_id) noexcept {
    if (!rva_site || !rva_skip || mod_id == 0u || mod_id > 0x7Fu) return false;
    const uintptr_t site       = host_base + rva_site;
    const uintptr_t skip_dst   = host_base + rva_skip;
    const uintptr_t resume_dst = site + 7u;
    static constexpr uint8_t kExp7[7] = { 0x48, 0x8D, 0x8D, 0xB0, 0x05, 0x00, 0x00 };

    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 160u, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }
    const size_t nbytes = EmitOrgRegainScopeSkipStubBytes(
        stub, 160u, reinterpret_cast<uintptr_t>(stub), skip_dst, resume_dst,
        static_cast<uint8_t>(mod_id), reinterpret_cast<uintptr_t>(g_e2_org_skip_shards));
    if (nbytes == 0u) {
        eng::patch::SealNearPool();
        return false;
    }
    const bool ok = eng::patch::InstallRawNear5Jump("HOI4_OrgRegainScopeSkip", site, kExp7, sizeof(kExp7), stub);
    if (!ok) eng::patch::SealNearPool();
    return ok;
}

bool InstallFrontlineDbgSkipStub(
    uintptr_t host_base, uint32_t rva_start, uint32_t rva_end, uint32_t rva_stub) noexcept {
    if (!rva_start || !rva_end || !rva_stub || rva_end <= rva_start) return false;
    uint8_t sp[3]{};
    if (!eng::patch::SafeReadBytes(host_base + rva_stub, sp, sizeof(sp))) return false;
    if (!(sp[0] == 0xC3u || (sp[0] == 0xC2u && sp[1] == 0x00u && sp[2] == 0x00u))) {
        return false;
    }
    const uintptr_t site = host_base + rva_start;
    const uintptr_t dst  = host_base + rva_end;
    uint8_t p[8]{};
    if (!eng::patch::SafeReadBytes(site, p, sizeof(p))) return false;
    if (p[0] != 0x48u || p[1] != 0x8Bu || p[2] != 0x0Du || p[7] != 0xE8u) {
        return false;
    }
    uint8_t exp7[7]{};
    std::memcpy(exp7, p, 7u);

    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 32u, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }
    const uintptr_t ctr_addr = reinterpret_cast<uintptr_t>(&g_e2_frt_dbg_skip);
    stub[0] = 0x48u; stub[1] = 0xB8u;
    std::memcpy(stub + 2u, &ctr_addr, 8u);
    stub[10] = 0xF0u; stub[11] = 0x48u; stub[12] = 0xFFu; stub[13] = 0x00u;
    const int64_t rel = static_cast<int64_t>(dst) - static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub) + 19u);
    if (rel < -0x7FFF0000LL || rel > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }
    stub[14] = 0xE9u;
    const int32_t r32 = static_cast<int32_t>(rel);
    std::memcpy(stub + 15u, &r32, 4u);

    const bool ok = eng::patch::InstallRawNear5Jump("HOI4_FrontlineDbgSkip", site, exp7, sizeof(exp7), stub);
    if (!ok) eng::patch::SealNearPool();
    return ok;
}

bool InstallRefPtrFastPatch(
    const char* name, uintptr_t host_base, uint32_t fn_rva, uint32_t flag_rva) noexcept {
    if (!fn_rva || !flag_rva) return false;
    const uintptr_t fn_addr = host_base + fn_rva;
    uint8_t p[18]{};
    if (!eng::patch::SafeReadBytes(fn_addr, p, sizeof(p))) return false;
    if (p[0] != 0x40u || p[1] != 0x53u ||
        p[2] != 0x48u || p[3] != 0x83u || p[4] != 0xECu || p[5] != 0x30u ||
        p[6] != 0x80u || p[7] != 0x3Du || p[12] != 0x00u ||
        p[13] != 0x48u || p[14] != 0x8Bu || p[15] != 0xD9u ||
        p[16] != 0x74u || p[17] != 0x5Du) {
        return false;
    }
    int32_t orig_disp = 0;
    std::memcpy(&orig_disp, p + 8u, 4u);
    const int64_t check_flag = static_cast<int64_t>(fn_rva + 13u) + static_cast<int64_t>(orig_disp);
    if (check_flag != static_cast<int64_t>(flag_rva)) return false;

    const int64_t new_disp64 = static_cast<int64_t>(orig_disp) + 6LL;
    if (new_disp64 < -0x7FFF0000LL || new_disp64 > 0x7FFF0000LL) return false;

    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(fn_addr, 32u, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }
    static constexpr uint8_t kSlowHead[9] = {
        0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xD9
    };
    std::memcpy(stub, kSlowHead, sizeof(kSlowHead));
    const int64_t rel_back = static_cast<int64_t>(fn_addr + 18u) -
                             static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub) + 14u);
    if (rel_back < -0x7FFF0000LL || rel_back > 0x7FFF0000LL) {
        eng::patch::SealNearPool();
        return false;
    }
    stub[9] = 0xE9u;
    const int32_t rb32 = static_cast<int32_t>(rel_back);
    std::memcpy(stub + 10u, &rb32, 4u);
    eng::patch::SealNearPool(); // Strict W^X: RX BEFORE patching live function!

    const int64_t rel_stub = static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub)) -
                             static_cast<int64_t>(fn_addr + 18u);
    if (rel_stub < -0x7FFF0000LL || rel_stub > 0x7FFF0000LL) return false;

    uint8_t exp18[18]{};
    std::memcpy(exp18, p, 18u);
    uint8_t pat18[18]{};
    pat18[0] = 0x80u; pat18[1] = 0x3Du;
    const int32_t nd32 = static_cast<int32_t>(new_disp64);
    std::memcpy(pat18 + 2u, &nd32, 4u);
    pat18[6]  = 0x00u;
    pat18[7]  = 0x75u; pat18[8] = 0x04u;
    pat18[9]  = 0x48u; pat18[10] = 0x8Bu; pat18[11] = 0x01u;
    pat18[12] = 0xC3u;
    pat18[13] = 0xE9u;
    const int32_t rs32 = static_cast<int32_t>(rel_stub);
    std::memcpy(pat18 + 14u, &rs32, 4u);

    return eng::patch::InstallCodeBytesPatch(name, fn_addr, exp18, pat18, sizeof(exp18));
}

constexpr int64_t kE2FixedOne     = 100000LL;
constexpr int64_t kE2SafeMulLimit = 92233720368547LL;

__forceinline int64_t ComputeSupCtry2RatioExact(
    int64_t rcx, int64_t r8, int64_t sub_val, bool& fast_div) noexcept {
    if (static_cast<uint64_t>(rcx) + 0x7FFFFFFFFFFFFFFEULL > 0xFFFFFFFFFFFFFFFCULL) {
        fast_div = true;
        return kE2FixedOne;
    }
    if (rcx == 0LL) {
        fast_div = true;
        return 0LL;
    }
    if ((rcx > 0LL && r8 > 0LL && rcx >= r8 && rcx <= kE2SafeMulLimit) ||
        (sub_val == 0LL && rcx < 0LL && rcx >= -kE2SafeMulLimit)) {
        fast_div = true;
        return kE2FixedOne;
    }
    fast_div = false;
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(rcx) * 100000ULL);
    int64_t ratio = prod / r8;
    if (ratio > kE2FixedOne) ratio = kE2FixedOne;
    return ratio;
}

__forceinline int64_t MulDiv100kMagicExact(int64_t a, int64_t b) noexcept {
    if (a == kE2FixedOne && b >= -kE2SafeMulLimit && b <= kE2SafeMulLimit) {
        return b;
    }
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(b));
    const int64_t hi   = __mulh(prod, 0x29F16B11C6D1E109LL);
    const int64_t s    = hi >> 14;
    return s + static_cast<int64_t>(static_cast<uint64_t>(s) >> 63);
}

__forceinline int64_t CanonicalTagKey64(uint32_t raw_tag, const int32_t* tag_to_idx) noexcept {
    if (raw_tag == 0u) return (1LL << 33);
    if (tag_to_idx != nullptr) return static_cast<int64_t>(tag_to_idx[static_cast<int32_t>(raw_tag)]);
    return static_cast<int64_t>(raw_tag) | (1LL << 32);
}

struct SupC2KeysTls {
    int64_t* data = nullptr;
    size_t   cap  = 0u;
    ~SupC2KeysTls() noexcept { std::free(data); }
    bool Ensure(size_t need) noexcept {
        if (cap >= need) return true;
        auto* const p = static_cast<int64_t*>(std::realloc(data, need * sizeof(int64_t)));
        if (!p) return false;
        data = p;
        cap  = need;
        return true;
    }
};
thread_local SupC2KeysTls t_sup_c2_keys;
thread_local uint32_t t_e2_sup_c2_batch = 0u;

struct SupCtry2HelperCtx {
    const uint8_t* tag_ptr;
    uint8_t*       elem;
    uint8_t*       self;
    const int64_t* local_factor_ptr;
};

void __fastcall DetourSupplyCtry2Prov(uint8_t* self) noexcept {
    uint8_t* const sup_obj = *reinterpret_cast<uint8_t* const*>(self + 0x80);
    *reinterpret_cast<uint32_t*>(self + 0x2C) = 0u;
    const uint8_t* const tag_ptr = *reinterpret_cast<const uint8_t* const*>(self + 0x78) + 8;

    uint8_t* elem = *reinterpret_cast<uint8_t* const*>(sup_obj + 0xB8);
    const int32_t elem_cnt = *reinterpret_cast<const int32_t*>(sup_obj + 0xC4);
    if (elem_cnt <= 0) return;

    const uint8_t* const gs = g_ctx.gamestate_slot ? *g_ctx.gamestate_slot : nullptr;
    const int32_t* const tag_to_idx = gs
        ? *reinterpret_cast<const int32_t* const*>(gs + g_ctx.off_gs_tag_to_idx)
        : nullptr;
    const int64_t mul_val = *g_sup_ctry2_mul_slot;

    using FnAlloc   = void*(__fastcall*)(void* alloc, size_t bytes, size_t align);
    using FnDealloc = void(__fastcall*)(void* alloc, void* ptr);

    uint32_t local_fast = 0u;
    uint8_t* const elem_end = elem + static_cast<int64_t>(elem_cnt) * 0xE8;
    for (; elem != elem_end; elem += 0xE8) {
        const int64_t rcx     = *reinterpret_cast<const int64_t*>(elem + 0x38);
        const int64_t sub_val = *reinterpret_cast<const int64_t*>(elem + 0x40);
        const int64_t r8      = rcx - sub_val;
        if (r8 == 0LL) continue;

        bool fast_div = false;
        const int64_t ratio = ComputeSupCtry2RatioExact(rcx, r8, sub_val, fast_div);
        if (fast_div) ++local_fast;

        const uint8_t* cons = *reinterpret_cast<const uint8_t* const*>(elem + 0xD0);
        const int32_t cons_cnt = *reinterpret_cast<const int32_t*>(elem + 0xDC);
        if (cons_cnt > 0) {
            uint8_t* arr_data = *reinterpret_cast<uint8_t**>(elem + 0xB8);
            int32_t  arr_cap  = *reinterpret_cast<int32_t*>(elem + 0xC0);
            int32_t  arr_sz   = *reinterpret_cast<int32_t*>(elem + 0xC4);

            int64_t  stack_keys[32];
            int64_t* keys = stack_keys;
            int32_t  keys_cap = 32;
            bool     keys_ok = true;
            if (arr_sz > 32) {
                if (t_sup_c2_keys.Ensure(static_cast<size_t>(arr_sz + cons_cnt))) {
                    keys     = t_sup_c2_keys.data;
                    keys_cap = static_cast<int32_t>(t_sup_c2_keys.cap);
                } else {
                    keys_ok = false;
                }
            }
            if (keys_ok) {
                for (int32_t i = 0; i < arr_sz; ++i) {
                    const uint32_t etag = *reinterpret_cast<const uint32_t*>(arr_data + static_cast<size_t>(i) * 0x30u);
                    keys[i] = CanonicalTagKey64(etag, tag_to_idx);
                }
            }

            const uint8_t* const cons_end = cons + static_cast<int64_t>(cons_cnt) * 0x28;
            for (; cons != cons_end; cons += 0x28) {
                const uint32_t raw_tag = *reinterpret_cast<const uint32_t*>(cons + 0x04);
                const int64_t  ckey    = CanonicalTagKey64(raw_tag, tag_to_idx);

                int32_t found_idx = -1;
                if (keys_ok) {
                    for (int32_t i = 0; i < arr_sz; ++i) {
                        if (keys[i] == ckey) {
                            found_idx = i;
                            break;
                        }
                    }
                } else {
                    for (int32_t i = 0; i < arr_sz; ++i) {
                        const uint32_t etag = *reinterpret_cast<const uint32_t*>(arr_data + static_cast<size_t>(i) * 0x30u);
                        if (CanonicalTagKey64(etag, tag_to_idx) == ckey) {
                            found_idx = i;
                            break;
                        }
                    }
                }

                uint8_t* slot = nullptr;
                if (found_idx >= 0) {
                    slot = arr_data + static_cast<size_t>(found_idx) * 0x30u;
                } else {
                    if (arr_sz == arr_cap) {
                        int32_t new_cap = static_cast<int32_t>(static_cast<float>(arr_cap) * 1.5f);
                        if (arr_sz + 1 > new_cap) new_cap = arr_sz + 1;
                        void* const alloc = *reinterpret_cast<void* const*>(elem + 0xC8);
                        const auto vtbl   = *reinterpret_cast<const uintptr_t* const*>(alloc);
                        auto* const new_buf = static_cast<uint8_t*>(
                            reinterpret_cast<FnAlloc>(vtbl[1])(alloc, static_cast<size_t>(new_cap) * 0x30u, 8u));
                        uint8_t* const dst = new_buf + static_cast<size_t>(arr_sz) * 0x30u;
                        *reinterpret_cast<uint32_t*>(dst + 0x00) = raw_tag;
                        *reinterpret_cast<uint32_t*>(dst + 0x04) = 0u;
                        *reinterpret_cast<int64_t*>(dst + 0x08)  = 0LL;
                        *reinterpret_cast<int64_t*>(dst + 0x10)  = 0LL;
                        *reinterpret_cast<int64_t*>(dst + 0x18)  = 0LL;
                        *reinterpret_cast<int64_t*>(dst + 0x20)  = kE2FixedOne;
                        *reinterpret_cast<int64_t*>(dst + 0x28)  = 0LL;
                        if (arr_sz > 0) {
                            std::memcpy(new_buf, arr_data, static_cast<size_t>(arr_sz) * 0x30u);
                        }
                        *reinterpret_cast<int32_t*>(elem + 0xC4) = 0;
                        if (arr_data != nullptr) {
                            reinterpret_cast<FnDealloc>(vtbl[2])(alloc, arr_data);
                        }
                        arr_data = new_buf;
                        arr_cap  = new_cap;
                        *reinterpret_cast<uint8_t**>(elem + 0xB8) = arr_data;
                        *reinterpret_cast<int32_t*>(elem + 0xC0)  = arr_cap;
                        *reinterpret_cast<int32_t*>(elem + 0xC4)  = arr_sz + 1;
                    } else {
                        uint8_t* const dst = arr_data + static_cast<size_t>(arr_sz) * 0x30u;
                        *reinterpret_cast<uint32_t*>(dst + 0x00) = raw_tag;
                        *reinterpret_cast<uint32_t*>(dst + 0x04) = 0u;
                        *reinterpret_cast<int64_t*>(dst + 0x08)  = 0LL;
                        *reinterpret_cast<int64_t*>(dst + 0x10)  = 0LL;
                        *reinterpret_cast<int64_t*>(dst + 0x18)  = 0LL;
                        *reinterpret_cast<int64_t*>(dst + 0x20)  = kE2FixedOne;
                        *reinterpret_cast<int64_t*>(dst + 0x28)  = 0LL;
                        *reinterpret_cast<int32_t*>(elem + 0xC4) = arr_sz + 1;
                    }
                    if (keys_ok) {
                        if (arr_sz >= keys_cap) {
                            const size_t want = static_cast<size_t>(arr_sz) + 32u;
                            if (t_sup_c2_keys.Ensure(want)) {
                                if (keys == stack_keys) {
                                    std::memcpy(t_sup_c2_keys.data, stack_keys, static_cast<size_t>(arr_sz) * sizeof(int64_t));
                                }
                                keys     = t_sup_c2_keys.data;
                                keys_cap = static_cast<int32_t>(t_sup_c2_keys.cap);
                            } else {
                                keys_ok = false;
                            }
                        }
                        if (keys_ok) {
                            keys[arr_sz] = ckey;
                        }
                    }
                    slot = arr_data + static_cast<size_t>(arr_sz) * 0x30u;
                    ++arr_sz;
                }

                const int64_t cval  = *reinterpret_cast<const int64_t*>(cons + 0x18);
                const int64_t delta = MulDiv100kMagicExact(ratio, cval);
                *reinterpret_cast<int64_t*>(slot + 0x08) += delta;
            }
        }

        const int64_t base_v = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(elem + 0x90));
        const int64_t tmp    = static_cast<int64_t>(static_cast<uint64_t>(base_v) * static_cast<uint64_t>(mul_val));
        const int64_t scaled = static_cast<int64_t>(static_cast<uint64_t>(tmp) * 100000ULL);
        const int64_t hi     = __mulh(scaled, 0x29F16B11C6D1E109LL);
        const int64_t s      = hi >> 14;
        const int64_t local_factor = (s + static_cast<int64_t>(static_cast<uint64_t>(s) >> 63)) + kE2FixedOne;

        SupCtry2HelperCtx ctx{ tag_ptr, elem, self, &local_factor };
        uint8_t* slot = *reinterpret_cast<uint8_t**>(elem + 0xB8);
        const int32_t final_sz = *reinterpret_cast<const int32_t*>(elem + 0xC4);
        uint8_t* const slot_end = slot + static_cast<int64_t>(final_sz) * 0x30;
        for (; slot != slot_end; slot += 0x30) {
            g_fn_sup_ctry2_helper(&ctx, slot);
        }
    }

    if (local_fast) {
        t_e2_sup_c2_batch += local_fast;
        if (t_e2_sup_c2_batch >= 64u) {
            g_e2_sup_ctry2_fast.fetch_add(t_e2_sup_c2_batch, std::memory_order_relaxed);
            t_e2_sup_c2_batch = 0u;
        }
    }
}

thread_local uint32_t t_e2_eq_chain_batch = 0u;

__declspec(noinline) uint8_t __fastcall EquipValidChainSlow(
    const uint8_t* cur, void* country) noexcept {
    alignas(16) uint8_t scope[0xB0];
    g_fn_eq_scope_ctor(scope);
    g_fn_eq_scope_set_ctry(scope, country, 1u);

    uint8_t ok = 1u;
    using FnTrigEval = uint8_t(__fastcall*)(const uint8_t* trig, void* scope);
    for (uint32_t guard = 0u; guard < 128u; ++guard) {
        const uint8_t* const trig = *reinterpret_cast<const uint8_t* const*>(cur + 0x5E0);
        if (trig && *reinterpret_cast<const int32_t*>(trig + 0x14) != 0) {
            const auto vtbl = *reinterpret_cast<const uintptr_t* const*>(trig);
            if (!reinterpret_cast<FnTrigEval>(vtbl[3])(trig, scope)) {
                ok = 0u;
                break;
            }
        }
        const uint8_t* next = *reinterpret_cast<const uint8_t* const*>(cur + 0x548);
        if (next && next != cur) {
            cur = next;
            continue;
        }
        next = *reinterpret_cast<const uint8_t* const*>(cur + 0x540);
        if (next && next != cur) {
            cur = next;
            continue;
        }
        break;
    }

    g_fn_eq_scope_dtor(scope);
    return ok;
}

uint8_t __fastcall DetourEquipValidChain(const uint8_t* equip, void* country) noexcept {
    const uint8_t* cur = equip;
    if (!cur) return 0u;
    for (uint32_t guard = 0u; guard < 128u; ++guard) {
        const uint8_t* const trig = *reinterpret_cast<const uint8_t* const*>(cur + 0x5E0);
        if (trig && *reinterpret_cast<const int32_t*>(trig + 0x14) != 0) {
            return EquipValidChainSlow(cur, country);
        }
        const uint8_t* next = *reinterpret_cast<const uint8_t* const*>(cur + 0x548);
        if (next && next != cur) {
            cur = next;
            continue;
        }
        next = *reinterpret_cast<const uint8_t* const*>(cur + 0x540);
        if (next && next != cur) {
            cur = next;
            continue;
        }
        break;
    }
    if (++t_e2_eq_chain_batch >= 64u) {
        g_e2_eq_chain_fast.fetch_add(t_e2_eq_chain_batch, std::memory_order_relaxed);
        t_e2_eq_chain_batch = 0u;
    }
    return 1u;
}

thread_local uint32_t t_e2_str_ratio_batch = 0u;

__forceinline int64_t CalcStrengthRatioExact(int64_t cur, int64_t max_val, bool& fast_hit) noexcept {
    if (max_val <= 0LL) {
        fast_hit = true;
        return 0LL;
    }
    if (cur == 0LL) {
        fast_hit = true;
        return 0LL;
    }
    if (cur >= max_val && cur <= kE2SafeMulLimit) {
        fast_hit = true;
        return kE2FixedOne;
    }
    if (static_cast<uint64_t>(cur) + 0x7FFFFFFFFFFFFFFEULL > 0xFFFFFFFFFFFFFFFCULL) {
        fast_hit = true;
        return kE2FixedOne;
    }
    fast_hit = false;
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(cur) * 100000ULL);
    const int64_t q    = prod / max_val;
    return (q < kE2FixedOne) ? q : kE2FixedOne;
}

int64_t* __fastcall DetourCalcStrengthRatio(const uint8_t* obj, int64_t* out) noexcept {
    const int64_t max_val = *reinterpret_cast<const int64_t*>(obj + 0x150);
    const int64_t cur     = (max_val > 0LL) ? *reinterpret_cast<const int64_t*>(obj + 0x38) : 0LL;
    bool fast_hit = false;
    *out = CalcStrengthRatioExact(cur, max_val, fast_hit);
    if (fast_hit && ++t_e2_str_ratio_batch >= 256u) {
        g_e2_str_ratio_fast.fetch_add(t_e2_str_ratio_batch, std::memory_order_relaxed);
        t_e2_str_ratio_batch = 0u;
    }
    return out;
}

uint32_t InstallOpenListIdivPatches(uintptr_t host_base, const uint32_t sites[5]) noexcept {
    static constexpr uint8_t kExpR14[29] = {
        0x41, 0x8D, 0x46, 0x01, 0x85, 0xC0, 0x79, 0x0E,
        0xF7, 0xD8, 0x99, 0x41, 0xF7, 0xFF, 0x45, 0x8B, 0xF7, 0x44, 0x2B, 0xF2, 0xEB, 0x07,
        0x99, 0x41, 0xF7, 0xFF, 0x44, 0x8B, 0xF2
    };
    static constexpr uint8_t kPatR14[29] = {
        0x41, 0xFF, 0xC6,
        0x45, 0x39, 0xFE,
        0x31, 0xC0,
        0x44, 0x0F, 0x44, 0xF0,
        // Canonical 9B + 8B multi-byte NOPs (D1-OPT-06)
        0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static constexpr uint8_t kExpEsi[26] = {
        0x8D, 0x46, 0x01, 0x85, 0xC0, 0x79, 0x0D,
        0xF7, 0xD8, 0x99, 0x41, 0xF7, 0xFF, 0x41, 0x8B, 0xF7, 0x2B, 0xF2, 0xEB, 0x06,
        0x99, 0x41, 0xF7, 0xFF, 0x8B, 0xF2
    };
    static constexpr uint8_t kPatEsi[26] = {
        0xFF, 0xC6,
        0x44, 0x39, 0xFE,
        0x31, 0xC0,
        0x0F, 0x44, 0xF0,
        // Canonical 8B + 8B multi-byte NOPs (D1-OPT-06)
        0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const char* const kNames[5] = {
        "HOI4_OpenListWrap0", "HOI4_OpenListWrap1", "HOI4_OpenListWrap2",
        "HOI4_OpenListWrap3", "HOI4_OpenListWrap4"
    };
    const bool is_r14[5] = { true, false, false, true, false };
    uint32_t patched = 0u;
    for (int i = 0; i < 5; ++i) {
        if (!sites[i]) continue;
        const bool ok = is_r14[i]
            ? eng::patch::InstallCodeBytesPatch(kNames[i], host_base + sites[i], kExpR14, kPatR14, sizeof(kExpR14))
            : eng::patch::InstallCodeBytesPatch(kNames[i], host_base + sites[i], kExpEsi, kPatEsi, sizeof(kExpEsi));
        if (ok) ++patched;
    }
    return patched;
}

}

bool TryFormatDynamicVarPrefix(const uint8_t* prefix_sv,
                               void* scope_ctx,
                               char* dst,
                               size_t max_len,
                               size_t& out_len) noexcept {
    if (!prefix_sv || !dst || max_len < 24u) return false;

    int64_t fp = 0LL;
    if (prefix_sv[9] != 0u) {
        fp = *reinterpret_cast<const int64_t*>(prefix_sv + 0x40);
    } else if (g_ctx.eval_sv_fn != nullptr) {
        g_ctx.eval_sv_fn(prefix_sv, &fp, scope_ctx, nullptr, 0u);
    } else {
        return false;
    }

    const uint64_t tag_hi = static_cast<uint64_t>(fp) & 0xFFFFFFFFF0000000ULL;

    if (tag_hi == 0x0000000040000000ULL) {
        const uint8_t* const mgr = g_country_tag_mgr_slot ? *g_country_tag_mgr_slot : nullptr;
        const uint8_t* const gs  = g_ctx.gamestate_slot ? *g_ctx.gamestate_slot : nullptr;
        if (!mgr || !gs || !g_ctx.off_gs_tag_to_idx || !g_ctx.off_gs_countries) return false;

        const uint32_t raw3 = static_cast<uint32_t>(fp) & 0x0FFFFFFFu;
        if ((raw3 & 0x0F000000u) != 0u) return false;
        char tag_buf[4]{
            static_cast<char>(raw3 & 0xFFu),
            static_cast<char>((raw3 >> 8) & 0xFFu),
            static_cast<char>((raw3 >> 16) & 0xFFu),
            '\0'
        };
        size_t tag_len = 0u;
        while (tag_len < 3u && tag_buf[tag_len] != '\0') ++tag_len;
        if (tag_len == 0u || (tag_len < 3u && (raw3 >> (tag_len * 8u)) != 0u)) return false;

        const uint8_t* const node = algo::MsvcUnorderedMapFindFnv1a(
            mgr + 0x48, tag_buf, static_cast<uint64_t>(tag_len));
        if (!node) return false;

        const int32_t raw_id = *reinterpret_cast<const int32_t*>(node + 0x30);
        const int32_t* const resolved_tbl = *reinterpret_cast<const int32_t* const*>(mgr + 0x30);
        if (!resolved_tbl || raw_id <= 0 || raw_id >= *reinterpret_cast<const int32_t*>(mgr + 0x3C)) return false;

        const int32_t resolved_id = resolved_tbl[raw_id];
        if (resolved_id <= 0) return false;

        const int32_t t2i_cnt  = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_tag_to_idx + 0x0Cu);
        const int32_t ctry_cnt = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_countries + 0x0Cu);
        const int32_t tstr_cnt = *reinterpret_cast<const int32_t*>(gs + 0x364);
        const int32_t* const t2i = *reinterpret_cast<const int32_t* const*>(gs + g_ctx.off_gs_tag_to_idx);
        const uint8_t* const* const countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_ctx.off_gs_countries);
        if (!t2i || !countries || resolved_id >= t2i_cnt || resolved_id >= tstr_cnt) return false;

        const int32_t cidx = t2i[resolved_id];
        if (cidx < 0 || cidx >= ctry_cnt) return false;

        const uint8_t* const ctry = countries[cidx];
        if (!ctry || *reinterpret_cast<const int32_t*>(ctry + 0x484) <= 0) return false;

        const uint8_t* const tag_strs = *reinterpret_cast<const uint8_t* const*>(gs + 0x358);
        if (!tag_strs) return false;
        const uint8_t* const tstr = tag_strs + static_cast<int64_t>(resolved_id) * 32LL;
        const uint64_t slen = *reinterpret_cast<const uint64_t*>(tstr + 0x10);
        if (slen == 0ULL || slen > 16ULL || slen > max_len) return false;
        const uint64_t scap = *reinterpret_cast<const uint64_t*>(tstr + 0x18);
        const char* const sptr = (scap > 0xFu)
            ? *reinterpret_cast<const char* const*>(tstr)
            : reinterpret_cast<const char*>(tstr);
        if (!sptr) return false;
        algo::CopyAsciiLower(dst, sptr, static_cast<size_t>(slen));
        out_len = static_cast<size_t>(slen);
        return true;
    }

    if (tag_hi == 0xFFFFFFFFC0000000ULL) {
        const uint8_t* const gs = g_ctx.gamestate_slot ? *g_ctx.gamestate_slot : nullptr;
        if (!gs) return false;
        const int32_t sid = static_cast<int32_t>(static_cast<uint32_t>(fp) & 0x0FFFFFFFu);
        const void* const* const states = *reinterpret_cast<const void* const* const*>(gs + 0x2C8);
        if (states && sid >= 1 && sid < *reinterpret_cast<const int32_t*>(gs + 0x2D4) &&
            states[sid] != nullptr) {
            out_len = algo::FormatInt32Decimal(dst, sid);
            return true;
        }
        return false;
    }

    if (fp >= 0LL && tag_hi == 0ULL) {
        const int64_t whole = FixedDiv100k(fp);
        const int32_t frac  = static_cast<int32_t>(fp - whole * 100000LL);
        size_t n = algo::FormatUInt32Decimal(dst, static_cast<uint32_t>(whole));
        if (frac != 0) {
            dst[n++] = '_';
            n += algo::FormatUInt32Decimal(dst + n, static_cast<uint32_t>(frac));
        }
        out_len = n;
        return true;
    }

    return false;
}

struct ProdVtblCastEntry {
    uintptr_t vtbl    = 0u;
    intptr_t  delta   = 0;
    uint8_t   matched = 0u;
};

struct ProdVtblCastCache {
    ProdVtblCastEntry entries[8]{};
    uint32_t          count = 0u;
};
thread_local ProdVtblCastCache t_prod_vtc;

__forceinline uint8_t* FastCastGenToBldProdLine(void* line, uint64_t& local_vtc_hits) noexcept {
    if (!line) return nullptr;
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(line);
    const uint32_t n = t_prod_vtc.count;
    for (uint32_t i = 0u; i < n; ++i) {
        if (t_prod_vtc.entries[i].vtbl == vtbl) {
            ++local_vtc_hits;
            if (!t_prod_vtc.entries[i].matched) return nullptr;
            return reinterpret_cast<uint8_t*>(
                reinterpret_cast<uintptr_t>(line) + static_cast<uintptr_t>(t_prod_vtc.entries[i].delta));
        }
    }
    void* const res = g_fn_prod_rtdyncast(line, 0, g_prod_td_src, g_prod_td_dst, 0);
    if (n < 8u) {
        ProdVtblCastEntry& e = t_prod_vtc.entries[n];
        e.vtbl    = vtbl;
        e.matched = res ? 1u : 0u;
        e.delta   = res ? static_cast<intptr_t>(reinterpret_cast<uintptr_t>(res) - reinterpret_cast<uintptr_t>(line)) : 0;
        t_prod_vtc.count = n + 1u;
    }
    return reinterpret_cast<uint8_t*>(res);
}

void __fastcall DetourProdHourlyUpdate(uint8_t* prod) noexcept {
    const int64_t q0 = FixedDiv100k(*reinterpret_cast<const int64_t*>(prod + 0x390));
    const int32_t diff32 = static_cast<int32_t>(q0) - *reinterpret_cast<const int32_t*>(prod + 0x3C8);
    const int64_t scaled = static_cast<int64_t>(static_cast<uint64_t>(static_cast<int64_t>(diff32) * 100000LL) *
                                                static_cast<uint64_t>(*g_prod_scale_global));
    const int64_t r8  = FixedDiv100k(scaled);
    const int64_t rdx = FixedDiv100k(r8);
    const int64_t rem = r8 - rdx * 100000LL;
    int32_t lim = static_cast<int32_t>(rdx) + (rem > 0LL ? 1 : 0);
    const int32_t cur4c8 = *reinterpret_cast<const int32_t*>(prod + 0x4C8);
    if (cur4c8 < lim) lim = cur4c8;
    *reinterpret_cast<int32_t*>(prod + 0x4C8) = lim;

    void* stack_buf[64];
    struct HeapPtrBuf {
        void** data = nullptr;
        size_t cap  = 0u;
        ~HeapPtrBuf() noexcept { std::free(data); }
        bool Grow(size_t need) noexcept {
            size_t nc = cap ? (cap << 1u) : 128u;
            while (nc < need) nc <<= 1u;
            auto** const p = static_cast<void**>(std::realloc(data, nc * sizeof(void*)));
            if (!p) return false;
            data = p;
            cap  = nc;
            return true;
        }
    } heap_buf{};
    void** invalid_ptr = stack_buf;
    int32_t invalid_cnt = 0;

    uint8_t* const* const lines = *reinterpret_cast<uint8_t* const* const*>(prod + 0x58);
    const int32_t num_lines     = *reinterpret_cast<const int32_t*>(prod + 0x64);
    uint64_t local_memo_hits = 0u;

    if (num_lines > 0 && lines) {
        struct EqMemoSlot {
            const void* eq    = nullptr;
            uint8_t     valid = 0u;
        };
        EqMemoSlot memo[16]{};
        const uint8_t* const ctry_tag = *reinterpret_cast<const uint8_t* const*>(prod + 0x2A8) + 8;

        for (int32_t i = 0; i < num_lines; ++i) {
            uint8_t* const line = lines[i];
            const void* const eq = *reinterpret_cast<const void* const*>(line + 0x88);
            const size_t slot_idx = static_cast<size_t>((reinterpret_cast<uintptr_t>(eq) * 0x9E3779B97F4A7C15ULL) >> 60u);
            uint8_t valid = 0u;
            if (eq != nullptr && memo[slot_idx].eq == eq) {
                valid = memo[slot_idx].valid;
                ++local_memo_hits;
            } else {
                valid = g_fn_prod_eq_valid(eq, ctry_tag);
                if (eq != nullptr) {
                    memo[slot_idx].eq    = eq;
                    memo[slot_idx].valid = valid;
                }
            }
            if (!valid) {
                if (invalid_cnt < 64 && heap_buf.data == nullptr) {
                    stack_buf[invalid_cnt++] = line;
                } else {
                    if (heap_buf.data == nullptr) {
                        if (!heap_buf.Grow(static_cast<size_t>(invalid_cnt) + 1u)) {
                            if (g_orig_prod_hourly_update) {
                                g_orig_prod_hourly_update(prod);
                            }
                            return;
                        }
                        std::memcpy(heap_buf.data, stack_buf, static_cast<size_t>(invalid_cnt) * sizeof(void*));
                    } else if (static_cast<size_t>(invalid_cnt) >= heap_buf.cap) {
                        if (!heap_buf.Grow(static_cast<size_t>(invalid_cnt) + 1u)) {
                            if (g_orig_prod_hourly_update) {
                                g_orig_prod_hourly_update(prod);
                            }
                            return;
                        }
                    }
                    heap_buf.data[invalid_cnt++] = line;
                    invalid_ptr = heap_buf.data;
                }
            }
        }
    }

    if (local_memo_hits > 0u) {
        thread_local uint64_t tl_prod_memo = 0u;
        tl_prod_memo += local_memo_hits;
        if (tl_prod_memo >= 64u) {
            g_e3_prod_memo_hits.fetch_add(tl_prod_memo, std::memory_order_relaxed);
            tl_prod_memo = 0u;
        }
    }

    struct PtrSpan {
        void** begin;
        void** end;
    };
    const PtrSpan span{ invalid_cnt > 0 ? invalid_ptr : nullptr,
                        invalid_cnt > 0 ? (invalid_ptr + invalid_cnt) : nullptr };
    g_fn_prod_remove_lines(prod, &span, 0u);

    if (prod[0x4C0] != 0u) {
        g_fn_prod_ee2d10(prod);
        prod[0x4C0] = 0u;
        g_fn_prod_ee7e60(prod);
    } else {
        g_fn_prod_ee7e60(prod);
        g_fn_prod_ee3510(prod, 1u);
    }

    const int32_t bld_cnt = *reinterpret_cast<const int32_t*>(prod + 0x7C);
    uint64_t local_vtc_hits = 0u;
    for (int64_t idx = static_cast<int64_t>(bld_cnt) - 1; idx >= 0; --idx) {
        void* const raw_line = (*reinterpret_cast<void* const* const*>(prod + 0x70))[idx];
        uint8_t* const bld_line = FastCastGenToBldProdLine(raw_line, local_vtc_hits);
        if (!bld_line) continue;

        uint8_t* const rsi = *reinterpret_cast<uint8_t* const*>(bld_line + 0x78);
        void* const r15    = g_fn_prod_get_tag(rsi);
        void* const r8_obj = *reinterpret_cast<void* const*>(rsi + 0x1E0);
        void* const ctry   = *reinterpret_cast<void* const*>(prod + 0x2A8);
        if (g_fn_prod_can_build(ctry, r15, r8_obj) != 0u) continue;

        using FnGetAssigned = int32_t(__fastcall*)(void*);
        const auto get_assigned = (*reinterpret_cast<const FnGetAssigned* const*>(bld_line))[0xA8u / 8u];
        const int32_t r14d = get_assigned(bld_line);
        g_fn_prod_remove_bld(prod, bld_line);
        if (r14d != 0) {
            uint8_t* const ctry2 = g_fn_prod_get_ctry(r15);
            void* const prod2    = *reinterpret_cast<void* const*>(ctry2 + 0xF68);
            alignas(16) uint8_t tmp_out[64]{};
            void* const key_ptr  = g_fn_prod_make_key(rsi, tmp_out);
            g_fn_prod_add_bld(prod2, 1u, key_ptr, r14d, 1u, 0u);
        }
    }
    if (local_vtc_hits > 0u) {
        thread_local uint64_t tl_prod_vtc = 0u;
        tl_prod_vtc += local_vtc_hits;
        if (tl_prod_vtc >= 64u) {
            g_e3_prod_vtc_hits.fetch_add(tl_prod_vtc, std::memory_order_relaxed);
            tl_prod_vtc = 0u;
        }
    }
}

bool ValidateAndBindProdHourlyUpdate(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_prod_hourly_update || s.near_prod_hourly_update < 5u) return false;
    const uintptr_t fn_va = host_base + s.rva_prod_hourly_update;
    constexpr size_t kScanLen = 0x390u;

    uint8_t probe[kScanLen]{};
    if (!eng::patch::SafeReadBytes(fn_va, probe, kScanLen)) return false;

    uintptr_t scale_global = 0u;
    uintptr_t td_src       = 0u;
    uintptr_t td_dst       = 0u;
    struct CallRec { size_t off; uintptr_t tgt; };
    std::vector<CallRec> calls;
    calls.reserve(16u);

    for (size_t off = 0u; off + 5u < kScanLen;) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(probe + off, kScanLen - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = probe + off;

        if (!scale_global && ins.len == 8u &&
            p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0xAFu && p[3] == 0x0Du) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 4u, 4u);
            scale_global = (fn_va + off + 8u) + static_cast<ptrdiff_t>(disp);
        }

        if (!td_dst && ins.len == 7u && p[0] == 0x4Cu && p[1] == 0x8Du && p[2] == 0x0Du &&
            off + 14u <= kScanLen && p[7] == 0x4Cu && p[8] == 0x8Du && p[9] == 0x05u) {
            int32_t d9 = 0, d8 = 0;
            std::memcpy(&d9, p + 3u, 4u);
            std::memcpy(&d8, p + 10u, 4u);
            td_dst = (fn_va + off + 7u) + static_cast<ptrdiff_t>(d9);
            td_src = (fn_va + off + 14u) + static_cast<ptrdiff_t>(d8);
        }

        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            calls.push_back(CallRec{ off, tgt });
        }
        off += ins.len;
    }

    if (!scale_global || !td_src || !td_dst || calls.size() < 14u) return false;
    if (calls[4].tgt != calls[5].tgt) return false;

    if (commit) {
        g_prod_scale_global    = reinterpret_cast<const int64_t*>(scale_global);
        g_prod_td_src          = reinterpret_cast<void*>(td_src);
        g_prod_td_dst          = reinterpret_cast<void*>(td_dst);
        g_fn_prod_eq_valid     = reinterpret_cast<FnProdEqValid>(calls[0].tgt);
        g_fn_prod_remove_lines = reinterpret_cast<FnProdRemoveLines>(calls[2].tgt);
        g_fn_prod_ee2d10       = reinterpret_cast<FnProdVoid>(calls[3].tgt);
        g_fn_prod_ee7e60       = reinterpret_cast<FnProdVoid>(calls[4].tgt);
        g_fn_prod_ee3510       = reinterpret_cast<FnProdFlag>(calls[6].tgt);
        g_fn_prod_rtdyncast    = reinterpret_cast<FnRTDynamicCast>(calls[7].tgt);
        g_fn_prod_get_tag      = reinterpret_cast<FnProdGetTag>(calls[8].tgt);
        g_fn_prod_can_build    = reinterpret_cast<FnProdCanBuild>(calls[9].tgt);
        g_fn_prod_remove_bld   = reinterpret_cast<FnProdRemoveBld>(calls[10].tgt);
        g_fn_prod_get_ctry     = reinterpret_cast<FnProdGetCtry>(calls[11].tgt);
        g_fn_prod_make_key     = reinterpret_cast<FnProdMakeKey>(calls[12].tgt);
        g_fn_prod_add_bld      = reinterpret_cast<FnProdAddBld>(calls[13].tgt);
    }
    return true;
}

struct SfcOutItem16 {
    void*   node_ptr;
    int64_t val;
};
static_assert(sizeof(SfcOutItem16) == 16u, "SfcOutItem16 must be 16B");

__forceinline void SfcPushBack(uint8_t* out_arr, void* node_ptr, int64_t val, float grow_factor) noexcept {
    int32_t size = *reinterpret_cast<int32_t*>(out_arr + 0x0C);
    int32_t cap  = *reinterpret_cast<int32_t*>(out_arr + 0x08);
    auto* data   = *reinterpret_cast<SfcOutItem16**>(out_arr + 0x00);
    if (size == cap) {
        int32_t new_cap = static_cast<int32_t>(static_cast<float>(cap) * grow_factor);
        if (size + 1 > new_cap) new_cap = size + 1;
        void* const alloc = *reinterpret_cast<void**>(out_arr + 0x10);
        using FnAlloc = void*(__fastcall*)(void*, size_t, size_t);
        using FnFree  = void(__fastcall*)(void*, void*);
        const auto vtbl = *reinterpret_cast<void* const* const*>(alloc);
        auto* const new_buf = reinterpret_cast<SfcOutItem16*>(
            reinterpret_cast<FnAlloc>(vtbl[1])(alloc, static_cast<size_t>(new_cap) * 16u, 8u));
        new_buf[size].node_ptr = node_ptr;
        new_buf[size].val      = val;
        if (size > 0 && data) {
            std::memcpy(new_buf, data, static_cast<size_t>(size) * 16u);
        }
        *reinterpret_cast<int32_t*>(out_arr + 0x0C) = 0;
        reinterpret_cast<FnFree>(vtbl[2])(alloc, data);
        *reinterpret_cast<SfcOutItem16**>(out_arr + 0x00) = new_buf;
        *reinterpret_cast<int32_t*>(out_arr + 0x08)       = new_cap;
        *reinterpret_cast<int32_t*>(out_arr + 0x0C)       = size + 1;
    } else {
        data[size].node_ptr = node_ptr;
        data[size].val      = val;
        *reinterpret_cast<int32_t*>(out_arr + 0x0C) = size + 1;
    }
}

int64_t* __fastcall DetourSupplyFlowCollect(int64_t* out_sum, void* /*unused_rdx*/, void* country, uint8_t* out_arr) {
    *out_sum = 0LL;
    const auto* const ctry_tag = reinterpret_cast<const uint8_t*>(country) + 8;
    const uint8_t* const lists = g_fn_sfc_get_lists(country);
    const int64_t mul          = *g_sfc_mul_slot;
    const float grow_factor    = *g_sfc_grow_factor;

    const int32_t cnt1 = *reinterpret_cast<const int32_t*>(lists + 0x1C);
    const int32_t cnt2 = *reinterpret_cast<const int32_t*>(lists + 0x34);
    if (cnt1 <= 0 && cnt2 <= 0) {
        IncE3SupplyFlowFast();
        return out_sum;
    }

    const uint32_t raw_tag = *reinterpret_cast<const uint32_t*>(ctry_tag);
    const int64_t ctry_idx = (raw_tag == 0u) ? 0LL : static_cast<int64_t>(g_fn_sfc_tag_idx(ctry_tag));

    int64_t total_sum = 0LL;
    auto process_list = [&](uint8_t* const* nodes, int32_t count) noexcept {
        if (!nodes) return;
        for (int32_t i = 0; i < count; ++i) {
            if (i + 4 < count && nodes[i + 4] != nullptr) {
                _mm_prefetch(reinterpret_cast<const char*>(nodes[i + 4] + 0x30), _MM_HINT_T0);
            }
            if (i + 2 < count && nodes[i + 2] != nullptr && ctry_idx >= 0) {
                const uint8_t* const* const pf_tbl = *reinterpret_cast<const uint8_t* const* const*>(nodes[i + 2] + 0x30);
                if (pf_tbl != nullptr) {
                    const uint8_t* const pf_r8 = pf_tbl[ctry_idx];
                    if (pf_r8 != nullptr) {
                        _mm_prefetch(reinterpret_cast<const char*>(pf_r8), _MM_HINT_T0);
                        _mm_prefetch(reinterpret_cast<const char*>(pf_r8 + 0xE0), _MM_HINT_T0);
                    }
                }
            }
            uint8_t* const node = nodes[i];
            if (!node) continue;
            const uint8_t* const* const tbl = *reinterpret_cast<const uint8_t* const* const*>(node + 0x30);
            if (!tbl || ctry_idx < 0) continue;
            const uint8_t* const r8 = tbl[ctry_idx];
            if (!r8 || r8[0x1E] == 0u) continue;
            int64_t rbx = *reinterpret_cast<const int64_t*>(r8 + 0xE0);
            if (rbx <= 0LL) continue;
            const int64_t v1 = FixedDiv100k(static_cast<int64_t>(
                static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(r8 + 0xE8)) *
                static_cast<uint64_t>(mul)));
            const int64_t v2 = FixedDiv100k(static_cast<int64_t>(
                static_cast<uint64_t>(v1) *
                static_cast<uint64_t>(*reinterpret_cast<const int64_t*>(r8 + 0x30))));
            if (v2 < rbx) rbx = v2;
            SfcPushBack(out_arr, node, rbx, grow_factor);
            total_sum += rbx;
        }
    };

    if (cnt1 > 0) {
        process_list(*reinterpret_cast<uint8_t* const* const*>(lists + 0x10), cnt1);
    }
    if (cnt2 > 0) {
        process_list(*reinterpret_cast<uint8_t* const* const*>(lists + 0x28), cnt2);
    }

    *out_sum = total_sum;
    IncE3SupplyFlowFast();
    return out_sum;
}

bool ValidateAndBindSupplyFlowCollect(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_supply_flow_collect || s.near_supply_flow_collect < 5u) return false;
    const uintptr_t fn_va = host_base + s.rva_supply_flow_collect;
    constexpr size_t kScanLen = 0x360u;

    uint8_t probe[kScanLen]{};
    if (!eng::patch::SafeReadBytes(fn_va, probe, kScanLen)) return false;

    uintptr_t fn_lists1 = 0u, fn_lists2 = 0u;
    uintptr_t fn_tag1   = 0u, fn_tag2   = 0u;
    uintptr_t mul1      = 0u, mul2      = 0u;
    uintptr_t grow_ptr  = 0u;
    bool has_magic      = false;
    std::vector<uintptr_t> calls;

    for (size_t off = 0u; off + 5u < kScanLen;) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(probe + off, kScanLen - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = probe + off;

        if (!grow_ptr && ins.len == 8u &&
            p[0] == 0xF3u && p[1] == 0x0Fu && p[2] == 0x10u && p[3] == 0x35u) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 4u, 4u);
            grow_ptr = (fn_va + off + 8u) + static_cast<ptrdiff_t>(disp);
        }

        if (!has_magic && ins.len == 10u && p[0] == 0x48u && p[1] == 0xBDu) {
            uint64_t imm = 0u;
            std::memcpy(&imm, p + 2u, 8u);
            if (imm == 0x29F16B11C6D1E109ULL) has_magic = true;
        }

        if (ins.len == 8u && p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0xAFu && p[3] == 0x0Du) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 4u, 4u);
            const uintptr_t m = (fn_va + off + 8u) + static_cast<ptrdiff_t>(disp);
            if (!mul1) mul1 = m;
            else if (!mul2) mul2 = m;
        }

        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            calls.push_back(tgt);
        }
        off += ins.len;
    }

    if (!has_magic || !grow_ptr || !mul1 || mul1 != mul2 || calls.size() < 5u) return false;
    fn_lists1 = calls[0];
    fn_tag1   = calls[1];
    fn_lists2 = calls[3];
    fn_tag2   = calls[4];
    if (fn_lists1 != fn_lists2 || fn_tag1 != fn_tag2) return false;

    if (commit) {
        g_fn_sfc_get_lists = reinterpret_cast<FnSfcGetLists>(fn_lists1);
        g_fn_sfc_tag_idx   = reinterpret_cast<FnSfcTagIdx>(fn_tag1);
        g_sfc_mul_slot     = reinterpret_cast<const int64_t*>(mul1);
        g_sfc_grow_factor  = reinterpret_cast<const float*>(grow_ptr);
    }
    return true;
}

void* __fastcall DetourArenaAlloc40Zero(uint8_t** arena_slot, void** out_span, int32_t count) {
    if (g_arena_assert_enabled && *g_arena_assert_enabled != 0u && g_orig_arena_alloc40_zero) {
        return g_orig_arena_alloc40_zero(arena_slot, out_span, count);
    }
    uint8_t* const arena = *arena_slot;
    const int64_t n = static_cast<int64_t>(count);
    const int32_t bytes32 = static_cast<int32_t>(n * 40LL);
    const int64_t old_off = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(arena + 8));
    uint8_t* const ptr = *reinterpret_cast<uint8_t* const*>(arena) + old_off;
    *reinterpret_cast<int32_t*>(arena + 8) = static_cast<int32_t>(old_off + bytes32);
    out_span[0] = ptr;
    out_span[1] = ptr + n * 40LL;
    if (count > 0) {
        std::memset(ptr, 0, static_cast<size_t>(n) * 40u);
    }
    IncE3ArenaZeroFast();
    return out_span;
}

bool ValidateAndBindArenaAlloc40Zero(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_arena_alloc40_zero || s.near_arena_alloc40_zero < 5u || !s.rva_assert_enabled_flag) {
        return false;
    }
    const uintptr_t fn_va = host_base + s.rva_arena_alloc40_zero;
    constexpr size_t kScanLen = 0xE5u;
    uint8_t probe[kScanLen]{};
    if (!eng::patch::SafeReadBytes(fn_va, probe, kScanLen)) return false;

    bool has_mul40 = false;
    bool has_step40 = false;
    bool has_assert_cmp = false;
    const uintptr_t expected_assert = host_base + s.rva_assert_enabled_flag;

    for (size_t off = 0u; off + 4u < kScanLen;) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(probe + off, kScanLen - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = probe + off;
        if (!has_mul40 && off + 6u <= kScanLen &&
            p[0] == 0x8Du && p[1] == 0x34u && p[2] == 0x9Bu &&
            p[3] == 0xC1u && p[4] == 0xE6u && p[5] == 0x03u) {
            has_mul40 = true;
        }
        if (!has_assert_cmp && ins.len == 7u && p[0] == 0x80u && p[1] == 0x3Du && p[6] == 0x00u) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 2u, 4u);
            const uintptr_t tgt = (fn_va + off + 7u) + static_cast<ptrdiff_t>(disp);
            if (tgt == expected_assert) has_assert_cmp = true;
        }
        if (!has_step40 && ins.len == 4u &&
            p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x40u && p[3] == 0x28u) {
            has_step40 = true;
        }
        off += ins.len;
    }
    if (!has_mul40 || !has_step40 || !has_assert_cmp) return false;
    if (commit) {
        g_arena_assert_enabled = reinterpret_cast<const uint8_t*>(expected_assert);
    }
    return true;
}

__forceinline uint8_t* FastSupPtrDeref(uint8_t* const* slot) noexcept {
    if (g_e4_assert_enabled_slot && *g_e4_assert_enabled_slot == 0u) {
        uint8_t* const p = *slot;
        if (p != nullptr) return p;
    }
    return g_fn_e4_sup_deref ? g_fn_e4_sup_deref(slot) : *slot;
}

void __fastcall DetourSupLambdaSort(void* task_wrap) {
    auto* const ctx = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step = (stride > 0) ? stride : 1;
    if (total >= 128) {
        int32_t want = total >> 6;
        if (want > 64) want = 64;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    const auto* const cap_ptr = reinterpret_cast<const uint8_t* const* const*>(ctx + 0x28);
    const bool direct_sort = (g_orig_sup_node_stable_sort != nullptr);
    uint64_t batches = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        const int32_t rng[2] = { idx, end };
        if (direct_sort) {
            DetourSupplyNodeStableSort(cap_ptr, rng);
        } else {
            g_fn_e4_sup_sort_callee(cap_ptr, rng);
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_e4_sup_lambda_batches.fetch_add(batches, std::memory_order_relaxed);
}

void __fastcall DetourSupLambdaCtryProv(void* task_wrap) {
    auto* const ctx = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step = (stride > 0) ? stride : 1;
    if (total >= 128) {
        int32_t want = total >> 6;
        if (want > 32) want = 32;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    const auto* const sys_slot = *reinterpret_cast<const uint8_t* const* const*>(ctx + 0x28);
    const bool direct_c1 = (g_orig_sup_ctry2_prov != nullptr);
    uint64_t batches = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        for (int32_t i = idx; i < end; ++i) {
            const uint8_t* const sys = *sys_slot;
            uint8_t* const* const arr = *reinterpret_cast<uint8_t* const* const*>(sys + 0x108);
            if (i + 1 < end) {
                _mm_prefetch(reinterpret_cast<const char*>(arr[i + 1]), _MM_HINT_T0);
            }
            uint8_t* const elem1 = FastSupPtrDeref(&arr[i]);
            if (direct_c1) {
                DetourSupplyCtry2Prov(elem1);
            } else {
                g_fn_e4_sup_d10_c1(elem1);
            }
            const uint8_t* const sys2 = *sys_slot;
            uint8_t* const* const arr2 = *reinterpret_cast<uint8_t* const* const*>(sys2 + 0x108);
            uint8_t* const elem2 = FastSupPtrDeref(&arr2[i]);
            g_fn_e4_sup_d10_c2(elem2);
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_e4_sup_lambda_batches.fetch_add(batches, std::memory_order_relaxed);
}

void __fastcall DetourSupLambdaCtryUpd(void* task_wrap) {
    auto* const ctx = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step = (stride > 0) ? stride : 1;
    if (total >= 128) {
        int32_t want = total >> 6;
        if (want > 32) want = 32;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    const int32_t* const idx_arr = *reinterpret_cast<const int32_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x28));
    const uint8_t* const sup_sys = *reinterpret_cast<const uint8_t* const*>(ctx + 0x30);
    uint64_t batches = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        for (int32_t i = idx; i < end; ++i) {
            uint8_t* const* const arr = *reinterpret_cast<uint8_t* const* const*>(sup_sys + 0x108);
            const int64_t ci = static_cast<int64_t>(idx_arr[i]);
            if (i + 1 < end) {
                _mm_prefetch(reinterpret_cast<const char*>(arr[idx_arr[i + 1]]), _MM_HINT_T0);
            }
            uint8_t* const elem = FastSupPtrDeref(&arr[ci]);
            uint8_t* const sub  = *reinterpret_cast<uint8_t* const*>(elem + 0x80);
            g_fn_e4_sup_2c0_c(sub, elem);
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_e4_sup_lambda_batches.fetch_add(batches, std::memory_order_relaxed);
}

void __fastcall DetourSupLambdaProvMod(void* task_wrap) {
    auto* const ctx = *reinterpret_cast<uint8_t**>(reinterpret_cast<uint8_t*>(task_wrap) + 8);
    const int32_t stride = *reinterpret_cast<const int32_t*>(ctx + 0x20);
    const int32_t total  = *reinterpret_cast<const int32_t*>(ctx + 0x18);
    int32_t step = (stride > 0) ? stride : 1;
    if (total >= 128) {
        int32_t want = total >> 6;
        if (want > 64) want = 64;
        if (want > step) step = want;
    }

    auto* const counter = reinterpret_cast<std::atomic<int32_t>*>(ctx);
    int32_t idx = counter->fetch_add(step, std::memory_order_acq_rel);
    if (idx >= total) return;

    const int32_t* const idx_arr = *reinterpret_cast<const int32_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x28));
    uint8_t* const dst_base = *reinterpret_cast<uint8_t* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x30) + 0x10);
    const uint8_t* const* const provs = *reinterpret_cast<const uint8_t* const* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x38));
    void* const weather_mgr = *reinterpret_cast<void* const*>(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x40));
    const uint32_t mod_id = g_e4_sup_pm_mod_id;
    uint64_t batches = 0u;

    do {
        ++batches;
        const int32_t end = (idx + step < total) ? (idx + step) : total;
        for (int32_t i = idx; i < end; ++i) {
            const int64_t pid = static_cast<int64_t>(idx_arr[i]);
            if (i + 2 < end) {
                const int64_t pf_pid = static_cast<int64_t>(idx_arr[i + 2]);
                _mm_prefetch(reinterpret_cast<const char*>(provs[pf_pid] + 0xC0), _MM_HINT_T0);
            }
            const uint8_t* const prov = provs[pid];
            int64_t acc = 100000LL;

            if (const uint8_t* const p1 = g_fn_e4_sup_pm_c1(weather_mgr, pid)) {
                int64_t tmp = 0LL;
                const int64_t* const r = g_fn_e4_sup_pm_mod(p1 + 0x10, &tmp, mod_id);
                acc = *r + 100000LL;
            }
            if (const void* const st = *reinterpret_cast<const void* const*>(prov + 0xC0)) {
                int64_t tmp = 0LL;
                const int64_t* const r = g_fn_e4_sup_pm_c2(st, &tmp, prov + 0x188, mod_id, 0ULL, 0u, 0ULL);
                acc += *r;
            }
            if (const uint8_t* const reg = *reinterpret_cast<const uint8_t* const*>(prov + 0xC8)) {
                const int32_t rid = *reinterpret_cast<const int32_t*>(reg + 0x60);
                if (const uint8_t* const p2 = g_fn_e4_sup_pm_c3(weather_mgr, rid)) {
                    int64_t tmp = 0LL;
                    const int64_t* const r = g_fn_e4_sup_pm_mod(p2 + 0x10, &tmp, mod_id);
                    acc += *r;
                }
            }
            if (acc < 10000LL) acc = 10000LL;
            *reinterpret_cast<int64_t*>(dst_base + (pid << 5)) = acc;
        }
        if (end == total) break;
        idx = counter->fetch_add(step, std::memory_order_acq_rel);
    } while (idx < total);

    g_e4_sup_lambda_batches.fetch_add(batches, std::memory_order_relaxed);
}

thread_local uint32_t t_e4_can_produce_batch = 0u;

uint8_t __fastcall DetourProdLineCanProduce(const uint8_t* prod_line, void* tag) noexcept {
    if (!prod_line) return 0u;
    const uint8_t* node = *reinterpret_cast<const uint8_t* const*>(prod_line + 0x3F8u);
    if (!node) return 0u;

    for (uint32_t depth = 0u; depth < 32u; ++depth) {
        const uint8_t* const trig = *reinterpret_cast<const uint8_t* const*>(node + 0x5E0u);
        if (trig && *reinterpret_cast<const int32_t*>(trig + 0x14u) != 0) {
            return g_fn_e4_equip_valid_chain(node, tag);
        }
        const uint8_t* next = *reinterpret_cast<const uint8_t* const*>(node + 0x548u);
        if (next && next != node) {
            node = next;
            continue;
        }
        next = *reinterpret_cast<const uint8_t* const*>(node + 0x540u);
        if (next && next != node) {
            node = next;
            continue;
        }
        if (++t_e4_can_produce_batch >= 64u) {
            g_e4_can_produce_fast.fetch_add(t_e4_can_produce_batch, std::memory_order_relaxed);
            t_e4_can_produce_batch = 0u;
        }
        return 1u;
    }
    return g_fn_e4_equip_valid_chain(node, tag);
}

bool ValidateAndBindSupLambdaSort(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_sup_lambda_sort || s.near_sup_lambda_sort < 5u || !s.rva_sup_node_stable_sort) return false;
    const uintptr_t fn_va = host_base + s.rva_sup_lambda_sort;
    uint8_t fn[0x70]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    const uintptr_t want_sort = host_base + s.rva_sup_node_stable_sort;
    bool has_xadd = false, has_sort_call = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        if (fn[off] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        if (fn[off] == 0xF0u && ins.len >= 3u && fn[off + 1] == 0x0Fu && fn[off + 2] == 0xC1u) has_xadd = true;
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            if (tgt == want_sort) has_sort_call = true;
        }
        off += ins.len;
    }
    if (!has_xadd || !has_sort_call) return false;
    if (commit) {
        g_fn_e4_sup_sort_callee = reinterpret_cast<FnSupNodeStableSort>(want_sort);
    }
    return true;
}

bool ValidateAndBindSupLambdaCtryProv(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_sup_lambda_ctry_prov || s.near_sup_lambda_ctry_prov < 5u ||
        !s.rva_sup_lambda_deref || !s.rva_sup_ctry2_prov || !s.rva_sup_lambda_ctry_prov_c2) {
        return false;
    }
    const uintptr_t fn_va = host_base + s.rva_sup_lambda_ctry_prov;
    uint8_t fn[0xD0]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    const uintptr_t want_deref = host_base + s.rva_sup_lambda_deref;
    const uintptr_t want_c1    = host_base + s.rva_sup_ctry2_prov;
    const uintptr_t want_c2    = host_base + s.rva_sup_lambda_ctry_prov_c2;
    uintptr_t calls[8]{};
    uint32_t cnt = 0u;
    bool has_xadd = false, has_108 = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        if (fn[off] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        if (fn[off] == 0xF0u && ins.len >= 3u && fn[off + 1] == 0x0Fu && fn[off + 2] == 0xC1u) has_xadd = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x108) has_108 = true;
        if (ins.is_direct_call_rel32 && cnt < 8u) {
            calls[cnt++] = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
        }
        off += ins.len;
    }
    if (!has_xadd || !has_108 || cnt != 4u ||
        calls[0] != want_deref || calls[1] != want_c1 || calls[2] != want_deref || calls[3] != want_c2) {
        return false;
    }
    if (commit) {
        g_fn_e4_sup_deref  = reinterpret_cast<FnSupLambdaDeref>(want_deref);
        g_fn_e4_sup_d10_c1 = reinterpret_cast<FnSupLambdaCtry1>(want_c1);
        g_fn_e4_sup_d10_c2 = reinterpret_cast<FnSupLambdaCtry1>(want_c2);
    }
    return true;
}

bool ValidateAndBindSupLambdaCtryUpd(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_sup_lambda_ctry_upd || s.near_sup_lambda_ctry_upd < 5u ||
        !s.rva_sup_lambda_deref || !s.rva_sup_lambda_ctry_upd_c) {
        return false;
    }
    const uintptr_t fn_va = host_base + s.rva_sup_lambda_ctry_upd;
    uint8_t fn[0xA4]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    const uintptr_t want_deref = host_base + s.rva_sup_lambda_deref;
    const uintptr_t want_c     = host_base + s.rva_sup_lambda_ctry_upd_c;
    uintptr_t calls[4]{};
    uint32_t cnt = 0u;
    bool has_xadd = false, has_108 = false, has_80 = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        if (fn[off] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        if (fn[off] == 0xF0u && ins.len >= 3u && fn[off + 1] == 0x0Fu && fn[off + 2] == 0xC1u) has_xadd = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x108) has_108 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x80)  has_80  = true;
        if (ins.is_direct_call_rel32 && cnt < 4u) {
            calls[cnt++] = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
        }
        off += ins.len;
    }
    if (!has_xadd || !has_108 || !has_80 || cnt != 2u || calls[0] != want_deref || calls[1] != want_c) {
        return false;
    }
    if (commit) {
        g_fn_e4_sup_deref = reinterpret_cast<FnSupLambdaDeref>(want_deref);
        g_fn_e4_sup_2c0_c = reinterpret_cast<FnSupLambdaCtryUpd>(want_c);
    }
    return true;
}

bool ValidateAndBindSupLambdaProvMod(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_sup_lambda_prov_mod || s.near_sup_lambda_prov_mod < 5u ||
        !s.rva_sup_lambda_pm_c1 || !s.rva_sup_lambda_pm_mod ||
        !s.rva_sup_lambda_pm_c2 || !s.rva_sup_lambda_pm_c3 || !s.sup_lambda_pm_mod_id) {
        return false;
    }
    const uintptr_t fn_va = host_base + s.rva_sup_lambda_prov_mod;
    uint8_t fn[0x1A0]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    const uintptr_t want_c1  = host_base + s.rva_sup_lambda_pm_c1;
    const uintptr_t want_mod = host_base + s.rva_sup_lambda_pm_mod;
    const uintptr_t want_c2  = host_base + s.rva_sup_lambda_pm_c2;
    const uintptr_t want_c3  = host_base + s.rva_sup_lambda_pm_c3;
    uintptr_t calls[8]{};
    uint32_t cnt = 0u;
    bool has_xadd = false, has_c0 = false, has_c8 = false, has_188 = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        if (fn[off] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        if (fn[off] == 0xF0u &&
            ((ins.len >= 3u && fn[off + 1] == 0x0Fu && fn[off + 2] == 0xC1u) ||
             (ins.len >= 4u && (fn[off + 1] & 0xF0u) == 0x40u && fn[off + 2] == 0x0Fu && fn[off + 3] == 0xC1u))) {
            has_xadd = true;
        }
        if (ins.disp_size == 4u && ins.disp32 == 0xC0)  has_c0  = true;
        if (ins.disp_size == 4u && ins.disp32 == 0xC8)  has_c8  = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x188) has_188 = true;
        if (ins.is_direct_call_rel32 && cnt < 8u) {
            calls[cnt++] = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
        }
        off += ins.len;
    }
    if (!has_xadd || !has_c0 || !has_c8 || !has_188 || cnt != 5u ||
        calls[0] != want_c1 || calls[1] != want_mod || calls[2] != want_c2 ||
        calls[3] != want_c3 || calls[4] != want_mod) {
        return false;
    }
    if (commit) {
        g_fn_e4_sup_pm_c1  = reinterpret_cast<FnSupLambdaPmC1>(want_c1);
        g_fn_e4_sup_pm_mod = reinterpret_cast<FnSupLambdaPmMod>(want_mod);
        g_fn_e4_sup_pm_c2  = reinterpret_cast<FnSupLambdaPmC2>(want_c2);
        g_fn_e4_sup_pm_c3  = reinterpret_cast<FnSupLambdaPmC3>(want_c3);
        g_e4_sup_pm_mod_id = s.sup_lambda_pm_mod_id;
    }
    return true;
}

bool ValidateAndBindProdLineCanProduce(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_prod_line_can_produce || s.near_prod_line_can_produce < 5u || !s.rva_equip_valid_chain) {
        return false;
    }
    const uintptr_t fn_va = host_base + s.rva_prod_line_can_produce;
    uint8_t fn[0x30]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    const uintptr_t want_eq = host_base + s.rva_equip_valid_chain;
    bool has_3f8 = false, has_eq_call = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        if (fn[off] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        if (ins.disp_size == 4u && ins.disp32 == 0x3F8) has_3f8 = true;
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            if (tgt == want_eq) has_eq_call = true;
        }
        off += ins.len;
    }
    if (!has_3f8 || !has_eq_call) return false;
    uint8_t eq_fn[0xC0]{};
    if (!eng::patch::SafeReadBytes(want_eq, eq_fn, sizeof(eq_fn))) return false;
    bool has_5e0 = false, has_548 = false, has_540 = false;
    off = 0u;
    while (off < sizeof(eq_fn)) {
        if (eq_fn[off] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(eq_fn + off, sizeof(eq_fn) - off);
        if (ins.len == 0u) break;
        if (ins.disp_size == 4u && ins.disp32 == 0x5E0) has_5e0 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x548) has_548 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x540) has_540 = true;
        off += ins.len;
    }
    if (!has_5e0 || !has_548 || !has_540) return false;
    if (commit) {
        g_fn_e4_equip_valid_chain = (g_orig_equip_valid_chain != nullptr)
            ? &DetourEquipValidChain
            : reinterpret_cast<FnEquipValidChain>(want_eq);
    }
    return true;
}

using FnE5CrtMemcmp         = int(__fastcall*)(const void*, const void*, size_t);
using FnE5SupRouteMinVals   = void(__fastcall*)(uint8_t*);
using FnE5UnitStrCap        = void(__fastcall*)(uint8_t*);
using FnE5AirBaseMetric     = int64_t*(__fastcall*)(uint8_t*, int64_t*, int64_t*);
using FnE5CalcAirScore      = int64_t*(__fastcall*)(uint8_t*, int64_t*, void*);
using FnE5CollectWings      = void(__fastcall*)(uint8_t*, const uint8_t*);
using FnE5GetAirData        = const uint8_t*(__fastcall*)(const uint8_t*);
using FnE5TagGetIndex       = int32_t(__fastcall*)(const void*);

FnE5CrtMemcmp        g_orig_e5_crt_memcmp       = nullptr;
FnE5SupRouteMinVals  g_orig_e5_sup_route_minvals = nullptr;
FnE5UnitStrCap       g_orig_e5_unit_str_cap     = nullptr;
FnE5AirBaseMetric    g_orig_e5_airbase_metric   = nullptr;
FnE5CalcAirScore     g_orig_e5_calc_air_score   = nullptr;
FnE5CollectWings     g_orig_e5_collect_wings    = nullptr;

const uint8_t* const* g_e5_hmgr_high            = nullptr;
const uint8_t* const* g_e5_hmgr_mid             = nullptr;
const uint8_t* const* g_e5_hmgr_low             = nullptr;
uint32_t              g_e5_hmgr_hi_limit        = 0x1268u;
uint32_t              g_e5_hmgr_low_limit       = 0x64u;
uint64_t              g_e5_hmgr_hash_mul        = 0x49631A45ULL;
const int64_t*        g_e5_airbase_metric_mul   = nullptr;
FnE5GetAirData        g_fn_e5_get_air_data      = nullptr;
const int64_t*        g_e5_air_score_mult_slot  = nullptr;
FnE5TagGetIndex       g_fn_e5_tag_idx           = nullptr;
int64_t               g_e5_wing_stat_stride     = 0x278LL;
const float*          g_e5_cmw_grow_factor      = nullptr;

thread_local uint32_t t_e5_rmv_batch = 0u;
thread_local uint32_t t_e5_usc_batch = 0u;
thread_local uint32_t t_e5_abm_batch = 0u;
thread_local uint32_t t_e5_cas_batch = 0u;
thread_local uint32_t t_e5_cmw_batch = 0u;

__forceinline uint8_t* InlineResolveHandleE5(const uint32_t* h) noexcept {
    const uint32_t h0 = h[0];
    const uint32_t h1 = h[1];
    const uint8_t* mgr = nullptr;
    if (h0 > g_e5_hmgr_hi_limit) {
        mgr = g_e5_hmgr_high ? *g_e5_hmgr_high : nullptr;
    } else if (h0 < g_e5_hmgr_low_limit) {
        mgr = g_e5_hmgr_low ? g_e5_hmgr_low[h0] : nullptr;
    } else {
        mgr = g_e5_hmgr_mid ? *g_e5_hmgr_mid : nullptr;
    }
    if (!mgr) return nullptr;

    const uint8_t* const buckets = *reinterpret_cast<const uint8_t* const*>(mgr + 0x08);
    if (!buckets) return nullptr;
    const int64_t mask = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(mgr + 0x14));
    const uint64_t key64 = (static_cast<uint64_t>(h0) << 32u) + static_cast<uint64_t>(h1);
    const uint64_t prod  = key64 * g_e5_hmgr_hash_mul;
    const int64_t hi32 = static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(prod >> 32u)));
    const int64_t lo32 = static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(prod)));
    const int64_t idx  = (hi32 ^ lo32) & mask;

    const uint8_t* entry = buckets + idx * 24LL;
    uint8_t dist = 1u;
    while (dist <= entry[4]) {
        if (*reinterpret_cast<const uint32_t*>(entry + 0x0C) == h1 &&
            *reinterpret_cast<const uint32_t*>(entry + 0x08) == h0) {
            return *reinterpret_cast<uint8_t* const*>(entry + 0x10);
        }
        entry += 24;
        ++dist;
    }
    return nullptr;
}

__forceinline int E5CmpByteU8(uint8_t a, uint8_t b) noexcept {
    return (a < b) ? -1 : 1;
}

__forceinline int E5CmpVec16Mismatch(const uint8_t* a, const uint8_t* b, uint32_t eq_mask) noexcept {
    unsigned long idx = 0u;
    _BitScanForward(&idx, static_cast<unsigned long>(eq_mask ^ 0xFFFFu));
    return E5CmpByteU8(a[idx], b[idx]);
}

int __fastcall DetourE5CrtMemcmp(const void* a_raw, const void* b_raw, size_t n) noexcept {
    const auto* a = reinterpret_cast<const uint8_t*>(a_raw);
    const auto* b = reinterpret_cast<const uint8_t*>(b_raw);
    if (n >= 16u) {
        {
            const __m128i va = _mm_loadu_si128(reinterpret_cast<const __m128i*>(a));
            const __m128i vb = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b));
            const uint32_t m = static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)));
            if (m != 0xFFFFu) {
                return E5CmpVec16Mismatch(a, b, m);
            }
        }
        if (n == 16u) return 0;

        const uint8_t* const a_end = a + n;
        const uint8_t* const b_end = b + n;
        a += 16u;
        b += 16u;
        size_t rem = n - 16u;

        while (rem >= 64u) {
            const __m128i e0 = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a)),
                                              _mm_loadu_si128(reinterpret_cast<const __m128i*>(b)));
            const __m128i e1 = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a + 16u)),
                                              _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + 16u)));
            const __m128i e2 = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a + 32u)),
                                              _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + 32u)));
            const __m128i e3 = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a + 48u)),
                                              _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + 48u)));
            const __m128i all_eq = _mm_and_si128(_mm_and_si128(e0, e1), _mm_and_si128(e2, e3));
            if (static_cast<uint32_t>(_mm_movemask_epi8(all_eq)) != 0xFFFFu) {
                uint32_t m = static_cast<uint32_t>(_mm_movemask_epi8(e0));
                if (m != 0xFFFFu) return E5CmpVec16Mismatch(a, b, m);
                m = static_cast<uint32_t>(_mm_movemask_epi8(e1));
                if (m != 0xFFFFu) return E5CmpVec16Mismatch(a + 16u, b + 16u, m);
                m = static_cast<uint32_t>(_mm_movemask_epi8(e2));
                if (m != 0xFFFFu) return E5CmpVec16Mismatch(a + 32u, b + 32u, m);
                m = static_cast<uint32_t>(_mm_movemask_epi8(e3));
                return E5CmpVec16Mismatch(a + 48u, b + 48u, m);
            }
            a += 64u;
            b += 64u;
            rem -= 64u;
        }
        while (rem >= 16u) {
            const __m128i va = _mm_loadu_si128(reinterpret_cast<const __m128i*>(a));
            const __m128i vb = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b));
            const uint32_t m = static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)));
            if (m != 0xFFFFu) {
                return E5CmpVec16Mismatch(a, b, m);
            }
            a += 16u;
            b += 16u;
            rem -= 16u;
        }
        if (rem != 0u) {
            const uint8_t* const at = a_end - 16u;
            const uint8_t* const bt = b_end - 16u;
            const __m128i va = _mm_loadu_si128(reinterpret_cast<const __m128i*>(at));
            const __m128i vb = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bt));
            const uint32_t m = static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)));
            if (m != 0xFFFFu) {
                return E5CmpVec16Mismatch(at, bt, m);
            }
        }
        return 0;
    }
    if (n >= 8u) {
        uint64_t xa = 0u, xb = 0u;
        std::memcpy(&xa, a, 8u);
        std::memcpy(&xb, b, 8u);
        if (xa != xb) {
            return (_byteswap_uint64(xa) < _byteswap_uint64(xb)) ? -1 : 1;
        }
        if (n > 8u) {
            std::memcpy(&xa, a + (n - 8u), 8u);
            std::memcpy(&xb, b + (n - 8u), 8u);
            if (xa != xb) {
                return (_byteswap_uint64(xa) < _byteswap_uint64(xb)) ? -1 : 1;
            }
        }
        return 0;
    }
    if (n >= 4u) {
        uint32_t xa = 0u, xb = 0u;
        std::memcpy(&xa, a, 4u);
        std::memcpy(&xb, b, 4u);
        if (xa != xb) {
            return (_byteswap_ulong(xa) < _byteswap_ulong(xb)) ? -1 : 1;
        }
        if (n > 4u) {
            std::memcpy(&xa, a + (n - 4u), 4u);
            std::memcpy(&xb, b + (n - 4u), 4u);
            if (xa != xb) {
                return (_byteswap_ulong(xa) < _byteswap_ulong(xb)) ? -1 : 1;
            }
        }
        return 0;
    }
    if (n >= 2u) {
        if (a[0] != b[0]) return E5CmpByteU8(a[0], b[0]);
        if (a[1] != b[1]) return E5CmpByteU8(a[1], b[1]);
        if (n == 3u && a[2] != b[2]) return E5CmpByteU8(a[2], b[2]);
        return 0;
    }
    if (n == 1u && a[0] != b[0]) {
        return E5CmpByteU8(a[0], b[0]);
    }
    return 0;
}

void __fastcall DetourE5SupRouteMinVals(uint8_t* obj) noexcept {
    const uint8_t* const sub = *reinterpret_cast<const uint8_t* const*>(obj + 0x80);
    const uint8_t* it  = *reinterpret_cast<const uint8_t* const*>(sub + 0x218);
    const int64_t  cnt = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(sub + 0x224));
    if (!it || cnt <= 0LL) {
        if (++t_e5_rmv_batch >= 64u) {
            g_e5_route_minvals_fast.fetch_add(t_e5_rmv_batch, std::memory_order_relaxed);
            t_e5_rmv_batch = 0u;
        }
        return;
    }
    const uint8_t* const end = it + cnt * 24LL;
    constexpr int64_t kNegOne = -100000LL;
    for (; it != end; it += 24) {
        if (it + 96 < end) {
            const uint8_t* const pf_node = *reinterpret_cast<const uint8_t* const*>(it + 96 + 0x08);
            if (pf_node != nullptr) {
                _mm_prefetch(reinterpret_cast<const char*>(pf_node), _MM_HINT_T0);
            }
        }
        uint8_t* const node = *reinterpret_cast<uint8_t* const*>(it + 0x08);
        const int64_t  val  = *reinterpret_cast<const int64_t*>(it + 0x10);
        node[0x1E] = 1u;
        const int64_t cur = *reinterpret_cast<const int64_t*>(node + 0x38);
        if (cur == kNegOne || cur > val) {
            *reinterpret_cast<int64_t*>(node + 0x38) = val;
        }
    }
    if (++t_e5_rmv_batch >= 64u) {
        g_e5_route_minvals_fast.fetch_add(t_e5_rmv_batch, std::memory_order_relaxed);
        t_e5_rmv_batch = 0u;
    }
}

void __fastcall DetourE5UnitStrCap(uint8_t* unit) noexcept {
    const auto* const h = reinterpret_cast<const uint32_t*>(unit + 0x740);
    if (h[0] == 0u && h[1] == 0u) {
        return;
    }
    const uint8_t* const obj = InlineResolveHandleE5(h);
    if (!obj) {
        return;
    }

    const int64_t raw_cap  = *reinterpret_cast<const int64_t*>(unit + 0x308);
    const int64_t cap_base = (raw_cap > 100LL) ? raw_cap : 100LL;
    const int64_t max_val  = *reinterpret_cast<const int64_t*>(obj + 0x150);

    int64_t out_val = 0LL;
    if (max_val > 0LL) {
        const int64_t cur_val = *reinterpret_cast<const int64_t*>(obj + 0x38);
        if (cur_val >= 0LL && cur_val <= 92233720368547LL && cap_base <= 92233720368547LL) {
            if (cur_val == 0LL) {
                out_val = 0LL;
            } else if (cur_val >= max_val) {
                out_val = cap_base;
            } else {
                const int64_t ratio = (cur_val * 100000LL) / max_val;
                out_val = (cap_base * ratio) / 100000LL;
                if (out_val < 0LL) out_val = 0LL;
                else if (out_val > cap_base) out_val = cap_base;
            }
        } else {
            int64_t ratio = 0LL;
            if (static_cast<uint64_t>(cur_val) + 0x7FFFFFFFFFFFFFFEULL > 0xFFFFFFFFFFFFFFFCULL) {
                ratio = 0xFFFFFFFFLL;
            } else {
                const int64_t num = static_cast<int64_t>(static_cast<uint64_t>(cur_val) * 100000ULL);
                ratio = num / max_val;
            }
            if (ratio > 100000LL) ratio = 100000LL;
            const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(cap_base) * static_cast<uint64_t>(ratio));
            out_val = prod / 100000LL;
            if (out_val < 0LL) out_val = 0LL;
            else if (out_val > cap_base) out_val = cap_base;
        }
    }
    *reinterpret_cast<int64_t*>(unit + 0x700) = out_val;
    if (++t_e5_usc_batch >= 64u) {
        g_e5_unit_str_cap_fast.fetch_add(t_e5_usc_batch, std::memory_order_relaxed);
        t_e5_usc_batch = 0u;
    }
}

int64_t* __fastcall DetourE5AirBaseMetricVfunc(uint8_t* self, int64_t* out_val, int64_t* out_scaled) noexcept {
    const uint8_t* const p = *reinterpret_cast<const uint8_t* const*>(self + 0x1E0);
    if (!p) {
        *out_val = 0LL;
        return out_val;
    }
    const uint8_t* const sub = *reinterpret_cast<const uint8_t* const*>(p + 0xB8);
    if ((sub[0xD2] & 1u) == 0u || *reinterpret_cast<const uint16_t*>(self + 0x23C) != 0u) {
        *out_val = 0LL;
        if (++t_e5_abm_batch >= 64u) {
            g_e5_airbase_metric_fast.fetch_add(t_e5_abm_batch, std::memory_order_relaxed);
            t_e5_abm_batch = 0u;
        }
        return out_val;
    }

    uint8_t* const base_obj = self - 0x10;
    using FnGetMetric = void(__fastcall*)(uint8_t*, int64_t*);
    void* const* const vt = *reinterpret_cast<void* const* const*>(base_obj);
    int64_t tmp = 0LL;
    reinterpret_cast<FnGetMetric>(vt[0x1B0u / 8u])(base_obj, &tmp);

    const int64_t mult = *g_e5_airbase_metric_mul;
    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(tmp) * static_cast<uint64_t>(mult));
    *out_scaled = prod / 100000LL;
    *reinterpret_cast<int32_t*>(self + 0x70) = 1;
    *reinterpret_cast<int64_t*>(self + 0x78) = tmp;
    *out_val = tmp;
    if (++t_e5_abm_batch >= 64u) {
        g_e5_airbase_metric_fast.fetch_add(t_e5_abm_batch, std::memory_order_relaxed);
        t_e5_abm_batch = 0u;
    }
    return out_val;
}

__declspec(noinline) int64_t ComputeAirScoreWingTermSlow(int64_t stat, int64_t cnt) noexcept {
    const uint64_t uprod = static_cast<uint64_t>(cnt) * 100000ULL * static_cast<uint64_t>(stat);
    const bool neg = (uprod >> 63u) != 0u;
    const uint64_t mag = neg ? (0ULL - uprod) : uprod;
    const uint64_t q = mag / 100000ULL;
    return neg ? static_cast<int64_t>(0ULL - q) : static_cast<int64_t>(q);
}

__forceinline int64_t ComputeAirScoreWingTerm(int64_t stat, int64_t cnt) noexcept {
    if (static_cast<uint64_t>(stat) + 90000000ULL <= 180000000ULL &&
        static_cast<uint64_t>(cnt) + 1000000ULL <= 2000000ULL) {
        return cnt * stat;
    }
    return ComputeAirScoreWingTermSlow(stat, cnt);
}

int64_t* __fastcall DetourE5CalcAirScore(uint8_t* country, int64_t* out_val, void* tooltip_str) noexcept {
    if (tooltip_str != nullptr) {
        return g_orig_e5_calc_air_score(country, out_val, tooltip_str);
    }
    const uint8_t* const air_data = g_fn_e5_get_air_data(country);
    if (!air_data) {
        *out_val = 0LL;
        return out_val;
    }

    const uint8_t* const* const bases = *reinterpret_cast<const uint8_t* const* const*>(air_data + 0x10);
    const int32_t base_cnt = *reinterpret_cast<const int32_t*>(air_data + 0x1C);
    int64_t total = 0LL;
    if (base_cnt > 0 && bases != nullptr) {
        const uint8_t* const tag_ptr = country + 8;
        const int32_t tag_idx = (*reinterpret_cast<const uint32_t*>(tag_ptr) == 0u)
            ? 0
            : g_fn_e5_tag_idx(tag_ptr);
        const int64_t stat_stride = g_e5_wing_stat_stride;
        if (tag_idx >= 0) {
            for (int32_t i = 0; i < base_cnt; ++i) {
                const uint8_t* const base_obj = bases[i];
                if (!base_obj || tag_idx >= *reinterpret_cast<const int32_t*>(base_obj + 0x3C)) {
                    continue;
                }
                const uint8_t* const* const slots = *reinterpret_cast<const uint8_t* const* const*>(base_obj + 0x30);
                if (!slots) continue;
                const uint8_t* const slot_ptr = slots[tag_idx];
                if (!slot_ptr) continue;

                const uint8_t* const arr = slot_ptr + 0xB8;
                const uint8_t* const* const grps = *reinterpret_cast<const uint8_t* const* const*>(arr + 0x00);
                const int32_t grp_cnt = *reinterpret_cast<const int32_t*>(arr + 0x0C);
                if (!grps || grp_cnt <= 0) continue;
                for (int32_t g = 0; g < grp_cnt; ++g) {
                    const uint8_t* const grp = grps[g];
                    if (!grp) continue;
                    const uint8_t* const* const wings = *reinterpret_cast<const uint8_t* const* const*>(grp + 0x28);
                    const int32_t wing_cnt = *reinterpret_cast<const int32_t*>(grp + 0x34);
                    if (!wings || wing_cnt <= 0) continue;
                    for (int32_t w = 0; w < wing_cnt; ++w) {
                        const uint8_t* const wing = wings[w];
                        if (!wing) continue;
                        const int8_t mission_slot = *reinterpret_cast<const int8_t*>(wing + 0x970 + 0x18);
                        int64_t stat = 0LL;
                        if (mission_slot != -1) {
                            const uint8_t* const tbl = *reinterpret_cast<const uint8_t* const*>(wing + 0x970);
                            stat = *reinterpret_cast<const int64_t*>(
                                tbl + static_cast<int64_t>(mission_slot) * stat_stride + 0x33LL * 8LL);
                        } else {
                            stat = *reinterpret_cast<const int64_t*>(wing + 0x390 + 0x33LL * 8LL);
                        }
                        const int64_t cnt = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(wing + 0x7C));
                        const int64_t term = ComputeAirScoreWingTerm(stat, cnt);
                        total = static_cast<int64_t>(static_cast<uint64_t>(total) + static_cast<uint64_t>(term));
                    }
                }
            }
        }
    }

    const int64_t mult = *g_e5_air_score_mult_slot;
    *out_val = static_cast<int64_t>(static_cast<uint64_t>(total) * static_cast<uint64_t>(mult)) / 100000LL;
    if (++t_e5_cas_batch >= 32u) {
        g_e5_calc_air_score_fast.fetch_add(t_e5_cas_batch, std::memory_order_relaxed);
        t_e5_cas_batch = 0u;
    }
    return out_val;
}

__forceinline void E5PushPtrPdxArray(uint8_t* arr, void* ptr, float grow_factor) noexcept {
    int32_t size = *reinterpret_cast<int32_t*>(arr + 0x0C);
    int32_t cap  = *reinterpret_cast<int32_t*>(arr + 0x08);
    auto** data  = *reinterpret_cast<void***>(arr + 0x00);
    if (size == cap) {
        int32_t new_cap = static_cast<int32_t>(static_cast<float>(cap) * grow_factor);
        if (size + 1 > new_cap) new_cap = size + 1;
        void* const alloc = *reinterpret_cast<void**>(arr + 0x10);
        using FnAlloc = void*(__fastcall*)(void*, size_t, size_t);
        using FnFree  = void(__fastcall*)(void*, void*);
        void* const* const vt = *reinterpret_cast<void* const* const*>(alloc);
        auto** const new_buf = reinterpret_cast<void**>(
            reinterpret_cast<FnAlloc>(vt[1])(alloc, static_cast<size_t>(new_cap) * 8u, 8u));
        new_buf[size] = ptr;
        if (size > 0 && data) {
            std::memcpy(new_buf, data, static_cast<size_t>(size) * 8u);
        }
        *reinterpret_cast<int32_t*>(arr + 0x0C) = 0;
        reinterpret_cast<FnFree>(vt[2])(alloc, data);
        *reinterpret_cast<void***>(arr + 0x00)  = new_buf;
        *reinterpret_cast<int32_t*>(arr + 0x08) = new_cap;
        *reinterpret_cast<int32_t*>(arr + 0x0C) = size + 1;
    } else {
        data[size] = ptr;
        *reinterpret_cast<int32_t*>(arr + 0x0C) = size + 1;
    }
}

__forceinline void E5InsertUniqueSortedI32(uint8_t* arr, int32_t key, float grow_factor) noexcept {
    int32_t* data = *reinterpret_cast<int32_t**>(arr + 0x00);
    int32_t cap   = *reinterpret_cast<int32_t*>(arr + 0x08);
    int32_t size  = *reinterpret_cast<int32_t*>(arr + 0x0C);

    int32_t base = 0;
    int32_t n = size;
    while (n > 0) {
        const int32_t half = n >> 1;
        const int32_t mid = base + half;
        if (data[mid] < key) {
            base = mid + 1;
            n -= half + 1;
        } else {
            n = half;
        }
    }
    if (base < size && data[base] == key) {
        return;
    }

    if (size == cap) {
        int32_t new_cap = static_cast<int32_t>(static_cast<float>(cap) * grow_factor);
        if (size + 1 > new_cap) new_cap = size + 1;
        void* const alloc = *reinterpret_cast<void**>(arr + 0x10);
        using FnAlloc = void*(__fastcall*)(void*, size_t, size_t);
        using FnFree  = void(__fastcall*)(void*, void*);
        void* const* const vt = *reinterpret_cast<void* const* const*>(alloc);
        auto* const new_buf = reinterpret_cast<int32_t*>(
            reinterpret_cast<FnAlloc>(vt[1])(alloc, static_cast<size_t>(new_cap) * 4u, 4u));
        if (base > 0 && data) {
            std::memcpy(new_buf, data, static_cast<size_t>(base) * 4u);
        }
        new_buf[base] = key;
        if (base < size && data) {
            std::memcpy(new_buf + base + 1, data + base, static_cast<size_t>(size - base) * 4u);
        }
        *reinterpret_cast<int32_t*>(arr + 0x0C) = 0;
        reinterpret_cast<FnFree>(vt[2])(alloc, data);
        *reinterpret_cast<int32_t**>(arr + 0x00) = new_buf;
        *reinterpret_cast<int32_t*>(arr + 0x08)  = new_cap;
        *reinterpret_cast<int32_t*>(arr + 0x0C)  = size + 1;
    } else {
        if (base < size) {
            std::memmove(data + base + 1, data + base, static_cast<size_t>(size - base) * 4u);
        }
        data[base] = key;
        *reinterpret_cast<int32_t*>(arr + 0x0C) = size + 1;
    }
}

void __fastcall DetourE5CollectMissionWings(uint8_t* self, const uint8_t* filter) noexcept {
    uint8_t* const buckets = *reinterpret_cast<uint8_t**>(self + 0x140);
    const int32_t bucket_cnt = *reinterpret_cast<const int32_t*>(self + 0x14C);
    for (int32_t b = 0; b < bucket_cnt; ++b) {
        *reinterpret_cast<int32_t*>(buckets + static_cast<ptrdiff_t>(b) * 24 + 0x0C) = 0;
    }

    const uint8_t* const* const items = *reinterpret_cast<const uint8_t* const* const*>(self + 0x10);
    const int32_t item_cnt = *reinterpret_cast<const int32_t*>(self + 0x1C);
    if (item_cnt <= 0) {
        return;
    }

    const uint8_t* const tag_ptr = self + 0x90;
    const int32_t tag_idx = (*reinterpret_cast<const uint32_t*>(tag_ptr) == 0u)
        ? 0
        : g_fn_e5_tag_idx(tag_ptr);
    const uint8_t* const filter_mask = *reinterpret_cast<const uint8_t* const*>(filter + 0x18);
    const float grow_factor = *g_e5_cmw_grow_factor;

    for (int32_t i = 0; i < item_cnt; ++i) {
        const uint8_t* const item = items[i];
        if (*reinterpret_cast<const uint64_t*>(item + 0x68) != 0ULL) {
            continue;
        }
        const auto* const h = reinterpret_cast<const uint32_t*>(item + 0x60);
        const uint8_t* const resolved = (h[0] == 0u && h[1] == 0u) ? nullptr : InlineResolveHandleE5(h);
        if (!resolved) continue;

        const uint8_t* const rdi = *reinterpret_cast<const uint8_t* const*>(resolved + 0x730);
        if (*reinterpret_cast<const int32_t*>(rdi + 0x1B4) <= 0) {
            continue;
        }
        const uint8_t* const p1f0 = *reinterpret_cast<const uint8_t* const*>(rdi + 0x1F0);
        const uint8_t* const pc8  = *reinterpret_cast<const uint8_t* const*>(p1f0 + 0xC8);
        const int32_t region_id   = *reinterpret_cast<const int32_t*>(pc8 + 0x60);
        if (filter_mask[region_id] == 0u) {
            continue;
        }

        const int32_t tbl_cnt = *reinterpret_cast<const int32_t*>(item + 0x3C);
        if (tag_idx < 0 || tag_idx >= tbl_cnt) continue;
        const uint8_t* const* const tbl = *reinterpret_cast<const uint8_t* const* const*>(item + 0x30);
        if (!tbl) continue;
        const uint8_t* const slot_ptr = tbl[tag_idx];
        if (!slot_ptr) continue;
        const uint8_t* const arr = slot_ptr + 0xB8;
        const uint8_t* const* const grps = *reinterpret_cast<const uint8_t* const* const*>(arr + 0x00);
        const int32_t grp_cnt = *reinterpret_cast<const int32_t*>(arr + 0x0C);
        if (grp_cnt <= 0) continue;

        uint8_t* const cur_bucket = buckets + static_cast<ptrdiff_t>(region_id) * 24;
        bool pushed_any = false;
        for (int32_t g = 0; g < grp_cnt; ++g) {
            const uint8_t* const grp = grps[g];
            uint8_t* const* const wings = *reinterpret_cast<uint8_t* const* const*>(grp + 0x28);
            const int32_t wing_cnt = *reinterpret_cast<const int32_t*>(grp + 0x34);
            for (int32_t w = 0; w < wing_cnt; ++w) {
                uint8_t* const w_sub = wings[w] + 0x90;
                if (*reinterpret_cast<void* const*>(w_sub + 0x30) != nullptr &&
                    *reinterpret_cast<const int32_t*>(w_sub + 0x10) != 0) {
                    continue;
                }
                E5PushPtrPdxArray(cur_bucket, w_sub, grow_factor);
                pushed_any = true;
            }
        }
        if (pushed_any) {
            E5InsertUniqueSortedI32(self + 0xC8, region_id, grow_factor);
        }
    }

    if (++t_e5_cmw_batch >= 32u) {
        g_e5_collect_wings_fast.fetch_add(t_e5_cmw_batch, std::memory_order_relaxed);
        t_e5_cmw_batch = 0u;
    }
}

struct E5ResolveHandleBindings {
    uintptr_t hi_slot   = 0u;
    uintptr_t low_arr   = 0u;
    uintptr_t mid_slot  = 0u;
    uint32_t  hi_limit  = 0u;
    uint32_t  low_limit = 0u;
    uint64_t  hash_mul  = 0u;
};

void CommitResolveHandleE5(const E5ResolveHandleBindings& b) noexcept {
    g_e5_hmgr_high      = reinterpret_cast<const uint8_t* const*>(b.hi_slot);
    g_e5_hmgr_low       = reinterpret_cast<const uint8_t* const*>(b.low_arr);
    g_e5_hmgr_mid       = reinterpret_cast<const uint8_t* const*>(b.mid_slot);
    g_e5_hmgr_hi_limit  = b.hi_limit;
    g_e5_hmgr_low_limit = b.low_limit;
    g_e5_hmgr_hash_mul  = b.hash_mul;
}

bool ValidateAndBindResolveHandleE5(uintptr_t host_base,
                                    const hoi4_sigs::ResolvedSigs& s,
                                    E5ResolveHandleBindings& out) noexcept {
    out = E5ResolveHandleBindings{};
    if (!s.rva_resolve_handle) return false;
    const uintptr_t fn_va = host_base + s.rva_resolve_handle;
    uint8_t fn[0x120]{};
    size_t fn_len = sizeof(fn);
    if (!eng::patch::SafeReadBytes(fn_va, fn, fn_len)) {
        fn_len = 0x78u;
        if (!eng::patch::SafeReadBytes(fn_va, fn, fn_len)) return false;
    }

    uintptr_t hi_slot = 0u, low_arr = 0u, mid_slot = 0u;
    uint32_t hi_limit = 0u, low_limit = 0u;
    uint64_t hash_mul = 0u;
    bool has_stride24 = false;
    uintptr_t chased[4]{};
    size_t chased_n = 0u;

    auto check_hash_and_stride = [&](const uint8_t* buf, size_t len) noexcept {
        size_t o = 0u;
        while (o < len) {
            if (buf[o] == 0xCCu && (o + 1u >= len || buf[o + 1u] == 0xCCu)) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(buf + o, len - o);
            if (ins.len == 0u || o + ins.len > len) break;
            const uint8_t* const p = buf + o;
            if (ins.imm_size == 4u) {
                uint32_t imm32 = 0u;
                std::memcpy(&imm32, p + ins.imm_off, 4u);
                if (imm32 == 0x49631A45u) hash_mul = 0x49631A45ULL;
                if (imm32 == 24u) has_stride24 = true;
            } else if (ins.imm_size == 8u) {
                uint64_t imm64 = 0ULL;
                std::memcpy(&imm64, p + ins.imm_off, 8u);
                if (imm64 == 0x49631A45ULL) hash_mul = 0x49631A45ULL;
            }
            if ((ins.imm_size == 1u && p[ins.imm_off] == 0x18u) ||
                (ins.disp_size == 1u && ins.disp32 == 0x18)) {
                has_stride24 = true;
            }
            o += ins.len;
        }
    };

    size_t off = 0u;
    while (off < fn_len) {
        if (fn[off] == 0xCCu && (off + 1u >= fn_len || fn[off + 1u] == 0xCCu)) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, fn_len - off);
        if (ins.len == 0u || off + ins.len > fn_len) break;
        const uint8_t* const p = fn + off;
        const uint8_t op = p[ins.opcode_off];
        if (!hi_limit && ins.imm_size == 4u && (op == 0x3Du || op == 0x81u)) {
            uint32_t imm32 = 0u;
            std::memcpy(&imm32, p + ins.imm_off, 4u);
            if (imm32 >= 0x100u && imm32 <= 0x10000u) {
                hi_limit = imm32;
            }
        }
        if (hi_limit && !low_limit && (op == 0x83u || op == 0x3Cu || op == 0x3Du || op == 0x81u)) {
            uint32_t lim = 0u;
            if (ins.imm_size == 1u) {
                lim = p[ins.imm_off];
            } else if (ins.imm_size == 4u) {
                std::memcpy(&lim, p + ins.imm_off, 4u);
            }
            if (lim >= 0x10u && lim < hi_limit) {
                low_limit = lim;
            }
        }
        if (ins.len == 7u && p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 3u, 4u);
            const uintptr_t tgt = (fn_va + off + 7u) + static_cast<ptrdiff_t>(disp);
            if (!hi_slot) hi_slot = tgt;
            else if (!mid_slot) mid_slot = tgt;
        }
        if (ins.len == 7u && p[0] == 0x4Cu && p[1] == 0x8Du && p[2] == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 3u, 4u);
            if (!low_arr) {
                low_arr = (fn_va + off + 7u) + static_cast<ptrdiff_t>(disp);
            }
        }
        if ((ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32) && chased_n < 4u) {
            chased[chased_n++] = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
        }
        off += ins.len;
    }

    check_hash_and_stride(fn, fn_len);
    for (size_t ci = 0u; ci < chased_n && (!hash_mul || !has_stride24); ++ci) {
        uint8_t sub[0x100]{};
        size_t slen = sizeof(sub);
        if (!eng::patch::SafeReadBytes(chased[ci], sub, slen)) {
            slen = 0x60u;
            if (!eng::patch::SafeReadBytes(chased[ci], sub, slen)) continue;
        }
        check_hash_and_stride(sub, slen);
    }

    if (!hi_slot || !low_arr || !mid_slot || !hi_limit || !low_limit || !hash_mul || !has_stride24) {
        return false;
    }
    out.hi_slot   = hi_slot;
    out.low_arr   = low_arr;
    out.mid_slot  = mid_slot;
    out.hi_limit  = hi_limit;
    out.low_limit = low_limit;
    out.hash_mul  = hash_mul;
    return true;
}

bool ValidateAndBindE5CrtMemcmp(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s) noexcept {
    if (!s.rva_crt_memcmp || s.near_crt_memcmp < 5u) return false;
    uint8_t fn[0xC8]{};
    if (!eng::patch::SafeReadBytes(host_base + s.rva_crt_memcmp, fn, sizeof(fn))) return false;
    return fn[0] == 0x48u && fn[1] == 0x2Bu && fn[2] == 0xD1u &&
           fn[3] == 0x49u && fn[4] == 0x83u && fn[5] == 0xF8u && fn[6] == 0x08u &&
           fn[0xB8] == 0x48u && fn[0xB9] == 0x0Fu && fn[0xBA] == 0xC8u &&
           fn[0xC1] == 0x1Bu && fn[0xC2] == 0xC0u && fn[0xC3] == 0x83u &&
           fn[0xC4] == 0xD8u && fn[0xC5] == 0xFFu && fn[0xC6] == 0xC3u;
}

bool ValidateAndBindE5SupRouteMinVals(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s) noexcept {
    if (!s.rva_sup_route_minvals || s.near_sup_route_minvals < 5u) return false;
    const uintptr_t fn_va = host_base + s.rva_sup_route_minvals;
    uint8_t fn[0x90]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    bool has_80 = false, has_218 = false, has_224 = false, has_neg_call = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        if (ins.disp_size == 4u && ins.disp32 == 0x80)  has_80 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x218) has_218 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x224) has_224 = true;
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt_va = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            uint8_t tgt[10]{};
            if (eng::patch::SafeReadBytes(tgt_va, tgt, sizeof(tgt)) &&
                tgt[0] == 0x48u && tgt[1] == 0xF7u && tgt[2] == 0xDAu && tgt[9] == 0xC3u) {
                has_neg_call = true;
            }
        }
        off += ins.len;
    }
    return has_80 && has_218 && has_224 && has_neg_call;
}

bool ValidateAndBindE5UnitStrCap(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_unit_str_cap || s.near_unit_str_cap < 5u) return false;
    E5ResolveHandleBindings hmgr{};
    if (!ValidateAndBindResolveHandleE5(host_base, s, hmgr)) return false;

    const uintptr_t fn_va = host_base + s.rva_unit_str_cap;
    uint8_t fn[0x94]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    bool has_308 = false, has_700 = false, has_740 = false, has_magic = false;
    uintptr_t calls[4]{};
    size_t call_n = 0u;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = fn + off;
        if (ins.disp_size == 4u && ins.disp32 == 0x308) has_308 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x700) has_700 = true;
        if ((ins.disp_size == 4u && ins.disp32 == 0x740) ||
            (ins.imm_size == 4u && sig_x64::ReadS32(p + ins.imm_off) == 0x740)) {
            has_740 = true;
        }
        if (ins.len == 10u && p[0] == 0x48u && p[1] == 0xB8u) {
            uint64_t imm = 0u;
            std::memcpy(&imm, p + 2u, 8u);
            if (imm == 0x29F16B11C6D1E109ULL) has_magic = true;
        }
        if (ins.is_direct_call_rel32 && call_n < 4u) {
            calls[call_n++] = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
        }
        off += ins.len;
    }
    if (!has_308 || !has_700 || !has_740 || !has_magic || call_n < 2u) return false;

    // Validate obj+0x150 and obj+0x38 inside CalcStrengthRatio (calls[1]) (D1-BUG-08)
    uint8_t ratio_code[0x80]{};
    size_t ratio_len = sizeof(ratio_code);
    if (!eng::patch::SafeReadBytes(calls[1], ratio_code, ratio_len)) {
        ratio_len = 0x40u;
        if (!eng::patch::SafeReadBytes(calls[1], ratio_code, ratio_len)) return false;
    }
    bool has_150 = false, has_38 = false;
    // If CalcStrengthRatio is already hooked at live runtime, accept when g_orig_calc_strength_ratio != nullptr.
    if (g_orig_calc_strength_ratio != nullptr && s.rva_calc_strength_ratio != 0u &&
        calls[1] == host_base + s.rva_calc_strength_ratio) {
        has_150 = true;
        has_38  = true;
    } else {
        size_t ro = 0u;
        while (ro < ratio_len) {
            if (ratio_code[ro] == 0xCCu && (ro + 1u >= ratio_len || ratio_code[ro + 1u] == 0xCCu)) break;
            const sig_x64::InsnInfo rins = sig_x64::DecodeInsn(ratio_code + ro, ratio_len - ro);
            if (rins.len == 0u || ro + rins.len > ratio_len) break;
            if (rins.disp_size == 4u && rins.disp32 == 0x150) has_150 = true;
            if (rins.disp_size == 1u && rins.disp32 == 0x38)  has_38  = true;
            ro += rins.len;
        }
    }
    if (!has_150 || !has_38) return false;

    if (commit) {
        CommitResolveHandleE5(hmgr);
    }
    return true;
}

bool VerifyE5AirBaseSlotGetter(uintptr_t fn_addr) noexcept {
    if (!fn_addr) return false;
    uint8_t p0[0x100]{};
    size_t len = sizeof(p0);
    if (!eng::patch::SafeReadBytes(fn_addr, p0, len)) {
        len = 0x40u;
        if (!eng::patch::SafeReadBytes(fn_addr, p0, len)) return false;
    }
    bool has_30 = false, has_b8 = false;
    size_t off = 0u;
    while (off < len) {
        if (p0[off] == 0xCCu && (off + 1u >= len || p0[off + 1u] == 0xCCu)) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p0 + off, len - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = p0 + off;
        if (ins.disp_size == 1u && ins.disp32 == 0x30) has_30 = true;
        if (ins.imm_size == 4u && sig_x64::ReadS32(p + ins.imm_off) == 0xB8) has_b8 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0xB8) has_b8 = true;
        off += ins.len;
        if (p[0] == 0xC3u) break;
    }
    return has_30 && has_b8;
}

bool ValidateAndBindE5AirBaseMetric(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_airbase_metric_vfunc || s.near_airbase_metric_vfunc < 5u) return false;
    const uintptr_t fn_va = host_base + s.rva_airbase_metric_vfunc;
    uint8_t fn[0xE8]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    uintptr_t mul_slot = 0u;
    uintptr_t call_flag0 = 0u, call_flag1 = 0u;
    uint32_t call_idx = 0u;
    bool has_1e0 = false, has_1b0 = false, has_magic = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = fn + off;
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            if (call_idx == 0u) call_flag0 = tgt;
            else if (call_idx == 1u) call_flag1 = tgt;
            ++call_idx;
        }
        if (ins.disp_size == 4u && ins.disp32 == 0x1E0) has_1e0 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x1B0) has_1b0 = true;
        if (ins.len == 10u && p[0] == 0x48u && p[1] == 0xB8u) {
            uint64_t imm = 0u;
            std::memcpy(&imm, p + 2u, 8u);
            if (imm == 0x29F16B11C6D1E109ULL) has_magic = true;
        }
        if (ins.len == 8u && p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0xAFu && p[3] == 0x15u) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 4u, 4u);
            mul_slot = (fn_va + off + 8u) + static_cast<ptrdiff_t>(disp);
        }
        off += ins.len;
    }
    if (!has_1e0 || !has_1b0 || !has_magic || !mul_slot || !call_flag0 || !call_flag1) return false;

    auto check_leaf_disp4 = [](uintptr_t callee, int32_t want_disp) noexcept -> bool {
        uint8_t cf[0x18]{};
        if (!eng::patch::SafeReadBytes(callee, cf, sizeof(cf))) return false;
        size_t o = 0u;
        bool matched = false;
        while (o < sizeof(cf)) {
            if (cf[o] == 0xCCu) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(cf + o, sizeof(cf) - o);
            if (ins.len == 0u) break;
            if (ins.disp_size == 4u && ins.disp32 == want_disp) matched = true;
            const uint8_t op = cf[o];
            o += ins.len;
            if (op == 0xC3u) break;
        }
        return matched;
    };
    if (!check_leaf_disp4(call_flag0, 0x24C) || !check_leaf_disp4(call_flag1, 0x24D)) return false;

    if (commit) {
        g_e5_airbase_metric_mul = reinterpret_cast<const int64_t*>(mul_slot);
    }
    return true;
}

bool ValidateAndBindE5CalcAirScore(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_calc_air_score || s.near_calc_air_score < 5u || !s.rva_tag_get_index) return false;
    const uintptr_t fn_va = host_base + s.rva_calc_air_score;
    uint8_t fn[0x3B8]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    uintptr_t call0 = 0u, call1 = 0u, mul_slot = 0u;
    uintptr_t call_slot_get = 0u, call_wing_stat = 0u;
    uintptr_t last_direct_call = 0u;
    uint32_t call_idx = 0u;
    bool has_magic = false;
    bool has_stat33 = false, has_wing7c = false, has_grp28 = false, has_grp34 = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = fn + off;
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            if (call_idx == 0u) call0 = tgt;
            else if (call_idx == 1u) call1 = tgt;
            if (!call_slot_get && call_idx >= 2u && VerifyE5AirBaseSlotGetter(tgt)) {
                call_slot_get = tgt;
            }
            last_direct_call = tgt;
            ++call_idx;
        }
        if (ins.imm_size == 4u && sig_x64::ReadS32(p + ins.imm_off) == 0x33) has_stat33 = true;
        if (ins.disp_size == 1u || ins.disp_size == 4u) {
            if (ins.disp32 == 0x7C) has_wing7c = true;
            if (ins.disp32 == 0x28) has_grp28  = true;
            if (ins.disp32 == 0x34) has_grp34  = true;
        }
        if (!call_wing_stat && last_direct_call && ins.imm_size == 4u &&
            sig_x64::ReadS32(p + ins.imm_off) == 100000) {
            call_wing_stat = last_direct_call;
        }
        if (ins.len == 10u && p[0] == 0x49u && p[1] == 0xBCu) {
            uint64_t imm = 0u;
            std::memcpy(&imm, p + 2u, 8u);
            if (imm == 0x29F16B11C6D1E109ULL) has_magic = true;
        }
        if (ins.len == 8u && p[0] == 0x48u && p[1] == 0x0Fu && p[2] == 0xAFu && p[3] == 0x1Du) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 4u, 4u);
            mul_slot = (fn_va + off + 8u) + static_cast<ptrdiff_t>(disp);
        }
        off += ins.len;
    }
    if (!call0 || call0 != call1 || !mul_slot || !has_magic || !call_slot_get || !call_wing_stat ||
        !has_stat33 || !has_wing7c || !has_grp28 || !has_grp34) {
        return false;
    }

    uintptr_t hop2 = 0u;
    {
        uint8_t h1[0xB0]{};
        if (!eng::patch::SafeReadBytes(call_wing_stat, h1, sizeof(h1))) return false;
        size_t o = 0u;
        while (o < sizeof(h1)) {
            if (h1[o] == 0xCCu && (o + 1u >= sizeof(h1) || h1[o + 1u] == 0xCCu)) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(h1 + o, sizeof(h1) - o);
            if (ins.len == 0u) break;
            if (ins.is_direct_call_rel32) {
                hop2 = (call_wing_stat + o + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            }
            const uint8_t op = h1[o];
            o += ins.len;
            if (op == 0xC3u) break;
        }
    }
    if (!hop2) return false;

    uintptr_t hop3 = 0u;
    bool has_970 = false, has_390 = false;
    {
        uint8_t h2[0x100]{};
        if (!eng::patch::SafeReadBytes(hop2, h2, sizeof(h2))) return false;
        size_t o = 0u;
        while (o < sizeof(h2)) {
            if (h2[o] == 0xCCu && (o + 1u >= sizeof(h2) || h2[o + 1u] == 0xCCu)) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(h2 + o, sizeof(h2) - o);
            if (ins.len == 0u) break;
            if (ins.disp_size == 4u && ins.disp32 == 0x970) has_970 = true;
            if (ins.disp_size == 4u && ins.disp32 == 0x390) has_390 = true;
            if (has_970 && !hop3 && ins.is_direct_call_rel32) {
                hop3 = (hop2 + o + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            }
            const uint8_t op = h2[o];
            o += ins.len;
            if (op == 0xC3u) break;
        }
    }
    if (!has_970 || !has_390 || !hop3) return false;

    uintptr_t hop4 = 0u;
    bool has_18 = false;
    int64_t dec_stride = 0LL;
    {
        uint8_t h3[0xB0]{};
        if (!eng::patch::SafeReadBytes(hop3, h3, sizeof(h3))) return false;
        size_t o = 0u;
        while (o < sizeof(h3)) {
            if (h3[o] == 0xCCu && (o + 1u >= sizeof(h3) || h3[o + 1u] == 0xCCu)) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(h3 + o, sizeof(h3) - o);
            if (ins.len == 0u) break;
            const uint8_t* const p = h3 + o;
            if (!hop4 && ins.is_direct_call_rel32) {
                hop4 = (hop3 + o + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            }
            if (ins.disp_size == 1u && ins.disp32 == 0x18 &&
                ins.opcode_off >= 1u && p[ins.opcode_off - 1u] == 0x0Fu && p[ins.opcode_off] == 0xBEu) {
                has_18 = true;
            }
            if (!dec_stride && ins.imm_size == 4u) {
                const int32_t imm = sig_x64::ReadS32(p + ins.imm_off);
                if (imm >= 0x250 && imm <= 0x300 && (imm & 7) == 0) {
                    dec_stride = static_cast<int64_t>(imm);
                }
            }
            o += ins.len;
        }
    }
    if (!hop4 || !has_18 || dec_stride == 0LL) return false;

    bool has_ctz_sar = false;
    {
        uint8_t h4[0x140]{};
        if (!eng::patch::SafeReadBytes(hop4, h4, sizeof(h4))) return false;
        size_t o = 0u;
        while (o < sizeof(h4)) {
            if (h4[o] == 0xCCu && (o + 1u >= sizeof(h4) || h4[o + 1u] == 0xCCu)) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(h4 + o, sizeof(h4) - o);
            if (ins.len == 0u) break;
            const uint8_t* const p = h4 + o;
            if (ins.len == 2u && p[0] == 0xD1u && p[1] == 0xFBu) {
                has_ctz_sar = true;
            }
            o += ins.len;
            if (p[0] == 0xC3u) break;
        }
    }
    if (!has_ctz_sar) return false;

    if (commit) {
        g_fn_e5_get_air_data     = reinterpret_cast<FnE5GetAirData>(call0);
        g_e5_air_score_mult_slot = reinterpret_cast<const int64_t*>(mul_slot);
        g_fn_e5_tag_idx          = reinterpret_cast<FnE5TagGetIndex>(host_base + s.rva_tag_get_index);
        g_e5_wing_stat_stride    = dec_stride;
    }
    return true;
}

bool ValidateAndBindE5CollectMissionWings(uintptr_t host_base, const hoi4_sigs::ResolvedSigs& s, bool commit = true) noexcept {
    if (!s.rva_collect_mission_wings || s.near_collect_mission_wings < 5u || !s.rva_tag_get_index) return false;
    E5ResolveHandleBindings hmgr{};
    if (!ValidateAndBindResolveHandleE5(host_base, s, hmgr)) return false;

    const uintptr_t fn_va = host_base + s.rva_collect_mission_wings;
    uint8_t fn[0x32C]{};
    if (!eng::patch::SafeReadBytes(fn_va, fn, sizeof(fn))) return false;
    uintptr_t grow_ptr = 0u;
    bool has_140 = false, has_c8 = false, has_730 = false;
    bool has_callee_1b4 = false, has_callee_slot30_b8 = false, has_callee_wing30 = false;
    size_t off = 0u;
    while (off < sizeof(fn)) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, sizeof(fn) - off);
        if (ins.len == 0u) break;
        const uint8_t* const p = fn + off;
        if (ins.is_direct_call_rel32) {
            const uintptr_t tgt = (fn_va + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
            uint8_t cf[0x18]{};
            const bool cf_ok = eng::patch::SafeReadBytes(tgt, cf, sizeof(cf));
            if (cf_ok && !has_callee_1b4) {
                size_t o = 0u;
                while (o < sizeof(cf)) {
                    if (cf[o] == 0xCCu) break;
                    const sig_x64::InsnInfo ci = sig_x64::DecodeInsn(cf + o, sizeof(cf) - o);
                    if (ci.len == 0u) break;
                    if (ci.disp_size == 4u && ci.disp32 == 0x1B4) has_callee_1b4 = true;
                    const uint8_t cop = cf[o];
                    o += ci.len;
                    if (cop == 0xC3u) break;
                }
            }
            if (!has_callee_slot30_b8 && VerifyE5AirBaseSlotGetter(tgt)) {
                has_callee_slot30_b8 = true;
            }
            if (cf_ok && !has_callee_wing30) {
                const sig_x64::InsnInfo ci0 = sig_x64::DecodeInsn(cf, 0x10u);
                if (ci0.len >= 4u && ci0.len < sizeof(cf) && ci0.disp_size == 1u && ci0.disp32 == 0x30 && cf[ci0.len] == 0xC3u) {
                    has_callee_wing30 = true;
                }
            }
        }
        if (ins.disp_size == 4u && ins.disp32 == 0x140) has_140 = true;
        if (ins.disp_size == 4u && ins.disp32 == 0xC8)  has_c8  = true;
        if (ins.disp_size == 4u && ins.disp32 == 0x730) has_730 = true;
        if (ins.len == 8u && p[0] == 0xF3u && p[1] == 0x0Fu && p[2] == 0x10u && p[3] == 0x35u) {
            int32_t disp = 0;
            std::memcpy(&disp, p + 4u, 4u);
            grow_ptr = (fn_va + off + 8u) + static_cast<ptrdiff_t>(disp);
        }
        off += ins.len;
    }
    if (!has_140 || !has_c8 || !has_730 || !grow_ptr ||
        !has_callee_1b4 || !has_callee_slot30_b8 || !has_callee_wing30) {
        return false;
    }
    if (commit) {
        CommitResolveHandleE5(hmgr);
        g_e5_cmw_grow_factor = reinterpret_cast<const float*>(grow_ptr);
        g_fn_e5_tag_idx      = reinterpret_cast<FnE5TagGetIndex>(host_base + s.rva_tag_get_index);
    }
    return true;
}

void PrepareLateAccelContext(uintptr_t host_base, const LateAccelContext& ctx) noexcept {
    g_ctx = ctx;
    const auto& s = hoi4_sigs::g_sigs;
    if (s.rva_country_tag_mgr) {
        g_country_tag_mgr_slot = reinterpret_cast<const uint8_t* const*>(host_base + s.rva_country_tag_mgr);
    }
}

bool InitLateAccel(uintptr_t host_base, const LateAccelContext& ctx) {
    PrepareLateAccelContext(host_base, ctx);
    const auto& s = hoi4_sigs::g_sigs;
    bool any = false;

    auto hook_late = [&](const char* name, uint32_t rva, uint8_t near_len, void* detour, void** orig_out) -> bool {
        if (!rva || near_len < 5u) return false;
        const uintptr_t addr = host_base + rva;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* dummy_orig = nullptr;
        if (eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14, detour,
                                          orig_out ? orig_out : &dummy_orig)) {
            ++g_hooks_installed;
            any = true;
            return true;
        }
        return false;
    };

    if (s.rva_build_var_name && s.near_build_var_name >= 5u) {
        hook_late("HOI4_BuildVariableName", s.rva_build_var_name, s.near_build_var_name,
                  reinterpret_cast<void*>(&DetourBuildVarName),
                  reinterpret_cast<void**>(&g_orig_build_var_name));
    }

    if (g_ctx.eval_sv_fn && s.rva_is_in_array_trig && s.near_is_in_array_trig >= 5u) {
        hook_late("HOI4_IsInArrayTrigger", s.rva_is_in_array_trig, s.near_is_in_array_trig,
                  reinterpret_cast<void*>(&DetourIsInArrayTrigger),
                  reinterpret_cast<void**>(&g_orig_is_in_array_trig));
    }

    if (g_ctx.gamestate_slot && g_ctx.prof_enabled_slot && g_ctx.tls_index_slot &&
        g_ctx.sv_guard_ctor_fn && g_ctx.sv_guard_dtor_fn &&
        s.rva_effect_log_slot && s.rva_effect_check_scope &&
        s.rva_effect_execute && s.near_effect_execute >= 5u) {
        g_effect_log_slot       = reinterpret_cast<const uint8_t*>(host_base + s.rva_effect_log_slot);
        g_fn_effect_check_scope = reinterpret_cast<FnEffectCheckScope>(host_base + s.rva_effect_check_scope);
        g_addr_effect_execute   = reinterpret_cast<const void*>(host_base + s.rva_effect_execute);
        if (hook_late("HOI4_EffectExecute", s.rva_effect_execute, s.near_effect_execute,
                      reinterpret_cast<void*>(&DetourEffectExecute),
                      reinterpret_cast<void**>(&g_orig_effect_execute))) {
            if (s.rva_effect_list_exec && s.near_effect_list_exec >= 5u) {
                hook_late("HOI4_ScriptedEffectList", s.rva_effect_list_exec, s.near_effect_list_exec,
                          reinterpret_cast<void*>(&DetourScriptedEffectList), nullptr);
            }
        }
    }

    if (s.rva_equip_is_all_zero && s.near_equip_is_all_zero >= 5u) {
        hook_late("HOI4_EquipPoolIsAllZero", s.rva_equip_is_all_zero, s.near_equip_is_all_zero,
                  reinterpret_cast<void*>(&DetourEquipPoolIsAllZero), nullptr);
    }
    if (s.rva_equip_get_amount && s.near_equip_get_amount >= 5u) {
        uint8_t eq_hdr[16]{};
        if (eng::patch::SafeReadBytes(host_base + s.rva_equip_get_amount, eq_hdr, sizeof(eq_hdr)) &&
            eq_hdr[0] == 0x4Du && eq_hdr[1] == 0x8Bu && eq_hdr[2] == 0x88u) {
            uint32_t off_arch = 0u;
            std::memcpy(&off_arch, eq_hdr + 3, 4u);
            if (off_arch >= 0x400u && off_arch <= 0x800u) {
                g_off_equip_arch = off_arch;
                hook_late("HOI4_EquipPoolGetAmount", s.rva_equip_get_amount, s.near_equip_get_amount,
                          reinterpret_cast<void*>(&DetourEquipPoolGetAmount), nullptr);
            }
        }
    }

    if (s.rva_cgui_cleanup && s.near_cgui_cleanup >= 5u && s.rva_cgui_post_cleanup) {
        g_fn_cgui_post_cleanup = reinterpret_cast<FnCGuiPostCleanup>(host_base + s.rva_cgui_post_cleanup);
        hook_late("HOI4_CGuiCleanupDeleted", s.rva_cgui_cleanup, s.near_cgui_cleanup,
                  reinterpret_cast<void*>(&DetourCleanupDeletedGuiObjects), nullptr);
    }

    if (s.rva_order_get_root && s.near_order_get_root >= 5u &&
        s.rva_order_get_parent && s.near_order_get_parent >= 5u &&
        s.rva_order_update_cache && s.rva_rwlock_wlock && s.rva_rwlock_wunlock) {
        g_fn_rwlock_wlock       = reinterpret_cast<FnRWLockOp>(host_base + s.rva_rwlock_wlock);
        g_fn_rwlock_wunlock     = reinterpret_cast<FnRWLockOp>(host_base + s.rva_rwlock_wunlock);
        g_fn_order_update_cache = reinterpret_cast<FnOrderUpdateCache>(host_base + s.rva_order_update_cache);
        if (hook_late("HOI4_OrderGetRootGroup", s.rva_order_get_root, s.near_order_get_root,
                      reinterpret_cast<void*>(&DetourOrderGetRootGroup), nullptr)) {
            if (!hook_late("HOI4_OrderGetParentGroup", s.rva_order_get_parent, s.near_order_get_parent,
                           reinterpret_cast<void*>(&DetourOrderGetParentGroup), nullptr)) {
                eng::patch::UninstallPatchByTarget(host_base + s.rva_order_get_root);
                --g_hooks_installed;
            }
        }
    }
    if (s.rva_order_find_owner && s.near_order_find_owner >= 5u) {
        hook_late("HOI4_OrderFindOwner", s.rva_order_find_owner, s.near_order_find_owner,
                  reinterpret_cast<void*>(&DetourOrderFindOwner), nullptr);
    }

    if (s.rva_accum_subunit_stats && s.near_accum_subunit_stats >= 5u) {
        uint8_t acc_code[0x240]{};
        if (eng::patch::SafeReadBytes(host_base + s.rva_accum_subunit_stats, acc_code, sizeof(acc_code))) {
            bool has_4e = false, has_4f = false, has_3d_250 = false;
            for (size_t k = 0u; k + 3u <= sizeof(acc_code); ++k) {
                if (acc_code[k] == 0x83u && acc_code[k + 1] == 0xFBu) {
                    if (acc_code[k + 2] == 0x4Eu) has_4e = true;
                    else if (acc_code[k + 2] == 0x4Fu) has_4f = true;
                }
                if (k + 12u <= sizeof(acc_code) &&
                    acc_code[k] == 0x83u && acc_code[k + 1] == 0xFBu && acc_code[k + 2] == 0x3Du &&
                    acc_code[k + 5] == 0x49u && acc_code[k + 6] == 0x8Bu && acc_code[k + 7] == 0x90u &&
                    acc_code[k + 8] == 0x50u && acc_code[k + 9] == 0x02u && acc_code[k + 10] == 0x00u && acc_code[k + 11] == 0x00u) {
                    has_3d_250 = true;
                }
            }
            if (has_4f && has_3d_250 && !has_4e) {
                g_accum_stat_count = 0x4F;
                hook_late("HOI4_AccumSubUnitStats", s.rva_accum_subunit_stats, s.near_accum_subunit_stats,
                          reinterpret_cast<void*>(&DetourAccumSubUnitStats), nullptr);
            } else if (has_4e && !has_4f) {
                g_accum_stat_count = 0x4E;
                hook_late("HOI4_AccumSubUnitStats", s.rva_accum_subunit_stats, s.near_accum_subunit_stats,
                          reinterpret_cast<void*>(&DetourAccumSubUnitStats), nullptr);
            }
        }
    }

    bool land_astar_hooked = false;
    if (ValidateAndBindLandAStar(host_base, s)) {
        if (hook_late("HOI4_LandAStar", s.rva_land_astar, s.near_land_astar,
                      reinterpret_cast<void*>(&DetourLandAStar),
                      reinterpret_cast<void**>(&g_orig_land_astar))) {
            land_astar_hooked = true;
        }
    }

    if (!land_astar_hooked && s.rva_land_astar_zero_loop) {
        static constexpr uint8_t kExpZero31[31] = {
            0x8B, 0xCF, 0x49, 0x8D, 0x45, 0x10, 0x0F, 0x1F, 0x40, 0x00,
            0x48, 0x89, 0x70, 0xF0, 0x48, 0x89, 0x70, 0xF8, 0x48, 0x89, 0x30,
            0x48, 0x8D, 0x40, 0x18, 0xFF, 0xC9, 0x85, 0xC9, 0x7F, 0xEB
        };
        static constexpr uint8_t kPatErms31[31] = {
            0x48, 0x89, 0xFA,
            0x8B, 0xCF,
            0x48, 0x8D, 0x0C, 0x49,
            0x48, 0xC1, 0xE1, 0x03,
            0x49, 0x8B, 0xFD,
            0x31, 0xC0,
            0xF3, 0xAA,
            0x48, 0x89, 0xD7,
            // Canonical 8B multi-byte NOP (D1-OPT-06)
            0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        if (eng::patch::InstallCodeBytesPatch("HOI4_LandAStar_ERMS",
                                              host_base + s.rva_land_astar_zero_loop,
                                              kExpZero31, kPatErms31, sizeof(kExpZero31))) {
            ++g_erms_patches;
            any = true;
        }
    }

    if (g_ctx.gamestate_slot && g_ctx.off_gs_tag_to_idx && g_ctx.off_gs_countries &&
        s.rva_tshare_v16 && s.near_tshare_v16 >= 5u &&
        s.off_tshare_members_ptr && s.off_tshare_members_cnt &&
        s.off_country_tech && s.off_tech_id &&
        s.off_ctech_entries_ptr && s.off_ctech_entries_cnt &&
        s.off_entry_excl_ptr && s.off_entry_excl_cnt &&
        s.off_entry_status && s.off_entry_techdef &&
        s.off_entry_level && s.off_techdef_maxlvl) {
        g_ts_off.members_ptr    = s.off_tshare_members_ptr;
        g_ts_off.members_cnt    = s.off_tshare_members_cnt;
        g_ts_off.country_tech   = s.off_country_tech;
        g_ts_off.tech_id        = s.off_tech_id;
        g_ts_off.entries_ptr    = s.off_ctech_entries_ptr;
        g_ts_off.entries_cnt    = s.off_ctech_entries_cnt;
        g_ts_off.excl_ptr       = s.off_entry_excl_ptr;
        g_ts_off.excl_cnt       = s.off_entry_excl_cnt;
        g_ts_off.entry_status   = s.off_entry_status;
        g_ts_off.entry_techdef  = s.off_entry_techdef;
        g_ts_off.entry_level    = s.off_entry_level;
        g_ts_off.techdef_maxlvl = s.off_techdef_maxlvl;
        hook_late("HOI4_TechSharingV16", s.rva_tshare_v16, s.near_tshare_v16,
                  reinterpret_cast<void*>(&DetourTechSharingCountResearched),
                  reinterpret_cast<void**>(&g_orig_tshare_v16));
    }

    if (g_ctx.sea_dist_slot && g_ctx.state_path_recon_fn && g_ctx.get_prov_edge_target_fn &&
        s.rva_railway_astar && s.near_railway_astar >= 5u) {
        hook_late("HOI4_RailwayAStar", s.rva_railway_astar, s.near_railway_astar,
                  reinterpret_cast<void*>(&DetourRailwayAStar),
                  reinterpret_cast<void**>(&g_orig_railway_astar));
    }

    if (s.rva_sup_lambda6 && s.near_sup_lambda6 >= 5u && s.rva_sup_lambda6_callee) {
        g_fn_sup_lambda6_callee = reinterpret_cast<FnSupLambda6Callee>(host_base + s.rva_sup_lambda6_callee);
        uint8_t cp[0x1C]{};
        g_sup_l6_inline_ok =
            eng::patch::SafeReadBytes(host_base + s.rva_sup_lambda6_callee, cp, sizeof(cp)) &&
            (cp[0x06] == 0x48u && cp[0x07] == 0x8Bu && cp[0x08] == 0x41u && cp[0x09] == 0x78u &&
             cp[0x0D] == 0x83u && cp[0x0E] == 0xB8u && cp[0x0F] == 0x84u && cp[0x10] == 0x04u &&
             cp[0x11] == 0x00u && cp[0x12] == 0x00u && cp[0x13] == 0x00u &&
             cp[0x16] == 0x8Bu && cp[0x17] == 0x81u && cp[0x18] == 0xB8u && cp[0x19] == 0x00u &&
             cp[0x1A] == 0x00u && cp[0x1B] == 0x00u);
        hook_late("HOI4_SupLambda6", s.rva_sup_lambda6, s.near_sup_lambda6,
                  reinterpret_cast<void*>(&DetourSupplyLambda6),
                  reinterpret_cast<void**>(&g_orig_sup_lambda6));
    }

    if (s.rva_sup_lambda4 && s.near_sup_lambda4 >= 5u && s.rva_sup_lambda4_callee) {
        g_fn_sup_lambda4_callee = reinterpret_cast<FnSupLambda4Callee>(host_base + s.rva_sup_lambda4_callee);
        hook_late("HOI4_SupLambda4", s.rva_sup_lambda4, s.near_sup_lambda4,
                  reinterpret_cast<void*>(&DetourSupplyLambda4),
                  reinterpret_cast<void**>(&g_orig_sup_lambda4));
    }

    if (s.rva_sup_lambda_rst && s.near_sup_lambda_rst >= 5u && s.rva_sup_lambda_rst_callee) {
        g_fn_sup_lambda_rst_callee = reinterpret_cast<FnSupLambdaRstCallee>(host_base + s.rva_sup_lambda_rst_callee);
        hook_late("HOI4_SupLambdaRst", s.rva_sup_lambda_rst, s.near_sup_lambda_rst,
                  reinterpret_cast<void*>(&DetourSupplyLambdaResetNodes),
                  reinterpret_cast<void**>(&g_orig_sup_lambda_rst));
    }

    if (s.rva_clear_scope_tree && s.near_clear_scope_tree >= 5u && s.rva_clear_scope_tree_append) {
        g_fn_clear_scope_tree_append = reinterpret_cast<FnClearScopeAppend>(host_base + s.rva_clear_scope_tree_append);
        hook_late("HOI4_ClearScopeTree", s.rva_clear_scope_tree, s.near_clear_scope_tree,
                  reinterpret_cast<void*>(&DetourClearScopeTreeNode),
                  reinterpret_cast<void**>(&g_orig_clear_scope_tree));
    }

    if (s.rva_matches_ctry_tag && s.near_matches_ctry_tag >= 5u &&
        s.rva_mct_scope_ctor && s.rva_mct_scope_dtor &&
        s.rva_mct_eval_dyn_tag && s.rva_mct_resolve_tag && s.rva_mct_tag_idx) {
        g_fn_mct_scope_ctor   = reinterpret_cast<FnMctScopeCtor>(host_base + s.rva_mct_scope_ctor);
        g_fn_mct_scope_dtor   = reinterpret_cast<FnMctScopeDtor>(host_base + s.rva_mct_scope_dtor);
        g_fn_mct_eval_dyn_tag = reinterpret_cast<FnMctEvalDynTag>(host_base + s.rva_mct_eval_dyn_tag);
        g_fn_mct_resolve_tag  = reinterpret_cast<FnMctResolveTag>(host_base + s.rva_mct_resolve_tag);
        g_fn_mct_tag_idx      = reinterpret_cast<FnMctTagIdx>(host_base + s.rva_mct_tag_idx);
        hook_late("HOI4_MatchesCtryTag", s.rva_matches_ctry_tag, s.near_matches_ctry_tag,
                  reinterpret_cast<void*>(&DetourFindTargetEntryByCountryTag),
                  reinterpret_cast<void**>(&g_orig_matches_ctry_tag));
    }

    if (s.rva_ci_rh_lookup && s.near_ci_rh_lookup >= 5u && s.rva_crt_locale_changed) {
        g_crt_locale_changed_slot = reinterpret_cast<const int32_t*>(host_base + s.rva_crt_locale_changed);
        hook_late("HOI4_CaseInsensRHLookup", s.rva_ci_rh_lookup, s.near_ci_rh_lookup,
                  reinterpret_cast<void*>(&DetourCaseInsensitiveRHLookup),
                  reinterpret_cast<void**>(&g_orig_ci_rh_lookup));
    }

    if (s.rva_grad_border_fill && s.near_grad_border_fill >= 5u) {
        hook_late("HOI4_GradBorderFill", s.rva_grad_border_fill, s.near_grad_border_fill,
                  reinterpret_cast<void*>(&DetourGradientBorderFill),
                  reinterpret_cast<void**>(&g_orig_grad_border_fill));
    }

    if (s.rva_sup_dist_fn && s.near_sup_dist_fn >= 5u &&
        s.rva_sup_dist_idiv_loop && s.rva_sup_dist_nonlast && s.rva_sup_dist_last) {
        if (InstallSupplyDistIdivStub(host_base, s.rva_sup_dist_idiv_loop,
                                      s.rva_sup_dist_nonlast, s.rva_sup_dist_last)) {
            ++g_wx_micro_stubs;
            any = true;
        }
    }

    if (g_ctx.gamestate_slot && g_ctx.off_gs_tag_to_idx &&
        s.rva_sup_node_stable_sort && s.near_sup_node_stable_sort >= 5u) {
        hook_late("HOI4_SupNodeStableSort", s.rva_sup_node_stable_sort, s.near_sup_node_stable_sort,
                  reinterpret_cast<void*>(&DetourSupplyNodeStableSort),
                  reinterpret_cast<void**>(&g_orig_sup_node_stable_sort));
    }

    if (s.rva_army_member_lambda && s.near_army_member_lambda >= 5u) {
        hook_late("HOI4_ArmyMemberLambda", s.rva_army_member_lambda, s.near_army_member_lambda,
                  reinterpret_cast<void*>(&DetourArmyMemberLambda),
                  reinterpret_cast<void**>(&g_orig_army_member_lambda));
    }
    if (s.rva_strat_air_lambda && s.near_strat_air_lambda >= 5u && s.rva_strat_air_lambda_callee) {
        g_fn_strat_air_callee = reinterpret_cast<FnStratAirRangeBody>(host_base + s.rva_strat_air_lambda_callee);
        hook_late("HOI4_StratAirLambda", s.rva_strat_air_lambda, s.near_strat_air_lambda,
                  reinterpret_cast<void*>(&DetourStratAirLambda),
                  reinterpret_cast<void**>(&g_orig_strat_air_lambda));
    }

    if (s.rva_army_calc_org_regain && s.near_army_calc_org_regain >= 5u &&
        s.rva_org_scope_patch_site && s.rva_org_scope_skip_dst && s.org_dyn_mod_id) {
        if (InstallOrgRegainScopeSkipStub(host_base, s.rva_org_scope_patch_site,
                                          s.rva_org_scope_skip_dst, s.org_dyn_mod_id)) {
            ++g_wx_micro_stubs;
            any = true;
        }
    }

    if (s.rva_frontline_dbg_fn && s.near_frontline_dbg_fn >= 5u &&
        s.rva_frontline_dbg_start && s.rva_frontline_dbg_end && s.rva_frontline_dbg_stub) {
        if (InstallFrontlineDbgSkipStub(host_base, s.rva_frontline_dbg_start,
                                        s.rva_frontline_dbg_end, s.rva_frontline_dbg_stub)) {
            ++g_wx_micro_stubs;
            any = true;
        }
    }

    if (s.rva_assert_enabled_flag) {
        if (s.rva_refptr_get_mut && s.near_refptr_get_mut >= 5u &&
            InstallRefPtrFastPatch("HOI4_RefPtrMutFast", host_base, s.rva_refptr_get_mut, s.rva_assert_enabled_flag)) {
            ++g_e2_refptr_patched;
            ++g_wx_micro_stubs;
            any = true;
        }
        if (s.rva_refptr_get_const && s.near_refptr_get_const >= 5u &&
            InstallRefPtrFastPatch("HOI4_RefPtrConstFast", host_base, s.rva_refptr_get_const, s.rva_assert_enabled_flag)) {
            ++g_e2_refptr_patched;
            ++g_wx_micro_stubs;
            any = true;
        }
    }

    if (g_ctx.gamestate_slot && g_ctx.off_gs_tag_to_idx &&
        s.rva_sup_ctry2_prov && s.near_sup_ctry2_prov >= 5u &&
        s.rva_sup_ctry2_helper && s.rva_sup_ctry2_mul) {
        g_fn_sup_ctry2_helper = reinterpret_cast<FnSupCtry2Helper>(host_base + s.rva_sup_ctry2_helper);
        g_sup_ctry2_mul_slot  = reinterpret_cast<const int64_t*>(host_base + s.rva_sup_ctry2_mul);
        hook_late("HOI4_SupCtry2Prov", s.rva_sup_ctry2_prov, s.near_sup_ctry2_prov,
                  reinterpret_cast<void*>(&DetourSupplyCtry2Prov),
                  reinterpret_cast<void**>(&g_orig_sup_ctry2_prov));
    }

    if (s.rva_equip_valid_chain && s.near_equip_valid_chain >= 5u &&
        s.rva_eq_scope_ctor && s.rva_eq_scope_set_ctry && s.rva_eq_scope_dtor) {
        g_fn_eq_scope_ctor     = reinterpret_cast<FnEqScopeCtor>(host_base + s.rva_eq_scope_ctor);
        g_fn_eq_scope_set_ctry = reinterpret_cast<FnEqScopeSetCtry>(host_base + s.rva_eq_scope_set_ctry);
        g_fn_eq_scope_dtor     = reinterpret_cast<FnEqScopeDtor>(host_base + s.rva_eq_scope_dtor);
        hook_late("HOI4_EquipValidChain", s.rva_equip_valid_chain, s.near_equip_valid_chain,
                  reinterpret_cast<void*>(&DetourEquipValidChain),
                  reinterpret_cast<void**>(&g_orig_equip_valid_chain));
    }

    if (s.rva_calc_strength_ratio && s.near_calc_strength_ratio >= 5u) {
        hook_late("HOI4_CalcStrengthRatio", s.rva_calc_strength_ratio, s.near_calc_strength_ratio,
                  reinterpret_cast<void*>(&DetourCalcStrengthRatio),
                  reinterpret_cast<void**>(&g_orig_calc_strength_ratio));
    }

    if (s.rva_openlist_bfs_fn && s.near_openlist_bfs_fn >= 5u && s.rva_openlist_idiv[0]) {
        const uint32_t n = InstallOpenListIdivPatches(host_base, s.rva_openlist_idiv);
        if (n > 0u) {
            g_e2_openlist_patched = n;
            g_erms_patches += n;
            any = true;
        }
    }

    if (g_ctx.enable_prod_arena_opt) {
        if (ValidateAndBindProdHourlyUpdate(host_base, s)) {
            hook_late("HOI4_ProdHourlyUpdate", s.rva_prod_hourly_update, s.near_prod_hourly_update,
                      reinterpret_cast<void*>(&DetourProdHourlyUpdate),
                      reinterpret_cast<void**>(&g_orig_prod_hourly_update));
        }
        if (ValidateAndBindSupplyFlowCollect(host_base, s)) {
            hook_late("HOI4_SupplyFlowCollect", s.rva_supply_flow_collect, s.near_supply_flow_collect,
                      reinterpret_cast<void*>(&DetourSupplyFlowCollect),
                      reinterpret_cast<void**>(&g_orig_supply_flow_collect));
        }
        if (ValidateAndBindArenaAlloc40Zero(host_base, s)) {
            hook_late("HOI4_ArenaAlloc40Zero", s.rva_arena_alloc40_zero, s.near_arena_alloc40_zero,
                      reinterpret_cast<void*>(&DetourArenaAlloc40Zero),
                      reinterpret_cast<void**>(&g_orig_arena_alloc40_zero));
        }
    }

    if (g_ctx.enable_supply_lambdas_opt) {
        g_e4_assert_enabled_slot = s.rva_assert_enabled_flag
            ? reinterpret_cast<const uint8_t*>(host_base + s.rva_assert_enabled_flag)
            : nullptr;
        if (ValidateAndBindSupLambdaSort(host_base, s)) {
            hook_late("HOI4_SupLambdaSort", s.rva_sup_lambda_sort, s.near_sup_lambda_sort,
                      reinterpret_cast<void*>(&DetourSupLambdaSort),
                      reinterpret_cast<void**>(&g_orig_sup_lambda_sort));
        }
        if (ValidateAndBindSupLambdaCtryProv(host_base, s)) {
            hook_late("HOI4_SupLambdaCtryProv", s.rva_sup_lambda_ctry_prov, s.near_sup_lambda_ctry_prov,
                      reinterpret_cast<void*>(&DetourSupLambdaCtryProv),
                      reinterpret_cast<void**>(&g_orig_sup_lambda_ctry_prov));
        }
        if (ValidateAndBindSupLambdaCtryUpd(host_base, s)) {
            hook_late("HOI4_SupLambdaCtryUpd", s.rva_sup_lambda_ctry_upd, s.near_sup_lambda_ctry_upd,
                      reinterpret_cast<void*>(&DetourSupLambdaCtryUpd),
                      reinterpret_cast<void**>(&g_orig_sup_lambda_ctry_upd));
        }
        if (ValidateAndBindSupLambdaProvMod(host_base, s)) {
            hook_late("HOI4_SupLambdaProvMod", s.rva_sup_lambda_prov_mod, s.near_sup_lambda_prov_mod,
                      reinterpret_cast<void*>(&DetourSupLambdaProvMod),
                      reinterpret_cast<void**>(&g_orig_sup_lambda_prov_mod));
        }
    }

    if (g_ctx.enable_can_produce_opt && ValidateAndBindProdLineCanProduce(host_base, s)) {
        hook_late("HOI4_ProdLineCanProduce", s.rva_prod_line_can_produce, s.near_prod_line_can_produce,
                  reinterpret_cast<void*>(&DetourProdLineCanProduce),
                  reinterpret_cast<void**>(&g_orig_prod_line_can_produce));
    }

    if (g_ctx.enable_crt_memcmp_sse2 && ValidateAndBindE5CrtMemcmp(host_base, s)) {
        if (hook_late("HOI4_E5_CrtMemcmp", s.rva_crt_memcmp, s.near_crt_memcmp,
                      reinterpret_cast<void*>(&DetourE5CrtMemcmp),
                      reinterpret_cast<void**>(&g_orig_e5_crt_memcmp))) {
            g_e5_crt_memcmp_hooked = true;
            ++g_e5_hooks_installed;
        }
    }

    if (g_ctx.enable_sim_leaf_inlines) {
        if (ValidateAndBindE5SupRouteMinVals(host_base, s)) {
            if (hook_late("HOI4_E5_SupRouteMinVals", s.rva_sup_route_minvals, s.near_sup_route_minvals,
                          reinterpret_cast<void*>(&DetourE5SupRouteMinVals),
                          reinterpret_cast<void**>(&g_orig_e5_sup_route_minvals))) {
                ++g_e5_hooks_installed;
            }
        }
        if (ValidateAndBindE5UnitStrCap(host_base, s)) {
            if (hook_late("HOI4_E5_UnitStrCap", s.rva_unit_str_cap, s.near_unit_str_cap,
                          reinterpret_cast<void*>(&DetourE5UnitStrCap),
                          reinterpret_cast<void**>(&g_orig_e5_unit_str_cap))) {
                ++g_e5_hooks_installed;
            }
        }
        if (ValidateAndBindE5AirBaseMetric(host_base, s)) {
            if (hook_late("HOI4_E5_AirBaseMetric", s.rva_airbase_metric_vfunc, s.near_airbase_metric_vfunc,
                          reinterpret_cast<void*>(&DetourE5AirBaseMetricVfunc),
                          reinterpret_cast<void**>(&g_orig_e5_airbase_metric))) {
                ++g_e5_hooks_installed;
            }
        }
    }

    if (g_ctx.enable_air_hotspot_opt) {
        if (ValidateAndBindE5CalcAirScore(host_base, s)) {
            if (hook_late("HOI4_E5_CalcAirScore", s.rva_calc_air_score, s.near_calc_air_score,
                          reinterpret_cast<void*>(&DetourE5CalcAirScore),
                          reinterpret_cast<void**>(&g_orig_e5_calc_air_score))) {
                ++g_e5_hooks_installed;
            }
        }
        if (ValidateAndBindE5CollectMissionWings(host_base, s)) {
            if (hook_late("HOI4_E5_CollectMissionWings", s.rva_collect_mission_wings, s.near_collect_mission_wings,
                          reinterpret_cast<void*>(&DetourE5CollectMissionWings),
                          reinterpret_cast<void**>(&g_orig_e5_collect_wings))) {
                ++g_e5_hooks_installed;
            }
        }
    }

    return any;
}

int64_t CalcAirScoreWingTermForTest(int64_t stat, int64_t cnt) noexcept {
    return ComputeAirScoreWingTerm(stat, cnt);
}

LateAccelStats GetLateAccelStats() noexcept {
    LateAccelStats st{};
    st.hooks_installed   = g_hooks_installed;
    st.erms_patches      = g_erms_patches;
    st.wx_micro_stubs    = g_wx_micro_stubs;
    st.cgui_null_rescued = g_cgui_null_rescued.load(std::memory_order_relaxed);
    st.sup_l6_batches    = g_sup_l6_batches.load(std::memory_order_relaxed);
    st.sup_l4_batches    = g_sup_l4_batches.load(std::memory_order_relaxed);
    st.sup_lrst_batches  = g_sup_lrst_batches.load(std::memory_order_relaxed);
    st.scope_tree_noop   = g_scope_tree_noop.load(std::memory_order_relaxed);
    st.mct_static_fast   = g_mct_static_fast.load(std::memory_order_relaxed);
    st.lxd_army_batches  = g_lxd_army_batches.load(std::memory_order_relaxed);
    st.lxd_air_batches   = g_lxd_air_batches.load(std::memory_order_relaxed);
    st.land_astar_fast   = g_land_astar_fast.load(std::memory_order_relaxed);
    uint64_t org_skips = 0u;
    for (size_t i = 0u; i < kE2OrgSkipShardCount; ++i) {
        org_skips += g_e2_org_skip_shards[i].count.load(std::memory_order_relaxed);
    }
    st.org_scope_skip    = org_skips;
    st.frt_dbg_skip      = g_e2_frt_dbg_skip.load(std::memory_order_relaxed);
    st.refptr_patched    = g_e2_refptr_patched;
    st.openlist_patched  = g_e2_openlist_patched;
    st.sup_ctry2_fast    = g_e2_sup_ctry2_fast.load(std::memory_order_relaxed);
    st.eq_chain_fast     = g_e2_eq_chain_fast.load(std::memory_order_relaxed);
    st.str_ratio_fast    = g_e2_str_ratio_fast.load(std::memory_order_relaxed);
    st.prod_memo_hits    = g_e3_prod_memo_hits.load(std::memory_order_relaxed);
    st.prod_vtc_hits     = g_e3_prod_vtc_hits.load(std::memory_order_relaxed);
    st.supply_flow_fast  = g_e3_supply_flow_fast.load(std::memory_order_relaxed);
    st.arena_zero_fast   = g_e3_arena_zero_fast.load(std::memory_order_relaxed);
    st.e4_sup_lambda_batches = g_e4_sup_lambda_batches.load(std::memory_order_relaxed);
    st.e4_can_produce_fast   = g_e4_can_produce_fast.load(std::memory_order_relaxed);
    st.e5_hooks_installed    = g_e5_hooks_installed;
    st.e5_crt_memcmp_hooked  = g_e5_crt_memcmp_hooked;
    st.e5_route_minvals_fast = g_e5_route_minvals_fast.load(std::memory_order_relaxed);
    st.e5_unit_str_cap_fast  = g_e5_unit_str_cap_fast.load(std::memory_order_relaxed);
    st.e5_airbase_metric_fast = g_e5_airbase_metric_fast.load(std::memory_order_relaxed);
    st.e5_calc_air_score_fast = g_e5_calc_air_score_fast.load(std::memory_order_relaxed);
    st.e5_collect_wings_fast  = g_e5_collect_wings_fast.load(std::memory_order_relaxed);
    return st;
}

bool RunLateAccelUnitTests() {
    {
        const int32_t fmt_cases[] = { 0, 1, -1, 9, 10, 42, -42, 123456, -987654, 2147483647, -2147483647 - 1 };
        for (int32_t v : fmt_cases) {
            char got[24]{}, exp[24]{};
            const size_t n = algo::FormatInt32Decimal(got, v);
            got[n] = '\0';
            _snprintf_s(exp, sizeof(exp), _TRUNCATE, "%d", v);
            if (std::strcmp(got, exp) != 0) {
                printf("[FAIL] LateAccel FormatInt32Decimal mismatch v=%d got=%s exp=%s\n", v, got, exp);
                return false;
            }
        }
        const uint32_t u_cases[] = { 0u, 1u, 9u, 10u, 50000u, 99999u, 4294967295u };
        for (uint32_t u : u_cases) {
            char got[24]{}, exp[24]{};
            const size_t n = algo::FormatUInt32Decimal(got, u);
            got[n] = '\0';
            _snprintf_s(exp, sizeof(exp), _TRUNCATE, "%u", u);
            if (std::strcmp(got, exp) != 0) {
                printf("[FAIL] LateAccel FormatUInt32Decimal mismatch u=%u\n", u);
                return false;
            }
        }
    }

    {
        const auto saved_ctx = g_ctx;
        const auto saved_mgr = g_country_tag_mgr_slot;
        g_ctx.op_new_fn = +[](size_t sz) noexcept -> void* { return std::malloc(sz); };

        alignas(16) uint8_t end_node[0x40]{};
        alignas(16) uint8_t ger_node[0x40]{};
        *reinterpret_cast<uint8_t**>(ger_node + 0x08) = end_node;
        std::memcpy(ger_node + 0x10, "GER", 4);
        *reinterpret_cast<uint64_t*>(ger_node + 0x20) = 3ULL;
        *reinterpret_cast<uint64_t*>(ger_node + 0x28) = 15ULL;
        *reinterpret_cast<int32_t*>(ger_node + 0x30)  = 5;

        uint8_t* bkts[8 * 2]{};
        for (int b = 0; b < 8; ++b) { bkts[b * 2] = end_node; bkts[b * 2 + 1] = end_node; }
        const uint32_t h_ger = algo::Fnv1a32("GER", 3u) & 7u;
        bkts[h_ger * 2 + 0] = ger_node;
        bkts[h_ger * 2 + 1] = ger_node;

        int32_t resolved_tbl[8]{ 0, 1, 2, 3, 4, 5, 6, 7 };
        alignas(16) uint8_t fake_mgr[0x90]{};
        *reinterpret_cast<int32_t**>(fake_mgr + 0x30) = resolved_tbl;
        *reinterpret_cast<int32_t*>(fake_mgr + 0x3C)  = 8;
        *reinterpret_cast<uint8_t**>(fake_mgr + 0x50) = end_node;
        *reinterpret_cast<uint8_t***>(fake_mgr + 0x60) = bkts;
        *reinterpret_cast<uint64_t*>(fake_mgr + 0x78) = 7ULL;
        const uint8_t* mgr_ptr = fake_mgr;
        g_country_tag_mgr_slot = &mgr_ptr;

        auto* fake_ctry = new uint8_t[0x500]{};
        *reinterpret_cast<int32_t*>(fake_ctry + 0x484) = 10;
        uint32_t t2i[8]{ 0, 1, 2, 3, 4, 5, 6, 7 };
        const uint8_t* ctrys[8]{ nullptr, nullptr, nullptr, nullptr, nullptr, fake_ctry, nullptr, nullptr };
        alignas(16) uint8_t tag_strs[8 * 32]{};
        std::memcpy(tag_strs + 5 * 32, "GER", 4);
        *reinterpret_cast<uint64_t*>(tag_strs + 5 * 32 + 0x10) = 3ULL;
        *reinterpret_cast<uint64_t*>(tag_strs + 5 * 32 + 0x18) = 15ULL;

        int dummy_state = 1;
        const void* states[64]{};
        states[42] = &dummy_state;
        auto* fake_gs = new uint8_t[0x400]{};
        *reinterpret_cast<const void***>(fake_gs + 0x2C8)    = states;
        *reinterpret_cast<int32_t*>(fake_gs + 0x2D4)         = 64;
        *reinterpret_cast<const uint8_t***>(fake_gs + 0x310) = ctrys;
        *reinterpret_cast<int32_t*>(fake_gs + 0x31C)         = 8;
        *reinterpret_cast<uint32_t**>(fake_gs + 0x340)       = t2i;
        *reinterpret_cast<int32_t*>(fake_gs + 0x34C)         = 8;
        *reinterpret_cast<uint8_t**>(fake_gs + 0x358)        = tag_strs;
        *reinterpret_cast<int32_t*>(fake_gs + 0x364)         = 8;
        const uint8_t* gs_ptr = fake_gs;

        g_ctx.gamestate_slot    = &gs_ptr;
        g_ctx.off_gs_countries  = 0x310u;
        g_ctx.off_gs_tag_to_idx = 0x340u;

        alignas(16) uint8_t pfx_sv[0xA0]{}; pfx_sv[9] = 1u;
        alignas(16) uint8_t sv_b[0xC0]{};
        std::memcpy(sv_b + 0x70, "eq@", 4);
        *reinterpret_cast<uint64_t*>(sv_b + 0x80) = 3ULL;
        *reinterpret_cast<uint64_t*>(sv_b + 0x88) = 15ULL;
        *reinterpret_cast<const uint8_t**>(sv_b + 0x90) = pfx_sv;
        alignas(16) uint8_t idx_val[0xA0]{}; idx_val[9] = 1u;
        *reinterpret_cast<int64_t*>(idx_val + 0x40) = 700000LL;

        alignas(16) uint8_t out_s[0x20]{};
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0x40000000ULL | 'G' | ('E' << 8) | ('R' << 16));
        DetourBuildVarName(sv_b, out_s, nullptr, idx_val);
        bool ok_dyn = (std::strcmp(reinterpret_cast<const char*>(out_s), "eq@ger^7") == 0);

        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0xFFFFFFFFC0000000ULL | 42ULL);
        DetourBuildVarName(sv_b, out_s, nullptr, idx_val);
        ok_dyn = ok_dyn && (std::strcmp(reinterpret_cast<const char*>(out_s), "eq@42^7") == 0);

        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = 350000LL;
        DetourBuildVarName(sv_b, out_s, nullptr, idx_val);
        ok_dyn = ok_dyn && (std::strcmp(reinterpret_cast<const char*>(out_s), "eq@3_50000^7") == 0);

        const char* long_base = "bice_late_game_equipment_array@";
        *reinterpret_cast<const char**>(sv_b + 0x70) = long_base;
        *reinterpret_cast<uint64_t*>(sv_b + 0x80)    = std::strlen(long_base);
        *reinterpret_cast<uint64_t*>(sv_b + 0x88)    = 63ULL;
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40)   = static_cast<int64_t>(0x40000000ULL | 'G' | ('E' << 8) | ('R' << 16));
        alignas(16) uint8_t idx_num[0xA0]{}; idx_num[0x98] = 1u;
        DetourBuildVarName(sv_b, out_s, nullptr, idx_num);
        const char* heap_ptr = *reinterpret_cast<const char* const*>(out_s);
        ok_dyn = ok_dyn && heap_ptr != nullptr &&
                 std::strcmp(heap_ptr, "bice_late_game_equipment_array@ger^num") == 0;
        std::free(const_cast<char*>(heap_ptr));

        char rbuf[32]{};
        size_t rlen = 0u;
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0x41000000ULL | 'G' | ('E' << 8) | ('R' << 16));
        ok_dyn = ok_dyn && !TryFormatDynamicVarPrefix(pfx_sv, nullptr, rbuf, sizeof(rbuf), rlen);
        t2i[5] = 0xFFFFFFFFu;
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0x40000000ULL | 'G' | ('E' << 8) | ('R' << 16));
        ok_dyn = ok_dyn && !TryFormatDynamicVarPrefix(pfx_sv, nullptr, rbuf, sizeof(rbuf), rlen);
        alignas(16) uint8_t empty_umap[0x40]{};
        ok_dyn = ok_dyn && (algo::MsvcUnorderedMapFindFnv1a(empty_umap, "GER", 3ULL) == nullptr);

        delete[] fake_ctry;
        delete[] fake_gs;
        g_ctx = saved_ctx;
        g_country_tag_mgr_slot = saved_mgr;
        if (!ok_dyn) {
            printf("[FAIL] LateAccel @TAG/@STATE/@NUMBER BuildVarName mismatch\n");
            return false;
        }
    }

    {
        struct EquipPair { const uint8_t* arch; int64_t amount; };
        auto* arch_a = new uint8_t[0x20]{}; arch_a[0x10] = 1u;
        auto* arch_b = new uint8_t[0x20]{}; arch_b[0x10] = 1u;
        auto* arch_off = new uint8_t[0x20]{}; arch_off[0x10] = 0u;
        auto* eq_a = new uint8_t[0x550]{}; *reinterpret_cast<const uint8_t**>(eq_a + 0x538) = arch_a;
        auto* eq_b = new uint8_t[0x550]{}; *reinterpret_cast<const uint8_t**>(eq_b + 0x538) = arch_b;
        auto* eq_off = new uint8_t[0x550]{}; *reinterpret_cast<const uint8_t**>(eq_off + 0x538) = arch_off;
        EquipPair epairs[7] = {
            { arch_off, 0LL }, { nullptr, 0LL }, { nullptr, 0LL }, { nullptr, 0LL },
            { arch_a, 0LL }, { nullptr, 0LL }, { arch_b, 0LL }
        };
        alignas(8) uint8_t pool_arr[0x20]{};
        *reinterpret_cast<EquipPair**>(pool_arr + 8) = epairs;
        *reinterpret_cast<int32_t*>(pool_arr + 0x14) = 7;
        bool eq_ok = (DetourEquipPoolIsAllZero(pool_arr) == 1u);
        epairs[6].amount = 42000LL;
        epairs[4].amount = 15000LL;
        epairs[0].amount = 99999LL;
        eq_ok = eq_ok && (DetourEquipPoolIsAllZero(pool_arr) == 0u);
        int64_t amt = -1LL;
        DetourEquipPoolGetAmount(pool_arr, &amt, eq_a); eq_ok = eq_ok && (amt == 15000LL);
        DetourEquipPoolGetAmount(pool_arr, &amt, eq_b); eq_ok = eq_ok && (amt == 42000LL);
        DetourEquipPoolGetAmount(pool_arr, &amt, eq_off); eq_ok = eq_ok && (amt == 0LL);
        delete[] arch_a; delete[] arch_b; delete[] arch_off;
        delete[] eq_a; delete[] eq_b; delete[] eq_off;
        if (!eq_ok) {
            printf("[FAIL] LateAccel EquipPool SSE2 mismatch\n");
            return false;
        }
    }

    {
        static uint32_t s_gui_dtor_cnt = 0u, s_gui_post_cnt = 0u;
        s_gui_dtor_cnt = 0u; s_gui_post_cnt = 0u;
        static auto fake_gui_dtor = +[](void*, uint32_t) noexcept { ++s_gui_dtor_cnt; };
        static const void* fake_gui_vt[8] = { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, reinterpret_cast<const void*>(fake_gui_dtor) };
        const auto saved_post = g_fn_cgui_post_cleanup;
        g_fn_cgui_post_cleanup = +[](void*) noexcept { ++s_gui_post_cnt; };

        auto* w_keep = new uint8_t[0x80]{}; *reinterpret_cast<const void**>(w_keep) = fake_gui_vt; w_keep[0x75] = 0u;
        auto* w_del  = new uint8_t[0x80]{}; *reinterpret_cast<const void**>(w_del)  = fake_gui_vt; w_del[0x75]  = 4u;
        uint8_t* l1[3] = { w_keep, nullptr, w_del };
        uint8_t* l2[4] = { w_keep, w_del, nullptr, w_keep };
        auto* fake_gui = new uint8_t[0x180]{};
        fake_gui[0x162] = 1u;
        *reinterpret_cast<uint8_t***>(fake_gui + 0x100) = l1;
        *reinterpret_cast<int32_t*>(fake_gui + 0x10C)   = 3;
        *reinterpret_cast<uint8_t***>(fake_gui + 0xE8)  = l2;
        *reinterpret_cast<int32_t*>(fake_gui + 0xF4)    = 4;
        const uint64_t rescued_before = g_cgui_null_rescued.load(std::memory_order_relaxed);
        DetourCleanupDeletedGuiObjects(fake_gui);
        fake_gui[0x161] = 1u;
        fake_gui[0x162] = 1u;
        DetourCleanupDeletedGuiObjects(fake_gui);
        const bool reent_blocked = (fake_gui[0x161] == 1u && fake_gui[0x162] == 1u && s_gui_post_cnt == 1u);
        g_fn_cgui_post_cleanup = saved_post;
        const bool gui_ok =
            reent_blocked &&
            *reinterpret_cast<int32_t*>(fake_gui + 0x10C) == 1 && l1[0] == w_keep &&
            *reinterpret_cast<int32_t*>(fake_gui + 0xF4)  == 2 && l2[0] == w_keep && l2[1] == w_keep &&
            s_gui_dtor_cnt == 1u && s_gui_post_cnt == 1u &&
            (g_cgui_null_rescued.load(std::memory_order_relaxed) - rescued_before) == 2u;
        delete[] w_keep; delete[] w_del; delete[] fake_gui;
        if (!gui_ok) {
            printf("[FAIL] LateAccel CGui NULL shield mismatch\n");
            return false;
        }
    }

    {
        static uint32_t s_wl = 0u, s_wu = 0u, s_upd = 0u;
        s_wl = 0u; s_wu = 0u; s_upd = 0u;
        const auto sv_wl = g_fn_rwlock_wlock;
        const auto sv_wu = g_fn_rwlock_wunlock;
        const auto sv_up = g_fn_order_update_cache;
        g_fn_rwlock_wlock   = +[](void* l) noexcept { ++s_wl; *reinterpret_cast<int32_t*>(reinterpret_cast<uint8_t*>(l) + 4) = 1; };
        g_fn_rwlock_wunlock = +[](void* l) noexcept { ++s_wu; *reinterpret_cast<int32_t*>(reinterpret_cast<uint8_t*>(l) + 4) = 0; };
        g_fn_order_update_cache = +[](void* o) noexcept {
            ++s_upd;
            auto* b = reinterpret_cast<uint8_t*>(o);
            *reinterpret_cast<void**>(b + 0x18) = reinterpret_cast<void*>(0x11110000ULL);
            *reinterpret_cast<void**>(b + 0x20) = reinterpret_cast<void*>(0x22220000ULL);
            b[0x28] = 0u;
        };

        alignas(16) uint8_t fake_ord[0x40]{};
        fake_ord[0x28] = 1u;
        void* r1 = DetourOrderGetRootGroup(fake_ord);
        void* p1 = DetourOrderGetParentGroup(fake_ord);
        void* r2 = DetourOrderGetRootGroup(fake_ord);
        g_fn_rwlock_wlock       = sv_wl;
        g_fn_rwlock_wunlock     = sv_wu;
        g_fn_order_update_cache = sv_up;
        if (r1 != reinterpret_cast<void*>(0x22220000ULL) ||
            r2 != reinterpret_cast<void*>(0x22220000ULL) ||
            p1 != reinterpret_cast<void*>(0x11110000ULL) ||
            s_wl != 1u || s_wu != 1u || s_upd != 1u) {
            printf("[FAIL] LateAccel OrderGetRoot/Parent lock-free mismatch (%u/%u/%u)\n", s_wl, s_wu, s_upd);
            return false;
        }

        void* tgt = reinterpret_cast<void*>(0xBEEF0001ULL);
        void* items0[3] = { reinterpret_cast<void*>(0x1), reinterpret_cast<void*>(0x2), reinterpret_cast<void*>(0x3) };
        void* items1[5] = { reinterpret_cast<void*>(0x4), reinterpret_cast<void*>(0x5), reinterpret_cast<void*>(0x6), tgt, reinterpret_cast<void*>(0x7) };
        auto* g0 = new uint8_t[0x240]{}; *reinterpret_cast<void***>(g0 + 0x210) = items0; *reinterpret_cast<int32_t*>(g0 + 0x21C) = 3;
        auto* g1 = new uint8_t[0x240]{}; *reinterpret_cast<void***>(g1 + 0x210) = items1; *reinterpret_cast<int32_t*>(g1 + 0x21C) = 5;
        const uint8_t* glist[2] = { g0, g1 };
        alignas(8) uint8_t larr[0x18]{};
        *reinterpret_cast<const uint8_t***>(larr) = glist;
        *reinterpret_cast<int32_t*>(larr + 0x0C)  = 2;
        const bool fo_ok = (DetourOrderFindOwner(larr, tgt) == g1) &&
                           (DetourOrderFindOwner(larr, reinterpret_cast<void*>(0xDEAD)) == nullptr);
        delete[] g0; delete[] g1;
        if (!fo_ok) {
            printf("[FAIL] LateAccel OrderFindOwner SSE2 mismatch\n");
            return false;
        }
    }

    {
        int64_t dst_ref[100]{}, dst_opt[100]{}, mod_buf[100]{}, src_buf[80]{};
        dst_ref[2] = dst_opt[2] = 150000LL;
        for (int i = 0; i < 78; ++i) {
            mod_buf[12 + i] = static_cast<int64_t>((i * 7 - 30) * 1000LL);
            dst_ref[12 + i] = dst_opt[12 + i] = static_cast<int64_t>(i * 5000LL);
        }
        const int active[] = { 0, 3, 11, 0x10, 0x25, 0x3E, 0x41, 0x45, 0x4C, 0x4D };
        for (int idx : active) src_buf[idx] = static_cast<int64_t>((idx + 1) * 12345LL);

        for (uint8_t take_max = 0u; take_max <= 1u; ++take_max) {
            for (uint8_t skip3 = 0u; skip3 <= 1u; ++skip3) {
                for (uint8_t allow3e = 0u; allow3e <= 1u; ++allow3e) {
                    const int64_t sa = 120000LL, sb = 80000LL;
                    const int32_t dc = 4;
                    for (int i = 0; i < 78; ++i) {
                        const int64_t r9 = src_buf[i];
                        if (r9 == 0) continue;
                        if (i == 0x3E && !allow3e) continue;
                        if (i == 3 && skip3) continue;
                        int64_t v = ((mod_buf[12 + i] + 100000LL) * sa) / 100000LL;
                        if (i == 0x3E) v = (v * sb) / 100000LL;
                        else if (i == 0x45) v = (v * dst_ref[2]) / 100000LL;
                        else if (i == 0x10) {}
                        else if (i == 0x41) v = (v * 100000LL) / (static_cast<int64_t>(dc) * 100000LL);
                        else v = (v * sb) / 100000LL;
                        const int64_t d = (v * r9) / 100000LL;
                        if (take_max) { if (dst_ref[12 + i] < d) dst_ref[12 + i] = d; }
                        else dst_ref[12 + i] += d;
                    }
                    DetourAccumSubUnitStats(dst_opt, mod_buf, src_buf, sa, sb, take_max, skip3, allow3e, dc);
                    if (std::memcmp(dst_ref, dst_opt, sizeof(dst_ref)) != 0) {
                        printf("[FAIL] LateAccel AccumSubUnitStats parity mismatch (%u/%u/%u)\n", take_max, skip3, allow3e);
                        return false;
                    }
                }
            }
        }
    }

    {
        const auto saved_ctx = g_ctx;
        const auto saved_off = g_ts_off;
        g_ts_off.members_ptr    = 0x18u;
        g_ts_off.members_cnt    = 0x24u;
        g_ts_off.country_tech   = 0xF60u;
        g_ts_off.tech_id        = 0x38u;
        g_ts_off.entries_ptr    = 0x88u;
        g_ts_off.entries_cnt    = 0x94u;
        g_ts_off.excl_ptr       = 0xC8u;
        g_ts_off.excl_cnt       = 0xD4u;
        g_ts_off.entry_status   = 0x170u;
        g_ts_off.entry_techdef  = 0x160u;
        g_ts_off.entry_level    = 0x174u;
        g_ts_off.techdef_maxlvl = 0x3DCu;

        auto* tech_def = new uint8_t[0x400]{};
        *reinterpret_cast<int32_t*>(tech_def + 0x38)  = 2;
        *reinterpret_cast<int32_t*>(tech_def + 0x3DC) = 1;

        auto* excl_1 = new uint8_t[0x180]{}; *reinterpret_cast<int32_t*>(excl_1 + 0x170) = 1;
        auto* excl_6 = new uint8_t[0x180]{}; *reinterpret_cast<int32_t*>(excl_6 + 0x170) = 6;
        auto* excl_2 = new uint8_t[0x180]{}; *reinterpret_cast<int32_t*>(excl_2 + 0x170) = 2;
        const uint8_t* excl_all_blk[2]  = { excl_1, excl_6 };
        const uint8_t* excl_part_blk[2] = { excl_1, excl_2 };

        auto make_entry = [&](int32_t lvl, const uint8_t* const* xarr, int32_t xcnt) -> uint8_t* {
            auto* e = new uint8_t[0x180]{};
            *reinterpret_cast<const uint8_t**>(e + 0x160)        = tech_def;
            *reinterpret_cast<int32_t*>(e + 0x174)               = lvl;
            *reinterpret_cast<const uint8_t* const**>(e + 0xC8)  = xarr;
            *reinterpret_cast<int32_t*>(e + 0xD4)                = xcnt;
            return e;
        };
        uint8_t* e_done      = make_entry(1, nullptr, 0);
        uint8_t* e_not_done  = make_entry(0, nullptr, 0);
        uint8_t* e_excl_blk  = make_entry(2, excl_all_blk, 2);
        uint8_t* e_excl_ok   = make_entry(1, excl_part_blk, 2);

        const uint8_t* ents[4][2] = {
            { nullptr, e_done },
            { nullptr, e_not_done },
            { nullptr, e_excl_blk },
            { nullptr, e_excl_ok }
        };
        uint8_t* ctechs[4]{};
        uint8_t* ctrys[5]{};
        for (int i = 0; i < 4; ++i) {
            ctechs[i] = new uint8_t[0xA0]{};
            *reinterpret_cast<const uint8_t***>(ctechs[i] + 0x88) = ents[i];
            *reinterpret_cast<int32_t*>(ctechs[i] + 0x94)         = 2;
            ctrys[i + 1] = new uint8_t[0xF80]{};
            *reinterpret_cast<uint8_t**>(ctrys[i + 1] + 0xF60)    = ctechs[i];
        }
        uint32_t t2i[8] = { 0, 1, 2, 3, 4, 0, 0, 0 };
        auto* gs = new uint8_t[0x400]{};
        *reinterpret_cast<uint8_t***>(gs + 0x310)  = ctrys;
        *reinterpret_cast<int32_t*>(gs + 0x31C)    = 5;
        *reinterpret_cast<uint32_t**>(gs + 0x340)  = t2i;
        *reinterpret_cast<int32_t*>(gs + 0x34C)    = 8;
        const uint8_t* gs_ptr = gs;
        g_ctx.gamestate_slot    = &gs_ptr;
        g_ctx.off_gs_countries  = 0x310u;
        g_ctx.off_gs_tag_to_idx = 0x340u;

        uint32_t members[6] = { 1u, 2u, 3u, 4u, 0u, 0xFFFFFFFFu };
        alignas(8) uint8_t tshare[0x40]{};
        *reinterpret_cast<uint32_t**>(tshare + 0x18) = members;
        *reinterpret_cast<int32_t*>(tshare + 0x24)   = 6;

        const int32_t got = DetourTechSharingCountResearched(tshare, tech_def);
        *reinterpret_cast<int32_t*>(tech_def + 0x38) = 0;
        const int32_t got_zero = DetourTechSharingCountResearched(tshare, tech_def);

        delete[] tech_def; delete[] excl_1; delete[] excl_6; delete[] excl_2;
        delete[] e_done; delete[] e_not_done; delete[] e_excl_blk; delete[] e_excl_ok;
        for (int i = 0; i < 4; ++i) { delete[] ctechs[i]; delete[] ctrys[i + 1]; }
        delete[] gs;
        g_ctx    = saved_ctx;
        g_ts_off = saved_off;
        if (got != 2 || got_zero != 0) {
            printf("[FAIL] LateAccel TechSharingV16 mismatch got=%d got_zero=%d\n", got, got_zero);
            return false;
        }
    }

    {
        static uint8_t* s_provs[8]{};
        static int32_t  s_edges[8][4]{};
        static int32_t  s_recon_path[16]{};
        static int32_t  s_recon_len = 0;
        static int64_t  s_total_g = -1LL;
        static uint32_t s_fallback_calls = 0u;
        static bool     s_trigger_reent = false;

        auto make_prov = [](int32_t id, int32_t x, int32_t y, int32_t deg) -> uint8_t* {
            auto* def = new uint8_t[0xD0]{};
            *reinterpret_cast<int32_t*>(def + 0x7C) = deg;
            *reinterpret_cast<int32_t*>(def + 0xB8) = x;
            *reinterpret_cast<int32_t*>(def + 0xBC) = y;
            auto* p = new uint8_t[0xC8]{};
            *reinterpret_cast<int32_t*>(p + 0xA4)  = id;
            *reinterpret_cast<uint8_t**>(p + 0xB8) = def;
            return p;
        };

        s_provs[0] = make_prov(0, 10, 0, 3);
        s_provs[1] = make_prov(1, 20, 0, 1);
        s_provs[2] = make_prov(2, 20, 0, 1);
        s_provs[3] = make_prov(3, 990, 0, 0);
        s_provs[4] = make_prov(4, 15, 0, 1);
        s_edges[0][0] = 1; s_edges[0][1] = 2; s_edges[0][2] = 4;
        s_edges[1][0] = 3; s_edges[2][0] = 3; s_edges[4][0] = 3;

        alignas(8) uint8_t fake_sea_mgr[0x60]{};
        *reinterpret_cast<int32_t*>(fake_sea_mgr + 0x40) = 1000;
        const uint8_t* sea_ptr = fake_sea_mgr;

        const auto saved_ctx  = g_ctx;
        const auto saved_orig = g_orig_railway_astar;
        g_ctx.sea_dist_slot = &sea_ptr;
        g_ctx.get_prov_edge_target_fn = +[](const uint8_t* p, int32_t idx) noexcept -> void* {
            const int32_t id = *reinterpret_cast<const int32_t*>(p + 0xA4);
            return s_provs[s_edges[id][idx]];
        };
        g_ctx.state_path_recon_fn = +[](void* node_v, void*, int32_t) noexcept {
            s_recon_len = 0;
            int32_t rev[16]{};
            int32_t n = 0;
            for (auto* cur = static_cast<RailPathNode40*>(node_v); cur && n < 16; cur = cur->parent) {
                rev[n++] = *reinterpret_cast<const int32_t*>(cur->prov + 0xA4);
            }
            for (int32_t i = 0; i < n; ++i) s_recon_path[i] = rev[n - 1 - i];
            s_recon_len = n;
        };
        g_orig_railway_astar = +[](void*, const uint8_t*, const uint8_t*, void*, int32_t, int32_t, void*,
                                   FnRailEdgePred, FnRailEdgeCost, FnRailOnSuccess) noexcept -> uint8_t {
            ++s_fallback_calls;
            return 1u;
        };

        const uint8_t* start_list[1] = { s_provs[0] };
        alignas(8) uint8_t starts_arr[0x18]{};
        *reinterpret_cast<const uint8_t***>(starts_arr) = start_list;
        *reinterpret_cast<int32_t*>(starts_arr + 0x0C)  = 1;

        auto pred_fn = +[](const uint8_t*, const uint8_t*, void* c) noexcept -> uint8_t {
            if (s_trigger_reent) {
                s_trigger_reent = false;
                auto* sa = static_cast<const uint8_t*>(c);
                auto dummy_pred = +[](const uint8_t*, const uint8_t*, void*) noexcept -> uint8_t { return 0u; };
                auto dummy_cost = +[](int64_t* o, const uint8_t*, const uint8_t*, void*, int64_t*) noexcept -> int64_t* { *o = 0; return o; };
                DetourRailwayAStar(nullptr, sa, s_provs[3], nullptr, 8, 0, nullptr, dummy_pred, dummy_cost, nullptr);
            }
            return 1u;
        };
        auto cost_fn = +[](int64_t* out, const uint8_t*, const uint8_t* nxt, void*, int64_t* hscale) noexcept -> int64_t* {
            const int32_t nid = *reinterpret_cast<const int32_t*>(nxt + 0xA4);
            *hscale = FixedDiv100k((*hscale) * 1000LL);
            *out = (nid == 4) ? -1LL : 100000LL;
            return out;
        };
        auto ok_fn = +[](void*, int64_t total_g) noexcept { s_total_g = total_g; };

        s_recon_len = 0; s_total_g = -1LL; s_fallback_calls = 0u; s_trigger_reent = true;
        int dummy_out = 1;
        const uint8_t found = DetourRailwayAStar(
            nullptr, starts_arr, s_provs[3], &dummy_out, 8, 0, starts_arr, pred_fn, cost_fn, ok_fn);
        const uint8_t blocked_depth = DetourRailwayAStar(
            nullptr, starts_arr, s_provs[3], nullptr, 8, 1, starts_arr, pred_fn, cost_fn, ok_fn);

        const bool rail_ok = (found == 1u) && (blocked_depth == 0u) &&
                             (s_total_g == 200000LL) && (s_fallback_calls == 1u) &&
                             (s_recon_len == 3 && s_recon_path[0] == 0 && s_recon_path[1] == 2 && s_recon_path[2] == 3);

        for (int i = 0; i < 5; ++i) {
            delete[] *reinterpret_cast<uint8_t**>(s_provs[i] + 0xB8);
            delete[] s_provs[i];
            s_provs[i] = nullptr;
        }
        g_ctx                = saved_ctx;
        g_orig_railway_astar = saved_orig;
        if (!rail_ok) {
            printf("[FAIL] LateAccel RailwayAStar mismatch found=%u depth=%u g=%lld fb=%u len=%d path=%d->%d->%d\n",
                   found, blocked_depth, static_cast<long long>(s_total_g), s_fallback_calls,
                   s_recon_len, s_recon_path[0], s_recon_path[1], s_recon_path[2]);
            return false;
        }
    }

    {
        constexpr int32_t kN = 300;
        static uint32_t s_l6_slow_calls = 0u;
        static uint32_t s_l4_calls = 0u;
        static uint32_t s_lrst_calls = 0u;
        static uint8_t  s_seen_l4[kN]{};
        static uint8_t  s_seen_rst[kN]{};

        auto saved_l6_fn   = g_fn_sup_lambda6_callee;
        auto saved_l6_inl  = g_sup_l6_inline_ok;
        auto saved_l4_fn   = g_fn_sup_lambda4_callee;
        auto saved_rst_fn  = g_fn_sup_lambda_rst_callee;

        std::memset(s_seen_l4, 0, sizeof(s_seen_l4));
        std::memset(s_seen_rst, 0, sizeof(s_seen_rst));
        s_l6_slow_calls = 0u; s_l4_calls = 0u; s_lrst_calls = 0u;

        uint8_t* provs[kN]{};
        uint8_t* nodes[kN]{};
        int32_t  idx_arr[kN]{};
        uint8_t  out_flags[kN]{};
        auto*    data_arr = new uint8_t[kN * 0x320u]{};
        for (int32_t i = 0; i < kN; ++i) {
            idx_arr[i] = i;
            provs[i] = new uint8_t[0x490u]{};
            nodes[i] = new uint8_t[0xC0u]{};
            *reinterpret_cast<uint8_t**>(nodes[i] + 0x78u) = provs[i];
            if (i % 3 == 0) {
                *reinterpret_cast<int32_t*>(provs[i] + 0x484u) = 5;
            } else if (i % 3 == 2) {
                *reinterpret_cast<int32_t*>(nodes[i] + 0xB8u) = 2;
            }
            *reinterpret_cast<int32_t*>(data_arr + static_cast<size_t>(i) * 0x320u) = i;
        }
        auto* sup_obj = new uint8_t[0x140u]{};
        *reinterpret_cast<uint8_t***>(sup_obj + 0x108u) = nodes;
        *reinterpret_cast<uint8_t**>(sup_obj + 0x120u)  = data_arr;

        g_sup_l6_inline_ok = true;
        g_fn_sup_lambda6_callee = +[](uint8_t*) noexcept -> uint8_t { ++s_l6_slow_calls; return 0u; };
        g_fn_sup_lambda4_callee = +[](uint8_t* elem, const uint8_t*, uint8_t*) noexcept {
            const int32_t id = *reinterpret_cast<const int32_t*>(elem);
            if (id >= 0 && id < kN) ++s_seen_l4[id];
            ++s_l4_calls;
        };
        g_fn_sup_lambda_rst_callee = +[](uint8_t* elem) noexcept {
            const int32_t id = *reinterpret_cast<const int32_t*>(elem);
            if (id >= 0 && id < kN) ++s_seen_rst[id];
            ++s_lrst_calls;
        };

        int32_t* idx_arr_ptr = idx_arr;
        uint8_t* out_flags_ptr = out_flags;
        uint8_t* data_arr_ptr = data_arr;
        alignas(8) uint8_t ctx[0x40]{};
        *reinterpret_cast<int32_t*>(ctx + 0x18u) = kN;
        *reinterpret_cast<int32_t*>(ctx + 0x20u) = 1;
        *reinterpret_cast<int32_t**>(ctx + 0x28u) = reinterpret_cast<int32_t*>(&idx_arr_ptr);
        *reinterpret_cast<uint8_t**>(ctx + 0x30u) = sup_obj;
        *reinterpret_cast<uint8_t**>(ctx + 0x38u) = reinterpret_cast<uint8_t*>(&out_flags_ptr);
        alignas(8) uint8_t wrap[0x10]{};
        *reinterpret_cast<uint8_t**>(wrap + 0x08u) = ctx;

        DetourSupplyLambda6(wrap);
        bool l6_ok = (s_l6_slow_calls == 100u);
        for (int32_t i = 0; i < kN; ++i) {
            const uint8_t exp = (i % 3 == 0) ? 0u : 1u;
            if (out_flags[i] != exp) l6_ok = false;
        }

        *reinterpret_cast<int32_t*>(ctx + 0x00u) = 0;
        DetourSupplyLambda4(wrap);
        bool l4_ok = (s_l4_calls == static_cast<uint32_t>(kN));
        for (int32_t i = 0; i < kN; ++i) if (s_seen_l4[i] != 1u) l4_ok = false;

        *reinterpret_cast<int32_t*>(ctx + 0x00u) = 0;
        *reinterpret_cast<uint8_t**>(ctx + 0x28u) = reinterpret_cast<uint8_t*>(&data_arr_ptr);
        DetourSupplyLambdaResetNodes(wrap);
        bool lrst_ok = (s_lrst_calls == static_cast<uint32_t>(kN));
        for (int32_t i = 0; i < kN; ++i) if (s_seen_rst[i] != 1u) lrst_ok = false;

        for (int32_t i = 0; i < kN; ++i) { delete[] provs[i]; delete[] nodes[i]; }
        delete[] data_arr; delete[] sup_obj;
        g_fn_sup_lambda6_callee    = saved_l6_fn;
        g_sup_l6_inline_ok         = saved_l6_inl;
        g_fn_sup_lambda4_callee    = saved_l4_fn;
        g_fn_sup_lambda_rst_callee = saved_rst_fn;
        if (!l6_ok || !l4_ok || !lrst_ok) {
            printf("[FAIL] LateAccel SupplyLambdas l6=%d l4=%d lrst=%d\n", l6_ok, l4_ok, lrst_ok);
            return false;
        }
    }

    {
        static uint32_t s_append_calls = 0u;
        static uint32_t s_hard_calls   = 0u;
        s_append_calls = 0u; s_hard_calls = 0u;
        auto saved_orig   = g_orig_clear_scope_tree;
        auto saved_append = g_fn_clear_scope_tree_append;
        g_orig_clear_scope_tree = +[](uint8_t*, uint8_t) noexcept { ++s_hard_calls; };
        g_fn_clear_scope_tree_append = +[](uint8_t* p, int32_t pos, uint8_t* const* src, int32_t cnt) noexcept {
            ++s_append_calls;
            uint8_t** dst = *reinterpret_cast<uint8_t***>(p);
            std::memcpy(dst + pos, src, static_cast<size_t>(cnt) * sizeof(void*));
            *reinterpret_cast<int32_t*>(p + 0x0Cu) = pos + cnt;
        };

        alignas(8) uint8_t leaf_node[0x48]{};
        DetourClearScopeTreeNode(leaf_node, 0u);

        alignas(8) uint8_t child0[0x58]{};
        alignas(8) uint8_t child1[0x58]{};
        alignas(8) uint8_t gchild[0x58]{};
        *reinterpret_cast<int32_t*>(child0 + 0x1Cu) = 77;
        *reinterpret_cast<int32_t*>(child1 + 0x1Cu) = 88;
        *reinterpret_cast<int32_t*>(gchild + 0x1Cu) = 99;
        uint8_t* gc_arr[1] = { gchild };
        uint8_t* c1_pool[4]{};
        *reinterpret_cast<uint8_t***>(child1 + 0x10u + 0x18u) = gc_arr;
        *reinterpret_cast<int32_t*>(child1 + 0x10u + 0x24u)   = 1;
        *reinterpret_cast<uint8_t***>(child1 + 0x10u + 0x30u) = c1_pool;
        *reinterpret_cast<int32_t*>(child1 + 0x10u + 0x38u)   = 4;
        *reinterpret_cast<int32_t*>(child1 + 0x10u + 0x3Cu)   = 0;

        uint8_t* root_ch[2] = { child0, child1 };
        uint8_t* root_pool[4]{};
        alignas(8) uint8_t root[0x48]{};
        *reinterpret_cast<uint8_t***>(root + 0x18u) = root_ch;
        *reinterpret_cast<int32_t*>(root + 0x24u)   = 2;
        *reinterpret_cast<uint8_t***>(root + 0x30u) = root_pool;
        *reinterpret_cast<int32_t*>(root + 0x38u)   = 4;
        *reinterpret_cast<int32_t*>(root + 0x3Cu)   = 0;

        DetourClearScopeTreeNode(root, 0u);
        DetourClearScopeTreeNode(root, 1u);

        const bool cst_ok = (s_append_calls == 0u) && (s_hard_calls == 1u) &&
            (*reinterpret_cast<int32_t*>(root + 0x24u) == 0) &&
            (*reinterpret_cast<int32_t*>(root + 0x3Cu) == 2) &&
            (root_pool[0] == child0 && root_pool[1] == child1) &&
            (*reinterpret_cast<int32_t*>(child0 + 0x1Cu) == 0) &&
            (*reinterpret_cast<int32_t*>(child1 + 0x1Cu) == 0) &&
            (*reinterpret_cast<int32_t*>(gchild + 0x1Cu) == 0) &&
            (*reinterpret_cast<int32_t*>(child1 + 0x10u + 0x24u) == 0) &&
            (*reinterpret_cast<int32_t*>(child1 + 0x10u + 0x3Cu) == 1) &&
            (c1_pool[0] == gchild);

        g_orig_clear_scope_tree      = saved_orig;
        g_fn_clear_scope_tree_append = saved_append;
        if (!cst_ok) {
            printf("[FAIL] LateAccel ClearScopeTreeNode mismatch\n");
            return false;
        }
    }

    {
        static uint32_t s_ctor = 0u, s_dtor = 0u, s_dyn = 0u;
        s_ctor = 0u; s_dtor = 0u; s_dyn = 0u;
        auto sc = g_fn_mct_scope_ctor; auto sd = g_fn_mct_scope_dtor;
        auto se = g_fn_mct_eval_dyn_tag; auto sr = g_fn_mct_resolve_tag; auto si = g_fn_mct_tag_idx;

        g_fn_mct_scope_ctor = +[](void* b) noexcept -> void* { ++s_ctor; return b; };
        g_fn_mct_scope_dtor = +[](void*) noexcept { ++s_dtor; };
        g_fn_mct_eval_dyn_tag = +[](uint8_t*, void* out, void*, uint8_t) noexcept -> void* {
            ++s_dyn; *reinterpret_cast<uint32_t*>(out) = 77u; return out;
        };
        g_fn_mct_resolve_tag = +[](uint8_t* obj, void* out, void*, uint8_t) noexcept -> void* {
            *reinterpret_cast<uint32_t*>(out) = *reinterpret_cast<const uint32_t*>(obj);
            return out;
        };
        g_fn_mct_tag_idx = +[](const uint32_t* t) noexcept -> uint32_t { return (*t == 55u) ? 9u : 0u; };

        auto* entries = new uint8_t[3 * 0x220u]{};
        *reinterpret_cast<int32_t*>(entries + 0 * 0x220u + 0x198u) = 42;
        *reinterpret_cast<int32_t*>(entries + 1 * 0x220u + 0x198u) = 55;
        *reinterpret_cast<uint8_t*>(entries + 2 * 0x220u + 0xD0u)  = 1u;

        auto* owner = new uint8_t[0x4C0u]{};
        *reinterpret_cast<uint8_t**>(owner + 0x4A8u) = entries;
        *reinterpret_cast<int32_t*>(owner + 0x4B4u)  = 3;

        const uint32_t q_static[2] = { 42u, 999u };
        const uint32_t q_idx[2]    = { 99u, 9u };
        const uint32_t q_dyn[2]    = { 77u, 999u };
        const uint32_t q_miss[2]   = { 123u, 88u };

        uint8_t* r0 = DetourFindTargetEntryByCountryTag(owner, q_static);
        const uint32_t ctor_after_static = s_ctor;
        uint8_t* r1 = DetourFindTargetEntryByCountryTag(owner, q_idx);
        uint8_t* r2 = DetourFindTargetEntryByCountryTag(owner, q_dyn);
        uint8_t* r3 = DetourFindTargetEntryByCountryTag(owner, q_miss);

        const bool mct_ok = (r0 == entries + 0 * 0x220u) && (ctor_after_static == 0u) &&
                            (r1 == entries + 1 * 0x220u) &&
                            (r2 == entries + 2 * 0x220u) && (s_dyn == 2u) &&
                            (s_ctor == 2u) && (s_dtor == 2u) && (r3 == nullptr);

        delete[] entries; delete[] owner;
        g_fn_mct_scope_ctor = sc; g_fn_mct_scope_dtor = sd;
        g_fn_mct_eval_dyn_tag = se; g_fn_mct_resolve_tag = sr; g_fn_mct_tag_idx = si;
        if (!mct_ok) {
            printf("[FAIL] LateAccel MatchesCtryTag mismatch ctor=%u dtor=%u dyn=%u\n", s_ctor, s_dtor, s_dyn);
            return false;
        }
    }

    {
        static uint32_t s_ci_fb = 0u;
        s_ci_fb = 0u;
        const auto saved_orig = g_orig_ci_rh_lookup;
        const auto saved_loc  = g_crt_locale_changed_slot;
        int32_t loc_flag = 0;
        g_crt_locale_changed_slot = &loc_flag;
        g_orig_ci_rh_lookup = +[](const uint8_t*, uint8_t** out_it, const uint8_t*) noexcept -> uint8_t** {
            ++s_ci_fb;
            *out_it = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(0x1234u));
            return out_it;
        };

        auto ref_ci_hash = [](const char* s, size_t n) -> uint32_t {
            uint32_t h = 0x811C9DC5u;
            for (size_t i = 0u; i < n; ++i) {
                uint32_t c = static_cast<uint8_t>(s[i]);
                if (c >= 'A' && c <= 'Z') c += 0x20u;
                h = (h ^ c) * 0x01000193u;
            }
            return h;
        };

        constexpr uint32_t kMask = 7u;
        constexpr uint8_t  kMaxPsl = 4u;
        std::vector<uint8_t> bmem((kMask + kMaxPsl + 2u) * 0x30u, 0u);
        auto place_bucket = [&](uint32_t slot, uint8_t psl, const char* str, size_t len, bool heap) {
            uint8_t* b = bmem.data() + static_cast<size_t>(slot) * 0x30u;
            b[4] = psl;
            *reinterpret_cast<uint64_t*>(b + 0x18) = static_cast<uint64_t>(len);
            if (heap || len > 15u) {
                *reinterpret_cast<const char**>(b + 0x08) = str;
                *reinterpret_cast<uint64_t*>(b + 0x20)    = (len > 15u) ? len : 31ULL;
            } else {
                std::memcpy(b + 0x08, str, len);
                *reinterpret_cast<uint64_t*>(b + 0x20) = 15ULL;
            }
        };

        const char* const kHeapStr = "ger_infantry_equipment_1939_mk2";
        const size_t kHeapLen      = std::strlen(kHeapStr);
        const char kNulBucket[7]   = { 'a', 'b', 'c', '\0', 'x', 'y', 'z' };
        const char kNulQuery[7]    = { 'A', 'B', 'C', '\0', 'q', 'r', 's' };
        const char kNonAscii[4]    = { '\xC1', '@', '[', 'Z' };
        const char kNonAsciiQ[4]   = { '\xC1', '@', '[', 'z' };
        const char kNonAsciiBad[4] = { '\xE1', '@', '[', 'z' };

        uint8_t tbl[0x20]{};
        *reinterpret_cast<uint8_t**>(tbl + 0x08) = bmem.data();
        *reinterpret_cast<int32_t*>(tbl + 0x14)  = static_cast<int32_t>(kMask);
        tbl[0x18] = kMaxPsl;
        uint8_t* const expected_end = bmem.data() + static_cast<size_t>(kMask + kMaxPsl + 1u) * 0x30u;

        const uint32_t h_heap = ref_ci_hash(kHeapStr, kHeapLen) & kMask;
        place_bucket(h_heap, 1u, "dummy_collision_same_len_012345", kHeapLen, true);
        place_bucket(h_heap + 1u, 2u, kHeapStr, kHeapLen, true);

        auto lookup = [&](const char* q, size_t n) -> uint8_t* {
            uint8_t kv[16]{};
            *reinterpret_cast<const char**>(kv + 0) = q;
            *reinterpret_cast<uint64_t*>(kv + 8)    = static_cast<uint64_t>(n);
            uint8_t* out_it = nullptr;
            uint8_t** ret = DetourCaseInsensitiveRHLookup(tbl, &out_it, kv);
            return (ret == &out_it) ? out_it : nullptr;
        };

        bool ci_ok = (lookup("GeR_InFaNtRy_EqUiPmEnT_1939_Mk2", kHeapLen) == bmem.data() + static_cast<size_t>(h_heap + 1u) * 0x30u);
        ci_ok = ci_ok && (lookup("GeR_InFaNtRy_EqUiPmEnT_1939_Mk3", kHeapLen) == expected_end);

        std::fill(bmem.begin(), bmem.end(), static_cast<uint8_t>(0u));
        const uint32_t h_empty = ref_ci_hash("", 0u) & kMask;
        place_bucket(h_empty, 1u, "", 0u, false);
        ci_ok = ci_ok && (lookup("", 0u) == bmem.data() + static_cast<size_t>(h_empty) * 0x30u);

        std::fill(bmem.begin(), bmem.end(), static_cast<uint8_t>(0u));
        const uint32_t h_nul = ref_ci_hash(kNulBucket, 7u) & kMask;
        place_bucket(h_nul, 1u, kNulBucket, 7u, false);
        std::fill(bmem.begin(), bmem.end(), static_cast<uint8_t>(0u));
        const uint32_t h_nul_q = ref_ci_hash(kNulQuery, 7u) & kMask;
        place_bucket(h_nul_q, 1u, kNulBucket, 7u, false);
        ci_ok = ci_ok && (lookup(kNulQuery, 7u) == bmem.data() + static_cast<size_t>(h_nul_q) * 0x30u);

        std::fill(bmem.begin(), bmem.end(), static_cast<uint8_t>(0u));
        const uint32_t h_na = ref_ci_hash(kNonAscii, 4u) & kMask;
        place_bucket(h_na, 1u, kNonAscii, 4u, false);
        ci_ok = ci_ok && (lookup(kNonAsciiQ, 4u) == bmem.data() + static_cast<size_t>(h_na) * 0x30u);
        std::fill(bmem.begin(), bmem.end(), static_cast<uint8_t>(0u));
        const uint32_t h_nab = ref_ci_hash(kNonAsciiBad, 4u) & kMask;
        place_bucket(h_nab, 1u, kNonAscii, 4u, false);
        ci_ok = ci_ok && (lookup(kNonAsciiBad, 4u) == expected_end);

        loc_flag = 1;
        uint8_t* fb_res = lookup("abc", 3u);
        ci_ok = ci_ok && (s_ci_fb == 1u) && (fb_res == reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(0x1234u)));

        g_orig_ci_rh_lookup       = saved_orig;
        g_crt_locale_changed_slot = saved_loc;
        if (!ci_ok) {
            printf("[FAIL] LateAccel CaseInsensRHLookup mismatch\n");
            return false;
        }
    }

    {
        auto run_grad_case = [](int32_t tile_w, int32_t tile_h) -> bool {
            constexpr int32_t kW = 64, kH = 48;
            const int32_t cols = (kW + tile_w - 1) / tile_w;
            const int32_t rows = (kH + tile_h - 1) / tile_h;
            const int32_t ncells_tot = cols * rows;

            std::vector<std::vector<int16_t>> cell_pt_vecs(static_cast<size_t>(ncells_tot));
            std::vector<uint8_t> cells_raw(static_cast<size_t>(ncells_tot) * 24u, 0u);
            uint32_t rng = static_cast<uint32_t>(0x9E3779B9u ^ (tile_w * 31 + tile_h));
            auto next_u = [&]() -> uint32_t { rng = rng * 1664525u + 1013904223u; return rng; };
            for (int32_t gy = 0; gy < rows; ++gy) {
                for (int32_t gx = 0; gx < cols; ++gx) {
                    const int32_t idx = gy * cols + gx;
                    if ((gx + gy) % 3 == 0) continue;
                    const int32_t npts = (idx % 2 == 0) ? 13 : 5;
                    auto& v = cell_pt_vecs[static_cast<size_t>(idx)];
                    for (int32_t k = 0; k < npts; ++k) {
                        const int16_t px = static_cast<int16_t>(gx * tile_w + static_cast<int32_t>(next_u() % static_cast<uint32_t>(tile_w)));
                        const int16_t py = static_cast<int16_t>(gy * tile_h + static_cast<int32_t>(next_u() % static_cast<uint32_t>(tile_h)));
                        v.push_back(px);
                        v.push_back(py);
                    }
                    uint8_t* c = cells_raw.data() + static_cast<size_t>(idx) * 24u;
                    *reinterpret_cast<const int16_t**>(c + 0x00) = v.data();
                    *reinterpret_cast<int32_t*>(c + 0x0C)        = npts;
                }
            }

            struct Scan6 { int16_t sx; int16_t y; uint16_t len; };
            static_assert(sizeof(Scan6) == 6u, "Scan6 must be 6B");
            std::vector<Scan6> scans0, scans1;
            for (int16_t y = 2; y < 28; ++y)  scans0.push_back(Scan6{ 3, y, 37 });
            for (int16_t y = 20; y < 44; ++y) scans1.push_back(Scan6{ 15, y, 42 });

            uint8_t def0[0xA0]{}, def1[0xA0]{};
            *reinterpret_cast<const Scan6**>(def0 + 0x58) = scans0.data();
            *reinterpret_cast<int32_t*>(def0 + 0x64)      = static_cast<int32_t>(scans0.size());
            *reinterpret_cast<int32_t*>(def0 + 0x88)      = 3;
            *reinterpret_cast<int32_t*>(def0 + 0x8C)      = 2;
            *reinterpret_cast<int32_t*>(def0 + 0x90)      = 37;
            *reinterpret_cast<int32_t*>(def0 + 0x94)      = 26;

            *reinterpret_cast<const Scan6**>(def1 + 0x58) = scans1.data();
            *reinterpret_cast<int32_t*>(def1 + 0x64)      = static_cast<int32_t>(scans1.size());
            *reinterpret_cast<int32_t*>(def1 + 0x88)      = 15;
            *reinterpret_cast<int32_t*>(def1 + 0x8C)      = 20;
            *reinterpret_cast<int32_t*>(def1 + 0x90)      = 42;
            *reinterpret_cast<int32_t*>(def1 + 0x94)      = 24;

            static uint8_t s_prov0[0xC0]{}, s_prov1[0xC0]{};
            *reinterpret_cast<uint8_t**>(s_prov0 + 0xB8) = def0;
            *reinterpret_cast<uint8_t**>(s_prov1 + 0xB8) = def1;

            FnGradGetProvVCall vtbl[1] = {
                +[](void*, int32_t id) noexcept -> const uint8_t* { return (id == 0) ? s_prov0 : s_prov1; }
            };
            uint8_t fake_map[0x18]{};
            *reinterpret_cast<FnGradGetProvVCall**>(fake_map + 8) = vtbl;

            int32_t prov_ids[2] = { 0, 1 };
            uint8_t prov_ids_arr[0x10]{};
            *reinterpret_cast<int32_t**>(prov_ids_arr) = prov_ids;

            uint8_t grid_obj[0x48]{};
            *reinterpret_cast<int32_t*>(grid_obj + 0x30) = tile_w;
            *reinterpret_cast<int32_t*>(grid_obj + 0x34) = tile_h;
            *reinterpret_cast<int32_t*>(grid_obj + 0x38) = cols;
            *reinterpret_cast<int32_t*>(grid_obj + 0x3C) = rows;

            uint8_t cells_arr_obj[0x10]{};
            *reinterpret_cast<uint8_t**>(cells_arr_obj) = cells_raw.data();

            std::vector<uint8_t> pix_got(kW * kH, 0xCCu);
            std::vector<uint8_t> pix_ref(kW * kH, 0xCCu);

            uint8_t tex_obj[0x80]{};
            *reinterpret_cast<int32_t*>(tex_obj + 0x34)  = kW;
            *reinterpret_cast<int32_t*>(tex_obj + 0x38)  = kH;
            *reinterpret_cast<uint8_t**>(tex_obj + 0x40) = pix_got.data();

            uint8_t job[0x40]{};
            *reinterpret_cast<uint8_t**>(job + 0x00) = prov_ids_arr;
            *reinterpret_cast<uint8_t**>(job + 0x08) = fake_map;
            *reinterpret_cast<uint8_t**>(job + 0x10) = grid_obj;
            *reinterpret_cast<uint8_t**>(job + 0x18) = cells_arr_obj;
            *reinterpret_cast<uint8_t**>(job + 0x20) = tex_obj;
            *reinterpret_cast<float*>(job + 0x28)    = 4.0f;
            *reinterpret_cast<float*>(job + 0x2C)    = 12.0f;
            *reinterpret_cast<float*>(job + 0x30)    = 0.08f;

            const int32_t rng2[2] = { 0, 2 };
            DetourGradientBorderFill(job, rng2);

            const float p28 = 4.0f, p2c = 12.0f, p30 = 0.08f;
            const float r_sc = std::sqrt(p2c + p28) * 3.0f;
            const int32_t rx = static_cast<int16_t>(static_cast<int32_t>(r_sc / static_cast<float>(tile_w) + 1.0f));
            const int32_t ry = static_cast<int16_t>(static_cast<int32_t>(r_sc / static_cast<float>(tile_h) + 1.0f));
            const float diag_sq = static_cast<float>(tile_w * tile_w) + static_cast<float>(tile_h * tile_h);
            std::vector<uint8_t> ref_act(static_cast<size_t>(ncells_tot) + 2u, 0u);
            std::vector<const uint8_t*> ref_ptrs(static_cast<size_t>((2 * rx + 1) * (2 * ry + 1)), nullptr);
            const uint8_t* defs[2] = { def0, def1 };
            for (int pi = 0; pi < 2; ++pi) {
                const uint8_t* d = defs[pi];
                const int32_t mx = *reinterpret_cast<const int32_t*>(d + 0x88);
                const int32_t my = *reinterpret_cast<const int32_t*>(d + 0x8C);
                const int32_t bw = *reinterpret_cast<const int32_t*>(d + 0x90);
                const int32_t bh = *reinterpret_cast<const int32_t*>(d + 0x94);
                for (int32_t gy = my / tile_h; gy <= (my + bh) / tile_h; ++gy) {
                    for (int32_t gx = mx / tile_w; gx <= (mx + bw) / tile_w; ++gx) {
                        if (gx < 0 || gx >= cols || gy < 0 || gy >= rows) continue;
                        int32_t nc = 0;
                        for (int32_t dy = -ry; dy <= ry; ++dy) {
                            const int32_t ny = gy + dy;
                            if (ny < 0 || ny >= rows) continue;
                            for (int32_t dx = -rx; dx <= rx; ++dx) {
                                const int32_t nx = gx + dx;
                                if (nx < 0 || nx >= cols) continue;
                                const uint8_t* c = cells_raw.data() + static_cast<size_t>(ny * cols + nx) * 24u;
                                if (*reinterpret_cast<const int32_t*>(c + 0x0C) != 0) ref_ptrs[nc++] = c;
                            }
                        }
                        float bd2 = 3.4028234663852886e+38f;
                        if (nc > 0) {
                            const int32_t cx = static_cast<int16_t>(gx * tile_w + tile_w / 2);
                            const int32_t cy = static_cast<int16_t>(gy * tile_h + tile_h / 2);
                            for (int32_t ci = 0; ci < nc; ++ci) {
                                const int16_t* pts = *reinterpret_cast<const int16_t* const*>(ref_ptrs[ci]);
                                const int32_t cnt  = *reinterpret_cast<const int32_t*>(ref_ptrs[ci] + 0x0C);
                                for (int32_t j = 0; j < cnt; ++j) {
                                    const float fdx = static_cast<float>(pts[j * 2] - cx);
                                    const float fdy = static_cast<float>(pts[j * 2 + 1] - cy);
                                    const float d2  = fdy * fdy + fdx * fdx;
                                    if (d2 < bd2) { bd2 = d2; if (bd2 <= 0.5f) break; }
                                    else if (d2 > bd2 + diag_sq) break;
                                }
                                if (bd2 <= 0.5f) break;
                            }
                        }
                        ref_act[static_cast<size_t>(gy * cols + gx)] = (3.4028234663852886e+38f > bd2) ? 1u : 0u;
                    }
                }
                int32_t cgx = -1, cgy = -1, nc = 0;
                const int32_t sc_cnt = *reinterpret_cast<const int32_t*>(d + 0x64);
                const Scan6* scs     = *reinterpret_cast<const Scan6* const*>(d + 0x58);
                for (int32_t si = 0; si < sc_cnt; ++si) {
                    const int32_t sx = scs[si].sx, py = scs[si].y;
                    int32_t rem = sx % tile_w;
                    uint8_t* ap = ref_act.data() + ((py / tile_h) * cols + (sx / tile_w));
                    for (uint32_t dx_i = 0u; dx_i < scs[si].len; ++dx_i) {
                        const int32_t px = static_cast<int16_t>(scs[si].sx + static_cast<int16_t>(dx_i));
                        if (rem > tile_w) { rem -= tile_w; ++ap; }
                        uint8_t out_a = 0u;
                        if (*ap != 0u) {
                            const int32_t gx = px / tile_w, gy = py / tile_h;
                            if (gx != cgx || gy != cgy) {
                                cgx = gx; cgy = gy; nc = 0;
                                for (int32_t dy = -ry; dy <= ry; ++dy) {
                                    const int32_t ny = gy + dy;
                                    if (ny < 0 || ny >= rows) continue;
                                    for (int32_t dx = -rx; dx <= rx; ++dx) {
                                        const int32_t nx = gx + dx;
                                        if (nx < 0 || nx >= cols) continue;
                                        const uint8_t* c = cells_raw.data() + static_cast<size_t>(ny * cols + nx) * 24u;
                                        if (*reinterpret_cast<const int32_t*>(c + 0x0C) != 0) ref_ptrs[nc++] = c;
                                    }
                                }
                            }
                            if (nc > 0) {
                                float bd2 = 3.4028234663852886e+38f;
                                for (int32_t ci = 0; ci < nc; ++ci) {
                                    const int16_t* pts = *reinterpret_cast<const int16_t* const*>(ref_ptrs[ci]);
                                    const int32_t cnt  = *reinterpret_cast<const int32_t*>(ref_ptrs[ci] + 0x0C);
                                    for (int32_t j = 0; j < cnt; ++j) {
                                        const float fdx = static_cast<float>(pts[j * 2] - px);
                                        const float fdy = static_cast<float>(pts[j * 2 + 1] - py);
                                        const float d2  = fdy * fdy + fdx * fdx;
                                        if (d2 < bd2) { bd2 = d2; if (bd2 <= 0.5f) break; }
                                        else if (d2 > bd2 + diag_sq) break;
                                    }
                                    if (bd2 <= 0.5f) break;
                                }
                                const float dist = std::sqrt(bd2);
                                int32_t a = (p28 >= dist)
                                    ? (255 - static_cast<int32_t>(static_cast<uint8_t>(static_cast<int32_t>(dist))))
                                    : (255 - static_cast<int32_t>((dist - p28) * p30 * 255.0f) - static_cast<int32_t>(p28));
                                a -= 8;
                                if (a < 0) a = 0; else if (a > 255) a = 255;
                                out_a = static_cast<uint8_t>(a);
                            }
                        }
                        pix_ref[static_cast<size_t>((kH - py - 1) * kW + px)] = out_a;
                        ++rem;
                    }
                }
            }
            return std::memcmp(pix_got.data(), pix_ref.data(), pix_got.size()) == 0;
        };

        if (!run_grad_case(16, 16) || !run_grad_case(12, 10)) {
            printf("[FAIL] LateAccel GradBorderFill pixel parity mismatch\n");
            return false;
        }
    }

    {
        auto* page = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!page) {
            printf("[FAIL] LateAccel SupplyDistWX VirtualAlloc failed\n");
            return false;
        }
        const uintptr_t base_p   = reinterpret_cast<uintptr_t>(page);
        const uintptr_t stub_p   = base_p + 0x100u;
        const uintptr_t nonl_p   = base_p + 0x200u;
        const uintptr_t last_p   = base_p + 0x240u;

        size_t hpos = 0u;
        auto hemit = [&](const uint8_t* src, size_t n) { std::memcpy(page + hpos, src, n); hpos += n; };
        static constexpr uint8_t kHarness[] = {
            0x57, 0x41, 0x56, 0x41, 0x57, 0x53,
            0x48, 0x83, 0xEC, 0x78,
            0x48, 0x89, 0x54, 0x24, 0x68,
            0x4C, 0x89, 0xCB,
            0x49, 0x89, 0xCB,
            0x4D, 0x89, 0xC6,
            0x48, 0xBF, 0x78, 0x56, 0x34, 0x12, 0xAA, 0x55, 0x00, 0x00
        };
        hemit(kHarness, sizeof(kHarness));
        page[hpos] = 0xE9u;
        const int32_t rel_to_stub = static_cast<int32_t>(stub_p - (base_p + hpos + 5u));
        std::memcpy(page + hpos + 1u, &rel_to_stub, 4u);

        static constexpr uint8_t kNonlPad[] = {
            0xC7, 0x03, 0x00, 0x00, 0x00, 0x00,
            0x48, 0x89, 0xC8,
            0x48, 0x83, 0xC4, 0x78,
            0x5B, 0x41, 0x5F, 0x41, 0x5E, 0x5F, 0xC3
        };
        std::memcpy(page + 0x200u, kNonlPad, sizeof(kNonlPad));

        static constexpr uint8_t kLastPad[] = {
            0xC7, 0x03, 0x01, 0x00, 0x00, 0x00,
            0x4C, 0x89, 0xF8,
            0x48, 0x83, 0xC4, 0x78,
            0x5B, 0x41, 0x5F, 0x41, 0x5E, 0x5F, 0xC3
        };
        std::memcpy(page + 0x240u, kLastPad, sizeof(kLastPad));

        const size_t stub_len = EmitSupplyDistIdivStubBytes(page + 0x100u, 128u, stub_p, nonl_p, last_p);
        DWORD old_prot = 0u;
        bool h2_ok = (stub_len > 0u) &&
                     (VirtualProtect(page, 4096u, PAGE_EXECUTE_READ, &old_prot) != 0);
        if (h2_ok) {
            FlushInstructionCache(GetCurrentProcess(), page, 4096u);
            using FnTestStub = int64_t(__fastcall*)(const void* elem, const void* end_p, int64_t div_r14, uint32_t* out_last);
            const auto run_stub = reinterpret_cast<FnTestStub>(page);

            int64_t elem[3] = { 0LL, 0LL, 0LL };
            const void* const end_is_last = reinterpret_cast<const uint8_t*>(elem) + 0x18u;
            const void* const end_not_last = reinterpret_cast<const uint8_t*>(elem) + 0x30u;

            uint32_t is_last = 99u;
            elem[1] = 0x7FFFFFFFFFFFFFFFLL;
            const int64_t r_last = run_stub(elem, end_is_last, 100000LL, &is_last);
            if (is_last != 1u || r_last != 0x000055AA12345678LL) h2_ok = false;

            struct H2Case { int64_t v; int64_t d; };
            const H2Case cases[] = {
                { 0LL, 100000LL },
                { 0x7FFFFFFFFFFFFFFFLL, 100000LL },
                { static_cast<int64_t>(0x8000000000000000ULL), 100000LL },
                { static_cast<int64_t>(0x8000000000000001ULL), 100000LL },
                { 0x7FFFFFFFFFFFFFFELL, 100000LL },
                { static_cast<int64_t>(0x8000000000000002ULL), 100000LL },
                { 12345LL, 50000LL },
                { 42949LL, 17LL },
                { 1500000LL, 1LL },
                { 1500000LL, 1024LL },
                { 1500000LL, (1LL << 35) },
                { -1500000LL, 1024LL },
                { -12345LL, 50000LL },
                { 1500000LL, 350000LL },
                { 9000000000000LL, 98765432101LL }
            };
            for (const auto& tc : cases) {
                elem[1] = tc.v;
                is_last = 99u;
                const int64_t got = run_stub(elem, end_not_last, tc.d, &is_last);
                const uint64_t u_chk = 0x7FFFFFFFFFFFFFFEULL + static_cast<uint64_t>(tc.v);
                int64_t exp = 0LL;
                if (u_chk > static_cast<uint64_t>(-4LL)) {
                    exp = 0x00000000FFFFFFFFLL;
                } else {
                    const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(tc.v) * 100000ULL);
                    exp = prod / tc.d;
                }
                if (is_last != 0u || got != exp) {
                    printf("[FAIL] LateAccel SupplyDistWX case v=%lld d=%lld got=%lld exp=%lld last=%u\n",
                           static_cast<long long>(tc.v), static_cast<long long>(tc.d),
                           static_cast<long long>(got), static_cast<long long>(exp), is_last);
                    h2_ok = false;
                    break;
                }
            }
        }
        VirtualFree(page, 0u, MEM_RELEASE);
        if (!h2_ok) return false;
    }

    {
        const auto saved_ctx = g_ctx;
        int32_t tag_to_idx[16] = { 99, 5, -3, 2, 2, 0, 10, -1, 4, 4, 8, 1, 7, 3, 6, 9 };
        auto* gs = new uint8_t[0x360u]{};
        *reinterpret_cast<int32_t**>(gs + 0x340u) = tag_to_idx;
        const uint8_t* gs_ptr = gs;
        g_ctx.gamestate_slot    = &gs_ptr;
        g_ctx.off_gs_tag_to_idx = 0x340u;

        const int32_t sizes[] = { 0, 1, 2, 17, 32, 33, 200 };
        constexpr int32_t kNodes = 7;
        std::vector<uint8_t> node_arr(static_cast<size_t>(kNodes) * 0xD8u, 0u);
        std::vector<std::vector<SupSortItem24>> v24(kNodes), ref24(kNodes);
        std::vector<std::vector<SupSortItem16>> v16(kNodes), ref16(kNodes);

        uint32_t rng = 0x13579BDFu;
        auto next_u = [&]() -> uint32_t { rng = rng * 1664525u + 1013904223u; return rng; };

        for (int32_t ni = 0; ni < kNodes; ++ni) {
            const int32_t n = sizes[ni];
            v24[ni].resize(static_cast<size_t>(n));
            v16[ni].resize(static_cast<size_t>(n));
            for (int32_t k = 0; k < n; ++k) {
                v24[ni][k] = SupSortItem24{
                    (next_u() & 3u) ? (next_u() & 7u) : 0x80000001u,
                    next_u() & 3u,
                    static_cast<uint64_t>(k),
                    static_cast<int32_t>(next_u() % 16u),
                    static_cast<uint32_t>(k ^ 0xA5A5u)
                };
                v16[ni][k] = SupSortItem16{
                    static_cast<uint16_t>((next_u() & 3u) ? (next_u() & 3u) : 0x8002u),
                    static_cast<uint16_t>((next_u() & 3u) ? (next_u() & 3u) : 0x9001u),
                    static_cast<uint32_t>(k),
                    static_cast<int64_t>(static_cast<int32_t>(next_u() % 11u) - 5)
                };
            }
            ref24[ni] = v24[ni];
            ref16[ni] = v16[ni];
            std::stable_sort(ref24[ni].begin(), ref24[ni].end(), [&](const SupSortItem24& a, const SupSortItem24& b) {
                const int32_t ai = (a.tag == 0) ? 0 : tag_to_idx[a.tag];
                const int32_t bi = (b.tag == 0) ? 0 : tag_to_idx[b.tag];
                return LessSupItem24(a, ai, b, bi);
            });
            std::stable_sort(ref16[ni].begin(), ref16[ni].end(), LessSupItem16);

            uint8_t* e = node_arr.data() + static_cast<size_t>(ni) * 0xD8u;
            *reinterpret_cast<SupSortItem24**>(e + 0x18) = v24[ni].data();
            *reinterpret_cast<int32_t*>(e + 0x24)        = n;
            *reinterpret_cast<SupSortItem16**>(e + 0x30) = v16[ni].data();
            *reinterpret_cast<int32_t*>(e + 0x3C)        = n;
        }

        auto* owner = new uint8_t[0x150u]{};
        *reinterpret_cast<uint8_t**>(owner + 0x138u) = node_arr.data();
        const uint8_t* p1 = owner;
        const uint8_t* const* p2 = &p1;
        const int32_t rng_all[2] = { 0, kNodes };

        DetourSupplyNodeStableSort(&p2, rng_all);
        DetourSupplyNodeStableSort(&p2, rng_all);

        bool sort_ok = true;
        for (int32_t ni = 0; ni < kNodes; ++ni) {
            if (!v24[ni].empty() &&
                std::memcmp(v24[ni].data(), ref24[ni].data(), v24[ni].size() * sizeof(SupSortItem24)) != 0) {
                sort_ok = false;
            }
            if (!v16[ni].empty() &&
                std::memcmp(v16[ni].data(), ref16[ni].data(), v16[ni].size() * sizeof(SupSortItem16)) != 0) {
                sort_ok = false;
            }
        }

        delete[] owner;
        delete[] gs;
        g_ctx = saved_ctx;
        if (!sort_ok) {
            printf("[FAIL] LateAccel SupplyNodeStableSort mismatch\n");
            return false;
        }
    }

    {
        constexpr int32_t kN = 260;
        static uint8_t s_army_seen[kN]{};
        static uint8_t s_air_seen[kN]{};
        std::memset(s_army_seen, 0, sizeof(s_army_seen));
        std::memset(s_air_seen, 0, sizeof(s_air_seen));

        struct MockArmyObj { uint8_t pad[0x10]; int32_t id; };
        MockArmyObj objs[kN]{};
        uint8_t* ptrs[kN]{};
        for (int32_t i = 0; i < kN; ++i) {
            objs[i].id = i;
            ptrs[i] = reinterpret_cast<uint8_t*>(&objs[i]);
        }
        uint8_t** ptrs_slot = ptrs;

        alignas(8) uint8_t ctx[0x48]{};
        *reinterpret_cast<int32_t*>(ctx + 0x00)   = 0;
        *reinterpret_cast<int32_t*>(ctx + 0x18)   = kN;
        *reinterpret_cast<int32_t*>(ctx + 0x20)   = 1;
        *reinterpret_cast<uint8_t***>(ctx + 0x28) = reinterpret_cast<uint8_t**>(&ptrs_slot);
        FnVoidThis army_cb = +[](uint8_t* adj_ptr) noexcept {
            const int32_t id = *reinterpret_cast<const int32_t*>(adj_ptr);
            if (id >= 0 && id < kN) ++s_army_seen[id];
        };
        *reinterpret_cast<FnVoidThis*>(ctx + 0x30) = army_cb;
        *reinterpret_cast<int32_t*>(ctx + 0x38)    = 0x10;

        alignas(8) uint8_t wrap[0x10]{};
        *reinterpret_cast<uint8_t**>(wrap + 0x08) = ctx;
        DetourArmyMemberLambda(wrap);

        bool army_ok = true;
        for (int32_t i = 0; i < kN; ++i) {
            if (s_army_seen[i] != 1u) army_ok = false;
        }

        const auto saved_air_fn = g_fn_strat_air_callee;
        g_fn_strat_air_callee = +[](void*, const int32_t* rng) noexcept {
            for (int32_t i = rng[0]; i < rng[1]; ++i) {
                if (i >= 0 && i < kN) ++s_air_seen[i];
            }
        };
        *reinterpret_cast<int32_t*>(ctx + 0x00) = 1;
        *reinterpret_cast<int32_t*>(ctx + 0x18) = kN;
        *reinterpret_cast<int32_t*>(ctx + 0x20) = 1;
        DetourStratAirLambda(wrap);
        g_fn_strat_air_callee = saved_air_fn;

        bool air_ok = (s_air_seen[0] == 0u);
        for (int32_t i = 1; i < kN; ++i) {
            if (s_air_seen[i] != 1u) air_ok = false;
        }
        if (!army_ok || !air_ok) {
            printf("[FAIL] LateAccel Army/StratAir Lambda mismatch army=%d air=%d\n", army_ok, air_ok);
            return false;
        }
    }

    {
        struct MockEdge48 { uint64_t pad0; int32_t nbr_id; int32_t padC; uint64_t pad10; int64_t cost; uint64_t pad20[2]; };
        static_assert(sizeof(MockEdge48) == 0x30u, "MockEdge48 must be 48B");

        static uint8_t* s_lprovs[8]{};
        static uint8_t* s_ldefs[8]{};
        static MockEdge48 s_ledges[8][4]{};
        static int32_t s_lrecon[16]{};
        static int32_t s_lrecon_len = 0;
        static uint32_t s_lfb_calls = 0u;
        static bool s_lreent = false;

        auto mk_prov = [&](int32_t id, int32_t x, int32_t y, uint32_t ctrl_tag, int32_t deg) {
            auto* def = new uint8_t[0xE0]{};
            *reinterpret_cast<MockEdge48**>(def + 0x70) = s_ledges[id];
            *reinterpret_cast<int32_t*>(def + 0x7C)     = deg;
            *reinterpret_cast<int32_t*>(def + 0xB0)     = x;
            *reinterpret_cast<int32_t*>(def + 0xB4)     = y;
            auto* p = new uint8_t[0x1A0]{};
            *reinterpret_cast<int32_t*>(p + 0xA4)       = id;
            *reinterpret_cast<uint8_t**>(p + 0xB8)      = def;
            *reinterpret_cast<uint32_t*>(p + 0x188)     = ctrl_tag;
            s_ldefs[id]  = def;
            s_lprovs[id] = p;
        };

        std::memset(s_ledges, 0, sizeof(s_ledges));
        s_ledges[1][0].nbr_id = 2; s_ledges[1][0].cost = 100000LL;
        s_ledges[1][1].nbr_id = 3; s_ledges[1][1].cost = 100000LL;
        s_ledges[2][0].nbr_id = 4; s_ledges[2][0].cost = 100000LL;
        s_ledges[3][0].nbr_id = 4; s_ledges[3][0].cost = 100000LL;
        mk_prov(1, 10, 0, 1u, 2);
        mk_prov(2, 20, 0, 1u, 1);
        mk_prov(3, 20, 0, 1u, 1);
        mk_prov(4, 990, 0, 2u, 0);

        const auto saved_ctx   = g_ctx;
        const auto saved_orig  = g_orig_land_astar;
        const auto saved_pre   = g_fn_land_precheck;
        const auto saved_bm5   = g_fn_land_build_mode5;
        const auto saved_ctrl  = g_fn_land_prov_get_ctrl;
        const auto saved_same  = g_fn_land_tag_is_same;
        const auto saved_p0    = g_fn_land_can_pass0;
        const auto saved_p1    = g_fn_land_can_pass1;
        const auto saved_p2    = g_fn_land_can_pass2_extra;
        const auto saved_c3    = g_fn_land_calc_case3;
        const auto saved_gcr   = g_fn_land_get_ctry_raw;
        const auto saved_gti   = g_fn_land_get_tag_idx;
        const auto saved_war   = g_fn_land_is_at_war;
        const auto saved_pc3   = g_fn_land_prov_case3;
        const auto saved_spd   = g_fn_land_strat_speed;
        const auto saved_rcu   = g_fn_land_rel_can_use;
        const auto saved_rec   = g_fn_land_reconstruct;
        const auto saved_smul  = g_land_strat_speed_mul;
        const auto saved_m5m   = g_land_mode5_war_mul;

        static uint8_t* s_provs_arr_wrap = reinterpret_cast<uint8_t*>(s_lprovs);
        using FnGsSubV = void*(__fastcall*)(void*);
        static FnGsSubV s_gs_vtbl[4] = {
            nullptr, nullptr,
            +[](void*) noexcept -> void* { return &s_provs_arr_wrap; },
            nullptr
        };

        auto* dip1 = new uint8_t[0x20]{};
        static uint8_t s_rel_dummy[4][8]{};
        static uint8_t* s_rels_ptrs[4] = { s_rel_dummy[0], s_rel_dummy[1], s_rel_dummy[2], s_rel_dummy[3] };
        *reinterpret_cast<uint8_t***>(dip1 + 8) = s_rels_ptrs;

        auto* ctry1 = new uint8_t[0xFA0]{};
        *reinterpret_cast<uint8_t**>(ctry1 + 0xF88) = dip1;
        auto* ctry2 = new uint8_t[0xFA0]{};
        *reinterpret_cast<uint8_t**>(ctry2 + 0xF88) = dip1;
        uint8_t* all_ctrys[4] = { ctry1, ctry1, ctry2, ctry1 };
        uint32_t t2i[4]       = { 0u, 1u, 2u, 3u };

        auto* gs = new uint8_t[0x400]{};
        *reinterpret_cast<FnGsSubV**>(gs + 0x08)  = s_gs_vtbl;
        *reinterpret_cast<int32_t*>(gs + 0x2BC)   = 6;
        *reinterpret_cast<uint8_t***>(gs + 0x310) = all_ctrys;
        *reinterpret_cast<int32_t*>(gs + 0x31C)   = 4;
        *reinterpret_cast<uint32_t**>(gs + 0x340) = t2i;
        *reinterpret_cast<int32_t*>(gs + 0x34C)   = 4;
        const uint8_t* gs_ptr = gs;

        g_ctx.gamestate_slot    = &gs_ptr;
        g_ctx.off_gs_countries  = 0x310u;
        g_ctx.off_gs_tag_to_idx = 0x340u;

        static int64_t s_test_smul = 100000LL;
        static int32_t s_test_m5m  = 4;
        g_land_strat_speed_mul = &s_test_smul;
        g_land_mode5_war_mul   = &s_test_m5m;

        g_orig_land_astar = +[](void*, void*, const uint8_t*) noexcept -> uint8_t { ++s_lfb_calls; return 1u; };
        g_fn_land_precheck = +[](void*, const uint8_t*) noexcept -> uint8_t { return 1u; };
        g_fn_land_prov_get_ctrl = +[](const uint8_t* p, uint32_t* o) noexcept -> uint32_t* {
            *o = *reinterpret_cast<const uint32_t*>(p + 0x188);
            return o;
        };
        g_fn_land_tag_is_same = +[](const uint32_t* a, int32_t b) noexcept -> uint8_t {
            return (*a == static_cast<uint32_t>(b)) ? 1u : 0u;
        };
        g_fn_land_can_pass0 = +[](void* pf, const uint8_t*, const uint8_t*, const uint8_t*, const uint8_t* q) noexcept -> uint8_t {
            if (s_lreent) {
                s_lreent = false;
                DetourLandAStar(pf, nullptr, q);
            }
            return 1u;
        };
        g_fn_land_is_at_war   = +[](const uint8_t*, const uint32_t*) noexcept -> uint8_t { return 0u; };
        g_fn_land_rel_can_use = +[](const uint8_t*) noexcept -> uint8_t { return 0u; };
        g_fn_land_strat_speed = +[](int64_t* o, const uint8_t*, const uint8_t*, int32_t) noexcept -> int64_t* { *o = 200000LL; return o; };
        g_fn_land_reconstruct = +[](const void* goal_n, const void* base_n, void*) noexcept {
            const auto* nodes = static_cast<const LandNode24*>(base_n);
            const auto* cur   = static_cast<const LandNode24*>(goal_n);
            int32_t rev[16]{}, n = 0;
            while (cur && n < 16) {
                rev[n++] = cur->prov_id;
                if (cur->parent_id == 0u) break;
                cur = &nodes[cur->parent_id];
            }
            s_lrecon_len = n;
            for (int32_t i = 0; i < n; ++i) s_lrecon[i] = rev[n - 1 - i];
        };

        using FnUnitGetArmy = void*(__fastcall*)(const uint8_t*);
        static FnUnitGetArmy s_unit_vtbl[12]{};
        s_unit_vtbl[0x40u / 8u] = +[](const uint8_t* u) noexcept -> void* { return const_cast<uint8_t*>(u); };
        auto* unit = new uint8_t[0x200]{};
        *reinterpret_cast<FnUnitGetArmy**>(unit) = s_unit_vtbl;
        *reinterpret_cast<uint32_t*>(unit + 0x1E0) = 1u;

        uint32_t avoid_tag = 0u;
        alignas(8) uint8_t pf[0x60]{};
        *reinterpret_cast<int32_t*>(pf + 0x48) = 1;
        *reinterpret_cast<int32_t*>(pf + 0x4C) = 1000;

        alignas(8) uint8_t qry[0x40]{};
        *reinterpret_cast<int32_t*>(qry + 0x00)   = 0;
        *reinterpret_cast<uint8_t**>(qry + 0x08)  = unit;
        *reinterpret_cast<uint8_t**>(qry + 0x10)  = s_lprovs[1];
        *reinterpret_cast<uint8_t**>(qry + 0x18)  = s_lprovs[4];
        *reinterpret_cast<uint32_t**>(qry + 0x20) = &avoid_tag;
        qry[0x2D] = 1u;

        int32_t out_buf[4] = { 0, 0, 0, 0 };
        alignas(8) uint8_t out_arr[0x18]{};
        *reinterpret_cast<int32_t**>(out_arr + 0x00) = out_buf;
        *reinterpret_cast<int32_t*>(out_arr + 0x0C)  = 0;

        s_lrecon_len = 0; s_lfb_calls = 0u; s_lreent = true;
        const uint8_t ok1 = DetourLandAStar(pf, out_arr, qry);
        const bool p1_ok = (ok1 == 1u) && (s_lfb_calls == 1u) &&
                           (s_lrecon_len == 3 && s_lrecon[0] == 1 && s_lrecon[1] == 3 && s_lrecon[2] == 4);

        out_buf[0] = 4;
        *reinterpret_cast<int32_t*>(out_arr + 0x0C) = 1;
        const uint8_t ok_dup = DetourLandAStar(pf, out_arr, qry);

        avoid_tag = 1u;
        *reinterpret_cast<int32_t*>(out_arr + 0x0C) = 0;
        const uint8_t ok_avoid = DetourLandAStar(pf, out_arr, qry);

        avoid_tag = 0u;
        s_lrecon_len = 0;
        const uint8_t ok2 = DetourLandAStar(pf, out_arr, qry);
        const bool land_ok = p1_ok && (ok_dup == 0u) && (ok_avoid == 0u) &&
                             (ok2 == 1u && s_lrecon_len == 3 && s_lrecon[1] == 3);

        for (int i = 1; i <= 4; ++i) { delete[] s_ldefs[i]; delete[] s_lprovs[i]; s_ldefs[i] = nullptr; s_lprovs[i] = nullptr; }
        delete[] dip1; delete[] ctry1; delete[] ctry2; delete[] gs; delete[] unit;
        g_ctx = saved_ctx; g_orig_land_astar = saved_orig; g_fn_land_precheck = saved_pre;
        g_fn_land_build_mode5 = saved_bm5; g_fn_land_prov_get_ctrl = saved_ctrl; g_fn_land_tag_is_same = saved_same;
        g_fn_land_can_pass0 = saved_p0; g_fn_land_can_pass1 = saved_p1; g_fn_land_can_pass2_extra = saved_p2;
        g_fn_land_calc_case3 = saved_c3; g_fn_land_get_ctry_raw = saved_gcr; g_fn_land_get_tag_idx = saved_gti;
        g_fn_land_is_at_war = saved_war; g_fn_land_prov_case3 = saved_pc3; g_fn_land_strat_speed = saved_spd;
        g_fn_land_rel_can_use = saved_rcu; g_fn_land_reconstruct = saved_rec;
        g_land_strat_speed_mul = saved_smul; g_land_mode5_war_mul = saved_m5m;

        if (!land_ok) {
            printf("[FAIL] LateAccel LandAStar mismatch ok1=%u dup=%u av=%u ok2=%u fb=%u len=%d\n",
                   ok1, ok_dup, ok_avoid, ok2, s_lfb_calls, s_lrecon_len);
            return false;
        }
    }

    {
        alignas(16) uint8_t buf[160]{};
        const uintptr_t fake_base = 0x140000000ULL;
        const size_t n = EmitOrgRegainScopeSkipStubBytes(
            buf, sizeof(buf), fake_base + 0x1000ULL,
            fake_base + 0xCE4DBEULL, fake_base + 0xCE4AECULL,
            0x4Du, reinterpret_cast<uintptr_t>(g_e2_org_skip_shards));
        if (n < 70u || n > sizeof(buf)) {
            printf("[FAIL] OrgRegainScopeSkip stub size=%zu\n", n);
            return false;
        }
        size_t off = 0u;
        while (off < n) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(buf + off, n - off);
            if (ins.len == 0u || off + ins.len > n) {
                printf("[FAIL] OrgRegainScopeSkip bad x64 insn at off=%zu\n", off);
                return false;
            }
            off += ins.len;
        }
        if (EmitOrgRegainScopeSkipStubBytes(buf, sizeof(buf), fake_base, fake_base + 0x100ULL, fake_base + 0x200ULL, 0x80u, 0u) != 0u) {
            printf("[FAIL] OrgRegainScopeSkip mod_id > 0x7F must fail closed\n");
            return false;
        }
    }

    {
        auto vanilla_str_ratio = [](int64_t cur, int64_t max_v) noexcept -> int64_t {
            if (max_v <= 0LL) return 0LL;
            uint64_t rax;
            if (static_cast<uint64_t>(cur) + 0x7FFFFFFFFFFFFFFEULL > 0xFFFFFFFFFFFFFFFCULL) {
                rax = 0x00000000FFFFFFFFULL;
            } else {
                const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(cur) * 100000ULL);
                rax = static_cast<uint64_t>(prod / max_v);
            }
            const int64_t sr = static_cast<int64_t>(rax);
            return (sr < 100000LL) ? sr : 100000LL;
        };
        const int64_t curs[] = {
            0LL, 1LL, -1LL, 50000LL, 100000LL, 250000LL, -250000LL,
            kE2SafeMulLimit, kE2SafeMulLimit + 1LL, -kE2SafeMulLimit, -kE2SafeMulLimit - 1LL,
            (std::numeric_limits<int64_t>::max)(),
            (std::numeric_limits<int64_t>::min)(),
            (std::numeric_limits<int64_t>::min)() + 1LL,
            (std::numeric_limits<int64_t>::min)() + 2LL
        };
        const int64_t maxs[] = { -5LL, 0LL, 1LL, 100000LL, 250000LL, 1000000LL };
        for (int64_t m : maxs) {
            for (int64_t c : curs) {
                bool fh = false;
                const int64_t got = CalcStrengthRatioExact(c, m, fh);
                const int64_t exp = vanilla_str_ratio(c, m);
                if (got != exp) {
                    printf("[FAIL] CalcStrengthRatio mismatch cur=%lld max=%lld got=%lld exp=%lld\n",
                           static_cast<long long>(c), static_cast<long long>(m),
                           static_cast<long long>(got), static_cast<long long>(exp));
                    return false;
                }
            }
        }
        alignas(16) uint8_t obj[0x160]{};
        *reinterpret_cast<int64_t*>(obj + 0x150) = 200000LL;
        *reinterpret_cast<int64_t*>(obj + 0x38)  = 200000LL;
        int64_t out_v = -1LL;
        if (DetourCalcStrengthRatio(obj, &out_v) != &out_v || out_v != 100000LL) {
            printf("[FAIL] DetourCalcStrengthRatio full-strength failed\n");
            return false;
        }
    }

    {
        auto vanilla_c2_ratio = [](int64_t rcx, int64_t r8) noexcept -> int64_t {
            uint64_t rdi;
            if (static_cast<uint64_t>(rcx) + 0x7FFFFFFFFFFFFFFEULL > 0xFFFFFFFFFFFFFFFCULL) {
                rdi = 0x00000000FFFFFFFFULL;
            } else {
                const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(rcx) * 100000ULL);
                rdi = static_cast<uint64_t>(prod / r8);
            }
            const int64_t sr = static_cast<int64_t>(rdi);
            return (sr > 100000LL) ? 100000LL : sr;
        };
        const int64_t rcx_cases[] = {
            0LL, 1LL, -1LL, 50000LL, 100000LL, -100000LL,
            kE2SafeMulLimit, kE2SafeMulLimit + 1LL, -kE2SafeMulLimit, -kE2SafeMulLimit - 1LL,
            (std::numeric_limits<int64_t>::max)(), (std::numeric_limits<int64_t>::min)(),
            (std::numeric_limits<int64_t>::min)() + 1LL, (std::numeric_limits<int64_t>::min)() + 2LL
        };
        const int64_t sub_cases[] = { 0LL, 25000LL, -25000LL, 100000LL };
        for (int64_t rcx : rcx_cases) {
            for (int64_t sv : sub_cases) {
                const int64_t r8 = static_cast<int64_t>(static_cast<uint64_t>(rcx) - static_cast<uint64_t>(sv));
                if (r8 == 0LL) continue;
                bool fd = false;
                const int64_t got = ComputeSupCtry2RatioExact(rcx, r8, sv, fd);
                const int64_t exp = vanilla_c2_ratio(rcx, r8);
                if (got != exp) {
                    printf("[FAIL] SupplyCtry2Prov ratio mismatch rcx=%lld sv=%lld got=%lld exp=%lld\n",
                           static_cast<long long>(rcx), static_cast<long long>(sv),
                           static_cast<long long>(got), static_cast<long long>(exp));
                    return false;
                }
            }
        }

        const auto saved_ctx = g_ctx;
        const auto saved_hlp = g_fn_sup_ctry2_helper;
        const auto saved_mul = g_sup_ctry2_mul_slot;

        static int32_t s_alloc_live = 0;
        s_alloc_live = 0;
        struct MockAllocVtbl {
            void* v0;
            void* (__fastcall* alloc)(void*, size_t, size_t);
            void  (__fastcall* dealloc)(void*, void*);
        };
        static MockAllocVtbl s_avtbl{
            nullptr,
            +[](void*, size_t bytes, size_t) noexcept -> void* {
                ++s_alloc_live;
                return std::malloc(bytes ? bytes : 1u);
            },
            +[](void*, void* p) noexcept {
                if (p) { --s_alloc_live; std::free(p); }
            }
        };
        struct MockAlloc { const MockAllocVtbl* vtbl; };
        MockAlloc mock_alloc{ &s_avtbl };

        static int32_t s_c2_calls = 0;
        static int64_t s_c2_last_factor = 0;
        static uint32_t s_c2_seen_tags[8]{};
        static int64_t  s_c2_seen_vals[8]{};
        s_c2_calls = 0;
        s_c2_last_factor = 0;
        g_fn_sup_ctry2_helper = +[](void* ctx_v, uint8_t* slot) noexcept {
            const auto* ctx = reinterpret_cast<const SupCtry2HelperCtx*>(ctx_v);
            s_c2_last_factor = *ctx->local_factor_ptr;
            if (s_c2_calls < 8) {
                s_c2_seen_tags[s_c2_calls] = *reinterpret_cast<const uint32_t*>(slot + 0x00);
                s_c2_seen_vals[s_c2_calls] = *reinterpret_cast<const int64_t*>(slot + 0x08);
            }
            ++s_c2_calls;
        };
        static const int64_t s_test_mul = 50000LL;
        g_sup_ctry2_mul_slot = &s_test_mul;

        int32_t tag_map[8] = { 0, 7, 7, 9, 11, 12, 13, 14 };
        alignas(16) uint8_t fake_gs[0x400]{};
        *reinterpret_cast<int32_t**>(fake_gs + 0x340) = tag_map;
        static const uint8_t* s_gs_ptr = nullptr;
        s_gs_ptr = fake_gs;
        g_ctx.gamestate_slot    = &s_gs_ptr;
        g_ctx.off_gs_tag_to_idx = 0x340u;

        alignas(16) uint8_t cons[4 * 0x28]{};
        *reinterpret_cast<uint32_t*>(cons + 0 * 0x28 + 0x04) = 3u;
        *reinterpret_cast<int64_t*>(cons  + 0 * 0x28 + 0x18) = 10000LL;
        *reinterpret_cast<uint32_t*>(cons + 1 * 0x28 + 0x04) = 1u;
        *reinterpret_cast<int64_t*>(cons  + 1 * 0x28 + 0x18) = 20000LL;
        *reinterpret_cast<uint32_t*>(cons + 2 * 0x28 + 0x04) = 2u;
        *reinterpret_cast<int64_t*>(cons  + 2 * 0x28 + 0x18) = 5000LL;
        *reinterpret_cast<uint32_t*>(cons + 3 * 0x28 + 0x04) = 0u;
        *reinterpret_cast<int64_t*>(cons  + 3 * 0x28 + 0x18) = 3000LL;

        alignas(16) uint8_t elem[0xE8]{};
        *reinterpret_cast<int64_t*>(elem + 0x38) = 100000LL;
        *reinterpret_cast<int64_t*>(elem + 0x40) = 0LL;
        *reinterpret_cast<int32_t*>(elem + 0x90) = 2;
        *reinterpret_cast<void**>(elem   + 0xC8) = &mock_alloc;
        *reinterpret_cast<uint8_t**>(elem + 0xD0) = cons;
        *reinterpret_cast<int32_t*>(elem + 0xDC) = 4;

        alignas(16) uint8_t sup_obj[0xE0]{};
        *reinterpret_cast<uint8_t**>(sup_obj + 0xB8) = elem;
        *reinterpret_cast<int32_t*>(sup_obj  + 0xC4) = 1;

        alignas(16) uint8_t tag_holder[0x20]{};
        alignas(16) uint8_t self[0xA0]{};
        *reinterpret_cast<uint32_t*>(self + 0x2C) = 0xDEADBEEFu;
        *reinterpret_cast<uint8_t**>(self + 0x78) = tag_holder;
        *reinterpret_cast<uint8_t**>(self + 0x80) = sup_obj;

        DetourSupplyCtry2Prov(self);

        void* final_buf = *reinterpret_cast<void**>(elem + 0xB8);
        const bool c2_ok =
            (*reinterpret_cast<uint32_t*>(self + 0x2C) == 0u) &&
            (s_c2_calls == 3) &&
            (s_c2_seen_tags[0] == 3u && s_c2_seen_vals[0] == 10000LL) &&
            (s_c2_seen_tags[1] == 1u && s_c2_seen_vals[1] == 25000LL) &&
            (s_c2_seen_tags[2] == 0u && s_c2_seen_vals[2] == 3000LL) &&
            (s_c2_last_factor == 200000LL) &&
            (s_alloc_live == 1);
        if (final_buf) s_avtbl.dealloc(&mock_alloc, final_buf);

        g_ctx = saved_ctx;
        g_fn_sup_ctry2_helper = saved_hlp;
        g_sup_ctry2_mul_slot  = saved_mul;
        if (!c2_ok || s_alloc_live != 0) {
            printf("[FAIL] DetourSupplyCtry2Prov mismatch calls=%d fac=%lld live=%d\n",
                   s_c2_calls, static_cast<long long>(s_c2_last_factor), s_alloc_live);
            return false;
        }
    }

    {
        const auto saved_ct = g_fn_eq_scope_ctor;
        const auto saved_sc = g_fn_eq_scope_set_ctry;
        const auto saved_dt = g_fn_eq_scope_dtor;

        static int32_t s_eq_ctors = 0, s_eq_setc = 0, s_eq_dtors = 0, s_eq_evals = 0;
        s_eq_ctors = s_eq_setc = s_eq_dtors = s_eq_evals = 0;
        g_fn_eq_scope_ctor     = +[](void* sc) noexcept -> void* { ++s_eq_ctors; return sc; };
        g_fn_eq_scope_set_ctry = +[](void*, void*, uint8_t) noexcept { ++s_eq_setc; };
        g_fn_eq_scope_dtor     = +[](void*) noexcept { ++s_eq_dtors; };

        auto* eqA = new uint8_t[0x600]{};
        auto* eqB = new uint8_t[0x600]{};
        auto* eqC = new uint8_t[0x600]{};
        *reinterpret_cast<uint8_t**>(eqA + 0x548) = eqB;
        *reinterpret_cast<uint8_t**>(eqB + 0x540) = eqC;
        *reinterpret_cast<uint8_t**>(eqC + 0x548) = eqC;

        const uint8_t r1 = DetourEquipValidChain(eqA, nullptr);
        const bool ok1 = (r1 == 1u && s_eq_ctors == 0 && s_eq_dtors == 0);

        *reinterpret_cast<uint8_t**>(eqC + 0x548) = eqA;
        const uint8_t r_cyc = DetourEquipValidChain(eqA, nullptr);
        *reinterpret_cast<uint8_t**>(eqC + 0x548) = nullptr;

        struct MockTrigVtbl { void* v0; void* v1; void* v2; uint8_t (__fastcall* eval)(const uint8_t*, void*); };
        static MockTrigVtbl s_vt_pass{ nullptr, nullptr, nullptr, +[](const uint8_t*, void*) noexcept -> uint8_t { ++s_eq_evals; return 1u; } };
        static MockTrigVtbl s_vt_fail{ nullptr, nullptr, nullptr, +[](const uint8_t*, void*) noexcept -> uint8_t { ++s_eq_evals; return 0u; } };
        alignas(8) uint8_t trig_pass[0x20]{};
        alignas(8) uint8_t trig_fail[0x20]{};
        *reinterpret_cast<const MockTrigVtbl**>(trig_pass) = &s_vt_pass;
        *reinterpret_cast<int32_t*>(trig_pass + 0x14) = 1;
        *reinterpret_cast<const MockTrigVtbl**>(trig_fail) = &s_vt_fail;
        *reinterpret_cast<int32_t*>(trig_fail + 0x14) = 1;
        *reinterpret_cast<uint8_t**>(eqA + 0x5E0) = trig_pass;
        *reinterpret_cast<uint8_t**>(eqC + 0x5E0) = trig_fail;

        const uint8_t r2 = DetourEquipValidChain(eqA, nullptr);
        const bool ok2 = (r2 == 0u && s_eq_ctors == 1 && s_eq_setc == 1 && s_eq_dtors == 1 && s_eq_evals == 2);

        delete[] eqA; delete[] eqB; delete[] eqC;
        g_fn_eq_scope_ctor     = saved_ct;
        g_fn_eq_scope_set_ctry = saved_sc;
        g_fn_eq_scope_dtor     = saved_dt;
        if (!ok1 || r_cyc != 1u || !ok2) {
            printf("[FAIL] EquipValidChain ok1=%d r_cyc=%u ok2=%d (ct=%d sc=%d dt=%d ev=%d)\n",
                   ok1 ? 1 : 0, r_cyc, ok2 ? 1 : 0, s_eq_ctors, s_eq_setc, s_eq_dtors, s_eq_evals);
            return false;
        }
    }

    {
        const auto saved_gl  = g_fn_sfc_get_lists;
        const auto saved_ti  = g_fn_sfc_tag_idx;
        const auto saved_mul = g_sfc_mul_slot;
        const auto saved_gf  = g_sfc_grow_factor;

        static int32_t s_sfc_gl_calls = 0;
        static int32_t s_sfc_ti_calls = 0;
        static int32_t s_sfc_alloc_live = 0;
        s_sfc_gl_calls = s_sfc_ti_calls = s_sfc_alloc_live = 0;

        struct MockSfcAllocVtbl {
            void* v0;
            void* (__fastcall* alloc)(void*, size_t, size_t);
            void  (__fastcall* dealloc)(void*, void*);
        };
        static MockSfcAllocVtbl s_avtbl{
            nullptr,
            +[](void*, size_t bytes, size_t) noexcept -> void* {
                ++s_sfc_alloc_live;
                return std::malloc(bytes ? bytes : 1u);
            },
            +[](void*, void* p) noexcept {
                if (p) { --s_sfc_alloc_live; std::free(p); }
            }
        };
        struct MockSfcAlloc { const MockSfcAllocVtbl* vtbl; };
        MockSfcAlloc mock_alloc{ &s_avtbl };

        alignas(16) uint8_t entry1[0x100]{};
        entry1[0x1E] = 1u;
        *reinterpret_cast<int64_t*>(entry1 + 0x30) = 50000LL;
        *reinterpret_cast<int64_t*>(entry1 + 0xE0) = 90000LL;
        *reinterpret_cast<int64_t*>(entry1 + 0xE8) = 400000LL;

        alignas(16) uint8_t entry2[0x100]{};
        entry2[0x1E] = 1u;
        *reinterpret_cast<int64_t*>(entry2 + 0x30) = 25000LL;
        *reinterpret_cast<int64_t*>(entry2 + 0xE0) = 500000LL;
        *reinterpret_cast<int64_t*>(entry2 + 0xE8) = 200000LL;

        alignas(16) uint8_t entry_off[0x100]{};
        entry_off[0x1E] = 0u;

        const uint8_t* tbl1[4] = { nullptr, nullptr, entry1, nullptr };
        const uint8_t* tbl2[4] = { nullptr, nullptr, entry2, nullptr };
        const uint8_t* tbl3[4] = { nullptr, nullptr, entry_off, nullptr };

        alignas(16) uint8_t n1[0x40]{}, n2[0x40]{}, n3[0x40]{};
        *reinterpret_cast<const uint8_t***>(n1 + 0x30) = tbl1;
        *reinterpret_cast<const uint8_t***>(n2 + 0x30) = tbl2;
        *reinterpret_cast<const uint8_t***>(n3 + 0x30) = tbl3;

        uint8_t* list1[2] = { n1, n3 };
        uint8_t* list2[1] = { n2 };
        static uint8_t s_lists_obj[0x40]{};
        std::memset(s_lists_obj, 0, sizeof(s_lists_obj));
        *reinterpret_cast<uint8_t***>(s_lists_obj + 0x10) = list1;
        *reinterpret_cast<int32_t*>(s_lists_obj + 0x1C)   = 2;
        *reinterpret_cast<uint8_t***>(s_lists_obj + 0x28) = list2;
        *reinterpret_cast<int32_t*>(s_lists_obj + 0x34)   = 1;

        static const int64_t s_mul = 80000LL;
        static const float s_gf = 1.5f;
        g_fn_sfc_get_lists = +[](void*) noexcept -> uint8_t* { ++s_sfc_gl_calls; return s_lists_obj; };
        g_fn_sfc_tag_idx   = +[](const void*) noexcept -> int32_t { ++s_sfc_ti_calls; return 2; };
        g_sfc_mul_slot     = &s_mul;
        g_sfc_grow_factor  = &s_gf;

        alignas(16) uint8_t fake_ctry[0x20]{};
        *reinterpret_cast<uint32_t*>(fake_ctry + 8) = 7u;

        alignas(16) uint8_t out_arr[0x20]{};
        *reinterpret_cast<void**>(out_arr + 0x10) = &mock_alloc;

        int64_t out_sum = -1LL;
        int64_t* ret = DetourSupplyFlowCollect(&out_sum, nullptr, fake_ctry, out_arr);
        auto* items = *reinterpret_cast<SfcOutItem16**>(out_arr + 0x00);
        const int32_t cnt = *reinterpret_cast<int32_t*>(out_arr + 0x0C);
        const bool sfc_ok = (ret == &out_sum) && (out_sum == 130000LL) &&
                            (cnt == 2) && (items != nullptr) &&
                            (items[0].node_ptr == n1 && items[0].val == 90000LL) &&
                            (items[1].node_ptr == n2 && items[1].val == 40000LL) &&
                            (s_sfc_gl_calls == 1) && (s_sfc_ti_calls == 1) &&
                            (s_sfc_alloc_live == 1);
        if (items) s_avtbl.dealloc(&mock_alloc, items);

        g_fn_sfc_get_lists = saved_gl;
        g_fn_sfc_tag_idx   = saved_ti;
        g_sfc_mul_slot     = saved_mul;
        g_sfc_grow_factor  = saved_gf;
        if (!sfc_ok || s_sfc_alloc_live != 0) {
            printf("[FAIL] DetourSupplyFlowCollect mismatch sum=%lld cnt=%d gl=%d ti=%d live=%d\n",
                   static_cast<long long>(out_sum), cnt, s_sfc_gl_calls, s_sfc_ti_calls, s_sfc_alloc_live);
            return false;
        }
    }

    {
        const auto saved_assert = g_arena_assert_enabled;
        static const uint8_t s_assert_off = 0u;
        g_arena_assert_enabled = &s_assert_off;

        alignas(16) uint8_t backing[512];
        std::memset(backing, 0xCC, sizeof(backing));
        struct MockArena { uint8_t* base; int32_t off; };
        MockArena arena{ backing, 16 };
        uint8_t* arena_ptr = reinterpret_cast<uint8_t*>(&arena);

        void* out_span[2]{};
        void* ret = DetourArenaAlloc40Zero(&arena_ptr, out_span, 5);
        bool arena_ok = (ret == out_span) &&
                        (out_span[0] == backing + 16) &&
                        (out_span[1] == backing + 16 + 200) &&
                        (arena.off == 216);
        for (size_t i = 0u; i < 16u; ++i) if (backing[i] != 0xCCu) arena_ok = false;
        for (size_t i = 16u; i < 216u; ++i) if (backing[i] != 0u) arena_ok = false;
        for (size_t i = 216u; i < 256u; ++i) if (backing[i] != 0xCCu) arena_ok = false;

        void* out_zero[2]{};
        DetourArenaAlloc40Zero(&arena_ptr, out_zero, 0);
        if (out_zero[0] != backing + 216 || out_zero[1] != backing + 216 || arena.off != 216) arena_ok = false;

        g_arena_assert_enabled = saved_assert;
        if (!arena_ok) {
            printf("[FAIL] DetourArenaAlloc40Zero mismatch off=%d\n", arena.off);
            return false;
        }
    }

    {
        auto saved_orig_sort = g_orig_sup_node_stable_sort;
        auto saved_fn_sort   = g_fn_e4_sup_sort_callee;
        g_orig_sup_node_stable_sort = nullptr;
        static int32_t s_e4_sort_calls = 0;
        static int32_t s_e4_sort_elems = 0;
        s_e4_sort_calls = 0;
        s_e4_sort_elems = 0;
        g_fn_e4_sup_sort_callee = +[](const uint8_t* const* const*, const int32_t* rng) noexcept {
            ++s_e4_sort_calls;
            s_e4_sort_elems += (rng[1] - rng[0]);
        };
        alignas(16) uint8_t ctx_s[0x40]{};
        *reinterpret_cast<int32_t*>(ctx_s + 0x00) = 0;
        *reinterpret_cast<int32_t*>(ctx_s + 0x18) = 256;
        *reinterpret_cast<int32_t*>(ctx_s + 0x20) = 1;
        void* wrap_s[2]{ nullptr, ctx_s };
        DetourSupLambdaSort(wrap_s);
        g_orig_sup_node_stable_sort = saved_orig_sort;
        g_fn_e4_sup_sort_callee     = saved_fn_sort;
        if (s_e4_sort_elems != 256 || s_e4_sort_calls != 64) {
            printf("[FAIL] SupLambdaSort elems=%d calls=%d\n", s_e4_sort_elems, s_e4_sort_calls);
            return false;
        }

        auto saved_c1  = g_fn_e4_sup_pm_c1;
        auto saved_mod = g_fn_e4_sup_pm_mod;
        auto saved_c2  = g_fn_e4_sup_pm_c2;
        auto saved_c3  = g_fn_e4_sup_pm_c3;
        auto saved_mid = g_e4_sup_pm_mod_id;
        static alignas(16) uint8_t s_pm_p1[0x20]{};
        static alignas(16) uint8_t s_pm_p2[0x20]{};
        g_e4_sup_pm_mod_id = 0x236u;
        g_fn_e4_sup_pm_c1 = +[](void*, int64_t pid) noexcept -> uint8_t* {
            return (pid == 1) ? s_pm_p1 : nullptr;
        };
        g_fn_e4_sup_pm_mod = +[](const void* mod, int64_t* out, uint32_t mid) noexcept -> int64_t* {
            *out = (mid == 0x236u) ? ((mod == s_pm_p1 + 0x10) ? 20000LL : -150000LL) : 0LL;
            return out;
        };
        g_fn_e4_sup_pm_c2 = +[](const void*, int64_t* out, const void*, uint32_t, uint64_t, uint32_t, uint64_t) noexcept -> int64_t* {
            *out = 5000LL;
            return out;
        };
        g_fn_e4_sup_pm_c3 = +[](void*, int32_t rid) noexcept -> uint8_t* {
            return (rid == 7) ? s_pm_p2 : nullptr;
        };
        int32_t pids[2]{ 1, 2 };
        int32_t* pids_ptr = pids;
        alignas(16) uint8_t dst_buf[4 * 32]{};
        alignas(16) uint8_t dst_hdr[0x20]{};
        *reinterpret_cast<uint8_t**>(dst_hdr + 0x10) = dst_buf;
        alignas(16) uint8_t prov1[0x1A0]{}, prov2[0x1A0]{}, reg2[0x80]{}, st1[0x10]{};
        *reinterpret_cast<void**>(prov1 + 0xC0) = st1;
        *reinterpret_cast<int32_t*>(reg2 + 0x60) = 7;
        *reinterpret_cast<uint8_t**>(prov2 + 0xC8) = reg2;
        const uint8_t* prov_arr[4]{ nullptr, prov1, prov2, nullptr };
        const uint8_t* const* prov_arr_ptr = prov_arr;
        void* dummy_wmgr = reinterpret_cast<void*>(0x1000u);
        alignas(16) uint8_t ctx_pm[0x50]{};
        *reinterpret_cast<int32_t*>(ctx_pm + 0x18)  = 2;
        *reinterpret_cast<int32_t*>(ctx_pm + 0x20)  = 1;
        *reinterpret_cast<void**>(ctx_pm + 0x28)    = &pids_ptr;
        *reinterpret_cast<void**>(ctx_pm + 0x30)    = dst_hdr;
        *reinterpret_cast<void**>(ctx_pm + 0x38)    = &prov_arr_ptr;
        *reinterpret_cast<void**>(ctx_pm + 0x40)    = &dummy_wmgr;
        void* wrap_pm[2]{ nullptr, ctx_pm };
        DetourSupLambdaProvMod(wrap_pm);
        g_fn_e4_sup_pm_c1  = saved_c1;
        g_fn_e4_sup_pm_mod = saved_mod;
        g_fn_e4_sup_pm_c2  = saved_c2;
        g_fn_e4_sup_pm_c3  = saved_c3;
        g_e4_sup_pm_mod_id = saved_mid;
        const int64_t r_p1 = *reinterpret_cast<const int64_t*>(dst_buf + 32);
        const int64_t r_p2 = *reinterpret_cast<const int64_t*>(dst_buf + 64);
        if (r_p1 != 125000LL || r_p2 != 10000LL) {
            printf("[FAIL] SupLambdaProvMod r_p1=%lld r_p2=%lld\n",
                   static_cast<long long>(r_p1), static_cast<long long>(r_p2));
            return false;
        }

        auto saved_eq_fn = g_fn_e4_equip_valid_chain;
        static int32_t s_e4_eq_calls = 0;
        static const uint8_t* s_e4_eq_arg = nullptr;
        s_e4_eq_calls = 0;
        s_e4_eq_arg   = nullptr;
        g_fn_e4_equip_valid_chain = +[](const uint8_t* node, void*) noexcept -> uint8_t {
            ++s_e4_eq_calls;
            s_e4_eq_arg = node;
            return 0u;
        };
        auto* pline = new uint8_t[0x410]{};
        auto* nd_child = new uint8_t[0x600]{};
        auto* nd_arch  = new uint8_t[0x600]{};
        alignas(16) uint8_t trig_empty[0x20]{};
        alignas(16) uint8_t trig_live[0x20]{};
        *reinterpret_cast<int32_t*>(trig_live + 0x14) = 1;

        const uint8_t cp0 = DetourProdLineCanProduce(pline, nullptr);
        *reinterpret_cast<uint8_t**>(pline + 0x3F8)    = nd_child;
        *reinterpret_cast<uint8_t**>(nd_child + 0x5E0) = trig_empty;
        *reinterpret_cast<uint8_t**>(nd_child + 0x548) = nd_arch;
        const uint8_t cp1 = DetourProdLineCanProduce(pline, nullptr);
        *reinterpret_cast<uint8_t**>(nd_arch + 0x5E0)  = trig_live;
        const uint8_t cp2 = DetourProdLineCanProduce(pline, nullptr);
        const bool cp_ok = (cp0 == 0u && cp1 == 1u && cp2 == 0u &&
                            s_e4_eq_calls == 1 && s_e4_eq_arg == nd_arch);
        delete[] pline;
        delete[] nd_child;
        delete[] nd_arch;
        g_fn_e4_equip_valid_chain = saved_eq_fn;
        if (!cp_ok) {
            printf("[FAIL] DetourProdLineCanProduce cp=[%u,%u,%u] calls=%d\n",
                   cp0, cp1, cp2, s_e4_eq_calls);
            return false;
        }
    }

    {
        alignas(16) uint8_t buf_a[560]{};
        alignas(16) uint8_t buf_b[560]{};
        for (size_t i = 0u; i < sizeof(buf_a); ++i) {
            buf_a[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xFFu);
            buf_b[i] = buf_a[i];
        }
        if (DetourE5CrtMemcmp(nullptr, nullptr, 0u) != 0) {
            printf("[FAIL] CrtMemcmp(null,null,0) != 0\n");
            return false;
        }
        for (size_t off_a = 0u; off_a < 16u; ++off_a) {
            for (size_t off_b = 0u; off_b < 16u; off_b += 3u) {
                static constexpr size_t kTestSizes[] = {
                    0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 12u, 15u, 16u, 17u,
                    24u, 31u, 32u, 33u, 47u, 48u, 63u, 64u, 65u, 79u, 80u, 81u,
                    127u, 128u, 129u, 191u, 512u
                };
                for (size_t sz : kTestSizes) {
                    if (off_a + sz > sizeof(buf_a) || off_b + sz > sizeof(buf_b)) continue;
                    std::memcpy(buf_b + off_b, buf_a + off_a, sz);
                    if (DetourE5CrtMemcmp(buf_a + off_a, buf_b + off_b, sz) != 0) {
                        printf("[FAIL] CrtMemcmp equal mismatch sz=%zu oa=%zu ob=%zu\n", sz, off_a, off_b);
                        return false;
                    }
                    if (sz > 0u) {
                        const size_t pos_list[4] = { 0u, sz / 2u, sz - 1u, (sz > 17u ? 17u : sz - 1u) };
                        for (size_t pos : pos_list) {
                            const uint8_t orig_a = buf_a[off_a + pos];
                            const uint8_t orig_b = buf_b[off_b + pos];
                            buf_a[off_a + pos] = 0x7Fu;
                            buf_b[off_b + pos] = 0x80u;
                            const int r1 = DetourE5CrtMemcmp(buf_a + off_a, buf_b + off_b, sz);
                            buf_a[off_a + pos] = 0xFFu;
                            buf_b[off_b + pos] = 0x00u;
                            const int r2 = DetourE5CrtMemcmp(buf_a + off_a, buf_b + off_b, sz);
                            buf_a[off_a + pos] = orig_a;
                            buf_b[off_b + pos] = orig_b;
                            if (r1 != -1 || r2 != 1) {
                                printf("[FAIL] CrtMemcmp diff mismatch sz=%zu pos=%zu r1=%d r2=%d\n",
                                       sz, pos, r1, r2);
                                return false;
                            }
                        }
                    }
                }
            }
        }

        alignas(16) uint8_t rmv_obj[0x90]{};
        alignas(16) uint8_t rmv_sub[0x240]{};
        alignas(16) uint8_t rmv_nodes[3][0x48]{};
        *reinterpret_cast<int64_t*>(rmv_nodes[0] + 0x38) = -100000LL;
        *reinterpret_cast<int64_t*>(rmv_nodes[1] + 0x38) = 200000LL;
        *reinterpret_cast<int64_t*>(rmv_nodes[2] + 0x38) = 100000LL;
        alignas(16) uint8_t rmv_items[3 * 24]{};
        *reinterpret_cast<uint8_t**>(rmv_items + 0 * 24 + 0x08) = rmv_nodes[0];
        *reinterpret_cast<int64_t*>(rmv_items + 0 * 24 + 0x10)  = 500000LL;
        *reinterpret_cast<uint8_t**>(rmv_items + 1 * 24 + 0x08) = rmv_nodes[1];
        *reinterpret_cast<int64_t*>(rmv_items + 1 * 24 + 0x10)  = 150000LL;
        *reinterpret_cast<uint8_t**>(rmv_items + 2 * 24 + 0x08) = rmv_nodes[2];
        *reinterpret_cast<int64_t*>(rmv_items + 2 * 24 + 0x10)  = 300000LL;
        *reinterpret_cast<uint8_t**>(rmv_sub + 0x218) = rmv_items;
        *reinterpret_cast<int32_t*>(rmv_sub + 0x224)  = 3;
        *reinterpret_cast<uint8_t**>(rmv_obj + 0x80)  = rmv_sub;
        DetourE5SupRouteMinVals(rmv_obj);
        if (rmv_nodes[0][0x1E] != 1u || *reinterpret_cast<int64_t*>(rmv_nodes[0] + 0x38) != 500000LL ||
            rmv_nodes[1][0x1E] != 1u || *reinterpret_cast<int64_t*>(rmv_nodes[1] + 0x38) != 150000LL ||
            rmv_nodes[2][0x1E] != 1u || *reinterpret_cast<int64_t*>(rmv_nodes[2] + 0x38) != 100000LL) {
            printf("[FAIL] DetourE5SupRouteMinVals mismatch\n");
            return false;
        }

        const auto saved_hi  = g_e5_hmgr_high;
        const auto saved_mid = g_e5_hmgr_mid;
        const auto saved_low = g_e5_hmgr_low;
        alignas(16) uint8_t fake_mgr[0x20]{};
        alignas(16) uint8_t fake_bkts[16 * 24]{};
        auto* fake_target = new uint8_t[0x180]{};
        *reinterpret_cast<uint8_t**>(fake_mgr + 0x08) = fake_bkts;
        *reinterpret_cast<int32_t*>(fake_mgr + 0x14)  = 7;
        fake_mgr[0x18] = 2u;
        const uint32_t th0 = 5u, th1 = 42u;
        const uint64_t tk64 = (static_cast<uint64_t>(th0) << 32u) + th1;
        const uint64_t tprod = tk64 * 0x49631A45ULL;
        const int64_t tidx = (static_cast<int64_t>(static_cast<int32_t>(tprod >> 32u)) ^
                              static_cast<int64_t>(static_cast<int32_t>(tprod))) & 7LL;
        fake_bkts[tidx * 24 + 4] = 1u;
        *reinterpret_cast<uint32_t*>(fake_bkts + tidx * 24 + 0x08) = th0;
        *reinterpret_cast<uint32_t*>(fake_bkts + tidx * 24 + 0x0C) = th1;
        *reinterpret_cast<uint8_t**>(fake_bkts + tidx * 24 + 0x10) = fake_target;
        const uint8_t* low_tbl[100]{};
        low_tbl[5] = fake_mgr;
        g_e5_hmgr_low = low_tbl;

        auto* fake_unit = new uint8_t[0x760]{};
        *reinterpret_cast<uint32_t*>(fake_unit + 0x740) = th0;
        *reinterpret_cast<uint32_t*>(fake_unit + 0x744) = th1;
        *reinterpret_cast<int64_t*>(fake_unit + 0x308)  = 50000LL;
        *reinterpret_cast<int64_t*>(fake_target + 0x38)  = 75000LL;
        *reinterpret_cast<int64_t*>(fake_target + 0x150) = 100000LL;
        DetourE5UnitStrCap(fake_unit);
        const int64_t cap1 = *reinterpret_cast<int64_t*>(fake_unit + 0x700);
        *reinterpret_cast<int64_t*>(fake_target + 0x38)  = 120000LL;
        DetourE5UnitStrCap(fake_unit);
        const int64_t cap2 = *reinterpret_cast<int64_t*>(fake_unit + 0x700);
        *reinterpret_cast<int64_t*>(fake_target + 0x38)  = -5000LL;
        DetourE5UnitStrCap(fake_unit);
        const int64_t cap3 = *reinterpret_cast<int64_t*>(fake_unit + 0x700);
        *reinterpret_cast<int64_t*>(fake_unit + 0x308)   = 50LL;
        *reinterpret_cast<int64_t*>(fake_target + 0x38)  = 100000LL;
        DetourE5UnitStrCap(fake_unit);
        const int64_t cap4 = *reinterpret_cast<int64_t*>(fake_unit + 0x700);

        delete[] fake_unit;
        delete[] fake_target;
        g_e5_hmgr_high = saved_hi;
        g_e5_hmgr_mid  = saved_mid;
        g_e5_hmgr_low  = saved_low;
        if (cap1 != 37500LL || cap2 != 50000LL || cap3 != 0LL || cap4 != 100LL) {
            printf("[FAIL] DetourE5UnitStrCap caps=[%lld,%lld,%lld,%lld]\n",
                   static_cast<long long>(cap1), static_cast<long long>(cap2),
                   static_cast<long long>(cap3), static_cast<long long>(cap4));
            return false;
        }

        const auto saved_abm_mul = g_e5_airbase_metric_mul;
        static int64_t s_test_abm_mul = 25000LL;
        g_e5_airbase_metric_mul = &s_test_abm_mul;
        static auto fake_v1b0 = +[](uint8_t*, int64_t* out) noexcept { *out = 400000LL; };
        void* fake_vt[64]{};
        fake_vt[0x1B0u / 8u] = reinterpret_cast<void*>(fake_v1b0);
        auto* abm_block = new uint8_t[0x280]{};
        *reinterpret_cast<void**>(abm_block) = fake_vt;
        uint8_t* const abm_self = abm_block + 0x10;
        alignas(16) uint8_t abm_p[0xC8]{};
        alignas(16) uint8_t abm_sub[0xE0]{};
        *reinterpret_cast<uint8_t**>(abm_p + 0xB8) = abm_sub;
        *reinterpret_cast<uint8_t**>(abm_self + 0x1E0) = abm_p;
        int64_t out_v = -1LL, out_sc = -1LL;
        DetourE5AirBaseMetricVfunc(abm_self, &out_v, &out_sc);
        const bool abm0 = (out_v == 0LL);
        abm_sub[0xD2] = 1u;
        abm_self[0x23D] = 1u;
        DetourE5AirBaseMetricVfunc(abm_self, &out_v, &out_sc);
        const bool abm1 = (out_v == 0LL);
        abm_self[0x23D] = 0u;
        DetourE5AirBaseMetricVfunc(abm_self, &out_v, &out_sc);
        const bool abm2 = (out_v == 400000LL && out_sc == 100000LL &&
                           *reinterpret_cast<int32_t*>(abm_self + 0x70) == 1 &&
                           *reinterpret_cast<int64_t*>(abm_self + 0x78) == 400000LL);
        delete[] abm_block;
        g_e5_airbase_metric_mul = saved_abm_mul;
        if (!abm0 || !abm1 || !abm2) {
            printf("[FAIL] DetourE5AirBaseMetricVfunc ok=[%d,%d,%d]\n",
                   abm0 ? 1 : 0, abm1 ? 1 : 0, abm2 ? 1 : 0);
            return false;
        }

        const auto saved_air_fn   = g_fn_e5_get_air_data;
        const auto saved_air_mul  = g_e5_air_score_mult_slot;
        const auto saved_e5_tag   = g_fn_e5_tag_idx;
        static int64_t s_air_mul  = 200000LL;
        g_e5_air_score_mult_slot  = &s_air_mul;
        g_fn_e5_tag_idx = +[](const void* p) noexcept -> int32_t {
            return *reinterpret_cast<const int32_t*>(p);
        };
        auto* wing0 = new uint8_t[0xA00]{};
        auto* wing1 = new uint8_t[0xA00]{};
        auto* tbl0  = new uint8_t[0x500]{};
        *reinterpret_cast<uint8_t**>(wing0 + 0x970) = tbl0;
        *reinterpret_cast<int8_t*>(wing0 + 0x988)   = 1;
        *reinterpret_cast<int64_t*>(tbl0 + 0x278 + 0x33 * 8) = 50000LL;
        *reinterpret_cast<int32_t*>(wing0 + 0x7C)   = 10;
        *reinterpret_cast<int8_t*>(wing1 + 0x988)   = -1;
        *reinterpret_cast<int64_t*>(wing1 + 0x390 + 0x33 * 8) = 30000LL;
        *reinterpret_cast<int32_t*>(wing1 + 0x7C)   = 5;
        uint8_t* wing_ptrs[2] = { wing0, wing1 };
        alignas(16) uint8_t grp0[0x40]{};
        *reinterpret_cast<uint8_t***>(grp0 + 0x28) = wing_ptrs;
        *reinterpret_cast<int32_t*>(grp0 + 0x34)   = 2;
        uint8_t* grp_ptrs[1] = { grp0 };
        alignas(16) uint8_t slot_obj[0xD0]{};
        *reinterpret_cast<uint8_t***>(slot_obj + 0xB8) = grp_ptrs;
        *reinterpret_cast<int32_t*>(slot_obj + 0xB8 + 0x0C) = 1;
        uint8_t* slot_arr[4]{ nullptr, slot_obj, nullptr, nullptr };
        alignas(16) uint8_t base_obj[0x48]{};
        *reinterpret_cast<uint8_t***>(base_obj + 0x30) = slot_arr;
        *reinterpret_cast<int32_t*>(base_obj + 0x3C)   = 4;
        uint8_t* base_ptrs[1] = { base_obj };
        alignas(16) uint8_t air_data[0x28]{};
        *reinterpret_cast<uint8_t***>(air_data + 0x10) = base_ptrs;
        *reinterpret_cast<int32_t*>(air_data + 0x1C)   = 1;
        static const uint8_t* s_test_air_data = nullptr;
        s_test_air_data = air_data;
        g_fn_e5_get_air_data = +[](const uint8_t*) noexcept -> const uint8_t* { return s_test_air_data; };
        alignas(16) uint8_t fake_ctry[0x20]{};
        *reinterpret_cast<uint32_t*>(fake_ctry + 8) = 1u;
        int64_t air_score = 0LL;
        DetourE5CalcAirScore(fake_ctry, &air_score, nullptr);
        delete[] wing0;
        delete[] wing1;
        delete[] tbl0;
        g_fn_e5_get_air_data     = saved_air_fn;
        g_e5_air_score_mult_slot = saved_air_mul;
        g_fn_e5_tag_idx          = saved_e5_tag;
        if (air_score != 1300000LL) {
            printf("[FAIL] DetourE5CalcAirScore got=%lld exp=1300000\n",
                   static_cast<long long>(air_score));
            return false;
        }

        struct TestAlloc { void* const* vt; };
        static auto t_alloc = +[](void*, size_t bytes, size_t) noexcept -> void* { return new uint8_t[bytes]; };
        static auto t_free  = +[](void*, void* p) noexcept { delete[] reinterpret_cast<uint8_t*>(p); };
        static void* const kTAllocVt[3] = { nullptr, reinterpret_cast<void*>(t_alloc), reinterpret_cast<void*>(t_free) };
        TestAlloc talloc{ kTAllocVt };
        alignas(16) uint8_t set_arr[0x18]{};
        *reinterpret_cast<void**>(set_arr + 0x10) = &talloc;
        const int32_t keys[] = { 30, 10, 20, 10, 30, 5, 25, 20 };
        for (int32_t k : keys) {
            E5InsertUniqueSortedI32(set_arr, k, 1.5f);
        }
        const int32_t* sdata = *reinterpret_cast<const int32_t* const*>(set_arr + 0x00);
        const int32_t  ssize = *reinterpret_cast<const int32_t*>(set_arr + 0x0C);
        const bool set_ok = (ssize == 5 &&
                             sdata[0] == 5 && sdata[1] == 10 && sdata[2] == 20 &&
                             sdata[3] == 25 && sdata[4] == 30);
        t_free(&talloc, *reinterpret_cast<void**>(set_arr + 0x00));
        if (!set_ok) {
            printf("[FAIL] E5InsertUniqueSortedI32 mismatch size=%d\n", ssize);
            return false;
        }
    }

    {
        auto ref_ci_eq = [](const char* a, const char* b, size_t len) -> bool {
            for (size_t i = 0u; i < len; ++i) {
                uint8_t ca = static_cast<uint8_t>(a[i]);
                uint8_t cb = static_cast<uint8_t>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<uint8_t>(ca + 0x20u);
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<uint8_t>(cb + 0x20u);
                if (ca != cb) return false;
                if (ca == 0u) return true;
            }
            return true;
        };

        for (uint32_t x = 0u; x < 256u; ++x) {
            for (uint32_t y = 0u; y < 256u; ++y) {
                const char sa[9] = { 'p', 'r', 'e', static_cast<char>(x), 'q', 'R', 's', 'T', 'z' };
                const char sb[9] = { 'P', 'R', 'E', static_cast<char>(y), 'Q', 'r', 'S', 't', 'Z' };
                const bool want = ref_ci_eq(sa, sb, 9u);
                const bool got  = AsciiCaseInsensitiveEqNulStop(sa, sb, 9u);
                if (want != got) {
                    printf("[FAIL] AsciiCaseInsensitiveEqNulStop SWAR mismatch x=0x%02X y=0x%02X\n", x, y);
                    return false;
                }
            }
        }
        const char snul_a[16] = { 'A', 'b', 'C', 'd', 'E', '\0', 'X', '1', '2', '3', '4', '5', '6', '7', '8', '9' };
        const char snul_b[16] = { 'a', 'B', 'c', 'D', 'e', '\0', 'Y', '9', '8', '7', '6', '5', '4', '3', '2', '1' };
        if (!AsciiCaseInsensitiveEqNulStop(snul_a, snul_b, 16u)) {
            printf("[FAIL] AsciiCaseInsensitiveEqNulStop embedded NUL mismatch\n");
            return false;
        }

        if (DetourEquipValidChain(nullptr, nullptr) != 0u) {
            printf("[FAIL] DetourEquipValidChain(nullptr) != 0\n");
            return false;
        }

        {
            const auto saved_low = g_e5_hmgr_low;
            alignas(16) uint8_t null_bkt_mgr[0x20]{};
            *reinterpret_cast<uint8_t**>(null_bkt_mgr + 0x08) = nullptr;
            *reinterpret_cast<int32_t*>(null_bkt_mgr + 0x14)  = 7;
            const uint8_t* low_tbl[100]{};
            low_tbl[3] = null_bkt_mgr;
            g_e5_hmgr_low = low_tbl;
            const uint32_t h_null[2] = { 3u, 99u };
            const uint8_t* res_null = InlineResolveHandleE5(h_null);
            g_e5_hmgr_low = saved_low;
            if (res_null != nullptr) {
                printf("[FAIL] InlineResolveHandleE5 null buckets guard failed\n");
                return false;
            }
        }

        {
            static uint8_t* s_rp[4]{};
            static int32_t  s_re[4][3]{};
            static int32_t  s_rc[4][3]{};
            static int32_t  s_rpath[8]{};
            static int32_t  s_rlen = 0;
            static int64_t  s_rg = -1LL;
            static int32_t  s_rstep = 0;
            auto mk = [](int32_t id, int32_t x, int32_t deg) -> uint8_t* {
                auto* d = new uint8_t[0xD0]{};
                *reinterpret_cast<int32_t*>(d + 0x7C) = deg;
                *reinterpret_cast<int32_t*>(d + 0xB8) = x;
                auto* p = new uint8_t[0xC8]{};
                *reinterpret_cast<int32_t*>(p + 0xA4) = id;
                *reinterpret_cast<uint8_t**>(p + 0xB8) = d;
                return p;
            };
            s_rp[0] = mk(0, 0, 2);
            s_rp[1] = mk(1, 5, 1);
            s_rp[2] = mk(2, 10, 1);
            s_rp[3] = mk(3, 50, 0);
            s_re[0][0] = 2; s_rc[0][0] = 500000;
            s_re[0][1] = 1; s_rc[0][1] = 100000;
            s_re[1][0] = 2; s_rc[1][0] = 100000;
            s_re[2][0] = 3; s_rc[2][0] = 100000;

            alignas(8) uint8_t sm[0x60]{};
            *reinterpret_cast<int32_t*>(sm + 0x40) = 1000;
            const uint8_t* sm_ptr = sm;
            const auto saved_ctx = g_ctx;
            g_ctx.sea_dist_slot = &sm_ptr;
            g_ctx.get_prov_edge_target_fn = +[](const uint8_t* p, int32_t idx) noexcept -> void* {
                const int32_t id = *reinterpret_cast<const int32_t*>(p + 0xA4);
                return s_rp[s_re[id][idx]];
            };
            g_ctx.state_path_recon_fn = +[](void* nv, void*, int32_t) noexcept {
                s_rlen = 0;
                int32_t rev[8]{}, n = 0;
                for (auto* c = static_cast<RailPathNode40*>(nv); c && n < 8; c = c->parent) {
                    rev[n++] = *reinterpret_cast<const int32_t*>(c->prov + 0xA4);
                }
                for (int32_t i = 0; i < n; ++i) s_rpath[i] = rev[n - 1 - i];
                s_rlen = n;
            };
            const uint8_t* dup_starts[2] = { s_rp[0], s_rp[0] };
            alignas(8) uint8_t sa[0x18]{};
            *reinterpret_cast<const uint8_t***>(sa) = dup_starts;
            *reinterpret_cast<int32_t*>(sa + 0x0C)  = 2;
            auto pred = +[](const uint8_t*, const uint8_t*, void*) noexcept -> uint8_t { return 1u; };
            auto cost = +[](int64_t* out, const uint8_t* cur, const uint8_t* nxt, void*, int64_t* hs) noexcept -> int64_t* {
                const int32_t cid = *reinterpret_cast<const int32_t*>(cur + 0xA4);
                const int32_t nid = *reinterpret_cast<const int32_t*>(nxt + 0xA4);
                ++s_rstep;
                *hs = 100000LL - static_cast<int64_t>(s_rstep) * 5000LL;
                int32_t cval = 100000;
                for (int i = 0; i < 2; ++i) {
                    if (s_re[cid][i] == nid) { cval = s_rc[cid][i]; break; }
                }
                *out = cval;
                return out;
            };
            auto on_ok = +[](void*, int64_t g) noexcept { s_rg = g; };
            s_rlen = 0; s_rg = -1LL; s_rstep = 0;
            int out_tok = 1;
            const uint8_t ok_r = DetourRailwayAStar(nullptr, sa, s_rp[3], &out_tok, 8, 0, nullptr, pred, cost, on_ok);
            for (int i = 0; i < 4; ++i) {
                delete[] *reinterpret_cast<uint8_t**>(s_rp[i] + 0xB8);
                delete[] s_rp[i];
                s_rp[i] = nullptr;
            }
            g_ctx = saved_ctx;
            if (ok_r != 1u || s_rg != 300000LL || s_rlen != 4 ||
                s_rpath[0] != 0 || s_rpath[1] != 1 || s_rpath[2] != 2 || s_rpath[3] != 3) {
                printf("[FAIL] RailwayAStar dup-start/re-relax ok=%u g=%lld len=%d\n",
                       ok_r, static_cast<long long>(s_rg), s_rlen);
                return false;
            }
        }
    }

    printf("[PASS] LateAccel SDK unit tests (FormatInt/UInt, @TAG/@STATE/@NUMBER BuildVarName, EquipPool SSE2, CGui NULL Shield, OrderGetRoot/Parent LockFree + FindOwner SSE2, 78-Stat AccumSubUnitStats SSE2, TechSharingV16, RailwayAStar, SupplyLambdas/ClearScopeTree/MatchesCtryTag, CaseInsensRH/GradBorderSSE2/SupDistWX/SupStableSort, ArmyAirLambdas/LandAStar, OrgScopeWX/SupCtry2Prov/EquipValidChain/StrengthRatio, SupplyFlowCollect/ArenaAlloc40Zero, SupLambdas4x/CanProduce, CrtMemcmpSSE2/SupRouteMinVals/UnitStrCap/AirBaseMetric/CalcAirScore/CollectWings)\n");
    return true;
}

bool VerifyWaveE4BindingsOffline(uintptr_t mapped_base,
                                 const hoi4_sigs::ResolvedSigs& s) noexcept {
    const bool ok_sort = ValidateAndBindSupLambdaSort(mapped_base, s, false);
    const bool ok_cp   = ValidateAndBindSupLambdaCtryProv(mapped_base, s, false);
    const bool ok_cu   = ValidateAndBindSupLambdaCtryUpd(mapped_base, s, false);
    const bool ok_pm   = ValidateAndBindSupLambdaProvMod(mapped_base, s, false);
    const bool ok_prod = ValidateAndBindProdLineCanProduce(mapped_base, s, false);
    return ok_sort && ok_cp && ok_cu && ok_pm && ok_prod;
}

bool VerifyWaveE5BindingsOffline(uintptr_t mapped_base,
                                 const hoi4_sigs::ResolvedSigs& s) noexcept {
    const bool ok_mc  = ValidateAndBindE5CrtMemcmp(mapped_base, s);
    const bool ok_rmv = ValidateAndBindE5SupRouteMinVals(mapped_base, s);
    const bool ok_usc = ValidateAndBindE5UnitStrCap(mapped_base, s, false);
    const bool ok_abm = ValidateAndBindE5AirBaseMetric(mapped_base, s, false);
    const bool ok_cas = ValidateAndBindE5CalcAirScore(mapped_base, s, false);
    const bool ok_cmw = ValidateAndBindE5CollectMissionWings(mapped_base, s, false);
    return ok_mc && ok_rmv && ok_usc && ok_abm && ok_cas && ok_cmw;
}

bool VerifyLandAStarBindingOffline(uintptr_t mapped_base,
                                   uint32_t rva_land_astar,
                                   uint8_t near_land_astar) noexcept {
    const auto saved_ctx = g_ctx;
    static const uint8_t* s_dummy_gs = nullptr;
    g_ctx.gamestate_slot    = &s_dummy_gs;
    g_ctx.off_gs_tag_to_idx = 0x340u;
    g_ctx.off_gs_countries  = 0x310u;
    hoi4_sigs::ResolvedSigs s{};
    s.rva_land_astar  = rva_land_astar;
    s.near_land_astar = near_land_astar;
    const bool ok = ValidateAndBindLandAStar(mapped_base, s, false);
    g_ctx = saved_ctx;
    return ok;
}

bool VerifyWaveE3BindingsOffline(uintptr_t mapped_base,
                                 uint32_t rva_prod_hourly_update,
                                 uint8_t near_prod_hourly_update,
                                 uint32_t rva_supply_flow_collect,
                                 uint8_t near_supply_flow_collect,
                                 uint32_t rva_arena_alloc40_zero,
                                 uint8_t near_arena_alloc40_zero,
                                 uint32_t rva_assert_enabled_flag) noexcept {
    hoi4_sigs::ResolvedSigs s{};
    s.rva_prod_hourly_update   = rva_prod_hourly_update;
    s.near_prod_hourly_update  = near_prod_hourly_update;
    s.rva_supply_flow_collect  = rva_supply_flow_collect;
    s.near_supply_flow_collect = near_supply_flow_collect;
    s.rva_arena_alloc40_zero   = rva_arena_alloc40_zero;
    s.near_arena_alloc40_zero  = near_arena_alloc40_zero;
    s.rva_assert_enabled_flag  = rva_assert_enabled_flag;
    const bool ok_prod  = ValidateAndBindProdHourlyUpdate(mapped_base, s, false);
    const bool ok_sfc   = ValidateAndBindSupplyFlowCollect(mapped_base, s, false);
    const bool ok_arena = ValidateAndBindArenaAlloc40Zero(mapped_base, s, false);
    return ok_prod && ok_sfc && ok_arena;
}

}
