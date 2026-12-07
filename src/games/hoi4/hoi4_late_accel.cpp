#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>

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

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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
FnTechSharingV16        g_orig_tshare_v16       = nullptr;
FnRailwayAStar          g_orig_railway_astar    = nullptr;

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

uint32_t                g_hooks_installed       = 0u;
uint32_t                g_erms_patches          = 0u;
std::atomic<uint64_t>   g_cgui_null_rescued{0u};

struct RobinHoodVarMap {
    uint64_t pad0;
    uint8_t* buckets;
    uint32_t count;
    int32_t  mask;
    uint8_t  max_psl;
};

__forceinline uint8_t* ProbeVarMapWithHash(
    const RobinHoodVarMap* map, const char* key_ptr, uint64_t key_len64, uint32_t h) noexcept {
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

// -----------------------------------------------------------------------------
// 1. CScriptedValue::BuildVariableName (0x0058DB20)
//    Handles plain names, @TAG/@STATE/@NUMBER dynamic prefixes (sv+0x90 != 0),
//    and ^num / ^<int> array indices on the stack with 0 temp heap strings!
// -----------------------------------------------------------------------------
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

// -----------------------------------------------------------------------------
// 2. CIsInArrayTrigger::v[22] (0x003F9880)
//    Hoists dynamic @TAG/@STATE prefix + ResolveVarMap + DynMap guard + FNV-1a
//    prefix hash out of the 0..N-1 loop with 0 heap allocations!
// -----------------------------------------------------------------------------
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

            const bool check_temp = is_temp_only || (*reinterpret_cast<const int32_t*>(arr_sv + 0x64) == 0);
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
                    // Disassembly-verified (hoi4+0x0058D693): vanilla probes dyn_map with [sv+0x70] base_ptr/base_len.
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

// -----------------------------------------------------------------------------
// 3. CEffect::Execute (0x00585F50) & CScriptedEffectTemplate::v[13] (0x005866A0)
// -----------------------------------------------------------------------------
void __fastcall DetourEffectExecute(const uint8_t* eff, void* scope) noexcept {
    // S-FOLD Offsite Trade Coalescer: strictly scope deferral to CAddOffsiteBuildingEffect;
    // flush pending UpdateCountryTrade calls before any other effect executes.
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

// -----------------------------------------------------------------------------
// 4. Late-Game Equipment Stockpile SSE2 Accelerators (0x0109A290 & 0x010980F0)
// -----------------------------------------------------------------------------
uint8_t __fastcall DetourEquipPoolIsAllZero(const uint8_t* arr) noexcept {
    const int32_t n = *reinterpret_cast<const int32_t*>(arr + 0x14);
    if (n <= 0) return 1u;
    const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(arr + 8);
    return algo::SimdPair16AllZeroSecond_SSE2(data, n) ? 1u : 0u;
}

int64_t* __fastcall DetourEquipPoolGetAmount(
    const uint8_t* arr, int64_t* out, const uint8_t* equip_type) noexcept {
    const uint8_t* const arch = *reinterpret_cast<const uint8_t* const*>(equip_type + 0x538);
    if (arch[0x10] != 0u) {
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

// -----------------------------------------------------------------------------
// 5. CGui::CleanupDeletedGuiObjects Null-Crash Shield (0x022C0160)
// -----------------------------------------------------------------------------
constexpr ckit::gui::GuiCleanupLayout kHoi4GuiLayout{
    0x100u, 0x10Cu, 0xE8u, 0xF4u, 0xB8u, 0x161u, 0x162u, 0x75u, 0x04u, 7u
};

void __fastcall DetourCleanupDeletedGuiObjects(uint8_t* gui) {
    ckit::gui::CleanupDeletedGuiObjectsSafe(gui, kHoi4GuiLayout, g_fn_cgui_post_cleanup, g_cgui_null_rescued);
}

// -----------------------------------------------------------------------------
// 6. COrder::GetRootGroup (0x00C47060) & COrder::GetParentGroup (0x00C46A70)
//    Eliminates 450B release-mode O(N^2) debug assert + 16-core spinlock bouncing!
// -----------------------------------------------------------------------------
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

// COrderGroupList::FindOwnerOf (0x00C46E10) — SSE2 pointer scan inside group arrays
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

// -----------------------------------------------------------------------------
// 7. AccumulateSubUnitStats (0x014CB050) — 78-stat sparse fixed-point accumulator
//    4-wide baseline SSE2 zero-skip skips ~85-90% of zero slots in 3 cycles!
// -----------------------------------------------------------------------------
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
    int64_t* const dst_stats = dst_base + 12;       // +0x60
    const int64_t* const mod_stats = mod_base + 12; // +0x60
    const int64_t stat45_mult = dst_base[2];        // +0x10

    auto process_one = [&](int32_t i) noexcept {
        const int64_t r9 = src_base[i];
        if (r9 == 0LL) return;
        if (i == 0x3E && allow_stat3e == 0u) return;
        if (i == 3 && skip_stat3 != 0u) return;

        int64_t v = FixedDiv100k((mod_stats[i] + 100000LL) * scale_a);
        if (i == 0x3E) {
            v = FixedDiv100k(v * scale_b);
        } else if (i == 0x45) {
            v = FixedDiv100k(v * stat45_mult);
        } else if (i == 0x10) {
            // Stat 0x10 intentionally omits scale_b multiplication (exact parity with 0x14CB12A).
        } else if (i == 0x41) {
            const int64_t den = static_cast<int64_t>(div_count) * 100000LL;
            if (den != 0LL && (static_cast<uint64_t>(v) + 0x7FFFFFFFFFFFFFFEULL) <= 0xFFFFFFFFFFFFFFFCULL) {
                v = static_cast<int64_t>(static_cast<uint64_t>(v) * 100000ULL) / den;
            } else {
                v = 0xFFFFFFFFLL;
            }
        } else {
            v = FixedDiv100k(v * scale_b);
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
    for (; i + 4 <= 0x4E; i += 4) {
        if (!algo::SimdAnyNonZero4Int64_SSE2(src_base + i)) continue;
        process_one(i);
        process_one(i + 1);
        process_one(i + 2);
        process_one(i + 3);
    }
    for (; i < 0x4E; ++i) {
        process_one(i);
    }
}

// -----------------------------------------------------------------------------
// 9. CTechnologySharing::v[16] — Count Researched Members (0x00DEF0F0)
//    Inlines tag->country->tech->entry lookup and the unique status==4 check
//    (non-all-{1,6} exclusives && entry.level >= techDef.maxLevel) using 12
//    dynamically extracted struct offsets.
// -----------------------------------------------------------------------------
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

// -----------------------------------------------------------------------------
// 10. Monthly Railway A* (0x00F058F0)
//     TLS generation-stamped 40B node buffer + exact tie-breaking binary
//     min-heap + fast ExactISqrt32 + RAII re-entrancy guard.
// -----------------------------------------------------------------------------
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
    RailPathNode40*  nodes    = nullptr;
    uint32_t*        node_gen = nullptr;
    uint32_t*        vis_gen  = nullptr;
    int32_t          node_cap = 0;
    uint32_t         gen      = 0u;
    RailHeapEntry16* heap     = nullptr;
    int32_t          heap_cap = 0;
    bool             in_use   = false;

    ~RailPathTls() noexcept {
        std::free(nodes);
        std::free(node_gen);
        std::free(vis_gen);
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
        if (!nn || !ng || !vg) {
            std::free(nn);
            std::free(ng);
            std::free(vg);
            return false;
        }
        std::free(nodes);
        std::free(node_gen);
        std::free(vis_gen);
        nodes    = nn;
        node_gen = ng;
        vis_gen  = vg;
        node_cap = nc;
        gen      = 0u;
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
        // Exact vanilla sift-up: swaps while parent.f >= child.f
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
        const int32_t cur_id = h[0].id;
        --heap_sz;
        if (heap_sz > 0) {
            // Exact vanilla sift-down tie-breaking: stops iff hf < lf && hf < rf; picks right on tie.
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

        RailPathNode40* const cur_node = &nodes[cur_id];
        const uint8_t* const cur_prov  = cur_node->prov;
        if (!cur_prov) continue;
        if (cur_prov == target_prov) {
            if (out_path) g_ctx.state_path_recon_fn(cur_node, out_path, 1);
            if (on_success) on_success(ctx, cur_node->g);
            return 1u;
        }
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

            int64_t h_val;
            if (is_new) {
                const uint8_t* const ndef = *reinterpret_cast<const uint8_t* const*>(next_prov + 0xB8);
                if (!ndef) continue;
                int32_t dx = tgt_x - *reinterpret_cast<const int32_t*>(ndef + 0xB8);
                int32_t dy = tgt_y - *reinterpret_cast<const int32_t*>(ndef + 0xBC);
                if (map_w > 0) {
                    if (dx < neg_half_w) dx += map_w;
                    if (dx > half_w)     dx -= map_w;
                }
                // Unsigned 32-bit multiply/add matches x86 imul/add wrapping without signed-overflow UB.
                const uint32_t ud2 = static_cast<uint32_t>(dx) * static_cast<uint32_t>(dx) +
                                     static_cast<uint32_t>(dy) * static_cast<uint32_t>(dy);
                const int32_t d2   = static_cast<int32_t>(ud2);
                const int32_t dist = (d2 <= 1) ? d2 : static_cast<int32_t>(algo::ExactISqrt32(ud2));
                h_val = FixedDiv100k(static_cast<int64_t>(dist) * 100000LL * heur_scale);
            } else {
                h_val = vn->f - old_g;
            }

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

} // namespace

// -----------------------------------------------------------------------------
// Shared @TAG / @STATE / @NUMBER Dynamic Prefix Formatter (0 Heap Allocs!)
// Exact parity with CScriptedValue::BuildVariableName (0x0058DB76..0x0058DE36)
// and ScopeFromFixedPointId (0x0058CA50..0x0058D1BF).
// -----------------------------------------------------------------------------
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

    // Case A: Country Tag scope ID (0x40000000 | up to 3 ASCII bytes, bits 24..27 MUST be 0)
    if (tag_hi == 0x0000000040000000ULL) {
        const uint8_t* const mgr = g_country_tag_mgr_slot ? *g_country_tag_mgr_slot : nullptr;
        const uint8_t* const gs  = g_ctx.gamestate_slot ? *g_ctx.gamestate_slot : nullptr;
        if (!mgr || !gs || !g_ctx.off_gs_tag_to_idx || !g_ctx.off_gs_countries) return false;

        const uint32_t raw3 = static_cast<uint32_t>(fp) & 0x0FFFFFFFu;
        if ((raw3 & 0x0F000000u) != 0u) return false; // bits 24..27 non-zero -> not a 3-byte ASCII tag!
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

        // Strict bounds + null checks on t2i, countries, and tag_strs (prevents -1 / 0xFFFFFFFF OOB!).
        const int32_t t2i_cnt  = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_tag_to_idx + 0x0Cu);
        const int32_t ctry_cnt = *reinterpret_cast<const int32_t*>(gs + g_ctx.off_gs_countries + 0x0Cu);
        const int32_t tstr_cnt = *reinterpret_cast<const int32_t*>(gs + 0x364);
        const int32_t* const t2i = *reinterpret_cast<const int32_t* const*>(gs + g_ctx.off_gs_tag_to_idx);
        const uint8_t* const* const countries = *reinterpret_cast<const uint8_t* const* const*>(gs + g_ctx.off_gs_countries);
        if (!t2i || !countries || resolved_id >= t2i_cnt || resolved_id >= tstr_cnt) return false;

        const int32_t cidx = t2i[resolved_id];
        if (cidx < 0 || cidx >= ctry_cnt) return false;

        // Verify live country (ctry+0x484 > 0, matching 0xC0A00F fastpath); dead/aliased tags fall back.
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

    // Case B: Tagged State Scope ID (-0x40000000 | state_id)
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

    // Case C: Non-negative plain number or integer state ID (0 <= fp < 0x10000000)
    // Both state-ID path (int_to_string(whole)) and numeric path (uint32_to_string(whole) + optional "_" + frac)
    // produce bit-identical ASCII output! Verified separator literal at hoi4+0x27A3D64 is "_".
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
        // Pass orig_out directly so InstallInlineAuto publishes *orig_out + MemoryBarrier BEFORE threads resume!
        if (eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14, detour,
                                          orig_out ? orig_out : &dummy_orig)) {
            ++g_hooks_installed;
            any = true;
            return true;
        }
        return false;
    };

    // 1. CScriptedValue::BuildVariableName (0x0058DB20)
    if (s.rva_build_var_name && s.near_build_var_name >= 5u) {
        hook_late("HOI4_BuildVariableName", s.rva_build_var_name, s.near_build_var_name,
                  reinterpret_cast<void*>(&DetourBuildVarName),
                  reinterpret_cast<void**>(&g_orig_build_var_name));
    }

    // 2. CIsInArrayTrigger::v[22] (0x003F9880)
    if (g_ctx.eval_sv_fn && s.rva_is_in_array_trig && s.near_is_in_array_trig >= 5u) {
        hook_late("HOI4_IsInArrayTrigger", s.rva_is_in_array_trig, s.near_is_in_array_trig,
                  reinterpret_cast<void*>(&DetourIsInArrayTrigger),
                  reinterpret_cast<void**>(&g_orig_is_in_array_trig));
    }

    // 3. CEffect::Execute (0x00585F50) & CScriptedEffectTemplate::v[13] (0x005866A0)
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

    // 4. Equipment Stockpile SSE2 (0x0109A290 & 0x010980F0)
    if (s.rva_equip_is_all_zero && s.near_equip_is_all_zero >= 5u) {
        hook_late("HOI4_EquipPoolIsAllZero", s.rva_equip_is_all_zero, s.near_equip_is_all_zero,
                  reinterpret_cast<void*>(&DetourEquipPoolIsAllZero), nullptr);
    }
    if (s.rva_equip_get_amount && s.near_equip_get_amount >= 5u) {
        hook_late("HOI4_EquipPoolGetAmount", s.rva_equip_get_amount, s.near_equip_get_amount,
                  reinterpret_cast<void*>(&DetourEquipPoolGetAmount), nullptr);
    }

    // 5. CGui::CleanupDeletedGuiObjects Null-Crash Shield (0x022C0160)
    if (s.rva_cgui_cleanup && s.near_cgui_cleanup >= 5u && s.rva_cgui_post_cleanup) {
        g_fn_cgui_post_cleanup = reinterpret_cast<FnCGuiPostCleanup>(host_base + s.rva_cgui_post_cleanup);
        hook_late("HOI4_CGuiCleanupDeleted", s.rva_cgui_cleanup, s.near_cgui_cleanup,
                  reinterpret_cast<void*>(&DetourCleanupDeletedGuiObjects), nullptr);
    }

    // 6. COrder::GetRootGroup (0x00C47060) & COrder::GetParentGroup (0x00C46A70) + FindOwnerOf (0x00C46E10)
    //    MUST hook BOTH GetRootGroup and GetParentGroup together so every caller of UpdateGroupCache
    //    brackets writes with the striped SeqLock epoch (guaranteeing zero ABA on clean reads).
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
                // Roll back partial pair so UpdateGroupCache cannot run un-bracketed!
                eng::patch::UninstallPatchByTarget(host_base + s.rva_order_get_root);
                --g_hooks_installed;
            }
        }
    }
    if (s.rva_order_find_owner && s.near_order_find_owner >= 5u) {
        hook_late("HOI4_OrderFindOwner", s.rva_order_find_owner, s.near_order_find_owner,
                  reinterpret_cast<void*>(&DetourOrderFindOwner), nullptr);
    }

    // 7. AccumulateSubUnitStats (0x014CB050) — 78-stat 4-wide SSE2 zero-skip
    if (s.rva_accum_subunit_stats && s.near_accum_subunit_stats >= 5u) {
        hook_late("HOI4_AccumSubUnitStats", s.rva_accum_subunit_stats, s.near_accum_subunit_stats,
                  reinterpret_cast<void*>(&DetourAccumSubUnitStats), nullptr);
    }

    // 8. Land A* 330KB scalar 24B-stride zero loop -> ERMS/FSRM rep stosb (0 stack touch, 100% unwind-safe)
    if (s.rva_land_astar_zero_loop) {
        static constexpr uint8_t kExpZero31[31] = {
            0x8B, 0xCF, 0x49, 0x8D, 0x45, 0x10, 0x0F, 0x1F, 0x40, 0x00,
            0x48, 0x89, 0x70, 0xF0, 0x48, 0x89, 0x70, 0xF8, 0x48, 0x89, 0x30,
            0x48, 0x8D, 0x40, 0x18, 0xFF, 0xC9, 0x85, 0xC9, 0x7F, 0xEB
        };
        // Zero-extends 32-bit edi -> rcx (safe even if upper 32 bits of rdi are non-zero!), preserves full 64-bit rdi.
        static constexpr uint8_t kPatErms31[31] = {
            0x48, 0x89, 0xFA,                   // mov rdx, rdi
            0x8B, 0xCF,                         // mov ecx, edi        (zero-extend 32-bit edi -> rcx!)
            0x48, 0x8D, 0x0C, 0x49,             // lea rcx, [rcx+rcx*2]
            0x48, 0xC1, 0xE1, 0x03,             // shl rcx, 3          (rcx = 24 * uint32_t(edi))
            0x49, 0x8B, 0xFD,                   // mov rdi, r13
            0x31, 0xC0,                         // xor eax, eax
            0xF3, 0xAA,                         // rep stosb
            0x48, 0x89, 0xD7,                   // mov rdi, rdx
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
        };
        if (eng::patch::InstallCodeBytesPatch("HOI4_LandAStar_ERMS",
                                              host_base + s.rva_land_astar_zero_loop,
                                              kExpZero31, kPatErms31, sizeof(kExpZero31))) {
            ++g_erms_patches;
            any = true;
        }
    }

    // 9. CTechnologySharing::v[16] — Count Researched Members (0x00DEF0F0)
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

    // 10. Monthly Railway A* (0x00F058F0)
    if (g_ctx.sea_dist_slot && g_ctx.state_path_recon_fn && g_ctx.get_prov_edge_target_fn &&
        s.rva_railway_astar && s.near_railway_astar >= 5u) {
        hook_late("HOI4_RailwayAStar", s.rva_railway_astar, s.near_railway_astar,
                  reinterpret_cast<void*>(&DetourRailwayAStar),
                  reinterpret_cast<void**>(&g_orig_railway_astar));
    }

    return any;
}

LateAccelStats GetLateAccelStats() noexcept {
    LateAccelStats st{};
    st.hooks_installed   = g_hooks_installed;
    st.erms_patches      = g_erms_patches;
    st.cgui_null_rescued = g_cgui_null_rescued.load(std::memory_order_relaxed);
    return st;
}

// -----------------------------------------------------------------------------
// Bit-Exact Offline Unit Tests for Late-Game Accelerators & SDK Primitives
// -----------------------------------------------------------------------------
bool RunLateAccelUnitTests() {
    // 1. FormatInt32Decimal & FormatUInt32Decimal exact parity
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

    // 2. Dynamic @TAG / @STATE / @NUMBER prefix + BuildVariableName (SSO, heap, ^num, ^<int>, negative)
    {
        const auto saved_ctx = g_ctx;
        const auto saved_mgr = g_country_tag_mgr_slot;
        g_ctx.op_new_fn = +[](size_t sz) noexcept -> void* { return std::malloc(sz); };

        // Mock CCountryTagManager + CGameState for @GER, @state_42, @3.5 (3_50000)
        alignas(16) uint8_t end_node[0x40]{};
        alignas(16) uint8_t ger_node[0x40]{};
        *reinterpret_cast<uint8_t**>(ger_node + 0x08) = end_node;
        std::memcpy(ger_node + 0x10, "GER", 4);
        *reinterpret_cast<uint64_t*>(ger_node + 0x20) = 3ULL;
        *reinterpret_cast<uint64_t*>(ger_node + 0x28) = 15ULL;
        *reinterpret_cast<int32_t*>(ger_node + 0x30)  = 5; // raw_id = 5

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
        *reinterpret_cast<int32_t*>(fake_ctry + 0x484) = 10; // live country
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

        // Test @GER, @state_42, @3_50000
        alignas(16) uint8_t pfx_sv[0xA0]{}; pfx_sv[9] = 1u;
        alignas(16) uint8_t sv_b[0xC0]{};
        std::memcpy(sv_b + 0x70, "eq@", 4);
        *reinterpret_cast<uint64_t*>(sv_b + 0x80) = 3ULL;
        *reinterpret_cast<uint64_t*>(sv_b + 0x88) = 15ULL;
        *reinterpret_cast<const uint8_t**>(sv_b + 0x90) = pfx_sv;
        alignas(16) uint8_t idx_val[0xA0]{}; idx_val[9] = 1u;
        *reinterpret_cast<int64_t*>(idx_val + 0x40) = 700000LL; // ^7

        alignas(16) uint8_t out_s[0x20]{};
        // @GER^7 -> "eq@ger^7"
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0x40000000ULL | 'G' | ('E' << 8) | ('R' << 16));
        DetourBuildVarName(sv_b, out_s, nullptr, idx_val);
        bool ok_dyn = (std::strcmp(reinterpret_cast<const char*>(out_s), "eq@ger^7") == 0);

        // @state_42^7 -> "eq@42^7"
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0xFFFFFFFFC0000000ULL | 42ULL);
        DetourBuildVarName(sv_b, out_s, nullptr, idx_val);
        ok_dyn = ok_dyn && (std::strcmp(reinterpret_cast<const char*>(out_s), "eq@42^7") == 0);

        // @3.5^7 -> "eq@3_50000^7" (exact HOI4 "_" fractional separator!)
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = 350000LL;
        DetourBuildVarName(sv_b, out_s, nullptr, idx_val);
        ok_dyn = ok_dyn && (std::strcmp(reinterpret_cast<const char*>(out_s), "eq@3_50000^7") == 0);

        // Heap string >15B with ^num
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

        // Edge-case guards:
        // (a) Bits 24..27 non-zero in 0x40000000 tag space must be rejected (0x41524547 != "GER").
        char rbuf[32]{};
        size_t rlen = 0u;
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0x41000000ULL | 'G' | ('E' << 8) | ('R' << 16));
        ok_dyn = ok_dyn && !TryFormatDynamicVarPrefix(pfx_sv, nullptr, rbuf, sizeof(rbuf), rlen);
        // (b) Unmapped tag (t2i[resolved_id] == -1 / 0xFFFFFFFF) must safely reject without OOB crash!
        t2i[5] = 0xFFFFFFFFu;
        *reinterpret_cast<int64_t*>(pfx_sv + 0x40) = static_cast<int64_t>(0x40000000ULL | 'G' | ('E' << 8) | ('R' << 16));
        ok_dyn = ok_dyn && !TryFormatDynamicVarPrefix(pfx_sv, nullptr, rbuf, sizeof(rbuf), rlen);
        // (c) MsvcUnorderedMapFindFnv1a on null-buckets map must safely return nullptr!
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

    // 3. EquipPool IsAllZero & GetAmount SSE2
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

    // 4. CGui::CleanupDeletedGuiObjects NULL-crash shield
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
        // Re-entrant call while busy_flag==1 must be ignored.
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

    // 5. COrder::GetRootGroup / GetParentGroup lock-free clean read + dirty write-lock refresh + FindOwnerOf SSE2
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
        fake_ord[0x28] = 1u; // dirty!
        void* r1 = DetourOrderGetRootGroup(fake_ord);   // slow path -> refresh
        void* p1 = DetourOrderGetParentGroup(fake_ord); // fast lock-free path!
        void* r2 = DetourOrderGetRootGroup(fake_ord);   // fast lock-free path!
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

        // FindOwnerOf SSE2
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

    // 6. AccumulateSubUnitStats 78-stat bit-exact parity vs literal scalar reference (all 5 special indices!)
    {
        int64_t dst_ref[100]{}, dst_opt[100]{}, mod_buf[100]{}, src_buf[80]{};
        dst_ref[2] = dst_opt[2] = 150000LL; // stat 0x45 multiplier
        for (int i = 0; i < 78; ++i) {
            mod_buf[12 + i] = static_cast<int64_t>((i * 7 - 30) * 1000LL);
            dst_ref[12 + i] = dst_opt[12 + i] = static_cast<int64_t>(i * 5000LL);
        }
        // Populate sparse entries including ALL 5 special indices (3, 0x10, 0x3E, 0x41, 0x45) + tail 0x4D!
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

    // 7. CTechnologySharing::v[16] count researched members (exclusives, maxLevel, null/bounds)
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
        *reinterpret_cast<int32_t*>(tech_def + 0x38)  = 2; // 1-based -> slot 1
        *reinterpret_cast<int32_t*>(tech_def + 0x3DC) = 1; // max_level = 1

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
        uint8_t* e_done      = make_entry(1, nullptr, 0);        // researched -> +1
        uint8_t* e_not_done  = make_entry(0, nullptr, 0);        // level < max -> +0
        uint8_t* e_excl_blk  = make_entry(2, excl_all_blk, 2);   // all excl in {1,6} -> status=1 -> +0
        uint8_t* e_excl_ok   = make_entry(1, excl_part_blk, 2);  // partial excl -> level>=max -> +1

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

        uint32_t members[6] = { 1u, 2u, 3u, 4u, 0u, 0xFFFFFFFFu }; // tag 0 -> nullptr; 0xFFFFFFFF -> OOB guarded
        alignas(8) uint8_t tshare[0x40]{};
        *reinterpret_cast<uint32_t**>(tshare + 0x18) = members;
        *reinterpret_cast<int32_t*>(tshare + 0x24)   = 6;

        const int32_t got = DetourTechSharingCountResearched(tshare, tech_def);
        *reinterpret_cast<int32_t*>(tech_def + 0x38) = 0; // slot = -1 -> must return 0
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

    // 8. Monthly Railway A* (exact tie-breaking, heur_scale mutation, negative cost, depth limit, re-entrancy fallback)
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

        // Diamond graph: 0 -> {1, 2} -> 3 (equal cost tie-break + wrap-around X + impassable edge 0->4)
        s_provs[0] = make_prov(0, 10, 0, 3);  // edges: 1, 2, 4
        s_provs[1] = make_prov(1, 20, 0, 1);  // edge:  3
        s_provs[2] = make_prov(2, 20, 0, 1);  // edge:  3
        s_provs[3] = make_prov(3, 990, 0, 0); // wraps across map_w=1000 (dx = -20)
        s_provs[4] = make_prov(4, 15, 0, 1);  // edge:  3 (blocked by ecost < 0)
        s_edges[0][0] = 1; s_edges[0][1] = 2; s_edges[0][2] = 4;
        s_edges[1][0] = 3; s_edges[2][0] = 3; s_edges[4][0] = 3;

        alignas(8) uint8_t fake_sea_mgr[0x60]{};
        *reinterpret_cast<int32_t*>(fake_sea_mgr + 0x40) = 1000; // map_w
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
                // Re-entrant call while TLS is in_use must invoke fallback without corrupting active search!
                auto dummy_pred = +[](const uint8_t*, const uint8_t*, void*) noexcept -> uint8_t { return 0u; };
                auto dummy_cost = +[](int64_t* o, const uint8_t*, const uint8_t*, void*, int64_t*) noexcept -> int64_t* { *o = 0; return o; };
                DetourRailwayAStar(nullptr, sa, s_provs[3], nullptr, 8, 0, nullptr, dummy_pred, dummy_cost, nullptr);
            }
            return 1u;
        };
        auto cost_fn = +[](int64_t* out, const uint8_t*, const uint8_t* nxt, void*, int64_t* hscale) noexcept -> int64_t* {
            const int32_t nid = *reinterpret_cast<const int32_t*>(nxt + 0xA4);
            *hscale = FixedDiv100k((*hscale) * 1000LL); // exact 0xF09400 mutation to 1000
            *out = (nid == 4) ? -1LL : 100000LL;
            return out;
        };
        auto ok_fn = +[](void*, int64_t total_g) noexcept { s_total_g = total_g; };

        s_recon_len = 0; s_total_g = -1LL; s_fallback_calls = 0u; s_trigger_reent = true;
        int dummy_out = 1;
        const uint8_t found = DetourRailwayAStar(
            nullptr, starts_arr, s_provs[3], &dummy_out, 8, 0, starts_arr, pred_fn, cost_fn, ok_fn);
        // Depth limit 1 cannot reach 3 (2 hops away)
        const uint8_t blocked_depth = DetourRailwayAStar(
            nullptr, starts_arr, s_provs[3], nullptr, 8, 1, starts_arr, pred_fn, cost_fn, ok_fn);

        // Exact vanilla sift-up tie-break: push 1 (f=100k+h), then push 2 (same f) -> swaps with parent 1 -> 2 popped first!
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

    printf("[PASS] LateAccel SDK unit tests (FormatInt/UInt, @TAG/@STATE/@NUMBER BuildVarName, EquipPool SSE2, CGui NULL Shield, OrderGetRoot/Parent LockFree + FindOwner SSE2, 78-Stat AccumSubUnitStats SSE2, TechSharingV16, RailwayAStar)\n");
    return true;
}

} // namespace hoi4_sim
