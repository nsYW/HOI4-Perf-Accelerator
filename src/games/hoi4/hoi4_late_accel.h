#pragma once
#include <cstdint>

namespace hoi4_sim {

// Shared callbacks / state passed from hoi4_sim_accel into the modular late-game accelerator.
struct LateAccelContext {
    using FnScriptValEval    = int64_t*(__fastcall*)(const uint8_t* sv, int64_t* out, void* a3, void* a4, uint8_t a5);
    using FnGetTempVarMap    = const uint8_t*(__fastcall*)();
    using FnResolveVarMap    = const uint8_t*(__fastcall*)(
        const uint8_t* sv, void* scope_ctx, int32_t* out_a, int32_t* out_b,
        void* p1, void* p2, void* p3, void* p4, void* p5, void* p6);
    using FnHoi4OpNew        = void*(__fastcall*)(size_t sz);
    using FnSvGuardCtor       = void*(__fastcall*)(void* guard, void* scope, uint8_t write_back);
    using FnSvGuardDtor       = void(__fastcall*)(void* guard);
    using FnStatePathRecon    = void(__fastcall*)(void* node, void* out_path, int32_t depth);
    using FnGetProvEdgeTarget = void*(__fastcall*)(const uint8_t* prov, int32_t idx);

    FnScriptValEval       eval_sv_fn              = nullptr; // &DetourScriptValEval
    FnGetTempVarMap       get_temp_vm_fn          = nullptr;
    FnResolveVarMap       resolve_vm_fn           = nullptr;
    FnHoi4OpNew           op_new_fn               = nullptr;
    FnSvGuardCtor         sv_guard_ctor_fn        = nullptr;
    FnSvGuardDtor         sv_guard_dtor_fn        = nullptr;
    FnStatePathRecon      state_path_recon_fn     = nullptr;
    FnGetProvEdgeTarget   get_prov_edge_target_fn = nullptr;
    const uint32_t*       tls_index_slot          = nullptr;
    const uint8_t*        prof_enabled_slot       = nullptr;
    const uint8_t* const* gamestate_slot          = nullptr;
    const uint8_t* const* sea_dist_slot           = nullptr;
    uint32_t              off_gs_tag_to_idx       = 0u;
    uint32_t              off_gs_countries        = 0u;
};

struct LateAccelStats {
    uint32_t hooks_installed   = 0u;
    uint32_t erms_patches      = 0u;
    uint64_t cgui_null_rescued = 0u;
};

// Shared zero-alloc @TAG/@STATE/@NUMBER dynamic prefix resolver used by both
// DetourScriptValEval (hoi4_sim_accel.cpp) and DetourBuildVarName/DetourIsInArrayTrigger (hoi4_late_accel.cpp).
// Writes resolved suffix into dst[0..max_len) and sets out_len. Returns false -> caller falls back to vanilla.
bool TryFormatDynamicVarPrefix(const uint8_t* prefix_sv,
                               void* scope_ctx,
                               char* dst,
                               size_t max_len,
                               size_t& out_len) noexcept;

// Pre-publishes context & country tag manager slot before early hooks (e.g. ScriptValEval) go live.
void PrepareLateAccelContext(uintptr_t host_base, const LateAccelContext& ctx) noexcept;

// Installs all late-game Effect/Array/Order/SubUnitStats/EquipPool/CGui/LandAStar-ERMS hooks.
bool InitLateAccel(uintptr_t host_base, const LateAccelContext& ctx);

LateAccelStats GetLateAccelStats() noexcept;

// Comprehensive bit-exact offline unit tests for all late-game accelerators & SDK primitives.
bool RunLateAccelUnitTests();

} // namespace hoi4_sim
