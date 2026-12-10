#pragma once
#include <cstdint>

namespace hoi4_sim {

struct LptSchedContext {
    using FnIsECoreWorker = bool(*)() noexcept;

    FnIsECoreWorker is_ecore_fn      = nullptr;
    uint32_t        off_gs_countries = 0u;
};

struct LptSchedStats {
    uint32_t hooks_installed = 0u;
    uint32_t sites_active    = 0u;
};

bool InitLptSched(uintptr_t host_base, const LptSchedContext& ctx);

void ResetLptSchedHistory() noexcept;

void SetLptDispatchMode(bool use_static_shadow_steal) noexcept;
bool IsLptStaticShadowStealEnabled() noexcept;

inline void ResetLptSchedSession() noexcept {
    ResetLptSchedHistory();
}

LptSchedStats GetLptSchedStats() noexcept;

bool RunLptSchedUnitTests();

} // namespace hoi4_sim
