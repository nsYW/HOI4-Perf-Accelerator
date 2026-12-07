#pragma once
#include <cstdint>

namespace hoi4_tp {

struct ThreadPoolConfig {
    bool     task_wait_backoff   = true;
    bool     worker_scout_yield  = true; // P-WCH zero-contention scout peek on TryPopOrSleep
    uint32_t worker_spin_hold_us = 0u;   // Disabled by default: spinning workers starve Main & downclock P-Cores!
    int32_t  normal_worker_cap   = 0;    // 0 = auto P-Core count, -1 = disable
    int32_t  low_worker_cap      = 0;    // 0 = auto E-Core/bg count, -1 = disable
    bool     pin_hybrid_cores    = true;
};

struct ThreadPoolStats {
    uint64_t wait_calls           = 0;
    uint64_t wait_fast_hits       = 0;
    uint64_t wait_spin_hits       = 0;
    uint64_t wait_yield_loops     = 0;
    uint32_t workers_pinned_perf  = 0;
    uint32_t workers_pinned_eff   = 0;
    int32_t  init_normal_orig     = 0;
    int32_t  init_normal_clamped  = 0;
    int32_t  init_low_orig        = 0;
    int32_t  init_low_clamped     = 0;
    bool     task_wait_hooked     = false;
    bool     task_init_hooked     = false;
    bool     worker_entry_hooked  = false;
    bool     worker_scout_hooked  = false;
    bool     hourly_wait_stub     = false;
    uint64_t fast_pop_hits        = 0;
    uint64_t waitpkg_spins        = 0;
    bool     fast_pop_enabled     = false;
    bool     waitpkg_active       = false;
};

bool InitThreadPoolAccel(uintptr_t host_base, const ThreadPoolConfig& cfg, uint32_t log_channel);
void SetHourlyTickActive(bool active) noexcept;
bool IsCurrentThreadECoreWorker() noexcept;
ThreadPoolStats GetThreadPoolStats();

} // namespace hoi4_tp
