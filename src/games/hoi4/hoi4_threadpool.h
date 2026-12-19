#pragma once
#include <cstdint>

namespace hoi4_tp {

struct ThreadPoolConfig {
    bool     task_wait_backoff   = true;
    bool     worker_scout_yield  = true;
    uint32_t worker_spin_hold_us = 0u;
    int32_t  normal_worker_cap   = 0;
    int32_t  low_worker_cap      = 0;
    bool     pin_hybrid_cores      = true;
    bool     worker_wake_n_fix     = true;
    bool     worker_wake_storm_fix = true; // Fix WorkerWake(mode=0) fallthrough-to-wake-all storm
    bool     worker_wake_cascade   = true;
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
    bool     worker_wake_n_hooked = false;
    bool     worker_wake_hooked   = false;
    bool     hourly_wait_stub     = false;
    uint64_t fast_pop_hits        = 0;
    uint64_t waitpkg_spins        = 0;
    uint64_t worker_wake_n_fixed  = 0;
    uint64_t worker_wake0_fixed   = 0;
    uint64_t worker_cascade_wakes = 0;
    bool     fast_pop_enabled     = false;
    bool     waitpkg_active       = false;
};

bool InitThreadPoolAccel(uintptr_t host_base, const ThreadPoolConfig& cfg, uint32_t log_channel);
void SetHourlyTickActive(bool active) noexcept;
bool IsCurrentThreadECoreWorker() noexcept;
void GetWorkerPoolSplit(uint32_t& out_p_slots, uint32_t& out_e_slots) noexcept;
ThreadPoolStats GetThreadPoolStats();
int32_t WakeWorkerSlotsBoundedForTest(uint8_t* slots,
                                      int32_t num_slots,
                                      int32_t count,
                                      void(__fastcall* wake_fn)(void*)) noexcept;
void WaitTaskStateSlowForTest(const volatile uint8_t* state_ptr, bool active) noexcept;
bool RunThreadPoolUnitTests();

}
