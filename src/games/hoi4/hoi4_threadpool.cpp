#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <immintrin.h>
#include "hoi4_threadpool.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "os_tune.h"
#include "threadpool_tamer.h"
#include "async_log.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstdio>

namespace hoi4_tp {

namespace {

ThreadPoolConfig g_cfg{};
uint32_t         g_log_ch = eng::log::kInvalidChannel;

uint32_t g_off_task_impl   = 0x18u;
uint32_t g_off_task_state  = 0x60u;
uint32_t g_off_worker_prio = 0x3Cu;

using FnTaskWait     = void(__fastcall*)(const void* task);
using FnTaskMgrInit  = void*(__fastcall*)(void* mgr, void* name_str, int32_t num_normal, int32_t num_low);
using FnWorkerEntry  = uint64_t(__fastcall*)(void* worker_ctx);
using FnWorkerTryPop = uint8_t(__fastcall*)(void* worker_ctx, void** out_task);

FnTaskWait     g_orig_task_wait    = nullptr;
FnTaskMgrInit  g_orig_task_init    = nullptr;
FnWorkerEntry  g_orig_worker_entry = nullptr;
FnWorkerTryPop g_orig_try_pop      = nullptr;

alignas(64) std::atomic<uint64_t> g_wait_calls{0};
alignas(64) std::atomic<uint64_t> g_wait_fast_hits{0};
alignas(64) std::atomic<uint64_t> g_wait_spin_hits{0};
alignas(64) std::atomic<uint64_t> g_wait_yield_loops{0};
alignas(64) std::atomic<uint32_t> g_in_hourly_tick{0};
uint64_t g_tsc_per_us        = 3500ULL;
uint64_t g_spin_hold_tsc     = 0;
uint64_t g_task_wait_spin_tsc = 0;

uint64_t CalibrateTscPerUs() noexcept {
    LARGE_INTEGER freq{}, q0{}, q1{};
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) return 3500ULL;
    QueryPerformanceCounter(&q0);
    const uint64_t t0 = __rdtsc();
    // Spin ~2ms for accurate TSC calibration without Sleep() timer-resolution jitter
    const int64_t target_qpc = q0.QuadPart + (freq.QuadPart / 500LL);
    do {
        _mm_pause();
        QueryPerformanceCounter(&q1);
    } while (q1.QuadPart < target_qpc);
    const uint64_t t1 = __rdtsc();
    const double us = static_cast<double>(q1.QuadPart - q0.QuadPart) * 1000000.0 /
                      static_cast<double>(freq.QuadPart);
    if (us <= 10.0 || t1 <= t0) return 3500ULL;
    const uint64_t per_us = static_cast<uint64_t>(static_cast<double>(t1 - t0) / us);
    return std::clamp<uint64_t>(per_us, 1000ULL, 10000ULL);
}
std::atomic<uint32_t> g_pinned_perf{0};
std::atomic<uint32_t> g_pinned_eff{0};
std::atomic<uint32_t> g_normal_worker_seq{0};
uint32_t g_perf_normal_slots = 7u;
std::atomic<int32_t>  g_init_norm_orig{0};
std::atomic<int32_t>  g_init_norm_clamped{0};
std::atomic<int32_t>  g_init_low_orig{0};
std::atomic<int32_t>  g_init_low_clamped{0};

bool g_wait_hooked        = false;
bool g_init_hooked        = false;
bool g_worker_hooked      = false;
bool g_scout_hooked       = false;
bool g_hourly_wait_stub   = false;

// P-WCH Zero-Contention Scout Backoff + Inter-Barrier Adaptive P-Core Spin-Hold!
// 1) Pre-sleep (): While CHourlyTick is active (`g_in_hourly_tick != 0`), P-Core workers
// (`prio >= 1`) that see both local_q & global_q empty hold in a pure read-only MESI-Shared
// `_mm_pause()` loop for up to `worker_spin_hold_us` (~350us) BEFORE entering `g_orig_try_pop`
// (which would immediately drop them into kernel `RtlSleepConditionVariableSRW`). This kills
// the premature-sleep -> `ZwAlertThreadByThreadId` wakeup storm (5.14s!) when fast
// workers drain parallel-for batches 2x faster than vanilla! Zero idle burn when paused/menu.
// 2) Post-scout (): When vanilla returns keep=1 & *out_task==nullptr (spinning scout while
// active_run > 0), replace atomic `lock inc/xadd` hammering with MESI-Shared peek + backoff.
uint8_t __fastcall DetourWorkerTryPop(void* worker_ctx, void** out_task) {
    if (worker_ctx && g_spin_hold_tsc > 0 &&
        g_in_hourly_tick.load(std::memory_order_relaxed) != 0u) {
        const auto* w = reinterpret_cast<const uint8_t*>(worker_ctx);
        const int32_t prio = *reinterpret_cast<const int32_t*>(w + g_off_worker_prio);
        if (prio >= 1) {
            const uint8_t* mgr = *reinterpret_cast<const uint8_t* const*>(w);
            if (mgr) {
                const uint32_t idx = (prio == 2) ? 0u : 1u;
                const uint8_t* lane = mgr + 0x100 + static_cast<size_t>(idx) * 0x2C0u;
                const uint8_t* local_q = w + 0x100;
                const uint8_t* global_hdr = *reinterpret_cast<const uint8_t* const*>(lane + 0x298);
                const uint8_t* global_q = global_hdr ? (global_hdr + 0x80) : nullptr;

                const auto* stop_flag = reinterpret_cast<const volatile uint8_t*>(w + 0x13);
                const auto* loc_head  = reinterpret_cast<const volatile int32_t*>(local_q);
                const auto* loc_tail  = reinterpret_cast<const volatile int32_t*>(local_q + 0x40);
                const auto* glob_head = global_q ? reinterpret_cast<const volatile int32_t*>(global_q) : nullptr;
                const auto* glob_tail = global_q ? reinterpret_cast<const volatile int32_t*>(global_q + 0x40) : nullptr;

                if (*stop_flag != 2u &&
                    (*loc_head - *loc_tail) <= 0 &&
                    (!glob_head || (*glob_head - *glob_tail) <= 0)) {
                    const uint64_t deadline = __rdtsc() + g_spin_hold_tsc;
                    for (;;) {
                        _mm_pause();
                        _mm_pause();
                        _mm_pause();
                        _mm_pause();
                        if ((*loc_head - *loc_tail) > 0) break;
                        if (glob_head && (*glob_head - *glob_tail) > 0) break;
                        if (*stop_flag == 2u) break;
                        if (g_in_hourly_tick.load(std::memory_order_relaxed) == 0u) break;
                        if (__rdtsc() >= deadline) break;
                    }
                }
            }
        }
    }

    const uint8_t keep = g_orig_try_pop(worker_ctx, out_task);
    if (keep && out_task && *out_task == nullptr && worker_ctx) {
        const auto* w = reinterpret_cast<const uint8_t*>(worker_ctx);
        const uint8_t* mgr = *reinterpret_cast<const uint8_t* const*>(w);
        if (mgr) {
            const int32_t prio = *reinterpret_cast<const int32_t*>(w + g_off_worker_prio);
            const uint32_t idx = (prio == 2) ? 0u : ((prio == 0) ? 2u : 1u);
            const uint8_t* lane = mgr + 0x100 + static_cast<size_t>(idx) * 0x2C0u;
            const uint8_t* local_q = w + 0x100;
            const uint8_t* global_hdr = *reinterpret_cast<const uint8_t* const*>(lane + 0x298);
            const uint8_t* global_q = global_hdr ? (global_hdr + 0x80) : nullptr;

            const auto* stop_flag  = reinterpret_cast<const volatile uint8_t*>(w + 0x13);
            const auto* active_run = reinterpret_cast<const volatile int32_t*>(lane + 0x40);
            const auto* loc_head   = reinterpret_cast<const volatile int32_t*>(local_q);
            const auto* loc_tail   = reinterpret_cast<const volatile int32_t*>(local_q + 0x40);
            const auto* glob_head  = global_q ? reinterpret_cast<const volatile int32_t*>(global_q) : nullptr;
            const auto* glob_tail  = global_q ? reinterpret_cast<const volatile int32_t*>(global_q + 0x40) : nullptr;

            for (uint32_t iter = 0; iter < eng::tamer::kDefaultScoutPauseCount + 8u; ++iter) {
                if (*stop_flag == 2) break;
                if ((*loc_head - *loc_tail) > 0) break;
                if (glob_head && (*glob_head - *glob_tail) > 0) break;
                if (*active_run <= 0) break;
                if (iter < eng::tamer::kDefaultScoutPauseCount) {
                    _mm_pause();
                } else {
                    SwitchToThread();
                    break;
                }
            }
        }
    }
    return keep;
}

// Replacement for CTask::Wait (0x255AFB0)
// Responsive TSC-bounded spin-before-yield!
// Vanilla spins blindly for 512 PAUSEs per round without re-checking state; 's 16-PAUSE (0.5us)
// spin dropped into SwitchToThread() (`NtDelayExecution`, 10.98s Main!) too early on short stragglers.
// During active HourlyTick, spin responsively (checking *state_ptr every 4 PAUSEs) up to ~64us so
// Main Thread catches worker completions in <40ns with 0 kernel syscalls & 0 P-core #0 preemption!
void __fastcall DetourTaskWait(const void* task) {
    if (!task) return;

    const auto* impl = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task) + g_off_task_impl);
    if (!impl) return;

    const volatile uint8_t* state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_off_task_state);
    uint8_t s = *state_ptr;
    if (static_cast<uint8_t>(s - 2u) <= 1u) {
        return;
    }

    if (g_task_wait_spin_tsc > 0 && g_in_hourly_tick.load(std::memory_order_relaxed) != 0u) {
        const uint64_t deadline = __rdtsc() + g_task_wait_spin_tsc;
        for (;;) {
            _mm_pause();
            _mm_pause();
            _mm_pause();
            _mm_pause();
            s = *state_ptr;
            if (static_cast<uint8_t>(s - 2u) <= 1u) {
                return;
            }
            if (__rdtsc() >= deadline) break;
        }
    } else {
        for (int i = 0; i < 16; ++i) {
            _mm_pause();
            s = *state_ptr;
            if (static_cast<uint8_t>(s - 2u) <= 1u) {
                return;
            }
        }
    }

    while (static_cast<uint8_t>(*state_ptr - 2u) > 1u) {
        SwitchToThread();
    }
}

// Delegate W^X Spin-Before-Yield Micro-Stub emission to engine_core::tamer!
bool InstallHourlyWaitSpinStub(uintptr_t host_base,
                               uint32_t rva_yield_call,
                               uint32_t rva_switch_thunk,
                               uint32_t off_impl,
                               uint32_t off_state) noexcept {
    if (!rva_yield_call || !rva_switch_thunk || off_impl > 0x7Fu || off_state > 0x7Fu) return false;
    eng::tamer::SpinPauseYieldStubSpec spec{};
    spec.name            = "HOI4_HourlyWaitSpinStub";
    spec.site_addr       = host_base + rva_yield_call;
    spec.patch_len       = 5u;
    spec.pause_count     = eng::tamer::kDefaultHourlyStubPauseCount;
    spec.poll_task_state = true;
    spec.base_reg_idx    = 3u; // RBX holds CTask* at WaitForParallelHourlyTick yield site
    spec.off_impl        = static_cast<int32_t>(off_impl);
    spec.off_state       = off_state;
    spec.done_state_min  = 2u;
    spec.done_state_span = 1u;
    return eng::tamer::InstallSpinPauseYieldStub(spec);
}

int32_t ComputeNormalWorkerCap() {
    const auto& topo = eng::os::GetTopologyInfo();
    const int32_t base_perf = eng::os::ComputeSafeNormalWorkerCap(topo);
    g_perf_normal_slots = static_cast<uint32_t>(std::max<int32_t>(base_perf, 2));

    if (g_cfg.normal_worker_cap < 0) return -1;
    if (g_cfg.normal_worker_cap > 0) return std::clamp(g_cfg.normal_worker_cap, 2, 64);
    if (topo.is_steam_deck) return base_perf;

    const auto rec = eng::os::RecommendOptimalWorkers(topo, 64u, 32u);
    return static_cast<int32_t>(std::max<uint32_t>(rec.normal_workers, 2u));
}

int32_t ComputeLowWorkerCap() {
    if (g_cfg.low_worker_cap < 0) return -1;
    if (g_cfg.low_worker_cap > 0) return std::clamp(g_cfg.low_worker_cap, 2, 32);

    const auto& topo = eng::os::GetTopologyInfo();
    const auto rec = eng::os::RecommendOptimalWorkers(topo, 64u, 32u);
    return static_cast<int32_t>(std::max<uint32_t>(rec.low_workers, 2u));
}

void* __fastcall DetourTaskMgrInit(void* mgr, void* name_str, int32_t num_normal, int32_t num_low) {
    const int32_t orig_norm = num_normal;
    const int32_t orig_low  = num_low;

    const int32_t norm_cap = ComputeNormalWorkerCap();
    const int32_t low_cap  = ComputeLowWorkerCap();

    if (norm_cap > 0 && num_normal > norm_cap) {
        num_normal = norm_cap;
    }
    if (low_cap > 0 && num_low > low_cap) {
        num_low = low_cap;
    }

    g_init_norm_orig.store(orig_norm, std::memory_order_relaxed);
    g_init_norm_clamped.store(num_normal, std::memory_order_relaxed);
    g_init_low_orig.store(orig_low, std::memory_order_relaxed);
    g_init_low_clamped.store(num_low, std::memory_order_relaxed);

    if (g_log_ch != eng::log::kInvalidChannel) {
        char buf[256];
        _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                    "[HOI4-TP] CTaskManager::Init clamped workers: normal %d -> %d, low %d -> %d",
                    orig_norm, num_normal, orig_low, num_low);
        eng::log::AppendLine(g_log_ch, buf);
    }
    return g_orig_task_init(mgr, name_str, num_normal, num_low);
}

thread_local bool t_is_ecore_worker = false;

uint64_t __fastcall DetourWorkerEntry(void* worker_ctx) {
    t_is_ecore_worker = false;
    if (worker_ctx && g_cfg.pin_hybrid_cores && eng::os::IsAsymmetricTopology()) {
        const int32_t prio = *reinterpret_cast<const int32_t*>(
            reinterpret_cast<const uint8_t*>(worker_ctx) + g_off_worker_prio);
        if (prio >= 1) {
            const uint32_t seq = g_normal_worker_seq.fetch_add(1, std::memory_order_relaxed);
            if (seq < g_perf_normal_slots) {
                eng::os::SteerSimThreadToPerfCores(true);
                g_pinned_perf.fetch_add(1, std::memory_order_relaxed);
            } else {
                t_is_ecore_worker = true;
                eng::os::SteerBackgroundThreadToEfficiencyCores();
                g_pinned_eff.fetch_add(1, std::memory_order_relaxed);
            }
        } else {
            t_is_ecore_worker = true;
            eng::os::SteerBackgroundThreadToEfficiencyCores();
            g_pinned_eff.fetch_add(1, std::memory_order_relaxed);
        }
    }
    return g_orig_worker_entry(worker_ctx);
}

} // namespace

bool IsCurrentThreadECoreWorker() noexcept {
    return t_is_ecore_worker;
}

bool InitThreadPoolAccel(uintptr_t host_base, const ThreadPoolConfig& cfg, uint32_t log_channel) {
    g_cfg = cfg;
    g_log_ch = log_channel;
    const auto& s = hoi4_sigs::g_sigs;

    bool any = false;
    g_tsc_per_us = CalibrateTscPerUs();
    g_perf_normal_slots = static_cast<uint32_t>(
        std::max<int32_t>(eng::os::ComputeSafeNormalWorkerCap(eng::os::GetTopologyInfo()), 2));

    // 1. CTask::Wait backoff hook + responsive barrier spin
    if (cfg.task_wait_backoff && s.rva_task_wait && s.near_task_wait >= 5 &&
        s.off_task_impl != 0 && s.off_task_state != 0) {
        g_off_task_impl  = s.off_task_impl;
        g_off_task_state = s.off_task_state;
        g_task_wait_spin_tsc = g_tsc_per_us * static_cast<uint64_t>(eng::tamer::kDefaultTaskWaitSpinUs);
        const uintptr_t addr = host_base + s.rva_task_wait;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_CTask_Wait",
                                          addr,
                                          s.near_task_wait, abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourTaskWait),
                                          &orig)) {
            g_orig_task_wait = reinterpret_cast<FnTaskWait>(orig);
            g_wait_hooked = true;
            any = true;
        }
        // Spin-before-yield micro-stub on WaitForParallelHourlyTick (0x01EE8CF)
        if (InstallHourlyWaitSpinStub(host_base, s.rva_hourly_wait_yield, s.rva_switch_to_thread_thunk,
                                      s.off_task_impl, s.off_task_state)) {
            g_hourly_wait_stub = true;
            any = true;
        }
    }

    // 2. CTaskManager::Init worker count cap hook
    if ((cfg.normal_worker_cap >= 0 || cfg.low_worker_cap >= 0) &&
        s.rva_task_init && s.near_task_init >= 5) {
        const uintptr_t addr = host_base + s.rva_task_init;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_CTaskMgr_Init",
                                          addr,
                                          s.near_task_init, abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourTaskMgrInit),
                                          &orig)) {
            g_orig_task_init = reinterpret_cast<FnTaskMgrInit>(orig);
            g_init_hooked = true;
            any = true;
        }
    }

    // 3. CTaskManager::WorkerEntry P-Core / E-Core steering hook
    if (cfg.pin_hybrid_cores && s.rva_worker_entry && s.near_worker_entry >= 5 &&
        s.off_worker_priority != 0) {
        g_off_worker_prio = s.off_worker_priority;
        const uintptr_t addr = host_base + s.rva_worker_entry;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_CTaskMgr_WorkerEntry",
                                          addr,
                                          s.near_worker_entry, abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourWorkerEntry),
                                          &orig)) {
            g_orig_worker_entry = reinterpret_cast<FnWorkerEntry>(orig);
            g_worker_hooked = true;
            any = true;
        }
    }

    // 4. CTaskManager::TryPopOrSleep scout backoff + inter-barrier P-Core spin-hold
    if (cfg.worker_scout_yield && s.rva_worker_try_pop && s.near_worker_try_pop >= 5 &&
        s.off_worker_priority != 0) {
        g_off_worker_prio = s.off_worker_priority;
        if (cfg.worker_spin_hold_us > 0 && !eng::os::ShouldDisableWorkerSpinHold(eng::os::GetTopologyInfo())) {
            g_spin_hold_tsc = g_tsc_per_us * static_cast<uint64_t>(std::min<uint32_t>(cfg.worker_spin_hold_us, 2000u));
        } else {
            g_spin_hold_tsc = 0;
        }
        const uintptr_t addr = host_base + s.rva_worker_try_pop;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_Worker_TryPop",
                                          addr,
                                          s.near_worker_try_pop, abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourWorkerTryPop),
                                          &orig)) {
            g_orig_try_pop = reinterpret_cast<FnWorkerTryPop>(orig);
            g_scout_hooked = true;
            any = true;
        }
    }

    return any;
}

void SetHourlyTickActive(bool active) noexcept {
    g_in_hourly_tick.store(active ? 1u : 0u, std::memory_order_relaxed);
}

ThreadPoolStats GetThreadPoolStats() {
    ThreadPoolStats st{};
    st.wait_calls          = g_wait_calls.load(std::memory_order_relaxed);
    st.wait_fast_hits      = g_wait_fast_hits.load(std::memory_order_relaxed);
    st.wait_spin_hits      = g_wait_spin_hits.load(std::memory_order_relaxed);
    st.wait_yield_loops    = g_wait_yield_loops.load(std::memory_order_relaxed);
    st.workers_pinned_perf = g_pinned_perf.load(std::memory_order_relaxed);
    st.workers_pinned_eff  = g_pinned_eff.load(std::memory_order_relaxed);
    st.init_normal_orig    = g_init_norm_orig.load(std::memory_order_relaxed);
    st.init_normal_clamped = g_init_norm_clamped.load(std::memory_order_relaxed);
    st.init_low_orig       = g_init_low_orig.load(std::memory_order_relaxed);
    st.init_low_clamped    = g_init_low_clamped.load(std::memory_order_relaxed);
    st.task_wait_hooked    = g_wait_hooked;
    st.task_init_hooked    = g_init_hooked;
    st.worker_entry_hooked = g_worker_hooked;
    st.worker_scout_hooked = g_scout_hooked;
    st.hourly_wait_stub    = g_hourly_wait_stub;
    return st;
}

} // namespace hoi4_tp
