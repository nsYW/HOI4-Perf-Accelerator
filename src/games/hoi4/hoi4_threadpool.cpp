#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <immintrin.h>
#include "hoi4_threadpool.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "os_tune.h"
#include "threadpool_tamer.h"
#include "waitpkg_wait.h"
#include "async_log.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

namespace hoi4_tp {

namespace {

ThreadPoolConfig g_cfg{};
uint32_t         g_log_ch = eng::log::kInvalidChannel;

uint32_t g_off_task_impl   = 0x18u;
uint32_t g_off_task_state  = 0x60u;
uint32_t g_off_worker_prio = 0x3Cu;

using FnTaskWait      = void(__fastcall*)(const void* task);
using FnTaskMgrInit   = void*(__fastcall*)(void* mgr, void* name_str, int32_t num_normal, int32_t num_low);
using FnWorkerEntry   = uint64_t(__fastcall*)(void* worker_ctx);
using FnWorkerTryPop  = uint8_t(__fastcall*)(void* worker_ctx, void** out_task);
using FnQueueTryPop   = uint8_t(__fastcall*)(void* queue_ptr, void** out_task);
using FnWorkerWake    = void(__fastcall*)(void* lane_ptr, int32_t wake_all);

FnTaskWait     g_orig_task_wait     = nullptr;
FnTaskMgrInit  g_orig_task_init     = nullptr;
FnWorkerEntry  g_orig_worker_entry  = nullptr;
FnWorkerTryPop g_orig_try_pop       = nullptr;
FnQueueTryPop  g_fn_localq_try_pop  = nullptr;
FnQueueTryPop  g_fn_globalq_try_pop = nullptr;
FnWorkerWake   g_fn_worker_wake     = nullptr;

alignas(64) std::atomic<uint64_t> g_wait_calls{0};
alignas(64) std::atomic<uint64_t> g_wait_fast_hits{0};
alignas(64) std::atomic<uint64_t> g_wait_spin_hits{0};
alignas(64) std::atomic<uint64_t> g_wait_yield_loops{0};
alignas(64) std::atomic<uint64_t> g_fast_pop_hits{0};
alignas(64) std::atomic<uint64_t> g_waitpkg_spins{0};
alignas(64) std::atomic<uint32_t> g_in_hourly_tick{0};
alignas(64) std::atomic<uint64_t> g_last_work_tsc{0};

alignas(64) std::atomic<int32_t> g_lane_holding[3 * 16]{};

struct LaneHoldGuard {
    std::atomic<int32_t>& counter;
    explicit LaneHoldGuard(std::atomic<int32_t>& c) noexcept : counter(c) {
        counter.fetch_add(1, std::memory_order_acq_rel);
    }
    ~LaneHoldGuard() noexcept {
        counter.fetch_sub(1, std::memory_order_release);
    }
    LaneHoldGuard(const LaneHoldGuard&) = delete;
    LaneHoldGuard& operator=(const LaneHoldGuard&) = delete;
};

inline bool HasQueuedItems(const volatile int32_t* head, const volatile int32_t* tail) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(*head) - static_cast<uint32_t>(*tail)) > 0;
}

uint64_t g_tsc_per_us                  = 3500ULL;
uint64_t g_spin_hold_perf_tsc          = 0ULL;
uint64_t g_spin_hold_eff_tsc           = 0ULL;
uint64_t g_recent_work_window_tsc      = 0ULL;
uint64_t g_last_work_update_stride_tsc = 0ULL;
bool     g_has_waitpkg                 = false;

thread_local bool     t_is_ecore_worker = false;
thread_local uint64_t t_last_work_tsc   = 0ULL;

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
bool g_fast_pop_enabled   = false;

inline void RecordPoolWorkTimestamp(uint64_t now) noexcept {
    t_last_work_tsc = now;
    const uint64_t prev = g_last_work_tsc.load(std::memory_order_relaxed);
    if (now > prev && (now - prev) >= g_last_work_update_stride_tsc) {
        g_last_work_tsc.store(now, std::memory_order_relaxed);
    }
}

__forceinline void IncWaitCalls() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_wait_calls.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        g_wait_calls.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

__forceinline void IncWaitFastHits() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_wait_fast_hits.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        g_wait_fast_hits.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

__forceinline void IncFastPopHits() noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t n = ++t_cnt;
    if (n == 1u) {
        g_fast_pop_hits.fetch_add(1u, std::memory_order_relaxed);
    } else if (n >= 65u) {
        g_fast_pop_hits.fetch_add(64u, std::memory_order_relaxed);
        t_cnt = 1u;
    }
}

// Checks lane->slots[0..count-1] (stride 0xA0, state byte at +0x98) for any worker in state == 1 (SLEEPING).
// Used before invoking WorkerWake(lane, 0) so we never trigger its fallback wake-all SRWLock storm when
// all workers in the lane are already awake/spinning.
inline bool HasSleepingWorker(const uint8_t* lane) noexcept {
    const int32_t count = *reinterpret_cast<const volatile int32_t*>(lane + 0x18);
    if (count <= 0 || count > 256) return false;
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(lane);
    if (!slots) return false;
    for (int32_t i = 0; i < count; ++i) {
        if (*reinterpret_cast<const volatile uint8_t*>(
                slots + static_cast<size_t>(i) * 0xA0u + 0x98u) == 1u) {
            return true;
        }
    }
    return false;
}

// P-WCH v2.0: Zero-Lock Fast-Pop + Activity-Driven WAITPKG UMWAIT Spin-Hold + Post-Scout Backoff.
// 1) Fast-Pop: When all 3 queue helpers (LocalQ::TryPop, GlobalQ::TryPop, WorkerWake) are resolved,
//    peek local_q and global_q in MESI-Shared state and pop directly without executing `lock inc/xadd [lane+0x80]`.
//    When more work remains on a multi-worker lane, wake a peer if any slot is sleeping (state == 1)
//    OR if no peer is currently holding/scouting (closes the transition-to-sleep lost-wakeup race).
// 2) Activity-Driven Spin-Hold: When queues appear empty while g_in_hourly_tick != 0 or within ~2ms of
//    recent pool activity, hold in bounded C0.2 WAITPKG UMWAIT (or brief PAUSE fallback) before entering
//    vanilla g_orig_try_pop / SleepConditionVariableSRW (0% idle burn, 100% deadlock-free).
// 3) Post-Scout Backoff: When vanilla returns keep=1 & *out_task==nullptr while active_run > 0, wait
//    read-only with C0.1 WAITPKG / PAUSE and re-attempt Fast-Pop before returning to WorkerLoop.
uint8_t __fastcall DetourWorkerTryPop(void* worker_ctx, void** out_task) {
    if (!worker_ctx || !out_task) {
        return g_orig_try_pop(worker_ctx, out_task);
    }

    auto* w = reinterpret_cast<uint8_t*>(worker_ctx);
    auto* mgr = *reinterpret_cast<uint8_t**>(w);
    const int32_t prio = *reinterpret_cast<const int32_t*>(w + g_off_worker_prio);
    if (!mgr || prio < 0 || prio > 2) {
        return g_orig_try_pop(worker_ctx, out_task);
    }

    const uint32_t idx = (prio == 2) ? 0u : ((prio == 0) ? 2u : 1u);
    auto* lane       = mgr + 0x100 + static_cast<size_t>(idx) * 0x2C0u;
    auto* local_q    = w + 0x100;
    auto* global_hdr = *reinterpret_cast<uint8_t**>(lane + 0x298);
    auto* global_q   = global_hdr ? (global_hdr + 0x80) : nullptr;

    const auto* stop_flag  = reinterpret_cast<const volatile uint8_t*>(w + 0x13);
    const auto* active_run = reinterpret_cast<const volatile int32_t*>(lane + 0x40);
    const auto* loc_head   = reinterpret_cast<const volatile int32_t*>(local_q);
    const auto* loc_tail   = reinterpret_cast<const volatile int32_t*>(local_q + 0x40);
    const auto* glob_head  = global_q ? reinterpret_cast<const volatile int32_t*>(global_q) : nullptr;
    const auto* glob_tail  = global_q ? reinterpret_cast<const volatile int32_t*>(global_q + 0x40) : nullptr;

    auto try_fast_pop = [&]() noexcept -> bool {
        if (!g_fast_pop_enabled) return false;
        *out_task = nullptr;
        bool popped = false;
        if (HasQueuedItems(loc_head, loc_tail)) {
            popped = (g_fn_localq_try_pop(local_q, out_task) != 0u);
        }
        if (!popped && global_q && HasQueuedItems(glob_head, glob_tail)) {
            popped = (g_fn_globalq_try_pop(global_q, out_task) != 0u);
        }
        if (!popped) return false;

        IncFastPopHits();
        RecordPoolWorkTimestamp(__rdtsc());

        const bool more_work = HasQueuedItems(loc_head, loc_tail) ||
                               (glob_head && HasQueuedItems(glob_head, glob_tail));
        if (more_work) {
            const int32_t count    = *reinterpret_cast<const volatile int32_t*>(lane + 0x18);
            const int32_t scouting = *reinterpret_cast<const volatile int32_t*>(lane + 0x80);
            const int32_t holding  = g_lane_holding[idx * 16u].load(std::memory_order_acquire);
            if (count > 1 && (HasSleepingWorker(lane) || (holding <= 0 && scouting <= 0))) {
                g_fn_worker_wake(lane, 0);
            }
        }
        return true;
    };

    if (try_fast_pop()) {
        return 1u;
    }

    const uint64_t hold_tsc = (!t_is_ecore_worker && prio >= 1) ? g_spin_hold_perf_tsc : g_spin_hold_eff_tsc;
    if (hold_tsc > 0ULL && *stop_flag != 2u) {
        const uint64_t now = __rdtsc();
        const bool active_tick = (g_in_hourly_tick.load(std::memory_order_relaxed) != 0u);
        const uint64_t last_g  = g_last_work_tsc.load(std::memory_order_relaxed);
        const uint64_t recent_tsc = (t_last_work_tsc > last_g) ? t_last_work_tsc : last_g;
        const bool recently_active = (recent_tsc != 0ULL) && (now >= recent_tsc) &&
                                     ((now - recent_tsc) < g_recent_work_window_tsc);
        if (active_tick || recently_active) {
            if (g_has_waitpkg) {
                g_waitpkg_spins.fetch_add(1u, std::memory_order_relaxed);
            }
            const uint64_t deadline  = now + hold_tsc;
            const uint64_t chunk_tsc = 20ULL * g_tsc_per_us;
            const volatile void* watch = glob_head
                ? static_cast<const volatile void*>(glob_head)
                : static_cast<const volatile void*>(loc_head);
            bool woke = false;
            {
                LaneHoldGuard hold_guard(g_lane_holding[idx * 16u]);
                woke = eng::waitpkg::SpinHoldWithWaitpkg(
                    watch,
                    deadline,
                    chunk_tsc,
                    g_has_waitpkg,
                    0u /* C0.2 low-power */,
                    [&]() noexcept {
                        return HasQueuedItems(loc_head, loc_tail) ||
                               (glob_head && HasQueuedItems(glob_head, glob_tail)) ||
                               *stop_flag == 2u;
                    });
            }
            if (woke && *stop_flag != 2u && try_fast_pop()) {
                return 1u;
            }
        }
    }

    const uint8_t keep = g_orig_try_pop(worker_ctx, out_task);
    if (keep && *out_task != nullptr) {
        RecordPoolWorkTimestamp(__rdtsc());
        return keep;
    }

    if (keep && *out_task == nullptr && *stop_flag != 2u && *active_run > 0) {
        if (g_has_waitpkg) {
            const uint64_t dl = __rdtsc() + 30ULL * g_tsc_per_us;
            const volatile void* watch = glob_head
                ? static_cast<const volatile void*>(glob_head)
                : static_cast<const volatile void*>(loc_head);
            bool woke = false;
            {
                LaneHoldGuard hold_guard(g_lane_holding[idx * 16u]);
                woke = eng::waitpkg::SpinHoldWithWaitpkg(
                    watch,
                    dl,
                    15ULL * g_tsc_per_us,
                    true,
                    1u /* C0.1 fast wake */,
                    [&]() noexcept {
                        return HasQueuedItems(loc_head, loc_tail) ||
                               (glob_head && HasQueuedItems(glob_head, glob_tail)) ||
                               *stop_flag == 2u ||
                               *active_run <= 0;
                    });
            }
            if (woke && *stop_flag != 2u && try_fast_pop()) {
                return 1u;
            }
        } else {
            for (uint32_t iter = 0; iter < eng::tamer::kDefaultScoutPauseCount + 8u; ++iter) {
                if (*stop_flag == 2u) break;
                if (HasQueuedItems(loc_head, loc_tail) || (glob_head && HasQueuedItems(glob_head, glob_tail))) {
                    if (try_fast_pop()) return 1u;
                    break;
                }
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

// Replacement for CTask::Wait — P-WCH v2.0 WAITPKG UMONITOR/UMWAIT + 3-phase adaptive backoff.
// Workers write state in {2, 3} without signaling an OS primitive, so waits are strictly TSC-bounded
// with SwitchToThread fallback (100% deadlock-free).
void __fastcall DetourTaskWait(const void* task) {
    IncWaitCalls();
    if (!task) return;

    const auto* impl = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task) + g_off_task_impl);
    if (!impl) return;

    const volatile uint8_t* state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_off_task_state);
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        IncWaitFastHits();
        return;
    }

    if (g_has_waitpkg) {
        g_waitpkg_spins.fetch_add(1u, std::memory_order_relaxed);
    }
    const bool active = g_in_hourly_tick.load(std::memory_order_relaxed) != 0u;
    eng::waitpkg::WaitByteRangeV2(state_ptr,
                                  2u,
                                  1u,
                                  g_tsc_per_us,
                                  active,
                                  g_has_waitpkg,
                                  &g_wait_fast_hits,
                                  &g_wait_spin_hits,
                                  &g_wait_yield_loops);
}

// Bounded per-call WAITPKG barrier wait for CGameState::DoAIHourlyUpdates yield site (RBX = CTask*).
// Bounded to ~400us (WAITPKG) / ~64us (PAUSE) before yielding so the host loop can still pump UI
// on very long AI ticks while eliminating thousands of SwitchToThread kernel transitions and giving
// clean DLL .pdata unwind frames.
void __fastcall SafeHourlyWaitV2(const void* task) noexcept {
    IncWaitCalls();
    if (!task) {
        g_wait_yield_loops.fetch_add(1u, std::memory_order_relaxed);
        SwitchToThread();
        return;
    }
    const auto* impl = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task) + g_off_task_impl);
    if (!impl) {
        IncWaitFastHits();
        return;
    }
    const volatile uint8_t* state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_off_task_state);
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        IncWaitFastHits();
        return;
    }

    const uint64_t tpu = (g_tsc_per_us >= 500ULL && g_tsc_per_us <= 20000ULL) ? g_tsc_per_us : 3500ULL;
    const uint64_t t0  = __rdtsc();
    if (g_has_waitpkg) {
        g_waitpkg_spins.fetch_add(1u, std::memory_order_relaxed);
        const uint64_t p1_end = t0 + 100ULL * tpu;
        if (eng::waitpkg::SpinHoldWithWaitpkg(
                state_ptr, p1_end, 25ULL * tpu, true, 1u /* C0.1 */,
                [state_ptr]() noexcept { return static_cast<uint8_t>(*state_ptr - 2u) <= 1u; })) {
            g_wait_spin_hits.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        const uint64_t p2_end = t0 + 400ULL * tpu;
        if (eng::waitpkg::SpinHoldWithWaitpkg(
                state_ptr, p2_end, 75ULL * tpu, true, 0u /* C0.2 */,
                [state_ptr]() noexcept { return static_cast<uint8_t>(*state_ptr - 2u) <= 1u; })) {
            g_wait_spin_hits.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
    } else {
        const uint64_t p1_end = t0 + 64ULL * tpu;
        if (eng::waitpkg::SpinHoldWithWaitpkg(
                state_ptr, p1_end, 16ULL * tpu, false, 1u,
                [state_ptr]() noexcept { return static_cast<uint8_t>(*state_ptr - 2u) <= 1u; })) {
            g_wait_spin_hits.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
    }

    g_wait_yield_loops.fetch_add(1u, std::memory_order_relaxed);
    SwitchToThread();
}

// Replaces `call SwitchToThread` at WaitForParallelHourlyTick yield site with `call <near_stub>`
// -> `mov rcx, rbx; mov rax, &SafeHourlyWaitV2; jmp rax` (W^X sealed, preserves exact Win64 CALL
// unwind frame). Falls back to SpinPauseYieldStub if the call site bytes do not match E8 -> thunk.
bool InstallHourlyWaitSpinStub(uintptr_t host_base,
                               uint32_t rva_yield_call,
                               uint32_t rva_switch_thunk,
                               uint32_t off_impl,
                               uint32_t off_state) noexcept {
    if (!rva_yield_call || !rva_switch_thunk || off_impl == 0u || off_state == 0u) return false;

    const uintptr_t site_addr = host_base + rva_yield_call;
    const uintptr_t expected_callee = host_base + rva_switch_thunk;
    uint8_t orig_bytes[5]{};
    if (eng::patch::SafeReadBytes(site_addr, orig_bytes, sizeof(orig_bytes)) && orig_bytes[0] == 0xE8u) {
        int32_t orig_rel = 0;
        std::memcpy(&orig_rel, orig_bytes + 1, 4u);
        const uintptr_t actual_callee = static_cast<uintptr_t>(
            static_cast<int64_t>(site_addr + 5u) + static_cast<int64_t>(orig_rel));
        if (actual_callee == expected_callee) {
            bool is_near = false;
            auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site_addr, 16u, &is_near));
            if (stub && is_near) {
                const uintptr_t stub_addr = reinterpret_cast<uintptr_t>(stub);
                const int64_t new_rel = static_cast<int64_t>(stub_addr) - static_cast<int64_t>(site_addr + 5u);
                if (new_rel >= -0x7FFF0000LL && new_rel <= 0x7FFF0000LL) {
                    const uint64_t helper_addr = reinterpret_cast<uintptr_t>(&SafeHourlyWaitV2);
                    // mov rcx, rbx; mov rax, imm64; jmp rax
                    stub[0] = 0x48u; stub[1] = 0x89u; stub[2] = 0xD9u;
                    stub[3] = 0x48u; stub[4] = 0xB8u;
                    std::memcpy(stub + 5, &helper_addr, 8u);
                    stub[13] = 0xFFu; stub[14] = 0xE0u;
                    stub[15] = 0xCCu;
                    if (eng::patch::SealNearPool()) {
                        uint8_t patch_bytes[5]{};
                        patch_bytes[0] = 0xE8u;
                        const int32_t rel32 = static_cast<int32_t>(new_rel);
                        std::memcpy(patch_bytes + 1, &rel32, 4u);
                        if (eng::patch::InstallCodeBytesPatch("HOI4_HourlyWaitV2Stub",
                                                              site_addr, orig_bytes, patch_bytes, 5u)) {
                            return true;
                        }
                    }
                }
            }
            eng::patch::SealNearPool();
        }
    }

    if (off_impl > 0x7Fu || off_state > 0x7Fu) return false;
    eng::tamer::SpinPauseYieldStubSpec spec{};
    spec.name            = "HOI4_HourlyWaitSpinStub";
    spec.site_addr       = site_addr;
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
    g_tsc_per_us                  = CalibrateTscPerUs();
    g_has_waitpkg                 = eng::waitpkg::HasWaitpkg();
    g_recent_work_window_tsc      = g_tsc_per_us * 2000ULL; // ~2ms activity-driven spin-hold window
    g_last_work_update_stride_tsc = g_tsc_per_us * 100ULL;  // throttle shared atomic store to <=10kHz
    g_perf_normal_slots = static_cast<uint32_t>(
        std::max<int32_t>(eng::os::ComputeSafeNormalWorkerCap(eng::os::GetTopologyInfo()), 2));

    // 1. CTask::Wait P-WCH v2.0 WAITPKG backoff hook + DoAIHourlyUpdates V2 yield stub
    if (cfg.task_wait_backoff && s.rva_task_wait && s.near_task_wait >= 5 &&
        s.off_task_impl != 0 && s.off_task_state != 0) {
        g_off_task_impl  = s.off_task_impl;
        g_off_task_state = s.off_task_state;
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

    // 4. CTaskManager::TryPopOrSleep P-WCH v2.0 Zero-Lock Fast-Pop + WAITPKG Spin-Hold + scout backoff
    if (cfg.worker_scout_yield && s.rva_worker_try_pop && s.near_worker_try_pop >= 5 &&
        s.off_worker_priority != 0) {
        g_off_worker_prio = s.off_worker_priority;
        if (s.rva_localq_try_pop && s.rva_globalq_try_pop && s.rva_worker_wake) {
            g_fn_localq_try_pop  = reinterpret_cast<FnQueueTryPop>(host_base + s.rva_localq_try_pop);
            g_fn_globalq_try_pop = reinterpret_cast<FnQueueTryPop>(host_base + s.rva_globalq_try_pop);
            g_fn_worker_wake     = reinterpret_cast<FnWorkerWake>(host_base + s.rva_worker_wake);
            g_fast_pop_enabled   = true;
        } else {
            g_fn_localq_try_pop  = nullptr;
            g_fn_globalq_try_pop = nullptr;
            g_fn_worker_wake     = nullptr;
            g_fast_pop_enabled   = false;
        }

        const bool disable_spin_hold = eng::os::ShouldDisableWorkerSpinHold(eng::os::GetTopologyInfo());
        if (disable_spin_hold) {
            g_spin_hold_perf_tsc = 0ULL;
            g_spin_hold_eff_tsc  = 0ULL;
        } else if (cfg.worker_spin_hold_us > 0u) {
            const uint32_t perf_us = std::min<uint32_t>(cfg.worker_spin_hold_us, 2000u);
            g_spin_hold_perf_tsc = g_tsc_per_us * static_cast<uint64_t>(perf_us);
            g_spin_hold_eff_tsc  = g_has_waitpkg
                ? (g_tsc_per_us * static_cast<uint64_t>(std::min<uint32_t>(perf_us / 4u, 200u)))
                : 0ULL;
        } else if (g_has_waitpkg) {
            // WAITPKG C0.2 puts idle workers into low-power wait without downclocking P-cores
            g_spin_hold_perf_tsc = g_tsc_per_us * 350ULL;
            g_spin_hold_eff_tsc  = g_tsc_per_us * 80ULL;
        } else {
            // Non-WAITPKG CPUs: brief P-core active-only hold to catch back-to-back barriers without burn
            g_spin_hold_perf_tsc = g_tsc_per_us * 32ULL;
            g_spin_hold_eff_tsc  = 0ULL;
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
        } else {
            g_fast_pop_enabled = false;
        }
    }

    if (g_log_ch != eng::log::kInvalidChannel) {
        char buf[256];
        _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                    "[HOI4-TP] P-WCH v2.0 ready: waitpkg=%d fast_pop=%d hw_v2=%d tsc_per_us=%llu",
                    g_has_waitpkg ? 1 : 0,
                    g_fast_pop_enabled ? 1 : 0,
                    g_hourly_wait_stub ? 1 : 0,
                    static_cast<unsigned long long>(g_tsc_per_us));
        eng::log::AppendLine(g_log_ch, buf);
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
    st.fast_pop_hits       = g_fast_pop_hits.load(std::memory_order_relaxed);
    st.waitpkg_spins       = g_waitpkg_spins.load(std::memory_order_relaxed);
    st.fast_pop_enabled    = g_fast_pop_enabled;
    st.waitpkg_active      = g_has_waitpkg;
    return st;
}

} // namespace hoi4_tp
