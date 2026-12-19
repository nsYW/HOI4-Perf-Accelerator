#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <immintrin.h>
#include "hoi4_threadpool.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "os_tune.h"
#include "fpu_guard.h"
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

template <typename T>
struct alignas(64) PaddedAtomic {
    std::atomic<T> val;
    constexpr explicit PaddedAtomic(T init = T{}) noexcept : val(init) {}
    T load(std::memory_order mo = std::memory_order_seq_cst) const noexcept { return val.load(mo); }
    void store(T x, std::memory_order mo = std::memory_order_seq_cst) noexcept { val.store(x, mo); }
    T fetch_add(T x, std::memory_order mo = std::memory_order_seq_cst) noexcept { return val.fetch_add(x, mo); }
};
static_assert(sizeof(PaddedAtomic<uint64_t>) == 64u, "PaddedAtomic<uint64_t> must be 64B");
static_assert(sizeof(PaddedAtomic<uint32_t>) == 64u, "PaddedAtomic<uint32_t> must be 64B");

alignas(64) uint32_t              g_off_task_impl               = 0u;
uint32_t                          g_off_task_state              = 0u;
uint32_t                          g_off_worker_prio             = 0u;
std::atomic<uint32_t>             g_perf_normal_slots{7u};
uint64_t                          g_tsc_per_us                  = 3500ULL;
uint64_t                          g_spin_hold_perf_tsc          = 0ULL;
uint64_t                          g_spin_hold_eff_tsc           = 0ULL;
uint64_t                          g_recent_work_window_tsc      = 0ULL;
uint64_t                          g_last_work_update_stride_tsc = 0ULL;
bool                              g_has_waitpkg                 = false;

alignas(64) std::atomic<const uint8_t*> g_lane_slots_ptr[3]{ nullptr, nullptr, nullptr };
alignas(64) std::atomic<uint64_t>       g_lane_pcore_mask[3]{ 0ULL, 0ULL, 0ULL };

inline uint64_t LookupLanePcoreMask(const uint8_t* slots) noexcept {
    if (!slots) return 0ULL;
    for (uint32_t i = 0u; i < 3u; ++i) {
        if (g_lane_slots_ptr[i].load(std::memory_order_acquire) == slots) {
            return g_lane_pcore_mask[i].load(std::memory_order_relaxed);
        }
    }
    return 0ULL;
}

using FnTaskWait      = void(__fastcall*)(const void* task);
using FnTaskMgrInit   = void*(__fastcall*)(void* mgr, void* name_str, int32_t num_normal, int32_t num_low);
using FnWorkerEntry   = uint64_t(__fastcall*)(void* worker_ctx);
using FnWorkerTryPop  = uint8_t(__fastcall*)(void* worker_ctx, void** out_task);
using FnQueueTryPop    = uint8_t(__fastcall*)(void* queue_ptr, void** out_task);
using FnWorkerWake     = void(__fastcall*)(void* lane_ptr, int32_t wake_all);
using FnWorkerWakeN    = void(__fastcall*)(void* lane_ptr, int32_t count);
using FnWorkerWakeSlot = void(__fastcall*)(void* slot_ptr);

FnTaskWait       g_orig_task_wait      = nullptr;
FnTaskMgrInit    g_orig_task_init      = nullptr;
FnWorkerEntry    g_orig_worker_entry   = nullptr;
FnWorkerTryPop   g_orig_try_pop        = nullptr;
FnQueueTryPop    g_fn_localq_try_pop   = nullptr;
FnQueueTryPop    g_fn_globalq_try_pop  = nullptr;
FnWorkerWake     g_fn_worker_wake      = nullptr;
FnWorkerWake     g_orig_worker_wake    = nullptr;
FnWorkerWakeN    g_orig_worker_wake_n  = nullptr;
FnWorkerWakeSlot g_fn_worker_wake_slot = nullptr;

PaddedAtomic<uint64_t> g_wait_calls{0};
PaddedAtomic<uint64_t> g_wait_fast_hits{0};
PaddedAtomic<uint64_t> g_wait_spin_hits{0};
PaddedAtomic<uint64_t> g_wait_yield_loops{0};
PaddedAtomic<uint64_t> g_fast_pop_hits{0};
PaddedAtomic<uint64_t> g_waitpkg_spins{0};
PaddedAtomic<uint64_t> g_worker_wake_n_fixed{0};
PaddedAtomic<uint64_t> g_worker_wake0_fixed{0};
PaddedAtomic<uint64_t> g_worker_cascade_wakes{0};
PaddedAtomic<uint32_t> g_in_hourly_tick{0};
PaddedAtomic<uint64_t> g_last_work_tsc{0};

alignas(64) std::atomic<int32_t> g_lane_holding[3 * 16]{};

struct LaneHoldGuard {
    std::atomic<int32_t>* counter;
    explicit LaneHoldGuard(std::atomic<int32_t>* c) noexcept : counter(c) {
        if (counter) {
            counter->fetch_add(1, std::memory_order_acq_rel);
        }
    }
    ~LaneHoldGuard() noexcept {
        if (counter) {
            counter->fetch_sub(1, std::memory_order_release);
        }
    }
    LaneHoldGuard(const LaneHoldGuard&) = delete;
    LaneHoldGuard& operator=(const LaneHoldGuard&) = delete;
};

inline bool HasQueuedItems(const volatile int32_t* head, const volatile int32_t* tail) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(*head) - static_cast<uint32_t>(*tail)) > 0;
}

inline int32_t QueuedItemCount(const volatile int32_t* head, const volatile int32_t* tail) noexcept {
    const int32_t diff = static_cast<int32_t>(static_cast<uint32_t>(*head) - static_cast<uint32_t>(*tail));
    if (diff <= 0) return 0;
    return (diff > 1024) ? 1024 : diff;
}

thread_local bool     t_is_ecore_worker = false;
thread_local uint64_t t_last_work_tsc   = 0ULL;

std::atomic<uint32_t> g_pinned_perf{0};
std::atomic<uint32_t> g_pinned_eff{0};
std::atomic<uint32_t> g_normal_worker_seq{0};
std::atomic<int32_t>  g_init_norm_orig{0};
std::atomic<int32_t>  g_init_norm_clamped{0};
std::atomic<int32_t>  g_init_low_orig{0};
std::atomic<int32_t>  g_init_low_clamped{0};

bool g_wait_hooked        = false;
bool g_init_hooked        = false;
bool g_worker_hooked      = false;
bool g_scout_hooked       = false;
bool g_wake_n_hooked      = false;
bool g_wake_hooked        = false;
bool g_hourly_wait_stub   = false;
bool g_fast_pop_enabled   = false;

inline void RecordPoolWorkTimestamp(uint64_t now) noexcept {
    t_last_work_tsc = now;
    const uint64_t prev = g_last_work_tsc.load(std::memory_order_relaxed);
    if (now > prev && (now - prev) >= g_last_work_update_stride_tsc) {
        g_last_work_tsc.store(now, std::memory_order_relaxed);
    }
}

template <PaddedAtomic<uint64_t>* Counter>
__forceinline void IncTlsBatched(uint32_t delta = 1u) noexcept {
    thread_local uint32_t t_cnt = 0u;
    const uint32_t prev = t_cnt;
    const uint32_t next = prev + delta;
    if (prev == 0u) {
        Counter->fetch_add(delta, std::memory_order_relaxed);
        t_cnt = 1u;
    } else if (next >= 65u) {
        Counter->fetch_add(next - 1u, std::memory_order_relaxed);
        t_cnt = 1u;
    } else {
        t_cnt = next;
    }
}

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

int32_t WakeWorkerMode0Bounded(uint8_t* slots,
                               int32_t num_slots,
                               FnWorkerWakeSlot wake_fn,
                               uint64_t pcore_mask = 0ULL) noexcept {
    if (!slots || num_slots <= 0 || !wake_fn) return 0;
    bool has_notified = false;
    int32_t first_sleep_other = -1;
    int32_t first_active_p = -1;
    int32_t first_active_other = -1;

    for (int32_t i = 0; i < num_slots; ++i) {
        uint8_t* slot = slots + static_cast<size_t>(i) * 0xA0u;
        const uint8_t st = *reinterpret_cast<const volatile uint8_t*>(slot + 0x98u);
        const bool is_p = (pcore_mask != 0ULL) && (i < 64) && ((pcore_mask & (1ULL << i)) != 0ULL);
        if (st == 1u) {
            if (pcore_mask == 0ULL || is_p) {
                wake_fn(slot);
                return 1;
            }
            if (first_sleep_other < 0) first_sleep_other = i;
        } else if (st == 2u) {
            has_notified = true;
        } else if (st == 0u) {
            if (is_p && first_active_p < 0) first_active_p = i;
            else if (first_active_other < 0) first_active_other = i;
        }
    }

    if (first_sleep_other >= 0) {
        wake_fn(slots + static_cast<size_t>(first_sleep_other) * 0xA0u);
        return 1;
    }

    const int32_t first_active = (first_active_p >= 0) ? first_active_p : first_active_other;
    if (!has_notified && first_active >= 0) {
        wake_fn(slots + static_cast<size_t>(first_active) * 0xA0u);
        return 1;
    }
    return 0;
}

int32_t CascadeWakeDemandBounded(uint8_t* slots,
                                 int32_t num_slots,
                                 int32_t rem,
                                 FnWorkerWakeSlot wake_fn,
                                 uint64_t pcore_mask = 0ULL) noexcept {
    if (!slots || num_slots <= 0 || rem <= 0 || !wake_fn) return 0;
    int32_t notified = 0;
    uint8_t* sleep_p[2]{ nullptr, nullptr };
    int32_t sleep_p_cnt = 0;
    uint8_t* sleep_other[2]{ nullptr, nullptr };
    int32_t sleep_other_cnt = 0;
    uint8_t* active_p = nullptr;
    uint8_t* active_other = nullptr;

    for (int32_t i = 0; i < num_slots; ++i) {
        uint8_t* const slot = slots + static_cast<size_t>(i) * 0xA0u;
        const uint8_t st = *reinterpret_cast<const volatile uint8_t*>(slot + 0x98u);
        const bool is_p = (pcore_mask != 0ULL) && (i < 64) && ((pcore_mask & (1ULL << i)) != 0ULL);
        if (st == 2u) {
            ++notified;
            if (notified >= rem) {
                return 0;
            }
        } else if (st == 1u) {
            if (is_p) {
                if (sleep_p_cnt < 2) sleep_p[sleep_p_cnt++] = slot;
            } else {
                if (sleep_other_cnt < 2) sleep_other[sleep_other_cnt++] = slot;
            }
        } else if (st == 0u) {
            if (is_p) {
                if (!active_p) active_p = slot;
            } else {
                if (!active_other) active_other = slot;
            }
        }
    }

    const int32_t need = rem - notified;
    if (need <= 0) return 0;

    uint8_t* sleep_ptrs[2]{ nullptr, nullptr };
    int32_t sleep_cnt = 0;
    for (int32_t k = 0; k < sleep_p_cnt && sleep_cnt < 2; ++k) {
        sleep_ptrs[sleep_cnt++] = sleep_p[k];
    }
    for (int32_t k = 0; k < sleep_other_cnt && sleep_cnt < 2; ++k) {
        sleep_ptrs[sleep_cnt++] = sleep_other[k];
    }

    if (sleep_cnt > 0) {
        const int32_t to_wake = (need < sleep_cnt) ? need : sleep_cnt;
        for (int32_t k = 0; k < to_wake; ++k) {
            wake_fn(sleep_ptrs[k]);
        }
        return to_wake;
    }

    // TOCTOU defense matching WakeWorkerMode0Bounded / WakeWorkerSlotsBounded Pass 2:
    // if no slots are notified or sleeping yet, wake 1 active slot transitioning to sleep.
    uint8_t* const active_fallback = active_p ? active_p : active_other;
    if (notified == 0 && active_fallback != nullptr) {
        wake_fn(active_fallback);
        return 1;
    }
    return 0;
}

void __fastcall DetourWorkerWake(void* lane_ptr, int32_t mode) {
    if (!lane_ptr) return;
    if (mode != 0 || !g_fn_worker_wake_slot) {
        if (g_orig_worker_wake) g_orig_worker_wake(lane_ptr, mode);
        return;
    }
    const auto* lane = reinterpret_cast<const uint8_t*>(lane_ptr);
    const int32_t num_slots = *reinterpret_cast<const volatile int32_t*>(lane + 0x18);
    if (num_slots <= 0) return;
    uint8_t* slots = *reinterpret_cast<uint8_t* const volatile*>(lane);
    if (!slots) return;

    IncTlsBatched<&g_worker_wake0_fixed>();
    (void)WakeWorkerMode0Bounded(slots, num_slots, g_fn_worker_wake_slot, LookupLanePcoreMask(slots));
}

int32_t WakeWorkerSlotsBounded(uint8_t* slots,
                               int32_t num_slots,
                               int32_t count,
                               FnWorkerWakeSlot wake_fn,
                               uint64_t pcore_mask = 0ULL) noexcept {
    if (!slots || num_slots <= 0 || count <= 0 || !wake_fn) return 0;
    const int32_t target = (count >= num_slots) ? num_slots : count;
    int32_t woken = 0;

    if (pcore_mask != 0ULL) {
        for (int32_t i = 0; i < num_slots && i < 64 && woken < target; ++i) {
            if ((pcore_mask & (1ULL << i)) == 0ULL) continue;
            uint8_t* slot = slots + static_cast<size_t>(i) * 0xA0u;
            if (*reinterpret_cast<const volatile uint8_t*>(slot + 0x98u) == 1u) {
                wake_fn(slot);
                ++woken;
            }
        }
    }

    for (int32_t i = 0; i < num_slots && woken < target; ++i) {
        if (pcore_mask != 0ULL && i < 64 && (pcore_mask & (1ULL << i)) != 0ULL) continue;
        uint8_t* slot = slots + static_cast<size_t>(i) * 0xA0u;
        if (*reinterpret_cast<const volatile uint8_t*>(slot + 0x98u) == 1u) {
            wake_fn(slot);
            ++woken;
        }
    }

    if (woken < target && pcore_mask != 0ULL) {
        for (int32_t i = 0; i < num_slots && i < 64 && woken < target; ++i) {
            if ((pcore_mask & (1ULL << i)) == 0ULL) continue;
            uint8_t* slot = slots + static_cast<size_t>(i) * 0xA0u;
            if (*reinterpret_cast<const volatile uint8_t*>(slot + 0x98u) != 2u) {
                wake_fn(slot);
                ++woken;
            }
        }
    }

    if (woken < target) {
        for (int32_t i = 0; i < num_slots && woken < target; ++i) {
            uint8_t* slot = slots + static_cast<size_t>(i) * 0xA0u;
            if (*reinterpret_cast<const volatile uint8_t*>(slot + 0x98u) != 2u) {
                wake_fn(slot);
                ++woken;
            }
        }
    }
    return woken;
}

inline int32_t ComputeMainWakeCap(int32_t count,
                                  int32_t num_slots,
                                  uint32_t perf_slots,
                                  bool cascade_active) noexcept {
    if (!cascade_active || count <= 0 || num_slots <= 0) return count;
    const int32_t p_cap = static_cast<int32_t>((perf_slots >= 4u) ? perf_slots : 4u);
    return (count > p_cap) ? p_cap : count;
}

void __fastcall DetourWorkerWakeN(void* lane_ptr, int32_t count) {
    if (!lane_ptr || count <= 0) return;
    if (!g_fn_worker_wake_slot) {
        if (g_orig_worker_wake_n) g_orig_worker_wake_n(lane_ptr, count);
        return;
    }
    const auto* lane = reinterpret_cast<const uint8_t*>(lane_ptr);
    const int32_t num_slots = *reinterpret_cast<const volatile int32_t*>(lane + 0x18);
    if (num_slots <= 0) return;
    uint8_t* slots = *reinterpret_cast<uint8_t* const volatile*>(lane);
    if (!slots) return;

    IncTlsBatched<&g_worker_wake_n_fixed>();
    const int32_t wake_count = ComputeMainWakeCap(
        count, num_slots, g_perf_normal_slots.load(std::memory_order_relaxed),
        g_cfg.worker_wake_cascade && g_scout_hooked);
    (void)WakeWorkerSlotsBounded(
        slots, num_slots, wake_count, g_fn_worker_wake_slot, LookupLanePcoreMask(slots));
}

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

    auto cascade_wake_if_more_work = [&]() noexcept {
        const int32_t rem = QueuedItemCount(loc_head, loc_tail) +
                            (glob_head ? QueuedItemCount(glob_head, glob_tail) : 0);
        if (rem <= 0) return;
        const int32_t count = *reinterpret_cast<const volatile int32_t*>(lane + 0x18);
        if (count <= 1) return;

        if (g_cfg.worker_wake_cascade && g_fn_worker_wake_slot) {
            uint8_t* const slots = *reinterpret_cast<uint8_t* const volatile*>(lane);
            const int32_t woke = slots
                ? CascadeWakeDemandBounded(slots, count, rem, g_fn_worker_wake_slot, LookupLanePcoreMask(slots))
                : 0;
            if (woke > 0) {
                IncTlsBatched<&g_worker_cascade_wakes>(static_cast<uint32_t>(woke));
            }
            return;
        }

        const int32_t scouting = *reinterpret_cast<const volatile int32_t*>(lane + 0x80);
        const int32_t holding  = (g_spin_hold_perf_tsc != 0ULL || g_spin_hold_eff_tsc != 0ULL)
            ? g_lane_holding[idx * 16u].load(std::memory_order_acquire)
            : 0;
        if (g_fn_worker_wake && (HasSleepingWorker(lane) || (holding <= 0 && scouting <= 0))) {
            g_fn_worker_wake(lane, 0);
        }
    };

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

        IncTlsBatched<&g_fast_pop_hits>();
        RecordPoolWorkTimestamp(__rdtsc());
        cascade_wake_if_more_work();
        return true;
    };

    if (*stop_flag != 2u && try_fast_pop()) {
        return 1u;
    }

    const bool track_hold = !(g_cfg.worker_wake_cascade && g_fn_worker_wake_slot);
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
                IncTlsBatched<&g_waitpkg_spins>();
            }
            const uint64_t deadline  = now + hold_tsc;
            const uint64_t chunk_tsc = 20ULL * g_tsc_per_us;
            const volatile void* watch = glob_head
                ? static_cast<const volatile void*>(glob_head)
                : static_cast<const volatile void*>(loc_head);
            bool woke = false;
            {
                LaneHoldGuard hold_guard(track_hold ? &g_lane_holding[idx * 16u] : nullptr);
                woke = eng::waitpkg::SpinHoldWithWaitpkg(
                    watch,
                    deadline,
                    chunk_tsc,
                    g_has_waitpkg,
                    0u  ,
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
        if (g_cfg.worker_wake_cascade) {
            cascade_wake_if_more_work();
        }
        return keep;
    }

    if (keep && *out_task == nullptr && *stop_flag != 2u && *active_run > 0) {
        if (g_has_waitpkg && hold_tsc > 0ULL) {
            const uint64_t dl = __rdtsc() + 30ULL * g_tsc_per_us;
            const volatile void* watch = glob_head
                ? static_cast<const volatile void*>(glob_head)
                : static_cast<const volatile void*>(loc_head);
            bool woke = false;
            {
                LaneHoldGuard hold_guard(track_hold ? &g_lane_holding[idx * 16u] : nullptr);
                woke = eng::waitpkg::SpinHoldWithWaitpkg(
                    watch,
                    dl,
                    15ULL * g_tsc_per_us,
                    true,
                    1u  ,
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
            if (!woke && *stop_flag != 2u) {
                SwitchToThread();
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

__declspec(noinline)
void WaitTaskStateSlow(const volatile uint8_t* state_ptr, bool active) noexcept {
    if (!state_ptr) return;
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        IncTlsBatched<&g_wait_fast_hits>();
        return;
    }

    const bool use_waitpkg = g_has_waitpkg;
    if (use_waitpkg) {
        IncTlsBatched<&g_waitpkg_spins>();
    }
    const uint64_t tpu      = (g_tsc_per_us >= 500ULL && g_tsc_per_us <= 20000ULL) ? g_tsc_per_us : 3500ULL;
    const uint64_t t0       = __rdtsc();
    const uint64_t p1_end   = t0 + (active ? (120ULL * tpu) : (32ULL * tpu));
    const uint64_t p2_end   = t0 + (active ? (400ULL * tpu) : (96ULL * tpu));
    const uint64_t chunk25  = 25ULL * tpu;
    const uint64_t chunk100 = 100ULL * tpu;

    // Phase 1: short spin / UMWAIT C0.1 without OS yield
    if (eng::waitpkg::SpinHoldWithWaitpkg(
            state_ptr, p1_end, chunk25, use_waitpkg, 1u,
            [state_ptr]() noexcept { return static_cast<uint8_t>(*state_ptr - 2u) <= 1u; })) {
        IncTlsBatched<&g_wait_spin_hits>();
        return;
    }

    // Phase 2: SwitchToThread + brief pause / UMWAIT C0.1 up to p2_end
    uint64_t local_yields = 0ULL;
    while (static_cast<uint8_t>(*state_ptr - 2u) > 1u) {
        ++local_yields;
        SwitchToThread();
        if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
        const uint64_t now = __rdtsc();
        if (static_cast<int64_t>(now - p2_end) >= 0) break;
        if (use_waitpkg) {
            _umonitor(const_cast<uint8_t*>(state_ptr));
            if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
            const uint64_t next_chunk = now + chunk25;
            const uint64_t dl = (static_cast<int64_t>(next_chunk - p2_end) >= 0) ? p2_end : next_chunk;
            (void)_umwait(1u, dl);
        } else {
            for (int i = 0; i < 16; ++i) {
                _mm_pause();
                if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
            }
        }
    }

    // Phase 3: zero-Sleep(1) yield escalation (UMWAIT C0.2 if supported, else SwitchToThread -> Sleep(0)).
    // Never invokes Sleep(1), which causes 1..15.6 ms OS timer stalls on 2C/2T / WAITPKG=0 systems.
    uint32_t rounds = 0u;
    while (static_cast<uint8_t>(*state_ptr - 2u) > 1u) {
        if (use_waitpkg) {
            _umonitor(const_cast<uint8_t*>(state_ptr));
            if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
            (void)_umwait(0u, __rdtsc() + chunk100);
            if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
            if ((++rounds & 3u) == 0u) {
                ++local_yields;
                if ((rounds & 15u) == 0u) {
                    Sleep(0);
                } else {
                    SwitchToThread();
                }
            }
        } else {
            ++rounds;
            ++local_yields;
            if (rounds <= 16u || (rounds & 3u) == 0u) {
                SwitchToThread();
            } else {
                Sleep(0);
            }
            if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) break;
            _mm_pause();
            _mm_pause();
            _mm_pause();
            _mm_pause();
        }
    }

    if (local_yields != 0ULL) {
        g_wait_yield_loops.fetch_add(local_yields, std::memory_order_relaxed);
    }
}

void __fastcall DetourTaskWait(const void* task) {
    IncTlsBatched<&g_wait_calls>();
    if (!task) return;

    const auto* impl = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task) + g_off_task_impl);
    if (!impl) return;

    const volatile uint8_t* state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_off_task_state);
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        IncTlsBatched<&g_wait_fast_hits>();
        return;
    }

    const bool active = g_in_hourly_tick.load(std::memory_order_relaxed) != 0u;
    WaitTaskStateSlow(state_ptr, active);
}

void __fastcall SafeHourlyWaitV2(const void* task) noexcept {
    IncTlsBatched<&g_wait_calls>();
    if (!task) {
        IncTlsBatched<&g_wait_yield_loops>();
        SwitchToThread();
        return;
    }
    const auto* impl = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task) + g_off_task_impl);
    if (!impl) {
        IncTlsBatched<&g_wait_fast_hits>();
        return;
    }
    const volatile uint8_t* state_ptr = reinterpret_cast<const volatile uint8_t*>(impl + g_off_task_state);
    if (static_cast<uint8_t>(*state_ptr - 2u) <= 1u) {
        IncTlsBatched<&g_wait_fast_hits>();
        return;
    }

    const uint64_t tpu = (g_tsc_per_us >= 500ULL && g_tsc_per_us <= 20000ULL) ? g_tsc_per_us : 3500ULL;
    const uint64_t t0  = __rdtsc();
    if (g_has_waitpkg) {
        IncTlsBatched<&g_waitpkg_spins>();
        const uint64_t p1_end = t0 + 100ULL * tpu;
        if (eng::waitpkg::SpinHoldWithWaitpkg(
                state_ptr, p1_end, 25ULL * tpu, true, 1u  ,
                [state_ptr]() noexcept { return static_cast<uint8_t>(*state_ptr - 2u) <= 1u; })) {
            IncTlsBatched<&g_wait_spin_hits>();
            return;
        }
        const uint64_t p2_end = t0 + 400ULL * tpu;
        if (eng::waitpkg::SpinHoldWithWaitpkg(
                state_ptr, p2_end, 75ULL * tpu, true, 0u  ,
                [state_ptr]() noexcept { return static_cast<uint8_t>(*state_ptr - 2u) <= 1u; })) {
            IncTlsBatched<&g_wait_spin_hits>();
            return;
        }
    } else {
        const uint64_t p1_end = t0 + 64ULL * tpu;
        if (eng::waitpkg::SpinHoldWithWaitpkg(
                state_ptr, p1_end, 16ULL * tpu, false, 1u,
                [state_ptr]() noexcept { return static_cast<uint8_t>(*state_ptr - 2u) <= 1u; })) {
            IncTlsBatched<&g_wait_spin_hits>();
            return;
        }
    }

    IncTlsBatched<&g_wait_yield_loops>();
    SwitchToThread();
}

bool VerifyHourlyWaitTaskRegIsRbxBytes(const uint8_t* back_buf,
                                       size_t back_len,
                                       uint32_t off_impl,
                                       uint32_t off_state) noexcept {
    if (!back_buf || back_len < 12u || off_impl == 0u || off_state == 0u) return false;

    size_t chk_pos = back_len;
    for (size_t k = back_len - 6u; ; --k) {
        if (back_buf[k] == 0x2Cu && back_buf[k + 1u] == 0x02u &&
            back_buf[k + 2u] == 0x3Cu && back_buf[k + 3u] == 0x01u &&
            back_buf[k + 4u] == 0x0Fu && back_buf[k + 5u] == 0x86u) {
            chk_pos = k;
            break;
        }
        if (k == 0u) break;
    }
    if (chk_pos == back_len || chk_pos < 4u) return false;

    const size_t min_k = (chk_pos > 0x80u) ? (chk_pos - 0x80u) : 0u;
    for (size_t k = chk_pos - 4u; ; --k) {
        const sig_x64::InsnInfo ins1 = sig_x64::DecodeInsn(back_buf + k, chk_pos - k);
        if (ins1.len > 0u && !ins1.has_rip_rel && ins1.modrm_off > ins1.opcode_off &&
            ins1.base_reg != 0xFFu && ins1.opcode_off >= 1u &&
            back_buf[k + ins1.opcode_off] == 0x8Bu) {
            const uint8_t prev_b = back_buf[k + ins1.opcode_off - 1u];
            if ((prev_b & 0xF8u) == 0x48u) { // REX.W set (not 0x0F escape)
                const uint8_t modrm1 = back_buf[k + ins1.modrm_off];
                const int32_t disp1  = (ins1.disp_size > 0u) ? ins1.disp32 : 0;
                if (((modrm1 >> 6) & 3u) != 3u && disp1 == static_cast<int32_t>(off_impl)) {
                    const uint8_t impl_reg = static_cast<uint8_t>(
                        ((modrm1 >> 3) & 7u) | ((prev_b & 0x04u) ? 8u : 0u));
                    const uint8_t task_reg = ins1.base_reg;

                    size_t pos = k + ins1.len;
                    bool seen_state_load = false;
                    while (pos < chk_pos) {
                        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(back_buf + pos, chk_pos - pos);
                        if (ins.len == 0u || pos + ins.len > chk_pos) {
                            pos = chk_pos + 1u;
                            break;
                        }
                        const uint8_t op = back_buf[pos + ins.opcode_off];
                        const bool is_mov_r8 = (op == 0x8Au) &&
                            (ins.opcode_off == 0u || back_buf[pos + ins.opcode_off - 1u] != 0x0Fu);
                        const bool is_movzx_r8 = (op == 0xB6u) &&
                            (ins.opcode_off >= 1u && back_buf[pos + ins.opcode_off - 1u] == 0x0Fu);
                        if ((is_mov_r8 || is_movzx_r8) && !ins.has_rip_rel &&
                            ins.modrm_off > ins.opcode_off && ins.base_reg == impl_reg) {
                            const int32_t disp = (ins.disp_size > 0u) ? ins.disp32 : 0;
                            if (disp == static_cast<int32_t>(off_state)) {
                                seen_state_load = true;
                            }
                        }
                        pos += ins.len;
                    }
                    if (pos == chk_pos && seen_state_load) {
                        return (task_reg == 3u); // Must be rbx
                    }
                }
            }
        }
        if (k == min_k) break;
    }
    return false;
}

bool VerifyHourlyWaitTaskRegIsRbx(uintptr_t site_addr,
                                  uint32_t off_impl,
                                  uint32_t off_state) noexcept {
    constexpr size_t kBackSpan = 0x140u;
    if (site_addr < kBackSpan) return false;
    uint8_t back_buf[kBackSpan]{};
    if (!eng::patch::SafeReadBytes(site_addr - kBackSpan, back_buf, kBackSpan)) {
        return false;
    }
    return VerifyHourlyWaitTaskRegIsRbxBytes(back_buf, kBackSpan, off_impl, off_state);
}

bool InstallHourlyWaitSpinStub(uintptr_t host_base,
                               uint32_t rva_yield_call,
                               uint32_t rva_switch_thunk,
                               uint32_t off_impl,
                               uint32_t off_state) noexcept {
    if (!rva_yield_call || !rva_switch_thunk || off_impl == 0u || off_state == 0u) return false;

    const uintptr_t site_addr = host_base + rva_yield_call;
    if (!VerifyHourlyWaitTaskRegIsRbx(site_addr, off_impl, off_state)) {
        return false;
    }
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
    spec.base_reg_idx    = 3u;
    spec.off_impl        = static_cast<int32_t>(off_impl);
    spec.off_state       = off_state;
    spec.done_state_min  = 2u;
    spec.done_state_span = 1u;
    return eng::tamer::InstallSpinPauseYieldStub(spec);
}

int32_t ComputeNormalWorkerCapReadOnly(const eng::os::CpuTopologyInfo& topo, int32_t& out_base_perf) noexcept {
    out_base_perf = eng::os::ComputeSafeNormalWorkerCap(topo);
    if (g_cfg.normal_worker_cap < 0) return -1;
    if (g_cfg.normal_worker_cap > 0) return std::clamp(g_cfg.normal_worker_cap, 2, 64);
    if (topo.is_steam_deck) return out_base_perf;

    const auto rec = eng::os::RecommendOptimalWorkers(topo, 64u, 32u);
    return static_cast<int32_t>(std::max<uint32_t>(rec.normal_workers, 2u));
}

int32_t ComputeNormalWorkerCap() {
    const auto& topo = eng::os::GetTopologyInfo();
    int32_t base_perf = 2;
    const int32_t cap = ComputeNormalWorkerCapReadOnly(topo, base_perf);
    g_perf_normal_slots.store(static_cast<uint32_t>(std::max<int32_t>(base_perf, 2)), std::memory_order_relaxed);
    return cap;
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

    g_normal_worker_seq.store(0u, std::memory_order_relaxed);
    for (uint32_t i = 0u; i < 3u; ++i) {
        g_lane_slots_ptr[i].store(nullptr, std::memory_order_release);
        g_lane_pcore_mask[i].store(0ULL, std::memory_order_relaxed);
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

int32_t DiscoverWorkerSlotIndex(const uint8_t* worker_ctx,
                                uint32_t lane_idx,
                                const uint8_t*& out_slots) noexcept {
    out_slots = nullptr;
    if (!worker_ctx || lane_idx >= 3u) return -1;
    const uint8_t* const mgr = *reinterpret_cast<const uint8_t* const*>(worker_ctx);
    if (!mgr) return -1;
    const uint8_t* const lane = mgr + 0x100u + static_cast<size_t>(lane_idx) * 0x2C0u;
    const int32_t num_slots = *reinterpret_cast<const volatile int32_t*>(lane + 0x18u);
    if (num_slots <= 0 || num_slots > 64) return -1;
    const uint8_t* const slots = *reinterpret_cast<const uint8_t* const volatile*>(lane);
    if (!slots) return -1;

    const uintptr_t base = reinterpret_cast<uintptr_t>(slots);
    const uintptr_t end  = base + static_cast<uintptr_t>(num_slots) * 0xA0u;
    int32_t found = -1;
    for (size_t off = 8u; off + 8u <= 0x100u; off += 8u) {
        uintptr_t cand = 0u;
        std::memcpy(&cand, worker_ctx + off, sizeof(cand));
        if (cand >= base && cand < end && ((cand - base) % 0xA0u) == 0u) {
            const int32_t idx = static_cast<int32_t>((cand - base) / 0xA0u);
            if (found >= 0 && found != idx) {
                return -1; // Ambiguous pointer match; fail closed.
            }
            found = idx;
        }
    }
    if (found >= 0) {
        out_slots = slots;
    }
    return found;
}

uint64_t __fastcall DetourWorkerEntry(void* worker_ctx) {
    eng::fpu::EnsureDeterministicMxcsr();
    t_is_ecore_worker = false;
    const auto& topo = eng::os::GetTopologyInfo();
    if (worker_ctx && g_cfg.pin_hybrid_cores && !topo.is_wine_proton && eng::os::IsAsymmetricTopology()) {
        const auto* w = reinterpret_cast<const uint8_t*>(worker_ctx);
        const int32_t prio = *reinterpret_cast<const int32_t*>(w + g_off_worker_prio);
        const uint32_t lane_idx = (prio == 2) ? 0u : ((prio == 0) ? 2u : 1u);
        const uint8_t* lane_slots = nullptr;
        const int32_t slot_idx = (prio >= 0 && prio <= 2)
            ? DiscoverWorkerSlotIndex(w, lane_idx, lane_slots)
            : -1;

        const uint32_t perf_slots = g_perf_normal_slots.load(std::memory_order_relaxed);
        bool is_perf_worker = false;
        if (prio >= 1) {
            const uint32_t seq = (slot_idx >= 0)
                ? static_cast<uint32_t>(slot_idx)
                : g_normal_worker_seq.fetch_add(1, std::memory_order_relaxed);
            if (seq < perf_slots) {
                eng::os::SteerSimThreadToPerfCores(true);
                g_pinned_perf.fetch_add(1, std::memory_order_relaxed);
                is_perf_worker = true;
            } else if (eng::os::SteerThreadHandleToEfficiencyCores(nullptr)) {
                t_is_ecore_worker = true;
                g_pinned_eff.fetch_add(1, std::memory_order_relaxed);
            }
        } else if (eng::os::SteerThreadHandleToEfficiencyCores(nullptr)) {
            t_is_ecore_worker = true;
            g_pinned_eff.fetch_add(1, std::memory_order_relaxed);
        }

        if (slot_idx >= 0 && slot_idx < 64 && lane_slots != nullptr && lane_idx < 3u) {
            const uint8_t* prev_slots = g_lane_slots_ptr[lane_idx].load(std::memory_order_acquire);
            if (prev_slots != lane_slots) {
                if (g_lane_slots_ptr[lane_idx].compare_exchange_strong(
                        prev_slots, lane_slots, std::memory_order_acq_rel)) {
                    g_lane_pcore_mask[lane_idx].store(0ULL, std::memory_order_relaxed);
                }
            }
            if (g_lane_slots_ptr[lane_idx].load(std::memory_order_acquire) == lane_slots) {
                const uint64_t bit = 1ULL << static_cast<uint32_t>(slot_idx);
                if (is_perf_worker) {
                    g_lane_pcore_mask[lane_idx].fetch_or(bit, std::memory_order_relaxed);
                } else {
                    g_lane_pcore_mask[lane_idx].fetch_and(~bit, std::memory_order_relaxed);
                }
            }
        }
    }
    return g_orig_worker_entry(worker_ctx);
}

}

bool IsCurrentThreadECoreWorker() noexcept {
    return t_is_ecore_worker;
}

void GetWorkerPoolSplit(uint32_t& out_p_slots, uint32_t& out_e_slots) noexcept {
    const auto& topo = eng::os::GetTopologyInfo();
    const int32_t clamped = g_init_norm_clamped.load(std::memory_order_relaxed);
    uint32_t total_norm = 2u;
    if (clamped > 0) {
        total_norm = static_cast<uint32_t>(clamped);
    } else if (g_cfg.normal_worker_cap < 0) {
        const uint32_t logical = (topo.logical_cpus > 1u) ? (topo.logical_cpus - 1u) : 2u;
        total_norm = std::clamp<uint32_t>(logical, 2u, 64u);
    } else {
        int32_t base_perf = 2;
        const int32_t cap = ComputeNormalWorkerCapReadOnly(topo, base_perf);
        total_norm = static_cast<uint32_t>(std::max<int32_t>(cap, 2));
    }
    const bool hybrid_split = g_cfg.pin_hybrid_cores && !topo.is_wine_proton &&
                              eng::os::IsAsymmetricTopology() && (topo.bg_cpu_set_count > 0u);
    if (hybrid_split) {
        const uint32_t perf_slots = g_perf_normal_slots.load(std::memory_order_relaxed);
        const uint32_t p_workers = std::min<uint32_t>(total_norm, std::max<uint32_t>(perf_slots, 1u));
        const uint32_t e_workers = (total_norm > p_workers) ? (total_norm - p_workers) : 0u;
        out_p_slots = std::clamp<uint32_t>(p_workers + 1u, 1u, 32u);
        out_e_slots = std::min<uint32_t>(e_workers, 32u - out_p_slots);
    } else {
        out_p_slots = std::clamp<uint32_t>(total_norm + 1u, 1u, 32u);
        out_e_slots = 0u;
    }
}

bool InitThreadPoolAccel(uintptr_t host_base, const ThreadPoolConfig& cfg, uint32_t log_channel) {
    g_cfg = cfg;
    g_log_ch = log_channel;
    const auto& s = hoi4_sigs::g_sigs;

    bool any = false;
    const auto& topo              = eng::os::GetTopologyInfo();
    g_tsc_per_us                  = (topo.tsc_khz >= 500000ULL && topo.tsc_khz <= 20000000ULL)
                                        ? std::clamp<uint64_t>(topo.tsc_khz / 1000ULL, 1000ULL, 10000ULL)
                                        : 3500ULL;
    g_has_waitpkg                 = !topo.is_wine_proton && eng::waitpkg::HasWaitpkg();
    g_recent_work_window_tsc      = g_tsc_per_us * 2000ULL;
    g_last_work_update_stride_tsc = g_tsc_per_us * 100ULL;
    g_perf_normal_slots.store(
        static_cast<uint32_t>(std::max<int32_t>(eng::os::ComputeSafeNormalWorkerCap(topo), 2)),
        std::memory_order_relaxed);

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

    if (s.rva_worker_wake_slot) {
        g_fn_worker_wake_slot = reinterpret_cast<FnWorkerWakeSlot>(host_base + s.rva_worker_wake_slot);
    }

    if (cfg.worker_wake_storm_fix && s.rva_worker_wake && s.near_worker_wake >= 5 &&
        g_fn_worker_wake_slot) {
        const uintptr_t addr = host_base + s.rva_worker_wake;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_Worker_Wake",
                                          addr,
                                          s.near_worker_wake, abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourWorkerWake),
                                          &orig)) {
            g_orig_worker_wake = reinterpret_cast<FnWorkerWake>(orig);
            g_wake_hooked = true;
            any = true;
        }
    }

    if (cfg.worker_scout_yield && s.rva_worker_try_pop && s.near_worker_try_pop >= 5 &&
        s.off_worker_priority != 0) {
        g_off_worker_prio = s.off_worker_priority;
        if (s.rva_localq_try_pop && s.rva_globalq_try_pop && s.rva_worker_wake) {
            g_fn_localq_try_pop  = reinterpret_cast<FnQueueTryPop>(host_base + s.rva_localq_try_pop);
            g_fn_globalq_try_pop = reinterpret_cast<FnQueueTryPop>(host_base + s.rva_globalq_try_pop);
            g_fn_worker_wake     = g_wake_hooked
                ? &DetourWorkerWake
                : reinterpret_cast<FnWorkerWake>(host_base + s.rva_worker_wake);
            g_fast_pop_enabled   = true;
        } else {
            g_fn_localq_try_pop  = nullptr;
            g_fn_globalq_try_pop = nullptr;
            g_fn_worker_wake     = nullptr;
            g_fast_pop_enabled   = false;
        }

        const bool disable_spin_hold =
            (cfg.worker_spin_hold_us == 0u) ||
            eng::os::ShouldDisableWorkerSpinHold(eng::os::GetTopologyInfo());
        if (disable_spin_hold) {
            g_spin_hold_perf_tsc = 0ULL;
            g_spin_hold_eff_tsc  = 0ULL;
        } else {
            const uint32_t perf_us = std::min<uint32_t>(cfg.worker_spin_hold_us, 2000u);
            g_spin_hold_perf_tsc = g_tsc_per_us * static_cast<uint64_t>(perf_us);
            g_spin_hold_eff_tsc  = g_has_waitpkg
                ? (g_tsc_per_us * static_cast<uint64_t>(std::min<uint32_t>(perf_us / 4u, 200u)))
                : 0ULL;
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

    if (cfg.worker_wake_n_fix && s.rva_worker_wake_n && s.near_worker_wake_n >= 5 &&
        g_fn_worker_wake_slot) {
        const uintptr_t addr = host_base + s.rva_worker_wake_n;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto("HOI4_Worker_WakeN",
                                          addr,
                                          s.near_worker_wake_n, abs_len ? abs_len : 14,
                                          reinterpret_cast<void*>(&DetourWorkerWakeN),
                                          &orig)) {
            g_orig_worker_wake_n = reinterpret_cast<FnWorkerWakeN>(orig);
            g_wake_n_hooked = true;
            any = true;
        }
    }

    if (g_log_ch != eng::log::kInvalidChannel) {
        const uint32_t active_spin_us = (g_spin_hold_perf_tsc > 0ULL && g_tsc_per_us > 0ULL)
            ? static_cast<uint32_t>(g_spin_hold_perf_tsc / g_tsc_per_us)
            : 0u;
        char buf[256];
        _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                    "[HOI4-TP] P-WCH v2.0 ready: waitpkg=%d fast_pop=%d hw_v2=%d wake_n=%d wake0=%d cascade=%d spin_hold_us=%u tsc_per_us=%llu",
                    g_has_waitpkg ? 1 : 0,
                    g_fast_pop_enabled ? 1 : 0,
                    g_hourly_wait_stub ? 1 : 0,
                    g_wake_n_hooked ? 1 : 0,
                    g_wake_hooked ? 1 : 0,
                    (g_cfg.worker_wake_cascade && g_scout_hooked && g_wake_n_hooked) ? 1 : 0,
                    active_spin_us,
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
    st.worker_wake_n_hooked = g_wake_n_hooked;
    st.worker_wake_hooked   = g_wake_hooked;
    st.hourly_wait_stub    = g_hourly_wait_stub;
    st.fast_pop_hits       = g_fast_pop_hits.load(std::memory_order_relaxed);
    st.waitpkg_spins       = g_waitpkg_spins.load(std::memory_order_relaxed);
    st.worker_wake_n_fixed = g_worker_wake_n_fixed.load(std::memory_order_relaxed);
    st.worker_wake0_fixed  = g_worker_wake0_fixed.load(std::memory_order_relaxed);
    st.worker_cascade_wakes = g_worker_cascade_wakes.load(std::memory_order_relaxed);
    st.fast_pop_enabled    = g_fast_pop_enabled;
    st.waitpkg_active      = g_has_waitpkg;
    return st;
}

int32_t WakeWorkerSlotsBoundedForTest(uint8_t* slots,
                                      int32_t num_slots,
                                      int32_t count,
                                      void(__fastcall* wake_fn)(void*)) noexcept {
    return WakeWorkerSlotsBounded(slots, num_slots, count, wake_fn);
}

void WaitTaskStateSlowForTest(const volatile uint8_t* state_ptr, bool active) noexcept {
    WaitTaskStateSlow(state_ptr, active);
}

bool RunThreadPoolUnitTests() {
    constexpr int32_t kW = 6;
    alignas(16) uint8_t slots_mem[kW * 0xA0u]{};
    static int32_t s_wake_order[16]{};
    static int32_t s_wake_cnt = 0;
    static uint8_t* s_slots_base = nullptr;

    auto reset_slots = [&](const uint8_t init_states[kW]) {
        std::memset(slots_mem, 0, sizeof(slots_mem));
        for (int32_t i = 0; i < kW; ++i) {
            slots_mem[static_cast<size_t>(i) * 0xA0u + 0x98u] = init_states[i];
        }
        s_wake_cnt = 0;
        s_slots_base = slots_mem;
    };

    FnWorkerWakeSlot mock_wake = +[](void* slot_ptr) noexcept {
        auto* p = reinterpret_cast<uint8_t*>(slot_ptr);
        const int32_t idx = static_cast<int32_t>((p - s_slots_base) / 0xA0);
        if (s_wake_cnt < 16) s_wake_order[s_wake_cnt++] = idx;
        p[0x98u] = 2u;
    };

    {
        const uint8_t init[kW] = { 0u, 1u, 2u, 2u, 1u, 0u };
        reset_slots(init);
        const int32_t w = WakeWorkerSlotsBounded(slots_mem, kW, 3, mock_wake);
        if (w != 3 || s_wake_cnt != 3 || s_wake_order[0] != 1 || s_wake_order[1] != 4 || s_wake_order[2] != 0) {
            printf("[FAIL] WorkerWakeN case1 w=%d cnt=%d ord=[%d,%d,%d]\n",
                   w, s_wake_cnt, s_wake_order[0], s_wake_order[1], s_wake_order[2]);
            return false;
        }
    }

    {
        const uint8_t init[kW] = { 2u, 2u, 2u, 2u, 2u, 2u };
        reset_slots(init);
        const int32_t w = WakeWorkerSlotsBounded(slots_mem, kW, 5, mock_wake);
        if (w != 0 || s_wake_cnt != 0) {
            printf("[FAIL] WorkerWakeN case2 (all notified) w=%d cnt=%d\n", w, s_wake_cnt);
            return false;
        }
    }

    {
        const uint8_t init[kW] = { 0u, 2u, 1u, 0u, 2u, 1u };
        reset_slots(init);
        const int32_t w = WakeWorkerSlotsBounded(slots_mem, kW, 99, mock_wake);
        if (w != 4 || s_wake_cnt != 4 ||
            s_wake_order[0] != 2 || s_wake_order[1] != 5 ||
            s_wake_order[2] != 0 || s_wake_order[3] != 3) {
            printf("[FAIL] WorkerWakeN case3 w=%d cnt=%d\n", w, s_wake_cnt);
            return false;
        }
    }

    {
        const uint8_t init[kW] = { 0u, 0u, 1u, 1u, 1u, 0u };
        reset_slots(init);
        const int32_t w = WakeWorkerMode0Bounded(slots_mem, kW, mock_wake);
        if (w != 1 || s_wake_cnt != 1 || s_wake_order[0] != 2) {
            printf("[FAIL] WorkerWake mode=0 case4 w=%d cnt=%d ord0=%d\n", w, s_wake_cnt, s_wake_order[0]);
            return false;
        }
    }

    {
        const uint8_t init[kW] = { 0u, 0u, 2u, 0u, 0u, 0u };
        reset_slots(init);
        const int32_t w = WakeWorkerMode0Bounded(slots_mem, kW, mock_wake);
        if (w != 0 || s_wake_cnt != 0) {
            printf("[FAIL] WorkerWake mode=0 case5 (notified present) w=%d cnt=%d\n", w, s_wake_cnt);
            return false;
        }
    }

    {
        const uint8_t init[kW] = { 0u, 0u, 0u, 0u, 0u, 0u };
        reset_slots(init);
        const int32_t w = WakeWorkerMode0Bounded(slots_mem, kW, mock_wake);
        if (w != 1 || s_wake_cnt != 1 || s_wake_order[0] != 0) {
            printf("[FAIL] WorkerWake mode=0 case6 (all active) w=%d cnt=%d ord0=%d\n", w, s_wake_cnt, s_wake_order[0]);
            return false;
        }
    }

    {
        const uint8_t init[kW] = { 1u, 1u, 1u, 1u, 1u, 1u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 0, mock_wake);
        if (w != 0 || s_wake_cnt != 0) {
            printf("[FAIL] CascadeWake case7a (rem=0) w=%d cnt=%d\n", w, s_wake_cnt);
            return false;
        }
    }
    {
        const uint8_t init[kW] = { 0u, 1u, 1u, 1u, 1u, 1u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 1, mock_wake);
        if (w != 1 || s_wake_cnt != 1 || s_wake_order[0] != 1) {
            printf("[FAIL] CascadeWake case7b (rem=1,notified=0) w=%d cnt=%d ord0=%d\n", w, s_wake_cnt, s_wake_order[0]);
            return false;
        }
    }
    {
        const uint8_t init[kW] = { 0u, 1u, 2u, 1u, 1u, 1u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 1, mock_wake);
        if (w != 0 || s_wake_cnt != 0) {
            printf("[FAIL] CascadeWake case7c (rem=1,notified=1) w=%d cnt=%d\n", w, s_wake_cnt);
            return false;
        }
    }
    {
        const uint8_t init[kW] = { 0u, 1u, 2u, 1u, 2u, 1u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 5, mock_wake);
        if (w != 2 || s_wake_cnt != 2 || s_wake_order[0] != 1 || s_wake_order[1] != 3) {
            printf("[FAIL] CascadeWake case7d (rem=5,notified=2) w=%d cnt=%d ord=[%d,%d]\n", w, s_wake_cnt, s_wake_order[0], s_wake_order[1]);
            return false;
        }
    }
    {
        const uint8_t init[kW] = { 2u, 1u, 2u, 2u, 2u, 1u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 3, mock_wake);
        if (w != 0 || s_wake_cnt != 0) {
            printf("[FAIL] CascadeWake case7e (rem=3,notified=4) w=%d cnt=%d\n", w, s_wake_cnt);
            return false;
        }
    }
    {
        const uint8_t init[kW] = { 2u, 1u, 2u, 1u, 1u, 0u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 3, mock_wake);
        if (w != 1 || s_wake_cnt != 1 || s_wake_order[0] != 1) {
            printf("[FAIL] CascadeWake case7f (rem=3,notified=2) w=%d cnt=%d ord0=%d\n", w, s_wake_cnt, s_wake_order[0]);
            return false;
        }
    }

    {
        // E-BUG-05: CascadeWakeDemandBounded TOCTOU fallback when all slots are st==0 (transitioning to sleep)
        const uint8_t init[kW] = { 0u, 0u, 0u, 0u, 0u, 0u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 2, mock_wake);
        if (w != 1 || s_wake_cnt != 1 || s_wake_order[0] != 0) {
            printf("[FAIL] CascadeWake case7g (all active TOCTOU) w=%d cnt=%d ord0=%d\n", w, s_wake_cnt, s_wake_order[0]);
            return false;
        }
    }
    {
        const uint8_t init[kW] = { 0u, 0u, 2u, 0u, 0u, 0u };
        reset_slots(init);
        const int32_t w = CascadeWakeDemandBounded(slots_mem, kW, 2, mock_wake);
        if (w != 0 || s_wake_cnt != 0) {
            printf("[FAIL] CascadeWake case7h (active+notified) w=%d cnt=%d\n", w, s_wake_cnt);
            return false;
        }
    }
    {
        // E-OPT-03: P-core slot prioritization in wake scans
        const uint8_t init[kW] = { 1u, 1u, 1u, 1u, 1u, 1u };
        const uint64_t pmask = (1ULL << 2) | (1ULL << 5);
        reset_slots(init);
        const int32_t w = WakeWorkerSlotsBounded(slots_mem, kW, 3, mock_wake, pmask);
        if (w != 3 || s_wake_cnt != 3 || s_wake_order[0] != 2 || s_wake_order[1] != 5 || s_wake_order[2] != 0) {
            printf("[FAIL] WorkerWakeN case9 (P-core mask) w=%d cnt=%d ord=[%d,%d,%d]\n",
                   w, s_wake_cnt, s_wake_order[0], s_wake_order[1], s_wake_order[2]);
            return false;
        }
        reset_slots(init);
        const int32_t w0 = WakeWorkerMode0Bounded(slots_mem, kW, mock_wake, pmask);
        if (w0 != 1 || s_wake_cnt != 1 || s_wake_order[0] != 2) {
            printf("[FAIL] WorkerWake mode=0 case9b (P-core mask) w=%d ord0=%d\n", w0, s_wake_order[0]);
            return false;
        }
        reset_slots(init);
        const int32_t wc = CascadeWakeDemandBounded(slots_mem, kW, 2, mock_wake, pmask);
        if (wc != 2 || s_wake_cnt != 2 || s_wake_order[0] != 2 || s_wake_order[1] != 5) {
            printf("[FAIL] CascadeWake case9c (P-core mask) w=%d ord=[%d,%d]\n", wc, s_wake_order[0], s_wake_order[1]);
            return false;
        }
    }
    {
        // E-BUG-06: VerifyHourlyWaitTaskRegIsRbx accepts rbx and rejects non-rbx (rsi)
        const uint8_t ok_rbx[] = {
            0x48u, 0x8Bu, 0x43u, 0x08u,       // mov rax, [rbx+0x08]
            0x48u, 0x85u, 0xC0u,              // test rax, rax
            0x74u, 0x0Cu,                     // je +12
            0x8Au, 0x40u, 0x10u,              // mov al, [rax+0x10]
            0x2Cu, 0x02u, 0x3Cu, 0x01u, 0x0Fu, 0x86u, 0x20u, 0x00u, 0x00u, 0x00u
        };
        const uint8_t bad_rsi[] = {
            0x48u, 0x8Bu, 0x46u, 0x08u,       // mov rax, [rsi+0x08]
            0x8Au, 0x40u, 0x10u,              // mov al, [rax+0x10]
            0x2Cu, 0x02u, 0x3Cu, 0x01u, 0x0Fu, 0x86u, 0x20u, 0x00u, 0x00u, 0x00u
        };
        if (!VerifyHourlyWaitTaskRegIsRbxBytes(ok_rbx, sizeof(ok_rbx), 0x08u, 0x10u) ||
            VerifyHourlyWaitTaskRegIsRbxBytes(bad_rsi, sizeof(bad_rsi), 0x08u, 0x10u)) {
            printf("[FAIL] VerifyHourlyWaitTaskRegIsRbxBytes mismatch\n");
            return false;
        }
    }

    {
        if (ComputeMainWakeCap(16, 16, 7u, true)  != 7 ||
            ComputeMainWakeCap(5,  16, 7u, true)  != 5 ||
            ComputeMainWakeCap(16, 16, 2u, true)  != 4 ||
            ComputeMainWakeCap(16, 16, 8u, true)  != 8 ||
            ComputeMainWakeCap(16, 16, 7u, false) != 16) {
            printf("[FAIL] ComputeMainWakeCap case8 mismatch\n");
            return false;
        }
    }

    printf("[PASS] ThreadPool unit tests (WorkerWakeN + WorkerWake mode=0 & P-Core Immediate/E-Core Cascade)\n");
    return true;
}

}
