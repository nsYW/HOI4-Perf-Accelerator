#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>

#include "hoi4_lpt_sched.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "os_tune.h"
#include "x64_len_dec.h"
#include "dual_end_lpt.h"

#include <atomic>
#include <cstdio>
#include <memory>
#include <thread>
#include <vector>

namespace hoi4_sim {
namespace {

struct ParallelRange {
    void*   task_mgr;
    int32_t priority;
    int32_t start;
    int32_t end;
    int32_t num_threads;
    int32_t step;
    int32_t job_type;
};

using FnParFor          = void(__fastcall*)(ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg);
using FnWorkerLambda    = void(__fastcall*)(void* task_obj);
using FnParForFallback  = void(__fastcall*)(const void* capture, const int32_t range_pair[2]);
using FnCtryHourlyBody  = void(__fastcall*)(void* ctry, int32_t flag);
using FnCtryDailyBody   = void(__fastcall*)(void* ctry);
using FnSupCtryBody     = void(__fastcall*)(void* sup_obj);
using FnAiV2            = void(__fastcall*)(void* ai_obj);

using LptDispatcher = ckit::sched::DualEndLptDispatcher<4096u, 9u, 8192u>;

LptSchedContext g_lpt_ctx{};
uint32_t        g_lpt_hooks_installed = 0u;
uint32_t        g_lpt_sites_active    = 0u;
uint32_t        g_lpt_p_cores         = 4u;
uint32_t        g_lpt_e_cores         = 0u;
bool            g_lpt_shadow_steal    = false;

LptDispatcher   g_disp_ai_update{};
LptDispatcher   g_disp_ctry_hourly{};
LptDispatcher   g_disp_ctry_daily{};
LptDispatcher   g_disp_sup_ctry{};
LptDispatcher   g_disp_sup_nonlocal{};
LptDispatcher   g_disp_ctry_daily2{};
LptDispatcher   g_disp_active_ctry{};
LptDispatcher   g_disp_trade_p2{};
LptDispatcher   g_disp_sup_score{};
LptDispatcher   g_disp_sup_rail{};
LptDispatcher   g_disp_ai_update_v3{};
LptDispatcher   g_disp_sup_consumer{};
LptDispatcher   g_disp_sup_prov{};
LptDispatcher   g_disp_sup_hub{};
LptDispatcher   g_disp_sup_ctry2{};

FnParFor        g_orig_parfor_ai_update   = nullptr;
FnWorkerLambda  g_orig_lambda_ai_update   = nullptr;

FnParFor        g_orig_parfor_ctry_hourly = nullptr;
FnWorkerLambda  g_orig_lambda_ctry_hourly = nullptr;
FnCtryHourlyBody g_fn_ctry_hourly_body    = nullptr;

FnParFor        g_orig_parfor_ctry_daily  = nullptr;
FnWorkerLambda  g_orig_lambda_ctry_daily  = nullptr;
FnCtryDailyBody g_fn_ctry_daily_body      = nullptr;

FnParFor        g_orig_parfor_sup_ctry    = nullptr;
FnWorkerLambda  g_orig_lambda_sup_ctry    = nullptr;
FnSupCtryBody   g_fn_sup_ctry_body        = nullptr;

FnParFor         g_orig_parfor_sup_nonlocal = nullptr;
FnWorkerLambda   g_orig_lambda_sup_nonlocal = nullptr;
FnParForFallback g_fb_sup_nonlocal          = nullptr;

FnParFor         g_orig_parfor_ctry_daily2  = nullptr;
FnWorkerLambda   g_orig_lambda_ctry_daily2  = nullptr;
FnParForFallback g_fb_ctry_daily2           = nullptr;

FnParFor         g_orig_parfor_active_ctry  = nullptr;
FnWorkerLambda   g_orig_lambda_active_ctry  = nullptr;
FnParForFallback g_fb_active_ctry           = nullptr;

FnParFor         g_orig_parfor_trade_p2     = nullptr;
FnWorkerLambda   g_orig_lambda_trade_p2     = nullptr;
FnParForFallback g_fb_trade_p2              = nullptr;

FnParFor         g_orig_parfor_sup_score    = nullptr;
FnWorkerLambda   g_orig_lambda_sup_score    = nullptr;
FnParForFallback g_fb_sup_score             = nullptr;

FnParFor         g_orig_parfor_sup_rail     = nullptr;
FnWorkerLambda   g_orig_lambda_sup_rail     = nullptr;
FnParForFallback g_fb_sup_rail              = nullptr;

FnParFor         g_orig_parfor_ai_update_v3 = nullptr;
FnWorkerLambda   g_orig_lambda_ai_update_v3 = nullptr;

FnParFor         g_orig_parfor_sup_consumer = nullptr;
FnWorkerLambda   g_orig_lambda_sup_consumer = nullptr;
FnParForFallback g_fb_sup_consumer          = nullptr;

FnParFor         g_orig_parfor_sup_prov     = nullptr;
FnWorkerLambda   g_orig_lambda_sup_prov     = nullptr;
FnParForFallback g_fb_sup_prov              = nullptr;

FnParFor         g_orig_parfor_sup_hub      = nullptr;
FnWorkerLambda   g_orig_lambda_sup_hub      = nullptr;
FnParForFallback g_fb_sup_hub               = nullptr;

FnParFor         g_orig_parfor_sup_ctry2    = nullptr;
FnWorkerLambda   g_orig_lambda_sup_ctry2    = nullptr;
FnParForFallback g_fb_sup_ctry2             = nullptr;

__forceinline bool IsECoreWorker() noexcept {
    return g_lpt_ctx.is_ecore_fn ? g_lpt_ctx.is_ecore_fn() : false;
}

template <typename Fn>
void ApplyToAllDispatchers(Fn&& fn) noexcept {
    fn(g_disp_ai_update);
    fn(g_disp_ctry_hourly);
    fn(g_disp_ctry_daily);
    fn(g_disp_sup_ctry);
    fn(g_disp_sup_nonlocal);
    fn(g_disp_ctry_daily2);
    fn(g_disp_active_ctry);
    fn(g_disp_trade_p2);
    fn(g_disp_sup_score);
    fn(g_disp_sup_rail);
    fn(g_disp_ai_update_v3);
    fn(g_disp_sup_consumer);
    fn(g_disp_sup_prov);
    fn(g_disp_sup_hub);
    fn(g_disp_sup_ctry2);
}

void ConfigureDispatchersFromTopology() noexcept {
    const auto& topo = eng::os::GetTopologyInfo();
    uint32_t p_cores = 4u;
    uint32_t e_cores = 0u;
    if (topo.is_hybrid_p_e || topo.is_asymmetric_l3 || topo.bg_cpu_set_count > 0u) {
        p_cores = (topo.perf_cpu_set_count > 0u)
            ? topo.perf_cpu_set_count
            : ((topo.perf_phys_cores > 0u) ? topo.perf_phys_cores : 1u);
        e_cores = (topo.bg_cpu_set_count > 0u) ? topo.bg_cpu_set_count : topo.bg_phys_cores;
    } else if (topo.logical_cpus > 0u) {
        p_cores = topo.logical_cpus;
        e_cores = 0u;
    }
    g_lpt_p_cores = p_cores;
    g_lpt_e_cores = e_cores;
    ApplyToAllDispatchers([&](LptDispatcher& d) noexcept {
        d.SetHeteroConfig(p_cores, e_cores);
    });
}

__forceinline uint32_t GetLptWorkerSlot(bool is_ecore) noexcept {
    static std::atomic<uint32_t> s_next_p{0u};
    static std::atomic<uint32_t> s_next_e{0u};
    thread_local uint32_t tl_slot  = 0xFFFFFFFFu;
    thread_local bool     tl_was_e = false;
    if (tl_slot == 0xFFFFFFFFu || tl_was_e != is_ecore) {
        tl_was_e = is_ecore;
        const uint32_t p = (g_lpt_p_cores > 0u) ? g_lpt_p_cores : 1u;
        if (!is_ecore || g_lpt_e_cores == 0u) {
            tl_slot = s_next_p.fetch_add(1u, std::memory_order_relaxed) % p;
        } else {
            tl_slot = p + (s_next_e.fetch_add(1u, std::memory_order_relaxed) % g_lpt_e_cores);
        }
    }
    return tl_slot;
}

__forceinline int32_t PopWorkerSlot(LptDispatcher& disp, bool from_tail) noexcept {
    if (disp.GetDispatchMode() == ckit::sched::DispatchMode::StaticShadowSteal) {
        return disp.PopForWorker(GetLptWorkerSlot(from_tail), from_tail);
    }
    return from_tail ? disp.PopTail(true) : disp.PopHead();
}

__forceinline uint32_t WorkerSpeedQ8(bool from_tail) noexcept {
    return from_tail
        ? ckit::sched::EwmaCostTable<8192u>::kDefaultECoreQ8
        : ckit::sched::EwmaCostTable<8192u>::kDefaultSpeedQ8;
}

__forceinline bool RangeEligibleForLpt(const ParallelRange* range, const void* capture, uint32_t& out_n) noexcept {
    if (!range || !capture) return false;
    if (range->start != 0) return false;
    if (range->job_type == 3 || range->num_threads <= 1) return false;
    if (range->end < static_cast<int32_t>(LptDispatcher::kMinCount) ||
        range->end > static_cast<int32_t>(LptDispatcher::kMaxCount)) {
        return false;
    }
    out_n = static_cast<uint32_t>(range->end);
    return true;
}

struct DispatchGuard {
    LptDispatcher& disp;
    ~DispatchGuard() noexcept { disp.EndDispatch(); }
};

__forceinline uintptr_t MixPtrToken(const uint8_t* a, const uint8_t* b) noexcept {
    return reinterpret_cast<uintptr_t>(a) ^
           (reinterpret_cast<uintptr_t>(b) * 0x9E3779B97F4A7C15ULL);
}

// Detects whether a resolved worker lambda expects direct `ctx*` in RCX (unwrapped past a 9-byte
// `mov rcx,[rcx+8]; jmp` tail-call thunk) or `task_obj*` in RCX (loads `ctx = [rcx+8]` internally).
bool DetectDirectCtxLambdaAbi(uintptr_t lambda_addr) noexcept {
    if (!lambda_addr) return false;
    uint8_t buf[0x60]{};
    uint32_t len = 0x60u;
    if (!eng::patch::SafeReadBytes(lambda_addr, buf, len)) {
        len = 0x40u;
        if (!eng::patch::SafeReadBytes(lambda_addr, buf, len)) {
            return false;
        }
    }
    for (uint32_t m = 0u; m < len;) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(buf + m, static_cast<size_t>(len - m));
        if (ins.len == 0u || m + ins.len > len) break;
        const uint8_t* const p = buf + m;
        if (ins.len == 4u &&
            (p[0] == 0x48u || p[0] == 0x4Cu) && p[1] == 0x8Bu &&
            (p[2] & 0xC7u) == 0x41u && p[3] == 0x08u) {
            return false; // loads ctx from [rcx+8] => task_obj* ABI
        }
        if (p[0] == 0xF0u &&
            ((ins.len >= 3u && p[1] == 0x0Fu && p[2] == 0xC1u) ||
             (ins.len >= 4u && (p[1] & 0xF0u) == 0x40u && p[2] == 0x0Fu && p[3] == 0xC1u))) {
            return true; // reaches lock xadd directly without [rcx+8] => direct-ctx ABI
        }
        m += ins.len;
    }
    return false;
}

template <bool kDirectCtx>
__forceinline void RunLptFallbackWorker(void* arg,
                                        LptDispatcher& disp,
                                        FnWorkerLambda orig_lm,
                                        FnParForFallback fb,
                                        bool two_ptr_token) {
    const uint8_t* const ctx = kDirectCtx
        ? reinterpret_cast<const uint8_t*>(arg)
        : *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<const uint8_t*>(arg) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = two_ptr_token
        ? MixPtrToken(*reinterpret_cast<const uint8_t* const*>(ctx + 0x28),
                      *reinterpret_cast<const uint8_t* const*>(ctx + 0x30))
        : *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !disp.MatchesWorker(n, tok)) {
        orig_lm(arg);
        return;
    }

    const void* const cap_ptr = ctx + 0x28;
    const bool from_tail      = IsECoreWorker();
    const uint32_t spd_q8     = WorkerSpeedQ8(from_tail);
    for (;;) {
        const int32_t slot = PopWorkerSlot(disp, from_tail);
        if (slot < 0) break;
        const uint32_t idx = disp.OriginalIndex(slot);
        const int32_t range_pair[2] = { static_cast<int32_t>(idx), static_cast<int32_t>(idx + 1u) };
        const uint64_t t0 = __rdtsc();
        fb(cap_ptr, range_pair);
        disp.RecordSlotCycles(slot, __rdtsc() - t0, spd_q8);
    }
}

void __fastcall DetourParForAiUpdate(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            void* const* const data = *reinterpret_cast<void* const* const*>(arr);
            if (data) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                }
                if (g_disp_ai_update.BeginDispatch(n, reinterpret_cast<uintptr_t>(arr), keys)) {
                    DispatchGuard guard{ g_disp_ai_update };
                    g_orig_parfor_ai_update(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_ai_update(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaAiUpdate(void* arg) {
    const uint8_t* const ctx = kDirectCtx
        ? reinterpret_cast<const uint8_t*>(arg)
        : *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<const uint8_t*>(arg) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !g_disp_ai_update.MatchesWorker(n, tok)) {
        g_orig_lambda_ai_update(arg);
        return;
    }

    const uint8_t* const arr = reinterpret_cast<const uint8_t*>(tok);
    void* const* const data  = *reinterpret_cast<void* const* const*>(arr);
    const bool from_tail     = IsECoreWorker();
    const uint32_t spd_q8    = WorkerSpeedQ8(from_tail);
    for (;;) {
        const int32_t slot = PopWorkerSlot(g_disp_ai_update, from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_ai_update.OriginalIndex(slot);
        void* const ai     = data[idx];
        const uint64_t t0  = __rdtsc();
        const void* const* vt = *reinterpret_cast<const void* const* const*>(ai);
        reinterpret_cast<FnAiV2>(vt[2])(ai);
        g_disp_ai_update.RecordSlotCycles(slot, __rdtsc() - t0, spd_q8);
    }
}

void __fastcall DetourParForCtryHourly(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            void* const* const data = *reinterpret_cast<void* const* const*>(arr);
            if (data) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                }
                if (g_disp_ctry_hourly.BeginDispatch(n, reinterpret_cast<uintptr_t>(arr), keys)) {
                    DispatchGuard guard{ g_disp_ctry_hourly };
                    g_orig_parfor_ctry_hourly(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_ctry_hourly(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaCtryHourly(void* arg) {
    const uint8_t* const ctx = kDirectCtx
        ? reinterpret_cast<const uint8_t*>(arg)
        : *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<const uint8_t*>(arg) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !g_disp_ctry_hourly.MatchesWorker(n, tok)) {
        g_orig_lambda_ctry_hourly(arg);
        return;
    }

    const uint8_t* const arr = reinterpret_cast<const uint8_t*>(tok);
    void* const* const data  = *reinterpret_cast<void* const* const*>(arr);
    const int32_t flag       = *reinterpret_cast<const int32_t*>(ctx + 0x30);
    const bool from_tail     = IsECoreWorker();
    const uint32_t spd_q8    = WorkerSpeedQ8(from_tail);
    for (;;) {
        const int32_t slot = PopWorkerSlot(g_disp_ctry_hourly, from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_ctry_hourly.OriginalIndex(slot);
        void* const ctry   = data[idx];
        const uint64_t t0  = __rdtsc();
        g_fn_ctry_hourly_body(ctry, flag);
        g_disp_ctry_hourly.RecordSlotCycles(slot, __rdtsc() - t0, spd_q8);
    }
}

void __fastcall DetourParForCtryDaily(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n) && g_lpt_ctx.off_gs_countries != 0u) {
        const uint8_t* const cap = *reinterpret_cast<const uint8_t* const*>(capture);
        if (cap) {
            const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(cap);
            const uint8_t* const gs      = *reinterpret_cast<const uint8_t* const*>(cap + 8);
            if (idx_arr && gs && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
                const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
                void* const* const countries  = *reinterpret_cast<void* const* const*>(gs + g_lpt_ctx.off_gs_countries);
                const int32_t ctry_cnt        = *reinterpret_cast<const int32_t*>(gs + g_lpt_ctx.off_gs_countries + 0x0Cu);
                if (idx_data && countries && ctry_cnt > 0) {
                    uintptr_t keys[LptDispatcher::kMaxCount];
                    bool bounds_ok = true;
                    for (uint32_t i = 0u; i < n; ++i) {
                        const int32_t ci = idx_data[i];
                        if (ci < 0 || ci >= ctry_cnt) {
                            bounds_ok = false;
                            break;
                        }
                        keys[i] = reinterpret_cast<uintptr_t>(countries[ci]);
                    }
                    if (bounds_ok && g_disp_ctry_daily.BeginDispatch(n, reinterpret_cast<uintptr_t>(cap), keys)) {
                        DispatchGuard guard{ g_disp_ctry_daily };
                        g_orig_parfor_ctry_daily(range, capture, mgr, dep, dbg);
                        return;
                    }
                }
            }
        }
    }
    g_orig_parfor_ctry_daily(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaCtryDaily(void* arg) {
    const uint8_t* const ctx = kDirectCtx
        ? reinterpret_cast<const uint8_t*>(arg)
        : *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<const uint8_t*>(arg) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !g_disp_ctry_daily.MatchesWorker(n, tok)) {
        g_orig_lambda_ctry_daily(arg);
        return;
    }

    const uint8_t* const cap      = reinterpret_cast<const uint8_t*>(tok);
    const uint8_t* const idx_arr  = *reinterpret_cast<const uint8_t* const*>(cap);
    const uint8_t* const gs       = *reinterpret_cast<const uint8_t* const*>(cap + 8);
    const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
    void* const* const countries  = *reinterpret_cast<void* const* const*>(gs + g_lpt_ctx.off_gs_countries);
    const bool from_tail          = IsECoreWorker();
    const uint32_t spd_q8         = WorkerSpeedQ8(from_tail);
    for (;;) {
        const int32_t slot = PopWorkerSlot(g_disp_ctry_daily, from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_ctry_daily.OriginalIndex(slot);
        void* const ctry   = countries[idx_data[idx]];
        const uint64_t t0  = __rdtsc();
        g_fn_ctry_daily_body(ctry);
        g_disp_ctry_daily.RecordSlotCycles(slot, __rdtsc() - t0, spd_q8);
    }
}

void __fastcall DetourParForSupCtry(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            void* const* const slots      = *reinterpret_cast<void* const* const*>(sys + 0x108);
            const int32_t slots_cnt       = *reinterpret_cast<const int32_t*>(sys + 0x108 + 0x0C);
            if (idx_data && slots && slots_cnt > 0) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                bool bounds_ok = true;
                for (uint32_t i = 0u; i < n; ++i) {
                    const int32_t si = idx_data[i];
                    if (si < 0 || si >= slots_cnt) {
                        bounds_ok = false;
                        break;
                    }
                    keys[i] = reinterpret_cast<uintptr_t>(slots[si]);
                }
                if (bounds_ok && g_disp_sup_ctry.BeginDispatch(n, MixPtrToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_ctry };
                    g_orig_parfor_sup_ctry(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_ctry(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupCtry(void* arg) {
    const uint8_t* const ctx = kDirectCtx
        ? reinterpret_cast<const uint8_t*>(arg)
        : *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<const uint8_t*>(arg) + 8);
    const int32_t        start   = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t       n       = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(ctx + 0x28);
    const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(ctx + 0x30);
    if (start != 0 || !g_disp_sup_ctry.MatchesWorker(n, MixPtrToken(idx_arr, sys))) {
        g_orig_lambda_sup_ctry(arg);
        return;
    }

    const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
    void* const* const slots      = *reinterpret_cast<void* const* const*>(sys + 0x108);
    const bool from_tail          = IsECoreWorker();
    const uint32_t spd_q8         = WorkerSpeedQ8(from_tail);
    for (;;) {
        const int32_t slot = PopWorkerSlot(g_disp_sup_ctry, from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_sup_ctry.OriginalIndex(slot);
        void* const obj    = slots[idx_data[idx]];
        const uint64_t t0  = __rdtsc();
        if (obj) g_fn_sup_ctry_body(obj);
        g_disp_sup_ctry.RecordSlotCycles(slot, __rdtsc() - t0, spd_q8);
    }
}

void __fastcall DetourParForSupNonLocal(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data   = *reinterpret_cast<const int32_t* const*>(idx_arr);
            const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(sys + 0x120);
            if (idx_data && nodes_base) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(nodes_base) +
                              static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) * 0x320ULL;
                }
                if (g_disp_sup_nonlocal.BeginDispatch(n, MixPtrToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_nonlocal };
                    g_orig_parfor_sup_nonlocal(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_nonlocal(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupNonLocal(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_sup_nonlocal, g_orig_lambda_sup_nonlocal, g_fb_sup_nonlocal, true);
}

void __fastcall DetourParForCtryDaily2(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n) && g_lpt_ctx.off_gs_countries != 0u) {
        const uint8_t* const cap = *reinterpret_cast<const uint8_t* const*>(capture);
        if (cap) {
            const uint8_t* const gs      = *reinterpret_cast<const uint8_t* const*>(cap);
            const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(cap + 0x10);
            if (gs && idx_arr && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
                const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
                void* const* const countries  = *reinterpret_cast<void* const* const*>(gs + g_lpt_ctx.off_gs_countries);
                const int32_t ctry_cnt        = *reinterpret_cast<const int32_t*>(gs + g_lpt_ctx.off_gs_countries + 0x0Cu);
                if (idx_data && countries && ctry_cnt > 0) {
                    uintptr_t keys[LptDispatcher::kMaxCount];
                    bool bounds_ok = true;
                    for (uint32_t i = 0u; i < n; ++i) {
                        const int32_t ci = idx_data[i];
                        if (ci < 0 || ci >= ctry_cnt) {
                            bounds_ok = false;
                            break;
                        }
                        keys[i] = reinterpret_cast<uintptr_t>(countries[ci]);
                    }
                    if (bounds_ok && g_disp_ctry_daily2.BeginDispatch(n, reinterpret_cast<uintptr_t>(cap), keys)) {
                        DispatchGuard guard{ g_disp_ctry_daily2 };
                        g_orig_parfor_ctry_daily2(range, capture, mgr, dep, dbg);
                        return;
                    }
                }
            }
        }
    }
    g_orig_parfor_ctry_daily2(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaCtryDaily2(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_ctry_daily2, g_orig_lambda_ctry_daily2, g_fb_ctry_daily2, false);
}

void __fastcall DetourParForActiveCtry(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const cap = *reinterpret_cast<const uint8_t* const*>(capture);
        if (cap) {
            const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(cap);
            if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
                void* const* const data = *reinterpret_cast<void* const* const*>(arr);
                if (data) {
                    uintptr_t keys[LptDispatcher::kMaxCount];
                    for (uint32_t i = 0u; i < n; ++i) {
                        keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                    }
                    if (g_disp_active_ctry.BeginDispatch(n, reinterpret_cast<uintptr_t>(cap), keys)) {
                        DispatchGuard guard{ g_disp_active_ctry };
                        g_orig_parfor_active_ctry(range, capture, mgr, dep, dbg);
                        return;
                    }
                }
            }
        }
    }
    g_orig_parfor_active_ctry(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaActiveCtry(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_active_ctry, g_orig_lambda_active_ctry, g_fb_active_ctry, false);
}

void __fastcall DetourParForTradeP2(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(arr);
            if (data) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = *reinterpret_cast<const uintptr_t*>(data + static_cast<size_t>(i) * 24u + 0x10u);
                }
                if (g_disp_trade_p2.BeginDispatch(n, reinterpret_cast<uintptr_t>(arr), keys)) {
                    DispatchGuard guard{ g_disp_trade_p2 };
                    g_orig_parfor_trade_p2(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_trade_p2(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaTradeP2(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_trade_p2, g_orig_lambda_trade_p2, g_fb_trade_p2, false);
}

void __fastcall DetourParForSupScore(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (arr && sys && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(arr);
            if (data) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data + static_cast<size_t>(i) * 0xD8u);
                }
                if (g_disp_sup_score.BeginDispatch(n, MixPtrToken(arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_score };
                    g_orig_parfor_sup_score(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_score(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupScore(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_sup_score, g_orig_lambda_sup_score, g_fb_sup_score, true);
}

// Worker lambda ABI (direct-ctx vs task_obj*) is auto-detected at InstallLptPair time.
void __fastcall DetourParForSupRail(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            if (idx_data) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) + 1ULL;
                }
                if (g_disp_sup_rail.BeginDispatch(n, MixPtrToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_rail };
                    g_orig_parfor_sup_rail(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_rail(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupRail(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_sup_rail, g_orig_lambda_sup_rail, g_fb_sup_rail, true);
}

// Dynamically extracts single-threaded range fallback `call rel32` from a ParallelFor wrapper.
FnParForFallback ExtractFallbackFromParFor(uintptr_t pf_addr) noexcept {
    if (!pf_addr) return nullptr;
    uint8_t buf[0x90]{};
    if (!eng::patch::SafeReadBytes(pf_addr, buf, sizeof(buf))) return nullptr;
    for (uint32_t k = 0x40u; k + 15u <= sizeof(buf); ++k) {
        if (buf[k] == 0x48u && buf[k + 1u] == 0x8Du && buf[k + 2u] == 0x95u &&
            buf[k + 7u] == 0x48u && buf[k + 8u] == 0x8Bu && buf[k + 9u] == 0xCEu &&
            buf[k + 10u] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, buf + k + 11u, 4u);
            const uintptr_t tgt = static_cast<uintptr_t>(
                static_cast<int64_t>(pf_addr + k + 15u) + static_cast<int64_t>(rel));
            return reinterpret_cast<FnParForFallback>(tgt);
        }
    }
    return nullptr;
}

void __fastcall DetourParForAiUpdateV3(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            void* const* const data = *reinterpret_cast<void* const* const*>(arr);
            if (data) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                }
                if (g_disp_ai_update_v3.BeginDispatch(n, reinterpret_cast<uintptr_t>(arr), keys)) {
                    DispatchGuard guard{ g_disp_ai_update_v3 };
                    g_orig_parfor_ai_update_v3(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_ai_update_v3(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaAiUpdateV3(void* arg) {
    const uint8_t* const ctx = kDirectCtx
        ? reinterpret_cast<const uint8_t*>(arg)
        : *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<const uint8_t*>(arg) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !g_disp_ai_update_v3.MatchesWorker(n, tok)) {
        g_orig_lambda_ai_update_v3(arg);
        return;
    }

    const uint8_t* const arr = reinterpret_cast<const uint8_t*>(tok);
    void* const* const data  = *reinterpret_cast<void* const* const*>(arr);
    const bool from_tail     = IsECoreWorker();
    const uint32_t spd_q8    = WorkerSpeedQ8(from_tail);
    for (;;) {
        const int32_t slot = PopWorkerSlot(g_disp_ai_update_v3, from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_ai_update_v3.OriginalIndex(slot);
        void* const ai     = data[idx];
        const uint64_t t0  = __rdtsc();
        const void* const* vt = *reinterpret_cast<const void* const* const*>(ai);
        reinterpret_cast<FnAiV2>(vt[3])(ai);
        g_disp_ai_update_v3.RecordSlotCycles(slot, __rdtsc() - t0, spd_q8);
    }
}

void __fastcall DetourParForSupConsumer(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data   = *reinterpret_cast<const int32_t* const*>(idx_arr);
            const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(sys + 0x120);
            if (idx_data && nodes_base) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(nodes_base) +
                              static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) * 0x320ULL;
                }
                if (g_disp_sup_consumer.BeginDispatch(n, MixPtrToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_consumer };
                    g_orig_parfor_sup_consumer(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_consumer(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupConsumer(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_sup_consumer, g_orig_lambda_sup_consumer, g_fb_sup_consumer, true);
}

void __fastcall DetourParForSupProv(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            if (idx_data) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) + 1ULL;
                }
                if (g_disp_sup_prov.BeginDispatch(n, MixPtrToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_prov };
                    g_orig_parfor_sup_prov(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_prov(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupProv(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_sup_prov, g_orig_lambda_sup_prov, g_fb_sup_prov, true);
}

void __fastcall DetourParForSupHub(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data   = *reinterpret_cast<const int32_t* const*>(idx_arr);
            const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(sys + 0x120);
            if (idx_data && nodes_base) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(nodes_base) +
                              static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) * 0x320ULL;
                }
                if (g_disp_sup_hub.BeginDispatch(n, MixPtrToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_hub };
                    g_orig_parfor_sup_hub(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_hub(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupHub(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_sup_hub, g_orig_lambda_sup_hub, g_fb_sup_hub, true);
}

void __fastcall DetourParForSupCtry2(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            void* const* const slots      = *reinterpret_cast<void* const* const*>(sys + 0x108);
            const int32_t slots_cnt       = *reinterpret_cast<const int32_t*>(sys + 0x108 + 0x0C);
            if (idx_data && slots && slots_cnt > 0) {
                uintptr_t keys[LptDispatcher::kMaxCount];
                bool bounds_ok = true;
                for (uint32_t i = 0u; i < n; ++i) {
                    const int32_t si = idx_data[i];
                    if (si < 0 || si >= slots_cnt) {
                        bounds_ok = false;
                        break;
                    }
                    keys[i] = reinterpret_cast<uintptr_t>(slots[si]);
                }
                if (bounds_ok && g_disp_sup_ctry2.BeginDispatch(n, MixPtrToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_ctry2 };
                    g_orig_parfor_sup_ctry2(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_ctry2(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaSupCtry2(void* arg) {
    RunLptFallbackWorker<kDirectCtx>(arg, g_disp_sup_ctry2, g_orig_lambda_sup_ctry2, g_fb_sup_ctry2, true);
}

bool InstallLptPair(uintptr_t host_base,
                    const char* pf_name, uint32_t pf_rva, uint8_t pf_near, void* pf_detour, void** pf_orig,
                    const char* lm_name, uint32_t lm_rva, uint8_t lm_near,
                    void* lm_detour_task_obj, void* lm_detour_direct_ctx, void** lm_orig) noexcept {
    if (!pf_rva || pf_near < 5u || !lm_rva || lm_near < 5u) return false;
    const uintptr_t pf_addr = host_base + pf_rva;
    const uintptr_t lm_addr = host_base + lm_rva;
    void* const lm_detour   = DetectDirectCtxLambdaAbi(lm_addr) ? lm_detour_direct_ctx : lm_detour_task_obj;
    const size_t pf_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(pf_addr), 24, 14);
    const size_t lm_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(lm_addr), 24, 14);

    // Install worker lambda first (pure pass-through while ready_ == false), then wrapper.
    if (!eng::patch::InstallInlineAuto(lm_name, lm_addr, lm_near, lm_abs ? lm_abs : 14u, lm_detour, lm_orig)) {
        return false;
    }
    if (!eng::patch::InstallInlineAuto(pf_name, pf_addr, pf_near, pf_abs ? pf_abs : 14u, pf_detour, pf_orig)) {
        eng::patch::UninstallPatchByTarget(lm_addr);
        *lm_orig = nullptr;
        return false;
    }
    g_lpt_hooks_installed += 2u;
    ++g_lpt_sites_active;
    return true;
}

} // namespace

bool InitLptSched(uintptr_t host_base, const LptSchedContext& ctx) {
    g_lpt_ctx = ctx;
    ConfigureDispatchersFromTopology();
    const auto& s = hoi4_sigs::g_sigs;
    bool any = false;

    if (InstallLptPair(host_base,
                       "HOI4_LPT_ParFor_AIUpdate", s.rva_parfor_ai_update, s.near_parfor_ai_update,
                       reinterpret_cast<void*>(&DetourParForAiUpdate), reinterpret_cast<void**>(&g_orig_parfor_ai_update),
                       "HOI4_LPT_Lambda_AIUpdate", s.rva_lambda_ai_update, s.near_lambda_ai_update,
                       reinterpret_cast<void*>(&DetourLambdaAiUpdate<false>),
                       reinterpret_cast<void*>(&DetourLambdaAiUpdate<true>),
                       reinterpret_cast<void**>(&g_orig_lambda_ai_update))) {
        any = true;
    }

    if (s.rva_fn_ctry_hourly_body) {
        g_fn_ctry_hourly_body = reinterpret_cast<FnCtryHourlyBody>(host_base + s.rva_fn_ctry_hourly_body);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_CtryHourly", s.rva_parfor_ctry_hourly, s.near_parfor_ctry_hourly,
                           reinterpret_cast<void*>(&DetourParForCtryHourly), reinterpret_cast<void**>(&g_orig_parfor_ctry_hourly),
                           "HOI4_LPT_Lambda_CtryHourly", s.rva_lambda_ctry_hourly, s.near_lambda_ctry_hourly,
                           reinterpret_cast<void*>(&DetourLambdaCtryHourly<false>),
                           reinterpret_cast<void*>(&DetourLambdaCtryHourly<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_ctry_hourly))) {
            any = true;
        }
    }

    if (s.rva_fn_ctry_daily_body && g_lpt_ctx.off_gs_countries != 0u) {
        g_fn_ctry_daily_body = reinterpret_cast<FnCtryDailyBody>(host_base + s.rva_fn_ctry_daily_body);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_CtryDaily", s.rva_parfor_ctry_daily, s.near_parfor_ctry_daily,
                           reinterpret_cast<void*>(&DetourParForCtryDaily), reinterpret_cast<void**>(&g_orig_parfor_ctry_daily),
                           "HOI4_LPT_Lambda_CtryDaily", s.rva_lambda_ctry_daily, s.near_lambda_ctry_daily,
                           reinterpret_cast<void*>(&DetourLambdaCtryDaily<false>),
                           reinterpret_cast<void*>(&DetourLambdaCtryDaily<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_ctry_daily))) {
            any = true;
        }
    }

    if (s.rva_fn_sup_ctry_body) {
        g_fn_sup_ctry_body = reinterpret_cast<FnSupCtryBody>(host_base + s.rva_fn_sup_ctry_body);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupCtry", s.rva_parfor_sup_ctry, s.near_parfor_sup_ctry,
                           reinterpret_cast<void*>(&DetourParForSupCtry), reinterpret_cast<void**>(&g_orig_parfor_sup_ctry),
                           "HOI4_LPT_Lambda_SupCtry", s.rva_lambda_sup_ctry, s.near_lambda_sup_ctry,
                           reinterpret_cast<void*>(&DetourLambdaSupCtry<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupCtry<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_ctry))) {
            any = true;
        }
    }

    if (s.rva_fb_sup_nonlocal) {
        g_fb_sup_nonlocal = reinterpret_cast<FnParForFallback>(host_base + s.rva_fb_sup_nonlocal);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupNonLocal", s.rva_parfor_sup_nonlocal, s.near_parfor_sup_nonlocal,
                           reinterpret_cast<void*>(&DetourParForSupNonLocal), reinterpret_cast<void**>(&g_orig_parfor_sup_nonlocal),
                           "HOI4_LPT_Lambda_SupNonLocal", s.rva_lambda_sup_nonlocal, s.near_lambda_sup_nonlocal,
                           reinterpret_cast<void*>(&DetourLambdaSupNonLocal<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupNonLocal<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_nonlocal))) {
            any = true;
        }
    }

    if (s.rva_fb_ctry_daily2 && g_lpt_ctx.off_gs_countries != 0u) {
        g_fb_ctry_daily2 = reinterpret_cast<FnParForFallback>(host_base + s.rva_fb_ctry_daily2);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_CtryDaily2", s.rva_parfor_ctry_daily2, s.near_parfor_ctry_daily2,
                           reinterpret_cast<void*>(&DetourParForCtryDaily2), reinterpret_cast<void**>(&g_orig_parfor_ctry_daily2),
                           "HOI4_LPT_Lambda_CtryDaily2", s.rva_lambda_ctry_daily2, s.near_lambda_ctry_daily2,
                           reinterpret_cast<void*>(&DetourLambdaCtryDaily2<false>),
                           reinterpret_cast<void*>(&DetourLambdaCtryDaily2<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_ctry_daily2))) {
            any = true;
        }
    }

    if (s.rva_fb_active_ctry) {
        g_fb_active_ctry = reinterpret_cast<FnParForFallback>(host_base + s.rva_fb_active_ctry);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_ActiveCtry", s.rva_parfor_active_ctry, s.near_parfor_active_ctry,
                           reinterpret_cast<void*>(&DetourParForActiveCtry), reinterpret_cast<void**>(&g_orig_parfor_active_ctry),
                           "HOI4_LPT_Lambda_ActiveCtry", s.rva_lambda_active_ctry, s.near_lambda_active_ctry,
                           reinterpret_cast<void*>(&DetourLambdaActiveCtry<false>),
                           reinterpret_cast<void*>(&DetourLambdaActiveCtry<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_active_ctry))) {
            any = true;
        }
    }

    if (s.rva_fb_trade_p2) {
        g_fb_trade_p2 = reinterpret_cast<FnParForFallback>(host_base + s.rva_fb_trade_p2);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_TradeP2", s.rva_parfor_trade_p2, s.near_parfor_trade_p2,
                           reinterpret_cast<void*>(&DetourParForTradeP2), reinterpret_cast<void**>(&g_orig_parfor_trade_p2),
                           "HOI4_LPT_Lambda_TradeP2", s.rva_lambda_trade_p2, s.near_lambda_trade_p2,
                           reinterpret_cast<void*>(&DetourLambdaTradeP2<false>),
                           reinterpret_cast<void*>(&DetourLambdaTradeP2<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_trade_p2))) {
            any = true;
        }
    }

    if (s.rva_fb_sup_score) {
        g_fb_sup_score = reinterpret_cast<FnParForFallback>(host_base + s.rva_fb_sup_score);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupScore", s.rva_parfor_sup_score, s.near_parfor_sup_score,
                           reinterpret_cast<void*>(&DetourParForSupScore), reinterpret_cast<void**>(&g_orig_parfor_sup_score),
                           "HOI4_LPT_Lambda_SupScore", s.rva_lambda_sup_score, s.near_lambda_sup_score,
                           reinterpret_cast<void*>(&DetourLambdaSupScore<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupScore<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_score))) {
            any = true;
        }
    }

    if (s.rva_fb_sup_rail) {
        g_fb_sup_rail = reinterpret_cast<FnParForFallback>(host_base + s.rva_fb_sup_rail);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupRail", s.rva_parfor_sup_rail, s.near_parfor_sup_rail,
                           reinterpret_cast<void*>(&DetourParForSupRail), reinterpret_cast<void**>(&g_orig_parfor_sup_rail),
                           "HOI4_LPT_Lambda_SupRail", s.rva_lambda_sup_rail, s.near_lambda_sup_rail,
                           reinterpret_cast<void*>(&DetourLambdaSupRail<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupRail<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_rail))) {
            any = true;
        }
    }

    if (InstallLptPair(host_base,
                       "HOI4_LPT_ParFor_AIUpdateV3", s.rva_parfor_ai_update_v3, s.near_parfor_ai_update_v3,
                       reinterpret_cast<void*>(&DetourParForAiUpdateV3), reinterpret_cast<void**>(&g_orig_parfor_ai_update_v3),
                       "HOI4_LPT_Lambda_AIUpdateV3", s.rva_lambda_ai_update_v3, s.near_lambda_ai_update_v3,
                       reinterpret_cast<void*>(&DetourLambdaAiUpdateV3<false>),
                       reinterpret_cast<void*>(&DetourLambdaAiUpdateV3<true>),
                       reinterpret_cast<void**>(&g_orig_lambda_ai_update_v3))) {
        any = true;
    }

    if (s.rva_parfor_sup_consumer) {
        g_fb_sup_consumer = ExtractFallbackFromParFor(host_base + s.rva_parfor_sup_consumer);
        if (g_fb_sup_consumer &&
            InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupConsumer", s.rva_parfor_sup_consumer, s.near_parfor_sup_consumer,
                           reinterpret_cast<void*>(&DetourParForSupConsumer), reinterpret_cast<void**>(&g_orig_parfor_sup_consumer),
                           "HOI4_LPT_Lambda_SupConsumer", s.rva_lambda_sup_consumer, s.near_lambda_sup_consumer,
                           reinterpret_cast<void*>(&DetourLambdaSupConsumer<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupConsumer<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_consumer))) {
            any = true;
        }
    }

    if (s.rva_parfor_sup_prov) {
        g_fb_sup_prov = ExtractFallbackFromParFor(host_base + s.rva_parfor_sup_prov);
        if (g_fb_sup_prov &&
            InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupProv", s.rva_parfor_sup_prov, s.near_parfor_sup_prov,
                           reinterpret_cast<void*>(&DetourParForSupProv), reinterpret_cast<void**>(&g_orig_parfor_sup_prov),
                           "HOI4_LPT_Lambda_SupProv", s.rva_lambda_sup_prov, s.near_lambda_sup_prov,
                           reinterpret_cast<void*>(&DetourLambdaSupProv<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupProv<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_prov))) {
            any = true;
        }
    }

    if (s.rva_parfor_sup_hub) {
        g_fb_sup_hub = ExtractFallbackFromParFor(host_base + s.rva_parfor_sup_hub);
        if (g_fb_sup_hub &&
            InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupHub", s.rva_parfor_sup_hub, s.near_parfor_sup_hub,
                           reinterpret_cast<void*>(&DetourParForSupHub), reinterpret_cast<void**>(&g_orig_parfor_sup_hub),
                           "HOI4_LPT_Lambda_SupHub", s.rva_lambda_sup_hub, s.near_lambda_sup_hub,
                           reinterpret_cast<void*>(&DetourLambdaSupHub<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupHub<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_hub))) {
            any = true;
        }
    }

    if (s.rva_parfor_sup_ctry2) {
        g_fb_sup_ctry2 = ExtractFallbackFromParFor(host_base + s.rva_parfor_sup_ctry2);
        if (g_fb_sup_ctry2 &&
            InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupCtry2", s.rva_parfor_sup_ctry2, s.near_parfor_sup_ctry2,
                           reinterpret_cast<void*>(&DetourParForSupCtry2), reinterpret_cast<void**>(&g_orig_parfor_sup_ctry2),
                           "HOI4_LPT_Lambda_SupCtry2", s.rva_lambda_sup_ctry2, s.near_lambda_sup_ctry2,
                           reinterpret_cast<void*>(&DetourLambdaSupCtry2<false>),
                           reinterpret_cast<void*>(&DetourLambdaSupCtry2<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_sup_ctry2))) {
            any = true;
        }
    }

    return any;
}

void ResetLptSchedHistory() noexcept {
    ApplyToAllDispatchers([](LptDispatcher& d) noexcept { d.ResetHistoryIfIdle(); });
}

void SetLptDispatchMode(bool use_static_shadow_steal) noexcept {
    g_lpt_shadow_steal = use_static_shadow_steal;
    const auto mode = use_static_shadow_steal
        ? ckit::sched::DispatchMode::StaticShadowSteal
        : ckit::sched::DispatchMode::DynamicDualEnd;
    ApplyToAllDispatchers([mode](LptDispatcher& d) noexcept { d.SetDispatchMode(mode); });
}

bool IsLptStaticShadowStealEnabled() noexcept {
    return g_lpt_shadow_steal;
}

LptSchedStats GetLptSchedStats() noexcept {
    LptSchedStats st{};
    st.hooks_installed = g_lpt_hooks_installed;
    st.sites_active    = g_lpt_sites_active;
    return st;
}

bool RunLptSchedUnitTests() {
    {
        auto disp_ptr = std::make_unique<ckit::sched::DualEndLptDispatcher<4096u, 9u>>();
        auto& disp = *disp_ptr;
        constexpr uint32_t kN = 1500u;
        uintptr_t keys[kN]{};
        for (uint32_t i = 0u; i < kN; ++i) {
            keys[i] = 0x100000ULL + static_cast<uintptr_t>(i) * 64ULL;
        }

        if (!disp.BeginDispatch(kN, 0xCAFEu, keys)) {
            printf("[FAIL] LptSched BeginDispatch round 1 failed\n");
            return false;
        }
        if (disp.BeginDispatch(kN, 0xCAFEu, keys)) {
            printf("[FAIL] LptSched nested BeginDispatch was not rejected\n");
            return false;
        }
        for (;;) {
            const int32_t slot = disp.PopSlot(false);
            if (slot < 0) break;
            const uint32_t orig = disp.OriginalIndex(slot);
            uint64_t cyc = 1000ULL + orig;
            if (orig == 1400u) cyc = 9000000ULL;
            else if (orig == 750u) cyc = 5000000ULL;
            else if (orig == 50u)  cyc = 2000000ULL;
            disp.RecordSlotCycles(slot, cyc);
        }
        disp.EndDispatch();

        if (!disp.BeginDispatch(kN, 0xBEEFu, keys)) {
            printf("[FAIL] LptSched BeginDispatch round 2 failed\n");
            return false;
        }
        if (disp.OriginalIndex(0) != 1400u || disp.OriginalIndex(1) != 750u || disp.OriginalIndex(2) != 50u) {
            printf("[FAIL] LptSched LPT ordering mismatch (%u, %u, %u)\n",
                   disp.OriginalIndex(0), disp.OriginalIndex(1), disp.OriginalIndex(2));
            return false;
        }
        if (!disp.MatchesWorker(kN, 0xBEEFu) || disp.MatchesWorker(kN, 0xCAFEu) || disp.MatchesWorker(kN - 1u, 0xBEEFu)) {
            printf("[FAIL] LptSched MatchesWorker token validation failed\n");
            return false;
        }

        std::atomic<uint32_t> hits[kN]{};
        std::vector<std::thread> workers;
        for (int t = 0; t < 8; ++t) {
            const bool is_ecore = (t >= 4);
            workers.emplace_back([&, is_ecore]() {
                for (;;) {
                    const int32_t slot = disp.PopSlot(is_ecore);
                    if (slot < 0) break;
                    const uint32_t orig = disp.OriginalIndex(slot);
                    hits[orig].fetch_add(1u, std::memory_order_relaxed);
                    disp.RecordSlotCycles(slot, 1234ULL);
                }
            });
        }
        for (auto& th : workers) th.join();
        disp.EndDispatch();

        for (uint32_t i = 0u; i < kN; ++i) {
            if (hits[i].load(std::memory_order_relaxed) != 1u) {
                printf("[FAIL] LptSched exact-once violation at idx=%u hits=%u\n",
                       i, hits[i].load(std::memory_order_relaxed));
                return false;
            }
        }

        disp.ResetHistoryIfIdle();
        if (!disp.BeginDispatch(kN, 0x1234u, keys)) {
            printf("[FAIL] LptSched BeginDispatch after reset failed\n");
            return false;
        }
        const bool reset_ok = (disp.OriginalIndex(0) == 0u && disp.OriginalIndex(1) == 1u && disp.OriginalIndex(2) == 2u);
        disp.EndDispatch();
        if (!reset_ok) {
            printf("[FAIL] LptSched ResetHistoryIfIdle did not clear EWMA\n");
            return false;
        }
    }

    {
        static std::atomic<int32_t> s_flag_sum{0};
        static std::atomic<uint32_t> s_seen[16]{};
        s_flag_sum.store(0);
        for (auto& x : s_seen) x.store(0u);

        struct MockCtry { uint32_t id; };
        MockCtry objs[16]{};
        void* ptrs[16]{};
        for (uint32_t i = 0u; i < 16u; ++i) { objs[i].id = i; ptrs[i] = &objs[i]; }
        struct MockArr { void** data; int32_t cap; int32_t size; };
        MockArr arr{ ptrs, 16, 16 };
        struct MockCap { MockArr* arr; int32_t flag; };
        MockCap cap{ &arr, 7 };

        struct MockJobCtx {
            int32_t       cur;
            int32_t       pad;
            ParallelRange range;
            MockArr*      arr;
            int32_t       flag;
        };
        struct MockTask {
            void*       vtable;
            MockJobCtx* ctx;
        };

        const auto saved_ctx   = g_lpt_ctx;
        const auto saved_pf    = g_orig_parfor_ctry_hourly;
        const auto saved_lm    = g_orig_lambda_ctry_hourly;
        const auto saved_body  = g_fn_ctry_hourly_body;

        static thread_local bool tl_ecore = false;
        g_lpt_ctx.is_ecore_fn = +[]() noexcept -> bool { return tl_ecore; };
        g_fn_ctry_hourly_body = +[](void* c, int32_t f) noexcept {
            const uint32_t id = static_cast<MockCtry*>(c)->id;
            s_seen[id].fetch_add(1u, std::memory_order_relaxed);
            s_flag_sum.fetch_add(f, std::memory_order_relaxed);
        };
        g_orig_parfor_ctry_hourly = +[](ParallelRange* r, const void* c, void*, void*, const void*) noexcept {
            const auto* mc = static_cast<const MockCap*>(c);
            MockJobCtx jctx{};
            jctx.range = *r;
            jctx.arr   = mc->arr;
            jctx.flag  = mc->flag;
            MockTask task{ nullptr, &jctx };
            std::thread t1([&]() { tl_ecore = false; DetourLambdaCtryHourly<false>(&task); });
            std::thread t2([&]() { tl_ecore = true;  DetourLambdaCtryHourly<false>(&task); });
            t1.join();
            t2.join();
        };

        ParallelRange rng{};
        rng.start       = 0;
        rng.end         = 16;
        rng.num_threads = 4;
        rng.step        = 1;
        rng.job_type    = 2;
        DetourParForCtryHourly(&rng, &cap, nullptr, nullptr, nullptr);

        g_lpt_ctx                 = saved_ctx;
        g_orig_parfor_ctry_hourly = saved_pf;
        g_orig_lambda_ctry_hourly = saved_lm;
        g_fn_ctry_hourly_body     = saved_body;
        ResetLptSchedHistory();

        bool ok = (s_flag_sum.load() == 16 * 7);
        for (uint32_t i = 0u; i < 16u; ++i) {
            if (s_seen[i].load() != 1u) ok = false;
        }
        if (!ok) {
            printf("[FAIL] LptSched end-to-end CountryHourly simulation failed\n");
            return false;
        }
    }

    {
        static std::atomic<uint32_t> s_rail_seen[20]{};
        for (auto& x : s_rail_seen) x.store(0u);

        int32_t idx_vals[20]{};
        for (int32_t i = 0; i < 20; ++i) idx_vals[i] = i * 3 + 1;
        struct MockIdxArr { int32_t* data; int32_t cap; int32_t size; };
        MockIdxArr idx_arr{ idx_vals, 20, 20 };
        uint8_t dummy_sys[16]{};
        struct MockRailCap { MockIdxArr* idx_arr; void* sys; };
        MockRailCap cap{ &idx_arr, dummy_sys };

        struct MockRailJobCtx {
            int32_t       cur;
            int32_t       pad;
            ParallelRange range;
            MockIdxArr*   idx_arr;
            void*         sys;
        };

        const auto saved_ctx  = g_lpt_ctx;
        const auto saved_pf   = g_orig_parfor_sup_rail;
        const auto saved_lm   = g_orig_lambda_sup_rail;
        const auto saved_fb   = g_fb_sup_rail;

        static thread_local bool tl_ecore_rail = false;
        g_lpt_ctx.is_ecore_fn = +[]() noexcept -> bool { return tl_ecore_rail; };
        g_fb_sup_rail = +[](const void* c, const int32_t rp[2]) noexcept {
            const auto* mc = static_cast<const MockRailCap*>(c);
            if (!mc || !mc->idx_arr || !mc->sys) return;
            for (int32_t k = rp[0]; k < rp[1]; ++k) {
                if (k >= 0 && k < 20) s_rail_seen[k].fetch_add(1u, std::memory_order_relaxed);
            }
        };
        g_orig_parfor_sup_rail = +[](ParallelRange* r, const void* c, void*, void*, const void*) noexcept {
            const auto* mc = static_cast<const MockRailCap*>(c);
            MockRailJobCtx jctx{};
            jctx.range   = *r;
            jctx.idx_arr = mc->idx_arr;
            jctx.sys     = mc->sys;
            // Direct-ctx ABI: pass &jctx directly (no task_obj wrapper)
            std::thread t1([&]() { tl_ecore_rail = false; DetourLambdaSupRail<true>(&jctx); });
            std::thread t2([&]() { tl_ecore_rail = true;  DetourLambdaSupRail<true>(&jctx); });
            t1.join();
            t2.join();
        };

        ParallelRange rng{};
        rng.start       = 0;
        rng.end         = 20;
        rng.num_threads = 4;
        rng.step        = 1;
        rng.job_type    = 2;
        DetourParForSupRail(&rng, &cap, nullptr, nullptr, nullptr);

        g_lpt_ctx              = saved_ctx;
        g_orig_parfor_sup_rail = saved_pf;
        g_orig_lambda_sup_rail = saved_lm;
        g_fb_sup_rail          = saved_fb;
        ResetLptSchedHistory();

        bool ok = true;
        for (uint32_t i = 0u; i < 20u; ++i) {
            if (s_rail_seen[i].load() != 1u) ok = false;
        }
        if (!ok) {
            printf("[FAIL] LptSched end-to-end SupRail direct-ctx simulation failed\n");
            return false;
        }
    }

    // 4. Runtime ABI auto-detector verification (task_obj* vs direct-ctx, REX.W/REX.WR + REX lock xadd)
    {
        alignas(16) uint8_t code_task_obj_rexw[0x60];
        std::memset(code_task_obj_rexw, 0x90, sizeof(code_task_obj_rexw));
        code_task_obj_rexw[0] = 0x48u; code_task_obj_rexw[1] = 0x8Bu; code_task_obj_rexw[2] = 0x79u; code_task_obj_rexw[3] = 0x08u; // mov rdi, [rcx+8]
        code_task_obj_rexw[8] = 0xF0u; code_task_obj_rexw[9] = 0x0Fu; code_task_obj_rexw[10] = 0xC1u; code_task_obj_rexw[11] = 0x1Fu; // lock xadd [rdi], ebx

        alignas(16) uint8_t code_task_obj_rexwr[0x60];
        std::memset(code_task_obj_rexwr, 0x90, sizeof(code_task_obj_rexwr));
        code_task_obj_rexwr[0] = 0x4Cu; code_task_obj_rexwr[1] = 0x8Bu; code_task_obj_rexwr[2] = 0x71u; code_task_obj_rexwr[3] = 0x08u; // mov r14, [rcx+8]
        code_task_obj_rexwr[8] = 0xF0u; code_task_obj_rexwr[9] = 0x41u; code_task_obj_rexwr[10] = 0x0Fu; code_task_obj_rexwr[11] = 0xC1u; code_task_obj_rexwr[12] = 0x1Eu; // lock xadd [r14], ebx

        alignas(16) uint8_t code_direct_ctx[0x60];
        std::memset(code_direct_ctx, 0x90, sizeof(code_direct_ctx));
        code_direct_ctx[0] = 0x48u; code_direct_ctx[1] = 0x89u; code_direct_ctx[2] = 0xCBu; // mov rbx, rcx
        code_direct_ctx[8] = 0xF0u; code_direct_ctx[9] = 0x41u; code_direct_ctx[10] = 0x0Fu; code_direct_ctx[11] = 0xC1u; code_direct_ctx[12] = 0x00u; // lock xadd [r8], eax

        if (DetectDirectCtxLambdaAbi(reinterpret_cast<uintptr_t>(code_task_obj_rexw)) ||
            DetectDirectCtxLambdaAbi(reinterpret_cast<uintptr_t>(code_task_obj_rexwr)) ||
            !DetectDirectCtxLambdaAbi(reinterpret_cast<uintptr_t>(code_direct_ctx))) {
            printf("[FAIL] LptSched DetectDirectCtxLambdaAbi classification mismatch\n");
            return false;
        }
    }

    {
        ConfigureDispatchersFromTopology();
        if (g_lpt_p_cores == 0u) {
            printf("[FAIL] LptSched topology p_cores resolved to 0\n");
            return false;
        }
        SetLptDispatchMode(true);
        if (!IsLptStaticShadowStealEnabled() ||
            g_disp_ctry_hourly.GetDispatchMode() != ckit::sched::DispatchMode::StaticShadowSteal) {
            SetLptDispatchMode(false);
            printf("[FAIL] LptSched SetLptDispatchMode(true) did not enable StaticShadowSteal\n");
            return false;
        }

        auto disp_ptr = std::make_unique<ckit::sched::DualEndLptDispatcher<4096u, 9u>>();
        auto& disp = *disp_ptr;
        disp.SetHeteroConfig(4u, 4u);
        disp.SetDispatchMode(ckit::sched::DispatchMode::StaticShadowSteal);
        constexpr uint32_t kM = 256u;
        uintptr_t keys[kM]{};
        for (uint32_t i = 0u; i < kM; ++i) keys[i] = 0x200000ULL + static_cast<uintptr_t>(i) * 32ULL;

        if (!disp.BeginDispatch(kM, 0x51A7u, keys)) {
            SetLptDispatchMode(false);
            printf("[FAIL] LptSched StaticShadowSteal warmup BeginDispatch failed\n");
            return false;
        }
        for (;;) {
            const int32_t s = disp.PopForWorker(0u, false);
            if (s < 0) break;
            const uint32_t orig = disp.OriginalIndex(s);
            disp.RecordSlotCycles(s, (orig < 8u) ? 500000ULL : (1000ULL + orig * 10ULL));
        }
        disp.EndDispatch();

        if (!disp.BeginDispatch(kM, 0x51A8u, keys) || disp.StaticWorkerCount() != 8u) {
            SetLptDispatchMode(false);
            printf("[FAIL] LptSched StaticShadowSteal round 2 BeginDispatch failed\n");
            return false;
        }
        std::atomic<uint32_t> hits[kM]{};
        std::vector<std::thread> workers;
        for (uint32_t w = 0u; w < 8u; ++w) {
            const bool is_e = (w >= 4u);
            workers.emplace_back([&, w, is_e]() {
                for (;;) {
                    const int32_t s = disp.PopForWorker(w, is_e);
                    if (s < 0) break;
                    const uint32_t orig = disp.OriginalIndex(s);
                    hits[orig].fetch_add(1u, std::memory_order_relaxed);
                    disp.RecordSlotCycles(s, 2000ULL, is_e ? 159u : 256u);
                }
            });
        }
        for (auto& th : workers) th.join();
        disp.EndDispatch();
        SetLptDispatchMode(false);

        for (uint32_t i = 0u; i < kM; ++i) {
            if (hits[i].load(std::memory_order_relaxed) != 1u) {
                printf("[FAIL] LptSched StaticShadowSteal exact-once violation at idx=%u hits=%u\n",
                       i, hits[i].load(std::memory_order_relaxed));
                return false;
            }
        }
    }

    printf("[PASS] LptSched SDK unit tests (DualEndLptDispatcher<4096> exact-once P/E, EWMA LPT sort, nested fallback, ABI auto-detect, CountryHourly & SupRail direct-ctx E2E, topology + StaticShadowSteal)\n");
    return true;
}

} // namespace hoi4_sim
