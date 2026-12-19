#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>

#include "hoi4_lpt_sched.h"
#include "hoi4_jzmc_accel.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "os_tune.h"
#include "x64_len_dec.h"
#include "dual_end_lpt.h"
#include "shadow_soa.h"

#include <atomic>
#include <cstdio>
#include <memory>
#include <new>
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

using LptDispatcher        = ckit::sched::DualEndLptDispatcher<4096u, 9u, 8192u>;
using LptDispatcherCountry = ckit::sched::DualEndLptDispatcher<1024u, 9u, 2048u>;

constexpr uint32_t kMaxStaticWorkers = LptDispatcher::kMaxStaticWorkers;
constexpr uint32_t kMaxScratchKeys   = LptDispatcher::kMaxCount;

template <typename DispT>
struct GuardedLptSite {
    using Dispatcher = DispT;
    alignas(64) std::atomic<bool>     gate{false};
    alignas(64) std::atomic<uint32_t> p_entered{0u};
    DispT disp{};
};

struct TlsKeysScratch {
    uintptr_t* ptr = nullptr;
    ~TlsKeysScratch() noexcept { delete[] ptr; }
    uintptr_t* Get() noexcept {
        if (!ptr) {
            ptr = new (std::nothrow) uintptr_t[kMaxScratchKeys];
        }
        return ptr;
    }
    TlsKeysScratch() noexcept = default;
    TlsKeysScratch(const TlsKeysScratch&) = delete;
    TlsKeysScratch& operator=(const TlsKeysScratch&) = delete;
};
thread_local TlsKeysScratch t_lpt_keys_scratch;

constexpr uint64_t PackPoolState(uint32_t p, uint32_t e, uint32_t gen) noexcept {
    return (static_cast<uint64_t>(gen) << 32) |
           (static_cast<uint64_t>(e & 0xFFFFu) << 16) |
           static_cast<uint64_t>(p & 0xFFFFu);
}

LptSchedContext       g_lpt_ctx{};
uint32_t              g_lpt_hooks_installed = 0u;
uint32_t              g_lpt_sites_active    = 0u;
alignas(64) std::atomic<uint64_t> g_lpt_pool_state{ PackPoolState(4u, 0u, 1u) };
alignas(64) std::atomic<bool>     g_lpt_shadow_steal{false};
alignas(64) algo_core::OnlineTierSpeedModel g_tier_speed_model;

GuardedLptSite<LptDispatcherCountry> g_disp_ai_update{};
GuardedLptSite<LptDispatcherCountry> g_disp_ctry_hourly{};
GuardedLptSite<LptDispatcherCountry> g_disp_ctry_daily{};
GuardedLptSite<LptDispatcherCountry> g_disp_sup_ctry{};
GuardedLptSite<LptDispatcher>        g_disp_sup_nonlocal{};
GuardedLptSite<LptDispatcherCountry> g_disp_ctry_daily2{};
GuardedLptSite<LptDispatcherCountry> g_disp_active_ctry{};
GuardedLptSite<LptDispatcherCountry> g_disp_trade_p2{};
GuardedLptSite<LptDispatcher>        g_disp_sup_score{};
GuardedLptSite<LptDispatcher>        g_disp_sup_rail{};
GuardedLptSite<LptDispatcherCountry> g_disp_ai_update_v3{};
GuardedLptSite<LptDispatcher>        g_disp_sup_consumer{};
GuardedLptSite<LptDispatcher>        g_disp_sup_prov{};
GuardedLptSite<LptDispatcher>        g_disp_sup_hub{};
GuardedLptSite<LptDispatcherCountry> g_disp_sup_ctry2{};
GuardedLptSite<LptDispatcherCountry> g_disp_trade_p1{};
alignas(64) std::atomic<uint64_t> g_trade_lpt_dispatches{0u};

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

FnParFor         g_orig_parfor_trade_p1     = nullptr;
FnWorkerLambda   g_orig_lambda_trade_p1     = nullptr;
FnParForFallback g_fb_trade_p1              = nullptr;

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
    fn(g_disp_trade_p1);
}

void PublishPoolSplit(uint32_t p_cores, uint32_t e_cores) noexcept {
    p_cores = std::clamp<uint32_t>(p_cores, 1u, kMaxStaticWorkers);
    e_cores = std::min<uint32_t>(e_cores, kMaxStaticWorkers - p_cores);
    uint64_t cur = g_lpt_pool_state.load(std::memory_order_acquire);
    for (;;) {
        const uint32_t cur_p = static_cast<uint32_t>(cur & 0xFFFFu);
        const uint32_t cur_e = static_cast<uint32_t>((cur >> 16) & 0xFFFFu);
        if (cur_p == p_cores && cur_e == e_cores) {
            return;
        }
        const uint32_t cur_gen  = static_cast<uint32_t>(cur >> 32);
        const uint32_t next_gen = (cur_gen + 1u == 0u) ? 1u : (cur_gen + 1u);
        const uint64_t next     = PackPoolState(p_cores, e_cores, next_gen);
        if (g_lpt_pool_state.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
            return;
        }
    }
}

void SyncDispatcherPoolSplit(uint32_t p_cores, uint32_t e_cores) noexcept {
    p_cores = std::clamp<uint32_t>(p_cores, 1u, kMaxStaticWorkers);
    e_cores = std::min<uint32_t>(e_cores, kMaxStaticWorkers - p_cores);
    PublishPoolSplit(p_cores, e_cores);
    const uint32_t e_spd = g_tier_speed_model.SpeedQ8(algo_core::CoreTier::ECoreL3);
    ApplyToAllDispatchers([&](auto& site) noexcept {
        bool expected = false;
        if (site.gate.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            site.disp.SetHeteroConfig(p_cores, e_cores, e_spd);
            site.gate.store(false, std::memory_order_release);
        }
    });
}

void ConfigureDispatchersFromTopology() noexcept {
    uint32_t p_cores = 4u;
    uint32_t e_cores = 0u;
    if (g_lpt_ctx.get_pool_split_fn) {
        g_lpt_ctx.get_pool_split_fn(p_cores, e_cores);
    } else {
        const auto& topo = eng::os::GetTopologyInfo();
        const uint32_t perf_cap = static_cast<uint32_t>(
            std::max<int32_t>(eng::os::ComputeSafeNormalWorkerCap(topo), 2));
        const auto rec = eng::os::RecommendOptimalWorkers(topo, 64u, 32u);
        const uint32_t total_norm = std::max<uint32_t>(rec.normal_workers, 2u);
        if (eng::os::IsAsymmetricTopology() && !topo.is_wine_proton && topo.bg_cpu_set_count > 0u) {
            const uint32_t p_workers = std::min<uint32_t>(total_norm, perf_cap);
            const uint32_t e_workers = (total_norm > p_workers) ? (total_norm - p_workers) : 0u;
            p_cores = std::clamp<uint32_t>(p_workers + 1u, 1u, kMaxStaticWorkers);
            e_cores = std::min<uint32_t>(e_workers, kMaxStaticWorkers - p_cores);
        } else {
            p_cores = std::clamp<uint32_t>(total_norm + 1u, 1u, kMaxStaticWorkers);
            e_cores = 0u;
        }
    }
    SyncDispatcherPoolSplit(p_cores, e_cores);
}

template <typename Site>
__forceinline void RefreshPoolSplitLocked(Site& site) noexcept {
    const uint32_t e_spd = g_tier_speed_model.SpeedQ8(algo_core::CoreTier::ECoreL3);
    const auto mode = g_lpt_shadow_steal.load(std::memory_order_acquire)
        ? ckit::sched::DispatchMode::StaticShadowSteal
        : ckit::sched::DispatchMode::DynamicDualEnd;
    site.disp.SetDispatchMode(mode);

    uint32_t p_slots = 0u;
    uint32_t e_slots = 0u;
    if (g_lpt_ctx.get_pool_split_fn) {
        g_lpt_ctx.get_pool_split_fn(p_slots, e_slots);
        p_slots = std::clamp<uint32_t>(p_slots, 1u, kMaxStaticWorkers);
        e_slots = std::min<uint32_t>(e_slots, kMaxStaticWorkers - p_slots);
        PublishPoolSplit(p_slots, e_slots);
    } else {
        const uint64_t ps = g_lpt_pool_state.load(std::memory_order_acquire);
        p_slots = std::max<uint32_t>(static_cast<uint32_t>(ps & 0xFFFFu), 1u);
        e_slots = static_cast<uint32_t>((ps >> 16) & 0xFFFFu);
    }
    site.disp.SetHeteroConfig(p_slots, e_slots, e_spd);
}

template <typename Site>
__forceinline bool BeginLptDispatch(Site& site,
                                    uint32_t n,
                                    uintptr_t capture_token,
                                    const uintptr_t* keys) noexcept {
    bool expected = false;
    if (!site.gate.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return false;
    }
    RefreshPoolSplitLocked(site);
    site.p_entered.store(0u, std::memory_order_relaxed);
    if (!site.disp.BeginDispatch(n, capture_token, keys)) {
        site.gate.store(false, std::memory_order_release);
        return false;
    }
    return true;
}

__forceinline uint32_t AllocGenSlot(std::atomic<uint64_t>& gen_next, uint32_t gen) noexcept {
    uint64_t cur = gen_next.load(std::memory_order_relaxed);
    for (;;) {
        const uint32_t cur_gen = static_cast<uint32_t>(cur >> 32);
        const uint32_t idx     = (cur_gen == gen) ? static_cast<uint32_t>(cur) : 0u;
        const uint64_t next    = (static_cast<uint64_t>(gen) << 32) | static_cast<uint64_t>(idx + 1u);
        if (gen_next.compare_exchange_weak(cur, next, std::memory_order_relaxed, std::memory_order_relaxed)) {
            return idx;
        }
    }
}

__forceinline uint32_t GetLptWorkerSlot(bool is_ecore) noexcept {
    static std::atomic<uint64_t> s_gen_next_p{ static_cast<uint64_t>(1u) << 32 };
    static std::atomic<uint64_t> s_gen_next_e{ static_cast<uint64_t>(1u) << 32 };
    thread_local uint32_t tl_slot  = 0xFFFFFFFFu;
    thread_local bool     tl_was_e = false;
    thread_local uint32_t tl_gen   = 0u;

    const uint64_t ps  = g_lpt_pool_state.load(std::memory_order_acquire);
    const uint32_t gen = static_cast<uint32_t>(ps >> 32);
    if (tl_slot == 0xFFFFFFFFu || tl_was_e != is_ecore || tl_gen != gen) {
        const uint32_t p = std::max<uint32_t>(static_cast<uint32_t>(ps & 0xFFFFu), 1u);
        const uint32_t e = static_cast<uint32_t>((ps >> 16) & 0xFFFFu);
        tl_was_e = is_ecore;
        tl_gen   = gen;
        if (!is_ecore || e == 0u) {
            tl_slot = AllocGenSlot(s_gen_next_p, gen) % p;
        } else {
            tl_slot = p + (AllocGenSlot(s_gen_next_e, gen) % e);
        }
    }
    return tl_slot;
}

template <typename Site>
__forceinline int32_t PopWorkerSlot(Site& site, bool from_tail) noexcept {
    if (!from_tail) {
        if (site.p_entered.load(std::memory_order_relaxed) == 0u) {
            site.p_entered.store(1u, std::memory_order_release);
        }
        if (site.disp.GetDispatchMode() == ckit::sched::DispatchMode::StaticShadowSteal) {
            return site.disp.PopForWorker(GetLptWorkerSlot(false), false);
        }
        return site.disp.PopHead();
    }
    if (site.disp.GetDispatchMode() == ckit::sched::DispatchMode::StaticShadowSteal) {
        const uint32_t wslot = GetLptWorkerSlot(true);
        int32_t slot = site.disp.PopForWorker(wslot, true);
        if (slot < 0 && site.p_entered.load(std::memory_order_acquire) == 0u) {
            slot = site.disp.PopForWorker(wslot, false);
        }
        return slot;
    }
    int32_t slot = site.disp.PopTail(true);
    if (slot < 0 && site.p_entered.load(std::memory_order_acquire) == 0u) {
        slot = site.disp.PopTail(false);
    }
    return slot;
}

__forceinline uint32_t WorkerSpeedQ8(bool from_tail) noexcept {
    return g_tier_speed_model.SpeedQ8(from_tail
        ? algo_core::CoreTier::ECoreL3
        : algo_core::CoreTier::PPhysPrimary);
}

__forceinline uint64_t SafeRdtscDelta(uint64_t t0) noexcept {
    const uint64_t t1 = __rdtsc();
    return (t1 > t0) ? (t1 - t0) : 1ULL;
}

template <typename Site>
__forceinline void RecordWorkerSlotCycles(Site& site,
                                          int32_t slot,
                                          uint64_t dt,
                                          bool from_tail,
                                          uint32_t spd_q8) noexcept {
    site.disp.RecordSlotCycles(slot, dt, spd_q8);
    if (from_tail && dt < 2000000000ULL) {
        const uint32_t est = site.disp.SlotEstCost(slot);
        if (est >= 4096u) {
            g_tier_speed_model.Observe(algo_core::CoreTier::ECoreL3, static_cast<uint64_t>(est), dt);
        }
    }
}

template <typename Site>
__forceinline bool RangeEligibleForLpt(const ParallelRange* range, const void* capture, uint32_t& out_n) noexcept {
    if (!range || !capture) return false;
    if (range->start != 0) return false;
    if (range->job_type == 3 || range->num_threads <= 1) return false;
    if (range->end < static_cast<int32_t>(Site::Dispatcher::kMinCount) ||
        range->end > static_cast<int32_t>(Site::Dispatcher::kMaxCount)) {
        return false;
    }
    out_n = static_cast<uint32_t>(range->end);
    return true;
}

template <typename Site>
struct DispatchGuard {
    Site& site;
    ~DispatchGuard() noexcept {
        site.disp.EndDispatch();
        site.gate.store(false, std::memory_order_release);
    }
};

__forceinline uintptr_t MixPtrToken(const uint8_t* a, const uint8_t* b) noexcept {
    return reinterpret_cast<uintptr_t>(a) ^
           (reinterpret_cast<uintptr_t>(b) * 0x9E3779B97F4A7C15ULL);
}

enum class LambdaAbiKind : uint8_t {
    Unknown   = 0u,
    TaskObj   = 1u,
    DirectCtx = 2u
};

LambdaAbiKind DetectLambdaAbi(uintptr_t lambda_addr) noexcept {
    if (!lambda_addr) return LambdaAbiKind::Unknown;
    uint8_t buf[0xB0]{};
    uint32_t len = 0xB0u;
    if (!eng::patch::SafeReadBytes(lambda_addr, buf, len)) {
        len = 0x60u;
        if (!eng::patch::SafeReadBytes(lambda_addr, buf, len)) {
            len = 0x40u;
            if (!eng::patch::SafeReadBytes(lambda_addr, buf, len)) {
                return LambdaAbiKind::Unknown;
            }
        }
    }

    uint16_t rcx_alias_mask = static_cast<uint16_t>(1u << 1u); // rcx = reg 1
    for (uint32_t m = 0u; m < len;) {
        const uint8_t* const p = buf + m;
        if (p[0] == 0xC3u || p[0] == 0xCCu) break;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p, static_cast<size_t>(len - m));
        if (ins.len == 0u || m + ins.len > len) break;

        if (p[0] == 0xF0u &&
            ((ins.len >= 3u && p[1] == 0x0Fu && p[2] == 0xC1u) ||
             (ins.len >= 4u && (p[1] & 0xF0u) == 0x40u && p[2] == 0x0Fu && p[3] == 0xC1u))) {
            return LambdaAbiKind::DirectCtx;
        }

        if (ins.opcode_off >= 1u && ins.modrm_off > ins.opcode_off) {
            const uint8_t rex = p[ins.opcode_off - 1u];
            const uint8_t op  = p[ins.opcode_off];
            if ((rex & 0xF8u) == 0x48u && (op == 0x8Bu || op == 0x89u)) {
                const uint8_t modrm = p[ins.modrm_off];
                const uint8_t mod   = (modrm >> 6) & 3u;
                const uint8_t reg   = static_cast<uint8_t>(((modrm >> 3) & 7u) | ((rex & 0x04u) ? 8u : 0u));
                const uint8_t rm    = static_cast<uint8_t>((modrm & 7u) | ((rex & 0x01u) ? 8u : 0u));
                if (mod == 3u) {
                    const uint8_t src = (op == 0x89u) ? reg : rm;
                    const uint8_t dst = (op == 0x89u) ? rm : reg;
                    if ((rcx_alias_mask & (1u << src)) != 0u) {
                        rcx_alias_mask |= static_cast<uint16_t>(1u << dst);
                    } else {
                        rcx_alias_mask &= static_cast<uint16_t>(~(1u << dst));
                    }
                } else if (op == 0x8Bu && !ins.has_rip_rel && ins.base_reg < 16u) {
                    const int32_t disp = (ins.disp_size > 0u) ? ins.disp32 : 0;
                    if (disp == 8 && (rcx_alias_mask & (1u << ins.base_reg)) != 0u) {
                        return LambdaAbiKind::TaskObj;
                    }
                    rcx_alias_mask &= static_cast<uint16_t>(~(1u << reg));
                }
            }
        }
        m += ins.len;
    }
    return LambdaAbiKind::Unknown;
}

bool DetectDirectCtxLambdaAbi(uintptr_t lambda_addr) noexcept {
    return DetectLambdaAbi(lambda_addr) == LambdaAbiKind::DirectCtx;
}

template <bool kDirectCtx, typename Site>
__forceinline void RunLptFallbackWorker(void* arg,
                                        Site& site,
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
    if (start != 0 || !site.disp.MatchesWorker(n, tok)) {
        orig_lm(arg);
        return;
    }

    const void* const cap_ptr = ctx + 0x28;
    const bool from_tail      = IsECoreWorker();
    const uint32_t spd_q8     = WorkerSpeedQ8(from_tail);
    for (;;) {
        const int32_t slot = PopWorkerSlot(site, from_tail);
        if (slot < 0) break;
        const uint32_t idx = site.disp.OriginalIndex(slot);
        const int32_t range_pair[2] = { static_cast<int32_t>(idx), static_cast<int32_t>(idx + 1u) };
        const uint64_t t0 = __rdtsc();
        fb(cap_ptr, range_pair);
        RecordWorkerSlotCycles(site, slot, SafeRdtscDelta(t0), from_tail, spd_q8);
    }
}

void __fastcall DetourParForAiUpdate(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_ai_update)>(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            void* const* const data = *reinterpret_cast<void* const* const*>(arr);
            uintptr_t* const keys   = data ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                }
                if (BeginLptDispatch(g_disp_ai_update, n, reinterpret_cast<uintptr_t>(arr), keys)) {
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
    if (start != 0 || !g_disp_ai_update.disp.MatchesWorker(n, tok)) {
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
        const uint32_t idx = g_disp_ai_update.disp.OriginalIndex(slot);
        void* const ai     = data[idx];
        const uint64_t t0  = __rdtsc();
        const void* const* vt = *reinterpret_cast<const void* const* const*>(ai);
        reinterpret_cast<FnAiV2>(vt[2])(ai);
        RecordWorkerSlotCycles(g_disp_ai_update, slot, SafeRdtscDelta(t0), from_tail, spd_q8);
    }
}

void __fastcall DetourParForCtryHourly(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_ctry_hourly)>(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            void* const* const data = *reinterpret_cast<void* const* const*>(arr);
            uintptr_t* const keys   = data ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                }
                if (BeginLptDispatch(g_disp_ctry_hourly, n, reinterpret_cast<uintptr_t>(arr), keys)) {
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
    if (start != 0 || !g_disp_ctry_hourly.disp.MatchesWorker(n, tok)) {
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
        const uint32_t idx = g_disp_ctry_hourly.disp.OriginalIndex(slot);
        void* const ctry   = data[idx];
        const uint64_t t0  = __rdtsc();
        g_fn_ctry_hourly_body(ctry, flag);
        RecordWorkerSlotCycles(g_disp_ctry_hourly, slot, SafeRdtscDelta(t0), from_tail, spd_q8);
    }
}

void __fastcall DetourParForCtryDaily(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_ctry_daily)>(range, capture, n) && g_lpt_ctx.off_gs_countries != 0u) {
        const uint8_t* const cap = *reinterpret_cast<const uint8_t* const*>(capture);
        if (cap) {
            const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(cap);
            const uint8_t* const gs      = *reinterpret_cast<const uint8_t* const*>(cap + 8);
            if (idx_arr && gs && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
                const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
                void* const* const countries  = *reinterpret_cast<void* const* const*>(gs + g_lpt_ctx.off_gs_countries);
                const int32_t ctry_cnt        = *reinterpret_cast<const int32_t*>(gs + g_lpt_ctx.off_gs_countries + 0x0Cu);
                uintptr_t* const keys         = (idx_data && countries && ctry_cnt > 0) ? t_lpt_keys_scratch.Get() : nullptr;
                if (keys) {
                    bool bounds_ok = true;
                    for (uint32_t i = 0u; i < n; ++i) {
                        const int32_t ci = idx_data[i];
                        if (ci < 0 || ci >= ctry_cnt) {
                            bounds_ok = false;
                            break;
                        }
                        keys[i] = reinterpret_cast<uintptr_t>(countries[ci]);
                    }
                    if (bounds_ok && BeginLptDispatch(g_disp_ctry_daily, n, reinterpret_cast<uintptr_t>(cap), keys)) {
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
    if (start != 0 || !g_disp_ctry_daily.disp.MatchesWorker(n, tok)) {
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
        const uint32_t idx = g_disp_ctry_daily.disp.OriginalIndex(slot);
        void* const ctry   = countries[idx_data[idx]];
        const uint64_t t0  = __rdtsc();
        g_fn_ctry_daily_body(ctry);
        RecordWorkerSlotCycles(g_disp_ctry_daily, slot, SafeRdtscDelta(t0), from_tail, spd_q8);
    }
}

void __fastcall DetourParForSupCtry(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_sup_ctry)>(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            void* const* const slots      = *reinterpret_cast<void* const* const*>(sys + 0x108);
            const int32_t slots_cnt       = *reinterpret_cast<const int32_t*>(sys + 0x108 + 0x0C);
            uintptr_t* const keys         = (idx_data && slots && slots_cnt > 0) ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                bool bounds_ok = true;
                for (uint32_t i = 0u; i < n; ++i) {
                    const int32_t si = idx_data[i];
                    if (si < 0 || si >= slots_cnt) {
                        bounds_ok = false;
                        break;
                    }
                    keys[i] = reinterpret_cast<uintptr_t>(slots[si]);
                }
                if (bounds_ok && BeginLptDispatch(g_disp_sup_ctry, n, MixPtrToken(idx_arr, sys), keys)) {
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
    if (start != 0 || !g_disp_sup_ctry.disp.MatchesWorker(n, MixPtrToken(idx_arr, sys))) {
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
        const uint32_t idx = g_disp_sup_ctry.disp.OriginalIndex(slot);
        void* const obj    = slots[idx_data[idx]];
        const uint64_t t0  = __rdtsc();
        if (obj) g_fn_sup_ctry_body(obj);
        RecordWorkerSlotCycles(g_disp_sup_ctry, slot, SafeRdtscDelta(t0), from_tail, spd_q8);
    }
}

void __fastcall DetourParForSupNonLocal(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_sup_nonlocal)>(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data   = *reinterpret_cast<const int32_t* const*>(idx_arr);
            const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(sys + 0x120);
            uintptr_t* const keys           = (idx_data && nodes_base) ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(nodes_base) +
                              static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) * 0x320ULL;
                }
                if (BeginLptDispatch(g_disp_sup_nonlocal, n, MixPtrToken(idx_arr, sys), keys)) {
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
    if (RangeEligibleForLpt<decltype(g_disp_ctry_daily2)>(range, capture, n) && g_lpt_ctx.off_gs_countries != 0u) {
        const uint8_t* const cap = *reinterpret_cast<const uint8_t* const*>(capture);
        if (cap) {
            const uint8_t* const gs      = *reinterpret_cast<const uint8_t* const*>(cap);
            const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(cap + 0x10);
            if (gs && idx_arr && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
                const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
                void* const* const countries  = *reinterpret_cast<void* const* const*>(gs + g_lpt_ctx.off_gs_countries);
                const int32_t ctry_cnt        = *reinterpret_cast<const int32_t*>(gs + g_lpt_ctx.off_gs_countries + 0x0Cu);
                uintptr_t* const keys         = (idx_data && countries && ctry_cnt > 0) ? t_lpt_keys_scratch.Get() : nullptr;
                if (keys) {
                    bool bounds_ok = true;
                    for (uint32_t i = 0u; i < n; ++i) {
                        const int32_t ci = idx_data[i];
                        if (ci < 0 || ci >= ctry_cnt) {
                            bounds_ok = false;
                            break;
                        }
                        keys[i] = reinterpret_cast<uintptr_t>(countries[ci]);
                    }
                    if (bounds_ok && BeginLptDispatch(g_disp_ctry_daily2, n, reinterpret_cast<uintptr_t>(cap), keys)) {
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
    if (RangeEligibleForLpt<decltype(g_disp_active_ctry)>(range, capture, n)) {
        const uint8_t* const cap = *reinterpret_cast<const uint8_t* const*>(capture);
        if (cap) {
            const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(cap);
            if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
                void* const* const data = *reinterpret_cast<void* const* const*>(arr);
                uintptr_t* const keys   = data ? t_lpt_keys_scratch.Get() : nullptr;
                if (keys) {
                    for (uint32_t i = 0u; i < n; ++i) {
                        keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                    }
                    if (BeginLptDispatch(g_disp_active_ctry, n, reinterpret_cast<uintptr_t>(cap), keys)) {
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
    if (RangeEligibleForLpt<decltype(g_disp_trade_p2)>(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(arr);
            uintptr_t* const keys     = data ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = *reinterpret_cast<const uintptr_t*>(data + static_cast<size_t>(i) * 24u + 0x10u);
                }
                if (BeginLptDispatch(g_disp_trade_p2, n, reinterpret_cast<uintptr_t>(arr), keys)) {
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

void __fastcall DetourParForTradeP1(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    if (!range || range->start == range->end) {
        g_orig_parfor_trade_p1(range, capture, mgr, dep, dbg);
        return;
    }
    hoi4_accel::ScopedTradeTiBitmatrix ti_bm_guard{};
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_trade_p1)>(range, capture, n)) {
        const uint8_t* const arr     = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const out_arr = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (arr && out_arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            const uintptr_t* const ptrs = *reinterpret_cast<const uintptr_t* const*>(arr);
            uintptr_t* const keys       = ptrs ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = ptrs[i];
                }
                if (BeginLptDispatch(g_disp_trade_p1, n, MixPtrToken(arr, out_arr), keys)) {
                    g_trade_lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
                    DispatchGuard guard{ g_disp_trade_p1 };
                    g_orig_parfor_trade_p1(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_trade_p1(range, capture, mgr, dep, dbg);
}

template <bool kDirectCtx>
void __fastcall DetourLambdaTradeP1(void* arg) {
    const uint8_t* const ctx = kDirectCtx
        ? reinterpret_cast<const uint8_t*>(arg)
        : *reinterpret_cast<const uint8_t* const*>(reinterpret_cast<const uint8_t*>(arg) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = MixPtrToken(
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x28),
        *reinterpret_cast<const uint8_t* const*>(ctx + 0x30));
    if (start != 0 || !g_disp_trade_p1.disp.MatchesWorker(n, tok)) {
        g_orig_lambda_trade_p1(arg);
        return;
    }

    void* const cap_ptr   = const_cast<uint8_t*>(ctx + 0x28);
    const bool from_tail  = IsECoreWorker();
    const uint32_t spd_q8 = WorkerSpeedQ8(from_tail);
    hoi4_accel::ScopedTradeScanWorkerBatch batch_guard(cap_ptr);
    for (;;) {
        const int32_t slot = PopWorkerSlot(g_disp_trade_p1, from_tail);
        if (slot < 0) break;
        const int32_t idx = static_cast<int32_t>(g_disp_trade_p1.disp.OriginalIndex(slot));
        const int32_t pair[2] = { idx, idx + 1 };
        const uint64_t t0 = __rdtsc();
        g_fb_trade_p1(cap_ptr, pair);
        RecordWorkerSlotCycles(g_disp_trade_p1, slot, SafeRdtscDelta(t0), from_tail, spd_q8);
    }
}

void __fastcall DetourParForSupScore(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_sup_score)>(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (arr && sys && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            const uint8_t* const data = *reinterpret_cast<const uint8_t* const*>(arr);
            uintptr_t* const keys     = data ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data + static_cast<size_t>(i) * 0xD8u);
                }
                if (BeginLptDispatch(g_disp_sup_score, n, MixPtrToken(arr, sys), keys)) {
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

void __fastcall DetourParForSupRail(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_sup_rail)>(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            uintptr_t* const keys         = idx_data ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) + 1ULL;
                }
                if (BeginLptDispatch(g_disp_sup_rail, n, MixPtrToken(idx_arr, sys), keys)) {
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
    if (RangeEligibleForLpt<decltype(g_disp_ai_update_v3)>(range, capture, n)) {
        const uint8_t* const arr = *reinterpret_cast<const uint8_t* const*>(capture);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x0C) >= static_cast<int32_t>(n)) {
            void* const* const data = *reinterpret_cast<void* const* const*>(arr);
            uintptr_t* const keys   = data ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(data[i]);
                }
                if (BeginLptDispatch(g_disp_ai_update_v3, n, reinterpret_cast<uintptr_t>(arr), keys)) {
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
    if (start != 0 || !g_disp_ai_update_v3.disp.MatchesWorker(n, tok)) {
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
        const uint32_t idx = g_disp_ai_update_v3.disp.OriginalIndex(slot);
        void* const ai     = data[idx];
        const uint64_t t0  = __rdtsc();
        const void* const* vt = *reinterpret_cast<const void* const* const*>(ai);
        reinterpret_cast<FnAiV2>(vt[3])(ai);
        RecordWorkerSlotCycles(g_disp_ai_update_v3, slot, SafeRdtscDelta(t0), from_tail, spd_q8);
    }
}

void __fastcall DetourParForSupConsumer(
    ParallelRange* range, const void* capture, void* mgr, void* dep, const void* dbg) {
    uint32_t n = 0u;
    if (RangeEligibleForLpt<decltype(g_disp_sup_consumer)>(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data   = *reinterpret_cast<const int32_t* const*>(idx_arr);
            const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(sys + 0x120);
            uintptr_t* const keys           = (idx_data && nodes_base) ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(nodes_base) +
                              static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) * 0x320ULL;
                }
                if (BeginLptDispatch(g_disp_sup_consumer, n, MixPtrToken(idx_arr, sys), keys)) {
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
    if (RangeEligibleForLpt<decltype(g_disp_sup_prov)>(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            uintptr_t* const keys         = idx_data ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) + 1ULL;
                }
                if (BeginLptDispatch(g_disp_sup_prov, n, MixPtrToken(idx_arr, sys), keys)) {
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
    if (RangeEligibleForLpt<decltype(g_disp_sup_hub)>(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data   = *reinterpret_cast<const int32_t* const*>(idx_arr);
            const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(sys + 0x120);
            uintptr_t* const keys           = (idx_data && nodes_base) ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                for (uint32_t i = 0u; i < n; ++i) {
                    keys[i] = reinterpret_cast<uintptr_t>(nodes_base) +
                              static_cast<uintptr_t>(static_cast<uint32_t>(idx_data[i])) * 0x320ULL;
                }
                if (BeginLptDispatch(g_disp_sup_hub, n, MixPtrToken(idx_arr, sys), keys)) {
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
    if (RangeEligibleForLpt<decltype(g_disp_sup_ctry2)>(range, capture, n)) {
        const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(capture);
        const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(
            reinterpret_cast<const uint8_t*>(capture) + 8);
        if (idx_arr && sys && *reinterpret_cast<const int32_t*>(idx_arr + 0x0C) >= static_cast<int32_t>(n)) {
            const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
            void* const* const slots      = *reinterpret_cast<void* const* const*>(sys + 0x108);
            const int32_t slots_cnt       = *reinterpret_cast<const int32_t*>(sys + 0x108 + 0x0C);
            uintptr_t* const keys         = (idx_data && slots && slots_cnt > 0) ? t_lpt_keys_scratch.Get() : nullptr;
            if (keys) {
                bool bounds_ok = true;
                for (uint32_t i = 0u; i < n; ++i) {
                    const int32_t si = idx_data[i];
                    if (si < 0 || si >= slots_cnt) {
                        bounds_ok = false;
                        break;
                    }
                    keys[i] = reinterpret_cast<uintptr_t>(slots[si]);
                }
                if (bounds_ok && BeginLptDispatch(g_disp_sup_ctry2, n, MixPtrToken(idx_arr, sys), keys)) {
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
    const LambdaAbiKind abi = DetectLambdaAbi(lm_addr);
    if (abi == LambdaAbiKind::Unknown) {
        return false;
    }
    void* const lm_detour = (abi == LambdaAbiKind::DirectCtx) ? lm_detour_direct_ctx : lm_detour_task_obj;
    const size_t pf_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(pf_addr), 24, 14);
    const size_t lm_abs = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(lm_addr), 24, 14);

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

}

bool InitLptSched(uintptr_t host_base, const LptSchedContext& ctx) {
    g_lpt_ctx = ctx;
    ConfigureDispatchersFromTopology();
    SetLptDispatchMode(ctx.static_shadow_steal);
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

    if (s.rva_trade_eligible_scan && s.rva_parfor_trade_p1 && s.rva_lambda_trade_p1) {
        g_fb_trade_p1 = reinterpret_cast<FnParForFallback>(host_base + s.rva_trade_eligible_scan);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_TradeP1", s.rva_parfor_trade_p1, s.near_parfor_trade_p1,
                           reinterpret_cast<void*>(&DetourParForTradeP1), reinterpret_cast<void**>(&g_orig_parfor_trade_p1),
                           "HOI4_LPT_Lambda_TradeP1", s.rva_lambda_trade_p1, s.near_lambda_trade_p1,
                           reinterpret_cast<void*>(&DetourLambdaTradeP1<false>),
                           reinterpret_cast<void*>(&DetourLambdaTradeP1<true>),
                           reinterpret_cast<void**>(&g_orig_lambda_trade_p1))) {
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
    g_tier_speed_model.Reset();
    ApplyToAllDispatchers([](auto& site) noexcept {
        bool expected = false;
        if (site.gate.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            site.disp.ResetHistoryIfIdle();
            site.gate.store(false, std::memory_order_release);
        }
    });
}

void SetLptDispatchMode(bool use_static_shadow_steal) noexcept {
    g_lpt_shadow_steal.store(use_static_shadow_steal, std::memory_order_release);
    const auto mode = use_static_shadow_steal
        ? ckit::sched::DispatchMode::StaticShadowSteal
        : ckit::sched::DispatchMode::DynamicDualEnd;
    ApplyToAllDispatchers([mode](auto& site) noexcept {
        bool expected = false;
        if (site.gate.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            site.disp.SetDispatchMode(mode);
            site.gate.store(false, std::memory_order_release);
        }
    });
}

bool IsLptStaticShadowStealEnabled() noexcept {
    return g_lpt_shadow_steal.load(std::memory_order_acquire);
}

LptSchedStats GetLptSchedStats() noexcept {
    LptSchedStats st{};
    st.hooks_installed      = g_lpt_hooks_installed;
    st.sites_active         = g_lpt_sites_active;
    st.trade_lpt_dispatches = g_trade_lpt_dispatches.load(std::memory_order_relaxed);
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

    {
        alignas(16) uint8_t code_task_obj_rexw[0x60];
        std::memset(code_task_obj_rexw, 0x90, sizeof(code_task_obj_rexw));
        code_task_obj_rexw[0] = 0x48u; code_task_obj_rexw[1] = 0x8Bu; code_task_obj_rexw[2] = 0x79u; code_task_obj_rexw[3] = 0x08u;
        code_task_obj_rexw[8] = 0xF0u; code_task_obj_rexw[9] = 0x0Fu; code_task_obj_rexw[10] = 0xC1u; code_task_obj_rexw[11] = 0x1Fu;

        alignas(16) uint8_t code_task_obj_rexwr[0x60];
        std::memset(code_task_obj_rexwr, 0x90, sizeof(code_task_obj_rexwr));
        code_task_obj_rexwr[0] = 0x4Cu; code_task_obj_rexwr[1] = 0x8Bu; code_task_obj_rexwr[2] = 0x71u; code_task_obj_rexwr[3] = 0x08u;
        code_task_obj_rexwr[8] = 0xF0u; code_task_obj_rexwr[9] = 0x41u; code_task_obj_rexwr[10] = 0x0Fu; code_task_obj_rexwr[11] = 0xC1u; code_task_obj_rexwr[12] = 0x1Eu;

        alignas(16) uint8_t code_direct_ctx[0x60];
        std::memset(code_direct_ctx, 0x90, sizeof(code_direct_ctx));
        code_direct_ctx[0] = 0x48u; code_direct_ctx[1] = 0x89u; code_direct_ctx[2] = 0xCBu;
        code_direct_ctx[8] = 0xF0u; code_direct_ctx[9] = 0x41u; code_direct_ctx[10] = 0x0Fu; code_direct_ctx[11] = 0xC1u; code_direct_ctx[12] = 0x00u;

        alignas(16) uint8_t code_alias_task_obj[0x60];
        std::memset(code_alias_task_obj, 0x90, sizeof(code_alias_task_obj));
        code_alias_task_obj[0] = 0x48u; code_alias_task_obj[1] = 0x89u; code_alias_task_obj[2] = 0xCBu; // mov rbx, rcx
        code_alias_task_obj[3] = 0x48u; code_alias_task_obj[4] = 0x8Bu; code_alias_task_obj[5] = 0x7Bu; code_alias_task_obj[6] = 0x08u; // mov rdi, [rbx+8]
        code_alias_task_obj[8] = 0xF0u; code_alias_task_obj[9] = 0x0Fu; code_alias_task_obj[10] = 0xC1u; code_alias_task_obj[11] = 0x1Fu;

        alignas(16) uint8_t code_unknown[0x60];
        std::memset(code_unknown, 0x90, sizeof(code_unknown));
        code_unknown[4] = 0xC3u;

        if (DetectDirectCtxLambdaAbi(reinterpret_cast<uintptr_t>(code_task_obj_rexw)) ||
            DetectDirectCtxLambdaAbi(reinterpret_cast<uintptr_t>(code_task_obj_rexwr)) ||
            DetectDirectCtxLambdaAbi(reinterpret_cast<uintptr_t>(code_alias_task_obj)) ||
            DetectLambdaAbi(reinterpret_cast<uintptr_t>(code_alias_task_obj)) != LambdaAbiKind::TaskObj ||
            DetectLambdaAbi(reinterpret_cast<uintptr_t>(code_unknown)) != LambdaAbiKind::Unknown ||
            !DetectDirectCtxLambdaAbi(reinterpret_cast<uintptr_t>(code_direct_ctx))) {
            printf("[FAIL] LptSched DetectDirectCtxLambdaAbi classification mismatch\n");
            return false;
        }
    }

    {
        static_assert(LptDispatcher::kSlotMetricsStride == 64u, "LPT SlotMetrics must be 64B-padded");
        static_assert(sizeof(algo_core::OnlineTierSpeedModel) >= 512u, "OnlineTierSpeedModel tiers must be 64B-isolated");
        const bool saved_shadow_mode = IsLptStaticShadowStealEnabled();
        ConfigureDispatchersFromTopology();
        if ((g_lpt_pool_state.load(std::memory_order_acquire) & 0xFFFFu) == 0u) {
            printf("[FAIL] LptSched topology p_cores resolved to 0\n");
            return false;
        }
        SetLptDispatchMode(true);
        if (!IsLptStaticShadowStealEnabled() ||
            g_disp_ctry_hourly.disp.GetDispatchMode() != ckit::sched::DispatchMode::StaticShadowSteal) {
            SetLptDispatchMode(saved_shadow_mode);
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
            SetLptDispatchMode(saved_shadow_mode);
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
            SetLptDispatchMode(saved_shadow_mode);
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

        for (uint32_t i = 0u; i < kM; ++i) {
            if (hits[i].load(std::memory_order_relaxed) != 1u) {
                SetLptDispatchMode(saved_shadow_mode);
                printf("[FAIL] LptSched StaticShadowSteal exact-once violation at idx=%u hits=%u\n",
                       i, hits[i].load(std::memory_order_relaxed));
                return false;
            }
        }

        static std::atomic<uint32_t> s_ss_seen[32]{};
        static std::atomic<uint32_t> s_split_calls{0u};
        for (auto& x : s_ss_seen) x.store(0u);
        s_split_calls.store(0u);

        struct MockCtrySS { uint32_t id; };
        MockCtrySS objs[32]{};
        void* ptrs[32]{};
        for (uint32_t i = 0u; i < 32u; ++i) { objs[i].id = i; ptrs[i] = &objs[i]; }
        struct MockArrSS { void** data; int32_t cap; int32_t size; };
        MockArrSS arr{ ptrs, 32, 32 };
        struct MockCapSS { MockArrSS* arr; int32_t flag; };
        MockCapSS cap{ &arr, 3 };
        struct MockJobCtxSS {
            int32_t       cur;
            int32_t       pad;
            ParallelRange range;
            MockArrSS*    arr;
            int32_t       flag;
        };
        struct MockTaskSS { void* vtable; MockJobCtxSS* ctx; };

        const auto saved_ctx  = g_lpt_ctx;
        const auto saved_pf   = g_orig_parfor_ctry_hourly;
        const auto saved_lm   = g_orig_lambda_ctry_hourly;
        const auto saved_body = g_fn_ctry_hourly_body;

        static thread_local bool tl_ecore_ss = false;
        g_lpt_ctx.is_ecore_fn = +[]() noexcept -> bool { return tl_ecore_ss; };
        g_lpt_ctx.get_pool_split_fn = +[](uint32_t& out_p, uint32_t& out_e) noexcept {
            s_split_calls.fetch_add(1u, std::memory_order_relaxed);
            out_p = 3u;
            out_e = 2u;
        };
        g_fn_ctry_hourly_body = +[](void* c, int32_t) noexcept {
            const uint32_t id = static_cast<MockCtrySS*>(c)->id;
            if (id < 32u) s_ss_seen[id].fetch_add(1u, std::memory_order_relaxed);
        };
        g_orig_parfor_ctry_hourly = +[](ParallelRange* r, const void* c, void*, void*, const void*) noexcept {
            const auto* mc = static_cast<const MockCapSS*>(c);
            MockJobCtxSS jctx{};
            jctx.range = *r;
            jctx.arr   = mc->arr;
            jctx.flag  = mc->flag;
            MockTaskSS task{ nullptr, &jctx };
            std::thread t1([&]() { tl_ecore_ss = false; DetourLambdaCtryHourly<false>(&task); });
            std::thread t2([&]() { tl_ecore_ss = false; DetourLambdaCtryHourly<false>(&task); });
            std::thread t3([&]() { tl_ecore_ss = true;  DetourLambdaCtryHourly<false>(&task); });
            std::thread t4([&]() { tl_ecore_ss = true;  DetourLambdaCtryHourly<false>(&task); });
            t1.join(); t2.join(); t3.join(); t4.join();
        };

        ParallelRange rng{};
        rng.start = 0; rng.end = 32; rng.num_threads = 4; rng.step = 1; rng.job_type = 2;
        DetourParForCtryHourly(&rng, &cap, nullptr, nullptr, nullptr);

        g_lpt_ctx                 = saved_ctx;
        g_orig_parfor_ctry_hourly = saved_pf;
        g_orig_lambda_ctry_hourly = saved_lm;
        g_fn_ctry_hourly_body     = saved_body;
        ResetLptSchedHistory();
        SetLptDispatchMode(saved_shadow_mode);

        bool ss_ok = (s_split_calls.load() >= 1u);
        for (uint32_t i = 0u; i < 32u; ++i) {
            if (s_ss_seen[i].load() != 1u) ss_ok = false;
        }
        if (!ss_ok) {
            printf("[FAIL] LptSched StaticShadowSteal E2E CountryHourly + RefreshPoolSplit failed\n");
            return false;
        }
    }

    // E-BUG-12 + E-BUG-20 regression tests: all-E-core worker pool must never drop heavy items,
    // and ResetLptSchedHistory must reset OnlineTierSpeedModel.
    {
        const bool saved_mode = IsLptStaticShadowStealEnabled();
        for (int mode_idx = 0; mode_idx < 2; ++mode_idx) {
            const bool use_ss = (mode_idx == 1);
            SetLptDispatchMode(use_ss);
            PublishPoolSplit(4u, 2u);
            auto test_site = std::make_unique<GuardedLptSite<LptDispatcherCountry>>();
            constexpr uint32_t kItems = 24u;
            uintptr_t keys[kItems]{};
            for (uint32_t i = 0u; i < kItems; ++i) keys[i] = 0x500000ULL + static_cast<uintptr_t>(i) * 64ULL;

            // Warm up with heavy costs so PassesMakespanGuard rejects items for E-cores.
            if (!BeginLptDispatch(*test_site, kItems, 0x7771u, keys)) {
                SetLptDispatchMode(saved_mode);
                ConfigureDispatchersFromTopology();
                return false;
            }
            {
                DispatchGuard g{ *test_site };
                for (;;) {
                    const int32_t s = PopWorkerSlot(*test_site, false);
                    if (s < 0) break;
                    const uint32_t orig = test_site->disp.OriginalIndex(s);
                    test_site->disp.RecordSlotCycles(s, (orig < 4u) ? 5000000ULL : 10000ULL);
                }
            }

            // Now run round 2 with ONLY E-core workers (from_tail == true on every thread).
            std::atomic<uint32_t> hits[kItems]{};
            if (!BeginLptDispatch(*test_site, kItems, 0x7772u, keys)) {
                SetLptDispatchMode(saved_mode);
                ConfigureDispatchersFromTopology();
                return false;
            }
            {
                DispatchGuard g{ *test_site };
                std::vector<std::thread> e_threads;
                for (int t = 0; t < 3; ++t) {
                    e_threads.emplace_back([&]() {
                        for (;;) {
                            const int32_t s = PopWorkerSlot(*test_site, true);
                            if (s < 0) break;
                            const uint32_t orig = test_site->disp.OriginalIndex(s);
                            hits[orig].fetch_add(1u, std::memory_order_relaxed);
                            RecordWorkerSlotCycles(*test_site, s, 20000ULL, true, 159u);
                        }
                    });
                }
                for (auto& th : e_threads) th.join();
            }
            for (uint32_t i = 0u; i < kItems; ++i) {
                if (hits[i].load(std::memory_order_relaxed) != 1u) {
                    SetLptDispatchMode(saved_mode);
                    ConfigureDispatchersFromTopology();
                    printf("[FAIL] LptSched all-E-core drain dropped/duped item %u (mode=%d hits=%u)\n",
                           i, mode_idx, hits[i].load(std::memory_order_relaxed));
                    return false;
                }
            }
        }
        SetLptDispatchMode(saved_mode);
        ConfigureDispatchersFromTopology();

        g_tier_speed_model.Observe(algo_core::CoreTier::ECoreL3, 10000ULL, 30000ULL);
        ResetLptSchedHistory();
        if (g_tier_speed_model.ObservationCount(algo_core::CoreTier::ECoreL3) != 0u) {
            printf("[FAIL] ResetLptSchedHistory did not reset g_tier_speed_model\n");
            return false;
        }
    }

    printf("[PASS] LptSched SDK unit tests (DualEndLptDispatcher<4096> exact-once P/E, EWMA LPT sort, nested fallback, ABI auto-detect, CountryHourly & SupRail direct-ctx E2E, topology + StaticShadowSteal + all-E-core drain)\n");
    return true;
}

}
