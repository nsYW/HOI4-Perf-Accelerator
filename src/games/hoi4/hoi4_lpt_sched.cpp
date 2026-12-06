#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>

#include "hoi4_lpt_sched.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "dual_end_lpt.h"

#include <atomic>
#include <cstdio>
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
using FnCtryHourlyBody  = void(__fastcall*)(void* ctry, int32_t flag);
using FnCtryDailyBody   = void(__fastcall*)(void* ctry);
using FnSupCtryBody     = void(__fastcall*)(void* sup_obj);
using FnAiV2            = void(__fastcall*)(void* ai_obj);

using LptDispatcher = ckit::sched::DualEndLptDispatcher<1024u, 9u>;

LptSchedContext g_lpt_ctx{};
uint32_t        g_lpt_hooks_installed = 0u;
uint32_t        g_lpt_sites_active    = 0u;

LptDispatcher   g_disp_ai_update{};
LptDispatcher   g_disp_ctry_hourly{};
LptDispatcher   g_disp_ctry_daily{};
LptDispatcher   g_disp_sup_ctry{};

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

__forceinline bool IsECoreWorker() noexcept {
    return g_lpt_ctx.is_ecore_fn ? g_lpt_ctx.is_ecore_fn() : false;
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

__forceinline uintptr_t MixSupCtryToken(const uint8_t* idx_arr, const uint8_t* sys) noexcept {
    return reinterpret_cast<uintptr_t>(idx_arr) ^
           (reinterpret_cast<uintptr_t>(sys) * 0x9E3779B97F4A7C15ULL);
}

// -----------------------------------------------------------------------------
// Site 1: AIUpdate ParallelFor (capture+0x00 = CPdxArray<CCountryAI*>*)
// -----------------------------------------------------------------------------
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

void __fastcall DetourLambdaAiUpdate(void* task_obj) {
    const uint8_t* const ctx = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task_obj) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !g_disp_ai_update.MatchesWorker(n, tok)) {
        g_orig_lambda_ai_update(task_obj);
        return;
    }

    const uint8_t* const arr = reinterpret_cast<const uint8_t*>(tok);
    void* const* const data  = *reinterpret_cast<void* const* const*>(arr);
    const bool from_tail     = IsECoreWorker();
    for (;;) {
        const int32_t slot = g_disp_ai_update.PopSlot(from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_ai_update.OriginalIndex(slot);
        void* const ai     = data[idx];
        const uint64_t t0  = __rdtsc();
        const void* const* vt = *reinterpret_cast<const void* const* const*>(ai);
        reinterpret_cast<FnAiV2>(vt[2])(ai);
        g_disp_ai_update.RecordSlotCycles(slot, __rdtsc() - t0);
    }
}

// -----------------------------------------------------------------------------
// Site 2: CountryHourly ParallelFor (capture+0x00 = CPdxArray<CCountry*>*, +0x08 = flag)
// -----------------------------------------------------------------------------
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

void __fastcall DetourLambdaCtryHourly(void* task_obj) {
    const uint8_t* const ctx = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task_obj) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !g_disp_ctry_hourly.MatchesWorker(n, tok)) {
        g_orig_lambda_ctry_hourly(task_obj);
        return;
    }

    const uint8_t* const arr = reinterpret_cast<const uint8_t*>(tok);
    void* const* const data  = *reinterpret_cast<void* const* const*>(arr);
    const int32_t flag       = *reinterpret_cast<const int32_t*>(ctx + 0x30);
    const bool from_tail     = IsECoreWorker();
    for (;;) {
        const int32_t slot = g_disp_ctry_hourly.PopSlot(from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_ctry_hourly.OriginalIndex(slot);
        void* const ctry   = data[idx];
        const uint64_t t0  = __rdtsc();
        g_fn_ctry_hourly_body(ctry, flag);
        g_disp_ctry_hourly.RecordSlotCycles(slot, __rdtsc() - t0);
    }
}

// -----------------------------------------------------------------------------
// Site 3: CountryDaily ParallelFor (capture+0x00 = DailyCap*{idx_arr*, gs*})
// -----------------------------------------------------------------------------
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

void __fastcall DetourLambdaCtryDaily(void* task_obj) {
    const uint8_t* const ctx = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task_obj) + 8);
    const int32_t   start = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t  n     = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uintptr_t tok   = *reinterpret_cast<const uintptr_t*>(ctx + 0x28);
    if (start != 0 || !g_disp_ctry_daily.MatchesWorker(n, tok)) {
        g_orig_lambda_ctry_daily(task_obj);
        return;
    }

    const uint8_t* const cap      = reinterpret_cast<const uint8_t*>(tok);
    const uint8_t* const idx_arr  = *reinterpret_cast<const uint8_t* const*>(cap);
    const uint8_t* const gs       = *reinterpret_cast<const uint8_t* const*>(cap + 8);
    const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
    void* const* const countries  = *reinterpret_cast<void* const* const*>(gs + g_lpt_ctx.off_gs_countries);
    const bool from_tail          = IsECoreWorker();
    for (;;) {
        const int32_t slot = g_disp_ctry_daily.PopSlot(from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_ctry_daily.OriginalIndex(slot);
        void* const ctry   = countries[idx_data[idx]];
        const uint64_t t0  = __rdtsc();
        g_fn_ctry_daily_body(ctry);
        g_disp_ctry_daily.RecordSlotCycles(slot, __rdtsc() - t0);
    }
}

// -----------------------------------------------------------------------------
// Site 4: SupplyPerCountry ParallelFor (capture+0x00 = idx_arr*, +0x08 = CSupplySys*)
// -----------------------------------------------------------------------------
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
                if (bounds_ok && g_disp_sup_ctry.BeginDispatch(n, MixSupCtryToken(idx_arr, sys), keys)) {
                    DispatchGuard guard{ g_disp_sup_ctry };
                    g_orig_parfor_sup_ctry(range, capture, mgr, dep, dbg);
                    return;
                }
            }
        }
    }
    g_orig_parfor_sup_ctry(range, capture, mgr, dep, dbg);
}

void __fastcall DetourLambdaSupCtry(void* task_obj) {
    const uint8_t* const ctx     = *reinterpret_cast<const uint8_t* const*>(
        reinterpret_cast<const uint8_t*>(task_obj) + 8);
    const int32_t        start   = *reinterpret_cast<const int32_t*>(ctx + 0x14);
    const uint32_t       n       = *reinterpret_cast<const uint32_t*>(ctx + 0x18);
    const uint8_t* const idx_arr = *reinterpret_cast<const uint8_t* const*>(ctx + 0x28);
    const uint8_t* const sys     = *reinterpret_cast<const uint8_t* const*>(ctx + 0x30);
    if (start != 0 || !g_disp_sup_ctry.MatchesWorker(n, MixSupCtryToken(idx_arr, sys))) {
        g_orig_lambda_sup_ctry(task_obj);
        return;
    }

    const int32_t* const idx_data = *reinterpret_cast<const int32_t* const*>(idx_arr);
    void* const* const slots      = *reinterpret_cast<void* const* const*>(sys + 0x108);
    const bool from_tail          = IsECoreWorker();
    for (;;) {
        const int32_t slot = g_disp_sup_ctry.PopSlot(from_tail);
        if (slot < 0) break;
        const uint32_t idx = g_disp_sup_ctry.OriginalIndex(slot);
        void* const obj    = slots[idx_data[idx]];
        const uint64_t t0  = __rdtsc();
        if (obj) g_fn_sup_ctry_body(obj);
        g_disp_sup_ctry.RecordSlotCycles(slot, __rdtsc() - t0);
    }
}

bool InstallLptPair(uintptr_t host_base,
                    const char* pf_name, uint32_t pf_rva, uint8_t pf_near, void* pf_detour, void** pf_orig,
                    const char* lm_name, uint32_t lm_rva, uint8_t lm_near, void* lm_detour, void** lm_orig) noexcept {
    if (!pf_rva || pf_near < 5u || !lm_rva || lm_near < 5u) return false;
    const uintptr_t pf_addr = host_base + pf_rva;
    const uintptr_t lm_addr = host_base + lm_rva;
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
    const auto& s = hoi4_sigs::g_sigs;
    bool any = false;

    if (InstallLptPair(host_base,
                       "HOI4_LPT_ParFor_AIUpdate", s.rva_parfor_ai_update, s.near_parfor_ai_update,
                       reinterpret_cast<void*>(&DetourParForAiUpdate), reinterpret_cast<void**>(&g_orig_parfor_ai_update),
                       "HOI4_LPT_Lambda_AIUpdate", s.rva_lambda_ai_update, s.near_lambda_ai_update,
                       reinterpret_cast<void*>(&DetourLambdaAiUpdate), reinterpret_cast<void**>(&g_orig_lambda_ai_update))) {
        any = true;
    }

    if (s.rva_fn_ctry_hourly_body) {
        g_fn_ctry_hourly_body = reinterpret_cast<FnCtryHourlyBody>(host_base + s.rva_fn_ctry_hourly_body);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_CtryHourly", s.rva_parfor_ctry_hourly, s.near_parfor_ctry_hourly,
                           reinterpret_cast<void*>(&DetourParForCtryHourly), reinterpret_cast<void**>(&g_orig_parfor_ctry_hourly),
                           "HOI4_LPT_Lambda_CtryHourly", s.rva_lambda_ctry_hourly, s.near_lambda_ctry_hourly,
                           reinterpret_cast<void*>(&DetourLambdaCtryHourly), reinterpret_cast<void**>(&g_orig_lambda_ctry_hourly))) {
            any = true;
        }
    }

    if (s.rva_fn_ctry_daily_body && g_lpt_ctx.off_gs_countries != 0u) {
        g_fn_ctry_daily_body = reinterpret_cast<FnCtryDailyBody>(host_base + s.rva_fn_ctry_daily_body);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_CtryDaily", s.rva_parfor_ctry_daily, s.near_parfor_ctry_daily,
                           reinterpret_cast<void*>(&DetourParForCtryDaily), reinterpret_cast<void**>(&g_orig_parfor_ctry_daily),
                           "HOI4_LPT_Lambda_CtryDaily", s.rva_lambda_ctry_daily, s.near_lambda_ctry_daily,
                           reinterpret_cast<void*>(&DetourLambdaCtryDaily), reinterpret_cast<void**>(&g_orig_lambda_ctry_daily))) {
            any = true;
        }
    }

    if (s.rva_fn_sup_ctry_body) {
        g_fn_sup_ctry_body = reinterpret_cast<FnSupCtryBody>(host_base + s.rva_fn_sup_ctry_body);
        if (InstallLptPair(host_base,
                           "HOI4_LPT_ParFor_SupCtry", s.rva_parfor_sup_ctry, s.near_parfor_sup_ctry,
                           reinterpret_cast<void*>(&DetourParForSupCtry), reinterpret_cast<void**>(&g_orig_parfor_sup_ctry),
                           "HOI4_LPT_Lambda_SupCtry", s.rva_lambda_sup_ctry, s.near_lambda_sup_ctry,
                           reinterpret_cast<void*>(&DetourLambdaSupCtry), reinterpret_cast<void**>(&g_orig_lambda_sup_ctry))) {
            any = true;
        }
    }

    return any;
}

void ResetLptSchedHistory() noexcept {
    g_disp_ai_update.ResetHistoryIfIdle();
    g_disp_ctry_hourly.ResetHistoryIfIdle();
    g_disp_ctry_daily.ResetHistoryIfIdle();
    g_disp_sup_ctry.ResetHistoryIfIdle();
}

LptSchedStats GetLptSchedStats() noexcept {
    LptSchedStats st{};
    st.hooks_installed = g_lpt_hooks_installed;
    st.sites_active    = g_lpt_sites_active;
    return st;
}

bool RunLptSchedUnitTests() {
    // 1. Multi-threaded exact-once execution across mixed P-core (head) & E-core (tail) workers
    {
        ckit::sched::DualEndLptDispatcher<1024u, 9u> disp;
        constexpr uint32_t kN = 257u;
        uintptr_t keys[kN]{};
        for (uint32_t i = 0u; i < kN; ++i) {
            keys[i] = 0x100000ULL + static_cast<uintptr_t>(i) * 64ULL;
        }

        // Seed EWMA so indices 200, 150, 50 are heaviest (should sort to slots 0, 1, 2)
        if (!disp.BeginDispatch(kN, 0xCAFEu, keys)) {
            printf("[FAIL] LptSched BeginDispatch round 1 failed\n");
            return false;
        }
        // Nested BeginDispatch must fail cleanly without corrupting active state
        if (disp.BeginDispatch(kN, 0xCAFEu, keys)) {
            printf("[FAIL] LptSched nested BeginDispatch was not rejected\n");
            return false;
        }
        for (;;) {
            const int32_t slot = disp.PopSlot(false);
            if (slot < 0) break;
            const uint32_t orig = disp.OriginalIndex(slot);
            uint64_t cyc = 1000ULL + orig;
            if (orig == 200u) cyc = 9000000ULL;
            else if (orig == 150u) cyc = 5000000ULL;
            else if (orig == 50u)  cyc = 2000000ULL;
            disp.RecordSlotCycles(slot, cyc);
        }
        disp.EndDispatch();

        // Round 2: verify LPT order + 8-thread concurrent dual-end exact-once pop
        if (!disp.BeginDispatch(kN, 0xBEEFu, keys)) {
            printf("[FAIL] LptSched BeginDispatch round 2 failed\n");
            return false;
        }
        if (disp.OriginalIndex(0) != 200u || disp.OriginalIndex(1) != 150u || disp.OriginalIndex(2) != 50u) {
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

        // Round 3: ResetHistoryIfIdle resets EWMA to identity tie-break order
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

    // 2. End-to-end DetourParForCtryHourly + DetourLambdaCtryHourly simulation with P/E split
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
            std::thread t1([&]() { tl_ecore = false; DetourLambdaCtryHourly(&task); });
            std::thread t2([&]() { tl_ecore = true;  DetourLambdaCtryHourly(&task); });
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

    printf("[PASS] LptSched SDK unit tests (DualEndLptDispatcher exact-once P/E, EWMA LPT sort, nested fallback, CountryHourly E2E)\n");
    return true;
}

} // namespace hoi4_sim
