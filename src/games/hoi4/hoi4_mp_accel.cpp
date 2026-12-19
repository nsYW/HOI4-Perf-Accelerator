#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "hoi4_mp_accel.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <vector>

namespace hoi4_mp {

void TransferWindowController::Configure(const MpAccelConfig& cfg) noexcept {
    max_window_      = std::clamp(cfg.max_in_flight_chunks, kVanillaMinWindow, kHardMaxWindow);
    init_window_     = std::clamp(cfg.init_in_flight_chunks, kVanillaMinWindow, max_window_);
    bbr_pacing_      = cfg.bbr_pacing;
    retransmit_sec_  = (cfg.retransmit_timeout_sec >= 2.0) ? cfg.retransmit_timeout_sec : 2.0;
    max_retransmits_ = cfg.max_retransmit_rounds;
}

void TransferWindowController::Reset() noexcept {
    for (auto& s : slots_) s = Slot{};
}

int TransferWindowController::FindSlot(uintptr_t key) const noexcept {
    if (key == 0u) return -1;
    for (size_t i = 0; i < kMaxSlots; ++i) {
        if (slots_[i].active && slots_[i].key == key) return static_cast<int>(i);
    }
    return -1;
}

int TransferWindowController::AcquireSlot(uintptr_t key, int32_t total_chunks, double now_sec) noexcept {
    int idx = FindSlot(key);
    if (idx >= 0) {
        if (total_chunks > 0) slots_[idx].total_chunks = total_chunks;
        return idx;
    }
    for (size_t i = 0; i < kMaxSlots; ++i) {
        if (!slots_[i].active) {
            idx = static_cast<int>(i);
            break;
        }
    }
    if (idx < 0) {
        idx = 0;
        for (size_t i = 1; i < kMaxSlots; ++i) {
            if (slots_[i].last_progress_sec < slots_[idx].last_progress_sec) {
                idx = static_cast<int>(i);
            }
        }
    }
    Slot& s = slots_[idx];
    s = Slot{};
    s.key                 = key;
    s.total_chunks        = total_chunks;
    s.target_window       = init_window_;
    s.last_progress_sec   = now_sec;
    s.last_ack_sec        = now_sec;
    s.last_refill_sec     = now_sec;
    s.min_rtt_sec          = 0.05;
    s.min_rtt_stamp_sec    = now_sec;
    s.gain_cycle_stamp_sec = now_sec;
    s.gain_cycle_idx       = 0u;
    for (size_t i = 0; i < kRttRingSize; ++i) {
        s.send_ts[i]       = 0.0;
        s.send_chunk_id[i] = -1;
    }
    s.token_bucket         = static_cast<double>(std::clamp(init_window_ / 2u, kVanillaMinWindow, 12u));
    s.active               = true;
    return idx;
}

uint32_t TransferWindowController::OnStart(uintptr_t key, int32_t total_chunks, double now_sec) noexcept {
    if (key == 0u) return init_window_;
    int idx = FindSlot(key);
    if (idx >= 0) {
        slots_[idx].active = false;
        slots_[idx].key    = 0u;
    }
    idx = AcquireSlot(key, total_chunks, now_sec);
    return slots_[idx].target_window;
}

void TransferWindowController::OnDestroyed(uintptr_t key) noexcept {
    const int idx = FindSlot(key);
    if (idx >= 0) {
        slots_[idx].active = false;
        slots_[idx].key    = 0u;
    }
}

uint32_t TransferWindowController::GetTargetWindow(uintptr_t key, int32_t total_chunks, double now_sec) noexcept {
    if (key == 0u) return init_window_;
    const int idx = AcquireSlot(key, total_chunks, now_sec);
    return slots_[idx].target_window;
}

void TransferWindowController::OnChunkDispatched(uintptr_t key, int32_t chunk_idx, double now_sec) noexcept {
    if (key == 0u || chunk_idx < 0) return;
    const int idx = FindSlot(key);
    if (idx < 0) return;
    Slot& s = slots_[idx];
    const size_t ring_pos = static_cast<size_t>(chunk_idx) & kRttRingMask;
    s.send_ts[ring_pos]       = now_sec;
    s.send_chunk_id[ring_pos] = chunk_idx;
    s.last_dispatch_sec       = now_sec;
}

uint32_t TransferWindowController::OnAckProgress(uintptr_t key,
                                                 int32_t acked_total,
                                                 int32_t total_chunks,
                                                 double now_sec,
                                                 bool& out_completed,
                                                 int32_t acked_chunk_idx) noexcept {
    out_completed = false;
    if (key == 0u) return init_window_;
    const int idx = AcquireSlot(key, total_chunks, now_sec);
    Slot& s = slots_[idx];
    const int32_t delta_acked = acked_total - s.last_acked_total;
    const bool made_progress = (delta_acked > 0);
    if (made_progress) {
        s.last_acked_total = acked_total;
        const double ack_dt = now_sec - s.last_ack_sec;
        if (ack_dt >= 0.005) {
            const int32_t bw_delta = acked_total - s.bw_last_acked_total;
            if (bw_delta > 0) {
                const double inst_cps = static_cast<double>(bw_delta) / ack_dt;
                s.btl_bw_cps = (s.btl_bw_cps > 0.0)
                                   ? (std::max)(s.btl_bw_cps * 0.92, inst_cps)
                                   : inst_cps;
            }
            s.bw_last_acked_total = acked_total;
            s.last_ack_sec = now_sec;
        }
        double rtt = 0.0;
        if (acked_chunk_idx >= 0) {
            const size_t ring_pos = static_cast<size_t>(acked_chunk_idx) & kRttRingMask;
            if (s.send_chunk_id[ring_pos] == acked_chunk_idx &&
                s.send_ts[ring_pos] > 0.0 && now_sec > s.send_ts[ring_pos]) {
                rtt = now_sec - s.send_ts[ring_pos];
                s.send_chunk_id[ring_pos] = -1;
            }
        } else if (s.last_dispatch_sec > 0.0 && now_sec > s.last_dispatch_sec) {
            rtt = now_sec - s.last_dispatch_sec;
        }
        if (rtt >= 0.005 && rtt <= 2.0) {
            if (!s.has_rtt_sample || rtt < s.min_rtt_sec || (now_sec - s.min_rtt_stamp_sec) > 10.0) {
                s.min_rtt_sec       = rtt;
                s.min_rtt_stamp_sec = now_sec;
                s.has_rtt_sample    = true;
            }
        }
        s.last_progress_sec   = now_sec;
        s.backpressure_streak = 0u;
    }

    if (total_chunks > 0 && acked_total >= total_chunks) {
        s.active = false;
        s.key    = 0u;
        out_completed = true;
        return init_window_;
    }

    if (made_progress) {
        ++s.ack_streak;
        if (s.ack_streak >= 4u) {
            s.ack_streak = 0u;
            if (s.target_window < max_window_) {
                ++s.target_window;
            }
        }
    }
    return s.target_window;
}

uint32_t TransferWindowController::OnBackpressure(uintptr_t key, double now_sec) noexcept {
    if (key == 0u) return kVanillaMinWindow;
    const int idx = FindSlot(key);
    if (idx < 0) return kVanillaMinWindow;
    Slot& s = slots_[idx];
    s.ack_streak = 0u;
    s.token_bucket *= 0.5;
    if (s.btl_bw_cps > 0.0) {
        s.btl_bw_cps *= 0.75;
    }
    s.gain_cycle_idx       = 1u;
    s.gain_cycle_stamp_sec = now_sec;
    ++s.backpressure_streak;
    if (s.backpressure_streak >= 2u && s.target_window > kVanillaMinWindow) {
        s.target_window = std::max(kVanillaMinWindow, s.target_window / 2u);
        s.backpressure_streak = 0u;
    }
    return s.target_window;
}

uint32_t TransferWindowController::AcquirePacingBudget(uintptr_t key,
                                                       int32_t in_flight,
                                                       uint32_t desired_chunks,
                                                       double now_sec) noexcept {
    if (desired_chunks == 0u) return 0u;
    if (!bbr_pacing_ || key == 0u) return desired_chunks;
    const int idx = FindSlot(key);
    if (idx < 0) return desired_chunks;
    Slot& s = slots_[idx];

    const double rtt = std::clamp(s.min_rtt_sec, 0.005, 2.0);
    if (s.gain_cycle_stamp_sec <= 0.0) {
        s.gain_cycle_stamp_sec = now_sec;
    } else if ((now_sec - s.gain_cycle_stamp_sec) >= rtt) {
        const uint64_t steps = static_cast<uint64_t>((now_sec - s.gain_cycle_stamp_sec) / rtt);
        s.gain_cycle_idx = static_cast<uint8_t>((static_cast<uint64_t>(s.gain_cycle_idx) + steps) & 7ULL);
        s.gain_cycle_stamp_sec = now_sec;
    }
    const double gain = kProbeBwGains[s.gain_cycle_idx & 7u];
    const double win_rate = static_cast<double>(s.target_window) / rtt;
    const double pacing_rate_cps = gain * (std::max)(s.btl_bw_cps, win_rate);
    const double max_burst = static_cast<double>(std::clamp(s.target_window / 3u, kVanillaMinWindow, 16u));

    if (now_sec > s.last_refill_sec) {
        s.token_bucket = (std::min)(max_burst, s.token_bucket + (now_sec - s.last_refill_sec) * pacing_rate_cps);
        s.last_refill_sec = now_sec;
    }

    const uint32_t cur_flt = (in_flight > 0) ? static_cast<uint32_t>(in_flight) : 0u;
    const uint32_t vanilla_floor = (cur_flt < kVanillaMinWindow) ? (kVanillaMinWindow - cur_flt) : 0u;
    const uint32_t bucket_avail  = (s.token_bucket >= 1.0) ? static_cast<uint32_t>(s.token_bucket) : 0u;
    const uint32_t grant = (std::min)(desired_chunks, (std::max)(vanilla_floor, bucket_avail));
    if (grant > 0u) {
        s.token_bucket = (std::max)(0.0, s.token_bucket - static_cast<double>(grant));
        s.last_dispatch_sec = now_sec;
    }
    return grant;
}

uint32_t TransferWindowController::CheckStallRetransmit(uintptr_t key,
                                                        int32_t pending_count,
                                                        int32_t in_flight,
                                                        int32_t acked_total,
                                                        int32_t total_chunks,
                                                        double now_sec) noexcept {
    if (key == 0u || max_retransmits_ == 0u) return 0u;
    if (in_flight <= 0 || total_chunks <= 0 || acked_total >= total_chunks) {
        return 0u;
    }
    const int idx = FindSlot(key);
    if (idx < 0) return 0u;
    Slot& s = slots_[idx];
    if (pending_count > 0 && in_flight < static_cast<int32_t>(s.target_window)) {
        return 0u;
    }
    if (s.retransmit_rounds >= max_retransmits_) return 0u;
    if ((now_sec - s.last_progress_sec) < retransmit_sec_) return 0u;

    s.target_window     = std::max(kVanillaMinWindow, s.target_window / 2u);
    s.ack_streak        = 0u;
    s.last_progress_sec = now_sec;
    ++s.retransmit_rounds;
    return s.target_window;
}

double TransferWindowController::GetSlotMinRtt(uintptr_t key) const noexcept {
    const int idx = FindSlot(key);
    return (idx >= 0) ? slots_[idx].min_rtt_sec : 0.05;
}

uint8_t TransferWindowController::GetSlotGainPhase(uintptr_t key) const noexcept {
    const int idx = FindSlot(key);
    return (idx >= 0) ? slots_[idx].gain_cycle_idx : 0u;
}

uint32_t TransferWindowController::ActiveCount() const noexcept {
    uint32_t cnt = 0u;
    for (const auto& s : slots_) {
        if (s.active) ++cnt;
    }
    return cnt;
}

namespace {

constexpr size_t kOffAckedPtr       = 0x18u;
constexpr size_t kOffAckedCount     = 0x24u;
constexpr size_t kOffPendingPtr     = 0x30u;
constexpr size_t kOffPendingCap     = 0x38u;
constexpr size_t kOffPendingCount   = 0x3Cu;
constexpr size_t kOffChunksPtr      = 0x48u;
constexpr size_t kOffChunksCount    = 0x54u;
constexpr size_t kOffInFlight       = 0x80u;
constexpr size_t kOffTotalChunks    = 0x84u;
constexpr size_t kOffAckedTotal     = 0x88u;
constexpr size_t kOffSessionPtr     = 0x90u;
constexpr size_t kOffTargetPlayerId = 0x98u;
constexpr size_t kOffSessionReady   = 0x3Cu;
constexpr size_t kChunkElemStride   = 0x18u;
constexpr size_t kSendChunkSize     = 0x50u;
constexpr size_t kOffCmdFlag1A      = 0x1Au;

using FnSendPendingChunks = void(__fastcall*)(void* self);
using FnOnChunkReceived   = void(__fastcall*)(void* self, int32_t chunk_idx);
using FnStartTransfer     = void(__fastcall*)(void* self, const void* data_arr, uint8_t flush_session);
using FnTransferDtor      = void*(__fastcall*)(void* self, uint32_t flags);
using FnOpNew             = void*(__fastcall*)(size_t sz);
using FnSendChunkCtor     = void*(__fastcall*)(void* cmd, const void* chunk_blob, int32_t chunk_idx, void* xfer, int32_t target_id);
using FnPostCommand       = void(__fastcall*)(void* session, void* cmd, uint8_t flag);
using FnSteamSendPacket   = uint8_t(__fastcall*)(void* self, const void* peer, const void* data, int32_t len, uint8_t channel);

FnSendPendingChunks g_orig_send_chunks    = nullptr;
FnOnChunkReceived   g_orig_on_chunk_rx    = nullptr;
FnStartTransfer     g_orig_start_transfer = nullptr;
FnTransferDtor      g_orig_transfer_dtor  = nullptr;
FnSteamSendPacket   g_orig_steam_send     = nullptr;

FnOpNew             g_fn_op_new           = nullptr;
FnSendChunkCtor     g_fn_send_chunk_ctor  = nullptr;
FnPostCommand       g_fn_post_command     = nullptr;

MpAccelConfig            g_cfg{};
TransferWindowController g_ctrl{};
SRWLOCK                  g_ctrl_lock = SRWLOCK_INIT;
double                   g_qpc_to_sec = 0.0;
std::atomic<bool>        g_active{false};
uint32_t                 g_hooks_installed = 0u;
std::atomic<uint32_t>    g_configured_max_window{0u};

alignas(64) std::atomic<uint32_t> g_active_transfers{0};
alignas(64) std::atomic<uint64_t> g_transfers_started{0};
alignas(64) std::atomic<uint64_t> g_transfers_completed{0};
alignas(64) std::atomic<uint64_t> g_chunks_dispatched{0};
alignas(64) std::atomic<uint64_t> g_ack_refills{0};
alignas(64) std::atomic<uint64_t> g_timeout_retransmits{0};
alignas(64) std::atomic<uint64_t> g_backpressure_pauses{0};
alignas(64) std::atomic<uint64_t> g_pacing_defers{0};
alignas(64) std::atomic<uint64_t> g_steam_packets_sent{0};

thread_local bool t_in_send_pump      = false;
thread_local bool t_send_backpressure = false;

struct SrwExGuard {
    SRWLOCK* lk;
    explicit SrwExGuard(SRWLOCK* l) noexcept : lk(l) { AcquireSRWLockExclusive(lk); }
    ~SrwExGuard() noexcept { ReleaseSRWLockExclusive(lk); }
    SrwExGuard(const SrwExGuard&) = delete;
    SrwExGuard& operator=(const SrwExGuard&) = delete;
};

inline double NowSec() noexcept {
    LARGE_INTEGER q{};
    QueryPerformanceCounter(&q);
    return static_cast<double>(q.QuadPart) * g_qpc_to_sec;
}

inline void NotifyMpActivity() noexcept {
    if (g_cfg.mp_activity_cb) {
        g_cfg.mp_activity_cb();
    }
}

void PumpPendingChunks(void* self) {
    if (!self || t_in_send_pump) return;
    t_in_send_pump = true;

    auto* base = reinterpret_cast<uint8_t*>(self);
    const int32_t total_chunks = *reinterpret_cast<const int32_t*>(base + kOffTotalChunks);
    const int32_t acked_total  = *reinterpret_cast<const int32_t*>(base + kOffAckedTotal);
    if (total_chunks <= 0 || acked_total >= total_chunks) {
        t_in_send_pump = false;
        return;
    }

    auto* session = *reinterpret_cast<uint8_t* const*>(base + kOffSessionPtr);
    if (!session || session[kOffSessionReady] == 0u) {
        t_in_send_pump = false;
        return;
    }

    auto* in_flight_ptr = reinterpret_cast<int32_t*>(base + kOffInFlight);
    auto* pend_cnt_ptr  = reinterpret_cast<int32_t*>(base + kOffPendingCount);
    auto* pend_ptr      = *reinterpret_cast<int32_t* const*>(base + kOffPendingPtr);
    const int32_t pend_cap   = *reinterpret_cast<const int32_t*>(base + kOffPendingCap);
    const auto* acked_ptr    = *reinterpret_cast<const uint8_t* const*>(base + kOffAckedPtr);
    const int32_t acked_cnt  = *reinterpret_cast<const int32_t*>(base + kOffAckedCount);
    const auto* chunks_ptr   = *reinterpret_cast<const uint8_t* const*>(base + kOffChunksPtr);
    const int32_t chunks_cnt = *reinterpret_cast<const int32_t*>(base + kOffChunksCount);
    const int32_t target_id  = *reinterpret_cast<const int32_t*>(base + kOffTargetPlayerId);

    if (!pend_ptr || !acked_ptr || !chunks_ptr || acked_cnt <= 0 || chunks_cnt <= 0) {
        t_in_send_pump = false;
        return;
    }

    if (*in_flight_ptr < 0) {
        *in_flight_ptr = 0;
    }

    const double now = NowSec();
    const uintptr_t key = reinterpret_cast<uintptr_t>(self);

    uint32_t requeue_budget = 0u;
    uint32_t target_win = TransferWindowController::kVanillaMinWindow;
    {
        SrwExGuard g(&g_ctrl_lock);
        target_win = g_ctrl.GetTargetWindow(key, total_chunks, now);
        if (*in_flight_ptr > 0 &&
            (*pend_cnt_ptr <= 0 || *in_flight_ptr >= static_cast<int32_t>(target_win))) {
            requeue_budget = g_ctrl.CheckStallRetransmit(
                key, *pend_cnt_ptr, *in_flight_ptr, acked_total, total_chunks, now);
            if (requeue_budget > 0u) {
                target_win = g_ctrl.GetTargetWindow(key, total_chunks, now);
            }
        }
        g_active_transfers.store(g_ctrl.ActiveCount(), std::memory_order_relaxed);
    }

    if (requeue_budget > 0u && pend_cap > 0) {
        const int32_t existing_pend = (*pend_cnt_ptr > 0) ? (std::min)(*pend_cnt_ptr, pend_cap) : 0;
        const int32_t avail_cap = pend_cap - existing_pend;
        const int32_t max_scan = (std::min)({total_chunks, acked_cnt, chunks_cnt});
        const int32_t max_push = (std::min)(static_cast<int32_t>(requeue_budget), avail_cap);

        constexpr int32_t kStackBitLimit = 32768;
        uint64_t stack_bits[kStackBitLimit / 64]{};
        std::vector<uint64_t> heap_bits;
        uint64_t* in_pend_bits = nullptr;
        if (existing_pend > 0 && max_scan > 0 && max_push > 0) {
            const size_t words = (static_cast<size_t>(max_scan) + 63u) / 64u;
            if (max_scan <= kStackBitLimit) {
                in_pend_bits = stack_bits;
            } else {
                heap_bits.assign(words, 0ULL);
                in_pend_bits = heap_bits.data();
            }
            for (int32_t k = 0; k < existing_pend; ++k) {
                const int32_t c = pend_ptr[k];
                if (c >= 0 && c < max_scan) {
                    in_pend_bits[static_cast<size_t>(c) >> 6] |=
                        (1ULL << (static_cast<uint32_t>(c) & 63u));
                }
            }
        }

        int32_t pushed = 0;
        for (int32_t i = max_scan - 1; i >= 0 && pushed < max_push; --i) {
            if (acked_ptr[i] != 0u) continue;
            if (in_pend_bits &&
                (in_pend_bits[static_cast<size_t>(i) >> 6] &
                 (1ULL << (static_cast<uint32_t>(i) & 63u))) != 0ULL) {
                continue;
            }
            pend_ptr[existing_pend + pushed] = i;
            ++pushed;
        }

        const int32_t win_cap_now = static_cast<int32_t>(target_win);
        if (pushed > 0) {
            *pend_cnt_ptr = existing_pend + pushed;
            const int32_t max_flt_after = (win_cap_now > pushed) ? (win_cap_now - pushed) : 0;
            const int32_t dec_flt = (*in_flight_ptr > pushed) ? (*in_flight_ptr - pushed) : 0;
            *in_flight_ptr = (std::min)(dec_flt, max_flt_after);
            g_timeout_retransmits.fetch_add(1u, std::memory_order_relaxed);
        } else if (existing_pend > 0 && *in_flight_ptr >= win_cap_now) {
            *in_flight_ptr = 0;
            g_timeout_retransmits.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    const int32_t win_cap = static_cast<int32_t>(target_win);
    const int32_t win_room = (win_cap > *in_flight_ptr) ? (win_cap - *in_flight_ptr) : 0;
    const int32_t pend_avail = (*pend_cnt_ptr > 0) ? *pend_cnt_ptr : 0;
    const uint32_t desired = static_cast<uint32_t>((std::min)(win_room, pend_avail));
    uint32_t dispatch_budget = desired;
    if (desired > 0u) {
        SrwExGuard g(&g_ctrl_lock);
        dispatch_budget = g_ctrl.AcquirePacingBudget(key, *in_flight_ptr, desired, now);
        if (dispatch_budget < desired) {
            g_pacing_defers.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    bool sent_any = false;
    uint32_t dispatched_this_pump = 0u;
    while (dispatched_this_pump < dispatch_budget && *in_flight_ptr < win_cap && *pend_cnt_ptr > 0) {
        const int32_t top_idx = *pend_cnt_ptr - 1;
        const int32_t chunk_idx = pend_ptr[top_idx];
        *pend_cnt_ptr = top_idx;

        if (chunk_idx < 0 || chunk_idx >= acked_cnt || chunk_idx >= chunks_cnt) {
            continue;
        }
        if (acked_ptr[chunk_idx] != 0u) {
            continue;
        }

        void* cmd = g_fn_op_new(kSendChunkSize);
        if (!cmd) {
            pend_ptr[*pend_cnt_ptr] = chunk_idx;
            *pend_cnt_ptr = top_idx + 1;
            break;
        }

        const void* chunk_blob = chunks_ptr + static_cast<size_t>(chunk_idx) * kChunkElemStride;
        void* constructed = g_fn_send_chunk_ctor(cmd, chunk_blob, chunk_idx, self, target_id);
        if (!constructed) constructed = cmd;
        reinterpret_cast<uint8_t*>(constructed)[kOffCmdFlag1A] = 1u;

        ++(*in_flight_ptr);
        ++dispatched_this_pump;
        {
            SrwExGuard g(&g_ctrl_lock);
            g_ctrl.OnChunkDispatched(key, chunk_idx, NowSec());
        }
        t_send_backpressure = false;
        g_fn_post_command(session, constructed, 0u);
        sent_any = true;
        g_chunks_dispatched.fetch_add(1u, std::memory_order_relaxed);

        if (t_send_backpressure) {
            {
                SrwExGuard g(&g_ctrl_lock);
                g_ctrl.OnBackpressure(key, now);
            }
            g_backpressure_pauses.fetch_add(1u, std::memory_order_relaxed);
            break;
        }
    }

    if (sent_any) {
        NotifyMpActivity();
    }

    t_in_send_pump = false;
}

void __fastcall DetourSendPendingChunks(void* self) {
    if (!g_active.load(std::memory_order_acquire)) {
        if (g_orig_send_chunks) g_orig_send_chunks(self);
        return;
    }
    PumpPendingChunks(self);
}

void __fastcall DetourOnChunkReceived(void* self, int32_t chunk_idx) {
    g_orig_on_chunk_rx(self, chunk_idx);
    if (!self || !g_active.load(std::memory_order_acquire)) return;

    NotifyMpActivity();

    auto* base = reinterpret_cast<uint8_t*>(self);
    auto* in_flight_ptr = reinterpret_cast<int32_t*>(base + kOffInFlight);
    if (*in_flight_ptr < 0) {
        *in_flight_ptr = 0;
    }
    const int32_t total_chunks = *reinterpret_cast<const int32_t*>(base + kOffTotalChunks);
    const int32_t acked_total  = *reinterpret_cast<const int32_t*>(base + kOffAckedTotal);
    const int32_t pend_cnt     = *reinterpret_cast<const int32_t*>(base + kOffPendingCount);
    const int32_t in_flight    = *in_flight_ptr;

    bool completed = false;
    uint32_t target_win = TransferWindowController::kVanillaMinWindow;
    {
        SrwExGuard g(&g_ctrl_lock);
        target_win = g_ctrl.OnAckProgress(
            reinterpret_cast<uintptr_t>(self), acked_total, total_chunks, NowSec(), completed, chunk_idx);
        g_active_transfers.store(g_ctrl.ActiveCount(), std::memory_order_relaxed);
    }
    if (completed) {
        g_transfers_completed.fetch_add(1u, std::memory_order_relaxed);
        return;
    }

    if (g_cfg.immediate_ack_refill && pend_cnt > 0 && in_flight < static_cast<int32_t>(target_win)) {
        g_ack_refills.fetch_add(1u, std::memory_order_relaxed);
        PumpPendingChunks(self);
    }
}

void __fastcall DetourStartTransfer(void* self, const void* data_arr, uint8_t flush_session) {
    g_orig_start_transfer(self, data_arr, flush_session);
    if (!self || !g_active.load(std::memory_order_acquire)) return;

    const auto* base = reinterpret_cast<const uint8_t*>(self);
    const int32_t total_chunks = *reinterpret_cast<const int32_t*>(base + kOffTotalChunks);
    if (total_chunks > 0) {
        {
            SrwExGuard g(&g_ctrl_lock);
            g_ctrl.OnStart(reinterpret_cast<uintptr_t>(self), total_chunks, NowSec());
            g_active_transfers.store(g_ctrl.ActiveCount(), std::memory_order_relaxed);
        }
        g_transfers_started.fetch_add(1u, std::memory_order_relaxed);
        NotifyMpActivity();
    }
}

void* __fastcall DetourTransferDtor(void* self, uint32_t flags) {
    if (self && g_active.load(std::memory_order_acquire)) {
        SrwExGuard g(&g_ctrl_lock);
        g_ctrl.OnDestroyed(reinterpret_cast<uintptr_t>(self));
        g_active_transfers.store(g_ctrl.ActiveCount(), std::memory_order_relaxed);
    }
    return g_orig_transfer_dtor(self, flags);
}

uint8_t __fastcall DetourSteamSendPacket(void* self,
                                         const void* peer,
                                         const void* data,
                                         int32_t len,
                                         uint8_t channel) {
    const uint8_t ok = g_orig_steam_send(self, peer, data, len, channel);
    g_steam_packets_sent.fetch_add(1u, std::memory_order_relaxed);
    if (ok == 0u) {
        t_send_backpressure = true;
    }
    if (g_active_transfers.load(std::memory_order_relaxed) > 0u) {
        NotifyMpActivity();
    }
    return ok;
}

}

bool InitMpAccel(uintptr_t host_base, const MpAccelConfig& cfg) {
    g_cfg = cfg;
    g_active.store(false, std::memory_order_release);
    g_hooks_installed = 0u;
    if (!cfg.enabled || !host_base) return false;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_qpc_to_sec = (freq.QuadPart > 0) ? (1.0 / static_cast<double>(freq.QuadPart)) : 0.0;

    {
        SrwExGuard g(&g_ctrl_lock);
        g_ctrl.Configure(cfg);
        g_ctrl.Reset();
        g_configured_max_window.store(g_ctrl.MaxWindow(), std::memory_order_relaxed);
    }

    const auto& s = hoi4_sigs::g_sigs;
    if (!s.rva_mp_send_chunks || s.near_mp_send_chunks < 5 ||
        !s.rva_mp_on_chunk_rx || s.near_mp_on_chunk_rx < 5 ||
        !s.rva_mp_op_new || !s.rva_mp_send_chunk_ctor || !s.rva_mp_post_command) {
        return false;
    }

    g_fn_op_new          = reinterpret_cast<FnOpNew>(host_base + s.rva_mp_op_new);
    g_fn_send_chunk_ctor = reinterpret_cast<FnSendChunkCtor>(host_base + s.rva_mp_send_chunk_ctor);
    g_fn_post_command    = reinterpret_cast<FnPostCommand>(host_base + s.rva_mp_post_command);

    auto install_hook = [&](const char* name, uint32_t rva, uint8_t near_len, void* detour, void** orig_out) -> bool {
        if (!rva || near_len < 5) return false;
        const uintptr_t addr = host_base + rva;
        const size_t abs_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(addr), 24, 14);
        if (!eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14, detour, orig_out)) {
            return false;
        }
        ++g_hooks_installed;
        return true;
    };

    if (!install_hook("HOI4_MpOnChunkReceived", s.rva_mp_on_chunk_rx, s.near_mp_on_chunk_rx,
                      reinterpret_cast<void*>(&DetourOnChunkReceived),
                      reinterpret_cast<void**>(&g_orig_on_chunk_rx))) {
        return false;
    }

    if (!install_hook("HOI4_MpSendPendingChunks", s.rva_mp_send_chunks, s.near_mp_send_chunks,
                      reinterpret_cast<void*>(&DetourSendPendingChunks),
                      reinterpret_cast<void**>(&g_orig_send_chunks))) {
        return false;
    }

    if (s.rva_mp_start_transfer && s.near_mp_start_transfer >= 5) {
        (void)install_hook("HOI4_MpStartTransfer", s.rva_mp_start_transfer, s.near_mp_start_transfer,
                           reinterpret_cast<void*>(&DetourStartTransfer),
                           reinterpret_cast<void**>(&g_orig_start_transfer));
    }

    if (s.rva_mp_transfer_dtor && s.near_mp_transfer_dtor >= 5) {
        (void)install_hook("HOI4_MpTransferDtor", s.rva_mp_transfer_dtor, s.near_mp_transfer_dtor,
                           reinterpret_cast<void*>(&DetourTransferDtor),
                           reinterpret_cast<void**>(&g_orig_transfer_dtor));
    }

    if (s.rva_mp_steam_send_pkt && s.near_mp_steam_send_pkt >= 5) {
        (void)install_hook("HOI4_MpSteamSendPacket", s.rva_mp_steam_send_pkt, s.near_mp_steam_send_pkt,
                           reinterpret_cast<void*>(&DetourSteamSendPacket),
                           reinterpret_cast<void**>(&g_orig_steam_send));
    }

    g_active.store(true, std::memory_order_release);
    return true;
}

void ShutdownMpAccel(bool process_terminating) {
    g_active.store(false, std::memory_order_release);
    if (process_terminating) {
        return;
    }
    SrwExGuard g(&g_ctrl_lock);
    g_ctrl.Reset();
    g_active_transfers.store(0u, std::memory_order_relaxed);
}

MpAccelStats GetMpAccelStats(bool process_terminating) {
    MpAccelStats st{};
    st.active                = g_active.load(std::memory_order_acquire);
    st.hooks_installed       = g_hooks_installed;
    st.transfers_started     = g_transfers_started.load(std::memory_order_relaxed);
    st.transfers_completed   = g_transfers_completed.load(std::memory_order_relaxed);
    st.chunks_dispatched     = g_chunks_dispatched.load(std::memory_order_relaxed);
    st.ack_immediate_refills = g_ack_refills.load(std::memory_order_relaxed);
    st.timeout_retransmits   = g_timeout_retransmits.load(std::memory_order_relaxed);
    st.backpressure_pauses   = g_backpressure_pauses.load(std::memory_order_relaxed);
    st.pacing_defers         = g_pacing_defers.load(std::memory_order_relaxed);
    st.steam_packets_sent    = g_steam_packets_sent.load(std::memory_order_relaxed);
    if (process_terminating) {
        st.active_transfers      = g_active_transfers.load(std::memory_order_relaxed);
        st.configured_max_window = g_configured_max_window.load(std::memory_order_relaxed);
    } else {
        SrwExGuard g(&g_ctrl_lock);
        st.active_transfers      = g_ctrl.ActiveCount();
        st.configured_max_window = g_ctrl.MaxWindow();
    }
    return st;
}

}
