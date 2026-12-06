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

namespace hoi4_mp {

// ============================================================================
// Pure Adaptive Window Controller (AIMD + Backpressure + Stall Retransmit)
// ============================================================================

void TransferWindowController::Configure(const MpAccelConfig& cfg) noexcept {
    max_window_      = std::clamp(cfg.max_in_flight_chunks, kVanillaMinWindow, kHardMaxWindow);
    init_window_     = std::clamp(cfg.init_in_flight_chunks, kVanillaMinWindow, max_window_);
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
    s.key                 = key;
    s.total_chunks        = total_chunks;
    s.target_window       = init_window_;
    s.ack_streak          = 0u;
    s.backpressure_streak = 0u;
    s.retransmit_rounds   = 0u;
    s.last_progress_sec   = now_sec;
    s.active              = true;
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

uint32_t TransferWindowController::OnAckProgress(uintptr_t key,
                                                 int32_t acked_total,
                                                 int32_t total_chunks,
                                                 double now_sec,
                                                 bool& out_completed) noexcept {
    out_completed = false;
    if (key == 0u) return init_window_;
    const int idx = AcquireSlot(key, total_chunks, now_sec);
    Slot& s = slots_[idx];
    s.last_progress_sec   = now_sec;
    s.backpressure_streak = 0u;

    if (total_chunks > 0 && acked_total >= total_chunks) {
        s.active = false;
        s.key    = 0u;
        out_completed = true;
        return init_window_;
    }

    // Additive increase: +1 window slot every 4 ACKs up to max_window_
    ++s.ack_streak;
    if (s.ack_streak >= 4u) {
        s.ack_streak = 0u;
        if (s.target_window < max_window_) {
            ++s.target_window;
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
    ++s.backpressure_streak;
    if (s.backpressure_streak >= 2u && s.target_window > kVanillaMinWindow) {
        s.target_window = std::max(kVanillaMinWindow, s.target_window / 2u);
        s.backpressure_streak = 0u;
    }
    (void)now_sec;
    return s.target_window;
}

uint32_t TransferWindowController::CheckStallRetransmit(uintptr_t key,
                                                        int32_t pending_count,
                                                        int32_t in_flight,
                                                        int32_t acked_total,
                                                        int32_t total_chunks,
                                                        double now_sec) noexcept {
    if (key == 0u || max_retransmits_ == 0u) return 0u;
    if (pending_count > 0 || in_flight <= 0 || total_chunks <= 0 || acked_total >= total_chunks) {
        return 0u;
    }
    const int idx = FindSlot(key);
    if (idx < 0) return 0u;
    Slot& s = slots_[idx];
    if (s.retransmit_rounds >= max_retransmits_) return 0u;
    if ((now_sec - s.last_progress_sec) < retransmit_sec_) return 0u;

    // Multiplicative decrease on stall timeout + re-queue up to target_window missing chunks
    s.target_window     = std::max(kVanillaMinWindow, s.target_window / 2u);
    s.ack_streak        = 0u;
    s.last_progress_sec = now_sec;
    ++s.retransmit_rounds;
    return s.target_window;
}

uint32_t TransferWindowController::ActiveCount() const noexcept {
    uint32_t cnt = 0u;
    for (const auto& s : slots_) {
        if (s.active) ++cnt;
    }
    return cnt;
}

// ============================================================================
// Live HOI4 CSendFileTransfer & CSteamNetwork Hooks (100% 0-RVA)
// ============================================================================

namespace {

// Verified field offsets of HOI4 CSendFileTransfer (audited fail-closed in hoi4_sigs.cpp)
constexpr size_t kOffAckedPtr       = 0x18u; // uint8_t* acked_flags
constexpr size_t kOffAckedCount     = 0x24u; // int32_t  acked_flags.size
constexpr size_t kOffPendingPtr     = 0x30u; // int32_t* pending_stack
constexpr size_t kOffPendingCap     = 0x38u; // int32_t  pending_stack.capacity
constexpr size_t kOffPendingCount   = 0x3Cu; // int32_t  pending_stack.size
constexpr size_t kOffChunksPtr      = 0x48u; // CPdxArray<uint8_t>* chunks (stride 0x18)
constexpr size_t kOffChunksCount    = 0x54u; // int32_t  chunks.size
constexpr size_t kOffInFlight       = 0x80u; // int32_t  in_flight_chunks
constexpr size_t kOffTotalChunks    = 0x84u; // int32_t  total_chunks
constexpr size_t kOffAckedTotal     = 0x88u; // int32_t  acked_total
constexpr size_t kOffSessionPtr     = 0x90u; // CSession*
constexpr size_t kOffTargetPlayerId = 0x98u; // int32_t  target_player_id
constexpr size_t kOffSessionReady   = 0x3Cu; // uint8_t  CSession::is_connected
constexpr size_t kChunkElemStride   = 0x18u; // sizeof(CPdxArray<uint8_t>)
constexpr size_t kSendChunkSize     = 0x50u; // sizeof(CSendChunk)
constexpr size_t kOffCmdFlag1A      = 0x1Au; // CSendChunk::bImmediate = 1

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
bool                     g_active = false;
uint32_t                 g_hooks_installed = 0u;

alignas(64) std::atomic<uint32_t> g_active_transfers{0};
alignas(64) std::atomic<uint64_t> g_transfers_started{0};
alignas(64) std::atomic<uint64_t> g_transfers_completed{0};
alignas(64) std::atomic<uint64_t> g_chunks_dispatched{0};
alignas(64) std::atomic<uint64_t> g_ack_refills{0};
alignas(64) std::atomic<uint64_t> g_timeout_retransmits{0};
alignas(64) std::atomic<uint64_t> g_backpressure_pauses{0};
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

    // Clamp any negative in_flight drift from duplicate late ACKs
    if (*in_flight_ptr < 0) {
        *in_flight_ptr = 0;
    }

    const double now = NowSec();
    const uintptr_t key = reinterpret_cast<uintptr_t>(self);

    // Check stall/timeout retransmit when pending stack is drained but chunks remain unacked
    uint32_t requeue_budget = 0u;
    uint32_t target_win = TransferWindowController::kVanillaMinWindow;
    {
        SrwExGuard g(&g_ctrl_lock);
        target_win = g_ctrl.GetTargetWindow(key, total_chunks, now);
        if (*pend_cnt_ptr <= 0 && *in_flight_ptr > 0) {
            requeue_budget = g_ctrl.CheckStallRetransmit(
                key, *pend_cnt_ptr, *in_flight_ptr, acked_total, total_chunks, now);
            if (requeue_budget > 0u) {
                target_win = g_ctrl.GetTargetWindow(key, total_chunks, now);
            }
        }
        g_active_transfers.store(g_ctrl.ActiveCount(), std::memory_order_relaxed);
    }

    if (requeue_budget > 0u && pend_cap > 0) {
        const int32_t max_scan = (std::min)({total_chunks, acked_cnt, chunks_cnt});
        const int32_t max_push = (std::min)(static_cast<int32_t>(requeue_budget), pend_cap);
        int32_t pushed = 0;
        // Push highest missing indices first so lowest missing chunk sits at top of LIFO stack
        for (int32_t i = max_scan - 1; i >= 0 && pushed < max_push; --i) {
            if (acked_ptr[i] == 0u) {
                pend_ptr[pushed++] = i;
            }
        }
        if (pushed > 0) {
            *pend_cnt_ptr = pushed;
            const int32_t new_flt = *in_flight_ptr - pushed;
            *in_flight_ptr = (new_flt > 0) ? new_flt : 0;
            g_timeout_retransmits.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    // Main sliding-window dispatch loop (16 KB chunks untouched -> 100% vanilla-peer compatible)
    const int32_t win_cap = static_cast<int32_t>(target_win);
    bool sent_any = false;
    while (*in_flight_ptr < win_cap && *pend_cnt_ptr > 0) {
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
            // Re-push chunk on OOM and yield until next frame
            pend_ptr[*pend_cnt_ptr] = chunk_idx;
            *pend_cnt_ptr = top_idx + 1;
            break;
        }

        const void* chunk_blob = chunks_ptr + static_cast<size_t>(chunk_idx) * kChunkElemStride;
        void* constructed = g_fn_send_chunk_ctor(cmd, chunk_blob, chunk_idx, self, target_id);
        if (!constructed) constructed = cmd;
        reinterpret_cast<uint8_t*>(constructed)[kOffCmdFlag1A] = 1u;

        ++(*in_flight_ptr);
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
    PumpPendingChunks(self);
}

void __fastcall DetourOnChunkReceived(void* self, int32_t chunk_idx) {
    g_orig_on_chunk_rx(self, chunk_idx);
    if (!self) return;

    NotifyMpActivity();

    const auto* base = reinterpret_cast<const uint8_t*>(self);
    const int32_t total_chunks = *reinterpret_cast<const int32_t*>(base + kOffTotalChunks);
    const int32_t acked_total  = *reinterpret_cast<const int32_t*>(base + kOffAckedTotal);
    const int32_t pend_cnt     = *reinterpret_cast<const int32_t*>(base + kOffPendingCount);
    const int32_t in_flight    = *reinterpret_cast<const int32_t*>(base + kOffInFlight);

    bool completed = false;
    uint32_t target_win = TransferWindowController::kVanillaMinWindow;
    {
        SrwExGuard g(&g_ctrl_lock);
        target_win = g_ctrl.OnAckProgress(
            reinterpret_cast<uintptr_t>(self), acked_total, total_chunks, NowSec(), completed);
        g_active_transfers.store(g_ctrl.ActiveCount(), std::memory_order_relaxed);
    }
    if (completed) {
        g_transfers_completed.fetch_add(1u, std::memory_order_relaxed);
        return;
    }

    // Refill pipeline immediately on ACK instead of waiting for next game frame tick
    if (g_cfg.immediate_ack_refill && pend_cnt > 0 && in_flight < static_cast<int32_t>(target_win)) {
        g_ack_refills.fetch_add(1u, std::memory_order_relaxed);
        PumpPendingChunks(self);
    }
}

void __fastcall DetourStartTransfer(void* self, const void* data_arr, uint8_t flush_session) {
    g_orig_start_transfer(self, data_arr, flush_session);
    if (!self) return;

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
    if (self) {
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

} // namespace

bool InitMpAccel(uintptr_t host_base, const MpAccelConfig& cfg) {
    g_cfg = cfg;
    g_active = false;
    g_hooks_installed = 0u;
    if (!cfg.enabled || !host_base) return false;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_qpc_to_sec = (freq.QuadPart > 0) ? (1.0 / static_cast<double>(freq.QuadPart)) : 0.0;

    {
        SrwExGuard g(&g_ctrl_lock);
        g_ctrl.Configure(cfg);
        g_ctrl.Reset();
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

    void* orig_send = nullptr;
    if (!install_hook("HOI4_MpSendPendingChunks", s.rva_mp_send_chunks, s.near_mp_send_chunks,
                      reinterpret_cast<void*>(&DetourSendPendingChunks), &orig_send)) {
        return false;
    }
    g_orig_send_chunks = reinterpret_cast<FnSendPendingChunks>(orig_send);

    void* orig_rx = nullptr;
    if (install_hook("HOI4_MpOnChunkReceived", s.rva_mp_on_chunk_rx, s.near_mp_on_chunk_rx,
                     reinterpret_cast<void*>(&DetourOnChunkReceived), &orig_rx)) {
        g_orig_on_chunk_rx = reinterpret_cast<FnOnChunkReceived>(orig_rx);
    }

    if (s.rva_mp_start_transfer && s.near_mp_start_transfer >= 5) {
        void* orig_start = nullptr;
        if (install_hook("HOI4_MpStartTransfer", s.rva_mp_start_transfer, s.near_mp_start_transfer,
                         reinterpret_cast<void*>(&DetourStartTransfer), &orig_start)) {
            g_orig_start_transfer = reinterpret_cast<FnStartTransfer>(orig_start);
        }
    }

    if (s.rva_mp_transfer_dtor && s.near_mp_transfer_dtor >= 5) {
        void* orig_dtor = nullptr;
        if (install_hook("HOI4_MpTransferDtor", s.rva_mp_transfer_dtor, s.near_mp_transfer_dtor,
                         reinterpret_cast<void*>(&DetourTransferDtor), &orig_dtor)) {
            g_orig_transfer_dtor = reinterpret_cast<FnTransferDtor>(orig_dtor);
        }
    }

    if (s.rva_mp_steam_send_pkt && s.near_mp_steam_send_pkt >= 5) {
        void* orig_steam = nullptr;
        if (install_hook("HOI4_MpSteamSendPacket", s.rva_mp_steam_send_pkt, s.near_mp_steam_send_pkt,
                         reinterpret_cast<void*>(&DetourSteamSendPacket), &orig_steam)) {
            g_orig_steam_send = reinterpret_cast<FnSteamSendPacket>(orig_steam);
        }
    }

    g_active = true;
    return true;
}

void ShutdownMpAccel() {
    SrwExGuard g(&g_ctrl_lock);
    g_ctrl.Reset();
    g_active_transfers.store(0u, std::memory_order_relaxed);
}

MpAccelStats GetMpAccelStats() {
    MpAccelStats st{};
    st.active                = g_active;
    st.hooks_installed       = g_hooks_installed;
    st.transfers_started     = g_transfers_started.load(std::memory_order_relaxed);
    st.transfers_completed   = g_transfers_completed.load(std::memory_order_relaxed);
    st.chunks_dispatched     = g_chunks_dispatched.load(std::memory_order_relaxed);
    st.ack_immediate_refills = g_ack_refills.load(std::memory_order_relaxed);
    st.timeout_retransmits   = g_timeout_retransmits.load(std::memory_order_relaxed);
    st.backpressure_pauses   = g_backpressure_pauses.load(std::memory_order_relaxed);
    st.steam_packets_sent    = g_steam_packets_sent.load(std::memory_order_relaxed);
    {
        SrwExGuard g(&g_ctrl_lock);
        st.active_transfers      = g_ctrl.ActiveCount();
        st.configured_max_window = g_ctrl.MaxWindow();
    }
    return st;
}

} // namespace hoi4_mp
