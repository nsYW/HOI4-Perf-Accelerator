#pragma once
#include <cstddef>
#include <cstdint>

namespace hoi4_mp {

using MpActivityCallback = void(*)() noexcept;

struct MpAccelConfig {
    bool               enabled                = true;
    uint32_t           max_in_flight_chunks   = 48u;  // 48 * 16 KB = 768 KB raw (~1.0 MB wire, 6x vanilla cap 8)
    uint32_t           init_in_flight_chunks  = 32u;  // 32 * 16 KB = 512 KB raw initial burst
    bool               immediate_ack_refill   = true; // Refill window immediately inside OnChunkReceived
    double             retransmit_timeout_sec = 10.0; // Re-queue unacked chunks if transfer stalls
    uint32_t           max_retransmit_rounds  = 8u;   // Cap retransmit rounds so dead peers disconnect cleanly
    MpActivityCallback mp_activity_cb         = nullptr;
};

struct MpAccelStats {
    bool     active                = false;
    uint32_t hooks_installed       = 0;
    uint32_t active_transfers      = 0;
    uint32_t configured_max_window = 0;
    uint64_t transfers_started     = 0;
    uint64_t transfers_completed   = 0;
    uint64_t chunks_dispatched     = 0;
    uint64_t ack_immediate_refills = 0;
    uint64_t timeout_retransmits   = 0;
    uint64_t backpressure_pauses   = 0;
    uint64_t steam_packets_sent    = 0;
};

// Pure, game-state-free adaptive window controller for HOI4's pipelined 16 KB CSendFileTransfer
// (exposed here so offline unit tests can exhaustively verify AIMD, backpressure, and stall recovery).
class TransferWindowController {
public:
    static constexpr size_t   kMaxSlots            = 64u;
    static constexpr uint32_t kVanillaMinWindow    = 8u;
    static constexpr uint32_t kHardMaxWindow       = 128u;

    struct Slot {
        uintptr_t key                 = 0;
        int32_t   total_chunks        = 0;
        uint32_t  target_window       = kVanillaMinWindow;
        uint32_t  ack_streak          = 0;
        uint32_t  backpressure_streak = 0;
        uint32_t  retransmit_rounds   = 0;
        double    last_progress_sec   = 0.0;
        bool      active              = false;
    };

    void Configure(const MpAccelConfig& cfg) noexcept;
    void Reset() noexcept;

    uint32_t OnStart(uintptr_t key, int32_t total_chunks, double now_sec) noexcept;
    void     OnDestroyed(uintptr_t key) noexcept;
    uint32_t GetTargetWindow(uintptr_t key, int32_t total_chunks, double now_sec) noexcept;

    // Returns updated target window; sets out_completed if acked_total >= total_chunks.
    uint32_t OnAckProgress(uintptr_t key,
                           int32_t acked_total,
                           int32_t total_chunks,
                           double now_sec,
                           bool& out_completed) noexcept;

    // Called when Steam P2P SendPacket returns failure during chunk dispatch.
    uint32_t OnBackpressure(uintptr_t key, double now_sec) noexcept;

    // Returns > 0 (max chunks to re-queue) if transfer has stalled past retransmit_timeout_sec.
    uint32_t CheckStallRetransmit(uintptr_t key,
                                  int32_t pending_count,
                                  int32_t in_flight,
                                  int32_t acked_total,
                                  int32_t total_chunks,
                                  double now_sec) noexcept;

    uint32_t ActiveCount() const noexcept;
    uint32_t MaxWindow() const noexcept { return max_window_; }

private:
    int FindSlot(uintptr_t key) const noexcept;
    int AcquireSlot(uintptr_t key, int32_t total_chunks, double now_sec) noexcept;

    uint32_t max_window_        = 48u;
    uint32_t init_window_       = 32u;
    double   retransmit_sec_    = 10.0;
    uint32_t max_retransmits_   = 8u;
    Slot     slots_[kMaxSlots]{};
};

bool InitMpAccel(uintptr_t host_base, const MpAccelConfig& cfg);
void ShutdownMpAccel();
MpAccelStats GetMpAccelStats();

} // namespace hoi4_mp
