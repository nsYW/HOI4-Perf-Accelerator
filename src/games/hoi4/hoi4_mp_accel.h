#pragma once
#include <cstddef>
#include <cstdint>

namespace hoi4_mp {

using MpActivityCallback = void(*)() noexcept;

struct MpAccelConfig {
    bool               enabled                = true;
    uint32_t           max_in_flight_chunks   = 48u;
    uint32_t           init_in_flight_chunks  = 32u;
    bool               immediate_ack_refill   = true;
    bool               bbr_pacing             = true;
    double             retransmit_timeout_sec = 10.0;
    uint32_t           max_retransmit_rounds  = 8u;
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
    uint64_t pacing_defers         = 0;
    uint64_t steam_packets_sent    = 0;
};

class TransferWindowController {
public:
    static constexpr size_t   kMaxSlots            = 64u;
    static constexpr size_t   kRttRingSize         = 256u;
    static constexpr size_t   kRttRingMask         = kRttRingSize - 1u;
    static constexpr uint32_t kVanillaMinWindow    = 8u;
    static constexpr uint32_t kHardMaxWindow       = 128u;
    static constexpr double   kProbeBwGains[8]     = { 1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0 };

    struct Slot {
        uintptr_t key                 = 0;
        int32_t   total_chunks        = 0;
        uint32_t  target_window       = kVanillaMinWindow;
        uint32_t  ack_streak          = 0;
        uint32_t  backpressure_streak = 0;
        uint32_t  retransmit_rounds   = 0;
        double    last_progress_sec   = 0.0;
        int32_t   last_acked_total    = 0;
        int32_t   bw_last_acked_total = 0;
        double    last_ack_sec        = 0.0;
        double    last_dispatch_sec   = 0.0;
        double    min_rtt_sec         = 0.05;
        double    min_rtt_stamp_sec   = 0.0;
        double    btl_bw_cps          = 0.0;
        double    token_bucket        = 0.0;
        double    last_refill_sec     = 0.0;
        double    gain_cycle_stamp_sec = 0.0;
        double    send_ts[kRttRingSize]{};
        int32_t   send_chunk_id[kRttRingSize]{};
        uint8_t   gain_cycle_idx      = 0u;
        bool      has_rtt_sample      = false;
        bool      active              = false;
    };

    void Configure(const MpAccelConfig& cfg) noexcept;
    void Reset() noexcept;

    uint32_t OnStart(uintptr_t key, int32_t total_chunks, double now_sec) noexcept;
    void     OnDestroyed(uintptr_t key) noexcept;
    uint32_t GetTargetWindow(uintptr_t key, int32_t total_chunks, double now_sec) noexcept;

    void OnChunkDispatched(uintptr_t key, int32_t chunk_idx, double now_sec) noexcept;

    uint32_t OnAckProgress(uintptr_t key,
                           int32_t acked_total,
                           int32_t total_chunks,
                           double now_sec,
                           bool& out_completed,
                           int32_t acked_chunk_idx = -1) noexcept;

    uint32_t OnBackpressure(uintptr_t key, double now_sec) noexcept;

    uint32_t AcquirePacingBudget(uintptr_t key,
                                 int32_t in_flight,
                                 uint32_t desired_chunks,
                                 double now_sec) noexcept;

    uint32_t CheckStallRetransmit(uintptr_t key,
                                  int32_t pending_count,
                                  int32_t in_flight,
                                  int32_t acked_total,
                                  int32_t total_chunks,
                                  double now_sec) noexcept;

    double   GetSlotMinRtt(uintptr_t key) const noexcept;
    uint8_t  GetSlotGainPhase(uintptr_t key) const noexcept;
    uint32_t ActiveCount() const noexcept;
    uint32_t MaxWindow() const noexcept { return max_window_; }

private:
    int FindSlot(uintptr_t key) const noexcept;
    int AcquireSlot(uintptr_t key, int32_t total_chunks, double now_sec) noexcept;

    uint32_t max_window_        = 48u;
    uint32_t init_window_       = 32u;
    bool     bbr_pacing_        = true;
    double   retransmit_sec_    = 10.0;
    uint32_t max_retransmits_   = 8u;
    Slot     slots_[kMaxSlots]{};
};

bool InitMpAccel(uintptr_t host_base, const MpAccelConfig& cfg);
void ShutdownMpAccel(bool process_terminating = false);
MpAccelStats GetMpAccelStats(bool process_terminating = false);

}
