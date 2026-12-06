#pragma once
#include <cstdint>

namespace hoi4_bench {

struct BenchConfig {
    bool     log_bench       = true;
    uint32_t auto_exit_hours = 0; // 0 = disabled
    const char* dll_dir      = "";
    void (*on_first_tick)()  = nullptr; // Reclaims Phase-0 VFS cache on first CHourlyTick
};

bool InitHourlyBench(uintptr_t host_base, const BenchConfig& cfg, double plugin_init_ms);

void WriteSummaryReport(const char* dll_dir, const char* pe_summary);

uint64_t GetTotalHoursSimulated() noexcept;

} // namespace hoi4_bench
