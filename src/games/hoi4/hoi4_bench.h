#pragma once
#include <cstdint>

namespace hoi4_bench {

struct BenchConfig {
    bool     log_bench       = true;
    uint32_t auto_exit_hours = 0;
    const char* dll_dir      = "";
    void (*on_first_tick)()  = nullptr;
};

bool InitHourlyBench(uintptr_t host_base, const BenchConfig& cfg, double plugin_init_ms);

void WriteSummaryReport(const char* dll_dir, const char* pe_summary, bool process_terminating = false);

}
