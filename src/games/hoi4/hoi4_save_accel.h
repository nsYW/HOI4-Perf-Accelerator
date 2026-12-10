#pragma once
#include <cstdint>

namespace hoi4_save {

struct SaveAccelConfig {
    bool   async_save_spool          = true;    // Background atomic disk commit for local .hoi4 saves via AsyncCommitSpool
    bool (*is_mp_active_fn)() noexcept = nullptr; // Optional MP transfer active probe (bypasses async spool during Hotjoin)
};

struct SaveAccelStats {
    bool     active              = false;
    uint32_t hooks_installed     = 0u;
    uint64_t commits_submitted   = 0u;
    uint64_t commits_completed   = 0u;
    uint64_t commits_failed      = 0u;
    uint64_t barrier_flushes     = 0u;
    uint64_t last_raw_bytes      = 0u;
    uint64_t last_handoff_us     = 0u;
    uint64_t last_disk_commit_us = 0u;
};

// Matches safe relative save paths under "save games/" ending in ".hoi4" or ".tmp".
bool IsLocalHoi4SavePath(const char* fname) noexcept;

bool IsSpoolHandle(const void* file) noexcept;

// Call inside BeginHookBatch()..EndHookBatch() (safe under DllMain Loader Lock; spawns zero threads).
bool InitSaveAccel(uintptr_t host_base, const SaveAccelConfig& cfg);

void FlushSaveSpoolBarrier() noexcept;

void ShutdownSaveAccel(bool process_terminating) noexcept;

SaveAccelStats GetSaveAccelStats() noexcept;

} // namespace hoi4_save
