#pragma once
#include <cstdint>

namespace ckit::vfs {
class PhysfsVfsCache;
}

namespace hoi4_startup {

struct StartupAccelConfig {
    bool        shader_disk_cache      = true;  // IAT hook on D3DCOMPILER_47.dll!D3DCompile -> disk DXBC cache
    bool        shader_lookup_cache    = true;  // Phase-0 RW-lock O(1) cache over CGraphics::GetOrLoadShader
    bool        texture_neg_cache      = true;  // Phase-0 64-shard missing-texture negative cache over OpenTextureFile
    bool        physfs_adaptive_buffer = true;  // Clamp 1MB PHYSFS_setBuffer read buffers to actual file size
    bool        startup_prefetch       = true;  // Parallel OS page-cache prewarm from playset manifest
    const char* dll_dir_a              = nullptr;
    const wchar_t* dll_dir_w           = nullptr;
    const char* host_exe_dir_a         = nullptr;
    const char* log_path_a             = nullptr;
    uint32_t    pe_timestamp           = 0;
    uint32_t    pe_size_of_image       = 0;
    const ckit::vfs::PhysfsVfsCache* vfs_cache = nullptr;
};

struct StartupAccelStats {
    bool     shader_cache_active     = false;
    bool     shader_lookup_hooked    = false;
    bool     tex_neg_hooked          = false;
    bool     physfs_buf_hooked       = false;
    bool     prefetch_armed          = false;
    bool     prefetch_learning       = false;
    uint64_t physfs_clamped_calls    = 0;
    uint64_t physfs_bytes_saved      = 0;
    uint64_t prefetch_files_warmed   = 0;
    uint64_t prefetch_bytes_warmed   = 0;
    uint64_t prefetch_elapsed_us     = 0;
    uint64_t shader_hits             = 0;
    uint64_t shader_misses           = 0;
    uint64_t shader_lookup_hits      = 0;
    uint64_t tex_neg_hits            = 0;
    uint64_t vfs_neg_create_hits     = 0;
    uint64_t vfs_getattr_hits        = 0;
    uint64_t vfs_findfirst_neg_hits  = 0;
    uint64_t vfs_findfirst_upgraded  = 0;
    uint32_t vfs_cached_dirs         = 0;
};

// Pure helper exposed for offline unit testing (4KB-aligned clamp for read-mode PhysFS buffers).
uint64_t ComputeAdaptivePhysfsReadBufferSize(uint64_t requested, int64_t file_length) noexcept;

// Call inside BeginHookBatch()..EndHookBatch() (safe under DllMain Loader Lock; spawns zero threads).
bool InitStartupAccel(uintptr_t host_base, const StartupAccelConfig& cfg);

// Call on the first CHourlyTick to finalize/save the startup prefetch manifest and reclaim RAM.
void OnFirstGameplayTick() noexcept;

// Call on plugin shutdown.
void ShutdownStartupAccel(bool process_terminating) noexcept;

StartupAccelStats GetStartupAccelStats() noexcept;

} // namespace hoi4_startup
