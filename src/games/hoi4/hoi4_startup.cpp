#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "hoi4_startup.h"
#include "hoi4_save_accel.h"
#include "hoi4_sigs.h"
#include "d3d_shader_cache.h"
#include "startup_prefetch.h"
#include "physfs_vfs_cache.h"
#include "mod_detect.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "sig_engine.h"
#include <atomic>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace hoi4_startup {

namespace {

using FnPhysfsSetBuffer  = int(__fastcall*)(void* file, uint64_t bufsize);
using FnPhysfsFileLength = int64_t(__fastcall*)(void* file);
using FnGetOrLoadShader  = int32_t(__fastcall*)(void* self,
                                                uintptr_t a2,
                                                uintptr_t a3,
                                                const char* shader_name,
                                                uintptr_t a5,
                                                uintptr_t a6,
                                                const void* defines_arr);
using FnOpenTextureFile  = void**(__fastcall*)(void** out_file, void* path_str_byval, uint8_t log_err);
using FnMsvcStrDtor      = void(__fastcall*)(void* str_obj);

FnPhysfsSetBuffer  g_orig_physfs_set_buffer  = nullptr;
FnPhysfsFileLength g_physfs_file_length      = nullptr;
FnGetOrLoadShader  g_orig_get_or_load_shader = nullptr;
FnOpenTextureFile  g_orig_open_texture_file  = nullptr;
FnMsvcStrDtor      g_msvc_str_dtor           = nullptr;

std::atomic<bool>     g_shader_active{false};
std::atomic<bool>     g_shader_lk_hooked{false};
std::atomic<bool>     g_shader_lk_active{false};
std::atomic<uint64_t> g_shader_lk_hits{0};
std::atomic<bool>     g_tex_neg_hooked{false};
std::atomic<bool>     g_tex_neg_active{false};
std::atomic<uint64_t> g_tex_neg_hits{0};
std::atomic<bool>     g_physfs_hooked{false};
std::atomic<uint64_t> g_physfs_clamped_calls{0};
std::atomic<uint64_t> g_physfs_bytes_saved{0};
const ckit::vfs::PhysfsVfsCache* g_vfs_cache_ref = nullptr;
std::atomic<uint32_t> g_vfs_peak_dirs{0};

struct MsvcStringRaw {
    union {
        char        buf[16];
        const char* ptr;
    } u;
    uint64_t len;
    uint64_t cap;
};
static_assert(sizeof(MsvcStringRaw) == 32, "MSVC std::string layout must be 32 bytes");

struct ShaderLookupEntry {
    void*                    self = nullptr;
    std::string              name;
    std::vector<std::string> defines;
    int32_t                  index = -1;
};

SRWLOCK g_shader_lk_lock = SRWLOCK_INIT;
std::unordered_map<uint64_t, std::vector<ShaderLookupEntry>> g_shader_lk_map;

inline bool ReadMsvcStringView(const MsvcStringRaw& s, std::string_view& out) noexcept {
    if (s.len > 4096u) return false;
    const char* p = (s.cap > 15u) ? s.u.ptr : s.u.buf;
    if (!p && s.len > 0u) return false;
    out = std::string_view(p ? p : "", static_cast<size_t>(s.len));
    return true;
}

inline uint64_t HashShaderKey(void* self,
                              std::string_view name,
                              const MsvcStringRaw* defs,
                              int32_t defs_cnt) noexcept {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](const void* p, size_t n) noexcept {
        h = sig_engine::Fnv1a64(p, n, h);
    };
    const uintptr_t sp = reinterpret_cast<uintptr_t>(self);
    mix(&sp, sizeof(sp));
    mix(name.data(), name.size());
    const uint8_t sep = 0xFFu;
    mix(&sep, 1u);
    mix(&defs_cnt, sizeof(defs_cnt));
    for (int32_t i = 0; i < defs_cnt; ++i) {
        std::string_view dv;
        if (!ReadMsvcStringView(defs[i], dv)) return 0ULL;
        mix(dv.data(), dv.size());
        mix(&sep, 1u);
    }
    return h ? h : 1ULL;
}

int32_t __fastcall DetourGetOrLoadShader(void* self,
                                         uintptr_t a2,
                                         uintptr_t a3,
                                         const char* shader_name,
                                         uintptr_t a5,
                                         uintptr_t a6,
                                         const void* defines_arr) {
    if (!g_shader_lk_active.load(std::memory_order_acquire) ||
        !self || !shader_name || !defines_arr) {
        return g_orig_get_or_load_shader(self, a2, a3, shader_name, a5, a6, defines_arr);
    }

    const auto* arr_bytes = static_cast<const uint8_t*>(defines_arr);
    const auto* defs_ptr  = *reinterpret_cast<const MsvcStringRaw* const*>(arr_bytes);
    const int32_t defs_cnt = *reinterpret_cast<const int32_t*>(arr_bytes + 0x0Cu);
    if (defs_cnt < 0 || defs_cnt > 128 || (defs_cnt > 0 && !defs_ptr)) {
        return g_orig_get_or_load_shader(self, a2, a3, shader_name, a5, a6, defines_arr);
    }

    const std::string_view name_sv(shader_name);
    const uint64_t h = HashShaderKey(self, name_sv, defs_ptr, defs_cnt);
    if (h == 0ULL) {
        return g_orig_get_or_load_shader(self, a2, a3, shader_name, a5, a6, defines_arr);
    }

    // Zero-allocation shared-lock O(1) lookup across all worker threads during startup.
    AcquireSRWLockShared(&g_shader_lk_lock);
    auto it = g_shader_lk_map.find(h);
    if (it != g_shader_lk_map.end()) {
        for (const auto& entry : it->second) {
            if (entry.self == self &&
                entry.name == name_sv &&
                static_cast<int32_t>(entry.defines.size()) == defs_cnt) {
                bool eq = true;
                for (int32_t i = 0; i < defs_cnt; ++i) {
                    std::string_view dv;
                    if (!ReadMsvcStringView(defs_ptr[i], dv) || entry.defines[static_cast<size_t>(i)] != dv) {
                        eq = false;
                        break;
                    }
                }
                if (eq) {
                    const int32_t idx = entry.index;
                    ReleaseSRWLockShared(&g_shader_lk_lock);
                    g_shader_lk_hits.fetch_add(1u, std::memory_order_relaxed);
                    return idx;
                }
            }
        }
    }
    ReleaseSRWLockShared(&g_shader_lk_lock);

    const int32_t idx = g_orig_get_or_load_shader(self, a2, a3, shader_name, a5, a6, defines_arr);
    if (idx >= 0 && g_shader_lk_active.load(std::memory_order_acquire)) {
        ShaderLookupEntry entry{};
        entry.self = self;
        entry.name.assign(name_sv.data(), name_sv.size());
        entry.defines.reserve(static_cast<size_t>(defs_cnt));
        bool valid = true;
        for (int32_t i = 0; i < defs_cnt; ++i) {
            std::string_view dv;
            if (!ReadMsvcStringView(defs_ptr[i], dv)) {
                valid = false;
                break;
            }
            entry.defines.emplace_back(dv.data(), dv.size());
        }
        entry.index = idx;
        if (valid) {
            AcquireSRWLockExclusive(&g_shader_lk_lock);
            if (g_shader_lk_active.load(std::memory_order_relaxed)) {
                auto& bucket = g_shader_lk_map[h];
                bool exists = false;
                for (const auto& cur : bucket) {
                    if (cur.self == entry.self && cur.name == entry.name && cur.defines == entry.defines) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    bucket.push_back(std::move(entry));
                }
            }
            ReleaseSRWLockExclusive(&g_shader_lk_lock);
        }
    }
    return idx;
}

constexpr size_t kTexNegShards = 64u;
struct alignas(64) TexNegShard {
    SRWLOCK lock = SRWLOCK_INIT;
    std::unordered_map<uint64_t, std::vector<std::string>> missing;
};
TexNegShard g_tex_neg_shards[kTexNegShards];

inline bool NormalizeTexPathStack(std::string_view src, char (&dst)[512], size_t& out_len) noexcept {
    if (src.empty() || src.size() >= sizeof(dst)) return false;
    size_t n = 0u;
    for (char c : src) {
        uint8_t b = static_cast<uint8_t>(c);
        if (b < 0x20u || b >= 0x80u) return false;
        if (b == '\\') b = '/';
        else if (b >= 'A' && b <= 'Z') b = static_cast<uint8_t>(b + 32);
        dst[n++] = static_cast<char>(b);
    }
    dst[n] = '\0';
    out_len = n;
    return true;
}

void** __fastcall DetourOpenTextureFile(void** out_file, void* path_str_byval, uint8_t log_err) {
    if (!g_tex_neg_active.load(std::memory_order_acquire) ||
        !out_file || !path_str_byval || !g_msvc_str_dtor) {
        return g_orig_open_texture_file(out_file, path_str_byval, log_err);
    }

    std::string_view raw_sv;
    const auto* ms = reinterpret_cast<const MsvcStringRaw*>(path_str_byval);
    char norm[512];
    size_t nlen = 0u;
    if (!ReadMsvcStringView(*ms, raw_sv) || !NormalizeTexPathStack(raw_sv, norm, nlen)) {
        return g_orig_open_texture_file(out_file, path_str_byval, log_err);
    }

    const std::string_view key_sv(norm, nlen);
    const uint64_t h = sig_engine::Fnv1a64(norm, nlen, 14695981039346656037ULL);
    TexNegShard& sh = g_tex_neg_shards[(h ^ (h >> 16)) & (kTexNegShards - 1u)];

    AcquireSRWLockShared(&sh.lock);
    auto it = sh.missing.find(h);
    if (it != sh.missing.end()) {
        for (const auto& s : it->second) {
            if (s == key_sv) {
                ReleaseSRWLockShared(&sh.lock);
                *out_file = nullptr;
                g_msvc_str_dtor(path_str_byval);
                g_tex_neg_hits.fetch_add(1u, std::memory_order_relaxed);
                return out_file;
            }
        }
    }
    ReleaseSRWLockShared(&sh.lock);

    void** ret = g_orig_open_texture_file(out_file, path_str_byval, log_err);
    if (ret && *ret == nullptr && g_tex_neg_active.load(std::memory_order_acquire)) {
        AcquireSRWLockExclusive(&sh.lock);
        if (g_tex_neg_active.load(std::memory_order_relaxed)) {
            auto& bucket = sh.missing[h];
            bool exists = false;
            for (const auto& s : bucket) {
                if (s == key_sv) { exists = true; break; }
            }
            if (!exists) {
                bucket.emplace_back(norm, nlen);
            }
        }
        ReleaseSRWLockExclusive(&sh.lock);
    }
    return ret;
}

eng::io::StartupPrefetchEngine g_prefetch_engine{65536u};
std::wstring                   g_manifest_path;
uint64_t                       g_playset_hash = 0;
std::vector<std::wstring>      g_pending_paths;
std::atomic<bool>              g_prefetch_armed{false};
std::atomic<bool>              g_prefetch_learning{false};
std::atomic<bool>              g_prefetch_finalized{false};

uint64_t ComputeHoi4PlaysetHash(const char* host_exe_dir, uint32_t pe_ts, uint32_t pe_img) {
    uint64_t h = 14695981039346656037ULL;
    auto feed = [&](const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        for (size_t i = 0; i < n; ++i) {
            h ^= static_cast<uint64_t>(b[i]);
            h *= 1099511628211ULL;
        }
    };
    // Manifest schema salt: ensures clean real-files-only recording supersedes legacy manifests.
    static constexpr uint32_t kManifestSalt = 0x5245414Cu; // "REAL"
    feed(&kManifestSalt, sizeof(kManifestSalt));
    feed(&pe_ts, sizeof(pe_ts));
    feed(&pe_img, sizeof(pe_img));

    const std::wstring udir = ckit::mod::ResolveGameUserDir(
        host_exe_dir, L"Paradox Interactive\\Hearts of Iron IV");
    if (!udir.empty()) {
        std::wstring dlc_json = udir;
        if (dlc_json.back() != L'\\' && dlc_json.back() != L'/') dlc_json += L'\\';
        dlc_json += L"dlc_load.json";
        HANDLE hf = CreateFileW(dlc_json.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            uint8_t buf[4096];
            DWORD rd = 0;
            while (ReadFile(hf, buf, sizeof(buf), &rd, nullptr) && rd > 0) {
                feed(buf, rd);
            }
            CloseHandle(hf);
        }
    }
    return h ? h : 1ULL;
}

void OnStartupAssetRead(const wchar_t* path) noexcept {
    if (g_prefetch_armed.exchange(false, std::memory_order_acq_rel)) {
        // Safely outside DllMain Loader Lock: launch parallel OS page-cache prewarm.
        g_prefetch_engine.launch_prefetch(
            std::move(g_pending_paths), 8u, 1536ULL * 1024ULL * 1024ULL, nullptr);
    }
    if (path && g_prefetch_learning.load(std::memory_order_relaxed)) {
        g_prefetch_engine.record_access(std::wstring_view(path), 0u);
    }
}

int __fastcall DetourPhysfsSetBuffer(void* file, uint64_t bufsize) {
    if (hoi4_save::IsSpoolHandle(file)) {
        return 1;
    }
    if (file && bufsize > 65536ULL && g_physfs_file_length) {
        const uint8_t for_reading = *reinterpret_cast<const uint8_t*>(
            reinterpret_cast<const uint8_t*>(file) + 8u);
        if (for_reading != 0u) {
            const int64_t flen = g_physfs_file_length(file);
            const uint64_t clamped = ComputeAdaptivePhysfsReadBufferSize(bufsize, flen);
            if (clamped < bufsize) {
                g_physfs_clamped_calls.fetch_add(1u, std::memory_order_relaxed);
                g_physfs_bytes_saved.fetch_add(bufsize - clamped, std::memory_order_relaxed);
                bufsize = clamped;
            }
        }
    }
    return g_orig_physfs_set_buffer(file, bufsize);
}

} // namespace

uint64_t ComputeAdaptivePhysfsReadBufferSize(uint64_t requested, int64_t file_length) noexcept {
    if (requested <= 65536ULL || file_length <= 0) {
        return requested;
    }
    const uint64_t flen = static_cast<uint64_t>(file_length);
    if (flen >= requested) {
        return requested;
    }
    uint64_t aligned = (flen + 4095ULL) & ~4095ULL;
    if (aligned < 4096ULL) aligned = 4096ULL;
    return (aligned < requested) ? aligned : requested;
}

bool InitStartupAccel(uintptr_t host_base, const StartupAccelConfig& cfg) {
    bool any_ok = false;
    g_vfs_cache_ref = cfg.vfs_cache;

    // 1. Zero-signature DX11 D3DCOMPILER_47.dll!D3DCompile disk DXBC cache
    if (cfg.shader_disk_cache && cfg.dll_dir_w && cfg.dll_dir_w[0]) {
        std::wstring cache_dir(cfg.dll_dir_w);
        if (cache_dir.back() != L'\\' && cache_dir.back() != L'/') cache_dir += L'\\';
        cache_dir += L"hoi4_shader_cache";

        eng::gfx::ShaderCacheConfig scfg{};
        scfg.host_base        = host_base;
        scfg.cache_dir        = cache_dir.c_str();
        scfg.compiler_dll     = "D3DCOMPILER_47.dll";
        scfg.log_path         = cfg.log_path_a;
        scfg.pinned_permanent = true;
        if (eng::gfx::InitD3DShaderCache(scfg)) {
            g_shader_active.store(true, std::memory_order_release);
            any_ok = true;
        }
    }

    // 1b. Phase-0 RW-lock O(1) shader lookup cache (eliminates 16-worker mutex contention in InitSpriteTypes)
    if (cfg.shader_lookup_cache &&
        hoi4_sigs::g_sigs.rva_get_or_load_shader &&
        hoi4_sigs::g_sigs.near_get_or_load_shader >= 5u) {
        const uintptr_t addr = host_base + hoi4_sigs::g_sigs.rva_get_or_load_shader;
        const size_t abs_len = sig_x64::AutoComputeNearLen(
            reinterpret_cast<const uint8_t*>(addr), 32u, 14u);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto(
                "HOI4_GetOrLoadShader(Phase0RWCache)",
                addr,
                hoi4_sigs::g_sigs.near_get_or_load_shader,
                abs_len ? abs_len : 14u,
                reinterpret_cast<void*>(&DetourGetOrLoadShader),
                &orig) && orig) {
            g_orig_get_or_load_shader = reinterpret_cast<FnGetOrLoadShader>(orig);
            g_shader_lk_hooked.store(true, std::memory_order_release);
            g_shader_lk_active.store(true, std::memory_order_release);
            any_ok = true;
        }
    }

    // 1c. Phase-0 64-shard missing-texture negative cache (short-circuits repeated missing .dds/.tga/.png probes)
    if (cfg.texture_neg_cache &&
        hoi4_sigs::g_sigs.rva_open_texture_file &&
        hoi4_sigs::g_sigs.rva_msvc_str_dtor &&
        hoi4_sigs::g_sigs.near_open_texture_file >= 5u) {
        const uintptr_t addr = host_base + hoi4_sigs::g_sigs.rva_open_texture_file;
        const size_t abs_len = sig_x64::AutoComputeNearLen(
            reinterpret_cast<const uint8_t*>(addr), 32u, 14u);
        g_msvc_str_dtor = reinterpret_cast<FnMsvcStrDtor>(host_base + hoi4_sigs::g_sigs.rva_msvc_str_dtor);
        void* orig = nullptr;
        if (eng::patch::InstallInlineAuto(
                "HOI4_OpenTextureFile(Phase0NegCache)",
                addr,
                hoi4_sigs::g_sigs.near_open_texture_file,
                abs_len ? abs_len : 14u,
                reinterpret_cast<void*>(&DetourOpenTextureFile),
                &orig) && orig) {
            g_orig_open_texture_file = reinterpret_cast<FnOpenTextureFile>(orig);
            g_tex_neg_hooked.store(true, std::memory_order_release);
            g_tex_neg_active.store(true, std::memory_order_release);
            any_ok = true;
        }
    }

    // 2. Adaptive PHYSFS_setBuffer read-buffer clamping (0-RVA PE export resolution)
    if (cfg.physfs_adaptive_buffer) {
        ckit::vfs::PhysfsExports pex{};
        if (ckit::vfs::ResolvePhysfsExports(host_base, pex) &&
            pex.set_buffer && pex.file_length) {
            const uintptr_t setbuf_addr = reinterpret_cast<uintptr_t>(pex.set_buffer);
            const auto* code = reinterpret_cast<const uint8_t*>(setbuf_addr);
            const size_t hook_len = sig_x64::AutoComputeNearLen(code, 32u);
            const size_t abs_len  = sig_x64::AutoComputeNearLen(code, 32u, 14u);
            if (hook_len >= 5u) {
                g_physfs_file_length = reinterpret_cast<FnPhysfsFileLength>(pex.file_length);
                void* orig = nullptr;
                if (eng::patch::InstallInlineAuto(
                        "PHYSFS_setBuffer(AdaptiveClamp)",
                        setbuf_addr,
                        hook_len,
                        abs_len ? abs_len : 14u,
                        reinterpret_cast<void*>(&DetourPhysfsSetBuffer),
                        &orig) && orig) {
                    g_orig_physfs_set_buffer = reinterpret_cast<FnPhysfsSetBuffer>(orig);
                    g_physfs_hooked.store(true, std::memory_order_release);
                    any_ok = true;
                }
            }
        }
    }

    // 3. Playset-keyed parallel OS page-cache prewarmer (deferred launch outside DllMain)
    if (cfg.startup_prefetch && cfg.dll_dir_w && cfg.dll_dir_w[0]) {
        g_manifest_path.assign(cfg.dll_dir_w);
        if (g_manifest_path.back() != L'\\' && g_manifest_path.back() != L'/') {
            g_manifest_path += L'\\';
        }
        g_manifest_path += L"hoi4_startup_manifest.bin";

        g_playset_hash = ComputeHoi4PlaysetHash(cfg.host_exe_dir_a, cfg.pe_timestamp, cfg.pe_size_of_image);
        g_pending_paths.clear();
        if (eng::io::StartupPrefetchEngine::load_manifest(g_manifest_path, g_playset_hash, g_pending_paths) &&
            !g_pending_paths.empty()) {
            g_prefetch_engine.stop_recording();
            g_prefetch_learning.store(false, std::memory_order_release);
            g_prefetch_armed.store(true, std::memory_order_release);
        } else {
            g_prefetch_engine.reset_recording(true);
            g_prefetch_learning.store(true, std::memory_order_release);
            g_prefetch_armed.store(false, std::memory_order_release);
        }
        ckit::vfs::SetStartupReadObserver(&OnStartupAssetRead);
        any_ok = true;
    }

    return any_ok;
}

void OnFirstGameplayTick() noexcept {
    if (g_prefetch_finalized.exchange(true, std::memory_order_acq_rel)) return;
    if (g_vfs_cache_ref) {
        g_vfs_peak_dirs.store(g_vfs_cache_ref->CachedDirCount(), std::memory_order_relaxed);
    }
    ckit::vfs::SetStartupReadObserver(nullptr);
    g_prefetch_armed.store(false, std::memory_order_release);

    if (g_shader_lk_active.exchange(false, std::memory_order_acq_rel)) {
        AcquireSRWLockExclusive(&g_shader_lk_lock);
        g_shader_lk_map.clear();
        ReleaseSRWLockExclusive(&g_shader_lk_lock);
    }
    if (g_tex_neg_active.exchange(false, std::memory_order_acq_rel)) {
        for (size_t i = 0; i < kTexNegShards; ++i) {
            AcquireSRWLockExclusive(&g_tex_neg_shards[i].lock);
            g_tex_neg_shards[i].missing.clear();
            ReleaseSRWLockExclusive(&g_tex_neg_shards[i].lock);
        }
    }

    if (g_prefetch_learning.exchange(false, std::memory_order_acq_rel)) {
        g_prefetch_engine.stop_recording();
        if (!g_manifest_path.empty() && g_prefetch_engine.recorded_count() >= 64u) {
            g_prefetch_engine.save_manifest(g_manifest_path, g_playset_hash);
        }
    } else {
        g_prefetch_engine.wait_complete();
    }
}

void ShutdownStartupAccel(bool process_terminating) noexcept {
    ckit::vfs::SetStartupReadObserver(nullptr);
    g_prefetch_armed.store(false, std::memory_order_release);
    g_prefetch_learning.store(false, std::memory_order_release);
    g_shader_lk_active.store(false, std::memory_order_release);
    g_tex_neg_active.store(false, std::memory_order_release);
    g_prefetch_engine.shutdown(process_terminating);
    if (!process_terminating) {
        AcquireSRWLockExclusive(&g_shader_lk_lock);
        g_shader_lk_map.clear();
        ReleaseSRWLockExclusive(&g_shader_lk_lock);
        for (size_t i = 0; i < kTexNegShards; ++i) {
            AcquireSRWLockExclusive(&g_tex_neg_shards[i].lock);
            g_tex_neg_shards[i].missing.clear();
            ReleaseSRWLockExclusive(&g_tex_neg_shards[i].lock);
        }
        g_vfs_cache_ref = nullptr;
        eng::gfx::ShutdownD3DShaderCache();
    }
}

StartupAccelStats GetStartupAccelStats() noexcept {
    StartupAccelStats st{};
    st.shader_cache_active   = g_shader_active.load(std::memory_order_acquire);
    st.shader_lookup_hooked  = g_shader_lk_hooked.load(std::memory_order_acquire);
    st.tex_neg_hooked        = g_tex_neg_hooked.load(std::memory_order_acquire);
    st.physfs_buf_hooked     = g_physfs_hooked.load(std::memory_order_acquire);
    st.prefetch_armed        = g_prefetch_armed.load(std::memory_order_acquire);
    st.prefetch_learning     = g_prefetch_learning.load(std::memory_order_acquire);
    st.physfs_clamped_calls  = g_physfs_clamped_calls.load(std::memory_order_relaxed);
    st.physfs_bytes_saved    = g_physfs_bytes_saved.load(std::memory_order_relaxed);
    st.shader_lookup_hits    = g_shader_lk_hits.load(std::memory_order_relaxed);
    st.tex_neg_hits          = g_tex_neg_hits.load(std::memory_order_relaxed);
    if (g_vfs_cache_ref) {
        st.vfs_neg_create_hits    = g_vfs_cache_ref->CreateFileNegHits();
        st.vfs_getattr_hits       = g_vfs_cache_ref->GetAttrCacheHits();
        st.vfs_findfirst_neg_hits = g_vfs_cache_ref->FindFirstNegHits();
        st.vfs_findfirst_upgraded = g_vfs_cache_ref->FindFirstUpgraded();
        st.vfs_cached_dirs        = g_vfs_cache_ref->PeakCachedDirCount();
    }
    const auto pst = g_prefetch_engine.stats();
    st.prefetch_files_warmed = pst.files_prefetched;
    st.prefetch_bytes_warmed = pst.bytes_prefetched;
    st.prefetch_elapsed_us   = pst.elapsed_us;
    const auto sst = eng::gfx::GetD3DShaderCacheStats();
    st.shader_hits   = sst.cache_hits;
    st.shader_misses = sst.cache_misses;
    return st;
}

} // namespace hoi4_startup
