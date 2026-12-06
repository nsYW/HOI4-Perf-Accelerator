#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "hoi4_save_accel.h"
#include "async_commit_spool.h"
#include "physfs_vfs_cache.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include <atomic>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace hoi4_save {

namespace {

using FnPhysfsOpenWrite   = void*(__fastcall*)(const char* fname);
using FnPhysfsWriteBytes  = int64_t(__fastcall*)(void* file, const void* buf, uint64_t len);
using FnPhysfsWrite       = int64_t(__fastcall*)(void* file, const void* buf, uint32_t obj_sz, uint32_t obj_cnt);
using FnPhysfsFlush       = int(__fastcall*)(void* file);
using FnPhysfsTell        = int64_t(__fastcall*)(void* file);
using FnPhysfsSeek        = int(__fastcall*)(void* file, uint64_t pos);
using FnPhysfsFileLength  = int64_t(__fastcall*)(void* file);
using FnPhysfsClose       = int(__fastcall*)(void* file);
using FnPhysfsGetWriteDir = const char*(__fastcall*)();
using FnPhysfsDoOpenWrite = void*(__fastcall*)(const char* fname, int appending);
using FnPhysfsOpenRead    = void*(__fastcall*)(const char* fname);
using FnPhysfsOpenAppend  = void*(__fastcall*)(const char* fname);
using FnPhysfsDelete      = int(__fastcall*)(const char* fname);
using FnPhysfsStat        = int(__fastcall*)(const char* fname, void* st);
using FnPhysfsExists      = int(__fastcall*)(const char* fname);
using FnPhysfsEnumerate   = int(__fastcall*)(const char* dir, void* cb, void* data);
using FnPhysfsEnumFiles   = char**(__fastcall*)(const char* dir);
using FnMoveFileExW       = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);
using FnDeleteFileW       = BOOL(WINAPI*)(LPCWSTR);

struct SpoolWriteHandle {
    std::wstring         target_path;
    std::vector<uint8_t> buf;
    uint64_t             pos = 0u;
    bool                 overflowed = false;
};

constexpr size_t kMaxSpoolSaveBytes = 512u * 1024u * 1024u;

eng::save::AsyncCommitSpool g_spool{8u};
SRWLOCK                     g_handles_lock = SRWLOCK_INIT;
std::unordered_map<const void*, SpoolWriteHandle*> g_handles;
std::atomic<uint32_t>       g_active_handles{0u};
std::atomic<uint32_t>       g_pending_commits{0u};
std::atomic<uint64_t>       g_barrier_flushes{0u};
std::atomic<bool>           g_active{false};
std::atomic<uint32_t>       g_hooks_installed{0u};
bool                      (*g_is_mp_active_fn)() noexcept = nullptr;

FnPhysfsOpenWrite   g_orig_open_write   = nullptr;
FnPhysfsDoOpenWrite g_orig_do_open_write = nullptr;
FnPhysfsWriteBytes  g_orig_write_bytes  = nullptr;
FnPhysfsWrite       g_orig_write        = nullptr;
FnPhysfsFlush       g_orig_flush        = nullptr;
FnPhysfsTell        g_orig_tell         = nullptr;
FnPhysfsSeek        g_orig_seek         = nullptr;
FnPhysfsFileLength  g_orig_file_length  = nullptr;
FnPhysfsClose       g_orig_close        = nullptr;
FnPhysfsGetWriteDir g_get_write_dir     = nullptr;
FnPhysfsOpenRead    g_orig_open_read    = nullptr;
FnPhysfsOpenAppend  g_orig_open_append  = nullptr;
FnPhysfsDelete      g_orig_delete       = nullptr;
FnPhysfsStat        g_orig_stat         = nullptr;
FnPhysfsExists      g_orig_exists       = nullptr;
FnPhysfsEnumerate   g_orig_enumerate    = nullptr;
FnPhysfsEnumFiles   g_orig_enum_files   = nullptr;
std::atomic<FnMoveFileExW> g_orig_move_file_ex_w{nullptr};
std::atomic<FnDeleteFileW> g_orig_delete_file_w{nullptr};

inline char ToLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool ContainsSaveGamesAscii(const char* s) noexcept {
    if (!s || !s[0]) return true; // Empty/root enum may list save games dir
    if ((s[0] == '/' || s[0] == '\\') && s[1] == '\0') return true;
    static constexpr char kNeedle[] = "save games";
    constexpr size_t kN = sizeof(kNeedle) - 1u;
    for (const char* p = s; *p; ++p) {
        size_t k = 0u;
        while (k < kN && p[k] && ToLowerAscii(p[k]) == kNeedle[k]) ++k;
        if (k == kN) return true;
    }
    return false;
}

bool ContainsSaveGamesWide(LPCWSTR s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "save games";
    constexpr size_t kN = sizeof(kNeedle) - 1u;
    for (const wchar_t* p = s; *p; ++p) {
        size_t k = 0u;
        while (k < kN && p[k]) {
            wchar_t wc = p[k];
            if (wc >= L'A' && wc <= L'Z') wc = static_cast<wchar_t>(wc + 32);
            if (wc != static_cast<wchar_t>(kNeedle[k])) break;
            ++k;
        }
        if (k == kN) return true;
    }
    return false;
}

bool Utf8ToWide(const char* src, std::wstring& out) {
    out.clear();
    if (!src || !src[0]) return false;
    const int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, nullptr, 0);
    if (n <= 1) return false;
    out.resize(static_cast<size_t>(n - 1));
    return MultiByteToWideChar(CP_UTF8, 0, src, -1, out.data(), n) == n;
}

bool BuildTargetSavePathW(const char* write_dir, const char* rel_fname, std::wstring& out) {
    std::wstring wdir, wrel;
    if (!Utf8ToWide(write_dir, wdir) || !Utf8ToWide(rel_fname, wrel)) return false;
    for (wchar_t& ch : wdir) {
        if (ch == L'/') ch = L'\\';
    }
    while (!wdir.empty() && wdir.back() == L'\\') wdir.pop_back();
    size_t start = 0u;
    while (start < wrel.size() && (wrel[start] == L'/' || wrel[start] == L'\\')) ++start;
    if (start >= wrel.size()) return false;
    std::wstring norm_rel = wrel.substr(start);
    for (wchar_t& ch : norm_rel) {
        if (ch == L'/') ch = L'\\';
    }
    out = wdir + L'\\' + norm_rel;
    return !out.empty();
}

void EnsureParentDirExistsW(const std::wstring& file_path) {
    const size_t slash = file_path.rfind(L'\\');
    if (slash == std::wstring::npos || slash <= 2u) return;
    std::wstring dir = file_path.substr(0u, slash);
    CreateDirectoryW(dir.c_str(), nullptr);
}

SpoolWriteHandle* LookupSpoolHandle(const void* file) noexcept {
    if (!file || g_active_handles.load(std::memory_order_acquire) == 0u) return nullptr;
    AcquireSRWLockShared(&g_handles_lock);
    auto it = g_handles.find(file);
    SpoolWriteHandle* h = (it != g_handles.end()) ? it->second : nullptr;
    ReleaseSRWLockShared(&g_handles_lock);
    return h;
}

void* ResolveHostExportByNameOrPrefix(uintptr_t host_base,
                                      const char* plain,
                                      const char* mangled_prefix) noexcept {
    if (!host_base) return nullptr;
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(host_base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return nullptr;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            host_base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return nullptr;
        const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
        const auto& dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dd.VirtualAddress || dd.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
            dd.VirtualAddress >= img_sz) return nullptr;
        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(host_base + dd.VirtualAddress);
        const auto* names = reinterpret_cast<const uint32_t*>(host_base + exp->AddressOfNames);
        const auto* ords  = reinterpret_cast<const uint16_t*>(host_base + exp->AddressOfNameOrdinals);
        const auto* funcs = reinterpret_cast<const uint32_t*>(host_base + exp->AddressOfFunctions);
        const size_t mlen = mangled_prefix ? std::strlen(mangled_prefix) : 0u;
        void* found = nullptr;
        uint32_t matches = 0u;
        for (uint32_t i = 0u; i < exp->NumberOfNames; ++i) {
            const uint32_t nrva = names[i];
            if (!nrva || nrva >= img_sz) continue;
            const char* sym = reinterpret_cast<const char*>(host_base + nrva);
            bool eq = (plain && std::strcmp(sym, plain) == 0) ||
                      (mangled_prefix && std::strncmp(sym, mangled_prefix, mlen) == 0);
            if (!eq) continue;
            ++matches;
            if (matches > 1u) return nullptr; // Fail closed on overloaded export
            const uint16_t ord = ords[i];
            if (ord >= exp->NumberOfFunctions) return nullptr;
            const uint32_t frva = funcs[ord];
            if (!frva || frva >= img_sz) return nullptr;
            found = reinterpret_cast<void*>(host_base + frva);
        }
        return (matches == 1u) ? found : nullptr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

bool InstallExportHook(const char* name, void* target, void* detour, void** out_orig) {
    if (!target || !detour || !out_orig) return false;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    const auto* code = reinterpret_cast<const uint8_t*>(addr);
    const size_t near_len = sig_x64::AutoComputeNearLen(code, 32u);
    const size_t abs_len  = sig_x64::AutoComputeNearLen(code, 32u, 14u);
    if (near_len < 5u) return false;
    return eng::patch::InstallInlineAuto(
        name, addr, near_len, abs_len ? abs_len : 14u, detour, out_orig) && (*out_orig != nullptr);
}

void* __fastcall DetourPhysfsOpenWrite(const char* fname) {
    const bool mp_active = g_is_mp_active_fn ? g_is_mp_active_fn() : false;
    if (g_active.load(std::memory_order_acquire) &&
        fname && g_get_write_dir &&
        !mp_active &&
        IsLocalHoi4SavePath(fname)) {
        const char* wdir = g_get_write_dir();
        std::wstring full_target;
        if (wdir && wdir[0] && BuildTargetSavePathW(wdir, fname, full_target)) {
            EnsureParentDirExistsW(full_target);
            auto* h = new (std::nothrow) SpoolWriteHandle();
            if (h) {
                h->target_path = std::move(full_target);
                h->buf.reserve(4u * 1024u * 1024u);
                AcquireSRWLockExclusive(&g_handles_lock);
                g_handles.emplace(h, h);
                g_active_handles.fetch_add(1u, std::memory_order_release);
                ReleaseSRWLockExclusive(&g_handles_lock);
                return static_cast<void*>(h);
            }
        }
    }
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(fname)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_open_write(fname);
}

// HOI4 compiles PHYSFS_openWrite as `xor edx, edx; jmp doOpenWrite` and PHYSFS_openAppend as `mov edx, 1; jmp doOpenWrite`.
void* __fastcall DetourPhysfsDoOpenWrite(const char* fname, int appending) {
    if (appending == 0) {
        const bool mp_active = g_is_mp_active_fn ? g_is_mp_active_fn() : false;
        if (g_active.load(std::memory_order_acquire) &&
            fname && g_get_write_dir &&
            !mp_active &&
            IsLocalHoi4SavePath(fname)) {
            const char* wdir = g_get_write_dir();
            std::wstring full_target;
            if (wdir && wdir[0] && BuildTargetSavePathW(wdir, fname, full_target)) {
                EnsureParentDirExistsW(full_target);
                auto* h = new (std::nothrow) SpoolWriteHandle();
                if (h) {
                    h->target_path = std::move(full_target);
                    h->buf.reserve(4u * 1024u * 1024u);
                    AcquireSRWLockExclusive(&g_handles_lock);
                    g_handles.emplace(h, h);
                    g_active_handles.fetch_add(1u, std::memory_order_release);
                    ReleaseSRWLockExclusive(&g_handles_lock);
                    return static_cast<void*>(h);
                }
            }
        }
    }
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(fname)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_do_open_write(fname, appending);
}

void* DecodeTailJmpDoOpenWrite(void* open_write_fn) noexcept {
    if (!open_write_fn) return nullptr;
    __try {
        const auto* c = reinterpret_cast<const uint8_t*>(open_write_fn);
        // `33 D2 E9 <rel32>` (xor edx, edx; jmp doOpenWrite)
        if (c[0] == 0x33u && c[1] == 0xD2u && c[2] == 0xE9u) {
            int32_t rel = 0;
            std::memcpy(&rel, c + 3, 4u);
            return const_cast<uint8_t*>(c + 7 + rel);
        }
        return nullptr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

int64_t __fastcall DetourPhysfsWriteBytes(void* file, const void* buf, uint64_t len) {
    if (SpoolWriteHandle* h = LookupSpoolHandle(file)) {
        if (len == 0u) return 0;
        if (!buf || h->overflowed) return -1;
        const uint64_t end_pos = h->pos + len;
        if (end_pos < h->pos || end_pos > kMaxSpoolSaveBytes) {
            h->overflowed = true;
            return -1;
        }
        try {
            if (end_pos > h->buf.size()) {
                h->buf.resize(static_cast<size_t>(end_pos));
            }
            std::memcpy(h->buf.data() + static_cast<size_t>(h->pos), buf, static_cast<size_t>(len));
            h->pos = end_pos;
            return static_cast<int64_t>(len);
        } catch (...) {
            h->overflowed = true;
            return -1;
        }
    }
    return g_orig_write_bytes(file, buf, len);
}

int64_t __fastcall DetourPhysfsWrite(void* file, const void* buf, uint32_t obj_sz, uint32_t obj_cnt) {
    if (SpoolWriteHandle* h = LookupSpoolHandle(file)) {
        if (obj_sz == 0u || obj_cnt == 0u) return 0;
        const uint64_t total = static_cast<uint64_t>(obj_sz) * static_cast<uint64_t>(obj_cnt);
        const int64_t written = DetourPhysfsWriteBytes(file, buf, total);
        return (written == static_cast<int64_t>(total)) ? static_cast<int64_t>(obj_cnt) : -1;
    }
    return g_orig_write(file, buf, obj_sz, obj_cnt);
}

int __fastcall DetourPhysfsFlush(void* file) {
    if (LookupSpoolHandle(file)) return 1;
    return g_orig_flush(file);
}

int64_t __fastcall DetourPhysfsTell(void* file) {
    if (SpoolWriteHandle* h = LookupSpoolHandle(file)) {
        return static_cast<int64_t>(h->pos);
    }
    return g_orig_tell(file);
}

int __fastcall DetourPhysfsSeek(void* file, uint64_t pos) {
    if (SpoolWriteHandle* h = LookupSpoolHandle(file)) {
        if (pos > kMaxSpoolSaveBytes) return 0;
        try {
            if (pos > h->buf.size()) {
                h->buf.resize(static_cast<size_t>(pos), 0u);
            }
            h->pos = pos;
            return 1;
        } catch (...) {
            return 0;
        }
    }
    return g_orig_seek(file, pos);
}

int64_t __fastcall DetourPhysfsFileLength(void* file) {
    if (SpoolWriteHandle* h = LookupSpoolHandle(file)) {
        return static_cast<int64_t>(h->buf.size());
    }
    return g_orig_file_length(file);
}

int __fastcall DetourPhysfsClose(void* file) {
    SpoolWriteHandle* h = nullptr;
    if (file && g_active_handles.load(std::memory_order_acquire) != 0u) {
        AcquireSRWLockExclusive(&g_handles_lock);
        auto it = g_handles.find(file);
        if (it != g_handles.end()) {
            h = it->second;
            g_handles.erase(it);
            g_active_handles.fetch_sub(1u, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(&g_handles_lock);
    }
    if (!h) {
        return g_orig_close(file);
    }

    bool ok = false;
    if (!h->overflowed) {
        eng::save::ShardedSavePayload payload{};
        payload.shards.resize(1u);
        payload.shards[0].bytes       = std::move(h->buf);
        payload.shards[0].start_index = 0u;
        payload.shards[0].end_index   = 1u;

        eng::save::SaveCommitRequest req{};
        req.target_path = std::move(h->target_path);
        req.payload     = std::move(payload);
        req.mode        = eng::save::SaveCommitMode::AsyncBackground;
        g_pending_commits.fetch_add(1u, std::memory_order_acq_rel);
        req.on_complete = [](bool, uint64_t) {
            g_pending_commits.fetch_sub(1u, std::memory_order_release);
        };
        ok = g_spool.submit(std::move(req));
        if (!ok) {
            g_pending_commits.fetch_sub(1u, std::memory_order_release);
        }
    }
    delete h;
    return ok ? 1 : 0;
}

void* __fastcall DetourPhysfsOpenRead(const char* fname) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(fname)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_open_read(fname);
}

void* __fastcall DetourPhysfsOpenAppend(const char* fname) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(fname)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_open_append(fname);
}

int __fastcall DetourPhysfsDelete(const char* fname) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(fname)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_delete(fname);
}

int __fastcall DetourPhysfsStat(const char* fname, void* st) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(fname)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_stat(fname, st);
}

int __fastcall DetourPhysfsExists(const char* fname) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(fname)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_exists(fname);
}

int __fastcall DetourPhysfsEnumerate(const char* dir, void* cb, void* data) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(dir)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_enumerate(dir, cb, data);
}

char** __fastcall DetourPhysfsEnumFiles(const char* dir) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u && ContainsSaveGamesAscii(dir)) {
        FlushSaveSpoolBarrier();
    }
    return g_orig_enum_files(dir);
}

BOOL WINAPI DetourMoveFileExW(LPCWSTR lpExisting, LPCWSTR lpNew, DWORD dwFlags) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u &&
        (ContainsSaveGamesWide(lpExisting) || ContainsSaveGamesWide(lpNew))) {
        FlushSaveSpoolBarrier();
    }
    const FnMoveFileExW orig = g_orig_move_file_ex_w.load(std::memory_order_acquire);
    return orig ? orig(lpExisting, lpNew, dwFlags) : FALSE;
}

BOOL WINAPI DetourDeleteFileW(LPCWSTR lpFileName) {
    if (g_pending_commits.load(std::memory_order_acquire) != 0u &&
        ContainsSaveGamesWide(lpFileName)) {
        FlushSaveSpoolBarrier();
    }
    const FnDeleteFileW orig = g_orig_delete_file_w.load(std::memory_order_acquire);
    return orig ? orig(lpFileName) : FALSE;
}

} // namespace

bool IsLocalHoi4SavePath(const char* fname) noexcept {
    if (!fname || !fname[0]) return false;
    while (*fname == '/' || *fname == '\\') ++fname;

    static constexpr char kPrefix[] = "save games/";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1u;
    size_t len = 0u;
    for (const char* p = fname; *p; ++p) {
        if (*p == ':' || *p == '*' || *p == '?') return false;
        if (p[0] == '.' && p[1] == '.') return false;
        ++len;
        if (len > 512u) return false;
    }
    if (len <= kPrefixLen + 5u) return false;

    for (size_t i = 0u; i < kPrefixLen; ++i) {
        char c = ToLowerAscii(fname[i]);
        if (c == '\\') c = '/';
        if (c != kPrefix[i]) return false;
    }

    auto ends_ci = [&](const char* suffix) noexcept -> bool {
        const size_t slen = std::strlen(suffix);
        if (len < kPrefixLen + slen + 1u) return false;
        const char* tail = fname + (len - slen);
        for (size_t i = 0u; i < slen; ++i) {
            if (ToLowerAscii(tail[i]) != suffix[i]) return false;
        }
        return true;
    };
    return ends_ci(".hoi4") || ends_ci(".tmp");
}

bool IsSpoolHandle(const void* file) noexcept {
    return LookupSpoolHandle(file) != nullptr;
}

bool InitSaveAccel(uintptr_t host_base, const SaveAccelConfig& cfg) {
    if (!cfg.async_save_spool || !host_base) return false;
    g_is_mp_active_fn = cfg.is_mp_active_fn;

    void* p_open_write   = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_openWrite",   "?PHYSFS_openWrite@@");
    void* p_write_bytes  = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_writeBytes",  "?PHYSFS_writeBytes@@");
    void* p_write        = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_write",       "?PHYSFS_write@@");
    void* p_flush        = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_flush",       "?PHYSFS_flush@@");
    void* p_tell         = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_tell",        "?PHYSFS_tell@@");
    void* p_seek         = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_seek",        "?PHYSFS_seek@@");
    void* p_file_len     = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_fileLength",  "?PHYSFS_fileLength@@");
    void* p_close        = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_close",       "?PHYSFS_close@@");
    void* p_get_wdir     = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_getWriteDir", "?PHYSFS_getWriteDir@@");
    void* p_open_read    = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_openRead",    "?PHYSFS_openRead@@");
    void* p_open_append  = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_openAppend",  "?PHYSFS_openAppend@@");
    void* p_delete       = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_delete",      "?PHYSFS_delete@@");
    void* p_stat         = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_stat",        "?PHYSFS_stat@@");
    void* p_exists       = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_exists",      "?PHYSFS_exists@@");
    void* p_enumerate    = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_enumerate",   "?PHYSFS_enumerate@@");
    void* p_enum_files   = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_enumerateFiles", "?PHYSFS_enumerateFiles@@");

    // Require all core write + lifecycle exports so spool handles can never leak into unhooked PhysFS calls.
    if (!p_open_write || !p_write_bytes || !p_write || !p_flush ||
        !p_tell || !p_seek || !p_file_len || !p_close || !p_get_wdir) {
        return false;
    }

    uint32_t hooks = 0u;
    void* orig = nullptr;
    bool hooked_do_open = false;
    if (void* p_do_open = DecodeTailJmpDoOpenWrite(p_open_write)) {
        if (!InstallExportHook("PHYSFS_doOpenWrite(SaveSpool)", p_do_open, reinterpret_cast<void*>(&DetourPhysfsDoOpenWrite), &orig)) return false;
        g_orig_do_open_write = reinterpret_cast<FnPhysfsDoOpenWrite>(orig); ++hooks;
        hooked_do_open = true;
    } else {
        if (!InstallExportHook("PHYSFS_openWrite(SaveSpool)",  p_open_write,  reinterpret_cast<void*>(&DetourPhysfsOpenWrite),  &orig)) return false;
        g_orig_open_write = reinterpret_cast<FnPhysfsOpenWrite>(orig); ++hooks;
    }

    if (!InstallExportHook("PHYSFS_writeBytes(SaveSpool)", p_write_bytes, reinterpret_cast<void*>(&DetourPhysfsWriteBytes), &orig)) return false;
    g_orig_write_bytes = reinterpret_cast<FnPhysfsWriteBytes>(orig); ++hooks;

    if (!InstallExportHook("PHYSFS_write(SaveSpool)",      p_write,       reinterpret_cast<void*>(&DetourPhysfsWrite),      &orig)) return false;
    g_orig_write = reinterpret_cast<FnPhysfsWrite>(orig); ++hooks;

    if (!InstallExportHook("PHYSFS_flush(SaveSpool)",      p_flush,       reinterpret_cast<void*>(&DetourPhysfsFlush),      &orig)) return false;
    g_orig_flush = reinterpret_cast<FnPhysfsFlush>(orig); ++hooks;

    if (!InstallExportHook("PHYSFS_tell(SaveSpool)",       p_tell,        reinterpret_cast<void*>(&DetourPhysfsTell),       &orig)) return false;
    g_orig_tell = reinterpret_cast<FnPhysfsTell>(orig); ++hooks;

    if (!InstallExportHook("PHYSFS_seek(SaveSpool)",       p_seek,        reinterpret_cast<void*>(&DetourPhysfsSeek),       &orig)) return false;
    g_orig_seek = reinterpret_cast<FnPhysfsSeek>(orig); ++hooks;

    if (!InstallExportHook("PHYSFS_fileLength(SaveSpool)", p_file_len,    reinterpret_cast<void*>(&DetourPhysfsFileLength), &orig)) return false;
    g_orig_file_length = reinterpret_cast<FnPhysfsFileLength>(orig); ++hooks;

    if (!InstallExportHook("PHYSFS_close(SaveSpool)",      p_close,       reinterpret_cast<void*>(&DetourPhysfsClose),      &orig)) return false;
    g_orig_close = reinterpret_cast<FnPhysfsClose>(orig); ++hooks;

    g_get_write_dir = reinterpret_cast<FnPhysfsGetWriteDir>(p_get_wdir);

    // Coherency barrier hooks on PhysFS read/delete/stat/enum + Win32 MoveFileExW/DeleteFileW.
    if (p_open_read && InstallExportHook("PHYSFS_openRead(SaveBarrier)", p_open_read, reinterpret_cast<void*>(&DetourPhysfsOpenRead), &orig)) {
        g_orig_open_read = reinterpret_cast<FnPhysfsOpenRead>(orig); ++hooks;
    }
    if (!hooked_do_open && p_open_append && InstallExportHook("PHYSFS_openAppend(SaveBarrier)", p_open_append, reinterpret_cast<void*>(&DetourPhysfsOpenAppend), &orig)) {
        g_orig_open_append = reinterpret_cast<FnPhysfsOpenAppend>(orig); ++hooks;
    }
    if (p_delete && InstallExportHook("PHYSFS_delete(SaveBarrier)", p_delete, reinterpret_cast<void*>(&DetourPhysfsDelete), &orig)) {
        g_orig_delete = reinterpret_cast<FnPhysfsDelete>(orig); ++hooks;
    }
    if (p_stat && InstallExportHook("PHYSFS_stat(SaveBarrier)", p_stat, reinterpret_cast<void*>(&DetourPhysfsStat), &orig)) {
        g_orig_stat = reinterpret_cast<FnPhysfsStat>(orig); ++hooks;
    }
    if (p_exists && InstallExportHook("PHYSFS_exists(SaveBarrier)", p_exists, reinterpret_cast<void*>(&DetourPhysfsExists), &orig)) {
        g_orig_exists = reinterpret_cast<FnPhysfsExists>(orig); ++hooks;
    }
    if (p_enumerate && InstallExportHook("PHYSFS_enumerate(SaveBarrier)", p_enumerate, reinterpret_cast<void*>(&DetourPhysfsEnumerate), &orig)) {
        g_orig_enumerate = reinterpret_cast<FnPhysfsEnumerate>(orig); ++hooks;
    }
    if (p_enum_files && InstallExportHook("PHYSFS_enumerateFiles(SaveBarrier)", p_enum_files, reinterpret_cast<void*>(&DetourPhysfsEnumFiles), &orig)) {
        g_orig_enum_files = reinterpret_cast<FnPhysfsEnumFiles>(orig); ++hooks;
    }

    // Win32 IAT barriers on MoveFileExW & DeleteFileW for atomic temp->final save renames
    {
        const uintptr_t slot = eng::patch::ResolveIatSlotSafe(host_base, "kernel32.dll", "MoveFileExW");
        void* pre = nullptr;
        if (slot && eng::patch::SafeReadBytes(slot, &pre, sizeof(pre)) && pre) {
            g_orig_move_file_ex_w.store(reinterpret_cast<FnMoveFileExW>(pre), std::memory_order_release);
            void* iat_orig = pre;
            if (eng::patch::InstallIatHook("IAT!MoveFileExW(SaveBarrier)", host_base, "kernel32.dll", "MoveFileExW",
                                           reinterpret_cast<void*>(&DetourMoveFileExW), &iat_orig, true)) {
                if (iat_orig) g_orig_move_file_ex_w.store(reinterpret_cast<FnMoveFileExW>(iat_orig), std::memory_order_release);
                ++hooks;
            }
        }
    }
    {
        const uintptr_t slot = eng::patch::ResolveIatSlotSafe(host_base, "kernel32.dll", "DeleteFileW");
        void* pre = nullptr;
        if (slot && eng::patch::SafeReadBytes(slot, &pre, sizeof(pre)) && pre) {
            g_orig_delete_file_w.store(reinterpret_cast<FnDeleteFileW>(pre), std::memory_order_release);
            void* iat_orig = pre;
            if (eng::patch::InstallIatHook("IAT!DeleteFileW(SaveBarrier)", host_base, "kernel32.dll", "DeleteFileW",
                                           reinterpret_cast<void*>(&DetourDeleteFileW), &iat_orig, true)) {
                if (iat_orig) g_orig_delete_file_w.store(reinterpret_cast<FnDeleteFileW>(iat_orig), std::memory_order_release);
                ++hooks;
            }
        }
    }

    ckit::vfs::SetSaveGamesBarrierCallback(&FlushSaveSpoolBarrier);
    g_hooks_installed.store(hooks, std::memory_order_release);
    g_active.store(true, std::memory_order_release);
    return true;
}

void FlushSaveSpoolBarrier() noexcept {
    if (g_pending_commits.load(std::memory_order_acquire) == 0u) return;
    g_barrier_flushes.fetch_add(1u, std::memory_order_relaxed);
    g_spool.barrier_flush();
}

void ShutdownSaveAccel(bool process_terminating) noexcept {
    g_active.store(false, std::memory_order_release);
    ckit::vfs::SetSaveGamesBarrierCallback(nullptr);
    g_spool.shutdown(process_terminating);
}

SaveAccelStats GetSaveAccelStats() noexcept {
    SaveAccelStats out{};
    out.hooks_installed = g_hooks_installed.load(std::memory_order_relaxed);
    out.active          = g_active.load(std::memory_order_acquire) || (out.hooks_installed > 0u);
    out.barrier_flushes = g_barrier_flushes.load(std::memory_order_relaxed);
    const auto t = g_spool.telemetry();
    out.commits_submitted   = t.jobs_submitted;
    out.commits_completed   = t.jobs_completed;
    out.commits_failed      = t.jobs_failed;
    out.last_raw_bytes      = t.last_raw_bytes;
    out.last_handoff_us     = t.last_handoff_us;
    out.last_disk_commit_us = t.last_disk_commit_us;
    return out;
}

} // namespace hoi4_save
