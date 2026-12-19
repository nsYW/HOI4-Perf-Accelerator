#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "hoi4_save_accel.h"
#include "physfs_async_save_spool.h"
#include "hook_util.h"
#include "x64_len_dec.h"

#include <cstring>
#include <string>

namespace hoi4_save {

namespace {

ckit::save::PhysfsAsyncSaveSpool g_spool{8u};

inline char ToLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool WideToUtf8(const wchar_t* src, std::string& out) {
    out.clear();
    if (!src || !src[0]) return false;
    const int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return false;
    out.resize(static_cast<size_t>(n - 1));
    return WideCharToMultiByte(CP_UTF8, 0, src, -1, out.data(), n, nullptr, nullptr) == n;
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
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return nullptr;
        }
        const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
        const auto& dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!dd.VirtualAddress || dd.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
            dd.VirtualAddress >= img_sz) {
            return nullptr;
        }
        const auto* exp   = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(host_base + dd.VirtualAddress);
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
            const bool eq = (plain && std::strcmp(sym, plain) == 0) ||
                            (mangled_prefix && std::strncmp(sym, mangled_prefix, mlen) == 0);
            if (!eq) continue;
            ++matches;
            if (matches > 1u) return nullptr;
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

}

bool IsLocalHoi4SavePath(const char* fname) noexcept {
    if (!fname || !fname[0]) return false;
    while (*fname == '/' || *fname == '\\') ++fname;

    static constexpr char kPrefix[] = "save games/";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1u;
    size_t len = 0u;
    bool at_seg_start = true;
    for (const char* p = fname; *p; ++p) {
        if (*p == ':' || *p == '*' || *p == '?') return false;
        if (at_seg_start && p[0] == '.' && p[1] == '.' &&
            (p[2] == '\0' || p[2] == '/' || p[2] == '\\')) {
            return false;
        }
        at_seg_start = (*p == '/' || *p == '\\');
        ++len;
        if (len > 512u) return false;
    }
    if (len < kPrefixLen + 5u) return false;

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
    return g_spool.IsSpoolHandle(file);
}

bool InitSaveAccel(uintptr_t host_base, const SaveAccelConfig& cfg) {
    if (!cfg.async_save_spool || !host_base) return false;

    ckit::save::PhysfsAsyncSaveSpoolConfig sp_cfg{};
    sp_cfg.max_queue_depth              = 8u;
    sp_cfg.max_spool_bytes              = 512u * 1024u * 1024u;
    sp_cfg.initial_reserve_bytes        = 4u * 1024u * 1024u;
    sp_cfg.hook_win32_file_barriers     = true;
    sp_cfg.install_exit_process_barrier = true;
    sp_cfg.register_vfs_save_barrier    = true;
    sp_cfg.flush_before_open_write      = false;
    sp_cfg.skip_set_buffer_hook         = cfg.skip_set_buffer_hook;
    sp_cfg.should_spool_path            = &IsLocalHoi4SavePath;
    sp_cfg.is_bypass_active             = cfg.is_mp_active_fn;
    return g_spool.InstallHooks(host_base, sp_cfg);
}

void FlushSaveSpoolBarrier() noexcept {
    g_spool.FlushBarrier();
}

void ShutdownSaveAccel(bool process_terminating) noexcept {
    g_spool.Shutdown(process_terminating);
}

SaveAccelStats GetSaveAccelStats() noexcept {
    const auto st = g_spool.Stats();
    SaveAccelStats out{};
    out.active              = st.active;
    out.hooks_installed     = st.hooks_installed;
    out.commits_submitted   = st.commits_submitted;
    out.commits_completed   = st.commits_completed;
    out.commits_failed      = st.commits_failed;
    out.barrier_flushes     = st.barrier_flushes;
    out.last_raw_bytes      = st.last_raw_bytes;
    out.last_handoff_us     = st.last_handoff_us;
    out.last_disk_commit_us = st.last_disk_commit_us;
    return out;
}

bool VerifySaveQuitBarrierTargetsOffline(uintptr_t host_base,
                                         uint32_t& out_deinit_rva,
                                         uint32_t& out_exit_iat_rva) noexcept {
    out_deinit_rva   = 0u;
    out_exit_iat_rva = 0u;
    if (!host_base) return false;
    void* p_deinit = ResolveHostExportByNameOrPrefix(host_base, "PHYSFS_deinit", "?PHYSFS_deinit@@");
    if (!p_deinit) return false;
    const uintptr_t deinit_addr = reinterpret_cast<uintptr_t>(p_deinit);
    if (deinit_addr <= host_base) return false;
    const size_t near_len = sig_x64::AutoComputeNearLen(reinterpret_cast<const uint8_t*>(deinit_addr), 32u);
    if (near_len < 5u) return false;

    const uintptr_t exit_slot = eng::patch::ResolveIatSlotSafe(host_base, "kernel32.dll", "ExitProcess");
    if (exit_slot <= host_base) return false;

    out_deinit_rva   = static_cast<uint32_t>(deinit_addr - host_base);
    out_exit_iat_rva = static_cast<uint32_t>(exit_slot - host_base);
    return true;
}

bool RunSaveSpoolBarrierUnitTest() {
    wchar_t tmp_dir[MAX_PATH]{};
    const DWORD dlen = GetTempPathW(MAX_PATH, tmp_dir);
    if (dlen == 0u || dlen >= MAX_PATH - 64u) return false;

    std::string tmp_dir_utf8;
    if (!WideToUtf8(tmp_dir, tmp_dir_utf8)) return false;

    const std::string rel_name =
        "hoi4_save_barrier_test_" + std::to_string(GetCurrentProcessId()) + ".hoi4";
    std::wstring target_path;
    if (!ckit::save::PhysfsAsyncSaveSpool::NormalizeUtf8SavePathW(
            tmp_dir_utf8.c_str(), rel_name.c_str(), target_path)) {
        return false;
    }
    DeleteFileW(target_path.c_str());

    static constexpr char kExpected[] = "HOI4txt\n# async_save_spool quit barrier integrity payload\n";
    constexpr size_t kExpectedLen = sizeof(kExpected) - 1u;

    const auto st0 = g_spool.Stats();
    const auto stats_before = GetSaveAccelStats();
    void* h = g_spool.OpenSpoolHandle(tmp_dir_utf8.c_str(), rel_name.c_str());
    if (!h || !IsSpoolHandle(h)) return false;

    const bool io_ok =
        (g_spool.WriteBytes(h, kExpected, kExpectedLen) == static_cast<int64_t>(kExpectedLen)) &&
        (g_spool.TellHandle(h) == static_cast<int64_t>(kExpectedLen)) &&
        (g_spool.FileLengthHandle(h) == static_cast<int64_t>(kExpectedLen)) &&
        (g_spool.FlushHandle(h) == 1);
    const bool closed_ok = (g_spool.CloseSpoolHandle(h) == 1) && !IsSpoolHandle(h);
    if (!io_ok || !closed_ok) {
        FlushSaveSpoolBarrier();
        DeleteFileW(target_path.c_str());
        return false;
    }

    const auto st_mid = g_spool.Stats();
    const bool accounting_ok =
        (st_mid.pending_commits >= 1u && st_mid.pending_commits < 0x80000000u) ||
        (st_mid.commits_completed >= st0.commits_completed + 1u);

    FlushSaveSpoolBarrier();

    const auto st_end = g_spool.Stats();
    const bool pending_zero = !g_spool.HasPendingCommits() && (st_end.pending_commits == 0u);
    const auto stats_after  = GetSaveAccelStats();

    bool file_ok = false;
    HANDLE hf = CreateFileW(target_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        char buf[128]{};
        DWORD nread = 0u;
        if (ReadFile(hf, buf, sizeof(buf), &nread, nullptr) &&
            nread == static_cast<DWORD>(kExpectedLen) &&
            std::memcmp(buf, kExpected, kExpectedLen) == 0) {
            file_ok = true;
        }
        CloseHandle(hf);
    }
    DeleteFileW(target_path.c_str());

    return accounting_ok &&
           pending_zero &&
           st_end.sync_fallbacks == st0.sync_fallbacks &&
           stats_after.commits_submitted >= stats_before.commits_submitted + 1u &&
           stats_after.commits_completed >= stats_before.commits_completed + 1u &&
           stats_after.commits_failed == stats_before.commits_failed &&
           file_ok;
}

}
