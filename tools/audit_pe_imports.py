#!/usr/bin/env python3
"""
PE Import Table Gate (Gate 3a — Win7 SP1 x64 Compatibility Auditor).
Verifies that built accelerator DLLs contain ZERO static imports of Win8+/Win10+ APIs
(all Win8+ APIs such as WaitOnAddress, VirtualAlloc2, SetProcessInformation,
GetSystemCpuSetInformation must be dynamically loaded via GetProcAddress).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

try:
    import pefile

    HAS_PEFILE = True
except ImportError:
    pefile = None  # type: ignore[assignment]
    HAS_PEFILE = False

FORBIDDEN_WIN8_PLUS_IMPORTS = {
    "waitonaddress",
    "wakebyaddresssingle",
    "wakebyaddressall",
    "virtualalloc2",
    "virtualalloc2fromapp",
    "virtualallocfromapp",
    "virtualprotectfromapp",
    "setprocessinformation",
    "getprocessinformation",
    "getsystemcpusetinformation",
    "setthreadselectedcpusets",
    "getthreadselectedcpusets",
    "setprocessdefaultcpusets",
    "getprocessdefaultcpusets",
    "setthreaddescription",
    "getthreaddescription",
    "getcurrentthreadstacklimits",
    "prefetchvirtualmemory",
    "setprocessmitigationpolicy",
    "getprocessmitigationpolicy",
    "mapviewoffile3",
    "mapviewoffilefromapp",
    "unmapviewoffileex",
    "createfilemappingfromapp",
    "openfilemappingfromapp",
    "getsystemtimepreciseasfiletime",
    "discardvirtualmemory",
    "offervirtualmemory",
    "reclaimvirtualmemory",
    "setthreadinformation",
    "getthreadinformation",
    "initializesynchronizationbarrier",
    "entersynchronizationbarrier",
    "deletesynchronizationbarrier",
    "createfile2",
    "copyfile2",
    "resolvedelayloadedapi",
    "adddlldirectory",
    "removedlldirectory",
    "setdefaultdlldirectories",
    "getoverlappedresultex",
    "getfirmwaretype",
    "compareobjecthandles",
    "getcurrentpackagefullname",
    "getcurrentpackageid",
    "apppolicygetprocessterminationmethod",
    "queryunbiasedinterrupttimeprecise",
    "queryinterrupttime",
    "queryinterrupttimeprecise",
    "queryauxiliarycounterfrequency",
    "convertauxiliarycountertoperformancecounter",
    "roinitialize",
    "rouninitialize",
    "windowscreatestring",
    "windowsdeletestring",
    "getdpiforwindow",
    "getdpiforsystem",
    "setprocessdpiawarenesscontext",
    "setprocessdynamicehcontinuationtargets",
}

FORBIDDEN_DLL_PREFIXES = (
    "api-ms-win-",
    "ext-ms-win-",
    "vcruntime",
    "msvcp",
    "msvcr",
    "ucrtbase",
    "concrt",
    "vccorlib",
)

FORBIDDEN_EXACT_DLLS = {
    "synchronization.dll",
    "icu.dll",
    "icuuc.dll",
    "icuin.dll",
}

WIN7_SP1_ALLOWED_DLLS = {
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "advapi32.dll",
    "psapi.dll",
    "gdi32.dll",
    "shell32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "version.dll",
    "dbghelp.dll",
    "shlwapi.dll",
    "ws2_32.dll",
    "winmm.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "iphlpapi.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "setupapi.dll",
    "userenv.dll",
    "winhttp.dll",
    "wininet.dll",
    "d3d11.dll",
    "dxgi.dll",
    "d3dcompiler_47.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "imm32.dll",
    "msimg32.dll",
    "uxtheme.dll",
    "dwmapi.dll",
    "powrprof.dll",
    "wtsapi32.dll",
    "netapi32.dll",
    "mpr.dll",
    "usp10.dll",
    "opengl32.dll",
}


def _inspect_tls_directory(pe: Any) -> dict[str, int]:
    """Inspect PE IMAGE_DIRECTORY_ENTRY_TLS header and callback table pointer."""
    tls_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]
    if tls_idx >= len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        return {"rva": 0, "size": 0, "callbacks": 0, "raw_size": 0}
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[tls_idx]
    tls_rva = int(dd.VirtualAddress)
    tls_size = int(dd.Size)
    callbacks = 0
    raw_size = 0
    if tls_rva != 0 or tls_size != 0:
        pe.parse_data_directories(directories=[tls_idx])
        tls_dir = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        tls_struct = getattr(tls_dir, "struct", None)
        if tls_struct is not None:
            callbacks = int(getattr(tls_struct, "AddressOfCallBacks", 0) or 0)
            start_va = int(getattr(tls_struct, "StartAddressOfRawData", 0) or 0)
            end_va = int(getattr(tls_struct, "EndAddressOfRawData", 0) or 0)
            if end_va >= start_va:
                raw_size = end_va - start_va
    return {
        "rva": tls_rva,
        "size": tls_size,
        "callbacks": callbacks,
        "raw_size": raw_size,
    }


def audit_binary_report(
    path: Path,
    *,
    check_no_tls: bool = False,
) -> dict[str, Any]:
    """Structured Gate 3a Win7-safe IAT (+ optional No-TLS) audit report for `sig_forge verify`."""
    if not HAS_PEFILE or pefile is None:
        return {
            "ok": False,
            "binary": str(path),
            "error": "pefile not installed",
            "dll_count": 0,
            "import_count": 0,
            "tls": {"rva": 0, "size": 0, "callbacks": 0, "raw_size": 0, "checked": check_no_tls},
            "violations": ["pefile not installed"],
        }
    if not path.exists():
        return {
            "ok": False,
            "binary": str(path),
            "error": f"Binary not found: {path}",
            "dll_count": 0,
            "import_count": 0,
            "tls": {"rva": 0, "size": 0, "callbacks": 0, "raw_size": 0, "checked": check_no_tls},
            "violations": [f"Binary not found: {path}"],
        }

    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ]
        )
        violations: list[str] = []
        dll_count = 0
        sym_count = 0

        def _audit_entries(entries: Any, kind: str) -> None:
            nonlocal dll_count, sym_count
            for entry in entries:
                dll = entry.dll.decode("ascii", errors="replace")
                dll_l = dll.lower()
                dll_count += 1
                prefix_hit = any(dll_l.startswith(pfx) for pfx in FORBIDDEN_DLL_PREFIXES)
                if prefix_hit or dll_l in FORBIDDEN_EXACT_DLLS:
                    violations.append(f"forbidden {kind} DLL import: {dll}")
                elif dll_l not in WIN7_SP1_ALLOWED_DLLS:
                    violations.append(f"non-Win7-SP1-allowlisted {kind} DLL import: {dll}")
                for imp in entry.imports:
                    sym_count += 1
                    if imp.name:
                        name = imp.name.decode("ascii", errors="replace")
                        if name.lower() in FORBIDDEN_WIN8_PLUS_IMPORTS:
                            violations.append(f"{kind}:{dll}!{name}")
                    else:
                        ord_val = getattr(imp, "ordinal", None)
                        violations.append(f"{kind}:{dll}!#{ord_val} (ordinal import)")

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            _audit_entries(pe.DIRECTORY_ENTRY_IMPORT, "static")
        if hasattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT"):
            _audit_entries(pe.DIRECTORY_ENTRY_DELAY_IMPORT, "delay")

        tls_info = _inspect_tls_directory(pe)
        tls_info["checked"] = bool(check_no_tls)
        if check_no_tls:
            if tls_info["size"] != 0 or tls_info["rva"] != 0 or tls_info["callbacks"] != 0:
                violations.append(
                    f"non-empty PE TLS directory (RVA=0x{tls_info['rva']:X}, Size={tls_info['size']}, "
                    f"AddressOfCallBacks=0x{tls_info['callbacks']:X}, raw_tls_bytes={tls_info['raw_size']})"
                )

        return {
            "ok": len(violations) == 0,
            "binary": str(path),
            "dll_count": dll_count,
            "import_count": sym_count,
            "tls": tls_info,
            "violations": violations,
        }
    finally:
        pe.close()


def audit_binary(
    path: Path,
    optional: bool = False,
    *,
    check_no_tls: bool = False,
) -> int:
    if not HAS_PEFILE:
        print("[FAIL] pefile not installed. Install with: pip install pefile")
        return 2
    if not path.exists():
        if optional:
            print(f"[SKIP] Optional binary not present: {path}")
            return 0
        print(f"[FAIL] Binary not found: {path}")
        return 1
    rep = audit_binary_report(path, check_no_tls=check_no_tls)
    if not rep["ok"]:
        print(
            f"[FAIL] {path.name}: PE IAT/TLS audit violations detected: {rep['violations']}"
        )
        return 1
    tls_note = ", 0 TLS directory/callbacks" if check_no_tls else ""
    print(
        f"[PASS] {path.name}: Win7-safe IAT verified "
        f"({rep['dll_count']} DLLs, {rep['import_count']} imports, 0 Win8+ static imports{tls_note})"
    )
    return 0


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Audit x64 PE DLLs for Win7 SP1 x64 static IAT safety "
            "(verifies 0 Win8+/Win10+ static imports; optional --check-no-tls)."
        )
    )
    parser.add_argument(
        "targets",
        nargs="*",
        type=Path,
        help="PE binaries to audit.",
    )
    parser.add_argument(
        "--check-no-tls",
        action="store_true",
        help=(
            "Fail if PE IMAGE_DIRECTORY_ENTRY_TLS is non-empty "
            "(Size != 0, VirtualAddress != 0, or AddressOfCallBacks != 0)."
        ),
    )
    args = parser.parse_args()

    rc = 0
    if args.targets:
        for t in args.targets:
            rc |= audit_binary(t, optional=False, check_no_tls=args.check_no_tls)
    else:
        build_dir = repo / "src" / "build"
        accel_dlls = sorted(build_dir.glob("*_perf_accel.dll")) if build_dir.is_dir() else []
        if not accel_dlls:
            accel_dlls = [build_dir / "hoi4_perf_accel.dll"]
        for dll in accel_dlls:
            rc |= audit_binary(
                dll,
                optional=False,
                check_no_tls=args.check_no_tls,
            )
        for vpath in (
            build_dir / "version.dll",
            repo / "release" / "version.dll",
        ):
            if vpath.exists():
                rc |= audit_binary(vpath, optional=True, check_no_tls=args.check_no_tls)
    return rc


if __name__ == "__main__":
    sys.exit(main())
