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
    "WaitOnAddress",
    "WakeByAddressSingle",
    "WakeByAddressAll",
    "VirtualAlloc2",
    "VirtualAlloc2FromApp",
    "SetProcessInformation",
    "GetSystemCpuSetInformation",
    "SetThreadSelectedCpuSets",
    "SetThreadDescription",
    "GetThreadDescription",
    "GetCurrentThreadStackLimits",
    "PrefetchVirtualMemory",
    "SetProcessMitigationPolicy",
    "MapViewOfFile3",
    "GetSystemTimePreciseAsFileTime",
    "DiscardVirtualMemory",
    "OfferVirtualMemory",
    "SetThreadInformation",
}

FORBIDDEN_DLL_PREFIXES = (
    "api-ms-win-core-synch-l1-2-",
    "api-ms-win-core-memory-l1-1-3",
    "api-ms-win-core-memory-l1-1-5",
)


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
    """Structured Gate 3a Win7-safe IAT (+ optional No-TLS) audit report for offline CI verification."""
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
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    violations: list[str] = []
    dll_count = 0
    sym_count = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", errors="replace")
            dll_l = dll.lower()
            dll_count += 1
            for pfx in FORBIDDEN_DLL_PREFIXES:
                if dll_l.startswith(pfx):
                    violations.append(f"forbidden DLL import: {dll}")
            for imp in entry.imports:
                sym_count += 1
                if imp.name:
                    name = imp.name.decode("ascii", errors="replace")
                    if name in FORBIDDEN_WIN8_PLUS_IMPORTS:
                        violations.append(f"{dll}!{name}")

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
            accel_dlls = [build_dir / "stellaris_perf_accel.dll"]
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
