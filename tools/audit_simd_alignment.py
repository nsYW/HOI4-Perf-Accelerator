#!/usr/bin/env python3
"""
x64 Aligned SIMD Memory Operand Auditor (Gate 3b — Capstone + PE .pdata).

Audits x64 PE binaries for aligned SIMD instructions (`movaps`, `movapd`, `movdqa`,
plus optional AVX `vmovaps`, `vmovapd`, `vmovdqa`) accessing non-stack memory operands
that could fault (#GP / STATUS_ACCESS_VIOLATION) on unaligned Clausewitz/heap pointers.

Exits 0 iff 0 real non-stack aligned SIMD memory operands are found.
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path
from typing import Any

try:
    import capstone
    import pefile
    from capstone.x86 import (
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_RBP,
        X86_REG_RIP,
        X86_REG_RSP,
    )

    HAS_DISASM = True
except ImportError:
    pefile = None  # type: ignore[assignment]
    capstone = None  # type: ignore[assignment]
    X86_OP_MEM = X86_OP_REG = X86_REG_RBP = X86_REG_RIP = X86_REG_RSP = 0
    HAS_DISASM = False

SSE_ALIGNED_MNEMS = {"movaps", "movapd", "movdqa"}
AVX_ALIGNED_MNEMS = {"vmovaps", "vmovapd", "vmovdqa"}
ALIGN_MASK_TOKENS = (
    "0xf",
    "0x1f",
    "-0x10",
    "-0x20",
    "0xfffffffffffffff0",
    "0xffffffffffffffe0",
)
UNW_FLAG_CHAININFO = 0x04


def _read_unwind_parent_begin(pe: Any, unwind_rva: int) -> int | None:
    """If UNWIND_INFO has UNW_FLAG_CHAININFO, return chained parent BeginAddress."""
    off = pe.get_offset_from_rva(unwind_rva)
    if off is None or off + 4 > len(pe.__data__):
        return None
    ver_flags, _prolog, count_codes, _frame = struct.unpack_from("<BBBB", pe.__data__, off)
    flags = (ver_flags >> 3) & 0x1F
    if (flags & UNW_FLAG_CHAININFO) == 0:
        return None
    aligned_codes = (count_codes + 1) & ~1
    chain_off = off + 4 + aligned_codes * 2
    if chain_off + 12 > len(pe.__data__):
        return None
    parent_begin, _parent_end, _parent_unwind = struct.unpack_from("<III", pe.__data__, chain_off)
    return int(parent_begin)


def _collect_pdata_groups(pe: Any) -> list[tuple[int, list[tuple[int, int]]]]:
    """Collect .pdata RUNTIME_FUNCTION ranges and group chained unwind entries with root."""
    pdata_sec = next((s for s in pe.sections if s.Name.startswith(b".pdata")), None)
    if pdata_sec is None:
        return []
    pdata = pdata_sec.get_data()
    entries: list[tuple[int, int, int]] = []
    by_begin: dict[int, tuple[int, int, int]] = {}
    for i in range(len(pdata) // 12):
        b, e, u = struct.unpack_from("<III", pdata, i * 12)
        if b == 0 or e <= b:
            continue
        entries.append((b, e, u))
        by_begin[b] = (b, e, u)

    def root_of(b: int) -> int:
        seen: set[int] = set()
        cur = b
        while cur in by_begin and cur not in seen:
            seen.add(cur)
            parent = _read_unwind_parent_begin(pe, by_begin[cur][2])
            if parent is None or parent not in by_begin:
                break
            cur = parent
        return cur

    groups: dict[int, list[tuple[int, int]]] = {}
    for b, e, _u in entries:
        r = root_of(b)
        groups.setdefault(r, []).append((b, e))

    result: list[tuple[int, list[tuple[int, int]]]] = []
    for r, segs in sorted(groups.items()):
        segs.sort()
        result.append((r, segs))
    return result


def _is_leaf_align_peeled_crt(insns: list[Any]) -> bool:
    """True iff pure leaf routine (0 calls) that explicitly masks 16B/32B alignment."""
    has_align_mask = False
    for ins in insns:
        if ins.mnemonic == "call":
            return False
        if ins.mnemonic in ("and", "test"):
            op_s = ins.op_str.lower()
            if any(tok in op_s for tok in ALIGN_MASK_TOKENS):
                has_align_mask = True
    return has_align_mask


def audit_binary_report(
    path: Path,
    *,
    include_avx: bool = True,
    strict_crt: bool = False,
) -> dict[str, Any]:
    """Structured Gate 3b x64 aligned SIMD operand report for offline CI verification."""
    if not HAS_DISASM or pefile is None or capstone is None:
        return {
            "ok": False,
            "binary": str(path),
            "error": "pefile and capstone packages required",
            "stats": {},
            "violations": ["missing pefile/capstone"],
        }
    if not path.exists():
        return {
            "ok": False,
            "binary": str(path),
            "error": f"Binary not found: {path}",
            "stats": {},
            "violations": [f"Binary not found: {path}"],
        }

    pe = pefile.PE(str(path), fast_load=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    img_base = pe.OPTIONAL_HEADER.ImageBase

    target_mnems = set(SSE_ALIGNED_MNEMS)
    if include_avx:
        target_mnems |= AVX_ALIGNED_MNEMS

    groups = _collect_pdata_groups(pe)
    if not groups:
        return {
            "ok": False,
            "binary": str(path),
            "error": f"{path.name}: no .pdata RUNTIME_FUNCTION entries found",
            "stats": {"funcs": 0},
            "violations": [f"{path.name}: no .pdata RUNTIME_FUNCTION entries found"],
        }

    stats = {
        "funcs": len(groups),
        "reg_reg": 0,
        "stack": 0,
        "stack_frame_alias": 0,
        "rip_aligned": 0,
        "crt_align_peeled": 0,
    }
    violations: list[str] = []

    for root_rva, segs in groups:
        insns: list[Any] = []
        for b, e in segs:
            off = pe.get_offset_from_rva(b)
            if off is None:
                continue
            code = pe.__data__[off : off + (e - b)]
            insns.extend(md.disasm(code, img_base + b))

        leaf_crt = (not strict_crt) and _is_leaf_align_peeled_crt(insns)
        rsp_aliases: set[int] = set()

        for idx, ins in enumerate(insns):
            mnem = ins.mnemonic
            ops = ins.operands

            if (
                mnem == "mov"
                and len(ops) == 2
                and ops[0].type == X86_OP_REG
                and ops[1].type == X86_OP_REG
                and ops[1].reg in (X86_REG_RSP, X86_REG_RBP)
            ):
                rsp_aliases.add(ops[0].reg)
                continue

            if (
                mnem == "lea"
                and len(ops) == 2
                and ops[0].type == X86_OP_REG
                and ops[1].type == X86_OP_MEM
                and ops[1].mem.base in (X86_REG_RSP, X86_REG_RBP)
                and ops[1].mem.index == 0
            ):
                rsp_aliases.add(ops[0].reg)
                continue

            if mnem in target_mnems:
                mem_ops = [op for op in ops if op.type == X86_OP_MEM]
                if not mem_ops:
                    stats["reg_reg"] += 1
                    continue
                op = mem_ops[0]
                base_reg = op.mem.base
                if base_reg in (X86_REG_RSP, X86_REG_RBP):
                    stats["stack"] += 1
                    continue
                if base_reg in rsp_aliases and op.mem.index == 0:
                    stats["stack_frame_alias"] += 1
                    continue
                if base_reg == X86_REG_RIP:
                    req_align = 32 if ("ymm" in ins.op_str) else 16
                    target_va = ins.address + ins.size + op.mem.disp
                    if (target_va % req_align) == 0:
                        stats["rip_aligned"] += 1
                        continue
                if leaf_crt:
                    stats["crt_align_peeled"] += 1
                    continue

                prev_s = (
                    f"{insns[idx - 1].mnemonic} {insns[idx - 1].op_str}"
                    if idx > 0
                    else "<entry>"
                )
                violations.append(
                    f"func RVA 0x{root_rva:X} @ 0x{ins.address:X} "
                    f"(RVA 0x{ins.address - img_base:X}): {mnem} {ins.op_str} "
                    f"[prev: {prev_s}]"
                )
            else:
                if ops and ops[0].type == X86_OP_REG and mnem not in ("cmp", "test"):
                    rsp_aliases.discard(ops[0].reg)

    return {
        "ok": len(violations) == 0,
        "binary": str(path),
        "stats": stats,
        "violations": violations,
    }


def audit_binary(path: Path, include_avx: bool = True, strict_crt: bool = False) -> int:
    if not HAS_DISASM:
        print("[FAIL] Missing dependency. Install with: pip install pefile capstone")
        return 2
    rep = audit_binary_report(path, include_avx=include_avx, strict_crt=strict_crt)
    if not rep["ok"]:
        if rep.get("error"):
            print(f"[FAIL] {rep['error']}")
            return 1
        print(
            f"[FAIL] {path.name}: {len(rep['violations'])} real non-stack aligned SIMD "
            f"memory operand(s) detected:"
        )
        for v in rep["violations"][:40]:
            print(f"  {v}")
        if len(rep["violations"]) > 40:
            print(f"  ... ({len(rep['violations']) - 40} more)")
        return 1

    st = rep["stats"]
    print(
        f"[PASS] {path.name}: 0 real non-stack aligned SIMD memory operands "
        f"(scanned {st['funcs']} .pdata functions | safe: "
        f"reg={st['reg_reg']}, stack={st['stack']}, "
        f"frame_alias={st['stack_frame_alias']}, "
        f"rip_aligned={st['rip_aligned']}, "
        f"crt_peeled={st['crt_align_peeled']})"
    )
    return 0


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Capstone x64 aligned SIMD (movaps/movapd/movdqa) non-stack memory "
            "operand auditor. Exits 0 iff 0 real non-stack aligned SIMD memory "
            "operands exist."
        )
    )
    parser.add_argument(
        "targets",
        nargs="*",
        type=Path,
        help="x64 PE binaries to audit.",
    )
    parser.add_argument(
        "--sse-only",
        action="store_true",
        help="Audit only SSE movaps/movapd/movdqa (skip AVX vmovaps/vmovapd/vmovdqa).",
    )
    parser.add_argument(
        "--strict-crt",
        action="store_true",
        help="Do not exempt leaf MSVC static-CRT alignment-peeled memcpy/memset/memchr kernels.",
    )
    args = parser.parse_args()

    if args.targets:
        targets = args.targets
    else:
        build_dir = repo / "src" / "build"
        targets = sorted(build_dir.glob("*_perf_accel.dll")) if build_dir.is_dir() else []
        if not targets:
            targets = [build_dir / "stellaris_perf_accel.dll"]
    rc = 0
    for t in targets:
        rc |= audit_binary(
            t, include_avx=not args.sse_only, strict_crt=args.strict_crt
        )
    return rc


if __name__ == "__main__":
    sys.exit(main())
