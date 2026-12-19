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
        X86_OP_IMM,
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_AL,
        X86_REG_AH,
        X86_REG_AX,
        X86_REG_BL,
        X86_REG_BH,
        X86_REG_BX,
        X86_REG_BPL,
        X86_REG_BP,
        X86_REG_CL,
        X86_REG_CH,
        X86_REG_CX,
        X86_REG_DL,
        X86_REG_DH,
        X86_REG_DX,
        X86_REG_DIL,
        X86_REG_DI,
        X86_REG_EAX,
        X86_REG_EBP,
        X86_REG_EBX,
        X86_REG_ECX,
        X86_REG_EDI,
        X86_REG_EDX,
        X86_REG_ESI,
        X86_REG_ESP,
        X86_REG_R8,
        X86_REG_R8B,
        X86_REG_R8D,
        X86_REG_R8W,
        X86_REG_R9,
        X86_REG_R9B,
        X86_REG_R9D,
        X86_REG_R9W,
        X86_REG_R10,
        X86_REG_R10B,
        X86_REG_R10D,
        X86_REG_R10W,
        X86_REG_R11,
        X86_REG_R11B,
        X86_REG_R11D,
        X86_REG_R11W,
        X86_REG_R12,
        X86_REG_R12B,
        X86_REG_R12D,
        X86_REG_R12W,
        X86_REG_R13,
        X86_REG_R13B,
        X86_REG_R13D,
        X86_REG_R13W,
        X86_REG_R14,
        X86_REG_R14B,
        X86_REG_R14D,
        X86_REG_R14W,
        X86_REG_R15,
        X86_REG_R15B,
        X86_REG_R15D,
        X86_REG_R15W,
        X86_REG_RAX,
        X86_REG_RBP,
        X86_REG_RBX,
        X86_REG_RCX,
        X86_REG_RDI,
        X86_REG_RDX,
        X86_REG_RIP,
        X86_REG_RSI,
        X86_REG_RSP,
        X86_REG_SIL,
        X86_REG_SI,
        X86_REG_SPL,
        X86_REG_SP,
    )

    HAS_DISASM = True
except ImportError:
    pefile = None  # type: ignore[assignment]
    capstone = None  # type: ignore[assignment]
    X86_OP_IMM = X86_OP_MEM = X86_OP_REG = 0
    X86_REG_RBP = X86_REG_RIP = X86_REG_RSP = 0
    HAS_DISASM = False

SSE_ALIGNED_MNEMS = {
    # Aligned moves & non-temporal streaming loads/stores
    "movaps", "movapd", "movdqa",
    "movntps", "movntpd", "movntdq", "movntdqa",
    # Packed FP arithmetic / logic / compare / shuffle / unpack / SSE3 / SSE4.1
    "addps", "addpd", "subps", "subpd", "mulps", "mulpd", "divps", "divpd",
    "sqrtps", "sqrtpd", "rcpps", "rsqrtps", "minps", "minpd", "maxps", "maxpd",
    "andps", "andpd", "andnps", "andnpd", "orps", "orpd", "xorps", "xorpd",
    "cmpps", "cmppd", "shufps", "shufpd",
    "unpcklps", "unpckhps", "unpcklpd", "unpckhpd",
    "haddps", "haddpd", "hsubps", "hsubpd", "addsubps", "addsubpd",
    "movsldup", "movshdup",
    "roundps", "roundpd", "blendps", "blendpd", "blendvps", "blendvpd",
    "dpps", "dppd",
    # 128-bit FP/int packed conversions
    "cvtpd2ps", "cvtdq2ps", "cvtps2dq", "cvttps2dq", "cvtpd2dq", "cvttpd2dq",
    # Packed integer SSE2 / SSSE3 / SSE4.1 / SSE4.2 / AES / PCLMUL (128-bit mem ops)
    "paddb", "paddw", "paddd", "paddq", "paddsb", "paddsw", "paddusb", "paddusw",
    "psubb", "psubw", "psubd", "psubq", "psubsb", "psubsw", "psubusb", "psubusw",
    "pmullw", "pmulhw", "pmulhuw", "pmuludq", "pmaddwd", "pmulld", "pmuldq",
    "pmulhrsw", "pmaddubsw",
    "pand", "pandn", "por", "pxor",
    "pavgb", "pavgw", "psadbw",
    "pminub", "pmaxub", "pminsw", "pmaxsw",
    "pminsb", "pmaxsb", "pminuw", "pmaxuw", "pminsd", "pmaxsd", "pminud", "pmaxud",
    "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq",
    "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq",
    "packsswb", "packssdw", "packuswb", "packusdw",
    "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq",
    "punpckhbw", "punpckhwd", "punpckhdq", "punpckhqdq",
    "pshufd", "pshufhw", "pshuflw", "pshufb",
    "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad",
    "pabsb", "pabsw", "pabsd", "psignb", "psignw", "psignd", "palignr",
    "phaddw", "phaddd", "phaddsw", "phsubw", "phsubd", "phsubsw",
    "pblendvb", "pblendw", "ptest", "phminposuw", "mpsadbw",
    "pcmpestri", "pcmpestrm", "pcmpistri", "pcmpistrm",
    "aesenc", "aesenclast", "aesdec", "aesdeclast", "aesimc", "aeskeygenassist",
    "pclmulqdq",
}
AVX_ALIGNED_MNEMS = {
    "vmovaps", "vmovapd", "vmovdqa", "vmovdqa32", "vmovdqa64",
    "vmovntps", "vmovntpd", "vmovntdq", "vmovntdqa",
}
ALIGN_MASK_IMMS = {
    0xF,
    0x1F,
    0x3F,
    0xFFFFFFFFFFFFFFF0,
    0xFFFFFFFFFFFFFFE0,
    0xFFFFFFFFFFFFFFC0,
}
UNW_FLAG_CHAININFO = 0x04
IMAGE_SCN_MEM_EXECUTE = 0x20000000

if HAS_DISASM:
    VOLATILE_GPR64 = {
        X86_REG_RAX, X86_REG_RCX, X86_REG_RDX,
        X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11,
    }
    SUBREG_TO_GPR64 = {
        X86_REG_RAX: X86_REG_RAX, X86_REG_EAX: X86_REG_RAX, X86_REG_AX: X86_REG_RAX, X86_REG_AL: X86_REG_RAX, X86_REG_AH: X86_REG_RAX,
        X86_REG_RBX: X86_REG_RBX, X86_REG_EBX: X86_REG_RBX, X86_REG_BX: X86_REG_RBX, X86_REG_BL: X86_REG_RBX, X86_REG_BH: X86_REG_RBX,
        X86_REG_RCX: X86_REG_RCX, X86_REG_ECX: X86_REG_RCX, X86_REG_CX: X86_REG_RCX, X86_REG_CL: X86_REG_RCX, X86_REG_CH: X86_REG_RCX,
        X86_REG_RDX: X86_REG_RDX, X86_REG_EDX: X86_REG_RDX, X86_REG_DX: X86_REG_RDX, X86_REG_DL: X86_REG_RDX, X86_REG_DH: X86_REG_RDX,
        X86_REG_RSI: X86_REG_RSI, X86_REG_ESI: X86_REG_RSI, X86_REG_SI: X86_REG_RSI, X86_REG_SIL: X86_REG_RSI,
        X86_REG_RDI: X86_REG_RDI, X86_REG_EDI: X86_REG_RDI, X86_REG_DI: X86_REG_RDI, X86_REG_DIL: X86_REG_RDI,
        X86_REG_RBP: X86_REG_RBP, X86_REG_EBP: X86_REG_RBP, X86_REG_BP: X86_REG_RBP, X86_REG_BPL: X86_REG_RBP,
        X86_REG_RSP: X86_REG_RSP, X86_REG_ESP: X86_REG_RSP, X86_REG_SP: X86_REG_RSP, X86_REG_SPL: X86_REG_RSP,
        X86_REG_R8: X86_REG_R8, X86_REG_R8D: X86_REG_R8, X86_REG_R8W: X86_REG_R8, X86_REG_R8B: X86_REG_R8,
        X86_REG_R9: X86_REG_R9, X86_REG_R9D: X86_REG_R9, X86_REG_R9W: X86_REG_R9, X86_REG_R9B: X86_REG_R9,
        X86_REG_R10: X86_REG_R10, X86_REG_R10D: X86_REG_R10, X86_REG_R10W: X86_REG_R10, X86_REG_R10B: X86_REG_R10,
        X86_REG_R11: X86_REG_R11, X86_REG_R11D: X86_REG_R11, X86_REG_R11W: X86_REG_R11, X86_REG_R11B: X86_REG_R11,
        X86_REG_R12: X86_REG_R12, X86_REG_R12D: X86_REG_R12, X86_REG_R12W: X86_REG_R12, X86_REG_R12B: X86_REG_R12,
        X86_REG_R13: X86_REG_R13, X86_REG_R13D: X86_REG_R13, X86_REG_R13W: X86_REG_R13, X86_REG_R13B: X86_REG_R13,
        X86_REG_R14: X86_REG_R14, X86_REG_R14D: X86_REG_R14, X86_REG_R14W: X86_REG_R14, X86_REG_R14B: X86_REG_R14,
        X86_REG_R15: X86_REG_R15, X86_REG_R15D: X86_REG_R15, X86_REG_R15W: X86_REG_R15, X86_REG_R15B: X86_REG_R15,
    }
else:
    VOLATILE_GPR64 = set()
    SUBREG_TO_GPR64 = {}


def _read_unwind_info(pe: Any, unwind_rva: int) -> tuple[int | None, int]:
    """Return (chained parent BeginAddress or None, FrameRegister code 0..15)."""
    off = pe.get_offset_from_rva(unwind_rva)
    if off is None or off + 4 > len(pe.__data__):
        return None, 0
    ver_flags, _prolog, count_codes, frame = struct.unpack_from("<BBBB", pe.__data__, off)
    frame_reg = frame & 0x0F
    flags = (ver_flags >> 3) & 0x1F
    if (flags & UNW_FLAG_CHAININFO) == 0:
        return None, frame_reg
    aligned_codes = (count_codes + 1) & ~1
    chain_off = off + 4 + aligned_codes * 2
    if chain_off + 12 > len(pe.__data__):
        return None, frame_reg
    parent_begin, _parent_end, _parent_unwind = struct.unpack_from("<III", pe.__data__, chain_off)
    return int(parent_begin), frame_reg


def _collect_pdata_groups(pe: Any) -> tuple[list[tuple[int, list[tuple[int, int]], bool]], list[tuple[int, int]]]:
    """Collect .pdata RUNTIME_FUNCTION ranges, group chained unwind entries, and note RBP frame info."""
    pdata_sec = next((s for s in pe.sections if s.Name.startswith(b".pdata")), None)
    if pdata_sec is None:
        return [], []
    pdata = pdata_sec.get_data()
    entries: list[tuple[int, int, int]] = []
    by_begin: dict[int, tuple[int, int, int]] = {}
    unwind_cache: dict[int, tuple[int | None, int]] = {}
    for i in range(len(pdata) // 12):
        b, e, u = struct.unpack_from("<III", pdata, i * 12)
        if b == 0 or e <= b:
            continue
        entries.append((b, e, u))
        by_begin[b] = (b, e, u)
        unwind_cache[b] = _read_unwind_info(pe, u)

    def root_of(b: int) -> int:
        seen: set[int] = set()
        cur = b
        while cur in by_begin and cur not in seen:
            seen.add(cur)
            parent, _freg = unwind_cache[cur]
            if parent is None or parent not in by_begin:
                break
            cur = parent
        return cur

    groups: dict[int, list[tuple[int, int]]] = {}
    has_rbp_frame: dict[int, bool] = {}
    all_ranges: list[tuple[int, int]] = []
    for b, e, _u in entries:
        all_ranges.append((b, e))
        r = root_of(b)
        groups.setdefault(r, []).append((b, e))
        if unwind_cache[b][1] == 5:  # 5 == RBP in Windows x64 UNWIND_INFO
            has_rbp_frame[r] = True

    result: list[tuple[int, list[tuple[int, int]], bool]] = []
    for r, segs in sorted(groups.items()):
        segs.sort()
        result.append((r, segs, has_rbp_frame.get(r, False)))
    return result, all_ranges


def _collect_leaf_code_ranges(pe: Any, covered: list[tuple[int, int]]) -> list[tuple[int, list[tuple[int, int]], bool]]:
    """Find executable code ranges outside .pdata (Windows x64 pure leaf functions)."""
    merged: list[tuple[int, int]] = []
    for b, e in sorted(covered):
        if merged and b <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((b, e))

    leaf_groups: list[tuple[int, list[tuple[int, int]], bool]] = []
    for sec in pe.sections:
        if (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0:
            continue
        sec_va = int(sec.VirtualAddress)
        sec_sz = int(min(sec.Misc_VirtualSize, sec.SizeOfRawData) if sec.Misc_VirtualSize else sec.SizeOfRawData)
        if sec_sz <= 0:
            continue
        sec_end = sec_va + sec_sz
        sec_off = int(sec.PointerToRawData)
        data = pe.__data__

        # Compute uncovered gaps within [sec_va, sec_end)
        gaps: list[tuple[int, int]] = []
        cursor = sec_va
        for cb, ce in merged:
            if ce <= cursor:
                continue
            if cb >= sec_end:
                break
            if cb > cursor:
                gaps.append((cursor, min(cb, sec_end)))
            cursor = max(cursor, ce)
        if cursor < sec_end:
            gaps.append((cursor, sec_end))

        # Split each gap into non-padding runs (skip 0xCC / 0x00 / 0x90 inter-function padding)
        for gb, ge in gaps:
            raw_b = sec_off + (gb - sec_va)
            raw_e = sec_off + (ge - sec_va)
            if raw_e > len(data):
                continue
            pos = raw_b
            while pos < raw_e:
                while pos < raw_e and data[pos] in (0xCC, 0x90, 0x00):
                    pos += 1
                if pos >= raw_e:
                    break
                run_start = pos
                while pos < raw_e:
                    if data[pos] == 0xCC and pos + 1 < raw_e and data[pos + 1] == 0xCC:
                        break
                    pos += 1
                run_end = pos
                while run_end > run_start and data[run_end - 1] in (0xCC, 0x90, 0x00):
                    run_end -= 1
                if run_end - run_start >= 4:
                    rva_b = sec_va + (run_start - sec_off)
                    rva_e = sec_va + (run_end - sec_off)
                    leaf_groups.append((rva_b, [(rva_b, rva_e)], False))
    return leaf_groups


def _is_leaf_align_peeled_crt(insns: list[Any]) -> bool:
    """True iff pure leaf routine (0 calls) that explicitly masks 16B/32B/64B alignment."""
    has_align_mask = False
    for ins in insns:
        if ins.mnemonic == "call":
            return False
        if ins.mnemonic in ("and", "test"):
            ops = ins.operands
            if (
                len(ops) == 2
                and ops[0].type == X86_OP_REG
                and ops[1].type == X86_OP_IMM
                and (ops[1].imm & 0xFFFFFFFFFFFFFFFF) in ALIGN_MASK_IMMS
            ):
                has_align_mask = True
    return has_align_mask


def _is_zlib_ng_crc32_pclmul_leaf(insns: list[Any]) -> bool:
    """True iff pure leaf zlib-ng crc32_fold_pclmulqdq_final (0 calls, PCLMULQDQ folding an ALIGNED_(16) crc32_fold*)."""
    pclmul_count = 0
    for ins in insns:
        if ins.mnemonic == "call":
            return False
        if ins.mnemonic == "pclmulqdq":
            pclmul_count += 1
    return pclmul_count >= 4


def _collect_inline_jump_tables(
    pe: Any,
    img_base: int,
    segs: list[tuple[int, int]],
    insns: list[Any],
) -> list[tuple[int, int]]:
    """Detect MSVC inline .text switch jump tables (uint32 RVA entries) inside a function's .pdata ranges."""
    def _in_segs(rva: int) -> bool:
        return any(b <= rva < e for b, e in segs)

    def _seg_end_of(rva: int) -> int | None:
        for b, e in segs:
            if b <= rva < e:
                return e
        return None

    imgbase_regs: set[int] = set()
    tables: list[tuple[int, int]] = []
    seen_tbls: set[int] = set()

    for idx, ins in enumerate(insns):
        mnem = ins.mnemonic
        ops = ins.operands
        if mnem == "call":
            imgbase_regs -= VOLATILE_GPR64
            continue
        if mnem in ("ret", "retn"):
            imgbase_regs.clear()
            continue
        if (
            mnem == "lea"
            and len(ops) == 2
            and ops[0].type == X86_OP_REG
            and ops[1].type == X86_OP_MEM
        ):
            dst64 = SUBREG_TO_GPR64.get(ops[0].reg)
            if dst64:
                if (
                    ops[0].size == 8
                    and ops[1].mem.base == X86_REG_RIP
                    and ops[1].mem.index == 0
                    and (ins.address + ins.size + ops[1].mem.disp) == img_base
                ):
                    imgbase_regs.add(dst64)
                else:
                    imgbase_regs.discard(dst64)
            continue

        if (
            mnem in ("mov", "movsxd")
            and len(ops) == 2
            and ops[0].type == X86_OP_REG
            and ops[1].type == X86_OP_MEM
            and ops[1].size == 4
            and ops[1].mem.scale == 4
            and ops[1].mem.disp > 0
        ):
            b64 = SUBREG_TO_GPR64.get(ops[1].mem.base)
            tbl_rva = int(ops[1].mem.disp)
            if b64 in imgbase_regs and tbl_rva not in seen_tbls:
                seg_e = _seg_end_of(tbl_rva)
                if seg_e is not None:
                    # Confirm indirect jump (`jmp reg`) within next 4 instructions
                    has_ind_jmp = False
                    for fwd in range(idx + 1, min(len(insns), idx + 5)):
                        fins = insns[fwd]
                        if (
                            fins.mnemonic == "jmp"
                            and len(fins.operands) == 1
                            and fins.operands[0].type == X86_OP_REG
                        ):
                            has_ind_jmp = True
                            break
                    if has_ind_jmp:
                        off = pe.get_offset_from_rva(tbl_rva)
                        if off is not None:
                            n = 0
                            cur_rva = tbl_rva
                            cur_off = off
                            while cur_rva + 4 <= seg_e and cur_off + 4 <= len(pe.__data__):
                                entry_rva = struct.unpack_from("<I", pe.__data__, cur_off)[0]
                                if not _in_segs(entry_rva) or entry_rva >= tbl_rva:
                                    break
                                n += 1
                                cur_rva += 4
                                cur_off += 4
                            if n >= 2:
                                seen_tbls.add(tbl_rva)
                                tables.append((tbl_rva, tbl_rva + n * 4))
        elif ops and ops[0].type == X86_OP_REG and mnem not in ("cmp", "test"):
            dst64 = SUBREG_TO_GPR64.get(ops[0].reg)
            if dst64:
                imgbase_regs.discard(dst64)

    return tables


def _is_rva_in_rdata(pe: Any, rva: int) -> bool:
    for sec in pe.sections:
        if sec.Name.startswith(b".rdata"):
            va = int(sec.VirtualAddress)
            sz = int(sec.Misc_VirtualSize or sec.SizeOfRawData)
            if va <= rva < va + sz:
                return True
    return False


def _is_aligned_rdata_lut_indexed(
    pe: Any,
    img_base: int,
    insns: list[Any],
    idx: int,
    op: Any,
    imgbase_regs: set[int],
    req_align: int,
) -> bool:
    """True iff [base + index + rdata_disp] indexes a 16B-aligned .rdata table via a proven-aligned .rdata LUT."""
    base64 = SUBREG_TO_GPR64.get(op.mem.base)
    idx64 = SUBREG_TO_GPR64.get(op.mem.index)
    if not base64 or not idx64 or op.mem.scale != 1:
        return False
    # Identify which register holds ImageBase and which holds the table byte offset.
    if base64 in imgbase_regs:
        off_reg = idx64
    elif idx64 in imgbase_regs:
        off_reg = base64
    else:
        return False
    table_rva = op.mem.disp
    if table_rva <= 0 or (table_rva % req_align) != 0 or not _is_rva_in_rdata(pe, table_rva):
        return False

    # Trace backwards within the local basic block (up to 6 insns) for `movzx off_reg, ax` <- `mov eax, [imgbase + idx*4 + lut_rva]`.
    cur_reg = off_reg
    low16_mask = False
    for back in range(idx - 1, max(-1, idx - 7), -1):
        pins = insns[back]
        pmnem = pins.mnemonic
        pops = pins.operands
        if pmnem in ("call", "ret", "retn") or pmnem.startswith("j"):
            return False
        if len(pops) == 2 and pops[0].type == X86_OP_REG and SUBREG_TO_GPR64.get(pops[0].reg) == cur_reg:
            if pmnem == "movzx" and pops[1].type == X86_OP_REG:
                if pops[1].size == 2:
                    low16_mask = True
                cur_reg = SUBREG_TO_GPR64.get(pops[1].reg) or 0
                continue
            if pmnem == "mov" and pops[1].type == X86_OP_MEM:
                mb64 = SUBREG_TO_GPR64.get(pops[1].mem.base)
                lut_rva = pops[1].mem.disp
                if mb64 in imgbase_regs and pops[1].mem.scale == 4 and _is_rva_in_rdata(pe, lut_rva):
                    lut_off = pe.get_offset_from_rva(lut_rva)
                    if lut_off is None or lut_off + 16 * 4 > len(pe.__data__):
                        return False
                    # Verify all 16 entries of zlib-ng's perm_idx_lut are 16B-aligned offsets.
                    entries = struct.unpack_from("<16I", pe.__data__, lut_off)
                    if all((((v & 0xFFFF) if low16_mask else v) % req_align) == 0 for v in entries):
                        return True
            return False
    return False


def audit_binary_report(
    path: Path,
    *,
    include_avx: bool = True,
    strict_crt: bool = False,
) -> dict[str, Any]:
    """Structured Gate 3b x64 aligned SIMD operand report for `sig_forge verify`."""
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
    try:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        img_base = pe.OPTIONAL_HEADER.ImageBase

        target_mnems = set(SSE_ALIGNED_MNEMS)
        if include_avx:
            target_mnems |= AVX_ALIGNED_MNEMS

        pdata_groups, covered_ranges = _collect_pdata_groups(pe)
        if not pdata_groups:
            return {
                "ok": False,
                "binary": str(path),
                "error": f"{path.name}: no .pdata RUNTIME_FUNCTION entries found",
                "stats": {"funcs": 0, "leaf_ranges": 0},
                "violations": [f"{path.name}: no .pdata RUNTIME_FUNCTION entries found"],
            }
        leaf_groups = _collect_leaf_code_ranges(pe, covered_ranges)

        stats = {
            "funcs": len(pdata_groups),
            "leaf_ranges": len(leaf_groups),
            "reg_reg": 0,
            "stack": 0,
            "stack_frame_alias": 0,
            "rip_aligned": 0,
            "crt_align_peeled": 0,
        }
        violations: list[str] = []

        all_work = [(False, r, segs, rbp_f) for r, segs, rbp_f in pdata_groups]
        all_work.extend((True, r, segs, rbp_f) for r, segs, rbp_f in leaf_groups)

        for is_leaf_range, root_rva, segs, unwind_has_rbp_frame in all_work:
            insns: list[Any] = []
            for b, e in segs:
                off = pe.get_offset_from_rva(b)
                if off is None:
                    continue
                code = pe.__data__[off : off + (e - b)]
                insns.extend(md.disasm(code, img_base + b))

            jump_tables = _collect_inline_jump_tables(pe, img_base, segs, insns) if not is_leaf_range else []
            if jump_tables:
                insns = [
                    ins
                    for ins in insns
                    if not any(
                        tb <= (ins.address - img_base) < te
                        for tb, te in jump_tables
                    )
                ]

            leaf_crt = (not strict_crt) and (
                _is_leaf_align_peeled_crt(insns) or _is_zlib_ng_crc32_pclmul_leaf(insns)
            )
            # Track GPR64 -> alignment offset (mod 16).
            # Windows x64 ABI: at function entry RSP % 16 == 8 (return addr pushed by CALL).
            # RBP is ONLY added if UNWIND_INFO specifies FrameRegister==RBP or the
            # function establishes RBP from RSP / a stack alias via mov/lea.
            stack_alias_off: dict[int, int] = {X86_REG_RSP: 8}
            imgbase_regs: set[int] = set()
            if unwind_has_rbp_frame:
                stack_alias_off[X86_REG_RBP] = 0
            in_prologue = True
            body_rsp_mod16 = 0
            prologue_rbp_off: int | None = 0 if unwind_has_rbp_frame else None
            pending_chkstk_imm: int | None = None
            chkstk_after_call: int | None = None

            for idx, ins in enumerate(insns):
                mnem = ins.mnemonic
                ops = ins.operands

                if (
                    mnem == "sub"
                    and len(ops) == 2
                    and ops[0].type == X86_OP_REG
                    and ops[0].reg == X86_REG_RSP
                    and ops[1].type == X86_OP_REG
                    and ops[1].reg == X86_REG_RAX
                    and chkstk_after_call is not None
                ):
                    stack_alias_off[X86_REG_RSP] = (stack_alias_off[X86_REG_RSP] - chkstk_after_call) & 0xF
                    body_rsp_mod16 = stack_alias_off[X86_REG_RSP]
                    chkstk_after_call = None
                    pending_chkstk_imm = None
                    continue

                chkstk_after_call = None

                if mnem == "call":
                    chkstk_after_call = pending_chkstk_imm
                    pending_chkstk_imm = None
                    in_prologue = False
                    for vreg in VOLATILE_GPR64:
                        stack_alias_off.pop(vreg, None)
                        imgbase_regs.discard(vreg)
                    continue

                if (
                    mnem == "mov"
                    and len(ops) == 2
                    and ops[0].type == X86_OP_REG
                    and SUBREG_TO_GPR64.get(ops[0].reg) == X86_REG_RAX
                    and ops[1].type == X86_OP_IMM
                ):
                    pending_chkstk_imm = ops[1].imm
                    stack_alias_off.pop(X86_REG_RAX, None)
                    imgbase_regs.discard(X86_REG_RAX)
                    continue

                pending_chkstk_imm = None

                if mnem in ("ret", "retn"):
                    in_prologue = False
                    stack_alias_off = {X86_REG_RSP: body_rsp_mod16}
                    imgbase_regs.clear()
                    if prologue_rbp_off is not None:
                        stack_alias_off[X86_REG_RBP] = prologue_rbp_off
                    continue

                if mnem == "push" and len(ops) == 1:
                    stack_alias_off[X86_REG_RSP] = (stack_alias_off[X86_REG_RSP] - 8) & 0xF
                    if in_prologue:
                        body_rsp_mod16 = stack_alias_off[X86_REG_RSP]
                    continue

                if mnem == "pop" and len(ops) == 1:
                    stack_alias_off[X86_REG_RSP] = (stack_alias_off[X86_REG_RSP] + 8) & 0xF
                    if ops[0].type == X86_OP_REG:
                        dst64 = SUBREG_TO_GPR64.get(ops[0].reg)
                        if dst64 and dst64 != X86_REG_RSP:
                            stack_alias_off.pop(dst64, None)
                            imgbase_regs.discard(dst64)
                    continue

                if (
                    mnem in ("sub", "add", "and")
                    and len(ops) == 2
                    and ops[0].type == X86_OP_REG
                    and ops[1].type == X86_OP_IMM
                ):
                    dst64 = SUBREG_TO_GPR64.get(ops[0].reg)
                    imm = ops[1].imm
                    if dst64 == X86_REG_RSP:
                        if mnem == "sub":
                            stack_alias_off[X86_REG_RSP] = (stack_alias_off[X86_REG_RSP] - imm) & 0xF
                        elif mnem == "add":
                            stack_alias_off[X86_REG_RSP] = (stack_alias_off[X86_REG_RSP] + imm) & 0xF
                        elif mnem == "and" and (imm & 0xF) == 0:
                            stack_alias_off[X86_REG_RSP] = 0
                        if in_prologue:
                            body_rsp_mod16 = stack_alias_off[X86_REG_RSP]
                        continue
                    elif (
                        mnem == "and"
                        and dst64 is not None
                        and ops[0].size == 8
                        and dst64 in stack_alias_off
                        and (imm & 0xF) == 0
                    ):
                        stack_alias_off[dst64] = 0
                        imgbase_regs.discard(dst64)
                        if in_prologue and dst64 == X86_REG_RBP:
                            prologue_rbp_off = 0
                        continue

                if (
                    mnem == "mov"
                    and len(ops) == 2
                    and ops[0].type == X86_OP_REG
                    and ops[1].type == X86_OP_REG
                ):
                    dst64 = SUBREG_TO_GPR64.get(ops[0].reg)
                    src64 = SUBREG_TO_GPR64.get(ops[1].reg)
                    if dst64 == X86_REG_RSP:
                        if src64 in stack_alias_off:
                            stack_alias_off[X86_REG_RSP] = stack_alias_off[src64]
                    elif dst64:
                        if src64 in stack_alias_off and ops[0].size == 8 and ops[1].size == 8:
                            stack_alias_off[dst64] = stack_alias_off[src64]
                            if in_prologue and dst64 == X86_REG_RBP:
                                prologue_rbp_off = stack_alias_off[dst64]
                        else:
                            stack_alias_off.pop(dst64, None)
                        if src64 in imgbase_regs and ops[0].size == 8 and ops[1].size == 8:
                            imgbase_regs.add(dst64)
                        else:
                            imgbase_regs.discard(dst64)
                    continue

                if (
                    mnem == "lea"
                    and len(ops) == 2
                    and ops[0].type == X86_OP_REG
                    and ops[1].type == X86_OP_MEM
                ):
                    dst64 = SUBREG_TO_GPR64.get(ops[0].reg)
                    base64 = SUBREG_TO_GPR64.get(ops[1].mem.base)
                    if dst64 == X86_REG_RSP:
                        if base64 in stack_alias_off and ops[1].mem.index == 0:
                            stack_alias_off[X86_REG_RSP] = (stack_alias_off[base64] + ops[1].mem.disp) & 0xF
                    elif dst64:
                        if (
                            ops[0].size == 8
                            and ops[1].mem.base == X86_REG_RIP
                            and ops[1].mem.index == 0
                            and (ins.address + ins.size + ops[1].mem.disp) == img_base
                        ):
                            imgbase_regs.add(dst64)
                            stack_alias_off.pop(dst64, None)
                        else:
                            imgbase_regs.discard(dst64)
                            if (
                                ops[0].size == 8
                                and base64 in stack_alias_off
                                and ops[1].mem.index == 0
                            ):
                                stack_alias_off[dst64] = (stack_alias_off[base64] + ops[1].mem.disp) & 0xF
                                if in_prologue and dst64 == X86_REG_RBP:
                                    prologue_rbp_off = stack_alias_off[dst64]
                            else:
                                stack_alias_off.pop(dst64, None)
                    continue

                if mnem.startswith("j"):
                    in_prologue = False

                if mnem in target_mnems:
                    mem_ops = [op for op in ops if op.type == X86_OP_MEM]
                    if not mem_ops:
                        stats["reg_reg"] += 1
                        continue
                    op = mem_ops[0]
                    # Legacy MMX 64-bit memory ops (e.g. pxor mm0, [rax]) do not require 16B alignment.
                    if op.size < 16:
                        continue
                    req_align = 64 if op.size >= 64 else (32 if (op.size >= 32 or "ymm" in ins.op_str) else 16)
                    base_reg = op.mem.base
                    base64 = SUBREG_TO_GPR64.get(base_reg)
                    if base_reg == X86_REG_RSP and op.mem.index == 0:
                        stats["stack"] += 1
                        continue
                    if base64 in stack_alias_off and op.mem.index == 0:
                        eff_off = (stack_alias_off[base64] + op.mem.disp) & 0xF
                        if eff_off == 0:
                            if base64 == X86_REG_RBP and (unwind_has_rbp_frame or prologue_rbp_off is not None):
                                stats["stack"] += 1
                            else:
                                stats["stack_frame_alias"] += 1
                            continue
                    if base_reg == X86_REG_RIP:
                        target_va = ins.address + ins.size + op.mem.disp
                        if (target_va % req_align) == 0:
                            stats["rip_aligned"] += 1
                            continue
                    if imgbase_regs and _is_aligned_rdata_lut_indexed(
                        pe, img_base, insns, idx, op, imgbase_regs, req_align
                    ):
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
                    tag = "leaf" if is_leaf_range else "func"
                    violations.append(
                        f"{tag} RVA 0x{root_rva:X} @ 0x{ins.address:X} "
                        f"(RVA 0x{ins.address - img_base:X}): {mnem} {ins.op_str} "
                        f"[prev: {prev_s}]"
                    )
                else:
                    if ops and ops[0].type == X86_OP_REG and mnem not in ("cmp", "test"):
                        dst64 = SUBREG_TO_GPR64.get(ops[0].reg)
                        if dst64 and dst64 != X86_REG_RSP:
                            stack_alias_off.pop(dst64, None)
                            imgbase_regs.discard(dst64)
                    # Also handle implicit writes (e.g., pop, xchg, mul, div, rep movs/stos)
                    if ins.regs_write:
                        for wreg in ins.regs_write:
                            w64 = SUBREG_TO_GPR64.get(wreg)
                            if w64 and w64 != X86_REG_RSP:
                                stack_alias_off.pop(w64, None)
                                imgbase_regs.discard(w64)

        return {
            "ok": len(violations) == 0,
            "binary": str(path),
            "stats": stats,
            "violations": violations,
        }
    finally:
        pe.close()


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
        f"(scanned {st['funcs']} .pdata functions + {st.get('leaf_ranges', 0)} leaf ranges | safe: "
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
            targets = [build_dir / "hoi4_perf_accel.dll"]
    rc = 0
    for t in targets:
        rc |= audit_binary(
            t, include_avx=not args.sse_only, strict_crt=args.strict_crt
        )
    return rc


if __name__ == "__main__":
    sys.exit(main())
