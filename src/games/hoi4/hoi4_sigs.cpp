#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "hoi4_sigs.h"
#include "sig_engine.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace hoi4_sigs {

ResolvedSigs g_sigs{};

namespace {

constexpr uint32_t kCacheMagic   = 0x34494F48u; // 'HOI4'
constexpr uint32_t kCacheVersion = 41u;
constexpr uint32_t kRvaSlotCount = 468u;
constexpr uint32_t kOffSlotCount = 24u;
constexpr uint32_t kExtraBytes   = 320u;

uint64_t ComputeSchemaHash() {
    static constexpr char kTag[] = "hoi4_pwch_kswi_jzmc_sfold_v41_20261208";
    return sig_engine::Fnv1a64(kTag, sizeof(kTag) - 1);
}

// Directly use upgraded sig_engine (Engine 3) primitives (zero local reimplementation!).
using sig_engine::ResolveRootFunctionRva;
using sig_engine::ResolveUniqueStringFn;
using sig_engine::ComputeSafeHookLen;

bool IsDataVirtualRva(const sig_engine::PeView& pe, int64_t rva, uint32_t sz = 8) {
    return rva >= static_cast<int64_t>(pe.data.va) &&
           rva + sz <= static_cast<int64_t>(pe.data.va) + static_cast<int64_t>(pe.data.vsize);
}

uint32_t ResolveCrtHeapPtr(const sig_engine::PeView& pe, uint32_t iat_heap_alloc) {
    if (!iat_heap_alloc || !pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    std::unordered_map<uint32_t, uint32_t> counts;
    for (uint32_t i = 0; i + 6 <= ts; ++i) {
        if (t[i] == 0xFF && t[i + 1] == 0x15) {
            int32_t disp = 0;
            std::memcpy(&disp, t + i + 2, 4);
            const int64_t tgt = static_cast<int64_t>(tv + i) + 6 + disp;
            if (static_cast<uint64_t>(tgt) != iat_heap_alloc) continue;

            const uint32_t back = (i >= 24) ? (i - 24) : 0;
            for (uint32_t j = i; j >= back + 7; --j) {
                const uint32_t k = j - 7;
                if (t[k] == 0x48 && t[k + 1] == 0x8B && t[k + 2] == 0x0D) {
                    int32_t d2 = 0;
                    std::memcpy(&d2, t + k + 3, 4);
                    const int64_t data_rva = static_cast<int64_t>(tv + k) + 7 + d2;
                    if (IsDataVirtualRva(pe, data_rva, 8)) {
                        counts[static_cast<uint32_t>(data_rva)]++;
                        break;
                    }
                }
            }
        }
    }

    uint32_t best_rva = 0, best_cnt = 0;
    for (const auto& kv : counts) {
        if (kv.second > best_cnt) {
            best_cnt = kv.second;
            best_rva = kv.first;
        }
    }
    return (best_cnt >= 2) ? best_rva : 0;
}

uint32_t ResolveTaskWait(const sig_engine::PeView& pe,
                         uint32_t iat_switch,
                         uint32_t& out_off_impl,
                         uint32_t& out_off_state) {
    out_off_impl = 0;
    out_off_state = 0;
    if (!iat_switch || !pe.text.ptr) return 0;

    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    std::vector<uint32_t> thunks;
    for (uint32_t i = 0; i + 7 <= ts; ++i) {
        if (t[i] == 0x48 && t[i + 1] == 0xFF && t[i + 2] == 0x25) {
            int32_t disp = 0;
            std::memcpy(&disp, t + i + 3, 4);
            if (static_cast<int64_t>(tv + i) + 7 + disp == static_cast<int64_t>(iat_switch)) {
                thunks.push_back(tv + i);
            }
        } else if (t[i] == 0xFF && t[i + 1] == 0x25 && (i == 0 || t[i - 1] != 0x48)) {
            int32_t disp = 0;
            std::memcpy(&disp, t + i + 2, 4);
            if (static_cast<int64_t>(tv + i) + 6 + disp == static_cast<int64_t>(iat_switch)) {
                thunks.push_back(tv + i);
            }
        }
    }

    std::vector<uint32_t> cand_fns;
    for (uint32_t i = 0; i + 6 <= ts; ++i) {
        bool hit = false;
        if (t[i] == 0xE8 && !thunks.empty()) {
            int32_t rel = 0;
            std::memcpy(&rel, t + i + 1, 4);
            const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(tv + i) + 5 + rel);
            for (uint32_t tk : thunks) {
                if (dst == tk) { hit = true; break; }
            }
        } else if (t[i] == 0xFF && t[i + 1] == 0x15) {
            int32_t disp = 0;
            std::memcpy(&disp, t + i + 2, 4);
            if (static_cast<int64_t>(tv + i) + 6 + disp == static_cast<int64_t>(iat_switch)) {
                hit = true;
            }
        }
        if (hit) {
            uint32_t b = 0, e = 0;
            if (pe.LookupFunction(tv + i, b, e) && (e - b) <= 0x400u) {
                if (std::find(cand_fns.begin(), cand_fns.end(), b) == cand_fns.end()) {
                    cand_fns.push_back(b);
                }
            }
        }
    }

    uint32_t matched_fn = 0;
    for (uint32_t fn_b : cand_fns) {
        uint32_t b = 0, e = 0;
        if (!pe.LookupFunction(fn_b, b, e)) continue;
        const uint8_t* p = pe.RvaToPtr(b, e - b);
        if (!p) continue;
        const uint32_t sz = e - b;

        bool has_pause = false;
        bool has_512 = false;
        for (uint32_t k = 0; k + 2 <= sz; ++k) {
            if (p[k] == 0xF3 && p[k + 1] == 0x90) has_pause = true;
            if (k + 4 <= sz && p[k] == 0x00 && p[k + 1] == 0x02 && p[k + 2] == 0x00 && p[k + 3] == 0x00) {
                has_512 = true;
            }
        }
        if (has_pause && has_512) {
            if (matched_fn != 0) return 0;
            matched_fn = b;
        }
    }
    if (!matched_fn) return 0;

    uint32_t b = 0, e = 0;
    if (pe.LookupFunction(matched_fn, b, e)) {
        const uint8_t* p = pe.RvaToPtr(b, e - b);
        const uint32_t scan = std::min<uint32_t>(e - b, 0x40u);
        for (uint32_t k = 0; k + 4 <= scan; ++k) {
            if (out_off_impl == 0 && p[k] == 0x48 && p[k + 1] == 0x8B && p[k + 2] == 0x59) {
                out_off_impl = p[k + 3];
            }
            if (out_off_state == 0 && p[k] == 0x0F && p[k + 1] == 0xB6 && p[k + 2] == 0x43) {
                out_off_state = p[k + 3];
            }
        }
    }
    return matched_fn;
}

uint32_t ResolveWorkerEntry(const sig_engine::PeView& pe,
                            uint32_t rva_add_worker,
                            uint32_t& out_off_prio) {
    out_off_prio = 0;
    if (!rva_add_worker) return 0;
    uint32_t b = 0, e = 0;
    if (!pe.LookupFunction(rva_add_worker, b, e)) return 0;

    const uint32_t fail_str = pe.FindUniqueStringRdata("Failed to start task thread", 28);
    if (!fail_str) return 0;

    std::vector<std::vector<sig_engine::RipXrefHit>> hits;
    sig_engine::BatchFindRipXrefs(pe, &fail_str, 1, hits);
    uint32_t fail_ref = 0;
    if (!hits.empty()) {
        for (const auto& h : hits[0]) {
            if (h.insn_rva >= b && h.insn_rva < e) {
                fail_ref = h.insn_rva;
                break;
            }
        }
    }
    if (!fail_ref) return 0;

    const uint32_t scan_start = (fail_ref > b + 0x90u) ? (fail_ref - 0x90u) : b;
    const uint8_t* p = pe.RvaToPtr(scan_start, fail_ref - scan_start);
    if (!p) return 0;
    uint32_t worker_fn = 0;
    for (int32_t k = static_cast<int32_t>(fail_ref - scan_start) - 7; k >= 0; --k) {
        if (p[k] == 0x48 && p[k + 1] == 0x8D && p[k + 2] == 0x0D) {
            int32_t disp = 0;
            std::memcpy(&disp, p + k + 3, 4);
            const uint32_t tgt = static_cast<uint32_t>(static_cast<int64_t>(scan_start + k) + 7 + disp);
            uint32_t wb = 0, we = 0;
            if (pe.IsTextRva(tgt, 16) && pe.LookupFunction(tgt, wb, we) && wb == tgt) {
                worker_fn = tgt;
                break;
            }
        }
    }
    if (!worker_fn) return 0;

    uint32_t wb = 0, we = 0;
    if (pe.LookupFunction(worker_fn, wb, we)) {
        const uint32_t scan = std::min<uint32_t>(we - wb, 0x50u);
        const uint8_t* wp = pe.RvaToPtr(wb, scan);
        if (wp) {
            for (uint32_t k = 0; k + 3 <= scan; ++k) {
                if (wp[k] == 0x8B && wp[k + 1] == 0x4B) {
                    out_off_prio = wp[k + 2];
                    break;
                }
            }
        }
    }
    return worker_fn;
}

uint32_t ResolveUniqueDirectCaller(const sig_engine::PeView& pe, uint32_t target_rva) {
    if (!target_rva || !pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t caller_fn = 0;
    for (uint32_t i = 0; i + 5 <= ts; ++i) {
        if (t[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 1, 4);
        if (static_cast<int64_t>(tv + i) + 5 + rel == static_cast<int64_t>(target_rva)) {
            uint32_t b = 0, e = 0;
            if (pe.LookupFunction(tv + i, b, e)) {
                if (caller_fn == 0) caller_fn = b;
                else if (caller_fn != b) return 0;
            }
        }
    }
    return caller_fn;
}

uint32_t ResolveSwapChainPresent(const sig_engine::PeView& pe, uint32_t& out_off_vsync) {
    out_off_vsync = 0;
    const uint32_t fn = ResolveUniqueStringFn(pe, "Finish command list failed", 27, true);
    if (!fn) return 0;

    const uint8_t* p = pe.RvaToPtr(fn, 0x260u);
    if (!p) return fn;
    for (uint32_t i = 0; i + 4 <= 0x260u; ++i) {
        if (p[i] == 0x41 && p[i + 1] == 0xFF && p[i + 2] == 0x51 && p[i + 3] == 0x40) {
            const uint32_t start = (i > 0x90u) ? (i - 0x90u) : 0u;
            for (int32_t j = static_cast<int32_t>(i) - 4; j >= static_cast<int32_t>(start); --j) {
                if (p[j] == 0x80 && p[j + 1] == 0x7B && p[j + 3] == 0x00) {
                    out_off_vsync = p[j + 2];
                    break;
                }
            }
            break;
        }
    }
    return fn;
}

// .1: Resolve CModifier::GetValue (0x005A63D0) + g_ModDefDB* + g_GetDlcMask*
// 0-RVA semantic anchor: `mov ecx, 0x186a0` (100000 clamp) + `imul r14, rax, 0x78` (CModifierDefinition stride)
// inside a root function starting with branchless binary search (`shr r9, 1` + `cmovb`).
uint32_t ResolveModifierGetValue(const sig_engine::PeView& pe,
                                 uint32_t& out_mod_def_db_ptr,
                                 uint32_t& out_dlc_mask_fn_ptr) {
    out_mod_def_db_ptr = 0;
    out_dlc_mask_fn_ptr = 0;
    if (!pe.text.ptr) return 0;

    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched_fn = 0;
    uint32_t matched_db = 0;
    uint32_t matched_dlc = 0;

    for (uint32_t i = 0x60; i + 10 <= ts; ++i) {
        // B9 A0 86 01 00 = mov ecx, 0x186a0 (100000 fixed-point clamp)
        if (t[i] != 0xB9 || t[i + 1] != 0xA0 || t[i + 2] != 0x86 || t[i + 3] != 0x01 || t[i + 4] != 0x00) {
            continue;
        }
        const uint32_t hit_rva = tv + i;
        const uint32_t root = ResolveRootFunctionRva(pe, hit_rva);
        if (!root || hit_rva - root > 0x110u) continue;

        const uint8_t* fn = pe.RvaToPtr(root, 0x110u);
        if (!fn) continue;
        const uint32_t span = hit_rva - root;

        // Verify branchless binary search in first 0x60 bytes: `49 D1 E9` (shr r9, 1) and `48 0F 42` (cmovb)
        bool has_bsearch = false, has_cmovb = false, has_stride78 = false;
        for (uint32_t k = 0; k + 4 <= span; ++k) {
            if (fn[k] == 0x49 && fn[k + 1] == 0xD1 && fn[k + 2] == 0xE9) has_bsearch = true;
            if (fn[k] == 0x48 && fn[k + 1] == 0x0F && fn[k + 2] == 0x42) has_cmovb = true;
            if ((fn[k] == 0x4C || fn[k] == 0x48) && fn[k + 1] == 0x6B && fn[k + 3] == 0x78) has_stride78 = true;
        }
        if (!has_bsearch || !has_cmovb || !has_stride78) continue;

        // Dynamically extract `48 8B 0D <disp>` (g_ModDefDB) and `48 8B 05 <disp>` (g_GetDlcMask)
        uint32_t db_ptr = 0, dlc_ptr = 0;
        for (uint32_t k = 0; k + 7 <= span; ++k) {
            if (fn[k] == 0x48 && fn[k + 1] == 0x8B && fn[k + 2] == 0x0D && db_ptr == 0) {
                int32_t disp = 0;
                std::memcpy(&disp, fn + k + 3, 4);
                const int64_t drva = static_cast<int64_t>(root + k) + 7 + disp;
                if (IsDataVirtualRva(pe, drva, 8)) db_ptr = static_cast<uint32_t>(drva);
            } else if (fn[k] == 0x48 && fn[k + 1] == 0x8B && fn[k + 2] == 0x05 && dlc_ptr == 0) {
                int32_t disp = 0;
                std::memcpy(&disp, fn + k + 3, 4);
                const int64_t drva = static_cast<int64_t>(root + k) + 7 + disp;
                if (IsDataVirtualRva(pe, drva, 8)) dlc_ptr = static_cast<uint32_t>(drva);
            }
        }
        if (db_ptr == 0 || dlc_ptr == 0) continue;

        if (matched_fn != 0 && matched_fn != root) return 0; // Ambiguous
        matched_fn  = root;
        matched_db  = db_ptr;
        matched_dlc = dlc_ptr;
    }

    out_mod_def_db_ptr  = matched_db;
    out_dlc_mask_fn_ptr = matched_dlc;
    return matched_fn;
}

// .2: Resolve CVariableMap::Find (0x00C1C060) via 2-hop CG from " was not found in country scope "
// 2-hop call-graph chain: scope_resolve -> var_hash_bridge -> var_hash (CVariableMap::Find).
uint32_t ResolveVarMapFind(const sig_engine::PeView& pe) {
    const uint32_t scope_fn = ResolveUniqueStringFn(pe, " was not found in country scope ", 33, false);
    if (!scope_fn) return 0;

    uint32_t sb = 0, se = 0;
    if (!pe.LookupFunction(scope_fn, sb, se)) return 0;

    auto collect_callees = [&](uint32_t fn_b, uint32_t fn_e, std::vector<uint32_t>& out) {
        const uint8_t* p = pe.RvaToPtr(fn_b, fn_e - fn_b);
        if (!p) return;
        const uint32_t sz = fn_e - fn_b;
        for (uint32_t i = 0; i + 5 <= sz; ++i) {
            if (p[i] != 0xE8) continue;
            int32_t rel = 0;
            std::memcpy(&rel, p + i + 1, 4);
            const int64_t dst = static_cast<int64_t>(fn_b + i) + 5 + rel;
            if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 16)) continue;
            uint32_t cb = 0, ce = 0;
            if (pe.LookupFunction(static_cast<uint32_t>(dst), cb, ce) && cb == static_cast<uint32_t>(dst)) {
                if (std::find(out.begin(), out.end(), cb) == out.end()) out.push_back(cb);
            }
        }
    };

    auto fn_has_fnv_and_stride30 = [&](uint32_t fn_b, uint32_t& out_sz) -> bool {
        uint32_t b = 0, e = 0;
        if (!pe.LookupFunction(fn_b, b, e)) return false;
        out_sz = e - b;
        if (out_sz < 160u || out_sz > 512u) return false;
        const uint8_t* p = pe.RvaToPtr(b, out_sz);
        if (!p) return false;
        bool has_offset = false, has_prime = false, has_stride30 = false;
        for (uint32_t k = 0; k + 4 <= out_sz; ++k) {
            if (p[k] == 0xC5 && p[k + 1] == 0x9D && p[k + 2] == 0x1C && p[k + 3] == 0x81) has_offset = true;
            if (p[k] == 0x93 && p[k + 1] == 0x01 && p[k + 2] == 0x00 && p[k + 3] == 0x01) has_prime = true;
            if (p[k] == 0x48 && p[k + 1] == 0x83 && p[k + 2] == 0xC3 && p[k + 3] == 0x30) has_stride30 = true;
        }
        return has_offset && has_prime && has_stride30;
    };

    std::vector<uint32_t> hop1;
    collect_callees(sb, se, hop1);

    uint32_t matched = 0;
    for (uint32_t b1 : hop1) {
        uint32_t sz1 = 0;
        if (fn_has_fnv_and_stride30(b1, sz1)) {
            if (matched != 0 && matched != b1) return 0;
            matched = b1;
            continue;
        }
        uint32_t b1b = 0, b1e = 0;
        if (!pe.LookupFunction(b1, b1b, b1e)) continue;
        const uint32_t b1sz = b1e - b1b;
        if (b1sz < 60u || b1sz > 200u) continue;

        std::vector<uint32_t> hop2;
        collect_callees(b1b, b1e, hop2);
        for (uint32_t b2 : hop2) {
            uint32_t sz2 = 0;
            if (fn_has_fnv_and_stride30(b2, sz2)) {
                if (matched != 0 && matched != b2) return 0;
                matched = b2;
            }
        }
    }
    return matched;
}

// 2-pass scalar 32-bit std::rotate reversal loop (0x00F062E0). (0x00EA4670) (0x010D83C0)
uint32_t ResolveArrayInsert8Sites(const sig_engine::PeView& pe,
                                  uint32_t out_rvas[kMaxArrayInsertSites]) {
    std::memset(out_rvas, 0, sizeof(uint32_t) * kMaxArrayInsertSites);
    if (!pe.text.ptr) return 0;

    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t count = 0;
    for (uint32_t i = 0; i + 36 <= ts; ++i) {
        // `49 83 EA 08` = sub r10, 8 (3-reversal rotate loop on 8-byte elements)
        if (t[i] != 0x49 || t[i + 1] != 0x83 || t[i + 2] != 0xEA || t[i + 3] != 0x08) continue;

        bool has_hi_dword = false;
        for (uint32_t j = 4; j + 4 <= 32; ++j) {
            if (t[i + j] == 0x41 && t[i + j + 1] == 0x8B && t[i + j + 2] == 0x42 && t[i + j + 3] == 0x04) {
                has_hi_dword = true;
                break;
            }
        }
        if (!has_hi_dword) continue;

        const uint32_t hit_rva = tv + i;
        const uint32_t root = ResolveRootFunctionRva(pe, hit_rva);
        if (!root || hit_rva - root > 0x260u) continue;

        bool dup = false;
        for (uint32_t k = 0; k < count; ++k) {
            if (out_rvas[k] == root) { dup = true; break; }
        }
        if (dup) continue;

        const uint8_t* p = pe.RvaToPtr(root, 0x30u);
        if (!p) continue;

        // Verify exact CPdxArray layout check in prologue
        // `48 63 41 0C` (movsxd rax, [rcx+0xC] size) + `8B 49 08` (mov ecx, [rcx+0x8] cap) + `3B C1` (cmp eax, ecx)
        bool has_sz = false, has_cap = false, has_cmp = false;
        for (uint32_t k = 0; k + 4 <= 0x28u; ++k) {
            if (p[k] == 0x48 && p[k + 1] == 0x63 && p[k + 2] == 0x41 && p[k + 3] == 0x0C) has_sz = true;
            if (p[k] == 0x8B && p[k + 1] == 0x49 && p[k + 2] == 0x08) has_cap = true;
            if (p[k] == 0x3B && p[k + 1] == 0xC1) has_cmp = true;
        }
        if (!has_sz || !has_cap || !has_cmp) continue;

        if (count < kMaxArrayInsertSites) {
            out_rvas[count++] = root;
        }
    }
    return count;
}

// .1: Resolve CTaskManager::TryPopOrSleep (0x0255D2A0) via WorkerEntry -> WorkerLoop -> TryPopOrSleep
uint32_t ResolveWorkerTryPop(const sig_engine::PeView& pe, uint32_t rva_worker_entry) {
    if (!rva_worker_entry) return 0;
    uint32_t wb = 0, we = 0;
    if (!pe.LookupFunction(rva_worker_entry, wb, we)) return 0;
    const uint8_t* wp = pe.RvaToPtr(wb, std::min<uint32_t>(we - wb, 0x80u));
    if (!wp) return 0;

    // Inside WorkerEntry (0x255CEC0), find the direct callee WorkerLoop (0x255D050) that contains `lock cmpxchg byte ptr [rdi+0x60], r12b`
    uint32_t worker_loop = 0;
    const uint32_t scan_w = std::min<uint32_t>(we - wb, 0x80u);
    for (uint32_t i = 0; i + 5 <= scan_w; ++i) {
        if (wp[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, wp + i + 1, 4);
        const int64_t dst = static_cast<int64_t>(wb + i) + 5 + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 0x100u)) continue;
        uint32_t lb = 0, le = 0;
        if (!pe.LookupFunction(static_cast<uint32_t>(dst), lb, le) || lb != static_cast<uint32_t>(dst)) continue;
        const uint8_t* lp = pe.RvaToPtr(lb, le - lb);
        if (!lp) continue;
        // WorkerLoop calls TryPopOrSleep and checks `[rbx+0x40]` (`lock xadd [rbx+0x40], eax`: F0 0F C1 43 40)
        for (uint32_t k = 0; k + 5 <= (le - lb); ++k) {
            if (lp[k] == 0xF0 && lp[k + 1] == 0x0F && lp[k + 2] == 0xC1 && lp[k + 3] == 0x43 && lp[k + 4] == 0x40) {
                worker_loop = lb;
                break;
            }
        }
        if (worker_loop) break;
    }
    if (!worker_loop) return 0;

    uint32_t lb = 0, le = 0;
    if (!pe.LookupFunction(worker_loop, lb, le)) return 0;
    const uint8_t* lp = pe.RvaToPtr(lb, le - lb);
    if (!lp) return 0;
    const uint32_t lsz = le - lb;

    // Inside WorkerLoop, find the unique callee containing `lock inc dword ptr [rsi+0x80]` (F0 FF 86 80 00 00 00)
    // and `lock xadd dword ptr [rsi+0x80], eax` (F0 0F C1 86 80 00 00 00)
    uint32_t matched = 0;
    for (uint32_t i = 0; i + 5 <= lsz; ++i) {
        if (lp[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, lp + i + 1, 4);
        const int64_t dst = static_cast<int64_t>(lb + i) + 5 + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 0x100u)) continue;
        uint32_t tb = 0, te = 0;
        if (!pe.LookupFunction(static_cast<uint32_t>(dst), tb, te) || tb != static_cast<uint32_t>(dst)) continue;
        const uint8_t* tp = pe.RvaToPtr(tb, te - tb);
        if (!tp) continue;
        bool has_inc = false, has_xadd = false;
        for (uint32_t k = 0; k + 8 <= (te - tb); ++k) {
            if (tp[k] == 0xF0 && tp[k + 1] == 0xFF && tp[k + 2] == 0x86 && tp[k + 3] == 0x80 && tp[k + 4] == 0x00) {
                has_inc = true;
            }
            if (tp[k] == 0xF0 && tp[k + 1] == 0x0F && tp[k + 2] == 0xC1 && tp[k + 3] == 0x86 && tp[k + 4] == 0x80) {
                has_xadd = true;
            }
        }
        if (has_inc && has_xadd) {
            if (matched != 0 && matched != tb) return 0;
            matched = tb;
        }
    }
    return matched;
}

// .2: Resolve Supply BinaryHeap::SiftDown (0x012AE9F0) via unique HeapComparator (0x012AB640)
uint32_t ResolveSupplyHeapSiftDown(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    // 1. Locate unique HeapComparator (0x012AB640): `0F B6 4A 1E 80 E1 01` + `0F B6 42 1D` + `41 C0 EA 05`
    // Note: HeapComparator is an x64 leaf function (no .pdata entry), so fall back to alignment boundary / `mov r8, rcx`.
    uint32_t cmp_fn = 0;
    for (uint32_t i = 0; i + 0x60 <= ts; ++i) {
        if (t[i] != 0x0F || t[i + 1] != 0xB6 || t[i + 2] != 0x4A || t[i + 3] != 0x1E ||
            t[i + 4] != 0x80 || t[i + 5] != 0xE1 || t[i + 6] != 0x01) continue;
        bool has_1d = false, has_shr5 = false;
        for (uint32_t j = 7; j + 4 <= 0x60; ++j) {
            if (t[i + j] == 0x0F && t[i + j + 1] == 0xB6 && t[i + j + 2] == 0x42 && t[i + j + 3] == 0x1D) has_1d = true;
            if (t[i + j] == 0x41 && t[i + j + 1] == 0xC0 && t[i + j + 2] == 0xEA && t[i + j + 3] == 0x05) has_shr5 = true;
        }
        if (!has_1d || !has_shr5) continue;
        uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) {
            // Leaf function: walk back up to 16 bytes to 0xCC/0xC3 padding boundary
            for (uint32_t back = 1; back <= 16 && back <= i; ++back) {
                if (t[i - back] == 0xCC || t[i - back] == 0xC3) {
                    root = tv + i - back + 1;
                    break;
                }
            }
        }
        if (!root) continue;
        if (cmp_fn != 0 && cmp_fn != root) return 0;
        cmp_fn = root;
    }
    if (!cmp_fn) return 0;

    // 2. Locate unique caller of cmp_fn whose prologue contains `8D 34 55 01 00 00 00` (lea esi, [rdx*2 + 1])
    uint32_t sift_fn = 0;
    for (uint32_t i = 0; i + 5 <= ts; ++i) {
        if (t[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 1, 4);
        if (static_cast<int64_t>(tv + i) + 5 + rel != static_cast<int64_t>(cmp_fn)) continue;

        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root || root == sift_fn) continue;
        const uint8_t* p = pe.RvaToPtr(root, 0x20u);
        if (!p) continue;
        bool has_2x_plus1 = false;
        for (uint32_t k = 0; k + 7 <= 0x20u; ++k) {
            if (p[k] == 0x8D && p[k + 1] == 0x34 && p[k + 2] == 0x55 &&
                p[k + 3] == 0x01 && p[k + 4] == 0x00 && p[k + 5] == 0x00 && p[k + 6] == 0x00) {
                has_2x_plus1 = true;
                break;
            }
        }
        if (!has_2x_plus1) continue;
        if (sift_fn != 0 && sift_fn != root) return 0;
        sift_fn = root;
    }
    return sift_fn;
}

// .3: Resolve CStrategicAirManager::HourlyUpdateThreadedInternal parallel-for lambda (0x00CC6090)
// 0-RVA anchor: unique `42 80 BC 20 9A 00 00 00 00` (`cmp byte ptr [rax + r12 + 0x9a], 0`) inside
// parallel-for worker with `lock xadd [rcx], ebx` (F0 0F C1 19) & stride 0xA0 (`lea r12, [rax+rax*4]; shl r12, 5`).
uint32_t ResolveStrategicAirHourlyUpdate(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    for (uint32_t i = 0; i + 9 <= ts; ++i) {
        if (t[i] != 0x42 || t[i + 1] != 0x80 || t[i + 2] != 0xBC || t[i + 3] != 0x20 ||
            t[i + 4] != 0x9A || t[i + 5] != 0x00 || t[i + 6] != 0x00 || t[i + 7] != 0x00 || t[i + 8] != 0x00) {
            continue;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root || (tv + i - root) > 0x100u) continue;
        const uint8_t* p = pe.RvaToPtr(root, 0x100u);
        if (!p) continue;
        // Verify parallel-for atomic chunk claim `F0 0F C1 19` (lock xadd [rcx], ebx) in prologue
        bool has_xadd = false;
        for (uint32_t k = 0; k + 4 <= 0x40u; ++k) {
            if (p[k] == 0xF0 && p[k + 1] == 0x0F && p[k + 2] == 0xC1 && p[k + 3] == 0x19) {
                has_xadd = true;
                break;
            }
        }
        if (!has_xadd) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
    }
    return matched;
}

// .2: Resolve Twin Supply BinaryHeap::SiftDown #2 (0x012AE830) via unique TwinSupplyCmp (0x012AB5B0)
uint32_t ResolveSupplyHeapSiftDown2(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    // 1. Locate unique TwinSupplyCmp (0x012AB5B0): `0F B6 4A 1E 80 E1 01` with `0F B6 42 1D` BEFORE `49 8B 08 48 3B 0A`
    uint32_t cmp_fn = 0;
    for (uint32_t i = 0; i + 0x60 <= ts; ++i) {
        if (t[i] != 0x0F || t[i + 1] != 0xB6 || t[i + 2] != 0x4A || t[i + 3] != 0x1E ||
            t[i + 4] != 0x80 || t[i + 5] != 0xE1 || t[i + 6] != 0x01) continue;
        int32_t pos_1d = -1, pos_cmp0 = -1;
        for (uint32_t j = 7; j + 6 <= 0x60; ++j) {
            if (pos_1d < 0 && t[i + j] == 0x0F && t[i + j + 1] == 0xB6 &&
                t[i + j + 2] == 0x42 && t[i + j + 3] == 0x1D) {
                pos_1d = static_cast<int32_t>(j);
            }
            if (pos_cmp0 < 0 && t[i + j] == 0x49 && t[i + j + 1] == 0x8B && t[i + j + 2] == 0x08 &&
                t[i + j + 3] == 0x48 && t[i + j + 4] == 0x3B && t[i + j + 5] == 0x0A) {
                pos_cmp0 = static_cast<int32_t>(j);
            }
        }
        if (pos_1d < 0 || pos_cmp0 < 0 || pos_1d >= pos_cmp0) continue;
        uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) {
            for (uint32_t back = 1; back <= 16 && back <= i; ++back) {
                if (t[i - back] == 0xCC || t[i - back] == 0xC3) {
                    root = tv + i - back + 1;
                    break;
                }
            }
        }
        if (!root) continue;
        if (cmp_fn != 0 && cmp_fn != root) return 0;
        cmp_fn = root;
    }
    if (!cmp_fn) return 0;

    // 2. Locate unique caller of cmp_fn whose prologue contains `8D 34 55 01 00 00 00` (lea esi, [rdx*2 + 1])
    uint32_t sift_fn = 0;
    for (uint32_t i = 0; i + 5 <= ts; ++i) {
        if (t[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 1, 4);
        if (static_cast<int64_t>(tv + i) + 5 + rel != static_cast<int64_t>(cmp_fn)) continue;

        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root || root == sift_fn) continue;
        const uint8_t* p = pe.RvaToPtr(root, 0x20u);
        if (!p) continue;
        bool has_2x_plus1 = false;
        for (uint32_t k = 0; k + 7 <= 0x20u; ++k) {
            if (p[k] == 0x8D && p[k + 1] == 0x34 && p[k + 2] == 0x55 &&
                p[k + 3] == 0x01 && p[k + 4] == 0x00 && p[k + 5] == 0x00 && p[k + 6] == 0x00) {
                has_2x_plus1 = true;
                break;
            }
        }
        if (!has_2x_plus1) continue;
        if (sift_fn != 0 && sift_fn != root) return 0;
        sift_fn = root;
    }
    return sift_fn;
}

// .1 + 3.4a: Resolve SparseSet::RemoveAll (0x00D584A0) and extract CCountryTag::GetIndex (0x00C0A4E0),
// g_GameState* (0x033E3B30), and off_gs_tag_to_idx (0x340).
uint32_t ResolveSparseRemoveAndTagGetIndex(const sig_engine::PeView& pe,
                                           uint32_t& out_tag_get_index,
                                           uint32_t& out_gamestate_ptr,
                                           uint32_t& out_gs_tag_to_idx) {
    out_tag_get_index = 0;
    out_gamestate_ptr = 0;
    out_gs_tag_to_idx = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t sparse_fn = 0;
    for (uint32_t i = 0; i + 0x20 <= ts; ++i) {
        // Unique anchor: `C7 04 88 FF FF FF FF` + `48 8B 87 C8 00 00 00` within +0x20
        if (t[i] != 0xC7 || t[i + 1] != 0x04 || t[i + 2] != 0x88 ||
            t[i + 3] != 0xFF || t[i + 4] != 0xFF || t[i + 5] != 0xFF || t[i + 6] != 0xFF) {
            continue;
        }
        bool has_c8 = false;
        for (uint32_t j = 7; j + 7 <= 0x20; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x8B && t[i + j + 2] == 0x87 &&
                t[i + j + 3] == 0xC8 && t[i + j + 4] == 0x00 && t[i + j + 5] == 0x00 && t[i + j + 6] == 0x00) {
                has_c8 = true;
                break;
            }
        }
        if (!has_c8) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (sparse_fn != 0 && sparse_fn != root) return 0;
        sparse_fn = root;
    }
    if (!sparse_fn) return 0;

    // Extract CCountryTag::GetIndex from the direct `call` inside SparseSet::RemoveAll
    const uint8_t* sp = pe.RvaToPtr(sparse_fn, 0x100u);
    if (!sp) return sparse_fn;
    uint32_t tag_fn = 0;
    for (uint32_t k = 0x30; k + 5 <= 0x60; ++k) {
        if (sp[k] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, sp + k + 1, 4);
        const int64_t dst = static_cast<int64_t>(sparse_fn + k) + 5 + rel;
        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x80u)) {
            tag_fn = static_cast<uint32_t>(dst);
            break;
        }
    }
    if (!tag_fn) return sparse_fn;

    // Verify tag_fn structure and extract g_GameState* (`48 83 3D disp32 00`) and off_gs_tag_to_idx (`48 8B 81 disp32`)
    const uint8_t* tp = pe.RvaToPtr(tag_fn, 0xE0u);
    if (!tp) return sparse_fn;
    uint32_t gs_ptr = 0;
    uint32_t off_t2i = 0;
    for (uint32_t k = 0; k + 8 <= 0x20u; ++k) {
        if (tp[k] == 0x48 && tp[k + 1] == 0x83 && tp[k + 2] == 0x3D && tp[k + 7] == 0x00) {
            int32_t disp = 0;
            std::memcpy(&disp, tp + k + 3, 4);
            const int64_t dst = static_cast<int64_t>(tag_fn + k) + 8 + disp;
            if (dst > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(dst), 8)) {
                gs_ptr = static_cast<uint32_t>(dst);
                break;
            }
        }
    }
    for (uint32_t k = 0x80; k + 11 <= 0xD0u; ++k) {
        // `48 8B 81 <disp32>` (`mov rax, [rcx + off]`) followed by `8B 04 90` (`mov eax, [rax + rdx*4]`)
        if (tp[k] == 0x48 && tp[k + 1] == 0x8B && tp[k + 2] == 0x81 &&
            tp[k + 7] == 0x8B && tp[k + 8] == 0x04 && tp[k + 9] == 0x90) {
            uint32_t off = 0;
            std::memcpy(&off, tp + k + 3, 4);
            if (off >= 0x100u && off <= 0x2000u) {
                off_t2i = off;
                break;
            }
        }
    }
    if (gs_ptr && off_t2i) {
        out_tag_get_index = tag_fn;
        out_gamestate_ptr = gs_ptr;
        out_gs_tag_to_idx = off_t2i;
    }
    return sparse_fn;
}

// .4b + 4.5: Resolve both CCountryTag::GetCountry (0x00C09940) and its const twin (0x00C093E0)
uint32_t ResolveTagGetCountry(const sig_engine::PeView& pe,
                              uint32_t rva_tag_get_index,
                              uint32_t& out_gs_countries,
                              uint32_t& out_country_twin) {
    out_gs_countries = 0;
    out_country_twin = 0;
    if (!pe.text.ptr || !rva_tag_get_index) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    struct Cand { uint32_t fn; uint32_t off; uint32_t callers; };
    std::vector<Cand> cands;
    for (uint32_t i = 0; i + 0x24 <= ts; ++i) {
        if (t[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 1, 4);
        if (static_cast<int64_t>(tv + i) + 5 + rel != static_cast<int64_t>(rva_tag_get_index)) continue;

        uint32_t off = 0;
        for (uint32_t j = 5; j + 17 <= 0x24; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x8B && t[i + j + 2] == 0x87 &&
                t[i + j + 7] == 0x48 && t[i + j + 8] == 0x8B && t[i + j + 9] == 0x04 && t[i + j + 10] == 0xC8 &&
                t[i + j + 11] == 0x48 && t[i + j + 12] == 0x83 && t[i + j + 13] == 0xC4 && t[i + j + 14] == 0x30 &&
                t[i + j + 15] == 0x5F && t[i + j + 16] == 0xC3) {
                std::memcpy(&off, t + i + j + 3, 4);
                break;
            }
        }
        if (off < 0x100u || off > 0x2000u) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        uint32_t fb = 0, fe = 0;
        if (!pe.LookupFunction(root, fb, fe) || (fe - fb) > 0x180u) continue;
        bool dup = false;
        for (const auto& c : cands) if (c.fn == root) { dup = true; break; }
        if (!dup) cands.push_back({root, off, 0});
    }
    if (cands.empty()) return 0;
    if (cands.size() > 1) {
        for (uint32_t i = 0; i + 5 <= ts; ++i) {
            if (t[i] != 0xE8) continue;
            int32_t rel = 0;
            std::memcpy(&rel, t + i + 1, 4);
            const int64_t dst = static_cast<int64_t>(tv + i) + 5 + rel;
            for (auto& c : cands) {
                if (dst == static_cast<int64_t>(c.fn)) ++c.callers;
            }
        }
        std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) {
            return a.callers > b.callers;
        });
        if (cands[1].off == cands[0].off) {
            out_country_twin = cands[1].fn;
        }
    }
    out_gs_countries = cands[0].off;
    return cands[0].fn;
}

// .3: Resolve CVariableMap::InsertOrGetValue (0x00C1D310) & CVariableMap::TryEmplace (0x00C1B610)
uint32_t ResolveVarMapWritePair(const sig_engine::PeView& pe, uint32_t& out_try_emplace) {
    out_try_emplace = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t get_or_ins = 0;
    for (uint32_t i = 0x18; i + 0x50 <= ts; ++i) {
        // Unique anchor: `41 B8 C5 9D 1C 81` (`mov r8d, 0x811c9dc5`) with `48 83 C1 10` before & `48 83 C0 28` after
        if (t[i] != 0x41 || t[i + 1] != 0xB8 || t[i + 2] != 0xC5 ||
            t[i + 3] != 0x9D || t[i + 4] != 0x1C || t[i + 5] != 0x81) continue;
        bool has_c1_10 = false, has_c0_28 = false;
        for (uint32_t b = 4; b <= 0x18; ++b) {
            if (t[i - b] == 0x48 && t[i - b + 1] == 0x83 && t[i - b + 2] == 0xC1 && t[i - b + 3] == 0x10) {
                has_c1_10 = true;
                break;
            }
        }
        for (uint32_t f = 6; f + 4 <= 0x50; ++f) {
            if (t[i + f] == 0x48 && t[i + f + 1] == 0x83 && t[i + f + 2] == 0xC0 && t[i + f + 3] == 0x28) {
                has_c0_28 = true;
                break;
            }
        }
        if (!has_c1_10 || !has_c0_28) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (get_or_ins != 0 && get_or_ins != root) return 0;
        get_or_ins = root;
    }
    if (!get_or_ins) return 0;

    // Extract CVariableMap::TryEmplace from the direct `call` inside InsertOrGetValue
    const uint8_t* p = pe.RvaToPtr(get_or_ins, 0x60u);
    if (!p) return get_or_ins;
    for (uint32_t k = 0x30; k + 5 <= 0x58u; ++k) {
        if (p[k] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, p + k + 1, 4);
        const int64_t dst = static_cast<int64_t>(get_or_ins + k) + 5 + rel;
        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x200u)) {
            out_try_emplace = static_cast<uint32_t>(dst);
            break;
        }
    }
    return get_or_ins;
}

// .1: Resolve MapGraph::FrustumCullRange (0x00BA6870)
uint32_t ResolveFrustumCull(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    for (uint32_t i = 0x200; i + 7 <= ts; ++i) {
        // Unique anchor: `0F B6 89 61 17 00 00` (`movzx ecx, byte ptr [rcx + 0x1761]`)
        if (t[i] != 0x0F || t[i + 1] != 0xB6 || t[i + 2] != 0x89 ||
            t[i + 3] != 0x61 || t[i + 4] != 0x17 || t[i + 5] != 0x00 || t[i + 6] != 0x00) {
            continue;
        }
        // Verify camera wrap flag `80 BB F8 06 00 00 00` (`cmp byte ptr [rbx + 0x6f8], 0`) within -0x200
        bool has_cam_flag = false;
        for (uint32_t b = 7; b <= 0x200; ++b) {
            if (t[i - b] == 0x80 && t[i - b + 1] == 0xBB && t[i - b + 2] == 0xF8 &&
                t[i - b + 3] == 0x06 && t[i - b + 4] == 0x00 && t[i - b + 5] == 0x00 && t[i - b + 6] == 0x00) {
                has_cam_flag = true;
                break;
            }
        }
        if (!has_cam_flag) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
    }
    return matched;
}

// .3: Resolve SparseIndexedLookup (0x0157E400)
uint32_t ResolveSparseIndexedLookup(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    for (uint32_t i = 0; i + 11 <= ts; ++i) {
        // Unique anchor: `48 69 C0 D8 00 00 00 48 03 41 18` (`imul rax, rax, 0xd8; add rax, [rcx+0x18]`)
        if (t[i] == 0x48 && t[i + 1] == 0x69 && t[i + 2] == 0xC0 &&
            t[i + 3] == 0xD8 && t[i + 4] == 0x00 && t[i + 5] == 0x00 && t[i + 6] == 0x00 &&
            t[i + 7] == 0x48 && t[i + 8] == 0x03 && t[i + 9] == 0x41 && t[i + 10] == 0x18) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (!root) continue;
            if (matched != 0 && matched != root) return 0;
            matched = root;
        }
    }
    return matched;
}

// .4: Resolve CCountry::IsAtWarWith (0x00749580)
uint32_t ResolveIsAtWarWith(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    for (uint32_t i = 0; i + 0x40 <= ts; ++i) {
        // Unique anchor: `48 8B 86 88 0F 00 00` + `48 8B 80 E8 02 00 00` + `80 78 49 00`
        if (t[i] != 0x48 || t[i + 1] != 0x8B || t[i + 2] != 0x86 ||
            t[i + 3] != 0x88 || t[i + 4] != 0x0F || t[i + 5] != 0x00 || t[i + 6] != 0x00) {
            continue;
        }
        bool has_2e8 = false, has_49 = false;
        for (uint32_t j = 7; j + 7 <= 0x40; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x8B && t[i + j + 2] == 0x80 &&
                t[i + j + 3] == 0xE8 && t[i + j + 4] == 0x02 && t[i + j + 5] == 0x00 && t[i + j + 6] == 0x00) {
                has_2e8 = true;
            }
            if (t[i + j] == 0x80 && t[i + j + 1] == 0x78 && t[i + j + 2] == 0x49 && t[i + j + 3] == 0x00) {
                has_49 = true;
            }
        }
        if (!has_2e8 || !has_49) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
    }
    return matched;
}

// .1: Resolve CRelation::CanTrade (0x00D81720)
uint32_t ResolveRelCanTrade(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    for (uint32_t i = 0; i + 0xA0 <= ts; ++i) {
        if (t[i] != 0x48 || t[i + 1] != 0x83 || t[i + 2] != 0xB9 ||
            t[i + 3] != 0xF8 || t[i + 4] != 0x02 || t[i + 5] != 0x00 || t[i + 6] != 0x00 || t[i + 7] != 0x00) {
            continue;
        }
        bool has_260 = false, has_268 = false;
        for (uint32_t j = 8; j + 8 <= 0xA0; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x83 && t[i + j + 2] == 0xBB &&
                t[i + j + 4] == 0x02 && t[i + j + 5] == 0x00 && t[i + j + 6] == 0x00 && t[i + j + 7] == 0x00) {
                if (t[i + j + 3] == 0x60) has_260 = true;
                if (t[i + j + 3] == 0x68) has_268 = true;
            }
        }
        if (!has_260 || !has_268) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
    }
    return matched;
}

// .2a: Resolve GaussSeries (0x0157ED20) & extract its 3 globals (g_a, g_b, g_c)
uint32_t ResolveGaussSeries(const sig_engine::PeView& pe,
                            uint32_t& out_ga, uint32_t& out_gb, uint32_t& out_gc) {
    out_ga = out_gb = out_gc = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t fn = 0;
    for (uint32_t i = 0; i + 0x40 <= ts; ++i) {
        // Unique anchor: `48 BB 09 E1 D1 C6 11 6B F1 29` + `48 81 E9 A0 86 01 00`
        if (t[i] != 0x48 || t[i + 1] != 0xBB || t[i + 2] != 0x09 || t[i + 3] != 0xE1 ||
            t[i + 4] != 0xD1 || t[i + 5] != 0xC6 || t[i + 6] != 0x11 || t[i + 7] != 0x6B ||
            t[i + 8] != 0xF1 || t[i + 9] != 0x29) continue;
        bool has_sub = false;
        for (uint32_t j = 10; j + 7 <= 0x40; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x81 && t[i + j + 2] == 0xE9 &&
                t[i + j + 3] == 0xA0 && t[i + j + 4] == 0x86 && t[i + j + 5] == 0x01 && t[i + j + 6] == 0x00) {
                has_sub = true;
                break;
            }
        }
        if (!has_sub) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (fn != 0 && fn != root) return 0;
        fn = root;
    }
    if (!fn) return 0;

    // Extract 3 RIP-relative globals in prologue
    // `48 8B 05 <disp>` (g_a), `4C 8B 15 <disp>` (g_b), `4C 8B 05 <disp>` (g_c)
    const uint8_t* p = pe.RvaToPtr(fn, 0x50u);
    if (!p) return 0;
    for (uint32_t k = 0; k + 7 <= 0x48u; ++k) {
        if ((p[k] == 0x48 || p[k] == 0x4C) && p[k + 1] == 0x8B && (p[k + 2] & 0xC7) == 0x05) {
            int32_t disp = 0;
            std::memcpy(&disp, p + k + 3, 4);
            const int64_t dst = static_cast<int64_t>(fn + k) + 7 + disp;
            if (dst > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(dst), 8)) {
                if (p[k] == 0x48 && p[k + 2] == 0x05 && !out_ga)      out_ga = static_cast<uint32_t>(dst);
                else if (p[k] == 0x4C && p[k + 2] == 0x15 && !out_gb) out_gb = static_cast<uint32_t>(dst);
                else if (p[k] == 0x4C && p[k + 2] == 0x05 && !out_gc) out_gc = static_cast<uint32_t>(dst);
            }
        }
    }
    return (out_ga && out_gb && out_gc) ? fn : 0;
}

// .2b: Resolve ScoreEval (0x019DC560) & extract its 2 globals (day_i32, mul_i64)
uint32_t ResolveScoreEval(const sig_engine::PeView& pe, uint32_t& out_day, uint32_t& out_mul) {
    out_day = out_mul = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t fn = 0;
    for (uint32_t i = 0x90; i + 10 <= ts; ++i) {
        // Unique anchor: `48 C7 C2 60 79 FE FF` (mov rdx, -100000) with `48 BD 09 E1 D1 C6 11 6B F1 29` before
        if (t[i] != 0x48 || t[i + 1] != 0xC7 || t[i + 2] != 0xC2 ||
            t[i + 3] != 0x60 || t[i + 4] != 0x79 || t[i + 5] != 0xFE || t[i + 6] != 0xFF) continue;
        bool has_magic = false;
        for (uint32_t b = 10; b <= 0x90; ++b) {
            if (t[i - b] == 0x48 && t[i - b + 1] == 0xBD && t[i - b + 2] == 0x09 && t[i - b + 3] == 0xE1 &&
                t[i - b + 4] == 0xD1 && t[i - b + 5] == 0xC6 && t[i - b + 6] == 0x11 && t[i - b + 7] == 0x6B &&
                t[i - b + 8] == 0xF1 && t[i - b + 9] == 0x29) {
                has_magic = true;
                break;
            }
        }
        if (!has_magic) continue;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (fn != 0 && fn != root) return 0;
        fn = root;
    }
    if (!fn) return 0;

    // Extract `8B 05 <disp>` (mov eax, [rip+disp] -> day_i32) & `48 0F AF 0D <disp>` (imul rcx, [rip+disp] -> mul_i64)
    const uint8_t* p = pe.RvaToPtr(fn, 0xF0u);
    if (!p) return 0;
    for (uint32_t k = 0xA0; k + 8 <= 0xE8u; ++k) {
        if (!out_day && p[k] == 0x8B && p[k + 1] == 0x05) {
            int32_t disp = 0;
            std::memcpy(&disp, p + k + 2, 4);
            const int64_t dst = static_cast<int64_t>(fn + k) + 6 + disp;
            if (dst > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(dst), 4)) {
                out_day = static_cast<uint32_t>(dst);
            }
        }
        if (!out_mul && p[k] == 0x48 && p[k + 1] == 0x0F && p[k + 2] == 0xAF && p[k + 3] == 0x0D) {
            int32_t disp = 0;
            std::memcpy(&disp, p + k + 4, 4);
            const int64_t dst = static_cast<int64_t>(fn + k) + 8 + disp;
            if (dst > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(dst), 8)) {
                out_mul = static_cast<uint32_t>(dst);
            }
        }
    }
    return (out_day && out_mul) ? fn : 0;
}

// .3 + 5.4 + 7.7: Resolve SupplyDijkstra #1/#2 (0x012A11E0), (0x0129FE60)
// RH24TryEmplace, Arr4PushBack, RH12TryEmplace, CalcHubCost, and all 6 global data RVAs!
// SupplyDijkstra #1 is the unique caller of rva_supply_heap_sift; #2 is the unique caller of sift2.
void ResolveSupplyDijkstraHelpers(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr || !out.rva_supply_heap_sift) return;
    const uint32_t dijkstra = ResolveUniqueDirectCaller(pe, out.rva_supply_heap_sift);
    if (!dijkstra) return;
    out.rva_supply_dijkstra1 = dijkstra;

    if (out.rva_supply_heap_sift2) {
        const uint32_t dijkstra2 = ResolveUniqueDirectCaller(pe, out.rva_supply_heap_sift2);
        if (dijkstra2 && dijkstra2 != dijkstra) {
            out.rva_supply_dijkstra2 = dijkstra2;
        }
    }

    uint32_t fb = 0, fe = 0;
    if (!pe.LookupFunction(dijkstra, fb, fe) || fe <= fb) return;
    const uint32_t fsz = fe - fb;
    const uint8_t* fp = pe.RvaToPtr(fb, fsz);
    if (!fp) return;

    for (uint32_t i = 0; i + 5 <= fsz; ++i) {
        // 1. sea_dist_ptr: `41 C7 86 44 01 00 00 00 00 00 00 48 8B 05 <disp32>`
        if (!out.rva_dijk_sea_dist_ptr && i + 18 <= fsz &&
            fp[i] == 0x41 && fp[i + 1] == 0xC7 && fp[i + 2] == 0x86 &&
            fp[i + 3] == 0x44 && fp[i + 4] == 0x01 && fp[i + 5] == 0x00 && fp[i + 6] == 0x00 &&
            fp[i + 7] == 0x00 && fp[i + 8] == 0x00 && fp[i + 9] == 0x00 && fp[i + 10] == 0x00 &&
            fp[i + 11] == 0x48 && fp[i + 12] == 0x8B && fp[i + 13] == 0x05) {
            int32_t disp = 0;
            std::memcpy(&disp, fp + i + 14, 4);
            const int64_t g = static_cast<int64_t>(fb + i + 11) + 7 + disp;
            if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                out.rva_dijk_sea_dist_ptr = static_cast<uint32_t>(g);
            }
        }
        // 2. calc_hub_cost: `48 8D 95 B0 00 00 00 49 8B CC E8 <rel32>`
        if (!out.rva_dijk_calc_hub_cost && i + 15 <= fsz &&
            fp[i] == 0x48 && fp[i + 1] == 0x8D && fp[i + 2] == 0x95 &&
            fp[i + 3] == 0xB0 && fp[i + 4] == 0x00 && fp[i + 5] == 0x00 && fp[i + 6] == 0x00 &&
            fp[i + 7] == 0x49 && fp[i + 8] == 0x8B && fp[i + 9] == 0xCC && fp[i + 10] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, fp + i + 11, 4);
            const int64_t dst = static_cast<int64_t>(fb + i + 10) + 5 + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                out.rva_dijk_calc_hub_cost = static_cast<uint32_t>(dst);
            }
        }
        // 3. hub_cost_a: `48 69 C9 A0 86 01 00 48 0F AF 0D <disp32>`
        if (!out.rva_dijk_hub_cost_a && i + 15 <= fsz &&
            fp[i] == 0x48 && fp[i + 1] == 0x69 && fp[i + 2] == 0xC9 &&
            fp[i + 3] == 0xA0 && fp[i + 4] == 0x86 && fp[i + 5] == 0x01 && fp[i + 6] == 0x00 &&
            fp[i + 7] == 0x48 && fp[i + 8] == 0x0F && fp[i + 9] == 0xAF && fp[i + 10] == 0x0D) {
            int32_t disp = 0;
            std::memcpy(&disp, fp + i + 11, 4);
            const int64_t g = static_cast<int64_t>(fb + i + 7) + 8 + disp;
            if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                out.rva_dijk_hub_cost_a = static_cast<uint32_t>(g);
            }
        }
        // 4. hub_cost_b: `48 0F AF 15 <disp32> 48 8B C7`
        if (!out.rva_dijk_hub_cost_b && i + 11 <= fsz &&
            fp[i] == 0x48 && fp[i + 1] == 0x0F && fp[i + 2] == 0xAF && fp[i + 3] == 0x15 &&
            fp[i + 8] == 0x48 && fp[i + 9] == 0x8B && fp[i + 10] == 0xC7) {
            int32_t disp = 0;
            std::memcpy(&disp, fp + i + 4, 4);
            const int64_t g = static_cast<int64_t>(fb + i) + 8 + disp;
            if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                out.rva_dijk_hub_cost_b = static_cast<uint32_t>(g);
            }
        }
        // 5. rh12_try_emplace: `49 8D 4E 20 E8 <rel32>`
        if (!out.rva_rh12_try_emplace && i + 9 <= fsz &&
            fp[i] == 0x49 && fp[i + 1] == 0x8D && fp[i + 2] == 0x4E && fp[i + 3] == 0x20 && fp[i + 4] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, fp + i + 5, 4);
            const int64_t dst = static_cast<int64_t>(fb + i + 4) + 5 + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x80u)) {
                out.rva_rh12_try_emplace = static_cast<uint32_t>(dst);
            }
        }
        // 6. naval_mul: `48 8B 49 50 48 8B 1D <disp32> 48 0F AF CB`
        if (!out.rva_dijk_naval_mul && i + 14 <= fsz &&
            fp[i] == 0x48 && fp[i + 1] == 0x8B && fp[i + 2] == 0x49 && fp[i + 3] == 0x50 &&
            fp[i + 4] == 0x48 && fp[i + 5] == 0x8B && fp[i + 6] == 0x1D &&
            fp[i + 11] == 0x48 && fp[i + 12] == 0x0F && fp[i + 13] == 0xAF) {
            int32_t disp = 0;
            std::memcpy(&disp, fp + i + 7, 4);
            const int64_t g = static_cast<int64_t>(fb + i + 4) + 7 + disp;
            if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                out.rva_dijk_naval_mul = static_cast<uint32_t>(g);
            }
        }
        // 7. naval_add: `48 03 F2 48 8B 3D <disp32> 48 03 F7`
        if (!out.rva_dijk_naval_add && i + 13 <= fsz &&
            fp[i] == 0x48 && fp[i + 1] == 0x03 && fp[i + 2] == 0xF2 &&
            fp[i + 3] == 0x48 && fp[i + 4] == 0x8B && fp[i + 5] == 0x3D &&
            fp[i + 10] == 0x48 && fp[i + 11] == 0x03 && fp[i + 12] == 0xF7) {
            int32_t disp = 0;
            std::memcpy(&disp, fp + i + 6, 4);
            const int64_t g = static_cast<int64_t>(fb + i + 3) + 7 + disp;
            if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                out.rva_dijk_naval_add = static_cast<uint32_t>(g);
            }
        }
        // 8. naval_min: `48 0F 4C C6 48 8B 0D <disp32> 48 3B C1 48 0F 4F C8`
        if (!out.rva_dijk_naval_min && i + 18 <= fsz &&
            fp[i] == 0x48 && fp[i + 1] == 0x0F && fp[i + 2] == 0x4C && fp[i + 3] == 0xC6 &&
            fp[i + 4] == 0x48 && fp[i + 5] == 0x8B && fp[i + 6] == 0x0D &&
            fp[i + 11] == 0x48 && fp[i + 12] == 0x3B && fp[i + 13] == 0xC1 &&
            fp[i + 14] == 0x48 && fp[i + 15] == 0x0F && fp[i + 16] == 0x4F && fp[i + 17] == 0xC8) {
            int32_t disp = 0;
            std::memcpy(&disp, fp + i + 7, 4);
            const int64_t g = static_cast<int64_t>(fb + i + 4) + 7 + disp;
            if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                out.rva_dijk_naval_min = static_cast<uint32_t>(g);
            }
        }

        if (fp[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, fp + i + 1, 4);
        const int64_t dst = static_cast<int64_t>(fb + i) + 5 + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 0x80u)) continue;
        const uint32_t callee = static_cast<uint32_t>(dst);
        const uint8_t* cp = pe.RvaToPtr(callee, 0x80u);
        if (!cp) continue;

        // RH24TryEmplace (0x0033E850): stride 0x18 (`49 83 C3 18`) + float divide (`F3 0F 5E C8`)
        if (!out.rva_rh24_try_emplace && cp[0] == 0x48 && cp[1] == 0x89 && cp[2] == 0x5C && cp[3] == 0x24 && cp[4] == 0x10) {
            bool has_18 = false, has_divss = false;
            for (uint32_t k = 0; k + 4 <= 0x80u; ++k) {
                if (cp[k] == 0x49 && cp[k + 1] == 0x83 && cp[k + 2] == 0xC3 && cp[k + 3] == 0x18) has_18 = true;
                if (cp[k] == 0xF3 && cp[k + 1] == 0x0F && cp[k + 2] == 0x5E && cp[k + 3] == 0xC8) has_divss = true;
            }
            if (has_18 && has_divss) out.rva_rh24_try_emplace = callee;
        }
        // Arr4PushBack (0x0012E0D0): `48 63 41 0C` (size) + `8B 49 08` (cap) + `41 B8 04 00 00 00` (align 4)
        if (!out.rva_arr4_push_back && cp[0] == 0x48 && cp[1] == 0x89 && cp[2] == 0x6C && cp[3] == 0x24 && cp[4] == 0x18) {
            bool has_sz = false, has_cap = false, has_shl2 = false;
            for (uint32_t k = 0; k + 4 <= 0x60u; ++k) {
                if (cp[k] == 0x48 && cp[k + 1] == 0x63 && cp[k + 2] == 0x41 && cp[k + 3] == 0x0C) has_sz = true;
                if (cp[k] == 0x8B && cp[k + 1] == 0x49 && cp[k + 2] == 0x08) has_cap = true;
                if (cp[k] == 0x48 && cp[k + 1] == 0xC1 && cp[k + 2] == 0xE2 && cp[k + 3] == 0x02) has_shl2 = true;
            }
            if (has_sz && has_cap && has_shl2) out.rva_arr4_push_back = callee;
        }
    }
}

// .1: Resolve std::_Tree<Node48>::clear (0x001B5BD0) & extract hoi4 operator delete (0x025A39E8)
uint32_t ResolveTree48Clear(const sig_engine::PeView& pe, uint32_t& out_op_delete) {
    out_op_delete = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    uint32_t op_del = 0;
    for (uint32_t i = 0; i + 48 <= ts; ++i) {
        // 48 8B 39 48 8B F1 48 8B 5F 08 80 7B 19 00 75 ?? ??
        // 4C 8B 43 10 48 8B D6 48 8B CE E8 ?? ?? ?? ?? 48 8B CB BA 30 00 00 00 48 8B 1B E8
        if (t[i] != 0x48 || t[i + 1] != 0x8B || t[i + 2] != 0x39 ||
            t[i + 3] != 0x48 || t[i + 4] != 0x8B || t[i + 5] != 0xF1 ||
            t[i + 6] != 0x48 || t[i + 7] != 0x8B || t[i + 8] != 0x5F || t[i + 9] != 0x08 ||
            t[i + 10] != 0x80 || t[i + 11] != 0x7B || t[i + 12] != 0x19 || t[i + 13] != 0x00 ||
            t[i + 14] != 0x75) {
            continue;
        }
        if (t[i + 17] != 0x4C || t[i + 18] != 0x8B || t[i + 19] != 0x43 || t[i + 20] != 0x10 ||
            t[i + 21] != 0x48 || t[i + 22] != 0x8B || t[i + 23] != 0xD6 ||
            t[i + 24] != 0x48 || t[i + 25] != 0x8B || t[i + 26] != 0xCE || t[i + 27] != 0xE8 ||
            t[i + 32] != 0x48 || t[i + 33] != 0x8B || t[i + 34] != 0xCB ||
            t[i + 35] != 0xBA || t[i + 36] != 0x30 || t[i + 37] != 0x00 || t[i + 38] != 0x00 || t[i + 39] != 0x00 ||
            t[i + 40] != 0x48 || t[i + 41] != 0x8B || t[i + 42] != 0x1B || t[i + 43] != 0xE8) {
            continue;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 44, 4);
        const int64_t dst = static_cast<int64_t>(tv + i + 43) + 5 + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 5)) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
        op_del = static_cast<uint32_t>(dst);
    }
    if (matched) out_op_delete = op_del;
    return matched;
}

// .2: Resolve GetSupplyMotorizationFactor (0x019DCD60) & global scale ptr (0x033E9208)
uint32_t ResolveSupplyMotorFactor(const sig_engine::PeView& pe, uint32_t& out_scale_ptr) {
    out_scale_ptr = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    uint32_t scale_rva = 0;
    for (uint32_t i = 0; i + 32 <= ts; ++i) {
        // BB A0 86 01 00 EB 05 BB 50 C3 00 00 48 0F AF 1D <disp32> 48 B8 09 E1 D1 C6 11 6B F1 29 48 F7 EB
        if (t[i] != 0xBB || t[i + 1] != 0xA0 || t[i + 2] != 0x86 || t[i + 3] != 0x01 || t[i + 4] != 0x00 ||
            t[i + 5] != 0xEB || t[i + 6] != 0x05 ||
            t[i + 7] != 0xBB || t[i + 8] != 0x50 || t[i + 9] != 0xC3 || t[i + 10] != 0x00 || t[i + 11] != 0x00 ||
            t[i + 12] != 0x48 || t[i + 13] != 0x0F || t[i + 14] != 0xAF || t[i + 15] != 0x1D) {
            continue;
        }
        if (t[i + 20] != 0x48 || t[i + 21] != 0xB8 ||
            t[i + 22] != 0x09 || t[i + 23] != 0xE1 || t[i + 24] != 0xD1 || t[i + 25] != 0xC6 ||
            t[i + 26] != 0x11 || t[i + 27] != 0x6B || t[i + 28] != 0xF1 || t[i + 29] != 0x29 ||
            t[i + 30] != 0x48 || t[i + 31] != 0xF7) {
            continue;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        int32_t disp = 0;
        std::memcpy(&disp, t + i + 16, 4);
        const int64_t g = static_cast<int64_t>(tv + i + 12) + 8 + disp;
        if (g <= 0 || !IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
        scale_rva = static_cast<uint32_t>(g);
    }
    if (matched) out_scale_ptr = scale_rva;
    return matched;
}

// .3: Resolve SoundFadeUpdate (0x013239A0) & callees (set_flag, get_time_inner, destroy)
uint32_t ResolveSoundFadeUpdate(const sig_engine::PeView& pe,
                                uint32_t& out_set_flag,
                                uint32_t& out_get_inner,
                                uint32_t& out_destroy) {
    out_set_flag = 0;
    out_get_inner = 0;
    out_destroy = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    uint32_t match_i = 0;
    for (uint32_t i = 0; i + 0x58 <= ts; ++i) {
        // 48 8B 49 10 48 85 C9 74 ?? E8 ?? ?? ?? ?? 40 3A C7 74 ?? 48 8B 4B 10 40 0F B6 D7 E8 ?? ?? ?? ??
        // 40 84 FF 74 ?? 80 7B 08 00 74
        if (t[i] != 0x48 || t[i + 1] != 0x8B || t[i + 2] != 0x49 || t[i + 3] != 0x10 ||
            t[i + 4] != 0x48 || t[i + 5] != 0x85 || t[i + 6] != 0xC9 || t[i + 7] != 0x74 ||
            t[i + 9] != 0xE8 ||
            t[i + 14] != 0x40 || t[i + 15] != 0x3A || t[i + 16] != 0xC7 || t[i + 17] != 0x74 ||
            t[i + 19] != 0x48 || t[i + 20] != 0x8B || t[i + 21] != 0x4B || t[i + 22] != 0x10 ||
            t[i + 23] != 0x40 || t[i + 24] != 0x0F || t[i + 25] != 0xB6 || t[i + 26] != 0xD7 ||
            t[i + 27] != 0xE8 ||
            t[i + 32] != 0x40 || t[i + 33] != 0x84 || t[i + 34] != 0xFF || t[i + 35] != 0x74 ||
            t[i + 37] != 0x80 || t[i + 38] != 0x7B || t[i + 39] != 0x08 || t[i + 40] != 0x00 ||
            t[i + 41] != 0x74) {
            continue;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
        match_i = i;
    }
    if (!matched) return 0;

    // Decode call #2 (set_flag) at match_i+27, call #3 (get_time) and call #4 (destroy) in [match_i+42..match_i+0x58]
    int32_t rel2 = 0;
    std::memcpy(&rel2, t + match_i + 28, 4);
    const int64_t set_flag = static_cast<int64_t>(tv + match_i + 27) + 5 + rel2;
    if (set_flag <= 0 || !pe.IsTextRva(static_cast<uint32_t>(set_flag), 0x30)) return 0;

    uint32_t get_time = 0, destroy_fn = 0;
    for (uint32_t k = 42; k + 5 <= 0x58; ++k) {
        if (t[match_i + k] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + match_i + k + 1, 4);
        const int64_t dst = static_cast<int64_t>(tv + match_i + k) + 5 + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 0x10)) continue;
        if (!get_time) get_time = static_cast<uint32_t>(dst);
        else { destroy_fn = static_cast<uint32_t>(dst); break; }
    }
    if (!get_time || !destroy_fn) return 0;

    // Inside get_time (0x23004D0), find `0F 85 <rel32>` (`jne inner`) after `cmp dword [rax+8], 0x180`
    const uint8_t* gp = pe.RvaToPtr(get_time, 0x30);
    if (!gp) return 0;
    uint32_t get_inner = 0;
    for (uint32_t k = 0; k + 6 <= 0x28; ++k) {
        if (gp[k] == 0x0F && gp[k + 1] == 0x85) {
            int32_t rel = 0;
            std::memcpy(&rel, gp + k + 2, 4);
            const int64_t dst = static_cast<int64_t>(get_time + k) + 6 + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x10)) {
                get_inner = static_cast<uint32_t>(dst);
                break;
            }
        }
    }
    if (!get_inner) return 0;

    out_set_flag  = static_cast<uint32_t>(set_flag);
    out_get_inner = get_inner;
    out_destroy   = destroy_fn;
    return matched;
}

// .4: Resolve UnitNeedSupplyScan (0x00A250E0)
uint32_t ResolveUnitNeedSupplyScan(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    for (uint32_t i = 0; i + 28 <= ts; ++i) {
        // 48 8B 3B 48 8B 8F E0 01 00 00 48 83 B9 38 03 00 00 00 74 10 48 81 C1 30 01 00 00 E8
        if (t[i] != 0x48 || t[i + 1] != 0x8B || t[i + 2] != 0x3B ||
            t[i + 3] != 0x48 || t[i + 4] != 0x8B || t[i + 5] != 0x8F ||
            t[i + 6] != 0xE0 || t[i + 7] != 0x01 || t[i + 8] != 0x00 || t[i + 9] != 0x00 ||
            t[i + 10] != 0x48 || t[i + 11] != 0x83 || t[i + 12] != 0xB9 ||
            t[i + 13] != 0x38 || t[i + 14] != 0x03 || t[i + 15] != 0x00 || t[i + 16] != 0x00 || t[i + 17] != 0x00 ||
            t[i + 18] != 0x74 || t[i + 19] != 0x10 ||
            t[i + 20] != 0x48 || t[i + 21] != 0x81 || t[i + 22] != 0xC1 ||
            t[i + 23] != 0x30 || t[i + 24] != 0x01 || t[i + 25] != 0x00 || t[i + 26] != 0x00 ||
            t[i + 27] != 0xE8) {
            continue;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
    }
    return matched;
}

// .5: Resolve CVariableMap::Clear (0x00C1D710)
uint32_t ResolveVarMapClear(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t matched = 0;
    for (uint32_t i = 0; i + 42 <= ts; ++i) {
        // 8B 41 20 48 8B F9 48 8B 59 18 85 C0 7E ?? 80 7B 04 00 74 ?? 48 8B CB E8 ?? ?? ?? ??
        // C6 43 04 00 FF 4F 20 8B 47 20 48 83 C3 30
        if (t[i] != 0x8B || t[i + 1] != 0x41 || t[i + 2] != 0x20 ||
            t[i + 3] != 0x48 || t[i + 4] != 0x8B || t[i + 5] != 0xF9 ||
            t[i + 6] != 0x48 || t[i + 7] != 0x8B || t[i + 8] != 0x59 || t[i + 9] != 0x18 ||
            t[i + 10] != 0x85 || t[i + 11] != 0xC0 || t[i + 12] != 0x7E ||
            t[i + 14] != 0x80 || t[i + 15] != 0x7B || t[i + 16] != 0x04 || t[i + 17] != 0x00 ||
            t[i + 18] != 0x74 ||
            t[i + 20] != 0x48 || t[i + 21] != 0x8B || t[i + 22] != 0xCB || t[i + 23] != 0xE8 ||
            t[i + 28] != 0xC6 || t[i + 29] != 0x43 || t[i + 30] != 0x04 || t[i + 31] != 0x00 ||
            t[i + 32] != 0xFF || t[i + 33] != 0x4F || t[i + 34] != 0x20 ||
            t[i + 35] != 0x8B || t[i + 36] != 0x47 || t[i + 37] != 0x20 ||
            t[i + 38] != 0x48 || t[i + 39] != 0x83 || t[i + 40] != 0xC3 || t[i + 41] != 0x30) {
            continue;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) continue;
        if (matched != 0 && matched != root) return 0;
        matched = root;
    }
    return matched;
}

// .7: Extract CScriptedValueFormula::Evaluate (0x0059A130) directly from CScriptedValue::Evaluate
uint32_t ResolveScriptedValueFormulaEval(const sig_engine::PeView& pe, uint32_t rva_sv_eval) {
    if (!rva_sv_eval) return 0;
    const uint8_t* p = pe.RvaToPtr(rva_sv_eval, 0x180u);
    if (!p) return 0;
    // Match: 48 8B 89 A8 00 00 00 48 85 C9 74 0A E8 <rel32>
    for (uint32_t k = 0; k + 17 <= 0x160u; ++k) {
        if (p[k] == 0x48 && p[k + 1] == 0x8B && p[k + 2] == 0x89 &&
            p[k + 3] == 0xA8 && p[k + 4] == 0x00 && p[k + 5] == 0x00 && p[k + 6] == 0x00 &&
            p[k + 7] == 0x48 && p[k + 8] == 0x85 && p[k + 9] == 0xC9 &&
            p[k + 10] == 0x74 && p[k + 11] == 0x0A && p[k + 12] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, p + k + 13, 4);
            const int64_t dst = static_cast<int64_t>(rva_sv_eval + k + 12) + 5 + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                return static_cast<uint32_t>(dst);
            }
        }
    }
    return 0;
}

void ResolveWave7Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr) return;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t m_sqrt = 0, m_memo = 0, m_resize = 0, m_reflk = 0, m_rcalc = 0, m_heap8 = 0, m_ctrl = 0;
    uint32_t m_sres = 0, m_hact = 0;
    uint32_t m_fsp = 0, m_warov = 0, m_allyov = 0, m_mreq = 0, m_bs40 = 0, m_airupd = 0;
    uint32_t m_trsync = 0, m_sort16 = 0, m_fill16 = 0, m_ring64 = 0, m_gmul = 0;
    uint32_t m_absum = 0, m_stmod = 0, m_stres = 0, m_rsup = 0, m_rspa = 0;
    bool d_sqrt = false, d_memo = false, d_resize = false, d_reflk = false, d_rcalc = false, d_heap8 = false, d_ctrl = false;
    bool d_sres = false, d_hact = false;
    bool d_fsp = false, d_warov = false, d_allyov = false, d_mreq = false, d_bs40 = false, d_airupd = false;
    bool d_trsync = false, d_sort16 = false, d_fill16 = false, d_ring64 = false, d_gmul = false;
    bool d_absum = false, d_stmod = false, d_stres = false, d_rsup = false, d_rspa = false;

    for (uint32_t i = 0; i + 32 <= ts; ++i) {
        const uint8_t b0 = t[i];
        // CFixedPoint::Sqrt (0x02579040)
        // 49 83 FB 01 7F 0C 48 C7 02 00 00 00 00 48 8B C2 5B C3 ?? ?? ?? ?? ?? 48 B8 FF FF FF FF FF FF FF 7F
        if (b0 == 0x49 && i + 33 <= ts &&
            t[i + 1] == 0x83 && t[i + 2] == 0xFB && t[i + 3] == 0x01 && t[i + 4] == 0x7F && t[i + 5] == 0x0C &&
            t[i + 6] == 0x48 && t[i + 7] == 0xC7 && t[i + 8] == 0x02 && t[i + 9] == 0x00 && t[i + 10] == 0x00 &&
            t[i + 11] == 0x00 && t[i + 12] == 0x00 && t[i + 13] == 0x48 && t[i + 14] == 0x8B && t[i + 15] == 0xC2 &&
            t[i + 16] == 0x5B && t[i + 17] == 0xC3 &&
            t[i + 23] == 0x48 && t[i + 24] == 0xB8 && t[i + 25] == 0xFF && t[i + 26] == 0xFF &&
            t[i + 27] == 0xFF && t[i + 28] == 0xFF && t[i + 29] == 0xFF && t[i + 30] == 0xFF &&
            t[i + 31] == 0xFF && t[i + 32] == 0x7F) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_sqrt && m_sqrt != root) d_sqrt = true; else m_sqrt = root; }
        }
        // SupplyMemoLookup (0x012AF0C0)
        // 49 B8 40 FB 20 D6 E2 53 00 00 4D 89 46 10 48 63 8C 24 B0 00 00 00 49 8B 45 40 48 63 14 88
        if (b0 == 0x49 &&
            t[i + 1] == 0xB8 && t[i + 2] == 0x40 && t[i + 3] == 0xFB && t[i + 4] == 0x20 && t[i + 5] == 0xD6 &&
            t[i + 6] == 0xE2 && t[i + 7] == 0x53 && t[i + 8] == 0x00 && t[i + 9] == 0x00 &&
            t[i + 10] == 0x4D && t[i + 11] == 0x89 && t[i + 12] == 0x46 && t[i + 13] == 0x10 &&
            t[i + 14] == 0x48 && t[i + 15] == 0x63 && t[i + 16] == 0x8C && t[i + 17] == 0x24 &&
            t[i + 18] == 0xB0 && t[i + 19] == 0x00 && t[i + 20] == 0x00 && t[i + 21] == 0x00 &&
            t[i + 22] == 0x49 && t[i + 23] == 0x8B && t[i + 24] == 0x45 && t[i + 25] == 0x40 &&
            t[i + 26] == 0x48 && t[i + 27] == 0x63 && t[i + 28] == 0x14 && t[i + 29] == 0x88) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_memo && m_memo != root) d_memo = true; else m_memo = root; }
        }
        // CPdxArray<int32>::Resize (0x00204D60)
        // 41 83 3E 00 48 8B C8 49 8B 07 4C 8D 0C 88 75 2C 4C 63 C2 49 8B C9 49 C1 E0 02 33 D2 E8
        if (b0 == 0x41 &&
            t[i + 1] == 0x83 && t[i + 2] == 0x3E && t[i + 3] == 0x00 &&
            t[i + 4] == 0x48 && t[i + 5] == 0x8B && t[i + 6] == 0xC8 &&
            t[i + 7] == 0x49 && t[i + 8] == 0x8B && t[i + 9] == 0x07 &&
            t[i + 10] == 0x4C && t[i + 11] == 0x8D && t[i + 12] == 0x0C && t[i + 13] == 0x88 &&
            t[i + 14] == 0x75 && t[i + 15] == 0x2C &&
            t[i + 16] == 0x4C && t[i + 17] == 0x63 && t[i + 18] == 0xC2 &&
            t[i + 19] == 0x49 && t[i + 20] == 0x8B && t[i + 21] == 0xC9 &&
            t[i + 22] == 0x49 && t[i + 23] == 0xC1 && t[i + 24] == 0xE0 && t[i + 25] == 0x02 &&
            t[i + 26] == 0x33 && t[i + 27] == 0xD2 && t[i + 28] == 0xE8) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_resize && m_resize != root) d_resize = true; else m_resize = root; }
        }
        // MissingRefCopy (0x00D13620)
        // 49 8B BD A0 07 00 00 48 8D 4C 24 38 0F 57 C0 0F 11 44 24 38 42 8B 04 37 89 44 24 30
        if (b0 == 0x49 &&
            t[i + 1] == 0x8B && t[i + 2] == 0xBD && t[i + 3] == 0xA0 && t[i + 4] == 0x07 && t[i + 5] == 0x00 && t[i + 6] == 0x00 &&
            t[i + 7] == 0x48 && t[i + 8] == 0x8D && t[i + 9] == 0x4C && t[i + 10] == 0x24 && t[i + 11] == 0x38 &&
            t[i + 12] == 0x0F && t[i + 13] == 0x57 && t[i + 14] == 0xC0 &&
            t[i + 15] == 0x0F && t[i + 16] == 0x11 && t[i + 17] == 0x44 && t[i + 18] == 0x24 && t[i + 19] == 0x38 &&
            t[i + 20] == 0x42 && t[i + 21] == 0x8B && t[i + 22] == 0x04 && t[i + 23] == 0x37 &&
            t[i + 24] == 0x89 && t[i + 25] == 0x44 && t[i + 26] == 0x24 && t[i + 27] == 0x30) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_reflk && m_reflk != root) d_reflk = true; else m_reflk = root; }
        }
        // ResourceCalc (0x01208710)
        // 4C 8B 80 F8 11 00 00 4C 89 44 24 28 39 7E 44 0F 8E
        if (b0 == 0x4C &&
            t[i + 1] == 0x8B && t[i + 2] == 0x80 && t[i + 3] == 0xF8 && t[i + 4] == 0x11 && t[i + 5] == 0x00 && t[i + 6] == 0x00 &&
            t[i + 7] == 0x4C && t[i + 8] == 0x89 && t[i + 9] == 0x44 && t[i + 10] == 0x24 && t[i + 11] == 0x28 &&
            t[i + 12] == 0x39 && t[i + 13] == 0x7E && t[i + 14] == 0x44 && t[i + 15] == 0x0F && t[i + 16] == 0x8E) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_rcalc && m_rcalc != root) d_rcalc = true; else m_rcalc = root; }
        }
        // BinaryHeap8::SiftDown #3 (0x013E4210)
        // 44 8D 04 55 01 00 00 00 48 8B D9 8B 49 0C 45 8D 50 01 44 3B C1 0F 8D ?? ?? ?? ?? 4C 8B 0B
        if (b0 == 0x44 &&
            t[i + 1] == 0x8D && t[i + 2] == 0x04 && t[i + 3] == 0x55 && t[i + 4] == 0x01 && t[i + 5] == 0x00 && t[i + 6] == 0x00 && t[i + 7] == 0x00 &&
            t[i + 8] == 0x48 && t[i + 9] == 0x8B && t[i + 10] == 0xD9 &&
            t[i + 11] == 0x8B && t[i + 12] == 0x49 && t[i + 13] == 0x0C &&
            t[i + 14] == 0x45 && t[i + 15] == 0x8D && t[i + 16] == 0x50 && t[i + 17] == 0x01 &&
            t[i + 18] == 0x44 && t[i + 19] == 0x3B && t[i + 20] == 0xC1 &&
            t[i + 21] == 0x0F && t[i + 22] == 0x8D &&
            t[i + 27] == 0x4C && t[i + 28] == 0x8B && t[i + 29] == 0x0B) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_heap8 && m_heap8 != root) d_heap8 = true; else m_heap8 = root; }
        }
        // StateControllerMatch (0x00D16290)
        // 44 8B 92 D8 00 00 00 4C 8B D9 48 63 91 EC 03 00 00 4C 8B 81 E0 03 00 00 4D 8D 0C D0
        if (b0 == 0x44 &&
            t[i + 1] == 0x8B && t[i + 2] == 0x92 && t[i + 3] == 0xD8 && t[i + 4] == 0x00 && t[i + 5] == 0x00 && t[i + 6] == 0x00 &&
            t[i + 7] == 0x4C && t[i + 8] == 0x8B && t[i + 9] == 0xD9 &&
            t[i + 10] == 0x48 && t[i + 11] == 0x63 && t[i + 12] == 0x91 && t[i + 13] == 0xEC && t[i + 14] == 0x03 && t[i + 15] == 0x00 && t[i + 16] == 0x00 &&
            t[i + 17] == 0x4C && t[i + 18] == 0x8B && t[i + 19] == 0x81 && t[i + 20] == 0xE0 && t[i + 21] == 0x03 && t[i + 22] == 0x00 && t[i + 23] == 0x00 &&
            t[i + 24] == 0x4D && t[i + 25] == 0x8D && t[i + 26] == 0x0C && t[i + 27] == 0xD0) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_ctrl && m_ctrl != root) d_ctrl = true; else m_ctrl = root; }
        }
        // StateResourceOutputCalc (0x00D15F80)
        // B9 40 01 00 00 49 BC 09 E1 D1 C6 11 6B F1 29 4C 8B D5
        if (b0 == 0xB9 &&
            t[i + 1] == 0x40 && t[i + 2] == 0x01 && t[i + 3] == 0x00 && t[i + 4] == 0x00 &&
            t[i + 5] == 0x49 && t[i + 6] == 0xBC && t[i + 7] == 0x09 && t[i + 8] == 0xE1 &&
            t[i + 9] == 0xD1 && t[i + 10] == 0xC6 && t[i + 11] == 0x11 && t[i + 12] == 0x6B &&
            t[i + 13] == 0xF1 && t[i + 14] == 0x29 && t[i + 15] == 0x4C && t[i + 16] == 0x8B && t[i + 17] == 0xD5) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_sres && m_sres != root) d_sres = true; else m_sres = root; }
        }
        // HasActiveResourceItem (0x00A27500)
        // 48 8B 85 E0 01 00 00 83 B8 04 02 00 00 00 75 1F 48 8D 8F CC 00 00 00
        if (b0 == 0x48 &&
            t[i + 1] == 0x8B && t[i + 2] == 0x85 && t[i + 3] == 0xE0 && t[i + 4] == 0x01 && t[i + 5] == 0x00 && t[i + 6] == 0x00 &&
            t[i + 7] == 0x83 && t[i + 8] == 0xB8 && t[i + 9] == 0x04 && t[i + 10] == 0x02 && t[i + 11] == 0x00 && t[i + 12] == 0x00 && t[i + 13] == 0x00 &&
            t[i + 14] == 0x75 && t[i + 15] == 0x1F &&
            t[i + 16] == 0x48 && t[i + 17] == 0x8D && t[i + 18] == 0x8F && t[i + 19] == 0xCC && t[i + 20] == 0x00 && t[i + 21] == 0x00 && t[i + 22] == 0x00) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_hact && m_hact != root) d_hact = true; else m_hact = root; }
        }
        // FindStatePath A* (0x00CFD2F0)
        // Template prologue (36B) + semantic verify `mov edx, [rbx+0x58]` (8B 53 58) inside body
        if (b0 == 0x48 && i + 0x2B0 <= ts &&
            t[i + 1] == 0x8B && t[i + 2] == 0xC4 && t[i + 3] == 0x48 && t[i + 4] == 0x89 && t[i + 5] == 0x58 && t[i + 6] == 0x08 &&
            t[i + 7] == 0x4C && t[i + 8] == 0x89 && t[i + 9] == 0x48 && t[i + 10] == 0x20 &&
            t[i + 11] == 0x4C && t[i + 12] == 0x89 && t[i + 13] == 0x40 && t[i + 14] == 0x18 &&
            t[i + 15] == 0x55 && t[i + 16] == 0x56 && t[i + 17] == 0x57 &&
            t[i + 18] == 0x41 && t[i + 19] == 0x54 && t[i + 20] == 0x41 && t[i + 21] == 0x55 &&
            t[i + 22] == 0x41 && t[i + 23] == 0x56 && t[i + 24] == 0x41 && t[i + 25] == 0x57 &&
            t[i + 26] == 0x48 && t[i + 27] == 0x8D && t[i + 28] == 0x68 && t[i + 29] == 0xC1 &&
            t[i + 30] == 0x48 && t[i + 31] == 0x81 && t[i + 32] == 0xEC && t[i + 33] == 0xE0 && t[i + 34] == 0x00 && t[i + 35] == 0x00) {
            bool has_state_id = false;
            for (uint32_t k = 0x270; k + 6 <= 0x2B0; ++k) {
                if (t[i + k] == 0x8B && t[i + k + 1] == 0x53 && t[i + k + 2] == 0x58 &&
                    t[i + k + 3] == 0x83 && t[i + k + 4] == 0xE2 && t[i + k + 5] == 0x07) {
                    has_state_id = true;
                    break;
                }
            }
            if (has_state_id) {
                const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
                if (root) { if (m_fsp && m_fsp != root) d_fsp = true; else m_fsp = root; }
            }
        }
        // FindWarOverlord (0x015E5F90) & FindAllyOverlord (0x015E6170) twins (46B prologue)
        if (b0 == 0x48 && i + 0x160 <= ts &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x10 &&
            t[i + 5] == 0x48 && t[i + 6] == 0x89 && t[i + 7] == 0x74 && t[i + 8] == 0x24 && t[i + 9] == 0x18 &&
            t[i + 10] == 0x55 && t[i + 11] == 0x57 && t[i + 12] == 0x41 && t[i + 13] == 0x54 &&
            t[i + 14] == 0x41 && t[i + 15] == 0x56 && t[i + 16] == 0x41 && t[i + 17] == 0x57 &&
            t[i + 18] == 0x48 && t[i + 19] == 0x8B && t[i + 20] == 0xEC &&
            t[i + 21] == 0x48 && t[i + 22] == 0x81 && t[i + 23] == 0xEC && t[i + 24] == 0x80 && t[i + 25] == 0x00 && t[i + 26] == 0x00 && t[i + 27] == 0x00 &&
            t[i + 28] == 0x0F && t[i + 29] == 0x29 && t[i + 30] == 0x74 && t[i + 31] == 0x24 && t[i + 32] == 0x70 &&
            t[i + 33] == 0x49 && t[i + 34] == 0x8B && t[i + 35] == 0xD8 &&
            t[i + 36] == 0x4C && t[i + 37] == 0x8B && t[i + 38] == 0xF2 &&
            t[i + 39] == 0x4C && t[i + 40] == 0x8B && t[i + 41] == 0xF9 &&
            t[i + 42] == 0x48 && t[i + 43] == 0x8D && t[i + 44] == 0x4D && t[i + 45] == 0xB0) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) {
                bool is_ally = false;
                bool is_war = false;
                for (uint32_t k = 0x130; k + 18 <= 0x158; ++k) {
                    // FindAllyOverlord: 45 33 C9 41 B0 01 48 8D 55 30 49 8B CE E8
                    if (t[i + k] == 0x45 && t[i + k + 1] == 0x33 && t[i + k + 2] == 0xC9 &&
                        t[i + k + 3] == 0x41 && t[i + k + 4] == 0xB0 && t[i + k + 5] == 0x01 &&
                        t[i + k + 13] == 0xE8) {
                        is_ally = true;
                        break;
                    }
                    // FindWarOverlord: 48 8D 55 30 49 8B CE E8 <rel32 == rva_is_at_war_with>
                    if (t[i + k] == 0x48 && t[i + k + 1] == 0x8D && t[i + k + 2] == 0x55 && t[i + k + 3] == 0x30 &&
                        t[i + k + 4] == 0x49 && t[i + k + 5] == 0x8B && t[i + k + 6] == 0xCE && t[i + k + 7] == 0xE8) {
                        int32_t rel = 0;
                        std::memcpy(&rel, t + i + k + 8, 4);
                        const int64_t dst = static_cast<int64_t>(tv + i + k + 7) + 5 + rel;
                        if (out.rva_is_at_war_with && dst == static_cast<int64_t>(out.rva_is_at_war_with)) {
                            is_war = true;
                            break;
                        }
                    }
                }
                if (is_war)  { if (m_warov && m_warov != root) d_warov = true; else m_warov = root; }
                if (is_ally) { if (m_allyov && m_allyov != root) d_allyov = true; else m_allyov = root; }
            }
        }
        // SupplyMotorReq (0x012C0970)
        if (b0 == 0x48 &&
            t[i + 1] == 0x8B && t[i + 2] == 0xC4 && t[i + 3] == 0x48 && t[i + 4] == 0x89 && t[i + 5] == 0x50 && t[i + 6] == 0x10 &&
            t[i + 7] == 0x48 && t[i + 8] == 0x89 && t[i + 9] == 0x48 && t[i + 10] == 0x08 &&
            t[i + 11] == 0x53 && t[i + 12] == 0x55 && t[i + 13] == 0x56 && t[i + 14] == 0x57 &&
            t[i + 15] == 0x41 && t[i + 16] == 0x54 && t[i + 17] == 0x41 && t[i + 18] == 0x55 &&
            t[i + 19] == 0x41 && t[i + 20] == 0x56 && t[i + 21] == 0x41 && t[i + 22] == 0x57 &&
            t[i + 23] == 0x48 && t[i + 24] == 0x83 && t[i + 25] == 0xEC && t[i + 26] == 0x78) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_mreq && m_mreq != root) d_mreq = true; else m_mreq = root; }
        }
        // BSearch40 (0x0129FD80)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x10 &&
            t[i + 5] == 0x48 && t[i + 6] == 0x89 && t[i + 7] == 0x6C && t[i + 8] == 0x24 && t[i + 9] == 0x18 &&
            t[i + 10] == 0x57 && t[i + 11] == 0x48 && t[i + 12] == 0x63 && t[i + 13] == 0x41 && t[i + 14] == 0x0C &&
            t[i + 15] == 0x48 && t[i + 16] == 0x8B && t[i + 17] == 0xFA) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_bs40 && m_bs40 != root) d_bs40 = true; else m_bs40 = root; }
        }
        // AirBaseUpdate (0x00CB6B00)
        if (b0 == 0x75 &&
            t[i + 1] == 0x5B && t[i + 2] == 0x8B && t[i + 3] == 0x42 && t[i + 4] == 0x0C &&
            t[i + 5] == 0x39 && t[i + 6] == 0x81 && t[i + 7] == 0xAC && t[i + 8] == 0x00 && t[i + 9] == 0x00 && t[i + 10] == 0x00 &&
            t[i + 11] == 0x75 && t[i + 12] == 0x0B && t[i + 13] == 0x8B && t[i + 14] == 0x42 && t[i + 15] == 0x08) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_airupd && m_airupd != root) d_airupd = true; else m_airupd = root; }
        }
        // StateTradeSync (0x00D1B810)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x20 &&
            t[i + 5] == 0x55 && t[i + 6] == 0x56 && t[i + 7] == 0x57 &&
            t[i + 8] == 0x41 && t[i + 9] == 0x54 && t[i + 10] == 0x41 && t[i + 11] == 0x55 &&
            t[i + 12] == 0x41 && t[i + 13] == 0x56 && t[i + 14] == 0x41 && t[i + 15] == 0x57 &&
            t[i + 16] == 0x48 && t[i + 17] == 0x83 && t[i + 18] == 0xEC && t[i + 19] == 0x40 &&
            t[i + 20] == 0x0F && t[i + 21] == 0x29 && t[i + 22] == 0x74 && t[i + 23] == 0x24 && t[i + 24] == 0x30) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_trsync && m_trsync != root) d_trsync = true; else m_trsync = root; }
        }
        // SortItem16 (0x00F3E5E0)
        if (b0 == 0x40 &&
            t[i + 1] == 0x56 && t[i + 2] == 0x57 && t[i + 3] == 0x48 && t[i + 4] == 0x83 && t[i + 5] == 0xEC && t[i + 6] == 0x48 &&
            t[i + 7] == 0x48 && t[i + 8] == 0x8B && t[i + 9] == 0xF2 &&
            t[i + 10] == 0x48 && t[i + 11] == 0x8B && t[i + 12] == 0xF9 &&
            t[i + 13] == 0x48 && t[i + 14] == 0x3B && t[i + 15] == 0xCA) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_sort16 && m_sort16 != root) d_sort16 = true; else m_sort16 = root; }
        }
        // FillU16 (0x012A87E0)
        if (b0 == 0x48 &&
            t[i + 1] == 0x83 && t[i + 2] == 0xEC && t[i + 3] == 0x28 &&
            t[i + 4] == 0x4C && t[i + 5] == 0x8B && t[i + 6] == 0xC9 &&
            t[i + 7] == 0x48 && t[i + 8] == 0x8B && t[i + 9] == 0xC2 &&
            t[i + 10] == 0x49 && t[i + 11] == 0x2B && t[i + 12] == 0xC1 &&
            t[i + 13] == 0x33 && t[i + 14] == 0xC9 &&
            t[i + 15] == 0x4C && t[i + 16] == 0x8B && t[i + 17] == 0xD2) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_fill16 && m_fill16 != root) d_fill16 = true; else m_fill16 = root; }
        }
        // RingBufAccum64 (0x015B5D70)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x08 &&
            t[i + 5] == 0x48 && t[i + 6] == 0x89 && t[i + 7] == 0x6C && t[i + 8] == 0x24 && t[i + 9] == 0x18 &&
            t[i + 10] == 0x48 && t[i + 11] == 0x89 && t[i + 12] == 0x74 && t[i + 13] == 0x24 && t[i + 14] == 0x20 &&
            t[i + 15] == 0x57 && t[i + 16] == 0x41 && t[i + 17] == 0x54 && t[i + 18] == 0x41 && t[i + 19] == 0x55 &&
            t[i + 20] == 0x41 && t[i + 21] == 0x56 && t[i + 22] == 0x41 && t[i + 23] == 0x57 &&
            t[i + 24] == 0x44 && t[i + 25] == 0x0F && t[i + 26] == 0xB6 && t[i + 27] == 0x52 && t[i + 28] == 0x28) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_ring64 && m_ring64 != root) d_ring64 = true; else m_ring64 = root; }
        }
        // GaussMulLeaf (0x00F48F10)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x10 &&
            t[i + 5] == 0x48 && t[i + 6] == 0x89 && t[i + 7] == 0x74 && t[i + 8] == 0x24 && t[i + 9] == 0x18 &&
            t[i + 10] == 0x57 && t[i + 11] == 0x48 && t[i + 12] == 0x83 && t[i + 13] == 0xEC && t[i + 14] == 0x20 &&
            t[i + 15] == 0x48 && t[i + 16] == 0x8B && t[i + 17] == 0xF2 &&
            t[i + 18] == 0x48 && t[i + 19] == 0x8B && t[i + 20] == 0xD9 &&
            t[i + 21] == 0x48 && t[i + 22] == 0xC7 && t[i + 23] == 0xC2 &&
            t[i + 24] == 0x60 && t[i + 25] == 0x79 && t[i + 26] == 0xFE && t[i + 27] == 0xFF) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_gmul && m_gmul != root) d_gmul = true; else m_gmul = root; }
        }
        // AirBaseCountSum (0x00CAC980)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x74 && t[i + 3] == 0x24 && t[i + 4] == 0x18 &&
            t[i + 5] == 0x48 && t[i + 6] == 0x89 && t[i + 7] == 0x7C && t[i + 8] == 0x24 && t[i + 9] == 0x20 &&
            t[i + 10] == 0x41 && t[i + 11] == 0x56 && t[i + 12] == 0x48 && t[i + 13] == 0x83 && t[i + 14] == 0xEC && t[i + 15] == 0x20 &&
            t[i + 16] == 0x48 && t[i + 17] == 0x8B && t[i + 18] == 0x71 && t[i + 19] == 0x48) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_absum && m_absum != root) d_absum = true; else m_absum = root; }
        }
        // StateGetModVal (0x00A25A10)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x08 &&
            t[i + 5] == 0x48 && t[i + 6] == 0x89 && t[i + 7] == 0x6C && t[i + 8] == 0x24 && t[i + 9] == 0x10 &&
            t[i + 10] == 0x48 && t[i + 11] == 0x89 && t[i + 12] == 0x74 && t[i + 13] == 0x24 && t[i + 14] == 0x18 &&
            t[i + 15] == 0x57 && t[i + 16] == 0x41 && t[i + 17] == 0x56 && t[i + 18] == 0x41 && t[i + 19] == 0x57 &&
            t[i + 20] == 0x48 && t[i + 21] == 0x83 && t[i + 22] == 0xEC && t[i + 23] == 0x70 &&
            t[i + 24] == 0x45 && t[i + 25] == 0x8B && t[i + 26] == 0xF9) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_stmod && m_stmod != root) d_stmod = true; else m_stmod = root; }
        }
        // StateGetResBase (0x00A26730)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x10 &&
            t[i + 5] == 0x55 && t[i + 6] == 0x56 && t[i + 7] == 0x57 &&
            t[i + 8] == 0x41 && t[i + 9] == 0x56 && t[i + 10] == 0x41 && t[i + 11] == 0x57 &&
            t[i + 12] == 0x48 && t[i + 13] == 0x8D && t[i + 14] == 0x6C && t[i + 15] == 0x24 && t[i + 16] == 0xA0 &&
            t[i + 17] == 0x48 && t[i + 18] == 0x81 && t[i + 19] == 0xEC && t[i + 20] == 0x60 && t[i + 21] == 0x01 && t[i + 22] == 0x00 && t[i + 23] == 0x00 &&
            t[i + 24] == 0x49 && t[i + 25] == 0x8B && t[i + 26] == 0xF9) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_stres && m_stres != root) d_stres = true; else m_stres = root; }
        }
        // ResetSupplyWork (0x012B1160)
        if (b0 == 0x33 &&
            t[i + 1] == 0xF6 && t[i + 2] == 0x48 && t[i + 3] == 0x8D && t[i + 4] == 0x8B &&
            t[i + 5] == 0xA8 && t[i + 6] == 0x02 && t[i + 7] == 0x00 && t[i + 8] == 0x00 &&
            t[i + 9] == 0x89 && t[i + 10] == 0xB3 && t[i + 11] == 0xCC && t[i + 12] == 0x02 && t[i + 13] == 0x00 && t[i + 14] == 0x00 &&
            t[i + 15] == 0x33 && t[i + 16] == 0xD2) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_rsup && m_rsup != root) d_rsup = true; else m_rsup = root; }
        }
        // ResetSparseData (0x0157F950)
        if (b0 == 0x48 &&
            t[i + 1] == 0x89 && t[i + 2] == 0x5C && t[i + 3] == 0x24 && t[i + 4] == 0x20 &&
            t[i + 5] == 0x56 && t[i + 6] == 0x41 && t[i + 7] == 0x54 && t[i + 8] == 0x41 && t[i + 9] == 0x55 &&
            t[i + 10] == 0x41 && t[i + 11] == 0x56 && t[i + 12] == 0x41 && t[i + 13] == 0x57 &&
            t[i + 14] == 0x48 && t[i + 15] == 0x83 && t[i + 16] == 0xEC && t[i + 17] == 0x30) {
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (root) { if (m_rspa && m_rspa != root) d_rspa = true; else m_rspa = root; }
        }
    }

    if (!d_sqrt)   out.rva_fixed_sqrt         = m_sqrt;
    if (!d_memo)   out.rva_supply_memo_lookup = m_memo;
    if (!d_resize) out.rva_arr4_resize        = m_resize;
    if (!d_reflk)  out.rva_missing_ref_lookup = m_reflk;
    if (!d_rcalc)  out.rva_resource_calc      = m_rcalc;
    if (!d_heap8)  out.rva_heap8_sift_down    = m_heap8;
    if (!d_hact)   out.rva_has_active_res     = m_hact;
    if (!d_fsp)    out.rva_find_state_path    = m_fsp;
    if (!d_warov)  out.rva_find_war_overlord  = m_warov;
    if (!d_allyov) out.rva_find_ally_overlord = m_allyov;
    if (!d_mreq)   out.rva_supply_motor_req   = m_mreq;
    if (!d_bs40)   out.rva_bsearch40          = m_bs40;
    if (!d_airupd) out.rva_airbase_update     = m_airupd;
    if (!d_trsync) out.rva_state_trade_sync   = m_trsync;
    if (!d_sort16) out.rva_sort_item16        = m_sort16;
    if (!d_fill16) out.rva_fill_u16           = m_fill16;
    if (!d_ring64) out.rva_ringbuf_accum64    = m_ring64;
    if (!d_gmul)   out.rva_gauss_mul_leaf     = m_gmul;
    if (!d_absum)  out.rva_airbase_count_sum  = m_absum;
    if (!d_stmod)  out.rva_state_get_mod_val  = m_stmod;
    if (!d_stres)  out.rva_state_get_res_base = m_stres;
    if (!d_rsup)   out.rva_reset_supply_work  = m_rsup;
    if (!d_rspa)   out.rva_reset_sparse_data  = m_rspa;
    if (!d_sres && m_sres) {
        out.rva_state_res_output = m_sres;
        // Extract g_GameStatic* (0x033E3950) via call 0x001F18C0 inside StateResourceOutputCalc!
        const uint8_t* sp = pe.RvaToPtr(m_sres, 0x100u);
        if (sp) {
            for (uint32_t k = 0x70; k + 15 <= 0xD0u; ++k) {
                if (sp[k] == 0xE8 && sp[k + 5] == 0x48 && sp[k + 6] == 0x8B && sp[k + 7] == 0x48 && sp[k + 8] == 0x60 &&
                    sp[k + 9] == 0x3B && sp[k + 10] == 0xA9 && sp[k + 11] == 0xD8 && sp[k + 12] == 0x00) {
                    int32_t rel = 0;
                    std::memcpy(&rel, sp + k + 1, 4);
                    const int64_t fn_get = static_cast<int64_t>(m_sres + k) + 5 + rel;
                    if (fn_get > 0 && pe.IsTextRva(static_cast<uint32_t>(fn_get), 0x20u)) {
                        const uint8_t* gp = pe.RvaToPtr(static_cast<uint32_t>(fn_get), 0x20u);
                        if (gp) {
                            for (uint32_t j = 0; j + 7 <= 0x1Cu; ++j) {
                                if (gp[j] == 0x48 && gp[j + 1] == 0x8B && gp[j + 2] == 0x05) {
                                    int32_t disp = 0;
                                    std::memcpy(&disp, gp + j + 3, 4);
                                    const int64_t g = fn_get + j + 7 + disp;
                                    if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                                        out.rva_game_static_ptr = static_cast<uint32_t>(g);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    if (!d_ctrl && m_ctrl) {
        out.rva_state_ctrl_match = m_ctrl;
        // Extract CCountryTag::IsSameCountry (0x00C0A340) from the direct `call` inside StateControllerMatch
        const uint8_t* p = pe.RvaToPtr(m_ctrl, 0x90u);
        if (p) {
            for (uint32_t k = 0x60; k + 5 <= 0x88; ++k) {
                if (p[k] != 0xE8) continue;
                int32_t rel = 0;
                std::memcpy(&rel, p + k + 1, 4);
                const int64_t dst = static_cast<int64_t>(m_ctrl + k) + 5 + rel;
                if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                    out.rva_tag_is_same = static_cast<uint32_t>(dst);
                    break;
                }
            }
        }
    }
}

// .1: Resolve FindNavalPath A* (0x013E86B0) as unique direct caller of rva_heap8_sift_down (0x013E4210),
// then extract CanNavalPathTraverse (0x013E4490), ReconstructPath (0x013E4340), IsCanalAllowed (0x015E6800),
// and HasNavalBase (0x00EF0E80) directly with ZERO extra .text scans!
void ResolveNavalAStarTargets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr || !out.rva_heap8_sift_down) return;
    const uint32_t astar = ResolveUniqueDirectCaller(pe, out.rva_heap8_sift_down);
    if (!astar) return;
    out.rva_naval_astar = astar;

    uint32_t fb = 0, fe = 0;
    if (!pe.LookupFunction(astar, fb, fe) || fe <= fb) return;
    const uint32_t fsz = fe - fb;
    const uint8_t* fp = pe.RvaToPtr(fb, fsz);
    if (!fp) return;

    for (uint32_t i = 0; i + 16 <= fsz; ++i) {
        // CanNavalPathTraverse: `4C 8B 45 7F 49 8B D5 49 8B C9 E8 <rel32>`
        if (!out.rva_naval_can_traverse &&
            fp[i] == 0x4C && fp[i + 1] == 0x8B && fp[i + 2] == 0x45 && fp[i + 3] == 0x7F &&
            fp[i + 4] == 0x49 && fp[i + 5] == 0x8B && fp[i + 6] == 0xD5 &&
            fp[i + 7] == 0x49 && fp[i + 8] == 0x8B && fp[i + 9] == 0xC9 && fp[i + 10] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, fp + i + 11, 4);
            const int64_t dst = static_cast<int64_t>(fb + i + 10) + 5 + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x80u)) {
                out.rva_naval_can_traverse = static_cast<uint32_t>(dst);
            }
        }
        // ReconstructPath: `48 8B 55 6F 49 8B CA E8 <rel32>`
        if (!out.rva_naval_reconstruct &&
            fp[i] == 0x48 && fp[i + 1] == 0x8B && fp[i + 2] == 0x55 && fp[i + 3] == 0x6F &&
            fp[i + 4] == 0x49 && fp[i + 5] == 0x8B && fp[i + 6] == 0xCA && fp[i + 7] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, fp + i + 8, 4);
            const int64_t dst = static_cast<int64_t>(fb + i + 7) + 5 + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                out.rva_naval_reconstruct = static_cast<uint32_t>(dst);
            }
        }
    }

    if (out.rva_naval_can_traverse) {
        uint32_t cb = 0, ce = 0;
        if (pe.LookupFunction(out.rva_naval_can_traverse, cb, ce) && ce > cb) {
            const uint32_t csz = ce - cb;
            const uint8_t* cp = pe.RvaToPtr(cb, csz);
            if (cp) {
                for (uint32_t i = 0; i + 16 <= csz; ++i) {
                    // IsCanalAllowed: `49 8B 50 08 E8 <rel32>`
                    if (!out.rva_naval_canal_ok &&
                        cp[i] == 0x49 && cp[i + 1] == 0x8B && cp[i + 2] == 0x50 && cp[i + 3] == 0x08 && cp[i + 4] == 0xE8) {
                        int32_t rel = 0;
                        std::memcpy(&rel, cp + i + 5, 4);
                        const int64_t dst = static_cast<int64_t>(cb + i + 4) + 5 + rel;
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) {
                            out.rva_naval_canal_ok = static_cast<uint32_t>(dst);
                        }
                    }
                    // HasNavalBase: `41 39 85 C8 00 00 00 75 ?? 48 8B CF E8 <rel32>`
                    if (!out.rva_naval_has_port && i + 17 <= csz &&
                        cp[i] == 0x41 && cp[i + 1] == 0x39 && cp[i + 2] == 0x85 &&
                        cp[i + 3] == 0xC8 && cp[i + 4] == 0x00 && cp[i + 5] == 0x00 && cp[i + 6] == 0x00 &&
                        cp[i + 7] == 0x75 && cp[i + 9] == 0x48 && cp[i + 10] == 0x8B && cp[i + 11] == 0xCF && cp[i + 12] == 0xE8) {
                        int32_t rel = 0;
                        std::memcpy(&rel, cp + i + 13, 4);
                        const int64_t dst = static_cast<int64_t>(cb + i + 12) + 5 + rel;
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) {
                            out.rva_naval_has_port = static_cast<uint32_t>(dst);
                        }
                    }
                }
            }
        }
    }
}

void ResolveWave10Helpers(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto dec_rel32 = [](uint32_t insn_rva, const uint8_t* disp_ptr, uint32_t insn_len) -> int64_t {
        int32_t rel = 0;
        std::memcpy(&rel, disp_ptr, 4);
        return static_cast<int64_t>(insn_rva) + insn_len + rel;
    };

    // StatePathReconstruct (0x00D08700) from FindStatePath
    if (out.rva_find_state_path) {
        uint32_t fb = 0, fe = 0;
        if (pe.LookupFunction(out.rva_find_state_path, fb, fe) && fe > fb) {
            const uint32_t fsz = fe - fb;
            const uint8_t* fp = pe.RvaToPtr(fb, fsz);
            if (fp) {
                for (uint32_t i = 0; i + 20 <= fsz; ++i) {
                    // 41 B8 01 00 00 00 48 8B D0 49 8B CD E8 <rel32> B3 01
                    if (fp[i] == 0x41 && fp[i + 1] == 0xB8 && fp[i + 2] == 0x01 && fp[i + 3] == 0x00 &&
                        fp[i + 4] == 0x00 && fp[i + 5] == 0x00 &&
                        fp[i + 6] == 0x48 && fp[i + 7] == 0x8B && fp[i + 8] == 0xD0 &&
                        fp[i + 9] == 0x49 && fp[i + 10] == 0x8B && fp[i + 11] == 0xCD &&
                        fp[i + 12] == 0xE8 && fp[i + 17] == 0xB3 && fp[i + 18] == 0x01) {
                        const int64_t dst = dec_rel32(fb + i + 12, fp + i + 13, 5);
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                            out.rva_state_path_recon = static_cast<uint32_t>(dst);
                        }
                        break;
                    }
                }
            }
        }
    }

    // IsAlliedSlow (0x00749680) via 0x00749610 called inside FindAllyOverlord
    if (out.rva_find_ally_overlord) {
        const uint8_t* fp = pe.RvaToPtr(out.rva_find_ally_overlord, 0x180u);
        if (fp) {
            for (uint32_t i = 0x120; i + 18 <= 0x170u; ++i) {
                if (fp[i] == 0x45 && fp[i + 1] == 0x33 && fp[i + 2] == 0xC9 &&
                    fp[i + 3] == 0x41 && fp[i + 4] == 0xB0 && fp[i + 5] == 0x01 && fp[i + 13] == 0xE8) {
                    const int64_t fn_wrap = dec_rel32(out.rva_find_ally_overlord + i + 13, fp + i + 14, 5);
                    if (fn_wrap > 0 && pe.IsTextRva(static_cast<uint32_t>(fn_wrap), 0x70u)) {
                        const uint8_t* wp = pe.RvaToPtr(static_cast<uint32_t>(fn_wrap), 0x70u);
                        if (wp) {
                            for (uint32_t k = 0x30; k + 20 <= 0x68u; ++k) {
                                // 44 0F B6 CE 44 0F B6 C5 48 8B D3 48 8B CF E8 <rel32>
                                if (wp[k] == 0x44 && wp[k + 1] == 0x0F && wp[k + 2] == 0xB6 && wp[k + 3] == 0xCE &&
                                    wp[k + 4] == 0x44 && wp[k + 5] == 0x0F && wp[k + 6] == 0xB6 && wp[k + 7] == 0xC5 &&
                                    wp[k + 14] == 0xE8) {
                                    const int64_t slow = dec_rel32(static_cast<uint32_t>(fn_wrap) + k + 14, wp + k + 15, 5);
                                    if (slow > 0 && pe.IsTextRva(static_cast<uint32_t>(slow), 0x20u)) {
                                        out.rva_is_allied_slow = static_cast<uint32_t>(slow);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    // AirBaseUpdate inner helpers & globals via 0x00FE34D0
    if (out.rva_airbase_update) {
        const uint8_t* ap = pe.RvaToPtr(out.rva_airbase_update, 0x1C0u);
        if (ap) {
            uint32_t fn_fe34d0 = 0;
            for (uint32_t i = 0x140; i + 20 <= 0x1A0u; ++i) {
                // 48 8B 1E 48 8D 54 24 50 48 8B CB E8 <rel32>
                if (ap[i] == 0x48 && ap[i + 1] == 0x8B && ap[i + 2] == 0x1E &&
                    ap[i + 3] == 0x48 && ap[i + 4] == 0x8D && ap[i + 5] == 0x54 && ap[i + 6] == 0x24 && ap[i + 7] == 0x50 &&
                    ap[i + 8] == 0x48 && ap[i + 9] == 0x8B && ap[i + 10] == 0xCB && ap[i + 11] == 0xE8) {
                    const int64_t dst = dec_rel32(out.rva_airbase_update + i + 11, ap + i + 12, 5);
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x150u)) {
                        fn_fe34d0 = static_cast<uint32_t>(dst);
                    }
                    break;
                }
            }
            if (fn_fe34d0) {
                const uint8_t* fp = pe.RvaToPtr(fn_fe34d0, 0x160u);
                if (fp) {
                    for (uint32_t k = 0x70; k + 16 <= 0x140u; ++k) {
                        // check1: 48 8D 4B 48 E8 <rel32>
                        if (!out.rva_air_wing_check1 &&
                            fp[k] == 0x48 && fp[k + 1] == 0x8D && fp[k + 2] == 0x4B && fp[k + 3] == 0x48 && fp[k + 4] == 0xE8) {
                            const int64_t d = dec_rel32(fn_fe34d0 + k + 4, fp + k + 5, 5);
                            if (d > 0 && pe.IsTextRva(static_cast<uint32_t>(d), 0x20u)) out.rva_air_wing_check1 = static_cast<uint32_t>(d);
                        }
                        // check2 & check3: 48 8D 8B 90 00 00 00 E8 <rel32>
                        if (fp[k] == 0x48 && fp[k + 1] == 0x8D && fp[k + 2] == 0x8B &&
                            fp[k + 3] == 0x90 && fp[k + 4] == 0x00 && fp[k + 5] == 0x00 && fp[k + 6] == 0x00 && fp[k + 7] == 0xE8) {
                            const int64_t d = dec_rel32(fn_fe34d0 + k + 7, fp + k + 8, 5);
                            if (d > 0 && pe.IsTextRva(static_cast<uint32_t>(d), 0x20u)) {
                                if (!out.rva_air_wing_check2) out.rva_air_wing_check2 = static_cast<uint32_t>(d);
                                else if (!out.rva_air_wing_check3) out.rva_air_wing_check3 = static_cast<uint32_t>(d);
                            }
                        }
                        // table ptr: 48 8B 05 <disp32> 45 33 C0 48 8B 3C C8 48 8B CB E8 <rel32>
                        if (!out.rva_air_table_ptr && k + 22 <= 0x140u &&
                            fp[k] == 0x48 && fp[k + 1] == 0x8B && fp[k + 2] == 0x05 &&
                            fp[k + 7] == 0x45 && fp[k + 8] == 0x33 && fp[k + 9] == 0xC0 &&
                            fp[k + 10] == 0x48 && fp[k + 11] == 0x8B && fp[k + 12] == 0x3C && fp[k + 13] == 0xC8 &&
                            fp[k + 14] == 0x48 && fp[k + 15] == 0x8B && fp[k + 16] == 0xCB && fp[k + 17] == 0xE8) {
                            const int64_t tbl = dec_rel32(fn_fe34d0 + k, fp + k + 3, 7);
                            const int64_t st  = dec_rel32(fn_fe34d0 + k + 17, fp + k + 18, 5);
                            if (tbl > 0 && IsDataVirtualRva(pe, tbl, 8)) out.rva_air_table_ptr = static_cast<uint32_t>(tbl);
                            if (st > 0 && pe.IsTextRva(static_cast<uint32_t>(st), 0x20u)) out.rva_air_wing_stat = static_cast<uint32_t>(st);
                        }
                        // mult ptr: 48 0F AF 0D <disp32> 48 F7 E9
                        if (!out.rva_air_mult_ptr &&
                            fp[k] == 0x48 && fp[k + 1] == 0x0F && fp[k + 2] == 0xAF && fp[k + 3] == 0x0D &&
                            fp[k + 8] == 0x48 && fp[k + 9] == 0xF7 && fp[k + 10] == 0xE9) {
                            const int64_t mul = dec_rel32(fn_fe34d0 + k, fp + k + 4, 8);
                            if (mul > 0 && IsDataVirtualRva(pe, mul, 8)) out.rva_air_mult_ptr = static_cast<uint32_t>(mul);
                        }
                    }
                }
            }
        }
    }

    if (out.rva_state_trade_sync) {
        uint32_t fb = 0, fe = 0;
        if (pe.LookupFunction(out.rva_state_trade_sync, fb, fe) && fe > fb) {
            const uint32_t fsz = fe - fb;
            const uint8_t* fp = pe.RvaToPtr(fb, fsz);
            if (fp) {
                for (uint32_t i = 0; i + 32 <= fsz; ++i) {
                    // B9 F8 03 00 00 E8 <new> ... 4C 8B C3 49 8B D4 48 8B C8 E8 <ctor>
                    if (!out.rva_hoi4_op_new &&
                        fp[i] == 0xB9 && fp[i + 1] == 0xF8 && fp[i + 2] == 0x03 && fp[i + 3] == 0x00 && fp[i + 4] == 0x00 && fp[i + 5] == 0xE8) {
                        const int64_t nw = dec_rel32(fb + i + 5, fp + i + 6, 5);
                        if (nw > 0 && pe.IsTextRva(static_cast<uint32_t>(nw), 0x10u)) out.rva_hoi4_op_new = static_cast<uint32_t>(nw);
                    }
                    if (!out.rva_trade_item_ctor &&
                        fp[i] == 0x4C && fp[i + 1] == 0x8B && fp[i + 2] == 0xC3 &&
                        fp[i + 3] == 0x49 && fp[i + 4] == 0x8B && fp[i + 5] == 0xD4 &&
                        fp[i + 6] == 0x48 && fp[i + 7] == 0x8B && fp[i + 8] == 0xC8 && fp[i + 9] == 0xE8) {
                        const int64_t ct = dec_rel32(fb + i + 9, fp + i + 10, 5);
                        if (ct > 0 && pe.IsTextRva(static_cast<uint32_t>(ct), 0x20u)) out.rva_trade_item_ctor = static_cast<uint32_t>(ct);
                    }
                    // 49 63 CF 48 C1 E1 04 48 03 0B E8 <dtor> 41 8B D7 48 8B CB E8 <erase>
                    if (!out.rva_trade_entry_dtor &&
                        fp[i] == 0x49 && fp[i + 1] == 0x63 && fp[i + 2] == 0xCF &&
                        fp[i + 3] == 0x48 && fp[i + 4] == 0xC1 && fp[i + 5] == 0xE1 && fp[i + 6] == 0x04 &&
                        fp[i + 7] == 0x48 && fp[i + 8] == 0x03 && fp[i + 9] == 0x0B && fp[i + 10] == 0xE8 &&
                        fp[i + 15] == 0x41 && fp[i + 16] == 0x8B && fp[i + 17] == 0xD7 &&
                        fp[i + 18] == 0x48 && fp[i + 19] == 0x8B && fp[i + 20] == 0xCB && fp[i + 21] == 0xE8) {
                        const int64_t dt = dec_rel32(fb + i + 10, fp + i + 11, 5);
                        const int64_t er = dec_rel32(fb + i + 21, fp + i + 22, 5);
                        if (dt > 0 && pe.IsTextRva(static_cast<uint32_t>(dt), 0x20u)) out.rva_trade_entry_dtor = static_cast<uint32_t>(dt);
                        if (er > 0 && pe.IsTextRva(static_cast<uint32_t>(er), 0x20u)) out.rva_trade_arr_erase  = static_cast<uint32_t>(er);
                    }
                }
            }
        }
    }

    // rva_sparse_clear_arr (0x00F4A800) from ResetSparseData
    if (out.rva_reset_sparse_data) {
        const uint8_t* sp = pe.RvaToPtr(out.rva_reset_sparse_data, 0x70u);
        if (sp) {
            for (uint32_t i = 0x38; i + 5 <= 0x60u; ++i) {
                if (sp[i] == 0xE8) {
                    const int64_t d = dec_rel32(out.rva_reset_sparse_data + i, sp + i + 1, 5);
                    if (d > 0 && pe.IsTextRva(static_cast<uint32_t>(d), 0x20u)) {
                        out.rva_sparse_clear_arr = static_cast<uint32_t>(d);
                        break;
                    }
                }
            }
        }
    }

    // rva_supply_clear_b8 (0x00F4A830) & rva_supply_clear_2a8 (0x00A437A0) from ResetSupplyWork
    if (out.rva_reset_supply_work) {
        const uint8_t* rp = pe.RvaToPtr(out.rva_reset_supply_work, 0x90u);
        if (rp) {
            int call_idx = 0;
            for (uint32_t i = 0x10; i + 5 <= 0x88u; ++i) {
                if (rp[i] != 0xE8) continue;
                const int64_t d = dec_rel32(out.rva_reset_supply_work + i, rp + i + 1, 5);
                if (d <= 0 || !pe.IsTextRva(static_cast<uint32_t>(d), 0x20u)) continue;
                ++call_idx;
                if (call_idx == 2) out.rva_supply_clear_b8 = static_cast<uint32_t>(d);
                else if (call_idx == 3) { out.rva_supply_clear_2a8 = static_cast<uint32_t>(d); break; }
            }
        }
    }
}

void ResolveWave12And13Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto fn_size = [&](uint32_t rva) -> uint32_t {
        uint32_t b = 0, e = 0;
        if (!pe.LookupFunction(rva, b, e) || e <= b) return 0u;
        return e - b;
    };

    auto find_callers = [&](uint32_t target_rva) -> std::vector<uint32_t> {
        std::vector<uint32_t> callers;
        if (!target_rva || !pe.text.ptr) return callers;
        const uint8_t* t = pe.text.ptr;
        const uint32_t sz = pe.text.SpanSize();
        const uint32_t tv = pe.text.va;
        for (uint32_t i = 0; i + 5u <= sz; ++i) {
            if (t[i] != 0xE8u && t[i] != 0xE9u) continue;
            int32_t rel = 0;
            std::memcpy(&rel, t + i + 1u, 4);
            const int64_t dst = static_cast<int64_t>(tv + i + 5u) + rel;
            if (dst == static_cast<int64_t>(target_rva)) {
                const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
                if (root && std::find(callers.begin(), callers.end(), root) == callers.end()) {
                    callers.push_back(root);
                }
            }
        }
        return callers;
    };

    // 1. zlib 1.2.8 inflate (anchored via unique string "incorrect header check")
    out.rva_zlib_inflate = ResolveUniqueStringFn(pe, "incorrect header check", 23, false);
    if (out.rva_zlib_inflate) {
        std::vector<sig_engine::FnRef> refs;
        if (sig_engine::EnumerateFunctionRefs(pe, out.rva_zlib_inflate, refs, 16384u)) {
            for (const auto& r : refs) {
                if (r.kind != 1u || !r.target_rva) continue;
                const uint8_t* cp = pe.RvaToPtr(r.target_rva, 32u);
                if (!cp) continue;
                // crc32 stub: 48 85 D2 75 03 33 C0 C3 E9 <rel32> -> follow to crc32_little
                if (!out.rva_zlib_crc32_little &&
                    cp[0] == 0x48u && cp[1] == 0x85u && cp[2] == 0xD2u &&
                    cp[3] == 0x75u && cp[4] == 0x03u && cp[5] == 0x33u &&
                    cp[6] == 0xC0u && cp[7] == 0xC3u && cp[8] == 0xE9u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, cp + 9u, 4);
                    const int64_t little = static_cast<int64_t>(r.target_rva + 13u) + rel;
                    if (little > 0 && pe.IsTextRva(static_cast<uint32_t>(little), 32u)) {
                        out.rva_zlib_crc32_little = static_cast<uint32_t>(little);
                    }
                }
            }
        }

        // Callers of inflate -> CCompression::Decompress (500..1100B) -> inflateInit2_ & inflateEnd
        const auto inf_callers = find_callers(out.rva_zlib_inflate);
        for (uint32_t caller : inf_callers) {
            const uint32_t csz = fn_size(caller);
            if (csz < 450u || csz > 1100u) continue;
            std::vector<sig_engine::FnRef> crefs;
            if (!sig_engine::EnumerateFunctionRefs(pe, caller, crefs, csz)) continue;
            std::unordered_map<uint32_t, uint32_t> counts;
            uint32_t first_small = 0u;
            for (const auto& cr : crefs) {
                if (cr.kind != 1u || cr.target_rva == out.rva_zlib_inflate) continue;
                const uint32_t tsz = fn_size(cr.target_rva);
                if (!first_small && tsz >= 40u && tsz <= 110u) {
                    first_small = cr.target_rva;
                }
                ++counts[cr.target_rva];
            }
            uint32_t end_fn = 0u;
            for (const auto& kv : counts) {
                const uint32_t tsz = fn_size(kv.first);
                if (kv.second >= 2u && tsz >= 60u && tsz <= 150u) {
                    end_fn = kv.first;
                    break;
                }
            }
            if (first_small && end_fn) {
                out.rva_zlib_inflate_init2 = first_small;
                out.rva_zlib_inflate_end   = end_fn;
                break;
            }
        }
    }

    // 1b. inflateInit_ (sibling of inflateInit2_ checking version[0]=='1' && stream_size==0x58)
    if (out.rva_zlib_inflate_init2) {
        const uint32_t win_beg = out.rva_zlib_inflate_init2;
        const uint8_t* wp = pe.RvaToPtr(win_beg, 0x400u);
        if (wp) {
            for (uint32_t k = 0x20u; k + 12u <= 0x3F0u; ++k) {
                if (wp[k] == 0x80u && wp[k + 1u] == 0x3Au && wp[k + 2u] == 0x31u) {
                    for (uint32_t j = k + 3u; j < k + 16u && j + 4u <= 0x3F0u; ++j) {
                        if (wp[j] == 0x41u && wp[j + 1u] == 0x83u && wp[j + 2u] == 0xF8u && wp[j + 3u] == 0x58u) {
                            const uint32_t root = ResolveRootFunctionRva(pe, win_beg + k);
                            if (root && root != out.rva_zlib_inflate_init2) {
                                out.rva_zlib_inflate_init = root;
                                break;
                            }
                        }
                    }
                }
                if (out.rva_zlib_inflate_init) break;
            }
            // 1c. inflateReset (leaf sibling after inflateInit_, sets state->dmax = 0x8000 at [rcx+0x14])
            for (uint32_t k = 0x40u; k + 0x80u <= 0x3F0u; ++k) {
                if (wp[k] == 0x48u && wp[k + 1u] == 0x8Bu && wp[k + 2u] == 0xC1u &&
                    wp[k + 3u] == 0x48u && wp[k + 4u] == 0x85u && wp[k + 5u] == 0xC9u &&
                    ((wp[k + 6u] == 0x0Fu && wp[k + 7u] == 0x84u) || wp[k + 6u] == 0x74u)) {
                    for (uint32_t j = k + 0x40u; j + 7u <= k + 0x78u; ++j) {
                        if (wp[j] == 0xC7u && wp[j + 1u] == 0x41u && wp[j + 2u] == 0x14u &&
                            wp[j + 3u] == 0x00u && wp[j + 4u] == 0x80u && wp[j + 5u] == 0x00u && wp[j + 6u] == 0x00u) {
                            out.rva_zlib_inflate_reset = win_beg + k;
                            break;
                        }
                    }
                    if (out.rva_zlib_inflate_reset) break;
                }
            }
        }
    }

    // 2. Single-pass BatchByteAnchorScan for adler32 (cmp edx, 0xFFF1), deflateEnd (zlib state bitmask),
    // and MD5::transform (RFC-1321 K[0] = 0xD76AA478)!
    {
        static constexpr uint8_t kPatAdler[]  = { 0x81, 0xFA, 0xF1, 0x0F, 0x00, 0x00 }; // cmp edx, 0xFFF1 (unique!)
        static constexpr uint8_t kPatDefEnd[] = { 0x48, 0xBA, 0x01, 0x00, 0x00, 0x88, 0x00, 0x00, 0x02, 0x20 }; // zlib deflateEnd state bitmask
        static constexpr uint8_t kPatMd5K0[]  = { 0x81, 0xC2, 0x78, 0xA4, 0x6A, 0xD7 }; // add edx, 0xD76AA478 (unique!)
        sig_engine::ByteAnchorPattern bpats[3]{
            { 0u, kPatAdler,  static_cast<uint16_t>(sizeof(kPatAdler)),  4u },
            { 1u, kPatDefEnd, static_cast<uint16_t>(sizeof(kPatDefEnd)), 4u },
            { 2u, kPatMd5K0,  static_cast<uint16_t>(sizeof(kPatMd5K0)),  4u },
        };
        std::vector<std::vector<uint32_t>> bhits;
        sig_engine::BatchByteAnchorScan(pe, bpats, 3u, bhits);
        if (bhits.size() == 3u) {
            if (bhits[1].size() == 1u) out.rva_zlib_deflate_end = bhits[1][0];
            if (bhits[2].size() == 1u) out.rva_md5_transform    = bhits[2][0];
        }
        // adler32 is a frameless leaf (no .pdata entry), so find exact offset of kPatAdler in .text and step back to entry
        if (pe.text.ptr) {
            const uint8_t* t = pe.text.ptr;
            const uint32_t tsz = pe.text.SpanSize();
            for (uint32_t i = 0x20u; i + 6u <= tsz; ++i) {
                if (t[i] == 0x81u && t[i + 1u] == 0xFAu && t[i + 2u] == 0xF1u &&
                    t[i + 3u] == 0xFFu && t[i + 4u] == 0x00u && t[i + 5u] == 0x00u) {
                    // Entry is 0x18 bytes before cmp edx, 0xfff1: mov r9d, ecx (41 89 C9 or 44 8B C9)
                    if ((t[i - 0x18u] == 0x41u && t[i - 0x17u] == 0x89u && t[i - 0x16u] == 0xC9u) ||
                        (t[i - 0x18u] == 0x44u && t[i - 0x17u] == 0x8Bu && t[i - 0x16u] == 0xC9u)) {
                        out.rva_zlib_adler32 = pe.text.va + i - 0x18u;
                        break;
                    }
                }
            }
        }
    }

    // 3. From deflateEnd -> caller CCompression::Compress (500..1100B) -> deflateInit2_ & deflate & deflateReset
    if (out.rva_zlib_deflate_end) {
        const auto end_callers = find_callers(out.rva_zlib_deflate_end);
        for (uint32_t caller : end_callers) {
            const uint32_t csz = fn_size(caller);
            if (csz < 450u || csz > 1100u) continue;
            std::vector<sig_engine::FnRef> crefs;
            if (!sig_engine::EnumerateFunctionRefs(pe, caller, crefs, csz)) continue;
            std::unordered_map<uint32_t, uint32_t> counts;
            uint32_t first_init = 0u;
            for (const auto& cr : crefs) {
                if (cr.kind != 1u || cr.target_rva == out.rva_zlib_deflate_end) continue;
                const uint32_t tsz = fn_size(cr.target_rva);
                if (!first_init && tsz >= 50u && tsz <= 140u) {
                    first_init = cr.target_rva;
                }
                ++counts[cr.target_rva];
            }
            uint32_t def_fn = 0u;
            for (const auto& kv : counts) {
                if (kv.second < 2u) continue;
                const uint32_t tsz = fn_size(kv.first);
                if (tsz >= 70u && tsz <= 155u) { def_fn = kv.first; break; }
            }
            if (first_init && def_fn) {
                out.rva_zlib_deflate_init2 = first_init;
                out.rva_zlib_deflate       = def_fn;
                break;
            }
        }
    }
    // deflateReset sits right after deflateInit2_ and sets strm->data_type = Z_UNKNOWN (2): C7 41 48 02 00 00 00
    if (out.rva_zlib_deflate_init2) {
        const uint32_t win_beg = out.rva_zlib_deflate_init2;
        const uint8_t* wp = pe.RvaToPtr(win_beg, 0x500u);
        if (wp) {
            for (uint32_t k = 0x40u; k + 7u <= 0x4F0u; ++k) {
                if (wp[k] == 0xC7u && wp[k + 1u] == 0x41u && wp[k + 2u] == 0x48u &&
                    wp[k + 3u] == 0x02u && wp[k + 4u] == 0x00u && wp[k + 5u] == 0x00u && wp[k + 6u] == 0x00u) {
                    const uint32_t root = ResolveRootFunctionRva(pe, win_beg + k);
                    if (root && root != out.rva_zlib_deflate_init2) {
                        out.rva_zlib_deflate_reset = root;
                        break;
                    }
                }
            }
        }
    }

    // 4. MurmurHash3_stream (unique imm32 intersection: 0xCC9E2D51 & 0x1B873593 & 0xFADDAF14)
    {
        static constexpr uint32_t kImms[3] = { 0xCC9E2D51u, 0x1B873593u, 0xFADDAF14u };
        std::vector<std::vector<sig_engine::Imm32Hit>> ihits;
        sig_engine::BatchFindImm32InText(pe, kImms, 3u, ihits, 64u);
        if (ihits.size() == 3u) {
            for (const auto& h0 : ihits[0]) {
                const uint32_t f0 = ResolveRootFunctionRva(pe, h0.insn_rva);
                if (!f0) continue;
                bool has1 = false, has2 = false;
                for (const auto& h1 : ihits[1]) {
                    if (ResolveRootFunctionRva(pe, h1.insn_rva) == f0) { has1 = true; break; }
                }
                for (const auto& h2 : ihits[2]) {
                    if (ResolveRootFunctionRva(pe, h2.insn_rva) == f0) { has2 = true; break; }
                }
                if (has1 && has2) {
                    const uint32_t fsz = fn_size(f0);
                    if (fsz >= 200u && fsz <= 512u) {
                        out.rva_murmurhash3_stream = f0;
                        break;
                    }
                }
            }
        }
    }

    // 6. MP Transfer: CSendChunk::Execute ("CSendChunk Execute: chunk ") -> CTransfer::ReceiveChunk
    {
        out.rva_mp_send_chunk = ResolveUniqueStringFn(pe, "CSendChunk Execute: chunk ", 26, false);
        if (out.rva_mp_send_chunk) {
            std::vector<sig_engine::FnRef> refs;
            if (sig_engine::EnumerateFunctionRefs(pe, out.rva_mp_send_chunk, refs, 1024u)) {
                for (const auto& r : refs) {
                    if (r.kind != 1u) continue;
                    const uint32_t tsz = fn_size(r.target_rva);
                    if (tsz >= 800u && tsz <= 1600u) {
                        out.rva_mp_recv_chunk = r.target_rva;
                        break;
                    }
                }
            }
        }
    }

    // 7. Micro-JIT helpers from CScriptedValueFormula::Evaluate (0x0059A130)
    // First call = CScopeGuard::ctor (0x58A330), last call = CScopeGuard::dtor (0x58A740).
    if (out.rva_sv_formula_eval) {
        std::vector<sig_engine::FnRef> refs;
        if (sig_engine::EnumerateFunctionRefs(pe, out.rva_sv_formula_eval, refs, 1024u)) {
            uint32_t first_call = 0u, last_call = 0u;
            for (const auto& r : refs) {
                if (r.kind != 1u) continue;
                if (!first_call) first_call = r.target_rva;
                last_call = r.target_rva;
            }
            if (first_call && last_call && first_call != last_call &&
                first_call != out.rva_script_val_eval && last_call != out.rva_script_val_eval) {
                out.rva_sv_guard_ctor = first_call;
                out.rva_sv_guard_dtor = last_call;
            }
        }
    }

    {
        static constexpr uint8_t kPatBoolTrig[] = {
            0x48, 0x63, 0x41, 0x14, 0x4C, 0x8B, 0xF2, 0x48, 0x8B, 0xE9, 0x85, 0xC0, 0x7E, 0x35
        };
        static constexpr uint8_t kPatSortR16[] = {
            0x48, 0x8B, 0xC2, 0x41, 0x0F, 0xB6, 0xD9, 0x48, 0x2B, 0xC1, 0x49, 0x8B, 0xE8, 0x48,
            0x83, 0xE0, 0xF0, 0x48, 0x8B, 0xF2, 0x48, 0x8B, 0xF9, 0x48, 0x3D, 0x00, 0x02, 0x00
        };
        static constexpr uint8_t kPatGrowStr[] = {
            0x00, 0x0F, 0x57, 0xC0, 0xFF, 0xC9, 0x0F, 0x11, 0x00, 0x48, 0x89, 0x70, 0x10, 0x48,
            0xC7, 0x40, 0x18, 0x0F, 0x00, 0x00, 0x00, 0x40, 0x88, 0x30, 0x48, 0x8D
        };
        static constexpr uint8_t kPatFlipDir[] = {
            0x48, 0x83, 0xEC, 0x38, 0x83, 0xF9, 0x02, 0x75, 0x07, 0x33, 0xC0, 0x48, 0x83, 0xC4,
            0x38, 0xC3, 0x83, 0xF9, 0x01, 0x74, 0x65, 0x85, 0xC9, 0x75, 0x0A, 0xB8
        };
        static constexpr uint8_t kPatSupRst[] = {
            0x4D, 0x89, 0x2C, 0x0E, 0x48, 0x8B, 0x06, 0x48, 0x8B, 0x88, 0x38, 0x01, 0x00, 0x00,
            0x4E, 0x89, 0x6C, 0x31, 0x08, 0x48, 0x8B, 0x06, 0x48, 0x8B, 0x88, 0x38, 0x01, 0x00
        };
        static constexpr uint8_t kPatSupMrg[] = {
            0x41, 0x0F, 0xB7, 0x36, 0x48, 0x69, 0xEE, 0xD8, 0x00, 0x00, 0x00, 0x48, 0x03, 0xAF,
            0x38, 0x01, 0x00, 0x00, 0x48, 0x8B, 0xBF, 0x50, 0x01, 0x00, 0x00, 0x8B
        };
        static constexpr uint8_t kPatBlkOrd[] = {
            0x48, 0x8B, 0x0B, 0x81, 0x79, 0x08, 0x0A, 0x38, 0x00, 0x00, 0x75, 0x1E, 0x83, 0xFF,
            0x01, 0x75, 0x34, 0x48, 0x83, 0xC1, 0x14
        };
        static constexpr uint8_t kPatHashStr[] = {
            0x8B, 0x47, 0x20, 0x48, 0x03, 0xCE, 0x39, 0x41, 0x20
        };

        sig_engine::ByteAnchorPattern bp[8]{
            { 0u, kPatBoolTrig, static_cast<uint16_t>(sizeof(kPatBoolTrig)), 8u  },
            { 1u, kPatSortR16,  static_cast<uint16_t>(sizeof(kPatSortR16)),  4u  },
            { 2u, kPatGrowStr,  static_cast<uint16_t>(sizeof(kPatGrowStr)),  4u  },
            { 3u, kPatFlipDir,  static_cast<uint16_t>(sizeof(kPatFlipDir)),  4u  },
            { 4u, kPatSupRst,   static_cast<uint16_t>(sizeof(kPatSupRst)),   4u  },
            { 5u, kPatSupMrg,   static_cast<uint16_t>(sizeof(kPatSupMrg)),   4u  },
            { 6u, kPatBlkOrd,   static_cast<uint16_t>(sizeof(kPatBlkOrd)),   4u  },
            { 7u, kPatHashStr,  static_cast<uint16_t>(sizeof(kPatHashStr)),  32u },
        };
        std::vector<std::vector<uint32_t>> bh;
        sig_engine::BatchByteAnchorScan(pe, bp, 8u, bh);
        if (bh.size() == 8u) {
            // Distinguish AND / NOR / OR triggers by branch opcode + default return byte!
            for (uint32_t fn : bh[0]) {
                const uint32_t fsz = fn_size(fn);
                if (fsz < 100u || fsz > 180u) continue;
                const uint8_t* p = pe.RvaToPtr(fn, fsz);
                if (!p) continue;
                bool is_jnz = false, is_jz = false, def_one = false, def_zero = false;
                for (uint32_t k = 0x30u; k + 4u < fsz; ++k) {
                    if (p[k] == 0x84u && p[k + 1u] == 0xC0u) {
                        if (p[k + 2u] == 0x75u) is_jnz = true;
                        else if (p[k + 2u] == 0x74u && !is_jnz && !is_jz) is_jz = true;
                    }
                    if (p[k] == 0x7Cu && p[k + 1u] < 0xF0u) {
                        // loop back-edge `jl`; next instruction is default return (`B0 01` or `32 C0`)
                        if (p[k + 2u] == 0xB0u && p[k + 3u] == 0x01u) def_one = true;
                        else if (p[k + 2u] == 0x32u && p[k + 3u] == 0xC0u) def_zero = true;
                    }
                }
                if (is_jnz && def_one && !out.rva_and_trig_eval)      out.rva_and_trig_eval = fn;
                else if (is_jz && def_one && !out.rva_nor_trig_eval)  out.rva_nor_trig_eval = fn;
                else if (is_jz && def_zero && !out.rva_or_trig_eval)  out.rva_or_trig_eval  = fn;
            }
            if (bh[1].size() == 1u) out.rva_sort_render16   = bh[1][0];
            if (bh[2].size() == 1u) out.rva_grow_str_table  = bh[2][0];
            if (bh[3].size() == 1u) out.rva_flip_dir        = bh[3][0];
            if (bh[4].size() == 1u) out.rva_sup_par_reset   = bh[4][0];
            if (bh[5].size() == 1u) out.rva_sup_par_merge   = bh[5][0];
            if (bh[6].size() == 1u) out.rva_has_block_order = bh[6][0];
            // Collect all 241B FindByHashedString template twins (skip any different-sized non-twin!)
            out.find_hash_str_count = 0u;
            for (uint32_t fn : bh[7]) {
                const uint32_t fsz = fn_size(fn);
                if (fsz < 210u || fsz > 280u) continue;
                const uint8_t* p = pe.RvaToPtr(fn, fsz);
                if (!p) continue;
                // Confirm standard return: mov rax, [rax + rcx*8 + 8] (48 8B 44 C8 08)
                bool has_ret_idx = false;
                for (uint32_t k = fsz - 24u; k + 5u <= fsz; ++k) {
                    if (p[k] == 0x48u && p[k + 1u] == 0x8Bu && p[k + 2u] == 0x44u &&
                        p[k + 3u] == 0xC8u && p[k + 4u] == 0x08u) {
                        has_ret_idx = true;
                        break;
                    }
                }
                if (has_ret_idx && out.find_hash_str_count < kMaxFindHashStrSites) {
                    out.rva_find_hash_str[out.find_hash_str_count++] = fn;
                }
            }
        }
    }

    // 9. GetTokenString (0x025424A0) via unique string + dynamic decode of all 5 globals
    {
        out.rva_get_token_str = ResolveUniqueStringFn(
            pe, "Getting Lexer string of token that is not in the", 48, true);
        if (out.rva_get_token_str) {
            const uint32_t fsz = fn_size(out.rva_get_token_str);
            const uint8_t* p = pe.RvaToPtr(out.rva_get_token_str, fsz);
            if (p && fsz >= 120u) {
                uint32_t off = 0u;
                while (off < fsz) {
                    const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + off, fsz - off);
                    if (ins.len == 0u) { ++off; continue; }
                    if (ins.has_rip_rel && ins.disp_size == 4u) {
                        const int64_t tgt = static_cast<int64_t>(out.rva_get_token_str + off + ins.len) + ins.disp32;
                        const uint32_t t32 = (tgt > 0 && tgt < static_cast<int64_t>(pe.size_of_image))
                                                 ? static_cast<uint32_t>(tgt) : 0u;
                        if (t32) {
                            // 1st cmp byte ptr [rip+d], 0 -> init flag (80 3D ... 00)
                            if (!out.rva_tok_init_flag && p[off] == 0x80u && p[off + 1u] == 0x3Du) {
                                out.rva_tok_init_flag = t32;
                            }
                            // cmp ebx, dword ptr [rip+d] (3B 1D ...) -> max_idx
                            if (!out.rva_tok_max_idx && p[off] == 0x3Bu && p[off + 1u] == 0x1Du) {
                                out.rva_tok_max_idx = t32;
                            }
                            // lea rax, [rip+d] right before `add rsp, 0x30` (48 8D 05 ... 48 83 C4 30) -> empty_str
                            if (!out.rva_tok_empty_str && off + ins.len + 4u <= fsz &&
                                p[off] == 0x48u && p[off + 1u] == 0x8Du && p[off + 2u] == 0x05u &&
                                p[off + ins.len] == 0x48u && p[off + ins.len + 1u] == 0x83u &&
                                p[off + ins.len + 2u] == 0xC4u && p[off + ins.len + 3u] == 0x30u) {
                                out.rva_tok_empty_str = t32;
                            }
                            // add rbx, qword ptr [rip+d] (48 03 1D ...) -> str_table
                            if (!out.rva_tok_str_table && p[off] == 0x48u && p[off + 1u] == 0x03u && p[off + 2u] == 0x1Du) {
                                out.rva_tok_str_table = t32;
                            }
                            // lea rcx, [rip+d] right before lock acquire/release call (48 8D 0D ... E8) -> rwlock
                            if (!out.rva_tok_rwlock && off + ins.len < fsz &&
                                p[off] == 0x48u && p[off + 1u] == 0x8Du && p[off + 2u] == 0x0Du &&
                                p[off + ins.len] == 0xE8u && pe.IsDataRva(t32, 8u)) {
                                out.rva_tok_rwlock = t32;
                            }
                        }
                    }
                    off += ins.len;
                }
            }
        }
    }

    // 10. Extract InsertRange #1 & #2 from SupplyParallelMerge (0x00F50BE0)
    if (out.rva_sup_par_merge) {
        const uint8_t* p = pe.RvaToPtr(out.rva_sup_par_merge, 0x1A0u);
        if (p) {
            uint32_t call_idx = 0u;
            for (uint32_t off = 0x50u; off + 5u <= 0x180u; ++off) {
                if (p[off] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + off + 1u, 4);
                    const int64_t dst = static_cast<int64_t>(out.rva_sup_par_merge + off + 5u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 16u)) {
                        ++call_idx;
                        // Call 1 = get_supply_node (0xF43B80), Call 2 = arr_ins1 (0x3201B0), Call 3 = arr_ins2 (0x18E790)
                        if (call_idx == 2u) out.rva_sup_arr_ins1 = static_cast<uint32_t>(dst);
                        else if (call_idx == 3u) { out.rva_sup_arr_ins2 = static_cast<uint32_t>(dst); break; }
                    }
                }
            }
        }
    }
}

// 100% 0-RVA semantic resolution anchored via "PEACE_TREATY_THREAT", " NewController:",
// rva_sparse_remove_all (0x00D584A0), and rva_score_eval (0x019DC560).
void ResolveWave15Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto fn_size = [&](uint32_t rva) -> uint32_t {
        uint32_t b = 0, e = 0;
        return (rva && pe.LookupFunction(rva, b, e) && b == rva) ? (e - b) : 0u;
    };

    // 1. CPeaceConference::ApplyTreaty ("PEACE_TREATY_THREAT") & CState::SetController (" NewController:")
    out.rva_peace_apply_treaty = ResolveUniqueStringFn(pe, "PEACE_TREATY_THREAT", 20, false);
    out.rva_state_set_ctrl     = ResolveUniqueStringFn(pe, " NewController:", 16, true);

    // 2. From ApplyTreaty -> Peace_ReturnOccupiedStates (called >=5x, 120..280B) & Peace_OnActions (last 1500..3000B callee)
    if (out.rva_peace_apply_treaty) {
        const uint32_t sz = fn_size(out.rva_peace_apply_treaty);
        std::vector<sig_engine::FnRef> refs;
        if (sz >= 1000u && sig_engine::EnumerateFunctionRefs(pe, out.rva_peace_apply_treaty, refs, sz)) {
            std::unordered_map<uint32_t, uint32_t> counts;
            uint32_t last_large_callee = 0u;
            for (const auto& r : refs) {
                if (r.kind != 1u || !pe.IsTextRva(r.target_rva, 16u)) continue;
                ++counts[r.target_rva];
                const uint32_t csz = fn_size(r.target_rva);
                if (csz >= 1500u && csz <= 3000u) {
                    last_large_callee = r.target_rva;
                }
            }
            out.rva_peace_on_actions = last_large_callee;

            for (const auto& kv : counts) {
                if (kv.second < 5u) continue;
                const uint32_t csz = fn_size(kv.first);
                if (csz < 120u || csz > 280u) continue;
                std::vector<sig_engine::FnRef> srefs;
                if (!sig_engine::EnumerateFunctionRefs(pe, kv.first, srefs, csz)) continue;
                bool calls_ctry = false;
                uint32_t other_callee = 0u;
                for (const auto& sr : srefs) {
                    if (sr.kind != 1u || !pe.IsTextRva(sr.target_rva, 16u)) continue;
                    if (sr.target_rva == out.rva_tag_get_country) calls_ctry = true;
                    else other_callee = sr.target_rva;
                }
                if (calls_ctry && other_callee) {
                    out.rva_peace_return_occ = kv.first;
                    out.rva_state_return_occ = other_callee;
                    break;
                }
            }
        }
    }

    // 3. From CState::ReturnOccupiedProvinces -> CProvince::SetController (>2500B) -> CEnemiesArea::RebuildDirtyAreas
    uint32_t rva_prov_set_ctrl = 0u;
    if (out.rva_state_return_occ) {
        // CState::ReturnOccupiedProvinces is shrink-wrapped (primary .pdata = 26B), so scan 0x120B directly.
        const uint8_t* p = pe.RvaToPtr(out.rva_state_return_occ, 0x120u);
        if (p) {
            for (uint32_t off = 0; off + 5u <= 0x120u; ++off) {
                if (p[off] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + off + 1u, 4);
                    const int64_t dst = static_cast<int64_t>(out.rva_state_return_occ + off + 5u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 16u)) {
                        const uint32_t dsz = fn_size(static_cast<uint32_t>(dst));
                        if (dsz >= 2500u && dsz <= 6000u) {
                            rva_prov_set_ctrl = static_cast<uint32_t>(dst);
                            break;
                        }
                    }
                }
            }
        }
    }
    if (rva_prov_set_ctrl && out.rva_sparse_remove_all) {
        const uint32_t psz = fn_size(rva_prov_set_ctrl);
        std::vector<sig_engine::FnRef> prefs;
        if (psz >= 2500u && sig_engine::EnumerateFunctionRefs(pe, rva_prov_set_ctrl, prefs, psz)) {
            for (const auto& pr : prefs) {
                if (pr.kind != 1u || !pe.IsTextRva(pr.target_rva, 16u)) continue;
                const uint32_t csz = fn_size(pr.target_rva);
                if (csz < 400u || csz > 1200u) continue;
                std::vector<sig_engine::FnRef> crefs;
                if (!sig_engine::EnumerateFunctionRefs(pe, pr.target_rva, crefs, csz)) continue;
                for (const auto& cr : crefs) {
                    if (cr.kind == 1u && cr.target_rva == out.rva_sparse_remove_all) {
                        out.rva_enemies_rebuild_dty = pr.target_rva;
                        break;
                    }
                }
                if (out.rva_enemies_rebuild_dty) break;
            }
        }
    }

    // 4. From CEnemiesArea::RebuildDirtyAreas -> CEnemiesArea::RegisterProvinces (0x00D5BB80) & arr8_push_back (0x00121DF0)
    if (out.rva_enemies_rebuild_dty) {
        const uint32_t rsz = fn_size(out.rva_enemies_rebuild_dty);
        std::vector<sig_engine::FnRef> rrefs;
        if (rsz >= 400u && sig_engine::EnumerateFunctionRefs(pe, out.rva_enemies_rebuild_dty, rrefs, rsz)) {
            for (const auto& rr : rrefs) {
                if (rr.kind != 1u || !pe.IsTextRva(rr.target_rva, 32u)) continue;
                const uint8_t* ep = pe.RvaToPtr(rr.target_rva, 32u);
                if (!ep) continue;
                // Entry: mov r11, rsp (4C 8B DC) ... cmp dword ptr [rax+0x584], ecx (39 88 84 05 00 00)
                if (ep[0] == 0x4Cu && ep[1] == 0x8Bu && ep[2] == 0xDCu) {
                    bool has_cmp584 = false;
                    for (uint32_t k = 8u; k + 6u <= 32u; ++k) {
                        if (ep[k] == 0x39u && ep[k + 1u] == 0x88u &&
                            ep[k + 2u] == 0x84u && ep[k + 3u] == 0x05u &&
                            ep[k + 4u] == 0x00u && ep[k + 5u] == 0x00u) {
                            has_cmp584 = true;
                            break;
                        }
                    }
                    if (has_cmp584) {
                        out.rva_enemies_reg_provs = rr.target_rva;
                        break;
                    }
                }
            }
        }
    }
    if (out.rva_enemies_reg_provs) {
        const uint8_t* rp = pe.RvaToPtr(out.rva_enemies_reg_provs, 0x100u);
        if (rp) {
            for (uint32_t off = 0x40u; off + 5u <= 0xE0u; ++off) {
                if (rp[off] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, rp + off + 1u, 4);
                    const int64_t dst = static_cast<int64_t>(out.rva_enemies_reg_provs + off + 5u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 16u) &&
                        static_cast<uint32_t>(dst) != out.rva_tag_get_index) {
                        out.rva_arr8_push_back = static_cast<uint32_t>(dst);
                        break;
                    }
                }
            }
        }
    }

    // 5. SupplyParallelScoreAccum (0x00F50AB0): caller of rva_score_eval (0x019DC560) with lock xadd + imul 0xD8!
    if (out.rva_score_eval && pe.text.ptr && pe.text.SpanSize() > 16u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();
        for (uint32_t i = 0; i + 5u <= tsz; ++i) {
            if (t[i] != 0xE8u) continue;
            int32_t rel = 0;
            std::memcpy(&rel, t + i + 1u, 4);
            if (static_cast<int64_t>(pe.text.va + i + 5u) + rel != static_cast<int64_t>(out.rva_score_eval)) continue;
            const uint32_t caller = ResolveRootFunctionRva(pe, pe.text.va + i);
            if (!caller) continue;
            // Shrink-wrapped parallel task (primary .pdata = 41B, full body ~0x125B): scan 0x130B from root!
            const uint32_t scan_len = 0x130u;
            const uint8_t* cp = pe.RvaToPtr(caller, scan_len);
            if (!cp) continue;
            bool has_lock_xadd = false;
            bool has_imul_d8   = false;
            for (uint32_t k = 0; k + 6u <= scan_len; ++k) {
                if (cp[k] == 0xF0u && ((cp[k + 1u] == 0x41u && cp[k + 2u] == 0x0Fu && cp[k + 3u] == 0xC1u) ||
                                       (cp[k + 1u] == 0x0Fu && cp[k + 2u] == 0xC1u))) {
                    has_lock_xadd = true;
                }
                if (cp[k] == 0x69u &&
                    cp[k + 2u] == 0xD8u && cp[k + 3u] == 0x00u && cp[k + 4u] == 0x00u && cp[k + 5u] == 0x00u) {
                    has_imul_d8 = true;
                }
            }
            if (has_lock_xadd && has_imul_d8) {
                out.rva_sup_par_score_accum = caller;
                break;
            }
        }
    }
}

// 100% 0-RVA semantic resolution anchored via unique strings & call-graph invariants.
void ResolveWave16And17Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto fn_size = [&](uint32_t rva) -> uint32_t {
        uint32_t b = 0, e = 0;
        return (rva && pe.LookupFunction(rva, b, e) && b == rva) ? (e - b) : 0u;
    };

    out.rva_state_get_res_amt = ResolveUniqueStringFn(pe, "RESOURCES_ADDITIONAL_TOOLTIP", 29, false);
    if (out.rva_state_get_res_amt && out.rva_modifier_get_value) {
        const uint32_t sz = fn_size(out.rva_state_get_res_amt);
        const uint8_t* p = pe.RvaToPtr(out.rva_state_get_res_amt, sz);
        if (p && sz >= 0x400u) {
            for (uint32_t off = 0x200u; off + 20u <= sz; ++off) {
                // Pattern: 41 B8 <imm32> (mov r8d, imm32) ... E8 <rel32 to rva_modifier_get_value>
                if (p[off] == 0x41u && p[off + 1u] == 0xB8u && p[off + 4u] == 0x00u && p[off + 5u] == 0x00u) {
                    uint32_t imm = 0u;
                    std::memcpy(&imm, p + off + 2u, 4u);
                    for (uint32_t k = 6u; k <= 20u && off + k + 5u <= sz; ++k) {
                        if (p[off + k] == 0xE8u) {
                            int32_t rel = 0;
                            std::memcpy(&rel, p + off + k + 1u, 4u);
                            if (static_cast<int64_t>(out.rva_state_get_res_amt + off + k + 5u) + rel ==
                                static_cast<int64_t>(out.rva_modifier_get_value)) {
                                out.mod_local_res_factor_id = imm;
                                break;
                            }
                        }
                    }
                    if (out.mod_local_res_factor_id) break;
                }
            }
        }
    }

    out.rva_sup_naval_rail = ResolveUniqueStringFn(pe, "Naval base province without sea province", 41, false);
    if (out.rva_sup_naval_rail) {
        const uint32_t sz = fn_size(out.rva_sup_naval_rail);
        const uint8_t* p = pe.RvaToPtr(out.rva_sup_naval_rail, sz);
        if (p && sz >= 0x1200u) {
            uint32_t found = 0u;
            for (uint32_t off = 0x100u; off + 10u <= sz && found < 3u; ++off) {
                // Site 1 (7B): 49 0F BF C7 66 F3 AB (movsx rax, r15w; rep stosw)
                if (p[off] == 0x49u && p[off + 1u] == 0x0Fu && p[off + 2u] == 0xBFu && p[off + 3u] == 0xC7u &&
                    p[off + 4u] == 0x66u && p[off + 5u] == 0xF3u && p[off + 6u] == 0xABu) {
                    out.rva_sup_erms_site[found] = out.rva_sup_naval_rail + off;
                    out.erms_site_len[found]     = 7u;
                    ++found;
                    off += 6u;
                }
                // Site 2 (10B): 49 0F BF C6 49 8B FD 66 F3 AB (movsx rax, r14w; mov rdi, r13; rep stosw)
                else if (p[off] == 0x49u && p[off + 1u] == 0x0Fu && p[off + 2u] == 0xBFu && p[off + 3u] == 0xC6u &&
                         p[off + 4u] == 0x49u && p[off + 5u] == 0x8Bu && p[off + 6u] == 0xFDu &&
                         p[off + 7u] == 0x66u && p[off + 8u] == 0xF3u && p[off + 9u] == 0xABu) {
                    out.rva_sup_erms_site[found] = out.rva_sup_naval_rail + off;
                    out.erms_site_len[found]     = 10u;
                    ++found;
                    off += 9u;
                }
                // Site 3 (7B): 49 0F BF C6 66 F3 AB (movsx rax, r14w; rep stosw)
                else if (p[off] == 0x49u && p[off + 1u] == 0x0Fu && p[off + 2u] == 0xBFu && p[off + 3u] == 0xC6u &&
                         p[off + 4u] == 0x66u && p[off + 5u] == 0xF3u && p[off + 6u] == 0xABu) {
                    out.rva_sup_erms_site[found] = out.rva_sup_naval_rail + off;
                    out.erms_site_len[found]     = 7u;
                    ++found;
                    off += 6u;
                }
            }
        }
    }

    if (const uint32_t adj_str_rva = pe.FindUniqueStringRdata("adjacency.tick", 15)) {
        std::vector<std::vector<sig_engine::RipXrefHit>> ahits;
        sig_engine::BatchFindRipXrefs(pe, &adj_str_rva, 1, ahits);
        if (!ahits.empty()) {
            for (const auto& h : ahits[0]) {
                const uint32_t fn = ResolveRootFunctionRva(pe, h.insn_rva);
                if (!fn) continue;
                const uint32_t sz = fn_size(fn);
                std::vector<sig_engine::FnRef> refs;
                if (sz < 600u || !sig_engine::EnumerateFunctionRefs(pe, fn, refs, sz)) continue;
                std::vector<uint32_t> calls;
                for (const auto& r : refs) {
                    if (r.kind == 1u && pe.IsTextRva(r.target_rva, 16u)) {
                        calls.push_back(r.target_rva);
                    }
                }
                // Exact call sequence in 0x00D0B200
                // [0]=0xE94800 (get_edge), [1]=0x15E67A0 (can_pass_a), [2]=tag_get_country, [3]=0x7426C0 (get_strat_navy),
                // [4]=assert, [5]=0x108D630 (check_sea_1), [6]=0x108D630, [7]=0x108D1B0 (check_sea_2), [8]=0x108D1B0,
                // [9]=prof_start, [10]=0xE9D300 (check_rule), [11]=0x15E67D0 (can_pass_b)
                if (calls.size() >= 12u && calls[2] == out.rva_tag_get_country &&
                    calls[5] == calls[6] && calls[7] == calls[8]) {
                    out.rva_can_naval_sup_adj  = fn;
                    out.rva_adj_get_edge       = calls[0];
                    out.rva_adj_can_pass_a     = calls[1];
                    out.rva_adj_get_strat_navy = calls[3];
                    out.rva_adj_check_sea_1    = calls[5];
                    out.rva_adj_check_sea_2    = calls[7];
                    out.rva_adj_check_rule     = calls[10];
                    out.rva_adj_can_pass_b     = calls[11];
                    break;
                }
            }
        }
    }

    // 4. Heap32::SiftDown from "Unknown node type" (HeapPath4 0x01AA2EB0)
    const uint32_t rva_heap_path4 = ResolveUniqueStringFn(pe, "Unknown node type", 18, false);
    if (rva_heap_path4) {
        const uint32_t hsz = fn_size(rva_heap_path4);
        std::vector<sig_engine::FnRef> hrefs;
        if (hsz >= 2000u && sig_engine::EnumerateFunctionRefs(pe, rva_heap_path4, hrefs, hsz)) {
            for (const auto& hr : hrefs) {
                if (hr.kind != 1u || !pe.IsTextRva(hr.target_rva, 128u)) continue;
                const uint8_t* ep = pe.RvaToPtr(hr.target_rva, 128u);
                if (!ep) continue;
                bool has_lea_2x1 = false, has_shl5 = false;
                for (uint32_t k = 0; k + 8u <= 128u; ++k) {
                    // lea ebx, [r10*2 + 1] (42 8D 1C 55 01 00 00 00)
                    if (ep[k] == 0x42u && ep[k + 1u] == 0x8Du && ep[k + 2u] == 0x1Cu &&
                        ep[k + 3u] == 0x55u && ep[k + 4u] == 0x01u && ep[k + 5u] == 0x00u &&
                        ep[k + 6u] == 0x00u && ep[k + 7u] == 0x00u) has_lea_2x1 = true;
                    // shl r8, 5 (49 C1 E0 05)
                    if (ep[k] == 0x49u && ep[k + 1u] == 0xC1u && ep[k + 2u] == 0xE0u &&
                        ep[k + 3u] == 0x05u) has_shl5 = true;
                }
                if (has_lea_2x1 && has_shl5) {
                    out.rva_heap32_sift_down = hr.target_rva;
                    break;
                }
            }
        }
    }

    if (pe.text.ptr && pe.text.SpanSize() > 64u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();
        for (uint32_t i = 0; i + 16u <= tsz; ++i) {
            // SupplyScoreEmplace16 (0x0129A290)
            if (!out.rva_sup_score_emplace16 &&
                t[i] == 0x48u && t[i + 1u] == 0x89u && t[i + 2u] == 0x6Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x18u &&
                t[i + 5u] == 0x56u && t[i + 6u] == 0x41u && t[i + 7u] == 0x56u && t[i + 8u] == 0x41u && t[i + 9u] == 0x57u &&
                t[i + 10u] == 0x48u && t[i + 11u] == 0x83u && t[i + 12u] == 0xECu && t[i + 13u] == 0x20u &&
                i + 0x100u <= tsz) {
                bool has_shl4 = false, has_movw = false;
                for (uint32_t k = 0x90u; k + 4u <= 0x100u; ++k) {
                    if (t[i + k] == 0x49u && t[i + k + 1u] == 0xC1u && t[i + k + 2u] == 0xE0u && t[i + k + 3u] == 0x04u)
                        has_shl4 = true;
                    if (t[i + k] == 0x66u && t[i + k + 1u] == 0x41u && t[i + k + 2u] == 0x89u && t[i + k + 3u] == 0x08u)
                        has_movw = true;
                }
                if (has_shl4 && has_movw) {
                    out.rva_sup_score_emplace16 = pe.text.va + i;
                }
            }

            if (t[i] != 0xE8u) continue;
            int32_t rel = 0;
            std::memcpy(&rel, t + i + 1u, 4u);
            const int64_t dst64 = static_cast<int64_t>(pe.text.va + i + 5u) + rel;
            if (dst64 <= 0) continue;
            const uint32_t dst = static_cast<uint32_t>(dst64);

            // StateResourceExportCalc (0x00D0DE80) — caller of rva_state_res_output + rva_state_ctrl_match
            if (!out.rva_state_res_export && out.rva_state_res_output && dst == out.rva_state_res_output) {
                const uint32_t caller = ResolveRootFunctionRva(pe, pe.text.va + i);
                const uint32_t csz = fn_size(caller);
                if (csz >= 250u && csz <= 500u) {
                    std::vector<sig_engine::FnRef> crefs;
                    if (sig_engine::EnumerateFunctionRefs(pe, caller, crefs, csz)) {
                        bool has_ctrl = false;
                        uint32_t prev_call = 0u, extra_fn = 0u;
                        for (const auto& cr : crefs) {
                            if (cr.kind != 1u) continue;
                            if (cr.target_rva == out.rva_state_ctrl_match) has_ctrl = true;
                            if (cr.target_rva == out.rva_state_res_output && prev_call != out.rva_state_ctrl_match) {
                                extra_fn = prev_call;
                            }
                            prev_call = cr.target_rva;
                        }
                        if (has_ctrl && extra_fn) {
                            out.rva_state_res_export   = caller;
                            out.rva_state_extra_res_fn = extra_fn;
                        }
                    }
                }
            }

            // FixedSqrtWrapper (0x025767D0) — caller of rva_fixed_sqrt with 0x2710 & 0xB2D05E00
            if (!out.rva_fixed_sqrt_wrap && out.rva_fixed_sqrt && dst == out.rva_fixed_sqrt) {
                const uint32_t caller = ResolveRootFunctionRva(pe, pe.text.va + i);
                const uint32_t csz = fn_size(caller);
                if (csz >= 180u && csz <= 320u) {
                    const uint8_t* cp = pe.RvaToPtr(caller, csz);
                    if (cp) {
                        bool has_10k = false, has_3b = false;
                        for (uint32_t k = 0; k + 4u <= csz; ++k) {
                            if (cp[k] == 0x10u && cp[k + 1u] == 0x27u && cp[k + 2u] == 0x00u && cp[k + 3u] == 0x00u) has_10k = true;
                            if (cp[k] == 0x00u && cp[k + 1u] == 0x5Eu && cp[k + 2u] == 0xD0u && cp[k + 3u] == 0xB2u) has_3b = true;
                        }
                        if (has_10k && has_3b) {
                            out.rva_fixed_sqrt_wrap = caller;
                        }
                    }
                }
            }

            // CanPassStateOwner (0x00D0B5D0) — 700..950B caller of rva_tag_is_same (2x) + rva_tag_get_index (4x)
            if (!out.rva_can_pass_state_own && out.rva_tag_is_same && dst == out.rva_tag_is_same) {
                const uint32_t caller = ResolveRootFunctionRva(pe, pe.text.va + i);
                const uint32_t csz = fn_size(caller);
                if (csz >= 700u && csz <= 950u) {
                    std::vector<sig_engine::FnRef> crefs;
                    if (sig_engine::EnumerateFunctionRefs(pe, caller, crefs, csz)) {
                        uint32_t n_same = 0u, n_idx = 0u;
                        bool has_tail_cmp2f8 = false;
                        for (const auto& cr : crefs) {
                            if (cr.kind != 1u) continue;
                            if (cr.target_rva == out.rva_tag_is_same) ++n_same;
                            else if (cr.target_rva == out.rva_tag_get_index) ++n_idx;
                            else if (pe.IsTextRva(cr.target_rva, 12u)) {
                                const uint8_t* tp = pe.RvaToPtr(cr.target_rva, 12u);
                                // cmp qword ptr [rcx+0x2f8], 0; setne al; ret (48 83 B9 F8 02 00 00 00 0F 95 C0 C3)
                                if (tp && tp[0] == 0x48u && tp[1] == 0x83u && tp[2] == 0xB9u &&
                                    tp[3] == 0xF8u && tp[4] == 0x02u && tp[5] == 0x00u && tp[6] == 0x00u &&
                                    tp[7] == 0x00u && tp[8] == 0x0Fu && tp[9] == 0x95u && tp[10] == 0xC0u && tp[11] == 0xC3u) {
                                    has_tail_cmp2f8 = true;
                                }
                            }
                        }
                        if (n_same == 2u && n_idx == 4u && has_tail_cmp2f8) {
                            out.rva_can_pass_state_own = caller;
                        }
                    }
                }
            }
        }

        // 6. From rva_fixed_sqrt_wrap -> CFixedPoint::Sqrt(int32) (0x025768B0) -> CMap::GetDistance (0x00AB3DE0)
        uint32_t rva_sqrt_int32 = 0u;
        if (out.rva_fixed_sqrt_wrap) {
            for (uint32_t i = 0; i + 5u <= tsz; ++i) {
                if (t[i] != 0xE8u) continue;
                int32_t rel = 0;
                std::memcpy(&rel, t + i + 1u, 4u);
                if (static_cast<int64_t>(pe.text.va + i + 5u) + rel != static_cast<int64_t>(out.rva_fixed_sqrt_wrap)) continue;
                const uint32_t caller = ResolveRootFunctionRva(pe, pe.text.va + i);
                const uint32_t csz = fn_size(caller);
                if (csz >= 80u && csz <= 200u) {
                    const uint8_t* cp = pe.RvaToPtr(caller, csz);
                    if (cp) {
                        for (uint32_t k = 0; k + 4u <= csz; ++k) {
                            if (cp[k] == 0x00u && cp[k + 1u] == 0x00u && cp[k + 2u] == 0xE0u && cp[k + 3u] == 0xFFu) {
                                rva_sqrt_int32 = caller;
                                break;
                            }
                        }
                    }
                }
                if (rva_sqrt_int32) break;
            }
        }
        if (rva_sqrt_int32) {
            for (uint32_t i = 0; i + 5u <= tsz; ++i) {
                if (t[i] != 0xE8u) continue;
                int32_t rel = 0;
                std::memcpy(&rel, t + i + 1u, 4u);
                if (static_cast<int64_t>(pe.text.va + i + 5u) + rel != static_cast<int64_t>(rva_sqrt_int32)) continue;
                const uint32_t caller = ResolveRootFunctionRva(pe, pe.text.va + i);
                const uint32_t csz = fn_size(caller);
                if (csz >= 160u && csz <= 280u) {
                    const uint8_t* cp = pe.RvaToPtr(caller, csz);
                    if (cp) {
                        bool has_im1 = false, has_im2 = false;
                        for (uint32_t k = 0; k + 4u <= csz; ++k) {
                            if (cp[k] == 0x45u && cp[k + 1u] == 0x0Fu && cp[k + 2u] == 0xAFu && cp[k + 3u] == 0xD2u) has_im1 = true;
                            if (cp[k] == 0x45u && cp[k + 1u] == 0x0Fu && cp[k + 2u] == 0xAFu && cp[k + 3u] == 0xC0u) has_im2 = true;
                        }
                        if (has_im1 && has_im2) {
                            out.rva_map_get_dist = caller;
                            break;
                        }
                    }
                }
            }
        }
    }
}

void ResolveWave18And19Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto fn_size = [&](uint32_t fn_rva) -> uint32_t {
        uint32_t b = 0, e = 0;
        if (fn_rva && pe.LookupFunction(fn_rva, b, e) && e > b) return e - b;
        return 0u;
    };

    // 1. Extract ally_rel_type_id (0x30D1) from 0x00D8A830 called by rva_is_allied_slow
    if (out.rva_is_allied_slow) {
        const uint32_t sz = fn_size(out.rva_is_allied_slow);
        std::vector<sig_engine::FnRef> refs;
        if (sz >= 150u && sig_engine::EnumerateFunctionRefs(pe, out.rva_is_allied_slow, refs, sz)) {
            for (const auto& r : refs) {
                if (r.kind != 1u || r.target_rva == out.rva_tag_get_country) continue;
                const uint32_t csz = fn_size(r.target_rva);
                if (csz >= 60u && csz <= 96u) {
                    const uint8_t* p = pe.RvaToPtr(r.target_rva, csz);
                    if (p) {
                        for (uint32_t k = 0; k + 7u <= csz; ++k) {
                            // 81 78 08 <imm32> (cmp dword ptr [rax + 8], imm32)
                            if (p[k] == 0x81u && p[k + 1u] == 0x78u && p[k + 2u] == 0x08u) {
                                uint32_t imm = 0u;
                                std::memcpy(&imm, p + k + 3u, 4u);
                                if (imm != 0u) {
                                    out.ally_rel_type_id = imm;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (out.ally_rel_type_id) break;
            }
        }
    }

    if (out.rva_script_val_eval && out.rva_var_map_find) {
        const uint32_t sz = fn_size(out.rva_script_val_eval);
        std::vector<sig_engine::FnRef> refs;
        if (sz >= 1200u && sig_engine::EnumerateFunctionRefs(pe, out.rva_script_val_eval, refs, sz)) {
            uint32_t prev_call = 0u;
            for (const auto& r : refs) {
                if (r.kind != 1u || !pe.IsTextRva(r.target_rva, 32u)) continue;
                const uint32_t csz = fn_size(r.target_rva);
                if (!out.rva_varmap_has_var && csz >= 32u && csz <= 64u) {
                    const uint8_t* p = pe.RvaToPtr(r.target_rva, csz);
                    if (p) {
                        bool calls_find = false, has_cmp_ff = false;
                        for (uint32_t k = 0; k + 5u <= csz; ++k) {
                            if (p[k] == 0xE8u) {
                                int32_t rel = 0;
                                std::memcpy(&rel, p + k + 1u, 4u);
                                if (static_cast<int64_t>(r.target_rva + k + 5u) + rel ==
                                    static_cast<int64_t>(out.rva_var_map_find)) calls_find = true;
                            }
                            if (p[k] == 0x80u && p[k + 1u] == 0x79u && p[k + 2u] == 0x04u && p[k + 3u] == 0xFFu)
                                has_cmp_ff = true;
                        }
                        if (calls_find && has_cmp_ff) {
                            out.rva_varmap_has_var = r.target_rva;
                            out.rva_get_temp_varmap = prev_call;
                        }
                    }
                }
                if (!out.rva_varmap_get_var && csz >= 80u && csz <= 140u) {
                    const uint8_t* p = pe.RvaToPtr(r.target_rva, csz);
                    if (p) {
                        bool calls_find = false, has_add28 = false;
                        for (uint32_t k = 0; k + 5u <= csz; ++k) {
                            if (p[k] == 0xE8u) {
                                int32_t rel = 0;
                                std::memcpy(&rel, p + k + 1u, 4u);
                                if (static_cast<int64_t>(r.target_rva + k + 5u) + rel ==
                                    static_cast<int64_t>(out.rva_var_map_find)) calls_find = true;
                            }
                            if (p[k] == 0x48u && p[k + 1u] == 0x83u && p[k + 2u] == 0xC0u && p[k + 3u] == 0x28u)
                                has_add28 = true;
                        }
                        if (calls_find && has_add28) {
                            out.rva_varmap_get_var = r.target_rva;
                        }
                    }
                }
                prev_call = r.target_rva;
            }
        }
    }

    // 3. HeapPath4 RH160::TryEmplace (0x01AA1DB0) from "Unknown node type" (HeapPath4 0x01AA2EB0)
    if (const uint32_t rva_heap_path4 = ResolveUniqueStringFn(pe, "Unknown node type", 18, false)) {
        const uint32_t hsz = fn_size(rva_heap_path4);
        std::vector<sig_engine::FnRef> hrefs;
        if (hsz >= 2000u && sig_engine::EnumerateFunctionRefs(pe, rva_heap_path4, hrefs, hsz)) {
            for (const auto& hr : hrefs) {
                if (hr.kind != 1u || !pe.IsTextRva(hr.target_rva, 160u)) continue;
                const uint32_t csz = fn_size(hr.target_rva);
                if (csz < 400u || csz > 900u) continue;
                const uint8_t* ep = pe.RvaToPtr(hr.target_rva, 160u);
                if (!ep) continue;
                bool has_add_a0 = false, has_divss = false;
                for (uint32_t k = 0; k + 7u <= 160u; ++k) {
                    if (ep[k] == 0x48u && ep[k + 1u] == 0x81u && ep[k + 2u] == 0xC3u &&
                        ep[k + 3u] == 0xA0u && ep[k + 4u] == 0x00u && ep[k + 5u] == 0x00u && ep[k + 6u] == 0x00u)
                        has_add_a0 = true;
                    if (ep[k] == 0xF3u && ep[k + 1u] == 0x0Fu && ep[k + 2u] == 0x5Eu && ep[k + 3u] == 0xC8u)
                        has_divss = true;
                }
                if (has_add_a0 && has_divss) {
                    out.rva_rh160_try_emplace = hr.target_rva;
                    break;
                }
            }
        }
    }

    if (pe.text.ptr && pe.text.SpanSize() > 64u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();
        for (uint32_t i = 0; i + 24u <= tsz; ++i) {
            // WeatherHourlyMath (0x00FA70B0): imul rax, rcx, 0x249F00; movabs rcx, 10^10; cqo; idiv rcx
            if (!out.rva_weather_hourly_math &&
                t[i] == 0x48u && t[i + 1u] == 0x69u && t[i + 2u] == 0xC1u &&
                t[i + 3u] == 0x00u && t[i + 4u] == 0x9Fu && t[i + 5u] == 0x24u && t[i + 6u] == 0x00u &&
                t[i + 7u] == 0x48u && t[i + 8u] == 0xB9u && t[i + 9u] == 0x00u && t[i + 10u] == 0xE4u &&
                t[i + 11u] == 0x0Bu && t[i + 12u] == 0x54u && t[i + 13u] == 0x02u && t[i + 14u] == 0x00u &&
                t[i + 15u] == 0x00u && t[i + 16u] == 0x00u && t[i + 17u] == 0x48u && t[i + 18u] == 0x99u &&
                t[i + 19u] == 0x48u && t[i + 20u] == 0xF7u && t[i + 21u] == 0xF9u) {
                const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
                const uint32_t fsz = fn_size(fn);
                if (fn && fsz >= 500u && fsz <= 900u) {
                    out.rva_weather_hourly_math = fn;
                    const uint8_t* p = pe.RvaToPtr(fn, fsz);
                    if (p) {
                        for (uint32_t k = 0; k + 8u <= fsz; ++k) {
                            // 4C 2B 05 <disp> (sub r8, [rip+disp])
                            if (!out.rva_weather_const_sub && p[k] == 0x4Cu && p[k + 1u] == 0x2Bu && p[k + 2u] == 0x05u) {
                                int32_t d = 0; std::memcpy(&d, p + k + 3u, 4u);
                                out.rva_weather_const_sub = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 7u) + d);
                            }
                            // 4C 0F AF 05 <disp> (imul r8, [rip+disp])
                            if (!out.rva_weather_const_mul && p[k] == 0x4Cu && p[k + 1u] == 0x0Fu && p[k + 2u] == 0xAFu && p[k + 3u] == 0x05u) {
                                int32_t d = 0; std::memcpy(&d, p + k + 4u, 4u);
                                out.rva_weather_const_mul = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 8u) + d);
                            }
                            // 80 3D <disp> 00 (cmp byte [rip+disp], 0)
                            if (!out.rva_weather_log_flag && p[k] == 0x80u && p[k + 1u] == 0x3Du && p[k + 6u] == 0x00u) {
                                int32_t d = 0; std::memcpy(&d, p + k + 2u, 4u);
                                out.rva_weather_log_flag = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 7u) + d);
                            }
                        }
                        std::vector<sig_engine::FnRef> wrefs;
                        if (sig_engine::EnumerateFunctionRefs(pe, fn, wrefs, fsz)) {
                            std::vector<uint32_t> wcalls;
                            for (const auto& r : wrefs) {
                                if (r.kind == 1u && pe.IsTextRva(r.target_rva, 16u)) wcalls.push_back(r.target_rva);
                            }
                            if (wcalls.size() >= 3u) {
                                out.rva_weather_mod_clear  = wcalls[0];
                                out.rva_weather_mod_getdef = wcalls[1];
                                out.rva_weather_mod_add    = wcalls[2];
                            }
                        }
                    }
                }
            }

            // SupplyUnitWeightLoop (0x013571F0): movabs r14, 0x29f16b11c6d1e109; mov [r11-0x40], r15; mov r11d, 1
            if (!out.rva_sup_unit_weight &&
                t[i] == 0x49u && t[i + 1u] == 0xBEu && t[i + 2u] == 0x09u && t[i + 3u] == 0xE1u &&
                t[i + 4u] == 0xD1u && t[i + 5u] == 0xC6u && t[i + 6u] == 0x11u && t[i + 7u] == 0x6Bu &&
                t[i + 8u] == 0xF1u && t[i + 9u] == 0x29u && t[i + 10u] == 0x4Du && t[i + 11u] == 0x89u &&
                t[i + 12u] == 0x7Bu && t[i + 13u] == 0xC0u && t[i + 14u] == 0x41u && t[i + 15u] == 0xBBu &&
                t[i + 16u] == 0x01u && t[i + 17u] == 0x00u && t[i + 18u] == 0x00u && t[i + 19u] == 0x00u) {
                const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
                if (fn) {
                    out.rva_sup_unit_weight = fn;
                    const uint8_t* p = pe.RvaToPtr(fn, 0x120u);
                    if (p) {
                        for (uint32_t k = 0; k + 8u <= 0x120u; ++k) {
                            // 48 0F AF 0D <disp> (imul rcx, qword ptr [rip + disp])
                            if (p[k] == 0x48u && p[k + 1u] == 0x0Fu && p[k + 2u] == 0xAFu && p[k + 3u] == 0x0Du) {
                                int32_t d = 0; std::memcpy(&d, p + k + 4u, 4u);
                                out.rva_sup_unit_weight_mul = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 8u) + d);
                                break;
                            }
                        }
                    }
                }
            }

            // SupplyProvMemoCollect (0x012BCEE0): mov [r11-0x28], rdi; movabs rdi, 0x53e2d620fb40; mov [r11-0x30], r14
            if (!out.rva_sup_prov_collect &&
                t[i] == 0x49u && t[i + 1u] == 0x89u && t[i + 2u] == 0x7Bu && t[i + 3u] == 0xD8u &&
                t[i + 4u] == 0x48u && t[i + 5u] == 0xBFu && t[i + 6u] == 0x40u && t[i + 7u] == 0xFBu &&
                t[i + 8u] == 0x20u && t[i + 9u] == 0xD6u && t[i + 10u] == 0xE2u && t[i + 11u] == 0x53u &&
                t[i + 12u] == 0x00u && t[i + 13u] == 0x00u && t[i + 14u] == 0x4Du && t[i + 15u] == 0x89u &&
                t[i + 16u] == 0x73u && t[i + 17u] == 0xD0u) {
                out.rva_sup_prov_collect = ResolveRootFunctionRva(pe, pe.text.va + i);
            }

            // AirWingFlagSum (0x0073C170): mov rcx, [rbx]; mov rax, [rcx+0x20]; test [rax+0x5a8], rbp
            if (!out.rva_air_wing_flag_sum &&
                t[i] == 0x48u && t[i + 1u] == 0x8Bu && t[i + 2u] == 0x0Bu &&
                t[i + 3u] == 0x48u && t[i + 4u] == 0x8Bu && t[i + 5u] == 0x41u && t[i + 6u] == 0x20u &&
                t[i + 7u] == 0x48u && t[i + 8u] == 0x85u && t[i + 9u] == 0xA8u && t[i + 10u] == 0xA8u &&
                t[i + 11u] == 0x05u && t[i + 12u] == 0x00u && t[i + 13u] == 0x00u) {
                const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
                if (fn) {
                    out.rva_air_wing_flag_sum = fn;
                    const uint8_t* p = pe.RvaToPtr(fn, 0x40u);
                    if (p) {
                        for (uint32_t k = 0; k + 5u <= 0x40u; ++k) {
                            if (p[k] == 0xE8u) {
                                int32_t rel = 0; std::memcpy(&rel, p + k + 1u, 4u);
                                out.rva_air_get_bases_list = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 5u) + rel);
                                break;
                            }
                        }
                    }
                }
            }

            // EntityDirtyFlagCheck (0x00E68BA0): cmp qword ptr [rcx+0x2f8], 0; mov r15, rcx
            if (!out.rva_entity_dirty_check &&
                t[i] == 0x48u && t[i + 1u] == 0x83u && t[i + 2u] == 0xB9u &&
                t[i + 3u] == 0xF8u && t[i + 4u] == 0x02u && t[i + 5u] == 0x00u && t[i + 6u] == 0x00u &&
                t[i + 7u] == 0x00u && t[i + 8u] == 0x4Cu && t[i + 9u] == 0x8Bu && t[i + 10u] == 0xF9u) {
                const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
                if (fn) {
                    out.rva_entity_dirty_check = fn;
                    // Scan 0x260 bytes directly (shrink-wrapped .pdata primary chunk is 60B!)
                    const uint8_t* p = pe.RvaToPtr(fn, 0x260u);
                    if (p) {
                        std::vector<uint32_t> loop_calls;
                        for (uint32_t k = 0x1A0u; k + 5u <= 0x260u; ++k) {
                            if (p[k] == 0xE8u) {
                                int32_t rel = 0; std::memcpy(&rel, p + k + 1u, 4u);
                                const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 5u) + rel);
                                if (pe.IsTextRva(dst, 16u) && dst != out.rva_tag_get_index) {
                                    loop_calls.push_back(dst);
                                }
                            }
                        }
                        if (loop_calls.size() >= 3u) {
                            out.rva_entity_chk_fn1 = loop_calls[0];
                            out.rva_entity_chk_fn2 = loop_calls[1];
                            out.rva_entity_chk_fn3 = loop_calls[2];
                        }
                    }
                }
            }

            // BurningDamagedToggle (0x013237E0): test dl, dl; je +0x39; mov rbx, [rcx+0x1530]; movsxd rax, [rcx+0x153c]
            if (!out.rva_burning_toggle &&
                t[i] == 0x84u && t[i + 1u] == 0xD2u && t[i + 2u] == 0x74u && t[i + 3u] == 0x39u &&
                t[i + 4u] == 0x48u && t[i + 5u] == 0x8Bu && t[i + 6u] == 0x99u &&
                t[i + 7u] == 0x30u && t[i + 8u] == 0x15u && t[i + 9u] == 0x00u && t[i + 10u] == 0x00u &&
                t[i + 11u] == 0x48u && t[i + 12u] == 0x63u && t[i + 13u] == 0x81u &&
                t[i + 14u] == 0x3Cu && t[i + 15u] == 0x15u && t[i + 16u] == 0x00u && t[i + 17u] == 0x00u) {
                const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
                const uint32_t fsz = fn_size(fn);
                if (fn && fsz >= 120u) {
                    out.rva_burning_toggle = fn;
                    std::vector<sig_engine::FnRef> brefs;
                    if (sig_engine::EnumerateFunctionRefs(pe, fn, brefs, fsz)) {
                        std::vector<uint32_t> bcalls;
                        for (const auto& r : brefs) {
                            if (r.kind == 1u && pe.IsTextRva(r.target_rva, 16u)) bcalls.push_back(r.target_rva);
                        }
                        if (bcalls.size() >= 2u) {
                            out.rva_burning_set_on = bcalls[0];
                            const uint32_t clr_fn = bcalls[1]; // 0x016F75B0 (60B)
                            const uint8_t* cp = pe.RvaToPtr(clr_fn, 64u);
                            if (cp) {
                                for (uint32_t k = 0; k + 7u <= 60u; ++k) {
                                    // 48 8D 15 <disp> (lea rdx, [rip + disp] -> "idle")
                                    if (!out.rva_burning_idle_str && cp[k] == 0x48u && cp[k + 1u] == 0x8Du && cp[k + 2u] == 0x15u) {
                                        int32_t d = 0; std::memcpy(&d, cp + k + 3u, 4u);
                                        out.rva_burning_idle_str = static_cast<uint32_t>(static_cast<int64_t>(clr_fn + k + 7u) + d);
                                    }
                                    if (!out.rva_burning_anim_fn1 && cp[k] == 0xE8u) {
                                        int32_t d = 0; std::memcpy(&d, cp + k + 1u, 4u);
                                        out.rva_burning_anim_fn1 = static_cast<uint32_t>(static_cast<int64_t>(clr_fn + k + 5u) + d);
                                    }
                                    if (!out.rva_burning_anim_fn2 && cp[k] == 0xE9u) {
                                        int32_t d = 0; std::memcpy(&d, cp + k + 1u, 4u);
                                        out.rva_burning_anim_fn2 = static_cast<uint32_t>(static_cast<int64_t>(clr_fn + k + 5u) + d);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Startup2 O(N^2) PairLoop (0x00AB8E90)
            // 89 45 A0 44 89 6D A4 48 C7 44 24 50 00 00 00 00 C7 44 24 58 08 00 00 00
            if (!out.rva_startup_pair_loop &&
                t[i] == 0x89u && t[i + 1u] == 0x45u && t[i + 2u] == 0xA0u &&
                t[i + 3u] == 0x44u && t[i + 4u] == 0x89u && t[i + 5u] == 0x6Du && t[i + 6u] == 0xA4u &&
                t[i + 7u] == 0x48u && t[i + 8u] == 0xC7u && t[i + 9u] == 0x44u && t[i + 10u] == 0x24u &&
                t[i + 11u] == 0x50u && t[i + 12u] == 0x00u && t[i + 13u] == 0x00u && t[i + 14u] == 0x00u &&
                t[i + 15u] == 0x00u && t[i + 16u] == 0xC7u && t[i + 17u] == 0x44u && t[i + 18u] == 0x24u &&
                t[i + 19u] == 0x58u && t[i + 20u] == 0x08u && t[i + 21u] == 0x00u && t[i + 22u] == 0x00u &&
                t[i + 23u] == 0x00u) {
                const uint32_t site = pe.text.va + i;
                for (uint32_t k = 0xA0u; k + 9u <= 0xF0u && i + k + 9u <= tsz; ++k) {
                    // 41 3B DE 0F 8D <rel32> (cmp ebx, r14d; jge cont)
                    if (t[i + k] == 0x41u && t[i + k + 1u] == 0x3Bu && t[i + k + 2u] == 0xDEu &&
                        t[i + k + 3u] == 0x0Fu && t[i + k + 4u] == 0x8Du) {
                        int32_t rel = 0; std::memcpy(&rel, t + i + k + 5u, 4u);
                        out.rva_startup_pair_loop = site;
                        out.rva_startup_pair_cont = static_cast<uint32_t>(static_cast<int64_t>(site + k + 9u) + rel);
                        break;
                    }
                }
            }

            // Worker3 Scalar Frustum Loop (0x01312DC0)
            // F3 0F 10 62 F8 F3 0F 10 52 FC F3 0F 10 0A 0F 2F E6
            if (!out.rva_w3_frustum_loop &&
                t[i] == 0xF3u && t[i + 1u] == 0x0Fu && t[i + 2u] == 0x10u && t[i + 3u] == 0x62u && t[i + 4u] == 0xF8u &&
                t[i + 5u] == 0xF3u && t[i + 6u] == 0x0Fu && t[i + 7u] == 0x10u && t[i + 8u] == 0x52u && t[i + 9u] == 0xFCu &&
                t[i + 10u] == 0xF3u && t[i + 11u] == 0x0Fu && t[i + 12u] == 0x10u && t[i + 13u] == 0x0Au &&
                t[i + 14u] == 0x0Fu && t[i + 15u] == 0x2Fu && t[i + 16u] == 0xE6u) {
                const uint32_t site = pe.text.va + i;
                uint32_t cull_rva = 0u, pass_rva = 0u;
                for (uint32_t k = 0x60u; k + 10u <= 0xB0u && i + k + 10u <= tsz; ++k) {
                    // 0F 2F C6 0F 87 <rel32> (comiss xmm0, xmm6; ja cull)
                    if (!cull_rva && t[i + k] == 0x0Fu && t[i + k + 1u] == 0x2Fu && t[i + k + 2u] == 0xC6u &&
                        t[i + k + 3u] == 0x0Fu && t[i + k + 4u] == 0x87u) {
                        int32_t rel = 0; std::memcpy(&rel, t + i + k + 5u, 4u);
                        cull_rva = static_cast<uint32_t>(static_cast<int64_t>(site + k + 9u) + rel);
                    }
                    // 49 83 F9 04 0F 8C <rel32> (cmp r9, 4; jl loop_top) -> next insn is pass_rva
                    if (!pass_rva && t[i + k] == 0x49u && t[i + k + 1u] == 0x83u && t[i + k + 2u] == 0xF9u &&
                        t[i + k + 3u] == 0x04u && t[i + k + 4u] == 0x0Fu && t[i + k + 5u] == 0x8Cu) {
                        pass_rva = site + k + 10u;
                    }
                }
                if (cull_rva && pass_rva) {
                    out.rva_w3_frustum_loop = site;
                    out.rva_w3_frustum_cull = cull_rva;
                    out.rva_w3_frustum_pass = pass_rva;
                }
            }
        }
    }
}

void ResolveWave20Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    // CGraphicalMap::Update (0x00BAD5C0) — unique call right after `call qword ptr [rdx+0x130]` inside CInGameIdler::v[4]
    if (out.rva_ingame_idler_upd) {
        uint32_t fbeg = 0, fend = 0;
        if (pe.LookupFunction(out.rva_ingame_idler_upd, fbeg, fend) && fend > fbeg + 32u) {
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            if (fp) {
                uint32_t found_gmap = 0;
                uint32_t hits = 0;
                for (uint32_t i = 0; i + 40u <= flen; ++i) {
                    // FF 92 30 01 00 00 (call qword ptr [rdx + 0x130])
                    if (fp[i] == 0xFFu && fp[i + 1u] == 0x92u &&
                        fp[i + 2u] == 0x30u && fp[i + 3u] == 0x01u &&
                        fp[i + 4u] == 0x00u && fp[i + 5u] == 0x00u) {
                        for (uint32_t k = 6u; k + 5u <= 38u && i + k + 5u <= flen; ++k) {
                            if (fp[i + k] == 0xE8u) {
                                int32_t rel = 0; std::memcpy(&rel, fp + i + k + 1u, 4u);
                                const int64_t dst = static_cast<int64_t>(fbeg + i + k + 5u) + rel;
                                if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x80u)) {
                                    found_gmap = static_cast<uint32_t>(dst);
                                    ++hits;
                                }
                                break;
                            }
                        }
                    }
                }
                if (hits == 1u && found_gmap) {
                    out.rva_gmap_update = found_gmap;
                }
            }
        }
    }

    // TradeEligibleScan (0x001DDC50) + CPdxArray<Item24>::Resize (0x00205160)
    // Unique caller of rva_rel_can_trade (0x00D81720) with both 0x11F8 and 0x788 in [-0x80..0]
    if (out.rva_rel_can_trade && pe.text.ptr && pe.text.SpanSize() > 0x100u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();
        uint32_t matched_fn = 0;
        bool dup = false;
        for (uint32_t i = 0x80u; i + 5u <= tsz; ++i) {
            if (t[i] != 0xE8u) continue;
            int32_t rel = 0; std::memcpy(&rel, t + i + 1u, 4u);
            const int64_t dst = static_cast<int64_t>(pe.text.va + i + 5u) + rel;
            if (static_cast<uint32_t>(dst) != out.rva_rel_can_trade) continue;
            bool has_11f8 = false, has_788 = false;
            for (uint32_t b = i - 0x80u; b + 4u <= i; ++b) {
                if (t[b] == 0xF8u && t[b + 1u] == 0x11u && t[b + 2u] == 0x00u && t[b + 3u] == 0x00u) has_11f8 = true;
                if (t[b] == 0x88u && t[b + 1u] == 0x07u && t[b + 2u] == 0x00u && t[b + 3u] == 0x00u) has_788  = true;
            }
            if (has_11f8 && has_788) {
                const uint32_t root = ResolveRootFunctionRva(pe, pe.text.va + i);
                if (root) {
                    if (matched_fn && matched_fn != root) dup = true;
                    matched_fn = root;
                }
            }
        }
        if (matched_fn && !dup) {
            uint32_t fbeg = 0, fend = 0;
            if (pe.LookupFunction(matched_fn, fbeg, fend) && fend > fbeg + 0x200u) {
                const uint32_t flen = fend - fbeg;
                const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
                if (fp) {
                    // Locate `03 D6 E8 <rel32>` or `01 F2 E8 <rel32>` (`add edx, esi; call Arr24Resize`)
                    for (uint32_t k = 0; k + 7u <= flen; ++k) {
                        if (((fp[k] == 0x03u && fp[k + 1u] == 0xD6u) ||
                             (fp[k] == 0x01u && fp[k + 1u] == 0xF2u)) &&
                            fp[k + 2u] == 0xE8u) {
                            int32_t rel = 0; std::memcpy(&rel, fp + k + 3u, 4u);
                            const int64_t dst = static_cast<int64_t>(fbeg + k + 7u) + rel;
                            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) {
                                out.rva_trade_eligible_scan = matched_fn;
                                out.rva_arr24_resize        = static_cast<uint32_t>(dst);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    // BuildingHealthRatio (0x00F09710) — unique callee of HeapPath4 starting with
    // `40 53 48 83 EC 20 48 8B 49 18` (`push rbx; sub rsp, 0x20; mov rcx, [rcx+0x18]`)
    if (out.rva_heap32_sift_down) {
        const uint32_t heap_path4 = ResolveUniqueDirectCaller(pe, out.rva_heap32_sift_down);
        uint32_t fbeg = 0, fend = 0;
        if (heap_path4 && pe.LookupFunction(heap_path4, fbeg, fend) && fend > fbeg + 0x200u) {
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            if (fp) {
                uint32_t found_bldg = 0;
                bool dup = false;
                for (uint32_t k = 0; k + 5u <= flen; ++k) {
                    if (fp[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, fp + k + 1u, 4u);
                    const int64_t dst = static_cast<int64_t>(fbeg + k + 5u) + rel;
                    if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 0x30u)) continue;
                    const uint32_t drva = static_cast<uint32_t>(dst);
                    const uint8_t* dp = pe.RvaToPtr(drva, 16u);
                    if (dp &&
                        dp[0] == 0x40u && dp[1] == 0x53u && dp[2] == 0x48u && dp[3] == 0x83u &&
                        dp[4] == 0xECu && dp[5] == 0x20u && dp[6] == 0x48u && dp[7] == 0x8Bu &&
                        dp[8] == 0x49u && dp[9] == 0x18u) {
                        if (found_bldg && found_bldg != drva) dup = true;
                        found_bldg = drva;
                    }
                }
                if (found_bldg && !dup) {
                    out.rva_bldg_health_ratio = found_bldg;
                }
            }
        }
    }

    // CEntityAnim::Update (0x002B6AC0) — unique `FF 90 30 01 00 00 0F 28 CE 48 8B C8 E8 <rel32>` inside CInGameIdler::v[4]
    if (out.rva_ingame_idler_upd) {
        uint32_t fbeg = 0, fend = 0;
        if (pe.LookupFunction(out.rva_ingame_idler_upd, fbeg, fend) && fend > fbeg + 32u) {
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            if (fp) {
                uint32_t found_anim = 0;
                uint32_t hits = 0;
                for (uint32_t i = 0; i + 17u <= flen; ++i) {
                    if (fp[i] == 0xFFu && fp[i + 1u] == 0x90u &&
                        fp[i + 2u] == 0x30u && fp[i + 3u] == 0x01u &&
                        fp[i + 4u] == 0x00u && fp[i + 5u] == 0x00u &&
                        fp[i + 6u] == 0x0Fu && fp[i + 7u] == 0x28u && fp[i + 8u] == 0xCEu &&
                        fp[i + 9u] == 0x48u && fp[i + 10u] == 0x8Bu && fp[i + 11u] == 0xC8u &&
                        fp[i + 12u] == 0xE8u) {
                        int32_t rel = 0; std::memcpy(&rel, fp + i + 13u, 4u);
                        const int64_t dst = static_cast<int64_t>(fbeg + i + 17u) + rel;
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                            found_anim = static_cast<uint32_t>(dst);
                            ++hits;
                        }
                    }
                }
                if (hits == 1u && found_anim) {
                    out.rva_entity_anim_update = found_anim;
                }
            }
        }
    }

    // CPdxStringHashMap::Find (0x00A8AAF0)
    // Unique 175B function containing `33 D2 F7 73 04 48 8B 5B 08 48 8B 1C D3 48 85 DB` + `48 8D 4E 10` (`lea rcx, [rsi+0x10]`)
    if (pe.text.ptr && pe.text.SpanSize() > 0x40u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();
        uint32_t found_shm = 0;
        bool dup = false;
        for (uint32_t i = 0; i + 0x40u <= tsz; ++i) {
            if (t[i] == 0x33u && t[i + 1u] == 0xD2u && t[i + 2u] == 0xF7u && t[i + 3u] == 0x73u && t[i + 4u] == 0x04u &&
                t[i + 5u] == 0x48u && t[i + 6u] == 0x8Bu && t[i + 7u] == 0x5Bu && t[i + 8u] == 0x08u &&
                t[i + 9u] == 0x48u && t[i + 10u] == 0x8Bu && t[i + 11u] == 0x1Cu && t[i + 12u] == 0xD3u &&
                t[i + 13u] == 0x48u && t[i + 14u] == 0x85u && t[i + 15u] == 0xDBu) {
                uint32_t fbeg = 0, fend = 0;
                if (pe.LookupFunction(pe.text.va + i, fbeg, fend) && (fend - fbeg) == 175u) {
                    bool has_rsi10 = false;
                    for (uint32_t k = 16u; k + 4u <= 0x40u && i + k + 4u <= tsz; ++k) {
                        if (t[i + k] == 0x48u && t[i + k + 1u] == 0x8Du && t[i + k + 2u] == 0x4Eu && t[i + k + 3u] == 0x10u) {
                            has_rsi10 = true;
                            break;
                        }
                    }
                    if (has_rsi10) {
                        if (found_shm && found_shm != fbeg) dup = true;
                        found_shm = fbeg;
                    }
                }
            }
        }
        if (found_shm && !dup) {
            out.rva_str_hashmap_find = found_shm;
        }
    }

    if (pe.text.ptr && pe.text.SpanSize() > 0x40u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();

        if (out.iat_switch_to_thread) {
            for (uint32_t i = 0; i + 7u <= tsz; ++i) {
                if (t[i] == 0x48u && t[i + 1u] == 0xFFu && t[i + 2u] == 0x25u) {
                    int32_t rel = 0; std::memcpy(&rel, t + i + 3u, 4u);
                    if (static_cast<int64_t>(pe.text.va + i + 7u) + rel == static_cast<int64_t>(out.iat_switch_to_thread)) {
                        out.rva_switch_to_thread_thunk = pe.text.va + i;
                        break;
                    }
                } else if (t[i] == 0xFFu && t[i + 1u] == 0x25u && (i == 0 || t[i - 1u] != 0x48u)) {
                    int32_t rel = 0; std::memcpy(&rel, t + i + 2u, 4u);
                    if (static_cast<int64_t>(pe.text.va + i + 6u) + rel == static_cast<int64_t>(out.iat_switch_to_thread)) {
                        out.rva_switch_to_thread_thunk = pe.text.va + i;
                        break;
                    }
                }
            }
        }

        uint32_t found_hw_yield = 0, hw_hits = 0;
        for (uint32_t i = 0; i + 32u <= tsz; ++i) {
            if (out.rva_switch_to_thread_thunk && t[i] == 0xE8u && t[i + 5u] == 0xE9u) {
                int32_t rel_sw = 0; std::memcpy(&rel_sw, t + i + 1u, 4u);
                if (static_cast<int64_t>(pe.text.va + i + 5u) + rel_sw == static_cast<int64_t>(out.rva_switch_to_thread_thunk)) {
                    int32_t rel_jmp = 0; std::memcpy(&rel_jmp, t + i + 6u, 4u);
                    if (rel_jmp < -0x80 && rel_jmp > -0x200) {
                        const uint32_t back_start = (i > 0x140u) ? (i - 0x140u) : 0u;
                        bool has_state_chk = false;
                        for (uint32_t k = back_start; k + 6u <= i; ++k) {
                            if (t[k] == 0x2Cu && t[k + 1u] == 0x02u && t[k + 2u] == 0x3Cu && t[k + 3u] == 0x01u &&
                                t[k + 4u] == 0x0Fu && t[k + 5u] == 0x86u) {
                                has_state_chk = true;
                                break;
                            }
                        }
                        if (has_state_chk) {
                            found_hw_yield = pe.text.va + i;
                            ++hw_hits;
                        }
                    }
                }
            }
        }
        if (hw_hits == 1u) out.rva_hourly_wait_yield = found_hw_yield;
    }

    // Extract CPdxNewDeleteAllocator (0x3103000) & SmallAllocVtbl (0x29F4FC0) from existing rva_sparse_lookup (0x157E400)
    if (out.rva_sparse_lookup) {
        const uint8_t* sp = pe.RvaToPtr(out.rva_sparse_lookup, 0x180u);
        uint32_t rva_ctor1 = 0, rva_ctor2 = 0;
        if (sp) {
            for (uint32_t k = 0x100u; k + 26u <= 0x180u; ++k) {
                // `48 8D 4B 18 48 C7 43 10 FF FF FF FF E8 <ctor1> 48 8D 4B 30 E8 <ctor2>`
                if (sp[k] == 0x48u && sp[k + 1u] == 0x8Du && sp[k + 2u] == 0x4Bu && sp[k + 3u] == 0x18u &&
                    sp[k + 4u] == 0x48u && sp[k + 5u] == 0xC7u && sp[k + 6u] == 0x43u && sp[k + 7u] == 0x10u &&
                    sp[k + 12u] == 0xE8u && sp[k + 17u] == 0x48u && sp[k + 18u] == 0x8Du && sp[k + 19u] == 0x4Bu &&
                    sp[k + 20u] == 0x30u && sp[k + 21u] == 0xE8u) {
                    int32_t r1 = 0, r2 = 0;
                    std::memcpy(&r1, sp + k + 13u, 4u);
                    std::memcpy(&r2, sp + k + 22u, 4u);
                    const int64_t d1 = static_cast<int64_t>(out.rva_sparse_lookup + k + 17u) + r1;
                    const int64_t d2 = static_cast<int64_t>(out.rva_sparse_lookup + k + 26u) + r2;
                    if (d1 > 0 && pe.IsTextRva(static_cast<uint32_t>(d1), 0x40u)) rva_ctor1 = static_cast<uint32_t>(d1);
                    if (d2 > 0 && pe.IsTextRva(static_cast<uint32_t>(d2), 0x60u)) rva_ctor2 = static_cast<uint32_t>(d2);
                    break;
                }
            }
        }
        if (rva_ctor1) {
            const uint8_t* c1 = pe.RvaToPtr(rva_ctor1, 0x60u);
            if (c1) {
                for (uint32_t k = 0; k + 11u <= 0x60u; ++k) {
                    if (c1[k] == 0x48u && c1[k + 1u] == 0x8Du && c1[k + 2u] == 0x05u &&
                        c1[k + 7u] == 0x48u && c1[k + 8u] == 0x89u && c1[k + 9u] == 0x43u && c1[k + 10u] == 0x10u) {
                        int32_t rel = 0; std::memcpy(&rel, c1 + k + 3u, 4u);
                        const int64_t dst = static_cast<int64_t>(rva_ctor1 + k + 7u) + rel;
                        if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) out.rva_pdx_new_del_alloc = static_cast<uint32_t>(dst);
                        break;
                    }
                }
            }
        }
        if (rva_ctor2) {
            const uint8_t* c2 = pe.RvaToPtr(rva_ctor2, 0x80u);
            if (c2) {
                for (uint32_t k = 0; k + 10u <= 0x80u; ++k) {
                    if (c2[k] == 0x48u && c2[k + 1u] == 0x8Du && c2[k + 2u] == 0x05u &&
                        c2[k + 7u] == 0x48u && c2[k + 8u] == 0x89u && c2[k + 9u] == 0x07u) {
                        int32_t rel = 0; std::memcpy(&rel, c2 + k + 3u, 4u);
                        const int64_t dst = static_cast<int64_t>(rva_ctor2 + k + 7u) + rel;
                        if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) out.rva_small_alloc_vtbl = static_cast<uint32_t>(dst);
                        break;
                    }
                }
            }
        }
    }

    // Extract rva_prov_get_dist & rva_sup_dist_mul_ptr from existing rva_supply_memo_lookup (0x12AF0C0)
    if (out.rva_supply_memo_lookup) {
        const uint8_t* fp = pe.RvaToPtr(out.rva_supply_memo_lookup, 0x340u);
        if (fp) {
            for (uint32_t k = 0; k + 24u <= 0x340u; ++k) {
                if (fp[k] == 0x48u && fp[k + 1u] == 0xB8u &&
                    fp[k + 2u] == 0x09u && fp[k + 3u] == 0xE1u && fp[k + 4u] == 0xD1u && fp[k + 5u] == 0xC6u &&
                    fp[k + 6u] == 0x11u && fp[k + 7u] == 0x6Bu && fp[k + 8u] == 0xF1u && fp[k + 9u] == 0x29u) {
                    if (!out.rva_prov_get_dist && k >= 8u && fp[k - 8u] == 0xE8u) {
                        int32_t rel = 0; std::memcpy(&rel, fp + k - 7u, 4u);
                        const int64_t dst = static_cast<int64_t>(out.rva_supply_memo_lookup + k - 3u) + rel;
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) {
                            out.rva_prov_get_dist = static_cast<uint32_t>(dst);
                        }
                    }
                    if (!out.rva_sup_dist_mul_ptr &&
                        fp[k + 10u] == 0x48u && fp[k + 11u] == 0x0Fu && fp[k + 12u] == 0xAFu && fp[k + 13u] == 0x0Du) {
                        int32_t rel = 0; std::memcpy(&rel, fp + k + 14u, 4u);
                        const int64_t dst = static_cast<int64_t>(out.rva_supply_memo_lookup + k + 18u) + rel;
                        if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) {
                            out.rva_sup_dist_mul_ptr = static_cast<uint32_t>(dst);
                        }
                    }
                }
            }
        }
    }

    // UpdateNavalSupplyZones (0x012B82A0) via unique string "Naval base province without sea province"
    {
        const uint32_t rva_unz = ResolveUniqueStringFn(pe, "Naval base province without sea province", 40, false);
        uint32_t fbeg = 0, fend = 0;
        if (rva_unz && pe.LookupFunction(rva_unz, fbeg, fend) && fend > fbeg + 0x1000u) {
            out.rva_update_naval_zones = fbeg;
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            if (fp) {
                for (uint32_t k = 0; k + 10u <= flen; ++k) {
                    if (fp[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, fp + k + 1u, 4u);
                    const int64_t dst = static_cast<int64_t>(fbeg + k + 5u) + rel;
                    if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) continue;
                    if (!out.rva_get_naval_access && k < 0x60u) {
                        out.rva_get_naval_access = static_cast<uint32_t>(dst);
                    }
                    if (!out.rva_can_pass_naval_reg &&
                        fp[k + 5u] == 0x83u && fp[k + 6u] == 0xF8u && fp[k + 7u] == 0x01u && fp[k + 8u] == 0x75u) {
                        out.rva_can_pass_naval_reg = static_cast<uint32_t>(dst);
                    }
                }
            }
        }
    }

    // RailRiverDijkstra / HeapPath4 (0x01AA2EB0) via unique string "Unknown node type"
    {
        const uint32_t rva_hp4 = ResolveUniqueStringFn(pe, "Unknown node type", 18, false);
        uint32_t fbeg = 0, fend = 0;
        if (rva_hp4 && pe.LookupFunction(rva_hp4, fbeg, fend) && fend > fbeg + 0x1000u) {
            out.rva_rail_river_dijk = fbeg;
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            uint32_t rva_rail_cap_fn = 0;
            if (fp) {
                for (uint32_t k = 0; k + 24u <= flen; ++k) {
                    // `48 8D 4D 50 E8 <rel32>` -> rva_rail_res_arr_ctor (0x0C40F40)
                    if (!out.rva_rail_res_arr_ctor &&
                        fp[k] == 0x48u && fp[k + 1u] == 0x8Du && fp[k + 2u] == 0x4Du && fp[k + 3u] == 0x50u &&
                        fp[k + 4u] == 0xE8u) {
                        int32_t rel = 0; std::memcpy(&rel, fp + k + 5u, 4u);
                        const int64_t dst = static_cast<int64_t>(fbeg + k + 9u) + rel;
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x30u)) {
                            out.rva_rail_res_arr_ctor = static_cast<uint32_t>(dst);
                        }
                    }
                    // `C7 85 D4 00 00 00 FF FF FF 00` -> next E8 within +0x30 is rva_rail_res_assign (0x1AA23C0)
                    if (!out.rva_rail_res_assign &&
                        fp[k] == 0xC7u && fp[k + 1u] == 0x85u && fp[k + 2u] == 0xD4u && fp[k + 3u] == 0x00u &&
                        fp[k + 4u] == 0x00u && fp[k + 5u] == 0x00u && fp[k + 6u] == 0xFFu && fp[k + 7u] == 0xFFu &&
                        fp[k + 8u] == 0xFFu && fp[k + 9u] == 0x00u) {
                        for (uint32_t m = k + 10u; m + 5u <= k + 0x30u && m + 5u <= flen; ++m) {
                            if (fp[m] == 0xE8u) {
                                int32_t rel = 0; std::memcpy(&rel, fp + m + 1u, 4u);
                                const int64_t dst = static_cast<int64_t>(fbeg + m + 5u) + rel;
                                if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x30u)) {
                                    out.rva_rail_res_assign = static_cast<uint32_t>(dst);
                                }
                                break;
                            }
                        }
                    }
                    // `48 8B 15 <rel32>` followed within +0x20 by `48 8B 82 68 02 00 00` -> rva_river_mgr_ptr (0x33EDB80)
                    if (!out.rva_river_mgr_ptr &&
                        fp[k] == 0x48u && fp[k + 1u] == 0x8Bu && fp[k + 2u] == 0x15u) {
                        bool has_268 = false;
                        for (uint32_t m = k + 7u; m + 7u <= k + 0x20u && m + 7u <= flen; ++m) {
                            if (fp[m] == 0x48u && fp[m + 1u] == 0x8Bu && fp[m + 2u] == 0x82u &&
                                fp[m + 3u] == 0x68u && fp[m + 4u] == 0x02u && fp[m + 5u] == 0x00u && fp[m + 6u] == 0x00u) {
                                has_268 = true;
                                break;
                            }
                        }
                        if (has_268) {
                            int32_t rel = 0; std::memcpy(&rel, fp + k + 3u, 4u);
                            const int64_t dst = static_cast<int64_t>(fbeg + k + 7u) + rel;
                            if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) {
                                out.rva_river_mgr_ptr = static_cast<uint32_t>(dst);
                            }
                        }
                    }
                    // `41 B8 A0 86 01 00 8B 15 <rel32>` -> rva_river_lvl_ptr (0x33E7C98) + next E8 is RailCapHelper (0x157EE00)
                    if (!out.rva_river_lvl_ptr &&
                        fp[k] == 0x41u && fp[k + 1u] == 0xB8u && fp[k + 2u] == 0xA0u && fp[k + 3u] == 0x86u &&
                        fp[k + 4u] == 0x01u && fp[k + 5u] == 0x00u && fp[k + 6u] == 0x8Bu && fp[k + 7u] == 0x15u) {
                        int32_t rel_lvl = 0; std::memcpy(&rel_lvl, fp + k + 8u, 4u);
                        const int64_t dst_lvl = static_cast<int64_t>(fbeg + k + 12u) + rel_lvl;
                        if (dst_lvl > 0 && dst_lvl < static_cast<int64_t>(pe.size_of_image)) {
                            out.rva_river_lvl_ptr = static_cast<uint32_t>(dst_lvl);
                        }
                        for (uint32_t m = k + 12u; m + 5u <= k + 0x20u && m + 5u <= flen; ++m) {
                            if (fp[m] == 0xE8u) {
                                int32_t rel_fn = 0; std::memcpy(&rel_fn, fp + m + 1u, 4u);
                                const int64_t dst_fn = static_cast<int64_t>(fbeg + m + 5u) + rel_fn;
                                if (dst_fn > 0 && pe.IsTextRva(static_cast<uint32_t>(dst_fn), 0x80u)) {
                                    rva_rail_cap_fn = static_cast<uint32_t>(dst_fn);
                                }
                                break;
                            }
                        }
                    }
                }
            }
            // Extract 3 global constants from RailCapHelper (0x157EE00)
            if (rva_rail_cap_fn) {
                const uint8_t* rp = pe.RvaToPtr(rva_rail_cap_fn, 0x90u);
                if (rp) {
                    for (uint32_t k = 0; k + 8u <= 0x90u; ++k) {
                        if (!out.rva_rail_cap_g1 &&
                            rp[k] == 0x48u && rp[k + 1u] == 0x0Fu && rp[k + 2u] == 0xAFu && rp[k + 3u] == 0x15u) {
                            int32_t rel = 0; std::memcpy(&rel, rp + k + 4u, 4u);
                            const int64_t dst = static_cast<int64_t>(rva_rail_cap_fn + k + 8u) + rel;
                            if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) out.rva_rail_cap_g1 = static_cast<uint32_t>(dst);
                        }
                        if (!out.rva_rail_cap_g2 &&
                            rp[k] == 0x4Cu && rp[k + 1u] == 0x0Fu && rp[k + 2u] == 0xAFu && rp[k + 3u] == 0x0Du) {
                            int32_t rel = 0; std::memcpy(&rel, rp + k + 4u, 4u);
                            const int64_t dst = static_cast<int64_t>(rva_rail_cap_fn + k + 8u) + rel;
                            if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) out.rva_rail_cap_g2 = static_cast<uint32_t>(dst);
                        }
                        if (!out.rva_rail_cap_g3 &&
                            rp[k] == 0x48u && rp[k + 1u] == 0x03u && rp[k + 2u] == 0x15u) {
                            int32_t rel = 0; std::memcpy(&rel, rp + k + 3u, 4u);
                            const int64_t dst = static_cast<int64_t>(rva_rail_cap_fn + k + 7u) + rel;
                            if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) out.rva_rail_cap_g3 = static_cast<uint32_t>(dst);
                        }
                    }
                }
            }
        }

        if (pe.text.ptr && pe.text.SpanSize() > 0x200u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();
        uint32_t m_w23_rng = 0, m_w23_e8 = 0, m_w23_60 = 0, m_w23_f32 = 0, m_w23_p64 = 0, m_w23_clr = 0;
        bool d_w23_rng = false, d_w23_e8 = false, d_w23_60 = false, d_w23_f32 = false, d_w23_p64 = false, d_w23_clr = false;
        uint32_t m_w25_tiv = 0, m_w25_aq = 0, m_w25_r16 = 0, m_w25_r24 = 0, m_w25_dv = 0;
        bool d_w25_tiv = false, d_w25_aq = false, d_w25_r16 = false, d_w25_r24 = false, d_w25_dv = false;
        uint32_t m_w26_war = 0, m_w26_sub = 0, m_w26_da = 0, m_w26_smax = 0, m_w26_frt = 0;
        bool d_w26_war = false, d_w26_sub = false, d_w26_da = false, d_w26_smax = false, d_w26_frt = false;
        for (uint32_t i = 0; i + 0x200u <= tsz; ++i) {
            const uint8_t b0 = t[i];
            if (b0 == 0x48u) {
                // SupplyProvRangeDtor (0x00F48CA0)
                if (t[i + 1u] == 0x89u && t[i + 2u] == 0x74u && t[i + 3u] == 0x24u && t[i + 4u] == 0x20u &&
                    t[i + 5u] == 0x41u && t[i + 6u] == 0x56u && t[i + 7u] == 0x48u && t[i + 8u] == 0x83u &&
                    t[i + 9u] == 0xECu && t[i + 10u] == 0x20u && t[i + 11u] == 0x48u && t[i + 12u] == 0x63u &&
                    t[i + 13u] == 0xC2u && t[i + 14u] == 0x4Cu && t[i + 15u] == 0x8Bu && t[i + 16u] == 0xF1u &&
                    t[i + 17u] == 0x49u && t[i + 18u] == 0x63u && t[i + 19u] == 0xF0u && t[i + 20u] == 0x48u &&
                    t[i + 21u] == 0x3Bu && t[i + 22u] == 0xC6u && t[i + 23u] == 0x0Fu && t[i + 24u] == 0x8Du) {
                    bool has_d8 = false;
                    for (uint32_t k = 0x20u; k + 7u <= 0x48u; ++k) {
                        if (t[i + k] == 0x48u && t[i + k + 1u] == 0x69u && t[i + k + 2u] == 0xF8u &&
                            t[i + k + 3u] == 0xD8u && t[i + k + 4u] == 0x00u && t[i + k + 5u] == 0x00u && t[i + k + 6u] == 0x00u) {
                            has_d8 = true;
                            break;
                        }
                    }
                    if (has_d8) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_rng && m_w23_rng != r) d_w23_rng = true; else m_w23_rng = r;
                    }
                }
                // SupplyObjE8Dtor (0x00F44E00)
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x08u &&
                         t[i + 5u] == 0x48u && t[i + 6u] == 0x89u && t[i + 7u] == 0x74u && t[i + 8u] == 0x24u && t[i + 9u] == 0x10u &&
                         t[i + 10u] == 0x57u && t[i + 11u] == 0x48u && t[i + 12u] == 0x83u && t[i + 13u] == 0xECu && t[i + 14u] == 0x20u &&
                         t[i + 15u] == 0x8Bu && t[i + 16u] == 0xFAu && t[i + 17u] == 0x33u && t[i + 18u] == 0xF6u &&
                         t[i + 19u] == 0x48u && t[i + 20u] == 0x8Bu && t[i + 21u] == 0x91u && t[i + 22u] == 0xD0u &&
                         t[i + 23u] == 0x00u && t[i + 24u] == 0x00u && t[i + 25u] == 0x00u && t[i + 26u] == 0x48u && t[i + 27u] == 0x8Bu && t[i + 28u] == 0xD9u) {
                    bool has_e8 = false;
                    for (uint32_t k = 0xB0u; k + 5u <= 0xD0u; ++k) {
                        if (t[i + k] == 0xBAu && t[i + k + 1u] == 0xE8u && t[i + k + 2u] == 0x00u &&
                            t[i + k + 3u] == 0x00u && t[i + k + 4u] == 0x00u) {
                            has_e8 = true;
                            break;
                        }
                    }
                    if (has_e8) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_e8 && m_w23_e8 != r) d_w23_e8 = true; else m_w23_e8 = r;
                    }
                }
                // GameState::FindInt32InArray (0x001F0B80)
                else if (t[i + 1u] == 0x83u && t[i + 2u] == 0xECu && t[i + 3u] == 0x38u &&
                         t[i + 4u] == 0x48u && t[i + 5u] == 0x63u && t[i + 6u] == 0x81u && t[i + 7u] == 0x4Cu &&
                         t[i + 8u] == 0x03u && t[i + 9u] == 0x00u && t[i + 10u] == 0x00u &&
                         t[i + 11u] == 0x44u && t[i + 12u] == 0x8Bu && t[i + 13u] == 0xC2u &&
                         t[i + 14u] == 0x4Cu && t[i + 15u] == 0x8Bu && t[i + 16u] == 0xD1u &&
                         t[i + 17u] == 0x85u && t[i + 18u] == 0xC0u && t[i + 19u] == 0x75u && t[i + 20u] == 0x07u &&
                         t[i + 21u] == 0x8Bu && t[i + 22u] == 0xC2u && t[i + 23u] == 0x48u && t[i + 24u] == 0x83u &&
                         t[i + 25u] == 0xC4u && t[i + 26u] == 0x38u && t[i + 27u] == 0xC3u) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w23_f32 && m_w23_f32 != r) d_w23_f32 = true; else m_w23_f32 = r;
                }
                // RH24Pair64Find (0x02286020) — distinguished from Erase via cmove+ret tail
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x08u &&
                         t[i + 5u] == 0x48u && t[i + 6u] == 0x8Bu && t[i + 7u] == 0x59u && t[i + 8u] == 0x08u &&
                         t[i + 9u] == 0x4Cu && t[i + 10u] == 0x8Bu && t[i + 11u] == 0xD1u &&
                         t[i + 12u] == 0x4Cu && t[i + 13u] == 0x63u && t[i + 14u] == 0x59u && t[i + 15u] == 0x14u &&
                         t[i + 16u] == 0x44u && t[i + 17u] == 0x8Bu && t[i + 18u] == 0x02u &&
                         t[i + 19u] == 0x44u && t[i + 20u] == 0x8Bu && t[i + 21u] == 0x4Au && t[i + 22u] == 0x04u &&
                         t[i + 33u] == 0x48u && t[i + 34u] == 0x69u && t[i + 35u] == 0xD0u &&
                         t[i + 36u] == 0x45u && t[i + 37u] == 0x1Au && t[i + 38u] == 0x63u && t[i + 39u] == 0x49u) {
                    bool is_find = false;
                    for (uint32_t k = 0x90u; k + 12u <= 0xB0u; ++k) {
                        if (t[i + k] == 0x48u && t[i + k + 1u] == 0x8Du && t[i + k + 2u] == 0x50u && t[i + k + 3u] == 0x10u &&
                            t[i + k + 4u] == 0x49u && t[i + k + 5u] == 0x0Fu && t[i + k + 6u] == 0x44u && t[i + k + 7u] == 0xD0u &&
                            t[i + k + 8u] == 0x48u && t[i + k + 9u] == 0x8Bu && t[i + k + 10u] == 0xC2u && t[i + k + 11u] == 0xC3u) {
                            is_find = true;
                            break;
                        }
                    }
                    if (is_find) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_p64 && m_w23_p64 != r) d_w23_p64 = true; else m_w23_p64 = r;
                    }
                }
                // FindObjById8 (0x00AD3220)
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x10u &&
                         t[i + 5u] == 0x57u && t[i + 6u] == 0x48u && t[i + 7u] == 0x83u && t[i + 8u] == 0xECu && t[i + 9u] == 0x30u &&
                         t[i + 10u] == 0x80u && t[i + 11u] == 0x3Du && t[i + 16u] == 0x00u &&
                         t[i + 17u] == 0x8Bu && t[i + 18u] == 0xDAu && t[i + 19u] == 0x48u && t[i + 20u] == 0x8Bu && t[i + 21u] == 0xF9u) {
                    bool has_scan = false;
                    for (uint32_t k = 0x70u; k + 7u <= 0xB8u; ++k) {
                        if (t[i + k] == 0x48u && t[i + k + 1u] == 0x8Bu && t[i + k + 2u] == 0x02u &&
                            t[i + k + 3u] == 0x39u && t[i + k + 4u] == 0x58u && t[i + k + 5u] == 0x08u && t[i + k + 6u] == 0x74u) {
                            has_scan = true;
                            break;
                        }
                    }
                    if (has_scan) {
                        const uint32_t r = pe.text.va + i;
                        if (out.find_obj_by_id8_count < ResolvedSigs::kMaxFindObjById8Sites) {
                            out.rva_find_obj_by_id8[out.find_obj_by_id8_count++] = r;
                        }
                    }
                }
                // CTrigger::IsValid / CAndTrigger::v[3] (0x00595530)
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x08u &&
                         t[i + 5u] == 0x55u && t[i + 6u] == 0x56u && t[i + 7u] == 0x57u &&
                         t[i + 8u] == 0x48u && t[i + 9u] == 0x8Du && t[i + 10u] == 0xACu && t[i + 11u] == 0x24u &&
                         t[i + 12u] == 0x90u && t[i + 13u] == 0xFEu && t[i + 14u] == 0xFFu && t[i + 15u] == 0xFFu &&
                         t[i + 16u] == 0x48u && t[i + 17u] == 0x81u && t[i + 18u] == 0xECu &&
                         t[i + 19u] == 0x70u && t[i + 20u] == 0x02u && t[i + 21u] == 0x00u && t[i + 22u] == 0x00u &&
                         t[i + 23u] == 0x0Fu && t[i + 24u] == 0x29u && t[i + 25u] == 0xB4u && t[i + 26u] == 0x24u) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w25_tiv && m_w25_tiv != r) d_w25_tiv = true; else m_w25_tiv = r;
                }
                // AcquireTempVarMap (0x005990F0)
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x08u &&
                         t[i + 5u] == 0x57u && t[i + 6u] == 0x48u && t[i + 7u] == 0x83u && t[i + 8u] == 0xECu && t[i + 9u] == 0x20u &&
                         t[i + 10u] == 0x8Bu && t[i + 11u] == 0x0Du &&
                         t[i + 16u] == 0x65u && t[i + 17u] == 0x48u && t[i + 18u] == 0x8Bu && t[i + 19u] == 0x04u &&
                         t[i + 20u] == 0x25u && t[i + 21u] == 0x58u && t[i + 22u] == 0x00u && t[i + 23u] == 0x00u && t[i + 24u] == 0x00u &&
                         t[i + 25u] == 0xBFu && t[i + 26u] == 0x28u && t[i + 27u] == 0x00u && t[i + 28u] == 0x00u && t[i + 29u] == 0x00u) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w25_aq && m_w25_aq != r) d_w25_aq = true; else m_w25_aq = r;
                }
                // SortedEquipRatio16 (0x01099840) & SortedEquipRatio24 (0x01099740) twins
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x6Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x20u &&
                         t[i + 5u] == 0x56u && t[i + 6u] == 0x41u && t[i + 7u] == 0x56u &&
                         t[i + 8u] == 0x49u && t[i + 9u] == 0x63u && t[i + 10u] == 0x70u && t[i + 11u] == 0x14u &&
                         t[i + 12u] == 0x33u && t[i + 13u] == 0xC0u && t[i + 14u] == 0x45u && t[i + 15u] == 0x33u && t[i + 16u] == 0xC9u &&
                         t[i + 17u] == 0x4Cu && t[i + 18u] == 0x8Bu && t[i + 19u] == 0xF2u &&
                         t[i + 20u] == 0x48u && t[i + 21u] == 0x8Bu && t[i + 22u] == 0xE9u &&
                         t[i + 0x47u] == 0x8Bu && t[i + 0x48u] == 0x99u && t[i + 0x49u] == 0x78u && t[i + 0x4Au] == 0x04u) {
                    const uint32_t r = pe.text.va + i;
                    if (t[i + 0x43u] == 0x4Cu && t[i + 0x44u] == 0x03u && t[i + 0x45u] == 0x4Fu && t[i + 0x46u] == 0x08u &&
                        t[i + 0x88u] == 0x48u && t[i + 0x89u] == 0x83u && t[i + 0x8Au] == 0xC7u && t[i + 0x8Bu] == 0x10u) {
                        if (m_w25_r16 && m_w25_r16 != r) d_w25_r16 = true; else m_w25_r16 = r;
                    } else if (t[i + 0x43u] == 0x4Cu && t[i + 0x44u] == 0x03u && t[i + 0x45u] == 0x4Fu && t[i + 0x46u] == 0x10u &&
                               t[i + 0x88u] == 0x48u && t[i + 0x89u] == 0x83u && t[i + 0x8Au] == 0xC7u && t[i + 0x8Bu] == 0x18u) {
                        if (m_w25_r24 && m_w25_r24 != r) d_w25_r24 = true; else m_w25_r24 = r;
                    }
                }
                // HasWarBetweenProvinces / SIDE1-SIDE2 (0x015E8160)
                else if (out.rva_find_war_overlord && out.rva_tag_get_country &&
                         t[i + 1u] == 0x89u && t[i + 2u] == 0x54u && t[i + 3u] == 0x24u && t[i + 4u] == 0x10u &&
                         t[i + 5u] == 0x48u && t[i + 6u] == 0x89u && t[i + 7u] == 0x4Cu && t[i + 8u] == 0x24u && t[i + 9u] == 0x08u &&
                         t[i + 10u] == 0x55u && t[i + 11u] == 0x53u && t[i + 12u] == 0x56u && t[i + 13u] == 0x57u &&
                         t[i + 14u] == 0x41u && t[i + 15u] == 0x54u && t[i + 16u] == 0x41u && t[i + 17u] == 0x55u &&
                         t[i + 0x17Du] == 0xE8u && t[i + 0x1CCu] == 0xE8u) {
                    int32_t rel1 = 0, rel2 = 0;
                    std::memcpy(&rel1, t + i + 0x17Eu, 4u);
                    std::memcpy(&rel2, t + i + 0x1CDu, 4u);
                    if (static_cast<int64_t>(pe.text.va + i + 0x182u) + rel1 == static_cast<int64_t>(out.rva_tag_get_country) &&
                        static_cast<int64_t>(pe.text.va + i + 0x1D1u) + rel2 == static_cast<int64_t>(out.rva_find_war_overlord)) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w26_war && m_w26_war != r) d_w26_war = true; else m_w26_war = r;
                    }
                }
                // SubUnitMatchesList (0x00A56F50)
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x08u &&
                         t[i + 5u] == 0x48u && t[i + 6u] == 0x89u && t[i + 7u] == 0x6Cu && t[i + 8u] == 0x24u && t[i + 9u] == 0x10u &&
                         t[i + 10u] == 0x48u && t[i + 11u] == 0x89u && t[i + 12u] == 0x74u && t[i + 13u] == 0x24u && t[i + 14u] == 0x18u &&
                         t[i + 15u] == 0x57u && t[i + 16u] == 0x48u && t[i + 17u] == 0x83u && t[i + 18u] == 0xECu && t[i + 19u] == 0x20u &&
                         t[i + 20u] == 0x48u && t[i + 21u] == 0x63u && t[i + 22u] == 0x5Au && t[i + 23u] == 0x0Cu &&
                         t[i + 24u] == 0x45u && t[i + 25u] == 0x33u && t[i + 26u] == 0xC0u &&
                         t[i + 0xE2u] == 0xE8u && t[i + 0xEDu] == 0xE8u) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w26_sub && m_w26_sub != r) d_w26_sub = true; else m_w26_sub = r;
                }
                // SupplyMaxProvVal (0x012B9910)
                else if (t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x10u &&
                         t[i + 5u] == 0x56u && t[i + 6u] == 0x48u && t[i + 7u] == 0x83u && t[i + 8u] == 0xECu && t[i + 9u] == 0x10u &&
                         t[i + 10u] == 0x48u && t[i + 11u] == 0x8Bu && t[i + 12u] == 0x99u &&
                         t[i + 13u] == 0x80u && t[i + 14u] == 0x00u && t[i + 15u] == 0x00u && t[i + 16u] == 0x00u &&
                         t[i + 17u] == 0x4Cu && t[i + 18u] == 0x8Bu && t[i + 19u] == 0xDAu &&
                         t[i + 20u] == 0x48u && t[i + 21u] == 0xC7u && t[i + 22u] == 0x02u &&
                         t[i + 23u] == 0x00u && t[i + 24u] == 0x00u && t[i + 25u] == 0x00u && t[i + 26u] == 0x00u) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w26_smax && m_w26_smax != r) d_w26_smax = true; else m_w26_smax = r;
                }
            } else if (b0 == 0x4Cu) {
                // Decision::Visible (0x0105BF80) & Decision::Available (0x0105BD40) twins
                if (t[i + 1u] == 0x8Bu && t[i + 2u] == 0xDCu &&
                    t[i + 3u] == 0x49u && t[i + 4u] == 0x89u && t[i + 5u] == 0x5Bu && t[i + 6u] == 0x08u &&
                    t[i + 7u] == 0x49u && t[i + 8u] == 0x89u && t[i + 9u] == 0x73u && t[i + 10u] == 0x10u &&
                    t[i + 11u] == 0x57u && t[i + 12u] == 0x48u && t[i + 13u] == 0x81u && t[i + 14u] == 0xECu &&
                    t[i + 15u] == 0xF0u && t[i + 16u] == 0x00u && t[i + 17u] == 0x00u && t[i + 18u] == 0x00u &&
                    t[i + 19u] == 0x48u && t[i + 20u] == 0x8Bu && (t[i + 21u] == 0xFAu || t[i + 21u] == 0xDAu) &&
                    t[i + 22u] == 0x48u && t[i + 23u] == 0x8Bu && t[i + 24u] == 0xF1u &&
                    t[i + 25u] == 0x80u && t[i + 26u] == 0x3Du) {
                    const uint32_t r = pe.text.va + i;
                    if (t[i + 0x159u] == 0x83u && t[i + 0x15Au] == 0xBEu &&
                        t[i + 0x15Bu] == 0xD4u && t[i + 0x15Cu] == 0x09u && t[i + 0x15Du] == 0x00u && t[i + 0x15Eu] == 0x00u) {
                        if (m_w25_dv && m_w25_dv != r) d_w25_dv = true; else m_w25_dv = r;
                    } else if (t[i + 0x177u] == 0x83u && t[i + 0x178u] == 0xBEu &&
                               t[i + 0x179u] == 0xCCu && t[i + 0x17Au] == 0x08u && t[i + 0x17Bu] == 0x00u && t[i + 0x17Cu] == 0x00u) {
                        if (m_w26_da && m_w26_da != r) d_w26_da = true; else m_w26_da = r;
                    }
                }
            } else if (b0 == 0x40u) {
                // UpdateFrontFlags (0x016C5450)
                if (t[i + 1u] == 0x55u && t[i + 2u] == 0x41u && t[i + 3u] == 0x54u && t[i + 4u] == 0x41u && t[i + 5u] == 0x57u &&
                    t[i + 6u] == 0x48u && t[i + 7u] == 0x83u && t[i + 8u] == 0xECu && t[i + 9u] == 0x30u &&
                    t[i + 10u] == 0x45u && t[i + 11u] == 0x33u && t[i + 12u] == 0xE4u &&
                    t[i + 13u] == 0x41u && t[i + 14u] == 0xBFu && t[i + 15u] == 0x01u && t[i + 16u] == 0x00u &&
                    t[i + 17u] == 0x00u && t[i + 18u] == 0x00u && t[i + 19u] == 0x48u && t[i + 20u] == 0x8Bu && t[i + 21u] == 0xE9u &&
                    t[i + 22u] == 0x44u && t[i + 23u] == 0x89u && t[i + 24u] == 0xA1u && t[i + 25u] == 0x24u && t[i + 26u] == 0x01u) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w26_frt && m_w26_frt != r) d_w26_frt = true; else m_w26_frt = r;
                }
                // SupplyObj60Dtor (0x0155FD60)
                else if (t[i + 1u] == 0x53u && t[i + 2u] == 0x48u && t[i + 3u] == 0x83u && t[i + 4u] == 0xECu && t[i + 5u] == 0x20u &&
                    t[i + 6u] == 0x48u && t[i + 7u] == 0x8Bu && t[i + 8u] == 0x19u &&
                    t[i + 9u] == 0x48u && t[i + 10u] == 0x85u && t[i + 11u] == 0xDBu && t[i + 12u] == 0x74u &&
                    t[i + 14u] == 0x48u && t[i + 15u] == 0x8Bu && t[i + 16u] == 0x53u && t[i + 17u] == 0x40u &&
                    t[i + 18u] == 0x48u && t[i + 19u] == 0x89u && t[i + 20u] == 0x7Cu && t[i + 21u] == 0x24u && t[i + 22u] == 0x30u &&
                    t[i + 23u] == 0x33u && t[i + 24u] == 0xFFu && t[i + 25u] == 0x48u && t[i + 26u] == 0x85u && t[i + 27u] == 0xD2u) {
                    bool has_60 = false;
                    for (uint32_t k = 0x60u; k + 5u <= 0x80u; ++k) {
                        if (t[i + k] == 0xBAu && t[i + k + 1u] == 0x60u && t[i + k + 2u] == 0x00u &&
                            t[i + k + 3u] == 0x00u && t[i + k + 4u] == 0x00u) {
                            has_60 = true;
                            break;
                        }
                    }
                    if (has_60) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_60 && m_w23_60 != r) d_w23_60 = true; else m_w23_60 = r;
                    }
                }
                // ClearCountrySlotF0 (0x00CAE990)
                else if (out.rva_tag_get_index &&
                         t[i + 1u] == 0x53u && t[i + 2u] == 0x48u && t[i + 3u] == 0x83u && t[i + 4u] == 0xECu && t[i + 5u] == 0x20u &&
                         t[i + 6u] == 0x83u && t[i + 7u] == 0x3Au && t[i + 8u] == 0x00u &&
                         t[i + 9u] == 0x48u && t[i + 10u] == 0x8Bu && t[i + 11u] == 0xD9u &&
                         t[i + 12u] == 0x75u && t[i + 13u] == 0x04u && t[i + 14u] == 0x33u && t[i + 15u] == 0xC0u &&
                         t[i + 16u] == 0xEBu && t[i + 17u] == 0x08u &&
                         t[i + 18u] == 0x48u && t[i + 19u] == 0x8Bu && t[i + 20u] == 0xCAu && t[i + 21u] == 0xE8u &&
                         t[i + 26u] == 0x48u && t[i + 27u] == 0x63u && t[i + 28u] == 0xC8u &&
                         t[i + 29u] == 0x48u && t[i + 30u] == 0x8Bu && t[i + 31u] == 0x43u && t[i + 32u] == 0x30u &&
                         t[i + 33u] == 0x48u && t[i + 34u] == 0x8Bu && t[i + 35u] == 0x14u && t[i + 36u] == 0xC8u &&
                         t[i + 37u] == 0x48u && t[i + 38u] == 0x85u && t[i + 39u] == 0xD2u && t[i + 40u] == 0x74u &&
                         t[i + 42u] == 0x48u && t[i + 43u] == 0xC7u && t[i + 44u] == 0x82u && t[i + 45u] == 0xF0u &&
                         t[i + 46u] == 0x00u && t[i + 47u] == 0x00u && t[i + 48u] == 0x00u) {
                    int32_t rel = 0; std::memcpy(&rel, t + i + 22u, 4u);
                    if (static_cast<int64_t>(pe.text.va + i + 26u) + rel == static_cast<int64_t>(out.rva_tag_get_index)) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_clr && m_w23_clr != r) d_w23_clr = true; else m_w23_clr = r;
                    }
                }
            }
        }
        if (m_w23_rng && !d_w23_rng) out.rva_supply_prov_range_dtor = m_w23_rng;
        if (m_w23_e8  && !d_w23_e8)  out.rva_supply_obj_e8_dtor     = m_w23_e8;
        if (m_w23_60  && !d_w23_60)  out.rva_supply_obj_60_dtor     = m_w23_60;
        if (m_w23_f32 && !d_w23_f32) out.rva_gs_find_int32_arr      = m_w23_f32;
        if (m_w23_p64 && !d_w23_p64) out.rva_rh24_pair64_find       = m_w23_p64;
        if (m_w23_clr && !d_w23_clr) out.rva_clear_ctry_slot_f0     = m_w23_clr;

        if (m_w25_tiv && !d_w25_tiv) {
            out.rva_trigger_is_valid = m_w25_tiv;
            const uint8_t* p = pe.RvaToPtr(m_w25_tiv, 0x80u);
            if (p) {
                // 0x3F: E8 <rel32> -> CScopedProfiler::Ctor (0x25555F0)
                if (p[0x3Fu] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x40u, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_tiv + 0x44u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x30u)) {
                        const uint32_t prof_rva = static_cast<uint32_t>(dst);
                        const uint8_t* pp = pe.RvaToPtr(prof_rva, 0x30u);
                        if (pp && pp[0x23u] == 0x80u && pp[0x24u] == 0x3Du && pp[0x29u] == 0x00u) {
                            int32_t prel = 0; std::memcpy(&prel, pp + 0x25u, 4u);
                            const int64_t pdst = static_cast<int64_t>(prof_rva + 0x2Au) + prel;
                            if (pdst > 0 && pdst < static_cast<int64_t>(pe.size_of_image)) {
                                out.rva_prof_enabled_flag = static_cast<uint32_t>(pdst);
                            }
                        }
                    }
                }
                // 0x4B: E8 <rel32> -> CheckScopeValid (0x00597C40)
                if (p[0x4Bu] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x4Cu, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_tiv + 0x50u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                        out.rva_check_scope_valid = static_cast<uint32_t>(dst);
                    }
                }
                // 0x68: 80 3D <rel32> 00 -> rva_trig_log_flag (0x03697C9B)
                if (p[0x68u] == 0x80u && p[0x69u] == 0x3Du && p[0x6Eu] == 0x00u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x6Au, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_tiv + 0x6Fu) + rel;
                    if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) {
                        out.rva_trig_log_flag = static_cast<uint32_t>(dst);
                    }
                }
            }
        }
        if (m_w25_aq && !d_w25_aq) {
            out.rva_acquire_temp_varmap = m_w25_aq;
            const uint8_t* p = pe.RvaToPtr(m_w25_aq, 0x20u);
            if (p && p[0x0Au] == 0x8Bu && p[0x0Bu] == 0x0Du) {
                int32_t rel = 0; std::memcpy(&rel, p + 0x0Cu, 4u);
                const int64_t dst = static_cast<int64_t>(m_w25_aq + 0x10u) + rel;
                if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) {
                    out.rva_hoi4_tls_index = static_cast<uint32_t>(dst);
                }
            }
        }
        if (m_w25_r16 && !d_w25_r16) out.rva_sorted_equip_ratio16 = m_w25_r16;
        if (m_w25_r24 && !d_w25_r24) out.rva_sorted_equip_ratio24 = m_w25_r24;
        if (m_w25_dv  && !d_w25_dv) {
            out.rva_decision_visible = m_w25_dv;
            const uint8_t* p = pe.RvaToPtr(m_w25_dv, 0x1D0u);
            if (p) {
                if (p[0x19u] == 0x80u && p[0x1Au] == 0x3Du && p[0x1Fu] == 0x00u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x1Bu, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_dv + 0x20u) + rel;
                    if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) {
                        out.rva_decision_nochecks = static_cast<uint32_t>(dst);
                    }
                }
                if (p[0x192u] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x193u, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_dv + 0x197u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) out.rva_scope_ctor = static_cast<uint32_t>(dst);
                }
                if (p[0x1A3u] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x1A4u, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_dv + 0x1A8u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) out.rva_scope_set_ctry = static_cast<uint32_t>(dst);
                }
                if (p[0x1C2u] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x1C3u, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_dv + 0x1C7u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) out.rva_scope_dtor = static_cast<uint32_t>(dst);
                }
            }
        }

        if (m_w26_war  && !d_w26_war)  out.rva_has_war_between_provs = m_w26_war;
        if (m_w26_sub  && !d_w26_sub) {
            out.rva_subunit_matches_list = m_w26_sub;
            const uint8_t* p = pe.RvaToPtr(m_w26_sub, 0x100u);
            if (p) {
                if (p[0xE2u] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0xE3u, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w26_sub + 0xE7u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) out.rva_cat_id_to_mask = static_cast<uint32_t>(dst);
                }
                if (p[0xEDu] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0xEEu, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w26_sub + 0xF2u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) out.rva_subunit_cat_mask = static_cast<uint32_t>(dst);
                }
            }
        }
        if (m_w26_da   && !d_w26_da) {
            out.rva_decision_available = m_w26_da;
            const uint8_t* p = pe.RvaToPtr(m_w26_da, 0x180u);
            if (p && p[0x16Eu] == 0xE8u) {
                int32_t rel = 0; std::memcpy(&rel, p + 0x16Fu, 4u);
                const int64_t dst = static_cast<int64_t>(m_w26_da + 0x173u) + rel;
                if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                    const uint8_t* hp = pe.RvaToPtr(static_cast<uint32_t>(dst), 0x40u);
                    // 0x23: 41 B8 <imm32> (mov r8d, mod_id_22a)
                    if (hp && hp[0x23u] == 0x41u && hp[0x24u] == 0xB8u) {
                        uint32_t mid = 0; std::memcpy(&mid, hp + 0x25u, 4u);
                        out.dec_can_take_mod_id = mid;
                    }
                }
            }
        }
        if (m_w26_smax && !d_w26_smax) out.rva_supply_max_prov_val = m_w26_smax;
        if (m_w26_frt  && !d_w26_frt)  out.rva_update_front_flags  = m_w26_frt;
        }
    }
}

void PackToVectors(const ResolvedSigs& s,
                   std::vector<uint32_t>& rvas,
                   std::vector<uint32_t>& offs,
                   uint8_t extra[kExtraBytes]) {
    rvas = {
        s.iat_heap_alloc,
        s.iat_heap_free,
        s.iat_heap_realloc,
        s.iat_heap_size,
        s.iat_switch_to_thread,
        s.rva_crt_heap_ptr,
        s.rva_mod_def_db_ptr,
        s.rva_dlc_mask_fn_ptr,
        s.rva_task_wait,
        s.rva_task_add_worker,
        s.rva_worker_entry,
        s.rva_task_init_base,
        s.rva_task_init,
        s.rva_hourly_tick,
        s.rva_ingame_idler_vtbl,
        s.rva_ingame_idler_upd,
        s.rva_ingame_idler_rndr,
        s.rva_swapchain_present,
        s.rva_modifier_get_value,
        s.rva_var_map_find,
        s.rva_array_insert_8[0],
        s.rva_array_insert_8[1],
        s.rva_array_insert_8[2],
        s.rva_array_insert_8[3],
        s.array_insert_8_count,
        s.rva_worker_try_pop,
        s.rva_supply_heap_sift,
        s.rva_strategic_air_upd,
        s.rva_gamestate_ptr,
        s.rva_supply_heap_sift2,
        s.rva_sparse_remove_all,
        s.rva_varmap_try_emplace,
        s.rva_varmap_get_or_ins,
        s.rva_tag_get_index,
        s.rva_tag_get_country,
        s.rva_trade_influence,
        s.rva_tag_get_country2,
        s.rva_frustum_cull,
        s.rva_script_val_eval,
        s.rva_sparse_lookup,
        s.rva_is_at_war_with,
        s.rva_gauss_a_ptr,
        s.rva_gauss_b_ptr,
        s.rva_gauss_c_ptr,
        s.rva_score_day_ptr,
        s.rva_score_mul_ptr,
        s.rva_rel_can_trade,
        s.rva_gauss_series,
        s.rva_score_eval,
        s.rva_rh24_try_emplace,
        s.rva_arr4_push_back,
        s.rva_supply_motor_ptr,
        s.rva_hoi4_op_delete,
        s.rva_sound_set_flag,
        s.rva_sound_get_inner,
        s.rva_sound_destroy,
        s.rva_sv_formula_eval,
        s.rva_tree48_clear,
        s.rva_supply_motor_fac,
        s.rva_sound_fade_upd,
        s.rva_unit_supply_scan,
        s.rva_varmap_clear,
        s.rva_fixed_sqrt,
        s.rva_supply_memo_lookup,
        s.rva_arr4_resize,
        s.rva_missing_ref_lookup,
        s.rva_resource_calc,
        s.rva_heap8_sift_down,
        s.rva_state_ctrl_match,
        s.rva_tag_is_same,
        s.rva_supply_dijkstra1,
        s.rva_supply_dijkstra2,
        s.rva_dijk_sea_dist_ptr,
        s.rva_dijk_hub_cost_a,
        s.rva_dijk_hub_cost_b,
        s.rva_dijk_naval_mul,
        s.rva_dijk_naval_add,
        s.rva_dijk_naval_min,
        s.rva_dijk_calc_hub_cost,
        s.rva_rh12_try_emplace,
        s.rva_naval_astar,
        s.rva_naval_can_traverse,
        s.rva_naval_reconstruct,
        s.rva_naval_canal_ok,
        s.rva_naval_has_port,
        s.rva_state_res_output,
        s.rva_game_static_ptr,
        s.rva_has_active_res,
        s.rva_find_state_path,
        s.rva_find_war_overlord,
        s.rva_find_ally_overlord,
        s.rva_supply_motor_req,
        s.rva_bsearch40,
        s.rva_airbase_update,
        s.rva_state_trade_sync,
        s.rva_sort_item16,
        s.rva_fill_u16,
        s.rva_ringbuf_accum64,
        s.rva_gauss_mul_leaf,
        s.rva_state_path_recon,
        s.rva_is_allied_slow,
        s.rva_air_wing_check1,
        s.rva_air_wing_check2,
        s.rva_air_wing_check3,
        s.rva_air_wing_stat,
        s.rva_air_table_ptr,
        s.rva_air_mult_ptr,
        s.rva_hoi4_op_new,
        s.rva_trade_item_ctor,
        s.rva_trade_entry_dtor,
        s.rva_trade_arr_erase,
        s.rva_airbase_count_sum,
        s.rva_state_get_mod_val,
        s.rva_state_get_res_base,
        s.rva_reset_supply_work,
        s.rva_reset_sparse_data,
        s.rva_sparse_clear_arr,
        s.rva_supply_clear_b8,
        s.rva_supply_clear_2a8,
        s.rva_zlib_deflate_init2,
        s.rva_zlib_deflate,
        s.rva_zlib_deflate_end,
        s.rva_zlib_deflate_reset,
        s.rva_zlib_inflate_init2,
        s.rva_zlib_inflate_init,
        s.rva_zlib_inflate,
        s.rva_zlib_inflate_end,
        s.rva_zlib_crc32_little,
        s.rva_zlib_adler32,
        s.rva_md5_transform,
        s.rva_murmurhash3_stream,
        s.rva_mp_send_chunk,
        s.rva_mp_recv_chunk,
        s.rva_sv_guard_ctor,
        s.rva_sv_guard_dtor,
        s.rva_and_trig_eval,
        s.rva_nor_trig_eval,
        s.rva_or_trig_eval,
        s.rva_sort_render16,
        s.rva_get_token_str,
        s.rva_grow_str_table,
        s.rva_tok_init_flag,
        s.rva_tok_max_idx,
        s.rva_tok_empty_str,
        s.rva_tok_rwlock,
        s.rva_tok_str_table,
        s.rva_flip_dir,
        s.rva_sup_par_reset,
        s.rva_sup_par_merge,
        s.rva_sup_arr_ins1,
        s.rva_sup_arr_ins2,
        s.rva_has_block_order,
    };
    for (size_t i = 0; i < kMaxFindHashStrSites; ++i) {
        rvas.push_back(s.rva_find_hash_str[i]);
    }
    rvas.push_back(s.find_hash_str_count);
    rvas.push_back(s.rva_peace_apply_treaty);
    rvas.push_back(s.rva_peace_return_occ);
    rvas.push_back(s.rva_peace_on_actions);
    rvas.push_back(s.rva_state_return_occ);
    rvas.push_back(s.rva_state_set_ctrl);
    rvas.push_back(s.rva_enemies_rebuild_dty);
    rvas.push_back(s.rva_enemies_reg_provs);
    rvas.push_back(s.rva_arr8_push_back);
    rvas.push_back(s.rva_sup_par_score_accum);
    rvas.push_back(s.rva_state_get_res_amt);
    rvas.push_back(s.mod_local_res_factor_id);
    rvas.push_back(s.rva_state_res_export);
    rvas.push_back(s.rva_state_extra_res_fn);
    rvas.push_back(s.rva_fixed_sqrt_wrap);
    rvas.push_back(s.rva_map_get_dist);
    rvas.push_back(s.rva_sup_score_emplace16);
    rvas.push_back(s.rva_heap32_sift_down);
    rvas.push_back(s.rva_can_pass_state_own);
    rvas.push_back(s.rva_can_naval_sup_adj);
    rvas.push_back(s.rva_adj_get_edge);
    rvas.push_back(s.rva_adj_can_pass_a);
    rvas.push_back(s.rva_adj_get_strat_navy);
    rvas.push_back(s.rva_adj_check_sea_1);
    rvas.push_back(s.rva_adj_check_sea_2);
    rvas.push_back(s.rva_adj_check_rule);
    rvas.push_back(s.rva_adj_can_pass_b);
    rvas.push_back(s.rva_sup_naval_rail);
    rvas.push_back(s.rva_sup_erms_site[0]);
    rvas.push_back(s.rva_sup_erms_site[1]);
    rvas.push_back(s.rva_sup_erms_site[2]);
    rvas.push_back(s.ally_rel_type_id);
    rvas.push_back(s.rva_weather_hourly_math);
    rvas.push_back(s.rva_weather_const_sub);
    rvas.push_back(s.rva_weather_const_mul);
    rvas.push_back(s.rva_weather_log_flag);
    rvas.push_back(s.rva_weather_mod_clear);
    rvas.push_back(s.rva_weather_mod_getdef);
    rvas.push_back(s.rva_weather_mod_add);
    rvas.push_back(s.rva_sup_unit_weight);
    rvas.push_back(s.rva_sup_unit_weight_mul);
    rvas.push_back(s.rva_sup_prov_collect);
    rvas.push_back(s.rva_air_wing_flag_sum);
    rvas.push_back(s.rva_air_get_bases_list);
    rvas.push_back(s.rva_entity_dirty_check);
    rvas.push_back(s.rva_entity_chk_fn1);
    rvas.push_back(s.rva_entity_chk_fn2);
    rvas.push_back(s.rva_entity_chk_fn3);
    rvas.push_back(s.rva_burning_toggle);
    rvas.push_back(s.rva_burning_set_on);
    rvas.push_back(s.rva_burning_anim_fn1);
    rvas.push_back(s.rva_burning_anim_fn2);
    rvas.push_back(s.rva_burning_idle_str);
    rvas.push_back(s.rva_get_temp_varmap);
    rvas.push_back(s.rva_varmap_get_var);
    rvas.push_back(s.rva_varmap_has_var);
    rvas.push_back(s.rva_rh160_try_emplace);
    rvas.push_back(s.rva_startup_pair_loop);
    rvas.push_back(s.rva_startup_pair_cont);
    rvas.push_back(s.rva_w3_frustum_loop);
    rvas.push_back(s.rva_w3_frustum_cull);
    rvas.push_back(s.rva_w3_frustum_pass);
    rvas.push_back(s.rva_gmap_update);
    rvas.push_back(s.rva_trade_eligible_scan);
    rvas.push_back(s.rva_arr24_resize);
    rvas.push_back(s.rva_bldg_health_ratio);
    rvas.push_back(s.rva_entity_anim_update);
    rvas.push_back(s.rva_str_hashmap_find);
    rvas.push_back(s.rva_switch_to_thread_thunk);
    rvas.push_back(s.rva_hourly_wait_yield);
    rvas.push_back(s.rva_pdx_new_del_alloc);
    rvas.push_back(s.rva_small_alloc_vtbl);
    rvas.push_back(s.rva_prov_get_dist);
    rvas.push_back(s.rva_sup_dist_mul_ptr);
    rvas.push_back(s.rva_update_naval_zones);
    rvas.push_back(s.rva_get_naval_access);
    rvas.push_back(s.rva_can_pass_naval_reg);
    rvas.push_back(s.rva_rail_river_dijk);
    rvas.push_back(s.rva_rail_res_arr_ctor);
    rvas.push_back(s.rva_rail_res_assign);
    rvas.push_back(s.rva_river_mgr_ptr);
    rvas.push_back(s.rva_river_lvl_ptr);
    rvas.push_back(s.rva_rail_cap_g1);
    rvas.push_back(s.rva_rail_cap_g2);
    rvas.push_back(s.rva_rail_cap_g3);
    rvas.push_back(s.rva_supply_prov_range_dtor);
    rvas.push_back(s.rva_supply_obj_e8_dtor);
    rvas.push_back(s.rva_supply_obj_60_dtor);
    rvas.push_back(s.rva_gs_find_int32_arr);
    rvas.push_back(s.rva_rh24_pair64_find);
    rvas.push_back(s.rva_clear_ctry_slot_f0);
    for (size_t i = 0; i < ResolvedSigs::kMaxFindObjById8Sites; ++i) {
        rvas.push_back(s.rva_find_obj_by_id8[i]);
    }
    rvas.push_back(s.find_obj_by_id8_count);
    rvas.push_back(s.rva_trigger_is_valid);
    rvas.push_back(s.rva_acquire_temp_varmap);
    rvas.push_back(s.rva_sorted_equip_ratio16);
    rvas.push_back(s.rva_sorted_equip_ratio24);
    rvas.push_back(s.rva_decision_visible);
    rvas.push_back(s.rva_prof_enabled_flag);
    rvas.push_back(s.rva_trig_log_flag);
    rvas.push_back(s.rva_check_scope_valid);
    rvas.push_back(s.rva_hoi4_tls_index);
    rvas.push_back(s.rva_decision_nochecks);
    rvas.push_back(s.rva_scope_ctor);
    rvas.push_back(s.rva_scope_set_ctry);
    rvas.push_back(s.rva_scope_dtor);
    rvas.push_back(s.rva_has_war_between_provs);
    rvas.push_back(s.rva_subunit_matches_list);
    rvas.push_back(s.rva_cat_id_to_mask);
    rvas.push_back(s.rva_subunit_cat_mask);
    rvas.push_back(s.rva_decision_available);
    rvas.push_back(s.dec_can_take_mod_id);
    rvas.push_back(s.rva_supply_max_prov_val);
    rvas.push_back(s.rva_update_front_flags);
    rvas.push_back(s.rva_zlib_inflate_reset);
    rvas.push_back(s.rva_delete_2d_object);
    rvas.push_back(s.rva_unregister_2d_obj);
    rvas.push_back(s.rva_remove_ptr_arr);
    rvas.push_back(s.rva_any_ctry_rel_state2);
    rvas.push_back(s.rva_get_prov_edge_target);
    rvas.push_back(s.rva_find_sorted_entry12);
    rvas.push_back(s.rva_get_or_load_shader);
    rvas.push_back(s.rva_open_texture_file);
    rvas.push_back(s.rva_msvc_str_dtor);
    rvas.push_back(s.rva_update_2d_tree);
    rvas.push_back(s.rva_mp_send_chunks);
    rvas.push_back(s.rva_mp_on_chunk_rx);
    rvas.push_back(s.rva_mp_start_transfer);
    rvas.push_back(s.rva_mp_transfer_dtor);
    rvas.push_back(s.rva_mp_op_new);
    rvas.push_back(s.rva_mp_send_chunk_ctor);
    rvas.push_back(s.rva_mp_post_command);
    rvas.push_back(s.rva_mp_steam_send_pkt);
    rvas.push_back(s.rva_locked_remove_ptr);
    rvas.push_back(s.rva_locked_rem_lock);
    rvas.push_back(s.rva_locked_rem_unlock);
    rvas.push_back(s.rva_locked_rem_mtx);
    rvas.push_back(s.rva_effect_execute);
    rvas.push_back(s.rva_effect_check_scope);
    rvas.push_back(s.rva_effect_log_slot);
    rvas.push_back(s.rva_effect_list_exec);
    rvas.push_back(s.rva_build_var_name);
    rvas.push_back(s.rva_resolve_varmap);
    rvas.push_back(s.rva_is_in_array_trig);
    rvas.push_back(s.rva_cgui_cleanup);
    rvas.push_back(s.rva_cgui_post_cleanup);
    rvas.push_back(s.rva_equip_is_all_zero);
    rvas.push_back(s.rva_equip_get_amount);
    rvas.push_back(s.rva_country_tag_mgr);
    rvas.push_back(s.rva_order_get_root);
    rvas.push_back(s.rva_order_get_parent);
    rvas.push_back(s.rva_order_update_cache);
    rvas.push_back(s.rva_rwlock_wlock);
    rvas.push_back(s.rva_rwlock_wunlock);
    rvas.push_back(s.rva_order_find_owner);
    rvas.push_back(s.rva_accum_subunit_stats);
    rvas.push_back(s.rva_land_astar_zero_loop);
    rvas.push_back(s.rva_tshare_v16);
    rvas.push_back(s.rva_railway_astar);
    rvas.push_back(s.rva_parfor_ai_update);
    rvas.push_back(s.rva_lambda_ai_update);
    rvas.push_back(s.rva_parfor_ctry_hourly);
    rvas.push_back(s.rva_lambda_ctry_hourly);
    rvas.push_back(s.rva_fn_ctry_hourly_body);
    rvas.push_back(s.rva_parfor_ctry_daily);
    rvas.push_back(s.rva_lambda_ctry_daily);
    rvas.push_back(s.rva_fn_ctry_daily_body);
    rvas.push_back(s.rva_parfor_sup_ctry);
    rvas.push_back(s.rva_lambda_sup_ctry);
    rvas.push_back(s.rva_fn_sup_ctry_body);
    rvas.push_back(s.rva_theatre_begin_bundle);
    rvas.push_back(s.rva_theatre_end_bundle);
    rvas.push_back(s.rva_theatre_batch_refcount);
    rvas.push_back(s.rva_theatre_batch_refcount2);
    rvas.push_back(s.rva_event_exec_immediate);
    rvas.push_back(s.rva_select_event_option);
    rvas.push_back(s.rva_carea_add_province);
    rvas.push_back(s.rva_carea_prov_register);
    rvas.push_back(s.rva_carea_arr_push);
    rvas.push_back(s.rva_carea_dirty_guard);
    rvas.push_back(s.rva_carea_dirty_flag);
    rvas.push_back(s.rva_carea_match_entries);
    rvas.push_back(s.rva_carea_resolve_alt);
    rvas.push_back(s.rva_carea_has_common_pair16);
    rvas.push_back(s.rva_diplo_has_special_rel);
    rvas.push_back(s.rva_diplo_has_access_to);
    rvas.push_back(s.rva_diplo_has_wargoal_action);
    rvas.push_back(s.rva_scripted_win_mgr_upd);
    rvas.push_back(s.rva_localq_try_pop);
    rvas.push_back(s.rva_globalq_try_pop);
    rvas.push_back(s.rva_worker_wake);
    rvas.push_back(s.rva_parfor_sup_nonlocal);
    rvas.push_back(s.rva_lambda_sup_nonlocal);
    rvas.push_back(s.rva_fb_sup_nonlocal);
    rvas.push_back(s.rva_parfor_ctry_daily2);
    rvas.push_back(s.rva_lambda_ctry_daily2);
    rvas.push_back(s.rva_fb_ctry_daily2);
    rvas.push_back(s.rva_parfor_active_ctry);
    rvas.push_back(s.rva_lambda_active_ctry);
    rvas.push_back(s.rva_fb_active_ctry);
    rvas.push_back(s.rva_parfor_trade_p2);
    rvas.push_back(s.rva_lambda_trade_p2);
    rvas.push_back(s.rva_fb_trade_p2);
    rvas.push_back(s.rva_parfor_sup_score);
    rvas.push_back(s.rva_lambda_sup_score);
    rvas.push_back(s.rva_fb_sup_score);
    rvas.push_back(s.rva_parfor_sup_rail);
    rvas.push_back(s.rva_lambda_sup_rail);
    rvas.push_back(s.rva_fb_sup_rail);
    rvas.push_back(s.rva_supply_update_main);
    rvas.push_back(s.rva_supply_nonlocal_route);
    rvas.push_back(s.rva_rebuild_hub_rail);
    rvas.push_back(s.rva_supply_hub_prov_dist);
    rvas.push_back(s.rva_supply_hub_ally_motor);
    rvas.push_back(s.rva_trig_ret_false);
    rvas.push_back(s.rva_trig_req_zero);
    rvas.push_back(s.rva_scripted_trig_eval);
    rvas.push_back(s.rva_has_idea_trig_eval);
    rvas.push_back(s.rva_idea_is_char_token);
    rvas.push_back(s.rva_ctry_flag_trig_eval);
    rvas.push_back(s.rva_glob_flag_trig_eval);
    rvas.push_back(s.rva_flag_container_find);
    rvas.push_back(s.rva_flag_container_add);
    rvas.push_back(s.rva_flag_container_rem);
    rvas.push_back(s.rva_has_tech_trig_eval);
    rvas.push_back(s.rva_is_neighbor_trig_eval);
    rvas.push_back(s.rva_has_war_with_trig_eval);
    rvas.push_back(s.rva_is_major_trig_eval);
    rvas.push_back(s.rva_has_gov_trig_eval);
    rvas.push_back(s.rva_orig_tag_trig_eval);
    rvas.push_back(s.rva_tag_trig_eval);
    rvas.push_back(s.rva_on_actions_fire);
    rvas.push_back(s.rva_foreach_scope_eff_exec);
    rvas.push_back(s.rva_update_country_trade);
    rvas.push_back(s.rva_sv_get_or_create_var);
    rvas.push_back(s.rva_sv_clear_var);
    rvas.push_back(s.rva_varmap_clear_arr);
    rvas.push_back(s.rva_sv_special_token);
    rvas.push_back(s.rva_ctry_calc_modifier);
    rvas.push_back(s.rva_dyn_mod_add_to);
    rvas.push_back(s.rva_mod_add_single);
    rvas.push_back(s.rva_mod_clear);
    rvas.push_back(s.rva_mod_dtor);
    rvas.push_back(s.rva_parfor_ai_update_v3);
    rvas.push_back(s.rva_lambda_ai_update_v3);
    rvas.push_back(s.rva_parfor_sup_consumer);
    rvas.push_back(s.rva_lambda_sup_consumer);
    rvas.push_back(s.rva_parfor_sup_prov);
    rvas.push_back(s.rva_lambda_sup_prov);
    rvas.push_back(s.rva_parfor_sup_hub);
    rvas.push_back(s.rva_lambda_sup_hub);
    rvas.push_back(s.rva_parfor_sup_ctry2);
    rvas.push_back(s.rva_lambda_sup_ctry2);
    rvas.push_back(s.rva_ai_role_template_score);
    rvas.push_back(s.rva_scripted_diplo_v34);
    rvas.push_back(s.rva_scripted_diplo_v39);
    rvas.push_back(s.rva_scripted_diplo_v60);
    rvas.push_back(s.rva_reinforce_hourly_upd);
    rvas.push_back(s.rva_reinforce_upd_equip);
    rvas.push_back(s.rva_army_apply_attrition);
    rvas.push_back(s.rva_naval_mission_hourly);
    rvas.push_back(s.rva_naval_spot_start);
    rvas.push_back(s.rva_naval_spot_mid);
    rvas.push_back(s.rva_naval_spot_end);
    rvas.push_back(s.rva_is_oos_log_enabled);
    rvas.push_back(s.rva_tf_comp_subtract);
    rvas.push_back(s.rva_find_reinf_tf);
    rvas.push_back(s.rva_tf_check_comp);
    rvas.push_back(s.rva_tf_get_mod_value);
    rvas.push_back(s.rva_render_2d_tree);
    rvas.push_back(s.rva_gui_global_ptr);
    rvas.push_back(s.rva_ptr_arr_push_back);
    rvas.push_back(s.rva_entity_quadtree_upd);
    rvas.push_back(s.rva_decision_cat_list_upd);
    rvas.push_back(s.rva_decision_cat_alert_upd);
    rvas.push_back(s.rva_gather_overlay_gui);
    rvas.push_back(s.rva_dec_mgr_rebuild);
    rvas.push_back(s.rva_dec_mgr_clear);
    rvas.push_back(s.rva_dec_mgr_dtor);
    rvas.push_back(s.rva_loc_find_by_hash);
    rvas.push_back(s.rva_loc_mutator1);
    rvas.push_back(s.rva_loc_mutator2);
    rvas.push_back(s.rva_loc_mutator3);
    rvas.push_back(s.rva_country_army_loop);
    rvas.push_back(s.rva_meta_trig_eval);
    rvas.push_back(s.rva_meta_trig_tt1);
    rvas.push_back(s.rva_meta_trig_tt2);
    rvas.push_back(s.rva_meta_eff_exec);
    rvas.push_back(s.rva_meta_eff_tt);
    offs = {
        s.off_task_impl,
        s.off_task_state,
        s.off_worker_priority,
        s.off_present_vsync,
        s.off_gs_tag_to_idx,
        s.off_gs_countries,
        s.off_tshare_members_ptr,
        s.off_tshare_members_cnt,
        s.off_country_tech,
        s.off_tech_id,
        s.off_ctech_entries_ptr,
        s.off_ctech_entries_cnt,
        s.off_entry_excl_ptr,
        s.off_entry_excl_cnt,
        s.off_entry_status,
        s.off_entry_techdef,
        s.off_entry_level,
        s.off_techdef_maxlvl,
        s.off_ctry_access_mgr,
        s.off_access_list[0],
        s.off_access_list[1],
        s.off_access_list[2],
        s.off_access_list[3],
        s.off_access_list[4],
    };
    std::memset(extra, 0, kExtraBytes);
    extra[0] = s.near_task_wait;
    extra[1] = s.near_worker_entry;
    extra[2] = s.near_task_init;
    extra[3] = s.near_hourly_tick;
    extra[4] = s.near_ingame_idler_rndr;
    extra[5] = s.near_swapchain_present;
    extra[6] = s.near_modifier_get_val;
    extra[7] = s.near_var_map_find;
    for (size_t i = 0; i < kMaxArrayInsertSites; ++i) {
        extra[8 + i] = s.near_array_insert_8[i];
    }
    extra[12] = s.near_worker_try_pop;
    extra[13] = s.near_supply_heap_sift;
    extra[14] = s.near_strategic_air_upd;
    extra[15] = s.near_supply_heap_sift2;
    extra[16] = s.near_sparse_remove_all;
    extra[17] = s.near_varmap_try_empl;
    extra[18] = s.near_varmap_get_or_ins;
    extra[19] = s.near_tag_get_index;
    extra[20] = s.near_tag_get_country;
    extra[21] = s.near_trade_influence;
    extra[22] = s.near_tag_get_country2;
    extra[23] = s.near_frustum_cull;
    extra[24] = s.near_script_val_eval;
    extra[25] = s.near_sparse_lookup;
    extra[26] = s.near_is_at_war_with;
    extra[27] = s.near_rel_can_trade;
    extra[28] = s.near_gauss_series;
    extra[29] = s.near_score_eval;
    extra[30] = s.near_rh24_try_emplace;
    extra[31] = s.near_arr4_push_back;
    extra[32] = s.near_tree48_clear;
    extra[33] = s.near_supply_motor_fac;
    extra[34] = s.near_sound_fade_upd;
    extra[35] = s.near_unit_supply_scan;
    extra[36] = s.near_varmap_clear;
    extra[37] = s.near_fixed_sqrt;
    extra[38] = s.near_supply_memo_lk;
    extra[39] = s.near_arr4_resize;
    extra[40] = s.near_missing_ref_lk;
    extra[41] = s.near_resource_calc;
    extra[42] = s.near_heap8_sift_down;
    extra[43] = s.near_state_ctrl_match;
    extra[44] = s.near_tag_is_same;
    extra[45] = s.near_supply_dijkstra1;
    extra[46] = s.near_supply_dijkstra2;
    extra[47] = s.near_naval_astar;
    extra[48] = s.near_naval_can_trav;
    extra[49] = s.near_state_res_output;
    extra[50] = s.near_has_active_res;
    extra[51] = s.near_find_state_path;
    extra[52] = s.near_find_war_overlord;
    extra[53] = s.near_find_ally_overlord;
    extra[54] = s.near_supply_motor_req;
    extra[55] = s.near_bsearch40;
    extra[56] = s.near_airbase_update;
    extra[57] = s.near_state_trade_sync;
    extra[58] = s.near_sort_item16;
    extra[59] = s.near_fill_u16;
    extra[60] = s.near_ringbuf_accum64;
    extra[61] = s.near_gauss_mul_leaf;
    extra[62] = s.near_airbase_count_sum;
    extra[63] = s.near_state_get_mod_val;
    extra[64] = s.near_state_get_res_base;
    extra[65] = s.near_reset_supply_work;
    extra[66] = s.near_reset_sparse_data;
    extra[67] = s.near_md5_transform;
    extra[68] = s.near_murmurhash3_stream;
    extra[69] = s.near_mp_send_chunk;
    extra[70] = s.near_mp_recv_chunk;
    extra[71] = s.near_sv_formula_eval;
    extra[72] = s.near_and_trig_eval;
    extra[73] = s.near_nor_trig_eval;
    extra[74] = s.near_or_trig_eval;
    extra[75] = s.near_sort_render16;
    extra[76] = s.near_get_token_str;
    extra[77] = s.near_grow_str_table;
    extra[78] = s.near_flip_dir;
    extra[79] = s.near_sup_par_reset;
    extra[80] = s.near_sup_par_merge;
    extra[81] = s.near_has_block_order;
    for (size_t i = 0; i < kMaxFindHashStrSites; ++i) {
        extra[82 + i] = s.near_find_hash_str[i];
    }
    extra[106] = s.near_peace_apply_treaty;
    extra[107] = s.near_peace_return_occ;
    extra[108] = s.near_peace_on_actions;
    extra[109] = s.near_state_return_occ;
    extra[110] = s.near_state_set_ctrl;
    extra[111] = s.near_enemies_rebuild_dty;
    extra[112] = s.near_enemies_reg_provs;
    extra[113] = s.near_sup_par_score_accum;
    extra[114] = s.near_state_get_res_amt;
    extra[115] = s.near_state_res_export;
    extra[116] = s.near_fixed_sqrt_wrap;
    extra[117] = s.near_map_get_dist;
    extra[118] = s.near_sup_score_emplace16;
    extra[119] = s.near_heap32_sift_down;
    extra[120] = s.near_can_pass_state_own;
    extra[121] = s.near_can_naval_sup_adj;
    extra[122] = s.erms_site_len[0];
    extra[123] = s.erms_site_len[1];
    extra[124] = s.erms_site_len[2];
    extra[125] = s.near_is_allied_slow;
    extra[126] = s.near_weather_hourly;
    extra[127] = s.near_sup_unit_weight;
    extra[128] = s.near_sup_prov_collect;
    extra[129] = s.near_air_wing_flag_sum;
    extra[130] = s.near_entity_dirty_check;
    extra[131] = s.near_burning_toggle;
    extra[132] = s.near_varmap_get_var;
    extra[133] = s.near_varmap_has_var;
    extra[134] = s.near_rh160_try_emplace;
    extra[135] = s.near_gmap_update;
    extra[136] = s.near_trade_eligible_scan;
    extra[137] = s.near_bldg_health_ratio;
    extra[138] = s.near_entity_anim_update;
    extra[139] = s.near_str_hashmap_find;
    extra[140] = s.near_update_naval_zones;
    extra[141] = s.near_rail_river_dijk;
    extra[142] = s.near_supply_prov_range_dtor;
    extra[143] = s.near_supply_obj_e8_dtor;
    extra[144] = s.near_supply_obj_60_dtor;
    extra[145] = s.near_gs_find_int32_arr;
    extra[146] = s.near_rh24_pair64_find;
    extra[147] = s.near_clear_ctry_slot_f0;
    for (size_t i = 0; i < ResolvedSigs::kMaxFindObjById8Sites; ++i) {
        extra[148 + i] = s.near_find_obj_by_id8[i];
    }
    extra[152] = s.near_trigger_is_valid;
    extra[153] = s.near_acquire_temp_varmap;
    extra[154] = s.near_sorted_equip_ratio16;
    extra[155] = s.near_sorted_equip_ratio24;
    extra[156] = s.near_decision_visible;
    extra[157] = s.near_has_war_between_provs;
    extra[158] = s.near_subunit_matches_list;
    extra[159] = s.near_sv_guard_ctor;
    extra[160] = s.near_sv_guard_dtor;
    extra[161] = s.near_decision_available;
    extra[162] = s.near_supply_max_prov_val;
    extra[163] = s.near_update_front_flags;
    extra[164] = s.near_delete_2d_object;
    extra[165] = s.near_remove_ptr_arr;
    extra[166] = s.near_any_ctry_rel_state2;
    extra[167] = s.near_get_prov_edge_target;
    extra[168] = s.near_find_sorted_entry12;
    extra[169] = s.near_get_or_load_shader;
    extra[170] = s.near_open_texture_file;
    extra[171] = s.near_update_2d_tree;
    extra[172] = s.near_mp_send_chunks;
    extra[173] = s.near_mp_on_chunk_rx;
    extra[174] = s.near_mp_start_transfer;
    extra[175] = s.near_mp_transfer_dtor;
    extra[176] = s.near_mp_steam_send_pkt;
    extra[177] = s.near_locked_remove_ptr;
    extra[178] = s.near_effect_execute;
    extra[179] = s.near_effect_list_exec;
    extra[180] = s.near_build_var_name;
    extra[181] = s.near_is_in_array_trig;
    extra[182] = s.near_cgui_cleanup;
    extra[183] = s.near_equip_is_all_zero;
    extra[184] = s.near_equip_get_amount;
    extra[185] = s.near_order_get_root;
    extra[186] = s.near_order_get_parent;
    extra[187] = s.near_order_find_owner;
    extra[188] = s.near_accum_subunit_stats;
    extra[189] = s.near_tshare_v16;
    extra[190] = s.near_railway_astar;
    extra[191] = s.near_parfor_ai_update;
    extra[192] = s.near_lambda_ai_update;
    extra[193] = s.near_parfor_ctry_hourly;
    extra[194] = s.near_lambda_ctry_hourly;
    extra[195] = s.near_parfor_ctry_daily;
    extra[196] = s.near_lambda_ctry_daily;
    extra[197] = s.near_parfor_sup_ctry;
    extra[198] = s.near_lambda_sup_ctry;
    extra[199] = s.near_event_exec_immediate;
    extra[200] = s.near_select_event_option;
    extra[201] = s.near_carea_add_province;
    extra[202] = s.near_carea_match_entries;
    extra[203] = s.near_carea_has_common_pair16;
    extra[204] = s.near_diplo_has_special_rel;
    extra[205] = s.near_diplo_has_access_to;
    extra[206] = s.near_diplo_has_wargoal_action;
    extra[207] = s.near_scripted_win_mgr_upd;
    extra[208] = s.near_parfor_sup_nonlocal;
    extra[209] = s.near_lambda_sup_nonlocal;
    extra[210] = s.near_parfor_ctry_daily2;
    extra[211] = s.near_lambda_ctry_daily2;
    extra[212] = s.near_parfor_active_ctry;
    extra[213] = s.near_lambda_active_ctry;
    extra[214] = s.near_parfor_trade_p2;
    extra[215] = s.near_lambda_trade_p2;
    extra[216] = s.near_parfor_sup_score;
    extra[217] = s.near_lambda_sup_score;
    extra[218] = s.near_parfor_sup_rail;
    extra[219] = s.near_lambda_sup_rail;
    extra[220] = s.near_supply_update_main;
    extra[221] = s.near_supply_nonlocal_route;
    extra[222] = s.near_rebuild_hub_rail;
    extra[223] = s.near_supply_hub_prov_dist;
    extra[224] = s.near_supply_hub_ally_motor;
    extra[225] = s.near_has_idea_trig_eval;
    extra[226] = s.near_flag_container_find;
    extra[227] = s.near_flag_container_add;
    extra[228] = s.near_flag_container_rem;
    extra[229] = s.near_on_actions_fire;
    extra[230] = s.near_foreach_scope_eff_exec;
    extra[231] = s.near_update_country_trade;
    extra[232] = s.near_sv_get_or_create_var;
    extra[233] = s.near_sv_clear_var;
    extra[234] = s.near_ctry_calc_modifier;
    extra[235] = s.near_dyn_mod_add_to;
    extra[236] = s.near_mod_add_single;
    extra[237] = s.near_mod_clear;
    extra[238] = s.near_mod_dtor;
    extra[239] = s.near_parfor_ai_update_v3;
    extra[240] = s.near_lambda_ai_update_v3;
    extra[241] = s.near_parfor_sup_consumer;
    extra[242] = s.near_lambda_sup_consumer;
    extra[243] = s.near_parfor_sup_prov;
    extra[244] = s.near_lambda_sup_prov;
    extra[245] = s.near_parfor_sup_hub;
    extra[246] = s.near_lambda_sup_hub;
    extra[247] = s.near_parfor_sup_ctry2;
    extra[248] = s.near_lambda_sup_ctry2;
    extra[249] = s.near_ai_role_template_score;
    extra[250] = s.near_scripted_diplo_v34;
    extra[251] = s.near_scripted_diplo_v39;
    extra[252] = s.near_scripted_diplo_v60;
    extra[253] = s.near_reinforce_hourly_upd;
    extra[254] = s.near_army_apply_attrition;
    extra[255] = s.near_tf_comp_subtract;
    extra[256] = s.near_find_reinf_tf;
    extra[257] = s.near_tf_check_comp;
    extra[258] = s.near_tf_get_mod_value;
    extra[259] = s.near_render_2d_tree;
    extra[260] = s.near_entity_quadtree_upd;
    extra[261] = s.near_decision_cat_list_upd;
    extra[262] = s.near_decision_cat_alert_upd;
    extra[263] = s.near_gather_overlay_gui;
    extra[264] = s.near_dec_mgr_rebuild;
    extra[265] = s.near_dec_mgr_clear;
    extra[266] = s.near_dec_mgr_dtor;
    extra[267] = s.near_loc_find_by_hash;
    extra[268] = s.near_loc_mutator1;
    extra[269] = s.near_loc_mutator2;
    extra[270] = s.near_loc_mutator3;
    extra[271] = s.near_meta_trig_eval;
    extra[272] = s.near_meta_trig_tt1;
    extra[273] = s.near_meta_trig_tt2;
    extra[274] = s.near_meta_eff_exec;
    extra[275] = s.near_meta_eff_tt;
}

void UnpackFromVectors(const std::vector<uint32_t>& rvas,
                       const std::vector<uint32_t>& offs,
                       const uint8_t extra[kExtraBytes],
                       ResolvedSigs& s) {
    s.iat_heap_alloc         = rvas[0];
    s.iat_heap_free          = rvas[1];
    s.iat_heap_realloc       = rvas[2];
    s.iat_heap_size          = rvas[3];
    s.iat_switch_to_thread   = rvas[4];
    s.rva_crt_heap_ptr       = rvas[5];
    s.rva_mod_def_db_ptr     = rvas[6];
    s.rva_dlc_mask_fn_ptr    = rvas[7];
    s.rva_task_wait          = rvas[8];
    s.rva_task_add_worker    = rvas[9];
    s.rva_worker_entry       = rvas[10];
    s.rva_task_init_base     = rvas[11];
    s.rva_task_init          = rvas[12];
    s.rva_hourly_tick        = rvas[13];
    s.rva_ingame_idler_vtbl  = rvas[14];
    s.rva_ingame_idler_upd   = rvas[15];
    s.rva_ingame_idler_rndr  = rvas[16];
    s.rva_swapchain_present  = rvas[17];
    s.rva_modifier_get_value = rvas[18];
    s.rva_var_map_find       = rvas[19];
    s.rva_array_insert_8[0]  = rvas[20];
    s.rva_array_insert_8[1]  = rvas[21];
    s.rva_array_insert_8[2]  = rvas[22];
    s.rva_array_insert_8[3]  = rvas[23];
    s.array_insert_8_count   = std::min<uint32_t>(rvas[24], static_cast<uint32_t>(kMaxArrayInsertSites));
    s.rva_worker_try_pop     = rvas[25];
    s.rva_supply_heap_sift   = rvas[26];
    s.rva_strategic_air_upd  = rvas[27];
    s.rva_gamestate_ptr      = rvas[28];
    s.rva_supply_heap_sift2  = rvas[29];
    s.rva_sparse_remove_all  = rvas[30];
    s.rva_varmap_try_emplace = rvas[31];
    s.rva_varmap_get_or_ins  = rvas[32];
    s.rva_tag_get_index      = rvas[33];
    s.rva_tag_get_country    = rvas[34];
    s.rva_trade_influence    = rvas[35];
    s.rva_tag_get_country2   = rvas[36];
    s.rva_frustum_cull       = rvas[37];
    s.rva_script_val_eval    = rvas[38];
    s.rva_sparse_lookup      = rvas[39];
    s.rva_is_at_war_with     = rvas[40];
    s.rva_gauss_a_ptr        = rvas[41];
    s.rva_gauss_b_ptr        = rvas[42];
    s.rva_gauss_c_ptr        = rvas[43];
    s.rva_score_day_ptr      = rvas[44];
    s.rva_score_mul_ptr      = rvas[45];
    s.rva_rel_can_trade      = rvas[46];
    s.rva_gauss_series       = rvas[47];
    s.rva_score_eval         = rvas[48];
    s.rva_rh24_try_emplace   = rvas[49];
    s.rva_arr4_push_back     = rvas[50];
    s.rva_supply_motor_ptr   = rvas[51];
    s.rva_hoi4_op_delete     = rvas[52];
    s.rva_sound_set_flag     = rvas[53];
    s.rva_sound_get_inner    = rvas[54];
    s.rva_sound_destroy      = rvas[55];
    s.rva_sv_formula_eval    = rvas[56];
    s.rva_tree48_clear       = rvas[57];
    s.rva_supply_motor_fac   = rvas[58];
    s.rva_sound_fade_upd     = rvas[59];
    s.rva_unit_supply_scan   = rvas[60];
    s.rva_varmap_clear       = rvas[61];
    s.rva_fixed_sqrt         = rvas[62];
    s.rva_supply_memo_lookup = rvas[63];
    s.rva_arr4_resize        = rvas[64];
    s.rva_missing_ref_lookup = rvas[65];
    s.rva_resource_calc      = rvas[66];
    s.rva_heap8_sift_down    = rvas[67];
    s.rva_state_ctrl_match   = rvas[68];
    s.rva_tag_is_same        = rvas[69];
    s.rva_supply_dijkstra1   = rvas[70];
    s.rva_supply_dijkstra2   = rvas[71];
    s.rva_dijk_sea_dist_ptr  = rvas[72];
    s.rva_dijk_hub_cost_a    = rvas[73];
    s.rva_dijk_hub_cost_b    = rvas[74];
    s.rva_dijk_naval_mul     = rvas[75];
    s.rva_dijk_naval_add     = rvas[76];
    s.rva_dijk_naval_min     = rvas[77];
    s.rva_dijk_calc_hub_cost = rvas[78];
    s.rva_rh12_try_emplace   = rvas[79];
    s.rva_naval_astar        = rvas[80];
    s.rva_naval_can_traverse = rvas[81];
    s.rva_naval_reconstruct  = rvas[82];
    s.rva_naval_canal_ok     = rvas[83];
    s.rva_naval_has_port     = rvas[84];
    s.rva_state_res_output   = rvas[85];
    s.rva_game_static_ptr    = rvas[86];
    s.rva_has_active_res     = rvas[87];
    s.rva_find_state_path    = rvas[88];
    s.rva_find_war_overlord  = rvas[89];
    s.rva_find_ally_overlord = rvas[90];
    s.rva_supply_motor_req   = rvas[91];
    s.rva_bsearch40          = rvas[92];
    s.rva_airbase_update     = rvas[93];
    s.rva_state_trade_sync   = rvas[94];
    s.rva_sort_item16        = rvas[95];
    s.rva_fill_u16           = rvas[96];
    s.rva_ringbuf_accum64    = rvas[97];
    s.rva_gauss_mul_leaf     = rvas[98];
    s.rva_state_path_recon   = rvas[99];
    s.rva_is_allied_slow     = rvas[100];
    s.rva_air_wing_check1    = rvas[101];
    s.rva_air_wing_check2    = rvas[102];
    s.rva_air_wing_check3    = rvas[103];
    s.rva_air_wing_stat      = rvas[104];
    s.rva_air_table_ptr      = rvas[105];
    s.rva_air_mult_ptr       = rvas[106];
    s.rva_hoi4_op_new        = rvas[107];
    s.rva_trade_item_ctor    = rvas[108];
    s.rva_trade_entry_dtor   = rvas[109];
    s.rva_trade_arr_erase    = rvas[110];
    s.rva_airbase_count_sum  = rvas[111];
    s.rva_state_get_mod_val  = rvas[112];
    s.rva_state_get_res_base = rvas[113];
    s.rva_reset_supply_work  = rvas[114];
    s.rva_reset_sparse_data  = rvas[115];
    s.rva_sparse_clear_arr   = rvas[116];
    s.rva_supply_clear_b8    = rvas[117];
    s.rva_supply_clear_2a8   = rvas[118];
    s.rva_zlib_deflate_init2 = rvas[119];
    s.rva_zlib_deflate       = rvas[120];
    s.rva_zlib_deflate_end   = rvas[121];
    s.rva_zlib_deflate_reset = rvas[122];
    s.rva_zlib_inflate_init2 = rvas[123];
    s.rva_zlib_inflate_init  = rvas[124];
    s.rva_zlib_inflate       = rvas[125];
    s.rva_zlib_inflate_end   = rvas[126];
    s.rva_zlib_crc32_little  = rvas[127];
    s.rva_zlib_adler32       = rvas[128];
    s.rva_md5_transform      = rvas[129];
    s.rva_murmurhash3_stream = rvas[130];
    s.rva_mp_send_chunk      = rvas[131];
    s.rva_mp_recv_chunk      = rvas[132];
    s.rva_sv_guard_ctor      = rvas[133];
    s.rva_sv_guard_dtor      = rvas[134];
    s.rva_and_trig_eval      = rvas[135];
    s.rva_nor_trig_eval      = rvas[136];
    s.rva_or_trig_eval       = rvas[137];
    s.rva_sort_render16      = rvas[138];
    s.rva_get_token_str      = rvas[139];
    s.rva_grow_str_table     = rvas[140];
    s.rva_tok_init_flag      = rvas[141];
    s.rva_tok_max_idx        = rvas[142];
    s.rva_tok_empty_str      = rvas[143];
    s.rva_tok_rwlock         = rvas[144];
    s.rva_tok_str_table      = rvas[145];
    s.rva_flip_dir           = rvas[146];
    s.rva_sup_par_reset      = rvas[147];
    s.rva_sup_par_merge      = rvas[148];
    s.rva_sup_arr_ins1       = rvas[149];
    s.rva_sup_arr_ins2       = rvas[150];
    s.rva_has_block_order    = rvas[151];
    for (size_t i = 0; i < kMaxFindHashStrSites; ++i) {
        s.rva_find_hash_str[i] = rvas[152 + i];
    }
    s.find_hash_str_count     = std::min<uint32_t>(rvas[176], static_cast<uint32_t>(kMaxFindHashStrSites));
    s.rva_peace_apply_treaty  = rvas[177];
    s.rva_peace_return_occ    = rvas[178];
    s.rva_peace_on_actions    = rvas[179];
    s.rva_state_return_occ    = rvas[180];
    s.rva_state_set_ctrl      = rvas[181];
    s.rva_enemies_rebuild_dty = rvas[182];
    s.rva_enemies_reg_provs   = rvas[183];
    s.rva_arr8_push_back      = rvas[184];
    s.rva_sup_par_score_accum = rvas[185];
    s.rva_state_get_res_amt   = rvas[186];
    s.mod_local_res_factor_id = rvas[187];
    s.rva_state_res_export    = rvas[188];
    s.rva_state_extra_res_fn  = rvas[189];
    s.rva_fixed_sqrt_wrap     = rvas[190];
    s.rva_map_get_dist        = rvas[191];
    s.rva_sup_score_emplace16 = rvas[192];
    s.rva_heap32_sift_down    = rvas[193];
    s.rva_can_pass_state_own  = rvas[194];
    s.rva_can_naval_sup_adj   = rvas[195];
    s.rva_adj_get_edge        = rvas[196];
    s.rva_adj_can_pass_a      = rvas[197];
    s.rva_adj_get_strat_navy  = rvas[198];
    s.rva_adj_check_sea_1     = rvas[199];
    s.rva_adj_check_sea_2     = rvas[200];
    s.rva_adj_check_rule      = rvas[201];
    s.rva_adj_can_pass_b      = rvas[202];
    s.rva_sup_naval_rail      = rvas[203];
    s.rva_sup_erms_site[0]    = rvas[204];
    s.rva_sup_erms_site[1]    = rvas[205];
    s.rva_sup_erms_site[2]    = rvas[206];
    s.ally_rel_type_id        = rvas[207];
    s.rva_weather_hourly_math = rvas[208];
    s.rva_weather_const_sub   = rvas[209];
    s.rva_weather_const_mul   = rvas[210];
    s.rva_weather_log_flag    = rvas[211];
    s.rva_weather_mod_clear   = rvas[212];
    s.rva_weather_mod_getdef  = rvas[213];
    s.rva_weather_mod_add     = rvas[214];
    s.rva_sup_unit_weight     = rvas[215];
    s.rva_sup_unit_weight_mul = rvas[216];
    s.rva_sup_prov_collect    = rvas[217];
    s.rva_air_wing_flag_sum   = rvas[218];
    s.rva_air_get_bases_list  = rvas[219];
    s.rva_entity_dirty_check  = rvas[220];
    s.rva_entity_chk_fn1      = rvas[221];
    s.rva_entity_chk_fn2      = rvas[222];
    s.rva_entity_chk_fn3      = rvas[223];
    s.rva_burning_toggle      = rvas[224];
    s.rva_burning_set_on      = rvas[225];
    s.rva_burning_anim_fn1    = rvas[226];
    s.rva_burning_anim_fn2    = rvas[227];
    s.rva_burning_idle_str    = rvas[228];
    s.rva_get_temp_varmap     = rvas[229];
    s.rva_varmap_get_var      = rvas[230];
    s.rva_varmap_has_var      = rvas[231];
    s.rva_rh160_try_emplace   = rvas[232];
    s.rva_startup_pair_loop   = rvas[233];
    s.rva_startup_pair_cont   = rvas[234];
    s.rva_w3_frustum_loop     = rvas[235];
    s.rva_w3_frustum_cull     = rvas[236];
    s.rva_w3_frustum_pass     = rvas[237];
    s.rva_gmap_update         = rvas[238];
    s.rva_trade_eligible_scan = rvas[239];
    s.rva_arr24_resize        = rvas[240];
    s.rva_bldg_health_ratio   = rvas[241];
    s.rva_entity_anim_update  = rvas[242];
    s.rva_str_hashmap_find    = rvas[243];
    s.rva_switch_to_thread_thunk = rvas[244];
    s.rva_hourly_wait_yield      = rvas[245];
    s.rva_pdx_new_del_alloc      = rvas[246];
    s.rva_small_alloc_vtbl       = rvas[247];
    s.rva_prov_get_dist          = rvas[248];
    s.rva_sup_dist_mul_ptr       = rvas[249];
    s.rva_update_naval_zones     = rvas[250];
    s.rva_get_naval_access       = rvas[251];
    s.rva_can_pass_naval_reg     = rvas[252];
    s.rva_rail_river_dijk        = rvas[253];
    s.rva_rail_res_arr_ctor      = rvas[254];
    s.rva_rail_res_assign        = rvas[255];
    s.rva_river_mgr_ptr          = rvas[256];
    s.rva_river_lvl_ptr          = rvas[257];
    s.rva_rail_cap_g1            = rvas[258];
    s.rva_rail_cap_g2            = rvas[259];
    s.rva_rail_cap_g3            = rvas[260];
    s.rva_supply_prov_range_dtor = rvas[261];
    s.rva_supply_obj_e8_dtor     = rvas[262];
    s.rva_supply_obj_60_dtor     = rvas[263];
    s.rva_gs_find_int32_arr      = rvas[264];
    s.rva_rh24_pair64_find       = rvas[265];
    s.rva_clear_ctry_slot_f0     = rvas[266];
    for (size_t i = 0; i < ResolvedSigs::kMaxFindObjById8Sites; ++i) {
        s.rva_find_obj_by_id8[i] = rvas[267 + i];
    }
    s.find_obj_by_id8_count      = std::min<uint32_t>(rvas[271], static_cast<uint32_t>(ResolvedSigs::kMaxFindObjById8Sites));
    s.rva_trigger_is_valid       = rvas[272];
    s.rva_acquire_temp_varmap    = rvas[273];
    s.rva_sorted_equip_ratio16   = rvas[274];
    s.rva_sorted_equip_ratio24   = rvas[275];
    s.rva_decision_visible       = rvas[276];
    s.rva_prof_enabled_flag      = rvas[277];
    s.rva_trig_log_flag          = rvas[278];
    s.rva_check_scope_valid      = rvas[279];
    s.rva_hoi4_tls_index         = rvas[280];
    s.rva_decision_nochecks      = rvas[281];
    s.rva_scope_ctor             = rvas[282];
    s.rva_scope_set_ctry         = rvas[283];
    s.rva_scope_dtor             = rvas[284];
    s.rva_has_war_between_provs  = rvas[285];
    s.rva_subunit_matches_list   = rvas[286];
    s.rva_cat_id_to_mask         = rvas[287];
    s.rva_subunit_cat_mask       = rvas[288];
    s.rva_decision_available     = rvas[289];
    s.dec_can_take_mod_id        = rvas[290];
    s.rva_supply_max_prov_val    = rvas[291];
    s.rva_update_front_flags     = rvas[292];
    s.rva_zlib_inflate_reset     = rvas[293];
    s.rva_delete_2d_object       = rvas[294];
    s.rva_unregister_2d_obj      = rvas[295];
    s.rva_remove_ptr_arr         = rvas[296];
    s.rva_any_ctry_rel_state2    = rvas[297];
    s.rva_get_prov_edge_target   = rvas[298];
    s.rva_find_sorted_entry12    = rvas[299];
    s.rva_get_or_load_shader     = rvas[300];
    s.rva_open_texture_file      = rvas[301];
    s.rva_msvc_str_dtor          = rvas[302];
    s.rva_update_2d_tree         = rvas[303];
    s.rva_mp_send_chunks         = rvas[304];
    s.rva_mp_on_chunk_rx         = rvas[305];
    s.rva_mp_start_transfer      = rvas[306];
    s.rva_mp_transfer_dtor       = rvas[307];
    s.rva_mp_op_new              = rvas[308];
    s.rva_mp_send_chunk_ctor     = rvas[309];
    s.rva_mp_post_command        = rvas[310];
    s.rva_mp_steam_send_pkt      = rvas[311];
    s.rva_locked_remove_ptr      = rvas[312];
    s.rva_locked_rem_lock        = rvas[313];
    s.rva_locked_rem_unlock      = rvas[314];
    s.rva_locked_rem_mtx         = rvas[315];
    s.rva_effect_execute         = rvas[316];
    s.rva_effect_check_scope     = rvas[317];
    s.rva_effect_log_slot        = rvas[318];
    s.rva_effect_list_exec       = rvas[319];
    s.rva_build_var_name         = rvas[320];
    s.rva_resolve_varmap         = rvas[321];
    s.rva_is_in_array_trig       = rvas[322];
    s.rva_cgui_cleanup           = rvas[323];
    s.rva_cgui_post_cleanup      = rvas[324];
    s.rva_equip_is_all_zero      = rvas[325];
    s.rva_equip_get_amount       = rvas[326];
    s.rva_country_tag_mgr        = rvas[327];
    s.rva_order_get_root         = rvas[328];
    s.rva_order_get_parent       = rvas[329];
    s.rva_order_update_cache     = rvas[330];
    s.rva_rwlock_wlock           = rvas[331];
    s.rva_rwlock_wunlock         = rvas[332];
    s.rva_order_find_owner       = rvas[333];
    s.rva_accum_subunit_stats    = rvas[334];
    s.rva_land_astar_zero_loop   = rvas[335];
    s.rva_tshare_v16             = rvas[336];
    s.rva_railway_astar          = rvas[337];
    s.rva_parfor_ai_update       = rvas[338];
    s.rva_lambda_ai_update       = rvas[339];
    s.rva_parfor_ctry_hourly     = rvas[340];
    s.rva_lambda_ctry_hourly     = rvas[341];
    s.rva_fn_ctry_hourly_body    = rvas[342];
    s.rva_parfor_ctry_daily      = rvas[343];
    s.rva_lambda_ctry_daily      = rvas[344];
    s.rva_fn_ctry_daily_body     = rvas[345];
    s.rva_parfor_sup_ctry        = rvas[346];
    s.rva_lambda_sup_ctry        = rvas[347];
    s.rva_fn_sup_ctry_body       = rvas[348];
    s.rva_theatre_begin_bundle    = rvas[349];
    s.rva_theatre_end_bundle      = rvas[350];
    s.rva_theatre_batch_refcount  = rvas[351];
    s.rva_theatre_batch_refcount2 = rvas[352];
    s.rva_event_exec_immediate    = rvas[353];
    s.rva_select_event_option     = rvas[354];
    s.rva_carea_add_province      = rvas[355];
    s.rva_carea_prov_register     = rvas[356];
    s.rva_carea_arr_push          = rvas[357];
    s.rva_carea_dirty_guard       = rvas[358];
    s.rva_carea_dirty_flag        = rvas[359];
    s.rva_carea_match_entries     = rvas[360];
    s.rva_carea_resolve_alt       = rvas[361];
    s.rva_carea_has_common_pair16 = rvas[362];
    s.rva_diplo_has_special_rel   = rvas[363];
    s.rva_diplo_has_access_to     = rvas[364];
    s.rva_diplo_has_wargoal_action = rvas[365];
    s.rva_scripted_win_mgr_upd    = rvas[366];
    s.rva_localq_try_pop          = rvas[367];
    s.rva_globalq_try_pop         = rvas[368];
    s.rva_worker_wake             = rvas[369];
    s.rva_parfor_sup_nonlocal     = rvas[370];
    s.rva_lambda_sup_nonlocal     = rvas[371];
    s.rva_fb_sup_nonlocal         = rvas[372];
    s.rva_parfor_ctry_daily2      = rvas[373];
    s.rva_lambda_ctry_daily2      = rvas[374];
    s.rva_fb_ctry_daily2          = rvas[375];
    s.rva_parfor_active_ctry      = rvas[376];
    s.rva_lambda_active_ctry      = rvas[377];
    s.rva_fb_active_ctry          = rvas[378];
    s.rva_parfor_trade_p2         = rvas[379];
    s.rva_lambda_trade_p2         = rvas[380];
    s.rva_fb_trade_p2             = rvas[381];
    s.rva_parfor_sup_score        = rvas[382];
    s.rva_lambda_sup_score        = rvas[383];
    s.rva_fb_sup_score            = rvas[384];
    s.rva_parfor_sup_rail         = rvas[385];
    s.rva_lambda_sup_rail         = rvas[386];
    s.rva_fb_sup_rail             = rvas[387];
    s.rva_supply_update_main      = rvas[388];
    s.rva_supply_nonlocal_route   = rvas[389];
    s.rva_rebuild_hub_rail        = rvas[390];
    s.rva_supply_hub_prov_dist    = rvas[391];
    s.rva_supply_hub_ally_motor   = rvas[392];
    s.rva_trig_ret_false          = rvas[393];
    s.rva_trig_req_zero           = rvas[394];
    s.rva_scripted_trig_eval      = rvas[395];
    s.rva_has_idea_trig_eval      = rvas[396];
    s.rva_idea_is_char_token      = rvas[397];
    s.rva_ctry_flag_trig_eval     = rvas[398];
    s.rva_glob_flag_trig_eval     = rvas[399];
    s.rva_flag_container_find     = rvas[400];
    s.rva_flag_container_add      = rvas[401];
    s.rva_flag_container_rem      = rvas[402];
    s.rva_has_tech_trig_eval      = rvas[403];
    s.rva_is_neighbor_trig_eval   = rvas[404];
    s.rva_has_war_with_trig_eval  = rvas[405];
    s.rva_is_major_trig_eval      = rvas[406];
    s.rva_has_gov_trig_eval       = rvas[407];
    s.rva_orig_tag_trig_eval      = rvas[408];
    s.rva_tag_trig_eval           = rvas[409];
    s.rva_on_actions_fire         = rvas[410];
    s.rva_foreach_scope_eff_exec  = rvas[411];
    s.rva_update_country_trade    = rvas[412];
    s.rva_sv_get_or_create_var    = rvas[413];
    s.rva_sv_clear_var            = rvas[414];
    s.rva_varmap_clear_arr        = rvas[415];
    s.rva_sv_special_token        = rvas[416];
    s.rva_ctry_calc_modifier      = rvas[417];
    s.rva_dyn_mod_add_to          = rvas[418];
    s.rva_mod_add_single          = rvas[419];
    s.rva_mod_clear               = rvas[420];
    s.rva_mod_dtor                = rvas[421];
    s.rva_parfor_ai_update_v3     = rvas[422];
    s.rva_lambda_ai_update_v3     = rvas[423];
    s.rva_parfor_sup_consumer     = rvas[424];
    s.rva_lambda_sup_consumer     = rvas[425];
    s.rva_parfor_sup_prov         = rvas[426];
    s.rva_lambda_sup_prov         = rvas[427];
    s.rva_parfor_sup_hub          = rvas[428];
    s.rva_lambda_sup_hub          = rvas[429];
    s.rva_parfor_sup_ctry2        = rvas[430];
    s.rva_lambda_sup_ctry2        = rvas[431];
    s.rva_ai_role_template_score  = rvas[432];
    s.rva_scripted_diplo_v34      = rvas[433];
    s.rva_scripted_diplo_v39      = rvas[434];
    s.rva_scripted_diplo_v60      = rvas[435];
    s.rva_reinforce_hourly_upd    = rvas[436];
    s.rva_reinforce_upd_equip     = rvas[437];
    s.rva_army_apply_attrition    = rvas[438];
    s.rva_naval_mission_hourly    = rvas[439];
    s.rva_naval_spot_start        = rvas[440];
    s.rva_naval_spot_mid          = rvas[441];
    s.rva_naval_spot_end          = rvas[442];
    s.rva_is_oos_log_enabled      = rvas[443];
    s.rva_tf_comp_subtract        = rvas[444];
    s.rva_find_reinf_tf           = rvas[445];
    s.rva_tf_check_comp           = rvas[446];
    s.rva_tf_get_mod_value        = rvas[447];
    s.rva_render_2d_tree          = rvas[448];
    s.rva_gui_global_ptr          = rvas[449];
    s.rva_ptr_arr_push_back       = rvas[450];
    s.rva_entity_quadtree_upd     = rvas[451];
    s.rva_decision_cat_list_upd   = rvas[452];
    s.rva_decision_cat_alert_upd  = rvas[453];
    s.rva_gather_overlay_gui      = rvas[454];
    s.rva_dec_mgr_rebuild         = rvas[455];
    s.rva_dec_mgr_clear           = rvas[456];
    s.rva_dec_mgr_dtor            = rvas[457];
    s.rva_loc_find_by_hash        = rvas[458];
    s.rva_loc_mutator1            = rvas[459];
    s.rva_loc_mutator2            = rvas[460];
    s.rva_loc_mutator3            = rvas[461];
    s.rva_country_army_loop       = rvas[462];
    s.rva_meta_trig_eval          = rvas[463];
    s.rva_meta_trig_tt1           = rvas[464];
    s.rva_meta_trig_tt2           = rvas[465];
    s.rva_meta_eff_exec           = rvas[466];
    s.rva_meta_eff_tt             = rvas[467];

    s.off_task_impl              = offs[0];
    s.off_task_state             = offs[1];
    s.off_worker_priority        = offs[2];
    s.off_present_vsync          = offs[3];
    s.off_gs_tag_to_idx          = offs[4];
    s.off_gs_countries           = offs[5];
    s.off_tshare_members_ptr     = offs[6];
    s.off_tshare_members_cnt     = offs[7];
    s.off_country_tech           = offs[8];
    s.off_tech_id                = offs[9];
    s.off_ctech_entries_ptr      = offs[10];
    s.off_ctech_entries_cnt      = offs[11];
    s.off_entry_excl_ptr         = offs[12];
    s.off_entry_excl_cnt         = offs[13];
    s.off_entry_status           = offs[14];
    s.off_entry_techdef          = offs[15];
    s.off_entry_level            = offs[16];
    s.off_techdef_maxlvl         = offs[17];
    s.off_ctry_access_mgr        = offs[18];
    s.off_access_list[0]         = offs[19];
    s.off_access_list[1]         = offs[20];
    s.off_access_list[2]         = offs[21];
    s.off_access_list[3]         = offs[22];
    s.off_access_list[4]         = offs[23];

    s.near_task_wait         = extra[0];
    s.near_worker_entry      = extra[1];
    s.near_task_init         = extra[2];
    s.near_hourly_tick       = extra[3];
    s.near_ingame_idler_rndr = extra[4];
    s.near_swapchain_present = extra[5];
    s.near_modifier_get_val  = extra[6];
    s.near_var_map_find      = extra[7];
    for (size_t i = 0; i < kMaxArrayInsertSites; ++i) {
        s.near_array_insert_8[i] = extra[8 + i];
    }
    s.near_worker_try_pop    = extra[12];
    s.near_supply_heap_sift  = extra[13];
    s.near_strategic_air_upd = extra[14];
    s.near_supply_heap_sift2 = extra[15];
    s.near_sparse_remove_all = extra[16];
    s.near_varmap_try_empl   = extra[17];
    s.near_varmap_get_or_ins = extra[18];
    s.near_tag_get_index     = extra[19];
    s.near_tag_get_country   = extra[20];
    s.near_trade_influence   = extra[21];
    s.near_tag_get_country2  = extra[22];
    s.near_frustum_cull      = extra[23];
    s.near_script_val_eval   = extra[24];
    s.near_sparse_lookup     = extra[25];
    s.near_is_at_war_with    = extra[26];
    s.near_rel_can_trade     = extra[27];
    s.near_gauss_series      = extra[28];
    s.near_score_eval        = extra[29];
    s.near_rh24_try_emplace  = extra[30];
    s.near_arr4_push_back    = extra[31];
    s.near_tree48_clear      = extra[32];
    s.near_supply_motor_fac  = extra[33];
    s.near_sound_fade_upd    = extra[34];
    s.near_unit_supply_scan  = extra[35];
    s.near_varmap_clear      = extra[36];
    s.near_fixed_sqrt        = extra[37];
    s.near_supply_memo_lk    = extra[38];
    s.near_arr4_resize       = extra[39];
    s.near_missing_ref_lk    = extra[40];
    s.near_resource_calc     = extra[41];
    s.near_heap8_sift_down   = extra[42];
    s.near_state_ctrl_match  = extra[43];
    s.near_tag_is_same       = extra[44];
    s.near_supply_dijkstra1  = extra[45];
    s.near_supply_dijkstra2  = extra[46];
    s.near_naval_astar       = extra[47];
    s.near_naval_can_trav    = extra[48];
    s.near_state_res_output  = extra[49];
    s.near_has_active_res    = extra[50];
    s.near_find_state_path   = extra[51];
    s.near_find_war_overlord = extra[52];
    s.near_find_ally_overlord = extra[53];
    s.near_supply_motor_req  = extra[54];
    s.near_bsearch40         = extra[55];
    s.near_airbase_update    = extra[56];
    s.near_state_trade_sync  = extra[57];
    s.near_sort_item16       = extra[58];
    s.near_fill_u16          = extra[59];
    s.near_ringbuf_accum64   = extra[60];
    s.near_gauss_mul_leaf    = extra[61];
    s.near_airbase_count_sum = extra[62];
    s.near_state_get_mod_val = extra[63];
    s.near_state_get_res_base = extra[64];
    s.near_reset_supply_work = extra[65];
    s.near_reset_sparse_data = extra[66];
    s.near_md5_transform     = extra[67];
    s.near_murmurhash3_stream = extra[68];
    s.near_mp_send_chunk     = extra[69];
    s.near_mp_recv_chunk     = extra[70];
    s.near_sv_formula_eval   = extra[71];
    s.near_and_trig_eval     = extra[72];
    s.near_nor_trig_eval     = extra[73];
    s.near_or_trig_eval      = extra[74];
    s.near_sort_render16     = extra[75];
    s.near_get_token_str     = extra[76];
    s.near_grow_str_table    = extra[77];
    s.near_flip_dir          = extra[78];
    s.near_sup_par_reset     = extra[79];
    s.near_sup_par_merge     = extra[80];
    s.near_has_block_order   = extra[81];
    for (size_t i = 0; i < kMaxFindHashStrSites; ++i) {
        s.near_find_hash_str[i] = extra[82 + i];
    }
    s.near_peace_apply_treaty  = extra[106];
    s.near_peace_return_occ    = extra[107];
    s.near_peace_on_actions    = extra[108];
    s.near_state_return_occ    = extra[109];
    s.near_state_set_ctrl      = extra[110];
    s.near_enemies_rebuild_dty = extra[111];
    s.near_enemies_reg_provs   = extra[112];
    s.near_sup_par_score_accum = extra[113];
    s.near_state_get_res_amt   = extra[114];
    s.near_state_res_export    = extra[115];
    s.near_fixed_sqrt_wrap     = extra[116];
    s.near_map_get_dist        = extra[117];
    s.near_sup_score_emplace16 = extra[118];
    s.near_heap32_sift_down    = extra[119];
    s.near_can_pass_state_own  = extra[120];
    s.near_can_naval_sup_adj   = extra[121];
    s.erms_site_len[0]         = extra[122];
    s.erms_site_len[1]         = extra[123];
    s.erms_site_len[2]         = extra[124];
    s.near_is_allied_slow      = extra[125];
    s.near_weather_hourly      = extra[126];
    s.near_sup_unit_weight     = extra[127];
    s.near_sup_prov_collect    = extra[128];
    s.near_air_wing_flag_sum   = extra[129];
    s.near_entity_dirty_check  = extra[130];
    s.near_burning_toggle      = extra[131];
    s.near_varmap_get_var      = extra[132];
    s.near_varmap_has_var      = extra[133];
    s.near_rh160_try_emplace   = extra[134];
    s.near_gmap_update         = extra[135];
    s.near_trade_eligible_scan = extra[136];
    s.near_bldg_health_ratio   = extra[137];
    s.near_entity_anim_update  = extra[138];
    s.near_str_hashmap_find    = extra[139];
    s.near_update_naval_zones     = extra[140];
    s.near_rail_river_dijk        = extra[141];
    s.near_supply_prov_range_dtor = extra[142];
    s.near_supply_obj_e8_dtor     = extra[143];
    s.near_supply_obj_60_dtor     = extra[144];
    s.near_gs_find_int32_arr      = extra[145];
    s.near_rh24_pair64_find       = extra[146];
    s.near_clear_ctry_slot_f0     = extra[147];
    for (size_t i = 0; i < ResolvedSigs::kMaxFindObjById8Sites; ++i) {
        s.near_find_obj_by_id8[i] = extra[148 + i];
    }
    s.near_trigger_is_valid       = extra[152];
    s.near_acquire_temp_varmap    = extra[153];
    s.near_sorted_equip_ratio16   = extra[154];
    s.near_sorted_equip_ratio24   = extra[155];
    s.near_decision_visible       = extra[156];
    s.near_has_war_between_provs  = extra[157];
    s.near_subunit_matches_list   = extra[158];
    s.near_sv_guard_ctor          = extra[159];
    s.near_sv_guard_dtor          = extra[160];
    s.near_decision_available     = extra[161];
    s.near_supply_max_prov_val    = extra[162];
    s.near_update_front_flags     = extra[163];
    s.near_delete_2d_object       = extra[164];
    s.near_remove_ptr_arr         = extra[165];
    s.near_any_ctry_rel_state2    = extra[166];
    s.near_get_prov_edge_target   = extra[167];
    s.near_find_sorted_entry12    = extra[168];
    s.near_get_or_load_shader     = extra[169];
    s.near_open_texture_file      = extra[170];
    s.near_update_2d_tree         = extra[171];
    s.near_mp_send_chunks         = extra[172];
    s.near_mp_on_chunk_rx         = extra[173];
    s.near_mp_start_transfer      = extra[174];
    s.near_mp_transfer_dtor       = extra[175];
    s.near_mp_steam_send_pkt      = extra[176];
    s.near_locked_remove_ptr      = extra[177];
    s.near_effect_execute         = extra[178];
    s.near_effect_list_exec       = extra[179];
    s.near_build_var_name         = extra[180];
    s.near_is_in_array_trig       = extra[181];
    s.near_cgui_cleanup           = extra[182];
    s.near_equip_is_all_zero      = extra[183];
    s.near_equip_get_amount       = extra[184];
    s.near_order_get_root         = extra[185];
    s.near_order_get_parent       = extra[186];
    s.near_order_find_owner       = extra[187];
    s.near_accum_subunit_stats    = extra[188];
    s.near_tshare_v16             = extra[189];
    s.near_railway_astar          = extra[190];
    s.near_parfor_ai_update       = extra[191];
    s.near_lambda_ai_update       = extra[192];
    s.near_parfor_ctry_hourly     = extra[193];
    s.near_lambda_ctry_hourly     = extra[194];
    s.near_parfor_ctry_daily      = extra[195];
    s.near_lambda_ctry_daily      = extra[196];
    s.near_parfor_sup_ctry        = extra[197];
    s.near_lambda_sup_ctry        = extra[198];
    s.near_event_exec_immediate   = extra[199];
    s.near_select_event_option    = extra[200];
    s.near_carea_add_province     = extra[201];
    s.near_carea_match_entries    = extra[202];
    s.near_carea_has_common_pair16= extra[203];
    s.near_diplo_has_special_rel  = extra[204];
    s.near_diplo_has_access_to    = extra[205];
    s.near_diplo_has_wargoal_action = extra[206];
    s.near_scripted_win_mgr_upd   = extra[207];
    s.near_parfor_sup_nonlocal    = extra[208];
    s.near_lambda_sup_nonlocal    = extra[209];
    s.near_parfor_ctry_daily2     = extra[210];
    s.near_lambda_ctry_daily2     = extra[211];
    s.near_parfor_active_ctry     = extra[212];
    s.near_lambda_active_ctry     = extra[213];
    s.near_parfor_trade_p2        = extra[214];
    s.near_lambda_trade_p2        = extra[215];
    s.near_parfor_sup_score       = extra[216];
    s.near_lambda_sup_score       = extra[217];
    s.near_parfor_sup_rail        = extra[218];
    s.near_lambda_sup_rail        = extra[219];
    s.near_supply_update_main     = extra[220];
    s.near_supply_nonlocal_route  = extra[221];
    s.near_rebuild_hub_rail       = extra[222];
    s.near_supply_hub_prov_dist   = extra[223];
    s.near_supply_hub_ally_motor  = extra[224];
    s.near_has_idea_trig_eval     = extra[225];
    s.near_flag_container_find    = extra[226];
    s.near_flag_container_add     = extra[227];
    s.near_flag_container_rem     = extra[228];
    s.near_on_actions_fire        = extra[229];
    s.near_foreach_scope_eff_exec = extra[230];
    s.near_update_country_trade   = extra[231];
    s.near_sv_get_or_create_var   = extra[232];
    s.near_sv_clear_var           = extra[233];
    s.near_ctry_calc_modifier     = extra[234];
    s.near_dyn_mod_add_to         = extra[235];
    s.near_mod_add_single         = extra[236];
    s.near_mod_clear              = extra[237];
    s.near_mod_dtor               = extra[238];
    s.near_parfor_ai_update_v3    = extra[239];
    s.near_lambda_ai_update_v3    = extra[240];
    s.near_parfor_sup_consumer    = extra[241];
    s.near_lambda_sup_consumer    = extra[242];
    s.near_parfor_sup_prov        = extra[243];
    s.near_lambda_sup_prov        = extra[244];
    s.near_parfor_sup_hub         = extra[245];
    s.near_lambda_sup_hub         = extra[246];
    s.near_parfor_sup_ctry2       = extra[247];
    s.near_lambda_sup_ctry2       = extra[248];
    s.near_ai_role_template_score = extra[249];
    s.near_scripted_diplo_v34     = extra[250];
    s.near_scripted_diplo_v39     = extra[251];
    s.near_scripted_diplo_v60     = extra[252];
    s.near_reinforce_hourly_upd   = extra[253];
    s.near_army_apply_attrition   = extra[254];
    s.near_tf_comp_subtract       = extra[255];
    s.near_find_reinf_tf          = extra[256];
    s.near_tf_check_comp          = extra[257];
    s.near_tf_get_mod_value       = extra[258];
    s.near_render_2d_tree         = extra[259];
    s.near_entity_quadtree_upd    = extra[260];
    s.near_decision_cat_list_upd  = extra[261];
    s.near_decision_cat_alert_upd = extra[262];
    s.near_gather_overlay_gui     = extra[263];
    s.near_dec_mgr_rebuild        = extra[264];
    s.near_dec_mgr_clear          = extra[265];
    s.near_dec_mgr_dtor           = extra[266];
    s.near_loc_find_by_hash       = extra[267];
    s.near_loc_mutator1           = extra[268];
    s.near_loc_mutator2           = extra[269];
    s.near_loc_mutator3           = extra[270];
    s.near_meta_trig_eval         = extra[271];
    s.near_meta_trig_tt1          = extra[272];
    s.near_meta_trig_tt2          = extra[273];
    s.near_meta_eff_exec          = extra[274];
    s.near_meta_eff_tt            = extra[275];
}

void AuditCoreStructOffsets(ResolvedSigs& s) noexcept {
    static const sig_engine::StructFieldSpec kSpecs[6] = {
        { "CTask::impl",           0x08u, 0x200u, true,  0u, 0u, {} },
        { "CTaskImpl::state",      0x08u, 0x200u, true,  0u, 0u, {} },
        { "WorkerCtx::priority",   0x08u, 0x200u, true,  0u, 0u, {} },
        { "CD3D11Device::vsync",   0x08u, 0x200u, true,  0u, 0u, {} },
        { "CGameState::tag_to_idx",0x100u,0x2000u,true,  0u, 0u, {} },
        { "CGameState::countries", 0x100u,0x2000u,true,  0u, 0u, {} },
    };
    const uint32_t vals[6] = {
        s.off_task_impl, s.off_task_state, s.off_worker_priority,
        s.off_present_vsync, s.off_gs_tag_to_idx, s.off_gs_countries
    };
    bool ok[6]{};
    for (size_t i = 0; i < 6; ++i) {
        ok[i] = (vals[i] >= kSpecs[i].min_valid && vals[i] <= kSpecs[i].max_valid);
    }
    const auto audit = sig_engine::AuditStructLayout(kSpecs, ok, nullptr, 6u);
    s.struct_layout_ok        = audit.all_required_ok;
    s.struct_offsets_resolved = audit.resolved;
}

void ResolveWave27Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr) return;
    const uint8_t* t  = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    auto find_unique_pat_fn = [&](const uint8_t* pat, size_t plen) -> uint32_t {
        uint32_t hit_fn = 0;
        for (uint32_t i = 0; i + plen <= ts; ++i) {
            if (std::memcmp(t + i, pat, plen) != 0) continue;
            uint32_t fn = ResolveRootFunctionRva(pe, tv + i);
            if (!fn) continue;
            if (!hit_fn) {
                hit_fn = fn;
            } else if (hit_fn != fn) {
                return 0; // non-unique -> fail closed
            }
        }
        return hit_fn;
    };

    // 1. Delete2DObject (0x022A3890) via unique string "trying to delete the same 2d object twice"
    // Note: MSVC shrink-wrapping splits the .pdata entry at the cold/hot boundary, so scan up to 0x200 bytes.
    const uint32_t del2d = ResolveUniqueStringFn(pe, "trying to delete the same 2d object twice", 42, false);
    if (del2d && pe.IsTextRva(del2d, 0x200u)) {
        const uint8_t* fptr = pe.RvaToPtr(del2d, 0x200u);
        if (fptr) {
            uint32_t unreg = 0, rem_ptr = 0;
            for (uint32_t i = 0; i + 14u <= 0x200u; ++i) {
                if (i > 0x100u && fptr[i] == 0xCC && fptr[i + 1] == 0xCC) break;
                // Find call Unregister2DObject right before swap-and-pop at [rdi+0x110]
                if (!unreg && fptr[i] == 0x48 && fptr[i + 1] == 0x8B && fptr[i + 2] == 0xCA &&
                    fptr[i + 3] == 0xE8) {
                    int32_t rel = 0;
                    std::memcpy(&rel, fptr + i + 4, 4);
                    const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(del2d + i + 3) + 5 + rel);
                    if (pe.IsTextRva(dst, 5)) unreg = dst;
                }
                // Find `lea rcx, [rdi+0x68]; lea rdx, [rsp+0x48]; call RemovePtrArr`
                if (!rem_ptr && fptr[i] == 0x48 && fptr[i + 1] == 0x8D && fptr[i + 2] == 0x4F &&
                    fptr[i + 3] == 0x68 && fptr[i + 9] == 0xE8) {
                    int32_t rel = 0;
                    std::memcpy(&rel, fptr + i + 10, 4);
                    const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(del2d + i + 9) + 5 + rel);
                    if (pe.IsTextRva(dst, 16)) rem_ptr = dst;
                }
            }
            if (unreg && rem_ptr) {
                out.rva_delete_2d_object  = del2d;
                out.rva_unregister_2d_obj = unreg;
                out.rva_remove_ptr_arr    = rem_ptr;
            }
        }
    }

    // 2. IsAnyCountryWithRelState2 (0x01B3A6D0): unique `[rbp+0x788] + cmp byte [rdx+8], 2`
    static constexpr uint8_t kPatRel2[] = {
        0x48, 0x8B, 0x85, 0x88, 0x07, 0x00, 0x00,
        0x48, 0x8B, 0x14, 0xC8, 0x48, 0x85, 0xD2,
        0x74, 0x06, 0x80, 0x7A, 0x08, 0x02
    };
    out.rva_any_ctry_rel_state2 = find_unique_pat_fn(kPatRel2, sizeof(kPatRel2));

    // 3. GetProvEdgeTarget (0x00EF3E50): unique `lea rdx,[rdi+rdi*2]; mov r8,[rsi+0xb8]; add rcx,8; add rdx,rdx`
    static constexpr uint8_t kPatEdge[] = {
        0x48, 0x8D, 0x14, 0x7F, 0x4C, 0x8B, 0x86, 0xB8, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xC1, 0x08, 0x48, 0x03, 0xD2
    };
    out.rva_get_prov_edge_target = find_unique_pat_fn(kPatEdge, sizeof(kPatEdge));

    // 4. FindSortedEntry12 (0x013741A0): unique magic `0x2aaaaaaaaaaaaaab` + `lea r8,[r8*4]; imul r8`
    static constexpr uint8_t kPatFind12[] = {
        0x48, 0xB8, 0xAB, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x2A,
        0x4E, 0x8D, 0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x49, 0xF7, 0xE8
    };
    out.rva_find_sorted_entry12 = find_unique_pat_fn(kPatFind12, sizeof(kPatFind12));

    // 5. CGraphics::GetOrLoadShader (0x0248FB90): unique inline shader tables
    //    `lea rbx, [r13+0x26020]` + `lea r14, [r13+0xE020]` in startup shader linear scan.
    static constexpr uint8_t kPatShaderTbl[] = {
        0x49, 0x8D, 0x9D, 0x20, 0x60, 0x02, 0x00,
        0x48, 0x89, 0x5C, 0x24, 0x68,
        0x4D, 0x8D, 0xB5, 0x20, 0xE0, 0x00, 0x00
    };
    out.rva_get_or_load_shader = find_unique_pat_fn(kPatShaderTbl, sizeof(kPatShaderTbl));

    // 6. OpenTextureFile (0x0248DFF0) + by-value std::string::~string (0x001205C0)
    //    via unique string "Couldn't find texture file: '" in CGraphics::LoadTexture (0x0248DCC0).
    const uint32_t load_tex = ResolveUniqueStringFn(pe, "Couldn't find texture file: '", 29, false);
    if (load_tex && pe.IsTextRva(load_tex, 0x90u)) {
        const uint8_t* p = pe.RvaToPtr(load_tex, 0x90u);
        if (p) {
            uint32_t open_tex = 0;
            // Match `lea rcx, [rsp+0x198]; call OpenTextureFile; nop; mov rbx, [rsp+0x198]`
            for (uint32_t i = 0x30u; i + 16u <= 0x88u; ++i) {
                if (p[i] == 0x48 && p[i + 1] == 0x8D && p[i + 2] == 0x8C && p[i + 3] == 0x24 &&
                    p[i + 8] == 0xE8) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + i + 9, 4);
                    const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(load_tex + i + 8) + 5 + rel);
                    if (pe.IsTextRva(dst, 0x560u)) {
                        open_tex = dst;
                        break;
                    }
                }
            }
            if (open_tex) {
                // Extract callee std::string::~string from epilogue `mov [r14], r12; mov rcx, rdi; call dtor; mov rax, r14`
                const uint8_t* tp = pe.RvaToPtr(open_tex, 0x600u);
                uint32_t dtor = 0;
                if (tp) {
                    for (uint32_t k = 0x480u; k + 14u <= 0x5E0u; ++k) {
                        if (tp[k] == 0x4D && tp[k + 1] == 0x89 && tp[k + 2] == 0x26 &&
                            tp[k + 3] == 0x48 && tp[k + 4] == 0x8B && tp[k + 5] == 0xCF &&
                            tp[k + 6] == 0xE8 &&
                            tp[k + 11] == 0x49 && tp[k + 12] == 0x8B && tp[k + 13] == 0xC6) {
                            int32_t rel = 0;
                            std::memcpy(&rel, tp + k + 7, 4);
                            const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(open_tex + k + 6) + 5 + rel);
                            if (pe.IsTextRva(dst, 16)) {
                                dtor = dst;
                                break;
                            }
                        }
                    }
                }
                if (dtor) {
                    out.rva_open_texture_file = open_tex;
                    out.rva_msvc_str_dtor     = dtor;
                }
            }
        }
    }

    // 7. Update2DTreeTransform (0x023205D0): unique 2D GUI transform propagation body.
    static constexpr uint8_t kPat2DTree[] = {
        0xF3, 0x0F, 0x59, 0xB1, 0x24, 0x01, 0x00, 0x00, // mulss xmm6, [rcx+0x124]
        0xC7, 0x81, 0xC8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov dword [rcx+0xC8], 0
        0xF3, 0x0F, 0x11, 0x89, 0xC0, 0x00, 0x00, 0x00, // movss [rcx+0xC0], xmm1
        0xF3, 0x0F, 0x11, 0x81, 0xC4, 0x00, 0x00, 0x00  // movss [rcx+0xC4], xmm0
    };
    out.rva_update_2d_tree = find_unique_pat_fn(kPat2DTree, sizeof(kPat2DTree));

    // 8. LockedSwapRemovePtr (0x00599040, #1 Main startup linear pointer scan):
    //    Unique 78-byte swap-and-pop core; extract lock_fn (+0x15), unlock_fn (+0x76), and mutex global (+0x6F).
    static constexpr uint8_t kPatLockedRem[] = {
        0x48, 0x8B, 0x07, 0x4C, 0x63, 0x47, 0x0C, 0x4E, 0x8D, 0x0C, 0xC0,
        0x49, 0x3B, 0xC1, 0x74, 0x20, 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00,
        0x48, 0x39, 0x18, 0x75, 0x0C, 0x49, 0x83, 0xE9, 0x08, 0x49, 0x8B,
        0x09, 0x48, 0x89, 0x08, 0xEB, 0x04, 0x48, 0x83, 0xC0, 0x08, 0x49,
        0x3B, 0xC1, 0x75, 0xE6, 0x4C, 0x2B, 0x0F, 0x49, 0xC1, 0xF9, 0x03,
        0x8B, 0x47, 0x0C, 0x41, 0x2B, 0xC1, 0x85, 0xC0, 0x7F, 0x04, 0x33,
        0xC0, 0xEB, 0x04, 0x44, 0x89, 0x4F, 0x0C, 0x85, 0xC0, 0x0F, 0x95, 0xC3
    };
    const uint32_t lrem = find_unique_pat_fn(kPatLockedRem, sizeof(kPatLockedRem));
    if (lrem && pe.IsTextRva(lrem, 0x8Au)) {
        const uint8_t* p = pe.RvaToPtr(lrem, 0x8Au);
        if (p && p[0x15u] == 0xE8u &&
            p[0x6Fu] == 0x48u && p[0x70u] == 0x8Du && p[0x71u] == 0x0Du &&
            p[0x76u] == 0xE8u) {
            int32_t r_lock = 0, r_mtx = 0, r_unlock = 0;
            std::memcpy(&r_lock,   p + 0x16u, 4u);
            std::memcpy(&r_mtx,    p + 0x72u, 4u);
            std::memcpy(&r_unlock, p + 0x77u, 4u);
            const int64_t fn_lock   = static_cast<int64_t>(lrem + 0x1Au) + r_lock;
            const int64_t glb_mtx   = static_cast<int64_t>(lrem + 0x76u) + r_mtx;
            const int64_t fn_unlock = static_cast<int64_t>(lrem + 0x7Bu) + r_unlock;
            if (fn_lock > 0 && pe.IsTextRva(static_cast<uint32_t>(fn_lock), 8u) &&
                fn_unlock > 0 && pe.IsTextRva(static_cast<uint32_t>(fn_unlock), 8u) &&
                IsDataVirtualRva(pe, glb_mtx, 8u)) {
                out.rva_locked_remove_ptr = lrem;
                out.rva_locked_rem_lock   = static_cast<uint32_t>(fn_lock);
                out.rva_locked_rem_unlock = static_cast<uint32_t>(fn_unlock);
                out.rva_locked_rem_mtx    = static_cast<uint32_t>(glb_mtx);
            }
        }
    }
}

void ResolveMpTransferTargets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr || !pe.rdata.ptr) return;

    auto find_seq = [](const uint8_t* hay, uint32_t hlen, const uint8_t* ndl, size_t nlen) -> int32_t {
        if (!hay || hlen < nlen) return -1;
        for (uint32_t i = 0; i + nlen <= hlen; ++i) {
            if (std::memcmp(hay + i, ndl, nlen) == 0) return static_cast<int32_t>(i);
        }
        return -1;
    };

    // 1. CSteamNetwork::SendPacket (0x0246FE80) via unique string "Packet of "
    out.rva_mp_steam_send_pkt = ResolveUniqueStringFn(pe, "Packet of ", 11, false);

    // 2. CSendFileTransfer::SendPendingChunks (0x02362B50) via unique string "Sending chunk "
    const uint32_t send_fn = ResolveUniqueStringFn(pe, "Sending chunk ", 15, false);
    const uint32_t rx_fn   = ResolveUniqueStringFn(pe, "Chunk Received [", 17, false);
    const uint32_t ctor_s  = ResolveUniqueStringFn(pe, "Sending blob size ", 19, false);
    if (!send_fn || !rx_fn || !ctor_s) return;

    uint32_t sb = 0, se = 0;
    if (!pe.LookupFunction(send_fn, sb, se) || se <= sb || (se - sb) < 0x160u || (se - sb) > 0x400u) {
        return;
    }
    const uint32_t ssz = se - sb;
    const uint8_t* sp  = pe.RvaToPtr(sb, ssz);
    if (!sp) return;

    // Fail-closed structural verification of every CSendFileTransfer offset used by our detour:
    //   +0x18 acked_flags*, +0x30 pending_stack*, +0x3C pending_count, +0x48 chunks*,
    //   +0x80 in_flight (vanilla cap 8), +0x90 session* (+0x3C connected byte), +0x98 target_player_id.
    static constexpr uint8_t kSeqSessReady[] = { 0x48, 0x8B, 0x83, 0x90, 0x00, 0x00, 0x00, 0x80, 0x78, 0x3C, 0x00 };
    static constexpr uint8_t kSeqWin8[]      = { 0x8B, 0x93, 0x80, 0x00, 0x00, 0x00, 0x83, 0xFA, 0x08 };
    static constexpr uint8_t kSeqPendCnt[]   = { 0x44, 0x8B, 0x43, 0x3C };
    static constexpr uint8_t kSeqPendPtr[]   = { 0x48, 0x8B, 0x43, 0x30 };
    static constexpr uint8_t kSeqAckPtr[]    = { 0x48, 0x8B, 0x43, 0x18 };
    static constexpr uint8_t kSeqOpNew[]     = { 0xFF, 0x83, 0x80, 0x00, 0x00, 0x00, 0xB9, 0x50, 0x00, 0x00, 0x00, 0xE8 };
    static constexpr uint8_t kSeqCtorCall[]  = {
        0x44, 0x8B, 0x8B, 0x98, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0x14, 0x76,
        0x48, 0x8B, 0x4B, 0x48,
        0x48, 0x8D, 0x14, 0xD1,
        0x44, 0x89, 0x4C, 0x24, 0x20,
        0x4C, 0x8B, 0xCB,
        0x44, 0x8B, 0xC6,
        0x48, 0x8B, 0xC8,
        0xE8
    };
    static constexpr uint8_t kSeqPostCmd[]   = {
        0xC6, 0x40, 0x1A, 0x01,
        0x45, 0x33, 0xC0,
        0x48, 0x8B, 0xD0,
        0x48, 0x8B, 0x8B, 0x90, 0x00, 0x00, 0x00,
        0xE8
    };

    if (find_seq(sp, ssz, kSeqSessReady, sizeof(kSeqSessReady)) < 0 ||
        find_seq(sp, ssz, kSeqWin8, sizeof(kSeqWin8)) < 0 ||
        find_seq(sp, ssz, kSeqPendCnt, sizeof(kSeqPendCnt)) < 0 ||
        find_seq(sp, ssz, kSeqPendPtr, sizeof(kSeqPendPtr)) < 0 ||
        find_seq(sp, ssz, kSeqAckPtr, sizeof(kSeqAckPtr)) < 0) {
        return;
    }

    const int32_t off_new  = find_seq(sp, ssz, kSeqOpNew, sizeof(kSeqOpNew));
    const int32_t off_ctor = find_seq(sp, ssz, kSeqCtorCall, sizeof(kSeqCtorCall));
    const int32_t off_post = find_seq(sp, ssz, kSeqPostCmd, sizeof(kSeqPostCmd));
    if (off_new < 0 || off_ctor < 0 || off_post < 0) return;

    auto decode_rel_call = [&](int32_t seq_off, size_t seq_len) -> uint32_t {
        const uint32_t call_off = static_cast<uint32_t>(seq_off) + static_cast<uint32_t>(seq_len) - 1u;
        if (call_off + 5u > ssz) return 0u;
        int32_t rel = 0;
        std::memcpy(&rel, sp + call_off + 1u, 4u);
        const int64_t dst = static_cast<int64_t>(sb + call_off + 5u) + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 5u)) return 0u;
        return static_cast<uint32_t>(dst);
    };

    const uint32_t op_new   = decode_rel_call(off_new, sizeof(kSeqOpNew));
    const uint32_t ctor_fn  = decode_rel_call(off_ctor, sizeof(kSeqCtorCall));
    const uint32_t post_cmd = decode_rel_call(off_post, sizeof(kSeqPostCmd));
    if (!op_new || !ctor_fn || ctor_fn != ctor_s || !post_cmd) return;

    // 3. Locate unique CSendFileTransfer vtable slot v[15] (+0x78) pointing to send_fn in .rdata
    const uint64_t target_va = pe.ptr_base + static_cast<uint64_t>(send_fn);
    const uint8_t* rd  = pe.rdata.ptr;
    const uint32_t rds = pe.rdata.SpanSize();
    const uint32_t rdv = pe.rdata.va;
    uint32_t vt_slot_rva = 0u;
    uint32_t vt_hits     = 0u;
    for (uint32_t i = 0; i + 8u <= rds; i += 8u) {
        uint64_t q = 0;
        std::memcpy(&q, rd + i, 8u);
        if (q == target_va) {
            vt_slot_rva = rdv + i;
            ++vt_hits;
        }
    }
    if (vt_hits != 1u || vt_slot_rva < rdv + 15u * 8u) return;

    const uint32_t vt_base = vt_slot_rva - 15u * 8u;
    uint32_t fn_dtor  = 0u;
    uint32_t fn_start = 0u;
    uint32_t fn_done  = 0u;
    if (!pe.ReadPtrRva(vt_base + 0u * 8u, fn_dtor) || !pe.IsTextRva(fn_dtor, 16u) ||
        !pe.ReadPtrRva(vt_base + 11u * 8u, fn_start) || !pe.IsTextRva(fn_start, 32u) ||
        !pe.ReadPtrRva(vt_base + 12u * 8u, fn_done) || !pe.IsTextRva(fn_done, 16u)) {
        return;
    }

    // Verify v[12] IsDone(): `mov eax, [rcx+0x84]; cmp [rcx+0x88], eax; sete al; ret`
    static constexpr uint8_t kIsDoneBytes[] = {
        0x8B, 0x81, 0x84, 0x00, 0x00, 0x00,
        0x39, 0x81, 0x88, 0x00, 0x00, 0x00,
        0x0F, 0x94, 0xC0, 0xC3
    };
    const uint8_t* done_p = pe.RvaToPtr(fn_done, sizeof(kIsDoneBytes));
    if (!done_p || std::memcmp(done_p, kIsDoneBytes, sizeof(kIsDoneBytes)) != 0) return;

    // Verify OnChunkReceived (+0x24 acked_cnt, +0x88 acked_total, +0x80 in_flight)
    uint32_t rb = 0, re = 0;
    if (!pe.LookupFunction(rx_fn, rb, re) || re <= rb || (re - rb) < 0x40u) return;
    const uint8_t* rp = pe.RvaToPtr(rb, 0x40u);
    if (!rp) return;
    static constexpr uint8_t kRxIncAck[] = { 0xFF, 0x81, 0x88, 0x00, 0x00, 0x00 };
    static constexpr uint8_t kRxDecFlt[] = { 0xFF, 0x89, 0x80, 0x00, 0x00, 0x00 };
    if (find_seq(rp, 0x40u, kRxIncAck, sizeof(kRxIncAck)) < 0 ||
        find_seq(rp, 0x40u, kRxDecFlt, sizeof(kRxDecFlt)) < 0) {
        return;
    }

    out.rva_mp_send_chunks     = send_fn;
    out.rva_mp_on_chunk_rx     = rx_fn;
    out.rva_mp_start_transfer  = fn_start;
    out.rva_mp_transfer_dtor   = fn_dtor;
    out.rva_mp_op_new          = op_new;
    out.rva_mp_send_chunk_ctor = ctor_fn;
    out.rva_mp_post_command    = post_cmd;
}

// 100% 0-RVA semantic resolver: Effect Engine, BuildVariableName, IsInArrayTrigger,
// Late-Game Equipment Pools, and CGui::CleanupDeletedGuiObjects Null-Crash Shield.
void ResolveLateGameEffectAndGuiTargets(const sig_engine::PeView& pe,
                                        const sig_engine::RttiIndex& rtti,
                                        ResolvedSigs& out) {
    const uint8_t* t = pe.text.ptr;
    const uint32_t tsz = pe.text.SpanSize();
    const uint32_t tva = pe.text.va;
    if (!t || tsz < 128u) return;

    auto find_unique_seq = [&](const uint8_t* pat, size_t plen) -> uint32_t {
        uint32_t found = 0u, hits = 0u;
        for (uint32_t i = 0; i + plen <= tsz; ++i) {
            if (t[i] == pat[0] && std::memcmp(t + i, pat, plen) == 0) {
                found = tva + i;
                if (++hits > 1u) return 0u;
            }
        }
        return (hits == 1u) ? found : 0u;
    };

    auto find_seq_in = [](const uint8_t* buf, size_t bsz, const uint8_t* seq, size_t slen) -> int32_t {
        if (!buf || bsz < slen) return -1;
        for (size_t i = 0; i + slen <= bsz; ++i) {
            if (buf[i] == seq[0] && std::memcmp(buf + i, seq, slen) == 0) return static_cast<int32_t>(i);
        }
        return -1;
    };

    auto decode_call_at = [&](uint32_t fn_rva, const uint8_t* fn_ptr, uint32_t fn_sz, int32_t seq_off, size_t seq_len) -> uint32_t {
        if (seq_off < 0) return 0u;
        const uint32_t call_off = static_cast<uint32_t>(seq_off) + static_cast<uint32_t>(seq_len) - 1u;
        if (call_off + 5u > fn_sz) return 0u;
        int32_t rel = 0;
        std::memcpy(&rel, fn_ptr + call_off + 1u, 4u);
        const int64_t dst = static_cast<int64_t>(fn_rva + call_off + 5u) + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 5u)) return 0u;
        return static_cast<uint32_t>(dst);
    };

    // 1. CEffect::Execute (0x00585F50) + CEffect::CheckScopeValid (0x00588D80) + g_effect_log_slot (0x03697C9B)
    static constexpr uint8_t kPatEffectExec[] = {
        0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x70, 0x10,
        0x55, 0x57, 0x41, 0x56, 0x48, 0x8D, 0xA8, 0x78, 0xFE, 0xFF, 0xFF,
        0x48, 0x81, 0xEC, 0x70, 0x02, 0x00, 0x00, 0x0F, 0x29, 0x70
    };
    if (const uint32_t eff_fn = find_unique_seq(kPatEffectExec, sizeof(kPatEffectExec))) {
        uint32_t eb = 0, ee = 0;
        if (pe.LookupFunction(eff_fn, eb, ee) && eb == eff_fn && (ee - eb) >= 0x280u) {
            const uint32_t esz = ee - eb;
            const uint8_t* ep = pe.RvaToPtr(eb, esz);
            // Inside CEffect::Execute: `mov rdx, rdi; mov rcx, rbx; call CheckScope; test al, al; je ...; mov r8b, 1; mov rdx, rdi; lea rcx, [rbp+0x28]; call sv_guard_ctor; nop; cmp byte [rip+rel32], 0`
            static constexpr uint8_t kSeqEffScope[] = { 0x48, 0x8B, 0xD7, 0x48, 0x8B, 0xCB, 0xE8 };
            static constexpr uint8_t kSeqEffGuard[] = { 0x41, 0xB0, 0x01, 0x48, 0x8B, 0xD7, 0x48, 0x8D, 0x4D, 0x28, 0xE8 };
            const int32_t off_sc = find_seq_in(ep, esz, kSeqEffScope, sizeof(kSeqEffScope));
            const int32_t off_gd = find_seq_in(ep, esz, kSeqEffGuard, sizeof(kSeqEffGuard));
            const uint32_t fn_sc = decode_call_at(eb, ep, esz, off_sc, sizeof(kSeqEffScope));
            const uint32_t fn_gd = decode_call_at(eb, ep, esz, off_gd, sizeof(kSeqEffGuard));
            uint32_t eff_log = 0u;
            if (off_gd >= 0) {
                const uint32_t cmp_off = static_cast<uint32_t>(off_gd) + static_cast<uint32_t>(sizeof(kSeqEffGuard)) + 4u;
                // Skip optional 1-byte nop (0x90) then check `80 3D <rel32> 00`
                for (uint32_t d = 0u; d <= 2u; ++d) {
                    const uint32_t p = cmp_off + d;
                    if (p + 7u <= esz && ep[p] == 0x80u && ep[p + 1u] == 0x3Du && ep[p + 6u] == 0x00u) {
                        int32_t rel = 0;
                        std::memcpy(&rel, ep + p + 2u, 4u);
                        const int64_t g = static_cast<int64_t>(eb + p + 7u) + rel;
                        if (IsDataVirtualRva(pe, g, 1u)) {
                            eff_log = static_cast<uint32_t>(g);
                        }
                        break;
                    }
                }
            }
            if (fn_sc && fn_gd && fn_gd == out.rva_sv_guard_ctor && eff_log) {
                out.rva_effect_execute     = eff_fn;
                out.rva_effect_check_scope = fn_sc;
                out.rva_effect_log_slot    = eff_log;
            }
        }
    }

    // 2. CScriptedEffectTemplate::v[13] sequential effect list executor (0x005866A0)
    static constexpr uint8_t kPatEffList[] = {
        0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
        0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x63, 0x71, 0x14, 0x48,
        0x8B, 0xEA, 0x48, 0x8B, 0xF9, 0x48, 0x85, 0xF6, 0x7E, 0x30,
        0x48, 0x89, 0x5C, 0x24, 0x30, 0x33, 0xDB
    };
    out.rva_effect_list_exec = find_unique_seq(kPatEffList, sizeof(kPatEffList));

    // 3. CScriptedValue::BuildVariableName (0x0058DB20) & ResolveVarMap (0x0058AB60) from rva_script_val_eval
    if (out.rva_script_val_eval) {
        uint32_t sb = 0, se = 0;
        if (pe.LookupFunction(out.rva_script_val_eval, sb, se) && se > sb) {
            const uint32_t ssz = se - sb;
            const uint8_t* sp = pe.RvaToPtr(sb, ssz);
            static constexpr uint8_t kSeqBuildVar[] = { 0x48, 0x8D, 0x54, 0x24, 0x78, 0x48, 0x8B, 0xCF, 0xE8 };
            // Full 12-byte 10-arg ResolveVarMap callsite: lea r8, [rsp+0x50]; mov rdx, r13; mov rcx, rdi; call
            static constexpr uint8_t kSeqResVm[]    = { 0x4C, 0x8D, 0x44, 0x24, 0x50, 0x49, 0x8B, 0xD5, 0x48, 0x8B, 0xCF, 0xE8 };
            const uint32_t fn_bv = decode_call_at(sb, sp, ssz, find_seq_in(sp, ssz, kSeqBuildVar, sizeof(kSeqBuildVar)), sizeof(kSeqBuildVar));
            const uint32_t fn_rv = decode_call_at(sb, sp, ssz, find_seq_in(sp, ssz, kSeqResVm, sizeof(kSeqResVm)), sizeof(kSeqResVm));
            // Verify BuildVariableName contains literal "^num" imm32 (5E 6E 75 6D)
            if (fn_bv) {
                uint32_t bb = 0, be = 0;
                if (pe.LookupFunction(fn_bv, bb, be) && bb == fn_bv && (be - bb) >= 0x300u) {
                    static constexpr uint8_t kSeqNum[] = { 0x5E, 0x6E, 0x75, 0x6D };
                    if (find_seq_in(pe.RvaToPtr(bb, be - bb), be - bb, kSeqNum, sizeof(kSeqNum)) >= 0) {
                        out.rva_build_var_name = fn_bv;
                    }
                }
            }
            if (fn_rv) {
                uint32_t rb = 0, re = 0;
                if (pe.LookupFunction(fn_rv, rb, re) && rb == fn_rv && (re - rb) >= 0x80u) {
                    out.rva_resolve_varmap = fn_rv;
                }
            }
        }
    }

    // 4. CIsInArrayTrigger::v[22] (0x003F9880)
    static constexpr uint8_t kPatIsInArr[] = {
        0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57,
        0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00,
        0x48, 0x8B, 0xEA, 0x48, 0x8B, 0xF1,
        0x48, 0x81, 0xC1, 0x28, 0x01, 0x00, 0x00
    };
    out.rva_is_in_array_trig = find_unique_seq(kPatIsInArr, sizeof(kPatIsInArr));

    // 5. CGui::CleanupDeletedGuiObjects (0x022C0160) + PostCleanup (0x022A2C10) — Null-Crash Shield
    static constexpr uint8_t kPatCGuiHead[] = {
        0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x80, 0xB9, 0x62, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD9
    };
    static constexpr uint8_t kPatCGuiBody[] = {
        0x48, 0x89, 0x7C, 0x24, 0x40, 0x33, 0xFF, 0x66, 0xC7, 0x81, 0x61, 0x01, 0x00, 0x00, 0x01, 0x00
    };
    {
        uint32_t cg_fn = 0u, cg_hits = 0u;
        for (uint32_t i = 0; i + 0x30u <= tsz; ++i) {
            if (t[i] == 0x40u && std::memcmp(t + i, kPatCGuiHead, sizeof(kPatCGuiHead)) == 0 &&
                std::memcmp(t + i + 0x16u, kPatCGuiBody, sizeof(kPatCGuiBody)) == 0) {
                cg_fn = tva + i;
                ++cg_hits;
            }
        }
        if (cg_hits == 1u && cg_fn && pe.IsTextRva(cg_fn, 0x1E0u)) {
            const uint32_t csz = 0x1E0u;
            const uint8_t* cp = pe.RvaToPtr(cg_fn, csz);
            static constexpr uint8_t kSeqPost[] = { 0x48, 0x8B, 0x8B, 0xB8, 0x00, 0x00, 0x00, 0xE8 };
            const int32_t off_post = find_seq_in(cp, csz, kSeqPost, sizeof(kSeqPost));
            const uint32_t fn_post = decode_call_at(cg_fn, cp, csz, off_post, sizeof(kSeqPost));
            if (fn_post && off_post >= 0 && static_cast<uint32_t>(off_post) + 19u <= csz &&
                cp[off_post + 12] == 0xC6u && cp[off_post + 13] == 0x83u &&
                cp[off_post + 14] == 0x61u && cp[off_post + 15] == 0x01u) {
                out.rva_cgui_cleanup      = cg_fn;
                out.rva_cgui_post_cleanup = fn_post;
            }
        }
    }

    // 6. CEquipmentStockpile::IsAllZero (0x0109A290) & GetAmount (0x010980F0)
    static constexpr uint8_t kPatEqZero[] = {
        0x48, 0x63, 0x41, 0x14, 0x85, 0xC0, 0x7E, 0x1F,
        0x4C, 0x8B, 0xC0, 0x33, 0xD2, 0x48, 0x8B, 0x41, 0x08,
        0x48, 0x83, 0xC0, 0x08, 0x48, 0x83, 0x38, 0x00, 0x75, 0x0F,
        0x48, 0xFF, 0xC2, 0x48, 0x83, 0xC0, 0x10, 0x49, 0x3B, 0xD0, 0x7C, 0xEE,
        0xB0, 0x01, 0xC3
    };
    out.rva_equip_is_all_zero = find_unique_seq(kPatEqZero, sizeof(kPatEqZero));

    static constexpr uint8_t kPatEqAmt[] = {
        0x4D, 0x8B, 0x88, 0x38, 0x05, 0x00, 0x00,
        0x41, 0x80, 0x79, 0x10, 0x00, 0x74, 0x2B,
        0x48, 0x63, 0x41, 0x14, 0x45, 0x33, 0xC0, 0x85, 0xC0, 0x7E, 0x20,
        0x4C, 0x8B, 0x59, 0x08, 0x4C, 0x8B, 0xD0, 0x49, 0x8B, 0xC3, 0x33, 0xC9,
        0x4C, 0x39, 0x08, 0x74, 0x1A
    };
    out.rva_equip_get_amount = find_unique_seq(kPatEqAmt, sizeof(kPatEqAmt));

    // 7. Global CCountryTagManager* (0x033E5708) from TagFromString (0x00C09690)
    static constexpr uint8_t kPatTagFromStr[] = {
        0x40, 0x53, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x30,
        0x33, 0xDB, 0x48, 0x8B, 0xF9, 0x89, 0x19, 0x48,
        0x8B, 0xF2, 0x48, 0x8B, 0x0D
    };
    if (const uint32_t tfs = find_unique_seq(kPatTagFromStr, sizeof(kPatTagFromStr))) {
        uint32_t tb = 0, te = 0;
        const uint8_t* tp = (pe.LookupFunction(tfs, tb, te) && tb == tfs && (te - tb) >= 0x20u)
            ? pe.RvaToPtr(tfs, 32u)
            : nullptr;
        if (tp && tp[18] == 0x48u && tp[19] == 0x8Bu && tp[20] == 0x0Du &&
            tp[25] == 0x48u && tp[26] == 0x85u && tp[27] == 0xC9u) {
            int32_t rel = 0;
            std::memcpy(&rel, tp + 21u, 4u);
            const int64_t mgr = static_cast<int64_t>(tfs + 25u) + rel;
            if (IsDataVirtualRva(pe, mgr, 8u)) {
                out.rva_country_tag_mgr = static_cast<uint32_t>(mgr);
            }
        }
    }

    // 8. COrder::GetRootGroup (0x00C47060) + COrder::GetParentGroup (0x00C46A70) + RWLock/UpdateCache helpers
    static constexpr uint8_t kPatOrderRoot[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
        0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x83, 0xEC, 0x60, 0x48, 0x8B, 0xD9, 0x4C, 0x8D, 0x71, 0x10, 0x80
    };
    if (const uint32_t ogr = find_unique_seq(kPatOrderRoot, sizeof(kPatOrderRoot))) {
        const uint8_t* op = pe.RvaToPtr(ogr, 0x50u);
        // Verify exact layout: +0x28: call wlock; +0x30: call update_cache; +0x3E: call wunlock
        if (op && op[0x28] == 0xE8u && op[0x30] == 0xE8u && op[0x3E] == 0xE8u) {
            const uint32_t fn_wlock = decode_call_at(ogr, op, 0x50u, 0x28, 1u);
            const uint32_t fn_upd   = decode_call_at(ogr, op, 0x50u, 0x30, 1u);
            const uint32_t fn_wunl  = decode_call_at(ogr, op, 0x50u, 0x3E, 1u);
            if (fn_wlock && fn_upd && fn_wunl) {
                out.rva_order_get_root     = ogr;
                out.rva_order_update_cache = fn_upd;
                out.rva_rwlock_wlock       = fn_wlock;
                out.rva_rwlock_wunlock     = fn_wunl;
            }
        }
    }
    static constexpr uint8_t kPatOrderParent[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20,
        0x48, 0x8B, 0xF9, 0x48, 0x8D, 0x59, 0x10, 0x80, 0x79, 0x28, 0x00, 0x74, 0x1F, 0x48, 0x8B, 0xCB
    };
    if (const uint32_t ogp = find_unique_seq(kPatOrderParent, sizeof(kPatOrderParent))) {
        const uint8_t* pp = pe.RvaToPtr(ogp, 0x40u);
        if (pp && pp[0x1A] == 0xE8u && pp[0x22] == 0xE8u &&
            decode_call_at(ogp, pp, 0x40u, 0x1A, 1u) == out.rva_rwlock_wlock &&
            decode_call_at(ogp, pp, 0x40u, 0x22, 1u) == out.rva_order_update_cache) {
            out.rva_order_get_parent = ogp;
        }
    }

    // 9. COrderGroupList::FindOwnerOf (0x00C46E10)
    static constexpr uint8_t kPatOrderFind[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x4C, 0x8B, 0x01, 0x4C, 0x8B, 0xD2,
        0x48, 0x63, 0x41, 0x0C, 0x49, 0x8D, 0x1C, 0xC0, 0x4C, 0x3B, 0xC3,
        0x74, 0x4B, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4D, 0x8B, 0x18, 0x33
    };
    out.rva_order_find_owner = find_unique_seq(kPatOrderFind, sizeof(kPatOrderFind));

    // 10. AccumulateSubUnitStats (0x014CB050, 78-stat sparse fixed-point accumulator)
    static constexpr uint8_t kPatAccumStats[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
        0x48, 0x89, 0x74, 0x24, 0x20, 0x57, 0x41, 0x54, 0x41, 0x55,
        0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x10,
        0x4C, 0x63, 0xBC, 0x24, 0x80, 0x00, 0x00, 0x00
    };
    if (const uint32_t acc = find_unique_seq(kPatAccumStats, sizeof(kPatAccumStats))) {
        uint32_t ab = 0, ae = 0;
        if (pe.LookupFunction(acc, ab, ae) && ab == acc && (ae - ab) >= 0x300u) {
            static constexpr uint8_t kSeq100k[] = { 0xA0, 0x86, 0x01, 0x00 }; // fixed-point 100000
            if (find_seq_in(pe.RvaToPtr(ab, ae - ab), ae - ab, kSeq100k, sizeof(kSeq100k)) >= 0) {
                out.rva_accum_subunit_stats = acc;
            }
        }
    }

    // 11. Land A* 330KB scalar 24B-stride zero loop (0x00E9DC06, 31 bytes -> ERMS rep stosb)
    //     Fail-closed semantic proof:
    //     (a) Pre-loop -6B is `xor esi, esi; test edi, edi; jle` (proves rsi==0 & edi>0).
    //     (b) Post-loop +42B `call` target begins by overwriting `edx` (`mov edx, [rip+...]`), proving rdx is dead!
    static constexpr uint8_t kPatLandAStarZero[] = {
        0x8B, 0xCF, 0x49, 0x8D, 0x45, 0x10, 0x0F, 0x1F, 0x40, 0x00,
        0x48, 0x89, 0x70, 0xF0, 0x48, 0x89, 0x70, 0xF8, 0x48, 0x89, 0x30,
        0x48, 0x8D, 0x40, 0x18, 0xFF, 0xC9, 0x85, 0xC9, 0x7F, 0xEB
    };
    if (const uint32_t lz = find_unique_seq(kPatLandAStarZero, sizeof(kPatLandAStarZero))) {
        static constexpr uint8_t kPreGuard[] = { 0x33, 0xF6, 0x85, 0xFF, 0x7E }; // xor esi,esi; test edi,edi; jle
        const uint8_t* pre = (lz >= 6u) ? pe.RvaToPtr(lz - 6u, 6u) : nullptr;
        const uint8_t* post = pe.RvaToPtr(lz + 31u, 20u);
        bool rdx_dead_verified = false;
        if (post && post[11] == 0xE8u) {
            const uint32_t post_call = decode_call_at(lz + 31u, post, 20u, 11, 1u);
            const uint8_t* pc_bytes = post_call ? pe.RvaToPtr(post_call, 16u) : nullptr;
            static constexpr uint8_t kMovEdxRip[] = { 0x8B, 0x15 }; // mov edx, [rip+...]
            if (pc_bytes && find_seq_in(pc_bytes, 16u, kMovEdxRip, sizeof(kMovEdxRip)) >= 0) {
                rdx_dead_verified = true;
            }
        }
        if (pre && std::memcmp(pre, kPreGuard, sizeof(kPreGuard)) == 0 && rdx_dead_verified) {
            out.rva_land_astar_zero_loop = lz;
        }
    }

    // 12. CTechnologySharing::v[16] (0x00DEF0F0) + dynamic extraction of all 12 struct offsets
    //     + exhaustive bytecode proof that GetTechStatus (0x00F5EEC0) has exactly ONE `return 4` path.
    {
        static constexpr uint8_t kPatTShareCheck[] = {
            0xEB, 0x05, 0xB8, 0x02, 0x00, 0x00, 0x00, 0x83, 0xF8, 0x04
        };
        if (const uint32_t hit = find_unique_seq(kPatTShareCheck, sizeof(kPatTShareCheck))) {
            const uint32_t fn = ResolveRootFunctionRva(pe, hit);
            if (fn && hit > fn && (hit - fn) >= 0x30u && (hit - fn) <= 0x100u) {
                const uint32_t fb  = fn;
                const uint32_t fsz = (hit - fn) + 0x40u;
                const uint8_t* fp  = pe.RvaToPtr(fb, fsz);
                if (!fp) { /* fall through */ } else {
                // Decode member array offsets from prologue: `48 8B 79 <u8>` & `48 63 41 <u8>`
                uint32_t off_mem_ptr = 0u, off_mem_cnt = 0u;
                for (uint32_t k = 0; k + 4u <= 0x30u && k + 4u <= fsz; ++k) {
                    if (fp[k] == 0x48u && fp[k + 1u] == 0x8Bu && fp[k + 2u] == 0x79u) off_mem_ptr = fp[k + 3u];
                    if (fp[k] == 0x48u && fp[k + 1u] == 0x63u && fp[k + 2u] == 0x41u) off_mem_cnt = fp[k + 3u];
                }
                // Extract the 4 sequential `E8` callees before `hit`: GetCountryByTag, GetTechnology, FindTechEntry, GetTechStatus
                uint32_t calls[4]{};
                uint32_t ncalls = 0u;
                const uint32_t scan_lim = (hit > fb) ? (hit - fb) : 0u;
                for (uint32_t k = 0x20u; k + 5u <= scan_lim && ncalls < 4u; ++k) {
                    if (fp[k] == 0xE8u) {
                        const uint32_t c = decode_call_at(fb, fp, fsz, static_cast<int32_t>(k), 1u);
                        if (c) {
                            calls[ncalls++] = c;
                            k += 4u;
                        }
                    }
                }
                if (ncalls == 4u && off_mem_ptr && off_mem_cnt == off_mem_ptr + 0x0Cu &&
                    (!out.rva_tag_get_country || calls[0] == out.rva_tag_get_country)) {
                    // Callee 1: CCountry::GetTechnology -> `48 8B 81 <u32> C3`
                    uint32_t off_ctech = 0u;
                    if (const uint8_t* p1 = pe.RvaToPtr(calls[1], 8u)) {
                        if (p1[0] == 0x48u && p1[1] == 0x8Bu && p1[2] == 0x81u && p1[7] == 0xC3u) {
                            std::memcpy(&off_ctech, p1 + 3u, 4u);
                        }
                    }
                    // Callee 2: CCountryTechnology::FindTechEntry -> tech_id, entries_cnt, entries_ptr
                    uint32_t off_tid = 0u, off_ecnt = 0u, off_eptr = 0u;
                    if (const uint8_t* p2 = pe.RvaToPtr(calls[2], 0x30u)) {
                        for (uint32_t k = 0; k + 7u <= 0x30u; ++k) {
                            if (p2[k] == 0x4Cu && p2[k + 1u] == 0x63u && p2[k + 2u] == 0x42u && !off_tid) {
                                off_tid = p2[k + 3u];
                            }
                            if (p2[k] == 0x3Bu && p2[k + 1u] == 0x81u && !off_ecnt) {
                                std::memcpy(&off_ecnt, p2 + k + 2u, 4u);
                            }
                            if (p2[k] == 0x48u && p2[k + 1u] == 0x8Bu && p2[k + 2u] == 0x81u && !off_eptr) {
                                std::memcpy(&off_eptr, p2 + k + 3u, 4u);
                            }
                        }
                    }
                    // Callee 3: GetTechStatus -> decode all 6 offsets + prove unique `return 4` path
                    uint32_t sb = 0, se = 0;
                    uint32_t off_xptr = 0u, off_xcnt = 0u, off_st = 0u, off_tdef = 0u, off_lvl = 0u, off_maxl = 0u;
                    bool ret4_unique = false;
                    if (pe.LookupFunction(calls[3], sb, se) && sb == calls[3] && (se - sb) >= 0x180u && (se - sb) <= 0x400u) {
                        const uint32_t ssz = se - sb;
                        const uint8_t* sp = pe.RvaToPtr(sb, ssz);
                        static constexpr uint8_t kSeqExclCmp[] = { 0x83, 0xF9, 0x06, 0x74, 0x05, 0x83, 0xF9, 0x01 };
                        const int32_t o_xc = find_seq_in(sp, ssz, kSeqExclCmp, sizeof(kSeqExclCmp));
                        if (sp && o_xc >= 6 && static_cast<uint32_t>(o_xc) < 0x80u) {
                            // `8B 88 <u32>` immediately before kSeqExclCmp
                            if (sp[o_xc - 6] == 0x8Bu && sp[o_xc - 5] == 0x88u) {
                                std::memcpy(&off_st, sp + o_xc - 4, 4u);
                            }
                            for (uint32_t k = 0; k + 7u <= static_cast<uint32_t>(o_xc); ++k) {
                                if (sp[k] == 0x48u && sp[k + 1u] == 0x63u && sp[k + 2u] == 0x82u && !off_xcnt) {
                                    std::memcpy(&off_xcnt, sp + k + 3u, 4u);
                                }
                                if (sp[k] == 0x4Cu && sp[k + 1u] == 0x8Bu && sp[k + 2u] == 0x92u && !off_xptr) {
                                    std::memcpy(&off_xptr, sp + k + 3u, 4u);
                                }
                            }
                            // After excl check: `48 8B 83 <tdef> 8B 88 <maxl> 39 8B <lvl> 0F 8D <rel32>`
                            uint32_t jge_tgt = 0u;
                            for (uint32_t k = static_cast<uint32_t>(o_xc); k + 25u <= ssz && k < 0xB0u; ++k) {
                                if (sp[k] == 0x48u && sp[k + 1u] == 0x8Bu && sp[k + 2u] == 0x83u &&
                                    sp[k + 7u] == 0x8Bu && sp[k + 8u] == 0x88u &&
                                    sp[k + 13u] == 0x39u && sp[k + 14u] == 0x8Bu &&
                                    sp[k + 19u] == 0x0Fu && sp[k + 20u] == 0x8Du) {
                                    std::memcpy(&off_tdef, sp + k + 3u, 4u);
                                    std::memcpy(&off_maxl, sp + k + 9u, 4u);
                                    std::memcpy(&off_lvl, sp + k + 15u, 4u);
                                    int32_t rel = 0;
                                    std::memcpy(&rel, sp + k + 21u, 4u);
                                    const int64_t tgt = static_cast<int64_t>(k + 25u) + rel;
                                    if (tgt > 0 && static_cast<uint32_t>(tgt) + 5u <= ssz) {
                                        jge_tgt = static_cast<uint32_t>(tgt);
                                    }
                                    break;
                                }
                            }
                            // Verify jge_tgt is `BF 04 00 00 00` and NO other `mov eax/edi/edx, 4` exists in GetTechStatus!
                            if (jge_tgt && sp[jge_tgt] == 0xBFu && sp[jge_tgt + 1u] == 0x04u &&
                                sp[jge_tgt + 2u] == 0x00u && sp[jge_tgt + 3u] == 0x00u && sp[jge_tgt + 4u] == 0x00u) {
                                uint32_t other_ret4 = 0u;
                                for (uint32_t k = 0; k + 5u <= ssz; ++k) {
                                    if (k == jge_tgt) continue;
                                    if ((sp[k] == 0xBFu || sp[k] == 0xB8u || sp[k] == 0xBAu) &&
                                        sp[k + 1u] == 0x04u && sp[k + 2u] == 0x00u &&
                                        sp[k + 3u] == 0x00u && sp[k + 4u] == 0x00u) {
                                        ++other_ret4;
                                    }
                                }
                                ret4_unique = (other_ret4 == 0u);
                            }
                        }
                    }

                    if (ret4_unique &&
                        off_ctech >= 0x100u && off_ctech <= 0x4000u &&
                        off_tid >= 0x10u && off_tid <= 0x200u &&
                        off_eptr >= 0x20u && off_ecnt == off_eptr + 0x0Cu &&
                        off_xptr >= 0x20u && off_xcnt == off_xptr + 0x0Cu &&
                        off_st >= 0x40u && off_tdef >= 0x40u && off_lvl >= 0x40u &&
                        off_maxl >= 0x100u && off_maxl <= 0x1000u) {
                        out.rva_tshare_v16         = fn;
                        out.off_tshare_members_ptr = off_mem_ptr;
                        out.off_tshare_members_cnt = off_mem_cnt;
                        out.off_country_tech       = off_ctech;
                        out.off_tech_id            = off_tid;
                        out.off_ctech_entries_ptr  = off_eptr;
                        out.off_ctech_entries_cnt  = off_ecnt;
                        out.off_entry_excl_ptr     = off_xptr;
                        out.off_entry_excl_cnt     = off_xcnt;
                        out.off_entry_status       = off_st;
                        out.off_entry_techdef      = off_tdef;
                        out.off_entry_level        = off_lvl;
                        out.off_techdef_maxlvl     = off_maxl;
                    }
                }
                }
            }
        }
    }

    // 13. Monthly Railway A* (0x00F058F0) via unique string in FindRailwayPath (0x00F09760)
    if (const uint32_t frp = ResolveUniqueStringFn(pe, "Specified path was invalid, fallback not enabled", 49u, false)) {
        uint32_t fb = 0, fe = 0;
        if (pe.LookupFunction(frp, fb, fe) && fe > fb) {
            const uint32_t fsz = fe - fb;
            const uint8_t* fp = pe.RvaToPtr(fb, fsz);
            if (fp) {
                static constexpr uint8_t kRailPrologue[] = {
                    0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x4C, 0x89, 0x48, 0x20,
                    0x4C, 0x89, 0x40, 0x18, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
                    0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x68, 0xC1, 0x48, 0x81, 0xEC
                };
                static constexpr uint8_t kInfCostImm[] = {
                    0x48, 0xB8, 0x40, 0xFB, 0x20, 0xD6, 0xE2, 0x53, 0x00, 0x00
                };
                uint32_t found_ra = 0u, hits_ra = 0u;
                for (uint32_t k = 0; k + 5u <= fsz; ) {
                    const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + k, fsz - k);
                    if (ins.len == 0u) { ++k; continue; }
                    if (ins.is_direct_call_rel32) {
                        const int64_t tgt64 = static_cast<int64_t>(fb + k + ins.len) + ins.rel32;
                        if (tgt64 > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt64), 16u)) {
                            const uint32_t tgt = static_cast<uint32_t>(tgt64);
                            if (tgt != found_ra) {
                                uint32_t tb = 0, te = 0;
                                if (pe.LookupFunction(tgt, tb, te) && tb == tgt && (te - tb) >= 0x700u) {
                                    const uint8_t* tp = pe.RvaToPtr(tb, te - tb);
                                    if (tp && std::memcmp(tp, kRailPrologue, sizeof(kRailPrologue)) == 0 &&
                                        find_seq_in(tp, te - tb, kInfCostImm, sizeof(kInfCostImm)) >= 0) {
                                        found_ra = tgt;
                                        ++hits_ra;
                                    }
                                }
                            }
                        }
                    }
                    k += ins.len;
                }
                if (hits_ra == 1u && found_ra) {
                    out.rva_railway_astar = found_ra;
                }
            }
        }
    }

    // 14. 4 Per-Country ParallelFor LPT + Dual-End P/E Dispatch Sites
    auto extract_lambda_from_parfor = [&](uint32_t parfor_rva) -> uint32_t {
        uint32_t pb = 0, pe_end = 0;
        if (!parfor_rva || !pe.LookupFunction(parfor_rva, pb, pe_end) || pb != parfor_rva || (pe_end - pb) < 0x200u) {
            return 0u;
        }
        const uint32_t psz = pe_end - pb;
        const uint8_t* pp = pe.RvaToPtr(pb, psz);
        if (!pp) return 0u;
        uint32_t submit_rva = 0u;
        for (uint32_t k = 0; k < psz && k <= 0x210u; ) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(pp + k, psz - k);
            if (ins.len == 0u) { ++k; continue; }
            if (k >= 0x1B0u && ins.is_direct_call_rel32) {
                const int64_t tgt64 = static_cast<int64_t>(pb + k + ins.len) + ins.rel32;
                if (tgt64 > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt64), 16u)) {
                    const uint32_t c = static_cast<uint32_t>(tgt64);
                    uint32_t cb = 0, ce = 0;
                    if (pe.LookupFunction(c, cb, ce) && cb == c && (ce - cb) >= 0xD0u) {
                        submit_rva = c;
                        break;
                    }
                }
            }
            k += ins.len;
        }
        uint32_t sb = 0, se = 0;
        if (!submit_rva || !pe.LookupFunction(submit_rva, sb, se) || sb != submit_rva || (se - sb) < 0xD0u) {
            return 0u;
        }
        const uint32_t ssz = se - sb;
        const uint8_t* sp = pe.RvaToPtr(sb, ssz);
        if (!sp) return 0u;
        uint32_t spawn_rva = 0u;
        for (uint32_t k = 0; k < ssz; ) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(sp + k, ssz - k);
            if (ins.len == 0u) { ++k; continue; }
            if (k >= 0xC0u && ins.is_direct_call_rel32) {
                const int64_t tgt64 = static_cast<int64_t>(sb + k + ins.len) + ins.rel32;
                if (tgt64 > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt64), 16u)) {
                    spawn_rva = static_cast<uint32_t>(tgt64);
                    break;
                }
            }
            k += ins.len;
        }
        uint32_t wb = 0, we = 0;
        if (!spawn_rva || !pe.LookupFunction(spawn_rva, wb, we) || wb != spawn_rva || (we - wb) < 0x20u) {
            return 0u;
        }
        const uint32_t wsz = we - wb;
        const uint8_t* wp = pe.RvaToPtr(wb, wsz);
        if (!wp) return 0u;
        for (uint32_t k = 0; k + 7u <= wsz; ) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(wp + k, wsz - k);
            if (ins.len == 0u) { ++k; continue; }
            if (ins.len == 7u && (wp[k] == 0x48u || wp[k] == 0x4Cu) && wp[k + 1u] == 0x8Du && (wp[k + 2u] & 0xC7u) == 0x05u) {
                int32_t disp = 0;
                std::memcpy(&disp, wp + k + 3u, 4u);
                const int64_t vt_rva = static_cast<int64_t>(wb + k + 7u) + disp;
                if (vt_rva >= static_cast<int64_t>(pe.rdata.va) &&
                    vt_rva + 0x18 <= static_cast<int64_t>(pe.rdata.va + pe.rdata.vsize)) {
                    const uint8_t* vtp = pe.RvaToPtr(static_cast<uint32_t>(vt_rva), 0x18u);
                    if (vtp) {
                        uint64_t slot2 = 0ULL;
                        std::memcpy(&slot2, vtp + 0x10u, 8u);
                        if (slot2 > pe.image_base && (slot2 - pe.image_base) < pe.size_of_image) {
                            const uint32_t lam = static_cast<uint32_t>(slot2 - pe.image_base);
                            // Handle 9-byte tail-call thunk: `48 8B 49 08 E9 <rel32>` (`mov rcx, [rcx+8]; jmp tgt`)
                            const uint8_t* tp = pe.IsTextRva(lam, 9u) ? pe.RvaToPtr(lam, 9u) : nullptr;
                            if (tp && tp[0] == 0x48u && tp[1] == 0x8Bu && tp[2] == 0x49u && tp[3] == 0x08u && tp[4] == 0xE9u) {
                                int32_t jrel = 0;
                                std::memcpy(&jrel, tp + 5u, 4u);
                                const int64_t tgt64 = static_cast<int64_t>(lam + 9u) + jrel;
                                if (tgt64 > 0 && tgt64 < static_cast<int64_t>(pe.size_of_image)) {
                                    const uint32_t tgt = static_cast<uint32_t>(tgt64);
                                    uint32_t tb = 0, te = 0;
                                    if (pe.IsTextRva(tgt, 0x40u) && pe.LookupFunction(tgt, tb, te) && tb == tgt && (te - tb) >= 0x20u) {
                                        const uint32_t max_scan2 = std::min<uint32_t>(te - tb, 0x60u);
                                        const uint32_t scan2 = pe.IsTextRva(tb, max_scan2)
                                            ? max_scan2
                                            : std::min<uint32_t>(te - tb, 0x40u);
                                        const uint8_t* lp2 = pe.RvaToPtr(tb, scan2);
                                        bool has_lxadd = false;
                                        if (lp2) {
                                            for (uint32_t m = 0; m + 3u <= scan2; ++m) {
                                                if (lp2[m] == 0xF0u &&
                                                    ((lp2[m + 1u] == 0x0Fu && lp2[m + 2u] == 0xC1u) ||
                                                     (m + 4u <= scan2 && (lp2[m + 1u] & 0xF0u) == 0x40u &&
                                                      lp2[m + 2u] == 0x0Fu && lp2[m + 3u] == 0xC1u))) {
                                                    has_lxadd = true;
                                                    break;
                                                }
                                            }
                                        }
                                        if (has_lxadd) return tgt;
                                    }
                                }
                            }
                            uint32_t lb = 0, le = 0;
                            if (pe.IsTextRva(lam, 0x40u) && pe.LookupFunction(lam, lb, le) && lb == lam && (le - lb) >= 0x20u) {
                                const uint32_t max_scan = std::min<uint32_t>(le - lb, 0x60u);
                                const uint32_t scan_len = pe.IsTextRva(lb, max_scan)
                                    ? max_scan
                                    : std::min<uint32_t>(le - lb, 0x40u);
                                const uint8_t* lp = pe.RvaToPtr(lb, scan_len);
                                // Verify worker lambda loads ctx from [rcx+8] and contains lock xadd [reg], reg.
                                bool has_ctx8 = false, has_lxadd = false;
                                if (lp) {
                                    for (uint32_t m = 0; m + 3u <= scan_len; ++m) {
                                        if (m + 4u <= scan_len &&
                                            (lp[m] == 0x48u || lp[m] == 0x4Cu) && lp[m + 1u] == 0x8Bu &&
                                            (lp[m + 2u] & 0xC7u) == 0x41u && lp[m + 3u] == 0x08u) {
                                            has_ctx8 = true;
                                        }
                                        if (lp[m] == 0xF0u &&
                                            ((lp[m + 1u] == 0x0Fu && lp[m + 2u] == 0xC1u) ||
                                             (m + 4u <= scan_len && (lp[m + 1u] & 0xF0u) == 0x40u &&
                                              lp[m + 2u] == 0x0Fu && lp[m + 3u] == 0xC1u))) {
                                            has_lxadd = true;
                                        }
                                    }
                                }
                                if (has_ctx8 && has_lxadd) return lam;
                            }
                        }
                    }
                }
            }
            k += ins.len;
        }
        return 0u;
    };

    auto find_unique_call_caller = [&](uint32_t callee_rva) -> uint32_t {
        if (!callee_rva) return 0u;
        uint32_t match = 0u, hits = 0u;
        for (uint32_t i = 0; i + 5u <= tsz; ++i) {
            if (t[i] != 0xE8u) continue;
            int32_t rel = 0;
            std::memcpy(&rel, t + i + 1u, 4u);
            const int64_t tgt = static_cast<int64_t>(tva + i + 5u) + rel;
            if (tgt == static_cast<int64_t>(callee_rva)) {
                const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                if (fn && fn != match) {
                    match = fn;
                    ++hits;
                }
            }
        }
        return (hits == 1u) ? match : 0u;
    };

    // 14a. AIUpdate ParallelFor (0x001CDBA0 -> lambda 0x0020CDB0)
    {
        static constexpr uint8_t kPatAiLoop[] = {
            0x48, 0x63, 0xD3, 0x48, 0x8B, 0x06, 0x48, 0x8B, 0x08, 0x48, 0x8B, 0x0C, 0xD1,
            0x48, 0x8B, 0x01, 0xFF, 0x50, 0x10, 0xFF, 0xC3, 0x3B, 0xDF, 0x75, 0xE7
        };
        if (const uint32_t hit = find_unique_seq(kPatAiLoop, sizeof(kPatAiLoop))) {
            const uint32_t pf = ResolveRootFunctionRva(pe, hit);
            const uint32_t lam = extract_lambda_from_parfor(pf);
            if (pf && lam) {
                out.rva_parfor_ai_update = pf;
                out.rva_lambda_ai_update = lam;
            }
        }
    }

    // 14b. CountryHourly ParallelFor (0x001CEC70 -> lambda 0x0020D290, callee 0x00746B80)
    if (const uint32_t hourly_fn = ResolveUniqueStringFn(pe, "countryHourlyUpdateOnlyChangeSafePrivateAndCache", 49u, false)) {
        uint32_t hb = 0, he = 0;
        if (pe.LookupFunction(hourly_fn, hb, he) && he > hb) {
            const uint32_t hsz = he - hb;
            const uint8_t* hp = pe.RvaToPtr(hb, hsz);
            const uint32_t str_rva = pe.FindUniqueStringRdata("countryHourlyUpdateOnlyChangeSafePrivateAndCache", 49u);
            uint32_t start_off = 0u;
            if (hp && str_rva) {
                for (uint32_t k = 0; k + 7u <= hsz; ++k) {
                    if ((hp[k] == 0x48u || hp[k] == 0x4Cu) && hp[k + 1u] == 0x8Du && (hp[k + 2u] & 0xC7u) == 0x05u) {
                        int32_t d = 0;
                        std::memcpy(&d, hp + k + 3u, 4u);
                        if (static_cast<int64_t>(hb + k + 7u) + d == static_cast<int64_t>(str_rva)) {
                            start_off = k;
                            break;
                        }
                    }
                }
            }
            static constexpr uint8_t kPatCHBody[] = {
                0x4C, 0x63, 0xC3, 0x48, 0x8B, 0x06, 0x48, 0x8B, 0x08, 0x8B, 0x56, 0x08,
                0x4A, 0x8B, 0x0C, 0xC1, 0xE8
            };
            if (start_off) {
                for (uint32_t k = start_off; k + 5u <= hsz; ++k) {
                    if (hp[k] != 0xE8u) continue;
                    const uint32_t pf = decode_call_at(hb, hp, hsz, static_cast<int32_t>(k), 1u);
                    if (!pf) continue;
                    const uint8_t* pfp = pe.RvaToPtr(pf, 0x90u);
                    if (pfp && find_seq_in(pfp, 0x90u, kPatCHBody, sizeof(kPatCHBody)) >= 0) {
                        const int32_t bo = find_seq_in(pfp, 0x90u, kPatCHBody, sizeof(kPatCHBody));
                        const uint32_t body_fn = decode_call_at(pf, pfp, 0x90u, bo, sizeof(kPatCHBody));
                        const uint32_t lam = extract_lambda_from_parfor(pf);
                        if (body_fn && lam) {
                            out.rva_parfor_ctry_hourly  = pf;
                            out.rva_lambda_ctry_hourly  = lam;
                            out.rva_fn_ctry_hourly_body = body_fn;
                        }
                        break;
                    }
                }
            }
        }
    }

    // 14c. CountryDaily ParallelFor (0x001D0B70 -> lambda 0x0020DA00, callee 0x0074E8F0)
    {
        static constexpr uint8_t kPatCDHead[] = {
            0x4C, 0x8B, 0x16, 0x4C, 0x63, 0xC3, 0x49, 0x8B, 0x02, 0x48, 0x8B, 0x10,
            0x49, 0x8B, 0x42, 0x08, 0x4E, 0x63, 0x0C, 0x82, 0x48, 0x8B, 0x88
        };
        static constexpr uint8_t kPatCDTail[] = {
            0x4A, 0x8B, 0x0C, 0xC9, 0xE8
        };
        uint32_t cd_st_fn = 0u, cd_body = 0u, cd_hits = 0u;
        for (uint32_t i = 0; i + 42u <= tsz; ++i) {
            if (t[i] == 0x4Cu && std::memcmp(t + i, kPatCDHead, sizeof(kPatCDHead)) == 0 &&
                std::memcmp(t + i + 27u, kPatCDTail, sizeof(kPatCDTail)) == 0 &&
                t[i + 36u] == 0xFFu && t[i + 37u] == 0xC3u && t[i + 38u] == 0x3Bu && t[i + 39u] == 0xDFu) {
                uint32_t ctry_off = 0u;
                std::memcpy(&ctry_off, t + i + 23u, 4u);
                if (!out.off_gs_countries || ctry_off == out.off_gs_countries) {
                    const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                    const uint32_t bfn = decode_call_at(tva + i, t + i, 42u, 27, sizeof(kPatCDTail));
                    if (fn && bfn) {
                        cd_st_fn = fn;
                        cd_body  = bfn;
                        ++cd_hits;
                    }
                }
            }
        }
        if (cd_hits == 1u && cd_st_fn && cd_body) {
            const uint32_t pf = find_unique_call_caller(cd_st_fn);
            const uint32_t lam = extract_lambda_from_parfor(pf);
            if (pf && lam) {
                out.rva_parfor_ctry_daily  = pf;
                out.rva_lambda_ctry_daily  = lam;
                out.rva_fn_ctry_daily_body = cd_body;
            }
        }
    }

    // 14d. SupplyPerCountry ParallelFor (0x00F39FB0 -> lambda 0x00F50A10, callee 0x012C1F30)
    {
        static constexpr uint8_t kPatSupHead[] = {
            0x48, 0x8B, 0x06, 0x4C, 0x63, 0xC3, 0x48, 0x8B, 0x10, 0x48, 0x8B, 0x46, 0x08,
            0x4E, 0x63, 0x0C, 0x82, 0x48, 0x8B, 0x88, 0x08, 0x01, 0x00, 0x00, 0x4A, 0x8D, 0x0C, 0xC9, 0xE8
        };
        static constexpr uint8_t kPatSupDisambig[] = { 0x48, 0x8D, 0xA9, 0xA8, 0x00, 0x00, 0x00 }; // lea rbp, [rcx+0xA8]
        uint32_t sup_st_fn = 0u, sup_body = 0u, sup_hits = 0u;
        for (uint32_t i = 0; i + 48u <= tsz; ++i) {
            if (t[i] == 0x48u && std::memcmp(t + i, kPatSupHead, sizeof(kPatSupHead)) == 0 &&
                t[i + 33u] == 0x48u && t[i + 34u] == 0x8Bu && t[i + 35u] == 0xC8u && t[i + 36u] == 0xE8u &&
                t[i + 41u] == 0xFFu && t[i + 42u] == 0xC3u && t[i + 43u] == 0x3Bu && t[i + 44u] == 0xDFu) {
                const uint32_t c1  = decode_call_at(tva + i, t + i, 48u, 28, 1u);
                const uint32_t c2  = decode_call_at(tva + i, t + i, 48u, 36, 1u);
                const uint8_t* c1p = c1 ? pe.RvaToPtr(c1, 0x70u) : nullptr;
                const uint8_t* c2p = c2 ? pe.RvaToPtr(c2, 0xE0u) : nullptr;
                static constexpr uint8_t kPatScopedPtrDeref[] = { 0x48, 0x83, 0x39, 0x00 }; // cmp qword ptr [rcx], 0
                static constexpr uint8_t kPatScopedPtrLoad[]  = { 0x48, 0x8B, 0x03 };       // mov rax, [rbx]
                const bool helper1_ok = c1p &&
                    find_seq_in(c1p, 0x30u, kPatScopedPtrDeref, sizeof(kPatScopedPtrDeref)) >= 0 &&
                    find_seq_in(c1p, 0x70u, kPatScopedPtrLoad, sizeof(kPatScopedPtrLoad)) >= 0;
                if (helper1_ok && c2p && find_seq_in(c2p, 0xE0u, kPatSupDisambig, sizeof(kPatSupDisambig)) >= 0) {
                    const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                    if (fn) {
                        sup_st_fn = fn;
                        sup_body  = c2;
                        ++sup_hits;
                    }
                }
            }
        }
        if (sup_hits == 1u && sup_st_fn && sup_body) {
            const uint32_t pf = find_unique_call_caller(sup_st_fn);
            const uint32_t lam = extract_lambda_from_parfor(pf);
            if (pf && lam) {
                out.rva_parfor_sup_ctry  = pf;
                out.rva_lambda_sup_ctry  = lam;
                out.rva_fn_sup_ctry_body = sup_body;
            }
        }
    }

    // 15. Scripted collapse theatre bundle, CArea rebuild & diplomacy target collection
    auto resolve_rip = [&](uint32_t next_rva, int32_t disp) -> uint32_t {
        const int64_t tgt = static_cast<int64_t>(next_rva) + disp;
        if (tgt <= 0 || tgt >= static_cast<int64_t>(pe.size_of_image)) return 0u;
        return static_cast<uint32_t>(tgt);
    };
    auto fn_size_of = [&](uint32_t fn_rva, uint32_t fallback) -> uint32_t {
        uint32_t fb = 0u, fe = 0u;
        if (fn_rva && pe.LookupFunction(fn_rva, fb, fe) && fe > fn_rva) {
            return fe - fn_rva;
        }
        return fallback;
    };
    auto find_unique_pat_fn = [&](const uint8_t* pat, size_t plen) -> uint32_t {
        if (!pat || plen == 0 || plen > tsz) return 0u;
        uint32_t hit_fn = 0u;
        for (uint32_t i = 0; i + plen <= tsz; ++i) {
            if (t[i] != pat[0] || std::memcmp(t + i, pat, plen) != 0) continue;
            const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
            if (!fn) continue;
            if (!hit_fn) hit_fn = fn;
            else if (hit_fn != fn) return 0u;
        }
        return hit_fn;
    };

    // 15a. CTheatreManager::EndBundle / BeginBundle & both refcount globals (Conquer + Relation)
    {
        const uint32_t end_fn = ResolveUniqueStringFn(pe, "theatremanager.endbundle", 24, false);
        uint32_t ref_rva = 0u, ref2_rva = 0u;
        if (end_fn) {
            const uint8_t* ep = pe.RvaToPtr(end_fn, 0x30u);
            if (ep) {
                // Match `mov ecx, [rip+disp32]; dec ecx` (8B 0D disp32 FF C9)
                //   and `mov eax, [rip+disp32]; dec eax` (8B 05 disp32 FF C8)
                for (uint32_t i = 0; i + 8u <= 0x28u; ++i) {
                    if (!ref_rva && ep[i] == 0x8Bu && ep[i + 1] == 0x0Du && ep[i + 6] == 0xFFu && ep[i + 7] == 0xC9u) {
                        int32_t rel = 0;
                        std::memcpy(&rel, ep + i + 2, 4);
                        const int64_t tgt = static_cast<int64_t>(end_fn + i + 6u) + rel;
                        if (IsDataVirtualRva(pe, tgt, 8)) {
                            ref_rva = static_cast<uint32_t>(tgt);
                        }
                    } else if (!ref2_rva && ep[i] == 0x8Bu && ep[i + 1] == 0x05u && ep[i + 6] == 0xFFu && ep[i + 7] == 0xC8u) {
                        int32_t rel = 0;
                        std::memcpy(&rel, ep + i + 2, 4);
                        const int64_t tgt = static_cast<int64_t>(end_fn + i + 6u) + rel;
                        if (IsDataVirtualRva(pe, tgt, 8)) {
                            ref2_rva = static_cast<uint32_t>(tgt);
                        }
                    }
                }
            }
        }
        const uint32_t prov_ctrl_fn = ResolveUniqueStringFn(
            pe, "Call NotifyControllerChanged with %s, %s", 40, false);
        uint32_t begin_fn = 0u;
        if (end_fn && ref_rva && ref2_rva && ref_rva != ref2_rva && prov_ctrl_fn) {
            const uint32_t fsz = fn_size_of(prov_ctrl_fn, 0x1000u);
            const uint8_t* pp = pe.RvaToPtr(prov_ctrl_fn, fsz);
            if (pp && fsz >= 0x40u) {
                for (uint32_t i = 0x20u; i + 5u <= fsz; ++i) {
                    if (pp[i] != 0xE8u) continue;
                    int32_t rel_e = 0;
                    std::memcpy(&rel_e, pp + i + 1, 4);
                    const uint32_t dst_e = resolve_rip(prov_ctrl_fn + i + 5u, rel_e);
                    if (dst_e != end_fn) continue;
                    const uint32_t back = (i > 28u) ? (i - 28u) : 0u;
                    for (uint32_t j = back; j + 5u <= i; ++j) {
                        if (pp[j] != 0xE8u) continue;
                        int32_t rel_b = 0;
                        std::memcpy(&rel_b, pp + j + 1, 4);
                        const uint32_t dst_b = resolve_rip(prov_ctrl_fn + j + 5u, rel_b);
                        if (!dst_b || !pe.IsTextRva(dst_b, 16u)) continue;
                        const uint32_t bsz = fn_size_of(dst_b, 0u);
                        if (bsz == 0u || bsz > 256u) continue;
                        const uint8_t* bp = pe.RvaToPtr(dst_b, bsz);
                        if (!bp) continue;
                        bool saw_ref1 = false, saw_ref2 = false;
                        for (uint32_t k = 0; k + 6u <= bsz; ++k) {
                            if (bp[k] == 0xFFu && bp[k + 1] == 0x05u) {
                                int32_t rel_r = 0;
                                std::memcpy(&rel_r, bp + k + 2, 4);
                                const uint32_t inc_tgt = resolve_rip(dst_b + k + 6u, rel_r);
                                if (inc_tgt == ref_rva)  saw_ref1 = true;
                                if (inc_tgt == ref2_rva) saw_ref2 = true;
                            }
                        }
                        if (saw_ref1 && saw_ref2) {
                            begin_fn = dst_b;
                            break;
                        }
                    }
                    if (begin_fn) break;
                }
            }
        }
        if (begin_fn && end_fn && ref_rva && ref2_rva) {
            out.rva_theatre_begin_bundle    = begin_fn;
            out.rva_theatre_end_bundle      = end_fn;
            out.rva_theatre_batch_refcount  = ref_rva;
            out.rva_theatre_batch_refcount2 = ref2_rva;
        }
    }

    // 15b. CEvent::ExecuteImmediate & CSelectEventOptionCommand::Execute
    {
        static constexpr char kImmStr[] = "immediate";
        uint32_t imm_rva = 0u, imm_hits = 0u;
        const uint32_t rdsz = pe.rdata.SpanSize();
        if (pe.rdata.ptr && rdsz >= sizeof(kImmStr)) {
            for (uint32_t i = 0u; i + sizeof(kImmStr) <= rdsz; ++i) {
                if ((i == 0u || pe.rdata.ptr[i - 1u] == 0u) &&
                    std::memcmp(pe.rdata.ptr + i, kImmStr, sizeof(kImmStr)) == 0) {
                    imm_rva = pe.rdata.va + i;
                    ++imm_hits;
                }
            }
        }
        if (imm_hits == 1u && imm_rva) {
            uint32_t hit_fn = 0u, hits = 0u;
            for (uint32_t i = 0; i + 7u <= tsz; ++i) {
                if (t[i] == 0x4Cu && t[i + 1] == 0x8Du && t[i + 2] == 0x05u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, t + i + 3, 4);
                    if (resolve_rip(tva + i + 7u, rel) == imm_rva) {
                        const uint32_t fn  = ResolveRootFunctionRva(pe, tva + i);
                        const uint32_t fsz = fn_size_of(fn, 0u);
                        if (fsz >= 60u && fsz <= 160u) {
                            hit_fn = fn;
                            ++hits;
                        }
                    }
                }
            }
            if (hits == 1u && hit_fn) {
                out.rva_event_exec_immediate = hit_fn;
            }
        }
        static constexpr char kOptStr[] = "MAJOREVENTHAPPENOTHEROPTION";
        const uint32_t opt_rva = pe.FindUniqueStringRdata(kOptStr, sizeof(kOptStr));
        if (opt_rva) {
            uint32_t hit_fn = 0u, hits = 0u;
            for (uint32_t i = 0; i + 7u <= tsz; ++i) {
                // `movups xmm0, [rip+disp32]` (0F 10 05) or `lea reg, [rip+disp32]` (48/4C 8D modrm)
                const bool is_movups = (t[i] == 0x0Fu && t[i + 1] == 0x10u && t[i + 2] == 0x05u);
                const bool is_lea    = ((t[i] == 0x48u || t[i] == 0x4Cu) && t[i + 1] == 0x8Du && ((t[i + 2] & 0xC7u) == 0x05u));
                if (!is_movups && !is_lea) continue;
                int32_t rel = 0;
                std::memcpy(&rel, t + i + 3, 4);
                if (resolve_rip(tva + i + 7u, rel) == opt_rva) {
                    const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                    if (fn) {
                        if (!hit_fn) { hit_fn = fn; ++hits; }
                        else if (hit_fn != fn) { ++hits; }
                    }
                }
            }
            if (hits == 1u && hit_fn) {
                out.rva_select_event_option = hit_fn;
            }
        }
    }

    // 15c. CArea::AddProvince (called from CArea init), CAreaMatchEntries (192B stride), HasCommonPair16
    {
        const uint32_t carea_init = ResolveUniqueStringFn(
            pe, "CArea has been initialized with null", 36, false);
        if (carea_init) {
            const uint32_t fsz = fn_size_of(carea_init, 0x400u);
            const uint8_t* fp = pe.RvaToPtr(carea_init, fsz);
            if (fp) {
                for (uint32_t i = 0; i + 5u <= fsz; ++i) {
                    if (fp[i] != 0xE8u) continue;
                    int32_t rel = 0;
                    std::memcpy(&rel, fp + i + 1, 4);
                    const uint32_t dst = resolve_rip(carea_init + i + 5u, rel);
                    if (!dst || !pe.IsTextRva(dst, 100u)) continue;
                    const uint32_t csz = fn_size_of(dst, 0u);
                    if (csz < 100u || csz > 200u) continue;
                    const uint8_t* cp = pe.RvaToPtr(dst, csz);
                    if (!cp) continue;
                    static constexpr uint8_t kPatLoad2C[] = { 0x48, 0x63, 0x41, 0x2C };
                    static constexpr uint8_t kPatLoad20[] = { 0x48, 0x8B, 0x41, 0x20 };
                    static constexpr uint8_t kPatFlag7D[] = { 0xC6, 0x43, 0x7D, 0x01 };
                    const int pos7d = find_seq_in(cp, csz, kPatFlag7D, sizeof(kPatFlag7D));
                    if (find_seq_in(cp, 0x30u, kPatLoad2C, sizeof(kPatLoad2C)) >= 0 &&
                        find_seq_in(cp, 0x40u, kPatLoad20, sizeof(kPatLoad20)) >= 0 &&
                        pos7d >= 24) {
                        uint32_t c_reg = 0u, c_push = 0u, call_cnt = 0u;
                        for (uint32_t k = 0; k + 5u <= static_cast<uint32_t>(pos7d); ++k) {
                            if (cp[k] == 0xE8u) {
                                int32_t r2 = 0;
                                std::memcpy(&r2, cp + k + 1, 4);
                                const uint32_t t2 = resolve_rip(dst + k + 5u, r2);
                                if (t2 && pe.IsTextRva(t2, 8u)) {
                                    ++call_cnt;
                                    if (call_cnt == 1u) c_reg = t2;
                                    else if (call_cnt == 2u) c_push = t2;
                                }
                            }
                        }
                        uint32_t g_guard = 0u, g_flag = 0u;
                        const uint32_t aft = static_cast<uint32_t>(pos7d) + 4u;
                        if (aft + 16u <= csz &&
                            cp[aft] == 0x80u && cp[aft + 1] == 0x3Du && cp[aft + 6] == 0x00u &&
                            cp[aft + 7] == 0x74u && cp[aft + 9] == 0xC6u && cp[aft + 10] == 0x05u &&
                            cp[aft + 15] == 0x01u) {
                            int32_t rg = 0, rf = 0;
                            std::memcpy(&rg, cp + aft + 2, 4);
                            std::memcpy(&rf, cp + aft + 11, 4);
                            const int64_t tg = static_cast<int64_t>(dst + aft + 7u) + rg;
                            const int64_t tf = static_cast<int64_t>(dst + aft + 16u) + rf;
                            if (IsDataVirtualRva(pe, tg, 1) && IsDataVirtualRva(pe, tf, 1)) {
                                g_guard = static_cast<uint32_t>(tg);
                                g_flag  = static_cast<uint32_t>(tf);
                            }
                        }
                        if (call_cnt == 2u && c_reg && c_push && g_guard && g_flag) {
                            out.rva_carea_add_province  = dst;
                            out.rva_carea_prov_register = c_reg;
                            out.rva_carea_arr_push      = c_push;
                            out.rva_carea_dirty_guard   = g_guard;
                            out.rva_carea_dirty_flag    = g_flag;
                            break;
                        }
                    }
                }
            }
        }

        // CAreaMatchEntries: unique dual 0xC0-stride linear scan with alt-key helper call
        static constexpr uint8_t kPatMatch192A[] = {
            0x4C, 0x39, 0x00, 0x75, 0x07, 0x48, 0x83, 0x78, 0x08, 0x00, 0x74, 0x12,
            0xFF, 0xC2, 0x48, 0xFF, 0xC1, 0x48, 0x05, 0xC0, 0x00, 0x00, 0x00
        };
        const uint32_t match_fn = find_unique_pat_fn(kPatMatch192A, sizeof(kPatMatch192A));
        if (match_fn) {
            const uint32_t msz = fn_size_of(match_fn, 0x260u);
            const uint8_t* mp = pe.RvaToPtr(match_fn, msz);
            if (mp) {
                const int pos = find_seq_in(mp, msz, kPatMatch192A, sizeof(kPatMatch192A));
                if (pos >= 0 && static_cast<uint32_t>(pos) + 46u <= msz &&
                    mp[pos + 41] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, mp + pos + 42, 4);
                    const uint32_t alt_fn = resolve_rip(match_fn + static_cast<uint32_t>(pos) + 46u, rel);
                    if (alt_fn && pe.IsTextRva(alt_fn, 16u)) {
                        out.rva_carea_match_entries = match_fn;
                        out.rva_carea_resolve_alt   = alt_fn;
                    }
                }
            }
        }

        // HasCommonPair16: unique 16-byte pair nested loop leaf function
        static constexpr uint8_t kPatPair16[] = {
            0x48, 0x63, 0x72, 0x0C, 0x4C, 0x8B, 0xF2, 0x85, 0xF6, 0x74, 0x59,
            0x48, 0x63, 0x41, 0x54, 0x85, 0xC0, 0x7E, 0x51, 0x48, 0x8B, 0x79, 0x48
        };
        out.rva_carea_has_common_pair16 = find_unique_pat_fn(kPatPair16, sizeof(kPatPair16));
    }

    // 15d. Diplomacy target collection callees (HasSpecialRel, HasAccessTo, HasWarGoalOrSpecialAccess)
    {
        static constexpr uint8_t kPatRel9[]  = { 0x45, 0x0F, 0xB6, 0xCC, 0x41, 0xB8, 0x09, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x57, 0x08, 0x49, 0x8B, 0xCE, 0xE8 };
        static constexpr uint8_t kPatRel10[] = { 0x45, 0x0F, 0xB6, 0xCC, 0x41, 0xB8, 0x0A, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x57, 0x08, 0x49, 0x8B, 0xCE, 0xE8 };
        static constexpr uint8_t kPatRel11[] = { 0x45, 0x33, 0xC9, 0x41, 0xB8, 0x0B, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x57, 0x08, 0x49, 0x8B, 0xCE, 0xE8 };
        const uint32_t collect_fn = find_unique_pat_fn(kPatRel9, sizeof(kPatRel9));
        if (collect_fn) {
            const uint32_t csz = fn_size_of(collect_fn, 0x900u);
            const uint8_t* cp = pe.RvaToPtr(collect_fn, csz);
            if (cp) {
                const int p9  = find_seq_in(cp, csz, kPatRel9,  sizeof(kPatRel9));
                const int p10 = find_seq_in(cp, csz, kPatRel10, sizeof(kPatRel10));
                const int p11 = find_seq_in(cp, csz, kPatRel11, sizeof(kPatRel11));
                if (p9 >= 0 && p10 > p9 && p11 > p10) {
                    const uint32_t fn9  = decode_call_at(collect_fn, cp, csz, p9,  sizeof(kPatRel9));
                    const uint32_t fn10 = decode_call_at(collect_fn, cp, csz, p10, sizeof(kPatRel10));
                    const uint32_t fn11 = decode_call_at(collect_fn, cp, csz, p11, sizeof(kPatRel11));
                    if (fn9 && fn9 == fn10 && fn9 == fn11 && pe.IsTextRva(fn9, 0x160u)) {
                        const uint32_t rsz = 0x160u;
                        const uint8_t* rp = pe.RvaToPtr(fn9, rsz);
                        static constexpr uint8_t kOff3CC[] = { 0x48, 0x63, 0x81, 0xCC, 0x03, 0x00, 0x00 };
                        static constexpr uint8_t kOff3C0[] = { 0x48, 0x8B, 0xB1, 0xC0, 0x03, 0x00, 0x00 };
                        static constexpr uint8_t kOff3D8[] = { 0x48, 0x8B, 0x9D, 0xD8, 0x03, 0x00, 0x00 };
                        static constexpr uint8_t kOff3E4[] = { 0x48, 0x63, 0x85, 0xE4, 0x03, 0x00, 0x00 };
                        static constexpr uint8_t kOffF88[] = { 0x48, 0x8B, 0x88, 0x88, 0x0F, 0x00, 0x00 };
                        if (rp &&
                            find_seq_in(rp, rsz, kOff3CC, sizeof(kOff3CC)) >= 0 &&
                            find_seq_in(rp, rsz, kOff3C0, sizeof(kOff3C0)) >= 0 &&
                            find_seq_in(rp, rsz, kOff3D8, sizeof(kOff3D8)) >= 0 &&
                            find_seq_in(rp, rsz, kOff3E4, sizeof(kOff3E4)) >= 0 &&
                            find_seq_in(rp, rsz, kOffF88, sizeof(kOffF88)) >= 0) {
                            out.rva_diplo_has_special_rel = fn9;
                        }
                    }
                    static constexpr uint8_t kPatWga[] = { 0x48, 0x8D, 0x57, 0x08, 0x49, 0x8B, 0xCD, 0xE8 };
                    const int pw = find_seq_in(cp + p10, static_cast<size_t>(p11 - p10), kPatWga, sizeof(kPatWga));
                    if (pw >= 0) {
                        const uint32_t wga_fn = decode_call_at(collect_fn, cp, csz, p10 + pw, sizeof(kPatWga));
                        if (wga_fn && pe.IsTextRva(wga_fn, 0x40u)) {
                            const uint32_t wsz = fn_size_of(wga_fn, 0x380u);
                            const uint8_t* wp = pe.RvaToPtr(wga_fn, wsz);
                            if (wp) {
                                uint32_t mgr_off = 0u;
                                uint32_t list_offs[8]{};
                                uint32_t total_lists = 0u;
                                for (uint32_t k = 0; k + 5u <= wsz; ++k) {
                                    if (wp[k] != 0xE8u) continue;
                                    int32_t r = 0;
                                    std::memcpy(&r, wp + k + 1, 4);
                                    const uint32_t g = resolve_rip(wga_fn + k + 5u, r);
                                    if (!g || !pe.IsTextRva(g, 10u)) continue;
                                    const uint8_t* gp = pe.RvaToPtr(g, 10u);
                                    if (!gp) continue;
                                    if (!mgr_off && gp[0] == 0x48u && gp[1] == 0x8Bu &&
                                        gp[2] == 0x81u && gp[7] == 0xC3u) {
                                        std::memcpy(&mgr_off, gp + 3, 4);
                                    } else if (mgr_off) {
                                        uint32_t loff = 0u;
                                        if (gp[0] == 0x48u && gp[1] == 0x8Du && gp[2] == 0x41u && gp[4] == 0xC3u) {
                                            const int8_t d8 = static_cast<int8_t>(gp[3]);
                                            if (d8 > 0) loff = static_cast<uint32_t>(d8);
                                        } else if (gp[0] == 0x48u && gp[1] == 0x8Du && gp[2] == 0x81u && gp[7] == 0xC3u) {
                                            std::memcpy(&loff, gp + 3, 4);
                                        }
                                        if (loff >= 0x10u && loff <= 0x400u) {
                                            bool dup = false;
                                            const uint32_t stored = total_lists < 8u ? total_lists : 8u;
                                            for (uint32_t d = 0; d < stored; ++d) {
                                                if (list_offs[d] == loff) dup = true;
                                            }
                                            if (!dup) {
                                                if (total_lists < 8u) list_offs[total_lists] = loff;
                                                ++total_lists;
                                            }
                                        }
                                    }
                                }
                                if (mgr_off >= 0x100u && mgr_off <= 0x2000u && total_lists == 5u) {
                                    out.rva_diplo_has_wargoal_action = wga_fn;
                                    out.off_ctry_access_mgr          = mgr_off;
                                    for (uint32_t d = 0; d < 5u; ++d) out.off_access_list[d] = list_offs[d];
                                }
                            }
                        }
                    }
                    static constexpr uint8_t kPatAcc5[] = { 0x84, 0xC0, 0x74, 0x0B, 0x41, 0xB8, 0x05, 0x00, 0x00, 0x00 };
                    const int pa = find_seq_in(cp, static_cast<size_t>(p9), kPatAcc5, sizeof(kPatAcc5));
                    if (pa >= 5 && cp[pa - 5] == 0xE8u) {
                        const uint32_t acc_fn = decode_call_at(collect_fn, cp, csz, pa - 5, 1u);
                        const uint8_t* ap = (acc_fn && pe.IsTextRva(acc_fn, 0x48u)) ? pe.RvaToPtr(acc_fn, 0x48u) : nullptr;
                        static constexpr uint8_t kPatAcc74[] = { 0x48, 0x63, 0x43, 0x74 };
                        if (ap && find_seq_in(ap, 0x48u, kPatAcc74, sizeof(kPatAcc74)) >= 0) {
                            out.rva_diplo_has_access_to = acc_fn;
                        }
                    }
                }
            }
        }
    }

    // 16. ScriptedGUI, P-WCH v2.0 threadpool/LPT, Supply Witness/S-FOLD, K-SWI/Layer-2 JIT, J-ZMC & ScriptVar
    auto rtti_vslot = [&](const char* mangled, uint32_t slot) -> uint32_t {
        const auto* vts = rtti.FindByMangledName(mangled);
        if (!vts || vts->empty()) return 0u;
        uint32_t fn = 0u;
        if (pe.ReadPtrRva((*vts)[0] + slot * 8u, fn) && pe.IsTextRva(fn, 8u)) return fn;
        return 0u;
    };
    auto extract_fallback_from_parfor = [&](uint32_t pf_rva) -> uint32_t {
        if (!pf_rva || !pe.IsTextRva(pf_rva, 0x90u)) return 0u;
        const uint8_t* pp = pe.RvaToPtr(pf_rva, 0x90u);
        if (!pp) return 0u;
        // `48 8D 95 <disp32> 48 8B CE E8 <rel32>`
        for (uint32_t k = 0x40u; k + 15u <= 0x90u; ++k) {
            if (pp[k] == 0x48u && pp[k + 1u] == 0x8Du && pp[k + 2u] == 0x95u &&
                pp[k + 7u] == 0x48u && pp[k + 8u] == 0x8Bu && pp[k + 9u] == 0xCEu &&
                pp[k + 10u] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, pp + k + 11u, 4u);
                const uint32_t fb = resolve_rip(pf_rva + k + 15u, rel);
                if (fb && pe.IsTextRva(fb, 16u)) return fb;
            }
        }
        return 0u;
    };
    auto unwrap_lambda_thunk = [&](uint32_t lam_rva) -> uint32_t {
        if (!lam_rva || !pe.IsTextRva(lam_rva, 9u)) return lam_rva;
        const uint8_t* lp = pe.RvaToPtr(lam_rva, 9u);
        if (lp && lp[0] == 0x48u && lp[1] == 0x8Bu && lp[2] == 0x49u && lp[3] == 0x08u && lp[4] == 0xE9u) {
            int32_t rel = 0;
            std::memcpy(&rel, lp + 5u, 4u);
            const uint32_t tgt = resolve_rip(lam_rva + 9u, rel);
            if (tgt && pe.IsTextRva(tgt, 16u)) return tgt;
        }
        return lam_rva;
    };

    // 16a. CScriptedWindowManager::v[7] ("scripted_gui.window")
    {
        const uint32_t fn_str = ResolveUniqueStringFn(pe, "scripted_gui.window", 19u, false);
        const uint32_t fn_vt  = rtti_vslot(".?AVCScriptedWindowManager@@", 7u);
        if (fn_str && (!fn_vt || fn_str == fn_vt)) {
            out.rva_scripted_win_mgr_upd = fn_str;
        }
    }

    // 16b. P-WCH v2.0 threadpool helpers from rva_worker_try_pop (0x0255D2A0)
    if (out.rva_worker_try_pop && pe.IsTextRva(out.rva_worker_try_pop, 0xC0u)) {
        const uint8_t* wp = pe.RvaToPtr(out.rva_worker_try_pop, 0xC0u);
        static constexpr uint8_t kLockInc80[] = { 0xF0, 0xFF, 0x86, 0x80, 0x00, 0x00, 0x00 };
        const int li = wp ? find_seq_in(wp, 0x60u, kLockInc80, sizeof(kLockInc80)) : -1;
        if (li >= 0) {
            uint32_t calls[4]{};
            uint32_t cnt = 0u;
            for (uint32_t k = static_cast<uint32_t>(li) + 7u; k + 5u <= 0xB8u && cnt < 3u; ++k) {
                if (wp[k] != 0xE8u) continue;
                int32_t rel = 0;
                std::memcpy(&rel, wp + k + 1u, 4u);
                const uint32_t dst = resolve_rip(out.rva_worker_try_pop + k + 5u, rel);
                if (dst && pe.IsTextRva(dst, 16u)) calls[cnt++] = dst;
            }
            if (cnt == 3u && calls[0] != calls[1] && calls[1] != calls[2]) {
                out.rva_localq_try_pop  = calls[0];
                out.rva_globalq_try_pop = calls[1];
                out.rva_worker_wake     = calls[2];
            }
        }
    }

    // 16c. Supply Witness + 3 Supply ParallelFor LPT sites (sup_nonlocal, sup_rail, sup_score)
    {
        auto find_parfor_via_callee = [&](uint32_t callee_rva, uint32_t& out_pf, uint32_t& out_fb, uint32_t& out_lam) {
            out_pf = 0u; out_fb = 0u; out_lam = 0u;
            if (!callee_rva) return;
            for (uint32_t i = 0u; i + 5u <= tsz; ++i) {
                if (t[i] != 0xE8u) continue;
                int32_t rel = 0; std::memcpy(&rel, t + i + 1u, 4u);
                if (resolve_rip(tva + i + 5u, rel) != callee_rva) continue;
                const uint32_t caller = ResolveRootFunctionRva(pe, tva + i);
                if (!caller) continue;
                const uint32_t pf = find_unique_call_caller(caller);
                if (!pf) continue;
                const uint32_t fb = extract_fallback_from_parfor(pf);
                if (fb != caller) continue;
                const uint32_t lam = extract_lambda_from_parfor(pf);
                if (lam) {
                    out_pf = pf; out_fb = fb; out_lam = lam;
                    return;
                }
            }
        };

        const uint32_t nl_fn = ResolveUniqueStringFn(pe, "!_NonLocalNodes.Contains( NodeProvince )", 40u, false);
        if (nl_fn) {
            out.rva_supply_nonlocal_route = nl_fn;
            uint32_t pf_nl = 0u, fb_nl = 0u, lam_nl = 0u;
            find_parfor_via_callee(nl_fn, pf_nl, fb_nl, lam_nl);
            if (pf_nl && lam_nl && fb_nl) {
                out.rva_parfor_sup_nonlocal = pf_nl;
                out.rva_lambda_sup_nonlocal = lam_nl;
                out.rva_fb_sup_nonlocal     = fb_nl;
                const uint32_t upd_fn = find_unique_call_caller(pf_nl);
                if (upd_fn) {
                    out.rva_supply_update_main = upd_fn;
                    const uint32_t usz = fn_size_of(upd_fn, 0x2A00u);
                    const uint8_t* up = pe.RvaToPtr(upd_fn, usz);
                    if (up) {
                        uint32_t nl_call_off = 0u;
                        for (uint32_t k = 0u; k + 5u <= usz; ++k) {
                            if (up[k] != 0xE8u) continue;
                            int32_t rel = 0; std::memcpy(&rel, up + k + 1u, 4u);
                            if (resolve_rip(upd_fn + k + 5u, rel) == pf_nl) {
                                nl_call_off = k;
                                break;
                            }
                        }
                        if (nl_call_off) {
                            // Immediately after pf_nl: pf_sup_score (0x00F3A210)
                            for (uint32_t k = nl_call_off + 5u; k + 5u <= usz && k < nl_call_off + 0x100u; ++k) {
                                if (up[k] != 0xE8u) continue;
                                int32_t rel = 0; std::memcpy(&rel, up + k + 1u, 4u);
                                const uint32_t cand = resolve_rip(upd_fn + k + 5u, rel);
                                const uint32_t fb = extract_fallback_from_parfor(cand);
                                const uint32_t lam = fb ? extract_lambda_from_parfor(cand) : 0u;
                                if (cand && fb && lam) {
                                    out.rva_parfor_sup_score = cand;
                                    out.rva_lambda_sup_score = lam;
                                    out.rva_fb_sup_score     = fb;
                                    break;
                                }
                            }
                            // Before pf_nl: pf_sup_rail (0x00F38CA0), the unique ParFor whose fallback calls RebuildHubRailGraph
                            if (out.rva_rail_river_dijk) {
                                const uint32_t rh_fn = find_unique_call_caller(out.rva_rail_river_dijk);
                                if (rh_fn) {
                                    out.rva_rebuild_hub_rail = rh_fn;
                                    const uint32_t start_scan = (nl_call_off > 0x200u) ? (nl_call_off - 0x200u) : 0u;
                                    for (uint32_t k = start_scan; k + 5u <= nl_call_off; ++k) {
                                        if (up[k] != 0xE8u) continue;
                                        int32_t rel = 0; std::memcpy(&rel, up + k + 1u, 4u);
                                        const uint32_t cand = resolve_rip(upd_fn + k + 5u, rel);
                                        const uint32_t fb = extract_fallback_from_parfor(cand);
                                        if (!fb) continue;
                                        const uint32_t fbsz = fn_size_of(fb, 0x200u);
                                        const uint8_t* fbp = pe.RvaToPtr(fb, fbsz);
                                        bool calls_rh = false;
                                        if (fbp) {
                                            for (uint32_t j = 0u; j + 5u <= fbsz; ++j) {
                                                if (fbp[j] != 0xE8u) continue;
                                                int32_t r2 = 0; std::memcpy(&r2, fbp + j + 1u, 4u);
                                                if (resolve_rip(fb + j + 5u, r2) == rh_fn) { calls_rh = true; break; }
                                            }
                                        }
                                        if (calls_rh) {
                                            const uint32_t lam = unwrap_lambda_thunk(extract_lambda_from_parfor(cand));
                                            if (lam) {
                                                out.rva_parfor_sup_rail = cand;
                                                out.rva_lambda_sup_rail = lam;
                                                out.rva_fb_sup_rail     = fb;
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Active countries ParallelFor -> 0x00CA0280 (string has 2 xrefs; pick the main-thread caller referencing "Should not be called in a thread")
        if (const uint32_t ac_str = pe.FindUniqueStringRdata("!ActiveCountryIndices.IsEmpty() && \"Expected some active countries.\"", 68u)) {
            const uint32_t mt_str = pe.FindUniqueStringRdata("ThreadIsMainThread() && \"Should not be called in a thread\"", 58u);
            std::vector<std::vector<sig_engine::RipXrefHit>> ahits;
            sig_engine::BatchFindRipXrefs(pe, &ac_str, 1u, ahits);
            if (!ahits.empty()) {
                for (const auto& h : ahits[0]) {
                    const uint32_t ac_fn = ResolveRootFunctionRva(pe, h.insn_rva);
                    if (!ac_fn) continue;
                    const uint32_t asz = fn_size_of(ac_fn, 0x800u);
                    const uint8_t* ap = pe.RvaToPtr(ac_fn, asz);
                    if (!ap) continue;
                    if (mt_str) {
                        bool has_mt = false;
                        for (uint32_t k = 0u; k + 7u <= asz; ++k) {
                            if ((ap[k] == 0x48u || ap[k] == 0x4Cu) && ap[k + 1u] == 0x8Du && (ap[k + 2u] & 0xC7u) == 0x05u) {
                                int32_t d = 0; std::memcpy(&d, ap + k + 3u, 4u);
                                if (resolve_rip(ac_fn + k + 7u, d) == mt_str) { has_mt = true; break; }
                            }
                        }
                        if (!has_mt) continue;
                    }
                    for (uint32_t k = 0u; k + 5u <= asz; ++k) {
                        if (ap[k] != 0xE8u) continue;
                        int32_t rel = 0; std::memcpy(&rel, ap + k + 1u, 4u);
                        const uint32_t pf = resolve_rip(ac_fn + k + 5u, rel);
                        const uint32_t fb = extract_fallback_from_parfor(pf);
                        const uint32_t lam = fb ? extract_lambda_from_parfor(pf) : 0u;
                        if (pf && fb && lam) {
                            out.rva_parfor_active_ctry = pf;
                            out.rva_lambda_active_ctry = lam;
                            out.rva_fb_active_ctry     = fb;
                            break;
                        }
                    }
                    if (out.rva_parfor_active_ctry) break;
                }
            }
        }
        // Trade Phase 2 ParallelFor -> 0x001CF3B0 (immediately following Trade Phase 1 caller of rva_trade_eligible_scan)
        if (out.rva_trade_eligible_scan) {
            uint32_t pf_t1 = 0u, tr_drv = 0u;
            for (uint32_t i = 0u; i + 5u <= tsz; ++i) {
                if (t[i] != 0xE8u) continue;
                int32_t rel = 0; std::memcpy(&rel, t + i + 1u, 4u);
                if (resolve_rip(tva + i + 5u, rel) != out.rva_trade_eligible_scan) continue;
                const uint32_t caller = ResolveRootFunctionRva(pe, tva + i);
                const uint32_t drv = caller ? find_unique_call_caller(caller) : 0u;
                if (drv) { pf_t1 = caller; tr_drv = drv; break; }
            }
            if (tr_drv && pf_t1) {
                const uint32_t tsz2 = fn_size_of(tr_drv, 0x1000u);
                const uint8_t* tp = pe.RvaToPtr(tr_drv, tsz2);
                if (tp) {
                    uint32_t t1_off = 0u;
                    for (uint32_t k = 0u; k + 5u <= tsz2; ++k) {
                        if (tp[k] != 0xE8u) continue;
                        int32_t rel = 0; std::memcpy(&rel, tp + k + 1u, 4u);
                        if (resolve_rip(tr_drv + k + 5u, rel) == pf_t1) { t1_off = k; break; }
                    }
                    if (t1_off) {
                        for (uint32_t k = t1_off + 5u; k + 5u <= tsz2; ++k) {
                            if (tp[k] != 0xE8u) continue;
                            int32_t rel = 0; std::memcpy(&rel, tp + k + 1u, 4u);
                            const uint32_t pf = resolve_rip(tr_drv + k + 5u, rel);
                            const uint32_t fb = extract_fallback_from_parfor(pf);
                            const uint32_t lam = fb ? extract_lambda_from_parfor(pf) : 0u;
                            if (pf && fb && lam) {
                                out.rva_parfor_trade_p2 = pf;
                                out.rva_lambda_trade_p2 = lam;
                                out.rva_fb_trade_p2     = fb;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    // 16d. Remaining LPT ParallelFor site (ctry_daily2)
    {
        // country.daily_parallel -> 0x001CFD30
        if (const uint32_t d_fn = ResolveUniqueStringFn(pe, "country.daily_parallel", 22u, false)) {
            const uint32_t str_rva = pe.FindUniqueStringRdata("country.daily_parallel", 23u);
            const uint32_t dsz = fn_size_of(d_fn, 0x2000u);
            const uint8_t* dp = pe.RvaToPtr(d_fn, dsz);
            if (dp && str_rva) {
                uint32_t soff = 0u;
                for (uint32_t k = 0u; k + 7u <= dsz; ++k) {
                    if ((dp[k] == 0x48u || dp[k] == 0x4Cu) && dp[k + 1u] == 0x8Du && (dp[k + 2u] & 0xC7u) == 0x05u) {
                        int32_t d = 0; std::memcpy(&d, dp + k + 3u, 4u);
                        if (resolve_rip(d_fn + k + 7u, d) == str_rva) { soff = k; break; }
                    }
                }
                if (soff) {
                    for (uint32_t k = soff; k + 5u <= dsz && k < soff + 0x180u; ++k) {
                        if (dp[k] != 0xE8u) continue;
                        int32_t rel = 0; std::memcpy(&rel, dp + k + 1u, 4u);
                        const uint32_t pf = resolve_rip(d_fn + k + 5u, rel);
                        const uint32_t fb = extract_fallback_from_parfor(pf);
                        const uint32_t lam = fb ? extract_lambda_from_parfor(pf) : 0u;
                        if (pf && fb && lam) {
                            out.rva_parfor_ctry_daily2 = pf;
                            out.rva_lambda_ctry_daily2 = lam;
                            out.rva_fb_ctry_daily2     = fb;
                            break;
                        }
                    }
                }
            }
        }
    }

    // 16e. Supply S-FOLD targets: SupplyHubProvDist (0x0129FB60) & SupplyHubAllyMotor (0x012BB9D0)
    {
        if (out.rva_gauss_mul_leaf && out.rva_sparse_lookup && out.rva_sup_score_emplace16) {
            uint32_t hit_fn = 0u, hits = 0u;
            for (uint32_t i = 0u; i + 5u <= tsz; ++i) {
                if (t[i] != 0xE8u) continue;
                int32_t rel = 0; std::memcpy(&rel, t + i + 1u, 4u);
                if (resolve_rip(tva + i + 5u, rel) != out.rva_gauss_mul_leaf) continue;
                const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                if (!fn || fn == hit_fn) continue;
                const uint32_t fsz = fn_size_of(fn, 0x350u);
                const uint8_t* fp = pe.RvaToPtr(fn, fsz);
                if (!fp) continue;
                bool has_sp = false, has_em = false;
                for (uint32_t k = 0u; k + 5u <= fsz; ++k) {
                    if (fp[k] != 0xE8u) continue;
                    int32_t r2 = 0; std::memcpy(&r2, fp + k + 1u, 4u);
                    const uint32_t dst = resolve_rip(fn + k + 5u, r2);
                    if (dst == out.rva_sparse_lookup)       has_sp = true;
                    if (dst == out.rva_sup_score_emplace16) has_em = true;
                }
                if (has_sp && has_em) { hit_fn = fn; ++hits; }
            }
            if (hits == 1u && hit_fn) out.rva_supply_hub_prov_dist = hit_fn;
        }
        if (out.rva_tag_get_index) {
            // SupplyHubAllyMotor (0x012BB9D0): unique function with `imul rax, rax, 0xE8` (stride 232B) calling rva_tag_get_index >= 4x
            static constexpr uint8_t kImulE8[] = { 0x48, 0x69, 0xC0, 0xE8, 0x00, 0x00, 0x00 };
            uint32_t hit_fn = 0u, hits = 0u;
            for (uint32_t i = 0u; i + sizeof(kImulE8) <= tsz; ++i) {
                if (std::memcmp(t + i, kImulE8, sizeof(kImulE8)) != 0) continue;
                const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                if (!fn || fn == hit_fn) continue;
                // Note: function is shrink-wrapped across chained .pdata entries, so scan a fixed 0x300B window.
                const uint32_t fsz = 0x300u;
                const uint8_t* fp = pe.IsTextRva(fn, fsz) ? pe.RvaToPtr(fn, fsz) : nullptr;
                if (!fp) continue;
                uint32_t tag_calls = 0u;
                for (uint32_t k = 0u; k + 5u <= fsz; ++k) {
                    if (fp[k] != 0xE8u) continue;
                    int32_t r2 = 0; std::memcpy(&r2, fp + k + 1u, 4u);
                    if (resolve_rip(fn + k + 5u, r2) == out.rva_tag_get_index) ++tag_calls;
                }
                if (tag_calls >= 4u) { hit_fn = fn; ++hits; }
            }
            if (hits == 1u && hit_fn) out.rva_supply_hub_ally_motor = hit_fn;
        }
    }

    // 16f. K-SWI + Layer-2 W^X Bool-Trigger JIT RTTI triggers, FlagContainer & S-FOLD Offsite Trade
    {
        out.rva_trig_ret_false         = rtti_vslot(".?AVCAndTrigger@@", 2u);
        out.rva_trig_req_zero          = rtti_vslot(".?AVCAndTrigger@@", 14u);
        out.rva_scripted_trig_eval     = rtti_vslot(".?AVCScriptedTrigger@@", 22u);
        out.rva_has_idea_trig_eval     = rtti_vslot(".?AVCHasIdeaTrigger@@", 22u);
        out.rva_ctry_flag_trig_eval    = rtti_vslot(".?AVCCountryFlagTrigger@@", 22u);
        out.rva_glob_flag_trig_eval    = rtti_vslot(".?AVCGlobalFlagTrigger@@", 22u);
        out.rva_has_tech_trig_eval     = rtti_vslot(".?AVCHasTechTrigger@@", 22u);
        out.rva_is_neighbor_trig_eval  = rtti_vslot(".?AVCIsNeighborOfTrigger@@", 22u);
        out.rva_has_war_with_trig_eval = rtti_vslot(".?AVCHasWarWithTrigger@@", 22u);
        out.rva_is_major_trig_eval     = rtti_vslot(".?AVCIsMajorTrigger@@", 22u);
        out.rva_has_gov_trig_eval      = rtti_vslot(".?AVCHasGovernmentTrigger@@", 22u);
        out.rva_orig_tag_trig_eval     = rtti_vslot(".?AVCOriginalTagTrigger@@", 22u);
        out.rva_tag_trig_eval          = rtti_vslot(".?AVCTagTrigger@@", 22u);
        out.rva_foreach_scope_eff_exec = rtti_vslot(".?AVCForEachScopeEffect@@", 13u);
        out.rva_meta_trig_eval         = rtti_vslot(".?AVCMetaTrigger@@", 22u);
        out.rva_meta_trig_tt1          = rtti_vslot(".?AVCMetaTrigger@@", 11u);
        out.rva_meta_trig_tt2          = rtti_vslot(".?AVCMetaTrigger@@", 12u);
        out.rva_meta_eff_exec          = rtti_vslot(".?AVCMetaEffect@@", 13u);
        out.rva_meta_eff_tt            = rtti_vslot(".?AVCMetaEffect@@", 8u);
        out.rva_on_actions_fire        = ResolveUniqueStringFn(pe, "an on action is called during deletion", 38u, false);

        // Extract IdeaDB IsCharacterAdvisorToken (0x00702200) from CHasIdeaTrigger::v[22] right before rva_tag_get_country
        if (out.rva_has_idea_trig_eval && out.rva_tag_get_country) {
            const uint32_t isz = fn_size_of(out.rva_has_idea_trig_eval, 0x300u);
            const uint8_t* ip = pe.RvaToPtr(out.rva_has_idea_trig_eval, isz);
            if (ip) {
                uint32_t prev_call = 0u;
                for (uint32_t k = 0u; k + 5u <= isz; ++k) {
                    if (ip[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, ip + k + 1u, 4u);
                    const uint32_t dst = resolve_rip(out.rva_has_idea_trig_eval + k + 5u, rel);
                    if (dst == out.rva_tag_get_country && prev_call) {
                        out.rva_idea_is_char_token = prev_call;
                        break;
                    }
                    if (dst && pe.IsTextRva(dst, 16u)) prev_call = dst;
                }
            }
        }
        // Extract CFlagContainer::Find (0x00D21700) from CCountryFlagTrigger::v[22] right after rva_tag_get_country
        if (out.rva_ctry_flag_trig_eval && out.rva_tag_get_country) {
            const uint32_t fsz = fn_size_of(out.rva_ctry_flag_trig_eval, 0x80u);
            const uint8_t* fp = pe.RvaToPtr(out.rva_ctry_flag_trig_eval, fsz);
            if (fp) {
                bool saw_get_ctry = false;
                for (uint32_t k = 0u; k + 5u <= fsz; ++k) {
                    if (fp[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, fp + k + 1u, 4u);
                    const uint32_t dst = resolve_rip(out.rva_ctry_flag_trig_eval + k + 5u, rel);
                    if (dst == out.rva_tag_get_country) { saw_get_ctry = true; continue; }
                    if (saw_get_ctry && dst && pe.IsTextRva(dst, 0x40u)) {
                        // Verify 0x30-stride scan (`48 83 C0 30`) inside CFlagContainer::Find
                        const uint8_t* dp = pe.RvaToPtr(dst, 0x45u);
                        static constexpr uint8_t kStride30[] = { 0x48, 0x83, 0xC0, 0x30 };
                        if (dp && find_seq_in(dp, 0x45u, kStride30, sizeof(kStride30)) >= 0) {
                            out.rva_flag_container_find = dst;
                        }
                        break;
                    }
                }
            }
        }
        // Extract CFlagContainer::GetOrAdd (0x00D212A0) & SwapRemoveAt (0x00D21AE0) near Find
        if (out.rva_flag_container_find) {
            static constexpr uint8_t kPatFlagAdd[] = {
                0x48, 0x63, 0x41, 0x14, 0x45, 0x33, 0xFF, 0x8B, 0xDA, 0x48, 0x8B, 0xE9
            };
            static constexpr uint8_t kPatFlagRem[] = {
                0x4C, 0x8B, 0x09, 0x48, 0x8B, 0xF1, 0x48, 0x63, 0x41, 0x0C,
                0x4C, 0x8D, 0x04, 0x40, 0x48, 0x63, 0xC2, 0x4D, 0x03, 0xC0
            };
            out.rva_flag_container_add = find_unique_pat_fn(kPatFlagAdd, sizeof(kPatFlagAdd));
            out.rva_flag_container_rem = find_unique_pat_fn(kPatFlagRem, sizeof(kPatFlagRem));
        }
        // Extract UpdateCountryTrade (0x00F8B180): compact (~171B) 5-call wrapper calling rva_state_trade_sync
        if (out.rva_state_trade_sync) {
            uint32_t hit_fn = 0u, hits = 0u;
            for (uint32_t i = 0u; i + 5u <= tsz; ++i) {
                if (t[i] != 0xE8u) continue;
                int32_t rel = 0; std::memcpy(&rel, t + i + 1u, 4u);
                if (resolve_rip(tva + i + 5u, rel) != out.rva_state_trade_sync) continue;
                const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                const uint32_t fsz = fn_size_of(fn, 0u);
                if (fn && fsz >= 120u && fsz <= 240u) {
                    const uint8_t* fp = pe.RvaToPtr(fn, fsz);
                    uint32_t ncalls = 0u;
                    if (fp) {
                        for (uint32_t k = 0u; k + 5u <= fsz; ++k) if (fp[k] == 0xE8u) ++ncalls;
                    }
                    if (ncalls == 5u) { hit_fn = fn; ++hits; }
                }
            }
            if (hits == 1u && hit_fn) out.rva_update_country_trade = hit_fn;
        }
    }

    // 16g. J-ZMC Modifiers & ScriptVar Zero-Alloc targets
    {
        // CScriptedValue::GetOrCreateVariable (0x0058A990): unique string "IsReadOnly() == false"
        if (const uint32_t fn = ResolveUniqueStringFn(pe, "IsReadOnly() == false", 21u, false)) {
            const uint32_t fsz = fn_size_of(fn, 0x220u);
            const uint8_t* fp = pe.RvaToPtr(fn, fsz);
            bool has_bvn = false, has_ins = false;
            if (fp) {
                for (uint32_t k = 0u; k + 5u <= fsz; ++k) {
                    if (fp[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, fp + k + 1u, 4u);
                    const uint32_t dst = resolve_rip(fn + k + 5u, rel);
                    if (dst == out.rva_build_var_name)    has_bvn = true;
                    if (dst == out.rva_varmap_get_or_ins) has_ins = true;
                }
            }
            if (has_bvn && has_ins) out.rva_sv_get_or_create_var = fn;
        }
        // CScriptedValue::ClearVariable (0x0058B830): calls rva_resolve_varmap + rva_build_var_name + CVariableMap::ClearArray
        if (out.rva_resolve_varmap && out.rva_build_var_name) {
            uint32_t hit_fn = 0u, clear_arr = 0u, hits = 0u;
            for (uint32_t i = 0u; i + 5u <= tsz; ++i) {
                if (t[i] != 0xE8u) continue;
                int32_t rel = 0; std::memcpy(&rel, t + i + 1u, 4u);
                if (resolve_rip(tva + i + 5u, rel) != out.rva_build_var_name) continue;
                const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                if (!fn || fn == out.rva_sv_get_or_create_var || fn == out.rva_script_val_eval) continue;
                const uint32_t fsz = fn_size_of(fn, 0u);
                if (fsz < 0x150u || fsz > 0x200u) continue;
                const uint8_t* fp = pe.RvaToPtr(fn, fsz);
                if (!fp) continue;
                bool has_res = false, after_bvn = false;
                uint32_t next_c = 0u;
                for (uint32_t k = 0u; k + 5u <= fsz; ++k) {
                    if (fp[k] != 0xE8u) continue;
                    int32_t r2 = 0; std::memcpy(&r2, fp + k + 1u, 4u);
                    const uint32_t dst = resolve_rip(fn + k + 5u, r2);
                    if (dst == out.rva_resolve_varmap) has_res = true;
                    else if (dst == out.rva_build_var_name) after_bvn = true;
                    else if (after_bvn && !next_c && dst && pe.IsTextRva(dst, 16u)) next_c = dst;
                }
                if (has_res && next_c && fn != hit_fn) {
                    hit_fn = fn;
                    clear_arr = next_c;
                    ++hits;
                }
            }
            if (hits == 1u && hit_fn && clear_arr) {
                out.rva_sv_clear_var     = hit_fn;
                out.rva_varmap_clear_arr = clear_arr;
            }
        }
        // CScriptedValue::EvalSpecialToken (0x0058BB30): direct callee inside rva_script_val_eval whose body checks [rax+0xAC]
        if (out.rva_script_val_eval) {
            const uint32_t ssz = fn_size_of(out.rva_script_val_eval, 0x700u);
            const uint8_t* sp = pe.RvaToPtr(out.rva_script_val_eval, ssz);
            static constexpr uint8_t kCmpAC[] = { 0x80, 0xB8, 0xAC, 0x00, 0x00, 0x00, 0x00 };
            if (sp) {
                for (uint32_t k = 0u; k + 5u <= ssz; ++k) {
                    if (sp[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, sp + k + 1u, 4u);
                    const uint32_t dst = resolve_rip(out.rva_script_val_eval + k + 5u, rel);
                    if (!dst || !pe.IsTextRva(dst, 0x40u)) continue;
                    const uint8_t* dp = pe.RvaToPtr(dst, 0x40u);
                    if (dp && find_seq_in(dp, 0x40u, kCmpAC, sizeof(kCmpAC)) >= 0) {
                        out.rva_sv_special_token = dst;
                        break;
                    }
                }
            }
        }
        // CCountry::CalcModifier (0x00723AB0) via unique string "country.calc_modifier"
        if (const uint32_t cm_fn = ResolveUniqueStringFn(pe, "country.calc_modifier", 21u, false)) {
            out.rva_ctry_calc_modifier = cm_fn;
            const uint32_t csz = fn_size_of(cm_fn, 0x2400u);
            const uint8_t* cp = pe.RvaToPtr(cm_fn, csz);
            if (cp) {
                // First call near +0x69 to CModifier::Clear (0x005A03F0), last modifier call near +0x201f to AddToModifier (0x0059FC40)
                // Identify CModifier::Clear: checks `48 8B 41 18` / clears 3 arrays; Identify AddToModifier: calls rva_script_val_eval!
                std::vector<uint32_t> uniq_calls;
                for (uint32_t k = 0u; k + 5u <= csz; ++k) {
                    if (cp[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, cp + k + 1u, 4u);
                    const uint32_t dst = resolve_rip(cm_fn + k + 5u, rel);
                    if (dst && pe.IsTextRva(dst, 16u)) uniq_calls.push_back(dst);
                }
                // Identify AddToModifier: callee of CalcModifier that itself calls rva_script_val_eval
                uint32_t dyn_add = 0u;
                for (uint32_t dst : uniq_calls) {
                    const uint32_t dsz = fn_size_of(dst, 0x550u);
                    if (dsz < 0x350u || dsz > 0x700u) continue;
                    const uint8_t* dp = pe.RvaToPtr(dst, dsz);
                    if (!dp) continue;
                    bool calls_sv = false;
                    for (uint32_t j = 0u; j + 5u <= dsz; ++j) {
                        if (dp[j] != 0xE8u) continue;
                        int32_t r2 = 0; std::memcpy(&r2, dp + j + 1u, 4u);
                        if (resolve_rip(dst + j + 5u, r2) == out.rva_script_val_eval) { calls_sv = true; break; }
                    }
                    if (calls_sv) { dyn_add = dst; break; }
                }
                if (dyn_add) {
                    out.rva_dyn_mod_add_to = dyn_add;
                    // Inside AddToModifier, extract CModifier::AddSingle (0x0059F990, called >= 2x) and CModifier::~CModifier (0x0059E700)
                    // Also extract CModifier::Clear (0x005A03F0) from start of CalcModifier (offset < 0x100)
                    for (uint32_t k = 0x40u; k + 5u <= 0x100u && k + 5u <= csz; ++k) {
                        if (cp[k] != 0xE8u) continue;
                        int32_t rel = 0; std::memcpy(&rel, cp + k + 1u, 4u);
                        const uint32_t dst = resolve_rip(cm_fn + k + 5u, rel);
                        if (dst && dst > (dyn_add > 0x2000u ? dyn_add - 0x2000u : 0u) && dst < dyn_add + 0x2000u) {
                            out.rva_mod_clear = dst;
                            break;
                        }
                    }
                    const uint32_t dsz = fn_size_of(dyn_add, 0x550u);
                    const uint8_t* dp = pe.RvaToPtr(dyn_add, dsz);
                    if (dp) {
                        // Inside AddToModifier:
                        // - CModifier::AddSingle (0x0059F990) is called >= 2x in (dyn_add - 0x400, dyn_add)
                        // - CModifier::~CModifier (0x0059E700) is called once in (dyn_add - 0x2000, dyn_add - 0x500)
                        std::vector<uint32_t> near_calls;
                        for (uint32_t j = 0x200u; j + 5u <= dsz; ++j) {
                            if (dp[j] != 0xE8u) continue;
                            int32_t r2 = 0; std::memcpy(&r2, dp + j + 1u, 4u);
                            const uint32_t dst = resolve_rip(dyn_add + j + 5u, r2);
                            if (!dst || dst >= dyn_add) continue;
                            const uint32_t diff = dyn_add - dst;
                            if (diff < 0x400u) {
                                near_calls.push_back(dst);
                            } else if (diff > 0x500u && diff < 0x2000u && !out.rva_mod_dtor) {
                                // Verify ~CModifier checks `48 8B 8B 90 00 00 00` or `89 73 0C`
                                const uint8_t* mp = pe.IsTextRva(dst, 0x40u) ? pe.RvaToPtr(dst, 0x40u) : nullptr;
                                static constexpr uint8_t kModDtor90[] = { 0x48, 0x8B, 0x8B, 0x90, 0x00, 0x00, 0x00 };
                                if (mp && find_seq_in(mp, 0x40u, kModDtor90, sizeof(kModDtor90)) >= 0) {
                                    out.rva_mod_dtor = dst;
                                }
                            }
                        }
                        for (size_t a = 0; a < near_calls.size() && !out.rva_mod_add_single; ++a) {
                            uint32_t freq = 0u;
                            for (size_t b = 0; b < near_calls.size(); ++b) {
                                if (near_calls[b] == near_calls[a]) ++freq;
                            }
                            if (freq >= 2u) out.rva_mod_add_single = near_calls[a];
                        }
                    }
                }
            }
        }
    }

    // 17. Additional LPT ParallelFor sites, AI/Army/Navy Simulation & 60 FPS Render/UI targets
    {
        // 17a. 5 new skewed LPT ParallelFor sites (AI v[3] + 4 Supply barriers)
        if (out.rva_parfor_ai_update) {
            const uint32_t ai_drv = find_unique_call_caller(out.rva_parfor_ai_update);
            if (ai_drv) {
                const uint32_t dsz = fn_size_of(ai_drv, 0x200u);
                const uint8_t* dp = pe.RvaToPtr(ai_drv, dsz);
                if (dp) {
                    bool seen_v2 = false;
                    static constexpr uint8_t kCallV3[] = { 0xFF, 0x50, 0x18 };
                    for (uint32_t k = 0u; k + 5u <= dsz; ++k) {
                        if (dp[k] != 0xE8u) continue;
                        int32_t rel = 0; std::memcpy(&rel, dp + k + 1u, 4u);
                        const uint32_t dst = resolve_rip(ai_drv + k + 5u, rel);
                        if (dst == out.rva_parfor_ai_update) {
                            seen_v2 = true;
                            continue;
                        }
                        if (!seen_v2 || !dst || !pe.IsTextRva(dst, 0x90u)) continue;
                        const uint8_t* pfp = pe.RvaToPtr(dst, 0x90u);
                        if (pfp && find_seq_in(pfp + 0x50u, 0x40u, kCallV3, sizeof(kCallV3)) >= 0) {
                            const uint32_t lam = extract_lambda_from_parfor(dst);
                            if (lam) {
                                out.rva_parfor_ai_update_v3 = dst;
                                out.rva_lambda_ai_update_v3 = lam;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if (out.rva_supply_update_main) {
            const uint32_t usz = fn_size_of(out.rva_supply_update_main, 0x2C00u);
            const uint8_t* up = pe.RvaToPtr(out.rva_supply_update_main, usz);
            if (up) {
                struct SupPfSite { uint32_t pf; uint32_t fb; };
                std::vector<SupPfSite> sup_pfs;
                for (uint32_t k = 0u; k + 5u <= usz; ++k) {
                    if (up[k] != 0xE8u) continue;
                    int32_t rel = 0; std::memcpy(&rel, up + k + 1u, 4u);
                    const uint32_t cand = resolve_rip(out.rva_supply_update_main + k + 5u, rel);
                    const uint32_t fb = extract_fallback_from_parfor(cand);
                    if (cand && fb) {
                        sup_pfs.push_back({ cand, fb });
                    }
                }
                static constexpr uint8_t kCap32Copy[] = { 0x0F, 0x11, 0x8D, 0xD8, 0x01, 0x00, 0x00 };
                static constexpr uint8_t kImul320[]   = { 0x48, 0x69, 0xC8, 0x20, 0x03, 0x00, 0x00 };
                for (size_t idx = 0; idx < sup_pfs.size(); ++idx) {
                    const uint32_t pf = sup_pfs[idx].pf;
                    // Supply province pass (32-byte capture copy into [rbp+0x1D8])
                    if (!out.rva_parfor_sup_prov && pe.IsTextRva(pf, 0xD0u)) {
                        const uint8_t* pp = pe.RvaToPtr(pf, 0xD0u);
                        if (pp && find_seq_in(pp + 0x80u, 0x50u, kCap32Copy, sizeof(kCap32Copy)) >= 0) {
                            const uint32_t lam = extract_lambda_from_parfor(pf);
                            if (lam) {
                                out.rva_parfor_sup_prov = pf;
                                out.rva_lambda_sup_prov = lam;
                            }
                            // Immediately following ParFor in UpdateSupply: supply consumer demand
                            if (idx + 1u < sup_pfs.size()) {
                                const uint32_t cpf = sup_pfs[idx + 1u].pf;
                                const uint32_t cfb = sup_pfs[idx + 1u].fb;
                                const uint8_t* fbp = pe.IsTextRva(cfb, 0x65u) ? pe.RvaToPtr(cfb, 0x65u) : nullptr;
                                if (fbp && find_seq_in(fbp, 0x65u, kImul320, sizeof(kImul320)) >= 0) {
                                    const uint32_t clam = extract_lambda_from_parfor(cpf);
                                    if (clam) {
                                        out.rva_parfor_sup_consumer = cpf;
                                        out.rva_lambda_sup_consumer = clam;
                                    }
                                }
                            }
                        }
                    }
                    // Supply country pass 2: immediately precedes out.rva_parfor_sup_ctry
                    if (!out.rva_parfor_sup_ctry2 && out.rva_parfor_sup_ctry &&
                        pf == out.rva_parfor_sup_ctry && idx > 0u) {
                        const uint32_t pf2 = sup_pfs[idx - 1u].pf;
                        const uint32_t lam2 = extract_lambda_from_parfor(pf2);
                        if (lam2) {
                            out.rva_parfor_sup_ctry2 = pf2;
                            out.rva_lambda_sup_ctry2 = lam2;
                        }
                    }
                    // Supply hub pass: immediately follows out.rva_parfor_sup_score
                    if (!out.rva_parfor_sup_hub && out.rva_parfor_sup_score &&
                        pf == out.rva_parfor_sup_score && idx + 1u < sup_pfs.size()) {
                        const uint32_t hpf = sup_pfs[idx + 1u].pf;
                        const uint32_t hlam = extract_lambda_from_parfor(hpf);
                        if (hlam) {
                            out.rva_parfor_sup_hub = hpf;
                            out.rva_lambda_sup_hub = hlam;
                        }
                    }
                }
            }
        }

        // 17b. AI role template scorer & CScriptedDiplomaticAction v[34]/v[39]/v[60]
        {
            static constexpr uint8_t kPatAiRoleScore[] = {
                0x41, 0x8B, 0x02, 0x45, 0x33, 0xC0, 0x33, 0xD2, 0x45, 0x85, 0xDB, 0x7E, 0x1F,
                0x48, 0x8B, 0x4E, 0x30, 0x39, 0x01, 0x74, 0x11, 0x41, 0xFF, 0xC0, 0x48, 0xFF,
                0xC2, 0x48, 0x83, 0xC1, 0x04, 0x49, 0x3B, 0xD3, 0x7C, 0xED, 0xEB, 0x06, 0x41,
                0x83, 0xF8, 0xFF, 0x75, 0x0E
            };
            out.rva_ai_role_template_score = find_unique_pat_fn(kPatAiRoleScore, sizeof(kPatAiRoleScore));
            out.rva_scripted_diplo_v34     = rtti_vslot(".?AVCScriptedDiplomaticAction@@", 34u);
            out.rva_scripted_diplo_v39     = rtti_vslot(".?AVCScriptedDiplomaticAction@@", 39u);
            out.rva_scripted_diplo_v60     = rtti_vslot(".?AVCScriptedDiplomaticAction@@", 60u);
        }

        // 17c. Reinforcement handler & CArmy::ApplyAttrition
        {
            static constexpr uint8_t kPatReinfHourly[] = {
                0x83, 0x7E, 0x44, 0x00, 0x48, 0x89, 0xBC, 0x24, 0x98, 0x00, 0x00, 0x00,
                0x48, 0x8D, 0x7E, 0x10, 0x4C, 0x89, 0x74, 0x24, 0x68, 0x4C, 0x89, 0x7C,
                0x24, 0x60, 0x41, 0xBF, 0xA0, 0x86, 0x01, 0x00
            };
            const uint32_t rh_fn = find_unique_pat_fn(kPatReinfHourly, sizeof(kPatReinfHourly));
            if (rh_fn) {
                out.rva_reinforce_hourly_upd = rh_fn;
                if (pe.IsTextRva(rh_fn, 0x100u)) {
                    const uint8_t* rp = pe.RvaToPtr(rh_fn, 0x100u);
                    static constexpr uint8_t kCallUpdEquip[] = { 0x0F, 0x29, 0x44, 0x24, 0x40, 0xE8 };
                    const int pos = rp ? find_seq_in(rp, 0x100u, kCallUpdEquip, sizeof(kCallUpdEquip)) : -1;
                    if (pos >= 0 && static_cast<uint32_t>(pos) + 10u <= 0x100u) {
                        int32_t rel = 0; std::memcpy(&rel, rp + pos + 6u, 4u);
                        const uint32_t eq_fn = resolve_rip(rh_fn + static_cast<uint32_t>(pos) + 10u, rel);
                        if (eq_fn && pe.IsTextRva(eq_fn, 16u)) {
                            out.rva_reinforce_upd_equip = eq_fn;
                        }
                    }
                }
            }

            static constexpr uint8_t kPatArmyAttr[] = {
                0x48, 0x8B, 0x87, 0xB8, 0x03, 0x00, 0x00, 0x48, 0x85, 0xC0,
                0x74, 0x0D, 0x80, 0xB8, 0x34, 0x02, 0x00, 0x00, 0x00
            };
            out.rva_army_apply_attrition = find_unique_pat_fn(kPatArmyAttr, sizeof(kPatArmyAttr));
        }

        // 17d. CNavalMission::HourlyUpdate, spotting block, IsOosLogEnabled & CTaskForce helpers
        {
            const uint32_t nm_fn = ResolveUniqueStringFn(
                pe, "_pNavy->GetLocation()->GetStrategicRegion() == _pNavalInvasionBombardmentRegion", 79u, false);
            if (nm_fn) {
                out.rva_naval_mission_hourly = nm_fn;
                const uint32_t nsz = fn_size_of(nm_fn, 0xA80u);
                const uint8_t* np = pe.RvaToPtr(nm_fn, nsz);
                if (np) {
                    static constexpr uint8_t kPatSpotStart[] = {
                        0x48, 0x8B, 0x5E, 0x08, 0x45, 0x33, 0xC0,
                        0x48, 0x8D, 0x55, 0x87, 0x48, 0x8B, 0xCE, 0xE8
                    };
                    const int p_start = find_seq_in(np, nsz, kPatSpotStart, sizeof(kPatSpotStart));
                    if (p_start >= 0) {
                        out.rva_naval_spot_start = nm_fn + static_cast<uint32_t>(p_start);
                        static constexpr uint8_t kPatTfMod[] = {
                            0x41, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD3,
                            0x48, 0x8D, 0x4D, 0x67, 0xE8
                        };
                        const int p_mod = find_seq_in(np + p_start, nsz - static_cast<uint32_t>(p_start),
                                                      kPatTfMod, sizeof(kPatTfMod));
                        if (p_mod >= 0 && static_cast<uint32_t>(p_start + p_mod) + 18u <= nsz) {
                            int32_t rel = 0; std::memcpy(&rel, np + p_start + p_mod + 14u, 4u);
                            const uint32_t tfm = resolve_rip(nm_fn + static_cast<uint32_t>(p_start + p_mod) + 18u, rel);
                            if (tfm && pe.IsTextRva(tfm, 16u)) {
                                out.rva_tf_get_mod_value = tfm;
                            }
                        }

                        static constexpr uint8_t kPatSpot500[] = {
                            0x41, 0xB8, 0x00, 0x05, 0x00, 0x00, 0x48, 0x8D, 0x15
                        };
                        const int p_500 = find_seq_in(np + p_start, nsz - static_cast<uint32_t>(p_start),
                                                      kPatSpot500, sizeof(kPatSpot500));
                        if (p_500 >= 0 && static_cast<uint32_t>(p_start + p_500) + 21u <= nsz) {
                            const uint32_t base_off = static_cast<uint32_t>(p_start + p_500);
                            if (np[base_off + 13u] == 0x48u && np[base_off + 14u] == 0x8Bu &&
                                np[base_off + 15u] == 0xCFu && np[base_off + 16u] == 0xE8u) {
                                out.rva_naval_spot_mid = nm_fn + base_off + 21u;
                                int32_t rel = 0; std::memcpy(&rel, np + base_off + 17u, 4u);
                                const uint32_t oos_wrap = resolve_rip(out.rva_naval_spot_mid, rel);
                                if (oos_wrap && pe.IsTextRva(oos_wrap, 0x40u)) {
                                    const uint8_t* wp = pe.RvaToPtr(oos_wrap, 0x40u);
                                    static constexpr uint8_t kMovzx20[] = { 0x0F, 0xB6, 0x40, 0x20 };
                                    for (uint32_t k = 0x10u; wp && k + 5u <= 0x38u; ++k) {
                                        if (wp[k] != 0xE8u) continue;
                                        int32_t r2 = 0; std::memcpy(&r2, wp + k + 1u, 4u);
                                        const uint32_t cand = resolve_rip(oos_wrap + k + 5u, r2);
                                        if (!cand || !pe.IsTextRva(cand, 0x19u)) continue;
                                        const uint8_t* cp = pe.RvaToPtr(cand, 0x19u);
                                        if (cp && find_seq_in(cp, 0x19u, kMovzx20, sizeof(kMovzx20)) >= 0) {
                                            out.rva_is_oos_log_enabled = cand;
                                            break;
                                        }
                                    }
                                }
                                static constexpr uint8_t kPatSpotEnd[] = { 0x0F, 0xB6, 0x5E, 0x30, 0x84, 0xDB };
                                const uint32_t mid_off = out.rva_naval_spot_mid - nm_fn;
                                const int p_end = find_seq_in(np + mid_off, nsz - mid_off,
                                                              kPatSpotEnd, sizeof(kPatSpotEnd));
                                if (p_end >= 0) {
                                    out.rva_naval_spot_end = nm_fn + mid_off + static_cast<uint32_t>(p_end);
                                }
                            }
                        }
                    }
                }
            }

            out.rva_find_reinf_tf = ResolveUniqueStringFn(
                pe, "!\"The reinforcement task force is not in a reserve fleet!\"", 58u, false);

            if (const uint32_t tc_str = pe.FindUniqueStringRdata(
                    "!\"Failed to find ship matching specified composition: _Fulfilled might be out of sync!\"", 86u)) {
                std::vector<std::vector<sig_engine::RipXrefHit>> xhits;
                sig_engine::BatchFindRipXrefs(pe, &tc_str, 1u, xhits);
                static constexpr uint8_t kPatTfSub[] = {
                    0x48, 0x8D, 0x48, 0x70, 0x4C, 0x8D, 0x40, 0x08,
                    0x48, 0x8D, 0x54, 0x24, 0x50, 0xE8
                };
                if (!xhits.empty()) {
                    for (const auto& h : xhits[0]) {
                        const uint32_t fn = ResolveRootFunctionRva(pe, h.insn_rva);
                        if (!fn || !pe.IsTextRva(fn, 0x80u)) continue;
                        const uint8_t* fp = pe.RvaToPtr(fn, 0x80u);
                        const int pos = fp ? find_seq_in(fp, 0x80u, kPatTfSub, sizeof(kPatTfSub)) : -1;
                        if (pos >= 0 && static_cast<uint32_t>(pos) + 18u <= 0x80u) {
                            int32_t rel = 0; std::memcpy(&rel, fp + pos + 14u, 4u);
                            const uint32_t sub_fn = resolve_rip(fn + static_cast<uint32_t>(pos) + 18u, rel);
                            if (sub_fn && pe.IsTextRva(sub_fn, 16u)) {
                                out.rva_tf_check_comp    = fn;
                                out.rva_tf_comp_subtract = sub_fn;
                                break;
                            }
                        }
                    }
                }
            }
        }

        // 17e. 60 FPS Render2dTree, EntityQuadTree & Decision UI targets
        {
            static constexpr uint8_t kPatRender2d[] = {
                0x48, 0x8D, 0x6C, 0x24, 0xF9, 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00,
                0x48, 0x8B, 0x81, 0x78, 0x01, 0x00, 0x00, 0x49, 0x8B, 0xF1, 0xF2, 0x0F,
                0x10, 0x81, 0xD8, 0x01, 0x00, 0x00, 0x4D, 0x8B, 0xF0, 0x48, 0x89, 0x45,
                0x57, 0x48, 0x8B, 0xFA, 0x48, 0x8B, 0x41
            };
            const uint32_t r2d_fn = find_unique_pat_fn(kPatRender2d, sizeof(kPatRender2d));
            if (r2d_fn) {
                out.rva_render_2d_tree = r2d_fn;
                if (pe.IsTextRva(r2d_fn, 0x90u)) {
                    const uint8_t* rp = pe.RvaToPtr(r2d_fn, 0x90u);
                    for (uint32_t k = 0x30u; rp && k + 7u <= 0x80u; ++k) {
                        if (rp[k] == 0x48u && rp[k + 1u] == 0x8Bu && rp[k + 2u] == 0x05u) {
                            int32_t disp = 0; std::memcpy(&disp, rp + k + 3u, 4u);
                            const int64_t tgt = static_cast<int64_t>(r2d_fn + k + 7u) + disp;
                            if (IsDataVirtualRva(pe, tgt, 8u)) {
                                out.rva_gui_global_ptr = static_cast<uint32_t>(tgt);
                                break;
                            }
                        }
                    }
                }
            }
            out.rva_ptr_arr_push_back = out.rva_arr8_push_back;

            if (const uint32_t qt_str = pe.FindUniqueStringRdata(" has no attachment node named ", 31u)) {
                std::vector<std::vector<sig_engine::RipXrefHit>> xhits;
                sig_engine::BatchFindRipXrefs(pe, &qt_str, 1u, xhits);
                static constexpr uint8_t kProEntityQt[] = {
                    0x48, 0x8B, 0xC4, 0x4C, 0x89, 0x40, 0x18, 0x89, 0x50, 0x10, 0x89, 0x48, 0x08
                };
                if (!xhits.empty()) {
                    uint32_t best_fn = 0u, best_cnt = 0u;
                    for (const auto& h : xhits[0]) {
                        const uint32_t fn = ResolveRootFunctionRva(pe, h.insn_rva);
                        if (!fn || fn == best_fn || !pe.IsTextRva(fn, sizeof(kProEntityQt))) continue;
                        const uint8_t* fp = pe.RvaToPtr(fn, sizeof(kProEntityQt));
                        if (fp && std::memcmp(fp, kProEntityQt, sizeof(kProEntityQt)) == 0) {
                            best_fn = fn;
                            ++best_cnt;
                        }
                    }
                    if (best_cnt == 1u && best_fn) {
                        out.rva_entity_quadtree_upd = best_fn;
                    }
                }
            }

            static constexpr uint8_t kPatDecListUpd[] = {
                0x48, 0xC7, 0x43, 0x38, 0x00, 0x00, 0x00, 0x00,
                0x48, 0x8B, 0x73, 0x20, 0x48, 0x63, 0x43, 0x2C,
                0x48, 0x8D, 0x2C, 0xC6, 0x48, 0x3B, 0xF5, 0x74
            };
            out.rva_decision_cat_list_upd = find_unique_pat_fn(kPatDecListUpd, sizeof(kPatDecListUpd));

            static constexpr uint8_t kPatDecAlertUpd[] = {
                0x48, 0x8B, 0x86, 0x00, 0x06, 0x00, 0x00, 0x80, 0x78, 0x38, 0x00, 0x74, 0x20,
                0x80, 0xB8, 0x08, 0x0D, 0x00, 0x00, 0x00, 0x74, 0x17, 0x48, 0x8B, 0x07, 0x48,
                0x8B, 0xCF, 0xFF, 0x90, 0x80, 0x00, 0x00, 0x00, 0x80, 0x4F, 0x75, 0x10, 0x48,
                0x83, 0xC4, 0x38, 0x5F, 0x5E
            };
            out.rva_decision_cat_alert_upd = find_unique_pat_fn(kPatDecAlertUpd, sizeof(kPatDecAlertUpd));

            // Leaf function (no .pdata entry): direct unique match on RIP-free prologue
            static constexpr uint8_t kPatGatherOverlay[] = {
                0x8B, 0x41, 0x74, 0x45, 0x33, 0xD2, 0x83, 0xE8, 0x01,
                0x4C, 0x8B, 0xCA, 0x4C, 0x63, 0xC0, 0x4C, 0x8B, 0xD9
            };
            uint32_t gog_rva = 0u, gog_hits = 0u;
            for (uint32_t i = 0u; i + sizeof(kPatGatherOverlay) <= tsz; ++i) {
                if (t[i] == kPatGatherOverlay[0] &&
                    std::memcmp(t + i, kPatGatherOverlay, sizeof(kPatGatherOverlay)) == 0) {
                    gog_rva = tva + i;
                    ++gog_hits;
                }
            }
            if (gog_hits == 1u) {
                out.rva_gather_overlay_gui = gog_rva;
            }

            // Decision manager lifecycle (Rebuild / Clear / Dtor)
            static constexpr uint8_t kPatDecMgrRebuild[] = {
                0x48, 0x8B, 0xD8, 0x80, 0x78, 0x38, 0x00, 0x74, 0x72,
                0x48, 0x8B, 0x96, 0xC8, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xC8, 0x48, 0x83, 0xC2, 0x08
            };
            out.rva_dec_mgr_rebuild = find_unique_pat_fn(kPatDecMgrRebuild, sizeof(kPatDecMgrRebuild));

            static constexpr uint8_t kPatDecMgrClear[] = {
                0x41, 0x8B, 0xF4, 0x44, 0x39, 0x63, 0x2C, 0x7E, 0x56,
                0x4C, 0x89, 0x7C, 0x24, 0x50, 0x45, 0x8B, 0xF4,
                0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x48, 0x8B, 0x43, 0x20, 0x4D, 0x8B, 0x3C, 0x06, 0x4D, 0x85, 0xFF, 0x74, 0x29,
                0x49, 0x8B, 0x07, 0x33, 0xD2, 0x49, 0x8B, 0xCF, 0xFF, 0x10
            };
            out.rva_dec_mgr_clear = find_unique_pat_fn(kPatDecMgrClear, sizeof(kPatDecMgrClear));

            static constexpr uint8_t kPatDecMgrDtor[] = {
                0x48, 0x89, 0x83, 0xB0, 0x00, 0x00, 0x00,
                0x48, 0x89, 0x83, 0x98, 0x00, 0x00, 0x00,
                0x48, 0x8B, 0x93, 0x80, 0x00, 0x00, 0x00,
                0x33, 0xED, 0x48, 0x85, 0xD2, 0x74, 0x20,
                0x89, 0xAB, 0x8C, 0x00, 0x00, 0x00,
                0x48, 0x8B, 0x8B, 0x90, 0x00, 0x00, 0x00,
                0x48, 0x8B, 0x01, 0xFF, 0x50, 0x10
            };
            out.rva_dec_mgr_dtor = find_unique_pat_fn(kPatDecMgrDtor, sizeof(kPatDecMgrDtor));

            // CLocalisation::FindByHash (frameless leaf, no .pdata entry): direct unique RIP-free match
            static constexpr uint8_t kPatLocFindByHash[] = {
                0x48, 0x63, 0x41, 0x2C, 0x4C, 0x8B, 0xD2, 0x85, 0xC0, 0x75, 0x03, 0x33, 0xC0, 0xC3,
                0x4C, 0x8B, 0x41, 0x20, 0x4C, 0x8B, 0xD8, 0x49, 0xC1, 0xE3, 0x04, 0x4D, 0x03, 0xD8,
                0x48, 0x85, 0xC0, 0x7E, 0x40
            };
            uint32_t loc_fn = 0u, loc_hits = 0u;
            for (uint32_t i = 0u; i + sizeof(kPatLocFindByHash) <= tsz; ++i) {
                if (t[i] == kPatLocFindByHash[0] &&
                    std::memcmp(t + i, kPatLocFindByHash, sizeof(kPatLocFindByHash)) == 0) {
                    loc_fn = tva + i;
                    ++loc_hits;
                }
            }
            if (loc_hits == 1u) {
                out.rva_loc_find_by_hash = loc_fn;
            }

            // CLocalisation table mutators 1/2/3
            static constexpr uint8_t kPatLocMutator1[] = {
                0x48, 0x63, 0x41, 0x14, 0x45, 0x33, 0xFF, 0x48, 0x8B, 0xF1, 0x85, 0xC0,
                0x0F, 0x8E, 0xC0, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xE8, 0x41, 0x8B, 0xFF,
                0x48, 0x8B, 0x5E, 0x08, 0x48, 0x8B, 0x1C, 0xFB, 0x48, 0x85, 0xDB,
                0x0F, 0x84, 0x9D, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x4B, 0x50
            };
            out.rva_loc_mutator1 = find_unique_pat_fn(kPatLocMutator1, sizeof(kPatLocMutator1));

            static constexpr uint8_t kPatLocMutator2[] = {
                0x45, 0x8B, 0xF1, 0x4C, 0x8B, 0xE9, 0x48, 0xC7, 0xC5, 0xFF, 0xFF, 0xFF, 0xFF,
                0x8B, 0x58, 0x2C, 0x89, 0x9C, 0x24, 0x90, 0x00, 0x00, 0x00, 0x0F, 0x1F, 0x40, 0x00,
                0x48, 0xFF, 0xC5, 0x80, 0x3C, 0x2A, 0x00, 0x75, 0xF7, 0xFF, 0xC5,
                0x49, 0xC7, 0xC7, 0xFF, 0xFF, 0xFF, 0xFF, 0x49, 0xFF, 0xC7,
                0x43, 0x80, 0x3C, 0x38, 0x00, 0x75, 0xF6, 0x0F, 0xB6, 0x02, 0x41, 0xFF, 0xC7
            };
            out.rva_loc_mutator2 = find_unique_pat_fn(kPatLocMutator2, sizeof(kPatLocMutator2));

            static constexpr uint8_t kPatLocMutator3[] = {
                0x4C, 0x8B, 0x62, 0x08, 0x40, 0x32, 0xED, 0x4C, 0x8B, 0x32, 0x4C, 0x8B, 0xE9,
                0x4C, 0x89, 0x64, 0x24, 0x58, 0x4D, 0x3B, 0xF4, 0x0F, 0x84, 0x47, 0x01, 0x00, 0x00,
                0x48, 0x89, 0x5C, 0x24, 0x50, 0x48, 0x89, 0x74, 0x24, 0x60, 0x48, 0x89, 0x7C, 0x24, 0x68,
                0x4C, 0x89, 0x7C, 0x24, 0x20, 0x0F, 0x1F, 0x44, 0x00, 0x00,
                0x49, 0x8B, 0x1E, 0x49, 0x8B, 0xD5, 0x48, 0x8B, 0xCB
            };
            out.rva_loc_mutator3 = find_unique_pat_fn(kPatLocMutator3, sizeof(kPatLocMutator3));

            // CCountry::HourlyUpdateUnits army range-for site:
            //   mov rsi, [rbx+0x290]; movsxd rax, [rbx+0x29C]; lea r14, [rsi+rax*8]; cmp rsi, r14; je +0x35
            if (pe.text.ptr && pe.text.raw_size > 32u) {
                static constexpr uint8_t kPatArmyLoop[] = {
                    0x48, 0x8B, 0xB3, 0x90, 0x02, 0x00, 0x00,
                    0x48, 0x63, 0x83, 0x9C, 0x02, 0x00, 0x00,
                    0x4C, 0x8D, 0x34, 0xC6,
                    0x49, 0x3B, 0xF6,
                    0x74, 0x35
                };
                uint32_t match_rva = 0u;
                uint32_t match_cnt = 0u;
                const uint32_t lim = pe.text.raw_size - static_cast<uint32_t>(sizeof(kPatArmyLoop));
                for (uint32_t k = 0u; k <= lim; ++k) {
                    if (pe.text.ptr[k] == 0x48u &&
                        std::memcmp(pe.text.ptr + k, kPatArmyLoop, sizeof(kPatArmyLoop)) == 0) {
                        match_rva = pe.text.va + k;
                        if (++match_cnt > 1u) {
                            match_rva = 0u;
                            break;
                        }
                    }
                }
                if (match_cnt == 1u) {
                    out.rva_country_army_loop = match_rva;
                }
            }
        }
    }
}

} // namespace

bool ResolveHoi4Sigs(uintptr_t module_base,
                     bool is_live_relocated,
                     const wchar_t* cache_dir,
                     ResolvedSigs& out) {
    out = ResolvedSigs{};
    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    sig_engine::PeView pe;
    if (!pe.InitFromMappedImage(module_base, is_live_relocated)) {
        return false;
    }
    out.pe_timestamp     = pe.timestamp;
    out.pe_size_of_image = pe.size_of_image;
    out.pe_checksum      = pe.checksum;

    const uint64_t schema_hash = ComputeSchemaHash();
    sig_engine::DiskCacheConfig dcfg{};
    dcfg.cache_dir      = cache_dir;
    dcfg.file_prefix    = L"hoi4_sigs";
    dcfg.magic          = kCacheMagic;
    dcfg.format_version = kCacheVersion;

    if (cache_dir && cache_dir[0]) {
        std::vector<uint32_t> cached_rvas, cached_offs;
        uint8_t extra[kExtraBytes]{};
        if (sig_engine::RvaDiskCache::Load(dcfg, pe.timestamp, pe.size_of_image, pe.checksum,
                                           schema_hash, kRvaSlotCount, kOffSlotCount, kExtraBytes,
                                           cached_rvas, cached_offs, extra)) {
            UnpackFromVectors(cached_rvas, cached_offs, extra, out);
            AuditCoreStructOffsets(out);
            if (out.IsCoreReady() &&
                pe.IsTextRva(out.rva_task_wait, 8) &&
                pe.IsTextRva(out.rva_hourly_tick, 8)) {
                QueryPerformanceCounter(&t1);
                out.solve_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 /
                               static_cast<double>(freq.QuadPart);
                out.from_disk_cache = true;
                return true;
            }
            out = ResolvedSigs{};
            out.pe_timestamp     = pe.timestamp;
            out.pe_size_of_image = pe.size_of_image;
            out.pe_checksum      = pe.checksum;
        }
    }

    // Tier 0: IAT resolution
    out.iat_heap_alloc       = pe.ResolveIatSlot("kernel32.dll", "HeapAlloc");
    out.iat_heap_free        = pe.ResolveIatSlot("kernel32.dll", "HeapFree");
    out.iat_heap_realloc     = pe.ResolveIatSlot("kernel32.dll", "HeapReAlloc");
    out.iat_heap_size        = pe.ResolveIatSlot("kernel32.dll", "HeapSize");
    out.iat_switch_to_thread = pe.ResolveIatSlot("kernel32.dll", "SwitchToThread");

    out.rva_crt_heap_ptr      = ResolveCrtHeapPtr(pe, out.iat_heap_alloc);
    out.rva_task_wait         = ResolveTaskWait(pe, out.iat_switch_to_thread, out.off_task_impl, out.off_task_state);
    out.rva_task_add_worker   = ResolveUniqueStringFn(pe, "Cannot create more than max number of task threads", 51, false);
    out.rva_worker_entry      = ResolveWorkerEntry(pe, out.rva_task_add_worker, out.off_worker_priority);
    out.rva_task_init_base    = ResolveUniqueStringFn(pe, "_Priority_AboveNormal", 22, false);
    out.rva_task_init         = ResolveUniqueDirectCaller(pe, out.rva_task_init_base);
    out.rva_hourly_tick       = ResolveUniqueStringFn(pe, "Hourly tick on ", 16, false);
    out.rva_swapchain_present = ResolveSwapChainPresent(pe, out.off_present_vsync);

    sig_engine::RttiIndex rtti;
    if (rtti.Build(pe)) {
        const auto* vtables = rtti.FindByMangledName(".?AVCInGameIdler@@");
        if (vtables && !vtables->empty()) {
            const uint32_t vt = (*vtables)[0];
            uint32_t v4 = 0, v29 = 0;
            if (pe.ReadPtrRva(vt + 4u * 8u, v4) && pe.IsTextRva(v4, 16) &&
                pe.ReadPtrRva(vt + 29u * 8u, v29) && pe.IsTextRva(v29, 16)) {
                out.rva_ingame_idler_vtbl = vt;
                out.rva_ingame_idler_upd  = v4;
                out.rva_ingame_idler_rndr = v29;
            }
        }
    }

    out.rva_modifier_get_value = ResolveModifierGetValue(pe, out.rva_mod_def_db_ptr, out.rva_dlc_mask_fn_ptr);
    out.rva_var_map_find       = ResolveVarMapFind(pe);
    out.array_insert_8_count   = ResolveArrayInsert8Sites(pe, out.rva_array_insert_8);

    out.rva_worker_try_pop     = ResolveWorkerTryPop(pe, out.rva_worker_entry);
    out.rva_supply_heap_sift   = ResolveSupplyHeapSiftDown(pe);
    out.rva_strategic_air_upd  = ResolveStrategicAirHourlyUpdate(pe);

    out.rva_supply_heap_sift2  = ResolveSupplyHeapSiftDown2(pe);
    out.rva_sparse_remove_all  = ResolveSparseRemoveAndTagGetIndex(
        pe, out.rva_tag_get_index, out.rva_gamestate_ptr, out.off_gs_tag_to_idx);
    out.rva_tag_get_country    = ResolveTagGetCountry(
        pe, out.rva_tag_get_index, out.off_gs_countries, out.rva_tag_get_country2);
    out.rva_varmap_get_or_ins  = ResolveVarMapWritePair(pe, out.rva_varmap_try_emplace);
    out.rva_trade_influence    = ResolveUniqueStringFn(
        pe, "Trying to get cached trade influence before it exists. Investigate how this can even happen.", 92, false);
    out.rva_frustum_cull       = ResolveFrustumCull(pe);
    out.rva_script_val_eval    = ResolveUniqueStringFn(pe, " was not found in country scope ", 32, false);
    out.rva_sparse_lookup      = ResolveSparseIndexedLookup(pe);
    out.rva_is_at_war_with     = ResolveIsAtWarWith(pe);

    out.rva_rel_can_trade      = ResolveRelCanTrade(pe);
    out.rva_gauss_series       = ResolveGaussSeries(pe, out.rva_gauss_a_ptr, out.rva_gauss_b_ptr, out.rva_gauss_c_ptr);
    out.rva_score_eval         = ResolveScoreEval(pe, out.rva_score_day_ptr, out.rva_score_mul_ptr);
    ResolveSupplyDijkstraHelpers(pe, out);

    out.rva_tree48_clear       = ResolveTree48Clear(pe, out.rva_hoi4_op_delete);
    out.rva_supply_motor_fac   = ResolveSupplyMotorFactor(pe, out.rva_supply_motor_ptr);
    out.rva_sound_fade_upd     = ResolveSoundFadeUpdate(
        pe, out.rva_sound_set_flag, out.rva_sound_get_inner, out.rva_sound_destroy);
    out.rva_unit_supply_scan   = ResolveUnitNeedSupplyScan(pe);
    out.rva_varmap_clear       = ResolveVarMapClear(pe);
    out.rva_sv_formula_eval    = ResolveScriptedValueFormulaEval(pe, out.rva_script_val_eval);

    ResolveWave7Targets(pe, out);
    ResolveNavalAStarTargets(pe, out);
    ResolveWave10Helpers(pe, out);
    ResolveWave12And13Targets(pe, out);
    ResolveWave15Targets(pe, out);
    ResolveWave16And17Targets(pe, out);
    ResolveWave18And19Targets(pe, out);
    ResolveWave20Targets(pe, out);
    ResolveWave27Targets(pe, out);
    ResolveMpTransferTargets(pe, out);
    ResolveLateGameEffectAndGuiTargets(pe, rtti, out);
    AuditCoreStructOffsets(out);

    // Exact instruction-aligned relocatable hook prologue lengths
    out.near_task_wait         = ComputeSafeHookLen(pe, out.rva_task_wait);
    out.near_worker_entry      = ComputeSafeHookLen(pe, out.rva_worker_entry);
    out.near_task_init         = ComputeSafeHookLen(pe, out.rva_task_init);
    out.near_hourly_tick       = ComputeSafeHookLen(pe, out.rva_hourly_tick);
    out.near_ingame_idler_rndr = ComputeSafeHookLen(pe, out.rva_ingame_idler_rndr);
    out.near_swapchain_present = ComputeSafeHookLen(pe, out.rva_swapchain_present);
    out.near_modifier_get_val  = ComputeSafeHookLen(pe, out.rva_modifier_get_value);
    out.near_var_map_find      = ComputeSafeHookLen(pe, out.rva_var_map_find);
    for (uint32_t i = 0; i < out.array_insert_8_count; ++i) {
        out.near_array_insert_8[i] = ComputeSafeHookLen(pe, out.rva_array_insert_8[i]);
    }
    out.near_worker_try_pop    = ComputeSafeHookLen(pe, out.rva_worker_try_pop);
    out.near_supply_heap_sift  = ComputeSafeHookLen(pe, out.rva_supply_heap_sift);
    out.near_strategic_air_upd = ComputeSafeHookLen(pe, out.rva_strategic_air_upd);
    out.near_supply_heap_sift2 = ComputeSafeHookLen(pe, out.rva_supply_heap_sift2);
    out.near_sparse_remove_all = ComputeSafeHookLen(pe, out.rva_sparse_remove_all);
    out.near_varmap_try_empl   = ComputeSafeHookLen(pe, out.rva_varmap_try_emplace);
    out.near_varmap_get_or_ins = ComputeSafeHookLen(pe, out.rva_varmap_get_or_ins);
    out.near_tag_get_index     = ComputeSafeHookLen(pe, out.rva_tag_get_index);
    out.near_tag_get_country   = ComputeSafeHookLen(pe, out.rva_tag_get_country);
    out.near_tag_get_country2  = ComputeSafeHookLen(pe, out.rva_tag_get_country2);
    out.near_trade_influence   = ComputeSafeHookLen(pe, out.rva_trade_influence);
    out.near_frustum_cull      = ComputeSafeHookLen(pe, out.rva_frustum_cull);
    out.near_script_val_eval   = ComputeSafeHookLen(pe, out.rva_script_val_eval);
    out.near_sparse_lookup     = ComputeSafeHookLen(pe, out.rva_sparse_lookup);
    out.near_is_at_war_with    = ComputeSafeHookLen(pe, out.rva_is_at_war_with);
    out.near_rel_can_trade     = ComputeSafeHookLen(pe, out.rva_rel_can_trade);
    out.near_gauss_series      = ComputeSafeHookLen(pe, out.rva_gauss_series);
    out.near_score_eval        = ComputeSafeHookLen(pe, out.rva_score_eval);
    out.near_rh24_try_emplace  = ComputeSafeHookLen(pe, out.rva_rh24_try_emplace);
    out.near_arr4_push_back    = ComputeSafeHookLen(pe, out.rva_arr4_push_back);
    out.near_tree48_clear      = ComputeSafeHookLen(pe, out.rva_tree48_clear);
    out.near_supply_motor_fac  = ComputeSafeHookLen(pe, out.rva_supply_motor_fac);
    out.near_sound_fade_upd    = ComputeSafeHookLen(pe, out.rva_sound_fade_upd);
    out.near_unit_supply_scan  = ComputeSafeHookLen(pe, out.rva_unit_supply_scan);
    out.near_varmap_clear      = ComputeSafeHookLen(pe, out.rva_varmap_clear);
    out.near_fixed_sqrt        = ComputeSafeHookLen(pe, out.rva_fixed_sqrt);
    out.near_supply_memo_lk    = ComputeSafeHookLen(pe, out.rva_supply_memo_lookup);
    out.near_arr4_resize       = ComputeSafeHookLen(pe, out.rva_arr4_resize);
    out.near_missing_ref_lk    = ComputeSafeHookLen(pe, out.rva_missing_ref_lookup);
    out.near_resource_calc     = ComputeSafeHookLen(pe, out.rva_resource_calc);
    out.near_heap8_sift_down   = ComputeSafeHookLen(pe, out.rva_heap8_sift_down);
    out.near_state_ctrl_match  = ComputeSafeHookLen(pe, out.rva_state_ctrl_match);
    out.near_tag_is_same       = ComputeSafeHookLen(pe, out.rva_tag_is_same);
    out.near_supply_dijkstra1  = ComputeSafeHookLen(pe, out.rva_supply_dijkstra1);
    out.near_supply_dijkstra2  = ComputeSafeHookLen(pe, out.rva_supply_dijkstra2);
    out.near_naval_astar       = ComputeSafeHookLen(pe, out.rva_naval_astar);
    out.near_naval_can_trav    = ComputeSafeHookLen(pe, out.rva_naval_can_traverse);
    out.near_state_res_output  = ComputeSafeHookLen(pe, out.rva_state_res_output);
    out.near_has_active_res    = ComputeSafeHookLen(pe, out.rva_has_active_res);
    out.near_find_state_path   = ComputeSafeHookLen(pe, out.rva_find_state_path);
    out.near_find_war_overlord = ComputeSafeHookLen(pe, out.rva_find_war_overlord);
    out.near_find_ally_overlord = ComputeSafeHookLen(pe, out.rva_find_ally_overlord);
    out.near_supply_motor_req  = ComputeSafeHookLen(pe, out.rva_supply_motor_req);
    out.near_bsearch40         = ComputeSafeHookLen(pe, out.rva_bsearch40);
    out.near_airbase_update    = ComputeSafeHookLen(pe, out.rva_airbase_update);
    out.near_state_trade_sync  = ComputeSafeHookLen(pe, out.rva_state_trade_sync);
    out.near_sort_item16       = ComputeSafeHookLen(pe, out.rva_sort_item16);
    out.near_fill_u16          = ComputeSafeHookLen(pe, out.rva_fill_u16);
    out.near_ringbuf_accum64   = ComputeSafeHookLen(pe, out.rva_ringbuf_accum64);
    out.near_gauss_mul_leaf    = ComputeSafeHookLen(pe, out.rva_gauss_mul_leaf);
    out.near_airbase_count_sum = ComputeSafeHookLen(pe, out.rva_airbase_count_sum);
    out.near_state_get_mod_val = ComputeSafeHookLen(pe, out.rva_state_get_mod_val);
    out.near_state_get_res_base = ComputeSafeHookLen(pe, out.rva_state_get_res_base);
    out.near_reset_supply_work = ComputeSafeHookLen(pe, out.rva_reset_supply_work);
    out.near_reset_sparse_data = ComputeSafeHookLen(pe, out.rva_reset_sparse_data);
    out.near_md5_transform     = ComputeSafeHookLen(pe, out.rva_md5_transform);
    out.near_murmurhash3_stream = ComputeSafeHookLen(pe, out.rva_murmurhash3_stream);
    out.near_mp_send_chunk     = ComputeSafeHookLen(pe, out.rva_mp_send_chunk);
    out.near_mp_recv_chunk     = ComputeSafeHookLen(pe, out.rva_mp_recv_chunk);
    out.near_sv_formula_eval   = ComputeSafeHookLen(pe, out.rva_sv_formula_eval);
    out.near_and_trig_eval     = ComputeSafeHookLen(pe, out.rva_and_trig_eval);
    out.near_nor_trig_eval     = ComputeSafeHookLen(pe, out.rva_nor_trig_eval);
    out.near_or_trig_eval      = ComputeSafeHookLen(pe, out.rva_or_trig_eval);
    out.near_sort_render16     = ComputeSafeHookLen(pe, out.rva_sort_render16);
    out.near_get_token_str     = ComputeSafeHookLen(pe, out.rva_get_token_str);
    out.near_grow_str_table    = ComputeSafeHookLen(pe, out.rva_grow_str_table);
    out.near_flip_dir          = ComputeSafeHookLen(pe, out.rva_flip_dir);
    out.near_sup_par_reset     = ComputeSafeHookLen(pe, out.rva_sup_par_reset);
    out.near_sup_par_merge     = ComputeSafeHookLen(pe, out.rva_sup_par_merge);
    out.near_has_block_order   = ComputeSafeHookLen(pe, out.rva_has_block_order);
    for (uint32_t i = 0; i < out.find_hash_str_count; ++i) {
        out.near_find_hash_str[i] = ComputeSafeHookLen(pe, out.rva_find_hash_str[i]);
    }
    out.near_peace_apply_treaty  = ComputeSafeHookLen(pe, out.rva_peace_apply_treaty);
    out.near_peace_return_occ    = ComputeSafeHookLen(pe, out.rva_peace_return_occ);
    out.near_peace_on_actions    = ComputeSafeHookLen(pe, out.rva_peace_on_actions);
    out.near_state_return_occ    = ComputeSafeHookLen(pe, out.rva_state_return_occ);
    out.near_state_set_ctrl      = ComputeSafeHookLen(pe, out.rva_state_set_ctrl);
    out.near_enemies_rebuild_dty = ComputeSafeHookLen(pe, out.rva_enemies_rebuild_dty);
    out.near_enemies_reg_provs   = ComputeSafeHookLen(pe, out.rva_enemies_reg_provs);
    out.near_sup_par_score_accum = ComputeSafeHookLen(pe, out.rva_sup_par_score_accum);
    out.near_state_get_res_amt   = ComputeSafeHookLen(pe, out.rva_state_get_res_amt);
    out.near_state_res_export    = ComputeSafeHookLen(pe, out.rva_state_res_export);
    out.near_fixed_sqrt_wrap     = ComputeSafeHookLen(pe, out.rva_fixed_sqrt_wrap);
    out.near_map_get_dist        = ComputeSafeHookLen(pe, out.rva_map_get_dist);
    out.near_sup_score_emplace16 = ComputeSafeHookLen(pe, out.rva_sup_score_emplace16);
    out.near_heap32_sift_down    = ComputeSafeHookLen(pe, out.rva_heap32_sift_down);
    out.near_can_pass_state_own  = ComputeSafeHookLen(pe, out.rva_can_pass_state_own);
    out.near_can_naval_sup_adj   = ComputeSafeHookLen(pe, out.rva_can_naval_sup_adj);
    out.near_is_allied_slow      = ComputeSafeHookLen(pe, out.rva_is_allied_slow);
    out.near_weather_hourly      = ComputeSafeHookLen(pe, out.rva_weather_hourly_math);
    out.near_sup_unit_weight     = ComputeSafeHookLen(pe, out.rva_sup_unit_weight);
    out.near_sup_prov_collect    = ComputeSafeHookLen(pe, out.rva_sup_prov_collect);
    out.near_air_wing_flag_sum   = ComputeSafeHookLen(pe, out.rva_air_wing_flag_sum);
    out.near_entity_dirty_check  = ComputeSafeHookLen(pe, out.rva_entity_dirty_check);
    out.near_burning_toggle      = ComputeSafeHookLen(pe, out.rva_burning_toggle);
    out.near_varmap_get_var      = ComputeSafeHookLen(pe, out.rva_varmap_get_var);
    out.near_varmap_has_var      = ComputeSafeHookLen(pe, out.rva_varmap_has_var);
    out.near_rh160_try_emplace   = ComputeSafeHookLen(pe, out.rva_rh160_try_emplace);
    out.near_gmap_update         = ComputeSafeHookLen(pe, out.rva_gmap_update);
    out.near_trade_eligible_scan = ComputeSafeHookLen(pe, out.rva_trade_eligible_scan);
    out.near_bldg_health_ratio   = ComputeSafeHookLen(pe, out.rva_bldg_health_ratio);
    out.near_entity_anim_update  = ComputeSafeHookLen(pe, out.rva_entity_anim_update);
    out.near_str_hashmap_find    = ComputeSafeHookLen(pe, out.rva_str_hashmap_find);
    out.near_update_naval_zones     = ComputeSafeHookLen(pe, out.rva_update_naval_zones);
    out.near_rail_river_dijk        = ComputeSafeHookLen(pe, out.rva_rail_river_dijk);
    out.near_supply_prov_range_dtor = ComputeSafeHookLen(pe, out.rva_supply_prov_range_dtor);
    out.near_supply_obj_e8_dtor     = ComputeSafeHookLen(pe, out.rva_supply_obj_e8_dtor);
    out.near_supply_obj_60_dtor     = ComputeSafeHookLen(pe, out.rva_supply_obj_60_dtor);
    out.near_gs_find_int32_arr      = ComputeSafeHookLen(pe, out.rva_gs_find_int32_arr);
    out.near_rh24_pair64_find       = ComputeSafeHookLen(pe, out.rva_rh24_pair64_find);
    out.near_clear_ctry_slot_f0     = ComputeSafeHookLen(pe, out.rva_clear_ctry_slot_f0);
    for (uint32_t i = 0; i < out.find_obj_by_id8_count && i < ResolvedSigs::kMaxFindObjById8Sites; ++i) {
        out.near_find_obj_by_id8[i] = ComputeSafeHookLen(pe, out.rva_find_obj_by_id8[i]);
    }
    out.near_trigger_is_valid       = ComputeSafeHookLen(pe, out.rva_trigger_is_valid);
    out.near_acquire_temp_varmap    = ComputeSafeHookLen(pe, out.rva_acquire_temp_varmap);
    out.near_sorted_equip_ratio16   = ComputeSafeHookLen(pe, out.rva_sorted_equip_ratio16);
    out.near_sorted_equip_ratio24   = ComputeSafeHookLen(pe, out.rva_sorted_equip_ratio24);
    out.near_decision_visible       = ComputeSafeHookLen(pe, out.rva_decision_visible);
    out.near_has_war_between_provs  = ComputeSafeHookLen(pe, out.rva_has_war_between_provs);
    out.near_subunit_matches_list   = ComputeSafeHookLen(pe, out.rva_subunit_matches_list);
    out.near_sv_guard_ctor          = ComputeSafeHookLen(pe, out.rva_sv_guard_ctor);
    out.near_sv_guard_dtor          = ComputeSafeHookLen(pe, out.rva_sv_guard_dtor);
    out.near_decision_available     = ComputeSafeHookLen(pe, out.rva_decision_available);
    out.near_supply_max_prov_val    = ComputeSafeHookLen(pe, out.rva_supply_max_prov_val);
    out.near_update_front_flags     = ComputeSafeHookLen(pe, out.rva_update_front_flags);
    out.near_delete_2d_object       = ComputeSafeHookLen(pe, out.rva_delete_2d_object);
    out.near_remove_ptr_arr         = ComputeSafeHookLen(pe, out.rva_remove_ptr_arr);
    out.near_any_ctry_rel_state2    = ComputeSafeHookLen(pe, out.rva_any_ctry_rel_state2);
    out.near_get_prov_edge_target   = ComputeSafeHookLen(pe, out.rva_get_prov_edge_target);
    out.near_find_sorted_entry12    = ComputeSafeHookLen(pe, out.rva_find_sorted_entry12);
    out.near_get_or_load_shader     = ComputeSafeHookLen(pe, out.rva_get_or_load_shader);
    out.near_open_texture_file      = ComputeSafeHookLen(pe, out.rva_open_texture_file);
    out.near_update_2d_tree         = ComputeSafeHookLen(pe, out.rva_update_2d_tree);
    out.near_mp_send_chunks         = ComputeSafeHookLen(pe, out.rva_mp_send_chunks);
    out.near_mp_on_chunk_rx         = ComputeSafeHookLen(pe, out.rva_mp_on_chunk_rx);
    out.near_mp_start_transfer      = ComputeSafeHookLen(pe, out.rva_mp_start_transfer);
    out.near_mp_transfer_dtor       = ComputeSafeHookLen(pe, out.rva_mp_transfer_dtor);
    out.near_mp_steam_send_pkt      = ComputeSafeHookLen(pe, out.rva_mp_steam_send_pkt);
    out.near_locked_remove_ptr      = ComputeSafeHookLen(pe, out.rva_locked_remove_ptr);
    out.near_effect_execute         = ComputeSafeHookLen(pe, out.rva_effect_execute);
    out.near_effect_list_exec       = ComputeSafeHookLen(pe, out.rva_effect_list_exec);
    out.near_build_var_name         = ComputeSafeHookLen(pe, out.rva_build_var_name);
    out.near_is_in_array_trig       = ComputeSafeHookLen(pe, out.rva_is_in_array_trig);
    out.near_cgui_cleanup           = ComputeSafeHookLen(pe, out.rva_cgui_cleanup);
    out.near_equip_is_all_zero      = ComputeSafeHookLen(pe, out.rva_equip_is_all_zero);
    out.near_equip_get_amount       = ComputeSafeHookLen(pe, out.rva_equip_get_amount);
    out.near_order_get_root         = ComputeSafeHookLen(pe, out.rva_order_get_root);
    out.near_order_get_parent       = ComputeSafeHookLen(pe, out.rva_order_get_parent);
    out.near_order_find_owner       = ComputeSafeHookLen(pe, out.rva_order_find_owner);
    out.near_accum_subunit_stats    = ComputeSafeHookLen(pe, out.rva_accum_subunit_stats);
    out.near_tshare_v16             = ComputeSafeHookLen(pe, out.rva_tshare_v16);
    out.near_railway_astar          = ComputeSafeHookLen(pe, out.rva_railway_astar);
    out.near_parfor_ai_update       = ComputeSafeHookLen(pe, out.rva_parfor_ai_update);
    out.near_lambda_ai_update       = ComputeSafeHookLen(pe, out.rva_lambda_ai_update);
    out.near_parfor_ctry_hourly     = ComputeSafeHookLen(pe, out.rva_parfor_ctry_hourly);
    out.near_lambda_ctry_hourly     = ComputeSafeHookLen(pe, out.rva_lambda_ctry_hourly);
    out.near_parfor_ctry_daily      = ComputeSafeHookLen(pe, out.rva_parfor_ctry_daily);
    out.near_lambda_ctry_daily      = ComputeSafeHookLen(pe, out.rva_lambda_ctry_daily);
    out.near_parfor_sup_ctry        = ComputeSafeHookLen(pe, out.rva_parfor_sup_ctry);
    out.near_lambda_sup_ctry        = ComputeSafeHookLen(pe, out.rva_lambda_sup_ctry);
    out.near_event_exec_immediate   = ComputeSafeHookLen(pe, out.rva_event_exec_immediate);
    out.near_select_event_option    = ComputeSafeHookLen(pe, out.rva_select_event_option);
    out.near_carea_add_province     = ComputeSafeHookLen(pe, out.rva_carea_add_province);
    out.near_carea_match_entries    = ComputeSafeHookLen(pe, out.rva_carea_match_entries);
    out.near_carea_has_common_pair16= ComputeSafeHookLen(pe, out.rva_carea_has_common_pair16);
    out.near_diplo_has_special_rel  = ComputeSafeHookLen(pe, out.rva_diplo_has_special_rel);
    out.near_diplo_has_access_to    = ComputeSafeHookLen(pe, out.rva_diplo_has_access_to);
    out.near_diplo_has_wargoal_action = ComputeSafeHookLen(pe, out.rva_diplo_has_wargoal_action);
    out.near_scripted_win_mgr_upd   = ComputeSafeHookLen(pe, out.rva_scripted_win_mgr_upd);
    out.near_parfor_sup_nonlocal    = ComputeSafeHookLen(pe, out.rva_parfor_sup_nonlocal);
    out.near_lambda_sup_nonlocal    = ComputeSafeHookLen(pe, out.rva_lambda_sup_nonlocal);
    out.near_parfor_ctry_daily2     = ComputeSafeHookLen(pe, out.rva_parfor_ctry_daily2);
    out.near_lambda_ctry_daily2     = ComputeSafeHookLen(pe, out.rva_lambda_ctry_daily2);
    out.near_parfor_active_ctry     = ComputeSafeHookLen(pe, out.rva_parfor_active_ctry);
    out.near_lambda_active_ctry     = ComputeSafeHookLen(pe, out.rva_lambda_active_ctry);
    out.near_parfor_trade_p2        = ComputeSafeHookLen(pe, out.rva_parfor_trade_p2);
    out.near_lambda_trade_p2        = ComputeSafeHookLen(pe, out.rva_lambda_trade_p2);
    out.near_parfor_sup_score       = ComputeSafeHookLen(pe, out.rva_parfor_sup_score);
    out.near_lambda_sup_score       = ComputeSafeHookLen(pe, out.rva_lambda_sup_score);
    out.near_parfor_sup_rail        = ComputeSafeHookLen(pe, out.rva_parfor_sup_rail);
    out.near_lambda_sup_rail        = ComputeSafeHookLen(pe, out.rva_lambda_sup_rail);
    out.near_supply_update_main     = ComputeSafeHookLen(pe, out.rva_supply_update_main);
    out.near_supply_nonlocal_route  = ComputeSafeHookLen(pe, out.rva_supply_nonlocal_route);
    out.near_rebuild_hub_rail       = ComputeSafeHookLen(pe, out.rva_rebuild_hub_rail);
    out.near_supply_hub_prov_dist   = ComputeSafeHookLen(pe, out.rva_supply_hub_prov_dist);
    out.near_supply_hub_ally_motor  = ComputeSafeHookLen(pe, out.rva_supply_hub_ally_motor);
    out.near_has_idea_trig_eval     = ComputeSafeHookLen(pe, out.rva_has_idea_trig_eval);
    out.near_flag_container_find    = ComputeSafeHookLen(pe, out.rva_flag_container_find);
    out.near_flag_container_add     = ComputeSafeHookLen(pe, out.rva_flag_container_add);
    out.near_flag_container_rem     = ComputeSafeHookLen(pe, out.rva_flag_container_rem);
    out.near_on_actions_fire        = ComputeSafeHookLen(pe, out.rva_on_actions_fire);
    out.near_foreach_scope_eff_exec = ComputeSafeHookLen(pe, out.rva_foreach_scope_eff_exec);
    out.near_update_country_trade   = ComputeSafeHookLen(pe, out.rva_update_country_trade);
    out.near_sv_get_or_create_var   = ComputeSafeHookLen(pe, out.rva_sv_get_or_create_var);
    out.near_sv_clear_var           = ComputeSafeHookLen(pe, out.rva_sv_clear_var);
    out.near_ctry_calc_modifier     = ComputeSafeHookLen(pe, out.rva_ctry_calc_modifier);
    out.near_dyn_mod_add_to         = ComputeSafeHookLen(pe, out.rva_dyn_mod_add_to);
    out.near_mod_add_single         = ComputeSafeHookLen(pe, out.rva_mod_add_single);
    out.near_mod_clear              = ComputeSafeHookLen(pe, out.rva_mod_clear);
    out.near_mod_dtor               = ComputeSafeHookLen(pe, out.rva_mod_dtor);
    out.near_parfor_ai_update_v3    = ComputeSafeHookLen(pe, out.rva_parfor_ai_update_v3);
    out.near_lambda_ai_update_v3    = ComputeSafeHookLen(pe, out.rva_lambda_ai_update_v3);
    out.near_parfor_sup_consumer    = ComputeSafeHookLen(pe, out.rva_parfor_sup_consumer);
    out.near_lambda_sup_consumer    = ComputeSafeHookLen(pe, out.rva_lambda_sup_consumer);
    out.near_parfor_sup_prov        = ComputeSafeHookLen(pe, out.rva_parfor_sup_prov);
    out.near_lambda_sup_prov        = ComputeSafeHookLen(pe, out.rva_lambda_sup_prov);
    out.near_parfor_sup_hub         = ComputeSafeHookLen(pe, out.rva_parfor_sup_hub);
    out.near_lambda_sup_hub         = ComputeSafeHookLen(pe, out.rva_lambda_sup_hub);
    out.near_parfor_sup_ctry2       = ComputeSafeHookLen(pe, out.rva_parfor_sup_ctry2);
    out.near_lambda_sup_ctry2       = ComputeSafeHookLen(pe, out.rva_lambda_sup_ctry2);
    out.near_ai_role_template_score = ComputeSafeHookLen(pe, out.rva_ai_role_template_score);
    out.near_scripted_diplo_v34     = ComputeSafeHookLen(pe, out.rva_scripted_diplo_v34);
    out.near_scripted_diplo_v39     = ComputeSafeHookLen(pe, out.rva_scripted_diplo_v39);
    out.near_scripted_diplo_v60     = ComputeSafeHookLen(pe, out.rva_scripted_diplo_v60);
    out.near_reinforce_hourly_upd   = ComputeSafeHookLen(pe, out.rva_reinforce_hourly_upd);
    out.near_army_apply_attrition   = ComputeSafeHookLen(pe, out.rva_army_apply_attrition);
    out.near_tf_comp_subtract       = ComputeSafeHookLen(pe, out.rva_tf_comp_subtract);
    out.near_find_reinf_tf          = ComputeSafeHookLen(pe, out.rva_find_reinf_tf);
    out.near_tf_check_comp          = ComputeSafeHookLen(pe, out.rva_tf_check_comp);
    out.near_tf_get_mod_value       = ComputeSafeHookLen(pe, out.rva_tf_get_mod_value);
    out.near_render_2d_tree         = ComputeSafeHookLen(pe, out.rva_render_2d_tree);
    out.near_entity_quadtree_upd    = ComputeSafeHookLen(pe, out.rva_entity_quadtree_upd);
    out.near_decision_cat_list_upd  = ComputeSafeHookLen(pe, out.rva_decision_cat_list_upd);
    out.near_decision_cat_alert_upd = ComputeSafeHookLen(pe, out.rva_decision_cat_alert_upd);
    out.near_gather_overlay_gui     = ComputeSafeHookLen(pe, out.rva_gather_overlay_gui);
    out.near_dec_mgr_rebuild        = ComputeSafeHookLen(pe, out.rva_dec_mgr_rebuild);
    out.near_dec_mgr_clear          = ComputeSafeHookLen(pe, out.rva_dec_mgr_clear);
    out.near_dec_mgr_dtor           = ComputeSafeHookLen(pe, out.rva_dec_mgr_dtor);
    out.near_loc_find_by_hash       = ComputeSafeHookLen(pe, out.rva_loc_find_by_hash);
    out.near_loc_mutator1           = ComputeSafeHookLen(pe, out.rva_loc_mutator1);
    out.near_loc_mutator2           = ComputeSafeHookLen(pe, out.rva_loc_mutator2);
    out.near_loc_mutator3           = ComputeSafeHookLen(pe, out.rva_loc_mutator3);
    out.near_meta_trig_eval         = ComputeSafeHookLen(pe, out.rva_meta_trig_eval);
    out.near_meta_trig_tt1          = ComputeSafeHookLen(pe, out.rva_meta_trig_tt1);
    out.near_meta_trig_tt2          = ComputeSafeHookLen(pe, out.rva_meta_trig_tt2);
    out.near_meta_eff_exec          = ComputeSafeHookLen(pe, out.rva_meta_eff_exec);
    out.near_meta_eff_tt            = ComputeSafeHookLen(pe, out.rva_meta_eff_tt);

    QueryPerformanceCounter(&t1);
    out.solve_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 /
                   static_cast<double>(freq.QuadPart);

    if (out.IsCoreReady() && cache_dir && cache_dir[0]) {
        std::vector<uint32_t> rvas, offs;
        uint8_t extra[kExtraBytes]{};
        PackToVectors(out, rvas, offs, extra);
        sig_engine::RvaDiskCache::Save(dcfg, pe.timestamp, pe.size_of_image, pe.checksum,
                                       schema_hash, rvas, offs, extra, kExtraBytes);
    }

    return out.IsCoreReady();
}

} // namespace hoi4_sigs
