#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "hoi4_sigs.h"
#include "hoi4_body_contracts.h"
#include "sig_engine.h"
#include "body_contract.h"
#include "raw_aob_cache.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace hoi4_sigs {

ResolvedSigs g_sigs{};

namespace {

constexpr uint32_t kCacheMagic   = 0x34494F48u;
constexpr uint32_t kCacheVersion = 54u;
constexpr uint32_t kRvaSlotCount = 556u;
constexpr uint32_t kOffSlotCount = 35u;
constexpr uint32_t kExtraBytes   = 336u;

uint64_t ComputeSchemaHash() {
    static constexpr char kTag[] = "hoi4_pwch_kswi_jzmc_sfold_v54_wavee6_20261218";
    return sig_engine::Fnv1a64(kTag, sizeof(kTag) - 1);
}

void ApplyBodyContracts(const sig_engine::PeView& pe,
                        ResolvedSigs& out,
                        uint8_t mode_raw) noexcept {
    out.body_contracts_checked = 0u;
    out.body_contracts_slept   = 0u;
    out.body_contract_slept_names[0] = '\0';
    if (mode_raw == 0u) return;
    const auto mode = (mode_raw >= 2u) ? sig_engine::BodyContractMode::kStrictBody
                                       : sig_engine::BodyContractMode::kStructDispSafe;
    size_t name_pos = 0u;
    auto check_slot = [&](const char* name, uint32_t rva, uint8_t& near_len,
                          uint64_t dh1, uint64_t dh2, uint64_t bh1, uint64_t bh2) noexcept {
        if (!rva || near_len < 5u || (dh1 == 0ULL && bh1 == 0ULL)) return;
        ++out.body_contracts_checked;
        sig_engine::BodyContractEntry spec{name, 0u, dh1, dh2, bh1, bh2};
        if (!sig_engine::VerifyBodyContract(pe, rva, spec, mode)) {
            near_len = 0u;
            ++out.body_contracts_slept;
            sig_engine::AppendSleptContractName(
                out.body_contract_slept_names, sizeof(out.body_contract_slept_names), name_pos, name);
        }
    };
#define HOI4_CHECK_CONTRACT(nm, rf, nf, dh1, dh2, bh1, bh2) \
    check_slot(nm, out.rf, out.nf, dh1, dh2, bh1, bh2);
    HOI4_BODY_CONTRACT_SLOTS(HOI4_CHECK_CONTRACT)
#undef HOI4_CHECK_CONTRACT
}

using sig_engine::ResolveRootFunctionRva;
using sig_engine::ResolveUniqueStringFn;
using sig_engine::ComputeSafeHookLen;
using sig_engine::ForEachCallTo;
using sig_engine::ForEachDataXrefTo;
using sig_engine::FastForEachRaw;
using sig_engine::FastFindUniqueRaw;
using sig_engine::ParallelRawAobCache;

bool IsDataVirtualRva(const sig_engine::PeView& pe, int64_t rva, uint32_t sz = 8) {
    return rva >= static_cast<int64_t>(pe.data.va) &&
           rva + sz <= static_cast<int64_t>(pe.data.va) + static_cast<int64_t>(pe.data.vsize);
}

template <typename Fn>
void ForEachDecodedDirectCall(const sig_engine::PeView& pe,
                              uint32_t base_rva,
                              const uint8_t* p,
                              uint32_t limit,
                              uint32_t min_off,
                              uint32_t min_target_len,
                              Fn&& cb) {
    if (!p || limit < 5u) return;
    for (uint32_t off = 0u, step = 0u; off < limit; off += step) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + off, limit - off);
        if (ins.len == 0u) break;
        step = ins.len;
        if (off >= min_off && ins.is_direct_call_rel32 && ins.len == 5u) {
            const int64_t dst = static_cast<int64_t>(base_rva + off + ins.len) + ins.rel32;
            if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) {
                const uint32_t target = static_cast<uint32_t>(dst);
                if (min_target_len == 0u || pe.IsTextRva(target, min_target_len)) {
                    if (!cb(off, target)) break;
                }
            }
        }
    }
}

template <typename Fn>
void ForEachCallOrJmpTo(const sig_engine::PeView& pe, uint32_t target_rva, Fn&& cb) {
    if (!target_rva || !pe.text.ptr) return;
    if (pe.code_index) {
        const auto [lo, hi] = pe.code_index->FindRipXrefs(target_rva);
        for (const auto* it = lo; it != hi; ++it) {
            if ((it->kind == sig_engine::kRipXrefCall || it->kind == sig_engine::kRipXrefJmp) &&
                pe.IsTextRva(it->insn_rva, 5u)) {
                if (!cb(it->insn_rva)) break;
            }
        }
        return;
    }
    for (const auto& fn : pe.pdata_fns) {
        if (fn.end_rva <= fn.begin_rva || !pe.IsTextRva(fn.begin_rva, fn.end_rva - fn.begin_rva)) continue;
        const uint32_t sz = fn.end_rva - fn.begin_rva;
        const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
        if (!p) continue;
        bool stop = false;
        for (uint32_t off = 0u, step = 0u; off < sz; off += step) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + off, sz - off);
            if (ins.len == 0u) break;
            step = ins.len;
            if ((ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32) &&
                static_cast<int64_t>(fn.begin_rva + off + ins.len) + ins.rel32 == static_cast<int64_t>(target_rva)) {
                if (!cb(fn.begin_rva + off)) { stop = true; break; }
            }
        }
        if (stop) break;
    }
}

template <typename Fn>
void ForEachImm32InText(const sig_engine::PeView& pe, uint32_t imm32, Fn&& cb) {
    if (!pe.text.ptr) return;
    if (pe.code_index) {
        const auto [lo, hi] = pe.code_index->FindImm32Refs(imm32);
        for (const auto* it = lo; it != hi; ++it) {
            if (pe.IsTextRva(it->insn_rva, 5u)) {
                if (!cb(it->insn_rva)) break;
            }
        }
        return;
    }
    std::vector<std::vector<sig_engine::Imm32Hit>> ihits;
    sig_engine::BatchFindImm32InText(pe, &imm32, 1u, ihits, 65536u);
    if (!ihits.empty()) {
        for (const auto& h : ihits[0]) {
            if (pe.IsTextRva(h.insn_rva, 5u)) {
                if (!cb(h.insn_rva)) break;
            }
        }
    }
}

thread_local uint32_t tl_aw_rescued = 0u;

thread_local ParallelRawAobCache* tl_aob_cache   = nullptr;
thread_local bool                 tl_aob_collect = false;

struct ScopedAobCache {
    ParallelRawAobCache* prev_cache;
    bool                 prev_collect;
    ScopedAobCache(ParallelRawAobCache* c, bool collect) noexcept
        : prev_cache(tl_aob_cache), prev_collect(tl_aob_collect) {
        tl_aob_cache   = c;
        tl_aob_collect = collect;
    }
    ~ScopedAobCache() noexcept {
        tl_aob_cache   = prev_cache;
        tl_aob_collect = prev_collect;
    }
};

uint32_t FindUniqueRawText(const sig_engine::PeView& pe, const uint8_t* pat, size_t plen) {
    if (!pe.text.ptr || !pat || plen == 0u || plen > pe.text.SpanSize()) return 0u;
    if (tl_aob_cache) {
        if (tl_aob_collect) {
            tl_aob_cache->Add(pat, nullptr, plen, false);
            return 0u;
        }
        uint32_t r = 0u;
        if (tl_aob_cache->LookupUnique(pat, nullptr, plen, r)) return r;
    }
    return FastFindUniqueRaw(pe, pat, nullptr, plen, true, &tl_aw_rescued);
}

uint32_t FindUniqueRawFn(const sig_engine::PeView& pe, const uint8_t* pat, size_t plen) {
    if (!pe.text.ptr || !pat || plen == 0u || plen > pe.text.SpanSize()) return 0u;
    if (tl_aob_cache) {
        if (tl_aob_collect) {
            tl_aob_cache->Add(pat, nullptr, plen, true);
            return 0u;
        }
        if (const auto* hits = tl_aob_cache->LookupAll(pat, nullptr, plen)) {
            uint32_t hit_fn = 0u;
            for (uint32_t rva : *hits) {
                const uint32_t fn = ResolveRootFunctionRva(pe, rva);
                if (!fn) continue;
                if (!hit_fn) hit_fn = fn;
                else if (hit_fn != fn) return 0u;
            }
            return hit_fn;
        }
    }
    uint32_t hit_fn = 0u;
    bool ambig = false;
    FastForEachRaw(pe, pat, nullptr, plen, [&](uint32_t off) {
        const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + off);
        if (!fn) return true;
        if (!hit_fn) hit_fn = fn;
        else if (hit_fn != fn) { ambig = true; return false; }
        return true;
    });
    if (!ambig && hit_fn == 0u) {
        bool used_fb = false;
        const uint32_t rescued = sig_engine::FindUniqueAutoWildcard(
            pe, pat, plen, nullptr, &used_fb, sig_engine::AutoWildcardScanMode::PrimaryFnRva);
        if (rescued != 0u && used_fb) {
            ++tl_aw_rescued;
            return rescued;
        }
    }
    return ambig ? 0u : hit_fn;
}

template <typename Fn>
void ForEachRawTextMatch(const sig_engine::PeView& pe,
                         const uint8_t* pat,
                         const uint8_t* mask,
                         size_t plen,
                         Fn&& cb) {
    if (!pe.text.ptr || !pat || plen == 0u || plen > pe.text.SpanSize()) return;
    if (tl_aob_cache) {
        if (tl_aob_collect) {
            tl_aob_cache->Add(pat, mask, plen, true);
            return;
        }
        if (const auto* hits = tl_aob_cache->LookupAll(pat, mask, plen)) {
            const uint32_t tv = pe.text.va;
            for (uint32_t rva : *hits) {
                if (!cb(rva - tv)) break;
            }
            return;
        }
    }
    FastForEachRaw(pe, pat, mask, plen, std::forward<Fn>(cb));
}

uint32_t ResolveCrtHeapPtr(const sig_engine::PeView& pe, uint32_t iat_heap_alloc) {
    if (!iat_heap_alloc || !pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    std::unordered_map<uint32_t, uint32_t> counts;
    ForEachDataXrefTo(pe, iat_heap_alloc, [&](uint32_t insn_rva, uint8_t) {
        if (insn_rva < tv) return true;
        const uint32_t i = insn_rva - tv;
        if (i + 6u > ts || t[i] != 0xFFu || t[i + 1u] != 0x15u) return true;
        const uint32_t back = (i >= 24u) ? (i - 24u) : 0u;
        for (uint32_t j = i; j >= back + 7u; --j) {
            const uint32_t k = j - 7u;
            if (t[k] == 0x48u && t[k + 1u] == 0x8Bu && t[k + 2u] == 0x0Du) {
                int32_t d2 = 0;
                std::memcpy(&d2, t + k + 3u, 4u);
                const int64_t data_rva = static_cast<int64_t>(tv + k) + 7 + d2;
                if (IsDataVirtualRva(pe, data_rva, 8)) {
                    counts[static_cast<uint32_t>(data_rva)]++;
                    break;
                }
            }
        }
        return true;
    });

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
    std::vector<uint32_t> cand_fns;
    auto add_cand = [&](uint32_t site_rva) {
        uint32_t b = 0, e = 0;
        if (pe.LookupFunction(site_rva, b, e) && (e - b) <= 0x400u) {
            if (std::find(cand_fns.begin(), cand_fns.end(), b) == cand_fns.end()) {
                cand_fns.push_back(b);
            }
        }
    };

    ForEachDataXrefTo(pe, iat_switch, [&](uint32_t insn_rva, uint8_t) {
        if (insn_rva < tv) return true;
        const uint32_t i = insn_rva - tv;
        if (i + 7u <= ts && t[i] == 0x48u && t[i + 1u] == 0xFFu && t[i + 2u] == 0x25u) {
            thunks.push_back(insn_rva);
        } else if (i + 6u <= ts && t[i] == 0xFFu && t[i + 1u] == 0x25u) {
            thunks.push_back(insn_rva);
        } else if (i + 6u <= ts && t[i] == 0xFFu && t[i + 1u] == 0x15u) {
            add_cand(insn_rva);
        }
        return true;
    });

    for (uint32_t tk : thunks) {
        ForEachCallTo(pe, tk, [&](uint32_t call_rva) {
            add_cand(call_rva);
            return true;
        });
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
    uint32_t caller_fn = 0;
    bool ambig = false;
    ForEachCallTo(pe, target_rva, [&](uint32_t call_rva) {
        uint32_t b = 0, e = 0;
        if (pe.LookupFunction(call_rva, b, e)) {
            if (caller_fn == 0) caller_fn = b;
            else if (caller_fn != b) { ambig = true; return false; }
        }
        return true;
    });
    return ambig ? 0u : caller_fn;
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
    bool ambig = false;

    ForEachImm32InText(pe, 0x000186A0u, [&](uint32_t hit_rva) {
        if (hit_rva < tv + 0x60u) return true;
        const uint32_t i = hit_rva - tv;
        if (i + 10u > ts) return true;
        if (t[i] != 0xB9u || t[i + 1u] != 0xA0u || t[i + 2u] != 0x86u || t[i + 3u] != 0x01u || t[i + 4u] != 0x00u) {
            return true;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, hit_rva);
        if (!root || hit_rva - root > 0x110u) return true;

        const uint8_t* fn = pe.RvaToPtr(root, 0x110u);
        if (!fn) return true;
        const uint32_t span = hit_rva - root;

        bool has_bsearch = false, has_cmovb = false, has_stride78 = false;
        for (uint32_t k = 0; k + 4 <= span; ++k) {
            if (fn[k] == 0x49 && fn[k + 1] == 0xD1 && fn[k + 2] == 0xE9) has_bsearch = true;
            if (fn[k] == 0x48 && fn[k + 1] == 0x0F && fn[k + 2] == 0x42) has_cmovb = true;
            if ((fn[k] == 0x4C || fn[k] == 0x48) && fn[k + 1] == 0x6B && fn[k + 3] == 0x78) has_stride78 = true;
        }
        if (!has_bsearch || !has_cmovb || !has_stride78) return true;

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
        if (db_ptr == 0 || dlc_ptr == 0) return true;

        if (matched_fn != 0 && matched_fn != root) { ambig = true; return false; }
        matched_fn  = root;
        matched_db  = db_ptr;
        matched_dlc = dlc_ptr;
        return true;
    });
    if (ambig) return 0;

    out_mod_def_db_ptr  = matched_db;
    out_dlc_mask_fn_ptr = matched_dlc;
    return matched_fn;
}

uint32_t ResolveVarMapFind(const sig_engine::PeView& pe) {
    const uint32_t scope_fn = ResolveUniqueStringFn(pe, " was not found in country scope ", 33, false);
    if (!scope_fn) return 0;

    uint32_t sb = 0, se = 0;
    if (!pe.LookupFunction(scope_fn, sb, se)) return 0;

    auto collect_callees = [&](uint32_t fn_b, uint32_t fn_e, std::vector<uint32_t>& out) {
        const uint8_t* p = pe.RvaToPtr(fn_b, fn_e - fn_b);
        if (!p) return;
        const uint32_t sz = fn_e - fn_b;
        ForEachDecodedDirectCall(pe, fn_b, p, sz, 0u, 16u, [&](uint32_t, uint32_t dst) {
            uint32_t cb = 0, ce = 0;
            if (pe.LookupFunction(dst, cb, ce) && cb == dst) {
                if (std::find(out.begin(), out.end(), cb) == out.end()) out.push_back(cb);
            }
            return true;
        });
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

uint32_t ResolveArrayInsert8Sites(const sig_engine::PeView& pe,
                                  uint32_t out_rvas[kMaxArrayInsertSites]) {
    std::memset(out_rvas, 0, sizeof(uint32_t) * kMaxArrayInsertSites);
    if (!pe.text.ptr) return 0;

    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kSubR10_8[] = { 0x49u, 0x83u, 0xEAu, 0x08u };

    uint32_t count = 0;
    ForEachRawTextMatch(pe, kSubR10_8, nullptr, sizeof(kSubR10_8), [&](uint32_t i) {
        if (i + 36u > ts) return true;
        bool has_hi_dword = false;
        for (uint32_t j = 4; j + 4 <= 32; ++j) {
            if (t[i + j] == 0x41 && t[i + j + 1] == 0x8B && t[i + j + 2] == 0x42 && t[i + j + 3] == 0x04) {
                has_hi_dword = true;
                break;
            }
        }
        if (!has_hi_dword) return true;

        const uint32_t hit_rva = tv + i;
        const uint32_t root = ResolveRootFunctionRva(pe, hit_rva);
        if (!root || hit_rva - root > 0x260u) return true;

        for (uint32_t k = 0; k < count; ++k) {
            if (out_rvas[k] == root) return true;
        }

        const uint8_t* p = pe.RvaToPtr(root, 0x30u);
        if (!p) return true;

        bool has_sz = false, has_cap = false, has_cmp = false;
        for (uint32_t k = 0; k + 4 <= 0x28u; ++k) {
            if (p[k] == 0x48 && p[k + 1] == 0x63 && p[k + 2] == 0x41 && p[k + 3] == 0x0C) has_sz = true;
            if (p[k] == 0x8B && p[k + 1] == 0x49 && p[k + 2] == 0x08) has_cap = true;
            if (p[k] == 0x3B && p[k + 1] == 0xC1) has_cmp = true;
        }
        if (!has_sz || !has_cap || !has_cmp) return true;

        if (count < kMaxArrayInsertSites) {
            out_rvas[count++] = root;
        }
        return true;
    });
    return count;
}

uint32_t ResolveWorkerTryPop(const sig_engine::PeView& pe, uint32_t rva_worker_entry) {
    if (!rva_worker_entry) return 0;
    uint32_t wb = 0, we = 0;
    if (!pe.LookupFunction(rva_worker_entry, wb, we)) return 0;
    const uint8_t* wp = pe.RvaToPtr(wb, std::min<uint32_t>(we - wb, 0x80u));
    if (!wp) return 0;

    uint32_t worker_loop = 0;
    const uint32_t scan_w = std::min<uint32_t>(we - wb, 0x80u);
    ForEachDecodedDirectCall(pe, wb, wp, scan_w, 0u, 0x100u, [&](uint32_t, uint32_t dst) {
        uint32_t lb = 0, le = 0;
        if (!pe.LookupFunction(dst, lb, le) || lb != dst) return true;
        const uint8_t* lp = pe.RvaToPtr(lb, le - lb);
        if (!lp) return true;
        for (uint32_t k = 0; k + 5 <= (le - lb); ++k) {
            if (lp[k] == 0xF0 && lp[k + 1] == 0x0F && lp[k + 2] == 0xC1 && lp[k + 3] == 0x43 && lp[k + 4] == 0x40) {
                worker_loop = lb;
                break;
            }
        }
        return worker_loop == 0;
    });
    if (!worker_loop) return 0;

    uint32_t lb = 0, le = 0;
    if (!pe.LookupFunction(worker_loop, lb, le)) return 0;
    const uint8_t* lp = pe.RvaToPtr(lb, le - lb);
    if (!lp) return 0;
    const uint32_t lsz = le - lb;

    uint32_t matched = 0;
    bool ambig = false;
    ForEachDecodedDirectCall(pe, lb, lp, lsz, 0u, 0x100u, [&](uint32_t, uint32_t dst) {
        uint32_t tb = 0, te = 0;
        if (!pe.LookupFunction(dst, tb, te) || tb != dst) return true;
        const uint8_t* tp = pe.RvaToPtr(tb, te - tb);
        if (!tp) return true;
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
            if (matched != 0 && matched != tb) { ambig = true; return false; }
            matched = tb;
        }
        return true;
    });
    return ambig ? 0u : matched;
}

uint32_t ResolveSupplyHeapSiftDown(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kCmpAnchor[] = { 0x0Fu, 0xB6u, 0x4Au, 0x1Eu, 0x80u, 0xE1u, 0x01u };

    uint32_t cmp_fn = 0;
    bool ambig_cmp = false;
    ForEachRawTextMatch(pe, kCmpAnchor, nullptr, sizeof(kCmpAnchor), [&](uint32_t i) {
        if (i + 0x60u > ts) return true;
        bool has_1d = false, has_shr5 = false;
        for (uint32_t j = 7; j + 4 <= 0x60; ++j) {
            if (t[i + j] == 0x0F && t[i + j + 1] == 0xB6 && t[i + j + 2] == 0x42 && t[i + j + 3] == 0x1D) has_1d = true;
            if (t[i + j] == 0x41 && t[i + j + 1] == 0xC0 && t[i + j + 2] == 0xEA && t[i + j + 3] == 0x05) has_shr5 = true;
        }
        if (!has_1d || !has_shr5) return true;
        uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) {
            for (uint32_t back = 1; back <= 16 && back <= i; ++back) {
                if (t[i - back] == 0xCC || t[i - back] == 0xC3) {
                    root = tv + i - back + 1;
                    break;
                }
            }
        }
        if (!root) return true;
        if (cmp_fn != 0 && cmp_fn != root) { ambig_cmp = true; return false; }
        cmp_fn = root;
        return true;
    });
    if (ambig_cmp || !cmp_fn) return 0;

    uint32_t sift_fn = 0;
    bool ambig_sift = false;
    ForEachCallTo(pe, cmp_fn, [&](uint32_t call_rva) {
        const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
        if (!root || root == sift_fn) return true;
        const uint8_t* p = pe.RvaToPtr(root, 0x20u);
        if (!p) return true;
        bool has_2x_plus1 = false;
        for (uint32_t k = 0; k + 7 <= 0x20u; ++k) {
            if (p[k] == 0x8D && p[k + 1] == 0x34 && p[k + 2] == 0x55 &&
                p[k + 3] == 0x01 && p[k + 4] == 0x00 && p[k + 5] == 0x00 && p[k + 6] == 0x00) {
                has_2x_plus1 = true;
                break;
            }
        }
        if (!has_2x_plus1) return true;
        if (sift_fn != 0 && sift_fn != root) { ambig_sift = true; return false; }
        sift_fn = root;
        return true;
    });
    return ambig_sift ? 0u : sift_fn;
}

uint32_t ResolveStrategicAirHourlyUpdate(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = { 0x42u, 0x80u, 0xBCu, 0x20u, 0x9Au, 0x00u, 0x00u, 0x00u, 0x00u };

    uint32_t matched = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root || (tv + i - root) > 0x100u) return true;
        const uint8_t* p = pe.RvaToPtr(root, 0x100u);
        if (!p) return true;
        bool has_xadd = false;
        for (uint32_t k = 0; k + 4 <= 0x40u; ++k) {
            if (p[k] == 0xF0 && p[k + 1] == 0x0F && p[k + 2] == 0xC1 && p[k + 3] == 0x19) {
                has_xadd = true;
                break;
            }
        }
        if (!has_xadd) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        return true;
    });
    return ambig ? 0u : matched;
}

uint32_t ResolveSupplyHeapSiftDown2(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kCmpAnchor[] = { 0x0Fu, 0xB6u, 0x4Au, 0x1Eu, 0x80u, 0xE1u, 0x01u };

    uint32_t cmp_fn = 0;
    bool ambig_cmp = false;
    ForEachRawTextMatch(pe, kCmpAnchor, nullptr, sizeof(kCmpAnchor), [&](uint32_t i) {
        if (i + 0x60u > ts) return true;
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
        if (pos_1d < 0 || pos_cmp0 < 0 || pos_1d >= pos_cmp0) return true;
        uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) {
            for (uint32_t back = 1; back <= 16 && back <= i; ++back) {
                if (t[i - back] == 0xCC || t[i - back] == 0xC3) {
                    root = tv + i - back + 1;
                    break;
                }
            }
        }
        if (!root) return true;
        if (cmp_fn != 0 && cmp_fn != root) { ambig_cmp = true; return false; }
        cmp_fn = root;
        return true;
    });
    if (ambig_cmp || !cmp_fn) return 0;

    uint32_t sift_fn = 0;
    bool ambig_sift = false;
    ForEachCallTo(pe, cmp_fn, [&](uint32_t call_rva) {
        const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
        if (!root || root == sift_fn) return true;
        const uint8_t* p = pe.RvaToPtr(root, 0x20u);
        if (!p) return true;
        bool has_2x_plus1 = false;
        for (uint32_t k = 0; k + 7 <= 0x20u; ++k) {
            if (p[k] == 0x8D && p[k + 1] == 0x34 && p[k + 2] == 0x55 &&
                p[k + 3] == 0x01 && p[k + 4] == 0x00 && p[k + 5] == 0x00 && p[k + 6] == 0x00) {
                has_2x_plus1 = true;
                break;
            }
        }
        if (!has_2x_plus1) return true;
        if (sift_fn != 0 && sift_fn != root) { ambig_sift = true; return false; }
        sift_fn = root;
        return true;
    });
    return ambig_sift ? 0u : sift_fn;
}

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
    static constexpr uint8_t kAnchor[] = { 0xC7u, 0x04u, 0x88u, 0xFFu, 0xFFu, 0xFFu, 0xFFu };

    uint32_t sparse_fn = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i + 0x20u > ts) return true;
        bool has_c8 = false;
        for (uint32_t j = 7; j + 7 <= 0x20; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x8B && t[i + j + 2] == 0x87 &&
                t[i + j + 3] == 0xC8 && t[i + j + 4] == 0x00 && t[i + j + 5] == 0x00 && t[i + j + 6] == 0x00) {
                has_c8 = true;
                break;
            }
        }
        if (!has_c8) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (sparse_fn != 0 && sparse_fn != root) { ambig = true; return false; }
        sparse_fn = root;
        return true;
    });
    if (ambig || !sparse_fn) return 0;

    const uint8_t* sp = pe.RvaToPtr(sparse_fn, 0x100u);
    if (!sp) return sparse_fn;
    uint32_t tag_fn = 0;
    ForEachDecodedDirectCall(pe, sparse_fn, sp, 0x60u, 0x30u, 0x80u, [&](uint32_t, uint32_t dst) {
        tag_fn = dst;
        return false;
    });
    if (!tag_fn) return sparse_fn;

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
    ForEachCallTo(pe, rva_tag_get_index, [&](uint32_t call_rva) {
        if (call_rva < tv) return true;
        const uint32_t i = call_rva - tv;
        if (i + 0x24u > ts) return true;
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
        if (off < 0x100u || off > 0x2000u) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
        if (!root) return true;
        uint32_t fb = 0, fe = 0;
        if (!pe.LookupFunction(root, fb, fe) || (fe - fb) > 0x180u) return true;
        for (const auto& c : cands) if (c.fn == root) return true;
        cands.push_back({root, off, 0});
        return true;
    });
    if (cands.empty()) return 0;
    if (cands.size() > 1) {
        for (auto& c : cands) {
            ForEachCallTo(pe, c.fn, [&](uint32_t) {
                ++c.callers;
                return true;
            });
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

uint32_t ResolveVarMapWritePair(const sig_engine::PeView& pe, uint32_t& out_try_emplace) {
    out_try_emplace = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;

    uint32_t get_or_ins = 0;
    bool ambig = false;
    ForEachImm32InText(pe, 0x811C9DC5u, [&](uint32_t hit_rva) {
        if (hit_rva < tv + 0x18u) return true;
        const uint32_t i = hit_rva - tv;
        if (i + 0x50u > ts) return true;
        if (t[i] != 0x41 || t[i + 1] != 0xB8 || t[i + 2] != 0xC5 ||
            t[i + 3] != 0x9D || t[i + 4] != 0x1C || t[i + 5] != 0x81) return true;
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
        if (!has_c1_10 || !has_c0_28) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, hit_rva);
        if (!root) return true;
        if (get_or_ins != 0 && get_or_ins != root) { ambig = true; return false; }
        get_or_ins = root;
        return true;
    });
    if (ambig || !get_or_ins) return 0;

    const uint8_t* p = pe.RvaToPtr(get_or_ins, 0x60u);
    if (!p) return get_or_ins;
    ForEachDecodedDirectCall(pe, get_or_ins, p, 0x58u, 0x30u, 0x200u, [&](uint32_t, uint32_t dst) {
        out_try_emplace = dst;
        return false;
    });
    return get_or_ins;
}

uint32_t ResolveFrustumCull(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = { 0x0Fu, 0xB6u, 0x89u, 0x61u, 0x17u, 0x00u, 0x00u };

    uint32_t matched = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i < 0x200u) return true;
        bool has_cam_flag = false;
        for (uint32_t b = 7; b <= 0x200; ++b) {
            if (t[i - b] == 0x80 && t[i - b + 1] == 0xBB && t[i - b + 2] == 0xF8 &&
                t[i - b + 3] == 0x06 && t[i - b + 4] == 0x00 && t[i - b + 5] == 0x00 && t[i - b + 6] == 0x00) {
                has_cam_flag = true;
                break;
            }
        }
        if (!has_cam_flag) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        return true;
    });
    return ambig ? 0u : matched;
}

uint32_t ResolveSparseIndexedLookup(const sig_engine::PeView& pe) {
    static constexpr uint8_t kAnchor[] = { 0x48u, 0x69u, 0xC0u, 0xD8u, 0x00u, 0x00u, 0x00u, 0x48u, 0x03u, 0x41u, 0x18u };
    return FindUniqueRawFn(pe, kAnchor, sizeof(kAnchor));
}

uint32_t ResolveIsAtWarWith(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = { 0x48u, 0x8Bu, 0x86u, 0x88u, 0x0Fu, 0x00u, 0x00u };

    uint32_t matched = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i + 0x40u > ts) return true;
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
        if (!has_2e8 || !has_49) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        return true;
    });
    return ambig ? 0u : matched;
}

uint32_t ResolveRelCanTrade(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = { 0x48u, 0x83u, 0xB9u, 0xF8u, 0x02u, 0x00u, 0x00u, 0x00u };

    uint32_t matched = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i + 0xA0u > ts) return true;
        bool has_260 = false, has_268 = false;
        for (uint32_t j = 8; j + 8 <= 0xA0; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x83 && t[i + j + 2] == 0xBB &&
                t[i + j + 4] == 0x02 && t[i + j + 5] == 0x00 && t[i + j + 6] == 0x00 && t[i + j + 7] == 0x00) {
                if (t[i + j + 3] == 0x60) has_260 = true;
                if (t[i + j + 3] == 0x68) has_268 = true;
            }
        }
        if (!has_260 || !has_268) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        return true;
    });
    return ambig ? 0u : matched;
}

uint32_t ResolveGaussSeries(const sig_engine::PeView& pe,
                            uint32_t& out_ga, uint32_t& out_gb, uint32_t& out_gc) {
    out_ga = out_gb = out_gc = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = { 0x48u, 0xBBu, 0x09u, 0xE1u, 0xD1u, 0xC6u, 0x11u, 0x6Bu, 0xF1u, 0x29u };

    uint32_t fn = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i + 0x40u > ts) return true;
        bool has_sub = false;
        for (uint32_t j = 10; j + 7 <= 0x40; ++j) {
            if (t[i + j] == 0x48 && t[i + j + 1] == 0x81 && t[i + j + 2] == 0xE9 &&
                t[i + j + 3] == 0xA0 && t[i + j + 4] == 0x86 && t[i + j + 5] == 0x01 && t[i + j + 6] == 0x00) {
                has_sub = true;
                break;
            }
        }
        if (!has_sub) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (fn != 0 && fn != root) { ambig = true; return false; }
        fn = root;
        return true;
    });
    if (ambig || !fn) return 0;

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

uint32_t ResolveScoreEval(const sig_engine::PeView& pe, uint32_t& out_day, uint32_t& out_mul) {
    out_day = out_mul = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = { 0x48u, 0xC7u, 0xC2u, 0x60u, 0x79u, 0xFEu, 0xFFu };

    uint32_t fn = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i < 0x90u || i + 10u > ts) return true;
        bool has_magic = false;
        for (uint32_t b = 10; b <= 0x90; ++b) {
            if (t[i - b] == 0x48 && t[i - b + 1] == 0xBD && t[i - b + 2] == 0x09 && t[i - b + 3] == 0xE1 &&
                t[i - b + 4] == 0xD1 && t[i - b + 5] == 0xC6 && t[i - b + 6] == 0x11 && t[i - b + 7] == 0x6B &&
                t[i - b + 8] == 0xF1 && t[i - b + 9] == 0x29) {
                has_magic = true;
                break;
            }
        }
        if (!has_magic) return true;
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (fn != 0 && fn != root) { ambig = true; return false; }
        fn = root;
        return true;
    });
    if (ambig || !fn) return 0;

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

    for (uint32_t i = 0, step = 0; i < fsz; i += step) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + i, fsz - i);
        if (ins.len == 0u) break;
        step = ins.len;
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
        if (!out.rva_rh12_try_emplace && i + 9 <= fsz &&
            fp[i] == 0x49 && fp[i + 1] == 0x8D && fp[i + 2] == 0x4E && fp[i + 3] == 0x20 && fp[i + 4] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, fp + i + 5, 4);
            const int64_t dst = static_cast<int64_t>(fb + i + 4) + 5 + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x80u)) {
                out.rva_rh12_try_emplace = static_cast<uint32_t>(dst);
            }
        }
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

        if (!ins.is_direct_call_rel32 || ins.len != 5u) continue;
        const int64_t dst = static_cast<int64_t>(fb + i + ins.len) + ins.rel32;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 0x80u)) continue;
        const uint32_t callee = static_cast<uint32_t>(dst);
        const uint8_t* cp = pe.RvaToPtr(callee, 0x80u);
        if (!cp) continue;

        if (!out.rva_rh24_try_emplace && cp[0] == 0x48 && cp[1] == 0x89 && cp[2] == 0x5C && cp[3] == 0x24 && cp[4] == 0x10) {
            bool has_18 = false, has_divss = false;
            for (uint32_t k = 0; k + 4 <= 0x80u; ++k) {
                if (cp[k] == 0x49 && cp[k + 1] == 0x83 && cp[k + 2] == 0xC3 && cp[k + 3] == 0x18) has_18 = true;
                if (cp[k] == 0xF3 && cp[k + 1] == 0x0F && cp[k + 2] == 0x5E && cp[k + 3] == 0xC8) has_divss = true;
            }
            if (has_18 && has_divss) out.rva_rh24_try_emplace = callee;
        }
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

uint32_t ResolveTree48Clear(const sig_engine::PeView& pe, uint32_t& out_op_delete) {
    out_op_delete = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = {
        0x48u, 0x8Bu, 0x39u, 0x48u, 0x8Bu, 0xF1u, 0x48u, 0x8Bu, 0x5Fu, 0x08u,
        0x80u, 0x7Bu, 0x19u, 0x00u, 0x75u
    };

    uint32_t matched = 0;
    uint32_t op_del = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i + 48u > ts) return true;
        if (t[i + 17] != 0x4C || t[i + 18] != 0x8B || t[i + 19] != 0x43 || t[i + 20] != 0x10 ||
            t[i + 21] != 0x48 || t[i + 22] != 0x8B || t[i + 23] != 0xD6 ||
            t[i + 24] != 0x48 || t[i + 25] != 0x8B || t[i + 26] != 0xCE || t[i + 27] != 0xE8 ||
            t[i + 32] != 0x48 || t[i + 33] != 0x8B || t[i + 34] != 0xCB ||
            t[i + 35] != 0xBA || t[i + 36] != 0x30 || t[i + 37] != 0x00 || t[i + 38] != 0x00 || t[i + 39] != 0x00 ||
            t[i + 40] != 0x48 || t[i + 41] != 0x8B || t[i + 42] != 0x1B || t[i + 43] != 0xE8) {
            return true;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 44, 4);
        const int64_t dst = static_cast<int64_t>(tv + i + 43) + 5 + rel;
        if (dst <= 0 || !pe.IsTextRva(static_cast<uint32_t>(dst), 5)) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        op_del = static_cast<uint32_t>(dst);
        return true;
    });
    if (ambig) return 0;
    if (matched) out_op_delete = op_del;
    return matched;
}

uint32_t ResolveSupplyMotorFactor(const sig_engine::PeView& pe, uint32_t& out_scale_ptr) {
    out_scale_ptr = 0;
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = {
        0xBBu, 0xA0u, 0x86u, 0x01u, 0x00u, 0xEBu, 0x05u,
        0xBBu, 0x50u, 0xC3u, 0x00u, 0x00u, 0x48u, 0x0Fu, 0xAFu, 0x1Du
    };

    uint32_t matched = 0;
    uint32_t scale_rva = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t i) {
        if (i + 32u > ts) return true;
        if (t[i + 20] != 0x48 || t[i + 21] != 0xB8 ||
            t[i + 22] != 0x09 || t[i + 23] != 0xE1 || t[i + 24] != 0xD1 || t[i + 25] != 0xC6 ||
            t[i + 26] != 0x11 || t[i + 27] != 0x6B || t[i + 28] != 0xF1 || t[i + 29] != 0x29 ||
            t[i + 30] != 0x48 || t[i + 31] != 0xF7) {
            return true;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        int32_t disp = 0;
        std::memcpy(&disp, t + i + 16, 4);
        const int64_t g = static_cast<int64_t>(tv + i + 12) + 8 + disp;
        if (g <= 0 || !IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        scale_rva = static_cast<uint32_t>(g);
        return true;
    });
    if (ambig) return 0;
    if (matched) out_scale_ptr = scale_rva;
    return matched;
}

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
    static constexpr uint8_t kAnchor[] = {
        0x48u, 0x8Bu, 0x4Bu, 0x10u, 0x40u, 0x0Fu, 0xB6u, 0xD7u, 0xE8u
    };

    uint32_t matched = 0;
    uint32_t match_i = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t pos) {
        if (pos < 19u) return true;
        const uint32_t i = pos - 19u;
        if (i + 0x58u > ts) return true;
        if (t[i] != 0x48 || t[i + 1] != 0x8B || t[i + 2] != 0x49 || t[i + 3] != 0x10 ||
            t[i + 4] != 0x48 || t[i + 5] != 0x85 || t[i + 6] != 0xC9 || t[i + 7] != 0x74 ||
            t[i + 9] != 0xE8 ||
            t[i + 14] != 0x40 || t[i + 15] != 0x3A || t[i + 16] != 0xC7 || t[i + 17] != 0x74 ||
            t[i + 32] != 0x40 || t[i + 33] != 0x84 || t[i + 34] != 0xFF || t[i + 35] != 0x74 ||
            t[i + 37] != 0x80 || t[i + 38] != 0x7B || t[i + 39] != 0x08 || t[i + 40] != 0x00 ||
            t[i + 41] != 0x74) {
            return true;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        match_i = i;
        return true;
    });
    if (ambig || !matched) return 0;

    int32_t rel2 = 0;
    std::memcpy(&rel2, t + match_i + 28, 4);
    const int64_t set_flag = static_cast<int64_t>(tv + match_i + 27) + 5 + rel2;
    if (set_flag <= 0 || !pe.IsTextRva(static_cast<uint32_t>(set_flag), 0x30)) return 0;

    uint32_t get_time = 0, destroy_fn = 0;
    ForEachDecodedDirectCall(pe, tv + match_i, t + match_i, 0x58u, 42u, 0x10u, [&](uint32_t, uint32_t dst) {
        if (!get_time) { get_time = dst; return true; }
        destroy_fn = dst;
        return false;
    });
    if (!get_time || !destroy_fn) return 0;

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

uint32_t ResolveUnitNeedSupplyScan(const sig_engine::PeView& pe) {
    static constexpr uint8_t kPat[] = {
        0x48u, 0x8Bu, 0x3Bu, 0x48u, 0x8Bu, 0x8Fu, 0xE0u, 0x01u, 0x00u, 0x00u,
        0x48u, 0x83u, 0xB9u, 0x38u, 0x03u, 0x00u, 0x00u, 0x00u, 0x74u, 0x10u,
        0x48u, 0x81u, 0xC1u, 0x30u, 0x01u, 0x00u, 0x00u, 0xE8u
    };
    return FindUniqueRawFn(pe, kPat, sizeof(kPat));
}

uint32_t ResolveVarMapClear(const sig_engine::PeView& pe) {
    if (!pe.text.ptr) return 0;
    const uint8_t* t = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    const uint32_t tv = pe.text.va;
    static constexpr uint8_t kAnchor[] = {
        0xC6u, 0x43u, 0x04u, 0x00u, 0xFFu, 0x4Fu, 0x20u,
        0x8Bu, 0x47u, 0x20u, 0x48u, 0x83u, 0xC3u, 0x30u
    };

    uint32_t matched = 0;
    bool ambig = false;
    ForEachRawTextMatch(pe, kAnchor, nullptr, sizeof(kAnchor), [&](uint32_t pos) {
        if (pos < 28u) return true;
        const uint32_t i = pos - 28u;
        if (i + 42u > ts) return true;
        if (t[i] != 0x8B || t[i + 1] != 0x41 || t[i + 2] != 0x20 ||
            t[i + 3] != 0x48 || t[i + 4] != 0x8B || t[i + 5] != 0xF9 ||
            t[i + 6] != 0x48 || t[i + 7] != 0x8B || t[i + 8] != 0x59 || t[i + 9] != 0x18 ||
            t[i + 10] != 0x85 || t[i + 11] != 0xC0 || t[i + 12] != 0x7E ||
            t[i + 14] != 0x80 || t[i + 15] != 0x7B || t[i + 16] != 0x04 || t[i + 17] != 0x00 ||
            t[i + 18] != 0x74 ||
            t[i + 20] != 0x48 || t[i + 21] != 0x8B || t[i + 22] != 0xCB || t[i + 23] != 0xE8) {
            return true;
        }
        const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
        if (!root) return true;
        if (matched != 0 && matched != root) { ambig = true; return false; }
        matched = root;
        return true;
    });
    return ambig ? 0u : matched;
}

uint32_t ResolveScriptedValueFormulaEval(const sig_engine::PeView& pe, uint32_t rva_sv_eval) {
    if (!rva_sv_eval) return 0;
    const uint8_t* p = pe.RvaToPtr(rva_sv_eval, 0x180u);
    if (!p) return 0;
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

    auto find_unique_pat_fn = [&](const uint8_t* pat, size_t len) -> uint32_t {
        return FindUniqueRawFn(pe, pat, len);
    };

    {
        static constexpr uint8_t kSqrtHead[] = {
            0x49, 0x83, 0xFB, 0x01, 0x7F, 0x0C, 0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00,
            0x48, 0x8B, 0xC2, 0x5B, 0xC3
        };
        uint32_t m_sqrt = 0; bool d_sqrt = false;
        ForEachRawTextMatch(pe, kSqrtHead, nullptr, sizeof(kSqrtHead), [&](uint32_t i) {
            if (i + 33u > ts) return true;
            if (t[i + 23] == 0x48 && t[i + 24] == 0xB8 && t[i + 25] == 0xFF && t[i + 26] == 0xFF &&
                t[i + 27] == 0xFF && t[i + 28] == 0xFF && t[i + 29] == 0xFF && t[i + 30] == 0xFF &&
                t[i + 31] == 0xFF && t[i + 32] == 0x7F) {
                const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
                if (root) { if (m_sqrt && m_sqrt != root) d_sqrt = true; else m_sqrt = root; }
            }
            return true;
        });
        if (!d_sqrt) out.rva_fixed_sqrt = m_sqrt;
    }

    static constexpr uint8_t kPatMemo[] = {
        0x49, 0xB8, 0x40, 0xFB, 0x20, 0xD6, 0xE2, 0x53, 0x00, 0x00,
        0x4D, 0x89, 0x46, 0x10, 0x48, 0x63, 0x8C, 0x24, 0xB0, 0x00, 0x00, 0x00,
        0x49, 0x8B, 0x45, 0x40, 0x48, 0x63, 0x14, 0x88
    };
    out.rva_supply_memo_lookup = find_unique_pat_fn(kPatMemo, sizeof(kPatMemo));

    static constexpr uint8_t kPatResize[] = {
        0x41, 0x83, 0x3E, 0x00, 0x48, 0x8B, 0xC8, 0x49, 0x8B, 0x07,
        0x4C, 0x8D, 0x0C, 0x88, 0x75, 0x2C, 0x4C, 0x63, 0xC2, 0x49, 0x8B, 0xC9,
        0x49, 0xC1, 0xE0, 0x02, 0x33, 0xD2, 0xE8
    };
    out.rva_arr4_resize = find_unique_pat_fn(kPatResize, sizeof(kPatResize));

    static constexpr uint8_t kPatRefLk[] = {
        0x49, 0x8B, 0xBD, 0xA0, 0x07, 0x00, 0x00, 0x48, 0x8D, 0x4C, 0x24, 0x38,
        0x0F, 0x57, 0xC0, 0x0F, 0x11, 0x44, 0x24, 0x38, 0x42, 0x8B, 0x04, 0x37,
        0x89, 0x44, 0x24, 0x30
    };
    out.rva_missing_ref_lookup = find_unique_pat_fn(kPatRefLk, sizeof(kPatRefLk));

    static constexpr uint8_t kPatRCalc[] = {
        0x4C, 0x8B, 0x80, 0xF8, 0x11, 0x00, 0x00, 0x4C, 0x89, 0x44, 0x24, 0x28,
        0x39, 0x7E, 0x44, 0x0F, 0x8E
    };
    out.rva_resource_calc = find_unique_pat_fn(kPatRCalc, sizeof(kPatRCalc));

    {
        static constexpr uint8_t kHeap8Head[] = {
            0x44, 0x8D, 0x04, 0x55, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD9,
            0x8B, 0x49, 0x0C, 0x45, 0x8D, 0x50, 0x01, 0x44, 0x3B, 0xC1, 0x0F, 0x8D
        };
        uint32_t m_heap8 = 0; bool d_heap8 = false;
        ForEachRawTextMatch(pe, kHeap8Head, nullptr, sizeof(kHeap8Head), [&](uint32_t i) {
            if (i + 32u > ts) return true;
            if (t[i + 27] == 0x4C && t[i + 28] == 0x8B && t[i + 29] == 0x0B) {
                const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
                if (root) { if (m_heap8 && m_heap8 != root) d_heap8 = true; else m_heap8 = root; }
            }
            return true;
        });
        if (!d_heap8) out.rva_heap8_sift_down = m_heap8;
    }

    static constexpr uint8_t kPatCtrl[] = {
        0x44, 0x8B, 0x92, 0xD8, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0xD9,
        0x48, 0x63, 0x91, 0xEC, 0x03, 0x00, 0x00,
        0x4C, 0x8B, 0x81, 0xE0, 0x03, 0x00, 0x00, 0x4D, 0x8D, 0x0C, 0xD0
    };
    const uint32_t m_ctrl = find_unique_pat_fn(kPatCtrl, sizeof(kPatCtrl));

    static constexpr uint8_t kPatSRes[] = {
        0xB9, 0x40, 0x01, 0x00, 0x00, 0x49, 0xBC, 0x09, 0xE1, 0xD1, 0xC6, 0x11, 0x6B, 0xF1, 0x29,
        0x4C, 0x8B, 0xD5
    };
    const uint32_t m_sres = find_unique_pat_fn(kPatSRes, sizeof(kPatSRes));

    static constexpr uint8_t kPatHAct[] = {
        0x48, 0x8B, 0x85, 0xE0, 0x01, 0x00, 0x00,
        0x83, 0xB8, 0x04, 0x02, 0x00, 0x00, 0x00, 0x75, 0x1F,
        0x48, 0x8D, 0x8F, 0xCC, 0x00, 0x00, 0x00
    };
    out.rva_has_active_res = find_unique_pat_fn(kPatHAct, sizeof(kPatHAct));

    {
        static constexpr uint8_t kFspPro[] = {
            0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x4C, 0x89, 0x48, 0x20,
            0x4C, 0x89, 0x40, 0x18, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
            0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x68, 0xC1, 0x48, 0x81, 0xEC, 0xE0, 0x00, 0x00
        };
        uint32_t m_fsp = 0; bool d_fsp = false;
        ForEachRawTextMatch(pe, kFspPro, nullptr, sizeof(kFspPro), [&](uint32_t i) {
            if (i + 0x2B0u > ts) return true;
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
            return true;
        });
        if (!d_fsp) out.rva_find_state_path = m_fsp;
    }

    {
        static constexpr uint8_t kOvPro[] = {
            0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
            0x55, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57,
            0x48, 0x8B, 0xEC, 0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00,
            0x0F, 0x29, 0x74, 0x24, 0x70, 0x49, 0x8B, 0xD8, 0x4C, 0x8B, 0xF2,
            0x4C, 0x8B, 0xF9, 0x48, 0x8D, 0x4D, 0xB0
        };
        uint32_t m_warov = 0, m_allyov = 0; bool d_warov = false, d_allyov = false;
        ForEachRawTextMatch(pe, kOvPro, nullptr, sizeof(kOvPro), [&](uint32_t i) {
            if (i + 0x160u > ts) return true;
            const uint32_t root = ResolveRootFunctionRva(pe, tv + i);
            if (!root) return true;
            bool is_ally = false, is_war = false;
            for (uint32_t k = 0x130; k + 18 <= 0x158; ++k) {
                if (t[i + k] == 0x45 && t[i + k + 1] == 0x33 && t[i + k + 2] == 0xC9 &&
                    t[i + k + 3] == 0x41 && t[i + k + 4] == 0xB0 && t[i + k + 5] == 0x01 &&
                    t[i + k + 13] == 0xE8) {
                    is_ally = true;
                    break;
                }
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
            return true;
        });
        if (!d_warov)  out.rva_find_war_overlord  = m_warov;
        if (!d_allyov) out.rva_find_ally_overlord = m_allyov;
    }

    static constexpr uint8_t kPatMReq[] = {
        0x48, 0x8B, 0xC4, 0x48, 0x89, 0x50, 0x10, 0x48, 0x89, 0x48, 0x08,
        0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x83, 0xEC, 0x78
    };
    out.rva_supply_motor_req = find_unique_pat_fn(kPatMReq, sizeof(kPatMReq));

    static constexpr uint8_t kPatBs40[] = {
        0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18,
        0x57, 0x48, 0x63, 0x41, 0x0C, 0x48, 0x8B, 0xFA
    };
    out.rva_bsearch40 = find_unique_pat_fn(kPatBs40, sizeof(kPatBs40));

    static constexpr uint8_t kPatAirUpd[] = {
        0x75, 0x5B, 0x8B, 0x42, 0x0C, 0x39, 0x81, 0xAC, 0x00, 0x00, 0x00,
        0x75, 0x0B, 0x8B, 0x42, 0x08
    };
    out.rva_airbase_update = find_unique_pat_fn(kPatAirUpd, sizeof(kPatAirUpd));

    static constexpr uint8_t kPatTrSync[] = {
        0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57,
        0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x83, 0xEC, 0x40, 0x0F, 0x29, 0x74, 0x24, 0x30
    };
    out.rva_state_trade_sync = find_unique_pat_fn(kPatTrSync, sizeof(kPatTrSync));

    static constexpr uint8_t kPatSort16[] = {
        0x40, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x48,
        0x48, 0x8B, 0xF2, 0x48, 0x8B, 0xF9, 0x48, 0x3B, 0xCA
    };
    out.rva_sort_item16 = find_unique_pat_fn(kPatSort16, sizeof(kPatSort16));

    static constexpr uint8_t kPatFill16[] = {
        0x48, 0x83, 0xEC, 0x28, 0x4C, 0x8B, 0xC9, 0x48, 0x8B, 0xC2,
        0x49, 0x2B, 0xC1, 0x33, 0xC9, 0x4C, 0x8B, 0xD2
    };
    out.rva_fill_u16 = find_unique_pat_fn(kPatFill16, sizeof(kPatFill16));

    static constexpr uint8_t kPatRing64[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x18,
        0x48, 0x89, 0x74, 0x24, 0x20, 0x57, 0x41, 0x54, 0x41, 0x55,
        0x41, 0x56, 0x41, 0x57, 0x44, 0x0F, 0xB6, 0x52, 0x28
    };
    out.rva_ringbuf_accum64 = find_unique_pat_fn(kPatRing64, sizeof(kPatRing64));

    static constexpr uint8_t kPatGMul[] = {
        0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
        0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xF2, 0x48, 0x8B, 0xD9,
        0x48, 0xC7, 0xC2, 0x60, 0x79, 0xFE, 0xFF
    };
    out.rva_gauss_mul_leaf = find_unique_pat_fn(kPatGMul, sizeof(kPatGMul));

    static constexpr uint8_t kPatAbSum[] = {
        0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89, 0x7C, 0x24, 0x20,
        0x41, 0x56, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0x71, 0x48
    };
    out.rva_airbase_count_sum = find_unique_pat_fn(kPatAbSum, sizeof(kPatAbSum));

    static constexpr uint8_t kPatStMod[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
        0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x83, 0xEC, 0x70, 0x45, 0x8B, 0xF9
    };
    out.rva_state_get_mod_val = find_unique_pat_fn(kPatStMod, sizeof(kPatStMod));

    static constexpr uint8_t kPatStRes[] = {
        0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x8D, 0x6C, 0x24, 0xA0, 0x48, 0x81, 0xEC, 0x60, 0x01, 0x00, 0x00,
        0x49, 0x8B, 0xF9
    };
    out.rva_state_get_res_base = find_unique_pat_fn(kPatStRes, sizeof(kPatStRes));

    static constexpr uint8_t kPatRSup[] = {
        0x33, 0xF6, 0x48, 0x8D, 0x8B, 0xA8, 0x02, 0x00, 0x00,
        0x89, 0xB3, 0xCC, 0x02, 0x00, 0x00, 0x33, 0xD2
    };
    out.rva_reset_supply_work = find_unique_pat_fn(kPatRSup, sizeof(kPatRSup));

    static constexpr uint8_t kPatRSpa[] = {
        0x48, 0x89, 0x5C, 0x24, 0x20, 0x56, 0x41, 0x54, 0x41, 0x55,
        0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x30
    };
    out.rva_reset_sparse_data = find_unique_pat_fn(kPatRSpa, sizeof(kPatRSpa));

    if (m_sres) {
        out.rva_state_res_output = m_sres;
        const uint8_t* sp = pe.RvaToPtr(m_sres, 0x100u);
        if (sp) {
            ForEachDecodedDirectCall(pe, m_sres, sp, 0xD0u, 0x70u, 0x20u, [&](uint32_t k, uint32_t fn_get) {
                if (k + 15u <= 0xD0u &&
                    sp[k + 5] == 0x48 && sp[k + 6] == 0x8B && sp[k + 7] == 0x48 && sp[k + 8] == 0x60 &&
                    sp[k + 9] == 0x3B && sp[k + 10] == 0xA9 && sp[k + 11] == 0xD8 && sp[k + 12] == 0x00) {
                    const uint8_t* gp = pe.RvaToPtr(fn_get, 0x20u);
                    if (gp) {
                        for (uint32_t j = 0; j + 7 <= 0x1Cu; ++j) {
                            if (gp[j] == 0x48 && gp[j + 1] == 0x8B && gp[j + 2] == 0x05) {
                                int32_t disp = 0;
                                std::memcpy(&disp, gp + j + 3, 4);
                                const int64_t g = static_cast<int64_t>(fn_get) + j + 7 + disp;
                                if (g > 0 && IsDataVirtualRva(pe, static_cast<uint32_t>(g), 8)) {
                                    out.rva_game_static_ptr = static_cast<uint32_t>(g);
                                    break;
                                }
                            }
                        }
                    }
                    return false;
                }
                return true;
            });
        }
    }
    if (m_ctrl) {
        out.rva_state_ctrl_match = m_ctrl;
        const uint8_t* p = pe.RvaToPtr(m_ctrl, 0x90u);
        if (p) {
            ForEachDecodedDirectCall(pe, m_ctrl, p, 0x88u, 0x60u, 0x40u, [&](uint32_t, uint32_t dst) {
                out.rva_tag_is_same = dst;
                return false;
            });
        }
    }
}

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
                    if (!out.rva_naval_canal_ok &&
                        cp[i] == 0x49 && cp[i + 1] == 0x8B && cp[i + 2] == 0x50 && cp[i + 3] == 0x08 && cp[i + 4] == 0xE8) {
                        int32_t rel = 0;
                        std::memcpy(&rel, cp + i + 5, 4);
                        const int64_t dst = static_cast<int64_t>(cb + i + 4) + 5 + rel;
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) {
                            out.rva_naval_canal_ok = static_cast<uint32_t>(dst);
                        }
                    }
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

    if (out.rva_find_state_path) {
        uint32_t fb = 0, fe = 0;
        if (pe.LookupFunction(out.rva_find_state_path, fb, fe) && fe > fb) {
            const uint32_t fsz = fe - fb;
            const uint8_t* fp = pe.RvaToPtr(fb, fsz);
            if (fp) {
                for (uint32_t i = 0; i + 20 <= fsz; ++i) {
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

    if (out.rva_airbase_update) {
        const uint8_t* ap = pe.RvaToPtr(out.rva_airbase_update, 0x1C0u);
        if (ap) {
            uint32_t fn_fe34d0 = 0;
            for (uint32_t i = 0x140; i + 20 <= 0x1A0u; ++i) {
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
                        if (!out.rva_air_wing_check1 &&
                            fp[k] == 0x48 && fp[k + 1] == 0x8D && fp[k + 2] == 0x4B && fp[k + 3] == 0x48 && fp[k + 4] == 0xE8) {
                            const int64_t d = dec_rel32(fn_fe34d0 + k + 4, fp + k + 5, 5);
                            if (d > 0 && pe.IsTextRva(static_cast<uint32_t>(d), 0x20u)) out.rva_air_wing_check1 = static_cast<uint32_t>(d);
                        }
                        if (fp[k] == 0x48 && fp[k + 1] == 0x8D && fp[k + 2] == 0x8B &&
                            fp[k + 3] == 0x90 && fp[k + 4] == 0x00 && fp[k + 5] == 0x00 && fp[k + 6] == 0x00 && fp[k + 7] == 0xE8) {
                            const int64_t d = dec_rel32(fn_fe34d0 + k + 7, fp + k + 8, 5);
                            if (d > 0 && pe.IsTextRva(static_cast<uint32_t>(d), 0x20u)) {
                                if (!out.rva_air_wing_check2) out.rva_air_wing_check2 = static_cast<uint32_t>(d);
                                else if (!out.rva_air_wing_check3) out.rva_air_wing_check3 = static_cast<uint32_t>(d);
                            }
                        }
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

    if (out.rva_reset_sparse_data) {
        const uint8_t* sp = pe.RvaToPtr(out.rva_reset_sparse_data, 0x70u);
        if (sp) {
            ForEachDecodedDirectCall(pe, out.rva_reset_sparse_data, sp, 0x60u, 0x38u, 0x20u, [&](uint32_t, uint32_t dst) {
                out.rva_sparse_clear_arr = dst;
                return false;
            });
        }
    }

    if (out.rva_reset_supply_work) {
        const uint8_t* rp = pe.RvaToPtr(out.rva_reset_supply_work, 0x90u);
        if (rp) {
            int call_idx = 0;
            ForEachDecodedDirectCall(pe, out.rva_reset_supply_work, rp, 0x88u, 0x10u, 0x20u, [&](uint32_t, uint32_t dst) {
                ++call_idx;
                if (call_idx == 2) out.rva_supply_clear_b8 = dst;
                else if (call_idx == 3) { out.rva_supply_clear_2a8 = dst; return false; }
                return true;
            });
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
        ForEachCallOrJmpTo(pe, target_rva, [&](uint32_t insn_rva) {
            const uint32_t root = ResolveRootFunctionRva(pe, insn_rva);
            if (root && std::find(callers.begin(), callers.end(), root) == callers.end()) {
                callers.push_back(root);
            }
            return true;
        });
        return callers;
    };

    if (!tl_aob_collect) {
    out.rva_zlib_inflate = ResolveUniqueStringFn(pe, "incorrect header check", 23, false);
    if (out.rva_zlib_inflate) {
        std::vector<sig_engine::FnRef> refs;
        if (sig_engine::EnumerateFunctionRefs(pe, out.rva_zlib_inflate, refs, 16384u)) {
            for (const auto& r : refs) {
                if (r.kind != 1u || !r.target_rva) continue;
                const uint8_t* cp = pe.RvaToPtr(r.target_rva, 32u);
                if (!cp) continue;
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
    }

    {
        static constexpr uint8_t kPatDefEnd[] = { 0x48, 0xBA, 0x01, 0x00, 0x00, 0x88, 0x00, 0x00, 0x02, 0x20 };
        static constexpr uint8_t kPatMd5K0[]  = { 0x81, 0xC2, 0x78, 0xA4, 0x6A, 0xD7 };
        out.rva_zlib_deflate_end = FindUniqueRawFn(pe, kPatDefEnd, sizeof(kPatDefEnd));
        out.rva_md5_transform    = FindUniqueRawFn(pe, kPatMd5K0, sizeof(kPatMd5K0));
        if (tl_aob_collect) return;
        if (pe.text.ptr) {
            const uint8_t* t = pe.text.ptr;
            const uint32_t tv = pe.text.va;
            const uint32_t tsz = pe.text.SpanSize();
            ForEachImm32InText(pe, 0x0000FFF1u, [&](uint32_t hit_rva) {
                if (hit_rva < tv + 0x20u) return true;
                const uint32_t i = hit_rva - tv;
                if (i + 6u > tsz) return true;
                if (t[i] == 0x81u && t[i + 1u] == 0xFAu && t[i + 2u] == 0xF1u &&
                    t[i + 3u] == 0xFFu && t[i + 4u] == 0x00u && t[i + 5u] == 0x00u) {
                    if ((t[i - 0x18u] == 0x41u && t[i - 0x17u] == 0x89u && t[i - 0x16u] == 0xC9u) ||
                        (t[i - 0x18u] == 0x44u && t[i - 0x17u] == 0x8Bu && t[i - 0x16u] == 0xC9u)) {
                        out.rva_zlib_adler32 = tv + i - 0x18u;
                        return false;
                    }
                }
                return true;
            });
        }
    }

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
                        if (p[k + 2u] == 0xB0u && p[k + 3u] == 0x01u) def_one = true;
                        else if (p[k + 2u] == 0x32u && p[k + 3u] == 0xC0u) def_zero = true;
                    }
                }
                if (is_jnz && def_one && !out.rva_and_trig_eval)      out.rva_and_trig_eval = fn;
                else if (is_jz && def_one && !out.rva_nor_trig_eval)  out.rva_nor_trig_eval = fn;
                else if (is_jz && def_zero && !out.rva_or_trig_eval)  out.rva_or_trig_eval  = fn;
            }
            auto resolve_unique_anchor = [&](size_t idx) -> uint32_t {
                if (bh[idx].size() == 1u) return bh[idx][0];
                if (!bh[idx].empty()) return 0u;
                bool used_fb = false;
                const uint32_t rescued = sig_engine::FindUniqueAutoWildcard(
                    pe, bp[idx].bytes, bp[idx].len, nullptr, &used_fb,
                    sig_engine::AutoWildcardScanMode::PrimaryFnRva);
                if (rescued != 0u && used_fb) ++tl_aw_rescued;
                return rescued;
            };
            out.rva_sort_render16   = resolve_unique_anchor(1u);
            out.rva_grow_str_table  = resolve_unique_anchor(2u);
            out.rva_flip_dir        = resolve_unique_anchor(3u);
            out.rva_sup_par_reset   = resolve_unique_anchor(4u);
            out.rva_sup_par_merge   = resolve_unique_anchor(5u);
            out.rva_has_block_order = resolve_unique_anchor(6u);
            out.find_hash_str_count = 0u;
            for (uint32_t fn : bh[7]) {
                const uint32_t fsz = fn_size(fn);
                if (fsz < 210u || fsz > 280u) continue;
                const uint8_t* p = pe.RvaToPtr(fn, fsz);
                if (!p) continue;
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
                            if (!out.rva_tok_init_flag && p[off] == 0x80u && p[off + 1u] == 0x3Du) {
                                out.rva_tok_init_flag = t32;
                            }
                            if (!out.rva_tok_max_idx && p[off] == 0x3Bu && p[off + 1u] == 0x1Du) {
                                out.rva_tok_max_idx = t32;
                            }
                            if (!out.rva_tok_empty_str && off + ins.len + 4u <= fsz &&
                                p[off] == 0x48u && p[off + 1u] == 0x8Du && p[off + 2u] == 0x05u &&
                                p[off + ins.len] == 0x48u && p[off + ins.len + 1u] == 0x83u &&
                                p[off + ins.len + 2u] == 0xC4u && p[off + ins.len + 3u] == 0x30u) {
                                out.rva_tok_empty_str = t32;
                            }
                            if (!out.rva_tok_str_table && p[off] == 0x48u && p[off + 1u] == 0x03u && p[off + 2u] == 0x1Du) {
                                out.rva_tok_str_table = t32;
                            }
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

    if (out.rva_sup_par_merge) {
        const uint8_t* p = pe.RvaToPtr(out.rva_sup_par_merge, 0x1A0u);
        if (p) {
            uint32_t call_idx = 0u;
            ForEachDecodedDirectCall(pe, out.rva_sup_par_merge, p, 0x180u, 0x50u, 16u, [&](uint32_t, uint32_t dst) {
                ++call_idx;
                if (call_idx == 2u) out.rva_sup_arr_ins1 = dst;
                else if (call_idx == 3u) { out.rva_sup_arr_ins2 = dst; return false; }
                return true;
            });
        }
    }
}

void ResolveWave15Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto fn_size = [&](uint32_t rva) -> uint32_t {
        uint32_t b = 0, e = 0;
        return (rva && pe.LookupFunction(rva, b, e) && b == rva) ? (e - b) : 0u;
    };

    out.rva_peace_apply_treaty = ResolveUniqueStringFn(pe, "PEACE_TREATY_THREAT", 20, false);
    out.rva_state_set_ctrl     = ResolveUniqueStringFn(pe, " NewController:", 16, true);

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

    uint32_t rva_prov_set_ctrl = 0u;
    if (out.rva_state_return_occ) {
        const uint8_t* p = pe.RvaToPtr(out.rva_state_return_occ, 0x120u);
        if (p) {
            ForEachDecodedDirectCall(pe, out.rva_state_return_occ, p, 0x120u, 0u, 16u, [&](uint32_t, uint32_t dst) {
                const uint32_t dsz = fn_size(dst);
                if (dsz >= 2500u && dsz <= 6000u) {
                    rva_prov_set_ctrl = dst;
                    return false;
                }
                return true;
            });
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

    if (out.rva_enemies_rebuild_dty) {
        const uint32_t rsz = fn_size(out.rva_enemies_rebuild_dty);
        std::vector<sig_engine::FnRef> rrefs;
        if (rsz >= 400u && sig_engine::EnumerateFunctionRefs(pe, out.rva_enemies_rebuild_dty, rrefs, rsz)) {
            for (const auto& rr : rrefs) {
                if (rr.kind != 1u || !pe.IsTextRva(rr.target_rva, 32u)) continue;
                const uint8_t* ep = pe.RvaToPtr(rr.target_rva, 32u);
                if (!ep) continue;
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
            ForEachDecodedDirectCall(pe, out.rva_enemies_reg_provs, rp, 0xE0u, 0x40u, 16u, [&](uint32_t, uint32_t dst) {
                if (dst != out.rva_tag_get_index) {
                    out.rva_arr8_push_back = dst;
                    return false;
                }
                return true;
            });
        }
    }

    if (out.rva_score_eval && pe.text.ptr && pe.text.SpanSize() > 16u) {
        ForEachCallTo(pe, out.rva_score_eval, [&](uint32_t call_rva) {
            const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
            if (!caller) return true;
            const uint32_t scan_len = 0x130u;
            const uint8_t* cp = pe.RvaToPtr(caller, scan_len);
            if (!cp) return true;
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
                return false;
            }
            return true;
        });
    }
}

void ResolveWave16And17Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto fn_size = [&](uint32_t rva) -> uint32_t {
        uint32_t b = 0, e = 0;
        return (rva && pe.LookupFunction(rva, b, e) && b == rva) ? (e - b) : 0u;
    };

    if (!tl_aob_collect) {
    out.rva_state_get_res_amt = ResolveUniqueStringFn(pe, "RESOURCES_ADDITIONAL_TOOLTIP", 29, false);
    if (out.rva_state_get_res_amt && out.rva_modifier_get_value) {
        const uint32_t sz = fn_size(out.rva_state_get_res_amt);
        const uint8_t* p = pe.RvaToPtr(out.rva_state_get_res_amt, sz);
        if (p && sz >= 0x400u) {
            for (uint32_t off = 0u, step = 0u; off < sz; off += step) {
                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + off, sz - off);
                if (ins.len == 0u) break;
                step = ins.len;
                if (off >= 0x200u && ins.len == 6u && off + 20u <= sz &&
                    p[off] == 0x41u && p[off + 1u] == 0xB8u && p[off + 4u] == 0x00u && p[off + 5u] == 0x00u) {
                    uint32_t imm = 0u;
                    std::memcpy(&imm, p + off + 2u, 4u);
                    for (uint32_t k = 6u, kstep = 0u; k <= 20u && off + k < sz; k += kstep) {
                        const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(p + off + k, sz - (off + k));
                        if (ins2.len == 0u) break;
                        kstep = ins2.len;
                        if (ins2.is_direct_call_rel32 &&
                            static_cast<int64_t>(out.rva_state_get_res_amt + off + k + ins2.len) + ins2.rel32 ==
                            static_cast<int64_t>(out.rva_modifier_get_value)) {
                            out.mod_local_res_factor_id = imm;
                            break;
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
                if (p[off] == 0x49u && p[off + 1u] == 0x0Fu && p[off + 2u] == 0xBFu && p[off + 3u] == 0xC7u &&
                    p[off + 4u] == 0x66u && p[off + 5u] == 0xF3u && p[off + 6u] == 0xABu) {
                    out.rva_sup_erms_site[found] = out.rva_sup_naval_rail + off;
                    out.erms_site_len[found]     = 7u;
                    ++found;
                    off += 6u;
                }
                else if (p[off] == 0x49u && p[off + 1u] == 0x0Fu && p[off + 2u] == 0xBFu && p[off + 3u] == 0xC6u &&
                         p[off + 4u] == 0x49u && p[off + 5u] == 0x8Bu && p[off + 6u] == 0xFDu &&
                         p[off + 7u] == 0x66u && p[off + 8u] == 0xF3u && p[off + 9u] == 0xABu) {
                    out.rva_sup_erms_site[found] = out.rva_sup_naval_rail + off;
                    out.erms_site_len[found]     = 10u;
                    ++found;
                    off += 9u;
                }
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
                    if (ep[k] == 0x42u && ep[k + 1u] == 0x8Du && ep[k + 2u] == 0x1Cu &&
                        ep[k + 3u] == 0x55u && ep[k + 4u] == 0x01u && ep[k + 5u] == 0x00u &&
                        ep[k + 6u] == 0x00u && ep[k + 7u] == 0x00u) has_lea_2x1 = true;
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
    }

    if (pe.text.ptr && pe.text.SpanSize() > 64u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();

        static constexpr uint8_t kEmplacePro[] = {
            0x48, 0x89, 0x6C, 0x24, 0x18, 0x56, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x20
        };
        ForEachRawTextMatch(pe, kEmplacePro, nullptr, sizeof(kEmplacePro), [&](uint32_t i) {
            if (out.rva_sup_score_emplace16 || i + 0x100u > tsz) return true;
            bool has_shl4 = false, has_movw = false;
            for (uint32_t k = 0x90u; k + 4u <= 0x100u; ++k) {
                if (t[i + k] == 0x49u && t[i + k + 1u] == 0xC1u && t[i + k + 2u] == 0xE0u && t[i + k + 3u] == 0x04u)
                    has_shl4 = true;
                if (t[i + k] == 0x66u && t[i + k + 1u] == 0x41u && t[i + k + 2u] == 0x89u && t[i + k + 3u] == 0x08u)
                    has_movw = true;
            }
            if (has_shl4 && has_movw) {
                out.rva_sup_score_emplace16 = pe.text.va + i;
                return false;
            }
            return true;
        });

        if (tl_aob_collect) return;

        if (!out.rva_state_res_export && out.rva_state_res_output) {
            ForEachCallTo(pe, out.rva_state_res_output, [&](uint32_t call_rva) {
                const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
                const uint32_t csz = fn_size(caller);
                if (csz < 250u || csz > 500u) return true;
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
                        return false;
                    }
                }
                return true;
            });
        }

        if (!out.rva_fixed_sqrt_wrap && out.rva_fixed_sqrt) {
            ForEachCallTo(pe, out.rva_fixed_sqrt, [&](uint32_t call_rva) {
                const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
                const uint32_t csz = fn_size(caller);
                if (csz < 180u || csz > 320u) return true;
                const uint8_t* cp = pe.RvaToPtr(caller, csz);
                if (cp) {
                    bool has_10k = false, has_3b = false;
                    for (uint32_t k = 0; k + 4u <= csz; ++k) {
                        if (cp[k] == 0x10u && cp[k + 1u] == 0x27u && cp[k + 2u] == 0x00u && cp[k + 3u] == 0x00u) has_10k = true;
                        if (cp[k] == 0x00u && cp[k + 1u] == 0x5Eu && cp[k + 2u] == 0xD0u && cp[k + 3u] == 0xB2u) has_3b = true;
                    }
                    if (has_10k && has_3b) {
                        out.rva_fixed_sqrt_wrap = caller;
                        return false;
                    }
                }
                return true;
            });
        }

        if (!out.rva_can_pass_state_own && out.rva_tag_is_same) {
            ForEachCallTo(pe, out.rva_tag_is_same, [&](uint32_t call_rva) {
                const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
                const uint32_t csz = fn_size(caller);
                if (csz < 700u || csz > 950u) return true;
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
                            if (tp && tp[0] == 0x48u && tp[1] == 0x83u && tp[2] == 0xB9u &&
                                tp[3] == 0xF8u && tp[4] == 0x02u && tp[5] == 0x00u && tp[6] == 0x00u &&
                                tp[7] == 0x00u && tp[8] == 0x0Fu && tp[9] == 0x95u && tp[10] == 0xC0u && tp[11] == 0xC3u) {
                                has_tail_cmp2f8 = true;
                            }
                        }
                    }
                    if (n_same == 2u && n_idx == 4u && has_tail_cmp2f8) {
                        out.rva_can_pass_state_own = caller;
                        return false;
                    }
                }
                return true;
            });
        }

        uint32_t rva_sqrt_int32 = 0u;
        if (out.rva_fixed_sqrt_wrap) {
            ForEachCallTo(pe, out.rva_fixed_sqrt_wrap, [&](uint32_t call_rva) {
                const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
                const uint32_t csz = fn_size(caller);
                if (csz >= 80u && csz <= 200u) {
                    const uint8_t* cp = pe.RvaToPtr(caller, csz);
                    if (cp) {
                        for (uint32_t k = 0; k + 4u <= csz; ++k) {
                            if (cp[k] == 0x00u && cp[k + 1u] == 0x00u && cp[k + 2u] == 0xE0u && cp[k + 3u] == 0xFFu) {
                                rva_sqrt_int32 = caller;
                                return false;
                            }
                        }
                    }
                }
                return true;
            });
        }
        if (rva_sqrt_int32) {
            ForEachCallTo(pe, rva_sqrt_int32, [&](uint32_t call_rva) {
                const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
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
                            return false;
                        }
                    }
                }
                return true;
            });
        }
    }
}

void ResolveWave18And19Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    auto fn_size = [&](uint32_t fn_rva) -> uint32_t {
        uint32_t b = 0, e = 0;
        if (fn_rva && pe.LookupFunction(fn_rva, b, e) && e > b) return e - b;
        return 0u;
    };

    if (!tl_aob_collect) {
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
                        for (uint32_t k = 0u, step = 0u; k < csz; k += step) {
                            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + k, csz - k);
                            if (ins.len == 0u) break;
                            step = ins.len;
                            if (ins.is_direct_call_rel32 &&
                                static_cast<int64_t>(r.target_rva + k + ins.len) + ins.rel32 ==
                                static_cast<int64_t>(out.rva_var_map_find)) calls_find = true;
                            if (ins.len == 4u && p[k] == 0x80u && p[k + 1u] == 0x79u && p[k + 2u] == 0x04u && p[k + 3u] == 0xFFu)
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
                        for (uint32_t k = 0u, step = 0u; k < csz; k += step) {
                            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + k, csz - k);
                            if (ins.len == 0u) break;
                            step = ins.len;
                            if (ins.is_direct_call_rel32 &&
                                static_cast<int64_t>(r.target_rva + k + ins.len) + ins.rel32 ==
                                static_cast<int64_t>(out.rva_var_map_find)) calls_find = true;
                            if (ins.len == 4u && p[k] == 0x48u && p[k + 1u] == 0x83u && p[k + 2u] == 0xC0u && p[k + 3u] == 0x28u)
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
    }

    if (pe.text.ptr && pe.text.SpanSize() > 64u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();

        static constexpr uint8_t kPatWeather[] = {
            0x48, 0x69, 0xC1, 0x00, 0x9F, 0x24, 0x00,
            0x48, 0xB9, 0x00, 0xE4, 0x0B, 0x54, 0x02, 0x00, 0x00, 0x00,
            0x48, 0x99, 0x48, 0xF7, 0xF9
        };
        ForEachRawTextMatch(pe, kPatWeather, nullptr, sizeof(kPatWeather), [&](uint32_t i) {
            if (out.rva_weather_hourly_math) return false;
            const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
            const uint32_t fsz = fn_size(fn);
            if (fn && fsz >= 500u && fsz <= 900u) {
                out.rva_weather_hourly_math = fn;
                const uint8_t* p = pe.RvaToPtr(fn, fsz);
                if (p) {
                    for (uint32_t k = 0; k + 8u <= fsz; ++k) {
                        if (!out.rva_weather_const_sub && p[k] == 0x4Cu && p[k + 1u] == 0x2Bu && p[k + 2u] == 0x05u) {
                            int32_t d = 0; std::memcpy(&d, p + k + 3u, 4u);
                            out.rva_weather_const_sub = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 7u) + d);
                        }
                        if (!out.rva_weather_const_mul && p[k] == 0x4Cu && p[k + 1u] == 0x0Fu && p[k + 2u] == 0xAFu && p[k + 3u] == 0x05u) {
                            int32_t d = 0; std::memcpy(&d, p + k + 4u, 4u);
                            out.rva_weather_const_mul = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 8u) + d);
                        }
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
                return false;
            }
            return true;
        });

        static constexpr uint8_t kPatUnitWt[] = {
            0x49, 0xBE, 0x09, 0xE1, 0xD1, 0xC6, 0x11, 0x6B, 0xF1, 0x29,
            0x4D, 0x89, 0x7B, 0xC0, 0x41, 0xBB, 0x01, 0x00, 0x00, 0x00
        };
        ForEachRawTextMatch(pe, kPatUnitWt, nullptr, sizeof(kPatUnitWt), [&](uint32_t i) {
            if (out.rva_sup_unit_weight) return false;
            const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
            if (fn) {
                out.rva_sup_unit_weight = fn;
                const uint8_t* p = pe.RvaToPtr(fn, 0x120u);
                if (p) {
                    for (uint32_t k = 0; k + 8u <= 0x120u; ++k) {
                        if (p[k] == 0x48u && p[k + 1u] == 0x0Fu && p[k + 2u] == 0xAFu && p[k + 3u] == 0x0Du) {
                            int32_t d = 0; std::memcpy(&d, p + k + 4u, 4u);
                            out.rva_sup_unit_weight_mul = static_cast<uint32_t>(static_cast<int64_t>(fn + k + 8u) + d);
                            break;
                        }
                    }
                }
                return false;
            }
            return true;
        });

        static constexpr uint8_t kPatProvCol[] = {
            0x49, 0x89, 0x7B, 0xD8, 0x48, 0xBF, 0x40, 0xFB, 0x20, 0xD6,
            0xE2, 0x53, 0x00, 0x00, 0x4D, 0x89, 0x73, 0xD0
        };
        ForEachRawTextMatch(pe, kPatProvCol, nullptr, sizeof(kPatProvCol), [&](uint32_t i) {
            if (out.rva_sup_prov_collect) return false;
            out.rva_sup_prov_collect = ResolveRootFunctionRva(pe, pe.text.va + i);
            return !out.rva_sup_prov_collect;
        });

        static constexpr uint8_t kPatAwSum[] = {
            0x48, 0x8B, 0x0B, 0x48, 0x8B, 0x41, 0x20, 0x48, 0x85, 0xA8, 0x00, 0x00, 0x00, 0x00
        };
        static constexpr uint8_t kMaskAwSum[] = {
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1
        };
        ForEachRawTextMatch(pe, kPatAwSum, kMaskAwSum, sizeof(kPatAwSum), [&](uint32_t i) {
            if (out.rva_air_wing_flag_sum) return false;
            const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
            if (fn) {
                out.rva_air_wing_flag_sum = fn;
                const uint8_t* p = pe.RvaToPtr(fn, 0x40u);
                if (p) {
                    ForEachDecodedDirectCall(pe, fn, p, 0x40u, 0u, 1u, [&](uint32_t, uint32_t dst) {
                        out.rva_air_get_bases_list = dst;
                        return false;
                    });
                }
                return false;
            }
            return true;
        });

        static constexpr uint8_t kPatEntDirty[] = {
            0x48, 0x83, 0xB9, 0xF8, 0x02, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0xF9
        };
        ForEachRawTextMatch(pe, kPatEntDirty, nullptr, sizeof(kPatEntDirty), [&](uint32_t i) {
            if (out.rva_entity_dirty_check) return false;
            const uint32_t fn = ResolveRootFunctionRva(pe, pe.text.va + i);
            if (fn) {
                out.rva_entity_dirty_check = fn;
                const uint8_t* p = pe.RvaToPtr(fn, 0x260u);
                if (p) {
                    std::vector<uint32_t> loop_calls;
                    ForEachDecodedDirectCall(pe, fn, p, 0x260u, 0x1A0u, 16u, [&](uint32_t, uint32_t dst) {
                        if (dst != out.rva_tag_get_index) {
                            loop_calls.push_back(dst);
                        }
                        return true;
                    });
                    if (loop_calls.size() >= 3u) {
                        out.rva_entity_chk_fn1 = loop_calls[0];
                        out.rva_entity_chk_fn2 = loop_calls[1];
                        out.rva_entity_chk_fn3 = loop_calls[2];
                    }
                }
                return false;
            }
            return true;
        });

        static constexpr uint8_t kPatBurn[] = {
            0x84, 0xD2, 0x74, 0x39, 0x48, 0x8B, 0x99, 0x30, 0x15, 0x00, 0x00,
            0x48, 0x63, 0x81, 0x3C, 0x15, 0x00, 0x00
        };
        ForEachRawTextMatch(pe, kPatBurn, nullptr, sizeof(kPatBurn), [&](uint32_t i) {
            if (out.rva_burning_toggle) return false;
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
                        const uint32_t clr_fn = bcalls[1];
                        const uint8_t* cp = pe.RvaToPtr(clr_fn, 64u);
                        if (cp) {
                            uint32_t k = 0u;
                            while (k < 60u) {
                                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(cp + k, 64u - k);
                                if (ins.len == 0u || k + ins.len > 64u) break;
                                uint32_t tgt = 0u;
                                if (!out.rva_burning_idle_str && ins.has_rip_rel &&
                                    cp[k] == 0x48u && cp[k + 1u] == 0x8Du && cp[k + 2u] == 0x15u &&
                                    sig_x64::ExtractRipRelTarget(cp + k, ins.len, clr_fn + k, tgt) &&
                                    pe.IsRdataRva(tgt, 4u)) {
                                    out.rva_burning_idle_str = tgt;
                                } else if (!out.rva_burning_anim_fn1 && ins.is_direct_call_rel32 &&
                                           sig_x64::ExtractCallRel32Target(cp + k, ins.len, clr_fn + k, tgt) &&
                                           pe.IsTextRva(tgt, 8u)) {
                                    out.rva_burning_anim_fn1 = tgt;
                                } else if (!out.rva_burning_anim_fn2 && ins.is_direct_jmp_rel32 &&
                                           sig_x64::ExtractJmpRel32Target(cp + k, ins.len, clr_fn + k, tgt) &&
                                           pe.IsTextRva(tgt, 8u)) {
                                    out.rva_burning_anim_fn2 = tgt;
                                }
                                k += ins.len;
                            }
                            if (!pe.IsTextRva(out.rva_burning_anim_fn1, 8u) ||
                                !pe.IsTextRva(out.rva_burning_anim_fn2, 8u) ||
                                !pe.IsRdataRva(out.rva_burning_idle_str, 4u)) {
                                out.rva_burning_toggle   = 0u;
                                out.rva_burning_set_on   = 0u;
                                out.rva_burning_anim_fn1 = 0u;
                                out.rva_burning_anim_fn2 = 0u;
                                out.rva_burning_idle_str = 0u;
                            }
                        }
                    }
                }
                return false;
            }
            return true;
        });

        static constexpr uint8_t kPatPairLoop[] = {
            0x89, 0x45, 0xA0, 0x44, 0x89, 0x6D, 0xA4, 0x48, 0xC7, 0x44, 0x24, 0x50,
            0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x58, 0x08, 0x00, 0x00, 0x00
        };
        ForEachRawTextMatch(pe, kPatPairLoop, nullptr, sizeof(kPatPairLoop), [&](uint32_t i) {
            if (out.rva_startup_pair_loop) return false;
            const uint32_t site = pe.text.va + i;
            for (uint32_t k = 0xA0u; k + 9u <= 0xF0u && i + k + 9u <= tsz; ++k) {
                if (t[i + k] == 0x41u && t[i + k + 1u] == 0x3Bu && t[i + k + 2u] == 0xDEu &&
                    t[i + k + 3u] == 0x0Fu && t[i + k + 4u] == 0x8Du) {
                    int32_t rel = 0; std::memcpy(&rel, t + i + k + 5u, 4u);
                    out.rva_startup_pair_loop = site;
                    out.rva_startup_pair_cont = static_cast<uint32_t>(static_cast<int64_t>(site + k + 9u) + rel);
                    return false;
                }
            }
            return true;
        });

        static constexpr uint8_t kPatFrust3[] = {
            0xF3, 0x0F, 0x10, 0x62, 0xF8, 0xF3, 0x0F, 0x10, 0x52, 0xFC,
            0xF3, 0x0F, 0x10, 0x0A, 0x0F, 0x2F, 0xE6
        };
        ForEachRawTextMatch(pe, kPatFrust3, nullptr, sizeof(kPatFrust3), [&](uint32_t i) {
            if (out.rva_w3_frustum_loop) return false;
            const uint32_t site = pe.text.va + i;
            uint32_t cull_rva = 0u, pass_rva = 0u;
            for (uint32_t k = 0x60u; k + 10u <= 0xB0u && i + k + 10u <= tsz; ++k) {
                if (!cull_rva && t[i + k] == 0x0Fu && t[i + k + 1u] == 0x2Fu && t[i + k + 2u] == 0xC6u &&
                    t[i + k + 3u] == 0x0Fu && t[i + k + 4u] == 0x87u) {
                    int32_t rel = 0; std::memcpy(&rel, t + i + k + 5u, 4u);
                    cull_rva = static_cast<uint32_t>(static_cast<int64_t>(site + k + 9u) + rel);
                }
                if (!pass_rva && t[i + k] == 0x49u && t[i + k + 1u] == 0x83u && t[i + k + 2u] == 0xF9u &&
                    t[i + k + 3u] == 0x04u && t[i + k + 4u] == 0x0Fu && t[i + k + 5u] == 0x8Cu) {
                    pass_rva = site + k + 10u;
                }
            }
            if (cull_rva && pass_rva) {
                out.rva_w3_frustum_loop = site;
                out.rva_w3_frustum_cull = cull_rva;
                out.rva_w3_frustum_pass = pass_rva;
                return false;
            }
            return true;
        });
    }
}

void ResolveWave20Targets(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (out.rva_ingame_idler_upd) {
        uint32_t fbeg = 0, fend = 0;
        if (pe.LookupFunction(out.rva_ingame_idler_upd, fbeg, fend) && fend > fbeg + 32u) {
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            if (fp) {
                uint32_t found_gmap = 0;
                uint32_t hits = 0;
                for (uint32_t i = 0u, step = 0u; i < flen; i += step) {
                    const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + i, flen - i);
                    if (ins.len == 0u) break;
                    step = ins.len;
                    if (ins.len == 6u && i + 40u <= flen &&
                        fp[i] == 0xFFu && fp[i + 1u] == 0x92u &&
                        fp[i + 2u] == 0x30u && fp[i + 3u] == 0x01u &&
                        fp[i + 4u] == 0x00u && fp[i + 5u] == 0x00u) {
                        for (uint32_t k = 6u, kstep = 0u; k + 5u <= 38u && i + k < flen; k += kstep) {
                            const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(fp + i + k, flen - (i + k));
                            if (ins2.len == 0u) break;
                            kstep = ins2.len;
                            if (ins2.is_direct_call_rel32) {
                                const int64_t dst = static_cast<int64_t>(fbeg + i + k + ins2.len) + ins2.rel32;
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

    if (!tl_aob_collect && out.rva_rel_can_trade && pe.text.ptr && pe.text.SpanSize() > 0x100u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tv = pe.text.va;
        uint32_t matched_fn = 0;
        bool dup = false;
        ForEachCallTo(pe, out.rva_rel_can_trade, [&](uint32_t call_rva) {
            if (call_rva < tv + 0x80u) return true;
            const uint32_t i = call_rva - tv;
            bool has_11f8 = false, has_788 = false;
            for (uint32_t b = i - 0x80u; b + 4u <= i; ++b) {
                if (t[b] == 0xF8u && t[b + 1u] == 0x11u && t[b + 2u] == 0x00u && t[b + 3u] == 0x00u) has_11f8 = true;
                if (t[b] == 0x88u && t[b + 1u] == 0x07u && t[b + 2u] == 0x00u && t[b + 3u] == 0x00u) has_788  = true;
            }
            if (has_11f8 && has_788) {
                const uint32_t root = ResolveRootFunctionRva(pe, call_rva);
                if (root) {
                    if (matched_fn && matched_fn != root) dup = true;
                    matched_fn = root;
                }
            }
            return true;
        });
        if (matched_fn && !dup) {
            uint32_t fbeg = 0, fend = 0;
            if (pe.LookupFunction(matched_fn, fbeg, fend) && fend > fbeg + 0x200u) {
                const uint32_t flen = fend - fbeg;
                const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
                if (fp) {
                    for (uint32_t k = 0u, step = 0u; k < flen; k += step) {
                        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + k, flen - k);
                        if (ins.len == 0u) break;
                        step = ins.len;
                        if (ins.len == 2u && k + 7u <= flen &&
                            ((fp[k] == 0x03u && fp[k + 1u] == 0xD6u) ||
                             (fp[k] == 0x01u && fp[k + 1u] == 0xF2u))) {
                            const sig_x64::InsnInfo ins_call = sig_x64::DecodeInsn(fp + k + 2u, flen - (k + 2u));
                            if (ins_call.is_direct_call_rel32) {
                                const int64_t dst = static_cast<int64_t>(fbeg + k + 2u + ins_call.len) + ins_call.rel32;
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
    }

    if (out.rva_heap32_sift_down) {
        const uint32_t heap_path4 = ResolveUniqueDirectCaller(pe, out.rva_heap32_sift_down);
        uint32_t fbeg = 0, fend = 0;
        if (heap_path4 && pe.LookupFunction(heap_path4, fbeg, fend) && fend > fbeg + 0x200u) {
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            if (fp) {
                uint32_t found_bldg = 0;
                bool dup = false;
                ForEachDecodedDirectCall(pe, fbeg, fp, flen, 0u, 0x30u, [&](uint32_t, uint32_t drva) {
                    const uint8_t* dp = pe.RvaToPtr(drva, 16u);
                    if (dp &&
                        dp[0] == 0x40u && dp[1] == 0x53u && dp[2] == 0x48u && dp[3] == 0x83u &&
                        dp[4] == 0xECu && dp[5] == 0x20u && dp[6] == 0x48u && dp[7] == 0x8Bu &&
                        dp[8] == 0x49u && dp[9] == 0x18u) {
                        if (found_bldg && found_bldg != drva) dup = true;
                        found_bldg = drva;
                    }
                    return true;
                });
                if (found_bldg && !dup) {
                    out.rva_bldg_health_ratio = found_bldg;
                }
            }
        }
    }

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

    if (pe.text.ptr && pe.text.SpanSize() > 0x40u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tsz = pe.text.SpanSize();
        static constexpr uint8_t kPatStrHash[] = {
            0x33u, 0xD2u, 0xF7u, 0x73u, 0x04u, 0x48u, 0x8Bu, 0x5Bu, 0x08u,
            0x48u, 0x8Bu, 0x1Cu, 0xD3u, 0x48u, 0x85u, 0xDBu
        };
        uint32_t found_shm = 0;
        bool dup = false;
        ForEachRawTextMatch(pe, kPatStrHash, nullptr, sizeof(kPatStrHash), [&](uint32_t i) {
            if (i + 0x40u > tsz) return true;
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
            return true;
        });
        if (found_shm && !dup) {
            out.rva_str_hashmap_find = found_shm;
        }
    }

    if (!tl_aob_collect && pe.text.ptr && pe.text.SpanSize() > 0x40u) {
        const uint8_t* t = pe.text.ptr;
        const uint32_t tv = pe.text.va;
        const uint32_t tsz = pe.text.SpanSize();

        if (out.iat_switch_to_thread) {
            ForEachDataXrefTo(pe, out.iat_switch_to_thread, [&](uint32_t insn_rva, uint8_t) {
                if (insn_rva < tv) return true;
                const uint32_t i = insn_rva - tv;
                if ((i + 7u <= tsz && t[i] == 0x48u && t[i + 1u] == 0xFFu && t[i + 2u] == 0x25u) ||
                    (i + 6u <= tsz && t[i] == 0xFFu && t[i + 1u] == 0x25u)) {
                    out.rva_switch_to_thread_thunk = insn_rva;
                    return false;
                }
                return true;
            });
        }

        if (out.rva_switch_to_thread_thunk) {
            uint32_t found_hw_yield = 0, hw_hits = 0;
            ForEachCallTo(pe, out.rva_switch_to_thread_thunk, [&](uint32_t call_rva) {
                if (call_rva < tv) return true;
                const uint32_t i = call_rva - tv;
                if (i + 32u > tsz || t[i + 5u] != 0xE9u) return true;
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
                        found_hw_yield = call_rva;
                        ++hw_hits;
                    }
                }
                return true;
            });
            if (hw_hits == 1u) out.rva_hourly_wait_yield = found_hw_yield;
        }
    }

    if (out.rva_sparse_lookup) {
        const uint8_t* sp = pe.RvaToPtr(out.rva_sparse_lookup, 0x180u);
        uint32_t rva_ctor1 = 0, rva_ctor2 = 0;
        if (sp) {
            for (uint32_t k = 0x100u; k + 26u <= 0x180u; ++k) {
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

    if (out.rva_supply_memo_lookup) {
        const uint8_t* fp = pe.RvaToPtr(out.rva_supply_memo_lookup, 0x340u);
        if (fp) {
            uint32_t last_call_off = 0u, last_call_dst = 0u;
            for (uint32_t k = 0u, step = 0u; k < 0x340u; k += step) {
                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + k, 0x340u - k);
                if (ins.len == 0u) break;
                step = ins.len;
                if (ins.is_direct_call_rel32 && ins.len == 5u) {
                    const int64_t dst = static_cast<int64_t>(out.rva_supply_memo_lookup + k + ins.len) + ins.rel32;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x20u)) {
                        last_call_off = k;
                        last_call_dst = static_cast<uint32_t>(dst);
                    }
                }
                if (ins.len == 10u && k + 24u <= 0x340u &&
                    fp[k] == 0x48u && fp[k + 1u] == 0xB8u &&
                    fp[k + 2u] == 0x09u && fp[k + 3u] == 0xE1u && fp[k + 4u] == 0xD1u && fp[k + 5u] == 0xC6u &&
                    fp[k + 6u] == 0x11u && fp[k + 7u] == 0x6Bu && fp[k + 8u] == 0xF1u && fp[k + 9u] == 0x29u) {
                    if (!out.rva_prov_get_dist && last_call_dst && last_call_off + 8u == k) {
                        out.rva_prov_get_dist = last_call_dst;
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

    if (!tl_aob_collect) {
        const uint32_t rva_unz = ResolveUniqueStringFn(pe, "Naval base province without sea province", 40, false);
        uint32_t fbeg = 0, fend = 0;
        if (rva_unz && pe.LookupFunction(rva_unz, fbeg, fend) && fend > fbeg + 0x1000u) {
            out.rva_update_naval_zones = fbeg;
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            if (fp) {
                ForEachDecodedDirectCall(pe, fbeg, fp, flen, 0u, 0x20u, [&](uint32_t k, uint32_t dst) {
                    if (!out.rva_get_naval_access && k < 0x60u) {
                        out.rva_get_naval_access = dst;
                    }
                    if (!out.rva_can_pass_naval_reg && k + 9u <= flen &&
                        fp[k + 5u] == 0x83u && fp[k + 6u] == 0xF8u && fp[k + 7u] == 0x01u && fp[k + 8u] == 0x75u) {
                        out.rva_can_pass_naval_reg = dst;
                    }
                    return true;
                });
            }
        }
    }

    {
        const uint32_t rva_hp4 = tl_aob_collect ? 0u : ResolveUniqueStringFn(pe, "Unknown node type", 18, false);
        uint32_t fbeg = 0, fend = 0;
        if (rva_hp4 && pe.LookupFunction(rva_hp4, fbeg, fend) && fend > fbeg + 0x1000u) {
            out.rva_rail_river_dijk = fbeg;
            const uint32_t flen = fend - fbeg;
            const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
            uint32_t rva_rail_cap_fn = 0;
            if (fp) {
                for (uint32_t k = 0u, step = 0u; k < flen; k += step) {
                    const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + k, flen - k);
                    if (ins.len == 0u) break;
                    step = ins.len;
                    if (!out.rva_rail_res_arr_ctor && ins.len == 4u && k + 9u <= flen &&
                        fp[k] == 0x48u && fp[k + 1u] == 0x8Du && fp[k + 2u] == 0x4Du && fp[k + 3u] == 0x50u) {
                        const sig_x64::InsnInfo ins_call = sig_x64::DecodeInsn(fp + k + 4u, flen - (k + 4u));
                        if (ins_call.is_direct_call_rel32) {
                            const int64_t dst = static_cast<int64_t>(fbeg + k + 4u + ins_call.len) + ins_call.rel32;
                            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x30u)) {
                                out.rva_rail_res_arr_ctor = static_cast<uint32_t>(dst);
                            }
                        }
                    }
                    if (!out.rva_rail_res_assign && ins.len == 10u && k + 15u <= flen &&
                        fp[k] == 0xC7u && fp[k + 1u] == 0x85u && fp[k + 2u] == 0xD4u && fp[k + 3u] == 0x00u &&
                        fp[k + 4u] == 0x00u && fp[k + 5u] == 0x00u && fp[k + 6u] == 0xFFu && fp[k + 7u] == 0xFFu &&
                        fp[k + 8u] == 0xFFu && fp[k + 9u] == 0x00u) {
                        for (uint32_t m = k + 10u, mstep = 0u; m + 5u <= k + 0x30u && m < flen; m += mstep) {
                            const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(fp + m, flen - m);
                            if (ins2.len == 0u) break;
                            mstep = ins2.len;
                            if (ins2.is_direct_call_rel32) {
                                const int64_t dst = static_cast<int64_t>(fbeg + m + ins2.len) + ins2.rel32;
                                if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x30u)) {
                                    out.rva_rail_res_assign = static_cast<uint32_t>(dst);
                                }
                                break;
                            }
                        }
                    }
                    if (!out.rva_river_mgr_ptr && ins.len == 7u && k + 14u <= flen &&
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
                            const int64_t dst = static_cast<int64_t>(fbeg + k + 7u) + ins.disp32;
                            if (dst > 0 && dst < static_cast<int64_t>(pe.size_of_image)) {
                                out.rva_river_mgr_ptr = static_cast<uint32_t>(dst);
                            }
                        }
                    }
                    if (!out.rva_river_lvl_ptr && ins.len == 6u && k + 17u <= flen &&
                        fp[k] == 0x41u && fp[k + 1u] == 0xB8u && fp[k + 2u] == 0xA0u && fp[k + 3u] == 0x86u &&
                        fp[k + 4u] == 0x01u && fp[k + 5u] == 0x00u && fp[k + 6u] == 0x8Bu && fp[k + 7u] == 0x15u) {
                        int32_t rel_lvl = 0; std::memcpy(&rel_lvl, fp + k + 8u, 4u);
                        const int64_t dst_lvl = static_cast<int64_t>(fbeg + k + 12u) + rel_lvl;
                        if (dst_lvl > 0 && dst_lvl < static_cast<int64_t>(pe.size_of_image)) {
                            out.rva_river_lvl_ptr = static_cast<uint32_t>(dst_lvl);
                        }
                        for (uint32_t m = k + 12u, mstep = 0u; m + 5u <= k + 0x20u && m < flen; m += mstep) {
                            const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(fp + m, flen - m);
                            if (ins2.len == 0u) break;
                            mstep = ins2.len;
                            if (ins2.is_direct_call_rel32) {
                                const int64_t dst_fn = static_cast<int64_t>(fbeg + m + ins2.len) + ins2.rel32;
                                if (dst_fn > 0 && pe.IsTextRva(static_cast<uint32_t>(dst_fn), 0x80u)) {
                                    rva_rail_cap_fn = static_cast<uint32_t>(dst_fn);
                                }
                                break;
                            }
                        }
                    }
                }
            }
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

        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x74, 0x24, 0x20, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x20,
                0x48, 0x63, 0xC2, 0x4C, 0x8B, 0xF1, 0x49, 0x63, 0xF0, 0x48, 0x3B, 0xC6, 0x0F, 0x8D
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (i + 0x200u > tsz) return true;
                for (uint32_t k = 0x20u; k + 7u <= 0x48u; ++k) {
                    if (t[i + k] == 0x48u && t[i + k + 1u] == 0x69u && t[i + k + 2u] == 0xF8u &&
                        t[i + k + 3u] == 0xD8u && t[i + k + 4u] == 0x00u && t[i + k + 5u] == 0x00u && t[i + k + 6u] == 0x00u) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_rng && m_w23_rng != r) d_w23_rng = true; else m_w23_rng = r;
                        break;
                    }
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20,
                0x8B, 0xFA, 0x33, 0xF6, 0x48, 0x8B, 0x91, 0xD0, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD9
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (i + 0x200u > tsz) return true;
                for (uint32_t k = 0xB0u; k + 5u <= 0xD0u; ++k) {
                    if (t[i + k] == 0xBAu && t[i + k + 1u] == 0xE8u && t[i + k + 2u] == 0x00u &&
                        t[i + k + 3u] == 0x00u && t[i + k + 4u] == 0x00u) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_e8 && m_w23_e8 != r) d_w23_e8 = true; else m_w23_e8 = r;
                        break;
                    }
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x83, 0xEC, 0x38, 0x48, 0x63, 0x81, 0x4C, 0x03, 0x00, 0x00,
                0x44, 0x8B, 0xC2, 0x4C, 0x8B, 0xD1, 0x85, 0xC0, 0x75, 0x07,
                0x8B, 0xC2, 0x48, 0x83, 0xC4, 0x38, 0xC3
            };
            m_w23_f32 = FindUniqueRawText(pe, kPat, sizeof(kPat));
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x8B, 0x59, 0x08, 0x4C, 0x8B, 0xD1,
                0x4C, 0x63, 0x59, 0x14, 0x44, 0x8B, 0x02, 0x44, 0x8B, 0x4A, 0x04
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (i + 0x200u > tsz) return true;
                if (t[i + 33u] != 0x48u || t[i + 34u] != 0x69u || t[i + 35u] != 0xD0u ||
                    t[i + 36u] != 0x45u || t[i + 37u] != 0x1Au || t[i + 38u] != 0x63u || t[i + 39u] != 0x49u) return true;
                for (uint32_t k = 0x90u; k + 12u <= 0xB0u; ++k) {
                    if (t[i + k] == 0x48u && t[i + k + 1u] == 0x8Du && t[i + k + 2u] == 0x50u && t[i + k + 3u] == 0x10u &&
                        t[i + k + 4u] == 0x49u && t[i + k + 5u] == 0x0Fu && t[i + k + 6u] == 0x44u && t[i + k + 7u] == 0xD0u &&
                        t[i + k + 8u] == 0x48u && t[i + k + 9u] == 0x8Bu && t[i + k + 10u] == 0xC2u && t[i + k + 11u] == 0xC3u) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_p64 && m_w23_p64 != r) d_w23_p64 = true; else m_w23_p64 = r;
                        break;
                    }
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x30, 0x80, 0x3D
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (i + 0x200u > tsz) return true;
                if (t[i + 16u] != 0x00u || t[i + 17u] != 0x8Bu || t[i + 18u] != 0xDAu ||
                    t[i + 19u] != 0x48u || t[i + 20u] != 0x8Bu || t[i + 21u] != 0xF9u) return true;
                for (uint32_t k = 0x70u; k + 7u <= 0xB8u; ++k) {
                    if (t[i + k] == 0x48u && t[i + k + 1u] == 0x8Bu && t[i + k + 2u] == 0x02u &&
                        t[i + k + 3u] == 0x39u && t[i + k + 4u] == 0x58u && t[i + k + 5u] == 0x08u && t[i + k + 6u] == 0x74u) {
                        const uint32_t r = pe.text.va + i;
                        if (out.find_obj_by_id8_count < ResolvedSigs::kMaxFindObjById8Sites) {
                            out.rva_find_obj_by_id8[out.find_obj_by_id8_count++] = r;
                        }
                        break;
                    }
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x55, 0x56, 0x57,
                0x48, 0x8D, 0xAC, 0x24, 0x90, 0xFE, 0xFF, 0xFF,
                0x48, 0x81, 0xEC, 0x70, 0x02, 0x00, 0x00, 0x0F, 0x29, 0xB4, 0x24
            };
            m_w25_tiv = FindUniqueRawText(pe, kPat, sizeof(kPat));
        }
        {
            static constexpr uint8_t kPat[] = {
                0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00, 0xBF, 0x28, 0x00, 0x00, 0x00
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t pos) {
                if (pos < 16u) return true;
                const uint32_t i = pos - 16u;
                if (i + 0x200u > tsz) return true;
                if (t[i] == 0x48u && t[i + 1u] == 0x89u && t[i + 2u] == 0x5Cu && t[i + 3u] == 0x24u && t[i + 4u] == 0x08u &&
                    t[i + 5u] == 0x57u && t[i + 6u] == 0x48u && t[i + 7u] == 0x83u && t[i + 8u] == 0xECu && t[i + 9u] == 0x20u &&
                    t[i + 10u] == 0x8Bu && t[i + 11u] == 0x0Du) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w25_aq && m_w25_aq != r) d_w25_aq = true; else m_w25_aq = r;
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x6C, 0x24, 0x20, 0x56, 0x41, 0x56, 0x49, 0x63, 0x70, 0x14,
                0x33, 0xC0, 0x45, 0x33, 0xC9, 0x4C, 0x8B, 0xF2, 0x48, 0x8B, 0xE9
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (i + 0x200u > tsz) return true;
                if (t[i + 0x47u] != 0x8Bu || t[i + 0x48u] != 0x99u ||
                    t[i + 0x4Bu] != 0x00u || t[i + 0x4Cu] != 0x00u) return true;
                uint32_t eq_key_off = 0u;
                std::memcpy(&eq_key_off, t + i + 0x49u, 4u);
                if (eq_key_off < 0x380u || eq_key_off > 0x700u) return true;
                const uint32_t r = pe.text.va + i;
                if (t[i + 0x43u] == 0x4Cu && t[i + 0x44u] == 0x03u && t[i + 0x45u] == 0x4Fu && t[i + 0x46u] == 0x08u &&
                    t[i + 0x88u] == 0x48u && t[i + 0x89u] == 0x83u && t[i + 0x8Au] == 0xC7u && t[i + 0x8Bu] == 0x10u) {
                    if (m_w25_r16 && m_w25_r16 != r) d_w25_r16 = true; else m_w25_r16 = r;
                } else if (t[i + 0x43u] == 0x4Cu && t[i + 0x44u] == 0x03u && t[i + 0x45u] == 0x4Fu && t[i + 0x46u] == 0x10u &&
                           t[i + 0x88u] == 0x48u && t[i + 0x89u] == 0x83u && t[i + 0x8Au] == 0xC7u && t[i + 0x8Bu] == 0x18u) {
                    if (m_w25_r24 && m_w25_r24 != r) d_w25_r24 = true; else m_w25_r24 = r;
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4C, 0x24, 0x08,
                0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (!out.rva_find_war_overlord || !out.rva_tag_get_country || i + 0x200u > tsz) return true;
                if (t[i + 0x17Du] != 0xE8u || t[i + 0x1CCu] != 0xE8u) return true;
                int32_t rel1 = 0, rel2 = 0;
                std::memcpy(&rel1, t + i + 0x17Eu, 4u);
                std::memcpy(&rel2, t + i + 0x1CDu, 4u);
                if (static_cast<int64_t>(pe.text.va + i + 0x182u) + rel1 == static_cast<int64_t>(out.rva_tag_get_country) &&
                    static_cast<int64_t>(pe.text.va + i + 0x1D1u) + rel2 == static_cast<int64_t>(out.rva_find_war_overlord)) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w26_war && m_w26_war != r) d_w26_war = true; else m_w26_war = r;
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
                0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x20,
                0x48, 0x63, 0x5A, 0x0C, 0x45, 0x33, 0xC0
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (i + 0x200u > tsz) return true;
                if (t[i + 0xE2u] == 0xE8u && t[i + 0xEDu] == 0xE8u) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w26_sub && m_w26_sub != r) d_w26_sub = true; else m_w26_sub = r;
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x89, 0x5C, 0x24, 0x10, 0x56, 0x48, 0x83, 0xEC, 0x10,
                0x48, 0x8B, 0x99, 0x80, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0xDA,
                0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00
            };
            m_w26_smax = FindUniqueRawText(pe, kPat, sizeof(kPat));
        }
        {
            static constexpr uint8_t kPat[] = {
                0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x08, 0x49, 0x89, 0x73, 0x10,
                0x57, 0x48, 0x81, 0xEC, 0xF0, 0x00, 0x00, 0x00
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t i) {
                if (i + 0x200u > tsz) return true;
                if (t[i + 19u] != 0x48u || t[i + 20u] != 0x8Bu ||
                    (t[i + 21u] != 0xFAu && t[i + 21u] != 0xDAu) ||
                    t[i + 22u] != 0x48u || t[i + 23u] != 0x8Bu || t[i + 24u] != 0xF1u ||
                    t[i + 25u] != 0x80u || t[i + 26u] != 0x3Du) return true;
                const uint32_t r = pe.text.va + i;
                if (t[i + 0x159u] == 0x83u && t[i + 0x15Au] == 0xBEu &&
                    t[i + 0x15Bu] == 0xD4u && t[i + 0x15Cu] == 0x09u && t[i + 0x15Du] == 0x00u && t[i + 0x15Eu] == 0x00u) {
                    if (m_w25_dv && m_w25_dv != r) d_w25_dv = true; else m_w25_dv = r;
                } else if (t[i + 0x177u] == 0x83u && t[i + 0x178u] == 0xBEu &&
                           t[i + 0x179u] == 0xCCu && t[i + 0x17Au] == 0x08u && t[i + 0x17Bu] == 0x00u && t[i + 0x17Cu] == 0x00u) {
                    if (m_w26_da && m_w26_da != r) d_w26_da = true; else m_w26_da = r;
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x40, 0x55, 0x41, 0x54, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x30,
                0x45, 0x33, 0xE4, 0x41, 0xBF, 0x01, 0x00, 0x00, 0x00,
                0x48, 0x8B, 0xE9, 0x44, 0x89, 0xA1, 0x24, 0x01
            };
            m_w26_frt = FindUniqueRawText(pe, kPat, sizeof(kPat));
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x8B, 0x53, 0x40, 0x48, 0x89, 0x7C, 0x24, 0x30, 0x33, 0xFF, 0x48, 0x85, 0xD2
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t pos) {
                if (pos < 14u) return true;
                const uint32_t i = pos - 14u;
                if (i + 0x200u > tsz) return true;
                if (t[i] != 0x40u || t[i + 1u] != 0x53u || t[i + 2u] != 0x48u || t[i + 3u] != 0x83u ||
                    t[i + 4u] != 0xECu || t[i + 5u] != 0x20u || t[i + 6u] != 0x48u || t[i + 7u] != 0x8Bu ||
                    t[i + 8u] != 0x19u || t[i + 9u] != 0x48u || t[i + 10u] != 0x85u || t[i + 11u] != 0xDBu ||
                    t[i + 12u] != 0x74u) return true;
                for (uint32_t k = 0x60u; k + 5u <= 0x80u; ++k) {
                    if (t[i + k] == 0xBAu && t[i + k + 1u] == 0x60u && t[i + k + 2u] == 0x00u &&
                        t[i + k + 3u] == 0x00u && t[i + k + 4u] == 0x00u) {
                        const uint32_t r = pe.text.va + i;
                        if (m_w23_60 && m_w23_60 != r) d_w23_60 = true; else m_w23_60 = r;
                        break;
                    }
                }
                return true;
            });
        }
        {
            static constexpr uint8_t kPat[] = {
                0x48, 0x63, 0xC8, 0x48, 0x8B, 0x43, 0x30, 0x48, 0x8B, 0x14, 0xC8,
                0x48, 0x85, 0xD2, 0x74
            };
            ForEachRawTextMatch(pe, kPat, nullptr, sizeof(kPat), [&](uint32_t pos) {
                if (!out.rva_tag_get_index || pos < 26u) return true;
                const uint32_t i = pos - 26u;
                if (i + 0x200u > tsz) return true;
                if (t[i] != 0x40u || t[i + 1u] != 0x53u || t[i + 2u] != 0x48u || t[i + 3u] != 0x83u ||
                    t[i + 4u] != 0xECu || t[i + 5u] != 0x20u || t[i + 6u] != 0x83u || t[i + 7u] != 0x3Au ||
                    t[i + 8u] != 0x00u || t[i + 9u] != 0x48u || t[i + 10u] != 0x8Bu || t[i + 11u] != 0xD9u ||
                    t[i + 12u] != 0x75u || t[i + 13u] != 0x04u || t[i + 14u] != 0x33u || t[i + 15u] != 0xC0u ||
                    t[i + 16u] != 0xEBu || t[i + 17u] != 0x08u || t[i + 18u] != 0x48u || t[i + 19u] != 0x8Bu ||
                    t[i + 20u] != 0xCAu || t[i + 21u] != 0xE8u ||
                    t[i + 42u] != 0x48u || t[i + 43u] != 0xC7u || t[i + 44u] != 0x82u || t[i + 45u] != 0xF0u ||
                    t[i + 46u] != 0x00u || t[i + 47u] != 0x00u || t[i + 48u] != 0x00u) return true;
                int32_t rel = 0; std::memcpy(&rel, t + i + 22u, 4u);
                if (static_cast<int64_t>(pe.text.va + i + 26u) + rel == static_cast<int64_t>(out.rva_tag_get_index)) {
                    const uint32_t r = pe.text.va + i;
                    if (m_w23_clr && m_w23_clr != r) d_w23_clr = true; else m_w23_clr = r;
                }
                return true;
            });
        }
        if (tl_aob_collect) return;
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
                if (p[0x4Bu] == 0xE8u) {
                    int32_t rel = 0; std::memcpy(&rel, p + 0x4Cu, 4u);
                    const int64_t dst = static_cast<int64_t>(m_w25_tiv + 0x50u) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40u)) {
                        out.rva_check_scope_valid = static_cast<uint32_t>(dst);
                    }
                }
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
    rvas.push_back(s.rva_sup_lambda6);
    rvas.push_back(s.rva_sup_lambda6_callee);
    rvas.push_back(s.rva_sup_lambda4);
    rvas.push_back(s.rva_sup_lambda4_callee);
    rvas.push_back(s.rva_sup_lambda_rst);
    rvas.push_back(s.rva_sup_lambda_rst_callee);
    rvas.push_back(s.rva_clear_scope_tree);
    rvas.push_back(s.rva_clear_scope_tree_append);
    rvas.push_back(s.rva_matches_ctry_tag);
    rvas.push_back(s.rva_mct_scope_ctor);
    rvas.push_back(s.rva_mct_scope_dtor);
    rvas.push_back(s.rva_mct_eval_dyn_tag);
    rvas.push_back(s.rva_mct_resolve_tag);
    rvas.push_back(s.rva_mct_tag_idx);
    rvas.push_back(s.rva_ci_rh_lookup);
    rvas.push_back(s.rva_crt_locale_changed);
    rvas.push_back(s.rva_grad_border_fill);
    rvas.push_back(s.rva_sup_dist_fn);
    rvas.push_back(s.rva_sup_dist_idiv_loop);
    rvas.push_back(s.rva_sup_dist_nonlast);
    rvas.push_back(s.rva_sup_dist_last);
    rvas.push_back(s.rva_sup_node_stable_sort);
    rvas.push_back(s.rva_army_member_lambda);
    rvas.push_back(s.rva_strat_air_lambda);
    rvas.push_back(s.rva_strat_air_lambda_callee);
    rvas.push_back(s.rva_parfor_trade_p1);
    rvas.push_back(s.rva_lambda_trade_p1);
    rvas.push_back(s.rva_find_locator_or_bone);
    rvas.push_back(s.rva_find_bone_by_name);
    rvas.push_back(s.rva_land_astar);
    rvas.push_back(s.rva_army_calc_org_regain);
    rvas.push_back(s.rva_org_scope_patch_site);
    rvas.push_back(s.rva_org_scope_skip_dst);
    rvas.push_back(s.rva_frontline_dbg_fn);
    rvas.push_back(s.rva_frontline_dbg_start);
    rvas.push_back(s.rva_frontline_dbg_end);
    rvas.push_back(s.rva_frontline_dbg_stub);
    rvas.push_back(s.rva_refptr_get_mut);
    rvas.push_back(s.rva_refptr_get_const);
    rvas.push_back(s.rva_assert_enabled_flag);
    rvas.push_back(s.rva_update_borders_fn);
    rvas.push_back(s.rva_bdr_p3_entry);
    rvas.push_back(s.rva_bdr_arg3_entry);
    rvas.push_back(s.rva_bdr_arg3_skip);
    rvas.push_back(s.rva_bdr_arg3_loop);
    rvas.push_back(s.rva_bdr_arg3_next);
    rvas.push_back(s.rva_bdr_hl_scan);
    rvas.push_back(s.rva_bdr_hl_miss);
    rvas.push_back(s.rva_bdr_hl_hit);
    rvas.push_back(s.rva_sup_ctry2_prov);
    rvas.push_back(s.rva_sup_ctry2_helper);
    rvas.push_back(s.rva_sup_ctry2_mul);
    rvas.push_back(s.rva_equip_valid_chain);
    rvas.push_back(s.rva_eq_scope_ctor);
    rvas.push_back(s.rva_eq_scope_set_ctry);
    rvas.push_back(s.rva_eq_scope_dtor);
    rvas.push_back(s.rva_calc_strength_ratio);
    rvas.push_back(s.rva_openlist_bfs_fn);
    for (size_t i = 0; i < 5u; ++i) {
        rvas.push_back(s.rva_openlist_idiv[i]);
    }
    rvas.push_back(s.rva_file_logger_flush);
    rvas.push_back(s.rva_vfile_physfs_vtbl);
    rvas.push_back(s.rva_worker_wake_n);
    rvas.push_back(s.rva_worker_wake_slot);
    rvas.push_back(s.rva_prod_hourly_update);
    rvas.push_back(s.rva_supply_flow_collect);
    rvas.push_back(s.rva_arena_alloc40_zero);
    rvas.push_back(s.rva_sup_lambda_sort);
    rvas.push_back(s.rva_sup_lambda_ctry_prov);
    rvas.push_back(s.rva_sup_lambda_deref);
    rvas.push_back(s.rva_sup_lambda_ctry_prov_c2);
    rvas.push_back(s.rva_sup_lambda_ctry_upd);
    rvas.push_back(s.rva_sup_lambda_ctry_upd_c);
    rvas.push_back(s.rva_sup_lambda_prov_mod);
    rvas.push_back(s.rva_sup_lambda_pm_c1);
    rvas.push_back(s.rva_sup_lambda_pm_mod);
    rvas.push_back(s.rva_sup_lambda_pm_c2);
    rvas.push_back(s.rva_sup_lambda_pm_c3);
    rvas.push_back(s.rva_prod_line_can_produce);
    rvas.push_back(s.rva_crt_memcmp);
    rvas.push_back(s.rva_sup_route_minvals);
    rvas.push_back(s.rva_unit_str_cap);
    rvas.push_back(s.rva_resolve_handle);
    rvas.push_back(s.rva_airbase_metric_vfunc);
    rvas.push_back(s.rva_calc_air_score);
    rvas.push_back(s.rva_collect_mission_wings);
    rvas.push_back(s.rva_mod_create_breakdown);
    rvas.push_back(s.rva_std_str_assign);
    rvas.push_back(s.rva_mod_push_child);
    rvas.push_back(s.rva_mod_copy_scaled);
    rvas.push_back(s.rva_mod_children_resize);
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
        s.rvm_tok_20,
        s.rvm_tok_18,
        s.rvm_tok_28,
        s.sup_lambda_pm_mod_id,
        s.array_insert_8_count,
        s.find_hash_str_count,
        s.mod_local_res_factor_id,
        s.ally_rel_type_id,
        s.find_obj_by_id8_count,
        s.dec_can_take_mod_id,
        s.org_dyn_mod_id,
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
    extra[276] = s.near_sup_lambda6;
    extra[277] = s.near_sup_lambda4;
    extra[278] = s.near_sup_lambda_rst;
    extra[279] = s.near_clear_scope_tree;
    extra[280] = s.near_matches_ctry_tag;
    extra[281] = s.near_ci_rh_lookup;
    extra[282] = s.near_grad_border_fill;
    extra[283] = s.near_sup_dist_fn;
    extra[284] = s.near_sup_node_stable_sort;
    extra[285] = s.near_army_member_lambda;
    extra[286] = s.near_strat_air_lambda;
    extra[287] = s.near_parfor_trade_p1;
    extra[288] = s.near_lambda_trade_p1;
    extra[289] = s.near_find_locator_or_bone;
    extra[290] = s.near_find_bone_by_name;
    extra[291] = s.near_land_astar;
    extra[292] = s.near_army_calc_org_regain;
    extra[293] = s.near_frontline_dbg_fn;
    extra[294] = s.near_refptr_get_mut;
    extra[295] = s.near_refptr_get_const;
    extra[296] = s.near_update_borders_fn;
    extra[297] = s.near_sup_ctry2_prov;
    extra[298] = s.near_equip_valid_chain;
    extra[299] = s.near_calc_strength_ratio;
    extra[300] = s.near_openlist_bfs_fn;
    extra[301] = s.near_file_logger_flush;
    extra[302] = s.near_worker_wake_n;
    extra[303] = s.near_prod_hourly_update;
    extra[304] = s.near_supply_flow_collect;
    extra[305] = s.near_arena_alloc40_zero;
    extra[306] = s.near_worker_wake;
    extra[307] = s.near_sup_lambda_sort;
    extra[308] = s.near_sup_lambda_ctry_prov;
    extra[309] = s.near_sup_lambda_ctry_upd;
    extra[310] = s.near_sup_lambda_prov_mod;
    extra[311] = s.near_prod_line_can_produce;
    extra[312] = s.near_weather_mod_add;
    extra[313] = s.near_crt_memcmp;
    extra[314] = s.near_sup_route_minvals;
    extra[315] = s.near_unit_str_cap;
    extra[316] = s.near_airbase_metric_vfunc;
    extra[317] = s.near_calc_air_score;
    extra[318] = s.near_collect_mission_wings;
    extra[319] = s.near_mod_create_breakdown;
    extra[320] = s.near_std_str_assign;
    extra[321] = s.near_mod_push_child;
    extra[322] = s.near_mod_copy_scaled;
}

void UnpackFromVectors(const std::vector<uint32_t>& rvas,
                       const std::vector<uint32_t>& offs,
                       const uint8_t extra[kExtraBytes],
                       ResolvedSigs& s) {
    size_t ri = 0u;

    s.iat_heap_alloc         = rvas[ri++];
    s.iat_heap_free          = rvas[ri++];
    s.iat_heap_realloc       = rvas[ri++];
    s.iat_heap_size          = rvas[ri++];
    s.iat_switch_to_thread   = rvas[ri++];
    s.rva_crt_heap_ptr       = rvas[ri++];
    s.rva_mod_def_db_ptr     = rvas[ri++];
    s.rva_dlc_mask_fn_ptr    = rvas[ri++];
    s.rva_task_wait          = rvas[ri++];
    s.rva_task_add_worker    = rvas[ri++];
    s.rva_worker_entry       = rvas[ri++];
    s.rva_task_init_base     = rvas[ri++];
    s.rva_task_init          = rvas[ri++];
    s.rva_hourly_tick        = rvas[ri++];
    s.rva_ingame_idler_vtbl  = rvas[ri++];
    s.rva_ingame_idler_upd   = rvas[ri++];
    s.rva_ingame_idler_rndr  = rvas[ri++];
    s.rva_swapchain_present  = rvas[ri++];
    s.rva_modifier_get_value = rvas[ri++];
    s.rva_var_map_find       = rvas[ri++];
    s.rva_array_insert_8[0]  = rvas[ri++];
    s.rva_array_insert_8[1]  = rvas[ri++];
    s.rva_array_insert_8[2]  = rvas[ri++];
    s.rva_array_insert_8[3]  = rvas[ri++];
    s.rva_worker_try_pop     = rvas[ri++];
    s.rva_supply_heap_sift   = rvas[ri++];
    s.rva_strategic_air_upd  = rvas[ri++];
    s.rva_gamestate_ptr      = rvas[ri++];
    s.rva_supply_heap_sift2  = rvas[ri++];
    s.rva_sparse_remove_all  = rvas[ri++];
    s.rva_varmap_try_emplace = rvas[ri++];
    s.rva_varmap_get_or_ins  = rvas[ri++];
    s.rva_tag_get_index      = rvas[ri++];
    s.rva_tag_get_country    = rvas[ri++];
    s.rva_trade_influence    = rvas[ri++];
    s.rva_tag_get_country2   = rvas[ri++];
    s.rva_frustum_cull       = rvas[ri++];
    s.rva_script_val_eval    = rvas[ri++];
    s.rva_sparse_lookup      = rvas[ri++];
    s.rva_is_at_war_with     = rvas[ri++];
    s.rva_gauss_a_ptr        = rvas[ri++];
    s.rva_gauss_b_ptr        = rvas[ri++];
    s.rva_gauss_c_ptr        = rvas[ri++];
    s.rva_score_day_ptr      = rvas[ri++];
    s.rva_score_mul_ptr      = rvas[ri++];
    s.rva_rel_can_trade      = rvas[ri++];
    s.rva_gauss_series       = rvas[ri++];
    s.rva_score_eval         = rvas[ri++];
    s.rva_rh24_try_emplace   = rvas[ri++];
    s.rva_arr4_push_back     = rvas[ri++];
    s.rva_supply_motor_ptr   = rvas[ri++];
    s.rva_hoi4_op_delete     = rvas[ri++];
    s.rva_sound_set_flag     = rvas[ri++];
    s.rva_sound_get_inner    = rvas[ri++];
    s.rva_sound_destroy      = rvas[ri++];
    s.rva_sv_formula_eval    = rvas[ri++];
    s.rva_tree48_clear       = rvas[ri++];
    s.rva_supply_motor_fac   = rvas[ri++];
    s.rva_sound_fade_upd     = rvas[ri++];
    s.rva_unit_supply_scan   = rvas[ri++];
    s.rva_varmap_clear       = rvas[ri++];
    s.rva_fixed_sqrt         = rvas[ri++];
    s.rva_supply_memo_lookup = rvas[ri++];
    s.rva_arr4_resize        = rvas[ri++];
    s.rva_missing_ref_lookup = rvas[ri++];
    s.rva_resource_calc      = rvas[ri++];
    s.rva_heap8_sift_down    = rvas[ri++];
    s.rva_state_ctrl_match   = rvas[ri++];
    s.rva_tag_is_same        = rvas[ri++];
    s.rva_supply_dijkstra1   = rvas[ri++];
    s.rva_supply_dijkstra2   = rvas[ri++];
    s.rva_dijk_sea_dist_ptr  = rvas[ri++];
    s.rva_dijk_hub_cost_a    = rvas[ri++];
    s.rva_dijk_hub_cost_b    = rvas[ri++];
    s.rva_dijk_naval_mul     = rvas[ri++];
    s.rva_dijk_naval_add     = rvas[ri++];
    s.rva_dijk_naval_min     = rvas[ri++];
    s.rva_dijk_calc_hub_cost = rvas[ri++];
    s.rva_rh12_try_emplace   = rvas[ri++];
    s.rva_naval_astar        = rvas[ri++];
    s.rva_naval_can_traverse = rvas[ri++];
    s.rva_naval_reconstruct  = rvas[ri++];
    s.rva_naval_canal_ok     = rvas[ri++];
    s.rva_naval_has_port     = rvas[ri++];
    s.rva_state_res_output   = rvas[ri++];
    s.rva_game_static_ptr    = rvas[ri++];
    s.rva_has_active_res     = rvas[ri++];
    s.rva_find_state_path    = rvas[ri++];
    s.rva_find_war_overlord  = rvas[ri++];
    s.rva_find_ally_overlord = rvas[ri++];
    s.rva_supply_motor_req   = rvas[ri++];
    s.rva_bsearch40          = rvas[ri++];
    s.rva_airbase_update     = rvas[ri++];
    s.rva_state_trade_sync   = rvas[ri++];
    s.rva_sort_item16        = rvas[ri++];
    s.rva_fill_u16           = rvas[ri++];
    s.rva_ringbuf_accum64    = rvas[ri++];
    s.rva_gauss_mul_leaf     = rvas[ri++];
    s.rva_state_path_recon   = rvas[ri++];
    s.rva_is_allied_slow     = rvas[ri++];
    s.rva_air_wing_check1    = rvas[ri++];
    s.rva_air_wing_check2    = rvas[ri++];
    s.rva_air_wing_check3    = rvas[ri++];
    s.rva_air_wing_stat      = rvas[ri++];
    s.rva_air_table_ptr      = rvas[ri++];
    s.rva_air_mult_ptr       = rvas[ri++];
    s.rva_hoi4_op_new        = rvas[ri++];
    s.rva_trade_item_ctor    = rvas[ri++];
    s.rva_trade_entry_dtor   = rvas[ri++];
    s.rva_trade_arr_erase    = rvas[ri++];
    s.rva_airbase_count_sum  = rvas[ri++];
    s.rva_state_get_mod_val  = rvas[ri++];
    s.rva_state_get_res_base = rvas[ri++];
    s.rva_reset_supply_work  = rvas[ri++];
    s.rva_reset_sparse_data  = rvas[ri++];
    s.rva_sparse_clear_arr   = rvas[ri++];
    s.rva_supply_clear_b8    = rvas[ri++];
    s.rva_supply_clear_2a8   = rvas[ri++];
    s.rva_zlib_deflate_init2 = rvas[ri++];
    s.rva_zlib_deflate       = rvas[ri++];
    s.rva_zlib_deflate_end   = rvas[ri++];
    s.rva_zlib_deflate_reset = rvas[ri++];
    s.rva_zlib_inflate_init2 = rvas[ri++];
    s.rva_zlib_inflate_init  = rvas[ri++];
    s.rva_zlib_inflate       = rvas[ri++];
    s.rva_zlib_inflate_end   = rvas[ri++];
    s.rva_zlib_crc32_little  = rvas[ri++];
    s.rva_zlib_adler32       = rvas[ri++];
    s.rva_md5_transform      = rvas[ri++];
    s.rva_murmurhash3_stream = rvas[ri++];
    s.rva_mp_send_chunk      = rvas[ri++];
    s.rva_mp_recv_chunk      = rvas[ri++];
    s.rva_sv_guard_ctor      = rvas[ri++];
    s.rva_sv_guard_dtor      = rvas[ri++];
    s.rva_and_trig_eval      = rvas[ri++];
    s.rva_nor_trig_eval      = rvas[ri++];
    s.rva_or_trig_eval       = rvas[ri++];
    s.rva_sort_render16      = rvas[ri++];
    s.rva_get_token_str      = rvas[ri++];
    s.rva_grow_str_table     = rvas[ri++];
    s.rva_tok_init_flag      = rvas[ri++];
    s.rva_tok_max_idx        = rvas[ri++];
    s.rva_tok_empty_str      = rvas[ri++];
    s.rva_tok_rwlock         = rvas[ri++];
    s.rva_tok_str_table      = rvas[ri++];
    s.rva_flip_dir           = rvas[ri++];
    s.rva_sup_par_reset      = rvas[ri++];
    s.rva_sup_par_merge      = rvas[ri++];
    s.rva_sup_arr_ins1       = rvas[ri++];
    s.rva_sup_arr_ins2       = rvas[ri++];
    s.rva_has_block_order    = rvas[ri++];
    for (size_t i = 0; i < kMaxFindHashStrSites; ++i) {
        s.rva_find_hash_str[i] = rvas[ri++];
    }
    s.rva_peace_apply_treaty  = rvas[ri++];
    s.rva_peace_return_occ    = rvas[ri++];
    s.rva_peace_on_actions    = rvas[ri++];
    s.rva_state_return_occ    = rvas[ri++];
    s.rva_state_set_ctrl      = rvas[ri++];
    s.rva_enemies_rebuild_dty = rvas[ri++];
    s.rva_enemies_reg_provs   = rvas[ri++];
    s.rva_arr8_push_back      = rvas[ri++];
    s.rva_sup_par_score_accum = rvas[ri++];
    s.rva_state_get_res_amt   = rvas[ri++];
    s.rva_state_res_export    = rvas[ri++];
    s.rva_state_extra_res_fn  = rvas[ri++];
    s.rva_fixed_sqrt_wrap     = rvas[ri++];
    s.rva_map_get_dist        = rvas[ri++];
    s.rva_sup_score_emplace16 = rvas[ri++];
    s.rva_heap32_sift_down    = rvas[ri++];
    s.rva_can_pass_state_own  = rvas[ri++];
    s.rva_can_naval_sup_adj   = rvas[ri++];
    s.rva_adj_get_edge        = rvas[ri++];
    s.rva_adj_can_pass_a      = rvas[ri++];
    s.rva_adj_get_strat_navy  = rvas[ri++];
    s.rva_adj_check_sea_1     = rvas[ri++];
    s.rva_adj_check_sea_2     = rvas[ri++];
    s.rva_adj_check_rule      = rvas[ri++];
    s.rva_adj_can_pass_b      = rvas[ri++];
    s.rva_sup_naval_rail      = rvas[ri++];
    s.rva_sup_erms_site[0]    = rvas[ri++];
    s.rva_sup_erms_site[1]    = rvas[ri++];
    s.rva_sup_erms_site[2]    = rvas[ri++];
    s.rva_weather_hourly_math = rvas[ri++];
    s.rva_weather_const_sub   = rvas[ri++];
    s.rva_weather_const_mul   = rvas[ri++];
    s.rva_weather_log_flag    = rvas[ri++];
    s.rva_weather_mod_clear   = rvas[ri++];
    s.rva_weather_mod_getdef  = rvas[ri++];
    s.rva_weather_mod_add     = rvas[ri++];
    s.rva_sup_unit_weight     = rvas[ri++];
    s.rva_sup_unit_weight_mul = rvas[ri++];
    s.rva_sup_prov_collect    = rvas[ri++];
    s.rva_air_wing_flag_sum   = rvas[ri++];
    s.rva_air_get_bases_list  = rvas[ri++];
    s.rva_entity_dirty_check  = rvas[ri++];
    s.rva_entity_chk_fn1      = rvas[ri++];
    s.rva_entity_chk_fn2      = rvas[ri++];
    s.rva_entity_chk_fn3      = rvas[ri++];
    s.rva_burning_toggle      = rvas[ri++];
    s.rva_burning_set_on      = rvas[ri++];
    s.rva_burning_anim_fn1    = rvas[ri++];
    s.rva_burning_anim_fn2    = rvas[ri++];
    s.rva_burning_idle_str    = rvas[ri++];
    s.rva_get_temp_varmap     = rvas[ri++];
    s.rva_varmap_get_var      = rvas[ri++];
    s.rva_varmap_has_var      = rvas[ri++];
    s.rva_rh160_try_emplace   = rvas[ri++];
    s.rva_startup_pair_loop   = rvas[ri++];
    s.rva_startup_pair_cont   = rvas[ri++];
    s.rva_w3_frustum_loop     = rvas[ri++];
    s.rva_w3_frustum_cull     = rvas[ri++];
    s.rva_w3_frustum_pass     = rvas[ri++];
    s.rva_gmap_update         = rvas[ri++];
    s.rva_trade_eligible_scan = rvas[ri++];
    s.rva_arr24_resize        = rvas[ri++];
    s.rva_bldg_health_ratio   = rvas[ri++];
    s.rva_entity_anim_update  = rvas[ri++];
    s.rva_str_hashmap_find    = rvas[ri++];
    s.rva_switch_to_thread_thunk = rvas[ri++];
    s.rva_hourly_wait_yield      = rvas[ri++];
    s.rva_pdx_new_del_alloc      = rvas[ri++];
    s.rva_small_alloc_vtbl       = rvas[ri++];
    s.rva_prov_get_dist          = rvas[ri++];
    s.rva_sup_dist_mul_ptr       = rvas[ri++];
    s.rva_update_naval_zones     = rvas[ri++];
    s.rva_get_naval_access       = rvas[ri++];
    s.rva_can_pass_naval_reg     = rvas[ri++];
    s.rva_rail_river_dijk        = rvas[ri++];
    s.rva_rail_res_arr_ctor      = rvas[ri++];
    s.rva_rail_res_assign        = rvas[ri++];
    s.rva_river_mgr_ptr          = rvas[ri++];
    s.rva_river_lvl_ptr          = rvas[ri++];
    s.rva_rail_cap_g1            = rvas[ri++];
    s.rva_rail_cap_g2            = rvas[ri++];
    s.rva_rail_cap_g3            = rvas[ri++];
    s.rva_supply_prov_range_dtor = rvas[ri++];
    s.rva_supply_obj_e8_dtor     = rvas[ri++];
    s.rva_supply_obj_60_dtor     = rvas[ri++];
    s.rva_gs_find_int32_arr      = rvas[ri++];
    s.rva_rh24_pair64_find       = rvas[ri++];
    s.rva_clear_ctry_slot_f0     = rvas[ri++];
    for (size_t i = 0; i < ResolvedSigs::kMaxFindObjById8Sites; ++i) {
        s.rva_find_obj_by_id8[i] = rvas[ri++];
    }
    s.rva_trigger_is_valid       = rvas[ri++];
    s.rva_acquire_temp_varmap    = rvas[ri++];
    s.rva_sorted_equip_ratio16   = rvas[ri++];
    s.rva_sorted_equip_ratio24   = rvas[ri++];
    s.rva_decision_visible       = rvas[ri++];
    s.rva_prof_enabled_flag      = rvas[ri++];
    s.rva_trig_log_flag          = rvas[ri++];
    s.rva_check_scope_valid      = rvas[ri++];
    s.rva_hoi4_tls_index         = rvas[ri++];
    s.rva_decision_nochecks      = rvas[ri++];
    s.rva_scope_ctor             = rvas[ri++];
    s.rva_scope_set_ctry         = rvas[ri++];
    s.rva_scope_dtor             = rvas[ri++];
    s.rva_has_war_between_provs  = rvas[ri++];
    s.rva_subunit_matches_list   = rvas[ri++];
    s.rva_cat_id_to_mask         = rvas[ri++];
    s.rva_subunit_cat_mask       = rvas[ri++];
    s.rva_decision_available     = rvas[ri++];
    s.rva_supply_max_prov_val    = rvas[ri++];
    s.rva_update_front_flags     = rvas[ri++];
    s.rva_zlib_inflate_reset     = rvas[ri++];
    s.rva_delete_2d_object       = rvas[ri++];
    s.rva_unregister_2d_obj      = rvas[ri++];
    s.rva_remove_ptr_arr         = rvas[ri++];
    s.rva_any_ctry_rel_state2    = rvas[ri++];
    s.rva_get_prov_edge_target   = rvas[ri++];
    s.rva_find_sorted_entry12    = rvas[ri++];
    s.rva_get_or_load_shader     = rvas[ri++];
    s.rva_open_texture_file      = rvas[ri++];
    s.rva_msvc_str_dtor          = rvas[ri++];
    s.rva_update_2d_tree         = rvas[ri++];
    s.rva_mp_send_chunks         = rvas[ri++];
    s.rva_mp_on_chunk_rx         = rvas[ri++];
    s.rva_mp_start_transfer      = rvas[ri++];
    s.rva_mp_transfer_dtor       = rvas[ri++];
    s.rva_mp_op_new              = rvas[ri++];
    s.rva_mp_send_chunk_ctor     = rvas[ri++];
    s.rva_mp_post_command        = rvas[ri++];
    s.rva_mp_steam_send_pkt      = rvas[ri++];
    s.rva_locked_remove_ptr      = rvas[ri++];
    s.rva_locked_rem_lock        = rvas[ri++];
    s.rva_locked_rem_unlock      = rvas[ri++];
    s.rva_locked_rem_mtx         = rvas[ri++];
    s.rva_effect_execute         = rvas[ri++];
    s.rva_effect_check_scope     = rvas[ri++];
    s.rva_effect_log_slot        = rvas[ri++];
    s.rva_effect_list_exec       = rvas[ri++];
    s.rva_build_var_name         = rvas[ri++];
    s.rva_resolve_varmap         = rvas[ri++];
    s.rva_is_in_array_trig       = rvas[ri++];
    s.rva_cgui_cleanup           = rvas[ri++];
    s.rva_cgui_post_cleanup      = rvas[ri++];
    s.rva_equip_is_all_zero      = rvas[ri++];
    s.rva_equip_get_amount       = rvas[ri++];
    s.rva_country_tag_mgr        = rvas[ri++];
    s.rva_order_get_root         = rvas[ri++];
    s.rva_order_get_parent       = rvas[ri++];
    s.rva_order_update_cache     = rvas[ri++];
    s.rva_rwlock_wlock           = rvas[ri++];
    s.rva_rwlock_wunlock         = rvas[ri++];
    s.rva_order_find_owner       = rvas[ri++];
    s.rva_accum_subunit_stats    = rvas[ri++];
    s.rva_land_astar_zero_loop   = rvas[ri++];
    s.rva_tshare_v16             = rvas[ri++];
    s.rva_railway_astar          = rvas[ri++];
    s.rva_parfor_ai_update       = rvas[ri++];
    s.rva_lambda_ai_update       = rvas[ri++];
    s.rva_parfor_ctry_hourly     = rvas[ri++];
    s.rva_lambda_ctry_hourly     = rvas[ri++];
    s.rva_fn_ctry_hourly_body    = rvas[ri++];
    s.rva_parfor_ctry_daily      = rvas[ri++];
    s.rva_lambda_ctry_daily      = rvas[ri++];
    s.rva_fn_ctry_daily_body     = rvas[ri++];
    s.rva_parfor_sup_ctry        = rvas[ri++];
    s.rva_lambda_sup_ctry        = rvas[ri++];
    s.rva_fn_sup_ctry_body       = rvas[ri++];
    s.rva_theatre_begin_bundle    = rvas[ri++];
    s.rva_theatre_end_bundle      = rvas[ri++];
    s.rva_theatre_batch_refcount  = rvas[ri++];
    s.rva_theatre_batch_refcount2 = rvas[ri++];
    s.rva_event_exec_immediate    = rvas[ri++];
    s.rva_select_event_option     = rvas[ri++];
    s.rva_carea_add_province      = rvas[ri++];
    s.rva_carea_prov_register     = rvas[ri++];
    s.rva_carea_arr_push          = rvas[ri++];
    s.rva_carea_dirty_guard       = rvas[ri++];
    s.rva_carea_dirty_flag        = rvas[ri++];
    s.rva_carea_match_entries     = rvas[ri++];
    s.rva_carea_resolve_alt       = rvas[ri++];
    s.rva_carea_has_common_pair16 = rvas[ri++];
    s.rva_diplo_has_special_rel   = rvas[ri++];
    s.rva_diplo_has_access_to     = rvas[ri++];
    s.rva_diplo_has_wargoal_action = rvas[ri++];
    s.rva_scripted_win_mgr_upd    = rvas[ri++];
    s.rva_localq_try_pop          = rvas[ri++];
    s.rva_globalq_try_pop         = rvas[ri++];
    s.rva_worker_wake             = rvas[ri++];
    s.rva_parfor_sup_nonlocal     = rvas[ri++];
    s.rva_lambda_sup_nonlocal     = rvas[ri++];
    s.rva_fb_sup_nonlocal         = rvas[ri++];
    s.rva_parfor_ctry_daily2      = rvas[ri++];
    s.rva_lambda_ctry_daily2      = rvas[ri++];
    s.rva_fb_ctry_daily2          = rvas[ri++];
    s.rva_parfor_active_ctry      = rvas[ri++];
    s.rva_lambda_active_ctry      = rvas[ri++];
    s.rva_fb_active_ctry          = rvas[ri++];
    s.rva_parfor_trade_p2         = rvas[ri++];
    s.rva_lambda_trade_p2         = rvas[ri++];
    s.rva_fb_trade_p2             = rvas[ri++];
    s.rva_parfor_sup_score        = rvas[ri++];
    s.rva_lambda_sup_score        = rvas[ri++];
    s.rva_fb_sup_score            = rvas[ri++];
    s.rva_parfor_sup_rail         = rvas[ri++];
    s.rva_lambda_sup_rail         = rvas[ri++];
    s.rva_fb_sup_rail             = rvas[ri++];
    s.rva_supply_update_main      = rvas[ri++];
    s.rva_supply_nonlocal_route   = rvas[ri++];
    s.rva_rebuild_hub_rail        = rvas[ri++];
    s.rva_supply_hub_prov_dist    = rvas[ri++];
    s.rva_supply_hub_ally_motor   = rvas[ri++];
    s.rva_trig_ret_false          = rvas[ri++];
    s.rva_trig_req_zero           = rvas[ri++];
    s.rva_scripted_trig_eval      = rvas[ri++];
    s.rva_has_idea_trig_eval      = rvas[ri++];
    s.rva_idea_is_char_token      = rvas[ri++];
    s.rva_ctry_flag_trig_eval     = rvas[ri++];
    s.rva_glob_flag_trig_eval     = rvas[ri++];
    s.rva_flag_container_find     = rvas[ri++];
    s.rva_flag_container_add      = rvas[ri++];
    s.rva_flag_container_rem      = rvas[ri++];
    s.rva_has_tech_trig_eval      = rvas[ri++];
    s.rva_is_neighbor_trig_eval   = rvas[ri++];
    s.rva_has_war_with_trig_eval  = rvas[ri++];
    s.rva_is_major_trig_eval      = rvas[ri++];
    s.rva_has_gov_trig_eval       = rvas[ri++];
    s.rva_orig_tag_trig_eval      = rvas[ri++];
    s.rva_tag_trig_eval           = rvas[ri++];
    s.rva_on_actions_fire         = rvas[ri++];
    s.rva_foreach_scope_eff_exec  = rvas[ri++];
    s.rva_update_country_trade    = rvas[ri++];
    s.rva_sv_get_or_create_var    = rvas[ri++];
    s.rva_sv_clear_var            = rvas[ri++];
    s.rva_varmap_clear_arr        = rvas[ri++];
    s.rva_sv_special_token        = rvas[ri++];
    s.rva_ctry_calc_modifier      = rvas[ri++];
    s.rva_dyn_mod_add_to          = rvas[ri++];
    s.rva_mod_add_single          = rvas[ri++];
    s.rva_mod_clear               = rvas[ri++];
    s.rva_mod_dtor                = rvas[ri++];
    s.rva_parfor_ai_update_v3     = rvas[ri++];
    s.rva_lambda_ai_update_v3     = rvas[ri++];
    s.rva_parfor_sup_consumer     = rvas[ri++];
    s.rva_lambda_sup_consumer     = rvas[ri++];
    s.rva_parfor_sup_prov         = rvas[ri++];
    s.rva_lambda_sup_prov         = rvas[ri++];
    s.rva_parfor_sup_hub          = rvas[ri++];
    s.rva_lambda_sup_hub          = rvas[ri++];
    s.rva_parfor_sup_ctry2        = rvas[ri++];
    s.rva_lambda_sup_ctry2        = rvas[ri++];
    s.rva_ai_role_template_score  = rvas[ri++];
    s.rva_scripted_diplo_v34      = rvas[ri++];
    s.rva_scripted_diplo_v39      = rvas[ri++];
    s.rva_scripted_diplo_v60      = rvas[ri++];
    s.rva_reinforce_hourly_upd    = rvas[ri++];
    s.rva_reinforce_upd_equip     = rvas[ri++];
    s.rva_army_apply_attrition    = rvas[ri++];
    s.rva_naval_mission_hourly    = rvas[ri++];
    s.rva_naval_spot_start        = rvas[ri++];
    s.rva_naval_spot_mid          = rvas[ri++];
    s.rva_naval_spot_end          = rvas[ri++];
    s.rva_is_oos_log_enabled      = rvas[ri++];
    s.rva_tf_comp_subtract        = rvas[ri++];
    s.rva_find_reinf_tf           = rvas[ri++];
    s.rva_tf_check_comp           = rvas[ri++];
    s.rva_tf_get_mod_value        = rvas[ri++];
    s.rva_render_2d_tree          = rvas[ri++];
    s.rva_gui_global_ptr          = rvas[ri++];
    s.rva_ptr_arr_push_back       = rvas[ri++];
    s.rva_entity_quadtree_upd     = rvas[ri++];
    s.rva_decision_cat_list_upd   = rvas[ri++];
    s.rva_decision_cat_alert_upd  = rvas[ri++];
    s.rva_gather_overlay_gui      = rvas[ri++];
    s.rva_dec_mgr_rebuild         = rvas[ri++];
    s.rva_dec_mgr_clear           = rvas[ri++];
    s.rva_dec_mgr_dtor            = rvas[ri++];
    s.rva_loc_find_by_hash        = rvas[ri++];
    s.rva_loc_mutator1            = rvas[ri++];
    s.rva_loc_mutator2            = rvas[ri++];
    s.rva_loc_mutator3            = rvas[ri++];
    s.rva_country_army_loop       = rvas[ri++];
    s.rva_meta_trig_eval          = rvas[ri++];
    s.rva_meta_trig_tt1           = rvas[ri++];
    s.rva_meta_trig_tt2           = rvas[ri++];
    s.rva_meta_eff_exec           = rvas[ri++];
    s.rva_meta_eff_tt             = rvas[ri++];
    s.rva_sup_lambda6             = rvas[ri++];
    s.rva_sup_lambda6_callee      = rvas[ri++];
    s.rva_sup_lambda4             = rvas[ri++];
    s.rva_sup_lambda4_callee      = rvas[ri++];
    s.rva_sup_lambda_rst          = rvas[ri++];
    s.rva_sup_lambda_rst_callee   = rvas[ri++];
    s.rva_clear_scope_tree        = rvas[ri++];
    s.rva_clear_scope_tree_append = rvas[ri++];
    s.rva_matches_ctry_tag        = rvas[ri++];
    s.rva_mct_scope_ctor          = rvas[ri++];
    s.rva_mct_scope_dtor          = rvas[ri++];
    s.rva_mct_eval_dyn_tag        = rvas[ri++];
    s.rva_mct_resolve_tag         = rvas[ri++];
    s.rva_mct_tag_idx             = rvas[ri++];
    s.rva_ci_rh_lookup            = rvas[ri++];
    s.rva_crt_locale_changed      = rvas[ri++];
    s.rva_grad_border_fill        = rvas[ri++];
    s.rva_sup_dist_fn             = rvas[ri++];
    s.rva_sup_dist_idiv_loop      = rvas[ri++];
    s.rva_sup_dist_nonlast        = rvas[ri++];
    s.rva_sup_dist_last           = rvas[ri++];
    s.rva_sup_node_stable_sort    = rvas[ri++];
    s.rva_army_member_lambda      = rvas[ri++];
    s.rva_strat_air_lambda        = rvas[ri++];
    s.rva_strat_air_lambda_callee = rvas[ri++];
    s.rva_parfor_trade_p1         = rvas[ri++];
    s.rva_lambda_trade_p1         = rvas[ri++];
    s.rva_find_locator_or_bone    = rvas[ri++];
    s.rva_find_bone_by_name       = rvas[ri++];
    s.rva_land_astar              = rvas[ri++];
    s.rva_army_calc_org_regain    = rvas[ri++];
    s.rva_org_scope_patch_site    = rvas[ri++];
    s.rva_org_scope_skip_dst      = rvas[ri++];
    s.rva_frontline_dbg_fn        = rvas[ri++];
    s.rva_frontline_dbg_start     = rvas[ri++];
    s.rva_frontline_dbg_end       = rvas[ri++];
    s.rva_frontline_dbg_stub      = rvas[ri++];
    s.rva_refptr_get_mut          = rvas[ri++];
    s.rva_refptr_get_const        = rvas[ri++];
    s.rva_assert_enabled_flag     = rvas[ri++];
    s.rva_update_borders_fn       = rvas[ri++];
    s.rva_bdr_p3_entry            = rvas[ri++];
    s.rva_bdr_arg3_entry          = rvas[ri++];
    s.rva_bdr_arg3_skip           = rvas[ri++];
    s.rva_bdr_arg3_loop           = rvas[ri++];
    s.rva_bdr_arg3_next           = rvas[ri++];
    s.rva_bdr_hl_scan             = rvas[ri++];
    s.rva_bdr_hl_miss             = rvas[ri++];
    s.rva_bdr_hl_hit              = rvas[ri++];
    s.rva_sup_ctry2_prov          = rvas[ri++];
    s.rva_sup_ctry2_helper        = rvas[ri++];
    s.rva_sup_ctry2_mul           = rvas[ri++];
    s.rva_equip_valid_chain       = rvas[ri++];
    s.rva_eq_scope_ctor           = rvas[ri++];
    s.rva_eq_scope_set_ctry       = rvas[ri++];
    s.rva_eq_scope_dtor           = rvas[ri++];
    s.rva_calc_strength_ratio     = rvas[ri++];
    s.rva_openlist_bfs_fn         = rvas[ri++];
    for (size_t i = 0; i < 5u; ++i) {
        s.rva_openlist_idiv[i] = rvas[ri++];
    }
    s.rva_file_logger_flush       = rvas[ri++];
    s.rva_vfile_physfs_vtbl       = rvas[ri++];
    s.rva_worker_wake_n           = rvas[ri++];
    s.rva_worker_wake_slot        = rvas[ri++];
    s.rva_prod_hourly_update      = rvas[ri++];
    s.rva_supply_flow_collect     = rvas[ri++];
    s.rva_arena_alloc40_zero      = rvas[ri++];
    s.rva_sup_lambda_sort         = rvas[ri++];
    s.rva_sup_lambda_ctry_prov    = rvas[ri++];
    s.rva_sup_lambda_deref        = rvas[ri++];
    s.rva_sup_lambda_ctry_prov_c2 = rvas[ri++];
    s.rva_sup_lambda_ctry_upd     = rvas[ri++];
    s.rva_sup_lambda_ctry_upd_c   = rvas[ri++];
    s.rva_sup_lambda_prov_mod     = rvas[ri++];
    s.rva_sup_lambda_pm_c1        = rvas[ri++];
    s.rva_sup_lambda_pm_mod       = rvas[ri++];
    s.rva_sup_lambda_pm_c2        = rvas[ri++];
    s.rva_sup_lambda_pm_c3        = rvas[ri++];
    s.rva_prod_line_can_produce   = rvas[ri++];
    s.rva_crt_memcmp              = rvas[ri++];
    s.rva_sup_route_minvals       = rvas[ri++];
    s.rva_unit_str_cap            = rvas[ri++];
    s.rva_resolve_handle          = rvas[ri++];
    s.rva_airbase_metric_vfunc    = rvas[ri++];
    s.rva_calc_air_score          = rvas[ri++];
    s.rva_collect_mission_wings   = rvas[ri++];
    s.rva_mod_create_breakdown    = rvas[ri++];
    s.rva_std_str_assign          = rvas[ri++];
    s.rva_mod_push_child          = rvas[ri++];
    s.rva_mod_copy_scaled         = rvas[ri++];
    s.rva_mod_children_resize     = rvas[ri++];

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
    s.rvm_tok_20                 = offs[24];
    s.rvm_tok_18                 = offs[25];
    s.rvm_tok_28                 = offs[26];
    s.sup_lambda_pm_mod_id       = offs[27];
    s.array_insert_8_count     = std::min<uint32_t>(offs[28], static_cast<uint32_t>(kMaxArrayInsertSites));
    s.find_hash_str_count      = std::min<uint32_t>(offs[29], static_cast<uint32_t>(kMaxFindHashStrSites));
    s.mod_local_res_factor_id  = offs[30];
    s.ally_rel_type_id         = offs[31];
    s.find_obj_by_id8_count    = std::min<uint32_t>(offs[32], static_cast<uint32_t>(ResolvedSigs::kMaxFindObjById8Sites));
    s.dec_can_take_mod_id      = offs[33];
    s.org_dyn_mod_id           = offs[34];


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
    s.near_sup_lambda6            = extra[276];
    s.near_sup_lambda4            = extra[277];
    s.near_sup_lambda_rst         = extra[278];
    s.near_clear_scope_tree       = extra[279];
    s.near_matches_ctry_tag       = extra[280];
    s.near_ci_rh_lookup           = extra[281];
    s.near_grad_border_fill       = extra[282];
    s.near_sup_dist_fn            = extra[283];
    s.near_sup_node_stable_sort   = extra[284];
    s.near_army_member_lambda     = extra[285];
    s.near_strat_air_lambda       = extra[286];
    s.near_parfor_trade_p1        = extra[287];
    s.near_lambda_trade_p1        = extra[288];
    s.near_find_locator_or_bone   = extra[289];
    s.near_find_bone_by_name      = extra[290];
    s.near_land_astar             = extra[291];
    s.near_army_calc_org_regain   = extra[292];
    s.near_frontline_dbg_fn       = extra[293];
    s.near_refptr_get_mut         = extra[294];
    s.near_refptr_get_const       = extra[295];
    s.near_update_borders_fn      = extra[296];
    s.near_sup_ctry2_prov         = extra[297];
    s.near_equip_valid_chain      = extra[298];
    s.near_calc_strength_ratio    = extra[299];
    s.near_openlist_bfs_fn        = extra[300];
    s.near_file_logger_flush      = extra[301];
    s.near_worker_wake_n          = extra[302];
    s.near_prod_hourly_update     = extra[303];
    s.near_supply_flow_collect    = extra[304];
    s.near_arena_alloc40_zero     = extra[305];
    s.near_worker_wake            = extra[306];
    s.near_sup_lambda_sort        = extra[307];
    s.near_sup_lambda_ctry_prov   = extra[308];
    s.near_sup_lambda_ctry_upd    = extra[309];
    s.near_sup_lambda_prov_mod    = extra[310];
    s.near_prod_line_can_produce  = extra[311];
    s.near_weather_mod_add        = extra[312];
    s.near_crt_memcmp             = extra[313];
    s.near_sup_route_minvals      = extra[314];
    s.near_unit_str_cap           = extra[315];
    s.near_airbase_metric_vfunc   = extra[316];
    s.near_calc_air_score         = extra[317];
    s.near_collect_mission_wings  = extra[318];
    s.near_mod_create_breakdown   = extra[319];
    s.near_std_str_assign         = extra[320];
    s.near_mod_push_child         = extra[321];
    s.near_mod_copy_scaled        = extra[322];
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

    auto find_unique_pat_fn = [&](const uint8_t* pat, size_t plen) -> uint32_t {
        return FindUniqueRawFn(pe, pat, plen);
    };

    const uint32_t del2d = tl_aob_collect
        ? 0u
        : ResolveUniqueStringFn(pe, "trying to delete the same 2d object twice", 42, false);
    if (del2d && pe.IsTextRva(del2d, 0x200u)) {
        const uint8_t* fptr = pe.RvaToPtr(del2d, 0x200u);
        if (fptr) {
            uint32_t unreg = 0, rem_ptr = 0;
            for (uint32_t i = 0u, step = 0u; i < 0x200u; i += step) {
                if (i > 0x100u && i + 1u < 0x200u && fptr[i] == 0xCCu && fptr[i + 1u] == 0xCCu) break;
                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fptr + i, 0x200u - i);
                if (ins.len == 0u) break;
                step = ins.len;
                if (!unreg && ins.len == 3u && i + 8u <= 0x200u &&
                    fptr[i] == 0x48u && fptr[i + 1u] == 0x8Bu && fptr[i + 2u] == 0xCAu) {
                    const sig_x64::InsnInfo ins_call = sig_x64::DecodeInsn(fptr + i + 3u, 0x200u - (i + 3u));
                    if (ins_call.is_direct_call_rel32) {
                        const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(del2d + i + 3u + ins_call.len) + ins_call.rel32);
                        if (pe.IsTextRva(dst, 5)) unreg = dst;
                    }
                }
                if (!rem_ptr && ins.len == 4u && i + 14u <= 0x200u &&
                    fptr[i] == 0x48u && fptr[i + 1u] == 0x8Du && fptr[i + 2u] == 0x4Fu && fptr[i + 3u] == 0x68u) {
                    const sig_x64::InsnInfo ins_mid = sig_x64::DecodeInsn(fptr + i + 4u, 0x200u - (i + 4u));
                    if (ins_mid.len == 5u) {
                        const sig_x64::InsnInfo ins_call = sig_x64::DecodeInsn(fptr + i + 9u, 0x200u - (i + 9u));
                        if (ins_call.is_direct_call_rel32) {
                            const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(del2d + i + 9u + ins_call.len) + ins_call.rel32);
                            if (pe.IsTextRva(dst, 16)) rem_ptr = dst;
                        }
                    }
                }
            }
            if (unreg && rem_ptr) {
                out.rva_delete_2d_object  = del2d;
                out.rva_unregister_2d_obj = unreg;
                out.rva_remove_ptr_arr    = rem_ptr;
            }
        }
    }

    static constexpr uint8_t kPatRel2[] = {
        0x48, 0x8B, 0x85, 0x88, 0x07, 0x00, 0x00,
        0x48, 0x8B, 0x14, 0xC8, 0x48, 0x85, 0xD2,
        0x74, 0x06, 0x80, 0x7A, 0x08, 0x02
    };
    out.rva_any_ctry_rel_state2 = find_unique_pat_fn(kPatRel2, sizeof(kPatRel2));

    static constexpr uint8_t kPatEdge[] = {
        0x48, 0x8D, 0x14, 0x7F, 0x4C, 0x8B, 0x86, 0xB8, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xC1, 0x08, 0x48, 0x03, 0xD2
    };
    out.rva_get_prov_edge_target = find_unique_pat_fn(kPatEdge, sizeof(kPatEdge));

    static constexpr uint8_t kPatFind12[] = {
        0x48, 0xB8, 0xAB, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x2A,
        0x4E, 0x8D, 0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x49, 0xF7, 0xE8
    };
    out.rva_find_sorted_entry12 = find_unique_pat_fn(kPatFind12, sizeof(kPatFind12));

    static constexpr uint8_t kPatShaderTbl[] = {
        0x49, 0x8D, 0x9D, 0x20, 0x60, 0x02, 0x00,
        0x48, 0x89, 0x5C, 0x24, 0x68,
        0x4D, 0x8D, 0xB5, 0x20, 0xE0, 0x00, 0x00
    };
    out.rva_get_or_load_shader = find_unique_pat_fn(kPatShaderTbl, sizeof(kPatShaderTbl));

    const uint32_t load_tex = tl_aob_collect
        ? 0u
        : ResolveUniqueStringFn(pe, "Couldn't find texture file: '", 29, false);
    if (load_tex && pe.IsTextRva(load_tex, 0x90u)) {
        const uint8_t* p = pe.RvaToPtr(load_tex, 0x90u);
        if (p) {
            uint32_t open_tex = 0;
            for (uint32_t i = 0u, step = 0u; i < 0x88u; i += step) {
                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + i, 0x88u - i);
                if (ins.len == 0u) break;
                step = ins.len;
                if (i >= 0x30u && ins.len == 8u && i + 13u <= 0x88u &&
                    p[i] == 0x48u && p[i + 1u] == 0x8Du && p[i + 2u] == 0x8Cu && p[i + 3u] == 0x24u) {
                    const sig_x64::InsnInfo ins_call = sig_x64::DecodeInsn(p + i + 8u, 0x88u - (i + 8u));
                    if (ins_call.is_direct_call_rel32) {
                        const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(load_tex + i + 8u + ins_call.len) + ins_call.rel32);
                        if (pe.IsTextRva(dst, 0x560u)) {
                            open_tex = dst;
                            break;
                        }
                    }
                }
            }
            if (open_tex) {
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

    static constexpr uint8_t kPat2DTree[] = {
        0xF3, 0x0F, 0x59, 0xB1, 0x24, 0x01, 0x00, 0x00,
        0xC7, 0x81, 0xC8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xF3, 0x0F, 0x11, 0x89, 0xC0, 0x00, 0x00, 0x00,
        0xF3, 0x0F, 0x11, 0x81, 0xC4, 0x00, 0x00, 0x00
    };
    out.rva_update_2d_tree = find_unique_pat_fn(kPat2DTree, sizeof(kPat2DTree));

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

void ResolveMpTransferTargets(const sig_engine::PeView& pe,
                              const sig_engine::RttiIndex& rtti,
                              ResolvedSigs& out) {
    if (!pe.text.ptr || !pe.rdata.ptr) return;

    auto find_seq = [](const uint8_t* hay, uint32_t hlen, const uint8_t* ndl, size_t nlen) -> int32_t {
        if (!hay || hlen < nlen) return -1;
        for (uint32_t i = 0; i + nlen <= hlen; ++i) {
            if (std::memcmp(hay + i, ndl, nlen) == 0) return static_cast<int32_t>(i);
        }
        return -1;
    };

    out.rva_mp_steam_send_pkt = ResolveUniqueStringFn(pe, "Packet of ", 11, false);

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

    uint32_t vt_base = 0u;
    auto check_vt_slot15 = [&](uint32_t vt) -> bool {
        uint32_t s15 = 0u;
        return pe.ReadPtrRva(vt + 15u * 8u, s15) && s15 == send_fn;
    };
    if (const auto* vtables = rtti.FindByMangledName(".?AVCSendFileTransfer@@")) {
        uint32_t hits = 0u;
        for (uint32_t vt : *vtables) {
            if (check_vt_slot15(vt)) {
                vt_base = vt;
                ++hits;
            }
        }
        if (hits != 1u) vt_base = 0u;
    }
    if (!vt_base && rtti.ClassCount() > 0u) {
        uint32_t hits = 0u;
        for (const auto& kv : rtti.Entries()) {
            for (uint32_t vt : kv.second) {
                if (check_vt_slot15(vt)) {
                    vt_base = vt;
                    ++hits;
                }
            }
        }
        if (hits != 1u) vt_base = 0u;
    }
    if (!vt_base && rtti.ClassCount() == 0u) {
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
        if (vt_hits == 1u && vt_slot_rva >= rdv + 15u * 8u) {
            vt_base = vt_slot_rva - 15u * 8u;
        }
    }
    if (!vt_base) return;
    uint32_t fn_dtor  = 0u;
    uint32_t fn_start = 0u;
    uint32_t fn_done  = 0u;
    if (!pe.ReadPtrRva(vt_base + 0u * 8u, fn_dtor) || !pe.IsTextRva(fn_dtor, 16u) ||
        !pe.ReadPtrRva(vt_base + 11u * 8u, fn_start) || !pe.IsTextRva(fn_start, 32u) ||
        !pe.ReadPtrRva(vt_base + 12u * 8u, fn_done) || !pe.IsTextRva(fn_done, 16u)) {
        return;
    }

    static constexpr uint8_t kIsDoneBytes[] = {
        0x8B, 0x81, 0x84, 0x00, 0x00, 0x00,
        0x39, 0x81, 0x88, 0x00, 0x00, 0x00,
        0x0F, 0x94, 0xC0, 0xC3
    };
    const uint8_t* done_p = pe.RvaToPtr(fn_done, sizeof(kIsDoneBytes));
    if (!done_p || std::memcmp(done_p, kIsDoneBytes, sizeof(kIsDoneBytes)) != 0) return;

    uint32_t rb = 0, re = 0;
    if (!pe.LookupFunction(rx_fn, rb, re) || re <= rb || (re - rb) < 0x60u) return;
    const uint8_t* rp = pe.RvaToPtr(rb, 0x60u);
    if (!rp) return;
    static constexpr uint8_t kRxIncAck[] = { 0xFF, 0x81, 0x88, 0x00, 0x00, 0x00 };
    static constexpr uint8_t kRxDecFlt[] = { 0xFF, 0x89, 0x80, 0x00, 0x00, 0x00 };
    static constexpr uint8_t kRxDecFltClamped[] = {
        0x8B, 0x81, 0x80, 0x00, 0x00, 0x00,
        0x85, 0xC0, 0x7E, 0x08, 0xFF, 0xC8,
        0x89, 0x81, 0x80, 0x00, 0x00, 0x00
    };
    if (find_seq(rp, 0x60u, kRxIncAck, sizeof(kRxIncAck)) < 0 ||
        (find_seq(rp, 0x60u, kRxDecFlt, sizeof(kRxDecFlt)) < 0 &&
         find_seq(rp, 0x60u, kRxDecFltClamped, sizeof(kRxDecFltClamped)) < 0)) {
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

void ResolveLateGameEffectAndGuiTargets(const sig_engine::PeView& pe,
                                        const sig_engine::RttiIndex& rtti,
                                        ResolvedSigs& out) {
    const uint8_t* t = pe.text.ptr;
    const uint32_t tsz = pe.text.SpanSize();
    const uint32_t tva = pe.text.va;
    if (!t || tsz < 128u) return;

    auto find_unique_seq = [&](const uint8_t* pat, size_t plen) -> uint32_t {
        return FindUniqueRawText(pe, pat, plen);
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
            static constexpr uint8_t kSeqEffScope[] = { 0x48, 0x8B, 0xD7, 0x48, 0x8B, 0xCB, 0xE8 };
            static constexpr uint8_t kSeqEffGuard[] = { 0x41, 0xB0, 0x01, 0x48, 0x8B, 0xD7, 0x48, 0x8D, 0x4D, 0x28, 0xE8 };
            const int32_t off_sc = find_seq_in(ep, esz, kSeqEffScope, sizeof(kSeqEffScope));
            const int32_t off_gd = find_seq_in(ep, esz, kSeqEffGuard, sizeof(kSeqEffGuard));
            const uint32_t fn_sc = decode_call_at(eb, ep, esz, off_sc, sizeof(kSeqEffScope));
            const uint32_t fn_gd = decode_call_at(eb, ep, esz, off_gd, sizeof(kSeqEffGuard));
            uint32_t eff_log = 0u;
            if (off_gd >= 0) {
                const uint32_t cmp_off = static_cast<uint32_t>(off_gd) + static_cast<uint32_t>(sizeof(kSeqEffGuard)) + 4u;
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

    static constexpr uint8_t kPatEffList[] = {
        0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
        0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x63, 0x71, 0x14, 0x48,
        0x8B, 0xEA, 0x48, 0x8B, 0xF9, 0x48, 0x85, 0xF6, 0x7E, 0x30,
        0x48, 0x89, 0x5C, 0x24, 0x30, 0x33, 0xDB
    };
    out.rva_effect_list_exec = find_unique_seq(kPatEffList, sizeof(kPatEffList));

    if (out.rva_script_val_eval) {
        uint32_t sb = 0, se = 0;
        if (pe.LookupFunction(out.rva_script_val_eval, sb, se) && se > sb) {
            const uint32_t ssz = se - sb;
            const uint8_t* sp = pe.RvaToPtr(sb, ssz);
            static constexpr uint8_t kSeqBuildVar[] = { 0x48, 0x8D, 0x54, 0x24, 0x78, 0x48, 0x8B, 0xCF, 0xE8 };
            static constexpr uint8_t kSeqResVm[]    = { 0x4C, 0x8D, 0x44, 0x24, 0x50, 0x49, 0x8B, 0xD5, 0x48, 0x8B, 0xCF, 0xE8 };
            const uint32_t fn_bv = decode_call_at(sb, sp, ssz, find_seq_in(sp, ssz, kSeqBuildVar, sizeof(kSeqBuildVar)), sizeof(kSeqBuildVar));
            const uint32_t fn_rv = decode_call_at(sb, sp, ssz, find_seq_in(sp, ssz, kSeqResVm, sizeof(kSeqResVm)), sizeof(kSeqResVm));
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

    static constexpr uint8_t kPatIsInArr[] = {
        0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57,
        0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00,
        0x48, 0x8B, 0xEA, 0x48, 0x8B, 0xF1,
        0x48, 0x81, 0xC1, 0x28, 0x01, 0x00, 0x00
    };
    out.rva_is_in_array_trig = find_unique_seq(kPatIsInArr, sizeof(kPatIsInArr));

    static constexpr uint8_t kPatCGuiHead[] = {
        0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x80, 0xB9, 0x62, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD9
    };
    static constexpr uint8_t kPatCGuiBody[] = {
        0x48, 0x89, 0x7C, 0x24, 0x40, 0x33, 0xFF, 0x66, 0xC7, 0x81, 0x61, 0x01, 0x00, 0x00, 0x01, 0x00
    };
    {
        uint32_t cg_fn = 0u, cg_hits = 0u;
        ForEachRawTextMatch(pe, kPatCGuiHead, nullptr, sizeof(kPatCGuiHead), [&](uint32_t i) {
            if (i + 0x30u <= tsz && std::memcmp(t + i + 0x16u, kPatCGuiBody, sizeof(kPatCGuiBody)) == 0) {
                cg_fn = tva + i;
                ++cg_hits;
            }
            return true;
        });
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

    static constexpr uint8_t kPatEqZero[] = {
        0x48, 0x63, 0x41, 0x14, 0x85, 0xC0, 0x7E, 0x1F,
        0x4C, 0x8B, 0xC0, 0x33, 0xD2, 0x48, 0x8B, 0x41, 0x08,
        0x48, 0x83, 0xC0, 0x08, 0x48, 0x83, 0x38, 0x00, 0x75, 0x0F,
        0x48, 0xFF, 0xC2, 0x48, 0x83, 0xC0, 0x10, 0x49, 0x3B, 0xD0, 0x7C, 0xEE,
        0xB0, 0x01, 0xC3
    };
    out.rva_equip_is_all_zero = find_unique_seq(kPatEqZero, sizeof(kPatEqZero));

    static constexpr uint8_t kPatEqAmt[] = {
        0x4D, 0x8B, 0x88, 0x00, 0x00, 0x00, 0x00,
        0x41, 0x80, 0x79, 0x10, 0x00, 0x74, 0x2B,
        0x48, 0x63, 0x41, 0x14, 0x45, 0x33, 0xC0, 0x85, 0xC0, 0x7E, 0x20,
        0x4C, 0x8B, 0x59, 0x08, 0x4C, 0x8B, 0xD0, 0x49, 0x8B, 0xC3, 0x33, 0xC9,
        0x4C, 0x39, 0x08, 0x74, 0x1A
    };
    static constexpr uint8_t kMaskEqAmt[] = {
        1, 1, 1, 0, 0, 1, 1,
        1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1
    };
    {
        uint32_t m_eq = 0u;
        bool d_eq = false;
        ForEachRawTextMatch(pe, kPatEqAmt, kMaskEqAmt, sizeof(kPatEqAmt), [&](uint32_t i) {
            const uint32_t r = pe.text.va + i;
            if (m_eq && m_eq != r) d_eq = true;
            else m_eq = r;
            return true;
        });
        if (m_eq && !d_eq) out.rva_equip_get_amount = m_eq;
    }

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

    static constexpr uint8_t kPatOrderRoot[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
        0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x83, 0xEC, 0x60, 0x48, 0x8B, 0xD9, 0x4C, 0x8D, 0x71, 0x10, 0x80
    };
    if (const uint32_t ogr = find_unique_seq(kPatOrderRoot, sizeof(kPatOrderRoot))) {
        const uint8_t* op = pe.RvaToPtr(ogr, 0x50u);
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

    static constexpr uint8_t kPatOrderFind[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x4C, 0x8B, 0x01, 0x4C, 0x8B, 0xD2,
        0x48, 0x63, 0x41, 0x0C, 0x49, 0x8D, 0x1C, 0xC0, 0x4C, 0x3B, 0xC3,
        0x74, 0x4B, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4D, 0x8B, 0x18, 0x33
    };
    out.rva_order_find_owner = find_unique_seq(kPatOrderFind, sizeof(kPatOrderFind));

    static constexpr uint8_t kPatAccumStats[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
        0x48, 0x89, 0x74, 0x24, 0x20, 0x57, 0x41, 0x54, 0x41, 0x55,
        0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x10,
        0x4C, 0x63, 0xBC, 0x24, 0x80, 0x00, 0x00, 0x00
    };
    static constexpr uint8_t kPatAccumStats1202[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x18,
        0x48, 0x89, 0x74, 0x24, 0x20, 0x48, 0x89, 0x54, 0x24, 0x10,
        0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x10,
        0x4C, 0x63, 0xA4, 0x24, 0x80, 0x00, 0x00, 0x00
    };
    uint32_t acc = find_unique_seq(kPatAccumStats, sizeof(kPatAccumStats));
    if (!acc) acc = find_unique_seq(kPatAccumStats1202, sizeof(kPatAccumStats1202));
    if (acc) {
        uint32_t ab = 0, ae = 0;
        if (pe.LookupFunction(acc, ab, ae) && ab == acc && (ae - ab) >= 0x1E0u) {
            static constexpr uint8_t kSeq100k[] = { 0xA0, 0x86, 0x01, 0x00 };
            if (find_seq_in(pe.RvaToPtr(ab, ae - ab), ae - ab, kSeq100k, sizeof(kSeq100k)) >= 0) {
                out.rva_accum_subunit_stats = acc;
            }
        }
    }

    static constexpr uint8_t kPatLandAStarZero[] = {
        0x8B, 0xCF, 0x49, 0x8D, 0x45, 0x10, 0x0F, 0x1F, 0x40, 0x00,
        0x48, 0x89, 0x70, 0xF0, 0x48, 0x89, 0x70, 0xF8, 0x48, 0x89, 0x30,
        0x48, 0x8D, 0x40, 0x18, 0xFF, 0xC9, 0x85, 0xC9, 0x7F, 0xEB
    };
    if (const uint32_t lz = find_unique_seq(kPatLandAStarZero, sizeof(kPatLandAStarZero))) {
        static constexpr uint8_t kPreGuard[] = { 0x33, 0xF6, 0x85, 0xFF, 0x7E };
        const uint8_t* pre = (lz >= 6u) ? pe.RvaToPtr(lz - 6u, 6u) : nullptr;
        const uint8_t* post = pe.RvaToPtr(lz + 31u, 20u);
        bool rdx_dead_verified = false;
        if (post && post[11] == 0xE8u) {
            const uint32_t post_call = decode_call_at(lz + 31u, post, 20u, 11, 1u);
            const uint8_t* pc_bytes = post_call ? pe.RvaToPtr(post_call, 16u) : nullptr;
            static constexpr uint8_t kMovEdxRip[] = { 0x8B, 0x15 };
            if (pc_bytes && find_seq_in(pc_bytes, 16u, kMovEdxRip, sizeof(kMovEdxRip)) >= 0) {
                rdx_dead_verified = true;
            }
        }
        if (pre && std::memcmp(pre, kPreGuard, sizeof(kPreGuard)) == 0 && rdx_dead_verified) {
            out.rva_land_astar_zero_loop = lz;
            out.rva_land_astar           = ResolveRootFunctionRva(pe, lz);
        }
    }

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
                if (!fp) {   } else {
                uint32_t off_mem_ptr = 0u, off_mem_cnt = 0u;
                for (uint32_t k = 0; k + 4u <= 0x30u && k + 4u <= fsz; ++k) {
                    if (fp[k] == 0x48u && fp[k + 1u] == 0x8Bu && fp[k + 2u] == 0x79u) off_mem_ptr = fp[k + 3u];
                    if (fp[k] == 0x48u && fp[k + 1u] == 0x63u && fp[k + 2u] == 0x41u) off_mem_cnt = fp[k + 3u];
                }
                uint32_t calls[4]{};
                uint32_t ncalls = 0u;
                const uint32_t scan_lim = (hit > fb) ? (hit - fb) : 0u;
                ForEachDecodedDirectCall(pe, fb, fp, scan_lim, 0x20u, 1u, [&](uint32_t, uint32_t c) {
                    calls[ncalls++] = c;
                    return ncalls < 4u;
                });
                if (ncalls == 4u && off_mem_ptr && off_mem_cnt == off_mem_ptr + 0x0Cu &&
                    (!out.rva_tag_get_country || calls[0] == out.rva_tag_get_country)) {
                    uint32_t off_ctech = 0u;
                    if (const uint8_t* p1 = pe.RvaToPtr(calls[1], 8u)) {
                        if (p1[0] == 0x48u && p1[1] == 0x8Bu && p1[2] == 0x81u && p1[7] == 0xC3u) {
                            std::memcpy(&off_ctech, p1 + 3u, 4u);
                        }
                    }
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
                    uint32_t sb = 0, se = 0;
                    uint32_t off_xptr = 0u, off_xcnt = 0u, off_st = 0u, off_tdef = 0u, off_lvl = 0u, off_maxl = 0u;
                    bool ret4_unique = false;
                    if (pe.LookupFunction(calls[3], sb, se) && sb == calls[3] && (se - sb) >= 0x180u && (se - sb) <= 0x400u) {
                        const uint32_t ssz = se - sb;
                        const uint8_t* sp = pe.RvaToPtr(sb, ssz);
                        static constexpr uint8_t kSeqExclCmp[] = { 0x83, 0xF9, 0x06, 0x74, 0x05, 0x83, 0xF9, 0x01 };
                        const int32_t o_xc = find_seq_in(sp, ssz, kSeqExclCmp, sizeof(kSeqExclCmp));
                        if (sp && o_xc >= 6 && static_cast<uint32_t>(o_xc) < 0x80u) {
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

    if (!tl_aob_collect) if (const uint32_t frp = ResolveUniqueStringFn(pe, "Specified path was invalid, fallback not enabled", 49u, false)) {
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
                    uint32_t lam = 0u;
                    if (pe.ReadPtrRva(static_cast<uint32_t>(vt_rva) + 0x10u, lam)) {
                        {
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
        ForEachCallTo(pe, callee_rva, [&](uint32_t call_rva) {
            const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
            if (fn && fn != match) {
                match = fn;
                ++hits;
                if (hits > 1u) return false;
            }
            return true;
        });
        return (hits == 1u) ? match : 0u;
    };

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

    if (!tl_aob_collect) if (const uint32_t hourly_fn = ResolveUniqueStringFn(pe, "countryHourlyUpdateOnlyChangeSafePrivateAndCache", 49u, false)) {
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
                ForEachDecodedDirectCall(pe, hb, hp, hsz, start_off, 0x90u, [&](uint32_t, uint32_t pf) {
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
                        return false;
                    }
                    return true;
                });
            }
        }
    }

    {
        static constexpr uint8_t kPatCDHead[] = {
            0x4C, 0x8B, 0x16, 0x4C, 0x63, 0xC3, 0x49, 0x8B, 0x02, 0x48, 0x8B, 0x10,
            0x49, 0x8B, 0x42, 0x08, 0x4E, 0x63, 0x0C, 0x82, 0x48, 0x8B, 0x88
        };
        static constexpr uint8_t kPatCDTail[] = {
            0x4A, 0x8B, 0x0C, 0xC9, 0xE8
        };
        uint32_t cd_st_fn = 0u, cd_body = 0u, cd_hits = 0u;
        ForEachRawTextMatch(pe, kPatCDHead, nullptr, sizeof(kPatCDHead), [&](uint32_t i) {
            if (i + 42u <= tsz &&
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
            return true;
        });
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

    {
        static constexpr uint8_t kPatSupHead[] = {
            0x48, 0x8B, 0x06, 0x4C, 0x63, 0xC3, 0x48, 0x8B, 0x10, 0x48, 0x8B, 0x46, 0x08,
            0x4E, 0x63, 0x0C, 0x82, 0x48, 0x8B, 0x88, 0x08, 0x01, 0x00, 0x00, 0x4A, 0x8D, 0x0C, 0xC9, 0xE8
        };
        static constexpr uint8_t kPatSupDisambig[] = { 0x48, 0x8D, 0xA9, 0xA8, 0x00, 0x00, 0x00 };
        uint32_t sup_st_fn = 0u, sup_body = 0u, sup_hits = 0u;
        ForEachRawTextMatch(pe, kPatSupHead, nullptr, sizeof(kPatSupHead), [&](uint32_t i) {
            if (i + 48u <= tsz &&
                t[i + 33u] == 0x48u && t[i + 34u] == 0x8Bu && t[i + 35u] == 0xC8u && t[i + 36u] == 0xE8u &&
                t[i + 41u] == 0xFFu && t[i + 42u] == 0xC3u && t[i + 43u] == 0x3Bu && t[i + 44u] == 0xDFu) {
                const uint32_t c1  = decode_call_at(tva + i, t + i, 48u, 28, 1u);
                const uint32_t c2  = decode_call_at(tva + i, t + i, 48u, 36, 1u);
                const uint8_t* c1p = c1 ? pe.RvaToPtr(c1, 0x70u) : nullptr;
                const uint8_t* c2p = c2 ? pe.RvaToPtr(c2, 0xE0u) : nullptr;
                static constexpr uint8_t kPatScopedPtrDeref[] = { 0x48, 0x83, 0x39, 0x00 };
                static constexpr uint8_t kPatScopedPtrLoad[]  = { 0x48, 0x8B, 0x03 };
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
            return true;
        });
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
        return FindUniqueRawFn(pe, pat, plen);
    };

    if (!tl_aob_collect) {
        const uint32_t end_fn = ResolveUniqueStringFn(pe, "theatremanager.endbundle", 24, false);
        uint32_t ref_rva = 0u, ref2_rva = 0u;
        if (end_fn) {
            const uint8_t* ep = pe.RvaToPtr(end_fn, 0x30u);
            if (ep) {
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
                std::vector<std::pair<uint32_t, uint32_t>> prior_calls;
                prior_calls.reserve(64u);
                ForEachDecodedDirectCall(pe, prov_ctrl_fn, pp, fsz, 0u, 1u, [&](uint32_t i, uint32_t dst_e) {
                    if (i >= 0x20u && dst_e == end_fn) {
                        const uint32_t back = (i > 28u) ? (i - 28u) : 0u;
                        for (const auto& [j, dst_b] : prior_calls) {
                            if (j < back || j + 5u > i) continue;
                            if (!pe.IsTextRva(dst_b, 16u)) continue;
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
                        if (begin_fn) return false;
                    }
                    prior_calls.emplace_back(i, dst_e);
                    return true;
                });
            }
        }
        if (begin_fn && end_fn && ref_rva && ref2_rva) {
            out.rva_theatre_begin_bundle    = begin_fn;
            out.rva_theatre_end_bundle      = end_fn;
            out.rva_theatre_batch_refcount  = ref_rva;
            out.rva_theatre_batch_refcount2 = ref2_rva;
        }
    }

    if (!tl_aob_collect) {
        static constexpr char kImmStr[] = "immediate";
        uint32_t imm_rva = 0u, imm_hits = 0u;
        const uint32_t rdsz = pe.rdata.SpanSize();
        if (pe.rdata.ptr && rdsz >= sizeof(kImmStr)) {
            const uint8_t* cur = pe.rdata.ptr;
            const uint8_t* const end = pe.rdata.ptr + (rdsz - sizeof(kImmStr)) + 1u;
            while (cur < end) {
                const auto* p = static_cast<const uint8_t*>(
                    std::memchr(cur, kImmStr[0], static_cast<size_t>(end - cur)));
                if (!p) break;
                const uint32_t i = static_cast<uint32_t>(p - pe.rdata.ptr);
                if ((i == 0u || pe.rdata.ptr[i - 1u] == 0u) &&
                    std::memcmp(p, kImmStr, sizeof(kImmStr)) == 0) {
                    imm_rva = pe.rdata.va + i;
                    ++imm_hits;
                }
                cur = p + 1u;
            }
        }
        if (imm_hits == 1u && imm_rva) {
            uint32_t hit_fn = 0u, hits = 0u;
            ForEachDataXrefTo(pe, imm_rva, [&](uint32_t insn_rva, uint8_t) {
                if (insn_rva < tva) return true;
                const uint32_t i = insn_rva - tva;
                if (i + 7u <= tsz && t[i] == 0x4Cu && t[i + 1] == 0x8Du && t[i + 2] == 0x05u) {
                    const uint32_t fn  = ResolveRootFunctionRva(pe, insn_rva);
                    const uint32_t fsz = fn_size_of(fn, 0u);
                    if (fsz >= 60u && fsz <= 160u) {
                        hit_fn = fn;
                        ++hits;
                    }
                }
                return true;
            });
            if (hits == 1u && hit_fn) {
                out.rva_event_exec_immediate = hit_fn;
            }
        }
        static constexpr char kOptStr[] = "MAJOREVENTHAPPENOTHEROPTION";
        const uint32_t opt_rva = pe.FindUniqueStringRdata(kOptStr, sizeof(kOptStr));
        if (opt_rva) {
            uint32_t hit_fn = 0u, hits = 0u;
            ForEachDataXrefTo(pe, opt_rva, [&](uint32_t insn_rva, uint8_t) {
                if (insn_rva < tva) return true;
                const uint32_t i = insn_rva - tva;
                if (i + 7u > tsz) return true;
                const bool is_movups = (t[i] == 0x0Fu && t[i + 1] == 0x10u && t[i + 2] == 0x05u);
                const bool is_lea    = ((t[i] == 0x48u || t[i] == 0x4Cu) && t[i + 1] == 0x8Du && ((t[i + 2] & 0xC7u) == 0x05u));
                if (!is_movups && !is_lea) return true;
                const uint32_t fn = ResolveRootFunctionRva(pe, insn_rva);
                if (fn) {
                    if (!hit_fn) { hit_fn = fn; ++hits; }
                    else if (hit_fn != fn) { ++hits; }
                }
                return true;
            });
            if (hits == 1u && hit_fn) {
                out.rva_select_event_option = hit_fn;
            }
        }
    }

    {
        if (!tl_aob_collect) {
        const uint32_t carea_init = ResolveUniqueStringFn(
            pe, "CArea has been initialized with null", 36, false);
        if (carea_init) {
            const uint32_t fsz = fn_size_of(carea_init, 0x400u);
            const uint8_t* fp = pe.RvaToPtr(carea_init, fsz);
            if (fp) {
                ForEachDecodedDirectCall(pe, carea_init, fp, fsz, 0u, 100u, [&](uint32_t, uint32_t dst) {
                    const uint32_t csz = fn_size_of(dst, 0u);
                    if (csz < 100u || csz > 200u) return true;
                    const uint8_t* cp = pe.RvaToPtr(dst, csz);
                    if (!cp) return true;
                    static constexpr uint8_t kPatLoad2C[] = { 0x48, 0x63, 0x41, 0x2C };
                    static constexpr uint8_t kPatLoad20[] = { 0x48, 0x8B, 0x41, 0x20 };
                    static constexpr uint8_t kPatFlag7D[] = { 0xC6, 0x43, 0x7D, 0x01 };
                    const int pos7d = find_seq_in(cp, csz, kPatFlag7D, sizeof(kPatFlag7D));
                    if (find_seq_in(cp, 0x30u, kPatLoad2C, sizeof(kPatLoad2C)) >= 0 &&
                        find_seq_in(cp, 0x40u, kPatLoad20, sizeof(kPatLoad20)) >= 0 &&
                        pos7d >= 24) {
                        uint32_t c_reg = 0u, c_push = 0u, call_cnt = 0u;
                        ForEachDecodedDirectCall(pe, dst, cp, static_cast<uint32_t>(pos7d), 0u, 8u, [&](uint32_t, uint32_t t2) {
                            ++call_cnt;
                            if (call_cnt == 1u) c_reg = t2;
                            else if (call_cnt == 2u) c_push = t2;
                            return true;
                        });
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
                            return false;
                        }
                    }
                    return true;
                });
            }
        }
        }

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

        static constexpr uint8_t kPatPair16[] = {
            0x48, 0x63, 0x72, 0x0C, 0x4C, 0x8B, 0xF2, 0x85, 0xF6, 0x74, 0x59,
            0x48, 0x63, 0x41, 0x54, 0x85, 0xC0, 0x7E, 0x51, 0x48, 0x8B, 0x79, 0x48
        };
        out.rva_carea_has_common_pair16 = find_unique_pat_fn(kPatPair16, sizeof(kPatPair16));
    }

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
                                ForEachDecodedDirectCall(pe, wga_fn, wp, wsz, 0u, 10u, [&](uint32_t, uint32_t g) {
                                    const uint8_t* gp = pe.RvaToPtr(g, 10u);
                                    if (!gp) return true;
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
                                    return true;
                                });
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
                    if (pa >= 5) {
                        uint32_t acc_fn = 0u;
                        ForEachDecodedDirectCall(pe, collect_fn, cp, static_cast<uint32_t>(pa), 0u, 0x48u, [&](uint32_t off, uint32_t dst) {
                            if (off + 5u == static_cast<uint32_t>(pa)) {
                                acc_fn = dst;
                                return false;
                            }
                            return true;
                        });
                        const uint8_t* ap = acc_fn ? pe.RvaToPtr(acc_fn, 0x48u) : nullptr;
                        static constexpr uint8_t kPatAcc74[] = { 0x48, 0x63, 0x43, 0x74 };
                        if (ap && find_seq_in(ap, 0x48u, kPatAcc74, sizeof(kPatAcc74)) >= 0) {
                            out.rva_diplo_has_access_to = acc_fn;
                        }
                    }
                }
            }
        }
    }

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

    if (!tl_aob_collect) {
        const uint32_t fn_str = ResolveUniqueStringFn(pe, "scripted_gui.window", 19u, false);
        const uint32_t fn_vt  = rtti_vslot(".?AVCScriptedWindowManager@@", 7u);
        if (fn_str && (!fn_vt || fn_str == fn_vt)) {
            out.rva_scripted_win_mgr_upd = fn_str;
        }
    }

    if (out.rva_worker_try_pop && pe.IsTextRva(out.rva_worker_try_pop, 0xC0u)) {
        const uint8_t* wp = pe.RvaToPtr(out.rva_worker_try_pop, 0xC0u);
        static constexpr uint8_t kLockInc80[] = { 0xF0, 0xFF, 0x86, 0x80, 0x00, 0x00, 0x00 };
        const int li = wp ? find_seq_in(wp, 0x60u, kLockInc80, sizeof(kLockInc80)) : -1;
        if (li >= 0) {
            uint32_t calls[4]{};
            uint32_t cnt = 0u;
            ForEachDecodedDirectCall(pe, out.rva_worker_try_pop, wp, 0xB8u, static_cast<uint32_t>(li) + 7u, 16u, [&](uint32_t, uint32_t dst) {
                calls[cnt++] = dst;
                return cnt < 3u;
            });
            if (cnt == 3u && calls[0] != calls[1] && calls[1] != calls[2]) {
                out.rva_localq_try_pop  = calls[0];
                out.rva_globalq_try_pop = calls[1];
                out.rva_worker_wake     = calls[2];
            }
        }
    }

    if (!tl_aob_collect) {
        auto find_parfor_via_callee = [&](uint32_t callee_rva, uint32_t& out_pf, uint32_t& out_fb, uint32_t& out_lam) {
            out_pf = 0u; out_fb = 0u; out_lam = 0u;
            if (!callee_rva) return;
            ForEachCallTo(pe, callee_rva, [&](uint32_t call_rva) {
                const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
                if (!caller) return true;
                const uint32_t pf = find_unique_call_caller(caller);
                if (!pf) return true;
                const uint32_t fb = extract_fallback_from_parfor(pf);
                if (fb != caller) return true;
                const uint32_t lam = extract_lambda_from_parfor(pf);
                if (lam) {
                    out_pf = pf; out_fb = fb; out_lam = lam;
                    return false;
                }
                return true;
            });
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
                        std::vector<std::pair<uint32_t, uint32_t>> upd_calls;
                        upd_calls.reserve(128u);
                        uint32_t nl_call_off = 0u;
                        ForEachDecodedDirectCall(pe, upd_fn, up, usz, 0u, 1u, [&](uint32_t k, uint32_t dst) {
                            upd_calls.emplace_back(k, dst);
                            if (!nl_call_off && dst == pf_nl) nl_call_off = k;
                            return true;
                        });
                        if (nl_call_off) {
                            for (const auto& [k, cand] : upd_calls) {
                                if (k < nl_call_off + 5u || k >= nl_call_off + 0x100u) continue;
                                const uint32_t fb = extract_fallback_from_parfor(cand);
                                const uint32_t lam = fb ? extract_lambda_from_parfor(cand) : 0u;
                                if (cand && fb && lam) {
                                    out.rva_parfor_sup_score = cand;
                                    out.rva_lambda_sup_score = lam;
                                    out.rva_fb_sup_score     = fb;
                                    break;
                                }
                            }
                            if (out.rva_rail_river_dijk) {
                                const uint32_t rh_fn = find_unique_call_caller(out.rva_rail_river_dijk);
                                if (rh_fn) {
                                    out.rva_rebuild_hub_rail = rh_fn;
                                    const uint32_t start_scan = (nl_call_off > 0x200u) ? (nl_call_off - 0x200u) : 0u;
                                    for (const auto& [k, cand] : upd_calls) {
                                        if (k < start_scan || k + 5u > nl_call_off) continue;
                                        const uint32_t fb = extract_fallback_from_parfor(cand);
                                        if (!fb) continue;
                                        const uint32_t fbsz = fn_size_of(fb, 0x200u);
                                        const uint8_t* fbp = pe.RvaToPtr(fb, fbsz);
                                        bool calls_rh = false;
                                        if (fbp) {
                                            ForEachDecodedDirectCall(pe, fb, fbp, fbsz, 0u, 1u, [&](uint32_t, uint32_t dst2) {
                                                if (dst2 == rh_fn) { calls_rh = true; return false; }
                                                return true;
                                            });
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
                    ForEachDecodedDirectCall(pe, ac_fn, ap, asz, 0u, 1u, [&](uint32_t, uint32_t pf) {
                        const uint32_t fb = extract_fallback_from_parfor(pf);
                        const uint32_t lam = fb ? extract_lambda_from_parfor(pf) : 0u;
                        if (pf && fb && lam) {
                            out.rva_parfor_active_ctry = pf;
                            out.rva_lambda_active_ctry = lam;
                            out.rva_fb_active_ctry     = fb;
                            return false;
                        }
                        return true;
                    });
                    if (out.rva_parfor_active_ctry) break;
                }
            }
        }
        if (out.rva_trade_eligible_scan) {
            uint32_t pf_t1 = 0u, lam_t1 = 0u, tr_drv = 0u;
            ForEachCallTo(pe, out.rva_trade_eligible_scan, [&](uint32_t call_rva) {
                const uint32_t caller = ResolveRootFunctionRva(pe, call_rva);
                if (!caller) return true;
                const uint32_t drv = find_unique_call_caller(caller);
                if (drv && !pf_t1) {
                    pf_t1  = caller;
                    tr_drv = drv;
                } else if (!lam_t1 && pe.IsTextRva(caller, 0x30u)) {
                    const uint8_t* cp = pe.RvaToPtr(caller, 0x30u);
                    if (cp) {
                        for (size_t k = 0u; k + 4u <= 0x30u; ++k) {
                            if (cp[k] == 0xF0u && cp[k + 1] == 0x0Fu && cp[k + 2] == 0xC1u && cp[k + 3] == 0x07u) {
                                lam_t1 = caller;
                                break;
                            }
                        }
                    }
                }
                return !(pf_t1 && lam_t1);
            });
            if (tr_drv && pf_t1) {
                if (lam_t1) {
                    out.rva_parfor_trade_p1 = pf_t1;
                    out.rva_lambda_trade_p1 = lam_t1;
                }
                const uint32_t tsz2 = fn_size_of(tr_drv, 0x1000u);
                const uint8_t* tp = pe.RvaToPtr(tr_drv, tsz2);
                if (tp) {
                    bool seen_t1 = false;
                    ForEachDecodedDirectCall(pe, tr_drv, tp, tsz2, 0u, 1u, [&](uint32_t, uint32_t pf) {
                        if (!seen_t1) {
                            if (pf == pf_t1) seen_t1 = true;
                            return true;
                        }
                        const uint32_t fb = extract_fallback_from_parfor(pf);
                        const uint32_t lam = fb ? extract_lambda_from_parfor(pf) : 0u;
                        if (pf && fb && lam) {
                            out.rva_parfor_trade_p2 = pf;
                            out.rva_lambda_trade_p2 = lam;
                            out.rva_fb_trade_p2     = fb;
                            return false;
                        }
                        return true;
                    });
                }
            }
        }
    }

    if (!tl_aob_collect) {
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
                    const uint32_t scan_lim = std::min<uint32_t>(dsz, soff + 0x180u);
                    ForEachDecodedDirectCall(pe, d_fn, dp, scan_lim, soff, 1u, [&](uint32_t, uint32_t pf) {
                        const uint32_t fb = extract_fallback_from_parfor(pf);
                        const uint32_t lam = fb ? extract_lambda_from_parfor(pf) : 0u;
                        if (pf && fb && lam) {
                            out.rva_parfor_ctry_daily2 = pf;
                            out.rva_lambda_ctry_daily2 = lam;
                            out.rva_fb_ctry_daily2     = fb;
                            return false;
                        }
                        return true;
                    });
                }
            }
        }
    }

    {
        if (!tl_aob_collect && out.rva_gauss_mul_leaf && out.rva_sparse_lookup && out.rva_sup_score_emplace16) {
            uint32_t hit_fn = 0u, hits = 0u;
            ForEachCallTo(pe, out.rva_gauss_mul_leaf, [&](uint32_t call_rva) {
                const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
                if (!fn || fn == hit_fn) return true;
                const uint32_t fsz = fn_size_of(fn, 0x350u);
                const uint8_t* fp = pe.RvaToPtr(fn, fsz);
                if (!fp) return true;
                bool has_sp = false, has_em = false;
                ForEachDecodedDirectCall(pe, fn, fp, fsz, 0u, 1u, [&](uint32_t, uint32_t dst) {
                    if (dst == out.rva_sparse_lookup)       has_sp = true;
                    if (dst == out.rva_sup_score_emplace16) has_em = true;
                    return !(has_sp && has_em);
                });
                if (has_sp && has_em) { hit_fn = fn; ++hits; }
                return true;
            });
            if (hits == 1u && hit_fn) out.rva_supply_hub_prov_dist = hit_fn;
        }
        if (tl_aob_collect || out.rva_tag_get_index) {
            static constexpr uint8_t kImulE8[] = { 0x48, 0x69, 0xC0, 0xE8, 0x00, 0x00, 0x00 };
            uint32_t hit_fn = 0u, hits = 0u;
            ForEachRawTextMatch(pe, kImulE8, nullptr, sizeof(kImulE8), [&](uint32_t i) {
                const uint32_t fn = ResolveRootFunctionRva(pe, tva + i);
                if (!fn || fn == hit_fn) return true;
                const uint32_t fsz = 0x300u;
                const uint8_t* fp = pe.IsTextRva(fn, fsz) ? pe.RvaToPtr(fn, fsz) : nullptr;
                if (!fp) return true;
                uint32_t tag_calls = 0u;
                ForEachDecodedDirectCall(pe, fn, fp, fsz, 0u, 1u, [&](uint32_t, uint32_t dst) {
                    if (dst == out.rva_tag_get_index) ++tag_calls;
                    return true;
                });
                if (tag_calls >= 4u) { hit_fn = fn; ++hits; }
                return true;
            });
            if (hits == 1u && hit_fn) out.rva_supply_hub_ally_motor = hit_fn;
        }
    }

    {
        if (!tl_aob_collect) {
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

        if (out.rva_has_idea_trig_eval && out.rva_tag_get_country) {
            const uint32_t isz = fn_size_of(out.rva_has_idea_trig_eval, 0x300u);
            const uint8_t* ip = pe.RvaToPtr(out.rva_has_idea_trig_eval, isz);
            if (ip) {
                uint32_t prev_call = 0u;
                ForEachDecodedDirectCall(pe, out.rva_has_idea_trig_eval, ip, isz, 0u, 1u, [&](uint32_t, uint32_t dst) {
                    if (dst == out.rva_tag_get_country && prev_call) {
                        out.rva_idea_is_char_token = prev_call;
                        return false;
                    }
                    if (pe.IsTextRva(dst, 16u)) prev_call = dst;
                    return true;
                });
            }
        }
        if (out.rva_ctry_flag_trig_eval && out.rva_tag_get_country) {
            const uint32_t fsz = fn_size_of(out.rva_ctry_flag_trig_eval, 0x80u);
            const uint8_t* fp = pe.RvaToPtr(out.rva_ctry_flag_trig_eval, fsz);
            if (fp) {
                bool saw_get_ctry = false;
                ForEachDecodedDirectCall(pe, out.rva_ctry_flag_trig_eval, fp, fsz, 0u, 1u, [&](uint32_t, uint32_t dst) {
                    if (dst == out.rva_tag_get_country) { saw_get_ctry = true; return true; }
                    if (saw_get_ctry && pe.IsTextRva(dst, 0x40u)) {
                        const uint8_t* dp = pe.RvaToPtr(dst, 0x45u);
                        static constexpr uint8_t kStride30[] = { 0x48, 0x83, 0xC0, 0x30 };
                        if (dp && find_seq_in(dp, 0x45u, kStride30, sizeof(kStride30)) >= 0) {
                            out.rva_flag_container_find = dst;
                        }
                        return false;
                    }
                    return true;
                });
            }
        }
        }
        if (tl_aob_collect || out.rva_flag_container_find) {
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
        if (!tl_aob_collect && out.rva_state_trade_sync) {
            uint32_t hit_fn = 0u, hits = 0u;
            ForEachCallTo(pe, out.rva_state_trade_sync, [&](uint32_t call_rva) {
                const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
                const uint32_t fsz = fn_size_of(fn, 0u);
                if (fn && fsz >= 120u && fsz <= 240u) {
                    const uint8_t* fp = pe.RvaToPtr(fn, fsz);
                    uint32_t ncalls = 0u;
                    if (fp) {
                        ForEachDecodedDirectCall(pe, fn, fp, fsz, 0u, 0u, [&](uint32_t, uint32_t) {
                            ++ncalls;
                            return true;
                        });
                    }
                    if (ncalls == 5u) { hit_fn = fn; ++hits; }
                }
                return true;
            });
            if (hits == 1u && hit_fn) out.rva_update_country_trade = hit_fn;
        }
    }

    if (!tl_aob_collect) {
        if (const uint32_t fn = ResolveUniqueStringFn(pe, "IsReadOnly() == false", 21u, false)) {
            const uint32_t fsz = fn_size_of(fn, 0x220u);
            const uint8_t* fp = pe.RvaToPtr(fn, fsz);
            bool has_bvn = false, has_ins = false;
            if (fp) {
                ForEachDecodedDirectCall(pe, fn, fp, fsz, 0u, 1u, [&](uint32_t, uint32_t dst) {
                    if (dst == out.rva_build_var_name)    has_bvn = true;
                    if (dst == out.rva_varmap_get_or_ins) has_ins = true;
                    return !(has_bvn && has_ins);
                });
            }
            if (has_bvn && has_ins) out.rva_sv_get_or_create_var = fn;
        }
        if (!tl_aob_collect && out.rva_resolve_varmap && out.rva_build_var_name) {
            uint32_t hit_fn = 0u, clear_arr = 0u, hits = 0u;
            ForEachCallTo(pe, out.rva_build_var_name, [&](uint32_t call_rva) {
                const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
                if (!fn || fn == out.rva_sv_get_or_create_var || fn == out.rva_script_val_eval) return true;
                const uint32_t fsz = fn_size_of(fn, 0u);
                if (fsz < 0x150u || fsz > 0x200u) return true;
                const uint8_t* fp = pe.RvaToPtr(fn, fsz);
                if (!fp) return true;
                bool has_res = false, after_bvn = false;
                uint32_t next_c = 0u;
                ForEachDecodedDirectCall(pe, fn, fp, fsz, 0u, 1u, [&](uint32_t, uint32_t dst) {
                    if (dst == out.rva_resolve_varmap) has_res = true;
                    else if (dst == out.rva_build_var_name) after_bvn = true;
                    else if (after_bvn && !next_c && pe.IsTextRva(dst, 16u)) next_c = dst;
                    return true;
                });
                if (has_res && next_c && fn != hit_fn) {
                    hit_fn = fn;
                    clear_arr = next_c;
                    ++hits;
                }
                return true;
            });
            if (hits == 1u && hit_fn && clear_arr) {
                out.rva_sv_clear_var     = hit_fn;
                out.rva_varmap_clear_arr = clear_arr;
            }
        }
        if (out.rva_script_val_eval) {
            const uint32_t ssz = fn_size_of(out.rva_script_val_eval, 0x700u);
            const uint8_t* sp = pe.RvaToPtr(out.rva_script_val_eval, ssz);
            static constexpr uint8_t kCmpAC[] = { 0x80, 0xB8, 0xAC, 0x00, 0x00, 0x00, 0x00 };
            if (sp) {
                ForEachDecodedDirectCall(pe, out.rva_script_val_eval, sp, ssz, 0u, 0x40u, [&](uint32_t, uint32_t dst) {
                    const uint8_t* dp = pe.RvaToPtr(dst, 0x40u);
                    if (dp && find_seq_in(dp, 0x40u, kCmpAC, sizeof(kCmpAC)) >= 0) {
                        out.rva_sv_special_token = dst;
                        return false;
                    }
                    return true;
                });
            }
        }
        if (const uint32_t cm_fn = ResolveUniqueStringFn(pe, "country.calc_modifier", 21u, false)) {
            out.rva_ctry_calc_modifier = cm_fn;
            const uint32_t csz = fn_size_of(cm_fn, 0x2400u);
            const uint8_t* cp = pe.RvaToPtr(cm_fn, csz);
            if (cp) {
                std::vector<std::pair<uint32_t, uint32_t>> cm_calls;
                cm_calls.reserve(128u);
                ForEachDecodedDirectCall(pe, cm_fn, cp, csz, 0u, 16u, [&](uint32_t k, uint32_t dst) {
                    cm_calls.emplace_back(k, dst);
                    return true;
                });
                uint32_t dyn_add = 0u;
                for (const auto& [k_off, dst] : cm_calls) {
                    (void)k_off;
                    const uint32_t dsz = fn_size_of(dst, 0x550u);
                    if (dsz < 0x350u || dsz > 0x700u) continue;
                    const uint8_t* dp = pe.RvaToPtr(dst, dsz);
                    if (!dp) continue;
                    bool calls_sv = false;
                    ForEachDecodedDirectCall(pe, dst, dp, dsz, 0u, 1u, [&](uint32_t, uint32_t sub) {
                        if (sub == out.rva_script_val_eval) { calls_sv = true; return false; }
                        return true;
                    });
                    if (calls_sv) { dyn_add = dst; break; }
                }
                if (dyn_add) {
                    out.rva_dyn_mod_add_to = dyn_add;
                    for (const auto& [k, dst] : cm_calls) {
                        if (k < 0x40u || k + 5u > 0x100u) continue;
                        if (dst > (dyn_add > 0x2000u ? dyn_add - 0x2000u : 0u) && dst < dyn_add + 0x2000u) {
                            out.rva_mod_clear = dst;
                            break;
                        }
                    }
                    const uint32_t dsz = fn_size_of(dyn_add, 0x550u);
                    const uint8_t* dp = pe.RvaToPtr(dyn_add, dsz);
                    if (dp) {
                        std::vector<uint32_t> near_calls;
                        ForEachDecodedDirectCall(pe, dyn_add, dp, dsz, 0x200u, 1u, [&](uint32_t, uint32_t dst) {
                            if (dst >= dyn_add) return true;
                            const uint32_t diff = dyn_add - dst;
                            if (diff < 0x400u) {
                                near_calls.push_back(dst);
                            } else if (diff > 0x500u && diff < 0x2000u && !out.rva_mod_dtor) {
                                const uint8_t* mp = pe.IsTextRva(dst, 0x40u) ? pe.RvaToPtr(dst, 0x40u) : nullptr;
                                static constexpr uint8_t kModDtor90[] = { 0x48, 0x8B, 0x8B, 0x90, 0x00, 0x00, 0x00 };
                                if (mp && find_seq_in(mp, 0x40u, kModDtor90, sizeof(kModDtor90)) >= 0) {
                                    out.rva_mod_dtor = dst;
                                }
                            }
                            return true;
                        });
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

    {
        if (!tl_aob_collect) {
        if (out.rva_parfor_ai_update) {
            const uint32_t ai_drv = find_unique_call_caller(out.rva_parfor_ai_update);
            if (ai_drv) {
                const uint32_t dsz = fn_size_of(ai_drv, 0x200u);
                const uint8_t* dp = pe.RvaToPtr(ai_drv, dsz);
                if (dp) {
                    bool seen_v2 = false;
                    static constexpr uint8_t kCallV3[] = { 0xFF, 0x50, 0x18 };
                    ForEachDecodedDirectCall(pe, ai_drv, dp, dsz, 0u, 1u, [&](uint32_t, uint32_t dst) {
                        if (dst == out.rva_parfor_ai_update) {
                            seen_v2 = true;
                            return true;
                        }
                        if (!seen_v2 || !pe.IsTextRva(dst, 0x90u)) return true;
                        const uint8_t* pfp = pe.RvaToPtr(dst, 0x90u);
                        if (pfp && find_seq_in(pfp + 0x50u, 0x40u, kCallV3, sizeof(kCallV3)) >= 0) {
                            const uint32_t lam = extract_lambda_from_parfor(dst);
                            if (lam) {
                                out.rva_parfor_ai_update_v3 = dst;
                                out.rva_lambda_ai_update_v3 = lam;
                                return false;
                            }
                        }
                        return true;
                    });
                }
            }
        }

        if (out.rva_supply_update_main) {
            const uint32_t usz = fn_size_of(out.rva_supply_update_main, 0x2C00u);
            const uint8_t* up = pe.RvaToPtr(out.rva_supply_update_main, usz);
            if (up) {
                struct SupPfSite { uint32_t pf; uint32_t fb; };
                std::vector<SupPfSite> sup_pfs;
                ForEachDecodedDirectCall(pe, out.rva_supply_update_main, up, usz, 0u, 1u, [&](uint32_t, uint32_t cand) {
                    const uint32_t fb = extract_fallback_from_parfor(cand);
                    if (cand && fb) {
                        sup_pfs.push_back({ cand, fb });
                    }
                    return true;
                });
                static constexpr uint8_t kCap32Copy[] = { 0x0F, 0x11, 0x8D, 0xD8, 0x01, 0x00, 0x00 };
                static constexpr uint8_t kImul320[]   = { 0x48, 0x69, 0xC8, 0x20, 0x03, 0x00, 0x00 };
                for (size_t idx = 0; idx < sup_pfs.size(); ++idx) {
                    const uint32_t pf = sup_pfs[idx].pf;
                    if (!out.rva_parfor_sup_prov && pe.IsTextRva(pf, 0xD0u)) {
                        const uint8_t* pp = pe.RvaToPtr(pf, 0xD0u);
                        if (pp && find_seq_in(pp + 0x80u, 0x50u, kCap32Copy, sizeof(kCap32Copy)) >= 0) {
                            const uint32_t lam = extract_lambda_from_parfor(pf);
                            if (lam) {
                                out.rva_parfor_sup_prov = pf;
                                out.rva_lambda_sup_prov = lam;
                            }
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
                    if (!out.rva_parfor_sup_ctry2 && out.rva_parfor_sup_ctry &&
                        pf == out.rva_parfor_sup_ctry && idx > 0u) {
                        const uint32_t pf2 = sup_pfs[idx - 1u].pf;
                        const uint32_t lam2 = extract_lambda_from_parfor(pf2);
                        if (lam2) {
                            out.rva_parfor_sup_ctry2 = pf2;
                            out.rva_lambda_sup_ctry2 = lam2;
                        }
                    }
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
    }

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

        if (!tl_aob_collect) {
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
                                    if (wp) {
                                        ForEachDecodedDirectCall(pe, oos_wrap, wp, 0x38u, 0x10u, 0x19u, [&](uint32_t, uint32_t cand) {
                                            const uint8_t* cp = pe.RvaToPtr(cand, 0x19u);
                                            if (cp && find_seq_in(cp, 0x19u, kMovzx20, sizeof(kMovzx20)) >= 0) {
                                                out.rva_is_oos_log_enabled = cand;
                                                return false;
                                            }
                                            return true;
                                        });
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
                    "!\"Failed to find ship matching specified composition: _Fulfilled might be out of sync!\"", 87u)) {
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

            if (!tl_aob_collect) if (const uint32_t qt_str = pe.FindUniqueStringRdata(" has no attachment node named ", 31u)) {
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
                        const uint8_t* const qp = pe.RvaToPtr(best_fn, 0x800u);
                        if (qp) {
                            uint32_t wrap_rva = 0u;
                            for (size_t q = 0u; q + 13u <= 0x800u; ++q) {
                                if (qp[q] == 0x4Cu && qp[q + 1] == 0x8Du && qp[q + 2] == 0x4Du && qp[q + 3] == 0x04u &&
                                    qp[q + 4] == 0x4Cu && qp[q + 5] == 0x8Du && qp[q + 6] == 0x45u && qp[q + 7] == 0x00u &&
                                    qp[q + 8] == 0xE8u) {
                                    int32_t rel = 0;
                                    std::memcpy(&rel, qp + q + 9u, 4u);
                                    const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(best_fn + q + 13u) + rel);
                                    if (pe.IsTextRva(dst, 0x30u)) {
                                        wrap_rva = dst;
                                        break;
                                    }
                                }
                            }
                            if (wrap_rva) {
                                const uint8_t* const wp = pe.RvaToPtr(wrap_rva, 0x40u);
                                uint32_t loc_fn = 0u;
                                if (wp) {
                                    for (size_t w = 0u; w + 5u <= 0x40u;) {
                                        if (wp[w] == 0xC3u) break;
                                        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(wp + w, 0x40u - w);
                                        if (ins.len == 0u) break;
                                        if (ins.is_direct_call_rel32) {
                                            const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(wrap_rva + w + ins.len) + ins.rel32);
                                            if (pe.IsTextRva(dst, 0x80u)) {
                                                loc_fn = dst;
                                                break;
                                            }
                                        }
                                        w += ins.len;
                                    }
                                }
                                if (loc_fn) {
                                    out.rva_find_locator_or_bone = loc_fn;
                                    const uint8_t* const lp = pe.RvaToPtr(loc_fn, 0xE0u);
                                    if (lp) {
                                        uint32_t last_call = 0u;
                                        uint32_t call_cnt  = 0u;
                                        for (size_t l = 0u; l + 5u <= 0xE0u;) {
                                            if (lp[l] == 0xC3u) break;
                                            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(lp + l, 0xE0u - l);
                                            if (ins.len == 0u) break;
                                            if (ins.is_direct_call_rel32) {
                                                const uint32_t dst = static_cast<uint32_t>(static_cast<int64_t>(loc_fn + l + ins.len) + ins.rel32);
                                                if (pe.IsTextRva(dst, 0x40u)) {
                                                    last_call = dst;
                                                    ++call_cnt;
                                                }
                                            }
                                            l += ins.len;
                                        }
                                        if (call_cnt == 2u && last_call) {
                                            out.rva_find_bone_by_name = last_call;
                                        }
                                    }
                                }
                            }
                        }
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

            static constexpr uint8_t kPatGatherOverlay[] = {
                0x8B, 0x41, 0x74, 0x45, 0x33, 0xD2, 0x83, 0xE8, 0x01,
                0x4C, 0x8B, 0xCA, 0x4C, 0x63, 0xC0, 0x4C, 0x8B, 0xD9
            };
            out.rva_gather_overlay_gui = FindUniqueRawText(pe, kPatGatherOverlay, sizeof(kPatGatherOverlay));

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

            static constexpr uint8_t kPatLocFindByHash[] = {
                0x48, 0x63, 0x41, 0x2C, 0x4C, 0x8B, 0xD2, 0x85, 0xC0, 0x75, 0x03, 0x33, 0xC0, 0xC3,
                0x4C, 0x8B, 0x41, 0x20, 0x4C, 0x8B, 0xD8, 0x49, 0xC1, 0xE3, 0x04, 0x4D, 0x03, 0xD8,
                0x48, 0x85, 0xC0, 0x7E, 0x40
            };
            out.rva_loc_find_by_hash = FindUniqueRawText(pe, kPatLocFindByHash, sizeof(kPatLocFindByHash));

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

            if (pe.text.ptr && pe.text.SpanSize() > 32u) {
                static constexpr uint8_t kPatArmyLoop[] = {
                    0x48, 0x8B, 0xB3, 0x90, 0x02, 0x00, 0x00,
                    0x48, 0x63, 0x83, 0x9C, 0x02, 0x00, 0x00,
                    0x4C, 0x8D, 0x34, 0xC6,
                    0x49, 0x3B, 0xF6,
                    0x74, 0x35
                };
                out.rva_country_army_loop = FindUniqueRawText(pe, kPatArmyLoop, sizeof(kPatArmyLoop));
            }
        }
    }
}

void ResolveWaveDHotspots(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr) return;

    auto extract_rel32_calls = [&](uint32_t fn_rva, uint32_t max_bytes, std::vector<uint32_t>& calls) {
        calls.clear();
        if (!fn_rva || !pe.IsTextRva(fn_rva, 16u)) return;
        const uint8_t* const fp = pe.RvaToPtr(fn_rva, max_bytes);
        if (!fp) return;
        size_t off = 0u;
        while (off < max_bytes) {
            if (fp[off] == 0xCCu) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + off, max_bytes - off);
            if (ins.len == 0u) break;
            if (ins.len == 5u && fp[off] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, fp + off + 1u, 4u);
                const uint32_t tgt = static_cast<uint32_t>(
                    static_cast<int64_t>(fn_rva + off + 5u) + static_cast<int64_t>(rel));
                if (pe.IsTextRva(tgt, 8u)) {
                    calls.push_back(tgt);
                }
            }
            off += ins.len;
        }
    };

    static constexpr uint8_t kPatSupLambda6[] = {
        0x48, 0x8B, 0x45, 0x28, 0x48, 0x63, 0xD3, 0x48, 0x8B, 0x08,
        0x48, 0x8B, 0x45, 0x30, 0x48, 0x63, 0x34, 0x91, 0x48, 0x8B,
        0x88, 0x08, 0x01, 0x00, 0x00, 0x48, 0x8D, 0x0C, 0xF1
    };
    const uint32_t fn_l6 = FindUniqueRawFn(pe, kPatSupLambda6, sizeof(kPatSupLambda6));
    if (fn_l6 && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_l6, 0xB0u, calls);
        if (calls.size() >= 2u) {
            out.rva_sup_lambda6        = fn_l6;
            out.rva_sup_lambda6_callee = calls[1];
        }
    }

    static constexpr uint8_t kPatSupLambda4[] = {
        0x48, 0x8B, 0x46, 0x28, 0x48, 0x63, 0xD3, 0x48, 0x8B, 0x08,
        0x48, 0x63, 0x04, 0x91, 0x48, 0x8B, 0x56, 0x30, 0x48, 0x69,
        0xC8, 0x20, 0x03, 0x00, 0x00, 0x4C, 0x8B, 0x82, 0x08, 0x01,
        0x00, 0x00, 0x48, 0x03, 0x8A, 0x20, 0x01, 0x00, 0x00, 0x4D,
        0x8B, 0x04, 0xC0
    };
    if (tl_aob_collect && tl_aob_cache) {
        tl_aob_cache->Add(kPatSupLambda4, nullptr, sizeof(kPatSupLambda4), true);
    } else if (!tl_aob_collect) {
        uint32_t found_l4 = 0u, found_l4_callee = 0u;
        bool ambig_l4 = false;
        auto check_l4_hit = [&](uint32_t hit_rva) {
            const uint32_t fn = ResolveRootFunctionRva(pe, hit_rva);
            if (!fn) return;
            std::vector<uint32_t> calls;
            extract_rel32_calls(fn, 0xA0u, calls);
            if (calls.size() != 1u) return;
            const uint32_t callee = calls[0];
            const uint8_t* const cp = pe.RvaToPtr(callee, 0x50u);
            if (!cp) return;
            bool has_call = false, has_tail_jmp = false;
            size_t off = 0u;
            while (off < 0x50u) {
                if (cp[off] == 0xCCu) break;
                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(cp + off, 0x50u - off);
                if (ins.len == 0u) break;
                if (ins.len == 5u && cp[off] == 0xE8u) has_call = true;
                if (ins.len == 5u && cp[off] == 0xE9u) { has_tail_jmp = true; break; }
                off += ins.len;
            }
            if (has_call && has_tail_jmp) {
                if (!found_l4) {
                    found_l4 = fn;
                    found_l4_callee = callee;
                } else if (found_l4 != fn) {
                    ambig_l4 = true;
                }
            }
        };
        if (tl_aob_cache) {
            if (const auto* hits = tl_aob_cache->LookupAll(kPatSupLambda4, nullptr, sizeof(kPatSupLambda4))) {
                for (uint32_t rva : *hits) check_l4_hit(rva);
            }
        } else {
            FastForEachRaw(pe, kPatSupLambda4, nullptr, sizeof(kPatSupLambda4), [&](uint32_t off) -> bool {
                check_l4_hit(pe.text.va + off);
                return !ambig_l4;
            });
        }
        if (found_l4 && !ambig_l4) {
            out.rva_sup_lambda4        = found_l4;
            out.rva_sup_lambda4_callee = found_l4_callee;
        }
    }

    static constexpr uint8_t kPatSupLambdaRst[] = {
        0x48, 0x63, 0xC3, 0x48, 0x69, 0xC8, 0x20, 0x03, 0x00, 0x00,
        0x48, 0x8B, 0x46, 0x28, 0x48, 0x03, 0x08
    };
    const uint32_t fn_lrst = FindUniqueRawFn(pe, kPatSupLambdaRst, sizeof(kPatSupLambdaRst));
    if (fn_lrst && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_lrst, 0x90u, calls);
        if (calls.size() == 1u) {
            out.rva_sup_lambda_rst        = fn_lrst;
            out.rva_sup_lambda_rst_callee = calls[0];
        }
    }

    static constexpr uint8_t kPatClearScopeTree[] = {
        0x48, 0x89, 0x6C, 0x24, 0x40, 0x4C, 0x89, 0x7C, 0x24, 0x50,
        0x45, 0x33, 0xFF, 0x41, 0x8B, 0xEF, 0x44, 0x39, 0x79, 0x24,
        0x7E, 0x34, 0x4C, 0x89, 0x74, 0x24, 0x48, 0x45, 0x8B, 0xF7,
        0x0F, 0x1F
    };
    const uint32_t fn_cst = FindUniqueRawFn(pe, kPatClearScopeTree, sizeof(kPatClearScopeTree));
    if (fn_cst && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_cst, 0xE5u, calls);
        uint32_t append_rva = 0u;
        for (size_t i = 0u; i + 1u < calls.size(); ++i) {
            if (calls[i] == fn_cst) {
                append_rva = calls[i + 1u];
                break;
            }
        }
        if (append_rva && append_rva != fn_cst) {
            out.rva_clear_scope_tree        = fn_cst;
            out.rva_clear_scope_tree_append = append_rva;
        }
    }

    static constexpr uint8_t kPatMatchesCtryTag[] = {
        0x4C, 0x63, 0xA9, 0xB4, 0x04, 0x00, 0x00, 0x4D, 0x85, 0xED,
        0x0F, 0x8E, 0xCD, 0x00, 0x00, 0x00, 0x8B, 0xFE, 0x44, 0x8B,
        0xF6, 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B,
        0x98, 0xA8, 0x04, 0x00, 0x00, 0x49, 0x03, 0xDE
    };
    const uint32_t fn_mct = FindUniqueRawFn(pe, kPatMatchesCtryTag, sizeof(kPatMatchesCtryTag));
    if (fn_mct && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_mct, 0x140u, calls);
        if (calls.size() == 6u) {
            out.rva_matches_ctry_tag = fn_mct;
            out.rva_mct_scope_ctor   = calls[0];
            out.rva_mct_eval_dyn_tag = calls[2];
            out.rva_mct_resolve_tag  = calls[3];
            out.rva_mct_tag_idx      = calls[4];
            out.rva_mct_scope_dtor   = calls[5];
        }
    }

    static constexpr uint8_t kPatCiRhLookup[] = {
        0x44, 0x69, 0xD8, 0x93, 0x01, 0x00, 0x01, 0x49, 0x83, 0xEA, 0x01, 0x75, 0xD3,
        0x48, 0x63, 0x4D, 0x14, 0x40, 0xB7, 0x01, 0x49, 0x63, 0xC3, 0x48, 0x23, 0xC8,
        0x48, 0x8D, 0x1C, 0x49, 0x48, 0xC1, 0xE3, 0x04, 0x48, 0x03, 0x5D, 0x08, 0x40,
        0x38, 0x7B, 0x04, 0x72, 0x59
    };
    const uint32_t fn_ci_rh = FindUniqueRawFn(pe, kPatCiRhLookup, sizeof(kPatCiRhLookup));
    if (fn_ci_rh && !tl_aob_collect) {
        std::vector<uint32_t> calls1, calls2;
        extract_rel32_calls(fn_ci_rh, 0x120u, calls1);
        if (calls1.size() == 1u) {
            extract_rel32_calls(calls1[0], 0x40u, calls2);
            if (calls2.size() == 1u) {
                const uint32_t strnicmp_rva = calls2[0];
                const uint8_t* const sp = pe.RvaToPtr(strnicmp_rva, 0x20u);
                uint32_t loc_flag_rva = 0u;
                if (sp) {
                    size_t off = 0u;
                    while (off + 7u <= 0x20u) {
                        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(sp + off, 0x20u - off);
                        if (ins.len == 0u) break;
                        if (ins.len == 7u && sp[off] == 0x83u && sp[off + 1u] == 0x3Du && sp[off + 6u] == 0x00u) {
                            int32_t disp = 0;
                            std::memcpy(&disp, sp + off + 2u, 4u);
                            const int64_t tgt = static_cast<int64_t>(strnicmp_rva + off + 7u) + static_cast<int64_t>(disp);
                            if (tgt > 0 && static_cast<uint64_t>(tgt) + 4ULL <= pe.size_of_image) {
                                loc_flag_rva = static_cast<uint32_t>(tgt);
                            }
                            break;
                        }
                        off += ins.len;
                    }
                }
                if (loc_flag_rva) {
                    out.rva_ci_rh_lookup       = fn_ci_rh;
                    out.rva_crt_locale_changed = loc_flag_rva;
                }
            }
        }
    }

    static constexpr uint8_t kPatGradBorderFill[] = {
        0x0F, 0xB7, 0xF8, 0x66, 0x03, 0xFF, 0x66, 0xFF, 0xC7,
        0x41, 0x0F, 0xB7, 0xDF, 0x66, 0x03, 0xDB, 0x66, 0xFF, 0xC3,
        0x0F, 0xAF, 0xC9, 0x66, 0x44, 0x0F, 0x6E, 0xC1, 0x45, 0x0F, 0x5B, 0xC0,
        0x0F, 0xAF, 0xD2, 0x66, 0x0F, 0x6E, 0xC2, 0x0F, 0x5B, 0xC0,
        0xF3, 0x44, 0x0F, 0x58, 0xC0
    };
    const uint32_t fn_grad = FindUniqueRawFn(pe, kPatGradBorderFill, sizeof(kPatGradBorderFill));
    if (fn_grad && !tl_aob_collect) {
        out.rva_grad_border_fill = fn_grad;
    }

    static constexpr uint8_t kPatSupDistIdivLoop[] = {
        0x49, 0x8B, 0x4B, 0x08,
        0x48, 0xB8, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
        0x48, 0x03, 0xC1, 0x48, 0x83, 0xF8, 0xFC, 0x77, 0x11,
        0x48, 0x69, 0xC1, 0xA0, 0x86, 0x01, 0x00,
        0x48, 0x99, 0x49, 0xF7, 0xFE, 0x48, 0x8B, 0xC8,
        0xEB, 0x05, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF
    };
    const uint32_t hit_sup_dist = FindUniqueRawText(pe, kPatSupDistIdivLoop, sizeof(kPatSupDistIdivLoop));
    if (hit_sup_dist && !tl_aob_collect) {
        const uint32_t fn_dist = ResolveRootFunctionRva(pe, hit_sup_dist);
        const uint8_t* const lp = pe.RvaToPtr(hit_sup_dist, 0x50u);
        if (fn_dist && lp &&
            lp[0x44] == 0x75u && lp[0x45] == 0x05u &&
            lp[0x46] == 0x4Cu && lp[0x47] == 0x8Bu && lp[0x48] == 0xFFu &&
            lp[0x49] == 0xEBu) {
            const uint32_t nonlast_rva = hit_sup_dist + 0x4Bu;
            const int8_t rel_last = static_cast<int8_t>(lp[0x4A]);
            const uint32_t last_rva = static_cast<uint32_t>(static_cast<int64_t>(hit_sup_dist + 0x4Bu) + rel_last);
            if (pe.IsTextRva(nonlast_rva, 8u) && pe.IsTextRva(last_rva, 8u)) {
                out.rva_sup_dist_fn        = fn_dist;
                out.rva_sup_dist_idiv_loop = hit_sup_dist;
                out.rva_sup_dist_nonlast   = nonlast_rva;
                out.rva_sup_dist_last      = last_rva;
            }
        }
    }

    static constexpr uint8_t kPatSupNodeStableSort[] = {
        0x48, 0x69, 0xD1, 0xD8, 0x00, 0x00, 0x00,
        0x48, 0x03, 0x90, 0x38, 0x01, 0x00, 0x00,
        0x48, 0x63, 0x42, 0x24,
        0x48, 0x8D, 0x0C, 0x40,
        0x48, 0x8D, 0x0C, 0xCD, 0x00, 0x00, 0x00, 0x00,
        0x4C, 0x8B, 0x4A, 0x18
    };
    const uint32_t fn_sup_sort = FindUniqueRawFn(pe, kPatSupNodeStableSort, sizeof(kPatSupNodeStableSort));
    if (fn_sup_sort && !tl_aob_collect) {
        out.rva_sup_node_stable_sort = fn_sup_sort;
    }

    static constexpr uint8_t kPatArmyMemberLambda[] = {
        0x48, 0x8B, 0x47, 0x28, 0x48, 0x63, 0x4F, 0x38,
        0x4C, 0x63, 0xC3, 0x48, 0x8B, 0x10, 0x4A, 0x03,
        0x0C, 0xC2, 0xFF, 0x57, 0x30
    };
    const uint32_t fn_army_lam = FindUniqueRawFn(pe, kPatArmyMemberLambda, sizeof(kPatArmyMemberLambda));
    if (fn_army_lam && !tl_aob_collect) {
        out.rva_army_member_lambda = fn_army_lam;
    }

    static constexpr uint8_t kPatStratAirBody[] = {
        0x48, 0x8B, 0x01, 0x48, 0x8B, 0x80, 0xE0, 0x00, 0x00, 0x00,
        0x80, 0xBC, 0x02, 0x9A, 0x00, 0x00, 0x00, 0x00
    };
    const uint32_t fn_air_body = FindUniqueRawFn(pe, kPatStratAirBody, sizeof(kPatStratAirBody));
    if (fn_air_body && !tl_aob_collect) {
        uint32_t air_lam = 0u;
        ForEachCallTo(pe, fn_air_body, [&](uint32_t call_rva) {
            const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
            if (!fn || !pe.IsTextRva(fn, 0x30u)) return true;
            const uint8_t* const p = pe.RvaToPtr(fn, 0x30u);
            if (!p) return true;
            for (size_t k = 0u; k + 4u <= 0x30u; ++k) {
                if (p[k] == 0xF0u && p[k + 1] == 0x0Fu && p[k + 2] == 0xC1u && p[k + 3] == 0x07u) {
                    air_lam = fn;
                    return false;
                }
            }
            return true;
        });
        if (air_lam) {
            out.rva_strat_air_lambda        = air_lam;
            out.rva_strat_air_lambda_callee = fn_air_body;
        }
    }

    static constexpr uint8_t kPatOrgScopeAnchor[] = {
        0x48, 0x8B, 0x8D, 0xC0, 0x06, 0x00, 0x00,
        0x48, 0x8B, 0x81, 0xF0, 0x01, 0x00, 0x00,
        0x48, 0x8B, 0x98, 0xC0, 0x00, 0x00, 0x00,
        0x48, 0x85, 0xDB, 0x0F, 0x84
    };
    const uint32_t hit_org_scope = FindUniqueRawText(pe, kPatOrgScopeAnchor, sizeof(kPatOrgScopeAnchor));
    if (hit_org_scope && !tl_aob_collect) {
        const uint32_t fn_org = ResolveRootFunctionRva(pe, hit_org_scope);
        const uint8_t* const p = pe.RvaToPtr(hit_org_scope, 0xE0u);
        if (fn_org && p &&
            p[0x1E] == 0x48u && p[0x1F] == 0x8Du && p[0x20] == 0x8Du &&
            p[0x21] == 0xB0u && p[0x22] == 0x05u && p[0x23] == 0x00u && p[0x24] == 0x00u &&
            p[0x25] == 0xE8u) {
            int32_t je_rel = 0;
            std::memcpy(&je_rel, p + 0x1Au, 4u);
            const uint32_t skip_dst = static_cast<uint32_t>(
                static_cast<int64_t>(hit_org_scope + 0x1Eu) + static_cast<int64_t>(je_rel));
            bool has_7b0 = false, has_7bc = false, has_1b8 = false, has_1c4 = false, has_d8 = false;
            uint32_t mod_id = 0u;
            for (size_t k = 0x40u; k + 7u <= 0xD8u; ++k) {
                if (p[k] == 0x48u && p[k+1] == 0x8Bu && p[k+2] == 0x8Bu && p[k+3] == 0xB0u && p[k+4] == 0x07u && p[k+5] == 0x00u && p[k+6] == 0x00u) has_7b0 = true;
                if (p[k] == 0x48u && p[k+1] == 0x63u && p[k+2] == 0x93u && p[k+3] == 0xBCu && p[k+4] == 0x07u && p[k+5] == 0x00u && p[k+6] == 0x00u) has_7bc = true;
                if (p[k] == 0x48u && p[k+1] == 0x8Bu && p[k+2] == 0x81u && p[k+3] == 0xB8u && p[k+4] == 0x01u && p[k+5] == 0x00u && p[k+6] == 0x00u) has_1b8 = true;
                if (p[k] == 0x48u && p[k+1] == 0x63u && p[k+2] == 0x81u && p[k+3] == 0xC4u && p[k+4] == 0x01u && p[k+5] == 0x00u && p[k+6] == 0x00u) has_1c4 = true;
                if (p[k] == 0x48u && p[k+1] == 0x69u && p[k+2] == 0xC8u && p[k+3] == 0xD8u && p[k+4] == 0x00u && p[k+5] == 0x00u && p[k+6] == 0x00u) has_d8 = true;
                if (!mod_id && p[k] == 0x83u && p[k+1] == 0x38u && p[k+3] == 0x0Fu && p[k+4] == 0x85u) {
                    mod_id = p[k+2];
                }
            }
            if (has_7b0 && has_7bc && has_1b8 && has_1c4 && has_d8 && mod_id != 0u &&
                pe.IsTextRva(skip_dst, 8u) && skip_dst > hit_org_scope + 0x1Eu) {
                out.rva_army_calc_org_regain = fn_org;
                out.rva_org_scope_patch_site = hit_org_scope + 0x1Eu;
                out.rva_org_scope_skip_dst   = skip_dst;
                out.org_dyn_mod_id           = mod_id;
            }
        }
    }

    static constexpr uint8_t kPatFrontlineDbgLoop[] = {
        0x4D, 0x8D, 0x77, 0x08, 0x45, 0x33, 0xED, 0x0F, 0x57, 0xC0,
        0x0F, 0x11, 0x45, 0xD8, 0x4C, 0x89, 0x6D, 0xE8,
        0x48, 0xC7, 0x45, 0xF0, 0x0F, 0x00, 0x00, 0x00,
        0xC6, 0x45, 0xD8, 0x00, 0x49, 0x8B, 0x17
    };
    const uint32_t hit_frt_dbg = FindUniqueRawText(pe, kPatFrontlineDbgLoop, sizeof(kPatFrontlineDbgLoop));
    if (hit_frt_dbg && !tl_aob_collect && hit_frt_dbg > 0x24u) {
        const uint32_t fn_frt = ResolveRootFunctionRva(pe, hit_frt_dbg);
        const uint32_t dbg_start = hit_frt_dbg - 0x24u;
        const uint8_t* const p = pe.RvaToPtr(dbg_start, 0x26u);
        if (fn_frt && p &&
            p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0x0Du &&
            p[7] == 0xE8u && p[0x1Eu] == 0x0Fu && p[0x1Fu] == 0x84u) {
            int32_t stub_rel = 0, end_rel = 0;
            std::memcpy(&stub_rel, p + 8u, 4u);
            std::memcpy(&end_rel,  p + 0x20u, 4u);
            const uint32_t stub_rva = static_cast<uint32_t>(
                static_cast<int64_t>(dbg_start + 12u) + static_cast<int64_t>(stub_rel));
            const uint32_t end_rva = static_cast<uint32_t>(
                static_cast<int64_t>(hit_frt_dbg) + static_cast<int64_t>(end_rel));
            const uint8_t* const sp = pe.RvaToPtr(stub_rva, 4u);
            const bool stub_is_ret = sp &&
                (sp[0] == 0xC3u || (sp[0] == 0xC2u && sp[1] == 0x00u && sp[2] == 0x00u));
            if (stub_is_ret && pe.IsTextRva(end_rva, 16u) &&
                end_rva > dbg_start && (end_rva - dbg_start) < 0x2000u) {
                out.rva_frontline_dbg_fn    = fn_frt;
                out.rva_frontline_dbg_start = dbg_start;
                out.rva_frontline_dbg_end   = end_rva;
                out.rva_frontline_dbg_stub  = stub_rva;

                const size_t scan_len = end_rva - dbg_start;
                const uint8_t* const dp = pe.RvaToPtr(dbg_start, scan_len);
                if (dp) {
                    for (size_t k = 0u; k + 5u <= scan_len; ++k) {
                        if (dp[k] != 0xE8u) continue;
                        int32_t crel = 0;
                        std::memcpy(&crel, dp + k + 1u, 4u);
                        const int64_t ctgt = static_cast<int64_t>(dbg_start + k + 5u) + static_cast<int64_t>(crel);
                        if (ctgt <= 0 || !pe.IsTextRva(static_cast<uint32_t>(ctgt), 0x80u)) continue;
                        const uint32_t crva = static_cast<uint32_t>(ctgt);
                        const uint8_t* const cp = pe.RvaToPtr(crva, 0x80u);
                        if (cp &&
                            cp[0] == 0x40u && cp[1] == 0x53u &&
                            cp[2] == 0x48u && cp[3] == 0x83u && cp[4] == 0xECu && cp[5] == 0x30u &&
                            cp[6] == 0x80u && cp[7] == 0x3Du && cp[12] == 0x00u &&
                            cp[13] == 0x48u && cp[14] == 0x8Bu && cp[15] == 0xD9u &&
                            cp[16] == 0x74u && cp[17] == 0x5Du &&
                            cp[0x41] == 0x41u && cp[0x42] == 0xB8u && cp[0x43] == 0x86u && cp[0x44] == 0x00u &&
                            cp[0x6F] == 0x48u && cp[0x70] == 0x8Bu && cp[0x71] == 0x01u) {
                            int32_t frel = 0;
                            std::memcpy(&frel, cp + 8u, 4u);
                            const int64_t ftgt = static_cast<int64_t>(crva + 13u) + static_cast<int64_t>(frel);
                            if (ftgt > 0 && static_cast<uint64_t>(ftgt) + 1ULL <= pe.size_of_image) {
                                out.rva_refptr_get_const    = crva;
                                out.rva_assert_enabled_flag = static_cast<uint32_t>(ftgt);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    static constexpr uint8_t kPatRefPtrMutCaller[] = {
        0xC7, 0x43, 0x58, 0x00, 0x00, 0x00, 0x00,
        0xEB, 0x02, 0x33, 0xDB,
        0x48, 0x89, 0x5D, 0xB0, 0x48, 0x8D, 0x4D, 0xB0, 0xE8
    };
    const uint32_t hit_mut_caller = FindUniqueRawText(pe, kPatRefPtrMutCaller, sizeof(kPatRefPtrMutCaller));
    if (hit_mut_caller && !tl_aob_collect) {
        const uint8_t* const mp = pe.RvaToPtr(hit_mut_caller, 0x1Au);
        if (mp && mp[19] == 0xE8u) {
            int32_t mrel = 0;
            std::memcpy(&mrel, mp + 20u, 4u);
            const int64_t mtgt = static_cast<int64_t>(hit_mut_caller + 24u) + static_cast<int64_t>(mrel);
            if (mtgt > 0 && pe.IsTextRva(static_cast<uint32_t>(mtgt), 0x80u)) {
                const uint32_t mrva = static_cast<uint32_t>(mtgt);
                const uint8_t* const cp = pe.RvaToPtr(mrva, 0x80u);
                if (cp &&
                    cp[0] == 0x40u && cp[1] == 0x53u &&
                    cp[2] == 0x48u && cp[3] == 0x83u && cp[4] == 0xECu && cp[5] == 0x30u &&
                    cp[6] == 0x80u && cp[7] == 0x3Du && cp[12] == 0x00u &&
                    cp[13] == 0x48u && cp[14] == 0x8Bu && cp[15] == 0xD9u &&
                    cp[16] == 0x74u && cp[17] == 0x5Du &&
                    cp[0x41] == 0x41u && cp[0x42] == 0xB8u && cp[0x43] == 0x7Cu && cp[0x44] == 0x00u &&
                    cp[0x6F] == 0x48u && cp[0x70] == 0x8Bu && cp[0x71] == 0x01u) {
                    int32_t frel = 0;
                    std::memcpy(&frel, cp + 8u, 4u);
                    const int64_t ftgt = static_cast<int64_t>(mrva + 13u) + static_cast<int64_t>(frel);
                    if (ftgt > 0 && static_cast<uint64_t>(ftgt) + 1ULL <= pe.size_of_image) {
                        const uint32_t frva = static_cast<uint32_t>(ftgt);
                        if (!out.rva_assert_enabled_flag || out.rva_assert_enabled_flag == frva) {
                            out.rva_refptr_get_mut      = mrva;
                            out.rva_assert_enabled_flag = frva;
                        }
                    }
                }
            }
        }
    }

    static constexpr uint8_t kPatBdrP3[] = {
        0x4C, 0x8B, 0xFE, 0x48, 0x89, 0x74, 0x24, 0x40,
        0x48, 0xB8, 0x25, 0x23, 0x22, 0x84, 0xE4, 0x9C, 0xF2, 0xCB,
        0x48, 0x89, 0x45, 0xB8,
        0x48, 0xB8, 0xB3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00
    };
    static constexpr uint8_t kPatBdrArg3[] = {
        0x48, 0x8B, 0x85, 0x90, 0x00, 0x00, 0x00,
        0x48, 0x8B, 0x38, 0x48, 0x63, 0x40, 0x0C,
        0x48, 0x8D, 0x0C, 0xC0, 0x48, 0x8D, 0x04, 0xCF,
        0x48, 0x89, 0x45, 0xC8, 0x48, 0x3B, 0xF8, 0x0F, 0x84
    };
    static constexpr uint8_t kPatBdrHlScan[] = {
        0x33, 0xF6, 0x49, 0x63, 0xC2, 0x4C, 0x8D, 0x04, 0x40,
        0x8B, 0xD6, 0x48, 0x8B, 0xCE, 0x4B, 0x63, 0x44, 0xC5, 0x0C,
        0x85, 0xC0, 0x7E, 0x1C, 0x4C, 0x8B, 0xC8, 0x4B, 0x8B, 0x44, 0xC5, 0x00,
        0x90, 0x66, 0x39, 0x38
    };
    const uint32_t hit_bdr_p3   = FindUniqueRawText(pe, kPatBdrP3,     sizeof(kPatBdrP3));
    const uint32_t hit_bdr_arg3 = FindUniqueRawText(pe, kPatBdrArg3,   sizeof(kPatBdrArg3));
    const uint32_t hit_bdr_hl   = FindUniqueRawText(pe, kPatBdrHlScan, sizeof(kPatBdrHlScan));
    if (hit_bdr_p3 && hit_bdr_arg3 && hit_bdr_hl && !tl_aob_collect && hit_bdr_p3 > 0x10u) {
        const uint32_t fn_bdr1 = ResolveRootFunctionRva(pe, hit_bdr_p3);
        const uint32_t fn_bdr2 = ResolveRootFunctionRva(pe, hit_bdr_arg3);
        const uint32_t fn_bdr3 = ResolveRootFunctionRva(pe, hit_bdr_hl);
        if (fn_bdr1 && fn_bdr1 == fn_bdr2 && fn_bdr1 == fn_bdr3) {
            const uint32_t p3_entry = hit_bdr_p3 - 0x0Eu;
            const uint8_t* const pp3 = pe.RvaToPtr(p3_entry, 0x0Au);
            const uint8_t* const pa3 = pe.RvaToPtr(hit_bdr_arg3, 0x200u);
            const uint8_t* const phl = pe.RvaToPtr(hit_bdr_hl, 0xB0u);
            if (pp3 && pa3 && phl &&
                pp3[0] == 0x48u && pp3[1] == 0x63u && pp3[2] == 0x44u && pp3[3] == 0x24u && pp3[4] == 0x38u) {
                int32_t a3_skip_rel = 0;
                std::memcpy(&a3_skip_rel, pa3 + 0x1Fu, 4u);
                const uint32_t a3_entry = hit_bdr_arg3 + 0x1Au;
                const uint32_t a3_skip  = static_cast<uint32_t>(
                    static_cast<int64_t>(hit_bdr_arg3 + 0x23u) + static_cast<int64_t>(a3_skip_rel));
                uint32_t a3_loop = 0u, a3_next = 0u;
                for (size_t k = 0x40u; k + 7u <= 0x80u; ++k) {
                    if (pa3[k] == 0x45u && pa3[k+1] == 0x8Bu && pa3[k+2] == 0xC3u &&
                        pa3[k+3] == 0x44u && pa3[k+4] == 0x0Fu && pa3[k+5] == 0xB6u && pa3[k+6] == 0xF6u) {
                        a3_loop = hit_bdr_arg3 + static_cast<uint32_t>(k);
                        break;
                    }
                }
                for (size_t k = 0x180u; k + 8u <= 0x1F0u; ++k) {
                    if (pa3[k] == 0x48u && pa3[k+1] == 0x83u && pa3[k+2] == 0xC7u && pa3[k+3] == 0x48u &&
                        pa3[k+4] == 0x48u && pa3[k+5] == 0x3Bu && pa3[k+6] == 0x7Du && pa3[k+7] == 0xC8u) {
                        a3_next = hit_bdr_arg3 + static_cast<uint32_t>(k);
                        break;
                    }
                }
                uint32_t hl_miss = 0u, hl_hit = 0u;
                for (size_t k = 0x60u; k + 10u <= 0xA8u; ++k) {
                    if (!hl_miss && phl[k] == 0x7Cu && phl[k+1] == 0x84u && phl[k+2] == 0xE9u) {
                        int32_t r = 0; std::memcpy(&r, phl + k + 3u, 4u);
                        hl_miss = static_cast<uint32_t>(static_cast<int64_t>(hit_bdr_hl + k + 7u) + r);
                    }
                    if (!hl_hit && phl[k] == 0x41u && phl[k+1] == 0x8Du && phl[k+2] == 0x52u &&
                        phl[k+3] == 0x0Au && phl[k+4] == 0xE9u) {
                        int32_t r = 0; std::memcpy(&r, phl + k + 5u, 4u);
                        hl_hit = static_cast<uint32_t>(static_cast<int64_t>(hit_bdr_hl + k + 9u) + r);
                    }
                }
                if (pe.IsTextRva(a3_skip, 8u) && a3_loop && a3_next &&
                    pe.IsTextRva(hl_miss, 8u) && pe.IsTextRva(hl_hit, 8u)) {
                    out.rva_update_borders_fn = fn_bdr1;
                    out.rva_bdr_p3_entry      = p3_entry;
                    out.rva_bdr_arg3_entry    = a3_entry;
                    out.rva_bdr_arg3_skip     = a3_skip;
                    out.rva_bdr_arg3_loop     = a3_loop;
                    out.rva_bdr_arg3_next     = a3_next;
                    out.rva_bdr_hl_scan       = hit_bdr_hl + 2u;
                    out.rva_bdr_hl_miss       = hl_miss;
                    out.rva_bdr_hl_hit        = hl_hit;
                }
            }
        }
    }

    static constexpr uint8_t kPatSupCtry2Prov[] = {
        0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x4B, 0x08, 0x56, 0x41, 0x55,
        0x48, 0x81, 0xEC, 0xD8, 0x00, 0x00, 0x00,
        0x48, 0x8B, 0x81, 0x80, 0x00, 0x00, 0x00, 0x33, 0xD2, 0x89, 0x51, 0x2C,
        0x48, 0x8B, 0x49, 0x78, 0x48, 0x83, 0xC1, 0x08,
        0x4C, 0x8B, 0xA8, 0xB8, 0x00, 0x00, 0x00
    };
    const uint32_t hit_sup_c2 = FindUniqueRawText(pe, kPatSupCtry2Prov, sizeof(kPatSupCtry2Prov));
    if (hit_sup_c2 && !tl_aob_collect) {
        const uint8_t* const p = pe.RvaToPtr(hit_sup_c2, 0x360u);
        uint32_t mul_rva = 0u, helper_rva = 0u;
        if (p) {
            for (size_t k = 0x280u; k + 12u <= 0x350u; ++k) {
                if (!mul_rva && p[k] == 0x49u && p[k+1] == 0x63u && p[k+2] == 0x46u && p[k+3] == 0xCCu &&
                    p[k+4] == 0x48u && p[k+5] == 0x0Fu && p[k+6] == 0xAFu && p[k+7] == 0x05u) {
                    int32_t d = 0; std::memcpy(&d, p + k + 8u, 4u);
                    const int64_t t = static_cast<int64_t>(hit_sup_c2 + k + 12u) + d;
                    if (t > 0 && static_cast<uint64_t>(t) + 8ULL <= pe.size_of_image) {
                        mul_rva = static_cast<uint32_t>(t);
                    }
                }
                if (!helper_rva && p[k] == 0x48u && p[k+1] == 0x8Bu && p[k+2] == 0xD3u &&
                    p[k+3] == 0x48u && p[k+4] == 0x8Du && p[k+5] == 0x4Cu && p[k+6] == 0x24u && p[k+7] == 0x50u &&
                    p[k+8] == 0xE8u) {
                    int32_t r = 0; std::memcpy(&r, p + k + 9u, 4u);
                    const int64_t t = static_cast<int64_t>(hit_sup_c2 + k + 13u) + r;
                    if (t > 0 && pe.IsTextRva(static_cast<uint32_t>(t), 16u)) {
                        helper_rva = static_cast<uint32_t>(t);
                    }
                }
            }
        }
        if (mul_rva && helper_rva) {
            out.rva_sup_ctry2_prov   = hit_sup_c2;
            out.rva_sup_ctry2_helper = helper_rva;
            out.rva_sup_ctry2_mul    = mul_rva;
        }
    }

    static constexpr uint8_t kPatEquipValidChain[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x81, 0xEC, 0xD0, 0x00, 0x00, 0x00,
        0x48, 0x8B, 0xFA, 0x48, 0x8B, 0xD9,
        0x48, 0x8B, 0x83, 0xE0, 0x05, 0x00, 0x00,
        0x48, 0x85, 0xC0, 0x74, 0x42, 0x83, 0x78, 0x14, 0x00, 0x74, 0x3C
    };
    const uint32_t hit_eq_chain = FindUniqueRawText(pe, kPatEquipValidChain, sizeof(kPatEquipValidChain));
    if (hit_eq_chain && !tl_aob_collect) {
        const uint8_t* const p = pe.RvaToPtr(hit_eq_chain, 0x70u);
        if (p && p[0x2A] == 0xE8u && p[0x3B] == 0xE8u && p[0x5C] == 0xE8u) {
            int32_t r1 = 0, r2 = 0, r3 = 0;
            std::memcpy(&r1, p + 0x2Bu, 4u);
            std::memcpy(&r2, p + 0x3Cu, 4u);
            std::memcpy(&r3, p + 0x5Du, 4u);
            const uint32_t ctor_rva = static_cast<uint32_t>(static_cast<int64_t>(hit_eq_chain + 0x2Fu) + r1);
            const uint32_t setc_rva = static_cast<uint32_t>(static_cast<int64_t>(hit_eq_chain + 0x40u) + r2);
            const uint32_t dtor_rva = static_cast<uint32_t>(static_cast<int64_t>(hit_eq_chain + 0x61u) + r3);
            if (pe.IsTextRva(ctor_rva, 8u) && pe.IsTextRva(setc_rva, 8u) && pe.IsTextRva(dtor_rva, 8u)) {
                out.rva_equip_valid_chain = hit_eq_chain;
                out.rva_eq_scope_ctor     = ctor_rva;
                out.rva_eq_scope_set_ctry = setc_rva;
                out.rva_eq_scope_dtor     = dtor_rva;
            }
        }
    }

    static constexpr uint8_t kPatStrengthRatio[] = {
        0x4C, 0x8B, 0x81, 0x50, 0x01, 0x00, 0x00, 0x4C, 0x8B, 0xCA, 0x4D, 0x85, 0xC0, 0x7F, 0x0B,
        0x48, 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xC2, 0xC3,
        0x48, 0x8B, 0x51, 0x38, 0x48, 0xB8, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F
    };
    const uint32_t hit_str_ratio = FindUniqueRawText(pe, kPatStrengthRatio, sizeof(kPatStrengthRatio));
    if (hit_str_ratio && !tl_aob_collect) {
        out.rva_calc_strength_ratio = hit_str_ratio;
    }

    static constexpr uint8_t kPatOpenListIdiv1[] = {
        0x44, 0x8B, 0x75, 0xA0, 0x8B, 0x75, 0x9C, 0x44, 0x8B, 0x7D, 0x98,
        0x49, 0x63, 0xCE, 0x48, 0x8B, 0x45, 0x90, 0x44, 0x89, 0x24, 0x88,
        0x41, 0x8D, 0x46, 0x01, 0x85, 0xC0, 0x79, 0x0E,
        0xF7, 0xD8, 0x99, 0x41, 0xF7, 0xFF, 0x45, 0x8B, 0xF7, 0x44, 0x2B, 0xF2, 0xEB, 0x07,
        0x99, 0x41, 0xF7, 0xFF, 0x44, 0x8B, 0xF2, 0x44, 0x89, 0x75, 0xA0
    };
    static constexpr uint8_t kPatOpenListIdiv4[] = {
        0x8B, 0x75, 0x9C, 0x44, 0x8B, 0x7D, 0x98,
        0x49, 0x63, 0xCE, 0x48, 0x8B, 0x45, 0x90, 0x8B, 0x54, 0x24, 0x68, 0x89, 0x14, 0x88,
        0x41, 0x8D, 0x46, 0x01, 0x85, 0xC0, 0x79, 0x0E,
        0xF7, 0xD8, 0x99, 0x41, 0xF7, 0xFF, 0x45, 0x8B, 0xF7, 0x44, 0x2B, 0xF2, 0xEB, 0x07,
        0x99, 0x41, 0xF7, 0xFF, 0x44, 0x8B, 0xF2, 0x44, 0x89, 0x75, 0xA0
    };
    const uint32_t hit_ol1 = FindUniqueRawText(pe, kPatOpenListIdiv1, sizeof(kPatOpenListIdiv1));
    const uint32_t hit_ol4 = FindUniqueRawText(pe, kPatOpenListIdiv4, sizeof(kPatOpenListIdiv4));
    if (hit_ol1 && hit_ol4 && !tl_aob_collect) {
        const uint32_t fn_ol1 = ResolveRootFunctionRva(pe, hit_ol1);
        const uint32_t fn_ol4 = ResolveRootFunctionRva(pe, hit_ol4);
        static constexpr uint8_t kEsiWrap[12] = {
            0x8D, 0x46, 0x01, 0x85, 0xC0, 0x79, 0x0D, 0xF7, 0xD8, 0x99, 0x41, 0xF7
        };
        const uint8_t* const p1 = pe.RvaToPtr(hit_ol1, 0xB5u);
        const uint8_t* const p4 = pe.RvaToPtr(hit_ol4, 0x60u);
        if (fn_ol1 && fn_ol1 == fn_ol4 && p1 && p4 &&
            std::memcmp(p1 + 0x3Cu, kEsiWrap, 12u) == 0 &&
            std::memcmp(p1 + 0x95u, kEsiWrap, 12u) == 0 &&
            std::memcmp(p4 + 0x3Bu, kEsiWrap, 12u) == 0) {
            out.rva_openlist_bfs_fn  = fn_ol1;
            out.rva_openlist_idiv[0] = hit_ol1 + 0x16u;
            out.rva_openlist_idiv[1] = hit_ol1 + 0x3Cu;
            out.rva_openlist_idiv[2] = hit_ol1 + 0x95u;
            out.rva_openlist_idiv[3] = hit_ol4 + 0x15u;
            out.rva_openlist_idiv[4] = hit_ol4 + 0x3Bu;
        }
    }
}

void ResolveWaveE3Hotspots(const sig_engine::PeView& pe,
                           const sig_engine::RttiIndex& rtti,
                           ResolvedSigs& out) {
    if (!pe.text.ptr) return;

    if (!tl_aob_collect && out.rva_resolve_varmap && pe.IsTextRva(out.rva_resolve_varmap, 0xC80u)) {
        const uint8_t* const rvm = pe.RvaToPtr(out.rva_resolve_varmap, 0xC80u);
        if (rvm) {
            bool has_sv0c = false, has_gs980 = false, has_ctry218 = false;
            bool has_st7f8 = false, has_sv28 = false, has_sv2c = false;
            bool has_sv50 = false, has_sv10 = false, has_tgt08 = false, has_tgta8 = false;
            uint32_t walk_fn_rva = 0u;
            for (size_t off = 0u; off + 8u < 0xC60u; ++off) {
                if (!has_sv0c && off < 0x50u && rvm[off] == 0x38u && rvm[off+1] == 0x59u && rvm[off+2] == 0x0Cu) has_sv0c = true;
                if (!has_gs980 && rvm[off] == 0x48u && rvm[off+1] == 0x8Bu && rvm[off+2] == 0x98u &&
                    rvm[off+3] == 0x80u && rvm[off+4] == 0x09u && rvm[off+5] == 0x00u && rvm[off+6] == 0x00u) has_gs980 = true;
                if (!has_ctry218 && rvm[off] == 0x48u && rvm[off+1] == 0x8Bu && rvm[off+2] == 0x98u &&
                    rvm[off+3] == 0x18u && rvm[off+4] == 0x02u && rvm[off+5] == 0x00u && rvm[off+6] == 0x00u) has_ctry218 = true;
                if (!has_st7f8 && rvm[off] == 0x48u && rvm[off+1] == 0x8Bu &&
                    (rvm[off+2] == 0x9Bu || rvm[off+2] == 0x9Au) &&
                    rvm[off+3] == 0xF8u && rvm[off+4] == 0x07u && rvm[off+5] == 0x00u && rvm[off+6] == 0x00u) has_st7f8 = true;
                if (!has_sv28 && rvm[off] == 0x41u && rvm[off+1] == 0x8Bu && rvm[off+2] == 0x47u && rvm[off+3] == 0x28u) has_sv28 = true;
                if (!has_sv2c && rvm[off] == 0x49u && rvm[off+1] == 0x8Du && rvm[off+2] == 0x4Fu && rvm[off+3] == 0x2Cu) has_sv2c = true;
                if (!has_sv50 && rvm[off] == 0x49u && rvm[off+1] == 0x39u && rvm[off+2] == 0x5Fu && rvm[off+3] == 0x50u) has_sv50 = true;
                if (!has_sv10 && rvm[off] == 0x41u && rvm[off+1] == 0x8Bu && rvm[off+2] == 0x47u && rvm[off+3] == 0x10u) has_sv10 = true;
                if (!walk_fn_rva && rvm[off] == 0x49u && rvm[off+1] == 0x8Du && rvm[off+2] == 0x57u && rvm[off+3] == 0x58u &&
                    rvm[off+4] == 0x49u && rvm[off+5] == 0x8Bu && rvm[off+6] == 0xCEu && rvm[off+7] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, rvm + off + 8u, 4u);
                    const int64_t tgt = static_cast<int64_t>(out.rva_resolve_varmap + off + 12u) + rel;
                    if (tgt > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt), 0x46u)) {
                        walk_fn_rva = static_cast<uint32_t>(tgt);
                    }
                    // Verify target_scope+0x08 & target_scope+0xA8 immediately after call
                    if (off + 0x50u < 0xC60u) {
                        for (size_t k = off + 12u; k + 6u < off + 0x50u; ++k) {
                            if (rvm[k] == 0x8Bu && rvm[k+1] == 0x40u && rvm[k+2] == 0x08u) has_tgt08 = true;
                            if (rvm[k] == 0x8Bu && rvm[k+1] == 0x87u && rvm[k+2] == 0xA8u && rvm[k+3] == 0x00u && rvm[k+4] == 0x00u && rvm[k+5] == 0x00u) has_tgta8 = true;
                        }
                    }
                }
            }
            if (has_sv0c && has_gs980 && has_ctry218 && has_st7f8 && has_sv28 &&
                has_sv2c && has_sv50 && has_sv10 && has_tgt08 && has_tgta8 && walk_fn_rva) {
                const uint8_t* const wp = pe.RvaToPtr(walk_fn_rva, 0x46u);
                if (wp &&
                    wp[0x13] == 0x81u && wp[0x14] == 0xEAu &&
                    wp[0x1B] == 0x81u && wp[0x1C] == 0xEAu &&
                    wp[0x23] == 0x83u && wp[0x24] == 0xFAu &&
                    wp[0x28] == 0x48u && wp[0x29] == 0x8Bu && wp[0x2A] == 0x49u && wp[0x2B] == 0x28u &&
                    wp[0x2E] == 0x48u && wp[0x2F] == 0x8Bu && wp[0x30] == 0x49u && wp[0x31] == 0x18u &&
                    wp[0x34] == 0x48u && wp[0x35] == 0x8Bu && wp[0x36] == 0x49u && wp[0x37] == 0x20u) {
                    uint32_t t20 = 0u, d18 = 0u;
                    std::memcpy(&t20, wp + 0x15u, 4u);
                    std::memcpy(&d18, wp + 0x1Du, 4u);
                    const uint32_t d28 = wp[0x25];
                    out.rvm_tok_20 = t20;
                    out.rvm_tok_18 = t20 + d18;
                    out.rvm_tok_28 = t20 + d18 + d28;
                }
            }
        }
    }

    if (!tl_aob_collect) {
        if (const auto* fl_vts = rtti.FindByMangledName(".?AVCFileLogger@@"); fl_vts && !fl_vts->empty()) {
            uint32_t v1 = 0u;
            if (pe.ReadPtrRva((*fl_vts)[0] + 8u, v1) && pe.IsTextRva(v1, 0x740u)) {
                const uint8_t* const p = pe.RvaToPtr(v1, 0x740u);
                if (p) {
                    for (size_t off = 0x600u; off + 12u < 0x720u; ++off) {
                        if (p[off] == 0x48u && p[off+1] == 0xFFu && p[off+2] == 0x46u && p[off+3] == 0x70u &&
                            p[off+4] == 0x48u && p[off+5] == 0x8Bu && p[off+6] == 0xCEu && p[off+7] == 0xE8u) {
                            int32_t rel = 0;
                            std::memcpy(&rel, p + off + 8u, 4u);
                            const int64_t flush_rva = static_cast<int64_t>(v1 + off + 12u) + rel;
                            if (flush_rva > 0 && pe.IsTextRva(static_cast<uint32_t>(flush_rva), 0x120u)) {
                                const uint8_t* const fp = pe.RvaToPtr(static_cast<uint32_t>(flush_rva), 0x120u);
                                if (fp && fp[0x12] == 0xF6u && fp[0x13] == 0x41u && fp[0x14] == 0x50u && fp[0x15] == 0x01u) {
                                    out.rva_file_logger_flush = static_cast<uint32_t>(flush_rva);
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
        if (const auto* vf_vts = rtti.FindByMangledName(".?AUSVirtualFile_PHYSFS@@"); vf_vts && !vf_vts->empty()) {
            const uint32_t vt = (*vf_vts)[0];
            uint32_t v3 = 0u;
            if (pe.ReadPtrRva(vt + 3u * 8u, v3) && pe.IsTextRva(v3, 0x18u)) {
                const uint8_t* const vp = pe.RvaToPtr(v3, 0x18u);
                if (vp && vp[4] == 0x48u && vp[5] == 0x8Bu && vp[6] == 0x49u && vp[7] == 0x10u) {
                    out.rva_vfile_physfs_vtbl = vt;
                }
            }
        }
    }

    if (!tl_aob_collect && out.rva_worker_wake && pe.IsTextRva(out.rva_worker_wake, 0xA0u)) {
        uint32_t wake_slot = 0u;
        const uint8_t* const wp = pe.RvaToPtr(out.rva_worker_wake, 0xA0u);
        if (wp) {
            for (size_t off = 0x50u; off + 5u <= 0x80u; ++off) {
                if (wp[off] == 0xE9u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, wp + off + 1u, 4u);
                    const int64_t tgt = static_cast<int64_t>(out.rva_worker_wake + off + 5u) + rel;
                    if (tgt > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt), 0x40u)) {
                        const uint8_t* const sp = pe.RvaToPtr(static_cast<uint32_t>(tgt), 0x40u);
                        if (sp) {
                            for (size_t k = 0x10u; k + 7u <= 0x38u; ++k) {
                                if (sp[k] == 0xC6u && sp[k+1] == 0x83u && sp[k+2] == 0x98u &&
                                    sp[k+3] == 0x00u && sp[k+4] == 0x00u && sp[k+5] == 0x00u && sp[k+6] == 0x02u) {
                                    wake_slot = static_cast<uint32_t>(tgt);
                                    break;
                                }
                            }
                        }
                    }
                    if (wake_slot) break;
                }
            }
        }
        if (wake_slot) {
            uint32_t found_waken = 0u;
            bool ambig = false;
            ForEachCallTo(pe, out.rva_worker_wake, [&](uint32_t call_rva) {
                const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
                if (!fn || !pe.IsTextRva(fn, 0xD0u) || call_rva < fn + 8u) return true;
                const uint8_t* const fp = pe.RvaToPtr(fn, 0xD0u);
                if (!fp) return true;
                const size_t call_off = call_rva - fn;
                if (call_off < 8u || fp[call_off - 8u] != 0xBAu || fp[call_off - 7u] != 0x01u) return true;
                uint32_t slot_calls = 0u;
                bool has_cmp1 = false, has_stride_a0 = false;
                for (size_t k = 0u; k + 7u <= 0xCEu; ++k) {
                    if (fp[k] == 0xE8u) {
                        int32_t r = 0; std::memcpy(&r, fp + k + 1u, 4u);
                        if (static_cast<int64_t>(fn + k + 5u) + r == static_cast<int64_t>(wake_slot)) {
                            ++slot_calls;
                        }
                    }
                    if (fp[k] == 0x80u && fp[k+1] == 0x38u && fp[k+2] == 0x01u) has_cmp1 = true;
                    if (fp[k] == 0x48u && fp[k+1] == 0x05u && fp[k+2] == 0xA0u && fp[k+3] == 0x00u && fp[k+4] == 0x00u && fp[k+5] == 0x00u) has_stride_a0 = true;
                }
                if (slot_calls >= 2u && has_cmp1 && has_stride_a0) {
                    if (!found_waken) found_waken = fn;
                    else if (found_waken != fn) ambig = true;
                }
                return true;
            });
            if (found_waken && !ambig) {
                out.rva_worker_wake_n    = found_waken;
                out.rva_worker_wake_slot = wake_slot;
            }
        }
    }

    static constexpr uint8_t kPatProdHourlyUpd[] = {
        0x49, 0xB9, 0x09, 0xE1, 0xD1, 0xC6, 0x11, 0x6B, 0xF1, 0x29,
        0x49, 0x8B, 0xC1, 0x48, 0xF7, 0xA9, 0x90, 0x03, 0x00, 0x00
    };
    const uint32_t fn_prod = FindUniqueRawFn(pe, kPatProdHourlyUpd, sizeof(kPatProdHourlyUpd));
    if (fn_prod && !tl_aob_collect) {
        out.rva_prod_hourly_update = fn_prod;
    }

    static constexpr uint8_t kPatSupplyFlowCollect[] = {
        0x48, 0xBD, 0x09, 0xE1, 0xD1, 0xC6, 0x11, 0x6B, 0xF1, 0x29,
        0x4C, 0x8B, 0x78, 0x10, 0x48, 0x63, 0x40, 0x1C
    };
    const uint32_t fn_sfc = FindUniqueRawFn(pe, kPatSupplyFlowCollect, sizeof(kPatSupplyFlowCollect));
    if (fn_sfc && !tl_aob_collect) {
        out.rva_supply_flow_collect = fn_sfc;
    }

    static constexpr uint8_t kPatArenaAlloc40[] = {
        0x48, 0x89, 0x48, 0x10, 0xFF, 0xCB,
        0x48, 0x89, 0x48, 0xF0, 0x48, 0x89, 0x48, 0xF8,
        0x48, 0x89, 0x08, 0x48, 0x89, 0x48, 0x08,
        0x48, 0x8D, 0x40, 0x28
    };
    const uint32_t fn_arena40 = FindUniqueRawFn(pe, kPatArenaAlloc40, sizeof(kPatArenaAlloc40));
    if (fn_arena40 && !tl_aob_collect) {
        const uint8_t* const ap = pe.RvaToPtr(fn_arena40, 0x30u);
        if (ap &&
            ap[0x14] == 0x48u && ap[0x15] == 0x8Bu && ap[0x16] == 0x29u &&
            ap[0x17] == 0x48u && ap[0x18] == 0x8Bu && ap[0x19] == 0xFAu &&
            ap[0x1A] == 0x49u && ap[0x1B] == 0x63u && ap[0x1C] == 0xD8u &&
            ap[0x1D] == 0x8Du && ap[0x1E] == 0x34u && ap[0x1F] == 0x9Bu &&
            ap[0x20] == 0xC1u && ap[0x21] == 0xE6u && ap[0x22] == 0x03u) {
            out.rva_arena_alloc40_zero = fn_arena40;
        }
    }
}

void ResolveWaveE4Hotspots(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr) return;

    auto extract_rel32_calls = [&](uint32_t fn_rva, size_t max_bytes, std::vector<uint32_t>& calls) {
        calls.clear();
        const uint8_t* const fp = pe.RvaToPtr(fn_rva, max_bytes);
        if (!fp) return;
        size_t off = 0u;
        while (off < max_bytes) {
            if (fp[off] == 0xCCu) break;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + off, max_bytes - off);
            if (ins.len == 0u) break;
            if (ins.len == 5u && fp[off] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, fp + off + 1u, 4u);
                const int64_t tgt = static_cast<int64_t>(fn_rva + off + 5u) + rel;
                if (tgt > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt), 8u)) {
                    calls.push_back(static_cast<uint32_t>(tgt));
                }
            }
            off += ins.len;
        }
    };

    auto has_lock_xadd_head = [&](uint32_t fn_rva, size_t scan_bytes) -> bool {
        const uint8_t* const fp = pe.RvaToPtr(fn_rva, scan_bytes);
        if (!fp) return false;
        for (size_t i = 0u; i + 4u <= scan_bytes; ++i) {
            if (fp[i] == 0xF0u &&
                ((fp[i + 1] == 0x0Fu && fp[i + 2] == 0xC1u) ||
                 ((fp[i + 1] & 0xF0u) == 0x40u && fp[i + 2] == 0x0Fu && fp[i + 3] == 0xC1u))) {
                return true;
            }
        }
        return false;
    };

    if (!tl_aob_collect && out.rva_sup_node_stable_sort) {
        uint32_t found = 0u;
        bool ambig = false;
        ForEachCallTo(pe, out.rva_sup_node_stable_sort, [&](uint32_t call_rva) {
            const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
            if (!fn || !has_lock_xadd_head(fn, 0x38u)) return true;
            std::vector<uint32_t> calls;
            extract_rel32_calls(fn, 0x70u, calls);
            if (calls.size() == 1u && calls[0] == out.rva_sup_node_stable_sort) {
                if (!found) found = fn;
                else if (found != fn) ambig = true;
            }
            return true;
        });
        if (found && !ambig) {
            out.rva_sup_lambda_sort = found;
        }
    }

    if (!tl_aob_collect && out.rva_sup_ctry2_prov) {
        uint32_t found = 0u, deref_fn = 0u, c2_fn = 0u;
        bool ambig = false;
        ForEachCallTo(pe, out.rva_sup_ctry2_prov, [&](uint32_t call_rva) {
            const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
            if (!fn || !has_lock_xadd_head(fn, 0x38u)) return true;
            std::vector<uint32_t> calls;
            extract_rel32_calls(fn, 0xD0u, calls);
            if (calls.size() == 4u && calls[0] == calls[2] && calls[1] == out.rva_sup_ctry2_prov) {
                if (!found) {
                    found    = fn;
                    deref_fn = calls[0];
                    c2_fn    = calls[3];
                } else if (found != fn) {
                    ambig = true;
                }
            }
            return true;
        });
        if (found && !ambig) {
            out.rva_sup_lambda_ctry_prov    = found;
            out.rva_sup_lambda_deref        = deref_fn;
            out.rva_sup_lambda_ctry_prov_c2 = c2_fn;
        }
    }

    if (!tl_aob_collect && out.rva_sup_lambda_deref) {
        uint32_t found = 0u, c_fn = 0u;
        bool ambig = false;
        ForEachCallTo(pe, out.rva_sup_lambda_deref, [&](uint32_t call_rva) {
            const uint32_t fn = ResolveRootFunctionRva(pe, call_rva);
            if (!fn || fn == out.rva_sup_lambda_ctry_prov || !has_lock_xadd_head(fn, 0x38u)) return true;
            const uint8_t* const fp = pe.RvaToPtr(fn, 0xA4u);
            if (!fp) return true;
            bool has_rdx_rax_80 = false;
            for (size_t i = 0x50u; i + 11u <= 0x80u; ++i) {
                if (fp[i] == 0x48u && fp[i + 1] == 0x8Bu && fp[i + 2] == 0xD0u &&
                    fp[i + 3] == 0x48u && fp[i + 4] == 0x8Bu && fp[i + 5] == 0x88u &&
                    fp[i + 6] == 0x80u && fp[i + 7] == 0x00u && fp[i + 8] == 0x00u &&
                    fp[i + 9] == 0x00u && fp[i + 10] == 0xE8u) {
                    has_rdx_rax_80 = true;
                    break;
                }
            }
            if (!has_rdx_rax_80) return true;
            std::vector<uint32_t> calls;
            extract_rel32_calls(fn, 0xA4u, calls);
            if (calls.size() == 2u && calls[0] == out.rva_sup_lambda_deref) {
                if (!found) {
                    found = fn;
                    c_fn  = calls[1];
                } else if (found != fn) {
                    ambig = true;
                }
            }
            return true;
        });
        if (found && !ambig) {
            out.rva_sup_lambda_ctry_upd   = found;
            out.rva_sup_lambda_ctry_upd_c = c_fn;
        }
    }

    static constexpr uint8_t kPatSupLambdaProvMod[] = {
        0x49, 0x8B, 0x47, 0x28, 0xBB, 0xA0, 0x86, 0x01, 0x00,
        0x48, 0x63, 0xD7, 0x48, 0x8B, 0x08, 0x49, 0x8B, 0x47,
        0x40, 0x48, 0x63, 0x14, 0x91
    };
    const uint32_t fn_pm = FindUniqueRawFn(pe, kPatSupLambdaProvMod, sizeof(kPatSupLambdaProvMod));
    if (fn_pm && !tl_aob_collect && has_lock_xadd_head(fn_pm, 0x40u)) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_pm, 0x1A0u, calls);
        if (calls.size() == 5u && calls[1] == calls[4]) {
            const uint8_t* const fp = pe.RvaToPtr(fn_pm, 0x1A0u);
            uint32_t mod_id = 0u;
            if (fp) {
                for (size_t i = 0x80u; i + 6u <= 0x140u; ++i) {
                    if (fp[i] == 0x41u && fp[i + 1] == 0xB8u) {
                        std::memcpy(&mod_id, fp + i + 2u, 4u);
                        if (mod_id > 0u && mod_id < 0x10000u) break;
                        mod_id = 0u;
                    }
                }
            }
            if (mod_id != 0u) {
                out.rva_sup_lambda_prov_mod = fn_pm;
                out.rva_sup_lambda_pm_c1    = calls[0];
                out.rva_sup_lambda_pm_mod   = calls[1];
                out.rva_sup_lambda_pm_c2    = calls[2];
                out.rva_sup_lambda_pm_c3    = calls[3];
                out.sup_lambda_pm_mod_id    = mod_id;
            }
        }
    }

    if (!tl_aob_collect && out.rva_prod_hourly_update && out.rva_equip_valid_chain) {
        std::vector<uint32_t> prod_calls;
        extract_rel32_calls(out.rva_prod_hourly_update, 0x390u, prod_calls);
        uint32_t found_cp = 0u;
        bool ambig_cp = false;
        for (uint32_t cand : prod_calls) {
            const uint8_t* const cp = pe.RvaToPtr(cand, 0x30u);
            if (!cp) continue;
            if (!(cp[0] == 0x48u && cp[1] == 0x83u && cp[2] == 0xECu && cp[3] == 0x28u &&
                  cp[4] == 0x48u && cp[5] == 0x8Bu && cp[6] == 0x89u &&
                  cp[7] == 0xF8u && cp[8] == 0x03u && cp[9] == 0x00u && cp[10] == 0x00u)) {
                continue;
            }
            std::vector<uint32_t> sub_calls;
            extract_rel32_calls(cand, 0x30u, sub_calls);
            if (sub_calls.size() == 1u && sub_calls[0] == out.rva_equip_valid_chain) {
                if (!found_cp) found_cp = cand;
                else if (found_cp != cand) ambig_cp = true;
            }
        }
        if (found_cp && !ambig_cp) {
            out.rva_prod_line_can_produce = found_cp;
        }
    }
}

void ResolveWaveE5Hotspots(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr) return;

    auto extract_rel32_calls = [&](uint32_t fn_rva, size_t max_bytes, std::vector<uint32_t>& calls) {
        calls.clear();
        const uint8_t* const fp = pe.RvaToPtr(fn_rva, max_bytes);
        if (!fp) return;
        size_t off = 0u;
        while (off < max_bytes) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fp + off, max_bytes - off);
            if (ins.len == 0u) break;
            if (ins.is_direct_call_rel32) {
                const int64_t tgt = static_cast<int64_t>(fn_rva) + static_cast<int64_t>(off + ins.len) +
                                    static_cast<int64_t>(ins.rel32);
                if (tgt > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt), 1u)) {
                    calls.push_back(static_cast<uint32_t>(tgt));
                }
            }
            off += ins.len;
        }
    };

    static constexpr uint8_t kPatCrtMemcmp[] = {
        0x48, 0x2B, 0xD1, 0x49, 0x83, 0xF8, 0x08, 0x72,
        0x22, 0xF6, 0xC1, 0x07, 0x74, 0x14, 0x66, 0x90,
        0x8A, 0x01, 0x3A, 0x04, 0x11, 0x75, 0x2C
    };
    const uint32_t fn_memcmp = FindUniqueRawFn(pe, kPatCrtMemcmp, sizeof(kPatCrtMemcmp));
    if (fn_memcmp && !tl_aob_collect) {
        const uint8_t* const fp = pe.RvaToPtr(fn_memcmp, 0xC7u);
        if (fp && fp[0] == 0x48u && fp[1] == 0x2Bu && fp[2] == 0xD1u &&
            fp[0xB8] == 0x48u && fp[0xB9] == 0x0Fu && fp[0xBA] == 0xC8u &&
            fp[0xBB] == 0x48u && fp[0xBC] == 0x0Fu && fp[0xBD] == 0xC9u &&
            fp[0xBE] == 0x48u && fp[0xBF] == 0x3Bu && fp[0xC0] == 0xC1u &&
            fp[0xC1] == 0x1Bu && fp[0xC2] == 0xC0u && fp[0xC3] == 0x83u &&
            fp[0xC4] == 0xD8u && fp[0xC5] == 0xFFu && fp[0xC6] == 0xC3u) {
            out.rva_crt_memcmp = fn_memcmp;
        }
    }

    static constexpr uint8_t kPatSupRouteMinVals[] = {
        0x48, 0x8B, 0x81, 0x80, 0x00, 0x00, 0x00, 0x48,
        0x8B, 0xB8, 0x18, 0x02, 0x00, 0x00, 0x48, 0x63,
        0x80, 0x24, 0x02, 0x00, 0x00, 0x48, 0x8D, 0x0C,
        0x40, 0x48, 0x8D, 0x2C, 0xCF
    };
    const uint32_t fn_rmv = FindUniqueRawFn(pe, kPatSupRouteMinVals, sizeof(kPatSupRouteMinVals));
    if (fn_rmv && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_rmv, 0x90u, calls);
        if (calls.size() == 1u) {
            const uint8_t* const cp = pe.RvaToPtr(calls[0], 10u);
            if (cp && cp[0] == 0x48u && cp[1] == 0xF7u && cp[2] == 0xDAu &&
                cp[3] == 0x48u && cp[4] == 0x8Bu && cp[5] == 0xC1u &&
                cp[6] == 0x48u && cp[7] == 0x89u && cp[8] == 0x11u && cp[9] == 0xC3u) {
                out.rva_sup_route_minvals = fn_rmv;
            }
        }
    }

    static constexpr uint8_t kPatUnitStrCap[] = {
        0x48, 0x81, 0xC1, 0x40, 0x07, 0x00, 0x00, 0x83,
        0x39, 0x00, 0x75, 0x06, 0x83, 0x79, 0x04, 0x00,
        0x74, 0x73
    };
    const uint32_t fn_usc = FindUniqueRawFn(pe, kPatUnitStrCap, sizeof(kPatUnitStrCap));
    if (fn_usc && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_usc, 0x94u, calls);
        if (calls.size() == 2u &&
            (!out.rva_calc_strength_ratio || calls[1] == out.rva_calc_strength_ratio)) {
            const uint8_t* const rp = pe.RvaToPtr(calls[0], 16u);
            if (rp && rp[0] == 0x48u && rp[1] == 0x83u && rp[2] == 0xECu && rp[3] == 0x28u &&
                rp[4] == 0x8Bu && rp[5] == 0x01u && rp[6] == 0x3Du &&
                rp[7] == 0x68u && rp[8] == 0x12u && rp[9] == 0x00u && rp[10] == 0x00u) {
                out.rva_unit_str_cap   = fn_usc;
                out.rva_resolve_handle = calls[0];
            }
        }
    }

    static constexpr uint8_t kPatAirBaseMetric[] = {
        0x48, 0x8B, 0x81, 0xE0, 0x01, 0x00, 0x00, 0x4D,
        0x8B, 0xF0, 0x48, 0x8B, 0xDA, 0x48, 0x8B, 0xF9,
        0x48, 0x85, 0xC0, 0x0F, 0x84, 0xA4, 0x00, 0x00,
        0x00, 0x48, 0x8B, 0x80, 0xB8, 0x00, 0x00, 0x00,
        0xF6, 0x80, 0xD2, 0x00, 0x00, 0x00, 0x01
    };
    const uint32_t fn_abm = FindUniqueRawFn(pe, kPatAirBaseMetric, sizeof(kPatAirBaseMetric));
    if (fn_abm && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_abm, 0xE8u, calls);
        if (calls.size() == 2u) {
            const uint8_t* const g0 = pe.RvaToPtr(calls[0], 8u);
            const uint8_t* const g1 = pe.RvaToPtr(calls[1], 8u);
            if (g0 && g1 &&
                g0[0] == 0x0Fu && g0[1] == 0xB6u && g0[2] == 0x81u &&
                g0[3] == 0x4Cu && g0[4] == 0x02u && g0[5] == 0x00u && g0[6] == 0x00u && g0[7] == 0xC3u &&
                g1[0] == 0x0Fu && g1[1] == 0xB6u && g1[2] == 0x81u &&
                g1[3] == 0x4Du && g1[4] == 0x02u && g1[5] == 0x00u && g1[6] == 0x00u && g1[7] == 0xC3u) {
                out.rva_airbase_metric_vfunc = fn_abm;
            }
        }
    }

    static constexpr uint8_t kPatCalcAirScore[] = {
        0x41, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x41, 0xB8,
        0x33, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x55, 0xAF,
        0x48, 0x8B, 0xCE
    };
    const uint32_t fn_cas = FindUniqueRawFn(pe, kPatCalcAirScore, sizeof(kPatCalcAirScore));
    if (fn_cas && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_cas, 0x180u, calls);
        if (calls.size() >= 5u && calls[0] == calls[1]) {
            out.rva_calc_air_score = fn_cas;
        }
    }

    static constexpr uint8_t kPatCollectMissionWings[] = {
        0x48, 0x8B, 0x89, 0x40, 0x01, 0x00, 0x00, 0x49,
        0x63, 0x85, 0x4C, 0x01, 0x00, 0x00, 0x4C, 0x8D,
        0x04, 0x40, 0x4A, 0x8D, 0x04, 0xC1, 0x48, 0x3B,
        0xC8, 0x74, 0x11, 0x90, 0xC7, 0x41, 0x0C, 0x00,
        0x00, 0x00, 0x00
    };
    const uint32_t fn_cmw = FindUniqueRawFn(pe, kPatCollectMissionWings, sizeof(kPatCollectMissionWings));
    if (fn_cmw && !tl_aob_collect) {
        std::vector<uint32_t> calls;
        extract_rel32_calls(fn_cmw, 0x32Cu, calls);
        if (calls.size() >= 4u &&
            (!out.rva_resolve_handle || calls[0] == out.rva_resolve_handle)) {
            const uint8_t* const g_act = pe.RvaToPtr(calls[1], 11u);
            const uint8_t* const g_w30 = pe.RvaToPtr(calls[3], 5u);
            if (g_act && g_w30 &&
                g_act[0] == 0x83u && g_act[1] == 0xB9u && g_act[2] == 0xB4u &&
                g_act[3] == 0x01u && g_act[4] == 0x00u && g_act[5] == 0x00u &&
                g_act[6] == 0x00u && g_act[7] == 0x0Fu && g_act[8] == 0x9Fu &&
                g_act[9] == 0xC0u && g_act[10] == 0xC3u &&
                g_w30[0] == 0x48u && g_w30[1] == 0x8Bu && g_w30[2] == 0x41u &&
                g_w30[3] == 0x30u && g_w30[4] == 0xC3u) {
                out.rva_collect_mission_wings = fn_cmw;
                if (!out.rva_resolve_handle) {
                    out.rva_resolve_handle = calls[0];
                }
            }
        }
    }
}

void ResolveWaveE6Hotspots(const sig_engine::PeView& pe, ResolvedSigs& out) {
    if (!pe.text.ptr || !out.rva_weather_mod_add) return;

    auto fn_span = [&](uint32_t fn_rva, uint32_t fallback_len) -> uint32_t {
        uint32_t b = 0u, e = 0u;
        if (fn_rva && pe.LookupFunction(fn_rva, b, e) && e > fn_rva) {
            return e - fn_rva;
        }
        return fallback_len;
    };

    auto collect_text_calls = [&](uint32_t fn_rva, uint32_t max_bytes, std::vector<uint32_t>& calls) {
        calls.clear();
        std::vector<sig_engine::FnRef> refs;
        if (!sig_engine::EnumerateFunctionRefs(pe, fn_rva, refs, max_bytes)) return;
        for (const auto& r : refs) {
            if (r.kind == 1u && pe.IsTextRva(r.target_rva, 16u)) {
                calls.push_back(r.target_rva);
            }
        }
    };

    std::vector<uint32_t> add_calls;
    collect_text_calls(out.rva_weather_mod_add, 16384u, add_calls);
    if (add_calls.size() != 4u) return;
    if (out.rva_mod_add_single && add_calls[0] != out.rva_mod_add_single) return;

    const uint32_t fn_create_bd  = add_calls[1];
    const uint32_t fn_str_assign = add_calls[2];
    const uint32_t fn_push_child = add_calls[3];

    std::vector<uint32_t> bd_calls;
    collect_text_calls(fn_create_bd, 16384u, bd_calls);
    if (bd_calls.size() < 2u) return;
    const uint32_t fn_copy_scaled = bd_calls[0];
    uint32_t cs_occ = 0u;
    for (uint32_t c : bd_calls) {
        if (c == fn_copy_scaled) ++cs_occ;
    }
    if (cs_occ < 2u) return;

    const uint32_t cs_len = fn_span(fn_copy_scaled, 0x3A0u);
    const uint8_t* const cs_ptr = pe.RvaToPtr(fn_copy_scaled, cs_len);
    if (!cs_ptr || cs_len < 0x100u) return;
    static constexpr uint8_t kMagicDiv100k[8] = { 0x09u, 0xE1u, 0xD1u, 0xC6u, 0x11u, 0x6Bu, 0xF1u, 0x29u };
    bool has_magic = false;
    for (uint32_t off = 0u; off + 8u <= cs_len; ++off) {
        if (std::memcmp(cs_ptr + off, kMagicDiv100k, 8u) == 0) {
            has_magic = true;
            break;
        }
    }
    if (!has_magic) return;

    std::vector<uint32_t> cs_calls;
    collect_text_calls(fn_copy_scaled, 16384u, cs_calls);
    bool has_str_assign = false;
    uint32_t fn_children_resize = 0u;
    for (size_t i = 0; i < cs_calls.size(); ++i) {
        if (cs_calls[i] == fn_str_assign) has_str_assign = true;
        if (i + 3u < cs_calls.size() &&
            cs_calls[i] == cs_calls[i + 2u] &&
            cs_calls[i + 1u] == fn_create_bd &&
            cs_calls[i + 3u] == fn_create_bd &&
            cs_calls[i] != fn_create_bd) {
            fn_children_resize = cs_calls[i];
        }
    }
    if (!has_str_assign || !fn_children_resize) return;

    out.rva_mod_create_breakdown = fn_create_bd;
    out.rva_std_str_assign       = fn_str_assign;
    out.rva_mod_push_child       = fn_push_child;
    out.rva_mod_copy_scaled      = fn_copy_scaled;
    out.rva_mod_children_resize  = fn_children_resize;
}

void SolveAllOnPeView(sig_engine::PeView& pe, ResolvedSigs& out) {
    tl_aw_rescued = 0u;
    sig_engine::BuildUnifiedCodeIndex(pe, pe.allow_parallel);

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

    ParallelRawAobCache aob_cache;
    aob_cache.max_collect_all    = 262144u;
    aob_cache.rescue_collect_all = true;
    {
        auto scratch = std::make_unique<ResolvedSigs>();
        ScopedAobCache collect_guard(&aob_cache, true);
        uint32_t tmp_a = 0u, tmp_b = 0u, tmp_c = 0u;
        ResolveArrayInsert8Sites(pe, scratch->rva_array_insert_8);
        ResolveSupplyHeapSiftDown(pe);
        ResolveStrategicAirHourlyUpdate(pe);
        ResolveSupplyHeapSiftDown2(pe);
        ResolveSparseRemoveAndTagGetIndex(pe, tmp_a, tmp_b, tmp_c);
        ResolveFrustumCull(pe);
        ResolveSparseIndexedLookup(pe);
        ResolveIsAtWarWith(pe);
        ResolveRelCanTrade(pe);
        ResolveGaussSeries(pe, tmp_a, tmp_b, tmp_c);
        ResolveScoreEval(pe, tmp_a, tmp_b);
        ResolveTree48Clear(pe, tmp_a);
        ResolveSupplyMotorFactor(pe, tmp_a);
        ResolveSoundFadeUpdate(pe, tmp_a, tmp_b, tmp_c);
        ResolveUnitNeedSupplyScan(pe);
        ResolveVarMapClear(pe);
        ResolveWave7Targets(pe, *scratch);
        ResolveWave12And13Targets(pe, *scratch);
        ResolveWave16And17Targets(pe, *scratch);
        ResolveWave18And19Targets(pe, *scratch);
        ResolveWave20Targets(pe, *scratch);
        ResolveWave27Targets(pe, *scratch);
        ResolveLateGameEffectAndGuiTargets(pe, rtti, *scratch);
        ResolveWaveDHotspots(pe, *scratch);
        ResolveWaveE3Hotspots(pe, rtti, *scratch);
        ResolveWaveE4Hotspots(pe, *scratch);
        ResolveWaveE5Hotspots(pe, *scratch);
    }
    aob_cache.ScanParallel(pe);
    tl_aw_rescued += aob_cache.auto_wildcard_rescued;

    ScopedAobCache lookup_guard(&aob_cache, false);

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
    ResolveMpTransferTargets(pe, rtti, out);
    ResolveLateGameEffectAndGuiTargets(pe, rtti, out);
    ResolveWaveDHotspots(pe, out);
    ResolveWaveE3Hotspots(pe, rtti, out);
    ResolveWaveE4Hotspots(pe, out);
    ResolveWaveE5Hotspots(pe, out);
    ResolveWaveE6Hotspots(pe, out);
    AuditCoreStructOffsets(out);
    out.auto_wildcard_rescued = tl_aw_rescued;
}

std::vector<std::string> g_override_disabled_subsystems;

}

bool IsSubsystemForceDisabled(const char* subsystem_name) noexcept {
    if (!subsystem_name || !subsystem_name[0] || g_override_disabled_subsystems.empty()) {
        return false;
    }
    for (const auto& name : g_override_disabled_subsystems) {
        if (_stricmp(name.c_str(), "all") == 0 ||
            _stricmp(name.c_str(), subsystem_name) == 0) {
            return true;
        }
    }
    return false;
}

void ApplyHoi4OverrideTable(const sig_engine::PeView& pe,
                            const sig_engine::OverrideTable& ov,
                            ResolvedSigs& out) noexcept {
    g_override_disabled_subsystems.clear();
    out.override_active         = false;
    out.override_syms_applied   = 0u;
    out.override_offs_applied   = 0u;
    out.override_disabled_count = 0u;
    out.override_hash           = 0u;
    out.override_summary[0]     = '\0';

    if (!ov.matched_pe || ov.Empty()) return;

    auto lookup_sym_checked = [&](const char* short_name, const char* full_name, uint32_t& out_rva) noexcept -> bool {
        uint32_t val = 0u;
        bool found = (short_name && ov.LookupSym(short_name, val));
        if (!found && full_name) {
            found = ov.LookupSym(full_name, val);
        }
        if (!found) return false;
        if (val != 0u && pe.size_of_image != 0u && val >= pe.size_of_image) {
            return false;
        }
        out_rva = val;
        return true;
    };

    uint32_t syms_applied = 0u;
    uint32_t offs_applied = 0u;

    auto apply_hooked = [&](const char* short_name, const char* full_name,
                            uint32_t& rva_field, uint8_t& near_field) noexcept {
        uint32_t v = 0u;
        if (lookup_sym_checked(short_name, full_name, v)) {
            rva_field  = v;
            near_field = (v != 0u) ? ComputeSafeHookLen(pe, v) : 0u;
            ++syms_applied;
        }
    };

    auto apply_rva_only = [&](const char* short_name, const char* full_name,
                              uint32_t& rva_field) noexcept {
        uint32_t v = 0u;
        if (lookup_sym_checked(short_name, full_name, v)) {
            rva_field = v;
            ++syms_applied;
        }
    };

#define HOI4_APPLY_CONTRACT_OV(nm, rf, nf, dh1, dh2, bh1, bh2) \
    apply_hooked(nm, #rf, out.rf, out.nf);
    HOI4_BODY_CONTRACT_SLOTS(HOI4_APPLY_CONTRACT_OV)
#undef HOI4_APPLY_CONTRACT_OV

#define HOI4_APPLY_HOOK_OV(nm, rf, nf) apply_hooked(nm, #rf, out.rf, out.nf);
    HOI4_APPLY_HOOK_OV("task_wait",          rva_task_wait,          near_task_wait)
    HOI4_APPLY_HOOK_OV("worker_entry",       rva_worker_entry,       near_worker_entry)
    HOI4_APPLY_HOOK_OV("task_init",          rva_task_init,          near_task_init)
    HOI4_APPLY_HOOK_OV("hourly_tick",        rva_hourly_tick,        near_hourly_tick)
    HOI4_APPLY_HOOK_OV("swapchain_present",  rva_swapchain_present,  near_swapchain_present)
    HOI4_APPLY_HOOK_OV("worker_try_pop",     rva_worker_try_pop,     near_worker_try_pop)
    HOI4_APPLY_HOOK_OV("arr4_push_back",     rva_arr4_push_back,     near_arr4_push_back)
    HOI4_APPLY_HOOK_OV("tree48_clear",       rva_tree48_clear,       near_tree48_clear)
    HOI4_APPLY_HOOK_OV("fixed_sqrt",         rva_fixed_sqrt,         near_fixed_sqrt)
    HOI4_APPLY_HOOK_OV("arr4_resize",        rva_arr4_resize,        near_arr4_resize)
    HOI4_APPLY_HOOK_OV("bsearch40",          rva_bsearch40,          near_bsearch40)
    HOI4_APPLY_HOOK_OV("sort_item16",        rva_sort_item16,        near_sort_item16)
    HOI4_APPLY_HOOK_OV("fill_u16",           rva_fill_u16,           near_fill_u16)
    HOI4_APPLY_HOOK_OV("ringbuf_accum64",    rva_ringbuf_accum64,    near_ringbuf_accum64)
    HOI4_APPLY_HOOK_OV("gauss_mul_leaf",     rva_gauss_mul_leaf,     near_gauss_mul_leaf)
    HOI4_APPLY_HOOK_OV("md5_transform",      rva_md5_transform,      near_md5_transform)
    HOI4_APPLY_HOOK_OV("murmurhash3_stream", rva_murmurhash3_stream, near_murmurhash3_stream)
    HOI4_APPLY_HOOK_OV("sort_render16",      rva_sort_render16,      near_sort_render16)
    HOI4_APPLY_HOOK_OV("flip_dir",           rva_flip_dir,           near_flip_dir)
    HOI4_APPLY_HOOK_OV("fixed_sqrt_wrap",    rva_fixed_sqrt_wrap,    near_fixed_sqrt_wrap)
    HOI4_APPLY_HOOK_OV("remove_ptr_arr",     rva_remove_ptr_arr,     near_remove_ptr_arr)
    HOI4_APPLY_HOOK_OV("get_or_load_shader", rva_get_or_load_shader, near_get_or_load_shader)
    HOI4_APPLY_HOOK_OV("open_texture_file",  rva_open_texture_file,  near_open_texture_file)
    HOI4_APPLY_HOOK_OV("mp_steam_send_pkt",  rva_mp_steam_send_pkt,  near_mp_steam_send_pkt)
    HOI4_APPLY_HOOK_OV("locked_remove_ptr",  rva_locked_remove_ptr,  near_locked_remove_ptr)
#undef HOI4_APPLY_HOOK_OV

#define HOI4_APPLY_RVA_OV(nm, rf) apply_rva_only(nm, #rf, out.rf);
    HOI4_APPLY_RVA_OV("iat_heap_alloc",          iat_heap_alloc)
    HOI4_APPLY_RVA_OV("iat_heap_free",           iat_heap_free)
    HOI4_APPLY_RVA_OV("iat_heap_realloc",        iat_heap_realloc)
    HOI4_APPLY_RVA_OV("iat_heap_size",           iat_heap_size)
    HOI4_APPLY_RVA_OV("iat_switch_to_thread",    iat_switch_to_thread)
    HOI4_APPLY_RVA_OV("crt_heap_ptr",            rva_crt_heap_ptr)
    HOI4_APPLY_RVA_OV("mod_def_db_ptr",          rva_mod_def_db_ptr)
    HOI4_APPLY_RVA_OV("dlc_mask_fn_ptr",         rva_dlc_mask_fn_ptr)
    HOI4_APPLY_RVA_OV("gamestate_ptr",           rva_gamestate_ptr)
    HOI4_APPLY_RVA_OV("game_static_ptr",         rva_game_static_ptr)
    HOI4_APPLY_RVA_OV("hoi4_op_delete",          rva_hoi4_op_delete)
    HOI4_APPLY_RVA_OV("hoi4_op_new",             rva_hoi4_op_new)
    HOI4_APPLY_RVA_OV("task_add_worker",         rva_task_add_worker)
    HOI4_APPLY_RVA_OV("task_init_base",          rva_task_init_base)
    HOI4_APPLY_RVA_OV("ingame_idler_vtbl",       rva_ingame_idler_vtbl)
    HOI4_APPLY_RVA_OV("ingame_idler_upd",        rva_ingame_idler_upd)
    HOI4_APPLY_RVA_OV("zlib_deflate_init2",      rva_zlib_deflate_init2)
    HOI4_APPLY_RVA_OV("zlib_deflate",            rva_zlib_deflate)
    HOI4_APPLY_RVA_OV("zlib_deflate_end",        rva_zlib_deflate_end)
    HOI4_APPLY_RVA_OV("zlib_deflate_reset",      rva_zlib_deflate_reset)
    HOI4_APPLY_RVA_OV("zlib_inflate_init2",      rva_zlib_inflate_init2)
    HOI4_APPLY_RVA_OV("zlib_inflate_init",       rva_zlib_inflate_init)
    HOI4_APPLY_RVA_OV("zlib_inflate",            rva_zlib_inflate)
    HOI4_APPLY_RVA_OV("zlib_inflate_end",        rva_zlib_inflate_end)
    HOI4_APPLY_RVA_OV("zlib_inflate_reset",      rva_zlib_inflate_reset)
    HOI4_APPLY_RVA_OV("zlib_crc32_little",       rva_zlib_crc32_little)
    HOI4_APPLY_RVA_OV("zlib_adler32",            rva_zlib_adler32)
    HOI4_APPLY_RVA_OV("sup_naval_rail",          rva_sup_naval_rail)
    HOI4_APPLY_RVA_OV("hourly_wait_yield",       rva_hourly_wait_yield)
    HOI4_APPLY_RVA_OV("switch_to_thread_thunk",  rva_switch_to_thread_thunk)
    HOI4_APPLY_RVA_OV("country_tag_mgr",         rva_country_tag_mgr)
    HOI4_APPLY_RVA_OV("hoi4_tls_index",          rva_hoi4_tls_index)
    HOI4_APPLY_RVA_OV("gui_global_ptr",          rva_gui_global_ptr)
    HOI4_APPLY_RVA_OV("country_army_loop",       rva_country_army_loop)
    HOI4_APPLY_RVA_OV("land_astar_zero_loop",    rva_land_astar_zero_loop)
    HOI4_APPLY_RVA_OV("naval_mission_hourly",    rva_naval_mission_hourly)
    HOI4_APPLY_RVA_OV("naval_spot_start",        rva_naval_spot_start)
    HOI4_APPLY_RVA_OV("naval_spot_mid",          rva_naval_spot_mid)
    HOI4_APPLY_RVA_OV("naval_spot_end",          rva_naval_spot_end)
    HOI4_APPLY_RVA_OV("startup_pair_loop",       rva_startup_pair_loop)
    HOI4_APPLY_RVA_OV("startup_pair_cont",       rva_startup_pair_cont)
    HOI4_APPLY_RVA_OV("w3_frustum_loop",         rva_w3_frustum_loop)
    HOI4_APPLY_RVA_OV("w3_frustum_cull",         rva_w3_frustum_cull)
    HOI4_APPLY_RVA_OV("w3_frustum_pass",         rva_w3_frustum_pass)
    HOI4_APPLY_RVA_OV("org_scope_patch_site",    rva_org_scope_patch_site)
    HOI4_APPLY_RVA_OV("org_scope_skip_dst",      rva_org_scope_skip_dst)
    HOI4_APPLY_RVA_OV("frontline_dbg_start",     rva_frontline_dbg_start)
    HOI4_APPLY_RVA_OV("frontline_dbg_end",       rva_frontline_dbg_end)
    HOI4_APPLY_RVA_OV("frontline_dbg_stub",      rva_frontline_dbg_stub)
    HOI4_APPLY_RVA_OV("bdr_p3_entry",            rva_bdr_p3_entry)
    HOI4_APPLY_RVA_OV("bdr_arg3_entry",          rva_bdr_arg3_entry)
    HOI4_APPLY_RVA_OV("bdr_arg3_skip",           rva_bdr_arg3_skip)
    HOI4_APPLY_RVA_OV("bdr_arg3_loop",           rva_bdr_arg3_loop)
    HOI4_APPLY_RVA_OV("bdr_arg3_next",           rva_bdr_arg3_next)
    HOI4_APPLY_RVA_OV("bdr_hl_scan",             rva_bdr_hl_scan)
    HOI4_APPLY_RVA_OV("bdr_hl_miss",             rva_bdr_hl_miss)
    HOI4_APPLY_RVA_OV("bdr_hl_hit",              rva_bdr_hl_hit)
    HOI4_APPLY_RVA_OV("sup_dist_idiv_loop",      rva_sup_dist_idiv_loop)
    HOI4_APPLY_RVA_OV("sup_dist_nonlast",        rva_sup_dist_nonlast)
    HOI4_APPLY_RVA_OV("sup_dist_last",           rva_sup_dist_last)
    HOI4_APPLY_RVA_OV("theatre_begin_bundle",    rva_theatre_begin_bundle)
    HOI4_APPLY_RVA_OV("theatre_end_bundle",      rva_theatre_end_bundle)
    HOI4_APPLY_RVA_OV("theatre_batch_refcount",  rva_theatre_batch_refcount)
    HOI4_APPLY_RVA_OV("theatre_batch_refcount2", rva_theatre_batch_refcount2)
    HOI4_APPLY_RVA_OV("worker_wake_slot",        rva_worker_wake_slot)
    HOI4_APPLY_RVA_OV("resolve_handle",          rva_resolve_handle)
    HOI4_APPLY_RVA_OV("mod_children_resize",     rva_mod_children_resize)
    HOI4_APPLY_RVA_OV("mp_op_new",               rva_mp_op_new)
    HOI4_APPLY_RVA_OV("mp_send_chunk_ctor",      rva_mp_send_chunk_ctor)
    HOI4_APPLY_RVA_OV("mp_post_command",         rva_mp_post_command)
    HOI4_APPLY_RVA_OV("msvc_str_dtor",           rva_msvc_str_dtor)
    HOI4_APPLY_RVA_OV("vfile_physfs_vtbl",       rva_vfile_physfs_vtbl)
    HOI4_APPLY_RVA_OV("tok_init_flag",           rva_tok_init_flag)
    HOI4_APPLY_RVA_OV("tok_max_idx",             rva_tok_max_idx)
    HOI4_APPLY_RVA_OV("tok_empty_str",           rva_tok_empty_str)
    HOI4_APPLY_RVA_OV("tok_rwlock",              rva_tok_rwlock)
    HOI4_APPLY_RVA_OV("tok_str_table",           rva_tok_str_table)
#undef HOI4_APPLY_RVA_OV

    for (size_t i = 0; i < kMaxArrayInsertSites; ++i) {
        char kshort[40]{}, kfull[48]{};
        _snprintf_s(kshort, sizeof(kshort), _TRUNCATE, "array_insert_8_%zu", i);
        _snprintf_s(kfull, sizeof(kfull), _TRUNCATE, "rva_array_insert_8_%zu", i);
        apply_hooked(kshort, kfull, out.rva_array_insert_8[i], out.near_array_insert_8[i]);
        if (out.rva_array_insert_8[i] && out.array_insert_8_count <= static_cast<uint32_t>(i)) {
            out.array_insert_8_count = static_cast<uint32_t>(i + 1u);
        }
    }
    for (size_t i = 0; i < kMaxFindHashStrSites; ++i) {
        char kshort[40]{}, kfull[48]{};
        _snprintf_s(kshort, sizeof(kshort), _TRUNCATE, "find_hash_str_%zu", i);
        _snprintf_s(kfull, sizeof(kfull), _TRUNCATE, "rva_find_hash_str_%zu", i);
        apply_hooked(kshort, kfull, out.rva_find_hash_str[i], out.near_find_hash_str[i]);
        if (out.rva_find_hash_str[i] && out.find_hash_str_count <= static_cast<uint32_t>(i)) {
            out.find_hash_str_count = static_cast<uint32_t>(i + 1u);
        }
    }
    for (size_t i = 0; i < ResolvedSigs::kMaxFindObjById8Sites; ++i) {
        char kshort[40]{}, kfull[48]{};
        _snprintf_s(kshort, sizeof(kshort), _TRUNCATE, "find_obj_by_id8_%zu", i);
        _snprintf_s(kfull, sizeof(kfull), _TRUNCATE, "rva_find_obj_by_id8_%zu", i);
        apply_hooked(kshort, kfull, out.rva_find_obj_by_id8[i], out.near_find_obj_by_id8[i]);
        if (out.rva_find_obj_by_id8[i] && out.find_obj_by_id8_count <= static_cast<uint32_t>(i)) {
            out.find_obj_by_id8_count = static_cast<uint32_t>(i + 1u);
        }
    }

    auto apply_off = [&](const char* key, uint32_t& field) noexcept {
        uint32_t v = 0u;
        if (ov.LookupOff(key, v)) {
            field = v;
            ++offs_applied;
        }
    };
#define HOI4_APPLY_OFF_OV(f) apply_off(#f, out.f);
    HOI4_APPLY_OFF_OV(off_task_impl)
    HOI4_APPLY_OFF_OV(off_task_state)
    HOI4_APPLY_OFF_OV(off_worker_priority)
    HOI4_APPLY_OFF_OV(off_present_vsync)
    HOI4_APPLY_OFF_OV(off_gs_tag_to_idx)
    HOI4_APPLY_OFF_OV(off_gs_countries)
    HOI4_APPLY_OFF_OV(off_tshare_members_ptr)
    HOI4_APPLY_OFF_OV(off_tshare_members_cnt)
    HOI4_APPLY_OFF_OV(off_country_tech)
    HOI4_APPLY_OFF_OV(off_tech_id)
    HOI4_APPLY_OFF_OV(off_ctech_entries_ptr)
    HOI4_APPLY_OFF_OV(off_ctech_entries_cnt)
    HOI4_APPLY_OFF_OV(off_entry_excl_ptr)
    HOI4_APPLY_OFF_OV(off_entry_excl_cnt)
    HOI4_APPLY_OFF_OV(off_entry_status)
    HOI4_APPLY_OFF_OV(off_entry_techdef)
    HOI4_APPLY_OFF_OV(off_entry_level)
    HOI4_APPLY_OFF_OV(off_techdef_maxlvl)
    HOI4_APPLY_OFF_OV(off_ctry_access_mgr)
    HOI4_APPLY_OFF_OV(rvm_tok_20)
    HOI4_APPLY_OFF_OV(rvm_tok_18)
    HOI4_APPLY_OFF_OV(rvm_tok_28)
    HOI4_APPLY_OFF_OV(sup_lambda_pm_mod_id)
    HOI4_APPLY_OFF_OV(mod_local_res_factor_id)
    HOI4_APPLY_OFF_OV(ally_rel_type_id)
    HOI4_APPLY_OFF_OV(dec_can_take_mod_id)
    HOI4_APPLY_OFF_OV(org_dyn_mod_id)
#undef HOI4_APPLY_OFF_OV
    apply_off("off_access_list_0", out.off_access_list[0]);
    apply_off("off_access_list_1", out.off_access_list[1]);
    apply_off("off_access_list_2", out.off_access_list[2]);
    apply_off("off_access_list_3", out.off_access_list[3]);
    apply_off("off_access_list_4", out.off_access_list[4]);

    if (offs_applied > 0u) {
        AuditCoreStructOffsets(out);
    }

    try {
        g_override_disabled_subsystems = ov.force_disable_subsystems;
    } catch (...) {
        g_override_disabled_subsystems.clear();
    }
    out.override_active         = true;
    out.override_syms_applied   = syms_applied;
    out.override_offs_applied   = offs_applied;
    out.override_disabled_count = static_cast<uint32_t>(ov.force_disable_subsystems.size());
    out.override_hash           = ov.override_hash;

    size_t pos = 0u;
    for (size_t i = 0u; i < ov.force_disable_subsystems.size(); ++i) {
        const std::string& sub = ov.force_disable_subsystems[i];
        if (pos + 2u >= sizeof(out.override_summary)) break;
        if (pos > 0u) out.override_summary[pos++] = ',';
        const size_t avail = sizeof(out.override_summary) - 1u - pos;
        const size_t cp = (sub.size() < avail) ? sub.size() : avail;
        std::memcpy(out.override_summary + pos, sub.data(), cp);
        pos += cp;
        out.override_summary[pos] = '\0';
    }
}

bool ResolveHoi4Sigs(uintptr_t module_base,
                     bool is_live_relocated,
                     const wchar_t* cache_dir,
                     ResolvedSigs& out,
                     uint8_t body_contract_mode) {
    out = ResolvedSigs{};
    g_override_disabled_subsystems.clear();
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

    sig_engine::OverrideTable ov;
    const bool has_override = sig_engine::LoadOverrideTableFromSearchDirs(
        pe, L"hoi4_overrides.json", cache_dir,
        reinterpret_cast<const void*>(&ResolveHoi4Sigs), true, ov);

    const uint64_t table_hash = ComputeSchemaHash();

    sig_engine::PeFingerprint fp{};
    const bool has_fp = sig_engine::ComputePeFingerprint(pe, fp, false, nullptr);

    sig_engine::DiskCacheConfig dcfg{};
    dcfg.cache_dir      = cache_dir;
    dcfg.file_prefix    = L"hoi4_sigs";
    dcfg.magic          = kCacheMagic;
    dcfg.format_version = kCacheVersion;

    if (cache_dir && cache_dir[0]) {
        std::vector<uint32_t> cached_rvas, cached_offs;
        uint8_t extra[kExtraBytes]{};
        const bool loaded = has_fp
            ? sig_engine::RvaDiskCache::LoadWithAnchors(
                  dcfg, fp, pe, table_hash, kRvaSlotCount, kOffSlotCount, kExtraBytes,
                  cached_rvas, cached_offs, extra)
            : sig_engine::RvaDiskCache::Load(
                  dcfg, pe.timestamp, pe.size_of_image, pe.checksum,
                  table_hash, kRvaSlotCount, kOffSlotCount, kExtraBytes,
                  cached_rvas, cached_offs, extra);
        if (loaded) {
            bool warm_rvas_ok = (cached_rvas.size() == kRvaSlotCount &&
                                 cached_offs.size() == kOffSlotCount);
            for (uint32_t v : cached_rvas) {
                if (v >= pe.size_of_image) {
                    warm_rvas_ok = false;
                    break;
                }
            }
            if (warm_rvas_ok) {
                UnpackFromVectors(cached_rvas, cached_offs, extra, out);
                AuditCoreStructOffsets(out);
                ApplyBodyContracts(pe, out, body_contract_mode);
                if (has_override) {
                    ApplyHoi4OverrideTable(pe, ov, out);
                }
                if (out.IsCoreReady() &&
                    pe.IsTextRva(out.rva_task_wait, 8) &&
                    pe.IsTextRva(out.rva_hourly_tick, 8)) {
                    QueryPerformanceCounter(&t1);
                    out.solve_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 /
                                   static_cast<double>(freq.QuadPart);
                    out.from_disk_cache = true;
                    return true;
                }
            }
            out = ResolvedSigs{};
            g_override_disabled_subsystems.clear();
            out.pe_timestamp     = pe.timestamp;
            out.pe_size_of_image = pe.size_of_image;
            out.pe_checksum      = pe.checksum;
        }
    }

    SolveAllOnPeView(pe, out);

    {
        std::vector<uint32_t> san_rvas, san_offs;
        uint8_t san_extra[kExtraBytes]{};
        PackToVectors(out, san_rvas, san_offs, san_extra);
        bool any_bad = false;
        for (uint32_t& v : san_rvas) {
            if (v >= pe.size_of_image) {
                v = 0u;
                any_bad = true;
            }
        }
        if (any_bad) {
            UnpackFromVectors(san_rvas, san_offs, san_extra, out);
        }
    }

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
    out.near_sup_lambda6            = ComputeSafeHookLen(pe, out.rva_sup_lambda6);
    out.near_sup_lambda4            = ComputeSafeHookLen(pe, out.rva_sup_lambda4);
    out.near_sup_lambda_rst         = ComputeSafeHookLen(pe, out.rva_sup_lambda_rst);
    out.near_clear_scope_tree       = ComputeSafeHookLen(pe, out.rva_clear_scope_tree);
    out.near_matches_ctry_tag       = ComputeSafeHookLen(pe, out.rva_matches_ctry_tag);
    out.near_ci_rh_lookup           = ComputeSafeHookLen(pe, out.rva_ci_rh_lookup);
    out.near_grad_border_fill       = ComputeSafeHookLen(pe, out.rva_grad_border_fill);
    out.near_sup_dist_fn            = ComputeSafeHookLen(pe, out.rva_sup_dist_fn);
    out.near_sup_node_stable_sort   = ComputeSafeHookLen(pe, out.rva_sup_node_stable_sort);
    out.near_army_member_lambda     = ComputeSafeHookLen(pe, out.rva_army_member_lambda);
    out.near_strat_air_lambda       = ComputeSafeHookLen(pe, out.rva_strat_air_lambda);
    out.near_parfor_trade_p1        = ComputeSafeHookLen(pe, out.rva_parfor_trade_p1);
    out.near_lambda_trade_p1        = ComputeSafeHookLen(pe, out.rva_lambda_trade_p1);
    out.near_find_locator_or_bone   = ComputeSafeHookLen(pe, out.rva_find_locator_or_bone);
    out.near_find_bone_by_name      = ComputeSafeHookLen(pe, out.rva_find_bone_by_name);
    out.near_land_astar             = ComputeSafeHookLen(pe, out.rva_land_astar);
    out.near_army_calc_org_regain   = ComputeSafeHookLen(pe, out.rva_army_calc_org_regain);
    out.near_frontline_dbg_fn       = ComputeSafeHookLen(pe, out.rva_frontline_dbg_fn);
    out.near_refptr_get_mut         = ComputeSafeHookLen(pe, out.rva_refptr_get_mut);
    out.near_refptr_get_const       = ComputeSafeHookLen(pe, out.rva_refptr_get_const);
    out.near_update_borders_fn      = ComputeSafeHookLen(pe, out.rva_update_borders_fn);
    out.near_sup_ctry2_prov         = ComputeSafeHookLen(pe, out.rva_sup_ctry2_prov);
    out.near_equip_valid_chain      = ComputeSafeHookLen(pe, out.rva_equip_valid_chain);
    out.near_calc_strength_ratio    = ComputeSafeHookLen(pe, out.rva_calc_strength_ratio);
    out.near_openlist_bfs_fn        = ComputeSafeHookLen(pe, out.rva_openlist_bfs_fn);
    out.near_file_logger_flush      = ComputeSafeHookLen(pe, out.rva_file_logger_flush);
    out.near_worker_wake_n          = ComputeSafeHookLen(pe, out.rva_worker_wake_n);
    out.near_prod_hourly_update     = ComputeSafeHookLen(pe, out.rva_prod_hourly_update);
    out.near_supply_flow_collect    = ComputeSafeHookLen(pe, out.rva_supply_flow_collect);
    out.near_arena_alloc40_zero     = ComputeSafeHookLen(pe, out.rva_arena_alloc40_zero);
    out.near_worker_wake            = ComputeSafeHookLen(pe, out.rva_worker_wake);
    out.near_sup_lambda_sort        = ComputeSafeHookLen(pe, out.rva_sup_lambda_sort);
    out.near_sup_lambda_ctry_prov   = ComputeSafeHookLen(pe, out.rva_sup_lambda_ctry_prov);
    out.near_sup_lambda_ctry_upd    = ComputeSafeHookLen(pe, out.rva_sup_lambda_ctry_upd);
    out.near_sup_lambda_prov_mod    = ComputeSafeHookLen(pe, out.rva_sup_lambda_prov_mod);
    out.near_prod_line_can_produce  = ComputeSafeHookLen(pe, out.rva_prod_line_can_produce);
    out.near_weather_mod_add        = ComputeSafeHookLen(pe, out.rva_weather_mod_add);
    out.near_crt_memcmp             = ComputeSafeHookLen(pe, out.rva_crt_memcmp);
    out.near_sup_route_minvals      = ComputeSafeHookLen(pe, out.rva_sup_route_minvals);
    out.near_unit_str_cap           = ComputeSafeHookLen(pe, out.rva_unit_str_cap);
    out.near_airbase_metric_vfunc   = ComputeSafeHookLen(pe, out.rva_airbase_metric_vfunc);
    out.near_calc_air_score         = ComputeSafeHookLen(pe, out.rva_calc_air_score);
    out.near_collect_mission_wings  = ComputeSafeHookLen(pe, out.rva_collect_mission_wings);
    out.near_mod_create_breakdown   = ComputeSafeHookLen(pe, out.rva_mod_create_breakdown);
    out.near_std_str_assign         = ComputeSafeHookLen(pe, out.rva_std_str_assign);
    out.near_mod_push_child         = ComputeSafeHookLen(pe, out.rva_mod_push_child);
    out.near_mod_copy_scaled        = ComputeSafeHookLen(pe, out.rva_mod_copy_scaled);

    std::vector<uint32_t> pre_rvas, pre_offs;
    uint8_t pre_extra[kExtraBytes]{};
    const bool want_save = (cache_dir && cache_dir[0] != L'\0');
    if (want_save) {
        PackToVectors(out, pre_rvas, pre_offs, pre_extra);
    }

    ApplyBodyContracts(pe, out, body_contract_mode);
    if (has_override) {
        ApplyHoi4OverrideTable(pe, ov, out);
    }

    if (want_save && out.IsCoreReady()) {
        std::vector<sig_engine::CacheAnchorCheck> anchors;
        auto add_anchor = [&](uint32_t rva) {
            if (!rva || !pe.IsTextRva(rva, 16u)) return;
            const uint8_t* p = pe.RvaToPtr(rva, 16u);
            if (!p) return;
            sig_engine::CacheAnchorCheck a{};
            a.rva = rva;
            a.len = 16u;
            std::memcpy(a.bytes, p, 16u);
            anchors.push_back(a);
        };
        const uint32_t kAnchorRvas[] = {
            out.rva_task_wait,
            out.rva_worker_entry,
            out.rva_task_init,
            out.rva_hourly_tick,
            out.rva_ingame_idler_rndr,
            out.rva_swapchain_present,
            out.rva_modifier_get_value,
            out.rva_var_map_find,
            out.rva_supply_heap_sift,
            out.rva_script_val_eval,
            out.rva_mp_send_chunks,
            out.rva_mp_on_chunk_rx,
            out.rva_file_logger_flush,
            out.rva_prod_hourly_update,
            out.rva_land_astar,
            out.rva_render_2d_tree,
            out.rva_mod_copy_scaled,
        };
        for (uint32_t rva : kAnchorRvas) {
            add_anchor(rva);
        }
        if (has_fp && !anchors.empty()) {
            sig_engine::RvaDiskCache::SaveWithAnchors(
                dcfg, fp, table_hash, pre_rvas, pre_offs, pre_extra, kExtraBytes, anchors);
        } else {
            sig_engine::RvaDiskCache::Save(dcfg, pe.timestamp, pe.size_of_image, pe.checksum,
                                           table_hash, pre_rvas, pre_offs, pre_extra, kExtraBytes);
        }
    }

    QueryPerformanceCounter(&t1);
    out.solve_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 /
                   static_cast<double>(freq.QuadPart);

    return out.IsCoreReady();
}

bool DumpHoi4BodyContractsHeader(uintptr_t module_base,
                                 bool is_live_relocated,
                                 const ResolvedSigs& s,
                                 const char* out_header_path) {
    if (!out_header_path || !out_header_path[0]) return false;
    sig_engine::PeView pe;
    if (!pe.InitFromMappedImage(module_base, is_live_relocated)) return false;

    std::vector<sig_engine::BodyContractDumpRow> rows;
#define HOI4_COLLECT_SLOT(nm, rf, nf, dh1, dh2, bh1, bh2) \
    rows.push_back(sig_engine::BodyContractDumpRow{nm, #rf ", " #nf, s.rf, 0u, dh1, bh1, dh2, bh2});
    HOI4_BODY_CONTRACT_SLOTS(HOI4_COLLECT_SLOT)
#undef HOI4_COLLECT_SLOT

    sig_engine::BodyContractDumpOptions opts{};
    opts.game_label     = "HOI4";
    opts.macro_name     = "HOI4_BODY_CONTRACT_SLOTS";
    opts.refresh_cmd    = "test_hoi4_offline.exe --dump-contracts <path/to/hoi4.exe> <out_header.h>";
    opts.format_comment = "X(name, rva_field, near_field, disp_hash_1, disp_hash_2, body_hash_1, body_hash_2)";
    return sig_engine::DumpBodyContractsHeader(pe, rows.data(), rows.size(), out_header_path, opts);
}

}
