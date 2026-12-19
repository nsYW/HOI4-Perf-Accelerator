#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>

#include "hoi4_render_accel.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "loc_hash_index.h"
#include "render2d_tree_dfs.h"
#include "x64_len_dec.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <vector>

namespace hoi4_accel {
namespace {

constexpr uint32_t kStatShards = 64u;

struct alignas(64) RenderStatShard {
    std::atomic<uint64_t> render2d_calls{0u};
    std::atomic<uint64_t> render2d_leaf_skips{0u};
    std::atomic<uint64_t> dec_cat_bucket_hits{0u};
    std::atomic<uint64_t> overlay_gather_hits{0u};
    std::atomic<uint64_t> loc_hash_hits{0u};
    std::atomic<uint64_t> quadtree_calls{0u};
    std::atomic<uint64_t> quadtree_empty_skip{0u};
    std::atomic<uint64_t> att_node_hit{0u};
};
static_assert(sizeof(RenderStatShard) == 64u, "RenderStatShard must fit one 64B cache line");

alignas(64) RenderStatShard g_stat_shards[kStatShards]{};
alignas(64) RenderStatShard g_stat_overflow_shard{};
std::atomic<uint64_t>       g_stat_shard_mask{0ULL};
std::atomic<uint32_t>       g_hooks_installed{0u};
std::atomic<uint32_t>       g_hooks_failed{0u};
alignas(64) std::atomic<uint32_t> g_session_epoch{1u};
alignas(64) std::atomic<uint64_t> g_bdr_arg3_skip_cnt{0u};
alignas(64) std::atomic<uint64_t> g_bdr_hl_fast_cnt{0u};
static_assert(std::atomic<uint64_t>::is_always_lock_free && sizeof(std::atomic<uint64_t>) == 8u,
              "atomic<uint64_t> must be 8B lock-free");

struct TlsRenderShardHandle {
    RenderStatShard* shard       = nullptr;
    int32_t          slot_idx    = -1;
    bool             is_overflow = false;

    ~TlsRenderShardHandle() noexcept {
        if (slot_idx >= 0) {
            const uint64_t bit = 1ULL << static_cast<uint32_t>(slot_idx);
            g_stat_shard_mask.fetch_and(~bit, std::memory_order_release);
            slot_idx = -1;
            shard    = nullptr;
        }
    }
};
thread_local TlsRenderShardHandle t_stat_shard_handle{};

__declspec(noinline) TlsRenderShardHandle& InitLocalStatsSlow() noexcept {
    uint64_t cur = g_stat_shard_mask.load(std::memory_order_acquire);
    while (~cur != 0ULL) {
        unsigned long bit_idx = 0u;
        _BitScanForward64(&bit_idx, ~cur);
        const uint64_t desired = cur | (1ULL << bit_idx);
        if (g_stat_shard_mask.compare_exchange_weak(
                cur, desired, std::memory_order_acq_rel, std::memory_order_acquire)) {
            const uint32_t id = static_cast<uint32_t>(bit_idx);
            t_stat_shard_handle.shard       = &g_stat_shards[id];
            t_stat_shard_handle.slot_idx    = static_cast<int32_t>(id);
            t_stat_shard_handle.is_overflow = false;
            return t_stat_shard_handle;
        }
    }
    t_stat_shard_handle.shard       = &g_stat_overflow_shard;
    t_stat_shard_handle.slot_idx    = -1;
    t_stat_shard_handle.is_overflow = true;
    return t_stat_shard_handle;
}

__forceinline const TlsRenderShardHandle& LocalStatsHandle() noexcept {
    if (t_stat_shard_handle.shard == nullptr) {
        return InitLocalStatsSlow();
    }
    return t_stat_shard_handle;
}

__forceinline void AddStat(const TlsRenderShardHandle& h,
                           std::atomic<uint64_t> RenderStatShard::* field,
                           uint64_t delta) noexcept {
    std::atomic<uint64_t>& counter = h.shard->*field;
    if (h.is_overflow) {
        counter.fetch_add(delta, std::memory_order_relaxed);
    } else {
        counter.store(counter.load(std::memory_order_relaxed) + delta, std::memory_order_relaxed);
    }
}

__forceinline void AddStatField(std::atomic<uint64_t> RenderStatShard::* field,
                                uint64_t delta) noexcept {
    AddStat(LocalStatsHandle(), field, delta);
}

__forceinline bool InstallOneInlineHook(uintptr_t base,
                                        const char* name,
                                        uint32_t rva,
                                        uint8_t near_len,
                                        void* detour,
                                        void** orig_out,
                                        uint32_t& hooks_installed,
                                        uint32_t& hooks_failed) noexcept {
    if (!rva || near_len < 5u) {
        return false;
    }
    const uintptr_t addr = base + rva;
    const size_t abs_len = sig_x64::AutoComputeNearLen(
        reinterpret_cast<const uint8_t*>(addr), 24u, 14u);
    if (!eng::patch::InstallInlineAuto(name, addr, near_len, abs_len ? abs_len : 14u, detour, orig_out)) {
        ++hooks_failed;
        g_hooks_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    ++hooks_installed;
    g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

using ckit::gui::PdxPtrArray;
using ckit::gui::FnPtrArrPushBack;
using ckit::gui::Fn2dGetPos;
using ckit::gui::Fn2dGetSize;
using ckit::gui::Fn2dHitTest;
using ckit::gui::PushBackPtr;
using ckit::gui::Render2dTreeIterative;

using FnRender2dTree = void(__fastcall*)(
    void* gfx,
    const float* init_pos,
    uint8_t* root,
    const int32_t* init_clip,
    void* out_render,
    void* out_hit,
    void* out_overlay,
    float init_scale);

FnRender2dTree        g_orig_render_2d_tree   = nullptr;
FnPtrArrPushBack      g_fn_ptr_arr_push_back  = nullptr;
const uint8_t* const* g_gui_global_slot       = nullptr;

void __fastcall DetourRender2dTree(void* gfx,
                                   const float* init_pos,
                                   uint8_t* root,
                                   const int32_t* init_clip,
                                   void* out_render,
                                   void* out_hit,
                                   void* out_overlay,
                                   float init_scale) noexcept {
    if (!root) {
        return;
    }
    if (!gfx || !init_pos || !g_gui_global_slot || !g_fn_ptr_arr_push_back) {
        g_orig_render_2d_tree(gfx, init_pos, root, init_clip, out_render, out_hit, out_overlay, init_scale);
        return;
    }
    const uint8_t* const gui_inst = *g_gui_global_slot;
    if (!gui_inst) {
        g_orig_render_2d_tree(gfx, init_pos, root, init_clip, out_render, out_hit, out_overlay, init_scale);
        return;
    }

    uint64_t leaf_skips = 0u;
    Render2dTreeIterative(
        reinterpret_cast<const uint8_t*>(gfx),
        init_pos,
        root,
        init_clip,
        reinterpret_cast<PdxPtrArray*>(out_render),
        reinterpret_cast<PdxPtrArray*>(out_hit),
        reinterpret_cast<PdxPtrArray*>(out_overlay),
        init_scale,
        gui_inst[0x11],
        g_fn_ptr_arr_push_back,
        leaf_skips);

    const TlsRenderShardHandle& st = LocalStatsHandle();
    AddStat(st, &RenderStatShard::render2d_calls, 1u);
    if (leaf_skips != 0u) {
        AddStat(st, &RenderStatShard::render2d_leaf_skips, leaf_skips);
    }
}

bool ValidateAndBindRender2dTree(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    const uint32_t push_rva = sigs.rva_ptr_arr_push_back ? sigs.rva_ptr_arr_push_back : sigs.rva_arr8_push_back;
    if (!sigs.rva_render_2d_tree || !push_rva) {
        return false;
    }

    uintptr_t gui_slot = sigs.rva_gui_global_ptr ? (base + sigs.rva_gui_global_ptr) : 0u;

    const uint8_t* const fn = reinterpret_cast<const uint8_t*>(base + sigs.rva_render_2d_tree);
    bool seen_178 = false;
    bool seen_1d8 = false;
    bool seen_40  = false;
    uintptr_t last_rip_mov = 0u;

    size_t off = 0u;
    while (off < 0x90u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, 0x90u - off);
        if (ins.len == 0u) break;
        if (!ins.has_rip_rel && ins.disp_size > 0u) {
            if (ins.disp32 == 0x178) seen_178 = true;
            if (ins.disp32 == 0x1D8) seen_1d8 = true;
            if (ins.disp32 == 0x40)  seen_40  = true;
            if (ins.disp32 == 0x11 && last_rip_mov != 0u && gui_slot == 0u) {
                gui_slot = last_rip_mov;
            }
        }
        if (ins.has_rip_rel && ins.disp_size == 4u && fn[off + ins.opcode_off] == 0x8Bu) {
            last_rip_mov = reinterpret_cast<uintptr_t>(fn + off + ins.len) + static_cast<ptrdiff_t>(ins.disp32);
        }
        off += ins.len;
    }

    if (!seen_178 || !seen_1d8 || !seen_40 || gui_slot == 0u) {
        return false;
    }

    g_gui_global_slot      = reinterpret_cast<const uint8_t* const*>(gui_slot);
    g_fn_ptr_arr_push_back = reinterpret_cast<FnPtrArrPushBack>(base + push_rva);
    return true;
}

using FnDecisionCatListUpdate  = void(__fastcall*)(uint8_t* list_view);
using FnDecisionCatAlertUpdate = void(__fastcall*)(uint8_t* cat_ui, uint8_t* icon_widget);
using FnGetPlayerCountry       = uint8_t*(__fastcall*)(const void* tag_ptr);
using FnGetDecisionMgr         = uint8_t*(__fastcall*)(uint8_t* country);
using FnCheckDecision          = uint8_t(__fastcall*)(uint8_t* decision, const void* want_cat, uint8_t* dec_mgr);
using FnWidgetBoolV            = uint8_t(__fastcall*)(uint8_t* widget);
using FnWidgetVoidV            = void(__fastcall*)(uint8_t* widget);
using FnDecMgrVoid             = void(__fastcall*)(void* self);
using FnDecMgrDtor             = void*(__fastcall*)(void* self, uint32_t flags);

FnDecisionCatListUpdate  g_orig_decision_cat_list_upd  = nullptr;
FnDecisionCatAlertUpdate g_orig_decision_cat_alert_upd = nullptr;
FnDecMgrVoid             g_orig_dec_mgr_rebuild        = nullptr;
FnDecMgrVoid             g_orig_dec_mgr_clear          = nullptr;
FnDecMgrDtor             g_orig_dec_mgr_dtor           = nullptr;

uint8_t* const*    g_dec_gamestate_slot      = nullptr;
FnGetPlayerCountry g_fn_dec_get_country      = nullptr;
FnGetDecisionMgr   g_fn_dec_get_mgr          = nullptr;
FnCheckDecision    g_fn_dec_check            = nullptr;
uint32_t           g_off_decision_cat        = 0xAA0u;
bool               g_dec_alert_ready         = false;
bool               g_dec_mgr_invalidators_ok = false;

alignas(64) std::atomic<uint32_t> g_dec_mgr_mutating{0u};
alignas(64) std::atomic<uint32_t> g_dec_mgr_epoch{1u};

struct DecMgrMutateGuard {
    DecMgrMutateGuard() noexcept {
        g_dec_mgr_mutating.fetch_add(1u, std::memory_order_acq_rel);
        g_dec_mgr_epoch.fetch_add(1u, std::memory_order_release);
    }
    ~DecMgrMutateGuard() noexcept {
        g_dec_mgr_epoch.fetch_add(1u, std::memory_order_release);
        g_dec_mgr_mutating.fetch_sub(1u, std::memory_order_acq_rel);
    }
    DecMgrMutateGuard(const DecMgrMutateGuard&) = delete;
    DecMgrMutateGuard& operator=(const DecMgrMutateGuard&) = delete;
};

void __fastcall DetourDecMgrRebuild(void* self) noexcept {
    DecMgrMutateGuard guard;
    g_orig_dec_mgr_rebuild(self);
}

void __fastcall DetourDecMgrClear(void* self) noexcept {
    DecMgrMutateGuard guard;
    g_orig_dec_mgr_clear(self);
}

void* __fastcall DetourDecMgrDtor(void* self, uint32_t flags) noexcept {
    DecMgrMutateGuard guard;
    return g_orig_dec_mgr_dtor(self, flags);
}

class DecisionCatBucketIndex {
public:
    static constexpr int32_t kMaxIndexedDecisions = 32767;

    struct Slot {
        uintptr_t cat_key = 0u;
        uint32_t  epoch   = 0u;
        int16_t   head    = -1;
        int16_t   tail    = -1;
    };
    static_assert(sizeof(Slot) == 16u, "DecisionCatBucketIndex::Slot must be 16B (4 slots per cache line)");

    struct Node {
        uint8_t* dec  = nullptr;
        int32_t  next = -1;
    };

    void Reset() noexcept {
        cached_mgr_     = nullptr;
        cached_data_    = nullptr;
        cached_count_   = -1;
        cached_first_   = nullptr;
        cached_last_    = nullptr;
        dec_mgr_epoch_  = 0u;
        built_          = false;
        session_epoch_  = g_session_epoch.load(std::memory_order_acquire);
    }

    bool IsBuilt() const noexcept {
        return built_;
    }

    bool Matches(const uint8_t* mgr,
                 uint8_t* const* data,
                 int32_t count,
                 uint32_t dec_mgr_epoch,
                 uint32_t cur_sess,
                 const uint8_t* first_ptr,
                 const uint8_t* last_ptr) const noexcept {
        return built_ &&
               dec_mgr_epoch_ == dec_mgr_epoch &&
               session_epoch_ == cur_sess &&
               cached_mgr_ == mgr &&
               cached_data_ == data &&
               cached_count_ == count &&
               cached_first_ == first_ptr &&
               cached_last_ == last_ptr;
    }

    bool EnsureBuilt(const uint8_t* mgr,
                     uint8_t* const* decisions,
                     int32_t count,
                     uint32_t cat_off,
                     uint32_t dec_mgr_epoch,
                     uint32_t cur_sess) noexcept {
        const uint8_t* const first_ptr = (count > 0 && decisions != nullptr) ? decisions[0] : nullptr;
        const uint8_t* const last_ptr  = (count > 0 && decisions != nullptr) ? decisions[count - 1] : nullptr;
        if (Matches(mgr, decisions, count, dec_mgr_epoch, cur_sess, first_ptr, last_ptr)) {
            return false;
        }
        Build(mgr, decisions, count, cat_off, dec_mgr_epoch, cur_sess, first_ptr, last_ptr);
        return built_;
    }

    int32_t FindHead(uintptr_t cat_key) const noexcept {
        if (!built_ || unique_cats_ == 0u || !slots_ || slots_cap_ == 0u) {
            return -1;
        }
        const uint32_t mask = static_cast<uint32_t>(slots_cap_ - 1u);
        const uint32_t ep   = epoch_;
        uint32_t idx = HashKey(cat_key, mask);
        for (;;) {
            const Slot& s = slots_[idx];
            if (s.epoch != ep) {
                return -1;
            }
            if (s.cat_key == cat_key) {
                return static_cast<int32_t>(s.head);
            }
            idx = (idx + 1u) & mask;
        }
    }

    const Node* Nodes() const noexcept {
        return nodes_.get();
    }

private:
    void Build(const uint8_t* mgr,
               uint8_t* const* decisions,
               int32_t count,
               uint32_t cat_off,
               uint32_t dec_mgr_epoch,
               uint32_t cur_sess,
               const uint8_t* first_ptr,
               const uint8_t* last_ptr) noexcept {
        built_ = false;
        if (count < 0 || count > kMaxIndexedDecisions) {
            return;
        }

        if (!slots_ || slots_cap_ == 0u) {
            auto* mem = new (std::nothrow) Slot[1024u]{};
            if (!mem) return;
            slots_.reset(mem);
            slots_cap_ = 1024u;
            epoch_ = 1u;
        } else {
            ++epoch_;
            if (epoch_ == 0u) {
                for (size_t i = 0u; i < slots_cap_; ++i) {
                    slots_[i].epoch = 0u;
                }
                epoch_ = 1u;
            }
        }
        unique_cats_ = 0u;

        if (count == 0 || decisions == nullptr) {
            cached_mgr_    = mgr;
            cached_data_   = decisions;
            cached_count_  = count;
            cached_first_  = first_ptr;
            cached_last_   = last_ptr;
            dec_mgr_epoch_ = dec_mgr_epoch;
            session_epoch_ = cur_sess;
            built_         = true;
            return;
        }

        if (static_cast<size_t>(count) > nodes_cap_) {
            size_t new_ncap = (nodes_cap_ > 0u) ? nodes_cap_ : 256u;
            while (new_ncap < static_cast<size_t>(count)) {
                new_ncap *= 2u;
            }
            auto* nmem = new (std::nothrow) Node[new_ncap]{};
            if (!nmem) return;
            nodes_.reset(nmem);
            nodes_cap_ = new_ncap;
        }

        const uint32_t ep = epoch_;
        for (int32_t i = 0; i < count; ++i) {
            if (i < count - 4) {
                const uint8_t* const pf = decisions[i + 4];
                if (pf != nullptr) {
                    _mm_prefetch(reinterpret_cast<const char*>(pf + cat_off), _MM_HINT_T0);
                }
            }

            uint8_t* const dec = decisions[i];
            nodes_[static_cast<size_t>(i)].dec  = dec;
            nodes_[static_cast<size_t>(i)].next = -1;
            if (dec == nullptr) {
                continue;
            }

            const uintptr_t cat = *reinterpret_cast<const uintptr_t*>(dec + cat_off);
            if ((unique_cats_ + 1u) * 2u > static_cast<uint32_t>(slots_cap_)) {
                if (!GrowSlots()) {
                    return;
                }
            }

            const uint32_t mask = static_cast<uint32_t>(slots_cap_ - 1u);
            uint32_t idx = HashKey(cat, mask);
            for (;;) {
                Slot& s = slots_[idx];
                if (s.epoch != ep) {
                    s.epoch   = ep;
                    s.cat_key = cat;
                    s.head    = static_cast<int16_t>(i);
                    s.tail    = static_cast<int16_t>(i);
                    ++unique_cats_;
                    break;
                }
                if (s.cat_key == cat) {
                    nodes_[static_cast<size_t>(s.tail)].next = i;
                    s.tail = static_cast<int16_t>(i);
                    break;
                }
                idx = (idx + 1u) & mask;
            }
        }

        cached_mgr_    = mgr;
        cached_data_   = decisions;
        cached_count_  = count;
        cached_first_  = first_ptr;
        cached_last_   = last_ptr;
        dec_mgr_epoch_ = dec_mgr_epoch;
        session_epoch_ = cur_sess;
        built_         = true;
    }

    static __forceinline uint32_t HashKey(uintptr_t key, uint32_t mask) noexcept {
        uint64_t x = static_cast<uint64_t>(key);
        x ^= x >> 33u;
        x *= 0xFF51AFD7ED558CCDULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & mask;
    }

    bool GrowSlots() noexcept {
        const size_t new_cap = slots_cap_ * 2u;
        if (new_cap <= slots_cap_) return false;
        auto* next_mem = new (std::nothrow) Slot[new_cap]{};
        if (!next_mem) return false;
        const uint32_t mask = static_cast<uint32_t>(new_cap - 1u);
        const uint32_t ep   = epoch_;
        for (size_t i = 0u; i < slots_cap_; ++i) {
            const Slot& old_s = slots_[i];
            if (old_s.epoch != ep) continue;
            uint32_t idx = HashKey(old_s.cat_key, mask);
            while (next_mem[idx].epoch == ep) {
                idx = (idx + 1u) & mask;
            }
            next_mem[idx] = old_s;
        }
        slots_.reset(next_mem);
        slots_cap_ = new_cap;
        return true;
    }

    std::unique_ptr<Slot[]> slots_;
    std::unique_ptr<Node[]> nodes_;
    size_t            slots_cap_     = 0u;
    size_t            nodes_cap_     = 0u;
    const uint8_t*    cached_mgr_    = nullptr;
    uint8_t* const*   cached_data_   = nullptr;
    const uint8_t*    cached_first_  = nullptr;
    const uint8_t*    cached_last_   = nullptr;
    int32_t           cached_count_  = -1;
    uint32_t          epoch_         = 1u;
    uint32_t          unique_cats_   = 0u;
    uint32_t          dec_mgr_epoch_ = 0u;
    uint32_t          session_epoch_ = 0u;
    bool              built_         = false;
};

thread_local uint32_t               t_cat_list_depth = 0u;
thread_local bool                   t_in_alert_check = false;
thread_local DecisionCatBucketIndex t_dec_cat_index;

struct CatListScopeGuard {
    CatListScopeGuard() noexcept {
        ++t_cat_list_depth;
        if (!g_dec_mgr_invalidators_ok && t_cat_list_depth == 1u && !t_in_alert_check) {
            t_dec_cat_index.Reset();
        }
    }
    ~CatListScopeGuard() noexcept {
        --t_cat_list_depth;
        if (!g_dec_mgr_invalidators_ok && t_cat_list_depth == 0u && !t_in_alert_check) {
            t_dec_cat_index.Reset();
        }
    }
    CatListScopeGuard(const CatListScopeGuard&) = delete;
    CatListScopeGuard& operator=(const CatListScopeGuard&) = delete;
};

struct AlertCheckScopeGuard {
    AlertCheckScopeGuard() noexcept {
        t_in_alert_check = true;
    }
    ~AlertCheckScopeGuard() noexcept {
        t_in_alert_check = false;
    }
    AlertCheckScopeGuard(const AlertCheckScopeGuard&) = delete;
    AlertCheckScopeGuard& operator=(const AlertCheckScopeGuard&) = delete;
};

void __fastcall DetourDecisionCatListUpdate(uint8_t* list_view) noexcept {
    CatListScopeGuard guard;
    g_orig_decision_cat_list_upd(list_view);
}

void __fastcall DetourDecisionCatAlertUpdate(uint8_t* cat_ui, uint8_t* icon_widget) noexcept {
    if ((!g_dec_mgr_invalidators_ok && t_cat_list_depth == 0u) ||
        t_in_alert_check || !g_dec_alert_ready ||
        !cat_ui || !icon_widget || !g_dec_gamestate_slot ||
        g_dec_mgr_mutating.load(std::memory_order_acquire) != 0u) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }

    uint8_t* const gs = *g_dec_gamestate_slot;
    if (!gs) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }

    AlertCheckScopeGuard alert_guard;

    void* const* icon_vt = *reinterpret_cast<void* const* const*>(icon_widget);
    if (reinterpret_cast<FnWidgetBoolV>(icon_vt[0x248u / 8u])(icon_widget) != 0u) {
        return;
    }

    const uint8_t* cat_data = *reinterpret_cast<const uint8_t* const*>(cat_ui + 0x600);
    if (!cat_data) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }
    if (cat_data[0x38] != 0u && cat_data[0xD08] != 0u) {
        icon_vt = *reinterpret_cast<void* const* const*>(icon_widget);
        reinterpret_cast<FnWidgetVoidV>(icon_vt[0x80u / 8u])(icon_widget);
        icon_widget[0x75] |= 0x10u;
        return;
    }

    const uint32_t tag_off = (*reinterpret_cast<const int32_t*>(gs + 0x520) > 0) ? 0x520u : 0x524u;
    uint8_t* const player_ctry = g_fn_dec_get_country(gs + tag_off);
    if (!player_ctry) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }
    uint8_t* const dec_mgr = g_fn_dec_get_mgr(player_ctry);
    if (!dec_mgr) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }

    const uint32_t cur_dec_ep = g_dec_mgr_epoch.load(std::memory_order_acquire);
    const uint32_t cur_sess   = g_session_epoch.load(std::memory_order_acquire);
    if (g_dec_mgr_mutating.load(std::memory_order_acquire) != 0u) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }

    uint8_t* const* const decisions = *reinterpret_cast<uint8_t* const* const*>(dec_mgr + 0x38);
    const int32_t count = *reinterpret_cast<const int32_t*>(dec_mgr + 0x44);
    if (count < 0 || count > DecisionCatBucketIndex::kMaxIndexedDecisions) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }

    t_dec_cat_index.EnsureBuilt(dec_mgr, decisions, count, g_off_decision_cat, cur_dec_ep, cur_sess);
    if (!t_dec_cat_index.IsBuilt() ||
        g_dec_mgr_mutating.load(std::memory_order_acquire) != 0u ||
        g_dec_mgr_epoch.load(std::memory_order_acquire) != cur_dec_ep ||
        g_session_epoch.load(std::memory_order_acquire) != cur_sess) {
        t_dec_cat_index.Reset();
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }

    const uintptr_t want_cat = *reinterpret_cast<const uintptr_t*>(cat_ui + 0x608);
    int32_t idx = t_dec_cat_index.FindHead(want_cat);
    const DecisionCatBucketIndex::Node* const nodes = t_dec_cat_index.Nodes();

    AddStatField(&RenderStatShard::dec_cat_bucket_hits, 1u);

    while (idx >= 0) {
        uint8_t* const dec = nodes[idx].dec;
        const int32_t next_idx = nodes[idx].next;
        if (g_fn_dec_check(dec, reinterpret_cast<const void*>(want_cat), dec_mgr) != 0u) {
            icon_widget[0x75] &= 0xEFu;
            icon_vt = *reinterpret_cast<void* const* const*>(icon_widget);
            reinterpret_cast<FnWidgetVoidV>(icon_vt[0x78u / 8u])(icon_widget);
            return;
        }
        idx = next_idx;
    }

    cat_data = *reinterpret_cast<const uint8_t* const*>(cat_ui + 0x600);
    if (!cat_data) {
        g_orig_decision_cat_alert_upd(cat_ui, icon_widget);
        return;
    }
    if (cat_data[0xD08] != 0u) {
        icon_vt = *reinterpret_cast<void* const* const*>(icon_widget);
        reinterpret_cast<FnWidgetVoidV>(icon_vt[0x80u / 8u])(icon_widget);
        icon_widget[0x75] |= 0x10u;
    }
}

bool ExtractDecisionAlertHelpers(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    if (!sigs.rva_decision_cat_list_upd || !sigs.rva_decision_cat_alert_upd) {
        return false;
    }

    const uint8_t* const fn = reinterpret_cast<const uint8_t*>(base + sigs.rva_decision_cat_alert_upd);
    uintptr_t last_rip_mov  = 0u;
    uintptr_t gs_slot       = 0u;
    uintptr_t post_calls[4]{};
    uint32_t  post_call_cnt = 0u;
    bool      seen_600      = false;
    bool      seen_608      = false;
    bool      seen_d08      = false;
    bool      seen_520      = false;

    size_t off = 0u;
    while (off < 0x220u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, 0x220u - off);
        if (ins.len == 0u) break;

        if (!ins.has_rip_rel && ins.disp_size == 4u) {
            if (ins.disp32 == 0x600) seen_600 = true;
            if (ins.disp32 == 0x608) seen_608 = true;
            if (ins.disp32 == 0xD08) seen_d08 = true;
            if (ins.disp32 == 0x520 && !seen_520) {
                seen_520 = true;
                gs_slot = last_rip_mov;
            }
        }
        if (ins.has_rip_rel && ins.disp_size == 4u && fn[off + ins.opcode_off] == 0x8Bu) {
            last_rip_mov = reinterpret_cast<uintptr_t>(fn + off + ins.len) + static_cast<ptrdiff_t>(ins.disp32);
        }
        if (seen_520 && ins.is_direct_call_rel32 && post_call_cnt < 4u) {
            post_calls[post_call_cnt++] =
                reinterpret_cast<uintptr_t>(fn + off + ins.len) + static_cast<ptrdiff_t>(ins.rel32);
        }
        if (fn[off] == 0xC3u && post_call_cnt >= 3u) {
            break;
        }
        off += ins.len;
    }

    if (!seen_600 || !seen_608 || !seen_d08 || !seen_520 || gs_slot == 0u || post_call_cnt < 3u) {
        return false;
    }

    if (sigs.rva_gamestate_ptr != 0u && gs_slot != base + sigs.rva_gamestate_ptr) {
        return false;
    }
    if (sigs.rva_tag_get_country != 0u && post_calls[0] != base + sigs.rva_tag_get_country) {
        return false;
    }

    const uint8_t* const chk_fn = reinterpret_cast<const uint8_t*>(post_calls[2]);
    uint32_t extracted_cat_off = 0u;
    size_t coff = 0u;
    while (coff < 0x30u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(chk_fn + coff, 0x30u - coff);
        if (ins.len == 0u) break;
        if (!ins.has_rip_rel && ins.disp_size == 4u &&
            ins.opcode_off >= 1u && ins.modrm_off > ins.opcode_off &&
            chk_fn[coff + ins.opcode_off] == 0x39u && ins.base_reg == 1u && ins.disp32 > 0) {
            const uint8_t rex   = chk_fn[coff + ins.opcode_off - 1u];
            const uint8_t modrm = chk_fn[coff + ins.modrm_off];
            // Require REX.W (64-bit pointer compare), REX.R==0, and reg==2 (rdx = want_cat)
            if ((rex & 0xFCu) == 0x48u && ((modrm >> 3) & 7u) == 2u) {
                extracted_cat_off = static_cast<uint32_t>(ins.disp32);
                break;
            }
        }
        coff += ins.len;
    }

    if (extracted_cat_off == 0u) {
        return false;
    }

    g_dec_gamestate_slot = reinterpret_cast<uint8_t* const*>(gs_slot);
    g_fn_dec_get_country = reinterpret_cast<FnGetPlayerCountry>(post_calls[0]);
    g_fn_dec_get_mgr     = reinterpret_cast<FnGetDecisionMgr>(post_calls[1]);
    g_fn_dec_check       = reinterpret_cast<FnCheckDecision>(post_calls[2]);
    g_off_decision_cat   = extracted_cat_off;
    g_dec_alert_ready    = true;
    return true;
}

using ckit::loc::LocHashEntry;
using ckit::loc::LocHashSlot;
using ckit::loc::LocHashSnapshot;
using ckit::loc::LocHashTableCache;
using ckit::loc::LocFindByHashFast;

using FnLocFindByHash = const char*(__fastcall*)(const uint8_t* self, uint64_t hash64);
using FnLocMutator1   = void(__fastcall*)(void* self);
using FnLocMutator2   = uint8_t(__fastcall*)(void* self, const char* key, const char* val, uint32_t a4, uint32_t a5);
using FnLocMutator3   = uint8_t(__fastcall*)(void* a1, void* a2);

FnLocFindByHash       g_orig_loc_find_by_hash = nullptr;
FnLocMutator1         g_orig_loc_mutator1     = nullptr;
FnLocMutator2         g_orig_loc_mutator2     = nullptr;
FnLocMutator3         g_orig_loc_mutator3     = nullptr;
const uint8_t* const* g_loc_buf_slot          = nullptr;
uint32_t              g_loc_buf_field_off     = 0x20u;

alignas(64) std::atomic<uint32_t> g_loc_mutating{0u};
alignas(64) std::atomic<uint32_t> g_loc_epoch{1u};

struct LocMutateGuard {
    LocMutateGuard() noexcept {
        g_loc_mutating.fetch_add(1u, std::memory_order_acq_rel);
        g_loc_epoch.fetch_add(1u, std::memory_order_release);
    }
    ~LocMutateGuard() noexcept {
        g_loc_epoch.fetch_add(1u, std::memory_order_release);
        g_loc_mutating.fetch_sub(1u, std::memory_order_acq_rel);
    }
    LocMutateGuard(const LocMutateGuard&) = delete;
    LocMutateGuard& operator=(const LocMutateGuard&) = delete;
};

void __fastcall DetourLocMutator1(void* self) noexcept {
    LocMutateGuard guard;
    g_orig_loc_mutator1(self);
}

uint8_t __fastcall DetourLocMutator2(void* self,
                                     const char* key,
                                     const char* val,
                                     uint32_t a4,
                                     uint32_t a5) noexcept {
    LocMutateGuard guard;
    return g_orig_loc_mutator2(self, key, val, a4, a5);
}

uint8_t __fastcall DetourLocMutator3(void* a1, void* a2) noexcept {
    LocMutateGuard guard;
    return g_orig_loc_mutator3(a1, a2);
}

LocHashTableCache g_loc_hash_cache;

const char* __fastcall DetourLocFindByHash(const uint8_t* self, uint64_t hash64) noexcept {
    bool handled = false;
    const char* const res = LocFindByHashFast(
        self,
        hash64,
        g_loc_hash_cache,
        g_loc_buf_slot,
        g_loc_buf_field_off,
        g_loc_mutating,
        g_loc_epoch,
        g_session_epoch.load(std::memory_order_acquire),
        [](const uint8_t* s, uint64_t h) noexcept -> const char* {
            return g_orig_loc_find_by_hash(s, h);
        },
        handled,
        64u);
    if (handled) {
        AddStatField(&RenderStatShard::loc_hash_hits, 1u);
    }
    return res;
}

bool ValidateAndBindLocFindByHash(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    if (!sigs.rva_loc_find_by_hash || !sigs.rva_loc_mutator1 ||
        !sigs.rva_loc_mutator2 || !sigs.rva_loc_mutator3) {
        return false;
    }
    if (sigs.near_loc_find_by_hash < 5u || sigs.near_loc_mutator1 < 5u ||
        sigs.near_loc_mutator2 < 5u || sigs.near_loc_mutator3 < 5u) {
        return false;
    }

    const uint8_t* const fn = reinterpret_cast<const uint8_t*>(base + sigs.rva_loc_find_by_hash);
    bool      seen_count_2c   = false;
    bool      seen_data_20    = false;
    bool      seen_stride_16  = false;
    bool      seen_post_off8  = false;
    bool      seen_post_buf   = false;
    uintptr_t buf_slot        = 0u;
    uint32_t  buf_field_off   = 0u;

    size_t off = 0u;
    while (off < 0x90u) {
        if (fn[off] == 0xCCu) {
            break;
        }
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, 0x90u - off);
        if (ins.len == 0u) break;

        const uint8_t op = fn[off + ins.opcode_off];
        if (!ins.has_rip_rel && ins.disp_size > 0u) {
            if (buf_slot == 0u) {
                if (ins.base_reg == 1u && ins.disp32 == 0x2C) seen_count_2c = true;
                if (ins.base_reg == 1u && ins.disp32 == 0x20) seen_data_20  = true;
            } else {
                if (op == 0x63u && ins.disp32 == 0x08) {
                    seen_post_off8 = true;
                }
                if (op == 0x03u && ins.disp32 > 0) {
                    buf_field_off = static_cast<uint32_t>(ins.disp32);
                    seen_post_buf = true;
                }
            }
        }
        if (op == 0xC1u && ins.imm_size == 1u && fn[off + ins.imm_off] == 4u) {
            seen_stride_16 = true;
        }
        if (ins.has_rip_rel && ins.disp_size == 4u && op == 0x8Bu) {
            buf_slot = reinterpret_cast<uintptr_t>(fn + off + ins.len) + static_cast<ptrdiff_t>(ins.disp32);
        }
        off += ins.len;
    }

    if (!seen_count_2c || !seen_data_20 || !seen_stride_16 ||
        !seen_post_off8 || !seen_post_buf || buf_slot == 0u || buf_field_off != 0x20u) {
        return false;
    }

    g_loc_buf_slot      = reinterpret_cast<const uint8_t* const*>(buf_slot);
    g_loc_buf_field_off = buf_field_off;
    return true;
}

using FnGatherOverlayGuiObjs = int32_t(__fastcall*)(const uint8_t* self, void** out_buf);

FnGatherOverlayGuiObjs g_orig_gather_overlay_gui = nullptr;

int32_t GatherOverlayGuiObjsFast(const uint8_t* self, void** out_buf) noexcept {
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x74);
    if (count <= 0) {
        return 0;
    }

    const uint8_t* const* const arr = *reinterpret_cast<const uint8_t* const* const*>(self + 0x68);
    if (!arr) {
        return 0;
    }
    int32_t out_count = 0;
    intptr_t i = static_cast<intptr_t>(count) - 1;

    for (; i >= 6; --i) {
        const uint8_t* const p6 = arr[i - 6];
        if (p6 != nullptr) {
            _mm_prefetch(reinterpret_cast<const char*>(p6 + 0x148), _MM_HINT_T0);
        }
        const uint8_t* const p2 = arr[i - 2];
        if (p2 != nullptr) {
            const uint8_t* const g2 = *reinterpret_cast<const uint8_t* const*>(p2 + 0x148);
            if (g2 != nullptr) {
                _mm_prefetch(reinterpret_cast<const char*>(g2 + 0x74), _MM_HINT_T0);
            }
        }

        const uint8_t* const obj = arr[i];
        if (!obj) {
            continue;
        }
        uint8_t* const gui_obj = *reinterpret_cast<uint8_t* const*>(obj + 0x148);
        if (gui_obj != nullptr) {
            uint16_t flags = 0u;
            std::memcpy(&flags, gui_obj + 0x74, sizeof(flags));
            if ((flags & 0x0C04u) == 0x0804u) {
                out_buf[out_count++] = gui_obj;
            }
        }
    }

    for (; i >= 0; --i) {
        const uint8_t* const obj = arr[i];
        if (!obj) {
            continue;
        }
        uint8_t* const gui_obj = *reinterpret_cast<uint8_t* const*>(obj + 0x148);
        if (gui_obj != nullptr) {
            uint16_t flags = 0u;
            std::memcpy(&flags, gui_obj + 0x74, sizeof(flags));
            if ((flags & 0x0C04u) == 0x0804u) {
                out_buf[out_count++] = gui_obj;
            }
        }
    }

    return out_count;
}

int32_t __fastcall DetourGatherOverlayGuiObjs(const uint8_t* self, void** out_buf) noexcept {
    if (!self) {
        return 0;
    }
    if (!out_buf) {
        return g_orig_gather_overlay_gui(self, out_buf);
    }
    AddStatField(&RenderStatShard::overlay_gather_hits, 1u);
    return GatherOverlayGuiObjsFast(self, out_buf);
}

bool ValidateGatherOverlayGuiObjs(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    if (!sigs.rva_gather_overlay_gui) {
        return false;
    }
    const uint8_t* const fn = reinterpret_cast<const uint8_t*>(base + sigs.rva_gather_overlay_gui);
    bool seen_74  = false;
    bool seen_68  = false;
    bool seen_148 = false;
    bool seen_75  = false;

    size_t off = 0u;
    while (off < 0x60u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, 0x60u - off);
        if (ins.len == 0u) break;
        if (!ins.has_rip_rel && ins.disp_size > 0u) {
            if (ins.disp32 == 0x74)  seen_74  = true;
            if (ins.disp32 == 0x68)  seen_68  = true;
            if (ins.disp32 == 0x148) seen_148 = true;
            if (ins.disp32 == 0x75)  seen_75  = true;
        }
        if (fn[off] == 0xC3u) {
            break;
        }
        off += ins.len;
    }
    return seen_74 && seen_68 && seen_148 && seen_75;
}

struct TestPtrArray {
    PdxPtrArray        hdr{};
    std::vector<void*> storage;

    void Init(int32_t initial_cap) {
        storage.resize(static_cast<size_t>(initial_cap > 0 ? initial_cap : 1));
        hdr.data = storage.data();
        hdr.cap  = initial_cap;
        hdr.size = 0;
    }

    static void __fastcall SlowPush(void* arr_raw, void* const* elem_ptr) noexcept {
        auto* self = reinterpret_cast<TestPtrArray*>(arr_raw);
        const int32_t next_cap = (self->hdr.cap < 4) ? 4 : (self->hdr.cap * 2);
        self->storage.resize(static_cast<size_t>(next_cap));
        self->hdr.data = self->storage.data();
        self->hdr.cap  = next_cap;
        self->hdr.data[self->hdr.size++] = *elem_ptr;
    }
};

struct Mock2dNode {
    uint8_t  raw[0x180]{};
    float    mock_pos[2]{0.0f, 0.0f};
    int32_t  mock_size[2]{0, 0};
    float    hit_ret_val = 0.0f;
    float    last_hit_x  = 0.0f;
    float    last_hit_y  = 0.0f;
    uint32_t hit_calls   = 0u;
    std::vector<uint8_t*> child_storage;

    static float* __fastcall MockGetPos(uint8_t* node, float* out_xy) noexcept {
        auto* self = reinterpret_cast<Mock2dNode*>(node);
        out_xy[0] = self->mock_pos[0];
        out_xy[1] = self->mock_pos[1];
        return out_xy;
    }

    static const int32_t* __fastcall MockGetSize(uint8_t* node, int32_t* tmp_wh) noexcept {
        auto* self = reinterpret_cast<Mock2dNode*>(node);
        tmp_wh[0] = self->mock_size[0];
        tmp_wh[1] = self->mock_size[1];
        return tmp_wh;
    }

    static float __fastcall MockHitTest(uint8_t* node,
                                        uint64_t packed_xy,
                                        void* z64,
                                        void* z12a,
                                        void* z12b,
                                        uint8_t flag) noexcept {
        auto* self = reinterpret_cast<Mock2dNode*>(node);
        float xy[2]{};
        std::memcpy(xy, &packed_xy, sizeof(xy));
        self->last_hit_x = xy[0];
        self->last_hit_y = xy[1];
        self->hit_calls += 1u;

        const auto* b64 = reinterpret_cast<const uint8_t*>(z64);
        for (size_t i = 0u; i < 64u; ++i) {
            if (b64[i] != 0u) return -999.0f;
        }
        const auto* b12a = reinterpret_cast<const uint32_t*>(z12a);
        const auto* b12b = reinterpret_cast<const uint32_t*>(z12b);
        if (b12a[0] || b12a[1] || b12a[2] || b12b[0] || b12b[1] || b12b[2] || flag != 0u) {
            return -999.0f;
        }
        return self->hit_ret_val;
    }
};

void* g_mock_2d_vtable[64]{};

void InitMock2dNode(Mock2dNode& n,
                    float lx, float ly,
                    uint8_t visible, uint8_t traverse_children,
                    float node_scale, uint8_t anchor_local,
                    int32_t clip_mode, const int32_t init_rect[4],
                    uint8_t init_has_clip, uint8_t force_hit,
                    void* owner_gui, float hit_ret,
                    float mpos_x = 0.0f, float mpos_y = 0.0f,
                    int32_t msz_w = 0, int32_t msz_h = 0) noexcept {
    std::memset(n.raw, 0, sizeof(n.raw));
    *reinterpret_cast<void**>(n.raw + 0x00) = g_mock_2d_vtable;
    n.raw[0x41] = force_hit;
    *reinterpret_cast<float*>(n.raw + 0x80) = lx;
    *reinterpret_cast<float*>(n.raw + 0x84) = ly;
    *reinterpret_cast<float*>(n.raw + 0x90) = -123.0f;
    *reinterpret_cast<float*>(n.raw + 0xA4) = -123.0f;
    *reinterpret_cast<float*>(n.raw + 0xC0) = -123.0f;
    *reinterpret_cast<float*>(n.raw + 0xC4) = -123.0f;
    *reinterpret_cast<float*>(n.raw + 0xC8) = -123.0f;
    *reinterpret_cast<float*>(n.raw + 0x124) = node_scale;
    n.raw[0x138] = traverse_children;
    n.raw[0x144] = anchor_local;
    *reinterpret_cast<void**>(n.raw + 0x148) = owner_gui;
    n.raw[0x154] = visible;
    n.raw[0x155] = init_has_clip;
    if (init_rect != nullptr) {
        std::memcpy(n.raw + 0x158, init_rect, 16u);
    }
    *reinterpret_cast<int32_t*>(n.raw + 0x168) = clip_mode;
    n.mock_pos[0]  = mpos_x;
    n.mock_pos[1]  = mpos_y;
    n.mock_size[0] = msz_w;
    n.mock_size[1] = msz_h;
    n.hit_ret_val  = hit_ret;
    n.last_hit_x   = 0.0f;
    n.last_hit_y   = 0.0f;
    n.hit_calls    = 0u;
    n.child_storage.clear();
}

void LinkMockChildren(Mock2dNode& parent, std::initializer_list<Mock2dNode*> kids) {
    parent.child_storage.clear();
    for (Mock2dNode* k : kids) {
        parent.child_storage.push_back(k ? k->raw : nullptr);
    }
    *reinterpret_cast<uint8_t***>(parent.raw + 0xD0) =
        parent.child_storage.empty() ? nullptr : parent.child_storage.data();
    *reinterpret_cast<int32_t*>(parent.raw + 0xDC) =
        static_cast<int32_t>(parent.child_storage.size());
}

struct RefBfsEntry {
    uint8_t* node        = nullptr;
    int32_t  parent_idx  = -1;
    int32_t  first_child = 0;
    float    pos_scale[3]{};
    int32_t  clip[4]{};
    uint8_t  flags       = 0u;
};

uint8_t RefEvalNode(uint8_t* node,
                    uint8_t mode_flags,
                    const int32_t viewport_wh[2],
                    const float gui_scale_vec[2],
                    const float mouse_pos[2],
                    uint8_t b_gui_flag,
                    const int32_t* parent_clip,
                    float pos_scale[3],
                    int32_t out_clip[4]) noexcept {
    if (!node) {
        return 0u;
    }
    const bool has_children = (node[0x138] != 0u) && (*reinterpret_cast<const int32_t*>(node + 0xDC) != 0);
    const uint8_t is_vis = node[0x154];
    if (is_vis == 0u && !has_children) {
        return 0u;
    }

    const float s = pos_scale[2];
    float out_s = s;
    if (is_vis == 0u && has_children) {
        const float ns = *reinterpret_cast<const float*>(node + 0x124);
        if (std::fabs(ns) > 0.001f) {
            out_s = ns * s;
            pos_scale[2] = out_s;
        }
    }

    const float lx = *reinterpret_cast<const float*>(node + 0x80);
    const float ly = *reinterpret_cast<const float*>(node + 0x84);
    float x = pos_scale[0] + lx;
    float y = ly + pos_scale[1];
    pos_scale[0] = x;
    pos_scale[1] = y;

    const float ds = s - 1.0f;
    if (std::fabs(ds) > 0.001f) {
        if (node[0x144] != 0u) {
            pos_scale[0] = (ds * lx) + x;
            pos_scale[1] = (ds * ly) + y;
        } else {
            pos_scale[0] = ((static_cast<float>(viewport_wh[0]) * 0.5f + lx) * ds) + x;
            pos_scale[1] = ((ly - static_cast<float>(viewport_wh[1]) * 0.5f) * ds) + y;
        }
    }

    *reinterpret_cast<float*>(node + 0x90) = out_s;
    *reinterpret_cast<float*>(node + 0xA4) = out_s;
    *reinterpret_cast<float*>(node + 0xC0) = pos_scale[0];
    *reinterpret_cast<float*>(node + 0xC4) = pos_scale[1];
    *reinterpret_cast<float*>(node + 0xC8) = 0.0f;

    uint8_t flags = 0u;
    bool write_clip = false;
    const int32_t cm = *reinterpret_cast<const int32_t*>(node + 0x168);
    if (cm == 0) {
        if (parent_clip != nullptr) {
            std::memcpy(out_clip, parent_clip, 16u);
            write_clip = true;
            flags |= 0x10u;
        }
    } else if (cm == 1) {
        std::memcpy(out_clip, node + 0x158, 16u);
        if (parent_clip != nullptr) {
            if (out_clip[0] < parent_clip[0]) out_clip[0] = parent_clip[0];
            if (out_clip[1] < parent_clip[1]) out_clip[1] = parent_clip[1];
            if (parent_clip[2] < out_clip[2]) out_clip[2] = parent_clip[2];
            if (parent_clip[3] < out_clip[3]) out_clip[3] = parent_clip[3];
            write_clip = true;
        }
        flags |= 0x10u;
    }

    if (has_children) {
        flags |= 0x08u;
    }

    const uint8_t vis_now = node[0x154];
    if (vis_now == 0u) {
        return flags;
    }

    if (write_clip) {
        node[0x155] = 1u;
        std::memcpy(node + 0x158, out_clip, 16u);
    }

    flags |= 0x01u;
    if ((mode_flags & 1u) != 0u && *reinterpret_cast<const void* const*>(node + 0x148) != nullptr) {
        flags |= 0x02u;
    }
    if ((mode_flags & 2u) != 0u) {
        if (node[0x41] != 0u && b_gui_flag == 0u) {
            flags |= 0x04u;
        } else if (*reinterpret_cast<const void* const*>(node + 0x148) != nullptr) {
            bool ok = true;
            if (node[0x155] != 0u) {
                const float mx = mouse_pos[0] * gui_scale_vec[0];
                const float my = mouse_pos[1] * gui_scale_vec[1];
                const int32_t* const nr = reinterpret_cast<const int32_t*>(node + 0x158);
                if ((static_cast<float>(nr[0]) > mx) ||
                    (mx > static_cast<float>(nr[2])) ||
                    (static_cast<float>(nr[1]) > my) ||
                    (my > static_cast<float>(nr[3]))) {
                    ok = false;
                }
            }
            if (ok) {
                float tp[2] = { mouse_pos[0], mouse_pos[1] };
                if (std::fabs(pos_scale[2] - 1.0f) > 0.001f) {
                    float op[2]{};
                    int32_t osb[4]{};
                    void* const* vt = *reinterpret_cast<void* const* const*>(node);
                    reinterpret_cast<Fn2dGetPos>(vt[0x150u / 8u])(node, op);
                    tp[0] = ((tp[0] - op[0]) / pos_scale[2]) + op[0];
                    const int32_t* const sz = reinterpret_cast<Fn2dGetSize>(vt[0x158u / 8u])(node, osb);
                    const float py = static_cast<float>(sz[1]) + op[1];
                    tp[1] = ((tp[1] - py) / pos_scale[2]) + py;
                }
                uint64_t pk = 0u;
                std::memcpy(&pk, tp, sizeof(pk));
                alignas(16) uint8_t z64[64]{};
                uint32_t z12a[3]{};
                uint32_t z12b[3]{};
                void* const* const vt = *reinterpret_cast<void* const* const*>(node);
                const float res = reinterpret_cast<Fn2dHitTest>(vt[0x78u / 8u])(node, pk, z64, z12a, z12b, 0u);
                if (!(res == 0.0f)) {
                    flags |= 0x04u;
                }
            }
        }
    }
    return flags;
}

void RefEmitRecursive(const std::vector<RefBfsEntry>& entries,
                      int32_t idx,
                      std::vector<void*>* out_render,
                      std::vector<void*>* out_hit,
                      std::vector<void*>* out_overlay) {
    const RefBfsEntry& e = entries[static_cast<size_t>(idx)];
    if ((e.flags & 1u) != 0u && out_render)  out_render->push_back(e.node);
    if ((e.flags & 4u) != 0u && out_hit)     out_hit->push_back(e.node);
    if ((e.flags & 2u) != 0u && out_overlay) out_overlay->push_back(e.node);
    if ((e.flags & 8u) != 0u) {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(e.node + 0xDC);
        for (int32_t i = 0; i < cnt; ++i) {
            RefEmitRecursive(entries, e.first_child + i, out_render, out_hit, out_overlay);
        }
    }
}

void RefRender2dTree3Pass(const uint8_t* gfx,
                          const float init_pos[2],
                          uint8_t* root,
                          const int32_t* init_clip,
                          std::vector<void*>* out_render,
                          std::vector<void*>* out_hit,
                          std::vector<void*>* out_overlay,
                          float init_scale,
                          uint8_t b_gui_flag) {
    int32_t viewport_wh[2]{};
    float   gui_scale_vec[2]{};
    float   mouse_pos[2]{};
    std::memcpy(viewport_wh, gfx + 0x178, sizeof(viewport_wh));
    std::memcpy(gui_scale_vec, gfx + 0x1D8, sizeof(gui_scale_vec));
    std::memcpy(mouse_pos, gfx + 0x40, sizeof(mouse_pos));

    const uint8_t mode_flags = static_cast<uint8_t>(
        (out_hit != nullptr ? 2u : 0u) | (out_overlay != nullptr ? 1u : 0u));

    std::vector<RefBfsEntry> bfs;
    bfs.reserve(64u);
    RefBfsEntry r0{};
    r0.node = root;
    r0.pos_scale[0] = init_pos[0];
    r0.pos_scale[1] = init_pos[1];
    r0.pos_scale[2] = init_scale;
    r0.flags = RefEvalNode(root, mode_flags, viewport_wh, gui_scale_vec, mouse_pos,
                           b_gui_flag, init_clip, r0.pos_scale, r0.clip);
    bfs.push_back(r0);

    size_t level_begin = 0u;
    size_t level_end   = 1u;
    while (level_begin < level_end) {
        for (size_t i = level_begin; i < level_end; ++i) {
            if ((bfs[i].flags & 8u) == 0u) continue;
            uint8_t* const pnode = bfs[i].node;
            const int32_t cnt = *reinterpret_cast<const int32_t*>(pnode + 0xDC);
            uint8_t* const* const kids = *reinterpret_cast<uint8_t* const* const*>(pnode + 0xD0);
            bfs[i].first_child = static_cast<int32_t>(bfs.size());
            const float px = bfs[i].pos_scale[0];
            const float py = bfs[i].pos_scale[1];
            const float ps = bfs[i].pos_scale[2];
            for (int32_t k = 0; k < cnt; ++k) {
                RefBfsEntry child_e{};
                child_e.node       = kids[k];
                child_e.parent_idx = static_cast<int32_t>(i);
                child_e.pos_scale[0] = px;
                child_e.pos_scale[1] = py;
                child_e.pos_scale[2] = ps;
                bfs.push_back(child_e);
            }
        }
        const size_t next_end = bfs.size();
        for (size_t j = level_end; j < next_end; ++j) {
            const RefBfsEntry& pe = bfs[static_cast<size_t>(bfs[j].parent_idx)];
            const int32_t* const pclip = ((pe.flags & 0x10u) != 0u) ? pe.clip : nullptr;
            bfs[j].flags = RefEvalNode(bfs[j].node, mode_flags, viewport_wh, gui_scale_vec,
                                       mouse_pos, b_gui_flag, pclip, bfs[j].pos_scale, bfs[j].clip);
        }
        level_begin = level_end;
        level_end   = next_end;
    }

    RefEmitRecursive(bfs, 0, out_render, out_hit, out_overlay);
}

bool TestRender2dTree() noexcept {
    g_mock_2d_vtable[0x78u / 8u]  = reinterpret_cast<void*>(&Mock2dNode::MockHitTest);
    g_mock_2d_vtable[0x150u / 8u] = reinterpret_cast<void*>(&Mock2dNode::MockGetPos);
    g_mock_2d_vtable[0x158u / 8u] = reinterpret_cast<void*>(&Mock2dNode::MockGetSize);

    uint8_t gfx[0x200]{};
    const int32_t vp[2]     = { 1920, 1080 };
    const float   gscale[2] = { 1.5f, 1.25f };
    const float   mouse[2]  = { 100.0f, 80.0f };
    std::memcpy(gfx + 0x178, vp, sizeof(vp));
    std::memcpy(gfx + 0x1D8, gscale, sizeof(gscale));
    std::memcpy(gfx + 0x40, mouse, sizeof(mouse));

    int dummy_owner_a = 1;
    int dummy_owner_b = 2;
    const int32_t rect_root[4]   = { 10, 10, 500, 400 };
    const int32_t rect_tight[4]  = { 50, 40, 200, 150 };
    const int32_t rect_miss[4]   = { 300, 300, 400, 400 };
    const int32_t rect_init[4]   = { 20, 20, 300, 250 };
    const float   nan_f = std::numeric_limits<float>::quiet_NaN();

    {
        Mock2dNode inv_root{};
        InitMock2dNode(inv_root, 10.0f, 20.0f, 0u, 1u, 1.5f, 0u, 0, nullptr, 0u, 0u, &dummy_owner_a, 1.0f);
        const float init_pos[2] = { 0.0f, 0.0f };
        TestPtrArray f_render;
        f_render.Init(4);
        uint64_t skips = 0u;
        Render2dTreeIterative(gfx, init_pos, inv_root.raw, nullptr, &f_render.hdr, nullptr, nullptr,
                              1.0f, 0u, &TestPtrArray::SlowPush, skips);
        if (skips != 1u || f_render.hdr.size != 0) return false;
        if (*reinterpret_cast<const float*>(inv_root.raw + 0x90) != -123.0f) return false;
    }

    struct Scenario {
        bool    has_init_clip;
        bool    want_hit;
        bool    want_overlay;
        uint8_t b_gui_flag;
        float   init_scale;
    };

    const Scenario scenarios[] = {
        { false, true,  true,  0u, 1.0f  },
        { true,  true,  true,  1u, 1.25f },
        { false, false, true,  0u, 0.8f  },
        { true,  true,  false, 0u, 1.0f  },
        { false, false, false, 1u, 1.5f  },
    };

    constexpr size_t kNumNodes = 25u;
    for (const Scenario& sc : scenarios) {
        std::vector<Mock2dNode> fast_nodes(kNumNodes);
        std::vector<Mock2dNode> ref_nodes(kNumNodes);

        auto setup_tree = [&](std::vector<Mock2dNode>& nodes) {
            InitMock2dNode(nodes[0], 12.0f, -8.0f, 0u, 1u, 1.25f, 0u, 1, rect_root, 0u, 0u, nullptr, 0.0f);
            InitMock2dNode(nodes[1], 15.0f, 20.0f, 1u, 1u, 2.0f, 1u, 0, nullptr, 0u, 0u, &dummy_owner_a, 1.0f, 30.0f, 40.0f, 100, 60);
            InitMock2dNode(nodes[2], 99.0f, 99.0f, 0u, 1u, 0.5f, 0u, 0, nullptr, 0u, 0u, &dummy_owner_a, 1.0f);
            InitMock2dNode(nodes[3], 50.0f, 50.0f, 0u, 0u, 0.5f, 0u, 0, nullptr, 0u, 0u, nullptr, 0.0f);
            InitMock2dNode(nodes[4], -10.0f, 5.0f, 1u, 1u, 0.0f, 0u, 1, rect_tight, 0u, 0u, &dummy_owner_b, nan_f, 10.0f, 20.0f, 80, 40);
            InitMock2dNode(nodes[5], 3.0f, 4.0f, 1u, 0u, 0.0f, 1u, 2, nullptr, 0u, 1u, nullptr, 0.0f);
            InitMock2dNode(nodes[6], 1.0f, 2.0f, 1u, 0u, 0.0f, 0u, 1, rect_miss, 1u, 0u, &dummy_owner_a, 1.0f);
            InitMock2dNode(nodes[7], 7.0f, -3.0f, 0u, 1u, 0.0005f, 0u, 0, nullptr, 0u, 0u, nullptr, 0.0f);
            InitMock2dNode(nodes[8], 4.0f, 6.0f, 1u, 0u, 0.0f, 0u, 0, nullptr, 0u, 0u, &dummy_owner_b, 0.0f, 5.0f, 5.0f, 20, 20);
            InitMock2dNode(nodes[9], 8.0f, 9.0f, 1u, 0u, 0.0f, 1u, 2, nullptr, 0u, 0u, &dummy_owner_a, -0.25f, 12.0f, 14.0f, 50, 30);
            InitMock2dNode(nodes[10], 1.0f, 1.0f, 1u, 0u, 0.0f, 0u, 0, nullptr, 0u, 0u, &dummy_owner_a, 1.0f);

            for (size_t k = 11u; k <= 20u; ++k) {
                const bool vis = ((k % 3u) == 0u);
                const float lx = static_cast<float>(k) * 1.5f;
                const float ly = -static_cast<float>(k) * 0.75f;
                InitMock2dNode(nodes[k], lx, ly, vis ? 1u : 0u, 1u,
                               (k == 19u) ? 0.75f : 0.0f,
                               static_cast<uint8_t>(k & 1u),
                               static_cast<int32_t>(k % 3u),
                               rect_tight, 0u, 0u,
                               vis ? &dummy_owner_b : nullptr,
                               ((k & 1u) != 0u) ? 2.0f : 0.0f,
                               5.0f, 6.0f, 40, 30);
            }
            for (size_t k = 21u; k <= 24u; ++k) {
                const bool vis = (k != 22u);
                InitMock2dNode(nodes[k], static_cast<float>(k), -2.0f, vis ? 1u : 0u, 1u,
                               0.0f, 0u, 0, nullptr, 0u, 0u,
                               vis ? &dummy_owner_a : nullptr,
                               (k == 23u) ? nan_f : 0.0f,
                               8.0f, 9.0f, 30, 20);
            }

            LinkMockChildren(nodes[0], {
                &nodes[1], &nodes[2], &nodes[3], &nodes[4], &nodes[5], &nodes[6], &nodes[7],
                nullptr,
                &nodes[11], &nodes[12], &nodes[13], &nodes[14], &nodes[15], &nodes[16],
                &nodes[17], &nodes[18], &nodes[19], &nodes[20]
            });
            LinkMockChildren(nodes[1], { &nodes[8] });
            LinkMockChildren(nodes[3], { &nodes[10] });
            LinkMockChildren(nodes[7], { &nodes[9] });
            LinkMockChildren(nodes[19], { &nodes[21], &nodes[22], &nodes[23], &nodes[24] });
        };

        setup_tree(fast_nodes);
        setup_tree(ref_nodes);

        const float init_pos[2] = { 5.0f, -10.0f };
        const int32_t* const iclip = sc.has_init_clip ? rect_init : nullptr;

        TestPtrArray f_render, f_hit, f_overlay;
        f_render.Init(2);
        f_hit.Init(1);
        f_overlay.Init(1);

        uint64_t leaf_skips = 0u;
        Render2dTreeIterative(
            gfx, init_pos, fast_nodes[0].raw, iclip,
            &f_render.hdr,
            sc.want_hit ? &f_hit.hdr : nullptr,
            sc.want_overlay ? &f_overlay.hdr : nullptr,
            sc.init_scale, sc.b_gui_flag,
            &TestPtrArray::SlowPush,
            leaf_skips);

        std::vector<void*> r_render, r_hit, r_overlay;
        RefRender2dTree3Pass(
            gfx, init_pos, ref_nodes[0].raw, iclip,
            &r_render,
            sc.want_hit ? &r_hit : nullptr,
            sc.want_overlay ? &r_overlay : nullptr,
            sc.init_scale, sc.b_gui_flag);

        if (leaf_skips != 9u) {
            return false;
        }

        auto check_array = [&](const TestPtrArray& fa, const std::vector<void*>& ra) -> bool {
            if (static_cast<size_t>(fa.hdr.size) != ra.size()) return false;
            for (size_t i = 0u; i < ra.size(); ++i) {
                const ptrdiff_t f_idx = reinterpret_cast<Mock2dNode*>(fa.hdr.data[i]) - fast_nodes.data();
                const ptrdiff_t r_idx = reinterpret_cast<Mock2dNode*>(ra[i]) - ref_nodes.data();
                if (f_idx != r_idx) return false;
            }
            return true;
        };

        if (!check_array(f_render, r_render)) return false;
        if (sc.want_hit && !check_array(f_hit, r_hit)) return false;
        if (sc.want_overlay && !check_array(f_overlay, r_overlay)) return false;

        for (size_t i = 0u; i < kNumNodes; ++i) {
            if (std::memcmp(fast_nodes[i].raw + 0x90, ref_nodes[i].raw + 0x90, 4u) != 0) return false;
            if (std::memcmp(fast_nodes[i].raw + 0xA4, ref_nodes[i].raw + 0xA4, 4u) != 0) return false;
            if (std::memcmp(fast_nodes[i].raw + 0xC0, ref_nodes[i].raw + 0xC0, 12u) != 0) return false;
            if (fast_nodes[i].raw[0x155] != ref_nodes[i].raw[0x155]) return false;
            if (std::memcmp(fast_nodes[i].raw + 0x158, ref_nodes[i].raw + 0x158, 16u) != 0) return false;
            if (fast_nodes[i].hit_calls != ref_nodes[i].hit_calls) return false;
            if (fast_nodes[i].hit_calls > 0u) {
                if (std::memcmp(&fast_nodes[i].last_hit_x, &ref_nodes[i].last_hit_x, 4u) != 0) return false;
                if (std::memcmp(&fast_nodes[i].last_hit_y, &ref_nodes[i].last_hit_y, 4u) != 0) return false;
            }
        }
    }

    return true;
}

bool TestDecisionCatBucketIndex() noexcept {
    constexpr uint32_t kTestCatOff = 0x20u;
    constexpr int32_t  kNumCats    = 60;
    constexpr int32_t  kNumDecs    = 640;

    uint8_t fake_cats[kNumCats]{};
    struct FakeDecision {
        uint8_t   pad[kTestCatOff]{};
        uintptr_t cat_ptr = 0u;
        int32_t   id      = 0;
        uint8_t   ok      = 0u;
    };

    std::vector<FakeDecision> dec_objs(static_cast<size_t>(kNumDecs));
    std::vector<uint8_t*>     dec_ptrs(static_cast<size_t>(kNumDecs));

    for (int32_t i = 0; i < kNumDecs; ++i) {
        uintptr_t cat = 0u;
        if (i % 37 != 0) {
            cat = reinterpret_cast<uintptr_t>(&fake_cats[i % 50]);
        }
        dec_objs[static_cast<size_t>(i)].cat_ptr = cat;
        dec_objs[static_cast<size_t>(i)].id      = i;
        dec_objs[static_cast<size_t>(i)].ok      = ((i % 19) == 17) ? 1u : 0u;
        dec_ptrs[static_cast<size_t>(i)]         = reinterpret_cast<uint8_t*>(&dec_objs[static_cast<size_t>(i)]);
    }

    DecisionCatBucketIndex idx_tbl;
    uint8_t fake_mgr = 0u;
    const uint32_t dec_ep1 = 7u;
    const uint32_t sess1   = g_session_epoch.load(std::memory_order_acquire);

    if (!idx_tbl.EnsureBuilt(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, dec_ep1, sess1)) return false;
    if (idx_tbl.EnsureBuilt(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, dec_ep1, sess1)) return false;

    for (int32_t c = -1; c < kNumCats; ++c) {
        const uintptr_t want = (c < 0) ? 0u : reinterpret_cast<uintptr_t>(&fake_cats[c]);

        std::vector<int32_t> ref_checked;
        int32_t ref_hit = -1;
        for (int32_t i = 0; i < kNumDecs; ++i) {
            const auto* d = reinterpret_cast<const FakeDecision*>(dec_ptrs[static_cast<size_t>(i)]);
            if (d->cat_ptr != want) continue;
            ref_checked.push_back(d->id);
            if (d->ok != 0u) {
                ref_hit = d->id;
                break;
            }
        }

        std::vector<int32_t> fast_checked;
        int32_t fast_hit = -1;
        int32_t cur = idx_tbl.FindHead(want);
        const DecisionCatBucketIndex::Node* const nodes = idx_tbl.Nodes();
        while (cur >= 0) {
            const auto* d = reinterpret_cast<const FakeDecision*>(nodes[cur].dec);
            fast_checked.push_back(d->id);
            if (d->ok != 0u) {
                fast_hit = d->id;
                break;
            }
            cur = nodes[cur].next;
        }

        if (fast_hit != ref_hit || fast_checked != ref_checked) {
            return false;
        }
    }

    const uint32_t dec_ep2 = dec_ep1 + 1u;
    if (!idx_tbl.EnsureBuilt(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, dec_ep2, sess1)) return false;
    if (idx_tbl.EnsureBuilt(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, dec_ep2, sess1)) return false;

    std::swap(dec_ptrs[0], dec_ptrs[1]);
    if (!idx_tbl.EnsureBuilt(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, dec_ep2, sess1)) return false;
    if (idx_tbl.EnsureBuilt(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, dec_ep2, sess1)) return false;

    OnRenderAccelSessionReset();
    const uint32_t sess2 = g_session_epoch.load(std::memory_order_acquire);
    if (!idx_tbl.EnsureBuilt(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, dec_ep2, sess2)) return false;

    const uint32_t ep_before = g_dec_mgr_epoch.load(std::memory_order_acquire);
    if (g_dec_mgr_mutating.load(std::memory_order_acquire) != 0u) return false;
    {
        DecMgrMutateGuard mg;
        if (g_dec_mgr_mutating.load(std::memory_order_acquire) != 1u) return false;
        if (g_dec_mgr_epoch.load(std::memory_order_acquire) != ep_before + 1u) return false;
    }
    if (g_dec_mgr_mutating.load(std::memory_order_acquire) != 0u) return false;
    if (g_dec_mgr_epoch.load(std::memory_order_acquire) != ep_before + 2u) return false;
    return true;
}

bool TestLocFindByHash() noexcept {
    std::vector<char> str_pool(65536u, 'x');
    for (size_t i = 0u; i < str_pool.size(); ++i) {
        str_pool[i] = static_cast<char>('A' + (i % 26u));
    }

    std::vector<LocHashEntry> entries;
    entries.reserve(1200u);

    entries.push_back({ 0ULL, 10, 0 });
    entries.push_back({ 0ULL, 20, 0 });
    entries.push_back({ 0x123456789ABCDEF0ULL, 100, 0 });
    entries.push_back({ 0x123456789ABCDEF0ULL, 200, 0 });
    entries.push_back({ 0x123456789ABCDEF0ULL, 300, 0 });
    entries.push_back({ UINT64_MAX, 500, 0 });
    entries.push_back({ UINT64_MAX, 600, 0 });

    uint64_t rng = 0x5A17C0FFEE123456ULL;
    for (int32_t i = 0; i < 1000; ++i) {
        rng ^= rng >> 12u;
        rng ^= rng << 25u;
        rng ^= rng >> 27u;
        const uint64_t h = rng * 0x2545F4914F6CDD1DULL;
        const int32_t off = 1000 + i * 17;
        entries.push_back({ h, off, 0 });
    }

    constexpr uint64_t kFibInv = 0xF1DE83E19937733DULL;
    const uint64_t target_bucket = 0x555ULL << 52u;
    std::vector<uint64_t> colliding_keys;
    for (uint64_t k = 0u; k < 16u; ++k) {
        const uint64_t desired_prod = target_bucket | (k * 0x10001ULL + 7ULL);
        const uint64_t h = desired_prod * kFibInv;
        colliding_keys.push_back(h);
        if (k < 12u) {
            entries.push_back({ h, 20000 + static_cast<int32_t>(k) * 31, 0 });
        }
    }

    std::stable_sort(entries.begin(), entries.end(),
                     [](const LocHashEntry& a, const LocHashEntry& b) noexcept {
                         return a.hash64 < b.hash64;
                     });

    uint8_t loc_mgr[0x40]{};
    *reinterpret_cast<const char**>(loc_mgr + 0x20) = str_pool.data();
    const uint8_t* loc_mgr_ptr = loc_mgr;

    uint8_t lang_obj[0x40]{};
    *reinterpret_cast<const LocHashEntry**>(lang_obj + 0x20) = entries.data();
    *reinterpret_cast<int32_t*>(lang_obj + 0x2C)             = static_cast<int32_t>(entries.size());

    auto ref_find = [&](const uint8_t* obj, uint64_t h) noexcept -> const char* {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(obj + 0x2C);
        if (cnt <= 0) return nullptr;
        const LocHashEntry* const beg = *reinterpret_cast<const LocHashEntry* const*>(obj + 0x20);
        const LocHashEntry* const end = beg + cnt;
        const LocHashEntry* const it = std::lower_bound(
            beg, end, h, [](const LocHashEntry& e, uint64_t val) noexcept {
                return e.hash64 < val;
            });
        if (it == end || it->hash64 != h) return nullptr;
        return str_pool.data() + static_cast<ptrdiff_t>(it->off);
    };

    LocHashTableCache cache;
    std::atomic<uint32_t> mutating{0u};
    std::atomic<uint32_t> epoch{1u};
    const uint32_t sess = 1u;

    for (const LocHashEntry& e : entries) {
        bool handled = false;
        const char* const fast = LocFindByHashFast(
            lang_obj, e.hash64, cache, &loc_mgr_ptr, 0x20u, mutating, epoch, sess, ref_find, handled, 1u);
        const char* const ref = ref_find(lang_obj, e.hash64);
        if (!handled || fast != ref) {
            return false;
        }
    }

    for (size_t k = 12u; k < colliding_keys.size(); ++k) {
        bool handled = false;
        const char* const fast = LocFindByHashFast(
            lang_obj, colliding_keys[k], cache, &loc_mgr_ptr, 0x20u, mutating, epoch, sess, ref_find, handled, 1u);
        const char* const ref = ref_find(lang_obj, colliding_keys[k]);
        if (!handled || fast != nullptr || ref != nullptr) {
            return false;
        }
    }
    for (uint64_t m = 1u; m <= 200u; ++m) {
        const uint64_t miss_h = m * 0x100000001B3ULL + 3ULL;
        bool handled = false;
        const char* const fast = LocFindByHashFast(
            lang_obj, miss_h, cache, &loc_mgr_ptr, 0x20u, mutating, epoch, sess, ref_find, handled, 1u);
        const char* const ref = ref_find(lang_obj, miss_h);
        if (!handled || fast != ref) {
            return false;
        }
    }

    mutating.store(1u, std::memory_order_release);
    {
        bool handled = true;
        const char* const fast = LocFindByHashFast(
            lang_obj, 0x123456789ABCDEF0ULL, cache, &loc_mgr_ptr, 0x20u, mutating, epoch, sess, ref_find, handled, 1u);
        if (handled || fast != str_pool.data() + 100) {
            return false;
        }
    }

    for (LocHashEntry& e : entries) {
        if (e.hash64 == 0x123456789ABCDEF0ULL) {
            e.off = 4444;
            break;
        }
    }
    epoch.fetch_add(1u, std::memory_order_release);
    mutating.store(0u, std::memory_order_release);

    {
        bool handled = false;
        const char* const fast = LocFindByHashFast(
            lang_obj, 0x123456789ABCDEF0ULL, cache, &loc_mgr_ptr, 0x20u, mutating, epoch, sess, ref_find, handled, 1u);
        if (!handled || fast != str_pool.data() + 4444) {
            return false;
        }
    }

    uint8_t empty_lang[0x40]{};
    {
        bool handled = false;
        const char* const fast = LocFindByHashFast(
            empty_lang, 0ULL, cache, &loc_mgr_ptr, 0x20u, mutating, epoch, sess, ref_find, handled, 1u);
        if (!handled || fast != nullptr) {
            return false;
        }
    }

    {
        LocHashTableCache startup_cache;
        std::atomic<uint32_t> s_mut{0u};
        std::atomic<uint32_t> s_ep{1u};
        for (uint32_t step = 0u; step < 50u; ++step) {
            s_ep.fetch_add(1u, std::memory_order_acq_rel);
            bool handled = true;
            const char* const r = LocFindByHashFast(
                lang_obj, 0x123456789ABCDEF0ULL, startup_cache, &loc_mgr_ptr, 0x20u, s_mut, s_ep, 0u, ref_find, handled, 64u);
            if (handled || r != str_pool.data() + 4444) {
                return false;
            }
        }
        bool built_hit = false;
        for (uint32_t k = 0u; k < 66u; ++k) {
            bool handled = false;
            const char* const r = LocFindByHashFast(
                lang_obj, 0x123456789ABCDEF0ULL, startup_cache, &loc_mgr_ptr, 0x20u, s_mut, s_ep, 0u, ref_find, handled, 64u);
            if (r != str_pool.data() + 4444) return false;
            if (handled) built_hit = true;
        }
        if (!built_hit) return false;
    }

    {
        LocHashTableCache dual_cache;
        std::atomic<uint32_t> d_mut{0u};
        std::atomic<uint32_t> d_ep{1u};
        uint8_t lang_obj2[0x40]{};
        *reinterpret_cast<const LocHashEntry**>(lang_obj2 + 0x20) = entries.data();
        *reinterpret_cast<int32_t*>(lang_obj2 + 0x2C)             = static_cast<int32_t>(entries.size());

        bool hit_a = false, hit_b = false;
        for (uint32_t k = 0u; k < 70u; ++k) {
            bool ha = false, hb = false;
            const char* const ra = LocFindByHashFast(
                lang_obj, 0x123456789ABCDEF0ULL, dual_cache, &loc_mgr_ptr, 0x20u, d_mut, d_ep, 0u, ref_find, ha, 64u);
            const char* const rb = LocFindByHashFast(
                lang_obj2, 0x123456789ABCDEF0ULL, dual_cache, &loc_mgr_ptr, 0x20u, d_mut, d_ep, 0u, ref_find, hb, 64u);
            if (ra != str_pool.data() + 4444 || rb != str_pool.data() + 4444) return false;
            if (ha) hit_a = true;
            if (hb) hit_b = true;
        }
        if (!hit_a || !hit_b) return false;
    }

    return true;
}

bool TestGatherOverlayGuiObjs() noexcept {
    struct MockGuiObj {
        uint8_t raw[0x80]{};
    };
    struct Mock2dObj {
        uint8_t raw[0x158]{};
    };

    const int32_t sizes[] = { 0, 1, 2, 5, 6, 7, 13, 64 };
    for (int32_t n : sizes) {
        std::vector<MockGuiObj> gui_objs(static_cast<size_t>(n > 0 ? n : 1));
        std::vector<Mock2dObj>  nodes(static_cast<size_t>(n > 0 ? n : 1));
        std::vector<uint8_t*>   ptrs(static_cast<size_t>(n > 0 ? n : 1), nullptr);

        for (int32_t i = 0; i < n; ++i) {
            if ((i % 7) == 0) {
                *reinterpret_cast<uint8_t**>(nodes[static_cast<size_t>(i)].raw + 0x148) = nullptr;
            } else {
                gui_objs[static_cast<size_t>(i)].raw[0x74] = static_cast<uint8_t>((i * 3) & 0xFF);
                gui_objs[static_cast<size_t>(i)].raw[0x75] = static_cast<uint8_t>((i * 5) & 0xFF);
                *reinterpret_cast<uint8_t**>(nodes[static_cast<size_t>(i)].raw + 0x148) =
                    gui_objs[static_cast<size_t>(i)].raw;
            }
            ptrs[static_cast<size_t>(i)] = nodes[static_cast<size_t>(i)].raw;
        }

        uint8_t self[0x80]{};
        *reinterpret_cast<uint8_t***>(self + 0x68) = ptrs.data();
        *reinterpret_cast<int32_t*>(self + 0x74)   = n;

        std::vector<void*> ref_out(static_cast<size_t>(n > 0 ? n : 1), nullptr);
        int32_t ref_cnt = 0;
        for (int32_t i = n - 1; i >= 0; --i) {
            uint8_t* const g = *reinterpret_cast<uint8_t**>(ptrs[static_cast<size_t>(i)] + 0x148);
            if (!g) continue;
            if ((g[0x75] & 0x08u) == 0u) continue;
            if ((g[0x74] & 0x04u) == 0u) continue;
            if ((g[0x75] & 0x04u) != 0u) continue;
            ref_out[static_cast<size_t>(ref_cnt++)] = g;
        }

        std::vector<void*> fast_out(static_cast<size_t>(n > 0 ? n : 1), nullptr);
        const int32_t fast_cnt = GatherOverlayGuiObjsFast(self, fast_out.data());
        if (fast_cnt != ref_cnt) return false;
        for (int32_t i = 0; i < ref_cnt; ++i) {
            if (fast_out[static_cast<size_t>(i)] != ref_out[static_cast<size_t>(i)]) {
                return false;
            }
        }
    }
    return true;
}

using FnFindBoneByName      = int32_t(__fastcall*)(const uint8_t* skel, const char* name);
using FnFindLocatorOrBone   = uint8_t(__fastcall*)(const uint8_t* mesh_type, const char* name,
                                                   int32_t* out_bone, int32_t* out_loc);
using FnEntityQuadTreeUpd   = void(__fastcall*)(int32_t node_idx, int32_t depth, const uint8_t* tree,
                                                uint8_t visible, void* sys, double dt,
                                                const uint8_t* cam, int32_t render_mask);

FnFindBoneByName    g_orig_find_bone_by_name    = nullptr;
FnFindLocatorOrBone g_orig_find_locator_or_bone = nullptr;
FnEntityQuadTreeUpd g_orig_entity_quadtree_upd  = nullptr;

__forceinline uint32_t Fnv1a32Att(const char* s, size_t n) noexcept {
    uint32_t h = 0x811C9DC5u;
    for (size_t i = 0u; i < n; ++i) {
        h = (h ^ static_cast<uint8_t>(s[i])) * 0x01000193u;
    }
    return h;
}

__forceinline uint32_t MixPtrU32(const void* p) noexcept {
    const uint64_t v = reinterpret_cast<uintptr_t>(p) * 0x9E3779B97F4A7C15ULL;
    return static_cast<uint32_t>(v ^ (v >> 32u));
}

__forceinline uint64_t ReadU64Unaligned(const void* p) noexcept {
    uint64_t v = 0ULL;
    std::memcpy(&v, p, 8u);
    return v;
}

__forceinline bool MsvcStdStrEquals(const uint8_t* std_str, const char* key, size_t key_len) noexcept {
    const uint64_t slen = *reinterpret_cast<const uint64_t*>(std_str + 0x10);
    if (slen != static_cast<uint64_t>(key_len)) return false;
    if (key_len == 0u) return true;
    const uint64_t scap = *reinterpret_cast<const uint64_t*>(std_str + 0x18);
    const char* const sptr = (scap > 0xFu)
        ? *reinterpret_cast<const char* const*>(std_str)
        : reinterpret_cast<const char*>(std_str);
    return sptr != nullptr && std::memcmp(sptr, key, key_len) == 0;
}

__forceinline uint64_t StdStrFingerprint(const uint8_t* std_str) noexcept {
    const uint64_t slen = *reinterpret_cast<const uint64_t*>(std_str + 0x10);
    const uint64_t scap = *reinterpret_cast<const uint64_t*>(std_str + 0x18);
    const char* const sptr = (scap > 0xFu)
        ? *reinterpret_cast<const char* const*>(std_str)
        : reinterpret_cast<const char*>(std_str);
    uint64_t w = 0ULL;
    if (sptr && slen > 0ULL) {
        const size_t n = (slen < 8ULL) ? static_cast<size_t>(slen) : 8u;
        std::memcpy(&w, sptr, n);
    }
    return w ^ (slen * 0x9E3779B97F4A7C15ULL);
}

constexpr uint32_t kAttCacheSlots = 256u;
constexpr uint32_t kAttCacheMask  = kAttCacheSlots - 1u;

struct BoneCacheEntry {
    const uint8_t* skel          = nullptr;
    const char*    base          = nullptr;
    uint64_t       first_q       = 0ULL;
    uint64_t       last_q        = 0ULL;
    uint32_t       session_epoch = 0u;
    uint32_t       name_hash     = 0u;
    int32_t        count         = -1;
    int32_t        result        = -1;
    uint16_t       name_len      = 0u;
    char           name_copy[32]{};
};

struct LocatorCacheEntry {
    const uint8_t* mesh_type     = nullptr;
    const uint8_t* loc_data      = nullptr;
    const uint8_t* skel_ptr      = nullptr;
    const char*    skel_base     = nullptr;
    uint64_t       loc_fp0       = 0ULL;
    uint64_t       loc_fp_last   = 0ULL;
    uint64_t       skel_fp0      = 0ULL;
    uint64_t       skel_fp_last  = 0ULL;
    uint32_t       session_epoch = 0u;
    uint32_t       name_hash     = 0u;
    int32_t        loc_cnt       = -1;
    int32_t        skel_cnt      = -1;
    int32_t        out_bone      = -1;
    int32_t        out_loc       = -1;
    uint16_t       name_len      = 0u;
    char           name_copy[48]{};
};

template <typename T, size_t kCount>
struct TlsArrayBox {
    T* ptr = nullptr;
    TlsArrayBox() noexcept = default;
    ~TlsArrayBox() noexcept { delete[] ptr; }
    T* Get() noexcept {
        if (!ptr) {
            ptr = new (std::nothrow) T[kCount]{};
        }
        return ptr;
    }
    TlsArrayBox(const TlsArrayBox&) = delete;
    TlsArrayBox& operator=(const TlsArrayBox&) = delete;
};

thread_local TlsArrayBox<BoneCacheEntry, kAttCacheSlots>    t_bone_cache;
thread_local TlsArrayBox<LocatorCacheEntry, kAttCacheSlots> t_loc_cache;
thread_local uint32_t                                       t_att_hit_batch = 0u;

__forceinline void RecordAttHit() noexcept {
    if ((++t_att_hit_batch & 63u) == 0u) {
        AddStatField(&RenderStatShard::att_node_hit, 64u);
    }
}

int32_t FindBoneByNameFast(const uint8_t* skel, const char* name, size_t len, uint32_t nhash) noexcept {
    if (!skel || !name) return -1;
    const int32_t count = *reinterpret_cast<const int32_t*>(skel);
    if (count <= 0) return -1;
    const char* const base = *reinterpret_cast<const char* const*>(skel + 0x10);
    if (!base) return -1;

    if (len >= 32u) {
        return g_orig_find_bone_by_name ? g_orig_find_bone_by_name(skel, name) : -1;
    }

    const uint32_t cur_sess = g_session_epoch.load(std::memory_order_acquire);
    BoneCacheEntry* const cache_arr = t_bone_cache.Get();
    BoneCacheEntry* const e = cache_arr ? &cache_arr[(MixPtrU32(skel) ^ nhash) & kAttCacheMask] : nullptr;

    if (e &&
        e->session_epoch == cur_sess &&
        e->skel == skel &&
        e->base == base &&
        e->count == count &&
        e->name_hash == nhash &&
        e->name_len == static_cast<uint16_t>(len)) {
        if (e->result >= 0 && e->result < count) {
            if (std::memcmp(base + static_cast<size_t>(e->result) * 0x20u, name, len + 1u) == 0) {
                RecordAttHit();
                return e->result;
            }
        } else if (e->result == -1) {
            const uint64_t fq = ReadU64Unaligned(base);
            const uint64_t lq = ReadU64Unaligned(base + static_cast<size_t>(count - 1) * 0x20u);
            if (e->first_q == fq && e->last_q == lq &&
                (len == 0u || std::memcmp(e->name_copy, name, len) == 0)) {
                RecordAttHit();
                return -1;
            }
        }
    }

    const char c0 = name[0];
    int32_t found = -1;
    for (int32_t i = 0; i < count; ++i) {
        const char* const slot = base + static_cast<size_t>(i) * 0x20u;
        if (slot[0] == c0 && std::memcmp(slot, name, len + 1u) == 0) {
            found = i;
            break;
        }
    }

    if (e) {
        e->skel          = skel;
        e->base          = base;
        e->first_q       = ReadU64Unaligned(base);
        e->last_q        = ReadU64Unaligned(base + static_cast<size_t>(count - 1) * 0x20u);
        e->session_epoch = cur_sess;
        e->name_hash     = nhash;
        e->count         = count;
        e->result        = found;
        e->name_len      = static_cast<uint16_t>(len);
        if (len > 0u) std::memcpy(e->name_copy, name, len);
    }
    return found;
}

int32_t __fastcall DetourFindBoneByName(const uint8_t* skel, const char* name) noexcept {
    if (!skel || !name) return -1;
    const int32_t count = *reinterpret_cast<const int32_t*>(skel);
    if (count <= 0) return -1;
    const size_t len = std::strlen(name);
    return FindBoneByNameFast(skel, name, len, Fnv1a32Att(name, len));
}

uint8_t __fastcall DetourFindLocatorOrBone(const uint8_t* mesh_type,
                                           const char* name,
                                           int32_t* out_bone,
                                           int32_t* out_loc) noexcept {
    *out_bone = -1;
    *out_loc  = -1;
    if (!mesh_type || !name) {
        return 0u;
    }

    const size_t len        = std::strlen(name);
    const uint32_t nhash    = Fnv1a32Att(name, len);
    const int32_t loc_cnt   = *reinterpret_cast<const int32_t*>(mesh_type + 0xFC);
    const uint8_t* loc_data = (loc_cnt > 0) ? *reinterpret_cast<const uint8_t* const*>(mesh_type + 0xF0) : nullptr;
    const uint8_t* skel_ptr = *reinterpret_cast<const uint8_t* const*>(mesh_type + 0x40);
    const int32_t skel_cnt  = skel_ptr ? *reinterpret_cast<const int32_t*>(skel_ptr) : 0;
    const char* skel_base   = (skel_ptr && skel_cnt > 0) ? *reinterpret_cast<const char* const*>(skel_ptr + 0x10) : nullptr;

    const uint32_t cur_sess = g_session_epoch.load(std::memory_order_acquire);
    LocatorCacheEntry* const loc_arr = t_loc_cache.Get();
    LocatorCacheEntry* const e = loc_arr ? &loc_arr[(MixPtrU32(mesh_type) ^ nhash) & kAttCacheMask] : nullptr;

    if (e &&
        e->session_epoch == cur_sess &&
        e->mesh_type == mesh_type &&
        e->loc_data == loc_data &&
        e->loc_cnt == loc_cnt &&
        e->skel_ptr == skel_ptr &&
        e->skel_base == skel_base &&
        e->skel_cnt == skel_cnt &&
        e->name_hash == nhash &&
        e->name_len == static_cast<uint16_t>(len)) {
        if (e->out_loc >= 0 && loc_data && e->out_loc < loc_cnt) {
            if (MsvcStdStrEquals(loc_data + static_cast<size_t>(e->out_loc) * 0x70u, name, len)) {
                *out_loc = e->out_loc;
                RecordAttHit();
                return 1u;
            }
        } else if (e->out_bone >= 0 && skel_base && e->out_bone < skel_cnt && len < 32u) {
            const uint64_t lfp0 = (loc_data && loc_cnt > 0) ? StdStrFingerprint(loc_data) : 0ULL;
            const uint64_t lfpl = (loc_data && loc_cnt > 0) ? StdStrFingerprint(loc_data + static_cast<size_t>(loc_cnt - 1) * 0x70u) : 0ULL;
            if (e->loc_fp0 == lfp0 && e->loc_fp_last == lfpl &&
                std::memcmp(skel_base + static_cast<size_t>(e->out_bone) * 0x20u, name, len + 1u) == 0) {
                *out_bone = e->out_bone;
                RecordAttHit();
                return 1u;
            }
        } else if (e->out_loc == -1 && e->out_bone == -1 && len <= sizeof(e->name_copy)) {
            const uint64_t lfp0  = (loc_data && loc_cnt > 0) ? StdStrFingerprint(loc_data) : 0ULL;
            const uint64_t lfpl  = (loc_data && loc_cnt > 0) ? StdStrFingerprint(loc_data + static_cast<size_t>(loc_cnt - 1) * 0x70u) : 0ULL;
            const uint64_t sfp0  = (skel_base && skel_cnt > 0) ? ReadU64Unaligned(skel_base) : 0ULL;
            const uint64_t sfpl  = (skel_base && skel_cnt > 0) ? ReadU64Unaligned(skel_base + static_cast<size_t>(skel_cnt - 1) * 0x20u) : 0ULL;
            if (e->loc_fp0 == lfp0 && e->loc_fp_last == lfpl &&
                e->skel_fp0 == sfp0 && e->skel_fp_last == sfpl &&
                (len == 0u || std::memcmp(e->name_copy, name, len) == 0)) {
                RecordAttHit();
                return 0u;
            }
        }
    }

    int32_t found_loc  = -1;
    int32_t found_bone = -1;
    if (loc_cnt > 0 && loc_data) {
        for (int32_t i = 0; i < loc_cnt; ++i) {
            if (MsvcStdStrEquals(loc_data + static_cast<size_t>(i) * 0x70u, name, len)) {
                found_loc = i;
                break;
            }
        }
    }
    if (found_loc < 0 && skel_ptr) {
        if (len >= 32u && !g_orig_find_bone_by_name && g_orig_find_locator_or_bone) {
            return g_orig_find_locator_or_bone(mesh_type, name, out_bone, out_loc);
        }
        found_bone = FindBoneByNameFast(skel_ptr, name, len, nhash);
    }

    if (e) {
        e->mesh_type     = mesh_type;
        e->loc_data      = loc_data;
        e->skel_ptr      = skel_ptr;
        e->skel_base     = skel_base;
        e->loc_fp0       = (loc_data && loc_cnt > 0) ? StdStrFingerprint(loc_data) : 0ULL;
        e->loc_fp_last   = (loc_data && loc_cnt > 0) ? StdStrFingerprint(loc_data + static_cast<size_t>(loc_cnt - 1) * 0x70u) : 0ULL;
        e->skel_fp0      = (skel_base && skel_cnt > 0) ? ReadU64Unaligned(skel_base) : 0ULL;
        e->skel_fp_last  = (skel_base && skel_cnt > 0) ? ReadU64Unaligned(skel_base + static_cast<size_t>(skel_cnt - 1) * 0x20u) : 0ULL;
        e->session_epoch = cur_sess;
        e->name_hash     = nhash;
        e->loc_cnt       = loc_cnt;
        e->skel_cnt      = skel_cnt;
        e->out_bone      = found_bone;
        e->out_loc       = found_loc;
        e->name_len      = static_cast<uint16_t>(len);
        if (len > 0u && len <= sizeof(e->name_copy)) {
            std::memcpy(e->name_copy, name, len);
        }
    }

    if (found_loc >= 0) {
        *out_loc = found_loc;
        return 1u;
    }
    if (found_bone >= 0) {
        *out_bone = found_bone;
        return 1u;
    }
    return 0u;
}

__forceinline uint8_t EvalQuadTreeNodeVisible(const float* aabb, const uint8_t* cam,
                                              int32_t depth, uint8_t parent_vis) noexcept {
    if (parent_vis != 0u) {
        if (!cam) return 1u;
        bool inside = true;
        const float* plane = reinterpret_cast<const float*>(cam + 0x1B8);
        for (int k = 0; k < 4; ++k, plane += 4) {
            const float px = plane[0];
            const float py = plane[1];
            const float pz = plane[2];
            const float vx = (px > 0.0f) ? aabb[0] : aabb[3];
            const float vy = (py > 0.0f) ? aabb[1] : aabb[4];
            const float vz = (pz > 0.0f) ? aabb[2] : aabb[5];
            const float d  = (py * vy + px * vx) + pz * vz + plane[3];
            if (d > 0.0f) {
                inside = false;
                break;
            }
        }
        if (inside) return 1u;
    }
    return (depth == 0) ? 1u : 0u;
}

struct HoistedFrustumSse2 {
    __m128 px;
    __m128 py;
    __m128 pz;
    __m128 pw;
    __m128 mx;
    __m128 my;
    __m128 mz;
    bool   valid = false;

    void Load(const uint8_t* cam) noexcept {
        if (!cam) {
            valid = false;
            return;
        }
        const float* const p = reinterpret_cast<const float*>(cam + 0x1B8);
        __m128 r0 = _mm_loadu_ps(p + 0);
        __m128 r1 = _mm_loadu_ps(p + 4);
        __m128 r2 = _mm_loadu_ps(p + 8);
        __m128 r3 = _mm_loadu_ps(p + 12);
        _MM_TRANSPOSE4_PS(r0, r1, r2, r3);
        px = r0;
        py = r1;
        pz = r2;
        pw = r3;
        const __m128 zero = _mm_setzero_ps();
        mx = _mm_cmpgt_ps(px, zero);
        my = _mm_cmpgt_ps(py, zero);
        mz = _mm_cmpgt_ps(pz, zero);
        valid = true;
    }

    __forceinline uint8_t EvalNodeVisible(const float* aabb, int32_t depth, uint8_t parent_vis) const noexcept {
        if (parent_vis != 0u) {
            if (!valid) return 1u;
            const __m128 minx = _mm_set1_ps(aabb[0]);
            const __m128 miny = _mm_set1_ps(aabb[1]);
            const __m128 minz = _mm_set1_ps(aabb[2]);
            const __m128 maxx = _mm_set1_ps(aabb[3]);
            const __m128 maxy = _mm_set1_ps(aabb[4]);
            const __m128 maxz = _mm_set1_ps(aabb[5]);

            const __m128 vx = _mm_or_ps(_mm_and_ps(mx, minx), _mm_andnot_ps(mx, maxx));
            const __m128 vy = _mm_or_ps(_mm_and_ps(my, miny), _mm_andnot_ps(my, maxy));
            const __m128 vz = _mm_or_ps(_mm_and_ps(mz, minz), _mm_andnot_ps(mz, maxz));

            // Exact IEEE-754 order matching scalar: ((py * vy + px * vx) + pz * vz) + plane[3]
            const __m128 sum_yx = _mm_add_ps(_mm_mul_ps(py, vy), _mm_mul_ps(px, vx));
            const __m128 sum_z  = _mm_add_ps(sum_yx, _mm_mul_ps(pz, vz));
            const __m128 d      = _mm_add_ps(sum_z, pw);
            const __m128 out    = _mm_cmpgt_ps(d, _mm_setzero_ps());
            if (_mm_movemask_ps(out) == 0) {
                return 1u;
            }
        }
        return (depth == 0) ? 1u : 0u;
    }
};

thread_local uint32_t t_qt_calls_batch = 0u;

void __fastcall DetourEntityQuadTreeUpdate(int32_t node_idx,
                                           int32_t depth,
                                           const uint8_t* tree,
                                           uint8_t visible,
                                           void* sys,
                                           double dt,
                                           const uint8_t* cam,
                                           int32_t render_mask) noexcept {
    if ((t_qt_calls_batch & 255u) == 0u) {
        AddStatField(&RenderStatShard::quadtree_calls, (t_qt_calls_batch == 0u) ? 1u : 256u);
    }
    ++t_qt_calls_batch;

    if (!tree || node_idx < 0 || depth < 0) {
        g_orig_entity_quadtree_upd(node_idx, depth, tree, visible, sys, dt, cam, render_mask);
        return;
    }

    const uint32_t max_depth = *reinterpret_cast<const uint32_t*>(tree);
    if (max_depth == 0u || max_depth > 12u || static_cast<uint32_t>(depth) >= max_depth) {
        g_orig_entity_quadtree_upd(node_idx, depth, tree, visible, sys, dt, cam, render_mask);
        return;
    }

    const uint8_t* const nodes_base = *reinterpret_cast<const uint8_t* const*>(tree + 0x10);
    const uint32_t max_nodes = ((1u << (2u * max_depth)) - 1u) / 3u;
    if (!nodes_base || static_cast<uint32_t>(node_idx) >= max_nodes) {
        g_orig_entity_quadtree_upd(node_idx, depth, tree, visible, sys, dt, cam, render_mask);
        return;
    }

    const uint8_t* const root_node = nodes_base + static_cast<int64_t>(node_idx) * 0x30;
    if (*reinterpret_cast<const int32_t*>(root_node + 0x24) > 0) {
        g_orig_entity_quadtree_upd(node_idx, depth, tree, visible, sys, dt, cam, render_mask);
        return;
    }

    static thread_local uint32_t tl_qt_skip = 0u;
    if (static_cast<uint32_t>(depth) + 1u >= max_depth) {
        if ((++tl_qt_skip & 255u) == 0u) {
            AddStatField(&RenderStatShard::quadtree_empty_skip, 256u);
        }
        return;
    }

    HoistedFrustumSse2 frustum;
    frustum.Load(cam);

    struct QtFrame {
        int32_t node_idx;
        int32_t depth;
        uint8_t visible;
    };
    constexpr uint32_t kQtStackCap = 64u; // 4-ary DFS for max_depth <= 12 needs at most 3*12 + 1 = 37 entries
    QtFrame stack[kQtStackCap];
    uint32_t sp = 0u;
    stack[sp++] = { node_idx, depth, visible };

    while (sp > 0u) {
        const QtFrame cur = stack[--sp];
        const uint8_t* const node = nodes_base + static_cast<int64_t>(cur.node_idx) * 0x30;
        if (*reinterpret_cast<const int32_t*>(node + 0x24) > 0) {
            g_orig_entity_quadtree_upd(cur.node_idx, cur.depth, tree, cur.visible, sys, dt, cam, render_mask);
            continue;
        }
        const uint32_t next_depth = static_cast<uint32_t>(cur.depth) + 1u;
        if (next_depth >= max_depth) {
            if ((++tl_qt_skip & 255u) == 0u) {
                AddStatField(&RenderStatShard::quadtree_empty_skip, 256u);
            }
            continue;
        }
        const uint8_t child_vis = frustum.EvalNodeVisible(
            reinterpret_cast<const float*>(node), cur.depth, cur.visible);
        const uint32_t base_child = static_cast<uint32_t>(cur.node_idx) * 4u + 1u;
        const bool child_is_leaf = (next_depth + 1u >= max_depth);

        // Push in reverse order (k = 3..0) so LIFO stack pops in exact vanilla order (0..3).
        for (int32_t k = 3; k >= 0; --k) {
            const uint32_t cu = base_child + static_cast<uint32_t>(k);
            if (cu >= max_nodes) {
                continue;
            }
            const int32_t c = static_cast<int32_t>(cu);
            if (child_is_leaf &&
                *reinterpret_cast<const int32_t*>(nodes_base + static_cast<int64_t>(c) * 0x30 + 0x24) <= 0) {
                if ((++tl_qt_skip & 255u) == 0u) {
                    AddStatField(&RenderStatShard::quadtree_empty_skip, 256u);
                }
                continue;
            }
            if (sp < kQtStackCap) {
                stack[sp++] = { c, cur.depth + 1, child_vis };
            } else {
                g_orig_entity_quadtree_upd(c, cur.depth + 1, tree, child_vis, sys, dt, cam, render_mask);
            }
        }
    }
}

bool TestAttachmentNodeLookupCache() noexcept {
    auto make_loc = [](uint8_t* dst, const char* s) {
        std::memset(dst, 0, 0x70);
        const size_t n = std::strlen(s);
        if (n <= 15u) {
            std::memcpy(dst, s, n + 1u);
            *reinterpret_cast<uint64_t*>(dst + 0x10) = static_cast<uint64_t>(n);
            *reinterpret_cast<uint64_t*>(dst + 0x18) = 15ULL;
        } else {
            *reinterpret_cast<const char**>(dst)     = s;
            *reinterpret_cast<uint64_t*>(dst + 0x10) = static_cast<uint64_t>(n);
            *reinterpret_cast<uint64_t*>(dst + 0x18) = 31ULL;
        }
    };

    const char* const kLongLoc = "gun_muzzle_attachment_node_01";
    alignas(16) uint8_t locs[3 * 0x70]{};
    make_loc(locs + 0 * 0x70, "root_loc");
    make_loc(locs + 1 * 0x70, kLongLoc);
    make_loc(locs + 2 * 0x70, "exhaust");

    alignas(16) char bones[3 * 0x20]{};
    std::memcpy(bones + 0 * 0x20, "Root_Bone", 10u);
    std::memcpy(bones + 1 * 0x20, "Turret_Joint", 13u);
    std::memcpy(bones + 2 * 0x20, "Barrel_End", 11u);

    alignas(8) uint8_t skel[0x20]{};
    *reinterpret_cast<int32_t*>(skel + 0x00)     = 3;
    *reinterpret_cast<const char**>(skel + 0x10) = bones;

    alignas(8) uint8_t mesh[0x110]{};
    *reinterpret_cast<uint8_t**>(mesh + 0x40) = skel;
    *reinterpret_cast<uint8_t**>(mesh + 0xF0) = locs;
    *reinterpret_cast<int32_t*>(mesh + 0xFC)  = 3;

    int32_t bone = 99, loc = 99;
    if (DetourFindLocatorOrBone(mesh, kLongLoc, &bone, &loc) != 1u || bone != -1 || loc != 1) return false;
    if (DetourFindLocatorOrBone(mesh, kLongLoc, &bone, &loc) != 1u || bone != -1 || loc != 1) return false;
    if (DetourFindLocatorOrBone(mesh, "Turret_Joint", &bone, &loc) != 1u || bone != 1 || loc != -1) return false;
    if (DetourFindLocatorOrBone(mesh, "Turret_Joint", &bone, &loc) != 1u || bone != 1 || loc != -1) return false;
    // E-BUG-22: renaming a locator to match a cached bone name must invalidate the bone hit and return the locator
    make_loc(locs + 0 * 0x70, "Turret_Joint");
    if (DetourFindLocatorOrBone(mesh, "Turret_Joint", &bone, &loc) != 1u || bone != -1 || loc != 0) return false;
    make_loc(locs + 0 * 0x70, "root_loc");
    if (DetourFindLocatorOrBone(mesh, "nonexistent_node", &bone, &loc) != 0u || bone != -1 || loc != -1) return false;
    if (DetourFindLocatorOrBone(mesh, "nonexistent_node", &bone, &loc) != 0u || bone != -1 || loc != -1) return false;
    make_loc(locs + 1 * 0x70, "renamed_loc");
    make_loc(locs + 2 * 0x70, kLongLoc);
    if (DetourFindLocatorOrBone(mesh, kLongLoc, &bone, &loc) != 1u || bone != -1 || loc != 2) return false;
    // E-BUG-22: len >= 32 without FindBoneByName hook must fall back to g_orig_find_locator_or_bone
    {
        const auto saved_orig_loc  = g_orig_find_locator_or_bone;
        const auto saved_orig_bone = g_orig_find_bone_by_name;
        g_orig_find_bone_by_name = nullptr;
        g_orig_find_locator_or_bone = +[](const uint8_t*, const char*, int32_t* ob, int32_t* ol) noexcept -> uint8_t {
            *ob = 7; *ol = -1; return 1u;
        };
        const uint8_t r = DetourFindLocatorOrBone(mesh, "very_long_bone_name_exceeding_32_characters_here", &bone, &loc);
        g_orig_find_locator_or_bone = saved_orig_loc;
        g_orig_find_bone_by_name    = saved_orig_bone;
        if (r != 1u || bone != 7 || loc != -1) return false;
    }
    if (DetourFindBoneByName(skel, "Barrel_End") != 2) return false;
    if (DetourFindBoneByName(skel, "Barrel_End") != 2) return false;
    std::memcpy(bones + 2 * 0x20, "Other_Bone", 11u);
    if (DetourFindBoneByName(skel, "Barrel_End") != -1) return false;
    return true;
}

bool TestEntityQuadTreeEmptyBypass() noexcept {
    static uint32_t s_orig_calls = 0u;
    static int32_t  s_seen_nodes[8]{};
    s_orig_calls = 0u;
    const auto saved = g_orig_entity_quadtree_upd;
    g_orig_entity_quadtree_upd = +[](int32_t idx, int32_t, const uint8_t*, uint8_t, void*, double, const uint8_t*, int32_t) noexcept {
        if (s_orig_calls < 8u) s_seen_nodes[s_orig_calls] = idx;
        ++s_orig_calls;
    };

    alignas(16) uint8_t nodes[5 * 0x30]{};
    *reinterpret_cast<int32_t*>(nodes + 3 * 0x30 + 0x24) = 2;
    alignas(8) uint8_t tree[0x20]{};
    *reinterpret_cast<uint32_t*>(tree + 0x00) = 2u;
    *reinterpret_cast<uint8_t**>(tree + 0x10) = nodes;

    const uint32_t saved_qt_batch = t_qt_calls_batch;
    t_qt_calls_batch = 0u;
    RenderAccelStats st_before{};
    GetRenderAccelStats(st_before);
    DetourEntityQuadTreeUpdate(0, 0, tree, 1u, nullptr, 0.016, nullptr, 0);
    RenderAccelStats st_after{};
    GetRenderAccelStats(st_after);
    t_qt_calls_batch = saved_qt_batch;
    if (s_orig_calls != 1u || s_seen_nodes[0] != 3 || st_after.quadtree_calls <= st_before.quadtree_calls) {
        g_orig_entity_quadtree_upd = saved;
        return false;
    }

    // E-BUG-16: invalid max_depth (>12) or negative depth must fall back cleanly to g_orig_entity_quadtree_upd
    s_orig_calls = 0u;
    *reinterpret_cast<uint32_t*>(tree + 0x00) = 20u;
    DetourEntityQuadTreeUpdate(0, 0, tree, 1u, nullptr, 0.016, nullptr, 0);
    if (s_orig_calls != 1u || s_seen_nodes[0] != 0) {
        g_orig_entity_quadtree_upd = saved;
        return false;
    }

    // E-OPT-06: verify HoistedFrustumSse2 bit-exact parity with scalar EvalQuadTreeNodeVisible
    alignas(4) uint8_t cam_unaligned[0x200 + 4]{};
    uint8_t* const cam = cam_unaligned + 4; // intentionally not 16B aligned
    float* const planes = reinterpret_cast<float*>(cam + 0x1B8);
    const float kTestPlanes[16] = {
         1.0f,  0.0f,  0.0f, -10.0f,
        -1.0f,  0.0f,  0.0f, -10.0f,
        -0.0f,  0.5f, -0.25f, -2.0f,
         0.25f, -0.5f,  1.0f, -5.0f
    };
    std::memcpy(planes, kTestPlanes, sizeof(kTestPlanes));
    HoistedFrustumSse2 hoisted;
    hoisted.Load(cam);

    const float aabbs[4][6] = {
        { -5.0f, -5.0f, -5.0f,  5.0f,  5.0f,  5.0f },
        { 15.0f,  0.0f,  0.0f, 20.0f,  2.0f,  2.0f },
        { -20.0f, -20.0f, -20.0f, -15.0f, -15.0f, -15.0f },
        { std::numeric_limits<float>::quiet_NaN(), 0.0f, 0.0f, 1.0f, 1.0f, 1.0f }
    };
    for (int i = 0; i < 4; ++i) {
        for (int d = 0; d <= 1; ++d) {
            for (uint8_t pv = 0u; pv <= 1u; ++pv) {
                const uint8_t ref = EvalQuadTreeNodeVisible(aabbs[i], cam, d, pv);
                const uint8_t sse = hoisted.EvalNodeVisible(aabbs[i], d, pv);
                if (ref != sse) {
                    g_orig_entity_quadtree_upd = saved;
                    return false;
                }
            }
        }
    }

    // E-OPT-06: deep 6-level quadtree (1365 nodes) exercises iterative stack (>16 frames) & exact child order
    {
        constexpr uint32_t kDeepLevels = 6u;
        constexpr uint32_t kDeepNodes  = ((1u << (2u * kDeepLevels)) - 1u) / 3u;
        std::vector<uint8_t> deep_nodes(static_cast<size_t>(kDeepNodes) * 0x30u, 0u);
        // Mark two leaves at depth 5: indices 341 (leftmost) and 1364 (rightmost)
        *reinterpret_cast<int32_t*>(deep_nodes.data() + static_cast<size_t>(341u) * 0x30u + 0x24u)  = 1;
        *reinterpret_cast<int32_t*>(deep_nodes.data() + static_cast<size_t>(1364u) * 0x30u + 0x24u) = 1;
        *reinterpret_cast<uint32_t*>(tree + 0x00) = kDeepLevels;
        *reinterpret_cast<uint8_t**>(tree + 0x10) = deep_nodes.data();
        s_orig_calls = 0u;
        DetourEntityQuadTreeUpdate(0, 0, tree, 1u, nullptr, 0.016, nullptr, 0);
        if (s_orig_calls != 2u || s_seen_nodes[0] != 341 || s_seen_nodes[1] != 1364) {
            g_orig_entity_quadtree_upd = saved;
            return false;
        }
    }

    g_orig_entity_quadtree_upd = saved;
    return true;
}

struct BdrPdxArrU16 {
    const uint16_t* data;
    int32_t         cap;
    int32_t         size;
    void*           alloc;
};
static_assert(sizeof(BdrPdxArrU16) == 24u, "BdrPdxArrU16 must be 24B");

struct BorderHlData {
    uint32_t mask[65536]{};
    uint16_t dirty[65536]{};
    uint32_t dirty_count = 0u;
    uint32_t batch_hits  = 0u;
    bool     active      = false;
};

struct TlsBorderHlBox {
    BorderHlData* ptr = nullptr;
    TlsBorderHlBox() noexcept = default;
    ~TlsBorderHlBox() noexcept { delete ptr; }
    BorderHlData* Get() noexcept {
        if (!ptr) {
            ptr = new (std::nothrow) BorderHlData();
        }
        return ptr;
    }
    BorderHlData* Peek() const noexcept { return ptr; }
    TlsBorderHlBox(const TlsBorderHlBox&) = delete;
    TlsBorderHlBox& operator=(const TlsBorderHlBox&) = delete;
};
thread_local TlsBorderHlBox t_bdr_hl;

// Single-owner fast publication for inline leaf stub HOI4_BorderHlFastLookup:
// g_bdr_hl_owner_mask is published once before g_bdr_hl_owner_tid (immutable thereafter).
// g_bdr_hl_owner_active is mutated only by the owner thread (0 when disabled/invalid, 1 when valid).
alignas(64) std::atomic<uint32_t> g_bdr_hl_owner_tid{0u};
alignas(64) std::atomic<uint32_t> g_bdr_hl_owner_active{0u};
alignas(64) const uint32_t*       g_bdr_hl_owner_mask = nullptr;
BorderHlData*                     g_bdr_hl_owner_data = nullptr;
std::atomic<uint32_t>             g_bdr_hl_owner_init_lock{0u};

struct alignas(64) BdrP3Mailbox {
    const BdrPdxArrU16*   arrs      = nullptr; // +0x00
    int32_t               count     = 0;       // +0x08
    int32_t               p3_cnt    = 0;       // +0x0C
    uint64_t              saved_rdx = 0ULL;    // +0x10
    std::atomic<uint32_t> lock{0u};            // +0x18
    uint8_t               enable    = 0u;      // +0x1C
    uint8_t               pad[3]{};            // +0x1D..0x1F
};
static_assert(offsetof(BdrP3Mailbox, arrs)      == 0x00u, "BdrP3Mailbox::arrs offset");
static_assert(offsetof(BdrP3Mailbox, count)     == 0x08u, "BdrP3Mailbox::count offset");
static_assert(offsetof(BdrP3Mailbox, p3_cnt)    == 0x0Cu, "BdrP3Mailbox::p3_cnt offset");
static_assert(offsetof(BdrP3Mailbox, saved_rdx) == 0x10u, "BdrP3Mailbox::saved_rdx offset");
static_assert(offsetof(BdrP3Mailbox, lock)      == 0x18u, "BdrP3Mailbox::lock offset");
static_assert(offsetof(BdrP3Mailbox, enable)    == 0x1Cu, "BdrP3Mailbox::enable offset");
static_assert(sizeof(std::atomic<uint32_t>) == 4u, "atomic<uint32_t> must be 4B");

alignas(64) BdrP3Mailbox g_bdr_p3_mbox{};

BorderHlData* AcquireThreadBorderHlData(bool& out_is_owner, bool allocate_if_missing) noexcept {
    const uint32_t tid = static_cast<uint32_t>(GetCurrentThreadId());
    uint32_t owner_tid = g_bdr_hl_owner_tid.load(std::memory_order_acquire);
    if (owner_tid == 0u && allocate_if_missing && tid != 0u) {
        if (g_bdr_hl_owner_init_lock.exchange(1u, std::memory_order_acq_rel) == 0u) {
            owner_tid = g_bdr_hl_owner_tid.load(std::memory_order_relaxed);
            if (owner_tid == 0u) {
                auto* mem = new (std::nothrow) BorderHlData();
                if (mem) {
                    g_bdr_hl_owner_data = mem;
                    g_bdr_hl_owner_mask = mem->mask;
                    g_bdr_hl_owner_tid.store(tid, std::memory_order_release);
                    owner_tid = tid;
                }
            }
            g_bdr_hl_owner_init_lock.store(0u, std::memory_order_release);
        } else {
            owner_tid = g_bdr_hl_owner_tid.load(std::memory_order_acquire);
        }
    }
    if (owner_tid != 0u && owner_tid == tid && g_bdr_hl_owner_data != nullptr) {
        out_is_owner = true;
        return g_bdr_hl_owner_data;
    }
    out_is_owner = false;
    return allocate_if_missing ? t_bdr_hl.Get() : t_bdr_hl.Peek();
}

void __fastcall BuildBorderHighlightMask(const BdrPdxArrU16* arrs, int32_t count) noexcept {
    bool is_owner = false;
    const bool want_build = (arrs != nullptr && count > 0 && count <= 32);
    BorderHlData* const data = AcquireThreadBorderHlData(is_owner, want_build);
    if (!data) {
        if (is_owner) {
            g_bdr_hl_owner_active.store(0u, std::memory_order_release);
        }
        return;
    }

    const uint32_t prev_dirty = data->dirty_count;
    for (uint32_t i = 0u; i < prev_dirty; ++i) {
        data->mask[data->dirty[i]] = 0u;
    }
    data->dirty_count = 0u;

    if (!want_build) {
        data->active = false;
        if (is_owner) {
            g_bdr_hl_owner_active.store(0u, std::memory_order_release);
        }
        return;
    }

    uint32_t dc = 0u;
    for (int32_t k = 0; k < count; ++k) {
        const uint16_t* const pdata = arrs[k].data;
        const int32_t sz = arrs[k].size;
        if (!pdata || sz <= 0) continue;
        const uint32_t bit = 1u << static_cast<uint32_t>(k);
        for (int32_t i = 0; i < sz; ++i) {
            const uint16_t pid = pdata[i];
            const uint32_t old = data->mask[pid];
            if (old == 0u && dc < 65536u) {
                data->dirty[dc++] = pid;
            }
            data->mask[pid] = old | bit;
        }
    }
    data->dirty_count = dc;
    data->active = true;
    if (is_owner) {
        g_bdr_hl_owner_active.store(1u, std::memory_order_release);
    }
}

void __fastcall BuildBorderHighlightMaskTramp() noexcept {
    const BdrPdxArrU16* const arrs = g_bdr_p3_mbox.arrs;
    const int32_t count            = g_bdr_p3_mbox.count;
    const int32_t p3_cnt           = g_bdr_p3_mbox.p3_cnt;
    const uint8_t enable           = g_bdr_p3_mbox.enable;
    g_bdr_p3_mbox.lock.store(0u, std::memory_order_release);

    if (enable == 0u || p3_cnt <= 0 || count <= 0 || count > 32) {
        BuildBorderHighlightMask(nullptr, 0);
        return;
    }
    BuildBorderHighlightMask(arrs, count);
}

int32_t __fastcall LookupBorderHighlightDiff(uint32_t prov_a, uint32_t prov_b) noexcept {
    bool is_owner = false;
    BorderHlData* const data = AcquireThreadBorderHlData(is_owner, false);
    if (!data || !data->active) {
        return -1;
    }
    if (++data->batch_hits >= 256u) {
        g_bdr_hl_fast_cnt.fetch_add(data->batch_hits, std::memory_order_relaxed);
        data->batch_hits = 0u;
    }
    const uint32_t diff = data->mask[prov_a & 0xFFFFu] ^ data->mask[prov_b & 0xFFFFu];
    if (!diff) return -1;
    unsigned long idx = 0;
    _BitScanForward(&idx, diff);
    return static_cast<int32_t>(idx);
}

bool EmitRel32JmpChecked(uint8_t* buf, size_t pos, uintptr_t stub_base, uintptr_t target) noexcept {
    const int64_t rel = static_cast<int64_t>(target) - static_cast<int64_t>(stub_base + pos + 5u);
    if (rel < -0x7FFF0000LL || rel > 0x7FFF0000LL) return false;
    buf[pos] = 0xE9u;
    const int32_t r32 = static_cast<int32_t>(rel);
    std::memcpy(buf + pos + 1u, &r32, 4u);
    return true;
}

bool EmitBorderP3Stub(uint8_t* stub_p3,
                      uintptr_t sb,
                      uintptr_t p3_site,
                      uintptr_t wrapper_addr,
                      size_t& out_len) noexcept {
    static constexpr uint8_t kExpP3[5] = { 0x48, 0x63, 0x44, 0x24, 0x38 };
    size_t pos = 0u;

    // Inline fast-skip before touching BdrP3Mailbox (lock bts) or entering EmitLtcgSafeLeafWrapper.
    // Only uses rax (dead at p3_site, overwritten immediately by kExpP3 `movsxd rax, [rsp+0x38]`)
    // and EFLAGS; never modifies rsp before calling wrapper_addr.
    // When enable == 0 || p3_cnt <= 0 || count <= 0 || count > 32:
    //   - if g_bdr_hl_owner_active == 0 (steady state), skip straight to kExpP3 (zero locks/calls);
    //   - if g_bdr_hl_owner_active != 0 (active -> disabled transition), enter wrapper once to clear mask (E-BUG-02).
    stub_p3[pos++] = 0x80u; stub_p3[pos++] = 0x7Cu; stub_p3[pos++] = 0x24u;
    stub_p3[pos++] = 0x30u; stub_p3[pos++] = 0x00u; // cmp byte ptr [rsp+0x30], 0 (enable)
    stub_p3[pos++] = 0x74u; const size_t fix_je_en = pos++; // je lbl_fast_skip

    stub_p3[pos++] = 0x83u; stub_p3[pos++] = 0x7Cu; stub_p3[pos++] = 0x24u;
    stub_p3[pos++] = 0x38u; stub_p3[pos++] = 0x00u; // cmp dword ptr [rsp+0x38], 0 (p3_cnt)
    stub_p3[pos++] = 0x7Eu; const size_t fix_jle_p3 = pos++; // jle lbl_fast_skip

    stub_p3[pos++] = 0x8Bu; stub_p3[pos++] = 0x45u; stub_p3[pos++] = 0xA0u; // mov eax, [rbp-0x60] (count)
    stub_p3[pos++] = 0x83u; stub_p3[pos++] = 0xE8u; stub_p3[pos++] = 0x01u; // sub eax, 1
    stub_p3[pos++] = 0x83u; stub_p3[pos++] = 0xF8u; stub_p3[pos++] = 0x20u; // cmp eax, 32
    stub_p3[pos++] = 0x73u; const size_t fix_jae_cnt = pos++;               // jae lbl_fast_skip (count<=0 || count>32)

    const size_t lbl_slow_call = pos;
    const uintptr_t mbox_addr = reinterpret_cast<uintptr_t>(&g_bdr_p3_mbox);
    stub_p3[pos++] = 0x48u; stub_p3[pos++] = 0xB8u;
    std::memcpy(stub_p3 + pos, &mbox_addr, 8u); pos += 8u;

    static constexpr uint8_t kMboxFill[] = {
        0xF0, 0x0F, 0xBA, 0x68, 0x18, 0x00, // lock bts dword ptr [rax+0x18], 0
        0x73, 0x04,                         // jnc +4
        0xF3, 0x90,                         // pause
        0xEB, 0xF4,                         // jmp -12 (back to lock bts)
        0x4C, 0x89, 0x28,                   // mov [rax+0x00], r13
        0x48, 0x89, 0x50, 0x10,             // mov [rax+0x10], rdx
        0x8B, 0x55, 0xA0,                   // mov edx, [rbp-0x60]
        0x89, 0x50, 0x08,                   // mov [rax+0x08], edx
        0x8B, 0x54, 0x24, 0x38,             // mov edx, [rsp+0x38]
        0x89, 0x50, 0x0C,                   // mov [rax+0x0C], edx
        0x0F, 0xB6, 0x54, 0x24, 0x30,       // movzx edx, byte ptr [rsp+0x30]
        0x88, 0x50, 0x1C,                   // mov [rax+0x1C], dl
        0x48, 0x8B, 0x50, 0x10,             // mov rdx, [rax+0x10]
        0x48, 0xB8                          // mov rax, wrapper_addr
    };
    std::memcpy(stub_p3 + pos, kMboxFill, sizeof(kMboxFill)); pos += sizeof(kMboxFill);
    std::memcpy(stub_p3 + pos, &wrapper_addr, 8u); pos += 8u;
    stub_p3[pos++] = 0xFFu; stub_p3[pos++] = 0xD0u; // call rax (wrapper saves/restores all volatiles + XMM0..5)
    stub_p3[pos++] = 0xEBu; const size_t fix_jmp_done = pos++; // jmp lbl_done

    const size_t lbl_fast_skip = pos;
    const uintptr_t active_addr = reinterpret_cast<uintptr_t>(&g_bdr_hl_owner_active);
    stub_p3[pos++] = 0x48u; stub_p3[pos++] = 0xB8u;
    std::memcpy(stub_p3 + pos, &active_addr, 8u); pos += 8u;
    stub_p3[pos++] = 0x83u; stub_p3[pos++] = 0x38u; stub_p3[pos++] = 0x00u; // cmp dword ptr [rax], 0
    stub_p3[pos++] = 0x75u; const size_t fix_jne_slow = pos++;              // jne lbl_slow_call

    const size_t lbl_done = pos;
    auto patch_rel8 = [&](size_t disp_pos, size_t target_pos) noexcept -> bool {
        const int64_t rel = static_cast<int64_t>(target_pos) - static_cast<int64_t>(disp_pos + 1u);
        if (rel < -128 || rel > 127) return false;
        stub_p3[disp_pos] = static_cast<uint8_t>(static_cast<int8_t>(rel));
        return true;
    };
    if (!patch_rel8(fix_je_en, lbl_fast_skip) ||
        !patch_rel8(fix_jle_p3, lbl_fast_skip) ||
        !patch_rel8(fix_jae_cnt, lbl_fast_skip) ||
        !patch_rel8(fix_jmp_done, lbl_done) ||
        !patch_rel8(fix_jne_slow, lbl_slow_call)) {
        return false;
    }

    std::memcpy(stub_p3 + pos, kExpP3, sizeof(kExpP3)); pos += sizeof(kExpP3);
    if (!EmitRel32JmpChecked(stub_p3, pos, sb, p3_site + 5u)) {
        return false;
    }
    pos += 5u;
    out_len = pos;
    return true;
}

bool EmitBorderHlLookupStub(uint8_t* stub_hl,
                            uintptr_t sb,
                            uintptr_t hl_site,
                            uintptr_t hl_hit,
                            uintptr_t hl_miss,
                            size_t& out_len) noexcept {
    static constexpr uint8_t kExpHl[7] = { 0x49, 0x63, 0xC2, 0x4C, 0x8D, 0x04, 0x40 };
    size_t pos = 0u;

    // Pure leaf inline lookup (zero calls, zero stack changes, zero XMM clobber, preserves r10/r11/edi/r12/r13/rsi/r9).
    // Only uses dead scratch registers rax, rcx, r8 (and writes edx on hl_hit only).
    stub_hl[pos++] = 0x41u; stub_hl[pos++] = 0x83u; stub_hl[pos++] = 0xFCu; stub_hl[pos++] = 0x20u; // cmp r12d, 0x20
    stub_hl[pos++] = 0x77u; const size_t fix_ja = pos++;                                           // ja lbl_van

    const uintptr_t active_addr = reinterpret_cast<uintptr_t>(&g_bdr_hl_owner_active);
    stub_hl[pos++] = 0x48u; stub_hl[pos++] = 0xB8u;
    std::memcpy(stub_hl + pos, &active_addr, 8u); pos += 8u;
    stub_hl[pos++] = 0x83u; stub_hl[pos++] = 0x38u; stub_hl[pos++] = 0x00u;                        // cmp dword ptr [rax], 0
    stub_hl[pos++] = 0x74u; const size_t fix_je_act = pos++;                                       // je lbl_van

    static constexpr uint8_t kReadTid[] = { 0x65, 0x8B, 0x04, 0x25, 0x48, 0x00, 0x00, 0x00 };      // mov eax, gs:[0x48]
    std::memcpy(stub_hl + pos, kReadTid, sizeof(kReadTid)); pos += sizeof(kReadTid);
    const uintptr_t tid_addr = reinterpret_cast<uintptr_t>(&g_bdr_hl_owner_tid);
    stub_hl[pos++] = 0x48u; stub_hl[pos++] = 0xB9u;
    std::memcpy(stub_hl + pos, &tid_addr, 8u); pos += 8u;
    stub_hl[pos++] = 0x39u; stub_hl[pos++] = 0x01u;                                                // cmp [rcx], eax
    stub_hl[pos++] = 0x75u; const size_t fix_jne_tid = pos++;                                      // jne lbl_van

    const uintptr_t mask_ptr_addr = reinterpret_cast<uintptr_t>(&g_bdr_hl_owner_mask);
    stub_hl[pos++] = 0x49u; stub_hl[pos++] = 0xB8u;
    std::memcpy(stub_hl + pos, &mask_ptr_addr, 8u); pos += 8u;
    stub_hl[pos++] = 0x4Du; stub_hl[pos++] = 0x8Bu; stub_hl[pos++] = 0x00u;                        // mov r8, [r8]
    stub_hl[pos++] = 0x4Du; stub_hl[pos++] = 0x85u; stub_hl[pos++] = 0xC0u;                        // test r8, r8
    stub_hl[pos++] = 0x74u; const size_t fix_je_mask = pos++;                                      // je lbl_van

    static constexpr uint8_t kMaskDiff[] = {
        0x41, 0x0F, 0xB7, 0xC3, // movzx eax, r11w
        0x41, 0x8B, 0x04, 0x80, // mov   eax, dword ptr [r8 + rax*4]
        0x0F, 0xB7, 0xCF,       // movzx ecx, di
        0x41, 0x33, 0x04, 0x88  // xor   eax, dword ptr [r8 + rcx*4]
    };
    std::memcpy(stub_hl + pos, kMaskDiff, sizeof(kMaskDiff)); pos += sizeof(kMaskDiff);

    const uintptr_t cnt_addr = reinterpret_cast<uintptr_t>(&g_bdr_hl_fast_cnt);
    stub_hl[pos++] = 0x49u; stub_hl[pos++] = 0xB8u;
    std::memcpy(stub_hl + pos, &cnt_addr, 8u); pos += 8u;
    stub_hl[pos++] = 0x49u; stub_hl[pos++] = 0xFFu; stub_hl[pos++] = 0x00u;                        // inc qword ptr [r8] (single owner thread)

    static constexpr uint8_t kBsfBranch[] = {
        0x0F, 0xBC, 0xC0,       // bsf eax, eax (ZF=1 iff diff==0)
        0x74, 0x08,             // jz lbl_miss (+8 skips lea + jmp)
        0x8D, 0x50, 0x0A        // lea edx, [rax + 0x0A]
    };
    std::memcpy(stub_hl + pos, kBsfBranch, sizeof(kBsfBranch)); pos += sizeof(kBsfBranch);

    bool ok_emit = EmitRel32JmpChecked(stub_hl, pos, sb, hl_hit);
    pos += 5u;
    ok_emit = ok_emit && EmitRel32JmpChecked(stub_hl, pos, sb, hl_miss);
    pos += 5u;

    const size_t lbl_van = pos;
    auto patch_rel8 = [&](size_t disp_pos) noexcept -> bool {
        const int64_t rel = static_cast<int64_t>(lbl_van) - static_cast<int64_t>(disp_pos + 1u);
        if (rel < -128 || rel > 127) return false;
        stub_hl[disp_pos] = static_cast<uint8_t>(static_cast<int8_t>(rel));
        return true;
    };
    ok_emit = ok_emit && patch_rel8(fix_ja) && patch_rel8(fix_je_act) &&
              patch_rel8(fix_jne_tid) && patch_rel8(fix_je_mask);

    std::memcpy(stub_hl + pos, kExpHl, sizeof(kExpHl)); pos += sizeof(kExpHl);
    ok_emit = ok_emit && EmitRel32JmpChecked(stub_hl, pos, sb, hl_site + 7u);
    pos += 5u;
    out_len = pos;
    return ok_emit;
}

bool InstallUpdateBordersE2Stubs(uintptr_t base,
                                 const hoi4_sigs::ResolvedSigs& sigs,
                                 uint32_t& hooks_installed) noexcept {
    if (!sigs.rva_update_borders_fn || sigs.near_update_borders_fn < 5u) return false;
    bool any = false;

    if (sigs.rva_bdr_arg3_entry && sigs.rva_bdr_arg3_skip) {
        const uintptr_t site = base + sigs.rva_bdr_arg3_entry;
        const uintptr_t skip = base + sigs.rva_bdr_arg3_skip;
        const uint8_t* const p = reinterpret_cast<const uint8_t*>(site);
        if (p[0] == 0x48u && p[1] == 0x3Bu && p[2] == 0xF8u && p[3] == 0x0Fu && p[4] == 0x84u) {
            uint8_t exp9[9]{};
            std::memcpy(exp9, p, 9u);
            bool is_near = false;
            auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 96u, &is_near));
            if (stub && is_near) {
                const uintptr_t sb = reinterpret_cast<uintptr_t>(stub);
                size_t pos = 0u;
                static constexpr uint8_t kA[] = {
                    0x48, 0x3B, 0xF8,
                    0x74, 0x00,
                    0x48, 0x89, 0xF9
                };
                std::memcpy(stub + pos, kA, sizeof(kA)); pos += sizeof(kA);
                const size_t fix_je_skip = 4u;
                const size_t lbl_scan    = pos;
                static constexpr uint8_t kScan[] = {
                    0x48, 0x83, 0x79, 0x18, 0x00,
                    0x75, 0x00,
                    0x48, 0x83, 0xC1, 0x48,
                    0x48, 0x39, 0xC1,
                    0x75, 0x00
                };
                std::memcpy(stub + pos, kScan, sizeof(kScan)); pos += sizeof(kScan);
                const size_t fix_jne_found = lbl_scan + 6u;
                stub[pos - 1u] = static_cast<uint8_t>(static_cast<int8_t>(
                    static_cast<int64_t>(lbl_scan) - static_cast<int64_t>(pos)));

                const size_t lbl_skip = pos;
                stub[fix_je_skip] = static_cast<uint8_t>(static_cast<int8_t>(
                    static_cast<int64_t>(lbl_skip) - static_cast<int64_t>(fix_je_skip + 1u)));
                const uintptr_t ctr_addr = reinterpret_cast<uintptr_t>(&g_bdr_arg3_skip_cnt);
                stub[pos++] = 0x48u; stub[pos++] = 0xB9u;
                std::memcpy(stub + pos, &ctr_addr, 8u); pos += 8u;
                stub[pos++] = 0x48u; stub[pos++] = 0xFFu; stub[pos++] = 0x01u; // inc qword ptr [rcx] (render-thread telemetry)
                bool ok_emit = EmitRel32JmpChecked(stub, pos, sb, skip);
                pos += 5u;

                const size_t lbl_found = pos;
                stub[fix_jne_found] = static_cast<uint8_t>(static_cast<int8_t>(
                    static_cast<int64_t>(lbl_found) - static_cast<int64_t>(fix_jne_found + 1u)));
                stub[pos++] = 0x48u; stub[pos++] = 0x89u; stub[pos++] = 0xCFu;
                ok_emit = ok_emit && EmitRel32JmpChecked(stub, pos, sb, site + 9u);

                if (ok_emit && eng::patch::InstallRawNear5Jump("HOI4_BorderArg3Skip", site, exp9, 9u, stub)) {
                    ++hooks_installed;
                    g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
                    any = true;
                } else {
                    eng::patch::SealNearPool();
                }
            } else {
                eng::patch::SealNearPool();
            }
        }
    }

    if (sigs.rva_bdr_arg3_loop && sigs.rva_bdr_arg3_next) {
        const uintptr_t site = base + sigs.rva_bdr_arg3_loop;
        const uintptr_t next = base + sigs.rva_bdr_arg3_next;
        static constexpr uint8_t kExp7[7] = { 0x45, 0x8B, 0xC3, 0x44, 0x0F, 0xB6, 0xF6 };
        bool is_near = false;
        auto* stub = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(site, 48u, &is_near));
        if (stub && is_near) {
            const uintptr_t sb = reinterpret_cast<uintptr_t>(stub);
            size_t pos = 0u;
            static constexpr uint8_t kBody[] = {
                0x48, 0x83, 0x7F, 0x18, 0x00,
                0x74, 0x0C,
                0x45, 0x8B, 0xC3,
                0x44, 0x0F, 0xB6, 0xF6
            };
            std::memcpy(stub + pos, kBody, sizeof(kBody)); pos += sizeof(kBody);
            bool ok_emit = EmitRel32JmpChecked(stub, pos, sb, site + 7u);
            pos += 5u;
            ok_emit = ok_emit && EmitRel32JmpChecked(stub, pos, sb, next);
            if (ok_emit && eng::patch::InstallRawNear5Jump("HOI4_BorderArg3LoopSkip", site, kExp7, 7u, stub)) {
                ++hooks_installed;
                g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
                any = true;
            } else {
                eng::patch::SealNearPool();
            }
        } else {
            eng::patch::SealNearPool();
        }
    }

    if (sigs.rva_bdr_p3_entry && sigs.rva_bdr_hl_scan && sigs.rva_bdr_hl_miss && sigs.rva_bdr_hl_hit) {
        const uintptr_t p3_site = base + sigs.rva_bdr_p3_entry;
        const uintptr_t hl_site = base + sigs.rva_bdr_hl_scan;
        const uintptr_t hl_miss = base + sigs.rva_bdr_hl_miss;
        const uintptr_t hl_hit  = base + sigs.rva_bdr_hl_hit;
        static constexpr uint8_t kExpP3[5] = { 0x48, 0x63, 0x44, 0x24, 0x38 };
        static constexpr uint8_t kExpHl[7] = { 0x49, 0x63, 0xC2, 0x4C, 0x8D, 0x04, 0x40 };

        const uintptr_t p3_wrapper = eng::patch::EmitLtcgSafeLeafWrapper(
            reinterpret_cast<uintptr_t>(&BuildBorderHighlightMaskTramp), 0u);
        bool ok_p3 = false;
        if (p3_wrapper != 0u) {
            bool is_near_p3 = false;
            auto* stub_p3 = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(p3_site, 128u, &is_near_p3));
            if (stub_p3 && is_near_p3) {
                const uintptr_t sb = reinterpret_cast<uintptr_t>(stub_p3);
                size_t stub_len = 0u;
                if (EmitBorderP3Stub(stub_p3, sb, p3_site, p3_wrapper, stub_len) && stub_len <= 128u &&
                    eng::patch::InstallRawNear5Jump("HOI4_BorderBuildHlMask", p3_site, kExpP3, 5u, stub_p3)) {
                    ok_p3 = true;
                    ++hooks_installed;
                    g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
                    any = true;
                } else {
                    eng::patch::SealNearPool();
                }
            } else {
                eng::patch::SealNearPool();
            }
        }

        if (ok_p3) {
            bool is_near_hl = false;
            auto* stub_hl = static_cast<uint8_t*>(eng::patch::AllocNearStubForAnchor(hl_site, 144u, &is_near_hl));
            if (stub_hl && is_near_hl) {
                const uintptr_t sb = reinterpret_cast<uintptr_t>(stub_hl);
                size_t stub_len = 0u;
                if (EmitBorderHlLookupStub(stub_hl, sb, hl_site, hl_hit, hl_miss, stub_len) && stub_len <= 144u &&
                    eng::patch::InstallRawNear5Jump("HOI4_BorderHlFastLookup", hl_site, kExpHl, 7u, stub_hl)) {
                    ++hooks_installed;
                    g_hooks_installed.fetch_add(1u, std::memory_order_relaxed);
                    any = true;
                } else {
                    eng::patch::SealNearPool();
                }
            } else {
                eng::patch::SealNearPool();
            }
        }
    }

    return any;
}

bool VerifyStubDecodesCleanly(const uint8_t* code, size_t len) noexcept {
    size_t off = 0u;
    while (off < len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, len - off);
        if (ins.len == 0u || off + ins.len > len) return false;
        off += ins.len;
    }
    return off == len;
}

bool TestBorderHighlightMaskO1() noexcept {
    const uint16_t layer0[] = { 10u, 20u, 30u };
    const uint16_t layer1[] = { 20u, 40u };
    const uint16_t layer2[] = { 30u, 50u };
    const BdrPdxArrU16 arrs[3] = {
        { layer0, 3, 3, nullptr },
        { layer1, 2, 2, nullptr },
        { layer2, 2, 2, nullptr },
    };
    BuildBorderHighlightMask(arrs, 3);
    if (LookupBorderHighlightDiff(10u, 10u) != -1) return false;
    if (LookupBorderHighlightDiff(10u, 99u) != 0)  return false;
    if (LookupBorderHighlightDiff(10u, 20u) != 1)  return false;
    if (LookupBorderHighlightDiff(10u, 30u) != 2)  return false;
    if (LookupBorderHighlightDiff(40u, 50u) != 1)  return false;
    if (LookupBorderHighlightDiff(99u, 100u) != -1) return false;

    const uint16_t next0[] = { 500u };
    const BdrPdxArrU16 arrs2[1] = { { next0, 1, 1, nullptr } };
    BuildBorderHighlightMask(arrs2, 1);
    if (LookupBorderHighlightDiff(10u, 99u) != -1) return false;
    if (LookupBorderHighlightDiff(500u, 10u) != 0) return false;

    // E-BUG-02: clearing/disabling mask must reset active and return -1 (no stale highlights)
    BuildBorderHighlightMask(nullptr, 0);
    if (LookupBorderHighlightDiff(500u, 10u) != -1) return false;
    if (g_bdr_hl_owner_active.load(std::memory_order_acquire) != 0u) return false;

    // E-BUG-01: verify emitted stub_p3 and inline leaf stub_hl decode instruction-exact
    uint8_t p3_buf[128]{};
    uint8_t hl_buf[144]{};
    size_t p3_len = 0u, hl_len = 0u;
    const uintptr_t fake_base = reinterpret_cast<uintptr_t>(p3_buf);
    if (!EmitBorderP3Stub(p3_buf, fake_base, fake_base + 0x100u, fake_base + 0x200u, p3_len) ||
        p3_len == 0u || p3_len > sizeof(p3_buf) || !VerifyStubDecodesCleanly(p3_buf, p3_len)) {
        return false;
    }
    const uintptr_t fake_hl = reinterpret_cast<uintptr_t>(hl_buf);
    if (!EmitBorderHlLookupStub(hl_buf, fake_hl, fake_hl + 0x100u, fake_hl + 0x200u, fake_hl + 0x240u, hl_len) ||
        hl_len == 0u || hl_len > sizeof(hl_buf) || !VerifyStubDecodesCleanly(hl_buf, hl_len)) {
        return false;
    }
    return true;
}

}

void InstallRenderAccelHooks(uintptr_t base,
                             const hoi4_sigs::ResolvedSigs& sigs,
                             uint32_t& hooks_installed,
                             uint32_t& hooks_failed) noexcept {
    if (ValidateAndBindRender2dTree(base, sigs)) {
        InstallOneInlineHook(
            base,
            "CGraphics::Render2dTree",
            sigs.rva_render_2d_tree,
            sigs.near_render_2d_tree,
            reinterpret_cast<void*>(&DetourRender2dTree),
            reinterpret_cast<void**>(&g_orig_render_2d_tree),
            hooks_installed,
            hooks_failed);
    }

    g_dec_mgr_invalidators_ok = false;
    if (ExtractDecisionAlertHelpers(base, sigs)) {
        const bool ok_list = InstallOneInlineHook(
            base,
            "DecisionCatListUpdate",
            sigs.rva_decision_cat_list_upd,
            sigs.near_decision_cat_list_upd,
            reinterpret_cast<void*>(&DetourDecisionCatListUpdate),
            reinterpret_cast<void**>(&g_orig_decision_cat_list_upd),
            hooks_installed,
            hooks_failed);
        if (ok_list) {
            const bool ok_alert = InstallOneInlineHook(
                base,
                "DecisionCatAlertUpdate",
                sigs.rva_decision_cat_alert_upd,
                sigs.near_decision_cat_alert_upd,
                reinterpret_cast<void*>(&DetourDecisionCatAlertUpdate),
                reinterpret_cast<void**>(&g_orig_decision_cat_alert_upd),
                hooks_installed,
                hooks_failed);
            if (ok_alert &&
                sigs.rva_dec_mgr_rebuild && sigs.rva_dec_mgr_clear && sigs.rva_dec_mgr_dtor) {
                const bool ok_reb = InstallOneInlineHook(
                    base,
                    "CDecisionManager::RebuildAvailableDecisions",
                    sigs.rva_dec_mgr_rebuild,
                    sigs.near_dec_mgr_rebuild,
                    reinterpret_cast<void*>(&DetourDecMgrRebuild),
                    reinterpret_cast<void**>(&g_orig_dec_mgr_rebuild),
                    hooks_installed,
                    hooks_failed);
                const bool ok_clr = InstallOneInlineHook(
                    base,
                    "CDecisionManager::Clear",
                    sigs.rva_dec_mgr_clear,
                    sigs.near_dec_mgr_clear,
                    reinterpret_cast<void*>(&DetourDecMgrClear),
                    reinterpret_cast<void**>(&g_orig_dec_mgr_clear),
                    hooks_installed,
                    hooks_failed);
                const bool ok_dtor = InstallOneInlineHook(
                    base,
                    "CDecisionManager::Dtor",
                    sigs.rva_dec_mgr_dtor,
                    sigs.near_dec_mgr_dtor,
                    reinterpret_cast<void*>(&DetourDecMgrDtor),
                    reinterpret_cast<void**>(&g_orig_dec_mgr_dtor),
                    hooks_installed,
                    hooks_failed);
                g_dec_mgr_invalidators_ok = (ok_reb && ok_clr && ok_dtor);
            }
        }
    }

    if (ValidateAndBindLocFindByHash(base, sigs)) {
        const bool ok_m1 = InstallOneInlineHook(
            base,
            "CLocalisation::Mutator1",
            sigs.rva_loc_mutator1,
            sigs.near_loc_mutator1,
            reinterpret_cast<void*>(&DetourLocMutator1),
            reinterpret_cast<void**>(&g_orig_loc_mutator1),
            hooks_installed,
            hooks_failed);
        const bool ok_m2 = InstallOneInlineHook(
            base,
            "CLocalisation::Mutator2",
            sigs.rva_loc_mutator2,
            sigs.near_loc_mutator2,
            reinterpret_cast<void*>(&DetourLocMutator2),
            reinterpret_cast<void**>(&g_orig_loc_mutator2),
            hooks_installed,
            hooks_failed);
        const bool ok_m3 = InstallOneInlineHook(
            base,
            "CLocalisation::Mutator3",
            sigs.rva_loc_mutator3,
            sigs.near_loc_mutator3,
            reinterpret_cast<void*>(&DetourLocMutator3),
            reinterpret_cast<void**>(&g_orig_loc_mutator3),
            hooks_installed,
            hooks_failed);
        if (ok_m1 && ok_m2 && ok_m3) {
            InstallOneInlineHook(
                base,
                "HOI4_LocFindByHash",
                sigs.rva_loc_find_by_hash,
                sigs.near_loc_find_by_hash,
                reinterpret_cast<void*>(&DetourLocFindByHash),
                reinterpret_cast<void**>(&g_orig_loc_find_by_hash),
                hooks_installed,
                hooks_failed);
        }
    }

    if (ValidateGatherOverlayGuiObjs(base, sigs)) {
        InstallOneInlineHook(
            base,
            "GatherOverlayGuiObjs",
            sigs.rva_gather_overlay_gui,
            sigs.near_gather_overlay_gui,
            reinterpret_cast<void*>(&DetourGatherOverlayGuiObjs),
            reinterpret_cast<void**>(&g_orig_gather_overlay_gui),
            hooks_installed,
            hooks_failed);
    }

    if (sigs.rva_find_bone_by_name && sigs.near_find_bone_by_name >= 5u) {
        InstallOneInlineHook(
            base,
            "HOI4_FindBoneByName",
            sigs.rva_find_bone_by_name,
            sigs.near_find_bone_by_name,
            reinterpret_cast<void*>(&DetourFindBoneByName),
            reinterpret_cast<void**>(&g_orig_find_bone_by_name),
            hooks_installed,
            hooks_failed);
    }
    if (sigs.rva_find_locator_or_bone && sigs.near_find_locator_or_bone >= 5u) {
        InstallOneInlineHook(
            base,
            "HOI4_FindLocatorOrBone",
            sigs.rva_find_locator_or_bone,
            sigs.near_find_locator_or_bone,
            reinterpret_cast<void*>(&DetourFindLocatorOrBone),
            reinterpret_cast<void**>(&g_orig_find_locator_or_bone),
            hooks_installed,
            hooks_failed);
    }
    if (sigs.rva_entity_quadtree_upd && sigs.near_entity_quadtree_upd >= 5u) {
        InstallOneInlineHook(
            base,
            "HOI4_EntityQuadTreeUpdate",
            sigs.rva_entity_quadtree_upd,
            sigs.near_entity_quadtree_upd,
            reinterpret_cast<void*>(&DetourEntityQuadTreeUpdate),
            reinterpret_cast<void**>(&g_orig_entity_quadtree_upd),
            hooks_installed,
            hooks_failed);
    }

    InstallUpdateBordersE2Stubs(base, sigs, hooks_installed);
}

void OnRenderAccelSessionReset() noexcept {
    g_session_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_dec_mgr_epoch.fetch_add(1u, std::memory_order_acq_rel);
    t_dec_cat_index.Reset();
}

void GetRenderAccelStats(RenderAccelStats& out) noexcept {
    out = RenderAccelStats{};
    out.hooks_installed = g_hooks_installed.load(std::memory_order_relaxed);
    out.hooks_failed    = g_hooks_failed.load(std::memory_order_relaxed);
    auto accum_shard = [&](const RenderStatShard& s) noexcept {
        out.render2d_calls      += s.render2d_calls.load(std::memory_order_relaxed);
        out.render2d_leaf_skips += s.render2d_leaf_skips.load(std::memory_order_relaxed);
        out.dec_cat_bucket_hits += s.dec_cat_bucket_hits.load(std::memory_order_relaxed);
        out.overlay_gather_hits += s.overlay_gather_hits.load(std::memory_order_relaxed);
        out.loc_hash_hits       += s.loc_hash_hits.load(std::memory_order_relaxed);
        out.quadtree_calls      += s.quadtree_calls.load(std::memory_order_relaxed);
        out.quadtree_empty_skip += s.quadtree_empty_skip.load(std::memory_order_relaxed);
        out.att_node_hit        += s.att_node_hit.load(std::memory_order_relaxed);
    };
    for (uint32_t i = 0u; i < kStatShards; ++i) {
        accum_shard(g_stat_shards[i]);
    }
    accum_shard(g_stat_overflow_shard);
    out.bdr_arg3_skip = g_bdr_arg3_skip_cnt.load(std::memory_order_relaxed);
    out.bdr_hl_fast   = g_bdr_hl_fast_cnt.load(std::memory_order_relaxed);
}

bool RunRenderAccelUnitTests() noexcept {
    if (!TestRender2dTree())               return false;
    if (!TestDecisionCatBucketIndex())     return false;
    if (!TestLocFindByHash())              return false;
    if (!TestGatherOverlayGuiObjs())       return false;
    if (!TestAttachmentNodeLookupCache())  return false;
    if (!TestEntityQuadTreeEmptyBypass())  return false;
    if (!TestBorderHighlightMaskO1())      return false;
    return true;
}

}
