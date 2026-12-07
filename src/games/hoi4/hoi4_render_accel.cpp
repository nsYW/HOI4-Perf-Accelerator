#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <xmmintrin.h>

#include "hoi4_render_accel.h"
#include "hoi4_sigs.h"
#include "hook_util.h"
#include "x64_len_dec.h"

#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>

namespace hoi4_accel {
namespace {

// =============================================================================
// Lock-Free Per-Thread Telemetry Shards (Zero Cross-Core Atomic Contention)
// =============================================================================
constexpr uint32_t kStatShards = 64u;

struct alignas(64) RenderStatShard {
    std::atomic<uint64_t> render2d_calls{0u};
    std::atomic<uint64_t> render2d_leaf_skips{0u};
    std::atomic<uint64_t> quadtree_calls{0u};
    std::atomic<uint64_t> quadtree_empty_skip{0u};
    std::atomic<uint64_t> dec_cat_bucket_hits{0u};
    std::atomic<uint64_t> overlay_gather_hits{0u};
};

alignas(64) RenderStatShard g_stat_shards[kStatShards]{};
std::atomic<uint32_t>       g_next_stat_shard{0u};
std::atomic<uint32_t>       g_hooks_installed{0u};
std::atomic<uint32_t>       g_hooks_failed{0u};
alignas(64) std::atomic<uint32_t> g_session_epoch{1u};

thread_local uint32_t t_stat_shard_id = 0xFFFFFFFFu;

__forceinline RenderStatShard& LocalStats() noexcept {
    uint32_t id = t_stat_shard_id;
    if (id == 0xFFFFFFFFu) {
        id = g_next_stat_shard.fetch_add(1u, std::memory_order_relaxed) & (kStatShards - 1u);
        t_stat_shard_id = id;
    }
    return g_stat_shards[id];
}

__forceinline void AddStat(std::atomic<uint64_t>& counter, uint64_t delta) noexcept {
    counter.store(counter.load(std::memory_order_relaxed) + delta, std::memory_order_relaxed);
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

// =============================================================================
// 1. CGraphics::Render2dTree — Single-Pass Iterative Pre-Order DFS
// =============================================================================
struct PdxPtrArray {
    void**  data;
    int32_t cap;
    int32_t size;
};

using FnPtrArrPushBack = void(__fastcall*)(void* arr, void* const* elem_ptr);
using FnRender2dTree   = void(__fastcall*)(
    void* gfx,
    const float* init_pos,
    uint8_t* root,
    const int32_t* init_clip,
    void* out_render,
    void* out_hit,
    void* out_overlay,
    float init_scale);

using Fn2dGetPos  = float*(__fastcall*)(uint8_t* node, float* out_xy);
using Fn2dGetSize = const int32_t*(__fastcall*)(uint8_t* node, int32_t* tmp_wh);
using Fn2dHitTest = float(__fastcall*)(
    uint8_t* node,
    uint64_t packed_xy,
    void* z64,
    void* z12a,
    void* z12b,
    uint8_t flag);

FnRender2dTree        g_orig_render_2d_tree   = nullptr;
FnPtrArrPushBack      g_fn_ptr_arr_push_back  = nullptr;
const uint8_t* const* g_gui_global_slot       = nullptr;

__forceinline void PushBackPtr(PdxPtrArray* arr, void* ptr, FnPtrArrPushBack slow_push) noexcept {
    if (arr->size >= 0 && arr->size < arr->cap && arr->data != nullptr) {
        arr->data[arr->size] = ptr;
        arr->size += 1;
    } else if (slow_push != nullptr) {
        slow_push(arr, &ptr);
    }
}

__forceinline void EvalNode2d(uint8_t* node,
                              uint8_t is_visible,
                              bool has_children,
                              uint8_t mode_flags,
                              uint8_t b_gui_flag,
                              const int32_t viewport_wh[2],
                              const float gui_scale_vec[2],
                              const float mouse_pos[2],
                              float in_x,
                              float in_y,
                              float in_s,
                              const int32_t* parent_clip,
                              PdxPtrArray* out_render,
                              PdxPtrArray* out_hit,
                              PdxPtrArray* out_overlay,
                              FnPtrArrPushBack slow_push,
                              float& out_x,
                              float& out_y,
                              float& out_s,
                              int32_t out_clip[4],
                              bool& has_out_clip) noexcept {
    const float s = in_s;
    out_s = s;
    if (is_visible == 0u && has_children) {
        const float node_scale = *reinterpret_cast<const float*>(node + 0x124);
        if (std::fabs(node_scale) > 0.001f) {
            out_s = node_scale * s;
        }
    }

    const float local_x = *reinterpret_cast<const float*>(node + 0x80);
    const float local_y = *reinterpret_cast<const float*>(node + 0x84);
    float x = in_x + local_x;
    float y = local_y + in_y;
    const float ds = s - 1.0f;
    if (std::fabs(ds) > 0.001f) {
        if (node[0x144] != 0u) {
            x = (ds * local_x) + x;
            y = (ds * local_y) + y;
        } else {
            const float half_w = static_cast<float>(viewport_wh[0]) * 0.5f;
            x = ((half_w + local_x) * ds) + x;
            const float half_h = static_cast<float>(viewport_wh[1]) * 0.5f;
            y = ((local_y - half_h) * ds) + y;
        }
    }

    out_x = x;
    out_y = y;

    *reinterpret_cast<float*>(node + 0x90) = out_s;
    *reinterpret_cast<float*>(node + 0xA4) = out_s;
    *reinterpret_cast<float*>(node + 0xC0) = x;
    *reinterpret_cast<float*>(node + 0xC4) = y;
    *reinterpret_cast<float*>(node + 0xC8) = 0.0f;

    has_out_clip = false;
    bool write_node_clip = false;
    const int32_t clip_mode = *reinterpret_cast<const int32_t*>(node + 0x168);
    if (clip_mode == 0) {
        if (parent_clip != nullptr) {
            std::memcpy(out_clip, parent_clip, 16u);
            write_node_clip = true;
            has_out_clip = true;
        }
    } else if (clip_mode == 1) {
        std::memcpy(out_clip, node + 0x158, 16u);
        if (parent_clip != nullptr) {
            if (out_clip[0] < parent_clip[0]) out_clip[0] = parent_clip[0];
            if (out_clip[1] < parent_clip[1]) out_clip[1] = parent_clip[1];
            if (parent_clip[2] < out_clip[2]) out_clip[2] = parent_clip[2];
            if (parent_clip[3] < out_clip[3]) out_clip[3] = parent_clip[3];
            write_node_clip = true;
        }
        has_out_clip = true;
    }

    // Re-read visibility byte after transform writes (matches original load sequence).
    const uint8_t vis_now = node[0x154];
    if (vis_now == 0u) {
        return;
    }

    if (write_node_clip) {
        node[0x155] = 1u;
        std::memcpy(node + 0x158, out_clip, 16u);
    }

    // Emit to out_render (bit 0 = 0x01)
    if (out_render != nullptr) {
        PushBackPtr(out_render, node, slow_push);
    }

    // Hit-test and emit to out_hit (bit 2 = 0x04)
    if ((mode_flags & 2u) != 0u) {
        bool is_hit = false;
        if (node[0x41] != 0u && b_gui_flag == 0u) {
            is_hit = true;
        } else if (*reinterpret_cast<const void* const*>(node + 0x148) != nullptr) {
            bool clip_ok = true;
            if (node[0x155] != 0u) {
                const float mx = mouse_pos[0] * gui_scale_vec[0];
                const float my = mouse_pos[1] * gui_scale_vec[1];
                const int32_t* const nr = reinterpret_cast<const int32_t*>(node + 0x158);
                if ((static_cast<float>(nr[0]) > mx) ||
                    (mx > static_cast<float>(nr[2])) ||
                    (static_cast<float>(nr[1]) > my) ||
                    (my > static_cast<float>(nr[3]))) {
                    clip_ok = false;
                }
            }
            if (clip_ok) {
                float test_pos[2] = { mouse_pos[0], mouse_pos[1] };
                if (std::fabs(out_s - 1.0f) > 0.001f) {
                    float obj_pos[2]{};
                    int32_t obj_size_buf[4]{};
                    void* const* vt = *reinterpret_cast<void* const* const*>(node);
                    reinterpret_cast<Fn2dGetPos>(vt[0x150u / 8u])(node, obj_pos);
                    test_pos[0] = ((test_pos[0] - obj_pos[0]) / out_s) + obj_pos[0];
                    vt = *reinterpret_cast<void* const* const*>(node);
                    const int32_t* const sz = reinterpret_cast<Fn2dGetSize>(vt[0x158u / 8u])(node, obj_size_buf);
                    const float pivot_y = static_cast<float>(sz[1]) + obj_pos[1];
                    test_pos[1] = ((test_pos[1] - pivot_y) / out_s) + pivot_y;
                }
                uint64_t packed_pos = 0u;
                std::memcpy(&packed_pos, test_pos, sizeof(packed_pos));
                alignas(16) uint8_t z64[64]{};
                uint32_t z12a[3]{};
                uint32_t z12b[3]{};
                void* const* const vt = *reinterpret_cast<void* const* const*>(node);
                const float res = reinterpret_cast<Fn2dHitTest>(vt[0x78u / 8u])(
                    node, packed_pos, z64, z12a, z12b, 0u);
                if (!(res == 0.0f)) {
                    is_hit = true;
                }
            }
        }
        if (is_hit) {
            PushBackPtr(out_hit, node, slow_push);
        }
    }

    // Emit to out_overlay (bit 1 = 0x02)
    if ((mode_flags & 1u) != 0u && *reinterpret_cast<const void* const*>(node + 0x148) != nullptr) {
        PushBackPtr(out_overlay, node, slow_push);
    }
}

struct RenderDfsFrame {
    uint8_t* const* children;
    int32_t         next_idx;
    int32_t         count;
    float           px;
    float           py;
    float           ps;
    uint8_t         has_clip;
    int32_t         clip[4];
};

void Render2dTreeIterative(const uint8_t* gfx,
                           const float* init_pos,
                           uint8_t* root,
                           const int32_t* init_clip,
                           PdxPtrArray* out_render,
                           PdxPtrArray* out_hit,
                           PdxPtrArray* out_overlay,
                           float init_scale,
                           uint8_t b_gui_flag,
                           FnPtrArrPushBack slow_push,
                           uint64_t& out_leaf_skips) noexcept {
    int32_t viewport_wh[2]{};
    float   gui_scale_vec[2]{};
    float   mouse_pos[2]{};
    std::memcpy(viewport_wh, gfx + 0x178, sizeof(viewport_wh));
    std::memcpy(gui_scale_vec, gfx + 0x1D8, sizeof(gui_scale_vec));
    std::memcpy(mouse_pos, gfx + 0x40, sizeof(mouse_pos));

    const uint8_t mode_flags = static_cast<uint8_t>(
        (out_hit != nullptr ? 2u : 0u) | (out_overlay != nullptr ? 1u : 0u));

    const uint8_t root_vis = root[0x154];
    const int32_t root_ccnt = (root[0x138] != 0u) ? *reinterpret_cast<const int32_t*>(root + 0xDC) : 0;
    if (root_vis == 0u && root_ccnt <= 0) {
        out_leaf_skips += 1u;
        return;
    }

    float root_x = 0.0f;
    float root_y = 0.0f;
    float root_s = init_scale;
    int32_t root_clip[4]{};
    bool root_has_clip = false;

    EvalNode2d(root, root_vis, root_ccnt > 0, mode_flags, b_gui_flag,
               viewport_wh, gui_scale_vec, mouse_pos,
               init_pos[0], init_pos[1], init_scale, init_clip,
               out_render, out_hit, out_overlay, slow_push,
               root_x, root_y, root_s, root_clip, root_has_clip);

    if (root_ccnt <= 0) {
        return;
    }

    uint8_t* const* const root_children = *reinterpret_cast<uint8_t* const* const*>(root + 0xD0);
    if (root_children == nullptr) {
        return;
    }

    constexpr size_t kInlineStackCap = 128u;
    RenderDfsFrame inline_stack[kInlineStackCap];
    std::vector<RenderDfsFrame> overflow_stack;
    size_t sp = 1u;

    inline_stack[0].children = root_children;
    inline_stack[0].next_idx = 0;
    inline_stack[0].count    = root_ccnt;
    inline_stack[0].px       = root_x;
    inline_stack[0].py       = root_y;
    inline_stack[0].ps       = root_s;
    inline_stack[0].has_clip = root_has_clip ? 1u : 0u;
    if (root_has_clip) {
        std::memcpy(inline_stack[0].clip, root_clip, sizeof(root_clip));
    }

    auto get_frame = [&](size_t idx) noexcept -> RenderDfsFrame& {
        return (idx < kInlineStackCap) ? inline_stack[idx] : overflow_stack[idx - kInlineStackCap];
    };

    uint64_t leaf_skips = 0u;
    while (sp > 0u) {
        RenderDfsFrame& top = get_frame(sp - 1u);
        if (top.next_idx >= top.count) {
            --sp;
            continue;
        }

        uint8_t* const child = top.children[top.next_idx++];
        if (top.next_idx + 2 < top.count) {
            const uint8_t* const pf = top.children[top.next_idx + 2];
            if (pf != nullptr) {
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x140), _MM_HINT_T0);
            }
        }
        if (child == nullptr) {
            continue;
        }

        const uint8_t vis = child[0x154];
        const int32_t ccnt = (child[0x138] != 0u) ? *reinterpret_cast<const int32_t*>(child + 0xDC) : 0;
        if (vis == 0u && ccnt <= 0) {
            ++leaf_skips;
            continue;
        }

        float cx = 0.0f;
        float cy = 0.0f;
        float cs = top.ps;
        int32_t cclip[4]{};
        bool chas_clip = false;
        const int32_t* const pclip = (top.has_clip != 0u) ? top.clip : nullptr;

        EvalNode2d(child, vis, ccnt > 0, mode_flags, b_gui_flag,
                   viewport_wh, gui_scale_vec, mouse_pos,
                   top.px, top.py, top.ps, pclip,
                   out_render, out_hit, out_overlay, slow_push,
                   cx, cy, cs, cclip, chas_clip);

        if (ccnt > 0) {
            uint8_t* const* const gchildren = *reinterpret_cast<uint8_t* const* const*>(child + 0xD0);
            if (gchildren != nullptr) {
                if (top.next_idx >= top.count) {
                    // Tail-frame reuse: parent has no remaining siblings.
                    top.children = gchildren;
                    top.next_idx = 0;
                    top.count    = ccnt;
                    top.px       = cx;
                    top.py       = cy;
                    top.ps       = cs;
                    top.has_clip = chas_clip ? 1u : 0u;
                    if (chas_clip) {
                        std::memcpy(top.clip, cclip, sizeof(cclip));
                    }
                } else {
                    RenderDfsFrame nf{};
                    nf.children = gchildren;
                    nf.next_idx = 0;
                    nf.count    = ccnt;
                    nf.px       = cx;
                    nf.py       = cy;
                    nf.ps       = cs;
                    nf.has_clip = chas_clip ? 1u : 0u;
                    if (chas_clip) {
                        std::memcpy(nf.clip, cclip, sizeof(cclip));
                    }
                    if (sp < kInlineStackCap) {
                        inline_stack[sp] = nf;
                    } else {
                        const size_t oidx = sp - kInlineStackCap;
                        if (oidx == overflow_stack.size()) {
                            overflow_stack.push_back(nf);
                        } else {
                            overflow_stack[oidx] = nf;
                        }
                    }
                    ++sp;
                }
            }
        }
    }

    out_leaf_skips += leaf_skips;
}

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

    RenderStatShard& st = LocalStats();
    AddStat(st.render2d_calls, 1u);
    if (leaf_skips != 0u) {
        AddStat(st.render2d_leaf_skips, leaf_skips);
    }
}

bool ValidateAndBindRender2dTree(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    const uint32_t push_rva = sigs.rva_ptr_arr_push_back ? sigs.rva_ptr_arr_push_back : sigs.rva_arr8_push_back;
    if (!sigs.rva_render_2d_tree || !push_rva) {
        return false;
    }

    uintptr_t gui_slot = sigs.rva_gui_global_ptr ? (base + sigs.rva_gui_global_ptr) : 0u;

    // Cross-verify prologue offsets (+0x178, +0x1D8, +0x40) and extract g_pGui if needed.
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

// =============================================================================
// 2. CEntityQuadTree::Update — Lightweight Iterative Frustum Walker
// =============================================================================
using FnEntityQuadTreeUpdate = void(__fastcall*)(
    int32_t node_idx,
    int32_t depth,
    uint8_t* tree,
    uint8_t parent_vis,
    void* sys,
    double dt,
    const uint8_t* cam,
    int32_t cam_idx);

FnEntityQuadTreeUpdate g_orig_entity_quadtree_upd = nullptr;

// Exact 4-plane frustum test matching CEntityQuadTree::Update (cam + 0x1B8).
__forceinline bool QuadTreeFrustumTest(const float* aabb, const uint8_t* cam) noexcept {
    const float* plane = reinterpret_cast<const float*>(cam + 0x1B8);
    for (int i = 0; i < 4; ++i, plane += 4) {
        const float nx = plane[0];
        const float ny = plane[1];
        const float nz = plane[2];
        const float d  = plane[3];
        const float px = (nx > 0.0f) ? aabb[0] : aabb[3];
        const float py = (ny > 0.0f) ? aabb[1] : aabb[4];
        const float pz = (nz > 0.0f) ? aabb[2] : aabb[5];
        const float dist = ((ny * py + nx * px) + nz * pz) + d;
        if (dist > 0.0f) {
            return false;
        }
    }
    return true;
}

struct QuadTreeFrame {
    int32_t idx;
    int32_t depth;
    uint8_t parent_vis;
};

template <typename NodeFn, typename RootFallbackFn>
void WalkEntityQuadTreeIterative(int32_t start_idx,
                                 int32_t start_depth,
                                 uint8_t* tree,
                                 uint8_t start_parent_vis,
                                 const uint8_t* cam,
                                 NodeFn&& invoke_single_node,
                                 RootFallbackFn&& invoke_root_fallback,
                                 uint64_t& out_empty_skips) noexcept {
    uint32_t cur_max_depth = *reinterpret_cast<const uint32_t*>(tree);
    uint8_t* nodes = *reinterpret_cast<uint8_t* const*>(tree + 0x10);

    QuadTreeFrame stack[256];
    int32_t sp = 1;
    stack[0] = { start_idx, start_depth, start_parent_vis };

    uint64_t empty_skips = 0u;
    while (sp > 0) {
        const QuadTreeFrame f = stack[--sp];
        const uint8_t* const nd = nodes + static_cast<ptrdiff_t>(f.idx) * 0x30;

        uint8_t vis = 0u;
        bool frustum_passed = false;
        if (f.parent_vis != 0u) {
            if (cam == nullptr) {
                vis = 1u;
                frustum_passed = true;
            } else if (QuadTreeFrustumTest(reinterpret_cast<const float*>(nd), cam)) {
                vis = 1u;
                frustum_passed = true;
            } else {
                vis = (f.depth == 0) ? 1u : 0u;
            }
        } else {
            vis = (f.depth == 0) ? 1u : 0u;
        }

        const int32_t ent_cnt = *reinterpret_cast<const int32_t*>(nd + 0x24);
        if (ent_cnt > 0) {
            if (f.depth == 0 && cam != nullptr && !frustum_passed) {
                // Root forced visible despite failed frustum (or parent_vis==0):
                // delegate root with depth=0 so orig computes vis=1 and recurses.
                out_empty_skips += empty_skips;
                invoke_root_fallback(f.idx, 0, f.parent_vis);
                return;
            }
            invoke_single_node(f.idx, static_cast<int32_t>(cur_max_depth - 1u), vis);
            cur_max_depth = *reinterpret_cast<const uint32_t*>(tree);
            nodes = *reinterpret_cast<uint8_t* const*>(tree + 0x10);
            if (!nodes || cur_max_depth <= 1u) {
                break;
            }
        } else {
            ++empty_skips;
        }

        const uint32_t next_depth = static_cast<uint32_t>(f.depth + 1);
        if (next_depth < cur_max_depth && cur_max_depth <= 12u) {
            const int32_t c0 = f.idx * 4 + 1;
            if (next_depth + 1u == cur_max_depth) {
                // Leaf level: 4-way empty skip avoids pushing/frustum-testing empty leaves.
                const int32_t e0 = *reinterpret_cast<const int32_t*>(nodes + static_cast<ptrdiff_t>(c0 + 0) * 0x30 + 0x24);
                const int32_t e1 = *reinterpret_cast<const int32_t*>(nodes + static_cast<ptrdiff_t>(c0 + 1) * 0x30 + 0x24);
                const int32_t e2 = *reinterpret_cast<const int32_t*>(nodes + static_cast<ptrdiff_t>(c0 + 2) * 0x30 + 0x24);
                const int32_t e3 = *reinterpret_cast<const int32_t*>(nodes + static_cast<ptrdiff_t>(c0 + 3) * 0x30 + 0x24);
                if ((e0 | e1 | e2 | e3) == 0) {
                    empty_skips += 4u;
                } else {
                    for (int32_t ci = 0; ci < 4; ++ci) {
                        const int32_t cidx = c0 + ci;
                        const int32_t ec = *reinterpret_cast<const int32_t*>(
                            nodes + static_cast<ptrdiff_t>(cidx) * 0x30 + 0x24);
                        if (ec <= 0) {
                            ++empty_skips;
                            continue;
                        }
                        uint8_t cvis = 0u;
                        if (vis != 0u) {
                            if (cam == nullptr ||
                                QuadTreeFrustumTest(
                                    reinterpret_cast<const float*>(nodes + static_cast<ptrdiff_t>(cidx) * 0x30), cam)) {
                                cvis = 1u;
                            }
                        }
                        invoke_single_node(cidx, static_cast<int32_t>(cur_max_depth - 1u), cvis);
                        cur_max_depth = *reinterpret_cast<const uint32_t*>(tree);
                        nodes = *reinterpret_cast<uint8_t* const*>(tree + 0x10);
                        if (!nodes || cur_max_depth <= 1u || next_depth >= cur_max_depth || cur_max_depth > 12u) {
                            out_empty_skips += empty_skips;
                            return;
                        }
                    }
                }
            } else if (sp + 4 <= 256) {
                // Push in reverse so children pop in exact original order 0, 1, 2, 3.
                stack[sp++] = { c0 + 3, static_cast<int32_t>(next_depth), vis };
                stack[sp++] = { c0 + 2, static_cast<int32_t>(next_depth), vis };
                stack[sp++] = { c0 + 1, static_cast<int32_t>(next_depth), vis };
                stack[sp++] = { c0 + 0, static_cast<int32_t>(next_depth), vis };
            }
        }
    }

    out_empty_skips += empty_skips;
}

void __fastcall DetourEntityQuadTreeUpdate(int32_t node_idx,
                                           int32_t depth,
                                           uint8_t* tree,
                                           uint8_t parent_vis,
                                           void* sys,
                                           double dt,
                                           const uint8_t* cam,
                                           int32_t cam_idx) noexcept {
    if (!tree) {
        g_orig_entity_quadtree_upd(node_idx, depth, tree, parent_vis, sys, dt, cam, cam_idx);
        return;
    }
    const uint32_t max_depth = *reinterpret_cast<const uint32_t*>(tree);
    uint8_t* const nodes = *reinterpret_cast<uint8_t* const*>(tree + 0x10);
    if (max_depth <= 1u || max_depth > 12u || !nodes ||
        node_idx < 0 || depth < 0 || static_cast<uint32_t>(depth) >= max_depth) {
        g_orig_entity_quadtree_upd(node_idx, depth, tree, parent_vis, sys, dt, cam, cam_idx);
        return;
    }

    uint64_t empty_skips = 0u;
    WalkEntityQuadTreeIterative(
        node_idx,
        depth,
        tree,
        parent_vis,
        cam,
        [&](int32_t idx, int32_t fake_depth, uint8_t vis) noexcept {
            g_orig_entity_quadtree_upd(idx, fake_depth, tree, vis, sys, dt, cam, cam_idx);
        },
        [&](int32_t idx, int32_t orig_depth, uint8_t pvis) noexcept {
            g_orig_entity_quadtree_upd(idx, orig_depth, tree, pvis, sys, dt, cam, cam_idx);
        },
        empty_skips);

    RenderStatShard& st = LocalStats();
    AddStat(st.quadtree_calls, 1u);
    if (empty_skips != 0u) {
        AddStat(st.quadtree_empty_skip, empty_skips);
    }
}

bool ValidateEntityQuadTree(uintptr_t base, const hoi4_sigs::ResolvedSigs& sigs) noexcept {
    if (!sigs.rva_entity_quadtree_upd) {
        return false;
    }
    const uint8_t* const fn = reinterpret_cast<const uint8_t*>(base + sigs.rva_entity_quadtree_upd);
    bool seen_1c0 = false;
    bool seen_24  = false;
    size_t off = 0u;
    while (off < 0x180u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(fn + off, 0x180u - off);
        if (ins.len == 0u) break;
        if (!ins.has_rip_rel && ins.disp_size > 0u) {
            if (ins.disp32 == 0x1C0) seen_1c0 = true;
            if (ins.disp32 == 0x24)  seen_24  = true;
        }
        off += ins.len;
    }
    return seen_1c0 && seen_24;
}

// =============================================================================
// 3. Decision Category Alert — Per-Frame Open-Addressed Bucket Index
// =============================================================================
using FnDecisionCatListUpdate  = void(__fastcall*)(uint8_t* list_view);
using FnDecisionCatAlertUpdate = void(__fastcall*)(uint8_t* cat_ui, uint8_t* icon_widget);
using FnGetPlayerCountry       = uint8_t*(__fastcall*)(const void* tag_ptr);
using FnGetDecisionMgr         = uint8_t*(__fastcall*)(uint8_t* country);
using FnCheckDecision          = uint8_t(__fastcall*)(uint8_t* decision, const void* want_cat, uint8_t* dec_mgr);
using FnWidgetBoolV            = uint8_t(__fastcall*)(uint8_t* widget);
using FnWidgetVoidV            = void(__fastcall*)(uint8_t* widget);

FnDecisionCatListUpdate  g_orig_decision_cat_list_upd  = nullptr;
FnDecisionCatAlertUpdate g_orig_decision_cat_alert_upd = nullptr;

uint8_t* const*    g_dec_gamestate_slot  = nullptr;
FnGetPlayerCountry g_fn_dec_get_country  = nullptr;
FnGetDecisionMgr   g_fn_dec_get_mgr      = nullptr;
FnCheckDecision    g_fn_dec_check        = nullptr;
uint32_t           g_off_decision_cat    = 0xAA0u;
bool               g_dec_alert_ready     = false;

class DecisionCatBucketIndex {
public:
    struct Slot {
        uint32_t  epoch   = 0u;
        uintptr_t cat_key = 0u;
        int32_t   head    = -1;
        int32_t   tail    = -1;
    };

    struct Node {
        uint8_t* dec  = nullptr;
        int32_t  next = -1;
    };

    void Reset() noexcept {
        cached_mgr_     = nullptr;
        cached_data_    = nullptr;
        cached_count_   = -1;
        built_          = false;
        session_epoch_  = g_session_epoch.load(std::memory_order_acquire);
    }

    bool Matches(const uint8_t* mgr, uint8_t* const* data, int32_t count, uint32_t cur_sess) const noexcept {
        return built_ &&
               session_epoch_ == cur_sess &&
               cached_mgr_ == mgr &&
               cached_data_ == data &&
               cached_count_ == count;
    }

    void Build(const uint8_t* mgr,
               uint8_t* const* decisions,
               int32_t count,
               uint32_t cat_off,
               uint32_t cur_sess) noexcept {
        cached_mgr_    = mgr;
        cached_data_   = decisions;
        cached_count_  = count;
        session_epoch_ = cur_sess;
        built_         = true;

        if (slots_.empty()) {
            slots_.resize(1024u);
            epoch_ = 1u;
        } else {
            ++epoch_;
            if (epoch_ == 0u) {
                for (Slot& s : slots_) {
                    s.epoch = 0u;
                }
                epoch_ = 1u;
            }
        }
        unique_cats_ = 0u;

        if (count <= 0 || decisions == nullptr) {
            nodes_.clear();
            return;
        }

        nodes_.resize(static_cast<size_t>(count));
        const uint32_t ep = epoch_;

        for (int32_t i = 0; i < count; ++i) {
            if (i + 4 < count) {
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
            if ((unique_cats_ + 1u) * 2u > static_cast<uint32_t>(slots_.size())) {
                GrowSlots();
            }

            const uint32_t mask = static_cast<uint32_t>(slots_.size() - 1u);
            uint32_t idx = HashKey(cat, mask);
            for (;;) {
                Slot& s = slots_[idx];
                if (s.epoch != ep) {
                    s.epoch   = ep;
                    s.cat_key = cat;
                    s.head    = i;
                    s.tail    = i;
                    ++unique_cats_;
                    break;
                }
                if (s.cat_key == cat) {
                    nodes_[static_cast<size_t>(s.tail)].next = i;
                    s.tail = i;
                    break;
                }
                idx = (idx + 1u) & mask;
            }
        }
    }

    int32_t FindHead(uintptr_t cat_key) const noexcept {
        if (!built_ || unique_cats_ == 0u || slots_.empty()) {
            return -1;
        }
        const uint32_t mask = static_cast<uint32_t>(slots_.size() - 1u);
        const uint32_t ep   = epoch_;
        uint32_t idx = HashKey(cat_key, mask);
        for (;;) {
            const Slot& s = slots_[idx];
            if (s.epoch != ep) {
                return -1;
            }
            if (s.cat_key == cat_key) {
                return s.head;
            }
            idx = (idx + 1u) & mask;
        }
    }

    const Node* Nodes() const noexcept {
        return nodes_.data();
    }

private:
    static __forceinline uint32_t HashKey(uintptr_t key, uint32_t mask) noexcept {
        uint64_t x = static_cast<uint64_t>(key);
        x ^= x >> 33u;
        x *= 0xFF51AFD7ED558CCDULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & mask;
    }

    void GrowSlots() noexcept {
        const size_t new_cap = slots_.size() * 2u;
        std::vector<Slot> next_slots(new_cap);
        const uint32_t mask = static_cast<uint32_t>(new_cap - 1u);
        const uint32_t ep   = epoch_;
        for (const Slot& old_s : slots_) {
            if (old_s.epoch != ep) continue;
            uint32_t idx = HashKey(old_s.cat_key, mask);
            while (next_slots[idx].epoch == ep) {
                idx = (idx + 1u) & mask;
            }
            next_slots[idx] = old_s;
        }
        slots_.swap(next_slots);
    }

    std::vector<Slot> slots_;
    std::vector<Node> nodes_;
    const uint8_t*    cached_mgr_    = nullptr;
    uint8_t* const*   cached_data_   = nullptr;
    int32_t           cached_count_  = -1;
    uint32_t          epoch_         = 1u;
    uint32_t          unique_cats_   = 0u;
    uint32_t          session_epoch_ = 0u;
    bool              built_         = false;
};

thread_local uint32_t               t_cat_list_depth = 0u;
thread_local bool                   t_in_alert_check = false;
thread_local DecisionCatBucketIndex t_dec_cat_index;

struct CatListScopeGuard {
    CatListScopeGuard() noexcept {
        ++t_cat_list_depth;
        if (t_cat_list_depth == 1u && !t_in_alert_check) {
            t_dec_cat_index.Reset();
        }
    }
    ~CatListScopeGuard() noexcept {
        --t_cat_list_depth;
        if (t_cat_list_depth == 0u && !t_in_alert_check) {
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
    if (t_cat_list_depth == 0u || t_in_alert_check || !g_dec_alert_ready ||
        !cat_ui || !icon_widget || !g_dec_gamestate_slot) {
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

    uint8_t* const* const decisions = *reinterpret_cast<uint8_t* const* const*>(dec_mgr + 0x38);
    const int32_t count = *reinterpret_cast<const int32_t*>(dec_mgr + 0x44);

    const uint32_t cur_sess = g_session_epoch.load(std::memory_order_acquire);
    if (!t_dec_cat_index.Matches(dec_mgr, decisions, count, cur_sess)) {
        t_dec_cat_index.Build(dec_mgr, decisions, count, g_off_decision_cat, cur_sess);
    }

    const uintptr_t want_cat = *reinterpret_cast<const uintptr_t*>(cat_ui + 0x608);
    int32_t idx = t_dec_cat_index.FindHead(want_cat);
    const DecisionCatBucketIndex::Node* const nodes = t_dec_cat_index.Nodes();

    AddStat(LocalStats().dec_cat_bucket_hits, 1u);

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

    // Dynamically extract and verify the category pointer offset inside FnCheckDecision.
    const uint8_t* const chk_fn = reinterpret_cast<const uint8_t*>(post_calls[2]);
    uint32_t extracted_cat_off = 0u;
    size_t coff = 0u;
    while (coff < 0x30u) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(chk_fn + coff, 0x30u - coff);
        if (ins.len == 0u) break;
        // cmp qword ptr [rcx + disp32], rdx  (opcode 0x39, base_reg == 1 (RCX))
        if (!ins.has_rip_rel && ins.disp_size == 4u &&
            chk_fn[coff + ins.opcode_off] == 0x39u && ins.base_reg == 1u && ins.disp32 > 0) {
            extracted_cat_off = static_cast<uint32_t>(ins.disp32);
            break;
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

// =============================================================================
// 4. GatherOverlayGuiObjs — 2-Stage Software-Prefetched Reverse Scan
// =============================================================================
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

    // 2-stage software prefetch: i-6 fetches node+0x148, i-2 fetches gui_obj+0x74.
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
            // Exact match for (f75 & 0x08) != 0 && (f74 & 0x04) != 0 && (f75 & 0x04) == 0.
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
    AddStat(LocalStats().overlay_gather_hits, 1u);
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

// =============================================================================
// Offline Unit Tests — Bit-Exact Parity Against Independent Reference Models
// =============================================================================
struct TestPtrArray {
    PdxPtrArray          hdr{};
    std::vector<void*>   storage;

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

struct alignas(16) Mock2dNode {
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

        // Verify all zeroed stack buffers and flag == 0.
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
    *reinterpret_cast<float*>(n.raw + 0x90) = -123.0f; // sentinel to detect unwanted writes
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
        parent.child_storage.push_back(k->raw);
    }
    *reinterpret_cast<uint8_t***>(parent.raw + 0xD0) =
        parent.child_storage.empty() ? nullptr : parent.child_storage.data();
    *reinterpret_cast<int32_t*>(parent.raw + 0xDC) =
        static_cast<int32_t>(parent.child_storage.size());
}

// Independent 3-pass BFS reference matching original CGraphics::Render2dTree + 0x2320030 + 0x22A7330.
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
    const int32_t vp[2]    = { 1920, 1080 };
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

    struct Scenario {
        bool           has_init_clip;
        bool           want_hit;
        bool           want_overlay;
        uint8_t        b_gui_flag;
        float          init_scale;
    };

    const Scenario scenarios[] = {
        { false, true,  true,  0u, 1.0f  },
        { true,  true,  true,  1u, 1.25f },
        { false, false, true,  0u, 0.8f  },
        { true,  true,  false, 0u, 1.0f  },
        { false, false, false, 1u, 1.5f  },
    };

    for (const Scenario& sc : scenarios) {
        Mock2dNode fast_nodes[11]{};
        Mock2dNode ref_nodes[11]{};

        auto setup_tree = [&](Mock2dNode (&nodes)[11]) {
            // 0: root (invisible container with clip_mode=1 and node_scale=1.25f)
            InitMock2dNode(nodes[0], 12.0f, -8.0f, 0u, 1u, 1.25f, 0u, 1, rect_root, 0u, 0u, nullptr, 0.0f);
            // 1: visible child, clip_mode=0 (inherits), anchor_local=1, hit returns 1.0f
            InitMock2dNode(nodes[1], 15.0f, 20.0f, 1u, 1u, 2.0f, 1u, 0, nullptr, 0u, 0u, &dummy_owner_a, 1.0f, 30.0f, 40.0f, 100, 60);
            // 2: invisible leaf (should be skipped without writing coords!)
            InitMock2dNode(nodes[2], 99.0f, 99.0f, 0u, 1u, 0.5f, 0u, 0, nullptr, 0u, 0u, &dummy_owner_a, 1.0f);
            // 3: invisible leaf with traverse_children=0 even though it has a child pointer
            InitMock2dNode(nodes[3], 50.0f, 50.0f, 0u, 0u, 0.5f, 0u, 0, nullptr, 0u, 0u, nullptr, 0.0f);
            // 4: visible child with clip_mode=1 (intersects parent), hit returns NaN -> MUST HIT!
            InitMock2dNode(nodes[4], -10.0f, 5.0f, 1u, 1u, 0.0f, 0u, 1, rect_tight, 0u, 0u, &dummy_owner_b, nan_f, 10.0f, 20.0f, 80, 40);
            // 5: visible child with bForceHit=1, owner_gui=nullptr (hits only when b_gui_flag==0)
            InitMock2dNode(nodes[5], 3.0f, 4.0f, 1u, 0u, 0.0f, 1u, 2, nullptr, 0u, 1u, nullptr, 0.0f);
            // 6: visible child with clip_mode=1 rect_miss (mouse*scale = 150, 100 outside [300..400] -> clip reject!)
            InitMock2dNode(nodes[6], 1.0f, 2.0f, 1u, 0u, 0.0f, 0u, 1, rect_miss, 1u, 0u, &dummy_owner_a, 1.0f);
            // 7: invisible container with tiny node_scale=0.0005f (<=0.001f, must NOT alter scale)
            InitMock2dNode(nodes[7], 7.0f, -3.0f, 0u, 1u, 0.0005f, 0u, 0, nullptr, 0u, 0u, nullptr, 0.0f);
            // 8: grandchild under 1, hit returns 0.0f (miss)
            InitMock2dNode(nodes[8], 4.0f, 6.0f, 1u, 0u, 0.0f, 0u, 0, nullptr, 0u, 0u, &dummy_owner_b, 0.0f, 5.0f, 5.0f, 20, 20);
            // 9: grandchild under 7, hit returns -0.25f (hit), clip_mode=2 (no clip)
            InitMock2dNode(nodes[9], 8.0f, 9.0f, 1u, 0u, 0.0f, 1u, 2, nullptr, 0u, 0u, &dummy_owner_a, -0.25f, 12.0f, 14.0f, 50, 30);
            // 10: unreachable child under node 3 (traverse_children=0)
            InitMock2dNode(nodes[10], 1.0f, 1.0f, 1u, 0u, 0.0f, 0u, 0, nullptr, 0u, 0u, &dummy_owner_a, 1.0f);

            LinkMockChildren(nodes[0], { &nodes[1], &nodes[2], &nodes[3], &nodes[4], &nodes[5], &nodes[6], &nodes[7] });
            LinkMockChildren(nodes[1], { &nodes[8] });
            LinkMockChildren(nodes[3], { &nodes[10] });
            LinkMockChildren(nodes[7], { &nodes[9] });
        };

        setup_tree(fast_nodes);
        setup_tree(ref_nodes);

        const float init_pos[2] = { 5.0f, -10.0f };
        const int32_t* const iclip = sc.has_init_clip ? rect_init : nullptr;

        TestPtrArray f_render, f_hit, f_overlay;
        f_render.Init(2); // Force slow_push growth path too!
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

        // Verify invisible leaf skips counted (>= 2: nodes[2] and nodes[3]).
        if (leaf_skips != 2u) {
            return false;
        }

        auto check_array = [&](const TestPtrArray& fa, const std::vector<void*>& ra) -> bool {
            if (static_cast<size_t>(fa.hdr.size) != ra.size()) return false;
            for (size_t i = 0u; i < ra.size(); ++i) {
                const ptrdiff_t f_idx = reinterpret_cast<Mock2dNode*>(fa.hdr.data[i]) - fast_nodes;
                const ptrdiff_t r_idx = reinterpret_cast<Mock2dNode*>(ra[i]) - ref_nodes;
                if (f_idx != r_idx) return false;
            }
            return true;
        };

        if (!check_array(f_render, r_render)) return false;
        if (sc.want_hit && !check_array(f_hit, r_hit)) return false;
        if (sc.want_overlay && !check_array(f_overlay, r_overlay)) return false;

        // Verify bit-exact field parity across EVERY node (including untouched invisible leaves!).
        for (int i = 0; i < 11; ++i) {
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

bool TestEntityQuadTree() noexcept {
    // 4-level quadtree: 1 + 4 + 16 + 64 = 85 nodes (stride 0x30 = 48B)
    constexpr uint32_t kMaxDepth  = 4u;
    constexpr int32_t  kNodeCount = 1 + 4 + 16 + 64;
    std::vector<uint8_t> node_buf(static_cast<size_t>(kNodeCount) * 0x30u, 0u);

    // Populate AABBs and mixed empty / non-empty entity counts.
    for (int32_t i = 0; i < kNodeCount; ++i) {
        uint8_t* const nd = node_buf.data() + static_cast<size_t>(i) * 0x30u;
        float* const aabb = reinterpret_cast<float*>(nd);
        // Spread nodes across X in [-100, 100], Y in [0, 10], Z in [-50, 50]
        const float x0 = -100.0f + static_cast<float>((i * 17) % 180);
        aabb[0] = x0;
        aabb[1] = 0.0f;
        aabb[2] = -20.0f + static_cast<float>((i * 11) % 40);
        aabb[3] = x0 + 15.0f;
        aabb[4] = 10.0f;
        aabb[5] = aabb[2] + 15.0f;

        // Leave most leaves empty so 4-way empty skip triggers heavily.
        int32_t ent_cnt = 0;
        if (i == 0 || i == 2 || i == 7 || i == 21 || i == 24 || i == 37 || i == 60 || i == 84) {
            ent_cnt = (i % 5) + 1;
        }
        *reinterpret_cast<int32_t*>(nd + 0x24) = ent_cnt;
    }

    alignas(16) uint8_t tree[0x20]{};
    *reinterpret_cast<uint32_t*>(tree + 0x00) = kMaxDepth;
    *reinterpret_cast<uint8_t**>(tree + 0x10) = node_buf.data();

    // Camera A: normal frustum (root passes, some subtrees culled)
    alignas(16) uint8_t cam_normal[0x200]{};
    {
        float* const p = reinterpret_cast<float*>(cam_normal + 0x1B8);
        // Plane 0: +x - 40 > 0 culls x0 > 40
        p[0] = 1.0f;  p[1] = 0.0f;  p[2] = 0.0f;  p[3] = -40.0f;
        // Plane 1: -x - 60 > 0 culls x1 < -60
        p[4] = -1.0f; p[5] = 0.0f;  p[6] = 0.0f;  p[7] = -60.0f;
        // Plane 2: +z - 25 > 0 culls z0 > 25
        p[8] = 0.0f;  p[9] = 0.0f;  p[10] = 1.0f; p[11] = -25.0f;
        // Plane 3: -y - 100 > 0 never culls
        p[12] = 0.0f; p[13] = -1.0f; p[14] = 0.0f; p[15] = -100.0f;
    }

    // Camera B: root fails frustum (d = +500 always culls) -> depth==0 MUST still get vis=1!
    alignas(16) uint8_t cam_cull_all[0x200]{};
    {
        float* const p = reinterpret_cast<float*>(cam_cull_all + 0x1B8);
        p[0] = 1.0f; p[1] = 0.0f; p[2] = 0.0f; p[3] = 500.0f;
        p[4] = 0.0f; p[5] = 0.0f; p[6] = 0.0f; p[7] = 0.0f;
        p[8] = 0.0f; p[9] = 0.0f; p[10] = 0.0f; p[11] = 0.0f;
        p[12] = 0.0f; p[13] = 0.0f; p[14] = 0.0f; p[15] = 0.0f;
    }

    struct Visit { int32_t idx; uint8_t vis; };

    auto run_ref = [&](int32_t idx, int32_t depth, uint8_t pvis, const uint8_t* cam,
                       std::vector<Visit>& out, auto& self_ref) -> void {
        const uint8_t* const nd = node_buf.data() + static_cast<size_t>(idx) * 0x30u;
        uint8_t vis = 0u;
        if (pvis != 0u) {
            if (cam == nullptr || QuadTreeFrustumTest(reinterpret_cast<const float*>(nd), cam)) {
                vis = 1u;
            } else {
                vis = (depth == 0) ? 1u : 0u;
            }
        } else {
            vis = (depth == 0) ? 1u : 0u;
        }
        if (*reinterpret_cast<const int32_t*>(nd + 0x24) > 0) {
            out.push_back({ idx, vis });
        }
        if (static_cast<uint32_t>(depth + 1) < kMaxDepth) {
            const int32_t c0 = idx * 4 + 1;
            for (int32_t ci = 0; ci < 4; ++ci) {
                self_ref(c0 + ci, depth + 1, vis, cam, out, self_ref);
            }
        }
    };

    struct QtCase {
        int32_t        start_idx;
        int32_t        start_depth;
        uint8_t        parent_vis;
        const uint8_t* cam;
    };

    const QtCase cases[] = {
        { 0, 0, 1u, cam_normal   },
        { 0, 0, 1u, cam_cull_all },
        { 0, 0, 0u, cam_normal   },
        { 0, 0, 1u, nullptr      },
        { 0, 0, 0u, nullptr      },
        { 2, 1, 1u, cam_normal   },
        { 2, 1, 0u, nullptr      },
    };

    for (const QtCase& tc : cases) {
        std::vector<Visit> ref_visits;
        run_ref(tc.start_idx, tc.start_depth, tc.parent_vis, tc.cam, ref_visits, run_ref);

        std::vector<Visit> fast_visits;
        uint64_t empty_skips = 0u;

        auto run_fast = [&](int32_t s_idx, int32_t s_depth, uint8_t s_pvis, auto& self_fast) -> void {
            WalkEntityQuadTreeIterative(
                s_idx, s_depth, tree, s_pvis, tc.cam,
                [&](int32_t idx, int32_t fake_depth, uint8_t vis) noexcept {
                    // Simulate exact g_orig single-node vis calculation with fake_depth = max_depth - 1!
                    const uint8_t* const nd = node_buf.data() + static_cast<size_t>(idx) * 0x30u;
                    uint8_t orig_vis = 0u;
                    if (vis != 0u) {
                        if (tc.cam == nullptr || QuadTreeFrustumTest(reinterpret_cast<const float*>(nd), tc.cam)) {
                            orig_vis = 1u;
                        } else {
                            orig_vis = (fake_depth == 0) ? 1u : 0u;
                        }
                    } else {
                        orig_vis = (fake_depth == 0) ? 1u : 0u;
                    }
                    fast_visits.push_back({ idx, orig_vis });
                },
                [&](int32_t idx, int32_t orig_depth, uint8_t pvis) noexcept {
                    // Simulate exact g_orig root fallback: updates root with vis=1, recurses into 4 children via detour!
                    (void)pvis;
                    fast_visits.push_back({ idx, 1u });
                    if (static_cast<uint32_t>(orig_depth + 1) < kMaxDepth) {
                        const int32_t c0 = idx * 4 + 1;
                        for (int32_t ci = 0; ci < 4; ++ci) {
                            self_fast(c0 + ci, orig_depth + 1, 1u, self_fast);
                        }
                    }
                },
                empty_skips);
        };

        run_fast(tc.start_idx, tc.start_depth, tc.parent_vis, run_fast);

        if (fast_visits.size() != ref_visits.size()) return false;
        for (size_t i = 0u; i < ref_visits.size(); ++i) {
            if (fast_visits[i].idx != ref_visits[i].idx ||
                fast_visits[i].vis != ref_visits[i].vis) {
                return false;
            }
        }
        if (tc.start_depth == 0 && empty_skips < 60u) {
            return false;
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
        // Leave categories 50..59 empty, include cat==0 entries, duplicates, and late-matching entries.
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
    const uint32_t sess = g_session_epoch.load(std::memory_order_acquire);
    idx_tbl.Build(&fake_mgr, dec_ptrs.data(), kNumDecs, kTestCatOff, sess);

    if (!idx_tbl.Matches(&fake_mgr, dec_ptrs.data(), kNumDecs, sess)) return false;
    if (idx_tbl.Matches(&fake_mgr, dec_ptrs.data(), kNumDecs - 1, sess)) return false;

    // Query all 60 categories plus nullptr (0).
    for (int32_t c = -1; c < kNumCats; ++c) {
        const uintptr_t want = (c < 0) ? 0u : reinterpret_cast<uintptr_t>(&fake_cats[c]);

        // Linear reference scan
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

        // Bucket index query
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

    // Verify epoch reset invalidates cache cleanly.
    OnRenderAccelSessionReset();
    const uint32_t sess2 = g_session_epoch.load(std::memory_order_acquire);
    if (idx_tbl.Matches(&fake_mgr, dec_ptrs.data(), kNumDecs, sess2)) return false;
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
                // Sweep all flag combinations across f74 and f75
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

} // namespace

// =============================================================================
// Public Module API
// =============================================================================
void InstallRenderAccelHooks(uintptr_t base,
                             const hoi4_sigs::ResolvedSigs& sigs,
                             uint32_t& hooks_installed,
                             uint32_t& hooks_failed) noexcept {
    // 1. CGraphics::Render2dTree single-pass iterative pre-order DFS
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

    // 2. CEntityQuadTree::Update lightweight iterative frustum walker
    if (ValidateEntityQuadTree(base, sigs)) {
        InstallOneInlineHook(
            base,
            "CEntityQuadTree::Update",
            sigs.rva_entity_quadtree_upd,
            sigs.near_entity_quadtree_upd,
            reinterpret_cast<void*>(&DetourEntityQuadTreeUpdate),
            reinterpret_cast<void**>(&g_orig_entity_quadtree_upd),
            hooks_installed,
            hooks_failed);
    }

    // 3. Decision category alert per-frame open-addressed bucket index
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
            InstallOneInlineHook(
                base,
                "DecisionCatAlertUpdate",
                sigs.rva_decision_cat_alert_upd,
                sigs.near_decision_cat_alert_upd,
                reinterpret_cast<void*>(&DetourDecisionCatAlertUpdate),
                reinterpret_cast<void**>(&g_orig_decision_cat_alert_upd),
                hooks_installed,
                hooks_failed);
        }
    }

    // 4. GatherOverlayGuiObjs 2-stage software-prefetched reverse scan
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
}

void OnRenderAccelSessionReset() noexcept {
    g_session_epoch.fetch_add(1u, std::memory_order_acq_rel);
    t_dec_cat_index.Reset();
}

void GetRenderAccelStats(RenderAccelStats& out) noexcept {
    out = RenderAccelStats{};
    out.hooks_installed = g_hooks_installed.load(std::memory_order_relaxed);
    out.hooks_failed    = g_hooks_failed.load(std::memory_order_relaxed);
    for (uint32_t i = 0u; i < kStatShards; ++i) {
        out.render2d_calls      += g_stat_shards[i].render2d_calls.load(std::memory_order_relaxed);
        out.render2d_leaf_skips += g_stat_shards[i].render2d_leaf_skips.load(std::memory_order_relaxed);
        out.quadtree_calls      += g_stat_shards[i].quadtree_calls.load(std::memory_order_relaxed);
        out.quadtree_empty_skip += g_stat_shards[i].quadtree_empty_skip.load(std::memory_order_relaxed);
        out.dec_cat_bucket_hits += g_stat_shards[i].dec_cat_bucket_hits.load(std::memory_order_relaxed);
        out.overlay_gather_hits += g_stat_shards[i].overlay_gather_hits.load(std::memory_order_relaxed);
    }
}

bool RunRenderAccelUnitTests() noexcept {
    if (!TestRender2dTree())           return false;
    if (!TestEntityQuadTree())         return false;
    if (!TestDecisionCatBucketIndex()) return false;
    if (!TestGatherOverlayGuiObjs())   return false;
    return true;
}

} // namespace hoi4_accel
