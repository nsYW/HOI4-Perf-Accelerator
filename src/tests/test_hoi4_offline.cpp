#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "hoi4_sigs.h"
#include "body_contract.h"
#include "hoi4_startup.h"
#include "hoi4_save_accel.h"
#include "hoi4_mp_accel.h"
#include "hoi4_sim_accel.h"
#include "hoi4_supply_pwch.h"
#include "hoi4_kswi_jit.h"
#include "hoi4_jzmc_accel.h"
#include "hoi4_unit_ai_accel.h"
#include "hoi4_render_accel.h"
#include "hoi4_version.h"
#include "slab_alloc.h"
#include "os_tune.h"
#include "frame_governor_core.h"
#include "physfs_vfs_cache.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

bool MapPeImageOffline(const char* path, std::vector<uint8_t>& out_img) {
    FILE* fp = nullptr;
    if (fopen_s(&fp, path, "rb") != 0 || !fp) return false;
    fseek(fp, 0, SEEK_END);
    const long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0x1000) { fclose(fp); return false; }

    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    const size_t nread = fread(raw.data(), 1, raw.size(), fp);
    fclose(fp);
    if (nread != raw.size()) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
    const uint32_t hdr_sz = nt->OptionalHeader.SizeOfHeaders;
    out_img.assign(img_sz, 0);
    std::memcpy(out_img.data(), raw.data(), std::min<size_t>(hdr_sz, raw.size()));

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData == 0) continue;
        if (sec[i].PointerToRawData + sec[i].SizeOfRawData > raw.size()) continue;
        if (sec[i].VirtualAddress >= img_sz) continue;
        const size_t copy_len = std::min<size_t>(
            sec[i].SizeOfRawData, static_cast<size_t>(img_sz - sec[i].VirtualAddress));
        std::memcpy(out_img.data() + sec[i].VirtualAddress,
                    raw.data() + sec[i].PointerToRawData, copy_len);
    }
    return true;
}

bool RunMimallocUnitTest() {
    if (!eng::slab::InitSlabArenaForTest()) {
        printf("[FAIL] InitSlabArenaForTest failed\n");
        return false;
    }
    if (!eng::slab::TestVerifyNtdllPrologues()) {
        printf("[FAIL] TestVerifyNtdllPrologues failed\n");
        return false;
    }
    constexpr size_t kSizes[] = {8, 16, 24, 32, 64, 128, 256, 512, 1024, 4096};
    for (size_t sz : kSizes) {
        void* p = eng::slab::TestSlabAlloc(sz, true);
        if (!p || !eng::slab::TestIsInSlabArena(p)) {
            printf("[FAIL] TestSlabAlloc(%zu) failed\n", sz);
            return false;
        }
        const size_t usable = eng::slab::TestSlabSize(p);
        if (usable < sz) {
            printf("[FAIL] TestSlabSize(%zu) = %zu\n", sz, usable);
            return false;
        }
        std::memset(p, 0x5A, sz);
        void* p2 = eng::slab::TestSlabReAlloc(p, sz * 2, false, false);
        if (!p2 || eng::slab::TestSlabSize(p2) < sz * 2) {
            printf("[FAIL] TestSlabReAlloc(%zu -> %zu) failed\n", sz, sz * 2);
            return false;
        }
        eng::slab::TestSlabFree(p2);
    }
    printf("[PASS] mimalloc v2.1.9 slab arena + ntdll prologue verification\n");
    return true;
}

bool RunFrameGovernorPureTest() {
    ckit::frame::GovernorCore gov;
    ckit::frame::GovernorPolicy pol{};
    pol.fg_speed5_decouple  = true;
    pol.fg_speed5_render_ms = 66.0;
    pol.fg_idle_grace_ms    = 400u;
    gov.Init(pol);
    gov.NotifyRenderCompletedAt(1000.0);

    if (!gov.ShouldSkipForegroundVisualsPure(1030.0, 500u, false)) {
        printf("[FAIL] Expected skip within 66ms render window while idle\n");
        return false;
    }
    if (gov.ShouldSkipForegroundVisualsPure(1030.0, 100u, false)) {
        printf("[FAIL] Must NOT skip during user input grace window\n");
        return false;
    }
    if (gov.ShouldSkipForegroundVisualsPure(1030.0, 500u, true)) {
        printf("[FAIL] Must NOT skip when pending input message exists\n");
        return false;
    }
    if (gov.ShouldSkipForegroundVisualsPure(1070.0, 500u, false)) {
        printf("[FAIL] Must render once 66ms interval elapsed\n");
        return false;
    }

    // Verify 60 FPS (16ms) foreground Speed-5 cap is honored (not erroneously clamped to 33ms/30 FPS)
    ckit::frame::GovernorCore gov60;
    ckit::frame::GovernorPolicy pol60{};
    pol60.fg_speed5_decouple  = true;
    pol60.fg_speed5_render_ms = 16.0;
    pol60.fg_idle_grace_ms    = 0u;
    gov60.Init(pol60);
    gov60.NotifyRenderCompletedAt(1000.0);
    if (!gov60.ShouldSkipForegroundVisualsPure(1010.0, 0u, false)) {
        printf("[FAIL] Expected 60 FPS skip at dt=10ms (<16ms)\n");
        return false;
    }
    if (gov60.ShouldSkipForegroundVisualsPure(1018.0, 0u, false)) {
        printf("[FAIL] Expected 60 FPS render at dt=18ms (>=16ms), NOT 30 FPS clamp!\n");
        return false;
    }
    printf("[PASS] FrameGovernorCore Speed-5 60 FPS & 0ms input-wake invariants\n");
    return true;
}

bool RunStartupAccelUnitTest() {
    using hoi4_startup::ComputeAdaptivePhysfsReadBufferSize;
    if (ComputeAdaptivePhysfsReadBufferSize(1048576ULL, 512LL) != 4096ULL) return false;
    if (ComputeAdaptivePhysfsReadBufferSize(1048576ULL, 4097LL) != 8192ULL) return false;
    if (ComputeAdaptivePhysfsReadBufferSize(1048576ULL, -1LL) != 1048576ULL) return false;
    if (ComputeAdaptivePhysfsReadBufferSize(1048576ULL, 0LL) != 1048576ULL) return false;
    if (ComputeAdaptivePhysfsReadBufferSize(1048576ULL, 2097152LL) != 1048576ULL) return false;
    if (ComputeAdaptivePhysfsReadBufferSize(65536ULL, 1024LL) != 65536ULL) return false;
    printf("[PASS] StartupAccel adaptive PHYSFS_setBuffer read clamp exact\n");
    return true;
}

} // namespace

int main(int argc, char** argv) {
    printf("=== %s v%s Offline Verification Suite ===\n",
           HOI4_PERF_PRODUCT_NAME, HOI4_PERF_VERSION_STR);

    eng::os::InitOsTune();
    printf("[INFO] Host Topology: %s\n", eng::os::GetTopologyInfo().summary);

    if (!RunMimallocUnitTest()) return 1;
    if (!RunFrameGovernorPureTest()) return 1;
    if (!RunStartupAccelUnitTest()) return 1;
    if (!hoi4_sim::RunSimAccelUnitTests()) {
        printf("[FAIL] SimAccel unit tests failed!\n");
        return 1;
    }
    if (!hoi4_accel::RunSupplyPwchUnitTests()) {
        printf("[FAIL] Module B Supply P-WCH unit tests failed!\n");
        return 1;
    }
    printf("[PASS] Module B Supply P-WCH / Naval Diff / TLS FlatGenMemo / SparseRetain unit tests\n");
    if (!hoi4_accel::RunKswiJitUnitTests()) {
        printf("[FAIL] Module C K-SWI / Layer-2 W^X JIT / Idea SSE2 / S-FOLD Trade unit tests failed!\n");
        return 1;
    }
    printf("[PASS] Module C K-SWI / Layer-2 W^X JIT / Idea SSE2 / S-FOLD Trade unit tests\n");
    if (!hoi4_accel::RunJzmcAccelUnitTests()) {
        printf("[FAIL] Module D J-ZMC / Zero-Alloc ScriptVar / StrHash / Trade BitMatrix unit tests failed!\n");
        return 1;
    }
    printf("[PASS] Module D J-ZMC / Zero-Alloc ScriptVar / StrHash / Trade BitMatrix unit tests\n");
    if (!hoi4_accel::RunUnitAiAccelUnitTests()) {
        printf("[FAIL] Module E AI Role / Diplo / Reinforcement / Attrition / Naval Comp unit tests failed!\n");
        return 1;
    }
    printf("[PASS] Module E AI Role / Diplo / Reinforcement / Attrition / Naval Comp unit tests\n");
    if (!hoi4_accel::RunRenderAccelUnitTests()) {
        printf("[FAIL] Module F Render2dTree / EntityQuadTree / Decision Bucket / Overlay unit tests failed!\n");
        return 1;
    }
    printf("[PASS] Module F Render2dTree / EntityQuadTree / Decision Bucket / Overlay unit tests\n");

    // Verify sig_engine Normalized Body & Struct-Displacement Contract auto-sleep invariants
    {
        // Function A: mov rbx,[r8+0xB0]; movsxd rax,[r8+0xBC]; call +0x1234; cmp ebx,0x4E; ret
        static constexpr uint8_t kFnBase[] = {
            0x49, 0x8B, 0x98, 0xB0, 0x00, 0x00, 0x00,
            0x49, 0x63, 0x80, 0xBC, 0x00, 0x00, 0x00,
            0xE8, 0x34, 0x12, 0x00, 0x00,
            0x83, 0xFB, 0x4E,
            0xC3
        };
        // Function B: relocated CALL target (+0x5678) -> MUST match BOTH disp_hash & body_hash!
        static constexpr uint8_t kFnReloc[] = {
            0x49, 0x8B, 0x98, 0xB0, 0x00, 0x00, 0x00,
            0x49, 0x63, 0x80, 0xBC, 0x00, 0x00, 0x00,
            0xE8, 0x78, 0x56, 0x00, 0x00,
            0x83, 0xFB, 0x4E,
            0xC3
        };
        // Function C: struct field shifted +8 (0xB0->0xB8, 0xBC->0xC4) -> MUST fail contract!
        static constexpr uint8_t kFnShift[] = {
            0x49, 0x8B, 0x98, 0xB8, 0x00, 0x00, 0x00,
            0x49, 0x63, 0x80, 0xC4, 0x00, 0x00, 0x00,
            0xE8, 0x34, 0x12, 0x00, 0x00,
            0x83, 0xFB, 0x4E,
            0xC3
        };
        // Function D: loop stat count shifted (0x4E->0x4F) -> MUST fail contract!
        static constexpr uint8_t kFnStat[] = {
            0x49, 0x8B, 0x98, 0xB0, 0x00, 0x00, 0x00,
            0x49, 0x63, 0x80, 0xBC, 0x00, 0x00, 0x00,
            0xE8, 0x34, 0x12, 0x00, 0x00,
            0x83, 0xFB, 0x4F,
            0xC3
        };
        // Function E/F: mid-function single-byte 0xCC (__debugbreak assert!) BEFORE shifted struct offset
        // Regression test from HOI4 1.20.3 Delete2DObject: must NOT stop hashing at single 0xCC!
        static constexpr uint8_t kFnAssertBase[] = {
            0x48, 0x83, 0xEC, 0x20, 0xCC,
            0x48, 0x8B, 0x87, 0x10, 0x01, 0x00, 0x00,
            0xC3
        };
        static constexpr uint8_t kFnAssertShift[] = {
            0x48, 0x83, 0xEC, 0x20, 0xCC,
            0x48, 0x8B, 0x87, 0x18, 0x01, 0x00, 0x00,
            0xC3
        };
        const auto d_base  = sig_engine::ComputeNormalizedBodyContract(kFnBase, sizeof(kFnBase));
        const auto d_reloc = sig_engine::ComputeNormalizedBodyContract(kFnReloc, sizeof(kFnReloc));
        const auto d_shift = sig_engine::ComputeNormalizedBodyContract(kFnShift, sizeof(kFnShift));
        const auto d_stat  = sig_engine::ComputeNormalizedBodyContract(kFnStat, sizeof(kFnStat));
        const auto d_asrt0 = sig_engine::ComputeNormalizedBodyContract(kFnAssertBase, sizeof(kFnAssertBase));
        const auto d_asrt1 = sig_engine::ComputeNormalizedBodyContract(kFnAssertShift, sizeof(kFnAssertShift));
        if (d_base.disp_hash == 0ULL || d_base.body_hash == 0ULL ||
            d_base.disp_hash != d_reloc.disp_hash || d_base.body_hash != d_reloc.body_hash ||
            d_base.disp_hash == d_shift.disp_hash || d_base.disp_hash == d_stat.disp_hash ||
            d_asrt0.disp_hash == d_asrt1.disp_hash) {
            printf("[FAIL] BodyContract unit test failed!\n");
            return 1;
        }
        printf("[PASS] sig_engine Normalized Body & Struct-Displacement Contract auto-sleep unit tests (incl. 0xCC assert regression)\n");
    }

    if (argc >= 4 && std::strcmp(argv[1], "--dump-contracts") == 0) {
        std::vector<uint8_t> dimg;
        if (!MapPeImageOffline(argv[2], dimg)) {
            printf("[FAIL] Failed to map PE image: %s\n", argv[2]);
            return 2;
        }
        hoi4_sigs::ResolvedSigs ds{};
        if (!hoi4_sigs::ResolveHoi4Sigs(reinterpret_cast<uintptr_t>(dimg.data()), false, nullptr, ds, 0u)) {
            printf("[FAIL] 0-RVA solve failed during --dump-contracts!\n");
            return 3;
        }
        if (!hoi4_sigs::DumpHoi4BodyContractsHeader(reinterpret_cast<uintptr_t>(dimg.data()), false, ds, argv[3])) {
            printf("[FAIL] Failed to write contracts header: %s\n", argv[3]);
            return 4;
        }
        printf("[PASS] Dumped HOI4 body contracts header to %s (ts=0x%08X img=0x%X)\n",
               argv[3], ds.pe_timestamp, ds.pe_size_of_image);
        return 0;
    }

    if (argc < 2) {
        printf("[INFO] No hoi4.exe path passed; skipping live PE 0-RVA verification.\n");
        return 0;
    }

    const char* exe_path = argv[1];
    std::vector<uint8_t> img;
    if (!MapPeImageOffline(exe_path, img)) {
        printf("[FAIL] Failed to map PE image: %s\n", exe_path);
        return 2;
    }
    printf("[INFO] Mapped %s (SizeOfImage=0x%zX)\n", exe_path, img.size());

    wchar_t tmp_dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp_dir);
    wcscat_s(tmp_dir, L"hoi4_perf_test_cache\\");
    CreateDirectoryW(tmp_dir, nullptr);

    WIN32_FIND_DATAW fd{};
    wchar_t pat[MAX_PATH]{};
    _snwprintf_s(pat, _TRUNCATE, L"%s*", tmp_dir);
    HANDLE hFind = FindFirstFileW(pat, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            wchar_t fpath[MAX_PATH]{};
            _snwprintf_s(fpath, _TRUNCATE, L"%s%s", tmp_dir, fd.cFileName);
            DeleteFileW(fpath);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    hoi4_sigs::ResolvedSigs cold{};
    if (!hoi4_sigs::ResolveHoi4Sigs(reinterpret_cast<uintptr_t>(img.data()), false, tmp_dir, cold)) {
        printf("[FAIL] Cold 0-RVA resolution failed!\n");
        return 3;
    }

    printf("[SIGS] Cold 0-RVA solve: %.2f ms (ts=0x%08X img=0x%X)\n",
           cold.solve_ms, cold.pe_timestamp, cold.pe_size_of_image);
    printf("[CONTRACT] Auto-sleep guard: %u/%u verified, %u slept [%s]\n",
           cold.body_contracts_checked - cold.body_contracts_slept,
           cold.body_contracts_checked,
           cold.body_contracts_slept,
           cold.body_contract_slept_names);
    printf("  iat_heap_alloc       = 0x%08X\n", cold.iat_heap_alloc);
    printf("  iat_heap_free        = 0x%08X\n", cold.iat_heap_free);
    printf("  iat_heap_realloc     = 0x%08X\n", cold.iat_heap_realloc);
    printf("  iat_heap_size        = 0x%08X\n", cold.iat_heap_size);
    printf("  iat_switch_to_thread = 0x%08X\n", cold.iat_switch_to_thread);
    printf("  rva_crt_heap_ptr     = 0x%08X\n", cold.rva_crt_heap_ptr);
    printf("  rva_task_wait        = 0x%08X (near=%u, impl=+0x%X, state=+0x%X)\n",
           cold.rva_task_wait, cold.near_task_wait, cold.off_task_impl, cold.off_task_state);
    printf("  rva_task_add_worker  = 0x%08X\n", cold.rva_task_add_worker);
    printf("  rva_worker_entry     = 0x%08X (near=%u, prio=+0x%X)\n",
           cold.rva_worker_entry, cold.near_worker_entry, cold.off_worker_priority);
    printf("  rva_task_init_base   = 0x%08X\n", cold.rva_task_init_base);
    printf("  rva_task_init        = 0x%08X (near=%u)\n", cold.rva_task_init, cold.near_task_init);
    printf("  rva_hourly_tick      = 0x%08X (near=%u)\n", cold.rva_hourly_tick, cold.near_hourly_tick);
    printf("  rva_ingame_idler_vt  = 0x%08X (v[4]=0x%08X, v[29]=0x%08X near=%u)\n",
           cold.rva_ingame_idler_vtbl, cold.rva_ingame_idler_upd,
           cold.rva_ingame_idler_rndr, cold.near_ingame_idler_rndr);
    printf("  rva_swapchain_pres   = 0x%08X (near=%u, vsync=+0x%X)\n",
           cold.rva_swapchain_present, cold.near_swapchain_present, cold.off_present_vsync);
    printf("  rva_modifier_getval  = 0x%08X (near=%u, db=0x%08X, dlc=0x%08X)\n",
           cold.rva_modifier_get_value, cold.near_modifier_get_val,
           cold.rva_mod_def_db_ptr, cold.rva_dlc_mask_fn_ptr);
    printf("  rva_var_map_find     = 0x%08X (near=%u)\n",
           cold.rva_var_map_find, cold.near_var_map_find);
    printf("  array_insert_8 (%u)   =", cold.array_insert_8_count);
    for (uint32_t i = 0; i < cold.array_insert_8_count; ++i) {
        printf(" 0x%08X(near=%u)", cold.rva_array_insert_8[i], cold.near_array_insert_8[i]);
    }
    printf("\n");
    printf("  rva_worker_try_pop   = 0x%08X (near=%u)\n",
           cold.rva_worker_try_pop, cold.near_worker_try_pop);
    printf("  rva_supply_heap_sift = 0x%08X (near=%u) | sift2=0x%08X (near=%u)\n",
           cold.rva_supply_heap_sift, cold.near_supply_heap_sift,
           cold.rva_supply_heap_sift2, cold.near_supply_heap_sift2);
    printf("  rva_strategic_air    = 0x%08X (near=%u)\n",
           cold.rva_strategic_air_upd, cold.near_strategic_air_upd);
    printf("  rva_sparse_remove    = 0x%08X (near=%u)\n",
           cold.rva_sparse_remove_all, cold.near_sparse_remove_all);
    printf("  rva_varmap_write     = get_or_ins=0x%08X(near=%u) try_emplace=0x%08X(near=%u)\n",
           cold.rva_varmap_get_or_ins, cold.near_varmap_get_or_ins,
           cold.rva_varmap_try_emplace, cold.near_varmap_try_empl);
    printf("  rva_leaf_fastpaths   = tag_idx=0x%08X(near=%u) tag_ctry=0x%08X(near=%u)/0x%08X(near=%u) trade_inf=0x%08X(near=%u) | gs=0x%08X(+0x%X,+0x%X)\n",
           cold.rva_tag_get_index, cold.near_tag_get_index,
           cold.rva_tag_get_country, cold.near_tag_get_country,
           cold.rva_tag_get_country2, cold.near_tag_get_country2,
           cold.rva_trade_influence, cold.near_trade_influence,
           cold.rva_gamestate_ptr, cold.off_gs_tag_to_idx, cold.off_gs_countries);
    printf("  rva_wave4            = frustum=0x%08X(near=%u) script_val=0x%08X(near=%u) sparse_lk=0x%08X(near=%u) is_war=0x%08X(near=%u)\n",
           cold.rva_frustum_cull, cold.near_frustum_cull,
           cold.rva_script_val_eval, cold.near_script_val_eval,
           cold.rva_sparse_lookup, cold.near_sparse_lookup,
           cold.rva_is_at_war_with, cold.near_is_at_war_with);
    printf("  rva_wave5            = rel_trade=0x%08X(near=%u) gauss=0x%08X(near=%u) score=0x%08X(near=%u) rh24=0x%08X(near=%u) a4=0x%08X(near=%u)\n",
           cold.rva_rel_can_trade, cold.near_rel_can_trade,
           cold.rva_gauss_series, cold.near_gauss_series,
           cold.rva_score_eval, cold.near_score_eval,
           cold.rva_rh24_try_emplace, cold.near_rh24_try_emplace,
           cold.rva_arr4_push_back, cold.near_arr4_push_back);
    printf("  rva_wave6            = tree48=0x%08X(near=%u, del=0x%08X) motor=0x%08X(near=%u, sc=0x%08X) snd=0x%08X(near=%u) usup=0x%08X(near=%u) vclr=0x%08X(near=%u) svf=0x%08X\n",
           cold.rva_tree48_clear, cold.near_tree48_clear, cold.rva_hoi4_op_delete,
           cold.rva_supply_motor_fac, cold.near_supply_motor_fac, cold.rva_supply_motor_ptr,
           cold.rva_sound_fade_upd, cold.near_sound_fade_upd,
           cold.rva_unit_supply_scan, cold.near_unit_supply_scan,
           cold.rva_varmap_clear, cold.near_varmap_clear,
           cold.rva_sv_formula_eval);
    printf("  rva_wave7            = sqrt=0x%08X(near=%u) memo=0x%08X(near=%u) rsz=0x%08X(near=%u) ref=0x%08X(near=%u) rcalc=0x%08X(near=%u) h8=0x%08X(near=%u) ctrl=0x%08X(near=%u) teq=0x%08X(near=%u)\n",
           cold.rva_fixed_sqrt, cold.near_fixed_sqrt,
           cold.rva_supply_memo_lookup, cold.near_supply_memo_lk,
           cold.rva_arr4_resize, cold.near_arr4_resize,
           cold.rva_missing_ref_lookup, cold.near_missing_ref_lk,
           cold.rva_resource_calc, cold.near_resource_calc,
           cold.rva_heap8_sift_down, cold.near_heap8_sift_down,
           cold.rva_state_ctrl_match, cold.near_state_ctrl_match,
           cold.rva_tag_is_same, cold.near_tag_is_same);
    printf("  rva_wave7b_dijkstra  = d1=0x%08X(near=%u) d2=0x%08X(near=%u) | sea=0x%08X ha=0x%08X hb=0x%08X nmul=0x%08X nadd=0x%08X nmin=0x%08X calc=0x%08X rh12=0x%08X\n",
           cold.rva_supply_dijkstra1, cold.near_supply_dijkstra1,
           cold.rva_supply_dijkstra2, cold.near_supply_dijkstra2,
           cold.rva_dijk_sea_dist_ptr, cold.rva_dijk_hub_cost_a, cold.rva_dijk_hub_cost_b,
           cold.rva_dijk_naval_mul, cold.rva_dijk_naval_add, cold.rva_dijk_naval_min,
           cold.rva_dijk_calc_hub_cost, cold.rva_rh12_try_emplace);
    printf("  rva_wave9_main_spike = nav_a*=0x%08X(near=%u) nav_tr=0x%08X(near=%u) sres=0x%08X(near=%u) hact=0x%08X(near=%u) | rec=0x%08X cnl=0x%08X prt=0x%08X gstat=0x%08X\n",
           cold.rva_naval_astar, cold.near_naval_astar,
           cold.rva_naval_can_traverse, cold.near_naval_can_trav,
           cold.rva_state_res_output, cold.near_state_res_output,
           cold.rva_has_active_res, cold.near_has_active_res,
           cold.rva_naval_reconstruct, cold.rva_naval_canal_ok,
           cold.rva_naval_has_port, cold.rva_game_static_ptr);
    printf("  rva_wave10_automined = fsp=0x%08X(near=%u) warov=0x%08X(near=%u) allyov=0x%08X(near=%u) mreq=0x%08X(near=%u) bs40=0x%08X(near=%u) air=0x%08X(near=%u)\n",
           cold.rva_find_state_path, cold.near_find_state_path,
           cold.rva_find_war_overlord, cold.near_find_war_overlord,
           cold.rva_find_ally_overlord, cold.near_find_ally_overlord,
           cold.rva_supply_motor_req, cold.near_supply_motor_req,
           cold.rva_bsearch40, cold.near_bsearch40,
           cold.rva_airbase_update, cold.near_airbase_update);
    printf("  rva_wave10_leaves    = trsync=0x%08X(near=%u) sort16=0x%08X(near=%u) fill16=0x%08X(near=%u) ring64=0x%08X(near=%u) gmul=0x%08X(near=%u)\n",
           cold.rva_state_trade_sync, cold.near_state_trade_sync,
           cold.rva_sort_item16, cold.near_sort_item16,
           cold.rva_fill_u16, cold.near_fill_u16,
           cold.rva_ringbuf_accum64, cold.near_ringbuf_accum64,
           cold.rva_gauss_mul_leaf, cold.near_gauss_mul_leaf);
    printf("  rva_wave10_helpers   = recon=0x%08X ally_s=0x%08X air(c1=0x%08X c2=0x%08X c3=0x%08X st=0x%08X tbl=0x%08X mul=0x%08X) tr(new=0x%08X ct=0x%08X dt=0x%08X er=0x%08X)\n",
           cold.rva_state_path_recon, cold.rva_is_allied_slow,
           cold.rva_air_wing_check1, cold.rva_air_wing_check2, cold.rva_air_wing_check3,
           cold.rva_air_wing_stat, cold.rva_air_table_ptr, cold.rva_air_mult_ptr,
           cold.rva_hoi4_op_new, cold.rva_trade_item_ctor, cold.rva_trade_entry_dtor, cold.rva_trade_arr_erase);
    printf("  rva_wave11_sweep     = absum=0x%08X(near=%u) stmod=0x%08X(near=%u) stres=0x%08X(near=%u) rsup=0x%08X(near=%u) rspa=0x%08X(near=%u) | h(0x%08X,0x%08X,0x%08X)\n",
           cold.rva_airbase_count_sum, cold.near_airbase_count_sum,
           cold.rva_state_get_mod_val, cold.near_state_get_mod_val,
           cold.rva_state_get_res_base, cold.near_state_get_res_base,
           cold.rva_reset_supply_work, cold.near_reset_supply_work,
           cold.rva_reset_sparse_data, cold.near_reset_sparse_data,
           cold.rva_sparse_clear_arr, cold.rva_supply_clear_b8, cold.rva_supply_clear_2a8);
    printf("  rva_wave12_zng       = def(i2=0x%08X d=0x%08X end=0x%08X rst=0x%08X) inf(i2=0x%08X i=0x%08X f=0x%08X end=0x%08X rst=0x%08X) crc=0x%08X adl=0x%08X\n",
           cold.rva_zlib_deflate_init2, cold.rva_zlib_deflate, cold.rva_zlib_deflate_end, cold.rva_zlib_deflate_reset,
           cold.rva_zlib_inflate_init2, cold.rva_zlib_inflate_init, cold.rva_zlib_inflate, cold.rva_zlib_inflate_end, cold.rva_zlib_inflate_reset,
           cold.rva_zlib_crc32_little, cold.rva_zlib_adler32);
    printf("  rva_wave12_13_mp_jit = md5=0x%08X(near=%u) mm3=0x%08X(near=%u) mps=0x%08X(near=%u) mpr=0x%08X(near=%u) | jit(ev=0x%08X near=%u ct=0x%08X dt=0x%08X)\n",
           cold.rva_md5_transform, cold.near_md5_transform,
           cold.rva_murmurhash3_stream, cold.near_murmurhash3_stream,
           cold.rva_mp_send_chunk, cold.near_mp_send_chunk,
           cold.rva_mp_recv_chunk, cold.near_mp_recv_chunk,
           cold.rva_sv_formula_eval, cold.near_sv_formula_eval,
           cold.rva_sv_guard_ctor, cold.rva_sv_guard_dtor);
    printf("  rva_wave13b_c        = and=0x%08X(near=%u) nor=0x%08X(near=%u) or=0x%08X(near=%u) sort16r=0x%08X(near=%u)\n",
           cold.rva_and_trig_eval, cold.near_and_trig_eval,
           cold.rva_nor_trig_eval, cold.near_nor_trig_eval,
           cold.rva_or_trig_eval, cold.near_or_trig_eval,
           cold.rva_sort_render16, cold.near_sort_render16);
    printf("  rva_wave14_sweep     = tok=0x%08X(near=%u) grow=0x%08X(near=%u) flip=0x%08X(near=%u) srst=0x%08X(near=%u) smrg=0x%08X(near=%u) blk=0x%08X(near=%u) hash_twins=%u\n",
           cold.rva_get_token_str, cold.near_get_token_str,
           cold.rva_grow_str_table, cold.near_grow_str_table,
           cold.rva_flip_dir, cold.near_flip_dir,
           cold.rva_sup_par_reset, cold.near_sup_par_reset,
           cold.rva_sup_par_merge, cold.near_sup_par_merge,
           cold.rva_has_block_order, cold.near_has_block_order,
           cold.find_hash_str_count);
    printf("  rva_wave14_globals   = tok(init=0x%08X max=0x%08X emp=0x%08X rw=0x%08X tbl=0x%08X) sup(ins1=0x%08X ins2=0x%08X)\n",
           cold.rva_tok_init_flag, cold.rva_tok_max_idx, cold.rva_tok_empty_str,
           cold.rva_tok_rwlock, cold.rva_tok_str_table,
           cold.rva_sup_arr_ins1, cold.rva_sup_arr_ins2);
    printf("  rva_wave15_peace     = treaty=0x%08X(near=%u) ret_occ=0x%08X(near=%u) on_act=0x%08X(near=%u) st_ret=0x%08X(near=%u) st_ctrl=0x%08X(near=%u)\n",
           cold.rva_peace_apply_treaty, cold.near_peace_apply_treaty,
           cold.rva_peace_return_occ, cold.near_peace_return_occ,
           cold.rva_peace_on_actions, cold.near_peace_on_actions,
           cold.rva_state_return_occ, cold.near_state_return_occ,
           cold.rva_state_set_ctrl, cold.near_state_set_ctrl);
    printf("  rva_wave15_area_sup  = rebuild=0x%08X(near=%u) reg_prov=0x%08X(near=%u, pb=0x%08X) sup_acc=0x%08X(near=%u)\n",
           cold.rva_enemies_rebuild_dty, cold.near_enemies_rebuild_dty,
           cold.rva_enemies_reg_provs, cold.near_enemies_reg_provs, cold.rva_arr8_push_back,
           cold.rva_sup_par_score_accum, cold.near_sup_par_score_accum);
    printf("  rva_wave16_spikes    = res_amt=0x%08X(near=%u, mod_id=0x%X) res_exp=0x%08X(near=%u, extra=0x%08X) sqrt_w=0x%08X(near=%u) dist=0x%08X(near=%u) emp16=0x%08X(near=%u)\n",
           cold.rva_state_get_res_amt, cold.near_state_get_res_amt, cold.mod_local_res_factor_id,
           cold.rva_state_res_export, cold.near_state_res_export, cold.rva_state_extra_res_fn,
           cold.rva_fixed_sqrt_wrap, cold.near_fixed_sqrt_wrap,
           cold.rva_map_get_dist, cold.near_map_get_dist,
           cold.rva_sup_score_emplace16, cold.near_sup_score_emplace16);
    printf("  rva_wave17_workers   = pass_own=0x%08X(near=%u) nav_adj=0x%08X(near=%u) heap32=0x%08X(near=%u) rail=0x%08X erms=[0x%08X(%u), 0x%08X(%u), 0x%08X(%u)]\n",
           cold.rva_can_pass_state_own, cold.near_can_pass_state_own,
           cold.rva_can_naval_sup_adj, cold.near_can_naval_sup_adj,
           cold.rva_heap32_sift_down, cold.near_heap32_sift_down,
           cold.rva_sup_naval_rail,
           cold.rva_sup_erms_site[0], cold.erms_site_len[0],
           cold.rva_sup_erms_site[1], cold.erms_site_len[1],
           cold.rva_sup_erms_site[2], cold.erms_site_len[2]);
    printf("  rva_wave17_adj_hlp   = edge=0x%08X pa=0x%08X snavy=0x%08X s1=0x%08X s2=0x%08X rule=0x%08X pb=0x%08X\n",
           cold.rva_adj_get_edge, cold.rva_adj_can_pass_a, cold.rva_adj_get_strat_navy,
           cold.rva_adj_check_sea_1, cold.rva_adj_check_sea_2, cold.rva_adj_check_rule,
           cold.rva_adj_can_pass_b);
    printf("  rva_wave18_freeze    = allied=0x%08X(near=%u, id=0x%X) tvm=0x%08X getv=0x%08X(near=%u) hasv=0x%08X(near=%u) rh160=0x%08X(near=%u)\n",
           cold.rva_is_allied_slow, cold.near_is_allied_slow, cold.ally_rel_type_id,
           cold.rva_get_temp_varmap,
           cold.rva_varmap_get_var, cold.near_varmap_get_var,
           cold.rva_varmap_has_var, cold.near_varmap_has_var,
           cold.rva_rh160_try_emplace, cold.near_rh160_try_emplace);
    printf("  rva_wave18_leaves    = wthr=0x%08X(near=%u) uw=0x%08X(near=%u) pcol=0x%08X(near=%u) awsum=0x%08X(near=%u) edty=0x%08X(near=%u) burn=0x%08X(near=%u)\n",
           cold.rva_weather_hourly_math, cold.near_weather_hourly,
           cold.rva_sup_unit_weight, cold.near_sup_unit_weight,
           cold.rva_sup_prov_collect, cold.near_sup_prov_collect,
           cold.rva_air_wing_flag_sum, cold.near_air_wing_flag_sum,
           cold.rva_entity_dirty_check, cold.near_entity_dirty_check,
           cold.rva_burning_toggle, cold.near_burning_toggle);
    printf("  rva_wave19_stubs     = pair(loop=0x%08X cont=0x%08X) frust3(loop=0x%08X cull=0x%08X pass=0x%08X)\n",
           cold.rva_startup_pair_loop, cold.rva_startup_pair_cont,
           cold.rva_w3_frustum_loop, cold.rva_w3_frustum_cull, cold.rva_w3_frustum_pass);
    printf("  rva_wave20_self_work = gmap=0x%08X(near=%u) trade_scan=0x%08X(near=%u, rsz24=0x%08X) bldg_ratio=0x%08X(near=%u)\n",
           cold.rva_gmap_update, cold.near_gmap_update,
           cold.rva_trade_eligible_scan, cold.near_trade_eligible_scan, cold.rva_arr24_resize,
           cold.rva_bldg_health_ratio, cold.near_bldg_health_ratio);
    printf("  rva_wave21_final     = anim=0x%08X(near=%u) strhash=0x%08X(near=%u)\n",
           cold.rva_entity_anim_update, cold.near_entity_anim_update,
           cold.rva_str_hashmap_find, cold.near_str_hashmap_find);
    printf("  rva_wave22_sweep     = sw_thk=0x%08X hw_yld=0x%08X nav_z=0x%08X(near=%u) rail_d=0x%08X(near=%u)\n",
           cold.rva_switch_to_thread_thunk, cold.rva_hourly_wait_yield,
           cold.rva_update_naval_zones, cold.near_update_naval_zones,
           cold.rva_rail_river_dijk, cold.near_rail_river_dijk);
    printf("  rva_wave22_helpers   = alloc=0x%08X svtbl=0x%08X pdist=0x%08X dmul=0x%08X nacc=0x%08X nreg=0x%08X rctor=0x%08X rass=0x%08X rmgr=0x%08X rlvl=0x%08X g123=(0x%08X,0x%08X,0x%08X)\n",
           cold.rva_pdx_new_del_alloc, cold.rva_small_alloc_vtbl,
           cold.rva_prov_get_dist, cold.rva_sup_dist_mul_ptr,
           cold.rva_get_naval_access, cold.rva_can_pass_naval_reg,
           cold.rva_rail_res_arr_ctor, cold.rva_rail_res_assign,
           cold.rva_river_mgr_ptr, cold.rva_river_lvl_ptr,
           cold.rva_rail_cap_g1, cold.rva_rail_cap_g2, cold.rva_rail_cap_g3);
    printf("  rva_wave23_leaves    = rng_dtor=0x%08X(near=%u) e8_dtor=0x%08X(near=%u) s60_dtor=0x%08X(near=%u) f32=0x%08X(near=%u) p64=0x%08X(near=%u) clrf0=0x%08X(near=%u)\n",
           cold.rva_supply_prov_range_dtor, cold.near_supply_prov_range_dtor,
           cold.rva_supply_obj_e8_dtor, cold.near_supply_obj_e8_dtor,
           cold.rva_supply_obj_60_dtor, cold.near_supply_obj_60_dtor,
           cold.rva_gs_find_int32_arr, cold.near_gs_find_int32_arr,
           cold.rva_rh24_pair64_find, cold.near_rh24_pair64_find,
           cold.rva_clear_ctry_slot_f0, cold.near_clear_ctry_slot_f0);
    printf("  rva_wave25_md        = id8=%u[0x%08X(%u),0x%08X(%u),0x%08X(%u)] tiv=0x%08X(near=%u) aq=0x%08X(near=%u) eq16=0x%08X(near=%u) eq24=0x%08X(near=%u) dvis=0x%08X(near=%u)\n",
           cold.find_obj_by_id8_count,
           cold.rva_find_obj_by_id8[0], cold.near_find_obj_by_id8[0],
           cold.rva_find_obj_by_id8[1], cold.near_find_obj_by_id8[1],
           cold.rva_find_obj_by_id8[2], cold.near_find_obj_by_id8[2],
           cold.rva_trigger_is_valid, cold.near_trigger_is_valid,
           cold.rva_acquire_temp_varmap, cold.near_acquire_temp_varmap,
           cold.rva_sorted_equip_ratio16, cold.near_sorted_equip_ratio16,
           cold.rva_sorted_equip_ratio24, cold.near_sorted_equip_ratio24,
           cold.rva_decision_visible, cold.near_decision_visible);
    printf("  rva_wave25_helpers   = prof=0x%08X tlog=0x%08X scv=0x%08X tls=0x%08X nochk=0x%08X sctor=0x%08X sset=0x%08X sdtor=0x%08X\n",
           cold.rva_prof_enabled_flag, cold.rva_trig_log_flag,
           cold.rva_check_scope_valid, cold.rva_hoi4_tls_index,
           cold.rva_decision_nochecks, cold.rva_scope_ctor,
           cold.rva_scope_set_ctry, cold.rva_scope_dtor);
    printf("  rva_wave26_md_deep   = war=0x%08X(near=%u) sub=0x%08X(near=%u) svg(c=0x%08X/%u d=0x%08X/%u) da=0x%08X(near=%u,mod=0x%X) smax=0x%08X(near=%u) frt=0x%08X(near=%u) | cmask=0x%08X smask=0x%08X\n",
           cold.rva_has_war_between_provs, cold.near_has_war_between_provs,
           cold.rva_subunit_matches_list, cold.near_subunit_matches_list,
           cold.rva_sv_guard_ctor, cold.near_sv_guard_ctor,
           cold.rva_sv_guard_dtor, cold.near_sv_guard_dtor,
           cold.rva_decision_available, cold.near_decision_available, cold.dec_can_take_mod_id,
           cold.rva_supply_max_prov_val, cold.near_supply_max_prov_val,
           cold.rva_update_front_flags, cold.near_update_front_flags,
           cold.rva_cat_id_to_mask, cold.rva_subunit_cat_mask);

    int failures = 0;
    auto check_nz = [&](const char* name, uint32_t v) {
        if (v == 0) { printf("[FAIL] %s == 0\n", name); ++failures; }
    };
    auto check_near = [&](const char* name, uint8_t v) {
        if (v < 5 || v > 24) { printf("[FAIL] %s near_len=%u out of [5..24]\n", name, v); ++failures; }
    };

    check_nz("iat_heap_alloc", cold.iat_heap_alloc);
    check_nz("iat_heap_free", cold.iat_heap_free);
    check_nz("iat_heap_realloc", cold.iat_heap_realloc);
    check_nz("iat_heap_size", cold.iat_heap_size);
    check_nz("iat_switch_to_thread", cold.iat_switch_to_thread);
    check_nz("rva_crt_heap_ptr", cold.rva_crt_heap_ptr);
    check_nz("rva_task_wait", cold.rva_task_wait);
    check_nz("rva_task_add_worker", cold.rva_task_add_worker);
    check_nz("rva_worker_entry", cold.rva_worker_entry);
    check_nz("rva_task_init_base", cold.rva_task_init_base);
    check_nz("rva_task_init", cold.rva_task_init);
    check_nz("rva_hourly_tick", cold.rva_hourly_tick);
    check_nz("rva_ingame_idler_vtbl", cold.rva_ingame_idler_vtbl);
    check_nz("rva_ingame_idler_upd", cold.rva_ingame_idler_upd);
    check_nz("rva_ingame_idler_rndr", cold.rva_ingame_idler_rndr);
    check_nz("rva_swapchain_present", cold.rva_swapchain_present);
    check_nz("rva_modifier_get_value", cold.rva_modifier_get_value);
    check_nz("rva_mod_def_db_ptr", cold.rva_mod_def_db_ptr);
    check_nz("rva_dlc_mask_fn_ptr", cold.rva_dlc_mask_fn_ptr);
    check_nz("rva_var_map_find", cold.rva_var_map_find);
    check_nz("array_insert_8_count", cold.array_insert_8_count);
    check_nz("rva_worker_try_pop", cold.rva_worker_try_pop);
    check_nz("rva_supply_heap_sift", cold.rva_supply_heap_sift);
    check_nz("rva_strategic_air_upd", cold.rva_strategic_air_upd);
    check_nz("rva_supply_heap_sift2", cold.rva_supply_heap_sift2);
    check_nz("rva_sparse_remove_all", cold.rva_sparse_remove_all);
    check_nz("rva_varmap_try_emplace", cold.rva_varmap_try_emplace);
    check_nz("rva_varmap_get_or_ins", cold.rva_varmap_get_or_ins);
    check_nz("rva_tag_get_index", cold.rva_tag_get_index);
    check_nz("rva_tag_get_country", cold.rva_tag_get_country);
    check_nz("rva_tag_get_country2", cold.rva_tag_get_country2);
    check_nz("rva_trade_influence", cold.rva_trade_influence);
    check_nz("rva_frustum_cull", cold.rva_frustum_cull);
    check_nz("rva_script_val_eval", cold.rva_script_val_eval);
    check_nz("rva_sparse_lookup", cold.rva_sparse_lookup);
    check_nz("rva_is_at_war_with", cold.rva_is_at_war_with);
    check_nz("rva_rel_can_trade", cold.rva_rel_can_trade);
    check_nz("rva_gauss_series", cold.rva_gauss_series);
    check_nz("rva_score_eval", cold.rva_score_eval);
    check_nz("rva_rh24_try_emplace", cold.rva_rh24_try_emplace);
    check_nz("rva_arr4_push_back", cold.rva_arr4_push_back);
    check_nz("rva_tree48_clear", cold.rva_tree48_clear);
    check_nz("rva_hoi4_op_delete", cold.rva_hoi4_op_delete);
    check_nz("rva_supply_motor_fac", cold.rva_supply_motor_fac);
    check_nz("rva_supply_motor_ptr", cold.rva_supply_motor_ptr);
    check_nz("rva_sound_fade_upd", cold.rva_sound_fade_upd);
    check_nz("rva_sound_set_flag", cold.rva_sound_set_flag);
    check_nz("rva_sound_get_inner", cold.rva_sound_get_inner);
    check_nz("rva_sound_destroy", cold.rva_sound_destroy);
    check_nz("rva_unit_supply_scan", cold.rva_unit_supply_scan);
    check_nz("rva_varmap_clear", cold.rva_varmap_clear);
    check_nz("rva_sv_formula_eval", cold.rva_sv_formula_eval);
    check_nz("rva_fixed_sqrt", cold.rva_fixed_sqrt);
    check_nz("rva_supply_memo_lookup", cold.rva_supply_memo_lookup);
    check_nz("rva_arr4_resize", cold.rva_arr4_resize);
    check_nz("rva_missing_ref_lookup", cold.rva_missing_ref_lookup);
    check_nz("rva_resource_calc", cold.rva_resource_calc);
    check_nz("rva_heap8_sift_down", cold.rva_heap8_sift_down);
    check_nz("rva_state_ctrl_match", cold.rva_state_ctrl_match);
    check_nz("rva_tag_is_same", cold.rva_tag_is_same);
    check_nz("rva_supply_dijkstra1", cold.rva_supply_dijkstra1);
    check_nz("rva_supply_dijkstra2", cold.rva_supply_dijkstra2);
    check_nz("rva_dijk_sea_dist_ptr", cold.rva_dijk_sea_dist_ptr);
    check_nz("rva_dijk_hub_cost_a", cold.rva_dijk_hub_cost_a);
    check_nz("rva_dijk_hub_cost_b", cold.rva_dijk_hub_cost_b);
    check_nz("rva_dijk_naval_mul", cold.rva_dijk_naval_mul);
    check_nz("rva_dijk_naval_add", cold.rva_dijk_naval_add);
    check_nz("rva_dijk_naval_min", cold.rva_dijk_naval_min);
    check_nz("rva_dijk_calc_hub_cost", cold.rva_dijk_calc_hub_cost);
    check_nz("rva_rh12_try_emplace", cold.rva_rh12_try_emplace);
    check_nz("rva_naval_astar", cold.rva_naval_astar);
    check_nz("rva_naval_can_traverse", cold.rva_naval_can_traverse);
    check_nz("rva_naval_reconstruct", cold.rva_naval_reconstruct);
    check_nz("rva_naval_canal_ok", cold.rva_naval_canal_ok);
    check_nz("rva_naval_has_port", cold.rva_naval_has_port);
    check_nz("rva_state_res_output", cold.rva_state_res_output);
    check_nz("rva_game_static_ptr", cold.rva_game_static_ptr);
    check_nz("rva_has_active_res", cold.rva_has_active_res);
    check_nz("rva_find_state_path", cold.rva_find_state_path);
    check_nz("rva_find_war_overlord", cold.rva_find_war_overlord);
    check_nz("rva_find_ally_overlord", cold.rva_find_ally_overlord);
    check_nz("rva_supply_motor_req", cold.rva_supply_motor_req);
    check_nz("rva_bsearch40", cold.rva_bsearch40);
    check_nz("rva_airbase_update", cold.rva_airbase_update);
    check_nz("rva_state_trade_sync", cold.rva_state_trade_sync);
    check_nz("rva_sort_item16", cold.rva_sort_item16);
    check_nz("rva_fill_u16", cold.rva_fill_u16);
    check_nz("rva_ringbuf_accum64", cold.rva_ringbuf_accum64);
    check_nz("rva_gauss_mul_leaf", cold.rva_gauss_mul_leaf);
    check_nz("rva_state_path_recon", cold.rva_state_path_recon);
    check_nz("rva_is_allied_slow", cold.rva_is_allied_slow);
    check_nz("rva_air_wing_check1", cold.rva_air_wing_check1);
    check_nz("rva_air_wing_check2", cold.rva_air_wing_check2);
    check_nz("rva_air_wing_check3", cold.rva_air_wing_check3);
    check_nz("rva_air_wing_stat", cold.rva_air_wing_stat);
    check_nz("rva_air_table_ptr", cold.rva_air_table_ptr);
    check_nz("rva_air_mult_ptr", cold.rva_air_mult_ptr);
    check_nz("rva_hoi4_op_new", cold.rva_hoi4_op_new);
    check_nz("rva_trade_item_ctor", cold.rva_trade_item_ctor);
    check_nz("rva_trade_entry_dtor", cold.rva_trade_entry_dtor);
    check_nz("rva_trade_arr_erase", cold.rva_trade_arr_erase);
    check_nz("rva_airbase_count_sum", cold.rva_airbase_count_sum);
    check_nz("rva_state_get_mod_val", cold.rva_state_get_mod_val);
    check_nz("rva_state_get_res_base", cold.rva_state_get_res_base);
    check_nz("rva_reset_supply_work", cold.rva_reset_supply_work);
    check_nz("rva_reset_sparse_data", cold.rva_reset_sparse_data);
    check_nz("rva_sparse_clear_arr", cold.rva_sparse_clear_arr);
    check_nz("rva_supply_clear_b8", cold.rva_supply_clear_b8);
    check_nz("rva_supply_clear_2a8", cold.rva_supply_clear_2a8);
    check_nz("rva_gauss_a_ptr", cold.rva_gauss_a_ptr);
    check_nz("rva_gauss_b_ptr", cold.rva_gauss_b_ptr);
    check_nz("rva_gauss_c_ptr", cold.rva_gauss_c_ptr);
    check_nz("rva_score_day_ptr", cold.rva_score_day_ptr);
    check_nz("rva_score_mul_ptr", cold.rva_score_mul_ptr);
    check_nz("rva_gamestate_ptr", cold.rva_gamestate_ptr);
    check_nz("off_task_impl", cold.off_task_impl);
    check_nz("off_task_state", cold.off_task_state);
    check_nz("off_worker_priority", cold.off_worker_priority);
    check_nz("off_present_vsync", cold.off_present_vsync);
    check_nz("off_gs_tag_to_idx", cold.off_gs_tag_to_idx);
    check_nz("off_gs_countries", cold.off_gs_countries);

    check_near("task_wait", cold.near_task_wait);
    check_near("worker_entry", cold.near_worker_entry);
    check_near("task_init", cold.near_task_init);
    check_near("hourly_tick", cold.near_hourly_tick);
    check_near("ingame_idler_rndr", cold.near_ingame_idler_rndr);
    check_near("swapchain_present", cold.near_swapchain_present);
    check_near("modifier_get_val", cold.near_modifier_get_val);
    check_near("var_map_find", cold.near_var_map_find);
    for (uint32_t i = 0; i < cold.array_insert_8_count; ++i) {
        check_near("array_insert_8", cold.near_array_insert_8[i]);
    }
    check_near("worker_try_pop", cold.near_worker_try_pop);
    check_near("supply_heap_sift", cold.near_supply_heap_sift);
    check_near("strategic_air_upd", cold.near_strategic_air_upd);
    check_near("supply_heap_sift2", cold.near_supply_heap_sift2);
    check_near("sparse_remove_all", cold.near_sparse_remove_all);
    check_near("varmap_try_empl", cold.near_varmap_try_empl);
    check_near("varmap_get_or_ins", cold.near_varmap_get_or_ins);
    check_near("tag_get_index", cold.near_tag_get_index);
    check_near("tag_get_country", cold.near_tag_get_country);
    check_near("tag_get_country2", cold.near_tag_get_country2);
    check_near("trade_influence", cold.near_trade_influence);
    check_near("frustum_cull", cold.near_frustum_cull);
    check_near("script_val_eval", cold.near_script_val_eval);
    check_near("sparse_lookup", cold.near_sparse_lookup);
    check_near("is_at_war_with", cold.near_is_at_war_with);
    check_near("rel_can_trade", cold.near_rel_can_trade);
    check_near("gauss_series", cold.near_gauss_series);
    check_near("score_eval", cold.near_score_eval);
    check_near("rh24_try_emplace", cold.near_rh24_try_emplace);
    check_near("arr4_push_back", cold.near_arr4_push_back);
    check_near("tree48_clear", cold.near_tree48_clear);
    check_near("supply_motor_fac", cold.near_supply_motor_fac);
    check_near("sound_fade_upd", cold.near_sound_fade_upd);
    check_near("unit_supply_scan", cold.near_unit_supply_scan);
    check_near("varmap_clear", cold.near_varmap_clear);
    check_near("fixed_sqrt", cold.near_fixed_sqrt);
    check_near("supply_memo_lk", cold.near_supply_memo_lk);
    check_near("arr4_resize", cold.near_arr4_resize);
    check_near("missing_ref_lk", cold.near_missing_ref_lk);
    check_near("resource_calc", cold.near_resource_calc);
    check_near("heap8_sift_down", cold.near_heap8_sift_down);
    check_near("state_ctrl_match", cold.near_state_ctrl_match);
    check_near("tag_is_same", cold.near_tag_is_same);
    check_near("supply_dijkstra1", cold.near_supply_dijkstra1);
    check_near("supply_dijkstra2", cold.near_supply_dijkstra2);
    check_near("naval_astar", cold.near_naval_astar);
    check_near("naval_can_trav", cold.near_naval_can_trav);
    check_near("state_res_output", cold.near_state_res_output);
    check_near("has_active_res", cold.near_has_active_res);
    check_near("find_state_path", cold.near_find_state_path);
    check_near("find_war_overlord", cold.near_find_war_overlord);
    check_near("find_ally_overlord", cold.near_find_ally_overlord);
    check_near("supply_motor_req", cold.near_supply_motor_req);
    check_near("bsearch40", cold.near_bsearch40);
    check_near("airbase_update", cold.near_airbase_update);
    check_near("state_trade_sync", cold.near_state_trade_sync);
    check_near("sort_item16", cold.near_sort_item16);
    check_near("fill_u16", cold.near_fill_u16);
    check_near("ringbuf_accum64", cold.near_ringbuf_accum64);
    check_near("gauss_mul_leaf", cold.near_gauss_mul_leaf);
    check_near("airbase_count_sum", cold.near_airbase_count_sum);
    check_near("state_get_mod_val", cold.near_state_get_mod_val);
    check_near("state_get_res_base", cold.near_state_get_res_base);
    check_near("reset_supply_work", cold.near_reset_supply_work);
    check_near("reset_sparse_data", cold.near_reset_sparse_data);
    check_nz("rva_zlib_deflate_init2", cold.rva_zlib_deflate_init2);
    check_nz("rva_zlib_deflate", cold.rva_zlib_deflate);
    check_nz("rva_zlib_deflate_end", cold.rva_zlib_deflate_end);
    check_nz("rva_zlib_deflate_reset", cold.rva_zlib_deflate_reset);
    check_nz("rva_zlib_inflate_init2", cold.rva_zlib_inflate_init2);
    check_nz("rva_zlib_inflate_init", cold.rva_zlib_inflate_init);
    check_nz("rva_zlib_inflate", cold.rva_zlib_inflate);
    check_nz("rva_zlib_inflate_end", cold.rva_zlib_inflate_end);
    check_nz("rva_zlib_inflate_reset", cold.rva_zlib_inflate_reset);
    check_nz("rva_zlib_crc32_little", cold.rva_zlib_crc32_little);
    check_nz("rva_zlib_adler32", cold.rva_zlib_adler32);
    check_nz("rva_md5_transform", cold.rva_md5_transform);
    check_nz("rva_murmurhash3_stream", cold.rva_murmurhash3_stream);
    check_nz("rva_mp_send_chunk", cold.rva_mp_send_chunk);
    check_nz("rva_mp_recv_chunk", cold.rva_mp_recv_chunk);
    check_nz("rva_sv_guard_ctor", cold.rva_sv_guard_ctor);
    check_nz("rva_sv_guard_dtor", cold.rva_sv_guard_dtor);
    check_near("md5_transform", cold.near_md5_transform);
    check_near("murmurhash3_stream", cold.near_murmurhash3_stream);
    check_near("mp_send_chunk", cold.near_mp_send_chunk);
    check_near("mp_recv_chunk", cold.near_mp_recv_chunk);
    check_near("sv_formula_eval", cold.near_sv_formula_eval);
    check_nz("rva_and_trig_eval", cold.rva_and_trig_eval);
    check_nz("rva_nor_trig_eval", cold.rva_nor_trig_eval);
    check_nz("rva_or_trig_eval", cold.rva_or_trig_eval);
    check_nz("rva_sort_render16", cold.rva_sort_render16);
    check_nz("rva_get_token_str", cold.rva_get_token_str);
    check_nz("rva_grow_str_table", cold.rva_grow_str_table);
    check_nz("rva_tok_init_flag", cold.rva_tok_init_flag);
    check_nz("rva_tok_max_idx", cold.rva_tok_max_idx);
    check_nz("rva_tok_empty_str", cold.rva_tok_empty_str);
    check_nz("rva_tok_rwlock", cold.rva_tok_rwlock);
    check_nz("rva_tok_str_table", cold.rva_tok_str_table);
    check_nz("rva_flip_dir", cold.rva_flip_dir);
    check_nz("rva_sup_par_reset", cold.rva_sup_par_reset);
    check_nz("rva_sup_par_merge", cold.rva_sup_par_merge);
    check_nz("rva_sup_arr_ins1", cold.rva_sup_arr_ins1);
    check_nz("rva_sup_arr_ins2", cold.rva_sup_arr_ins2);
    check_nz("rva_has_block_order", cold.rva_has_block_order);
    check_nz("find_hash_str_count", cold.find_hash_str_count);
    check_near("and_trig_eval", cold.near_and_trig_eval);
    check_near("nor_trig_eval", cold.near_nor_trig_eval);
    check_near("or_trig_eval", cold.near_or_trig_eval);
    check_near("sort_render16", cold.near_sort_render16);
    check_near("get_token_str", cold.near_get_token_str);
    check_near("grow_str_table", cold.near_grow_str_table);
    check_nz("rva_peace_apply_treaty", cold.rva_peace_apply_treaty);
    check_nz("rva_peace_return_occ", cold.rva_peace_return_occ);
    check_nz("rva_peace_on_actions", cold.rva_peace_on_actions);
    check_nz("rva_state_return_occ", cold.rva_state_return_occ);
    check_nz("rva_state_set_ctrl", cold.rva_state_set_ctrl);
    check_nz("rva_enemies_rebuild_dty", cold.rva_enemies_rebuild_dty);
    check_nz("rva_enemies_reg_provs", cold.rva_enemies_reg_provs);
    check_nz("rva_arr8_push_back", cold.rva_arr8_push_back);
    check_nz("rva_sup_par_score_accum", cold.rva_sup_par_score_accum);
    check_near("peace_apply_treaty", cold.near_peace_apply_treaty);
    check_near("peace_return_occ", cold.near_peace_return_occ);
    check_near("peace_on_actions", cold.near_peace_on_actions);
    check_near("state_return_occ", cold.near_state_return_occ);
    check_near("state_set_ctrl", cold.near_state_set_ctrl);
    check_near("enemies_rebuild_dty", cold.near_enemies_rebuild_dty);
    check_near("enemies_reg_provs", cold.near_enemies_reg_provs);
    check_near("sup_par_score_accum", cold.near_sup_par_score_accum);
    check_nz("rva_state_get_res_amt", cold.rva_state_get_res_amt);
    check_nz("mod_local_res_factor_id", cold.mod_local_res_factor_id);
    check_nz("rva_state_res_export", cold.rva_state_res_export);
    check_nz("rva_state_extra_res_fn", cold.rva_state_extra_res_fn);
    check_nz("rva_fixed_sqrt_wrap", cold.rva_fixed_sqrt_wrap);
    check_nz("rva_map_get_dist", cold.rva_map_get_dist);
    check_nz("rva_sup_score_emplace16", cold.rva_sup_score_emplace16);
    check_nz("rva_heap32_sift_down", cold.rva_heap32_sift_down);
    check_nz("rva_can_pass_state_own", cold.rva_can_pass_state_own);
    check_nz("rva_can_naval_sup_adj", cold.rva_can_naval_sup_adj);
    check_nz("rva_adj_get_edge", cold.rva_adj_get_edge);
    check_nz("rva_adj_can_pass_a", cold.rva_adj_can_pass_a);
    check_nz("rva_adj_get_strat_navy", cold.rva_adj_get_strat_navy);
    check_nz("rva_adj_check_sea_1", cold.rva_adj_check_sea_1);
    check_nz("rva_adj_check_sea_2", cold.rva_adj_check_sea_2);
    check_nz("rva_adj_check_rule", cold.rva_adj_check_rule);
    check_nz("rva_adj_can_pass_b", cold.rva_adj_can_pass_b);
    check_nz("rva_sup_naval_rail", cold.rva_sup_naval_rail);
    for (int i = 0; i < 3; ++i) {
        check_nz("rva_sup_erms_site", cold.rva_sup_erms_site[i]);
        if (cold.erms_site_len[i] != 7u && cold.erms_site_len[i] != 10u) {
            printf("[FAIL] erms_site_len[%d]=%u expected 7 or 10\n", i, cold.erms_site_len[i]);
            ++failures;
        }
    }
    check_near("state_get_res_amt", cold.near_state_get_res_amt);
    check_near("state_res_export", cold.near_state_res_export);
    check_near("fixed_sqrt_wrap", cold.near_fixed_sqrt_wrap);
    check_near("map_get_dist", cold.near_map_get_dist);
    check_near("sup_score_emplace16", cold.near_sup_score_emplace16);
    check_near("heap32_sift_down", cold.near_heap32_sift_down);
    check_near("can_pass_state_own", cold.near_can_pass_state_own);
    check_near("can_naval_sup_adj", cold.near_can_naval_sup_adj);
    check_nz("ally_rel_type_id", cold.ally_rel_type_id);
    check_nz("rva_weather_hourly_math", cold.rva_weather_hourly_math);
    check_nz("rva_weather_const_sub", cold.rva_weather_const_sub);
    check_nz("rva_weather_const_mul", cold.rva_weather_const_mul);
    check_nz("rva_weather_log_flag", cold.rva_weather_log_flag);
    check_nz("rva_weather_mod_clear", cold.rva_weather_mod_clear);
    check_nz("rva_weather_mod_getdef", cold.rva_weather_mod_getdef);
    check_nz("rva_weather_mod_add", cold.rva_weather_mod_add);
    check_nz("rva_sup_unit_weight", cold.rva_sup_unit_weight);
    check_nz("rva_sup_unit_weight_mul", cold.rva_sup_unit_weight_mul);
    check_nz("rva_sup_prov_collect", cold.rva_sup_prov_collect);
    check_nz("rva_air_wing_flag_sum", cold.rva_air_wing_flag_sum);
    check_nz("rva_air_get_bases_list", cold.rva_air_get_bases_list);
    check_nz("rva_entity_dirty_check", cold.rva_entity_dirty_check);
    check_nz("rva_entity_chk_fn1", cold.rva_entity_chk_fn1);
    check_nz("rva_entity_chk_fn2", cold.rva_entity_chk_fn2);
    check_nz("rva_entity_chk_fn3", cold.rva_entity_chk_fn3);
    check_nz("rva_burning_toggle", cold.rva_burning_toggle);
    check_nz("rva_burning_set_on", cold.rva_burning_set_on);
    check_nz("rva_burning_anim_fn1", cold.rva_burning_anim_fn1);
    check_nz("rva_burning_anim_fn2", cold.rva_burning_anim_fn2);
    check_nz("rva_burning_idle_str", cold.rva_burning_idle_str);
    check_nz("rva_get_temp_varmap", cold.rva_get_temp_varmap);
    check_nz("rva_varmap_get_var", cold.rva_varmap_get_var);
    check_nz("rva_varmap_has_var", cold.rva_varmap_has_var);
    check_nz("rva_rh160_try_emplace", cold.rva_rh160_try_emplace);
    check_nz("rva_startup_pair_loop", cold.rva_startup_pair_loop);
    check_nz("rva_startup_pair_cont", cold.rva_startup_pair_cont);
    check_nz("rva_w3_frustum_loop", cold.rva_w3_frustum_loop);
    check_nz("rva_w3_frustum_cull", cold.rva_w3_frustum_cull);
    check_nz("rva_w3_frustum_pass", cold.rva_w3_frustum_pass);
    check_near("is_allied_slow", cold.near_is_allied_slow);
    check_near("weather_hourly", cold.near_weather_hourly);
    check_near("sup_unit_weight", cold.near_sup_unit_weight);
    check_near("sup_prov_collect", cold.near_sup_prov_collect);
    check_near("air_wing_flag_sum", cold.near_air_wing_flag_sum);
    check_near("entity_dirty_check", cold.near_entity_dirty_check);
    check_near("burning_toggle", cold.near_burning_toggle);
    check_near("varmap_get_var", cold.near_varmap_get_var);
    check_near("varmap_has_var", cold.near_varmap_has_var);
    check_near("rh160_try_emplace", cold.near_rh160_try_emplace);
    check_nz("rva_gmap_update", cold.rva_gmap_update);
    check_nz("rva_trade_eligible_scan", cold.rva_trade_eligible_scan);
    check_nz("rva_arr24_resize", cold.rva_arr24_resize);
    check_nz("rva_bldg_health_ratio", cold.rva_bldg_health_ratio);
    check_near("gmap_update", cold.near_gmap_update);
    check_near("trade_eligible_scan", cold.near_trade_eligible_scan);
    check_near("bldg_health_ratio", cold.near_bldg_health_ratio);
    check_nz("rva_entity_anim_update", cold.rva_entity_anim_update);
    check_nz("rva_str_hashmap_find", cold.rva_str_hashmap_find);
    check_near("entity_anim_update", cold.near_entity_anim_update);
    check_near("str_hashmap_find", cold.near_str_hashmap_find);
    check_nz("rva_switch_to_thread_thunk", cold.rva_switch_to_thread_thunk);
    check_nz("rva_hourly_wait_yield", cold.rva_hourly_wait_yield);
    check_nz("rva_pdx_new_del_alloc", cold.rva_pdx_new_del_alloc);
    check_nz("rva_small_alloc_vtbl", cold.rva_small_alloc_vtbl);
    check_nz("rva_prov_get_dist", cold.rva_prov_get_dist);
    check_nz("rva_sup_dist_mul_ptr", cold.rva_sup_dist_mul_ptr);
    check_nz("rva_update_naval_zones", cold.rva_update_naval_zones);
    check_nz("rva_get_naval_access", cold.rva_get_naval_access);
    check_nz("rva_can_pass_naval_reg", cold.rva_can_pass_naval_reg);
    check_nz("rva_rail_river_dijk", cold.rva_rail_river_dijk);
    check_nz("rva_rail_res_arr_ctor", cold.rva_rail_res_arr_ctor);
    check_nz("rva_rail_res_assign", cold.rva_rail_res_assign);
    check_nz("rva_river_mgr_ptr", cold.rva_river_mgr_ptr);
    check_nz("rva_river_lvl_ptr", cold.rva_river_lvl_ptr);
    check_nz("rva_rail_cap_g1", cold.rva_rail_cap_g1);
    check_nz("rva_rail_cap_g2", cold.rva_rail_cap_g2);
    check_nz("rva_rail_cap_g3", cold.rva_rail_cap_g3);
    check_near("update_naval_zones", cold.near_update_naval_zones);
    check_near("rail_river_dijk", cold.near_rail_river_dijk);
    check_nz("rva_supply_prov_range_dtor", cold.rva_supply_prov_range_dtor);
    check_nz("rva_supply_obj_e8_dtor", cold.rva_supply_obj_e8_dtor);
    check_nz("rva_supply_obj_60_dtor", cold.rva_supply_obj_60_dtor);
    check_nz("rva_gs_find_int32_arr", cold.rva_gs_find_int32_arr);
    check_nz("rva_rh24_pair64_find", cold.rva_rh24_pair64_find);
    check_nz("rva_clear_ctry_slot_f0", cold.rva_clear_ctry_slot_f0);
    check_near("supply_prov_range_dtor", cold.near_supply_prov_range_dtor);
    check_near("supply_obj_e8_dtor", cold.near_supply_obj_e8_dtor);
    check_near("supply_obj_60_dtor", cold.near_supply_obj_60_dtor);
    check_near("gs_find_int32_arr", cold.near_gs_find_int32_arr);
    check_near("rh24_pair64_find", cold.near_rh24_pair64_find);
    check_near("clear_ctry_slot_f0", cold.near_clear_ctry_slot_f0);
    if (cold.find_obj_by_id8_count < 1u) {
        printf("[FAIL] find_obj_by_id8_count == 0\n");
        ++failures;
    }
    for (uint32_t i = 0; i < cold.find_obj_by_id8_count; ++i) {
        check_nz("rva_find_obj_by_id8", cold.rva_find_obj_by_id8[i]);
        check_near("find_obj_by_id8", cold.near_find_obj_by_id8[i]);
    }
    check_nz("rva_trigger_is_valid", cold.rva_trigger_is_valid);
    check_nz("rva_acquire_temp_varmap", cold.rva_acquire_temp_varmap);
    check_nz("rva_sorted_equip_ratio16", cold.rva_sorted_equip_ratio16);
    check_nz("rva_sorted_equip_ratio24", cold.rva_sorted_equip_ratio24);
    check_nz("rva_decision_visible", cold.rva_decision_visible);
    check_nz("rva_prof_enabled_flag", cold.rva_prof_enabled_flag);
    check_nz("rva_trig_log_flag", cold.rva_trig_log_flag);
    check_nz("rva_check_scope_valid", cold.rva_check_scope_valid);
    check_nz("rva_hoi4_tls_index", cold.rva_hoi4_tls_index);
    check_nz("rva_decision_nochecks", cold.rva_decision_nochecks);
    check_nz("rva_scope_ctor", cold.rva_scope_ctor);
    check_nz("rva_scope_set_ctry", cold.rva_scope_set_ctry);
    check_nz("rva_scope_dtor", cold.rva_scope_dtor);
    check_near("trigger_is_valid", cold.near_trigger_is_valid);
    check_near("acquire_temp_varmap", cold.near_acquire_temp_varmap);
    check_near("sorted_equip_ratio16", cold.near_sorted_equip_ratio16);
    check_near("sorted_equip_ratio24", cold.near_sorted_equip_ratio24);
    check_near("decision_visible", cold.near_decision_visible);
    check_nz("rva_has_war_between_provs", cold.rva_has_war_between_provs);
    check_nz("rva_subunit_matches_list", cold.rva_subunit_matches_list);
    check_nz("rva_cat_id_to_mask", cold.rva_cat_id_to_mask);
    check_nz("rva_subunit_cat_mask", cold.rva_subunit_cat_mask);
    check_nz("rva_decision_available", cold.rva_decision_available);
    check_nz("dec_can_take_mod_id", cold.dec_can_take_mod_id);
    check_nz("rva_supply_max_prov_val", cold.rva_supply_max_prov_val);
    check_nz("rva_update_front_flags", cold.rva_update_front_flags);
    check_near("has_war_between_provs", cold.near_has_war_between_provs);
    check_near("subunit_matches_list", cold.near_subunit_matches_list);
    check_near("sv_guard_ctor", cold.near_sv_guard_ctor);
    check_near("sv_guard_dtor", cold.near_sv_guard_dtor);
    check_nz("rva_delete_2d_object", cold.rva_delete_2d_object);
    check_nz("rva_unregister_2d_obj", cold.rva_unregister_2d_obj);
    check_nz("rva_remove_ptr_arr", cold.rva_remove_ptr_arr);
    check_nz("rva_any_ctry_rel_state2", cold.rva_any_ctry_rel_state2);
    check_nz("rva_get_prov_edge_target", cold.rva_get_prov_edge_target);
    check_nz("rva_find_sorted_entry12", cold.rva_find_sorted_entry12);
    check_nz("rva_get_or_load_shader", cold.rva_get_or_load_shader);
    check_nz("rva_open_texture_file", cold.rva_open_texture_file);
    check_nz("rva_msvc_str_dtor", cold.rva_msvc_str_dtor);
    check_nz("rva_update_2d_tree", cold.rva_update_2d_tree);
    check_near("delete_2d_object", cold.near_delete_2d_object);
    check_near("remove_ptr_arr", cold.near_remove_ptr_arr);
    check_near("any_ctry_rel_state2", cold.near_any_ctry_rel_state2);
    check_near("get_prov_edge_target", cold.near_get_prov_edge_target);
    check_near("find_sorted_entry12", cold.near_find_sorted_entry12);
    check_near("get_or_load_shader", cold.near_get_or_load_shader);
    check_near("open_texture_file", cold.near_open_texture_file);
    check_near("update_2d_tree", cold.near_update_2d_tree);
    check_nz("rva_mp_send_chunks", cold.rva_mp_send_chunks);
    check_nz("rva_mp_on_chunk_rx", cold.rva_mp_on_chunk_rx);
    check_nz("rva_mp_start_transfer", cold.rva_mp_start_transfer);
    check_nz("rva_mp_transfer_dtor", cold.rva_mp_transfer_dtor);
    check_nz("rva_mp_op_new", cold.rva_mp_op_new);
    check_nz("rva_mp_send_chunk_ctor", cold.rva_mp_send_chunk_ctor);
    check_nz("rva_mp_post_command", cold.rva_mp_post_command);
    check_nz("rva_mp_steam_send_pkt", cold.rva_mp_steam_send_pkt);
    check_near("mp_send_chunks", cold.near_mp_send_chunks);
    check_near("mp_on_chunk_rx", cold.near_mp_on_chunk_rx);
    check_near("mp_start_transfer", cold.near_mp_start_transfer);
    check_near("mp_transfer_dtor", cold.near_mp_transfer_dtor);
    check_near("mp_steam_send_pkt", cold.near_mp_steam_send_pkt);
    check_nz("rva_locked_remove_ptr", cold.rva_locked_remove_ptr);
    check_nz("rva_locked_rem_lock", cold.rva_locked_rem_lock);
    check_nz("rva_locked_rem_unlock", cold.rva_locked_rem_unlock);
    check_nz("rva_locked_rem_mtx", cold.rva_locked_rem_mtx);
    check_near("locked_remove_ptr", cold.near_locked_remove_ptr);
    if (!cold.struct_layout_ok || cold.struct_offsets_resolved != 6u) {
        printf("[FAIL] StructLayoutAudit failed: ok=%d resolved=%u/6\n",
               cold.struct_layout_ok ? 1 : 0, cold.struct_offsets_resolved);
        ++failures;
    }
    check_near("decision_available", cold.near_decision_available);
    check_near("supply_max_prov_val", cold.near_supply_max_prov_val);
    check_near("update_front_flags", cold.near_update_front_flags);
    check_near("flip_dir", cold.near_flip_dir);
    check_near("sup_par_reset", cold.near_sup_par_reset);
    check_near("sup_par_merge", cold.near_sup_par_merge);
    check_near("has_block_order", cold.near_has_block_order);
    for (uint32_t i = 0; i < cold.find_hash_str_count; ++i) {
        check_near("find_hash_str", cold.near_find_hash_str[i]);
    }

    check_nz("rva_effect_execute", cold.rva_effect_execute);
    check_nz("rva_effect_check_scope", cold.rva_effect_check_scope);
    check_nz("rva_effect_log_slot", cold.rva_effect_log_slot);
    check_nz("rva_effect_list_exec", cold.rva_effect_list_exec);
    check_nz("rva_build_var_name", cold.rva_build_var_name);
    check_nz("rva_resolve_varmap", cold.rva_resolve_varmap);
    check_nz("rva_is_in_array_trig", cold.rva_is_in_array_trig);
    check_nz("rva_cgui_cleanup", cold.rva_cgui_cleanup);
    check_nz("rva_cgui_post_cleanup", cold.rva_cgui_post_cleanup);
    check_nz("rva_equip_is_all_zero", cold.rva_equip_is_all_zero);
    check_nz("rva_equip_get_amount", cold.rva_equip_get_amount);
    check_nz("rva_country_tag_mgr", cold.rva_country_tag_mgr);
    check_nz("rva_order_get_root", cold.rva_order_get_root);
    check_nz("rva_order_get_parent", cold.rva_order_get_parent);
    check_nz("rva_order_update_cache", cold.rva_order_update_cache);
    check_nz("rva_rwlock_wlock", cold.rva_rwlock_wlock);
    check_nz("rva_rwlock_wunlock", cold.rva_rwlock_wunlock);
    check_nz("rva_order_find_owner", cold.rva_order_find_owner);
    check_nz("rva_accum_subunit_stats", cold.rva_accum_subunit_stats);
    check_nz("rva_land_astar_zero_loop", cold.rva_land_astar_zero_loop);
    check_near("effect_execute", cold.near_effect_execute);
    check_near("effect_list_exec", cold.near_effect_list_exec);
    check_near("build_var_name", cold.near_build_var_name);
    check_near("is_in_array_trig", cold.near_is_in_array_trig);
    check_near("cgui_cleanup", cold.near_cgui_cleanup);
    check_near("equip_is_all_zero", cold.near_equip_is_all_zero);
    check_near("equip_get_amount", cold.near_equip_get_amount);
    check_near("order_get_root", cold.near_order_get_root);
    check_near("order_get_parent", cold.near_order_get_parent);
    check_near("order_find_owner", cold.near_order_find_owner);
    check_near("accum_subunit_stats", cold.near_accum_subunit_stats);

    check_nz("rva_tshare_v16", cold.rva_tshare_v16);
    check_nz("rva_railway_astar", cold.rva_railway_astar);
    check_nz("rva_parfor_ai_update", cold.rva_parfor_ai_update);
    check_nz("rva_lambda_ai_update", cold.rva_lambda_ai_update);
    check_nz("rva_parfor_ctry_hourly", cold.rva_parfor_ctry_hourly);
    check_nz("rva_lambda_ctry_hourly", cold.rva_lambda_ctry_hourly);
    check_nz("rva_fn_ctry_hourly_body", cold.rva_fn_ctry_hourly_body);
    check_nz("rva_parfor_ctry_daily", cold.rva_parfor_ctry_daily);
    check_nz("rva_lambda_ctry_daily", cold.rva_lambda_ctry_daily);
    check_nz("rva_fn_ctry_daily_body", cold.rva_fn_ctry_daily_body);
    check_nz("rva_parfor_sup_ctry", cold.rva_parfor_sup_ctry);
    check_nz("rva_lambda_sup_ctry", cold.rva_lambda_sup_ctry);
    check_nz("rva_fn_sup_ctry_body", cold.rva_fn_sup_ctry_body);
    check_nz("off_tshare_members_ptr", cold.off_tshare_members_ptr);
    check_nz("off_tshare_members_cnt", cold.off_tshare_members_cnt);
    check_nz("off_country_tech", cold.off_country_tech);
    check_nz("off_tech_id", cold.off_tech_id);
    check_nz("off_ctech_entries_ptr", cold.off_ctech_entries_ptr);
    check_nz("off_ctech_entries_cnt", cold.off_ctech_entries_cnt);
    check_nz("off_entry_excl_ptr", cold.off_entry_excl_ptr);
    check_nz("off_entry_excl_cnt", cold.off_entry_excl_cnt);
    check_nz("off_entry_status", cold.off_entry_status);
    check_nz("off_entry_techdef", cold.off_entry_techdef);
    check_nz("off_entry_level", cold.off_entry_level);
    check_nz("off_techdef_maxlvl", cold.off_techdef_maxlvl);
    check_near("tshare_v16", cold.near_tshare_v16);
    check_near("railway_astar", cold.near_railway_astar);
    check_near("parfor_ai_update", cold.near_parfor_ai_update);
    check_near("lambda_ai_update", cold.near_lambda_ai_update);
    check_near("parfor_ctry_hourly", cold.near_parfor_ctry_hourly);
    check_near("lambda_ctry_hourly", cold.near_lambda_ctry_hourly);
    check_near("parfor_ctry_daily", cold.near_parfor_ctry_daily);
    check_near("lambda_ctry_daily", cold.near_lambda_ctry_daily);
    check_near("parfor_sup_ctry", cold.near_parfor_sup_ctry);
    check_near("lambda_sup_ctry", cold.near_lambda_sup_ctry);

    check_nz("rva_theatre_begin_bundle", cold.rva_theatre_begin_bundle);
    check_nz("rva_theatre_end_bundle", cold.rva_theatre_end_bundle);
    check_nz("rva_theatre_batch_refcount", cold.rva_theatre_batch_refcount);
    check_nz("rva_theatre_batch_refcount2", cold.rva_theatre_batch_refcount2);
    check_nz("rva_event_exec_immediate", cold.rva_event_exec_immediate);
    check_nz("rva_select_event_option", cold.rva_select_event_option);
    check_nz("rva_carea_add_province", cold.rva_carea_add_province);
    check_nz("rva_carea_prov_register", cold.rva_carea_prov_register);
    check_nz("rva_carea_arr_push", cold.rva_carea_arr_push);
    check_nz("rva_carea_dirty_guard", cold.rva_carea_dirty_guard);
    check_nz("rva_carea_dirty_flag", cold.rva_carea_dirty_flag);
    check_nz("rva_carea_match_entries", cold.rva_carea_match_entries);
    check_nz("rva_carea_resolve_alt", cold.rva_carea_resolve_alt);
    check_nz("rva_carea_has_common_pair16", cold.rva_carea_has_common_pair16);
    check_nz("rva_diplo_has_special_rel", cold.rva_diplo_has_special_rel);
    check_nz("rva_diplo_has_access_to", cold.rva_diplo_has_access_to);
    check_nz("rva_diplo_has_wargoal_action", cold.rva_diplo_has_wargoal_action);
    check_nz("off_ctry_access_mgr", cold.off_ctry_access_mgr);
    for (int i = 0; i < 5; ++i) {
        char lbl[32];
        _snprintf_s(lbl, sizeof(lbl), _TRUNCATE, "off_access_list[%d]", i);
        check_nz(lbl, cold.off_access_list[i]);
    }
    check_near("event_exec_immediate", cold.near_event_exec_immediate);
    check_near("select_event_option", cold.near_select_event_option);
    check_near("carea_add_province", cold.near_carea_add_province);
    check_near("carea_match_entries", cold.near_carea_match_entries);
    check_near("carea_has_common_pair16", cold.near_carea_has_common_pair16);
    check_near("diplo_has_special_rel", cold.near_diplo_has_special_rel);
    check_near("diplo_has_access_to", cold.near_diplo_has_access_to);
    check_near("diplo_has_wargoal_action", cold.near_diplo_has_wargoal_action);

    check_nz("rva_scripted_win_mgr_upd", cold.rva_scripted_win_mgr_upd);
    check_nz("rva_localq_try_pop", cold.rva_localq_try_pop);
    check_nz("rva_globalq_try_pop", cold.rva_globalq_try_pop);
    check_nz("rva_worker_wake", cold.rva_worker_wake);
    check_nz("rva_parfor_sup_nonlocal", cold.rva_parfor_sup_nonlocal);
    check_nz("rva_lambda_sup_nonlocal", cold.rva_lambda_sup_nonlocal);
    check_nz("rva_fb_sup_nonlocal", cold.rva_fb_sup_nonlocal);
    check_nz("rva_parfor_ctry_daily2", cold.rva_parfor_ctry_daily2);
    check_nz("rva_lambda_ctry_daily2", cold.rva_lambda_ctry_daily2);
    check_nz("rva_fb_ctry_daily2", cold.rva_fb_ctry_daily2);
    check_nz("rva_parfor_active_ctry", cold.rva_parfor_active_ctry);
    check_nz("rva_lambda_active_ctry", cold.rva_lambda_active_ctry);
    check_nz("rva_fb_active_ctry", cold.rva_fb_active_ctry);
    check_nz("rva_parfor_trade_p2", cold.rva_parfor_trade_p2);
    check_nz("rva_lambda_trade_p2", cold.rva_lambda_trade_p2);
    check_nz("rva_fb_trade_p2", cold.rva_fb_trade_p2);
    check_nz("rva_parfor_sup_score", cold.rva_parfor_sup_score);
    check_nz("rva_lambda_sup_score", cold.rva_lambda_sup_score);
    check_nz("rva_fb_sup_score", cold.rva_fb_sup_score);
    check_nz("rva_parfor_sup_rail", cold.rva_parfor_sup_rail);
    check_nz("rva_lambda_sup_rail", cold.rva_lambda_sup_rail);
    check_nz("rva_fb_sup_rail", cold.rva_fb_sup_rail);
    check_nz("rva_supply_update_main", cold.rva_supply_update_main);
    check_nz("rva_supply_nonlocal_route", cold.rva_supply_nonlocal_route);
    check_nz("rva_rebuild_hub_rail", cold.rva_rebuild_hub_rail);
    check_nz("rva_supply_hub_prov_dist", cold.rva_supply_hub_prov_dist);
    check_nz("rva_supply_hub_ally_motor", cold.rva_supply_hub_ally_motor);
    check_nz("rva_trig_ret_false", cold.rva_trig_ret_false);
    check_nz("rva_trig_req_zero", cold.rva_trig_req_zero);
    check_nz("rva_scripted_trig_eval", cold.rva_scripted_trig_eval);
    check_nz("rva_has_idea_trig_eval", cold.rva_has_idea_trig_eval);
    check_nz("rva_idea_is_char_token", cold.rva_idea_is_char_token);
    check_nz("rva_ctry_flag_trig_eval", cold.rva_ctry_flag_trig_eval);
    check_nz("rva_glob_flag_trig_eval", cold.rva_glob_flag_trig_eval);
    check_nz("rva_flag_container_find", cold.rva_flag_container_find);
    check_nz("rva_flag_container_add", cold.rva_flag_container_add);
    check_nz("rva_flag_container_rem", cold.rva_flag_container_rem);
    check_nz("rva_has_tech_trig_eval", cold.rva_has_tech_trig_eval);
    check_nz("rva_is_neighbor_trig_eval", cold.rva_is_neighbor_trig_eval);
    check_nz("rva_has_war_with_trig_eval", cold.rva_has_war_with_trig_eval);
    check_nz("rva_is_major_trig_eval", cold.rva_is_major_trig_eval);
    check_nz("rva_has_gov_trig_eval", cold.rva_has_gov_trig_eval);
    check_nz("rva_orig_tag_trig_eval", cold.rva_orig_tag_trig_eval);
    check_nz("rva_tag_trig_eval", cold.rva_tag_trig_eval);
    check_nz("rva_on_actions_fire", cold.rva_on_actions_fire);
    check_nz("rva_foreach_scope_eff_exec", cold.rva_foreach_scope_eff_exec);
    check_nz("rva_update_country_trade", cold.rva_update_country_trade);
    check_nz("rva_sv_get_or_create_var", cold.rva_sv_get_or_create_var);
    check_nz("rva_sv_clear_var", cold.rva_sv_clear_var);
    check_nz("rva_varmap_clear_arr", cold.rva_varmap_clear_arr);
    check_nz("rva_sv_special_token", cold.rva_sv_special_token);
    check_nz("rva_ctry_calc_modifier", cold.rva_ctry_calc_modifier);
    check_nz("rva_dyn_mod_add_to", cold.rva_dyn_mod_add_to);
    check_nz("rva_mod_add_single", cold.rva_mod_add_single);
    check_nz("rva_mod_clear", cold.rva_mod_clear);
    check_nz("rva_mod_dtor", cold.rva_mod_dtor);
    check_near("scripted_win_mgr_upd", cold.near_scripted_win_mgr_upd);
    check_near("parfor_sup_nonlocal", cold.near_parfor_sup_nonlocal);
    check_near("lambda_sup_nonlocal", cold.near_lambda_sup_nonlocal);
    check_near("parfor_ctry_daily2", cold.near_parfor_ctry_daily2);
    check_near("lambda_ctry_daily2", cold.near_lambda_ctry_daily2);
    check_near("parfor_active_ctry", cold.near_parfor_active_ctry);
    check_near("lambda_active_ctry", cold.near_lambda_active_ctry);
    check_near("parfor_trade_p2", cold.near_parfor_trade_p2);
    check_near("lambda_trade_p2", cold.near_lambda_trade_p2);
    check_near("parfor_sup_score", cold.near_parfor_sup_score);
    check_near("lambda_sup_score", cold.near_lambda_sup_score);
    check_near("parfor_sup_rail", cold.near_parfor_sup_rail);
    check_near("lambda_sup_rail", cold.near_lambda_sup_rail);
    check_near("supply_update_main", cold.near_supply_update_main);
    check_near("supply_nonlocal_route", cold.near_supply_nonlocal_route);
    check_near("rebuild_hub_rail", cold.near_rebuild_hub_rail);
    check_near("supply_hub_prov_dist", cold.near_supply_hub_prov_dist);
    check_near("supply_hub_ally_motor", cold.near_supply_hub_ally_motor);
    check_near("has_idea_trig_eval", cold.near_has_idea_trig_eval);
    check_near("flag_container_find", cold.near_flag_container_find);
    check_near("flag_container_add", cold.near_flag_container_add);
    check_near("flag_container_rem", cold.near_flag_container_rem);
    check_near("on_actions_fire", cold.near_on_actions_fire);
    check_near("foreach_scope_eff_exec", cold.near_foreach_scope_eff_exec);
    check_near("update_country_trade", cold.near_update_country_trade);
    check_near("sv_get_or_create_var", cold.near_sv_get_or_create_var);
    check_near("sv_clear_var", cold.near_sv_clear_var);
    check_near("ctry_calc_modifier", cold.near_ctry_calc_modifier);
    check_near("dyn_mod_add_to", cold.near_dyn_mod_add_to);
    check_near("mod_add_single", cold.near_mod_add_single);
    check_near("mod_clear", cold.near_mod_clear);
    check_near("mod_dtor", cold.near_mod_dtor);

    check_nz("rva_parfor_ai_update_v3", cold.rva_parfor_ai_update_v3);
    check_nz("rva_lambda_ai_update_v3", cold.rva_lambda_ai_update_v3);
    check_nz("rva_parfor_sup_consumer", cold.rva_parfor_sup_consumer);
    check_nz("rva_lambda_sup_consumer", cold.rva_lambda_sup_consumer);
    check_nz("rva_parfor_sup_prov", cold.rva_parfor_sup_prov);
    check_nz("rva_lambda_sup_prov", cold.rva_lambda_sup_prov);
    check_nz("rva_parfor_sup_hub", cold.rva_parfor_sup_hub);
    check_nz("rva_lambda_sup_hub", cold.rva_lambda_sup_hub);
    check_nz("rva_parfor_sup_ctry2", cold.rva_parfor_sup_ctry2);
    check_nz("rva_lambda_sup_ctry2", cold.rva_lambda_sup_ctry2);
    check_near("parfor_ai_update_v3", cold.near_parfor_ai_update_v3);
    check_near("lambda_ai_update_v3", cold.near_lambda_ai_update_v3);
    check_near("parfor_sup_consumer", cold.near_parfor_sup_consumer);
    check_near("lambda_sup_consumer", cold.near_lambda_sup_consumer);
    check_near("parfor_sup_prov", cold.near_parfor_sup_prov);
    check_near("lambda_sup_prov", cold.near_lambda_sup_prov);
    check_near("parfor_sup_hub", cold.near_parfor_sup_hub);
    check_near("lambda_sup_hub", cold.near_lambda_sup_hub);
    check_near("parfor_sup_ctry2", cold.near_parfor_sup_ctry2);
    check_near("lambda_sup_ctry2", cold.near_lambda_sup_ctry2);

    check_nz("rva_ai_role_template_score", cold.rva_ai_role_template_score);
    check_nz("rva_scripted_diplo_v34", cold.rva_scripted_diplo_v34);
    check_nz("rva_scripted_diplo_v39", cold.rva_scripted_diplo_v39);
    check_nz("rva_scripted_diplo_v60", cold.rva_scripted_diplo_v60);
    check_nz("rva_reinforce_hourly_upd", cold.rva_reinforce_hourly_upd);
    check_nz("rva_reinforce_upd_equip", cold.rva_reinforce_upd_equip);
    check_nz("rva_army_apply_attrition", cold.rva_army_apply_attrition);
    check_nz("rva_naval_mission_hourly", cold.rva_naval_mission_hourly);
    check_nz("rva_naval_spot_start", cold.rva_naval_spot_start);
    check_nz("rva_naval_spot_mid", cold.rva_naval_spot_mid);
    check_nz("rva_naval_spot_end", cold.rva_naval_spot_end);
    check_nz("rva_is_oos_log_enabled", cold.rva_is_oos_log_enabled);
    check_nz("rva_tf_comp_subtract", cold.rva_tf_comp_subtract);
    check_nz("rva_find_reinf_tf", cold.rva_find_reinf_tf);
    check_nz("rva_tf_check_comp", cold.rva_tf_check_comp);
    check_nz("rva_tf_get_mod_value", cold.rva_tf_get_mod_value);
    check_near("ai_role_template_score", cold.near_ai_role_template_score);
    check_near("scripted_diplo_v34", cold.near_scripted_diplo_v34);
    check_near("scripted_diplo_v39", cold.near_scripted_diplo_v39);
    check_near("scripted_diplo_v60", cold.near_scripted_diplo_v60);
    check_near("reinforce_hourly_upd", cold.near_reinforce_hourly_upd);
    check_near("army_apply_attrition", cold.near_army_apply_attrition);
    check_near("tf_comp_subtract", cold.near_tf_comp_subtract);
    check_near("find_reinf_tf", cold.near_find_reinf_tf);
    check_near("tf_check_comp", cold.near_tf_check_comp);
    check_near("tf_get_mod_value", cold.near_tf_get_mod_value);

    check_nz("rva_render_2d_tree", cold.rva_render_2d_tree);
    check_nz("rva_gui_global_ptr", cold.rva_gui_global_ptr);
    check_nz("rva_ptr_arr_push_back", cold.rva_ptr_arr_push_back);
    check_nz("rva_entity_quadtree_upd", cold.rva_entity_quadtree_upd);
    check_nz("rva_decision_cat_list_upd", cold.rva_decision_cat_list_upd);
    check_nz("rva_decision_cat_alert_upd", cold.rva_decision_cat_alert_upd);
    check_nz("rva_gather_overlay_gui", cold.rva_gather_overlay_gui);
    check_nz("rva_dec_mgr_rebuild", cold.rva_dec_mgr_rebuild);
    check_nz("rva_dec_mgr_clear", cold.rva_dec_mgr_clear);
    check_nz("rva_dec_mgr_dtor", cold.rva_dec_mgr_dtor);
    check_nz("rva_loc_find_by_hash", cold.rva_loc_find_by_hash);
    check_nz("rva_loc_mutator1", cold.rva_loc_mutator1);
    check_nz("rva_loc_mutator2", cold.rva_loc_mutator2);
    check_nz("rva_loc_mutator3", cold.rva_loc_mutator3);
    check_nz("rva_country_army_loop", cold.rva_country_army_loop);
    check_nz("rva_meta_trig_eval", cold.rva_meta_trig_eval);
    check_nz("rva_meta_trig_tt1", cold.rva_meta_trig_tt1);
    check_nz("rva_meta_trig_tt2", cold.rva_meta_trig_tt2);
    check_nz("rva_meta_eff_exec", cold.rva_meta_eff_exec);
    check_nz("rva_meta_eff_tt", cold.rva_meta_eff_tt);
    check_near("render_2d_tree", cold.near_render_2d_tree);
    check_near("entity_quadtree_upd", cold.near_entity_quadtree_upd);
    check_near("decision_cat_list_upd", cold.near_decision_cat_list_upd);
    check_near("decision_cat_alert_upd", cold.near_decision_cat_alert_upd);
    check_near("gather_overlay_gui", cold.near_gather_overlay_gui);
    check_near("dec_mgr_rebuild", cold.near_dec_mgr_rebuild);
    check_near("dec_mgr_clear", cold.near_dec_mgr_clear);
    check_near("dec_mgr_dtor", cold.near_dec_mgr_dtor);
    check_near("loc_find_by_hash", cold.near_loc_find_by_hash);
    check_near("loc_mutator1", cold.near_loc_mutator1);
    check_near("loc_mutator2", cold.near_loc_mutator2);
    check_near("loc_mutator3", cold.near_loc_mutator3);
    check_near("meta_trig_eval", cold.near_meta_trig_eval);
    check_near("meta_trig_tt1", cold.near_meta_trig_tt1);
    check_near("meta_trig_tt2", cold.near_meta_trig_tt2);
    check_near("meta_eff_exec", cold.near_meta_eff_exec);
    check_near("meta_eff_tt", cold.near_meta_eff_tt);

    if (failures > 0) {
        printf("[FAIL] %d core semantic checks failed!\n", failures);
        return 4;
    }

    hoi4_sigs::ResolvedSigs warm{};
    if (!hoi4_sigs::ResolveHoi4Sigs(reinterpret_cast<uintptr_t>(img.data()), false, tmp_dir, warm)) {
        printf("[FAIL] Warm cache resolution failed!\n");
        return 5;
    }
    if (!warm.from_disk_cache ||
        warm.rva_task_wait != cold.rva_task_wait ||
        warm.rva_hourly_tick != cold.rva_hourly_tick ||
        warm.rva_swapchain_present != cold.rva_swapchain_present ||
        warm.off_present_vsync != cold.off_present_vsync ||
        warm.rva_worker_try_pop != cold.rva_worker_try_pop ||
        warm.rva_supply_heap_sift != cold.rva_supply_heap_sift ||
        warm.rva_strategic_air_upd != cold.rva_strategic_air_upd ||
        warm.rva_supply_heap_sift2 != cold.rva_supply_heap_sift2 ||
        warm.rva_sparse_remove_all != cold.rva_sparse_remove_all ||
        warm.rva_varmap_try_emplace != cold.rva_varmap_try_emplace ||
        warm.rva_varmap_get_or_ins != cold.rva_varmap_get_or_ins ||
        warm.rva_tag_get_index != cold.rva_tag_get_index ||
        warm.rva_tag_get_country != cold.rva_tag_get_country ||
        warm.rva_tag_get_country2 != cold.rva_tag_get_country2 ||
        warm.rva_trade_influence != cold.rva_trade_influence ||
        warm.rva_frustum_cull != cold.rva_frustum_cull ||
        warm.rva_script_val_eval != cold.rva_script_val_eval ||
        warm.rva_sparse_lookup != cold.rva_sparse_lookup ||
        warm.rva_is_at_war_with != cold.rva_is_at_war_with ||
        warm.rva_rel_can_trade != cold.rva_rel_can_trade ||
        warm.rva_gauss_series != cold.rva_gauss_series ||
        warm.rva_score_eval != cold.rva_score_eval ||
        warm.rva_rh24_try_emplace != cold.rva_rh24_try_emplace ||
        warm.rva_arr4_push_back != cold.rva_arr4_push_back ||
        warm.rva_tree48_clear != cold.rva_tree48_clear ||
        warm.rva_hoi4_op_delete != cold.rva_hoi4_op_delete ||
        warm.rva_supply_motor_fac != cold.rva_supply_motor_fac ||
        warm.rva_supply_motor_ptr != cold.rva_supply_motor_ptr ||
        warm.rva_sound_fade_upd != cold.rva_sound_fade_upd ||
        warm.rva_sound_set_flag != cold.rva_sound_set_flag ||
        warm.rva_sound_get_inner != cold.rva_sound_get_inner ||
        warm.rva_sound_destroy != cold.rva_sound_destroy ||
        warm.rva_unit_supply_scan != cold.rva_unit_supply_scan ||
        warm.rva_varmap_clear != cold.rva_varmap_clear ||
        warm.rva_sv_formula_eval != cold.rva_sv_formula_eval ||
        warm.rva_fixed_sqrt != cold.rva_fixed_sqrt ||
        warm.rva_supply_memo_lookup != cold.rva_supply_memo_lookup ||
        warm.rva_arr4_resize != cold.rva_arr4_resize ||
        warm.rva_missing_ref_lookup != cold.rva_missing_ref_lookup ||
        warm.rva_resource_calc != cold.rva_resource_calc ||
        warm.rva_heap8_sift_down != cold.rva_heap8_sift_down ||
        warm.rva_state_ctrl_match != cold.rva_state_ctrl_match ||
        warm.rva_tag_is_same != cold.rva_tag_is_same ||
        warm.rva_supply_dijkstra1 != cold.rva_supply_dijkstra1 ||
        warm.rva_supply_dijkstra2 != cold.rva_supply_dijkstra2 ||
        warm.rva_dijk_sea_dist_ptr != cold.rva_dijk_sea_dist_ptr ||
        warm.rva_dijk_hub_cost_a != cold.rva_dijk_hub_cost_a ||
        warm.rva_dijk_hub_cost_b != cold.rva_dijk_hub_cost_b ||
        warm.rva_dijk_naval_mul != cold.rva_dijk_naval_mul ||
        warm.rva_dijk_naval_add != cold.rva_dijk_naval_add ||
        warm.rva_dijk_naval_min != cold.rva_dijk_naval_min ||
        warm.rva_dijk_calc_hub_cost != cold.rva_dijk_calc_hub_cost ||
        warm.rva_rh12_try_emplace != cold.rva_rh12_try_emplace ||
        warm.rva_naval_astar != cold.rva_naval_astar ||
        warm.rva_naval_can_traverse != cold.rva_naval_can_traverse ||
        warm.rva_naval_reconstruct != cold.rva_naval_reconstruct ||
        warm.rva_naval_canal_ok != cold.rva_naval_canal_ok ||
        warm.rva_naval_has_port != cold.rva_naval_has_port ||
        warm.rva_state_res_output != cold.rva_state_res_output ||
        warm.rva_game_static_ptr != cold.rva_game_static_ptr ||
        warm.rva_has_active_res != cold.rva_has_active_res ||
        warm.rva_find_state_path != cold.rva_find_state_path ||
        warm.rva_find_war_overlord != cold.rva_find_war_overlord ||
        warm.rva_find_ally_overlord != cold.rva_find_ally_overlord ||
        warm.rva_supply_motor_req != cold.rva_supply_motor_req ||
        warm.rva_bsearch40 != cold.rva_bsearch40 ||
        warm.rva_airbase_update != cold.rva_airbase_update ||
        warm.rva_state_trade_sync != cold.rva_state_trade_sync ||
        warm.rva_sort_item16 != cold.rva_sort_item16 ||
        warm.rva_fill_u16 != cold.rva_fill_u16 ||
        warm.rva_ringbuf_accum64 != cold.rva_ringbuf_accum64 ||
        warm.rva_gauss_mul_leaf != cold.rva_gauss_mul_leaf ||
        warm.rva_state_path_recon != cold.rva_state_path_recon ||
        warm.rva_is_allied_slow != cold.rva_is_allied_slow ||
        warm.rva_air_wing_check1 != cold.rva_air_wing_check1 ||
        warm.rva_air_wing_check2 != cold.rva_air_wing_check2 ||
        warm.rva_air_wing_check3 != cold.rva_air_wing_check3 ||
        warm.rva_air_wing_stat != cold.rva_air_wing_stat ||
        warm.rva_air_table_ptr != cold.rva_air_table_ptr ||
        warm.rva_air_mult_ptr != cold.rva_air_mult_ptr ||
        warm.rva_hoi4_op_new != cold.rva_hoi4_op_new ||
        warm.rva_trade_item_ctor != cold.rva_trade_item_ctor ||
        warm.rva_trade_entry_dtor != cold.rva_trade_entry_dtor ||
        warm.rva_trade_arr_erase != cold.rva_trade_arr_erase ||
        warm.rva_airbase_count_sum != cold.rva_airbase_count_sum ||
        warm.rva_state_get_mod_val != cold.rva_state_get_mod_val ||
        warm.rva_state_get_res_base != cold.rva_state_get_res_base ||
        warm.rva_reset_supply_work != cold.rva_reset_supply_work ||
        warm.rva_reset_sparse_data != cold.rva_reset_sparse_data ||
        warm.rva_sparse_clear_arr != cold.rva_sparse_clear_arr ||
        warm.rva_supply_clear_b8 != cold.rva_supply_clear_b8 ||
        warm.rva_supply_clear_2a8 != cold.rva_supply_clear_2a8 ||
        warm.rva_zlib_deflate_init2 != cold.rva_zlib_deflate_init2 ||
        warm.rva_zlib_inflate != cold.rva_zlib_inflate ||
        warm.rva_zlib_inflate_reset != cold.rva_zlib_inflate_reset ||
        warm.rva_zlib_crc32_little != cold.rva_zlib_crc32_little ||
        warm.rva_md5_transform != cold.rva_md5_transform ||
        warm.rva_murmurhash3_stream != cold.rva_murmurhash3_stream ||
        warm.rva_mp_send_chunk != cold.rva_mp_send_chunk ||
        warm.rva_mp_recv_chunk != cold.rva_mp_recv_chunk ||
        warm.rva_sv_guard_ctor != cold.rva_sv_guard_ctor ||
        warm.rva_sv_guard_dtor != cold.rva_sv_guard_dtor ||
        warm.rva_and_trig_eval != cold.rva_and_trig_eval ||
        warm.rva_nor_trig_eval != cold.rva_nor_trig_eval ||
        warm.rva_or_trig_eval != cold.rva_or_trig_eval ||
        warm.rva_sort_render16 != cold.rva_sort_render16 ||
        warm.rva_get_token_str != cold.rva_get_token_str ||
        warm.rva_grow_str_table != cold.rva_grow_str_table ||
        warm.rva_flip_dir != cold.rva_flip_dir ||
        warm.rva_sup_par_reset != cold.rva_sup_par_reset ||
        warm.rva_sup_par_merge != cold.rva_sup_par_merge ||
        warm.rva_has_block_order != cold.rva_has_block_order ||
        warm.find_hash_str_count != cold.find_hash_str_count ||
        warm.rva_peace_apply_treaty != cold.rva_peace_apply_treaty ||
        warm.rva_peace_return_occ != cold.rva_peace_return_occ ||
        warm.rva_peace_on_actions != cold.rva_peace_on_actions ||
        warm.rva_state_return_occ != cold.rva_state_return_occ ||
        warm.rva_state_set_ctrl != cold.rva_state_set_ctrl ||
        warm.rva_enemies_rebuild_dty != cold.rva_enemies_rebuild_dty ||
        warm.rva_enemies_reg_provs != cold.rva_enemies_reg_provs ||
        warm.rva_arr8_push_back != cold.rva_arr8_push_back ||
        warm.rva_sup_par_score_accum != cold.rva_sup_par_score_accum ||
        warm.rva_state_get_res_amt != cold.rva_state_get_res_amt ||
        warm.mod_local_res_factor_id != cold.mod_local_res_factor_id ||
        warm.rva_state_res_export != cold.rva_state_res_export ||
        warm.rva_state_extra_res_fn != cold.rva_state_extra_res_fn ||
        warm.rva_fixed_sqrt_wrap != cold.rva_fixed_sqrt_wrap ||
        warm.rva_map_get_dist != cold.rva_map_get_dist ||
        warm.rva_sup_score_emplace16 != cold.rva_sup_score_emplace16 ||
        warm.rva_heap32_sift_down != cold.rva_heap32_sift_down ||
        warm.rva_can_pass_state_own != cold.rva_can_pass_state_own ||
        warm.rva_can_naval_sup_adj != cold.rva_can_naval_sup_adj ||
        warm.rva_adj_get_edge != cold.rva_adj_get_edge ||
        warm.rva_adj_can_pass_a != cold.rva_adj_can_pass_a ||
        warm.rva_adj_get_strat_navy != cold.rva_adj_get_strat_navy ||
        warm.rva_adj_check_sea_1 != cold.rva_adj_check_sea_1 ||
        warm.rva_adj_check_sea_2 != cold.rva_adj_check_sea_2 ||
        warm.rva_adj_check_rule != cold.rva_adj_check_rule ||
        warm.rva_adj_can_pass_b != cold.rva_adj_can_pass_b ||
        warm.rva_sup_naval_rail != cold.rva_sup_naval_rail ||
        warm.rva_sup_erms_site[0] != cold.rva_sup_erms_site[0] ||
        warm.rva_sup_erms_site[1] != cold.rva_sup_erms_site[1] ||
        warm.rva_sup_erms_site[2] != cold.rva_sup_erms_site[2] ||
        warm.erms_site_len[0] != cold.erms_site_len[0] ||
        warm.erms_site_len[1] != cold.erms_site_len[1] ||
        warm.erms_site_len[2] != cold.erms_site_len[2] ||
        warm.ally_rel_type_id != cold.ally_rel_type_id ||
        warm.rva_weather_hourly_math != cold.rva_weather_hourly_math ||
        warm.rva_sup_unit_weight != cold.rva_sup_unit_weight ||
        warm.rva_sup_prov_collect != cold.rva_sup_prov_collect ||
        warm.rva_air_wing_flag_sum != cold.rva_air_wing_flag_sum ||
        warm.rva_entity_dirty_check != cold.rva_entity_dirty_check ||
        warm.rva_burning_toggle != cold.rva_burning_toggle ||
        warm.rva_get_temp_varmap != cold.rva_get_temp_varmap ||
        warm.rva_varmap_get_var != cold.rva_varmap_get_var ||
        warm.rva_varmap_has_var != cold.rva_varmap_has_var ||
        warm.rva_rh160_try_emplace != cold.rva_rh160_try_emplace ||
        warm.rva_startup_pair_loop != cold.rva_startup_pair_loop ||
        warm.rva_startup_pair_cont != cold.rva_startup_pair_cont ||
        warm.rva_w3_frustum_loop != cold.rva_w3_frustum_loop ||
        warm.rva_w3_frustum_cull != cold.rva_w3_frustum_cull ||
        warm.rva_w3_frustum_pass != cold.rva_w3_frustum_pass ||
        warm.rva_gmap_update != cold.rva_gmap_update ||
        warm.rva_trade_eligible_scan != cold.rva_trade_eligible_scan ||
        warm.rva_arr24_resize != cold.rva_arr24_resize ||
        warm.rva_bldg_health_ratio != cold.rva_bldg_health_ratio ||
        warm.near_gmap_update != cold.near_gmap_update ||
        warm.near_trade_eligible_scan != cold.near_trade_eligible_scan ||
        warm.near_bldg_health_ratio != cold.near_bldg_health_ratio ||
        warm.rva_entity_anim_update != cold.rva_entity_anim_update ||
        warm.rva_str_hashmap_find != cold.rva_str_hashmap_find ||
        warm.near_entity_anim_update != cold.near_entity_anim_update ||
        warm.near_str_hashmap_find != cold.near_str_hashmap_find ||
        warm.rva_switch_to_thread_thunk != cold.rva_switch_to_thread_thunk ||
        warm.rva_hourly_wait_yield != cold.rva_hourly_wait_yield ||
        warm.rva_pdx_new_del_alloc != cold.rva_pdx_new_del_alloc ||
        warm.rva_small_alloc_vtbl != cold.rva_small_alloc_vtbl ||
        warm.rva_prov_get_dist != cold.rva_prov_get_dist ||
        warm.rva_sup_dist_mul_ptr != cold.rva_sup_dist_mul_ptr ||
        warm.rva_update_naval_zones != cold.rva_update_naval_zones ||
        warm.rva_get_naval_access != cold.rva_get_naval_access ||
        warm.rva_can_pass_naval_reg != cold.rva_can_pass_naval_reg ||
        warm.rva_rail_river_dijk != cold.rva_rail_river_dijk ||
        warm.rva_rail_res_arr_ctor != cold.rva_rail_res_arr_ctor ||
        warm.rva_rail_res_assign != cold.rva_rail_res_assign ||
        warm.rva_river_mgr_ptr != cold.rva_river_mgr_ptr ||
        warm.rva_river_lvl_ptr != cold.rva_river_lvl_ptr ||
        warm.rva_rail_cap_g1 != cold.rva_rail_cap_g1 ||
        warm.rva_rail_cap_g2 != cold.rva_rail_cap_g2 ||
        warm.rva_rail_cap_g3 != cold.rva_rail_cap_g3 ||
        warm.near_update_naval_zones != cold.near_update_naval_zones ||
        warm.near_rail_river_dijk != cold.near_rail_river_dijk ||
        warm.rva_supply_prov_range_dtor != cold.rva_supply_prov_range_dtor ||
        warm.rva_supply_obj_e8_dtor != cold.rva_supply_obj_e8_dtor ||
        warm.rva_supply_obj_60_dtor != cold.rva_supply_obj_60_dtor ||
        warm.rva_gs_find_int32_arr != cold.rva_gs_find_int32_arr ||
        warm.rva_rh24_pair64_find != cold.rva_rh24_pair64_find ||
        warm.rva_clear_ctry_slot_f0 != cold.rva_clear_ctry_slot_f0 ||
        warm.near_supply_prov_range_dtor != cold.near_supply_prov_range_dtor ||
        warm.near_supply_obj_e8_dtor != cold.near_supply_obj_e8_dtor ||
        warm.near_supply_obj_60_dtor != cold.near_supply_obj_60_dtor ||
        warm.near_gs_find_int32_arr != cold.near_gs_find_int32_arr ||
        warm.near_rh24_pair64_find != cold.near_rh24_pair64_find ||
        warm.near_clear_ctry_slot_f0 != cold.near_clear_ctry_slot_f0 ||
        warm.find_obj_by_id8_count != cold.find_obj_by_id8_count ||
        warm.rva_find_obj_by_id8[0] != cold.rva_find_obj_by_id8[0] ||
        warm.rva_find_obj_by_id8[1] != cold.rva_find_obj_by_id8[1] ||
        warm.rva_find_obj_by_id8[2] != cold.rva_find_obj_by_id8[2] ||
        warm.rva_trigger_is_valid != cold.rva_trigger_is_valid ||
        warm.rva_acquire_temp_varmap != cold.rva_acquire_temp_varmap ||
        warm.rva_sorted_equip_ratio16 != cold.rva_sorted_equip_ratio16 ||
        warm.rva_sorted_equip_ratio24 != cold.rva_sorted_equip_ratio24 ||
        warm.rva_decision_visible != cold.rva_decision_visible ||
        warm.rva_prof_enabled_flag != cold.rva_prof_enabled_flag ||
        warm.rva_trig_log_flag != cold.rva_trig_log_flag ||
        warm.rva_check_scope_valid != cold.rva_check_scope_valid ||
        warm.rva_hoi4_tls_index != cold.rva_hoi4_tls_index ||
        warm.rva_decision_nochecks != cold.rva_decision_nochecks ||
        warm.rva_scope_ctor != cold.rva_scope_ctor ||
        warm.rva_scope_set_ctry != cold.rva_scope_set_ctry ||
        warm.rva_scope_dtor != cold.rva_scope_dtor ||
        warm.near_find_obj_by_id8[0] != cold.near_find_obj_by_id8[0] ||
        warm.near_find_obj_by_id8[1] != cold.near_find_obj_by_id8[1] ||
        warm.near_find_obj_by_id8[2] != cold.near_find_obj_by_id8[2] ||
        warm.near_trigger_is_valid != cold.near_trigger_is_valid ||
        warm.near_acquire_temp_varmap != cold.near_acquire_temp_varmap ||
        warm.near_sorted_equip_ratio16 != cold.near_sorted_equip_ratio16 ||
        warm.near_sorted_equip_ratio24 != cold.near_sorted_equip_ratio24 ||
        warm.near_decision_visible != cold.near_decision_visible ||
        warm.rva_has_war_between_provs != cold.rva_has_war_between_provs ||
        warm.rva_subunit_matches_list != cold.rva_subunit_matches_list ||
        warm.rva_cat_id_to_mask != cold.rva_cat_id_to_mask ||
        warm.rva_subunit_cat_mask != cold.rva_subunit_cat_mask ||
        warm.rva_decision_available != cold.rva_decision_available ||
        warm.dec_can_take_mod_id != cold.dec_can_take_mod_id ||
        warm.rva_supply_max_prov_val != cold.rva_supply_max_prov_val ||
        warm.rva_update_front_flags != cold.rva_update_front_flags ||
        warm.near_has_war_between_provs != cold.near_has_war_between_provs ||
        warm.near_subunit_matches_list != cold.near_subunit_matches_list ||
        warm.near_sv_guard_ctor != cold.near_sv_guard_ctor ||
        warm.near_sv_guard_dtor != cold.near_sv_guard_dtor ||
        warm.near_decision_available != cold.near_decision_available ||
        warm.near_supply_max_prov_val != cold.near_supply_max_prov_val ||
        warm.near_update_front_flags != cold.near_update_front_flags ||
        warm.rva_delete_2d_object != cold.rva_delete_2d_object ||
        warm.rva_unregister_2d_obj != cold.rva_unregister_2d_obj ||
        warm.rva_remove_ptr_arr != cold.rva_remove_ptr_arr ||
        warm.rva_any_ctry_rel_state2 != cold.rva_any_ctry_rel_state2 ||
        warm.rva_get_prov_edge_target != cold.rva_get_prov_edge_target ||
        warm.rva_find_sorted_entry12 != cold.rva_find_sorted_entry12 ||
        warm.rva_get_or_load_shader != cold.rva_get_or_load_shader ||
        warm.rva_open_texture_file != cold.rva_open_texture_file ||
        warm.rva_msvc_str_dtor != cold.rva_msvc_str_dtor ||
        warm.rva_update_2d_tree != cold.rva_update_2d_tree ||
        warm.near_delete_2d_object != cold.near_delete_2d_object ||
        warm.near_remove_ptr_arr != cold.near_remove_ptr_arr ||
        warm.near_any_ctry_rel_state2 != cold.near_any_ctry_rel_state2 ||
        warm.near_get_prov_edge_target != cold.near_get_prov_edge_target ||
        warm.near_find_sorted_entry12 != cold.near_find_sorted_entry12 ||
        warm.near_get_or_load_shader != cold.near_get_or_load_shader ||
        warm.near_open_texture_file != cold.near_open_texture_file ||
        warm.near_update_2d_tree != cold.near_update_2d_tree ||
        warm.rva_mp_send_chunks != cold.rva_mp_send_chunks ||
        warm.rva_mp_on_chunk_rx != cold.rva_mp_on_chunk_rx ||
        warm.rva_mp_start_transfer != cold.rva_mp_start_transfer ||
        warm.rva_mp_transfer_dtor != cold.rva_mp_transfer_dtor ||
        warm.rva_mp_op_new != cold.rva_mp_op_new ||
        warm.rva_mp_send_chunk_ctor != cold.rva_mp_send_chunk_ctor ||
        warm.rva_mp_post_command != cold.rva_mp_post_command ||
        warm.rva_mp_steam_send_pkt != cold.rva_mp_steam_send_pkt ||
        warm.near_mp_send_chunks != cold.near_mp_send_chunks ||
        warm.near_mp_on_chunk_rx != cold.near_mp_on_chunk_rx ||
        warm.near_mp_start_transfer != cold.near_mp_start_transfer ||
        warm.near_mp_transfer_dtor != cold.near_mp_transfer_dtor ||
        warm.near_mp_steam_send_pkt != cold.near_mp_steam_send_pkt ||
        warm.rva_locked_remove_ptr != cold.rva_locked_remove_ptr ||
        warm.rva_locked_rem_lock != cold.rva_locked_rem_lock ||
        warm.rva_locked_rem_unlock != cold.rva_locked_rem_unlock ||
        warm.rva_locked_rem_mtx != cold.rva_locked_rem_mtx ||
        warm.near_locked_remove_ptr != cold.near_locked_remove_ptr ||
        warm.rva_effect_execute != cold.rva_effect_execute ||
        warm.rva_effect_check_scope != cold.rva_effect_check_scope ||
        warm.rva_effect_log_slot != cold.rva_effect_log_slot ||
        warm.rva_effect_list_exec != cold.rva_effect_list_exec ||
        warm.rva_build_var_name != cold.rva_build_var_name ||
        warm.rva_resolve_varmap != cold.rva_resolve_varmap ||
        warm.rva_is_in_array_trig != cold.rva_is_in_array_trig ||
        warm.rva_cgui_cleanup != cold.rva_cgui_cleanup ||
        warm.rva_cgui_post_cleanup != cold.rva_cgui_post_cleanup ||
        warm.rva_equip_is_all_zero != cold.rva_equip_is_all_zero ||
        warm.rva_equip_get_amount != cold.rva_equip_get_amount ||
        warm.rva_country_tag_mgr != cold.rva_country_tag_mgr ||
        warm.rva_order_get_root != cold.rva_order_get_root ||
        warm.rva_order_get_parent != cold.rva_order_get_parent ||
        warm.rva_order_update_cache != cold.rva_order_update_cache ||
        warm.rva_rwlock_wlock != cold.rva_rwlock_wlock ||
        warm.rva_rwlock_wunlock != cold.rva_rwlock_wunlock ||
        warm.rva_order_find_owner != cold.rva_order_find_owner ||
        warm.rva_accum_subunit_stats != cold.rva_accum_subunit_stats ||
        warm.rva_land_astar_zero_loop != cold.rva_land_astar_zero_loop ||
        warm.near_effect_execute != cold.near_effect_execute ||
        warm.near_effect_list_exec != cold.near_effect_list_exec ||
        warm.near_build_var_name != cold.near_build_var_name ||
        warm.near_is_in_array_trig != cold.near_is_in_array_trig ||
        warm.near_cgui_cleanup != cold.near_cgui_cleanup ||
        warm.near_equip_is_all_zero != cold.near_equip_is_all_zero ||
        warm.near_equip_get_amount != cold.near_equip_get_amount ||
        warm.near_order_get_root != cold.near_order_get_root ||
        warm.near_order_get_parent != cold.near_order_get_parent ||
        warm.near_order_find_owner != cold.near_order_find_owner ||
        warm.near_accum_subunit_stats != cold.near_accum_subunit_stats ||
        warm.rva_tshare_v16 != cold.rva_tshare_v16 ||
        warm.rva_railway_astar != cold.rva_railway_astar ||
        warm.rva_parfor_ai_update != cold.rva_parfor_ai_update ||
        warm.rva_lambda_ai_update != cold.rva_lambda_ai_update ||
        warm.rva_parfor_ctry_hourly != cold.rva_parfor_ctry_hourly ||
        warm.rva_lambda_ctry_hourly != cold.rva_lambda_ctry_hourly ||
        warm.rva_fn_ctry_hourly_body != cold.rva_fn_ctry_hourly_body ||
        warm.rva_parfor_ctry_daily != cold.rva_parfor_ctry_daily ||
        warm.rva_lambda_ctry_daily != cold.rva_lambda_ctry_daily ||
        warm.rva_fn_ctry_daily_body != cold.rva_fn_ctry_daily_body ||
        warm.rva_parfor_sup_ctry != cold.rva_parfor_sup_ctry ||
        warm.rva_lambda_sup_ctry != cold.rva_lambda_sup_ctry ||
        warm.rva_fn_sup_ctry_body != cold.rva_fn_sup_ctry_body ||
        warm.off_tshare_members_ptr != cold.off_tshare_members_ptr ||
        warm.off_tshare_members_cnt != cold.off_tshare_members_cnt ||
        warm.off_country_tech != cold.off_country_tech ||
        warm.off_tech_id != cold.off_tech_id ||
        warm.off_ctech_entries_ptr != cold.off_ctech_entries_ptr ||
        warm.off_ctech_entries_cnt != cold.off_ctech_entries_cnt ||
        warm.off_entry_excl_ptr != cold.off_entry_excl_ptr ||
        warm.off_entry_excl_cnt != cold.off_entry_excl_cnt ||
        warm.off_entry_status != cold.off_entry_status ||
        warm.off_entry_techdef != cold.off_entry_techdef ||
        warm.off_entry_level != cold.off_entry_level ||
        warm.off_techdef_maxlvl != cold.off_techdef_maxlvl ||
        warm.near_tshare_v16 != cold.near_tshare_v16 ||
        warm.near_railway_astar != cold.near_railway_astar ||
        warm.near_parfor_ai_update != cold.near_parfor_ai_update ||
        warm.near_lambda_ai_update != cold.near_lambda_ai_update ||
        warm.near_parfor_ctry_hourly != cold.near_parfor_ctry_hourly ||
        warm.near_lambda_ctry_hourly != cold.near_lambda_ctry_hourly ||
        warm.near_parfor_ctry_daily != cold.near_parfor_ctry_daily ||
        warm.near_lambda_ctry_daily != cold.near_lambda_ctry_daily ||
        warm.near_parfor_sup_ctry != cold.near_parfor_sup_ctry ||
        warm.near_lambda_sup_ctry != cold.near_lambda_sup_ctry ||
        warm.rva_theatre_begin_bundle != cold.rva_theatre_begin_bundle ||
        warm.rva_theatre_end_bundle != cold.rva_theatre_end_bundle ||
        warm.rva_theatre_batch_refcount != cold.rva_theatre_batch_refcount ||
        warm.rva_theatre_batch_refcount2 != cold.rva_theatre_batch_refcount2 ||
        warm.rva_event_exec_immediate != cold.rva_event_exec_immediate ||
        warm.rva_select_event_option != cold.rva_select_event_option ||
        warm.rva_carea_add_province != cold.rva_carea_add_province ||
        warm.rva_carea_match_entries != cold.rva_carea_match_entries ||
        warm.rva_carea_has_common_pair16 != cold.rva_carea_has_common_pair16 ||
        warm.rva_diplo_has_special_rel != cold.rva_diplo_has_special_rel ||
        warm.rva_diplo_has_access_to != cold.rva_diplo_has_access_to ||
        warm.rva_diplo_has_wargoal_action != cold.rva_diplo_has_wargoal_action ||
        warm.off_ctry_access_mgr != cold.off_ctry_access_mgr ||
        warm.off_access_list[0] != cold.off_access_list[0] ||
        warm.off_access_list[4] != cold.off_access_list[4] ||
        warm.near_event_exec_immediate != cold.near_event_exec_immediate ||
        warm.near_select_event_option != cold.near_select_event_option ||
        warm.near_carea_add_province != cold.near_carea_add_province ||
        warm.near_carea_match_entries != cold.near_carea_match_entries ||
        warm.near_carea_has_common_pair16 != cold.near_carea_has_common_pair16 ||
        warm.near_diplo_has_special_rel != cold.near_diplo_has_special_rel ||
        warm.near_diplo_has_access_to != cold.near_diplo_has_access_to ||
        warm.near_diplo_has_wargoal_action != cold.near_diplo_has_wargoal_action ||
        warm.rva_scripted_win_mgr_upd != cold.rva_scripted_win_mgr_upd ||
        warm.rva_localq_try_pop != cold.rva_localq_try_pop ||
        warm.rva_globalq_try_pop != cold.rva_globalq_try_pop ||
        warm.rva_worker_wake != cold.rva_worker_wake ||
        warm.rva_parfor_sup_nonlocal != cold.rva_parfor_sup_nonlocal ||
        warm.rva_parfor_ctry_daily2 != cold.rva_parfor_ctry_daily2 ||
        warm.rva_parfor_active_ctry != cold.rva_parfor_active_ctry ||
        warm.rva_parfor_trade_p2 != cold.rva_parfor_trade_p2 ||
        warm.rva_parfor_sup_score != cold.rva_parfor_sup_score ||
        warm.rva_parfor_sup_rail != cold.rva_parfor_sup_rail ||
        warm.rva_supply_update_main != cold.rva_supply_update_main ||
        warm.rva_supply_nonlocal_route != cold.rva_supply_nonlocal_route ||
        warm.rva_rebuild_hub_rail != cold.rva_rebuild_hub_rail ||
        warm.rva_supply_hub_prov_dist != cold.rva_supply_hub_prov_dist ||
        warm.rva_supply_hub_ally_motor != cold.rva_supply_hub_ally_motor ||
        warm.rva_flag_container_find != cold.rva_flag_container_find ||
        warm.rva_has_idea_trig_eval != cold.rva_has_idea_trig_eval ||
        warm.rva_on_actions_fire != cold.rva_on_actions_fire ||
        warm.rva_update_country_trade != cold.rva_update_country_trade ||
        warm.rva_sv_get_or_create_var != cold.rva_sv_get_or_create_var ||
        warm.rva_sv_clear_var != cold.rva_sv_clear_var ||
        warm.rva_ctry_calc_modifier != cold.rva_ctry_calc_modifier ||
        warm.rva_dyn_mod_add_to != cold.rva_dyn_mod_add_to ||
        warm.rva_mod_add_single != cold.rva_mod_add_single ||
        warm.rva_mod_clear != cold.rva_mod_clear ||
        warm.rva_mod_dtor != cold.rva_mod_dtor ||
        warm.near_scripted_win_mgr_upd != cold.near_scripted_win_mgr_upd ||
        warm.near_mod_dtor != cold.near_mod_dtor ||
        warm.rva_parfor_ai_update_v3 != cold.rva_parfor_ai_update_v3 ||
        warm.rva_lambda_ai_update_v3 != cold.rva_lambda_ai_update_v3 ||
        warm.rva_parfor_sup_consumer != cold.rva_parfor_sup_consumer ||
        warm.rva_lambda_sup_consumer != cold.rva_lambda_sup_consumer ||
        warm.rva_parfor_sup_prov != cold.rva_parfor_sup_prov ||
        warm.rva_lambda_sup_prov != cold.rva_lambda_sup_prov ||
        warm.rva_parfor_sup_hub != cold.rva_parfor_sup_hub ||
        warm.rva_lambda_sup_hub != cold.rva_lambda_sup_hub ||
        warm.rva_parfor_sup_ctry2 != cold.rva_parfor_sup_ctry2 ||
        warm.rva_lambda_sup_ctry2 != cold.rva_lambda_sup_ctry2 ||
        warm.near_parfor_ai_update_v3 != cold.near_parfor_ai_update_v3 ||
        warm.near_lambda_ai_update_v3 != cold.near_lambda_ai_update_v3 ||
        warm.near_parfor_sup_consumer != cold.near_parfor_sup_consumer ||
        warm.near_lambda_sup_consumer != cold.near_lambda_sup_consumer ||
        warm.near_parfor_sup_prov != cold.near_parfor_sup_prov ||
        warm.near_lambda_sup_prov != cold.near_lambda_sup_prov ||
        warm.near_parfor_sup_hub != cold.near_parfor_sup_hub ||
        warm.near_lambda_sup_hub != cold.near_lambda_sup_hub ||
        warm.near_parfor_sup_ctry2 != cold.near_parfor_sup_ctry2 ||
        warm.near_lambda_sup_ctry2 != cold.near_lambda_sup_ctry2 ||
        warm.rva_ai_role_template_score != cold.rva_ai_role_template_score ||
        warm.rva_scripted_diplo_v34 != cold.rva_scripted_diplo_v34 ||
        warm.rva_scripted_diplo_v39 != cold.rva_scripted_diplo_v39 ||
        warm.rva_scripted_diplo_v60 != cold.rva_scripted_diplo_v60 ||
        warm.rva_reinforce_hourly_upd != cold.rva_reinforce_hourly_upd ||
        warm.rva_reinforce_upd_equip != cold.rva_reinforce_upd_equip ||
        warm.rva_army_apply_attrition != cold.rva_army_apply_attrition ||
        warm.rva_naval_mission_hourly != cold.rva_naval_mission_hourly ||
        warm.rva_naval_spot_start != cold.rva_naval_spot_start ||
        warm.rva_naval_spot_mid != cold.rva_naval_spot_mid ||
        warm.rva_naval_spot_end != cold.rva_naval_spot_end ||
        warm.rva_is_oos_log_enabled != cold.rva_is_oos_log_enabled ||
        warm.rva_tf_comp_subtract != cold.rva_tf_comp_subtract ||
        warm.rva_find_reinf_tf != cold.rva_find_reinf_tf ||
        warm.rva_tf_check_comp != cold.rva_tf_check_comp ||
        warm.rva_tf_get_mod_value != cold.rva_tf_get_mod_value ||
        warm.near_ai_role_template_score != cold.near_ai_role_template_score ||
        warm.near_scripted_diplo_v34 != cold.near_scripted_diplo_v34 ||
        warm.near_scripted_diplo_v39 != cold.near_scripted_diplo_v39 ||
        warm.near_scripted_diplo_v60 != cold.near_scripted_diplo_v60 ||
        warm.near_reinforce_hourly_upd != cold.near_reinforce_hourly_upd ||
        warm.near_army_apply_attrition != cold.near_army_apply_attrition ||
        warm.near_tf_comp_subtract != cold.near_tf_comp_subtract ||
        warm.near_find_reinf_tf != cold.near_find_reinf_tf ||
        warm.near_tf_check_comp != cold.near_tf_check_comp ||
        warm.near_tf_get_mod_value != cold.near_tf_get_mod_value ||
        warm.rva_render_2d_tree != cold.rva_render_2d_tree ||
        warm.rva_gui_global_ptr != cold.rva_gui_global_ptr ||
        warm.rva_ptr_arr_push_back != cold.rva_ptr_arr_push_back ||
        warm.rva_entity_quadtree_upd != cold.rva_entity_quadtree_upd ||
        warm.rva_decision_cat_list_upd != cold.rva_decision_cat_list_upd ||
        warm.rva_decision_cat_alert_upd != cold.rva_decision_cat_alert_upd ||
        warm.rva_gather_overlay_gui != cold.rva_gather_overlay_gui ||
        warm.rva_dec_mgr_rebuild != cold.rva_dec_mgr_rebuild ||
        warm.rva_dec_mgr_clear != cold.rva_dec_mgr_clear ||
        warm.rva_dec_mgr_dtor != cold.rva_dec_mgr_dtor ||
        warm.rva_loc_find_by_hash != cold.rva_loc_find_by_hash ||
        warm.rva_loc_mutator1 != cold.rva_loc_mutator1 ||
        warm.rva_loc_mutator2 != cold.rva_loc_mutator2 ||
        warm.rva_loc_mutator3 != cold.rva_loc_mutator3 ||
        warm.rva_country_army_loop != cold.rva_country_army_loop ||
        warm.rva_meta_trig_eval != cold.rva_meta_trig_eval ||
        warm.rva_meta_trig_tt1 != cold.rva_meta_trig_tt1 ||
        warm.rva_meta_trig_tt2 != cold.rva_meta_trig_tt2 ||
        warm.rva_meta_eff_exec != cold.rva_meta_eff_exec ||
        warm.rva_meta_eff_tt != cold.rva_meta_eff_tt ||
        warm.near_render_2d_tree != cold.near_render_2d_tree ||
        warm.near_entity_quadtree_upd != cold.near_entity_quadtree_upd ||
        warm.near_decision_cat_list_upd != cold.near_decision_cat_list_upd ||
        warm.near_decision_cat_alert_upd != cold.near_decision_cat_alert_upd ||
        warm.near_gather_overlay_gui != cold.near_gather_overlay_gui ||
        warm.near_dec_mgr_rebuild != cold.near_dec_mgr_rebuild ||
        warm.near_dec_mgr_clear != cold.near_dec_mgr_clear ||
        warm.near_dec_mgr_dtor != cold.near_dec_mgr_dtor ||
        warm.near_loc_find_by_hash != cold.near_loc_find_by_hash ||
        warm.near_loc_mutator1 != cold.near_loc_mutator1 ||
        warm.near_loc_mutator2 != cold.near_loc_mutator2 ||
        warm.near_loc_mutator3 != cold.near_loc_mutator3 ||
        warm.near_meta_trig_eval != cold.near_meta_trig_eval ||
        warm.near_meta_trig_tt1 != cold.near_meta_trig_tt1 ||
        warm.near_meta_trig_tt2 != cold.near_meta_trig_tt2 ||
        warm.near_meta_eff_exec != cold.near_meta_eff_exec ||
        warm.near_meta_eff_tt != cold.near_meta_eff_tt ||
        !warm.struct_layout_ok ||
        warm.rva_gauss_a_ptr != cold.rva_gauss_a_ptr ||
        warm.rva_score_day_ptr != cold.rva_score_day_ptr ||
        warm.rva_gamestate_ptr != cold.rva_gamestate_ptr ||
        warm.off_gs_tag_to_idx != cold.off_gs_tag_to_idx ||
        warm.off_gs_countries != cold.off_gs_countries) {
        printf("[FAIL] Warm cache mismatch! from_disk_cache=%d\n", warm.from_disk_cache ? 1 : 0);
        return 6;
    }
    {
        wchar_t tmp_base[MAX_PATH]{};
        GetTempPathW(MAX_PATH, tmp_base);
        std::wstring root = std::wstring(tmp_base) + L"hoi4_vfs_neg_test\\";
        std::wstring dlc_dir = root + L"dlc01\\";
        CreateDirectoryW(root.c_str(), nullptr);
        CreateDirectoryW(dlc_dir.c_str(), nullptr);
        std::wstring real_file = dlc_dir + L"dlc01.dlc";
        HANDLE hf = CreateFileW(real_file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, "ok", 2, &w, nullptr);
            CloseHandle(hf);
        }

        char root_a[MAX_PATH]{};
        WideCharToMultiByte(CP_ACP, 0, root.c_str(), -1, root_a, MAX_PATH, nullptr, nullptr);
        ckit::vfs::PhysfsVfsCache vfs;
        ckit::vfs::VfsPathPolicy pol{};
        pol.game_dir_lower     = root_a;
        pol.allow_readonly_dds = true;
        vfs.Configure(pol);

        uint32_t err = 0;
        if (vfs.TryNegativeOpenW(real_file.c_str(), err)) {
            printf("[FAIL] TryNegativeOpenW false-positived on existing file\n");
            return 7;
        }
        std::wstring miss_file = dlc_dir + L"missing.txt";
        if (!vfs.TryNegativeOpenW(miss_file.c_str(), err) || err != ERROR_FILE_NOT_FOUND) {
            printf("[FAIL] TryNegativeOpenW missed absent file (err=%u)\n", err);
            return 7;
        }
        const uint32_t dirs_before = vfs.CachedDirCount();
        std::wstring deep_dds = dlc_dir + L"gfx\\interface\\ideas\\nope.dds";
        if (!vfs.TryNegativeOpenW(deep_dds.c_str(), err) || err != ERROR_PATH_NOT_FOUND ||
            vfs.CachedDirCount() != dirs_before) {
            printf("[FAIL] Ancestor negative pruning failed (err=%u dirs %u->%u)\n",
                   err, dirs_before, vfs.CachedDirCount());
            return 7;
        }
        // 4. Dynamic flagfiles .dds must ALWAYS be bypassed even when allow_readonly_dds=true
        std::wstring flag_dds = dlc_dir + L"flagfiles_0.dds";
        if (vfs.TryNegativeOpenW(flag_dds.c_str(), err)) {
            printf("[FAIL] TryNegativeOpenW failed to bypass flagfiles_0.dds\n");
            return 7;
        }
        std::wstring missing_dir_pat = dlc_dir + L"events\\*";
        if (!vfs.TryNegativeDirEnumW(missing_dir_pat.c_str(), err) || err != ERROR_PATH_NOT_FOUND) {
            printf("[FAIL] TryNegativeDirEnumW missed absent dir pattern (err=%u)\n", err);
            return 7;
        }
        std::wstring existing_dir_pat = dlc_dir + L"*";
        if (vfs.TryNegativeDirEnumW(existing_dir_pat.c_str(), err)) {
            printf("[FAIL] TryNegativeDirEnumW false-positived on existing dir\n");
            return 7;
        }
        vfs.ReclaimAfterStartup();
        if (vfs.TryNegativeOpenW(miss_file.c_str(), err)) {
            printf("[FAIL] TryNegativeOpenW stayed active after ReclaimAfterStartup\n");
            return 7;
        }
        DeleteFileW(real_file.c_str());
        RemoveDirectoryW(dlc_dir.c_str());
        RemoveDirectoryW(root.c_str());
        printf("[PASS] PhysfsVfsCache 64-shard TryNegativeOpenW + TryNegativeDirEnumW + ancestor pruning verified (neg=%llu ff_neg=%llu peak_dirs=%u)\n",
               static_cast<unsigned long long>(vfs.CreateFileNegHits()),
               static_cast<unsigned long long>(vfs.FindFirstNegHits()),
               vfs.PeakCachedDirCount());
    }

    {
        if (!hoi4_save::IsLocalHoi4SavePath("save games/autosave.hoi4") ||
            !hoi4_save::IsLocalHoi4SavePath("/save games/Ironman_Germany.hoi4.tmp") ||
            !hoi4_save::IsLocalHoi4SavePath("Save Games\\GER_1941.HOI4") ||
            hoi4_save::IsLocalHoi4SavePath("logs/game.log") ||
            hoi4_save::IsLocalHoi4SavePath("settings.txt") ||
            hoi4_save::IsLocalHoi4SavePath("save games/../evil.hoi4") ||
            hoi4_save::IsLocalHoi4SavePath("save games/readme.txt")) {
            printf("[FAIL] hoi4_save::IsLocalHoi4SavePath classification mismatch\n");
            return 8;
        }
        printf("[PASS] SaveAccel path classifier verified (strict local save games/*.hoi4/.tmp allowlist)\n");
    }

    {
        hoi4_mp::TransferWindowController ctrl;
        hoi4_mp::MpAccelConfig mcfg{};
        mcfg.max_in_flight_chunks   = 48u;
        mcfg.init_in_flight_chunks  = 32u;
        mcfg.retransmit_timeout_sec = 10.0;
        mcfg.max_retransmit_rounds  = 2u;
        ctrl.Configure(mcfg);

        const uintptr_t k1 = 0x1000u;
        if (ctrl.OnStart(k1, 200, 1.0) != 32u || ctrl.ActiveCount() != 1u) {
            printf("[FAIL] MpTransfer OnStart mismatch\n");
            return 9;
        }
        bool done = false;
        uint32_t w = 32u;
        for (int i = 1; i <= 4; ++i) {
            w = ctrl.OnAckProgress(k1, i, 200, 1.0 + 0.1 * i, done);
            if (done) { printf("[FAIL] MpTransfer premature completion\n"); return 9; }
        }
        if (w != 33u) {
            printf("[FAIL] MpTransfer AIMD expected 33, got %u\n", w);
            return 9;
        }
        ctrl.OnBackpressure(k1, 2.0);
        w = ctrl.OnBackpressure(k1, 2.1);
        if (w != 16u) {
            printf("[FAIL] MpTransfer backpressure halve expected 16, got %u\n", w);
            return 9;
        }
        if (ctrl.CheckStallRetransmit(k1, 0, 10, 4, 200, 10.0) != 0u) {
            printf("[FAIL] MpTransfer triggered stall retransmit early\n");
            return 9;
        }
        if (ctrl.CheckStallRetransmit(k1, 0, 10, 4, 200, 12.0) != 8u) {
            printf("[FAIL] MpTransfer stall retransmit expected budget 8\n");
            return 9;
        }
        // Second stall round -> 8 (floor), third round -> 0 (max_retransmit_rounds=2 cap!)
        if (ctrl.CheckStallRetransmit(k1, 0, 10, 4, 200, 23.0) != 8u ||
            ctrl.CheckStallRetransmit(k1, 0, 10, 4, 200, 35.0) != 0u) {
            printf("[FAIL] MpTransfer max_retransmit_rounds cap failed\n");
            return 9;
        }
        ctrl.OnAckProgress(k1, 200, 200, 36.0, done);
        if (!done || ctrl.ActiveCount() != 0u) {
            printf("[FAIL] MpTransfer completion cleanup failed\n");
            return 9;
        }
        printf("[PASS] MpTransfer TransferWindowController verified (AIMD 32->33, backpressure 33->16, stall retx cap=2, cleanup=0)\n");
    }

    printf("[PASS] Warm RvaDiskCache hit in %.2f ms (100%% bit-identical)\n", warm.solve_ms);
    printf("[INFO] MP Transfer 0-RVA: send=0x%08X(%u) rx=0x%08X(%u) start=0x%08X(%u) dtor=0x%08X(%u) steam=0x%08X(%u) | helpers(new=0x%08X ctor=0x%08X post=0x%08X)\n",
           cold.rva_mp_send_chunks, cold.near_mp_send_chunks,
           cold.rva_mp_on_chunk_rx, cold.near_mp_on_chunk_rx,
           cold.rva_mp_start_transfer, cold.near_mp_start_transfer,
           cold.rva_mp_transfer_dtor, cold.near_mp_transfer_dtor,
           cold.rva_mp_steam_send_pkt, cold.near_mp_steam_send_pkt,
           cold.rva_mp_op_new, cold.rva_mp_send_chunk_ctor, cold.rva_mp_post_command);
    printf("[INFO] Main-Thread + Startup 0-RVA: del2d=0x%08X(%u) unreg=0x%08X rem_ptr=0x%08X(%u) rel2=0x%08X(%u) edge=0x%08X(%u) find12=0x%08X(%u) 2dtree=0x%08X(%u) shd_lk=0x%08X(%u) tex_neg=0x%08X(%u,dtor=0x%08X) | struct_audit=%u/6\n",
           cold.rva_delete_2d_object, cold.near_delete_2d_object, cold.rva_unregister_2d_obj,
           cold.rva_remove_ptr_arr, cold.near_remove_ptr_arr,
           cold.rva_any_ctry_rel_state2, cold.near_any_ctry_rel_state2,
           cold.rva_get_prov_edge_target, cold.near_get_prov_edge_target,
           cold.rva_find_sorted_entry12, cold.near_find_sorted_entry12,
           cold.rva_update_2d_tree, cold.near_update_2d_tree,
           cold.rva_get_or_load_shader, cold.near_get_or_load_shader,
           cold.rva_open_texture_file, cold.near_open_texture_file, cold.rva_msvc_str_dtor,
           cold.struct_offsets_resolved);
    printf("[INFO] Late-Game 0-RVA (Effect/Var/Gui/Equip): eff_exec=0x%08X(%u,sc=0x%08X,log=0x%08X) eff_list=0x%08X(%u) bvar=0x%08X(%u,rvm=0x%08X,ctag=0x%08X) in_arr=0x%08X(%u) cgui=0x%08X(%u,post=0x%08X) eq_zero=0x%08X(%u) eq_amt=0x%08X(%u)\n",
           cold.rva_effect_execute, cold.near_effect_execute, cold.rva_effect_check_scope, cold.rva_effect_log_slot,
           cold.rva_effect_list_exec, cold.near_effect_list_exec,
           cold.rva_build_var_name, cold.near_build_var_name, cold.rva_resolve_varmap, cold.rva_country_tag_mgr,
           cold.rva_is_in_array_trig, cold.near_is_in_array_trig,
           cold.rva_cgui_cleanup, cold.near_cgui_cleanup, cold.rva_cgui_post_cleanup,
           cold.rva_equip_is_all_zero, cold.near_equip_is_all_zero,
           cold.rva_equip_get_amount, cold.near_equip_get_amount);
    printf("[INFO] Late-Game 0-RVA (Order/Stats/LandA*): ord_root=0x%08X(%u) ord_par=0x%08X(%u,upd=0x%08X,wl=0x%08X,wu=0x%08X) ord_own=0x%08X(%u) sub_stats=0x%08X(%u) land_erms=0x%08X\n",
           cold.rva_order_get_root, cold.near_order_get_root,
           cold.rva_order_get_parent, cold.near_order_get_parent,
           cold.rva_order_update_cache, cold.rva_rwlock_wlock, cold.rva_rwlock_wunlock,
           cold.rva_order_find_owner, cold.near_order_find_owner,
           cold.rva_accum_subunit_stats, cold.near_accum_subunit_stats,
           cold.rva_land_astar_zero_loop);
    printf("[INFO] Late-Game 0-RVA (TechShare/RailA*/LPT): tshare=0x%08X(%u) rail_a*=0x%08X(%u) ai_lpt=(0x%08X/%u,0x%08X/%u) ch_lpt=(0x%08X/%u,0x%08X/%u,b=0x%08X) cd_lpt=(0x%08X/%u,0x%08X/%u,b=0x%08X) sup_lpt=(0x%08X/%u,0x%08X/%u,b=0x%08X)\n",
           cold.rva_tshare_v16, cold.near_tshare_v16,
           cold.rva_railway_astar, cold.near_railway_astar,
           cold.rva_parfor_ai_update, cold.near_parfor_ai_update, cold.rva_lambda_ai_update, cold.near_lambda_ai_update,
           cold.rva_parfor_ctry_hourly, cold.near_parfor_ctry_hourly, cold.rva_lambda_ctry_hourly, cold.near_lambda_ctry_hourly, cold.rva_fn_ctry_hourly_body,
           cold.rva_parfor_ctry_daily, cold.near_parfor_ctry_daily, cold.rva_lambda_ctry_daily, cold.near_lambda_ctry_daily, cold.rva_fn_ctry_daily_body,
           cold.rva_parfor_sup_ctry, cold.near_parfor_sup_ctry, cold.rva_lambda_sup_ctry, cold.near_lambda_sup_ctry, cold.rva_fn_sup_ctry_body);
    printf("[INFO] Collapse/CArea/Diplo 0-RVA: bundle=(0x%08X/0x%08X ref=0x%08X/0x%08X) imm=0x%08X(%u) opt=0x%08X(%u) area=(0x%08X/%u,0x%08X/%u,0x%08X/%u) diplo=(0x%08X/%u,0x%08X/%u,0x%08X/%u)\n",
           cold.rva_theatre_begin_bundle, cold.rva_theatre_end_bundle,
           cold.rva_theatre_batch_refcount, cold.rva_theatre_batch_refcount2,
           cold.rva_event_exec_immediate, cold.near_event_exec_immediate,
           cold.rva_select_event_option, cold.near_select_event_option,
           cold.rva_carea_add_province, cold.near_carea_add_province,
           cold.rva_carea_match_entries, cold.near_carea_match_entries,
           cold.rva_carea_has_common_pair16, cold.near_carea_has_common_pair16,
           cold.rva_diplo_has_special_rel, cold.near_diplo_has_special_rel,
           cold.rva_diplo_has_access_to, cold.near_diplo_has_access_to,
           cold.rva_diplo_has_wargoal_action, cold.near_diplo_has_wargoal_action);
    printf("[INFO] 4-Algo 0-RVA: sgui=0x%08X(%u) tp=(0x%08X/0x%08X/0x%08X) lpt6=(0x%08X,0x%08X,0x%08X,0x%08X,0x%08X,0x%08X) sup=(0x%08X,0x%08X,0x%08X,0x%08X,0x%08X) kswi=(flag=0x%08X/0x%08X/0x%08X idea=0x%08X trade=0x%08X) jzmc=(sv=0x%08X/0x%08X/0x%08X cm=0x%08X dyn=0x%08X add=0x%08X clr=0x%08X dtor=0x%08X)\n",
           cold.rva_scripted_win_mgr_upd, cold.near_scripted_win_mgr_upd,
           cold.rva_localq_try_pop, cold.rva_globalq_try_pop, cold.rva_worker_wake,
           cold.rva_parfor_sup_nonlocal, cold.rva_parfor_ctry_daily2, cold.rva_parfor_active_ctry,
           cold.rva_parfor_trade_p2, cold.rva_parfor_sup_score, cold.rva_parfor_sup_rail,
           cold.rva_supply_update_main, cold.rva_supply_nonlocal_route, cold.rva_rebuild_hub_rail,
           cold.rva_supply_hub_prov_dist, cold.rva_supply_hub_ally_motor,
           cold.rva_flag_container_find, cold.rva_flag_container_add, cold.rva_flag_container_rem,
           cold.rva_has_idea_trig_eval, cold.rva_update_country_trade,
           cold.rva_sv_get_or_create_var, cold.rva_sv_clear_var, cold.rva_sv_special_token,
           cold.rva_ctry_calc_modifier, cold.rva_dyn_mod_add_to, cold.rva_mod_add_single,
           cold.rva_mod_clear, cold.rva_mod_dtor);
    printf("[INFO] Decision/Loc 0-RVA: dec=(reb=0x%08X/%u clr=0x%08X/%u dtor=0x%08X/%u) loc=(find=0x%08X/%u m1=0x%08X/%u m2=0x%08X/%u m3=0x%08X/%u)\n",
           cold.rva_dec_mgr_rebuild, cold.near_dec_mgr_rebuild,
           cold.rva_dec_mgr_clear, cold.near_dec_mgr_clear,
           cold.rva_dec_mgr_dtor, cold.near_dec_mgr_dtor,
           cold.rva_loc_find_by_hash, cold.near_loc_find_by_hash,
           cold.rva_loc_mutator1, cold.near_loc_mutator1,
           cold.rva_loc_mutator2, cold.near_loc_mutator2,
           cold.rva_loc_mutator3, cold.near_loc_mutator3);
    printf("[INFO] Body-Contract Auto-Sleep Guard: %u/%u verified (slept=%u)\n",
           cold.body_contracts_checked - cold.body_contracts_slept,
           cold.body_contracts_checked,
           cold.body_contracts_slept);
    if (cold.body_contracts_slept != 0u) {
        printf("[FAIL] Unexpected body contract sleep on target hoi4.exe: [%s]\n",
               cold.body_contract_slept_names);
        return 7;
    }
    printf("[ALL PASS] HOI4 v%s ALL %u 0-RVA hooks + 4 ERMS patches + 3 W^X micro-stubs + AsyncSaveSpool + MpTransferAccel + 64-Shard VFS/FindFirst/TexNeg/ShaderCache/ShaderLookup/PhysFS/Prefetch + SessionLifecycleBus + CGui Null-Crash Shield verified!\n",
           HOI4_PERF_VERSION_STR,
           69u + 14u + 4u + 6u + 8u + 8u + 10u + 3u + 2u + 2u + 6u + 5u + 7u + 8u + 6u + 11u + 10u + 8u + 32u + cold.find_obj_by_id8_count + cold.find_hash_str_count);
    return 0;
}
