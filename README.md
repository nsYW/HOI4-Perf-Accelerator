# HOI4 Performance Accelerator `v1.0.0` (Steam `v1.17.4.1` & Future Patches via 0-RVA)

**English** | [简体中文](README_CN.md)

[![HOI4 Version](https://img.shields.io/badge/HOI4-Steam%201.17.4.1%2B%20%7C%200--RVA-blue)](#installation)
[![Hooks](https://img.shields.io/badge/Hot%20Hooks-184%20Near--5%20%7C%200%20Hardcoded%20RVAs-informational)](#complete-optimization-catalog)
[![Semantics](https://img.shields.io/badge/Semantics-100%25%20Bit--Exact%20MP--Safe-brightgreen)](#verification)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

A native Windows x64 C++20 performance plugin for **Hearts of Iron IV (`v1.17.4.1+` Steam and future patches, Windows x64 / Steam Proton)**.

Built on the same 4 shared C++20 core SDKs as [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) (`algo_core`, `engine_core`, `sig_engine`, `clausewitz_kit`), it eliminates algorithmic, threading, script-evaluation, supply/pathfinding, peace-conference, rendering-coupling, startup I/O, async save-commit, multiplayer file-transfer, DX11 shader compilation, compression, and heap-contention bottlenecks across **Vanilla** and extreme total-conversion mods (**Millennium Dawn**, **BlackICE**, **Old World Blues**, and **The Dragon Awakens / 潜龙腾渊**), under strict compatibility guarantees:
- **100% 0-RVA semantic resolution**: all **184 near-5 hot hooks** plus dynamic struct-offset layout auditing resolve at runtime via semantic anchors, call-graph walks, and multi-clone COMDAT discovery — **zero hardcoded RVAs**.
- Does not modify any base-game or mod `.txt` script files, save formats, or MP checksums.
- Does not skip hourly/daily simulation ticks or simplify AI logic.
- Preserves **100% bit-exact MP determinism**, **W^X (`PAGE_EXECUTE_READ`)** code security, **Win7 SP1 x64-safe** static IAT, and **0 real non-stack aligned SIMD memory operands**.

---

## 5-Mod Grand Certification Matrix (`Wave 26`)

All five certification runs were executed hands-off at Speed 5 on `HOI4 v1.17.4.1` with zero gameplay/mod edits and **0 crashes across every single mod**:

| Mod / Target | Simulated Span | Speed | Median Day (`work_p50`) | Stability & Key Highlights |
|---|---:|---:|---:|---|
| **Vanilla 1941 (`v1.17.4.1`)** | `365 days` (1 yr) | **`~2.0 d/s`** | `423 ms` | **0 freezes `>= 500 ms`**; 0 crashes |
| **Millennium Dawn** | `414 days` | **`1.38 d/s`** | `569 ms` | **Startup**: `55.48 s → 40.38 s`<br>**Max stutter**: `444 ms`; **0 freezes `>= 500 ms`** |
| **The Dragon Awakens (潜龙腾渊, `ugc_3504418504`)** | `594 days` | **`1.93 d/s`** | `394 ms` | **`MainSerialOnly = 6.1%`**; `11,145` `zlib-ng` inflates<br>**`peace_area_saved = 1,600`**; **0 freezes `>= 1 s`** |
| **BlackICE (`1137372539`)** | `2,252 days` (`6.17 yrs`, `1936 → 1942` WW2 Barbarossa) | **`2.07 d/s`** | `268.61 ms`<br>(`Y1 209 → Y6 330 ms`) | **`860` Formula JIT** + **`4,095` Bool-Trigger JIT**<br>**`peace_area_saved = 1,266`**; peak commit `11.56 GB`; **0 crashes** |
| **Old World Blues (`2265420196`, 100% custom map)** | `370 days` | **`2.27 d/s`** | `298.74 ms` | **Max hour**: `171.54 ms`; **Max stutter**: `294 ms`<br>**`MainSerialOnly = 9.6%`**; **0 freezes `>= 500 ms`** |

<details>
<summary>Measurement methodology</summary>

- Every run measures exact simulation work per `CHourlyTick` / day via `QueryPerformanceCounter` (`hoi4_perf_accel_summary.txt` & `hoi4_perf_accel_days.csv`), distinguishing true simulation work (`work_p50`) from render pacing.
- `MainSerialOnly` captures the fraction of hourly wall time spent on unparallelized main-thread serial tails.
- All runs completed with **0 crashes**, **0 desyncs**, and **100% 0-RVA** resolution on `hoi4.exe` `v1.17.4.1`.

</details>

---

## Shared 4-SDK Engine Architecture

`HOI4-Perf-Accelerator` is a thin, modular game layer built directly on the shared C++20 foundation shared with `EU4-Perf-Accelerator`:

- **`algo_core`**: Lock-free containers, SeqLock rings, TLS caches, Robin-Hood flat hash tables, 4-ary indexed heaps, exact fixed-point math, and SIMD primitives.
- **`engine_core`**: Atomic W^X (`PAGE_EXECUTE_READ`) near-5 trampoline pool, batch hook installer, Windows topology & hybrid P/E core steering (`IGNORE_TIMER_RESOLUTION`), `mimalloc v2.1.9` IAT + `ntdll!Rtl*Heap` shield, async logger, and compat shield.
- **`sig_engine`**: 0-RVA semantic signature solver, `.pdata` function-boundary & call-graph walker, multi-clone COMDAT deduplication, multi-anchor struct-offset consensus auditing, and warm PE-header disk cache.
- **`clausewitz_kit`**: Shared Clausewitz subsystems — `PhysfsVfsCache` Phase-0 startup VFS cache, `zlib-ng v2.2.4` SIMD drop-in compression bridge, `FrameGovernorCore` adaptive Speed-5 decoupler, 3-phase `SessionLifecycleBus`, and W^X x86-64 Micro-JIT runtime.

---

## Complete Optimization Catalog

Every optimization targets an empirically profiled `hoi4.exe` bottleneck under strict **100% bit-exact** equivalence.

### 1. 0-RVA Semantic Resolution & Hook Safety
1. **100% 0-RVA Semantic Signature Engine + Warm PE-Header Cache**
   - Resolves all **184 near-5 hot hooks** dynamically without a single hardcoded RVA, including **multi-clone COMDAT** resolution (e.g., all 23 `FindByHashedStr` clones and duplicated `CPdxArray` template instantiations).
   - Persists validated targets in a PE-timestamp/image-size keyed warm disk cache for sub-millisecond subsequent launches, with graceful per-subsystem degradation if an anchor changes in a future HOI4 patch.
2. **W^X Near-5 Hook Pool & Third-Party Compat Shield**
   - Installs all hooks atomically inside a single `BeginHookBatch` / `EndHookBatch` transaction and seals the trampoline slab strictly to `PAGE_EXECUTE_READ` (W^X).

### 2. Script, Modifier, Trigger & Variable Acceleration
3. **W^X x86-64 Formula Micro-JIT & Bool-Trigger Micro-JIT (`Wave 13a/13b`)**
   - Compiles hot `CScriptedValueFormula::Evaluate` expressions and `CAndTrigger` / `CNorTrigger` / `COrTrigger` AST trees onto `PAGE_EXECUTE_READ` native x86-64 slabs with constant folding and devirtualized dispatch (`860` Formula JIT + `4,095` Bool-Trigger JIT compiled live in BlackICE).
4. **Modifier L1 Flag Shadow, `CVariableMap` SWAR & Zero-Malloc Script Paths (`Waves 1, 3, 4, 6, 14, 18–19, 25`)**
   - Accelerates `CModifier::GetValue` with an L1 flag shadow + SSE2 search, unrolls FNV-1a + inline SWAR comparisons for `CVariableMap::Find` / `InsertOrGetValue` / `TryEmplace` / SSO `Clear`, adds zero-frame constant-literal fast paths on `CScriptedValue::Evaluate`, and replaces `GetTokenString` lock contention with a lock-free **SeqLock** + TLS object/ID caches.

### 3. Supply, Naval, Pathfinding, Air, War-Check & Frontline Engines
5. **4-Ary Indexed Supply Dijkstra, Naval A* & State A* (`Waves 2, 5, 7–10, 20, 22`)**
   - Replaces scalar binary-heap sifts with Floyd's Hole-Sift and 4-ary indexed heaps over 16-byte packed keys, static sea-region CSR graphs, active-port shrinking, and generation-stamped zero-alloc TLS A* workspaces (eliminating `338 KB` / `528 KB` per-call zero-fills and slow `idiv` loops in `FindNavalPath` and `FindStatePath`).
   - Fuses `GetSupplyMotorizationFactor` into single-pass SSE2, replaces iterative supply-score loops with `O(1)` Gauss closed-form series, and memoizes hot Robin-Hood (`RH24`/`RH160`) supply lookups and `CFixedPoint::Sqrt` in lock-free TLS tables.
6. **Strategic Air, AirBase, Frontline, Production-Line & Unit-Controller Sweeps (`Waves 2, 3, 10–11, 23, 25–26`)**
   - Applies S-FOLD loop inversion on `CStrategicAirManager::HourlyUpdateThreadedInternal`, fuses double-pass `AirBaseUpdate` scans, turns `O(N)` sparse removals into `O(1)` direct swap-remove, accelerates `HasWarBetweenProvinces` (`O(N + U²)`), hoists `SubUnitMatchesList` with SSE2, and optimizes `Decision::Available`, `UpdateFrontFlags`, sorted equipment ratios, and leaf destructors.

### 4. Peace Conference, Trade, Country/State & AI Spike Killers
7. **Peace Conference Quadratic Area-Rebuild Batching (`Wave 15`)**
   - Coalesces cascading `ApplyTreaty` / `ReturnOccupation` / `SetController` map-area rebuilds into `O(1)` batched updates (`1,600` redundant rebuilds eliminated in *The Dragon Awakens*, `1,266` in *BlackICE*).
8. **Country / State / Resource / Trade & Overlord Fast Paths (`Waves 5, 7, 9–10, 16–20`)**
   - Fixes a Paradox missing-`&` heap deep-copy bug in `ResourceCalc`, turns `O(S²)` `StateTradeSync` into an `O(S)` hash-set sync, caches per-country `RelCanTrade` eligibility, replaces heap-allocating `FindWarOverlord`/`FindAllyOverlord` with zero-alloc stack chains, and deploys zero-frame leaf fast paths for `Tag`, `IsAtWarWith`, `State::GetResourceAmount/Export`, `BuildingHealthRatio` (0-`idiv`), and `Weather` (0-`idiv`).

### 5. ThreadPool, Startup I/O, Compression, Render & Memory
9. **Hybrid P/E ThreadPool Tamer, W^X Spin-Wait Stub & Win11 Background Unthrottle (`Waves 0, 2`)**
   - Auto-caps oversubscribed normal/low task workers (`normal_worker_cap` / `low_worker_cap`) by CPU topology so the Main thread always retains a dedicated P-Core, pins Normal/AboveNormal workers to P-Cores and BelowNormal workers to E-Cores, replaces `CTask::Wait`'s 13,800-`PAUSE` stall with bounded short-spin + `SwitchToThread`, applies P-WCH v2.0 MESI-Shared scout backoff on `CTaskManager::TryPopOrSleep`, and disables Win11 background window/timer throttling (`IGNORE_TIMER_RESOLUTION`).
10. **Smooth 60 FPS Speed-5 Frame Governor & Parallel Render Sort**
    - Eliminates VSync blocking waits during loading and active Speed-5, holds a **steady 60 FPS foreground cap** (`fg_speed5_render_ms = 16`, `fg_idle_grace_ms = 0` — zero jarring idle FPS cliff while pruning >60 FPS redundant draws and preserving instant `0 ms` input wake), throttles alt-tabbed/minimized background play to ~3 FPS (`bg_render_interval_ms = 350`), vectorizes `MapGraph::FrustumCullRange` with 4-wide SSE2 + 64× batched atomics, and accelerates `SortRenderKeys16` via `O(N)` LSD Radix + deterministic parallel sorting.
11. **`zlib-ng v2.2.4` Bridge, 64-Shard Startup VFS, Shader/Texture Caches, Adaptive `PHYSFS_setBuffer` & Parallel Prefetch**
    - Bridges `inflate` / `inflateInit2_` / `inflateEnd` / `inflateReset` / `deflate*` / `crc32` / `adler32` directly to SIMD `zlib-ng v2.2.4` (3–6× faster save/load/MP compression, 100% bit-exact) and accelerates `MurmurHash3` (4× ILP) and RFC-1321 `MD5::transform`.
    - Eliminates millions of startup kernel probes via a **64-shard lock-striped `PhysfsVfsCache`** (`GetFileAttributesExW`, `CreateFileW` ancestor negative-pruning, `FindFirstFileW` → `FindFirstFileExW(LARGE_FETCH)`), RW-lock `GetOrLoadShader` lookup cache, 64-shard missing-texture negative cache, `D3DCOMPILER_47.dll!D3DCompile` DXBC disk cache, adaptive read-mode `PHYSFS_setBuffer` clamping, and a playset-keyed parallel OS page-cache prewarmer (auto-reclaimed to 0 MB on the first `CHourlyTick`).
12. **Asynchronous Atomic Save Commit (`AsyncSaveSpool`) & Vanilla-Compatible MP Transfer Accelerator**
    - Offloads local `save games/*.hoi4` / `*.tmp` disk writes onto a background atomic temp-file + `FlushFileBuffers` + `MoveFileExW` spool with strict coherency barriers across PhysFS and Win32 file APIs (automatically bypassed during active MP transfers).
    - Accelerates HOI4's `CSendFileTransfer` while keeping **16 KB chunks untouched** for **100% vanilla-client wire compatibility** (host-only install works seamlessly with unmodded clients): expands the hardcoded 8-chunk (`128 KB`) in-flight window to an AIMD-adaptive **32 → 48 chunks (`512–768 KB`, 6× BDP)**, refills immediately inside `OnChunkReceived` (zero 1-frame wait), detects Steam P2P backpressure, and adds stall-timeout retransmit recovery.
13. **Main-Thread Stutter, 2D GUI Tree, Locked Pointer-Removal & Top-Worker Sweep + 3-Phase `SessionLifecycleBus`**
    - Vectorizes `Delete2DObject`, `CPdxArray<void*>::RemoveAll`, and `LockedSwapRemovePtr` with unaligned SSE2 scans, converts recursive `Update2DTreeTransform` into an iterative prefetching DFS, inlines `CCountryTag::GetIndex` inside `IsAnyCountryWithRelState2`, strips dead assert/TLS overhead in `GetProvEdgeTarget`, fuses `FindSortedEntry12` into a 64-bit lower-bound search, and isolates read-only simulation caches via `SessionLifecycleBus` across campaign reloads.
14. **Zero-Lock `mimalloc v2.1.9` Allocator Shield**
    - Routes `hoi4.exe`'s 4 CRT heap IAT entries to lock-free Microsoft `mimalloc v2.1.9` behind an `ntdll!Rtl*Heap` cross-DLL shield, eliminating small-object heap lock storms.

---

## Installation

### Requirements
- **Hearts of Iron IV Steam `v1.17.4.1` (Windows x64 / Steam Proton)** — and future x64 patches automatically via **100% 0-RVA semantic resolution** (if core validation ever fails on an incompatible build, the plugin exits cleanly without patching memory).

### Steps
1. Obtain `hoi4_perf_accel.dll`, `hoi4_perf_accel.ini`, and (if needed) `version.dll` from [`release/`](release/) or a GitHub Release package.
2. Extract into your HOI4 installation directory (`<HOI4_DIR>`, where `hoi4.exe` lives):
   - **Already using a `version.dll` plugin loader** (e.g., Chinese double-byte localization patch or another mod loader): **NEVER overwrite your existing `version.dll`**. Copy only `plugins\hoi4_perf_accel.dll` and `plugins\hoi4_perf_accel.ini` into `<HOI4_DIR>\plugins\`.
   - **Standard HOI4 (no existing `version.dll` in `<HOI4_DIR>`)**: Extract both the open-source proxy `version.dll` and the `plugins\` folder into `<HOI4_DIR>`.

   Expected layout:
   ```text
   <HOI4_DIR>/
   ├── hoi4.exe
   ├── version.dll                 (open-source proxy loader, or your existing localization loader)
   └── plugins/
       ├── hoi4_perf_accel.dll
       └── hoi4_perf_accel.ini
   ```
3. Launch HOI4 normally. Startup diagnostics are written to `plugins\hoi4_perf_accel.log`. To record per-day and per-hour benchmark reports (`hoi4_perf_accel_summary.txt`, `hoi4_perf_accel_days.csv`), set `log_bench = 1` in `plugins\hoi4_perf_accel.ini`.

### Linux / Steam Deck (via Steam Proton)
1. In Steam, open HOI4 **Properties → Compatibility**, force a **Proton** version so Steam runs the Windows x64 `hoi4.exe`, and install `version.dll` + `plugins/` into `<HOI4_DIR>`.
2. In HOI4 **Properties → General → Launch Options**, add:
   ```bash
   WINEDLLOVERRIDES="version=n,b" %command%
   ```
3. Launch HOI4 and check `plugins/hoi4_perf_accel.log` to confirm hooks initialized.
4. **If it crashes on startup under Wine/Proton**: set `mimalloc_slab = 0` in `plugins/hoi4_perf_accel.ini` to disable the Windows `ntdll` `mimalloc` heap shield while keeping all other optimizations active.

---

## Building from Source

Requires Windows x64, **Visual Studio 2019 / 2022 / 2026 C++ Build Tools (MSVC x64)**, and **CMake** (`src\build.bat` prefers `Ninja` and falls back to `NMake Makefiles`):

```bat
git clone --recursive https://github.com/nsYW/HOI4-Perf-Accelerator.git
cd HOI4-Perf-Accelerator\src
build.bat
```

This produces `src\build\hoi4_perf_accel.dll` and `src\build\test_hoi4_offline.exe`.

---

## Verification

- **Offline Unit & 0-RVA Resolution Suite (`test_hoi4_offline.exe`)**:
  ```bat
  src\build\test_hoi4_offline.exe "C:\Path\To\Hearts of Iron IV\hoi4.exe"
  ```
  Verifies `mimalloc v2.1.9` slab arena & `ntdll` prologues, `FrameGovernorCore` Speed-5 / 0 ms input-wake invariants, 0-RVA semantic resolution across all Waves, struct-offset layout auditing, and bit-exact parity unit tests for fixed-point math, `FixedSqrt`, 4-ary heaps, Robin-Hood tables, SSE2/AVX2 kernels, adaptive PhysFS buffer clamping, `SessionLifecycleBus`, and Wave 20–27 simulation routines.
- **Win7 SP1 x64 Static IAT Gate (`tools/audit_pe_imports.py`)**:
  ```bat
  python tools\audit_pe_imports.py
  ```
  Verifies **0 Win8+/Win10+ static imports** (`3 DLLs, 161 imports, 0 Win8+ static imports` on `hoi4_perf_accel.dll`).
- **x64 Aligned SIMD Memory Operand Gate (`tools/audit_simd_alignment.py`)**:
  ```bat
  python tools\audit_simd_alignment.py
  ```
  Disassembles all `1,618` `.pdata` functions via Capstone x64 and verifies **0 real non-stack aligned SIMD (`movaps`/`movapd`/`movdqa`/`vmov*`) memory operands**.
- **A/B Save-State Consistency & 5-Mod Live Certification**: Verified via OFF vs ON multi-month save-conservation diffing (100% checksum match, 0 structural/numeric corruption, <0.1% symbol drift) plus full hands-off runs across Vanilla 1941, Millennium Dawn, The Dragon Awakens (潜龙腾渊), BlackICE (6.17-year WW2 Barbarossa), and Old World Blues (100% custom map) with **0 crashes** and **100% bit-exact MP determinism**.

---

## Disclaimer & License

- Designed for single-player performance; obtain host and lobby agreement before using in multiplayer.
- The HOI4 thin-layer source code in this repository is licensed under the [MIT License](LICENSE). It links our four GPL-3.0 core SDK repositories ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)) — compiled binaries linked with them are subject to GPL-3.0 — and bundles the following third-party open-source libraries under their respective licenses:
  - [Microsoft mimalloc v2.1.9](src/third_party/mimalloc/LICENSE) (MIT License)
  - [zlib-ng v2.2.4](src/third_party/zlib-ng/LICENSE.md) (zlib License)
  - [libdeflate v1.23](src/third_party/libdeflate/COPYING) (MIT License)
