# HOI4 Performance Accelerator `v1.1.0` (`1.17.4.1+ x64`)

**English** | [简体中文](README_CN.md)

[![Build & Test](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/build.yml/badge.svg)](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/build.yml)
[![HOI4 Version](https://img.shields.io/badge/HOI4-Steam%201.17.4.1%2B%20(0--RVA)-blue)](#installation)
[![Semantics](https://img.shields.io/badge/Semantics-100%25%20Bit--Exact-brightgreen)](#verification)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

A native Windows x64 C++20 performance plugin for **Hearts of Iron IV `1.17.4.1+` (Windows x64 / Steam Proton — Steam and future x64 builds via 100% Pure 0-RVA dynamic semantic resolution)**.

Built on the same four shared C++20 core SDKs as [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) (`algo_core`, `engine_core`, `sig_engine`, `clausewitz_kit`), it eliminates algorithmic, threading, script-evaluation, supply/pathfinding, peace-conference, rendering-coupling, startup I/O, save-commit, compression, memory-allocation, and MP file-transfer bottlenecks across **Vanilla** and extreme total conversions (**The New Order (TNO)**, **Millennium Dawn**, **BlackICE**, **Old World Blues**, and **The Dragon Awakens / 潜龙腾渊**), under strict compatibility guarantees:
- Does not modify any base-game or mod `.txt` script files.
- Does not skip hourly/daily simulation ticks, simplify AI evaluation, or alter save formats / MP checksums.
- Preserves **100% deterministic, bit-exact execution**, verified via multi-month OFF vs ON full binary save-consistency audits (**100% identical checksum, 0 structural/numeric corruption, `0.00%` drift across core subsystems**) and 5-mod live certification with **0 crashes**.

---

## Benchmark & Certification Matrix (`v1.0.0`)

All measurements were recorded hands-off at Speed 5 via `QueryPerformanceCounter` at `CHourlyTick` across **independent 365-day unaccelerated (OFF) vs accelerated (ON) runs** on five heavy total-conversion mods (zero gameplay/mod edits, **0 crashes**):

| Mod / Target | 365-Day Wall Time (OFF → ON) | Median Day `wall_p50` (OFF → ON) | Speedup | Key Highlights |
|---|---:|---:|---:|---|
| **The New Order / TNO (`2438003901`)** | `341.6s → 220.8s` (**`-120.8s`**) | `883 → 508 ms` (**`-42.5%`**) | **`1.55×`** (`1.74×` p50) | **Startup**: `69.5s → 41.0s` (**`1.69×`**)<br>**`636` Formula + `4,007` Trigger JIT**; 0 crashes |
| **The Dragon Awakens (潜龙腾渊)** | `232.3s → 177.6s` (**`-54.7s`**) | `623 → 455 ms` (**`-26.9%`**) | **`1.31×`** (`1.37×` p50) | **Startup**: `63.3s → 31.9s` (**`1.99×`**, `28.2 GB/s` prefetch)<br>**`peace_area_saved = 1,600`**; **59-day A/B save audit PASS** |
| **Old World Blues (`2265420196`)** | `199.9s → 160.4s` (**`-39.5s`**) | `538 → 421 ms` (**`-21.6%`**) | **`1.25×`** (`1.28×` p50) | 100% custom map; **Max hour**: `203 → 172 ms`<br>**`691` Formula + `4,060` Trigger JIT**; **0 freezes `>= 500 ms`** |
| **Millennium Dawn (`2777392649`)** | `325.1s → 262.1s` (**`-63.0s`**) | `830 → 670 ms` (**`-19.2%`**) | **`1.24×`** (`1.24×` p50) | **Startup**: `74.3s → 40.4s` (**`1.84×`**)<br>**Max hour**: `799 → 477 ms` (**`-40%`**); **`2,025` Formula JIT** |
| **BlackICE (`1851181613`, Y1 + 6.17-Yr)** | `173.5s → 140.6s` (**`-32.9s`** Y1) | `465 → 366 ms` (**`-21.2%`** Y1) | **`1.23×`** (`1.27×` p50) | **Startup**: `71.6s → 49.9s` (**`1.43×`**)<br>**6.17-yr marathon** (`2,252d`, `1,266` peace rebuilds saved, **0 crashes**) |

<details>
<summary>Measurement methodology</summary>

- Every mod was benchmarked with **separate, independent 365-day (`8,760-hour`) hands-off Speed-5 runs**: an **OFF baseline** (all acceleration hooks, mimalloc, VFS/prefetch, threadpool tuning, and frame governor disabled; `CHourlyTick` QPC stopwatch only) vs an **ON accelerated run** on identical hardware (`hoi4.exe 1.17.4.1+`, zero game/mod edits, **0 crashes**).
- All accelerated runs operate via **100% 0-RVA dynamic semantic resolution** (`195` hot hooks + `4` ERMS patches + `3` W^X stubs + `6/6` struct-offset layout audit) with **0 desyncs**.

</details>

### 5-Mod Independent A/B Overview & Daily Wall Curves

![5-Mod Independent A/B Performance Summary](docs/charts/en/04_five_mods_summary_bars_en.png)

![5-Mod Independent Full-Year Daily Wall Curves](docs/charts/en/03_five_mods_daily_curves_en.png)

### The New Order (TNO) Full-Year Savings & BlackICE OFF vs ON + 6.17-Year Marathon

![TNO Full-Year Progression & Savings](docs/charts/en/01_tno_1yr_progression_en.png)

![BlackICE OFF vs ON & 6.17-Year Marathon](docs/charts/en/02_blackice_6yr_barbarossa_en.png)

### Startup I/O Acceleration & Vanilla-Compatible MP Transfer

![Startup I/O & MP Transfer Throughput](docs/charts/en/05_startup_io_and_mp_window_en.png)

---

## Complete Optimization Catalog (`v1.1.0`)

Every optimization targets a verified `hoi4.exe` bottleneck under strict **100% bit-exact** equivalence.

### What's New in `v1.1.0` (Late-Game Effect, Array, Order, Stats & UI Stability Release)
- **Zero-Alloc Script Effect Engine & Dynamic `@TAG`/`@STATE`/`@NUMBER` Variable/Array Fast-Path**:
  - Accelerates `CEffect::Execute`, `CScriptedEffectTemplate` list loops, `CScriptedValue::BuildVariableName`, `CScriptedValue::Evaluate`, and `CIsInArrayTrigger` with stack-formatted `@TAG` / `@STATE` / `@NUMBER` dynamic prefixes, `^num`/`^<int>` array indexing, hoisted FNV-1a prefix hashing, and nested effect scope-guard elision (zero temporary `std::string` heap churn).
- **ABA-Immune Striped SeqLock `COrder::GetRootGroup` / `GetParentGroup` + SSE2 `FindOwnerOf`**:
  - Eliminates release-mode `O(N²)` debug asserts and 16-core spin-RWLock cache-line bouncing on clean order-group reads via a 64-stripe cacheline-padded monotonic 64-bit SeqLock (`clausewitz_kit::rwlock_cached_ptr.h`), paired with SSE2 pointer scanning in `COrderGroupList::FindOwnerOf`.
- **Late-Game Equipment Stockpile SSE2, 78-Stat `AccumulateSubUnitStats` SSE2 & Land A\* ERMS**:
  - Vectorizes `CEquipmentStockpile::IsAllZero` (4-entry/64B SSE2), `CEquipmentStockpile::GetAmount` (2-entry SSE2), and 78-stat sparse `AccumulateSubUnitStats` (4-wide SSE2 zero-skip), and upgrades Land A\*'s 330 KB scalar 24-byte-stride zero loop to hardware ERMS `rep stosb`.
- **Late-Game Stockpile `CGui::CleanupDeletedGuiObjects` NULL-Crash Shield**:
  - Intercepts Paradox's late-game UI cleanup pass (`clausewitz_kit::gui_null_shield.h`) with re-entrancy protection and NULL-widget guards, preventing vanilla CTDs when opening massive late-game Stockpile / Equipment windows (`187K+` widgets in 1942–1944 BlackICE saves).
- **Late-Game BlackICE (`1943 → 1944`, `75.4 MB` Save) Certification**:
  - Full 366-day hands-off late-game run with **0 crashes**, cutting worst UI/script freeze spikes by **`-40.2%`** (`1,355 ms → 810 ms`, `>= 1,000 ms` freezes eliminated `1 → 0`) and worst hourly tick by **`-23.3%`** (`1,429 ms → 1,096 ms`).

### 1. Native C++ Simulation, Supply, Pathfinding & AI Hotspots
1. **4-Ary Indexed Supply Dijkstra, Naval A\* & State A\* Engines**
   - **Paradox Limitation**: Supply distribution, naval routing, and state pathfinding rely on scalar binary heaps, `338 KB` / `528 KB` per-call heap zero-fills, repeated port/sea-region scans, and slow `idiv` distance loops.
   - **Improvement**: Replaces scalar sifts with Floyd's Hole-Sift and 4-ary indexed heaps over 16-byte packed keys, static sea-region CSR graphs, active-port shrinking, and generation-stamped zero-alloc TLS A\* workspaces with 6-cycle `sqrtsd`.
2. **Supply Scoring, Motorization, Robin-Hood Tables & `CFixedPoint::Sqrt`**
   - **Paradox Limitation**: Hourly supply workers repeatedly re-scan motorization vectors twice, sum iterative score loops, probe `RH24`/`RH160` supply tables with full stack frames, and recompute identical fixed-point square roots.
   - **Improvement**: Fuses `GetSupplyMotorizationFactor` into single-pass SSE2, replaces iterative supply-score loops with `O(1)` Gauss closed-form series, installs 0-push read-only Robin-Hood probes and 1,024-entry lock-free TLS `CFixedPoint::Sqrt` memoization, and upgrades `rep stosw` fills to ERMS `rep stosb`.
3. **Peace Conference Quadratic Area-Rebuild Batching**
   - **Paradox Limitation**: During large peace conferences, every individual `ApplyTreaty` / `ReturnOccupation` / `SetController` state flip triggers a full map-area rebuild (`O(S²)` freeze).
   - **Improvement**: Coalesces cascading map-area rebuilds into a single `O(1)` batched update (`1,600` redundant full-map rebuilds eliminated in *The Dragon Awakens*, `1,266` in *BlackICE*).
4. **Strategic Air, AirBase, Frontline, War-Check & Unit-Controller Sweeps**
   - **Paradox Limitation**: `CStrategicAirManager::HourlyUpdateThreadedInternal` and `AirBaseUpdate` suffer cache-thrashing loop order and double scans, `HasWarBetweenProvinces` walks nested unit/country lists, and sparse removals run in `O(N)`.
   - **Improvement**: Applies S-FOLD loop inversion on strategic air updates, fuses `AirBaseUpdate` with BSR bit-scanning, turns sparse removals into `O(1)` swap-remove, accelerates `HasWarBetweenProvinces` and `SubUnitMatchesList` with SSE2, and optimizes `UpdateFrontFlags`, sorted equipment ratios, and leaf destructors.
5. **Country / State / Resource / Trade & Overlord Fast Paths**
   - **Paradox Limitation**: `ResourceCalc` suffers a missing-`&` heap deep-copy bug, `StateTradeSync` scans `O(S²)`, `FindWarOverlord`/`FindAllyOverlord` allocate heap `CPdxArray`s per call, and `BuildingHealthRatio` / `Weather` execute high-latency `idiv` loops.
   - **Improvement**: Eliminates the missing-`&` deep copy, upgrades `StateTradeSync` to `O(S)` hash-set sync, caches `RelCanTrade` eligibility, replaces overlord heap arrays with zero-alloc stack chains, and deploys 0-`idiv` / 0-frame leaf fast paths for `Tag`, `IsAtWarWith`, `State::GetResourceAmount/Export`, `BuildingHealthRatio`, and `Weather`.
6. **Main-Thread Stutter, 2D GUI Tree & SSE2 Pointer-Removal Sweep**
   - **Paradox Limitation**: `Delete2DObject`, `CPdxArray<void*>::RemoveAll`, and `LockedSwapRemovePtr` linearly scan pointer arrays one pointer at a time, while `Update2DTreeTransform` recurses deeply across UI trees.
   - **Improvement**: Vectorizes all three pointer-removal paths with baseline unaligned SSE2 scans, converts `Update2DTreeTransform` into a prefetching iterative stack DFS, inlines `CCountryTag::GetIndex` inside `IsAnyCountryWithRelState2`, and fuses `FindSortedEntry12` into a 64-bit lower-bound search.

### 2. Script Engine, x64 JIT, Modifiers & Trigger Acceleration
7. **W^X x86-64 Formula Micro-JIT & Bool-Trigger Micro-JIT**
   - **Paradox Limitation**: Evaluating nested `CScriptedValueFormula::Evaluate` expressions and `CAndTrigger` / `CNorTrigger` / `COrTrigger` AST trees incurs massive virtual-dispatch overhead across thousands of mod triggers and decisions.
   - **Improvement**: Compiles hot formula and boolean-trigger ASTs onto `PAGE_EXECUTE_READ` native x86-64 slabs with constant folding and devirtualized dispatch (`860` Formula JIT + `4,095` Bool-Trigger JIT compiled live in *BlackICE*).
8. **Modifier L1 Flag Shadow, `CVariableMap` SWAR & SeqLock `GetTokenString`**
   - **Paradox Limitation**: `CModifier::GetValue` linearly scans modifier vectors across all mods, `CVariableMap` hashes/compares keys byte-by-byte, `GetTokenString` suffers severe multi-thread RW-lock contention, and 23 duplicated `FindByHashedStr` clones scatter hot lookups.
   - **Improvement**: Adds an L1 2-bit flag shadow + SSE2 scan on `CModifier::GetValue`, unrolled FNV-1a + inline SWAR comparisons on `CVariableMap` (`Find` / `InsertOrGetValue` / `TryEmplace` / SSO `Clear`), lock-free **SeqLock** `GetTokenString`, zero-frame `CScriptedValue` constant fast paths, and simultaneous optimization across all 23 `FindByHashedStr` COMDAT clones.

### 3. Multi-Core, Memory, Startup I/O, Async Save, Render & MP Transfer
9. **Hybrid P/E ThreadPool Tamer, W^X Spin-Wait Stub & Win11 Background Unthrottle**
   - **Paradox Limitation**: Oversubscribed worker pools starve the Main thread on hybrid P/E CPUs, `CTask::Wait` stalls in 13,800-`PAUSE` spin loops, `CTaskManager::TryPopOrSleep` thrashes cache lines, and Win11 throttles background timers under EcoQoS.
   - **Improvement**: Caps oversubscribed workers so Main retains a dedicated P-Core, pins Normal workers to P-Cores and Low workers to E-Cores, replaces `CTask::Wait` spin-stalls with bounded short-spin + `SwitchToThread`, applies P-WCH v2.0 MESI-Shared scout backoff, and disables Win11 background throttling (`IGNORE_TIMER_RESOLUTION`).
10. **64-Shard Startup VFS, Shader/Texture Caches, Adaptive `PHYSFS_setBuffer` & Parallel Prefetch**
    - **Paradox Limitation**: Heavy mod launches issue `1.5M–2.0M+` locked file-existence probes, contend across 16 workers on `CGraphics::GetOrLoadShader` mutexes, recompile DX11 shaders, churn `~38 GB` of oversized `1 MB` `PHYSFS_setBuffer` allocations, and read startup files serially.
    - **Improvement**: Deploys a 64-shard lock-striped `PhysfsVfsCache` (`GetFileAttributesExW`, `CreateFileW` ancestor negative-pruning, `FindFirstFileW → FindFirstFileExW(LARGE_FETCH)`), RW-lock shader lookup cache (`190K–348K` hits), 64-shard missing-texture negative cache, `D3DCOMPILER_47.dll!D3DCompile` DXBC disk cache, file-size-clamped `PHYSFS_setBuffer`, and an 8-thread playset-keyed OS page-cache prewarmer (`1.5 GB` in `54.5 ms` = **`28.2 GB/s`**) — auto-reclaimed to `0 MB` RAM on the first `CHourlyTick`.
11. **`zlib-ng v2.2.4` Drop-In Compression Bridge & Fast Hashing**
    - **Paradox Limitation**: HOI4 links legacy single-threaded scalar `zlib 1.2.8` for save/load/MP compression and PNG/asset decompression.
    - **Improvement**: Bridges `deflate*`, `inflate*` (including `inflateReset`), `crc32`, and `adler32` directly to SIMD `zlib-ng v2.2.4` (3–6× faster, 100% bit-exact) and accelerates `MurmurHash3_stream` (4× ILP) and RFC-1321 `MD5::transform`.
12. **Zero-Stutter Asynchronous Atomic Save Commit (`AsyncSaveSpool`)**
    - **Paradox Limitation**: Autosaves and manual saves block the main thread synchronously on disk writes and OS flush latency.
    - **Improvement**: Intercepts local `save games/*.hoi4` / `*.tmp` PhysFS writes (`doOpenWrite` + full write/seek/close suite) into a background atomic temp-file + `FlushFileBuffers` + `MoveFileExW` spool guarded by strict PhysFS & Win32 coherency barriers (automatically bypassed during MP transfers).
13. **Smooth 60 FPS Speed-5 Frame Governor & Parallel Render Sort**
    - **Paradox Limitation**: Blocking VSync stalls Speed-5 progression, while aggressive idle FPS drops make hands-off frontline viewing look choppy, and `MapGraph::FrustumCullRange` / `SortRenderKeys16` burn main-thread and worker CPU.
    - **Improvement**: Unconditionally skips blocking VSync waits during loading and active Speed-5, holds a **steady 60 FPS foreground cap** (`fg_speed5_render_ms = 16`, `fg_idle_grace_ms = 0` — zero jarring idle FPS cliff while pruning >60 FPS redundant draws and keeping `0 ms` input wake), throttles alt-tabbed background windows to ~3 FPS, vectorizes frustum culling with 4-wide SSE2, and accelerates `SortRenderKeys16` via `O(N)` LSD Radix + parallel sort.
14. **Vanilla-Client-Compatible MP File-Transfer Accelerator**
    - **Paradox Limitation**: HOI4's `CSendFileTransfer` hardcodes an `8`-chunk (`128 KB`) in-flight window (`~640 KB/s` ceiling at `200 ms` RTT), formats log strings on every chunk, waits a full game frame after ACKs before refilling, and never retransmits stalled chunks.
    - **Improvement**: Preserves **16 KB chunks untouched** for **100% vanilla-client wire compatibility** (host-only install works seamlessly with unmodded clients), expands the window to AIMD-adaptive **32 → 48 chunks (`512–768 KB`, 6× BDP)**, refills immediately inside `OnChunkReceived`, backs off on Steam P2P backpressure, and re-queues missing chunks on stall timeout.
15. **Zero-Lock `mimalloc v2.1.9` Allocator Shield**
    - **Paradox Limitation**: High-frequency script, trigger, and parser allocations contend heavily on Windows CRT heap locks.
    - **Improvement**: Routes `hoi4.exe`'s 4 CRT heap IAT entries to lock-free Microsoft `mimalloc v2.1.9` behind an `ntdll!Rtl*Heap` cross-DLL shield.

### 4. Platform Compatibility, 0-RVA Dynamic Signatures & Safety
16. **100% Pure 0-RVA Semantic Signature Engine + Warm PE-Header Disk Cache**
    - **Paradox Limitation**: Hardcoded RVAs break across HOI4 patches and updates.
    - **Improvement**: Resolves all **195 hot hooks** plus `6/6` struct-offset layout checks dynamically via semantic string/call-graph/COMDAT anchors (fail-closed per subsystem) and caches validated RVAs keyed by PE timestamp & image size (`~2.3–3.6 ms` warm launch).
17. **W^X Near-5 Hook Pool, `SessionLifecycleBus` & Win7 SP1 x64 Clean Architecture**
    - **Paradox Limitation**: Naive detours leave writable executable pages, leak stale session caches across campaign reloads, or break older CPUs and Windows 7 via stray AVX2 or Win8+ imports.
    - **Improvement**: Installs all hooks atomically inside one transaction, seals trampoline slabs strictly to `PAGE_EXECUTE_READ` (W^X), resets read-only caches cleanly across reloads via `SessionLifecycleBus`, enforces **0 real non-stack aligned SIMD memory operands**, and guarantees **0 Win8+ static imports**.

---

## Installation

### Requirements
- **Hearts of Iron IV Steam `1.17.4.1+` (Windows x64 / Steam Proton)** — and future x64 patches automatically via **100% 0-RVA semantic resolution** (if core validation ever fails on an unrecognized build, the plugin exits cleanly without modifying memory).

### Steps
1. Download `HOI4-Perf-Accelerator-win64.zip` from the latest [GitHub Releases](https://github.com/nsYW/HOI4-Perf-Accelerator/releases) (or from [`release/`](release/)).
2. Extract into your HOI4 installation directory (`<HOI4_DIR>`, where `hoi4.exe` lives):
   - **Standard HOI4 (no existing `version.dll` in `<HOI4_DIR>`)**: Extract both `version.dll` and the `plugins/` folder directly into `<HOI4_DIR>`. The bundled `version.dll` is a minimal open-source proxy loader that forwards all 17 Windows `System32\version.dll` APIs transparently and loads `<HOI4_DIR>\plugins\*.dll` only inside `hoi4.exe`.
   - **Already using a third-party `version.dll` plugin loader**: **Keep your existing `version.dll` without overwriting it**, and copy only `plugins\hoi4_perf_accel.dll` and `plugins\hoi4_perf_accel.ini` into `<HOI4_DIR>\plugins\`.

   Expected layout:
   ```text
   <HOI4_DIR>/
   ├── hoi4.exe
   ├── version.dll                 (bundled loader, or your existing plugin loader)
   └── plugins/
       ├── hoi4_perf_accel.dll
       └── hoi4_perf_accel.ini
   ```
3. Launch HOI4 normally. Startup diagnostics are written to `plugins\hoi4_perf_accel.log`; set `log_bench = 1` in `plugins\hoi4_perf_accel.ini` to record per-day / per-hour benchmark reports (`hoi4_perf_accel_summary.txt`, `hoi4_perf_accel_days.csv`).

### Linux / Steam Deck (via Steam Proton)
1. In Steam, open HOI4 **Properties → Compatibility**, force a **Proton** version so Steam runs the Windows x64 `hoi4.exe`, and extract `version.dll` + `plugins/` into `<HOI4_DIR>`.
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

Run the offline verification suite:
```bat
src\build\test_hoi4_offline.exe "C:\Path\To\Hearts of Iron IV\hoi4.exe"
```

---

## Verification

- **A/B Binary Save-State Consistency Audit (OFF vs ON, 59-day full simulation)**:
  - Audited `39.1 MB` `HOI4bin` saves (`10.13M` binary tokens, `48,300+` unique symbols, all 30 top-level blocks, 12 major powers): **100% identical checksum**, **0 structural/numeric corruption or NaNs**, **23/30 top-level blocks `0.000%` identical in size**, **`0.00%` drift** across core subsystems (infantry, dockyards, supply nodes, railways, air bases, stability, war support, political power), and `< 0.1%` total symbol variance.
- **5-Mod Live Certification (0 Crashes)**:
  - Verified hands-off across **The New Order (TNO, full 1-year progression)**, **Millennium Dawn**, **The Dragon Awakens**, **BlackICE (6.17-year WW2 Barbarossa)**, and **Old World Blues (100% custom map)** with **0 crashes** and **100% bit-exact MP determinism**.
- **3 Automated Offline & Binary Gates (100% Green)**:
  - `test_hoi4_offline.exe`: Verifies `mimalloc v2.1.9` slab arena, `FrameGovernorCore` invariants, 64-shard `PhysfsVfsCache` negative-open/dir-enum/ancestor-pruning, `AsyncSaveSpool` allowlist, `MpTransfer` AIMD/backpressure/stall-retransmit state machine, all **195** 0-RVA hooks + `4` ERMS + `3` W^X stubs + `6/6` struct-offset layout audit, warm disk-cache round-trip (`~2.3 ms`, 100% bit-identical), and bit-exact math/SIMD/simulation/late-game unit tests.
  - `tools/audit_pe_imports.py`: Verifies **0 Win8+/Win10+ static imports** (`3 DLLs, 161 imports, 0 Win8+ static imports` on `hoi4_perf_accel.dll`).
  - `tools/audit_simd_alignment.py`: Disassembles all `1,637` `.pdata` functions via Capstone x64 and verifies **0 real non-stack aligned SIMD (`movaps`/`movapd`/`movdqa`/`vmov*`) memory operands**.

---

## Disclaimer & License

- Designed for single-player performance; obtain host and lobby agreement before using in multiplayer.
- The HOI4 thin-layer source code in this repository is licensed under the [MIT License](LICENSE). It links our four GPL-3.0 core SDK repositories ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)) — compiled binaries linked with them are subject to GPL-3.0 — and bundles the following third-party open-source libraries under their respective licenses:
  - [Microsoft mimalloc v2.1.9](src/third_party/mimalloc/LICENSE) (MIT License)
  - [zlib-ng v2.2.4](src/third_party/zlib-ng/LICENSE.md) (zlib License)
  - [libdeflate v1.23](src/third_party/libdeflate/COPYING) (MIT License)
