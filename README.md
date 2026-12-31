# HOI4 Performance Accelerator `v1.2.5` (`1.20.1+ / 1.20.2.1+ x64`)

**English** | [简体中文](README_CN.md)

[![Build & Test](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/build.yml/badge.svg)](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/build.yml)
[![CodeQL](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/codeql.yml/badge.svg)](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nsYW/HOI4-Perf-Accelerator/badge)](https://scorecard.dev/viewer/?uri=github.com/nsYW/HOI4-Perf-Accelerator)
[![HOI4 Version](https://img.shields.io/badge/HOI4-Steam%201.20.1%2B%20(0--RVA)-blue)](#installation)
[![Semantics](https://img.shields.io/badge/Semantics-100%25%20Bit--Exact-brightgreen)](#verification)
[![License](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

<p align="center">
  <img src="docs/thumbnail.png" alt="HOI4 Performance Accelerator" width="420">
</p>

<p align="center">
  <b>Clausewitz Performance Suite:</b>
  &nbsp;<a href="https://github.com/nsYW/EU4-Perf-Accelerator"><b>EU4</b> (up to 4.70×)</a> &nbsp;|&nbsp;
  <b>HOI4</b> (up to 2.08×) &nbsp;|&nbsp;
  <a href="https://github.com/nsYW/Stellaris-Perf-Accelerator"><b>Stellaris</b> (up to 4.29×)</a>
</p>

A native Windows x64 C++20 performance plugin for **Hearts of Iron IV `1.20.1+` (Windows x64 / Steam Proton — Steam and future x64 builds via 100% Pure 0-RVA dynamic semantic resolution)**.

Built on the same four shared C++20 core SDKs as [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) (`algo_core`, `engine_core`, `sig_engine`, `clausewitz_kit`), it eliminates algorithmic, threading, script-evaluation, supply/pathfinding, peace-conference, rendering-coupling, startup I/O, save-commit, compression, memory-allocation, and MP file-transfer bottlenecks across **Vanilla** and extreme total conversions (**The New Order (TNO)**, **The Fire Rises (TFR)**, **Millennium Dawn**, **BlackICE**, and **Old World Blues**), under strict compatibility guarantees:
- Does not modify any base-game or mod `.txt` script files.
- Does not skip hourly/daily simulation ticks, simplify AI evaluation, or alter save formats / MP checksums.
- Preserves **100% deterministic, bit-exact execution**, verified via multi-month OFF vs ON full binary save-consistency audits (**100% identical checksum, 0 structural/numeric corruption, `0.00%` drift across core subsystems**) and 5-mod live certification with **0 crashes**.

### Security & Capability Boundary (At a Glance)

| Scope | Behavior |
|---|---|
| **What it touches** | In-process CPU/memory optimization inside `hoi4.exe` only; local logs/config in `<HOI4_DIR>\plugins\`. |
| **Network / Telemetry** | **None (0 network/shell/credential DLL imports, enforced in CI).** Runs 100% offline. |
| **System / Steam / DRM** | **None.** Zero autostart, zero system-directory writes, zero Steam/DLC/licensing modifications. |
| **Trust & Verification** | Built exclusively on GitHub Actions with **SLSA provenance** + **CodeQL** + **OpenSSF Scorecard** + public `SECURITY_AUDIT.md`. You can also keep your existing `version.dll` or [build from source](#building-from-source) in 3 minutes. |

---

## Benchmark & Certification Matrix (`v1.2.0`)

All measurements were recorded hands-off at Speed 5 via `QueryPerformanceCounter` at `CHourlyTick` across **independent 365-day unaccelerated (OFF) vs accelerated (ON) runs** on five heavy total-conversion mods (zero gameplay/mod edits, **0 crashes**):

| Mod / Target | 365-Day Wall Time (OFF → ON) | Median Day `wall_p50` (OFF → ON) | Speedup | Key Highlights |
|---|---:|---:|---:|---|
| **The New Order / TNO (`2438003901`)** | `341.6s → 164.3s` (**`-177.3s`**) | `883 → 374 ms` (**`-57.6%`**) | **`2.08×`** (`2.36×` p50) | **Startup**: `69.5s → 34.8s` (**`2.00×`**)<br>**`689` Formula + `22K` Trigger JIT**; 0 crashes |
| **The Fire Rises / TFR (`3350890356`)** | `206.8s → 120.8s` (**`-86.1s`**) | `554 → 295 ms` (**`-46.7%`**) | **`1.71×`** (`1.88×` p50) | **Startup**: `48.1s → 38.4s` (**`1.25×`**, `17.0 GB/s` prefetch, `-35.4 GB` churn)<br>**`354` Formula + `9,340` Trigger JIT**; **`78.9M` J-ZMC hits**; **0 crashes** |
| **Old World Blues (`2265420196`)** | `199.9s → 125.6s` (**`-74.3s`**) | `538 → 321 ms` (**`-40.2%`**) | **`1.59×`** (`1.67×` p50) | 100% custom map; **Max hour**: `203 → 172 ms`<br>**`691` Formula + `4,060` Trigger JIT**; **0 freezes `>= 500 ms`** |
| **Millennium Dawn (`2777392649`)** | `325.1s → 187.3s` (**`-137.8s`**) | `830 → 477 ms` (**`-42.6%`**) | **`1.74×`** (`1.74×` p50) | **Startup**: `74.3s → 40.4s` (**`1.84×`**, `-51.1 GB` buffer churn)<br>**`43.3M` J-ZMC hits**; **0 crashes** |
| **BlackICE (`1851181613`, Y1 + 6.17-Yr)** | `173.5s → 115.8s` (**`-57.7s`** Y1) | `465 → 301 ms` (**`-35.2%`** Y1) | **`1.50×`** (`1.54×` p50) | **Startup**: `71.6s → 32.1s` (**`2.23×`**, `-31.9 GB` buffer churn)<br>**6.17-yr marathon** (`2,252d`, **`2.58 d/s`**, **60d A/B save audit PASS**) |

<details>
<summary>Measurement methodology</summary>

- Every mod was benchmarked with **separate, independent 365-day (`8,760-hour`) hands-off Speed-5 runs**: an **OFF baseline** (all acceleration hooks, mimalloc, VFS/prefetch, threadpool tuning, and frame governor disabled; `CHourlyTick` QPC stopwatch only) vs an **ON accelerated run** on identical hardware (`hoi4.exe 1.20.1+ / 1.20.2+`, zero game/mod edits, **0 crashes**).
- All accelerated runs operate via **100% 0-RVA dynamic semantic resolution** + **`263/263` normalized body-contract auto-sleep guards** with **0 desyncs**.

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

## Complete Optimization Catalog (`v1.2.5`)

Every optimization targets a verified `hoi4.exe` bottleneck under strict **100% bit-exact** equivalence.

### 1. Native C++ Simulation, Supply, Pathfinding & AI Hotspots
1. **P-WCH Supply Dijkstra Witness Cache, Tie-Preserving Binary Heap, Naval Output-Diff & Zero-Churn Supply Pools**
   - **Paradox Limitation**: Supply distribution re-runs full Dijkstra searches, 26 KB sea-province `memset` + 5K scatter passes, temporary `RobinHoodMap24` heap allocations (`~30 GB`), and `CSupplySparseMap` teardown/realloc churn (`~150 GB+`) across 24 hourly ticks/day; land/naval/railway/state pathfinding rely on scalar binary heaps and `330–528 KB` per-call zero-fills.
   - **Improvement**: Deploys **P-WCH** per-country Supply Dijkstra minimal-witness caching (with 128-bit rail-graph content hashing and bit-exact RH24/RH12 slot replay for stable table layouts), **P-WCH** output-diff scatter skipping on `UpdateNavalSupplyZones`, TLS `FlatGenMemo` for `SupplyNonLocalRoute`/`SupplyMemoLookup`, **S-FOLD** hub-motorization hoisting & pre-reserving, capacity-retaining `CSupplySparseMap` buffer reuse, a binary heap with 16B entries and per-candidate snapshots for supply searches, static sea-region CSR, zero-alloc TLS A\* workspaces, and ERMS `rep stosb`.
2. **Supply Scoring, Motorization, Robin-Hood Tables & `CFixedPoint::Sqrt`**
   - **Paradox Limitation**: Hourly supply workers repeatedly re-scan motorization vectors twice, sum iterative score loops, probe `RH24`/`RH160` supply tables with full stack frames, and recompute identical fixed-point square roots.
   - **Improvement**: Fuses `GetSupplyMotorizationFactor` into single-pass SSE2, replaces iterative supply-score loops with `O(1)` Gauss closed-form series, installs 0-push read-only Robin-Hood probes and 1,024-entry lock-free TLS `CFixedPoint::Sqrt` memoization, and upgrades `rep stosw` fills to ERMS `rep stosb`.
3. **Area Rebuilds and Diplomacy Queries**
   - SSE2 and hashing speed up province registration, `CArea` matching and boundary intersection. Diplomacy queries use binary search and early returns for empty lists.
   - Enemy areas and theatres rebuild in the original order by default. `[sim_accel] theatre_bundle = 1` enables legacy batching for comparisons. It can change fronts and RNG progression. Leave it off in multiplayer ([#13](https://github.com/nsYW/HOI4-Perf-Accelerator/issues/13)).
4. **Strategic Air, Order Groups, Sub-Unit Stats, Equipment Stockpiles & Unit Sweeps**
   - **Paradox Limitation**: `CStrategicAirManager` and `AirBaseUpdate` suffer cache-thrashing scans; `COrder::GetRootGroup`/`GetParentGroup` incur release-mode `O(N²)` debug asserts and 16-core spin-RWLock contention; `AccumulateSubUnitStats` loops 78 sparse stats scalar-by-scalar; and `CEquipmentStockpile` / `HasWarBetweenProvinces` scan linearly.
   - **Improvement**: Applies S-FOLD loop inversion on strategic air, BSR-fused `AirBaseUpdate`, 64-stripe lock-free SeqLock `COrder::GetRootGroup`/`GetParentGroup` + SSE2 `COrderGroupList::FindOwnerOf`, 4-wide SSE2 zero-skip on 78-stat `AccumulateSubUnitStats`, SSE2 `CEquipmentStockpile::IsAllZero`/`GetAmount`, `O(1)` sparse swap-remove, and SSE2 `HasWarBetweenProvinces`/`SubUnitMatchesList`.
5. **Country / State / Tech-Sharing / Resource / Trade & Overlord Fast Paths**
   - **Paradox Limitation**: `CTechnologySharing` re-evaluates full tech status across every faction member daily, `ResourceCalc` suffers a missing-`&` heap deep-copy bug, `StateTradeSync` scans `O(S²)`, `FindWarOverlord`/`FindAllyOverlord` allocate heap `CPdxArray`s per call, and `BuildingHealthRatio` / `Weather` execute high-latency `idiv` loops.
   - **Improvement**: Inlines `CTechnologySharing`'s researched-member count via 12 dynamically verified offsets, eliminates the missing-`&` deep copy, upgrades `StateTradeSync` to `O(S)` hash-set sync, caches `RelCanTrade` eligibility, replaces overlord heap arrays with zero-alloc stack chains, and deploys 0-`idiv` / 0-frame leaf fast paths for `Tag`, `IsAtWarWith`, `State::GetResourceAmount/Export`, `BuildingHealthRatio`, and `Weather`.
6. **Serial Army/Navy Updates, AI/Scripted-Diplo Fast Paths, 60 FPS 2D GUI Tree & Late-Game Null-Crash Shield**
   - **Paradox Limitation**: Serial hourly army/navy updates spend heavy main-thread cycles in `CReinforcementHandler::HourlyUpdate`, `CArmy::ApplyAttrition` (counter PRNG & loss math), `CNavalMission` dead spotting, and `CTaskForceComposition` heap churn; AI role template scoring and empty scripted diplomatic actions re-evaluate invariant checks repeatedly; `CGraphics::Render2dTree`, `DecisionCatAlert`, `CLocalisation::FindByHash`, and `Update2DTreeTransform` add steady 60 FPS 2D UI overhead; and `CGui::CleanupDeletedGuiObjects` dereferences NULL widget entries during massive late-game Stockpile teardowns (`187K+` widgets).
   - **Improvement**: Fuses `CReinforcementHandler::HourlyUpdate` (zero-manpower-deficit fast exit + cross-function prefetch) and `CArmy::ApplyAttrition` (exact counter-PRNG step-advance on zero-loss slots, deferred exercising check, and inlined player-tag check); installs W^X stubs for dead `CNavalMission` spotting and zero-effect `CTaskForce` weather multipliers; replaces `CTaskForceComposition` temporaries with zero-alloc stack kernels; adds lazy AI role-weight hoisting and empty scripted-diplo fast returns; converts `CGraphics::Render2dTree` and `Update2DTreeTransform` into single-pass iterative stack traversals paired with a persistent `DecisionCatBucket` index, wait-free `O(1)` `CLocalisation::FindByHash` table, baseline SSE2 pointer removal, and re-entrant `CGui::CleanupDeletedGuiObjects` NULL shielding.

### 2. Script Engine, x64 JIT, Modifiers, Effects & Trigger Acceleration
7. **Layer-2 W^X x86-64 Trigger/Formula JIT, K-SWI Flag Index, SSE2 Idea Scan & S-FOLD Offsite Trade Coalescer**
   - **Paradox Limitation**: Evaluating nested `CScriptedValueFormula::Evaluate` expressions, `CAndTrigger`/`CNorTrigger`/`COrTrigger`/`CScriptedTrigger` ASTs, `CFlagContainer::Find` scans, `CHasIdeaTrigger` scans, `CAddOffsiteBuildingEffect` cascading `UpdateCountryTrade` calls, `CEffect::Execute` chains, and dynamic variable names incurs heavy virtual-dispatch and heap churn.
   - **Improvement**: Compiles hot formula and boolean-trigger ASTs onto strict dual-mapped `PAGE_EXECUTE_READ` x86-64 slabs via a **65,536-slot (4-way)** Layer-2 JIT with `v[2]`/`v[3]` elision, `CCountry*` hoisting, nested/scripted-trigger flattening, and 8 inlined read-only leaf triggers (with runtime `tag_to_idx` resolution); deploys **K-SWI** per-thread flag indexing on `CFlagContainer::Find`, baseline SSE2 static-idea scanning on `CHasIdeaTrigger`, SEH-safe **S-FOLD** `UpdateCountryTrade` coalescing for offsite-building loops, and zero-alloc stack `GetOrCreateVariable`/`ClearVariable`/`Evaluate` (`?default` & special tokens).
8. **J-ZMC 8,192-ID Modifier Shadow, Non-Tooltip `AddToModifier`, L1D Trade Pre-Filter, `O(1)` Hashed-String Index & SeqLock `GetTokenString`**
   - **Paradox Limitation**: `CModifier::GetValue` suffers branch mispredictions and cold heap touches, `CDynamicModifierContainer::AddToModifier` builds localization strings and temp `CModifier`s even without tooltips, `TradeEligibleScan` touches cold relation objects on ineligible pairs, `CVariableMap` hashes/compares keys byte-by-byte, `GetTokenString` contends on RW-locks, and 23 `FindByHashedStr` clones scan linearly.
   - **Improvement**: Publishes a seqlock-guarded **J-ZMC 8,192-ID** modifier bitmask shadow for `CCountry+0x5B8` (`43.3M+` hits/session) alongside 0-push range-reject, 4-wide SSE2 small-modifier scanning, and single-`cmovb` lower-bound; skips tooltip/temp-`CModifier` work in non-tooltip `AddToModifier`; applies L1D-first partner trade-influence filtering and canonical relation elimination in `TradeEligibleScan`; adds a 64-entry pure Hash61 TLS cache on `CPdxStringHashMap::Find`, unrolled FNV-1a + SWAR `CVariableMap`, SeqLock `GetTokenString`, and `TlsHashedStrIndex` across all 23 `FindByHashedStr` clones.

### 3. Multi-Core, Memory, Startup I/O, Async Save, Render & MP Transfer
9. **Hybrid P/E ThreadPool Tamer, `WAITPKG` Barriers, Zero-Lock Worker Fast-Pop & 15-Site Heterogeneous $Q \parallel C_{\max}$ Dual-End LPT `ParallelFor`**
   - **Paradox Limitation**: Oversubscribed worker pools starve Main on hybrid CPUs, stragglers stall major `ParallelFor` barriers, `CTask::Wait` / `DoAIHourlyUpdates` waste cycles spinning, `CTaskManager::TryPopOrSleep` contends on `lock xadd [lane+0x80]`, and Win11 throttles background timers.
   - **Improvement**: Caps oversubscribed workers and pins Normal/Low lanes to P/E cores; upgrades **Dual-End LPT `ParallelFor`** (`DualEndLptDispatcher<4096, 9, 8192>`, `.bss`-clean layout) across **15 hot barriers** (`AIUpdate`, `AIUpdate v[3]`, `CountryHourly`, `CountryDaily`, `CountryDaily2`, `ActiveCountries`, `TradePhase2`, and 8 supply parallel passes) with real OS P/E-core topology weighting (`SetHeteroConfig`), a **distribution-free Cantelli one-sided inequality + MAD** tail-latency guard over speed-normalized EWMA costs, opt-in `StaticShadowSteal`, and auto-detected lambda ABI; deploys runtime-probed **P-WCH v2.0 `WAITPKG` (`UMONITOR`/`UMWAIT`)** on `CTask::Wait` and `DoAIHourlyUpdates`, zero-lock `LocalQ`/`GlobalQ` Fast-Pop with race-free wakeup and activity-driven spin-hold on `TryPopOrSleep`, and Win11 `IGNORE_TIMER_RESOLUTION`.
10. **64-Shard Startup VFS, Shader/Texture Caches, Adaptive `PHYSFS_setBuffer` & Parallel Prefetch**
    - **Paradox Limitation**: Heavy mod launches issue `1.5M–2.0M+` locked file-existence probes, contend across 16 workers on `CGraphics::GetOrLoadShader` mutexes, recompile DX11 shaders, churn `~38 GB` of oversized `1 MB` `PHYSFS_setBuffer` allocations, and read startup files serially.
    - **Improvement**: Deploys a 64-shard lock-striped `PhysfsVfsCache` (`GetFileAttributesExW`, `CreateFileW` ancestor negative-pruning, `FindFirstFileW → FindFirstFileExW(LARGE_FETCH)`), RW-lock shader lookup cache (`190K–348K` hits), 64-shard missing-texture negative cache, `D3DCOMPILER_47.dll!D3DCompile` DXBC disk cache, file-size-clamped `PHYSFS_setBuffer`, and an 8-thread playset-keyed OS page-cache prewarmer (`1.54 GB` in `90.3 ms` = **`17.0 GB/s`**) — auto-reclaimed to `0 MB` RAM on the first `CHourlyTick`.
11. **`zlib-ng v2.2.4` Drop-In Compression Bridge & Fast Hashing**
    - **Paradox Limitation**: HOI4 links legacy single-threaded scalar `zlib 1.2.8` for save/load/MP compression and PNG/asset decompression.
    - **Improvement**: Bridges `deflate*`, `inflate*` (including `inflateReset`), `crc32`, and `adler32` directly to SIMD `zlib-ng v2.2.4` (3–6× faster, 100% bit-exact) and accelerates `MurmurHash3_stream` (4× ILP) and RFC-1321 `MD5::transform`.
12. **Zero-Stutter Asynchronous Atomic Save Commit (`AsyncSaveSpool`)**
    - **Paradox Limitation**: Autosaves and manual saves block the main thread synchronously on disk writes and OS flush latency.
    - **Improvement**: Intercepts local `save games/*.hoi4` / `*.tmp` PhysFS writes (`doOpenWrite` + full write/seek/close suite) into a background atomic temp-file + `FlushFileBuffers` + `MoveFileExW` spool guarded by strict PhysFS & Win32 coherency barriers (automatically bypassed during MP transfers).
13. **IMC-PI / $C^2$ Minimum-Jerk 60 FPS Speed-5 Frame Governor, Lockstep `ScriptedGUI` Throttle & Parallel Render Sort**
    - **Paradox Limitation**: Blocking VSync stalls Speed-5 progression, `CScriptedWindowManager::Update` re-evaluates modded ScriptedGUI triggers every frame, and `MapGraph::FrustumCullRange` / `SortRenderKeys16` burn main-thread and worker CPU.
    - **Improvement**: Unconditionally skips blocking VSync waits during loading and active Speed-5, holds a **steady 60 FPS foreground cap** via the upgraded **IMC-PI + $C^2$ Minimum-Jerk + 40-byte $P^2$ `p95`** `FrameGovernorCore` (`fg_speed5_render_ms = 16`, `fg_idle_grace_ms = 200`, `0 ms` input wake), throttles pure-UI `CScriptedWindowManager::Update` in 1:1 lockstep with visual frames (with a `100 ms` hard refresh cap and lossless dirty-flag catch-up), throttles alt-tabbed background windows to ~3 FPS, vectorizes frustum culling with 4-wide SSE2, and accelerates `SortRenderKeys16` via `O(N)` LSD Radix + parallel sort.
14. **Vanilla-Client-Compatible MP File-Transfer Accelerator**
    - **Paradox Limitation**: HOI4's `CSendFileTransfer` hardcodes an `8`-chunk (`128 KB`) in-flight window (`~640 KB/s` ceiling at `200 ms` RTT), formats log strings on every chunk, waits a full game frame after ACKs before refilling, and never retransmits stalled chunks.
    - **Improvement**: Preserves **16 KB chunks untouched** for **100% vanilla-client wire compatibility** (host-only install works seamlessly with unmodded clients), expands the window to AIMD-adaptive **32 → 48 chunks (`512–768 KB`, 6× BDP)**, refills immediately inside `OnChunkReceived`, backs off on Steam P2P backpressure, and re-queues missing chunks on stall timeout.
15. **Zero-Lock `mimalloc v2.1.9` Allocator Shield**
    - **Paradox Limitation**: High-frequency script, trigger, and parser allocations contend heavily on Windows CRT heap locks.
    - **Improvement**: Routes `hoi4.exe`'s 4 CRT heap IAT entries to lock-free Microsoft `mimalloc v2.1.9` behind an `ntdll!Rtl*Heap` cross-DLL shield.

### 4. Platform Compatibility, 0-RVA Dynamic Signatures & Safety
16. **100% Pure 0-RVA Semantic Signature Engine (20.8× Cold Scan) + Warm PE-Header Disk Cache**
    - **Paradox Limitation**: Hardcoded RVAs break across HOI4 patches and updates, and naive cold AOB scans add multi-second startup stalls on first launch.
    - **Improvement**: Resolves all **298 hot hooks** (`0` Abs-14) plus `24` dynamic struct offsets (`6/6` core layout audit + `12` tech-sharing + `6` diplomacy-access offsets) via single-pass **`BuildUnifiedCodeIndex` + entropy-minimizing batched 2-byte rare-anchor `ParallelRawAobCache` + `CallGraphCSR`** semantic/COMDAT anchors (fail-closed per subsystem), cutting uncached cold 0-RVA resolution from **`3,968.7 ms` to `191.1 ms` (20.8×)** and caching validated RVAs keyed by PE timestamp & image size (`~1.9 ms` warm launch).
17. **W^X Near-5 Hook Pool, `SessionLifecycleBus` & Win7 SP1 x64 Clean Architecture**
    - **Paradox Limitation**: Naive detours leave writable executable pages, leak stale session caches across campaign reloads, or break older CPUs and Windows 7 via stray AVX2 or Win8+ imports.
    - **Improvement**: Installs all hooks atomically inside one transaction, seals trampoline slabs strictly to `PAGE_EXECUTE_READ` (W^X), resets read-only caches cleanly across reloads via `SessionLifecycleBus`, enforces **0 real non-stack aligned SIMD memory operands**, and guarantees **0 Win8+ static imports**.

---

## Installation

### Requirements
- **Hearts of Iron IV Steam `1.20.1+` (Windows x64 / Steam Proton)** — and future x64 patches automatically via **100% 0-RVA semantic resolution** (if core validation ever fails on an unrecognized build, the plugin exits cleanly without modifying memory).

### Steps
1. Download `HOI4-Perf-Accelerator-win64.zip` from the latest [GitHub Releases](https://github.com/nsYW/HOI4-Perf-Accelerator/releases).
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
4. **If no `.log` appears in `plugins\` on Windows (plugin not loading)**: right-click `hoi4.exe` → **Properties → Compatibility** and **untick "Disable fullscreen optimizations"** (as well as any compatibility mode). Windows AppCompat loads `System32\AcGenral.dll`, which imports `System32\version.dll` ahead of the game's directory and bypasses the local proxy `version.dll`.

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

- **A/B Binary Save-State Consistency Audit (Pure OFF vs Accelerated ON)**:
  - *BlackICE* (60-day `HOI4bin`, `26.0 MB`, `6.46M` tokens, `96,650+` unique symbols, all 34 top-level blocks): **100% identical checksum (`4b62`)**, **100% identical game & RNG seeds (`519679` / `10961` / `22`)**, **0 structural/numeric corruption or NaNs**, **22/34 top-level blocks bit-identical SHA-256**, **28/34 exact same byte size**, and `< 0.05%` byte delta across Characters (`+0.0029%`), Provinces (`+0.0042%`), States (`+0.0116%`), and Countries (`-0.0456%`).
- **5-Mod Live Certification (0 Crashes)**:
  - Verified hands-off across **The New Order (TNO, full 1-year progression)**, **The Fire Rises (TFR, live `v1.1.3` 365-day OFF vs ON)**, **Millennium Dawn**, **BlackICE (6.17-year WW2 Barbarossa)**, and **Old World Blues (100% custom map)** with **0 crashes** and **100% bit-exact MP determinism**.
- **3 Automated Offline & Binary Gates (100% Green)**:
  - `test_hoi4_offline.exe`: Verifies `mimalloc v2.1.9` slab arena, `FrameGovernorCore` invariants, 64-shard `PhysfsVfsCache` negative-open/dir-enum/ancestor-pruning, `AsyncSaveSpool` allowlist, `MpTransfer` AIMD/backpressure/stall-retransmit state machine, all **245** 0-RVA targets (`298` Near-5 hot hooks + `4` ERMS + `3` W^X stubs + `6/6` core, `12` tech-sharing & `6` diplomacy-access struct-offset audits), cold 0-RVA scan (`191 ms`, 20.8×) + warm disk-cache round-trip (`1.9 ms`, 100% bit-identical), and bit-exact math/SIMD/simulation/hetero-LPT/Cantelli-MAD/army-navy-AI/render/collapse/late-game unit tests.
  - `tools/audit_pe_imports.py`: Verifies **0 Win8+/Win10+ static imports** (`3 DLLs, 163 imports, 0 Win8+ static imports` on `hoi4_perf_accel.dll`).
  - `tools/audit_simd_alignment.py`: Statically audits x64 instruction encodings across all `2,209` `.pdata` functions and verifies **0 real non-stack aligned SIMD (`movaps`/`movapd`/`movdqa`/`vmov*`) memory operands**.

---

## Security, Public Audit & Code Signing

- **100% Open Source & Cloud-Built**: Official release archives are built directly from public source on Microsoft-hosted GitHub Actions runners with **Sigstore / SLSA Build Provenance** and **GitHub CodeQL** C++ security scanning. Verify any downloaded release archive in one command:
  ```bash
  gh attestation verify HOI4-Perf-Accelerator-win64.zip --owner nsYW
  ```
- **Zero-Network & Minimal Loader Gate**: Every CI run publishes the full static import table and SHA-256 of both DLLs in the Actions job summary (`tools/audit_pe_imports.py --check-no-network --check-loader-minimal`), enforcing **0 networking / shell / credential DLLs** and a **~12 KB zero-CRT pure-Win32 `version.dll`** importing only `KERNEL32.dll`.
- **Code Signing**: Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org). See [SECURITY.md](SECURITY.md) and [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for full signing, verification, and zero-telemetry privacy policies.

---

## Disclaimer & License

- Designed for single-player performance; obtain host and lobby agreement before using in multiplayer.
- The HOI4 thin-layer source code in this repository is licensed under the [MIT License](LICENSE). It links our four GPL-3.0 core SDK repositories ([`algo_core`](https://github.com/nsYW/algo_core), [`sig_engine`](https://github.com/nsYW/sig_engine), [`engine_core`](https://github.com/nsYW/engine_core), [`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)) — compiled binaries linked with them are subject to GPL-3.0 — and bundles the following third-party open-source libraries under their respective licenses:
  - [Microsoft mimalloc v2.1.9](src/third_party/mimalloc/LICENSE) (MIT License)
  - [zlib-ng v2.2.4](src/third_party/zlib-ng/LICENSE.md) (zlib License)
  - [libdeflate v1.23](src/third_party/libdeflate/COPYING) (MIT License)
