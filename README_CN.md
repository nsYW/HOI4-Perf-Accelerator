# HOI4 性能加速插件 `v1.0.0`（Steam `v1.17.4.1` 及后续版本 0-RVA 自适应）

[English](README.md) | **简体中文**

[![支持版本](https://img.shields.io/badge/HOI4-Steam%201.17.4.1%2B%20%7C%200--RVA-blue)](#安装与使用)
[![热钩子](https://img.shields.io/badge/热钩子-184%20条%20Near--5%20%7C%200%20硬编码%20RVA-informational)](#全部核心优化清单)
[![计算语义](https://img.shields.io/badge/计算语义-100%25%20比特精确%20%7C%20联机确定性-brightgreen)](#正确性与安全性验证)
[![开源协议](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

面向 **《钢铁雄心 4》（Hearts of Iron IV，Steam `v1.17.4.1+` 及后续版本，Windows x64 / Steam Proton）** 的原生 C++20 性能优化插件。

本项目与 [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) 共用同一套四大 C++20 核心引擎 SDK（`algo_core`、`engine_core`、`sig_engine`、`clausewitz_kit`）。插件全面根治 **原版** 及超大型魔改 Mod（**千禧黎明 / Millennium Dawn**、**黑冰 / BlackICE**、**旧世界蓝调 / Old World Blues**、**潜龙腾渊**）中的核心算法、线程池、脚本求值、补给/寻路、和会重建、渲染耦合、启动 I/O、异步存档、联机存档传输、DX11 着色器编译、压缩与堆锁瓶颈，并严守以下承诺：
- **100% 0-RVA 语义解析**：全部 **184 条 near-5 热钩子** 与核心结构体偏移审计均在运行期动态解析，**零硬编码 RVA**；
- 不修改任何游戏本体或 Mod 的 `.txt` 脚本文件、存档格式与联机校验码；
- 不跳过每小时/每日模拟步、不削减 AI 评估逻辑；
- 严格保证 **100% 比特精确联机确定性**、**W^X (`PAGE_EXECUTE_READ`)** 代码安全、**Win7 SP1 x64 纯净静态 IAT**，以及 **0 条真实非栈对齐 SIMD 访存指令**。

---

## 五大 Mod 大满贯实测认证矩阵（`Wave 26`）

以下五组认证均在 `HOI4 v1.17.4.1` 下 5 速无干预运行，零游戏/Mod 文件修改，**全系 5 个 Mod 均为 0 崩溃**：

| Mod / 测试目标 | 推演跨度 | 推演速度 | 单日中位耗时（`work_p50`） | 稳定性与关键实测指标 |
|---|---:|---:|---:|---|
| **原版 1941（`v1.17.4.1`）** | `365 天`（1 年） | **`~2.0 d/s`** | `423 ms` | **`>= 500 ms` 卡顿为 0 次**；0 崩溃 |
| **千禧黎明（Millennium Dawn）** | `414 天` | **`1.38 d/s`** | `569 ms` | **冷启动**：`55.48 s → 40.38 s`<br>**最大单次卡顿**：`444 ms`；**`>= 500 ms` 卡顿为 0 次** |
| **潜龙腾渊（`ugc_3504418504`）** | `594 天` | **`1.93 d/s`** | `394 ms` | **`MainSerialOnly = 6.1%`**；`11,145` 次 `zlib-ng` 解压<br>**`peace_area_saved = 1,600`**；**`>= 1 s` 卡顿为 0 次** |
| **黑冰（BlackICE，`1137372539`）** | `2,252 天`（`6.17 年`，`1936 → 1942` 巴巴罗萨） | **`2.07 d/s`** | `268.61 ms`<br>（第 1 年 `209 →` 第 6 年 `330 ms`） | **`860` 个公式 JIT** + **`4,095` 个布尔触发器 JIT**<br>**`peace_area_saved = 1,266`**；峰值提交内存 `11.56 GB`；**0 崩溃** |
| **旧世界蓝调（Old World Blues，`2265420196`，100% 独立地图）** | `370 天` | **`2.27 d/s`** | `298.74 ms` | **最大单小时**：`171.54 ms`；**最大卡顿**：`294 ms`<br>**`MainSerialOnly = 9.6%`**；**`>= 500 ms` 卡顿为 0 次** |

<details>
<summary>测试口径说明</summary>

- 全部测试均在 `CHourlyTick` 入口通过 `QueryPerformanceCounter` 精确记录纯模拟耗时与逐日统计（`hoi4_perf_accel_summary.txt` 与 `hoi4_perf_accel_days.csv`），将真实模拟计算（`work_p50`）与画面渲染节流明确分离；
- `MainSerialOnly` 统计每小时墙钟时间中落在主线程串行长尾的比例；
- 全部五组长跑均在 `hoi4.exe` `v1.17.4.1` 上以 **100% 0-RVA** 解析运行，达成 **0 崩溃、0 失步**。

</details>

---

## 共享四大核心 SDK 架构

`HOI4-Perf-Accelerator` 作为轻量游戏薄层，直接构建于与 `EU4-Perf-Accelerator` 共享的四套 C++20 底层 SDK 之上：

- **`algo_core`**：无锁容器、SeqLock 顺序锁环、TLS 线程局部缓存、Robin-Hood 扁平哈希表、4 叉索引堆、精确防溢定点数数学与 SIMD 原语；
- **`engine_core`**：原子 W^X（`PAGE_EXECUTE_READ`）near-5 跳板池、批量钩子事务安装器、Windows 拓扑与大小核亲和力调度（含 `IGNORE_TIMER_RESOLUTION`）、`mimalloc v2.1.9` IAT + `ntdll!Rtl*Heap` 内存池护盾、异步日志与第三方兼容护盾；
- **`sig_engine`**：0-RVA 语义特征求解器、`.pdata` 函数边界与调用图遍历器、多克隆 COMDAT 合并发现器、多锚点结构体偏移共识审计，以及按 PE 头时间戳与镜像大小校验的热磁盘缓存；
- **`clausewitz_kit`**：Clausewitz 通用子系统——Phase-0 启动期 `PhysfsVfsCache` 目录缓存、`zlib-ng v2.2.4` SIMD 无缝桥接、`FrameGovernorCore` 5 速自适应渲染解耦、三相 `SessionLifecycleBus` 生命周期总线，以及 W^X x86-64 Micro-JIT 运行时。

---

## 全部核心优化清单

每项优化均源自对 `hoi4.exe` 实测反汇编确认的真实热点，严格保证 **100% 比特精确** 等价。

### 一、0-RVA 语义解析与钩子安全基座
1. **100% 0-RVA 语义特征码引擎 + PE 头热缓存 + 多克隆 COMDAT 解析**
   - 动态解析全部 **184 条 near-5 热钩子**，零硬编码偏移；原生支持多克隆 COMDAT 同步捕获（如全部 23 份 `FindByHashedStr` 模板克隆与重复实例化的 `CPdxArray`）。
   - 解析结果按 `hoi4.exe` PE 头签名自动写入热缓存实现次启动亚毫秒秒开，遇未来游戏版本改动时按子系统优雅降级。
2. **W^X Near-5 跳板池与第三方插件兼容护盾**
   - 通过 `BeginHookBatch` / `EndHookBatch` 事务原子挂载全部钩子，挂载后立刻将跳板内存封锁为严格只读可执行 `PAGE_EXECUTE_READ`（W^X）。

### 二、脚本、修正、触发器与变量加速
3. **W^X x86-64 公式 Micro-JIT 与布尔触发器 Micro-JIT（`Wave 13a/13b`）**
   - 将热点 `CScriptedValueFormula::Evaluate` 脚本公式及 `CAndTrigger` / `CNorTrigger` / `COrTrigger` 逻辑树编译为 `PAGE_EXECUTE_READ` 原生 x86-64 机器码，执行常量折叠与去虚化分发（黑冰实机累计实时编译 `860` 个公式 JIT + `4,095` 个布尔触发器 JIT）。
4. **修正 L1 位图影子、`CVariableMap` SWAR 检索与零堆分配脚本快路径（`Waves 1, 3, 4, 6, 14, 18–19, 25`）**
   - 为 `CModifier::GetValue` 引入 L1 标记影子 + SSE2 检索；为 `CVariableMap::Find` / `InsertOrGetValue` / `TryEmplace` / SSO `Clear` 实现展开 FNV-1a 与内联 SWAR 比对；在 `CScriptedValue::Evaluate` 部署零栈帧常量直通，并以无锁 **SeqLock** 彻底消除 `GetTokenString` 锁争用（配合 TLS 对象/ID 缓存）。

### 三、补给、海军、寻路、空军、交战判定与战线引擎
5. **4 叉索引堆补给 Dijkstra、海军 A* 与地区 A* 引擎（`Waves 2, 5, 7–10, 20, 22`）**
   - 将标量二叉堆下滤替换为 Floyd 空洞下滤与 16 字节紧致键 4 叉索引堆，引入静态海域 CSR 图、活跃港口收缩与世代戳零分配 TLS A* 工作区（消除 `FindNavalPath` / `FindStatePath` 单次调用 `338 KB` / `528 KB` 归零风暴与慢速 `idiv` 循环）。
   - 将 `GetSupplyMotorizationFactor` 融合为单趟 SSE2，以 `O(1)` 高斯求和闭式公式取代迭代计分循环，并用无锁 TLS 缓存记忆化 Robin-Hood（`RH24`/`RH160`）补给查表与 `CFixedPoint::Sqrt`。
6. **战略空军、空军基地、战线、生产线与单位控制器扫清（`Waves 2, 3, 10–11, 23, 25–26`）**
   - 对 `CStrategicAirManager::HourlyUpdateThreadedInternal` 实施 S-FOLD 循环反转，融合双趟 `AirBaseUpdate` 扫描，将 `O(N)` 稀疏删除降为 `O(1)` 交换删除，重写 `HasWarBetweenProvinces`（`O(N + U²)`）、SSE2 提升 `SubUnitMatchesList`，并优化 `Decision::Available`、`UpdateFrontFlags`、有序装备比例二分查找及高频叶子析构器。

### 四、和会、贸易、国家/地区与 AI 尖峰终结者
7. **和会二次方区域重建批处理（`Wave 15`）**
   - 将和会期间 `ApplyTreaty` / `ReturnOccupation` / `SetController` 触发的级联地图区域重建合并为 `O(1)` 批处理（《潜龙腾渊》累计省去 `1,600` 次冗余全图重建，《黑冰》省去 `1,266` 次）。
8. **国家 / 地区 / 资源 / 贸易与宗主链快路径（`Waves 5, 7, 9–10, 16–20`）**
   - 修复 Paradox 原版 `ResourceCalc` 遗漏引用符号 `&` 导致的堆深拷贝 Bug；将 `O(S²)` `StateTradeSync` 升级为 `O(S)` 指针哈希集合同步；缓存分国 `RelCanTrade` 资格；以零堆分配栈链替换 `FindWarOverlord`/`FindAllyOverlord`；并为 `Tag`、`IsAtWarWith`、`State::GetResourceAmount/Export`、`BuildingHealthRatio`（零 `idiv`）与天气计算（零 `idiv`）部署零栈帧叶子快路径。

### 五、线程池调度、启动 I/O、压缩、渲染与内存池
9. **大小核线程池驯服、W^X 自旋桩与 Win11 后台解除降频（`Waves 0, 2`）**
   - 按 CPU 拓扑自动封顶超额普通/低优先级工作线程（`normal_worker_cap` / `low_worker_cap`），确保主线程独占 P-Core；将常规工作线程绑定 P-Core、低优先级线程绑定 E-Core；以有界短自旋 + `SwitchToThread` 替换 `CTask::Wait` 13,800 次 `PAUSE` 指数卡死；在 `CTaskManager::TryPopOrSleep` 启用 P-WCH v2.0 MESI 共享侦察退避；启用 Win11 `IGNORE_TIMER_RESOLUTION` 与进程优先级保护防止切后台掉速。
10. **5 速恒定 60 FPS 前台平滑渲染调度与并行渲染键排序**
    - 加载期与 5 速运行期无条件跳过 D3D11 垂直同步阻塞等待；前台 5 速采用**恒定 60 FPS 上限**（`fg_speed5_render_ms = 16`、`fg_idle_grace_ms = 0`——彻底消除“停手掉帧”割裂感，仅剪除 >60 FPS 冗余重绘并保持键鼠 `0 ms` 瞬时响应）；切后台/最小化仍自动降频至约 3 FPS（`bg_render_interval_ms = 350`）；同步部署 4 路 SSE2 无分支视锥剔除与 `O(N)` 基数排序 + 并行渲染键排序。
11. **`zlib-ng v2.2.4` 压缩桥、64 分片启动 VFS、着色器/纹理缓存、自适应 `PHYSFS_setBuffer` 与并行预取**
    - 将 HOI4 原版标量 `zlib`（`inflate*` / `deflate*` / `crc32` / `adler32`）无缝桥接至 SIMD `zlib-ng v2.2.4`（存读档与联机压缩提速 3–6×，100% 比特精确），并以 4 路 ILP 重写 `MurmurHash3` 与 RFC-1321 `MD5::transform`。
    - 启动期启用 **64 分片分段锁 `PhysfsVfsCache`**（`GetFileAttributesExW` 缓存、`CreateFileW` 祖先目录负剪枝、`FindFirstFileW` → `FindFirstFileExW(LARGE_FETCH)` 升级）、读写锁 `GetOrLoadShader` 查表缓存、64 分片缺失纹理负缓存、0-RVA `D3DCOMPILER_47.dll!D3DCompile` DXBC 着色器磁盘缓存、只读 `PHYSFS_setBuffer` 按文件实际大小裁剪，以及按播放集哈希索引的多线程 OS 页缓存预热（首个 `CHourlyTick` 自动回收到 0 MB）。
12. **异步原子存档落盘（`AsyncSaveSpool`）与 100% 原版兼容联机传输加速**
    - 将本地 `save games/*.hoi4` / `*.tmp` 磁盘写入卸载至后台异步临时文件 + `FlushFileBuffers` + `MoveFileExW` 原子落盘队列，全链路 PhysFS 与 Win32 文件 API 一致性屏障保护（联机热加入自动旁路）。
    - 严格保留 **16 KB 分片尺寸不变**以保证 **100% 原版客户端协议兼容**（仅房主安装即可与未装插件的客户端无缝联机）：将 `CSendFileTransfer` 原版硬编码的 8 块（`128 KB`）在途窗口扩展为 AIMD 自适应 **32 → 48 块（`512–768 KB`，6× 带宽延迟积）**，在 `OnChunkReceived` 收到 ACK 时零帧延迟立即补发，配合 Steam P2P 背压检测与卡死超时重传恢复。
13. **主线程卡顿、2D GUI 树、加锁指针移除与工作线程清扫 + 三相 `SessionLifecycleBus`**
    - 以无对齐要求的 SSE2 扫描向量化 `Delete2DObject`、`CPdxArray<void*>::RemoveAll` 与 `LockedSwapRemovePtr`；将递归 `Update2DTreeTransform` 改写为带预取的迭代栈遍历；内联 `IsAnyCountryWithRelState2` 与 `GetProvEdgeTarget`，融合 `FindSortedEntry12` 64 位二分查找，并接入 `SessionLifecycleBus` 实现跨档重载缓存安全隔离。
14. **无锁微软 `mimalloc v2.1.9` 内存池护盾**
    - 将 `hoi4.exe` 的 4 个 CRT 堆 IAT 入口无锁路由至微软 `mimalloc v2.1.9`，配合 `ntdll!Rtl*Heap` 跨 DLL 释放护盾，彻底消除小对象堆锁风暴。

---

## 安装与使用

### 环境要求
- **《钢铁雄心 4》（Hearts of Iron IV）Steam `v1.17.4.1`（Windows x64 / Steam Proton）**，并通过 **100% 0-RVA 语义解析**自动兼容后续 x64 小版本更新（若遇不兼容版本导致核心校验未通过，插件会安全静默退出、不改动任何内存）。

### 部署步骤
1. 从 [`release/`](release/) 或 GitHub Release 获取 `hoi4_perf_accel.dll`、`hoi4_perf_accel.ini` 以及（如需要）`version.dll`。
2. 按游戏目录现状二选一放入 `<HOI4 游戏根目录>`（含 `hoi4.exe` 的目录）：
   - **根目录已有第三方 `version.dll` 引导器**（如双字节汉化补丁或其他插件加载器）：**请务必保留原有 `version.dll`，切勿覆盖**，仅将 `plugins\hoi4_perf_accel.dll` 和 `plugins\hoi4_perf_accel.ini` 复制进 `<HOI4 游戏根目录>\plugins\`。
   - **根目录没有 `version.dll`（纯净原版）**：将开源透明代理 `version.dll` 与 `plugins\` 文件夹一并解压至 `<HOI4 游戏根目录>`。

   最终目录结构：
   ```text
   <HOI4 游戏根目录>/
   ├── hoi4.exe
   ├── version.dll                 （开源代理加载器，或你原有的汉化补丁 version.dll）
   └── plugins/
       ├── hoi4_perf_accel.dll
       └── hoi4_perf_accel.ini
   ```
3. 正常启动游戏。诊断日志输出在 `plugins\hoi4_perf_accel.log`；如需记录逐日/逐小时基准报告（`hoi4_perf_accel_summary.txt`、`hoi4_perf_accel_days.csv`），将 `plugins\hoi4_perf_accel.ini` 中的 `log_bench` 设为 `1` 即可。

### Linux / Steam Deck（通过 Steam Proton 运行）
1. 在 Steam 中打开 HOI4 **属性 → 兼容性**，强制启用 **Proton**（运行 Windows x64 版 `hoi4.exe`），将 `version.dll` 与 `plugins/` 放入游戏根目录。
2. 在 **属性 → 通用 → 启动选项** 中添加：
   ```bash
   WINEDLLOVERRIDES="version=n,b" %command%
   ```
3. 启动游戏后检查 `plugins/hoi4_perf_accel.log` 确认钩子正常初始化。
4. **若在 Wine/Proton 下启动闪退**：将 `plugins/hoi4_perf_accel.ini` 中的 `mimalloc_slab` 设为 `0`，关闭 Windows 专属 `ntdll` `mimalloc` 堆护盾，其余全部加速模块照常生效。

---

## 从源码编译

需要 Windows x64 环境、**Visual Studio 2019 / 2022 / 2026 C++ 工具链（MSVC x64）** 与 **CMake**（`src\build.bat` 优先使用 `Ninja`，自动回退至 `NMake Makefiles`）：

```bat
git clone --recursive https://github.com/nsYW/HOI4-Perf-Accelerator.git
cd HOI4-Perf-Accelerator\src
build.bat
```

编译产物输出至 `src\build\hoi4_perf_accel.dll` 与 `src\build\test_hoi4_offline.exe`。

---

## 正确性与安全性验证

- **离线单测与 0-RVA 解析验证套件（`test_hoi4_offline.exe`）**：
  ```bat
  src\build\test_hoi4_offline.exe "C:\Path\To\Hearts of Iron IV\hoi4.exe"
  ```
  校验 `mimalloc v2.1.9` 内存池与 `ntdll` 入口、`FrameGovernorCore` 5 速与 `0 ms` 输入唤醒不变量、全 Wave 0-RVA 语义解析、结构体偏移布局审计，以及定点数、`FixedSqrt`、4 叉堆、Robin-Hood 表、SSE2/AVX2 核、自适应 PhysFS 缓冲裁剪、`SessionLifecycleBus` 与 Wave 20–27 模拟例程的比特精确单测。
- **Win7 SP1 x64 静态导入表门禁（`tools/audit_pe_imports.py`）**：
  ```bat
  python tools\audit_pe_imports.py
  ```
  验证构建产物 **0 个 Win8+/Win10+ 静态导入**（`hoi4_perf_accel.dll` 实测 `3 DLLs, 161 imports, 0 Win8+ static imports`）。
- **x64 对齐 SIMD 访存门禁（`tools/audit_simd_alignment.py`）**：
  ```bat
  python tools\audit_simd_alignment.py
  ```
  基于 Capstone x64 全量反汇编全部 `1,618` 个 `.pdata` 函数，验证 **0 条真实非栈对齐 SIMD（`movaps`/`movapd`/`movdqa`/`vmov*`）访存指令**。
- **A/B 存档一致性校验与五大 Mod 实机认证**：通过 OFF vs ON 跨月二进制存档守恒比对（校验和 100% 一致、0 结构/数值损坏、符号偏差 <0.1%），以及原版 1941、千禧黎明、潜龙腾渊、黑冰（6.17 年二战巴巴罗萨）与旧世界蓝调（100% 独立地图）全线 **0 崩溃** 实机认证。

---

## 说明与协议

- 本项目面向单人游戏性能优化；联机场景请事先征得房主及其他玩家同意。
- 本仓库 HOI4 薄层源码基于 [MIT License](LICENSE) 开源；底层链接的四个核心引擎 SDK 仓（[`algo_core`](https://github.com/nsYW/algo_core)、[`sig_engine`](https://github.com/nsYW/sig_engine)、[`engine_core`](https://github.com/nsYW/engine_core)、[`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)）采用 GPL-3.0（与其静态链接分发的编译产物遵循 GPL-3.0），内嵌的第三方开源库遵循各自原许可协议：
  - [Microsoft mimalloc v2.1.9](src/third_party/mimalloc/LICENSE)（MIT License）
  - [zlib-ng v2.2.4](src/third_party/zlib-ng/LICENSE.md)（zlib License）
  - [libdeflate v1.23](src/third_party/libdeflate/COPYING)（MIT License）
