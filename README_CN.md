# HOI4 性能加速插件 `v1.2.5`（`1.20.1+ / 1.20.2.1+ x64`）

[English](README.md) | **简体中文**

[![在线编译状态](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/build.yml/badge.svg)](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/build.yml)
[![CodeQL](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/codeql.yml/badge.svg)](https://github.com/nsYW/HOI4-Perf-Accelerator/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/nsYW/HOI4-Perf-Accelerator/badge)](https://scorecard.dev/viewer/?uri=github.com/nsYW/HOI4-Perf-Accelerator)
[![支持版本](https://img.shields.io/badge/HOI4-Steam%201.20.1%2B%20(0--RVA)-blue)](#安装与使用)
[![结果精度](https://img.shields.io/badge/计算语义-100%25%20比特精确-brightgreen)](#正确性与安全性验证)
[![开源协议](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

<p align="center">
  <img src="docs/thumbnail.png" alt="HOI4 性能加速插件" width="420">
</p>

<p align="center">
  <b>P 社克劳塞维茨引擎全系加速插件：</b>
  &nbsp;<a href="https://github.com/nsYW/EU4-Perf-Accelerator"><b>EU4</b>（最高 4.70×）</a> &nbsp;|&nbsp;
  <b>HOI4</b>（最高 2.08×） &nbsp;|&nbsp;
  <a href="https://github.com/nsYW/Stellaris-Perf-Accelerator"><b>Stellaris</b>（最高 4.29×）</a>
</p>

面向 **《钢铁雄心 4》`1.20.1+`（Windows x64 / Steam Proton — 100% 纯 0-RVA 语义动态解析，自动兼容 Steam 当前及后续 x64 版本）** 的原生 C++20 性能优化插件。

本项目与 [`EU4-Perf-Accelerator`](https://github.com/nsYW/EU4-Perf-Accelerator) 共用同一套四大 C++20 核心引擎 SDK（`algo_core`、`engine_core`、`sig_engine`、`clausewitz_kit`），针对 Clausewitz 引擎及超大型魔改 Mod（如 **新秩序 / TNO**、**烈焰升腾 / The Fire Rises**、**千禧黎明 / Millennium Dawn**、**黑冰 / BlackICE**、**旧世蓝调 / Old World Blues** 与 **原版**）中的核心算法、线程调度、脚本求值、补给/寻路、和会重建、渲染耦合、启动 I/O、异步存档、压缩、内存分配与联机传档瓶颈进行底层重写，并严守以下约束：
- 不修改任何游戏本体或 Mod 的 `.txt` 脚本文件；
- 不跳过每小时/每日模拟步、不削减 AI 评估逻辑、不改动存档格式与联机校验码；
- 保持 **100% 确定性比特精确计算**，已通过跨月双存档（插件关 vs 插件开）全量二进制守恒审计（**校验和 100% 一致、0 结构/数值损坏、核心子系统 `0.00%` 偏差**）与五大重型 Mod 实机认证，全线 **0 崩溃**。

### 权限与安全边界一览

| 维度 | 实际行为 |
|---|---|
| **作用范围** | 仅在 `hoi4.exe` 进程内优化模拟与内存热点；仅向游戏目录 `plugins\` 读写配置与日志。 |
| **联网与遥测** | **完全没有（CI 强制检验 0 个网络/命令行/凭证 DLL 导入）**，100% 纯离线运行。 |
| **系统与 Steam/DRM** | **完全不碰。** 零开机自启、零系统目录写入、绝不触碰 Steam DRM 或 DLC 校验。 |
| **公开可验证** | 全部官方包由 GitHub Actions 云端直出，附 **SLSA 溯源证明**、**CodeQL**、**OpenSSF Scorecard** 与公开 `SECURITY_AUDIT.md`；也支持保留你已信任的 `version.dll` 或[自行从源码编译](#从源码编译)。 |

---

## 实测认证矩阵（`v1.2.0`）

以下数据均为五大重型 Mod 在 5 速无干预下**独立运行 365 天纯原版（OFF，关闭全部加速）vs `v1.2.0` 加速（ON）双跑实测对照**，通过 `CHourlyTick` 入口 `QueryPerformanceCounter` 逐日精确采集，零游戏/Mod 文件修改，**全系 5 个 Mod 均为 0 崩溃**：

| 版本 / Mod | 全年 365 天总耗时（OFF → ON） | 单日中位墙钟（OFF → ON） | 提速比 | 关键节点表现 |
|---|---:|---:|---:|---|
| **新秩序（TNO，`2438003901`）** | `341.6s → 164.3s`（**省 `177.3s`**） | `883 → 374 ms`（**`-57.6%`**） | **`2.08×`**（中位 `2.36×`） | **启动耗时**：`69.5s → 34.8s`（**`2.00×`**）<br>**`689` 公式 + `22K` 触发器 JIT**；0 崩溃 |
| **烈焰升腾（TFR，`3350890356`）** | `206.8s → 120.8s`（**省 `86.1s`**） | `554 → 295 ms`（**`-46.7%`**） | **`1.71×`**（中位 `1.88×`） | **启动耗时**：`48.1s → 38.4s`（**`1.25×`**，`17.0 GB/s` 预热，省 `35.4 GB` 抖动）<br>**`354` 公式 + `9,340` 触发器 JIT**；**`7,893 万` J-ZMC 命中**；**0 崩溃** |
| **旧世蓝调（Old World Blues）** | `199.9s → 125.6s`（**省 `74.3s`**） | `538 → 321 ms`（**`-40.2%`**） | **`1.59×`**（中位 `1.67×`） | 100% 独立地图；**最大单小时**：`203 → 172 ms`<br>**`691` 公式 + `4,060` 触发器 JIT**；**`>= 500 ms` 卡顿归零** |
| **千禧黎明（Millennium Dawn）** | `325.1s → 187.3s`（**省 `137.8s`**） | `830 → 477 ms`（**`-42.6%`**） | **`1.74×`**（中位 `1.74×`） | **启动耗时**：`74.3s → 40.4s`（**`1.84×`**，省 **`51.1 GB`** 缓冲抖动）<br>**`4,330 万` J-ZMC 命中**；**0 崩溃** |
| **黑冰（BlackICE，首年 + 6.17 年）** | `173.5s → 115.8s`（首年省 **`57.7s`**） | `465 → 301 ms`（首年 **`-35.2%`**） | **`1.50×`**（中位 `1.54×`） | **启动耗时**：`71.6s → 32.1s`（**`2.23×`**，省 `31.9 GB` 缓冲抖动）<br>**6.17 年长跑**（`2,252 天`，均速 **`2.58 天/秒`**，**60 天 A/B 双存档审计通过**） |

<details>
<summary>测试口径说明</summary>

- 全部 5 个 Mod 均在同机 5 速无干预下分别独立跑满 **365 天（`8,760 小时`）**：**纯原版 OFF 基线**（关闭全部模拟加速钩子、内存池、VFS/预热、线程调度与帧率控制，仅保留 `CHourlyTick` 零开销 QPC 计时秒表）与 **`v1.2.0` 加速 ON 对照**，零游戏/Mod 文件修改，**0 崩溃**；
- 全部加速运行均在 `hoi4.exe`（`1.20.1+ / 1.20.2+`）上以 **100% 纯 0-RVA 语义动态解析** + **`263/263` 规范化函数体契约自动休眠守卫**运行，达成 **0 失步**。

</details>

### 五大 Mod 独立双跑总览与全年逐日曲线

![五大 Mod 独立双跑性能总览](docs/charts/zh/04_five_mods_summary_bars.png)

![五大 Mod 独立双跑全年逐日耗时曲线](docs/charts/zh/03_five_mods_daily_curves.png)

### 新秩序（TNO）全年省时对比与黑冰纯原版对照 + 6.17 年二战长跑

![新秩序 TNO 全年性能实测对比](docs/charts/zh/01_tno_1yr_progression.png)

![黑冰 BlackICE 纯原版对照与 6.17 年二战长跑](docs/charts/zh/02_blackice_6yr_barbarossa.png)

### 启动 I/O 加速与原版兼容联机传输吞吐

![启动 I/O 加速与联机传输吞吐](docs/charts/zh/05_startup_io_and_mp_window.png)

---

## 全部核心优化清单（`v1.2.5`）

每项优化均针对实测剖析确认的 `hoi4.exe` 引擎瓶颈，严格保证 **100% 比特精确**。

### 一、原生 C++ 模拟、补给、寻路与 AI 热点
1. **P-WCH 补给 Dijkstra 见证缓存、保留同分候选的二叉堆、海军散射差分与零抖动补给缓冲池**
   - **Paradox 局限**：补给系统每日 24 小时反复重跑全图 Dijkstra、26 KB 海域 `memset` 与 5,000 海省散射、临时 `RobinHoodMap24` 堆分配（约 `30 GB`）以及 `CSupplySparseMap` 拆建抖动（`150 GB+`）；陆/海/铁路/地区寻路依赖标量二叉堆与 `330–528 KB` 标量归零。
   - **改进**：部署 **P-WCH** 按国补给 Dijkstra 最小见证缓存（含 128-bit 铁路图内容哈希与布局稳定时的精确 `RH24`/`RH12` 槽位回放）、**P-WCH** `UpdateNavalSupplyZones` 输出差分跳散射、TLS `FlatGenMemo` 取代 `SupplyNonLocalRoute`/`SupplyMemoLookup` 堆表、**S-FOLD** 补给站摩托化外提与预留、`CSupplySparseMap` 容量保留池、16B 堆项与独立候选快照、静态海域 CSR、零分配 TLS A\* 与 ERMS `rep stosb`。
2. **补给计分、摩托化系数、Robin-Hood 哈希表与 `CFixedPoint::Sqrt`**
   - **Paradox 局限**：每小时补给工作线程对摩托化数组做冗余双趟线性扫描、迭代累加补给分值、以完整栈帧频繁查 `RH24`/`RH160` 补给表，并反复计算相同定点数平方根。
   - **改进**：将 `GetSupplyMotorizationFactor` 融合为单趟 SSE2，以 `O(1)` 高斯闭式公式取代迭代循环，部署零压栈只读 Robin-Hood 探针与 1,024 槽无锁 TLS `CFixedPoint::Sqrt` 缓存，并将 `rep stosw` 升级为 ERMS `rep stosb`。
3. **区域重建与外交查询加速**
   - 用 SSE2 和哈希表加速省份登记、`CArea` 匹配与边界求交，外交关系查询保留二分查找和空表快返。
   - 默认按原版顺序重建敌区和战区。`[sim_accel] theatre_bundle = 1` 保留旧批处理供对照，可能改变战线和随机序列，联机请保持默认关闭（[#13](https://github.com/nsYW/HOI4-Perf-Accelerator/issues/13)）。
4. **战略空军、战线命令组、部队属性、装备库存与单位扫清**
   - **Paradox 局限**：`CStrategicAirManager` 与 `AirBaseUpdate` 存在严重缓存抖动；`COrder::GetRootGroup`/`GetParentGroup` 在 Release 下残留 $O(N^2)$ 调试断言与 16 核自旋读写锁争用；`AccumulateSubUnitStats` 标量逐项遍历 78 项稀疏属性；`CEquipmentStockpile` 与 `HasWarBetweenProvinces` 线性扫描。
   - **改进**：实施战略空军 S-FOLD 循环反转、BSR 融合 `AirBaseUpdate`、64 分片无锁 SeqLock `COrder::GetRootGroup`/`GetParentGroup` + SSE2 `COrderGroupList::FindOwnerOf`、78 项属性 4 路 SSE2 零块快跳、SSE2 `CEquipmentStockpile::IsAllZero`/`GetAmount`、稀疏集合 `O(1)` 交换删除及 SSE2 `HasWarBetweenProvinces`/`SubUnitMatchesList`。
5. **国家 / 地区 / 科研共享 / 资源 / 贸易与宗主链快路径**
   - **Paradox 局限**：`CTechnologySharing` 每日对全部阵营成员重跑完整科研状态判定，`ResourceCalc` 存在遗漏引用符号 `&` 导致的堆深拷贝 Bug，`StateTradeSync` 为 $O(S^2)$ 扫描，`FindWarOverlord`/`FindAllyOverlord` 每次调用都堆分配 `CPdxArray`，`BuildingHealthRatio` 与天气计算包含高延迟 `idiv` 循环。
   - **改进**：基于 12 项动态校验偏移内联 `CTechnologySharing` 已研成员计数，根除遗漏 `&` 深拷贝，将 `StateTradeSync` 升级为 `O(S)` 指针哈希集合同步，缓存 `RelCanTrade` 资格，以零堆分配栈链替换宗主数组，并为 `Tag`、`IsAtWarWith`、`State::GetResourceAmount/Export`、`BuildingHealthRatio` 与天气计算部署零 `idiv`/零栈帧叶子快路径。
6. **陆海军串行更新、AI 模板/脚本外交快路径、60 FPS 2D 界面树与大后期库存防崩护盾**
   - **Paradox 局限**：串行陆海军每小时更新在 `CReinforcementHandler::HourlyUpdate`、`CArmy::ApplyAttrition`（高频计数器 PRNG 与损耗计算）、`CNavalMission` 死侦测与 `CTaskForceComposition` 堆分配上耗费大量主线程周期；AI 模板角色评分与空脚本外交动作反复重复求值；`CGraphics::Render2dTree`、`DecisionCatAlert`、`CLocalisation::FindByHash` 与 `Update2DTreeTransform` 在 60 FPS 下形成显著 2D UI 开销；且大后期打开巨量装备库存界面（`18.7 万+` 控件）时 `CGui::CleanupDeletedGuiObjects` 存在原版空指针闪退。
   - **改进**：融合 `CReinforcementHandler::HourlyUpdate`（含零人力缺口快退与跨函数预取）与 `CArmy::ApplyAttrition`（零损耗计数器 PRNG 精确步进、延迟在训检查与内联玩家标签判定），为 `CNavalMission` 死侦测与 `CTaskForce` 天气修正部署 W^X 零开销微桩，将 `CTaskForceComposition` 改为零堆分配栈上运算；实施 AI 角色权重懒外提与脚本外交空触发器快返；将 `CGraphics::Render2dTree` 与 `Update2DTreeTransform` 改写为单趟迭代栈遍历，配合持久 `DecisionCatBucket` 增量桶索引、无锁 `O(1)` `CLocalisation::FindByHash` 哈希表、三处 SSE2 指针移除与重入安全 `CGui::CleanupDeletedGuiObjects` 防崩护盾。

### 二、脚本引擎、x64 JIT、修正、Effect 与触发器加速
7. **Layer-2 W^X x86-64 触发器/公式 JIT、K-SWI 标志索引、SSE2 民族精神扫描与 S-FOLD 离岸贸易折叠**
   - **Paradox 局限**：深层嵌套的 `CScriptedValueFormula::Evaluate`、布尔与脚本触发器 AST、`CFlagContainer::Find`、`CHasIdeaTrigger`、`CAddOffsiteBuildingEffect` 触发的级联 `UpdateCountryTrade` 及动态变量名拼接产生密集虚分发与临时堆抖动。
   - **改进**：在严格双映射 `PAGE_EXECUTE_READ` 页上部署 **65,536 槽（4 路组相联）** Layer-2 触发器 JIT，支持 `v[2]`/`v[3]` 消除、`CCountry*` 外提、嵌套与 `CScriptedTrigger` 展平及 8 类只读叶子触发器内联（动态 `tag_to_idx` 运行期解析）；引入 **K-SWI** 线程本地标志哈希索引、基线 SSE2 静态民族精神扫描、SEH 安全 **S-FOLD** 离岸建筑贸易更新折叠，以及全栈零堆分配的 `GetOrCreateVariable`/`ClearVariable`/`Evaluate`（含 `?default` 与特殊 token）。
8. **J-ZMC 8,192-ID 修正影子、无提示 `AddToModifier`、L1D 贸易预过滤、`O(1)` 哈希字符串索引与无锁 SeqLock `GetTokenString`**
   - **Paradox 局限**：`CModifier::GetValue` 存在分支误预测与冷内存访存，`CDynamicModifierContainer::AddToModifier` 在无提示输出时仍构造本地化文本与临时 `CModifier`，`TradeEligibleScan` 反复随机访存冷关系对象，`CVariableMap` 逐字节哈希比对，`GetTokenString` 读写锁争用严重，且 23 份 `FindByHashedStr` 克隆线性扫描。
   - **改进**：为 `CCountry+0x5B8` 发布带顺序锁保护的 **J-ZMC 8,192-ID** 修正位图影子（单局命中 `4,330 万+` 次）并叠加全域零压栈范围拒绝、4 路 SSE2 小修正扫描与单 `cmovb` 下界二分；在无提示 `AddToModifier` 中跳过本地化与临时 `CModifier` 构造；在 `TradeEligibleScan` 中引入 L1D 优先的对端贸易影响力过滤与规范数组消除；在 `CPdxStringHashMap::Find` 引入 64 槽纯 Hash61 TLS 缓存；部署展开 FNV-1a + SWAR `CVariableMap`、SeqLock `GetTokenString` 与全 23 份 `FindByHashedStr` 的 `TlsHashedStrIndex`。

### 三、多核调度、内存、启动 I/O、异步存档、渲染与联机传档
9. **大小核线程池驯服、`WAITPKG` 屏障、无锁工作窃取 Fast-Pop 与 15 处异构 $Q \parallel C_{\max}$ 双端 LPT `ParallelFor`**
   - **Paradox 局限**：超额工作线程在大小核 CPU 上饿死主线程，大国长尾拖慢多处 `ParallelFor` 屏障，`CTask::Wait` / `DoAIHourlyUpdates` 自旋白耗周期，`CTaskManager::TryPopOrSleep` 在 `lock xadd [lane+0x80]` 引发缓存行乒乓，Win11 后台 EcoQoS 降频。
   - **改进**：按拓扑封顶并绑定 P/E 核；将 **双端 LPT `ParallelFor`**（`DualEndLptDispatcher<4096, 9, 8192>`，`.bss` 零初始化布局）扩展至 **15 处核心并行屏障**（含 `AIUpdate`、`AIUpdate v[3]`、`CountryHourly`、`CountryDaily`、`CountryDaily2`、`ActiveCountries`、`TradePhase2` 及 8 处补给并行阶段），接入真实 OS P/E 核拓扑算力权重（`SetHeteroConfig`）、基于速度归一化 EWMA 的 **Cantelli 单边不等式 + MAD 无分布假设尾延迟护栏**、可选 `StaticShadowSteal` 静态切分窃取与 lambda ABI 自动识别；在 `CTask::Wait` 与 `DoAIHourlyUpdates` 启用运行期探测的 **P-WCH v2.0 `WAITPKG`（`UMONITOR`/`UMWAIT`）**，在 `TryPopOrSleep` 部署无锁 `LocalQ`/`GlobalQ` Fast-Pop 与活动驱动自旋保持，并启用 Win11 `IGNORE_TIMER_RESOLUTION`。
10. **64 分片启动 VFS、着色器/纹理缓存、自适应 `PHYSFS_setBuffer` 与并行预取**
    - **Paradox 局限**：大型 Mod 启动狂发 `150–200 万+`次加锁文件存在性探测、16 个工作线程在 `CGraphics::GetOrLoadShader` 互斥锁上严重拥堵、重复编译 DX11 着色器、反复分配总计约 `38 GB` 的 `1 MB` 超大读缓冲区，并串行读取冷文件。
    - **改进**：部署 64 分片分段锁 `PhysfsVfsCache`（`GetFileAttributesExW` 缓存、`CreateFileW` 祖先目录负剪枝、`FindFirstFileW → FindFirstFileExW(LARGE_FETCH)` 升级）、读写锁着色器查表缓存（`19–34.8 万`次命中）、64 分片缺失纹理负缓存、`D3DCOMPILER_47.dll!D3DCompile` DXBC 磁盘缓存、按文件实际大小裁剪 `PHYSFS_setBuffer`，以及按播放集索引的 8 线程 OS 页缓存预热（`90.3 ms` 预热 `1.54 GB` = **`17.0 GB/s`**），进游戏首 Tick 自动回收到 `0 MB` 内存。
11. **`zlib-ng v2.2.4` 压缩无缝桥接与高速哈希**
    - **Paradox 局限**：HOI4 内置旧版单线程标量 `zlib 1.2.8` 处理存读档、联机压缩与贴图解压。
    - **改进**：将 `deflate*`、`inflate*`（含 `inflateReset`）、`crc32` 与 `adler32` 无缝桥接至 SIMD `zlib-ng v2.2.4`（提速 3–6×，100% 比特精确），并以 4 路 ILP 重写 `MurmurHash3_stream` 与 RFC-1321 `MD5::transform`。
12. **零卡顿异步原子存档落盘（`AsyncSaveSpool`）**
    - **Paradox 局限**：自动存档与手动存档在主线程同步阻塞等待磁盘写入与操作系统刷盘。
    - **改进**：拦截本地 `save games/*.hoi4` / `*.tmp` 的 PhysFS 写入链路（自动识别 `doOpenWrite` 尾跳转并覆盖全套读/写/定位/关闭接口），卸载至后台异步临时文件 + `FlushFileBuffers` + `MoveFileExW` 原子落盘，并受全套 PhysFS 与 Win32 一致性屏障保护（联机传档自动旁路）。
13. **IMC-PI / $C^2$ 最小加加速度 5 速恒定 60 FPS 前台渲染、`ScriptedGUI` 锁步节流与并行渲染键排序**
    - **Paradox 局限**：垂直同步阻塞拖慢 5 速推进，`CScriptedWindowManager::Update` 每帧高频重算大型 Mod 的自定义脚本界面触发器；同时 `MapGraph::FrustumCullRange` 与 `SortRenderKeys16` 消耗大量主线程与工作线程时间。
    - **改进**：加载期与 5 速运行期无条件跳过 VSync 阻塞等待，基于升级后的 **IMC-PI + $C^2$ Minimum-Jerk + 40 字节 $P^2$ `p95`** `FrameGovernorCore` 维持前台 5 速**恒定 60 FPS 上限**（`fg_speed5_render_ms = 16`、`fg_idle_grace_ms = 200`，键鼠 `0 ms` 瞬时响应），将纯 UI 的 `CScriptedWindowManager::Update` 与视觉帧 1:1 锁步节流（`100 ms` 硬刷新上限 + 原生脏标记无损补刷），切后台窗口降频至约 3 FPS；同步部署 4 路 SSE2 视锥剔除与 `O(N)` 基数 + 并行渲染键排序。
14. **100% 原版客户端兼容联机传档加速**
    - **Paradox 局限**：HOI4 的 `CSendFileTransfer` 将在途窗口硬编码为 `8` 块（`128 KB`，`200 ms` 延迟下带宽封顶约 `640 KB/s`），每块刷屏写日志，收到 ACK 后不立即补发而空等下一帧，且丢包卡死无超时重传。
    - **改进**：严格保持 **16 KB 分片不变**以保证 **100% 原版客户端协议兼容**（仅房主安装即可与未装插件的玩家无缝联机），将在途窗口扩展为 AIMD 自适应 **32 → 48 块（`512–768 KB`，6× BDP）**，在 `OnChunkReceived` 收到 ACK 后零帧延迟立即补发，遇 Steam P2P 背压自动退避，并在卡死超时时自动将缺失块重新压栈重传。
15. **无锁微软 `mimalloc v2.1.9` 内存池护盾**
    - **Paradox 局限**：高频脚本、触发器与解析器堆分配在 Windows CRT 全局堆锁上产生严重争用。
    - **改进**：将 `hoi4.exe` 的 4 个 CRT 堆 IAT 入口无锁路由至微软 `mimalloc v2.1.9`，配合 `ntdll!Rtl*Heap` 跨 DLL 释放护盾。

### 四、跨版本 0-RVA 特征码、钩子安全与老系统兼容
16. **100% 纯 0-RVA 动态语义特征码引擎（冷扫提速 20.8×）+ PE 头热缓存**
    - **Paradox 局限**：硬编码函数偏移在游戏小版本更新时立刻失效，传统冷特征码全盘扫描在首次启动时也会造成数秒级卡顿。
    - **改进**：基于单趟 **`BuildUnifiedCodeIndex` + 熵最小化 2-byte 稀缺锚点批量并行 `ParallelRawAobCache` + `CallGraphCSR`** 语义/COMDAT 锚点动态求解全部 **298 条热钩子**（`0` 条 Abs-14）与 `24` 项动态结构体偏移（`6/6` 核心布局审计 + `12` 项科研共享 + `6` 项外交权限偏移，单子系统 fail-closed 安全降级），将无缓存冷启动 0-RVA 解析耗时从 **`3,968.7 ms` 压至 `191.1 ms`（20.8×）**，并按 PE 时间戳与镜像大小写入热磁盘缓存（次启动 `~1.9 ms` 秒开）。
17. **W^X Near-5 跳板池、`SessionLifecycleBus` 与 Win7 SP1 x64 纯净架构**
    - **Paradox 局限**：粗暴内联钩子残留可写可执行页、跨档重载残留旧局缓存，或因误混对齐 SIMD / Win8+ 导入导致老 CPU 与 Win7 闪退。
    - **改进**：单事务原子挂载全部钩子并立刻将跳板内存封锁为 `PAGE_EXECUTE_READ`（W^X），通过 `SessionLifecycleBus` 在跨档重载时安全重置只读缓存，全库严格保障 **0 条真实非栈对齐 SIMD 访存** 与 **0 个 Win8+ 静态导入**。

---

## 安装与使用

### 环境要求
- **《钢铁雄心 4》（Hearts of Iron IV）Steam `1.20.1+`（Windows x64 / Steam Proton）** — 并通过 **100% 0-RVA 语义解析**自动兼容后续 x64 版本更新（若遇不兼容构建导致核心校验未通过，插件会安全静默退出、不修改任何内存）。

### 部署步骤
1. 从最新 [GitHub Releases](https://github.com/nsYW/HOI4-Perf-Accelerator/releases) 下载 `HOI4-Perf-Accelerator-win64.zip`。
2. 按游戏环境二选一解压至 `<HOI4 游戏根目录>`（含 `hoi4.exe` 的目录）：
   - **未装过插件引导器（根目录无 `version.dll`）**：将 `version.dll` 与 `plugins\` 文件夹一起解压到 `<HOI4 游戏根目录>`。内置的 `version.dll` 为极简开源透明代理加载器，无损转发系统 `System32\version.dll` 的 17 个导出接口，且仅在宿主为 `hoi4.exe` 时加载 `plugins\*.dll`。
   - **已装第三方插件引导器（根目录已有 `version.dll`）**：**保留原有 `version.dll` 不要覆盖**，仅将 `plugins\hoi4_perf_accel.dll` 和 `plugins\hoi4_perf_accel.ini` 复制进 `<HOI4 游戏根目录>\plugins\`。

   最终目录结构：
   ```text
   <HOI4 游戏根目录>/
   ├── hoi4.exe
   ├── version.dll                 （本包内置开源加载器，或你原有的第三方插件引导器）
   └── plugins/
       ├── hoi4_perf_accel.dll
       └── hoi4_perf_accel.ini
   ```
3. 正常启动游戏。运行日志输出在 `plugins\hoi4_perf_accel.log`；如需记录逐日/逐小时基准报告（`hoi4_perf_accel_summary.txt`、`hoi4_perf_accel_days.csv`），将 `plugins\hoi4_perf_accel.ini` 中的 `log_bench` 设为 `1`。
4. **若 Windows 下 `plugins\` 未生成 `.log`（插件未加载）**：右键 `hoi4.exe` → **属性 → 兼容性**，**取消勾选「禁用全屏优化」**（以及兼容模式选项）。开启兼容性选项会触发 Windows 加载 `System32\AcGenral.dll`，该系统库会抢先导入 `System32\version.dll`，导致游戏根目录的代理 `version.dll` 被跳过。

### Linux / Steam Deck（通过 Steam Proton 运行）
1. 在 Steam 中打开 HOI4 **属性 → 兼容性**，强制启用 **Proton**（运行 Windows x64 版 `hoi4.exe`），将 `version.dll` 与 `plugins/` 放入游戏根目录。
2. 在 **属性 → 通用 → 启动选项** 中添加：
   ```bash
   WINEDLLOVERRIDES="version=n,b" %command%
   ```
3. 启动游戏后查看 `plugins/hoi4_perf_accel.log` 确认插件已正常挂载。
4. **若在 Wine/Proton 下启动闪退**：将 `plugins/hoi4_perf_accel.ini` 中的 `mimalloc_slab` 设为 `0` 关闭 Windows 专属 `ntdll` `mimalloc` 堆护盾，其余全部加速模块照常生效。

---

## 从源码编译

需要 Windows x64 环境、**Visual Studio 2019 / 2022 / 2026 C++ 工具链（MSVC x64）** 与 **CMake**（`src\build.bat` 优先使用 `Ninja`，自动回退至 `NMake Makefiles`）：

```bat
git clone --recursive https://github.com/nsYW/HOI4-Perf-Accelerator.git
cd HOI4-Perf-Accelerator\src
build.bat
```

运行离线验证套件：
```bat
src\build\test_hoi4_offline.exe "C:\Path\To\Hearts of Iron IV\hoi4.exe"
```

---

## 正确性与安全性验证

- **A/B 双存档全量一致性审计（纯原版 OFF vs 加速 ON）**：
  - *黑冰（BlackICE）*（60 天 `HOI4bin`，`26.0 MB`，`646 万` Token，`96,650+` 独立符号，全部 34 个顶层块）：**校验和 100% 一致（`4b62`）**、**游戏种子与 RNG 状态 100% 一致（`519679` / `10961` / `22`）**、**0 结构/数值损坏或 NaN**、**22/34 个顶层块 SHA-256 逐比特一致**、**28/34 个顶层块字节长度完全一致**，人物（`+0.0029%`）、省份（`+0.0042%`）、地区（`+0.0116%`）、国家（`-0.0456%`）核心块字节偏差均 `< 0.05%`。
- **五大重型 Mod 实机认证（0 崩溃）**：
  - 覆盖 **新秩序（TNO，1962 全年实测）**、**烈焰升腾（TFR，`v1.1.3` 365 天实机纯关/开对照）**、**千禧黎明**、**黑冰（6.17 年二战巴巴罗萨）** 与 **旧世蓝调（100% 独立地图）**，全线 **0 崩溃**，保持 **100% 比特精确联机确定性**。
- **3 道自动化离线与二进制门禁（100% 绿灯）**：
  - `test_hoi4_offline.exe`：校验 `mimalloc v2.1.9` 内存池、`FrameGovernorCore` 不变量、64 分片 `PhysfsVfsCache` 负缓存与祖先剪枝、`AsyncSaveSpool` 路径白名单、`MpTransfer` AIMD/背压/超时重传状态机、全部 **245 项** 0-RVA 语义目标（`298` 条 Near-5 热钩子 + `4` 处 ERMS + `3` 处 W^X 微桩 + `6/6` 核心、`12` 项科研共享与 `6` 项外交权限结构体偏移审计）、冷扫描（`191 ms`，20.8×）与热磁盘缓存往返（`1.9 ms` 100% 位一致）及全套定点数/SIMD/模拟/异构 LPT/Cantelli MAD/陆海 AI/渲染/崩裂/大后期单测；
  - `tools/audit_pe_imports.py`：验证构建产物 **0 个 Win8+/Win10+ 静态导入**（`hoi4_perf_accel.dll` 实测 `3 DLLs, 163 imports, 0 Win8+ static imports`）；
  - `tools/audit_simd_alignment.py`：静态校验全部 `2,209` 个 `.pdata` 函数的 x64 指令编码，验证 **0 条真实非栈对齐 SIMD（`movaps`/`movapd`/`movdqa`/`vmov*`）访存指令**。

---

## 公开安全审计与代码签名

- **100% 开源云端构建 + 密码学验真**：所有官方 Release 均由 GitHub Actions 托管服务器直接从公开源码自动编译打包，附带 **Sigstore / SLSA 构建溯源证明** 与 **GitHub CodeQL** C++ 静态安全扫描。任何人都可用一行命令验证下载包未被篡改：
  ```bash
  gh attestation verify HOI4-Perf-Accelerator-win64.zip --owner nsYW
  ```
- **零联网 + 极简零 CRT 引导器门禁**：每次 CI 都会在 Actions 摘要页公开输出双 DLL 的完整静态导入表与 SHA-256（`tools/audit_pe_imports.py --check-no-network --check-loader-minimal`），强制保证 **0 个网络/命令行/凭证 DLL 导入**，且 `version.dll` 为仅 ~12 KB、只导入 `KERNEL32.dll` 的纯 Win32 零 CRT 代理。
- **开源代码签名**：由 [SignPath.io](https://signpath.io) 与 [SignPath Foundation](https://signpath.org) 提供免费开源代码签名。完整验证指南、签名策略与零遥测隐私声明见 [SECURITY.md](SECURITY.md) 与 [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)。

---

## 说明与协议

- 本项目面向单人游戏性能优化；联机场景请事先征得房主及其他玩家同意。
- 本仓库 HOI4 薄层源码基于 [MIT License](LICENSE) 开源；底层链接的四个核心引擎 SDK 仓（[`algo_core`](https://github.com/nsYW/algo_core)、[`sig_engine`](https://github.com/nsYW/sig_engine)、[`engine_core`](https://github.com/nsYW/engine_core)、[`clausewitz_kit`](https://github.com/nsYW/clausewitz_kit)）采用 GPL-3.0（与其静态链接分发的编译产物遵循 GPL-3.0），内嵌的第三方开源库遵循各自原许可协议：
  - [Microsoft mimalloc v2.1.9](src/third_party/mimalloc/LICENSE)（MIT License）
  - [zlib-ng v2.2.4](src/third_party/zlib-ng/LICENSE.md)（zlib License）
  - [libdeflate v1.23](src/third_party/libdeflate/COPYING)（MIT License）
