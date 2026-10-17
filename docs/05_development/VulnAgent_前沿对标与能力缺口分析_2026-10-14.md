# VulnAgent 前沿对标与能力缺口分析

日期：2026-10-14
方法：大范围检索 2024–2026 自主漏洞挖掘前沿系统（学术 + 工业），按能力维度建立矩阵，识别我方缺口，作为"对标升级"与"0day 升级"的需求来源。
约束：不使用外部付费模型（无 DeepSeek），所有能力以**确定性逻辑 + MockLLM**实现，且必须接入主循环（ResearchDriver/Orchestrator/统一 Adapter），不做零散脚本。

---

## 1. 对标系统清单

| 系统 | 类型 | 核心机制 | 公开效果 |
|---|---|---|---|
| **AIxCC Fuzzing Brain / V2**（Imperial） | CRS | LLM 多 Agent + 优先级矩阵 + 函数 core pool；MCP 工具 | 28 漏洞含 6 zero-day；V2 报告 36/40、29 个已修复 zero-day |
| **Team Atlanta / Mayhem**（AIxCC 冠军） | CRS | 高速 fuzz + 符号/补丁 + 自动补丁 | 29 漏洞 |
| **Shellphish ARTIPHISHELL** | CRS | fuzz + angr 符号执行 + 自动复核 | AIxCC 决赛 |
| **Fuzz4All** | 通用 fuzz | LLM 作通用输入生成/变异引擎，autoprompting 从文档提炼语法 | 多语言多协议缺陷 |
| **ChatAFL**（NDSS'24） | 协议 fuzz | LLM 提取机器可读语法、丰富初始消息序列、覆盖平台时生成达新状态消息 | 发现 AFLNet/NSFuzz 未发现的 zero-day |
| **MultiFuzz / StruFuzz / MSFuzz / ChatHTTPFuzz** | 协议 fuzz | dense retrieval 多 Agent、结构感知变异、AST 引导、Thompson 采样调度 | 状态/边覆盖提升 |
| **QSYM / Driller / Intriguing** | 混合执行 | 灰盒 fuzz + concolic 求解深度分支 | 覆盖深度分支 |
| **LeanSym / BSP / FDSE v2** | 混合执行 | 约束裁剪、不可解分支分裂、变量重要性/约束树 | 比 QSYM 多探索分支 |
| **AURORA**（USENIX Sec'20） | 崩溃根因 | 从一个崩溃输入生成邻近输入，trace 状态，产生区分根因的布尔谓词 | 25 个故障精确根因 |
| **Exniffer** | 可利用性 | 从 core dump/LBR 特征用 ML 分类可利用/不可利用 | 高准确率 |
| **Orion** | fuzz 工作流 | 代码库索引 + crash agent 区分 harness 自崩/目标漏洞 + 最小复现 | 工作流自动化 |
| **XBOW** | 自主攻防平台 | Coordinator 编排 + 专项 Agent + 并行 exploit path + 独立 validator 证可利用 | 持续验证、去幻觉误报 |
| **AGENTFLOW** | harness 合成 | typed graph DSL 把 harness 各维度（角色/拓扑/消息/工具/协议）作可编辑字段 | 自动合成多 Agent harness |

---

## 2. 能力维度矩阵

评分：✅ 已具备且接入主循环；🟡 部分具备/未完全接入；❌ 缺失。

| # | 能力维度 | 前沿代表 | VulnAgent 现状 | 依据 |
|---|---|---|---|---|
| C1 | 目标/攻击面枚举（函数 core pool、入口资产） | XBOW、FuzzingBrain | 🟡 有入口/危险 API 扫描，无显式攻击面枚举与优先级 | coverage_profile/harness_entries |
| C2 | 入口/资产地图（统一 CallSiteRef） | 各家 | ✅ WP1 统一 | coverage_profile/harness_entries |
| C3 | 结构感知输入生成（语法/字段偏移） | Fuzz4All、ChatAFL | 🟡 WP4 有 recipe/边界，无输入语法推断 | input_recipe |
| C4 | 混合执行 / concolic 深度分支 | QSYM、Driller、angr | ❌ 无符号执行/约束求解 | — |
| C5 | 覆盖反馈变异 | AFL++、libFuzzer | ✅ 底层 libFuzzer 通道 | holdout_local_fuzz |
| C6 | 覆盖平台突破（生成达新状态输入） | ChatAFL | 🟡 stall 时注入多样化 seed，非定向 | run_longhaul |
| C7 | 崩溃自动去重与分类（harness 自崩 vs 目标漏洞） | Orion | 🟡 有 unique group，未区分 harness 自崩 | episode_evidence |
| C8 | 崩溃根因自动归因（邻近输入谓词） | AURORA | ❌ 缺 | — |
| C9 | 可利用性评估 | Exniffer、XBOW validator | ❌ 缺（仅签名/CWE） | — |
| C10 | 独立第二次验证（双构建对照） | XBOW validator | ✅ ReplayVerifier（WP0 增强） | replay_verifier |
| C11 | 多目标并行 / 优先级调度 | FuzzingBrain、XBOW | ❌ 单目标串行 | — |
| C12 | 证据链自动化（原始产物→Evidence） | 各家 | 🟡 episode 证据，未全链路 | episode_evidence |
| C13 | 研究记忆（snapshot/目标/机制/输入范围为键） | XBOW、AGENTFLOW | 🟡 run_identity，无统一研究记忆键 | run_identity |
| C14 | 补丁对比 / N-day | 各家、PatchDiscovery | ❌ 缺 | — |
| C15 | 多态/语法感知变异 | Fuzz4All、MSFuzz | 🟡 基础变异，无多态 | fuzz |
| C16 | 自动补丁 | AIxCC | ❌ 范围外（本项目不做自动修复） | — |

---

## 3. 我方缺口（按优先级）

**高优先（直接决定能否产出经验证案例）**：

1. **C7 崩溃自动分类**：区分 harness 自崩 / 目标漏洞 / 环境失败，避免把 harness 问题当目标漏洞（Orion 已证明这是误报主因）。
2. **C8 崩溃根因自动归因（AURORA 式）**：从崩溃输入生成邻近变异，观察是否同崩，产出根因谓词（越界写/读、UAF、整数溢出等），不凭函数名定 CWE。
3. **C9 可利用性判定**：确定性规则——签名类型（写 vs 读）、是否命中目标栈帧、输入偏移是否可控、是否可达——给出 exploitable/probably/not/unknown，不实际武器化。
4. **C3 输入语法推断**：从目标接受的种子/格式 token 确定性推断结构（分隔符/长度前缀/嵌套/关键字），驱动结构感知变异。
5. **C1 攻击面枚举与优先级**：显式枚举外部可达入口 + 危险操作，按可达性/危险度排序。

**中优先（决定深度与广度）**：

6. **C14 补丁对比 N-day**：对齐脆弱/修复版本，定位变更函数与被移除的崩溃，作为 N-day 线索。
7. **C15 多态变异 + C6 定向平台突破**：在覆盖停滞时围绕当前假设做结构变异，而非仅注入无关多样 seed。
8. **C11 多目标并行调度**：优先级矩阵在多目标间分配预算，避免同一函数短时间重复分析。
9. **C13 统一研究记忆键 + C12 证据链自动化**：以 snapshot/目标/harness/编译配置/调用点/机制/输入范围为键，"未观察到"只防重复、不推不存在。

**C4 混合执行的现实处理**：完整 concolic（angr/QSYM 级）在当前 Windows + 无外部求解器条件下成本高、难接入。以**输入规格驱动的确定性约束/边界生成**覆盖其最有价值的产出（可达深度分支所需的边界输入），并在报告中诚实标注这是"轻量规格替代"，不声称等价于完整符号执行。

**C16 自动补丁**：明确不做（超出本项目"漏洞挖掘"范围，且 V0.2 不实现自动修复）。

---

## 4. 升级任务映射

| 缺口 | 升级阶段 | 接入主循环位置 |
|---|---|---|
| C1 攻击面枚举 | 对标 + 0day | ResearchDriver 侦察步 / 统一 Adapter |
| C3 语法推断 | 对标 + 0day | 输入生成 Adapter（driver 调用） |
| C7 崩溃分类 | 对标 | triage 步 / 证据 Adapter |
| C8 根因归因 | 对标 + 0day | 新增 root-cause 控制器（driver 内） |
| C9 可利用性判定 | 对标 + 0day | Verification 边界（不写 CONFIRMED） |
| C14 补丁对比 | 0day（N-day） | 侦察/分析 Adapter |
| C15/C6 多态变异/平台突破 | 对标 + 0day | 输入选择（select_next_input 扩展） |
| C11 多目标调度 | 对标 | Orchestrator 优先级矩阵 |
| C13/C12 记忆/证据 | 对标 + 0day | 研究记忆 + 证据链 Adapter |

**统一原则**：上述能力全部实现为 ResearchDriver/Orchestrator 可调用的确定性模块，经统一 Adapter 消费，不重建冻结公共 Schema；发现侧不写 CONFIRMED；不实现武器化/公网扫描/自动利用。

---

## 5. 参考来源

- AIxCC Fuzzing Brain：https://www.doc.ic.ac.uk/~afd/papers/2025/AIxCC.pdf
- FuzzingBrain V2：https://arxiv.org/html/2605.21779
- AIxCC SoK：https://arxiv.org/html/2602.07666v3
- Shellphish AIxCC：https://shellphish.net/aixcc/
- Fuzz4All：https://arxiv.org/html/2308.04748 ；https://fuzz4all.github.io/
- ChatAFL：https://boehme-lab.github.io/papers/NDSS24-chatafl.pdf
- MultiFuzz：https://arxiv.org/pdf/2508.14300 ；StruFuzz（IEEE）；ChatHTTPFuzz：https://arxiv.org/pdf/2411.11929
- LLM 混合 fuzz：https://arxiv.org/html/2412.15931v1 ；BSP：https://www.mdpi.com/2079-9292/13/24/4935
- AURORA：https://atc.usenix.org/system/files/sec20-blazytko.pdf
- Orion：https://www.secrss.com/articles/83424
- XBOW：https://xbow.com/platform
- AGENTFLOW：https://arxiv.org/pdf/2604.20801v1
