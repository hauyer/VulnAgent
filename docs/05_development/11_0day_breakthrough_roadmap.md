# 最终路线文档：VulnAgent 潜在改进方向与 "0day 突破" 的现实路线

日期：2026-10-13（UTC-7）

分支：`feature/0day-harness`

定位：本文是整个 7 阶段工程的收口文档。前半给出 "从当前 L1 能力到可负责任披露的 L2、乃至 L3 CVE" 的**分阶段技术路线**，后半给出**不夸大的现实可行性评估**。所有现状判断均有代码 / 运行工件支撑，见 `05`–`10` 号文档与 `artifacts/`。



***

## 0. 诚实基线（先说结论，不粉饰）



* **已达成**：L0（课程靶场已知闭环，16/16 自研案例容器双构建验证，VulnGym 自主判定通过）、L1（开源小目标自动复现真实 sanitizer 缺陷：yajl 已知 CWE-404 泄漏 vuln rc=77 /fix rc=0 重放 PASS、封存 GT 判 known；5 目标端到端 longhaul 跑通）。

* **未达成**：L2（维护者未知、可负责任披露）。本轮 5 个授权开源目标 longhaul **0 个 novel 候选**；唯一崩溃是 yajl 已知 CWE-404 资源泄漏（DoS 级，**非内存破坏、非 0day**）。

* **本轮新证据（非新洞）**：

1. LLM 真正回到发现主回路 —— 定位并修复三个串联缺陷（空 content 回退、T1/T2 共用 adapter 被串改、T2 标准模型推理耗尽预算），cjson 单 episode 由 `h-fallback` 变为真实接地的 `h-lead-1` CWE-125（run\_id `run-a05f3c2f4c5b`、`llm_error=''`，0 崩溃；详见 `12_stage6_llm_loop_verified.md`）。

2. 合法种子库把 libyaml 边覆盖中位数 30002→37270（+24.2%）、吞吐 +61.3%，5×60s 配对 Â₁₂=1.0、单侧 p=0.0061，0 崩溃（详见 `10_stage6_seed_statistics.md`）。

   **这些是 "发现力基础设施" 的可量化改进，不是发现。**

* 复现已知漏洞 ≠ 0day；harness 自崩 = 误报；novelty 未核验、上游未确认前**绝不写 "0day / 新漏洞"**。



***

## 1. 为什么需要 "路线" 而不是 "再跑久一点"

当前瓶颈不是算力单一因素，而是**四个环节的耦合缺口**（见 `09` §3）：



1. **覆盖深度**：合法输入门槛 + 盲变异，解析器入口浅路径占满 ft，深状态机没被命中（cjson 仅约 14% 边覆盖）。

2. **可达性瞄准**：静态分析是 "地图"（符号表 / 调用图），没有 "瞄准镜"（跨过程污点→危险 sink 的可达路径），harness 打不到 reachable-uncalled 函数。

3. **假设落地**：LLM 给出 CWE 标签不等于产生触发输入；"假设→合法 / 可达 seed→覆盖反馈→证伪" 链路目前是松的。

4. **novel 判定**：4/5 目标无 fixed 树、无封存 GT，即使崩溃也无法机器判 novel，L2 不可证。

0day 突破要求**四个环节同时收紧**，且每一步都有 FuzzBench 口径的可复现证据。下面按 "性价比 × 依赖顺序" 给出 6 个阶段。



***

## 2. 0day 突破技术路线（A–F 六阶段）

### 阶段 A：破覆盖撞顶（合法输入 + 结构保持变异）—— 最优先，性价比最高

**目标**：让结构化解析器的边覆盖从入口浅区推进到深状态机。



* A1 成熟公开 corpus 合并（仅输入语料，不碰答案）：JSONTestSuite、W3C XML conformance、yaml-test-suite、各库自带 `test/`、OSS-Fuzz 公开 corpus。

* A2 合法 grammar 批量生产：grammaringator + ANTLRv4（JSON/XML/YAML 已在 grammars-v4）产出合法种子库。

* A3 **结构保持 custom mutator**（关键一跳）：grammaringator 生成的 C++ libFuzzer custom mutator，在保持语法合法的前提下做结构变异；miniz 走 libprotobuf-mutator `post_process`（先变异未压缩层再 deflate）。

* A4 自动字典：Fuzz Introspector 已能自动产出 libyaml 字典；cjson/yajl 加 `{ } [ ] : , " true false null \u` 等。

* 现状：A1 部分手工做了（本轮手工种子已证 +24% ft）；A2/A3/A4 未做。

* **验收**：每目标 n≥10 重复、同预算下 ft 较基线 Â₁₂ 显著提升（p<0.05）；撞顶平台 ft 抬升（如 cjson 从～6000 到明显更高）。

* **回退**：种子 / 字典 /mutator 是 harness 配置与只读数据，可随时关闭（不传 `-dict=` / 不挂 mutator）。

### 阶段 B：静态可达性 "瞄准镜"（告诉 fuzzer 该打哪里）



* B1 Fuzz Introspector 式覆盖画像：输出 reachable-uncalled 高复杂函数清单 + 自动字典 + `-focus_function`，喂给 Lead 的假设 prompt（Ada Logics 6 字段）。

* B2 CodeQL 跨过程数据流 SARIF 回灌：把 "源→危险 sink" 候选作为**证据线索**（不是结论）注入 Lead，与自研 ProgramMap 互补。

* B3 沿调用链生成可达 seed（RandLuzz/HGFuzzer 思路）：从静态调用链反推能命中深函数的输入。

* 现状：CodeQL 适配器真实但只在 tinyxml2 实践轨道跑过，longhaul 不调；ProgramMap 无跨过程 / 别名 / 路径敏感。

* **验收**：至少 1 个 reachable-uncalled 函数在画像驱动下被新增 harness/seed 首次覆盖（ft 增加且报告指向该函数）。

* **回退**：画像只影响 prompt 与 seed 提示，不改变执行 / 契约；关闭即回退。

### 阶段 C：harness 自动生成闭环（把 "能编译" 变成 "能自动造"）



* C1 OSS-Fuzz-Gen 模式：LLM 生成 harness → 容器内编译 / 冒烟 → 若崩在 harness 自身（origin=harness）判误报并进入 Reflexion 自动修复循环。

* C2 以 "覆盖 >0 且 harness 不自崩" 为门槛，自动扩张 harness 覆盖面（不同 API 组合、流式 / 增量喂入接口）。

* 现状：5 个 harness 全手写；`HarnessSynthesizer` 只在测试里，未接回路。

* **验收**：≥1 个新目标在无手写 harness 下自动产出可编译、覆盖 >0、0 自崩的 harness（诚实预期：先在已有目标的 API 变体上验证，再谈新目标）。

* **回退**：保留手写 harness 作为回退；生成器不通过门槛即丢弃。

* **已知陷阱（已实证）**：OSS-Fuzz-Gen 的 harness 会产生 false positive crash；本轮已明确 "harness 自崩降级为误报信号"，falsecrash 分类器需要真正接进 `collect_crashes`（阶段 2 已列 Top10，需在本阶段完成）。

### 阶段 D：发现→验证闭环（让崩溃自己证明自己，且一洞变多洞）



* D1 崩溃自动触发 fixed-build 对比：崩溃后自动在**已授权的固定实验环境**做 vuln vs fixed 重放（holdout 发现前不自动接答案，防泄题；发现后用独立 fixed 树 / 补丁）。

* D2 崩溃归因：LLM 增强 root-cause（栈 + 附近源码 → 根因 + 候选 patch），栈归一化 LCS 聚类（ECHO 式），同一崩溃不当 N 个；修正 LSan 泄漏被误判 class:unknown 的问题。

* D3 variant analysis（Big Sleep 路径）：确认根因后自动生成同类 Semgrep/ripgrep 查询，在代码库 / 版本间推广，一洞变多洞。

* D4 **补齐 novelty 判定数据**（L2 前置）：为 4 目标建立独立 fixed 树（官方修复 commit 检出），封存 GT，使 verify\_holdout 能输出 known/unknown/novel 三态。

* 现状：evidence\_gate/patch\_contrast 零件已造但未全接主回路；root-cause 是 stub；exploitability 写死 unknown；4 目标缺 fixed/GT。

* **验收**：出现一个崩溃时，系统自动产出 "证据包 + vuln/fixed 重放 + 三态分级 + 变体清单"，无需人工拼脚本。

* **回退**：验证层只新增证据与分级，不改发现状态机；Verification 仍是终态唯一写入者。

### 阶段 E：长程稳定 + 统计严谨（让 "改进" 可证伪）



* E1 FuzzBench 口径：每对比至少 n≥10 独立重复，统一用 `fuzz_stats.py` 的 Â₁₂/Mann–Whitney U 判显著；报告必须含每臂原始序列。

* E2 长程 checkpoint / 预算 / 恢复：过夜级长跑（`--resume` 骨架已在，需序列化 Runtime 状态 + token 预算），避免掉进度。

* E3 OpenTelemetry/Phoenix 追踪（CAI 做法）：给 LLM/fuzz/ 重放打 span，轨迹可复盘。

* 现状：`fuzz_stats.py` 已落地（本轮）；长程每目标仅～25 分钟，无 n≥10。

* **验收**：任一 "改进" 结论都有 n≥10 显著性证据；中断后能从 checkpoint 恢复且结果一致。

* **回退**：统计与追踪是旁路，不影响主流程。

### 阶段 F：目标选择策略（决定 0day 先验概率的最后一块）



* 这是**最诚实、也最容易被忽视**的一块。当前 5 个目标（cjson/yajl/pugixml/libyaml/miniz）是 OSS-Fuzz 长期高强度 fuzz 过的成熟库，浅层 bug 早已被捞走，"25 分钟出 0day" 先验极低。

* 更高 L2 先验的选择（仍须遵守 "未接触答案、授权许可、小而可编译、记录防自欺"）：


  * F1 **较少被 fuzz 的新库 / 新版本**：新增 API、近期重构、无 OSS-Fuzz 持续覆盖的小解析器。

  * F2 **覆盖此前未测的 harness 面**：同一库的流式 / 增量 / 非常规 API 组合（已知库的未测入口，比全新库风险低）。

  * F3 从 D3 的 variant analysis 出发：对已确认根因做跨版本 / 跨库变体。

* 每新增一个目标必须在 `configs/research/holdout_targets.yaml` 记录：选择理由、许可证、为何相信 "未接触答案"、是否有历史 OSS-Fuzz 覆盖。

* **不做**：不攻击公网、不自动利用、不提交上游、不横向 / 持久化；负责任披露只在用户明确授权后、且 L2 证据完整时进行（这是**需要用户决策的暂停点**）。



***

## 3. 现实可行性评估（不夸大）

### 3.1 工作量与依赖



| 阶段              | 工程量（人日，估）              | 依赖                       | 对 "发现力" 的预期边际     | 把握      |
| --------------- | ---------------------- | ------------------------ | ----------------- | ------- |
| A 合法种子 + 结构保持变异 | 4–7（A1/A2/A4 便宜，A3 最难） | grammarinator/ANTLR      | 高（直接破撞顶，本轮已证方向正确） | 高       |
| B 可达性瞄准         | 5–10                   | Fuzz Introspector/CodeQL | 高（决定深路径能否命中）      | 中–高     |
| C harness 自动生成  | 5–10                   | 容器编译 / Reflexion/LLM 稳定  | 中–高（扩面）           | 中       |
| D 验证闭环 + 数据     | 5–8                    | fixed 树 / GT 数据准备        | 中（不直接找洞，但让洞可证）    | 高（工程可控） |
| E 统计 / 长程       | 3–5                    | 算力 / 时间                  | 间接（可信度）           | 高       |
| F 目标选择          | 持续                     | 调研与判断                    | 高（决定先验）           | 取决于运气   |

合计到一个 "像样冲刺 L2" 的工作量约 **4–6 周专注工程**，加上**真实长跑算力**（单机多 CPU 过夜至数天）。

### 3.2 与前沿的真实差距（量化，不回避）



* **算力**：DARPA AIxCC 决赛 143 小时、每队约 $85K Azure + $50K LLM 额度；OSS-Fuzz 常驻多 CPU 跑数天。我们每目标 25 分钟单机，**数量级差距**。

* **战绩**：Big Sleep（DeepMind+Project Zero，闭源）以 SQLite 栈缓冲下溢闻名；XBOW 有微软 CVE；OSS-Fuzz 海量。本项目 0 CVE / 0 novel，1 个已知泄漏复现。

* **自动化成熟度**：前沿系统是 "静态可达→合法 seed→覆盖反馈→假设证伪→变体推广" 的紧耦合闭环；我们零件基本齐了，但**接线与数据（GT/fixed 树）是主要缺口**，不是算法原创性缺口。

### 3.3 现实预期（分投入档位）



* **1–2 周（完成 A 全部 + B1 + D4 数据）**：覆盖率显著抬升（可证）、novel 可机器判定；**仍大概率 0 新洞**，但具备 "出洞能接住、能判级" 的条件。

* **4–6 周（完成 A–F 主线 + n≥10 长跑）**：在 "较少被 fuzz 的新面" 上出现**候选**的概率明显上升；若出现一个经 vuln/fixed 对比 + 人工核对确认维护者未知的内存破坏，即达 **L2**（可负责任披露）。

* **L3 CVE**：需要 L2 之后的上游确认、复现稳定性、有时还要可利用性证据；受外部响应周期影响，**不可由本项目单方面承诺**。L4 规模化不承诺。

### 3.4 明确的边界（课程与安全约束，不是缺陷）



* 不做自动利用 / 武器化 / 公网攻击 / 横向 / 持久化；ExploitGym 武器化超 V0.2 边界，只做环境验证。

* 不接 IDA（用户决策）。

* PoC 不联网、不攻击、不持久化，只做本地证据回放。

* 正确性 > 安全性 > 可维护性 > 可解释性 > 可扩展性 > 性能 > UI（AGENTS.md §20）。



***

## 4. 里程碑总表（含验收与回退）



| 里程碑         | 内容                                                                         | 验收标准（可证伪）                                                                                       | 回退                             |
| ----------- | -------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ------------------------------ |
| M1（本轮已部分达成） | LLM 回主回路（74852ae/b51d2f7）、合法种子 + 统计（8e4a3cd/21c9610）、反思路线（0401110/a699aa9） | 真实 API 冒烟非空；cjson 真实接地 `h-lead`（run-a05f3c2f4c5b）；libyaml 5×60s Â₁₂=1.0/p=0.0061；leak\_audit 结果 `{"leaks":[]}` | 逐 commit revert                |
| M2（1–2 周）   | A 全部（grammaringator/custom mutator / 成熟 corpus）、B1 画像、D4 补 fixed/GT        | 5 目标 n≥10 ft 显著提升；≥1 reachable-uncalled 被首覆盖；三态分级可用                                             | 关 mutator/dict/ 画像，回手写 harness |
| M3（2–4 周）   | C harness 生成闭环、B2 CodeQL 回灌、D1/D2 验证闭环                                     | 1 个目标自动产出 0 自崩 harness；崩溃自动产出证据包 + 根因 + 分级                                                      | 保留手写 harness；验证层旁路             |
| M4（4–6 周）   | D3 变体、E 长程统计、F 新目标面 + 过夜长跑                                                 | 出现候选并完整走到 vuln/fixed + 三态；若人工核对维护者未知 → L2 暂停点等用户决策披露                                            | 不披露、不提交上游；维持本地报告               |

**每个里程碑的闸门（这是验收定义，不是当前实测结论）**：相关测试通过（以当日日志的 passed/failed 计数为准，不用"全绿"概括）、阶段全量 `pytest`（mock 环境）结果按日志计数记录、`leak_audit {"leaks":[]}`、不碰冻结契约（Task/AgentMessage/VulnerabilityCandidate/Evidence）、所有数字带 run\_id/commit/ 镜像 digest。当前实测见 [status.md](../current/status.md) 2026-11-03 节：`tests/unit` 2345 passed / 16 failed。



***

## 5. 结语

VulnAgent 当前是一个**诚信可审计、端到端打通的 L0/L1 漏洞研究平台**，本轮把 "智能回路断连" 和 "结构化输入被盲变异打废" 这两个最高性价比短板做出了**可量化、可复现**的修复，并建立了 FuzzBench 口径的显著性工具。它**还没有**自主发现新漏洞，这是由覆盖深度、可达性瞄准、闭环接线、判定数据、算力预算和目标选择先验共同决定的，而非 "再跑久一点" 能解决。

按本文 A→F 顺序，把 "合法 / 可达输入 → 覆盖反馈 → 假设证伪 → 独立验证 → 变体推广" 收紧为紧耦合闭环，并在较少被 fuzz 的新面上做足 n≥10 的长程实验，**才是现实中通向 L2 的路线**；L3 取决于上游，不可单方面承诺。系统的价值不在于 "宣称挖到 0day"，而在于：**当它真的报告一个结果时，那条证据链是可复现、可证伪、可审计的。**