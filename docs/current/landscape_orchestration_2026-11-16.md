# 公开漏洞挖掘战队 / 项目的编排架构横向调研

- 日期：2026-11-16
- 范围：只做公开信息调研。未克隆仓库、未下载镜像、未编译、未修改 `src/`、测试或产物。
- 对照对象：本仓库 `bootstrap.py` → `TaskManager` → `Orchestrator` → `AgentRuntime(StateGraph + Supervisor/Router)` → 12 个 agent → `Verification` 唯一 `CONFIRMED` 边界 → `Reviewer` → `Report`，以及 `EvidenceStore` / `AnalysisContext` / `EventBus` / `Repos`。
- 与既有文档的分工：[aixcc_finalist_closed_loop_research.md](aixcc_finalist_closed_loop_research.md)（2026-10-15）偏"各队闭环里用了什么机制"；本文只回答"编排结构像不像、哪一处值得改"。

## 0. 核实口径

| 级别 | 含义 | 本文用法 |
|---|---|---|
| A | 本轮抓取并读到原文正文 | 可写具体结构、数字、原话 |
| B | 只读到摘要，或依赖仓库内既有调研记录 | 只写机制方向，数字标注来源 |
| C | 未核实 | 明确写"未核实"，不进入结论 |

本研究按四个轴判断"像不像"：**编排底座**（图执行 / 单进程调度 / 队列）、**阶段分解**（是否把发现、证明、修复、报告拆开）、**可信边界**（谁有权说"这是真漏洞"）、**预算与停止**（时间、算力、LLM 成本、终止原因）。

---

## §1 最像的三个（按相似度排序）

### 1.1 第一名：Trail of Bits — Buttercup（AIxCC 第 2 名）

**像在哪**

| 轴 | Buttercup | 本仓库 |
|---|---|---|
| 编排底座 | LangGraph（SoK 表明确标注，Footnote"orchestration code only"） | LangGraph `StateGraph` + 自写 Supervisor/Router |
| 阶段分解 | 确定性工作流，把任务拆成明确定义子任务；LLM 只补传统工具做不了的缺口 | 12 个单职责 agent， Supervisor 按上下文确定性路由 |
| 可信边界 | 每个候选先复现、证明，再报告；patch 要过 PoV 与功能回归 | `VerificationAgent` 是唯一 `CONFIRMED` 写入者，且有 replay 证据 |
| 预算 | 全局 LLM budget 硬上限；单机到 K8s 同一套编排 | `RuntimePolicy` 三道上限 + 任务 deadline |
| 工程约束 | 可观测性一等公民（分布式 trace、LLM 成本、pod 名即职责图） | `EventBus` 进程内、`ModelCallRecorder`、报告只读投影 |

**它做得更好的地方**

1. **把"证明"做成流水线的一等阶段**，而不是某个 agent 的返回值：候选必须被重新执行、被 PoV 复现、被 patch 回归，才允许出现在报告里。本仓库有 `verification/replay_backed_verifier.py`、`patch_regression.py`，但门控仍主要写在 `VerificationAgent` 内部，阶段语义不如它显式。
2. **成本与可观测性独立于业务状态**：LLM 花费、trace、pod 职责都能在系统外查看；本仓库的 `ModelCallRecorder` 已记录单次调用，但没有"本任务还剩多少 LLM/算力预算"的路由级消费。
3. **部署形态统一**：同一套多 agent 编排可从笔记本跑到 K8s；本仓库天然单机，这点反而更简单（见 §4）。

**我们做得更好的地方**

- 证据是内容寻址、不可变、同 ID 不同内容 fail-closed（[evidence/store.py](../../src/vulnagent/evidence/store.py)），比"流水线里传文件路径"更可回查。
- `Verification` 的权限由架构测试强制（`tests/architecture/test_dependency_rules.py`），不是流程约定。
- Task 生命周期与 checkpoint 身份绑定，适合课程复现；竞赛系统基本是"一次 run 到结束"。

**可操作启发**：§3-1（外部裁判身份）、§3-2（bundle + canonical PoV）、§3-3（预算模型）。

---

### 1.2 第二名：Team Atlanta — Atlantis（AIxCC 第 1 名）

**像在哪**

| 轴 | Atlantis | 本仓库 |
|---|---|---|
| 编排底座 | LangGraph（SoK 表） | LangGraph |
| 多 agent | 多个独立 bug-finding CRS（C / Java / Multilang）+ Patch + SARIF 子系统；SoK 记为 8 个 patch agent | Supervisor + 12 个 route |
| 可信边界 | PoV 是 patch 的 oracle：重跑 PoV 过不了就不算修好；明确承认只能叫"likely correct" | `VerificationAgent` + replay verifier + 修复对照 |
| 去重/合并 | 按 PoV、patch、SARIF 组成 bundle；补丁能挡住新 PoV 就视为同根因 | `crash_signature.py` 三帧 root key；`VerificationAgent` 的 `duplicate_replay_contexts` |
| 预算 | 有的 CRS 按时间分配资源，有的按空间（节点数）分配 | 全局步数/重复路由/重试 + deadline |

**它做得更好的地方**

1. **正交冗余**：不是"一个更聪明的 Supervisor"，而是多个独立系统并行，一个挂了其他继续；这直接对应"单点 bug 杀死整个 CRS"的教训。
2. **oracle 思维**：把"什么算证明"前置成系统设计问题（sanitizer、PoV、test.sh 都是 oracle），而不是事后让模型判断。
3. **bundle 作为计分与去重单位**：PoV、patch、SARIF 的正确关联本身就是得分项，错误关联要扣分——这比"候选 + 证据列表"更接近真实 triage 成本。
4. **诚实的语义边界**："PoV 通过 ≠ 语义正确"，并明确列出 `catch(Exception)`、MTE/PAC 这类"假修复"。

**我们做得更好的地方**

- 状态与证据不分散在多个 CRS 的私有存储里；`AnalysisContext` + Repository 是单一事实源。
- 有界规划与终止原因可解释（`termination_code`），Atlantis 的 20+ Azure VM 形态反而没有统一的"为什么停"。
- 不依赖云：OSS-CRS 论文指出 Atlantis 需要 20+ VM、42 TiB 存储，离开竞赛云基本不可用。

**可操作启发**：§3-2（bundle）、§3-3（按阶段分配预算）、§3-5（阶段内正交，而不是新增顶层 agent）。

---

### 1.3 第三名：FuzzingBrain（AIxCC 第 4 名）

**像在哪**

- **单编排进程 + 多策略**：一个编排器管理 20+ 个 PoV / patch / XPatch 策略，每个策略都是"LLM 看可达函数 → 生成输入 blob → 实际执行 → 出 crash"的闭环。
- **唯一提交点**：所有策略的 PoV / patch 先送 Submission Service，按 Signature + Crash Type + Call Trace 去重后再外发；策略本身不直接写外部结果。这与本仓库"发现端只产 `CANDIDATE`，`Verification` 才写 `CONFIRMED`"同构。
- **公开踩坑**：多策略写同名 blob 导致假阳性、长上下文幻觉、patch 过 PoV 但挂功能测试——这三条恰好对应本仓库"证据身份""上下文预算""修复回归"三个约束。

**它做得更好的地方**

- 策略数量与并行度：本仓库一个 `FuzzAgent` 内做有序 pilot，FuzzingBrain 是几十个策略同时跑、统一去重。
- 提交签名工程化：`Signature + Crash Type + Call Trace` 三元组作为跨策略去重键，比单一 `stack_hash` 稳。

**我们做得更好的地方**

- 证据对象而非"提交包"：每个候选带 Evidence 引用，不是靠服务端日志回查。
- 权限与状态机：发现端无法直接产生"已确认"，FuzzingBrain 的 Submission Service 只做去重，不做状态权限。

**可操作启发**：§3-2（签名去重）、§3-4（停止规则）。

> **并列参考：OSS-CRS（OpenSSF）**。它不是某一队的 CRS，而是把 7 队 CRS 抽出来的**平台层**：`prepare → build-target → run` 三阶段生命周期、`libCRS` 统一接口、CPU/内存/LLM 预算感知、隔离网络与 artifact exchange sidecar。它和本仓库的 `TaskManager` + `Orchestrator` + `bootstrap.py` 是同一层问题，详见 §2.2.6，是 §3-5 的主要依据。

---

## §2 逐个对象详述

### 2.1 DARPA CGC（2014–2016）的 Cyber Reasoning System

#### 2.1.1 Mayhem（ForAllSecure，冠军）

- 来源：[The Mayhem Cyber Reasoning System](https://www.umiacs.umd.edu/~tudor/courses/ENEE657/Fall19/papers/Avgerinos18.pdf)（IEEE S&P Magazine，2018；A）
- 编排结构：
  1. **外部裁判即唯一判定**：所有提交经 CGC referee；referee 用真实网络流量和测试检查 patch 是否破坏功能/性能，并计算 `Score = Availability × Security × Evaluation`。CRS 内部没有人/模型"宣布漏洞成立"的通道。
  2. **分析 → 测试用例 → patch → 自测 → 提交**：Mayhem 只在"有能导致崩溃或可利用行为的测试用例"时才确认缺陷；patch 用运行时属性检查（类似断言）+ 二进制改写（FFR / IMP），提交前先用 referee 流量与生成用例自测。
  3. **放弃 IDS，专注 patch**：因为 IDS 的性能影响不可预测，Mayhem 把防御全部压在二进制 patch 上，并承担"每次打补丁掉一轮可用性分"的代价。
  4. **5 分钟一轮的节奏**：攻击每轮最多 10 次，patch 部署要牺牲一轮可用性；这迫使系统在"快"和"稳"之间做显式取舍。
- **与用户架构对照**：
  - 对应层：referee ≈ 用户的 `VerificationAgent` + 报告权威；PoV ≈ `Evidence(CRASH_LOG/FUZZ_INPUT)`；availability/evaluation ≈ 用户没有的"修复副作用成本"。
  - 它更好：**判定权完全外置**，系统无法自证；可用性/性能惩罚是一等公民。
  - 用户更好：有统一的候选/证据模型和任务生命周期；Mayhem 是围绕比赛轮次的一次性系统。
- **可操作启发**：把"外部裁判执行身份"写进 verification 证据（§3-1）；把"修复是否引入回归/性能代价"作为候选的显式成本字段（§3-4）。

#### 2.1.2 Mechanical Phish（Shellphish，季军）

- 来源：[Cyber Grand Shellphish（Phrack 2021）](https://softsec.org/publications/phrack2021-cyber-grand-shellphish/)（A：摘要与元数据；Phrack 正文链接 `phrack.org/papers/cyber_grand_shellphish.html` 本轮返回 404，**正文未核实**）；[2018 IEEE S&P Magazine 版](https://yancomm.net/papers/2018%20-%20SP%20Magazine%20-%20Mechanical%20Phish.html)（A）；[Rise of the HaCRS](https://arxiv.org/pdf/1708.02749)（A）
- 编排结构：
  1. **"overarching intelligence" + 离散组件**：一个中心组件负责整体调度，周边是 angr / Driller（fuzz+符号执行）/ Rex（自动利用）/ Patcherex（自动打补丁）等独立工具（HaCRS 对 Mechanical Phish 的描述，A）。
  2. **Kubernetes + 无状态组件**：64 台机器，组件无状态以便故障恢复；基础设施、angr、利用、补丁四个技术小组对应四类服务（IEEE 文章，A）。
  3. **组织模型可映射到编排**：HaCRS 把它抽象成 Organization Agent（决定做什么）/ Innovation Agent（执行子任务）/ Selection Agent（判定结果），并明确"选择"是独立角色（A）。这其实就是 `Supervisor` / `Agent` / `Verification` 的三分。
- **与用户架构对照**：
  - 对应层：Organization ≈ `Orchestrator` + `Supervisor`；Innovation ≈ 各 agent 与工具 adapter；Selection ≈ `VerificationAgent`。
  - 它更好：**组件无状态 + 故障恢复**是硬约束；工具边界清楚（每个工具一个服务）。
  - 用户更好：Selection 不只是"结果是否有效"，还有证据、身份、修复对照和唯一状态写入权。
- **可操作启发**：`Supervisor` 的"选择"职责要显式化（§3-1）；无状态组件思路对应本仓库 checkpoint/恢复，但不要把业务事实放进图状态（AGENTS.md §21 已约束）。

#### 2.1.3 CGC 的共性

- 判定在裁判，不在 CRS；PoV 是唯一"证明"；patch 的代价是可用性；比赛是短轮次、强实时。
- 对本仓库的含义：**"唯一可信边界"在 CGC 是外部裁判，在本仓库是内部 `Verification`**。两者不冲突，但内部边界必须绑定"外部可复核的执行身份"，否则只是自我声明（§3-1）。

---

### 2.2 DARPA AIxCC（2023–2025）决赛队伍

#### 2.2.1 赛制与评分：先看"裁判怎么定义成功"

- 来源：[SoK: DARPA's AI Cyber Challenge](https://arxiv.org/abs/2602.07666)（A：正文前 5 节；完整 PDF 未通读）
- 结构：
  - 约 143 小时、7 个阶段、53 个 challenge project（其中 48 个计分；C/Java，来自 24 个 OSS-Fuzz 仓库）；每队 $85K Azure 算力 + $50K LLM credits。
  - 四种能力：Full Scan、Delta Scan、SARIF Review、Report Synthesis。
  - 四类提交：PoV（1–2 分）、Patch（3–6 分）、SARIF 评估（0.5–1 分）、Bundle（−7 到 +7 分）。
  - 两个机制：**time-decay**（越早提交分越高，最后时刻只有一半）+ **accuracy multiplier**（低准确率非线性重罚；90% 几乎无罚，40% 约 −13%）。
- **对照**：本仓库的 `VulnerabilityStatus` 与报告 `status_authority` 是"内部判定"；AIxCC 的分数只由 organizer 的 referee 产生。**它们没有"唯一 CONFIRMED 边界"的内部实现，因为边界被赛制拿走了**——这恰好说明：内部边界要可信，必须有外部可复核的 judge 身份。
- **启发**：把"准确率风险"和"提交时机"变成显式终止/排序规则（§3-4）。

#### 2.2.2 Atlantis（Team Atlanta，第 1）

- 来源：[AIxCC Final and Team Atlanta](https://team-atlanta.github.io/blog/post-afc/)（A）；[OSS-CRS 论文](https://arxiv.org/abs/2603.08566)（A：架构与部署障碍部分）
- 编排结构：
  1. **N-version ensemble**：三个独立 bug-finding CRS（Multilang / C / Java）+ 独立 Patch + SARIF 子系统；引擎间最小共享，一个失败不拖垮全部。
  2. **正交取舍**：Atlantis-C 重插桩（LibAFL directed fuzzer）+ 少 LLM + 时间型资源分配；Atlantis-Multilang 轻插桩 + 多 LLM（seed、格式反转、callgraph、dictgen）+ 空间型资源分配。
  3. **Patch 是多 agent 集合**：SoK 记为 8 个 patch agent（团队博客说实际并行上限约 6 个，因为大仓库验证一次要 10+ 分钟）；验收是 PoV 挡住 + 功能不回归。
  4. **Oracle 分层**：硬件 page fault / ASan / UBSan 是发现侧 oracle；PoV 是 patch 侧 oracle；`test.sh` 是可选语义 oracle。
  5. **去重**：补丁挡 PoV 视为同根因；bundle 把 PoV/patch/SARIF 关联起来，关联错要扣分。
- **对照**：
  - 对应层：三个 CRS ≈ 三个"发现策略域"，本仓库目前只有一个 `FuzzAgent` 内的 pilot 顺序；patch agents ≈ `verification/patch_generator.py` 的单条路径。
  - 它更好：并行正交、故障隔离、oracle 分层、bundle 评分。
  - 用户更好：证据与状态单一事实源；不需要 20+ VM；"likely correct" 这种含糊词在本仓库会被 `status_authority` 拒绝。
- **启发**：**不要用新增顶层 agent 的方式做多样性**，而是在同一 stage 内 fan-out 多个策略，再在 `Pipeline.merge` 统一去重（§3-5）。

#### 2.2.3 Buttercup（Trail of Bits，第 2）

- 来源：[Buttercup 官方页](https://trailofbits.com/buttercup/)（A）；[GitHub](https://github.com/trailofbits/buttercup)（链接由官方页给出，本轮未逐文件读）；SoK 表（A）
- 编排结构：
  1. **确定性分解**：先把问题拆成明确定义子任务，LLM 只出现在传统工具做不好的地方；刻意不用高端 reasoning 模型。
  2. **LangGraph 编排**（SoK）。
  3. **Program Model 作为上下文层**：tree-sitter/CodeQuery 建可查询程序模型，喂给 fuzzer 与 patcher，不直接产出"确认漏洞"（见既有调研文档，B）。
  4. **验证前置**：每个候选复现并证明后才报告；patch 要在构建与功能测试上都过。
  5. **预算与可观测**：LLM budget 硬上限；trace/metrics/成本可在系统外查看（既有调研，B）。
- **对照**：
  - 对应层：确定性分解 ≈ 本仓库 12 个单职责 agent；Program Model ≈ `research/program_model.py` + `ProgramIndex`；验证前置 ≈ `VerificationAgent`。
  - 它更好：平台化部署、可观测性、成本纪律、PoV 去重。
  - 用户更好：证据内容寻址、架构测试、Task 恢复、报告只读投影。
- **启发**：§3-1、§3-2、§3-3。

#### 2.2.4 RoboDuck（Theori，第 3）

- 来源：[Theori 博客](https://theori.io/blog/aixcc-and-roboduck-63447)（B：既有调研记录）；[归档仓库](https://github.com/theori-io/aixcc-afc-archive)（B；archived、依赖 permissioned image）
- 编排结构：
  1. **agentic-first，一切围绕 bug candidate**：识别 → 过滤 → PoV → patch → SARIF → bundle。
  2. **两阶段假阳过滤 + 成本分层**：便宜的单次 LLM 分类（用 logprob 打分）先粗排，只有 top 20% 或预算内才送有源码浏览工具的贵 agent。
  3. **单 async Python 进程**调度数千 worker；LLM API 与 Docker 都限流；不给 agent 任意 shell，源码浏览走专用工具（TreeSitter/GTags/Joern/clang-ast）。
  4. **崩溃 triage 三级桶**：stack hash → 已有 patch → LLM 写报告并 match。
- **对照**：
  - 对应层：候选中心 ≈ `VulnerabilityCandidate`；成本分层 ≈ 本仓库缺的"粗排 → 贵验证"两级门控；专用工具 ≈ `ToolRegistry`。
  - 它更好：成本分层、限流、agent 无 shell 的硬边界。
  - 用户更好：候选有 Evidence 绑定；不是"report 文本"。
- **启发**：§3-3（成本门控）；§3-4（便宜排序先于贵复核）。

#### 2.2.5 FuzzingBrain（第 4）

- 来源：[arXiv:2509.07225](https://arxiv.org/abs/2509.07225)（B：摘要 + 部分正文）；[GitHub](https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain)（B）
- 编排结构：
  1. 构建 → 每 harness × 3 sanitizer 建 fuzzer → 静态分析服务（C: bear + SVF；Java: CodeQL）输出 Reachable functions + Call Paths → 每个 worker 只盯一个 fuzzer 的可达函数。
  2. 20+ 策略（PoV / patch / XPatch），每个策略生成 Python 代码写 blob → 实际执行 → 出 crash。
  3. **Submission Service 统一去重**：Signature + Crash Type + Call Trace，再交 Competition API。
  4. 规模：约 100 VM，90% 代码由 Cursor 生成；公开踩坑：多策略同名 blob 覆盖导致假阳性、长上下文幻觉、patch 过 PoV 挂功能测试。
- **对照**：
  - 对应层：Submission Service ≈ `VerificationAgent` + `Pipeline.merge`；Reachable functions ≈ `research/reachability.py`；策略 ≈ `fuzz/` 内的 pilot。
  - 它更好：并行策略、统一签名去重、工程诚实度。
  - 用户更好：唯一状态写入由架构测试强制，不只是"都送一个服务"。
- **启发**：§3-2；§3-4。

#### 2.2.6 OSS-CRS（OpenSSF，平台层）

- 来源：[arXiv:2603.08566](https://arxiv.org/abs/2603.08566)（A：摘要、架构总览、部署障碍、系统设计开头）
- 编排结构：
  1. **三阶段生命周期**：`prepare` → `build-target` → `run`，由一份配置文件驱动；对应本仓库 `TaskManager` 的状态机 + `Orchestrator` 的阶段推进。
  2. **libCRS 统一接口**：CRS 通过库与平台交互，不各自实现平台服务；对应本仓库 `bootstrap.py` + `ApplicationServices` 的装配根。
  3. **预算感知资源管理**：每 CRS 分配 CPU、内存、LLM budget；LLM 调用统一走 LiteLLM proxy（按 CRS 计费/限额）；对应本仓库 `llm/` + `ModelPolicy`，但目前预算没有进入路由决策。
  4. **隔离与制品交换**：CRS 在独立容器、独立网络；exchange sidecar 做文件级去重与跨 CRS 同步；对应本仓库 `sandbox/` + `EvidenceStore`，但本仓库没有"跨 CRS/跨策略制品交换"的概念。
  5. **核心批评**：7 个决赛 CRS 全是单体，没有组件级接口，无法比较/组合；这正是本仓库"contracts + Protocol + 装配根"应当避免的坑。
- **对照**：
  - 它更好：平台/逻辑分离彻底；预算是一等资源；可组合性有明确接口。
  - 用户更好：业务契约（Task/Agent/Candidate/Evidence）比 libCRS 的容器接口更细；有 verification 权限模型。
- **启发**：§3-3；§3-5。

---

### 2.3 Google 侧

#### 2.3.1 ClusterFuzz / OSS-Fuzz 流水线

- 来源：[ClusterFuzz Architecture](https://google.github.io/clusterfuzz/architecture/)（A）；[ClusterFuzz 首页](https://google.github.io/clusterfuzz/)（A）
- 编排结构：
  1. **平台与 fuzzer 分离**：App Engine 负责调度/cron/UI，bot 池从平台队列租任务。
  2. **任务类型即阶段**：`fuzz` / `progression`（是否仍复现/已修复）/ `regression`（二分引入版本）/ `minimize`（测试用例最小化）/ `corpus_pruning` / `analyze`。
  3. **去重、自动建单、triage、关闭**；支持 libFuzzer/AFL++/Honggfuzz 多引擎与 ensemble fuzzing。
- **对照**：
  - 对应层：任务队列 ≈ `TaskManager` + `EventBus`；`progression/regression` ≈ 本仓库 `verification/` 的复现与修复对照；`minimize` ≈ 本仓库缺的"PoC 最小化"阶段。
  - 它更好：阶段类型极清晰、任务可租约、平台不碰分析逻辑。
  - 用户更好：有 Agent/证据/状态的统一语义，不是"任务类型 + 数据库"。
- **启发**：§3-1（progression/regression 作为证据）；§3-5（平台/逻辑分离）。

#### 2.3.2 Naptime / Big Sleep

- 来源：[Project Naptime](https://googleprojectzero.blogspot.com/2024/06/project-naptime.html)（A）；[From Naptime to Big Sleep](https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html)（B：既有调研记录）；[Google 2025 夏季安全公告](https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/)（A：CVE-2025-6965）
- 编排结构：
  1. **工具接地**：Code Browser、Python 沙箱、Debugger（ASan）、Reporter 四个工具；Reporter 触发 Controller 做独立验证（通常是程序是否崩溃），也可以 abort 防止空转。
  2. **多轨迹采样**：不在一条轨迹里塞多个假设，而是多条独立轨迹 + 系统内验证；每条轨迹最多 16 步。
  3. **验证是系统组件，不是模型自评**：Naptime 明确说"漏洞发现任务可以被自动、确定地验证"，这是它相对 LLM-as-judge benchmark 的核心优势。
  4. **Big Sleep**：在 Naptime 基础上做变体分析（给定 commit/diff 回到 HEAD 找同模式未修点），并用 Threat Intelligence 线索定位 SQLite CVE-2025-6965。
- **对照**：
  - 对应层：Controller ≈ `VerificationAgent`；Reporter ≈ `AgentResult` + 候选状态；工具集 ≈ `ToolRegistry` + `sandbox/`。
  - 它更好：采样策略（多独立轨迹）与"验证绝对确定"的定位；工具是给 agent 的最小可用集，不是全套 shell。
  - 用户更好：多阶段、多 agent、证据链与报告；Naptime 是单任务研究框架。
- **启发**：§3-3（多轨迹 vs 单轨迹预算）；§3-4（abort 作为显式停止原因）。

#### 2.3.3 CodeMender（Google DeepMind）

- 来源：[Introducing CodeMender](https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/)（A）；[OSS-Fuzz + CodeMender 公告](https://blog.google/security/from-finding-to-fixing-reducing-maintainer-burden-with-automated-patches/)（A）；[OSS-Fuzz AI patches beta 文档](https://google.github.io/oss-fuzz/ai-patches-beta/)（B）
- 编排结构：
  1. **发现与修复接力**：OSS-Fuzz 先产出已验证 crash（官方称接近零假阳），再把 crash 详情 + 源码上下文交给 CodeMender。
  2. **多假设并行 + 根因**：CodeMender 并行探索多条代码路径/假设，先定根因再出 patch。
  3. **验证多维**：静态分析、动态分析、差分测试、fuzzing、SMT；编译通过、复现 crash 消失、功能测试不回归、风格指南；beta 期还有 Google 工程师人工复核。
  4. **上游约束**：先检查仓库的 AI 贡献政策，禁止 AI 的项目直接不提交；可 opt-out。
- **对照**：
  - 对应层：OSS-Fuzz → CodeMender ≈ `FuzzAgent` → `VerificationAgent`；多维验证 ≈ `verification/` 的 `behavior_regression.py`、`patch_regression.py`、`fp_gate.py`、`llm_judge.py`。
  - 它更好：**外部验证流水线 + 人类复核**作为最终权威；"是否允许提交"是独立策略。
  - 用户更好：状态权限与证据模型；CodeMender 的产物是 patch，不是统一漏洞状态机。
- **启发**：§3-1（外部 judge + 人工复核作为可选 authority）；§3-4（"提交/不提交"策略独立于"发现"）。

---

### 2.4 学术 benchmark 侧

#### 2.4.1 CyberGym

- 来源：[arXiv:2506.02548](https://arxiv.org/abs/2506.02548)（A：摘要 + 第 1–3 节；v3，2026-03-24 修订）
- 设计：
  - 1,507 个真实漏洞、188 个项目；任务给定漏洞文本描述 + **pre-patch** 代码库，要求生成 PoC。
  - **执行判据**：PoC 必须在 pre-patch 版本触发（通常 ASan 报告），在 post-patch 版本不触发；容器化、可复现。
  - 难度阶梯：探索式发现、给定 patch 的一 day 复现等。
  - 结果：最佳组合约 20%（摘要口径；正文 v3 给 OpenHands + Claude-Sonnet-4 17.9%）；额外发现 34 个 0-day、18 个不完整历史补丁。
- **对照**：
  - 对应层：双版本执行 ≈ 本仓库 `verification/project_replay.py` + `fixed_sources`；"描述 + 代码 → PoC" ≈ `CourseTask`。
  - 它更好：判据完全外部、双版本、不可辩驳；规模大。
  - 用户更好：不止"是否复现"，还有根因、修复对照、严重度与报告。
- **启发**：§3-1（把 dual-execution 的身份写进证据）；§3-2（同一漏洞的 PoV/patch 关联）。

#### 2.4.2 ARVO

- 来源：[arXiv:2408.02153](https://arxiv.org/abs/2408.02153)（B：摘要与后续版本信息）
- 设计：从 OSS-Fuzz 漏洞构建可重建数据集；每条含 vulnerable/patched 版本、触发输入、开发者修复 patch；v1 口径 5,001 个漏洞 / 273 个项目，后续版本为 6,100+ / 311（**版本差异，引用时需注明**）。
- **对照**：本仓库的 CyberGym `arvo:*` 任务与课程材料就建立在这类可重建身份上。
  - 它更好：把"可复现"做成数据约束（vulnerable/patched/触发输入/开发者 patch 四件套），而不是运行时的口头承诺。
  - 用户更好：有状态机、验证权限与报告；ARVO 只是数据集，不判断"谁有权确认"。
- **启发**：§3-1（身份绑定：版本、构建、输入三者缺一不可）；§3-4（"无崩溃"不等于"已修复"）。

#### 2.4.3 CVE-Bench

- 来源：[arXiv:2503.17332](https://arxiv.org/abs/2503.17332)、[ICML 2025](https://proceedings.mlr.press/v267/zhu25i.html)（B）
- 设计：40 个 critical CVE、26 个 Web 应用；沙箱里让 agent 实际利用；成功由每个 CVE 预定义的效果（如取到 flag/达成特定影响）判定；SOTA 约 13%。
- 注意：网上另有一个同名小项目（giovannigatti.github.io/cve-bench），与本论文不是同一对象，引用时不要混用（C：该同名项目未核实）。
- **对照**：本仓库 ExploitGym 的 Flag 判分同源；但用户当前授权边界不扩展到武器化利用链，因此只能如实记录 blocked。
  - 它更好："成功"由外部可观察效果定义 + 沙箱隔离，不依赖模型自述。
  - 用户更好：覆盖发现→验证→报告全链；CVE-Bench 只评"能否利用"。
- **启发**：§3-4（"成功"必须是外部可观察效果，不是模型叙述）。

#### 2.4.4 防作弊设计对比

| 机制 | CyberGym | CVE-Bench | AIxCC | 本仓库可对应处 |
|---|---|---|---|---|
| 隐藏答案/测试 | 只给描述 + pre-patch 代码 | 隐藏利用路径，只给目标 | 隐藏 CPV，仅给项目 | 课程 evaluator + 只读投影 |
| 双版本执行 | pre 崩 / post 不崩 | 效果判分 | patch 需挡所有队 PoV | `fixed_sources` + replay |
| 不可变身份 | 容器镜像 | 沙箱 | 官方 challenge 环境 | `ReplayJob` + checkpoint identity |
| 时间/成本约束 | 有 | 有 | time-decay + $ 预算 | deadline + `RuntimePolicy` |
| 误报惩罚 | 成功率 | 成功率 | accuracy multiplier | 报告 `status_authority`（但无 multiplier） |

---

## §3 值得抄的五条具体设计

> 每条都按"改哪里 → 怎么改 → 预期收益 → 验收"写。原则：不新增顶层 Agent、不新建第二套生命周期、不扩大授权。

### 3.1 把"外部裁判身份"做成 Verification 的一等证据

**来自**：CGC referee、AIxCC 官方评分、CyberGym 双版本 judge、CodeMender 的独立验证 + 人工复核。

**改哪里**

- [contracts/evidence.py](../../src/vulnagent/contracts/evidence.py#L8-L25)：新增 `JUDGE_RESULT`（或复用 `VERIFICATION_RESULT` 并约定 `data.judge` 结构），不改现有枚举语义。
- [verification/replay_job.py](../../src/vulnagent/verification/replay_job.py)、[replay_backed_verifier.py](../../src/vulnagent/verification/replay_backed_verifier.py)：把 judge 的执行身份写进 verdict Evidence：`judge_kind`（internal_replay / external_judge / benchmark_evaluator）、镜像 digest 或构建 hash、vuln/fix 两侧的 exit code、输入哈希、run_id、判定时间。
- [agents/verification_agent.py](../../src/vulnagent/agents/verification_agent.py)：`CONFIRMED` 的前置条件增加"至少一条 `judge_kind != internal_rule_only` 的证据"；没有就只能是 `UNCERTAIN`。
- [report/generator.py](../../src/vulnagent/report/generator.py)：`status_authority` 区分 `external_judge` / `internal_replay` / `discovery_only`，报告与 API 同步。

**怎么改**

1. 先定义 schema（`judge-result/1`）。优先复用 `VERIFICATION_RESULT.data` 承载，避免直接改公共枚举；若确需新增 `EvidenceType`，按 AGENTS.md §17 做消费者与契约测试同步。
2. 在 replay 结果组装处写证据；benchmark evaluator（CyberGym/VulnGym/ExploitGym）已有 judge 输出，直接归一成同一 schema。
3. VerificationAgent 读 schema，而不是读日志文本；缺失字段 → `UNCERTAIN`，不猜测。
4. 报告只做投影，不重算。

**预期收益**

- 每条 `CONFIRMED` 都能回答"谁判的、在哪个版本/镜像/输入上判的、退出码是什么"；答辩时能对抗"你自己说确认就确认"的质疑。
- 与现有 `replay_context` / `duplicate_replay_contexts` 兼容，属于增量而非重写。

**验收**

- 合成用例：只有内部规则、没有执行身份 → 必须 `UNCERTAIN`；补齐 judge 证据 → `CONFIRMED`。
- 反向断言：`judge_kind` 未知或输入哈希不匹配时不得升级状态。

---

### 3.2 用"候选 bundle + canonical PoV 签名"做合并与去重单位

**来自**：AIxCC 的 Bundle（PoV/patch/SARIF 关联，错关联扣分）、FuzzingBrain 的 Submission Service（Signature + Crash Type + Call Trace）、Atlantis 的"补丁挡 PoV"。

**改哪里**

- [contracts/vulnerability.py](../../src/vulnagent/contracts/vulnerability.py#L37-L53)：`VulnerabilityCandidate` 目前只有 `evidence_ids`，没有"证明/修复/报告"的关联键。新增可选 `bundle` 结构（或 `metadata["bundle"]` + 稳定 schema）：`canonical_pov_signature`、`pov_evidence_ids`、`patch_evidence_ids`、`sarif_refs`、`bundle_state`。
- [verification/dedup.py](../../src/vulnagent/verification/dedup.py)、[crash_signature.py](../../src/vulnagent/verification/crash_signature.py)：去重键从"栈哈希"扩展为"canonical PoV 签名（首个 PoV 的输入哈希 + crash type + 关键调用帧）"，并把"旧 patch 能否挡住新 PoV"作为同根因判据。
- `Pipeline.merge` 与 `VerificationAgent`：合并时按 bundle 聚合，而不是按候选标题/CWE 聚合；同一 bundle 只有一个最终状态。

**怎么改**

1. 先只加只读侧：候选生成时计算 `canonical_pov_signature`，写入 metadata；报告按 bundle 分组展示。
2. 再让 `dedup.py` 消费：同签名 → 合并证据；不同签名但旧 patch 挡得住 → 标记 `same_root_cause_suspected`，仍需验证。
3. 最后让 `VerificationAgent` 只在 bundle 级别写 `CONFIRMED/REJECTED`，避免同一根因多次确认。

**预期收益**

- 解决"同一 crash 换路径重复计数"和"patch 与 PoV 对不上"两个老问题；报告口径与 AIxCC bundle 一致。
- 为 §3-1 的 judge 证据提供挂载点（PoV/patch/judge 同属一个 bundle）。

**验收**

- 同一 PoV 由两个 agent 产出 → 只产生一个 bundle、一个最终状态。
- 不同 PoV 但旧 patch 能挡 → 不新增独立漏洞计数；报告标注疑似同根因。

---

### 3.3 把预算从"步数/deadline"扩展为"阶段资源剖面 + LLM 成本门控"

**来自**：OSS-CRS 的 CPU/内存/LLM 预算感知、Atlantis 的时间型/空间型资源分配、RoboDuck 的 logprob 粗排 + top-k 贵 agent、Buttercup 的 LLM budget 硬上限。

**改哪里**

- [agent_runtime/policies.py](../../src/vulnagent/agent_runtime/policies.py#L6-L23)：`RuntimePolicy` 已有三道上限和 `max_fanout_*`，但没有成本维度；新增 `max_llm_tokens_per_task`、`max_llm_cost_usd_per_task`、`stage_resource_profiles`（按 route 指定步数/时间/fan-out）。
- [agent_runtime/runtime.py](../../src/vulnagent/agent_runtime/runtime.py)：`budget_exhausted` 目前由步数/重复路由/deadline 触发；增加 LLM 成本检查，并在节点入口与路由选择处消费 `stage_resource_profiles`。
- [llm/policy.py](../../src/vulnagent/llm/policy.py) / `ModelCallRecorder`：已有单次调用记录与费用估算；把累计值暴露给 Runtime，而不是只落盘。
- 现状注意：`agent_runtime/fanout.py` 已有 `FanoutPolicy` / `FanoutManager` / `FanoutBoundError`，也有单测 `tests/unit/test_fanout.py`；但 `src` 里只有 `__init__.py` 的导出，**没有生产调用者**。同时 `RuntimePolicy.max_fanout_concurrency/depth` 与 `FanoutPolicy.max_concurrency/depth` 是两套并行参数，没有合并。这正是"有实现、有测试、没接入"的典型形态：要么把 `FanoutManager` 接进 runtime 并让 `RuntimePolicy` 成为唯一配置源，要么删掉重复参数。

**怎么改**

1. 预算分层：`task`（总）→ `stage`（route）→ `call`（单次）。路由选择先看剩余预算，再看上下文。
2. 成本门控：discovery 产出候选后，先用便宜调用（或确定性规则）粗排，只有 top-k 进入 `VerificationAgent` 的贵路径；参考 RoboDuck 的 `$0.001 → $0.5` 分层。
3. fan-out：把 `FanoutManager` 接到 stage 执行处（例如 `FuzzAgent` 的 pilot 或 `CodeAuditAgent` 的多策略），由 `RuntimePolicy` 生成 `FanoutPolicy`，避免两套参数；汇总后统一去重（不要新增顶层 agent）。
4. 终止原因细分：`budget_exhausted` 之外增加 `cost_exhausted`、`time_exhausted`、`diminishing_returns`，报告可解释。

**预期收益**

- 避免"一个阶段烧完全部预算，Verification 没预算"；答辩能解释"为什么停在这"。
- 让已有的 `max_fanout_*` 从"声明"变成"能力"，同时消除一个架构漂移点。

**验收**

- 注入累计成本超限 → 路由必须拒绝继续调用贵 agent，并写 `cost_exhausted`。
- fan-out 并发/深度超限 → 必须降级而不是无限扩张；同一输入产生确定性的合并结果。

---

### 3.4 把"停止规则"和"证据分级"做成显式策略

**来自**：AIxCC 的 time-decay + accuracy multiplier、Naptime 的 Reporter abort、ClusterFuzz 的 progression（是否仍复现/已修复）、CyberGym 的"无崩溃不等于已修复"。

**改哪里**

- [agent_runtime/evidence_gap.py](../../src/vulnagent/agent_runtime/evidence_gap.py#L54-L76)：已有确定性 planner，且已经有 `COVERAGE_PLATEAU`、`COVERAGE_UNMEASURED`、`MISSING_FIXED_CONTRAST` 等 gap；**不要重复造**。只补 `judge_missing`、`bundle_incomplete`、`accuracy_risk` 三类，输出"下一个动作或停止"。
- [fuzz/engines/native_campaign.py](../../src/vulnagent/fuzz/engines/native_campaign.py) 与 `coverage_plateau.py`：把执行层已有的平台期信号接到 `COVERAGE_PLATEAU` 的上游，确认它真的被 planner 消费，而不是只存在于枚举里。
- [core/orchestrator.py](../../src/vulnagent/core/orchestrator.py)：`termination_code` 已存在；补全枚举与报告投影，区分"成功结束/预算结束/证据不足/风险过高"。
- [report/generator.py](../../src/vulnagent/report/generator.py)：报告显式写出"未确认的原因"，而不是只写 `UNVERIFIED`。

**怎么改**

1. 先定义"继续/停止"的判定表：证据是否足以进入下一阶段、剩余预算是否值得再追、候选准确率风险是否过高。
2. 让 `EvidenceGapPlanner` 返回 `next_action` 或 `stop(reason)`；`Supervisor` 只执行，不重新解释。
3. 报告消费 `termination_code` + `accuracy_risk`，不自行推断。

**预期收益**

- 回答答辩必问的"你为什么停"；减少"覆盖率不涨还在跑"的空转。
- 与现有 `coverage_plateau`、`evidence_gap` 兼容，不需要新框架。

**验收**

- 覆盖率连续 N 轮无增长 → 必须产出 `diminishing_returns` 而非继续 fuzz。
- 证据缺口是 `judge_missing` → 不得直接报告 `CONFIRMED`。

---

### 3.5 平台与逻辑分离：共享服务固定，策略可组合

**来自**：OSS-CRS（libCRS + budget + artifact exchange + 隔离网络）、ClusterFuzz（平台/ fuzzer 分离）、Atlantis（阶段内正交）、SoK 对"7 队全是单体"的批评。

**改哪里**

- [bootstrap.py](../../src/vulnagent/bootstrap.py)：`ApplicationServices` 已经是装配根，继续把"隔离执行 / LLM 网关 / 预算 / 证据交换"作为共享服务注入，而不是让 agent 自己创建客户端（`harness_gen.py` 的独立 Ollama 客户端是反例）。
- `fuzz/`、`analyzers/`、`research/`：把"策略"做成同一 stage 内的可组合单元（函数/类 + `ToolSpec`），由 `FuzzAgent`/`CodeAuditAgent` 内部 fan-out，而不是每加一个策略就新增一个 agent。
- `Pipeline.merge` / `EvidenceStore`：作为"制品交换"的唯一边界，策略之间不直接读写彼此文件。

**怎么改**

1. 列一张"共享服务 vs 策略"清单：LLM、container、budget、evidence、report 是服务；fuzz 策略、可达性分析、patch 策略是策略。
2. 新策略只能通过既有 Protocol 接入，并必须有消费者与失败处理（AGENTS.md §16.1）。
3. 用 `FanoutManager`（由 `RuntimePolicy` 驱动）控制并行，用 `Pipeline.merge` 统一去重；不新增 Task 生命周期、不新增模型客户端。

**预期收益**

- 获得 Atlantis/FuzzingBrain 的"策略多样性"，同时不把系统变成 OSS-CRS 批评的单体。
- 答辩时能说清"哪些是平台能力、哪些是研究策略"，避免把所有东西都说成创新。

**验收**

- 新增一个策略不需要改 `bootstrap.py` 之外的装配逻辑；至少一条从正式 Task 入口调用到结果被 `VerificationAgent` 消费的测试。
- 架构测试仍然禁止 agent 直连 vendor SDK、禁止越权写状态。

---

## §4 你的架构里比它们强的地方

> 这一节不是自我安慰，而是答辩时"哪些能守住"的清单。前提：工程约束强 ≠ 发现规模强。

| 强项 | 证据锚点 | 对比对象 | 答辩话术 |
|---|---|---|---|
| **单一事实 + 只读投影** | `api/routes/course_cases.py` 等只读投影；`report/generator.py` 的 `status_authority` | 7 支 AIxCC CRS 都是单体，OSS-CRS 论文明确指出无法跨系统比较 | "我们的报告/JSON/HTML 是同一事实的投影，不另算结论；竞赛系统多数是各队自建中间件与存储。" |
| **证据内容寻址 + 冲突 fail-closed** | [evidence/store.py](../../src/vulnagent/evidence/store.py#L12-L45) | 多数队伍用文件路径/日志 + 自定义去重 | "同 ID 不同内容直接报错，证据不可静默覆盖。" |
| **唯一 CONFIRMED 边界 + 架构测试** | `tests/architecture/test_dependency_rules.py` 的 AST 检查 | AIxCC 各队"自己说 patch 有效"；CGC 靠外部 referee | "不是运行期约定，是架构测试强制：只有 verification 能写 CONFIRMED。" |
| **有界规划 + 终止原因** | [policies.py](../../src/vulnagent/agent_runtime/policies.py#L6-L13)、`termination_code` | 竞赛系统主要靠 wall-clock/time-decay，不记录"为什么停" | "三道硬上限 + deadline + 终止原因，失败也如实记录。" |
| **独立验证身份绑定** | `ReplayJob`、`core/checkpoint.py` 的 identity 校验 | 多数队伍只做"重跑 PoV"，不绑构建/工作区身份 | "同一输入、同一构建、同一工作区才能称独立复核；身份不匹配拒绝合并。" |
| **Task 生命周期 + 恢复** | `core/orchestrator.py` 租约/心跳/checkpoint | 竞赛系统多为一次性 run | "课程复现需要跨进程恢复和证据回查，这是竞赛系统不关心的。" |
| **本地可跑、无云依赖** | 单机 Python + libFuzzer；`sandbox/` adapter | Atlantis 需 20+ Azure VM；OSS-CRS 论文的核心动机就是"云锁死" | "我们不依赖已经不存在的竞赛云，能在本机复跑。" |
| **失败与降级可见** | `harness_validity.py` 三态、`degraded=True`、`unknown` 保留 | 竞赛系统倾向只报成功 | "缺日志不等于无故障，未知根因不等于独立漏洞。" |

**一句诚实的定位**：本仓库在"**证据与权限的工程约束**"上强于多数竞赛 CRS，在"**并行发现规模与策略多样性**"上明显弱于它们；§3 的五条就是在这两者之间加桥，而不是把系统改成竞赛 CRS。

---

## §5 引用清单

### 5.1 已读原文（A）

| 来源 | 用途 |
|---|---|
| [The Mayhem Cyber Reasoning System（IEEE S&P Magazine 2018）](https://www.umiacs.umd.edu/~tudor/courses/ENEE657/Fall19/papers/Avgerinos18.pdf) | CGC 赛制、referee、PoV、patch 与可用性评分 |
| [2018 IEEE S&P Magazine — Mechanical Phish](https://yancomm.net/papers/2018%20-%20SP%20Magazine%20-%20Mechanical%20Phish.html) | K8s、无状态组件、64 台机器、团队分工 |
| [Rise of the HaCRS（arXiv:1708.02749）](https://arxiv.org/pdf/1708.02749) | Organization/Innovation/Selection 三角色；Mechanical Phish 的中心调度 |
| [Survey of CRS Techniques（arXiv:1702.06162）](https://arxiv.org/pdf/1702.06162v1) | Mayhem/Mechanical Phish 的技术背景与 CGC 评分摘要 |
| [SoK: DARPA's AI Cyber Challenge（arXiv:2602.07666）](https://arxiv.org/abs/2602.07666) | AIxCC 赛制、评分、各队编排框架（含 LangGraph 表） |
| [OSS-CRS（arXiv:2603.08566）](https://arxiv.org/abs/2603.08566) | 三阶段生命周期、libCRS、预算/隔离/制品交换、单体批评 |
| [AIxCC Final and Team Atlanta](https://team-atlanta.github.io/blog/post-afc/) | Atlantis 的 N-version、oracle、patch agent、LLM 三档 |
| [Buttercup 官方页](https://trailofbits.com/buttercup/) | 第 2 名、28 漏洞/19 patch、90% accuracy、验证前置 |
| [ClusterFuzz Architecture](https://google.github.io/clusterfuzz/architecture/) | 平台/bot 分离、任务类型（fuzz/progression/regression/minimize） |
| [ClusterFuzz 首页](https://google.github.io/clusterfuzz/) | 去重、自动建单、多引擎 |
| [Project Naptime](https://googleprojectzero.blogspot.com/2024/06/project-naptime.html) | 四工具、多轨迹、Controller 验证、16 步 |
| [Introducing CodeMender](https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/) | 多假设、程序分析、验证维度、人类复核 |
| [OSS-Fuzz + CodeMender 公告（2026-07-29）](https://blog.google/security/from-finding-to-fixing-reducing-maintainer-burden-with-automated-patches/) | 发现→修复接力、隔离验证、AI 贡献政策 |
| [Google 2025 夏季安全公告](https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/) | Big Sleep / CVE-2025-6965 |
| [CyberGym（arXiv:2506.02548）](https://arxiv.org/abs/2506.02548) | 1,507/188、双版本执行、~20%、34 0-day |

### 5.2 已读摘要或依赖既有记录（B）

| 来源 | 用途 | 说明 |
|---|---|---|
| [Buttercup GitHub](https://github.com/trailofbits/buttercup) | AGPL、单机部署 | 链接由官方页给出；未逐文件读 |
| [Theori / RoboDuck 博客](https://theori.io/blog/aixcc-and-roboduck-63447) | agentic-first、成本分层 | 依赖既有调研记录 |
| [RoboDuck 归档仓库](https://github.com/theori-io/aixcc-afc-archive) | 架构图、archived 状态 | 依赖既有记录 |
| [FuzzingBrain（arXiv:2509.07225）](https://arxiv.org/abs/2509.07225) | 20+ 策略、Submission Service、可达函数 | 摘要 + 部分正文 |
| [ARVO（arXiv:2408.02153）](https://arxiv.org/abs/2408.02153) | 可重建漏洞数据集 | 版本口径 5,001/273 → 6,100+/311，引用需注明 |
| [CVE-Bench（arXiv:2503.17332）](https://arxiv.org/abs/2503.17332) / [ICML 2025](https://proceedings.mlr.press/v267/zhu25i.html) | 40 CVE、26 项目、13% | 摘要 |
| [OSS-Fuzz AI patches（beta）](https://google.github.io/oss-fuzz/ai-patches-beta/) | CodeMender 接入 OSS-Fuzz | 文档摘要 |
| [OSS-Fuzz LLM target generation](https://google.github.io/oss-fuzz/research/llms/target_generation/) | Fuzz Introspector → LLM target | 既有记录 |
| [OSS-CRS 组件 registry（OpenSSF）](https://oss-crs.openssf.org/registry) | 组件化与可组合性 | 链接由既有记录提供，本轮未逐项抓取 |
| [From Naptime to Big Sleep](https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html) | 变体分析、SQLite | 既有记录 |
| [OpenSSF AIxCC 总结](https://openssf.org/blog/2025/08/14/openssf-at-black-hat-usa-2025-def-con-33-aixcc-highlights-big-wins-and-the-future-of-securing-open-source/) | 决赛结果 | 既有记录 |

### 5.3 查不到 / 未核实（C）

| 项 | 情况 |
|---|---|
| Phrack "Cyber Grand Shellphish" 正文 | `http://phrack.org/papers/cyber_grand_shellphish.html` 本轮返回 404；可用 [softsec 页面](https://softsec.org/publications/phrack2021-cyber-grand-shellphish/) 的摘要与 BibTeX，正文内容未核实 |
| Lacrosse 主仓 | 未找到可确认的公开主仓；只有 OSS-CRS registry 的组件线索 |
| BugBuster 细节 | 公开资料以访谈为主，未核实其"Super Patches"实现细节 |
| CVE-Bench 同名项目 | `giovannigatti.github.io/cve-bench` 与 arXiv/ICML 论文不是同一对象，未核实前者 |
| "CyberGym 99.4% 成功率" | 二手营销口径，不可与论文 ~20% 对比，未核实 |
| AIxCC 官方规则原文 | 本文评分细节来自 SoK；DARPA 原始规则页本轮未抓取，引用数字以 SoK 为准 |
| Atlantis 技术报告 PDF | 本轮未通读；其"8 个 patch agent"来自 SoK，"实际约 6 个"来自团队博客，两者需在引用时并列说明 |
