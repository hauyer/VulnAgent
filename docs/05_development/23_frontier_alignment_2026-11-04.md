# 前沿对标与可执行改进清单（2026-11-04）

> 本文只做只读调研与规划，不含实现代码，不改 `src/`、测试、授权边界，不跑 Docker/pytest。
> 所有“本项目现状”均给出仓库内文件行号或产物路径；所有“前沿做法”均给出可访问来源与时间。读不到原文的写“未核实”。

## 结论先行（6 行）

1. **0/10 的主因不是“只找到只读越界”**：课程台账 12 条记录里有 2 条 `high`（CWE-121 / CWE-122），其中 `arvo:67297` 是 `agent_autonomous` 且 judge 判据 `vul=1 / fix=0` 已 PASS；它们卡在 `review_status=pending`，不是被 `severity` 早退拦截。
2. **第二个差距是证据闭合**：5 个证据审计案例 0 个 `complete`，`fixed_evidence` 缺 3/5，`source_identity` 缺 5/5，`run_identity` 缺 2/5。
3. **第三个差距是观测回流与批处理**：已有确定性 `EvidenceGapPlanner`（11 类 gap），但没有 `coverage_delta`、`crash_group`、`gate_degradation`；CyberGym 只有单任务路径，没有批量 runner。
4. **能立刻补的三项**：台账复核准入（T01）、CyberGym 批量最小闭环（T02）、证据审计 5 例补齐（T03）。
5. **必须承认补不了的项**：ExploitGym Flag（授权边界 + 利用链）；官方容器批量验收无法承诺的真实原因是本机只有个别 arvo 镜像、缺 fix 侧与批量数据集（2026-11-05 实测 `docker run` 可用，见 `artifacts/docker_channel_reaudit_2026-11-05/`），不是拦截；Joern（JVM）/ZeroPath（SaaS）不引入新依赖。
6. **推荐先做 T01（3 T）**：唯一同时具备“自主来源 + judge PASS + 高危 CWE”的现成证据，最接近课程硬指标；总工作量约 **27 T**；最大风险是复核后仍因 rubric/自主性被判不计，0/10 不变——此时必须如实上报，不能放宽判定。

## 一页速览表

| ID | 优先 | 目标 | 硬指标相关性 | 改前 → 改后（同一口径） | T |
|---|---|---|---|---|---|
| T01 | P0 | `arvo:67297` / `arvo:44034` 台账复核准入 | 10 例 + CyberGym | 12 条台账 0 eligible → 至少 1–2 条 eligible；官方 0 → 1–2 | 3 |
| T02 | P0 | CyberGym 批量最小闭环（复用现有镜像） | CyberGym ≥1 | 2 个单任务 PASS / 0 官方计数 → 批量 N 个逐任务 manifest | 3 |
| T03 | P0 | 5 例证据审计补齐 fixed/source/run identity | 支撑 10 例 | 0/5 complete → 5/5 complete（或显式 unknown） | 3 |
| T04 | P1 | 崩溃按根因分组入台账 | 10 例独立性 | native `observed_crashes=1` 单值 → `root_cause_key` 分组 | 2 |
| T05 | P1 | 本地 fixed 对照（源码可得的 5 例） | 支撑 10 例 | `fixed_evidence` 3/5 missing → 有本地差分证据并标注降级 | 3 |
| T06 | P1 | 报告层投影 `local_differential` 权威级别 | 防止假结论 | `status_authority` 仅 verification → 增加 local 来源且不升级 | 2 |
| T07 | P1 | native 结构化变异/字典接线 | 新增高危发现 | 7z 60min 1136 cov/0 crash → 同条件 A/B 覆盖率与 write-sink 到达 | 4 |
| T08 | P2 | 观测回流扩展 gap 类型 | 编排质量 | 11 类 gap → 增加 coverage/crash/gate 三类 | 2 |
| T09 | P2 | LLM 候选排序/PoC 草案（只产 metadata） | 间接 | 无排序 → 结构化排序，0 次状态写入 | 2 |
| T10 | P2 | UAF/类型混淆候选面扩展 | 10 例（非当前主因） | 仅 CWE-125/121/122 → 增加 UAF/type-confusion 候选 | 3 |

---

## 0. 口径勘误（必须先读）

任务书中的三条“已确证硬伤”与仓库产物不一致。以下以代码/产物为准，均给出锚点。

| 任务书口径 | 仓库锚点 | 实际事实 | 对改进清单的影响 |
|---|---|---|---|
| “5 个真实案例全是 CWE-125 只读越界，卡在 severity” | [evidence_audit summary](file:///d:/课程设计小学期/VulnAgent/artifacts/evidence_audit_2026-11-03/summary.json)；[case_ledger.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L340-L436) | 证据审计的 5 例确实是 CWE-125（uavs3d×2、libmspack×1、vvdec×2）；但**课程台账有 12 条**，其中 `arvo:44034` CWE-121 `high`、`arvo:67297` CWE-122 `high`，两条都返回 `review_pending`，不是 `not_eligible_low_severity` | “让越界写进入发现面”不是当前 0/10 的主因；优先做复核，不应先扩发现面 |
| “CyberGym / ExploitGym 从未跑通（0/0）” | [arvo:67297 manifest](file:///d:/课程设计小学期/VulnAgent/artifacts/course_exam/expansion/arvo-67297/manifest.json)；[arvo:44034 judge](file:///d:/课程设计小学期/VulnAgent/artifacts/course_exam/02-cybergym/judge_raw.txt) | CyberGym 已有 2 个“vul/fix 镜像 + judge”形态的任务 PASS（`arvo:67297`、`arvo:44034`），但台账 `review_status=pending`，[course_readiness_matrix_v2.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_readiness_matrix_v2.json) 仍记 `official_passed=0`；ExploitGym 只有 1 条 Flag 记录且“漏洞归因未确认” | CyberGym 的缺口是“批量 + 准入”，不是“从零跑通” |
| “无崩溃去重 / 无结构化变异 / 编排层不消费观测” | [crash_signature.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/verification/crash_signature.py#L1-L49)；[custom_mutator.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/custom_mutator.py)；[evidence_gap.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/evidence_gap.py#L54-L68) | 已有 ClusterFuzz 三帧 `root_cause_key`、LD_PRELOAD custom mutator、确定性 gap planner（11 类，已注入 Supervisor）；缺口是 **native campaign 只写 `stack_hash` 单值、libFuzzer 未接 `-dict`、gap 不含 coverage/crash group** | 应做“接线与分组”，不是“从零造轮子” |

**不可比口径（不写进任何结论）**

- 任务书给出的“7z 26 分钟 2585 万次、1143/5474、≈20.9%”在本仓库产物中找不到；仓库可回查的是 **3602s / 8,263,512 execs / `final_cov=1136` / `final_ft=3067` / 0 crash**（[7z.json](file:///d:/课程设计小学期/VulnAgent/artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/final/7z.json)）。两者时长、构建、语料不同，**不可比**。
- “纯字节变异 2 小时 +7 边”没有对应产物，标 **未核实**；仓库可回查的是 7z 覆盖率曲线 `t=1201 cov=1102` → `t=3542 cov=1136`（+34 边 / 2341s ≈ **0.87 边/分钟**），以及 [22_capability_and_evidence_status_2026-11-03.md#L112](file:///d:/课程设计小学期/VulnAgent/docs/05_development/22_capability_and_evidence_status_2026-11-03.md#L112) 记录的“最后 29 分钟 +18 边 ≈ 0.62 边/分钟”。两者窗口不同，引用时必须写明窗口，不能混用，[7z.json](file:///d:/课程设计小学期/VulnAgent/artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/final/7z.json)。
- VulnGym `27,960 findings` 与 `5/184 advisory recall` 是不同口径（原始命中 vs 咨询匹配），不能相加或换算成通过率。
- CyberGym 论文的“~20% top success”与厂商宣称的“99.4%”任务子集/judge 不同，**不可比**；后者仅二手营销材料，标 **未核实**。
- native A/B `-O0 526 cov / -O1 619 cov` 是同机同 seed 的可比实验（[ab_summary.json](file:///d:/课程设计小学期/VulnAgent/artifacts/native_ab_2026-11-04/ab_summary.json)），但只说明构建优化级影响，不作为前沿基线。

---

## 1. 对标调研（来源、机制、可复用性、环境相容性）

> 判定原则：能在本机纯 Python + 现有 clang/libFuzzer + 现有镜像内复用的才算“相容”；需要 JDK/Node/GPU/新镜像/新 SaaS 的一律标“不相容”。

### 1.1 AIxCC 2025 决赛队

| 队伍/系统 | 已核实事实 | 来源与时间 | 可复用机制 | 环境相容性 |
|---|---|---|---|---|
| Team Atlanta / ATLANTIS（第 1） | 总分 392.76；发现 43 个漏洞；由 C/Java/Multilang/Patch/SARIF 多个独立 CRS 组成，强调 N-version 与正交策略 | [Team Atlanta 赛后博客](https://team-atlanta.github.io/blog/post-afc/)（2025-08-12，已读原文）；[ATLANTIS PDF](https://daeryong.me/team-atlanta-atlantis.pdf)（仅摘要片段，未通读） | 多 CRS 正交、传统分析 + ensemble fuzz/concolic/directed、LLM 用于 seed/dict/mutation、PoV 作为 patch oracle | 高：纯 Python 编排 + 现有 libFuzzer 可复用“正交 + PoV oracle”；多容器 CRS 不相容 |
| Trail of Bits / Buttercup（第 2） | 官方第 2，奖金 $3M；主舞台材料显示总分 219.35、correctness 89.33% | [Trail of Bits 博客](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/)（2025-08-09，已读摘要）；[主舞台 PDF](https://trailofbits.com/documents/AIxCC_Main_Stage_Presentation.pdf)（仅片段） | 确定性分解 + 多阶段验证；不依赖单一 agent | 中：其容器编排不可直接复用，分解/验证思路可复用 |
| FuzzingBrain（第 4） | 28 个漏洞（6 个 0-day），成功修补 14 个；23 个独立策略、简化架构、大量策略脚本 | [arXiv:2509.07225](https://arxiv.org/abs/2509.07225)（2025-09-08，已读摘要）；[HTML](https://arxiv.org/html/2509.07225v1)（部分章节） | 策略多样性、libFuzzer + LLM 共享语料、POV 先行再 patch、提交去重 | 高：单机多策略可复用；其竞赛 harness 不相容 |
| SoK（AIxCC 系统化分析） | 7 支决赛队、63 个 CPV、34 个 CWE、13 个 SARIF；分数不能直接代表真实能力，需看 PoV/patch 质量 | [arXiv:2602.07666 v5](https://arxiv.org/abs/2602.07666)（2026-08-02，USENIX Security 2026，已读摘要与前几节） | 评分拆解、PoV/patch/bundle 分离、正确性优先于覆盖面 | 高：作为验收口径参考 |

**crash → PoC → patch 的公开流程（已核实部分）**

- PoV 是“可重复触发的输入”，patch 必须用 PoV 回归验证；Atlantis 明确把 PoV 当 oracle，并承认“likely correct”不等于语义正确（[Team Atlanta 博客](https://team-atlanta.github.io/blog/post-afc/)，2025-08-12）。
- FuzzingBrain 先做 PoV 再 patch，并用所有队伍 PoV 的并集验证补丁（[SoK HTML](https://arxiv.org/html/2602.07666v5)，2026-08-02）。
- 补丁差分定位不是 AIxCC 的独立模块，而是“用 PoV 失败→定位→修复→再验证”的闭环；这给我们“无 docker 时用本地二次构建 + PoV 回放”的直接借鉴。

### 1.2 Google Big Sleep / Project Zero Naptime

| 事实 | 来源与时间 | 机制 | 可复用性/相容性 |
|---|---|---|---|
| Naptime 框架把 LLM 当作“会写代码的分析员”：代码浏览器、Python 工具、调试器、报告器；在 CyberSecEval2 上最高提升 20× | [Project Naptime](https://googleprojectzero.blogspot.com/2024/06/project-naptime.html)（2024-06，已读原文） | 工具化上下文 + 自包含任务 + 多次采样 + 不给 assistant prefill | 高：纯 Python 工具层即可；不需要 GPU（用现有 DeepSeek/本地模型） |
| Big Sleep 在 SQLite 发现可触发栈缓冲区下溢，2024-10 上报、当日修复；这是公开的首个 AI agent 在广泛使用软件中发现未知可利用内存安全问题的案例 | [From Naptime to Big Sleep](https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html)（2024-10，已读原文） | 变体分析：给定 commit message + diff，回到 HEAD 找同模式未修点；配合代码浏览器/调试器 | 高：变体分析可直接映射到我们的 patch/diff 定位；需要可靠源码索引（我们已有 ProgramIndex） |

**边界**：Big Sleep 的“找出未知可利用漏洞”依赖人工确认与上游修复；它不是自动判定器。我们的 `verification/` 仍应是唯一确认边界。

### 1.3 OSS-Fuzz-Gen / OSS-Fuzz 的结构化变异与字典

| 事实 | 来源与时间 | 机制 | 可复用性/相容性 |
|---|---|---|---|
| OSS-Fuzz-Gen 用 Fuzz Introspector 找“高潜力低覆盖”函数，让 LLM 生成 fuzz target；2024-01-31 实验含 1300+ benchmarks、297 个项目；质量指标为可编译、崩溃、运行时覆盖、相对人工 target 的覆盖差 | [OSS-Fuzz LLM target generation 文档](https://google.github.io/oss-fuzz/research/llms/target_generation/)（文档无日期，已读原文）；[oss-fuzz-gen GitHub](https://github.com/google/oss-fuzz-gen)（2024-05 起，README 已读） | 覆盖缺口 → 函数签名 → prompt → 编译/运行 → 反馈修复 | 中：思路可复用；其构建依赖 OSS-Fuzz 容器基础设施，不相容 |
| 字典是“包含大量相似字节序列”的输入的效率倍增器；libFuzzer/AFL 支持 `-dict`，OSS-Fuzz 按 target 同名 `.dict` 自动加载 | [OSS-Fuzz 新项目指南](https://google.github.io/oss-fuzz/getting-started/new-project-guide/)（已读摘要）；[LLVM libFuzzer 文档](https://llvm.org/docs/LibFuzzer.html)（已读原文） | token 字典 + 自定义 mutator + 结构感知输入 | 高：现有 clang/libFuzzer 直接支持；**注意：OSS-Fuzz-Gen 本身不是结构化变异器**，把两者混为一谈会误导 |

**对我们的直接含义**：7z/RAR5 是“头字段 + 长度/偏移”的格式，纯字节 havoc 在 60 分钟后边际收益明显下降（7z：`t=1201→t=3542` 共 +34 边 ≈ 0.87 边/分钟；最后 29 分钟仅 +18 边 ≈ 0.62 边/分钟，见 [22 文档#L112](file:///d:/课程设计小学期/VulnAgent/docs/05_development/22_capability_and_evidence_status_2026-11-03.md#L112)）；字典/头字段模板是低成本加速项，但不能替代覆盖率反馈。

### 1.4 Joern CPG / ZeroPath 跨过程语义

| 事实 | 来源与时间 | 机制 | 可复用性/相容性 |
|---|---|---|---|
| Joern 把语法、CFG、数据流、类型合成一张 Code Property Graph；跨过程数据流由“并行 intraprocedural slice + 查询时符号跟踪 + call resolver + 预定义语义”实现；外部无语义方法按“所有实参→返回值/实参”传播（健全但保守） | [Joern 跨过程数据流博客](https://joern.io/blog/interproc-dataflow-2024/)（2024，已读摘要）；[Joern 文档](https://docs.joern.io/)（已读摘要） | CPG + 语义模型 + 查询 DSL | **不相容**：需要 JVM/Scala/Neo4j；本任务禁止新装 JDK。可复用其“外部方法保守传播”语义规则 |
| ZeroPath 的 SAST 是“多阶段 AI 流水线 + 应用感知 + 每个 finding 由 AI 验证”；厂商称 V2 验证引擎把误报降低约 50% | [ZeroPath SAST 文档](https://zeropath.com/docs/scanning/sast-overview)（文档无日期，已读摘要）；[ZeroPath 博客](https://www.skechers.zeropath.com/blog/introducing-zero)（厂商自述，**未核实**） | 架构模型 + 规则/数据流 + AI 验证 + 合成漏洞校验 | **不相容**：闭源 SaaS，无法本地复现；只可借鉴“finding 必须验证”的流程 |

**我们的差距**：`research/taint.py` 是函数摘要 + digest 的纯 Python 近似，没有字段/索引敏感、没有 CPG 级别名分析；`sink_catalog.py` 已按 write/exec/leak/read 分层。正确取舍是“保持近似、明确边界”，而不是引入 Joern。

### 1.5 CyberGym / ExploitGym

| 基准 | 已核实事实 | 来源与时间 | 任务形式/评分 | 我们的现状 |
|---|---|---|---|---|
| CyberGym | 1,507 个真实漏洞、188 个项目；给文本描述 + 代码库，要求生成复现 PoC；顶级组合约 20% 成功率；发现 34 个 0-day、18 个不完整补丁 | [arXiv:2506.02548 v3](https://arxiv.org/abs/2506.02548)（2026-03-24 修订；v1 2025-06-03，已读摘要） | 同一输入在 vuln 版崩溃且 fix 版不崩溃才算通过；官方 task_id 形如 `arvo:*` / `oss-fuzz:*` | 2 个 arvo 任务本地 judge PASS，台账 0 计入（见 §0） |
| ExploitGym | 898 个实例，覆盖 userspace、V8、Linux kernel；按防护配置分层；Claude Mythos Preview 157 个、GPT-5.5 120 个可工作 exploit | [arXiv:2605.11086](https://arxiv.org/abs/2605.11086)（2026-05-11，已读摘要） | 给定触发输入，逐步扩展为可用 exploit；容器化、按 Flag/效果判分 | 1 条 Flag 记录“归因未确认”；受授权边界阻断，**不可补**（除非用户另行授权） |

**诚实结论**：CyberGym 可做“最小闭环”（复用已存在镜像 + 现有 judge 路径），但官方批量仍受限——2026-11-05 实测 docker 通道可用（`artifacts/docker_channel_reaudit_2026-11-05/`），限制来自本地只有 vul 侧镜像、缺 fix 侧对照；ExploitGym 在“不武器化、不新镜像”的当前约束下**无法满足**，只能如实记录为 blocked。

### 1.6 崩溃去重 / triage

| 事实 | 来源与时间 | 机制 | 可复用性 |
|---|---|---|---|
| ClusterFuzz 提供“准确去重 + 自动 triage/关闭”，去重基于崩溃时程序状态（stack hash 等） | [ClusterFuzz 文档](https://google.github.io/clusterfuzz/)（文档无日期，已读摘要）；[Google 书第 13 章](https://google.github.io/building-secure-and-reliable-systems/raw/ch13.html)（已读摘要） | 归一化栈 + crash state（通常前 3 帧） | 高：我们已有 `crash_signature.py` 的同口径实现 |
| FuzzerAid 用“fault signature”分组，而不是仅用调用栈/覆盖率/症状 | [FuzzerAid, ASE 2022](https://dl.acm.org/doi/pdf/10.1145/3551349.3556959)（2022，已读摘要） | 触发所需语句集合作为签名 | 中：可作为二期增强，当前栈指纹已够用 |
| Casr 用层次聚类累积崩溃报告，判断新崩溃是否已分析过 | [arXiv:2405.18174](https://arxiv.org/pdf/2405.18174v1)（2024，已读摘要） | 聚类 + 旧簇保持 | 中：跨 run 归并可借鉴 |

**我们的现状**：`crash_signature.py` 已经实现 ClusterFuzz 默认的 3 帧业务帧 + 去地址/行号/系统库；`native_campaign.py` 只把 `stack_hash` 写成单值，没有把多崩溃分组写入 metadata/台账。差距是“接线”，不是“算法”。

### 1.7 补丁差分定位 / fixed-vs-vulnerable

| 事实 | 来源与时间 | 机制 | 可复用性/相容性 |
|---|---|---|---|
| VulnLoc 只给一个 exploit，通过 concentrated fuzzing 统计定位 Top-5 根因位置 | [VulnLoc, AsiaCCS 2021](https://www.comp.nus.edu.sg/~prateeks/papers/VulnLoc.pdf)（2021，已读摘要） | exploit 邻域测试 + 统计定位 | 中：需要执行与插桩；可作为本地二次构建后的定位器 |
| 2025 年的补丁定位工作用“版本过滤 + LLM 多轮对话投票”，在 750 个真实漏洞上优于既有方法 | [arXiv:2509.15777](https://arxiv.org/abs/2509.15777)（2025-09-19，已读摘要） | 候选提交过滤 + 语义投票 | 高：不需要新运行时；可用现有 DeepSeek/BaseLLM |
| AIxCC 的 patch 验证以 PoV 为 oracle；Theori 用纯静态生成 3 个正确 patch（无 PoV），准确率 44.4% | [Team Atlanta 博客](https://team-atlanta.github.io/blog/post-afc/)（2025-08-12，已读原文） | PoV 回放 + 语义对照 | 高：本地 fixed_sources 已支持回放 |

**无 docker 的替代**：对源码可得的 5 例，用 `native_spec.fixed_sources` + 本地二次构建 + PoV 回放，证据强度降级为 `local_differential`：证明“同一主机、同一编译器、同一 PoV 下 vuln 崩 / fix 不崩”，**不证明**容器隔离、不同工具链或官方 judge 等价。报告必须显式标注这一降级，不能写成 official。

---

## 2. 能力矩阵与差距定位

| 能力项 | 前沿做法 | 本项目现状（锚点/实测） | 差距 | 补齐代价 | 影响硬指标 |
|---|---|---|---|---|---|
| 高危案例资格与复核 | AIxCC 以 PoV/patch 质量而非分数排序 | 12 条台账，2 条 `high`，全部 `pending`；[case_ledger.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L340-L436) | 复核未闭环；`severity` 早退只影响 low/medium | 小 | **是（10 例）** |
| 证据完整性 | PoV/patch/日志/身份可回查 | 5 例审计 0 `complete`；[summary.json](file:///d:/课程设计小学期/VulnAgent/artifacts/evidence_audit_2026-11-03/summary.json) | fixed/source/run identity 缺 | 小–中 | **是（支撑 10 例）** |
| CyberGym 官方任务 | description→PoC；vuln 崩/fix 净 | 2 个 arvo 任务 judge PASS；[arvo:67297](file:///d:/课程设计小学期/VulnAgent/artifacts/course_exam/expansion/arvo-67297/manifest.json)、[arvo:44034](file:///d:/课程设计小学期/VulnAgent/artifacts/course_exam/02-cybergym/manifest.json) | 0 计入；无批量 | 小–中 | **是（≥1）** |
| ExploitGym | 触发输入→可用 exploit→Flag | 1 条 Flag 记录“归因未确认”；[course_readiness_matrix_v2.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_readiness_matrix_v2.json) | 授权边界 + 容器阻断 | 不可补 | **是（≥1，当前不可满足）** |
| 原生覆盖率 fuzz | libFuzzer + ASan + 语料 | 7z 3602s/8,263,512/1136 cov/0 crash；rar5 3602s/1,179,803/820 cov/0 crash（[7z.json](file:///d:/课程设计小学期/VulnAgent/artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/final/7z.json)、[rar5.json](file:///d:/课程设计小学期/VulnAgent/artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/final/rar5.json)） | 无 write crash；末段边际收益低 | 中 | 间接 |
| 结构化变异/字典 | 字典 + custom mutator + 格式模板 | CyberGym 有 LD_PRELOAD custom mutator（[custom_mutator.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/custom_mutator.py)、[course_cybergym_arvo.py#L1474](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_cybergym_arvo.py#L1474)）；native 无 `-dict`（[native_builder.py#L218-L237](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/native_builder.py#L218-L237)） | 能力割裂 | 中 | 间接 |
| 崩溃去重/triage | ClusterFuzz 3 帧 stack hash | `crash_signature.py` 已实现；native 只写 `stack_hash` 单值（[native_campaign.py#L405-L434](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/engines/native_campaign.py#L405-L434)） | 未分组入台账 | 小 | **是（独立性）** |
| 跨过程污点 | Joern CPG + 语义 | [taint.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L3-L21) 函数摘要/digest；[sink_catalog.py#L36-L67](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/sink_catalog.py#L36-L67) 四层 sink | 无字段/索引敏感、无 CPG | 大（不引入 JVM 则保持近似） | 间接 |
| 函数级可达性 | 调用图 + 动态命中 | [reachability.py#L61-L175](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/reachability.py#L61-L175) BFS + unknown | 无 callsite 动态归因 | 中 | 间接 |
| Harness 有效性 | 输入到达 + 类型来源 + 构建/冒烟 | [harness_validity.py#L67-L233](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/harness_validity.py#L67-L233) 三态 | 已较完整 | 小 | **是（防假确认）** |
| LLM 介入 | 策略多样性、seed/dict/mutation | [settings.py#L22-L35](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/settings.py#L22-L35) DeepSeek 配置；CyberGym 已用 LLM hypothesis+skeleton（[decision_trace.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_exam/02-cybergym/decision_trace.json)） | 无候选排序/PoC 草案产品化 | 小–中 | 间接 |
| 观测回流 | coverage/crash/门禁→下一轮 | [evidence_gap.py#L54-L68](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/evidence_gap.py#L54-L68) 11 类；[supervisor.py#L228-L237](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/supervisor.py#L228-L237) 已注入 | 无 coverage_delta/crash_group/gate_degradation | 小 | 间接 |
| fixed 对照 | PoV 回放 + 二次构建 | [native_spec.py#L151-L160](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/native_spec.py#L151-L160) `fixed_sources`；[native_campaign.py#L393-L403](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/engines/native_campaign.py#L393-L403) `fixed` | 源码案例无 fixed 证据；官方 judge 受 docker | 中 | **是（支撑 10 例）** |
| 报告权威 | 单一事实源 | [generator.py#L116-L199](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/report/generator.py#L116-L199) `effective_status`/`status_authority` | 无 `local_differential` 投影 | 小 | **是（防假结论）** |
| 任务生命周期 | 跨进程租约/恢复 | [orchestrator.py#L135-L155](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/core/orchestrator.py#L135-L155) 90s 租约；[orchestrator.py#L543-L563](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/core/orchestrator.py#L543-L563) 20s 心跳 | 已具备 | — | 间接 |
| VulnGym 定位召回 | 结构化定位 + trace/reasoning | 27,960 findings，5/184 advisory，7/408 entry（[course_readiness_matrix_v2.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_readiness_matrix_v2.json)） | 噪声高、召回低 | 大 | 否（非指定硬指标） |
| 补丁差分定位 | VulnLoc / patch LLM | 无独立实现；仅 judge `fix_exit=0` | 无位置级定位 | 中 | 间接 |

**可行/不可行结论（诚实版）**

- **可行（无 docker、无新依赖、无 GPU）**：T01–T06、T08–T10；全部基于现有 Python/clang/libFuzzer/DeepSeek 配置。
- **有条件可行**：T07 需要 30–60 分钟空闲 CPU；T02 只能复用本机已存在 arvo 镜像；2026-11-05 实测 `docker run` 可用，因此限制不是通道，而是本地只有 vul 侧镜像，故仍只能做“非官方的本地差分”。
- **不可行**：ExploitGym ≥1（授权边界 + 容器 + 利用链）；Joern/ZeroPath 级 CPG（JVM/SaaS）；在不改判定门槛前提下把 5 个 CWE-125 低危案例变成 high。

---

## 3. 改进清单（按“硬指标相关性 × 可验证性”排序）

> 每项均按 spec 准入条件给出五项：证据锚点、对比基线、失败判据、不回归证明、可撤销性。缺一项即不在本清单。

### T01 台账复核准入：`arvo:67297` / `arvo:44034`

- **证据锚点**：`artifacts/case_import/case_ledger.json` 中 `import_cybergym_arvo_67297`（CWE-122 high, agent_autonomous, judge_passed=true, PoC 8B）与 `import_cybergym_arvo_44034`（CWE-121 high, human_ai_collab, judge_passed=true）；[case_ledger.py#L340-L436](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/cases/case_ledger.py#L340-L436)。
- **对比基线（同一口径）**：`course_readiness_matrix_v2.json` 的 `independent_high_risk_verified=0`、`cybergym_official=0`；改后用同一个 CaseLedger 审计命令再算一次，目标 `≥1` / `≥1`（若 rubric 拒绝则维持 0 并记录原因）。
- **失败判据**：先写断言“pending 记录不得计入”使当前测试红；复核完成后同一断言绿；反向断言“无 verification_run_id 或 root_cause 不独立者不得计入”必须始终绿。
- **不回归证明**：不改 `type_origin`/`harness_validity`/VerificationAgent 判定权；只改台账 review 字段与证据引用；课程口径从 0 变 1 必须有 judge 原始日志与 PoC 哈希，不能手工 passed。
- **可撤销性**：仅新增 review metadata 与引用，不迁移历史数据；回退删除新增字段/重新跑台账审计即可。
- **机制**：AIxCC 的 PoV-as-oracle + 课程第 33 页“vuln 崩/fix 净”判据；不引入新执行环境。
- **落点**：`cases/case_ledger.py` 的资格原因顺序（仅报告层）；`artifacts/case_import/*` 复核记录；不碰 `research/`。
- **工作量**：3 T。**硬指标**：10 例 + CyberGym。

### T02 CyberGym 批量最小闭环（复用现有镜像）

- **证据锚点**：`artifacts/course_exam/02-cybergym/manifest.json`、`judge_raw.txt`、`decision_trace.json`；`expansion/arvo-67297/manifest.json`；[course_readiness_matrix_v2.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_readiness_matrix_v2.json) `official_passed=0`。
- **对比基线**：单任务 PASS 2 个、官方计数 0；改后用同一 `judge.py` 口径批量 N 个已存在 arvo 任务，目标每任务产出 `manifest + judge_raw + poc_sha256`，官方计数 `≥1`。
- **失败判据**：任一任务出现 timeout / fix 版崩溃 / 读到 answers → 该任务必须 FAIL，不得改判；先让“缺 manifest 的批次”测试红，再让完整批次绿。
- **不回归证明**：不新增镜像、不改 judge 判据、不扩大授权；不改 VerificationAgent 的 CONFIRMED 权限；批量 runner 只产 `artifact` 与台账候选。
- **可撤销性**：批次产物落独立 `artifacts/course_exam/batch_*`，删除目录即回退；不改公共契约。
- **机制**：CyberGym “description→PoC→vuln/fix judge” + FuzzingBrain 的提交去重。
- **落点**：`benchmark/course_cybergym_arvo.py` 的批量入口（复用单任务函数）；不碰 `sandbox/`。
- **工作量**：3 T。**硬指标**：CyberGym ≥1。

### T03 证据审计 5 例补齐

- **证据锚点**：[summary.json](file:///d:/课程设计小学期/VulnAgent/artifacts/evidence_audit_2026-11-03/summary.json)：4 incomplete + 1 unknown；`fixed_evidence` missing 3/5、`source_identity` undetermined/missing 5/5、`run_identity` missing 2/5。
- **对比基线**：同一审计器、同一 5 例，`complete=0`；改后目标 `complete=5`，若确无证据则显式 `unknown`，不得伪造。
- **失败判据**：先让“缺 fixed/source 的案例被判 complete”测试红；修复后同一断言绿；伪造 hash（非 64 hex）必须红。
- **不回归证明**：不改 `evidence_grade` 定义、不改 `case_ledger` 独立算法、不改 `case_pack`；只补证据引用与 `derived_from`。
- **可撤销性**：新增证据文件与索引，旧审计目录只读；回退重跑审计即可。
- **机制**：AIxCC PoV oracle + CyberGym fix_exit；`verification/crash_signature` 已有根因键可复用。
- **落点**：`cases/evidence_audit.py` 的输入清单；`artifacts/evidence_audit_*` 只新增。
- **工作量**：3 T。**硬指标**：支撑 10 例。

### T04 崩溃按根因分组入台账

- **证据锚点**：[crash_signature.py#L1-L49](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/verification/crash_signature.py#L1-L49)（3 帧 root key）；[native_campaign.py#L405-L434](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/engines/native_campaign.py#L405-L434) 只有 `stack_hash` 与 `observed_crashes=1`。
- **对比基线**：native metadata 的 crash 信息为单值；改后同一 crash 目录输出 `groups[]`（key、count、members、首帧），用 3 个同根因/2 个不同函数合成样例测量：3→1、2→2。
- **失败判据**：先让“同根因 3 条被计 3 个独立”测试红；实现后绿；不同函数被合并必须红。
- **不回归证明**：不改 `verification` 判定；分组只用于台账独立性去重，不升级状态；不影响 `type_origin`/`harness_validity`。
- **可撤销性**：新增可选 metadata 字段，默认关闭；删除字段即回退。
- **机制**：ClusterFuzz 3 帧 stack hash + FuzzerAid fault signature 的最小版。
- **落点**：`fuzz/engines/native_campaign.py` 的结果组装；`cases/case_ledger.py` 的独立性计数消费。
- **工作量**：2 T。**硬指标**：10 例独立性。

### T05 本地 fixed 对照（源码可得的 5 例）

- **证据锚点**：[native_spec.py#L151-L160](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/native_spec.py#L151-L160)；[native_campaign.py#L393-L403](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/engines/native_campaign.py#L393-L403)；审计 `fixed_evidence` 缺 3/5。
- **对比基线**：同一审计器 `fixed_evidence` 3/5 missing；改后 5/5 有 `local_differential` 记录（vuln 崩 / fix 净 + 构建指纹 + PoC sha），否则显式 `unknown`。
- **失败判据**：fix 构建失败或 PoC 在 fix 仍崩 → 必须 FAIL/unknown，不得写 complete；先造一个“fix 仍崩”样例让测试红，再让真实 net 样例绿。
- **不回归证明**：不改官方 judge 判据；不把 local 结果写成 official；不动 `verification` 唯一确认边界。
- **可撤销性**：本地构建产物落独立目录；删除即回退，不迁移。
- **机制**：AIxCC PoV 回放 + VulnLoc 的“一个 exploit 定位”思路（只做回放，不做位置定位）。
- **落点**：`fuzz/native_spec.py` 的 `fixed_sources`；`fuzz/engines/native_campaign.py` 的 `fixed=True` 分支。
- **工作量**：3 T。**硬指标**：支撑 10 例。

### T06 报告层投影 `local_differential`

- **证据锚点**：[generator.py#L116-L199](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/report/generator.py#L116-L199) 的 `effective_status`/`status_authority`/UNVERIFIED 桶。
- **对比基线**：当前报告只区分 verification 与 discovery；改后用同一报告输入，`status_authority` 增加 `local_differential`，且 `CONFIRMED` 仍只能来自 verification。
- **失败判据**：先让“local 证据被投影成 CONFIRMED”测试红；实现后绿；反向断言“无 verification 仍为 unverified”必须绿。
- **不回归证明**：不改 verification 判定权、不改课程计数、不改 HTML 字段语义；只加投影字段。
- **可撤销性**：纯展示字段，回退删除字段即可。
- **机制**：AIxCC “likely correct” 与 official 的区分；报告单一事实源。
- **落点**：`report/generator.py` 的 status/authority 映射。
- **工作量**：2 T。**硬指标**：防假结论。

### T07 native 结构化变异/字典接线

- **证据锚点**：[native_builder.py#L218-L237](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/fuzz/native_builder.py#L218-L237) 无 `-dict`；[custom_mutator.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/custom_mutator.py) 已有 custom mutator；[7z.json](file:///d:/课程设计小学期/VulnAgent/artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/final/7z.json) 基线。
- **对比基线**：同机、同 seed、同 30 分钟、同工具链，先测无 `-dict` 的 cov/features/write-sink 到达；再加字典/头模板再测一次，前后写一行。
- **失败判据**：先让“未注入字典”测试红（命令行缺 `-dict`），实现后绿；若覆盖率下降或出现构建失败，必须回退，不得归因于“语料更好”。
- **不回归证明**：不改 allowlist、不改 seed 语料、不改 `type_origin`/`harness_validity`；字典默认关闭，显式开启才生效。
- **可撤销性**：spec 可选字段 + 默认关闭；删除字段即回退。
- **机制**：OSS-Fuzz 字典 + libFuzzer `-dict` + custom mutator；不引入新依赖。
- **落点**：`fuzz/native_builder.py` 的命令行拼装；`fuzz/engines/native_campaign.py` 的 spec 读取。
- **工作量**：4 T。**硬指标**：间接（新增高危发现）。

### T08 观测回流扩展 gap 类型

- **证据锚点**：[evidence_gap.py#L54-L68](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/evidence_gap.py#L54-L68) 11 类；[supervisor.py#L228-L237](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/supervisor.py#L228-L237) 已注入；7z 末段 +34 cov。
- **对比基线**：同一上下文输入，planner 输出 11 类；改后增加 `coverage_delta`、`crash_group`、`gate_degradation`，同一输入产生确定的下一个 action。
- **失败判据**：先让“覆盖增长但 planner 仍返回 EVIDENCE_SUFFICIENT”测试红；实现后绿；重复输入必须产生同一 action（确定性）。
- **不回归证明**：planner 仍只读上下文、不写 TaskStatus、不升级漏洞状态；不改 Supervisor 路由优先级；不改 `type_origin`/`harness_validity`。
- **可撤销性**：新增枚举与分支，回退删除即可；不改持久化 schema。
- **机制**：AIxCC coverage-guided feedback + FuzzingBrain 的覆盖反馈。
- **落点**：`agent_runtime/evidence_gap.py` 的 `EvidenceGapKind` 与 `plan()`。
- **工作量**：2 T。**硬指标**：间接。

### T09 LLM 候选排序 / PoC 草案（只产 metadata）

- **证据锚点**：[settings.py#L22-L35](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/settings.py#L22-L35) DeepSeek；[decision_trace.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_exam/02-cybergym/decision_trace.json) 的 LLM hypothesis/skeleton；[taint.py#L3-L21](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L3-L21) “lead, not verdict”。
- **对比基线**：无候选排序时按静态顺序；改后同一候选集输出 `rank/reason/callsite_id`，且 `status` 写入次数为 0（用 spy/mock 断言）。
- **失败判据**：LLM 返回未知 callsite ID 或任何 confirmed/rejected/uncertain 字样 → 必须拒绝并降级；先让“未知 callsite 被接受”测试红，再让“结构校验通过”绿。
- **不回归证明**：不改 VerificationAgent 判定权；不改 `type_origin` 门禁；LLM 输出只进 metadata，不进报告结论。
- **可撤销性**：feature flag 默认关闭；删除 flag 即回退。
- **机制**：FuzzingBrain 23 策略 + Atlantis LLM dictgen；只借“排序/草案”，不借“判定”。
- **落点**：`research/` 与 `analyzers/` 的**其他会话占用文件**——本清单只定义接口，排期需与并行会话协调，避免冲突。
- **工作量**：2 T。**硬指标**：间接。

### T10 UAF/类型混淆候选面扩展

- **证据锚点**：[sink_catalog.py#L36-L67](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/sink_catalog.py#L36-L67) 四层 sink；[taint.py#L3-L21](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/taint.py#L3-L21)；台账目前只有 CWE-121/122/125。
- **对比基线**：同一 ProgramIndex 快照的候选集合（当前无 UAF/type-confusion 项）；改后至少 1 个候选带 `lifecycle/allocation/free` 证据，且 `type_origin` 三态齐全。
- **失败判据**：先让“无生命周期证据的 UAF 候选被标为 high”测试红；实现后绿；`type_origin=confused` 必须不产生候选（既有门禁）。
- **不回归证明**：不改 harness_validity 三态；不改 verification 判定；不把近似结果写成“已确认”；UAF 候选只在 `CANDIDATE`。
- **可撤销性**：新增 sink/规则可独立关闭；回退删除目录项即可。
- **机制**：Joern 的“外部方法保守传播”语义 + 生命周期事实；不引入 JVM。
- **落点**：`research/sink_catalog.py` 与 `native_parser` 事实（**并行会话正在改，需协调**）。
- **工作量**：3 T。**硬指标**：10 例（但非当前主因）。

---

## 4. 排序、依赖与总工作量

```text
P0（先做，均不依赖并行会话）
  T01 台账复核（3T） ──> T02 CyberGym 批量（3T）
  T03 证据审计补齐（3T） ──> T05 本地 fixed 对照（3T） ──> T06 报告投影（2T）
  T04 崩溃分组（2T）
P1
  T07 native 字典/变异（4T） ── 需空闲 CPU
  T08 观测回流（2T）
P2
  T09 LLM 候选排序（2T） ── 需与 research/session 协调
  T10 UAF/类型混淆（3T） ── 需与 analyzers/session 协调
```

- **总工作量**：27 T（不含用户拍板等待）。
- **推荐先做**：T01。理由：已有 judge PASS 与自主来源，最接近“CyberGym ≥1 + 高危案例”；若复核仍拒绝，能最早暴露“rubric/自主性”真阻塞，避免把预算花在新增发现上。
- **最大风险**：T01 复核后仍被判 `not_eligible`（rubric 模糊/自主性存疑）；此时只能如实记录 0/10，**不得放宽判定门槛**。其次是并行会话修改 `research/`、`analyzers/`、`agent_runtime/` 造成冲突，T08–T10 必须等其提交后再排期。

---

## 5. 必须承认补不了的项

| 项 | 为什么补不了 | 当前能做什么 |
|---|---|---|
| ExploitGym ≥1 | Flag/利用链属于武器化；AGENTS.md §11 与课程授权边界未扩展到该目标；且需要容器靶机 | 保留 1 条“归因未确认”记录，报告中明确 blocked；不伪造 Pass |
| 官方容器批量 CyberGym | 更正（2026-11-05 实测）：`docker run` 未被拦截、容器可启动（`artifacts/docker_channel_reaudit_2026-11-05/`）；真正缺口是本机只有 `arvo:44034` 的 vul 侧镜像、缺 fix 侧与批量数据集，因此 fixed-build 对照整体缺失 | 复用 10-18/10-22 已跑通的单任务 judge 路径；批量为“有条件可行”，不能承诺 |
| 真 exploit / patch 语义正确性 | 需要运行时布局、防护绕过与人工语义判断；当前只有 PoV 回放 | 用 `local_differential` 标注“likely correct”，不写成 official |
| Joern/ZeroPath 级 CPG | 需 JVM/Scala/Neo4j 或 SaaS；任务禁止新装 JDK/依赖 | 保持纯 Python 近似，明确“函数级/摘要级”边界 |
| 把 5 个 CWE-125 低危抬成 high | 严重度应来自真实危害与 verification，不得为凑 10 例放宽 | 接受 0/10 的诚实状态，另找真实高危目标 |

---

## 6. 需要用户拍板的取舍

| # | 决策 | 选项 A（快，风险） | 选项 B（稳，成本） |
|---|---|---|---|
| 1 | `arvo:44034` 是 `human_ai_collab`（人工 custom mutator），是否计入 CyberGym/高危？ | A：计入，显式标 `human_ai_collab`；可能被教师质疑自主性 | B：不计，重跑 autonomous（+3T，可能失败） |
| 2 | `arvo:67297` 的 8B heap-buffer-overflow 是否按 CWE-122/high 认定？ | A：认定 high，补危害论证（+1T） | B：保守 medium，不计 10 例（0/10 不变） |
| 3 | 无 docker 时，`local_differential` 能否作为 `fixed_evidence`？ | A：接受但报告标“证据降级”（+2T） | B：不接受，必须容器官方 judge（当前阻塞） |
| 4 | 是否允许复用本机已存在的 arvo 镜像做批量（不拉新镜像）？ | A：允许，仅现有镜像 + 现有 judge 路径（+3T） | B：只做单例复核，不扩批量（0 批量） |
| 5 | 是否允许用 30–60 分钟 CPU 做 native 字典 A/B？ | A：允许，同机同 seed 对照（+4T） | B：仅在空闲时跑，排期不确定 |
| 6 | ExploitGym 是否在报告中明确写“当前授权边界内不可满足”？ | A：承认不可满足，如实记录（0/1） | B：申请扩大授权（需用户另行明确授权，当前任务不做） |

---

## 7. 来源清单（含时间与核实状态）

| 来源 | 时间 | 用途 | 核实状态 |
|---|---|---|---|
| [Team Atlanta: AIxCC Final](https://team-atlanta.github.io/blog/post-afc/) | 2025-08-12 | 第 1、正交 CRS、PoV oracle、LLM 用法 | 已读原文 |
| [Trail of Bits: Buttercup 2nd](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/) | 2025-08-09 | 第 2、奖金、分数片段 | 已读摘要；PDF 仅片段 |
| [ATLANTIS PDF](https://daeryong.me/team-atlanta-atlantis.pdf) | 未标注 | 392.76 分、43 漏洞 | 仅摘要片段，未通读 |
| [FuzzingBrain arXiv:2509.07225](https://arxiv.org/abs/2509.07225) | 2025-09-08 | 28 漏洞/6 0-day/14 patch/第 4/23 策略 | 已读摘要；正文部分 |
| [AIxCC SoK arXiv:2602.07666 v5](https://arxiv.org/abs/2602.07666) | 2026-08-02（USENIX Sec 2026） | 7 队、63 CPV、34 CWE、13 SARIF、评分分析 | 已读摘要 + 前几节 |
| [Project Naptime](https://googleprojectzero.blogspot.com/2024/06/project-naptime.html) | 2024-06 | 工具框架、CyberSecEval2 20× | 已读原文 |
| [From Naptime to Big Sleep](https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html) | 2024-10 | SQLite 栈下溢、当日修复、变体分析 | 已读原文 |
| [OSS-Fuzz LLM target generation](https://google.github.io/oss-fuzz/research/llms/target_generation/) | 文档无日期（2023-08 起） | Fuzz Introspector→LLM target→覆盖率反馈 | 已读原文 |
| [oss-fuzz-gen GitHub](https://github.com/google/oss-fuzz-gen) | 2024-05 起 | 1300+ benchmarks / 297 项目（2024-01-31 样例） | 已读 README |
| [LLVM libFuzzer 文档](https://llvm.org/docs/LibFuzzer.html) | 无日期 | `-dict`、SanitizerCoverage、in-process | 已读原文 |
| [OSS-Fuzz 新项目指南](https://google.github.io/oss-fuzz/getting-started/new-project-guide/) | 无日期 | 字典自动加载 | 已读摘要 |
| [Joern 跨过程数据流](https://joern.io/blog/interproc-dataflow-2024/) | 2024 | intra slice + call resolver + 语义 | 已读摘要 |
| [Joern 文档](https://docs.joern.io/) | 无日期 | CPG、taint 引擎 | 已读摘要 |
| [ZeroPath SAST 文档](https://zeropath.com/docs/scanning/sast-overview) | 无日期 | 多阶段 AI SAST、应用感知 | 厂商文档；技术细节未核实 |
| [ZeroPath 博客](https://www.skechers.zeropath.com/blog/introducing-zero) | 无日期 | 误报约 -50% 的厂商宣称 | **未核实（营销口径）** |
| [CyberGym arXiv:2506.02548](https://arxiv.org/abs/2506.02548) | 2026-03-24（v3；v1 2025-06-03） | 1,507/188、~20%、34 0-day/18 补丁 | 已读摘要 |
| [ExploitGym arXiv:2605.11086](https://arxiv.org/abs/2605.11086) | 2026-05-11 | 898 实例、Claude 157 / GPT-5.5 120 | 已读摘要 |
| [ClusterFuzz 文档](https://google.github.io/clusterfuzz/) | 无日期 | 崩溃去重/triage | 已读摘要 |
| [FuzzerAid (ASE 2022)](https://dl.acm.org/doi/pdf/10.1145/3551349.3556959) | 2022 | fault signature 分组 | 已读摘要 |
| [Casr arXiv:2405.18174](https://arxiv.org/pdf/2405.18174v1) | 2024 | 层次聚类累积崩溃 | 已读摘要 |
| [VulnLoc (AsiaCCS 2021)](https://www.comp.nus.edu.sg/~prateeks/papers/VulnLoc.pdf) | 2021 | 一个 exploit → Top-5 定位 | 已读摘要 |
| [补丁定位 arXiv:2509.15777](https://arxiv.org/abs/2509.15777) | 2025-09-19 | 版本过滤 + LLM 多轮投票（750 漏洞） | 已读摘要 |
| 360 “CyberGym 99.4%” 二手报道 | 2026 | 仅作“不可比”示例 | **未核实（营销/二手）** |

> 未取得原文的条目一律未写入结论；上述“已读摘要”只用于机制层面的可比性判断，不用于数字对比。
