# VulnAgent 技术渊源盘点（借鉴清单）

- 日期：2026-11-16
- 性质：只读盘点。盘点过程未修改任何代码、配置或既有产物；未读取 `benchmark/answers/`。
- 目的：把"这个项目在设计、架构、算法上借鉴了哪些外部工作"拆成可核验条目，供对外说明时选用。

## 0. 方法与边界

### 0.1 读了什么

| 类别 | 具体位置 | 用途 |
|---|---|---|
| 对标与规划 | `.trae/specs/PLAN-01-frontier-backlog/spec.md`、`docs/05_development/14_transcendence_dev_blueprint.md`、`docs/current/frontier_survey_2026-10-16.md`、`docs/05_development/14_frontier_2025_2026_parity_and落地增强.md`、`docs/archive/research_surveys/frontier_2026-10-18_survey.md` | 找出"计划借鉴什么、落到哪个模块" |
| 调研笔记 | `docs/05_development/_research/28_frontier_ai_vuln_open_source_2026-10-15.md`、`docs/05_development/_research/06_round2_frontier_methods.md`、`docs/current/aixcc_finalist_closed_loop_research.md`、`docs/00_project/前沿Agent调研_其他方向笔记.md` | 外部项目名、URL、机制描述与证据分级 |
| 状态与交付 | `docs/current/status.md`、`docs/current/final_report_2026-10-16.md`、`docs/current/course_and_open_source_work_summary_2026-10-21.md`、`docs/04_evaluation/third_party_inventory.md` | 已落地条目、commit、诚实的"仍为孤岛"声明 |
| 代码 | `src/vulnagent/**`（research / fuzz / automation / verification / agent_runtime / analyzers / tools / benchmark / llm） | 注释、docstring、模块命名、真实调用者 |
| 实验产物 | `artifacts/lead_poc_2026-11-06`、`artifacts/next_target_decision_2026-11-05`、`artifacts/aud29_2026-11-07`、`artifacts/case_factory_2026-11-06`、`artifacts/benchmark*` | 核对是否夹带外部方法出处 |

### 0.2 两个前置结论

1. **`PLAN-01` 不是对标文档**，而是"前沿对齐 backlog"。其第 0 节写死了一条反向约束：

   > "每一项改进都必须'有理有据、对比着改'，**禁止因'前沿这么做'就直接照搬**。"（`.trae/specs/PLAN-01-frontier-backlog/spec.md:5`）

   也就是说，PLAN-01 里 10 个 T 项（台账复核、CyberGym 批量、证据审计、按根因分组、本地 fixed 对照、报告投影、字典变异、观测回流、LLM 候选排序、UAF 候选面）**不构成"借鉴证据"**，多数是自研工程项。

2. **`artifacts/` 下点名的几份材料没有外部项目出处**。`lead_poc_2026-11-06/PREDICATES.md`、`next_target_decision_2026-11-05/decision.md`、`aud29_2026-11-07/report_aud29.md`、`case_factory_2026-11-06/*` 记录的是本地实验设计、污点谓词、ARVO 用例清单与预算，引用的是**数据来源**（ARVO / OSS-Fuzz / libarchive 上游测试样本 / CVE 编号），不是方法来源。把它们当作"借鉴证据"会误判。

### 0.3 分类口径

- **A 明确借鉴**：代码注释/docstring 或仓库文档直接写出"参考/借鉴/`X-style`/`Inspired by`"，且能指到落点文件；必要时用提交号与真实调用者交叉验证。
- **B 形态相似但无引用证据**：结构或命名对得上某个知名工作，但仓库里找不到指向它的文字；标注为推测。
- **C 自研**：仓库内可查到明确的自研设计说明，且不能合理归因于某个外部项目。

"证据强度"列：**强**＝有注释/文档 + commit + 生产调用者；**中**＝有注释或文档 + 落点代码，但接线弱或仅文档级；**弱**＝只有一句命名式 homage，实现是桩或模板。

---

## 1. A 类：明确借鉴

### 1.1 已接入主链、可举证（证据最强的一组）

| # | 外部项目/论文 | 借鉴的具体内容 | 落点（文件:行） | 判断依据 | 证据强度 |
|---|---|---|---|---|---|
| A1 | **ClusterFuzz**（google/clusterfuzz，`crash_state` 去重） | 崩溃根因键 = `fault_kind \| top-1..3 业务帧`；剥地址/偏移/行号/参数；剔除 ASan/libFuzzer/harness/系统库帧；不可信栈回退为 `fault_kind\|<target>`；第二段用 LCS/相似度软聚类 | `src/vulnagent/verification/crash_signature.py:1-22`；`src/vulnagent/research/crash_cluster.py:6,162` | docstring 首行 "ClusterFuzz-style normalized crash root-cause signature"；`status.md:1467` 记 "借鉴 ClusterFuzz crash_state"、commit `2073a14`；`_research/28_frontier_ai_vuln_open_source_2026-10-15.md:27-32` 给出被抄源码位置（`src/clusterfuzz/stacktraces/__init__.py`）与规则清单；`git log` 确认 `2073a14` / `1ba296f` 存在 | 强 |
| A2 | **GitHub Security Lab `seclab-taskflows-fuzzing`** | 覆盖 plateau 早退（连续两轮增益 < ε 即停）+ 每轮时间预算翻倍至上限 | `src/vulnagent/research/coverage_plateau.py:1-13` | docstring 直接写 "Inspired by GitHub Security Lab `seclab-taskflows-fuzzing`"；`status.md:1468` 记 commit `3bc6ebf`；`automation/episode_runner.py:47-51` 导入并用于每轮决策 | 强 |
| A3 | **Fuzz Introspector**（ossf/fuzz-introspector） | 三层覆盖必须分开：`instrumented_universe` / `static_reachable` / `dynamic_observed`；再算"静态可达 − 动态命中"差集并分类 blocker | `src/vulnagent/research/coverage_layers.py:1-14`；`src/vulnagent/research/reachable_gap.py:1-17`；`src/vulnagent/research/callsite_status.py:1-8`；`src/vulnagent/tools/introspector_adapter.py:1-7` | 三个 docstring 均直呼 Fuzz Introspector；`status.md:1469` 记 commit `6d663f2`；`automation/discovery.py:1018` 使用 `coverage_layers`；工具层另有独立 adapter（外部 JSON 消费）；`course_and_open_source_work_summary_2026-10-21.md:270` 标"✅" | 强 |
| A4 | **SWE-agent / ACI**（arXiv:2405.15793） | 工具接口为模型重做：选项最少、反馈紧凑（head + artifact 路径）、失败给恢复提示、路径绝对化 | `src/vulnagent/agent_runtime/feedback.py:1-13`；`src/vulnagent/agent_runtime/tool_registry.py:117` | docstring 明写 "SWE-agent showed that rebuilding the *tool interface* … is the highest-leverage change"；`docs/00_project/前沿Agent调研_其他方向笔记.md:46-56` 给出论文与 ACI 三原则 | 强 |
| A5 | **ECHO**（MDPI Electronics 2025，栈归一化 + LCS 去重） | 归一化调用栈后按最长公共子序列相似度聚类（去重第二段） | `src/vulnagent/research/crash_cluster.py:6-17` | docstring "Roadmap D2 asks for ECHO-style normalization + longest-common-subsequence clustering"；`_research/06_round2_frontier_methods.md:252` 给出论文 URL 与"已接入 Syzkaller"说明 | 中 |
| A6 | **OSS-Fuzz-Gen**（google/oss-fuzz-gen） | ① 覆盖缺口 → LLM 生成种子 → 同构建 seed gate 才入库；② 空 harness 防御（编译成功 ≠ 测到目标，需符号存在 + 覆盖 > 0）；③ 格式 grammar 种子 | `src/vulnagent/research/seed_synthesis.py`、`src/vulnagent/research/grammar_seeds.py`、`src/vulnagent/automation/harness_validity.py` | **仅文档级**：`frontier_survey_2026-10-16.md:162-163` 的借鉴表、`final_report_2026-10-16.md:75-79` 的 M9、`course_and_open_source_work_summary_2026-10-21.md:271-273` 的"✅"；代码里**没有**指向该项目的注释。落点行为与文档描述可对应，但归因靠文档 | 中 |
| A7 | **VulnGym / CyberGym(ARVO) / ExploitGym** | 不借算法，借**接口形态**：`findings.jsonl` 严格对齐 VulnGym schema；`arvo:*` / `oss-fuzz:*` 作为官方任务命名空间；CyberGym 判定为 "vul 崩、fix 净、非超时" | `src/vulnagent/benchmark/course_exam_runner.py:1339`；`src/vulnagent/benchmark/course_autonomous.py:77-78,828-852`；`src/vulnagent/cases/case_ledger.py:180-222` | 注释 "findings.jsonl must match the VulnGym schema exactly"；官方判据在 `case_ledger.py:180` 注明出处（"docs/current/official_datasets_catalog §1.4"）；`docs/04_evaluation/third_party_inventory.md:9-10` 登记 ExploitGym/QuickJS 的固定 commit 与"仅浅克隆作事实参考" | 强（接口层） |
| A8 | **Semgrep / Bandit / CodeQL CLI / Fuzz Introspector / libFuzzer** | 第三方引擎只作"观察源"，经 Adapter 接入，统一为 ToolResult，不直接写漏洞状态 | `src/vulnagent/adapters/semgrep/adapter.py`、`src/vulnagent/adapters/normalize.py:21-25,182`、`src/vulnagent/tools/codeql_adapter.py:1-19`、`src/vulnagent/tools/mount.py:33` | `contracts/tool.py:3` 与 `tools/base.py:3` 明写"每个外部引擎都走 Adapter"；`third_party_inventory.md:11-14` 逐项登记许可证与角色；`normalize.py` 注释"merge Native + Semgrep + Bandit findings about the same flaw" | 强（集成层，非算法借鉴） |
| A9 | **FuzzBench** | 多 arm 对比的统计口径与最小样本门槛（不做单次运行就下结论） | `src/vulnagent/fuzz/stats_report.py:1,42` | 首行 "FuzzBench-caliber statistical comparison（the SINGLE authoritative implementation）"；`:42` "FuzzBench-style floor" | 中 |
| A10 | **AFL / AFL++** | 速度感知的种子评分（coverage delta per µs）；多引擎调度接口预留 libFuzzer/AFL++/honggfuzz | `src/vulnagent/research/seed_scheduler.py:69`；`src/vulnagent/fuzz/multi_engine_scheduler.py:1-4,23` | `seed_scheduler.py:69` 注释 "speed-aware, AFL-style"；`multi_engine_scheduler.py` 只定义引擎名单与配额，无真实 AFL++ 驱动；`status.md:1457` 另注明 "符号执行/AFLGo 仅接口预留，不投入" | 中 |

### 1.2 有明确命名/注释，但实现为原型或未接入主链

| # | 外部项目/论文 | 借鉴的具体内容 | 落点（文件:行） | 判断依据 | 证据强度 |
|---|---|---|---|---|---|
| A11 | **ATLANTIS**（Team Atlanta，AIxCC） | 定向 fuzzing：按种子已触达函数到目标 sink 的调用图距离分配能量（越近能量越高） | `src/vulnagent/fuzz/directed_fuzzer.py:1-6,34-50` | docstring 直写 "following ATLANTIS's directed fuzzing approach"；`14_transcendence_dev_blueprint.md:15` 把 ATLANTIS 列为对标对象；**但** `final_report_2026-10-16.md:85-86` 自认 `directed_fuzzer/energy_scheduler` "仍为孤岛…因无崩溃未激活" | 中（明确引用，未接线） |
| A12 | **XBOW** | ① 短命 agent 池（窄目标、无累积上下文、协调者派发）；② 侦察阶段枚举外部可达入口并排序（未解析入口保留可见） | ① `src/vulnagent/agent_runtime/agent_pool.py:1-6`；② `src/vulnagent/research/attack_surface.py:4-8`；`src/vulnagent/research/crash_analysis.py:4` | `agent_pool.py` 首行 "Short-lived agent pool (XBOW style)"；`attack_surface.py` 首段 "Mirrors XBOW reconnaissance"；`14_transcendence_dev_blueprint.md:16` 描述 XBOW "Coordinator + 数百短命 agent"。注意 `agent_pool.py` 的 `ShortLivedAgent.run` 只回显字符串，是桩；`attack_surface.py` 是确定性实现但未见主链调用证据 | 弱（引用明确，实现/接线不足） |
| A13 | **Big Sleep / Snowplow**（Google DeepMind + Project Zero） | 学习式白盒变异：用历史覆盖收益给变异操作打分 | `src/vulnagent/fuzz/learned_mutator.py:1-12` | 首行 "Learned white-box mutator (Snowplow-style)"；**同一 docstring 自注** "research prototype only… no production caller… do not build new campaigns on this class"；`_research/02_harness_sandbox_mcp.md:80` 也提醒 "Naptime/Big Sleep 并未开源…不能直接拿来当代码用" | 弱（命名级，作者自认原型） |
| A14 | **CodeQL**（Semmle/GitHub） | "声明式查询 + 调用图" 的查询形态：`from CallSite where api = X select …` | `src/vulnagent/analyzers/source/semantic_query.py:1-4,29-31` | 首行 "CodeQL-style semantic query engine"；`14_transcendence_dev_blueprint.md:44-48` 明写 "类 CodeQL 的声明式查询"；但 `execute` 只支持 `CallSite where api = X` 一种形态，无数据库/无谓词组合 | 弱（形态致敬，能力远小于 CodeQL） |
| A15 | **AIxCC 决赛队共识 / ELFuzz** | 让 LLM 产出"返回 `list[bytes]` 的 Python 脚本"而不是直接产字节；脚本只在容器内执行 | `src/vulnagent/llm/input_script_generator.py:1-6` | docstring "AIxCC / ELFuzz style: generate() a corpus"；`14_frontier_2025_2026_parity_and落地增强.md:37` 把它列为 P0 待做（该文档标注"未做"） | 中（引用明确，落地状态需再核） |
| A16 | **Orion / AURORA / Exniffer** | 崩溃三分类（目标漏洞/ harness 自崩/环境失败）、根因归因、可利用性评估 | `src/vulnagent/research/crash_analysis.py:1-17,95+` | docstring "Mirrors the highest-value pieces of Orion / AURORA / Exniffer / XBOW, using only deterministic rules"；**仓库内没有**这三个项目的 URL、论文或调研条目 | 弱（只有一句 docstring，无法核验对应关系） |
| A17 | **IJON** | 语义注解（max/set/hash/cmp）引导 fuzz 超越纯边覆盖 | `src/vulnagent/fuzz/semantic_feedback.py:1,22-24` | 首行 "Semantic feedback (IJON-style annotations)"；实现只做字符串模板插入 + 日志按 `ANNOT:` 前缀解析 | 弱（模板级） |
| A18 | **SymCC** | concolic/混合 fuzz 的调度接口：卡分支 → 符号执行 → SMT 求解 → 产新输入 | `src/vulnagent/fuzz/concolic_fuzzer.py:1-9,26-45` | 首行 "Concolic / hybrid fuzzing (SymCC-style)"；同 docstring 自注 "provides the scheduling interface + a mock solver"，真实路径直接抛"需要 clang/SymCC 构建环境" | 弱（接口 + mock） |
| A19 | **Vulnhuntr** | 有界源码取回：单次读取 ≤4k 字符、带 `file:line` 锚点 | `src/vulnagent/tools/symbol_adapter.py:1-7` | docstring "Vulnhuntr-style bounded source retrieval"；无外部链接，仓库其它处也未再提 | 弱 |
| A20 | **Fuzz4All / ChatAFL** | 结构感知输入生成（从合法种子推断语法再变异） | `src/vulnagent/research/attack_surface.py:4-8,14-15` | docstring "Fuzz4All/ChatAFL structure-aware input generation"；`_research/03_fuzz_tools_reasoning.md:78` 明确写 "Fuzz4All…不是主引擎…不要照搬它当内存 fuzz 引擎" | 弱 |
| A21 | **ReAct** | 工具绑定循环（可选开关） | `src/vulnagent/agent_runtime/tool_enabled.py:1` | 单行 docstring "Optional ReAct-style tool binding" | 弱（命名级） |

---

## 2. B 类：形态相似但仓库内找不到引用证据

| # | 疑似来源 | 相似之处 | 落点 | 为什么只算推测 |
|---|---|---|---|---|
| B1 | **Reflexion**（Shinn et al., 2023） | "假设 → 执行 → 观察 → 调整下一轮"的循环，且文件就叫 `reflexion_loop.py` | `src/vulnagent/research/reflexion_loop.py:1-27` | docstring 只引用内部 roadmap "P0-3" 与 WP3，没有论文名/链接；实现也不是 verbal self-reflection，而是单假设执行与状态分类 |
| B2 | **IFDS / summary-based 跨过程数据流**（Reps-Horwitz-Sagiv 传统） | 按 SCC 自底向上做函数摘要、参数位映射、尾调替换 | `src/vulnagent/research/taint.py:1-12,49`；`.trae/specs/AUD-15-cross-procedure-taint/spec.md` | 代码把来源写成 "AUD-15 §3.1" 之类的内部审计编号；无 IFDS/框架引用 |
| B3 | **AFLGo**（距离导向 fuzz） | 按"到目标的调用图距离"给种子分配能量 | `src/vulnagent/fuzz/directed_fuzzer.py` | 该文件把功劳记给 ATLANTIS；`status.md:1457` 只写 "AFLGo 仅接口预留，不投入"，未承认实现同构 |
| B4 | **Entropic**（CACM 2023）/ **GreenAFL** | 能量调度叠加熵项/执行成本项 | `src/vulnagent/research/energy_scheduler.py:1-10` | 文档把它列为 P1/P2 待做（`frontier_survey_2026-10-16.md:174-175`），代码里的权重是 `uncovered_sink_count * complexity`，没有熵项或 exec-time 项 |
| B5 | **GPTrace**（ICSE'26，embedding + HDBSCAN 聚类） | 崩溃聚类 | `src/vulnagent/research/crash_cluster.py` | 文档明确写"后续增强项、本轮不引"（`_research/28:46`），代码里是 LCS 而非 embedding |
| B6 | **QuartetFuzz** 四原则 | harness 有效性四连检查 | `src/vulnagent/automation/harness_validity.py` | 文档把它列为 P1（`frontier_survey:173`）；代码有 build/API 前置/输入接受/运行故障四维分类，但**没有** P1–P4 原则的对应注释或断言命名 |
| B7 | **TDGF / R1-Fuzz** | LLM 预测调用栈/覆盖切片提问做定向 | `src/vulnagent/research/hypothesis_generator.py` | 仅在调研表与"后续候选"里出现，代码无对应实现痕迹 |
| B8 | **多智能体辩论**（Du et al., "Improving Factuality and Reasoning via Multiagent Debate"） | 攻击者/防御者/审计者三方辩论后取共识 | `src/vulnagent/llm/debate_panel.py:1-30` | 无引用；`debate()` 未看到真实 LLM 调用与结论消费 |
| B9 | **Big Sleep triage → critic → SECURITY.md** | 发现与批判分离、读仓库信任边界说明 | `src/vulnagent/agents/reviewer*`、`review/` | 仓库只有"Reviewer/ReviewerAgent"这一自研职责划分，没有 SECURITY.md 或 critic 上下文隔离的实现与注释 |
| B10 | **ClusterFuzz bisector**（用 `DEDUP_TOKEN` 而非退出码判定复现） | 复现判定看签名一致 | `src/vulnagent/automation/episode_runner.py` | `_research/28:31` 记录了该机制，但代码里未见 `DEDUP_TOKEN` 处理；只能算"调研到、未必落地" |

---

## 3. C 类：自研（无法归因于某个外部项目）

| # | 自研内容 | 落点 | 判定依据 |
|---|---|---|---|
| C1 | 应用装配根与主链：`ApplicationServices` → `TaskManager` → `Orchestrator` → `AgentRuntime`(Supervisor/Router/有界状态图) → `Pipeline`(单阶段执行/聚合) → `VerificationAgent` → `Reviewer` → `Report` | `src/vulnagent/bootstrap.py`、`core/orchestrator.py`、`agent_runtime/`、`agents/pipeline*` | `AGENTS.md` 第 3 节把这条链定义为"正式入口与主链"，并明确 "Pipeline 是单阶段执行与结果聚合器，不是另一套全流程调度器"；仓库无对应的外部框架引用（LangGraph 仅是实现细节） |
| C2 | Evidence-First 与统一漏洞状态：`CANDIDATE/VERIFYING/CONFIRMED/REJECTED/UNCERTAIN`，Verification 是唯一判定边界；`VulnerabilityCandidate` 统一源码/二进制/fuzz 结果 | `src/vulnagent/contracts/`、`verification/`、`docs/00_project/innovation.md:86-174` | `innovation.md` 第 4/5/6 点以"VulnAgent 将…拆开/规定…"自述；`AGENTS.md` 第 7 节为内部规范；无外部出处 |
| C3 | 有界静态跨过程污点摘要：七类 cap、SCC 自底向上、tier 排序 `write>exec>leak>read`、超预算 fail-closed（`budget_exhausted` 而非 `no_path`） | `src/vulnagent/research/taint.py`、`sink_catalog.py`、`bounded_propagation.py`、`.trae/specs/AUD-15/19/22/29` | 来源写作内部审计编号（AUD-15 §3.1），并记录了在 libarchive `03b4260` 上的容量标定（`taint.py:62-66`）；`artifacts/aud29_2026-11-07/report_aud29.md` 全程是自研迭代记录 |
| C4 | 程序事实层：`ProgramIndex/ProgramMap`、稳定 callsite ID、三层覆盖事实绑定、容量/生命周期事实 | `src/vulnagent/research/program_index.py`、`program_model.py`、`call_site.py`、`capacity_facts.py`、`callsite_status.py` | 内部"WP1/WP2/AUD-14/18/23"编号驱动；`final_report` 说明 callsite 提取是 `regex-static`（自研），因此不能声称"照搬 tree-sitter 全量 AST" |
| C5 | 观测驱动回合策略：`continue / improve_harness / probe_seed / stop`，并把 exhausted、environment_blocked 记为 inconclusive 而非"反驳假设" | `src/vulnagent/research/turn_policy.py`、`agent_runtime/observation.py` | `turn_policy.py` 是内部"动作词汇收敛"；`w3_w4_w5_evidence_2026-10-16.md:36-41` 自述其语义来源是内部观测模型 |
| C6 | 课程案例台账与自主度分级（A0–A4）、根因独立性、本地 vs 官方差分口径分离 | `src/vulnagent/cases/case_ledger.py`、`known_cases.py`、`docs/current/approach_upgrade_2026-11-14.md:46-57` | 台账字段与判据均为课程语境自造；`case_ledger.py:765-812` 明确三分集合分别判定 |
| C7 | DeepSeek 执行前方向决策 + 方向 triage 记忆（只调 pilot 顺序，不替代观测） | `src/vulnagent/research/direction_triage.py`、`direction_selection.py`、`direction_probe_memory.py` | `course_and_open_source_work_summary_2026-10-21.md:275` 该行来源列写的是"自主设计"；`AGENTS.md` 第 4 节说明"结构结果只能引用输入中已存在的方向与 callsite ID" |
| C8 | 案例工厂流水线与盲测协议（Agent 侧不可见 ground truth，评估器独立重算 metrics） | `src/vulnagent/benchmark/schema.py:1-8`、`benchmarks/`、`artifacts/case_factory_2026-11-06` | `schema.py` 首行自注 "self-authored, not frozen contracts"；盲测协议为自研 |
| C9 | 研究模式 profile 与"准备/动态执行/模型生成分别控制"的权限模型 | `src/vulnagent/bootstrap.py`、`AGENTS.md:3` | 内部架构决策，无外部对应物 |

---

## 4. 结论

### 4.1 最能站得住的三条借鉴

1. **ClusterFuzz 的 `crash_state` 去重键**（A1）。三重证据齐全：docstring 首行署名、`_research/28` 给出被参考的源码文件与规则清单、commit `2073a14`/`1ba296f` 可在历史中查到，且 `episode_runner`/`discovery`/`harness_validity` 都真实调用。对外讲"崩溃去重照 ClusterFuzz 的 crash_state 做"是可核验的。
2. **GitHub Security Lab `seclab-taskflows-fuzzing` 的 plateau 早退 + 预算翻倍**（A2）。`coverage_plateau.py` 首段直接写 `Inspired by`，commit `3bc6ebf` 存在，`episode_runner` 导入并用于每轮决策，逻辑边界（纯决策函数、不跑引擎）也写清了。
3. **Fuzz Introspector 的三层覆盖分离与"可达 − 覆盖"差集**（A3）。三处 docstring 直呼其名，另有独立 `IntrospectorAdapter` 消费其 JSON，`discovery.py` 真实使用 `coverage_layers`，且 commit `6d663f2` 可查。

### 4.2 最不该对外声称的三条

1. **"借鉴了 ATLANTIS 的定向 fuzzing / XBOW 的短命 agent 编排"**。`directed_fuzzer.py` 引用了 ATLANTIS，但项目自己在 `final_report_2026-10-16.md:85-86` 写明这两个模块"仍为孤岛"；`agent_pool.py` 的"agent"只返回一个字符串。说成算法借鉴，一问调度接线就会露。
2. **"借鉴 Big Sleep / Naptime 的 Snowplow 白盒变异"**。Google 未开源该内部系统，仓库自己的调研笔记（`_research/02_harness_sandbox_mcp.md:80`）也写了这一点；`learned_mutator.py` 的 docstring 自认 prototype、用非确定性 `hash()`、无生产调用者。这属于"名字致敬"，不是可复现的借鉴。
3. **"借鉴了 GPTrace / QuartetFuzz / R1-Fuzz / TDGF / Entropic / GreenAFL"**。这些只出现在调研表的"建议接入"列与"后续候选"里（`frontier_survey_2026-10-16.md:171-175`、`_research/28:46`），代码中没有对应实现，也没有注释。把它们算进"已借鉴"会与仓库自身"如实登记孤岛"的纪律冲突。

### 4.3 另外两条口径提醒

- `final_report_2026-10-16.md:20` 的 "16 来源 14 机制" 是**调研+计划**的聚合数，不是"已落地借鉴数"。对外引用时建议改成"调研 N 个来源，其中 X 项有代码落点、Y 项已接入生产调用"。
- "CodeQL-style 语义查询"（A14）与 "VulnGym schema 对齐"（A7）是两种不同性质的引用：前者只是接口形态致敬（实现只支持一种查询式），后者是**严格接口复刻**（字段级对齐官方 schema）。两者都不宜说成"采用了 CodeQL 的分析能力"。
