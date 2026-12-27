# 2025–2026 前沿对标与本项目落地增强

日期：2026-10-15（Asia/Shanghai）
分支：`feature/0day-harness`，HEAD `1ba296f`
配套调研：`docs/05_development/_research/13_frontier_2025_2026.md`（5 方向、三级可信度标注）
本轮范围：内部能力与 P0 接线。**课程测试集（VulnGym/CyberGym/ExploitGym）与 Benchmark 按用户安排暂缓，未启动、未宣称通过、未预填案例数。**

---

## 0. re-grounding 结论（先于一切判断）

本轮先重读 `docs/current/{project_goal,status,requirements}.md`、《VulnAgent_当前作业复核与改进重点_2026-10-15》，并逐文件核对工作区（603 个未提交条目）实际代码，不凭文档阶段旧印象。关键事实：

- **工作区已把上一轮审查文档里列出的大部分 P0/P1 缺陷写好了**（代码里有 `P0-A:`/`P0-B:`/`P1-A:`/`P1-B:` 注释）。审查文档是修复前的快照，不能当作"现在还缺什么"的清单。逐项核实：

| 审查文档条目 | 工作区现状（本轮实读代码核实） |
|---|---|
| P0-A AST 调用点缺 file/快照/qualified function、去重键过粗 | **已修**：`program_model.py:399-406` 在转换边界 `setdefault(file/file_hash/qualified_function)`；`call_site.py:83` 去重键含 (file,line,col,enclosing,callee)，file=unknown→`unresolved` |
| P0-B longhaul 空调用点被执行/有入口反被跳过 | **已修**：`run_longhaul.py:353-405` 用 `locate_target`（经 call_facts）得 callsite_id；无 entry_map 标 `exploratory` 且 `harness_calls_target=False`；`run_spec` 第二门要求 callsite `resolved` |
| P0-C 正式服务只挂 EvidenceVerifier、无独立重放 | **已修**：`bootstrap.py:174-182` 用 `ReplayBackedVerifier(base=EvidenceVerifier(enforce_artifact_identity=True), replay=ReplayVerifier(...))` |
| P1-A 输入反馈未入 episode、_index_of 写死、materialize 只填字节 | **已修**：`input_recipe.py` 记录 `input_length`、`_index_of` 按记录长度定位、`materialize` 落实 required_syntax 与 variable_ranges；`run_longhaul.py:413-488` 跨集回收 Observation；`test_input_recipe.py::TestClosedLoopThreeRounds` 已证三轮因果链 |
| P1-B heap-buffer-overflow 一律当写、自我稳定性 | **已修**：`crash_analysis.py:_classify_mechanism` 按 ASan `READ/WRITE of size` 分流读(CWE-125)/写(CWE-787) |

- **唯一遗留红灯**：`tests/research/test_wp2_lifecycle_facts.py::test_oob_target_exposes_length_guard_and_access_chain` 失败——分配结果绑定到 `assigned_to` 后，"payload"（长度算术变量）链里还没有 ALLOC 事实。这是 P1-D 对象级内存推理（分配结果/版本/别名）的进行中 WIP，语义尚未定死，**本轮不擅自改用户在写的 lifecycle 代码**，如实留作未决。

因此本轮不重复造已存在的模块，而是：(1) 用前沿调研校准"还差什么真本事"；(2) 补一个缺口最小、可测、低冲突的增强；(3) 出对照表与下一步。

---

## 1. 前沿做法 → 本项目差距 → 最小可落地修改（对照表）

可信度：【事实】=公开技术来源可核；【宣称】=厂商自报；【无源】=查不到。详见 `13_frontier_2025_2026.md`。

| # | 前沿做法（来源） | 本项目现状 | 差距 | 最小可落地修改 | 本轮是否落地 |
|---|---|---|---|---|---|
| 1 | **ClusterFuzz 崩溃去重三元组**：(crash type, top-3 interesting frames, security flag)，排除 inline/公共库/调试帧；二段用 Levenshtein 聚相似栈【事实，Black Hat EU19】 | 已有 sha256 前 N 帧精确去重 + `crash_cluster.py` LCS 二段聚类；**缺一段"目标帧"崩溃状态指纹**（harness/ASan 帧混进去会让同根因崩困难以同一 key 合并） | 无首段 crash-state 元组 | 在 `crash_cluster.py` 加 `crash_state_fingerprint()`：剥离 harness/ASan/常见库帧，取前 N 目标帧，指纹=sha256(type\|frames\|flag) | **已落地**（`1ba296f`，+5 单测） |
| 2 | **AIxCC 决赛队共识**：LLM 不直接吐字节，而是产"Python seed 生成器脚本"喂共享 corpus；只在 bootstrap 与 coverage blocker 两处介入【事实，AIxCC 决赛博客/论文】 | LLM 产假设(T1 notes→T2 JSON)并接地到 program map；种子库为手写合法样本（yaml16/json14/xml10/zip7）；**LLM 不产 seed 生成器，coverage blocker 时也不触发结构化 seed 生成** | 缺"coverage 停滞→LLM 产结构化 seed 脚本"闭环 | 挂在现有 `_coverage_stalled` 上：停滞 episode 调 T2 产一个确定性 seed 生成函数（JSON/XML/YAML），落盘进 corpus | **未做（下一步 P0）** |
| 3 | **ELFuzz / R1-Fuzz 范式**：LLM 演化 seed 生成器，按 coverage max-cover 选存活突变体【事实，USENIX'25 等】 | 有 coverage snapshot 与 fuzz_stats(A12/MWU)，但无"按覆盖选存活 seed 生成器"的演化环 | 缺覆盖引导的生成器选择 | 先做 #2 的最小版；演化环是其放大版，列为 M2 | 未做 |
| 4 | **grammar/structure-aware mutator**：Superion XML/JS +16.7% 行覆盖；grammatinator×libFuzzer 在 JerryScript 覆盖增长快于纯 libFuzzer【事实；JSON 解析器同条件增益【无源】，不承诺】 | `structure_mutator.py::mutate_json` 是结构保持 JSON 变异（括号/引号感知，输出经 json.loads 校验），并有 C++ custom mutator 移植；**XML/YAML 无对应结构变异器** | 只覆盖 JSON，pugixml/libyaml 目标仍靠 bit-level 变异 | 移植一个 XML 结构保持变异器（XML 解析器接受性校验），YAML 暂缓 | 未做（下一步 P1） |
| 5 | **XBOW 编排经验**：disposable short-lived agent、独立 validator、单线程轮换多厂商模型(Alloy)、80 轮限次 cut-loss 【事实=结构；数字【宣称】】 | 编排有界路由、独立验证层；LLM 已分 T1(reasoner)/T2(json) 两阶段；**无"轮次上限就换 fresh agent"机制，也无模型轮换** | 缺失败后开 fresh solver 的纪律 | longhaul 加"连续 N 集无新覆盖即重置 driver card/假设"的轻量重启 | 未做（下一步 P2） |
| 6 | **崩溃可达性/可利用性**：ASan READ/WRITE 区分读写；Google 内部 exploitability 自动分级【无源】，不脑补 | `crash_analysis` 已按 access 分流读写；`assess_exploitability` 为保守 unknown | 缺"崩溃是否可达目标主链"的独立重放锚点 | 与 #1 指纹配合：崩溃必须带 target 帧才进候选，harness-only 直接归 harness_self（已在 `classify_crash`，本轮靠指纹补数据） | 部分已在 WIP |
| 7 | **Big Sleep/Naptime**（DeepMind+Project Zero，2024-10 SQLite） | — | 未开源，**不脑补内部实现**【无源】 | 仅作参照，不实现 | 不做 |

---

## 2. 本轮落地改动（改前 → 改后，可复现）

### 2.1 ClusterFuzz 首段崩溃状态指纹（`1ba296f`）

- **改前**：崩溃去重靠 (a) holdout 的 sha256(前 N 帧) 精确串，(b) `crash_cluster.py` 的 LCS 相似聚类。没有"剥掉 harness/ASan/公共库帧后的目标帧元组"，同根因崩溃若栈顶经过不同 harness 帧序列，首段无法归并。
- **改后**：`src/vulnagent/research/crash_cluster.py` 新增：
  - `CrashState(crash_type, frames, security_flag, fingerprint)`；
  - `crash_state_fingerprint(stack, crash_type, top_n=3, security_flag=...)` —— 逐帧 `normalize_frame` 后剔除 `LLVMFuzzerTestOneInput/main/__asan_*` 与常见库帧，取前 N 个**目标**帧，`fingerprint=sha256(type|frames|flag)[:16]`；
  - 纯 harness/ASan 栈（如 harness 自崩、timeout）得到**空 frames**——绝不冒充目标缺陷。
- **证据**：`tests/unit/test_crash_cluster.py` 新增 5 项（共 12 项通过）。关键断言：
  - harness+ASan 帧被剔除、前两个目标帧进状态；
  - 同根因崩溃换地址/行号 → 指纹相同；
  - 同栈不同 crash_type → 指纹不同；
  - security_flag 改变 → 指纹改变；
  - 纯 harness 栈 → `frames==()`。
- **回归**：`tests/research tests/unit` 合计 1050+5 通过；唯一失败仍是上节所述 P1-D 红灯（与本改动无关）。

### 2.2 没有动的（及原因）

- **冻结契约** Task/AgentMessage/VulnerabilityCandidate/Evidence：未改。
- **Verification 独占 CONFIRMED/REJECTED**：新指纹只用于去重/分级，不写状态。
- **lifecycle P1-D 红灯**：用户进行中的对象绑定 WIP，语义未定，不擅改。
- **课程三测试集 / Benchmark**：按现行口径暂缓，未启动。

---

## 3. 未做项与下一步（按性价比排序）

| 优先级 | 项 | 依据 | 验收 |
|---|---|---|---|
| P0 | coverage 停滞 → T2 产结构化 seed 生成脚本入 corpus（对照 #2） | AIxCC 决赛队共识；本项目已有 `_coverage_stalled` 钩子与 T2 | 停滞 episode 后 ft 中位数对比有显著增量（fuzz_stats A12/MWU） |
| P1 | XML 结构保持变异器（XML 解析器接受性校验） | 对照 #4；pugixml 是现存目标 | 变异输出 100% 经 XML parser 接受；单测覆盖 |
| P1 | 把 `crash_state_fingerprint` 接进崩溃收集路径（替换/补充现有 sha256 首段） | 对照 #1/#6 | 同根因崩溃首段归并，harness-only 不进候选 |
| P2 | longhaul 连续无新覆盖即重置 fresh driver（XBOW cut-loss） | 对照 #5 | 多集 trace 可见一次重启与 parent_hash 链 |
| P2 | 闭环修完 P1-D lifecycle 红灯 | 现行 status.md P0 | `test_wp2_lifecycle_facts.py` 全绿 |
| M2 | coverage max-cover 选存活 seed 生成器（ELFuzz 放大版） | 对照 #3 | 多次独立跑显著性 |

---

## 4. 诚实边界

- 本轮**没有挖到新漏洞**，也没有宣称 0day。唯一动态阳性仍是上一轮 yajl 已知 CWE-404 泄漏（known，非内存破坏）。
- 前沿数字中，XBOW 的 benchmark 百分比、Alloy 增益是【厂商宣称】；Big Sleep/Naptime 内部实现、JSON 结构变异同条件增益、Google exploitability 内部分级是【无可靠来源】，本文不据其承诺项目能力。
- "模块存在不等于能力已验证"：P0-A/B/C、P1-A/B 的代码虽已在工作区落地，但其"贯穿正式生产主链并产出发现"仍需一次真实长程运行佐证——这是下一步 P0（coverage 停滞→seed 闭环）要回答的问题，不是本轮已经证明的事。
