# 12. 能力最大化开发指南：五大能力域到"本地最佳"的工程蓝图

日期：2026-10-14
分支：`feature/0day-harness`
配套文档：`11_0day_breakthrough_roadmap.md`（现实路线与先验评估）、`VulnAgent_能力与推理升级开发文档_2026-10-13.md`（WP 级能力规划）
定位：**本文不是路线图，是工程蓝图。** 路线图回答"距离 0day 多远、先验如何"；本文回答"把每个能力域从当前状态推进到**本地能做到的最好**，具体要写哪些文件、暴露什么接口、用什么验收判据"。每个任务都标注可落地性：

- **🟢 本地可做**：纯 Python、可单测、不依赖外部工具链/算力/答案，现在就能做。
- **🟡 需容器/工具链**：需要 WSL/Docker（clang-18 + libFuzzer）或 CodeQL 等工具，本地有容器即可做。
- **🔴 需算力/决策**：需要过夜算力窗口，或 answer-holder 数据、用户授权，工程师无法单方面推进。

**硬约束（贯穿全文）**：不碰冻结契约（Task / AgentMessage / VulnerabilityCandidate / Evidence）；run-side 不接触答案（CVE id / 函数名 / patch hash / trigger shape）；Verification 是 CONFIRMED/REJECTED 唯一写入者；所有新增模块默认以旁路/可选方式接入，删除字段即回退。

---

## 0. 能力等级总表（目标：整体抬升两个等级）

用六个能力域刻画成熟度。每个域从"当前"到"本地最佳目标"的跃迁是本指南的交付对象。

| 能力域 | 当前等级（证据） | 本地最佳目标（本指南） | 跃迁 |
|---|---|---|---|
| **I 基础设施** | L3：契约/API/存储/CI/单测齐全，research 模块零散 | **L4**：可观测、可恢复、一键复现、research 与主回路统一编排 | +1 |
| **II 瞄准** | L2：ProgramMap 有符号/调用图；coverage_profile 列高复杂函数；**无源→sink 可达路径** | **L4**：跨过程可达性分析 + 危险 sink 图谱 + 自动 focus/dictionary | **+2** |
| **III 发现** | L3：grammar 种子 + 结构保持 mutator + 自动字典已落地；harness 全手写 | **L4**：harness 自动生成闭环 + 可达 seed 反推 + 覆盖自适应 | **+1** |
| **IV 思考** | L3：supervisor/feedback/evidence_gap 骨架成熟；假设→证伪链路松；root-cause 规则首判刚做 | **L4**：假设→合法 seed→覆盖反馈→证伪/修正的紧耦合 Reflexion 回路 | +1 |
| **V 爆破** | L3：libFuzzer 后端 + custom mutator 接线；崩溃去重/root-cause/variant 零件齐 | **L4**：画像驱动的定向爆破 + 能量调度 + 崩溃自动归因证据包 | +1 |
| **VI 验证** | L3：evidence_gate/patch_contrast/independent 复核；4/5 目标缺 fixed/GT | **L4**（本地部分）/ **L5**（需 GT）：崩溃自动产出证据包+三态+变体清单 | +1（本地） |

**注意**：整体能力等级 ≠ 0day 产出。能力等级抬升让"出洞能接住、能判级、能复盘"，但 L2（真未知洞）仍受目标先验和算力约束（见路线图 §3）。本指南负责把**系统能控制的部分**做到极致。

---

## 1. 现状基线（真实代码盘点）

写指南前对代码的实际盘点，避免重复造轮子：

- **契约层**：`contracts/` 冻结，所有模块从 `vulnagent.contracts` 导入。
- **运行时**：`agent_runtime/` 已有 supervisor / router / runtime / state / feedback（ACI 紧凑反馈）/ evidence_gap / compaction / policies / tool_registry / fanout / output_guard —— 多智能体编排骨架成熟。
- **Agent**：`agents/` 有 planner / source_audit / binary_analysis / fuzz / verification / reviewer / report / blind_discovery。
- **LLM**：`llm/` 有 base / openai_compatible / ollama_local / mock / budget / research_budget / effort / router / untrusted_input。
- **静态分析**：`analyzers/source/` 有 tree-sitter 解析、context_slice、lifecycle_facts；`analyzers/binary/` 有 protection/deobfuscation/intel/restoration/logic。
- **Fuzz**：`fuzz/` 有 libfuzzer 后端 / corpus / mutation / engine / executor / harness / triage / planner / seed_proposal / guidance；**guidance.py 仅是风险 token 注入（课程靶场边界探针），不是可达性瞄准**。
- **研究回路**：`research/` 有 program_model / driver / loop / roles / checkpoint / decision_trace / episode_evidence / evidence_gate / patch_contrast / report_pack / guided_seeds；**新增** grammar_seeds / structure_mutator / coverage_profile / crash_cluster / variant_query / root_cause。
- **验证**：`verification/` 有 evidence_verifier / independence / internal_gate / severity。
- **实验**：`experiments/research/` 有 run_holdout_track / run_cve_repro / fuzz_stats / verify_holdout / replay_verify / seal_gt / fetch_src / gen_grammar_seeds / fetch_conformance_corpus。

**结论**：系统是"零件齐备、瞄准最弱、接线松散、数据缺失"。本指南按此补强。

---

## 2. 能力域 I —— 基础设施全覆盖（目标 L4）

### I-1 可观测性：统一 Run Trace（🟢 本地可做）

现状：日志分散在各脚本；`research/decision_trace.py` 记录 episode 决策，但没有统一的"一次 fuzz run 全生命周期 trace"。

任务：
- 新建 `src/vulnagent/research/run_trace.py`：
  - `@dataclass RunEvent(ts, phase, actor, name, metrics, artifact_path)`；
  - `RunTrace`：append-only JSONL，phase 枚举 `compile | seed | fuzz | crash | verify | llm | mutate`；
  - 每次 fuzz/LLM/重放/变异打一条 span，含耗时、预算消耗、覆盖增量。
- 接入 `run_holdout_track.run_track`：编译、seed 收集、fuzz、collect_crashes、verify 各阶段 emit 事件，落盘 `runs/<run_id>/trace.jsonl`。
- 接口：`trace.span(phase, name, **metrics)` 上下文管理器。

验收：单测——模拟一次 run，trace.jsonl 含全部 7 个 phase，且每条事件字段完整；时间戳单调。

### I-2 长程 checkpoint / 预算 / 恢复（🟢 骨架 + 🟡 实跑）

现状：`research/checkpoint.py` 已存在；路线图 E2 要求"序列化 Runtime 状态 + token 预算"。

任务：
- 扩 `checkpoint.py`：`ResearchState`（corpus 指纹、覆盖 ft 快照、已试假设集合、token 预算余量、崩溃簇 id、随机种子），`save(path)`/`load(path)` 原子写（tmp+rename）。
- `run_holdout_track` 支持 `--resume <ckpt>`：恢复 corpus 目录（按指纹去重）、跳过已完成假设、重置随机种子为确定性序列。
- 预算闸门：`llm/research_budget.py` 与 checkpoint 联动，恢复后预算不超支。

验收：🟢 单测——save→load 状态完全一致；resume 后假设不重复执行、总 token 不超预算。🟡 容器内中断一次 fuzz 再 resume，最终 ft 与连续运行的差值在可接受范围（≤2%）。

### I-3 一键复现：run 指纹与 manifest（🟢 本地可做）

现状：`run_holdout_track` 已写 manifest，但缺统一的"可复现指纹"。

任务：
- 新建 `experiments/research/repro_fingerprint.py`：聚合 `git rev-parse HEAD`、`pyproject.toml` 依赖锁、目标源码 sha256、harness sha256、mutator sha256、编译器版本（clang --version）、seed 目录哈希、随机种子，写入 manifest 的 `repro` 字段。
- 提供 `verify_repro(manifest)`：当前环境与指纹比对，不一致时明确列出差异项（不静默继续）。

验收：单测——同环境两次指纹一致；改动一个 seed 文件后指纹不同并报告差异。

### I-4 research 与主回路统一编排（🟢 本地可做）

现状：research 是独立脚本，`agent_runtime` 是主回路，二者未统一。

任务：
- 在 `agent_runtime/tool_registry.py` 注册 research 能力为逻辑工具（`build_program_map`、`build_coverage_profile`、`gen_grammar_seeds`、`cluster_crashes`、`analyze_root_cause`、`build_variant_query`），全部走结构化 AgentMessage，不直接跨模块 import。
- FuzzAgent 通过工具调用而非脚本路径使用这些能力。

验收：单测——工具注册表可列出全部 research 工具；调用返回结构化结果；不出现跨模块具体实现 import。

### I-5 CI / 质量闸门（🟢 本地可做）

- 新增 `tests/unit/test_research_contract_isolation.py`：断言 run-side 模块（run_holdout_track / fuzz / research 新模块）AST 中不含 CVE id 常量、不含 patch hash、不含已知答案函数名白名单。
- 新增 `tests/unit/test_freeze_contract.py`：断言 research 模块不 import 也不构造被冻结契约的可变写入路径。
- 接入 CI：`pytest` 通过（以 CI 日志的 passed/failed/skipped 计数为准，不用"全绿"概括）+ 隔离测试 + 覆盖率门槛（research 模块 ≥85%）。

验收：CI 上隔离测试对任何泄漏答案的改动失败。

---

## 3. 能力域 II —— 瞄准（目标 L4，**最大短板，+2 级**）

这是当前最弱、对发现力杠杆最大的域。现状只有"地图"（符号/调用图）和"高复杂函数列表"，缺**"源→危险 sink 的可达路径"这把瞄准镜**。

### II-1 危险 Sink 图谱（🟢 本地可做）

新建 `src/vulnagent/research/sink_catalog.py`：
- 复用 `variant_query.DANGEROUS_CALLS`，扩展为结构化 `Sink(name, kind, arg_index, cwe, needs_length_check)`：标注每个危险调用的**第几个参数是可控长度/缓冲区**（如 `memcpy(dst, src, n)` 的 n 在 arg3；`strcpy(dst,src)` 无长度）。
- `scan_sinks(program_map) -> list[SinkSite]`：在 ProgramMap 上定位每个 sink 的 SymbolRef（文件+hash+行号）。
- 输出：按危险等级排序的 sink 清单。

验收：单测——构造含 strcpy/memcpy 的迷你 ProgramMap，sink 位置与参数索引正确；每个 sink 绑定 SymbolRef 而非裸名字。

### II-2 跨过程可达性分析（🟢 本地可做，核心一跳）

新建 `src/vulnagent/research/reachability.py`：
- `reachable_chains(program_map, entry_points, sinks) -> list[ReachChain]`：
  - 从 entry_points 反向/正向遍历 call_graph，找到每个 sink 的**调用链**（entry → f1 → f2 → sink）；
  - 标记 `reachable` / `reachable_uncalled`（链存在但从未被 ft 覆盖，需传入覆盖快照）/ `statically_unreachable`。
- 诚实边界：不做别名/指针/路径敏感（明确标注"call-graph 可达 ≠ 数据可达"），结果作为**证据线索**喂 Lead，不是结论。

验收：单测——构造 Diamond 调用图（entry→a/b→sink），找到两条链；引入一个无入边的 dead sink，正确标记 unreachable。

### II-3 覆盖画像升级（🟢 本地可做）

扩 `coverage_profile.py`（已建）：
- `CoverageProfile` 增加：`sink_sites`（来自 II-1）、`reachable_uncalled_sinks`（II-2 ∩ 覆盖快照）、`focus_targets`（top-N 高复杂且 reachable-uncalled 的函数，即 `-focus_function` 候选）、`suggested_dictionary`（从函数名/字符串常量提取 token，如 `{ } [ ] : , " true false null \u`）。
- `summary_text()` 升级为 **Ada Logics 6 字段 prompt digest**：目标接口、可达 sink、未覆盖深函数、建议 focus、建议字典、当前覆盖瓶颈。

验收：单测——focus_targets 恰好是"高复杂 ∩ reachable ∩ 未覆盖"；digest 含全部 6 字段且有界。

### II-4 可达 Seed 反推（🟢 规则骨架 + 🟡 变异增强）

新建 `src/vulnagent/research/reach_seed.py`：
- 输入 ReachChain（II-2），沿链上函数的**字符串常量/分支条件**反推：若链上某函数检查 `if (strcmp(tag,"<key>"))`，则生成含 `<key>` 的合法 seed。
- 与 grammar_seeds 联动：先保证语法合法，再在关键节点注入能让分支走通的 token。
- 输出：每条未覆盖链对应若干"可达 seed" + 它期望命中的目标函数。

验收：🟢 单测——给定一个含字符串分支条件的链，生成的 seed 含对应 token；且仍被标准解析器接受。

### II-5 CodeQL 跨过程数据流回灌（🟡 需工具链）

- 实现 `src/vulnagent/adapters/codeql_sarif.py`：运行 CodeQL security queries，解析 SARIF，把 `source→sink` 结果转成统一的 `ReachHint`（与 II-2 同构），作为**证据线索**注入 Lead，不直接产生候选。
- 无 CodeQL 时优雅降级：只用自研 II-2 的 call-graph 结果。

验收：🟡 容器内跑 cjson，至少 1 条 SARIF 结果被转成 ReachHint；无 CodeQL 时系统不报错、回退自研分析。

---

## 4. 能力域 III —— 发现（目标 L4）

### III-1 合法种子库扩充（🟢 已完成主体 + 🟡 补全）

- A1/A2 已完成：grammar_seeds（JSON/YAML/XML）、JSONTestSuite valid（38 个）。
- 补：`fetch_conformance_corpus.py` 扩展支持 yaml-test-suite（data/libyaml）、W3C XML（data/pugixml），幂等可补全。
- 补：miniz 的 ZIP 合法种子（A3 路线图明确 miniz 走 libprotobuf-mutator post_process）。

验收：🟡 每个格式的 conformance 样本 ≥30 个且全部被对应解析器接受；落盘哈希记录。

### III-2 结构保持 mutator 矩阵（🟢 原型 + 🟡 编译）

- A3 已完成 JSON（Python 参考实现 + C++ custom mutator）。
- 补：为 YAML/XML 各写一个结构保持 mutator（同构：跳过转义序列、只在合法节点编辑、保留闭合标签）。
- 补：miniz 用"先变异未压缩层再 deflate"的 post_process 骨架。

验收：🟢 单测——每格式 ≥200 次变异，标准解析器接受率 ≥98%。🟡 容器内 libFuzzer 挂载 custom mutator 后 ft 中位数较盲变异显著提升（n≥10，p<0.05）。

### III-3 Harness 自动生成闭环（🟡 需容器，核心）

现状：`research/harness_synth.py` 只在测试里；5 个 harness 全手写。

任务：
- 新建 `src/vulnagent/research/harness_gen.py`：
  - `generate_harness(program_map, api_entry) -> harness_src`：基于 ProgramMap 的函数签名 + 头文件 include 规则，生成 `LLVMFuzzerTestOneInput` 骨架（从输入缓冲解析、调用目标 API、释放资源）。
  - `smoke_compile(harness_src)`：🟡 容器内 clang 编译，捕获编译错误。
  - **Reflexion 修复循环**：编译失败 → 把错误反馈给 LLM（经 `llm/` 统一接口）→ 最多 K 轮修 harness。
  - **门槛**：`覆盖 >0 且 harness 不自崩（origin≠harness）`，不达标即丢弃。
- 复用现有 `collect_crashes` 的 origin 分类（已实现 harness 自崩误报排除）。

验收：🟡 在已有目标的 API 变体上（诚实预期），自动产出 ≥1 个可编译、覆盖>0、0 自崩的 harness；不达标 harness 被丢弃且有记录。

### III-4 覆盖自适应反馈（🟢 本地可做）

新建 `src/vulnagent/research/coverage_adapt.py`：
- 读 ft 快照（`coverage_snapshot.py`），计算两次 run 的覆盖增量；
- 当某 focus 函数连续 N 轮未被覆盖 → 自动提升其 reach_seed 权重并加入其字典 token；
- 当覆盖撞顶（增量 < ε）→ 触发 mutator 策略切换或 harness 面扩张。

验收：🟢 单测——模拟覆盖序列，策略按预期触发权重调整/切换；撞顶检测正确。

---

## 5. 能力域 IV —— 思考（目标 L4）

### IV-1 假设结构化（🟢 本地可做）

新建 `src/vulnagent/research/hypothesis.py`：
- `@dataclass Hypothesis(id, cwe, target_sink, reach_chain, needed_seed_features, expected_coverage_gain, falsification)`：
  - 一个假设必须自带"如何证伪"（`falsification`：跑什么 seed、看哪个 sink 覆盖、看到什么结果则假设死亡）。
- Lead Agent 输出必须是 `Hypothesis`（结构化），不允许只给自然语言 CWE 标签。

验收：单测——缺 falsification 字段的假设被拒绝；假设可序列化。

### IV-2 假设→证伪紧耦合回路（🟢 编排 + 🟡 实跑）

新建 `src/vulnagent/research/reflexion_loop.py`（或扩 `research/loop.py`）：
```
Hypothesis
 → reach_seed 生成可达 seed（II-4）
 → 挂载 focus/dictionary 跑 fuzz
 → 读覆盖：sink 是否被覆盖？是否崩溃？
 → 证伪（sink 未覆盖且预算耗尽）→ 回写失败原因
 → 或命中 → 交 Verification
 → 失败原因回流 Lead，生成下一个假设（Reflexion）
```
- 每个假设是一个有限 episode，受 `llm/research_budget.py` 预算约束，最大步数由 `agent_runtime/policies.py` 控制。

验收：🟢 单测（mock fuzz/llm）——一个"不可能到达"的假设在预算内被正确证伪并回写；一个"命中"的假设把证据交验证层；回路不修改发现状态机。

### IV-3 Root-cause 归因增强（🟢 规则已做 + 🟡 LLM 精化）

- 已完成 `root_cause.py`（规则首判：危险 API→疑似 CWE→补丁方向）。
- 扩：在规则首判基础上，LLM 接收"栈 + ProgramMap.slice_symbol 的有界上下文 + 规则首判"，产出**结构化**根因（不覆盖规则结论，而是标注 `model_refined`，证据等级受 `program_model` 的 EVIDENCE_LEVEL 约束）。
- 修路线图 D2 点名的"LSan 泄漏被误判 class:unknown"：在 `run_holdout_track`/`base.classify_crash` 增加 `LeakSanitizer/direct/indirect leak` → `class:leak` 映射。

验收：🟢 单测——一段 LSan 日志被分类为 leak 而非 unknown；LLM 精化结论被标记为 model_suggested，不能单独当证据。

### IV-4 情景记忆 / 纠错（🟢 已部分完成）

- WP5 已有情景记忆。补：把"失败的假设 + 失败原因"持久化为**负经验**，后续 Lead 不再重复同形态假设（按 sink×cwe×失败原因去重）。

验收：单测——重复假设被记忆拦截，不重复消耗预算。

---

## 6. 能力域 V —— 爆破（目标 L4）

### V-1 画像驱动的定向爆破（🟢 编排 + 🟡 实跑）

- `run_holdout_track` 增加可选 `focus_function=` 与 `focus_targets`：编译/运行时对 libFuzzer 传 `-focus_function`（若支持），并把 focus_targets 的可达 seed 置于 corpus 高优先级。
- 与 II-3/III-4 联动形成"瞄准→定向爆破→覆盖反馈→再瞄准"。

验收：🟡 容器内 ≥1 个 reachable-uncalled 函数在画像驱动下被首次覆盖（ft 增加且报告指向该函数）。

### V-2 能量调度（🟢 本地可做）

新建 `src/vulnagent/research/energy_scheduler.py`：
- 多目标/多 harness 面之间分配时间预算：按"可达未覆盖 sink 数 × 函数复杂度"给能量；
- 撞顶面降权，新发现面升权；记录每面的边际覆盖/单位时间。

验收：🟢 单测——给定多面覆盖曲线，调度器把更多预算分配给仍在增长的面；总和守恒。

### V-3 崩溃自动归因证据包（🟢 本地可做）

新建 `src/vulnagent/research/crash_report_builder.py`，串起已有零件：
```
crash artifacts
 → crash_cluster 归一化聚类（已做）
 → triage.classify（fault class）
 → root_cause.analyze_root_cause（规则根因，已做）
 → variant_query.build_variant_query（变体查询，已做）
 → report_pack（证据包）
```
- 输出每个**唯一**崩溃簇：分类、根因、疑似 CWE、复现输入、栈、变体查询、（有 fixed 树时）vuln/fixed 重放结果。

验收：🟢 单测——构造两个同根因崩溃 + 一个不同根因，证据包正确归并为 2 簇并各自含完整字段；harness 自崩被排除。

### V-4 输入变异安全（🟢 已做，持续守卫）

- structure_mutator 已修：跳过 `\uXXXX`/`\X` 转义、不插裸控制字符。
- 增加属性测试（property-based）：随机 N 万次变异，输出要么合法、要么被解析器拒绝（拒绝也合法，不产生解析器崩溃），变异器自身不产生导致 harness 崩的畸形结构。

验收：🟢 property test——10 万次变异无 mutator 自崩。

---

## 7. 能力域 VI —— 验证闭环（本地 L4，🔴 L5 需 GT）

### VI-1 fixed-build 对比自动化（🟡 需容器 + 🔴 需 fixed 树）

- `libfuzzer.py` 已有 fixed_outcome 逻辑。补：`run_holdout_track` 在崩溃后自动定位**已授权 fixed 树**，vuln/fixed 双跑重放，输出 `crash_vuln / fixed_clean / fixed_also_crash` 三态。
- 发现前不接答案（隔离契约）；fixed 树由 answer-holder 提供。

验收：🔴 在有 fixed 树的 yajl 上，已知崩溃自动判 vuln_crash/fixed_clean；无 fixed 树时输出 `unknown` 而非编造。

### VI-2 三态分级（🔴 需 GT）

- `verify_holdout.py` 输出 known / unknown / novel 三态；novel 必须满足"vuln 崩 + fixed 不崩 + 独立复核 + 簇去重 + 非 harness 自崩"。

验收：🔴 5 目标各有 fixed 树后，claim ledger 三态可机器判定；未满足全部条件的 novel 不允许写入 ledger。

### VI-3 证据链完整性（🟢 本地可做）

- 扩 `evidence_gate`：每个崩溃簇必须集齐 CRASH_LOG + STACK_TRACE + FUZZ_INPUT + 复现稳定性（重跑 K 次崩溃率），缺一不进入 CONFIRMED 候选。
- `MODEL_REASONING_SUMMARY` 只能辅助，不能单独证明（AGENTS.md §8）。

验收：🟢 单测——缺证据的簇被 gate 拦截；复现不稳定的标 UNCERTAIN。

---

## 8. 能力等级跃迁矩阵（任务 → 效果 → 验收）

| 任务 | 域 | 可落地 | 对能力的直接效果 | 可证伪验收 |
|---|---|---|---|---|
| I-1 Run Trace | 基础 | 🟢 | 全链路可复盘 | 7 phase 事件齐全 |
| I-2 checkpoint/resume | 基础 | 🟢🟡 | 过夜不掉进度 | 状态一致、不超预算 |
| I-3 repro 指纹 | 基础 | 🟢 | 一键复现 | 改种子即报差异 |
| I-4 research 工具注册 | 基础 | 🟢 | 消除脚本/主回路割裂 | 注册表可列可调 |
| I-5 隔离/契约闸门 | 基础 | 🟢 | 防泄题防越界 | 泄漏改动 CI 失败 |
| **II-1 Sink 图谱** | 瞄准 | 🟢 | 知道危险点在哪 | sink 绑定 SymbolRef |
| **II-2 跨过程可达性** | 瞄准 | 🟢 | **核心瞄准镜** | Diamond 链/dead 正确 |
| **II-3 画像 6 字段升级** | 瞄准 | 🟢 | 直接喂 Lead | focus=复杂∩可达∩未覆盖 |
| II-4 可达 seed 反推 | 瞄准 | 🟢🟡 | 让 seed 能命中深函数 | seed 合法且含 key |
| II-5 CodeQL 回灌 | 瞄准 | 🟡 | 跨过程数据流补充 | 无工具优雅降级 |
| III-1 语料扩充 | 发现 | 🟢🟡 | 合法覆盖面扩大 | 各格式≥30 合法 |
| III-2 YAML/XML/zip mutator | 发现 | 🟢🟡 | 全格式结构保持 | 合法率≥98% |
| III-3 harness 生成闭环 | 发现 | 🟡 | 自动扩 harness 面 | 0 自崩 harness |
| III-4 覆盖自适应 | 发现 | 🟢 | 撞顶自动切换 | 策略触发正确 |
| IV-1 结构化假设 | 思考 | 🟢 | 假设自带证伪 | 缺证伪被拒 |
| IV-2 Reflexion 回路 | 思考 | 🟢🟡 | 假设→证伪紧耦合 | 假假设被证伪 |
| IV-3 root-cause+LSan | 思考 | 🟢🟡 | 崩溃归因准确 | leak 不再误判 |
| IV-4 负经验记忆 | 思考 | 🟢 | 不重复浪费预算 | 重复假设被拦 |
| V-1 定向爆破 | 爆破 | 🟢🟡 | 能量打到 sink | 深函数首覆盖 |
| V-2 能量调度 | 爆破 | 🟢 | 预算最优分配 | 预算守恒 |
| V-3 崩溃证据包 | 爆破 | 🟢 | 崩溃自动归档 | 簇归并正确 |
| V-4 mutator 属性测试 | 爆破 | 🟢 | 防自崩 | 10 万变异无自崩 |
| VI-1 fixed 对比 | 验证 | 🟡🔴 | 自动判三态 | 无 GT 不编造 |
| VI-3 证据完整性 | 验证 | 🟢 | 证据链不缺 | 缺证据被拦 |

---

## 9. 优先级与里程碑（按杠杆排序，不是按编号）

### P0 —— 现在就能做、瞄准能力 +2 的关键（🟢，纯本地）

**先做瞄准域 II-1/II-2/II-3**，因为这是最大短板且对发现力杠杆最高：

1. II-1 `sink_catalog.py`（危险 sink 图谱）
2. II-2 `reachability.py`（跨过程可达链，核心瞄准镜）
3. II-3 `coverage_profile.py` 升级 6 字段 + focus + dictionary
4. IV-1 `hypothesis.py`（结构化假设，自带证伪）
5. V-3 `crash_report_builder.py`（串起已做的崩溃归因零件）
6. I-1 `run_trace.py` + I-5 隔离/契约闸门

这些**全部纯 Python、可单测、不依赖外部条件**，一轮即可完成并纳入全量 pytest。

### P1 —— 容器内闭环（🟡，需要 WSL/Docker）

1. II-4 可达 seed 反推（变异增强）
2. IV-2 Reflexion 回路（接真实 fuzz）
3. III-3 harness 自动生成闭环（编译/冒烟/Reflexion）
4. III-2 YAML/XML/zip mutator 编译
5. V-1 画像驱动定向爆破 + V-? ft 首覆盖验证

### P2 —— 算力 / 决策（🔴，需用户输入）

1. I-2 长程 checkpoint 实跑 + **E1 n≥10 对照实验**（需过夜算力窗口）。
2. VI-1/VI-2 fixed 树/GT 数据准备（answer-holder，授权后）。
3. F 目标选择：新增"较少被 fuzz 的新面"（记录许可证/OSS-Fuzz 覆盖/未接触答案理由）。
4. 达 L2 后负责任披露——**用户决策暂停点，绝不自动**。

### 里程碑闸门（每阶段必须满足）

- 相关测试通过（记录 passed/failed/skipped 计数与日期，不用"全绿"概括）；`python -m pytest` 全量结果以当日日志为准。
- `leak_audit {"leaks":[]}`；不碰冻结契约。
- 所有数字带 run_id / commit / 镜像 digest。
- 新增能力默认旁路、可回退（删配置字段即回基线）。

---

## 10. 安全与契约边界（不可逾越）

- 不做自动利用 / 武器化 / 公网攻击 / 横向 / 持久化；PoC 仅本地受控回放。
- Fuzz 仅在授权/沙箱/开源测试目标执行，不默认运行未知二进制。
- run-side 永不接触答案（CVE id、patch hash、trigger shape、已知函数名白名单）；seed/mutator 只能是通用格式样本。
- 发现模块不得输出 CONFIRMED；Verification 是终态唯一写入者。
- 跨模块经 Protocol/依赖注入/结构化事件，禁止跨模块 import 具体实现、禁止跨 Agent 直接调用（统一经 Orchestrator/工具注册表）。
- LLM 自然语言结论是辅助证据，不是充分证据（Evidence First）。

---

## 11. 落地后的能力声明（诚实）

完成 P0（本地）后：
- 瞄准域从"只有地图"升级到"有源→sink 可达路径 + 自动 focus/dictionary"，**这是对发现力最直接的提升**；
- 思考域的每个假设都自带证伪条件，崩溃自动产出归因证据包，研究能力可观测、可复现、可审计。

完成 P1（容器）后：
- 系统具备"自动造 harness + 可达 seed + 紧耦合 Reflexion"的端到端自主发现回路，且 harness 自崩被自动判误报。

完成 P2（算力/决策）后：
- 才有资格谈"在较少被 fuzz 的新面上以 n≥10 严谨统计寻找候选"。

**再次强调（与路线图一致）**：能力等级提升的是"系统可控部分"——让它在真的遇到一个洞时能接住、判级、复盘、推广；它**不承诺**在成熟 OSS-Fuzz 目标上 25 分钟挖出 0day。真 0day 的出现同时取决于目标先验和算力，L2 是能力+数据+算力+运气的合取，L3 取决于上游，不可单方面承诺。
