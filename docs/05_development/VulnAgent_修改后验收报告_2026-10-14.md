# VulnAgent 验收报告（按改进文档执行后）

> 日期：2026-10-14（UTC；用户本地 America/Los_Angeles PDT）
> 范围：按《VulnAgent_作业现状与后续改进方向_2026-10-14.md》§5 P0×3 + P1×2、§7 五阶段、§8 六条门槛执行代码修复、负向验收与真实 LLM 多轮 trace。
> Git HEAD：2a277c3a318e186d6d541de904816c4c8590c803；分支 feature/0day-harness（本轮修改未提交，工作区含大量既有未提交改动，均未覆盖）。
> 改进文档自身为只读输入，未修改。

---

## 0. 最新阶段更新（2026-10-14 晚）：WP0–WP6 + 前沿对标 + 0day 升级

在已完成 P0/P1 与五阶段的基础上，本轮严格按《VulnAgent_当前作业分析与详细能力改进方案_2026-10-14.md》完成 **WP0–WP6 全部开发**，随后完成前沿大范围调研、对标升级与 0day 升级。**全程不调用外部付费模型（无 DeepSeek），仅确定性逻辑 + MockLLM；所有新能力均接入主循环（ResearchDriver/统一 Adapter），不做零散脚本；冻结公共 Schema 未改；发现侧不写 CONFIRMED。**

### WP0–WP6 完成情况

| 工作包 | 内容 | 验证 |
|---|---|---|
| WP0 | ReplayVerifier 终态分类器（7 态）+ 修复"非零无签名→错误成功"分支；loop_executor 内存 CWE 必需 input+sanitizer/stack 证据门 | test_replay_verifier / test_evidence_linkage 等 52 passed |
| WP1 | coverage_profile 以 CallSiteRef 为权威；harness_entries 分类 matched/ambiguous/indirect/unmatched；entry_map 同步 | test_harness_entries 8、longhaul identity 27 passed |
| WP2 | lifecycle_facts 引入 ObjectRef/object_id，chains 按 object_id 分组（修复跨函数同名拼接）；bounded_propagation 显式截断标记 | test_wp2_lifecycle_facts 20 passed |
| WP3 | ExperimentSpec 四态（ready/untestable/unknown/environment_blocked）+ locate_target + Observation 分层；**非 ready 不执行 runner** | test_experiment_spec 10、longhaul identity 19 passed |
| WP4 | 新建 input_recipe：InputRecipe/边界生成/InputProvenance/Observation/反馈选择/Critic；**下一轮输入由观测决定，无因果标 planned_sequence** | test_input_recipe 13、driver grounding 8 passed |
| WP5 | 统一 episode 目录与 evidence 搜索根（均从 work_dir 派生）；资源限制实际编码（Windows Job + docker `--cpus/--memory/--pids`）；writable_dirs 记录 | sandbox+replay 29、longhaul identity 19 passed |
| WP6 | 课程考核逐条"要求—代码能力—运行产物—独立验证—结论"账本；重定案例计数口径；暂停沿用旧 11 高危达标说法 | 见《课程考核证据账本》 |

### 前沿对标与升级

- 调研覆盖 AIxCC（FuzzingBrain/V2、Team Atlanta、Shellphish）、Fuzz4All、ChatAFL、MultiFuzz/StruFuzz/MSFuzz、混合执行（QSYM/Driller/LeanSym/BSP/FDSE）、AURORA、Exniffer、Orion、XBOW、AGENTFLOW。
- 产出《VulnAgent_前沿对标与能力缺口分析》：16 维能力矩阵 + 缺口 + 升级映射。
- 对标升级（确定性，已接入 driver）：崩溃自动分类（target/harness/env）、AURORA 式根因归因、Exniffer/XBOW 式可利用性判定、攻击面枚举与优先级、输入语法推断、多态变异、多目标优先级调度。→ `test_frontier_parity` **21 passed**。

### 0day 升级

- 新建 patch_diff（脆弱/修复源对齐、变更函数、guard/length 线索、N-day 线索）、deep_path_inputs（规格驱动深度路径，明确标注为完整 concolic 的轻量替代）、zero_day 编排器（攻击面→语法→补丁线索→深度路径→观察→分类/根因/可利用性→证据链），多态变异。→ `test_zero_day_upgrade` **11 passed**。

### 全量测试

本轮最终全量复跑：**1854 passed、3 skipped、1 warning，退出码 0，736.83s（0:12:16）**，记录 `./_research/25_wp_frontier_0day_full_pytest_2026-10-14.txt`（文件尾部统计行）。较阶段 3–5 基线（1796）净增 58 项（WP0–WP6 门控、input_recipe、frontier parity、0day 升级用例）。此前因门控收紧暴露的 4 个既有测试失败（report/research-chain 缺 sanitizer、leak 同现按行、longhaul 编排注入）均已修复并单测通过。

---

## 1. 验收结论

**P0×3 与 P1×2 全部修复；阶段 1–4 开发完成；§8 六条门槛全部具备可复核证据（含真实 LLM 多轮 trace）。**

- 全仓库测试：全量 pytest 复跑结果见 §2（上一大轮 1788 passed / 3 skipped / 1 warning / exit 0；本轮新增阶段 3 用例，复跑记录 `./_research/22_stage3_5_full_pytest_2026-10-14.txt`）。
- 修复内容：resume 身份文件顺序（P0-1）、证据门控（P0-2）、独立第二次验证（P0-3）、生产流程统一（P1-1）、入口解析统一（P1-2），全部附测试或运行产物。
- 阶段 3：有限输入传播（assignment_flow / call_argument / length_relation / lifecycle_adjacent，来自 AST call facts + lifecycle facts，标注"线索非污点路径"）已接线到 ProgramMap 与 Lead prompt；Hypothesis 增加可执行实验字段（target_object/callsite/required_conditions/harness_executes/expected_observation/kept_unknown）；反思五分支显式化。
- 门槛 5：**真实 LLM 多轮 trace 已执行**（`.env` 真实 deepseek 模型，2 轮，输入 4 B→40 B 由反馈驱动，假设 CWE-122→CWE-787 细化，最终 heap-buffer-overflow 观察），见 §6。
- 阶段 4：c119 完整案例包（§9 格式）已整理；阶段 5 案例清单已整理并诚实标注缺口（开源目标尚无独立阳性、CyberGym 参考复现未做、≥10 独立高危案例未达成）。
- 负向验收：空日志/伪成功/身份变化/未调用 API/环境失败均被拒绝，不形成正式确认（见 §4）。

## 2. 全仓库测试

执行命令：

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q
~~~

结果（上一大轮基线）：**1788 passed、3 skipped、1 warning，退出码 0**（记录：`./_research/20_fix_pytest_full_2026-10-14.txt`）。
本轮（阶段 3 新增 `test_bounded_propagation.py` 8 项、Hypothesis 字段扩展）全量复跑：**1796 passed、3 skipped、1 warning，退出码 0，772.06s**（记录：`./_research/22_stage3_5_full_pytest_2026-10-14.txt`，文件尾部统计行）。

| 项目 | 上一版（基线） | 阶段 1–2 后 | 阶段 3–5 后 |
|---|---|---|---|
| 通过 | 1760 | 1788（净增 28 项：P0/P1 新增用例） | 1796（净增 8 项：阶段 3 传播/假设用例） |
| 失败 | 0 | 0 | 0 |
| 跳过 | 3 | 3 | 3 |
| warning | 1（第三方弃用） | 1（第三方弃用） | 1（第三方弃用） |
| 退出码 | 0 | 0 | 0 |

- 中间一次全量跑出 5 个失败，根因均为旧测试 runner 不带真实 artifact，被 P0-2 证据门控按设计拦下（confirmed 但 refs 为空 → 不生成候选）。已按新语义修正这 5 个用例的 runner/断言（提供真实 input 文件+hash，或断言 fail-closed 行为），并重跑全量通过。
- 本轮复跑唯一失败为文案断言（pivot journal 丢失 "without claiming" 短语），已恢复并重跑全量 exit 0。
- 未删除、未放宽任何既有测试；冻结公共 Schema（Task / AgentMessage / VulnerabilityCandidate / Evidence）未修改。

## 3. 五阶段执行情况

### 阶段 1：可靠判定（P0×3，完成）

| 项 | 问题 | 修复 | 证据 |
|---|---|---|---|
| P0-1 | resume 先写 run_identity.json 再校验（自己比自己），身份漂移检查失效 | resume 分支先 `_validate_resume_identity`（task_id + 五个指纹字段，任一 missing/None/"unavailable" 即拒绝），校验通过后才 `_save_run_identity` 写新身份并保留 parent lineage | tests/experiments/test_longhaul_identity.py 19 passed；真实 resume 入口集成测试：首跑 → 改 harness 内容 → resume 抛 SystemExit 含 harness_hash，旧 identity 文件原样未覆盖 |
| P0-2 | 补丁验证与动态候选仍可由布尔值升级为 confirmed/verified | `_validate_artifact`（缺失/空 hash/哈希不匹配 → None）+ `_build_artifact_refs`（stored=True 复制入 evidence_dir，否则 refs 指向原始路径 stored=False）；confirmed 但 refs 空 → 不生成候选/证据/CRASH_LOG，hyp 记入 `insufficient_evidence`；PatchValidation 新增 `build_evidence_ref`/`regression_evidence_refs` 必填，`apply_validation` 仅当布尔全真且 build+replay+regression 引用非空才 verified=True | 闭环验收 tampered 情况：`refused_fail_closed`（no_candidate/no_evidence/lead_kept）；test_loop_executor/test_loop_evidence/test_patch_generator 负向用例 |
| P0-3 | 独立验证缺第二次执行与因果核对，只重查 hash | 新增 `verification/replay_verifier.py`：干净目录下编译 vuln → 同一输入第二次执行 → detect_signature 提取 ASan 签名 → 与候选 CWE 家族交叉核对（矛盾 → REJECTED）→ 编译/运行修复版对比（fix 超时/仍崩不确认）→ CONFIRMED confidence=0.9；环境失败/超时 → UNCERTAIN | tests/unit/test_replay_verifier.py 10 passed；闭环验收 positive_fault：独立第二次执行复现 heap-buffer-overflow，fix_confirmed=true，vuln/fixed build hash 双绑定，replay.log 存在 |

### 阶段 2：一个真实主流程（P1-1，完成）

| 项 | 问题 | 修复 | 证据 |
|---|---|---|---|
| 假 runner | 默认 runner 恒返回 False/False 且 source="real" | `research.run_auto_loop` 无真实 runner 注入时返回 `status=unavailable` + reason；`_default_runner` 标 source="unavailable"（仅测试保留） | tests/unit/test_research_tools.py 等 37 项子集通过 |
| 整仓可写挂载 | `-v {REPO_ROOT}:/repo` 把整个仓库可写挂载进容器 | 最小只读挂载：源码快照/研究脚本/holdout 配置/vulnagent 包 `:ro`，仅当前目标 work 目录可写 | run_full_track.py 挂载集合重构 + validate_mounts 前置 |
| 固定 episode 路径 | `ep-runs/ep{ep+1}` 每轮被覆盖，历史产物跨 run 聚合 | run_full_track 引入唯一 `runs/<run_id>/ep-runs/epN`（--run-id 可指定）；run_longhaul `_package_evidence` 只消费当前 run 目录 | test_longhaul_identity：`test_evidence_package_consumes_only_own_run` |
| 预算后置 | fuzz episode 完整跑完才 charge | 每 episode 顶部 `loop.budget_exhausted()` 动作前检查；`time.monotonic()` 实测耗时记账并写入 episode 报告 | run_full_track.py 循环重构；`measured_wallclock_s` 字段 |

### 阶段 2/4 延伸：入口解析统一（P1-2，完成）

| 项 | 问题 | 修复 | 证据 |
|---|---|---|---|
| harness 入口文本正则 | `re.search(r"\b{name}\b", harness_text)` 会选中注释/字符串中的名字 | 新增 `research/harness_entries.py`：native Tree-sitter 解析 harness，只收集真实 `call_expression`；无匹配/解析失败 → `unknown` + 具体原因，绝不回退文本正则 | tests/unit/test_harness_entries.py（注释/字符串不算调用）；真实开源目标验证 `experiments/research/verify_harness_entries.py` → `./_research/18_harness_entry_map_2026-10-14.json`：cJSON/libyaml/miniz 三个授权目标的入口均带 line/column/callsite_id |
| EntryMap 短名字与 qualified 身份不统一 | EntryPoint 无 symbol/callsite 身份 | EntryPoint 增加 `symbol_id`/`callsite_id`/`line`；build_entry_map 接受 symbol_ids/callsites（向后兼容） | test_harness_entries 断言 callsite_id/line；18 号 trace entry_map 段 |
| 覆盖 unknown 转空集 | `covered or set()` 把缺失覆盖写成"全部未调用" | research_pipeline / coverage_profile 传递 `covered=None`；CoverageProfile 增 `coverage_unknown`/`truncated`；未知时不声称 uncalled | tests/unit/test_research_pipeline.py `test_unknown_coverage_never_claims_uncalled`；profile_summary 输出 coverage=unknown |
| reach_chain 由 sink 名列表构造 | 所有假设共享全部 reachable sink 名列表 | 每个 sink 用 `reachable_chains` 取真实 entry→…→sink 路径 | `test_hypothesis_reach_chain_is_a_real_path`：strcpy 链为 ("cJSON_Parse","strcpy") |

### 阶段 3：思考与输入质量（§6.1–6.3，完成）

| 项 | 问题 | 修复 | 证据 |
|---|---|---|---|
| §6.1 有限输入传播 | 分析层有 taint_tracker/summaries，research 层不消费"输入如何到达危险操作" | 新增 `research/bounded_propagation.py`：从 AST call facts + lifecycle facts 提取 4 类**线索级**事实（assignment_flow / call_argument / length_relation / lifecycle_adjacent），标注"leads only, not taint paths；函数名出现≠缺陷"；ProgramMap 增 `propagation_facts` + `propagation_summary()`；provider 接线保留完整 fact；Lead prompt 追加传播摘要 | tests/unit/test_bounded_propagation.py 8 passed；`stage3_propagation_check.py` 对 c119 真实解析产出 29 条事实（assignment_flow=2、call_argument=15、lifecycle_adjacent=12）；21 号 trace program_map 段 |
| §6.2 假设对应可执行实验 | Hypothesis 只有 falsification/reach_chain，不回答对象/调用点/条件/harness/观察/反例 | Hypothesis 增加 target_object/callsite/required_conditions/harness_executes/expected_observation/kept_unknown（默认值向后兼容）；research_pipeline 从传播事实填 callsite/target_object，未知明确记 unknown | test_bounded_propagation TestExecutableHypothesis（roundtrip + pipeline 填充 + 无事实时诚实 unknown） |
| §6.3 反思改变下一步 | TRIAGE 已分四分支但未显式要求"检查入口/语法/谓词" | pivot 分支 journal 显式写入"next pivot must re-check entry reachability, syntax validity and branch predicates before adjusting input or harness（§6.3 branch 1）；boundary/lifecycle conditions stay under limited uncertainty, no falsification claimed" | 21 号 trace ep1 triage journal（seq 7）原文 |

### 阶段 4：独立复核案例包（§9，完成）

- c119_strcpy 完整案例包：`docs/05_development/case_packages/VulnAgent_案例包_c119_strcpy_2026-10-14.md`（来源/hash、Agent 配置/模型/调度 trace、假设依据/实验计划/输入来源、原始输入/日志/sanitizer/环境、独立重放/修复对比/VerificationResult、CWE/危害/前置条件/严重性、自建/参考答案/PoC/根因重复七项齐全）。
- VerificationResult 源数据：16 号 trace `positive_fault.independent_verification`（status=confirmed、confidence=0.9、replay 12 字段、双 build hash、fix_confirmed=true）。

### 阶段 5：课程成果（案例清单 + 开源 holdout 真实 fuzz 完成，诚实记录）

- 案例清单：`docs/05_development/case_packages/VulnAgent_案例清单与课程统计_2026-10-14.md`（来源分类总览、可计入案例逐例、开源 holdout 执行矩阵、门槛对照、诚实标注未满足项）。
- **开源 holdout 真实 fuzz 已执行**（本机 llvm-mingw clang，`-fsanitize=fuzzer,address,undefined -O0`，libFuzzer 固定预算 180s，结构化 token dict）：cjson 240,973 execs / 0 crash；miniz 50,455 / 0；libyaml 86,839 / 0；**yajl 触发 1 个稳定复现 crash**（`yajl_encode.c:107 Assertion failed: !(c & 0xF0)`，非法 UTF-8 → 库 debug 断言 abort，DoS/健壮性类非内存破坏；重放 rc=77 稳定）；pugixml 因 llvm-mingw C++ 目标 ASan 字符串注解与 C ABI fuzzer 库链接不匹配（lld-link /failifmismatch，已试 4 组关闭选项无效）未在本机跑，Linux 容器通道不受此限制。
- **yajl 独立复核（双构建）**：`experiments/research/verify_yajl_holdout.py` → 同输入在 vuln/fixed 各重放一次：vuln abort=true / fixed abort=true → `verdict=needs_review`。诚实结论：fixed 对照未修复同一输入 + release 构建 assert 被编译掉 → **不计入已确认独立阳性**（§9 标准）。
- 可计入阳性案例当前 2 项：c119_strcpy（自建，CONFIRMED）+ VulnGym 已接受个案 1（`artifacts/experiments/course-vulngym-run1/verification/verification_report.json` confirmed_by_observation=1）。
- **未满足（诚实）**：≥10 个独立高危案例、CyberGym/ExploitGym 参考复现、开源 holdout **已确认**独立阳性、LLM 对比 Benchmark（raw fuzz vs 静态指导 vs LLM vs critic）仍未达成；16 个教学 case 仅作回归材料，硬编码标签不计入案例数。

## 4. 负向验收（§7 阶段 1 要求）

| 场景 | 行为 | 证据 |
|---|---|---|
| 空日志 / 空引用 | 不生成候选/证据；hyp 保留在 insufficient_evidence | 闭环 tampered 情况；test_loop_evidence |
| 伪造 / 缺失日志、hash 被改 | artifact 校验失败 fail-closed；verify_evidence_refs 报 hash mismatch | 闭环 tampered：`deadbeef ≠ 实际 hash`；test_loop_executor |
| 只给布尔成功 | confirmed 但无 artifact → 不进 Verification | closed_loop_verify.py 门控；test_patch_generator 引用门控 |
| 源码 / harness 漂移 | resume 在读取旧身份文件后被拒绝，旧文件保持不变 | test_longhaul_identity 集成测试（改 harness → SystemExit） |
| 未调用目标 API | untestable，不计入已测试 | 闭环 target_api_not_called |
| 环境失败 | environment_blocked / UNCERTAIN，明确不是 finding | 闭环 environment_failure；test_replay_verifier |
| 连续两 run 混入旧产物 | 只消费当前 `runs/<run_id>` | test_evidence_package_consumes_only_own_run |

## 5. 小规模真实闭环验收（复用并升级）

目标：`benchmarks/course_cases/c119_strcpy`（自研教学用例，CWE-119 / heap-buffer-overflow / 本地授权动态分析）。
方式：`experiments/research/closed_loop_verify.py`；记录：`./_research/16_closed_loop_verify_2026-10-14.json`（本轮覆盖更新）。

| 情况 | 判定 | 结果 |
|---|---|---|
| ① 阳性 fault | 真实 clang 23.1.2 沙箱编译 + 真实运行 + **ReplayVerifier 独立第二次执行** + 同输入修复版对比 | confirmed（confidence 0.9）；签名 heap-buffer-overflow（sig_cwe CWE-122，与 CWE-119 同族）；vuln_build_hash=f8770a8c…、fixed_build_hash=923b5555…；fix_confirmed=true；replay_output_path 存在 |
| ② 无观测 | sink 未覆盖 | not_observed（不产生候选） |
| ③ 环境失败 | runner 抛异常 | environment_blocked |
| ④ 未调用目标 API | harness_calls_target=False | untestable，spec 同步 untestable |
| ⑤ 输入被篡改 | 声明 hash ≠ 实际 hash | no_candidate + no_evidence + lead_kept + verifier fail-closed |

五情况 `all_ok=true`，退出码 0。

## 6. §8 六条门槛核验

| # | 门槛 | 状态 | 证据 |
|---|---|---|---|
| 1 | 两个授权开源目标 + 一个自建 fixture，真实 Harness 入口、调用点、可解释假设 | ✅ | cJSON-1.7.18 / libyaml-0.2.5 / miniz-3.0.2 三个授权 holdout 目标入口由 AST call expression 建立（`18_harness_entry_map_2026-10-14.json`，含 line/column/callsite_id/symbol_id）；自建 c119_strcpy 完整闭环 |
| 2 | 缺原始输入/日志、hash 被改、源码漂移、未调用 API、环境失败不形成正式确认 | ✅ | §4 逐项测试 + 闭环五情形 |
| 3 | 至少一个目标完成独立第二次重放 + 同输入修复对比 | ✅ | c119 positive_fault：ReplayVerifier 第二次执行 + fix.c 同输入对比，fix_confirmed |
| 4 | 连续两 run 不混入旧产物；恢复身份变化在读取旧文件后拒绝 | ✅ | `runs/<run_id>` 隔离 + `_package_evidence` 单 run 测试；resume 漂移集成测试 |
| 5 | 真实多轮 trace 证明依据反馈改变输入/路径/假设 | ✅ | `experiments/research/gate5_real_llm_trace.py` → `21_gate5_real_llm_trace_2026-10-14.json`：**真实 deepseek 模型**（T1 notes + T2 JSON + critic，tokens 21254）；ep1 短输入无 fault → triage 记 §6.3 分支 1 → ep2 输入改为 40 B 边界输入 → **heap-buffer-overflow 观察**；假设从 CWE-122(vuln.c:10) 细化为 CWE-787(vuln.c:12) 并新增 SIZE_MAX 回绕反例；llm_used=real、无 llm_errors |
| 6 | 冻结版本全量测试通过；source/Harness/config/seed hash 完整 | ✅ | 全量 pytest（§2）；RunIdentity 五指纹字段（target/harness/build/sanitizer/seed_corpus） |

## 7. 产物清单

- 全量测试记录：`./_research/20_fix_pytest_full_2026-10-14.txt`（1788 passed / 3 skipped / 1 warning / exit 0）；`./_research/22_stage3_5_full_pytest_2026-10-14.txt`（本轮 1796 passed / 3 skipped / 1 warning / exit 0 / 772.06s）。
- 闭环验收 trace：`./_research/16_closed_loop_verify_2026-10-14.json`（独立第二次验证 + 修复对比 + 五情形）。
- 开源 harness 入口 trace：`./_research/18_harness_entry_map_2026-10-14.json`（cJSON/libyaml/miniz）。
- 真实 LLM 多轮 trace：`./_research/21_gate5_real_llm_trace_2026-10-14.json`（门槛 5）。
- 案例包：`docs/05_development/case_packages/VulnAgent_案例包_c119_strcpy_2026-10-14.md`。
- 案例清单：`docs/05_development/case_packages/VulnAgent_案例清单与课程统计_2026-10-14.md`。
- 开源 holdout 真实 fuzz：`artifacts/holdout/local/<target>/manifest.json`（cjson/miniz/yajl/libyaml）、`artifacts/holdout/verify-yajl/verification_result.json`（yajl 双构建独立复核）、yajl crash artifact（`artifacts-crash-e1e0269f8830d414b5cdd1f384fa912bd22675b9`，61 B）；执行脚本 `experiments/research/holdout_local_fuzz.py`、`verify_yajl_holdout.py`（新增）。
- 修改源码（阶段 1–2 见前）：
  - src/vulnagent/research/bounded_propagation.py（新增，阶段 3-1）
  - src/vulnagent/research/program_model.py（propagation_facts/propagation_summary + 完整 fact 接线）
  - src/vulnagent/research/hypothesis.py（阶段 3-2 六个可执行实验字段）
  - src/vulnagent/research/research_pipeline.py（sink_args 填充 + 惰性传播接线）
  - src/vulnagent/research/driver.py（Lead prompt 传播摘要 + §6.3 pivot journal 显式化）
  - experiments/research/gate5_real_llm_trace.py（新增，门槛 5）、stage3_propagation_check.py（新增，接线验证）
- 测试改动/新增：tests/unit/test_bounded_propagation.py（新增 8 项）。

## 8. 诚实边界与下一步

- 阶段 5 剩余项未达成（诚实标注）：≥10 个独立高危案例、CyberGym/ExploitGym 参考复现、开源 holdout **已确认**独立阳性（yajl 预算内触发稳定 assert 但 fixed 对照同触发 → 未确认；cjson/miniz/libyaml 预算内未触发；pugixml 受 Windows 工具链链接限制）——见案例清单 §5。
- 真实 LLM 调用已发生（deepseek，本机 .env 配置，tokens 21254），仅针对本地授权教学目标 c119_strcpy；未执行任何公网/第三方目标。
- 本机 fuzz 仅编译运行授权开源目标（cJSON/miniz/yajl/libyaml 快照在仓库内，pugixml 未跑）与本地教学目标；未执行未知程序、未自动扫描互联网。
- Git 未提交；工作区既有未提交改动全部保留未动。
