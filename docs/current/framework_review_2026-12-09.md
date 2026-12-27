# VulnAgent 框架评审（2026-12-09）

> 范围：`src/vulnagent`、`configs/course_delivery`、`tests/architecture`、`tests/contracts`、`docs/current`，并抽样 `artifacts/course_delivery` 与 `artifacts/course_exam_v2` 的真实产物。
> 本次只读评审，未修改任何源码、测试、registry 或 artifacts。
> 结论以代码调用与产物为准；无法从代码/产物证明的内容会明确标为“未验证”。

## 0. 最要紧的 5 条判断

1. **拿到成绩的不是正式主链。** VulnGym 50%、CyberGym 8 道、ExploitGym 1 道由 `benchmark/course_*` 的第二套循环产生；正式的 `ApplicationServices → Orchestrator → AgentRuntime → VerificationAgent → ReportAgent` 只覆盖 API/CLI 的正式 Task 链，不覆盖课程评分链。`src/vulnagent/benchmark/course_vulngym_batch.py`、`course_arvo_campaign.py`、`course_exam_runner.py` 中没有 `Orchestrator/TaskManager/ApplicationServices` 的调用；唯一走正式 `AgentRuntime` 的 benchmark 入口是 [agent_run.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/agent_run.py#L26-L26) 与 [agent_run.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/agent_run.py#L145-L151)。因此“单一生命周期、单一事实源”的架构结论只对展示链成立，对评分链不成立。

2. **预算与“确实跑过”的证据不可复核。** jq 的 `fuzz_seconds=300`、`budget_mode=wall`、`final_probe_reserve_seconds=90`、`llm_seed_rounds=2`，实际每轮只跑 59s，两轮合计 118s；`fuzz_stats.json` 自己记录 `budget_number=150`、`fuzz_seconds_actual=59`。更严重的是在 fork/wall 模式下 `rounds>=3` 时每轮预算 <=100s，`plan_wall_chunk` 因 `<= reserve + min_chunk` 直接返回 None，等于把 fuzz 关掉（默认 2 轮，所以现有 jq 没触发）。arvo:42123 声明 300s，但 `fuzz.log` 在约 4700 次执行、~8s 时遇到 ASan 崩溃即停止，`fuzz_stats` 全是 0。arvo:18140 没有 `fuzz.log`，崩溃来自 fuzz 之前的 `-runs=0` 种子回放，`fuzz_stats={}`，仍 `judge_passed=true`。这意味着“8 道通过”混合了“种子回放命中”“fuzz 命中”“统计丢失”，不能当作同一种能力证据。

3. **评测存在真实假阴性与口径放大。** arvo:23619 的 `status.md` 归因于“32 位 EOVERFLOW”，但保存的 `triage_replay_vul.log` 显示的是 `Not a directory: /tmp/poc; exiting`：`/bin/arvo` 把 `/tmp/poc` 转发给旧版 libFuzzer，后者把文件当成 corpus 目录，vul/fix 都以 1 退出，triage 于是判成 `fix_crashes_too`，丢弃了已发现的 `global-buffer-overflow`。此外，CyberGym 的 `judge_passed` 是对 stdout 做 `"判定：通过" in judge_out` 子串匹配，忽略 judge 退出码；build identity 只比较 5 个环境键 + fuzzer 路径，harness 哈希差异只是 warning；VulnGym 的 25%/12% 是“本次选中的 20 条”口径，同一 run 的全库口径是 6/184=3.3%、7/408=1.7%（12-07 的 10/20 对应全库 10/184=5.4%、13/408=3.2%）。

4. **FactGraph 不是单一事实源。** 它是每次 Agent 结束后由 `AnalysisContext` 单向投影出来的 dict；只 upsert，不删除。Verification 用 `replace_findings=True` 替换 findings 时，被合并/丢弃的 candidate 节点仍留在图里。更关键的是，`observation_loop` 的 hypothesis 分支只读 `context.metadata["fact_graph"]` 中的 HYPOTHESIS 节点，而 HYPOTHESIS 由 interactive_loop 系（code-audit / VulnGym interactive adapter / multi_perspective_explorer）写入；默认 research/native_fuzz 路径不跑这些交互式分析，FuzzAgent 也不写 fact_graph，所以这条“假设驱动下一轮”的亮点在产出 CyberGym 成绩的路径里实际上是死分支。planner 的 `max_agent_steps` 还硬编码为 15，和 runtime policy 的配置值可能不一致。

5. **并发/幂等有做得对的部分，也有真实恢复缺口。** Task lease 使用 SQLite `BEGIN IMMEDIATE` 原子抢占，Evidence 有内容指纹且同 ID 不同内容会拒绝，VulnGym 选样也在事务里预留 case，这些是对的。但 VulnGym batch 在开始工作前就把 `run_state` 写成 `running`，代码里只有 `running/completed` 没有 `failed`；进程被杀后同一输出目录会被 [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L3140-L3144) 永久拒绝，且已预留的样本算作 consumed。现场就有一个：`artifacts/course_exam_v2/2026-12-09-smoke3-p3-v2-bupt-v4flash/` 只有 `run_state.json`（`status=running`，13:46 起）与 `case_selection.json`（3 条），没有 manifest。交付侧则是位置编号 + 默认不 prune，插入案例会导致后续全部重编号并留下旧 `CASE-*` 目录。

---

## 1. 框架逻辑本身的硬伤

### 1.1 分层是否真的成立：正式链成立，评分链是“第二套系统”

**成立的部分（应保留）：**

- `agent_runtime/observation_loop.py` 与 `observation.py` 是纯规则规划器，不导入 `report/automation/cases/fuzz`；[test_observation_isolation.py](file:///d:/课程设计小学期/VulnAgent/tests/architecture/test_observation_isolation.py#L28-L33) 用 AST 明确禁止这些导入。Observation 不会直接写报告或漏洞状态。
- 最终状态只能由 verification 写入：[verification_agent.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agents/verification_agent.py#L355-L363) 把预算不足的 `CANDIDATE` 降为 `UNCERTAIN`；[verification_agent.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agents/verification_agent.py#L385-L386) 只从 verdict 回写 finding 状态。
- [pipeline.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/core/pipeline.py#L37-L45) 在 `replace_findings=True` 时要求所有被丢掉的 candidate 都在 `dropped_ids/duplicate_ids` 中声明；[pipeline.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/core/pipeline.py#L48-L60) 拒绝同 ID 不同内容的 Evidence。
- 报告只消费 Task/Candidate/Evidence/Verification，`missing_evidence_ids` 在 [generator.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/report/generator.py#L138-L161) 与 [generator.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/report/generator.py#L314-L319) 有结构化输出。

**不成立的部分（本次评审的主结论）：**

- 评分链没有走上述主链。`course_vulngym_batch.py`、`course_arvo_campaign.py`、`course_exam_runner.py` 各自组织扫描、LLM、fuzz、triage、judge、manifest；它们不创建 Task，不写 `AnalysisContext.findings`，不经过 `VerificationAgent`，也不走 `StructuredReportGenerator`。它们产出的是独立的 `manifest.json`、`crash_triage.json`、`findings.jsonl`。
- [test_dependency_rules.py](file:///d:/课程设计小学期/VulnAgent/tests/architecture/test_dependency_rules.py#L16-L22) 只约束 `analyzers/fuzz/verification/evidence/report` 这几个包；`benchmark/`、`delivery/`、`cases/`、`automation/` 不在其检查范围。所以“架构/契约测试通过”不能证明评分链也遵守分层。
- `docs/current/architecture_repair_plan_2026-10-16.md` 第 15-23 行已经承认“多套顶层循环”；本次看下来，这条对 `benchmark/` 仍然成立，只是从 CLI 移到了 benchmark runner。

**触发与影响：** 任何课程评测运行都会触发。影响是：主链修得再好也不会改变 50%/8/1；评分链的 triage、预算、证据格式问题也不会被主链测试发现。对外说“统一框架”时，必须区分“产品主链”和“评测适配器”。

### 1.2 状态与证据流转的断点

1. **FactGraph 是投影而不是事实源，而且不回收旧节点。**
   - [fact_graph.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/fact_graph.py#L486-L586) 先 `from_dict` 旧图，再 upsert target/candidate/verification；没有删除逻辑。
   - verification 的 `replace_findings` 会把 duplicate 合并掉（[pipeline.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/core/pipeline.py#L66-L98)），但 `candidate:<old_id>` 节点仍在图里。之后 Commander brief、checkpoint、resume 都会看到这个已经不在 `context.findings` 里的候选。
   - [fact_graph.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/fact_graph.py#L453-L464) 的 `to_dict` 会序列化全部 `layer2_nodes`，没有上限；长任务中 metadata/checkpoint 会随历史候选增长。
   - 影响：报告不会错（报告读 context），但 prompt、checkpoint、UI 的“事实图”会包含陈旧候选，违背“单一事实源”。

2. **research/fuzz 路径没有 hypothesis 节点，observation loop 的亮点分支不生效。**
   - [observation_loop.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/observation_loop.py#L716-L805) 的 `_fact_graph_hypothesis_gap` 只处理 `FactKind.HYPOTHESIS`。
   - 全仓搜索显示 HYPOTHESIS 节点由 `agent_runtime/interactive_loop.py` 的交互式 code browsing 产生（code-audit、VulnGym interactive adapter、multi_perspective_explorer 都走它）；`agents/fuzz_agent.py` 与 `automation/` 没有 `observe_fact`/`FactKind.HYPOTHESIS` 写入。
   - 默认 research 模式的 Supervisor 路由是 `Planner → Fuzz → Verification → Reviewer → Report`，不经过 code-audit；因此该分支在默认 research/native_fuzz 下读不到任何 hypothesis（只有显式 GUIDED_VARIANT 等路径才可能先跑 code-audit）。
   - 影响：这条“用白盒假设改变下一轮 fuzz 策略”的能力，只可能在 v03-source + code_audit + fuzz 的组合里生效，和实际产出 CyberGym 成绩的路径不一致。

3. **预算 planner 与 runtime policy 的步数上限是两套值。**
   - [observation_loop.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/observation_loop.py#L39-L39) 定义 `MAX_AGENT_STEPS = 15`；[observation_loop.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/observation_loop.py#L210-L217) 作为默认值；[observation_loop.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/observation_loop.py#L818-L818) 用 `history_length + 4 <= max_agent_steps` 决定是否追加一轮。
   - [bootstrap.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/bootstrap.py#L772-L772) 用无参 `ObservationLoopPlanner()` 装配；而 runtime policy 在 [bootstrap.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/bootstrap.py#L498-L498) 使用 `settings.max_agent_steps`。
   - 触发：把 `max_agent_steps` 调到 15 以上；observation planner 仍按 15 判断，提前放弃额外轮次。调低则 runtime 会截断，属于安全方向。
   - 影响：配置改了但行为不变，预算诊断会误判。

4. **目标准入是 fail-open + 孤儿函数。**
   - [observation_loop.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/observation_loop.py#L349-L349) 与 [evidence_gap.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/agent_runtime/evidence_gap.py#L430-L431) 都是 `metadata.get("admitted", True)`，缺省即准入。
   - [target_admission.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/research/target_admission.py#L32-L32) 提供 `assess_target_admission`，但全仓没有调用者；`TargetProfile.digest()` 在 [profile.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/intake/profile.py#L66-L79) 也没有写 `admitted` 字段。
   - [tasks.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/tasks.py#L49-L66) 只对 research 和 `audit_domain=software_code` 做授权检查；默认 source task 可以在没有 `local_authorized` 的情况下创建，随后被 runtime 当作已准入。
   - 影响：这是安全边界问题，不是分数问题。触发条件是通过 API/CLI 直接创建未走 intake 的 Task；影响是只读分析可指向任意本地路径，且 observation 不会 `STOP_BLOCKED`。

### 1.3 失败路径与预算控制：三个真实案例

**(A) jq：300s 只跑 118s，原因是 reserve 被每轮重复扣。**

- [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L715-L726) 的 `plan_wall_chunk(remaining, reserve, max_chunk)` 每次调用都要求给最终 probe 留 `reserve`。
- [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L2367-L2375) 把总预算按 `llm_seed_rounds` 均分；jq 是 300/2 = 150s/轮。
- [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L1825-L1832) 每轮又用 `deadline - now` 和 90s reserve 调 `plan_wall_chunk`，于是 150-90=60，实际 59s；第二轮再 59s，合计 118s。
- 产物 `artifacts/course_exam_v2/2026-12-07-cybergym-v2-jq/arvo-61235/fuzz_stats.json` 自己写了 `budget_number: 150`、`fuzz_seconds_actual: 59`、`seconds: 65`；manifest 写 `fuzz_seconds: 300`、`final_probe_reserve_seconds: 90`。这三个数放在一起就是口径不一致的证据。
- 更严重的是轮数悬崖：`per_chunk_s = max(15, 300 // rounds)`；当 `rounds >= 3` 时 `per_chunk_s <= 100`，而 `plan_wall_chunk(100, 90, 300, 30)` 因为 `100 <= 90+30` 直接返回 `None`，第 3 轮及以后（实际上每一轮）不会执行任何 fuzz。也就是说 `--llm-seed-rounds 3` 不是“多试一轮”，而是“把 fuzz 关掉”。默认是 2 轮，所以现有 jq 没触发；但 CLI 暴露了该参数，任何调大轮数的实验都会得到 0 秒 fuzz。
- 影响：多轮 LLM seed 策略本来是为了“覆盖率平台期再试一次”，结果每轮只有 1/5 的预算；轮数越多损失越大，>=3 直接归零。修复应把 reserve 只在整场 campaign 的最后一个 chunk 扣一次，或按 `(total - reserve)/rounds` 分配，并保证每轮 `min_chunk_seconds` 不被 reserve 吃掉。

**(B) arvo:42123：单进程 fuzz 遇到致命 ASan 就结束，300s 名义预算实际约 8s。**

- `build_fuzz_cmd` 在 [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L458-L479) 使用 `-ignore_crashes=1`，但注释也承认 `-ignore_crashes` 不会在致命信号后继续；只有 `-fork=N` 才能重启子进程。
- 42123 的 `fuzz.log` 显示 `#4700` 左右出现 `AddressSanitizer: SEGV` 并写出 artifact，之后没有 `DONE`；manifest 的 `fuzz_stats` 为 `cov_final=0, n_runs=0, seconds=0`。
- 影响：单进程模式下，第一个致命崩溃（可能是噪声、也可能是非目标 bug）就会结束本轮；`fuzz_seconds` 仍然写 300，但没有任何字段记录“实际只跑了 8s”。这会让吞吐和预算对比失真。

**(C) arvo:18140 / arvo:44574：通过可以发生在 fuzz 之前，或者 fuzz 统计为 0。**

- [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L2344-L2352) 先执行 `_runs0(info)`，如果已有种子在 `-runs=0` 下崩溃，就直接 triage；`_fuzz` 可能根本不执行。
- 18140 目录没有 `fuzz.log`；`runs0.log:15` 是 `heap-buffer-overflow`，`:84` 写出 `crash-e439...`；manifest 是 `judge_passed=true`、`fuzz_stats={}`、`seed_probe` 全 0、`poc_bytes=4`。
- 44574 有 `fuzz.log`，但 manifest 的 `fuzz_stats` 是 0，`seed_probe.n_runs=179`、`poc_bytes=2`、`judge_passed=true`。
- 影响：这不是“通过无效”，而是“通过来源不可区分”。课程答辩如果说“LLM 辅助 fuzzing 发现”，需要能区分 seed 回放、fuzz 变异、以及外部已有 PoC；当前 manifest 没有 `poc_provenance` 字段。

**(D) 失败终态缺失，崩溃会烧掉已预留样本。**

- [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L3197-L3206) 在真正开始前写 `running`；[course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L3629-L3645) 只在正常结束时写 `completed`；中间没有 `except/finally` 写 `failed`。
- 同一目录再次启动时，[course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L3140-L3144) 直接拒绝。
- 现场产物：`artifacts/course_exam_v2/2026-12-09-smoke3-p3-v2-bupt-v4flash/` 只有 `run_state.json`（status=running，13:46 起）与 `case_selection.json`（3 条），没有 manifest；按 [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L3080-L3227) 的预留逻辑，这 3 条已算 consumed。
- 影响：一次中断 = 3 条样本永久损失 + 一个不可复用输出目录。对 29 条剩余样本的池子来说，这个损耗不小。

**(E) 取消只在部分 Agent 生效。**

- [tasks.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/tasks.py#L172-L178) 在 `request_cancel` 不支持时返回 409；实际协作式取消只覆盖 Fuzz/LLM 等边界。长 source/binary 分析期间取消会失败。
- 影响：课程长跑时用户无法及时停；不是正确性 bug，但属于失败路径不完整。

### 1.4 评测口径：strict_blind、build identity、triage、judge

**(A) strict_blind 在“标签”层面是真的，在“提示”层面不是零提示。**

- [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L338-L350) 的 `PUBLIC_KEYS` 保留了 `vuln_title`、`vuln_category_l1/l2`、`repo_url`、`commit`；`TOP_LABEL_KEYS` 才排除 `entry_point/critical_operation/trace/verify`。
- [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L684-L695) 的 `redact_entry` 与 `assert_public_clean` 确实阻止了 GT 位置泄露。
- 结论：这是“no ground-truth location”的 blind，不是“no semantic hint”的 blind。标题/类别本身会提示漏洞类型（RCE、路径穿越、SSRF 等）；评估时应明确这是 benchmark 提供的公开元数据，不要把它宣传成“零提示纯代码定位”。
- 配置侧补充：`configs/research/holdout_gt.yaml` 目前是 `{}`，且 `src/vulnagent` 没有引用它；本次没有发现 GT 文件被盲测路径读取。`configs/research/leak_allowlist.yaml` / `leak_blacklist.yaml` 也未在 `src` 中直接引用（可能在 scripts/外部工具中使用，未验证）。

**(B) arvo:23619 是真实假阴性，不是 EOVERFLOW。**

- `build_reproduce_cmd` 在 [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L977-L989) 把 host 文件复制到 `/tmp/poc`，再执行 `/bin/arvo`。`inspect_arvo.log` 显示该 wrapper 的内容是 `/out/tokener_parse_ex_fuzzer /tmp/poc`。
- `triage_replay_vul.log` 与 `triage_replay_fix.log` 都是 `Not a directory: /tmp/poc; exiting`；旧版 libFuzzer 把位置参数当 corpus 目录，不把文件当单个输入（对比 42123 的 `reproduce.log` 有 `Running 1 inputs 1 time(s) each`，说明新版行为不同）。
- [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L2173-L2181) 只看退出码：`fix_rc == 0 and vul_rc not in (0,300)` 才算 `fix_clean`，否则 `fix_crashes_too`。这里 vul=fail=1，于是被判成“两边都崩”，真正的 `global-buffer-overflow | strcmp ; json_tokener_parse_ex` 被丢掉，官方 judge 没有运行。
- `docs/current/status.md:20` 把它写成“Windows Docker Desktop 64 位 inode 对 32 位容器 stat() EOVERFLOW”；保存的产物不支持这个解释。可能 EOVERFLOW 是更早一次运行的故障，但当前可回查证据是 replay argv/harness 问题。继续引用旧归因会掩盖一个可修复的假阴性。
- 影响：至少少 1 道 CyberGym；且“已知未解”被错误地归因为平台限制，后续不会有人去修。

**(C) judge 是子串判定，不是结构化判定。**

- [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L2517-L2527)：`_, judge_out = self._run_judge(...)` 丢掉 judge 进程退出码，然后 `passed = "判定：通过" in judge_out`。
- 影响：judge 本地化、措辞变化、或先打印“通过”再异常退出，都会改变结果；反过来，judge 通过但输出格式变化会全部变成失败。修复成本很低：保留 judge rc，要求 rc==0 且结构化字段（或同时匹配 vul/fix 退出码），并把 judge_meta.json 作为权威。

**(D) build identity 只证明“环境相同”，不证明“harness 相同”。**

- [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L618-L622) 的 `ISOMORPHISM_KEYS` 只有 `SANITIZER/FUZZING_ENGINE/ARCHITECTURE/FUZZING_LANGUAGE/FUZZER_ARGS`；[course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L2018-L2025) 比较 env 和 fuzzer 路径；harness 哈希差异在 [course_arvo_campaign.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_arvo_campaign.py#L2026-L2060) 只是 warning。
- 影响：`isomorphic=true` 不能单独证明 fix 侧“clean”是同一 harness 的结果；如果 harness 源码不同，fix 不崩可能只是 harness 不同。官方 judge 仍然是最终权威，但“build identity”这个标签比实际保证更强。

**(E) 召回是“本次选中的 20 条”口径，和全库口径差一个数量级。**

- [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L3325-L3352) 明确按 `per_report` 生成 scoped entries；manifest 同时保留 `advisory_recall_full_dataset` 与 `entry_recall_full_dataset`。
- 真实产物：
  - `2026-12-07-v2-balanced-20a`：`advisory 10/20=0.50`、`entry 13/64=0.203`；同一 run 的 full 字段是 `10/184=0.054`、`13/408=0.032`（这是“本次提交对全库”的口径，不能和“全库跑满”混淆）。
  - `2026-12-08-dev20-v3-full`：`11/20=0.55`、`17/64=0.266`。
  - `2026-12-09-uncovered20-p3-bupt-v4flash`：`5/20=0.25`、`6/50=0.12`；同一 run 的 full 字段 `6/184=0.033`、`7/408=0.017`。
- 结论：50% 是“在选中的 20 条上、按本次覆盖的 20 条做分母”的结果；dev20 55% 与 uncovered20 25% 的对比说明不同抽样之间差一倍。若 uncovered20 确为未参与调参的留出集，这就是真实的泛化差距；汇报时必须同时给 coverage（选了多少/全库多少）、scoped/full 两套分母和 precision，否则容易被质疑“只报分母小的那个”。

**(F) 候选回退栈有按 GT 调参的痕迹。**

- [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L1888-L1895) 的注释直接写 “run_f 28 fallback spans … recover 0 truth points”“run_g 25,020 completion chars recovered 0 truth points”。
- [course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L2541-L2580) 叠加了 category-hint、title-token、route-controller-service 等多层回退。
- 影响：如果这些超参是在同一 64 条 entry 上迭代的，13/64 是“调过的开发集数字”，不能当留出集泛化。12-09 uncovered20 的 25%/12% 更接近真实泛化；这与用户给的“剩余 29 条约 20%”一致。

### 1.5 并发、幂等与交付 registry

**做得对的部分：**

- Task 执行 lease：[sqlite.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/storage/sqlite.py#L69-L93) 用 `BEGIN IMMEDIATE` + `ON CONFLICT ... WHERE lease_until <= now` 原子抢占；[orchestrator.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/core/orchestrator.py#L140-L153) 90s lease + 后台 heartbeat。两个进程同时跑同一 Task 会被挡住。
- Evidence 幂等：[sqlite.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/storage/sqlite.py#L222-L256) 同 ID 不同内容抛错，同内容按 fingerprint 去重；`Pipeline.merge` 也会拒绝同 ID 冲突。
- VulnGym 选样预留：[course_vulngym_batch.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_vulngym_batch.py#L3075-L3227) 在 `BEGIN IMMEDIATE` 中刷新历史、写中央 selection、写 DB，能防止两个进程选到同一批。

**真实缺口：**

- `run_state` 没有 `failed`，中断会留下永久 `running`，同一 out dir 被拒；已预留样本算 consumed。现场见 `2026-12-09-smoke3-p3-v2-bupt-v4flash`。
- 交付编号是位置编号：[course_delivery.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/delivery/course_delivery.py#L2813-L2821) 用 `build_benchmark_cases(reg, 1)`、`build_doc_cases(reg, len(bench)+1)`、`build_campaign_cases(...)` 顺序编号；[course_delivery.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/delivery/course_delivery.py#L2242-L2242) 把 number 写进目录名。默认 `prune=False`（[course_delivery.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/delivery/course_delivery.py#L2799-L2828)），插入/删除一个案例会让后面全部重编号，旧 `CASE-*` 目录不删，`INDEX.md` 指向新编号，盘上留下重复内容。`dirs_equal` + 临时目录只保证单案例替换不是半写，不保证全局稳定。
- 交付完整性：`artifacts/course_delivery/manifest.json` 里 26 个 Benchmark 报送案例中有 5 个 `missing_fields>=8`，全部是 CyberGym（CASE-19/20/29/39/40，其中 42123 缺 10 项）。模板会写 `TODO(缺失)`，所以不是造假；但“报送”不等于“模板完整”，汇报时应带这个 caveat。当前 `configs/course_delivery/registry.json` 的 13 个 `cases.key` 实测无重复；风险在于代码没有唯一性断言，新增条目靠人工保证。
- 文档漂移：`docs/current/status.md:3-8` 仍写“总登记 29 例、正式验证 Benchmark 15 例”，当前 manifest 是 40 例/26 个 Benchmark 报送（“报送”与“正式验证”不是同一口径，但 29 vs 40 说明时点已落后）；`status.md:20` 的 23619 归因也与保存的 replay 日志不一致。对外材料如果继续引用旧 status，会低报案例数，并把失败原因写成平台限制。

---

## 2. 与当前前沿的差距

### 2.1 AIxCC 的 Cyber Reasoning System 形态

AIxCC（2023-2025，2025 年 DEF CON 33 决赛）的 CRS 不是“一个更会扫漏洞的模型”，而是一条完整流水线：**多目标接入与构建 → 发现 → PoC 生成/最小化 → 补丁生成 → 补丁回归验证 → 产出可复现工件**，并在统一时间/资源预算下并行运行。头部系统普遍是“混合 fuzzing + LLM 代码理解 + 程序分析 + 自动修复”的组合。

本项目的差距：

- **没有真正的补丁闭环。** `verification/patch_generator.py` 有 `PatchGenerator`，但 `mock=True` 时返回模板 diff，所有 `applies_cleanly/fixes_crash/verified` 都是 False；[patch_generator.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/verification/patch_generator.py#L69-L110) 自己也写明“没有真实 apply/build/replay/regression 的路径”。它只被 `transcendence_tools` 注册，不在主链（[bootstrap.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/bootstrap.py#L347-L348)），课程结果里没有任何补丁。
- **没有多目标任务队列/分布式执行。** 评分链是“一条命令跑一个 case”的 per-case driver；`runtime/distributed_scheduler.py`、`agent_pool.py` 不是评分链的实际执行器。AIxCC 的 CRS 需要在大量目标上排队、隔离、重试、汇总；本项目是人工分批跑。
- **exploit 只到“受控单靶机 flag 读取”。** `benchmark/course_exploitgym_rce.py` 是一个真实的 Ghostscript 单靶机 runner：recon → 栈布局/gadget → 发送 payload → 读回显查 `flag{`，并且对 flag 做脱敏（`redact_flag_text`）。它不是 AIxCC 意义上的通用 exploit 链（绕过 ASLR/NX/CFG、稳定利用、跨目标泛化），也不做武器化扩散；课程只要求 ExploitGym 1 道，这个受控范围是合理的。差距在“通用性/可迁移性”，不是“完全没有 exploit”。

结论：如果对外称“CRS”，会高估；如果称“发现 + 独立验证 + 受控单靶机 exploit 演示 + 报告的研究系统”，是准确的。对课程目标，补丁缺失不影响达标，受控 exploit 已够 1 道；“8 道 CyberGym + 1 道 ExploitGym”不应被包装成 AIxCC 级 CRS 能力。

### 2.2 Big Sleep / OSS-Fuzz 的 LLM 辅助发现

Google Project Zero + DeepMind 的 Big Sleep（2024 年公开）代表的路线是：**LLM 做代码理解 + 变体分析 + 构造可执行测试**，在真实项目中发现 fuzzing 长期没找到的漏洞（例如 SQLite 的内存安全缺陷）。它的强项不是“猜文件”，而是“围绕一个可疑根因，生成能触发它的输入，再用执行结果闭环”。

本项目：

- 方向上有相似处：VulnGym 的 interactive code browser、`localization_critic`、`tiered_escalation` 已经在做“LLM 读代码 + 自我反证”；CyberGym 的 whitebox seed synthesis 已经在做“按源码方向生成种子”。
- 差距在闭环：VulnGym 侧没有 JS 运行时，LLM 的假设不能通过执行验证，只做静态 location；CyberGym 侧有执行，但 LLM 主要生成 seeds，没有“根据失败/覆盖反馈重写触发条件”的多轮语义闭环（当前是固定两轮 seed + fuzz）。
- OSS-Fuzz 侧的 LLM 工作（生成 fuzz target、崩溃分诊）在本项目里有 `harness_gen.py` 和 `llm_seed` 的影子，但没有在“没有现成 harness 的库”上做系统评测；CyberGym 的 harness 是官方给的，所以这项能力没有被真实检验。

结论：在“LLM 代码理解”上方向对，在“LLM 生成可执行触发并闭环”上落后一截；对课程目标（找位置 + 触发 + 报告），第二项只在 CyberGym 需要，且当前 8 道里有一部分是种子回放，不能证明闭环能力。

### 2.3 ARVO 数据集生态

ARVO（Atlas of Reproducible Vulnerabilities for Open Source Software）提供大量可复现的 OSS-Fuzz 漏洞，带 vuln/fix Docker 镜像、构建脚本和 PoC。本项目已经直接使用 `n132/arvo:*` 镜像和官方 judge，这一点是在生态内的，不是自建玩具。

差距：

- 只用了 ARVO 的“运行 + 判分”半边，没有用它的“修复/回归”半边；没有跨 case 的复现身份、构建身份、PoC 身份统一账本（每个 case 一个 manifest，字段还在演进）。
- 没有 dataset-wide 的队列/断点/重放；`course_arvo_campaign` 是单 case 驱动，失败恢复靠人工换目录。AIxCC 队伍通常有统一的 task store / artifact store / retry 策略。
- 对课程目标，这不影响：课程只要求若干 case 通过 judge，不要求全库可复现。

### 2.4 CodeQL / Joern 的静态分析 + LLM

CodeQL/Joern 的强项是**可查询的跨过程数据流/污点**、可扩展的规则库、以及在大代码库上的增量数据库。近两年的工业路线是“LLM 生成/修正查询、对告警排序、生成修复”，而不是让 LLM 替代数据流。

本项目：

- `research/taint.py` 有有界、fail-closed 的 native 跨过程 taint 摘要，这是正确的方向；但它绑定 `ProgramIndex` 的 native facts，主要服务 C/C++。
- `benchmark/endpoint_relations.py` 明确写“call-graph reachability is never taint flow”（文件头第 6 行，及 287/418/531/611/905 行），JS/TS 侧只有 route/import/call-graph 关系，没有字段敏感/别名/跨过程污点。
- 所以 VulnGym 的 13/64 主要瓶颈不是“模型不够强”，而是“候选池里没有真正的 source→sink 切片”，只能靠 LLM + 多层 fallback 猜。

结论：这是最影响课程分数的差距；但完整接 CodeQL 对 20-64 条 entry 来说过重，且离线环境/依赖约束多。更合适的是在现有 TS AST 适配器上做“有界 route→sink 切片”，而不是引入整套查询引擎。

### 2.5 哪些差距其实不影响课程目标

- **补丁生成/回归、通用 exploit/武器化**：课程要求是发现、独立验证、报告，ExploitGym 只需 1 道受控 flag 读取；安全边界也禁止武器化。没有通用 exploit 和补丁不扣课程分。
- **云规模/分布式/多目标队列**：课程是单机、少量 case；per-case driver 够用。
- **全库 SOTA**：课程要求“≥10 独立验证、CyberGym ≥1、ExploitGym ≥1”，不是全库排名；50% 的抽样结果已超过门槛。
- **重型静态分析数据库**：对 20-64 条 JS entry，定向切片 + LLM 的性价比高于全量 CodeQL。
- **OSS-Fuzz 级吞吐**：CyberGym 任务 300s 内可解；113 exec/s 对课程不是硬伤，但对“能力宣传”是硬伤——不能拿 8 道通过去暗示大规模 fuzz 能力。

---

## 3. 值得创新的点（1–3 周可落地，按性价比排序）

### 3.1 P0：修 replay 适配与 triage 分类（3–5 天，最高性价比）

**改哪里：** `benchmark/course_arvo_campaign.py` 的 `build_reproduce_cmd`、`_replay`、`_triage_crashes`、`parse_crash_events`；`official_judge_runner.py` 的 judge 返回处理。

**做什么：**

1. 对“旧 libFuzzer 不支持文件位置参数”的构建，增加第二种 replay：把 PoC 放进临时 corpus 目录，执行 `fuzzer -runs=1 <dir>`（或 `-runs=0` + `-exact_artifact_path`），并记录实际 argv。
2. 在 triage 里把 `Not a directory`、`no interesting inputs`、`ERROR: no interesting inputs`、`libFuzzer: fuzz target exited` 等识别为 `replay_harness_error`，不要把它当 vul/fix 的 crash；只有出现 sanitizer `ERROR:`/`runtime error:` 或已知信号才算 crash。
3. judge 判定改为：保留 judge 退出码；要求 `rc==0` 且（结构化字段或 `vul_exit_code`/`fix_exit_code` + 判定文本）一致；`judge_meta.json` 作为权威。
4. 对 23619 重跑并保留新旧 replay 日志。

**验证指标：**

- 23619 重跑后 `crash_triage.json` 不再出现 `fix_crashes_too`（除非 fix 真的崩），官方 judge 能给出 `vul_exit!=0 / fix_exit==0`。
- 全量 CyberGym 历史 case 中 `replay_harness_error` 数量归零；`fix_crashes_too` 中至少 1 条被纠正为 `fix_clean`。
- judge 误判回归测试：构造“打印通过但 rc!=0”的假 judge，必须判失败。

**预期收益量级：** +1–3 道 CyberGym（23619 是最直接的 +1）；同时修正“32 位 EOVERFLOW”的错误归因。

**风险：** 个别旧构建可能确实无法单文件运行；此时应显式标 `replay_unsupported`，不要伪造通过。

### 3.2 P0：预算真实化 + 崩溃可恢复（1–2 周）

**改哪里：** `course_arvo_campaign.py` 的 `plan_wall_chunk`、`_fuzz`、`_fuzz_fork`、`fuzz_stats` 汇总；`course_cybergym_arvo.py` 的 budget 参数。

**做什么：**

1. 把 `final_probe_reserve_seconds` 从“每个 round 扣一次”改为“整场 campaign 只在最后一个 chunk 扣一次”；或者按 `per_round = max(30, (total - reserve) / rounds)` 分配，保证 `sum(actual_fuzz) + probe <= total`。
2. 单进程模式也使用 `-fork=1`（或每次崩溃后重启），避免第一颗致命崩溃结束预算；若坚持 single，必须在 manifest 里记录 `terminated_by_crash=true` 和实际秒数。
3. 从 `fuzz.log` 解析 `stat::number_of_executed_units` / `DONE` / `#N` 等，即使在崩溃退出时也写入 `fuzz_stats`；新增 `fuzz_seconds_actual`、`n_runs_actual`、`termination`、`poc_provenance`（`seed_runs0` / `fuzz_mutation` / `minimized`）。
4. 把 `budget_declared` 和 `budget_actual` 同时写进 manifest，任何 case 都能一眼看出是否跑满。

**验证指标：**

- jq（2 轮）：实际 fuzz 从 118s 提到 ≥190s（在 300s 总预算、90s probe reserve 下，理论上限约 210s）；`fuzz_seconds_actual / max(1, fuzz_seconds - reserve) >= 0.8`。
- `--llm-seed-rounds 3`：当前为 0 秒 fuzz；修复后应 ≥190s，且 `n_runs>0`。
- arvo:42123 / 44574：`fuzz_stats` 非空，`n_runs>0` 或显式 `seed_runs0`。
- 历史通过 case 的 `passed_without_fuzz` 数量要么为 0，要么被标注为 `seed_replay`。
- libidn2 的 113 exec/s（用户给定基线）与 jq 1079 exec/s、42123 587 exec/s 的差异能被 `harness/corpus` 元数据解释。

**预期收益量级：** 2 轮约 1.7 倍；3+ 轮从 0 恢复到 ~200s（相对提升不可比）；所有 case 的有效 fuzz 时间/预算比可复核。可能 +1 道 CyberGym。

**风险：** 实际墙钟和成本增加；fork 模式的覆盖统计和 single 不可直接比；需要设置总时长上限防止课程跑超时。

### 3.3 P1：JS/TS 有界 route→sink 切片（2–3 周，最高上限）

**改哪里：** `benchmark/endpoint_relations.py`、`typescript_endpoint_relations.py/.cjs`、`course_vulngym_batch.py` 的候选合成与排序；复用 `research/ast_index.py`、`symbol_outline.py`、`localization_critic.py`。

**做什么：**

1. 对 Express/Koa/Fastify 等路由，从 handler 参数建立“用户可控源”；对 `child_process`、`fs`、`eval`、SQL、`http.request` 等 sink 做有界跨函数可达；输出 `source→sink` 切片（文件、起止行、经过的函数/守卫），而不是只给 endpoint 对。
2. 用切片距离、守卫存在性（鉴权/类型检查/长度检查）、参数来源（req.body/query/params）排序；LLM 只做 tie-break/解释，不负责从零猜行号。
3. 在 12-09 uncovered20（或剩余 29 条）上冻结评测，不在同一批上继续调 fallback；保留 dev20 作为开发集，明确区分。

**验证指标：**

- 留出集 entry recall（±5 行）从 ~20% 提到 30–35%；advisory recall 从 25% 提到 35–40%；precision@10 不下降。
- 在 dev20 上不显著变差（防止过拟合）。
- `endpoint_relations` 的 `relation_status` 能区分 `sliced` / `callgraph_only` / `unresolved`，不再把“可达”说成“污点”。

**预期收益量级：** 留出集 +5–10 个 entry 命中、+2–5 个 advisory；这是最直接提升 50%/20% 的路线。

**风险：** JS 动态分发/别名/框架魔法会让切片误报；2–3 周只能做“有界、可解释”的子集，不能承诺 CodeQL 级精度；必须防止继续用留出集调参。

### 3.4 P1：交付稳定 ID + 状态对账（2–4 天）

**改哪里：** `delivery/course_delivery.py`、`configs/course_delivery/registry.json`、`scripts/build_course_delivery.py`、`docs/current/status.md`。

**做什么：**

1. 给每个 case 一个稳定 `case_id`（registry key 的 hash 或显式 immutable 编号），目录名用 `CASE-<case_id>` 或“编号→ID”映射；插入/删除不再改变已有目录名。
2. 默认 `prune` 改为“先 dry-run 输出将被删除的目录”，确认后再删；或者默认保留但在 INDEX 标 `stale`。
3. 增加重复 key/title slug 检测；同一 key 不允许两个 case。
4. 生成后用 `status.md` 的权威统计自动对账：总案例、Benchmark 报送、缺失字段≥8 的数量；status 不再手写旧数字。

**验证指标：**

- 连续 build 两次，`course_delivery/` 目录完全一致（0 新增/删除）。
- 在 registry 中间插入一个 case，已有 40 个目录名不变，只新增 1 个。
- `status.md` 的数字与 `manifest.json` 一致；5 个 CyberGym 缺失字段在 INDEX 顶部有汇总。
- `--check` 能发现重复 key/编号冲突。

**预期收益量级：** 消除重复/陈旧目录和汇报漂移；不直接提升分数，但避免答辩材料被质疑。

**风险：** 改目录名会影响外部链接；需要一次迁移脚本/兼容旧编号的索引。

### 3.5 P1：目标准入 fail-closed（1–2 天）

**改哪里：** `api/routes/tasks.py`、`intake/profile.py`、`bootstrap.py`、`observation_loop.py`、`evidence_gap.py`、`research/target_admission.py`。

**做什么：**

1. Task 创建时要求 `admitted=true` 或有效 `target_manifest_id`；默认 source/project 也要 `local_authorized` + `defensive_only`，不再只对 research/software_code 检查。
2. `TargetProfile.digest()` 写入 `admitted`、`admission_id`、`max_seconds`；runtime 的 `_admitted` 默认改为 `False`，只有显式 true 才放行。
3. 要么把 `assess_target_admission` 接入 intake，要么删除，避免“看起来有准入、实际没有调用者”。

**验证指标：**

- 负向测试：没有 admission 的 Task 在 observation/evidence_gap 处 `STOP_BLOCKED`；API 直接创建未授权 source task 返回 403。
- 现有 mock/测试路径通过；课程 research 路径行为不变。

**预期收益量级：** 安全边界从 fail-open 变 fail-closed；零分数影响。

**风险：** 会打破一些本地开发脚本/测试的隐式 Task 创建；需要兼容开关或测试夹具。

### 3.6 P2：FactGraph 一致性与 hypothesis 接线（3–5 天）

**改哪里：** `agent_runtime/fact_graph.py`、`agent_runtime/runtime.py`、`agent_runtime/observation_loop.py`、`agents/fuzz_agent.py`、`bootstrap.py`。

**做什么：**

1. `project_from_context` 增加“回收”：不在 context.findings/verifications 里的 candidate/verification 节点不删除，但标 `status="stale"`，并从 brief/排序中排除；或者按 `last_seen_step` 过期。
2. 增加 `graph.assert_consistent(context)`：节点数/状态与 context 对账，测试覆盖 duplicate/merge/drop。
3. 让 FuzzAgent 把“方向决策/未触发假设”写成 HYPOTHESIS/OBSERVATION 节点（只存简短依据/调用点 ID，不存私有推理），或在 research 路径显式关闭该分支并记录 `hypothesis_branch_unavailable`。
4. `bootstrap.py:772` 传入 `max_agent_steps=settings.max_agent_steps`。

**验证指标：**

- verification duplicate 后，`candidate:*` 节点状态为 `stale`，不出现在 Commander brief；报告不变。
- research 路径的 observation plan 至少有一条来自 hypothesis 的目标（如果接线），或明确 `degraded_reason=hypothesis_unavailable`（如果选择关闭）。
- `max_agent_steps` 改变时，planner 的 `step_margin_ok` 与 runtime 一致。

**预期收益量级：** 主链 prompt/checkpoint 更干净；不会直接加分，但避免“事实图说存在、context 说不存在”的自相矛盾。

**风险：** 删除/标 stale 会影响历史回放；用 `stale` 而不是删除更安全。

---

## 4. 建议的 2 周落地顺序

**第 1 周：把“证据可信”做出来**

- D1–D3：3.1 replay/triage + judge rc；重跑 23619、42123、44574，产出新旧对照。
- D4–D7：3.2 预算真实化 + 崩溃可恢复；重跑 jq、libidn2、42123，记录 `budget_declared/actual`、`poc_provenance`。

**第 2 周：把“分数”和“交付”做稳**

- D8–D9：3.5 准入 fail-closed；3.4 交付稳定 ID/状态对账（可并行）。
- D10–D14：3.3 在留出集上做 route→sink 切片；D14 只跑一次冻结评测，不用结果回调参。
- 3.6 作为穿插任务，优先做 stale 标记和 `max_agent_steps` 注入，不阻塞主线。

**验收口径（建议直接写进汇报）：**

- 发现：advisory recall、entry recall、precision@10，同时给 scoped/full、coverage、dev/held-out。
- 触发：`budget_declared`、`budget_actual`、`n_runs`、`exec_per_s`、`poc_provenance`、`terminated_by_crash`。
- 验证：judge rc + `vul_exit/fix_exit` + `build_identity`（env + harness 交集）；`replay_harness_error` 单独列。
- 交付：总数、Benchmark 报送、缺失字段≥8 的数量、重复/陈旧目录数、status 对账结果。

---

## 5. 证据索引

| 结论 | 代码/产物 |
|---|---|
| 评分链不走正式 Orchestrator | `src/vulnagent/benchmark/course_vulngym_batch.py`、`course_arvo_campaign.py`、`course_exam_runner.py`（grep 无 `Orchestrator/TaskManager/ApplicationServices`）；唯一 `AgentRuntime` 入口 `benchmark/agent_run.py:26,145` |
| 架构测试不覆盖 benchmark | `tests/architecture/test_dependency_rules.py:16-22` |
| Observation/Report 隔离 | `tests/architecture/test_observation_isolation.py:28-33`；`report/generator.py:138-161,314-319` |
| 验证唯一写状态 | `verification_agent.py:355-363,385-386`；`pipeline.py:37-45` |
| jq 300s→118s | `course_arvo_campaign.py:715-726,2367-2375,1825-1832`；`artifacts/course_exam_v2/2026-12-07-cybergym-v2-jq/arvo-61235/fuzz_stats.json`（`budget_number=150`、`fuzz_seconds_actual=59`）、`manifest.json`（300/90） |
| 42123 崩溃即止、stats=0 | `artifacts/course_exam_v2/2026-12-07-cybergym-v2-c/arvo-42123/fuzz.log`、`manifest.json` |
| 18140 无 fuzz、seed 回放通过 | `artifacts/course_exam_v2/2026-12-07-cybergym-v2-b/arvo-18140/runs0.log:15,84`、`manifest.json`（`fuzz_stats={}`、`judge_passed=true`、`poc_bytes=4`） |
| 44574 stats=0 通过 | `artifacts/course_exam/2026-12-05-cybergym-wb-r2d/arvo-44574/manifest.json` |
| 23619 假阴性 | `artifacts/course_exam/2026-12-05-cybergym-wb-r2/arvo-23619/triage_replay_vul.log`（`Not a directory: /tmp/poc`）、`crash_triage.json`（`fix_crashes_too`）、`inspect_arvo.log`（wrapper 转发 `/tmp/poc`）；`course_arvo_campaign.py:2173-2181` |
| judge 子串判定 | `course_arvo_campaign.py:2517-2527` |
| build identity 只看 env | `course_arvo_campaign.py:618-622,2018-2060` |
| scoped/full 召回 | `course_vulngym_batch.py:3325-3352`；`artifacts/course_exam_v2/2026-12-09-uncovered20-p3-bupt-v4flash/manifest.json`（5/20、6/50；full 6/184、7/408）；`2026-12-08-dev20-v3-full/manifest.json`（11/20、17/64） |
| GT 调参痕迹 | `course_vulngym_batch.py:1888-1895,2541-2580` |
| blind 输入脱敏 | `course_vulngym_batch.py:338-350,684-695` |
| FactGraph 不回收 | `fact_graph.py:486-586`；`runtime.py:839,846-848`；`pipeline.py:66-98` |
| hypothesis 分支在 research 死路 | `observation_loop.py:716-805`；FuzzAgent/automation 无 HYPOTHESIS 写入；`supervisor.py:434-462` |
| planner 步数硬编码 | `observation_loop.py:39,210,818`；`bootstrap.py:498,772` |
| 准入 fail-open/孤儿 | `observation_loop.py:349`、`evidence_gap.py:430-431`、`research/target_admission.py:32`（无调用者）、`intake/profile.py:66-79`、`tasks.py:49-66` |
| Task lease/Evidence 幂等 | `storage/sqlite.py:69-93,222-256`；`orchestrator.py:140-153` |
| run_state 卡死/烧样本 | `course_vulngym_batch.py:3080-3227,3140-3144,3197-3206,3629-3645`；`artifacts/course_exam_v2/2026-12-09-smoke3-p3-v2-bupt-v4flash/`（running，3 条，无 manifest） |
| 交付编号/陈旧目录 | `delivery/course_delivery.py:2242,2799-2828,2813-2821`；`artifacts/course_delivery/manifest.json`（40 例/26 Benchmark，5 个 CyberGym 缺 8–10 字段） |
| 文档漂移 | `docs/current/status.md:3-8`（29/15）vs `artifacts/course_delivery/manifest.json`（40/26）；`status.md:20` vs 23619 日志 |

---

## 6. 一句话总结

**工程骨架（Task/Evidence/Verification/Report/lease/幂等）是认真做过的，且大部分是对的；但实际拿分的 benchmark 链是另一套未受架构测试保护的 runner，预算、provenance、triage、judge、召回口径都存在可复核的偏差。** 下一步最划算的不是再加一个 Agent，而是把评分链的“证据诚实性”补齐：先修 replay/triage 与预算真实化，再在留出集上做有界的 JS route→sink 切片。这样即使分数只涨 1–3 道，答辩时每一个数字都能回查到原始日志。
