# W0 审查基线：唯一事实来源与运行身份

日期：2026-10-16。分支：feature/0day-harness。本文是研究能力接入状态的唯一事实来源（SSOT）。
判定口径严格按 `AGENTS.md` 第 2.2/16/19 节：只有在主链真实调用、产物被下游消费且证据可回查才标“已接入”；目录存在、类名存在、registry 注册名存在一律不算。

## 1. 状态列定义

- **已实现**：代码存在且单测通过（`tests/` 内有覆盖）。
- **已接入**：被正式主链（`bootstrap.build_research_application` → `AutomationDiscoveryEngine` → `FuzzResult` → `VerificationAgent` → `Report`）真实调用，产物被下游消费。
- **替代端口验证**：仅用 fake/端口单测证明接线与规则，未跑 docker/真实模型。
- **真实运行**：绑定目标、run_id、模型身份、预算的真实 docker 记录。
- **课程接受**：可作为课程演示/成绩证据（需真实运行 + 独立复核）。

取值：✓ 是 / ✗ 否 / ◐ 部分 / 无。

## 2. 主表

| 能力 | 已实现 | 已接入 | 替代端口验证 | 真实运行 | 课程接受 | 证据（file:行 / pytest 节点 / artifact） |
|---|---|---|---|---|---|---|
| TargetIngestor（源码准入+source_snapshot_id） | ✓ | ✓ | ✓ | ✓ | ◐ | `automation/target_ingest.py`；`discovery.py` ingest 分支；oniguruma e2e `runs/.../workspace` |
| AutomationDiscoveryEngine（研究主链编排） | ✓ | ✓ | ✓ | ✓ | ◐ | `automation/discovery.py:200`；`bootstrap.py:722` 注入为 fuzz_engine |
| HarnessGenerator（harness 生成） | ✓ | ✓ | ✓ | ✓ | ◐ | `harness/harness_gen.py`；`discovery.py` generate 分支 |
| HarnessValidity 门控（W1） | ✓ | ✓ | ✓ | ✓ | ◐ | `automation/harness_validity.py`；`discovery.py` gate_harness_build/gate_harness_validity |
| HarnessLifecycle 修复循环（W1） | ✓ | ✓ | ✓ | ◐ | ◐ | `automation/harness_lifecycle.py`；`discovery.py` repair loop |
| EpisodeRunner（受控回合执行） | ✓ | ✓ | ✓ | ✓ | ◐ | `automation/episode_runner.py`；`discovery.py` run_episodes |
| gate_harness_build / gate_seed_value | ✓ | ✓ | ✓ | ✓ | ◐ | `research/artifact_gate.py`；`discovery.py` build/seed_gate |
| CoverageAdapt（decide_strategy） | ✓ | ✓ | ✓ | ◐ | ✗ | `research/coverage_adapt.py`；`discovery.py` decide_strategy |
| CrashCluster / LLMRCA / CVELookup / VariantPatch | ✓ | ✓ | ✓ | ◐ | ◐ | `research/crash_cluster.py`、`llm_rca.py`、`cve_lookup.py`、`variant_entry.py`；`discovery.py` crash handoff |
| FuzzResult → FuzzEngine 协议 | ✓ | ✓ | ✓ | ✓ | ◐ | `contracts/` FuzzResult；`bootstrap.py:722` 注入 |
| VerificationAgent（独立复核） | ✓ | ✓ | ✓ | ✓ | ◐ | `agents/verification_agent.py`；消费 FuzzResult.replay_context |
| ReplayVerifier（_check_identity_binding） | ✓ | ✓ | ✓ | ✓ | ◐ | `verification/replay_verifier.py:939` |
| ProjectReplayVerifier | ✓ | ◐ | ✓ | ◐ | ✗ | `verification/project_replay_verifier.py`（端口验证，真实容器复核路径待跑） |
| ReplayJob + builder（身份哈希绑定） | ✓ | ✓ | ✓ | ✓ | ◐ | `verification/replay_job.py`、`replay_job_builder.py`；`discovery.py` sources 指向 harness-vN |
| ReportGenerator（结构化报告） | ✓ | ✓ | ✓ | ✓ | ◐ | `report/generator.py`；`tests/report/` |
| 报告失败/零发现四口径（W7 P0-5） | ✓ | ✓ | ✓ | ◐ | ◐ | `report/generator.py` `_derive_research_execution_state`；`tests/report/test_report_failure_wording.py` |
| run_identity.json（代码 commit+脏树+镜像+模型身份）（W0） | ✓ | ✓ | ✓ | ◐ | ◐ | `research/run_identity.py`；`discovery.py` record("run_identity")；`tests/unit/test_discovery_immutable_versions.py::test_run_identity_json_is_written_with_required_fields` |
| 不可变 harness-vN / build-vN / latest 指针（W2） | ✓ | ✓ | ✓ | ◐ | ◐ | `automation/discovery.py` `_write_harness_snapshot`/`_materialize_container_harness`/`_write_harness_manifest`；`tests/unit/test_discovery_immutable_versions.py` |
| Evidence 不可变（同 id 内容变化报错）（W2） | ✓ | ✓ | ✓ | 无 | 无 | `evidence/store.py` save 守卫；`tests/unit/test_w2_immutability_and_provenance.py::test_same_evidence_id_with_different_content_raises` |
| 旧记录 provenance_incomplete 读侧标记（W2） | ✓ | ◐ | ✓ | 无 | 无 | `verification/replay_verifier.py::classify_legacy_provenance` |
| Budget（全 Task 共享 + reserve/settle） | ✓ | ✓ | ✓ | ✓ | ◐ | `research/run_campaign.py` RunBudget 分维账本+`discovery.py:314 book_stage/reserve:693/settle:707`；修 P0-4 第二次只花剩余；`tests/research/test_w5_budget_ledger.py` |
| 覆盖反馈 / seed_gate（同构建同预算） | ✓ | ✓ | ✓ | ◐ | ◐ | `discovery.py` seed_gate baseline=round0 ft/probe=running ft（`same_build_same_budget_existing_corpus`，不再 baseline=0） |
| 改善候选隔离门控提升（W2） | ✓ | ✓ | ✓ | ◐ | ✗ | `discovery.py` improvements/imp-<id>/decision.json 隔离+回滚 |
| ProgramIndex（程序事实索引） | ✓ | ✓ | ✓ | ✓ | ◐ | `research/program_facts.py` build_sync_program_index；`discovery.py:297` 构建->`:318 record("program_index")`；mujs 冒烟 250 声明/57 调用点落盘 |
| 回合决策组件（观测驱动下一步） | ✓ | ✓ | ✓ | ◐ | ◐ | `research/turn_policy.py` decide_next_turn；`discovery.py:812`；动作词汇沿用 turn_controller；崩溃仍交 VerificationAgent |
| ResearchLoop / HypothesisBoard（假设队列状态机） | ✓ | ✗ | ✓ | 无 | ✗ | `research/loop.py:89`；仅 experiments/scripts -> **仍孤岛（历史实验脚本，按不删文件保留）** |
| ResearchDriver / loop_executor / research_pipeline / reflexion_loop | ✓ | ✗ | ✓ | 无 | ✗ | `research/driver.py`、`loop_executor.py`；仅 experiments/scripts -> **仍孤岛** |
| CampaignSession（run_campaign，共享语料+预算+负记忆） | ✓ | ✓ | ✓ | ✓ | ◐ | `research/run_campaign.py`；`discovery.py:314-315` 实例化；语料入库 `:786`、成本账本 `campaign_summary.json`；mujs 冒烟 input_count=396 |
| 三层覆盖分离（instrumented/static/dynamic）（W4） | ✓ | ✓ | ✓ | ◐ | ◐ | `research/coverage_layers.py`；`discovery.py:763 recompute_layers`；`tests/research/test_w4_coverage_layers.py` |
| UpstreamAudit / OSV 比对 | ◐ | ✗ | ◐ | 无 | ✗ | `research/cve_lookup.py` 仅崩溃后 CVE 粗查；未做上游/OSV 系统化比对 → **未接入** |
| research profile 默认不暴露实验工具/不默认执行/不默认调模型 | ✓ | ✓ | ✓ | ✓ | ◐ | `bootstrap.py:733` experimental_tools=False；`discovery.py` execute/generate_harness 元数据门控 |

## 3. “调用清单”（W2/W3 能力：谁调用、输入、输出、消费者）

| 能力 | caller（file:行） | 输入 | 输出 | 消费者 | 结论 |
|---|---|---|---|---|---|
| AutomationDiscoveryEngine.run | `bootstrap.py:722`→FuzzAgent | FuzzRequest | FuzzResult(candidates/evidence) | VerificationAgent→Report | **已接入** |
| gate_harness_build | `discovery.py` build loop | returncode/build_log | GateDecision | discovery 修复循环 | **已接入** |
| build_replay_job | `discovery.py` crash handoff | sources/input/signature | ReplayJob→replay_context | VerificationAgent | **已接入** |
| run_identity 记录 | `discovery.py`（W2 新增） | run_id/身份采集 | run_identity.json + Evidence | 报告/复核可回查 | **已接入（本波次）** |
| build_program_index | `discovery.py:297` build_sync_program_index | 不可变源码快照+ingest | ProgramIndex（declared+调用点） | 三层覆盖 static_reachable / 报告 | **已接入（W3）** |
| 回合决策 decide_next_turn | `discovery.py:812` | 回合 Observation | TurnDecision+turn_events | 下一步动作 / termination_reason | **已接入（W3）** |
| CampaignSession / RunBudget | `discovery.py:314-315` | run_id+wall_cap | 共享语料+分维账本+负记忆 | 语料入库 / campaign_summary.json | **已接入（W3/W5）** |
| ProgramMap/CallSite registry | `program_facts.py` -> program_index | 目标 .c 源码 | 程序事实 | static_reachable 层 | **已接入（W3，regex-static）** |

## 4. 抽查 3 条“已接入”真实调用链

1. **发现→复核**：`cli.py:63 build_research_application` → `bootstrap.py:722 AutomationDiscoveryEngine 注入为 fuzz_engine` → `discovery.py` crash handoff `build_replay_job`（sources 指向不可变 `harness-vN/`）→ FuzzResult.metadata.replay_context → `agents/verification_agent.py` → `ReplayVerifier._check_identity_binding`。
2. **构建门控→修复**：`discovery.py` build 循环 `gate_harness_build(build_returncode, build_log)`（`research/artifact_gate.py`）→ 拒绝则 `repair_harness_once` 产出新 `harness-v{N+1}`。
3. **身份落盘→证据**：`discovery.py` `build_research_run_record(... repo_root=_REPO_ROOT)` → `write_run_identity_json(run_dir/run_identity.json)` → `record("run_identity", ...)` 进 Evidence。

## 5. 孤岛清单（切片 B 接线依据）

**本波次（W3/W4/W5，2026-10-16）已接线**：`research/program_index.py`（经 `program_facts.py` 在 discovery 构建）、`research/run_campaign.py`（CampaignSession/RunBudget 作为生产会话）、回合决策词汇（经 `turn_policy.py` 在 discovery `:812`）。证据见 `docs/current/w3_w4_w5_evidence_2026-10-16.md`。

**仍孤岛（有测试但无正式主链消费者，按不删文件保留给历史实验脚本）**：`research/loop.py`（ResearchLoop/HypothesisBoard）、`research/driver.py`、`research/loop_executor.py`、`research/research_pipeline.py`、`research/reflexion_loop.py`、`research/checkpoint.py`、`research/turn_controller.py::run_turn_cycle`（其动作词汇已被 turn_policy 收敛，但 per-hypothesis fuzz_runner 循环未进生产）、UpstreamAudit/OSV 系统化比对。禁止以"类已存在"计入完成。
