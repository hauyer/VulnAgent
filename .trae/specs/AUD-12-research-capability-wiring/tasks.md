# AUD-12 Tasks

> 顺序执行，每步先跑定向测试；红了先改实现，不许改测试放行。全程不依赖容器、不跑全量 pytest、不做 git 写操作。

- [x] T1 镜像默认值单一化（最小面）
  - [x] `harness/images.py`：`RESEARCH_BASE` tag→`m1`；新增 `ImageSpec.reference`、`DEFAULT_RESEARCH_IMAGE`
  - [x] `wsl_docker.py:66`、`episode_runner.py:898`、`harness_gen.py:104`、`fuzz_agent.py:68/135`、`project_replay.py:209` 改引用常量
  - [x] `discovery.py` 7 处、`cli.py` 5 处、`patch_contrast.py`、`research_tools.py` 改引用常量
  - [x] `experiments/` 11 处默认值改 import 常量
  - [x] 测试：`tests/harness/test_images_single_source.py`（m0 清零、AST 唯一来源、默认值==m1）
  - [x] 回归：`tests/harness tests/unit/test_project_replay.py tests/unit/test_automation_episode_runner.py`

- [x] T2 镜像可用性守卫
  - [x] `harness/images.py`：`ResearchImageUnavailableError` + `require_image_available`
  - [x] `WslDockerBackend.start(dry_run=False)`、`SubprocessDockerRunner` 首次 docker 调用前接入
  - [x] 测试：`tests/harness/test_image_guard.py`（假 docker：缺失→明确异常；存在→通过；不启容器）
  - [x] 回归：`tests/harness/test_wsl_docker.py`（fixture 改 `research-base:test-fixture` 并断言默认值）

- [x] T3 可达性实现收敛
  - [x] `research/reachability.py`：新增 `reachable_function_names`，`coverage_profile._reachable_from_entries` 改为委托
  - [x] 测试：`tests/research/test_reachability_summary.py` 中断言单次遍历；`tests/unit/test_coverage_profile.py` 行为等价
  - [x] 回归：`tests/unit/test_reachability.py tests/unit/test_coverage_profile.py`

- [x] T4 ReachabilitySummary 固化到索引
  - [x] `research/reachability.py`：`ReachabilitySummary` + `summarize_reachability`（仅调用 `classify_reachable`）
  - [x] `ProgramIndex.reachability` 字段；`index_from_ingest_and_map` / `build_sync_program_index` 计算并传入 `unattributed_callsites`
  - [x] 测试：summary 计数、无入口→unknown、covered=None 不声明 uncalled、truncated 透传
  - [x] 回归：`tests/research`（索引相关）

- [x] T5 research 注册与装配
  - [x] `bootstrap.build_tool_registry(..., research_tools=False)`；`build_research_application` 传 `research_tools=True` 且保持 `experimental_tools=False`
  - [x] 测试：`tests/unit/test_dependency_injection.py` 升级（research 可见 `research.reachability_classify`、transendence 工具仍不可见）
  - [x] 回归：`tests/architecture/test_w345_research_wiring.py`（registry 断言升级）

- [x] T6 discovery 消费与行为影响
  - [x] `program_index` 之后写 `reachability_summary.json`、`stages["reachability"]`、`record("reachability", ...)`
  - [x] `build_pre_execution_hypothesis_set(..., reachability=...)` 新增排序档位与 `Hypothesis.reachability_status`
  - [x] L10369 附近计算 `reachable_unobserved_sinks` 交集并进入改进目标优先集；unknown 不降权
  - [x] 测试：`tests/research/test_reachability_wiring.py`（stage/evidence、排序、交集、unknown 不降权）
  - [x] 回归：`tests/unit/test_discovery_closed_loop.py tests/integration/test_research_chain_e2e.py`（证据计数断言按存在性升级）

- [x] T7 报告投影
  - [x] `report/generator.py` 新增 `content["sink_reachability"]`（只读 Evidence，不重算）
  - [x] 测试：`tests/report/test_sink_reachability_projection.py`（有/无 Evidence 两态）
  - [x] 回归：`tests/report` 定向

- [x] T8 收口审计
  - [x] 执行 spec 中 7 条 grep，记录结果
  - [x] 定向回归：`tests/harness tests/research tests/report tests/architecture tests/unit -q`（分进程独立 `--basetemp`）
  - [x] 检查无 `research-base:m0`、无第二份 BFS、无裸计数断言残留

# Task Dependencies

- T2 depends on T1
- T4 depends on T3
- T6 depends on T4、T5
- T7 depends on T6
- T8 depends on T1–T7

# Verification

```powershell
python -m pytest tests/harness tests/research tests/report tests/architecture -q --basetemp=artifacts/local_scratch/pytest_tmp/aud12_a
python -m pytest tests/unit tests/integration -q --basetemp=artifacts/local_scratch/pytest_tmp/aud12_b
```
