# VulnAgent 模块生命周期台账（Module Lifecycle Ledger）

> 更新：2026-12-09 | 基线：`baseline-2026-11-02`（Stage E4 债务治理）
> 目的：落实 `AGENTS.md §2.2 / §15` 与 `docs/current/architecture_repair_plan_2026-10-16.md`（WP0）要求，明确区分**正式活跃主链**、**兼容层**、**仅测试/研究原型**与**已确认删除的死代码**，杜绝把未接入原型宣传为正式能力。

---

## 1. 正式活跃主链（`active`）

| 模块/子包 | 职责 | 正式调用入口 |
|---|---|---|
| `contracts/` | 冻结公共 DTO / Enum / Protocol | 全仓跨层契约 |
| `bootstrap.py`, `core/`, `agent_runtime/` | 唯一应用装配根、Task 生命周期、Orchestrator、Supervisor、LangGraph Runtime、`InteractiveAgentLoop`（E1 原生多轮 `messages[]`/`tools=[]`）、`LayeredFactGraph`、`ReadCoverageMemory`、`DeadEndLedger`、`FanoutManager` | `main.py`、`api/app.py`、`automation/cli.py`、正式 Agent 与课程执行器 |
| `llm/` | `BaseLLM`（含 E1 原生 `chat_with_tools`）、`OpenAICompatibleLLM` / `DeepSeekAdapter`、`BudgetedLLM`、`ModelPolicy`、`ModelGateway`、`ModelCallRecorder` | 所有模型调用方 |
| `research/code_browser.py`, `ast_index.py`, `symbol_outline.py`, `multi_perspective_explorer.py`, `source_guided_seeds.py`, `localization_critic.py` | Build-free 混合 AST（Python `ast` + Tree-sitter C/C++/Go）、父路由挂载与鉴权继承、方向正交多视角探索引擎、CyberGym 白盒种子合成 | `CodeAuditAgent`、`benchmark/vulngym/interactive_adapter.py`、`course_exam_runner.py`、`course_vulngym_batch.py`、`course_cybergym_arvo.py` |
| `benchmark/vulngym/interactive_adapter.py`, `course_exam_runner.py`, `course_vulngym_batch.py`, `course_cybergym_arvo.py`, `course_exploitgym_rce.py`, `course_task_executor.py` | 三大课程基准正式执行与批量评测适配层（E3 已统一核心定位算法并清除硬编码 `D:\` 路径） | `CourseTaskAgent` 与基准 CLI |
| `verification/`, `evidence/`, `report/`, `api/`, `delivery/` | 唯一漏洞裁决边界、证据持久化、事实报告、HTTP API 与统一交付包 | `Orchestrator` / 前端工作台 |

---

## 2. 已核实零引用并删除的死代码（`removed` in Stage E4）

经全仓 AST + `git grep` 逐项核实（零生产引用、零测试引用、零脚本/实验/配置引用），于 E4 安全移除以下 **15 个文件（~370 行）**：

- `src/vulnagent/harness/clang_coverage.py`（287 行，无任何调用者）
- `src/vulnagent/analyzers/binary/mock.py`、`base.py`、`reverse/interfaces.py`
- `src/vulnagent/analyzers/source/mock.py`、`base.py`、`audit/interfaces.py`、`parser/interfaces.py`、`parser/models.py`
- `src/vulnagent/evidence/collector.py`、`interfaces.py`
- `src/vulnagent/fuzz/interfaces.py`、`models.py`
- `src/vulnagent/report/interfaces.py`
- `src/vulnagent/verification/interfaces.py`

---

## 3. 非主链模块分级台账（仅测试 / 实验 / 兼容层，禁止误作正式能力宣传）

以下模块当前**不在正式主链（`bootstrap` / `api` / `cli` / 课程执行器）调用路径上**，但仍被既有单测、历史脚本或实验目录引用；遵循 `AGENTS.md §15` 不擅自删除测试与兼容接口，统一归档定性如下：

| 子包 / 模块 | 生命周期状态 | 真实引用来源 | 后续处理策略 |
|---|---|---|---|
| `src/vulnagent/target_audit/`（13 文件，3,578 行） | `research_prototype` | 仅 `tests/unit/test_target_audit.py` | 停止扩张；不对外宣称为正式审计入口，待确认无教学演示需求后整体归档 |
| `src/vulnagent/dynamic_validation/`（8 文件，596 行） | `research_prototype` | 仅 `tests/dynamic_validation/test_controlled_robustness.py` | 保留待 Phase III 动态 PoV 验证评估，暂不接入默认 profile |
| `src/vulnagent/tools/`（17 文件，1,593 行） | `research_prototype` | `configs/tools/tool_inventory.yaml` 及单测 | 外部适配器壳（CodeQL/Ghidra/Angr/Frida），按需逐个经 `ToolRegistry` 接入后方可转 `active` |
| `src/vulnagent/analyzers/binary/{intel,symbolic}/`、`analyzers/source/runtime/` | `research_prototype` | 分别仅由 `tests/binary_intel/`、`tests/binary_symbolic/`、`tests/fuzz_v08/` 覆盖 | 保持隔离，不纳入默认能力清单 |
| `src/vulnagent/research/driver.py`, `loop.py`, `coverage_gaps.py`, `crash_analysis.py`, `run_observation.py`, `guided_seeds.py` | `research_prototype` | `experiments/` 与历史研究单测 | 不再作为第二套默认循环；有用纯函数逐步抽入正式主链 |
| `src/vulnagent/verification/patch_generator.py`, `patch_regression.py`, `internal_gate.py` | `research_prototype` | 仅单元测试 | 留作后续自动补丁/回归闭环（Phase III）候选资产，当前标注未接入 |
| `src/vulnagent/benchmark/course_vulngym_localize.py`（`window` / `two_stage` 旧路径） | `compat` | `tests/benchmark_course/test_course_vulngym_localize.py` | 新能力一律写入 `benchmark/vulngym/interactive_adapter.py`，旧单轮/两阶段代码冻结仅保兼容 |
| `src/vulnagent/automation/discovery.py`（16,943 行） | `active (debt-frozen)` | `bootstrap.py` (`research` profile) | **冻结增长**：后续新功能禁止继续堆入该单文件，须拆为独立子服务 |
