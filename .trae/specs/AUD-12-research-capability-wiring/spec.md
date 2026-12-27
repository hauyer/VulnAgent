# AUD-12 研究基础能力接线 Spec

> 状态：待评审（未实施，未改任何代码）。
> 范围：两个子项——(1) 默认镜像单一真相与可用性守卫；(2) 研究可达性从"有代码"变成"主链在用"。
> 约束：不改 `verification/` 判定、授权边界、`.env`；不依赖容器执行；不做 git 写操作；不跑全量 pytest。

## Why

- `harness/images.py:24` 的 `RESEARCH_BASE` 仍是 `research-base:m0`，而本机实际只装了 `research-base:m1`（另有 `:libarchive-2026-10-21`、`:libarchive-2026-10-23-deps`）。同时 `harness/backends/wsl_docker.py:66` 把默认镜像**再硬编码**一次为 `m0`，导致走默认路径的 fuzz/replay 一律以 `Unable to find image` 失败，且失败点分散、无明确报错。
- `research/reachability.py` 已有 `reachable_chains` / `classify_reachable`，`research_tools` 也注册了 `research.reachability_classify`，但研究 profile 的 registry 用 `experimental_tools=False` 构造，工具未注册；`automation/discovery.py` 全文没有任何 `reachability` 调用。结果是历史证据里的 reachable=1075/observed=112、312 个可达未触发等数据无法回流到决策。
- 另发现同一语义存在多处实现（`coverage_profile._reachable_from_entries`、`entrypoint_coverage.EntryPointCoverageAnalyzer`、discovery 内联 `_resolved_reachable`），本轮必须收敛而不是再加一份。

## What Changes

### 子项 1：默认镜像单一真相 + 可用性守卫

1. `harness/images.py`
   - `RESEARCH_BASE = ImageSpec(name="research-base", tag="m1")`（改 tag，唯一字面量）。
   - 新增 `ImageSpec.reference` 属性：`f"{self.name}:{self.tag}"`。
   - 新增模块常量 `DEFAULT_RESEARCH_IMAGE = RESEARCH_BASE.reference`（**派生值，不是第二处字面量**）。
   - 新增 `ResearchImageUnavailableError(RuntimeError)`。
   - 新增 `async def require_image_available(image: str, *, docker_bin: str = "docker", timeout_s: float = 15.0) -> None`：执行 `docker image inspect <image>`，非 0 或超时时抛出 `ResearchImageUnavailableError`，消息包含镜像名与 stderr 尾部；不吞异常。函数内延迟 `import asyncio`，保持模块在 import 期无 IO。
2. 所有默认值/回退值引用 `DEFAULT_RESEARCH_IMAGE`，删除字面量：
   - `harness/backends/wsl_docker.py:66`
   - `automation/episode_runner.py:898`（docstring L893 同步改为引用常量名）
   - `automation/harness_gen.py:104`（删除 `DEFAULT_IMAGE` 符号，改为 import 常量；L956 引用同步）
   - `agents/fuzz_agent.py:68,135`
   - `verification/project_replay.py:209`
   - `automation/discovery.py:2565,6594,6826,7215,10714,14683,15782`
   - `automation/cli.py:794` 以及 `1360/1532/1602/1664` 的四次字符串比较
   - `research/patch_contrast.py:93`、`agent_runtime/research_tools.py:229` 的默认参数
   - `experiments/course/*.py`、`experiments/research/*.py` 共 11 处模块级常量/argparse 默认值改为 import 常量
3. 守卫接线（唯一实现，两处调用）：
   - `WslDockerBackend.start()`：在 `dry_run=False` 且首次真正调用 docker 之前调用 `require_image_available`；`dry_run=True` 跳过（保持既有测试语义）。
   - `SubprocessDockerRunner`（`automation/episode_runner.py:888`）：在第一次 `docker run` 之前调用同一函数。
   - 失败关闭：抛 `ResearchImageUnavailableError`，不降级、不换 fallback 镜像。
4. 兼容性：CLI `--image` / Task `target.metadata["image"]` / `project["image"]` 的显式覆盖路径**行为不变**；只有"未提供"时的默认值从 `m0` 变为 `m1`（本机真实存在）。旧脚本若把 `m0` 写死在自身命令里，将由守卫给出明确错误而不是模糊的 docker 报错；仓库内不再有任何 `m0` 默认值。
5. 豁免：`artifacts/e2e_real_uavs3d_2026-10-16/drive_episodes.py` 属于历史运行产物脚本，不参与当前默认路径，保留原样并在审计里列为显式豁免；`tests/` 内出现 `research-base:` 一律是显式测试 fixture，允许存在，但 `m0` 字样清零（改 `research-base:test-fixture`）。

### 子项 2：可达性接入 research 主链

1. **单一实现**（`research/reachability.py`）
   - 新增 `@dataclass(frozen=True) ReachabilitySummary`：
     `status`（`classified` / `unknown`）、`reachable_sinks`、`unknown_sinks`、`truncated`、`reason`、`entry_count`、`sink_count`、`unattributed_callsites`、`scope`。
   - 新增 `summarize_reachability(program_map, sinks, *, covered=None, unattributed_callsites=0) -> ReachabilitySummary`：内部**只调用** `classify_reachable`，不新增 BFS。
   - 新增 `reachable_function_names(program_map) -> set[str]`：把 `coverage_profile._reachable_from_entries` 的遍历搬到此文件，`_reachable_from_entries` 改为一行委托。于是全仓只有一份可达性 BFS。
   - `classify_reachable` 返回值语义不变：`unknown` 永远不等于不可达。

2. **注册（复用既有能力名，不新增 `CapabilityName`）**
   - `bootstrap.build_tool_registry` 增加独立开关 `research_tools: bool = False`；`register_research_tools(registry)` 在其为真时执行。
   - `build_research_application` 增加 `research_tools=True`，同时保持 `experimental_tools=False`（不把 transendence/实验工具一并放开）。
   - 复用 `ToolSpec(name="research.reachability_classify")`：`CapabilityName` 是"必备 provider 能力"清单，新增条目会强制注册第二个 provider，属于平行枚举，故不新增。
   - 注册的消费者：research profile 下的 Agent/ToolRegistry 调用路径（模型侧）；它**不是**本轮的发现链路调用点，理由见第 3 点。

3. **计算与消费时机（`automation/discovery.py`）**
   - 计算发生在 `research/program_facts.build_sync_program_index` → `index_from_ingest_and_map`：那里是唯一同时持有 `ProgramMap`（call graph）的地方。索引构建后把 `ReachabilitySummary` 固化到 `ProgramIndex.reachability`（新增字段，默认 `None`），避免 discovery 二次重建图。
   - discovery 在 `program_index` 建立后、`build_pre_execution_hypothesis_set` 之前（L4998–L5010）消费：
     - 写 `workspace / "reachability_summary.json"`（完整列表 + `scope`）。
     - `stages["reachability"] = {status, reachable_count, unknown_count, truncated, unattributed_callsites}`。
     - `record("reachability", data, path)` 产出 `EvidenceType.TOOL_RESULT`、`source="research.discovery"`、`artifact_sha256`（复用既有 `record` 闭包，禁止另建证据类型）。
   - **不**在 discovery 直接调用 `classify_reachable`：discovery 无 `ProgramMap`，重建图即第二份实现；把计算放在索引阶段是唯一不重复的做法。这一点写入报告 `scope` 字段，防止把"近似"当"精确"。

4. **结论影响行为（两处）**
   - 假设排序：`build_pre_execution_hypothesis_set(program_index, ..., reachability=summary)` 新增可选参数；排序键在既有 `path_resolved` 基础上增加一档——`callee_name ∈ reachability.reachable_sinks` 但 callsite 路径未解析的站点排在"仅声明入口"之前；每条 `Hypothesis` 增加 `reachability_status`（`reachable` / `unknown`）。
   - 改进目标：在 L10369 的 `uncovered = static_reachable - dynamic_observed` 上取交集
     `reachable_unobserved_sinks = sorted(set(summary.reachable_sinks) & uncovered)`，
     写入 improvement payload 与 harness 改进目标选择的前置排序；coverage 侧仍以既有 `CoverageLayers` 为准，不重算分母。
   - 明确不做：`unknown` 不降权、不剔除候选；本轮**没有** `unreachable` 桶，因为 `classify_reachable` 只产出 `reachable/unknown`，而图不完整时的"无路径"不等于"不可达"。

5. **报告投影**（`report/generator.py`）
   - 新增 `content["sink_reachability"]`，只从 `stage="reachability"` 的 Evidence 投影：
     `{status, reachable_count, unknown_count, truncated, unattributed_callsites, scope, reachable_unobserved_count}`；
   - 与既有 `coverage.counts.static_reachable/dynamic_observed` 并列，不重算、不新增第二套计数真相。

## Impact

- Affected specs：research profile 装配、研究证据/报告投影、镜像默认值。
- Affected code：`harness/images.py`、`harness/backends/wsl_docker.py`、`automation/episode_runner.py`、`automation/harness_gen.py`、`automation/discovery.py`、`automation/cli.py`、`agents/fuzz_agent.py`、`verification/project_replay.py`、`research/reachability.py`、`research/coverage_profile.py`、`research/program_index.py`、`research/program_facts.py`、`research/hypothesis_generator.py`、`bootstrap.py`、`agent_runtime/research_tools.py`、`report/generator.py`、`experiments/*`。
- **不改** `verification/` 判定逻辑：`project_replay.py` 仅把默认镜像字符串换成常量。

## 改动点清单（文件 + 函数 + 行号）

| # | 文件 | 函数/位置 | 改动 |
|---|---|---|---|
| 1 | `harness/images.py` | `ImageSpec` L13、`RESEARCH_BASE` L24 | tag→`m1`；新增 `reference`、`DEFAULT_RESEARCH_IMAGE`、`ResearchImageUnavailableError`、`require_image_available` |
| 2 | `harness/backends/wsl_docker.py` | `__init__` L63-71；`start` | 默认值改常量；`dry_run=False` 时先校验镜像 |
| 3 | `automation/episode_runner.py` | `SubprocessDockerRunner` L888；`__init__` L893-898 | 默认值改常量；首次 `docker run` 前校验 |
| 4 | `automation/harness_gen.py` | `DEFAULT_IMAGE` L104、L956 | 删除符号，改 import 常量 |
| 5 | `agents/fuzz_agent.py` | L68、L135 | 改常量 |
| 6 | `verification/project_replay.py` | L209 | 改常量（判定逻辑不动） |
| 7 | `automation/discovery.py` | L2565/6594/6826/7215/10714/14683/15782；L4978-5018；L10369 | 7 处默认值改常量；新增 reachability stage/evidence/hypothesis 参数；uncovered 交集 |
| 8 | `automation/cli.py` | L794、L1360/1532/1602/1664 | argparse 默认值 + 比较改常量 |
| 9 | `research/patch_contrast.py` L90、`agent_runtime/research_tools.py` L229 | 默认参数 | `docker_image` 改为必填；adapter 在调用点显式传入 `DEFAULT_RESEARCH_IMAGE` |
| 10 | `experiments/course/*.py`、`experiments/research/*.py`（11 处） | 模块常量/argparse 默认 | 改 import 常量 |
| 11 | `research/reachability.py` | `reachable_chains` L47、`classify_reachable` L100 | 新增 `ReachabilitySummary`、`summarize_reachability`、`reachable_function_names` |
| 12 | `research/coverage_profile.py` | `_reachable_from_entries` L136、`build_profile` L187 | BFS 委托给 `reachable_function_names` |
| 13 | `research/program_index.py` | `ProgramIndex`、`index_from_ingest_and_map` L2762 | 新增 `reachability` 字段并固化 summary |
| 14 | `research/program_facts.py` | `build_sync_program_index` L295 | 传入 dangerous 集合并计算 summary |
| 15 | `research/hypothesis_generator.py` | `build_pre_execution_hypothesis_set` L534 | 新增可选 `reachability` 参数与排序档位/字段 |
| 16 | `bootstrap.py` | `build_research_application` L942-947、`build_tool_registry` | `research_tools=True`，与 `experimental_tools` 解耦 |
| 17 | `report/generator.py` | `_build_coverage_block` L1704-1752 | 新增 `sink_reachability` 投影 |
| 18 | `research/entrypoint_coverage.py` | 全文件 + `transcendence_tools.py` import/`_entrypoint_coverage`/ToolSpec + `tests/unit/test_entrypoint_coverage.py` | Q5 三前提成立，**已删除**（见影响面） |

## ADDED Requirements

### Requirement: 默认研究镜像只有一个真相
系统 SHALL 让所有"未显式指定镜像"的调用点解析到 `harness.images.DEFAULT_RESEARCH_IMAGE`，且该值为本机真实存在的 tag。

#### Scenario: 默认路径不再取 m0
- **WHEN** 任一调用点未提供镜像
- **THEN** 解析结果为 `research-base:m1`
- **AND** 仓库代码中不再存在 `research-base:m0` 字面量

#### Scenario: 镜像缺失时明确失败
- **WHEN** `docker image inspect` 对解析出的镜像返回非 0
- **THEN** 抛出 `ResearchImageUnavailableError`，消息含镜像名与 stderr 尾部
- **AND** 不静默改用其他镜像、不进入 fuzz/replay

### Requirement: 可达性结论进入研究决策
系统 SHALL 在每个 research Task 的索引阶段产出 `ReachabilitySummary`，并在一处以上决策点消费它。

#### Scenario: 可达但未触发的函数获得优先
- **WHEN** 某危险 sink 被 `classify_reachable` 判为 reachable，且其所在函数不在 `dynamic_observed`
- **THEN** 它出现在 `stages["reachability"]`/Evidence 与 `sink_reachability` 报告中
- **AND** 它进入下一轮改进的目标优先集（或假设排序提升）

#### Scenario: unknown 不被当成不可达
- **WHEN** 无入口点或 callsite 路径未解析
- **THEN** 结论为 `unknown`
- **AND** 不因此降权、不剔除候选，`scope` 明确说明无法归因

## 复用清单 / 新增清单 / 删除清单

**复用**
- `research/reachability.py::classify_reachable`（唯一分类器）
- 既有 `record(...)` 证据闭包（`EvidenceType.TOOL_RESULT`、`source="research.discovery"`）
- `CoverageLayers.static_reachable / dynamic_observed / reachable_but_not_observed`
- `ToolSpec(name="research.reachability_classify")` 与 `register_research_tools`
- `ProgramIndex` / `CallSiteRegistry` / `TargetRef.path_resolved`

**新增（生产者 → 消费者）**
| 符号 | 生产者 | 消费者 |
|---|---|---|
| `ImageSpec.reference` | `harness/images.py` | `DEFAULT_RESEARCH_IMAGE`、`harness/kernel.py:85` |
| `DEFAULT_RESEARCH_IMAGE` | `harness/images.py` | 上述 18 处默认值 |
| `ResearchImageUnavailableError` | `harness/images.py` | `WslDockerBackend.start`、`SubprocessDockerRunner`、CLI 错误输出 |
| `require_image_available` | `harness/images.py` | 同上两处 |
| `ReachabilitySummary` | `research/reachability.py` | `ProgramIndex.reachability`、discovery、hypothesis_generator、report |
| `summarize_reachability` | `research/reachability.py` | `program_facts.build_sync_program_index` |
| `reachable_function_names` | `research/reachability.py` | `coverage_profile._reachable_from_entries` |
| `content["sink_reachability"]` | `report/generator.py` | API/前端/导出 |

**删除**
- `harness_gen.DEFAULT_IMAGE`（符号重复）
- `wsl_docker` 内 `research-base:m0` 默认值
- `coverage_profile._reachable_from_entries` 的独立 BFS 实现（改为委托，函数保留薄壳）
- 若开放问题 Q5 采纳：`research/entrypoint_coverage.py`、`transcendence_tools._entrypoint_coverage` 及其 ToolSpec，并删除 `tests/unit/test_entrypoint_coverage.py`；该项**仅在对应测试可安全移除时执行**，否则保留并标注。

## 重复与冗余审计（实际命令与结果）

| 命令 | 结果 |
|---|---|
| `rg -n '"research-base:' --glob '*.py'` | 44 文件 146 行；其中 `src/` 内 8 文件 19 行（discovery 7、episode_runner 5、patch_contrast 2、fuzz_agent 2、wsl_docker/harness_gen/research_tools/project_replay 各 1） |
| `rg -n 'research-base:m0' src/` | 仅 `harness/backends/wsl_docker.py:66` 1 处（`harness/images.py:24` 为 `ImageSpec` 字段，不匹配带引号模式） |
| `rg -n 'def reachable|def classify_reachable|_reachable_from_entries' src/vulnagent/research` | `reachability.py:47 reachable_chains`、`reachability.py:100 classify_reachable`、`coverage_profile.py:136 _reachable_from_entries`（第二份 BFS） |
| `rg -n 'class EntryPointCoverageAnalyzer|entrypoint_coverage' src/vulnagent` | `entrypoint_coverage.py` + `transcendence_tools.py:31,84,369`（第三份可达性实现，仅 experimental 注册） |
| `rg -n 'reachab' src/vulnagent/automation/discovery.py` | 0 命中 → discovery 尚未消费任何 reachability 结论 |
| `rg -n 'experimental_tools' src/vulnagent` | `bootstrap.py:945` research 用 `False` → `research.reachability_classify` 未注册 |
| `rg -n 'static_reachable' src/vulnagent/report/generator.py` | L1717/L1744 已有 coverage 计数投影（可并排扩展，不另建） |

结论：存在 **三份** 可达性实现（reachability 分类器、coverage_profile BFS、entrypoint_coverage 独立 BFS）与 **一处** 内联 callsite-path 判定（discovery）。本轮新增零 BFS，并把第二份收敛为委托。

## 测试策略（不依赖容器）

**新增断言**
- `tests/harness/test_images_single_source.py`
  - `RESEARCH_BASE.tag == "m1"`、`DEFAULT_RESEARCH_IMAGE == "research-base:m1"`。
  - AST 扫描 `src/`：除 `harness/images.py` 外无 `"research-base:"` 字符串常量（docstring 节点排除）。
  - 全仓（排除 `artifacts/`、`.git`、缓存）`research-base:m0` 计数为 0。
  - 18 个调用点逐一 import 同一常量（AST 校验 `Name(id="DEFAULT_RESEARCH_IMAGE")` 或默认值引用）。
- `tests/harness/test_image_guard.py`
  - 用 `tmp_path` 生成假 `docker` 可执行文件（`inspect` 返回 1 并打印 `No such image`）→ `require_image_available` 抛 `ResearchImageUnavailableError`，消息含镜像名。
  - 假 docker 返回 0 → 不抛。
  - 不启动任何真实容器。
- `tests/research/test_reachability_summary.py`
  - 假 `ProgramMap`（小 call_graph）：`status`、`reachable_sinks`、`unknown_sinks`、`truncated`、`unattributed_callsites`。
  - 无入口 → `status="unknown"`、全部 sink 落 `unknown`。
  - `covered=None` → 不产生 `reachable_uncalled` 声明。
  - 同一函数只被 `reachable_function_names` 遍历一次（用计数 stub 断言无第二次 BFS）。
- `tests/research/test_reachability_wiring.py`
  - `ProgramIndex.reachability` 在索引阶段即存在；`stages["reachability"]` 与 Evidence 由 `record` 生成、`artifact_sha256` 与文件一致。
  - `build_pre_execution_hypothesis_set(..., reachability=...)`：reachable 且路径未解析的站点排在仅声明入口之前；`Hypothesis.reachability_status` 取值正确。
  - `reachable_unobserved_sinks` 交集在改进路径被写入；unknown 不进入降权路径。
- `tests/report/test_sink_reachability_projection.py`
  - 有 reachability Evidence → `content["sink_reachability"]` 字段齐全且与 Evidence 一致。
  - 无该 Evidence → `status="unavailable"`，不伪造 0。

**既有测试升级（只升级不弱化）**
- `tests/harness/test_wsl_docker.py`：`research-base:m0` fixture → `research-base:test-fixture`，并新增默认值断言。
- `tests/research/test_wp3_run_manifest.py`：m0 → 常量或 fixture tag。
- `tests/architecture/test_w345_research_wiring.py`：研究 registry 断言新增 `research.reachability_classify`；证据计数若为裸数字改为存在性断言。
- `tests/unit/test_coverage_profile.py`：`reachable_functions` 与委托前结果等价（行为不变）。
- `tests/unit/test_dependency_injection.py`：`research_tools=True` 时工具可见、`experimental_tools=False` 时 transendence 工具仍不可见。

**必须用 fixture、不得跑容器**：全部镜像/执行相关断言使用假 docker 与 fake runner；不调用 `docker run`。

## 影响面

- Supervisor 路由：**不变**。只新增 stage/evidence 与 registry 条目，不改 `AgentRoute`。
- Q5 删除结论：experimental profile 失去 `research.entrypoint_coverage` 工具（transcendence 工具数 23→22）；research 默认路径不受影响，因为该工具只由 `register_transcendence_tools` 注册。
- 既有 research 用例：每个 Task 多 1 条 TOOL_RESULT 证据与 `stages["reachability"]`；凡断言裸证据数量/阶段数量的用例按"存在性 + metadata"升级。
- 性能：可达性在索引阶段计算一次，`reachable_chains` 默认 `max_paths_per_entry=32`、`max_depth=16`，成本随危险 callsite 数线性；不进入回合循环，不改变每轮预算。
- 回归保证：T1 先改默认值（最小面），T2 加守卫，T3 收敛 BFS，T4 固化 summary，T5 接线与行为，T6 报告，T7 全量定向回归。

## 已知结论边界（必须写进报告 scope）

- 静态：能给出"某危险 sink 从声明入口可达/未知"，**不能**给出"不可达"。
- 动态：coverage 归因是函数/符号级，**没有** callsite 级命中。历史 2061 个 callsite 归因未知的缺口本轮**不修**。
- 因此：`reachable_unobserved` 表示"该 sink 所在函数静态可达且动态未观测"，不等于"该 callsite 未执行"，也不等于"不存在漏洞"。
- `unattributed_callsites` 只统计"entry→callsite 路径未解析"，不代表这些 callsite 不存在或不可达。

## 开放问题（需决策）

- **Q1 默认镜像形态**：仅改常量 `m1`（推荐，零新配置面），还是新增 settings 项（`RESEARCH_IMAGE`，默认 `research-base:m1`）？后者会新增 env 面与校验。
- **Q2 守卫范围**：只在 `WslDockerBackend` 与 `SubprocessDockerRunner` 两处（推荐），还是所有 `docker run` 适配器统一前置？后者改动面更大。
- **Q3 结论时机**：索引阶段计算一次并冻结（推荐），还是每轮 coverage 后重算？重算不增信息且增加耗时。
- **Q4 sink 集合**：复用索引构建时的 `DANGEROUS` 集合（推荐），还是改用 `sink_catalog` 全量？
- **Q5 平行实现处置**：`entrypoint_coverage`（第三份 BFS，仅 experimental 注册）本轮删除，还是保留并标注？删除需同时删其单测，且会减少 experimental profile 的一个工具。
- **Q6 报告键名**：`content["sink_reachability"]`（推荐，明确是 sink 粒度）还是并入既有 coverage 块？
- **Q7 实验脚本**：11 个 `experiments/*` 默认值是否一并迁移到常量（推荐），还是按"实验脚本可保留显式默认"豁免？后者会与"全仓单一真相"冲突。
