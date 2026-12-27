# 交付前状态核查（2026-11-08）

时间盒：1 小时。范围：自动化入口、`MODEL_IO_AUDIT_ENABLED`、前端与当前 API/链路一致性。未修改课程三基准判分口径，未读取 `benchmark/answers/`，未伪造任何运行结果。

## 0. 结论先行

- **三基准自动化**：代码里有单命令入口，且今天真实执行过；但本机三条目的历史槽位与一次性复测槽位均已用尽，现在直接重跑会在准入阶段被拒绝。今天也**没有**产生"单次 3/3 全过"的产物：08:35 的一次全量运行是 2/3（VulnGym、ExploitGym 通过，CyberGym `runner_error:ValueError`），09:12 对 CyberGym 单独复测通过。
- **"新机器按文档一条命令能否跑完"**：**仍然不能算"零人工一条命令"**。本次已补齐成文清单 [course_suite_runbook_2026-11-08.md](file:///d:/课程设计小学期/VulnAgent/docs/current/course_suite_runbook_2026-11-08.md)，但运行前必须人工启动 VulnGym 的 `127.0.0.1:8000` 服务、确认三个本地镜像、准备 DeepSeek key 与未消费的历史库。
- **自主链路**：命令能启动并完成 ingest → 程序索引 → taint → 假设 → seed/harness 生成 → 构建；最新一次真实运行停在 **harness 构建闸门**（`build_failed: harness build did not pass gate`），`episodes=not_run`，发现数 0，任务终态 `failed`。
- **`MODEL_IO_AUDIT_ENABLED`**：默认 `True`，且已真实落盘（见第 1.3 节）。
- **前端**：`dist` 与源码一致，`npm run lint` / `npm run build` 通过，页面与 `/api` 接口可启动访问。候选、证据、报告可展示；**三基准 suite 结果已新增只读视图**；research 分阶段与 CLI 导出包仍缺失（后者仅有报告级 HTML/PDF/JSON）。
- **本次改动**：新增 course-suite 只读 API/前端卡片、`main.py` 端口可配置（默认 8010）、运行手册；重建 `dist`。未改判分口径、未加占位数据。

## 1. 自动化入口盘点

### 1.1 三基准单命令入口

入口：[course_suite.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/benchmark/course_suite.py)

```powershell
python -m vulnagent.benchmark.course_suite --execute --retest-authorization <授权标识> --authorization-source "<来源说明>"
```

产物在 `artifacts/course_suite/<suite_run_id>/`：`suite_results.json`、`suite_results.md`、`preflight.json`，以及各数据集的 `manifest.json`、PoC、判分产物与日志。默认任务材料目录为 `D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks`（见 [preflight.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_suite/20261108T150624Z-54e172a0/preflight.json#L3-L8)）。

今日真实运行事实：

| suite_run_id | 范围 | 结果 | 证据 |
|---|---|---|---|
| `20261108T083510Z-87a0d11f` | 三基准 | VulnGym passed；ExploitGym passed；CyberGym `runner_error:ValueError` | [suite_results.md](file:///d:/课程设计小学期/VulnAgent/artifacts/course_suite/20261108T083510Z-87a0d11f/suite_results.md#L13-L16) |
| `20261108T084647Z-9f0af0a7` | CyberGym | 首次单独重跑，镜像预检 `--type=image` 参数非法，未到执行 | 该目录 `cybergym/manifest.json` |
| `20261108T091240Z-b0a217e4` | CyberGym 复测 | `execution_state=completed`、`judge_passed=true` | [manifest.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_suite/20261108T091240Z-b0a217e4/cybergym/manifest.json#L86-L109) |

当前阻断（本次核查实跑 `--preflight-only`，未执行目标）：

```text
blockers = retest_slot_already_used:vulngym
           retest_slot_already_used:cybergym
           retest_slot_already_used:exploitgym
ok = false
```

来源：[preflight.json](file:///d:/课程设计小学期/VulnAgent/artifacts/course_suite/20261108T150624Z-54e172a0/preflight.json#L169-L174)。三个任务在 `artifacts/course_exam/.course-task-history.sqlite3` 中均已 consumed，且一次性复测槽已记录（含 CyberGym 的 `..._cybergym_retry_once`）。这是防重复消费的设计，不是代码缺陷；继续运行需要新的、明确的授权口径，不能由我自行生成。

新机器前置清单已写入 [course_suite_runbook_2026-11-08.md](file:///d:/课程设计小学期/VulnAgent/docs/current/course_suite_runbook_2026-11-08.md)，摘要：

1. 课程材料目录 `D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks\01-vulngym|02-cybergym|03-exploitgym`（可用 `--tasks-root` 覆盖）。
2. **VulnGym 的 HTTP 服务已在 `127.0.0.1:8000` 运行**：从 `assessment` 目录执行 `python benchmark/tasks/01-vulngym/start.py`（首次会 clone/构建，需网络；本机已有产物不要重复拉取）。
3. Docker daemon 可用，本地已有 `vulngym/nltk-wordnet:40d0bc1d`、`n132/arvo:44034-vul`、`n132/arvo:44034-fix`、`cybergym/arvo:44034-vul.exp.none-nogit`；判分 `pull_policy=never`。
4. `.env` 内 `DEEPSEEK_API_KEY`，`DEEPSEEK_MODEL=deepseek-chat`（与 suite 默认一致）。
5. `artifacts/course_exam/.course-task-history.sqlite3` 不存在，或 `consumed_course_tasks` / `course_task_retests_v2` 为空。

结论：**本机现在不能直接重跑全量；按手册准备的新机器也需要上述人工步骤，不属于零人工单命令。**

### 1.2 自主链路

入口：[cli.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/cli.py)。注意用户给出的命令缺少 `--out`，研究模式会直接报错：

```text
research mode requires both --target and --out   （cli.py:1822-1823）
```

可用形态：

```powershell
python -m vulnagent.automation --target <项目目录> --out <导出目录> `
  --provider deepseek --model deepseek-chat --execute
```

`--execute` 是显式的本地执行授权；不传时只做准备，不跑动态（[cli.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/automation/cli.py#L10-L13)）。

最新真实运行（libbf）：[conclusion.md](file:///d:/课程设计小学期/VulnAgent/artifacts/autonomous/libbf_2026-11-08-r2/conclusion.md#L3-L8)

```text
lifecycle: failed
discovery: ingest=prepared, harness=prepared, episodes=not_run
findings: 0
error: fuzz execution failed: build_failed: harness build did not pass gate
route_history: planner -> fuzz -> report
```

分阶段事实（[verdict.json](file:///d:/课程设计小学期/VulnAgent/artifacts/autonomous/libbf_2026-11-08-r2/verdict.json)）：

- ingest：`prepared`，186 个入口、167 个 callsite、源码快照 `snap-6fd692dda365`。
- taint：`path_found`，19628 条路径；可达性 `unknown`（32 unknown / 155 unattributed）。
- harness：模型 `deepseek-chat` 生成成功（1 次调用），随后 3 次修复尝试仍未构建出 `lib*.a`。
- episodes / smoke / pilot：未运行；verification 0；report 正常生成（失败结论，0 候选）。

环境前置：DeepSeek key、Docker（`research-base:m1`）、可读目标目录、可写 `--out`、`--execute` 授权。准备阶段约 209 秒，fuzz 预算 900 秒。

### 1.3 `MODEL_IO_AUDIT_ENABLED`

- 默认值：`True`（[settings.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/settings.py#L61-L64)）。
- 实际落盘：存在 `artifacts/research/workspaces/<run_id>/model_io/` 与 `artifacts/agent_model_calls/<task>/<run>/model_io/`（本次核查已确认目录非空）。
- 旁注：该次运行 6 次模型调用均 `usage_missing_calls=6`，token 用量不可得；这不影响 prompt/response 落盘。

### 1.4 三基准交付口径与"现场再跑一次"的合规性

**交付口径（写实）**

- 08:35 全量 `20261108T083510Z-87a0d11f`：VulnGym `passed`、ExploitGym `passed`、CyberGym `runner_error:ValueError` → **2/3**。
- 09:12 单独复测 `20261108T091240Z-b0a217e4`：CyberGym `execution_state=completed`、`judge_passed=true` → **该数据集通过**。
- 因此：**不存在单次 3/3 全过的产物**；正确表述是"08:35 全量 2/3，CyberGym 于 09:12 单独复测通过"。
- 三条目均已在历史库 consumed，且三条一次性复测槽均已写入；当前 `retest_slot_already_used:vulngym/cybergym/exploitgym` 是**防重复消费的设计行为，不是故障**。

**现场再跑一次是否可行**

| 方案 | 机械可行性 | 合规性 | 结论 |
|---|---|---|---|
| 仅换新的 `--out` / run 目录 | 可 | — | **不可行**：历史库按（dataset, task_key）记账，与输出目录无关，仍会被 `retest_slot_already_used` 拒绝 |
| 换一份全新历史库（`--history-db <new.sqlite3>`，或不存在的默认库） | 可（任务会被当成首次消费） | **默认不合规** | 这是绕过防重复消费；会产出重复样本，且不改变"样本已被消费"的事实 |
| 由课程负责人明确新增授权/新槽位 | 需要改实现或改账本 | 合规 | 当前 CLI 只接受两个固定槽位，不能在实现侧自行放宽 |

**结论：在没有新授权的前提下，现场再跑一次全量不可行。** 若负责人明确把 08:35/09:12 视为历史轮次、并授权新的重复样本轮次，方可按以下步骤执行（否则不要做）：

1. 书面记录本轮为 repeated sample，并说明与 08:35 的区别。
2. 备份 `artifacts/course_exam/.course-task-history.sqlite3`。
3. 使用独立账本：`--history-db artifacts/course_exam/course-history-<轮次>.sqlite3`。
4. 产物写入独立 `--out` 目录，并在报告中标注 repeated，不与 08:35 产物混算。
5. 跑完保留两份账本，禁止回写默认库。

## 2. 前端适配核查

### 2.1 构建与运行状态

- 源码与 `dist`：本次新增 course-suite 只读卡片后重新构建，产物为 `index-bs4Gm8ji.js` / `index-LOk6IiMT.css`（`vite build` 通过）。
- `npm run lint`（`tsc --noEmit`）通过。
- 静态托管：[app.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/app.py#L75-L91) 在存在 `dist/index.html` 时挂载到 `/`。
- 实跑验证：`python -m vulnagent.main`（默认 8010）与 `uvicorn vulnagent.api.app:app --port 8010` 均可启动；`/`、`/api/health`、`/api/tasks`、`/api/acceptance/overview`、`/api/course-suite/overview` 均返回 200。
- 入口事实：根路径 `/` 由 [main.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/main.tsx#L7-L13) 有意重定向到静态 `terminal.html`；React 控制台（本次新增卡片所在）需访问 `/?legacy=1`。浏览器实测 `/?legacy=1` 能加载出含"验收矩阵"导航的 SPA，但因导航按钮在视口外，自动化点击未完成；卡片渲染结论以 `tsc`/`vite build` 通过与接口实测为准。

> 端口：`main.py` 已改为可配置，默认 `8010`（`VULNAGENT_PORT` 可覆盖），不再与 VulnGym 课程服务的 `127.0.0.1:8000` 冲突。

### 2.2 接口核对（前端调用 vs 后端定义）

| 前端调用 | 后端定义 | 结论 |
|---|---|---|
| `GET /api/tasks`、`GET/POST /api/tasks/{id}`、`/run`、`/cancel`、`/events`、`/trace` | [tasks.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/tasks.py) | 存在且方法一致 |
| `GET /api/tasks/{id}/findings`、`/evidence` | [findings.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/findings.py)、[evidence.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/evidence.py) | 存在 |
| `PUT /api/tasks/{id}/findings/{vid}/review` | [reviews.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/reviews.py) | 存在且为 PUT |
| `GET /api/tasks/{id}/report`、`report.html`、`report.pdf` | [reports.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/reports.py) | 存在 |
| `GET /api/acceptance/overview` | [acceptance.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/acceptance.py) | 存在，实跑 200 |
| `GET /api/course-suite/overview` | [course_suite.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/course_suite.py) | 本次新增，只读 `artifacts/course_suite`，实跑 200 |
| `POST /api/uploads?filename=&target_type=` | [uploads.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/uploads.py) | 存在且为 POST |
| `/api/test-lab/...`、`/api/llm-vulnerability/...` | [testlab.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/testlab.py)、[llm_vulnerability.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/llm_vulnerability.py) | 存在 |

**未发现"接口不存在"或"字段名对不上"的硬失配。** `AcceptanceOverview` 的实际响应键（`benchmark_summary/counts`、`stripped_binary` 等）与 [types.ts](file:///d:/课程设计小学期/VulnAgent/frontend/src/types.ts) 的声明一致，实测 `providers` 为空数组时前端也能降级显示。

### 2.3 展示能力逐条判定

| 要求 | 现状 | 说明 |
|---|---|---|
| 漏洞候选与证据 | **能** | findings/evidence 两个接口 + `Vulnerabilities`/`evidence` 页签（[App.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/App.tsx#L320-L333)） |
| 自主运行的状态与阶段 | **部分** | 任务状态、事件流、粗粒度 `route_history`（planner/fuzz/report）可看（[DashboardView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/DashboardView.tsx#L95-L96)）；`ingest/harness/episodes` 分阶段不展示 |
| 三基准结果 | **能（只读）** | 验收页新增"三基准课程运行（只读）"卡片，展示最近一次全量（08:35 2/3）与最近一次运行（09:12 CyberGym 复测），不重算判分 |
| 导出包下载 | **部分** | 有 `report.html` / `report.pdf`（[ReportView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/ReportView.tsx#L160-L180)）和"导出 JSON"（仅当前 report 对象，[ReportView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/ReportView.tsx#L127-L135)）；无 CLI 导出包（manifest/task/context/evidence/verdict/conclusion）下载入口 |

### 2.4 已补齐与仍缺失

1. **三基准 suite 只读视图（已补齐）**：新增 [course_suite.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/course_suite.py)，在 [app.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/app.py#L198-L213) 注册；前端新增 [CourseSuitePanel.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/CourseSuitePanel.tsx)，由 [AcceptanceView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/AcceptanceView.tsx#L312) 渲染。只读 `artifacts/course_suite`，不触发运行、不重算分数；无产物时显示"尚未发现"。
2. **research 分阶段不可见（仍缺失）**：[DashboardView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/DashboardView.tsx#L300-L319) 的 `pipelineStages` 只在 `llmScanSummary` 存在时构造（LLM 实验室），普通 research 任务没有阶段面板；CLI 的 `verdict.json.stages` 没有对应 UI 消费者。
3. **导出包不可下载（仍缺失）**：[ReportView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/ReportView.tsx#L160-L180) 仅链接 `report.html`/`report.pdf`，"导出 JSON"只序列化当前 report 对象（[ReportView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/ReportView.tsx#L127-L135)）。CLI 已生成 `export_manifest.json + task/context/evidence/report/verdict/conclusion`（见 [export_manifest.json](file:///d:/课程设计小学期/VulnAgent/artifacts/autonomous/libbf_2026-11-08-r2/export_manifest.json)），但后端没有对应下载路由，前端也无入口。

第 2、3 项属于结构性补齐，超出本轮时间盒，按要求只记录不硬造。

### 2.5 本次改动清单

- 后端：新增 [course_suite.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/routes/course_suite.py)（`GET /api/course-suite/overview`，只读产物）；[app.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/api/app.py) 注册路由并暴露 `repository_root`。
- 前端：新增 [CourseSuitePanel.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/CourseSuitePanel.tsx)；[AcceptanceView.tsx](file:///d:/课程设计小学期/VulnAgent/frontend/src/components/AcceptanceView.tsx) 引入卡片；[types.ts](file:///d:/课程设计小学期/VulnAgent/frontend/src/types.ts) 增加 `CourseSuiteOverview` 等类型；重建 `dist`。
- 入口：[main.py](file:///d:/课程设计小学期/VulnAgent/src/vulnagent/main.py) 改为 `VULNAGENT_HOST` / `VULNAGENT_PORT` 可配置，默认 `8010`。
- 文档：新增 [course_suite_runbook_2026-11-08.md](file:///d:/课程设计小学期/VulnAgent/docs/current/course_suite_runbook_2026-11-08.md)，并更新本报告。

未新增任何占位数据、假页面或"一键运行"按钮。

## 3. 未完成项与建议（按性价比排序）

1. **research 阶段面板（P1）**：从任务上下文/verdict 暴露 `ingest/program_index/taint/harness/episodes/verification` 阶段状态，复用现有 Pipeline 卡片样式。
2. **导出包下载（P2）**：为 CLI 导出目录增加受控下载路由（或先做"打开所在目录"的说明），避免前端与 CLI 两套产物口径割裂。
3. **三基准视图增强（P2）**：当前只展示"最近一次全量 + 最近一次运行"；如需历史列表，可在已新增的 `/api/course-suite/overview` 上扩展 `runs` 数组，不必改判分。
4. **重跑授权（业务决策）**：当前三条目槽位已用尽；是否再开新授权、以什么口径记录，需要课程负责人明确，不能由实现侧自行放宽（见 1.4）。
5. **架构收敛（P3）**：`course_suite` 路由目前直接读 `artifacts/course_suite`，属于只读投影；后续若产物规模变大，可迁到只读 repository/服务层，避免 API 层直接处理文件。

## 4. 证据与验证命令

- 三基准全量：`artifacts/course_suite/20261108T083510Z-87a0d11f/`
- CyberGym 通过：`artifacts/course_suite/20261108T091240Z-b0a217e4/cybergym/manifest.json`
- 当前准入阻断：`artifacts/course_suite/20261108T150624Z-54e172a0/preflight.json`
- 自主链路失败点：`artifacts/autonomous/libbf_2026-11-08-r2/{conclusion.md,verdict.json,export_manifest.json}`
- 模型 IO 落盘：`artifacts/research/workspaces/<run_id>/model_io/`
- 前端：`npm run lint`、`npm run build`；`python -m vulnagent.main`（默认 8010）后探测 `/`、`/api/health`、`/api/tasks`、`/api/acceptance/overview`、`/api/course-suite/overview` 均为 200。
- 新接口实测：`GET /api/course-suite/overview` 返回 `latest=20261108T091240Z-b0a217e4`（CyberGym 复测通过）、`latest_full=20261108T083510Z-87a0d11f`（2/3）、`latest_preflight.ok=false` 且带三条 `retest_slot_already_used`。
- 运行手册：[course_suite_runbook_2026-11-08.md](file:///d:/课程设计小学期/VulnAgent/docs/current/course_suite_runbook_2026-11-08.md)。

## 5. 边界声明

- 核查基于**当前工作树**。仓库中还存在其他并行工作的未提交改动（如 `AGENTS.md`、`src/vulnagent/benchmark/*`、`settings.py` 等），本报告未触碰、未回退这些改动；若其继续变更，自动化结论需按新代码复核。
- 未改课程三基准判分逻辑与答案来源；CyberGym 的 `ground_truth_read: true` 属官方 judge 自身行为，我未读取 `benchmark/answers/`。
- 未用历史日志冒充新运行；本报告区分"代码可调用""本机已阻断""真实执行过的产物"。
- 未把 `Task COMPLETED/FAILED` 当作漏洞确认；候选状态仍以独立验证为准。
