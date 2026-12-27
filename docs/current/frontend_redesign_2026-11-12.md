# 前端重做记录（2026-11-12）

## 目标

把上一版课程的前端（以“源码 / 二进制 / 加壳三类漏洞测试工作台”为默认页）改为当前课程的
“漏洞挖掘智能体”工作台：三基准判分、10 例案例台账、Agent 运行与证据，一屏能看懂
“做到哪一步、还差什么、证据在哪”。

## 信息架构

| 页面 | 作用 | 数据来源 |
|---|---|---|
| 课程总览 | 2/10 进度、三基准条件、最近运行、闭环能力、最近案例、阻断 | `/api/course-cases/overview`、`/api/course-suite/overview`、`/api/tasks` |
| 三基准 | VulnGym / CyberGym / ExploitGym 卡片、全量与复测表、preflight、口径 | `/api/course-suite/overview`、`/api/course-cases/overview` |
| 案例台账 | 逐例筛选、资格、CWE、严重度、根因、官方判分；右侧详情抽屉 | `/api/course-cases/overview` |
| Agent 运行 | 任务列表、状态、错误、事件、证据/候选计数、旧版证据/报告入口 | `/api/tasks`、`/api/tasks/{id}/events|findings|evidence` |
| 旧版实验台 | 上一版 10 个页面入口（testlab / acceptance / dashboard / …） | 原组件，保留对照 |

## 入口与深链

- 主入口：`http://127.0.0.1:8010/`（现在是新的 React 工作台）
- CLI 终端页：`http://127.0.0.1:8010/terminal.html`（顶栏仍有入口）
- 深链：`/?tab=overview|benchmarks|cases|runs|legacy|testlab|...`
- 旧的 `?legacy=1` 仍可打开同一个 React 应用（不再作为唯一入口）

## 后端新增

`GET /api/course-cases/overview`（[course_cases.py](../../src/vulnagent/api/routes/course_cases.py)）：

- 只读 `artifacts/course_cases_ledger.json`，不写台账、不跑目标、不改判分；
- 逐例调用 `evaluate_course_eligibility`，返回 requirements / counts / cases；
- 缺失或损坏时 `available=false`，不伪造数字；
- 已在 [app.py](../../src/vulnagent/api/app.py) 注册（含 `/api` 前缀）。

## 前端文件

- 入口/壳：[App.tsx](../../frontend/src/App.tsx)
- 侧边栏：[CourseSidebar.tsx](../../frontend/src/components/course/CourseSidebar.tsx)
- 总览：[CourseOverview.tsx](../../frontend/src/components/course/CourseOverview.tsx)
- 三基准：[CourseBenchmarks.tsx](../../frontend/src/components/course/CourseBenchmarks.tsx)
- 案例台账：[CourseCases.tsx](../../frontend/src/components/course/CourseCases.tsx)
- Agent 运行：[CourseRuns.tsx](../../frontend/src/components/course/CourseRuns.tsx)
- 旧版入口：[CourseLegacy.tsx](../../frontend/src/components/course/CourseLegacy.tsx)
- 基础 UI：[ui.tsx](../../frontend/src/components/course/ui.tsx)
- 主题：[index.css](../../frontend/src/index.css)（浅色画布 + 深色侧栏，移除默认 beige）

任务列表会排除 pytest 临时目录、fixture、safe-mock、source_demo、samples 等噪声任务，
最多展示最近 20 条；原始任务仍保留在 API 与旧版页面。

## 验证

```text
npm run lint                 # tsc --noEmit 通过
npm run build                # vite build 通过；dist 已更新
pytest tests/contracts tests/architecture -q   # 109 passed
GET /                        # 200，引用新 JS
GET /api/course-cases/overview # 200，18 条 / eligible 2 / official 3
```

截图（headless Edge）：
`artifacts/frontend_smoke_2026-11-12/frontend_final.png`、`frontend_benchmarks.png`、
`frontend_cases.png`、`frontend_runs_v2.png`、`frontend_legacy.png`、`frontend_testlab.png`。

## 边界

- 旧版页面仍保留在“旧版实验台”，带黄色“旧版页面”提示；其数字不改变课程台账/官方判定。
- 三基准与案例页只读产物，不提供“一键重跑”按钮；重跑仍走 CLI/正式授权与一次性槽位。
- 新页面不重算判分；`eligible` 来自 `evaluate_course_eligibility`，不是前端推断。
