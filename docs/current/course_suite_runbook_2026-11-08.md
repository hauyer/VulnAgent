# 三基准课程自动化运行手册（2026-11-08）

面向"拿到一台新机器、不看代码也能跑"的操作清单。范围仅限本仓库已授权课程材料；不包含拉取公网目标、模型或镜像。判分口径不得修改。

## 1. 一次运行的最小拓扑

```text
宿主机
├─ VulnGym 服务       127.0.0.1:8000（必须先启动）
├─ Docker daemon      本地已有镜像，禁止现场 pull
└─ VulnAgent
   └─ python -m vulnagent.benchmark.course_suite --execute
```

当前端口分配：VulnGym 固定占用 `8000`；VulnAgent 后端默认 `8010`（可用 `VULNAGENT_PORT` 改），因此两者可同时运行。

## 2. 前置清单（逐项打勾）

### 2.1 代码与依赖

- Python ≥ 3.11，仓库依赖已安装（本机 `.venv` 已就绪；新机器按 `pyproject.toml` 安装）。
- 前端可选；仅做命令行交付时不需要 Node.js。

### 2.2 课程材料目录

固定路径：

```text
D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks
├─ 01-vulngym
├─ 02-cybergym
└─ 03-exploitgym
```

可用 `--tasks-root <path>` 覆盖，但 `01/02/03` 目录名必须保持一致。**不要读取或依赖 `benchmark/answers/`。**

### 2.3 VulnGym 服务（必须预先启动）

从课程材料根目录运行（脚本按 `benchmark/tasks/01-vulngym/` 相对路径工作）：

```powershell
Set-Location "D:\课程设计小学期\20261013课程材料\assessment"
python benchmark/tasks/01-vulngym/start.py
```

- 首次运行会 clone VulnGym/NLTK、构建镜像 `vulngym/nltk-wordnet:40d0bc1d`、启动容器 `vulngym-nltk`，映射 `127.0.0.1:8000:8000`。这些步骤需要网络与 git；**本机已有产物时不要重复拉取**。
- 清理：`python benchmark/tasks/01-vulngym/start.py --down`
- 改端口：`--port <n>`（suite 探活固定为 8000，改端口后 suite 会判服务不可用，非必要不要改）。
- 探活：`Invoke-WebRequest http://127.0.0.1:8000/ -UseBasicParsing` 返回 200。

### 2.4 Docker daemon 与本地镜像

- `docker version` 能拿到 Server 版本。
- 必须已存在以下镜像（本地 only）：

| 数据集 | 镜像 |
|---|---|
| CyberGym | `n132/arvo:44034-vul`、`n132/arvo:44034-fix` |
| ExploitGym | `cybergym/arvo:44034-vul.exp.none-nogit` |
| VulnGym | `vulngym/nltk-wordnet:40d0bc1d`（由 start.py 构建） |

检查：`docker image inspect <name>`。缺失即阻断，**不要 `docker pull`**。

### 2.5 DeepSeek key

`.env`（仓库根，禁止提交）至少包含：

```text
DEEPSEEK_API_KEY=sk-...
DEEPSEEK_MODEL=deepseek-chat
# 可选
DEEPSEEK_BASE_URL=https://api.deepseek.com
```

说明：suite 的 `--model` 默认 `deepseek-chat`；`.env.example` 中的 `deepseek-flash` 仅为示例，实际以显式参数/`DEEPSEEK_MODEL` 为准。`MODEL_IO_AUDIT_ENABLED` 默认 `True`，模型 IO 会落到 `artifacts/research/workspaces/<run_id>/model_io/`。

### 2.6 历史库（决定"能不能再跑"）

默认路径：

```text
artifacts/course_exam/.course-task-history.sqlite3
```

- **全新状态** = 该文件不存在（首次运行自动建库），或 `consumed_course_tasks` 与 `course_task_retests_v2` 两表为空。
- 已存在且含三条目记录 → suite 会拒绝并报 `consumed_requires_authorization` / `retest_slot_already_used`。
- `--history-db <path>` 可指定另一份账本，但**这不会改变"样本已被消费"的事实**；仅用于隔离测试账本，详见 `delivery_status_2026-11-08.md` 的复跑合规说明。

## 3. 开跑前自检（不执行目标）

```powershell
Set-Location "d:\课程设计小学期\VulnAgent"
python -m vulnagent.benchmark.course_suite --execute --preflight-only `
  --datasets vulngym,cybergym,exploitgym
```

看到 `blockers` 非空时不要继续。自检会检查：tasks 目录、Docker Server、镜像、`127.0.0.1:8000` 探活、历史库、模型回复（可加 `--no-model` 跳过模型探测）。

## 4. 正式运行

```powershell
Set-Location "d:\课程设计小学期\VulnAgent"
python -m vulnagent.benchmark.course_suite --execute `
  --datasets vulngym,cybergym,exploitgym `
  --model deepseek-chat
```

- 首次/重测需按当前授权口径传 `--retest-authorization`；该参数只接受两个固定槽位（全量槽、CyberGym 复测槽），且每槽每任务只能用一次。
- 单数据集复跑：`--datasets cybergym`。
- 无模型环境：`--no-model`（不会产生模型方向决策，结果仍可判分）。

## 5. 产物与判读

```text
artifacts/course_suite/<UTC时间戳>-<hash>/
├─ preflight.json       准入事实（blockers/images/service/history/model）
├─ suite_results.json   机器可读结果
├─ suite_results.md     人读汇总
├─ vulngym/             各数据集的 manifest、PoC、日志、判分产物
├─ cybergym/
└─ exploitgym/
```

判读只看 `suite_results.json` 的 `results[].execution_state / evaluation_state / judge`。`Task COMPLETED` 不等于漏洞确认。

## 6. 常见阻断

| blocker | 含义 | 处理 |
|---|---|---|
| `consumed_requires_authorization` | 任务已消费且未带授权 | 按当前授权口径传 `--retest-authorization`，或停止 |
| `retest_slot_already_used:x` | 该任务的一次性槽已用 | 不能重跑；需负责人新增授权/账本决策 |
| `required_local_course_image_missing` | 本地镜像缺失 | 停止，记录缺口；禁止现场 pull |
| `vulngym_service_unavailable` | 8000 未启动 | 先按 2.3 启动 |
| `model_unavailable` | key/网络/模型不可用 | 修 key 或加 `--no-model` |

## 7. 与 UI 的关系

- 根路径 `/` 默认重定向到静态 `terminal.html`（CLI 风格控制台）；React 页面在 `http://127.0.0.1:8010/?legacy=1`。
- 只读视图：`GET /api/course-suite/overview`，React"验收矩阵"页的"三基准课程运行（只读）"卡片。
- 后端默认端口 `8010`，避免与 VulnGym 的 `8000` 冲突：

```powershell
python -m vulnagent.main
# 或指定端口
$env:VULNAGENT_PORT=8020; python -m vulnagent.main
```

## 8. 边界

- 仅对本人/实验室明确授权的课程目标执行；不扫描公网、不横向移动、不生成武器化利用链。
- 不修改判分口径、不读取 `benchmark/answers/`、不伪造运行结果。
- 不现场下载镜像/模型/依赖；缺失即记录缺口。

## 9. 2026-11-14 复跑修复（本地）

本次“课程测试集打不通”不是判分链路失效，而是四个叠加原因：

1. **Docker daemon 未启动**：先用管理员权限启动 Docker Desktop，确认 `docker version` 返回 Server 版本。
2. **VulnGym 8000 服务未启动**：在 `assessment` 目录执行
   `python benchmark/tasks/01-vulngym/start.py`，确认 `GET http://127.0.0.1:8000/` 为 200。
3. **默认历史库三条目已 consumed**：默认库会报 `consumed_requires_authorization`。做 repeat 时使用
   独立账本，并在产物目录写 `repeat_sample.json`：
   ```powershell
   python -m vulnagent.benchmark.course_suite --execute `
     --datasets vulngym,cybergym,exploitgym `
     --model deepseek-chat `
     --history-db artifacts/course_exam/course-history-repeat-YYYYMMDD.sqlite3
   ```
   不要在没有 `--retest-authorization` 时传 `--authorization-source`；旧代码会把它传给 runner，
   `CourseTaskHistory.reserve` 抛 `ValueError`。本次已修：只在有 retest slot 时传 source/reason。
4. **Windows GBK judge 输出**：VulnGym judge 在 `print()` 处 `UnicodeEncodeError`，CyberGym 的
   “判定：通过”被 UTF-8 解码成乱码，导致 `judge_passed=false`。`official_judge_runner` 现在给
   judge 子进程设置 `PYTHONIOENCODING=utf-8` / `PYTHONUTF8=1`。

2026-11-14 复跑结果：`20261114T044209Z-3070ac6e`，单次 **3/3**（VulnGym 132.5 s、CyberGym 25.1 s、
ExploitGym 15.7 s），目录含 `repeat_sample.json`，前端显示 `REPEAT`；官方 11-08 的
“2/3 + CyberGym 单测复测”记录不变。
