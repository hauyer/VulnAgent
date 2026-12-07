# VulnAgent

VulnAgent 是面向授权软件目标的多智能体漏洞分析课程项目。当前建设目标是让系统在有界实验环境中完成“侦察 → 定位 → 验证 → 报告”的可追踪闭环，重点研究内存安全缺陷、证据驱动的实验决策、独立复核和补丁对照。包版本当前为 `0.4.0`；版本号不代表课程要求已经完成。

## 从这里开始

- [当前项目结构、主链和本机已有材料索引](docs/current/repository_organization_2026-10-20.md)：正式 API/CLI/UI 入口、此前已打通的能力、已下载源码的实际消费者与归档位置。
- [最新交付与验证口径（2026-12-05）](docs/current/status.md)：15 例经正式验证的独立报送 Benchmark（VulnGym 8 / CyberGym 6 / ExploitGym 1）与 4 例独立 0day 的权威统计、推理契约升级和已知边界；逐案证据索引见 [artifacts/course_delivery/INDEX.md](artifacts/course_delivery/INDEX.md)。
- [三基准课程自动化运行手册（2026-11-08）](docs/current/course_suite_runbook_2026-11-08.md)：新机器前置、VulnGym 服务启动、Docker 镜像、DeepSeek 配置、历史库状态与产物判读。
- [项目现状](docs/current/status.md) · [现行课程要求](docs/current/requirements.md) · [文档索引](docs/README.md) · [架构文档](docs/01_architecture/) · [开发记录](docs/05_development/README.md) · [历史归档说明](docs/archive/README.md) · [开发规则](AGENTS.md)。

此前 README 中的 WP0–WP8、V0.1–V0.6 和课程测试叙述保存在[历史快照](docs/archive/pre_2026-10-15/README.md)。这些记录不能作为当前课程通过证明。

## 系统结构

```text
授权目标与固定版本
  → 入口/调用点与程序理解
  → Agent 假设和受控实验规划
  → 静态分析 / 二进制分析 / Fuzz 观测
  → 统一候选与原始证据
  → 独立验证及必要的修复对照
  → 案例与报告
```

正式候选采用统一协议，发现模块不直接确认漏洞；Verification 负责最终状态。外部模型、解析器、Fuzz 引擎和二进制工具位于 Adapter 边界之后。详细模块说明见[架构文档](docs/01_architecture/)与[协议](docs/02_protocol/)。目前部分研究模块尚未完整接入正式主链，具体缺口以[现状页](docs/current/status.md)为准。

## 本地开发

需要 Python 3.11+；前端使用 Node.js。本工作区已有本机依赖目录，先复用现有环境，不要为了启动项目重复下载依赖。未经用户明确要求，不运行 `pip install`、`npm ci`、`git clone` 或 `docker pull`。启动服务：

```bash
python -m vulnagent.main
```

后端默认地址为 `http://127.0.0.1:8010`，OpenAPI 为 `/docs`。默认端口刻意避开 VulnGym 课程服务占用的 `8000`；可用 `VULNAGENT_HOST` / `VULNAGENT_PORT` 覆盖。若需前端开发模式，在另一终端运行 `npm run dev`。环境变量样例在 `.env.example`；真实密钥只能放在本地环境配置中，不得提交或写入日志。

交付包、前端与容器的常用校验/构建入口：

```bash
# 1. 交付包校验（单源只读投影，必须输出 CHECK OK）
python scripts/build_course_delivery.py --check

# 2. 新前端构建与启动
npm run build
python -m vulnagent.main
# 访问 http://127.0.0.1:8010：总览驾驶舱 / 案例与推理剧场 / 三基准实验台 / 实时任务控制台

# 3. Docker 可复现构建与运行参考（需联网环境按需构建；运行时按需挂载交付包）
docker build -t vulnagent:0.4.0 .
docker run --rm -p 8010:8010 -v ./artifacts/course_delivery:/app/artifacts/course_delivery:ro vulnagent:0.4.0
```

### 执行 profile

`build_profile_application` 支持以下 profile，默认 `v03-source`（既有行为不变）：

| profile | 用途 | 信任根 | 与相邻 profile 的差异 |
|---|---|---|---|
| `mock` | 确定性替代能力，供架构/契约与无外部工具环境使用 | 无外部工具 | 不能作为真实发现证据 |
| `v03-source` | 源码/二进制分析、可选受控动态测试、正式验证与报告 | Docker 隔离执行 | 默认 profile |
| `research` | 项目准入、Harness、构建与回合执行 Adapter | Docker 隔离执行 | 研究任务需 `metadata.analysis_mode="research"` |
| `native` | 本机 Windows 原生 clang/ASan/libFuzzer 发现侧 | 固定绝对路径的 MSVC-target 工具链（不读 PATH） | 必须显式开启（`--profile native` + `analysis_mode="native_fuzz"`），且**不会**自动回退到 Docker |

`native` profile 在启动期执行真实预检；工具链、ASan 运行时或故意越界探针任一不通过即结构化拒绝启动。预检命令：

```bash
python -m vulnagent.automation native-preflight
```

已有课程案例材料可通过正式 automation CLI 导入共享 Task/Evidence/Context 仓库：

```bash
python -m vulnagent.automation --import-course-materials --materials-root . --import-out artifacts/case_import
```

独立进程导入前需在本机配置 `STORAGE_BACKEND=sqlite`，并将 `SQLITE_PATH` 指向 API 使用的同一数据库；传入已装配的进程内 `ApplicationServices` 时可使用该实例自己的存储。该命令只读取已有材料并保存为待独立复核的 `CANDIDATE`，不运行目标、不确认漏洞，也不代表课程资格。旧的 `experiments.course.import_existing_cases_to_ledger` 入口保留为兼容转发。

研究 CLI 可为已授权目标显式提供受限输入配方，供现有 Discovery targeted probe 在 callsite 和语义校验通过后生成边界输入。此选项本身不会启用动态执行；动态运行仍需单独提供 `--execute` 和课程/本地目标授权。配方文件最多 32 KiB、64 项，只接受稳定 `cs-<12位小写十六进制>`、相对 `file:line` 或 `default` 键，以及已实现的 JSON 容量或二进制长度字段格式。例如：

```json
{
  "default": "json_field=data; capacity=64; length_unit=utf8_bytes",
  "src/parser.c:42": "json_field=payload; capacity=128; length_unit=utf8_bytes"
}
```

```bash
python -m vulnagent.automation --target ./authorized-source --out artifacts/run --target-input-constraints ./target-input-constraints.json
```

二进制配方使用明确的字节布局声明，例如：

```json
{
  "src/record.c:17": "binary_length_field_offset=2; width=1; endian=little; capacity=8; payload_offset=3; magic_hex=5243; length_unit=bytes"
}
```

拒绝重复 JSON 键、越界路径键、自由文本和不支持的配方。原文件路径不进入结果；规范化配方内容摘要写入 `run_identity.json`。二进制配方还需经现有 ProgramIndex 语义绑定门校验，声明本身不会证明输入可达或漏洞存在。`experiments/research/run_helper_ablation.py` 也接受同一选项；它将规范配方复制到实验目录并要求所有 arm 的 RunIdentity 摘要匹配，配方漂移会停止剩余对照臂。

固定版本修复验证可使用 `--legal-samples <manifest.json>` 声明合法回归输入。清单只接受相对清单目录的普通文件路径、最多 16 个样本、单个最多 4 MiB、总计最多 16 MiB；每项必须声明 `behavior_oracle` 支持的可执行 oracle。每个样本的完整 SHA-256 在 Task 创建前封存，Discovery 构造 ReplayJob 和独立 Verification 执行前会重新核验；样本缺失、漂移或 oracle 不可评估时不会把修复记为通过。该选项只声明验证输入，不授权执行目标；执行仍需 `--execute` 与明确的本地授权。例如：

```json
{
  "samples": [
    {
      "path": "fixtures/valid-packet.bin",
      "expected_behavior": "valid packet is accepted",
      "oracle": {"oracle_type": "exit_code", "allowed_codes": [0]},
      "required": true
    }
  ]
}
```

```bash
python -m vulnagent.automation --target ./authorized-source --out artifacts/run --provider deepseek --legal-samples ./regression.json
```

显式选择 `--provider deepseek` 时，研究 CLI 使用 DeepSeek API 作为主推理服务，并关闭本地 3B/7B critic、fact-extractor 与旧 assistant 辅助角色；不会因本机 `.env` 配置而切回本地辅助模型。

已持久化 Task 可通过 automation CLI 从 Orchestrator 验证过的 Agent READY 边界，或已保存完整回执的 FuzzAgent 结果边界继续：

```bash
python -m vulnagent.automation --resume-task-id <task-id> --out artifacts/recovered-task
```

CLI 沿用环境配置的存储后端；要让新建的独立 CLI Task 可在进程退出后恢复，需在创建时配置 `STORAGE_BACKEND=sqlite`，并让 `SQLITE_PATH` 指向后续恢复也会使用的数据库。持久化模式也沿用配置中的稳定 `RESEARCH_WORKSPACE_ROOT`，不随 `--out` 导出目录改变。恢复时目标、模型、预算和授权沿用 Task 中保存的值，恢复命令不接受覆盖。若 Task 的执行租约仍被占用，恢复命令默认等待最多 95 秒；可用 `--resume-wait-seconds` 设置 0–3600 秒，0 表示立即返回。等待时间计入原 Task 的总时限。结果未知的 `in_progress` 动作和当前仍关闭的 Longhaul Campaign 不会自动重放或续跑。

冻结的有界运行默认值（与 `src/vulnagent/settings.py`、`src/vulnagent/agent_runtime/policies.py` 保持一致）：

```text
MAX_AGENT_STEPS=15
MAX_ROUTE_REPEATS=2
MAX_ANALYSIS_RETRIES=1
```

涉及代码修改时，按改动范围运行工程检查；课程测试集、Benchmark 和真实目标运行仍须等待用户恢复安排：

```bash
python -m pytest tests/contracts tests/architecture -q
npm run lint
npm run build
```

测试结果与能力宣称必须对应同一代码版本、目标和运行记录。更多验证边界见[开发规则](AGENTS.md)。

## 授权与证据

动态分析只面向本人或实验室明确授权、可隔离的目标。不得默认执行未知二进制或对互联网目标扫描。报告中要区分静态线索、观察到的故障、独立复核结果与课程官方通过结果；预置输入、参考 PoC 和环境 smoke 不应记作自主发现。课程 PPT 的交付要求与当前能力缺口见[要求](docs/current/requirements.md)及[现状](docs/current/status.md)。
