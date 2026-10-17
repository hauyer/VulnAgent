# VulnAgent

VulnAgent 是面向授权软件目标的多智能体漏洞分析课程项目。当前建设目标是让系统在有界实验环境中完成“侦察 → 定位 → 验证 → 报告”的可追踪闭环，重点研究内存安全缺陷、证据驱动的实验决策、独立复核和补丁对照。包版本当前为 `0.4.0`；版本号不代表课程要求已经完成。

## 从这里开始

- [最新课程高分指南（2026-10-17）](docs/current/course_high_score_guide_2026-10-17.md)：复审昨晚修改，核对教学池/官方成绩、正式复核与研究回合，给出 R0–R10 开发验收；课程测试仍暂缓。

- [课程达标审查与完整改进方案（2026-10-16）](docs/current/course_readiness_and_top_score_plan_2026-10-16.md)：最新代码/运行证据、课程差距与 W0–W10 开发验收；课程测试继续暂缓。

- [整体整改开发文档（2026-10-16）](docs/current/architecture_repair_plan_2026-10-16.md)：针对模块孤岛、重复编排和产物断链的实施顺序。

- [文档总入口](docs/README.md)：区分现行要求、当前目标和历史记录。
- [课程考核要求](docs/current/requirements.md)：按用户提供的 2026-10-12《课程考核.pptx》逐项摘录，附页码。
- [项目目标](docs/current/project_goal.md)：能力闭环和研究边界。
- [项目现状](docs/current/status.md)：最新复审摘要与按日期保留的阶段记录。
- [AGENTS.md](AGENTS.md)：仓库协作、公共协议、证据和授权约束。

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

需要 Python 3.11+；前端使用 Node.js。安装与启动：

```bash
python -m pip install -e ".[test,binary-analysis,report-export]"
npm ci
python -m vulnagent.main
```

后端默认地址为 `http://127.0.0.1:8000`，OpenAPI 为 `/docs`。若需前端开发模式，在另一终端运行 `npm run dev`。环境变量样例在 `.env.example`；真实密钥只能放在本地环境配置中，不得提交或写入日志。

冻结的有界运行默认值（与 `src/vulnagent/settings.py`、`src/vulnagent/agent_runtime/policies.py` 保持一致）：

```text
MAX_AGENT_STEPS=15
MAX_ROUTE_REPEATS=2
MAX_ANALYSIS_RETRIES=1
```

涉及代码修改时，常规工程检查为：

```bash
python -m pytest
npm run lint
npm run build
```

课程要求的测试集和 Benchmark 目前按用户安排暂缓；以上命令只是项目本身的工程检查，本次文档整理没有执行它们。测试结果与能力宣称必须对应同一代码版本、目标和运行记录。

## 授权与证据

动态分析只面向本人或实验室明确授权、可隔离的目标。不得默认执行未知二进制或对互联网目标扫描。报告中要区分静态线索、观察到的故障、独立复核结果与课程官方通过结果；预置输入、参考 PoC 和环境 smoke 不应记作自主发现。课程 PPT 的交付要求与当前能力缺口见[要求](docs/current/requirements.md)及[现状](docs/current/status.md)。
