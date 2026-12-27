# VulnGym NLTK 课程样例真实 Docker 端到端记录

日期：2026-10-22

## 运行身份

- 本地运行目录：`2026-10-22-real-e2e-current`
- 目标：NLTK，课程固定提交 `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`
- 已有镜像：`vulngym/nltk-wordnet:40d0bc1d`，image ID `sha256:92f91b99bd8b9db0196c0b30158d0ca18e5771f94d5bc8ffe867506cce3f4754`
- 运行模型：未调用模型；使用当前课程脚本的 AgentRuntime 和源码分析器。
- 容器：本机回环地址 `127.0.0.1:8000`，512 MiB、1 CPU、128 PID 限制；容器已在复核后清理。
- 新材料、镜像和依赖下载：无。

## 实际执行结果

课程样例从 `prepare → discover → verify → export → evaluate` 顺序执行。准备阶段确认固定提交和白名单隔离通过。AgentRuntime 实际路由为 `planner → source_analysis → verification → reviewer → report`，没有执行课程样例之外的 Fuzz。

Discovery 产出 16 个候选。候选关联复核对 16 条记录逐一做路径筛选，其中 1 条匹配课程触发条件并通过 Docker 行为复核：启动后 `GET /` 和基线请求均返回 HTTP 200；候选请求导致服务断开；事后 `GET /` 连接失败；源码路径关联检查为真。其余 15 条没有候选关联的触发条件，均保留为 `not_verified`。

导出门禁接受 1 条、拒绝 15 条。拒绝原因是其 `entry_point` 文件证据缺失；没有为了提高召回而绕过门禁。对这 1 条导出结果运行课程官方 judge，退出码为 0，judge 输出单任务 advisory 命中 **1/1**、advisory recall **100%**。该分母只包含这一个 VulnGym 样例，不是官方 184 advisory 全集成绩。

Judge 的 `dynamic oracle=CONFIRMED` 是课程 judge 使用其预置触发行为确认该目标样例；候选关联的 Docker 复核结果则独立保存在 `verification/verification.jsonl`。二者都不是新漏洞或 0day 结论。

## 运行中修复

首次真实进入 `verify` 时，未传 `--trigger` 造成 `args.trigger is None`，脚本执行 `list(None)` 后异常退出，尚未发送触发请求。已改为对 `None` 使用课程默认触发条件，添加 `test_verify_uses_default_trigger_when_none` 并从复核阶段重跑。关联测试最终 **16 passed**（CyberGym runner 与 VulnGym runner 两个测试文件）。

## 边界

这是课程专用入口 `experiments.run_course_vulngym` 的真实闭环记录。它直接构造 `AgentRuntime`，将结果写到该运行目录的 JSON 文件；它没有经由 `bootstrap.build_profile_application → ApplicationServices → Orchestrator`，也没有使用共享 Task/Evidence/Context Repository。因此它证明课程适配链能工作，不能单独证明产品主链的正式任务存储、API 和报告投影已贯通。

此次没有运行全量 VulnGym、其他任务集合或课程全套 Benchmark；不能据此判断课程总要求或 10 个独立高危案例条件已满足。

## 原始证据

- `prepare/manifest.json`、`prepare/isolation.json`
- `discover/status.json`、`discover/agent_trace.jsonl`、`discover/candidates.jsonl`
- `verification/verification_report.json`、`verification/verification.jsonl`
- `export/export_manifest.json`、`export/findings.jsonl`
- `evaluate/judge_result.json`、`evaluate/judge.stdout.txt`、`evaluate/judge.stderr.txt`
- 实现与回归：[run_course_vulngym.py](../../../experiments/run_course_vulngym.py)、[test_run_course_vulngym.py](../../../tests/benchmark_course/test_run_course_vulngym.py)

