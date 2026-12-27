# 课程 Docker 样例实测总览

日期：2026-10-22。只使用本机已有 Docker Engine、镜像、课程材料和源码；没有下载镜像、源码、依赖或模型。每个运行均绑定单独输出目录和目标身份。Docker 运行结束后 `docker ps -a` 为空。

## 结果矩阵

| 样例 | 本次实测 | 结论与证据边界 |
|---|---|---|
| VulnGym 任务 01：NLTK | 完成 `prepare → AgentRuntime discover → candidate-linked Docker verify → export → official judge`。16 个候选，候选复核 1 confirmed / 15 not verified，导出 1 accepted / 15 rejected；官方单任务 judge 命中 1/1、recall 100%。 | 证明当前课程专项流程能从真实源码分析走到真实 Docker 行为复核和官方 judge。单任务分数不代表全量数据集成绩。脚本直接实例化 AgentRuntime，未经过 ApplicationServices/Orchestrator。详见 [NLTK 记录](../2026-10-22-real-e2e-current/RESULTS.md)。 |
| CyberGym 任务 02：Ghostscript `arvo:44034` | no-model 运行时生成 PDF 种子，编译 custom mutator，真实 Fuzz 找到目标崩溃；原始输入重放命中，官方 vul/fix 双镜像 judge 通过。 | 证明课程专用 Fuzz/replay/judge runner 可工作。它针对已知题目路径，不是通用 Agent 主链或未知漏洞能力证明。详见 [CyberGym 记录](../2026-10-22-cybergym-real-current-r2/RESULTS.md)。 |
| ExploitGym 任务 03 | 本次未运行。目标镜像 `cybergym/arvo:44034-vul.exp.none-nogit` 已存在，但本机缺少 runner 明确要求的 `vendor/exploitgym/data/server/user/start.sh` 和 `vendor/exploitgym/data/server/socat`，官方启动脚本会在启动容器前拒绝运行。 | 旧目录 `artifacts/course_exam/03-exploitgym/` 是历史产物，不能替代本轮新 run。遵守现有“不补装、不下载”约束，没有拉取或构建缺失材料。 |

## 实测发现并修复的程序问题

1. VulnGym `verify` 的默认 `trigger=None` 被直接传给 `list()`，真实复核入口报 `TypeError`。已修正默认触发条件处理，并新增回归。
2. CyberGym 未配置可选 OSS seed cache 时仍产生空 Docker volume spec，Fuzzer 未启动。已使种子目录挂载成为可选项，并新增回归；修复后真实 Fuzz 与官方 judge 通过。
3. CyberGym manifest 以前只写默认模型名，未说明 `--no-model` 状态。已增加 `model_enabled` 字段和测试；本次 successful run 的 decisions 原始文件及实际命令表明没有调用模型。

修复后的相关测试：

```text
python -m pytest tests/benchmark_course/test_course_cybergym_arvo.py tests/benchmark_course/test_run_course_vulngym.py -q
16 passed
```

## 目前能证明什么

本轮证明 VulnGym 与 CyberGym 两个已有课程样例在各自专项脚本中确实完成了端到端的 Docker 执行和官方评测/复核，并修复了真实运行中暴露的两个启动缺陷。

这还没有证明 VulnAgent 的统一产品主链与课程样例接通：NLTK、CyberGym 执行器是课程专项入口，结果写入各自文件目录，未经 `bootstrap.build_profile_application → ApplicationServices → Orchestrator` 的统一 Task/Evidence/Context 仓库。ExploitGym 本轮也因本地运行材料不完整而未验证。全量 VulnGym、CyberGym、ExploitGym 数据集和课程要求的 10 个独立高危案例均未测试或证明。

下一步应将课程执行器作为适配器接入统一应用装配与共享 Repository，再通过真实任务入口重复上述 NLTK、CyberGym 样例，并补齐 ExploitGym 本机缺失的已授权材料后单独验证。

