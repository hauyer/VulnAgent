# NLTK 官方 VulnGym 单任务定位复测

日期：2026-10-22（Asia/Shanghai）  
run_id：`20261022T124603-4d620a`  
目标：VulnGym `01-vulngym`，`nltk/nltk`，commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`  
配置：复用本机已有白盒源码快照，`--no-model`，`max_findings=100`。  
评分：本地仓库内 VulnGym 官方 `examples/evaluate.py`，对任务对应的单条官方记录评分。

## 结果

| 对照 | Findings | advisory recall | entry recall | 首次命中索引（零起始） |
|---|---:|---:|---:|---:|
| 旧排序的前 100 条 | 100 | 0/1 | 0/1 | 未命中 |
| 入口优先的新运行 | 100 | 1/1（100%） | 1/1（100%） | 0 |

更早的 400 条旧排序全量结果直到索引 224 才首次命中；入口优先的 200 条试跑命中索引为 0、1、2、75。最终 100 条结果中有 4 条候选落入同一个官方记录的行号容差，不代表 4 个案例或 4 个漏洞。

运行 manifest 记录 `revision_ok=true`、`leak_clean=true`、`ground_truth_read=false`、`model_used=false`。官方标签数据在盲定位运行结束后才由独立 evaluator 使用；目标运行未将标签文件传给发现器。目标源码树 SHA-256、影响运行的本地代码文件及其组合 SHA-256、Git HEAD、官方评测器/数据/输入/输出 hash 和判分策略均在 `manifest.json` 与 `evaluation/identity.json` 中。

## 修改内容

程序理解阶段之前计算了真实网络入口文件，但丢弃了结果。现在 `CourseExamRunner` 将该结果传入定位器，标记 `FileHit.entry_surface` 并在候选合成时优先扫描入口文件；高分通用模块仍作为有界回退。决策轨迹记录入口识别和排序结果。

新增回归测试用 sink 密集、同名 app 的无关文件作干扰，验证有证据的 HTTP 入口能进入第一条候选；并检查 manifest 带目标树 hash、执行代码 hash 和实际候选预算。

## 环境与边界

- 最终官方评测：单任务 advisory/entry recall 均为 1/1（100%）。这证明的是已知披露样例的白盒定位，不证明独立漏洞发现、动态复现、0day 或整套课程要求。
- 工程回归：`tests/benchmark_course` **87 passed**。
- Docker Desktop daemon 无法启动；Ollama loopback 服务未运行。本次没有用模型、动态 PoC、Fuzz、CyberGym 或 ExploitGym。
- 未下载新镜像、源码、依赖或模型；没有运行全部 VulnGym 批处理。
- 不把单任务 100 条预算推广为所有目标的通用最佳值；批量泛化、模型辅助排序、真正动态验证仍需分别测量。

## 核心产物

- `manifest.json`：目标 commit、源码树摘要、执行代码摘要、模型/预算配置和 run_id。
- `discover/decision_trace.json`：入口事实与排序记录。
- `export/findings.jsonl`：100 条盲定位候选。
- `evaluation/report.json`：官方 VulnGym 单任务评分。
- `evaluation/baseline-first-100-report.json`：旧排序同预算对照评分。
- `evaluation/identity.json`：Git HEAD、评测器、评测数据、任务输入及输出身份。
