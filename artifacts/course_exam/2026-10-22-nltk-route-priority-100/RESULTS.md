# NLTK 官方 VulnGym 单任务定位复测

日期：2026-10-22（Asia/Shanghai）  
目标：VulnGym `01-vulngym`，`nltk/nltk`，commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`  
运行：`20261022T124340-fa1cde`  
模式：现有源码快照、确定性静态定位、`--no-model`、最多 100 条候选。  
判分：仓库内 `vendor/VulnGym/examples/evaluate.py`，仅对该任务对应的官方记录评分。

## 结果

| 指标 | 旧排序：前 100 条 | 入口优先：100 条 |
|---|---:|---:|
| 官方 advisory recall | 0/1 | 1/1（100%） |
| 官方 entry recall | 0/1 | 1/1（100%） |
| 首个命中候选（零起始索引） | 未命中 | 0 |
| 候选总数 | 100 | 100 |

旧排序完整 400 条结果的命中索引为 224、225、226、299（零起始）；入口优先排序的 200 条试跑命中索引为 0、1、2、75，100 条复跑仍命中。100 条结果里有 4 条定位在官方容差内，均对应同一个已知披露记录；这不是 4 个漏洞或 4 个独立案例。

官方评测输入 `evaluation/entries.target.jsonl` 是在盲分析运行结束后，从本地官方数据中筛出的单任务判分记录；它只被独立 evaluator 使用，不进入目标运行的输入/模型上下文。运行 manifest 记录 `ground_truth_read=false`、`leak_clean=true`、`revision_ok=true`、`model_used=false`。

## 实现改动

`CourseExamRunner._map_attack_surface` 原本产出网络入口文件，但调用者丢弃了返回值。现在返回结果进入 `_localize`，对应 `FileHit` 标记 `entry_surface` 并提升为候选重点；共享 `synthesize_findings` 将观察到的网络入口放在通用高密度文件之前，同时保留有限数量的其他高分文件作回退。决策轨迹会记录识别到的入口文件和排序后的头部文件。

新增回归测试构造一个包含大量 `os._exit` 的同名噪声 app 文件，确认只有观察到 HTTP 入口的文件进入第一个候选。该改动修复了“程序理解结果没有消费者”的断点；它没有把静态入口当作可达性或漏洞确认。

## 验证与限制

- 同一 NLTK 源码快照旧基线：400 条结果、官方单任务 recall 1/1；但前 100 条 recall 为 0/1。
- 新实现以 100 条预算运行，官方单任务 recall 1/1；相对旧全量候选数减少 75%。
- `tests/benchmark_course`：87 passed。
- 未启动 Docker：本机 Docker Desktop daemon 无法启动。未使用外部模型：本机 Ollama 服务未运行。
- 未下载镜像、源码、依赖或模型；未执行动态 PoC、fuzz、ExploitGym 或全量 70 条 VulnGym 批处理。
- 该结果是单个已知披露任务的源码定位复测。它不证明 0day 发现能力、动态触发、根因独立确认、修复有效、全数据集泛化或课程达标，也不能据此把 100 条设为所有目标的通用最佳预算。

## 产物

- 基线运行：`../2026-10-22-nltk-real-baseline/`
- 入口优先 200 条试运行：`../2026-10-22-nltk-route-priority/`
- 入口优先 100 条正式复测：本目录的 `manifest.json`、`discover/decision_trace.json`、`export/findings.jsonl`、`evaluation/report.json`
- 同预算基线对照：`evaluation/baseline-first-100-report.json`
