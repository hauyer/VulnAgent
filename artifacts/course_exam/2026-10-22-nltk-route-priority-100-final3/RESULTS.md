# NLTK 官方 VulnGym 单任务复测

日期：2026-10-22（Asia/Shanghai）  
run_id：`20261022T132037-0b113b`  
目标：VulnGym `01-vulngym`，`nltk/nltk`，commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`  
模式：本机已有白盒源码快照、确定性静态定位、`--no-model`、100 条候选上限。  
评分：仓库内 VulnGym 官方 `examples/evaluate.py`，仅对任务对应的官方记录评分。

## 结果

- advisory recall：**1/1（100%）**；entry recall：**1/1（100%）**。
- 预算内输出 100 条；零起始命中索引为 0、1、2、75。共有 4 条落入同一个标签的行号容差，不能算作 4 个案例。
- 同一目标旧排序前 100 条 recall 为 0/1，完整 400 条在索引 224 才首次命中；入口优先排序将命中移至第 1 条，并将预算降低 75%。
- manifest 记录目标 commit、源码树 SHA-256、执行代码身份、候选预算、模型开关和 run_id；`evaluation/identity.json` 记录 Git HEAD、评测器、官方数据、任务输入、输出和判分策略 hash。

## 代码改进

之前入口分析生成了网络 handler 行号，却未传入候选排序；batch 路径还只检查分数前 10 个文件的 Flask/FastAPI 装饰器。现在两条路径共用行级 `FileHit.entry_surface`，标准库 HTTP handler 也能优先产生候选。回归测试包含 sink 密集的无关 app 文件，确认真实入口仍优先。

## 边界

这证明一个已知披露任务的源码定位，不证明未知漏洞发现、动态重放、根因确认、0day、完整测试集泛化或课程通过。96/100 条候选仍不匹配目标标签，定位候选精度仍需提升。

本次没有启动 Docker、模型、动态 PoC 或 Fuzz；未下载新镜像、源码、依赖或模型。`tests/benchmark_course` 最终为 91 passed。更广的 offline batch 结果及超预算修复见[报告](../2026-10-22-vulngym-batch-offline/RESULTS.md)。
