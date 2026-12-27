# NLTK 官方 VulnGym 单任务复测

日期：2026-10-22（Asia/Shanghai）  
run_id：`20261022T131835-c92b76`  
目标：VulnGym `01-vulngym`，`nltk/nltk`，commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`  
方式：本机已有白盒快照、确定性静态定位、`--no-model`、100 条候选上限。  
评分：官方 `vendor/VulnGym/examples/evaluate.py`，使用该任务单条评测记录。

## 结果

- 官方 advisory recall：**1/1（100%）**；entry recall：**1/1（100%）**。
- 命中候选零起始索引：0、1、2、75；预算内共输出 100 条。
- 同一代码修复前，旧排序输出 400 条才在索引 224 首次命中；前 100 条为 0/1。入口优先版本 100 条内第 1 条命中，候选数减少 75%。
- `manifest.json` 绑定目标 commit、源码树 SHA-256、定位代码 SHA-256、预算、模型开关和 run_id；`evaluation/identity.json` 绑定评测脚本、官方数据、任务输入、评测输出及策略 hash。

## 改动

程序理解阶段检测的标准库 HTTP 入口之前没有影响候选生成。现在共享 `FileHit` 保存 entry surface 标志和具体入口行，排序器优先处理观察到的入口；CourseExamRunner 继续把自己的入口表明确传给定位阶段。回归测试加入 sink 密集的无关 app 文件，验证它不能压住实际 HTTP handler。

## 范围边界

这只是一个已知披露任务的源码定位成绩，不证明独立漏洞发现、动态触发、根因确认、0day、全数据集泛化或课程整体达标。96/100 条候选没有落入该条官方标签的 ±5 行位置范围，候选精度仍低。

Docker Desktop daemon 和 Ollama 服务均不可用；本次未运行 Docker、模型、动态 PoC、Fuzz、CyberGym 或 ExploitGym，未下载任何材料。`tests/benchmark_course` 的最终结果为 90 passed，见[离线批测与预算修复报告](../2026-10-22-vulngym-batch-offline/RESULTS.md)。
