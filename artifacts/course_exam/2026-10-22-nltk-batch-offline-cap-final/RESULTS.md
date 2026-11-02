# NLTK VulnGym batch-path offline复测

日期：2026-10-22（Asia/Shanghai）  
run_id：`20261022T132031-41e580`  
目标：VulnGym `entry-00319` / `GHSA-JM6W-M3J8-898G`，nltk commit `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e`  
执行：现有缓存、`--offline-cache`、`--no-model`、`max_findings_per_entry=100`。

## 结果

- 输出严格为 **100** 条，配置上限贯穿基础候选、静态增强和最终导出。
- 官方完整数据集评测口径：advisory recall **1/184**，entry recall **1/408**；这是本轮只选中一个已知披露任务的结果。
- 选中任务的入口定位：官方单任务评测 **1/1 advisory、1/1 entry**；batch findings 在完整 evaluator 输出中命中索引 0、1、2。
- `source_downloads_enabled=false`，缓存快照 SHA-256 为完整摘要；manifest 记录 run_id、Git HEAD、代码文件组合 hash、配置、findings hash、官方 entries hash 和 evaluator hash。

## 与预算缺陷的关系

此前对 74 个目标的离线真实批测配置 100 条/目标，却因 `_static_augment` 绕过上限而输出 215,944 条。现已在基础候选与静态增强之间划分预算，并对最终结果再截断。真实 NLTK batch 路径在修复后验证不超限且仍命中对应任务；单测进一步以 5 条总预算验证两阶段共用限制。

共享 `FileHit` 现在携带标准库 HTTP handler 和常见路由的行级入口事实。候选排序、静态增强都能消费这些事实；NLTK `BaseHTTPRequestHandler.do_GET` 不会因为没有 Flask/FastAPI 装饰器而被漏掉。离线运行的候选说明也不再误称 loopback 模型参与。

## 限制

修复后没有重跑完整 74 项批次，因此不能把单个 NLTK 任务泛化到其余 73 项。全量无模型预修复结果为 advisory 9/184、entry 12/408，但其候选总量失控；该分数不是本版本的最终全量指标。两个缺缓存 n8n 目标仍未运行。

本次没有 Docker、模型、动态执行、PoC、Fuzz 或网络下载；不构成独立漏洞发现、0day、动态确认或课程整体达标。最终课程工程回归 `tests/benchmark_course` 为 **91 passed**。
