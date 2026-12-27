# 研究记忆缓存设计（2026-10-26）

## 目标与边界

本功能记住已经完成的、可按稳定身份复用的昂贵步骤，减少重复构建探测、重复方向排序和重复 pilot。它是正式 Discovery 路径中的性能缓存，不是新的 Task/Evidence 数据库，不保存漏洞结论，也不代替独立验证。正式事实仍写入既有 Task、Evidence、AnalysisContext 和运行产物。

缓存入口由 `bootstrap.build_research_application` 注入 `ResearchMemoCache`，消费者是 `AutomationDiscoveryEngine`。没有新建第二套编排、模型客户端或研究生命周期。

## 记忆类型

| 记忆 | 保存内容 | 复用身份 | 生命周期 |
|---|---|---|---|
| CMake 探测 | 安全筛选后的功能测试布尔值和类型大小，不含路径、库位置或任意 cache 配置 | 目标源码树 SHA-256、镜像不可变 digest、构建配置签名、build/coverage 模式 | 90 天 |
| 预执行方向判断 | 已通过结构校验的方向次序、短理由和源码位置引用；不存提示词、模型原文或私有推理 | 目标源码树、程序事实摘要、模型/effort、提示 schema 版本 | 24 小时 |
| 方向 pilot | 已完成的执行量、覆盖增量、速率和崩溃统计；崩溃样本只保留受限文件引用、长度和 SHA-256 | 目标、镜像、fuzzer binary、Harness、格式种子语料、runner 身份、预算及输入长度 | 90 天 |

旧 pilot 记录缺少随机种子和最大输入长度时会标记为 `legacy_probe_parameters_partially_recorded`。这种记录只用于选择后续方向，不构成可复现性证明、漏洞结论或正式 Evidence；若需要精确复现，仍须新建有完整身份的验证运行。

## 空间与 Token 控制

- SQLite 文件默认位于 `artifacts/research/research_memo.sqlite3`，加入忽略规则，不提交到 Git。
- 缓存最多 128 条、JSON payload 合计最多 2 MiB、单条最多 64 KiB；数据库达到 3 MiB 时尝试压缩。按 TTL 和最旧更新时间淘汰。
- 不建立向量库、不保存完整上下文或日志、不用模型总结缓存。命中由哈希和结构化字段直接判断，不消耗模型 Token。
- 缓存不可用、损坏、过期或超限时按缓存未命中处理；不能将缺失记忆解释成“没有崩溃”或“目标安全”。

## 复用行为与审计

- CMake 只复用同一目标、镜像 digest 和配置签名下的安全探测结果；完整 configure、编译、产物检查仍照常执行。
- 方向排序命中后会按当前事实重新校验并重绑 callsite ID，旧 ID 不直接跨运行复用。
- pilot 命中会检查结构、文件来源路径、长度和 SHA-256；崩溃输入先校验再复制到当前 run 的隔离目录。Pilot 只影响优先级；正式 Fuzz、VerificationAgent 与独立重放仍按原主链运行。
- 每次 run 在 `pre_execution_direction_triage.json`、`autonomous_direction.json` 与 `probe_memo.json` 记录缓存状态、来源 run、短 key 前缀和“非权威”边界。它们用于审计，不改变 VulnerabilityCandidate 状态。
- 目标、镜像、二进制、Harness、种子或预算不同会形成不同身份。旧记录不匹配时不能伪装成命中；应由正式执行预算决定是否做新的观察。

## 代码与验证入口

- SQLite 上限和淘汰：[memo_cache.py](../../src/vulnagent/research/memo_cache.py)
- CMake 探测过滤与身份：[cmake_probe_cache.py](../../src/vulnagent/research/cmake_probe_cache.py)
- 方向排序和 pilot 身份：[direction_triage_memory.py](../../src/vulnagent/research/direction_triage_memory.py)、[direction_probe_memory.py](../../src/vulnagent/research/direction_probe_memory.py)
- 正式装配及消费：[bootstrap.py](../../src/vulnagent/bootstrap.py)、[Discovery](../../src/vulnagent/automation/discovery.py)
- 缓存边界与 Discovery 组合回归：[research tests](../../tests/research/test_research_memo_cache.py)、[Discovery tests](../../tests/unit/test_discovery_closed_loop.py)

真实运行结果和限制以 [项目现状](status.md) 中带日期的 R18 记录为准。
