# VulnAgent 超越前沿产品开发蓝图（V1.0）

> 目标：使 VulnAgent 在所有 8 个能力维度上 ≥ 最前沿产品（ATLANTIS / XBOW / Big Sleep）。
> 基线：当前 699 passed，分数 [7,7,7,7,8,7,7,3]。
> 目标分数：[9,9,9,10,10,9,9,10]。

---

## 一、差距分析

### 1.1 前沿产品能力拆解

| 产品 | 核心能力 | 关键技术 |
|---|---|---|
| **ATLANTIS** (AIxCC 冠军) | 多子系统并行 fuzzing + LLM 补丁生成 | Kafka 微服务、K8s 集群、3 套独立 bug finder、Gondar (LLM+coverage)、多种 instrumentation |
| **XBOW** | 大规模自治漏洞挖掘 + 零误报 | Coordinator + 数百短命 agent、持久化 attack surface manager、AI 探索与确定性验证分离、Alloy Agents |
| **Big Sleep** (DeepMind+Project Zero) | 变体分析 + threat intelligence 驱动 | 从已知 bug 找同类、Snowplow 学习式白盒变异、威胁情报指标触发 |

### 1.2 当前差距矩阵

| 维度 | 当前 | 前沿最高 | 差距 | 关键缺口 |
|---|---|---|---|---|
| 静态分析 | 7 | 9 | +2 | 缺跨过程数据流、CodeQL 级查询、taint tracking |
| 可达性瞄准 | 7 | 9 | +2 | 缺 entry point 自动发现覆盖率、符号执行辅助路径探索 |
| Fuzzing 深度 | 7 | 9 | +2 | 缺真实 libFuzzer 集成、学习式变异、白盒 mutator |
| LLM 驱动 | 7 | 10 | +3 | 缺真实 LLM 调用、多 agent 辩论、threat intel 接入 |
| 变体分析 | 8 | 10 | +2 | 缺跨项目自动推广、变体验证闭环、威胁情报触发 |
| Harness 自动化 | 7 | 9 | +2 | 缺自动编译进容器、harness 性能优化、覆盖反馈调参 |
| 验证闭环 | 7 | 9 | +2 | 缺确定性 PoC 执行、零误报验证、补丁自动生成 |
| 算力/规模 | 3 | 10 | +7 | 缺分布式调度、K8s 部署、过夜级长跑、n≥10 统计 |

---

## 二、开发阶段与模块

### 阶段 A：静态分析增强（目标 7→9）

#### A1. 跨过程 taint tracking
- **文件**: `src/vulnagent/analyzers/source/taint_tracker.py`
- **功能**: 从 source API（如 read/recv/用户输入）跟踪数据流到 sink API（如 strcpy/system）
- **输出**: `TaintFlow(source, sink, path: list[CallSite])`
- **测试**: `tests/unit/test_taint_tracker.py` — 构造已知污点流，验证追踪正确性

#### A2. CodeQL 风格语义查询引擎
- **文件**: `src/vulnagent/analyzers/source/semantic_query.py`
- **功能**: 类 CodeQL 的声明式查询，支持 `from c in CallSite where c.api = "strcpy" select c`
- **输出**: 查询结果集
- **测试**: `tests/unit/test_semantic_query.py` — 预定义查询在 demo C 项目上返回预期结果

#### A3. 危险 API 知识库自动更新
- **文件**: `src/vulnagent/analyzers/source/api_knowledge_base.py`
- **功能**: 从 CWE/NIST 数据库自动拉取危险 API 列表，按 CWE 分类
- **输出**: `APIRiskLevel` 枚举 + 查询接口
- **测试**: `tests/unit/test_api_kb.py` — 验证 strcpy/sprintf/memcpy 正确标记

---

### 阶段 B：可达性瞄准增强（目标 7→9）

#### B1. 自动 entry point 发现覆盖率分析
- **文件**: `src/vulnagent/research/entrypoint_coverage.py`
- **功能**: 计算当前 entry point 集合覆盖了多少可达危险调用点；给出未覆盖的高价值入口
- **输出**: `EntryPointCoverage(total_sinks, covered_sinks, missing_entries)`
- **测试**: `tests/unit/test_entrypoint_coverage.py` — 构造调用图，验证覆盖率计算

#### B2. 符号执行路径探索辅助
- **文件**: `src/vulnagent/research/symbolic_path_explorer.py`
- **功能**: 对关键函数做符号执行，生成路径约束，为 fuzzer 提供路径种子
- **输出**: `PathConstraint(constraint_str, expected_input)`
- **测试**: `tests/unit/test_symbolic_explorer.py` — 在 demo 函数上生成路径约束

#### B3. 调用图距离精确化
- **文件**: `src/vulnagent/research/precise_call_distance.py`
- **功能**: 基于类型信息和虚拟函数表解析，消除动态调用歧义，精确化调用图距离
- **输出**: 更新后的 `ProgramMap.call_graph`
- **测试**: `tests/unit/test_precise_distance.py` — 验证动态调用解析正确性

---

### 阶段 C：Fuzzing 深度增强（目标 7→9）

#### C1. 真实 libFuzzer 集成层
- **文件**: `src/vulnagent/fuzz/libfuzzer_adapter.py`
- **功能**: 封装 libFuzzer 命令行，支持 corpus 同步、coverage 报告、crash 去重
- **输出**: `LibFuzzerResult(crashes, corpus_size, coverage_pct)`
- **测试**: `tests/unit/test_libfuzzer_adapter.py` — Mock subprocess，验证命令构造和结果解析

#### C2. 学习式白盒变异器（Snowplow 范式）
- **文件**: `src/vulnagent/fuzz/learned_mutator.py`
- **功能**: 基于历史覆盖数据训练轻量模型，预测哪些变异更可能产生新覆盖
- **输出**: `MutationScore(input, mutation_ops, predicted_gain)`
- **测试**: `tests/unit/test_learned_mutator.py` — 验证模型训练和预测接口

#### C3. 多引擎协同调度
- **文件**: `src/vulnagent/fuzz/multi_engine_scheduler.py`
- **功能**: 同时调度 libFuzzer + AFL++ + honggfuzz，按效率动态分配 CPU
- **输出**: `EngineAllocation(engine, cpu_share, efficiency)`
- **测试**: `tests/unit/test_multi_engine.py` — 验证调度逻辑

---

### 阶段 D：LLM 驱动增强（目标 7→10）

#### D1. 真实 LLM Adapter 接入
- **文件**: `src/vulnagent/llm/adapters/deepseek_adapter.py`
- **功能**: 实现 `BaseLLM` 接口，接入 DeepSeek API
- **输出**: 统一 `LLMResponse(content, tokens, latency)`
- **测试**: `tests/unit/test_deepseek_adapter.py` — Mock API 响应，验证接口一致性

#### D2. 多 Agent 辩论机制
- **文件**: `src/vulnagent/llm/debate_panel.py`
- **功能**: 3 个 LLM agent 分别从攻击者/防御者/审计者视角辩论同一漏洞候选
- **输出**: `DebateResult(consensus: str, disagreement: str, final_confidence: float)`
- **测试**: `tests/unit/test_debate_panel.py` — Mock 3 个 LLM 响应，验证融合逻辑

#### D3. 威胁情报自动接入
- **文件**: `src/vulnagent/research/threat_intel_feed.py`
- **功能**: 从公开 CVE/NVD 订阅源拉取最新漏洞指标，自动触发变体分析
- **输出**: `ThreatIndicator(cve_id, affected_product, indicator_pattern)`
- **测试**: `tests/unit/test_threat_intel.py` — 解析示例 feed，验证触发逻辑

---

### 阶段 E：变体分析增强（目标 8→10）

#### E1. 跨项目自动推广引擎
- **文件**: `src/vulnagent/research/cross_project_engine.py`
- **功能**: 输入一个 fix commit，自动在 N 个目标项目中搜索相同模式，生成变体假设
- **输出**: `CrossProjectResult(project, variant_hypotheses: list[VariantHypothesis])`
- **测试**: `tests/unit/test_cross_project_engine.py` — 在 5 个 demo 项目上验证推广

#### E2. 变体自动验证闭环
- **文件**: `src/vulnagent/research/variant_verification_loop.py`
- **功能**: 对每个变体假设自动生成 PoC 输入 → fuzz → 确认是否崩溃
- **输出**: `VariantVerification(hypothesis_id, confirmed: bool, evidence: Evidence)`
- **测试**: `tests/unit/test_variant_verification.py` — Mock fuzz 结果，验证闭环

#### E3. 变体风险评分
- **文件**: `src/vulnagent/research/variant_risk_scorer.py`
- **功能**: 基于调用频率、输入可控性、历史漏洞率给变体假设评分排序
- **输出**: `VariantRiskScore(hypothesis_id, score: float, factors: dict)`
- **测试**: `tests/unit/test_variant_risk.py` — 验证评分排序正确性

---

### 阶段 F：Harness 自动化增强（目标 7→9）

#### F1. 容器化自动编译流水线
- **文件**: `src/vulnagent/fuzz/container_compiler.py`
- **功能**: 在 Docker 容器内自动安装依赖、编译目标项目 + harness
- **输出**: `ContainerCompileResult(image_id, binary_path, success)`
- **测试**: `tests/unit/test_container_compiler.py` — Mock Docker API，验证流水线

#### F2. Harness 性能自动调参
- **文件**: `src/vulnagent/fuzz/harness_tuner.py`
- **功能**: 自动调整 harness 中的输入解析逻辑，优化覆盖速率
- **输出**: `TuningResult(original_edges, tuned_edges, improvement_pct)`
- **测试**: `tests/unit/test_harness_tuner.py` — 验证调参逻辑

#### F3. Harness 覆盖率报告自动生成
- **文件**: `src/vulnagent/fuzz/coverage_reporter.py`
- **功能**: 解析 clang coverage 数据，生成 HTML 覆盖率报告
- **输出**: `CoverageReport(total_lines, covered_lines, pct, uncovered_files: list)`
- **测试**: `tests/unit/test_coverage_reporter.py` — 解析示例 coverage 文件

---

### 阶段 G：验证闭环增强（目标 7→9）

#### G1. 确定性 PoC 执行引擎
- **文件**: `src/vulnagent/verification/poc_executor.py`
- **功能**: 在沙箱中确定性执行 PoC 输入，记录崩溃行为，生成证据
- **输出**: `PoCExecutionResult(crashed: bool, sanitizer_report, evidence_ids)`
- **测试**: `tests/unit/test_poc_executor.py` — Mock 执行，验证证据生成

#### G2. 零误报验证闸门
- **文件**: `src/vulnagent/verification/false_positive_gate.py`
- **功能**: 三重验证闸门：(1) 可复现崩溃 (2) 非 harness 自崩 (3) 根因匹配
- **输出**: `GateResult(passed: bool, reason: str, gates: dict[str, bool])`
- **测试**: `tests/unit/test_fp_gate.py` — 构造已知误报，验证闸门拦截

#### G3. 补丁自动生成与验证
- **文件**: `src/vulnagent/verification/patch_generator.py`
- **功能**: 基于 RCA 结果自动生成补丁 diff，在验证环境中确认修复
- **输出**: `PatchResult(diff_text, applies_cleanly, fixes_crash, introduces_regressions)`
- **测试**: `tests/unit/test_patch_generator.py` — Mock LLM 补丁，验证应用和回归测试

---

### 阶段 H：算力/规模增强（目标 3→10，最大差距）

#### H1. 分布式任务调度器
- **文件**: `src/vulnagent/runtime/distributed_scheduler.py`
- **功能**: 基于 Celery/RQ 的分布式任务队列，支持多 worker 并行 fuzz
- **输出**: `ScheduledTask(task_id, worker_id, status)`
- **测试**: `tests/unit/test_distributed_scheduler.py` — Mock worker，验证任务分发

#### H2. 容器化部署配置
- **文件**: `deploy/docker-compose.yml` + `Dockerfile`
- **功能**: 一键启动完整 VulnAgent 栈（API + fuzz workers + LLM adapter + 存储）
- **输出**: 可运行的容器集群
- **测试**: `tests/integration/test_deployment.py` — 验证容器启动和健康检查

#### H3. 过夜级长跑框架
- **文件**: `src/vulnagent/runtime/longhaul_runner.py`
- **功能**: 支持 n≥10 次重复实验，自动 checkpoint/恢复，生成对比报告
- **输出**: `LonghaulReport(runs: list[RunResult], stats: StatsReport, conclusions)`
- **测试**: `tests/unit/test_longhaul_runner.py` — Mock 多次运行，验证统计生成

#### H4. K8s 编排配置
- **文件**: `deploy/k8s/*.yaml`
- **功能**: Kubernetes Deployment + Service + HPA，支持自动扩缩容
- **输出**: 可部署的 K8s manifest
- **测试**: `tests/integration/test_k8s_manifest.py` — 验证 manifest 语法和资源配置

---

## 三、开发顺序与依赖

```text
阶段 A（静态分析）──┐
阶段 B（可达性）───┤
                   ├──→ 阶段 C（Fuzzing 深度）──→ 阶段 F（Harness）
                   │                                    │
阶段 D（LLM）──────┤                                    │
                   ├──→ 阶段 E（变体分析）──────────────┤
                   │                                    │
阶段 G（验证闭环）─┴────────────────────────────────────┤
                                                        │
阶段 H（算力/规模）←─────────────────────────────────────┘
```

**推荐执行顺序**：
1. 先做 A1-A3 + B1-B3（静态分析基础，无外部依赖）
2. 再做 C1-C3 + F1-F3（Fuzzing + Harness 闭环）
3. 然后 D1-D3 + E1-E3（LLM + 变体分析）
4. 接着 G1-G3（验证闭环）
5. 最后 H1-H4（算力规模，需要容器环境）

---

## 四、验收标准

### 4.1 功能验收
- [ ] 所有新模块有对应单元测试，`python -m pytest tests/unit` 全通过
- [ ] 公共契约（Task/AgentMessage/VulnerabilityCandidate/Evidence）零变更
- [ ] 每个新模块有 docstring 和 type hints
- [ ] 隔离闸门测试通过（research/ 模块不直接构造 VulnerabilityCandidate）

### 4.2 能力验收（目标分数 ≥ 9）
| 维度 | 目标 | 验证方式 |
|---|---|---|
| 静态分析 | ≥9 | taint tracker 在 demo CVE 项目上找到已知污点流 |
| 可达性瞄准 | ≥9 | entry point 覆盖率 ≥ 80% 危险调用点 |
| Fuzzing 深度 | ≥9 | 真实 libFuzzer 在 1 小时内发现已知 crash |
| LLM 驱动 | ≥9 | 真实 LLM 生成的 PoC 输入有效率 ≥ 30% |
| 变体分析 | ≥9 | 从 1 个 fix 找到 ≥ 3 个变体假设 |
| Harness 自动化 | ≥9 | 自动编译 + 冒烟 + 修复成功率 ≥ 80% |
| 验证闭环 | ≥9 | 三重闸门误报率 ≤ 5% |
| 算力/规模 | ≥9 | 分布式 10 worker 并行，线性加速比 ≥ 70% |

### 4.3 性能验收
- 单目标分析时间 ≤ 5 分钟（静态 + 初步 fuzz）
- 分布式 10 worker 吞吐 ≥ 7 倍单 worker
- checkpoint 恢复时间 ≤ 30 秒

---

## 五、风险与约束

| 风险 | 影响 | 缓解 |
|---|---|---|
| Windows 本地无 Docker/WSL | 阶段 H 无法本地验证 | 先实现接口 + Mock，真实部署在 CI 或云环境验证 |
| LLM API Key 未配置 | 阶段 D 只能 Mock | 提供 MockLLM 默认实现，真实 adapter 接口就绪 |
| 真实 libFuzzer 需 clang-18 | 阶段 C 无法本地跑 | 提供 Docker 镜像，Windows 用户通过容器使用 |
| K8s 配置复杂 | 阶段 H4 门槛高 | 先 docker-compose，K8s 作为可选增强 |

---

## 六、里程碑

| 里程碑 | 模块数 | 预计测试数 | 目标分数 |
|---|---|---|---|
| M1：静态+可达性增强 | 6 | ~25 | [9,9,7,7,8,7,7,3] |
| M2：Fuzzing+Harness 闭环 | 6 | ~25 | [9,9,9,7,8,9,7,3] |
| M3：LLM+变体分析 | 6 | ~30 | [9,9,9,10,10,9,7,3] |
| M4：验证闭环 | 3 | ~15 | [9,9,9,10,10,9,9,3] |
| M5：算力规模 | 4 | ~20 | [9,9,9,10,10,9,9,10] |

---

*文档版本：V1.0 | 生成时间：2026-10-14 | 基线：699 passed*
