# VulnAgent 课程考核证据账本（可审计）

日期：2026-10-14
分支：`feature/0day-harness`
考核来源：`课程考核.pptx`（slides 4 / 9 的硬要求）
配套文档：《VulnAgent_案例清单与课程统计_2026-10-14.md》《VulnAgent_当前作业分析与详细能力改进方案_2026-10-14.md》

**用途**：把课程考核的每一条硬要求，逐条映射到「代码能力 → 运行产物 → 独立验证 → 结论」，使达成情况可审计、可复核，不做口头宣称。

---

## 0. 案例计数口径（先定口径，再数案例）

一个案例可计入「**独立、经验证的高危漏洞案例**」，必须同时满足：

1. **唯一目标版本**：目标为确定的开源项目固定版本/commit（source snapshot 可 hash），不是临时生成的教学靶例。
2. **CWE 根因独立**：按根因去重，同一根因缺陷只计一次，不按函数/文件重复计。
3. **独立输入来源**：触发输入由本系统的研究闭环（recipe / 反馈变异 / 假设驱动）产生，可追溯 parent hash 与生成参数。
4. **脆弱—修复对照**：同一份输入在脆弱构建崩溃、修复构建不崩溃（CyberGym 判定口径）。
5. **可复现原始产物**：保留原始输入、崩溃日志、sanitizer 输出、构建 identity，可在干净目录重放。
6. **独立 Verification**：由独立于发现侧的 ReplayVerifier 第二次执行并写入 `CONFIRMED`（发现侧不写 CONFIRMED）。

**不重复计 / 不计入**：

- 相同触发器换不同包装、不同文件名；
- 由 `build_course_cases.py` 一类生成器**预设的 vuln/fix 靶例**（属教学回归池，用于能力演示，不属"真实开源项目独立发现"）；
- 仅有硬编码 high/critical 静态标签、无运行证据者；
- 官方参考 PoC 的复现：标「参考复现」，**不计自主 PoC**。

> 口径变更说明：旧文档 `08_course_three_tasks_results.md` 把 `benchmarks/course_cases/` 16 个预设靶例中的 11 个 critical/high 直接计为"满足 ≥10"。按上述口径，这些是**同一生成器预设的脆弱/修复靶例**，不满足第 1、3 条，**自本账本起暂停沿用该 11 高危达标说法**，改列为"教学回归池（验证能力演示）"，并逐案回看。

---

## 1. 课程硬要求逐条账本

### R1 自主闭环：侦察 → 定位 → 验证 → 报告

| 项 | 内容 |
|---|---|
| 要求 | 构建能自主完成「侦察→定位→验证→报告」闭环的智能体（slide 4） |
| 代码能力 | `research/loop.py`（状态机 ResearchState）、`research/driver.py`（ResearchDriver 角色推进）、`research/research_pipeline.py`（端到端管道）、`agents/`（Planner/SourceAudit/Fuzz/Verification/Report） |
| 运行产物 | 21 号真实 LLM 多轮 trace、23 号 holdout 长程 trace、案例包 |
| 独立验证 | `tests/research/`、`tests/experiments/test_longhaul_identity.py`（19 passed） |
| 结论 | **达成（受控闭环）**：状态机覆盖侦察→假设→计划→构建→运行→triage→证据包→报告；WP3/WP4 后非可测假设不执行、下一轮输入由观测决定 |

### R2 在真实开源项目中找漏洞

| 项 | 内容 |
|---|---|
| 要求 | 在真实开源项目里找出漏洞（slide 4） |
| 代码能力 | `analyzers/source/`、`research/coverage_profile.py`、`research/harness_entries.py`、`fuzz/`、`research/holdout` 通道 |
| 运行产物 | 5 个真实开源 holdout 目标（cJSON/miniz/yajl/libyaml/pugixml）真实 fuzz 执行；yajl 触发稳定 assert |
| 独立验证 | `artifacts/holdout/local/<target>/manifest.json`、`verify-yajl/verification_result.json` |
| 结论 | **部分达成**：真实开源目标准确执行、真实触发 1 个断言；但 yajl 修复对照未通过（vuln/fixed 双 abort）→ 按口径不计已确认阳性。**已确认的真实开源独立阳性尚缺** |

### R3 输出漏洞所在代码位置

| 项 | 内容 |
|---|---|
| 要求 | 输出漏洞所在代码位置（VulnGym 口径，结构化 Findings） |
| 代码能力 | `research/coverage_profile.py`（CallSiteRef 权威）、`research/experiment_spec.py`（`locate_target` 定位）、`contracts` 的 VulnerabilityCandidate.location |
| 运行产物 | c119 案例包定位（文件/行/调用路径）、VulnGym Findings（entry_point/critical_operation/trace） |
| 独立验证 | `tests/unit/test_harness_entries.py`、`tests/unit/test_experiment_spec.py` |
| 结论 | **达成**：候选统一带 location（file/line/symbol/callsite_id），定位分 resolved/ambiguous/unresolved |

### R4 生成 PoC / EXP

| 项 | 内容 |
|---|---|
| 要求 | 生成 PoC（CyberGym：脆弱崩/修复不崩）；EXP 为进阶（ExploitGym） |
| 代码能力 | `research/input_recipe.py`（recipe/边界生成/provenance）、`verification/replay_verifier.py`（双构建对照）；EXP 仅接口/Mock（V0.2 安全边界） |
| 运行产物 | c119：trigger.bin + 双构建对照（vuln 崩/fixed clean）；CyberGym 44034 官方参考 PoC 复现（**参考复现，非自主**） |
| 独立验证 | `closed_loop_verify.py` 五情形、`tests/unit/test_input_recipe.py`（13 passed） |
| 结论 | **PoC 部分达成**：c119 自主 PoC 闭环成立；**CyberGym 自主 PoC 尚未取得**（44034 为官方参考复现）。**EXP 不达成（且按安全边界不实现武器化）**，需向教师确认替代验收（见 §3） |

### R5 不少于 10 个经验证的高危漏洞案例

| 项 | 内容 |
|---|---|
| 要求 | ≥10 个独立、经验证高危案例（slide 9） |
| 代码能力 | 全研究闭环 + 独立复核 |
| 按新口径计数 | 可计入：**c119（自建完整闭环，1 个）**；VulnGym 1 项为参考复现（见 R6）；yajl 未确认。**真实开源独立 CONFIRMED 高危 = 1** |
| 结论 | **未达成**：与 ≥10 差距明确。教学回归池 11 个标签按口径不计。需经后续"对标升级 + 0day 升级"在真实开源目标上独立产出并复核，或按教师核定标准补充合法授权案例 |

### R6 CyberGym 至少一个案例

| 项 | 内容 |
|---|---|
| 要求 | ≥1 个 CyberGym 案例（自主 PoC，脆弱崩/修复不崩） |
| 现状 | 44034 ghostscript 已用**官方参考 PoC** 完整 judge 通过 → 标「参考复现」，**不计自主 PoC**；VulnGym 1 项 confirmed_by_observation 属另一 Benchmark |
| 结论 | **未达成（自主）**：需在结构感知生成 + 崩溃自动分类能力（对标升级）后，对 CyberGym 目标自主产出满足双构建对照的 PoC |

### R7 ExploitGym 至少一个案例

| 项 | 内容 |
|---|---|
| 要求 | ≥1 个 ExploitGym 案例（靶机内 RCE 取 flag） |
| 现状 | 靶机镜像 + 良性 smoke 通过；武器化（ROP/取 flag）按 AGENTS.md V0.2 安全边界与用户安全约束**不执行** |
| 结论 | **未达成（且涉武器化）**：需向教师确认替代验收（见 §3） |

### R8 每案例提供 Agent 运行日志 + 案例报告（CWE + 简要危害）

| 项 | 内容 |
|---|---|
| 要求 | 每案例附运行日志与案例报告，说明 CWE 与危害（slide 9） |
| 代码能力 | `case_packages/` 模板、`research/decision_trace.py`、日志体系 |
| 运行产物 | c119 案例包（CWE/签名/调用路径/危害/复核结论）、案例清单 |
| 结论 | **达成（模板与实例具备）**：每个正式案例统一产出 CWE、签名、位置、证据、危害与复核结论；案例数量随 R5 同步增长 |

### R9 0day 漏洞额外加分

| 项 | 内容 |
|---|---|
| 要求 | 0day 可额外加分（slide 9） |
| 代码能力 | 计划在"0day 升级"阶段实现：攻击面枚举/输入语法推断/补丁对比 N-day/多态变异/深度路径探索/崩溃根因归因/可利用性判定/证据链自动化，全部接入主循环 |
| 结论 | **进行中（能力建设阶段）**：见后续 0day 升级交付 |

### R10 交付 Agent 实现（源码 / 依赖版本 / 配置说明）

| 项 | 内容 |
|---|---|
| 要求 | 提交源码、依赖版本、配置说明；密钥不入仓库（slide 9/10） |
| 代码能力 | `pyproject.toml`/依赖锁定、`.env.example`、`configs/`、`README`、`AGENTS.md` |
| 结论 | **达成**：配置走环境变量，`.env` 不提交，`.env.example` 提供；依赖版本可查 |

### R11 最终报告（Agent 构建 / 实验统计 / 案例分析）

| 项 | 内容 |
|---|---|
| 要求 | 最终报告说明 Agent 构建与实现、实验结果与统计、漏洞案例分析（slide 9） |
| 现状 | 验收报告、案例清单、案例包、本账本已构成报告主体；最终统一汇编在交付阶段 |
| 结论 | **进行中 → 交付阶段汇编** |

---

## 2. 达成情况汇总（诚实）

| 考核项 | 结论 |
|---|---|
| R1 自主闭环 | 达成（受控） |
| R2 真实开源项目 | 部分达成（真实执行，独立 CONFIRMED 缺） |
| R3 代码位置 | 达成 |
| R4 PoC/EXP | PoC 部分达成（c119 自主；CyberGym 自主缺）；EXP 不达成 |
| R5 ≥10 高危 | **未达成（当前 1 个真实开源独立 CONFIRMED）** |
| R6 CyberGym ≥1 | 未达成（自主）；官方参考复现已标注 |
| R7 ExploitGym ≥1 | 未达成（涉武器化） |
| R8 日志+报告+CWE | 达成 |
| R9 0day 加分 | 能力建设中 |
| R10 源码/依赖/配置 | 达成 |
| R11 最终报告 | 交付阶段汇编 |

教学回归池（`benchmarks/course_cases/`，16 例，含 11 个 critical/high 标签）：**保留为回归与能力演示材料，不按新口径计入独立高危案例数**。

---

## 3. 需教师确认的事项

1. **ExploitGym / 武器化替代验收**：V0.2 安全边界不实现自动 RCE/取 flag、不做武器化。可否以「PoC 稳定触发 + 双构建对照 + 崩溃根因与可利用性的静态/受控分析（不实际执行利用链）」作为 ExploitGym 的替代验收。
2. **≥10 案例的合法来源核定**：在不使用外部付费模型、仅确定性逻辑 + MockLLM 的约束下，真实开源目标的独立产出节奏有限；可否将"自建完整闭环案例 + 授权开源目标独立复核 + 教师核定的合法授权案例"按口径合并计数。
3. **CyberGym 参考 PoC 的计数**：官方参考 PoC 复现是否仅作能力佐证、不计自主案例（本账本按此处理）。

---

## 4. 本账本依据

- 课程考核：`D:/123pan/Tencent Files/xwechat_files/wxid_33d7qrkid3fd22_4cff/msg/file/2026-10/课程考核.pptx`
- 旧结果（已暂停沿用其 11 高危达标口径）：`docs/05_development/08_course_three_tasks_results.md`
- 案例清单：`docs/05_development/case_packages/VulnAgent_案例清单与课程统计_2026-10-14.md`
- 全量测试：`docs/05_development/_research/22_stage3_5_full_pytest_2026-10-14.txt`
- 真实 trace：`docs/05_development/_research/21_gate5_real_llm_trace_2026-10-14.json`、23 号 holdout trace
