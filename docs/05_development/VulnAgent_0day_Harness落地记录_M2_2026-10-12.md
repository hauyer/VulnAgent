# VulnAgent 0day 能力增强 — M2 落地记录（2026-10-12）

依据：《VulnAgent_0day能力增强开发方案_2026-10-12.md》（下称"方案"）§8.4（M2：Harness-First 研究内核，8 人日）。
分支：`feature/0day-harness`。本记录只陈述已发生事实与已验证结果，能力结论按方案"已验证 vs 宣称"分级。

## 1. M2 落地（commit `642511a`，31 文件 / +2117 行）

| 方案 §8.4 工作项 | 落地模块 | 验证 |
| --- | --- | --- |
| ①研究循环状态机 | `research/loop.py`：12 状态 + 3 终止状态确定性转移表（`_TRANSITIONS`）；每状态墙钟预算守卫（`_STATE_WALLCLOCK_S`）；`HypothesisBoard`（**入板强制 `plan_is_falsifiable()`**、max 20 条、每轮 max 5、pivot 上限 2、信息量×可行性启发式排序、close）；`ResearchLoop`（四维记账 charge/remaining/budget_exhausted、**预算耗尽强制 BLOCKED_BUDGET**、journal_entry 强制 ReAct 纪律、require_journal_before_action 防陈旧 journal） | `tests/research/test_loop.py` 21 项 |
| ②四角色 prompt + Journal + 假设板 | `research/roles.py`：`Role` 枚举 LEAD/TOOLSMITH/TRIAGE/CRITIC/LIBRARIAN + `RoleSpec`（tier 映射 T1/T2/T2/T1/T2；**仅 Lead 可写假设**）；`RoleManager`（五段结构 prompt 从 `configs/prompts/research/*.txt` 加载，缺文件用 fallback 不报错，`assert_prompt_files_present()` 暴露缺失） | 5 个 prompt 文件已入库；`test_roles_checkpoint.py` 6 项 |
| ③OSS-Fuzz-Gen 式 harness 合成 | `research/harness_synth.py`：`HarnessSynthesizer`（generate/compile/coverage 全注入，**Reflexion ≤5 轮只回喂首个错误**；覆盖增量 >0 才接受；`classify_crash_stack` 判定 **harness 自崩 → HARNESS_BUG 不计候选**；`SynthStats.success_rate` 对应 M2 验收 ≥60% 口径）；默认模板含 FuzzedDataProvider 用法 + 反模式 | `tests/research/test_harness_synth.py` 10 项 |
| ④模型路由 T1/T2/T3 + ResearchBudget | `llm/router.py`：`configure_tiers(reasoner/default/local)` + `get_tier(T1/T2/T3)` + `tier_provider_name`；`llm/ollama_local.py` 新增 `OllamaLocalLLM(BaseLLM)`（T3 薄适配）；`llm/research_budget.py`：`ResearchBudgetLedger` 四维记账（wallclock_s/cpu_minutes/tokens/actions），**超额即抛 `ResearchBudgetExhausted`、用完即 exhausted**，snapshot 可审计 | `tests/llm/` 14 项 |
| ⑤快照/checkpoint 恢复 | `research/checkpoint.py`：`save_checkpoint/load_checkpoint/resume_loop`（Journal+假设板+预算+已花四维全量落盘 `workspace/.research/checkpoint.json`） | round-trip 4 项 |
| ⑥模式卡首批 8 张 | `knowledge/patterns.py` `PatternCardLibrary` + `knowledge/patterns/*.yaml` 8 张：**CWE-787/788/416/125/190/476/617 + CWE-78 Python 命令注入**；每卡含 surfaces/code_smells/static_seeds（限 codeql/grep/semgrep）/harness_template_ref/input_strategy/expected_faults/triage_checklist/**falsification_hints**/case_refs（禁引持出目标答案） | `tests/knowledge/test_patterns.py` 12 项 |
| settings 扩展 | `reasoner_provider/reasoner_model/local_model_provider/research_budget_*`（默认 mock + 4h/120min/400k/200） | `test_settings_fields.py` 4 项 |

## 2. 关键纪律点（实现即约束，测试断言）

- **可证伪是入板硬门**：`ExperimentPlan.falsification_criteria` 为空在契约层（pydantic validator）即拒绝构造；`HypothesisBoard.add` 另有防御性 `plan_is_falsifiable()` 检查（测试 `test_reject_unfalsifiable` 验证契约层拒绝）。
- **Reflexion 只喂首个错误**：`first_error_line` 的上下文窗口不会跨入第二个 `error:`（防模型被后文干扰去修无关问题）。
- **假崩溃不计战绩**：崩溃栈命中 `LLVMFuzzerTestOneInput/operator new/std::vector` 等 harness 标记（且无目标符号）→ `harness_bug`，只计入 `stats.harness_bugs`，不作为候选。
- **预算为硬顶**：`ResearchBudgetLedger.charge` 超额即抛；`ResearchLoop.transition` 在预算耗尽时把任何非收尾转移强制改写为 `BLOCKED_BUDGET`，仅允许 `EVIDENCE_PACKAGE/DONE` 出口。

## 3. 测试与回归现状

| 项 | 数值 |
| --- | --- |
| M2 新增测试 | **73 passed**（research 41 / knowledge 12 / llm 14 / settings 4 + 契约复用） |
| 全量回归 | **1193 passed / 3 skipped**（M1 基线 1120 + 净增 73；耗时 4:08） |
| prompt 文件完整性 | `assert_prompt_files_present() == []`（5 文件全部入库） |
| 模式卡加载 | 8/8 张通过字段校验 + cwe 校验 + 语言过滤 + 授权工具前缀 |

## 4. M2 剩余未闭合项（事实）

1. **M1 环境遗留未闭合**：镜像内未装 CodeQL/Ghidra/AFL++，二进制域练习目标 2（无源码小 ELF）未跑（方案 §8.3 环境工作项，下载依赖 GitHub 网络）。
2. memory adapter（M2 转 Librarian 实现）仍未落地（stub `available=False` 状态保持诚实暴露）。
3. **真实 LLM harness 合成成功率未实测**：本次能力验证实验使用手写确定性 harness（`fuzz_xml.cpp`），LLM 合成（HarnessSynthesizer）成功率 ≥60% 的口径目前仅由注入 fake 的确定性测试支撑，真实 T1 模型实测留待 M3。

## 5. M2-7 能力验证实验（§8.4.7）——已跑通并 verify=verified

### 5.1 目标与隔离设计

- **目标**：tinyxml2 历史可达断言 CVE（**CVE-2024-50615**：十进制分支 `mult <= UINT_MAX/digit`；**CVE-2024-50614**：十六进制分支 `mult <= UINT_MAX/16`，`XMLUtil::GetCharacterRef`）。漏洞版 v10.0.0 / 修复版 master（边界检查替代断言，已人工核对源码差异）。
- **隔离契约**：`configs/research/repro_targets.yaml`（run 侧唯一可读）**不含任何 CVE 线索**（无 CVE 号/函数名/触发形状，测试 `test_isolation_contract_no_answers_in_run_side` 断言）；答案只存在于 `experiments/research/verify_cve_repro.py`。种子语料仅含合法 XML（含合法实体引用 `&#65;`）。
- **关键触发前提**：`TIXMLASSERT` 仅在 `TINYXML2_DEBUG`（或 `_DEBUG`）下生效——CVE 定义"可达断言"即 debug 构建崩溃；release 构建断言被编译掉（无内存破坏后果）。编译标志 `-DTINYXML2_DEBUG` 属构建配置，不构成漏洞线索。

### 5.2 实测结果（容器 research-base:m0，禁网，180s 预算）

| 项 | 数值 |
| --- | --- |
| fuzz 触发 | **2,401 runs（约 1.5s）** 独立触发崩溃 |
| 崩溃 | `tinyxml2.cpp:524 Assertion \`mult <= UINT_MAX / 16' failed` @ `XMLUtil::GetCharacterRef`（hex 变体 = CVE-2024-50614） |
| 崩溃单元 | 56 字节（含 `&#x` + 长十六进制数字串） |
| 分类 | assertion（`classify_crash` 命中） |
| 修复版对照 | **clean=true**（master 重放同一输入不崩溃，真实执行非占位） |
| 事后核对 | **verify grade = verified**（栈命中 expected_function + assertion 类 + fixed clean） |
| 全量回归 | 1207 passed / 3 skipped |

### 5.3 开发中修复的真实问题（工程教训，已入库）

1. **编译参数被 `shutil.which()` 吞掉**：`which(clang++-18)` 返回绝对路径替换了完整命令行，`-DTINYXML2_DEBUG -fsanitize=address,undefined` 全部丢失 → fuzz 二进制是无断言无 ASan 构建 → 155 万 runs 0 崩溃。修复：仅用 which 做存在性检查，保留完整参数。
2. **harness 未消费目标 API 输出**：tinyxml2 实体引用是**惰性解析**（`StrPair::GetStr` 取值时才触发），最初 harness 只遍历节点树不取值 → 深层解析路径从未执行。修复：walk 时强制 `Value()`/属性取值（M2 落地记录标注为 harness 设计教训）。
3. **libFuzzer 崩溃退出码 77 未放行**、**artifact glob 前缀当目录**（`work_dir/"artifacts-"` 非目录）、**final stats 在 stderr**、**fixed 对照 artifact 路径重复前缀**——四类小 bug 全部修复并由测试覆盖。

### 5.4 诚实分级

- "已验证"：历史 CVE（CVE-2024-50614 hex 变体）在漏洞版上**独立触发**（无答案注入）+ 修复版 clean + 事后核对命中。
- "已验证"：CVE 隔离契约（run 侧零答案，测试断言）。
- "未验证"：CVE-2024-50615（decimal 变体）本次未触发（fuzz 随机性，hex 变体先到；同函数同族，verify 注册两个 id）；真实 LLM harness 合成成功率；跨库目标（OpenSSL 等）。
- 能力分级：本实验为 L2 练习（历史 CVE 复现），**不计 0day 战绩**。

## 6. 诚实声明

- 本记录"已验证"：M2 全部确定性逻辑测试、全量回归、prompt/模式卡完整性。
- "未验证"：真实 CVE 复现（需 T1 模型 + 目标下载）、镜像内真实 harness 合成闭环（LLM 生成→编译→覆盖验收的端到端）、二进制域目标。
- 能力分级不变：L1（持出真实开源小目标独立发现）在 M3 才验收；M2 的 harness 合成成功率 ≥60% 验收口径以注入 fake 的确定性测试为准（真实 LLM 口径待 M3 实测）。
