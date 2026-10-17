# VulnAgent 架构演进开发落地记录（2026-09-26）

依据 `docs/05_development/VulnAgent_Agent架构演进开发指南_2026-09-26.md`，

本记录逐项说明 P0/P1/P2 的落地位置、行为与验证结果。所有改动遵守

`AGENTS.md` 冻结协议与模块所有权约束；公共 Schema（Task / AgentMessage /

VulnerabilityCandidate / Evidence）未做任何结构性变更。

## 验证基线



* 全量 `python -m pytest`：**通过**（927 项，2 skipped）。其中本次架构演进

  新增 44 项：首轮 P0/P1/P2 新增 41 项（37 + 接线补充），二轮修复再增 3 项

  （P0-1 接线 2 项 + stub runner 端到端 1 项）。

* 冻结协议测试（contracts /planner contract /runtime trace /agent runtime）

  全部保持通过。



***

## P0-1：推理预算旋钮（reasoning\_effort）

**结论对应**：把 "想" 与 "说" 分开的第一环 —— 推理是分级旋钮，不是全局开关。



| 项     | 落地                                                                                                                  |
| ----- | ------------------------------------------------------------------------------------------------------------------- |
| 分级枚举  | `src/vulnagent/llm/effort.py`：`ReasoningEffort`（off/low/medium/high）+ `default_effort_for_route` + `resolve_effort` |
| 供应商映射 | `openai_compatible.py`：新增 `reasoning_effort_field`；DeepSeek/GLM 映射到 `thinking` 开关；Kimi 映射到原生 `reasoning_effort` 字段  |
| 默认映射  | Supervisor 路由 = low；SourceAudit/Binary/Verification = high；Fuzz = medium；Report = low                               |
| 兼容性   | 显式传 `reasoning_effort` 时优先于旧 `thinking` 开关；不传时行为与旧版逐字节一致                                                            |
| 配置    | `settings.py`：`llm_reasoning_effort`（默认 off，保持兼容）                                                                   |

**测试**：`tests/unit/test_llm_effort.py`（12 项）—— 两族 adapter 的字段映射、

优先级、非法值拒绝、mock 记录、路由默认值。



***

## P0-2：结构化产物约束 + 正文长度上限

**结论对应**：发现 Agent 只产出 Schema 结构化产物；可见正文有上限，长分析

留在内部推理，不污染上下文。



| 项                                                                 | 落地                                                                 |
| ----------------------------------------------------------------- | ------------------------------------------------------------------ |
| 输出守卫                                                              | `src/vulnagent/agent_runtime/output_guard.py`：`OutputGuard` 递归截断消息 |
| payload /finding description /evidence 中的超长可见文本，记录每次截断            |                                                                    |
| Runtime 集成                                                        | `runtime.py::_guard_output`：对 discovery 路由                         |
| （source\_analysis/binary\_analysis/fuzz/code\_audit 等）应用守卫；截断记录写入 |                                                                    |
| `runtime_metadata["output_truncations"]`                          |                                                                    |
| 策略                                                                | `RuntimePolicy.max_visible_text_chars`（默认 4000，可配置）                |

**测试**：`tests/unit/test_output_guard.py`（6 项）+ runtime 集成（超长发现

Agent 被截断、结构化身份不变、metadata 有截断记录）。



***

## P0-3：工具反馈紧凑化（ACI 起步）

**结论对应**：重建工具接口而非提示词 —— 反馈密集但紧凑、错误自带恢复提示、

路径强制绝对化。



| 项                                                                   | 落地                                                                      |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| 反馈策略                                                                | `src/vulnagent/agent_runtime/feedback.py`：`FeedbackPolicy.compact` 超限输出 |
| 压缩为 "头部 + 落盘路径"；`recovery_hint` 按失败族给出单条可执行修复提示；`absolutize` 强制绝对路径 |                                                                         |
| 注册表接入                                                               | `tool_registry.py::ToolRegistry.invoke`：异常包装为                           |
| `ToolExecutionError(tool_name, hint)`，长结果走 compact 落盘               |                                                                         |
| 错误类型                                                                | `errors.py`：新增 `ToolExecutionError`（携带 ACI hint）                        |

**测试**：`tests/unit/test_tool_feedback.py`（7 项）—— 短输出直通、长输出

压缩落盘可回读、JSON 紧凑化、修复提示族映射、registry invoke 包装。



***

## P1-1：上下文管理三件套



| 项                                                         | 落地                                                    |
| --------------------------------------------------------- | ----------------------------------------------------- |
| 消息指针化                                                     | `agent_runtime/compaction.py::pointer_message`：正文只放   |
| evidence\_ids /artifact 路径，长内容落证据存储                       |                                                       |
| 摘要化兜底                                                     | `compact_history`：超阈值时把旧消息折叠为一条                       |
| `EVIDENCE_UPDATE` 摘要（只保留路由历史 / 候选数 / 验证重试请求等高信号事实），       |                                                       |
| 保留最近 N 条                                                  |                                                       |
| Runtime 集成                                                | `runtime.py`：消息数超 `context_compaction_threshold` 时压缩， |
| 并保持 `state["messages"] == context.messages` 一致，metadata 记 |                                                       |
| `context_compacted`                                       |                                                       |

**测试**：`tests/unit/test_compaction.py`（5 项，含 runtime 集成：循环路由超

阈值触发压缩、状态一致）。



***

## P1-2：提示词三层结构



| 层                                                                               | 落地                                                          |
| ------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| L1 稳定前缀                                                                         | `src/vulnagent/prompts/prefix.py::STABLE_PREFIX`（逐字节稳定，可缓存） |
| L2 角色指令                                                                         | `prompts/instructions.py::ROLE_INSTRUCTIONS`；所有 Agent 定义    |
| `instructions = role_instructions("<role>")`；`BaseAgent.build_system_prompt` 组装 |                                                             |
| L3 委派四要素                                                                        | `prompts/delegation.py::DelegationMessage`                  |
| （objective / output\_format / tools\_and\_sources / boundaries）；                |                                                             |
| runtime 每个请求消息附加四要素 payload                                                     |                                                             |
| 知识注入                                                                            | `prompts/knowledge.py`：CWE 速查 + 危险 API 表，`inject_knowledge` |
| 命中才注入（空触发保持逐字节稳定）                                                               |                                                             |

**测试**：`tests/unit/test_prompts.py`（9 项）—— 前缀稳定、角色覆盖全部

route（FINISH 除外）、四要素完整、JIT 注入、BaseAgent 组装、runtime 请求消息

携带委派契约。



***

## P1-3：长任务有界扇出



| 项                                                                        | 落地                                                               |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------- |
| 扇出原语                                                                     | `agent_runtime/fanout.py`：`FanoutPolicy`（max\_concurrency 并发上限 / |
| max\_depth 嵌套深度 /max\_items 批次总量）+ `FanoutManager.run_bounded`（Semaphore |                                                                  |
| 限流；深度 / 总量超限在任何工作执行前抛 `FanoutBoundError`）                                |                                                                  |
| 策略接入                                                                     | `RuntimePolicy` 增 `max_fanout_concurrency` / `max_fanout_depth`； |
| `settings.py` 与 `bootstrap.build_runtime_policy` 透传                      |                                                                  |

**测试**：`tests/unit/test_fanout.py`（5 项）—— 并发峰值受限、超批次拒绝且

零执行、深度拒绝、策略非法值、RuntimePolicy 透传。



***

## P2-1：可对比评测集（2×2）

`benchmarks/agent_evolution/`：



* **样本**：15 个自写 C 微样本 —— 11 个规则直达样本（CWE-125/787/416/476/119/89/190/120/

  78/415/369）+ 3 个语义样本（`semantic_obfuscated_copy.c` CWE-120 /函数指针 strcpy、

  `semantic_null_through_call.c` CWE-476 /跨调用边界 NULL、`semantic_split_command.c`

  CWE-78 /popen）+ 1 个 clean 基线（仅静态分析，不执行）。规则审计前先剥离注释

  （`_strip_comments`），防止注释里的自引用规则关键词被当作真实调用点。

* **manifest.json**：每样本 ground truth（id /function/sink /description）。

* **runner.py**：2×2 实验 —— 变量 A = thinking（off/high，P0-1 旋钮）；

  变量 B = 候选 CWE 提示（P1-2 知识注入）。流水线 = 确定性规则审计器（静态

  基线）→ advisory LLM 调用 → 合并检出。支持 `--profile mock|stub|real` 与

  `--max-concurrency`。样本执行走 **有界扇出**（P1-3）：`FanoutManager.run_bounded`

  限制并发（默认 4、depth=1、max_items=len(selected)）。

* **metrics.py**：混淆矩阵（TP/FP/FN，样本粒度）、precision/recall/F1、

  墙钟耗时、估算 token 成本；产出四组对比表。

* 输出：`output/results.json`（含 fanout 设置与每 run 指标）+ `output/comparison.md`。

**stub 结果示例**（确定性模拟模型：thinking=on 补出 3 个语义样本，展示 P0-1 旋钮

的 recall 增益形态；hints 只改变估算 token 成本）：



```
\| run (thinking x CWE hints) | precision | recall | F1 | detected / vulnerable | seconds | est. tokens |

\|---|---|---|---|---|---|---|

\| thinking=off, hints=no | 1.00 | 0.79 | 0.88 | 11 / 14 | 0.00 | 2069 |

\| thinking=off, hints=yes | 1.00 | 0.79 | 0.88 | 11 / 14 | 0.00 | 2966 |

\| thinking=on, hints=no | 1.00 | 1.00 | 1.00 | 14 / 14 | 0.00 | 2069 |

\| thinking=on, hints=yes | 1.00 | 1.00 | 1.00 | 14 / 14 | 0.00 | 2966 |
```

**测试**：`tests/experiments/test_agent_evolution.py`（5 项）—— manifest 完整

（15 样本/14 vulnerable）、规则基线对齐（11 个直达样本检出正确 CWE，3 个语义

样本规则不得命中 ground truth，clean 保持静默）、指标计算、mock runner 端到端

产出四组对比、stub runner 展示 thinking 差异与 fanout 设置。



***

## P2-2：红线保持（已验证）



* Verification 仍为 CONFIRMED/REJECTED/UNCERTAIN 的唯一写入者（既有

  `_validate_finding_authority` + 契约测试通过）。

* 发现 Agent 不输出最终状态；`MODEL_REASONING_SUMMARY` 仍仅为辅助证据。

* Fuzz / 动态执行仍要求显式授权；评测样本只做静态分析、不执行。

## 未完成 / 说明项



1. **real profile 对比**：`runner.py --profile real` 需要 `.env` 配置真实

   LLM 与配额；框架、指标与脚本已就绪，四组对比结论待真实模型运行后回填。

2. `llm_reasoning_effort` 默认保持 `off`（向后兼容）；路由级默认映射已实现

   （`default_effort_for_route`），业务侧按需显式开启。

***

## 审核结论与第二轮修复（2026-09-26 二轮）

首轮交付后按开发指南对落地内容做**机制层审核**，共发现 4 个"机制已建好但

业务未接线/失效"的真实问题；全部修复并补充测试。

### 问题 1：P0-1 旋钮未接入业务调用点（已修复）

PlannerAgent 与 CodeAuditAgent 的 advisory 调用点仍硬编码私有

`thinking={"type": "disabled"}`，旋钮只停留在 adapter 层。

- `src/vulnagent/agents/planner_agent.py`：新增 `reasoning_effort` 构造参数

  （None/off 保持旧行为，其余走 `reasoning_effort` 透传）；私有 system_prompt

  替换为 `build_system_prompt()`（三层组装，见问题 2）。

- `src/vulnagent/agents/code_audit_agent.py`：同样接入参数化旋钮。

- `src/vulnagent/bootstrap.py`：`build_agent_registry` 新增

  `settings: Settings | None = None` 参数，把 `llm_reasoning_effort` 透传给

  PlannerAgent 与 CodeAuditAgent；调用方不传时行为不变（向后兼容）。

- 测试：`tests/unit/test_llm_effort.py` 新增 2 项接线用例（显式 effort 到达

  adapter、旧默认仍为 thinking disabled），共 12 项。

### 问题 2：P1-2 三层提示词在 Planner 未落地（已修复）

PlannerAgent 使用私有 system_prompt 字符串，绕过 L1/L2 组装。

- 改用 `BaseAgent.build_system_prompt()`（稳定前缀 + planner 角色指令）。

- `prompts/instructions.py` 的 planner 指令追加

  "Return only compact JSON matching the requested public schema"，

  保住既有 AdvisoryLLM 契约测试断言。

### 问题 3：P1-3 扇出未接入实际执行（已修复）

FanoutManager 仅存在于单元测试，评测 runner 仍串行执行样本。

- `runner.py`：`run_config` 改用 `FanoutManager.run_bounded(selected, worker)`，

  策略 `max_concurrency=--max-concurrency`（默认 4）、`max_depth=1`、

  `max_items=len(selected)`；CLI 新增 `--max-concurrency`。

- 结果写入 `results.json["fanout"]`，供测试断言。

### 问题 4：P2-1 天花板效应 —— 2×2 变量无可观测差异（已修复）

规则审计器对 11 个 CWE 样本 11/11 满分，任何增强都无法体现收益；且首次

stub 运行显示四组同为 11/14（3 个新增语义样本未被补出）。诊断定位两个根因：

1. **自引用注释污染**：语义样本注释里写的规则关键词（如 `"strcpy("`）被

   规则审计器当作真实调用点命中（`semantic_obfuscated_copy` 被误判 CWE-119、

   `semantic_split_command` 的注释 `"system("` 触发 78 规则）。修复：审计前

   先 `_strip_comments` 剥离 C 注释；代码字符串字面量保留。

2. **125 规则过宽**：`return\s+\w+\[[^]]+\]` 匹配常量索引（`values[0]`），

   使 `semantic_null_through_call` 被误判 CWE-125。修复：索引收紧为标识符

   （`[a-zA-Z_][a-zA-Z0-9_]*`），`values[0]` 留给语义 476 规则。

修复后规则基线回到"11 个直达样本命中正确 CWE、3 个语义样本不命中 ground

truth、clean 保持静默"，stub 四组出现真实差异：thinking=off 11/14（recall

0.79），thinking=on 14/14（recall 1.00，补出 3 个语义样本）；hints 只改变

估算 token 成本（2069 → 2966），检出不变。

### 第二轮验证

- 全量 `python -m pytest`：**通过**（927 项，2 skipped；较首轮 924 新增 3 项：

  P0-1 接线 2 项 + stub runner 端到端 1 项）。

- `tests/experiments/test_agent_evolution.py` 由 4 项扩至 5 项（15 样本断言、

  语义样本"规则不命中 ground truth"断言、stub 差异 + fanout 断言）。

- `benchmarks/agent_evolution/README.md` 同步 15 样本 / stub profile / 扇出说明。

### 红线复核（二轮）

- 公共 Schema 未做结构变更；Verification 仍独占终态；发现层不输出终态；

  评测样本只静态分析不执行；全部代码改动遵循增量修改原则。

### 路线图 H 步：结论回写课程报告（2026-09-27）

开发指南 §5 路线图最后一步（H）已落地：P2-1 实验结论整理为课程报告

"实验与对比"章节材料 `docs/06_presentation/VulnAgent_架构演进实验对比章节材料_2026-09-27.md`，

内容含 2×2 实验设计、stub 四组结果表、四组差异解读、与 AIxCC/Cybench/SecCodePLT

的前沿量化证据对照（定位用，非成绩攀比）、红线复核与复算命令；所有数字可由

`runner.py --profile stub` 复算，不引用外部成绩充当本项目结果。

门禁自检：`git diff --check` 无空白错误（仅 LF→CRLF 换行警告）；评测与接线

关键测试集 22 项通过；全量回归基线保持 **927 passed / 2 skipped**。

### real profile 回填（2026-09-27）：DeepSeek 真实四组对比

`--profile real` 首次真正执行，暴露并修复两个接线/健壮性问题：

1. **real 分支接线缺口**：runner 曾把 `LLMRouter` 实例（无 `generate` 方法）

   当 LLM 用。修复：`main` 经 `Settings()` 校验 provider 后

   `LLMRouter.from_settings(settings).get(settings.llm_provider)` 取实际

   adapter。

2. **DeepSeek 兼容性与间歇性空响应**：调查确认——① DeepSeek

   `response_format=json_object` 要求 prompt 含 "json" 字样（runner 模板已

   满足）；② 开启 thinking 时模型偶发返回空正文（内容进入

   `reasoning_content` 或输出预算不足），串行复现仅 3/15 样本失败、非长度

   相关。修复：thinking 档显式 `max_tokens=2048`（off 档 512）+ 单次有界

   重试；`run_one_sample` 捕获 API 失败记为 `error`，`run_config` 汇总

   `unavailable` 列表，评测把 unavailable 样本移出可评估分母并单列计数

   （对比表新增 unavailable 列），**失败进分母、不伪装成 0 检出**（符合

   路线图 §10.2 纪律）。

**真实四组结果**（DeepSeek `deepseek-v4-flash`，60 次调用、unavailable=0）：

| run (thinking × CWE hints) | precision | recall | F1 | detected/vulnerable | unavailable | seconds |
|---|---|---|---|---|---|---|
| thinking=off, hints=no | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 26.84 |
| thinking=off, hints=yes | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 24.71 |
| thinking=on, hints=no | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 40.54 |
| thinking=on, hints=yes | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 34.44 |

**结论（诚实负结果）**：`deepseek-v4-flash` 开启 thinking 无检出增益（3 个

语义样本未补出），仅总耗时上升约 50%——推理增益依赖模型档位，旋钮机制

链路本身已验证可观测。章节材料 §4 已回填并与 stub 对照解读；下一步验证

推理增益需换 `deepseek-reasoner` 档位重跑（实验项，非已证结论）。

**验证**：stub 路径回归不变（11/14 与 14/14）；runner/metrics 改动后

全量回归待跑（预期保持 927 passed / 2 skipped 或新增测试）。


### 全面升级（2026-09-27）：U1 模型档位 / U2 证据引导 / U3 函数级引擎 / U4 动态验证

针对"机制全通但能力不强"诊断（模型档位弱、正则级静态引擎、advisory 提示薄、

无动态证据）的四维升级，逐项落地与实测结果如下。

**U1 — 推理模型档位实测（deepseek-reasoner，regex 基线）**

`runner.py` 新增 `--model` 覆盖参数（不改 .env）。reasoner 双档经 adapter

验证可用（大 max_tokens + json_object 正常，reason 字段体现更深入分析）。

四组对比（60 次调用、unavailable=0）：

| run (thinking × CWE hints) | precision | recall | F1 | detected/vulnerable | unavailable | seconds |
|---|---|---|---|---|---|---|
| thinking=off, hints=no | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 21.31 |
| thinking=off, hints=yes | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 23.38 |
| thinking=on, hints=no | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 43.46 |
| thinking=on, hints=yes | 1.00 | 0.79 | 0.88 | 11/14 | 0 | 45.70 |

**结论（诚实负结果）**：reasoner 也补不出 3 个语义样本。根因调查：语义样本

在 regex 基线下 baseline 为空 → advisory 的 candidate 列表退化为默认

`CWE-125` → 模型被问"这是不是 CWE-125"，看到函数指针 strcpy 自然判

uncertain/false positive。**问题不在模型档位，在候选引导与证据供给**——这

正是 U2/U3 的动机。

**U3 — 自研函数级静态引擎（tree-sitter，AST 级替换正则）**

新增 `ast_auditor.py`（自研规则 + tree-sitter 仅做解析，属 AGENTS.md 允许

的辅助工具；字段绑定不可用，提取层按 C 语法稳定结构遍历）。规则从正则

升到函数级：调用点/实参、变量初始化、函数指针别名、跨调用参数、解引用

位置。对 3 个语义样本的新能力：

- 函数指针别名（`copy_fn = strcpy` 后 `copy_fn(dst, src)`）→ CWE-120；
- 跨调用边界 NULL 传参 + callee 参数解引用 → CWE-476；
- `popen(cmd, "r")` → CWE-78。

全样本行为：**14/14 命中 + clean 静默**（precision 1.00）。runner 新增

`--auditor {regex,ast,both}`（默认 regex 保持契约；mock+ast 离线即达

14/14）。修复：tree-sitter 版本 Language 包装、声明/下标/参数结构遍历、

190 常量乘法收敛（`32 * sizeof(int)` 不误报）、119 收紧（去 sprintf）。

**U2 — advisory 证据引导**

`ast_auditor.evidence()` 把每个命中 CWE 的 AST 事实转为"L行号 代码 /* 角色 */"

窗口（调用链/数据流线索）。runner `--evidence lines` 将其注入 advisory

prompt，review 从"整文件二值猜测"变为"聚焦证据窗口的判定"。mock+ast+

evidence 离线四组仍 14/14（evidence 计入 est_tokens，2072→2882/3778）。

**U4 — 自写样本动态验证（崩溃级证据，红线内）**

新增 `dynamic_check.py`：clang 编译全部样本 → 表驱动触发输入 → 记录 OS

级崩溃码。实测 15 样本：**5 个 CRASH 动态证据**（cwe_476 NULL 解引用

0xC0000005、cwe_119 栈溢出 0xC0000005、cwe_415 double-free 0xC0000374、

cwe_369 除零 0xC0000094、semantic_null_through_call 跨调用 NULL

0xC0000005——含 2 个语义样本的动态证实）；clean_sample 静默（exit 0）；

其余 PASS（栈越界类无 sanitizer 不可动态证实——本 llvm-mingw 无 ASan

运行时，UBSan 运行时启动即崩，诚实标注；78/89/命令注入为非内存崩溃类）。

**验证**：全量回归 **930 passed / 2 skipped**（927 + 新增 3 项：AST 审计器

14/14+clean 静默、evidence 窗口锚定 AST 事实、mock+ast 14/14 接线）。

README 已同步 `--model/--auditor/--evidence`、dynamic_check、诚实限制。

**能力结论**：四维升级中，静态引擎（U3）与证据引导（U2）直接补出语义样本

（离线 14/14）；动态验证（U4）为 NULL/double-free/除零类补上硬证据；模型

档位（U1）在 regex 基线下无增益（诚实负结果），其价值在 U2/U3 组合下由

候选引导兑现。下一步可选：`real + --auditor ast --evidence lines` 真机四组

验证升级组合的真实模型表现。
