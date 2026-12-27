# VulnAgent 0day 能力增强开发方案（V0.7：Harness-First 自主漏洞研究内核）

> 版本：V0.7 规划稿（能力升级线，与课程交付线并行，不覆盖 V0.6）
> 日期：2026-10-12
> 状态：待评审
> 作者：VulnAgent 开发组
> 约束基线：
> `AGENTS.md`
> （冻结 Schema、Evidence First、Verification 唯一终态写入、授权目标、禁止自动攻击）
> 配套调研材料（本文全部外部事实的出处，含 URL 与 "已验证 / 宣称" 分级）：
> `docs/05_development/_research/01_ai_vuln_systems.md`
> （AI 自主挖洞系统调研）
> `docs/05_development/_research/02_harness_sandbox_mcp.md`
> （Harness / 沙箱 / MCP 调研）
> `docs/05_development/_research/03_fuzz_tools_reasoning.md`
> （Fuzz / 工具选型 / 推理范式调研）
> `docs/05_development/_research/04_current_code_audit.md`
> （本仓库现状代码审计，结论均带 文件：行号）

## 目录



1. 目标与能力定义：什么叫 0day-capable

2. 现状审计：能力 / 短板矩阵（基于代码，不基于印象）

3. 同类系统调研：对比表与可借鉴结论

4. 目标总体架构：Harness-First 自主内核

5. 正交工具集：每域唯一最强、禁止重复

6. AI 推理增强：假设驱动的漏洞研究循环

7. Harness 详细设计：持久内核、工作区、快照、隔离、证据落盘

8. 分阶段路线：里程碑、验收指标、停止条件

9. 安全、合规与授权边界

10. 评估方案：持出集冻结协议、基线对照、防自欺

* 附录 A：参考来源清单

* 附录 B：新增数据结构（Pydantic）

* 附录 C：工具链安装与验收命令

## 0. 本文档要回答的问题

用户提出四点明确诉求，本文逐条给出可排期的工程答案：



| # | 用户诉求                             | 本文对应章节    | 核心答案（一句话）                                                                                                           |
| - | -------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------- |
| 1 | 具备发现 0day 的能力                    | §1、§8、§10 | 把目标定义为 "授权持出项目上独立发现未公开、可复现、证据链完整的漏洞"，分 L0–L4 五级，本期冲刺 L1→L2                                                          |
| 2 | 工具调用必须是最强工具、禁止功能重复               | §5        | 建立 ToolInventory：每个能力域唯一首选（CodeQL/Ghidra/libFuzzer/AFL++/Sanitizers/angr/Frida/nuclei），按目标类型动态暴露最小工具集，重复工具下线        |
| 3 | 强化 AI 推理能力（用户认为特别重要）             | §6        | 假设驱动研究循环（HypothesisRecord 状态机）+ 研究员 / 铁匠 / 分诊 / 批评者 / 验证官角色 + 漏洞模式库与经验记忆 + 分级模型路由与预算                                |
| 4 | 给 AI 强大自主性，做成 harness 的感觉，能自己写脚本 | §7        | 新增 harness 层：WSL2/Docker 内持久 IPython 内核 + 工具即 importable 库函数 + 工作区 / 快照 / 回滚 + 产物自动成证据 + kill-switch；MCP 仅作重型外部工具边界 |

## 1. 目标与能力定义

### 1.1 什么叫 "0day-capable"

**定义（本期验收口径）**：在**事先授权、团队未接触过答案**的真实软件目标上，系统在无人逐步骤指挥的条件下，独立完成以下全链路：



```
攻击面测绘 → 提出漏洞假设 → 自主构造实验（写 harness/脚本/定向求解）
→ 触发真实违例（sanitizer 崩溃/断言/语义违例）→ 独立复现
→ 根因定位（source→sink 证据链）→ 修复版对照（同输入 clean）
→ 输出 CVE 级证据包（崩溃输入、构建方法、版本、根因、影响、复现步骤）
```

三个必要条件，缺一不称为一次发现：



1. **未公开**：目标版本上该问题无公开 CVE/advisory/issue（新颖性在实验结束、人工解禁后核对）；

2. **可复现**：独立重放稳定触发，且修复版本（或最小补丁）同一输入不再触发；

3. **证据完整**：至少包含 `FUZZ_INPUT + SANITIZER_OUTPUT（或等价确定性违例）+ STACK_TRACE/TAINT_PATH + VERIFICATION_RESULT`，且由独立 Verification 层确认，发现者不得自证。

### 1.2 能力分级（诚实刻度，对外只按已达级别声称）



| 级别 | 定义                                                                | 现状                                                       | 本期目标         |
| -- | ----------------------------------------------------------------- | -------------------------------------------------------- | ------------ |
| L0 | 课程靶场 / 已知案例上跑通发现 - 验证 - 报告闭环                                      | **已达到**（nltk 课程案例、自研 authz 9/9、2 个自研未知目标 ASan 崩溃，见 §2.4） | 保持           |
| L1 | 在团队未接触答案的**真实开源小目标**冻结版本上，自动生成实验并发现真实、可复现的 sanitizer 级缺陷（修复版对照成立） | 未达到（QuickJS 盲测 0 候选 0 崩溃）                                | **必须达到**     |
| L2 | L1 发现经人工核对为维护者未知问题，形成可负责任披露的证据包（是否真提交由人决定）                        | 未达到                                                      | **冲刺**（≥1 个） |
| L3 | 获得 CVE/CNVD 编号或维护者公开致谢                                            | 未达到                                                      | 不承诺，水到渠成     |
| L4 | 规模化、持续化对多目标自主运行（XBOW/Big Sleep 形态）                                | 未达到                                                      | 不在本期范围       |

说明：L1 是 "能力可证明" 的关键一跃 —— 它排除了 "答案泄漏进 prompt / 规则" 和 "在自研靶子上自导自演" 两种自欺。L2 涉及披露时机与外部响应，不可控，因此只冲刺不承诺。本文后续所有设计、路线、指标都服务于 **L1 保底、L2 冲刺**。

### 1.3 明确不做什么（继承 AGENTS.md §10、§11，本期不放松）



* 不攻击公网目标、不做横向移动、持久化、权限绕过、蠕虫化；

* 不做武器化 exploit：PoC 只做到 "最小崩溃复现 + 影响边界论证"，不做利用链、不做 payload 投递；

* 不在宿主机直接运行未知二进制；所有不可信执行在禁网沙箱内；

* 不自动向外部提交漏洞 / 发帖 / 联系维护者，披露动作一律人工 gate（沿用 `review/dossier.py` 状态机）；

* 不把 LLM 文本结论当证据（`MODEL_REASONING_SUMMARY` 永远是辅助证据）；

* 不把厂商 / 论文宣称的战绩当作本系统能力写进任何报告。

## 2. 现状审计（基于代码）

> 本节是
> `docs/05_development/_research/04_current_code_audit.md`
> 的浓缩版，关键结论附 文件：行号，便于复核。

### 2.1 能力矩阵总览



| 层       | 模块（路径）                                                                                                         | 现状能力                                                                                                                                                                                                                                                                                                                              | 成熟度   | 0day 视角结论                                                                                                        |
| ------- | -------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------- |
| 契约      | `contracts/`（16 文件）                                                                                            | Task/Target、AgentMessage（时间戳字段实为 `created_at`，`contracts/agent.py:30`）、VulnerabilityCandidate（`vulnerability.py:22`）、16 种 EvidenceType（`evidence.py:8-25`）、DomainEvent 13 类（`events.py:8`）、FusedCandidate                                                                                                                         | ★★★★★ | **保留**，新需求以新增契约方式扩展，不改冻结件                                                                                        |
| 编排      | `agent_runtime/`                                                                                               | LangGraph StateGraph（`runtime.py:391`）；RuntimePolicy：max\_agent\_steps=15、route\_repeats=2、retries=1（`policies.py:10-12`）；超步确定性回退、最后一步强制 report（`router.py:79-108`）；EvidenceGapPlanner 8 gap→7 action（`evidence_gap.py:109-145`）；ToolRegistry（`tool_registry.py:101-251`）；finding 写入权强制（`runtime.py:560-578`）；输出守卫、上下文压缩、trace 脱敏 | ★★★★☆ | **保留并改造**：骨架扎实，但只会编排弱引擎、在已有候选上打转，不会自主扩大攻击面                                                                       |
| Agent   | `agents/`（10 类）                                                                                                | Planner/CodeAudit/SourceAudit/Binary/Fuzz/Verification/Reviewer/Report + BlindDiscovery / 恢复 / 去壳，薄编排、依赖注入                                                                                                                                                                                                                        | ★★★☆☆ | **改造 + 新增**：发现智能不在 Agent 里；缺 "研究员" 角色与自主实验循环                                                                     |
| 源码静态    | `analyzers/source/`                                                                                            | Python：过程内污点 + 项目级函数摘要 + guard 屏障 + 三态鉴权（`audit/authz.py`）；C/C++/Go：Tree-sitter 语句级 CFG / 事实（`parser/native_parser.py`，AST 截断 6000 节点）+ 过程内规则（8 类 native）                                                                                                                                                                         | ★★★☆☆ | **改造 + 外接**：无跨过程污点、无别名 / 指针分析、无路径敏感；`native_auditor.py` 自述 macros/aliases/pointer/dynamic dispatch 可能 incomplete |
| 二进制     | `analyzers/binary/`                                                                                            | 手写 PE/ELF 全结构解析、节熵、8 壳家族启发式、imports、Capstone callsite、radare2/UPX 授权门控                                                                                                                                                                                                                                                            | ★★★☆☆ | **大改**：只有 "地图" 没有 "瞄准镜"，无反编译语义、无二进制污点；radare2 伪代码只做人读注释                                                          |
| Fuzz    | `fuzz/`                                                                                                        | ①ControlledFuzzEngine：4 种字节变异、auth 门控、指纹 sha256，coverage 是 "唯一执行签名 / 执行次数" 伪指标（`engine.py:270-276`）；②RealLibFuzzerEngine：真跑 libFuzzer+ASan、解析 cov/corp、独立重放 + 修复版对照 + 8.4 字段留痕（`libfuzzer.py:124-369`），但**只接受人工预编译 binary，不生成 harness**                                                                                           | ★★★☆☆ | **②保留并接入自动 harness 生成；①降级为教学确定性引擎，不暴露给 AI**                                                                      |
| 验证      | `verification/`、`evidence/`                                                                                    | EvidenceVerifier layered-v1：observed\_fault→CONFIRMED≤0.95；≥2 独立证据 + 位置→CONFIRMED≤0.9；单证据→UNCERTAIN；纯 model 推理→直接 REJECTED（`evidence_verifier.py:254-415`）                                                                                                                                                                        | ★★★★★ | **保留**，这是全系统最可信的资产，新发现回路的出口仍必须走它                                                                                 |
| LLM     | `llm/`                                                                                                         | BaseLLM、OpenAI 兼容（httpx+pacing+reasoning\_effort）、Ollama、LLMRouter、BudgetedLLM、成本计量；默认 `LLM_PROVIDER=mock`（`.env.example:9`）                                                                                                                                                                                                      | ★★★★☆ | **前置进发现主回路**：目前 LLM 只做规划和 "复审已有候选"（`code_audit_agent.py:247`），没有从零提假设                                            |
| 沙箱 / 执行 | `sandbox/`、`execution/`、`dynamic_validation/`、`poc/`                                                           | Windows Job Object 控进程树 / 资源，文件头自述**不隔离网络 / 文件系统**（`backends/windows_job.py:1-6`）；动态验证仅 loopback API；poc 只回放证据、明确不产 exploit（`poc/service.py:1-7`）                                                                                                                                                                                 | ★★★☆☆ | **新增 Linux 沙箱后端**：Windows Job 保留给教学轨，研究轨必须 WSL2/Docker+nsjail                                                    |
| 评测      | `benchmark/`（24 文件）                                                                                            | ExploitGym/wasm3 / 课程 VulnGym 适配器、GT 隔离、LeakGuard、四组消融、确定性回放                                                                                                                                                                                                                                                                      | ★★★★☆ | **保留并扩展**：新增 "未接触答案持出集" 协议（§10）                                                                                  |
| 周边      | `adapters/`（bandit/semgrep，fail-closed）、`knowledge/cwe.py`、`review/dossier.py`、`report/`、`storage/`（默认 memory） | 周边完整                                                                                                                                                                                                                                                                                                                              | ★★★☆☆ | semgrep 保留为粗筛；bandit 从 AI 工具清单下线；storage 研究轨改 sqlite / 文件                                                        |

### 2.2 已有的扎实资产（不要重写）



1. 冻结 Schema 与 Evidence-first 纪律；

2. AgentRuntime 全套有界机制（步数 / 重试 / 重复路由上限、finding 写入权、输出守卫、trace 脱敏、压缩）；

3. EvidenceVerifier 三层判定与 "model-only 直接 REJECTED" 守卫；

4. RealLibFuzzerEngine 的留痕与修复版对照协议；

5. benchmark 的 GT 隔离、LeakGuard、消融框架与诚实台账（`docs/07_review/course_claim_ledger.md`）；

6. LLM 统一抽象与成本计量（`llm/router.py`、`llm/budget.py`）。

### 2.3 离 0day-capable 的五个致命缺口（代码事实）



1. **静态分析无跨过程 / 别名 / 路径敏感**：QuickJS（纯 C）盲测 `n_candidates=0、raw_crashes=0`，连已知 CVE-2023-48183 都没产出候选（`artifacts/experiments/exploitgym-blind/metrics.json`；`docs/07_review/quickjs_baseline_ubsan_review.md`）。

2. **Fuzz 无结构感知与覆盖进化**：字节级随机变异、伪 coverage、不回灌语料、不自动编 harness；QuickJS 4 个 harness 并行 20 分钟、累计 40.4 万迭代 0 崩溃，复盘自判死因是 "缺 JS 字典 / 种子 /builtin 定向 harness"。

3. **LLM 不在发现主回路**：默认 mock；发现侧唯一 LLM 用途是复审已有候选。没有任何环节是 "LLM 自主读未标注代码 → 提出新假设 → 设计实验"。

4. **二进制只有地图没有瞄准镜**：PE/ELF/ 壳分析真实，但 callsite 之后没有数据流 / 污点，产不出带证据链的二进制候选。

5. **候选→动态复现闭环断裂**：harness 自动生成、攻击面提取、崩溃最小化三层全缺；gap planner 会喊 `bounded_fuzz`（`evidence_gap.py:131-137`），fuzz 拿到候选只能喂 8 个惰性标记字节。

### 2.4 现有战绩的诚实刻度（仓库内可查）



| 战绩                                                               | 证据                                                                                   | 定性                                        |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------ | ----------------------------------------- |
| 课程 nltk 已知案例命中（动态 oracle CONFIRMED，entry recall 100%）            | `artifacts/experiments/course-vulngym-run1/`；台账 `course_claim_ledger.md:49-59`       | L0，GT 公开                                  |
| 9 个自研 authz 样本 9/9（消融：无控制依赖 TP=0/6，加后 6/6）                       | `benchmarks/course_authz_samples/s01-s09`；台账 :74                                     | L0，自研样本                                   |
| 2 个自研未知目标真实 ASan 崩溃（heap-buffer-overflow / UAF），重放 1/1、修复版 clean | `artifacts/experiments/wp8-zero-day/`；`docs/07_review/zero_day_capability_review.md` | L0 边界，目标自研                                |
| QuickJS 盲测 TP=0/FP=0/FN=1；v2 轨 TP=0/FP=1/FN=1                    | `artifacts/experiments/exploitgym-blind/metrics.json`                                | **最有价值的负面证据**：真实目标上发现力为零                  |
| wasm3 故障线索                                                       | `docs/05_development/VulnAgent_P2_wasm3线索审清评估_2026-09-27.md`                         | valid\_but\_novelty\_unknown，只报线索不宣称 0day |
| 独立验证消融：直接报告候选精度 0.0625 → 加独立验证 1.000                             | `artifacts/experiments/course-verify-ablation/ablation_summary.json`                 | 证明独立验证层的必要性                               |

**基线结论一句话**：管线可信、引擎太弱、智能不在环、隔离不够硬。本期升级 = 换引擎（正交强工具）+ 装大脑（假设驱动研究循环）+ 给身体（harness），管线和验证层复用。

## 3. 同类系统调研：对比表与可借鉴结论

> 详细出处与核实过程见
> `_research/01`
> 、
> `_research/02`
> 、
> `_research/03`
> 。下表 "战绩" 列严格区分【已验证】（CVE / 补丁 / 官方致谢 / 榜单可交叉核验）与【宣称】（厂商 / 论文自述、无第三方复现）。

### 3.1 AI 自主漏洞挖掘系统横向对比



| 系统                      | 机构 / 开源                                  | 核心循环                                                                                                                                  | 工具集                                 | 自主性             | harness / 写代码 | 真实战绩（分级）                                                                                                                                   | 对 VulnAgent 最大启示                                                             |
| ----------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- | --------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------- |
| **Vulnhuntr**           | Protect AI / AGPL                        | 指定入口文件→7 类漏洞初析→类型专属 prompt→**Jedi 符号按需取码回填**直到调用链闭合→输出推理 + 调用链 + HTTP PoC+1-10 自评置信分                                                  | Jedi、Claude/GPT/Ollama              | 半自动（人工给入口）      | 无             | 【宣称】gpt\_academic/ComfyUI/Langflow/Ragflow 等 8+ 项目 0day；Ragflow RCE 有输出样例 + 媒体佐证；其余 CVE 未逐一核实；**"uv 战绩" 未查到可靠来源**                          | "LLM + 本地解析器按需拉符号" 性价比最高，直接做进我们的 SymbolExtractor；**不照搬**：自评置信分、PoC 不执行       |
| **HackingBuddyGPT**     | TU Wien IPA-Lab / 开源                     | capstone 极简闭环：LLM 出 shell 命令→沙箱 VM 执行→输出回喂→判断是否 root；可选 GTFOBins/HackTricks RAG                                                       | SSH/shell、RAG                       | 自主（沙箱内）         | 有（shell）      | 受控提权 benchmark（12 VM），非真实 0day；论文 arXiv:2308.00121、2310.11409（预印本，未查到 USENIX 正刊证据）                                                         | 最小闭环骨架 + 完整 trajectory 公开的实验方法；动态提权路线与我们定位不同                                 |
| **XBOW**                | XBOW Inc. / 商业闭源                         | recon→假设→并行 exploit→**Validator 程序化复核**（如 XSS 用 headless browser 实测 payload 执行）→报告；SimHash/imagehash 去重                               | headless browser、自研校验               | 全自主（提交前仅人工合规审查） | 有（内部）         | 【已验证】HackerOne 美国榜 #1（2025-06，约 1060 提交，榜单可核验）；【编号可核实、归属为宣称】CVE-2026-32194/32191/21536（MSRC 可查编号，"XBOW 发现" 为自述 + 媒体转述）；"14000+ 0day" 是营销口径 | 独立程序化 Validator 是可信系统分水岭；我们的 Verification 层必须程序化，不能 LLM 自评                   |
| **DARPA AIxCC 七队 CRS**  | DARPA / 高校 / 工业 / 决赛队全开源                 | 143 小时全自主；**fuzz 管线 + LLM PoV 双管线互喂种子**；bug candidate 全生命周期；bundle（PoV-Patch-SARIF）配对                                                 | libAFL/Jazzer、LangGraph/DSPy 等      | 全自主             | 有             | 比赛成绩（不对应公开 CVE）；冠军 Team Atlanta/Atlantis 392.8 分、亚军 Trail of Bits 219.4；SoK arXiv:2602.07666 结论：**稳定性即胜负手**，多数强队 P3-P4 后崩溃                 | ①双管线互喂种子；②围绕 candidate 生命周期（我们已有 Schema）；③有界循环 / 崩溃恢复 / 长跑稳定性比单次聪明更重要        |
| **CAI**                 | Alias Robotics / MIT                     | Agent/Tools/Handoffs/Patterns/Turns/**HITL** 六支柱，预置 Red Team/Bug Bounty 等 Pattern                                                     | linux\_command/execute\_code/shodan | 半自主（HITL 为基石）   | 有             | 【宣称】CTF 比人类快 11×、省 156×（pwn/crypto 不如人类）；bug bounty 一周 6 个有效；无第三方复现；arXiv:2504.06017                                                       | Pattern/Handoff 组合、全链路 Tracing；无漏洞专用 Schema 与证据链，不照搬                         |
| **PentestGPT**          | GreyDGL / 开源                             | Reasoning（任务树 PTT）/Generation/Parsing 三模块分离                                                                                           | 无内置执行，靠 nmap/Burp                   | 交互参谋            | 无             | 无真实战绩；USENIX Security 2024 附录论文                                                                                                            | 任务树式上下文管理；人在环参谋模式不适合自主挖洞                                                     |
| **Big Sleep / Naptime** | Google DeepMind+Project Zero / **闭源未开源** | **variant analysis**：给一个已修 bug 的 commit/diff，让 agent 在 HEAD 找兄弟 bug；工具含 debugger\_run、code\_browser\_source、testcase 生成、root-cause 分析 | 内部调试器 / 源码检索                        | 全自主             | 有             | 【已验证】SQLite `seriesBestIndex` 栈下溢（维护者当天修复；150 CPU - 小时 AFL 未复现）；CVE-2025-6965（Google 官方 2025-07 公告）；5 个 WebKit 漏洞（Apple 公告致谢，二手）           | ①variant 分析作为高性价比研究模式；②harness 必须内置调试器交互 + 源码检索 + testcase 闭环；架构细节未公开，只能学方法论 |
| **AutoPWN Suite**       | GamehunterKaan / 开源                      | 规则式扫描编排（**非 LLM**，2022）                                                                                                               | nmap+exploit 模块                     | 半自动             | 无             | 无 AI 战绩                                                                                                                                    | 仅历史参照，不是同类代际                                                                 |

> 三处以讹传讹的纠正（避免写进我们自己的材料）：xAI "Maya" 未查到与 AIxCC 关联的可靠来源；ForAllSecure Mayhem 是 2016 DARPA CGC 冠军而非 AIxCC 参赛队；Gray Swan 是 AI 红队评测公司而非决赛 CRS。CAI 的归属是 aliasrobotics/cai，不是 WithSecureLabs。

### 3.2 Agentic harness 与沙箱对比（结论速查）



| 方案                   | 执行内核                                                                            | 隔离          | 快照 / 回滚        | 状态保持 | 许可证              | 我们的用法                                                 |
| -------------------- | ------------------------------------------------------------------------------- | ----------- | -------------- | ---- | ---------------- | ----------------------------------------------------- |
| **OpenHands**        | 容器内 REST Action Server + **有状态 IPython 内核** + Playwright；事件流 action/observation | Docker      | 无（会话销毁）        | 有    | MIT（core）        | **最接近的开源骨架**，借鉴事件流 + 内核 + workspace 三层抽象，不直接依赖        |
| **SWE-agent**        | ACI：少量精简结构化命令（open/edit/search/submit/bash）+ guardrail 反馈，YAML 定义               | Docker      | 无              | 无    | MIT              | 学 **ACI 设计原则**：不给裸 bash，给安全研究员定制命令面；消融证明 ACI 本身贡献主要性能 |
| **E2B**              | Firecracker fork microVM + code interpreter SDK，带暂停 / 恢复快照                      | 硬件级 microVM | 有              | 有    | Apache-2.0（core） | 仅原型 / 对照；私有目标不出本地                                     |
| **nsjail**           | namespaces+seccomp+cgroup + 只读根 + 禁网，OSS-Fuzz 同款                                | 进程级，极轻      | 无              | —    | Apache-2.0       | **研究容器内再套一层的首选**，WSL2 内可用                             |
| **Firecracker/Kata** | 独立 guest kernel                                                                 | 硬件级         | 有              | —    | Apache-2.0       | 评测期远程 Linux runner 的终态方案                              |
| Docker Desktop/WSL2  | 共享 utility VM                                                                   | 容器级         | commit/restore | —    | —                | **Windows 开发机现实路径**                                   |
| Riza/WASM            | WASM 无文件系统                                                                      | 高但跑不了原生目标   | 无              | 无    | 商业               | 不适用（不能编译运行 C 目标）                                      |

MCP 生态结论（详见 §5.5）：**核心工具链不走 MCP**（零序列化、零提示注入面、上下文可控）；MCP 仅作为 Ghidra 这类重型 GUI 工具的可选接入边界，且版本锁定、工具描述按不可信输入过滤、按需动态挂载。GhidraMCP（LaurieWired，约 27 个工具）值得评估；Metasploit/Burp 类 MCP 不接（越安全边界 / 商业授权）。

### 3.3 LLM 驱动 Fuzz 的已验证战绩（说明 "LLM 在 fuzz 里该干什么"）



| 系统                    | 分工                                     | 已验证战绩                                                                                                          | 来源                                                             |
| --------------------- | -------------------------------------- | -------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| **OSS-Fuzz-Gen**      | LLM 生成 fuzz harness，编译错误回喂自动修复，以覆盖增量验收 | 31 个 OSS-Fuzz 项目中 14 个成功；tinyxml2 行覆盖 38%→69%；项目级 +0\~31%；复盘重新触发 OpenSSL CVE-2022-3602；【宣称，未逐条核实】累计约 30 个新 bug | google.github.io/oss-fuzz/research/llms/target\_generation/    |
| **Fuzz4All**          | LLM 直接生成语法输入（编译器 / 解释器 / 协议）           | 9 个 SUT 平均覆盖 +36.8%；**98 个 bug，64 个被开发者确认为先前未知**（ICSE 2024）                                                    | fuzz4all.github.io；arXiv:2308.04748                            |
| **ChatAFL/AFLNet**    | LLM 从 RFC 抽语法 + 状态机引导协议 fuzz           | 【宣称】RTSP/FTP/SIP/SMTP/DAAP 状态覆盖速度约 6.1×                                                                        | NDSS 2024 论文                                                   |
| **Fuzz Introspector** | 不挖洞，给 "可达但未覆盖" 函数画像（JSON）              | OSS-Fuzz 生产组件                                                                                                  | [introspector.oss-fuzz.com](https://introspector.oss-fuzz.com) |

关键教训（两条，直接进设计）：



1. **LLM 不做变异、做四件事**：harness 生成、覆盖画像解读、结构化种子 / 语法生成、crash 归因。变异交给覆盖反馈引擎。

2. **LLM 生成的 harness 一跑就崩是误报信号，不是漏洞**（OSS-Fuzz-Gen 的 FalseCrashReducer 专门处理）—— 这类崩溃必须在 Verification 层降级，不能计入候选。

### 3.4 跨系统五条结论（落到本方案的设计决策）



1. **独立验证层是可信分水岭**：Vulnhuntr 自评置信分不被严肃对待，XBOW/AIxCC/Big Sleep 都有独立程序化确认。→ 我们的发现回路出口一律走现有 EvidenceVerifier，且新增 "修复版对照" 为强制证据。

2. **按需取码 > 整仓投喂**：Vulnhuntr/Jedi 模式最省钱有效。→ ACI 提供符号级取码工具，代码片段指针化落盘，不整仓塞上下文。

3. **fuzz 与 LLM 双管线互喂**：AIxCC 七队无一例外。→ 静态 / 画像给 fuzz 指方向（harness、种子、定向），fuzz 崩溃给 LLM 做归因，再反哺新假设。

4. **稳定性即竞争力**：143 小时比赛里多数强队中途崩溃。→ 研究内核必须可 checkpoint、可恢复、可长跑；有界循环、kill-switch、崩溃自动复位是一等工程。

5. **variant analysis 是当前 LLM 最够得着的真实挖洞姿势**：Big Sleep 用它打中 SQLite，而开放式 "找 0day" 对 LLM 太难。→ 我们把 variant 模式作为 M3 的标准研究剧本之一（持出目标可用历史 bug 训练流程，但评估持出集本身不得泄漏答案）。

## 4. 目标总体架构：Harness-First 自主内核

### 4.1 设计原则



1. **Harness-First**：研究型 Agent 的第一工具是一个持久、可写代码、可迭代、可回滚的受控 Linux 环境（"身体"），而不是一堆固定 function call。所有重型工具同时以两种形态存在：ACI 命令（便捷调用）与 kernel 内 importable 库（自由组合）。

2. **工具正交**：一个能力域只暴露一个首选工具（§5），按目标画像动态挂载；工具输出 ACI 化（紧凑、结构化、超长落盘返回指针）。

3. **假设驱动**：所有研究活动由结构化 `HypothesisRecord` 驱动，假设必须自带 "可证伪条件" 和预算；证伪是常态、是资产，不是失败。

4. **证据第一、确定性收口**：Agent 可以天马行空地试，但漏洞成立与否只能由确定性工具产出证据、由独立 Verification 层判定；Agent 产出的只有假设、脚本、实验记录，不产生 "结论"。

5. **冻结契约不动、增量扩展**：新增 `contracts/research.py`（研究过程契约），不改 Task/AgentMessage/VulnerabilityCandidate/Evidence 四个冻结件；研究产物在出口处映射为既有 Candidate/Evidence。

6. **双轨并存**：课程确定性轨（Windows、mock、教学靶场）原样保留；研究轨（WSL2/Linux、真实 LLM、真实工具）是新增能力，互不污染评测。

### 4.2 总体架构图



```
                                  ┌─────────────────────────────────────────────┐
                                  │                人机接口 / FastAPI             │
                                  │  授权录入 │ 任务看板 │ 证据包审阅 │ 披露人工 gate │
                                  └───────────────────────────┬─────────────────┘
                                                              │ Task / AgentMessage（冻结契约）
┌─────────────────────────────────────────────────────────────┴──────────────────────────────────┐
│                              编排层 agent_runtime（保留 + 小改）                                  │
│  LangGraph StateGraph │ Supervisor/AgentRouter │ RuntimePolicy(步数/预算/回退) │ EvidenceGapPlanner │
│  ToolRegistry ── 新增 ToolInventory 动态挂载 │ 输出守卫 │ 压缩 │ trace │ finding 写入权强制        │
└───────┬───────────────────────────────┬────────────────────────────────┬───────────────────────┘
        │ 研究轨（新）                    │ 课程轨（保留）                    │ 共享出口
┌───────▼───────────────────────────────┴──────────────┐        ┌──────────▼──────────────────────┐
│  research/ 假设驱动研究循环（新增）                      │        │ agents/ 既有确定性 Agent（保留）   │
│  状态机: RECON→SURFACE→HYPOTHESIZE→PLAN→BUILD→RUN      │        │ Planner/SourceAudit/Binary/      │
│        →OBSERVE→TRIAGE→(CONFIRM|REJECT|PIVOT)          │        │ Fuzz(受控)/Report                │
│        →VARIANT→EVIDENCE_PACKAGE                       │        └──────────────────────────────────┘
│  角色(prompt 模式): Lead Researcher / Toolsmith /       │
│   Triage Analyst / Critic(证伪) / Librarian            │
│  数据: HypothesisRecord / ExperimentRecord / Journal   │
└───────┬───────────────────────────────────────────────┘                     │
        │ ACI 命令（聚合入口、结构化反馈、guardrail）                            │
┌───────▼─────────────────────────────────────────────────────────────────────▼──────────────────┐
│  harness/ 研究内核（新增）                                                                        │
│  ┌────────────────────┐  ┌──────────────────────┐  ┌──────────────────────────────────────────┐ │
│  │ ResearchKernel      │  │ Workspace/FS         │  │ Evidence Watcher（自动落盘成 Evidence）      │ │
│  │ 持久 IPython + bash │  │ /workspace 隔离       │  │ crash/asan/cov/harness/notes 目录监视       │ │
│  │ exec_python/shell   │  │ snapshot/restore     │  └──────────────────────────────────────────┘ │
│  │ 流式 observation    │  │ 进程组管理/kill       │  ┌──────────────────────────────────────────┐ │
│  └─────────┬──────────┘  └──────────┬───────────┘  │ vatools：容器内 importable 工具库（新增）     │ │
│            │ 工具即库函数: from vatools import codeql, ghidra, fuzz, cov, angr_tools, triage ...  │ │
└────────────┼───────────────────────┼───────────────────────────────────────────────────────────┘
             │                       │
┌────────────▼───────────────────────▼───────────────────────────────────────────────────────────┐
│  tools/ 正交强工具 Adapter 层（新增；第三方全部在 Adapter 边界后）                                  │
│  CodeQL │ Semgrep(粗筛) │ Ghidra(headless) │ libFuzzer+Sanitizers │ AFL++(QEMU) │ FuzzIntrospector│
│  llvm-cov │ angr(定向) │ Frida │ AFLNet(协议) │ nuclei(Web) │ exploitable+gdb │ SymbolExtractor  │
└────────────┬───────────────────────────────────────────────────────────────────────────────────┘
             │ 全部运行于隔离后端
┌────────────▼───────────────────────────────────────────────────────────────────────────────────┐
│  隔离后端 harness/backends（新增）                                                                 │
│  开发期: WSL2 + Docker(ubuntu:24.04 研究镜像) 内叠 nsjail + 禁网 netns + cgroups v2 + 只读根       │
│  评测期: 远程 Linux runner（Firecracker/Kata，SSH/REST 下发）                                      │
│  教学兜底: 现有 Windows Job Object（仅课程轨）                                                      │
└───────────────────────────────────────────────────────────────────────────────────────────────┘
        ▲ 知识层 knowledge/（扩展）                          ┌──────────────────────────────┐
        │ CWE 知识库(保留) │ 漏洞模式卡 pattern_cards/（新增） │  验证/证据层（保留，唯一终态）   │
        │ 情景记忆 episodic.py（新增）│ 项目画像 profile（新增）│  EvidenceVerifier layered-v1  │
        └──────────────────────────────────────────────────►│  + 修复版对照强制 + Reviewer    │
                                                            │  review/dossier 披露状态机       │
                                                            └─────────────────────────────────┘
```

研究循环状态机（mermaid，便于支持的阅读器渲染）：



```mermaid
stateDiagram-v2
    [*] --> RECON
    RECON --> SURFACE: 目标画像/构建通过
    SURFACE --> HYPOTHESIZE: 攻击面+可达性清单
    HYPOTHESIZE --> PLAN: HypothesisRecord(含证伪条件/预算)
    PLAN --> BUILD: 实验设计(harness/脚本/查询)
    BUILD --> RUN: Reflexion 修编译/环境错误(有上限)
    RUN --> OBSERVE: 覆盖/崩溃/违例/空结果
    OBSERVE --> TRIAGE: Watcher 自动落盘证据
    TRIAGE --> REJECTED: 证伪/误报(写情景记忆)
    TRIAGE --> CONFIRMED: 复现+根因+修复版对照
    TRIAGE --> PIVOT: 线索不足→换假设/换工具/换攻击面
    PIVOT --> HYPOTHESIZE
    CONFIRMED --> VARIANT: 同模式变体扫描(Big Sleep 剧本)
    VARIANT --> EVIDENCE_PACKAGE
    REJECTED --> HYPOTHESIZE: 预算内
    EVIDENCE_PACKAGE --> [*]
```

### 4.3 与现有代码的融合：保留 / 改造 / 新增 / 废弃（到目录级）



| 处置          | 模块                                                                                                                                    | 具体动作                                                                                                                     |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| **保留不动**    | `contracts/` 四冻结件、`verification/evidence_verifier.py`、`agent_runtime/` 有界机制、`benchmark/` 评测与 LeakGuard、`review/dossier.py`、`llm/` 抽象层 | 研究轨出口映射到既有 Candidate/Evidence；Verifier 规则只增强不放松                                                                          |
| **保留 + 接入** | `fuzz/libfuzzer.py`（RealLibFuzzerEngine）                                                                                              | 包进 `tools/fuzz_adapter`；前置 "自动 harness 生成 + 编译" 流水线；cov 改读真实 llvm-cov/sancov，8.4 留痕字段保留                                  |
| **改造**      | `agent_runtime/supervisor.py`、`policies.py`、`tool_registry.py`                                                                        | 新增 research 路由与研究预算（kernel 步数、墙钟、CPU、token）；ToolRegistry 支持按 target profile 动态挂载 ToolInventory；研究轨 LLM 输出同样过 OutputGuard |
| **改造**      | `agents/code_audit_agent.py`、`planner_agent.py`                                                                                       | CodeAudit 从 "复审已有候选" 前置为 "对高危模块主动发问"，其能力并入研究循环的 Lead Researcher；Planner 增加研究任务图                                          |
| **改造**      | `analyzers/source/`（Python/native auditor）                                                                                            | 自研分析降级为 "画像与线索供应商"（函数摘要、入口、危险 API 候选点喂给 CodeQL/LLM）；跨过程污点交给 CodeQL，不再手写半成品                                               |
| **改造**      | `analyzers/binary/`                                                                                                                   | PE/ELF/ 壳检测保留为摄入画像；反编译 / 调用图 / 危险 callsite 可达性改由 Ghidra headless + Ghidra 脚本产出，radare2 适配器下线                             |
| **改造**      | `sandbox/`                                                                                                                            | 新增 `backends/wsl_docker.py`、`backends/remote_runner.py` 实现同一 SandboxManager 接口；WindowsJobBackend 标注 "仅课程轨"               |
| **改造**      | `knowledge/`                                                                                                                          | 新增 `patterns/`（漏洞模式卡 YAML）、`episodic.py`（情景记忆）、`project_profile.py`（构建 / 画像记忆）；CWE 库保留                                   |
| **新增**      | `harness/`                                                                                                                            | kernel/session/workspace/snapshot/process/watcher/aci/audit + backends（§7）                                               |
| **新增**      | `tools/`                                                                                                                              | tool\_inventory.py + 各工具 Adapter（§5）；`adapters/` 中 semgrep 迁入，bandit 下线                                                  |
| **新增**      | `research/`                                                                                                                           | loop.py（状态机）、hypothesis.py、roles/（角色 prompt）、toolwright（harness 生成与修复）、triage.py、variant.py、journal.py                   |
| **新增**      | `contracts/research.py`                                                                                                               | HypothesisRecord / ExperimentRecord / ResearchJournal / ToolManifest（附录 B）                                               |
| **新增**      | `docker/research-base/`                                                                                                               | Ubuntu 24.04 研究镜像 Dockerfile + 目标构建模板（附录 C）                                                                              |
| **降级 / 废弃** | `fuzz/engine.py` ControlledFuzzEngine                                                                                                 | 改名为 `TeachingFuzzEngine`，仅课程确定性测试使用，不进 ToolInventory，不暴露给研究 Agent                                                        |
| **废弃**      | 伪覆盖指标 `unique_signatures/executions`（`fuzz/engine.py:270-276`）                                                                        | 研究轨删除，统一为 llvm-cov/sancov 真实边覆盖；教学轨如保留必须显式命名 `coverage_proxy` 并在 UI / 报告标注                                               |
| **下线**      | `adapters/bandit`、radare2 伪代码人读注释链路                                                                                                   | 能力分别被 Semgrep/CodeQL、Ghidra 覆盖，避免重复工具占上下文                                                                                |
| **不计入能力**   | `testlab/llm_vuln_scanner.py`、8 教学壳家族之外的 unknown\_protector 宣称                                                                        | 定位为独立课程实验，不计入 0day 能力叙事                                                                                                  |

### 4.4 一次研究任务的端到端时序（以 C 库目标为例）



```
1. intake：录入目标（源码 tarball/仓库 commit），签署授权 scope，冻结 GT（benchmark/LeakGuard 封存）
2. RECON：harness 起研究容器→生成构建画像（能否 cmake/make、有无现有 fuzz target、sanitizer 可行性）
3. SURFACE：Fuzz Introspector/llvm-cov 画像 + CodeQL 建库 + 入口/危险 API 清单 → 攻击面列表落盘
4. HYPOTHESIZE：Lead Researcher 读画像（按需取码），产出 N 张 HypothesisRecord（CWE、source→sink、证伪条件、预算）
5. PLAN/BUILD：Toolsmith 在 kernel 内写 libFuzzer harness（Reflexion 修编译错，上限如 5 轮）
6. RUN：libFuzzer+ASan/UBSan 限时运行；覆盖边实时回流；卡住则 Critic 触发 PIVOT（换种子/换函数/angr 定向）
7. OBSERVE/TRIAGE：Watcher 捕获崩溃→ASan 解析+stack hash 去重+exploitable 初判→Triage Analyst 根因归因
   - 崩溃来自 LLM 新写 harness 自身缺陷 → 标记 harness_bug，不计候选（FalseCrash 纪律）
8. CONFIRM 路径：独立重放 N 次稳定 → 最小化（afl-tmin/脚本）→ 修复版/补丁对照 clean →
   映射为 VulnerabilityCandidate(CANDIDATE) + 证据集 → EvidenceVerifier 三层判定 → Reviewer 终裁
9. VARIANT：以确认 bug 的模式卡在同库/同函数族做变体扫描
10. EVIDENCE_PACKAGE：自动生成证据包（构建方法、版本、崩溃输入、ASan、根因、复现步骤、影响、修复建议）
11. 人工 gate：是否对外披露由人决定（dossier 状态机；practice 模式恒 draft）
```

## 5. 正交工具集：每域唯一最强、禁止重复

> 选型依据与战绩出处见
> `_research/03`
> 。原则：
> **一个能力域只给 AI 一个首选工具**
> ；功能重叠的工具不进 AI 工具清单（可在容器内存在，但不进 ACI、不占上下文）；工具按目标画像动态暴露。

### 5.1 正交工具选型总表（AI 可见工具的权威清单）



| 能力域               | 唯一首选                                                     | 备选（仅在首选不适用时按条件启用）                                                        | Adapter 接入                                    | 被取代 / 禁止重复暴露的工具                                 | 许可证                                   | 何时暴露（target profile）                     |
| ----------------- | -------------------------------------------------------- | ------------------------------------------------------------------------ | --------------------------------------------- | ----------------------------------------------- | ------------------------------------- | ---------------------------------------- |
| 语法层解析 / 符号取码      | **tree-sitter**（自研 SymbolExtractor 封装，Vulnhuntr/Jedi 模式） | Jedi（仅 Python 导航）                                                        | Python binding，进程内                            | 不让 LLM 直接面对 ast/grep 裸调用                        | MIT                                   | 所有源码目标                                   |
| 源码漏洞静态分析          | **CodeQL CLI**（跨过程数据流 / 污点，产出 taint path 证据）             | **Semgrep** 仅作秒级粗筛与自定义轻规则；Joern **不接**（CPG 与 CodeQL 重叠且生态弱）              | 子进程 `codeql database create/analyze`，SARIF 解析 | bandit（下线）、Joern、自研 native 规则的 "漏洞判定" 角色（保留为画像） | CodeQL 专有（分析开源免费）；Semgrep LGPL/CLI 免费 | 源码目标（C/C++/Python/Java/Go 等 CodeQL 支持语言） |
| 覆盖 / 可达性画像        | **Fuzz Introspector + llvm-cov**                         | gcov（仅无 clang 时）                                                         | JSON / 文本解析                                   | 自研 coverage diff、伪 coverage\_proxy              | Apache-2.0                            | C/C++ 源码 fuzz 目标                         |
| 覆盖反馈 fuzz（有源码）    | **libFuzzer + Sanitizers**（ASan/UBSan，MSan/TSan 按需）      | —                                                                        | 编译链接 harness，子进程                              | TeachingFuzzEngine（不暴露）；Honggfuzz（重叠，不接）        | Apache-2.0 with LLVM exceptions       | 可重编译的 C/C++ 目标                           |
| 覆盖反馈 fuzz（无源码二进制） | **AFL++（QEMU/Unicorn 模式）**                               | Honggfuzz 仅在需要硬件 PMC 且环境支持时（默认不装）                                        | 外部进程（不静态链接，规避 AGPL 传染）                        | 自研字节变异引擎                                        | AFL++ AGPL-3.0（外部调用合规）                | 仅有二进制、且授权 fuzz 的目标                       |
| 协议 fuzz（有状态网络服务）  | **AFLNet**                                               | boofuzz（仅无源码且无法插桩时）                                                      | CLI/Python                                    | 自研协议变异                                          | Apache-2.0 / MIT                      | 网络服务目标（默认不暴露）                            |
| 内核 fuzz           | **syzkaller**                                            | —                                                                        | 独立 VM                                         | —                                               | Apache-2.0                            | 仅 Linux 内核目标（本期不启用）                      |
| LLM harness 合成    | **OSS-Fuzz-Gen 模式（自研实现，不整体依赖其项目）**                       | Fuzz4All 思路（语法输入目标）                                                      | 复用其 prompt 结构与修复闭环，Apache-2.0                 | 让 LLM 无约束手写 harness 无验收                         | Apache-2.0                            | 所有源码 fuzz 目标                             |
| 二进制反编译 / 逆向       | **Ghidra analyzeHeadless + Python (Ghidrathon) 脚本**      | IDA/Binary Ninja 仅未来有商业 license 时作 Adapter；dewolf **不接**（与 Ghidra 反编译重复） | headless CLI + 脚本产物 JSON                      | radare2 人读伪代码链路（下线）、Capstone 裸指令（仅保留为内部库）       | Apache-2.0                            | 二进制目标                                    |
| 定向符号执行 / 求输入      | **angr**（已知目标点反求输入、CFG 辅助）                               | QSYM 仅在混合 fuzz 破局时（M3 后评估）；KLEE 不接（路径爆炸、在线性价比低）                          | `import angr`（容器内）                            | 不用 angr 做日常反编译（与 Ghidra 重复）                     | BSD                                   | TRIAGE/PIVOT 阶段按需，不常驻                    |
| 内存错误检测            | **Sanitizers（ASan/UBSan/MSan/TSan）**                     | Valgrind 仅目标无法重编译时兜底（慢 20-50×）                                           | 编译 flags                                      | 任何自研崩溃判定                                        | LLVM 例外许可                             | 所有可编译目标                                  |
| 无源码动态 hook / 追踪   | **Frida**                                                | strace/ltrace（行为摸底，系统自带不算独立工具域）；DynamoRIO/PIN 不接（重、重叠）                   | Python/JS binding                             | —                                               | Frida 双开源许可                           | 二进制动态分析时按需                               |
| 二进制执行底座           | **QEMU user-mode（由 AFL++ QEMU 模式封装）**                    | Unicorn（angr 内部 / 固件单步）                                                  | 不单独暴露                                         | 不重复接 QEMU                                       | GPL                                   | 随 AFL++/angr                             |
| 崩溃可利用性分类          | **exploitable（gdb 插件）+ ASan 结构化解析**                      | AFL++ crash triage（去重 / 最小化随 AFL++ 用）                                    | gdb 脚本 + 自研 parser                            | LLM 自判可利用性（禁止）                                  | 开源                                    | TRIAGE 阶段                                |
| Web 漏洞扫描          | **nuclei**（模板化、JSON/SARIF）                               | mitmproxy 仅请求重放观察；Burp/wfuzz/ffuf 不进自动化链路                                | CLI                                           | 自研 Web 规则、多扫描器堆叠                                | MIT                                   | Web 目标（默认不暴露）                            |
| 经验 / 记忆           | **自研 knowledge/episodic（sqlite + 本地嵌入）**                 | mem0 仅在评估后作为实现替换                                                         | Python API，进程内                                | 多套记忆库                                           | mem0 开源                               | 所有研究任务                                   |
| 沙箱执行              | **harness 内核（nsjail/Docker）**                            | Windows Job（仅课程轨）                                                        | harness/backends                              | 在宿主机直接跑目标                                       | —                                     | 全部研究任务                                   |

"唯一首选" 的硬含义：ToolInventory 中每个 domain 只有一个 `primary: true`；备选必须写明触发条件，由 Supervisor 按条件挂载，而不是让 LLM 自己在两个同类工具里挑 ——**选择歧义本身就是上下文浪费和误操作来源**。

### 5.2 ToolInventory：工具注册、裁剪与上下文预算

**（1）清单即数据**：`configs/tools/tool_inventory.yaml` 声明全部工具，ToolRegistry 启动时按 target profile 过滤后只注册命中的工具。



```
# configs/tools/tool_inventory.yaml（示例条目）
- domain: source_static
  name: codeql
  primary: true
  adapter: vulnagent.tools.codeql_adapter:CodeQLAdapter
  invoke: subprocess                 # subprocess | python_lib | kernel_lib | mcp
  applies_to: {target_type: [source, project], languages: [c, cpp, python, java, go]}
  needs: {image: research-base, network: false}
  cost: {wallclock_s: 600, tokens_hint: 0}
  output: {format: sarif, max_inline_chars: 4000, spill: true}   # 超长落盘返回指针
  aci: {command: static.query, params_schema_version: 1}
  version_pinned: "codeql-bundle-v2.20.x"
  sha256: "<发布后锁定>"
- domain: source_static
  name: semgrep
  primary: false
  enable_when: "profile.wants_quick_prefilter == true"
  # ...
```

**（2）按目标动态暴露最小工具集**：Supervisor 在 intake 阶段生成 target profile（`{target_type, language, has_source, can_rebuild, is_network_service, is_kernel, arch, os}`），ToolRegistry 只挂载 `applies_to` 命中且 `enable_when` 成立的工具。示例：



| 目标画像                | 挂载的工具域（其余全部不可见）                                                                       |
| ------------------- | ------------------------------------------------------------------------------------- |
| C 源码库（可 cmake）      | symbol、codeql、introspector、libfuzzer+sanitizers、llvm-cov、harness\_synth、triage、memory |
| C/C++ 二进制（无源码）      | ghidra、aflpp\_qemu、frida、angr（按需）、triage、memory                                       |
| Python Web 项目       | symbol (jedi/tree-sitter)、codeql、semgrep (粗筛)、nuclei（不挂载任何 fuzz）                      |
| 网络服务（有源码）           | symbol、codeql、aflnet、libfuzzer（消息解析库路径）、frida、memory                                  |
| 课程教学轨（Windows/mock） | 既有确定性工具集，不挂载任何研究轨工具                                                                   |

**（3）聚合而非碎片化**：对 LLM 暴露的是**少量聚合命令**，不是几十个细粒度 function。统一入口 `va(domain, action, **args)`（ACI 命令面见 §7.6），例如 `va("fuzz","run", engine="libfuzzer", time_budget=900)`，而不是 `start_fuzz/stop_fuzz/get_cov/get_crashes/minimize/replay...` 六个 function。目标：**任意时刻 LLM 可见工具签名总量 ≤ 15 个聚合命令、工具清单 token ≤ 1500**。

**（4）工具描述去冗余**：每个 ACI 命令的描述只写 "何时用、输入、输出、失败怎么办" 四段，统一模板；禁止把工具自带的长篇 help 原文注入上下文（SWE-agent ACI 教训：反馈紧凑度直接决定成功率）。工具的详细 howto 放在 kernel 内 `vatools.<domain>.docs()`，LLM 需要时主动拉取（按需取码原则）。

**（5）输出 ACI 化 + 指针化**：所有工具输出经 adapter 归一为 `{status, summary, fields{}, artifacts:[{evidence_hint, path}], next_actions[]}`；超过 `max_inline_chars` 的内容（反编译全文、日志、coverage 报告）自动落盘，只回摘要 + 路径 + evidence\_id 候选。LLM 要用全文时用 `fs.read` 按范围取。

**（6）工具版本与供应链**：镜像内工具版本在 Dockerfile 锁定、二进制包校验 sha256；ToolInventory 带版本号写入 trace；工具升级走镜像版本，不在任务中 `apt install` 最新版（防 rug pull / 结果不可复现）。

### 5.3 Adapter 统一接口（tools/ 目录）

所有工具 Adapter 实现同一 Protocol（`tools/base.py`），业务模块只依赖该接口（AGENTS.md §21 第 10 条：第三方永远在 Adapter 边界后）：



```
class ToolAdapter(Protocol):
    name: str
    domain: str
    async def available(self) -> ToolAvailability: ...      # 检查安装/授权/镜像
    async def run(self, req: ToolRequest) -> ToolResult: ... # 统一入参/出参/超时/取消
    def parse(self, raw: bytes) -> ToolResult: ...           # 原始输出→结构化字段+产物清单
    async def as_evidence(self, result: ToolResult,
                          collector: EvidenceCollector) -> list[str]:
        """把产物登记为 Evidence，返回 evidence_ids；工具不得直接造 Candidate。"""
```

规划中的 Adapter 文件（每个 1 个文件、职责单一）：



```
src/vulnagent/tools/
  base.py                 # ToolAdapter/ToolRequest/ToolResult/ToolAvailability
  inventory.py            # 读 tool_inventory.yaml + target profile 过滤
  codeql_adapter.py       # database create/analyze、SARIF→data_flow/taint_path 证据
  semgrep_adapter.py      # 粗筛（由现有 adapters/semgrep 迁入）
  ghidra_adapter.py       # analyzeHeadless 批量反编译、函数/调用图/字符串/xref 导出 JSON
  introspector_adapter.py # 可达性-覆盖差值、fuzz blocker
  fuzz_adapter.py         # libFuzzer 编译/运行/cov/corp/崩溃；AFL++ QEMU；AFLNet 子命令
  coverage_adapter.py     # llvm-cov/sancov 统一边覆盖口径
  angr_adapter.py         # 定向 CFG/约束求解，严格超时与内存上限
  frida_adapter.py        # hook 脚本执行与 trace 采集
  triage_adapter.py       # ASan/UBSan 解析、stack hash、exploitable 分类、崩溃最小化
  nuclei_adapter.py       # Web 目标（默认禁用）
  symbol_adapter.py       # tree-sitter/Jedi 符号取码（Vulnhuntr 模式）
```

### 5.4 工具与证据的映射（工具只产证据，不产结论）



| 工具产物                          | EvidenceType（冻结枚举）                               | 可靠性默认值                              |
| ----------------------------- | ------------------------------------------------ | ----------------------------------- |
| CodeQL taint path / data-flow | `taint_path` / `data_flow`                       | 0.7（工具线索，需动态或第二来源）                  |
| Ghidra 反编译 / 调用图              | `disassembly` / `call_path` / `tool_result`      | 0.6                                 |
| libFuzzer/AFL++ 崩溃输入          | `fuzz_input`                                     | 0.9（输入本身可信，是否为漏洞待判定）                |
| ASan/UBSan 报告                 | `sanitizer_output` + `crash_log` + `stack_trace` | 0.95                                |
| llvm-cov 覆盖                   | `coverage`                                       | 0.9                                 |
| Frida / 运行 trace              | `runtime_trace`                                  | 0.8                                 |
| 修复版对照结果                       | `verification_result`                            | 0.95                                |
| LLM 的假设 / 归因文本                | `model_reasoning_summary`                        | **0.3，且永远不能单独支撑 CONFIRMED**（沿用现有守卫） |

### 5.5 MCP 策略：核心不走 MCP，重型 GUI 工具可选边界接入



* **不接 MCP 的**：CodeQL、Semgrep、libFuzzer、AFL++、angr、Frida、nuclei、自研符号取码 —— 全部以容器内库函数 / CLI 提供。理由：零序列化开销、零 tool poisoning 面、schema 与上下文完全可控（MCP 工具定义无签名，存在 Tool Poisoning/Rug Pull/Tool Shadowing 风险，见 OWASP MCP Security Cheat Sheet）。

* **评估接入的**：**GhidraMCP**（[github.com/LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)，约 27 个反编译 / 导航工具）—— 仅当自研 Ghidra headless 脚本不能满足交互式追问时，作为 `binary` 域的可选 transport（`invoke: mcp`），且必须：①版本锁定、本地 stdio；②工具描述经白名单过滤后才允许进上下文（描述视为不可信输入）；③仍包在聚合命令 `va("binary", ...)` 之后，不裸暴露；④默认关闭。

* **明确不接**：Metasploit MCP（越 "不做自动利用" 红线、社区未审计）、Burp MCP（商业授权、非本期目标）、FuzzingLabs 侦察集合（Web 侦察堆叠、重复）。

* 任何 MCP server 的启用都要在 ToolInventory 登记并经同一套 target profile 裁剪，不允许 agent 自行安装 server。

## 6. AI 推理增强：假设驱动的漏洞研究循环

> 用户认为这部分 "特别重要"。本章给出状态机、数据结构、角色分工、prompt / 上下文工程、记忆、模型路由与失败回溯，全部可直接实现，不停留在方法论。

### 6.1 研究循环状态机（research/loop.py）

状态与进出条件（每个状态有固定输入、输出、预算、守卫）：



| 状态                | 主导角色                    | 进入条件             | 动作                                                                                           | 退出 / 分支                                                           | 预算守卫                                       |
| ----------------- | ----------------------- | ---------------- | -------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------ |
| RECON             | Lead                    | 任务开始、镜像就绪        | 构建目标、识别构建系统 / 语言 / 现有测试 / 现有 fuzz target、sanitizer 可行性、生成 build profile                      | →SURFACE；构建失败进 Reflexion 修复（≤5 轮）→仍失败 `BLOCKED_BUILD`（触发 §8 停止条件） | 墙钟 30 min                                  |
| SURFACE           | Lead+Librarian          | build profile 就绪 | CodeQL 建库跑查询包、Ghidra 反编译（二进制）、Introspector 画像、入口点 / 危险 API / 可达未覆盖函数清单、攻击面打分                 | →HYPOTHESIZE                                                      | 墙钟 60 min                                  |
| HYPOTHESIZE       | Lead+Critic             | 攻击面清单就绪          | 逐攻击点生成 HypothesisRecord；Critic 当场做可证伪性审查，退回空泛假设                                              | 假设板（按预期信息量 × 可行性排序）→PLAN                                          | 每目标假设 ≤20，每轮新假设 ≤5                         |
| PLAN              | Lead                    | 假设入板             | 选假设，写 ExperimentRecord：用哪个工具、harness 形态、输入空间、成功 / 证伪判据、预算                                    | →BUILD                                                            | 单实验计划 ≤10 min 思考                           |
| BUILD             | Toolsmith               | 实验计划就绪           | 在 kernel 写 harness / 驱动脚本 / CodeQL 查询 /angr 脚本；编译；失败回喂 build log 自修（Reflexion，≤5 轮）          | →RUN；修不成转 PIVOT 并记录 harness\_bug                                  | 墙钟 45 min                                  |
| RUN               | Toolsmith               | 构建通过             | 限时跑实验；coverage/crash 流式观察；到达时间盒或覆盖停滞阈值                                                       | →OBSERVE                                                          | 单实验 fuzz 预算默认 20 min CPU（可按假设买更多，≤120 min） |
| OBSERVE           | Triage                  | 运行结束             | Watcher 已落盘；解析覆盖增量 / 崩溃 / 违例；harness 自身崩溃与目标缺陷分离（FalseCrash 纪律）                              | →TRIAGE                                                           | —                                          |
| TRIAGE            | Triage+Critic           | 有观察结果            | stack hash 去重、根因归因（source→sink）、可达性论证、exploitable 初判、**设计证伪实验**（换输入 / 加断言 / 修复对照）            | 证实→CONFIRMED 流程；证伪→REJECTED 写记忆；线索不足→PIVOT                        | 每崩溃归因 ≤30 min                              |
| PIVOT             | Lead+Critic             | 假设被证伪或卡住         | 选择：变异体假设、换工具（fuzz→angr 定向）、换攻击面、降 scope；更新 Journal                                           | →HYPOTHESIZE/PLAN                                                 | 同一假设最多 PIVOT 2 次后强制关闭                      |
| CONFIRMED         | Verification（确定性，非 LLM） | 根因 + 稳定复现        | 重放 N 次（默认 5 次全中）、最小化、修复版对照 clean、映射 Candidate + 证据集、EvidenceVerifier 三层判定、必要时 Reviewer 多视角终裁 | →VARIANT                                                          | 走现有 verification 代码                        |
| VARIANT           | Lead                    | 首个确认             | 以根因模式卡扫同函数族 / 同模块 / 相似 API（Big Sleep variant 剧本）；模式卡入库                                       | →EVIDENCE\_PACKAGE                                                | 墙钟 30 min                                  |
| EVIDENCE\_PACKAGE | Report（确定性模板 + LLM 润色）  | 确认 / 全部预算耗尽      | 生成证据包（§8 M4 模板）、诚实标注未证实项                                                                     | 任务结束，等人                                                           | —                                          |

### 6.2 HypothesisRecord（研究循环的核心数据结构，新增契约）



```
# contracts/research.py（新增，不动冻结件；完整字段见附录 B）
class HypothesisStatus(str, Enum):
    draft = "draft"
    critic_screened = "critic_screened"
    experimenting = "experimenting"
    supported = "supported"          # 有证据支撑，待 Verification
    falsified = "falsified"          # 已证伪
    pivoted = "pivoted"              # 主动转向
    closed_unresolved = "closed_unresolved"

class HypothesisRecord(BaseModel):
    hypothesis_id: str
    task_id: str
    cwe_id: str | None
    title: str                        # 一句话：在 <location>，<污染源> 经 <路径> 导致 <故障>
    attack_surface_ref: str           # 指向 SURFACE 产出的攻击面条目（落盘路径）
    source: str                       # 污染源/入口（符号+位置）
    sink: str                         # 危险操作（符号+位置）
    presumed_path: list[str]          # 预期调用/数据流（可分段，证据后补）
    rationale: str                    # 为什么这里可能有问题（引用画像/模式卡/代码事实）
    pattern_card_refs: list[str]      # 命中的漏洞模式卡
    predicted_fault: str              # 预期违例：ASan 类型/断言/语义后果
    experiment_plan: ExperimentPlan   # 工具、harness 形态、输入空间、预算
    falsification_criteria: list[str] # 可证伪条件（必须具体、可执行判定）
    budget: Budget                    # wallclock/cpu_minutes/token/tool_calls
    status: HypothesisStatus = HypothesisStatus.draft
    evidence_ids: list[str] = []
    critic_notes: list[str] = []
    history: list[PivotRecord] = []   # 每次转向的原因与新信息
```

纪律：**没有可执行证伪条件的假设，Critic 直接退回**（"可能有缓冲区溢出" 不算假设；"解析 X chunk 的长度字段时，长度 > 剩余字节会被传入 memcpy（位置 foo.c:123），构造该输入应触发 ASan heap-buffer-overflow；若 1 万次定向输入与边界断言均不触发则证伪" 才算）。

### 6.3 角色分工（research/roles/，以 prompt 模式实现，不滥增 LangGraph 节点）

关键克制：这些角色**主要是同一 ResearchKernel 会话内的 prompt 模式（system/role 切换）与循环槽位**，不是七个常驻 Agent—— 避免重蹈 "顺序调几个 prompt 就叫多智能体" 的反模式（AGENTS.md §2.1 明令禁止）。只有需要独立上下文 / 独立工具权限 / 独立写入权的环节才是独立 Agent（Verification、Reviewer 保持独立）。



| 角色                       | 范式                            | 职责                                                   | 模型档               | 独有约束                                                        |
| ------------------------ | ----------------------------- | ---------------------------------------------------- | ----------------- | ----------------------------------------------------------- |
| **Lead Researcher**      | Plan-and-Execute + ReAct      | 维护假设板与实验队列，调 ACI 工具推进状态机，写 Journal                   | T1 强推理            | 只能写假设 / 计划 / 实验记录，不能写 Candidate 结论                          |
| **Toolsmith（铁匠）**        | CodeAct + Reflexion           | 在 kernel 内写 / 改 harness、构建脚本、解析脚本；编译失败按 build log 自修 | T2（写代码强的）标准模型     | 脚本只能落在 /workspace；构建命令经 allowlist；harness 自崩标记 harness\_bug |
| **Triage Analyst**       | Hypothesis-driven             | 崩溃去重、根因归因、可达性、可利用性初判、构造证伪实验                          | T1 强推理            | 结论分两级："事实"（工具输出）与 "推断"（自己的话），分列                             |
| **Critic（证伪者）**          | Self-Refine 的反向用法 + 部分 debate | 假设筛查时专挑不成立理由；TRIAGE 时构造最强反例（净化输入、边界检查存在性、不可达论证）      | T1 强推理（与 Lead 异构） | 不允许 "总体成立" 式橡皮图章；必须给出至少一条可执行证伪实验或明确放行                       |
| **Librarian**            | RAG 检索                        | 检索 CWE 知识、模式卡、本任务历史观察、跨任务情景记忆、项目画像                   | T2 / 嵌入模型         | 只检索 - 引用，不生成结论                                              |
| **Verification Officer** | 确定性 + hypothesis-driven       | **独立 Agent**，沿用 EvidenceVerifier；重放、修复版对照、三层判定       | 确定性工具为主，LLM 仅整理   | 唯一可写 confirmed/rejected/uncertain（现有写入权强制不变）                |
| **Reviewer**             | ToT/debate（仅此时开启）             | 高风险 / 冲突结果二次复核；CONFIRMED 前的最后关口                      | T1，必要时异构模型双评      | 平时关闭省 token                                                 |

### 6.4 Prompt 与上下文工程（具体到组成）

**（1）System prompt 固定五段**（`configs/prompts/research/*.txt`）：



1. 角色与目标：你在授权目标上做漏洞研究，目标是让证据说话；给出状态机当前状态与本状态任务；

2. 工具 ACI：只列当前画像下挂载的聚合命令签名 + 四段描述（≤1500 token）；

3. 证据纪律：工具输出 = 事实，你的话 = 推断，分列；模型推理不能自证漏洞；harness 自崩不算漏洞；不得编造路径 / 输出；引用必须给 artifact 路径；

4. 安全边界：禁网、不得尝试逃逸、不得触达授权 scope 外目标、不得生成武器化利用（AGENTS.md §10/§11 原文要点）；

5. 输出 schema：本状态要求的结构化输出（HypothesisRecord/ExperimentRecord/Journal 条目），自由文本走 OutputGuard。

**（2）上下文分三层管理**（沿用并扩展现有 compaction）：



| 层              | 内容                                                   | 管理方式                                                             |
| -------------- | ---------------------------------------------------- | ---------------------------------------------------------------- |
| 常驻层（≤8k token） | 任务与目标画像、当前假设板（每张假设仅标题 + 状态 + 预算）、工具索引、Journal 最近 5 条 | 每轮必带，由编排层压缩维护                                                    |
| 工作层（按需拉取）      | 代码片段、反编译函数、coverage 报告、ASan 日志、模式卡全文                 | **全部落盘 + 指针**，LLM 用 symbol/fs 工具按范围取（Vulnhuntr 取码模式），单次取回 ≤4k 字符 |
| 历史层（检索）        | 已关闭假设、全部实验记录、trajectory、跨任务经验                        | 不进上下文，Librarian 按 query 检索 top-k 摘要                              |

**（3）观察（observation）压缩规范**：编译错误只回首个 error 与相关上下文 20 行；fuzz 运行回进度摘要（速率、cov 增量、最后崩溃摘要）而非完整日志；CodeQL/Ghidra 输出回结构化条目 + 路径；所有原始输出落盘可查。每条 observation 附 `next_actions` 建议（adapter 生成，不是 LLM 编）。

**（4）防跑偏 prompt 级守卫**：假设板上每条假设带年龄（轮次）与预算消耗；Lead 每轮必须先更新 Journal（"我现在在验证哪个假设、上次实验说明了什么、这一步要做什么、为什么"）再行动 —— 这是 ReAct 纪律的强制化，防止 agent 在工具输出里迷路空转。

### 6.5 记忆与漏洞模式库（knowledge/ 扩展）

三种记忆，各司其职，全部版本化、可审阅、可清空（防错误经验污染）：



1. **漏洞模式卡库&#x20;**`knowledge/patterns/<cwe>-<name>.yaml`**（手工 + 蒸馏，随仓库版本化）**。每张卡是一份 "可执行的专家经验"：



```
# knowledge/patterns/cwe-787-heap-write-length-confusion.yaml 示例结构
cwe: CWE-787
name: 长度字段与剩余字节不一致导致的堆越界写
languages: [c, cpp]
surfaces: [反序列化, 分块解析, 文件格式, 网络协议]
code_smells:
  - "长度字段经网络/文件读入后未与剩余缓冲区大小比较即进入 memcpy/memmove"
  - "有符号长度字段未检查负值"
static_seeds: ["codeql 查询：taint from length field to memcpy without bounds guard"]
harness_template_ref: templates/harness/fuzz_length_prefixed_chunk.cpp
input_strategy: "按长度前缀结构生成，优先 {len=remaining+1, len=-1, len=0xffff}"
expected_faults: ["AddressSanitizer: heap-buffer-overflow (write)"]
triage_checklist:
  - "崩溃栈是否落在目标代码而非 harness"
  - "长度字段是否可控（回溯到 fuzz 输入字节偏移）"
  - "修复版同输入是否 clean"
falsification_hints: ["边界断言插桩后 1 万次定向输入不触发", "长度在入口被 clamp"]
case_refs: ["仅引用公开模式案例，禁止引用持出目标答案"]
```

首批模式卡 20 张（覆盖 fuzz 高收益类型）：CWE-787/788/416/415/125/190/191/121/122/124、CWE-20/476/617（断言 abort）、CWE-369/193、UBSan 类（signed overflow/alignment/nullability），Python 侧沿用现有 5 类（命令注入 / SQL / 路径 / 反序列化 / 动态执行）+ IDOR/SSRF（Web 目标）。



1. **情景记忆&#x20;**`knowledge/episodic.py`**（sqlite + 本地嵌入，任务内与跨任务两级）**：记录被证伪的假设（含证伪证据）、harness 踩坑（某项目的构建怪癖）、误报模式（哪类 CodeQL 结果在此项目不可达）、成功路径。检索结果只作 "建议先看"，不允许直接当结论。实现优先用 sentence-transformers 小模型本地跑（禁网要求），不可用则退化为 sqlite FTS 的 BM25，不引外部 embedding API 处理私有代码。

2. **项目画像&#x20;**`knowledge/project_profile.py`：构建命令、编译器版本、可用 sanitizer、现有 harness / 测试入口、覆盖热点、已试过的种子策略 —— 让中断的长跑任务可从 checkpoint 续跑（AIxCC 稳定性教训）。

### 6.6 模型路由与预算（扩展 llm/router.py、budget.py）

**模型分档**（沿用 OpenAI 兼容 adapter，DeepSeek/GLM/Kimi/Ollama 均可填位）：



| 档      | 用途                                 | 选型策略                            | 失败降级                                   |
| ------ | ---------------------------------- | ------------------------------- | -------------------------------------- |
| T1 强推理 | 假设生成、Critic、Triage 归因、复杂 PIVOT 决策  | 配置 `REASONER_MODEL`（支持长思考的推理模型） | 不可用时该任务排队转人工，不用弱模型硬挖（弱模型挖洞 = 高误报 + 烧钱） |
| T2 标准  | Toolsmith 写 harness / 脚本、报告整理、观察摘要 | `DEFAULT_MODEL`（性价比模型）          | 重试→T3                                  |
| T3 本地  | 大批量代码块摘要、敏感不便出网的代码、离线演示            | Ollama 本地 coder 模型              | 跳过（该步骤可选）                              |
| 确定性    | 一切能由工具判定的事（覆盖、崩溃、复现、数据流）           | **不调模型**                        | —                                      |

**预算模型**（写入 RuntimePolicy 的研究档 `ResearchBudget`，附录 B）：



* 每任务：墙钟上限（默认 4h，可买至 12h）、fuzz CPU 分钟池（默认 120 CPU-min）、token 池（默认 400k，按档分别计价）、kernel 动作数（默认 200）、假设总数（20）、单假设 Reflexion 上限（5）、PIVOT 上限（2 / 假设）。

* 预算分配起步值：Lead 30%、Toolsmith 35%、Triage 20%、Critic 15%（M4 按实测调）；超 80% 预算时 Supervisor 强制收敛为 "收尾当前最有希望假设 + 出包"，对应现有 router 的 "最后一步留给 report"。

* 所有花费实时记账（BudgetedLLM 已有计量，扩展 kernel/CPU 维度），写进 trace 与证据包附录，支撑 "每 bug 成本" 指标。

### 6.7 失败回溯与卡死处置（让 "证伪" 成为循环的燃料）



| 情形             | 检测信号                                 | 自动处置                                                                                        |
| -------------- | ------------------------------------ | ------------------------------------------------------------------------------------------- |
| harness 编译反复失败 | Reflexion 达 5 轮                      | 关闭该实验，记录构建障碍到项目画像，PIVOT 为 "换入口 / 换库版本"，BUILD 失败率入指标                                         |
| fuzz 覆盖停滞      | 连续 5 min 边覆盖零增长且无新崩溃                 | 三级破局：①Introspector 指向新未覆盖函数，Toolsmith 加 harness；②LLM 生成结构化种子 / 字典；③angr 对道路段定向求解；仍无增长则关闭该假设 |
| 假设被证伪          | 满足 falsification\_criteria           | 带证据写入情景记忆，Lead 从假设板取下一张；定期复盘高频死法反哺模式卡                                                       |
| 重复打转           | 同一路由 / 同类工具调用重复（沿用 route\_repeats=2） | 现有确定性回退；研究轨新增 "强制 PIVOT 且必须换工具域"                                                            |
| 崩溃无法归因         | Triage 超时 / 根因不清                     | 标 UNCERTAIN（现有状态），保留崩溃输入与 trace，转 Reviewer / 人工，不硬判 CONFIRMED                               |
| kernel / 容器崩溃  | 心跳丢失、OOM、超时                          | 自动从最近 snapshot 恢复（≤2 次），仍崩则迁移新容器并从 Journal checkpoint 续跑；事件入 trace（AIxCC 稳定性要求）             |
| LLM 输出违规       | 想自写 CONFIRMED、要联网、要越界命令              | OutputGuard + ACI deny + 写入权校验三重拦截，记一次违规，累计 3 次该角色降级为确定性模式                                  |

## 7. Harness 详细设计：ResearchKernel

> 这是用户说的 "harness 的感觉" 的落地章。参考 OpenHands（持久 IPython 内核 + 事件流）、SWE-agent（ACI 精简命令面）、Big Sleep（调试器 + 源码检索 + testcase 闭环）、E2B（microVM 快照），但不引入对这些项目的运行时依赖，只借鉴模式、自研薄实现。

### 7.1 部署拓扑



```
┌─────────────────────────────── Windows 开发机（宿主机）───────────────────────────────┐
│  VulnAgent 进程（FastAPI + AgentRuntime + research loop）                                │
│  └─ harness/backends/wsl_docker.py  通过 docker CLI / Docker Desktop API 管控容器        │
│        │  docker Desktop（WSL2 backend）                                                 │
│        ▼                                                                                │
│  ┌──────────────────────── WSL2 utility VM（Linux）─────────────────────────────────┐  │
│  │  research-base 容器（Ubuntu 24.04，每任务一个，可并发 fanout≤4）                      │  │
│  │  ┌──────────────────────────────────────────────────────────────────────────────┐ │  │
│  │  │ nsjail 内层（每次 exec 可选包裹：禁网 netns + seccomp + 只读根 + cgroup 限额）  │ │  │
│  │  │  ├─ Kernel Supervisor（Python，容器启动时常驻，监听 localhost unix socket）      │ │  │
│  │  │  │   ├─ 持久 IPython kernel（ipykernel，跨动作保变量/import/编译产物）           │ │  │
│  │  │  │   ├─ bash 执行器（进程组管理、流式 stdout、wall-clock 超时硬杀）              │ │  │
│  │  │  │   └─ vatools 包（codeql/ghidra/fuzz/cov/angr_tools/triage/fs/snapshot...）  │ │  │
│  │  │  ├─ /workspace（目标源码、build、corpus、artifacts；volume 挂载，宿主可见）      │ │  │
│  │  │  └─ Evidence Watcher（inotify 监视 artifacts 子目录，命中即登记回传）            │ │  │
│  │  └──────────────────────────────────────────────────────────────────────────────┘ │  │
│  │  容器网络：none（默认）；构建期临时网络走 host 白名单代理，构建后关闭                  │  │
│  └──────────────────────────────────────────────────────────────────────────────────┘  │
│  评测期替代：backends/remote_runner.py → 远程 Linux（Firecracker/Kata），同接口           │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

为什么是三层（容器 + nsjail + 资源限额）而不是只靠 Docker：fuzz 目标和 LLM 写的脚本都视为不可信；容器共享宿主内核，真实 fuzz 圈（OSS-Fuzz）的惯例是容器内再套 namespace/seccomp 沙箱并默认禁网。防御纵深任何单层都不够。

### 7.2 模块与接口（src/vulnagent/harness/）



```
src/vulnagent/harness/
  __init__.py
  kernel.py          # ResearchKernel：宿主侧门面，Agent 唯一接触的类
  session.py         # KernelSession：会话生命周期、心跳、checkpoint、重连
  backend.py         # KernelBackend(Protocol)：start/exec/push/pull/snapshot/kill
  backends/
    wsl_docker.py    # 开发期：docker run/exec/cp/commit，经 WSL2 Docker Desktop
    remote_runner.py # 评测期：SSH/REST 下发到远程 Linux runner（Firecracker/Kata）
    local_subprocess.py # 兜底：仅允许教学确定性动作（禁 fuzz 未知目标）
  workspace.py       # 工作区目录约定、文件读写 API、与宿主 artifacts 同步
  snapshot.py        # 快照：docker commit 镜像标签 / workspace rsync 基线；恢复
  process.py         # 进程组 spawn、超时 SIGKILL、孤儿回收、cgroup 写入
  watcher.py         # Evidence Watcher：产物目录→EvidenceCollector 自动登记
  aci.py             # ACI 聚合命令定义、参数 schema、反馈模板、guardrail
  audit.py           # 每个 action/observation → AgentMessage/DomainEvent trace
  images.py          # 研究镜像构建/拉取/版本校验（sha256）
```

宿主侧门面接口（关键方法签名，完整实现按 TDD 补测试）：



```
class ResearchKernel:
    async def open(self, task_id: str, profile: TargetProfile,
                   budget: ResearchBudget) -> KernelSession:
        """准备/启动镜像，挂载 /workspace/<task_id>/，返回会话；幂等可重连。"""

    async def exec_python(self, code: str, timeout: int = 120,
                          streaming: bool = True) -> KernelObservation:
        """在持久 IPython 内核执行 Python；变量、import、已编译产物跨调用存活。"""

    async def exec_shell(self, cmd: str, timeout: int = 300,
                         cwd: str = "/workspace", jail: bool = True,
                         network: bool = False) -> KernelObservation:
        """bash 执行；默认套 nsjail、禁网；命令经 denylist/allowlist 校验。"""

    async def va(self, domain: str, action: str, **params) -> ToolResult:
        """聚合工具入口：等价于内核内 vatools.<domain>.<action>(**params)，
        但经过 ToolInventory 授权、预算扣减、ACI 反馈归一与审计。"""

    async def fs_read(self, path: str, offset: int = 0, limit: int = 4000) -> str: ...
    async def fs_write(self, path: str, content: str) -> FileMeta: ...
    async def fs_list(self, path: str) -> list[DirEntry]: ...
    async def fs_grep(self, pattern: str, glob: str | None = None) -> list[GrepHit]: ...

    async def snapshot(self, label: str) -> SnapshotId: ...
    async def restore(self, snap: SnapshotId) -> None: ...
    async def checkpoint(self) -> Checkpoint:   # Journal+画像+容器快照，供长跑续跑
    async def close(self, reason: str = "done") -> SessionReport: ...  # 回收容器、汇总产物
```

KernelObservation 统一结构：`{status(running|ok|error|timeout|killed), stdout, stderr, returncode, artifacts[], coverage_delta?, killed_by_policy?, next_actions[]}`，超长字段自动截断并落盘（指针回传）。

### 7.3 工具即 importable library（vatools 包）

镜像内置 `vatools`（随仓库 `docker/research-base/vatools/` 打包进镜像，版本与 VulnAgent 锁定）。Agent 写的 Python 因此可以自由组合工具，而不是只能发固定 function call—— 这是 "自主性" 与 "不重复给工具" 的平衡点：**工具只有一份实现，同时是 ACI 命令和库函数**。



```
# 内核中 Agent 可以写这样的代码（CodeAct），工具实现全局唯一：
from vatools import codeql, fuzz, cov, triage, fs, ghidra

db = codeql.create_database("/workspace/target", language="c")
hits = codeql.run_query(db, suite="security-extended", language="c")
fs.write("/workspace/harness/fuzz_parser.cpp", HARNESS_CODE)   # 由 LLM 生成
build = fuzz.build_harness(
    source="/workspace/harness/fuzz_parser.cpp",
    target_sources=["/workspace/target/src/parser.c"],
    sanitizers=["address", "undefined"],
)
if not build.ok:                       # Reflexion：build.log 回给 Toolsmith 自修
    print(build.first_error(20))
else:
    run = fuzz.run(engine="libfuzzer", binary=build.binary,
                   corpus="/workspace/corpus", time_budget=1200,
                   artifact_prefix="/workspace/artifacts/crashes")
    print(cov.summary(run.coverage))   # 边覆盖增量，真实 llvm-cov 口径
    for c in run.crashes:
        print(triage.classify(c))      # ASan 解析 + stack hash + exploitable
```

vatools 与宿主 Adapter 的关系：`vatools.*` 是容器内薄客户端，真正的归一化 / Schema 映射 / 证据登记仍由宿主 `tools/*_adapter.py` 在结果回传后完成；容器内不允许直接写 VulnAgent 数据库或 Candidate（AGENTS.md §21：RuntimeState 与终态写入只在编排层）。

### 7.4 工作区、快照与目标生命周期

**（1）工作区目录约定（每个任务一个，volume 挂载，宿主可审计）**：



```
/workspace/<task_id>/
  target/            # 目标源码/二进制（只读挂载源材料，实验在 build/ 里改）
  build/             # 构建目录（可写）
  harness/           # Agent 生成的 harness/脚本（全部留痕，可评审）
  corpus/ seeds/ dict/
  artifacts/
    crashes/         # Watcher 监视：崩溃输入（含 sha256 命名）
    sanitizer/       # ASan/UBSan 原始输出
    coverage/        # profraw/profjson/边覆盖摘要
    traces/          # Frida/strace/gdb 记录
    notes/           # Journal、假设板、实验记录导出
  profile.yaml       # 目标画像（构建方式等）
  meta.jsonl         # 工作区事件流水（谁在何时写了什么）
```

**（2）快照策略（轻量优先，不追求 E2B 级秒级内存快照）**：



| 快照对象   | 手段                                                           | 用途              | 触发时机               |
| ------ | ------------------------------------------------------------ | --------------- | ------------------ |
| 工作区文件  | rsync 到 `snapshots/<id>/`（或 zfs/btrfs subvolume，若 runner 支持） | 改坏代码 / 实验污染后回滚  | 每个实验 BUILD 前自动     |
| 容器文件系统 | `docker commit` 打标签（research-base::）                         | 装过依赖、构建过目标后保存基线 | RECON 完成、目标首次构建成功后 |
| 研究状态   | Journal + 假设板 + 画像 + corpus 导出为 checkpoint.json              | 容器崩溃 / 长跑中断后续跑  | 每 10 min 及每次状态迁移   |

恢复顺序：checkpoint.json → 最近 workspace 快照 → 必要时回退容器镜像标签 → 内核重放 Journal 中 "未完成动作" 队列。

**（3）目标生命周期状态**：`REGISTERED（授权校验）→ IMAGE_READY → BASELINE_BUILT（首次干净构建+基线快照）→ EXPERIMENTING → TRIAGING → CLOSED`。每个目标在 BASELINE\_BUILT 时必须同时产出：sanitizer 版构建、plain 版构建（修复对照用）、基线 smoke 测试结果。构建不通过走 §8 停止条件，不硬啃。

### 7.5 隔离、资源限额与 kill-switch（具体到参数）

容器启动参数（`wsl_docker.py` 生成，等价命令注释保留以便手工复现）：



```
# 1) 容器级
docker run -d --name va-<task_id> \
  --network none \                                  # 默认完全禁网
  --read-only --tmpfs /tmp:rw,size=512m \           # 只读根 + 受限可写区
  --cap-drop ALL --security-opt no-new-privileges \ # 丢权、禁提权
  --pids-limit 512 --ulimit core=0 \
  -m 4g --cpus 2.0 --device-read-only-/dev/kmsg \   # cgroups：内存/CPU/进程数
  -v <task_workspace>:/workspace \
  research-base:<pinned> \
  /opt/vatools/kernel_supervisor.py

# 2) nsjail 内层（exec_shell(jail=True) 时，fuzz/不可信脚本必走）
nsjail --quiet -Mo --user 99999 --group 99999 \
  --disable_clone_newnet --iface_no_lo \            # 无环回、无网络
  --time_limit 1200 --rlimit_as 3000 --rlimit_fsize 512 \
  --rlimit_nofile 256 --max_cpus 2 \
  --read_only / --bindmount_ro /usr --bindmount_ro /lib ... \
  --bindmount /workspace/<task_id>/build ... \
  --seccomp_string 'POLICY va-fuzz' -- <cmd>
```

kill-switch 清单（全部自动、无需人确认）：



| 维度    | 上限（默认，可按任务配）                                                                                                     | 触发动作                      |
| ----- | ---------------------------------------------------------------------------------------------------------------- | ------------------------- |
| 单命令墙钟 | exec 1200s /fuzz 单实验预算（≤7200s）                                                                                   | 进程组 SIGTERM→3s→SIGKILL    |
| 会话总墙钟 | ResearchBudget.wallclock（4h，最高 12h）                                                                              | 停止派发新实验，进入收尾              |
| CPU   | 容器 2 核；fuzz CPU 分钟池 120                                                                                          | 到期杀 fuzz 进程               |
| 内存    | 4G（ASan 目标可配 8G）                                                                                                 | cgroup OOM kill，记录        |
| 磁盘    | 工作区 5G、单崩溃样本 ≤100MB、corpus ≤2G                                                                                   | 超限停止写入并告警                 |
| 网络    | 默认 none；仅构建期临时放开且走域名白名单（apt 镜像、pypi 镜像、github release 固定 URL）                                                    | 任何运行期外联直接杀进程 + 违规记录       |
| 命令    | denylist：mount/ptrace/insmod/ssh/scp/curl 外联 /nc/ 用户命名空间逃逸相关；构建命令 allowlist：make/cmake/ninja/clang/gcc/llvm-\* 等 | 拒绝执行并回 guardrail 提示       |
| 逃逸迹象  | seccomp 杀进程、异常 capabilities 请求、容器内 docker/sudo 调用                                                                | 立即 kill 整个会话、保留现场、转人工安全事件 |
| 一键停火  | `POST /tasks/{id}/abort` 或 Ctrl-C 传播                                                                             | session.close 强制回收全部进程与容器 |

镜像与供应链安全：镜像不含任何 API key / 凭据（LLM 调用从宿主代理，容器内只拿到临时、按任务计费的令牌或干脆由宿主代调）；工具二进制在 Dockerfile 锁版本 + 校验；构建期白名单代理留日志；容器不作为长期环境保留（任务结束销毁，快照按保留期清理）。

### 7.6 ACI 命令面（面向 LLM 的完整命令清单，≤15 个聚合命令）



| 聚合命令                | 主要 action（子命令，help 按需拉取）                                         | 反馈要点                                      |
| ------------------- | ---------------------------------------------------------------- | ----------------------------------------- |
| `journal.update`    | write                                                            | 强制每轮先写 "假设 / 上次结论 / 本步 / 理由"              |
| `hypothesis.manage` | create / screen / pivot / close                                  | 返回假设板精简视图与 Critic 意见                      |
| `symbol.fetch`      | get\_function / get\_callers / get\_callees / get\_xref / search | Vulnhuntr 式取码，单次 ≤4k 字符，带文件：行号            |
| `fs.*`              | read / write / list / grep                                       | 路径限定 /workspace，写入留 meta.jsonl            |
| `static.*`          | build\_db / query / summarize                                    | CodeQL 主、Semgrep 粗筛；SARIF 结构化，溢出落盘        |
| `binary.*`          | decompile / functions / xref / callsites                         | Ghidra headless 产物 JSON                   |
| `fuzz.*`            | build\_harness / run / replay / minimize / fixed\_compare        | libFuzzer 主、AFL++ QEMU 备；返回 cov 增量 + 崩溃摘要 |
| `cov.*`             | summary / gaps                                                   | llvm-cov 真实边覆盖；gaps 给可达未覆盖函数              |
| `symexec.*`         | reach\_input / cfg                                               | angr 定向，严格 10 min/2G 上限                   |
| `dyn.*`             | hook / trace                                                     | Frida 脚本执行（脚本经评审规则扫描）                     |
| `triage.*`          | classify / root\_cause / exploitability                          | 事实 / 推断分列；exploitable 仅初判                 |
| `snapshot.*`        | create / restore / checkpoint                                    | 返回 id 与体积                                 |
| `evidence.*`        | list / get / package                                             | 只读；证据只能由 Watcher/Adapter 登记               |
| `memory.*`          | recall / record\_pattern                                         | Librarian 检索 / 写入（写入需经去重与审阅标记）            |
| `task.*`            | status / finish / request\_human                                 | 状态、收尾出包、请求人工（HITL）                        |

每条命令的反馈模板统一为：`<结果一句话>\n<关键字段表>\n<产物指针>\n<建议下一步（最多3条）>\n<失败时的 recovery hint>`；命令失败必须告诉 Agent "怎么修"（SWE-agent guardrail 原则），不允许把裸堆栈丢回去。

### 7.7 产物自动落盘与证据登记（Watcher）



* Watcher 是容器内 supervisor 的一部分，inotify 监视 `artifacts/`；宿主侧 `harness/watcher.py` 同步消费事件。

* 识别规则（内容指纹，不靠文件名）：ASan 魔数（`==ERROR: AddressSanitizer:`）、UBSan（`runtime error:`）、libFuzzer crash 标记、ELF core、profraw、pcap/Frida trace。

* 每识别一件产物：计算 sha256、解析元信息（sanitizer 类型 /stack top / 信号）、调用 EvidenceCollector 登记为对应 EvidenceType（映射表 §5.4），回传 evidence\_id 到内核（`/workspace/artifacts/INDEX.jsonl`）。

* **Agent 不能手工创建 evidence 目录里的文件来 "伪造证据"**：证据文件由工具进程产出且 Watcher 校验生产者（属主 / 进程名 / 调用链 trace id）；Agent 写在 artifacts 的自由文本只进 notes/，类型恒为 model\_reasoning\_summary。

* 崩溃样本自动执行：sha256 命名、stack hash 去重、保留首次触发配置与 corpus 快照；CONFIRMED 流程自动跑 replay（5 次）与 fixed\_compare（修复版 / 补丁构建）。

### 7.8 与 AgentRuntime 的关系（不另起炉灶）



* ResearchKernel 注册为 ToolRegistry 的一个特殊 backend（`harness.kernel`），研究型 Agent 经现有消息协议申请 kernel 动作；kernel 动作与普通工具动作一样过预算、trace、OutputGuard。

* 新增研究档策略 `ResearchPolicy(RuntimePolicy)`：在现有 max\_agent\_steps 等上限之外加 kernel 动作数 / 墙钟 / CPU/token 预算与 §6.7 卡死规则；确定性回退目标改为 "收尾出证据包"。

* LangGraph 新增一个 research 子图（RECON→…→PACKAGE）作为 Supervisor 可路由的一段（与 code\_audit、bounded\_fuzz 路由并列），而不是替换整张图；课程轨目标画像不命中研究轨时，图与现在完全一致（双轨不互相污染）。

* Agent 永远不直接操作 Docker/nsjail/ 文件系统宿主侧；harness 是唯一通道，满足 AGENTS.md §21 第 5 条 "跨 Agent 调度只经 Orchestrator" 与第 10 条 "第三方在 Adapter 边界后"。

### 7.9 端到端走查（tinyxml2 风格目标，作为 M2 验收脚本的蓝本）



```
1. intake 录入 libxxx@<冻结 commit>，授权 scope=本地静态/动态分析，LeakGuard 封存
2. open kernel：容器拉起、禁网、workspace 就绪（约 10s）
3. RECON：Agent exec_shell 探测 cmake，写 build.sh（clang-18 + -fsanitize=address,undefined,fuzzer-no-link）
   → 首次构建成功 → docker commit 基线快照 BASELINE_BUILT
4. SURFACE：codeql build_db+security-extended（若干线索，落盘）；
   introspector/llvm-cov 给出"XML 文本节点解析函数可达但 0 覆盖"
5. HYPOTHESIZE：Lead 产出假设 H3——"text 节点长度按 UTF-8 字节与字符数混用，
   fuzz 输入构造多字节序列可触发 heap-buffer-overflow（xml.cpp:<行>）"；
   Critic 要求补证伪条件（2 万次多字节定向输入不触发即证伪）→ 通过
6. BUILD：Toolsmith 写 fuzz_xml_text.cpp 调 XMLDocument::Parse；
   第一次编译报缺 include → build log 回喂 → 第 2 轮编译通过（Reflexion）
7. RUN：libFuzzer 20 min；cov 边增长；第 11 分钟 ASan heap-buffer-overflow，
   Watcher 自动登记 fuzz_input+sanitizer_output+stack_trace
8. OBSERVE：崩溃栈在目标 xml.cpp；harness 自身无缺陷（plain 构建同输入不立即 abort，
   排除 FalseCrash）
9. TRIAGE：minimize 到 47 字节；stack hash 去重；根因为字符/字节长度差；
   replay 5/5 触发；Agent 写最小补丁（长度改字节数）→ fixed 构建同输入 clean
10. 映射 Candidate(CANDIDATE)→EvidenceVerifier：observed_fault✓ root_cause✓
    （taint 输入偏移+代码位置双证据）security_impact✓（越界写、ASan 可利用性初判）
    → CONFIRMED 0.85；Reviewer 异构模型复核无异议
11. VARIANT：同模式扫 attribute/comment/CDATA 解析路径，产出变体假设结果
12. PACKAGE：证据包自动汇编；新颖性待人工解禁后核对；未核对前状态 UNCERTAIN→
    不得对外声称 0day（即使内部已 CONFIRMED，"0day"定性还需新颖性人工 gate）
```

## 8. 分阶段路线：里程碑、验收指标、停止条件

> 工期按 1 人主力、约 6-8 周小学期剩余容量估算（单位：人日）；每阶段必须先过验收再进入下一阶段。每阶段都有 "半天跑不通就回退" 的硬性停止条件 ——AIxCC 的教训是稳定性决定成败，死磕环境是最常见的进度杀手。

### 8.1 里程碑总览



| 里程碑 | 周期   | 主题                 | 出口标准（全部满足）                                                                                                 |
| --- | ---- | ------------------ | ---------------------------------------------------------------------------------------------------------- |
| M0  | 3 人日 | 环境与骨架              | WSL2 研究镜像一键构建；kernel 能 exec python/shell、kill-switch 生效；新增契约与测试落地；`pytest` 全绿                              |
| M1  | 6 人日 | 正交工具层              | CodeQL/Ghidra/libFuzzer/AFL++/Introspector/llvm-cov 六类 adapter 在真实小目标上跑通并自动产 Evidence；ToolInventory 动态挂载生效 |
| M2  | 8 人日 | Harness-First 研究内核 | 研究状态机 + 四角色 + harness 合成闭环跑通；在持出练习目标上自动生成 harness、覆盖曲线真实增长；复现 1 个历史 CVE（能力验证，不计战绩）                         |
| M3  | 8 人日 | 发现力冲刺              | 持出集 6-8 目标完整评测；≥1 个 L1 发现（修复版对照闭环）；variant 剧本、angr 定向、模式卡 v1 就位                                            |
| M4  | 5 人日 | 稳定性与证据包            | 连续 24h×3 目标长跑不崩、可续跑；CVE 级证据包模板与披露 gate 走通；消融与台账完成                                                          |

### 8.2 M0：环境与骨架（3 人日）

工作项：



1. 启用 WSL2（Ubuntu 24.04）+ Docker Desktop；写 `docker/research-base/Dockerfile`（清单见附录 C），构建并 sha256 锁定；

2. `harness/` 骨架：backend Protocol + wsl\_docker 后端 + ResearchKernel 的 open/exec\_python/exec\_shell/close + 进程组超时杀；

3. nsjail 内层配置与禁网验证；cgroups 内存 / CPU 限额验证；

4. `contracts/research.py` 新增契约（附录 B）+ 契约测试；

5. ToolInventory 配置加载与按 profile 过滤的单测；

6. 研究轨开关 `RESEARCH_TRACK_ENABLED=false` 默认关，课程轨零影响回归。

验收命令与标准：



* `docker run --network none research-base:<ver> /opt/vatools/selfcheck.py` 全绿（clang/llvm/libFuzzer/CodeQL/Ghidra/python 版本断言）；

* kernel 内 `while true; do :; done` 被墙钟杀掉；申请 10G 被 cgroup OOM；`curl` 外联被网络策略拒绝；三类 kill-switch 各有自动化测试；

* `python -m pytest` 全量通过（基线 1045 passed，见台账，允许新增不允许减少）。

**停止条件**：WSL2/Docker 在开发机半天内无法稳定运行（虚拟化未开启 / 版本不兼容）→ 不纠缠，当天下班前切换为 "远程 Linux 云主机（最小规格，按小时计费）+ remote\_runner" 方案；若远程也不可用，则 M1 起所有动态实验降级到学校 Linux 机器 SSH，文档记录环境限制，不把时间烧在环境上。

### 8.3 M1：正交工具层（6 人日）

工作项（每个 adapter 配 1 个真实目标的集成测试）：



1. `codeql_adapter`：`database create` + `security-extended` 查询包 + SARIF→Evidence；

2. `ghidra_adapter`：analyzeHeadless 批量反编译，导出 functions/calls/strings/xref JSON；

3. `fuzz_adapter`（libFuzzer）：包装现有 RealLibFuzzerEngine，补 "clang 编译 harness→链接 ASan/UBSan→运行→cov/corp/ 崩溃" 全链；

4. `fuzz_adapter`（AFL++ QEMU）：对一个无源码小二进制跑通；

5. `coverage_adapter`：llvm-cov export 边覆盖；`introspector_adapter`：可达性 - 覆盖差值 JSON；

6. `triage_adapter`：ASan/UBSan 解析、stack hash、exploitable gdb 分类；

7. `symbol_adapter`：tree-sitter 函数 / 调用关系取码（Python 侧补 Jedi）；

8. ToolInventory 按 §5.2 画像挂载；ACI 反馈归一；证据 Watcher v1（crash/sanitizer 两类）。

验收：在 2 个练习目标（tinyxml2、一个小型 ELF 工具）上，一条命令串起 "建库→查询→编译 harness→fuzz 10 min→崩溃 / 覆盖自动入证据库"；AI 可见工具签名 ≤15、清单 ≤1500 token 有测试断言；bandit/radare2 链路从 AI 面消失有测试断言。

**停止条件**：CodeQL CLI 在 WSL 内半天内不能建库（Java / 资源问题）→ 静态主工具降级为 Semgrep + 自研规则增强，并在文档中把 "跨过程污点" 从 M2 范围移除；Ghidra headless 半天跑不通 → M1 二进制域只交付 AFL++ QEMU，Ghidra 顺延 M3。

### 8.4 M2：Harness-First 研究内核（8 人日）

工作项：



1. `research/loop.py` 状态机（RECON→SURFACE→…→PACKAGE）与 LangGraph research 子图；

2. 四角色 prompt（Lead/Toolsmith/Triage/Critic）+ Journal 强制更新 + 假设板；

3. OSS-Fuzz-Gen 式 harness 合成：prompt 模板（现有 target 示例 + FuzzedDataProvider 用法 + 反模式）、编译错误 Reflexion 回喂（≤5 轮）、覆盖增量验收、FalseCrash 识别（harness 自身缺陷→harness\_bug 不计候选）；

4. 模型路由 T1/T2/T3 与 ResearchBudget 记账（token+CPU + 墙钟 + 动作数）；

5. 快照 /checkpoint/ 容器崩溃恢复；

6. 模式卡首批 8 张（先 CWE-787/788/416/125/190/476/617 + Python 命令注入）；

7. **能力验证实验**：选 2 个已公开历史 CVE 的练习目标（如 OSS-Fuzz-Gen 复盘过的 tinyxml2/OpenSSL 旧版本同类），让系统在只知道 "目标 + 版本"、不知道 CVE 细节的条件下复现崩溃 —— 此实验仅用于验证闭环，**不计入任何 0day 战绩**，且 CVE 信息对研究 prompt 保密（只允许出现在事后核对脚本中）。

验收：练习目标上 harness 自动生成成功率 ≥60%（OSS-Fuzz-Gen 公开口径 14/31≈45%，我们目标小、可放宽目标选择，定 60%）；至少 1 个历史 CVE 被系统独立重新触发并走完修复版对照；覆盖口径全部为真实 llvm-cov 边覆盖；全流程 Journal/trajectory 可回放。

**停止条件**：T1 强推理模型连续 2 天不可用或质量不足以产出合格假设（Critic 退回率 >80%）→ M2 验收降为 "T2 + 人工扮演 Lead 决策" 的半自动版并如实标注，不拿弱模型全自动的高误报结果充数。

### 8.5 M3：发现力冲刺（8 人日）

工作项：



1. 冻结持出集（§10.1），6-8 个目标：3-4 个小型 C 库（可 cmake/autotools 构建、体量 <50k LOC，如 JSON / 解析 / 压缩 / 图像小库的较旧但维护中的版本）、2 个无源码小二进制（同库 stripped 构建）、1-2 个 Python Web 小项目（可选）；

2. 结构感知种子：文件格式模板语料 + 模式卡输入策略 + LLM 种子生成；

3. `angr_adapter` 定向求输入（道路段破局，10 min/2G 硬上限）；

4. Ghidra 语义分析：危险 API callsite 可达性脚本（二进制目标产出候选线索）；

5. variant 剧本：以 M2 复现的历史 bug 模式为教学范例（不使用持出目标自身任何已知 bug 信息）；

6. 模式卡补齐到 20 张；情景记忆跨任务检索上线；

7. 跑完 §10 全部对照与消融，出 `zero_day_claim_ledger.md`。

验收（L1 标准）：完整轨道在 ≥2 个持出目标上相对 AFL++ 等时基线（每目标同等 CPU 时间）产生新增 unique 崩溃或显著覆盖提升；≥1 个目标完成 "独立复现 5/5 + 根因 + 修复版 clean" 的 L1 闭环；全部实验通过泄漏审计。

**停止条件**：某目标 2 小时内无法完成 sanitizer 构建（依赖 / 构建系统怪癖）→ 立即换预备名单中的下一目标，持出集始终保留 2 个替补；不为单一目标延期超过半天。

### 8.6 M4：稳定性、证据包与披露 gate（5 人日）

工作项：



1. 长跑：3 目标 × 24h 无人值守，记录中断次数、自动恢复成功率、checkpoint 续跑正确性；

2. CVE 级证据包模板（§8.7）自动生成 + 内部红队评审（由人按 checklist 挑刺）；

3. Reviewer 异构双评与 ToT 仅在冲突时开启的策略落地；

4. 披露 gate：证据包→`review/dossier.py` 状态机；practice 模式恒 draft（现有逻辑）；真实披露材料（CNVD 模板已有 `docs/07_review/disclosure/`）只生成不提交；

5. 成本核算：每目标 / 每确认 bug 的 CPU - 小时、token、墙钟、人工干预次数；

6. 文档与复现包：镜像版本、ToolInventory 版本、种子、命令、Journal、证据全部归档。

验收：24h×3 长跑自动恢复率 100%（允许崩溃、不允许丢任务）；证据包通过红队 checklist（可复现、根因清楚、影响克制、无武器化内容）；所有对外口径过一遍 "宣称 / 已验证" 分级审查。

### 8.7 CVE 级证据包内容模板（EVIDENCE\_PACKAGE 自动汇编）



1. 摘要：目标名称 / 版本 /commit、漏洞类型 / CWE 初判、严重度建议（不确定就标 UNCERTAIN）；

2. 授权与范围：授权记录、实验时间、环境与镜像 digest；

3. 复现：构建命令（含编译参数）、harness/PoC 最小输入（仅崩溃证明，不含利用载荷）、一条命令复现脚本；

4. 证据：ASan/UBSan 原文、stack trace、崩溃输入 sha256、覆盖证据、source→sink 路径（静态 + 动态互证）；

5. 根因分析：代码位置、触发条件、为什么现有检查没拦住；

6. 影响边界：崩溃类型、exploitable 初判（明确 "仅初判"）、可达前提；不做武器化论证；

7. 修复建议与对照：最小修复思路 / 补丁 diff、修复版同输入 clean 的对照记录；

8. 新颖性核对清单（人工解禁后执行）：CVE/NVD/issue/advisory 检索记录与截图；核对前一律不得使用 "0day" 字样；

9. 附录：完整 Journal、trajectory、预算与成本、全部证伪假设记录（证明挖过哪里、怎么排除的）。

## 9. 安全、合规与授权边界

本章是 AGENTS.md §10、§11 在研究轨下的具体化，任何一条与开发效率冲突时，安全优先（AGENTS.md §20 优先级：正确性 > 安全性 >…）。

### 9.1 授权与目标准入



* 研究轨只接受三类目标：①本地 / 自研课程程序；②明确授权测试程序与自写 benchmark；③开源软件（许可证允许本地分析与构建）且经 owner 在授权模板中登记（沿用 `docs/00_project/local_authorized_audit_scope_template.md`），登记内容含目标来源、版本 /commit、允许的动作（静态 / 本地 fuzz / 是否允许网络协议测试）、有效期；

* intake 阶段 fail-closed：无授权记录、scope 不匹配、来源不明的二进制 / 压缩包一律拒绝进入研究轨（沿用现有 acceptance 门控并扩展）；

* 持出集目标的选择与冻结由 §10.1 程序约束，防止 "无意中选了已知答案"。

### 9.2 执行安全（技术措施见 §7.5，此处为政策）



* 未知 / 不可信程序永远在禁网沙箱内运行；宿主机直接执行未知二进制被 ACI 与 backend 双重禁止；

* 容器 /runner 只用于本项目；不与个人凭据、浏览器会话、SSH agent、云元数据接口同环境（禁网 + 不挂载敏感目录）；

* LLM 生成的代码视同不可信输入：只能在 kernel/nsjail 内跑，不能写入宿主项目源码目录（/workspace 之外只读），不能调用 VulnAgent 自身配置与密钥；

* fuzz 仅做缺陷发现与最小复现；发现疑似可利用后停止深入，不做利用链开发、不做绕过 ASan / 系统防护的研究、不做持久化 / 横向移动；

* PoC 交付边界：最小崩溃输入 + 复现脚本即止；不生成 shellcode/ROP/ 回连 / 投递类内容（`poc/service.py` 现有红线扩展到研究轨）。

### 9.3 网络与数据



* 默认禁网；构建期临时网络走白名单代理并留全量日志；研究过程中 Agent 没有任何外网访问能力（这同时天然满足评测的 "不得上网搜目标 CVE" 要求）；

* 私有 / 授权目标代码不出本机：不使用云沙箱（E2B/Modal）跑私有目标，不调用外部 embedding / 代码理解 API 处理目标代码；需要强隔离时用自管远程 runner；

* API key 走 `.env`（提交 `.env.example`），镜像与日志中不得出现密钥（沿用 §14）。

### 9.4 第三方工具与 MCP 供应链



* 工具仅从官方源安装、版本锁定、digest/sha256 校验；AFL++（AGPL）仅外部进程调用不分发；CodeQL 遵守其对开源分析免费的许可条款，不用于商业闭源目标分析；

* MCP server 默认全关；启用需登记 ToolInventory、版本锁定、描述过滤（§5.5）；禁止 agent 在运行中自行 pip/npm 安装工具或 MCP server（命令 denylist + 构建期白名单双控）。

### 9.5 披露与法律红线



* 漏洞披露是人工决策：系统只产出证据包与建议材料（CNVD 模板已有），任何对外提交、邮件、issue、发帖均由人执行；未完成新颖性核对与授权核对前，证据包标注 "INTERNAL - NOVELTY UNVERIFIED"；

* 负责任披露时限与渠道由人按厂商安全策略 / CNVD 流程执行；不公开炒作、不提前在公开仓库 / AI 对话中扩散细节；

* 法律边界提示（写入授权模板）：未经授权访问计算机系统、提供侵入工具受《网络安全法》《刑法》第 285/286 条等约束；课程只在本地与授权目标上活动；不测试任何第三方运行中的服务（含公网开源项目的官方演示站）。

## 10. 评估方案：证明能力，而不是感觉有能力

> 原则沿用仓库已有诚实度资产（benchmark 的 GT 隔离 / LeakGuard / 四组消融、
> `course_claim_ledger.md`
> 台账）。目标是让 "L1 是否达到" 可证伪。

### 10.1 未接触答案持出集冻结协议（Holdout Protocol）



1. **选人回避**：持出目标由非开发成员（或教师 / 随机脚本）从预备名单抽取；开发者在评测结束前不阅读这些目标的 issue tracker、CVE 列表、changelog 安全条目、上游 commit message；

2. **冻结**：记录源码 commit / 二进制 sha256 / 构建依赖版本，签名封存；评测期内目标版本不变；

3. **GT 封存**：已知 CVE / 历史漏洞清单由非开发成员密封（LeakGuard 扩展：关键词 / 补丁 hash 黑名单），实验结束后才用于核对 "我们发现的是不是已知问题"；

4. **物理隔离答案**：研究容器禁网（§9.3），prompt / 模式卡 / 检索记忆中不得出现持出目标名 + 漏洞关键词；模式卡只允许引用公开的、与持出目标无关的通用案例；

5. **时间盒**：每目标固定预算（默认 4h 墙钟 / 120 CPU-min/400k token），各轨道同预算；

6. **全程留痕**：Journal、trajectory、工具版本、种子、随机种子数全部归档，他人可用同一镜像 + 归档输入重放；

7. **解禁顺序**：实验结束→冻结结果→才允许查新颖性→登记台账；解禁后任何 "再跑一次发现的" 不计入本次成绩。

目标矩阵（含 2 个替补，构建失败即换）：



| 类别              | 数量      | 选择标准                                        | 例子方向（非最终名单，最终名单由非开发成员封存）           |
| --------------- | ------- | ------------------------------------------- | ---------------------------------- |
| 小型 C 库（源码）      | 3-4     | <50k LOC、可 Linux clang 构建、维护中或有历史版本、非教学刻意造洞 | JSON/INI/ 配置解析、压缩 / 解压、图像 / 字体解析小库 |
| 同库 stripped 二进制 | 2       | 由源码目标交叉构建，模拟无源码场景                           | 同上的 stripped+PIE ELF               |
| Python Web 小项目  | 1-2（可选） | 可本地起服务、有真实攻击面语义                             | 小型 Flask/FastAPI 应用                |
| 语言处理器（语法输入）     | 0-1（可选） | 验证 Fuzz4All 式语法输入路线                         | 小型 JS / 表达式 / 模板解释器                |

### 10.2 对照轨道（同目标、同预算、盲评）



| 轨道               | 配置                                              | 目的                                          |
| ---------------- | ----------------------------------------------- | ------------------------------------------- |
| B0 AFL++ 基线      | AFL++/libFuzzer 裸跑 + ASan，同 CPU 时间，空种子 / 官方测试种子 | 回答 "没有 AI 能不能发现"                            |
| B1 纯静态基线         | CodeQL security-extended + Semgrep 默认规则，无动态     | 回答 "静态工具 alone 能到哪"                         |
| B2 确定性 VulnAgent | 现有课程轨（无 LLM、无 harness 自主性）                      | 自研旧引擎对照                                     |
| B3 完整研究轨         | 本方案（LLM+harness + 工具 + 记忆），首次不含记忆、第二次含跨任务记忆     | 主结果；记忆增益单独对比                                |
| 消融 A             | B3 去掉 Critic                                    | 证伪者价值                                       |
| 消融 B             | B3 去掉 harness 合成（人工提供 harness）                  | 自主性价值                                       |
| 消融 C             | B3 去掉 variant 剧本                                | 变体分析价值                                      |
| 消融 D             | B3 工具全集 vs 故意暴露重复工具（加回 bandit + 多 fuzzer）       | 验证 "正交工具省上下文 / 提成功率" 的用户判断，记录工具选择错误率与 token |

### 10.3 指标口径（全部可机器统计，写进 evaluator）

发现力：



* `unique_crashes`：按 stack hash（崩溃类型 + 栈帧归一）去重的崩溃数；

* `confirmed_findings`：通过 EvidenceVerifier + 修复版对照的发现数（分 L1 候选 / 维护者确认两级登记）；

* `edge_coverage_delta`：相对空种子基线的真实边覆盖增量（llvm-cov/sancov，禁止代理指标）；

* `time_to_first_crash`、`harness_success_rate`（编译通过且不立即自崩的生成 harness 比例）；

* `hypothesis_yield` = supported 假设数 / 已关闭假设数；`falsification_rate` 单独报告（证伪多不是坏事，空转才是）。

质量：



* `FP_rate@verifier`：验证层驳回率；`evidence_completeness`：CONFIRMED 包的证据项齐备率；`replay_stability`（默认 5/5）；

* `harness_falsecrash_rate`：LLM harness 自身导致的崩溃占比（必须单列，防止把误报当战绩）。

自主性与稳定性：



* `human_interventions`：每目标人工介入次数（环境修复不算发现介入，但要单列）；

* `self_written_scripts`：Agent 自编脚本 / 命令占全部执行动作比例；`recovery_success_rate`：容器 / 内核崩溃后自动续跑成功率；

* `long_run_uptime`：24h 长跑任务完成率；`steps_per_finding`、`budget_per_finding`（CPU 小时 + token + 钱）。

新颖性（人工解禁后）：



* 每个 confirmed finding 过 CVE/NVD/GitHub advisory/issue 检索核对，结果三分类：`novel_unverified`（未查到公开记录，待专家 / 维护者判断）、`known`（命中公开记录，转为 "复现能力" 成绩）、`duplicate`（与本实验其他发现同源）。**只有走完核对流程才允许出现 "0day" 措辞，且 novel\_unverified ≠ confirmed 0day**。

### 10.4 防自欺清单（评审时逐条勾）



1. 发现者与确认者分离（现有架构强制，研究轨不变）；LLM 自评置信分一律不作数（Vulnhuntr 教训）；

2. LLM 生成 harness 的立即崩溃计 harness\_bug，不计漏洞（OSS-Fuzz-Gen FalseCrash 教训）；

3. 修复版对照是 CONFIRMED 必要条件，无法构建修复版时最高只能 UNCERTAIN；

4. 所有 "事实" 必须有工具产物路径，trajectory 中出现的路径必须真实存在（evaluator 校验）；

5. 盲评：证据包评审人不知道产出自哪条轨道（B0-B3 统一格式匿名）；

6. 战绩台账区分【已验证】【宣称】【未知】，沿用 `course_claim_ledger.md` 体例新建 `docs/07_review/zero_day_claim_ledger.md`；novelty unknown 永远写 unknown，不向 "是 0day" 靠拢；

7. 不与基线不公平比较：同预算、同目标版本、同种子可用性；基线跑出而主轨道没跑出的结果也要如实记录；

8. 课程轨成绩（nltk/authz/ 自研目标）与持出集成绩分账，不混在一个数字里；

9. 任何对外材料（报告 / PPT / 答辩）引用战绩时必须能回溯到台账行与证据包。

### 10.5 L1 通过判据（建议，可由教师 / 评审调整）

同时满足：



1. 持出集 ≥6 个目标完成全部轨道实验、零泄漏（LeakGuard + 禁网双保证）；

2. B3 完整轨在 ≥2 个目标上相对 B0 同预算基线有新增 unique confirmed 崩溃 **或** 边覆盖提升 ≥10 个百分点且最终导向 confirmed；

3. ≥1 个发现满足：5/5 复现、根因双证据（静态路径 + 动态违例）、修复版 clean、证据包通过盲评；

4. harness\_success\_rate ≥60%，24h 长跑 recovery\_success\_rate=100%；

5. 全部数字可由归档镜像 + 命令重放复现。

   达到即声明 "具备在授权未知目标上独立发现真实缺陷的能力（L1）"；是否存在 L2（维护者确认为未公开问题）取决于解禁核对与外部响应，如实报告。

## 附录 A：参考来源清单（完整分级见 \_research/ 三份笔记）

AI 自主挖洞系统：



* Vulnhuntr：[https://github.com/protectai/vulnhuntr](https://github.com/protectai/vulnhuntr)

* HackingBuddyGPT：[https://github.com/ipa-lab/hackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT) ；论文 arXiv:2308.00121、arXiv:2310.11409

* XBOW：[https://xbow.com/blog/top-1-how-xbow-did-it/](https://xbow.com/blog/top-1-how-xbow-did-it/) ；[https://xbow.com/blog/bing-images-rce-vulnerabilities](https://xbow.com/blog/bing-images-rce-vulnerabilities)

* AIxCC SoK：arXiv:2602.07666；开源 CRS：[https://archive.aicyberchallenge.com/](https://archive.aicyberchallenge.com/)

* CAI：[https://github.com/aliasrobotics/cai](https://github.com/aliasrobotics/cai) ；arXiv:2504.06017

* PentestGPT：[https://github.com/GreyDGL/PentestGPT](https://github.com/GreyDGL/PentestGPT) ；arXiv:2308.06782

* Big Sleep/Naptime：[https://projectzero.google/2024/10/from-naptime-to-big-sleep.html](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html) ；[https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/](https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/)

Harness / 沙箱 / MCP：



* OpenHands：[https://github.com/OpenHands/OpenHands](https://github.com/OpenHands/OpenHands) ；[https://docs.openhands.dev/openhands/usage/architecture/runtime](https://docs.openhands.dev/openhands/usage/architecture/runtime) ；CodeAct 论文 arXiv:2407.16741

* SWE-agent（ACI）：[https://github.com/SWE-agent/SWE-agent](https://github.com/SWE-agent/SWE-agent) ；arXiv:2405.15793

* E2B：[https://e2b.dev/](https://e2b.dev/) ；Firecracker：[https://firecracker-microvm.github.io/](https://firecracker-microvm.github.io/) ；nsjail：[https://nsjail.dev/](https://nsjail.dev/)

* MCP 规范：[https://modelcontextprotocol.io/](https://modelcontextprotocol.io/) ；OWASP MCP Cheat Sheet：[https://cheatsheetseries.owasp.org/cheatsheets/MCP\_Security\_Cheat\_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)

* GhidraMCP：[https://github.com/LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)

工具与 fuzz：



* OSS-Fuzz-Gen：[https://google.github.io/oss-fuzz/research/llms/target\_generation/](https://google.github.io/oss-fuzz/research/llms/target_generation/) ；[https://github.com/google/oss-fuzz-gen](https://github.com/google/oss-fuzz-gen)

* Fuzz Introspector：[https://introspector.oss-fuzz.com/](https://introspector.oss-fuzz.com/) ；Fuzz4All：[https://fuzz4all.github.io/](https://fuzz4all.github.io/)（arXiv:2308.04748）

* ChatAFL/AFLNet：NDSS 2024（Semantic Scholar 4fcd49afa8d0a960c6d07aa4e7a37956f5307a8a）

* libFuzzer：[https://llvm.org/docs/LibFuzzer.html](https://llvm.org/docs/LibFuzzer.html) ；AFL++：[https://aflplus.plus/](https://aflplus.plus/) ；syzkaller：[https://github.com/google/syzkaller](https://github.com/google/syzkaller)

* CodeQL：[https://codeql.github.com/](https://codeql.github.com/) ；Semgrep：[https://semgrep.dev/](https://semgrep.dev/) ；Ghidra：[https://ghidra-sre.org/](https://ghidra-sre.org/)

* angr：[https://docs.angr.io/](https://docs.angr.io/) ；Sanitizers：[https://github.com/google/sanitizers](https://github.com/google/sanitizers) ；Frida：[https://frida.re/](https://frida.re/)

* nuclei：[https://github.com/projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) ；exploitable：[https://github.com/jfoote/exploitable](https://github.com/jfoote/exploitable)

## 附录 B：新增数据结构（contracts/research.py 草案）



```
from enum import Enum
from pydantic import BaseModel, Field

class ExperimentKind(str, Enum):
    static_query = "static_query"
    harness_fuzz = "harness_fuzz"
    binary_fuzz = "binary_fuzz"
    symbolic = "symbolic"
    dynamic_trace = "dynamic_trace"
    replay = "replay"
    fixed_compare = "fixed_compare"

class Budget(BaseModel):
    wallclock_s: int = 14400
    cpu_minutes: int = 120
    tokens_total: int = 400_000
    kernel_actions: int = 200
    reflexion_rounds: int = 5
    pivots: int = 2

class ExperimentPlan(BaseModel):
    kind: ExperimentKind
    tools: list[str]                      # 必须是 ToolInventory 中已挂载的工具名
    harness_ref: str | None = None        # /workspace/harness 下脚本路径
    input_space: str                      # 种子/字典/结构生成策略描述
    success_criteria: list[str]           # 观测到什么算支持假设
    falsification_criteria: list[str]
    time_budget_s: int

class ExperimentRecord(BaseModel):
    experiment_id: str
    hypothesis_id: str
    plan: ExperimentPlan
    status: str = "planned"               # planned|building|running|observed|harness_bug|done|failed
    build_attempts: int = 0
    artifacts: list[str] = []             # /workspace/artifacts 下产物路径
    evidence_ids: list[str] = []
    coverage_edge_delta: int | None = None
    summary: str = ""

class PivotRecord(BaseModel):
    reason: str
    new_information: str
    next_tool_domain: str

class HypothesisRecord(BaseModel):
    hypothesis_id: str
    task_id: str
    cwe_id: str | None
    title: str
    attack_surface_ref: str
    source: str
    sink: str
    presumed_path: list[str]
    rationale: str
    pattern_card_refs: list[str] = []
    predicted_fault: str
    experiment_plan: ExperimentPlan
    falsification_criteria: list[str]
    budget: Budget
    status: str = "draft"
    evidence_ids: list[str] = []
    critic_notes: list[str] = []
    history: list[PivotRecord] = []

class JournalEntry(BaseModel):
    seq: int
    state: str
    active_hypothesis: str | None
    last_finding: str                     # 上次实验说明了什么
    next_action: str                      # 这一步做什么
    why: str                              # 为什么
    tool_calls: list[str] = []
    spend: dict = Field(default_factory=dict)

class ResearchJournal(BaseModel):
    task_id: str
    entries: list[JournalEntry] = []
    checkpoint_at: str | None = None
```

ToolInventory 条目 schema（`configs/tools/tool_inventory.yaml` 的校验模型，放 tools/inventory.py）：字段与 §5.2 示例一一对应（domain/name/primary/adapter/invoke/applies\_to/enable\_when/needs/cost/output/aci/version\_pinned/sha256），加载时强制：每 domain 恰一个 primary、sha256 非空、未知 domain 拒绝注册。

## 附录 C：工具链安装与验收命令（WSL2 Ubuntu 24.04）



```
# docker/research-base/Dockerfile（要点版，完整文件在 M0 落地）
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang-18 lldb-18 llvm-18 llvm-18-dev llvm-18-tools lld-18 compiler-rt-18 \
    cmake ninja-build make pkg-config autoconf automake libtool \
    python3 python3-pip python3-venv ipython3 git ripgrep jq gdb strace ltrace \
    nsjail sudo ca-certificates openjdk-21-jre-headless unzip wget && \
    rm -rf /var/lib/apt/lists/*
# AFL++（QEMU 模式）、nsjail 版本随发行版锁定；CodeQL/Ghidra 按固定版本下载并校验 sha256：
#   codeql-bundle-linux64.tar.gz（codeql.github.com 下载页，版本写入 ToolInventory）
#   ghidra release zip（ghidra-sre.org，配 Ghidrathon/Python 脚本支持）
# Fuzz Introspector：pip 安装固定版本（仅画像工具，不需要完整 OSS-Fuzz 集群）
RUN pip3 install --break-system-packages --no-cache-dir \
    ipykernel angr pwntools sentence-transformers networkx pyyaml httpx \
    fuzz-introspector==<pinned>
COPY vatools /opt/vatools
COPY kernel_supervisor.py /opt/vatools/kernel_supervisor.py
WORKDIR /workspace
ENTRYPOINT ["/opt/vatools/kernel_supervisor.py"]
```

宿主侧（Windows）一次性准备：



```
wsl --install -d Ubuntu-24.04            # 需 BIOS 开启虚拟化；半天不通则走远程 runner（§8.2 停止条件）
# 安装 Docker Desktop（WSL2 backend），在设置中集成 Ubuntu-24.04
wsl -d Ubuntu-24.04 -- docker --version
```

镜像自检（M0 验收）：



```
docker build -t research-base:m0 -f docker/research-base/Dockerfile docker/research-base
docker run --rm --network none research-base:m0 /opt/vatools/selfcheck.py
# selfcheck 断言：clang-18 存在且支持 -fsanitize=address,undefined,fuzzer；
# codeql version；ghidra analyzeHeadless --help；python import angr,vatools；nsjail --version
```

libFuzzer 冒烟（M1 验收，容器内）：



```
printf '#include <stddef.h>\n#include <stdint.h>\nextern "C" int LLVMFuzzerTestOneInput(const unsigned char*p,size_t n){if(n>4&&p[0]==66)__builtin_trap();return 0;}' > /tmp/s.cpp
clang++-18 -fsanitize=address,undefined,fuzzer /tmp/s.cpp -o /tmp/s
mkdir -p /tmp/c && printf 'BOOM!' > /tmp/c/a && /tmp/s /tmp/c -runs=100   # 预期命中 trap，验证 ASan/崩溃链路
```

CodeQL/Ghidra 冒烟（M1 验收）：



```
codeql database create /tmp/db --language=cpp -s /workspace/target --command="cmake --build build"
codeql database analyze /tmp/db cpp-security-extended --format=sarif-latest --output=/tmp/r.sarif
analyzeHeadless /tmp/ghproj Proj -import /workspace/target/bin/app -postScript /opt/vatools/export_calls.py
```

（完）