# 06 Round-2 前沿方法调研笔记（JunIP / Centaur / OSS-Fuzz-Gen / FuzzBench / VulnHuntr / CAI / 结构感知 Fuzz / 撞顶破局 / 崩溃归因 / Agent 长程）

> 调研日期：2026-10-13（美西）。前序笔记见同目录 `01_ai_vuln_systems.md` ~ `04_current_code_audit.md`。
> 标注规则：**【已验证事实】**= 官方页面/论文原文/一手仓库可直接复核；**【宣称】**= 厂商博客、二手媒体、论文自我报告，未经独立复现；**【未查到可靠来源】**= 多关键词检索后无对应公开物。
> 所有 URL 均为本轮检索实际返回的链接，未编造；打不开的镜像 URL 只作旁证。
> 目标：每条结论落到"改 VulnAgent 哪个模块 / 引哪个现成工具 / 大致工作量（人日）"。

---

## 0. TL;DR（先看这 6 条）

1. **撞顶的最快破局不是换更强变异算法，而是"先吃满别人已经跑出来的结构"**：Fuzz Introspector 报告直接给出"可达但未被任何 harness 调用的高复杂度函数清单"、自动字典、`-focus_function` 建议。你们已有覆盖画像，抄这套输出格式即可，**0.5 人日**。
2. **五个目标里 cjson/yajl/pugixml/libyaml 都是语法可枚举的解析器**，已有现成 ANTLRv4 grammar + grammarinator libFuzzer custom mutator 后端，**1–3 人日**就能上"结构保持变异"，比盲 bit-flip 快一个数量级；miniz 例外（二进制压缩流），走"压缩层变异 + post_process 压缩"路线。
3. **LLM 假设质量不稳的工程解法不是换更大模型，而是两阶段 + 按需取码 + 置信度闸门**：VulnHuntr 已开源验证（README 摘要入 system prompt → 整文件粗扫 → 漏洞类型专属 prompt 二次确认 → Jedi 按需跨文件取码直到输入到输出调用链闭合 → 输出 reasoning+PoC+置信分，<7 直接丢）。**1 人日** prompt 工程。
4. **崩溃归因现在有明确的量化 baseline**：LLM 增强崩溃报告把 Top-1 定位准确率从原始 10.6% 拉到 40.2–43.1%（492 个真实崩溃报告实证）。你们已有崩溃重放+补丁对照，加一步"把 stack+附近源码喂给 LLM 要 root cause+候选 patch"即可。**1 人日**。
5. **"一个崩溃找兄弟 bug"（variant analysis）是 2025 年公认最成熟的 AI 挖洞能力**：用已确认漏洞的根因/补丁 diff 反写 Semgrep/CodeQL 规则扫同类代码，或让 agent 自己假设同根因的其他触发路径。**2 人日**。
6. **"证明改进有效"直接抄 FuzzBench 方法论**：同预算、多次独立试验（≥10–20 次）、按 reachable coverage 算 Vargha–Delaney A12 效应量 + 双尾 Mann–Whitney U 显著性，不要只报单次 runs 数。**0.5 人日**写统计脚本。

---

## 1. JunIP（Juniper Networks AI 漏洞挖掘系统）——【未查到可靠来源】

- **多轮检索**（`Juniper Networks JunIP AI vulnerability Junos 2025` / `"Junip" Juniper AI agent bug` / `Juniper AI agent automated vulnerability discovery Junos fuzzing LLM 2025 2026`）均**未发现**任何名为 "JunIP"、声称用 AI 自动挖 Junos OS 漏洞的公开发布物。
- 命中的全部是：
  - Junos OS 常规 CVE 公告（如 CVE-2025-21598/21600/52961 等），与 AI 挖洞系统无关；
  - "Junip" 实为一家 SaaS 产品评论公司（junip.co），与 Juniper Networks 无关；
  - Juniper 官方唯一公开的生成式 AI 动向是 **Juniper Beyond Labs**（2024-09 一年回顾），原话提到"pathfinding projects … development test automation"，但**没有公开任何漏洞挖掘系统的名字、架构或战绩**。URL: https://www.juniper.net/us/en/the-feed/topics/trending/juniper-beyond-labs-one-year-later.html
- **结论**：本条按用户原始提问无法证实。可能与"Project Naptime/Big Sleep"（见 §2）或别的厂商系统记混。**对 VulnAgent 无直接落地价值**，仅提示：若后续看到该名字的二手报道，需先核实发布主体再采信。

---

## 2. Project Centaur / Google Big Sleep / Naptime 最新进展（2025–2026）

### 2.1 "Project Centaur"——【未查到可靠来源】
- 检索 `"Project Centaur" vulnerability agent OpenAI OR Google OR Microsoft security` 命中的全是同名异物：英国陆军 CENTAUR 通信项目、NASA 1981  sounding-rocket 项目、欧盟洪水预警 Horizon 项目、Roblox 游戏。**没有任何 Google DeepMind / Project Zero / OpenAI / Microsoft 的 AI 挖洞项目叫 Centaur**。
- **结论**：该名字在安全 agent 语境下疑似记混。最接近的真实项目是下面的 Big Sleep/Naptime 与 2025-10 新发布的 CodeMender。

### 2.2 Naptime → Big Sleep → 2025–2026 公开进展【已验证事实 + 部分宣称】
- **沿革【已验证】**：Project Naptime（2024-06 首次公开）→ 2025 年演进为 **Big Sleep**，由 Google DeepMind 与 Google Project Zero 联合开发。核心思路是给 LLM 真实工具（调试器、代码导航），让它像人一样探索软件而非只读静态文本。URL: https://hoploninfosec.com/chrome-ai-vulnerability-management-13-year-bug （二手综述，旁证）。
- **SQLite 战例【已验证】**：2024-10 在 SQLite 开发分支发现可利用的 **stack buffer underflow**，当天报告当天修复，是首个公开的"AI agent 找到未知可利用内存安全问题"的案例。URL: https://www.penligent.ai/hackinglabs/es/deepseek-v4-pro-for-local-vulnerability-discovery-what-actually-works/
- **2025 夏季进展【宣称，官方博客】**："自那以后 Big Sleep 持续发现多个真实漏洞，超出预期"；并发现一个"攻击者已知且打算利用"的 0-day，在被利用前完成补丁。URL:
  - https://blog.google/innovation-and-ai/technology/safety-security/cybersecurity-updates-summer-2025/ （2025-07-15 官方）
  - https://cloud.google.com/blog/products/identity-security/cloud-ciso-perspectives-our-big-sleep-agent-makes-big-leap （2025-07-18 官方）
- **2026-07 最新【宣称，二手聚合】**：Big Sleep 主攻 V8 与 graphics stack 的内存安全 bug；Google 2026 初另建了一个基于 Gemini 的 agent harness 扫更大的 Chromium 代码库，声称效率更高、误报更低；Chrome 侧 60 天内 AI 辅助修复 1072 个安全 bug。URL: https://ai-tldr.dev/releases/google-chrome-ai-security-jul30/ ；https://interit.tech/en/blog/how-google-used-ai-agents-to-find-and-fix-1072-chrome-security-bugs-in-60-days
- **开源状态【已验证】**：Big Sleep / Naptime **均未开源**，细节只有官方博客披露，无论文、无代码。
- **CodeMender（2025-10-06 新发布）【已验证事实】**：DeepMind 同日发布的另一个 agent，定位是"自动修复漏洞"而非"发现漏洞"—— reactive 打补丁 + proactive 重写加固代码。官方称 6 个月在数百万行代码的开源项目中修了 **72 个安全 bug**，并称"若早存在可阻止 2023 年 iPhone 攻击链"。URL:
  - https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/
  - https://blog.google/technology/safety-security/ai-security-frontier-strategy-tools/
- **对 VulnAgent 启示**：
  - Big Sleep 的价值不在模型，而在"**给 LLM 配可执行的调试/导航工具 + 人只做最终核验**"——这印证你们 T1 推理模型 + harness 重放的路线；
  - CodeMender 的"发现→自动 patch→回归验证"闭环是你们"崩溃重放+补丁对照"的下一步演进方向（见 §9）。
- **最小落地**：不追求复刻 Big Sleep；把你们已有的"崩溃 PoV 重跑"扩展成"**LLM 生成候选 patch → 用原 PoV 重跑确认是否消失 → 输出 CONFIRMED 修复**"，工作量约 **2 人日**。

---

## 3. OSS-Fuzz / OSS-Fuzz-Gen 最新进展（LLM harness 生成迭代）

### 3.1 核心机制【已验证事实】
- **target 选择信号**：Fuzz Introspector 找出"**under-fuzzed、高潜力**"代码段（特征：圈复杂度高但现有 harness 行覆盖率为 0 或极低），把候选函数源码喂给 LLM 写新 harness。官方原话：https://google.github.io/oss-fuzz/research/llms/target_generation/
- **最小可行 harness 生成器只需要 6 条信息**：目标语言、项目名、目标函数名、函数签名、函数源码、cross-references 列表。Ada Logics 博客用 **50 行 Python** 就跑通。URL: https://www.adalogics.com/blog/minimal-llm-based-fuzz-harness-generator
- **迭代闭环【已验证】**：生成 → 编译 → 跑 → 测三件事（能否编译 / 运行期崩溃 / 运行期行覆盖相对人工 harness 的 diff）→ 不达标则把编译错误/覆盖反馈回灌 LLM 修。对 unfuzzed 项目持续迭代。URL: https://blog.oss-fuzz.com/posts/introducing-llm-based-harness-synthesis-for-unfuzzed-projects/
- **2025-05 新进展【已验证】**：OSS-Fuzz 把"项目自动接入"也 agent 化——分析 225 个 GitHub C/C++ 仓库，产出 88 个有效 build 脚本集成，再用 OSS-Fuzz-Gen 跑 harness 生成验证。URL: https://blog.oss-fuzz.com/posts/oss-fuzz-integrations-via-agent-based-build-generation/
- **Java 方向【已验证】**：2024-09 起把同一套"找复杂但低覆盖函数"思路移植到 Java（Jazzer AutoFuzz 对标）。URL: https://blog.oss-fuzz.com/posts/introducing-java-auto-harnessing/

### 3.2 最新论文与量化数据【已验证/宣称】
- **arXiv 2603.08616（2026-03）"Coverage-Guided Multi-Agent Harness Generation for Java Library Fuzzing"**：生成的 harness 在**方法级覆盖率**上比 OSS-Fuzz 人工基线**中位提升 26%**，全包范围覆盖率比 AutoFuzz 和 OSS-Fuzz 分别高 5%/6%；差异在 fuzzing 早期就出现，说明新 harness 提供了更好的结构性输入多样性。URL: https://arxiv.org/html/2603.08616v1
- **arXiv 2512.03420（2025-12）"Understanding Gaps in LLM Pipelines Towards Scalable Fuzzing Harness Generation"**：实证 OSS-Fuzz-Gen 当前的薄弱点——harness 修复阶段是 rule-based 地把代码信息塞回 LLM，泛化差。URL: https://arxiv.org/html/2512.03420
- **官方 cjson 实例【已验证】**：OSS-Fuzz-Gen 实验表里 cjson 项目 `cjson_compare` 函数：build rate 75，max coverage 29.68%，max line coverage diff 2.47%。URL: https://google.github.io/oss-fuzz/research/llms/target_generation/
- **二手聚合数据【宣称】**：OSS-Fuzz-Gen 对 160 个 C/C++ 项目生成了非零覆盖增量的合法 harness，最大行覆盖相对人工目标提升 29%。URL: https://toolerific.ai/ai-tools/opensource/google-oss-fuzz-gen.html （二手，数字与官方表量级一致，作旁证）
- **Berkeley EECS 2026 报告【宣称/论文自报】**：SeedAIchemy 用 LLM 语料跑 AFL++ 24h，比 naive 语料平均多触发 1.7× unique bug（20 vs 34）。URL: https://www2.eecs.berkeley.edu/Pubs/TechRpts/2026/EECS-2026-225.pdf

### 3.3 对 VulnAgent 启示与最小落地
- 你们"LLM 生成/修复 harness"已经在做，**缺的是把 target 选择从"盲选函数"改成 Fuzz Introspector 式排序**：按"可达但未被覆盖 + 高圈复杂度"排优先级。
- **最小落地（0.5–1 人日）**：在你们现有覆盖画像输出里增加一列"reachable-uncalled 函数清单 + 自动字典文件 + `-focus_function` 候选值"，直接喂给 LLM harness 生成 prompt，抄 Ada Logics 的 6 字段 prompt 模板。
- **不要**把 OSS-Fuzz-Gen 整套搬进来（它绑定 OSS-Fuzz/ClusterFuzz 基建），只抄"选函数 + 反馈迭代"两个算法环节。

---

## 4. FuzzBench（Google fuzzer 基准服务）——实验方法论

### 4.1 是什么【已验证事实】
- Google 开源的"fuzzer benchmarking as a service"，Docker 化，benchmark 直接复用 OSS-Fuzz 的 fuzz target；可本地跑，也可白嫖 Google Cloud 配额跑大规模对比。论文：ISSTA 2021 "FuzzBench: An Open Fuzzer Benchmarking Platform and Service"。URL: https://dl.acm.org/doi/pdf/10.1145/3468264.3473932
- 官方报告页：http://google.github.io/fuzzbench/reference/report/

### 4.2 公平对比的具体做法【已验证事实】
1. **同预算**：默认每个 fuzzer 跑 23–24 小时、同核数、同 seed 池。
2. **多次独立试验**：报告里给每个 fuzzer 每个 target 的 trials 数、mean、median、std。
3. **统计显著性**：
   - 效应量用 **Vargha–Delaney Â₁₂**；
   - 零假设检验用**双尾 Mann–Whitney U**（Arcuri 等推荐）；
   - 跨 benchmark 总排名用 Friedman/Nemenyi 事后检验画 **critical difference diagram**。
4. 原始数据全部公开。

### 4.3 对 VulnAgent 启示
- 你们现在报"cjson 862/6076 边覆盖、208 万 runs 0 崩溃"是**单次**数字，无法证明"我们的 LLM  harness 比盲变异好"。课程设计答辩要过的就是这一关。
- **最小落地（0.5 人日）**：写个小脚本，对每个目标做 **≥10 次独立种子**的 libFuzzer 跑（同 1h 预算），输出：每组 reachable edge 数列表 → 算 Â₁₂ 和 Mann–Whitney U p-value。不需要真的部署 FuzzBench，只抄它的统计口径。
- **进阶（2 人日）**：把 cjson/yajl/pugixml/miniz/libyaml 五个目标的 Docker 构建做成 FuzzBench 兼容目录结构，可直接在 FuzzBench 上跑对照（可选，课程设计非必需）。

---

## 5. VulnHuntr 第二轮深挖（两阶段 prompt + Jedi 按需取码）

### 5.1 已验证实现细节（PyPI 官方页 v1.2.2，2026-05-06 发布）【已验证事实】
URL: https://pypi.org/project/vulnhuntr/ ，仓库 github.com/diaz3618/vulnhuntr，AGPL-3.0，作者 Protect AI（Dan McInerney、Marcello Salvati）。

**逻辑流（官方原文逐条）**：
1. LLM 先总结 README，把摘要塞进 system prompt；
2. LLM 对**整个文件**做初扫，报告潜在漏洞；
3. VulnHuntr 再给 LLM 一个**漏洞类型专属的二次分析 prompt**（两阶段）；
4. 每次 LLM 分析代码时，会**通过 Jedi 请求其他文件里相关的函数/类/变量源码**（按需取码，而非一次性塞全仓）；
5. 循环直到"从用户输入到服务端处理"的整条调用链闭合；
6. 最终输出 = 推理链（scratchpad）+ PoC exploit + 置信度分数。

**工程闸门**：
- 置信分 <7 基本无漏洞、7 值得人工看、≥8 很可能成立；
- **成本控制**：`--dry-run` 先估钱、`--budget $X` 超支即停、`.vulnhuntr_checkpoint` 自动断点 + `--resume` 续跑；
- 仅支持 Python 代码、仅 7 类 Web 漏洞（LFI/AFO/RCE/XSS/SQLI/SSRF/IDOR）；
- 官方推荐 Claude > GPT，Ollama 开源模型输出结构化不可靠。

**宣称战绩**：自称"世界首个自主 AI 发现 0day"，样本表里列了 gpt_academic(LFI/XSS)、ComfyUI(XSS)、Langflow(RCE/IDOR)、FastChat(SSRF)、Ragflow(RCE)、LLaVA(SSRF)、gpt-researcher(AFO)、Letta(AFO)。

### 5.2 对 VulnAgent 启示（直接治"LLM 假设质量不稳常 fallback"）
- 你们 T1 模型假设质量不稳，本质是**一次性给太多、又没有二次确认和闸门**。
- **最小落地（1 人日 prompt 工程）**：
  1. 假设阶段改成两阶段：粗扫（宽、召回高）→ 按 CWE 类型专属 prompt 二次确认（精、要求给出 tainted source→sink 路径）；
  2. 给 Planner/SourceAudit Agent 加"按名字请求源码片段"的工具（Python 侧用 Jedi，C/C++ 侧用 cscope/ctags/tree-sitter 查询），不要把整文件塞进 context；
  3. 输出统一带 confidence 分 + <阈值丢弃规则；
  4. 加 `--budget` 与 checkpoint/resume（你们 Agent Runtime 已有最大步数限制，补一个预算 token 计数器即可）。
- **不要照搬**它的 Web 漏洞类型集（你们面向 C/C++ 内存安全），只搬"两阶段 + 按需取码 + 置信闸门 + 预算"四个机制。

---

## 6. CAI（aliasrobotics/cai）——Pattern / Handoff / Tracing / 长程不崩

### 6.1 已验证架构【已验证事实】
- 论文：arXiv 2504.06017 "CAI: An Open, Bug Bounty-Ready Cybersecurity AI"。URL: https://arxiv.org/pdf/2504.06017v1
- 官网/文档：https://aliasrobotics.github.io/cai/
- **八支柱**：Agents、Tools、Handoffs、Patterns、Turns、Human-In-The-Loop、Extensions、**Tracing**。URL: https://deepwiki.com/aliasrobotics/cai/1.1-the-8-pillars-architecture
- **Handoff 实现【已验证】**：把"把控制权交给另一个 agent"**注册成一个工具**给 LLM 调，handoff 时自动传递 context 与 artifacts。URL: https://aliasrobotics.github.io/cai/handoffs/
- **Patterns【已验证】**：可复用的 agent 工作流模板，内置漏洞评估、提权、横向移动、报告生成等现成 pattern。
- **Tracing【已验证】**：用 **Phoenix + OpenTelemetry**，对每次 LLM 生成、工具调用、handoff 打 span，可画 agent 交互图（`/agent` 或 `draw_graph`）。
- **Guardrails【已验证】**：内置防 prompt injection、危险命令执行的护栏；HITL 是核心设计原则（人可随时接管）。

### 6.2 对 VulnAgent 启示（治"长程任务崩、排障难"）
- 你们已有 Agent Runtime / LangGraph 状态图，CAI 最值得抄的是两个**低成本**项：
  1. **Tracing（1 人日）**：给每次 LLM 调用、fuzz 启停、崩溃重放打 OpenTelemetry span，导出成可看的轨迹图。直接对应你们已列的 "AgentMessage / DomainEvent Trace"（V0.2 第 20 项）。
  2. **Handoff 即工具（0.5 人日）**：Supervisor 路由不要硬编码状态转移表，而是把"切换到 SourceAudit/Fuzz/Verification"注册成 tool，LLM 在结构化输出里选，确定性回退留给你们已有的 fallback。
- Patterns 思路对应你们 Pipeline 模板：把"撞顶→切字典→切 grammar mutator"封装成可复用 pattern（见 §8 决策树）。

---

## 7. 结构感知 / 语法引导 fuzz 的开源最强实践（五个目标具体打法）

### 7.1 现成工具盘点【已验证事实】
| 工具 | 机制 | 接入 libFuzzer 方式 | URL |
|---|---|---|---|
| **grammarinator** | ANTLRv4 grammar → 随机生成器；可复用公开 ANTLR grammar 仓库里的 JSON/YAML/XML grammar | C++ 后端提供 libFuzzer custom mutator 接口，运行期结构保持变异/重组，无需边变异边解析 | https://pypi.org/project/grammarinator/ ；https://grammarinator.readthedocs.io/en/latest/guide/libfuzzer_integration.html |
| **AFL++ Grammar-Mutator** | 综合 F1 fuzzer + Nautilus 思路：树级变异（规则/随机/递归/splicing）、树级裁剪 | AFL++ custom mutator（C 接口），带 post_process 钩子 | https://github.com/AFLplusplus/Grammar-Mutator ；https://aflplus.plus/docs/custom_mutators/ |
| **libprotobuf-mutator** | 用 protobuf 描述 grammar，mutate protobuf 树后 post_process 成目标格式 | libFuzzer/AFL++ 都支持 | https://aflplus.plus/docs/tutorials/ |
| **Domato** | HTML/CSS/JS grammar 生成器，主攻 DOM 逻辑 bug | 独立生成器，种子喂给 fuzzer | （arXiv 2304.02103 提及） |
| **AFL++ 字典** | 自动从输入里抽取语法 token，配合手工字典 | `-dict=file` | https://aflplus.plus/docs/technical_details/ |
| **panproto-grammars-data**（2026-09 新） | 现成 grammar 数据包：json/toml/xml/yaml/sql/csv/graphql | Python 包 | https://pypi.org/project/panproto-grammars-data/ |

### 7.2 五个目标的具体方案（这是本轮最可落地的部分）

#### (a) cjson（JSON 解析，你们已经在跑）
- **现状【已验证】**：OSS-Fuzz-Gen 已拿 `cjson_compare` 做过实验，覆盖上限 ~29.7%。
- **种子**：直接合并 **JSONTestSuite / nst JSON parser test corpus**（正例+负例都要，负例专治 parser 崩溃）；cjson 仓库 test/ 目录下的 sample 也带上。
- **字典**：手工列 JSON token：`{ } [ ] : , " true false null` + 常见转义 `\n \t \\ \" \u`。
- **结构感知**：用 grammarinator 跑公开 ANTLRv4 JSON grammar（`grammars-v4` 仓库），产出合法 JSON 种子；再编译 grammarinator C++ 后端当 libFuzzer custom mutator。
- **重点函数**：照 Fuzz Introspector 报告挑"可达但未覆盖"的函数（如 print/value/compare 路径），加 `-focus_function`。
- **工作量**：1.5–2 人日。

#### (b) yajl（流式 JSON）
- 与 cjson 同 grammar，但它是**流式增量解析**，多一个打法：**把合法 JSON 切成任意大小的分片喂进 parser**（1 字节、2 字节、4KB 交替），专治状态机边界 bug。
- 种子/字典同 cjson；额外加"超长数组、深层嵌套、超大数字"三类边界样本。
- **工作量**：1 人日（大量复用 cjson 产出）。

#### (c) pugixml（XML）
- **现状【已验证】**：2026-10-10 的 Fuzz Introspector 报告：fuzzer 只覆盖 58.21% 代码、59.19% 圈复杂度、**仅 45.41% 函数（376/828）**——可达性一半没吃到，提升空间很大。URL: https://storage.googleapis.com/oss-fuzz-introspector/pugixml/inspector-report/20261010/fuzz_report.html
- **种子**：XML Conformance Test Suite / W3C XML test corpus；pugixml test/ 下的样例。
- **字典**：`< > / = " ' ? ! -- <![CDATA[ ]]>`、DOCTYPE、实体 `&amp; &lt; &gt; &quot;`。
- **结构感知**：ANTLRv4 XML grammar + grammarinator；额外做"畸形实体嵌套"种子。
- **重点**：报告里 unreached 的 visitor/traversal/xpath 类函数是首选。
- **工作量**：1.5–2 人日。

#### (d) libyaml（YAML）
- **现状【已验证】**：Fuzz Introspector 2026-09-26 报告**已经自动产出字典文件和 focus_function 建议清单**（`yaml_parser_initialize`、`yaml_parser_append_tag_directive`、`yaml_parser_state_machine`、`yaml_parser_determine_encoding`、`yaml_parser_update_buffer`…），fuzzer 有 loader 和 emitter 两个。URL: https://storage.googleapis.com/oss-fuzz-introspector/libyaml/inspector-report/20260926/fuzz_report.html
- **种子**：yaml-test-suite corpus（yaml 官方测试集，含 anchor/alias/tag 边界）。
- **字典**：YAML token：`: - | > # % & * ! [ ] { } , --- ...`。
- **结构感知**：ANTLRv4 YAML grammar 在 grammars-v4 里有；重点变异 anchor/alias 引用关系。
- **工作量**：1 人日（报告现成，直接抄参数）。

#### (e) miniz（zlib/zip 二进制压缩流）——**唯一不适合文本 grammar 的目标**
- 二进制格式，grammarinator 文本 grammar 不适用。
- **种子**：miniz test/ 自带的小 .zip/.png/.gz、OSS-Fuzz miniz 项目现有 corpus。
- **字典/变异**：用 AFL++ custom mutator 思路的变体——**在未压缩层变异，post_process 再压缩喂给目标**（libprotobuf-mutator 的 post_process 模式）；或直接对 zip header 字段做定向字节变异（magic、method、flags、size 字段）。
- **结构感知替代品**：`grammarinator` 不适用时，手写一个"解压缩→变异→重新 deflate"的 custom mutator。
- **工作量**：2–3 人日（五个里最重）。

---

## 8. 覆盖停滞破局的前沿做法 + 决策树

### 8.1 定向/hybrid fuzz 现状【已验证/宣称】
- **AFLGo【已验证经典】**：模拟退火按"输入到目标点的距离"调度能量。综述：https://arxiv.org/pdf/2507.04855.pdf
- **BEACON【已验证】**：带可证明路径剪枝的定向 greybox fuzz（ASPLOS 2025 被接收）。作者主页：https://5hadowblad3.github.io/
- **AFLGopher（2025-11，arXiv 2511.10828）【论文自报】**：feasibility-aware 引导，比 AFLGo/BEACON/WindRanger/SelectFuzz 快 2.5–3.8×。
- **MultiGo（ACM 3735555）【论文自报】**：多路径优化的定向 hybrid fuzz，击败 AFLGo/SelectFuzz/Beacon/WindRanger/DAFL 与 SymCC/SymGo，另发现 14 个未披露漏洞。URL: https://dl.acm.org/doi/pdf/10.1145/3735555
- **SymCC/QSYM/Eclipser**：hybrid concolic 方向，SymCC 仍是轻量代表；新项目基本都在对比它们。

### 8.2 LLM 对道路段/可达 seed 生成【论文自报为主】
- **RandLuzz（arXiv 2507.22065）**：若静态分析能拿到从入口到目标漏洞函数的完整 Function Call Chain（FCC），让 LLM **沿 FCC 推理满足执行约束的可达 seed**；拿不到 FCC 就根据邻函数功能推断。还让 LLM 构造 bug-specific mutator。URL: https://arxiv.org/html/2507.22065v1
- **HGFuzzer（arXiv 2505.03425）**：同一思路——call chain 分析导出执行约束，LLM 生成可达 seed + 目标专属 mutator。
- **ISC4DGF（JCST 2025）**：LLM 生成定向 fuzz 初始种子语料，多轮验证，在 AFL 上对比 Titan/BEACON/AFLGo/FairFuzz。
- **ELFUZZ（USENIX Security 2025）**：LLM 不直接写 seed，而是在"fuzzer 空间"里**自动合成一个生成式 fuzzer**（generator 程序）。URL: https://www.usenix.org/system/files/usenixsecurity25-chen-chuang.pdf（注：链接作者页 URL 为 usenixsecurity25-chen-chuyang）
- **Cottontail（arXiv 2504.17542）**：LLM 驱动 concolic，提示词让 LLM 从历史 bug 库生成高质量结构化种子。
- **PILOT（arXiv 2511.20555）【论文自报】**：路径感知 LLM 编排做 CLI fuzzing，43 个真实程序里发现 51 个未知漏洞、41 个确认、33 个已修。

### 8.3 libFuzzer 撞顶后的推荐决策树（给你们的 208 万 runs 0 崩溃场景）
```
撞顶（覆盖长期不涨、runs 继续但无新边）
│
├─ 0. 先看 Fuzz Introspector 报告：reachable-uncalled 高复杂度函数清单
│     → 有：LLM 针对这些函数写新 harness（§3）  [0.5–1 人日]
│     ↓ 无进展
├─ 1. 加字典 + 合并成熟项目的公开 corpus（OSS-Fuzz 现有 seed、JSONTestSuite 等）
│     [0.5 人日]
│     ↓
├─ 2. 结构感知 seed 生成（grammarinator 合法输入）  [1–2 人日]
│     ↓
├─ 3. 结构保持 custom mutator（grammarinator C++ 后端 / AFL++ Grammar-Mutator）
│     [2–3 人日]
│     ↓
├─ 4. LLM 沿 call chain 生成可达 seed（RandLuzz/HGFuzzer 思路）
│     [3–5 人日]
│     ↓
├─ 5. 定向 fuzz：对目标函数做能量调度（AFLGo 式）/ 路径剪枝（BEACON 式）
│     [5+ 人日，课程设计可不做，只在论文里讨论]
│     ↓
└─ 6. hybrid concolic（SymCC）解复杂约束  [最重，仅在以上全失败时考虑]
```
- **对 cjson 现状的判断**：862/6076 边覆盖 = 14%，远没到算法瓶颈，**先做 1–3 步就能破**，不需要上定向/concolic。

---

## 9. 崩溃自动归因 / 根因 / 变体分析

### 9.1 崩溃归因与去重【已验证论文】
- **LLM 增强崩溃报告（arXiv 2509.13535）**：492 个真实崩溃报告上，Top-1 问题定位准确率从原始报告的 **10.6% 拉到 40.2–43.1%**；给出的候选 patch 与开发者补丁的 CodeBLEU 约 56–57%。URL: https://arxiv.org/html/2509.13535
- **GPTrace（arXiv 2512.01609）**：用 LLM embedding 对崩溃多源信息（stack/snippet/输入）算相似度再聚类去重；30 万崩溃输入、50 个 GT 标签、14 个目标上优于手工规则。URL: https://arxiv.org/html/2512.01609v1
- **ECHO（MDPI 2025）**：归一化调用栈后算最长公共子序列（LCS）做去重，已接入 Syzkaller。URL: https://www.mdpi.com/2079-9292/14/14/2914
- **Sagitta（ACSAC 2025）**：对崩溃输入与其"变异前父代"做动态污点分析，对比数据流分叉点做 root cause 定位图。URL: https://www.computer.org/csdl/proceedings-article/acsac/2025/941400a001/2emReGPPbHi
- **PatchIsland（arXiv 2601.17471）**：**patch-based 去重**——若一个 patch 修好某崩溃，就用打了 patch 的 binary 重跑所有疑似崩溃，能一起消失的归为同一根因。URL: https://arxiv.org/html/2601.17471v2

### 9.2 Variant analysis（一个崩溃找兄弟 bug）【已验证概念 + 宣称战绩】
- **概念【已验证】**：CodeQL 官方定义——用一个已知漏洞作种子，在代码库里找同类问题。URL: https://codeql.github.com/docs/codeql-overview/about-codeql/
- **CSA 白皮书【宣称/综述】**：variant analysis 是目前 AI 挖洞最成熟的能力；Big Sleep 找 SQLite 漏洞就用了这一思路（给最近补丁/披露的漏洞，agent 分析代码与依赖，找同根因但没被原补丁覆盖的地方）。URL: https://labs.cloudsecurityalliance.org/research/csa-whitepaper-ai-autonomous-vuln-discovery-threat-model-202/
- **Semgrep AI（2025-07）【官方博客】**：用 advisory + patch diff 反写针对性 Semgrep 规则扫同类模式。URL: https://ai.semgrep.dev/blog/2025/finding-more-zero-days-through-variant-analysis
- **Agentic Fuzzing（arXiv 2605.10074）【论文自报】**：以历史 bug 为种子，深度 agent 分析根因 → 假设代码库里其他位置可能同根因 → 生成并运行 PoC 验证；能找到触发路径/代码结构完全不同的变体。URL: https://arxiv.org/html/2605.10074v1

### 9.3 LSan 泄漏类发现的价值与局限（针对你们唯一挖到的 CWE-404）
- 你们现在只挖到一个资源泄漏，说明 ASan/UBSan 已开但**LSan 默认输出没被当成一等结果**。
- **价值**：LSan 误报远低于内存破坏，是"覆盖没撞顶前最容易稳定出数"的类别；课程设计里可作为"已确认能力"的保底战绩。
- **局限**：泄漏不是内存破坏，Exploitability 弱、答辩时分量轻；必须靠 §9.2 variant analysis 把泄漏模式（"open 无 close"）抽象成规则，扫同类未配对函数，再配合 §8 的结构 fuzz 去冲内存破坏。
- **最小落地（1.5 人日）**：
  1. 崩溃 triage 流水线加一步：stack 归一化 LCS 聚类（ECHO 式，0.5 人日）；
  2. 每类崩溃喂 LLM：stack + 附近源码 + 变异前输入，要"root cause 一句话 + 可疑行 + 候选 patch"（1 人日）；
  3. 确认一个漏洞后，自动抽根因模式 → 生成一条 ripgrep/Semgrep 查询扫同类（variant analysis，2 人日）。

---

## 10. Agent 长程稳定性（AIxCC 七队 CRS 开源 + OpenHands）

### 10.1 AIxCC 后续【已验证事实】
- **七支决赛队 CRS 全部开源**：https://archive.aicyberchallenge.com/
- **"All You Need Is A Fuzzing Brain"（o2lab/afc-crs）【已验证】**：决赛第四名，自主发现 28 个漏洞（含 6 个 0day）、自动修了 14 个；代码全开源。论文 arXiv 2509.07225，PDF: https://www.doc.ic.ac.uk/~afd/papers/2025/AIxCC.pdf
  - 其覆盖反馈做法：C/C++ 用 coverage instrumentation → llvm-profdata 出 LCOV → 提取已执行分支与邻近行；Java 用 JaCoCo。
- **SoK（arXiv 2602.07666）【已验证】**：复盘 AIxCC 竞赛设计/架构/经验。关键工程细节：每 harness 16 核、**共享内存 seed sharing**、沿用 OSS-Fuzz 配置、每 harness 最多 6 小时、**当该 harness 所有 organizer-synthesized CPV 都找到就提前停**；3 轮共 8906 CPU-hours。URL: https://arxiv.org/html/2602.07666v3
- **OSS-CRS【已验证】**：AIxCC 成果已并入 OpenSSF 的 OSS-CRS，统一 CLI + compose 编排 fuzzer + LLM 修复 agent + triage + seed generator，可从 registry 混装组件。URL: https://oss-crs.openssf.org/ ；论文 arXiv 2603.08566。
- **FuzzingBrain V2（arXiv 2605.21779）【论文自报】**：多 agent LLM 自动漏洞发现与复现，默认用 Fuzz Introspector 取函数元数据/调用关系/可达性。

### 10.2 OpenHands 2025–2026【已验证事实】
- 2025-11 发布 **OpenHands LM 32B v0.1**（基于 Qwen2.5-Coder-Instruct 32B，用 SWE-Gym 强化学习训练）。URL: https://aiwiki.ai/wiki/openhands/edit
- 2026-01 前后 SWE-Bench Verified ~77.6%；2026 年出 Agent Canvas / Software Agent SDK / ACP（Agent Client Protocol），可切换任意 coding agent。官方博客：https://www.openhands.dev/blog/
- **对 VulnAgent 启示**：OpenHands 证明"长程 coding agent"的工程稳定性来自 **checkpoint、可中断恢复、沙箱隔离、预算控制**——与 VulnHuntr 的 `--budget/--resume` 是同一组工程手段。你们 Agent Runtime 已有最大步数/重复路由限制，**补 checkpoint 序列化和预算 token 计数即可**，约 1 人日。

---

## 11. 优先级总表（按性价比排序）

| # | 痛点 | 前沿做法（来源） | 对 VulnAgent 的最小修改 | 预期收益 | 工作量(人日) |
|---|---|---|---|---|---|
| 1 | 盲变异撞顶（cjson 862/6076 边） | Fuzz Introspector 式 reachable-uncalled 函数 + 自动字典 + `-focus_function`（§3/§7） | 覆盖画像输出加三列，prompt 抄 Ada Logics 6 字段 | 直接指出该写新 harness 的函数，避免盲猜 | 0.5 |
| 2 | 撞顶 | 加字典 + 合并公开成熟 corpus（JSONTestSuite/W3C/yaml-test-suite）（§7） | seed 目录并入现成语料 + `-dict` | 1–2 小时内可见边覆盖上涨 | 0.5 |
| 3 | 结构输入被 bit-flip 打废 | grammarinator ANTLR grammar 合法种子（§7） | 五个目标各跑一份合法 seed 语料 | 解析器负例/正例边界吃到 | 1.5–2 |
| 4 | 结构输入 | grammarinator C++ libFuzzer custom mutator 结构保持变异（§7） | 接 custom mutator 接口 | 比 bit-flip 吞吐高一个量级 | 2–3 |
| 5 | LLM 假设质量不稳 | VulnHuntr 两阶段：粗扫→CWE 专属二次确认（§5） | Planner/SourceAudit prompt 拆两阶段 | 召回不丢、精度升 | 1 |
| 6 | LLM 假设质量不稳 | Jedi 式按需取码（按名拉函数源码，不塞全文件）（§5） | 给 agent 加 get_source_by_name 工具 | context 不爆、成本降 | 1 |
| 7 | LLM 假设质量不稳 | 置信度闸门（<7 丢、≥8 人工/自动确认）（§5） | 输出 Schema 强制 confidence 字段 | 减少 fallback 噪声 | 0.2 |
| 8 | 崩溃归因弱 | LLM 增强崩溃报告（Top-1 10.6%→40%）（§9.1） | stack+附近源码喂 LLM 要 root cause+候选 patch | 崩溃解释可读性、定位速度 | 1 |
| 9 | 崩溃去重 | stack 归一化 LCS 聚类（ECHO 式）（§9.1） | triage 模块加 dedup 步骤 | 不把同一崩溃当 N 个 | 0.5 |
| 10 | 只挖到 1 个 CWE-404 | variant analysis：根因模式→ripgrep/Semgrep 扫同类（§9.2） | 确认漏洞后自动生成同类查询 | 一个洞变多个洞 | 2 |
| 11 | 无法证明改进有效 | FuzzBench 统计口径：多次独立试验 + Â₁₂ + Mann–Whitney U（§4） | 写 10 次重复跑 + 统计脚本 | 答辩有显著性结论 | 0.5 |
| 12 | 长程任务崩 | checkpoint + `--budget` + resume（VulnHuntr/AIxCC SoK）（§10） | Agent Runtime 加序列化与 token 预算 | 长跑不丢进度、成本可控 | 1 |
| 13 | 长程任务排障难 | OpenTelemetry/Phoenix span（CAI Tracing）（§6） | 给 LLM 调用/fuzz/重放打 span | 轨迹可追、回滚快 | 1 |
| 14 | 发现后无闭环 | CodeMender 式：候选 patch → PoV 重跑 → 确认修复（§2.2） | 崩溃 PoV 重跑扩展为 patch 验证 | 从"找洞"到"找洞+修洞" | 2 |
| 15 | 撞顶晚期（可选） | LLM 沿 FCC 生成可达 seed（RandLuzz/HGFuzzer）（§8.2） | 静态调用链 → LLM 生成约束满足 seed | 突破深路径约束 | 3–5 |
| 16 | 撞顶最晚期（论文讨论用） | AFLGo/BEACON 定向能量调度、SymCC concolic（§8.1） | 仅在综述里对比，不实现 | 无直接代码收益 | 0（写作） |

**建议落地顺序**：1→2→5→6→7→11（一周内见分晓）→ 3→4（破 cjson/yajl/pugixml）→ 8→9→10（让唯一的 CWE-404 变成一组证据）→ 12→13→14（工程稳定性）→ 15（可选冲内存破坏）。

---

## 12. 未查到/存疑清单（不编造）
- **"JunIP"**（Juniper AI 挖洞系统）：多关键词检索无对应公开物，最接近的官方物是 Juniper Beyond Labs 的"开发测试自动化"pathfinding，无架构/战绩/开源。
- **"Project Centaur"**（Google/DeepMind/OpenAI 安全 agent）：同名异物一堆，安全领域无此项目；疑与 Big Sleep/Naptime/CodeMender 记混。
- Big Sleep "1072 Chrome bug / 60 天" 数字来自二手聚合站（ai-tldr、interit.tech），Google 官方博客只说"持续发现多个、超出预期"，具体数字**未在官方一手页核实**，引用时需注明【宣称】。
- OSS-Fuzz-Gen "160 项目 / 最大 29% 覆盖提升"来自二手聚合站，官方页只给了 cjson 单函数表；引用时以官方表为准。

---

## 13. 参考 URL 汇总（按出现顺序）
- Juniper Beyond Labs: https://www.juniper.net/us/en/the-feed/topics/trending/juniper-beyond-labs-one-year-later.html
- CodeMender 官方: https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/
- Google AI 安全战略: https://blog.google/technology/safety-security/ai-security-frontier-strategy-tools/
- Big Sleep 2025 夏官方: https://blog.google/innovation-and-ai/technology/safety-security/cybersecurity-updates-summer-2025/
- Big Sleep Cloud CISO: https://cloud.google.com/blog/products/identity-security/cloud-ciso-perspectives-our-big-sleep-agent-makes-big-leap
- SQLite 战例旁证: https://www.penligent.ai/hackinglabs/es/deepseek-v4-pro-for-local-vulnerability-discovery-what-actually-works/
- 2026 Chrome AI 二手: https://ai-tldr.dev/releases/google-chrome-ai-security-jul30/
- OSS-Fuzz LLM target 官方: https://google.github.io/oss-fuzz/research/llms/target_generation/
- Ada Logics 50 行 harness: https://www.adalogics.com/blog/minimal-llm-based-fuzz-harness-generator
- OSS-Fuzz unfuzzed: https://blog.oss-fuzz.com/posts/introducing-llm-based-harness-synthesis-for-unfuzzed-projects/
- OSS-Fuzz agent build: https://blog.oss-fuzz.com/posts/oss-fuzz-integrations-via-agent-based-build-generation/
- OSS-Fuzz Java: https://blog.oss-fuzz.com/posts/introducing-java-auto-harnessing/
- Java 多 agent harness 论文: https://arxiv.org/html/2603.08616v1
- LLM pipeline gaps: https://arxiv.org/html/2512.03420
- Berkeley SeedAIchemy: https://www2.eecs.berkeley.edu/Pubs/TechRpts/2026/EECS-2026-225.pdf
- FuzzBench 报告: http://google.github.io/fuzzbench/reference/report/
- FuzzBench 论文: https://dl.acm.org/doi/pdf/10.1145/3468264.3473932
- VulnHuntr PyPI: https://pypi.org/project/vulnhuntr/
- CAI 官网: https://aliasrobotics.github.io/cai/
- CAI 论文: https://arxiv.org/pdf/2504.06017v1
- CAI 八支柱: https://deepwiki.com/aliasrobotics/cai/1.1-the-8-pillars-architecture
- CAI Handoffs: https://aliasrobotics.github.io/cai/handoffs/
- AFL++ custom mutator: https://aflplus.plus/docs/custom_mutators/
- AFL++ tutorials: https://aflplus.plus/docs/tutorials/
- grammarinator: https://pypi.org/project/grammarinator/
- grammarinator libFuzzer 集成: https://grammarinator.readthedocs.io/en/latest/guide/libfuzzer_integration.html
- panproto-grammars-data: https://pypi.org/project/panproto-grammars-data/
- 定向 fuzz 综述: https://arxiv.org/pdf/2507.04855.pdf
- BEACON 作者: https://5hadowblad3.github.io/
- MultiGo: https://dl.acm.org/doi/pdf/10.1145/3735555
- AFLGopher: https://arxiv.org/abs/2511.10828
- RandLuzz: https://arxiv.org/html/2507.22065v1
- HGFuzzer: https://arxiv.org/pdf/2505.03425v1
- ISC4DGF: https://jcst.ict.ac.cn/en/article/pdf/preview/10.1007/s11390-025-4745-0?issue=online&year=2025
- ELFUZZ: https://www.usenix.org/system/files/usenixsecurity25-chen-chuyang.pdf
- Cottontail: https://arxiv.org/html/2504.17542v2
- PILOT: https://arxiv.org/html/2511.20555v1
- GPTrace: https://arxiv.org/html/2512.01609v1
- LLM 崩溃报告增强: https://arxiv.org/html/2509.13535
- Sagitta: https://www.computer.org/csdl/proceedings-article/acsac/2025/941400a001/2emReGPPbHi
- ECHO: https://www.mdpi.com/2079-9292/14/14/2914
- PatchIsland: https://arxiv.org/html/2601.17471v2
- CodeQL variant analysis: https://codeql.github.com/docs/codeql-overview/about-codeql/
- CSA variant analysis: https://labs.cloudsecurityalliance.org/research/csa-whitepaper-ai-autonomous-vuln-discovery-threat-model-202/
- Semgrep variant: https://ai.semgrep.dev/blog/2025/finding-more-zero-days-through-variant-analysis
- Agentic Fuzzing: https://arxiv.org/html/2605.10074v1
- pugixml Introspector: https://storage.googleapis.com/oss-fuzz-introspector/pugixml/inspector-report/20261010/fuzz_report.html
- libyaml Introspector: https://storage.googleapis.com/oss-fuzz-introspector/libyaml/inspector-report/20260926/fuzz_report.html
- AIxCC SoK: https://arxiv.org/html/2602.07666v3
- Fuzzing Brain 论文: https://arxiv.org/abs/2509.07225
- AIxCC 开源归档: https://archive.aicyberchallenge.com/
- OSS-CRS: https://oss-crs.openssf.org/
- FuzzingBrain V2: https://arxiv.org/pdf/2605.21779
- OpenHands: https://www.openhands.dev/blog/
- OpenHands LM: https://aiwiki.ai/wiki/openhands/edit
