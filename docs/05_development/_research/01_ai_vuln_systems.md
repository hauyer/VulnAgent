# AI 自主漏洞挖掘系统同类项目调研笔记

> 调研目的：为 VulnAgent（LLM + 多智能体软件漏洞挖掘系统，Python，课程设计项目，目标升级为具备发现真实 0day 能力）做同类竞品/学术项目横向调研。
> 调研时间：2026-10-12。所有结论均标注来源；战绩严格区分【已验证事实（CVE/补丁/issue/第三方报道）】与【厂商/论文宣称】。查不到可靠来源的条目明确写"未查到可靠来源"。

---

## 1. Vulnhuntr（Protect AI）

### 基本信息
- 机构：Protect AI（AI/ML 安全公司），作者 Dan McInerney、Marcello Salvati（@byt3bl33d3r）。
- 开源：是，AGPL-3.0。仓库：https://github.com/protectai/vulnhuntr （约 2.8k star，324 fork）。
- 官方博客：Protect AI 威胁情报博客文章 "Vulnhuntr: Autonomous AI Finds First 0-Day Vulnerabilities in Wild"（2024-10-19，作者同两人；原始 protectai.com 链接本次抓取失败，转载见 https://www.secrss.com/articles/71445 ）。
- PyPI：https://pypi.org/project/vulnhuntr/

### 架构与 Agent 循环（来源：GitHub README + DeepWiki + 安全内参转载）
- 定位："Zero shot vulnerability discovery using LLMs"——宣称是"世界上首个自主 AI 发现的 0day"。
- 核心做法（两阶段静态+LLM 推理循环，不是多智能体）：
  1. 输入：用户手动指定单个"网络相关"入口文件（`-a` 指定具体文件，README 明确建议"给它处理远程用户输入的具体文件，而不是整仓扫"）。
  2. **Initial Analysis**：LLM（默认 Claude）先读 README 摘要 + 整个入口文件，针对 7 类漏洞（SSRF/RCE/LFI/SQLi/XSS/IDOR/AFO）做初步判断。
  3. **Secondary Analysis**：对每个候选漏洞，喂入专门优化的"漏洞类型专属 prompt"。分析过程中 LLM 会**主动请求**其他文件中的函数/类/变量作为上下文；Vulnhuntr 用 **Jedi**（Python 静态分析库）在本地仓库里定位并抓取这些符号，再拼回上下文窗口。如此循环直到"用户输入 → 服务器处理"的完整调用链闭合。
  4. 最终输出四元组：Chain of thought（推理）/ Analysis of code chain（调用链分析）/ **PoC exploit（HTTP 请求级 PoC）** / **Confidence Score（1–10）**。README 给出经验阈值：<7 大概率误报，7 需人工看，8+ 很可能真实。
- 关键设计点：LLM 不直接操作文件系统，而是通过"请求符号名 → 本地 Jedi 解析器取代码 → 回填"的工具循环完成跨文件数据流追踪。
- LLM 后端抽象：Claude（Anthropic）/ GPT（OpenAI）/ Ollama（本地模型实验性，官方称开源模型结构化输出不可靠）。

### 工具集 / 依赖
- 代码解析：**Jedi**（强制要求 Python 3.10，因其他版本 Jedi 有 bug）。
- LLM：Anthropic Claude（官方推荐，效果显著优于 GPT-4o）、OpenAI GPT、Ollama。
- 无动态执行、无 fuzz、无沙箱；PoC 是 LLM 文本生成，**不实际运行验证**。
- 成本提醒：README 警告该工具会尽量把代码塞进上下文窗口，"可能产生高额账单"。

### 记忆/知识库
- 无持久记忆、无向量库；每次分析独立，仅当次调用链上下文。

### Harness/代码执行
- 无。Agent 不能自主写代码执行；只做静态文本分析。

### 真实战绩
【厂商宣称（Protect AI 官方 README/博客）】：在多个高星 Python 开源项目中发现"十几个此前未报告的 0day"，README 表格列出：
| 仓库 | star | 漏洞类型 |
|---|---|---|
| gpt_academic | 67k | LFI、XSS |
| ComfyUI | 66k | XSS |
| Langflow | 46k | RCE、IDOR |
| FastChat | 37k | SSRF |
| Ragflow | 31k | RCE |
| LLaVA | 21k | SSRF |
| gpt-researcher | 17k | AFO（任意文件覆盖） |
| Letta | 14k | AFO |

【已验证程度说明】：
- Ragflow RCE：README 给出了完整分析输出样例（`llm_app.py` 的 `add_llm` 函数，`llm_factory` 用户输入直接索引类字典并实例化），且安全内参 2024-10-21 报道确认"当时唯一已修复的是 Ragflow"。即 Ragflow 案例有厂商输出 + 第三方媒体报道佐证。
- 其余项目（gpt_academic/ComfyUI/Langflow/FastChat/LLaVA/gpt-researcher/Letta）：仅见 README 表格与 huntr.dev 链接，**本次调研未逐一核实对应的 CVE/huntr 报告编号**（README 注明"负责任披露期结束前不公开"）。
- **关于"uv"**：用户任务中提到 uv 相关发现，本次多轮检索（"vulnhuntr uv astral"等）**未查到 Vulnhuntr 在 astral/uv 中发现漏洞的可靠来源**；README 仓库表中也没有 uv。该说法可能与其他 AI 漏洞挖掘系统（如 Google Big Sleep/Project Naptime 或 XBOW）的战绩混淆，需谨慎引用。

### 局限性（官方自述 + 第三方观察）
- 仅支持 Python 代码库；扫含 TypeScript 等混编项目时误报升高。
- 仅 7 类 Web 远程漏洞（LFI/AFO/RCE/XSS/SQLi/SSRF/IDOR），不覆盖内存安全、提权等。
- PoC 不执行验证，置信分靠 LLM 自评；非多智能体，无独立复核层。
- 依赖人工指定入口文件，不能自动发现攻击面。

### 对 VulnAgent 的可借鉴点 / 不应照搬点
- 借鉴：①"入口文件 → 类型专属 prompt → 跨文件符号按需拉取"的二阶调用链推理循环；② Jedi/tree-sitter 类本地解析器作为 LLM 的"代码检索工具"（对应 VulnAgent 的 Symbol Extractor）；③ 结构化输出（推理+调用链+PoC+置信分）。
- 不应照搬：单 LLM 自评置信分（VulnAgent 必须有独立 Verification 层二次确认）；不执行 PoC 验证；仅 Python、仅 7 类 Web 漏洞；人工指定入口。

---

## 2. HackingBuddyGPT（TU Wien iSecLab / IPA-Lab）

### 基本信息
- 机构：TU Wien（维也纳工业大学）IPA-Lab / iSecLab，牵头人 Andreas Happe，合作者 Jürgen Cito 等。
- 开源：是。仓库：**ipa-lab/hackingBuddyGPT**（注意：不是 aisecGitHub；NVD CVE-2026-90621 也登记为 ipa-lab）。文档站 https://docs.hackingbuddy.ai ；PyPI `hackingBuddyGPT`。
- 论文：
  - "Getting pwn'd by AI: Penetration Testing with Large Language Models"，arXiv:2308.00121（2023）：https://arxiv.org/pdf/2308.00121.pdf
  - "LLMs as Hackers: Autonomous Linux Privilege Escalation Attacks"（wintermute 后续工作），arXiv:2310.11409：https://arxiv.org/html/2310.11409v6
  - 注：上述为 arXiv 预印本；未查到其被 USENIX Security 正刊收录的可靠证据。

### 学术定位
- 学术研究型框架：研究"LLM 作为自主渗透 agent 的能力边界与评测方法"，而非产品。强调可复现实验（公开 testbed、trajectory 数据）。

### Agent 循环与架构
- 核心概念 **capstone agent**：一个极简的"LLM 命令-执行闭环"——agent 在沙箱 VM 里以低权限身份运行，循环：①LLM 给出一条 shell 命令；②通过 SSH 或本地 shell 在目标 VM 执行；③把输出回喂给 LLM；④判断"是否已 root"，否则给下一条命令。
- 代码上抽象为 `Agent` + `UseCase`（最小例子约 50 行：Linux privesc）。
- 可选 **RAG**：从 GTFOBins、HackTricks 文档检索相关攻击知识辅助决策（`--enable_rag`）。

### 工具集 / 攻击面
- 执行通道：SSH（`ssh_run_command`）或 local shell。
- 主要攻击面：**Linux 本地提权**（基于公开 benchmark-privesc-linux 的 12 台 VM）；后续版本扩展到 web 类用例、SSTI 等（文档与第三方综述提及）。
- 测评：GTFOBins 路径（`sudo -l` → sudo 列名 shell → GTFObins 提权）是最常见成功路径。

### 真实战绩
【论文宣称】：在公开提权 benchmark VM 上"经常能拿到 root"；属受控实验环境成绩，非真实开源软件 0day。
【有趣的旁证】：项目自身于 2026 年被发现漏洞——NVD CVE-2026-90621（ipa-lab HackingBuddyGPT ≤0.5.0，`ssh_run_command.py` 中 os 命令注入），见 https://nvd.nist.gov/vuln/detail/cve-2026-90621 。

### 对 VulnAgent 的可借鉴点 / 不应照搬点
- 借鉴：①极简闭环（命令→观察→反思）作为最小 agent 骨架；②公开 benchmark + 完整 trajectory 数据的实验方法论（VulnAgent 实验评测框架可参考）；③RAG 接 GTFOBins/HackTricks 类知识库。
- 不应照搬：它面向"动态命令执行提权"，与 VulnAgent 的静态漏洞发现定位不同；无漏洞候选/证据 Schema；无独立验证。

---

## 3. XBOW（商业自主渗透测试平台）

### 基本信息
- 机构：XBOW Inc.（商业公司）。官网 https://xbow.com ；博客 https://xbow.com/blog/ 。
- 非开源；商业 SaaS，宣称"fully autonomous AI penetration tester"。

### 技术架构（来源：XBOW 官方博客多篇）
- **自主攻击闭环**：recon（子域名扩张、waf/技术栈指纹）→ 假设生成（同时从代码与运行时行为生成假设）→ 并行执行多条 exploit 路径 → **验证影响** → 报告。
- **Validator 机制（核心卖点）**：每个发现都经"automated peer reviewers"二次确认——有时用 LLM，有时写**程序化校验**。官方举例：验证 XSS 时用 **headless browser 实际访问目标，确认 JS payload 真的执行**。
- 规模化基础设施：SimHash 去重相似站点、headless browser 截图 + imagehash 视觉去重、目标打分排序（WAF、认证表单、端点数量、技术栈等信号）。
- 对标：被 Brendan Dolan-Gavitt（NYU）在 BlackHat 关于 AI agents for Offsec 的演讲引用（XBOW 博客自述）。

### 真实战绩（严格分层）
【厂商宣称 + 有第三方/平台数据佐证】：
- HackerOne 美国榜 **#1（2025 年 6 月）**：提交约 1,060 个漏洞，全部自动发现（人工仅在提交前做合规审查，不参与发现/exploit）。榜单截图与提交增长曲线见官方博客 https://xbow.com/blog/top-1-how-xbow-did-it/ 。这是该平台最硬的战绩——HackerOne 公共榜单可交叉核验。
- 开源软件漏洞（白盒，给了源码访问）：Spree 电商框架两个此前未知 IDOR，已负责任披露并在 **Spree v5.2.5** 修复——https://xbow.com/blog/tales-from-the-trace-how-xbow-reasons-its-way-into-finding-idors （厂商自述，建议核对 Spree changelog）。

【厂商宣称，CVE 编号可核实】：
- 2026 年 7 月博客称自主发现微软三个 Critical（CVSS 9.8）RCE：**CVE-2026-32194、CVE-2026-32191**（Bing Images）、**CVE-2026-21536**（Microsoft Devices Pricing Program）。来源：https://xbow.com/blog/bing-images-rce-vulnerabilities 。交叉核实：MSRC 2026 年 3 月安全更新说明页确实列出 "Microsoft Bing Images CVE-2026-32191 9.8"（https://msrc.microsoft.com/update-guide/releaseNote/2026-mar ），第三方媒体 techlomedia（2026-07-25）也报道了"XBOW 发现、微软已修复"。即 CVE 编号真实存在，"发现者为 XBOW"这一归属目前主要靠厂商自述 + 媒体转述。
- 官方宣传页称"超过 14,000 个 zero-day"——属营销口径，未查到逐条可核实清单。

### 营销 vs 可核实
- 可核实：HackerOne 榜单排名与提交量、上述 CVE 编号在 MSRC 的存在。
- 营销宣称：架构细节（闭源）、"validate exploitability"内部实现、总量数字，均无法独立复现。

### 对 VulnAgent 的可借鉴点 / 不应照搬点
- 借鉴：①**Validator 独立复核层**（程序化校验 > LLM 自评）——与 VulnAgent Verification Agent 设计高度吻合；②headless browser 执行验证 PoC 的思路；③目标打分/去重的规模化工程。
- 不应照搬：黑盒 Web 攻击 SaaS 路线与 VulnAgent"面向源码/二进制的漏洞分析"定位不同；闭源商业系统无法参考其内部代码；其战绩依赖企业级算力与长时间连续运行，课程设计无法复刻。

---

## 4. DARPA AIxCC（AI Cyber Challenge）

### 比赛方式与评判标准（来源：SoK 论文 arXiv:2602.07666，v2/v3）
- 主办：DARPA + ARPA-H，协作方 Anthropic/Google/Microsoft/OpenAI，OpenSSF 顾问。周期 2023–2025。
- 任务：构建完全自主的 **CRS（Cyber Reasoning System）**，对真实 C/Java 开源项目**发现漏洞（PoV, Proof-of-Vulnerability）并打补丁**。
- 决赛（AFC，DEF CON 33，2025 年 8 月）：约 **143 小时完全自主运行**，分析 **53 个 challenge project（CP）**，每队配 $85K Azure 算力 + $50K LLM API 额度，全程无人工干预。
- 计分：PoV 分 + Patch 分 + SARIF 分，**时间衰减**（越晚提交扣分越多，截止最多扣 50%）；bundle（PoV-Patch-SARIF 配对）正确加分、错误倒扣。半决赛的"必须用自己发现的 PoV 才能提交补丁"规则在决赛改为跨队补丁互验。
- 结果：冠军 **Team Atlanta / Atlantis（392.8 分）**，亚军 Trail of Bits（219.4）。论文核心结论：**稳定性/可持续运行能力才是胜负手**——多数强队在 P3–P4 阶段崩溃，冠军靠全程在线积累优势。

### 七支决赛队伍 CRS 架构（来源：同上 SoK 论文 Table I 及章节）
| 队 | CRS | 背景 | 语言 | Agent 框架 | 设计哲学 |
|---|---|---|---|---|---|
| Team Atlanta | Atlantis | 学术（Georgia Tech 主导，Samsung/KAIST/POSTECH） | Py/Rust | LangGraph | **Ensemble-first**：多独立 bug-finding 模块 + seed 共享 + 8 个补丁 agent |
| Trail of Bits | Buttercup | 工业 | Py | LangGraph | 专家经验分解：确定性工作流为主，LLM 只补缺；刻意不用高端推理模型 |
| Theori | RoboDuck | 工业 | Py/Rust | 自建 | **Agentic-first**：围绕"bug candidate"全生命周期的嵌套 ReAct 循环 |
| Fuzzing Brain | All You Need IS A Fuzzing Brain | 学术 | Py/Go | — | 极简架构 + 23 个独立 LLM 策略脚本（90%+ 代码 vibe-coded） |
| Shellphish | Artiphishell | 学术（UCSB） | Py | 自建 | 技术覆盖最全（53 个组件，自定义编排平台） |
| 42-b3yond-6ug | BugBuster | 学术 | Py/Go | LangChain | 务实：传统 fuzz/程序分析为主，LLM 仅做 seed 生成等辅助 |
| Lacrosse | Lacrosse | 工业 | Py/Lisp | DSPy | Lisp 任务分发器 + DSPy 管理多 LLM，补丁失败反馈回喂漏洞刻画 |

- 共性技术路线：几乎所有队都跑"fuzzing 管线 + LLM-based PoV 生成"双管线并互相喂种子；PoV 提交即 dedup（crash 栈、输入 hash、sanitizer 签名）。
- 开源：七队 CRS 全部开源（https://archive.aicyberchallenge.com/ ）。Team Atlanta Atlantis 另有论文 "OSS-CRS: Liberating AIxCC CRS..."（arXiv:2603.08566）描述其微服务化 fuzz + LLM seed 生成架构（Jazzer for Java、libAFL for C）。

### 关于用户提到的几支队伍的核实结果
- **Team Atlanta**：确认，冠军，见上。
- **Trail of Bits（Buttercup）**：确认，决赛亚军。
- **xAI "Maya"**：**未查到可靠来源**将 xAI Maya 与 AIxCC 决赛/公开技术报告关联。SoK 论文的 7 支决赛队中没有 xAI；多轮检索"xAI Maya AIxCC"均无有效结果。用户任务书中"xAI Maya Red/Blue team agent 架构"一说**缺乏可核实资料**，可能与其他 Red Team 多 agent 项目（如 CrowdStrike SafeMind Red Tempest/Blue Solano，2026-09 发布）混淆。
- **ForAllSecure Mayhem**：需纠正——**Mayhem 是 DARPA CGC（Cyber Grand Challenge，2016）的冠军**（CACM 报道 https://m-cacm.acm.org/news/205712-when-computers-are-the-hackers/fulltext ），并非 AIxCC 决赛队伍；AIxCC 七决赛队中没有 ForAllSecure。
- **Gray Swan**：核实为 AI 安全评测/红队公司（Gray Swan Arena，https://app.grayswan.ai/ ），**不是 AIxCC 决赛 CRS**。

### 对 VulnAgent 的可借鉴点 / 不应照搬点
- 借鉴：①双管线"fuzz 反馈 + LLM 推理"互相喂种子；②围绕"bug candidate"结构化生命周期（对应 VulnAgent VulnerabilityCandidate Schema）；③**稳定性即竞争力**——有界循环、崩溃恢复、超时与最大步数限制比追求单次聪明更重要；④bundle/配对思想（候选-证据-补丁配对）。
- 不应照搬：面向 C/Java PoV+补丁修复的比赛目标与 VulnAgent 漏洞挖掘定位有差异；$135K/队的资源量级课程设计不可复刻。

---

## 5. CAI（Cybersecurity AI Framework）

### 基本信息
- 仓库归属核实：**aliasrobotics/cai**（不是 WithSecureLabs）。MIT 许可。https://github.com/aliasrobotics/cai ；PyPI `cai-framework`。
- 论文："CAI: An Open, Bug Bounty-Ready Cybersecurity AI"，arXiv:2504.06017：https://arxiv.org/html/2504.06017v1/ （作者团队 Alias Robotics；2026 期刊版 Vilches2026-CAI）。

### 架构（六支柱）
- 六层组件：**Agents、Tools、Handoffs、Patterns、Turns、HITL（Human-In-The-Loop）**，外加 Extensions/Tracing 辅助。
- `Pattern` 是预置 agent 形态：Red Team Agent、Bug Bounty Hunter、Blue Team Agent 等；agent 通过 `Handoffs` 交接。
- 强调**半自主**：论文明确"fully-autonomous cybersecurity systems remain premature"，HITL 是设计基石（Ctrl+C 随时介入）。

### 工具集
- `linux_command`、`ssh_command`、`execute_code`、`shodan_search`、`google_search` 等；可扩展。

### 真实战绩
【论文宣称（CTF benchmark）】：在 CTF 题目上对比人类选手，总体用时快 11×、成本低 156×（forensics 938×、rev 774×；但 pwn 0.77×、crypto 0.47×——难题目上不如人类）。
【论文宣称（实战）】：正式 CTF 中"AI vs Human"挑战 AI 队第 1、总榜 top-20；Cyber Apocalypse CTF 2025（8129 队）前三小时 22 名（30/77 flag）。
【论文宣称（bug bounty）】：一周内非专业猎人用其找到 6 个有效漏洞（CVSS 4.3–7.5），专业猎人更快确认 4 个复杂漏洞。
- 以上均为论文自述，未查到独立第三方复现。

### 对 VulnAgent 的可借鉴点 / 不应照搬点
- 借鉴：Pattern/Handoff 化的 agent 组合模式、Tracing 全链路日志（对应 VulnAgent AgentMessage Trace）、HITL 不排斥。
- 不应照搬：其核心是"通用安全 agent 框架"，无漏洞专用 Schema、无证据链；CTF 式闭环与真实 0day 挖掘差距大。

---

## 6. PentestGPT（GreyDGL）

### 基本信息
- 作者：GreyDGL（Nikhil Alexander）。仓库 https://github.com/GreyDGL/PentestGPT ；官网 https://pentestgpt.com 。
- 论文："PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing"，arXiv:2308.06782；USENIX Security 2024 附录论文 https://www.usenix.org/system/files/usenixsecurity24-appendix-deng.pdf 。

### 推理结构（三模块）
- **Reasoning Module**（战术规划，"team leader"）：维护 PTT（Pentesting Task Tree）数据结构，决定下一步。
- **Generation Module**（ junior tester）：把子任务落成具体命令/payload。
- **Parsing Module**：消化工具输出/HTTP 响应等长文本，压缩回喂。
- 早期为**交互式**（人用 next/more/todo/discuss 命令驱动）；新版增加迭代自主模式（默认最多 10 轮，撞计算上限后带上下文重启，flag 捕获即止）。

### 工具依赖与定位
- 本身**不直接执行攻击**：依赖人/外部工具（nmap、Burp/Caido 等），agent 只做"参谋"。
- 定位：教学/辅助渗透，非自主挖洞系统。

### 对 VulnAgent 的可借鉴点 / 不应照搬点
- 借鉴：Reasoning/Generation/Parsing 三分离 + 任务树（PTT）的上下文管理。
- 不应照搬：人在环参谋模式；无真实漏洞验证与证据能力。

---

## 7. AutoPWN Suite 及其他

### AutoPWN Suite
- 仓库：GamehunterKaan/AutoPWN-Suite（https://github.com/GamehunterKaan/AutoPWN-Suite ，PyPI `autopwn-suite`）。
- **注意：它不是 LLM 项目**——2022 年发布，是基于规则的自动扫描/利用编排器（nmap 指纹 + 模块并发跑），与"AI 自主挖洞"不同代际。仅作历史参照，不作为 AI agent 同类竞品。

### Google Big Sleep / Project Naptime（简要，Naptime 主体由另一调研员负责）
- Project Naptime：Google Project Zero + DeepMind，2024 年 6 月公开的 LLM 漏洞研究框架（CoT + 交互式环境 + 专用工具）。
- Big Sleep：其演进产物，2024 年 11 月公布。战绩（Google 官方博客 + 第三方）：
  - 首个真实世界发现：SQLite 栈缓冲区下溢（内存安全，Google 官方 2025-07 博客确认 https://blog.google/innovation-and-ai/technology/safety-security/cybersecurity-updates-summer-2025/ ；CSA 白皮书亦记载）。
  - 2025-07：协助 GTIG 在野外利用发生前阻断一个漏洞（https://cloud.google.com/blog/products/identity-security/cloud-ciso-perspectives-our-big-sleep-agent-makes-big-leap/ ）。
  - 2025-11：5 个 WebKit/Safari 漏洞（Apple 安全公告致谢，第三方报道 https://avzcybersecuritysolutions.global/blog37.html ）。
  - 2026：多篇 arXiv 称其在 SQLite、Chromium 等多开源项目发现漏洞。
- 定位：白盒、面向内存安全/二进制，是与 VulnAgent 目标最接近的工业界标杆，但**完全闭源、未公开架构细节**。

### 其他观察到的相关项目（备查）
- Intruder"Vulnerability vending machine"：自动发现 WordPress 插件远程多阶段 SQLi 0day（BleepingComputer 2026-07 报道）。
- Anthropic Project Glasswing（2026-04 启动，12 家机构用 Claude Mythos Preview）：宣称首月发现 1 万+高危开源漏洞（CSA 研究笔记转述，属二手）。

---

## 8. 横向对比表

| 项目 | 机构 | 开源/商业 | 核心循环 | 工具集 | 自主性级别 | 真实战绩 | URL |
|---|---|---|---|---|---|---|---|
| Vulnhuntr | Protect AI | 开源(AGPL) | 两阶段：入口文件初析→类型专属 prompt→跨文件符号按需拉取→调用链闭合 | Jedi 解析、Claude/GPT/Ollama | 半自动（人工指定入口，无执行验证） | 宣称 8+ 高星 Python 项目 0day；Ragflow RCE 有输出+媒体佐证；其余未核实 CVE | https://github.com/protectai/vulnhuntr |
| HackingBuddyGPT | TU Wien IPA-Lab | 开源 | 极简 capstone：LLM 出命令→SSH/shell 执行→输出回喂→是否 root | SSH/shell、GTFOBins/HackTricks RAG | 自主（沙箱 VM 提权闭环） | 受控 benchmark 提权实验；非真实 0day | https://github.com/ipa-lab/hackingBuddyGPT ; https://arxiv.org/pdf/2308.00121.pdf |
| XBOW | XBOW Inc. | 商业 SaaS | recon→假设→并行 exploit→**程序化 validator 复核**→报告 | headless browser、自定义校验、SimHash/imagehash 去重 | 全自主（提交前人工合规审查） | H1 美国榜 #1(2025-06)；CVE-2026-32194/32191/21536 编号可在 MSRC 核实 | https://xbow.com/blog/top-1-how-xbow-did-it/ |
| AIxCC CRS（7 队） | DARPA/高校/工业 | 决赛队全开源 | fuzz 管线 + LLM PoV 双管线互喂种子；bug candidate 全生命周期 | libAFL/Jazzer、LangGraph/DSPy 等 | 全自主 143h | 比赛成绩；不直接对应真实 CVE | https://arxiv.org/html/2602.07666v2 ; https://archive.aicyberchallenge.com/ |
| CAI | Alias Robotics | 开源(MIT) | Agent+Pattern+Handoff+Turns+HITL 六支柱 | linux_command/execute_code/shodan 等 | 半自主（强调 HITL） | 论文宣称 CTF 快 11×；bug bounty 6+4 漏洞；无第三方复现 | https://github.com/aliasrobotics/cai ; https://arxiv.org/html/2504.06017v1/ |
| PentestGPT | GreyDGL | 开源 | Reasoning/Generation/Parsing 三模块 + PTT 任务树 | 无内置执行，依赖 nmap/Burp 等 | 交互参谋（新版半自主） | 无独立战绩 | https://github.com/GreyDGL/PentestGPT ; https://arxiv.org/pdf/2308.06782.pdf |
| AutoPWN Suite | GamehunterKaan | 开源 | 规则编排（非 LLM） | nmap + exploit 模块 | 半自动 | 无 AI 战绩 | https://github.com/GamehunterKaan/AutoPWN-Suite |
| Big Sleep | Google DeepMind+Project Zero | 闭源 | LLM agent 白盒漏洞研究（细节未公开） | 未公开 | 全自主 | SQLite/Chromium/WebKit 真实漏洞，Google 官方+Apple 致谢佐证 | https://blog.google/innovation-and-ai/technology/safety-security/cybersecurity-updates-summer-2025/ |

---

## 9. 对 VulnAgent 的总体启示（跨项目归纳）

1. **独立验证层是分水岭**：Vulnhuntr（自评置信分） vs XBOW（程序化 validator） vs AIxCC（bundle 配对 + 跨队互验）——凡是被认为"可信"的系统都有第二次独立确认。VulnAgent 的 Verification Agent 必须写程序化校验，不能只靠 LLM 复核。
2. **"按需拉取上下文"优于"整仓投喂"**：Vulnhuntr 的符号级取码循环证明了 LLM + 本地解析器（Jedi/tree-sitter）的组合是性价比最高的静态分析路线。
3. **fuzz 与 LLM 必须联动**：AIxCC 七队无一例外走双管线互喂种子；纯 LLM 静态推理对内存安全类漏洞无力。
4. **稳定性 > 单次聪明**：AIxCC 决赛冠军靠全程在线；VulnAgent 的有界循环、最大步数、崩溃恢复是工程重点。
5. **战绩叙事纪律**：本笔记中"宣称"与"已验证"严格分列；VulnAgent 后续报告也应只声称有 CVE/补丁/issue 佐证的结果。
