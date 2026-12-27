# 商业 AI 漏洞挖掘系统调研笔记

- 调研日期：2026-10-15
- 调研范围：CrowdStrike Charlotte AI、Mandiant AVDH（Google Cloud）、Trend Micro ÆSIR、GitHub Copilot Autofix、Semgrep Assistant、Snyk Agent Fix（原 DeepCode AI Fix）、SISA PRISM、aisle（创业公司）
- 对照对象：VulnAgent 当前主链（目标 URL → ingest → harness 生成 → libFuzzer+ASan/UBSan → crash → replay vuln-vs-fixed → verdict；本地 ollama 7B 生成 harness；验证停在 deferred）
- 重要口径：商业厂商几乎不公开完整闭环、prompt、模型选择的全部细节；所有"准确率""战绩"数字均为厂商宣称，未经独立第三方复测。下文每条都标 [厂商宣称]。

---

## 0. 一句话总览

商业产品分两类：
1. **真在做"自动找新漏洞"**：Mandiant AVDH、Trend Micro ÆSIR、aisle。目标是源码审计（Web/AI 基础设施库），不是 fuzz C/C++ 二进制。
2. **不找新漏洞，只在已有告警上做 LLM 增强**：GitHub Copilot Autofix、Semgrep Assistant、Snyk Agent Fix、CrowdStrike Charlotte AI（SOC 方向）、SISA PRISM（红队方向）。VulnAgent 的"从 0 到 verdict"目标跟第 1 类可比，跟第 2 类不在同一赛道。

---

## 1. CrowdStrike Charlotte AI

- **目标**：不是挖漏洞，是 SOC 告警 triage（endpoint / identity / cloud 检测结果）。属于 SecOps，不是 AppSec/漏洞研究。
- **闭环**：半自动（bounded autonomy），人可配置自主边界；输出是检测结论解释和处置建议。
- **AI 角色**：对 Falcon 已有 detection 做解释、跨域关联、误报过滤、起草处置；不做漏洞发现、不做 fuzz、不做 PoC。
- **底层引擎**：Falcon 平台遥测 + LLM（与 NVIDIA NIM 合作跑推理模型）；不套 CodeQL/Semgrep。
- **验证**：每决策附自然语言解释；宣称 98%+ 决策准确率 [厂商宣称]，平均每周省 40+ 人工小时；用 Falcon Complete MDR 一线分析师反馈做闭环。
- **战绩**：不公开"发现了多少 0day"——这不是它的用途。
- **对 VulnAgent 的启示**：基本无可比性。唯一可借鉴的是"每个 agent 决策都带结构化解释"和"bounded autonomy"概念。
- 来源：
  - https://ir.crowdstrike.com/news-releases/news-release-details/crowdstrike-delivers-next-breakthrough-ai-powered-agentic
  - https://www.crowdstrike.com/en-us/blog/inside-crowdstrikes-science-backed-approach-to-building-soc-agents/

---

## 2. Mandiant AVDH（Agentic Vulnerability Discovery Harness）⭐ 最值得对标

- **目标**：企业 Web 应用、Web 扩展、开源项目源码（Python/JS/Java 等）；**不做 C/C++ 二进制 fuzz**。漏洞类型偏注入、CSRF、越权、路径穿越、RCE 链。
- **闭环**：**人在关键门控上**的瀑布式多 agent 流水线（不是全自动）：
  1. **Explorer** → 识别代码库用途、领域，分发 Specialist Explorer（认证、授权、路由等子方向）
  2. **Threat Model Synthesis** → 汇总威胁模型；**人审视觉化威胁模型**（approval gate）
  3. **Discovery（并行）** → 用 Gemini Flash Lite 大规模扫文件，抽 HTTP 路由/IPC/输入源
  4. **Enrichment** → 为每个入口点拉通上下文（sanitizer、权限、跨文件数据流）
  5. **Access Control agent + Data Flow Analysis agent** → 假设生成，**故意少自校验**，由 Confidence Filter 控量
  6. **Validation（多 agent 高温度并行）+ Validation Synthesis** → 多高温度验证 agent 独立判，Synthesis 综合出 Confirmed / Disproven / Rejected
  7. **人做动态 PoC + exploit 复现**，失败即弃
- **AI 角色**：LLM 不只是生成代码片段，而是承担威胁建模、入口发现、假设生成、多视角验证——整条"代码审计思路"被拆成可编排 agent。
- **底层引擎**：Google Agent Development Kit (ADK)；模型分层用（Flash Lite 做大规模抽取，强模型做 synthesis/validation）；**不用 CodeQL/Semgrep 规则引擎做主力**，而是 LLM 自己读代码。
- **验证（误报治理）**：
  - 多高温度 Validation agent + Synthesis（相当于 LLM 内部"多陪审团"）
  - Confidence Filter 卡假设量
  - **人工动态执行 PoC** 是硬门槛
  - 独立 **Grading agent** 对照 ground truth；FP triage 子 agent / 去重 agent
  - **自研合成代码库 benchmark**（人为注入、人工确认可达且可利用的漏洞），防公开数据集记忆污染
- **知识蒸馏**：把顾问经验做成三级规则（语言/框架/漏洞类），模块化注入 prompt。
- **战绩**：投入使用 10 个月；一次 IR 事件（客户仓库被窃）2 天内确认 100+ critical 真漏洞；分析过千万行代码、跑过数千 pipeline、产出数万 findings；公开已分配 **12 个 CVE**（含 CVE-2026-13242、CVE-2026-55803），另有十几个在披露中 [厂商宣称]。
- **对 VulnAgent 的差距**：这是最直接的对标物。我们没有威胁建模门、没有入口/数据流 agent 分层、没有多高温度验证陪审团、没有合成 benchmark、没有蒸馏规则层。
- 来源：
  - https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review/
  - https://cloud.google.com/blog/topics/threat-intelligence/vulnerability-discovery-and-exploitation-trends-in-the-ai-era

---

## 3. Trend Micro ÆSIR（MIMIR + FENRIR）⭐

- **目标**：**AI 基础设施**（NVIDIA CUDA-X 库、Tencent 深度学习框架、MLflow、MCP server）——源码为主，漏洞类集中在反序列化 RCE、认证绕过、命令注入。不是 C/C++ fuzz 赛道。
- **闭环**：人主导、AI 加速的"研究助手"模式。MIMIR 持续监控 CVE/在野利用趋势 → 喂给 FENRIR → FENRIR 扫描代码库出候选 → 人研究员 triage、复现、走 ZDI 披露 → patch 后 **FENRIR 再扫一次 patch 找 bypass**。
- **AI 角色**：FENRIR 在数小时内扫完整代码库，匹配已知漏洞类模式（反序列化、认证弱点、注入点），按 severity/exploitability/内部指标排序；MIMIR 做情报聚合和 n-day 生命周期跟踪。
- **底层引擎**：Trend Cybertron（自研网络安全 LLM）+ agentic 编排；不公开是否套 CodeQL。
- **验证**：人研究员实际复现 PoC；patch 后自动/半自动再扫找 bypass（NVIDIA Isaac GR00T 两阶段：5 月报 2 个，11 月报 2 个 patch bypass）；走 ZDI 协调披露流程。
- **战绩**：2025 年中至 2026 年 1 月，**21 个 CVE**，覆盖 NVIDIA（Isaac GR00T / Merlin / Megatron / AIStore）、Tencent（TFace/PatchStar/Hunyuan 全系列 ~10 个反序列化 RCE）、MLflow、MCP server（win-cli-mcp / evernote-mcp）；含多个 CVSS 9.8 root RCE [厂商宣称]。
- **关键观点**：Trend 明确说"AI 安全最紧急的不是 prompt injection，而是底层库的传统可利用漏洞"——反序列化 RCE 不关心你跑什么模型。
- **对 VulnAgent 的差距**：没有情报驱动的目标优先级（我们是随机挑开源解析器）；没有 patch-bypass 复扫闭环；CVE 数量级差距。
- 来源：
  - http://www.trendmicro.com/en/research/26/a/aesir.html
  - http://www.trendmicro.com/en/about/newsroom/local-press-releases/nz/2025/2025-02-26.html

---

## 4. GitHub Copilot Autofix / Agentic Autofix

- **目标**：**不发现新漏洞**——只对 CodeQL 已报的 alert 生成修复 PR。
- **闭环**：2026-10-15 agentic autofix GA。流程：把 alert 指派给 Copilot → 跨文件探索 → 生成修复 → **重跑 CodeQL 验证 alert 是否消失** → 不行就迭代 → 开 draft PR（含修复说明和验证步骤）。
- **AI 角色**：GPT-5.3-Codex（OpenAI）读 SARIF alert + 周边代码 → 改代码 + 写自然语言解释。
- **底层引擎**：**CodeQL 是漏洞发现引擎（确定性数据流），LLM 只是修复和解释层**。这是"确定性引擎 + LLM"的经典分工。
- **验证**：**重跑 CodeQL** 是硬验证；PR 仍需人 review。
- **战绩**：不公开"发现多少 0day"——它不发现。
- **对 VulnAgent 的差距**：这恰好是我们缺的"修复后自动验证"的工业版——VulnAgent 的 replay vuln-vs-fixed 思路方向对，但停在 deferred，没有真跑通。
- 来源：
  - https://github.blog/changelog/2026-10-15-agentic-autofix-for-code-scanning-alerts-general-availability/
  - https://docs.github.com/en/code-security/concepts/code-scanning/autofix-for-code-scanning

---

## 5. Semgrep Assistant

- **目标**：Semgrep Code 已报 SAST findings 的 **auto-triage（判 FP/TP）+ autofix**。
- **闭环**：半自动，开发者在 PR comment / AppSec 平台 review；可配最小置信度阈值。
- **AI 角色**：GPT-4（支持 BYO key，多模型：OpenAI/Bedrock/Gemini/xAI）读 Semgrep 规则 + 代码上下文，① 判真假阳性 ② 给修复代码片段 ③ 打组件标签。
- **底层引擎**：Semgrep 规则引擎（开源/自研 AST 匹配）是发现层；LLM 是 triage/修复层。
- **验证（误报治理）**：**二次 LLM 调用做 hallucination 缓解**（先判断 TP，再生成 fix，两道分开）；置信度阈值；规则本身无人写 autofix 时 LLM 才补。
- **战绩**：不公开 0day 数量；典型宣传是"10x 你的 AppSec program""加速 fix 时间" [厂商宣称]。
- **对 VulnAgent 的差距**：我们没有 FP/TP 的结构化 triage 阶段，也没有"两道 LLM 调用防幻觉"这种轻量但有效的设计。
- 来源：
  - https://semgrep.dev/products/semgrep-code/assistant
  - https://semgrep.dev/docs/semgrep-assistant/overview/
  - https://semgrep.dev/blog/2024/assistant-ga-launch

---

## 6. Snyk Agent Fix（原 DeepCode AI Fix / DCAIF）

- **目标**：Snyk Code SAST 发现的代码安全问题的自动修复；同时覆盖 AI 生成代码（vibe coding 场景）。
- **闭环**：IDE 内/PR 内一键应用预验证修复；agent 自己生成 + 自己验证 + 开 PR。
- **AI 角色**：生成修复代码；用多模型（生成式 + 符号 AI）交叉验证。
- **底层引擎**：Snyk 自研静态分析栈 + DeepCode AI + **专利 CodeReduce**（作为 reviewer 检查 LLM 输出的准确性、上下文一致性、副作用）。
- **验证（误报治理）**：**"LLM 写、另一个确定性引擎审"**——修复建议在到达开发者前先过静态分析栈 + DeepCode 引擎 + CodeReduce；宣称 80%+ fix accuracy、85% 预筛选精度 [厂商宣称]。
- **战绩**：Forrester Wave SAST Q3 2025 Leader；不公开 0day。
- **对 VulnAgent 的差距**：这是"LLM 产物必须再过一遍确定性引擎"的工业范式。我们的 harness 生成是"LLM 写了就用"，没有第二道确定性检查。
- 来源：
  - https://snyk.io/fr/blog/building-ai-trust-with-snyk-code-and-snyk-agent-fix/
  - https://snyk.io/fr/blog/ai-trust-in-action-how-snyk-agent-redefines-secure-development/

---

## 7. SISA PRISM（AI 红队方向）

- **目标**：**AI 应用/Agent 本身**的安全（prompt injection、OWASP LLM Top 10、Agentic Top 10），不是传统二进制/库漏洞。
- **闭环**：AI-vs-AI 红队：生成 persona-driven 对抗 agent → mutation → 跨 LLM 架构迁移性测试。
- **AI 角色**：AI 既是攻击方也是被测试方。
- **对 VulnAgent 的差距**：基本不相关；课程也不要求 LLM 安全测试。
- 来源：
  - https://sisa.ai/platform/prism/ai-red-teaming
  - https://sisa.ai/resource/blog/pen-testing-ai-agents-what-a-ciso-should-ask-for-and-how-to-read-the-report

---

## 8. aisle（创业公司，参考）

- **目标**：开源软件自动找漏洞 + 打补丁。
- **战绩**：2025 年中起累计 **180+ 被开源社区认可的安全漏洞**，含藏了 25 年以上的隐蔽 bug；36氪报道便宜模型（DeepSeek R1）也能找到和 Claude 同等级的 bug [厂商宣称，第三方转述]。
- **对 VulnAgent 的启示**：模型不是核心壁垒，**harness 的工程化编排**才是；便宜模型 + 好 harness 也能出活。这对我们用本地 7B/小模型是个正面信号——差距不在模型大小，在 harness 结构。
- 来源：https://36kr.com/p/3768672570409474

---

## 9. 横向对比表（6 维度）

| 系统 | 目标 | 闭环 | AI 角色 | 底层引擎 | 验证/误报治理 | 战绩 |
|---|---|---|---|---|---|---|
| **Mandiant AVDH** | 企业 Web/开源源码（注入/越权/RCE链） | 瀑布多 agent，2 个人审门（威胁模型门、PoC门） | 威胁建模→入口发现→上下文→假设生成→多高温度验证陪审团→Synthesis | Google ADK + Gemini Flash Lite 分层 | 多温度验证agent+合成；人动态PoC；自研合成benchmark防记忆污染；规则蒸馏层 | 12 CVE（含 CVE-2026-13242）；2 天 100+ critical [宣称] |
| **Trend ÆSIR/FENRIR** | AI 基础设施库（反序列化/auth bypass） | 研究助手：MIMIR情报→FENRIR候选→人复现→ZDI→patch后再扫bypass | 大规模代码扫描、漏洞类模式匹配、优先级排序 | Trend Cybertron LLM | 人研究员复现；patch-bypass 复扫；ZDI流程 | 21 CVE（NVIDIA/Tencent/MLflow/MCP），含多个CVSS 9.8 [宣称] |
| **GitHub Copilot Autofix** | CodeQL 已有 alert 的修复 | agentic：探索→改→重跑CodeQL→开draft PR | GPT-5.3-Codex 生成修复+解释 | CodeQL（确定性）+ LLM | 重跑CodeQL硬验证 | 不找新漏洞 |
| **Semgrep Assistant** | Semgrep 已有 findings 的 triage+fix | 半自动，PR comment | GPT-4 判FP/TP + 生成fix + 组件标签 | Semgrep AST 规则 | 两道 LLM 调用防幻觉；置信度阈值 | 不公开0day |
| **Snyk Agent Fix** | SAST findings 自动修复 | IDE/PR 一键应用 | 生成式模型写fix | Snyk静态栈 + DeepCode + CodeReduce reviewer | LLM产出再过确定性引擎；80%+准确率 [宣称] | 不公开0day |
| **CrowdStrike Charlotte** | SOC 告警 triage | bounded autonomy | 解释、关联、处置建议 | Falcon 遥测 + LLM | 98%决策准确率 [宣称] | 不挖漏洞 |
| **SISA PRISM** | LLM/Agent 应用安全 | AI-vs-AI 红队 | 对抗生成 | 自研 | OWASP LLM Top10 对齐 | 不适用 |
| **aisle** | 开源软件 | 自动找+补 | harness 工程化 | Claude Code + 确定性工具 | 开源社区认可 | 180+ 漏洞，含25年老bug [宣称] |
| **VulnAgent 当前** | C/C++ 开源解析器 | 半自动，停在deferred | 本地7B生成harness（不可靠） | libFuzzer+ASan/UBSan | replay vuln-vs-fixed（未跑通） | uavs3d 4个疑似novel未披露；VVdeC/libmspack已知复现 |

---

## 10. VulnAgent 与商业前沿的差距（结论）

### 最大的三个差距
1. **没有"假设-验证"的多 agent 结构**。商业系统（AVDH）已经把"威胁建模→入口发现→上下文丰富→假设→多高温度验证陪审团→Synthesis"拆成可编排的独立 agent；VulnAgent 还是"LLM 一次吐 harness → fuzz → crash"的单线，没有 LLM 层的假设生成和独立验证。
2. **验证闭环没跑通**。GitHub/Snyk 的范式是"LLM 产出必须再过一遍确定性引擎"（重跑 CodeQL / CodeReduce）；AVDH 是"多高温度 LLM 验证 + 人动态 PoC"。VulnAgent 的 replay vuln-vs-fixed 思路对，但停在 deferred = 没有硬验证。
3. **没有防记忆污染的自研 benchmark**。AVDH 专门强调：公开数据集已被 frontier model 训练污染，必须用人工注入、人工确认可达的合成代码库来评估。我们没有任何评测集，无法回答"harness 生成质量到底多少分"。

### 最值得补的两个差距
1. **把 replay vuln-vs-fixed 真跑通，并作为 verdict 的硬门**。这是最小投入、最大收益的一步——把"疑似 crash"和"真漏洞"分开，直接对齐工业范式（CodeQL 重跑 / Snyk reviewer）。
2. **给 LLM 加第二道独立验证 agent**。不一定要多温度陪审团，但至少"harness 生成"和"harness 自检/调用点可达性检查"分成两个 prompt、两个 agent；对齐 Semgrep 两道调用和 AVDH Validation/Synthesis 分离。

### 课程范围内能补 vs 工业级补不了
- **课程能补**：
  - 多 agent 分层（威胁建模/入口/假设/验证）——纯工程编排，不需要新模型
  - replay 自动化 + 自动 verdict 状态机（CANDIDATE→CONFIRMED/REJECTED）
  - 一个小型合成 benchmark（人工注入 5-10 个可达 bug 的迷你解析器）
  - 蒸馏规则层（把"什么样的 heap-buffer-overflow 值得报"写成 prompt 规则）
  - patch-bypass 思路：拿到上游 fix 后，fuzz 重新跑一遍看能否绕过
- **工业级差距（课程补不了/不必补）**：
  - 前沿模型质量（Gemini Flash Lite / GPT-5.3-Codex）vs 本地 ollama 7B
  - 千万行代码规模、数千 pipeline 的算力
  - 客户代码库 + SBOM + 架构文档的上下文输入
  - ZDI/协调披露流程、vendor 关系、12-21 CVE 的战绩
  - MIMIR 式在野威胁情报喂优先级
  - CodeReduce 这种专利级确定性 reviewer
- **重要认知**：aisle 的案例（DeepSeek R1 也能找到 Claude 同等级 bug）说明——**模型大小不是核心壁垒，harness 工程化才是**。课程阶段把 harness 结构和验证闭环做扎实，比换更强模型重要。
