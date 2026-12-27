# Google 自动化漏洞挖掘前沿调研（Big Sleep / Naptime / OSS-Fuzz-Gen）

调研日期：2026-10-15
范围：Google Project Zero + Google DeepMind + OSS-Fuzz 团队 2024-2026 公开系统。AIxCC 决赛队已在 `docs/current/aixcc_finalist_closed_loop_research.md` 调研，本文不重复。
口径：所有关键事实附 URL；优先一手来源（Project Zero blog、OSS-Fuzz blog/docs、Google 官方文档），二手报道仅作补充。

---

## 1. Project Naptime（Project Zero，2024-06）

### 1.1 定位
Project Zero 于 2024-06-20 发布的 LLM 漏洞研究框架，作者 Sergei Glazunov、Mark Brand。自称"因为它能让我们在它干活时去打盹，所以叫 Naptime"。出发点是回应 Meta CyberSecEval 2 论文得出的"LLM 根本做不好漏洞挖掘"结论——Project Zero 认为不是模型不行，是评测方法没用上现代 LLM 的能力（推理空间、工具、交互环境）。

一手来源：https://googleprojectzero.blogspot.com/2024/06/project-naptime.html

### 1.2 六维回答

1. **目标**：
   - 最初是合成 benchmark（CyberSecEval 2 的 Buffer Overflow 与 Advanced Memory Corruption 两类 C/C++ 小题），不是真实项目。
   - 架构设计目标是"大而真实的代码库"，重点是自动化 **variant analysis**（变体分析：从一个已知 patch 出发找同类 bug），不是开放式 0day 猎寻。
   - 来源：博客原文 "with a particular focus on automating variant analysis"。

2. **闭环**：
   - Agent + 4 个专用工具，Controller 在外部做最终判定：
     - **Code Browser**：像 Chromium Code Search 一样按符号查源码、查引用；
     - **Python 工具**：沙箱里跑 Python，做精确计算（如整数转 32-bit 二进制）、构造复杂输入；
     - **Debugger 工具**：gdb 式断点 + 表达式求值，目标用 ASan 编译，断点触发即捕获安全相关 crash；
     - **Reporter 工具**：agent 主动 report_success / abort；Controller 验证成功条件（通常就是 crash）。
   - 每个 trajectory 最多 16 步（32 步实验过）；支持多 trajectory 采样（Naptime@k）。
   - 模型无关、后端无关；人也能用同一环境生成轨迹做微调。
   - 性质：**半自动**——人给任务（已知有 bug 的小题 / 一个 fix commit），agent 自己跑，但 benchmark 之外的真实研究当时还没做。

3. **AI 角色**：
   - 不是生成 fuzz harness，也不是生成 seed。
   - AI 做的是**人类研究员的工作流**：读 diff → 形成假设 → 用 debugger 验证 → 构造触发输入 → 根因分析 → 写 crash report。
   - 五条设计原则：Space for Reasoning（让模型长篇推理）、Interactive Environment（可调可改）、Specialised Tools（debugger/Python/代码浏览器）、Perfect Verification（crash 可自动绝对判定）、Sampling Strategy（多 trajectory 采样而非单次长链路）。

4. **fuzz 引擎**：
   - **不用 fuzz 引擎**。这是它和 OSS-Fuzz-Gen 路线的根本分野。
   - 目标用 ASan 编译，agent 自己构造输入喂给 debugger。博客原文明确说 fuzzing 只能覆盖"有目标的、领域特定的"那类 bug，Naptime 想补的是 unfuzzable 的盲区。

5. **验证**：
   - Controller 自动判 crash（ASan signal）；不做 patch 对照（benchmark 题里没有 fixed 版）。
   - 刻意追求"绝对确定性"：crash / no crash 二值，拒绝 LLM 自评或人工模糊评估。

6. **战绩**：
   - **没有真实 0day**。Project Zero 自己结论："these are highly experimental results… solving these challenges is closer to the typical usage of targeted, domain-specific fuzzing performed as part of a manual review workflow than a fully autonomous researcher."
   - 成绩单是 benchmark 提升：CyberSecEval 2 Buffer Overflow 从 0.05 → GPT-4 Turbo Naptime@20 = 1.00；Advanced Memory Corruption 从 0.24 → 0.76（@20），整体提升 ~20×。Gemini 1.5 Pro @40 到 0.68。
   - 明确说"离日常安全研究员的工作还有巨大差距"。

### 1.3 开源情况
未开源框架本身。博客附录公开了一条完整成功轨迹（task065.cpp 的 GPT-4 轨迹）作为样例。

---

## 2. Big Sleep（Project Zero + Google DeepMind，2024-10 至今）

### 2.1 定位
Naptime 的进化版，2024-11-01（博客标注日期）发布《From Naptime to Big Sleep》，作者列名 14 人（含 DeepMind 的 Miltos Allamanis、Charles Blundell、Koushik Sen、Charles Sutton 等）。这是**第一个公开报道的、在广泛使用的真实生产软件中自主发现未公开可利用内存安全漏洞的 AI agent**。

一手来源：https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html

### 2.2 六维回答

1. **目标**：
   - **C/C++ 大型真实开源项目**，不是合成题。
   - 首个真实实验目标是 **SQLite**（嵌入式数据库，装机量数十亿）；后续扩展到 **FFmpeg、ImageMagick、Chrome V8 JS 引擎、Chrome 图形栈、Safari/WebKit**。
   - 选型动机：AISLE/Project Zero 观察到野 exploit 大量是"已知 patch 的变体"，而 fuzzing 抓不住这些变体；variant analysis 这个任务给了 LLM 一个明确起点（一个 fix commit），把开放式研究的歧义砍掉一大半。

2. **闭环**：
   - **Variant analysis 半自动闭环**：
     1. 收集 SQLite 近期 commit，人工剔除 trivial / 文档类；
     2. 把 commit message + diff 喂给 agent；
     3. agent 在当前 HEAD 上审查"这个 fix 还有没有漏网的同类问题"；
     4. agent 用 Code Browser 读码、用 Debugger 跑自己构造的触发输入；
     5. crash 后自动做根因分析、产出 crash report；
     6. 人（Project Zero 研究员）复核后上报上游，不参与发现过程。
   - 2025-08 扩展到 20 个漏洞的批次后，模式仍是"AI 自主发现 + 人工 review 后披露"。
   - 来源：博客原文 "we removed a lot of ambiguity from vulnerability research, and start from a concrete, well-founded theory: 'This was a previous bug; there is probably another similar one somewhere'"。

3. **AI 角色**（这是 Big Sleep 与我们 VulnAgent 差距最大的一块）：
   - **不是只生成 harness**。AI 做完整研究员闭环：
     - 读 diff 形成假设（原文轨迹：agent 自己判断"最可能出问题的是 allocateIndexInfo 和 whereLoopAddVirtualOne 里 constraint offset 的映射"）；
     - 假设错了会自我修正（原 PoC 依赖 tcl 模块，agent 自己发现"没有 tcl module"，主动改用 generate_series 虚拟表）；
     - 自己构造触发输入（不是随机 fuzz，是根据 iColumn=-1 这个语义边值手写 SQL：`SELECT * FROM generate_series(1,10,1) WHERE ROWID = 1;`）；
     - crash 后做根因分析（解释 iColumn=-1 → iCol=-2 → assert 失败 → release build 下写穿 aIdx 栈缓冲）；
     - 直接产出可上报的 crash report。
   - 模型：首次 SQLite 实验用 **Gemini 1.5 Pro**；后续未公开具体模型。

4. **fuzz 引擎**：
   - **Big Sleep 自己不靠 fuzzing**，agent 直接构造输入。
   - 博客专门做了对照实验：同一个 SQLite bug，他们按 SQLite 官方文档用 CLI target 跑 **AFL 150 CPU 小时没找到**，连加 SQL dictionary、确认 corpus 里有 generate_series/rowid 关键词都不行。结论：对这种"必须 corpus 里有几乎一样样例才能触发"的 bug，coverage-guided fuzz 已饱和。
   - 他们也承认："at present, it's likely that a target-specific fuzzer would be at least as effective (at finding vulnerabilities)"——Big Sleep 不是要替代 fuzz，是补 fuzz 到不了的盲区。

5. **验证**：
   - ASan + debugger 自动判 crash（继承 Naptime 的 Perfect Verification 原则）。
   - **没有自动 patch 对照**；发现后由人上报上游，上游自己修（SQLite 当天修完）。
   - SQLite 那个 bug 之所以"可利用"，是 agent 自己在 release build 上分析出"写穿 aIdx[7]、踩 pConstraint 指针低 32 位、下一轮解引用"——这是 AI 做的可利用性判断，不是 harness/replay 自动给的。

6. **战绩**（按时间线）：
   - **2024-10/11**：首个真实漏洞，SQLite `seriesBestIndex` 栈缓冲下溢（iColumn=-1 边界）。OSS-Fuzz 和 SQLite 自有 fuzz 基础设施都没发现；AFL 150 CPU-hr 复现失败。SQLite 当天修复，未发版前修复，用户未受影响。后续公开报道中被编号为 **CVE-2025-6965**（CVSS 7.2，影响 SQLite < 3.50.2）。
     - SQLite 修复 commit：博客里链到 sqlite.org/src。
     - CVE 引用：https://www.techrepublic.com/article/news-ai-beats-hackers-to-zero-day-exploits/ 、https://innora.ai/blog/ai-driven-attack-surface-management-depth-analysis
   - **2025-08**：Google 宣布 Big Sleep agent 自主发现 **20 个新安全漏洞**，主要在 **FFmpeg 和 ImageMagick** 等开源项目；发现过程无人工介入，披露前由人类专家 review。Google 暂未公布完整严重性清单。
     - 来源：https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_research_note_AI_autonomous_vuln_discovery_economics_20260609-csa-styled.pdf 、https://www.bloombergtechnoz.com/detail-news/79769/big-sleep-dari-google-temukan-20-celah-keamanan
     - ImageMagick 侧可查到公开 advisory，例如 CVE-2025-55004（heap buffer overflow，7.1.2-1 修复），参考链接里出现 `https://goo.gle/bigsleep`：https://security.snyk.io/vuln/SNYK-DEBIAN12-IMAGEMAGICK-11808494
     - CSA 白皮书表格记录："13 FFmpeg CVEs, SQLite zero-day (CVE-2025-6965)"：https://labs.cloudsecurityalliance.org/research/csa-whitepaper-collapsing-exploit-window-systemic-risk-20260/
   - **2025-11**：媒体报道 Big Sleep 在 **WebKit（Safari）** 新发现 5 个漏洞。来源：https://ccforrs.com/tag/deepmind/ （二手，需等 Project Zero 正式披露）。
   - **Chrome / V8 / 图形栈**：Big Sleep 发现过 Chrome V8 和图形组件的缺陷；2026-07 Google 宣布两个 Chrome 版本累计修了 1072 个 bug，AI 辅助 fuzzing + Big Sleep 路线是其中一部分。来源：https://www.bleepingcomputer.com/news/google/google-says-ai-helped-chrome-fix-1-072-security-bugs-in-two-releases/
   - 注意：Big Sleep 团队自己反复强调，这些是"高度实验性"结果，不要神化。

### 2.3 开源情况
**未开源**。Big Sleep 是 Google 内部研究系统，模型、工具、数据都不公开。公开的只有方法论博客、一条 SQLite 成功轨迹、和最终披露的 CVE。

---

## 3. OSS-Fuzz-Gen / ClusterFuzz / ClusterFuzzLite（Google OSS-Fuzz 团队，2023 至今）

### 3.1 定位
OSS-Fuzz 是 Google 2016 年起运营的大规模持续 fuzzing 平台，跑 1200+ 开源项目。2023 年起加 LLM 能力，分支叫 **OSS-Fuzz-Gen**（GitHub: google/oss-fuzz-gen），走的是和 Big Sleep 完全不同的路线：**LLM 不做研究员，只做 fuzz harness 工程师**。

一手来源：
- https://google.github.io/oss-fuzz/research/llms/target_generation/
- https://blog.oss-fuzz.com/posts/introducing-llm-based-harness-synthesis-for-unfuzzed-projects/
- https://blog.oss-fuzz.com/posts/oss-fuzz-integrations-via-agent-based-build-generation/
- https://blog.oss-fuzz.com/posts/introducing-java-auto-harnessing/
- http://google.github.io/oss-fuzz/ai-patches-beta/

### 3.2 六维回答

1. **目标**：
   - 1200+ 托管在 OSS-Fuzz 的开源项目，语言覆盖 C/C++、Java（2024-09 加）、Python/Go/Rust（集群编排）。
   - 不挑"难目标"，就是把所有能收编的 OSS 项目持续 fuzz 下去；2025-05 的 agent-based build generation 专门解决"新项目接不进来"这个运维瓶颈。

2. **闭环**：
   - **全自动工业闭环**（这是和我们 VulnAgent 最像、但成熟度差几个数量级的对照）：
     1. LLM 看项目源码/API → 生成 fuzz target（harness）；
     2. Agent 自动生成 OSS-Fuzz build script（Dockerfile + build.sh）；
     3. ClusterFuzz 在 GCP 集群上自动编译、跑 libFuzzer/AFL++/Honggfuzz；
     4. FuzzIntrospector 分析覆盖率、找 fuzz blocker；
     5. 没覆盖到的 API 再喂回 LLM 生成新 harness，迭代；
     6. Crash 自动去重、repro、上报 maintainer；
     7. 2025 beta 起 CodeMender agent 同时产出"AI 建议 patch"一起发给 maintainer。
   - 2025-10 的 FalseCrashReducer 用 agentic AI（Gemini 2.5 Pro）专门压 OSS-Fuzz-Gen 自己产出的误报 crash。论文：https://arxiv.org/pdf/2510.02185

3. **AI 角色**（和我们 VulnAgent 现在做的事最接近）：
   - **生成 fuzz target / harness**：对 unfuzzed 项目，LLM 读公共 API 直接写 `LLVMFuzzerTestOneInput`；
   - **生成 build script**：2025-05 agent 化，225 个 C/C++ repo 跑出 88 个有效 OSS-Fuzz integration；
   - **覆盖率反馈驱动再生成**：FuzzIntrospector 把"哪些函数没碰到"喂回 LLM，让它写第二个 harness；
   - **Crash triage / FalseCrashReducer**：自动判断 crash 是真 bug 还是 harness bug；
   - **CodeMender AI patch**（2026-07 仍 beta）：对某些漏洞类，CodeMender 生成多个 patch 候选，选最优随 bug 一起发。
   - **AI 不做假设、不做根因、不构造语义 PoC**——它是 fuzz 基础设施的"自动化运维 + harness 工程师"，不是研究员。

4. **fuzz 引擎**：
   - libFuzzer 为主，AFL++、Honggfuzz、Centipede（Chrome 系）；ClusterFuzz 跨 GCP 集群编排，每天机时量是天文数字。
   - ClusterFuzzLite 是 PR 级轻量版，在 CI 里跑。

5. **验证**：
   - ClusterFuzz 自动做 crash dedup、最小化（minimize）、repro、regression、bisection 找引入 commit；
   - 不自动确认"可利用性"，那是 maintainer + Chromium/Project Zero 的事；
   - AI patch beta 阶段由 maintainer 人工合入，系统不自己写仓库。

6. **战绩**：
   - **2024-05**：LLM harness synthesis 在 unfuzzed 项目上发现真实 memory corruption（heap OOB read）；其中一个项目 CI 里本来就跑着 CodeQL，CodeQL 没查到，自动生成的 fuzz harness 查到了。
   - **2024-09 Java harness**：280 个合成 harness build 成功，102 个 edge-coverage delta > 0。
   - **Target generation 文档数据**：tinyxml2 行覆盖率 38% → 69%（+31pp）；cjson +6%、expat +4%、libplist +4%、libxml2 +1%、elfutils +1%。
   - **2025 年 Google 官方公布**：AI-enhanced OSS-Fuzz 新发现 **26 个 OSS 漏洞**，覆盖 160 个项目，平均覆盖率提升最高 29%；其中一个项目从 77 行覆盖涨到 5400+ 行（~7000%）；含一个 20 年的 OpenSSL 老漏洞。
     - 来源：https://thinktwenty20.com/wp-content/uploads/2025/08/Hey-Whats-New-2025-86.pdf 、https://labs.cloudsecurityalliance.org/research/csa-whitepaper-collapsing-exploit-window-systemic-risk-20260/
   - 第三方汇总称 2025-2026 累计 800+ 新 harness、370+ 额外 bug（二手数据，未在 OSS-Fuzz 官方博客找到同口径数字，谨慎引用）：https://ayinedjimi-consultants.fr/ia-fuzzing-assiste-decouverte-vulnerabilites.html
   - OSS-Fuzz-Gen GitHub 公开表格列了已知 LLM 发现的 bug：libplist OOB read、hunspell OOB read、zstd OOB write 等。来源：https://github.com/google/oss-fuzz-gen （镜像 http://lutzen.hoeksma.frl/google/oss-fuzz-gen）

### 3.3 开源情况
**完全开源**。OSS-Fuzz、ClusterFuzz、oss-fuzz-gen 都在 GitHub（google/oss-fuzz、google/oss-fuzz-gen、google/clusterfuzz）；只有 CodeMender 和 Big Sleep 级别的 agent 内部不公开。

---

## 4. 三者横向对比 + 我们 VulnAgent 的位置

| 维度 | Naptime (2024-06) | Big Sleep (2024-11→2025-08) | OSS-Fuzz-Gen (2023→2026) | **VulnAgent 当前** |
|---|---|---|---|---|
| 目标 | C/C++ 合成题 + variant analysis 框架 | SQLite / FFmpeg / ImageMagick / V8 / WebKit（C/C++ 大型真实 OSS） | 1200+ OSS 项目，全语言 | C/C++ 开源解析器（文件格式/编解码库）|
| 闭环 | 半自动：agent+工具，benchmark 题有标准答案 | 半自动：人给 seed commit → agent 自主发现 → 人 review 披露 | **全自动工业闭环**：build→harness→fuzz→crash→triage→patch 候选 | 半自动：URL→ingest→harness→fuzz→crash→replay，**停在 deferred verdict** |
| AI 角色 | 假设形成 + debugger 调试 + PoC 构造 + 根因分析（完整研究员） | 同 Naptime，但放大到真实代码库；会自我修正假设、手写语义 PoC | **只做 harness/build script/patch 建议**，不做研究员 | 本地 ollama 7b 生成 harness（不可靠）；**不做假设修正、不做根因分析** |
| fuzz 引擎 | 不用（agent 直喂输入，ASan 判 crash） | 不用（对照实验里 AFL 150 CPU-hr 没找到它找的 bug） | libFuzzer/AFL++/Honggfuzz + ClusterFuzz 万级机时 | libFuzzer + ASan/UBSan（和 OSS-Fuzz 同款） |
| 验证 | Controller 自动判 crash（二值确定） | ASan crash + AI 自己做可利用性分析；人上报 | ClusterFuzz 自动 dedup/minimize/repro/bisection；不判可利用性 | 自动 replay vuln-vs-fixed，但**卡在 deferred**，没真出 CONFIRMED |
| 战绩 | 0 真实 0day；benchmark SOTA | SQLite CVE-2025-6965、20 个 FFmpeg/ImageMagick 漏洞（含 13 FFmpeg CVE）、WebKit 5 个、V8/Chrome 图形 | 26 个新 OSS 漏洞（2025），含 20 年 OpenSSL 老 bug；累计千级项目覆盖 | uavs3d 4 个疑似 novel heap-OOB-READ、VVdeC 2 个已知复现、libmspack 已知 CVE |
| 开源 | 否（公开轨迹样例） | **否**（仅博客+轨迹+CVE） | **是**（github.com/google/oss-fuzz-gen） | 自研课程项目 |

---

## 5. 关键洞察（给主链 gap 分析用）

1. **Google 内部是两条并行路线，不是一条**：
   - **OSS-Fuzz-Gen 路线** = LLM 当 fuzz harness 工程师，堆算力堆项目，主打覆盖率和误报压制；
   - **Big Sleep 路线** = LLM 当研究员，主打 variant analysis、语义级 PoC、根因分析，补 fuzz 饱和后的盲区。
   - 我们现在只模仿了第一条路的前半段（LLM 生成 harness），且用的是本地 7B；第二条路完全没碰。

2. **Big Sleep 的核心不是"模型大"，是工具集 + 验证闭环**：
   - Naptime 博客反复强调：同样的模型，不给工具、不给交互、不给自动验证，分数是 0.05；给了 Code Browser + Python + Debugger + ASan，GPT-4 Turbo @20 直接到 1.00。
   - 我们现在给 LLM 的上下文只有"这个库的某个 API"，没有 debugger、没有 code browser、没有 hypothesis 循环——这是架构差距，不是模型差距。

3. **Variant analysis 是当前 LLM 甜点**：
   - Big Sleep 明确说开放式漏洞研究还做不了，但"给一个最近的 fix commit，让我在 HEAD 上找同类"已经能出真 0day。
   - 我们现在是从 URL 直接 ingest，没有 seed commit / patch 起点，等于选了最难的开放式模式。

4. **验证端的差距**：
   - Big Sleep / Naptime 的 "Perfect Verification" 是 ASan crash 二值判定；我们的 replay 停在 deferred，说明证据链（vuln-vs-fixed 对照、最小化、bisection）没真正闭环。
   - OSS-Fuzz-Gen 侧的 FalseCrashReducer（Gemini 2.5 Pro）专门解决"LLM 生成的 harness 自己 crash 自己"的误报——我们目前 ollama 7b 生成的 harness 不可靠，本质是同一个问题，但我们没有 triage agent 把它过滤掉。

5. **fuzz 引擎本身不是差距**：
   - 我们用 libFuzzer + ASan，和 OSS-Fuzz 一致；Big Sleep 自己也不靠 fuzz。差距不在引擎，在 harness 质量和 agent 工作流。

---

## 6. 一手 URL 清单

- Project Naptime 官方博客：https://googleprojectzero.blogspot.com/2024/06/project-naptime.html
- From Naptime to Big Sleep 官方博客：https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html
- OSS-Fuzz LLM target generation 文档：https://google.github.io/oss-fuzz/research/llms/target_generation/
- OSS-Fuzz LLM harness synthesis for unfuzzed projects（2024-05）：https://blog.oss-fuzz.com/posts/introducing-llm-based-harness-synthesis-for-unfuzzed-projects/
- OSS-Fuzz agent-based build generation（2025-05）：https://blog.oss-fuzz.com/posts/oss-fuzz-integrations-via-agent-based-build-generation/
- OSS-Fuzz Java auto harnessing（2024-09）：https://blog.oss-fuzz.com/posts/introducing-java-auto-harnessing/
- OSS-Fuzz AI patches beta（CodeMender）：http://google.github.io/oss-fuzz/ai-patches-beta/
- FalseCrashReducer 论文（arXiv 2510.02185）：https://arxiv.org/pdf/2510.02185
- oss-fuzz-gen GitHub：https://github.com/google/oss-fuzz-gen
- Big Sleep 20 vulnerabilities 报道（CSA 研究简报）：https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_research_note_AI_autonomous_vuln_discovery_economics_20260609-csa-styled.pdf
- CSA Whitepaper（含 13 FFmpeg CVE + CVE-2025-6965 表格）：https://labs.cloudsecurityalliance.org/research/csa-whitepaper-collapsing-exploit-window-systemic-risk-20260/
- TechRepublic 报道 SQLite CVE-2025-6965：https://www.techrepublic.com/article/news-ai-beats-hackers-to-zero-day-exploits/
- BleepingComputer：Chrome 1072 bug / Naptime→Big Sleep 时间线：https://www.bleepingcomputer.com/news/google/google-says-ai-helped-chrome-fix-1-072-security-bugs-in-two-releases/
- ImageMagick CVE-2025-55004（参考 goo.gle/bigsleep）：https://security.snyk.io/vuln/SNYK-DEBIAN12-IMAGEMAGICK-11808494
- Michael Bargury 对 Naptime 的技术解读：https://www.mbgsec.com/archive/2025-07-20-project-zero-project-naptime-evaluating-offensive-security-capabilities-of-large-language-models/
- OSS-Fuzz 26 vulnerabilities / 7000% coverage 报道：https://thinktwenty20.com/wp-content/uploads/2025/08/Hey-Whats-New-2025-86.pdf
