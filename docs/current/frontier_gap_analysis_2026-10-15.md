# 与前沿 AI 漏洞挖掘系统的差距分析

> 调研日期：2026-10-15。基线：VulnAgent `feature/0day-harness` HEAD `b1824fe`（批次 A-G）。
> 素材：本目录 `aixcc_finalist_closed_loop_research.md`、`_research/google_automated_fuzz_2026-10-15.md`、`_research/academic_ai_fuzz_survey_2026-10-15.md`、`_research/commercial_ai_vuln_2026-10-15.md`。
> 本文只做横向对比与差距判定，不重述各系统的完整机制（见上述素材）。

## 0. 我们当前的真实位置（口径先摆清楚）

| 维度 | VulnAgent 当前状态 |
|---|---|
| 目标 | C/C++ 开源解析器/编解码库（libmspack、faad2、uavs3d、VVdeC） |
| 闭环 | 真容器端到端跑通：裸字节 fuzz → crash_signature 归约 → ReplayJob 同输入 vuln-vs-fixed → Verification 独占 CONFIRMED。**但 `counts_as_independent=True` 的案例 = 0**；c119 是教学样例，arvo 是人机协同，nltk 是已知披露定位。 |
| AI 角色 | 本地 ollama 7B 一次性生成 harness（不可靠）；LLM seed loop 四次配对全负；**不做假设修正、不做路径探索、不做 RL 调度、不做崩溃分诊**。 |
| fuzz 引擎 | libFuzzer + ASan/UBSan；离线变异器（不是在线 custom mutator）；coverage_plateau 自动调预算；reachable_gap 静态 vs 实际覆盖差集。 |
| 验证 | crash_signature 栈顶≤3 业务帧归约（借鉴 ClusterFuzz）+ ReplayJob vuln-vs-fixed 对照；修复版仍崩时路由 UNCERTAIN。 |
| 战绩 | libmspack = 疑似已知 CVE（编号未核实；定级文档记录 `CVE-2019-1010305`，产物内无该编号）；uavs3d 2 个 heap-OOB READ（疑似 novel，未做完整上游审计）；VVdeC 2 个 heap-OOB READ（疑似 novel，同上）；faad2 诚实负结果。 |

---

## 1. 主对比表

按"和我们最像 / 最值得对标的原则"挑系统，不堆数量。

| 系统 | 目标 | 闭环 | AI 在闭环里做什么 | fuzz 引擎 | 验证 | 战绩 | 我们差在哪 |
|---|---|---|---|---|---|---|---|
| **VulnAgent（我们）** | C/C++ 开源解析器 | 半自动，真容器跑通但 counts_as_ind=0 | ollama 7B 一次性写 harness；不做假设修正/分诊/调度 | libFuzzer+ASan/UBSan，离线变异器 | crash_signature + ReplayJob vuln-vs-fixed | 0 个独立 CONFIRMED；uavs3d/VVdeC 4 个疑似 novel（未审计） | —（基线） |
| **AIxCC 冠军 Atlantis** | AIxCC C/C++/Java challenge binaries | 全自动 N-version ensemble，多引擎并行 | LLM 三档：Augmented（seed/dict）/Opinionated（harness reverser 猜格式）/Driven（自治造 blob）；fine-tune Llama2-7B 专做 C 漏洞；patch ensemble | 自研多引擎（C-bullseye/JVM/无插桩三并行） | PoV→patch，**旧 patch 挡新 PoV 判同根因**；第一个 valid patch 就提交 | 43 vulns / 31 patched（$4M） | 没有 N-version ensemble（单 harness 路线）；没有"补丁挡 PoV"作为去重原语；没有 fine-tune 专用小模型 |
| **AIxCC 亚军 Buttercup (ToB)** | OSS-Fuzz 兼容仓 | 全自动，OSS-Fuzz 入口 | Program Model（tree-sitter+CodeQuery）只喂上下文不写 verdict；7-agent patcher 迭代生成-测试-修 | libFuzzer/Jazzer on ClusterFuzz | patch 必须挡 PoV **且不破坏其他功能**；SigNoz+LangFuse 全链路可观测 | 28/19（$3M）；宣称 10 分钟内 patch libpng 示例 | 没有 Program Model 层；patcher 是空白；可观测性（LLM 成本/trace）没做 |
| **AIxCC 季军 RoboDuck (Theori)** | AIxCC challenge | 全自动 | **logprob 粗排 $0.001 → top 20% 送 $0.5 agent** 两级成本门控；coverage agent 反查"从未到达的大块代码"专门造 seed；Input Encoder 隔离测试+缓存；三模型并行一个成功 kill siblings | libFuzzer | 三级桶：stack hash → 已有 patch → LLM match | 季军 | 没有两级成本门控（discovery 直接喂 verification）；没有"coverage gap → 专门造 seed"的反馈环；LLM 产物（harness/encoder）没做执行验证就用 |
| **AIxCC 第四名 FuzzingBrain** | AIxCC | 全自动，~100 VM×32-192 核 | SP reasoning brain：~10 POV strategy + ~10 patch strategy + XPatch；LLM 看 reachable functions 生成 Python 写 blob；submission service 统一去重 | libFuzzer + 3 sanitizer | Signature+CrashType+CallTrace 统一去重 | 第四名 | 没有 reachable functions 作为硬边界；没有多 strategy 并行 |
| **Google Big Sleep** | SQLite/FFmpeg/ImageMagick/V8/WebKit | 半自动 variant analysis：人喂最近 fix commit，agent 在 HEAD 找同类 | Gemini 1.5 Pro 做完整研究员：假设形成、**自我修正**（PoC 依赖挂了自己换方案）、手写语义触发输入、可利用性分析 | **不靠 fuzz**（对照实验 AFL 150 CPU-hr 没找到那个 SQLite bug） | ASan crash + agent 自做 root cause + 人 review 上报 | **CVE-2025-6965（SQLite 栈下溢）**；20+ FFmpeg/ImageMagick 漏洞；13 个 FFmpeg CVE；WebKit 5 个 | 我们选了 LLM 最难的开放式 ingest 模式，没走 variant analysis（给 seed patch 找同类）；没有 debugger/code-browser 工具集让 LLM 做假设修正；没有语义 PoC 构造能力 |
| **Google OSS-Fuzz-Gen / ClusterFuzz** | 1200+ OSS 全语言 | **全自动工业闭环**：LLM 写 harness+build script → 万级 GCP 机时 → FuzzIntrospector 找 coverage gap 回喂 LLM → crash 自动 dedup/minimize/repro/bisection → CodeMender 附 patch | AI 只做 harness 工程师 + build script + crash triage（FalseCrashReducer, Gemini 2.5 Pro）；不做研究员 | libFuzzer 为主 + AFL++/Honggfuzz/Centipede | 自动 dedup/minimize/repro/bisection；不判可利用性 | 2025 年 AI-enhanced 版新发现 **26 个 OSS 漏洞**（含 20 年 OpenSSL 老 bug）；160 项目覆盖 +29%；tinyxml2 38%→69% | 我们只抄了"LLM 写 harness"这一步（还用本地 7B）；缺 FuzzIntrospector 式 coverage 反馈回路；缺 crash triage agent；缺自动 minimize/repro/bisection |
| **Google Naptime** | CyberSecEval2 合成 C/C++ 小题 | 半自动 agent 配 4 工具（Code Browser/沙箱 Python/ASan-Debugger/Reporter） | 模拟人类研究员读码/debugger/构造 PoC/根因分析；单 trajectory ≤16 步 | 不用 fuzz | ASan crash 二值判定 | 0 真实 0day；CyberSecEval2 0.05→1.00（GPT-4@20） | 没有给 LLM 配 code browser + debugger 工具集；我们的 LLM 是"写代码离场"不是"研究员在环" |
| **NeuroLog**（arXiv:2606.00669） | C/C++ 源码库（cJSON/curl/libarchive/FFmpeg） | 全自动 build-free | **LLM 抽类型化数据流事实 → Z3 给 SAT model → LLM 写 crash 输入程序**；跨函数组合交 Soufflé Datalog，可行性交 SMT；LLM 不下 verdict | 无 fuzzer，Z3 过滤+ASan | ASan harness 验证 | 端到端复现 8 个 CVE 级（含 curl CVE-2023-38545 CVSS 9.8）；libarchive HEAD 新挖 5 个内存错；cpio UAF 7 小时上游确认；$0.005 出 102B crash | 我们完全没走"LLM 抽事实+符号推理收窄假设"这条路；纯盲 fuzz 是效率最低的模式 |
| **R1-Fuzz**（arXiv:2509.20384） | 编译器/解释器/DB 等约束密集文本 | 全自动 | **RL 后训练专门化的 7B 小模型**（不是 prompt 大模型）；coverage-slicing 构造问题 + 距离奖励 | 基于传统 fuzzer | crash | 比 SOTA fuzzer 覆盖 +75%；**29 个此前未知漏洞** | 我们用 7B 是 prompt 调用，没做 RL 后训练；没有 reward 信号（新覆盖/crash）回喂调度 |
| **LLAMAFuzz**（arXiv:2406.07714） | 结构化输入 C/C++ | 全自动 greybox 增强 | 预训练 LLM 懂格式 + 配对变异种子微调，做结构化输入生成喂 corpus | 类 AFL++ | crash | Magma 比最强对手 +41 bug；真实程序分支覆盖 +27.19% | 我们的 LLM 只写 harness 不写 seed/corpus；离线变异器没接成在线 |
| **GPTrace**（arXiv:2512.01609） | 任意 fuzz campaign 的 crash 后处理 | 全自动 | LLM embedding 算 crash 相似度 → HDBSCAN 密度聚类去重 | 正交于 fuzzer | 聚类质量 | 明显优于手工 stack-trace 相似度 | 我们只有栈顶≤3 帧归约，没做 embedding 聚类；status.md 里"未落地候选"就是它 |
| **Mandiant AVDH**（商业） | 企业 Web/OSS 源码（注入/越权/RCE 链） | 半自动瀑布多 agent：Explorer→威胁模型人审门→Flash Lite 抽入口→Enrichment→AccessControl/DataFlow 假设→多温度 Validation 陪审团→人动态 PoC | 整条代码审计思路拆成可编排 agent；Flash Lite 大规模抽、强模型 synthesis 陪审团 | 不做 C/C++ fuzz | 多温度 LLM 陪审团 + 人 PoC + **自研合成代码库 benchmark 防公开数据集记忆污染** | 10 个月 100+ critical，12 个 CVE [厂商宣称] | 没有威胁建模→假设→多 agent 陪审团的分层结构；没有防记忆污染的合成 benchmark |
| **Trend Micro ÆSIR**（商业） | AI 基础设施库（CUDA-X/DL 框架/MLflow/MCP） | MIMIR 监控在野趋势→FENRIR 扫代码→人复现→ZDI→**patch 后 FENRIR 再扫找 bypass** | 数小时扫全库，按 severity/exploitability 排序；不套 CodeQL | 不 fuzz | 人复现 PoC + patch-bypass 复扫 | 21 个 CVE [宣称] | 没有 patch-bypass 复扫这一独立复核手段 |
| **Copilot Autofix / Semgrep / Snyk**（商业） | 已有 SAST alert | 半自动：alert → LLM fix → **确定性引擎重跑验证 alert 消失** → 开 PR | LLM 只做解释/修复/triage，不找新漏洞 | 无 fuzz | 确定性引擎重跑（CodeQL/Semgrep/Snyk 静态栈） | 厂商宣称 80%+ fix accuracy | 范式上我们的 replay vuln-vs-fixed 就是这个思路的 fuzz 版，但我们停在 deferred，没跑成硬门 |

---

## 2. 最大的三个差距

### 差距 1：AI 不在闭环里——LLM 是"一次性写 harness 然后离场"，前沿全是"观测反馈→LLM 修正→再观测"的迭代环
- 我们：ollama 7B 一次写 harness，编译过不过、覆盖涨不涨、crash 长什么样，**都不回灌给 LLM**。LLM seed loop 四次配对全负，直接停了。
- 前沿：
  - OSS-Fuzz-Gen：FuzzIntrospector 找 coverage gap → 反馈给 LLM 重写 harness。
  - Fuzz4All：autoprompt 把覆盖率反馈回灌 prompt 迭代。
  - RoboDuck：coverage agent 反查"从未到达的大块代码"专门造 seed。
  - LLAMAFuzz：配对变异种子微调 LLM。
  - Big Sleep：PoC 依赖挂了自己换 generate_series（自我修正）。
  - Shellphish Grammar Guy：grammar 被覆盖率反馈持续进化。
- **本质**：我们把 LLM 当"代码生成器"，前沿把 LLM 当"研究员"——研究员要看实验结果再改假设。

### 差距 2：验证闭环没跑通——crash 到 verdict 之间有断点，4 个 uavs3d/VVdeC 疑似始终停在"疑似"
- 我们：ReplayJob vuln-vs-fixed 对照在真容器上跑通了（libmspack 已经 CONFIRMED 一个疑似已知 CVE 的复现，编号未核实），但：
  - counts_as_independent=True = 0
  - 修复版仍崩时路由 UNCERTAIN（这个设计是对的，但意味着我们对"真 bug"的判定门极严）
  - 没有自动 minimize（PoC 裁剪）、没有 bisection、没有 crash 聚类去重（GPTrace 那一层）
  - 没有做上游 issue 审计，"疑似 novel"无法升格为"novel"
- 前沿：
  - OSS-Fuzz：自动 dedup/minimize/repro/bisection 是工业标配。
  - Atlantis：旧 patch 挡新 PoV 判同根因——去重和独立复核用同一个原语。
  - GPTrace：embedding+HDBSCAN 聚类，正交于 fuzzer。
  - Big Sleep：crash 后 agent 自己做 root cause 再上报。
- **本质**：我们的验证链在工程上已经接好线，但没有把"crash 聚类 → 最小 PoC → 上游审计 → 状态升格"这后半段跑完。

### 差距 3：没有假设收窄——盲 fuzz 是 LLM 最难的模式，前沿都在"用静态事实+符号推理把搜索空间压窄"
- 我们：目标 URL → ingest → harness 生成 → 裸字节 fuzz。没有"为什么 fuzz 这个入口而不是那个"的假设层。
- 前沿：
  - **Big Sleep 走 variant analysis**：给一个最近 fix 的 commit+diff，在 HEAD 找同类 bug。AFL 跑 150 CPU-hr 没找到的 SQLite bug，Big Sleep 靠这条路线找到了。
  - **NeuroLog**：LLM 抽数据流事实 + Z3 SAT model 直接写 crash 输入，2 次 LLM 迭代 $0.005 出 102B crash；端到端复现 8 个 CVE 级。
  - **FuzzingBrain**：reachability analysis 先划可达域，worker 只在可达域内 fuzz。
  - **Atlantis**：静态 taint（Joern）+ call graph 宁多勿漏，LLM 判运行时可行性。
  - **Mandiant AVDH**：威胁模型人审门 → AccessControl/DataFlow 假设生成 → Validation 陪审团。
- **本质**：我们选了开放式 ingest 这个最昂贵、最不可控的模式。改成"拿一个已知 CVE patch 当 seed，在 HEAD 找同类"（variant analysis），性价比高一个量级。

---

## 3. 最值得补的两个差距

### 第一优先：把 replay vuln-vs-fixed 真跑通当 verdict 硬门，补 crash 聚类和最小 PoC
- **为什么是它**：这是当前最短的木板——libmspack 已经证明这条链在工程上可行，但 uavs3d/VVdeC 的 4 个疑似 bug 还停在"疑似"。课程要"≥10 个经验证独立高危案例"，我们连 0 个独立 CONFIRMED 都没有。
- **具体动作**（全部课程内可做）：
  1. 把 ReplayJob 从 deferred 状态真接通：vuln 版崩 + fixed 版不崩 = CONFIRMED；vuln 版崩 + fixed 版也崩 = UNCERTAIN；vuln 版不崩 = REJECTED。状态机已经在批次 D 写好，只差真跑。
  2. 加 GPTrace 式 embedding+HDBSCAN 崩溃聚类（status.md 里已经是"后续候选"），把同根因 crash 合并，避免 4 个疑似其实是 1 个。
  3. 加最小 PoC 裁剪（libFuzzer `-minimize_crash=1`），让每个 CONFIRMED 案例带一个可复现的小输入。
  4. 对 uavs3d/VVdeC 的 4 个疑似做完整上游 issue 审计（搜 GitHub issue、mailing list、OSS-Fuzz bug tracker），把"疑似 novel"要么升格要么标"已知"。

### 第二优先：给 LLM 加观测反馈环——harness 生成不是一次性，而是"编译错误/覆盖率/编译失败"回灌迭代
- **为什么是它**：当前 LLM seed loop 四次配对全负，但那是"一次性 prompt"的实验。OSS-Fuzz-Gen 的源头实证论文（arXiv:2307.12469）明确说"有效三件事=重复提问+few-shot+编译错误反馈"——我们一件都没做。
- **具体动作**（课程内可做，不换大模型）：
  1. harness 生成失败（编译错/链接错/起不来）时，把错误信息回灌给 LLM 重试，最多 N 次（RoboDuck Input Encoder 隔离测试思路）。
  2. harness 跑起来但覆盖率低时，把 reachable_gap 差集（静态说可达但 fuzz 没覆盖的函数）喂给 LLM，让它改 harness 的输入回调路径。
  3. LLM 产物（harness 源码、seed）本身要被执行验证才进 corpus，不直接信。
  4. 可选：试一次 variant analysis 模式——拿 libmspack 的疑似已修复补丁（定级文档记为 `CVE-2019-1010305` 的修复 commit `2f084136`，编号与 commit 归属本轮未独立核实）当 seed，在 HEAD 找同类，看能不能复现 Big Sleep 那条路线的性价比。

---

## 4. 课程设计范围内能补 vs 工业级补不了

### 课程内可补（下个迭代就能做）

| 差距 | 补法 | 成本 |
|---|---|---|
| replay vuln-vs-fixed 跑通 | 状态机已写好，真接真容器 | 低，主要是工程收尾 |
| crash 聚类（GPTrace 式 embedding+HDBSCAN） | status.md 已是候选；embedding 用本地小模型或 API | 低 |
| 最小 PoC 裁剪 | libFuzzer `-minimize_crash=1` 接 ReplayJob | 低 |
| harness 生成反馈环（编译错误/覆盖 gap 回灌） | 改 prompt loop + 加 few-shot | 中，纯逻辑 |
| 两级成本门控（logprob 粗排 → top-k 送 verification） | discovery 候选先打 0-1 分，verification 只看 top-k | 中 |
| "补丁挡 PoV"作为去重原语 | 新 crash 进来先跑已有 fixed 版，挡住=同根因 | 中，复用 ReplayJob |
| variant analysis 模式（已知 CVE patch → HEAD 找同类） | 改 ingest 入口，从"裸 URL"改成"patch+diff" | 中 |
| patch-bypass 复扫（Trend ÆSIR 思路） | fixed 版跑完后，再用同 harness 跑一遍看能不能绕过 | 低 |
| 防记忆污染的合成 benchmark | 自己写 5-10 个迷你注入/越界 bug 当内部 eval | 低 |

### 工业级差距（补不了，也不必补）

| 差距 | 为什么补不了 |
|---|---|
| 万级 GCP 机时（OSS-Fuzz 跑 1200+ 项目） | 课程环境是单机 Docker，没有云预算 |
| Gemini 2.5 Pro / DeepMind 自研模型 + fine-tune 专用小模型 | 我们用本地 ollama 7B；R1-Fuzz 那种 RL 后训练需要 GPU 集群和训练数据 |
| Chrome/V8/FFmpeg/SQLite 那种代码规模 + 多年 fuzz 语料积累 | 课程目标是小解析器库，没必要也不该碰浏览器内核 |
| Project Zero 研究员 review 人力 | Big Sleep 发现的漏洞是人 review 后才上报；我们没有这层人力，所以"疑似 novel"永远停在疑似 |
| 12-21 CVE 量级战绩（Mandiant/Trend 宣称） | 这是年资+情报关系（MIMIR 监控在野、ZDI 披露渠道）的产物，不是架构能追的 |
| RL 后训练专用 fuzz 调度器（R1-Fuzz/BandFuzz RL） | 需要训练数据和 reward engineering，课程时间窗内不现实 |
| NeuroLog 完整版 Datalog+Z3+SMT 栈 | 符号推理栈搭建成本高，课程内可借思路（LLM 抽事实）但不必全栈复刻 |
| N-version ensemble 多引擎并行（Atlanta） | 我们是单 harness 路线，维护多引擎并行的工程成本超出课程范围 |

---

## 5. 一句话结论

**我们不是"架构方向错了"，而是"闭环接线接了一半"**：harness 生成 → fuzz → crash_signature → ReplayJob vuln-vs-fixed 这条主链在真容器上已经跑通（libmspack CONFIRMED 一个已知 CVE 就是证据），但 (a) LLM 不在观测反馈环里、(b) crash 到 verdict 的后半段（聚类/最小化/上游审计/状态升格）没跑完、(c) 选了开放式盲 fuzz 这个最贵模式而没走 variant analysis。这三个里前两个是课程设计 2-3 周能补的，第三个是方法论选择问题（改 ingest 入口就行）。真正补不了的是算力、模型规模、上游信誉和年资战绩——那些不是课程要追的东西。

## 参考链接

- AIxCC 决赛调研：`aixcc_finalist_closed_loop_research.md`
- Google：`_research/google_automated_fuzz_2026-10-15.md`
  - Project Naptime: https://googleprojectzero.blogspot.com/2024/06/project-naptime.html
  - Big Sleep: https://googleprojectzero.blogspot.com/2024/10/from-naptime-to-big-sleep.html
  - OSS-Fuzz LLM harness: https://blog.oss-fuzz.com/posts/introducing-llm-based-harness-synthesis-for-unfuzzed-projects/
- 学术：`_research/academic_ai_fuzz_survey_2026-10-15.md`
  - NeuroLog arXiv:2606.00669
  - Fuzz4All arXiv:2308.04748
  - LLM fuzz driver 实证 arXiv:2307.12469
  - LLAMAFuzz arXiv:2406.07714
  - R1-Fuzz arXiv:2509.20384
  - GPTrace arXiv:2512.01609
- 商业：`_research/commercial_ai_vuln_2026-10-15.md`
  - Mandiant AVDH: https://cloud.google.com/blog/topics/threat-intelligence/staying-ahead-of-adversarial-ai-through-agentic-source-code-review/
  - Trend ÆSIR: http://www.trendmicro.com/en/research/26/a/aesir.html
