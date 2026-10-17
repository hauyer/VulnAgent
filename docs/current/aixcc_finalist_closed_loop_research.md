# AIxCC 2024-2025 决赛队开源"自动化漏洞挖掘闭环"调研

调研日期：2026-10-15。范围：DARPA AIxCC 半决赛（2024）→ 决赛（2025-08-08/09, DEF CON 33）7 个决赛队的 CRS（Cyber Reasoning System）开源仓库。官方索引：<https://archive.aicyberchallenge.com/>。决赛排名（OpenSSF / Samsung / ToB 多方核对）：1. Team Atlanta（Atlantis，$4M，393 分，43 vulns / 31 patched）；2. Trail of Bits（Buttercup，$3M，219 分，28/19）；3. Theori（RoboDuck，$1.5M）；4. FuzzingBrain；7. Lacrosse（9.59 分，1/70 vulns）。

评分口径（影响各队闭环设计）：SARIF 评估 1 分 / PoV 2 分 / Patch 6 分；分数随挑战过期从 100% 衰减到 50%；重复或错误 patch 会扣 accuracy multiplier。这解释了为什么保守队（ToB/Shellphish/Atlanta）"无 PoV 不 patch"，而 Theori 敢 2:1 投机 patch。

---

## 1. Team Atlanta — Atlantis

- **URL**：主站 <https://team-atlanta.github.io/>；技术报告 <https://gts3.org/assets/papers/2025/kim:atlantis.pdf>；代码不在单一仓库，而是拆成 ~40 个微仓挂在 GitHub `Team-Atlanta/` org 下（经 OSS-CRS registry <https://oss-crs.openssf.org/registry> 索引），例如 `atlantis-c-bullseye`、`atlantis-java`、`atlantis-multilang-wo-concolic`、`crs-patch-ensemble`、`crs-vincent`、`crs-prism`、`crs-multi-retrieval`、`crs-atlantis-triage`、`crs-clusterfuzz-triage`。
- **License / 活跃度**：组件仓库按 OSS-CRS 框架发布（多为 Apache/MIT 系）；2025-08 决赛后持续向 OSS-CRS 注册移植，是 7 队里组件化最彻底的。
- **闭环模式**：
  1. **N-version ensemble（核心哲学）**：不做单一 CRS，而是并行跑多个正交引擎——Atlantis-C（重编译插桩找内存错）、Atlantis-Java（Jazzer + sinkpoint fuzz）、Atlantis-Multilang（轻量无插桩）、独立 patching 子系统、独立 SARIF 子系统。引擎间最小共享，一个崩了其他继续。
  2. **Reachability Analysis Module 专门对上"静态可达"和"动态覆盖"**：C 侧 CodeQL 前向分析 28/31=90%，SVF Andersen 指针分析 23/31=74%；Java 侧纯 CodeQL 只有 20/57=35%（虚分派/类加载），加 SootUp CHA 升到 44/57=77%，再加 CodeQL 边到 45/57=79%。**结论：单靠任何一种 call graph 都不够，必须 ensemble。**
  3. **Path Finder 故意宁多勿漏**：静态 taint（Joern，call depth ≤4，深了 OOM）+ call graph（scalable 但假阳多）；找到 path 后只取 shortest path 喂给 LLM（prompt 长度限制），并明确承认 shortest path 可能触发不了 bug，靠 LLM 判 call graph 边的运行时可行性。
  4. **Runtime Rescheduling**：跑 2 小时或静态分析结果稳定后，一次性把节点从低优先级 harness 重排到高优先级 harness（如 diff 相关 sinkpoint）；Redis 周期同步 sinkpoint metadata（sink 状态、beep seed、利用尝试），避免多节点重复挖同一 bug。
  5. **Patch 去重用"补丁挡 PoV"而非 stack hash**：CP-MANAGER 去重不完整，main node 收到新 PoV 后先拿历史 patch 试挡——旧 patch 能 block 新 PoV 就判同根因，不重复造 patch。选第一个 valid patch 就提交（不等所有 agent 返回，吃时间衰减分）。
  6. **CRETE 框架统一 patching agent**：Environment Pool（预编译二进制复用，ccache/非 ccache 两种）、Cache Everywhere（crash reproduce、patch validation 这种确定性结果全缓存）、Fault Localizer、Code Retriever（tree-sitter + ctags）。特殊 crash log 处理：Java stack overflow 去重复帧；Java timeout 没栈，用 jstack 周期采 30 次栈找无限循环。
  7. **LLM 三档介入**：Augmented（生成 seed、函数级 dictionary 喂 fuzzer）/ Opinionated（Harness Reverser 猜文件格式和协议，当 hint 不当真理）/ Driven（MLLA agent 读 repo 自治造 blob）。唯一一家 fine-tune Llama2-7B 专门做 C 漏洞分析。
- **对 VulnAgent 可借鉴的机制**：
  - **"补丁挡 PoV"作为去重和独立复核的原语**：新候选 PoV 进来，先用已有 patch/已有修复版跑一遍，能挡住就是同根因——这正好对应 AGENTS.md 第 9 节"独立复核由独立路径重复运行 + 同输入修复版对照"。比 stack-hash 分桶更接近语义根因。
  - **Reachability ensemble 量化表**（CodeQL 90% / SVF 74% / 加 CHA 77%）直接证明"单 call graph 不可信"，我们做静态可达性标注时必须多源融合并保留每源置信度，不能一个工具说了算。
- **证据分级**：技术报告完整公开（gts3.org PDF，含消融表），代码组件经 OSS-CRS 注册可单独跑；但**没有一键起整套 Atlantis 的单仓**，要自己按 registry 拼。属"已验证组件可跑 + 系统级需自行组装"。

---

## 2. Trail of Bits — Buttercup（第二名）

- **URL**：<https://github.com/trailofbits/buttercup>；博客 <https://blog.trailofbits.com/2025/08/08/buttercup-is-now-open-source/>。
- **License / 活跃度**：AGPL-3.0；1.7k star / 189 fork / 902 commits；2025-08 开源后持续维护，有独立 standalone laptop 版本 + ASC/AFC 比赛版本分支。
- **闭环模式**：
  1. **入口即 OSS-Fuzz 兼容仓**：任务=一个 OSS-Fuzz 兼容源码仓；自动 build（带/不带各 sanitizer），起 AI-augmented mutational fuzzing（libFuzzer/Jazzer on OSS-Fuzz/Clusterfuzz）。
  2. **Program Model 是"上下文层"不是"漏洞报告层"**：用 tree-sitter + CodeQuery 建可查询程序模型，给 fuzzer 和 patcher 喂上下文（call graph、依赖、漏洞位置）。**静态分析不直接输出 CONFIRMED 漏洞**，而是产出 "Supplemental Analysis / Prioritized Vulnerabilities (PoUs, PoVs, BIC, context)"——这跟我们 AGENTS.md 第 4 节"analyzers 发现线索不确认漏洞"几乎同构。
  3. **PoV = sanitizer/timeout/crash 触发的 input**：orchestrator 统一 deduplicate PoV，unique crash 送 patch 系统。
  4. **7-agent patcher**：多 agent 迭代生成-测试-精炼 patch，验收条件两条——(a) 挡住 PoV 及其 duplicates；(b) 不破坏其他功能。
  5. **可观测性是一等公民**：SigNoz 分布式 trace/metrics + LangFuse 记 LLM 成本；内置 LLM budget 硬上限；K8s pod 命名直接暴露职责（`buttercup-pov-reproducer`、`buttercup-merge-bot`、`buttercup-coverage-bot`、`buttercup-task-downloader`、`buttercup-scheduler`、`buttercup-scratch-cleaner`）。
  6. **保守策略**：无 PoV 不提交 patch（决赛主动关掉非 PoV patching 避免 accuracy 扣分）。
- **对 VulnAgent 可借鉴的机制**：
  - **Program Model 与 Discovery 解耦**：tree-sitter/CodeQuery 建的程序模型只做"上下文供给"，不直接写候选状态。我们的 `analyzers/` 也应该产出可查询的程序模型（call graph、数据流、依赖），由 orchestrator 在需要时查，而不是 analyzer 直接吐 `VulnerabilityCandidate`。
  - **Pod 命名即职责图 + budget 硬上限**：每个 pod 名字直接对应一个闭环阶段（reproducer/merge/coverage/cleaner），LLM 花费有全局 budget。对应我们 `agent_runtime/` 的有界路由——每个 agent 职责单一、预算有界、可观测。
- **证据分级**：**已验证可跑**。README 有 `make setup-local` / `make deploy` / `make send-libpng-task`，官方宣称 10 分钟内找到并 patch 示例 libpng 漏洞；laptop 8C/16GB 可跑。

---

## 3. Theori — RoboDuck（第三名）

- **URL**：<https://github.com/theori-io/aixcc-afc-archive>；架构图 <https://github.com/theori-io/aixcc-afc-archive/blob/main/docs/crs-architecture.md>；博客 <https://theori.io/blog/aixcc-and-roboduck-63447>。
- **License / 活跃度**：AGPL-3.0；275 star / 68 fork；**archived，仅 4 commits**，README 明确写"不维护、历史归档、依赖 permissioned Docker image、一次跑能烧 $1000+/小时"。
- **闭环模式**：
  1. **LLM-first，不用符号执行**：Infer（fbinfer，假阳率 ~99.9%）+ 两种 LLM 静态分析（single-function / large-chunk）+ libFuzzer fuzzing。
  2. **两阶段假阳过滤，成本分层**：(a) Vuln Scoring = 单次 LLM 分类 likely/unlikely，**不用 token 输出而用 logprob**，多次采样克服 MoE 调度不确定性，输出 0-1 分，$0.001/report；(b) Vuln Agent = 有 source-browsing 工具的 agent，判有效性+补信息，$0.50/report。**只把 top 20% 或预算上限送进 agent**。
  3. **崩溃 triage 三级桶**：stack hash 分桶 → 按已有 patch 分桶 → LLM agent 写自然语言 bug report 并 match 已有漏洞。
  4. **Coverage-guided seed agent（用户特别问的"不可达代码空转"）**：用 coverage 数据找"从未到达的大块代码"，专门造 input 打过去；即使 corpus 饱和仍能产新覆盖 seed。agent 造的 POV input 也回喂 fuzzer 当 seed。
  5. **Input Encoder 模式**：LLM 写 Python 编码器函数（参数→binary blob），**隔离测试**——注入 test string + breakpoint 验证值确实到了正确变量，编码器缓存复用。POV Producer **不直接看源码**，通过 "source questions" agent 间接问；有 debug agent。
  6. **三模型并行 POV**：Claude Sonnet 3.5 + Claude 4 + OpenAI o3 并行跑，一个成功立即 kill siblings（降 latency 吃时间分）。Patch 与 POV 并行生成（不是串行）。
  7. **Patch diff 用 sequence alignment 定位**，纠小歧义；POV/crash 关联 patch 后自动重跑验证，失败则把失败 case 塞回 patching 重启。
  8. **Orchestration**：单 async Python 进程管数千并发 worker；job scheduling 限流 LLM API 和 Docker；source browsing 全走专用工具（TreeSitter/GTags/Joern/clang-ast），**不给 agent arbitrary shell**；固定分配远端 Docker host（不用 K8s），tarfile 传数据。
  9. **Agent Log Viewer**：agent tree、每轮对话、tool call、耗时、$成本；可 jsonpickle 序列化任意时刻 agent 状态回放。
- **对 VulnAgent 可借鉴的机制**：
  - **logprob 排序 + top-k 送贵 agent 的成本分层**：便宜的单次 LLM 调用（$0.001）用 logprob 打 0-1 分，只有高分才送有工具的贵 agent（$0.5）。这正好是我们"候选→独立复核"的两级门控雏形：discovery 产出粗排序，verification 只看 top-k，避免复核层被洪水淹。
  - **Input Encoder 隔离测试 + 缓存**：LLM 造的输入生成代码本身要被单元测试（断点验证参数落到正确变量），通过才缓存复用。对应我们"证据驱动"——LLM 产物不是信念，是要被执行验证的 artifact。
  - **不给 agent arbitrary shell，source browsing 走专用工具**：对应 AGENTS.md 第 10/11 节运行边界。
- **证据分级**：**代码快照已开源但不可直接复跑**（archived、依赖私有 Docker image、烧钱警告）；机制以博客 + 架构图为准，属"博客/架构图宣称 + 代码可审但跑不起来"。

---

## 4. FuzzingBrain（o2lab / Texas A&M，第四名）

- **URL**：<https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain>（原 org `o2lab` 改名 `fuzzingbrain`）；论文 arXiv:2509.07225；DEF CON talk <https://o2lab.github.io/p/defcon-aixcc-talk.pdf>。
- **License / 活跃度**：Apache-2.0；144 star / 38 fork / 456 commits；有 `examples/aixcc/` 真实 task 文件、`v1-final` tag 保留比赛版、postgreSQL+Redis docker-compose。
- **闭环模式**：
  1. **入口分区**：build docker → build 所有 fuzzer（每 harness × 3 sanitizer: address/memory/undefined）→ 静态分析服务（C: bear + SVF 建 LLVM IR callgraph；Java: CodeQL）→ 输出"Reachable functions + Call Paths（entrance→func）"，**reduce loops/repeated functions**。每个 worker 只盯着一个 fuzzer 的 reachable functions。
  2. **SP（Suspicious-Point）reasoning brain**：~10 个 POV strategy + ~10 个 Patch strategy + XPatch（无 PoV 直接 patch）。每个 strategy：LLM（Claude Sonnet/Opus、GPT-o3、Gemini 2.5）看 reachable functions + function metadata，**生成 Python 代码写 input blob → 执行测 fuzzer → 出 crash blob**。
  3. **XPatch 模式**：LLM 扫所有 reachable functions，按常见 CWE 排 top 5 可疑函数（带 confidence），高置信直接生成 patch → fuzz 60s 验证 → git diff。
  4. **Submission Service 统一去重**：所有 strategy 的 POV/Patch 先送 submission service，按 Signature + Crash Type + Call Trace 去重，再交 Competition API。
  5. **规模即可靠性**：~100 VM（每台 32-192 核），每 VM 100-10K 线程并行；~90% CRS 代码由 Cursor 生成（50KLOC Go + 50KLOC Python）。
  6. **踩坑记录（公开）**：多 strategy 并行在同一文件夹写同名 blob，成功 blob 被失败 blob 覆盖 → 假阳性 POV 提交；长上下文对话 LLM 幻觉率上升；LLM patch 常过 PoV 但挂功能测试，且 diff 行号/chunk metadata 格式错误。
- **对 VulnAgent 可借鉴的机制**：
  - **Reachable functions + Call Paths 作为 fuzzer/agent 的硬边界**：不 fuzz 不可达函数，不把整个 repo 塞给 LLM。对应我们"避免在不可达代码上空转"——静态分析先划可达域，后续所有 agent 只在可达域内行动。
  - **Submission Service 作为唯一写入点 + 去重签名**：所有 strategy 的产物先过统一去重服务再外发，discovery agent 不直写外部。对应 AGENTS.md 第 7 节"Verification 是 CONFIRMED/REJECTED 唯一写入者"。
- **证据分级**：**已验证可跑**（Apache-2.0、setup.sh、examples、postgreSQL+Redis、pytest、arXiv 论文）；作者自曝 race condition 教训，工程诚实度高。

---

## 5. Shellphish — Artiphishell

- **URL**：<https://github.com/shellphish/artiphishell>；主页 <https://shellphish.net/aixcc/>；学术版 <https://escholarship.org/content/qt60m9h8hb/qt60m9h8hb.pdf>。
- **License / 活跃度**：MIT；144 star / 34 fork / 仅 6 commits（快照）；README 全是 Tailscale + Azure Terraform + Helm 部署，private wiki 和 CI 链接已失效。OSS-CRS registry 把它拆成组件：`shellphish-oss-crs` 多分支（`crs-shellphish-aijon`、`crs-shellphish-grammar`、`crs-shellphish-discoveryguy`、`crs-shellphish-quickseed`、`crs-shellphish-c-fuzzers-aflpp` 等）。
- **闭环模式**：
  1. **多 agent 模拟完整安全团队**（来自 eScholarship 论文 + cybersecai 综述）：Grammar Guy（LLM 生成/进化 progressive grammar，按未覆盖代码路径反馈迭代，专攻 SQL/URL/二进制协议）、AIJON、DiscoveryGuy、QuickSeed 等命名 agent。
  2. **Grammar Guy 闭环**：LLM 生成 grammar → fuzz → 看未覆盖路径 → LLM 进化 grammar → 再 fuzz。消耗相当大 LLM 预算但显著提升复杂格式 bug 命中率。
  3. **保守 patch 策略**：无 PoV 不提交 patch。
- **对 VulnAgent 可借鉴的机制**：
  - **Grammar as feedback loop artifact**：grammar 不是一次性 prompt 产物，而是被覆盖率反馈持续进化的 artifact。对应我们 Evidence First——把"LLM 生成的 grammar/字典"当可版本化、可回查的证据，不是临时上下文。
- **证据分级**：**代码快照 + 论文宣称**（MIT 但 6 commits、部署依赖私有 Tailscale/CI）；机制以 ToB 访谈 + eScholarship 论文为准。

---

## 6. 42-b3yond-6ug — Bug Buster（Northwestern）

- **URL**：<https://github.com/42-b3yond-6ug/42-b3yond-6ug-crs>；CTF Radiooo 访谈 <https://ctfradi.ooo/2025/07/10/01A-42b3yond6ugs-aixcc-final-submission.html>。
- **License / 活跃度**：~11 star；规模小。
- **闭环模式**：
  1. **BandFuzz RL 调度**：强化学习做 fuzzing 资源调度——state=哪些 program/seed 出过结果，action=下一个 fuzz 哪个 target/改哪个 seed，reward=新覆盖或 crash。作者称在 fuzz 比赛里跑赢静态调度。
  2. **Super Patches**：LLM 识别多个 crash 是否同根因，生成一个 patch 同时修多个看似无关的 bug——把 accuracy penalty 反过来变成得分优势。
  3. **传统 fuzzing 为 PoV 主力 + SARIF 集成 + 多 fuzzer RL 调度**；LLM 预算极低（$1.1k，远低于 compute $38.7k）。
  4. **LLM seed generator**：专门训练的 seed 生成模型（学生写了两个月论文）。
- **对 VulnAgent 可借鉴的机制**：
  - **RL 调度器把"哪个候选值得追"变成显式 state/action/reward**：不是 orchestrator 拍脑袋，而是用新覆盖/crash 作为 reward 反馈。对应我们 experiment 决策层——可以把"下一个追哪个候选"做成有界 RL 策略，reward=新证据。
- **证据分级**：**已开源但细节少**（11 star，公开技术资料主要是访谈）；Super Patches 机制以 ToB 博客和 whexy 综述转述为准。

---

## 7. Lacrosse

- **URL**：主仓 URL 未在公开搜索中直接确认；OSS-CRS registry 有组件 `Team-Atlanta/lacrosse-seed-gen`。背景：Minneapolis 商业安全公司，"给一个近 10 年前的老 CRS 焕新"。
- **License / 活跃度**：决赛第 7 名（9.59 分，1/70 vulns，accuracy 42.86%）；拿了 "Best Telemetry" 和 "The Doctor is In"（patch 通过率 >95%）两个特别奖。
- **闭环模式**：
  1. **Optimus Zero 全局 orchestrator**：部署 300-500 个 fuzzing agent（规模同 ToB），传统 fuzzing 为主，LLM 只做高层语义推理。
  2. **Crash → Vulnerability Object**：crash 发生后 LLM 把原始地址/dump 转成结构化 JSON（bug 类型、位置），用于 triage 和 patch 规划。
  3. **LLM consensus + 置信度算法决定 patch 提交**（中间路线，不保守也不投机）。
- **对 VulnAgent 可借鉴的机制**：
  - **Vulnerability Object 结构化**：crash 不是日志，而是被 LLM 归一成结构化对象（type/location/evidence），后续 patch agent 消费这个对象而不是重新读 crash log。对应我们 `VulnerabilityCandidate` 公共契约。
- **证据分级**：**仅宣布开源 + 组件在 OSS-CRS 注册**；主仓闭环细节公开最少，成绩也垫底，参考价值有限。

---

## 横切问题：用户特别关心的三个机制

### A. 静态可达性 vs 实际覆盖率怎么对上？怎么避免在不可达代码上空转？

- **Atlantis**：Reachability Module 多源 ensemble（CodeQL+SVF / CodeQL+SootUp CHA），量化准确率；Path Finder 宁多勿漏 + LLM 判运行时可行性；Runtime Rescheduling 2 小时一次按静态分析稳定结果重排节点。
- **FuzzingBrain**：bear+SVF/CodeQL 出 Reachable functions + Call Paths，reduce loops/repeated functions，worker 只在可达域内 fuzz。
- **RoboDuck**：coverage agent 反查"从未到达的大块代码"专门造 seed——**用动态覆盖反向补静态可达性的盲区**。
- **共性结论**：没有任何队信任单一 call graph。要么多源静态 ensemble（Atlanta/FuzzingBrain），要么用动态覆盖反馈驱动 seed 生成（RoboDuck/Shellphish Grammar Guy），要么两者结合。我们做静态可达标注时，必须保留每源置信度 + 用实际覆盖回灌修正。

### B. 崩溃归因 / bisection 怎么做？

- **stack hash → patch bucket → LLM match**（RoboDuck）：三级桶，先按栈，再按已有 patch，最后 LLM 写 report 并 match。
- **补丁挡 PoV**（Atlantis）：旧 patch 能 block 新 PoV 就判同根因——这是最接近"语义根因"的去重，且直接复用独立复核的修复版对照。
- **Signature + Crash Type + Call Trace**（FuzzingBrain submission service）：统一签名去重。
- **特殊 crash 预处理**（Atlantis CRETE）：Java stack overflow 去重复帧；Java timeout 用 jstack 周期采栈找无限循环。
- **共性结论**：纯 stack hash 不够，都要叠加"已有 patch/已有修复版能否挡住"这一层——这正好是我们独立复核阶段能免费拿到的信号。

### C. 怎么判断"这个崩溃值得追"？怎么决定停止？

- **成本分层**（RoboDuck）：$0.001 logprob 粗排 → top 20% 送 $0.5 agent。
- **Orchestrator 过滤**（Atlantis）：去掉已被 fuzz 覆盖的 transition、跨 graph 重复 transition、无分支 transition；高优先级 BIT 复制多份。
- **停止条件**：budget 硬上限（FuzzingBrain `--budget-limit 20`、Buttercup LLM budget）；时间衰减分下"第一个 valid patch 就提交"（Atlantis）；多模型并行一个成功 kill siblings（RoboDuck）；2 小时静态结果稳定后 reschedule（Atlantis）。

---

## 最值得 VulnAgent 抄的 3 个机制

1. **"补丁挡 PoV"作为去重 + 独立复核的统一原语（来自 Atlantis）**。新候选 PoV 进来，先用已有 patch / 同输入修复版跑一遍：能挡住=同根因，不重复造候选；挡不住=独立路径确认是新 bug。这一个机制同时解决崩溃去重、独立复核、修复对照三件事，且完全契合 AGENTS.md 第 9 节"独立复核由独立路径重复运行 + 同输入修复版对照"。比 stack-hash 分桶更接近语义根因，也比"LLM 判断是否重复"可证。

2. **logprob 粗排 + top-k 送贵 agent 的两级成本门控（来自 RoboDuck）**。discovery 层产出的候选先用便宜的单次 LLM 调用（$0.001）打 0-1 分（用 logprob 不用 token），只有 top-k 或高分才送有工具的 verification agent（$0.5）。这正好是我们"候选→独立复核"的两级门控雏形：discovery 不写 CONFIRMED，verification 只看 top-k，避免复核层被洪水淹，同时保留预算可控。配套：LLM 产物（如 Input Encoder）本身要被执行验证（断点/单测）才缓存，不是信念。

3. **Reachability 多源 ensemble + 动态覆盖反向补盲（来自 Atlantis 量化表 + RoboDuck coverage agent）**。静态可达性不要靠一个工具：C 侧 CodeQL 90% vs SVF 74%，Java 侧纯 CodeQL 35% 加 CHA 77%——单源必然漏。我们应该 (a) 多源静态可达并保留每源置信度标注在 Evidence 上；(b) 用实际 fuzz 覆盖数据反查"静态说可达但从未执行"的函数，专门派 agent 造输入打过去，避免在不可达代码上空转、也避免漏掉静态可达但动态死代码。

---

## 参考链接

- 官方开源索引：<https://archive.aicyberchallenge.com/>
- OSS-CRS 组件 registry：<https://oss-crs.openssf.org/registry>
- Atlantis 技术报告：<https://gts3.org/assets/papers/2025/kim:atlantis.pdf>
- Buttercup 博客：<https://blog.trailofbits.com/2025/08/08/buttercup-is-now-open-source/>
- ToB 决赛对比：<https://blog.trailofbits.com/2025/08/07/aixcc-finals-tale-of-the-tape/>
- RoboDuck 博客：<https://theori.io/blog/aixcc-and-roboduck-63447>
- FuzzingBrain DEF CON talk：<https://o2lab.github.io/p/defcon-aixcc-talk.pdf>；论文 arXiv:2509.07225
- OpenSSF 决赛总结：<https://openssf.org/blog/2025/08/14/openssf-at-black-hat-usa-2025-def-con-33-aixcc-highlights-big-wins-and-the-future-of-securing-open-source/>
