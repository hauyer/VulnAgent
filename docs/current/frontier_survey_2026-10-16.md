# VulnAgent 前沿技术调研报告（2025–2026）

- 调研日期：2026-10-16
- 调研性质：只读联网调研；未修改 `src/`、`tests/` 或任何既有文档，仅新增本文件。
- 目标读者：VulnAgent 主链开发。目的是回答一个问题：**一个 libFuzzer + 自研 harness 生成 + 本地 LLM 引导的系统，怎样在真实 C/C++ 开源项目上自主挖到 0day**，每条结论必须能映射到本仓库现有模块。
- 证据边界：所有结论附可访问 URL；检索不到的论文/项目一律标注“未找到/无法核实”，不编造。仓库模块名以本次实际浏览 `src/vulnagent/` 结果为准。

---

## 0. 仓库现状速览（接入定位的锚点）

本次浏览确认的关键模块（后续表格的“接入位置”均点名这些文件）：

| 模块 | 现有职责（摘自模块 docstring） |
|---|---|
| `automation/harness_gen.py` | libFuzzer harness + build.sh 生成；本地 ollama 生成后自检查，失败降级为多入口模板，`degraded=True` |
| `automation/discovery.py` | `AutomationDiscoveryEngine` 适配层，拥有 project 准备/执行，不持 Task 生命周期 |
| `automation/target_ingest.py` | 目标/源码工作区与入口声明 |
| `automation/container_compiler.py` | 构建产物/容器编译 |
| `automation/harness_validity.py` | harness 有效性检查 |
| `fuzz/libfuzzer_adapter.py` | 封装 libFuzzer 命令行：语料同步、覆盖报告、crash 去重 |
| `fuzz/corpus.py` | `SeedGenerator`（按 sink 形态出种子）、`CorpusManager`（内容哈希去重持久化） |
| `fuzz/longhaul_checkpoint.py` | `RuntimeState`（corpus/coverage/candidates/budget/round）原子 checkpoint + 身份哈希校验恢复 |
| `fuzz/triage.py` | 原始执行结果分类为 crash 记录（UBSan 风格标签） |
| `fuzz/learned_mutator.py` | Snowplow 风格学习变异器——**docstring 明确标注为原型，且用了 Python 非确定性 hash()，无生产调用方**；权威离线路径是 `research/mutator_corpus.py` |
| `fuzz/multi_engine_scheduler.py` | 多 fuzz 引擎调度 |
| `research/grammar_seeds.py` | 纯 Python 确定性 JSON/YAML/XML 合法种子生成（A2 阶段） |
| `research/structure_mutator.py` | 结构保持 JSON mutator（参考实现，另有 C++ custom mutator 端口） |
| `research/seed_synthesis.py` | grammar 种子 + LLM 种子（经 BaseLLM，计 RunBudget），被 `AutomationDiscoveryEngine` 在首轮 episode 前消费 |
| `research/lifecycle_sequence.py` | create→mutate→read→release→use-after 的 UAF/double-free 操作序列计划 |
| `research/energy_scheduler.py` | 跨 fuzz face 的时间预算分配，权重 = `uncovered_sink_count * complexity_score`，停滞惩罚/高产奖励 |
| `research/coverage_feedback.py` / `coverage_gap_analyzer.py` / `coverage_gaps.py` / `corpus_accumulator.py` | 覆盖反馈、缺口分析、语料累积 |
| `research/mutator_corpus.py` | 权威离线变异回合（`mutate(bytes)`、SHA-256 语料身份、多准则保留） |
| `research/reflexion_loop.py` | 反思回路 |
| `research/attack_surface.py` | 攻击面分析 |
| `research/harness_synth.py` / `harness_entries.py` / `multi_target.py` | harness 合成、入口枚举、多目标 |
| `verification/crash_signature.py` | ClusterFuzz 风格归一化根因签名 `fault_kind | top-N business frames` |
| `verification/patch_generator.py` / `patch_regression.py` / `llm_judge.py` | 补丁生成、补丁回归、LLM 评审 |
| `llm/` | `BaseLLM`/Provider/配置 |

---

## 1. 调研对象一：DARPA AIxCC 决赛队伍

决赛 7 队 CRS 已全部开源，官方归档：https://archive.aicyberchallenge.com/ 。

> **重要勘误**：用户清单中的“mechaphish”在 AIxCC 决赛名单中不存在。Shellphish 的 AIxCC CRS 名为 **ARTIPHISHELL**，其历史 CGC（2016）系统名为 **Mechanical Phish**。本报告按 ARTIPHISHELL 调研。完整 7 队：Atlantis（Team Atlanta）、ARTIPHISHELL（Shellphish）、RoboDuck（Theori）、Buttercup（Trail of Bits）、Fuzzing Brain（o2lab 等）、Bug Buster（42-b3yond-6ug）、Lacrosse。
> 综合分析见 SoK: *DARPA's AI Cyber Challenge (AIxCC): Competition Design, Architectures, and Lessons Learned*, arXiv:2602.07666（2026）。https://arxiv.org/html/2602.07666v3

### 1.1 Team Atlanta — Atlantis 技术报告（第一名）

技术报告全文：https://team-atlanta.github.io/papers/TR-Team-Atlanta.pdf （2025）

关键机制：

- **UNIAFL + FUZZDB**：fuzz 引擎与“fuzz 数据库”分离。FUZZDB 统一持久化 corpus、POV、edge coverage、line coverage、bug candidates——这正是“跑了 N 天后所有中间产物不丢、可回灌”的工程结构。
- **Harness Reverser / Testlang**：LLM 从已有 harness 与代码库自动反推输入格式，产出结构化 Testlang 描述；五阶段闭环 *Prepare Prompt → Build Context Messages → Invoke LLM → Check Testlang → Update Context*。已知格式直接挂现成 custom generator；难建模的（有状态协议、嵌套压缩、校验和）由 LLM 合成 Python generator 封装语义并暴露为 Testlang 节点。迭代中把**运行时覆盖与 crash 日志反馈**回喂给 LLM，并让 LLM 自己挑选要分析的代码段（LLM-opinionated 分析）。
- **BGA（Blob Generation Agent）三函数契约**：
  - `create_payload() -> bytes`：深度迭代单 payload（BlobGen）；
  - `generate(rnd: random.Random) -> bytes`：广度概率产流（Generator）；
  - `mutate(rnd, seed: bytes) -> bytes`：针对单个函数转换做手术式修改（Mutator）。
  - 经 SCRIPT EXECUTOR 持续产流，**命中新路径的产物自动回流为种子**。Orchestrator 会过滤：已覆盖的转换、重复转换、无条件分支转换；高危 BIT 复制放大；历史 crash 回灌避免重复挖掘。
- **DEEP GENERATOR**：LLM 持续生成 Python “fuzzer scripts”产 testcase，经 ZeroMQ 喂给 fuzzer；self-evolving agent 用 coverage/error-rate 指标评估脚本质量，再让 LLM 提出改进策略。
- **PRISM 补丁多智能体**：Analysis / Patch / Evaluation 三个团队由 Supervisor 按确定性工作流迭代，Evaluation 团队负责跑 POV 与内部测试套件、过滤噪声日志。
- Team Atlanta 赛后论文博客：*More CPUs Won't Find More Bugs: Insights from Combining LLM Agents and Jazzer*（Gondar，IEEE S&P '26）https://team-atlanta.github.io/tags/llm/ —— 结论：单纯堆 CPU/worker 边际收益递减，LLM agent 与覆盖引导 fuzz 结合才是赢点。

### 1.2 Fuzzing Brain（o2lab，决赛发现 28 个漏洞含 6 个 0day）

论文：*All You Need Is A Fuzzing Brain: An LLM-Powered System for Automated Vulnerability Detection and Patching*, arXiv:2509.07225（2025）。https://arxiv.org/html/2509.07225v1

关键机制：

- **共享语料目录**：传统 libFuzzer 与 23 个 LLM 策略跑在同一文件系统；LLM 产出的不触发 crash 的输入也落盘，作为 libFuzzer 的近有效种子。**语料清理不用 libFuzzer 内置 minimize，而按文件年龄——删除超过 10 分钟的输入**——轻量策略防语料膨胀。
- **覆盖反馈切片**：C/C++ 侧用 coverage 插桩编译，对 LLM 生成的 `x.bin` 跑出 `coverage.profdata` → llvm-profdata → LCOV，提取**已执行函数与分支及其 ±3 行源码上下文**喂回下一轮 LLM prompt。
- **迭代反馈模板**：“Fuzzer output: {截断200字}；该用例未触发漏洞。请分析输出并重试：(1) 换格式/取值；(2) 边界；(3) 聚焦 commit 修改的函数；(4) 分步推理。”
- **CWE 分类 prompt**：按 10 类 C/C++ 内存弱点（OOB read/write、UAF、int overflow、null deref、div0、fmt string…）分别给生成 prompt。
- **Modified-function context**：commit diff 涉及的全部函数源码注入 prompt，单函数 ≤2000 行。
- **XPatch（无 POV 补丁）**：让 LLM 给 fuzzer 可达函数按 rubric 打 1–10 分，只留 ≥7 的 top-k（默认 5）做补丁；打补丁后**跑 60 秒 libFuzzer，不产生新 crash 才算补丁有效**。
- **Canonical signature bundle**：以首个 POV 的签名为 canonical，patch 带 `pov_signature`，SARIF/POV/patch 三角关联打包。
- **多模型 fallback**：Anthropic→Google→OpenAI 优先级链逐个降级；自研 routing 框架（现成方案在竞赛负载下不可靠）。
- 自承遗憾：**只用了 libFuzzer，没接 AFL++/honggfuzz**，引擎多样性不足。

### 1.3 ARTIPHISHELL（Shellphish）

- 赛后复盘：https://support.shellphish.net/blog/2025/08/22/shellphish-x-aixcc-pm/ （2025-08）
- 特色组件 **Grammar Guy**：LLM 生成输入格式语法规则并持续进化，用于驱动格式感知生成（参见第三方综述 https://cybersecai.github.io/software/aixcc/ ）。
- 背景（CGC 时代 Mechanical Phish）：https://www.yancomm.net/papers/2018%20-%20SP%20Magazine%20-%20Mechanical%20Phish.pdf

### 1.4 Theori — RoboDuck / Branch Flipper

- *Branch Flipper: Unlocking Fuzz Blockers with Coverage-Grounded LLMs*：https://theori-io.github.io/aixcc-public/afc/Branch%20Flipper.pdf —— 用 LLM 解锁“覆盖被卡住的分支”（fuzz blocker），并讨论 OSS-Fuzz-Gen（逐函数生成 harness）与 PromptFuzz（跨多 API 交互）的局限。

---

## 2. 调研对象二：Google — OSS-Fuzz-Gen / Naptime / Big Sleep / CodeMender

### 2.1 OSS-Fuzz-Gen（Google）

- 仓库：https://github.com/google/oss-fuzz-gen
- Agent 化 build 脚本生成（2025-05 博客）：https://blog.oss-fuzz.com/posts/oss-fuzz-integrations-via-agent-based-build-generation/
  - 算法：初始 prompt → LLM 在构建容器内**自由执行命令探索环境**（解析输出、装依赖、跑 autoconf/cmake）→ LLM 产出 build.sh + empty harness → 真实构建并跑 fuzzer → **构建/运行失败输出原样回喂下一轮**，直到成功。
  - 实测：225 个 C/C++ GitHub 仓库 → 88 个成功生成有效 OSS-Fuzz build。
  - 暴露的坑（对我们直接有用）：
    1. build script 可能**绕开目标源码、只编译空 harness**（没有事后校验目标目标符号进了二进制）；
    2. build script 只够链接单个 harness，不支持循环批量编译；
    3. 失败时不知道是“硬失败（Windows-only 等）”还是 LLM 能力问题——需要一个诊断 agent。
- Harness 合成评估四指标：**可编译性 / 运行时 crash / 运行时行覆盖 / 相对人工 harness 的覆盖差**（https://github.com/google/oss-fuzz-gen ）。
- 对未集成项目的端到端合成与每周增量挑新目标（2024-05 博客）：https://blog.oss-fuzz.com/posts/introducing-llm-based-harness-synthesis-for-unfuzzed-projects/ —— 每周按 OSS-Fuzz 当前覆盖状态分析“最 promising 的待 fuzz 函数”再合成新 harness。

### 2.2 Naptime → Big Sleep（Project Zero + DeepMind）

- 官方脉络（2026-07 博客）：https://blog.google/security/chrome-stronger-with-every-update/
  - 2023：LLM 增强现有 fuzzing 输入；2024 Naptime：**给 LLM 配上 debugger、代码导航等真实工具**，像人一样调查软件；2025 Big Sleep：在 V8 与图形栈自主发现漏洞。
- 已公开战果：ANGLE UAF（CVE-2025-9478，2025-08）；SQLite（CVE-2025-6965，在被野外利用前修复——首个 AI agent 直接阻断在野利用的案例）。报道：https://breachspot.com/news/vulnerabilities/googles-ai-tool-big-sleep-discovers-zero-day-vulnerability-in-sqlite-database-engine/
- 工程结构（第三方复盘，需注意为二手来源）：https://hoploninfosec.com/chrome-ai-vulnerability-management-13-year-bug
  - **triage agent**：自动过滤 spam/重复、在隔离 PoC 环境复现、定级、路由；
  - **fixing agent** 出多个候选补丁 → 独立 **critic agent** 查回归/性能/是否治根；
  - **test-writing agent** 跨平台生成回归测试，最后人工批准；
  - **SECURITY.md 信任边界文档**：在源码树里用自然语言写清哪部分可信、威胁模型、高权限函数——critic agent 单独读它来推理权限边界，是误报大幅下降的关键；
  - 同一代码反复多次跑 LLM（利用非确定性）。
- CodeMender（2026-07）：OSS-Fuzz 确认漏洞 → DeepMind agent 自动出补丁交付维护者。https://blog.google/security/from-finding-to-fixing-reducing-maintainer-burden-with-automated-patches/

---

## 3. 调研对象三：2025–2026 学术论文（逐篇核实）

| 论文 | 出处 | 核心做法 | 状态 |
|---|---|---|---|
| R1-Fuzz | arXiv:2509.20384（2025-09）https://arxiv.org/html/2509.20384 | RL 后训练语言模型做文本 fuzzing：① coverage-slicing 问题构造（把深层程序逻辑系统切成“问题”）；② 距离奖励机制提供细粒度反馈 | 已核实 |
| GPTrace | arXiv:2512.01609（2025-12，ICSE 2026 研究轨）https://arxiv.org/abs/2512.01609v1 | LLM embedding 计算 crash 多源数据（栈等）相似度 → 聚类做 crash 去重，超越纯栈轨迹指标 | 已核实 |
| TDGF | *Beyond Imprecise Distance Metrics: Trace-Guided Directed Greybox Fuzzing via LLM-Predicted Call Stacks*, arXiv:2510.23101v2（2025-10）https://arxiv.org/pdf/2510.23101v2 | LLM 预测目标调用栈作 guidance trace；种子按“执行路径与 guidance trace 的重叠度”优先（改 AFL 的 ChooseSeed/AssignEnergy 两处） | 已核实 |
| QuartetFuzz | *Quality-Assured Fuzz Harness Generation via the Four Principles Framework*, arXiv:2605.21824（2026-05）https://arxiv.org/html/2605.21824v1 | harness 正确性四原则：P1 逻辑正确、P2 API 协议合规、P3 安全边界尊重、P4 入口充分；给出源码级可实现检查项 | 已核实 |
| ELFuzz | arXiv:2506.10323v3（2025-06）https://arxiv.org/abs/2506.10323v3 | 从最小种子 fuzzer 出发，LLM 在覆盖引导下自动进化“整个 generation-based fuzzer” | 已核实 |
| Entropic | CACM 2023-11 *Boosting Fuzzer Efficiency: An Information Theoretic Perspective* https://m-cacm.acm.org/magazines/2023/11/277435-boosting-fuzzer-efficiency-an-information-theoretic-perspective/fulltext | 信息论 power schedule：按 edge 命中频率熵分配能量 | 已核实 |
| RandSet | arXiv:2602.22729（2026）https://arxiv.org/html/2602.22729 | 语料持续膨胀后随机化语料缩减做 seed scheduling | 已核实 |
| GreenAFL | arXiv:2510.25665（2025）https://arxiv.org/html/2510.25665v1 | 能量成本感知：按种子执行耗时做 log 归一化，优先低-energy favored 种子 | 已核实 |
| KScheduler | Katz 中心性 seed scheduling（Columbia）https://www.cs.columbia.edu/~suman/docs/kscheduler.pdf | 用控制流图 Katz 中心性给种子打分 | 已核实 |
| Semantic-Aware Fuzzing | arXiv:2509.19533（2025-09）https://arxiv.org/abs/2509.19533v1 | LLM 推理驱动输入变异的实证框架 | 已核实 |
| **NeuroLog** | — | **未找到**。检索“NeuroLog fuzzing/neural logging”仅命中一个 2007 年法国神经科学数据平台与若干日志组件，没有任何 fuzzing 相关论文。疑似名称记错 | 无法核实 |

---

## 4. 长时 fuzz（小时–天级）成熟工程做法

libFuzzer 官方文档（https://llvm.org/docs/LibFuzzer.html ）确认的内置能力：

- `-merge=1 NEW/ OLD/...`：把旧目录中能触发新覆盖的输入合并进新目录——**语料最小化/跨 run 合并的标准动作**。
- `-fork=1`：子进程隔离跑 fuzz，崩溃子进程退出后主进程自动续跑（崩溃不杀主循环）。
- `-jobs=N -workers=N`：并行 job；`-max_total_time`、`-runs`：有界预算；`-artifact_prefix=`：crash 产物落盘前缀。
- 默认 `exit_on_crash=0`：发现 crash 后不退出，继续 fuzz（与 FuzzingBrain 的“10 分钟年龄清理”配合即可防语料膨胀）。

学术侧补充（见第 3 节表）：Entropic 能量熵、GreenAFL 执行成本感知、RandSet 随机语料缩减、KScheduler 图中心性。FuzzingBrain 自承只用 libFuzzer 是遗憾——**引擎多样性（AFL++/honggfuzz）是公认改进方向**。

---

## 5. 可落地技术借鉴总表

字段：技术与来源（URL+年份）｜解决什么问题｜VulnAgent 接入位置（扩展 vs 新增）｜实现要点（3–6 条）｜验证指标｜成本/收益/优先级。

| # | 技术与来源 | 对挖 0day 的帮助 | 接入位置 | 实现要点 | 验证指标 | 成本/收益/优先级 |
|---|---|---|---|---|---|---|
| 1 | OSS-Fuzz-Gen agentic build loop（blog.oss-fuzz.com，2025）https://blog.oss-fuzz.com/posts/oss-fuzz-integrations-via-agent-based-build-generation/ | 新目标“构建跑通”是第一断点；LLM 在容器内自由探索装依赖 | **扩展** `automation/harness_gen.py` 的 build.sh 生成回路 + `automation/container_compiler.py` | ① 把“LLM→产 build.sh→构建”改成 agent loop：LLM 可发 shell 命令（在沙箱容器内）探索环境；② 构建失败 stderr 原样截断回喂下一轮；③ 最多 N 轮/预算；④ 区分硬失败（Windows-only/依赖缺失）与软失败 | 目标项目 build 成功率（对照现有模板版）；从 clone 到首个可跑 fuzz binary 的 wall time | 中成本 / 高收益 / **P0** |
| 2 | OSS-Fuzz-Gen 教训：空 harness 绕开目标源码（同上） | 防止“构建成功但根本没测到目标”的假成功 | **扩展** `automation/harness_validity.py` | ① 链接后对 fuzz binary 跑 `nm -C`/`objdump`/`strings`，断言目标库关键符号存在；② 断言语料跑 N 秒后覆盖 >0；③ 失败直接回喂 build agent | 注入一个“故意空 harness”的 fixture，必须被拦下 | 小成本 / 高收益 / **P0** |
| 3 | Atlantis Harness Reverser / Testlang 闭环（TR-Team-Atlanta.pdf，2025） | 从已有 harness/代码反推格式，替代手写语法 | **扩展** `automation/harness_gen.py` + `research/grammar_seeds.py` | ① 五阶段：prepare prompt→build context→invoke→check schema→update context；② LLM 要代码块时按 file/line 取片回喂；③ 产出 JSON-schema 校验过的格式描述；④ 已知格式挂现成 generator，难格式由 LLM 写 Python generator 节点 | 新格式（如 MP4/NAL/protobuf）上语法种子的解析通过率、相对手写种子的覆盖增量 | 中成本 / 高收益 / P1 |
| 4 | Atlantis BGA 三函数契约（同上） | LLM 产流与 fuzzer 语料互通 | **扩展** `research/mutator_corpus.py`（权威实现，勿在被标注原型的 `fuzz/learned_mutator.py` 上建）+ `research/structure_mutator.py` | ① LLM 产出 `generate(rnd)->bytes` 与 `mutate(rnd,seed)->bytes` 两个 Python 函数；② 沙箱 exec 持续产流；③ 产流命中新 edge 的样本自动入共享语料；④ Orchestrator 过滤已覆盖转换/无分支转换 | 单位时间新 edge 数 vs 纯 libFuzzer baseline（A/B 同预算） | 中成本 / 高收益 / **P0** |
| 5 | FuzzingBrain 共享语料 + 10 分钟年龄清理（arXiv:2509.07225，2025） | LLM 输入直接喂 libFuzzer，且语料不膨胀 | **扩展** `fuzz/corpus.py` + `fuzz/libfuzzer_adapter.py` 的 corpus sync | ① LLM 工作目录与 libFuzzer corpus 指向同一共享目录；② 后台清扫任务：mtime >10min 的输入删除（保留 crash 最小化产物）；③ 每轮记录 corpus 大小 | 24h 长跑后 corpus 不超阈值；新 crash 数 vs 不共享 baseline | 小成本 / 中收益 / P1 |
| 6 | FuzzingBrain ±3 行覆盖反馈切片（同上） | LLM 知道“哪行没走到” | **扩展** `fuzz/coverage_reporter.py` + `research/coverage_feedback.py` | ① coverage.profdata→profdata show→提取已执行函数/分支；② 每个分支带 ±3 行源码片段；③ 截断 200 字 stderr 模板化回喂 | 同样预算下 LLM 策略触达目标函数的轮数下降 | 小成本 / 中收益 / P1 |
| 7 | FuzzingBrain CWE 分类 prompt + modified-fn context（同上） | 提高输入针对内存弱点的概率 | **扩展** `research/reflexion_loop.py` / `prompts/` | ① 按 sanitizer 报错类型选 CWE prompt 模板；② diff 涉及函数源码注入（单函数 ≤2000 行） | 生成输入的 crash 命中率 | 小成本 / 中收益 / P2 |
| 8 | FuzzingBrain XPatch：函数打分 top-k + 60s fuzz 验补丁（同上） | 无 crash 时也能“猜-验”补丁 | **扩展** `research/hypothesis_generator.py` + `verification/patch_regression.py` | ① LLM 给 fuzzer 可达函数打 1–10 分，留 ≥7 的 top-5；② 打补丁后跑 60s libFuzzer，无新 crash 才算通过 | 补丁不引入新 crash 的比率 | 中成本 / 中收益 / P2 |
| 9 | FuzzingBrain canonical signature bundle（同上） | 同一根因的 POV/补丁/证据不散落 | **扩展** `verification/crash_signature.py` | ① 首 crash 的签名为 canonical id；② 后续 crash/patch 挂 `pov_signature`；③ bundle 落 evidence 库 | 同一根因 crash 的合并率 | 小成本 / 中收益 / P2 |
| 10 | GPTrace：LLM embedding 聚类做 crash 去重（arXiv:2512.01609，2025） | 栈轨迹相似但帧漂移时不误并/漏并 | **扩展** `verification/crash_signature.py`（新增 embedding 层，不改现有纯逻辑签名） | ① 对 crash 摘要文本取 embedding；② DBSCAN/层次聚类定新簇；③ 与现有 root_cause_key 取并集；④ 远程 embedding 经 BaseLLM 适配，本地退化时回退纯签名 | 标注集上的去重 F1；与纯 ClusterFuzz 签名对比 | 中成本 / 中收益 / P2 |
| 11 | TDGF：LLM 预测调用栈作 guidance trace 定向 fuzz（arXiv:2510.23101，2025） | 从“已知可疑函数”出发定向 | **扩展** `fuzz/directed_fuzzer.py` + `research/energy_scheduler.py` | ① LLM 给可疑函数预测调用栈；② ChooseSeed 按路径与 trace 重叠度；③ 能量向重叠种子倾斜 | 到达目标函数的时间 vs 基线定向 fuzz | 中成本 / 中收益 / P1 |
| 12 | QuartetFuzz harness 四原则检查（arXiv:2605.21824，2026） | harness 生成质量系统化验收 | **扩展** `automation/harness_validity.py` | ① P1 编译+无 UBSan 自触发；② P2 API 调用配对（create/destroy 成对）；③ P4 多入口都被覆盖；④ 输出结构化检查报告 | 人工标注 harness 集上四原则检查的准确率 | 小成本 / 高收益 / P1 |
| 13 | Entropic 信息论 power schedule（CACM 2023） | 长期跑能量不浪费在高频热门 edge | **扩展** `research/energy_scheduler.py` | ① 在现有 `uncovered_sink_count*complexity` 上叠加 edge 频率熵项；② 停滞惩罚/高产奖励已有，保留 | 单位时间新覆盖 vs 现策略（同 A/B） | 小成本 / 中收益 / P1 |
| 14 | GreenAFL 执行成本感知（arXiv:2510.25665，2025） | 慢种子少分能量 | **扩展** `research/energy_scheduler.py` | ① 记录每 seed 平均 exec time；② log 归一化乘子压低高耗时种子能量 | 同预算下总 execs 与新覆盖 | 小成本 / 中收益 / P2 |
| 15 | RandSet 随机语料缩减（arXiv:2602.22729，2026） | 语料膨胀后选种质量退化 | **扩展** `fuzz/corpus.py` | ① 定期跑 `-merge=1` 最小化（libFuzzer 内置）；② 辅以随机子采样保持语料规模上界 | 语料规模曲线、每 exec 命中新 edge 率 | 小成本 / 中收益 / P2 |
| 16 | Atlantis FUZZDB 统一持久化（TR，2025） | 天级跑的中间产物可回灌 | **扩展** `research/corpus_accumulator.py` + `evidence/` + `fuzz/longhaul_checkpoint.py` | ① corpus/edge 覆盖/line 覆盖/candidate 四类产物结构化落库；② checkpoint 已有身份哈希校验，扩展覆盖指纹 | 中断恢复后覆盖连续性（恢复前后新 edge 不回退） | 中成本 / 高收益 / P1 |
| 17 | Branch Flipper：覆盖卡点解锁（Theori PDF） | fuzz blocker 分支 | **扩展** `research/coverage_gap_analyzer.py` | ① 找“接近但未过”的条件分支；② LLM 生成满足条件的输入并回喂 | blocker 分支通过率 | 中成本 / 中收益 / P2 |
| 18 | Big Sleep triage→critic→test 流水线 + SECURITY.md（blog.google，2026） https://blog.google/security/chrome-stronger-with-every-update/ | 降误报、补丁治根 | **扩展** `research/attack_surface.py` + `verification/llm_judge.py` + `review/` | ① 目标仓库内若有/引导生成信任边界说明，critic 单独读；② triage 自动复现+定级；③ critic 与发现 agent 隔离上下文 | 误报率（人工复核集）；补丁治根率 | 中成本 / 中收益 / P2 |
| 19 | 多模型 fallback 链（FuzzingBrain，2025） | 本地模型抖动不杀主链 | **扩展** `llm/` 现有 Provider 路由 | ① 优先级模型链；② 超时/报错自动降级；③ 每次选择记账到 RunBudget | 模型不可用时任务成功率 | 小成本 / 中收益 / P1 |
| 20 | AFL++/honggfuzz 第二引擎（FuzzingBrain 自承遗憾，2025） | 引擎多样性提升覆盖 | **扩展** `fuzz/multi_engine_scheduler.py`（已存在），新增 AFL++ adapter | ① 同一 harness 分别编译；② 语料双向 `-merge`；③ crash 签名统一 | 双引擎联合覆盖 vs 单引擎 | 中成本 / 中收益 / P2 |
| 21 | R1-Fuzz coverage-slicing 提问构造（arXiv:2509.20384，2025） | 本地 LLM 不问“大而泛”问题 | **扩展** `research/hypothesis_generator.py` | ① 把未覆盖代码区切成 3–5 行可回答的小问题；② 距离奖励先以启发式实现（不做 RL 训练） | 问题→可执行输入的转化率 | 小成本 / 中收益 / P2 |
| 22 | ELFuzz 自动进化 generator fuzzer（arXiv:2506.10323，2025） | 从零合成整个生成器 | **扩展** `research/harness_synth.py` | ① 从最小 harness 出发；② 覆盖引导 LLM 改 generator 代码；③ 每代跑 N 分钟评估 | 进化代数与覆盖曲线 | 大成本 / 中收益 / P3 |

---

## 6. Top 10 最该立刻做的改进

按“性价比 × 对 0day 贡献”排序。每条注明接入模块与最小可验收测试。

| 排名 | 改进 | 接入模块 | 最小可验收测试 |
|---|---|---|---|
| 1 | **build 失败回喂 agent loop**：LLM 在容器内自由探索装依赖，构建 stderr 回喂重试，直到跑通或判硬失败 | 扩展 `automation/harness_gen.py`、`automation/container_compiler.py` | 拿一个 autotools 旧项目（如 OSS-Fuzz-Gen 博客里的 Moment 类），从 clone 到产出可运行 fuzz binary 的成功率；故意改错 build.sh，验证能自我修复 |
| 2 | **空 harness 防御**：链接后断言目标符号进 binary + 覆盖>0，否则打回 | 扩展 `automation/harness_validity.py` | 注入“只编译 empty-fuzzer”的 fixture，必须被拦截并回喂 |
| 3 | **LLM 三函数产流落共享语料**：`generate(rnd)`/`mutate(rnd,seed)` 沙箱执行，命中新 edge 自动入 libFuzzer corpus | 扩展 `research/mutator_corpus.py`、`fuzz/corpus.py` | 同一 1 小时预算：A/B 对照（纯 libFuzzer vs +LLM 产流），单位时间新 edge 数与 crash 数 |
| 4 | **±3 行覆盖反馈切片回喂 LLM** | 扩展 `fuzz/coverage_reporter.py`、`research/coverage_feedback.py` | LCOV 切片单元测试：给定 coverage.profdata 能提取分支+±3 行；端到端上验证 LLM 平均触达目标函数轮数下降 |
| 5 | **四原则 harness 验收（QuartetFuzz P1–P4）** | 扩展 `automation/harness_validity.py` | 构造一个 API 不配对（create 不 destroy）的 harness，P2 检查必须失败 |
| 6 | **语料年龄清扫 + `-merge=1` 定期最小化** | 扩展 `fuzz/corpus.py`、`fuzz/libfuzzer_adapter.py` | 跑 2h 长跑，语料大小不超过阈值；合并后覆盖不回退 |
| 7 | **能量调度叠加 Entropic 熵项 + exec-time 成本项** | 扩展 `research/energy_scheduler.py` | 同预算 A/B：新 edge/h、corpus 中慢种子能量占比下降 |
| 8 | **多模型 fallback 链** | 扩展 `llm/` Provider 路由 | 断开首选模型端点，任务自动降级且记账；注入故意报错响应验证切换 |
| 9 | **crash canonical bundle 签名** | 扩展 `verification/crash_signature.py` | 两个同根因、不同地址的 crash 必须落到同一 bundle；不同根因不合并 |
| 10 | **从目标 tests/ 自动挖种子**（见第 8 节步骤清单） | 扩展 `automation/target_ingest.py`、`research/seed_synthesis.py` | 对一个带 tests/ 的目标，自动识别 ≥5 个有效样本并通过同 build seed gate 入库 |

---

## 7. 目标选择建议：哪类项目最可能小时–天级长 fuzz 出 0day

筛选画像：C/C++、**未进 OSS-Fuzz**（或虽在内但你能证明覆盖很浅）、年轻或近年大改、维护活跃、攻击面大（编解码器/解析器/协议/文件格式）、内存安全语言写成的复杂状态机。

核实口径：2026-10-16 检索 `oss-fuzz-introspector.storage.googleapis.com` 项目索引与 `introspector.oss-fuzz.com`。**已排除（确认在 OSS-Fuzz）**：libredwg、libheif、mpg123、tinygltf、capstone、ffmpeg 等。以下候选均“未在 introspector 索引中发现”，接入前请以 `github.com/google/oss-fuzz/projects/` 目录二次确认。

| # | 项目 | 仓库 | 理由 | OSS-Fuzz 状态（2026-10-16 检索） |
|---|---|---|---|---|
| 1 | llama.cpp / ggml | https://github.com/ggml-org/llama.cpp | C/C++，极活跃；GGUF 加载器、tokenizer、量化运算路径复杂，非 OSS-Fuzz 重点照顾对象 | 未在 introspector 索引发现 |
| 2 | quickjs-ng | https://github.com/quickjs-ng/quickjs-ng | C JS 引擎 fork，活跃；字节码编译+解释器+GC，历史 JS 引擎是 0day 富矿 | 未发现 |
| 3 | wasm3 | https://github.com/wasm3/wasm3 | 紧凑 C WASM 解释器；指令解码/校验/执行路径多 | 未发现 |
| 4 | WasmEdge | https://github.com/WasmEdge/WasmEdge | C++ WASM runtime，活跃；含 WASI/插件/编译层 | 未发现 |
| 5 | dr_libs（dr_flac/dr_mp3/dr_wav/miniaudio） | https://github.com/mackron/dr_libs | 单文件解码器；**2024 年已被 VDE 挖出 0day（CVE-2024-41147，ma_dr_flac LPC OOB write）**，证明该面有肉 | 未发现（有 CVE 历史） |
| 6 | bsparser-cpp | https://github.com/umirtech/bsparser-cpp | 2025 新 H.264/H.265/H.266/AV1 NAL 语法解析器，header-only C++20；新项目无 fuzz 历史 | 新项目，必然未进 |
| 7 | tinyxml2 | https://github.com/leethomason/tinyxml2 | 被海量产品 vendored 的 XML 解析器 | 未发现（接入前二次确认） |
| 8 | pugixml | https://github.com/zeux/pugixml | XML 解析+XPath，广泛 vendored | 未发现（接入前二次确认） |
| 9 | Spicy | https://github.com/zeek/spicy | 协议/文件格式 parser 生成器；生成的 C++ 解析器本身是复杂攻击面 | 未发现 |
| 10 | eclipse/mosquitto | https://github.com/eclipse/mosquitto | MQTT broker C 实现；包解析/会话状态机 | 未发现（接入前二次确认） |

---

## 8. 如何自动化从项目 tests/ 挖种子（可直接转实现任务的步骤清单）

1. **目录扫描**：在 `automation/target_ingest.py` 扩展一个只读扫描器，遍历 `tests/`、`test/`、`examples/`、`fuzzing/`、`regression/`、`corpus/`、`testdata/`、`*_samples/`，按扩展名分桶（图像/音频/压缩/JSON/XML/二进制）。
2. **入口-样本关联**：读 `fuzz/` 或 OSS-Fuzz 目录里已有 harness，确定每个入口函数期望的输入格式与目录；没有 harness 时用 `research/harness_entries.py` 枚举入口 API。
3. **有效性过滤**：候选样本先在**同 build** 下跑 N 次不崩溃、能产生覆盖（喂给编译好的 fuzz binary 跑 5s，用 `coverage.profdata` 证明有执行）——复用现有 seed gate；无效的进 negative memory。
4. **格式样本库复用**：通用格式（PNG/JPEG/WAV/FLAC/ZIP/JSON）直接取自项目自身 tests + 该格式的标准回归样本集；项目 tests 里没有的桶，用 `research/grammar_seeds.py` 的合法生成器补位。
5. **API 生命周期推断**：对非字节流目标（对象操作类），静态找 `create_*/init_*` 与 `*_destroy/free_*` 配对，生成 `create→mutate→read→release→use` 序列——直接喂给已有的 `research/lifecycle_sequence.py` 产计划，harness 回放。
6. **多 target 识别**：自动发现多个 `LLVMFuzzerTestOneInput`（或项目自带多个 fuzz target），每个 target 配自己的语料目录，由 `research/multi_target.py` + `research/energy_scheduler.py` 分配预算。
7. **语料入库与最小化**：有效样本按 SHA-256 入 `fuzz/corpus.py`；定期 `-merge=1` 去冗余（libFuzzer 内置）；天级跑后旧样本按年龄清扫（FuzzingBrain 策略）。
8. **可回查**：每个种子记录来源路径（项目相对路径）、入口、生成方式（项目自带/grammar/LLM），写进 Evidence，保证报告能回查“这个种子从哪来”。

---

## 9. 无法核实 / 未找到条目（如实声明）

- **NeuroLog**：未找到任何 fuzzing/模糊测试相关论文。检索仅命中 2007 年法国 ANR 神经科学数据平台 Neurolog、BrainVISA 日志组件等同名无关系统。疑似名称记错，建议提供作者或会场再查。
- **“mechaphish”队**：AIxCC 决赛 7 队无此队名。Shellphish 在 AIxCC 的 CRS 叫 ARTIPHISHELL；其 CGC（2016）系统叫 Mechanical Phish。本报告按 ARTIPHISHELL 调研。
- **Team Germany / France-based / Asia 决赛队**：决赛 7 队名单（官方归档 https://archive.aicyberchallenge.com/ ）中没有以“国家”命名的队伍；“All You Need Is A Fuzzing Brain”为亚洲背景团队（o2lab 等），已在 1.2 节覆盖。若用户指其他队伍的公开 TR，请给队名再补。
- **Big Sleep/Naptime 的内部工程细节**：Google 未公开其 agent 的完整架构与工具链；第 2.2 节中 triage/critic/SECURITY.md 结构主要来自官方博客与第三方复盘（hoploninfosec），二手来源已标注，接入时应按“模式借鉴”而非“协议照搬”。
- **候选目标的 OSS-Fuzz 状态**：第 7 节 10 个候选为“未在 introspector 索引中发现”，不等于 100% 未接入；接入前必须以 `github.com/google/oss-fuzz/projects/` 目录逐项二次确认。
