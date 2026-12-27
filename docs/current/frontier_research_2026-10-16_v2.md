# VulnAgent 前沿技术调研报告（2026-10-16，v2）

调研日期：2026-10-16。范围：DARPA AIxCC 决赛系统、Google OSS-Fuzz-Gen / Big Sleep、2025-2026 年 LLM+Fuzz 与自主漏洞挖掘 agent 一手论文。本报告**只做调研与接入设计，未修改任何 src/ 代码**。所有结论附 URL；查不到的明确写"未查到"。

对接的既有审查结论：[course_readiness_and_top_score_plan_2026-10-16.md](course_readiness_and_top_score_plan_2026-10-16.md)（下称"课程审查"）与 AGENTS.md。已知瓶颈：harness 只查编译不查用法合法性、产物原地覆盖导致证据哈希漂移、插桩全集被当可达、Task 级预算不统一、变异/种子策略简单、OSV 空结果自动标 0day。

---

## 1. 调研范围与一手来源清单

| # | 来源 | URL | 时间 | 可信度 | 精读程度 |
|---|---|---|---|---|---|
| S1 | ATLANTIS（Team Atlanta，AIxCC 冠军）技术报告 | https://arxiv.org/abs/2509.14589 | 2025-09-18 | 高（作者官方） | 摘要+SoK 转述 |
| S2 | SoK: DARPA's AI Cyber Challenge | https://arxiv.org/html/2602.07666v3 | 2026-02（v3 2026-08） | 高（七队均确认 taxonomy） | 全文精读 |
| S3 | FuzzingBrain（AIxCC 第 4 名）技术报告 | https://arxiv.org/html/2509.07225 | 2025-09 | 高 | 全文精读 |
| S4 | QuartetFuzz / Four Principles harness 正确性框架 | https://arxiv.org/html/2605.21824v1 | 2026-05 | 高（CCS 投稿，586 个生产 harness 审计） | 全文精读 |
| S5 | FalseCrashReducer（OSS-Fuzz-Gen 假阳性治理） | https://arxiv.org/html/2510.02185v1 | 2025-10 | 高（Google OSS-Fuzz 团队） | 全文精读 |
| S6 | OSS-Fuzz 官方：LLM fuzz target generation | https://google.github.io/oss-fuzz/research/llms/target_generation/ | 2024-05，持续更新至 2026 | 高 | 全文精读 |
| S7 | R1-Fuzz：RL 后训练 LM 做文本 fuzz | https://arxiv.org/html/2509.20384 | 2025-09 | 高（HKU，开源） | 全文精读 |
| S8 | TDGF：LLM 预测调用栈引导有向灰盒 fuzz | https://arxiv.org/abs/2510.23101v2 | 2025-10（v2 2026-01） | 中高（58.4 CPU 年实验） | 摘要精读 |
| S9 | Project Naptime / Big Sleep（Google Project Zero × DeepMind） | https://googleprojectzero.blogspot.com/2024/06/project-naptime.html （博客站本环境无法直连，经二手转述核对：https://thehackernews.com/2024/11/googles-ai-tool-big-sleep-finds-zero.html ；三阶段架构转述：https://talksintel.ai/cybersecurity/conferences/unprompted-2026/evaluating-threats-automating-defense-google-code-security/ ） | 2024-06 / 2024-11 / 2026-06 | 中高（官方博客原文未能抓取，架构细节以两场 Google 官方演讲转述为准） | 部分精读 |
| S10 | TitanCA：编排 LLM agent 发现 100+ CVE | https://arxiv.org/html/2604.17860v1 | 2026-04 | 高（203 个 0day、118 CVE 的实战系统） | 全文精读 |
| S11 | EnIGMA：交互式工具辅助 LM agent 找漏洞 | https://arxiv.org/html/2409.16165v2 | 2024-09 | 高（NYU，390 CTF） | 全文精读 |
| S12 | GPTrace：LLM embedding 崩溃去重 | https://arxiv.org/abs/2512.01609v1 | 2025-12 | 中（30 万崩溃输入评估） | 摘要精读 |
| S13 | Fuzz Introspector 官方文档 | https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/ ；分析方法 https://fuzz-introspector.readthedocs.io/en/latest/development/analyses.html | 2025-12 / 2026-01 | 高 | 精读关键节 |
| S14 | PromptFuzz（coverage-guided 驱动生成） | https://arxiv.org/html/2312.17677 | 2023-12 | 高（ISSTA'24） | 摘要核对 |
| S15 | ELFuzz：LLM 合成生成式 fuzzer | https://arxiv.org/pdf/2506.10323v1.pdf | 2025-06 | 中 | 摘要核对 |
| S16 | Fuzz4All：通用 LLM fuzzing | https://arxiv.org/pdf/2308.04748v3.pdf | 2023-08 | 高（ICSE'24） | 摘要核对 |

未查到的事项：MacGyver（USENIX Security'24）、Chimera、Moonlighter、FuzzLSM、NeuroLog、Sanopticon 的 2025-2026 最新一手版本在本轮检索中未取得可靠原文 URL，本报告不展开，避免引用失实。AIxCC 七队确切队名以 S2 为准：AT=Team Atlanta(Atlantis)、TB=Trail of Bits(Buttercup)、TI=Theori(RoboDuck)、FB=All You Need Is A Fuzzing Brain(FuzzingBrain)、SP=Shellphish(Artiphishell)、42=42-b3yond-6ug(BugBuster)、LC=Lacrosse。用户提到的 relay-snu / Rez0 / mechaphish / Big 0 / Psychosecure 与实际决赛名单不符，应以 S2 的七队为准。

---

## 2. 各系统/论文机制拆解

### 2.1 QuartetFuzz：Four Principles——fuzzing 开始前检查 harness 正确性（S4）

**精确机制**（针对我们 P0-1：harness 合法率低、假崩溃）：

- 定义 harness 正确性四条**源码级**性质，fuzzing 开始前必须全部通过：
  - **P1 Logic Correctness**：harness 自身无 bug。拆两个 oracle：O_single=ASan（单 trace 内故障）、O_seq=ASan+LSan（跨迭代/泄漏故障）。形式化：若"直接重放 harness 记录的调用序列在 fresh 进程中不崩"，则"整体跑也不该崩"——用这个蕴含把 harness 故障与目标 API 行为分开。
  - **P2 API Protocol Compliance**：库函数 f 有使用协议 P_f（初始化器、参数分配器、配对 cleanup、返回值消费方构成的语言 L(P_f)）；要求 harness trace 在 deps(f) 投影上属于 L(P_f)。落地为 8 个可执行子检查 P2.1–P2.8：init 顺序、参数构造、对象生命周期、返回值处理、cleanup 顺序、API 真实存在（防幻觉函数）、共调用、前置状态。
  - **P3 Security Boundary Respect**：harness 造成的每个崩溃，必须存在一个"只调公开 API"的 harness 在同一位置复现；否则判定为绕过库校验的内部入口崩溃，出威胁模型。
  - **P4 Entry Point Adequacy**：入口 e 必须静态可达目标核心 Cτ，且其可达闭包内含内存安全相关操作（depth-discounted danger score > 0）；排掉"包一层 logging 的 wrapper"这种假入口。
- **Adversarial Probing（对抗探针）**：agent 先读自己生成的 harness，挑出代码最可能违反的 P1.x/P2.x 子检查，主动写 blob 去触发它。两种探针：Probe1 Reach check——GDB 在目标 API 下断点跑 blob，记录实际调用链；Probe2 Run check——libFuzzer+ASan/LSan 短跑，看 pass/fail 与 sanitizer trace。全部探针通过才准入。
- **四阶段管线**：entry-selection agent（call graph 枚举 + danger score 排序）→ API-research agent（收集调用顺序/生命周期/参数约束）→ harness-generator agent（带界 build 循环）→ adversarial-validation gate（上述 P1–P4 分诊）。
- **实证**：23 个项目报 42 个 bug，29 个 fixed/confirmed（含 3 CVE），**假阳性率仅 4.8%**；P1/P2 检查在 fuzzing 前拦截了 58 起 harness 诱导崩溃；审计 586 个生产 harness 发现 53 起质量违规（45 被维护者确认、35 已修复）；修复错误调用顺序还**揭出了 OpenSSL DES 里潜伏 25 年的 stack-buffer-overread**。

**为什么对 VulnAgent 有用**：我们的 uavs3d v6（直接拿字节缓冲地址调内部 com_bs_t 对象）、oniguruma v2（未建 regex 对象就调匹配）、libdeflate v3（目标调用全注释掉仍跑 2.3 亿次）正是 P1/P2/P3/P4 全违例。QuartetFuzz 证明这类错误可以在**fuzzing 之前**、用源码级检查 + 两个探针挡住，而不是等 ASan 崩了再归因。

**接入点**：
- `src/vulnagent/automation/harness_gen.py`：在 `validate_harness()`（现有只做编译/语法级）之外，新增 P2 子检查序列；`select_entry_candidates()` 改用 danger score（P4）。
- `src/vulnagent/research/program_index.py`：`ProgramIndex` 承担 P3/P4 的 call-graph 静态判定（公开 API 集合、入口→核心可达闭包、danger score）。
- `src/vulnagent/verification/fp_gate.py`、`internal_gate.py`：崩溃分诊时增加 P1/P2/P3/P4 标签输出，替代"只看 sanitizer 文本"。
- `src/vulnagent/automation/episode_runner.py`：Probe2（ASan/LSan 短跑）与 Probe1（目标 API 断点调用链）走既有受控执行 Adapter，不新建执行层。
- LLM 侧：API-research agent 走 `src/vulnagent/llm/` 的 BaseLLM，prompt 中注入 ProgramIndex 产出的协议事实，不新建厂商客户端。

**成本 M / 预期收益极高 / 许可证**：arXiv 文本 CC 许可，机制借鉴不拷代码；若参考其 100 harness 数据集，需遵守其发布条款（论文称开源，未逐一核对，落地前复核）。

### 2.2 FalseCrashReducer：约束生成 + 崩溃可行性复核（S5）

**精确机制**（Google OSS-Fuzz-Gen 团队，1555 基准函数、4835 崩溃、70% 是假阳性）：

- **Function Analyzer Agent（主动侧）**：生成 harness 前，LLM agent 用代码搜索工具读目标函数及其调用方，导出四类**函数约束**——①输入构造方式（该用什么函数建变量、哪些可直接填 fuzz 字节）；②变量约束（标量取值范围、指针/字符串的 NULL 与终止条件）；③输入间关系（指针与其 size 字段的配对）；④setup/teardown 函数（调用目标前必须先跑什么、后清理什么）。约束文本同时注入 writer agent 和 enhancer agent 的 prompt。
- **Crash Validation Agent（被动侧）**：崩溃被 Crash Analyzer 初判为"Program Error"后，第二个 agent 读 stacktrace + 根因分析，重构触发条件，对照项目公开入口的真实调用上下文，判定"从外部入口正常执行是否可能满足该崩溃条件"。不可行则标记假阳性，并把"harness 应怎么改"回喂给下一轮 Enhancer。
- **实证数字**：约束生成使 crash 数降 2–8%、24.2% 更多 harness 遵守约束；**崩溃可行性复核过滤掉 57.3–65.2% 的"程序错误"崩溃**；生成一个 harness 平均成本 < 1 美元。
- 架构经验：agent 间从 pipe-and-filter 改为 **Shared Repository**（同一函数的各 agent 产物写中心仓库），并做 **Capture-and-Replay** 便于单独调试下游 agent。

**为什么对 VulnAgent 有用**：这是 P0-1 的被动防线——即便主动约束没挡住，复核 agent 仍能把"绕过入口校验的崩溃"拦在候选上报之前；57% 的过滤率直接对应我们 VerificationAgent 该承担的判定权。Shared Repository 思想也贴合我们"ProgramIndex 一次性构建、多阶段消费"的 W3。

**接入点**：
- `src/vulnagent/automation/harness_gen.py` / `harness_repair.py`：在生成 prompt 前插入 Function Analyzer 步骤，四类约束作为结构化字段（可放 TargetSpec metadata 或 research/input_recipe.py）。
- `src/vulnagent/verification/internal_gate.py` / `fp_gate.py`：Crash Validation Agent 作为 VerificationAgent 前的可行性门控；结论结构化（feasible / infeasible_from_entry / precondition_unknown），不准越权直接 CONFIRMED/REJECTED——仍由 VerificationAgent 应用状态。
- `src/vulnagent/research/program_index.py`：公开入口集合与调用方分析喂给两个 agent。

**成本 S–M / 收益高 / 许可证**：arXiv 文本，机制借鉴；oss-fuzz-gen 仓库为 Apache-2.0（落地前核对 LICENSE）。

### 2.3 FuzzingBrain：AIxCC 第 4 名的资源、去重与补丁验证工程（S3）

**精确机制**：

- **补丁验证四准则**：①干净 apply；②编译通过；③所有已知 POV 不再触发（用 fuzzer+santizer 重跑）；④通过项目功能测试。四者全过才算有效补丁。且提交前用比生成时更宽的 POV 集复测（防"只修了自己那条 PoV"）。
- **Sanitizer 选择策略**：全部项目关闭 UBSan；harness 数 >10 的项目关闭 MSan，集中 ASan——因为观测到 ASan 收益最高。
- **预算账本**：每个 worker 的 LLM fuzz 限时 60 分钟；同一目标已有 POV 后降到 45 分钟；libFuzzer 最多跑总时长一半，发现 POV 后提前停。背景：他们曾因把 API 预算烧在"够不到漏洞代码的 harness"上空耗而耗尽 OpenAI 额度。
- **崩溃去重**：主签名=崩溃栈的源文件+行号；辅助签名=sanitizer 输出启发式；再用 **3 个不同 LLM 投票**（≥2 判重复即合并）处理"同根因不同栈"。补丁去重：Levenshtein<10 判重、同 POV 3 秒内第二个丢弃、每漏洞补丁上限 5 个。
- **LLM 与 fuzz 的语料互通**：LLM 策略产出的"差一步"输入不删，进 libFuzzer 共享语料；语料按 10 分钟老化清理防膨胀。
- **静态分析即服务**：LLM 动手前先问静态服务"从 fuzz 入口可达的函数集合"，把候选从几千剪到可达子集，再让 LLM 用 CWE 模式打分排序。
- **教训（§8.5）**：一个 Python 子进程参数缺失导致补丁验证**静默崩溃**，补丁未经 POV 复测就提交，准确率大跌——异质编排必须有显式失败上报与 fail-safe 验证。

**为什么对 VulnAgent 有用**：逐条对应我们 P0-4（Task 预算不统一）、crash_cluster 粗糙、补丁验证弱、LLM 调用无界。"够不到漏洞的 harness 白烧预算"正是我们第二次 EpisodeRunner 又拿全额预算的翻版。

**接入点**：
- `src/vulnagent/research/run_campaign.py` / `research/bounded_propagation.py`：把"阶段额度 vs Task 总额度"账本落地；LLM/编译/执行/最小化/验证分类型记账（墙钟、CPU、token 分开）。
- `src/vulnagent/research/crash_cluster.py` + `src/vulnagent/verification/crash_signature.py`：签名桶 + LLM 多数投票的二级去重。
- `src/vulnagent/verification/patch_regression.py` + `replay_backed_verifier.py`：补丁四准则 + 提交前宽 POV 复测。
- `src/vulnagent/fuzz/libfuzzer_adapter.py`：共享语料与老化清理；ASan 优先策略写进构建配置。
- `src/vulnagent/automation/discovery.py`：调用 ProgramIndex 的可达函数集，LLM 打分排序后再生成 harness（静态剪枝在前）。

**成本 M / 收益高 / 许可证**：arXiv 文本 CC。

### 2.4 ATLANTIS 与 SoK：冠军靠稳定性与集合，不靠单点神技（S1、S2）

**精确机制与结论**：

- ATLANTIS = ensemble：多个独立引擎（C/C++ bug、Java bug、Multilang、Patch、SARIF）并行，通过 seed 共享协作；补丁系统集了 8 个不同架构的 patcher（ReAct 工具流、自主 agent、多 agent、Aider/SWE-Agent 现成 coding agent），任一产出有效补丁即停。
- **SoK 核心发现（KF1/KF2）**：决赛成绩差距主要由**系统稳定性**决定——AT 392.8 分，第二名 TB 219.4；TB/TI 在 P3/P4 后停滞（wireshark CP 编译产物约 1TB 磁盘压垮弱磁盘管理），LC 主控 OOM 后只产出 1200+ 条单 CPV 的 PoV。标注实验（理想环境下平行 fuzz+MiniPatch agent）显示：**63 个 CPV 中 34 个（54%）纯平行 fuzzing 可出 PoV**（C 类 75%，Java 类仅 17%）；一个"在真实条件下稳定执行这些基础技术"的系统就能进前三。
- 补丁侧共识管线：loop([RCA]→Generate→Validate)→Dedup→Submit；最小补丁集计算（一个补丁覆盖多 PoV）；提交前宽 PoV 复测；ccache/Maven 缓存加速迭代。
- 0day 侧：七队合计发现 25 个 distinct 0day（10 个 OSS 项目），48% 被修复。

**为什么对 VulnAgent 有用**：两个直接教训——(a) 我们应优先做"稳定执行 + 基础技术做对"，而不是追更多 fancy 模块；(b) 选目标时偏 C/内存安全类（fuzz 命中率 75% vs Java 17%），0day 候选应优先 CWE-787/125/190 这类。同时印证 AGENTS.md"正确性>可扩展性"。

**接入点**：
- `src/vulnagent/research/target_admission.py` / `variant_risk_scorer.py`：目标准入打分加入"语言/内存安全攻击面/已有 harness 数"权重（S13 的 Fuzz Introspector 数据可作输入）。
- `src/vulnagent/fuzz/multi_engine_scheduler.py`：单引擎足够时不堆引擎；seed 共享抽象已有，保持轻量。
- 磁盘/资源治理：研究回合的工作目录与构建产物限额写进 execution Adapter 配置（P0-4 的一部分）。

**成本 S / 收益中高 / 许可证**：arXiv 文本。

### 2.5 R1-Fuzz：覆盖切片提问 + 距离奖励（S7）

**精确机制**：

- **Coverage-slicing 提问构造**：用种子跑目标，记录执行路径；找到"条件判到 False、True 未探索"的未覆盖分支；沿入口→该分支的调用路径做代码切片，向 LM 提问："生成一个把该分支结果翻转的新输入"。且只问"存在别的种子能到达"的活分支（防死代码问题）。
- **距离奖励（RL 阶段）**：d(x,y)=新输入 trace 与原输入 trace 的最长公共前缀长度/原 trace 长度；翻转成功奖 2、到达分支未翻转奖 1、没到目标函数给距离分、原输入照抄罚 0.1。
- **fuzzing loop（可不训练直接借）**：fuzzer 维护语料；分析语料找仍未覆盖的分支→构造提问→LM 产出针对该分支的种子→进语料继续变异。实证：比 SOTA fuzzer 覆盖高 75%，发现 29 个未知漏洞（24 个已确认/修复）。

**为什么对 VulnAgent 有用**：我们 W4 的"覆盖缺口→下一步动作"缺的就是这个闭环——不是泛泛"再 fuzz 一会"，而是把缺口翻译成一个带代码切片的具体问题交给 BaseLLM 生成定向种子。RL 后训练我们不做，但**提问构造 + 定向种子回填语料**不需要任何训练基础设施。

**接入点**：
- `src/vulnagent/research/coverage_gap_analyzer.py` / `coverage_plateau.py`：产出未覆盖分支列表。
- `src/vulnagent/fuzz/seed_proposal.py` + `research/guided_seeds.py`：把"分支+切片+原输入"构造成 BaseLLM prompt，生成的种子经 seed gate（同构建、同预算对比现有语料）接受后入库——正好接上课程审查 W4 的种子门禁闭环。
- `src/vulnagent/fuzz/libfuzzer_adapter.py`：接受的种子进共享语料目录。

**成本 M / 收益中高 / 许可证**：代码开源（HKU-System-Security-Lab/R1-Fuzz，落地前核对 license）；机制本身不依赖训练产物。**不建议**：GRPO/Verl 训练链（无 GPU 授权环境，且属第二套基础设施）。

### 2.6 TDGF：LLM 预测调用栈引导有向 fuzz（S8）

**精确机制**：静态距离度量把大量无关种子误判为"接近漏洞点"。改用 guidance trace：种子执行路径与 guidance trace 重叠越多越早调度。实证发现 control-flow trace 与 call-stack trace 引导力相当，而 call stack 更容易让 LLM 预测；于是让 LLM 预测"触发漏洞时的调用栈"作为 guidance trace。58.4 CPU 年实验：触发漏洞比基线快 2.13–3.14 倍，并在最新版定向补丁测试中发现 10 个新漏洞（10 个 CVE）。

**接入点**：`src/vulnagent/fuzz/directed_fuzzer.py` + `energy_scheduler.py`——对已知 crash 位置（candidate 产生后）用 BaseLLM 预测目标 sink 的预期调用栈，作为种子调度权重；与现有结构变异器 `research/structure_mutator.py` 互补。**成本 M / 收益中 / 优先级 P2**。

### 2.7 Big Sleep：三阶段 agentic 研究回路（S9）

**精确机制**（据 Google 官方演讲转述与 The Hacker News）：

- **Phase 1 上下文装载**：把代码库、历史漏洞、变体历史、架构说明一次性装入上下文——"像研究员花几个月积累的知识"。
- **Phase 2 agentic loop**：模型形成假设→用调试器（gdb）和 Python 解释器写测试脚本→运行→读结果→修正。循环直到"看起来是真崩溃"。
- **Phase 3 构建 PoC/exploit**：验证可利用性。强调目标：零假阳性；且团队自己承认"目标专用 fuzzer 大概率至少同样有效"。
- 2024-11 发现 SQLite 开发分支 stack buffer underflow（CVE-2024-7965）；2025-07 起用于在野漏洞防御；至 2025-08 已披露 20+ 个 OSS 漏洞（FFmpeg、ImageMagick 等）。

**为什么对 VulnAgent 有用**：这正是我们 W3"观测驱动的有界研究回合"的业界对照——假设→实验脚本→观测→修正的闭环，且明确"零假阳性"姿态。Phase 3 的 exploit 构建**与我们研究边界冲突，不借**。

**接入点**：`src/vulnagent/research/turn_controller.py` + `hypothesis.py`：把每回合的"假设/程序事实/允许动作/预期观测/实际观测/下一步"结构化，接现有 ExperimentSpec/Observation。**成本 S（主要是 prompt 与状态机纪律）/ 收益中高**。

### 2.8 TitanCA：编排优先于单体模型，precision 优先（S10）

**精确机制**（127,000 仓库、203 个 0day、118 CVE）：

- 四模块漏斗：VulCoCo（embedding 克隆匹配，宽召回）→ R2Vul（推理筛查 + log-likelihood margin 校准出置信度阈值）→ VulTrial（mock 法庭：Security Researcher 诉、Code Author 辩、Moderator 总结、Review Board 裁决）→ PairVul（部署环境假阳性反哺）。
- **成本意识排序**：便宜高选择性的操作在前，昂贵的多 agent 评议在后。
- **指标观**：用 F0.3（precision 权重 ×3）而非 F1——生产环境假阳性比假阴性更致命。
- **结构化推理链**：正确答案配错误解释会让开发者连真告警一起丢弃；推理链必须 grounded。

**为什么对 VulnAgent 有用**：VulTrial 的"控方/辩方/裁判"结构可直接映射到我们 VerificationAgent 的独立复核：发现端 LLM 主张漏洞，Verification 侧另起一个 agent 扮演"normal usage 辩护方"，然后裁判汇总——这与 AGENTS.md"发现不直调验证、判定权只在 VerificationAgent"完全一致。F0.3 思想支撑我们"宁可标 uncertain 不硬报 confirmed"。

**接入点**：`src/vulnagent/verification/llm_judge.py` + `rca_agent.py` + `fp_gate.py`：在 VerificationAgent 内部加"对立论证"两角色；报告侧严重度/置信度口径对齐 F0.3。**成本 M / 收益中高 / P1**。

### 2.9 OSS-Fuzz-Gen 官方管线与质量度量（S6）

**精确机制**：Fuzz Introspector 先挑"运行时覆盖低但 reachable 高潜力"的函数→动态拼 prompt（项目内 1 个既有 target 示例 + OSS-Fuzz 其他项目 2 个示例 + FuzzedDataProvider 用法 + 反模式清单）→编译失败用固定结构 prompt 迭代修（"先解释原因再输出完整代码"）→质量度量三件套：**编译通过 / 短时间内崩溃（=很可能错误调用的信号）/ 相对现有人工 target 的新覆盖 diff**。还显式检查"生成的 target 是否真的调用了目标函数"，没调用就报错回喂。

**为什么对 VulnAgent 有用**：libdeflate v3 空 harness 事件的直接对照——"是否真的调用了目标函数"应该是生成后第一道机器检查，LLM 自己声称不算数。

**接入点**：`src/vulnagent/automation/harness_gen.py` 的 `validate_harness()` 增加：①AST/文本检查目标函数调用存在；②smoke 运行是否秒崩（错误调用信号）；③相对 ProgramIndex 的新覆盖 diff。`fuzz/coverage_reporter.py` 出覆盖 diff。**成本 S / 收益高 / P0**。

### 2.10 Fuzz Introspector：静态可达 vs 动态命中分离（S13）

**精确机制**：对每个 fuzzer 计算**静态可达性**（从 harness 入口沿 call graph）与**动态覆盖**的差距；标注 fuzz blocker（哪个条件分支阻碍了覆盖）；`analysis_get_optimal_targets`=可达函数中按重叠最小化选 top 目标；并显式警告"动态覆盖函数数 > 静态可达函数数"说明静态分析不精确（此时以动态数为准）。

**为什么对 VulnAgent 有用**：直接治 P0-3——我们把 llvm-cov 插桩全集当 reachable。Fuzz Introspector 的口径：插桩全集 ≥ 静态可达 ⊇ 动态命中，三层分开命名，静态不准时以动态为准并记录 unavailable。

**接入点**：`src/vulnagent/research/reachability.py`、`reachable_gap.py`、`entrypoint_coverage.py` + `automation/episode_runner.py` 的覆盖导出：三层口径落库（instrumented/universe、static_reachable、dynamic_hit），seed gate 只认 dynamic_hit 增量。**成本 S–M / 收益高 / P0**。

### 2.11 EnIGMA：agent 行为教训（S11）

**精确机制**：交互式 REPL 工具（gdb/服务器连接）+ 长输出 summarizer；发现 **soliloquizing**（模型不与环境交互、自己编造观测）；成功案例 20 步内完成，失败则空耗到底——agent 很少主动放弃，预算耗尽才停。

**接入点**：`src/vulnagent/research/turn_controller.py`——每回合观测必须来自受控执行 Adapter 的真实返回，对"模型声称的运行结果"做来源标记；回合预算与"无新信息即停止"语义写入控制器。**成本 S / P2**。

### 2.12 GPTrace：LLM embedding 崩溃去重（S12）

对崩溃的多种数据来源计算 embedding 向量做聚类，30 万崩溃输入、50 个 ground-truth 标签上优于手工启发式。**接入点**：`research/crash_cluster.py`——在签名桶之上加 embedding 二级聚类。**成本 S / P2**。注意：embedding 模型调用走 llm/ 抽象层。

---

## 3. 总表：机制 × 来源 × 瓶颈 × 接入点 × 成本 × 优先级

| # | 机制 | 来源 | 解决的瓶颈 | 接入点文件 | 成本 | 优先级 |
|---|---|---|---|---|---|---|
| M1 | Four Principles P1–P4 + 对抗探针（harness fuzzing 前正确性门禁） | S4 | harness 合法率低、假崩溃（P0-1） | automation/harness_gen.py、research/program_index.py、verification/fp_gate.py+internal_gate.py、automation/episode_runner.py | M | **P0** |
| M2 | Function Analyzer 四类约束注入生成 prompt | S5 | harness 合法率低 | automation/harness_gen.py、harness_repair.py、research/input_recipe.py | S | **P0** |
| M3 | Crash Validation Agent：崩溃入口可行性复核（过滤 57–65% 假阳性） | S5 | 假阳性、判定权旁落 | verification/internal_gate.py、fp_gate.py（结论结构化，不越权改状态） | S–M | **P0** |
| M4 | 生成后机器检查：目标函数真被调用 + 秒崩信号 + 覆盖 diff | S6 | 空 harness 入库（libdeflate v3） | automation/harness_gen.py validate_harness、fuzz/coverage_reporter.py | S | **P0** |
| M5 | 静态可达/动态命中三层分离（插桩全集≠可达） | S13 | P0-3 覆盖口径错误 | research/reachability.py、reachable_gap.py、entrypoint_coverage.py、automation/episode_runner.py | S–M | **P0** |
| M6 | Task 统一预算账本（LLM/编译/执行分类型记账、阶段额度从总额扣） | S3 | P0-4 预算翻倍 | research/run_campaign.py、bounded_propagation.py | M | **P0/P1** |
| M7 | 崩溃签名桶 + 多 LLM 多数投票二级去重 | S3、S12 | crash_cluster 粗糙 | research/crash_cluster.py、verification/crash_signature.py | S | P1 |
| M8 | 补丁四准则 + 提交前宽 POV 复测 + ccache | S3、S2 | 补丁验证弱 | verification/patch_regression.py、replay_backed_verifier.py | M | P1 |
| M9 | 覆盖切片提问→BaseLLM 定向种子→seed gate 入库（不做 RL 训练） | S7 | 种子质量差、覆盖平台期 | research/coverage_gap_analyzer.py、fuzz/seed_proposal.py、research/guided_seeds.py | M | P1 |
| M10 | VulTrial 式对立论证（发现主张 vs normal-usage 辩护 vs 裁判） | S10 | 复核可信度、F0.3 口径 | verification/llm_judge.py、rca_agent.py、fp_gate.py | M | P1 |
| M11 | 目标准入权重：C/内存安全攻击面、已有 harness 数、Fuzz Introspector 数据 | S2、S13 | 0day 选目标盲目 | research/target_admission.py、variant_risk_scorer.py | S | P1 |
| M12 | 三阶段研究回路：上下文装载→假设-实验-观测→修正；无新信息即停；观测来源防 soliloquizing | S9、S11 | 研究回合退化 | research/turn_controller.py、hypothesis.py | S | P1 |
| M13 | LLM 预测调用栈引导有向 fuzz（crash 后定向调度） | S8 | 触发已定位漏洞慢 | fuzz/directed_fuzzer.py、energy_scheduler.py | M | P2 |
| M14 | 语料老化清理 + LLM "差一步"输入进共享语料 | S3 | 语料膨胀/利用率 | fuzz/libfuzzer_adapter.py、research/corpus_accumulator.py | S | P2 |

## 4. 可落地改进点（≥10）与最优先 3 个

可落地改进点即上表 M1–M14（共 14 个）。每个均遵守工程约束：LLM 调用走 `src/vulnagent/llm/` BaseLLM；新能力以 Protocol→Adapter→bootstrap 装配→真实消费者方式接入；不新建第二套编排/报告；发现端只产 CANDIDATE，确认权留 VerificationAgent；仅授权 OSS 目标、不做武器化利用链。

**最优先 3 个及理由：**

1. **M1+M4：harness 正确性门禁（Four Principles 源码级检查 + 生成后机器三检）。**
理由：课程审查 P0-1 是当前第一可信度问题（uavs3d v6 / oniguruma v2 / libdeflate v3 三个已存案例全属此类）。QuartetFuzz 实证：fuzzing 前检查拦截 58 起 harness 诱导崩溃、终态假阳性率 4.8%；OSS-Fuzz-Gen 的"是否真的调用了目标函数+秒崩信号+覆盖 diff"三检成本最低（S）。两者组合直接把"编译过"升级为"用法合法"，且全部落在现有 harness_gen.py / ProgramIndex / episode_runner 链路内，不新建模块。

2. **M3+M10：崩溃可行性与对立论证复核（VerificationAgent 内）。**
理由：假阳性过滤 57–65%（S5）与 F0.3 precision 优先（S10）说明"独立复核"是我们最高杠杆的判定质量来源。它把 VerificationAgent 从"重跑一遍"升级为"normal-usage 辩护式复核"，完全符合 AGENTS.md 状态权限（复核产出 feasible/infeasible/unknown 结构化结论，状态应用仍在 VerificationAgent），还顺带治"零 OSV 结果自动标 novel"的同类过度断言。

3. **M5+M6：覆盖三层口径分离与 Task 统一预算。**
理由：M5 把插桩全集/静态可达/动态命中分开（Fuzz Introspector 口径），是 seed gate、W4 语料闭环和 P0-3 修复的地基；M6 把第二次 EpisodeRunner 全额预算的漏洞补上（S3 的"够不到漏洞白烧 API"教训）。两者都是"把已有数字改对"而非新增能力，工程量小（S–M）、对后续所有研究回合决策的可信度影响最大。

## 5. 明确不建议借鉴的点及原因

1. **R1-Fuzz 的 RL 后训练阶段（GRPO/Verl 训练 7B 模型）**：需要 GPU 训练基础设施与离线数据集构建，本环境无授权、无课程必要；且我们只需其"提问构造"思想，训练产物对单目标课程任务不划算。
2. **ATLANTIS 八 patcher ensemble + 百 VM 分布式**：课程规模下单条"生成-验证"回路已够；多引擎并行 seed 共享（fuzz/multi_engine_scheduler.py）保留轻量抽象即可，不堆引擎数量。
3. **FuzzingBrain 的多厂商模型 fallback 级联（Anthropic/Google/OpenAI 轮询）**：我们的 LLM 统一走 llm/ BaseLLM 配置，fallback 语义在 BaseLLM 层表达，不复制其路由框架。
4. **Big Sleep Phase 3 的 exploit/PoC 武器化构建**：与 AGENTS.md §11 研究边界（仅授权源码审计、受控触发、不做武器化利用链、ExploitGym 另行安排）直接冲突；借三阶段回路思想，不借 exploit 开发。
5. **OSS-Fuzz-Gen 全量 bottom-up 逐函数生成（1555 函数规模）**：我们当前瓶颈是合法性不是覆盖率；应先做 QuartetFuzz 的"公开 API 优先 + P3 边界"，而非无差别对中间函数批量造 harness（其自身 70% 假阳性即为此路线代价）。
6. **SoK 中 TB/TI/LC 的稳定性教训反过来提醒**：不要在预算/磁盘治理（工作目录、构建产物限额）做软约束——这不是"不借鉴某项技术"，而是把稳定性作为硬门禁。
7. **MacGyver/Chimera/Moonlighter/FuzzLSM/NeuroLog/Sanopticon 等本轮未取到一手原文的工作**：不凭二手描述写机制，列入下轮调研清单。

---

## 附：调研执行说明

- 精读一手资料：S1（摘要+S2 全文转述交叉）、S2、S3、S4、S5、S6、S7、S9（TheHackerNews+官方演讲转述，博客原文本环境无法直连）、S10、S11、S13 共 11 组（其中 S2/S3/S4/S5/S7/S10/S11 为全文级精读，超过"≥8 篇"要求）。
- 本报告未改动 src/ 任何代码；接入点为设计建议，落地须遵守 AGENTS.md §16 的"Protocol→Adapter→bootstrap→真实消费者→结果回流→组合验收"顺序。
