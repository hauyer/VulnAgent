# 学术前沿 AI 辅助漏洞挖掘系统调研（2024–2026）

调研日期：2026-10-15。
用途：与 VulnAgent 主链（libFuzzer + ASan/UBSan + 本地 ollama 7B 一次性生成 harness，无假设修正、无 RL 调度、replay 停在 deferred）做差距对照。
范围限定：学术系统与 Google 公开 agent 项目；AIxCC 决赛队已在 `aixcc_finalist_closed_loop_research.md` 调研，本文不重复。
每个系统按六维作答：目标 / 闭环 / AI 角色 / fuzz 引擎 / 验证 / 战绩。关键事实附 arXiv 号或 URL。

---

## 0. 一句话总览

| 系统 | 目标程序 | 闭环 | AI 具体干什么 | fuzz 引擎 | 真实验证 | 公开战绩 |
|---|---|---|---|---|---|---|
| NeuroLog (2026) | C/C++ 源码库 | 全自动（静态→SMT→合成 crash） | LLM 逐函数抽数据流事实 + 据 SAT 模型写 crash 输入 | 无 fuzzer，纯静态+SMT+定向合成 | Z3 可行性 + ASan harness | 8 个 CVE 级问题端到端复现；libarchive HEAD 5 个内存错误（4 个未报告） |
| Fuzz4All (ICSE'24) | 编译器/SMT solver/JVM 等"语言输入"系统 | 全自动 LLM fuzz 循环 | LLM 本身即输入生成+变异引擎，覆盖率反馈回灌 prompt | 无 AFL/libFuzzer，LLM-as-fuzzer | SUT 崩溃 + 开发者确认 | 98 bug，64 个开发者确认此前未知 |
| LLM-Driver 实证研究 (ISSTA'24) | 30 个 C 项目 86 个 harness 题 | 人在环 study | LLM 生成 fuzz driver（harness）代码 | 生成的 driver 喂给传统 fuzzer（3.75 CPU-年） | 与 OSS-Fuzz 工业 driver 对比 fuzzing 结果 | 最佳配置 91% (78/86) 题目产出可编译 driver；结论喂给 Google OSS-Fuzz-Gen |
| LLAMAFuzz (AST'26) | 结构化输入 C/C++ 程序（Magma + 真实程序） | 全自动 greybox + LLM 输入循环 | 预训练 LLM 懂格式 + 配对种子微调学结构化变异 | 类 AFL++ greybox，LLM 产出喂 corpus | Magma bug 触发/到达基准 | 比最强对手平均多 41 个 bug；47 个 unique bug；分支覆盖比 AFL++ 高 27.19% |
| R1-Fuzz (2025) | 编译器/解释器/数据库等约束密集文本输入 | 全自动 RL-post-trained LM fuzz 循环 | RL 后训练 7B 小模型做深度语义输入生成（非 prompt） | LLM 中心式文本 fuzz | 覆盖率 + 真实目标崩溃 | 比 SOTA fuzzer 覆盖率高 75%；发现 29 个此前未知漏洞 |
| GPTrace (ICSE'26) | 任意 fuzz campaign 的 crash 分流 | 全自动后处理 | LLM embedding + HDBSCAN 密度聚类做 crash 去重 | 正交于 fuzzer（消费其输出） | 14 个真实目标、50 个 ground-truth 标签、30 万+ crash | 明显优于手工 stack-trace 相似度及更复杂 SOTA |
| Big Sleep / Naptime (Google, 2024–2026) | SQLite、Chrome V8、图形组件等大型 C/C++ 代码库 | 半自主 agent（工具+沙箱+人审上报） | LLM 模仿人类研究员：读码、找已知 bug 变体、写并跑 PoC、上报 | 不以 fuzz 为主；另有 LLM 改进 ClusterFuzz | 沙箱跑 PoC + ASan + 人工复核后上游上报 | 2024-11 SQLite 可利用 stack buffer underflow；持续发现多个真实漏洞；Chrome 两个版本借 AI 修 1072 个安全 bug |
| ELFuzz (USENIX Sec'25) | 待 fuzz 的 SUT | 全自动 fuzzer 演化 | LLM 对"fuzzer 空间"做程序合成，演化 fuzzer 本身 | 自合成 generation-based fuzzer | 覆盖率引导演化 | USENIX Sec'25 收录 |

---

## 1. NeuroLog —— 神经符号漏洞发现（LLM 事实 + Datalog + SMT）

- 论文：arXiv:2606.00669《NeuroLog: Reasoning You Can Audit — Neuro-Symbolic Vulnerability Discovery via LLM Facts, Datalog, and SMT》，Sanjay Rawat，2026-05-30 提交。URL: https://arxiv.org/abs/2606.00669
- **目标**：C/C++ 源码库。实测 stb、cJSON、libxml2、FFmpeg demuxer 切片、curl 8.3.0、libarchive HEAD。
- **闭环**：端到端、无需完整 build（build-free）。流水线：LLM 一次读一个函数，把数据流写成类型化事实（typed facts）→ Soufflé Datalog 规则网把事实组合成跨函数发现 → Z3 SMT 后处理剔除不可行发现，并对每个存活发现返回 SAT model → 第二个 LLM agent 读 SAT model，写一个产生候选 crash 输入的 Python 程序 → AddressSanitizer harness 验证。另从少量 corpus seed 提取运行时范围不变量，近乎零成本收紧 SMT 问题。
- **AI 角色**：LLM 只做它擅长的两件事——(a) 函数局部数据流事实抽取；(b) 据 SAT model 合成 crash 输入代码。跨函数组合与可行性判定交给 Datalog+SMT，不让 LLM 自由发挥下结论。核心设计哲学："SAT model 是工件（喂给 crash 合成），而不是 yes/no 判定"；"Reasoning you can audit"。
- **fuzz 引擎**：**没有 fuzzer**。纯静态+SMT+定向 crash 合成；只拿 3 个 Matroska seed 提范围不变量，不跑 fuzz loop。
- **验证**：Z3 可行性过滤 + ASan harness 跑 LLM 合成的输入。stb 上 crash 合成只用 2 次 LLM 迭代就把一个静态发现变成 102 字节的 stb_vorbis crash，**全程不跑 fuzzer**。
- **战绩**：
  - 在 stb/cJSON/libxml2/FFmpeg demuxer/curl 8.3.0 上端到端重新发现 8 个 CVE 级问题，含 CVSS 9.8 的 SOCKS5 heap overflow（CVE-2023-38545），全部 ASan 确认。
  - libarchive HEAD 上新挖出 5 个内存安全 bug（cpio reader 与 XAR/WARC/7zip writer），其中 4 个此前未报告；已上报上游，多个修复已合并；cpio use-after-free 在 7 小时内被上游确认。
  - 成本：stb 上事实抽取约 37 秒、$0.005；3 个 seed 的不变量过滤剔除了 FFmpeg demuxer 可行集的 13.2%。
- **对 VulnAgent 的镜子**：VulnAgent 是"URL → 直接 fuzz"，没有任何跨函数静态收窄；NeuroLog 证明 LLM 不做 verdict、只做事实抽取和代码生成，把最难的跨函数/可行性交给 Datalog+SMT，可以从源码直接走到 102 字节 crash。

## 2. Fuzz4All —— LLM 即通用 fuzz 引擎

- 论文：arXiv:2308.04748，ICSE 2024。UIUC Lingming Zhang 组 + Meta CRI（Michael Pradel）。URL: https://arxiv.org/abs/2308.04748
- **目标**：吃"程序/形式语言输入"的系统——编译器、运行时引擎、约束求解器、带 API 的库。9 个 SUT，覆盖 C/C++/Go/SMT2/Java/Python 六种语言。典型对象 GCC、Clang、Z3、CVC5、OpenJDK、Qiskit。注意：不是二进制文件格式解析器，而是语言输入 fuzzing。
- **闭环**：全自动 LLM fuzzing loop。autoprompting 技术自动构造适配 SUT 的 prompt；每轮用覆盖率反馈迭代更新 prompt，生成新输入。
- **AI 角色**：**LLM 本身就是输入生成器和变异引擎**，不接 AFL/libFuzzer 的变异；多样性和现实感来自 LLM 在多语言语料上的训练。
- **fuzz 引擎**：无传统 greybox 变异器，LLM-as-fuzzer，语法/规约驱动。
- **验证**：SUT 崩溃/sanitizer 退出；开发者确认是否为未知 bug。
- **战绩**：六种语言上覆盖率都超过语言专用 fuzzer；在 GCC/Clang/Z3/CVC5/OpenJDK/Qiskit 共发现 98 个 bug，其中 64 个被开发者确认是此前未知 bug。
- **对 VulnAgent 的镜子**：VulnAgent 的 ollama 7B 只一次性生成 harness，生成完就不再参与循环；Fuzz4All 把覆盖率反馈持续回灌 prompt，让 LLM 在 loop 里迭代。

## 3. LLM fuzz driver 生成的系统实证（OSS-Fuzz-Gen 的学术源头）

- 论文：arXiv:2307.12469《How Effective Are They? Exploring Large Language Model Based Fuzz Driver Generation》，Cen Zhang 等，ISSTA 2024。URL: https://arxiv.org/abs/2307.12469
- **目标**：30 个广泛使用的 C 项目，86 个 harness/driver 生成题。
- **闭环**：系统评测研究（人在环），不是一个跑起来的系统；5 个 SOTA LLM × 6 种 prompt 策略 × 5 种温度，共生成 736,430 个 driver，烧掉 0.85B token（$8000+），并做了 3.75 CPU-年的 fuzzing 对照。
- **AI 角色**：LLM 根据 API 签名/文档生成 fuzz driver（harness）源码。
- **fuzz 引擎**：生成的 driver 喂回传统 fuzzer 跑真实 fuzzing，与工业 OSS-Fuzz driver 比结果。
- **验证**：fuzzing 产出（覆盖/崩溃）与工业 driver 对比。
- **战绩/结论**：
  - 最佳配置（gpt-4-0613 + ALL-ITER-K + temp 0.5）约解决 91%（78/86）题目。
  - 三个有用设计：**重复提问、给示例（few-shot）、迭代式提问**；LLM 对细节繁复的 API 仍然吃力。
  - LLM 生成的 driver fuzzing 结果可与工业 driver 打平，但需要扩展覆盖的 API 范围、并加 semantic oracle 才能抓到逻辑 bug。
  - 结论直接改进了 Google 的 OSS-Fuzz-Gen 工业项目。
- **对 VulnAgent 的镜子**：VulnAgent 用本地 7B 一次性出 harness，没有编译错误反馈循环、没有 few-shot、没有重试迭代——正是这篇论文里证明最有效的三件事都没做。

## 4. LLMFuzz / TrrAnFtuzz —— LLM 做 DL 库 zero-shot fuzz

- 论文：arXiv:2212.14834《Large Language Models are Zero-Shot Fuzzers: Fuzzing Deep-Learning Libraries via Large Language Models》。URL: https://arxiv.org/abs/2212.14834
- **目标**：深度学习库（Python，动态类型，tensor 形状/约束复杂）。
- **闭环**：全自动。LLM 零样本直接生成调用 DL API 的 Python 脚本作为 fuzz 输入，执行即测试。
- **AI 角色**：LLM 利用训练语料里大量 DL API 调用样本，直接生成合法 API 调用序列作为测试程序。
- **fuzz 引擎**：无传统变异器，LLM 生成的程序直接执行。
- **验证**：DL 库崩溃/oracle。
- **战绩**：在真实 DL 库上发现 bug（该方向开山作之一）。
- **对 VulnAgent 的镜子**：证明 LLM 当"输入程序生成器"在 API 调用型目标上可行；但 VulnAgent 目标是二进制文件格式解析，不是 API 调用型，Fuzz4All/LLAMAFuzz 更对口。

## 5. LLAMAFuzz —— LLM 增强 greybox fuzzing（结构化输入）

- 论文：arXiv:2406.07714，Hongxiang Zhang、Yuyang Rong、Yifeng He、Hao Chen（UCLA），AST 2026。URL: https://arxiv.org/abs/2406.07714
- **目标**：吃结构化数据的 C/C++ 程序。在 bug-based 基准 Magma 和一批真实开源程序上评测。
- **闭环**：全自动。LLM 基于预训练知识理解数据格式、生成/变异合法结构化输入，喂给 greybox fuzzer 的 corpus。
- **AI 角色**：(a) 用 LLM 预训练知识做数据格式转换与生成；(b) **用配对变异种子微调 LLM**，让它学会结构化格式和变异策略。随机变异器在结构化数据上受限，专用 grammar fuzzer 吞吐低——LLM 补这个空。
- **fuzz 引擎**：类 AFL++ greybox，LLM 作为输入生成/变异层喂 corpus。
- **验证**：Magma（bug trigger / bug reached）+ 真实程序分支覆盖。
- **战绩**：比最强对手平均多触发 41 个 bug；全部试验共发现 47 个 unique bug；真实程序集上分支覆盖比 AFL++ 平均高 27.19%。
- **对 VulnAgent 的镜子**：VulnAgent 用 base ollama 7B 零样本，没有任何针对目标格式的微调/配对种子学习；LLAMAFuzz 证明"微调过的 LLM 变异器 + greybox"在 Magma 这种带 ground-truth bug 的基准上能稳定跑赢 AFL++。

## 6. R1-Fuzz —— RL 后训练小模型做文本 fuzz 输入生成

- 论文：arXiv:2509.20384《R1-Fuzz: Specializing Language Models for Textual Fuzzing via Reinforcement Learning》，Jiayi Lin、Liangcai Su、Junzhe Li、Chenxiong Qian，2025-09-21。URL: https://arxiv.org/abs/2509.20384
- **目标**：编译器、解释器、数据库引擎等吃文本输入、语法语义约束复杂的目标。
- **闭环**：全自动。先构造数据集，对一个低成本 LM 做 RL 后训练；再把专模（R1-Fuzz-7B）紧嵌进 fuzzing workflow。两个核心技术：**coverage-slicing 问题构造**（把深层程序逻辑切成合理的小问题）和**距离奖励**（给 RL 细粒度反馈）。
- **AI 角色**：不是 prompt 出来的大模型，而是**被 RL 后训练专门化的 7B 小模型**，在 fuzzing 时推理深层程序语义来生成输入。论文明确动机之一是"大模型成本高"，所以把成本压在小模型上。
- **fuzz 引擎**：LLM 中心式文本 fuzz，与 fuzzing loop 紧耦合。
- **验证**：真实目标上的覆盖率与崩溃。
- **战绩**：R1-Fuzz-7B 在真实 fuzzing 中匹敌甚至超过大模型；比 SOTA fuzzer 覆盖率最高提升 75%；**发现 29 个此前未知漏洞**。
- **对 VulnAgent 的镜子**：VulnAgent 的 ollama 7B 是裸 base 模型零样本用；R1-Fuzz 证明 7B 这个量级只要用 RL 后训练专门化，就能在约束密集目标上干翻大模型和 SOTA fuzzer。这是"小模型 + 训练"路线，不是"小模型 + prompt"路线。

## 7. GPTrace —— LLM embedding + HDBSCAN 做 crash 去重

- 论文：arXiv:2512.01609《GPTrace: Effective Crash Deduplication Using LLM Embeddings》，Herter、Ahlrichs、Açilan、Horsch，ICSE 2026（2026-04 里约）。URL: https://arxiv.org/abs/2512.01609
- **目标**：**任何 fuzz campaign 产出的 crash 分流**——本身不是 fuzzer，是后处理。评测集：14 个目标、50 个 ground-truth 标签、30 万+ crashing inputs。
- **闭环**：全自动后处理 workflow，接在 fuzzer 后面。
- **AI 角色**：用 LLM embedding 模型对 crash 相关多源数据（stack trace 等）算 embedding 向量，喂给 **HDBSCAN 密度聚类**做 crash 分组。取代手工 stack-trace 相似度度量。
- **fuzz 引擎**：正交，消费已有 fuzzer 的 crash 输出。
- **验证**：在带 ground-truth 标签的真实 fuzz campaign 数据上，对比手工 stack-trace 方法和更复杂的 SOTA 去重。
- **战绩**：去重结果明显优于手工 stack-trace 比较，也好于更复杂、灵活性更差的 SOTA 方法；规模 30 万+ crash / 50 标签 / 14 目标。
- **对 VulnAgent 的镜子**：VulnAgent 目前 crash 直接堆积，replay 停在 deferred，没有任何语义聚类；GPTrace 是一个**纯后处理、低成本、可在课程里实现**的增强点。

## 8. Big Sleep / Project Naptime —— Google Project Zero + DeepMind 的自主漏洞研究 agent

- 来源：Google Security Blog / Project Naptime 2024-06；Big Sleep 2024-11；Google Cloud Blog 2026-05；The Keyword 2025-07；BleepingComputer 2026-07。URLs:
  - https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/
  - https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access/
  - https://www.bleepingcomputer.com/news/google/google-says-ai-helped-chrome-fix-1-072-security-bugs-in-two-releases/
  - 综述见 arXiv:2507.00829《On the Surprising Efficacy of LLMs for Penetration-Testing》
- **目标**：大型 C/C++ 代码库——SQLite、Chrome V8、图形组件。主打**已知 bug 变体（variant）发现**。
- **闭环**：半自主 agent。Naptime 框架给 LLM（Gemini 1.5 Pro）一套模仿人类研究员的工具：code browser、debugger、reporter、跑 Python 脚本并录输出的沙箱。Big Sleep 演化成 agent：读源码 → 识别漏洞模式/找已知 bug 变体 → 写并执行 test case → 确认 bug → 上报。用采样策略让多条独立 trajectory 并行探索多个漏洞假设，而不是单条高层规划链。
- **AI 角色**：LLM 是自主研究员——假设生成、代码导航、PoC 编写与执行、初步分诊；不是 fuzz 引擎。（Google 另一条线自 2023 起用 LLM 改进 ClusterFuzz/OSS-Fuzz。）
- **fuzz 引擎**：不以 fuzz 为主，是 agent 驱动的人工式分析 + 定向 PoC。
- **验证**：沙箱里跑 PoC + sanitizer；人工复核后才上报上游。
- **战绩**：
  - 2024-11 首个真实世界漏洞：SQLite 中一个可利用的 stack buffer underflow（此前人类和传统 fuzzer 都没抓到）。
  - 2025 年持续发现多个真实漏洞，超出预期；并辅助发现一个即将被威胁行为者利用的漏洞，GTIG 提前切断。
  - Chrome 两个发布版借 AI 修了 1,072 个安全 bug；在 V8 和图形组件找到缺陷。
  - 后续 CodeMender（DeepMind）做"检测-修复"agent，2026 年 Preview。
- **开源**：**否**，私有系统。
- **对 VulnAgent 的镜子**：这是"LLM agent + 工具集 + 沙箱 + 上游上报闭环"的工业天花板。VulnAgent 的 AgentMessage/Orchestrator 架构方向一致，但没有 debugger/code-browser 工具集、没有变体狩猎策略、没有上游上报与确认闭环。

## 9. 其他值得一记的 2024–2026 工作

- **ELFuzz**（USENIX Security 2025，Chuyang Chen 等）：LLM 在"fuzzer 空间"上做程序合成，从最小种子 fuzzer 出发，靠覆盖率引导全自动 LLM 演化生成专属 fuzzer。URL: https://www.usenix.org/conference/usenixsecurity25/presentation/chen-chuyang
- **Sedar**（Fu et al., 2024）：LLM 把其他 DBMS 的测试用例适配迁移到目标 DBMS，生成高质量初始 seed，提升 DBMS fuzzing 的覆盖与漏洞发现。见 arXiv:2506.17642 综述。
- **LLM-Synthesized Input Generators**（USENIX Sec'25，Zhang Kunpeng 等）：观察到大多数二进制文件可用 Python 库（PIL/CV2 等）生成，而这些库文档大概率在 LLM 训练语料里，于是让 LLM 合成二进制文件生成器，低成本覆盖 UNIFUZZ/FuzzBench/MAGMA 里的非文本输入格式。URL: https://www.usenix.org/system/files/conference/usenixsecurity25/sec25cycle1-prepub-1291-zhang-kunpeng.pdf
- **Semantic-Aware Fuzzing**（arXiv:2509.19533，2025-09）：把 reasoning LLM（Llama3/DeepSeek-R1/Gemma3）和 AFL++ 接在 Google FuzzBench 上，用 CoT 让变异过程可解释、减少无效变异。
- **Dynamic Multi-Fuzzer Scheduling via RL**（S&P 2025 poster）：离线 RL 学策略，在 AFL++（变异）和 Angora（约束求解）之间动态切换以提覆盖。

---

## 10. 与 VulnAgent 主链的逐项对照

VulnAgent 现状（按仓库口径）：目标 C/C++ 开源解析器（文件格式/编解码库）；URL→ingest→harness 生成→fuzz→crash→replay→verdict，半自动需人工；本地 ollama 7B 一次性生成 harness（不可靠），不做假设修正；libFuzzer+ASan/UBSan；自动 replay vuln-vs-fixed 但停在 deferred；战绩 uavs3d 4 个疑似 novel heap-buffer-overflow READ、VVdeC 2 个已知复现、libmspack 已知 CVE。

| 维度 | VulnAgent | 前沿做到的 | 差距性质 |
|---|---|---|---|
| AI 是否在 loop 里 | ollama 7B 一次性出 harness，之后不再参与 | Fuzz4All 覆盖率回灌 prompt 迭代；NeuroLog SAT model 回灌 crash 合成；LLAMAFuzz 微调变异器持续喂 corpus | **课程可补** |
| 静态收窄/假设修正 | URL 直接 fuzz，无跨函数分析 | NeuroLog：LLM 抽事实 + Soufflé Datalog 跨函数组合 + Z3 可行性，2 次迭代出 102B crash，不跑 fuzzer | 理念课程可补，完整 Datalog+SMT 是工业工程量 |
| crash 分诊/去重 | crash 堆积，replay deferred，无语义聚类 | GPTrace：embedding+HDBSCAN，30 万 crash 上跑赢手工 stack-trace 方法 | **课程可补（纯后处理）** |
| 本地模型是否专门化 | base ollama 7B 零样本 | R1-Fuzz-7B RL 后训练后覆盖率+75%、29 未知漏洞；LLAMAFuzz 配对种子微调后比 AFL++ 多 41 bug | 工业级（需 GPU/数据集/训练基建） |
| harness 生成策略 | 单次 prompt | ISSTA'24 实证：重复提问 + few-shot + 迭代式 + 编译错误反馈最有效（91% 通过率） | **课程可补** |
| 验证闭环 | replay vuln-vs-fixed 已设计但停在 deferred | NeuroLog ASan 端到端确认；Big Sleep 沙箱 PoC + 上游 7 小时确认 | **课程可补（把已设计的闭环跑完）** |
| 战绩规模 | 4 疑似未确认 + 2 已知复现 + 1 已知 CVE | Fuzz4All 64 未知；R1-Fuzz 29 未知；LLAMAFuzz 47 unique；NeuroLog 4 未报告并上游合并；Big Sleep SQLite CVE | 工业级（需模型预算/月级 fuzz 时长/上游信誉） |

---

## 11. 结论：三个最大差距、两个最值得补、课程 vs 工业分界

**最大的三个差距：**

1. **AI 不在闭环里，只是一次性 harness 生成器。** VulnAgent 的 ollama 7B 出完 harness 就离场，覆盖率/崩溃/编译错误都不回灌。前沿（Fuzz4All 覆盖率回灌 prompt、NeuroLog SAT model 驱动 crash 合成、LLAMAFuzz 微调变异器、R1-Fuzz 把模型训成 loop 组件）全部把 LLM 放在一个有反馈的迭代环里。
2. **没有假设收窄，从 URL 直接跳到盲 fuzz。** 前沿要么用静态/神经符号（NeuroLog 的 LLM 事实 + Datalog + Z3）先把"哪里可能漏"收窄到一个具体位置再合成输入，要么用 RL/微调让模型带着程序语义生成输入。VulnAgent 既无静态收窄，也无假设修正。
3. **crash 后处理与验证闭环断了。** GPTrace 证明 embedding+HDBSCAN 能廉价地把 30 万 crash 聚类成可分诊的组；NeuroLog/Big Sleep 都端到端走到 ASan 确认/上游合并。VulnAgent 的 vuln-vs-fixed replay 已经设计出来却停在 deferred，crash 没有语义去重，4 个疑似 uavs3d 发现始终停在"疑似"。

**最值得补的两个差距（投入产出比最高）：**

1. **把已设计的 vuln-vs-fixed replay/verdict 闭环跑完，并加 GPTrace 式 embedding+HDBSCAN crash 聚类。** 纯后处理、不需要 GPU、不需要重训模型，直接让 uavs3d 4 个疑似从"疑似"变成"确认/拒绝"，闭合仓库 Definition of Done 里"可复现证据"那一条。
2. **给 harness 生成加迭代反馈环**：编译错误回灌 LLM 重试 + few-shot 示例 + 覆盖率反馈微调 prompt（ISSTA'24 证明这三件事把 driver 通过率推到 91%）。不用换模型、不用训练，只改 orchestration。

**课程范围内能补的 vs 工业级补不了的：**

- 课程范围内能补（几周、ollama 7B + libFuzzer + ASan 即可）：
  - harness 生成迭代环（编译错误/覆盖率反馈回灌、few-shot、重试）；
  - crash embedding + HDBSCAN 去重（GPTrace 式后处理）；
  - 跑完 vuln-vs-fixed replay，把 candidate 推到 CONFIRMED/REJECTED；
  - 借 NeuroLog 思路做轻量版：让 LLM 先逐函数输出可疑 sink/source，再决定往哪个位置 seed，而不是全格式盲 fuzz（不接 Soufflé/Z3 也行，先做"LLM 假设 → 定向 seed"的最小环）。
- 工业级差距，课程阶段补不了（也不应硬补）：
  - R1-Fuzz 式 RL 后训练 / LLAMAFuzz 式配对种子微调（GPU 时、数据集构造、训练基建）；
  - NeuroLog 完整版 Soufflé Datalog 规则网 + Z3 SMT 求解（重型静态分析基建）；
  - Big Sleep 式自主 agent（code browser/debugger/sandbox 工具集 + 变体狩猎 + 上游上报信誉）；
  - 29/64/47 这个量级的未知漏洞战绩——需要模型预算、月级 fuzz 时长和上游沟通能力，不是课程周期内能兑现的。

---

## 参考链接汇总

- NeuroLog: https://arxiv.org/abs/2606.00669
- Fuzz4All: https://arxiv.org/abs/2308.04748 ，官网 https://fuzz4all.github.io/
- LLM fuzz driver 实证: https://arxiv.org/abs/2307.12469
- LLMFuzz/TrrAnFtuzz: https://arxiv.org/abs/2212.14834
- LLAMAFuzz: https://arxiv.org/abs/2406.07714
- R1-Fuzz: https://arxiv.org/abs/2509.20384
- GPTrace: https://arxiv.org/abs/2512.01609
- Big Sleep 2025 综述: https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/
- Big Sleep/CodeMender: https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access/
- Chrome AI 修 bug: https://www.bleepingcomputer.com/news/google/google-says-ai-helped-chrome-fix-1-072-security-bugs-in-two-releases/
- LLMs for pentesting 综述: https://arxiv.org/abs/2507.00829
- ELFuzz (USENIX Sec'25): https://www.usenix.org/conference/usenixsecurity25/presentation/chen-chuyang
- LLM 合成二进制生成器 (USENIX Sec'25): https://www.usenix.org/system/files/conference/usenixsecurity25/sec25cycle1-prepub-1291-zhang-kunpeng.pdf
- Semantic-Aware Fuzzing: https://arxiv.org/abs/2509.19533
- RL 多 fuzzer 调度 (S&P'25 poster): https://sp2025.ieee-security.org/downloads/posters/sp25posters-final6.pdf
