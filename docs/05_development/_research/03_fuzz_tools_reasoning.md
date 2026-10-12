# VulnAgent 技术调研：LLM 驱动 Fuzz、覆盖反馈 Fuzz、符号执行、最强静态/二进制工具、动态插桩与 LLM 推理范式

> 调研日期：2026-10-12
> 目的：为 V0.2/V0.3 选定「底层执行器 + 各能力域唯一最强工具 + LLM 推理骨架」，避免功能重复。
> 标注约定：
> - 【已验证事实】= 来自官方文档/论文/一手页面，已在本次调研中直接读到原文。
> - 【宣称】= 来自二手综述/博客/对比页，未在本次一手核实。
> - 「未查到可靠来源」= 本次未找到可信 URL，禁止编造。

---

## 0. 一句话总纲（先给结论，后给证据）

1. **底层覆盖反馈执行器：主用 libFuzzer（C/C++ 源码 harness），二进制无源码场景用 AFL++ 的 QEMU/Unicorn 模式兜底；Honggfuzz、syzkaller、boofuzz 只在各自窄场景（硬件覆盖反馈 / 内核 / 网络协议）保留，不进主链路。**
2. **LLM 不做变异，LLM 做「harness 生成 / 覆盖画像解读 / 种子与语法生成 / crash 归因」——这是 OSS-Fuzz-Gen 与 Fuzz4All 已经验证过的分工。**
3. **源码静态唯一首选 CodeQL（跨过程数据流），Semgrep 做快速规则兜底，Joern/tree-sitter 不进主链路。**
4. **二进制逆向唯一首选 Ghidra（Headless Analyzer + Python 脚本），angr 只在「需要符号执行 / 约束求解」时由 AI 按需调用，不做日常反编译主引擎。**
5. **动态插桩首选 Sanitizers（ASan/UBSan/MSan/TSan）+ Frida（无源码 hook）；QEMU user-mode 是 AFL++ 二进制模式的底座，不单独再接一层。**
6. **推理骨架：Plan-and-Execute（外层）+ ReAct（工具调用内层）+ Reflexion/Self-Refine（crash 修复循环）+ 假设驱动调试（Verification Agent 核心）；Tree-of-Thought 与 multi-agent debate 因 token 成本高，仅在「高风险冲突结果二次复核」时启用。**

---

## A. LLM 驱动 Fuzz / 测试生成

### A1. OSS-Fuzz-Gen（google/oss-fuzz-gen）—— 【已验证事实】

- 官方介绍页：<https://google.github.io/oss-fuzz/research/llms/target_generation/>
- 配套博客：<https://blog.oss-fuzz.com/posts/introducing-llm-based-harness-synthesis-for-unfuzzed-projects/>
- 代码：<https://github.com/google/oss-fuzz-gen>（仓库存在性为【宣称】，本次未直接 clone 验证）

**机制（已验证）：**
1. Fuzz Introspector 找出「低运行时覆盖、但高潜在可达性」的函数，输出 benchmark YAML。
2. 动态拼 prompt：项目内 1 个现有 target 示例 + 其他 OSS-Fuzz 项目 2 个示例 + FuzzedDataProvider 用法 + 反模式示例。
3. LLM 生成新 harness → 用 OSS-Fuzz 构建系统编译。
4. **编译失败则把 build log 喂回 LLM 迭代修复**（"Given the following code and its build error message, fix the code..."），多轮修复直到通过。
5. 质量指标自动计算：是否编译通过、是否立即 crash（误报信号）、**新行覆盖增量**。
6. 编译器 wrapper：关 warning、强制按 C++ 编译以便用 FuzzedDataProvider。

**真实战绩（已验证，来自官方页面）：**
- 31 个被测 OSS-Fuzz 项目中 **14/31** 成功编译出新 target 并提升覆盖。
- 覆盖增量区间 **0–31%**；按项目聚合排名：tinyxml2 +31%、cJSON +6%、expat +4%、libplist +4%、libxml2 +1%、elfutils +1%。
- 最佳案例：tinyxml2 行覆盖 **38% → 69%**，无人工干预。
- 用 OpenSSL 历史漏洞复盘：自动生成的 harness **重新触发了 CVE-2022-3602**（说明能覆盖到历史漏洞点）。
- 第三方汇总（Toolerific，【宣称】）：累计报告约 **30 个新 bug/漏洞**（cJSON OOB read、libplist OOB read 等），但本次未逐一核实对应 issue/CVE 链接。

**对 VulnAgent 的可复用点：**
- 「Fuzz Introspector 画像 → LLM 生成 harness → 编译错误自动回喂修复 → 覆盖增量做验收」这一闭环，正是我们 Fuzz Agent + Verification Agent 该照抄的骨架。
- 注意：OSS-Fuzz-Gen 自己也承认存在 **false positive crash**（HarnessAgent / FalseCrashReducer 论文指出），所以「LLM 生成的 harness 直接 crash」必须作为 Evidence 降级信号，不能算漏洞。

### A2. Fuzz Introspector —— 【已验证事实】

- 文档：<https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/>
- 在线画像平台：<https://introspector.oss-fuzz.com/>
- 源码：<https://github.com/ossf/fuzz-introspector>（【宣称】存在）
- readthedocs：<https://fuzz-introspector.readthedocs.io/en/latest/development/core.html>

**给 LLM 提供的代码画像（已验证）：**
- 每个函数的：签名、跨引用（xref）、源码、圈复杂度、调用树。
- **静态可达性 vs 动态覆盖**的差值——直接告诉你「哪些函数 reachable 但没被 fuzz 到」。
- 识别 fuzz blocker（构建/运行阻塞）。
- 输出 JSON，可直接作为 LLM 的 prompt 上下文。

**对 VulnAgent：** 这是「Fuzz Agent 决定下一步往哪个函数加 harness」的现成画像源，不必自研 call-graph+coverage diff。

### A3. Fuzz4All —— 【已验证事实】

- 官网：<https://fuzz4all.github.io/>
- 论文（ICSE 2024）：<https://arxiv.org/html/2308.04748v3/>，PDF：<http://lingming.cs.illinois.edu/publications/icse2024a.pdf>

**机制（已验证）：**
- 用 LLM 作为「输入生成器 + 变异器」，配合 autoprompting 技术自动构造 prompt。
- 目标不是二进制内存破坏，而是**编译器/解释器/语言处理器**这类「输入本身就是程序/源码」的系统（GCC、Clang、Z3、CVC5、OpenJDK、Qiskit）。

**战绩（已验证，论文摘要）：**
- 在 6 种语言、9 个真实 SUT 上，**比此前 SOTA 平均覆盖提升 36.8%**。
- 发现 **98 个 bug，其中 64 个被开发者确认为先前未知**。

**对 VulnAgent 的定位：** Fuzz4All 解决的是「语义输入（源码/SQL/协议文本）fuzz」，对我们 C/C++ 二进制内存破坏场景**不是主引擎**；但当目标是 Web/API/协议这类结构化文本输入时，它的「LLM 直接生成合法语法输入」思路可借鉴，**不要照搬它当内存 fuzz 引擎**。

### A4. ChatAFL / AFLNet（协议/网络服务）—— 【已验证事实】

- 论文：Meng, Mirchev, Roychoudhury, *Large Language Model guided Protocol Fuzzing*（NDSS 2024），Semantic Scholar 页：<https://www.semanticscholar.org/paper/4fcd49afa8d0a960c6d07aa4e7a37956f5307a8a>
- 中文解读（二手）：<https://blog.csdn.net/qq_33976344/article/details/137472900>

**机制（已验证）：**
- 把 LLM 引导的协议 fuzz 实现进 **AFLNet**（AFL 的有状态网络协议 fuzz 分支），叫 ChatAFL。
- LLM 从 RFC/文档中抽取**消息语法 + 状态转移**，构造合法消息序列、预测服务器响应码，驱动有状态探索。
- 维护一个推断状态机；种子若增加状态或代码覆盖则判为「interesting」。

**战绩（【宣称】，来自 Preprints.org 综述）：**
- 在 RTSP、FTP、SIP、SMTP、DAAP 五个协议的 6 个实现上，状态覆盖速度比基线快约 **6.1×**。

**对 VulnAgent：** 仅当目标是**有状态网络服务**时启用；普通 C/C++ 库 fuzz 用不上。底座仍应是 AFLNet/boofuzz，LLM 只做语法/状态补全。

### A5. 其他 LLM Fuzz 代表（择要）

| 名称 | 一句话机制 | 适用 | URL |
|---|---|---|---|
| **TitanFuzz** | LLM 学深度学习框架 API 约束，直接生成合法 API 调用序列 | DL 框架/库 API fuzz | 综述 <https://arxiv.org/html/2402.00350v1/> |
| **FuzzGPT** | 从历史 GitHub issue/PR 挖掘触发 bug 的代码片段，LLM 据此生成异常程序 | DL 库 edge-case | <https://arxiv.org/pdf/2304.02014v1> |
| **KernelGPT** | LLM 从内核文档/代码蒸馏出合法 syscall 规格，喂给 syzkaller | 内核 syscall fuzz | <https://arxiv.org/pdf/2401.00563v3.pdf> |
| **SyzGPT** | LLM 为低频 syscall（LFS）生成高质量种子 | 内核 fuzz | 综述提及，原文未单独核实 |
| **ChatFuzz** | chat mutator 从 seed 池挑种子，让 ChatGPT 生成格式相近的高质量变异 | greybox fuzz 种子增强 | <https://jhu066.github.io/files/chatfuzz.pdf> |
| **HyllFuzz** | greybox 卡在覆盖平台期时，用 LLM 对道路段代码切片生成可达新分支的输入 | 混合 fuzz | <https://abhikrc.com/pdf/Hyllfuzz_TSE_final.pdf> |
| **Blended-NS** | 本次**未查到可靠一手来源**，不采用 | — | — |

---

## B. 覆盖反馈 Fuzz 与符号执行（底层引擎候选）

### B6. 覆盖反馈 Fuzz 对比 —— 【已验证事实】为主

| 工具 | 定位 | 覆盖机制 | 语料最小化/崩溃去重 | 与 Sanitizer | 许可证 | URL |
|---|---|---|---|---|---|---|
| **libFuzzer** | LLVM 内置，C/C++ 源码 harness | 编译时插桩（8-bit 计数器） | 内置 corpus minimization、crash dedup | 原生链接 ASan/UBSan/MSan | Apache-2.0 with LLVM exceptions | <https://llvm.org/docs/LibFuzzer.html> |
| **AFL++** | AFL 最强 fork，benchmark 第一 | 编译插桩 + QEMU/Unicorn 二进制模式 + Intel PT | 内置 afl-cmin/afl-tmin、crash triage | 支持 | **AGPL-3.0-or-later**（harness 部分 Apache-2.0） | <https://aflplus.plus/> |
| **Honggfuzz** | 安全导向，多进程 | 软件 + 硬件（Intel PT/PMC）覆盖 | 内置 | 支持 | Apache-2.0 | <https://honggfuzz.dev/> |
| **syzkaller** | 内核专用 | 系统调用描述 + 覆盖反馈 | 内置 crash 去重、repo | KASAN/KMSAN | Apache-2.0 | <https://github.com/google/syzkaller> |
| **boofuzz** | 网络协议黑盒（Python DSL） | 无覆盖反馈，按协议模板变异 | 手动回调 | 否 | MIT | <https://boofuzz.readthedocs.io/> |
| **Eclipser** | greybox + concolic 混合 | AFL 语料上做符号求解补边 | — | — | 【宣称】开源 | 论文 OSDI'19，仓库本次未核实 |

**结论（态度明确）：**
- **AI 优先把 libFuzzer 当主底层执行器**：原因是 (a) 与 ASan/UBSan 链接最顺；(b) OSS-Fuzz-Gen / Fuzz Introspector 生态全部围绕它；(c) harness 是纯 C++，LLM 生成与修复最容易。
- **AFL++ 作为「无源码二进制」的唯一兜底**：QEMU/Unicorn 模式直接 fuzz 二进制，无需 harness；但注意 **AGPL-3.0 传染性**，VulnAgent 本身不静态链接它，只作为外部进程调用（Adapter 边界之后），合规。
- **Honggfuzz** 不进主链路：与 libFuzzer/AFL++ 功能高度重叠，唯一差异是硬件覆盖反馈，课程实验环境通常没有。
- **syzkaller** 仅当目标是 Linux 内核时启用，用户态目标用不上。
- **boofuzz** 仅当目标是无源码网络协议服务时启用，与 AFLNet 二选一（AFLNet 有覆盖反馈，优先）。
- **Eclipser/QSYM** 见 B7。

### B7. 符号执行 / 混合执行 —— 【已验证事实】

| 工具 | 能力 | 开销 | 适合 AI 在哪个环节调用 | URL |
|---|---|---|---|---|
| **angr** | 多架构二进制动态符号执行 + 静态分析（CFG、CFGFast、CG），Python 库，基于 VEX IR + Z3 | **慢**（大量 Python，状态爆炸；浮点支持弱） | 「已知 crash 地址/目标点，求能到达它的输入」时由 AI 定向调用，不跑全程序 | <https://docs.angr.io/> |
| **KLEE** | 源码（LLVM IR）符号执行，Coreutils 级程序 | 路径爆炸，每程序约 60min 量级 | 有源码、想系统性探路径时；通常不直接进在线 fuzz 主循环 | <https://klee-se.org/> |
| **QSYM** | 为混合 fuzz 设计的 concolic 引擎，动态二进制翻译，指令级符号模拟，放宽严格健全性换速度 | 比传统 concolic 快 | 「greybox fuzz 卡在某个分支/道路段（roadblock）时」由 AI 触发一次定向求解，产出新种子回灌 | <https://www.usenix.org/system/files/conference/usenixsecurity18/sec18-yun.pdf> |

**结论：**
- **angr 是 AI 手里的「定向求输入」工具，不是常驻引擎**。它的定位是 Verification Agent 拿到一个 crash 地址后，反推「什么样的输入能稳定触发」，用于构造可复现 PoC（V0.2 只到接口/Mock 即可）。
- **QSYM 代表的混合执行**是 fuzz 卡住时的「破局器」，但集成成本高，V0.2 不要求；V0.3 再考虑。
- **KLEE** 对课程项目性价比低（需 LLVM 编译源码、路径爆炸），除非做源码符号执行专题，否则不接。

---

## C. 各能力域「唯一最强」静态/二进制工具

### C8. 源码静态分析 —— 【已验证事实】

| 工具 | 查询语言 | 支持语言 | 特点 | 许可证 | URL |
|---|---|---|---|---|---|
| **CodeQL** | QL（声明式数据流） | C/C++、Java、Python、JS/TS、Go、Rust、Kotlin、Swift、C# 等 | **跨过程数据流/污染分析最强**，GitHub 安全团队生产级，查询包生态大 | 专有（GitHub CodeQL，开源项目免费使用） | <https://codeql.github.com/docs/codeql-overview/supported-languages-and-frameworks/> |
| **Semgrep** | 模式匹配 + 简单数据流 | 40+ 语言 | **快**（宣称比 CodeQL 快约 3×），规则 YAML 易写 | 开源（LGPL，CLI 免费） | <https://semgrep.dev/> |
| **Joern** | Scala-based CPG 查询 | 多语言 | 代码属性图（CPG）研究向 | GPL-3.0（【宣称】） | <https://joern.io/> |
| **tree-sitter** | 无查询语言，只给语法 AST | 100+ 语言 | 增量解析，编辑器/AI 代码导航底座 | MIT | <https://tree-sitter.github.io/tree-sitter/> |

**选型结论（态度明确）：**
- **AI 主用 CodeQL**：因为 VulnAgent 的核心是「source→sink 污染链」证据，CodeQL 的跨过程数据流是唯一能直接产出 taint path 当 Evidence 的。
- **Semgrep 不可替代的场景**：快速、单文件、模式级规则（危险 API 直接调用、硬编码 secret），CI 里几秒钟出结果，作为 CodeQL 的前置粗筛。
- **Joern 不进主链路**：与 CodeQL 功能重叠（都做代码属性图），但生态和战绩远不如 CodeQL；仅在需要 CPG 研究时参考。
- **tree-sitter 只做「语法层」**：给 LLM 提供 AST/函数抽取，不做漏洞判定，定位是代码画像工具而非漏洞引擎。

### C9. 二进制逆向 —— 【已验证事实】

| 工具 | 反编译器 | 自动化接入 | 许可证 | URL |
|---|---|---|---|---|
| **Ghidra** | NSA 开源，pseudo-C 质量接近 Hex-Rays | **analyzeHeadless** 无头分析 + Python（Ghidrathon/Jython）/Java 脚本 API | **Apache-2.0** | <https://ghidra-sre.org/> |
| **angr** | 不做美化反编译，做 IR 级分析 | Python binding 直接 import | BSD | <https://docs.angr.io/> |
| **dewolf**（fkie-cad） | 学术向提升反编译可读性 | Python | 开源（详见仓库 LICENSE） | <https://github.com/fkie-cad/dewolf> |
| **Binary Ninja** | 现代 UI，反编译质量高 | headless Python API（商业 license） | 商业 | <https://binary.ninja/> |
| **IDA Pro** | Hex-Rays 反编译，工业标准 | idalib 无头库 | 商业（昂贵） | <https://hex-rays.com/ida-pro> |
| **BinExport/BinDiff** | 不反编译，做二进制 diff/导出 | CLI | 开源 | 【宣称】<https://github.com/google/binexport> |

**选型结论：**
- **唯一首选 Ghidra**：开源、Apache-2.0 无传染性、有成熟 Headless Analyzer + Python 脚本、反编译质量够用——完全契合「AI 批量无头反编译 + 抽函数/调用图」的需求。
- **angr 只在需要符号执行/约束求解时叠加**（见 B7），不替代 Ghidra 的反编译与函数抽取。
- **dewolf** 与 Ghidra 反编译功能重复，不单独接；除非后续做反编译质量对比实验。
- **IDA / Binary Ninja**：商业授权，课程项目不引入；如果未来有 license，idalib 可作为 Ghidra 的备选 Adapter，但不进 V0.2。
- **BinExport/BinDiff**：仅在「二进制版本 diff、定位新引入漏洞」时作为补充，非主链路。

### C10. 动态插桩 / 运行时 —— 按用途归类去重

| 用途 | 唯一首选 | 备选/被取代 | URL |
|---|---|---|---|
| **内存错误检测（主）** | **Sanitizers（ASan/UBSan/MSan/TSan）** | Valgrind（慢 20–50×，仅在无 ASan 时兜底） | <https://github.com/google/sanitizers> |
| **无源码 hook / 函数追踪** | **Frida**（JS 注入，跨平台，含移动端） | DynamoRIO/PIN（重量级 DBI，仅做覆盖率 drcov 时用） | <https://frida.re/> |
| **无源码 fuzz 执行底座** | **QEMU user-mode**（已被 AFL++ QEMU 模式封装，不单独再接） | Unicorn（单步模拟/固件） | <https://www.qemu.org/> |
| **硬件/内核级覆盖** | **Intel PT**（仅新 Intel CPU，AFL++ 已封装） | eBPF/bpftrace（内核 syscall 追踪，不做用户态覆盖） | <https://aflplus.plus/docs/binaryonly_fuzzing/> |
| **系统调用/库调用追踪** | **strace/ltrace**（快速行为摸底） | gdb+pwndbg（交互调试 crash） | — |

**结论：**
- **Sanitizers 是 crash 信号的唯一权威来源**（ASan 报告 = Evidence 的 SANITIZER_OUTPUT 类型）。Valgrind 仅在目标无法重编译加 ASan 时兜底。
- **Frida 是「黑盒无源码 hook」的首选**，DynamoRIO/PIN 不单独接（功能重叠且集成重）。
- **QEMU user-mode 不重复接**：AFL++ 的 QEMU 模式已经封装了它，VulnAgent 只调 AFL++。
- **eBPF** 仅当目标是 Linux 内核行为观察时启用，用户态 fuzz 用不上。

### C11. Web / 网络方向 —— 【已验证事实】

- **唯一留 nuclei**（MIT，YAML 模板，社区模板库极活跃，CVE 披露后数小时内出模板，输出 JSON/SARIF 可直接进 Evidence）：<https://github.com/projectdiscovery/nuclei>
- **mitmproxy**（MIT，抓包/改包代理）作为「协议请求重放/会话观察」的辅助，不做漏洞判定。
- **Burp Suite**：商业、手动为主，不进自动化 Agent 主链路。
- **wfuzz/ffuf**：目录/参数爆破，与 nuclei 功能部分重叠，不单独接。

### C12. 崩溃分析 / 可利用性判断 —— 【已验证事实】

- **ASan/UBSan 报告解析**：作为主 crash 证据，结构化提取 stack、堆块大小、分配/释放点。
- **exploitable（jfoote gdb 插件）**：<https://github.com/jfoote/exploitable>（【宣称】仓库存在）——在 gdb 里对 crash 自动分类（EXPLOITABLE / PROBABLY_EXPLOITABLE / NOT_EXPLOITABLE），可作为 Confidence/Severity 初判输入。
- **AFL++ crash triage**：`afl-cmin`/`afl-tmin` 做语料最小化与 crash 去重，直接复用。
- **AddressSanitizer 可利用性判断**：ASan 本身只报告「越界/释放后使用」，是否可利用由 Verification Agent 结合 exploitable 分类 + LLM 推理给出，**发现 Agent 不得直接写 CONFIRMED**（遵守 AGENTS.md 第 7、9 条）。

---

## D. LLM 推理范式（哪些真正适合漏洞研究循环）

> 场景：**漏洞假设 → 验证 → 证伪 → 换假设**。成本 = token 消耗与循环轮数。

| 范式 | 一句话机制 | 在「假设→验证→证伪」的适用性 | 成本 | 推荐度 | URL |
|---|---|---|---|---|---|
| **ReAct** | Thought→Action→Observation 交错 | 极高：Agent 每步调用工具（grep/CodeQL/运行）并实时推理 | 低-中 | ★★★★★ 主骨架 | <https://react-lm.github.io/> |
| **Reflexion** | 失败后用自然语言反思，把反思写进下次 prompt | 极高：crash 修复、harness 编译失败循环正是它 | 中（多一轮反思） | ★★★★★ 修复循环 | <https://aiwiki.ai/wiki/reflexion> |
| **CodeAct** | LLM 自己写/改 Python 工具脚本来解决问题 | 高：让 Agent 现场写解析 ASan 报告、抽 CFG 的脚本 | 中 | ★★★★ | 【宣称】Microsoft CodeAct |
| **Hypothesis-driven debugging** | 先形成可证伪假设，再设计实验（fuzz/符号执行）验证或推翻 | **核心范式**：Verification Agent 的灵魂 | 中 | ★★★★★ | 综述见下 |
| **Self-Refine / Self-Critique** | 自我打分、自我改进 | 中：适用于报告润色，不适合自证漏洞（自己审自己会过度乐观） | 中 | ★★★ 仅用于报告 | <https://www.max-gherman.dev/design/anatomy-of-ai-agent/reasoning-beyond-react/> |
| **Tree of Thoughts** | 分叉多条推理路径再剪枝 | 低-中：仅在高风险冲突结果二次复核时值得 | **高（5–10× token）** | ★★ 慎用 | <https://capabl.in/blog/agentic-ai-design-patterns-react-rewoo-codeact-and-beyond> |
| **Multi-agent debate** | 多个 Agent 互相辩论、法官模型裁决 | 低：仅 ReviewerAgent 对「CONFIRMED vs REJECTED 冲突」做终裁 | **高** | ★★ 仅终裁 | <https://arxiv.org/html/2512.20845v1> |
| **Plan-and-Execute** | Planner 先出子目标序列，Executor 逐个子目标执行 | 高：外层编排（Program Understanding→Static→Fuzz→Verify） | 低 | ★★★★★ 外层骨架 | <https://www.devshelfhub.com/cheatsheets/ai-agents/> |
| **长程记忆/经验库（mem0 类）** | 跨会话抽取事实/经验向量检索 | 中：积累「这个项目之前误报过什么、哪种规则漏报」，避免重复踩坑 | 低（检索） | ★★★ 经验层 | <https://mem0.ai/> |

**推荐组合（明确，不骑墙）：**
- **外层**：Plan-and-Execute（Supervisor 出任务图）。
- **内层每步**：ReAct（调 CodeQL/Ghidra/AFL++/angr 工具）。
- **修复循环**：Reflexion（编译错/运行错自动回喂修复，照抄 OSS-Fuzz-Gen）。
- **Verification Agent**：Hypothesis-driven debugging（形成假设 → 定向 fuzz/符号执行 → 看 Evidence 证伪或证实）。
- **高风险冲突**：Tree-of-Thought + multi-agent debate 只在 ReviewerAgent 终裁时启用，平时关闭省 token。
- **经验层**：mem0 类向量记忆存「历史误报模式 / 项目画像」，跨任务检索。

---

## 附：正交工具选型总表（最终交付核心表）

| 能力域 | 唯一首选 | 备选 | Adapter 接入方式 | 被取代的重复功能 | 许可证 | URL |
|---|---|---|---|---|---|---|
| 覆盖反馈 fuzz（C/C++ 源码） | **libFuzzer** | — | CLI（编译链接 harness） | — | Apache-2.0 LLVM exc. | <https://llvm.org/docs/LibFuzzer.html> |
| 覆盖反馈 fuzz（无源码二进制） | **AFL++（QEMU/Unicorn）** | Honggfuzz | CLI 子进程 | Honggfuzz（功能重叠） | AGPL-3.0（外部进程调用，不链接） | <https://aflplus.plus/> |
| 内核 fuzz | **syzkaller** | — | 仅内核目标 | — | Apache-2.0 | <https://github.com/google/syzkaller> |
| 网络协议 fuzz | **AFLNet（有覆盖反馈）** | boofuzz | CLI/Python | boofuzz（无覆盖反馈） | AFLNet Apache-2.0；boofuzz MIT | <https://github.com/aflnet/aflnet> |
| LLM harness 生成闭环 | **OSS-Fuzz-Gen 模式** | Fuzz4All（语法输入） | Python 框架照搬 | — | Apache-2.0（OSS-Fuzz） | <https://github.com/google/oss-fuzz-gen> |
| 覆盖/可达性画像 | **Fuzz Introspector** | — | JSON endpoint | 自研 coverage diff | 开源 | <https://introspector.oss-fuzz.com/> |
| 源码静态（跨过程数据流） | **CodeQL** | Semgrep（前置粗筛） | CLI（`codeql database analyze`） | Joern（CPG 重叠） | 专有（OSS 免费） | <https://codeql.github.com/> |
| 语法层抽取 | **tree-sitter** | — | Python binding | — | MIT | <https://tree-sitter.github.io/> |
| 二进制反编译 | **Ghidra** | angr（仅符号执行） | Headless Analyzer + Python | dewolf/Bin Ninja（重复） | Apache-2.0 | <https://ghidra-sre.org/> |
| 定向符号执行/求输入 | **angr** | QSYM（混合破局） | Python binding（import angr） | KLEE（源码向，不在线） | BSD | <https://docs.angr.io/> |
| 内存错误检测 | **Sanitizers（ASan/UBSan/MSan/TSan）** | Valgrind（兜底） | 编译 flags | Valgrind（慢） | Apache-2.0 LLVM exc. | <https://github.com/google/sanitizers> |
| 无源码 hook | **Frida** | DynamoRIO/PIN | Python/JS binding | DynamoRIO/PIN（重） | 开源（双许可） | <https://frida.re/> |
| 二进制执行底座 | **QEMU user-mode**（已被 AFL++ 封装） | Unicorn | 不单独接 | — | GPL | <https://www.qemu.org/> |
| Web 漏洞扫描 | **nuclei** | mitmproxy（重放） | CLI，JSON/SARIF 输出 | Burp/wfuzz/ffuf | MIT | <https://github.com/projectdiscovery/nuclei> |
| Crash 可利用性分类 | **exploitable（gdb 插件）** + ASan 报告 | AFL++ crash triage | gdb 脚本 | — | 开源 | <https://github.com/jfoote/exploitable> |
| LLM 记忆/经验库 | **mem0 类向量记忆** | — | Python API | — | 开源 | <https://mem0.ai/> |

---

## 附：LLM Fuzz 战绩表

| 系统 | 目标类型 | 覆盖提升 | 新发现 bug | 一手来源 |
|---|---|---|---|---|
| OSS-Fuzz-Gen | C/C++ OSS 库 harness | 14/31 项目；tinyxml2 38%→69%；项目级 +0~31% | 约 30 个新 bug（【宣称】）；复盘触发 CVE-2022-3602 | <https://google.github.io/oss-fuzz/research/llms/target_generation/> |
| Fuzz4All | 编译器/语言处理器 | 平均 +36.8% | 98 个 bug，64 个先前未知 | <http://lingming.cs.illinois.edu/publications/icse2024a.pdf> |
| ChatAFL | 有状态网络协议 | 状态覆盖速度约 6.1×（【宣称】） | 未单独核实 | <https://www.semanticscholar.org/paper/4fcd49afa8d0a960c6d07aa4e7a37956f5307a8a> |
| TitanFuzz | DL 框架 API | TF +91.11%、PyTorch +24.09%（【宣称】） | 未核实 | <https://arxiv.org/html/2402.00350v1/> |
| KernelGPT | Linux 内核 syscall | 规格被 syzkaller 采纳（【宣称】） | 未核实 | <https://arxiv.org/pdf/2401.00563v3.pdf> |
| FuzzGPT | DL 库 edge-case | — | 未核实 | <https://arxiv.org/pdf/2304.02014v1> |

---

## 附：推理范式适用性表（漏洞研究场景）

| 范式 | 漏洞假设形成 | 工具调用验证 | crash/harness 修复 | 证据综合/报告 | 终裁高风险冲突 | 跨任务经验 |
|---|---|---|---|---|---|---|
| ReAct | ● | ●●● | ● | ● | | |
| Reflexion | | | ●●● | ●● | | |
| CodeAct | | ●● | ●● | | | |
| Hypothesis-driven | ●●● | ●● | | ●● | ●● | |
| Self-Refine | | | | ●● | | |
| Tree of Thoughts | | | | | ●（高成本） | |
| Multi-agent debate | | | | | ●（高成本） | |
| Plan-and-Execute | ●● | ●（外层编排） | | ●● | | |
| mem0 记忆 | | | | | | ●● |

●●● 主用；●● 常用；● 可用。**结论：Plan-and-Execute + ReAct + Reflexion + Hypothesis-driven 为日常骨架；ToT/multi-agent debate 仅终裁；mem0 做经验层。**

---

## 未查到可靠来源 / 待后续核实清单

- OSS-Fuzz-Gen 「30 个新 bug」的逐项目 issue/CVE 链接（本次只有 Toolerific 二手汇总，未逐一核对）。
- Blended-NS（网络协议 LLM fuzz）一手论文/仓库。
- Eclipser 仓库地址与许可证。
- Joern 精确许可证版本（GPL-3.0 为【宣称】）。
- dewolf 精确许可证。
- jfoote/exploitable 仓库当前维护状态与许可证。
- CodeAct 原始论文确切 arXiv 编号（本次只在 Microsoft 博客/综述见到，未定位一手 arXiv 页）。
