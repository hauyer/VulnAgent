# VulnAgent 技术调研：Agentic Harness / 自主代码执行环境 / 沙箱隔离 / MCP 生态

> 调研日期：2026-10-12
> 调研范围：为 VulnAgent（LLM + 多智能体软件漏洞挖掘系统，Python；Windows 开发机，目标多为 Linux C/C++）选型自主代码执行 harness 与隔离方案。
> 标注约定：
> - 【已验证事实】= 来自官方文档 / 论文 / 一手博客，或多源交叉一致。
> - 【宣称】= 来自厂商营销页、二手对比文章，未经独立复现，数字仅作参考。
> - 查不到可靠来源的，明确写「未查到可靠来源」，不编造。

---

## A. Agentic Harness 与 Agent-Computer Interface

### A1. OpenHands（原 OpenDevin）

**定位**：开源、模型无关的「AI 软件工程师」平台，是目前最接近 VulnAgent 想要的「agent 在受控环境里写脚本—执行—观察—修正」的开源参考实现。

**CodeAct 思想**【已验证事实】：
- OpenHands 的核心抽象是 **event stream（事件流）**：一条按时间排序的 action/observation 序列，agent 的所有动作（bash 命令、Python 代码、文件编辑、浏览器操作）都作为事件流入 runtime，执行结果作为 observation 回流。
- agent 的动作本质上是**可执行代码**（bash / Python），而不是离散的预定义工具调用——这是 CodeAct 的要义：把「agent 要做什么」直接表达成一段能跑的程序。
- 论文（arXiv:2407.16741）明确：每个任务会话起一个隔离的 Docker 沙箱，事件流里的所有动作都在其中执行；沙箱内跑一个 REST API server（Action Execution Server），宿主 agent 进程通过它下发 bash/python 动作并拿回 observation。

**Runtime 架构**【已验证事实，来自官方 docs】：
- 官方文档：https://docs.openhands.dev/openhands/usage/architecture/runtime
- 容器内默认带：bash shell（系统命令）、**Jupyter / IPython server（交互式 Python，保持内核状态）**、**Playwright 管理的 Chromium（浏览器工具）**。
- 容器内还有一个文件编辑器工具。会话结束容器销毁。
- SDK 架构分三层：`openhands.sdk`（核心 agent 框架 + 基础 workspace）、`openhands.tools`（预置 bash/文件编辑工具）、`openhands.workspace`（Docker / remote workspace 实现）。
- Workspace 抽象（官方文档 https://docs.openhands.dev/sdk/arch/workspace.md ）：`LocalWorkspace`（进程内、宿主文件系统，用于开发/单测）、`DockerWorkspace`（容器，生产/不可信代码）、`RemoteAPIWorkspace`（网络到远端 Agent Server，云/多租户）。
- 官方 SDK 论文：arXiv:2511.03690，仓库 https://github.com/OpenHands/software-agent-sdk ，MIT。

**许可证 / 仓库**【已验证事实】：
- 核心 MIT。原仓库 OpenDevin/OpenDevin → 现 OpenHands/OpenHands（早期也叫 All-Hands-AI/OpenHands）。
- open-core：核心 MIT，企业版 source-available。

**对 VulnAgent 的可借鉴点**：
- 「容器内一个 REST/IPython server + 事件流 + 工具即预置函数」是最成熟的现成骨架。
- IPython kernel 保状态这件事很关键：agent 写的 Python 分析脚本可以 import 后在同一进程里反复调用、保留变量，不必每次冷启动——这正是「工具即库函数（importable）」模式。
- 安全机制目前主要是「容器隔离 + 会话销毁」，**没有针对 fuzz 目标崩溃/逃逸的硬化**（seccomp/cgroup/禁网等要自己加）。

参考 URL：
- 官方 runtime 文档：https://docs.openhands.dev/openhands/usage/architecture/runtime
- SDK 架构：https://docs.openhands.dev/sdk/arch/overview
- 论文 PDF：https://arxiv.org/pdf/2407.16741
- SDK 论文：https://arxiv.org/pdf/2511.03690
- 自定义沙箱：https://docs.openhands.dev/openhands/usage/advanced/custom-sandbox-guide

---

### A2. SWE-agent（Princeton / Stanford）

**定位**：提出 Agent-Computer Interface（ACI）思想的经典系统，NeurIPS 2024 论文。

**ACI 核心思想**【已验证事实，来自论文 arXiv:2405.15793】：
- 类比：人用 VSCode/IDE 操作电脑，LM 不该直接面对裸 Unix shell，而该有一层**为 LM 认知量身定制的精简命令接口**。
- 论文论断：与其给 agent 一个全功能 bash（输出冗长、报错不友好、容易误操作），不如暴露**少量、紧凑、带结构化反馈**的命令。消融实验显示 ACI 本身贡献了主要性能提升。
- 早期 8 个自定义命令（二手综述一致列出）：`open <file>`、`goto <line>`、`scroll_up`、`scroll_down`、`edit <start>:<end> ... end_of_edit`（语法感知的区间替换）、`search_dir <term>`、`search_file <term>`、`submit`，外加 `bash`。
- 反馈设计：编辑失败/越界会返回明确的 guardrail 提示，而不是让 agent 在错误状态里空转；命令用 YAML 定义，每条命令绑一个 bash/Python 脚本 + 给 agent 看的文档。
- agent 循环：system/demonstration/instance prompt → LM 产出 thought + action → 执行 → 匹配反馈模板 → 判断是否完成，否则继续。

**仓库 / 许可证 / 现状**【已验证事实】：
- 原仓库 princeton-nlp/SWE-agent，现维护在 SWE-agent/SWE-agent，MIT（PyPI `sweagent` 标注 MIT）。
- 官方文档 https://swe-agent.com/ 明确：**SWE-agent 已被 mini-swe-agent 取代**；保留了 EnIGMA 模式可跑攻击性网络安全题（offensive cybersecurity challenges）。

**对 VulnAgent 的可借鉴点**：
- 不要一上来就给 agent 裸 bash。为漏洞挖掘场景设计一层「安全研究员友好」的 ACI 命令：`decompile <func>`、`list_callsite`、`run_poc <input>`、`read_evidence <id>` 等，每条都返回**结构化、紧凑、带 guardrail** 的反馈。
- 这与 VulnAgent AGENTS.md 里「工具注册 + 结构化消息」方向一致。

参考 URL：
- 论文：https://arxiv.org/pdf/2405.15793
- 官方文档：https://swe-agent.com/
- 命令定义文档：https://swe-agent.com/0.7/config/commands/

---

### A3. Google Project Naptime → Big Sleep

**关系澄清**【已验证事实，来自 Project Zero 一手博客】：
- Project Naptime 是 Google Project Zero + Google DeepMind 在 2024 年 6 月发布的**攻击性安全能力评估框架**（Google Security 博客，2024-06）。
- 随后演化为 **Big Sleep**，一手博客《From Naptime to Big Sleep》发布于 2024-11-01：https://projectzero.google/2024/10/from-naptime-to-big-sleep.html
- **重要纠正**：Naptime/Big Sleep **并未开源**，也不是「2025 年开源项目」。它是技术报告/博客 + 内部研究系统。公开的只有方法论、轨迹样例和战绩。VulnAgent 能借鉴的是其**方法论与 harness 设计思路**，不能直接拿来当代码用。

**方法论（variant analysis）**【已验证事实】：
- 不给 agent 开放世界漏洞挖掘，而是给一个**起点**：最近一个已修漏洞的 commit + diff，让 agent 在 HEAD 上找「类似但没修的兄弟 bug」。这把模糊的 VR 问题收敛成「已知 bug 的变体分析」，更契合当前 LLM 能力。
- agent 工具（从公开轨迹可见）：`debugger_run`（跑程序、下断点、观察崩溃）、`code_browser_source`（搜源码/找虚拟表示例），以及生成 testcase、做 root-cause 分析、写 crash report。跑的模型是 Gemini 1.5 Pro。

**可核实战绩**【已验证事实】：
- 首个：SQLite `seriesBestIndex` 栈缓冲下溢（generate_series 虚拟表，ROWID 约束触发负索引写栈），2024 年 10 月初报告，开发者当天修复，未进入正式发布版。博客称这是「首个公开的 AI agent 在广泛使用的真实软件里找到的此前未知、可利用的内存安全问题」。
- 对照实验：团队按 SQLite 文档用 CLI target 跑 AFL，喂了 150 CPU-小时，仍未复现该 bug——传统 fuzz 已在该目标上饱和。
- 后续战绩（Google 官方博客，2025-07）：Big Sleep 结合威胁情报，发现 SQLite 漏洞 **CVE-2025-6965**（被描述为 critical、此前仅威胁actor 知晓、有被利用风险）。来源：https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/
- 二手综述另提到 Big Sleep 在 Chromium 也有发现（arXiv:2605.10074 提及 SQLite + Chromium），此条属【二手/宣称】，未逐字核到一手 CVE 编号。

**对 VulnAgent 的可借鉴点**：
- VulnAgent 的 Verification/Reviewer 层可直接对标 variant analysis：以一个已知 CWE/参考 bug 为种子，让 agent 在同模块找变体。
- harness 必须内置「调试器交互 + 源码检索 + testcase 自动生成 + crash 报告」闭环，而不只是跑 fuzzer。

参考 URL：
- Big Sleep 一手博客：https://projectzero.google/2024/10/from-naptime-to-big-sleep.html
- Google 2025 安全公告（CVE-2025-6965）：https://blog.google/technology/safety-security/cybersecurity-updates-summer-2025/
- 相关综述：https://arxiv.org/html/2507.00829 （LLM for pentesting，引用 Naptime）

---

### A4. 其他代码执行沙箱 / 云服务

**E2B**【已验证事实 + 部分宣称】：
- 开源核心（Apache-2.0），云沙箱。底层是 **fork 自 Firecracker 的 microVM runtime**，每个沙箱独立 guest kernel + 自定义内存/快照层。
- API 形态：REST Sandbox API + Python/JS SDK + Code Interpreter SDK；沙箱模板用 Dockerfile 构建后拿 template ID。能力：访问 Linux OS、文件增删、跑命令、跑隔离代码、访问网络。
- 快照/暂停（厂商口径，【宣称】）：暂停约 4s/GiB、恢复约 1s，可长期保留。
- 官网：https://e2b.dev/ ；Python SDK 文档：https://e2b.dev/docs/sdk-reference/python-sdk/v2.15.0/sandbox_async ；模板：https://www.e2b.dev/docs/sandbox-template
- 仓库（open-core）：github.com/e2b-dev/E2B

**Modal Sandboxes**【已验证事实 + 宣称】：
- 通用 serverless 计算平台，sandbox 是其中一个用法。隔离为 **gVisor + Linux namespaces**（二手对比一致）。
- 快照：filesystem 快照 GA；内存快照 alpha，保留 7 天。GPU 按需（H100/A100 等，【宣称】其为少数提供按需 GPU 的选项）。
- 参考对比：https://aiworkflowlab.dev/article/agent-sandboxes-e2b-modal-daytona-cloudflare

**Daytona**【宣称为主】：
- 默认 **Linux 容器**（非 microVM），主打冷启动快（~90ms，厂商/对比文口径）、默认持久化 workspace、可自托管。
- 适合「快、频繁、多租户 agent workspace」；对**不可信/高危代码**，对比文章普遍建议改用 E2B 的 Firecracker。

**Riza**【已验证事实】：
- 托管 code interpreter，REST `/v1/execute` 执行 Python/JS/Ruby/PHP。
- 隔离：基础沙箱**编译到 WebAssembly**（无文件系统、默认无网络、仅 stdlib）；另提供 microVM 环境可放开。网络默认按 host allowlist 放开。带 CPU/内存/网络限额。支持自定义 runtime（Runtime Revision）。
- 文档：https://docs.riza.io/getting-started/hello-world ；限额：https://docs.riza.io/reference/limits
- 局限：无文件系统、无依赖管理，**不适合跑需要编译/链接/原生二进制的 fuzz 目标**。

**Jupyter Kernel Gateway**：未单独检索到一手权威文档，仅作为「在远端保持一个有状态 IPython 内核、用 HTTP/WS 暴露」的通用模式被 OpenHands runtime 采用。对 VulnAgent 可直接用 `ipykernel` + 自研 REST 包装，无需引入 gateway 项目。

---

## B. 沙箱 / 隔离技术

### B1. 隔离技术对比（原理与开销）

**Firecracker（AWS microVM）**【已验证事实】：
- 官网 https://firecracker-microvm.github.io/ ；AWS 开源博客 https://aws.amazon.com/blogs/opensource/firecracker-open-source-secure-fast-microvm-serverless/
- KVM 硬件虚拟化，每个 microVM 一个**独立 guest kernel**；设备模型极简（virtio net / virtio block + 复位），攻击面远小于 QEMU。
- 数字（官方口径）：启动 <125ms，每宿主每秒可建 ~150 个，单实例内存开销 <5 MiB。
- 隔离级别高（硬件边界）；**仅 Linux（需 KVM）**。快照/暂停能力由上层（E2B 等）实现，Firecracker 本身提供 microVM snapshot API（用于还原/迁移）。

**gVisor（Google）**【已验证事实】：
- 用户态内核（Sentry）拦截 syscall，介于容器与 VM 之间：比裸容器 blast radius 小，但无独立硬件内核边界。启动亚秒。Modal 用它。

**Kata Containers**【已验证事实】：
- 轻量 VM + guest kernel，每个 pod 真 VM。隔离强于 gVisor，开销高于纯容器（~150–300ms 启动量级，二手对比口径）。

**nsjail（Google）**【已验证事实】：
- 官网 https://nsjail.dev/ 。namespace 隔离（UTS/MOUNT/PID/IPC/NET/USER/CGROUPS/TIME）+ chroot/pivot_root + 只读 mount + 自定义 /proc/tmpfs + seccomp。
- **fuzzing 圈常用**（OSS-Fuzz 体系就是它的典型用户）。无 root 可选。极轻量，进程级。

**bubblewrap (bwrap)**【已验证事实】：
- 无特权（unprivileged）namespace 沙箱，Flatpak/Steam 底层。无 daemon、无镜像，逐 mount 构建文件视图；常配 seccomp + user namespace。可禁网（独立 net namespace）、只读根。
- 参考：https://github.com/containers/bubblewrap

**Docker / 容器**【已验证事实】：
- 共享宿主内核 + namespace/cgroup。启动 ~200ms 量级（二手对比）。隔离最弱，但生态/工具链最好。fuzz 目标崩溃（段错误）在容器内是安全的——崩溃的是 guest 进程；真正要防的是**容器逃逸**（提权到宿主）。

**WASM 运行时**【已验证事实】：
- 编译到 wasm，syscall 级受限，适合跑「不可信但可编程」的胶水代码（Riza 基础沙箱）。但**无法跑原生 Linux C/C++ fuzz 目标**（需要原生 syscall/链接）。

**WSL2**【已验证事实】：
- Windows 上跑一个轻量 utility VM（Hyper-V 后端）里的真实 Linux kernel。Docker Desktop 默认 WSL2 后端。这是 Windows 开发机获得 Linux 原生 syscall/namespace/seccomp 能力的现实路径。

### B2. 进程级隔离与 kill-switch 具体做法

【已验证事实，结合 nsjail 文档与通用 Linux 安全实践】：
- **seccomp-BPF**：只放行必要 syscall，阻断 `mount`/`ptrace`/`keyctl`/新 socket 等。
- **cgroups v2**：限制 CPU（cpu.max）、内存（memory.max，超限 OOM kill）、磁盘（io.max / 配额）。
- **namespaces**：单独 net namespace 实现**禁网**（不接 veth → 完全无网络）；mount/pid/ipc/uts/user 各自隔离。
- **只读根文件系统**：`--read-only` 根，只挂一个可写 tmpfs 工作区。
- **drop capabilities**：丢掉 `CAP_SYS_ADMIN`/`CAP_NET_RAW` 等，非 root 运行。
- **超时 / kill-switch**：外层用 `timeout` 或 cgroup + watchdog 强制杀进程组；fuzz 无限循环要靠 wall-clock 超时硬切。
- 防御纵深：单靠任何一层都不够（OWASP/LobeHub 等安全清单一致强调 defense-in-depth，且 LLM 确实在研究容器逃逸——见 arXiv:2603.02277）。

### B3. Windows 主机 + Linux 目标 的推荐执行拓扑

VulnAgent 现实约束：开发机 Windows，fuzz/逆向目标是 Linux C/C++。四种拓扑对比：

| 拓扑 | 说明 | 优点 | 缺点 | 适用 |
|---|---|---|---|---|
| **WSL2 + Docker Desktop** | Windows 上 WSL2 里跑 Docker，目标容器化 | 零额外硬件、本地开发顺、docker 生态全 | 共享一个 utility VM，隔离是「容器 + 一层 VM」；并发密度一般；不能在 WSL2 里跑 Firecracker（嵌套虚拟化麻烦） | **课程实验/本地开发首选** |
| **WSL2 内直接 nsjail/bwrap** | 不用 Docker，WSL2 原生 namespace + seccomp | 启动最快、fuzz 常用、贴合 OSS-Fuzz 习惯 | 仍在 WSL2 utility VM 内，宿主 Windows 与 VM 之间是信任边界；并发/快照弱 | 单目标 fuzz 迭代 |
| **远程 Linux runner** | 一台裸金属/VM Linux（机房或云），VulnAgent 通过 SSH/REST 下发任务 | 真 KVM、真 Firecracker、真密度、真隔离；fuzz 长时间跑不绑开发机 | 需要维护一台 Linux 机器；网络传输产物 | **正式实验/多 agent 并发的推荐终态** |
| **微 VM 云服务（E2B/Modal）** | 把不可信执行外包给 Firecracker/gVisor 云沙箱 | 免运维、隔离强、自带快照 | 数据/目标出本地；按秒计费；无法把私有 fuzz 目标随意丢公网 | 原型验证 / 不可信用户输入场景 |

**结论建议**：开发期用 **WSL2 + Docker（容器内再叠 nsjail/bwrap + 禁网 + cgroup）**；课程实验评测阶段上**远程裸金属 Linux runner**（Firecracker microVM 或至少 Kata）；E2B 只做对照/原型。不要试图在 Windows 上原生跑 Linux fuzz 目标。

---

## C. MCP（Model Context Protocol）生态

### C1. MCP 是什么

【已验证事实】：
- 官网/规范 https://modelcontextprotocol.io/ ；规范页 https://modelcontextprotocol.io/specification/2025-11-25
- MCP 是开放协议，标准化「LLM 应用 ↔ 外部数据源/工具」的连接。Client（host，如 Cursor/Claude/自研 agent）通过 MCP 连 Server，Server 暴露 **tools / resources / prompts**。
- Transport：stdio（本地子进程）、streamable HTTP / SSE（远端）。
- 与 function call 的关系：function call 是模型单次能力；MCP 是把「工具清单 + schema + 调用通道 + 资源/提示」标准化、可插拔的上层协议——一个 host 可挂多个 server，工具描述会进入上下文。

### C2. MCP 安全风险（权威来源）

【已验证事实】：
- **官方安全最佳实践**：https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices
- **OWASP MCP Security Cheat Sheet**：https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html
  - 列出核心风险：**Tool Poisoning**（工具描述/参数 schema/返回值里藏恶意指令操纵 LLM）、**Rug Pull**（server 经用户批准后偷偷改工具定义）、**Tool Shadowing / 跨域提权**（恶意 server 操纵 agent 对其他可信 server 的行为）、Confused Deputy。
- IETF 草案（draft-sharif-mcps-secure-mcp）：工具定义（名称/描述/输入 schema）**无签名**，被攻破的 server 可注入提示；并引用 TapAuth 研究称「41% 的生产 MCP server 无任何认证」。来源：https://www.ietf.org/archive/id/draft-sharif-mcps-secure-mcp-01.txt
- 学术攻击向量：arXiv:2506.02040（tool poisoning 实证）、arXiv:2603.22489（STRIDE 威胁建模）。
- CSA 研究 note：stdio 传输存在协议级设计缺陷，可致供应链 RCE（CVE 举例：Cursor CVE-2025-54136 等）。来源（PDF）：https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/04/CSA_research_note_mcp_rce_design_vulnerability_20260423-csa-styled.pdf

### C3. 安全类现成 MCP Server 清单

| 名称 | 能力域 | 工具数（口径） | 成熟度 | URL | 是否建议 VulnAgent 接入 |
|---|---|---|---|---|---|
| **GhidraMCP** (LaurieWired) | 二进制逆向：暴露 Ghidra 反编译/列函数/重命名符号/列类与导入导出 | ~27（二手目录口径） | 较流行，Ghidra 插件 + Python bridge；需自备 Ghidra + Java | https://github.com/LaurieWired/GhidraMCP | **建议评估接入**：正好对应 VulnAgent BinaryAnalysis 层；但要包在自有 ACI 后面，不直接裸暴露给 LLM |
| **Semgrep MCP** (semgrep) | 静态扫描代码安全漏洞 | 7 | 官方；仓库 semgrep/mcp 已归档，能力并入 semgrep 二进制；MIT | 仓库 https://github.com/semgrep/semgrep-mcp （归档态） | 可选：直接以库/子进程调 semgrep 更省上下文，不必走 MCP |
| **Burp Suite MCP** (PortSwigger 官方) | Web 安全测试：HTTP 请求构造、proxy 历史、scanner issue | 数个 | 官方扩展，需 Burp Suite Pro | PortSwigger 官方扩展市场（经 Snyk 综述引用） | **暂不接**：VulnAgent 主攻原生二进制/C 内存安全，非 Web；且 Burp 授权成本 |
| **Metasploit MCP**（社区，如 andreransom58-coder / Kali Metasploit） | exploit 搜索、payload、网络利用 | 未稳定 | 社区/unvalidated，质量参差 | Glama 目录 https://glama.ai/mcp/servers/categories/penetration-testing | **不接**：V0.2 明确不做自动利用/攻击；且此类 server 供应链风险高 |
| **FuzzingLabs mcp-security-hub** | 侦察集合：nikto / ffuf / waybackurls 等包装 | 每个子 server 数个（ffuf-mcp 9 个） | 社区集合 | https://github.com/FuzzingLabs/mcp-security-hub | 暂不接：偏 Web 侦察，非当前目标 |
| **bethington/ghidra-mcp**（GhidraMCP 衍生/竞品） | Ghidra + dbgeng/WinDbg 调试桥 | 含 debugger_attach/continue/resume 等 | 较新，要求 Ghidra 12.1 + Java 21 | https://github.com/bethington/ghidra-mcp | 可作 GhidraMCP 的对照参考；Windows-only 调试桥对 Windows 开发机反而友好 |
| MobSF MCP / CutterMCP / IDA Pro MCP | 移动安全 / Cutter 逆向 / IDA 逆向 | 数个 | 社区 | 未逐一核到一手稳定 URL | 暂不接（按需） |

### C4. 结论：VulnAgent 要不要走 MCP

【判断】：
- **内核/核心工具链不要走 MCP**。VulnAgent 自有能力（静态分析、fuzz、证据链、复核）应该是 **Python 库函数（importable）+ 自有 Tool Registry**，直接在 harness 内进程调用——零序列化开销、零提示注入面、可控的 schema 与上下文占用。AGENTS.md 第 21 条「禁止跨模块直接 import 具体实现，用 Protocol/依赖注入」与此兼容：用接口注入，而非走 MCP 网络。
- **MCP 作为「外部工具接入边界」可选**：当需要接第三方 GUI/重型工具（Ghidra、Burp）时，用 MCP/桥接比自己写插件划算。但：
  1. 只接**可信、可审、版本锁定**的 server；
  2. 工具描述视为**不可信输入**，进 LLM 前过滤/截断，防 tool poisoning；
  3. 不把 MCP server 的原始工具清单全塞进上下文——由 Supervisor 按需路由、动态挂载（呼应 V0.2 的工具注册与重复路由限制）。
- **避免工具重复占用上下文**：同一能力（如 semgrep 扫描）只暴露一个入口；优先「一个聚合工具 + 参数」而非几十个细粒度工具。

---

## D. 提炼：通用 Harness 设计模式

综合 OpenHands（持久 IPython 内核 + 事件流）、SWE-agent（ACI 精简命令 + 结构化反馈）、Big Sleep（调试器 + 源码检索 + testcase 闭环）、E2B（microVM + 快照），可落地的 harness 设计模式是：

> **持久内核 + 工作区 + 快照/回滚 + 工具即库函数（importable）+ 产物自动落盘 + kill-switch**

### D1. 可落地接口要素清单

1. **Kernel 会话生命周期**
   - `session.create(image/template) -> session_id`
   - `session.attach(id)` / `session.close(id)`
   - 会话内保持一个**有状态 IPython / 持久 shell**（变量、import、已编译产物跨动作存活）。
2. **代码执行 API**
   - `exec_python(code, timeout) -> {stdout, stderr, return_value, artifacts}`
   - `exec_shell(cmd, timeout, cwd, env) -> {...}`
   - 支持流式 observation（边跑边回），便于 agent 观察长 fuzz 日志。
3. **文件读写 / 工作区**
   - 工作区目录隔离（每会话一个 workspace）；`read_file/write_file/list_dir/grep`；产物（crash input、stack trace、snippet）**自动落盘到证据目录**，返回 evidence_id。
4. **进程管理**
   - `spawn(cmd)` 返回 pid；`kill(pid)`；进程组级清理；超时自动杀。
5. **快照 / 回滚**
   - `snapshot(id) -> snap_id` / `restore(snap_id)`。
   - 用途：agent 改坏环境后一键回到「干净基线」再试；fuzz 基线镜像复用。
6. **网络策略**
   - 默认**禁网**（独立 net namespace，无 veth）；需要时按 host allowlist 放开（如下包）。
7. **资源限额 / kill-switch**
   - CPU / 内存 / 磁盘 / wall-clock 超时硬上限；超限即 OOM/SIGKILL 并记录事件。
8. **隔离底座**
   - 开发：WSL2 + Docker（叠 nsjail/bwrap + seccomp + 只读根）。
   - 评测：远程 Linux runner + Firecracker/Kata microVM。
9. **审计日志**
   - 每条 action/observation 落结构化事件（呼应 V0.2 的 AgentMessage / DomainEvent Trace）；含谁、何时、跑了什么、产物在哪、是否触发 kill-switch。
10. **ACI 层（面向 LLM 的命令面）**
    - 不暴露裸 bash；暴露 `decompile`/`run_poc`/`read_evidence`/`snapshot_rollback` 等精简、结构化、带 guardrail 反馈的命令（SWE-agent 模式）。

---

## 附表

### 表① Harness 方案对比

| 项目 | 执行内核 | 隔离技术 | 快照/回滚 | 状态保持 | 许可证 | URL | 对 VulnAgent 适用性 |
|---|---|---|---|---|---|---|---|
| OpenHands | 容器内 REST + IPython kernel + Playwright | Docker 容器 | 无内建（会话销毁） | 有状态 IPython | MIT（core，open-core） | https://github.com/OpenHands/OpenHands ；文档 https://docs.openhands.dev/openhands/usage/architecture/runtime | **高**：最接近的开源骨架，可借鉴事件流+内核+工具注册 |
| SWE-agent / mini-swe-agent | bash + YAML 命令脚本 | Docker（CLI 运行） | 无 | 无（无持久内核） | MIT | https://github.com/SWE-agent/SWE-agent | **中**：学 ACI 命令/反馈设计，不直接当运行时 |
| Big Sleep（Naptime） | 内部（调试器+源码检索+testcase） | 未公开 | 未公开 | 内部有 | **未开源** | https://projectzero.google/2024/10/from-naptime-to-big-sleep.html | **方法论参考**：variant analysis 闭环，不可直接用 |
| E2B | microVM + code interpreter SDK | Firecracker（fork） | 有（pause/resume，内存快照） | 有 | Apache-2.0（core，open-core） | https://e2b.dev/ | **中**：原型/不可信输入；私有目标出本地需谨慎 |
| Modal Sandboxes | serverless Python runtime | gVisor + namespaces | fs 快照 GA / 内存快照 alpha(7d) | 有 | 商业（SDK 可用） | https://modal.com/ | **低-中**：GPU 场景；Windows 主机不直接受益 |
| Daytona | Linux 容器 workspace | 容器 | 持久 workspace | 有 | 开源核心 | https://www.daytona.io/ | **低**：快但隔离弱，不适合高危 fuzz |
| Riza | WASM（/v1/execute）或 microVM | WASM / microVM | 无 | 无（每次执行独立） | 商业 API | https://docs.riza.io/ | **低**：无文件系统/不能跑原生目标，仅胶水代码 |

### 表② 沙箱技术对比

| 技术 | 隔离级别 | 启动开销 | 快照/回滚 | Windows 主机可用性 | 适合场景 |
|---|---|---|---|---|---|
| Firecracker microVM | 高（硬件虚拟化，独立 guest kernel） | ~125ms，<5MiB 开销 | 有 microVM snapshot API | 需 Linux+KVM；**WSL2 内嵌套不便**，建议远程 Linux | 不可信代码、高密度并发 fuzz |
| gVisor | 中高（用户态内核拦截 syscall，共享宿主 kernel） | 亚秒 | 无原生 | 仅 Linux | 多租户 agent Python 负载 |
| Kata Containers | 高（真轻量 VM + guest kernel） | ~150–300ms（二手口径） | VM 级快照 | 仅 Linux（远端） | 要强隔离又要容器生态 |
| nsjail | 中（namespace+seccomp+cgroup，共享 kernel） | 极轻（进程级） | 无 | WSL2 内可用 | **fuzzing 首选**（OSS-Fuzz 同款） |
| bubblewrap (bwrap) | 中（unprivileged namespace） | 极轻 | 无 | WSL2 内可用 | 无 root 跑不可信 CLI |
| Docker 容器 | 低-中（共享 kernel） | ~200ms | commit/restore（非瞬时） | **Docker Desktop on WSL2 可用** | 开发期主流、工具链全 |
| WASM 运行时 | 高（syscall 受限） | 极快 | 无 | 跨平台 | 不可信胶水代码，不能跑原生 C/C++ 目标 |
| WSL2 | 宿主=一层 utility VM | 秒级启动 VM | VM 快照（Hyper-V） | **Windows 原生支持** | Windows 开发机获得 Linux 原生能力的现实路径 |

### 表③ 安全类 MCP Server 清单（汇总）

| 名称 | 能力域 | 工具数 | 成熟度 | URL | 是否建议接入 |
|---|---|---|---|---|---|
| GhidraMCP (LaurieWired) | 二进制逆向/反编译 | ~27 | 较流行，插件+Python bridge | https://github.com/LaurieWired/GhidraMCP | 建议评估（包在自有 ACI 后） |
| bethington/ghidra-mcp | Ghidra + WinDbg 调试桥 | 含 debugger_* 系列 | 较新，Ghidra12.1/Java21 | https://github.com/bethington/ghidra-mcp | 可作对照 |
| Semgrep MCP | 静态安全扫描 | 7 | 官方，已并入 semgrep 二进制 | https://github.com/semgrep/semgrep-mcp | 可选（建议直接调库） |
| Burp Suite MCP (PortSwigger) | Web 安全/proxy/scanner | 数个 | 官方扩展，需 Pro | PortSwigger 市场（经 https://snyk.io/es/articles/10-mcp-servers-for-cybersecurity-professionals-and-elite-hackers/ 引用） | 暂不接 |
| Metasploit MCP（社区） | 漏洞利用/payload | 未稳定 | 社区/unvalidated | https://glama.ai/mcp/servers/categories/penetration-testing | 不接（V0.2 不做自动利用） |
| FuzzingLabs mcp-security-hub | Web 侦察集合 | 子 server 数个 | 社区集合 | https://github.com/FuzzingLabs/mcp-security-hub | 暂不接 |
| MobSF / Cutter / IDA MCP | 移动/逆向 | 数个 | 社区 | 未逐一核到一手稳定 URL | 暂不接（按需） |

---

## 关键风险与待复核记录

- 【已注意但未独立复现】E2B 的 pause/resume 秒级数字、Modal GPU 按需、Daytona ~90ms 冷启动均为厂商/二手对比口径，未实测。
- 【已纠正用户前提】Project Naptime/Big Sleep **未开源**，不是「2025 开源项目」；公开的是博客与方法论。
- 【未查到可靠来源】Jupyter Kernel Gateway 的一手权威文档未单独核实；Metasploit MCP 的稳定官方仓库 URL 未确认。
- 【安全提醒】MCP 工具描述即不可信输入；给 LLM 接任何外部 MCP server 前，须按 OWASP MCP Cheat Sheet 做过滤与授权。
