# 2025–2026 前沿 AI 自动化漏洞挖掘开源项目调研（A–G 批次后增量筛选）

日期：2026-10-15
范围：联网调研 AIxCC 决赛队开源 CRS、Fuzz Introspector、GitHub Security Lab Taskflow Agent、FuzzBench 统计方法，筛出对 VulnAgent 正式闭环有增益的增量改进。
边界：**不写代码、不启动课程测试集/Benchmark/Fuzz**；只做调研笔记。课程测试集与 Benchmark 按用户安排继续暂缓。
可信度分级：【已验证】=有公开代码/文档/可复现产物支撑；【宣称】=团队自报数字或论文结论，本项目未复现；【参照】=结构可参考、不移植实现。
与既有文档关系：前轮对标见 `14_frontier_2025_2026_parity_and落地增强.md`（崩溃状态指纹已落地、LLM seed 脚本循环列为下一步 P0）；本笔记只列 A–G 批次完成后的**新增量**，不重复前轮结论。

---

## 1. 本轮调研项目清单

| # | 项目 | URL | 类型 | 可信度 |
|---|---|---|---|---|
| 1 | Fuzzing Brain（AIxCC 第 4 名） | https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain | LLM+覆盖引导 Fuzz 完整 CRS | 【已验证】代码开源；【宣称】28 漏洞/6 零日 |
| 2 | Fuzz Introspector（Google/OSS-Fuzz） | https://github.com/google/fuzz-introspector ，文档 https://fuzz-introspector.readthedocs.io/ | 静态可达 vs 运行覆盖对比、阻塞点定位 | 【已验证】OSS-Fuzz 生产基建 |
| 3 | GitHub Security Lab Taskflow Agent | https://github.com/github/ghast （seclab-taskflows / seclab-taskflow-agent） | YAML 任务流：威胁建模→建议→严审两段式审计 | 【已验证】开源+披露 CVE；【宣称】80+ 漏洞数字 |
| 4 | Buttercup（Trail of Bits，AIxCC 第 2 名） | https://github.com/trailofbits/buttercup | 四组件 CRS：编排/Fuzz/静态程序模型/多 Agent 补丁 | 【已验证】代码开源；【宣称】比赛成绩 |
| 5 | SHERPA（AIxCC 官方发布） | https://github.com/AIxCyberChallenge/sherpa | LLM 为攻击者可控入口点自动生成 harness | 【已验证】开源；【参照】不移植 |
| 6 | FuzzBench 报告统计方法 | https://google.github.io/fuzzbench/reference/report/ | 多样本 trial + 双侧 Mann-Whitney U + Vargha-Delaney A12 效应量 | 【已验证】官方文档 |
| 7 | AIxCC SoK（架构横评） | https://arxiv.org/abs/2602.07666 | 7 决赛队架构对比、post-patch fuzz 模式归纳 | 【宣称】论文二手归纳 |

---

## 2. 逐节：核心思想 × 对本项目增益 × 可信度

### 2.1 Fuzzing Brain（o2lab）

- **核心闭环**（README 原图）：`target → analyze → build fuzzers → direction planning → sp-generate → sp-verify → pov → triage → verify → report`。
- **最硬的一条纪律**（README 原文语义）："Nothing is reported that has not crashed a real build: every candidate input is executed against the built fuzzer and kept only if the sanitizer fires."——候选输入**必须真实执行、sanitizer 真触发**才进报告，LLM 推理本身不算证据。
- 其 V2 论文（arXiv:2605.21779）明确用 Fuzz-Introspector 做静态调用图，并自曝局限：函数指针/回调会被静态分析误判为不可达。
- **对本项目增益**：与 VulnAgent §8 Evidence First、§9 独立复核完全同构，属"已走在同一条路上"的外部佐证；唯一可借鉴的增量是其 **direction planning** 先按代码分区再定向推理——这正好接我们 B 批次的 CallSite registry，见 §3 增量 1。
- **分级**：开源闭环【已验证】；"28 漏洞/6 零日/补丁 14"为比赛自报【宣称】。

### 2.2 Fuzz Introspector（google/fuzz-introspector）

- **核心思想**：把两类数据并排——(a) 静态调用图可达函数集合（reachable），(b) 运行时实际覆盖集合（covered）。报告直接给出"reachable but not covered"函数表。
- **关键产物是 Fuzz Blocker 表**：在覆盖远低于可达的位置，定位**第一个挡住探索的条件分支**（用户文档示例：`if (fd->mode == 'w')` 每次 fuzz 都不成立，导致后面 1400+ 节点的子树完全没跑到），并给出源码位置。
- **对本项目增益**：B 批次已有 CallSite registry（静态可达事实），C/F 批次已有运行后命中观测与覆盖率分栏——**缺的正是两者的集合差 + 阻塞 callsite 定位**。这是纯消费端分析，不引入任何新框架，直接见 §3 增量 1。
- **已知局限（必须诚实记录）**：可达性分析是近似，函数指针/回调会误判不可达；其报告自己注明 covered 与 reachable-not-covered 之和不必等于 reachable。我们复用此方法时不能把"reachable"当精确真相。
- **分级**：【已验证】，OSS-Fuzz 线上项目档案可查。

### 2.3 GitHub Security Lab Taskflow Agent（ghast / seclab-taskflows）

- **核心思想**：用 YAML 任务流把一次审计拆成**职责严格分离的三段**：
  1. **威胁建模段**：仓库按功能拆组件，逐组件记录入口点、Web 入口点、用户操作、预期用途与安全边界——存库作为后续上下文。
  2. **问题建议段**：只让 LLM"建议该组件可能出哪类问题"，**prompt 明确禁止它同时下结论**（否则会退化成一个大 prompt）。
  3. **问题严审段**：全新上下文、严格标准重审建议；要求每条结论带 file+line、给出现实攻击场景、**明确允许回答"这里没有漏洞"**。
- **公开数字**：40 个仓库 → LLM 建议 1003 条 → 严审后 139 条判定可利用 → 去重后 91 条。另披露：同一仓库跑多轮、换不同模型，结果差异很大，建议多轮聚合。
- **对本项目增益**：这正是我们发现侧"假设生成 vs 假设裁定"在 LLM prompt 纪律上的具体化——当前假设 Agent 容易把"建议"和"确认"混在同一上下文。增量是给候选契约补**威胁建模上下文字段**（组件/入口点/预期用途）并把建议与严审拆成两个有界任务，见 §3 增量 2。与 §7 状态权限一致：严审段仍不写 CONFIRMED，CONFIRMED 只归 verification/。
- **分级**：框架与任务流【已验证】开源；1003→139→91 与 80+ 漏洞为团队自报【宣称】。

### 2.4 Buttercup（Trail of Bits，AIxCC 第 2 名）

- **核心结构**：四组件——编排/UI；漏洞发现（OSS-Fuzz/libFuzzer/Jazzer + AI 输入生成器）；上下文分析（tree-sitter + CodeQuery 建可查询程序模型）；补丁生成（7 个 Agent）。
- **补丁闭环最值得抄的一句**：补丁迭代直到同时满足 (1) PoV 及其去重组不再触发，**(2) 程序其他功能不被破坏**。编排器先对 PoV 去重再发补丁；SoK 论文（arXiv:2602.07666）归纳：Fuzzing Brain 与 Shellphish 都对**打补丁后的项目再做短期 fuzz**，用于检出"补丁不完整"。
- **对本项目增益**：D 批次验证四元组已有 fix/course_judge 门控，E 批次已有哈希去重累积语料，A 批次已有自动 ReplayJob——三者拼起来就能做"打补丁后回放回归"，缺的只是把它编成一个正式门。见 §3 增量 3。tree-sitter 程序模型、7-Agent 补丁系统、SigNoz 遥测**不引入**（太大）。
- **分级**：四组件结构【已验证】开源；"第 2 名/20 个 CWE"为比赛成绩【宣称】。

### 2.5 SHERPA（AIxCyberChallenge/sherpa）

- **核心思想**：LLM（Codex agent 管线）自动识别高价值、攻击者可控的入口点并生成 harness，自动编译-修循环。
- **对本项目**：方向与 B 批次 CallSite registry/入口点工作相邻，但属**发现侧扩张**；按用户安排课程测试集与 Benchmark 暂缓，此时上 harness 自动生成会提前进入执行授权敏感区。**仅作参照，本轮不立项**；后续若做"新目标自动 onboard"可再回看。
- **分级**：【已验证】开源，【参照】不移植。

### 2.6 FuzzBench 统计方法

- **方法**：每个 fuzzer 多次 trial，报告 mean/median/std；两两比较用**双侧 Mann-Whitney U 检验**判显著性，用 **Vargha-Delaney Â̂₁₂** 度量效应量。
- **对本项目**：F 批次已落地中位数与 ft/cov/llvm-cov 分栏——**核对结果：方向与 FuzzBench 官方一致**（前轮 14_ 笔记也已记 A12/MWU）。本轮无需新增，仅作为 F 批次口径正确的外部背书；后续做"带变异器 vs 不带"的 A/B 对比时，按此格式出报告即可。
- **分级**：【已验证】官方文档。

---

## 3. 筛出的 3 个可落地增量（后续才做代码+测试+证据）

> 筛选标准：消费端/证据关联优先；复用 A–G 已有件；不引入符号执行/MCP/反编译/大框架。

### 增量 1：可达-覆盖差集 + Fuzz Blocker 阻塞点表（对接 B + C + F）

- **抄谁**：Fuzz Introspector（§2.2）。
- **做什么**：对每次 longhaul 结束后的同一份目标，用 B 批次 CallSite registry 的静态可达 callsite 集合，减去 C 批次运行时命中集合，产出两张表：(a) reachable-but-not-covered callsite 清单；(b) 每个未覆盖 callsite 的**第一个未命中分支**（blocking branch），作为"下一步变异器该往哪钻"的结构化线索。
- **复用什么**：CallSite registry（B）、运行后命中观测（C）、覆盖率统计（F）——零新框架，纯集合差分析。
- **喂给谁**：E 批次离线变异器的种子优先级，以及既有的 LLM seed 脚本循环（14_ 笔记 P0）——blocking branch 就是"该让 seed 生成器绕过的那个条件"。
- **诚实标注**：reachable 是近似值（函数指针/回调会误判），报告中须带"近似"标注，不得当精确真相。
- **预估量级**：小（一个分析模块 + 单测）。

### 增量 2：候选 intake 补威胁建模上下文 + 建议/严审两段拆分（对接 D + §7/§8）

- **抄谁**：GitHub Security Lab Taskflow Agent（§2.3）。
- **做什么**：发现侧 LLM 任务拆成两个有界阶段——(1) 建议段只输出"该组件/入口点可能出哪类问题"，prompt 禁止下结论；(2) 严审段全新上下文，要求 file+line、现实攻击场景、允许判"无漏洞"。每个 `VulnerabilityCandidate` 在进 CANDIDATE 前携带：组件归属、入口点、预期用途/安全边界。
- **边界守住**：严审段**仍不写 CONFIRMED**，CONFIRMED/REJECTED 唯一写入者仍是 verification/（§7 不变）；此增量只是把"低质量幻觉候选"挡在 CANDIDATE 之前，减少 verification 层无效负载。
- **复用什么**：现有 T1/T2 两阶段 prompt 结构、公共契约候选字段（只加字段不改 Schema 语义）。
- **预估量级**：中（任务拆分 + 契约字段 + 契约测试）。

### 增量 3：补丁后回归 fuzz 门（对接 A + D + E）

- **抄谁**：Buttercup 补丁闭环 + AIxCC SoK 的 post-patch fuzz 模式（§2.4）。
- **做什么**：一个候选被 CONFIRMED 且提出 fix 后，用 E 批次累积语料经 A 批次 ReplayJob 在**修复版构建**上回放，要求同时满足：(1) 原 PoV 及其去重组不再触发；(2) 语料内无新增崩溃；(3) 覆盖率不出现塌陷式回退。任一不满足 → fix 退回 UNCERTAIN/返工，不进报告。
- **复用什么**：自动 ReplayJob（A）、验证四元组的 fix/course_judge（D）、哈希去重语料（E）——纯编排一个新门，不新执行器。
- **预估量级**：小-中（门控逻辑 + 单测，全是已有件拼装）。

### 明确不做（拒绝/暂缓清单）

- **Atlantis（符号执行深度集成）**：违反硬约束，拒绝。
- **Buttercup 的 tree-sitter/CodeQuery 程序模型、7-Agent 补丁系统、SigNoz 遥测**：体量过大，只取增量 3 的门控思想。
- **SHERPA 自动 harness 生成**：发现侧扩张，且课程测试集/Benchmark 暂缓期间不上执行敏感能力，仅参照。
- **Big Sleep/Naptime**：未开源，不脑补（沿前轮结论）。
- **FuzzBench 统计改造**：F 批次口径已与官方一致，无新增。

---

## 4. leak_audit

- 全文无 CVE id、无已知答案/预置触发输入、无把比赛题目当本项目成绩的表述。
- 所有"漏洞数/名次/零日"数字均标注为团队自报【宣称】，本项目未复现。
- 未提交任何 API Key/Token；引用仓库仅公开 URL。
