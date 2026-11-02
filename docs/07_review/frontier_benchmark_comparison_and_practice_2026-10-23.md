# 前沿项目对标与 DeepSeek 实战迭代记录

记录更新至：2026-10-25。目标是把 VulnAgent 的进步绑定到可重放的实战和可比较的评测；模型 API 冒烟、工程测试、候选漏洞和课程通过分别记账。本次复用本机已有 libarchive 源码、用户本地模型和容器环境，基于现有镜像本地构建加入缺失的 ACL/OpenSSL 开发头文件；未拉取镜像、目标源码或模型权重。

## 2026-10-25 R15 DeepSeek max 实战与最终 coverage 预算修正

R15 使用正式 Task `task-de300eb3-8e2f-4965-8c57-dc3813fd1192` / run `9ffe5b7576fe49b9be3a`，预算 5,400 秒，实际 5,111.61 秒；运行身份绑定 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 和本机镜像 digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`，没有拉取外部镜像、源码、模型权重或依赖。DeepSeek `deepseek-flash` 以 `reasoning_effort=max` 参与预执行排序、方向重选和聚焦回合决策；Qwen2.5 7B 仅提供事实摘要。共 7 次模型调用；stage token 记数为 12,338，但账本将模型 token usage 标为 unknown，不能作为精确 API 计费数据。任务身份、决策和正式结果可由[run identity](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/run_identity.json)、[decision trace](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/decision_trace.json)、[campaign summary](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/campaign_summary.json)和[正式报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/report.json)核对。

模型先把 7z 排在首位；pilot 实测后，RAR5 以最高 feature 增益 452 和增益速率 139.11 features/s 被改选，实际选择已应用。7z/RAR5/xz 各运行 256 个输入；增益分别为 287/452/206 features 和 210/139/25 edges。RAR5 longhaul 约 1,452 秒、观察 5,125,265 个进度单位，但只有一个 chunk 完成，仍属 incomplete。源 coverage 对固定源码/构建/Harness/corpus snapshot 成功：744 个插桩函数中命中 310 个，函数/行/region 覆盖 45.78%/43.38%/43.29%。snapshot corpus ID 为 `f4d1487b22fc6e79`，证据见[覆盖报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r15-max-reasoning/runs/9ffe5b7576fe49b9be3a/workspace/coverage/377b6f551e4444f5.json)。

之后模型为已命中的 `archive_entry_clear` 选择一次同 build 定向运行：213,889 次执行、1,212 个新语料单元、目标 coverage feature 从 4,883 增至 4,899，无 sanitizer 崩溃。该轮运行后余额 297 秒，模型因不足 420 秒 action/readback reserve 而选择 stop_unknown；覆盖复测未能对更新后的 corpus 完成，最终 corpus coverage 必须记 unknown。正式报告中的 45.78% 是 focus fuzz 前的有效 snapshot，不是最后 corpus 的覆盖率。运行中观察到短暂 Docker Desktop `p9_client_rpc` 磁盘等待，随后自动恢复；这显示 Windows 共享语料目录可能拖慢高频写入，后续需持续观察。没有候选、独立验证或新确认漏洞，也没有与 VulnGym/ExploitGym/AIxCC 的同条件 Benchmark 分数。

R15 暴露预算保护缺口后，研究回合现在会依据动作和 coverage build 是否存在，预留复用测量所需的 480 秒或冷构建完整预算，并另留 420 秒供执行收束和证据回读。DeepSeek 继续用 `max` effort；核心推理请求上限调到 131,072，结构化动作调到 65,536，并将配置 timeout 写入 run identity。相关动作预算、token ceiling 和 timeout 变更的定向回归 **104 passed**。下一轮 R16 的关键验收是：在定向 fuzz 后生成 corpus 新身份的 LLVM coverage snapshot，或将真实 deferred/unavailable 状态明确写回正式报告。

## 2026-10-25 R14 DeepSeek max 推理与真实定向实验

R14 使用正式 Task `task-ab41d24c-46dc-411d-8f39-469250f8a999` / run `37436eee4ab94c32b591`，DeepSeek `deepseek-flash` 以 `reasoning_effort=max` 做方向排序和后续研究回合决策，本地 Qwen2.5 7B 仅做事实摘要。运行复用本机 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 与本机镜像，没有下载模型、依赖或镜像。预算 5,400 秒，实际 5,097.44 秒，5 次模型调用；总账、阶段调用和证据身份可从[正式结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/conclusion.md)、[run identity](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/run_identity.json)和[campaign summary](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/campaign_summary.json)核查。

DeepSeek 预执行排序先将 7z 放在首位；同输入规模的 7z/RAR5/xz pilot 各执行 256 个输入，feature 增量为 576/721/206，随后系统据 RAR5 的最高 feature 增长速率（224.09/s）改选 RAR5 并记录 `selection_source=configured_model`、`selection_applied=true`。这展示了模型分析与实测反馈闭环，但 pilot 数量小，只能用于研究优先级，不能推断漏洞概率。长程 fuzz 两个 chunk 合计记录 6,332,607 个进度单位，整体不完整。覆盖构建和 corpus 重放成功后，744 个插桩函数观测到 312 个；函数/行/region 覆盖约 46.08%/44.09%/44.42%。

有覆盖事实后，DeepSeek 根据 `archive_entry_clear` 的函数命中与开放 CWE-415 假设，选择一次 531 秒同 build 定向 fuzz：56,510 个执行、488 个新语料单元、feature 净增 57，无崩溃。任务剩余 302.56 秒，未能给 Fuzz 后的新语料再次测 LLVM 覆盖；报告中 46.08% 仅属于焦点运行之前的 `corpus_id=047d662096f0edd4` snapshot，最终 corpus 的覆盖为 unknown。正式报告 22 条 Evidence、缺失证据 ID 为空，但候选和独立验证均为 0，研究以 `no_signal` 收束；不能把 Task completed 或短时无崩溃写成目标安全，也不是与 VulnGym、ExploitGym、AIxCC 的同条件 Benchmark 结果。检查[决策轨迹](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/decision_trace.json)、[覆盖 snapshot](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/coverage/0bd27506bd96401d.json)、[最终报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/report.json)和[回合 fuzz 原始日志](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r14-max-retry/runs/37436eee4ab94c32b591/workspace/fuzz-0.log)。

R14 的主模型请求上限为 8,192 token、通用模型超时为 30 秒。R15 使用 65,536/32,768 DeepSeek max-effort 请求上限及单独 300 秒 timeout，模型根据真实 pilot 改选 RAR5，并自主选择 `archive_entry_clear` 定向 fuzz；运行证实研究选择被应用，但最终 corpus coverage 因预算保护不足没有完成。之后代码将 DeepSeek 上限提高到核心推理 131,072、结构化决策 65,536，timeout 仍为独立 300 秒并记录进身份；同时为每个动作按是否需要冷 coverage build 预留 refresh 和回读预算。R15 还将 cold source coverage 配置和 fresh reserve 提升到 1,800/2,280 秒。R16 用新的动作级预算闭环验证最终 corpus coverage；模型选择、回合收益和覆盖身份仍需分开评估，当前没有同条件 Benchmark 证据。

## 2026-10-23 r7/r8 DeepSeek 主模型 + 本地 7B 辅助实战

用户提供的本地权重位于 `D:\123pan\vulnagent-llm\models`，包含 Qwen2.5 7B 和 3B；此前 Ollama 指向另一个空模型目录。本轮将独立 Ollama endpoint 指向该已有目录，未下载权重；新增 [启动与健康检查脚本](../../scripts/start_research_ollama.ps1)，并在当前本地 `.env` 将 Discovery 辅助模型配置到 `http://127.0.0.1:11435`。脚本只校验已存在模型，在 endpoint 不可用时从给定模型目录启动 Ollama，绝不执行模型 pull。RTX 4060 Laptop 8GB 完整承载 Qwen2.5 7B Q4；实测 295 token 耗时 44.47 秒（约 26.81 token/s）。正式 r8 中本地 Qwen7B 用于预执行摘要，DeepSeek `deepseek-flash` 负责结构化方向决策。模型角色已通过同一 `BaseLLM`/Task 预算记录，但 Qwen 辅助目前仅接入 Discovery 预执行方向分析，不应误称为所有 Agent 已具备自动多模型协商、监督或故障接管。

r7 使用同一 libarchive commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3` 和正式 CLI，但 2,400 秒中构建约占 1,513 秒，只给动态执行留下约 492 秒；这显示预算需要预留构建、pilot、长程 fuzz、覆盖读回与验证。r8 将总预算调整到 5,400 秒，使用本机本地构建的 `research-base:libarchive-2026-10-23-deps`（digest `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`），未拉取 Docker 镜像；容器网络关闭，并限制 2 CPU、2 GiB 内存和 256 PID。

r8 正式 Task `task-a664b334-648d-4dee-b767-1443e416c62b` / run `3942523d4b124d11bde0` 共运行 5,092.79 秒，账本记录 3 次模型调用。静态方向列表含 RAR5、7z、xz；实际 pilot 的新 coverage feature 增量分别为 RAR5 `676`、7z `396`、xz `206`（该次方向选择使用实际 pilot 的增益口径分别约 187/s、118/s、102/s；不要把不同前置试探窗口外推成漏洞概率）。r8 pilot 最终选择 7z，显示观测反馈能够覆盖静态排序。Longhaul 完成 8 个 chunk，最后一个计划 chunk 因预算留给读回而 deferred；观察到约 8,899,787 个进度单位，但整体标记 incomplete。之后两次同 build/corpus 普通 fallback 分别运行 408,781 和 322,739 个输入。`tree_push/tree_open` 的焦点请求均遭 libFuzzer 拒绝，系统保存错误日志并对同一 build/corpus 回退到普通 fuzz，两个回退都成功。全程未观察到崩溃，候选 0、独立验证 0；Task 生命周期完成但研究停止原因为 `no_signal`，因此没有漏洞或安全结论。

中间 coverage 测量在固定 build/source/binary/harness 与 corpus 身份下覆盖 744 个插桩函数，命中 300 个，函数覆盖 44.2771%、行覆盖 41.3026%、region 覆盖 39.8744%。它对应第一次 fallback 后的中间 corpus；之后第二次 fallback 扩大了语料，但因预算保留，没有针对最后 corpus 完成新的 source coverage 测量。最终 Episode 的 coverage 状态为 unavailable/unknown，不能报告成最终覆盖为 0，也不能将上述中间比例冒充最新结果。

实战后发现静态候选会把未链接到当前 harness 的 `contrib/shar/tree.c` 函数排入焦点队列。把 r8 已保存的 8 条预执行假设与同 build coverage universe 离线重放后，当前筛选器会将 8 条不在二进制内的焦点候选暂缓；该离线重放没有执行目标。正式 Discovery 在研究回合前现会使用身份完整且状态有效的 LLVM instrumented universe 建立单独的执行范围记录；全量预执行假设保持不变，明确缺席的函数以 `deferred`/`unknown` 从 focused queue 暂缓，覆盖或身份未知时保留候选。若 focused queue 为空但全局 libFuzzer 特征仍在增长，策略继续有界普通 fuzz，避免错误结束。该逻辑已在 r9 真实运行中验证。定向覆盖范围、Discovery 组合与策略回归此前 **45 项通过**；覆盖率口径的后续修正另有回归记录。

运行证据可从[正式结果目录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/)回查，主要文件包括[run identity](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/runs/3942523d4b124d11bde0/run_identity.json)、[模型方向决策](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/runs/3942523d4b124d11bde0/workspace/pre_execution_direction_triage.json)、[中间 corpus coverage 测量](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/runs/3942523d4b124d11bde0/workspace/coverage/b7c2d7f9d1a043d1.json)和[正式结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r8/conclusion.md)。r8 早于本次执行范围修复，没有 `execution_hypothesis_scope.json`；该文件由下面的 r9 正式运行生成。实现与组合测试见 [Discovery 适配](../../src/vulnagent/automation/discovery.py)和[覆盖范围选择器](../../src/vulnagent/research/hypothesis_generator.py)。

## 2026-10-23 r9 修复后真实研究复测

正式 Task `task-f09ac327-3134-470b-bd37-3f952df8ba53` / run `186cd09e4a7e4d30b1f5` 复用同一 libarchive commit、本地镜像与用户本地权重。镜像 digest 为 `sha256:6b7341077075c7e531471278aa938f73445156ee13fd6c98d18a16627a0ff8c8`；容器网络为 `none`，限制 2 CPU、2 GiB、256 PID。DeepSeek `deepseek-flash` 作为结构化决策主模型，本地 Qwen2.5 7B 作为摘要辅助模型；共记录 3 次模型调用，未下载模型、源码、镜像或依赖。预执行模型先排 7z，pilot 观测后正式方向决策改为 RAR5，说明运行采用观测反馈，而非只照静态排序执行。

r9 使用 3,600 秒预算，账本记录 3,291.32 秒墙钟、剩余 308.68 秒，研究回合以 `max_turns` 正常结束。长程阶段仍不完整：5 个 chunk 尝试、1 个 deferred，记录 1,335,641 个 fuzz 进度单位；不能把 Task `completed` 当作 longhaul 完成。有效 coverage snapshot 的 build/source/binary/harness 身份完整，instrumented universe 为 744 个函数，观测 310 个函数（309 个来自目标源码）。

[执行作用域记录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/runs/186cd09e4a7e4d30b1f5/workspace/execution_hypothesis_scope.json)将 8/8 条焦点假设排除出当前执行队列，分别是 6 条 shar 树函数和 2 条 cpio 解析函数；这些函数不在当前实际二进制内，原因和同 build coverage identity 均写入记录。静态假设仍作为原始事实保存，HypothesisLedger 全部标记 `deferred`，未形成反证。空焦点队列后，Turn Policy 在同一 Task 中真实运行 3 个有界普通 fuzz 回合，观测增量为 468、377、108；目标代码后来被测为已执行，语料仍有增长时系统继续运行，最后按回合上限收束。

r9 验证了“当前二进制外的焦点假设会被保留并暂缓”和“空焦点时可回退继续普通 fuzz”。由于本轮没有任何假设留在 focused queue，它没有验证有效假设能否从稳定 callsite 顺利进入定向执行；这个正向路径仍需下一轮真实运行验证。

本次无 sanitizer 崩溃，无候选发现或独立验证；正式报告含 22 条 Evidence、`missing_evidence_ids=[]`，且明确写明“未发现可确认漏洞”不等于目标安全。原报告曾把目标覆盖率显示为 0.0，但同一份数据记录 309 个目标函数被观测、`target_effectively_tested=true`。复查发现静态函数名与 LLVM 二进制符号格式不一致，旧计算把不可对齐误写成 0%。现已修正 [CoverageLayers](../../src/vulnagent/research/coverage_layers.py)：只有静态函数能与当前插桩二进制对齐时才计算覆盖率；否则覆盖率和 reachable gap 为 unknown。使用 r9 保存的 coverage 原始数据离线重算，保持 309 个目标函数已观测这一事实，得到 `target_coverage_rate=null`、`reachable_gap=null`；历史正式报告保留原文，未被回写。覆盖/报告专项 **42 passed**，研究闭环/Turn Policy 专项 **65 passed**。

回查入口：[r9 任务结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/conclusion.md)、[run identity](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/runs/186cd09e4a7e4d30b1f5/run_identity.json)、[完整决策轨迹](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/runs/186cd09e4a7e4d30b1f5/workspace/decision_trace.json)、[HypothesisLedger](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/runs/186cd09e4a7e4d30b1f5/workspace/hypothesis_ledger.json)和[正式报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/report.json)。实战证明主链与预算回退能运行，不构成前沿 Benchmark 的同条件领先结果。

## 对标口径

近期公开工作检验的是不同能力，分数不能直接横向相除。VulnGym 论文以 23 个仓库的 184 条 advisory、408 个漏洞入口组织任务，并同时研究端到端定位和带 oracle 的定位/调用路径子任务，适合对照候选质量、定位精度和证据链。[VulnGym 论文](https://arxiv.org/html/2608.02001)

ExploitGym 把 898 个真实漏洞实例放进可复现环境，覆盖用户态、V8 和 Linux 内核并配置不同防护条件，关注模型能否在限时条件下完成利用验证；它与本项目当前的安全源码研究范围不等价，也不能用本项目的 Fuzz 数替代通过数。[ExploitGym 论文](https://arxiv.org/html/2605.11086)

系统级闭环可以参考 DARPA AIxCC：决赛报告了 63 个合成漏洞中发现 54 个、提交修复 43 个，并在真实代码中发现 18 个漏洞；这类结果把发现和修复都纳入评估。[DARPA 官方结果](https://www.darpa.mil/news/2025/aixcc-results)

厂商发布的最新能力报告只能作背景锚点。OpenAI 对其内部评测报告了 CyberGym、ExploitGym 和 SEC-bench Pro 结果，并描述了从威胁模型、可达性、证据到补丁与测试的流程；这些是厂商自报，不是独立审计，也不是 VulnAgent 的同条件基线。[OpenAI Daybreak](https://openai.com/index/daybreak-securing-the-world/)

DeepSeek 于 2026-10-17 发布 V4.1-Flash-1017，API 当前规范使用 `deepseek-flash`，并原生接受 `reasoning_effort` 档位；VulnAgent 现按官方接口传递推理档位，关闭推理映射到 `none`。[DeepSeek 发布说明](https://api-docs.deepseek.com/news/news261017/)、[Chat Completion API](https://api-docs.deepseek.com/api/create-chat-completion/)、[思考模式说明](https://api-docs.deepseek.com/guides/thinking_mode/)

| 对标维度 | 当前证据 | 评价 |
|---|---|---|
| 定位与证据 | VulnGym 本机批次最新记录为 74 项中的 72 项缓存运行、7/184 advisory 和 8/408 entry 命中；7B 基线为 7/184 和 7/408。该批使用了 `verify` / `critical_operation.file` 选样，`strict_blind=false`，14,400 条候选达到上限。 | DeepSeek 没有提高 advisory 召回；非盲测结果只用于诊断，不能证明泛化或领先。详见[批次报告](../../artifacts/course_exam/2026-10-22-large-scale-real/FINAL_REPORT.md)。 |
| 真实代码动态研究 | libarchive r9 使用 3,600 秒预算，运行 3,291.32 秒；长程 fuzz 不完整，但执行范围过滤、空焦点回退和同 build coverage 身份都有正式产物；无崩溃，候选和独立验证为 0。 | 真实负结果与主链证据，不等于目标安全或课程通过；coverage 不可对齐时应报告 unknown。详见[r9 正式结论](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r9-post-scope/conclusion.md)。 |
| 发现到修复闭环 | r9 走正式 Task/Orchestrator/Discovery/Fuzz/Verification/Reviewer/Report 路由，执行 build、pilot、coverage readback 和 3 个普通 fuzz 回合；没有候选，因此没有独立重放或修复对照。 | 主链和回退能力已实战验证，但没有形成新漏洞案例、Benchmark 成绩或课程验收证据。 |

## 2026-10-23 DeepSeek 正式入口准备链（r3，未执行）

正式 CLI 经共享 Task/Orchestrator/Discovery 路径运行，目标为本机干净源码 `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3`，目标树 SHA-256 为 `865179c116a21460d750e2544c6df0aeef7fcfd6be3b259575aea8dee2384a34`。新任务 `task-a5658240-c893-4a38-b6bf-52bfc1845582`、研究 run `1b468a7fd6894e65b895` 使用 `DeepSeekAdapter / deepseek-flash`；方向摘要和结构化输出两次请求均返回 HTTP 200。ProgramIndex 记录 690 个声明入口和 2,061 个调用点；模型从 RAR5、7z、xz 中把 RAR5 排在首位，输入事实含 63 个格式种子、31 个索引危险调用点和 12 个相关模块文件。

运行身份确认模型参与的是方向推理：`model_template=pre_execution_direction_triage/1`。Harness 由 `lifecycle:libarchive-focused` 确定性模板准备，`model_call_count=0`；因此 `--generate-harness` 不应被描述成“模型生成了 Harness”。任务以 `execute=false` 结束，报告为 0 个候选、0 次验证、构建和执行 deferred；不能由此声称目标安全或发现漏洞。与前一条同源准备运行所选的 7z 不同，本次选了 RAR5，说明方向排序输出有变化，后续需用固定预算的实际 pilot 衡量排序收益。

本次任务的身份和正式结果位于[任务目录](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r3/)，包括 [run_identity.json](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r3/runs/1b468a7fd6894e65b895/run_identity.json)、[方向排序事实](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r3/runs/1b468a7fd6894e65b895/workspace/pre_execution_direction_triage.json)、[共享 Evidence](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r3/evidence.json) 和[正式报告](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-23-r3/conclusion.md)。该身份记录工作区为 dirty，代码树摘要和目标源码身份均在文件中；后续实战必须另开 run，不能把本次准备结果冒充动态结果。

## r3 后已落地的基础改进

DeepSeek 初次正式请求在 HTTP 客户端解析本机 `NO_PROXY` CIDR 时于发送前失败。OpenAI-compatible 适配器现在由标准库解析代理和主机绕过规则，并关闭 HTTPX 对同一环境变量的二次解析；保留系统代理语义。适配器对 DeepSeek 使用原生 `reasoning_effort`，默认 API 模型改为官方当前名称 `deepseek-flash`。后续真实 API 请求成功；凭据没有写入运行产物。

旧 libarchive 日志还暴露了观测缺口：单回合 Episode 过去把结束时的 `ft` 同时当成起点和终点。本次加入 `INITED ft` 解析和 Episode 的 inline feature 起止值；修复时又发现 EpisodeRunner 重组 `RoundResult` 会漏传初始值，现已一并修复并加上正式运行回归。若日志没有初始计数，单回合增长保持 unknown，不伪造 0。使用旧日志中的 `9333 → 16382`（增加 7,049）建立了策略回归：源级 llvm-cov 不可用但 Fuzzer 特征确有增长时，系统继续一个受 Task 预算和回合上限约束的 fuzz 动作，并继续把目标源码归因留为 unknown。

全量 `python -m pytest -q` 结果为 **3142 passed, 7 skipped**；契约和架构门禁 **53 passed**，回合切换与 EpisodeRunner 针对回归 **56 passed**。全量测试唯一警告来自 SciPy 对完全相同的配对样本计算 Wilcoxon 统计量时的数值提示。新增行为没有关闭 fail-closed：构建/执行失败仍停止；源级覆盖 unavailable 不会升级为目标命中或漏洞结论。

## 后续升级顺序

1. **打通并实测 coverage 符号映射与正向定向执行。** r9 已证明身份匹配时会把明确不在二进制中的候选标为 `deferred`，并在空队列下继续有界普通 fuzz；但 8 条候选全部不在当前二进制，因此没有正向 focus 样本。下一步应先用源码位置/稳定函数身份建立静态 ProgramIndex 与 LLVM coverage 符号的可审计映射；只有唯一、身份一致的映射才参与覆盖率分母，歧义仍为 unknown。随后在同一授权目标上选取至少一个可映射、可执行的 callsite，验证其进入 focused queue、Runner 实际收到目标参数、覆盖身份与回读一致。保留构建、coverage 读回和独立验证预算。
2. **分阶段扩大模型协作职责。** 当前 Qwen7B 是 Discovery 预执行辅助摘要，DeepSeek 是结构化方向裁决主模型。下一步要先对固定任务做 Qwen-only、DeepSeek-only、二者分工的同预算消融，并统计有效方向、准备耗时、token/本地推理成本与错误降级；证据证明有收益后，才把明确的小职责接入既有 Agent/BaseLLM 边界，不能让辅助模型覆盖 Verification 判定或正式漏洞状态。
3. **对齐 VulnGym 的盲测口径。** 后续课程数据评测使用已接入的 `blind_public` 选样，固定源码 commit、预算、模型参数和 candidate cap；报告 advisory/entry recall、精确定位率、未匹配候选人工审核量、重复率、失败率、tokens 和耗时。此前 74 项参考辅助结果单列，不能并入盲测分数。全量 Benchmark 按具体课程范围确定，不能从当前 libarchive 授权推断扩大范围。
4. **闭合真实漏洞证据。** 每个候选都绑定实际输入哈希、发现运行、独立重放、脆弱版与修复版源码/构建身份及 VerificationAgent 结论。只有通过独立复核且去重后才计案例；课程 judge、报告 headline、Task completed 和零崩溃都不能替代此边界。
5. **做同预算消融，再评估是否领先。** 至少比较规则排序、调用关系排序、DeepSeek 预排序、观测反馈重排序；使用相同目标、固定随机种子并重复多次，报告方向命中率、首个有效观测时间、单位预算覆盖增益、独立确认候选和成本。当前证据不足以判断 VulnAgent 与论文或排行榜系统的数值胜负。
