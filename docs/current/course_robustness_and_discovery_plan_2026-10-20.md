# 作业复审与改进方案：课程高分、强鲁棒性与未知漏洞研究

**初次审查基线（G9 实施前，非当前工作区快照）：** 日期为 2026-10-20；分支 `feature/0day-harness`、HEAD `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936` 加当时工作区。初审开始时有 329 个修改/未跟踪路径；不能把路径数或相同 HEAD 当作未发生代码变化。对应初审源码、交付说明与台账内容指纹见[审查快照](../07_review/course_review_2026-10-20.json)。当前实施状态见下方 G20 表格和第 9–20 节。

**初次审查范围（G9 实施前）：** 当时审核源码、Stage G 六份交付说明、测试定义及已有元数据；该次没有运行测试、模型、目标、容器或 Benchmark，也没有修改业务代码。课程依据使用[此前逐页核对的 PPT 转写](requirements.md)，未重新提取原 PPT。此范围记录是历史快照；后续实施与验证逐项记录在 Stage G9–G21。课程测试集和 Benchmark 继续按用户安排暂缓，课程目标也未重新执行。

## 当前实施状态（更新至 Stage G21 实验规格 callsite 准入修复）

下方第 1–8 节保留的是 2026-10-20 初次审查及 G9 实施前的判断，不再作为当前缺陷清单。Stage G9–G21 后续增量改变了其中多项代码和测试状态；具体状态和证据以本节及第 9–21 节为准。

| 目标 | 当前可证实状态 | 仍未证明 |
|---|---|---|
| 课程高分 | 正式 automation CLI 通过 ApplicationServices 导入现有材料；Task、Evidence、CANDIDATE 和待复核报告进入共享仓库，API 可读取同一报告。Stage G15 作用域组合测试通过。 | 官方判题和独立复核资格未完成；不得把本地素材、工程测试或旧运行记录折算为课程高危案例数或成绩。 |
| 强鲁棒性 | G9–G20 的预算、取消、报告状态、恢复边界和 checkpoint 身份经替代端口或正式组合测试；G21 修复内部 `run_spec()` 对缺失 callsite ID 的准入短路。 | G21 工具目前没有生产调用者，不能视为正式主链能力。真实 Docker daemon 的容器回收和停止延迟仍未验证；正式 Longhaul resume 继续明确不支持；镜像内容 digest 未解析。历史机器记录不能代替当前全量门禁。 |
| 未知漏洞研究 | 程序约束、反馈、候选保留与独立复核已有内部接线。 | 未在目标上完成 A/B 机制因果比较或消融；没有当前证据证明发现未知漏洞、新颖性或课程资格。 |
| 项目整理 | `docs/current/README.md` 区分现行文档与历史快照；`docs/current/repository_organization_2026-10-20.md` 覆盖根目录用途；4 份无入链资料已按引用审计归位。 | 大量既有工作区修改均按原样保留；稳定的 Stage E/G 产物路径受脚本、审阅文件或指纹记录引用，仍保留原位，整体目录整理继续逐批进行。 |

本次状态来源：G9–G21 交付与门禁记录、当前 CLI、Discovery、Runtime 与 Longhaul Campaign 组合用例、ExperimentSpec 工具测试及当前 Docker 连接检查。历史阶段的原始记录保留作历史证据，不覆盖或重写。

## 1. 复审时的判断（G9 实施前快照）

| 目标 | 当前判断 | 决定性差距 |
|---|---|---|
| 课程高分 | 有工程与案例素材基础，尚不能证明满足全部要求。 | 现存台账仍是 12 条 pending，核定课程资格为 0；未证明至少 10 个独立、经验证高危案例。自主决策收益也缺当前版本的因果实验。 |
| 强鲁棒性 | 身份、封存和错误分支已有改善，默认路径仍不够可靠。 | 多候选预算在正式包装器处丢失；后轮失败可能丢前轮发现；覆盖/状态投影仍有旧值；取消与持久化恢复未完整闭环。 |
| 未知漏洞研究 | 有危险调用扫描、模型辅助 Harness、Fuzz 与独立重放基础，尚未证明机制驱动的未知发现能力。 | 定向探测没有实际消费目标约束；覆盖不是本轮测量；程序事实缺少参数/条件/生命周期关系；缺补丁的新发现与修复状态混在同一粗状态中。 |

**下一阶段应围绕一条受支持的源码研究路径完成证据闭环。** 先保证实验事实可靠，再让程序事实改变输入和实验，最后用同预算对比证明收益。测试数量、模块数量和发现列表规模不能代替这条因果链。课程 PPT 没有完整评分权重，不据此虚构百分比或保证分数。

## 2. 审查时相对上一轮的进展（G9 实施前快照）

本轮与 10 月 19 日源码指纹比较，30 个审查文件中有 17 个发生变化。不能继续把上一轮清单原样称为当前缺陷。

| 修改 | 当前认可的进展 | 完成边界 |
|---|---|---|
| 预算交接 | Discovery → FuzzResult → FuzzAgent → Context → VerificationAgent 已有实际字段流；ReplayVerifier 按运行实耗结算，ReplayBackedVerifier 转发余额。 | 正式 research 使用的 ProjectReplayVerifier 没有转发余额；构建和不足一秒的首次重放仍有边界问题。 |
| Episode 与挂载 | Probe/Fuzz 正常无崩溃也推进当前 Episode；异常产生独立错误 Observation；真实 Docker 参数增加只读 seed mount；manifest 使用 Episode attempt。 | improve 异常、Longhaul 状态投影和块内部分失败还没有用同一结果规则。 |
| 覆盖/程序事实 | shell 哈希字面占位符已修；静态分母不再把所有危险函数和入口拼成可达；lead 从 ledger 选择。 | 仍缺新输入的覆盖重放；部分消费者仍混用 instrumented 与 reachable；callsite 精度和 unknown 归因未贯彻。 |
| 定向探测 | production 已有 `_targeted_probe` 和逐轮 provider 的调用者，框架层 lead 切换有测试。 | Spec 没有改变实际生成约束；生产代码仍生成相同格式首个 seed，测试中 B 的输入由 fake callable 写死。 |
| Oracle/报告 | 逐样例 oracle 不再被空全局 oracle 无条件阻断；同 run 冒充独立复核有拒绝门。 | 输出文件仍可能跨样例污染；真实日志生产者与 CasePack 的 run 字段不一致；严重度 grade/label 投影不一致。 |
| 课程素材 | CourseImportService 已进 bootstrap；实验脚本薄调用该服务；导入有 pending ReportResult。 | 默认 memory 配置跨进程不可见；重启重导分支有错误；导入 Context 尚无可交正式复核的 Candidate。 |
| 可选能力 | mutator 符号工具明确标注 runtime 未证明，没有冒充正式接入。 | 保持可选即可，不是当前高分主路径必备条件；Longhaul resume 的正式入口仍需拒绝错误执行或完成修复。 |

六份交付说明最后自报 `2913 passed / 2 failed / 3 skipped`。当前找到的是说明中的数字，没有定位到绑定该完整工作区的同次原始全量日志；本轮不重跑，故仅登记为自报。不能把两个失败不经定位就永久归为环境问题。尤其 target identity 在临时目录继承父仓库 commit，涉及身份算法语义，不能只移动临时目录隐藏问题。

## 3. G9 实施前定位的问题与验收设计（历史快照）

以下行号对应本次初审时的源码指纹，后续以函数名辅助定位。下列问题来自当时的源码，不表示它们仍是当前缺陷；当前落实状态见第 9–14 节。

### 3.1 正式多候选预算被包装器截断

`agents/verification_agent.py:216` 从 `self.verifier.last_budget_remaining_ms` 取余额，缺失即设 0。正式 research 在 `bootstrap.py:748` 注入 ProjectReplayVerifier，而该包装器没有这个属性；它内部临时创建的 verifier 即使有正确余额，也没有回传。因此首候选后可能把剩余池清零。

另外，`replay_verifier.py:596` 对不足 1 秒额度返回 None，首次脆弱版运行 `:857` 却仍传 None 进入执行端口，可能恢复默认 30/180 秒。编译 `:845/:1072` 没有纳入同一 deadline；Project 构建可使用默认 360 秒。发现侧 smoke、coverage build/prime、首个 Fuzz 也还会忽略前面已经消耗的额度。

**最小修复：** 默认路径所有外部动作共用 Task deadline。预算许可与本次结算写入结构化结果，通过每层 Adapter 返回；不要依赖共享 verifier 实例的 `last_*` 可变属性。None 不得同时表示“不得启动”和“无限默认”。编译、复制、覆盖和运行均受额度约束，finally 结算实耗；预算不足保持 deferred。

**验收：** 用真实 bootstrap 装配和替代执行端口生成两候选；第一条后有余量，第二条仍能执行。另测 0ms、500ms、构建后耗尽和运行异常，均不得启动超出许可的下一动作。并发两个 Task 的结算不能串线。

### 3.2 后轮失败可能抹去前轮已发现的故障

`automation/episode_runner.py:762` 在后续 round 校验失败时直接抛错，前面已完成的 rounds/crashes 仍只在局部列表；Discovery 只在整个 block 正常返回后封存。于是“第 0 轮已有输入和 Sanitizer 故障，第 1 轮超时/环境失败”可能只得到整块失败，没有前轮 Candidate。

**最小修复：** 每个 round 完成就封存，或失败携带 partial_report，finally 保存已完成与失败两类事实。Task 失败与已有发现可同时存在；失败报告不能删除历史候选。所有动作复用同一结果投影，避免 `_make_obs` 只看 crash/coverage_status，而丢掉 `rounds[].verdict` 中的 timeout/env_failure。improve 的失败也不能恢复旧正常 Observation 或按 0 耗时结算。

**验收：** 正式 Discovery 中替代 runner 第 0 轮写故障与输入，第 1 轮超时；报告保留前轮候选、其原始哈希与终止原因 timeout。重新读取报告和仓库能得到同一事实。

### 3.3 覆盖刷新仍没有对应的新测量

初始 cov binary 只 build/prime 一次，后续 `_collect_coverage`（`discovery.py:2407`）主要重读 provider；provider 还取旧目录中的第一个 profraw。新 Fuzz 输入未在匹配 cov binary 中重放，Harness 改善也没有同步更新覆盖构建。缺 hash 分支给局部 `layers` 赋值，未更新 `_make_obs` 消费的外层 layers，可能一边记录 unknown、一边继续使用旧命中。

**最小修复：** 每轮把选定新增输入/语料清单送到匹配的 cov binary 做有界重放，写独立 Episode profile 目录，再合并导出。显式区分两类身份：

- 构建家族：source、Harness、编译配置、工具链、目标架构和覆盖二进制；跨轮比较要求匹配。
- 测量：episode、input/corpus、profile 和采集时间；应随实验变化，不要求 profile_hash 相同。

现有 `CoverageIdentity.comparable_with`（`coverage_layers.py:92`）比较 profile_hash 却忽略 harness_hash，不能直接当作完整修复。ASan 与 cov binary 哈希允许不同，但通过同一构建家族关联。所有状态从受校验的 Measurement 更新；缺测量时清空可比较命中并保留 unknown。

**验收：** 替代 runner 未收到覆盖重放命令就不得生成新覆盖；重复读旧 profile 不得算进展；更换 Harness 拒绝旧 profile；同构建的新 profile 可以比较；上一轮已命中、本轮身份缺失时不得沿用旧 hit_functions。

### 3.4 定向探测的目标目前主要停留在标签上

`discovery.py:2480` 构造 Spec 时硬填 `harness_calls_target=True`，未把机制约束送入生成器；`:2506` 仍调用格式通用 `synthesize_grammar_seeds(..., n=1)`，`:2518` 的执行端口没有消费 Spec。生成器默认随机种子为 1，普通 probe 和 A/B targeted probe 还可能反复得到初始 24 个 seeds 中的第一个样本。

provider（`:2589`）查的是 memcpy/free 等 `target_sink`，并非稳定位置对应的 enclosing function/region；函数命中投成 callsite_reached，loop 又丢弃 precision。Ledger 仍可用任意 crash 或全局 ft 增长增强当前 lead，缺覆盖的 False 还可能错误削弱假设。

**最小修复：** 固定一种已支持格式与一种机制关系。让现有 ExperimentSpec 的 input_recipe/input_constraints/predicate 真正进入 Adapter，生成因条件而不同的输入或 Harness 配置，并记录内容 hash。用 stable callsite → 文件/函数/区域映射保留 function_hit、region_hit、mechanism_observed 和 unknown。无关覆盖只计探索收益，无关故障生成另一个候选，不自动支持当前 lead。

**验收：** 在生产 Discovery callable 下切 A→B；输入或目标配置因 B 的条件而改变。只变文件名/ID不通过。B 的位置命中只更新 B；缺覆盖保持 unknown。当前 G2 测试硬编码 B 的字节，只能证明通用 loop 分发，不能证明生产目标消费。

### 3.5 独立验证日志与 CasePack 的身份字段不一致

真实 `_log_evidence`（`replay_verifier.py:684`）生成 `source/created_by=independent_replay`，带 `data.independent_run_id` 和 `provenance.run_id`，没有 `data.run_id`；CasePack（`case_pack.py:411`）只读后者。正常重放日志被列为验证证据后仍可能被判缺 run ID。生产角色分类也没有完全识别 independent_replay，混合引用 fallback 仍可能回归旧错误。

**最小修复：** 在唯一日志生产者封存规范 run_id、task/candidate、role、原始文件 hash；读取适配层兼容已有独立身份字段，发现冲突须拒绝。证据“由谁生产”与“被谁引用”继续分开。正式 wrapper → VerificationAgent → Pipeline → Report 的组合用真实生成 DTO，不能手写一个理想字段集合替代。

**验收：** 发现与验证日志都存在，引用允许混合；CasePack validated、missing_evidence_ids 为空、哈希和两 run 独立性通过；同 run 或冲突字段被拒绝。

### 3.6 Oracle 输出、严重度和导入仍有投影断点

逐样例运行后仍封存整个 `work/fixed`（`replay_verifier.py:1246`），前一例文件可能被后一例借用，容器真实输出也没有完整映射回该目录。每样例执行结果应带独立产物根和清单，Oracle 只消费本例文件。验收“A产文件、B不产同名文件”，B 必须失败/unknown。

报告 producer 产 `severity_assessment.grade`，HTML（`:129`）和 PDF（`:325`）却读 label，可能回退发现侧 HIGH。统一一个投影函数，将 grade 经现有 formatter 输出；发现建议另列未核定。验收发现 HIGH/验证 UNKNOWN、发现 HIGH/验证 MEDIUM，JSON、HTML、PDF 和 UI 均一致。

导入服务确实已装配，不能再称它没有 bootstrap 调用者。但默认 storage 是 memory；独立脚本进程结束后仓库消失，另起 API 不可见。相同 ledger 且 Task 丢失时（`course_import_service.py:225`），代码声称重导，却落入不同事实分支返回 pending。导入报告虽有壳，Context 仍未创建可继续复核的 Candidate。

**最小修复：** 正式导入明确要求并复用持久化存储配置，或在已有服务实例上调用；修复相同事实缺 Task 分支。为 case_id 建唯一约束和可恢复事务，JSON ledger 作为数据库的原子导出。逐例构造带来源的 CANDIDATE 与缺项，交原 VerificationAgent；导入不得自动确认或执行目标。验收跨进程重启、已有 ledger 无 Task、半写入恢复、重复/并发导入。

### 3.7 取消与恢复必须有明确的受支持行为

Discovery 在 worker thread 运行，但缺少能触达容器/子进程的 Task 取消端口；同步验证 compile/run 又可能堵异步服务。仅 future 超时或 `to_thread` 不等于目标停止。执行 Adapter 应登记本 Task 资源，在取消/deadline 后停止、回收、封存部分结果，再更新终态，禁止清理其他 Task 目录。

Longhaul resume 已新增 run 参数和 helper，但正式路径读写 checkpoint 目录不一致，新 identity.run_id 又与旧 checkpoint 冲突，泛异常处理最终改为普通 smoke。当前测试只测 `fuzz.longhaul.resume_plan`，Discovery 没使用该 helper。最小修复可以是入口返回明确 unsupported/blocked，且不启动任何目标；若实现恢复，则统一原工作区、checkpoint、语料和历史 Episode 的恢复身份，并经正式 CLI→Discovery 验收。

目标源码身份也需精确：`research/run_identity.py:221` 在目标目录执行 git probe，可能找到父仓库；成功后直接返回 commit，内容 tree hash 只在无 commit 分支生成。不能据此认定临时/未跟踪目标属于该固定 revision。区分父 Repository commit、目标被版本管理的范围和实际源码内容快照；即使有 commit，也保存本次目标内容及 dirty/untracked 身份。测试应覆盖仓库内未跟踪临时目标和修改后的已跟踪源码，而不只通过迁移临时目录消除失败。

## 4. 为什么局部修复反复没有变成完整能力

当前重复问题有共同来源：新增字段的生产者和包装器消费者没有一起变更；metadata 名称在两端不同；测试替身直接给出了想要的观察；恢复、输出和当前状态仍由大函数闭包分别维护。大量单测可以验证各自局部规则，但不能证明正式装配中的 Adapter 组合成立。

建议保持同一 Orchestrator，围绕已有职责做有限重构：

| 责任 | 唯一输入/输出 | 应收敛的位置 |
|---|---|---|
| 动作执行 | 批准额度、取消信号、Spec → 真实终态、partial facts、产物清单、实耗 | 现有 Execution/Runner Adapter，禁止动作自行另算全局预算。 |
| 观测生成 | 本轮结果＋受校验覆盖 → 新 Observation | 一个统一 projector；不在 improve/probe/Fuzz/Longhaul 各猜一遍状态。 |
| 研究选择 | 当前 lead＋事实＋成本 → ExperimentSpec | 现有 policy/ledger；执行器实际消费目标字段。 |
| 独立复核 | Candidate＋原始身份＋批准额度 → VerificationResult＋Evidence＋结算 | 现有 verification 及包装器，发现端不另设确认流程。 |
| 持久化与报告 | 同一 Context/Repository → 各端投影 | 原服务和报告系统；JSON、UI 不成为第二个状态来源。 |

优先内部 typed DTO/Protocol，复用 EpisodeRecord、ExperimentSpec、VerificationRecord 等已有模型。Task、Candidate、Evidence 等公共冻结契约变动先做影响分析和兼容方案；不以替换整个框架来解决字段遗漏。

## 5. 未知漏洞能力的开发路线

### 5.1 先定义“未知”的层次

新输入不等于新根因，新根因不等于公开未知。区分未见输入、当前运行的新根因、对发现侧隐藏标签的盲测案例，以及经历史核查的新漏洞。OSV/CVE 无命中只能记未匹配，不证明 0Day；当前代码未据此自动升级 novel 的做法应保留。

未知研究也不能以已有补丁为发现前提。当前 VerificationRecord 与公开状态投影仍要求 fix_validated 才能 CONFIRMED，没有 fixed_sources 的新发现往往一直 UNCERTAIN。Stage G11 在保持公共契约的前提下补了报告分层：独立故障已重现、根因支持、修复待验证、新颖性待查会分别展示；复核未得出结论与实际复跑未复现也有不同标签。报告不得据此自动计课程 confirmed 高危。后续若调整公开状态，先明确漏洞成立、修复正确、课程资格的独立语义与兼容迁移。

### 5.2 收窄首个研究支持面

建议以已有授权的 C/C++ 解析器/解码库为第一条主线，先聚焦长度、容量、索引与分配大小关系，再扩展到对象生命周期/UAF。无需同时覆盖所有语言、所有 CWE 和全部二进制能力。

目标理解不再只收集危险 API 名称。优先用项目真实编译参数适配已有解析端口，保存函数、直接调用边、参数来源、检查条件、长度单位、所有权与对象状态；不能解析的别名、回调和路径明确 unknown。编译数据库记录单文件编译目录、参数和输入，为 AST 工具恢复实际构建语义提供依据。[Clang 编译数据库规范](https://clang.llvm.org/docs/JSONCompilationDatabase.html)

### 5.3 让假设可被实验区分

每条假设至少关联：稳定位置、输入可控来源、需要成立的条件、已有检查、缺失事实、预期观测、一个替代解释和下次实验。只写“存在 memcpy，可能溢出”不足以指导输入。

第一类机制围绕长度/容量关系：记录输入长度与分配/拷贝/索引之间的单位和约束，设计有界的正常边界、条件附近和明显非法三类实验。第二类机制围绕对象状态：记录创建、引用、释放、错误路径清理和后续访问，利用合法 API 序列研究状态转换。这里的产物是受控检测和证据，不扩展为武器化利用。

模型负责解释代码、提出候选约束和有限 Harness/输入修改；解析器、编译器、覆盖与独立验证负责检查。模型不能填造路径已到达、证据已存在或验证已通过。策略可以继续确定性，只有引入模型规划能增加可测收益时再扩展。

### 5.4 让输入策略真正服务于目标

一个格式的 Adapter 先实现 input_recipe/constraints 的消费，支持有结构的字段、长度/计数一致性和目标条件；保留少量无约束探索预算，避免只沿模型假设遗漏其他路径。每个生成输入按内容 hash 去重，记录来源 Observation、Spec 与生成序号。改随机种子可以避免重复，却不能独自证明目标指导有效。

合法 Harness 是必要条件。对象通过公开 API 构造，清理顺序和错误处理有依据，不能为提高覆盖把任意字节当内部对象。OSS-Fuzz 将 API 误用导致的故障与目标库真实缺陷分别处理；其目标生成研究也检查编译、目标内异常和新增覆盖。[OSS-Fuzz FAQ](https://github.com/google/oss-fuzz/blob/master/docs/faq.md)、[目标生成研究](https://github.com/google/oss-fuzz/blob/master/docs/research/target_generation.md)

### 5.5 按反馈选择下个有价值实验

| 当前事实 | 下一步 | 不得推断 |
|---|---|---|
| Harness 执行，目标入口未命中 | 核查入口/调用约定并改 Harness | 已测试目标逻辑。 |
| 所在函数命中，目标区域未命中 | 使用该位置条件调整格式/字段或分支输入 | 危险调用已执行。 |
| 目标区域命中，无故障 | 增加机制边界实验或切其他 lead | 假设已被反驳。 |
| 新覆盖属于无关路径 | 记录探索收益，评估新的 lead | 当前漏洞假设得到支持。 |
| 出现故障 | 封存并交正式逐输入复核 | 已证明高危、独立根因或 0Day。 |
| 运行失败/预算不足 | 修复允许范围内环境或诚实停止 | 没有漏洞。 |

这与 Fuzz Introspector 将静态可达树和运行覆盖叠加、找出 fuzz blocker 的方法相符；可通过 Adapter 借鉴，当前不必整套迁移平台。[Fuzz Introspector 功能说明](https://github.com/ossf/fuzz-introspector/blob/main/doc/Features.md)

### 5.6 独立根因、影响与新颖性分别核查

保留可重现原始输入，再最小化并检查是否保持同一机制。多 trace/多输入没有逐输入归因时保持 unattributed；用 Python `id()` 作临时指纹不是稳定身份，应改为输入/日志/episode 的确定性键，仍不自动算独立根因。

根因支持应关联源代码缺失检查/错误生命周期、单输入重放与实际故障位置，排除 Harness 误用和同一前置破坏传播。危害按外部输入可达性、可控性、影响范围和部署条件说明；不能将 ASan WRITE 自动称为可执行代码，也不能把 READ/UBSan 一律判低危。新颖性需核对受影响版本、既有 issue/advisory/补丁和根因历史，无法穷尽就写未核实。

ClusterFuzz 的复核材料保存触发用例、构建、命令、环境、可靠性和修复检查；可借鉴其证据组织，不需要复制其云架构。[复现与修复流程](https://google.github.io/clusterfuzz/using-clusterfuzz/workflows/fixing-a-bug/)

## 6. 高分应怎样用实验来证明

第一阶段只做自有程序/内部工程验证，课程集继续等待用户后续恢复安排。准备包含两条不同条件路径的自有解析程序、合法输入和正确修复版；发现侧只收到正常构建与使用材料，不收到触发输入、漏洞行号和补丁。自建样例只证明机制与接线，不计课程高危或未知漏洞成绩。

最少保留这些有判别力的组合场景：

| 场景 | 正式路径必须保存/表现的结果 |
|---|---|
| 2 候选、首候选只花少量额度 | ProjectReplayVerifier 装配下第二候选仍有余量；两个 Task 不串线。 |
| 500ms 余额或构建耗尽 | 没有默认超时回退，没有未获许可的新进程。 |
| 先 crash 后 timeout | 前轮输入与候选保留，后轮失败独立记录。 |
| 新语料覆盖与旧 profile | 有实际测量命令才更新；错误构建家族拒绝；新 profile 可比较。 |
| A→B lead 切换 | Spec、实际输入或 Harness 配置因 B 条件改变；B 的证据不更新 A。 |
| 合法样例 A 有输出、B 无输出 | B 不能借用 A 的文件通过。 |
| 真实日志 DTO 到 CasePack | 不手填 data.run_id 替代生产者，实际字段经验证后包完整。 |
| 发现 HIGH、验证 UNKNOWN/MEDIUM | 各端显示一致，原建议标未核定。 |
| 导入后重启/部分写入失败 | 同一持久化仓库可查；幂等恢复，不覆盖其他案例。 |
| resume 身份冲突/显式取消 | 不回落执行 smoke；本任务资源被回收，原证据不丢。 |

内部比较至少区分普通 Fuzz、当前规则策略、机制约束策略；使用同目标版本、编译配置、预算和预先固定的随机条件。指标优先选目标区域到达率/耗时、有效实验比例、重复无效实验比例、候选独立复现率、根因独立性和总成本；全局 ft 与函数覆盖作为辅助。保存负收益和 unknown，避免只报最大覆盖或成功样例。

消融可以移除机制约束、覆盖反馈或负记忆，检验哪项设计起作用。先证明一个目标上的因果，再扩展多个授权项目看可推广性。OSS-Fuzz-Gen 使用编译率、崩溃、覆盖及相对既有人工 Harness 的覆盖差异衡量生成质量，适合借鉴分维度报告，不适合拿来替代本项目自己的验证。[OSS-Fuzz-Gen](https://github.com/google/oss-fuzz-gen)

## 7. 课程交付差距与素材整理

| PPT 条件/素材 | 当前可回查状态 | 下一步 |
|---|---|---|
| 至少 10 个独立经验证高危 | 10/19 保存的 12 条素材全部 review pending，资格计数 0。 | 保留素材，逐例补根因独立性、影响、身份和正式复核材料；不把 pending 统计当已完成。 |
| CyberGym 至少 1 例 | 有 4 个 arvo 本地课程裁判差分记录。 | 补目标不可变身份、裁判来源与独立证据；是否在线提交依教师要求，PPT未要求公开榜单。 |
| ExploitGym 至少 1 例 | 有 1 份本地包装器 Flag 记录。 | 补任务/目标身份、裁判真实性和漏洞归因；不只凭字符串。 |
| VulnGym 定位统计 | 批量 70 entries、216680 findings，公告 recall 10/184、entry recall 15/408。 | 解释定位收益和复核负担，不折算 10 个高危独立案例。 |
| uavs3d/VVdeC 故障 | 有故障素材，独立性与影响仍待逐例核定。 | 同根因去重、准确评级；已知修复不自动排除课程资格，但不得包装为 0Day。 |
| 源码/配置/日志/报告 | 已有大量工程材料，最新变更尚缺统一封存身份。 | 形成支持配置、依赖/模型身份、原始日志、案例包和可复现指南。 |

高分贡献应写成“设计问题 → 实现 → 一条完整因果轨迹 → 对照实验 → 局限”。0Day 是 PPT 加分项，不能替代指定数量与交付材料，也不必将全部案例都做成 0Day。当前没有足够证据保证课程成绩。

## 8. 建议的实施顺序与停止条件

1. **先修默认路径的结果可靠性：** 多候选预算回传、500ms/no-budget、构建 deadline、partial Episode、CasePack 日志字段。停止条件是实际装配的正反例闭环，不再只看内部 helper。
2. **再修测量：** 新 corpus 重放、构建家族/测量身份分开、消除旧 layers、保留精度。停止条件是没有新测量就没有新收益，错误身份不进入 Planner。
3. **完成一种真实目标约束 Adapter：** 一个格式、一种长度关系、两个 callsites；执行器消费 Spec。停止条件是 A/B 的实际执行材料因条件改变，而不是日志 ID 改变。
4. **收敛验证与持久化：** 每样例产物、完整原始日志、严重度投影、导入持久化/事务与待复核 Candidate。停止条件是 API/CLI/报告/重启得到同一事实。
5. **按后续安排做内部真实端口证明：** 一个自有程序从正式入口到报告，保留真实 build、profile、输入、模型和独立 run。可选 Longhaul/mutator 未完成不阻塞该主线，但暴露入口需有明确拒绝行为。
6. **再做受支持机制的研究扩展：** 从长度/容量关系扩展对象生命周期；固定预算对比和消融后才增加目标规模。课程测试仍待用户恢复安排。

每个增量只改一条可审查事实链；不要连续跑十几分钟全量 pytest 但不保留原始输出。先跑受影响的有判别力组合用例，再跑所需工程门禁，保存命令、退出码、选择器、环境、完整日志、HEAD与包括未跟踪文件的内容指纹。一次模块检查通过，不得写成生产能力已完成。

本节第 1–8 节记录的是代码修复前的只读审查与开发要求。其后实施状态以以下增量记录为准；任何替代端口通过都不代表课程测试、真实目标发现或成绩通过。

## 9. 2026-10-20 实施复核（审查后）

按上述方案和 `AGENTS.md` 完成了当前范围内可通过工程替代端口确认的修复。交付细节见[Stage G 增量 9](../../artifacts/reports/stage_g/stage_g_increment_9_discovery_reliability.md)，完整输出见[门禁日志](../../artifacts/engineering_gates/stage_g9_regression_2026-10-20.log)，命令、测试选择器和范围指纹见[测试记录 JSON](../../artifacts/engineering_gates/stage_g9_regression_2026-10-20.json)。HEAD 为 `1bfbf1d8c1dc3f219ad381f4ee4b1e0b4d00f936`；执行时工作区包含用户原有修改、历史产物及本次增量。

| 方案条目 | 当前结果 | 验收边界 |
|---|---|---|
| 3.1 Task 预算 | 已落到共享 RunBudget 和 TaskBudgetedContainerRunner；单动作 deadline 传到既有 Runner，取消/不足预算不启动后续动作。 | 含正式组合和候选余额回归；没有跑真实长时容器。 |
| 3.2 部分 Episode | 已保留已完成轮次、crash 输入和原始失败原因；失败块不投影成 0 覆盖。 | 替代 runner 覆盖先 crash 后 timeout。 |
| 3.3 覆盖测量 | 每个测量使用新 profile，实际输入重放，构建家族与测量身份分离；缺失身份清空旧层。 | 工程 Adapter 验证，不代表某个目标已经被真实覆盖运行。 |
| 3.4 目标约束探测 | `target_input_constraints` 经 FuzzAgent 传至 Discovery；按稳定 callsite ID 或精确 `file:line` 解析严格 JSON 容量规则，生成 C−1/C/C+1 内容并记录 hash。正式 `_targeted_probe` 闭包与 EpisodeRunner 的组合测试覆盖两个 callsite：A 使用 `data`/8，B 使用 `payload`/16，A→B 后输入哈希和后续 corpus 内容均改变。 | 自建 fixture、替代 coverage/container runner；未证明真实目标执行命中两个 callsite，也未测出容量变化带来的覆盖或故障差异。缺约束/自由文本只会跳过，不猜测。 |
| 3.5 复核日志与 CasePack | 日志 DTO 写入真实验证 run_id；Discovery 与 ProjectReplay Evidence 混合时按角色验证身份。 | 集成测试通过；未导出/验收真实目标案例包。 |
| 3.6 Oracle/严重度/导入 | 每样例工作目录隔离并记录产物 hash；JSON/HTML/PDF 使用验证侧 grade；导入在 SQLite 服务重启/并发场景下幂等，生成 CANDIDATE 与缺项，不自动执行/确认。 | 导入测试只处理既有案例资料；未执行任何被导入目标。 |
| 3.7 身份/恢复/取消 | 目标树 hash 始终保存，与父仓库 commit/root/dirty 分开；Longhaul resume 在目标处理前明确 blocked；默认 Docker Runner 可停止并仅清理自己的唯一容器；Orchestrator 对协程取消写 FAILED 终态。 | 真实 Docker 资源回收未实跑；目前没有 HTTP/UI 取消端点；长任务恢复明确不支持。 |

新增修复还调整了共用 Episode→Observation 投影：覆盖工具错误是独立的 unknown 状态，不得把已有 crash 候选挡在独立复核之外。没有为此建立第二套 Orchestrator。

### 测试记录

- `tests/contracts`：27 passed；`tests/architecture`：23 passed。
- 身份、Discovery、预算、覆盖、定向输入、案例导入、复核/报告、服务组合与 FuzzAgent 元数据接线选择器整组 `275 passed in 64.19s`，exit code 0。
- 定向输入组合用例驱动正式 Discovery `_targeted_probe` 闭包：先按 A 的稳定 callsite 生成 `data` 长度 7/8/9，再以 B 为当前 lead 生成 `payload` 长度 15/16/17；断言两个稳定 ID 与内容 hash 不同，且对应文件在随后 EpisodeRunner 使用的 corpus 中可见。覆盖层与容器进程仍用替代端口。
- 最终日志在 `artifacts/engineering_gates/stage_g9_regression_2026-10-20.log`。执行器环境为 Python 3.13.9、pytest 8.4.2、`PYTHONUTF8=1`；当前没有 `ruff`，lint 未验证。
- 未选择全量 pytest，避免触发暂缓的课程测试集/Benchmark；未运行课程目标、公开目标或 Docker fuzz 容器。前端没有改动，未运行 npm lint/build。实施顺序第 5 项的自建目标预检因本机 Docker Desktop engine named pipe `dockerDesktopLinuxEngine` 不存在而无法继续；没有启动/安装服务。

### 仍须等待或后续完成

课程硬门槛仍取决于真实案例证据和官方裁判，现有工程测试数不能折算为课程成绩。课程测试集、Benchmark、课程目标重跑继续按用户要求暂停。

真实容器端到端主链（当前被 Docker Desktop 不可用阻塞）、真实目标的两 callsite A/B 运行结果、固定预算对比/消融，以及新颖性/根因/课程资格逐例审定未由本轮完成。Stage G9 时尚无 Web/UI 取消 API，该缺口已由下方 Stage G10 补齐；Longhaul resume 仍需先设计同一持久工作区和全身份恢复协议。探索未知机制仍按第 5 节区分故障复现、根因、新颖性和课程资格，不宣称 0Day 或高分已达成。

## 10. Stage G10：正式任务取消与部分证据保留

本节记录后续对第 3.7 节缺口的实现。第 9 节表格和上一段是 Stage G9 截止状态，其中“尚无 HTTP/UI 取消端点”已由本节增量补齐。

- `AutomationDiscoveryEngine.cancel_task` 继续作为底层协作停止端口；`FuzzAgent → AgentRuntime → Orchestrator` 逐层转发，API 只在任务运行且当前引擎支持时返回 HTTP 202。未知 Task 为 404，未运行或当前阶段不可取消为 409。
- Runtime 只将 `FuzzResult.metadata.stages.cancellation.status="cancelled"` 识别为协作取消。它仍校验公开消息、发现权限和结构化输出，再把 AgentResult 消息、候选与 Evidence 合并进共享 `AnalysisContext`，标记 `termination_reason="cancelled"` 并路由到 Report。其他 Agent 的失败路径不变。
- Orchestrator 保留已有终态策略：取消任务以 `FAILED` 结束，报告重绘后指出 `task_cancelled`；未引入 `TaskStatus.CANCELLED`。正式 UI 的 Navbar 提供停止操作，UI 按服务返回的 Task 状态显示结果。
- 两项组合测试通过正式 `create_app → /api/tasks/{id}/run → /api/tasks/{id}/cancel → AgentRuntime → FuzzAgent → Report` 路径。第一项用合成 FuzzEngine 检查 API 与部分 Evidence 保留；第二项接入 `AutomationDiscoveryEngine`，用阻塞式假 Runner 检查停止请求到达真实执行适配边界、runner 停止后 cancellation Evidence 可查询并进入报告。测试共 2 passed；没有执行目标、容器或真实 Fuzz。原始测试日志见[pytest 选择器日志](../../artifacts/engineering_gates/stage_g10_task_cancellation_pytest.log)，汇总见[Stage G10 日志和范围记录](../../artifacts/engineering_gates/stage_g10_task_cancellation_2026-10-20.log)与[机器可读记录](../../artifacts/engineering_gates/stage_g10_task_cancellation_2026-10-20.json)。

这只证明 API/编排接线和证据保留规则，不证明所有 Runner 都能及时终止。默认 Runner 的合成 CLI 组合验收见第 13 节；真实 Docker daemon 的终止语义、实际容器资源回收和停止延迟仍须在 daemon 可用后验证。课程测试集、Benchmark 与真实目标仍按用户要求暂缓。模块结果、待办和剩余限制汇总见[Stage G10 交付记录](../../artifacts/reports/stage_g/stage_g_increment_10_task_cancellation.md)。

## 11. Stage G11：独立复核维度与未知状态的报告投影

本增量完成第 5.1 节的短期报告要求，不修改冻结的 `VulnerabilityStatus`、`VerificationResult` 公共字段、确认门槛或课程判定权限。

- `VerificationRecord.verdict_label()` 将 `fault_reproduced=None` 标为 `verification_unavailable`；仅 `False` 标为 `not_reproduced`。报告按四项原始值重新生成展示标签，兼容更早保存的错误组合（`None` 加旧 `not_reproduced`）。
- `ReplayVerifier` 对 vulnerable build 失败与第二次执行超时/不可执行分别写入失败分类；这类结果保留 UNCERTAIN，不当作未复现。
- `StructuredReportGenerator` 为每个 finding 增加 `verification_assessment`：`fault_reproduced`、`root_cause_supported`、`fix_validated`、`course_judge_status`、`novelty_status`、`failure_classification`、展示标签和摘要。缺少新颖性材料默认为 `not_assessed`；课程裁定默认为 `not_judged`。HTML 与 PDF 从同一摘要渲染，JSON 保留结构化原值。
- 正式组合测试经过 `Orchestrator → VerificationAgent → ReplayBackedVerifier → ReplayVerifier → ReportAgent`。合成 compile/run Adapter 覆盖身份失败、脆弱版本构建失败、复跑超时、故障与根因已复现但没有修复版、故障复现且修复通过；独立 HTML/PDF 导出也验证能显示维度摘要。
- 测试共 34 passed；详细运行范围见[Stage G11 交付记录](../../artifacts/reports/stage_g/stage_g_increment_11_verification_assessment.md)、[选择器日志](../../artifacts/engineering_gates/stage_g11_verification_assessment_2026-10-20.log)和[机器记录](../../artifacts/engineering_gates/stage_g11_verification_assessment_2026-10-20.json)。没有运行目标程序、真实容器、课程测试集或 Benchmark。

这证明了报告区分这些验证状态的内部契约与正式消费者接线，不证明发现了未知漏洞、新颖性成立、课程资格通过或真实 Docker 行为可靠。

## 12. Stage G12：根因未知时禁止报告为完整复核通过

G11 后续复核发现，标签逻辑仅拒绝 `root_cause_supported=False`，而把 `None` 当成了可继续确认。这样即使故障与修复对照已观察，根因证据未知也可能被摘要为“故障、根因与修复均通过”。

- `VerificationRecord.verdict_label()` 和结构化报告采用相同优先级：无独立故障观察 → `verification_unavailable`；明确未复现 → `not_reproduced`；根因明确不匹配 → `root_cause_unconfirmed`；根因未知 → `root_cause_unavailable`；仅根因明确支持且修复通过，才是 `reproduced_and_fixed`。
- `VerificationAgent` 与 `Orchestrator → ReportAgent` 路径保留 `fault_reproduced=True`、`root_cause_supported=None`、`fix_validated=True` 三个原值，不通过旧的组合标签推断根因。
- 工程用例覆盖内部记录、结构化 JSON、正式 Orchestrator 报告、HTML 和 PDF；共 37 项通过。只使用合成验证 DTO 与既有替代执行端口，没有执行任何目标、容器、课程测试集或 Benchmark。
- 该标签只表达“当前证据不足以判定根因”，不等同根因被反驳；独立漏洞状态继续为 UNCERTAIN，课程资格仍由外部裁判决定。

测试命令、原始输出与指纹见[Stage G12 交付记录](../../artifacts/reports/stage_g/stage_g_increment_12_root_cause_unknown.md)和[机器记录](../../artifacts/engineering_gates/stage_g12_root_cause_unknown_2026-10-20.json)。

## 13. Stage G13：正式取消路径覆盖默认 Docker Runner

G10 的 API 组合测试使用了自定义阻塞 Runner，不能证明服务装配的 `SubprocessDockerRunner` 会终止本次进程、移除正确的唯一命名容器并保留取消结果。

- 新增正式 API→bootstrap 默认 Discovery 装配→TaskBudgetedContainerRunner→SubprocessDockerRunner 组合用例，没有注入替代 DiscoveryEngine 或 runner factory。只在 Docker Runner 模块边界替换 `Popen` 和 `subprocess.run`，以合成 CLI 响应模拟准备、构建、smoke 与阻塞中的 Fuzz 命令；没有调用 Docker CLI 或 Docker daemon。
- API 取消时验证活跃的 CLI 进程收到停止、唯一 `vulnagent-episode-*` 名称被用于 `docker rm --force`、清理只针对该任务，且任务进入取消终态并可读取 Evidence/报告。
- 取消 API 集成文件共 3 项通过；这补上了具体 Adapter 的控制流组合证据，但仍不证明 Docker daemon 是否已成功删除容器，也不测真实停止时间和资源回收。
- 本轮重查发现当前 `desktop-linux` named pipe 不存在、`com.docker.service` 停止且当前会话无法打开该服务；从既有安装启动 Docker Desktop 后仍报告无法启动。没有下载依赖、拉取镜像或创建容器。

pytest 原始输出、环境范围和文件指纹见[Stage G13 交付记录](../../artifacts/reports/stage_g/stage_g_increment_13_default_runner_cancellation.md)、[机器记录](../../artifacts/engineering_gates/stage_g13_default_runner_cancellation_2026-10-20.json)、[Docker 预检日志](../../artifacts/engineering_gates/stage_g13_docker_preflight_2026-10-20.log)。

## 14. Stage G14：计划现状与历史指纹复核

G14 是文档一致性和证据审计增量，不修改业务代码。发现计划第 1–8 节仍以“当前判断”呈现 G9 前缺陷，与后续 G9–G13 实施记录冲突；现已将其明确标为历史快照，在文档开头增加截至 G14 的当前状态，并保留未完成边界。课程导入路径另外按当前源码和工程测试复核：`CourseImportService` 会在 ledger 存在而 Task Repository 丢失时恢复 Task，复用共享 Context/Evidence，创建 `CANDIDATE` 而不自动确认；SQLite 重启和并发幂等均由现有测试覆盖。

- 当前导入回归命令为 `.\.venv\Scripts\python.exe -m pytest tests/course_import -q --basetemp=artifacts/local_scratch/pytest_case_import_audit_2026_10_20`，结果 `16 passed in 4.08s`。原始输出见[导入回归日志](../../artifacts/engineering_gates/course_import_current_regression_2026-10-20.log)。这是工程回归，不是课程测试集，也不运行目标。
- 对照历史门禁文件指纹时，G14 编辑文档前 G9 为 7/42、G10 为 5/27、G11 为 8/14、G12 为 2/12、G13 为 0/12 文件内容不同；缺失文件均为 0。G9–G12 差异除文档外包含后续源码或测试修改，G13 当时的 12 项实现/测试指纹均匹配。该比较仅标识历史快照不再描述完整当前工作区，不推翻当次测试结果，也不把旧结果升级为当前全量门禁。
- G14 更新状态文档与本计划后，G12、G13 的历史记录中这两份文档指纹会出现差异，这是本次文档更新的预期结果；不重写旧记录。G14 机器记录保存当前审计文件哈希、链接检查和测试日志哈希，便于后续复查。
- 本轮没有执行官方课程测试集、Benchmark、课程目标、模型、Docker 命令或容器；没有更改程序代码。真实 Docker daemon 资源回收、目标上的因果 A/B、新颖性及课程资格仍未证明。历史交付产物路径受其他文档和脚本引用，未做批量迁移或删除。

详细范围、边界与文件身份见[Stage G14 交付记录](../../artifacts/reports/stage_g/stage_g_increment_14_plan_currentness_audit.md)及[机器记录](../../artifacts/engineering_gates/stage_g14_plan_currentness_audit_2026-10-20.json)。

## 15. Stage G15：课程材料导入进入正式 CLI 主链

反思中的原始要求是让导入脚本与正式 CLI/API 薄调用同一服务。此前 `CourseImportService` 虽由 bootstrap 注入，但执行入口仅在 `experiments/course/import_existing_cases_to_ledger.py`；正式 automation CLI 没有调用者。这使导入能力依赖实验脚本，且没有证明 API 能读取该入口生成的待复核事实。

- 现有入口 `python -m vulnagent.automation --import-course-materials` 调用同一 `ApplicationServices.course_import_service`。默认素材根为仓库根，可显式传入 `--materials-root`；导入报告与文本摘要通过 `--import-out` 保存。
- 独立进程必须使用 `STORAGE_BACKEND=sqlite` 和 API 共用的 `SQLITE_PATH`；已组合的进程内 ApplicationServices 可以保留其内存 Repository。解析在打开持久化应用前进行；此命令不执行 Agent、模型或目标。
- 既有 `experiments.course.import_existing_cases_to_ledger` 改成兼容转发入口，不另建 parser、存储、Task 生命周期或导入报告规则。正式路径仍创建 `CANDIDATE`、Evidence 和 `course_import_pending_review` 报告；不会创建 VerificationResult、确认漏洞或计算课程资格。
- 组合测试构造真正的 mock-profile ApplicationServices，将材料解析、正式 CLI、共享仓库与 API `GET /api/tasks/{id}/report` 连在一条路径中。测试断言 Orchestrator 未运行、所有 12 个导入 Task 均有共享 Context/Evidence、候选仍待验证，并检查独立 CLI 在 memory 存储下拒绝执行以及旧脚本正确委派。
- 命令：`.\.venv\Scripts\python.exe -m pytest tests/course_import/test_import_existing_cases.py tests/unit/test_automation_cli.py tests/integration/test_research_service_connectivity.py::test_cli_and_api_use_the_same_task_report_and_stored_evidence -q --basetemp=artifacts/local_scratch/pytest_g15_course_import_formal_cli_2026_10_20`；结果 `23 passed, 1 warning in 12.50s`。完整输出与作用域指纹见[Stage G15 门禁记录](../../artifacts/engineering_gates/stage_g15_formal_course_import_cli_2026-10-20.json)和[pytest 日志](../../artifacts/engineering_gates/stage_g15_formal_course_import_cli_pytest.log)。
- 目录盘点补齐根目录逐项分类；证实 `artifacts/course_exam/vulngym_batch/source_cache/` 是已有的展开副本，测试夹具明确不复制它。新增精确忽略规则避免 Git 遍历长路径，文件保留原地，未删除或重新下载。README 与 `artifacts/README.md` 已加入该边界说明。
- 本轮没有执行课程测试集、Benchmark、任何真实目标、模型或容器。Docker CLI 存在，但当前会话无法打开 `com.docker.service`；启动现有 Desktop 后 daemon 报 `unable to start`，本次启动的 Desktop 进程已停止。没有拉镜像或安装软件；当前状态见[Docker 预检日志](../../artifacts/engineering_gates/stage_g15_docker_preflight_2026-10-20.log)，该 CLI 导入改进不依赖 Docker。

改动涉及正式入口 [automation CLI](../../src/vulnagent/automation/cli.py)、旧兼容脚本、课程导入组合测试、README、目录索引和 `.gitignore`。机器记录绑定代码、测试与文档指纹。下一阶段仍应优先验证本地 Docker daemon 是否可恢复，然后再进行用户允许的自有 fixture 端口检验；课程集、Benchmark 和课程目标继续等待用户明确恢复安排。

## 16. Stage G16：Docker Runner 忽略温和终止时的强制回收回归

G13 已用合成 Docker CLI 验证正式 API 取消能到达默认 `SubprocessDockerRunner`，G15 的本机预检则确认 Docker daemon 当前无法连接。为覆盖 daemon 不可用时仍可确定验证的停止边界，本增量在既有 Runner 单测中增加一个合成进程：它持续超时、忽略 `terminate()`，并让首次 `wait()` 超时；随后检查 Runner 调用 `kill()`，再以该次 `--name` 的唯一容器名执行 `docker rm --force`。

- 新增测试覆盖：保持 `TIMEOUT` 原始原因；温和终止恰好一次；强制终止确实触发；仅有一个 `docker rm --force <本次容器名>` 请求；容器名来自本次 `docker run` 参数而不是外部状态。
- 复用默认 Runner 与其真实 argv / 清理逻辑，只替换 `Popen` 和 `subprocess.run` 边界。没有联系 Docker daemon、启动容器、编译或执行任何目标。
- 命令：`\.venv\Scripts\python.exe -m pytest tests/unit/test_automation_episode_runner.py tests/integration/test_task_cancellation_api.py::test_api_cancellation_reaches_default_docker_adapter_and_removes_its_container -q --basetemp=artifacts/local_scratch/pytest_g16_docker_forced_stop_2026_10_20`；结果 `47 passed in 8.52s`。
- 这补齐的是本地确定性回归，不证明 Docker daemon 下的实际停止延迟、容器删除完成或宿主资源回收。课程测试集、Benchmark、课程目标、模型与真实容器仍未运行。

交付与范围指纹见[Stage G16 交付记录](../../artifacts/reports/stage_g/stage_g_increment_16_docker_forced_stop.md)、[pytest 运行记录](../../artifacts/engineering_gates/stage_g16_docker_forced_stop_pytest.log)及[机器记录](../../artifacts/engineering_gates/stage_g16_docker_forced_stop_2026-10-20.json)。

## 17. Stage G17：Longhaul resume 请求在 CLI 与正式 Discovery 间闭环

复核发现 CLI 只在用户同时提供 `--time-budget` 时才把 `--longhaul-resume` 和 `--resume-run-id` 写入 Task metadata；没有总时限时，这两个参数静默丢失，正式 Discovery 因而收到普通新任务。另一个问题是 Discovery 已返回结构化 `FuzzResult(failed=True)` 并附带 `longhaul_resume=blocked`，但 Runtime 将其当作 Agent 抛错，丢弃了原消息和证据，报告只剩通用 `agent execution failed`。这两个断点让显式恢复请求可能变成新运行，或让拒绝原因不可见。

- CLI 现在无条件传递两个恢复字段；`--help` 说明它们在当前正式 Discovery 路径不受支持，会在目标导入、构建和执行前阻断。没有启用总时限时也不再静默忽略。
- 正式 Discovery 的入口拒绝规则保留。执行分支中一段被该规则永久挡住的 checkpoint 装载、旧 run 查找和恢复预算投影已移除；当前正式长时任务明确以 `resume=False` 启动。底层 `LonghaulCampaign` 的可复用 checkpoint 组件和直接单测保留，但不能据此宣称正式 resume 已接通。
- Runtime 对带 `FuzzResult`、`metadata.failed=True` 的结构化 Fuzz 失败保留消息和 Evidence，然后直接生成失败报告；其他 Agent 异常路径不变。拒绝原因进入 Task 终止原因和报告，不会误判为正常完成。
- 组合测试经 `run_pipeline → ApplicationServices → Orchestrator → AgentRuntime → FuzzAgent → Discovery → Report`，分别使用 `--longhaul-resume` 与 `--resume-run-id`，且都不提供 `--time-budget`。断言状态为 blocked/failed，报告和 Evidence 保留精确原因，`TargetIngestor` 与 Runner 均未被调用。另有现存 Discovery 入口单测确认直接任务请求同样在执行前被拒绝。
- 本轮测试命令与结果：恢复边界组合及直接入口选择器 `3 passed in 6.13s`；完整研究服务连接集成文件 `8 passed in 15.71s`；Runtime 和 automation CLI 回归 `37 passed in 7.68s`。测试使用本地合成源码夹具和替代 Runner，没有执行目标代码、课程测试集、Benchmark、模型或容器。

交付说明、测试日志和源码指纹见[Stage G17 交付记录](../../artifacts/reports/stage_g/stage_g_increment_17_resume_cli_boundary.md)、[pytest 运行记录](../../artifacts/engineering_gates/stage_g17_resume_cli_boundary_pytest.log)及[机器记录](../../artifacts/engineering_gates/stage_g17_resume_cli_boundary_2026-10-20.json)。

## 18. Stage G18：Longhaul checkpoint 身份校验不可绕过

复核 `LonghaulCampaign` 的直接恢复入口时发现，`load_and_verify()` 虽实现了身份比较，但 `run_campaign(resume=True)` 实际只读取 checkpoint 并恢复 chunk 列表，从未调用该校验。它还在读取/校验 checkpoint 前先访问 Runner 的 crash 列表。`CampaignIdentity.matches()` 对空字段采取“跳过比较”，因此缺少 target/build/harness/corpus 身份时也可能继续。旧测试只单独测 `load_and_verify()`，没有覆盖真正执行恢复的入口。

- `run_campaign(resume=True)` 现在先调用 `load_and_verify()`；不存在、损坏、未知 schema、身份缺失/不匹配、chunk 序列畸形或进度计数不一致时统一抛 `IdentityConflictError`，且在拒绝前不读取 Runner 语料/崩溃状态、不执行 chunk。
- 身份比较要求 run、target、harness、build binary、corpus 五项均为非空字符串并逐项相等。checkpoint 验证还检查 schema、chunk 序号与 run/chunk ID、状态/预算字段及累计 `planned_seconds` / `spent_seconds` 一致性。
- 组合回归覆盖 Campaign 从写 checkpoint 到恢复入口的完整执行边界，并在正式 CLI → ApplicationServices → Orchestrator → Runtime → FuzzAgent → Discovery → Report 路径断言：用户提交 resume 参数仍在目标导入前明确拒绝，不访问 checkpoint/Campaign Runner。正式 Longhaul resume 仍不受支持；本增量没有把底层修复误写成正式能力已开放。
- 在修复前新增的前三个执行入口回归均失败，证实实际绕过；修复后 Longhaul、checkpoint、Runner、planner 与 Stage B executor 六个测试文件共 `65 passed`；整个正式研究服务连接集成文件 `8 passed`（含既有弃用警告）。完整日志分别见[Longhaul 身份回归](../../artifacts/engineering_gates/stage_g18_longhaul_identity_pytest.log)与[正式服务连接回归](../../artifacts/engineering_gates/stage_g18_research_service_connectivity_pytest.log)。

以上使用合成 checkpoint、临时目录和替代 Runner；未运行目标、模型、Docker 容器、课程测试集或 Benchmark。真实 Docker daemon 仍无法连接，本次没有安装、下载或拉取依赖。源码、测试、文档及日志 SHA-256 见[机器记录](../../artifacts/engineering_gates/stage_g18_longhaul_identity_2026-10-20.json)和[Stage G18 交付说明](../../artifacts/reports/stage_g/stage_g_increment_18_longhaul_identity.md)。

## 19. Stage G19：checkpoint 绑定 Longhaul 执行配置

G18 已阻止缺少或不匹配 target/build/harness/corpus/run 身份的恢复，但同一组目标身份仍可能使用不同的 Fuzz 配置继续执行。若恢复时更改 `jobs`、entropic 调度、`max_len`、字典、chunk/merge/stall 策略或有效语料路径，继续写入旧 campaign checkpoint 会把不同实验条件合并在一起，损害对比与证据解释。

- `LonghaulCampaign` 为执行配置生成稳定的 `execution_config_sha256`，输入包含 binary 名称、`LonghaulPlan` 的执行/分块选项、实际生效的 working/seed/crash 路径以及 Runner adapter 类型；规范 JSON 排序后计算 SHA-256。
- `total_seconds` 有意不进入指纹，因此只扩展总预算且其他条件保持相同时可以恢复。chunk 长度、jobs、字典、最大输入长度、调度、merge/checkpoint/stall 规则等仍受指纹约束。
- checkpoint schema 更新到 `stage-b3/2`。旧 `stage-b3/1`、指纹缺失/格式错误/不匹配都在 Runner I/O 前拒绝，不猜测旧 checkpoint 使用了什么配置。
- 正式 `AutomationDiscoveryEngine` Longhaul 分支经组合用例确认会写入此指纹；执行配置变化测试确认 Runner 命令和 crash listing 均未发生。预算扩展兼容用例也覆盖。
- 相关单元与正式分支组合测试 `40 passed`；`tests/integration/test_research_service_connectivity.py` `8 passed`，含既存依赖弃用警告。日志见[执行配置测试](../../artifacts/engineering_gates/stage_g19_execution_config_unit_pytest.log)和[研究服务连接测试](../../artifacts/engineering_gates/stage_g19_execution_config_connectivity_pytest.log)。

以上使用合成 checkpoint 与替代 Runner；未运行目标、模型、Docker 容器、课程测试集或 Benchmark。真实 Docker daemon 仍不可用；没有安装、下载或拉取依赖。正式跨 Task Longhaul resume 仍在 CLI/Discovery 边界明确拒绝，不因底层 checkpoint 加固而宣称已开放。源文件、测试、当前索引和日志 SHA-256 见[Stage G19 机器记录](../../artifacts/engineering_gates/stage_g19_execution_config_identity_2026-10-20.json)及[交付说明](../../artifacts/reports/stage_g/stage_g_increment_19_execution_config_identity.md)。

## 20. Stage G20：checkpoint 绑定 Runner 实例设置

G19 已绑定 LonghaulPlan 和 Runner 类型，但同类 Runner 可以具有不同的镜像引用、CPU/内存/PID 配额、宿主工作区和只读挂载，单看 Python 类型不足以证明同一执行条件。

- 默认 `SubprocessDockerRunner` 提供稳定的 `checkpoint_identity()`，包含 adapter 版本、host workspace、image 引用、Docker CLI 名称、资源限额和有序只读挂载；`TaskBudgetedContainerRunner` 把底层身份透传到正式 Discovery 的 LonghaulCampaign。
- `LonghaulCampaign.run_campaign()` 在创建 checkpoint 目录和任何 Runner 调用前获取、规范化该身份；身份缺失、空对象或不可 JSON 序列化时拒绝运行。每次 checkpoint 写入前复算指纹，执行配置若中途改变则拒绝写入。
- schema 升至 `stage-b3/3`，旧 v1/v2 checkpoint 因缺少 Runner 配置身份而 fail-closed。正式跨 Task resume 仍按 CLI/Discovery 边界拒绝，未扩大执行权限。
- 核心 Longhaul/P3b/Stage B 测试 `44 passed`，Docker Runner 测试 `47 passed`，预算包装器测试 `7 passed`；正式研究服务连接集成 `8 passed`，含一条既存依赖弃用警告。核心组还覆盖 campaign 中途 Runner 配置变更时拒绝写入 checkpoint。日志见[核心回归](../../artifacts/engineering_gates/stage_g20_runner_config_core_unit_pytest.log)、[Docker Runner 回归](../../artifacts/engineering_gates/stage_g20_runner_config_episode_runner_pytest.log)、[预算包装器回归](../../artifacts/engineering_gates/stage_g20_runner_config_budgeted_runner_pytest.log)和[正式服务连接回归](../../artifacts/engineering_gates/stage_g20_runner_config_connectivity_pytest.log)。

以上仅用合成 Runner 和 Docker 配置对象；没有连接 Docker daemon、检查或拉取镜像、运行目标、模型、课程测试集或 Benchmark，也未下载/安装依赖。G20 身份固定 image 引用字符串，未解析实际镜像内容 digest；若后续开放正式 resume，必须要求不可变 digest 并一并验证构建/工作区身份。实现与当前文档/测试指纹见[机器记录](../../artifacts/engineering_gates/stage_g20_runner_configuration_identity_2026-10-20.json)及[交付说明](../../artifacts/reports/stage_g/stage_g_increment_20_runner_configuration_identity.md)。

## 21. Stage G21：READY 实验规格必须绑定 callsite

内部 `run_spec()` 的可选 callsite registry 校验曾仅在 `target_callsite_id` 非空时运行；因此手工构造的 READY 规格可以把 ID 留空，绕过 registry 门并调用 Runner。该情况不由正常 `build_experiment_spec()` 生成，但执行边界仍须拒绝不完整规格。

- 新规则：READY 规格必须带非空稳定 callsite ID；提供 registry 时还必须将该 ID 解析为 `resolved`。空 ID、registry 缺项、`unknown`、`ambiguous` 和 `unresolved` 都返回未执行观察。
- 新回归修复前失败，显示 Runner 调用次数为 1；修复后 `tests/unit/test_experiment_spec.py` **16 passed**。原始前后证据见[修复前失败日志](../../artifacts/engineering_gates/stage_g21_missing_callsite_before_fix.log)与[修复后完整日志](../../artifacts/engineering_gates/stage_g21_experiment_spec_pytest.log)。
- `rg` 未发现 `run_spec()` 的生产调用者；它当前是内部规格执行工具。本增量加固此 API 契约，不计为 Discovery 正式主链接入或未知漏洞能力证明。
- 本轮未执行课程测试集、Benchmark、模型、真实目标、容器或 Docker daemon；没有安装/下载依赖。文件指纹见[机器记录](../../artifacts/engineering_gates/stage_g21_experiment_callsite_gate_2026-10-20.json)。
