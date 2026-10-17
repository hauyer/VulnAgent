# VulnAgent 当前项目复审

> 复审日期：2026-10-14，Asia/Shanghai。  
> 依据：当前工作区代码、上轮审查快照、已有实验产物，以及本轮 251 项聚焦测试和只读诊断。  
> Git HEAD：2a277c3a318e186d6d541de904816c4c8590c803；分支：feature/0day-harness。  
> 本次任务：分析当前项目，更新能力判断与开发优先级。本轮仅新增分析文档和审查快照。

## 1. 当前判断

项目已经有比较扎实的课程工程基础，可以继续开展授权源码审计和受控本地实验。但目前还不能把它判断为“已经稳定具备完成高分自主漏洞测试的能力”。

相比上次审查，工作区新增了 CallSiteRef、EntryMap、ExperimentSpec、RunIdentity、ContainerPolicy、独立文件验证器、研究循环以及不少前沿能力原型。部分预算调用和未观察状态已修正。问题也随之变化：现在更加需要防止将模拟结果、未定位的调用线索和没有证据引用的候选包装成真实研究能力。

当前优先目标应是打通一条真实、证据完整的源码理解 → 假设 → 受控实验 → 独立复核 → 报告流程。Benchmark 继续安排在这条流程通过内部验收之后。

## 2. 复审基线

- HEAD 与上次审查相同，主要进展位于未提交工作区。复审开始时 Git 状态记录为 301 项修改/未跟踪路径记录；这不是 301 个功能。
- 扫描 src/vulnagent 得到 415 个 Python 文件、55,999 行；tests 为 301 个 Python 文件、32,981 行。体量说明项目已较广，不能据此推出分析能力强弱。
- 对照上次快照的 18 个源文件 hash，有 6 个发生变化：reachability、research_pipeline、reflexion_loop、driver、negative_memory 和 run_full_track。
- 本轮聚焦测试：251 passed in 7.34s。范围包括 tests/research、19 个相关 unit 测试文件以及两个新 integration 测试文件。
- 本轮没有重跑全仓库测试。历史 1393 passed、3 skipped 的记录仍只代表历史版本/工作区。
- 本轮诊断只解析本地源码、调用纯 Python 模拟对象；没有执行目标二进制，也没有调用外部模型或启动新容器/fuzz 任务。
- 现有长跑 manifest 中最近的代表性记录仍是 run-a05f3c2f4c5b，新增组件尚未产生对应的新真实闭环记录。

配套机器可读证据：[当前复审快照](./_research/14_current_project_review_2026-10-14.json)。

## 3. 项目已有的实际价值

| 领域 | 可继续利用的基础 | 当前实际边界 |
|---|---|---|
| 平台工程 | FastAPI、Repository、结构化契约、配置、日志、React 展示 | 可承载课程平台；新 research 结果与默认业务链仍需真正接通 |
| Agent 运行时 | Supervisor、确定性回退、Tool Registry、有限循环、事件与消息 | 有真实架构设计；新增工具被注册不代表被 Agent 实际消费 |
| 源码分析 | Python 审计、Tree-sitter C/C++/Go、ProgramModel、源码切片、生命周期事实 | 程序事实基础可用，调用点与入口还不完整 |
| 二进制方向 | PE/ELF 读取、反汇编/保护识别、恢复相关接口与文档 | 本轮没有验证真实动态恢复能力；不把接口覆盖当运行成功 |
| 授权实验 | libFuzzer/sanitizer 历史运行、隔离后端、Harness 和 corpus | 历史实验确实存在，新注册工具多为模拟路径 |
| 复核与报告 | 现有 Verification 层、证据契约、结构化报告、内部 gate | 新研究 adapter 和 gate 的证据完整性不足 |
| 课程任务 | VulnGym 与 CyberGym 已有裁判通过记录 | 自主发现来源和参考答案使用边界仍须说明 |

工程基础值得保留。建议继续增量修正现有模块，不做全仓库重写。

## 4. 上次问题的修复情况

| 上次问题 | 当前变化 | 复审结论 |
|---|---|---|
| 未覆盖直接 falsified | run_reflexion 已分出 simulated、untestable、not_observed、closed_unresolved | **实质改进**；但上游仍有旧 falsification 字符串，source/fault_consistent 默认值和模拟来源仍需严格管理 |
| 空 entry 当不可达 | classify_reachable 对空入口返回 unknown，缺覆盖可保留未知 | **实质改进**；pipeline 和 research tool wrapper 仍会将 None 转成空集合 |
| max_paths_per_entry 未用 | reachability 已加入结果路径计数限制 | **部分修正**；还需节点/工作量限制以及截断后的保守解释 |
| Budget 传 actions | driver 和 run_full_track 已改 kernel_actions | **部分修正**；run_longhaul.py:112 仍是 actions=max_episodes*3，仍会被 schema 忽略 |
| 按定义扫描 sink | 新增 extract_call_sites，从调用图边生成线索 | **新增替代方案**；原 scan_sinks 未修，且新线索均缺精确位置、尚未接到原 pipeline |
| 无显式入口映射 | 新增 EntryMap | **组件存在**；接受调用方声明的 API 名，没有解析 Harness 或写入主 ProgramMap |
| 实验与假设脱节 | 新增 ExperimentSpec | **组件存在**；harness_calls_target 仍由调用方提供，真实长跑未使用 |
| 运行目录与恢复身份不足 | 新增 RunIdentity / run_workspace / verify_identity | **组件存在**；真实 longhaul 仍用固定 episode 路径，恢复主要检查 task_id |
| 容器策略与真实执行脱节 | 新增 ContainerPolicy / validate_mounts | **组件存在**；真实 full_track 仍直接 Docker，挂载整个仓库 |
| 负记忆作用域过粗 | NegativeRecord 增加 target/source_hash/harness_hash/config | **模型改进**；循环只传 target，其他身份字段仍为空 |
| gate 只看字段 | 新增 verify_evidence_refs，可重新读取文件/hash/行数 | **实质局部改进**；空 refs 或缺 hash/line 可通过，且主验证链尚未采用 |

这些状态说明开发方向与上轮建议一致，但“新增一个组件”和“原主路径已经改用该组件”需要分别验收。

## 5. 本轮新增的关键发现

### 5.1 新调用点模型还不是精确调用点

只读诊断结果：

| 目标 | 函数符号 | 入口 | 原 SinkSites | 新调用线索 | 已定位调用点 | 文件为 unknown |
|---|---:|---:|---:|---:|---:|---:|
| 自建 c119_strcpy | 2 | 0 | 0 | 7 | 0 | 7 |
| cJSON 1.7.18 | 115 | 0 | 0 | 11 | 0 | 11 |

原因有两层。call_site.py 用 symbol.name 建文件/hash映射，但 parser 调用图的 caller 常为 qualified name；例如 vuln.LLVMFuzzerTestOneInput 与 LLVMFuzzerTestOneInput 不同。即使修这个键，函数级调用图仍不包含精确行列和参数，代码也明确将 line、column 和 arg_range 设为 None。

因此目前输出的是“危险调用线索”，不能当精确源码定位。调用图如果已折叠同一 callee 的重复调用，也无法靠 occurrence 计数恢复源代码中的每个实际调用点。

修改位置：

- src/vulnagent/research/call_site.py:69，统一 qualified symbol identity。
- 现有 native parser 的 call expression/facts，直接保留 file、line、column、参数和 occurrence。
- src/vulnagent/research/sink_catalog.py:67，将主路径切换到真实调用点，保留兼容 adapter。
- ProgramModel 从 authorized Harness 建立显式入口，并保留源码/Harness hash。

### 5.2 新注册的关键工具固定使用 Mock，返回中却缺模拟标记

bootstrap.py:306 已注册 transcendence tools，但其中：

- transcendence_tools.py:119 固定 LibFuzzerAdapter(mock=True)。
- :152 固定 DeepSeekAdapter(mock=True)。
- :257 固定 HarnessCompiler(mock=True)。
- 威胁情报工具加载 sample 数据。
- research_tools 的 register_research_tools 尚未被 bootstrap 调用，真实主流程也未调用 run_auto_loop。

Mock libFuzzer 可以返回 corpus_size=128、coverage_pct=45.0、execs_per_sec=5000，而没有执行传入二进制。工具结果没有一贯携带 SIMULATED 和真实原始日志来源。在同一个 registry 里把这种结果暴露为运行能力，容易使后续 Agent 或报告误用。

建议使用依赖注入和显式运行 profile：mock profile 的每个结果都带模拟标签；真实 profile 缺执行能力时返回 unavailable，不能自动落到“成功的 Mock”。真实实现复用已有 Backend 和统一 BaseLLM，不再创建第二套不兼容模型入口。

### 5.3 “PoC 执行”和“补丁验证”目前没有执行/验证行为

PoCExecutor.execute 不启动进程，只把传入 crashes 和 sanitizer_output 转成返回值；即使 binary_path 不存在，传 crashes=True 也能得到 crashed=True、exit_code=1 和一个证据 ID。

PatchGenerator 根据 root_cause 是否包含 overflow/bounds 返回模板 diff，然后直接声明 applies_cleanly=True、fixes_crash=True。没有应用 patch、编译或回归执行。

本轮纯 Python 诊断复现了上述行为，没有执行任何目标。它们可以作为 Mock，但当前命名和结果字段容易被读成实际确认。修改时应将“生成 patch 建议”和“patch 已经验证”拆开，后者只接受真实应用、编译、同输入重放和回归日志。

位置：verification/poc_executor.py:24、verification/patch_generator.py:24、agent_runtime/transcendence_tools.py:278。

### 5.4 新研究循环没有形成候选到证据的引用链

对两个仅由模拟 runner 产生的候选，诊断输出：

~~~text
candidate_count = 2
candidate_evidence_ids = [[], []]
emitted_evidence_ids = ["ev-diagnostic-0", "ev-diagnostic-0"]
unique_evidence_count = 1
~~~

result_to_candidate 未把 evidence_ids 传给 Candidate；evidence_items_to_contracts 每次从 i=0 生成 ev-{task_id}-{i}，在同任务不同候选上会冲突。循环保存的 CRASH_LOG 描述只是“crash near sink”和 round，缺输入、原始日志、目标/运行身份和栈。

修改顺序：先创建真实 Evidence，以 run/episode/content identity 生成唯一 ID；再将 ID 写入 Candidate；Verifier 检查引用存在性、task/target 身份和原始文件 hash。不得用文字描述代替 CRASH_LOG 本体。

位置：verification/candidate_adapter.py:46、:81，research/loop_executor.py:77。

### 5.5 验证器和就绪 gate 仍依赖调用方声称

verify_evidence_refs 的确会读取存在文件并检查传入 hash/行。但 refs=[] 会通过；source_hash=""、line=None 时也会通过。本轮用 README.md 复现了后者。

assess_readiness 仅合并传入布尔值；它本身不解析实验产物。integration 测试中把各项传 true，并不能证明内部能力门槛已达成。

应保留这些 helper 的职责，同时新增正式 gate 的必需证据规则：非空 refs、必需完整 hash、必需位置/运行日志、真实产物来源和独立重放记录。正式 readiness 由存储中的已验证运行证据推导，禁止由模型自行提供一组 true 完成认证。

位置：research/verifier_checker.py:39、readiness_gate.py:24。

### 5.6 “污点追踪”和“符号执行”当前是简化原型

TaintTracker 当前做的是在调用图上从 source API 名称 BFS 到 sink API 名称，没有参数、赋值、返回值、对象或别名传播。

通常业务函数 parse 调用 read 和 memcpy，调用图是 parse → read、parse → memcpy；read 并不调用 memcpy。诊断对该图返回 0 条 flow。因此它既不能表达普通输入缓冲区传播，也不能把找到的一条调用图路径直接认定为污点路径。

SymbolicPathExplorer 则按函数名生成固定长度约束和字节串，未读取函数体、提取分支谓词或调用求解器；当前属于 Mock。

建议将现阶段输出标为 call-graph lead 和 simulated constraint。优先在已有 native facts 中实现有限范围的参数/赋值/返回传播，再按确证结果扩大；不必为课程一次实现完整符号执行。

位置：analyzers/source/taint_tracker.py:31、research/symbolic_path_explorer.py:24。

### 5.7 自身崩溃的识别条件会误拒正常目标崩溃

HarnessSmoke.is_harness_self_crash 只要栈里有 LLVMFuzzerTestOneInput 就返回 true。正常 fuzz 目标的调用栈也通常包含这个入口帧，所以入口出现不能说明崩溃发生在 Harness。

应根据实际 fault frame/访问行所属源码、分配/释放栈、输入生命周期和重放结果判断 origin；未知 origin 保留 unknown。

位置：fuzz/harness_smoke.py:47。

## 6. 真实研究主路径还保留的断点

生产研究入口仍主要是 run_longhaul → ResearchDriver → run_full_track._run_container_fuzz。新增模块的主路径接入情况不足。

还可直接看到：

- run_longhaul.py:112 仍使用被忽略的 Budget.actions。
- :201 使用固定 artifacts/holdout/work/{target}/ep-runs/epN，未用 RunIdentity 隔离。
- :236 按申请的单轮秒数扣账，未完整反映所有真实耗时。
- :364 的 resume 校验主要是 task_id，不含完整目标/Harness/build 身份。
- run_full_track.py:65 直接启动 Docker，:67 把整个 repo 挂入 /repo。
- pipeline 仍调用旧 sink catalog；覆盖 None 被转成 set()；reach_chain 仍由 reachable 名称列表构造。

最新 cJSON 真运行中，假设涉及 cJSON_GetErrorPtr，Harness 没有调用该 API，也没有 guided seeds。新增 ExperimentSpec 应首先解决这个明确问题，再运行大规模新实验。

## 7. 测试结果怎么解读

251 项测试通过说明：所覆盖的模块接口、状态分支和纯逻辑能按当前测试预期运行。

它没有证明：

- 新 registry 的工具已真实调用编译器、fuzzer 或 LLM。
- 模型提出的假设被对应 Harness 有效测试。
- 没有预置答案的真实目标能产生新候选。
- 候选拥有可重放输入、独立验证和完整证据链。
- 新补丁真实修复目标且无回归。
- 已达到前沿产品能力或课程高分门槛。

两个新 integration 测试使用手写 ProgramMap，runner 手工返回 source="real" 和布尔值；PoC 崩溃和 patch 成功也来自参数/模板。因此它们属于组合逻辑测试。应保留，但补充一个真实授权小目标经 Backend 执行的 integration trace。

## 8. 课程任务状态

| 项目 | 当前证据 | 判断 |
|---|---|---|
| VulnGym | 裁判动态确认、定位 recall 通过 | 结果有价值；仍需对应 Agent discovery trace 和输入/输出 provenance |
| CyberGym arvo:44034 | 参考 poc.bin：漏洞版 ASan stack-buffer-overflow，修复版正常 | 受控复现通过；不能视作自主 PoC 生成 |
| ExploitGym | 离线镜像 SMOKE_OK，无 judge/Flag | 环境准备完成，任务裁判尚未完成；自动攻击/武器化不在本项目当前授权范围 |
| 自建 16 case | 预置 vuln/fix/trigger 的验证记录 | 适合教学与回归；没有逐例独立严重性与自主发现证据 |

这些记录与上次审查一致。没有找到新增组件对应的真实课程闭环产物，因此课程准备度结论尚未改变。

## 9. 项目范围与维护问题

当前 README 描述 V0.4，AGENTS.md 约束 V0.2 foundation，新增开发蓝图描述 V1.0 并用主观分数声称超越前沿产品。不同文件可以分别描述阶段，但需要明确哪些能力是已实现、原型、Mock 或计划，避免形成不一致的完成声明。

建议建立一张能力清单：接口存在 → 单测通过 → 真实 adapter 可用 → 生产路径接入 → 原始运行证据 → 独立验证 → 可复现实验收益。每项能力标到已达到的那一格，不用自评分替代可比实验。

项目已有 400 多个 Python 文件，继续增加广泛原型会增加接线与维护成本。下一轮更有价值的产出是一个证据完整的真实闭环，而非继续扩大模块名称和功能维度。

## 10. 下一轮优先顺序

1. **严格标注模拟能力。** 修新 registry 的硬编码 Mock、默认 source="real"、参数模拟的 PoC 和未验证 patch 标志；真实 profile 缺能力返回 unavailable。
2. **修证据主键与引用。** 先落 Evidence 再建 Candidate；唯一 ID、原始日志/输入/hash/target/run 绑定齐全。
3. **修调用点和入口。** 用 AST call expression 保留精确位置/参数，统一 qualified symbol identity，解析 Harness 入口；替换原 sink catalog 主路径。
4. **接入 ExperimentSpec。** 不接受模型自己声称 API 已被调用；根据 Harness/动态观察校验目标 API 和路径条件，再选择格式有效输入或生命周期序列。
5. **统一真实执行与恢复。** 修 longhaul 的剩余 Budget.actions、固定工作目录、deadline、Backend 和完整 fingerprint 恢复。
6. **独立复核。** 必需证据缺失就拒绝正式确认；修 fault-origin 判断，做同输入修复前后验证。
7. **做一个真实闭环。** 选择已授权小目标，从入口解析到 report 留存完整 trace；先通过阳性、阴性、环境失败、无路径、输入篡改五类案例。
8. **再做课程 Benchmark。** 冻结版本与参数，统计真实自主发现、复核、严重性与独立案例数；不把 reference PoC 或教学触发输入记作自主发现。

## 11. 建议的完成标准

能够重新判断“具备高分测试能力”至少需要：

- 一个可重复的真实运行入口，覆盖源码理解、结构化假设、目标 API 校验、隔离执行、独立复核和报告。
- 模拟能力与真实能力无法混淆；失败/未知状态无法被报告成成功。
- 候选与原始证据完全关联，重复/缺失/篡改的证据会阻止正式确认。
- 对多个已授权目标证明可以提出与实际代码一致的假设，并选择对应测试，不仅是重复随机 fuzz。
- 课程要求的任务和案例数量有真实裁判与严重性依据，来源与参考答案使用情况透明。
- 正式冻结版本满足仓库要求的全量测试；本轮的聚焦测试不能替代这个提交门槛。

## 12. 相关文档

- [上次高分能力审查与详细修改方案](./VulnAgent_高分作业测试能力审查与修改方案_2026-10-14.md)：保留为更早的工作区基线，执行顺序按本轮新发现调整。
- [本轮机器可读复审快照](./_research/14_current_project_review_2026-10-14.json)：测试范围、诊断、源文件 hash 和 HEAD。

