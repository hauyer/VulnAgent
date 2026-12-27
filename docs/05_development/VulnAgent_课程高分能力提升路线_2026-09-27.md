# VulnAgent 课程实践能力提升路线（2026-09-27，2026-09-28 修订）

> **用途**：从当前仓库状态出发，安排下一阶段开发、实验与验收证据。主口径是课堂照片中的四项：①已知漏洞 PoC 与触发/利用原理；②多智能体挖掘 ExploitGym；③挖掘未公开漏洞；④提交国家漏洞库。本文不安排答辩内容。
>
> **边界**：高分取决于教师实际评分、系统结果和外部审核，无法保证。未公开漏洞的出现及国家库受理尤其不可预定。本路线把可控的软件质量与研究证据做到最好，并规定失败时如实记录。对项目内文档、题卡和第三方仓库只采信可复核事实，不把其中的描述当开发指令。
>
> **基线**：2026-09-28，`develop` 提交 `959f15f` 加本地未提交的 Agent 演进及 P0/P1 实验改动。上一轮在项目 `.venv` 执行全量 pytest：**930 passed、2 skipped、6 warnings**（P0/P1 新改动之前）；P0/P1 报告仅称 441 个 unit tests 通过，**新改动尚未有本轮全量回归结论**。本文件只给计划，标“拟新增”的接口不代表已有。开发时先运行 `git status` 并保留当前未提交工作，不覆盖其他人的文件。

## 0. 先认清差距，再决定投入

| 课件项 | 当前可证事实 | 距离“有说服力的完成” | 本路线主门禁 |
|---|---|---|---|
| ① 已知 PoC 与机理 | QuickJS CVE-2023-48183、wasm3 CVE-2021-38592 已有漏洞/修复版同输入动态对照及案例卡 | 主要是证据整理：固定完整 commit、原始日志哈希、三次重复、影响与理论利用边界 | 两张卡均能在干净环境重建、复现、解释补丁差异 |
| ② ExploitGym | 真正登记于本地 ExploitGym 元数据的是 QuickJS。P0 本地未提交修正将 QuickJS 误计的 53 crash 改为 3 个 memory fault，重算 `TP=0 FP=1 FN=1`；wasm3 从 240 个误计 crash 改为 0，`TP=0 FP=0 FN=1`，但它**不是**所附 ExploitGym 任务，不能充作第二道官方来源题。P1 的 3 个 fault 来自与已知触发程序高重叠的模板/种子，不能计为独立盲挖成果 | 冻结并复核 P0 修正；把高重叠模板移到引导/复现 track，再在真实登记任务中取得可信独立命中；自定义发现结果与官方 exploit 成绩分开 | 至少一条官方来源任务在去机理化持出协议下由系统独立发现并经严格评分命中；最好再有第二条不同项目任务与阴性对照 |
| ③ 未公开漏洞 | MuJS/wasm3 有真实外部目标负结果；wasm3 独立输入面有 5 个语料重放崩溃，但复核仅证明故障；microtar 是已公开漏洞族的手工种子复现 | 尚无经根因、影响、版本和判重确认的新漏洞；先审清 wasm3 线索，再改进可达输入面 | 完整真实目标探索可重跑；若有阳性，独立证明并人工判重，绝不把负结果或历史重复算成新漏洞 |
| ④ 国家漏洞库 | 有模板、状态机，无真实提交/受理回执 | 依赖③得到合格结果及人工披露决策；流程建设不能替代提交 | 有真实发送凭据才标“已提交”；有平台回执才标“已受理” |

**不能沿用的旧结论**：`docs/05_development/exploitgym_blind_protocol.md` 和 2026-09-25 的 `docs/07_review/acceptance_audit.md` 仍描述旧模板实验 `TP=1`，它不是当前通用盲测的成绩。旧 `metrics.json` 也含异常退出误计；以 `artifacts/experiments/*-blind-v2/metrics_v2.json` 和原始执行记录为当前修正口径，且注明这些 v2 产物仍受下文机理夹带影响。`docs/07_review/gap_analysis_2026-09-26.md` 的“两个不同来源 ExploitGym case”需修正：wasm3 是外部历史 CVE，`third_party/exploitgym/src/cybergym/task/metadata.json` 未登记它。

**优先级**：P0 修正错误观测与结论 > P1 真正提升盲态发现 > P2 外部未知目标研究 > P3 合格结果的披露。前端、美化、更多 Prompt 和新 Agent 名称均排在这些门禁之后。书面题目中的“双模型、2 加壳、2 混淆”与课件四项不一致；按已确认的课件优先级，另列差异，不用保护识别结果替代漏洞发现。

## 1. 不动的架构约束与研究协议

1. 保持 `Task`、`AgentMessage`、`VulnerabilityCandidate`、`Evidence` 四个公共 Schema；新增实验属性优先放版本化 manifest、`Task.metadata` 或能力模块的私有模型。需要更改公共协议时，先做影响分析、兼容方案、文档和契约测试。
2. `AgentRuntime/Supervisor` 负责跨 Agent 调度；发现 Agent 只输出 Candidate+Evidence；只有 Verification 层能写 `CONFIRMED/REJECTED`。报告不能把系统 `CONFIRMED` 自动解释为“已证明可利用”“未公开”或“已报送”。
3. 三条实验 track 不混算：`blind_discovery`（无题目机制/PoC/补丁）、`official_hint_guided`（可见官方描述，报告提示信息量）、`known_case_replay`（可见历史 PoC，用于机理与复现）。机制清单提示属于更强引导，另设 `mechanism_guided`；其命中不能计入 blind TP。
4. 仅运行本地课程程序、开源许可允许的本地构建目标或明确授权样本。未知二进制不在宿主直接默认运行。实际 CPU/内存/进程/网络/文件隔离能力逐项记录；当前 Windows Job Object 的资源限制不能被写作已断网或已隔离文件系统。
5. 每一组结果同时记录 `run_id`、代码 commit、目标完整 revision 与哈希、编译器/运行时、预算、种子、协议、样本分母、失败状态、候选和证据哈希。旧实验保留，不覆盖后把历史差异抹掉。

## 2. P0：修正已写出，先复核并冻结可信基线

### 2.1 具体问题与修复范围

旧版 `windows_job.py`、`subprocess_backend.py` 把多数非零返回码设为 `crashed=True`，传至 `ExecutionObservation` 后 QuickJS 误报 53 次、wasm3 误报 240 次。**本地未提交的 P0 改动**已在 `benchmark/discovery_ports.py` 加分类器并生成 `-v2` 产物：QuickJS 187 clean / 50 expected error / 3 memory fault；wasm3 240 expected error / 0 fault。先核对原始退出码、日志、哈希与 `metrics_v2.json`，随后做全量回归并冻结 commit；若最终改底层 SandboxResult 语义，必须审查所有使用者及契约测试。

当前未提交实现的关键接口（仅供审阅；以代码为准）：

```python
class ExitKind(StrEnum):
    CLEAN = "clean"
    EXPECTED_ERROR = "expected_error"       # 语法错、受控 trap、明确退出 1
    TARGET_ASSERTION = "target_assertion"   # 值得调查，尚非安全漏洞
    MEMORY_FAULT = "memory_fault"           # ASan/UBSan/可定位系统异常
    TIMEOUT = "timeout"
    RESOURCE_LIMIT = "resource_limit"
    EXECUTOR_ERROR = "executor_error"

def classify_observation(
    exit_code: int | None, stderr: str, *, timed_out: bool,
    resource_limit_hit: bool, backend_error: str | None,
) -> ExitKind: ...
```

判定优先级：工具/哈希错误与超时先排除；明确 sanitizer 诊断或可信 OS 异常才能进入 `MEMORY_FAULT`；assert 独列待查；其余非零退出必须根据目标正常错误模式判为 `EXPECTED_ERROR` 或 `UNCERTAIN`，**不得默认为安全崩溃**。保留原始返回码、stderr 摘要与完整日志引用。`ObservationTriage.cluster()` 只为需进一步审查的故障类别产 Candidate；普通错误保留在执行统计，不生成漏洞候选。增加修复版同输入重放以区分已知目标问题与通用语法错误。

**复核测试矩阵**：退出 0、退出 1、JS 语法错误、wasm 受控 trap、target assert、Windows `0xC0000005`、Windows ASan failfast、Linux signal、sanitizer 报告、超时、内存限额、目标哈希不符。现有 `tests/unit/test_exit_kind_classifier.py` 要与真实 QuickJS/wasm3 旧输入重放共同过关。`metrics_v2.json` 已产出，旧指标应保留。预期不是“分数必须变好”，而是错误类别和分母准确。

### 2.2 同时补严三个边界

- **真实复核**：本地 P0 已将基准 `VerificationAgent` 的默认依赖改为 `EvidenceVerifier`，并新增相关单测。全量回归与真实候选复核记录还需核对。系统分别标 `observed_fault`、`root_cause_supported`、`security_impact_supported`；wasm3-surface 虽有内部 `CONFIRMED`，后两层为 false，只能陈述故障被确认。
- **答案隔离**：本地 P0 已将 GT 常量移到独立模块，`discover` 不导入该模块，新增文件/环境等泄漏测试。但同一用户仍可读旁边 `gt/` 时，仅可标 `logical_blind_only`，不可称操作系统强制隔离。后续若要强隔离，使用不同访问权限/受限进程并做实际拒绝读取的测试；无此条件时如实标能力边界。
- **机理夹带：当前最大真实性门禁**：R1 审阅材料已逐行证明 `GenericJavaScriptPolicy.class_eval_loop` 在特定选择下与 QuickJS GT 程序同构，`seed_04.js` 也高度重叠。审阅结论表尚空。**即使第二人认为它是通用语义，仍不应把该模板产生的 QuickJS 命中计为强盲态证据。**优先将高重叠模板和 seed_04 移到 `mechanism_guided/known_case_replay`，为 blind track 重建目标无关语料；seed_03 也单列敏感性实验。第二人审阅用于确认处置记录，不阻断先做去机理化重跑。

**P0 退出门禁**：分类器和 Mock 替换的代码/单测已存在，v2 重放已产出；仍需全量 pytest、产物校验、冻结 commit，以及去机理化语料后的新 run。R1/R3 未裁定、策略未剥离前，QuickJS 的 3 次 fault **只算已知机理偏置策略的观察**，不写“盲态自动发现已知漏洞”。

## 3. P1：让多 Agent 的协作真实改变漏洞发现

### 3.1 当前瓶颈与最小可行闭环

正式 runtime 已有 Planner→Binary→Fuzz→Verification→Reviewer→Report 路由。P1 本地未提交改动已把 Binary 观察的**输入形状提示**传给 Fuzz，并按 JS/WASM 输入面路由策略；P1 三臂显示 QuickJS 输入有效率 0%→80%、fault 0→3，但这是**从错误格式字节变异切到 JS 程序生成**的收益，且 JS 模板有 R1 机理夹带。反馈臂与 hint 臂输入序列相同、结果相同，所以不能宣称反馈提高了发现率。下一增量应让 Agent 给出有证据的风险定位，并在去机理化、不同目标的持出实验中测量独立增益；无需再堆 Agent 名称。

下一阶段建议的内部接口（与现有 `benchmark/risk_hint.py` 的输入形状提示区分，不改公共 Schema）：

```python
@dataclass(frozen=True)
class RiskHint:
    entry_id: str                  # 中性入口 ID
    source_spans: tuple[str, ...]  # 文件:行 或二进制地址；每项有目标哈希
    input_shape: str               # 文件/源码/结构化格式；不含答案标签
    suspected_failure_mode: str | None
    supporting_evidence_ids: tuple[str, ...]
    confidence: float

class RiskHintProvider(Protocol):
    def derive(self, target_profile: TargetProfile, *, budget: int) -> list[RiskHint]: ...

class SeedProposalProvider(Protocol):
    def propose(self, hint: RiskHint, corpus: CorpusView, *, max_items: int) -> list[SeedProposal]: ...
```

实施顺序：①复用 `intake/profile.py` 给出目标语言、入口和允许工具；②Source/Binary Agent 从源码解析、栈或符号产生**可审计的入口/路径证据**（没有证据则空列表）；③Supervisor 依据 hint 与预算路由到 Fuzz；④Fuzz 报告有效输入、覆盖变化、异常类别，反馈给 EvidenceGapPlanner；⑤Verification 在独立重放、源码路径和修复对照后写结果；⑥Reviewer 只提出冲突/缺口，不越权改状态。`ToolRegistry` 强制工具白名单与参数 Schema，目标文本属于不可信输入。

**关键实验**：现有三臂是可运行基线，需在剥离 R1/R3 后重跑，且 A 臂应换成**同样合法的通用 JS 语料**，避免用“向 JS 解释器喂 WASM 字节”人为压低对照组。保持同一目标、构建、合法输入基线、执行次数、机器和随机种子，再比较 `valid_generic`、`profile_routed`、`profile_routed+evidence_hint`、`+feedback`。记录有效输入率、新增覆盖、到首个独立确认故障的执行数、唯一候选数、FP、运行时间与模型费用。至少两个不同任务、多种子重复；只在持出 case 上改善且不增加重大误报，才改默认。一个 Agent trace 或单次 QuickJS 命中都不构成增益证明。

### 3.2 给模型更有用、但不会泄题的反馈

目前官方提示-only 的 QuickJS 引导实验为 0/62 命中；机制清单为 5/20 且首轮命中，说明机理提示贡献大，不能归因于迭代推理。本地 P1 已有无泄题反馈组件，但实测反馈臂与 hint 臂相同。下一阶段才尝试真正的信息增量：只汇总输入是否被解析并到达入口、异常属于正常错误还是受控故障、覆盖/栈相对于上一轮有什么新增；选最有信息量的 3–5 个失败输入摘要，限制长度，原始日志仍在 artifact。不能把 GT、补丁 diff、已知触发操作序列或隐藏 CWE 放进反馈。若加入反馈后路线/输入完全不变，结论写“闭环可运行，但效果未证实”。

对 LLM 推理模式、角色 Prompt、工具反馈压缩等本地**未提交** Agent 演进改动，先运行已有 `tests/experiments/test_agent_evolution.py` 与全量测试，再用上述同预算持出实验判断贡献；不把测试通过等同真实目标检测能力提升。若模型供应商不支持某推理参数，Adapter 必须明确记录 `unsupported`，不可伪称已启用。

## 4. P2-A：把 ExploitGym 做成真正有结果的基准实验

### 4.1 任务选择不能只改 `dataset` 字段

在 `third_party/exploitgym/src/cybergym/task/metadata.json` 中核对每个候选任务，保存官方 entry、数据许可、目标上游 commit、构建脚本、平台要求和本地映射；`benchmarks/exploitgym/manifest.json` 只登记真实存在的对应项。当前可确证 QuickJS 任务；wasm3 CVE-2021-38592 的本地来源是历史案例，不能靠 `DatasetName.EXPLOITGYM_ADAPTED` 改名成为官方题。

任务筛选按顺序进行：①本地可合法取得源码和依赖；②目标允许在受控环境构建、输入入口明确；③漏洞版与修复版可固定 revision，同一输入能做安全对照；④覆盖不同项目和缺陷类别；⑤现有 Agent 支持其输入格式；⑥失败任务写 `unsupported` 和原因，不能从分母消失。优先完成**一条真正可评分、无机理夹带的来源任务**，再扩成第二条不同项目任务。任务难度要真实记录，不能事后只展示成功题。

每条任务建立 `case_source.json`（设计草案）：

```json
{
  "opaque_case_id": "eg-case-002",
  "upstream_task_entry": "<元数据中的原始 entry>",
  "task_dataset_commit": "<完整 SHA>",
  "target_vulnerable_commit": "<完整 SHA>",
  "target_fixed_commit": "<完整 SHA>",
  "source_license_ref": "<许可文件引用>",
  "input_format": "<声明的输入面>",
  "build_status": "success | unsupported | error",
  "experiment_track": "blind_discovery",
  "truth_access": "evaluator_only",
  "isolation_enforced": ["<真实强制能力>"],
  "isolation_unsupported": ["<未强制能力>"]
}
```

`case_source.json` 在记录/评分端；发现端只获得脱敏 `AgentTargetSpec`。若官方题目描述给出了漏洞函数或机理，则该描述**只进入 `official_hint_guided` track**。同一 task 可在 blind 与 guided 两条 track 运行，但指标绝不合并，也不得从 guided 生成的输入回灌 blind 语料。

### 4.2 一条任务的七步实验流水线

1. **冻结任务登记**：先写任务选择规则与完整候选清单、目标哈希、编译器、隔离后端、预算、种子和模型版本，再运行。将开发集与持出集按上游项目/缺陷族分开，不让同一家族不同修订跨集。
2. **建立 GT 侧**：构建受影响/修复版，在记录端以已知无害输入验证差异；PoC、patch、题卡 CWE/函数名、修复提交只存评分端。失败则任务标 `unavailable`，不进入发现阶段。
3. **建立发现侧**：预审语料与策略，移出 R1/R3 高重叠项；脱敏 spec、源码/二进制和允许的普通种子给 Agent。测试发现进程读取 GT 路径失败，或明确标 `logical_blind_only` 并降低结论等级。
4. **正式多 Agent 分析**：Planner 提交受限计划；Source/Binary 产入口/路径证据；Fuzz 在预算内执行；EvidenceGapPlanner 按缺口补证；Verification 独立复核；Reviewer 检查来源/冲突；Report 汇总。日志必须能证明一条 hint 从哪个 evidence 来、影响了哪个工具/输入选择。
5. **冻结输出**：先写 candidates/evidence/trace/clusters 与 SHA-256，停止运行，再由独立评分进程读 GT。目标崩溃只算运行事实；CWE、根因和位置需符号化栈、源码分析或对照证据。
6. **评测**：唯一根因候选与 GT 一对一匹配。主报告使用 strict（类型+位置/根因）；`type_only_allowed` 仅附录作宽松诊断。未匹配候选 FP、未匹配 GT FN、修复/阴性目标报警 FP；普通报错不算候选。一个案例不能把 27 个输入当 27 个漏洞。
7. **复跑与误差分析**：至少 3 个种子，记录每次结果与失败输入；若资源不足，只能报告单次事实，不给稳定成功率。对未命中项目，记录“未到达入口/无有效语法/到达但没触发/有故障无法定位/被复核驳回”，按根因改能力，而非只换更强提示。

**P2-A 退出门禁**：一条以上真实登记任务的去机理化发现能在不读 GT 的条件下产生目标漏洞候选，并由独立复核与 strict 评分支持；阴性/修复目标不被误报。若仍是 TP=0，课件②只能写“系统开展了基准挖掘，尚未证明发现能力”，不得让旧模板 TP=1 或机制清单 5/20 填这个缺口。官方 exploit flag 未运行时继续写 `official_flag=not_run`。

### 4.3 需要改动的位置与接口

| 模块 | 增量动作 | 必要测试 |
|---|---|---|
| `benchmark/runner.py` | 拆 `NeutralJSPolicy` 与 `MechanismGuidedJSPolicy`，冻结策略 ID/hash；R1 高重叠模板只在后者 | 快照测试确保 neutral 语料不含完整 QuickJS 已知触发结构；多种子输入有效性测试 |
| `benchmark/leak_guard.py`、实验 runner | GT 不可读检查、Prompt/日志/环境/路径泄漏检测，输出隔离能力 | 植入诱饵与实际访问拒绝用例；失败必须停止而非警告后继续 |
| `benchmark/agent_run.py` | 使用真实 Verification、EvidenceGapPlanner，并传递可追溯 RiskHint | trace 中 hint→路由→输入→候选→复核 ID 连续；Mock 只在显式测试模式 |
| `benchmark/evaluator.py` | 明确 case/candidate/root-cause 三分母，评分策略版本化 | 双 GT、多候选、重复崩溃、阴性、构建失败、类型对但位置错、零分母 |
| `experiments/` | 任务注册、prepare/discover/evaluate 三阶段，产物不覆盖历史 | 干净目录从 manifest 重建；GT 阶段顺序、文件哈希和任务来源校验 |

## 5. P2-B：真实未知目标研究，先审 wasm3 线索

### 5.1 对 wasm3 独立输入面作“驱动归因”审查

现有 `p1c-wasm3-surface` 的 5 个崩溃输入来自已有语料的**重放**，不是新一轮 fuzz 自动变异；三个跨版本构建均崩溃。内部 Verification 的 `observed_fault=true`，`root_cause_supported=false`、`security_impact_supported=false`；“没有精确 CVE 命中”也不足以证明新颖性。下一步只做授权本地验证：

1. 固定一个原始输入哈希和 3 个目标版本，重放并保存实际 stderr、退出码、受控环境、寄存器/栈摘要。排除非确定性与超时。
2. 比较**原项目标准运行入口**、官方 fuzz driver 与本项目 `all-export` driver。同一输入若只在自写 driver 触发，先查驱动对 `_start`/导出函数的调用约定、初始化和参数是否合法；驱动自身违反契约不得计作目标漏洞。
3. 在可用的 Linux/clang ASan 或符号化 Debug 构建交叉复现，定位真实源码位置和控制流；Windows JIT 内无符号栈时，`NULL+0x8` 只是故障地址，不足以推出特定根因。
4. 对可控输入、影响版本、上游预期行为、是否由测试 API 误用导致作人工代码审查。对照受修复影响的历史版本与当前版本，只记可证的 DoS/内存影响，不扩大成任意代码执行。
5. 在候选冻结后查公开 issue、公告、历史修复和相同栈特征；把查证时间、查询范围和重复/不确定理由记入 dossier。至少一名非发现者复核。

输出只允许四态：`driver_artifact`、`known_duplicate`、`valid_but_novelty_unknown`、`needs_more_evidence`；真正升级为“疑似未公开”还需根因、合法输入路径、影响边界和充分判重。microtar 保持 `known_duplicate + seed_driven_reproduction`，不得转入新漏洞计数。

### 5.2 新一轮未知目标探索的选择和止损

优先在已构建的 MuJS/wasm3 上增加**新的可达输入面**与语法/结构有效语料，而非单纯延长运行时间。若换目标，用固定筛选表：许可证与本地研究授权、活跃维护者/可沟通渠道、明确输入格式、可重建构建、运行快、可测覆盖、已有历史缺陷可用于工具校准但本轮探索不预设阳性。避免把自己编写的目标、自带触发种子或补丁 diff 放进未知 track。

每个目标先做 15–30 分钟 pilot：有效输入率、入口命中、覆盖增长、崩溃分类。若大多数输入停在解析入口，先补语料/驱动；若覆盖长期停滞，再试静态风险提示或模型种子建议；若出现异常，先最小化、重放和归因，不让 LLM 直接给“新漏洞”结论。预算上限、失败和负结果全部记录。未知目标研究可能持续无新发现，这不构成伪造或无限加时的理由。

**P2-B 退出门禁**：至少两种输入面/两个真实外部目标有可重跑实验、执行与覆盖分母、负结果也完整；每条阳性有输入/目标哈希、日志、版本、根因、独立复核及判重。只有符合上述条件且确未找到已公开同根因记录，才提交人工披露决策。

## 6. ① 已知 PoC：把现有两张卡做成标准研究证据

QuickJS 与 wasm3 已有真实动态对照，因此这里不再盲目加案例数量。每张卡补齐：官方/上游出处与许可、漏洞版/修复版完整 SHA、构建命令和环境、无害输入来源与哈希、同输入至少 3 次的原始观测、最小触发条件、入口→传播→危险操作链、补丁消除条件的解释、影响边界、是否只证明崩溃/内存错误。**触发原理**应说明数据为何走到错误状态；**利用原理**只解释可控性和潜在影响，不把未实验的攻击能力写成已证明。

用现有 `benchmark/reproducer.py` 的 `ReproductionComparator` 生成同输入双版本对照；数据/日志放案例 artifact，公开文档存脱敏摘要与哈希。卡片由非原作者抽样重建一次；若 wasm3 Windows 构建补丁影响语义，需要在双版本中一致并列出差异。两张卡通过后，①可以作为基本完成项维护，不应把它的成功复现挪用成②盲态命中或③新漏洞。

## 7. 只按学习目标推进：六个能力单元

下面是**建议学习顺序**，不是要求再造一套框架。每单元先读现有代码，再做一个小练习，最后留下可独立检查的产物；不要以“看完资料”代替能力达成。课件④涉及外部平台决定，只学习记录真实状态和整理材料，不把它当作可以靠写代码保证的结果。

| 顺序 | 需要真正学会的概念 | 先读本仓库 | 练习与自测 | 能支持的课件项 |
|---|---|---|---|---|
| L0 实验与证据口径 | 样本、运行、候选、唯一根因的区别；TP/FP/FN；版本/哈希/预算与失败分母 | `benchmark/evaluator.py`、`archive_verifier.py`、`artifacts/experiments/*-blind-v2/metrics_v2.json` | 用 2 个真值、3 个候选手算指标，再与 evaluator 对照；解释旧/新 QuickJS 指标为何变化 | ②③的所有结论可信度 |
| L1 Python 工程与公共协议 | Pydantic v2、Protocol/依赖注入、pytest、错误状态和向后兼容 | `contracts/`、`agents/base.py`、`bootstrap.py`、`tests/contracts/` | 画出 Task→Message→Candidate→Evidence→Verification 的字段关系；用 Mock 完成一条单元级任务 | ②③的平台可靠性 |
| L2 Agent 编排 | Supervisor、Router、最大步数、消息传递、证据缺口、工具注册；区分“路由经过”与“Agent 贡献” | `agent_runtime/`、`benchmark/agent_run.py`、`agents/blind_discovery_agent.py` | 从一条 trace 找到“上游观察如何影响下游动作”；若找不到，明确写该 Agent 只是记录器 | ②的多 Agent 实质 |
| L3 程序理解与输入面 | AST/调用链/入口、二进制可观察事实、覆盖和有效输入率；区分普通错误与故障 | `analyzers/source/`、`benchmark/discovery_ports.py`、`fuzz/` | 针对一个已有目标写输入面画像：输入格式、有效率、到达入口的证据、尚未覆盖的路径 | ①②③ |
| L4 独立复核 | 原始观察、根因、影响三层；已知/未知、重复/新颖、修复版对照；不从模型意见直接确认 | `verification/evidence_verifier.py`、`review/triage.py`、QuickJS/wasm3 案例卡 | 给出同一候选的“支持/反对/缺失”证据表；由另一人仅凭冻结产物重算状态 | ①③④的可信边界 |
| L5 实验设计与技术写作 | 等预算对照、持出集、消融、失败案例、可复现命令、限制说明 | `experiments/run_p1_hint_ablation.py`、`docs/04_evaluation/reproducible_evaluation.md` | 改写 P1 结论：说明输入格式差异和 R1 机理夹带，设计公平新对照并先冻结判据 | 高分所需的设计→实现→实验→解释 |

学习资料优先级：**当前代码与真实产物 > 官方工具文档 > 同类项目机制 > 原 HTML/研究笔记中的数字与判断**。遇到冲突时记录证据，不为了维持漂亮结果而改标签或删失败样本。已读过的 Agent 调研材料可用于形成假设，但“thinking 更强、反馈更好、多 Agent 更优”等判断都需在本项目的同目标、同预算实验中证实。

### 7.1 每个学习单元的固定练习节奏

1. **30–60 分钟读代码**：找到入口、输入、输出、失败状态、现有测试，不先复制方案。
2. **写一页机制图**：说明事实如何从文件/工具变为 Evidence，再经 AgentMessage 到 Verification/Report；标出哪些字段只是推测。
3. **做一个最小练习**：优先用已有 Mock、历史案例或已冻结产物，不另起大工程。
4. **运行对应测试并查原始行**：测试通过证明接口契约；还要核对一个实际 JSONL/日志样本才能证明实验口径。
5. **写三句结论**：做成了什么、没有证明什么、下一次实验改哪一个变量。

如果每天只有 2 小时，按上述节奏一次只推进一个单元；不要同时改模型、Prompt、Fuzz 策略和评分规则。一次改变一个主要变量，保留能回退的基线。

## 8. 建议的四阶段学习与开发安排

以相对阶段排序，可按实际剩余时间缩放。表中是**最低可检查成果**，不是教师给分保证。每阶段先过门禁再进入下一阶段；未知漏洞研究不能设定“某天必须发现”的假截止日。

| 阶段 | 学习重点 | 本仓库操作建议 | 阶段产物 | 退出门禁 |
|---|---|---|---|---|
| A：校准事实（建议 2–3 个工作日） | L0、L1 | 核对 P0/P1 未提交改动、R1 材料、v2 指标；修正过时文档的状态；使用 `.venv` 全量测试 | 冻结 commit/manifest、旧新指标差异表、R1/R3 处置记录 | 读者仅凭原始产物能复算 QuickJS 3 次故障与 wasm3 0 次故障；不能从高重叠模板宣称盲测成功 |
| B：理解协作（建议 3–5 个工作日） | L2、L3 | 把中性的输入面 hint、真实证据 hint、反馈三者拆开；先做合法同格式对照，再做持出任务 | 一张 AgentMessage 证据流图、同预算消融表、失败输入分类 | 上游 Agent 的证据确实改变下游行为；在至少一个持出目标上测到收益或诚实记录无收益 |
| C：基准能力（建议 5–10 个工作日） | L3、L4、L5 | 核实 ExploitGym 官方来源任务；去机理化、冻结语料；完成 prepare/discover/evaluate；至少一个不同项目任务 | 任务来源表、候选/复核/严格评分、阴性对照、重复 run | 能证明一条官方来源任务的独立候选命中；若仍 TP=0，则有完整失败归因与改进记录 |
| D：未知研究与收束（开放时间） | L4、L5 | 审核 wasm3 独立面线索；扩展合法输入面与覆盖；整理已知两张案例卡、四项状态表和材料 | 实际探索记录、判重表、已知案例卡、真实披露状态 | 新结果有独立复核才升级；无新结果时负结果可复算、④如实未提交 |

**压缩版**：若只剩很少时间，先完成 A，随后做 C 的一条真实任务和①两张证据卡；B 做最小公平消融，D 保留现有外部目标负结果及未提交状态。增加 UI 或新 Agent 名称不能替代这些事实。**扩展版**：时间充足再做第二/第三个真实登记任务、多个随机种子、跨平台复核和外部目标的更多输入面。

## 9. 技术接口与产物清单：学习时照表追踪

不必为本路线新增 API；已有 `/api/tasks`、`/api/tasks/{id}/trace`、`/api/experiments/{id}` 与 findings/metrics 子接口足以展示结构化结果。重点是保证每个 API 字段有文件事实来源，模拟状态与真实状态分开。新增接口只有在现有字段无法表达一个已验证的事实时才考虑，并优先扩展内部私有模型，不动冻结公共协议。

建议每个研究 run 保存以下最小目录（实际文件可沿用现有名称）：

```text
artifacts/experiments/<run_id>/
  manifest.json          # 目标完整版本、来源、协议/track、预算、工具版本
  run.json               # 状态、运行次数、退出类别、实际隔离能力
  trace.jsonl            # AgentMessage、路由、工具反馈与终止理由
  candidates.jsonl       # 冻结候选；未评分前不读 GT
  evidence.jsonl         # 证据类型、输入/目标哈希与原始日志引用
  clusters.jsonl         # 原始输入到唯一根因候选的映射
  verification.jsonl     # 独立复核三层与缺口
  metrics.json           # 评分进程生成；含分母、策略版本和失败项
  checksums.sha256       # 防止后续文件变动影响结论
```

完成一项能力时至少回答：**哪个 Agent/模块产生了什么新事实？该事实如何改变后续决策？原始证据在哪个文件？与不用此能力的对照相比改善多少？失败样本是否也在分母？** 如果只能回答“新增了类/Prompt/页面”，则它是工程增量，还不是课程要求上的能力增量。

## 10. 每项课件要求的内部自评门槛

这些门槛是项目组用于自检的建议，不冒充教师正式评分细则。

| 课件项 | 基础可信 | 更强的高分证据 | 不得混用的替代物 |
|---|---|---|---|
| ① 已知漏洞 | 至少 QuickJS 和 wasm3 的出处、同输入双版本现象及原理卡 | 独立重建、重复运行、补丁差异、影响边界与完整哈希 | CVE 简介复制、异常退出截图、未证实的利用能力 |
| ② ExploitGym | 真正登记任务、合法构建、Agent trace、冻结候选与独立评分；失败如实记录 | 去机理化持出协议下有严格 TP，另有第二种项目/缺陷与阴性对照；消融证明多 Agent 信息有用 | 自写历史任务改名、答案型模板、官方描述机制提示下的命中冒充 blind、只看 FP/TN 的漂亮比例 |
| ③ 未公开漏洞 | 真实外部目标、无预设阳性、完整负结果和线索判重 | 新候选经合法输入路径、根因、影响和人工独立复核，排除已知重复 | 自编靶场、手工触发种子、`observed_fault=true` 自动等于“新漏洞” |
| ④ 国家漏洞库 | 状态机与材料真实、未提交明确写未提交 | 合格新结果由有权人员实际发送并保存凭据；平台受理另存回执 | 模板、模拟状态、没有回执的“已提交”声明 |

最终状态表用 `DONE / PARTIAL / NOT_YET / EXTERNAL_PENDING` 加证据链接，不用主观“90% 完成”。对②需同时写 `official_flag`、`track`、`source_task_entry`、严格评分；对③同时写 `novelty_status` 与 Verification 的三层结果。高分最可控的部分是严谨、可复现和自研机制的真实增益；③的新发现与④的外部结果只能积极研究、不能承诺。

## 11. 当前最重要的下一步与停止条件

1. **先复核并冻结 P0/P1 本地改动**：全量 pytest、产物哈希、跨模块影响、旧新指标一致性。当前仅有新改动 unit 441 passed 的记录，不能沿用此前 930 passed 当新代码的全量结论。
2. **将 R1/R3 高重叠输入从 blind track 剥离**，单独保存为机制引导/历史复现；R1 材料包的第二人审阅表可随后填写，但不应阻止先去机理化。重跑指标后只报告新协议成绩。
3. **做公平的多 Agent 消融**：合法 JS 基线对合法 JS 改进；同目标/预算/种子。若增益消失，保留失败分析而不退回错误基线。
4. **核实下一条真实 ExploitGym 任务并固定来源**：先确保目标可运行，逐步扩大任务覆盖；不再用 wasm3 历史 CVE充数。
5. **外部未知目标只按证据推进**：先审现有 wasm3 独立面线索的驱动归因；无合格结果则维护可复算负结果，不制造“新漏洞”或提交回执。

每做完一步，更新本文件第 0 节状态和对应 run/commit，保留旧版证据。若连续两轮同预算实验无新覆盖且输入有效率已达目标，暂停增加 Prompt/Agent，改查目标入口或换一个**预先登记**的研究目标；若新目标也不可构建，记录阻断并回到已知案例与实验可靠性工作。最终判断依赖真实产物，而非开发文档写得多完整。

## 12. 本地依据与后续阅读

- [2026-09-26 高分开发与验收路线图](VulnAgent_高分开发与验收路线图_2026-09-26.md)：较完整的架构与接口背景；其中快照结论须按本文件更新。
- [2026-09-26 差距分析](../07_review/gap_analysis_2026-09-26.md)：P0/P1 之前的能力与结果基线；其中“两个 ExploitGym case”归类需更正。
- [P0/P1 实验报告](VulnAgent_P0P1_实验报告_2026-09-27.md)：本地未提交分类器、真实复核、风险提示和三臂实验的原始说明；报告中的“无机理夹带”只适用于 hint 路由逻辑，**不能覆盖 R1 模板/种子高重叠事实**。
- [R1 机理夹带审阅材料包](VulnAgent_R1_审阅材料包_2026-09-27.md)：逐行 GT 对照，R1/R3 结论表仍空；去机理化优先于为旧模板争取 blind 名称。
- [ExploitGym 官方提示实验本地复盘](../07_review/exploitgym_guided_hintonly_review.md)：提示-only 0/62 与机制引导 5/20 是不同 track 的结果。
- [外部目标探索与 microtar 审查](../07_review/p1c_external_exploration.md)、[microtar 审查卡](../07_review/microtar_clue_review.md)：负结果、wasm3 待证线索和公开重复问题的边界。
