# 0day 发现能力 L0–L4 差距审计（WP0–WP8 实读复核）

- 审计对象：分支 `feature/0day-harness`，commit `e4bfc77`
- 审计方式：只读实读代码，所有结论附 `文件:行号`；查不到即写“未找到”
- 测试基线：`.venv` 收集到 **1366 tests**（`pytest --co -q`，未运行）
- 总体定级（先给结论）：**L1（手工 harness + libFuzzer + ASan，真实端到端跑通 5 个目标）成立；L2（LLM 驱动假设、静态→fuzz 闭环、自动证伪、novelty 诚实分级）目前只有骨架，未闭环。**

---

## 一、9 项能力审计表

### 1. 静态分析：跨过程 / 别名 / 路径敏感

| 项 | 内容 |
|---|---|
| 现状证据 | 自研 `ProgramMap` 由 tree-sitter 解析器产出：符号表 + 调用图边 + 文件 sha256（`src/vulnagent/research/program_model.py:96` `call_graph`、`:295-313` 符号绑定 file/line/hash）；WP2 记忆生命周期事实 alloc/free/access（`:126-168` `lifecycle_summary`，数据来自 `analyzers/source/lifecycle`）。CodeQL 适配器是真实 CLI 包装：create_database/query/SARIF 解析（`src/vulnagent/tools/codeql_adapter.py:32-112`），且在 **practice 轨道** `experiments/research/run_practice_target.py:71-83` 真的执行了 `codeql database create` + `security-extended` 套件并落 SARIF 证据。 |
| 缺口 | ① `ProgramMap` 的 call_graph 是解析器名字边，**无别名分析、无过程间数据流、无路径敏感、无 taint**；生命周期事实只在单函数内关联 alloc/free/access（`program_model.py:142-148`）。② CodeQL 只在 tinyxml2 practice 演示轨道跑，**holdout longhaul/full_track 完全不调用 CodeQL**（grep 确认 `codeql_adapter` 仅被 `run_practice_target.py` 与测试引用）。③ CodeQL 的 SARIF findings 只登记为证据 artifact，**没有回灌到 Lead 假设 prompt 或 seed 定向**。④ 关键：`run_longhaul.py:108,116` 构造 `ResearchDriver` 时**根本没传 `program_map`**，longhaul 里 `_program_map_prompt_block()` 直接返回“unavailable”（`driver.py:389-394`）——只有 `run_full_track.py:117-129` 建了 ProgramMap。 |
| 对发现力影响 | **高**。longhaul 主回路目前是“无代码地图”的盲假设：Lead 只看到 `target=版本 harness=sanitizer-build` 一行字符串 + 3 张模式卡。 |
| 与前沿差距 | OSS-Fuzz-Gen / Big Sleep 路线是静态可达性→定向 seed→harness；CodeQL 官方 `codeql/javascript/dataflow` 级 taint 能给出 source→sink 路径。本仓静态层目前只相当于“带行号的符号索引 + 单函数生命周期粗筛”，跨过程 taint 未接。 |

### 2. Fuzz 覆盖反馈 / 语料进化 / 停滞检测；AFL++ 基线；harness 自动生成

| 项 | 内容 |
|---|---|
| 现状证据 | libFuzzer 原生边覆盖反馈真实：`run_cve_repro.py:178-204` 解析 `#cov/#corp/#runs` 与 `stat::`；cjson longhaul 实测 `fuzz_runs` 208万/232万/254万逐episode增长（`artifacts/holdout/work/cjson-1.7.18/longhaul_manifest.json`）。事后覆盖快照解析器 `harness/libfuzzer_cov.py:17-34`（cov/ft/saturated）。AFL++ 基线脚本真实且**已跑过 3 个目标**：`baseline_aflpp.py`（afl-clang-fast + 文件输入 main wrapper + ASan），产物 `cjson/miniz/pugixml/aflpp_manifest.json` 均在（60s，0 crash）。harness 自动生成器 `harness_synth.py` 是 OSS-Fuzz-Gen 式 Reflexion 回路：模板 prompt + 编译错误回喂 ≤5 轮 + 覆盖增量门 + harness 自崩分类（`harness_synth.py:91-154,196-228`）。 |
| 缺口 | ① **harness 不是 LLM 生成的**：5 个 holdout 目标全部用仓库里手写的 `experiments/research/harness/fuzz_*.c/.cpp`（`configs/research/holdout_targets.yaml:20,47,63,93,124`）；`HarnessSynthesizer` 只被 `tests/research/test_harness_synth.py` 调用，**未接入任何 discovery 脚本**。② **无覆盖停滞检测驱动策略切换**：`libfuzzer_cov.py` 只是事后解析，loop 从不根据 cov/ft 饱和来 reset corpus、换 dictionary 或追加 seed；episode 时长是写死的 `episode_seconds`。③ AFL++ 基线只跑了 60s、3 目标，yajl/libyaml 无基线。 |
| 对发现力影响 | **高**（harness 手工预置意味着“harness 写得好不好”决定上限，LLM 综合能力为 0 贡献）；中（停滞检测缺失导致长 fuzz 空转）。 |
| 与前沿差距 | OSS-Fuzz-Gen 的核心卖点正是 LLM harness 生成 + 编译反馈闭环；本仓把这个回路写好了却没接线。AFL++ 官方默认带 cmplog redqueen/grammar mutation，本仓 file-input 裸跑，差距明显。 |

### 3. LLM 是否在发现主回路；假设从哪来；yajl 为何来自 fallback

| 项 | 内容 |
|---|---|
| 现状证据 | 两阶段真实存在：T1 deepseek-reasoner 输出自由文本 notes（`driver.py:290-325 _ask_text`、`:328-343 reasoner_notes_prompt`），T2 deepseek-chat 用 `response_format=json_object` 结构化假设（`driver.py:253-288`），`ParsedHypothesis.sanitized()` 做 OutputGuard（禁 CVE id/exploit/0day、source/sink 必须 `path:line`，`driver.py:79-116`）。cjson longhaul 3 个 episode 的假设都是 LLM 真产出：CWE-122/CWE-122/CWE-125，含 4-5 条可证伪准则（manifest 可见，`llm_error:""`）。 |
| 缺口 | ① **假设几乎不驱动 fuzz**：fuzz 跑的是预编译 harness + libFuzzer 任意字节变异；`hypothesis.cwe_id` 传进 `generate_seeds()` 但函数体**根本没使用 cwe_id**（`guided_seeds.py:99-107` 只用 `kind` 和边界数字）。source/sink/presumed_path 只写进 journal，不影响变异方向。② **Triage 的 LLM 是假的**：`driver.triage_prompt()`（`:436-445`）定义了但从未被调用；`step()` 的 TRIAGE 分支（`:556-626`）纯按 `last_run_crashes` 数字做规则决策。③ yajl 首个 episode 的 leak 来自 fallback：`artifacts/wp8/yajl_leak_case.json:27` 明确“hypothesis came from the fallback (T1 LLM JSON output was unbalanced)”，即该 crash 是 libFuzzer 变异撞上的，不是 T1 假设引导的；且 ep1 按设计不加 guided seed（`run_longhaul.py:134` `if ep>0`）。 |
| 对发现力影响 | **高**。当前“LLM 发现”的实际形态是：LLM 写假设作文 + libFuzzer 盲跑；两者只在 journal 里并排，没有因果闭环。 |
| 与前沿差距 | Big Sleep / NEUZZ 是 LLM/学习模型直接引导变异分布；本仓 LLM 输出与变异引擎之间没有参数通道。 |

### 4. 二进制语义：Ghidra 反编译候选线索；二进制 longhaul 路径

| 项 | 内容 |
|---|---|
| 现状证据 | `ghidra_adapter.py:37-86` 是 analyzeHeadless + postScript 导出 JSON（functions/calls/strings）的真实包装；`angr/frida/symbol/memory/introspector` 适配器均在 `src/vulnagent/tools/`。 |
| 缺口 | ① GhidraAdapter **只被 `tests/tools/test_adapters.py` 调用**，没有任何 experiment 脚本 import 它。② holdout registry 5 个目标 `class: source`（`holdout_targets.yaml`），全部从源码 clang 编译，**二进制 longhaul 路径不存在**。③ 无二进制目标注册、无 binary fuzz（AFL++ QEMU 模式未用）。 |
| 对发现力影响 | **中**（对当前 5 个源码目标是 L0 未启用能力；但“0day harness”叙事里二进制线完全空白）。 |
| 与前沿差距 | 商用/前沿 0day 系统（如 fuzzing 二进制目标时）依赖 angr 约束求解 + Ghidra 反编译恢复 API 原型；本仓这些适配器是“能跑命令”的壳，未进入发现回路。 |

### 5. 候选→动态复现闭环；evidence_gate / patch_contrast / replay；harness 自崩(falsecrash)区分

| 项 | 内容 |
|---|---|
| 现状证据 | `evidence_gate.py:52-108` 纯函数：要求假设至少挂一个 ProgramModel/Observation 级 Evidence，`MODEL_REASONING_SUMMARY` 不算数。`patch_contrast.py:95-169` 真实 docker 内编译 vuln/fixed 两版、跑同一输入、对比 crash signature，build_identity 绑 source hash+flags。`replay_verify.py` 对 yajl 真跑了 vuln rc=77 / fixed rc=0（`artifacts/wp8/replay_report.json`）。falsecrash 分类器 `harness_synth.classify_crash_stack()`（`:196-228`）按 harness 标记帧计数区分 harness/self-crash。 |
| 缺口 | ① **evidence_gate 在真实 discovery 回路里没被调用**：grep 确认只出现在 `tests/research/test_wp4_workflow.py` 和 `wp4_trace_demo.py:159`；`driver.py` 的 HYPOTHESIZE/TRIAGE 分支从不引用它。② `PatchContrastRunner` 同样只在 `wp4_trace_demo.py:178`；longhaul 里没有自动“crash→fixed build replay”，yajl 的复现是手工写死的 `replay_verify.py`（ARTIFACT 路径硬编码 `:27-30`）。③ **falsecrash 区分在真实采集路径里缺失**：`run_holdout_track.py:86-115 collect_crashes` 对所有 `artifacts-*` 无脑重放+stack_hash 分组，从不调 `classify_crash_stack`——harness 自崩与 target 崩溃混在同一个 unique_crashes 计数里（yajl 那条 `class:"unknown"` 就是分类失败的证据）。 |
| 对发现力影响 | **高**。闭环“写好了门却没装在门框上”：候选不能自动过证据门、不能自动对 fixed build 证伪。 |
| 与前沿差距 | OSS-Fuzz 的 `reproduce + fixed-commit bisect` 是标准动作；本仓目前每条候选都要人肉写 replay 脚本。 |

### 6. 假设证伪机制；Critic 角色是否真起作用

| 项 | 内容 |
|---|---|
| 现状证据 | 合同级证伪门槛真实存在：`HypothesisBoard.add()` 调 `plan_is_falsifiable()`（`loop.py:108-111`；`contracts/research.py:198-203`）——准则列表非空即可入板。假设关闭状态诚实：`observed_fault / closed_unresolved / environment_blocked`（`driver.py:583-623`），且明确“absence of crash does not refute”。 |
| 缺口 | ① **Critic 是占位**：`roles.py:62-65` 有 CRITIC spec 和 `configs/prompts/research/critic.txt`，但全仓 grep `Role.CRITIC` 只命中 roles.py 自身；`driver.hypothesize()` 入板前**没有任何 Critic LLM 调用**，所谓 admissibility screen 实际只是 `sanitized()` 的正则/格式检查。② `plan_is_falsifiable()` 只查“非空列表”，任何字符串都过——不是可执行证伪性。③ 真正的证伪动作（fixed build 复现、路径走查）从不自动触发，靠人工。 |
| 对发现力影响 | **中**。状态机纪律很好（不夸大、不 auto-confirm），但“证伪”没有执行器。 |
| 与前沿差距 | Reflexion/self-refine 论文里 Critic 是真 LLM 二次评审并改写假设；本仓 Critic 只有 prompt 文件。 |

### 7. 变异 / 定向 seed；覆盖率是否回灌 corpus

| 项 | 内容 |
|---|---|
| 现状证据 | `guided_seeds.py`：按格式（json/zip/xml）硬编码 ~9 条模式 seed（超长字符串、嵌套、转义、surrogate、大数字、zip 头伪造、xml 实体递归等，`:49-96`），边界数字从 falsification 文本里正则提取（`:32-46`）。ep2+ 注入 corpus（`run_longhaul.py:134-141`），cjson ep2/ep3 实测注入了 7 条 json seed。覆盖引导的 corpus 进化 = libFuzzer 原生（新边自动入 corpus）。 |
| 缺口 | ① seed 是**纯模板**，不依赖 LLM、不依赖目标具体函数、不用字典（无 token/关键字 dictionary）。② `cwe_id` 参数被忽略。③ **覆盖率不回灌为变异反馈**：没有“高价值边→定向 seed”的机制，没有 cmplog/AFL++ 变异策略，没有把 corpus 最小化结果跨 episode 复用（每个 episode 独立 seed_dir）。 |
| 对发现力影响 | **中**。模板 seed 对 parser 类边界值有一定帮助，但对“假设指向的具体路径”没有引导力。 |
| 与前沿差距 | AFL++ RedQueen/CMPLog、Nautilus 语法感知、OSS-Fuzz-Gen 的可达性 seed；本仓相当于“手工字典 seed 一次性投放”。 |

### 8. 崩溃归因：ASan 解析 / stack hash / root cause / 可达性 / exploitable

| 项 | 内容 |
|---|---|
| 现状证据 | `triage_adapter.py:53-74`：正则解析 ASan/UBSan/libFuzzer 行，算 stack_hash，给 `exploitability:"initial_only_unknown"`。真实采集路径用 `run_cve_repro.classify_crash()`（`:110-121`：关键词匹配 ubsan/asan_overflow/assertion/segv/timeout）+ `extract_stack_frames()`（`:244-258`）。stack hash 去重：`run_holdout_track.py:80-83` 归一化地址后 sha1 前 5 帧。 |
| 缺口 | ① `root_cause` action 是 stub（`triage_adapter.py:45-50` 直接 return“requires cross-evidence”）。② **无可达性分析**（crash input 是否走到假设路径，不核对）。③ exploitable 只写死 `initial_only_unknown`，无 libFuzzer `detect_leaks`/ASan 报告利用性分级。④ `classify_crash` 不识别 LSAN leak（yajl leak 被分成 `class:"unknown"`，靠人读 tail 才认出）。 |
| 对发现力影响 | **中**。归因粒度停在“崩溃栈前 5 帧 + sanitizer 类型”，离 root cause 差两层。 |
| 与前沿差距 | 商用 triage（如 CrashReason/CTF 自动分析）能做 fault location + exploitability（CFG/栈可控性）；本仓未到。 |

### 9. novelty 分级诚实度；GT 封存 seal_gt 与 leak_audit

| 项 | 内容 |
|---|---|
| 现状证据 | GT 封存机制真实：`seal_gt.py:42-92` 把 GT 写到 git-ignore 的 `artifacts/benchmark/gt_sealed/`，逐 target 算 sha256 seal manifest；run-side `configs/research/holdout_gt.yaml` 保持 `{}`（已核实）。`leak_audit.py:109-120` 扫 run-side 树：CVE 编号正则 + blacklist + target 名与漏洞词共现，answer-holder 文件（verify_holdout/seal_gt/gt.yaml）排除。verify_holdout 分级 known/novel/unknown + append-only ledger（`verify_holdout.py:55-68,83-101`）。 |
| 缺口 | ① **novelty 核验口径偏弱**：`classify_group()` 拿 GT `known_functions` 去子串匹配 group 的 JSON dump，但 `summarize()`（`:71-80`）把 `stack_head` **丢掉了**，row 只剩 `{stack_hash, files, classes}`——函数名根本不可能匹配到崩溃帧，于是不命中即判 “novel”。目前 GT 为空所以全是 unknown，机制尚未真正受检验。② blacklist/allowlist 目前都是 `[]`（已核实），共现检查是唯一在跑的防泄漏手段。 |
| 对发现力影响 | **中**（当前 GT 未封存，novelty 还没真正跑分；但分级逻辑若不改，封存后会系统性高估 novel）。 |
| 与前沿差距 | OSS-Fuzz 用已知 CVE/归因库做精确 dedup；本仓子串匹配需升级为“崩溃帧函数名 vs GT known_functions”精确比对。 |

---

## 二、longhaul 一个 episode 的完整数据流（文字图）

```
run_longhaul.py main
  └─ run_longhaul_episodes()                        [run_longhaul.py:57]
       ResearchLoop(RECON) + ResearchDriver(无 program_map!)   [:108/:116]
       driver.step()  RECON→SURFACE                 [driver.py:637-648]
       driver.step()  SURFACE→HYPOTHESIZE
        └─ driver.hypothesize()                     [driver.py:480]
             T1 deepseek-reasoner: _ask_text 自由笔记   [driver.py:290-325]
             T2 deepseek-chat:    _ask_json → ParsedHypothesis.sanitized()
             任何异常 → fallback_hypothesis() (CWE-617 通用 parse 路径) [:448]
        board.add()  ← 只查 plan_is_falsifiable() (准则非空)  [loop.py:108]
        transition PLAN → step PLAN→BUILD → step BUILD→RUN
       (ep>0) write_seeds() → 模板 seed json/zip/xml 目录   [guided_seeds.py:110]
       run_fuzz_fn = full._run_container_fuzz()
        └─ docker run --network none  run_holdout_track.py --extra-seeds
             └─ 容器内: compile_build(clang-18 ASan/UBSan/fuzzer)
                      collect_seeds → base.run_fuzz(libFuzzer -max_total_time)
                      collect_crashes: 每个 artifacts-* 重放一次
                        → extract_stack_frames + classify_crash(关键词)
                        → stack_hash(前5帧归一化) 分组
             ← 返回 manifest JSON (runs / unique_crashes / unique_groups)
       driver.last_run_crashes = unique_crashes
       journal_entry(why="longhaul runner") → transition OBSERVE
       driver.step()  OBSERVE→TRIAGE
       driver.step()  TRIAGE (纯规则, 不调 LLM triage_prompt)   [driver.py:556-626]
         crashes>0 → observed_fault → EVIDENCE_PACKAGE
         crashes=0 & budget剩 → closed_unresolved → PIVOT
       save_checkpoint()  → 下一个 episode / DONE
```

**关键事实**：① longhaul 没接 ProgramMap；② LLM 假设不影响变异；③ TRIAGE 无 LLM；④ 整个回路不经过 `src/vulnagent/tools/` 适配器层，也不经过 evidence_gate / patch_contrast。

---

## 三、按发现力影响排序的 Top 10 最小有效改进点

| # | 改进点（改哪个文件） | 预期收益 | 工作量 |
|---|---|---|---|
| 1 | `run_longhaul.py:108,116`：像 `run_full_track.py:117-129` 一样建 `ProgramModelProvider.build()` 并传给 `ResearchDriver` | longhaul 假设从“盲写”变“对着真实符号写”，立即抬高假设质量 | S |
| 2 | `driver.py` HYPOTHESIZE/PLAN 分支：真正调用 `check_hypothesis_evidence()`（已写好），无 ProgramModel 证据的假设拒绝入板 | 把 evidence-first 从 demo 搬进主回路 | S |
| 3 | `driver.py:480 hypothesize()` 入板前真接一次 Critic(T1) 评审（复用 `roles.py:62` spec 与 critic.txt），critic_notes 写回 `HypothesisRecord.critic_notes` | 假设可证伪性从“非空”升级为“经评审” | M |
| 4 | `run_holdout_track.collect_crashes()`：崩溃后自动跑 `replay_verify` 式 fixed-build 对比（把 `patch_contrast.py` 从 demo 接入） | 每条 crash 自动带“vuln 崩/fixed 净”证据，无需人肉 | M |
| 5 | `run_holdout_track.py:86`：崩溃栈分类接 `harness_synth.classify_crash_stack()`，harness 自崩单独计数不计入 unique_crashes | 消除 falsecrash 污染（当前 yajl leak 都被打成 unknown） | S |
| 6 | `verify_holdout.summarize()`：分级行保留 `stack_head`，known/novel 比对改为崩溃帧函数名 ∈ GT known_functions | 封存后 novelty 不被系统性高估 | S |
| 7 | `guided_seeds.generate_seeds()`：真正使用 `cwe_id`，并把目标格式关键字（json: `{[]",\`; zip: PK; xml: `<>/`）做成 dictionary 传给 libFuzzer `-dict=` | 定向 seed 从“通用模板”变“假设相关” | M |
| 8 | 在 loop 内接 `libfuzzer_cov.parse_libfuzzer_cov()`：cov/ft 连续 N 秒不涨 → 提前收 episode / 注入新 seed，而非空跑满 episode_seconds | 同预算下提高有效 fuzz 时间占比 | M |
| 9 | CodeQL 输出（practice 轨道已有 SARIF 解析）回灌进 `lead_hypothesis_prompt()` 的可疑 sink 列表 | 静态→fuzz 闭环第一步，候选 sink 有来源 | L |
| 10 | 给 yajl/libyaml 补跑 AFL++ 基线（脚本已就绪），并把 60s 基线拉长到与 libFuzzer 同预算 | B0 对比才公平，否则“LLM 轨道 > 裸变异”无证据 | S（环境就绪）/L（需容器） |

---

## 四、可直接复用、不必重写的资产清单

- `research/loop.py`：12 态状态机 + budget guard + HypothesisBoard（ pivot 上限/年龄）——纪律很好，保留。
- `research/checkpoint.py`：episode 级断点续跑 + resume 身份校验。
- `contracts/research.py`：研究侧契约（HypothesisRecord/ExperimentPlan/Budget/Journal），与冻结公共契约隔离。
- `research/evidence_gate.py`、`research/patch_contrast.py`：纯函数/容器 runner，测试齐全，只差接线。
- `research/guided_seeds.py`、`harness_synth.py`：模板 seed 与 Reflexion 回路，逻辑可直接用。
- `harness/libfuzzer_cov.py`、`harness/run_manifest.py`（RunManifest/fingerprint/AdmissionPolicy fail-closed）。
- `experiments/research/leak_audit.py` + `seal_gt.py` + `verify_holdout.py`：holdout 隔离协议三件套，机制真实。
- `tools/` 全部 adapter（codeql/ghidra/triage/fuzz/coverage…）：接口与 SARIF/ASan 解析已验证，需要的是“接入”而非“重写”。
- Docker `research-base:m0/m1`（WSL2 + clang-18 + ASan/UBSan/libFuzzer）。

---

## 五、一句话定级

当前真实能力 = **L1（真实 harness fuzz + sanitizer + 诚实记账）**；LLM、静态、二进制、证伪、novelty 五个 L2 组件**全部写成了零件但没有装进主回路**——下一阶段的主要工作是“接线”而不是“造新零件”。
