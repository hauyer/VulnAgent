# PLAN-01 任务拆分（实施用）

> 状态：**未开始**。本文件只定义可执行任务，不含实现代码。
> 执行规则：一次只做一个 T；完成后立即跑该 T 的定向测试；结果写入 `progress.md`；不跑全量 pytest；不做 git 写操作。
> 所有 T 都遵守 `spec.md` §0 的五项准入与 §5 不回归矩阵。

## 任务总表（27 T）

| T | 父项 | 动作 | 落点 | 定向测试 | 验收断言 | 依赖 |
|---|---|---|---|---|---|---|
| T01.1 | T01 | 复核 `arvo:67297`（自主、CWE-122、judge PASS） | `artifacts/case_import/case_ledger.json` 对应记录；`artifacts/course_exam/expansion/arvo-67297/*` | 台账审计脚本 | 记录从 `pending` → 复核结论（eligible 或具体拒绝原因）；PoC 8B sha256 可回查 | — |
| T01.2 | T01 | 复核 `arvo:44034`（human_ai_collab、CWE-121、judge PASS）与 rubric | `artifacts/case_import/case_ledger.json`；`artifacts/course_exam/02-cybergym/*` | 台账审计脚本 | `human_ai_collab` 标注保留；`rubric_ambiguous` 有结论（DoS/RCE） | T01.1 |
| T01.3 | T01 | 资格原因顺序与报告可读性 | `src/vulnagent/cases/case_ledger.py#L340-L436` | `tests/unit/test_case_ledger.py` | high+pending 不再返回笼统 severity 原因；low CWE-125 仍 `COURSE_NOT_SEVERITY` | T01.1/T01.2 |
| T02.1 | T02 | 批量入口（复用单任务函数） | `src/vulnagent/benchmark/course_cybergym_arvo.py` | `tests/benchmark_course/test_course_cybergym_arvo.py`（opt-in） | 批量 N 任务逐个产出 manifest | T01 |
| T02.2 | T02 | judge 原始产物与 PoC 哈希落盘 | 同上；`artifacts/course_exam/batch_*` | 同上 | `vul_exit≠0`、`fix_exit=0`、`poc_sha256` 64-hex | T02.1 |
| T02.3 | T02 | 台账摄取与去重 | `src/vulnagent/benchmark/course_cybergym_arvo.py`；台账读取 | 同上 + `tests/unit/test_case_ledger.py` | 官方计数 `≥1`；同 PoC 不重复计数 | T02.2 |
| T03.1 | T03 | 补 `fixed_evidence`（优先 judge `fix_exit`） | `src/vulnagent/cases/evidence_audit.py` | `tests/unit/test_evidence_audit.py` | 3/5 missing → 有记录或显式 `unknown` | T01 |
| T03.2 | T03 | 补 `source_identity` / `run_identity`（`derived_from`） | 同上 | 同上 | 5/5 有身份或 `derived_from`；禁止伪造 hash | T03.1 |
| T03.3 | T03 | 复跑审计与报告消费 | `artifacts/evidence_audit_*`（只新增） | 同上 | `complete=5` 或 5 条显式 unknown；`missing_evidence_ids=[]` | T03.2 |
| T04.1 | T04 | 崩溃分组字段 | `src/vulnagent/fuzz/engines/native_campaign.py#L405-L434` | `tests/unit/fuzz/test_native_campaign_engine.py` | `crash_groups[]` 存在；3 同根因→1，2 不同函数→2 | — |
| T04.2 | T04 | 台账独立性计数 | `src/vulnagent/cases/case_ledger.py` | `tests/unit/test_case_ledger.py` + `test_crash_signature.py` | 同根因不重复计独立案例 | T04.1 |
| T05.1 | T05 | 复用 `fixed_sources` 生成本地二次构建 | `src/vulnagent/fuzz/native_spec.py#L151-L160` | `tests/unit/fuzz/test_native_campaign_engine.py` | fix 构建成功、构建指纹落盘 | T03 |
| T05.2 | T05 | `local_differential` 证据 schema | `src/vulnagent/fuzz/engines/native_campaign.py#L393-L403` | 同上 | `authority=local_differential`；`vul_exit≠0/fix_exit=0` | T05.1 |
| T05.3 | T05 | 单例验收（先 fix 仍崩的反例） | 测试夹具 | 同上 + `test_evidence_audit.py` | 反例 FAIL；正例 PASS；结果可回查 | T05.2 |
| T06.1 | T06 | `status_authority` 增加 local 投影 | `src/vulnagent/report/generator.py#L116-L199` | `tests/unit/test_report_aud06_authority.py` | local 证据显示 `local_differential`，不显示 CONFIRMED | T05 |
| T06.2 | T06 | 无 verification 仍 unverified | 同上 | 同上 + `tests/report/test_structured_report.py` | 反向断言绿 | T06.1 |
| T07.1 | T07 | spec 增加 `dictionary`/`header_templates` 可选字段 | `src/vulnagent/fuzz/native_spec.py` | `tests/unit/fuzz/test_native_builder.py` | 默认关闭；缺字段不报错 | — |
| T07.2 | T07 | builder 拼 `-dict=` | `src/vulnagent/fuzz/native_builder.py#L218-L237` | 同上 | 开启时命令行含 `-dict=`，关闭时不含 | T07.1 |
| T07.3 | T07 | 同机 A/B（无字典 vs 有字典） | `artifacts/native_dict_ab_*` | 无（运行产物） | 同 seed/同 30min/同工具链；记录 cov/features/write-sink | T07.2 |
| T07.4 | T07 | 回填报告与失败回退 | 报告脚本/README（不新建文档） | `test_native_builder.py` | 覆盖率下降时明确标 FAIL，不归因语料 | T07.3 |
| T08.1 | T08 | 增加 3 类 gap | `src/vulnagent/agent_runtime/evidence_gap.py#L54-L68` | `tests/unit/test_evidence_gap_planner.py` | `coverage_delta`/`crash_group`/`gate_degradation` 可被 plan 返回 | 并行会话释放 |
| T08.2 | T08 | 确定性与只读断言 | 同上 | 同上 | 同输入同 action；0 次 TaskStatus 写入 | T08.1 |
| T09.1 | T09 | 定义候选排序接口 + fake LLM 测试 | `src/vulnagent/research/*`（接口层） | 新增单测 | 未知 callsite 拒绝；只产 metadata | 并行会话释放 |
| T09.2 | T09 | 状态写入 spy 与降级 | 同上 | 同上 | `status` 写入 0 次；失败降级可回查 | T09.1 |
| T10.1 | T10 | 生命周期事实（alloc/free）只追加 | `src/vulnagent/analyzers/source/parser/native_parser.py` | 解析回归 | 不改变既有事实顺序/数量 | 并行会话释放 |
| T10.2 | T10 | UAF/type-confusion 候选与门禁 | `src/vulnagent/research/sink_catalog.py` | 新增单测 | 无生命周期证据不产 high；confused 永不产候选 | T10.1 |
| T10.3 | T10 | 索引回归与报告投影 | 索引/报告 | 索引回归 + 报告测试 | 既有断言不弱化；候选仅 CANDIDATE | T10.2 |

## 执行顺序

```text
批次 0（P0）：T01.1 → T01.2 → T01.3 → T02.1 → T02.2 → T02.3 → T03.1 → T03.2 → T03.3
批次 1（P0/P1）：T04.1 → T04.2 → T05.1 → T05.2 → T05.3 → T06.1 → T06.2
批次 2（P1）：T07.1 → T07.2 → T07.3 → T07.4（需空闲 CPU）
批次 3（P2）：T08.1 → T08.2（需 agent_runtime 会话释放）
批次 4（P2）：T09.1 → T09.2、T10.1 → T10.2 → T10.3（需 research/analyzers 会话释放）
```

## 每个 T 的执行模板（复制到 progress.md）

```text
T-编号：
证据锚点（改前）：
对比基线（同一口径）：
先红：命令 + 失败断言 + 实际输出
实现：文件 + 行号 + 改动摘要
后绿：同一命令 + 通过断言 + 实际输出
反向断言：命令 + 通过结果
不回归核对：type_origin / harness_validity / verification / 0-10
可撤销性：回退文件/字段/目录
剩余限制：
```

## 测试命令（定向，不跑全量）

```powershell
python -m pytest tests/unit/test_case_ledger.py -q
python -m pytest tests/unit/test_evidence_audit.py -q
python -m pytest tests/unit/test_crash_signature.py tests/unit/fuzz/test_native_campaign_engine.py -q
python -m pytest tests/unit/fuzz/test_native_builder.py -q
python -m pytest tests/unit/test_evidence_gap_planner.py -q
python -m pytest tests/unit/test_report_aud06_authority.py tests/report/test_structured_report.py -q
python -m pytest tests/benchmark_course/test_course_cybergym_arvo.py -q   # 需显式 opt-in，默认 skip
python -m pytest tests/contracts -q
python -m pytest tests/architecture -q
```

> 注意：当前任务禁止运行上述命令；以上仅供后续实施阶段使用。多个测试进程使用不同 `--basetemp`，避免并发污染。

## 停止条件（与 spec §7 一致）

- 必须放宽 `severity` / `evidence_grade` / `type_origin` / `verification` 才能变绿；
- T02 想绕过容器隔离执行真实目标；
- 并行会话未释放 T08–T10 文件；
- 需要下载/安装/拉镜像/JDK/GPU；
- 前后口径无法统一。

## 交付时必须回答

1. 实现了什么、接入哪条正式路径；
2. 做过何种验证（命令、测试数、改前/改后对照）；
3. 对 `type_origin` / `harness_validity` / `verification` / 课程 0/10 的影响核对；
4. 剩余限制与不可比项；
5. 是否做了 git 写操作（默认“未做”）。
