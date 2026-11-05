# AUD-15 实施进度（D-6 / T3 / T4 / T5 / T6 / T7 / T8 / T9 / T10 / T11 / T12）

- 批次日期：2026-11-04
- 最近回合范围：**T11（`array_index_write` store 子型）+ T12（字段写/长度驱动 `memcpy`）**：改 `research/taint.py`、`research/sink_catalog.py`、`research/hypothesis.py`、`research/hypothesis_generator.py`，新增 `tests/research/test_taint_store_and_length.py`（9 条），勾选 checklist A2/A7。
- 提交基线：`dd746e5`（T1/T2）、`d2f67e8`（case_pack 修复）、`f9f4b6b`（T3-T5 + progress）。`sink_catalog.py` / `test_sink_catalog_tiers.py` 的 D-6 改动仍在工作区，未改动。
- 未执行：Docker、pull、依赖安装、`.env`、git 写操作、全量 pytest。

## T 状态表

| T | 状态 | 改动 | 定向验证 | 备注 |
|---|---|---|---|---|
| T1 解析器事实补齐 | done（本回合复验） | `native_parser.py`：`return` fact + `write_targets` | 7 passed；解析/索引回归 88 passed | 纯追加，既有字段值逐项断言不变 |
| T2 Sink 分层 | done（含 D-6 修订） | `sink_catalog.py`：tier/subtype/`danger_arg_indices`/pattern + 尾部 exec/path/privilege/leak 条目；`hypothesis_generator.py`：派生 `DANGEROUS`、`_cwe_for` 取 catalog | D-6 后 25 passed；消费方回归 71 passed | 原 16 条位置/顺序/arg_index/cwe 不变 |
| T3 摘要核心 | done | 新建 `src/vulnagent/research/taint.py`：§3.1 DTO + `TaintCaps` + `FunctionSummary` + `taint_digest` + SCC 骨架；`build_taint_summary` 只做“形参→直接 sink/return” | 9 passed；邻接回归 65 passed | 未接索引、未建路径、未产候选 |
| T4 前向传播 + 预算 | done | `taint.py`：SCC 自底向上摘要回代、入口源前向路径、7 caps 失败关闭、read 延后、全局 `via_global/low`；新增 2 个专项测试文件 | 15 passed；邻接回归 34 passed；`tests/research` 505 passed | 索引期接线仍属 T5 |
| T5 索引期接线 | done | `program_index.py`：新只读字段 `taint`、`ensure_taint` 缓存、清空 `source_facts` 前调用 `build_taint_summary` | 定向 29 passed；research+architecture+contracts 599 passed；耗时 155 函数 +8.9%、820 函数 +5.1% | 未加惰性开关（数字已上报） |
| T6 假设契约 | done | `hypothesis.py`：3 个词表常量 + 7 字段 + `__post_init__` 门禁 + `from_dict` 兼容；`hypothesis_generator.py`：`_tier_rank`、`_taint_annotation`、`taint` 参数、tier 排序、7 字段与 `evidence_refs["taint"]` | 定向 25 passed；邻接消费方回归 58 passed | 有解路径只做注释；`no_path`/`budget_exhausted` 保持独立 |
| T7 stage/Evidence | done | `discovery.py`：`ensure_taint` 接线 + `_record_taint_stage` + `_taint_context_for_location` + 候选 metadata 关联；新增 `tests/research/test_taint_stage_wiring.py` | 定向 5 passed；`tests/research tests/architecture` 572 passed | `status`/`reason` 原样落盘；`+122/-1`，4 hunk |
| T8 报告投影 + 门禁标注 | done | `report/generator.py`：`_build_taint_reachability_block` + `content["taint_reachability"]`；`harness_validity.py`：`gate_annotations`（只读投影）；`discovery.py`：两处 drop record 与候选 metadata 写 `gate_annotations` | 报告定向 5 passed；门禁 3 passed | `sink_reachability` 0 删除；`sink_catalog` 未改；行为零变化（`52 insertions / 0 deletions`） |
| T9 负向验收 | done | 纯测试 `tests/research/test_taint_negative_acceptance.py`：N1/N2/N3/N4；`tasks.md` 修正 T8 验证命令；无生产代码改动 | 定向 4 passed | 失败判据写入注释并可断言 |
| T10 收口审计 | done | 新增 `tests/architecture/test_taint_is_annotation_only.py`（6 条）；`checklist.md` 签核 | 定向 9 passed（含 T8 门禁 3 条）；`tests/architecture tests/research tests/contracts` 618 passed | 审计三份实现与 catalog 唯一名单，见下 |

## T1 追加的事实

`native_parser.py`：
- 常量 `_MAX_WRITE_TARGETS = 8`（L61）。
- `_unwrap_target`（L222-229）：剥 `parenthesized_expression`。
- `_write_targets`（L232-305）：返回 `{"kind","base","field_path","index","text"}`，`kind ∈ name|field|index|deref`；`array_declarator` 复用 `_declarator_name`。
- `_return_fact`（L308-322）：`{"kind":"return","expression","expression_identifiers","text"}`，`expression` 截断到 `_MAX_NODE_TEXT`。
- `_facts` 新分支（L722-723）：`return_statement` → `{**base, **_return_fact}`。
- `priority` 增加 `"return": 2`（L784，与 call 同级）。
- `_assignment` 新增 `"write_targets"`（L824），既有 `targets/expression/expression_identifiers/index_expressions/index_expressions_truncated/text` 原样保留。

## T2 分层

- `SinkTier` 顺序常量 `SINK_TIER_ORDER = ("write","exec","leak","read")`。
- `Sink` 新增 `tier: str = "write"`、`subtype: str = ""`、`danger_arg_index: int | None = None`、`pattern: str = "call"`。
- 既有 16 条逐条显式 tier：`str_write/memcpy/alloc/free → write`（14 条）、`printf/fprintf → leak`（2 条）。
- 追加 21 条：`system/popen/exe*`（exec, command_exec）、`fopen/open/unlink/rename/remove/chdir`（exec, path_traversal）、`chmod/fchmod/chown/fchown`（exec, privilege_change）、`vfprintf/syslog`（leak, format_string）。
- `DANGEROUS = 原 7 名 ∪ {tier ∈ write|exec}`；`printf/fprintf/vfprintf/syslog` 不进入。

## T1 本回合复验（命令与结果原文）

```
> python -m pytest tests/research/test_native_parser_return_and_write_targets.py -q --basetemp=C:\Users\17875\AppData\Local\Temp\va_aud15_t1b
.......                                                                  [100%]
7 passed in 0.43s

> python -m pytest tests/source_parser tests/research/test_program_index.py tests/research/test_r5_program_facts.py tests/unit/test_bounded_propagation.py -q --basetemp=C:\Users\17875\AppData\Local\Temp\va_aud15_t1reg_b
........................................................................ [ 81%]
................                                                         [100%]
88 passed in 4.63s
```

执行前 `Get-Process` 检查：无 python/pytest/clang/gcc/cmake/msbuild 进程在跑。

## D-6 迁移（danger_arg_indices 权威）

- `Sink` 新增权威字段 `danger_arg_indices: tuple[int, ...] = ()`；`danger_arg_index` 改为**只读 property**，返回 `danger_arg_indices[0]`，空元组返回 `None`。
- `memcpy/memmove/bcopy → (0, 1)`；`scanf → (1,)`、`sscanf → (2,)`（`pattern="varargs"` 仅表示危险集合从首项起开放）；`execv/execvp → (0,1)`、`execve → (0,1,2)`；`rename → (0,1)`；`chmod → (0,1)`、`fchmod → (1,)`、`chown → (0,1,2)`、`fchown → (1,2)`；`printf/fprintf/vfprintf/syslog` 保持固定格式串下标且 `pattern="call"`。
- 唯一真值来源是 `danger_arg_indices`；`kind` / `pattern` 只作分类标签。测试通过 `dataclasses.fields(Sink)` 断言单值字段已不存在、派生值等于元组首项。

```
> python -m pytest tests/unit/test_sink_catalog.py tests/unit/test_sink_catalog_tiers.py tests/unit/test_hypothesis_generator.py -q --basetemp=C:\Users\17875\AppData\Local\Temp\va_aud15_d6
.........................                                                [100%]
25 passed in 0.74s

> python -m pytest tests/unit/test_coverage_profile.py tests/unit/test_call_site.py tests/unit/test_r8_localized_candidates.py tests/unit/test_r8_mainline_wiring.py tests/unit/test_stage_c_closed_loop.py tests/research/test_callsite_registry.py tests/research/test_reachability_wiring.py -q --basetemp=C:\Users\17875\AppData\Local\Temp\va_aud15_d6reg
.......................................................................  [100%]
71 passed in 10.36s
```

## T3 摘要核心（`src/vulnagent/research/taint.py`）

- DTO：`TaintSource / SinkRef / TaintStep / TaintPath / FunctionSummary / TaintSummary`，`scope` 固定 `bounded_static_cross_procedure`。
- `TaintCaps` 七项可注入上限（T3 只进 `taint_digest`，不启用失败关闭）。
- 数据来源仅 `index.source_facts`；按 `qualified_function` 分组，`parameter.parameter_position` 建立形参表。
- 直接摘要：call fact 的 callee 基名（去 `::`/`.`、casefold）命中 `SINK_BY_NAME`，按 `danger_arg_indices` 取实参标识符；命中形参即写 `param_to_sinks`。`memcpy` arg1 归 `read`，其余按 `Sink.tier`。`pattern="varargs"` 从首项展开到实参尾部（`scanf/sscanf/exec*`）。
- `param_to_return`：`return.expression_identifiers ∩ 形参` → `(position,"value")`。
- 调用点身份：只按 `(file,line,callee 基名,enclosing_function)` 匹配 `index.call_sites`，匹配不到就不记录，绝不臆造 callsite id。
- `taint_digest`：`index_digest + caps + sorted(qualified_function,file,file_hash) + sorted(name,tier)` 的 sha256。
- 失败模式：`parser != tree_sitter` 或 facts 为空 ⇒ `status="unavailable"`、`reason="native_ast_facts_unavailable"`；任一函数缺 `file_hash` ⇒ `FunctionSummary.completeness="partial"`、`reason="function_identity_missing"`。
- 刻意未做（留给 T4/T5）：跨函数实参代入、路径与 `paths_by_callsite`、预算失败关闭、索引期调用、候选/Evidence。

```
> python -m pytest tests/research/test_taint_summary_core.py -q --basetemp=C:\Users\17875\AppData\Local\Temp\va_aud15_t3b
.........                                                                [100%]
9 passed in 0.40s

> python -m pytest tests/research/test_program_index.py tests/research/test_reachability_wiring.py tests/architecture/test_no_reachability_candidate_rejection.py tests/contracts -q --basetemp=C:\Users\17875\AppData\Local\Temp\va_aud15_t3reg
.................................................................        [100%]
65 passed in 9.71s
```

## T4 跨过程回代与预算（`src/vulnagent/research/taint.py`）

实现位置（当前行号）：

- SCC 缩点：`_components`（L336-391，Tarjan；被调者组件先于调用者弹出）。
- 可达性剪枝：`_reachable_names`（L767-788）复用既有 `reachable_function_names`；先把 `call_graph` 投影到名字级（键为文件限定名、值为裸名，投影只是加宽，不会漏掉真实可达函数）。
- 名字级调用图重绑定：`_normalized_call_graph`（L729-765），仅保留 analyzed 子集内、基名唯一的边；歧义/外部边直接丢弃，不猜。
- 入口身份连接：`_entry_functions`（L704-727），精确 qualified 优先，其次基名唯一；多义不解析。
- 摘要回代：`_substitute`（L410-476），按 `_components` 顺序先被调者后调用者；`param_to_sinks/param_to_return` 回代到调用者形参；`max_steps_per_function`（L448）、`max_summary_depth`（L456）在此抛出。
- 前向路径：`_Tracer`（L502-688）。`_walk`（L538-630）逐 fact：assignment 传播（`assign` 步）、sink 调用按 `danger_arg_indices` 命中发射、非 sink 调用绑定被调形参并递归（`call_arg` 步）；`visited` 防环；`max_path_len`（L617）、`max_global_flows`（L640）、`max_paths_per_source`（L686）各自抛 `_BudgetExceeded(<counter>)`。
- 全局流：`_tainted_arg`（L632-643）把全局名当低信任命中并计数；`_emit`（L645-688）在跨界点插入 `global` 步，`confidence="low"`。
- read 延后：`build_taint_summary`（L790-）在 L957-962 先收集 write/exec/leak，再按剩余 `max_total_paths` 补 read；read 不参与 write 判定。
- 失败关闭：`build_taint_summary` 捕获 `_BudgetExceeded` 后返回 `status="budget_exhausted"`、`reason="taint_budget_exhausted:<counter>"`、`truncated=True`，并把 `paths_by_callsite` 全部标 `budget_exhausted`；不会退化为 `no_path`/空成功。

真实解析暴露并已修复的两处集成问题（均在 `taint.py` 内处理，未动 `program_index.py`）：

- `qualified_function` 是 `lib.parse`（文件前缀），而 `ProgramMap.call_graph` 的值是裸名：可达性与 SCC 不能直接拿两种名字做集合运算，改为上述“名字级投影 + 基名唯一重绑定”。
- 形参指针形状在 `declarator`（`*out`），`type` 只有 `uint8_t`：`_source_of`（L690-702）同时看 `type` 与 `declarator`，否则 `const uint8_t *data` 会被误判为 length。

三层样例实际输出（`entry -> parse -> copy -> memcpy`）：

```
PATH tier=write sink=memcpy@lib.copy:6 len=3 conf=medium control=unknown src=entry_param_buffer:lib.entry:out
  STEP call_arg lib.entry L25 'parse(out, in, n, 0)' via_global= False
  STEP call_arg lib.parse L12 'copy(out, in + off, n)' via_global= False
  STEP call_arg lib.copy L6 'memcpy(dst, src, n)' via_global= False
PATH tier=read sink=memcpy@lib.copy:6 len=3 conf=medium control=unknown src=entry_param_buffer:lib.entry:in
  STEP call_arg lib.entry L25 'parse(out, in, n, 0)' via_global= False
  STEP call_arg lib.parse L12 'copy(out, in + off, n)' via_global= False
  STEP call_arg lib.copy L6 'memcpy(dst, src, n)' via_global= False
PATH tier=read sink=memcpy@lib.store_global:21 len=2 conf=low control=unknown src=entry_param_length:lib.entry:n
  STEP call_arg lib.entry L28 'store_global(n)' via_global= False
  STEP global lib.store_global L21 'memcpy(g_buf, g_cur, n)' via_global= True
  STEP call_arg lib.store_global L21 'memcpy(g_buf, g_cur, n)' via_global= True
COUNTERS {'functions_analyzed': 7, 'steps': 5, 'paths': 3, 'global_flows': 1}
BY_CS {'cs-2fa8f1944176': 'path_found', 'cs-a113c9c60ac7': 'path_found'}
```

负向“可达但无流”实际返回：

```
STATUS no_path REASON '' TRUNCATED False PATHS ()
COUNTERS {'functions_analyzed': 2, 'steps': 2, 'paths': 0, 'global_flows': 0}
BY_CS {'cs-c0b730024234': 'no_path'}
SUMMARY lib.sink_only direct_sinks ('cs-c0b730024234',) complete complete
```

即：函数可达、sink 仍在假设面，但确实无数据流 → `no_path`（不误报 write）。

预算用例（`tests/research/test_taint_budget.py::TestCapsFailClosed`，参数化七项）：

| caps 字段 | 强制值 | 断言 counter |
|---|---|---|
| `max_functions` | 1 | `taint_budget_exhausted:max_functions` |
| `max_steps_per_function` | 0 | `taint_budget_exhausted:max_steps_per_function` |
| `max_summary_depth` | 0 | `taint_budget_exhausted:max_summary_depth` |
| `max_paths_per_source` | 1 | `taint_budget_exhausted:max_paths_per_source` |
| `max_total_paths` | 1 | `taint_budget_exhausted:max_total_paths` |
| `max_path_len` | 1 | `taint_budget_exhausted:max_path_len` |
| `max_global_flows` | 0 | `taint_budget_exhausted:max_global_flows` |

核心断言原文：

```python
assert summary.status == "budget_exhausted"
assert summary.reason == f"{REASON_BUDGET_PREFIX}{field}"
assert summary.truncated is True
assert summary.caps[field] == value
assert summary.status != "no_path"
assert summary.reason != ""
assert "no_path" not in summary.paths_by_callsite.values()
```

```
> python -m pytest tests/research/test_taint_propagation.py tests/research/test_taint_budget.py -q -p no:cacheprovider --basetemp=C:\Users\17875\AppData\Local\Temp\pytest-t4-a
...............                                                          [100%]
15 passed, 1 warning in 0.69s

> python -m pytest tests/research/test_taint_summary_core.py tests/unit/test_sink_catalog_tiers.py tests/unit/test_sink_catalog.py tests/unit/test_hypothesis_generator.py -q -p no:cacheprovider --basetemp=C:\Users\17875\AppData\Local\Temp\pytest-t4-b
..................................                                       [100%]
34 passed, 1 warning in 0.72s

> python -m pytest tests/research -q -p no:cacheprovider --basetemp=C:\Users\17875\AppData\Local\Temp\pytest-t4-c
505 passed, 1 warning in 26.33s
```

执行前 `Get-Process` 检查：无 pytest 进程在跑（仅定向 + `tests/research`，未动 Docker/网络/依赖）。

## T5 索引期接线（`program_index.py`）

接线位置与上下文：

- `ProgramIndex` 仅追加只读字段 `taint: TaintSummary | None = None`（L1238-1244），默认 `None`，所有既有构造点不受影响。
- `ensure_taint`（L2869-2901）：缓存锚为 `taint_digest`（与 `taint_digest_for(index, caps)` 相等才复用）；不相等则用 `build_taint_summary` 重算；清空后重算只能 `unavailable`，不返回旧值、不猜。
- `index_from_ingest_and_map` 新增仅关键字可选参数 `taint_caps: TaintCaps | None = None`（L2911）；接线调用在 L3014-3032，位于 `reachability` 组装之后、`if program_map is None or not index.source_facts: return index`（L3034）之前，更在最终 `replace(..., source_facts=())`（L3070）之前。
- 内存边界不变：`source_facts` 仍在同一位置清空；只是“先算投影、后释放事实”。`taint` 存 DTO 与路径摘要，不持有原始 facts。

测试 `tests/research/test_taint_index_wiring.py`（6 条）：

1. `test_production_index_is_not_unavailable`：生产入口直接构建索引，断言 `index.taint.status == "path_found"`、有 write 路径、`source_facts == ()`。**护栏意图写在测试注释里**：如果把 `build_taint_summary` 挪到最终 `source_facts=()` 之后，本测试会因 `unavailable` 变红；没有真的挪动生产代码。
2. `test_late_build_after_release_is_unavailable`：对已释放 facts 的索引直接补算，复现“挪错位置”的红灯形态（`unavailable` + `native_ast_facts_unavailable`），不依赖改生产代码。
3. `test_budget_hit_still_produces_a_usable_index`：`taint_caps=TaintCaps(max_functions=1)` 时索引照常成功（`call_sites`/`reachability` 非空、facts 已释放），`taint.status == "budget_exhausted"`、`reason == "taint_budget_exhausted:max_functions"`、`truncated is True`。
4. `test_matching_digest_reuses_the_cached_summary`：`ensure_taint(index) is index`。
5. `test_stale_identity_after_facts_released_fails_closed`：改变 snapshot 身份后缓存失效，重算为 `unavailable`，旧索引仍保持 `path_found`（不复用旧值）。

```
> python -m pytest tests/research/test_taint_index_wiring.py tests/research/test_taint_propagation.py tests/research/test_taint_budget.py tests/research/test_taint_summary_core.py -q -p no:cacheprovider --basetemp=C:\Users\17875\AppData\Local\Temp\pytest-t5-a
.............................                                            [100%]
29 passed, 1 warning in 1.22s

> python -m pytest tests/research tests/architecture tests/contracts -q -p no:cacheprovider --basetemp=C:\Users\17875\AppData\Local\Temp\pytest-t5-b
........................................................................ [ 12%]
... (略) ...
599 passed, 1 warning in 29.98s
```

索引耗时对照（同一份合成源码、同一 `ProgramMap`、排除解析时间；`time.perf_counter` 单次 `index_from_ingest_and_map`，各 7 次交错采样取中位数；“before”用 mock 把 `build_taint_summary` 替换为 `None` 模拟未接线）：

| 规模 | before | after | 差值 |
|---|---|---|---|
| 5 文件 × 30 函数（155 符号 / 2110 facts / 300 边） | 86.76 ms | 94.51 ms | +7.75 ms（+8.9%） |
| 20 文件 × 40 函数（820 符号 / 11240 facts / 1600 边） | 2391.98 ms | 2512.83 ms | +120.86 ms（+5.1%） |

结论：增量随规模摊薄（+5% 量级），未加惰性开关，等待指令决定是否需要。

## T6 假设层契约（`hypothesis.py` + `hypothesis_generator.py`）

改动位置（当前行号）与验收对应：

| 文件:行号 | 改动 | tasks.md T6 验收 |
|---|---|---|
| `research/hypothesis.py:25-32` | `TAINT_STATUSES` / `TAINT_CONFIDENCES` / `SINK_TIERS` 三个固定词表，与 `CANDIDATE/VERIFYING/CONFIRMED/REJECTED/UNCERTAIN` 故意不相交 | §3.2 词表；只产候选 |
| `research/hypothesis.py:72-84` | 7 个新字段：`taint_status` / `taint_path` / `source_kind` / `sink_tier` / `sink_subtype` / `taint_confidence` / `taint_reason`，各有安全默认值 | “七个字段（默认值）” |
| `research/hypothesis.py:86-124` | `__post_init__`：状态/置信度/档位校验；`path_found` 必须带非空路径；非 `path_found` 必须空路径；`budget_exhausted` 必须带 `taint_budget_exhausted:` 前缀原因 | 失败关闭；no_path ≠ budget |
| `research/hypothesis.py:147-153` | `from_dict` 读取 7 字段，缺省为 `unknown`/空 | “兼容旧记录” |
| `research/hypothesis_generator.py:176-179` | `_TIER_PRIORITY = {"write":0,"exec":1,"leak":2,"read":3}` + `_tier_rank` | “排序升级为 tier 优先” |
| `research/hypothesis_generator.py:182-249` | `_taint_annotation`：按 callsite 投影状态；`budget_exhausted`/`unavailable` 保留原始 `reason`；`paths_by_callsite` 未分类时继承 summary 级失败状态（见下）；`path_found` 选 tier 最优路径，无 DTO 路径则失败关闭为 `unknown` | “把 status/path/... 写入假设” |
| `research/hypothesis_generator.py:617-645` | 签名新增 `taint: TaintSummary \| None = None`，默认取 `program_index.taint`；docstring 写明只做注释 | “接收 taint” |
| `research/hypothesis_generator.py:673-677` | 每条 callsite 先算 annotation，`ranked` 改为 `(tier_rank, old_rank, annotation, ref)`，排序 `(tier, old_rank, file, line)`；**不过滤** | “排序 tier 优先，不得过滤” |
| `research/hypothesis_generator.py:736-745` | `Hypothesis(...)` 写入 7 字段（状态原样复制） | “写入假设” |
| `research/hypothesis_generator.py:766-777` | `evidence_refs["taint"]` 保留 `taint_status`/`path_id`/`source_kind`/`sink_tier`/`confidence`，并额外保留 `reason`（用户要求的原始 reason） | “evidence_refs[\"taint\"]” |

### “只产候选、不产结论”的证据

- 词表层：`TAINT_STATUSES` 与裁决词表 `{confirmed,rejected,uncertain,candidate,verified}` 不相交；把裁决词传给 `Hypothesis(taint_status=...)` 抛 `HypothesisError`（参数化 5 个裁决词）。
- 结构层：`dataclasses.fields(Hypothesis)` 与 `fields(PreExecutionHypothesisSet)` 都没有 `status/verdict/confirmed/rejected/uncertain`；`to_dict()` 也没有这些键；`to_dict()` 无 `type_origin` / `harness_validity`。
- 行为层：`reachability_status` 仍只能是 `reachable|unknown`，污点路径不覆盖可达性门禁；生成器只写 annotation，不按 status 过滤（有/无 taint 两次构建的 `callsite_id` 序列完全一致）。
- 测试断言原文（`tests/unit/test_hypothesis_taint_fields.py::TestOnlyCandidates`）：

```python
names = {field.name for field in fields(Hypothesis)}
assert not names & {"status", "verdict", "confirmed", "rejected", "uncertain"}
assert not {field.name for field in fields(PreExecutionHypothesisSet)} & {
    "status", "verdict", "confirmed", "rejected", "uncertain",
}
payload = result.hypotheses[0].to_dict()
assert not {key.casefold() for key in payload} & _VERDICTS
assert "type_origin" not in payload
assert "harness_validity" not in payload
assert result.hypotheses[0].reachability_status in {"reachable", "unknown"}
```

### `no_path` vs `budget_exhausted` 的逐消费点处理

| 消费点 | 处理方式 |
|---|---|
| `_taint_annotation`（`hypothesis_generator.py:210-225`） | `paths_by_callsite.get(sid)` 为空时，若 summary 级状态是 `budget_exhausted`/`unavailable` 则继承该状态；`reason` 原样写入 `taint_reason`。`no_path` 分支保持 `reason=""`。不把任一状态映射成“无候选”。 |
| tier 排序（`hypothesis_generator.py:673-677`） | 只用 `sink_tier` 参与排序键，**从不读 `taint_status`**；状态不改变假设数量或去留。 |
| `Hypothesis` 构造（`:736-745`） | 状态原样复制；`budget_exhausted` 若丢 reason 会被 `__post_init__` 拒绝。 |
| `Hypothesis.to_dict` / `from_dict`（`hypothesis.py:126-153`） | 7 字段全量序列化/反序列化；旧 JSON 默认 `unknown`，不会被误读为 `no_path`。 |
| `evidence_refs["taint"]`（`:766-777`） | 同时保留 `taint_status` 与 `reason`；报告层可据此区分“已解析范围无流”与“预算截断”。 |
| 生产调用方 `automation/discovery.py:5079-5081` | 未显式传 `taint`，经默认值消费 `program_index.taint`；不新增第二套状态，也不改变既有调用签名。 |
| 下游（T7/T8 之前） | 目前无其他 `taint_status` 消费者；`grep` 只命中本批新增行。 |

### 红灯（先红后绿）

1. 实现前的两份红灯（已在前序上下文捕获）：
   - `tests/unit/test_hypothesis_taint_fields.py` → `ImportError: cannot import name 'TAINT_STATUSES'`（`hypothesis.py` 尚无词表）。
   - `tests/research/test_reachability_wiring.py` 新增用例 → `AttributeError: 'Hypothesis' object has no attribute 'taint_status'`。
2. 本回合真实逻辑红灯（预算消费点）：
   - `TaintCaps(max_functions=1)` 时索引期 `build_taint_summary` 在 `max_functions` 早退（`taint.py:872-881`），没有填 `paths_by_callsite`；生成器原先默认 `unknown`，测试得到：
   ```text
   E       AssertionError: assert ['path_found'...h', 'unknown'] == ['path_found'...et_exhausted']
   E         At index 2 diff: 'unknown' != 'budget_exhausted'
   ```
   - 修复即上表 `_taint_annotation` 的 summary 级继承：未分类 callsite 继承 `budget_exhausted` + 原始 `reason`，不伪装成 `no_path`。
3. 一处新增断言在转绿前自我修正：最初把 tier 方向写成 `exec` 先于 `write`，与 `SINK_TIER_ORDER`（`write > exec > leak > read`）冲突；已改为 `["strcpy","system"]` / `["write","exec"]`，仍是精确顺序断言（收紧，未放宽）。

### 定向验证原文

```
> python -m pytest tests/unit/test_hypothesis_taint_fields.py tests/unit/test_hypothesis_generator.py tests/research/test_reachability_wiring.py -q -p no:cacheprovider --basetemp=%TEMP%\va-t6c
.........................                                                [100%]
25 passed, 1 warning in 1.19s

> python -m pytest tests/unit/test_stage_c_closed_loop.py tests/unit/test_increment2_feedback_budget.py tests/research/test_program_index.py -q -p no:cacheprovider --basetemp=%TEMP%\va-t6reg
..........................................................               [100%]
58 passed, 1 warning in 9.74s
```

执行前 `Get-Process`：无 python/pytest 进程。未跑 Docker、未装依赖、未做 git 写操作。

## T7 主链 stage 与 Evidence

`discovery.py` diff：`+122 / -1`，共 4 个 hunk（唯一非纯新增是 import 行：`ensure_reachability` → `ensure_reachability, ensure_taint`，并新增 `SINK_TIER_ORDER`、`TaintSummary` 两行 import；其余均为新增块）。

| 文件:行号 | 改动 | T7 验收 |
|---|---|---|
| `automation/discovery.py:976-979` | 必要的 import：`ensure_taint`、`SINK_TIER_ORDER`、`TaintSummary` | 接线前提 |
| `automation/discovery.py:1310-1355` | `_record_taint_stage(summary, *, workspace, record)`：写 `workspace/taint_summary.json` 并 `record("taint", data, path)`；`status`/`reason` 原样复制 | 与 `_record_reachability_stage` 同构 |
| `automation/discovery.py:1358-1406` | `_normalized_source_path` + `_taint_context_for_location`：按 sink callsite 的 `file:line` 关联；tier 优先取最优路径；`budget_exhausted`/`unknown` 不产 context | 候选 `taint_context` 仅按 callsite 关联 |
| `automation/discovery.py:5171-5187` | `ensure_taint` 紧接 `ensure_reachability`；`stages["taint"] = taint_stage` | 阶段顺序：taint 在假设之前 |
| `automation/discovery.py:5183-5195` | 既有 Stage C1 假设构建（未改） | taint 记录先于 `build_pre_execution_hypothesis_set` |
| `automation/discovery.py:15854-15860` | 候选 `candidate_metadata["taint_context"]` 仅当 `_taint_context_for_location` 返回非 None | 不伪造关联 |
| `tests/research/test_taint_stage_wiring.py` | 5 条测试：stage 键集合、字节重算、双向 digest、budget/no_path 独立、顺序护栏、候选关联 | T7 验收全项 |

阶段顺序证明（源码序）：`ensure_reachability`(5164) → `ensure_taint`(5181) → `stages["taint"]`(5187) → `build_pre_execution_hypothesis_set`(5195)。

stage 键集合固定为：`{status, reason, truncated, path_count, tier_counts, index_digest, taint_digest}`；文件额外含 `scope/counters/caps/paths_by_callsite`。样例（预算命中）：

```json
{
  "caps": {"max_functions": 1, "...": "..."},
  "counters": {"functions_analyzed": 0, "global_flows": 0, "paths": 0, "steps": 0},
  "index_digest": "4c917a8c0391eca10d067bb4441bfd5a0dca10be705ea81c5e27e8d4c2d53b38",
  "path_count": 0,
  "paths_by_callsite": {},
  "reason": "taint_budget_exhausted:max_functions",
  "scope": "bounded_static_cross_procedure",
  "status": "budget_exhausted",
  "taint_digest": "6b71ffc3271018bd438dbab3bb63b48ae7c98fee2e169974f688f684f761d590",
  "tier_counts": {},
  "truncated": true
}
```

`no_path` 样例同为 `path_count=0`，但 `status="no_path"`、`reason=""`、`truncated=false`：两者在文件与 stage 中保持可区分。

关键断言原文：

```python
assert hashlib.sha256(path.read_bytes()).hexdigest() == evidence.data["artifact_sha256"]
assert stage["index_digest"] == index_digest(index) == summary.index_digest
assert stage["taint_digest"] == summary.taint_digest == taint_digest_for(index)
assert stage["status"] == "budget_exhausted" == on_disk["status"]
assert stage["reason"] == summary.reason == on_disk["reason"]
assert stage["status"] != "no_path"
assert _taint_context_for_location(summary, file=sink.file, line=sink.line) is not None
assert _taint_context_for_location(summary, file=sink.file, line=sink.line + 1) is None
```

先红后绿：接线前 `ImportError: cannot import name '_record_taint_stage' from 'vulnagent.automation.discovery'`；接线后一次 `FileExistsError`（测试自身 `workspace.mkdir()` 与 `_index` 已建目录冲突，改 `exist_ok=True`），再出现真实逻辑红灯 `AssertionError: '3adddbc77bdd3b1c' != 'c4709c3d0f44b2c0'`（context 未按 tier 选写路径），按 `SINK_TIER_ORDER` 修好后 5 passed。

未写 `task.metadata` 新键；`sink_catalog.py` 未改动。

## T8 报告层独立投影

`report/generator.py` diff：`+49 / -0`，2 个 hunk，**0 删除行**（第二个 hunk 只增加 `_build_taint_reachability_block`，`_build_sink_reachability_block` 一行未改）。

| 文件:行号 | 改动 | T8 验收 |
|---|---|---|
| `report/generator.py:1961-2003` | 新增 `_build_taint_reachability_block`；只读 `stage="taint"` 的 `status/reason/tier_counts/path_count/truncated/index_digest/taint_digest` | 同构、只消费冻结事实 |
| `report/generator.py:300-303` | `content["taint_reachability"]` 独立键（不并入 `sink_reachability`） | 缺失态显式 `unavailable` |
| `tests/report/test_taint_reachability_block.py` | 5 条：两态、字段、budget/no_path、verdict 不变、`sink_reachability` 逐字段不变 | A14 |

语义不折叠样例（`json.dumps(content)` 片段）：

```json
// no_path
"taint_reachability": {"status": "no_path", "reason": "",
  "truncated": false, "path_count": 0, "tier_counts": {},
  "index_digest": "idx-1", "taint_digest": "td-1"}

// budget_exhausted
"taint_reachability": {"status": "budget_exhausted",
  "reason": "taint_budget_exhausted:max_functions",
  "truncated": true, "path_count": 0, "tier_counts": {},
  "index_digest": "idx-1", "taint_digest": "td-1"}
```

关键断言原文：

```python
assert content["taint_reachability"] == {
    "status": "unavailable",
    "reason": "no taint evidence in shared context",
}
assert budget_block["reason"] == "taint_budget_exhausted:max_functions"
assert "taint_budget_exhausted:max_functions" in budget_text
assert "taint_budget_exhausted" not in no_path_text
assert budget_block["status"] != no_path_block["status"]
assert with_taint.content["findings"] == baseline.content["findings"]
assert with_taint.content["summary"]["findings_by_status"] == \
    baseline.content["summary"]["findings_by_status"]
assert with_taint.content["summary"]["findings_by_status"]["confirmed"] == 1
assert _build_sink_reachability_block([_reachability_ev()]) == expected  # 8 键全量
assert _build_sink_reachability_block(
    [_reachability_ev(), _taint_ev("path_found", path_count=1)]
) == expected
```

`_build_sink_reachability_block` 未变的证明：`git diff --numstat` 为 `49 0`（0 删除），且 `git diff` 两 hunk 均无 `^-` 行；测试用 8 键完整字面量断言其输出，并断言加入 taint stage 后输出仍相同。

先红后绿：实现前 `ImportError: cannot import name '_build_taint_reachability_block' from 'vulnagent.report.generator'`；实现后 5 passed。

回归：`tests/report tests/architecture` → `109 passed, 1 failed, 1 skipped`。唯一失败是既有的可选依赖缺口（`reportlab` 未安装，`src/vulnagent/report/pdf.py:175` 抛 `RuntimeError: PDF export requires ...`），与本回合改动无关；1 skipped 为既有用例。定向测试文件内 skip = 0。

## T9 负向验收（纯测试）

`tests/research/test_taint_negative_acceptance.py`，无生产代码改动：

- N1 `test_n1_fixed_args_yield_no_path_but_keep_the_hypothesis`：`memcpy(buf,"fixed",4)` ⇒ `paths_by_callsite[sid]=="no_path"`；该 callsite 不在任何 path 的 `sink.callsite_id` 中；假设仍保留 1 条，`taint_status=="no_path"`、`taint_path==()`、`taint_reason==""`、`reachability_status=="reachable"`、`target_sink=="memcpy"`。失败判据（注释）：`path_found`/`unknown` 或假设被移除。
- N2 `test_n2_parameter_flow_yields_path_found`：改形参后 `summary.status=="path_found"`、`paths_by_callsite[sid]=="path_found"`、假设 `taint_status=="path_found"` 且 `taint_path` 非空、`source_kind` 非空、`sink_tier=="write"`。失败判据：仍 `no_path`。
- N3 `test_n3_taint_status_never_filters_leads`：具名豁免表 `_TAINT_STATUS_FILTER_EXEMPT == {}`；AST 扫描 `taint.py`，`Name/Attribute/Constant` 三种形态的 `taint_status` 出现次数为 0 ⇒ 不可能参与 `continue/break/filter/discard`。
- N4 `test_n4_total_path_budget_is_budget_exhausted_not_no_path`：两个 sink 产生 2 条 write 路径，`TaintCaps(max_total_paths=1)` ⇒ `summary.status=="budget_exhausted"`、`reason=="taint_budget_exhausted:max_total_paths"`、`truncated is True`；`sink_a` 的 callsite 为 `budget_exhausted` 且 `!= "no_path"`；假设 `taint_status=="budget_exhausted"`、`taint_reason` 与 summary 一致、`taint_path==()`。

“假设仍保留”的证明字段：`[h for h in result.hypotheses if h.callsite_id == sid]` 长度必须为 1；该假设的 `taint_status`/`taint_path`/`reachability_status` 如上，且 `Hypothesis` 构造未被跳过（`target_sink=="memcpy"`）。

红灯说明：T9 是纯测试验收关，没有新增生产改动，因此不存在“先实现后转绿”的红灯；若人为构造红灯需临时改 `taint.py`，违反本回合“不碰生产代码”边界，故未构造。断言均为精确值（同时断言 `!= "no_path"` / `!= path_found` 的反面），非空断言。

tier 排序断言确认：只落在 `tests/unit/test_hypothesis_taint_fields.py::TestTierPriorityRanking`（`["strcpy","system"]` / `["write","exec"]`）；既有 `tests/unit/test_hypothesis_generator.py` 无 tier 断言，且其既有顺序用例全是 write tier（`free/strcpy/sprintf/memcpy`），tier 优先不会改变结果，因此旧文件无需改动、也确未改动。

## T8 剩余：门禁只读标注（行为零变化）

源码 diff：`52 insertions(+) / 0 deletions`（`harness_validity.py` +40、`discovery.py` +12），无既有行被改。

| 文件:行号 | 改动 | 说明 |
|---|---|---|
| `automation/harness_validity.py:237-270` | 新增 `gate_annotations(validity, *, smoke="")`：读复用 `normalize_harness_validity`，返回 `{"blocked_by_type_origin", "harness_validated"}` | 只读投影；未改既有三态常量/`HarnessValidity`/`normalize_harness_validity` |
| `automation/discovery.py:873` | import 块增加 `gate_annotations` | 唯一非新增行（import 增一项） |
| `automation/discovery.py:15262-15275` | `gate_annotation = gate_annotations(harness_validity, smoke=smoke_state)`，并写入 `harness-rejected-{index}` record 的 `gate_annotations` | 判定分支顺序、条件、`attribution` 完全未改 |
| `automation/discovery.py:15290-15294` | `harness-reach-unproven-{index}` record 增加 `gate_annotations` | 同上 |
| `automation/discovery.py:15311` | `candidate_metadata["gate_annotations"] = gate_annotation` | 新增 metadata 键，非顶层字段 |

“行为零变化”的双向断言（`tests/research/test_taint_gate_no_override.py`，3 passed）：

```python
raw = _raw_record(validity, smoke)
annotations = gate_annotations(validity, smoke=smoke)
merged = {**raw, **annotations}
assert normalize_harness_validity(merged) == normalize_harness_validity(raw)
before = _discovery_decision(_validity_from_record(raw), ...)
after = _discovery_decision(_validity_from_record(merged), ...)
assert after == before
assert after == [("keep","target_fault"), ("drop","harness_invalid"), ...]
```

- 七组证据：valid / confused / type_origin_undetermined / input_reach_undetermined / input_reach_not_proven / smoke_crash_on_seed / harness_owned_diags。
- 第三条 AST 断言：`discovery.py` 的任意 `if`/`while`/推导式筛选条件中不出现 `blocked_by_type_origin` / `harness_validated` / `gate_annotations`。
- 值断言：`blocked_by_type_origin == (type_origin == "confused")`；`harness_validated == (normalize_harness_validity(raw).state == "valid")`；键集合恰为两项。

## T10 收口审计（架构守卫）

`tests/architecture/test_taint_is_annotation_only.py`（6 条，全绿）：

1. `test_taint_status_never_drives_a_drop_decision`：AST 扫描全 `src/vulnagent`，`If/While` 测试引用 `taint_status`（Name/Attribute/Constant 三种形态）且 body 含 `continue/break/return None|False|[]|{}`/`del`/`discard/remove/pop/filter/exclude` ⇒ 违规；`_TAINT_STATUS_EXEMPT == {}` 单独断言。
2. `test_taint_status_occurrences_are_annotation_sites_only`：实际出现文件 = `{research/hypothesis.py, research/hypothesis_generator.py, automation/discovery.py}`，必须 ⊆ allowlist 且包含必需集合。`report/generator.py` 不在其中：它投影 stage 的 `status`，不拼 `taint_status`。
3. `test_confirmation_and_runtime_layers_never_read_taint_status`：`verification/`、`agent_runtime/` 文本中零出现。
4. `test_sink_catalog_owns_the_only_dangerous_name_lists`：`research/` 模块级 `DANGEROUS_SINKS`/`SINK_BY_NAME` 只在 `sink_catalog.py`，`DANGEROUS` 只在 `hypothesis_generator.py`；`SINK_BY_NAME` 是 `DictComp` 且引用 `DANGEROUS_SINKS`；`DANGEROUS` 的 AST 含 `DANGEROUS_SINKS` Name。
5. `test_no_unregistered_literal_dangerous_list_in_research`：所有“≥3 个 catalog 名字面集合”必须精确等于具名 registry（`hypothesis_generator.DANGEROUS`、`crash_cluster.DEFAULT_COMMON_FRAMES`、`localized_candidates._CWE_FOR_CALLEE`、`root_cause.DANGEROUS_CALLS`、`variant_query.VULN_FAMILIES`），每条含 `role/reason/not_a_second_authority`；新增/过期均失败。
6. `test_detector_catches_taint_filter_and_allows_annotation`：检测器自检——`if h.taint_status ...: continue`、`row["taint_status"] ...: continue`、推导式筛选均被抓；`sort(key=lambda h: h.taint_status == ...)` 不误报。

三份实现职责边界（写入 checklist G）：

- `analyzers/source/taint_tracker.py`：名字级 legacy 占位，唯一消费者是 `tests/unit/test_taint_tracker.py`，不接主链（D-3）。
- `analyzers/source/audit/auditor.py`：Python 专用跨过程摘要，保留既有实现，未迁移/未复制。
- `research/taint.py`：C/C++ 唯一跨过程实现，消费 `ProgramIndex.source_facts`。

验证原文（`tests/architecture tests/research tests/contracts`）：`618 passed, 1 warning in 144.48s`。定向：`9 passed`；`tests/unit/test_harness_validity.py`：`30 passed`。

## 红灯清单

- 无测试红灯。
- ~~`danger_arg_index` 单值表示不足~~：D-6 已裁定为 `danger_arg_indices` 元组，权威字段落盘。
- ~~T3 观察（非红灯，仍是 T5 前提）~~：`build_taint_summary` 在索引构造完成后拿不到 facts；T5 已把调用点放在清空前（`program_index.py:3014-3032`），并由接线护栏测试覆盖。
- T4 观察（非红灯）：`ProgramMap.call_graph` 键为文件限定名、值为裸名；T4 已在 `taint.py` 内做名字级投影与基名唯一重绑定，若将来统一为 qualified 名需再复核，不改契约。
- T6 观察（非红灯，待 T7/T8 复核）：`build_taint_summary` 在 `max_functions` 超限时早退（`taint.py:872-881`），不填 `paths_by_callsite`。T6 在消费侧由 summary 级状态继承（`hypothesis_generator.py:210-219`）保证不降级为 `no_path`；T7 的 stage 直接落盘 summary 级 `status`/`reason`，报告层（T8）必须读这两个字段，不能默认成 `no_path`。
- T7 观察（非红灯）：候选 `taint_context` 只按 `file:line` 关联并在同一行上优先 write tier；ASan 顶帧若落在拦截器（无源码行）则不产 context，这是“仅在可关联时补”的预期行为，不是静默降级。
- T8 观察（非红灯）：`tests/report/test_report_export_truth.py::test_pdf_file_is_written_and_structurally_sound` 因本机缺 `reportlab` 失败（环境缺口，非本回合引入）；未安装依赖、未 skip。
- ~~T8 范围说明~~：tasks.md T8 剩余部分（`harness_validity.py` / `discovery.py` 的 `blocked_by_type_origin` / `harness_validated` 注释与 `test_taint_gate_no_override.py`）已在后续回合放行并完成；仅新增只读字段，判定分支未改，源码 diff `52 insertions / 0 deletions`。
- **规格漂移（已修）**：`tasks.md:110` 原引用的 `tests/report/test_sink_reachability_projection.py` 在仓库不存在；已改为实际存在的 `tests/report/test_taint_reachability_block.py` + `tests/report/test_structured_report.py`，避免以后照着跑不存在的文件。

- T10 观察（非红灯）：`research/` 内除 `sink_catalog.py` 外还有 4 处既有模块级字面表命中 ≥3 个 catalog 名（`crash_cluster.DEFAULT_COMMON_FRAMES`、`localized_candidates._CWE_FOR_CALLEE`、`root_cause.DANGEROUS_CALLS`、`variant_query.VULN_FAMILIES`）。它们都是 crash 去重/CWE 标签/根因提示/变体查询等非 lead 面表，已进具名 registry 并写明 `not_a_second_authority`；新增任何字面表仍会失败，lead 面权威仍是 `sink_catalog` → `hypothesis_generator.DANGEROUS`。
- T10 观察（非红灯）：`report/generator.py` 不拼 `taint_status`（它投影 stage 的 `status` 到 `content["taint_reachability"]`），因此不在 `taint_status` allowlist；这与 tasks.md 的表述差异已在 checklist 记录。
- T10 观察（非红灯）：`harness_validity.py` 的 `tests/unit/test_harness_validity.py` 既有三态用例 30 passed；未改既有三态逻辑/常量，仅新增 `gate_annotations` 与 `__all__` 一项。

## 下一步

AUD-15 T1–T12 已完成（A2/A7 已于本回合勾选）。剩余为 checklist 中明确未勾的项，需用户单独授权后才做：

1. A8：`free` 后写 `use_after_free`（需扩展生命周期建模，属新增行为）。
2. A13：50 函数工程计时专项断言（纯测试可补）。
3. D4/D5：`no_entry_points` 与“不在可达集 ⇒ unknown”的专门断言（纯测试可补）。
4. E2/E3：`type_origin=undetermined` 与 `harness_validated=false` 的置信度耦合（会改行为，本轮被明令禁止）。

## T11 索引写子型（`array_index_write`）

改动（`research/` 内，未碰 `agent_runtime/`、`cases/`、`report/`、`automation/`、`sandbox/`、`fuzz/`）：

| 文件:行号 | 改动 |
|---|---|
| `research/sink_catalog.py:__all__` + 常量区 | 新增 `ARRAY_INDEX_WRITE = "array_index_write"` 与 `__all__` 一项；**不进入** `DANGEROUS_SINKS`/`SINK_BY_NAME`（不是第二份危险名单） |
| `research/taint.py:SinkRef` | 新增带默认值字段 `driven_by=""`、`argument_index=None`、`field=""`（解释用，逻辑不依赖） |
| `research/taint.py` 辅助函数 | `_argument_text`（实参原文，截断 120）、`_is_field_access`（仅看 `->`/`.`）、`_store_target`（`write_targets` 中 `kind in {index,field}` 且 `index` 非空）、`_field_write_step_kind` |
| `research/taint.py:_walk` assignment 分支 | RHS 被污染后：步骤按形状记为 `index_write`/`field_write`/`assign`；`_store_target` 命中则 `_emit_store` 产 `write` 层路径 |
| `research/taint.py:_emit_store` | 合成 callsite `store:<file>:<line>:<function>`；`sink_name/subtype=array_index_write`、`cwe=CWE-787`、`driven_by="indexed_store"`、`field=<LHS 文本>` |
| `research/hypothesis.py` | 新增 `store_subtypes: tuple[str, ...] = ()`（无新词表校验），`from_dict` 兼容读取 |
| `research/hypothesis_generator.py:_taint_annotation` | 新增 `function` 参数；`store_subtypes` 取同函数内 store 路径的 subtype 集合；annotation/evidence 增加 `sink_subtype/store_subtypes/driven_by/argument_index/field` |

判定依据原文（形状，不看函数名）：

```python
def _store_target(fact: dict) -> dict | None:
    for target in fact.get("write_targets") or ():
        if not isinstance(target, dict):
            continue
        if target.get("kind") not in {"index", "field"}:
            continue
        if not str(target.get("index") or "").strip():
            continue
        return target
    return None
```

候选可见但仅注释：`Hypothesis.store_subtypes == ("array_index_write",)`；以 `taint=None`/不传注释两次构建，`callsite_id` 序列完全一致（测试断言）。

## T12 字段写 / 长度驱动 `memcpy`

- `_length_driven`：仅 `sink.kind == "memcpy"` 时启用；长度位取 `sink.arg_index`（catalog 为 2），要求 dest 或 length 实参文本含 `->`/`.`（字段访问），且该实参标识符在污染集中；命中则跳过同一次调用的 destination 分支（一次调用只产 1 条写路径）。
- `sink.subtype` 保持 `memcpy_dst`（catalog 未改）；解释字段：`driven_by="length_argument"`、`argument_index=2`、`field="s->len"`。
- 反向：常量长度 `memcpy(buf, "fixed", 4)`、无来源字段 `m.len = 4; memcpy(buf, "fixed", m.len)` 均 `no_path`、`paths == ()`。

端到端正例（`entry → parse → copy → memcpy`，dest/len 均字段）：

```c
void copy(ctx_t *s, const uint8_t *src) {
  memcpy(s->buf, src, s->len);
}
void parse(ctx_t *s, const uint8_t *in, size_t n) {
  s->len = n;
  copy(s, in);
}
void entry(const uint8_t *in, size_t n) {
  ctx_t s;
  parse(&s, in, n);
}
```

断言原文（节选）：

```python
write_paths = [path for path in summary.paths if path.sink.tier == "write"]
assert len(write_paths) == 1
assert path.sink.driven_by == "length_argument"
assert path.sink.argument_index == 2
assert path.sink.field == "s->len"
assert [(step.kind, step.function, step.line) for step in path.steps] == [
    ("call_arg", "lib.entry", 16),
    ("field_write", "lib.parse", 11),
    ("call_arg", "lib.parse", 12),
    ("call_arg", "lib.copy", 8),
]
```

预算失败关闭：`TaintCaps(max_paths_per_source=1)` + 两次索引写 ⇒ `status="budget_exhausted"`、`reason="taint_budget_exhausted:max_paths_per_source"`、`truncated=True`、`paths == ()`（部分结果丢弃），memcpy callsite 为 `budget_exhausted` 且 `!= "no_path"`，假设 `taint_reason` 与 summary 一致。

验证原文：

```
> python -m pytest tests/research/test_taint_store_and_length.py -q -p no:cacheprovider --basetemp=%TEMP%\va-t11-t12c
9 passed, 1 warning in 0.79s

> python -m pytest tests/research tests/architecture tests/contracts tests/unit/test_hypothesis_taint_fields.py -q -p no:cacheprovider --basetemp=%TEMP%\va-t11-t12-final
651 passed, 1 warning in 116.11s

> python -m pytest tests/architecture/test_taint_is_annotation_only.py -q -p no:cacheprovider --basetemp=%TEMP%\va-t11-t12-arch
6 passed, 1 warning in 11.40s
```

T11/T12 观察（非红灯）：`tests/unit tests/report` 另有 18 条与本改动无关的环境失败（sandbox/进程用例、`-p no:cacheprovider` 导致的 workspace guard、缺 `reportlab` 的 PDF 用例），失败清单未出现在本轮新增用例中。

## A8 同函数生命周期：`free(p)` 后写/读 ⇒ `use_after_free`

- `sink_catalog.py` 新增 `USE_AFTER_FREE = "use_after_free"`（仅子型标签，进 `__all__`，不进 `DANGEROUS_SINKS`/`SINK_BY_NAME`，危险名单仍唯一）。
- `taint.py` 的 `_walk` 每次调用持有私有 `pending`：`free(p)`（`Sink.kind == "free"` 且实参已污染）只登记 `(free_callsite_id, free_fact, used_global)`，**不再**发射 `free_operation` 路径；单独 `free` 因此不再产路径。
- 后续同函数 `write_targets` 形状为 `field`/`deref` 且 `base ∈ pending` ⇒ 写 UAF（步骤 `field_write`/`deref`）；赋值 RHS 或调用实参的文本形状可证为 `p->f`/`p.f`/`*p` 且 base 在 `pending` ⇒ 读 UAF（步骤 `field_read`/`deref`）。裸标识符（`x = p`）不算解引用，不产路径。
- 指针变量被重新赋值（`write_targets` kind `name`，base == freed）时清除该 `pending`，避免 `free(p); p = NULL; p->f` 被误判。
- UAF 路径：`tier="write"`、`subtype="use_after_free"`、`cwe="CWE-416"`、`callsite_id` 锚定真实 `free` callsite（假设层可投影到的同一 callsite），`driven_by="use_after_free"`、`field` 为使用点文本；`path_len=len(steps)`。全部经 `_record`，预算命中照常失败关闭。跨函数 UAF 不建模（`pending` 不跨 `_walk` 调用）。

正例（`free(p); p->len = x`，`entry → consume`）：

```c
void consume(ctx_t *p, int x) {
  free(p);
  p->len = x;
}
void entry(ctx_t *p, int x) {
  consume(p, x);
}
```

断言原文（节选）：

```python
assert len(uaf_paths) == 1
assert path.sink.tier == "write"
assert path.sink.cwe == "CWE-416"
assert path.sink.callsite_id == free_ref.stable_callsite_id
assert path.sink.sink_name == "free"
assert path.sink.driven_by == "use_after_free"
assert path.sink.field == "p->len"
assert [(step.kind, step.function, step.line) for step in path.steps] == [
    ("call_arg", "lib.entry", 9),
    ("field_write", "lib.consume", 6),
]
assert summary.status == "path_found"
assert hypothesis.taint_status == "path_found"
assert hypothesis.sink_subtype == "use_after_free"
```

反向：单独 `free(p)`（`release_only`）⇒ `summary.paths == ()`、`status == "no_path"`、该 free callsite 为 `no_path`，且不再出现 `free_operation` 路径。

预算：`TaintCaps(max_paths_per_source=1)` + 两次 `free(p)` 后两次 `p->len = x` ⇒ `status="budget_exhausted"`、`reason="taint_budget_exhausted:max_paths_per_source"`、`truncated=True`、`paths == ()`（部分丢弃），两个 free callsite 均为 `budget_exhausted` 且 `!= "no_path"`。

候选不变：以空注释 `TaintSummary(status="unknown", taint_digest="", index_digest="")` 重建假设集，`(hypothesis_id, callsite_id, cwe, target_sink, reach_chain)` 序列与带 UAF 注释逐项一致（污点只注释，不筛选/判定）。

验证原文：

```
> python -m pytest tests/research/test_taint_lifecycle.py -q -p no:cacheprovider --basetemp=%LOCALAPPDATA%\Temp\pytest-a8-lifecycle
5 passed, 1 warning in 0.48s

> python -m pytest tests/research tests/architecture tests/contracts tests/unit/test_hypothesis_taint_fields.py tests/unit/test_taint_tracker.py -q -p no:cacheprovider --basetemp=%LOCALAPPDATA%\Temp\pytest-a8-final
662 passed, 1 warning in 140.84s (0:02:20)
```

A8 观察（非红灯）：未改 `contracts/`、`discovery.py`、`core/orchestrator.py`；未放宽/skip 任何既有断言（`git diff -U0 -- tests` 删除 assert 行数为 0）。

## E2 `type_origin=undetermined` ⇒ 置信度封顶 `low`

- `harness_validity.py` 新增固定阶梯 `TAINT_CONFIDENCE_ORDER = ("unknown","low","medium","high")` 与 `TAINT_CONFIDENCE_CAP = "low"`；`cap_taint_confidence(confidence, *, type_origin="", harness_validated=True)` 只做 `min`，`unknown` 是地板（封顶不得把它抬成 `low`）。
- 唯一条件：`type_origin == undetermined` ⇒ `min(原值, low)`；`clean`/`confused`/空值逐项不变。函数只返回置信度字符串，不返回状态，不改任何阻断条件。
- 消费者：`automation/discovery.py::_taint_context_for_location` 新增 `type_origin`/`harness_validated` 关键字参数并在 `metadata["taint_context"]["confidence"]` 上封顶；调用点传 `harness_validity.type_origin` 与 `gate_annotation["harness_validated"]`。路径、`taint_status`、`sink_tier`、`sink_subtype` 一律不变。
- 断言原文（节选）：

```python
# min(): 结果排序永不高过输入
assert _ORDER[capped] <= _ORDER[original]
assert cap_taint_confidence("high", type_origin=TYPE_ORIGIN_UNDETERMINED) == "low"
assert cap_taint_confidence("medium", type_origin=TYPE_ORIGIN_UNDETERMINED) == "low"
assert cap_taint_confidence("unknown", type_origin=TYPE_ORIGIN_UNDETERMINED) == "unknown"
# 非 undetermined 不变
for origin in ("", TYPE_ORIGIN_CLEAN, TYPE_ORIGIN_CONFUSED):
    for original in TAINT_CONFIDENCE_ORDER:
        assert cap_taint_confidence(original, type_origin=origin, harness_validated=True) == original
# 只改 confidence
assert capped == {**plain, "confidence": "low"}
assert plain["taint_status"] == "path_found"
assert summary.status == "path_found"
```

- 门禁不变：`gate_annotations(undetermined, smoke=SMOKE_OK)` 仍为 `{"blocked_by_type_origin": False, "harness_validated": False}`，`confused` 仍 `blocked=True`；封顶前后逐项相等。

验证原文：

```
> python -m pytest tests/research/test_taint_confidence_cap.py -q -p no:cacheprovider
4 passed, 1 warning in 1.69s

> python -m pytest tests/research tests/architecture tests/contracts -q -p no:cacheprovider
647 passed, 1 warning in 93.66s (0:01:33)
```

E2 观察（非红灯）：未新增危险名单；`sink_catalog.py` 未改；未放宽/skip 既有断言（删除 assert 行数 0）。

## E3 `harness_validated=false` ⇒ 置信度封顶 `low`

- 在 `cap_taint_confidence` 增加**独立**分支：`if not harness_validated: min(原值, low)`。与 E2 各自单独生效，互不依赖；两者同时缺失也只到 `low`，不会叠加降级。
- 同样只返回置信度字符串；消费者仍是 `_taint_context_for_location` 的 `metadata["taint_context"]["confidence"]`，路径/状态/门禁投影一律不变。
- 断言原文（节选）：

```python
for original in TAINT_CONFIDENCE_ORDER:
    assert _ORDER[capped] <= _ORDER[original]
assert cap_taint_confidence("high", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False) == "low"
assert cap_taint_confidence("unknown", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False) == "unknown"
# 独立性：E2 单独、E3 单独、两者同时都到 low；两者都不存在才保持 high
assert cap_taint_confidence("high", type_origin=TYPE_ORIGIN_UNDETERMINED, harness_validated=True) == "low"
assert cap_taint_confidence("high", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=False) == "low"
assert cap_taint_confidence("high", type_origin=TYPE_ORIGIN_UNDETERMINED, harness_validated=False) == "low"
assert cap_taint_confidence("high", type_origin=TYPE_ORIGIN_CLEAN, harness_validated=True) == "high"
# 只改 confidence，不降级 status
assert capped == {**plain, "confidence": "low"}
assert capped["taint_status"] == "path_found"
assert annotations == {"blocked_by_type_origin": False, "harness_validated": False}
```

验证原文：

```
> python -m pytest tests/research/test_taint_confidence_cap.py -q -p no:cacheprovider
7 passed, 1 warning in 1.51s

> python -m pytest tests/research tests/architecture tests/contracts -q -p no:cacheprovider
650 passed, 1 warning in 89.89s (0:01:29)
```

E3 观察（非红灯）：报告/台账未新增"confidence 低所以不是漏洞"逻辑（仅只读注释字段）；未新增危险名单；未放宽/skip 既有断言（删除 assert 行数 0）。
