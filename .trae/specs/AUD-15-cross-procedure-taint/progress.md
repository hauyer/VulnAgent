# AUD-15 实施进度（T1 复验回合）

- 批次日期：2026-11-04
- 本回合范围：**只做 T1**（复核 `native_parser` 追加事实 + 定向测试 + 解析/索引回归）。
- 说明：T1 代码与测试在上一个回合已落盘；本回合未再改动源码，仅重跑验证并把结果追加到本文件。T2 的 `sink_catalog.py` / `hypothesis_generator.py` 改动亦来自上一个回合，本回合未触碰。
- 未执行：Docker、pull、依赖安装、`.env`、git 写操作、全量 pytest。

## T 状态表

| T | 状态 | 改动 | 定向验证 | 备注 |
|---|---|---|---|---|
| T1 解析器事实补齐 | done（本回合复验） | `native_parser.py`：`return` fact + `write_targets` | 7 passed；解析/索引回归 88 passed | 纯追加，既有字段值逐项断言不变 |
| T2 Sink 分层 | done（上一回合） | `sink_catalog.py`：tier/subtype/danger_arg_index/pattern + 尾部 exec/path/privilege/leak 条目；`hypothesis_generator.py`：派生 `DANGEROUS`、`_cwe_for` 取 catalog | 24 passed；消费方回归 71 passed | 本回合未触碰；原 16 条位置/顺序/arg_index/cwe 不变 |
| T3 摘要核心 | pending | 待做 | — | 等本批确认后开始 |
| T4 前向传播 + 预算 | pending | — | — | — |
| T5 索引期接线 | pending | — | — | 必须早于 `source_facts` 清空 |
| T6 假设契约 | pending | — | — | `sink_tier` 字段在此才出现 |
| T7 stage/Evidence | pending | — | — | — |
| T8 报告投影 | pending | — | — | `sink_reachability` 不改 |
| T9 负向验收 | pending | — | — | 独立成关 |
| T10 收口审计 | pending | — | — | — |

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

## 红灯清单

- 无测试红灯。
- 待确认（表示形式，非设计变更）：`danger_arg_index` 为单值，无法同时表达 `memcpy` 的 dst(0)/src(1) 与 `scanf` 的“格式串之后每个输出实参”。当前约定：`kind="memcpy"` 隐含 src=1；`pattern="varargs"` 表示 `danger_arg_index..最后一个实参` 均相关。T3/T4 将按此消费；若需要显式多索引字段，需在 T3 前裁定。

## 下一步

1. T2 起手（不执行，等指令）：先核对 `src/vulnagent/research/sink_catalog.py` 是否已有 `tier/subtype/danger_arg_index/pattern` 与尾部 exec/path/privilege/leak 条目（上一回合已落盘），再跑 `python -m pytest tests/unit/test_sink_catalog.py tests/unit/test_sink_catalog_tiers.py tests/unit/test_hypothesis_generator.py -q`；若确认齐备则 T2 只需复验，否则按 D-1 补条款目与 `DANGEROUS` 派生。
2. T3 前复核 `ProgramIndex.source_facts` 生命周期（`program_index.py:2955` 赋值、`3011-3013` 清空），确保摘要构建点在清空之前（T5 接线）。
