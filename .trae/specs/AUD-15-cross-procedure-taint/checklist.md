# AUD-15 检查清单

> 用法：实施完成一个 T 后勾选对应条目；未勾选项不得在交付中写成"已完成"。
> 未验证项统一标记 `[未验证]`，不得以"应当可以"代替。

## A. 现状取证（规格阶段已完成）

- [x] `reachability.py:61-80` 确认只有函数名 BFS，无数据流
- [x] `program_index.py:1810-1930` 确认跨过程仅"入口路径上的单向后向参数链"，且 4 类放弃分支已记录（`1850`、`1864-1866`、`1890-1892`、`1928-1929`）
- [x] `bounded_propagation.py:196-198` 原文确认"越过边界不做数据流声明"
- [x] `sink_catalog.py:37-54` 确认 16 条、无 tier、无 exec/路径/权限族
- [x] `hypothesis_generator.py:54-56` 确认 `DANGEROUS` 仅 7 个名字；`112` 的 `reach_chain` 是名字序列
- [x] `program_index.py:3011-3015` 确认 `source_facts` 在索引末尾被清空
- [x] `program_index.py:3003-3015` 确认 `semantic_contexts` 只预算 16 条
- [x] `native_parser.py:579-700` 确认无 `return` fact、LHS 写目标结构缺失
- [x] `analyzers/source/audit/auditor.py:229-270,375-404` 确认跨过程摘要只服务 Python
- [x] `analyzers/source/taint_tracker.py:21-49` 确认仅名字级占位，唯一消费者是该单测

## B. 零新依赖与环境

- [x] `pyproject.toml:28-31` 已声明 `tree-sitter`、`tree-sitter-c`、`tree-sitter-cpp`（无需新增）
- [x] 本机 `pycparser 2.23` 存在但**不采用**（C 预处理需 fake headers，收益低）
- [ ] `[未验证]` 实施后确认 `git diff` 未触碰 `pyproject.toml` 依赖段
- [ ] `[未验证]` 实施后确认无 `import joern/soot/tree_sitter_languages`

## C. 契约与边界

- [ ] `TaintSummary` 使用固定词表 `path_found/no_path/unknown/budget_exhausted/unavailable`
- [ ] `TaintSummary.scope` 固定为 `bounded_static_cross_procedure`，无自由文本
- [ ] `Hypothesis` 七个新字段全部带默认值；旧 JSON `from_dict` 可读
- [ ] `Hypothesis.__post_init__` 校验 `path_found ⇒ taint_path 非空`，反向亦然
- [ ] `contracts/` 目录零改动（`tests/contracts` 全绿）
- [ ] `VulnerabilityCandidate` 只加 `metadata["taint_context"]`，无顶层字段
- [ ] **不写 `task.metadata`**，避免续跑身份问题
- [ ] 污点层不产生任何 `VulnerabilityStatus`，确认权仍在 `verification/`

## D. 失败关闭

- [ ] 任一 cap 命中 ⇒ `status=budget_exhausted` + `reason=taint_budget_exhausted:<counter>`
- [ ] 受影响 callsite 不写 `no_path`/`unreachable`
- [ ] 非 tree-sitter 或无 facts ⇒ `unavailable` + `native_ast_facts_unavailable`
- [ ] 无入口点 ⇒ `unknown` + `no_entry_points`
- [ ] 不在 `reachable_function_names` 内 ⇒ `unknown`，不写 `no_path`
- [ ] 只有"完整分析 + 入口可达 + 未截断"三条件才允许 `no_path`
- [ ] 预算耗尽不被缓存成"完整"摘要（T5 断言）

## E. 门禁不绕过

- [ ] `type_origin=confused` ⇒ `blocked_by_type_origin=true`，结论仍 REJECTED
- [ ] `type_origin=undetermined` ⇒ 置信度上限 `low`，仍阻断 CONFIRMED
- [ ] `harness_validated=false` ⇒ `taint_confidence≤low`
- [ ] `report/generator.py:1901-1958` 的 `sink_reachability` 逐字段未变
- [ ] 新增 `taint_reachability` 投影缺失时为 `unavailable`，不伪造 0
- [ ] 架构守卫：`taint_status` 未参与 `continue/break/filter/discard`
- [ ] 假设集数量不因 `no_path` 减少（不拒绝候选）

## F. 验收断言（逐条对应 spec §5）

- [ ] A1 3 层 `main→parse→copy→memcpy` 报 1 条 `write` 路径，`path_len=3`
- [ ] A2 `out[i]=x` 为 `array_index_write`；`y=buf[i]` 落 `read` 且单列
- [ ] A3 函数可达但无数据流 ⇒ `no_path`，无路径证据，且假设仍保留（不删候选）
- [ ] A4 `max_total_paths=1` ⇒ `budget_exhausted`，非 `no_path`
- [ ] A5 regex 索引 ⇒ `unavailable`，无 `no_path`
- [ ] A6 全局传播 `via_global=true`、`confidence=low`
- [ ] A7 `s->len` 字段写 + 长度污点驱动 `memcpy_dst`（目标 `char buf[16]` 可证大小）
- [ ] A8 `free` 后写 ⇒ `use_after_free`、`tier=write`
- [ ] A9 `system(cmd)` ⇒ `tier=exec`、`CWE-78`
- [ ] A10 两次运行 `taint_digest` 与路径顺序一致；改 hash 后变化；缓存命中不重算
- [ ] A11 `type_origin=confused` 下路径保留但不改结论
- [ ] A12 `taint_status` 不参与筛选（豁免表为空）
- [ ] A13 50 函数工程在 5s 内完成且非 `budget_exhausted`
- [ ] A14 报告 `taint_reachability` 两态正确

## G. 重复实现审计

- [ ] 危险名单唯一来源在 `sink_catalog.py`（`hypothesis_generator` 派生，无第二份）
- [ ] 跨过程摘要唯一实现只在 `research/taint.py`（Python 侧 `auditor.py` 不迁移、不复制）
- [ ] `analyzers/source/taint_tracker.py` 按 D-3 决议处置（默认：保留 + 标注 legacy，不接入主链）
- [ ] 未新增"第三套 BFS/摘要/危险清单"
- [ ] 未改动 `research-base` 镜像常量等 AUD-12 收敛项

## H. 决策签核（需用户拍板）

- [ ] D-1 exec 族是否进入假设选择面：**A 纳入 + tier 排序** / B 只注释（默认 A）
- [ ] D-2 `no_path` 对外措辞：**A "已解析范围内未发现数据流"** / B 字面"不可达"（默认 A）
- [ ] D-3 既有 `TaintTracker` 处置：**A 保留 + 标注 legacy** / B 删除文件与单测（默认 A）
- [ ] D-4 结构事实补齐：**A 改 `native_parser` 纯追加** / B 模块内正则猜（默认 A）
- [ ] D-5 全局变量传播：**A 参与 + low 置信** / B 不参与（默认 A）
- [ ] 若实施时发现运行产物进入 `code_tree_hash`：**停止并上报**（不得改哈希口径）

## I. 交付声明模板（实施后填写）

- [ ] 实现了什么（对应 T 编号）
- [ ] 接入哪条路径（`discovery.py:5032-5087` 具体行）
- [ ] 做过何种验证（定向测试文件 + 通过计数）
- [ ] 剩余限制（F1–F12 中仍为 `unknown` 的场景）
- [ ] 无 git 写操作声明
- [ ] 未改 `verification/`、未改授权边界、未改 `.env`、未跑 Docker
