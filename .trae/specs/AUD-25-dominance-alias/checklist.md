# AUD-25 验收清单

## 事实（可回查）
- [ ] T1：每条登记守卫带 `polarity`/`source`/`conjunct_index`/`conjunct_total`；
      `condition_facts` 计数非零且与 `guard_facts` 一致。
- [ ] T1：`||`、`goto`、else、含调用条件**零登记**（测试断言）。
- [ ] T2：`inside_branch` 使用点必须落在 `branch_start..branch_end`；else 反例 unresolved。
- [ ] T2：`break/continue` 逃逸守卫 scope=loop；`return` scope=function。
- [ ] T3：`alias:L3(array@line)` / `L3(heap@line)` 可回查；末级同名仍 `alias_absent`。
- [ ] T4：`C1min` note 列出每站点容量；`param_summary_conflict:*` 有明确 reason。

## 契约不变
- [ ] `taint.py` 无 diff。
- [ ] `budget_exhausted ⇒ paths==()` 测试通过。
- [ ] `truncated` 语义测试通过。
- [ ] lead 集 369/73/27/47/43 逐条不变（file,line,subtype,rank）。
- [ ] 4/4 `exact_at_lead` 保持。

## 量化
- [ ] 三态前后对比表齐全（bounded/unresolved/violatible）。
- [ ] “新增可证 bounded”与“bounded 回落 unresolved”分开报，回落逐条原因。
- [ ] `capacity_violatible` 是否为 0；非零附谓词、行号、触发形态、证伪方式。
- [ ] 耗时与 340.77 s 对照。

## 工程
- [ ] `tests/research` 全量通过（报数量与跳过项）。
- [ ] `tests/architecture` 全量通过（报数量与跳过项）。
- [ ] 提交前贴 `git diff --cached --name-only`；未 amend、未 `-A/-u`。
