# AUD-24 别名与不变量事实 — 规格

日期：2026-11-06　分支：`baseline-2026-11-02`
前置：AUD-23（`.trae/specs/AUD-23-capacity-facts/spec.md`，107 bounded / 262 unresolved / 0 violatible）。
本批输入：`artifacts/taint_recall_2026-11-05/results_aud23/libarchive-03b4260-baseline.json` 的 369 个 lead 位置。

## 1. 目标与边界

补 AUD-23 实测出来的三个事实缺口，目标仍是**判定**（三态标注），不是抑制：

1. **A 同对象别名证明**：同函数内沿声明/赋值链证明两个表达式引用同一对象；证不出写"证不出"，**禁止按末级字段同名放宽**。
2. **B 循环累加器 / 配对计数器不变量**：把"上界由谁维持"建成事实，且只在能给出可复算推导时判 `bounded`。
3. **C 一级跨函数形参容量摘要**：把调用点实参容量带到被调函数的形参，只做一层；做不到写"需要调用图 + 全部调用点实参"。

硬边界：
- `taint.py` 零改动；`budget_exhausted ⇒ paths==()`、`truncated` 不变。
- lead 位置集合、顺序、抑制规则不变；4/4 `exact` 必须保持（测试断言）。
- 不引入运行时、模型、网络、新依赖。
- `capacity_violatible` 若出现非零，必须附谓词全文、源码行、触发输入形态与证伪观测；不许把 `not_violated` 包装成候选。

## 2. 证明等级（A）

| 级别 | 依据 | 是否算证明 |
|---|---|---|
| L0 | 规范化表达式文本完全相同（`ci->numFolders` 对 `ci->numFolders`） | 是 |
| L1 | 同函数局部指针绑定：`p = &E` / `p = E`（单层、无中间写入） | 是 |
| L2 | 一级形参绑定：被调函数形参 ↔ 其调用点实参（同一文件、全部调用点一致） | 是 |
| L3 | 末级成员名相同 | **否**，只作为 `alias_absent` 的原因说明 |

判定等级写进 note（`alias:L0/L1/L2`），L3 命中时状态必须回落到 `capacity_unresolved` 并注明 `alias_absent:member_name_only`。

## 3. 不变量规则（B）

只登记两类可复算模式，两者都必须有完整的“维持链”：

- **B1 单调剩余量**：`r = CAP`（`CAP` 为已知容量常量或与容量同源的符号）之后，对 `r` 的写入只有 `r -= k` / `r = r - k` ⇒ 在任意使用点 `r <= CAP`。
- **B2 配对偏移/剩余量（lockstep）**：`base` 为已知容量对象，`p = base`、`r = CAP` 之后，每一步同一语句块内同时出现 `p += k` 与 `r -= k`（`k` 为同一表达式）⇒ `(p - base) + r <= CAP`；此时以 `p` 为目标的拷贝长度 `<= r` 即判 bounded。

写入链一旦出现无法配对的更新（只加不减、被第三处赋值、`r` 与 `p` 的 `k` 不一致），该链条作废，状态回落到 `capacity_unresolved` 并写 `invariant_broken:<原因>`。

## 4. 形参容量摘要（C）

对 `callee(void *dst, ...)` 一类 sink 形参：

- 在同一文件内枚举 `callee` 的全部调用点；
- 每个调用点把第 `i` 个实参解析为「数组声明容量 / 堆分配容量（含 `&`、`base + off`、`base[i]` 形式）」；
- **全部调用点都解析成功且容量一致**（同数值或同符号）时，以该一致容量作为形参容量，证明等级记 `param_summary:C1(N calls)`；解析成功但容量不一致时视为无法给出统一摘要（取最小值需要所有调用点均为具体值，本批不放宽）；
- 任一调用点解析失败或跨文件 ⇒ `capacity_unresolved`，note 记 `param_summary_unavailable:needs_call_graph_and_all_callsites`。

只做一层，不做递归；不做跨文件调用图。

## 5. 判定顺序

- **index sink**：常量下标 → 位移/掩码/取模 → 位宽上界 → 显式比较（AUD-23 区域规则，比较两侧符号需 A 级证明）→ 生产点夹紧（A 级证明）→ `unresolved`。
- **copy sink**：目标容量（数组/堆/形参摘要 C）→ 长度常量 → 长度与容量同源（L0/L1/L2）→ B2 lockstep → B1 单调剩余量 → 显式比较 → `unresolved`。
- `violatible` 只在「容量已知 + 常量下标/长度越界」出现，且必须能写出谓词。

## 6. 必须报的数

1. AUD-23 的 7 条 `capacity_unresolved`（rank 1–4、10–12）逐条：新事实是否消解、判成什么、依据等级。
2. 369 个位置的新三态分布（对照 107 / 262 / 0）。
3. `capacity_violatible` 是否仍为 0；非零时附四项证据。
4. 4/4 `exact`；lead 集不因新事实删除或隐藏。
5. 基线耗时变化（对照 399.23 s）。

## 7. 红线

不许 pull/联网/装包；不许改 `taint.py` fail-closed 语义；不许碰 `cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`；不许 amend、不许 `-A/-u`；提交前贴 staged 清单。时间盒 90 分钟（2026-11-06 用户改），到点写报告。

## 8. 交付

- 代码：`src/vulnagent/research/capacity_facts.py` 增量；`taint_triage.py` 字段复用（无新字段时可不动）。
- 测试：`tests/research/test_capacity_facts.py` 增补 A/B/C 各一条正向 + 一条“证不出”。
- 数据：`artifacts/taint_recall_2026-11-05/results_aud24/`。
- 报告：`artifacts/taint_recall_2026-11-05/report_aud24.md`。
