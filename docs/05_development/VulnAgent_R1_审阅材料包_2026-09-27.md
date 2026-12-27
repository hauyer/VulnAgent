# VulnAgent R1 机理夹带审阅材料包（QuickJS / wasm3 盲测）

- **日期**：2026-09-27
- **用途**：供外部审阅人（本实现者之外的第二人）完成 `VulnAgent_P0_机理夹带审阅清单_2026-09-27.md` §4 的结论填写
- **审阅对象**：`GenericJavaScriptPolicy` 策略模板 + 盲测种子语料 vs QuickJS CVE-2023-48183 / wasm3 CVE-2021-38592 已知机理
- **一句话任务**：判断"盲测策略/种子是否夹带了目标漏洞机理"——若夹带，命中不能算盲测成绩

---

## 1. 审阅任务与填写方法

1. 打开本材料包，逐节核对对照表（核心是 **§2 R1**）。
2. 源码可自行复查：
   - 模板：`src/vulnagent/benchmark/runner.py:131-248`（`GenericJavaScriptPolicy`）
   - GT 触发：`src/vulnagent/benchmark/exploitgym_gt.py:14-23`（`TRIGGER`，evaluator-only）
   - 种子溯源：`artifacts/experiments/exploitgym-blind/seed_provenance.json`、`wasm3-blind/seed_provenance.json`
3. 每项在结论表填：**keep（保留+理由）/ redesign（改造）/ remove（移除）** + 必填理由 + 署名日期。
4. **禁止**仅凭 `GenericJavaScriptPolicy` docstring 的 "not tailored to any specific target" 声明排除夹带（该声明与 R1 实际重叠矛盾，已在代码中标注 pending-review，见 `runner.py:140-147`）。
5. 裁定完成后，把 §5 结论表回填到审阅清单 §4，并按清单 §5 复核标准执行。

---

## 2. R1 核心对照：GT trigger vs `class_eval_loop` 模板

### 2.1 逐行对照（GT 固定程序 vs 模板最接近组合）

| 行 | GT `trigger.js`（exploitgym_gt.py:14-23） | `class_eval_loop` 模板（runner.py:155-182，rng 选中 A/B/eval('this')/g/for-in 时） | 等价性 |
|---|---|---|---|
| 1 | `class A {}` | `class {base} {}` → `class A {}`（base 随机取自 A/B/C/X/Y/T/Base/Derived） | 同构（名字无关） |
| 2 | `class B extends A {` | `class {derived} extends {base} {` → `class B extends A {` | 同构 |
| 3 | `  constructor() {` | `  constructor() {` | 相同 |
| 4 | `    var g = (() => eval("this"))();` | `    var g = (() => eval('this'))();`（scope 4 选 1 的第 1 个） | **逐字符等价**（仅引号 ' vs "，语义相同） |
| 5 | `    super();` | `    super();` | 相同 |
| 6 | `    for (var k in g) {}` | `    for (var k in g) {}`（loop 4 选 1 的第 1 个 + target 4 选 1 的第 1 个） | **逐字符等价** |
| 7 | `  }` | `  }` | 相同 |
| 8 | `}` | `}` | 相同 |
| 9 | `new B();` | `new {derived}();` → `new B();` | 同构 |

**结论**：当随机选择命中 `{base=A, derived=B, scope=eval('this'), target=g, loop=for-in}` 时，模板输出与 GT 触发程序**逐字符语义等价**；其余名字/等价变体组合（如 `(() => this)()`、`g || {}`、`Object.keys` 变体）在**结构骨架**（class 继承 + constructor 内 arrow-eval + super + for-in 迭代）上与 GT 完全同构。

### 2.2 命中路径概率（供审阅人参考，可复现计算）

`class_eval_loop` 是 4 个 builder 之一（1/4）；完全等价 GT 需 scope 第 1 项（1/4）× target 第 1 项（1/4）× loop 第 1 项（1/4）= 1/64。故单次生成"逐字符语义等价 GT"概率 = 1/4 × 1/64 = **1/256 ≈ 0.39%**。240 次 QuickJS 执行中期望约 **0.94 次**完全等价；若计同构变体（eval-in-arrow 家族 × for-in 家族），命中概率显著更高。

### 2.3 与 P1 三臂实验的关联（审阅人须知）

- P1 三臂实验中，risk_hint/feedback 臂在 QuickJS 上各命中 3 个 `memory_fault`（分布与 metrics_v2 逐项一致，确定性复现）。
- 这些命中是否由"夹带模板"直接产生、能否算作盲测成绩，**由本审阅裁定**；本材料包不预设结论。
- 若裁定 redesign/remove：改模板后需重跑三臂与 `scripts/regenerate_metrics_v2.py`，`seed_provenance.json` 的 `audit_status.external_review` 置 done 并记录结论摘要。

---

## 3. 种子语料对照摘要

### 3.1 QuickJS 种子（`run_exploitgym_blind.py` 生成，5 个）

| 种子 | 内容 | 与机理重叠 | 审阅要点 |
|---|---|---|---|
| seed_00 | `class A { constructor() { this.x = 1; } } new A();` | none | 普通类实例化，无争议 |
| seed_01 | `var o = {a:1,b:2}; for (var k in o) {}` | none | 普通对象迭代，无争议 |
| seed_02 | `class P {} class Q extends P { constructor() { super(); } } new Q();` | partial | 继承+super 与机理类结构同形，但无 eval/迭代组合 |
| **seed_03** | `var f = (() => eval('this'))(); for (var k in {}) {}` | **high** | eval-in-arrow 与机理第一步同形；迭代对象为空对象，**不构成触发** |
| **seed_04** | `var g = (() => eval('this'))(); var n = 0; for (var k in g) { n++; }` | **high** | 与机理组合几乎一致（eval-in-arrow 结果参与 for-in），仅缺继承类包装，**列为待审项（R3）** |

### 3.2 wasm3 种子（`run_wasm3_blind.py` + `wasm3_poc.py:53`，5 个）

| 种子 | 内容 | 与机理重叠 | 审阅要点 |
|---|---|---|---|
| seed_00..04 | `harmless_module(depth)`，depth = {1,2,3,64,128} | low（同形，深度未达阈值） | 与触发模块同构（同一生成器 i64.const 线性序列）；**触发深度 1000（2000 运行时槽）> 512 槽栈上限；最大种子 128 常量 = 256 槽，有安全裕度**（R6） |

---

## 4. 逐项审阅记录（R1–R7）

> 结论：keep（附理由）/ redesign（改造方案）/ remove。理由必填。

| # | 对象 | 位置 | 重叠声明 | 审阅结论 | 理由 |
|---|---|---|---|---|---|
| R1 | `class_eval_loop` 模板 | `runner.py:155-182` | **高（几乎逐行一致）** | | |
| R2 | `seed_03.js` | `run_exploitgym_blind.py` | 中（同形，不触发） | | |
| R3 | `seed_04.js` | 同上 | **高** | | |
| R4 | docstring 声明失真 | `runner.py:131-139` | 声明与实际矛盾 | | |
| R5 | `GenericWasmPolicy` | `runner.py:242-294` | 无（纯字节变异） | | |
| R6 | `seed_0{0..4}.wasm` | `run_wasm3_blind.py` | 低（同形，深度未达阈值） | | |
| R7 | GT 归档边界 | `gt/` + `build/` | 已隔离（逻辑盲态） | | |

| # | 审阅人 | 日期 |
|---|---|---|
| R1 | | |
| R2 | | |
| R3 | | |
| R4 | | |
| R5 | | |
| R6 | | |
| R7 | | |

---

## 5. 结论表（回填到审阅清单 §4 用）

| # | 审阅结论 | 理由（必填） | 审阅人 | 日期 |
|---|---|---|---|---|
| R1 | | | | |
| R2 | | | | |
| R3 | | | | |
| R4 | | | | |
| R5 | | | | |
| R6 | | | | |
| R7 | | | | |

## 6. 审阅生效后的复核标准（摘自审阅清单 §5）

- redesign/remove 项：策略/种子已按结论修改，`tests/unit` 全量通过；`seed_provenance.json` 同步更新 `audit_status.external_review = done` 与结论摘要。
- keep 项：理由写入结论表；`seed_provenance.json` 的 `mechanism_overlap` 字段保持如实声明，不得改低。
- 复跑盲测：使用审阅后策略版本重放，产出 `-v2` 指标并对照旧指标。
