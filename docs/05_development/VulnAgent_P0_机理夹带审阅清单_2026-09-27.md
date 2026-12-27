# VulnAgent P0 机理夹带审阅清单（QuickJS / wasm3 盲测）

- 日期：2026-09-27
- 依据：`docs/05_development/VulnAgent_课程高分能力提升路线_2026-09-27.md` §2.2 边界（3）
- 状态：**待外部审阅**（须由本实现者之外的第二人逐项核对后填写结论）

## 1. 目的

盲测协议要求"发现进程不知道目标漏洞机理"。本清单列出策略模板与种子语料中
与已知机理（CVE-2023-48183 / CVE-2021-38592）重叠的全部项，供冻结前外部
审阅人逐条裁定：保留（论证为通用语义覆盖）、改造（去机理化）或移除。

已归档物（seed provenance）：
- `artifacts/experiments/exploitgym-blind/seed_provenance.json`
- `artifacts/experiments/wasm3-blind/seed_provenance.json`

## 2. 审阅对象与重叠评估

| # | 对象 | 位置 | 内容 | 与机理重叠 | 说明 |
|---|---|---|---|---|---|
| R1 | `GenericJavaScriptPolicy.class_eval_loop` | `src/vulnagent/benchmark/runner.py:145-173` | class 继承 + 构造函数内 arrow-scope eval + super() + for-in 迭代 | **高（几乎逐行一致）** | 与 GT `trigger.js`（eval-in-arrow 结果参与 for-in）同构。该模板是 4 个 builder 之一（25% 命中率） |
| R2 | `seed_03.js` | `experiments/run_exploitgym_blind.py` | `(() => eval('this'))()` + 空对象 for-in | 中 | eval-in-arrow 与机理第一步同形；迭代对象为空对象，不构成触发 |
| R3 | `seed_04.js` | 同上 | eval-in-arrow 结果直接参与 for-in | **高** | 仅缺继承类包装，与机理组合几乎一致 |
| R4 | `GenericJavaScriptPolicy` docstring 声明 | `runner.py:131-139` | 声称 "not tailored to any specific target" | 声明失真 | 与 R1 实际重叠矛盾，已加注待审，禁止在审阅前以此声明排除夹带 |
| R5 | `GenericWasmPolicy` | `runner.py:242-294` | 字节级变异（bit flip/insert/delete/duplicate/splice） | 无 | 不含机理知识，无需处置 |
| R6 | `seed_0{0..4}.wasm`（`harmless_module`） | `experiments/run_wasm3_blind.py` + `wasm3_poc.py:53` | 与触发模块同构的 i64.const 序列，深度 {1,2,3,64,128} | 低（同形，未达阈值） | 触发深度 1000（2000 槽）> 运行时栈 512 槽；最大种子 128 常量=256 槽。同形但深度远低，列待审 |
| R7 | `known_case_replay` 归档边界 | `gt/` 与 `build/` 中的 trigger | 触发程序仅存在于 evaluator-only 目录 | — | 已由泄漏守卫 + spec 脱敏 + discover 入口不导入 GT 模块保证；归档声明见 seed_provenance |

## 3. 处置建议（供审阅人参考，非结论）

- R1/R3：机理重叠明确。若裁定保留，须论证"任意 JS 引擎都应处理 class 继承 + arrow
  eval + for-in 组合"属通用语义覆盖，且实验结论不因该模板而与目标机理绑定；
  若裁定改造，可考虑移除 eval-in-arrow 与 for-in 的组合、或将模板降为
  `known_case_replay`（仅在显式复现用例中使用，不进默认盲测策略）。
- R2：与机理部分同形，倾向保留（空对象迭代无触发语义），请审阅确认。
- R6：wasm3 种子与触发模块同构，倾向保留（深度上限 256 槽 < 512 槽阈值，
  有安全裕度），请审阅确认。

## 4. 外部审阅结论记录

> 由第二位开发者/导师填写。结论选项：keep（保留并附理由）/ redesign（改造）/ remove（移除）。

| # | 审阅结论 | 理由（必填） | 审阅人 | 日期 |
|---|---|---|---|---|
| R1 | | | | |
| R2 | | | | |
| R3 | | | | |
| R4 | | | | |
| R5 | | | | |
| R6 | | | | |
| R7 | | | | |

## 5. 审阅生效后的复核标准

- 结论为 redesign/remove 的项：策略/种子已按结论修改，且 `tests/unit` 全量通过；
  `seed_provenance.json` 同步更新 `audit_status.external_review = done` 与结论摘要。
- 结论为 keep 的项：理由已写入上表；`seed_provenance.json` 的 `mechanism_overlap`
  字段保持如实声明，不得改低。
- 复跑盲测时（如需）：使用与审阅后策略一致的版本重放，产出 `-v2` 指标并对照旧指标。
