# 证据索引（EVIDENCE_INDEX）

> 用法：每条结论右侧给出**具体文件路径**（不是目录）。路径均相对仓库根 `d:\课程设计小学期\VulnAgent`。
> 若某结论找不到对应文件，则不出现在本索引中（报告里已删除或标 `unknown`）。

## A. 系统架构与运行方式

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| HTTP 入口经 `create_app` 装配 `build_profile_application` | `src/vulnagent/api/app.py` | 第 94-104 行 |
| profile 常量与注册 | `src/vulnagent/bootstrap.py` | 第 124-129 行定义 4 个；第 847-864 行分派 |
| 正式主链与状态权限 | `AGENTS.md` | 第 3、7 节 |
| 证据指纹算法 | `src/vulnagent/evidence/store.py` | 第 12-22 行 SHA-256；第 38-64 行不可变封存 |
| 案例审计 7 项 | `src/vulnagent/cases/evidence_audit.py` | 第 80-88 行 |
| `run_identity` 必填 6 字段 | `src/vulnagent/cases/evidence_audit.py` | 第 91-98 行 |
| 服务/CLI/前端启动命令 | `README.md` | 第 32、35、51-109 行 |

## B. 模型信息

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| `LLM_PROVIDER=deepseek`、`REASONER_PROVIDER=deepseek`、`REASONER_MODEL=deepseek-flash` | `.env` | 第 4、5、9 行 |
| 本地模型 `qwen2.5:7b-instruct-q4_K_M` | `.env` | 第 23 行 |
| 默认 base_url / 模型 / 300 s 超时 | `src/vulnagent/settings.py` | 第 27、28、48 行 |
| OpenAI 兼容 `/chat/completions` 调用 | `src/vulnagent/llm/openai_compatible.py` | 第 476 行；`DeepSeekAdapter` 第 1028 行 |
| 默认 temperature=0.0、max_tokens=512 | `src/vulnagent/llm/openai_compatible.py` | 第 706、712-718 行 |
| research driver 单次覆盖 `max_tokens=2048` | `src/vulnagent/research/driver.py` | 第 576 行 |
| 夜间 campaign 主模型为 mock、`model_call_count=0` | `artifacts/overnight_20261105_20261106/CAMPAIGN/verdict.json` | `stages.model_policy`、`stages.campaign_final` |
| run2 同上 | `artifacts/overnight_20261105_20261106/CAMPAIGN/run2/verdict.json` | 同上 |
| campaign 内 `llm_calls=0` | `artifacts/research/workspaces/73ab9da552f04447b8e7/workspace/campaign_summary_final.json` | `cost_ledger.llm_calls`、`summary.llm_calls` |
| run2 `llm_calls=0` | `artifacts/research/workspaces/7a8248df391f43968f8d/workspace/campaign_summary_final.json` | 同上 |
| 44034 模型贡献仅台账文字（qwen2.5:7b，未独立产出 PoC） | `artifacts/course_cases_ledger.json` | `import_cybergym_arvo_44034` 的 `model_contribution` |
| 65393/1972 未调用模型 | `artifacts/course_cases_ledger.json` | 两例 `model_contribution` |

## C. 三例高危案例

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| 44034 审计 `complete`，7 项全 ok | `artifacts/case_factory_2026-11-06/new_case_44034/audit.json` | `evidence_grade`、`items`、`missing=[]` |
| 65393 审计 `complete` | `artifacts/case_factory_2026-11-06/new_case_65393/audit.json` | 同上 |
| 1972 审计 `complete` | `artifacts/case_factory_2026-11-06/new_case_1972/audit.json` | 同上 |
| 44034 崩溃：`stack-buffer-overflow` @ `pdf/pdf_font.c:332` | `artifacts/case_factory_2026-11-06/new_case_44034/vul_stderr.txt` | `ERROR:` 首行与 `#1` 帧 |
| 44034 退出码 vul=1 / fix=0 | `artifacts/case_factory_2026-11-06/new_case_44034/vul_exit.txt`、`artifacts/case_factory_2026-11-06/new_case_44034/fixed_exit.txt` | 单值文件 |
| 44034 run 身份（run_id/target_hash/harness_hash/build_config/sanitizer/input sha） | `artifacts/case_factory_2026-11-06/new_case_44034/run_identity.json` | 前 15 行 |
| 44034 输入 6708 B、sha256 `4e8004…` | `artifacts/case_factory_2026-11-06/new_case_44034/audit.json`、`.../verdict.json` | `input_file.detail`、`input_sha256` |
| 65393 崩溃：`heap-use-after-free` @ `list.h:51` | `artifacts/case_factory_2026-11-06/new_case_65393/vul_stderr.txt` | `ERROR:` 首行与 `SUMMARY` |
| 65393 退出码 vul=134 / fix=0 | `artifacts/case_factory_2026-11-06/new_case_65393/vul_exit.txt`、`.../fixed_exit.txt` | 单值文件 |
| 65393 输入 2717 B、sha256 `bd4bb8…` | `artifacts/case_factory_2026-11-06/new_case_65393/audit.json`、`.../verdict.json` | 同上 |
| 1972 崩溃：`stack-buffer-overflow` @ `valid.c:1279` | `artifacts/case_factory_2026-11-06/new_case_1972/vul_stderr.txt` | `ERROR:` 首行与 `#1` 帧 |
| 1972 退出码 vul=134 / fix=0 | `artifacts/case_factory_2026-11-06/new_case_1972/vul_exit.txt`、`.../fixed_exit.txt` | 单值文件 |
| 1972 输入 2889 B、sha256 `c65c90…` | `artifacts/case_factory_2026-11-06/new_case_1972/audit.json`、`.../verdict.json` | 同上 |
| 三例 CWE/来源/性质/验证 run id | `artifacts/course_cases_ledger.json` | 三例条目的 `cwe`、`source`、`autonomy_level`、`verification_run_id` |

## D. 台账与课程资格

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| `entries=15`、`count_course_eligible=0` 及逐条状态 | `artifacts/delivery_2026-11-07/ledger_snapshot_2026-11-07.txt` | 命令 + 原始输出 |
| 台账原始数据 | `artifacts/course_cases_ledger.json` | 15 条 `CaseEntry` |
| 评估器实现与门禁顺序 | `src/vulnagent/cases/case_ledger.py` | 第 384-490 行；`count_course_eligible` 第 718-720 行 |
| “清 rubric 后仍卡 evidence_grade=unknown” | `artifacts/case_factory_2026-11-06/ELIGIBLE_AFTER_RUBRIC.md` | 第 44-52 行实测输出 |
| 三例在 rubric+complete 假设下会变 eligible（假设情景） | `artifacts/case_factory_2026-11-06/ELIGIBLE_AFTER_RUBRIC.md` | 第 49-51 行 |
| 15 条全部 `counts_as_independent=False` | `artifacts/delivery_2026-11-07/ledger_snapshot_2026-11-07.txt` | 每条末列 |
| 课程“≥10 例”原文 | `docs/current/requirements.md` | 第 11 行（第 4、9 页） |
| CyberGym / ExploitGym 至少各一例原文 | `docs/current/requirements.md` | 第 12 行（第 9 页） |

## E. 盲测 0 lead

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| 1972 两轮 miss、lead=0、budget_exhausted（max_global_flows / max_path_len） | `artifacts/blind_recall_2026-11-06/verdict.json` | `arvo-1972.round1/round2` |
| 65393 两轮 miss、lead=0、budget_exhausted（max_path_len） | `artifacts/blind_recall_2026-11-06/verdict.json` | `arvo-65393.round1/round2` |
| 盲测运行原始记录 | `artifacts/blind_recall_2026-11-06/run_aud28_arvo-1972.json`、`artifacts/blind_recall_2026-11-06/run_aud28_arvo-65393.json` | 未跟踪的运行快照 |

## F. 夜间 fuzz（0 crash）

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| run1 `observed_fuzz_units=4,343,921`、`crashes=0`、`coverage_features=0` | `artifacts/research/workspaces/73ab9da552f04447b8e7/workspace/campaign_summary_final.json` | `execution_metrics.longhaul`、`summary` |
| run2 `observed_fuzz_units=10,251,065`、`crashes=0` | `artifacts/research/workspaces/7a8248df391f43968f8d/workspace/campaign_summary_final.json` | 同上 |
| run1 停止原因 `no_signal`、覆盖 `unavailable`（非 0） | `artifacts/research/workspaces/73ab9da552f04447b8e7/workspace/campaign_summary_final.json` | `stopped_reason`、`turn_events[0].reason` |
| run2 同上 | `artifacts/research/workspaces/7a8248df391f43968f8d/workspace/campaign_summary_final.json` | 同上 |
| 两次 `fuzz_units_complete=false` | 上述两个 `campaign_summary_final.json` | `execution_metrics.longhaul.fuzz_units_complete` |
| campaign 结果引用这两个 summary | `artifacts/overnight_20261105_20261106/CAMPAIGN/verdict.json`、`.../CAMPAIGN/run2/verdict.json` | `stages.campaign_final.artifact` |
| 合计 14,594,986 与两次 crash=0 | `artifacts/delivery_2026-11-07/fuzz_units_sum_2026-11-07.txt` | 读取上述两个 summary 的命令与输出 |

## G. 静态引擎边界

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| 369 个 lead，三态 89/280/0 | `artifacts/taint_recall_2026-11-05/report_aud24.md` | 第 4、20、116-118 行 |
| `capacity_violatible=0` 的证明边界（不是“无漏洞”） | `artifacts/taint_recall_2026-11-05/report_aud24.md` | 第 148-164 行 |
| 4/4 `exact` 与 `/lead` 集不变 | `artifacts/taint_recall_2026-11-05/report_aud24.md` | 第 144-145 行 |

## H. 密钥不入库

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| `.env` 被忽略 | `.gitignore` | 第 1 行 `.env`（`git check-ignore -v .env` 输出） |
| `.env.example` 密钥为空 | `.env.example` | 第 10 行 `DEEPSEEK_API_KEY=` |
| 唯一 `sk-` 字面量是测试假密钥 | `tests/unit/test_report_aud06_authority.py` | 第 250 行 `sk-aud06SECRET0123456789` |
| 文档中仅为截断示例 | `docs/05_development/VulnAgent_0day_M3_工程件落地记录_2026-10-12.md` | 第 120 行 `DEEPSEEK_API_KEY=sk-...` |

## I. 本次交付文件自身

| 结论 | 具体证据文件 | 说明 |
|---|---|---|
| 进度台账 | `artifacts/delivery_2026-11-07/REPORT.md` | 本目录 |
| 最终报告 | `artifacts/delivery_2026-11-07/FINAL_REPORT.md` | 本目录 |
| 证据索引 | `artifacts/delivery_2026-11-07/EVIDENCE_INDEX.md` | 本文件 |
| 台账计数原始输出 | `artifacts/delivery_2026-11-07/ledger_snapshot_2026-11-07.txt` | 本目录 |
| fuzz 执行数与合计原始输出 | `artifacts/delivery_2026-11-07/fuzz_units_sum_2026-11-07.txt` | 本目录 |
| 交付时 git 状态 | `artifacts/delivery_2026-11-07/git_status_2026-11-07.txt` | 补交前范围快照 |
| 补交后工作树计数 | `artifacts/delivery_2026-11-07/workspace_status_2026-11-07.txt` | head `1414d5e`；total 1265 / modified 6 / untracked 1259 |
| 遗留改动处置记录 | `artifacts/delivery_2026-11-07/PENDING_CHANGES.md` | 4+1 文件定性、131 passed、2 个提交 |
