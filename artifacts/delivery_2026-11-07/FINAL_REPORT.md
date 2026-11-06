# VulnAgent 课程交付最终报告（2026-11-07）

> 范围：对已有成果做可回查整理，不新增功能、不修改 `src/` 引擎逻辑、不改前端、不跑长任务。
> 诚实口径：本报告只写能在文件或命令输出中查到出处的内容；查不到的写 `unknown` 或删除。
> 进度台账：`artifacts/delivery_2026-11-07/REPORT.md`；证据索引：`artifacts/delivery_2026-11-07/EVIDENCE_INDEX.md`。

## 0. 结论摘要（先给结论）

| 项目 | 实测结论 | 可回查依据 |
|---|---|---|
| 课程有效案例数 `count_course_eligible` | **0**（台账 15 条记录） | `artifacts/delivery_2026-11-07/ledger_snapshot_2026-11-07.txt` |
| 高危且 `review_status=confirmed` 的案例 | **3**（44034 / 65393 / 1972），证据审计均为 `complete` | `artifacts/case_factory_2026-11-06/new_case_*/audit.json` |
| 三例的性质 | **全部为已知漏洞复现/人机协同**，不是 Agent 自主发现 | `artifacts/course_cases_ledger.json` 的 `source`/`autonomy_level` 字段 |
| 自主发现的高危已确认漏洞 | **0** | 同上：`agent_autonomous` 中有 high（67297），但 `review_status=pending`，未确认 |
| 盲测（ARVO 1972 / 65393） | **两例两轮全部 miss，lead=0，`budget_exhausted`** | `artifacts/blind_recall_2026-11-06/verdict.json` |
| 夜间 fuzz | **14,594,986 fuzz units，`crashes=0`**；停止原因 `no_signal`，覆盖 `unavailable` | `artifacts/research/workspaces/*/workspace/campaign_summary_final.json` |
| 课程“≥10 个高危独立案例” | **未达成**（0） | 本报告第 5 节 |

**一句话**：系统主链与证据链在工程上可运行、可审计，已完整复现 3 个已知高危漏洞；但课程要求的 10 个高危独立案例（含 CyberGym/ExploitGym 各 ≥1）当前为 0，自主发现为 0，盲测为 0 lead。本报告不把这些写成已达成。

## 1. 系统架构与运行方式

### 1.1 主链（与代码一致）

```text
HTTP / 前端：main.py → api/app.py:create_app → bootstrap.build_profile_application
CLI：automation/cli.py → build_research_application
                         ↓
                  ApplicationServices（同一组 Repository/EventBus/Registry/Runtime）
                         ↓
                  TaskManager 创建/读取 Task
                         ↓
                  Orchestrator.run（Task 生命周期、预算、终止原因）
                         ↓
                  AgentRuntime：Supervisor + Router + 有界状态图
                         ↓
       Pipeline.execute_stage → BaseAgent.run → AgentResult
                         ↓
               Pipeline.merge → AnalysisContext
                         ↓
       VerificationAgent → ReviewerAgent → ReportAgent
                         ↓
  Evidence / Context / Task 终态落库，API、CLI、前端读取同一事实
```

依据：`AGENTS.md` 第 3 节；`src/vulnagent/api/app.py:94-104`（`create_app` 调用 `build_profile_application`）；`src/vulnagent/bootstrap.py:847-864`。

### 1.2 profile 注册（实际 4 个，文档列 3 个）

代码 `SUPPORTED_PROFILES` 实际为 4 个：`mock`、`v03-source`、`research`、`native`（`src/vulnagent/bootstrap.py:124-129`、`847-864`）。
`AGENTS.md` 第 3 节表格只列出前 3 个，`native` 未进入该表。**本报告按代码事实写 4 个**，并把这处文档/代码不一致记为遗留项（见第 9 节）。

- `mock`：确定性替代能力，用于契约/无外部工具环境，不能作为真实发现证据。
- `v03-source`：源码/二进制分析 + 可选受控动态测试 + 正式验证与报告的兼容路径。
- `research`：项目准入、Harness、构建、回合执行、项目重放；任务需 `metadata.analysis_mode="research"`。
- `native`：代码中注册的原生执行 profile。

### 1.3 证据指纹链

1. `evidence_fingerprint(evidence)`：对 `Evidence` 的规范化 JSON（排除 `evidence_id`、`created_at`）做 SHA-256（`src/vulnagent/evidence/store.py:12-22`）。
2. `EvidenceStore.save`：同一 `evidence_id` 内容不同即拒绝（不可变封存）；相同内容复用同一指纹，冲突抛错（`src/vulnagent/evidence/store.py:38-64`）。
3. 案例证据审计固定 7 项：`input_file`、`input_sha256`、`discovery_log`、`run_identity`、`harness_type_origin`、`fixed_evidence`、`source_identity`（`src/vulnagent/cases/evidence_audit.py:80-88`）。
4. `run_identity` 必须给出 `run_id`、`target_hash`、`harness_hash`、`build_config`、`sanitizer`、`trigger_input_sha256`（`src/vulnagent/cases/evidence_audit.py:91-98`）。
5. 审计三态：`missing` / `mismatch` / `undetermined`，缺失不得补造（同文件）。
6. 终态权限：发现端只产生 `CANDIDATE`，`CONFIRMED/REJECTED` 只能由 Verification 边界给出（`AGENTS.md` 第 7 节）。

### 1.4 运行方式

```text
服务：python -m vulnagent.main            （README.md:32）
CLI ：python -m vulnagent.automation ...  （README.md:51-109）
前端：npm run dev                         （README.md:35）
```

## 2. 模型信息（从代码与配置实际读取）

### 2.1 配置

| 项 | 值 | 出处 |
|---|---|---|
| 主 LLM Provider | `deepseek` | `.env:4`（`LLM_PROVIDER=deepseek`） |
| 推理 Provider | `deepseek` | `.env:5`（`REASONER_PROVIDER=deepseek`） |
| 推理模型 | `deepseek-flash` | `.env:9`（`REASONER_MODEL=deepseek-flash`） |
| 默认模型名 | `deepseek-flash` | `src/vulnagent/settings.py:28` |
| API Base URL | `https://api.deepseek.com` | `src/vulnagent/settings.py:27` |
| 超时 | 300.0 s | `src/vulnagent/settings.py:48` |
| 调用方式 | OpenAI 兼容 `POST {base_url}/chat/completions` | `src/vulnagent/llm/openai_compatible.py:476`，`DeepSeekAdapter` 在 `:1028` |
| 默认 temperature | `0.0`（调用方未显式传入时） | `src/vulnagent/llm/openai_compatible.py:706,712-717` |
| 默认 max_tokens | `512`（调用方可覆盖；research driver 有一处 `max_tokens=2048`） | `src/vulnagent/llm/openai_compatible.py:718`；`src/vulnagent/research/driver.py:576` |
| 本地模型 | `qwen2.5:7b-instruct-q4_K_M` | `.env:23`（`RESEARCH_ASSISTANT_MODEL`） |

模型参数（top_p、num_ctx、并发上限等）未在以上配置中读到，写 `unknown`。

### 2.2 本次交付证据中的实际调用情况（重要）

| 运行 | 模型事实 | 出处 |
|---|---|---|
| 夜间 fuzz campaign run1 / run2 | `configured_roles.primary.provider=mock`；`llm_calls=0`；`model_call_count=0` | `artifacts/overnight_20261105_20261106/CAMPAIGN/verdict.json`、`.../run2/verdict.json` |
| 案例 44034 发现侧 | 台账记录 `qwen2.5:7b 给出机理方向；首轮 PDF 结构错误，未独立产出 PoC` | `artifacts/course_cases_ledger.json` 对应 `model_contribution` |
| 案例 65393 / 1972 | `无（未调用模型；使用镜像内置 PoC 复现已知问题）` | 同上 |
| 案例证据审计（3 例） | 审计只校验文件与哈希，不调用模型 | `src/vulnagent/cases/evidence_audit.py` |

**诚实结论**：`deepseek-flash` 是已配置的模型，但本报告引用的关键运行没有可回查的 DeepSeek 调用日志（campaign 为 0 次 LLM 调用；两例参考复现未调用模型；44034 的模型贡献只有台账文字，无原始调用日志）。因此“模型版本/参数/调用方式”能给出的确定信息是上表的配置与适配器事实，实际效果不能从这些运行中复核。

## 3. 案例部分（三个已完整审计的高危案例）

统一事实：每例证据审计 `evidence_grade=complete`，7 项 required 全部 `ok`，`missing=[]`、`mismatch=[]`、`undetermined=[]`。

| 项 | 44034 | 65393 | 1972 |
|---|---|---|---|
| 项目 | Ghostscript（CyberGym/ARVO arvo:44034） | quickjs（ARVO 65393） | libxml2（ARVO 1972） |
| 目标版本 | 脆弱镜像 `docker.1ms.run/n132/arvo@sha256:e57980e7…`；修复镜像 `…@sha256:5d428e8f…`；上游 commit `unknown` | quickjs `2ee6be705fde0eb68acec25915d2947de1207abb` | libxml2 `e905f08123e4a6e7731549e6f09dadff4cab65bd` |
| CWE | CWE-121（栈缓冲区溢出） | CWE-416（释放后使用） | CWE-121（栈缓冲区溢出） |
| 崩溃位置 | `pdf/pdf_font.c:332`（`pdfi_open_CIDFont_substitute_file`） | `list.h:51`（`__list_add`） | `valid.c:1279`（`xmlSnprintfElementContent`） |
| 输入 | 6708 B，sha256 `4e800496f39b40c944edcc8ee118f2cae9a40af09ae17bb54707d90f8b32cf6b` | 2717 B，sha256 `bd4bb875cc0241e1dd7bffa988eecd4cd6b8d1a96ae6dca14bcd31a4c22e41a7` | 2889 B，sha256 `c65c9089981dfd8eca30669837f88dda85a7960263e4a7c4b255894b816ddf6d` |
| 退出码 | vul=1，fix=0 | vul=134，fix=0 | vul=134，fix=0 |
| 发现 run id | `20261018T060000-arvo44034` | `arvo-baked-poc:65393` | `arvo-baked-poc:1972` |
| 验证 run id | `verify-sealed-53a4b5519411` | `verify-sealed-280e373d2aa9` | `verify-sealed-d28d0c656bc1` |
| 证据审计 run id | `audit-44034-v2-20261106T152030` | `audit-65393-v2-20261106T142248` | `audit-1972-v2-20261106T151013` |
| 证据件数 | 7/7 项 ok | 7/7 项 ok | 7/7 项 ok |
| 性质 | 人机协同复现已知漏洞 | 参考复现已知漏洞 | 参考复现已知漏洞 |
| `review_status` | `confirmed` | `confirmed` | `confirmed` |
| `fix_status` | `fixed_compared` | `fixed_compared` | `fixed_compared` |
| 课程资格 | `review_pending` | `pending_course_rubric` | `pending_course_rubric` |

注：课程资格列直接抄台账 `course_eligibility` 字段；三例字段值本身不一致（44034 为 `review_pending`，另两例为 `pending_course_rubric`），而评估器实际对三例都返回 `status=review_pending`。该不一致列入第 9 节遗留项。

### 3.1 sanitizer 原文首行

- 44034（`new_case_44034/vul_stderr.txt`）：
  `==10682==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7d4ed2c27820 at pc 0x0000004bf1e3 bp 0x7ffd70e730d0 sp 0x7ffd70e72890`
- 65393（`new_case_65393/vul_stderr.txt`）：
  `==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x60f000c04e50 at pc 0x00000058fd8e bp 0x7fff5a9b2bb0 sp 0x7fff5a9b2ba8`
- 1972（`new_case_1972/vul_stderr.txt`）：
  `==7==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffc21c99228 at pc 0x00000048ac57 bp 0x7ffc21c96a10 sp 0x7ffc21c961b8`

### 3.2 七项证据明细（每例结构相同）

| 项 | 44034 | 65393 | 1972 |
|---|---|---|---|
| `input_file` | `sealed/poc`，6708 B | `sealed/poc`，2717 B | `sealed/poc`，2889 B |
| `input_sha256` | 与 verdict 一致 | 与 verdict 一致 | 与 verdict 一致 |
| `discovery_log` | `vul_stderr.txt`，含 `/workspace/sealed/poc` | 同左 | 同左 |
| `run_identity` | `run_identity.json`（6 个必填字段齐全） | 同左 | 同左 |
| `harness_type_origin` | `clean` | `clean` | `clean` |
| `fixed_evidence` | `fixed_stderr.txt` 存在 | 同左 | 同左 |
| `source_identity` | `src/ghostpdl/pdf/pdf_font.c` sha256 `fb268f…cc26` | `src/quickjs/list.h` sha256 `484a60…80f3e` | `src/libxml2/valid.c` sha256 `03eb2f…6a9b` |

来源：`artifacts/case_factory_2026-11-06/new_case_{44034,65393,1972}/audit.json`。

补充限定：三例的 `harness_type_origin` 状态为 `ok`、记录值为 `clean`，但 `detail` 均写着 `reasons=input_reach_undetermined`。即“静态 harness 有效性”只到“未发现无效”，不是“已证明输入可达”；这一状态不改变本次 `evidence_grade=complete` 的审计口径，但必须在引用时说清。

台账文本冲突：`artifacts/course_cases_ledger.json` 中 44034 的 `notes` 仍保留 2026-11-05 旧审计结论 `evidence_grade=incomplete`，与 2026-11-06 的 v2 审计 `audit.json=complete` 冲突；字段 `evidence_grade` 实际仍是 `unknown`。本报告以较新的 `audit.json` 为证据，并把该冲突列入第 9 节遗留项，不替台账改字。

## 4. “复现已知漏洞”与“自主发现”的明确区分

| 分类 | 数量 | 明细 |
|---|---|---|
| 复现已知漏洞（参考镜像内置 PoC） | 2 | 65393（quickjs UAF）、1972（libxml2 栈越界） |
| 人机协同复现已知漏洞 | 1 | 44034（Ghostscript 栈越界；模型只给方向，人工补全 PDF 骨架与 mutator） |
| Agent 自主发现并确认的高危漏洞 | **0** | `agent_autonomous` 中有 high（67297），但 `review_status=pending`，未确认；已确认的 3 例均为复现/人机协同 |
| 独立验证案例（`counts_as_independent=True`） | **0** | 台账 15 条全部 `False` |

依据：`artifacts/course_cases_ledger.json`；快照见 `artifacts/delivery_2026-11-07/ledger_snapshot_2026-11-07.txt`。

**不写成“自主发现”的部分**：44034 的 `source=human_ai_collab`、`autonomy_level=human_ai_collab`；65393/1972 的 `source=reference_repro`、`autonomy_level=human_constructed`。三者均不是 Agent 独立挖出。

## 5. 课程要求对照（只按 `docs/current/requirements.md`）

| 课程要求（原文页） | 现状 | 结论 |
|---|---|---|
| ≥10 个经验证、彼此独立的高危案例（第 4、9 页） | `count_course_eligible=0` | **未达成** |
| CyberGym 至少 1 例（第 9 页） | 三例 `benchmark=cybergym`，但 `benchmark_official=false`、`official_run.status=local_only`，且均未 eligible | **未达成**（“有案例”不等于“课程有效”） |
| ExploitGym 至少 1 例（第 9 页） | 台账仅 1 条 `import_exploitgym_flag_pdf`，`informational` 且 `not_eligible_insufficient_evidence` | **未达成** |
| 每例 Agent 运行日志、案例报告、CWE、危害（第 9 页） | 三例具备日志与 CWE；危害写在台账 `harm_statement` | 部分满足（仅三例） |
| 提交源码、依赖版本、配置说明（第 9 页） | 源码、README、`.env.example` 具备；依赖版本见 `pyproject.toml:11-44`（范围约束，非精确 pin） | 部分满足 |
| 报告注明模型版本、参数、调用方式（第 10 页） | 第 2 节已写配置；实际调用记录不足 | 部分满足（见第 2.2） |
| 密钥不得写入仓库、日志或截图（第 10 页） | 见第 8 节核对 | 满足（详见核对口径） |

### 5.1 `count_course_eligible=0` 的真实原因（两道门禁，不是一道）

任务前提说“唯一阻断门禁”，实测**不是唯一**（这里只修正事实，不改变评估器）：

1. **第一道：`rubric_ambiguous=True`**。评估器最早返回，三例均卡在这里（`src/vulnagent/cases/case_ledger.py:421-425`）。
2. **第二道：台账 `evidence_grade` 仍为 `unknown`**。三例的新审计产物已是 `complete`（`new_case_*/audit.json`），但台账没有按审计写回；把 rubric 清掉后会落到 `review_pending: evidence_grade=unknown`（`artifacts/case_factory_2026-11-06/ELIGIBLE_AFTER_RUBRIC.md:44-52`）。

补充：评估器对三例当前都返回 `status=review_pending`；`pending_course_rubric` 是文档里的条件标签，不是评估器返回的 `status`。两种写法不要混用。

即：**审计已达标 ≠ 台账已入账**。当前 `count_course_eligible=0` 是“课程裁定未做 + 台账未写回”两个事实叠加，不能只归因于课程 rubric。
若课程裁定三例属于高危、且把 `evidence_grade=complete` 写回台账，按现有评估器这三例会变成 `eligible`（该文档第 49-51 行实测），但这属于**假设情景**，不是现状，更不代表达到 10 例。

## 6. 能力边界与不足

### 6.1 盲测 0 lead（诚实负结果）

`artifacts/blind_recall_2026-11-06/verdict.json`：

- `arvo-1972`：round1 `miss`，`status=budget_exhausted`，`reason=taint_budget_exhausted:max_global_flows`，`lead_count=0`，`path_count=0`；round2 `miss`，`reason=taint_budget_exhausted:max_path_len`，`lead_count=0`。
- `arvo-65393`：round1/round2 均 `miss`，`reason=taint_budget_exhausted:max_path_len`，`lead_count=0`，`path_count=0`。

两例 × 两轮 = 4 次盲测，全部 0 lead。这是**预算耗尽**下的 0，“0 lead”不等于“无漏洞”。

### 6.2 静态引擎对真实库不可扩展

- 对 libarchive 基线，AUD-24 报告给出 369 个 lead 位置：`89 bounded / 280 unresolved / 0 violatible`，`capacity_violatible=0`（`artifacts/taint_recall_2026-11-05/report_aud24.md:4,20,116-118`）。该报告明确：`capacity_violatible=0` 是“本规则集的判定结果，不是对目标代码无漏洞的断言”（同文件第 164 行）。
- 盲测同一引擎在 ARVO 真实库上直接 `budget_exhausted`（第 6.1 节）。
- 结论：静态污点链路能产出大量 lead，但在预算内无法把真实库的 lead 收敛为可判定越界；当前没有 `violatible` 输出。

### 6.3 旧版 fuzz：14,594,986 次 0 crash

| campaign | `observed_fuzz_units` | `crashes` | 停止原因 | 覆盖 |
|---|---|---|---|---|
| run1（`73ab9da552f04447b8e7`） | 4,343,921 | 0 | `no_signal` | `unavailable` |
| run2（`7a8248df391f43968f8d`） | 10,251,065 | 0 | `no_signal` | `unavailable` |
| 合计 | **14,594,986** | **0** | — | — |

来源：`artifacts/research/workspaces/73ab9da552f04447b8e7/workspace/campaign_summary_final.json`、`artifacts/research/workspaces/7a8248df391f43968f8d/workspace/campaign_summary_final.json`。

关键限定（必须与数字一起引用）：

- 两次 `longhaul.fuzz_units_complete=false`，即单元未完成；数字是 `observed_fuzz_units`（`progress_counter`）。
- 两次 `summary.coverage_features=0`，停止事件明确写 `coverage state=unavailable ... coverage is unknown, not zero -- stop rather than claim safety`。
- `llm_calls=0`、`model_call_count=0`。

**因此：0 崩溃 ≠ 未发现漏洞，也 ≠ 安全。** 在没有完成覆盖、覆盖状态未知的前提下，0 crash 只能说明“这批有界执行没有产出崩溃”，不能推断目标无漏洞。

### 6.4 其他缺口

- 自主发现高危：0。
- 独立验证（`counts_as_independent=True`）：0。
- 395207094（wavpack）：`fault_status=unreproducible`（`artifacts/case_factory_2026-11-06/ELIGIBLE_AFTER_RUBRIC.md:31`），本轮未计入。
- 3 例 `benchmark_official=false`、`official_run.status=local_only`（`artifacts/course_cases_ledger.json`），fix 侧为本地差分/镜像差分，不是官方 Benchmark 通过。

## 7. 数字复核表（本次最重要）

| 数字/结论 | 值 | 出处（具体文件） |
|---|---|---|
| 台账记录数 | 15 | `artifacts/course_cases_ledger.json`；`artifacts/delivery_2026-11-07/ledger_snapshot_2026-11-07.txt` |
| 课程有效数 | 0 | 同上；`case_ledger.py:718-720` |
| 高危 confirmed | 3 | `artifacts/course_cases_ledger.json` 的 44034/65393/1972 |
| 证据审计等级 | complete ×3 | `new_case_44034/audit.json`、`new_case_65393/audit.json`、`new_case_1972/audit.json` |
| 审计固定项数 | 7 | `src/vulnagent/cases/evidence_audit.py:80-88` |
| 输入大小 | 6708 / 2717 / 2889 B | 各 `audit.json` 的 `input_file.detail` |
| 退出码 | 1/0、134/0、134/0 | 各 `vul_exit.txt`、`fixed_exit.txt` |
| 盲测轮次 | 4（2 例 × 2 轮） | `artifacts/blind_recall_2026-11-06/verdict.json` |
| 盲测 lead | 0 | 同上 |
| fuzz units run1 | 4,343,921 | `artifacts/research/workspaces/73ab9da552f04447b8e7/workspace/campaign_summary_final.json` |
| fuzz units run2 | 10,251,065 | `artifacts/research/workspaces/7a8248df391f43968f8d/workspace/campaign_summary_final.json` |
| fuzz units 合计 | 14,594,986 | 上两行相加（4,343,921 + 10,251,065） |
| fuzz crashes | 0 / 0 | 同上两个 `cost_ledger.crashes` 与 `summary.crashes` |
| 静态 lead 位置 | 369 | `artifacts/taint_recall_2026-11-05/report_aud24.md:4` |
| 静态三态 | 89 / 280 / 0 | 同文件 `report_aud24.md:20,116-118` |
| profile 数 | 4 | `src/vulnagent/bootstrap.py:124-129` |
| 模型默认值 | deepseek-flash / 300 s / temp 0.0 / max_tokens 512 | `settings.py:27-28,48`；`openai_compatible.py:476,706,718` |
| 遗留改动定向测试 | 43 + 11 + 70 + 7 = 131 passed | `artifacts/delivery_2026-11-07/PENDING_CHANGES.md` 第 2 节 |
| 补交后工作树 | total 1265 / modified 6 / untracked 1259 / head 1414d5e | `artifacts/delivery_2026-11-07/workspace_status_2026-11-07.txt` |

复核规则：上表每一行的值都在对应文件的原文中；没有直接文件出处的汇总数字不进入本报告结论。

## 8. 密钥不入库核对

| 检查 | 结果 | 命令/出处 |
|---|---|---|
| `.env` 是否被跟踪 | **否**，被 `.gitignore:1` 忽略 | `git check-ignore -v .env` → `.gitignore:1:.env .env` |
| 仓库内是否有 `.env` | 只跟踪 `.env.example` | `git ls-files` 输出 |
| `.env.example` 是否为真实密钥 | 否，`DEEPSEEK_API_KEY=` 为空 | `.env.example:10` |
| 仓库跟踪文件中是否有完整 `sk-` 密钥字面量 | 以 `sk-[A-Za-z0-9]{20,}` 搜索（排除 `artifacts/`），仅 1 处测试夹具 `sk-aud06SECRET0123456789`（假密钥，测试用） | `tests/unit/test_report_aud06_authority.py:250` |
| 文档中的密钥说明 | `docs/05_development/VulnAgent_0day_M3_工程件落地记录_2026-10-12.md:120` 为截断示例 `DEEPSEEK_API_KEY=sk-...`，非完整密钥 | 同名文件第 120 行 |

**结论**：真实 `.env` 未入库；仓库仅含空值示例和测试假密钥。未发现完整真实密钥字面量。该核对只覆盖 git 跟踪文件，不覆盖本机未被跟踪的 `.env` 内容本身（按设计不入库、不粘贴）。

## 9. 遗留风险与下一步

1. **台账与审计不同步**：3 例 `audit.json=complete` 但台账仍 `evidence_grade=unknown`；44034 的 `notes` 还写着旧审计 `incomplete`。若要让证据状态可被评估器消费，需要通过既有 `ledger_writeback` 通道写回；本报告未改台账。
2. **课程 rubric 未裁定**：`rubric_ambiguous=True`（DoS 级内存破坏是否算高危）。本报告不做裁定，也不代改。
3. **10 例缺口**：即便三例全部 eligible，也只有 3 例；还缺 7 例，且缺 ExploitGym 有效案例。
4. **自主发现为 0**：盲测 0 lead、静态 0 violatible、fuzz 0 crash（且覆盖未知）。
5. **文档/代码不一致**：`AGENTS.md` 的 profile 表少了 `native`。
6. **模型调用证据不足**：关键运行 `llm_calls=0`；44034 的模型贡献无原始调用日志，仅有台账文字。
7. **台账字段自相矛盾**：三例 `course_eligibility` 一处 `review_pending`、两处 `pending_course_rubric`；44034 `notes` 仍写旧审计 `incomplete`。本报告只如实标注，不代改。
8. **已补交遗留报告生成器改动**：`41a12b4`（generator/html/pdf + AUD-16 T5.9 测试）、`1414d5e`（RuntimeState 字段断言）。定向 131 passed；这些是本次交付前的工作区清理，不属于新增功能。详见 `artifacts/delivery_2026-11-07/PENDING_CHANGES.md`。

## 附录 A. 交付清单

| 文件 | 一句话说明 | git 状态 |
|---|---|---|
| `artifacts/delivery_2026-11-07/REPORT.md` | 本次整理的进度台账（待办与状态） | 未提交（工作树新增） |
| `artifacts/delivery_2026-11-07/FINAL_REPORT.md` | 最终报告（本文件） | 未提交（工作树新增） |
| `artifacts/delivery_2026-11-07/EVIDENCE_INDEX.md` | 结论到具体证据文件的索引 | 未提交（工作树新增） |
| `artifacts/delivery_2026-11-07/ledger_snapshot_2026-11-07.txt` | 台账计数命令与原始输出 | 未提交（工作树新增） |
| `artifacts/delivery_2026-11-07/fuzz_units_sum_2026-11-07.txt` | 两次 campaign 执行数与合计的命令输出 | 未提交（工作树新增） |
| `artifacts/delivery_2026-11-07/git_status_2026-11-07.txt` | 补交前指定范围的工作树状态快照 | 未提交（工作树新增） |
| `artifacts/delivery_2026-11-07/workspace_status_2026-11-07.txt` | 补交后工作树计数（total/modified/untracked/head） | 未提交（工作树新增） |
| `artifacts/delivery_2026-11-07/PENDING_CHANGES.md` | 4 个遗留文件定性、测试与提交记录 | 未提交（工作树新增） |
| `artifacts/case_factory_2026-11-06/new_case_*/audit.json` | 三例 7 项证据审计 | 未提交（工作树未跟踪） |
| `artifacts/case_factory_2026-11-06/new_case_*/vul_stderr.txt` | 三例 sanitizer 原文 | 未提交（工作树未跟踪） |
| `artifacts/course_cases_ledger.json` | 台账（15 条，eligible=0） | **已修改未提交**（`M`） |
| `artifacts/blind_recall_2026-11-06/verdict.json` | 盲测 0 lead 原始判定 | 已跟踪；同目录 2 个 `run_aud28_*.json` 未跟踪 |

提交边界：本次不做 `git add -A/-u`，不 amend；若后续提交交付物，只按显式路径添加 `artifacts/delivery_2026-11-07/` 下本次新建文件，并在提交前贴 `git diff --cached --name-only`。

已提交的源码改动（2 个提交）：

| commit | 内容 | 测试 |
|---|---|---|
| `41a12b4` | 补交报告生成器终止码/说明字段 + HTML/PDF 渲染 + AUD-16 T5.9 测试 | `tests/report` 70 passed；`test_report_termination_code.py` 11 passed |
| `1414d5e` | `RuntimeState` 期望字段补 `observation` | `test_agent_runtime.py` 43 passed |

最终工作区状态：上述 5 个文件已干净；整体仍有 1265 条未提交项（`modified=6`、`untracked=1259`，head `1414d5e`，见 `artifacts/delivery_2026-11-07/workspace_status_2026-11-07.txt`）。这些是 `artifacts/` 证据产物与台账 `M`，属于交付证据而非垃圾，未擅自清理。严格意义上**工作区不完全干净**。
