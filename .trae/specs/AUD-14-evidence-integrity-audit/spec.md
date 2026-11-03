# AUD-14 证据完整性审计器 Spec

## Why

5 个真实 longhaul 案例（uavs3d ×2、libmspack ×1、vvdec ×2）已经能出报告，但"证据可核验"这一层靠人工叙述，机器读不出结论：

- `replay_job.discovery_log_path` 指向 `build/crash_replay.log`，该文件在案例目录中已不存在；
- 三个 longhaul 目录都没有 `run_identity.json`，运行身份只以文字 id 写在 `verdict.json` / `replay_job.json`；
- `type_origin` 只有静态门禁的结论，没有落进任何 run metadata，正式门禁读不到就判 `unknown` 并阻断 CONFIRMED；
- 部分记录（libmspack 的 `input_sha256: a65cf523f82caad0`、`vuln_sources_sha256`）只有 16-hex 前缀，而 `case_ledger._is_sha256`（L326-329）只收 64-hex，台账第 7 步（L390-391）必然拦下；
- 历史记录的 `evidence_grade` 缺省 `unknown`，缺少"由已核验原始产物推导 complete/incomplete"的程序化路径。

本 spec 只解决**证据可核验性**：把上述缺口逐项判成 `ok / missing / mismatch / undetermined`，能由既有产物推导的做推导（标注来源），推导不了的如实标缺。**不放宽任何判定门槛**。

## 红线与边界

- 不改 `case_ledger._ineligibility_reason` / `_is_sha256` / `evaluate_course_eligibility` 一行；
- 不动 `cases/case_pack.py`（另一会话负责其 fail-open）；
- 不改 `verification/` 判定分支、授权边界、`.env`、settings 默认值；
- 历史案例目录**只读**：不原地改写 `verdict.json` / `replay_job.json`，不复制/重命名/拼接日志；
- 所有产物只写 `artifacts/evidence_audit_2026-11-03/`；
- 不跑 Docker、不 pull、不装依赖、不做任何 git 写操作。

## 输入

审计器的输入是**案例描述文件**（JSON，一次可含多例）+ 案例根目录：

```json
{
  "schema_version": "evidence-audit-cases/1",
  "cases": [
    {
      "case_id": "uavs3d_demulate_bitstream264",
      "case_root": "artifacts/uavs3d_longhaul_2026-10-15",
      "record": {"file": "verdict.json", "pointer": "replay_job"},
      "input_path": "workspace/replay/discovery_crash.bin",
      "recorded_input_sha256_source": "verdict.json:replay_job.input_sha256",
      "source_root": "workspace/src/uavs3d",
      "fixed_source_root": "workspace/src/buildtree-fixed",
      "discovery_log_candidates": ["workspace/replay/sprint_A.log"],
      "discovery_signature_markers": ["bitstream.c:264", "dec_bs_demulate"],
      "discovery_input_markers": ["discovery_crash.bin"],
      "fixed_log_candidates": [],
      "fixed_signature_markers": [],
      "harness_path": "workspace/harness/uavs3d_fuzzer.c",
      "harness_known_entries": ["uavs3d_create", "uavs3d_decode"],
      "harness_non_void_entries": ["uavs3d_create"]
    }
  ]
}
```

字段语义：

| 字段 | 含义 |
|---|---|
| `record` | 权威记录与其 JSON 指针（`verdict.json` 顶层或 `replay_job` 子对象）。缺失字段即视为无记录 |
| `input_path` | 案例触发输入（相对 `case_root`） |
| `override_input_sha256` | 记录值与 `record` 不一致时显式覆盖（如 uavs3d 第二例复用同一 `replay_job` 但输入是 1-byte PoC） |
| `source_root` / `fixed_source_root` | 记录的 `vuln_sources` / `fixed_sources` 相对路径的磁盘根 |
| `discovery_log_candidates` | 允许用于指针修复的候选日志；必须逐个验证 |
| `discovery_signature_markers` | 日志必须包含的崩溃位置/符号（全部命中才算通过） |
| `discovery_input_markers` | 日志中的输入名提示（**仅作辅助说明**，不构成绑定） |
| `fixed_log_candidates` / `fixed_signature_markers` | 修复侧日志候选与必须命中的"同输入已执行"标记 |
| `harness_*` | 静态门禁的 harness 文件、已知入口、非 void 入口（用于 `input_reaches_known_entry`） |

## 输出数据结构

逐例 JSON（`<out>/<case_id>.json`）：

```json
{
  "schema_version": "evidence-audit/1",
  "case_id": "...",
  "case_root": "...",
  "audited_at": "2026-11-03T...Z",
  "evidence_grade": "complete | incomplete | unknown",
  "grade_reasons": ["..."],
  "items": [
    {
      "key": "input_file",
      "status": "ok | missing | mismatch | undetermined",
      "required": true,
      "recorded": "...",
      "resolved": "...",
      "detail": "...",
      "repaired": false,
      "problems": ["..."]
    }
  ],
  "missing": ["input_sha256", ...],
  "mismatch": ["discovery_log", ...],
  "undetermined": ["fixed_evidence", ...],
  "repaired_items": ["discovery_log", ...],
  "still_missing": ["..."],
  "repairs": [{"kind": "pointer" | "run_identity" | "sha256", "path": "...", "detail": "..."}]
}
```

汇总表（`<out>/summary.json` + `<out>/summary.md`）：案例 / 各 item 状态 / grade / 缺失项 / 已修复项 / 仍缺项。

审计项（固定 7 项，全部 `required=True`）：

1. `input_file` — 触发输入文件是否存在；
2. `input_sha256` — 记录值是否为 64-hex 且与实测一致（16-hex 前缀在未修复态判 `mismatch`）；
3. `discovery_log` — 记录的日志指针是否存在，且同时命中签名与**内容级输入绑定**
   （`Running:` / `Test unit written to` 引用的稳定路径，其当前字节与记录输入一致；
   仅有文件名或只引用 `_run.bin` 这类可变占位路径不算绑定）；
4. `run_identity` — `run_identity.json` 存在且含必需身份字段（或由可追溯来源推导且带 `derived_from`）；
5. `harness_type_origin` — 对现有 harness 实跑静态门禁得到 `type_origin`，并已连同 `gate_source`/时间写入 run metadata；
6. `fixed_evidence` — 修复侧日志存在、绑定同一输入、且无 ASan 错误；
7. `source_identity` — 记录的源码身份（文件哈希或归档哈希）有对应产物且哈希一致。

## Grade 定义与判定规则（不改既有语义）

沿用既有三值语义（`cases/case_ledger.py` 消费它：`incomplete` → `not_eligible_insufficient_evidence`，`unknown` → `review_pending`），**不新增第四值、不降级门槛**：

| grade | 别名 | 条件（对 7 个 required 项） |
|---|---|---|
| `complete` | A | 无 `missing`、无 `mismatch`、无 `undetermined`；每项均 `ok`（允许 `repaired=true`，但被修复项必须在 `problems` 保留原始缺陷记录） |
| `incomplete` | B | 至少一项 `mismatch`（记录与磁盘事实矛盾：哈希不符、日志无签名等）**或** 至少一项 `missing`（应有而实际不存在：文件、日志、身份、修复侧证据） |
| `unknown` | C | 无 `mismatch`、无 `missing`，但至少一项 `undetermined`（现有材料无法判定，例如日志未绑定输入、门禁无法判定） |

判定顺序固定为 `mismatch/missing → incomplete` 先于 `undetermined → unknown`，即**具体否定事实优先于信息不足**；`undetermined` 只在没有更具体结论时兜底。

单项状态语义：

- `ok`：可核验且通过；
- `missing`：应有而缺失（文件不存在、指针指向不存在、无任何推导依据）；
- `mismatch`：存在与记录矛盾的事实（哈希不符、16-hex 前缀被当成身份、日志存在但缺签名/缺输入绑定）；
- `undetermined`：材料存在但不足以判定（绑定信息缺失、门禁 `undetermined`）。

## "推导" vs "伪造"边界

允许推导（必须同时记录 `derived_from` 精确到文件 + JSON 指针/行，写入 repair 产物）：

| 情形 | 允许的动作 |
|---|---|
| 记录是 16-hex 前缀，且实测 64-hex 的**前 16 位与记录逐字符相同** | 把实测 64-hex 写入 repair 记录，标注 `derived_from=input_file`、`prefix_matches=true`；原前缀缺陷保留在 `problems` |
| 日志指针失效，且候选日志同时命中签名串，且其 `Running:`/`Test unit written to` 引用的稳定文件字节与记录输入一致 | 写 overlay 指针 `old → new` + 新日志 sha256 + 绑定输入路径/哈希对照 |
| `run_identity` 缺失，但 `verdict.json`/`replay_job.json` 已有 run_id/task_id/target_id/构建参数/输入路径 | 推导身份文件，逐字段写 `field_sources`，不可得的字段进 `unavailable_fields` |
| `type_origin` 未落 metadata | 对现有 harness 实跑 `static_harness_validity`，把结果连同 `gate_source=static_harness_validity`、`evaluated_at`、`harness_sha256` 写入推导身份 |

禁止（一律判 `missing`/`mismatch`，不得"补"成 ok）：

- 为不存在的日志计算/编造 sha256，或把 16-hex 前缀补零成 64-hex；
- 复制、改名、拼接其他轮次的日志冒充某输入的发现日志（即使崩溃位置相同，输入不同也不算）；
- 把引用 `/workspace/_run.bin` 等**不含内容摘要的占位路径**的日志绑定到某个 PoC；
- 仅凭日志正文里出现文件名（标题/注释）就认定绑定成功；
- 原地改写 `verdict.json` / `replay_job.json` / 任何历史文件；
- 修改 `_is_sha256`、grade 定义或 `_ineligibility_reason` 让旧数据过关。

## 复用

| 能力 | 来源 |
|---|---|
| 文件哈希 | `research/content_manifest.sha256_file` |
| 态 harness 静态门禁 | `automation/harness_validity.static_harness_validity` + `TYPE_ORIGIN_*` |
| 完整哈希判定（与台账同一口径） | `cases/case_ledger._is_sha256`（只读引用，不修改） |
| 运行身份字段 | `research/run_identity.RunIdentity` 的字段语义（`task_id/target_id/input_sha256/build_flags/fixed_commit` 等） |

不新建第二套 Agent、Task 生命周期、存储或报告框架；审计器是纯函数式读取 + 落盘 JSON 的工具。

## 入口

```text
python -m vulnagent.cases.evidence_audit --cases artifacts/evidence_audit_2026-11-03/cases.json \
    --out artifacts/evidence_audit_2026-11-03 [--repair]
```

- 默认只审计（读历史目录，不写历史）；
- `--repair` 先写 `repairs/<case>/`（指针对照、推导身份、哈希补全），再以 overlay 视图重跑并写修复后审计结果；
- 退出码：全部案例 `complete` → 0；存在 `incomplete` → 2；仅 `unknown` → 3。便于 CI/人工区分。

## 测试（`tests/unit/test_evidence_audit.py`）

正向：构造证据齐全的临时案例（输入 + 绑定日志 + 身份 + 门禁 + 修复侧 + 源码）→ `complete`。

负向（断言只许收紧）：

1. 指针指向不存在文件 → `discovery_log` 为 `missing`，整体 `incomplete`（不得静默 ok）；
2. 记录哈希为 16-hex 且无 repair → `input_sha256` 为 `mismatch`（不得当 64-hex 放行）；
3. 推导出的 `run_identity` 必须含非空 `derived_from`；去掉推导依据后该项必须 `missing`；
4. 日志存在但缺少输入绑定串 → `undetermined`，整体 `unknown`（不得判 `complete`）；
5. `--repair` 后：同内容哈希修复、指针 overlay、`gate_source` 与时间落盘，且原始 `problems` 仍保留。

## 影响文件

- 新增 `src/vulnagent/cases/evidence_audit.py`
- 新增 `tests/unit/test_evidence_audit.py`
- 新增产物目录 `artifacts/evidence_audit_2026-11-03/`（cases.json、逐例 JSON、summary.json/md、repairs/）

## 验收

- 5 例逐项审计落盘，汇总表可读；
- `pytest tests/unit -k "evidence or case" -q`、`pytest tests/architecture -q` 全绿；
- 断言只新增/收紧，放宽 0 处。
</content>
