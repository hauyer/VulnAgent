# AUD-14 Tasks

> 每个任务完成即跑定向测试；不做 git 写操作；历史目录只读。

## T1 审计器骨架与数据结构

- 文件：`src/vulnagent/cases/evidence_audit.py`
- 内容：`EvidenceItem` / `CaseEvidenceAudit` / `CaseSpec`（dataclass，frozen）；常量 `STATUS_*`、`GRADE_*`；`as_dict()` 输出 spec 定义的结构。
- 验收：`python -c "import vulnagent.cases.evidence_audit"` 通过；无新依赖。

## T2 单项检查（7 项）

- 文件：同上
- 内容：
  - `_check_input_file`、`_check_input_sha256`（复用 `case_ledger._is_sha256` 与 `content_manifest.sha256_file`）；
  - `_check_discovery_log`（指针存在性 + 全部签名标记 + 输入绑定标记）；
  - `_check_run_identity`（文件存在 + 必需字段，或推导对象带 `derived_from`）；
  - `_check_harness_type_origin`（实跑 `static_harness_validity`，并要求 metadata 中带 `gate_source`/`evaluated_at`）；
  - `_check_fixed_evidence`（存在 + 同输入绑定 + 无 `ERROR: AddressSanitizer`）；
  - `_check_source_identity`（记录哈希 vs 实测；前缀按 spec 处理）。
- 验收：临时目录构造 7 项 ok 的最小案例 → 全部 `ok`。

## T3 Grade 汇总

- 文件：同上
- 内容：`_grade(items)`：任一 `mismatch`/`missing` → `incomplete`；否则任一 `undetermined` → `unknown`；否则 `complete`。`grade_reasons` 列出触发项。
- 验收：单测断言三种分派顺序（`mismatch` 优先于 `undetermined`）。

## T4 推导身份 + 静态门禁 + 指针 overlay

- 文件：同上
- 内容：
  - `derive_run_identity(spec, record, gate) -> (payload, missing_fields)`：仅从记录字段与实测哈希填充；`field_sources` + `derived_from`；不可得字段进 `unavailable_fields`；
  - `repair_case(spec, audit, out_dir)`：写 `repairs/<case>/run_identity.json`、`pointer_repair.json`（old/new/sha256/匹配依据），**不写历史目录**；
  - 16-hex 前缀：仅当前缀与实测一致时写 `sha256_repair.json`。
- 验收：单测断言 `derived_from` 非空、`gate_source=static_harness_validity`、`evaluated_at` 存在；去掉推导依据时 `run_identity` 为 `missing`。

## T5 CLI / `__main__` 入口

- 文件：同上（模块内 `main(argv)` + `if __name__ == "__main__"`）
- 参数：`--cases`、`--out`、`--repair`；退出码 0/2/3。
- 验收：`python -m vulnagent.cases.evidence_audit --cases <tmp>/cases.json --out <tmp>/out` 生成逐例 JSON + summary。

## T6 五例实跑与产物

- 文件：`artifacts/evidence_audit_2026-11-03/cases.json`（案例描述）+ 逐例 JSON + `summary.json` + `summary.md` + `repairs/`
- 内容：uavs3d ×2、libmspack ×1、vvdec ×2 先 raw 审计，再 `--repair` 重跑。
- 验收：汇总表 5 行齐全；每个"已修复项 / 仍缺项"都有对应 repair 记录或 `problems` 文本。

## T7 单测

- 文件：`tests/unit/test_evidence_audit.py`
- 内容：正向 1 例 + 负向 4 例（见 spec「测试」），全部用 `tmp_path`，不依赖仓库历史产物。
- 验收：`pytest tests/unit/test_evidence_audit.py -q` 全绿，断言只新增不弱化。

## T8 回归

- 命令：
  - `python -m pytest tests/unit -k "evidence or case" -q`
  - `python -m pytest tests/architecture -q`
- 验收：红灯即修实现，不放宽断言。
</content>
