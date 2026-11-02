# AUD-02 验收清单（路线 A）

- [x] 扫描归档只创建正式 Task，`TaskStatus` 迁移只发生在 `core/orchestrator.py`；`testlab/llm_vuln_scanner.py` 零 `update_task(status=...)`、零 `save_context(`、零 `report_generator.generate`。
- [x] `POST /scans/{id}/archive` 为同步语义，重复/并发调用返回同一 `task_id`，Task 数不增长；FAILED 终态默认 `report_available=False`，不静默重建；显式 `retry=true` 才创建新 Task 并保留旧 Task 历史。
- [x] `LLMVulnerabilityAgent` 只读 durable `scan.json`，产出全 `CANDIDATE` findings 与 `TOOL_RESULT` Evidence；输入缺失/artifact 篡改失败关闭。
- [x] 每条扫描证据 `source=llm_vulnerability_scanner`、`created_by=llm_vulnerability`、`artifact_path` 相对 `artifacts/`、`data["artifact_sha256"]` 与文件一致。
- [x] `evidence_fingerprint` 只有一份实现，`EvidenceStore._fingerprint` 与 `scan_record` 均调用它。
- [x] 新 metadata 键 `origin`/`lifecycle`/`llm_scan_id` 在 `Orchestrator.run` 之前写入，续跑不触发 `identity_mismatch`。
- [x] `analysis_mode=="llm_vulnerability"` 路由为 `PLANNER → LLM_VULNERABILITY → VERIFICATION → REVIEWER → REPORT → FINISH`；既有模式路由不变；多模式冲突失败关闭。
- [x] 报告含 `llm_vulnerability_scan` 投影（来自 scan 级 Evidence），无扫描证据的任务不出现该键。
- [x] scanner-origin finding：仅当 replay 层同时 `fault_reproduced=True` 且 `fix_validated=True` 才计入 `case_pack_complete_count`；仅规则层 CONFIRMED 不计；报告标 `authority="llm_probe"`。
- [x] API：不存在 scan/记录 → 404；未完成 → 409；非法输入 → 400；`archived_task_id` 在归档后等于 `task_id`。
- [x] `Orchestrator.attach_metadata` 仅允许终态 Task，运行中抛 `RuntimeError`；acceptance 与 poc 不再直接 `update_task`。
- [x] `evaluate_course_eligibility(source=llm_model_probe)` 返回 `not_eligible_llm_model_probe`；既有判定不变。
- [x] 迁移 CLI 支持 dry-run/apply/verify/rollback；apply 幂等；结果写入 `artifacts/llm-vulnerability/migration-<ts>.json`，同时含 dry-run 与 apply 计数。
- [x] 架构测试把 Task 生命周期写入边界与 `save_context` 允许清单变成不变量，并有自检用例。
- [x] 定向 pytest 全绿；未跑全量 pytest；未改 `verification/` 判定、授权边界、settings 默认值、`.env`；无 git 写操作。
