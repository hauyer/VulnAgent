# AUD-13 Tasks

> 每个任务完成即跑定向测试；不做 git 写操作。

## T1 取证与探针

- 文件：`src/vulnagent/cases/case_pack.py:142-149`、`:343-344`、`:381-382`、`tests/unit/test_stage_f_report_and_case_pack.py:287-292`
- 内容：确认 `ok=False + problems=()` 走静默返回；探针输出 `raised= False`。
- 验收：探针与本 spec「Why」表一致；`git log -5 -- case_pack.py` 无相关修复提交。

## T2 fail-closed 实现

- 文件：`src/vulnagent/cases/case_pack.py:343-344`
- 内容：`not ok` 时若有 `problems` 照旧 extend；若为空则追加一条固定前缀 `integrity_unverifiable` 的问题（含 total/readable/hash_matches 数值与「不可判定即不可信」说明）。
- 验收：`python -c` 探针改为 `raised=True` 且消息含 `integrity_unverifiable`。

## T3 测试收紧

- 文件：`tests/unit/test_stage_f_report_and_case_pack.py`
- 内容：
  - 新增 `test_rejects_ok_false_with_empty_problems`（反向 1，断言 `integrity_unverifiable` 与三项计数）；
  - 新增 `test_integrity_none_field_is_not_rejected_by_this_rule`（反向 4，显式断言 `integrity=None` 的既有行为，仅作已知未修分支的可见性）；
  - 修改 `test_real_profile_still_passes` 夹具为 `IntegrityReport(total=1, readable=1, hash_matches=1, problems=())`，断言「不抛」不变。
- 验收：`pytest tests/unit/test_stage_f_report_and_case_pack.py -q` 全绿；`grep -c "pytest.mark.skip"` 仍为 0。

## T4 调用方回归

- 文件：`tests/unit/test_stage_d_case_pack_identity.py`、`tests/unit/test_r7_case_pack.py`、`tests/unit/test_r7_report_consumption.py`、`tests/report/test_report_llm_scan_projection.py`、`tests/unit/test_project_replay.py`
- 内容：确认带真实产物证据的正常案例 `validated` 仍为 True，无新增失败。
- 验收：上述定向用例全绿；若有失败先上报不改实现。

## T5 复核与补测（2026-11-05）

- 文件：`tests/unit/test_stage_f_report_and_case_pack.py`
- 内容：
  - 收紧 `test_rejects_when_integrity_not_ok`：断言原 problem 保留且不被 `integrity_unverifiable` 覆盖；
  - 新增 `test_claimed_ok_integrity_with_no_evidence_still_passes`：如实记录「空 evidence + 手工 ok=True」现状（本轮不修）。
- 验收：同一 pytest 命令连续两次全绿；`case_pack.py` diff 为 0 行。

