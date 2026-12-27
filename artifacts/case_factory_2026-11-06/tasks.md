# CASE-FACTORY-2026-11-06 任务

- [ ] T1 写 `INVENTORY.md`：清点表 + 两个数字 + 缺口分类 + 三分口径。
- [ ] T2 写 `run_case_factory.py`：案例 1 读 sealed 结果并写回；案例 2 跑 `SealedImageVerifier`（`research-base:m1` + 注入 docker runner，不传 `fix_image`）并写回。
- [ ] T3 运行脚本，落 `case1_writeback.json`、`case2_result.json`、`case2_writeback.json` 与 `work2/`。
- [ ] T4 校验：两个写回均为 `not_confirmed`；台账未改；sanitizer 原文与根因行可回查；证据 sha256 可复算。
- [ ] T5 写 `PROOF.md`：两条案例的复现步骤、sanitizer 原文、根因行、判定状态、写回拒绝点。
- [ ] T6 定向测试（可选）：`python -m pytest tests/unit/test_ledger_writeback.py -q`。
- [ ] T7 按显式路径提交，先贴 `git diff --cached --name-only`。
