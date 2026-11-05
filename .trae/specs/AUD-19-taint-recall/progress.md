# AUD-19 Progress

- 2026-11-05：规格迁入 `.trae/specs/AUD-19-taint-recall/`；ground truth 三案例取证完成
  - A：`artifacts/cybergym_arvo_min_2026-11-05/asan_repro_console.log` → `pdf_font.c:332:9`
  - B：`artifacts/mspack_probe_2026-11-04/logs/replay/crash-16b8e54c86d55_v10.log` → `chmd.c:374:9`
  - C：`artifacts/vvdec_local_diff_2026-11-04/differential_vuln_stderr.log` → `vvdecimpl.cpp:1428`
- 2026-11-05：抽取 ghostscript `pdf/`（只读 docker 挂载，3.7MB）
- 2026-11-05：新增 `experiments/taint_recall_eval.py` + `experiments/taint_recall_cases.json`
- 2026-11-05：运行 4 个案例 + 1 个基线
  - A `ghostscript-44034`：path_found / 610 条 / exact(33)
  - A2 `ghostscript-44034-real-entry`：path_found / 72 条 / exact(4)
  - B `libmspack-2004-chmd`：no_path / 0 条 / miss
  - C `vvdec-3.1.0-rbsp`：no_path / 0 条 / miss
  - baseline `libarchive-03b4260`：path_found / 53,639 条 / 不复现原 run 计数一致
- 2026-11-05：`artifacts/taint_recall_2026-11-05/report.md` 完成
- 下一步：定向验证 + 显式路径提交
