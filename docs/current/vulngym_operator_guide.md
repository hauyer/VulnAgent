# VulnGym 批量操作手册（2026-11-15）

## 0. 环境

```powershell
cd D:\课程设计小学期\VulnAgent
.\.venv\Scripts\Activate.ps1
```

VulnGym batch 是静态定位，不需要 Docker 或 8000 服务；需要联网下载源码时加
`--allow-downloads`。

## 1. 看还有哪些 report

```powershell
python scripts\list_vulngym_candidates.py --limit 30
```

只显示已有源码缓存：

```powershell
python scripts\list_vulngym_candidates.py --cached --cache artifacts\course_exam\2026-11-14-vulngym-big20\source_cache --cache artifacts\course_exam\2026-11-14-vulngym-fresh10\source_cache --limit 30
```

建议一次选 **5–10 个 report**，不要一次 20 个；23 个 entry 可能跑 1 小时。

## 2. 跑一批

```powershell
python scripts\run_vulngym_batch.py `
  --reports GHSA-AAAA-BBBB-CCCC,GHSA-DDDD-EEEE-FFFF `
  --allow-downloads
```

有缓存时：

```powershell
python scripts\run_vulngym_batch.py `
  --reports GHSA-AAAA-BBBB-CCCC,GHSA-DDDD-EEEE-FFFF `
  --offline-cache artifacts\course_exam\2026-11-14-vulngym-big20\source_cache
```

也可以把 ID 写成文件，每行一个：

```powershell
python scripts\run_vulngym_batch.py --reports-file reports.txt --allow-downloads
```

输出会在：

```text
artifacts/course_exam/<UTC时间>-vulngym/
  manifest.json
  findings.jsonl
  evaluate/eval_report.json
  decision_traces/
```

## 3. 看命中

`run_vulngym_batch.py` 结束会打印：

```text
=== VulnGym summary ===
hits: 1
  HIT GHSA-...
```

也可以直接看：

```powershell
Get-Content artifacts\course_exam\<run>\manifest.json -Raw |
  ConvertFrom-Json | Select-Object n_findings,covered_report_ids
```

只有 `covered_report_ids` 里的 report 才算官方 evaluator 命中；`covered` 为空就是这批
没有命中，不要把 findings 数量当命中数。

## 4. 命中后刷新样例库 / Word

```powershell
python scripts\build_examples.py
python scripts\make_stage_report_docx.py
```

Word 会重新生成：

```text
artifacts/VulnAgent_stage_report_2026-11-14.docx
```

注意：Word 里的 VulnGym 统计目前是脚本中的固定数字；新增命中后需要把
`scripts/make_stage_report_docx.py` 里的 `69`、`8/69`、命中列表改成最新值，再运行。
如果希望我改成自动读 manifest，告诉我即可。

## 5. 工程门禁

```powershell
python -m pytest tests\benchmark_course -q
python -m pytest tests\contracts tests\architecture -q
```

当前基线：

```text
255 passed, 1 skipped
109 passed
```

## 6. 当前命中与缓存

当前 VulnGym：**8/69 样本命中 + 1 个 cross-report（PCHC）**

```text
GHSA-75HX-XJ24-MQRW  n8n-mcp
GHSA-MQ4R-H2GH-QV7X  Flowise
GHSA-5F53-522J-J454  Flowise
GHSA-H6GW-8F77-MMMP  WeKnora
GHSA-XC7W-V5X6-CC87  openclaw
GHSA-PCHC-86F6-8758  openclaw（cross-report）
```

常用缓存：

```text
artifacts/course_exam/2026-11-14-vulngym-big20/source_cache
artifacts/course_exam/2026-11-14-vulngym-fresh10/source_cache
```

## 7. 注意

- 不要用 `artifacts/course_exam` 作为 `--history-root` 跑重复样本；默认会写到
  `<out>-history`。
- 一个 batch 的 report 数量控制在 5–10 个；超过 10 个容易跑很久。
- `scripts/run_vulngym_batch.py` 只负责跑和打印命中，不自动改 Word；
  Word 刷新见第 4 节。
