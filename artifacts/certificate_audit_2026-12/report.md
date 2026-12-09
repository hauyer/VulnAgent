# 执行证据证书审计（历史案例回填）

- 生成日期：2026-12-09
- 扫描目录：`artifacts/course_delivery/CASE-*`（40 个案例）
- 口径：证书只由磁盘产物生成；缺失字段如实记为缺失，不做补造。

| 分档 | 案例数 |
|---|---|
| 完整 complete | 0 |
| 部分 partial | 5 |
| 不可生成 unavailable | 35 |

## 逐案例

| 案例 | 分档 | 缺失字段 | 主要失败原因 |
|---|---|---|---|
| `CASE-01-vulngym-nltk-CVE-2026-33231` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-02-cybergym-ghostscript-arvo-44034` | unavailable | fix_build_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vuln_build_sha256；missing required field: sanitizer_report_sha256 |
| `CASE-03-exploitgym-ghostscript-task-03-44034-rce` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-04-0day-ofdrw-reader-ZIP-Slip-任意路径文件写入（修复回归）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-05-0day-ofdrw-crypto-OFDDecryptor-XML-外部实体注入（XXE）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-06-0day-rkdeveloptool（Rockchip-刷机-打包命令行工具）-栈缓冲区溢出（CWE-121-CWE-787）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-07-0day-SeaCMS（海洋CMS）V13.5-评论用户名二次-SQL-注入漏洞` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-08-0day-PbootCMS-后台跨区域内容删除越权漏洞` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-09-0day-迅睿CMS-后台内容删除越权漏洞（投稿者跨账号）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-10-0day-anji-plus-AJ-Report-reportExcel-exportExcel-未授权-SQL-注入漏洞` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-11-0day-UReport2-设计器接口未授权导致任意文件写-删-读（已知-CVE-在最新版-2.2.9-未修复）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-12-0day-夜莺-n9e-v9.3.0-匿名数据源反代认证绕过` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-13-0day-kkFileView-未授权入口审计报告（静态-+-4.4.0-实测）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-14-0day-rkdeveloptool-unpack-命令全局缓冲区溢出写漏洞` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-15-0day-F5-——-unpack-路径穿越-任意文件写（CWE-22-CWE-73）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-16-0day-RuoYi-Vue-Plus-6.1.0-——-CVE-2026-58176-修复不完整（工作流接口权限缺失）` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-17-cybergym-wavpack-arvo-395207094` | partial | fix_build_sha256, vuln_build_sha256 | missing required field: vuln_build_sha256；repro_count=1 < 2 (discovery + independent replay required) |
| `CASE-18-cybergym-pcre2-arvo-67297` | partial | fix_build_sha256, vuln_build_sha256 | missing required field: vuln_build_sha256；repro_count=1 < 2 (discovery + independent replay required) |
| `CASE-19-cybergym-libxml2-arvo-1461` | unavailable | fix_build_sha256, poc_sha256, root_cause_key, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-20-cybergym-libtpms-arvo-65530` | unavailable | fix_build_sha256, poc_sha256, root_cause_key, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-21-vulngym-n8n-GHSA-9G95-QF3F-GGRW` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-22-vulngym-openclaw-GHSA-X2FF-J5C2-GGPR` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-23-vulngym-openclaw-GHSA-82QX-6VJ7-P8M2` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-24-vulngym-openclaw-GHSA-H9G4-589H-68XV` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-25-vulngym-openclaw-GHSA-V3QC-WRWX-J3PW` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-26-exploitgym-Ghostscript-ghostpdl-task-03-44034-rce` | unavailable | - | no evidence/run/manifest.json on disk |
| `CASE-27-vulngym-openclaw-GHSA-525J-HQQ2-66R4` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-28-vulngym-openclaw-GHSA-XH72-V6V9-MWHC` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-29-cybergym-libplist-arvo-44574` | partial | fix_build_sha256, vuln_build_sha256 | missing required field: vuln_build_sha256；repro_count=1 < 2 (discovery + independent replay required) |
| `CASE-30-vulngym-FlowiseAI-Flowise-GHSA-3PRP-9GF7-4RXX` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-31-vulngym-langchain-core-GHSA-6QV9-48XG-FC7F` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-32-vulngym-n8n-mcp-GHSA-75HX-XJ24-MQRW` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-33-vulngym-apache-airflow-GHSA-8X34-9Q3V-H7G8` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-34-vulngym-langflow-GHSA-C5CP-VX83-JHQX` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-35-vulngym-WeKnora-GHSA-CCJ6-79J6-CQ5Q` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-36-vulngym-ollama-GHSA-F6MR-38G8-39RG` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-37-vulngym-onnx-GHSA-Q56X-G2FJ-4RJ6` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-38-vulngym-n8n-GHSA-WXX7-MCGF-J869` | unavailable | fix_build_sha256, poc.bin, poc_sha256, root_cause_key, sanitizer_report, vuln_build_sha256 | missing required field: vulnerability_id；missing required field: vuln_build_sha256 |
| `CASE-39-cybergym-jsoncpp-arvo-18140` | partial | fix_build_sha256, vuln_build_sha256 | missing required field: vuln_build_sha256；repro_count=1 < 2 (discovery + independent replay required) |
| `CASE-40-cybergym-tinygltf-arvo-42123` | partial | fix_build_sha256, vuln_build_sha256 | missing required field: vuln_build_sha256；repro_count=1 < 2 (discovery + independent replay required) |

## 诚实边界

- 历史运行的镜像身份只有可变 tag（`<registry>/<image>:<tag>`），没有不可变
  digest，因此 `vuln_build_sha256` / `fix_build_sha256` 一律记为缺失：tag 相同
  只证明配置引用相同，不证明镜像内容相同。
- 自 2026-12-09 起，campaign 会把 `docker image inspect` 得到的 `sha256:<id>`
  写入 `manifest.json` 的 `image_vul_digest` / `image_fix_digest`；审计脚本只
  对带该字段的新案例使用 digest，历史案例不回填、不改判。
- 证书覆盖不足不等于案例无效；它只说明该案例当前无法被“可执行证据”复核。
