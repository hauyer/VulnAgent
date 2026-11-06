# 复现：从「源码快照身份」到「可完整审计案例」的最少命令序列

目标：新跑一个案例（非回填），在 build 阶段记录源码快照哈希，再经 sealed 验证与审计，
使 `evidence_grade=complete`。全部命令在仓库根执行；只用本地已有镜像，不拉取、不重启 Docker。

## 0. 前置核对

```powershell
docker images --format "{{.Repository}}:{{.Tag}}" | Select-String arvo
python -m pytest tests/unit/test_evidence_audit.py tests/unit/test_run_identity.py -q
```

预期：所需 vul/fix 镜像已在本地；测试 `20 passed`。

## 1. 生成案例（ingest → build 身份 → sealed 验证）

```powershell
python artifacts/case_factory_2026-11-06/new_case_factory.py --case 1972
python artifacts/case_factory_2026-11-06/new_case_factory.py --case 44034
```

脚本内的顺序（每例）：

1. 从 vul 镜像抽取源码与 harness 到 `source/`（`docker run --rm --name va-case-src-*`）。
2. `collect_vuln_source_snapshot(source)` 算逐文件 sha256，**执行前**写 `run_identity.json`
   （`vuln_sources_sha256` / `vuln_source_identity_status` / `vuln_source_identity_reason`）。
3. vul 侧跑 PoC，输入路径固定为 `/workspace/sealed/poc`，日志落 `vul_stderr.txt`。
4. fix 侧：有真 fix 镜像则直接跑（1972）；没有则本地打补丁后按镜像自带 `/bin/arvo compile`
   重编译再跑（44034）。
5. 写 `verdict.json`（`input_sha256`、`vuln_sources`、`vuln_sources_sha256`、构建标志）。

预期输出（示例）：

```text
[1972] run_id=audit-1972-v2-... files=4248 status=available type_origin=clean
[1972] vul exit=134
[1972] fix exit=0
```

```text
[44034] run_id=audit-44034-v2-... files=... status=available type_origin=clean
[44034] vul exit=1        # ASan stack-buffer-overflow @ pdf_font.c:332
[44034] fix exit=0
```

注意：44034 镜像预置的 `/out/gstoraster_fuzzer` 与官方编译配置不一致，只报 UBSan SEGV；
必须先 `cd /src/ghostpdl && /bin/arvo compile` 重建，脚本已内置。

## 2. 审计

```powershell
python artifacts/case_factory_2026-11-06/audit_new_case.py --case 1972
python artifacts/case_factory_2026-11-06/audit_new_case.py --case 44034
```

预期：

```text
grade=complete reasons=()
  input_file ok / input_sha256 ok / discovery_log ok / run_identity ok
  harness_type_origin ok / fixed_evidence ok / source_identity ok
```

结果写入各案例目录的 `audit.json`。

65393 的对应脚本是 `audit_new_case_65393.py`（其 run 由 `rerun_bindable_65393.py` 生成）。

## 3. 收尾核对

```powershell
docker ps -a --filter "name=va-case-"   # 期望为空
```

## 最少步骤总结

1. `new_case_factory.py --case X`（1 步完成 ingest/build 身份/sealed 双侧）
2. `audit_new_case.py --case X`
3. `docker ps -a --filter name=va-case-`

## 边界

- 旧案例不回填：`audit_three/` 的 44034 仍是 `source_identity=undetermined`。
- 缺哈希时 `collect_vuln_source_snapshot` 返回 `status=missing` + 原因，审计据此记 `missing`。
- `rubric_ambiguous` 与 `count_course_eligible` 不受本链路影响，仍为 0。
