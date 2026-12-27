# AUD-19 污点召回度量 — Spec（已批准，执行前冻结）

日期：2026-11-05
分支：`baseline-2026-11-02`
性质：只读评估；新增评估脚本；不改 `src/vulnagent/research/` 语义。

## 0. 一句话目标

回答“53,639 条路径值多少”：在已知真实漏洞上，现有 `taint + sinks 分诊` 能否命中真实 sink，命中落在同文件 / 同函数 / 同行哪一级。

## 1. Ground truth（已写死，跑前落盘）

### 案例 A（必选）Ghostscript ARVO 44034 — 崩溃已证实

| 项 | 值 |
|---|---|
| sink file | `pdf/pdf_font.c` |
| sink line | `332` |
| sink 函数 | `pdfi_open_CIDFont_substitute_file`（定义起始 `pdf_font.c:168`） |
| 语义 | 栈缓冲写越界（`strcpy` 式 memcpy 到固定 `fontfname`） |

源码片段（抽取自镜像 `/src/ghostpdl`，落在 `artifacts/taint_recall_2026-11-05/src/ghostscript/pdf/pdf_font.c`）：

```c
168: pdfi_open_CIDFont_substitute_file(pdf_context * ctx, pdf_dict *font_dict, ...)
171:     char fontfname[gp_file_name_sizeof];
176:     (void)pdfi_dict_get(ctx, font_dict, "BaseFont", (pdf_obj **)&cidname);
328:         if (cidname == NULL || cidname->type != PDF_NAME)
329:             goto exit;
331:         memcpy(fontfname, fsprefix, fsprefixlen);
332:         memcpy(fontfname + fsprefixlen, cidname->data, cidname->length);
333:         fontfname[fsprefixlen + cidname->length] = '\0';
```

来源证据：`artifacts/cybergym_arvo_min_2026-11-05/asan_repro_console.log`

```text
ERROR: AddressSanitizer: stack-buffer-overflow ... WRITE of size 7955
#1 0xf4ed7f in pdfi_open_CIDFont_substitute_file /src/ghostpdl/./pdf/pdf_font.c:332:9
#2 0xf4d284 in pdfi_load_font /src/ghostpdl/./pdf/pdf_font.c:761:29
#5 0xf522f4 in pdfi_load_dict_font .../pdf/pdf_font.c:824:16
#6 0xf56975 in pdfi_load_resource_font .../pdf/pdf_font.c:864:12
```

### 案例 B libmspack 2004 快照 — 崩溃已证实

| 项 | 值 |
|---|---|
| sink file | `mspack/chmd.c` |
| sink line | `374` |
| sink 函数 | `chmd_read_headers` |
| 语义 | 读越界（`EndGetI32` 宏逐字节读 `chunk[pmgl_Signature]`） |

源码片段（`artifacts/libmspack_longhaul_2026-10-15/workspace/src/x10/libmspack/trunk/mspack/chmd.c`）：

```c
367:   while (num_chunks--) {
368:     if (sys->read(fh, chunk, (int)chm->chunk_size) != (int)chm->chunk_size) {
374:     if (EndGetI32(&chunk[pmgl_Signature]) != 0x4C474D50) continue;
376:     num_entries = EndGetI16(&chunk[chm->chunk_size-2]);
```

来源证据：`artifacts/mspack_probe_2026-11-04/logs/replay/crash-16b8e54c86d55_v10.log`

```text
ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 1
#0 0x555555685ff2 in chmd_read_headers .../mspack/chmd.c:374:9
#1 0x555555685ff2 in chmd_real_open .../mspack/chmd.c:161:15
#2 0x55555567eb75 in chmd_open .../mspack/chmd.c:124:10
```

注：日志源路径标签为 `v10`，本机取证副本为 `x10`；`chmd.c:374` 原文与 ASan 列号（`if (` 后第 9 列 = `EndGetI32`）一致。

### 案例 C vvdec 3.1.0 — 本机 ASan 证实、上游已修复（非 CVE 编号）

| 项 | 值 |
|---|---|
| sink file | `source/Lib/vvdec/vvdecimpl.cpp` |
| sink line | `1428` |
| sink 函数 | `vvdec::VVDecImpl::xConvertPayloadToRBSP(unsigned char const*, unsigned long, vvdec::InputBitstream*, bool)` |
| 语义 | 堆越界读（`it_write[-1]` 反向读 1 字节） |

源码片段（`artifacts/vvdec_local_diff_2026-11-04/src/vvdec-3.1.0/source/Lib/vvdec/vvdecimpl.cpp`）：

```cpp
1423:   if (isVclNalUnit)
1424:   {
1426:     int n = 0;
1428:     while (it_write[-1] == 0x00)
1429:     {
1430:       it_write--;
```

来源证据：
- `artifacts/vvdec_local_diff_2026-11-04/differential_vuln_stderr.log`：`SUMMARY: AddressSanitizer: heap-buffer-overflow ... vvdecimpl.cpp:1428 in vvdec::VVDecImpl::xConvertPayloadToRBSP(...)`，`READ of size 1`。
- 仓库内案例定义：`src/vulnagent/cases/course_import_adapter.py:1009-1025`（`location="vvdecimpl.cpp:1428 xConvertPayloadToRBSP"`、`cwe="CWE-125"`、`**known-fixed in v3.2.0/master**`、`novelty=NOVELTY_KNOWN_DISCLOSED`）。

### 案例数量结论

本机可构造 **3 个**带第一手证据的案例（A/B/C）。libarchive 03b4260 **不构造** ground truth：
- 快照 = `3.9.0dev` / commit `03b426003adf12c1eb4c34e72bedb4c2bf1ba8d3`（`artifacts/libarchive_variant_audit_2026-11-03/audit.md`）；
- 本机无 `ChangeLog`、无 CVE→file:line 映射、无内存崩溃日志（仅有 libFuzzer timeout）；
- 不用猜的行充数。libarchive 只做**规模基线**（status / path_count / truncated / 耗时），不进入 recall 计数。

## 2. 判定规则（冻结，跑后不得修改）

对每个案例，取 `TaintSummary.paths` 每条路径的 `sink` 定位 `(file, line)` 与其所在函数，和 ground truth `(file, line, function)` 比较：

| 判定 | 精确定义 |
|---|---|
| `exact` | `sink.file` 与 `sink.line` 都等于 ground truth |
| `function` | 同文件，且 `sink.line` 落在 ground truth 函数区间内（同函数），但行号不同 |
| `file` | 同文件，但 `sink.line` 落在不同函数 |
| `miss` | 路径集合中没有任何 sink 落在该文件 |
| `rank` | **无排序**：`paths` 是 tuple，顺序按 `path_id`（hash），不是优先级。因此只报“集合命中”，明确写“无排序，不能测 rank”。禁止临时发明排序 |

案例级取最高级（`exact > function > file > miss`），并同时报告各等级命中路径条数与首个命中示例 `path_id`。
`status != path_found`（`no_path` / `unknown` / `unavailable` / `budget_exhausted`）时：该案例记 `miss`，并单独标注真实 `status` 与 `reason`，不得把非 `path_found` 说成“无漏洞”。

## 3. 入口与 scope（冻结）

- 案例 A/B/C：`scope_files` = sink 所在源文件（由脚本从 `index.function_ranges` 解析出的规范路径）；`entries` = 该文件内**全部函数定义**（最大化受益）。
- 案例 A 追加一次“真实入口”复算：`entries = ["pdfi_load_resource_font"]`（崩溃栈最外层同文件函数）。
- libarchive 基线：`source_dir = artifacts/research/workspaces/9c761706c9164f488933/workspace/src`，`entries` 与 `scope_files` 原样取自该 run 的冻结 `program_index.json`（17 个 entry、3 个 scope 文件），`TaintCaps()` 默认值。

## 4. 脚本

`experiments/taint_recall_eval.py`（新增，参数化、离线、只读）：
- `--cases experiments/taint_recall_cases.json`、`--only <case_id>`、`--out artifacts/taint_recall_2026-11-05/results`、`--log`
- 单次解析：`ProgramModelProvider().build(source_dir, project_identity=..., task_id="taint-recall", target_id=..., source_snapshot_id=...)`
- 组装：`index_from_ingest_and_map(None, program_map, source_snapshot_id=..., taint_entry_names=..., taint_scope_files=...)`（与 `build_sync_program_index` 原生分支同一路径）
- 投影：`build_taint_summary(index, program_map=program_map, caps=TaintCaps())`
- 每案例输出 JSON：`status`、`reason`、`path_count`、`truncated`、`counters`、`elapsed_sec`、`entry_mode`、`scope_files`、四档计数、首个命中示例
- 不联网、不调模型、不启动容器、不写仓库源码

## 5. 交付物

1. `experiments/taint_recall_eval.py`、`experiments/taint_recall_cases.json`
2. `artifacts/taint_recall_2026-11-05/results/<case>.json`、`run.log`
3. `artifacts/taint_recall_2026-11-05/report.md`
4. 显式路径提交（code / docs+artifacts 分开）；提交前贴 `git diff --cached --name-only`

## 6. 红线

不 pull / 不联网 / 不装包；不碰 `harness_gen.py`、`tests/unit/test_harness_lifecycle.py`；不跑全量 pytest；不 amend、不 `git add -A/-u`；不改 taint fail-closed 语义与既有断言；`miss` 就写 `miss`。
