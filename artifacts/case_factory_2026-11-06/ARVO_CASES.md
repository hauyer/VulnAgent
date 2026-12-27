# 任务 B：新镜像 → 课程案例（ARVO 参考复现）

> 分类声明：以下 3 例全部是 **reference_repro / 复现已知漏洞**。PoC 来自 ARVO 镜像内置资产 `/tmp/poc`，**不是 VulnAgent 自主发现**，也不得写成 0day。台账 `source=reference_repro`、`autonomy_level=human_constructed`、`novelty_status=known_disclosed`。

## 1. 案例表

| case_id | 目标（镜像） | 上游 fix commit | CWE | verification run id | 证据件数 | evidence_grade | 门禁判定 | 拒因 |
|---|---|---|---|---|---|---|---|---|
| `import_arvo_repro_65393` | quickjs `arvo:65393` | `df3781d08265c1a295aef9136c249b408d3a7c95` | CWE-416 | `verify-sealed-280e373d2aa9` | 4 | `unknown` | `confirmed` / `pending_course_rubric` | `rubric_ambiguous=True` |
| `import_arvo_repro_1972` | libxml2 `arvo:1972` | `932cc9896ab41475d4aa429c27d9afd175959d74` | CWE-121 | `verify-sealed-d28d0c656bc1` | 4 | `unknown` | `confirmed` / `pending_course_rubric` | `rubric_ambiguous=True` |
| `import_arvo_repro_395207094` | wavpack `arvo:395207094` | `84b576d2c627418a6453cc986b53e79bed38d653` | CWE-416 | `verify-sealed-266218a64f9f`（clean） | 4 | `unknown` | `review_pending` | 正式门禁两次均 clean exit；手工 5/5 崩溃，受资源限制 2/3 崩溃 → 竞态不稳定，**不计入** |

已计入的 10 例进度：**44034（既有）+ 65393 + 1972 = 3 例 confirmed 高危**；wavpack 不计。

## 2. 复现步骤（每例一致）

```text
1) docker pull docker.1ms.run/n132/arvo:<id>-vul / -fix      # 镜像 digest 见 TASK_A_images.md
2) docker run --rm --network none --entrypoint sh -v <host>/cases/arvo_<id>:/dump <vul-image> \
     -c "cp /tmp/poc /dump/poc.bin"                          # 导出 ARVO 内置 PoC
3) 正式验证：SealedImageVerifier.verify(
       image=<vul>, fix_image=<fix>, poc_path=<poc.bin>, poc_sha256=<sha256>,
       command="ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1 /out/<target> /sealed/poc",
       expected_signature=<signature>, expected_location=<file:line>)
4) 台账写回：apply_verified_result(run_root, expected_entry_sha256, actor, audit_path)
```

PoC sha256：

| id | 字节数 | sha256 |
|---|---|---|
| 65393 | 2717 | `bd4bb875cc0241e1dd7bffa988eecd4cd6b8d1a96ae6dca14bcd31a4c22e41a7` |
| 1972 | 2889 | `c65c9089981dfd8eca30669837f88dda85a7960263e4a7c4b255894b816ddf6d` |
| 395207094 | 76 | `fad94deb6c15c1728b8467bdd6ea5c188a5198c92f4bb4a34a3a2af27e60a734` |

## 3. Sanitizer 原文（正式运行 stderr，原文节选）

### quickjs 65393（vul 侧，`work_arvo/65393/verify-sealed-280e373d2aa9/vul_stderr.txt`）

```text
==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x60f000c04e50 ...
WRITE of size 8 at 0x60f000c04e50 thread T0
    #0 0x58fd8d in __list_add /src/quickjs/./list.h:51:16
    #1 0x58fd8d in list_add_tail /src/quickjs/./list.h:66:5
    #2 0x58fd8d in add_gc_object /src/quickjs/quickjs.c:5576:5
```

根因行：`/src/quickjs/./list.h:51`（`add_gc_object` 对已释放对象做链表插入写）。fix 侧同一 PoC `fix_state=fixed_clean`（exit 0）。

### libxml2 1972（vul 侧，`work_arvo/1972/verify-sealed-d28d0c656bc1/vul_stderr.txt`）

```text
==7==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd3a943168 ...
WRITE of size 37 at 0x7ffd3a943168 thread T0
    #0 0x48ac56 in strcat /src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp:378:7
    #1 0x64b872 in xmlSnprintfElementContent /src/libxml2/valid.c:1279:3
    #2 0x64b899 in xmlSnprintfElementContent /src/libxml2/valid.c
```

根因行：`/src/libxml2/valid.c:1279`（`xmlSnprintfElementContent` 的 `strcat` 越界写）。fix 侧 `fixed_clean`。

### wavpack 395207094（手工 vul 侧，`cases/arvo_395207094/manual_crash_stderr.txt`）

```text
==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x5040000001b4 ...
    #0 0x561457eef069 in unpack_dsd_samples /src/wavpack/src/unpack_dsd.c:88:58
    #1 0x561457eea66d in unpack_samples_worker_thread /src/wavpack/src/unpack_utils.c:513:9
    #0 0x561457e8ee56 in free /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:52:3
    #1 0x561457ed222f in free_single_stream /src/wavpack/src/common_utils.c:577:9
```

复现稳定性：手工无资源限制 5/5 崩溃；按正式 runner 的 `--cpus 2 --memory 2g --pids-limit 256` 2/3 崩溃；正式 SealedImageVerifier 两次均 clean exit。属**竞态型不稳定崩溃**，按「不复现不得计入」标记 `fault_status=unreproducible`，不计入案例数。

## 4. 台账前后值

| 时点 | `count_course_eligible` | `count_independent` |
|---|---|---|
| 本轮开始（既有状态） | 0 | 0 |
| 写入 3 条新条目后 | **0** | **0** |

新增条目只有一条阻断：

```text
import_arvo_repro_65393    | confirmed | pending_course_rubric | ['rubric_ambiguous=True']
import_arvo_repro_1972     | confirmed | pending_course_rubric | ['rubric_ambiguous=True']
import_arvo_repro_395207094| pending   | pending_course_rubric | ['rubric_ambiguous=True', 'no independent verification run / root-cause evidence']
```

即：除「课程高危口径（DoS vs RCE / high 判定）未在课程材料中明确」这一条外，**其余门槛（固定版本、PoC sha256、独立验证、根因去重、CWE、危害说明、原始日志）全部已满足**。按红线，不把 `rubric_ambiguous` 改成 `False` 来凑 eligible。

## 5. 结论

- 新增 confirmed 高危案例 2 个（quickjs、libxml2），另有 1 个不稳定案例（wavpack）已如实标记、不计入。
- `count_course_eligible` 仍为 **0**；唯一剩余阻断是 `rubric_ambiguous=True`，需要课程口径裁定，不能靠改代码/改门槛解决。
- 高危案例累计 3 个（含既有 44034），距 10 个还差 7 个；在 10 GB 镜像预算内最多只能再拿到 4 个（总数 7）。
