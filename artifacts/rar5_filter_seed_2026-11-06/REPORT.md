# RAR5 filter seed：把 `circular_memcpy` 的 539/540/542 打通

日期：2026-11-06；时盒：120 分钟；工作区：`d:\课程设计小学期\VulnAgent`

## 0. 判决（一句话）

**539/540/542 三条目标行全部 `confirmed_reached`**：用本地 fixture `test_read_format_rar5_arm.rar` 复制压缩数据流构造出 `arm_dupstream.rar`，在现有 harness 上以 gdb 行断点实测 `539×1 / 540×1 / 542×2047`；覆盖打印的函数边从 `0/25` 变为 `12/25`。**AUD-23 对 `circular_memcpy` `dst` 的容量判定由 `capacity_unresolved` 变为 `bounded`**，找不到 `violatible` 路径。

## 1. 先纠正一个前提

`dist_cache[4]` / `idx = num - 258` 不是 `circular_memcpy` 的触发路径：

- `num == 256` → `parse_filter`（[rar5.c:3502-3504](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3502-L3504)）
- `num < 262` 的 `258..261` → `dist_cache_touch(&rar5->cstate.dist_cache[idx], ...)`（[rar5.c:3521-3522](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3521-L3522)），这里**不调用** `circular_memcpy`

`circular_memcpy` 只有三个调用点：

| 调用点 | 调用者 | 触发它的 filter 类型 |
|---|---|---|
| [rar5.c:548-549](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L548-L549) | `read_filter_data` | 被 `run_e8e9_filter` / `run_arm_filter` 调用 |
| [rar5.c:606-609](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L606-L609) | `run_e8e9_filter` | `FILTER_E8=1` / `FILTER_E8E9=2` |
| [rar5.c:653-656](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L653-L656) | `run_arm_filter` | `FILTER_ARM=3` |

`FILTER_DELTA=0` 走 `run_delta_filter`（[rar5.c:575-598](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L575-L598)），直接读 `window_buf`，不进 `circular_memcpy`。`run_filter` 的映射见 [rar5.c:692-714](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L692-L714)。

## 2. 走到 `circular_memcpy` 需要的字段链（逐项给源码行）

| 字段/条件 | 位宽与来源 | 源码依据 |
|---|---|---|
| `num == 256` | 压缩符号流中的一个码字 | [3502-3504](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3502-L3504) |
| `block_start` | `parse_filter_data`：2 位“字节数”(-1) + 每字节 8 位，大端拼成 uint32 | [3145-3171](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3145-L3171)、[3206-3207](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3206-L3207) |
| `block_length` | 同上；必须 `4 ≤ len ≤ 0x400000` 且 `len ≤ window_size>>1` | [3209-3210](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3209-L3210)、[3220-3229](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3220-L3229) |
| `filter_type` | 16 位，`>> 13`，再丢弃 3 位；必须是 `1/2/3` | [3212-3216](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3212-L3216)、[692-714](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L692-L714) |
| `is_valid_filter_block_start` | 新 filter 起点必须 ≥ 上一个 filter 的 `start+length` | [3174-3194](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3174-L3194) |
| 绝对起点 | `filt->block_start = write_ptr + block_start` | [3239-3242](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3239-L3242) |
| 窗口大小 | `window_size = 0x20000 << ((compression_info>>10)&15)`，最小 131072 | [1956-1958](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L1956-L1958) |
| **539/540 额外条件** | `(start & mask) > (end & mask)`，即 filter 块跨过 131072 边界 | [535-541](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L535-L541) |

## 3. 为什么原始 `arm.rar` 到不了 539/540

`test_read_format_rar5_arm.rar` 解出 90808 字节（test_read_format_rar5.c 中 `proper_size = 90808`），小于最小窗口 131072。对单文件、非 solid 输入，`start+block_length ≤ 90808 < 131072`，因此 `(start&mask) > (end&mask)` 永远为假。实测 gdb：`542` 命中 1024 次，`539/540` 0 次。这与结构分析一致。

> 覆盖打印中 `circular_memcpy` 显示 `0/25` 并**不代表**没执行：调用被内联，PC 行表归属到调用者行（`read_filter_data`）。gdb 行断点才是执行证据。

## 4. 构造过程（未改 libarchive 源码）

### 4.1 本地可用材料

- `src/libarchive/test/test_read_format_rar5_arm.rar.uu`：合法 ARM filter 归档，解出 90808 字节，含 6 个 filter（`type=3` ARM、`type=0` DELTA），block 边界为 `0/5376/6400/8448/9472/65536`。
- `test_read_format_rar5_arm_filter_on_window_boundary.rar.uu`：不可用。首块 `raw_hdr_size = 0`，直接被 [rar5.c:2469-2476](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L2469-L2476) 拒绝；gdb 捕获到 `process_base_block` 在 [rar5.c:2460](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L2460) 调用 `archive_set_error`（消息模板 `Too small block encountered (%zu bytes)`）。
- uu 解码器：`experiments/lead_poc_uu_decode.py`（纯标准库，离线）。

### 4.2 做法：复制压缩数据流，把 filter 推到窗口边界之外

`arm.rar` 的 FILE 块数据区是 2 个压缩块（`block_size = 21980 + 18922 = 40910`）。把这段数据原样追加一次，同一 FILE 块内 `write_ptr` 连续累计：

- 第二份的第 5 个 filter：`start = 90808 + 9472 = 100280`，`end = 100280 + 56064 = 156344`；
- `start & 131071 = 100280`，`end & 131071 = 25272` → `100280 > 25272`，**跨窗成立**。

对 FILE 头只改三处（`tools/patch_dup.py`）：

| 字段 | 原值 → 新值 | 位置/说明 |
|---|---|---|
| `data_size`（HFL_DATA varint） | 40910 → 81820 | 3 字节，长度不变 |
| `unpacked_size` varint | 90808 → 181616 | 3 字节，长度不变 |
| 头 CRC32 | 重算 | 覆盖范围是“size varint + body”（[rar5.c:2451-2486](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L2451-L2486)） |

没有修改 `archive_read_support_format_rar5.c`，没有放宽任何校验；只是提供了更大的合法声明尺寸，让解压继续进入第二份数据。

### 4.3 构造输入身份

| 项 | 值 |
|---|---|
| 路径 | `artifacts/rar5_filter_seed_2026-11-06/inputs/arm_dupstream.rar` |
| 大小 | 81992 字节 |
| SHA-256 | `9b962e346472a002bd333a351c150a19115e1feec74f0dc18bc0bc47f0f931f3` |
| `archive_read_open_memory` 返回码（harness/gdb） | `0`（`ARCHIVE_OK`） |
| 独立 oracle `archive_read_open_filename` | `0` |
| 解出内容（system libarchive 3.7.2 oracle） | 131072 字节后 `Checksum error: CRC32`，前缀 SHA-256 `dd39b645ff88f53c27553566ae549761dbf8493023d15f12af2b89a017b7afd6` |
| 原始 `arm.rar` 解出 | 1 个 entry `elf-Linux-ARMv7-ls`，90808 字节，SHA-256 `e68c62b49184ed764f324fb4722481d60e1bf321b722238d95247f391960605c` |

CRC 报错是预期的：文件头里的内容 CRC32 仍是原始 90808 字节的校验值，复制后内容不同。过滤器在 CRC 校验之前执行，所以它不影响“是否到达 539/540”的判定。第二份数据解出的字节与“原始内容简单重复”不同（`prefix131072_sha=644589…` ≠ `dd39b6…`），因此不宣称 181616 字节的完整摘要。

## 5. 覆盖证据（before / after）

运行命令（单输入、一次执行）：

```text
/workspace/build/src_fuzzer <input> -runs=1 -print_coverage=1 -print_full_coverage=1 -print_final_stats=1
```

| 指标 | before：`arm.rar` | after：`arm_dupstream.rar` |
|---|---|---|
| `circular_memcpy` 函数边 | `0/25` | `12/25` |
| `read_filter_data` 函数边 | `10/19` | `10/19` |
| 日志中 `rar5.c:539/540/542` 的 `COVERED_PC/UNCOVERED_PC` 行 | **两条日志都没有该三行的 PC 条目** | 同左 |

方法说明：libFuzzer 的函数级边计数可见（0/25 → 12/25），但因为 `run_e8e9_filter`/`run_arm_filter`/`circular_memcpy` 被内联，这三行在 PC 表中不产生独立条目，所以**无法按要求观察到 `UNCOVERED_PC → COVERED_PC` 的逐行迁移**。改用 gdb 的 DWARF 行断点作为执行证据（同一二进制、同一输入）：

| 断点 | before `arm.rar` | after `arm_dupstream.rar` |
|---|---|---|
| `circular_memcpy` 入口（行 534） | 1024 | 2048 |
| 行 535（分支条件） | 1024 | 2048 |
| 行 539（wrap memcpy #1） | **0** | **1** |
| 行 540（wrap memcpy #2） | **0** | **1** |
| 行 542（非跨窗 memcpy） | 1024 | 2047 |
| `read_filter_data` | 1020 | 2040 |

结论：`539 = confirmed_reached`、`540 = confirmed_reached`、`542 = confirmed_reached`。方法 = 函数边覆盖变化 + gdb 行断点命中次数；不采用“应该能到”的推断。

## 6. AUD-23：`circular_memcpy` `dst` 的容量判定

AUD-23 原记录（[report_aud23.md:80](../../artifacts/taint_recall_2026-11-05/report_aud23.md#L80)）把 `rar5:539 dst` 标为 `unresolved`，原因是缺“跨函数形参容量”。现在按真实执行路径补齐：

| 调用点 | `dst` 实际对象 | 容量 | 拷贝字节数 | 判定 |
|---|---|---|---|---|
| [548-549](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L548-L549) | `linear_buf[4]` | 4 | `offset..offset+4`，恒为 4 | `bounded`（精确相等） |
| [606-609](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L606-L609) | `cstate.filtered_buf` | `window_size`（`calloc(1, window_size)`，[2739-2740](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L2739-L2740)） | `end-start = block_length`，且 `block_length ≤ window_size>>1`（[3223-3224](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L3223-L3224)） | `bounded`（余量 ≥ 2×） |
| [653-656](../../artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/archive_read_support_format_rar5.c#L653-L656) | 同上 | 同上 | 同上 | `bounded`（余量 ≥ 2×） |

跨窗分支的长度算术：`len1 + len2 = (mask+1-(start&mask)) + (end&mask) = end-start`（因为 `block_length ≤ window_size>>1` 保证最多跨一个边界）。这与 AUD-21 对 539/540/542 的长度核对一致（[report_aud21.md:105-107](../../artifacts/taint_recall_2026-11-05/report_aud21.md#L105-L107)）。

**结论：`bounded`，不是 `violatible`。** 在真实执行路径上，`dst` 容量 ≥ 拷贝长度：4/4 精确相等，另外两处至少 2 倍余量。就“容量 vs bytes”这一条，这里不构成 0day 入口。

## 7. 复现命令

```powershell
# 1) 解码本地 fixture（离线）
python experiments/lead_poc_uu_decode.py `
  artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/test/test_read_format_rar5_arm.rar.uu `
  artifacts/rar5_filter_seed_2026-11-06/inputs/arm.rar

# 2) 复制压缩流并修正 FILE 头
python artifacts/rar5_filter_seed_2026-11-06/tools/patch_dup.py `
  artifacts/rar5_filter_seed_2026-11-06/inputs/arm.rar `
  artifacts/rar5_filter_seed_2026-11-06/inputs/arm_dupstream.rar

# 3) 覆盖（单输入一次执行）
docker run --rm --network none --name va-lh-cov-dup `
  -v "<art>\inputs:/art-inputs:ro" -v "<ws>\build:/workspace/build:ro" `
  --entrypoint sh research-base:libarchive-2026-10-23-deps -c `
  "/workspace/build/src_fuzzer /art-inputs/arm_dupstream.rar -runs=1 -print_coverage=1 -print_full_coverage=1 -print_final_stats=1"

# 4) gdb 行断点（脚本见 artifacts/.../gdb/cm.gdb）
docker run --rm --network none --name va-lh-cm-dup -e ASAN_OPTIONS=detect_leaks=0 `
  -v "<art>:/art" -v "<ws>\build:/workspace/build:ro" -w /workspace `
  --entrypoint gdb research-base:libarchive-2026-10-23-deps -batch `
  -x /art/gdb/cm.gdb --args /workspace/build/src_fuzzer /art/inputs/arm_dupstream.rar -runs=1
```

参数：`<art>` = `artifacts/rar5_filter_seed_2026-11-06`，`<ws>` = `artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace`。

## 8. 限制与说明

- `arm_filter_on_window_boundary.rar.uu` 在**当前解析器**下无法使用：首块 `raw_hdr_size = 0`，在 `rar5.c:2469-2476` 被拒；这不是“窗口边界构造”，而是回归用的非法样本。
- `test_read_format_rar5_multiarchive.part01` 单卷读取未命中 `circular_memcpy`（需要多卷回调，harness 只传单缓冲）。
- 本输入依赖“同一 FILE 块内复制压缩流”，没有重算文件内容 CRC32；因此独立 oracle 在解出 131072 字节后报 CRC32 错。过滤器执行在 CRC 校验之前，AUD-23 判定不受影响。
- 本次没有修改 `research/`、`cases/`、前端、`harness_gen.py`，没有联网、pull 或安装依赖。

## 9. 清理与 Git

- `docker ps -a --filter name=va-lh-`：`0` 个残留（本轮所有容器均 `--rm`）。
- staged 清单：`git diff --cached --name-status` 为空。
- 新增产物仅 untracked：`artifacts/rar5_filter_seed_2026-11-06/`（未提交）。
