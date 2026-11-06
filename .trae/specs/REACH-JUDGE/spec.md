# REACH-JUDGE 构造性到达 + 真实容量判定 — 规格

日期：2026-11-06　分支：`baseline-2026-11-02`
来源：`artifacts/rar5_filter_seed_2026-11-06/`（首个按本方法闭环的案例）
适用：AUD-23 报告中 `capacity_unresolved` 的 lead 位置，以及后续任何“静态不可达/容量未知”的读/写位置。

## 1. 目标与边界

把“构造合法输入 → 证明确实执行到 → 在该真实路径上判定容量”固化为可复用流水线，替代两类不可接受的推断：

- **禁止**用“源码上应该能到”“参数看起来不会超”作为到达或容量结论；
- **禁止**为了构造输入修改目标源码、放宽解析校验、关闭 sanitizer 或改 harness。

本方法只产出两类事实：**到达三态** 与 **容量三态**，不改排序、不改 lead 集合、不升级漏洞状态。`bounded` 不等于安全，只表示在这一条路径的容量关系可被证明。

## 2. 四步法

### 步骤 1：定位到达所需的输入字段（源码行依据）

输入：目标位置（文件:行、字段/形参名、所属函数）。
输出：一张字段链表，每行必须包含 **字段名 → 位宽/编码 → 取值约束 → 源码行号**。

要求：

1. 从 sink 反向追到“解析该字段”的源码位置，而不是只写格式文档；
2. 每个约束都要能指出拒绝它的 `archive_set_error` 或提前返回（行号）；
3. 区分三类字段：
   - **格式常量/魔数**（签名、块类型）；
   - **长度/偏移**（varint、位域、`parse_filter_data` 这类自定义编码）；
   - **派生量**（窗口大小、绝对偏移 `write_ptr + block_start`）；
4. 若某字段的取值由“上层容器”决定（如 RAR5 的 filter 记录由压缩符号流 `num==256` 触发），必须写出该触发条件及其行号。

### 步骤 2：构造最小合法输入

优先级：

1. **手工拼字节**：逐字段写明来源与位宽；CRC/校验必须按源码覆盖范围计算；
2. **本地已有工具生成**：只允许本机已存在、无需联网的工具，报告写明工具名与完整命令；
3. **改造本地合法 fixture**：只允许改“声明尺寸/偏移”这类容器字段并重算校验，不得改目标解析器；
4. 禁止下载样本、禁止 `docker pull`、禁止安装新工具。

最低验收：`archive_read_open*` 返回 `ARCHIVE_OK`（或 `ARCHIVE_WARN` 且后续仍能进入目标函数），并能解出内容或到达目标函数的解析阶段。若构造失败，按步骤 5 记录卡点。

### 步骤 3：到达证明

两类证据必须同时给出，缺一不可：

| 证据 | 何时可用 | 何时不可用 |
|---|---|---|
| **函数边覆盖变化**（`-print_coverage=1 -print_full_coverage=1`，`-runs=1`） | sink 所在函数没有被内联，函数级 `hits: N edges: a/b` 能区分 before/after | 函数被内联，PC 行表归属到调用者，PC 表不出现目标行 |
| **gdb DWARF 行断点命中计数** | 二进制带 `-g`；行断点可落在被内联代码上 | 优化导致行被合并/消除（需换 `-O0` 构建或改用函数断点） |

判定规则：

- `confirmed_reached`：至少一条证据在**目标行**上从 0 变为非 0（PC 覆盖迁移或 gdb 命中 > 0），且输入身份可回查；
- `not_reached`：before/after 均为 0，且能给出结构原因（源码行 + 为什么该输入无法满足）；
- `undetermined`：证据缺失（日志不完整、断点未命中但不能排除构建/运行问题）或两种证据冲突。

必须说明：函数级 `0/25` 不代表未执行（内联）；PC 表缺行时以 gdb 行断点为决定性证据。禁止只给函数边数字就宣布某一行到达。

**实测补充（2026-11-06，7z）**：`-print_full_coverage=1` 会把 gdb 已证执行的 `7z:1821/3095/4200` 行标为 `UNCOVERED_PC`（行级 PC 归属与 DWARF 行表不一致）。因此行级 PC 只能当作辅助信号；当它与 gdb 冲突时，以 gdb（`info line *$pc` + `bt` 确认函数与行）为准，并在报告中记录该冲突。

### 步骤 4：在真实容量下判定三态

输入：步骤 3 证明可达的真实路径 + 该路径上 `dst`/下标对象的实际容量与长度。
输出：`bounded` / `violatible` / `unresolved`，每项必须有行号关系式。

| 判定 | 必须给出 |
|---|---|
| `bounded` | 容量来源（声明/malloc/形参实参）+ 余量关系式（如 `bytes = end-start ≤ block_length ≤ window_size>>1`）+ 行号；跨窗时给出分段长度和恒等式 |
| `violatible` | 已知容量值 + 触发输入形态 + 越界谓词（常量或可满足的符号约束） |
| `unresolved` | 明确缺哪一类事实（别名、配对计数不变量、跨调用累计量、跨函数形参容量等），不得用“看起来安全”替代 |

跨函数形参容量必须回到**所有调用点**逐个取实际对象容量；只判一个调用点不足以下 `bounded`。

## 3. 状态与证据格式

```text
reach:  confirmed_reached | not_reached | undetermined
capacity: bounded | violatible | unresolved
```

每条结论至少绑定：输入路径、大小、sha256、`archive_read_open` 返回码、覆盖日志路径、gdb 日志路径（若用）。三态之外不写“可能/应该”。

## 4. 范例：`arm_dupstream.rar` 完整字段构造表

目标：RAR5 `archive_read_support_format_rar5.c:539/540/542`（`circular_memcpy` 跨窗口分支）。
源码根：`artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/`。

### 4.1 到达所需字段链

| 字段/条件 | 位宽与编码 | 取值约束 | 源码行 |
|---|---|---|---|
| RAR5 签名 | 8 字节 | `52 61 72 21 1a 07 01 00` | `rar5.c` 签名常量与 bidder |
| MAIN 块 | CRC32 4B + size varint + type=1 + flags varint | 首块 | `process_base_block` 分派 |
| FILE 块类型 | type varint | `2` | 同上 |
| `HFL_EXTRA` / `HFL_DATA` | flags varint 位 0/1 | `0x0003` | FILE 头解析 |
| `data_size` | varint（7-bit LE，1..3B） | 压缩数据字节数；决定 `bytes_remaining` | 1899–1961 |
| `unpacked_size` | varint | 解压后字节数 | 1915 |
| `compression_info` | varint | 位 10–13 决定窗口指数 | 1948、1956–1958 |
| `window_size` | 派生 | `0x20000 << ((ci>>10)&15)`，最小 131072 | 1956–1958 |
| 压缩块头 | 2B flags/checksum + 1..3B `block_size` varint | bit7 table、bit6 last、bits3–5 byte_count、bits0–2 bit_size | `parse_block_header` 3853–3864 |
| filter 触发 | 压缩符号流码字 | `num == 256` | 3502–3504 |
| `block_start` | 2 位字节数(-1) + 每字节 8 位大端拼 uint32 | 合法 filter 起点 | `parse_filter_data` 3145–3171、3206–3207 |
| `block_length` | 同上 | `4 ≤ len ≤ 0x400000` 且 `len ≤ window_size>>1` | 3209–3210、3220–3229 |
| `filter_type` | 16 位，`>>13` | `1=E8 / 2=E8E9 / 3=ARM` | 3212–3216、692–714 |
| filter 单调性 | 派生 | 新起点 ≥ 上一个 `start+length` | `is_valid_filter_block_start` 3174–3194 |
| 绝对起点 | 派生 | `block_start = write_ptr + block_start` | 3239–3242 |
| **跨窗条件** | 派生 | `(start & mask) > (end & mask)` | 535–541 |

`dist_cache[4]` / `idx = num - 258` **不是**本路径触发条件：`num 258..261` 走 `dist_cache_touch`（3521–3522），不调用 `circular_memcpy`。

### 4.2 构造步骤（本地 fixture 改造，未改目标源码）

| 步骤 | 操作 | 数值 |
|---|---|---|
| 1 | 用本地 uu 解码器解出合法 ARM filter fixture | `test_read_format_rar5_arm.rar.uu` → `arm.rar`，41082 B |
| 2 | 读出 FILE 数据区 | 2 个压缩块：`block_size = 21980 + 18922 = 40910` |
| 3 | 在同一 FILE 块内复制整段压缩流一次 | `data_size 40910 → 81820`（3B varint 长度不变） |
| 4 | 同步放大声明尺寸 | `unpacked_size 90808 → 181616`（3B varint 长度不变） |
| 5 | 按源码覆盖范围重算 FILE 头 CRC32 | 覆盖“size varint + body”，`hdr_size = raw_hdr_size + hdr_size_len`（2451–2486） |
| 6 | SERVICE / ENDARC 块保持不变，整体重排 | 总 81992 B |

效果：第二份第 5 个 filter（ARM，`start=9472, length=56064`）被推到 `start=90808+9472=100280, end=156344`；`100280 & 131071 = 100280 > 156344 & 131071 = 25272`，跨窗成立。

### 4.3 输入身份（照此格式记录）

| 项 | 值 |
|---|---|
| 路径 | `artifacts/rar5_filter_seed_2026-11-06/inputs/arm_dupstream.rar` |
| 大小 | 81992 B |
| SHA-256 | `9b962e346472a002bd333a351c150a19115e1feec74f0dc18bc0bc47f0f931f3` |
| `archive_read_open_memory` rc | `0`（`ARCHIVE_OK`） |
| 解出内容 | 131072 B 后 `Checksum error: CRC32`（内容 CRC 未随复制更新，过滤器在 CRC 校验前执行） |

### 4.4 到达与容量结果

| 目标行 | before | after | 到达判定 |
|---|---|---|---|
| `rar5.c:539` | gdb 0 | gdb 1 | `confirmed_reached` |
| `rar5.c:540` | gdb 0 | gdb 1 | `confirmed_reached` |
| `rar5.c:542` | gdb 1024 | gdb 2047 | `confirmed_reached` |

函数边：`circular_memcpy` `0/25 → 12/25`（该函数被内联，PC 表无 539/540/542 行，故以 gdb 为决定性证据）。

| 调用点 | `dst` 实际容量 | 拷贝长度 | 判定 |
|---|---|---|---|
| 548–549 | `linear_buf[4]` = 4 | 4 | `bounded`（精确相等） |
| 606–609 | `filtered_buf` = `window_size` | `block_length ≤ window_size>>1` | `bounded`（余量 ≥ 2×） |
| 653–656 | 同上 | 同上 | `bounded` |

## 5. 复现命令

```powershell
python experiments/lead_poc_uu_decode.py `
  artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src/libarchive/test/test_read_format_rar5_arm.rar.uu `
  artifacts/rar5_filter_seed_2026-11-06/inputs/arm.rar

python artifacts/rar5_filter_seed_2026-11-06/tools/patch_dup.py `
  artifacts/rar5_filter_seed_2026-11-06/inputs/arm.rar `
  artifacts/rar5_filter_seed_2026-11-06/inputs/arm_dupstream.rar

docker run --rm --network none --name va-lh-cov-reach `
  -v "<art>\inputs:/art-inputs:ro" -v "<ws>\build:/workspace/build:ro" `
  --entrypoint sh research-base:libarchive-2026-10-23-deps -c `
  "/workspace/build/src_fuzzer /art-inputs/arm_dupstream.rar -runs=1 -print_coverage=1 -print_full_coverage=1"

docker run --rm --network none --name va-lh-gdb-reach `
  -v "<art>:/art" -v "<ws>\build:/workspace/build:ro" -w /workspace `
  --entrypoint gdb research-base:libarchive-2026-10-23-deps -batch `
  -x /art/gdb/cm.gdb --args /workspace/build/src_fuzzer /art/inputs/arm_dupstream.rar -runs=1
```

`<art>` = `artifacts/rar5_filter_seed_2026-11-06`，`<ws>` = `artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace`。

## 6. 判据红线

- 不联网 / 不 `pull` / 不装包；
- 不改目标源码、不放宽校验、不改 `research/`、`cases/`、前端、`harness_gen.py`；
- 容器统一前缀 `va-lh-`、`--rm`，跑完核对残留为 0；
- 不 amend、不 `git add -A/-u`，提交前贴 staged 清单；
- 三态之外不写模糊结论；`bounded` 不写成“安全”。

## 7. 交付格式（每条位置）

```text
位置：<file>:<line> <字段>
到达：<confirmed_reached|not_reached|undetermined> — <证据：覆盖 before/after、gdb 命中、输入 sha256>
容量：<bounded|violatible|unresolved> — <关系式与行号 / 越界谓词 / 缺失事实>
耗时：<分钟>
```
