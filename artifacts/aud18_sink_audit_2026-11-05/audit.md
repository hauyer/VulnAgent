# AUD-18 单点核查（2026-11-05）

只读核查，不改源码、不改测试、不跑 `--execute`、不碰 harness 构建、不跑全量。

- 源码基准：冻结工作区 `artifacts/research/workspaces/9c761706c9164f488933/workspace/src/libarchive`
- 污点图：`artifacts/aud18_scope_e2e_sample_2026-11-05/sink_groups.json`（`taint_digest=95583d41…`，53 639 条 / 117 组）
- 上一版汇总：[sinks.md](../aud18_sinks_2026-11-05/sinks.md)

## 0. 行号更正

上一版遗留写的 `7zip.c:851` 有两处需要更正：

1. `dist_cache_touch` 与 `q[idx]` 都在 **`archive_read_support_format_rar5.c`**，不在 7zip。
2. 污点表里被记录成 sink 的是 **`rar5.c:854` / `rar5.c:856`**（`array_index_write`，均已归 `guarded`，write 层各 4 条路径）。**`851` 的 `q[idx]` 是读，不在这份 sink 目录里**，它正是本点要查的那一行。

---

## 点 1：`dist_cache_touch` 的 `q[idx]`（`archive_read_support_format_rar5.c:851`）

### 1.1 `idx` 的完整来源链

每一跳都有源码依据，行号均为冻结快照：

| 跳 | 位置 | 源码 | 作用 |
|---|---|---|---|
| 1 | `3323` | `uint16_t num;` | 符号变量类型：无符号 16 位 |
| 2 | `3351` | `if(ARCHIVE_OK != decode_number(a, &rar5->cstate.ld, p, &num))` | 从攻击者位流解出一个主字母表符号 |
| 3 | `2880-2883` | `if(bitfield < table->decode_len[table->quick_bits]) { int code = bitfield >> (16 - table->quick_bits); skip_bits(...); *num = table->quick_num[code]; return ARCHIVE_OK; }` | 快表路径：`*num` 直接取自 `quick_num[]` |
| 4 | `2887-2905` | `bits = 15; … dist = bitfield - table->decode_len[bits - 1]; dist >>= (16 - bits); pos = table->decode_pos[bits] + dist; if(pos >= table->size) pos = 0; *num = table->decode_num[pos];` | 慢表路径：`pos` 被钳到 `[0, table->size)`，`*num` 取自 `decode_num[pos]` |
| 5 | `2799` + `3044` + `264` | `table->size = size;` / `create_decode_tables(&table[idx], &rar5->cstate.ld, HUFF_NC);` / `#define HUFF_NC 306` | `ld` 表大小 = 306，故 `num ∈ [0, 305]` |
| 6 | `3369` | `if(num < 256) { … }` | 字面量分支 |
| 7 | `3387` | `} else if(num >= 262) { … }` | 长度/距离分支 |
| 8 | `3502` | `} else if(num == 256) { … }` | filter 分支 |
| 9 | `3509` | `} else if(num == 257) { … }` | 重复上一长度分支 |
| 10 | `3519-3521` | `} else { /* num < 262 */ const int idx = num - 258;` | 剩余区间的唯一可能取值是 `258..261` |
| 11 | `3522` | `const int dist = dist_cache_touch(rar5, idx);` | 唯一调用点 |
| 12 | `849-851` | `static int dist_cache_touch(struct rar5 *rar5, int idx) { int* q = rar5->cstate.dist_cache; int i, dist = q[idx];` | 下标读取点 |

关键分支的**互斥性**：`num < 256` 已被 3369 取走，`num >= 262` 已被 3387 取走，`num == 256`、`num == 257` 已被 3502/3509 取走，因此走到 3519 的 `else` 时 `num ∈ {258, 259, 260, 261}`。

### 1.2 `q` 的分配长度与 `idx` 的理论上界

- `q` **不是堆分配**，是 `struct comp_state` 的定长成员：

```c
279	/* Distance cache used during lzss uncompression. */
280	int dist_cache[4];
```

- 由 1.1 第 10 跳，`idx = num - 258 ∈ [0, 3]`；因此 `idx < 4`，且这是**分支条件的直接推论**，与 `num` 的上界（305）、与 Huffman 表内容都无关。

```c
849	static int dist_cache_touch(struct rar5 *rar5, int idx) {
850		int* q = rar5->cstate.dist_cache;
851		int i, dist = q[idx];
852
853		for(i = idx; i > 0; i--)
854			q[i] = q[i - 1];
855
856		q[0] = dist;
857		return dist;
858	}
```

- 851 `q[idx]`：`idx ∈ [0,3]` → 合法。
- 853-854 循环：`i` 从 `idx` 递减到 1，最大 `q[3]`；`q[i-1]` 最小 `q[0]` → 合法。
- 856 `q[0]`：常量下标。
- 全文件对 `dist_cache_touch` 的调用只有 `3522` 一处（另一处是 `dist_cache_push`，`841-846`，常量下标 3/2/1/0）。

### 1.3 是否攻击者可控

- **是**：`num` 来自 `decode_number(a, &rar5->cstate.ld, p, &num)`，其编码位流直接来自归档数据块（`p` 指向解压块），因此“取四个缓存槽中的哪一个”由攻击者决定。
- 但**取值区间不可控**：无论 `num` 是 258/259/260/261 还是 262..305，前者经 3519 分支得到 `idx ∈ [0,3]`，后者走 3387 分支，根本不进 `dist_cache_touch`。攻击者无法让 `idx` 落到 4 及以上。

### 1.4 结论

**有界**。

依据：`q` 定长 4（`rar5.c:280`），`idx = num - 258`（`rar5.c:3521`）只在 `num ∈ [0,255]`、`num ∈ [256,261]`、`num ≥ 262` 三个前置分支全部排除后可达，即 `num ∈ {258..261}`，故 `0 ≤ idx ≤ 3`；851/854/856 三处访问均在该区间内。结论不依赖运行时数据，也不依赖“看起来有检查”。

---

## 点 2：`archive_read_support_format_7zip.c:4200` 的 `memcpy`

### 2.1 可证伪断言

上一版写法“`s[i] + bytes ≤ folder_outbytes_remaining`”**本身是错的**：`folder_outbytes_remaining` 在 `memcpy` 之前已被 `extract_pack_stream` 扣减（`3764`），用它比较会把“已经写出去的量”重复扣一次。正确的断言是：

> **断言 A**：对任意输入、任意子流 `i ∈ {0,1,2}`、任意迭代 `k`，
> `s[i]_k + bytes_k ≤ A_i`，
> 其中 `A_i` 是 `4178` 执行 `malloc((size_t)zip->folder_outbytes_remaining)` 时该字段的值。
> 等价形式：`Σ_k bytes_k ≤ A_i`（`s[i]` 从 `0` 开始只在此处累加，`4071`、`4201`）。

证伪方式：任何一次在 `4200` 处 `s[i] + bytes > A_i` 即断言失败（ASan 会在该 `memcpy` 报 heap-buffer-overflow）。

### 2.2 成立所需的前提

| # | 前提 | 代码依据 | 状态 |
|---|---|---|---|
| P1 | `b[i]` 的分配大小正好等于 `A_i` | `4178` `malloc((size_t)folder_outbytes_remaining)`；`4170-4176` 先用 `(uint64_t)>SIZE_MAX` 拒绝超界/负值 | 有代码保证 |
| P2 | `A_i ≥ 0` | `4156-4160`：`sunpack[i] == -1` 时取 `pack_stream_inbytes_remaining`，否则取 `sunpack[i]`；`4170` 的宽化比较把任何负值拦在 `malloc` 前 | 有代码保证 |
| P3 | `A_i` 在 `malloc` 之后、该子流抽取循环结束前不被重新赋值，只会递减 | 全文件对该字段的写点：`4048`、`4157`、`4160`、`3661`、`3764`、`4236`；循环体内只有 `3661` / `3764` 两个**递减** | 有代码保证 |
| P4 | 每次 `extract_pack_stream(a, 0)` 返回后、`get_uncompressed_data` 之前，`uncompressed_buffer_bytes_remaining` 等于**本次新产出** `P_k`，不含历史残留 | `4049` 进入 BCJ2 分支前置 0；packed 路径 `3718-3719` 先置 0、`3765` 再加 `bytes_out`；copy 路径 `3662` 直接**覆盖赋值**为 `bytes_avail` | 有代码保证 |
| P5 | 每次产出 `P_k ≤ 当时的 folder_outbytes_remaining` | packed：`3762-3764` 先按剩余量截断 `bytes_out` 再 `3764` 扣减；copy：`3659-3661` 同样截断并扣减 | 有代码保证 |
| P6 | 每次 `get_uncompressed_data` 消费正好等于当时的 `bytes_remaining`（因此下一个 `extract` 从 0 开始） | `4193-4195` 把 `size` 传成 `uncompressed_buffer_bytes_remaining`；`3616-3620` 取 `min(size, remaining)`；`3624` 扣减；`3607/3613` 的补数据仅在 `minimum > remaining` 时触发，而此处 `minimum = 0` | 有代码保证 |
| P7 | `bytes ≥ 0`，否则提前返回 | `3616-3620` 的钳制 + `4196-4199` 的 `if (bytes < 0) return` | 有代码保证 |
| P8 | `s[i]` 初值为 0 且只在此处累加 | `4071` `size_t s[3] = {0, 0, 0};`、`4201` `s[i] += bytes;` | 有代码保证 |
| P9 | `i` 不会越出 `b[]`/`s[]` | `4148` 与 `4208` 均为 `for (i = 0; i < 3; i++)` | 有代码保证 |

由 P3-P5-P6 得：每个子流内累计消费 `Σ_k bytes_k = Σ_k P_k ≤ A_i`（`folder_outbytes_remaining` 从 `A_i` 出发，每轮只减 `P_k`）。再由 P1、P8 得到断言 A。

### 2.3 结论

**有界**。

- 断言 A 的每一项前提都有代码依据（行号见 2.2），没有一项落在“无代码保证”。
- 需要注意的两点边界：
  1. 断言 A 只覆盖 `b[i]`（`4200` 的**目的缓冲**）。源侧 `buff` 的边界由 `get_uncompressed_data` 的 `min(size, remaining)` 保证（`3616-3620`），不属于本断言。
  2. `extract_pack_stream` 的 `folder_outbytes_remaining` 上限同时也是 `setup_decode_folder` 的抽取预算；若压缩流声明的 `unpack` 小于实际可产出量，超出部分被**丢弃**（`3762-3764`、`3659-3661`），这是截断而非越界。
- 本结论是**静态**结论，未做运行时验证；若 P4/P5/P6 所在的函数被另一条线改动（harness 构建/格式解析），必须重算本点，不能沿用。

---

## 3. 静态候选

两点结论均为 `有界`，**本轮不产生 `candidate.md`**，也不进任何台账。

## 4. 对上一版汇总的修订

- `sinks.md` 里 `rar5.c:854` / `856` 的 `① 边界` 由 `guarded` 保留不变，但备注中的“851 的 idx 上界未见本地检查”应改为：**851 的 `idx` 由 `3519-3521` 的分支条件夹在 `[0,3]`，`q` 定长 4，有界**（见本文点 1）。
- `7zip.c:4200` 的 `① 边界` 由 `unknown` 修订为 **`guarded`**（断言 A 及 P1-P9）。修订依据写入 `sinks.md` 的备注列。

## 5. 结果口径（写给报告读者）

本污点表是 **lead 生成器，不是结论**：53 639 条路径不等于 53 639 个漏洞。117 组里 `unguarded=0`，所有索引/拷贝型写层 sink 都已在源码上判定为 `guarded`，最大的几组 `unknown` 是分配/释放；在拿到运行时证据（Sanitizer/崩溃/独立重放）之前，这些数字只能用于**排序与定位**，不能用于计数发现。
