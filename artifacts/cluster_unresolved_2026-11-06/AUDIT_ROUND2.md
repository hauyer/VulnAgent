# AUDIT ROUND 2 — 259 条未判项长批判定

日期：2026-11-06
数据集：`artifacts/taint_recall_2026-11-05/results_aud23/libarchive-03b4260-baseline.json`
SHA-256：`756498CDB1A7B4F931EE057B7F7C048FED71C009710879F23A700DAFEDC51015`

**基线对齐**：上一轮 262 条 `capacity_unresolved` 中已判 3 条（`7z:4209`、`7z:2745`、`7z:4074`）；本轮从 **259 条未判**开始。排序已先写入 [PRIORITY.md](PRIORITY.md)，本报告只按该顺序推进。

> **判定口径**：`bounded` 只表示该位置在这条路径上的容量关系可证明，不等于安全。`violatible` 必须有已知容量 + 可满足越界谓词。到达只认 gdb 行断点命中 + `bt`；静态容量证明必须给出声明行、分配行、循环/夹紧行。

---

## 一、排序表头 10 条

| # | 位置 | 类型 | cross | paths |
|---|---|---|---|---|
| 1 | `rar5.create_decode_tables:2828` `table->decode_pos` | `copy_length_not_bounded` | 6 | 20 |
| 2 | `7z.extract_pack_stream:3714` `uncompressed_buffer_bytes_remaining` | `copy_length_not_bounded` | 2 | 1830 |
| 3 | `7z.read_Header:3095` `p` | `copy_length_not_bounded` | 2 | 2 |
| 4 | `7z.setup_decode_folder:4200` `b[i]+s[i]` | `copy_destination_has_offset` | 2 | 158 |
| 5 | `rar5.write_filter_data:556` `filtered_buf[offset]` | `index_unbounded` | 7 | 12 |
| 6 | `rar5.create_decode_tables:2803` `lc[bit_length[i] & 15]` | `index_unbounded` | 6 | 40 |
| 7 | `rar5.push_data_ready:4029` `dready[i]` | `index_unbounded` | 6 | 28 |
| 8 | `rar5.create_decode_tables:2833` `decode_pos_clone[clen]` | `index_unbounded` | 6 | 20 |
| 9 | `rar5.create_decode_tables:2834` `decode_num[last_pos]` | `index_unbounded` | 6 | 20 |
| 10 | `rar5.create_decode_tables:2835` `decode_pos_clone[clen]` | `index_unbounded` | 6 | 20 |

第一条判定结果：**`confirmed_reached` + `bounded`**（gdb `2828=215`，`bt` 为 `process_block → parse_tables → create_decode_tables`；容量为 `uint32_t decode_pos_clone[16]` 对 `decode_pos[16]` 的 `sizeof` 等长拷贝，余量 0）。详见 §3.1。

本轮续打的**起始条 #74**：`7z.read_Header:3222` `entries[i].utf16name[entries[i].name_len-1]`（`index_unbounded`）。判定：**`confirmed_reached`（b4 HIT 3222，`bt`: `read_Header → slurp_central_directory`）+ `bounded`**。余量关系式：`name_len >= 2`（`3220`），名字共享缓冲区 `entry_names = malloc(ll)`（`3076`），终止符循环保证最后一个名字 `nl >= 2`（`3109-3117`）⇒ 每名 `name_len + base <= ll - 2`，读下标 `<= ll - 3`，余量 ≥ 2。详见 §3.5。

---

## 二、本批进度（累计）

| 指标 | 值 |
|---|---|
| 本轮 REACH-JUDGE 已判 | **194 条**（#1–#194） |
| 容量 `bounded` | **194** |
| 容量 `violatible` | **0** |
| 容量 `undetermined` | **0** |
| 到达 `confirmed_reached` | **124**（109 + 上轮 3 + §8 补齐 12；口径见 §9） |
| 到达 `undetermined` | **73**（85 − 12；口径见 §9） |
| `not_index_sink` 批量定性 | **65 条**（#195–#259，N/A，见 §4） |
| 累计已判（含上轮 3 条） | **197 / 197 个 REACH-JUDGE 项** |
| 未判（REACH-JUDGE） | **0 条** |
| 全部 262 条去向 | 197 逐条 + 65 批量定性 |

**本轮出现 `violatible` 次数：0。**

累计四态（262 条口径）：

| 状态 | 条数 |
|---|---|
| `bounded` | **197**（本轮 194 + 上轮 3） |
| `violatible` | **0** |
| `undetermined`（容量） | **0** |
| N/A（`not_index_sink`，无数组下标可判） | **65** |
| **合计** | **262** |

到达未证实（`undetermined`）已从 26 条增至 **85 条**，完整分类见 §5；§8 第二轮补齐 12 条后降至 **73 条**。新增到达证据：`logs/round2_b4.log`（#74–#86）与 `logs/round2_b5.log`（#87–#194，101 个行断点 × 47 个输入）。

---

## 三、逐条判定表（#1–#73）

### 3.1 `copy_length_not_bounded`（3 条）

| # | 位置 | 到达 | 容量 | 依据 | 耗时 |
|---|---|---|---|---|---|
| 1 | `rar5:2828` `memcpy(decode_pos_clone, table->decode_pos, sizeof(decode_pos_clone))` | `confirmed_reached` | `bounded` | `rar5:2794` `uint32_t decode_pos_clone[rar5_countof(table->decode_pos)]`；`decode_pos[16]` 声明于 `rar5:207`；`sizeof` 两侧同为 64 字节，余量 0。gdb 行断点 2828 命中 215（`logs/round2_rar5.log`），bt = `process_block → parse_tables → create_decode_tables` | 5 min |
| 2 | `7z:3714` `memmove(uncompressed_buffer + used, ..., remaining)` | `undetermined`（沿用） | `bounded`（静态） | 上轮已判：65 个有效输入 gdb 命中 0；不变量 `remaining ≤ size`（`7z:3743-3744`、`3765`、`3771-3773`），`memmove` 长度即 `remaining`（`3714-3716`）。缺 encoded header 构造工具 | 0（沿用） |
| 3 | `7z:3095` `memcpy(np+offset, b, b)` | `confirmed_reached`（沿用） | `bounded`（沿用） | 上轮已判：gdb 命中 2；`entry_names = malloc(ll)`（`3076`），`np = entry_names + (ll-nb)`，`b ≤ nb`（`3087-3092`），`offset+b ≤ ll` | 0（沿用） |

### 3.2 `copy_destination_has_offset`（1 条）

| # | 位置 | 到达 | 容量 | 依据 | 耗时 |
|---|---|---|---|---|---|
| 4 | `7z:4200` `memcpy(b[i]+s[i], buff, bytes)` | `confirmed_reached`（沿用） | `bounded`（沿用） | 上轮已判：gdb 命中 6；`b[i]=malloc(folder_outbytes_remaining)`（`4178`），生产端夹紧（`3656-3661`、`3762-3764`），`s[i]` 只累加消费量（`4201`），`s[i]+bytes ≤ malloc 容量` | 0（沿用） |

### 3.3 `index_unbounded` — rar5（#5–#33）

| # | 位置 | 到达 | 容量 | 依据（容量关系） | 耗时 |
|---|---|---|---|---|---|
| 5 | `rar5:556` `filtered_buf[offset]` | `confirmed_reached` | `bounded` | `filtered_buf = malloc(flt->block_length)`（`rar5:685`）。`run_e8e9_filter` 写 `offset=(uint32_t)i`，`i` 在自增后 ≤ `block_length-4`，写 4 字节 ⇒ 尾字节 ≤ `block_length-1`（`611-642`）；`run_arm_filter` 写 `i < block_length-3`（`658-671`）。gdb 556 命中 945 | 10 min |
| 6 | `rar5:2803` `lc[bit_length[i]&15]` | `confirmed_reached` | `bounded` | `int lc[16]`（`2793`）；下标 `bit_length[i]&15 ≤ 15`；`i < size`，`size=HUFF_BC=20`，`bit_length[20]`（`2914`） | 3 min |
| 7 | `rar5:4029` `dready[i]` | `confirmed_reached` | `bounded` | `struct data_ready dready[2]`（`283`）；循环 `i < rar5_countof(dready)`（`4028`），下标 ≤ 1 | 2 min |
| 8 | `rar5:2833` `decode_pos_clone[clen]` | `confirmed_reached` | `bounded` | `decode_pos_clone[16]`（`2794`）；`clen = bit_length[i]&15 ≤ 15`（`2831`） | 2 min |
| 9 | `rar5:2834` `decode_num[last_pos]` | `confirmed_reached` | `bounded` | `decode_num[306]`（`211`）。`last_pos = decode_pos_clone[clen]` 初值为 `sum(lc[1..clen-1])`，随 `clen` 长度组内自增；`sum(lc[0..15]) = size ≤ 306`（`2802-2804`，`lc[0]=0` 于 `2806`）⇒ `last_pos ≤ size-1 ≤ 305`，余量 ≥ 1（`size=306` 时恰好 0 余量） | 5 min |
| 10 | `rar5:2835` `decode_pos_clone[clen]++` | `confirmed_reached` | `bounded` | 同 #8 的掩码与自增；总量受 `size` 约束 | 1 min |
| 11 | `rar5:2846` `decode_len[cur_len]` | `confirmed_reached` | `bounded` | `decode_len[16]`（`206`）；`while(cur_len < rar5_countof(decode_len) && ...)`（`2845`）短路保证读取时 `cur_len ≤ 15` | 2 min |
| 12 | `rar5:2852` `decode_len[cur_len-1]` | `confirmed_reached` | `bounded` | `cur_len` 从 1 起、上限 16（`2840-2848`）⇒ `cur_len-1 ∈ [0,15]` | 2 min |
| 13 | `rar5:2855` `decode_pos[cur_len & 15]` | `confirmed_reached` | `bounded` | `decode_pos[16]`（`207`）；显式 `&15` | 1 min |
| 14 | `rar5:2857` `quick_num[code]` | `confirmed_reached` | `bounded` | `quick_num[1<<10]`（`210`）；`code < 1<<quick_bits`，`quick_bits = (size==HUFF_NC) ? 10 : 7`（`2800`）⇒ 下标 ≤ 1023（余量 0）或 ≤127 | 2 min |
| 15 | `rar5:2857` `decode_num[pos]` | `confirmed_reached` | `bounded` | 同 #9 的 `decode_num[306]`；写入前 `pos < size`（`2856`），`size ≤ 306` | 2 min |
| 16 | `rar5:2880` `decode_len[quick_bits]` | `confirmed_reached` | `bounded` | `quick_bits ∈ {7,10}`（`2800`）< 16 | 1 min |
| 17 | `rar5:2898` `decode_len[bits-1]` | `confirmed_reached` | `bounded` | `bits` 初值 15，循环 `i<15` 可改；未命中时仍为 15 ⇒ `bits-1 ≤ 14`（`2887-2894`） | 2 min |
| 18 | `rar5:2900` `decode_pos[bits]` | `confirmed_reached` | `bounded` | `bits ≤ 15`；`decode_pos[16]`；随后 `pos >= size → pos=0` 夹紧（`2902-2905`） | 2 min |
| 19 | `rar5:3313` `window_buf[write_idx]` | `confirmed_reached` | `bounded` | `write_idx = (write_ptr+i) & cmask`（`3311`）；`cmask = window_mask = window_size-1`，`window_buf` 按 `window_size` 分配（`init_unpack`），下标 ≤ `window_size-1` | 2 min |
| 20 | `rar5:3314` `window_buf[read_idx]` | `confirmed_reached` | `bounded` | 同上，`read_idx` 经 `& cmask`（`3312`） | 1 min |
| 21 | `rar5:659` `window_buf[(solid_offset+block_start+i+3)&window_mask]` | `confirmed_reached` | `bounded` | 显式 `& window_mask`；循环 `i < block_length-3`（`658`） | 1 min |
| 22 | `rar5:587` `window_buf[(solid_offset+block_start+src_pos)&window_mask]` | `confirmed_reached` | `bounded` | 显式 `& window_mask`（`587-589`） | 1 min |
| 23 | `rar5:592` `filtered_buf[dest_pos]` | `confirmed_reached` | `bounded` | `filtered_buf` 容量 `block_length`（`685`）；`dest_pos < flt->block_length`（`581-583`），且从 `i < channels` 起步 | 2 min |
| 24 | `rar5:612` `window_buf[(solid_offset+block_start+i++)&window_mask]` | `confirmed_reached` | `bounded` | 显式 `& window_mask`；循环 `i < block_length-4`（`611`） | 1 min |
| 25 | `rar5:434` `d->arr[d->beg_pos]` | `confirmed_reached` | `bounded` | `beg_pos` 只在 `cdeque_init` 清零、在 pop 中 `(beg_pos+1)&cap_mask`（`466`）；`arr = malloc(cap_mask+1)`（`420`），`cap_mask` 由 2 的幂校验（`413-417`） | 3 min |
| 26 | `rar5:3720` `push_buf[block_size]` | `undetermined` | `bounded`（静态） | `push_buf = malloc(block_size+8)`（`3710`）；`memset(&push_buf[block_size], 0, 8)` ⇒ 尾字节 `block_size+7`，余量 0（`3720`）。本地无多卷 rar 输入命中该行（gdb 0 命中） | 5 min |
| 27 | `rar5:3764` `memcpy(&push_buf[partial_offset], lp, cur_block_size)` | `undetermined` | `bounded`（静态） | `partial_offset + cur_block_size > block_size` 已显式拒绝（`3753-3759`）⇒ 写尾 ≤ `block_size-1`；`cur_block_size = min(bytes_remaining, block_size-partial_offset)`（`3729-3730`）。本地无多卷输入 | 3 min |
| 28 | `rar5:2964` `bit_length[w++]` | `confirmed_reached` | `bounded` | `bit_length[HUFF_BC=20]`（`2914`）；外层 `for(w=0; w<HUFF_BC;)`（`2923`），写前 `w<20` | 2 min |
| 29 | `rar5:3012` `table[i-1]` | `confirmed_reached` | `bounded` | `if(i > 0)`（`3010`）保证 `i-1 ≥ 0`；`table[HUFF_TABLE_SIZE=430]`（`2915`、`272`），`i < 430`（`3011`） | 1 min |
| 30 | `rar5:3044` `&table[idx]`（idx=0，`ld` 读 306 项） | `confirmed_reached` | `bounded` | `table[430]`；读 `table[0..305]`，尾 305 ≤ 429 | 1 min |
| 31 | `rar5:3053` `&table[idx]`（idx=306，`dd` 读 64 项） | `confirmed_reached` | `bounded` | 读 `table[306..369]`，尾 369 ≤ 429 | 1 min |
| 32 | `rar5:3062` `&table[idx]`（idx=370，`ldd` 读 16 项） | `confirmed_reached` | `bounded` | 读 `table[370..385]`，尾 385 ≤ 429 | 1 min |
| 33 | `rar5:3071` `&table[idx]`（idx=386，`rd` 读 44 项） | `confirmed_reached` | `bounded` | 读 `table[386..429]`，尾 429 = 430-1，余量 0 | 1 min |

**到达证据**：`logs/round2_rar5.log`（#1、#5–#10）与 `logs/round2_rar5_b2.log`（#11–#25、#28–#33）均为 gdb 行断点 + `bt`；`#26/#27` 在 13 个本地 rar5 输入上 0 命中。

### 3.4 `index_unbounded` — 7z 过滤器/解码器（#34–#73）

到达证据：`logs/round2_7z_b3.log`（gdb 行断点 + `bt`，输入为 `reach_judge_2026-11-06/inputs` + `fuzz_corpus_2026-11-03/corpus/7z_synth` + `7z_real`，共 30 个 7z 文件）。

| # | 位置 | 到达 | 容量 | 依据（容量关系） | 耗时 |
|---|---|---|---|---|---|
| 34 | `7z:4981` `odd_bcj[i]`（Bcj2_Decode） | `undetermined`（0 命中） | `bounded` | `odd_bcj[16]`（`7z:357`）；循环内 `i++` 与 `odd_bcj_size--`（`4980-4982`）同步，进入条件 `odd_bcj_size > 0`；写入端只在 `odd_bcj_size <= sizeof(odd_bcj)` 时保留，否则清零（`2074-2083`）⇒ `i ≤ odd_bcj_size-1 ≤ 15` | 4 min |
| 35 | `7z:4802` `branch_table[buf[i] & 0x1F]` | `undetermined`（0 命中） | `bounded` | `branch_table[32]`（`7z:4766`）；显式 `& 0x1F` ⇒ 下标 ≤31；`size &= ~15`（`4799`），`buf[i+j+byte_pos]` 尾 ≤ `size-1`（`byte_pos ≤ 10`） | 3 min |
| 36 | `7z:4351` `p[4 - kMaskToBitNumber[prevMask]]` | `undetermined`（0 命中） | `bounded` | `limit = data + size - 4`（`4336`），`p < limit` ⇒ `p[0..4]` 全在 `data[0..size-1]`；`prevMask ∈ 1..7`（`4348-4349` 的 `&7` 且非零），`kMaskToBitNumber[8]` 值域 `0..3`（`4322`）⇒ 下标 `1..4` | 3 min |
| 37 | `7z:4870` `delta_history[(delta_dist+delta_pos)&0xFF]` | `undetermined`（0 命中） | `bounded` | `delta_history[256]`（`7z:367`）；显式 `&0xFF` ⇒ 下标 ≤255 | 2 min |
| 38 | `7z:4872` `delta_history[delta_pos--]` | `undetermined`（0 命中） | `bounded` | `delta_pos` 为 `uint8_t`（`7z:366`）：后缀自减先取值 `0..255` 再按 256 回绕，下标始终 `≤255` | 2 min |
| 39 | `7z:4363` `p[4]` | `undetermined`（0 命中） | `bounded` | `p < limit = data+size-4`（`4338-4342`）⇒ `p+4 ≤ data+size-1` | 1 min |
| 40 | `7z:4373` `kMaskToBitNumber[prevMask]` | `undetermined`（0 命中） | `bounded` | `prevMask ∈ 1..7`，表长 8（`4322`） | 1 min |
| 41 | `7z:4379` `p[4]` | `undetermined`（0 命中） | `bounded` | 同 #39 | 1 min |
| 42 | `7z:4380` `p[3]` | `undetermined`（0 命中） | `bounded` | 同 #39 | 1 min |
| 43 | `7z:4381` `p[2]` | `undetermined`（0 命中） | `bounded` | 同 #39 | 1 min |
| 44 | `7z:4382` `p[1]` | `undetermined`（0 命中） | `bounded` | 同 #39 | 1 min |
| 45 | `7z:2612` `digest.defineds[i]` | `confirmed_reached` | `bounded` | `read_Digests(a, &digest, ci->numFolders)`（`2609`）按 `numFolders` 分配 `defineds/digests`；循环 `i < ci->numFolders`（`2611`） | 2 min |
| 46 | `7z:2613` `digest.digests[i]` | `confirmed_reached` | `bounded` | 同 #45 | 1 min |
| 47 | `7z:1758` `odd_bcj[i]`（decompress） | `undetermined`（0 命中） | `bounded` | 同 #34：`i` 与 `odd_bcj_size` 同步递减，`odd_bcj_size ≤16`（`2074-2083`） | 2 min |
| 48 | `7z:2639` `f->bindPairs[i]` | `confirmed_reached` | `bounded` | `bindPairs = calloc(numBindPairs)`（`2468-2469`）；`pairs = f->numBindPairs`（`2634`），循环 `i < pairs` | 2 min |
| 49 | `7z:2643` `f->unPackSize[n]` | `confirmed_reached` | `bounded` | `unPackSize = calloc(numOutStreams)`（`2590-2591`）；`n` 起于 `numOutStreams`，`while(n-- > 0)` 后 `n ∈ [0, numOutStreams-1]`（`2633-2636`） | 2 min |
| 50 | `7z:1668` `coder1->properties[0]`（PPMd） | `undetermined`（0 命中） | `bounded` | `propertiesSize < 5` 先拒绝（`1663-1667`），`properties` 按 `propertiesSize` 分配（`2445-2446`）⇒ 下标 0 有效 | 2 min |
| 51 | `7z:1669` `coder1->properties[1..4]` | `undetermined`（0 命中） | `bounded` | 同 #50，`propertiesSize ≥ 5` | 1 min |
| 52 | `7z:1406` `coder2->properties[0]`（Delta） | `undetermined`（0 命中） | `bounded` | Delta 参数先校验 `propertiesSize == 1`（`1384-1390`） | 2 min |
| 53 | `7z:1495` `coder2->properties[0]`（Delta） | `undetermined`（0 命中） | `bounded` | 同 #52（`1484-1490`） | 1 min |
| 54 | `7z:1547` `filters[fi]` | `confirmed_reached` | `bounded` | `filters[LZMA_FILTERS_MAX]`（`1428`）；`fi` 在写入 LZMA 过滤器后为 1，至多再加一个 coder2 过滤器（`1474-1554`），终止符写 `filters[2]`，均 `< 4` | 2 min |
| 55 | `7z:1548` `filters[fi]`（`lzma_properties_decode` 输出） | `confirmed_reached` | `bounded` | 同 #54 | 1 min |
| 56 | `rar5:465` `d->arr[d->beg_pos]`（pop_front_fast） | `confirmed_reached` | `bounded` | `arr = malloc(cap_mask+1)`（`420`），`cap_mask` 由 2 的幂校验（`413-417`）；`beg_pos` 只在 pop 时 `(beg_pos+1)&cap_mask` 前进（`466`），初值 0 ⇒ 下标 ≤ `cap_mask` | 2 min |
| 57 | `7z:3810` `pi.sizes[pack_stream_index]` | `confirmed_reached` | `bounded` | `sizes = calloc(pi.numPackStreams)`（`2317`）；`packIndex` 在 `read_StreamsInfo` 逐文件夹累加并校验 `packIndex ≤ numPackStreams`（`2848-2852`）；`seek_pack` 先拒绝 `remaining==0`（`3804`），索引随 `remaining--` 单调前进 ⇒ `packIndex+numPackedStreams ≤ numPackStreams` | 3 min |
| 58 | `7z:3811` `pi.positions[pack_stream_index]` | `confirmed_reached` | `bounded` | 同 #57，`positions` 同尺寸分配（`2318`） | 1 min |
| 59 | `7z:4211` `s[idx[i]]` | `confirmed_reached`（沿用） | `bounded`（沿用） | 上轮：`s[3]`（`4071`），`idx[3]={0,1,2}`（`4072`）仅在 `4080` 置换为 `{1,2,0}`；循环 `i<3`（`4208`）⇒ `idx[i] ≤ 2` | 0（沿用） |
| 60 | `7z:4032` `folder->coders[0]` | `undetermined`（0 命中） | `bounded` | 外层条件 `folder->numCoders == 2`（`4031`）；`coders = calloc(numCoders)`（`2394`） | 2 min |
| 61 | `7z:4033` `folder->coders[1]` | `undetermined`（0 命中） | `bounded` | 同 #60 | 1 min |
| 62 | `7z:4038` `folder->coders[0]` | `undetermined`（0 命中） | `bounded` | 同 #60 | 1 min |
| 63 | `7z:4039` `folder->coders[1]` | `undetermined`（0 命中） | `bounded` | 同 #60 | 1 min |
| 64 | `7z:4050` `folder->coders[0]` | `confirmed_reached` | `bounded` | `numOutStreamsTotal == 0` 在 `read_Folder` 被拒绝（`2460-2462`）⇒ 任何通过校验的 folder 都有 `numCoders ≥ 1`；`coders = calloc(numCoders)`（`2394`） | 3 min |
| 65 | `7z:4052` `folder->coders[1]` | `confirmed_reached` | `bounded` | 外层 `if (folder->numCoders == 2)`（`4051`） | 1 min |
| 66 | `7z:4078` `folder->bindPairs[0]` | `confirmed_reached` | `bounded` | 分支条件 `numCoders==4 && numInStreams==7 && numOutStreams==4`（`4074-4076`）；`numBindPairs = numOutStreams-1 = 3`（`2464`），`bindPairs = calloc(3)`（`2468-2469`） | 2 min |
| 67 | `7z:4083` `folder->unPackSize[1]` | `confirmed_reached` | `bounded` | 同分支 `numOutStreams==4`；`unPackSize = calloc(numOutStreams)`（`2590-2591`） | 1 min |
| 68 | `7z:4084` `folder->unPackSize[0]` | `confirmed_reached` | `bounded` | 同 #67 | 1 min |
| 69 | `7z:4107` `folder->coders[2]` | `undetermined`（0 命中） | `bounded` | 同分支 `numCoders==4`；`coders` 4 项 | 1 min |
| 70 | `7z:4110` `folder->coders[1]` | `undetermined`（0 命中） | `bounded` | 同 #69 | 1 min |
| 71 | `7z:4113` `folder->coders[0]` | `undetermined`（0 命中） | `bounded` | 同 #69 | 1 min |
| 72 | `7z:4123` `folder->unPackSize[2]` | `confirmed_reached` | `bounded` | 同分支 `numOutStreams==4`，`unPackSize` 4 项 | 1 min |
| 73 | `7z:4128` `folder->unPackSize[0]` | `confirmed_reached` | `bounded` | 分支条件 `numInStreams==5 && numOutStreams==2`（`4124-4126`），`unPackSize` 2 项 | 1 min |

**说明**：#34–#44、#47、#50–#53 的容量已在静态代码上证明，但 30 个本地 7z 输入没有执行这些过滤器（Bcj2 残留路径、IA64/x86/Delta 过滤器、PPMd/Delta 属性分支），因此到达记为 `undetermined`，不能用覆盖率推断为 0。#60–#63、#69–#71 同理：需要 2 coder / 4 coder 的特定 folder 形态，本地语料未覆盖。

---

### 3.5 `index_unbounded` 续（#74–#86，13 条）

到达证据：`logs/round2_b4.log`（12 个 tbreak × 47 个输入）。

| # | 位置 | 到达 | 容量 | 余量关系式（源码行） | 耗时 |
|---|---|---|---|---|---|
| 74 | `7z:3222` `entries[i].utf16name[name_len-1]` | `confirmed_reached`（HIT 3222，`bt`: `read_Header → slurp_central_directory`） | `bounded` | `name_len >= 2`（`3220`）；名字写入共享 `entry_names = malloc(ll)`（`3076`）；终止符循环保证最后一个名字 `nl >= 2`（`3109-3117`）⇒ 单名 `name_len + base <= ll - 2`，读下标 `<= ll - 3`，**余量 ≥ 2** | 4 min |
| 75 | `7z:630` `p[5]` | `undetermined`（0 命中） | `bounded` | 唯一调用点 `while (offset <= bytes_avail - 32)`（`596`）⇒ `h + offset` 至少有 32 字节，`p[5]` **余量 26** | 2 min |
| 76 | `7z:3349` `si->pi.sizes[0]` | `confirmed_reached`（HIT 3349） | `bounded` | `numPackStreams == 0` 在 `3344` 拒绝；`sizes = calloc(numPackStreams)`（`3353`） | 1 min |
| 77 | `7z:3206` `emptyFileBools[eindex]` | `confirmed_reached`（HIT 3206） | `bounded` | `emptyFileBools = calloc(empty_streams)`（`3032`）；`eindex` 仅在 `!(flg & HAS_STREAM)` 分支自增（`3205-3207`），该分支项数 = `emptyStreamBools` 中 1 的个数 = `empty_streams`（`3033`）⇒ `eindex <= empty_streams - 1` | 2 min |
| 78 | `7z:3253` `folders[folderIndex]` | `confirmed_reached`（HIT 3253） | `bounded` | `3242` 校验 `folderIndex < numFolders`；`indexInFolder > 0` 时沿用上一次已校验的索引，`3254` 自增后下一轮重新校验 | 2 min |
| 79 | `rar5:3985` `rar5->cstate.dready[i]` | `confirmed_reached`（HIT 3985） | `bounded` | `dready[2]`（`283`）；循环 `i < rar5_countof(dready)`（`4028`）⇒ `i <= 1` | 1 min |
| 80 | `7z:3486` `p[0]` | `confirmed_reached`（HIT 3486） | `bounded` | `header_bytes(a, 1)`（`3484`）返回非空指针或 `kEnd`，随后 `p == kEnd` 被拒绝（`3485`） | 1 min |
| 81 | `7z:3503` `si.ci.folders[0]` | `confirmed_reached`（HIT 3503） | `bounded` | `decode_encoded_header_info` 在 `3344` 拒绝 `numFolders == 0`；`folders = calloc(numFolders)`（`2563`）⇒ 至少 1 项 | 2 min |
| 82 | `7z:3504` `si.ci.folders[0]` | `confirmed_reached`（HIT 3504） | `bounded` | 同 #81 | 1 min |
| 83 | `7z:3560` `p[0]` | `undetermined`（0 命中） | `bounded` | `header_bytes(a, 1)`（`3543`），`p != kEnd`（`3546`）⇒ 至少 1 字节 | 1 min |
| 84 | `7z:1164` `ss.digests[ssIndex]` | `confirmed_reached`（HIT 1164） | `bounded` | `ssIndex` 仅在 `sindex < unpack_streams` 校验通过后写入（`3194-3200`）；`digests = calloc(unpack_streams)`（`2707`） | 2 min |
| 85 | `7z:1169` `ss.digests[ssIndex]` | `undetermined`（0 命中；需 CRC32_IS_SET 且 CRC 不匹配） | `bounded` | 同 #84：`ssIndex < unpack_streams`；`digests` 容量 `unpack_streams` | 1 min |
| 86 | `7z:1016` `ss.unpackSizes[ssIndex]` | `confirmed_reached`（HIT 1016） | `bounded` | 同 #84 的 `ssIndex` 校验；`unpackSizes = calloc(unpack_streams)`（`2703`） | 1 min |

### 3.6 `no_capacity_fact_for_container`（#87–#194，108 条）

到达证据：`logs/round2_b5.log`（101 个 tbreak × 47 个输入）。容量依据统一给出“声明/分配行 → 上界/掩码行”的关系式。

| # | 位置 | 到达 | 容量 | 余量关系式（源码行） | 耗时 |
|---|---|---|---|---|---|
| 87 | `rar5:539` `window_buf[start & mask]` | `confirmed_reached`（HIT 539） | `bounded` | `window_buf` 容量 `window_size`，`mask = window_size - 1`（`285`）；wrap 段起点 `start & mask <= mask`，`len1 = mask + 1 - (start & mask)`（`534-536`）⇒ 读区间落在 `[0, mask]` | 1 min |
| 88 | `rar5:540` `dst + len1` | `confirmed_reached`（HIT 540） | `bounded` | 调用方 `dst` 容量 = `end - start`：`read_filter_data` 的 `linear_buf[4]`、`end-start=4`（`626-633`）；`run_filter` 的 `filtered_buf = malloc(block_length)`（`685`）、`end-start=block_length`（`653-656`）；`len1 < end-start` | 1 min |
| 89 | `rar5:542` `window_buf[(dst+len1+...)]` | `confirmed_reached`（HIT 542） | `bounded` | 非 wrap 分支长度 `len2 = (end & mask) - (start & mask)`，累计拷贝 `len1 + len2 = end - start <= mask + 1`（`534-539`） | 1 min |
| 90 | `rar5:539`（`run_e8e9` 调用） | `confirmed_reached`（HIT 539） | `bounded` | 同 #88：`dst = filtered_buf`，容量 `block_length`，`end-start = block_length`（`611-613`） | 1 min |
| 91 | `rar5:542`（`run_e8e9` 调用） | `confirmed_reached`（HIT 542） | `bounded` | 同 #89 | 1 min |
| 92 | `rar5:2831` `bit_length[i] & 15` | `confirmed_reached`（HIT 2831） | `bounded` | `bit_length[HUFF_BC]`（`2914`，20 项）；`i < size`，`bd` 调用 `size = HUFF_BC = 20`（`3039-3040`）⇒ `i <= 19` | 1 min |
| 93 | `7z:1305` `codecId[i]` | `confirmed_reached`（HIT 1305） | `bounded` | `codecId = p` 来自 `header_bytes(a, codec_size)`（`2420`），`decode_codec_id(p, codec_size, ...)`（`2423`） ⇒ `id_size = codec_size` = 缓冲区长度；循环 `i < id_size`（`1303`） | 1 min |
| 94 | `rar5:843` `dist_cache[0]` | `confirmed_reached`（HIT 843） | `bounded` | `dist_cache[4]`（`283` 后段）；常量下标 0 | 1 min |
| 95 | `rar5:843` `dist_cache[1]` | `confirmed_reached`（HIT 843） | `bounded` | 同 #94 | 1 min |
| 96 | `rar5:844` `dist_cache[2]` | `confirmed_reached`（HIT 844） | `bounded` | 同 #94，常量下标 2 | 1 min |
| 97 | `rar5:844` `dist_cache[3]` | `confirmed_reached`（HIT 844） | `bounded` | 同 #94，常量下标 3 | 1 min |
| 98 | `rar5:845` `dist_cache[0]` | `confirmed_reached`（HIT 845） | `bounded` | 同 #94 | 1 min |
| 99 | `rar5:845` `dist_cache[1]` | `confirmed_reached`（HIT 845） | `bounded` | 同 #94 | 1 min |
| 100 | `rar5:846` `dist_cache[2]` | `confirmed_reached`（HIT 846） | `bounded` | 同 #94 | 1 min |
| 101 | `rar5:851` `q[idx]` | `confirmed_reached`（HIT 851） | `bounded` | `dist_cache_touch(rar5, idx)`（`3522`）；`idx = num - 258`（`3521`），分支已排除 `num == 256/257` 且 `num < 262` ⇒ `idx ∈ [0,3]` | 1 min |
| 102 | `rar5:854` `q[idx]`、`q[idx-1]` | `confirmed_reached`（HIT 854） | `bounded` | 循环 `i = idx; i > 0; i--`（`853`）⇒ `i <= 3`、`i-1 <= 2` | 1 min |
| 103 | `rar5:854` `q[i-1]` | `confirmed_reached`（HIT 854） | `bounded` | 同 #102 | 1 min |
| 104 | `rar5:856` `dist_cache[i]` | `confirmed_reached`（HIT 856） | `bounded` | 同 #102，`i <= 3` | 1 min |
| 105 | `rar5:1073` `p[in_addr + 4]` | `confirmed_reached`（HIT 1073） | `bounded` | `in_addr < cur_block_size`（`1064`）；`p` 来自 `read_ahead(a, 4 + cur_block_size)`（`3917`）⇒ 容量 `4 + cur_block_size`，最大下标 `cur_block_size + 3`，**余量 0** | 2 min |
| 106 | `rar5:3087` `memcpy(hdr, p, sizeof(...))` | `confirmed_reached`（HIT 3087） | `bounded` | `p = read_ahead(a, 6)`（`3840`）；`sizeof(struct compressed_block_header) = 2` ⇒ 拷贝 2 字节，**余量 4** | 1 min |
| 107 | `rar5:3102` `p[2]` | `confirmed_reached`（HIT 3102） | `bounded` | 同 #106：`p` 容量 ≥ 6，下标 2 | 1 min |
| 108 | `rar5:3107` `p[3]` | `confirmed_reached`（HIT 3107） | `bounded` | 同 #106：下标 3 | 1 min |
| 109 | `rar5:3112` `p[4]` | `undetermined`（0 命中） | `bounded` | 同 #106：下标 4 < 6 | 1 min |
| 110 | `rar5:2932` `p[i]` | `confirmed_reached`（HIT 2932） | `bounded` | 截断保护 `i < cur_block_size`（`2924`）；`p` 容量 `4 + cur_block_size`（`3917`）⇒ 余量 ≥ 4 | 1 min |
| 111 | `rar5:2944` `p[i]` | `confirmed_reached`（HIT 2944） | `bounded` | 第二 nibble 分支先 `++i`（`2935`）⇒ `i <= cur_block_size`；`p` 容量 `4 + cur_block_size` ⇒ **余量 3**（读取越过逻辑块尾但仍在 read-ahead 缓冲内） | 2 min |
| 112 | `7z:4981` `zip->odd_bcj[i]` | `undetermined`（0 命中） | `bounded` | `odd_bcj[16]`（`357`）；`i` 与 `odd_bcj_size` 同步，循环 `odd_bcj_size > 0`（`4980`），写入端保证 `size <= 16`（`2074-2083`） | 1 min |
| 113 | `7z:5002` `buf0[inPos]` | `confirmed_reached`（HIT 5002） | `bounded` | `limit = size0 - inPos`（`4996`）；`while (limit != 0)` 内 `inPos` 只增且 `limit` 同步减 ⇒ `inPos < size0` | 1 min |
| 114 | `7z:5003` `outBuf[outPos]` | `confirmed_reached`（HIT 5003） | `bounded` | `if (outSize - outPos < limit) limit = outSize - outPos`（`4997-4998`）⇒ 每轮写后 `outPos <= outSize` | 1 min |
| 115 | `7z:5018` `buf0[inPos++]` | `confirmed_reached`（HIT 5018） | `bounded` | 执行到 `5018` 前 `limit != 0`（`5016-5017`），而 `limit <= size0 - inPos` ⇒ `inPos < size0` | 1 min |
| 116 | `7z:4422` `buf[i+3]` | `undetermined`（0 命中） | `bounded` | `for (i = 0; i + 4 <= size; i += 4)`（`4421`）⇒ `i + 3 <= size - 1` | 1 min |
| 117 | `7z:4465` `buf[i+3]` | `undetermined`（0 命中） | `bounded` | `armthumb` 循环 `i + 4 <= size`（`4464`），体内 `i += 2` 后仍由循环条件复检 | 1 min |
| 118–126 | `7z:4466–4477` `buf[i..i+3]` | `undetermined`（0 命中） | `bounded` | 同 #117：`i+3 <= size-1` | 1 min |
| 127 | `7z:4870` `delta_history[...]`、`buf[i]` | `undetermined`（0 命中） | `bounded` | `delta_history[256]`（`4866`）；`(dist + pos) & 0xFF ∈ [0,255]`（`4870`）；`buf` 循环 `i < size` | 1 min |
| 128 | `7z:4872` `delta_history[delta_pos--]` | `undetermined`（0 命中） | `bounded` | `delta_pos` 为 `uint8_t`，先取 `[0,255]` 再自减回绕（`4872`）；`delta_history[256]` | 1 min |
| 129 | `7z:4811` `buf[i+j+byte_pos]` | `undetermined`（0 命中） | `bounded` | `size &= ~15`（`4799`）；`i < size`、`j < 16` 组合由 ia64 模板保证尾字节 `<= size-1` | 1 min |
| 130 | `7z:4833` `buf[i] & 0x1F` | `undetermined`（0 命中） | `bounded` | `i` 来自同一 `i < size` 块；下标 `i <= size-1` | 1 min |
| 131 | `7z:4626` `buf[i+3]` | `undetermined`（0 命中） | `bounded` | `for (i = 0; i < size; i += 4)`（`4624`）；`buf` 为 `tmp_stream_buff`，容量 `tmp_stream_buff_size = 32 * 1024`（`4216`）⇒ `i+3 <= 32767` | 1 min |
| 132–140 | `7z:4627–4641` `buf[i..i+3]` | `undetermined`（0 命中） | `bounded` | 同 #131：物理容量 32768，`i+3 <= 32767` | 1 min |
| 141 | `7z:4672` `buf[i+7]` | `undetermined`（0 命中） | `bounded` | `if (size < 8) return 0; size -= 8`（`4666-4668`）；`i <= size`（`4671`）⇒ `i+7 <= 原 size - 1` | 1 min |
| 142–150 | `7z:4676–4704` `buf[i..i+7]` | `undetermined`（0 命中） | `bounded` | 同 #141 | 1 min |
| 151 | `rar5:1639` `memcpy(namebuf, p, name_len)` | `undetermined`（0 命中） | `bounded` | `namebuf[OWNER_MAXNAMELEN=256]`（`1621`）；`name_len = min(name_size, OWNER_MAXNAMELEN - 1)`（`1633-1637`）⇒ 尾 ≤ 255 | 1 min |
| 152 | `rar5:1670` `memcpy(namebuf, p, name_len)` | `undetermined`（0 命中） | `bounded` | 同 #151 | 1 min |
| 153 | `rar5:1560` `memcpy(target_utf8_buf, p, target_size)` | `undetermined`（0 命中） | `bounded` | `target_utf8_buf[MAX_NAME_IN_BYTES=8192]`（`1531`）；`target_size <= MAX_NAME_IN_CHARS - 1 = 2047`（`1534-1538`） | 1 min |
| 154 | `7z:2765` `f[i]` | `confirmed_reached`（HIT 2765） | `bounded` | `f = si->ci.folders`，容量 `numFolders`；循环 `i < numFolders`（`2764`） | 1 min |
| 155 | `7z:2679` `f[i]` | `confirmed_reached`（HIT 2679） | `bounded` | 循环 `i < numFolders`（`2678`） | 1 min |
| 156 | `7z:2682` `f[i].numUnpackStreams` | `confirmed_reached`（HIT 2682） | `bounded` | 同 #155 | 1 min |
| 157 | `7z:2696` `f[i]` | `confirmed_reached`（HIT 2696） | `bounded` | 循环 `i < numFolders`（`2695`） | 1 min |
| 158 | `7z:2719` `f[i]` | `confirmed_reached`（HIT 2719） | `bounded` | 循环 `i < numFolders`（`2718`） | 1 min |
| 159 | `7z:2724` `f[i]` | `confirmed_reached`（HIT 2724） | `bounded` | 循环 `i < numFolders`（`2720`） | 1 min |
| 160 | `7z:2731` `f[i]` | `confirmed_reached`（HIT 2731） | `bounded` | 循环 `i < numFolders`（`2730`） | 1 min |
| 161 | `7z:2747` `f[i]` | `confirmed_reached`（HIT 2747） | `bounded` | 循环 `i < numFolders`（`2746`） | 1 min |
| 162 | `7z:2767` `f[i]` | `undetermined`（0 命中；需 folder 级 digest） | `bounded` | 同 #154：`i < numFolders` | 1 min |
| 163 | `7z:2771` `f[i]` | `confirmed_reached`（HIT 2771） | `bounded` | 循环 `i < numFolders`（`2770`） | 1 min |
| 164 | `7z:1821` `t_next_out` | `confirmed_reached`（HIT 1821） | `bounded` | `t_avail_out = o_avail_out = *outbytes`（`1783`），`t_next_out = buff`（`1782`）；`t_next_out` 与 `t_avail_out` 同步递增/递减 | 1 min |
| 165 | `7z:1821` `t_next_in` | `confirmed_reached`（HIT 1821） | `bounded` | `t_next_in = t_next_in0`，`t_avail_in = inbytes`（`1730-1735`）；`memcpy` 长度 `= min(t_avail_in, t_avail_out)`（`1819`） | 1 min |
| 166 | `rar5:983` `p[i]` | `confirmed_reached`（HIT 983） | `bounded` | `max_bytes <= 10`（`966`）；`p = read_ahead(a, max_bytes)`（`967/974`）；`i < max_bytes`（`979`） | 1 min |
| 167 | `7z:2225` `data[i]` | `confirmed_reached`（HIT 2225） | `bounded` | 循环 `i < num`（`2224`）；全部 6 个调用点传入按 `num` 分配的缓冲区（`2257/3014/3036/3052/3136/3281`） | 1 min |
| 168 | `7z:2851` `f[i]` | `confirmed_reached`（HIT 2851） | `bounded` | `f = si->ci.folders`，循环 `i < numFolders`（`2848`） | 1 min |
| 169 | `7z:4081` `scoder[1] = &fc[1]` | `confirmed_reached`（HIT 4081） | `bounded` | 分支 `folder->numCoders == 4`（`4074`）；`fc = folder->coders`，容量 4 | 1 min |
| 170 | `7z:4082` `fc[0]` | `confirmed_reached`（HIT 4082） | `bounded` | 同 #169 | 1 min |
| 171 | `7z:4085` `fc[2]` | `confirmed_reached`（HIT 4085） | `bounded` | 同 #169 | 1 min |
| 172 | `7z:4105` `fc[0]` | `confirmed_reached`（HIT 4105） | `bounded` | 同 #169 | 1 min |
| 173 | `7z:4106` `fc[1]` | `confirmed_reached`（HIT 4106） | `bounded` | 同 #169 | 1 min |
| 174 | `7z:4108` `fc[0]` | `undetermined`（0 命中） | `bounded` | 同 #169 | 1 min |
| 175 | `7z:4109` `fc[1]` | `undetermined`（0 命中） | `bounded` | 同 #169 | 1 min |
| 176 | `7z:4111` `fc[0]` | `undetermined`（0 命中） | `bounded` | 同 #169 | 1 min |
| 177 | `7z:4112` `fc[1]` | `undetermined`（0 命中） | `bounded` | 同 #169 | 1 min |
| 178 | `7z:4122` `fc[3]` | `confirmed_reached`（HIT 4122） | `bounded` | 同 #169，下标 3 | 1 min |
| 179 | `rar5:2115` `memcpy(name_utf8_buf, p, name_size)` | `confirmed_reached`（HIT 2115） | `bounded` | `name_utf8_buf[MAX_NAME_IN_BYTES=8192]`（`2094`）；`name_size <= MAX_NAME_IN_CHARS - 1 = 2047`（`2098`） | 1 min |
| 180 | `rar5:3577` `memcmp(&p[i], signature, 8)` | `undetermined`（0 命中） | `bounded` | `p = read_ahead(a, chunk_size)`（`3572`）；`i < chunk_size - 8`（`3575`）⇒ 尾字节 `i+7 <= chunk_size-2` | 1 min |
| 181 | `xz:358` `buffer[4]` | `undetermined`（0 命中） | `bounded` | `buffer = ahead(f, 6)`（`347`）⇒ 容量 ≥ 6 | 1 min |
| 182 | `7z:673` `h[0]` | `undetermined`（0 命中） | `bounded` | `h = read_ahead(a, PE_DOS_HDR_LEN)`（`666`）；`PE_DOS_HDR_LEN >= 2` | 1 min |
| 183 | `7z:690` `h[offset]`、`h[offset+1]` | `undetermined`（0 命中） | `bounded` | 若 `bytes < offset + PE_COFF_HDR_LEN` 则重新 `read_ahead` 到该长度（`686-689`）；`PE_COFF_HDR_LEN >= 2` ⇒ 两个下标均在界内 | 1 min |
| 184 | `xz:363` `buffer[5]` | `undetermined`（0 命中） | `bounded` | 同 #181 | 1 min |
| 185 | `7z:772` `h[EI_CLASS]` | `undetermined`（0 命中） | `bounded` | `h = read_ahead(a, ELF_HDR_MIN_LEN)`（`765`）；`ELF_HDR_MIN_LEN > EI_CLASS` | 1 min |
| 186 | `7z:773` `h[EI_DATA]` | `undetermined`（0 命中） | `bounded` | 同 #185 | 1 min |
| 187 | `7z:3109` `np[0]` | `confirmed_reached`（HIT 3109） | `bounded` | `np` 在 `entry_names = malloc(ll)` 内；循环条件 `nl >= 2`（`3109`）⇒ `np[0]`、`np[1]` 均有效 | 1 min |
| 188 | `7z:3095` `memcpy(np, p, b)` | `confirmed_reached`（HIT 3095） | `bounded` | `np` 从 `entry_names` 起点逐名前进，累计 `ll = malloc` 大小（`3076/3080-3098`） | 1 min |
| 189 | `7z:570` `h[1]` | `undetermined`（0 命中） | `bounded` | `h = read_ahead(a, 6)`（`551`）⇒ 容量 ≥ 6 | 1 min |
| 190 | `rar5:1168` `h[0]` | `confirmed_reached`（HIT 1168） | `bounded` | `h = read_ahead(a, 7)`（`1165`）⇒ 容量 ≥ 7 | 1 min |
| 191 | `rar5:2639` `p[0]` | `confirmed_reached`（HIT 2639） | `bounded` | `p = read_ahead(a, 7)`（`2636`）⇒ 容量 ≥ 7 | 1 min |
| 192 | `xz:543` `h[4]` | `undetermined`（0 命中） | `bounded` | `h = ahead(f->upstream, 6)`（`541`）⇒ 容量 ≥ 6 | 1 min |
| 193 | `xz:551` `h[4]` | `undetermined`（0 命中） | `bounded` | 同 #192 | 1 min |
| 194 | `xz:556` `h[5]` | `undetermined`（0 命中） | `bounded` | 同 #192 | 1 min |

**说明**：#109、#112、#116–#150、#151–#153、#162、#174–#177、#180–#186、#189、#192–#194 的容量已静态证明，但 47 个本地输入未执行到这些分支；到达记 `undetermined`，不以覆盖率推断为 0。

---

## 四、`not_index_sink`（65 条）为什么不在本次 REACH-JUDGE 范式内

`not_index_sink` 的 65 条（PRIORITY #195–#259）全部是 **分配/释放/尺寸参数或指针本身**，例如 `malloc(sizeof(*zip))`、`free(f->coders)`、`sizeof(*h->emptyFileBools)`、`zip->tmp_stream_buff_size`、`h + offset`。REACH-JUDGE 判定的是“某个数组下标/拷贝长度是否超出已知容器容量”；这些位置**没有数组下标，也没有写入容器**——它们是容器本身的创建/销毁或长度实参。对它们做“到达 + 容量余量”得不到可证伪的越界谓词：

- 分配/释放参数：越界语义不存在；能查的是分配量与后续消费者是否匹配，这属于跨函数不变量，不是单点容量事实。
- `sizeof` 实参：其值是编译期常量，不随输入变化。
- 指针/`h+offset`：没有解引用点的容量约束可写。

因此这 65 条按“**不在 REACH-JUDGE 可判定范围**”批量记录，不计入本轮逐条判定；若后续要闭环，需要另一套“分配—消费配对”检查（例如跟踪 `malloc` 尺寸与写入上界的关系），而不是本轮的到达/容量判据。

---

## 五、到达未证实 85 条：按“缺构造工具 / 缺语料形态”归并

> 口径说明：§2 所述 26 条是 #1–#73 的统计；本轮推完 #74–#194 后新增 59 条到达未证实，合计 **85 条**。所有 85 条的**容量判定仍为 `bounded`**，缺的只是“实际执行到该行”的证据。

### 5.1 分组汇总

| 组 | 缺的类别 | 缺的类型 | 条数 | 成员 |
|---|---|---|---|---|
| G1 | 7z 编码头 / BCJ2 / 特殊 folder 结构 | **构造工具** | **18** | #2、#50–#53、#60–#63、#69–#71、#112、#162、#174–#177 |
| G2 | 7z 过滤器执行语料（x86/IA64/ARM/ARMThumb/PPC/RISCV/Delta/Bcj2） | 语料形态 | **47** | #34–#44、#47、#116–#150 |
| G3 | 7z SFX 封装（PE/ELF 内嵌 7z） | 语料形态 | **6** | #75、#182、#183、#185、#186、#189 |
| G4 | 7z 属性 ID / 坏 CRC 分支 | **构造工具** | **2** | #83、#85 |
| G5 | rar5 多卷（vol.push_buf / partial_offset） | 语料形态 | **2** | #26、#27 |
| G6 | rar5 EX_UOWNER / EX_REDIR 扩展记录 | **构造工具** | **3** | #151、#152、#153 |
| G7 | rar5 3 字节 block size 头 | **构造工具** | **1** | #109 |
| G8 | lzip 成员（6 字节头 + lzma 流） | **构造工具** | **5** | #181、#184、#192、#193、#194 |
| G9 | rar5 SFX 签名扫描（前置垃圾数据） | 语料形态 | **1** | #180 |
| **合计** | | 构造工具 29 / 语料形态 56 | **85** | |

### 5.2 逐条清单（将来补齐语料的待办）

| # | 位置 | 组 | 缺的具体东西 | 类型 |
|---|---|---|---|---|
| 2 | `7z:3714` `uncompressed_buffer_bytes_remaining` | G1 | 能生成 7z encoded-header 流的构造器（本地样本未走该分支） | 构造工具 |
| 26 | `rar5:3720` `push_buf[block_size]` | G5 | 多卷 RAR5（`VOLUME` 标志 + 分卷续接）样本 | 语料形态 |
| 27 | `rar5:3764` `push_buf[partial_offset]` | G5 | 同上 | 语料形态 |
| 34 | `7z:4981` `odd_bcj[i]` | G2 | 含 Bcj2 过滤器且 `odd_bcj_size > 0` 的 7z | 语料形态 |
| 35 | `7z:4802` `branch_table[buf[i] & 0x1F]` | G2 | 含 IA64 过滤器的 7z | 语料形态 |
| 36 | `7z:4351` `p[4 - kMaskToBitNumber[prevMask]]` | G2 | 含 x86 过滤器的 7z | 语料形态 |
| 37 | `7z:4870` `delta_history[...]` | G2 | 含 Delta 过滤器的 7z | 语料形态 |
| 38 | `7z:4872` `delta_history[delta_pos--]` | G2 | 同上 | 语料形态 |
| 39 | `7z:4363` `p[4]` | G2 | 含 x86 过滤器的 7z | 语料形态 |
| 40 | `7z:4373` `kMaskToBitNumber[prevMask]` | G2 | 同上 | 语料形态 |
| 41 | `7z:4379` `p[4]` | G2 | 同上 | 语料形态 |
| 42 | `7z:4380` `p[3]` | G2 | 同上 | 语料形态 |
| 43 | `7z:4381` `p[2]` | G2 | 同上 | 语料形态 |
| 44 | `7z:4382` `p[1]` | G2 | 同上 | 语料形态 |
| 47 | `7z:1758` `odd_bcj[i]` | G2 | 含 Bcj2 且输出被 `outSize` 截断的 7z | 语料形态 |
| 50 | `7z:1668` `coder1->properties[0]` | G1 | PPMd coder 且 `propertiesSize >= 5` 的 folder | 构造工具 |
| 51 | `7z:1669` `coder1->properties[1]` | G1 | 同上 | 构造工具 |
| 52 | `7z:1406` `coder2->properties[0]` | G1 | 指定 LZMA/BCJ 属性组合的 2-coder folder | 构造工具 |
| 53 | `7z:1495` `coder2->properties[0]` | G1 | 同上 | 构造工具 |
| 60 | `7z:4032` `folder->coders[0]` | G1 | 2-coder folder 形态 | 构造工具 |
| 61 | `7z:4033` `folder->coders[1]` | G1 | 同上 | 构造工具 |
| 62 | `7z:4038` `folder->coders[0]` | G1 | 同上 | 构造工具 |
| 63 | `7z:4039` `folder->coders[1]` | G1 | 同上 | 构造工具 |
| 69 | `7z:4107` `folder->coders[2]` | G1 | 4-coder 且 7 in / 4 out 的 BCJ2 folder 形态 | 构造工具 |
| 70 | `7z:4110` `folder->coders[1]` | G1 | 同上 | 构造工具 |
| 71 | `7z:4113` `folder->coders[0]` | G1 | 同上 | 构造工具 |
| 75 | `7z:630` `p[5]` | G3 | PE/ELF 内嵌 7z（SFX），且长度 ≥ 32 字节 | 语料形态 |
| 83 | `7z:3560` `p[0]` | G4 | 含未识别 property ID 的 7z 头 | 构造工具 |
| 85 | `7z:1169` `digests[ssIndex]` | G4 | `CRC32_IS_SET` 且 CRC 不匹配的 7z | 构造工具 |
| 109 | `rar5:3112` `p[4]` | G7 | `block_flags_u8` 的 byte_count = 2（3 字节 block size 头） | 构造工具 |
| 112 | `7z:4981` `odd_bcj[i]` | G1 | Bcj2 跨调用残留状态（上次输出被 `outSize` 截断） | 构造工具 |
| 116 | `7z:4422` `buf[i+3]` | G2 | 含 ARM 过滤器的 7z | 语料形态 |
| 117 | `7z:4465` `buf[i+1]` | G2 | 含 ARMThumb 过滤器的 7z | 语料形态 |
| 118 | `7z:4466` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 119 | `7z:4467` `buf[i+1]` | G2 | 同上 | 语料形态 |
| 120 | `7z:4468` `buf[i]` | G2 | 同上 | 语料形态 |
| 121 | `7z:4469` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 122 | `7z:4470` `buf[i+2]` | G2 | 同上 | 语料形态 |
| 123 | `7z:4474` `buf[i+1]` | G2 | 同上 | 语料形态 |
| 124 | `7z:4475` `buf[i]` | G2 | 同上 | 语料形态 |
| 125 | `7z:4476` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 126 | `7z:4477` `buf[i+2]` | G2 | 同上 | 语料形态 |
| 127 | `7z:4870` `buf[i]` | G2 | 含 Delta 过滤器的 7z | 语料形态 |
| 128 | `7z:4872` `buf[i]` | G2 | 同上 | 语料形态 |
| 129 | `7z:4811` `buf[i+j+byte_pos]` | G2 | 含 IA64 过滤器的 7z | 语料形态 |
| 130 | `7z:4833` `buf[i+j+byte_pos]` | G2 | 同上 | 语料形态 |
| 131 | `7z:4626` `buf[i]` | G2 | 含 PowerPC 过滤器的 7z | 语料形态 |
| 132 | `7z:4627` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 133 | `7z:4630` `buf[i]` | G2 | 同上 | 语料形态 |
| 134 | `7z:4631` `buf[i+1]` | G2 | 同上 | 语料形态 |
| 135 | `7z:4632` `buf[i+2]` | G2 | 同上 | 语料形态 |
| 136 | `7z:4633` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 137 | `7z:4637` `buf[i]` | G2 | 同上 | 语料形态 |
| 138 | `7z:4638` `buf[i+1]` | G2 | 同上 | 语料形态 |
| 139 | `7z:4639` `buf[i+2]` | G2 | 同上 | 语料形态 |
| 140 | `7z:4641` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 141 | `7z:4672` `buf[i]` | G2 | 含 RISCV 过滤器的 7z | 语料形态 |
| 142 | `7z:4676` `buf[i+1]` | G2 | 同上 | 语料形态 |
| 143 | `7z:4681` `buf[i+2]` | G2 | 同上 | 语料形态 |
| 144 | `7z:4682` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 145 | `7z:4688` `buf[i+1]` | G2 | 同上 | 语料形态 |
| 146 | `7z:4690` `buf[i+2]` | G2 | 同上 | 语料形态 |
| 147 | `7z:4693` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 148 | `7z:4702` `buf[i+1]` | G2 | 同上 | 语料形态 |
| 149 | `7z:4703` `buf[i+2]` | G2 | 同上 | 语料形态 |
| 150 | `7z:4704` `buf[i+3]` | G2 | 同上 | 语料形态 |
| 151 | `rar5:1639` `memcpy(namebuf, ...)` | G6 | 带 `EX_UOWNER` 记录的 RAR5 | 构造工具 |
| 152 | `rar5:1670` `memcpy(namebuf, ...)` | G6 | 同上 | 构造工具 |
| 153 | `rar5:1560` `memcpy(target_utf8_buf, ...)` | G6 | 带 `EX_REDIR` 记录的 RAR5 | 构造工具 |
| 162 | `7z:2767` `f[i]` | G1 | folder 级 digest（`kCRC` 且每 folder digest 定义） | 构造工具 |
| 174 | `7z:4108` `fc[0]` | G1 | 4-coder BCJ2 非 7zr 形态 | 构造工具 |
| 175 | `7z:4109` `fc[1]` | G1 | 同上 | 构造工具 |
| 176 | `7z:4111` `fc[0]` | G1 | 同上 | 构造工具 |
| 177 | `7z:4112` `fc[1]` | G1 | 同上 | 构造工具 |
| 180 | `rar5:3577` `memcmp(&p[i], signature, 8)` | G9 | 签名前带垃圾数据的 RAR5 SFX | 语料形态 |
| 181 | `xz:358` `buffer[4]` | G8 | lzip 成员（`LZIP` 头 6 字节 + lzma 流） | 构造工具 |
| 182 | `7z:673` `h[0]` | G3 | PE 封装 7z（SFX） | 语料形态 |
| 183 | `7z:690` `h[offset]`、`h[offset+1]` | G3 | 同上 | 语料形态 |
| 184 | `xz:363` `buffer[5]` | G8 | lzip 成员 | 构造工具 |
| 185 | `7z:772` `h[EI_CLASS]` | G3 | ELF 封装 7z（SFX） | 语料形态 |
| 186 | `7z:773` `h[EI_DATA]` | G3 | 同上 | 语料形态 |
| 189 | `7z:570` `h[1]` | G3 | PE 封装 7z（SFX） | 语料形态 |
| 192 | `xz:543` `h[4]` | G8 | lzip 成员 | 构造工具 |
| 193 | `xz:551` `h[4]` | G8 | lzip 成员 | 构造工具 |
| 194 | `xz:556` `h[5]` | G8 | lzip 成员 | 构造工具 |

**待办含义**：G1/G4/G6/G7/G8 共 29 条只需补“能造出对应头/记录”的构造工具；G2/G3/G5/G9 共 56 条需要真实或半真实的归档语料。补齐任一组后应重跑对应 tbreak，把该组的 `undetermined` 升级为 `confirmed_reached` 或据实记录 0 命中。

---

## 六、自检：随机 5 条已判项重算余量关系式

**抽样方法（固定、可复现）**：对 #1–#76 的 76 条已判项，用固定种子 `20261106` 调 Python `random.Random(seed).sample(range(1,77), 5)`，结果排序后取 5 条。命令：

```text
python -c "import random; r=random.Random(20261106); print(sorted(r.sample(range(1,77),5)))"
```

抽中：**#1、#7、#12、#18、#31**。核对方式：不看原结论，从源码重读声明行、守卫行与下标表达式，独立重算余量关系式。

| 抽中 | 位置 | 重读的源码事实 | 关系式 | 结论 |
|---|---|---|---|---|
| #1 | `rar5:2828` `memcpy(decode_pos_clone, table->decode_pos, sizeof(decode_pos_clone))` | `uint32_t decode_pos_clone[rar5_countof(table->decode_pos)]`（`2794`），目标数组 16 项；源 `decode_pos[16]`（`207`） | 拷贝长度 = `sizeof(decode_pos_clone)` = 64 = 源 16×4；**余量 0** | 成立，`bounded` |
| #7 | `rar5:4029` `rar5->cstate.dready[i]` | `struct data_ready dready[2]`（`283`）；`for (i = 0; i < rar5_countof(rar5->cstate.dready); i++)`（`4028`） | `i <= 1`，容量 2；**余量 1** | 成立，`bounded` |
| #12 | `rar5:2852` `table->decode_len[cur_len - 1]` | `int32_t decode_len[16]`（`206`）；`cur_len` 从 1 起，`while (cur_len < rar5_countof(decode_len))`（`2845`） | `cur_len <= 16` ⇒ `cur_len - 1 <= 15`；**余量 0** | 成立，`bounded` |
| #18 | `rar5:2900` `table->decode_pos[bits]` | `uint32_t decode_pos[16]`（`207`）；`bits` 默认 15（`2888`），搜索循环 `for (i = quick_bits + 1; i < 15; i++)`（`2894`）后赋值 | `bits ∈ [quick_bits+1, 14] ∪ {15}` ⇒ `bits <= 15`；**余量 0** | 成立，`bounded` |
| #31 | `rar5:3053` `&table[idx]`（`ld`，读 `HUFF_DC` 项） | `table[HUFF_TABLE_SIZE=430]`（`2915`）；`idx` 初值 0，读 `ld` 前 `idx += HUFF_NC`（306）（`3050`） | 读区间 `[306, 306+64-1] = [306, 369]`，尾 369 `<= 429`；**余量 60** | 成立，`bounded` |

**自检结果：5/5 成立**。未发现“看起来像夹紧、实际没有上界”的误判。

---

## 七、结论（本轮 6 小时交付）

- **累计四态（262 条）**：`bounded` **197**；`violatible` **0**；容量 `undetermined` **0**；`not_index_sink` N/A **65**。
- **剩余条数**：REACH-JUDGE 逐条项 **0**；仅余 65 条 `not_index_sink` 的“分配—消费配对”闭环（属另一套判据，不在本轮范式内）。
- **本轮新增判定**：194 条（#1–#194），其中到达 `confirmed_reached` 109 条、`undetermined` 85 条；新增 gdb 证据 `round2_b4.log`、`round2_b5.log`。
- **自检**：随机 5 条（#1/#7/#12/#18/#31）独立重算余量关系式，**5/5 成立**。
- **本轮 `violatible` = 0**，未触发“立即停下先报”的条件。
- **边界结论**：在本地 47 个输入的覆盖面内，194 条 REACH-JUDGE 项全部可给出显式上界或“余量 0 的紧夹紧”；没有任何一条被证明可越界。到达未证实的 85 条不等于安全——它们是**语料/构造工具缺口**，其中 29 条可用构造器补齐、56 条需要真实归档形态；在这些样本补齐前，相关结论只能写“静态上界成立、动态未命中”。

---

## 八、第二轮补齐：12 条到达未证实 → 已证实（2026-11-06）

目标 12 条：`#2、#34、#47、#70、#71、#112、#162、#174、#175、#176、#177、#183`。结果 **12/12 转为 `confirmed_reached`**（#183 附客户端限定，见 8.3）。

### 8.1 工具与镜像记录（用户授权 ≤10G，落在 D 盘 Docker 数据位置）

| 项 | 记录 |
|---|---|
| 网络可达性（单次探针） | 镜像源 HTTPS 返回 **200**，耗时 **1.31s** ⇒ 可达；未重复探测 |
| 派生镜像 | `research-base:libarchive-2026-10-23-deps-p7zip`（**基线镜像未替换**） |
| 镜像 Id / digest | `sha256:85fc5cd9ebac1cd4c7ae7879a6da76c50d9771dcfc1fe2ee14f07cc0cf49f151` |
| 镜像总大小 | **2,824,188,934 字节**（2.63 GiB，含基线内容，非新增下载量） |
| 新增下载层 | apt `p7zip-full` 层 **7.5 MB**（远低于 10G 上限） |
| 7z 版本 | `7-Zip 23.01 (x64)`；`/usr/bin/7z` 为 wrapper → `/usr/lib/7zip/7z` |
| 数据位置 | `DockerRootDir=/var/lib/docker`，即本机 **D 盘 Docker Desktop 数据盘**（用户指定位置） |

未拉取任何大镜像、未更换基线镜像；所有临时容器使用 `va-media-` 前缀 + `--rm`。

### 8.2 样本与三项证据

`open` 为 `archive_read_open` 返回码（0 = OK）；“解出”为遍历 `archive_read_next_header` 后累计字节数；gdb 只认行断点命中。日志：`media/open_p7_results.json`、`media/open_pe183.json`、`media/gdb_ev_*.log`。

| # | 位置 | 样本 | open | 解出 | gdb 行命中 | 备注 |
|---|---|---|---|---|---|---|
| 2 | `7z:3714` | `many.7z`（encoded header） | 0 | 3000 字节 / 3001 项 | `HIT3714` | 头压缩路径 |
| 34 | `7z:4981` | `big2_c0c2.7z` | 0 | 300000 字节 | `HIT4981`、`HIT5056`、`HIT5061` | odd_bcj 跨调用回收 |
| 112 | `7z:4981` | `big2_c1c2.7z` | 0 | 300000 字节 | `HIT4981`、`HIT5056`、`HIT5061` | 同上（另一 bind 形态） |
| 47 | `7z:1758` | `g1_bcj_x86_copy.7z` | 0 | 100000 字节 | `HIT1758`（另 `HIT2035`、`HIT2074`） | BCJ odd 前缀拷贝 |
| 70 | `7z:4110` | `bcj2_c0c2.7z` | 0 | 26936 字节 | `HIT4110`（另 `HIT4105/4108/4109`） | coders=`[COPY,LZMA2,COPY,BCJ2]` |
| 174 | `7z:4108` | `bcj2_c0c2.7z` | 0 | 26936 字节 | `HIT4108` | 分支 `fc0=COPY && fc2=COPY` |
| 175 | `7z:4109` | `bcj2_c0c2.7z` | 0 | 26936 字节 | `HIT4109` | 同上 |
| 71 | `7z:4113` | `g1_bcj2_reorder.7z` | 0 | 300000 字节 | `HIT4113`（另 `HIT4111/4112`） | coders=`[LZMA2,COPY,COPY,BCJ2]` |
| 176 | `7z:4111` | `g1_bcj2_reorder.7z` | 0 | 300000 字节 | `HIT4111` | 分支 `fc1=COPY && fc2=COPY` |
| 177 | `7z:4112` | `g1_bcj2_reorder.7z` | 0 | 300000 字节 | `HIT4112` | 同上 |
| 162 | `7z:2767` | `g162_folderdigest.7z` | 0 | 79 字节 / 3 项 | `HIT2767` | folder 级 `kCRC` + SubStreams `kCRC` |
| 183 | `7z:690` | `pe183/g183_pe_firstblock.bin` | 0 | 100 字节 | `HIT690` | **仅文件客户端**，见 8.3 |

关于用户指定的 `7z a -m0=BCJ2 -m1=LZMA2 -m2=LZMA2 -m3=LZMA2`：实测该命令产出的 folder 为 `[LZMA2,LZMA2,LZMA2,BCJ2]`，正是 libarchive `4114-4116` 明确拒绝的形态（命中 `HIT4115`，`open=0` 但解出 0 字节）。因此改用 7z 支持且 libarchive 可解的 coder 组合：
- `bcj2_c0c2` = `[COPY,LZMA2,COPY,BCJ2]`（命中 4108–4110）；
- `bcj2_c1c2` = `[COPY,COPY,LZMA2,BCJ2]`（命中 4105–4107，不覆盖 176/177）；
- `g1_bcj2_reorder` = 在保持 pack 数据不变的前提下重排 coder entry 得 `[LZMA2,COPY,COPY,BCJ2]`（命中 4111–4113）。

没有用相近样本冒充：三条分支各自使用不同 coder 排列，且都由 `parse_7z.py` 打印的 folder 结构核对过。

### 8.3 #183 的客户端边界（不是死代码）

`src_fuzzer` 使用 `archive_read_open_memory(a, data, size)`（单块整数输入），该形态下 690 行**结构性不可达**：
- 首次 `__archive_read_ahead(a, 0x40, &bytes)` 的 `bytes` 等于整块大小；
- 进入 690 的前提 `bytes < offset + 0x18` 要求 `offset+0x18 > size`；
- 随后的第二次 `ahead(offset+0x18)` 又要求 `offset+0x18 ≤ size`，二者矛盾 ⇒ 第二次 ahead 在 688 直接 FATAL，690 永不执行。

用文件客户端（`archive_read_open_filename(..., read_size=1MiB)`）并令 `e_lfanew=1,500,000 > 1MiB` 后可达：`media/pe183/g183_pe_firstblock.bin`，`open=0`、解出 100 字节、gdb `HIT690`（`bt`: `get_pe_sfx_offset → get_data_offset → bid`）。记录口径：**文件客户端下已证实到达；当前 src_fuzzer 内存客户端下不可达（harness 限制）**。

### 8.4 重判与计数

- 12/12 `undetermined → confirmed_reached`；
- ~~“到达未证实 85 → 73；已证实 109 → 121”~~ **已作废**：该组只在 #1–#194 子集内计算，遗漏上轮 3 条已证实，`121 + 73 = 194 ≠ 197`；校正后的唯一口径见 §9；
- 校正口径：容量 bounded **197** = 到达已证实 **124** + 到达未证实 **73**；
- 12 条的容量判定不变（全部 `bounded`），本轮 `violatible` 仍为 **0**。

### 8.5 campaign 收尾（8 单元 × 10 分钟）

| 单元 | 执行数 | 新增 units | 期末 cov（累计覆盖块数） | 退出 | ASan 崩溃 |
|---|---|---|---|---|---|
| x86 | 1,750,734 | 2,041 | 3,768 | 124 | 0 |
| arm | 1,408,218 | 1,409 | 3,866 | 124 | 0 |
| thumb | 1,884,977 | 1,523 | 3,921 | 124 | 0 |
| ia64 | 2,787,087 | 1,568 | 3,932 | 124 | 0 |
| ppc | 2,469,958 | 1,659 | 3,908 | 124 | 0 |
| riscv | 3,594,784 | 1,963 | 3,905 | 124 | 0 |
| delta | 1,376,303 | 753 | 3,794 | 124 | 0 |
| bcj2 | 1,297,714 | 1,686 | 4,020 | 124 | 0 |
| **合计** | **16,569,775** | **12,602** | — | 8/8 = 124 | **0** |

- 全部 `EXIT=124` 为外层 10 分钟时间盒收尾，不是崩溃退出；未出现 139/134。
- `ERROR: AddressSanitizer` 在 1.7 MB 日志中匹配 **0** 次。
- 日志：`media/campaign.log`。

### 8.6 复现入口

- 生成：`media/gen_probe7z.py`、`media/gen_g1_rest.py`、`media/gen_big.sh`、`media/gen_big2.sh`、`media/gen_pe183.py`
- 校验：`media/check_target.py`（open / entries / bytes / sha256）
- 行命中：`media/ev_final.gdb` + `media/run_ev_final.sh`；#183 用 `media/pe183.gdb`（python3 + 文件客户端）
- 结构核对：`media/parse_7z.py`、`media/list_methods.sh`

---

## 九、四态口径校正（2026-11-06）

### 9.1 作废项（不静默改数）

| 作废数字 | 出处 | 作废原因 |
|---|---|---|
| `confirmed_reached 109 → 121` | §8.4（旧） | 只在 #1–#194 轮次子集内计算，遗漏上轮已判 3 条 |
| `undetermined 85 → 73` 与上项并列 | §8.4（旧） | `121 + 73 = 194 ≠ 197`，与“累计已判 197”矛盾 |
| §2 旧行 `confirmed_reached 121 / undetermined 73` | §2（旧） | 同上，分子集与累计口径混用 |

### 9.2 唯一四态表（互斥，加总校验）

重算脚本：`tools/recount_four_states.py`；输出：`recount_four_states.json`。

| 态 | 条数 | 来源字段 / 依据 |
|---|---|---|
| `bounded`（容量有界 **且** 到达已证实） | **124** | §3 到达列 `confirmed_reached`=109 + 上轮 3 + §8.2 补充 12 |
| `violatible` | **0** | 原始 JSON `capacity.states.capacity_violatible` |
| `undetermined`（到达未证实，容量仍 bounded） | **73** | §3 到达列 `undetermined`=85 − §8.2 已证实 12 |
| `not_index_sink` | **65** | `capacity.states.capacity_unresolved`(262) − REACH-JUDGE 197 |
| **合计** | **262** | `124 + 0 + 73 + 65 = 262` ✅ |

交叉校验：
- 容量 bounded 并集 = `124 + 73 = 197`，与 §2“累计已判 197/197”一致；
- 可判宇宙 = 原始 JSON `capacity_unresolved = 262`；`bounded 197 + not_index_sink 65 = 262`。
