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

---

## 二、本批进度（累计）

| 指标 | 值 |
|---|---|
| 本轮已判 | **73 条**（#1–#73） |
| 容量 `bounded` | **73** |
| 容量 `violatible` | **0** |
| 容量 `undetermined` | **0** |
| 到达 `confirmed_reached` | 47 |
| 到达 `undetermined` | 26 |
| 累计已判（含上轮 3 条） | **76 / 262** |
| **剩余未判** | **186 条** |

**本轮出现 `violatible` 次数：0。**

到达 `undetermined` 的 26 条：#2（缺 encoded-header 构造工具）、#26/#27（缺多卷 rar5 输入）、#34–#44/#47/#50–#53/#60–#63/#69–#71（本地 7z 语料未执行对应过滤器/分支，见 §3.4）。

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

## 四、`not_index_sink`（65 条）为什么不在本次 REACH-JUDGE 范式内

`not_index_sink` 的 65 条（PRIORITY #195–#259）全部是 **分配/释放/尺寸参数或指针本身**，例如 `malloc(sizeof(*zip))`、`free(f->coders)`、`sizeof(*h->emptyFileBools)`、`zip->tmp_stream_buff_size`、`h + offset`。REACH-JUDGE 判定的是“某个数组下标/拷贝长度是否超出已知容器容量”；这些位置**没有数组下标，也没有写入容器**——它们是容器本身的创建/销毁或长度实参。对它们做“到达 + 容量余量”得不到可证伪的越界谓词：

- 分配/释放参数：越界语义不存在；能查的是分配量与后续消费者是否匹配，这属于跨函数不变量，不是单点容量事实。
- `sizeof` 实参：其值是编译期常量，不随输入变化。
- 指针/`h+offset`：没有解引用点的容量约束可写。

因此这 65 条按“**不在 REACH-JUDGE 可判定范围**”批量记录，不计入本轮逐条判定；若后续要闭环，需要另一套“分配—消费配对”检查（例如跟踪 `malloc` 尺寸与写入上界的关系），而不是本轮的到达/容量判据。

---

## 五、剩余 186 条的推进顺序

严格按 [PRIORITY.md](PRIORITY.md)：

1. `index_unbounded` 剩余 **13 条**（#74–#86）：`read_Header`（`3222`、`3206`、`3253`）、`check_7zip_header_in_sfx`（`630`）、`decode_encoded_header_info`（`3349`）、`rar5.use_data`（`3985`）、`slurp_central_directory`（`3486`、`3503`、`3504`、`3560`）、`archive_read_format_7zip_read_data`（`1164`、`1169`）、`archive_read_format_7zip_read_header`（`1016`）。
2. `copy_length_not_bounded` 与 `copy_destination_has_offset` 已在本轮 #1–#4 清零（3 + 1 条全部 `bounded`）。
3. `no_capacity_fact_for_container` 108 条：按“函数簇”批量给容量关系式（多数是显式掩码、循环上界同源、或 `size` 参数配对），逐簇登记。
4. `not_index_sink` 65 条：按 §4 批量定性，不出单点判定。

---

## 六、结论（本批）

- 本轮已判 **73 条**，容量 **全部 `bounded`**，**`violatible` = 0**。
- 73 条中到达 `confirmed_reached` 47 条；另 26 条到达 `undetermined`，原因分别为：缺 encoded-header 7z 构造工具（#2）、缺多卷 rar5 输入（#26/#27）、本地 7z 语料未执行对应过滤器或 folder 形态（#34–#44/#47/#50–#53/#60–#63/#69–#71）。
- **剩余 186 条未判**，按 §5 顺序继续：13 条 `index_unbounded` 余项，108 条 `no_capacity_fact_for_container`，65 条 `not_index_sink` 批量定性。
