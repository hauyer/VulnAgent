# AUD-18 distinct sink 汇总（2026-11-05）

- run_id: `9c761706c9164f488933`
- taint_digest: `95583d410c8ce6b519a04d48ee954db29c5c81dec8a082413ffbe3f37c837b09`（与 `taint_summary.json` 落盘值一致，重算自 `program_index.json` 冻结的 `taint_entry_basis` / `taint_scope_files`）
- 路径总数: 53639；分组数: 117
- 来源: `artifacts/aud18_scope_e2e_sample_2026-11-05/sink_groups.json`（由 `C:\tmp\aud18_sinks_probe.py` 生成本轮聚合）

## 口径

- 聚合键 = 终点 `文件:行` + 终点函数 + `sink_tier`。
- ① 边界：`guarded` = 该行访问在代码上有可指认上界（循环条件 / `min()` / 常量下标 / 分配计数同源 / 已核对的调用方契约）；`unguarded` = 该行越界可达且未见上界；`unknown` = 分配/释放等非索引访问，或依赖跨函数不变量、调用方未核对。
- ② 外部输入：`yes` = 该函数直接解析/变换来自归档的字节或头部元数据；`no` = 纯生命周期（分配/释放/cleanup）；`unknown` = 无法从读到的代码确认。
- 判不准一律写 `unknown`，不猜。本次三份文件（7zip / rar5 / xz）的核对范围是冻结工作区 `artifacts/research/workspaces/9c761706c9164f488933/workspace/src/libarchive`。

## 计数

| 类别 | 分组数 | 路径数 |
|---|---|---|
| unguarded | 0 | 0 |
| unknown | 51 | 4229 |
| guarded | 66 | 49410 |
| **合计** | **117** | **53639** |

`unguarded` 分组数 = 0：本轮没有可指认的越界写/读落点。路径数的 tier 分布（同一行可能同时出现在 write 与 read 层）：见下表。

| tier | 分组数 | 路径数 |
|---|---|---|
| write | 106 | 51607 |
| read | 11 | 2032 |

## 真正的待核项（索引/拷贝型，但本地无断言）

分配/释放类 `unknown` 不构成越界候选；下表只保留索引或拷贝型 sink 中判为 `unknown` 的行。

| # | 终点 file:line | 终点函数 | sink | tier | 路径数 | 起点符号数 | ① 边界 | ② 外部输入 | 备注 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | libarchive/archive_read_support_format_7zip.c:4200 | setup_decode_folder | memcpy | write | 158 | 3 | unknown | yes | 本地无断言；依赖 extract_pack_stream 3762-3764 的 folder_outbytes_remaining 上限与 get_uncompressed_data 的消费计数 |

## 优先分组（unguarded+write+外部输入 → unknown+write+外部输入 → guarded+write+外部输入 → 其余按条数）

| # | 终点 file:line | 终点函数 | sink | tier | 路径数 | 起点符号数 | ① 边界 | ② 外部输入 | 备注 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | libarchive/archive_read_support_format_7zip.c:3977 | setup_decode_folder | free | write | 3476 | 3 | unknown | yes | 释放 BCJ2 子流缓冲；无索引访问 |
| 2 | libarchive/archive_read_support_format_7zip.c:4178 | setup_decode_folder | malloc | write | 158 | 3 | unknown | yes | 按 folder_outbytes_remaining 分配子流；无索引访问 |
| 3 | libarchive/archive_read_support_format_7zip.c:4200 | setup_decode_folder | memcpy | write | 158 | 3 | unknown | yes | 本地无断言；依赖 extract_pack_stream 3762-3764 的 folder_outbytes_remaining 上限与 get_uncompressed_data 的消费计数 |
| 4 | libarchive/archive_read_support_format_7zip.c:4218 | setup_decode_folder | malloc | write | 158 | 3 | unknown | yes | tmp_stream_buff 分配；无索引访问 |
| 5 | libarchive/archive_read_support_format_7zip.c:3672 | extract_pack_stream | malloc | write | 40 | 1 | unknown | yes | 解压缓冲分配；无索引访问 |
| 6 | libarchive/archive_read_support_format_7zip.c:3701 | extract_pack_stream | realloc | write | 40 | 1 | unknown | yes | 解压缓冲扩容；无索引访问 |
| 7 | libarchive/archive_read_support_format_rar5.c:2014 | process_head_file | realloc | write | 36 | 3 | unknown | yes | window_buf 按头部 window_size 重分配；无索引访问 |
| 8 | libarchive/archive_read_support_format_7zip.c:2263 | read_Digests | calloc | write | 10 | 1 | unknown | yes | 分配 num 个 digests；无索引访问 |
| 9 | libarchive/archive_read_support_format_7zip.c:2248 | read_Digests | malloc | write | 8 | 1 | unknown | yes | 分配 num 个 defineds；无索引访问 |
| 10 | libarchive/archive_read_support_format_rar5.c:683 | run_filter | free | write | 8 | 3 | unknown | yes | run_filter 释放旧 filter 缓冲；无索引访问 |
| 11 | libarchive/archive_read_support_format_7zip.c:2335 | read_PackInfo | calloc | write | 4 | 1 | unknown | yes | 分配 numPackStreams；无索引访问 |
| 12 | libarchive/archive_read_support_format_7zip.c:2337 | read_PackInfo | calloc | write | 4 | 1 | unknown | yes | 分配 numPackStreams；无索引访问 |
| 13 | libarchive/archive_read_support_format_7zip.c:2394 | read_Folder | calloc | write | 4 | 1 | unknown | yes | 2390 numCoders<=4 后分配；无索引访问 |
| 14 | libarchive/archive_read_support_format_7zip.c:2446 | read_Folder | malloc | write | 4 | 1 | unknown | yes | 分配 propertiesSize；无索引访问 |
| 15 | libarchive/archive_read_support_format_7zip.c:2469 | read_Folder | calloc | write | 4 | 1 | unknown | yes | 分配 bindPairs；无索引访问 |
| 16 | libarchive/archive_read_support_format_7zip.c:2558 | read_CodersInfo | calloc | write | 4 | 1 | unknown | yes | 分配 folders/unPackSize；无索引访问 |
| 17 | libarchive/archive_read_support_format_7zip.c:2591 | read_CodersInfo | calloc | write | 4 | 1 | unknown | yes | 分配 folders/unPackSize；无索引访问 |
| 18 | libarchive/archive_read_support_format_7zip.c:2703 | read_SubStreamsInfo | calloc | write | 4 | 1 | unknown | yes | 分配 unpack_streams 计数缓冲；无索引访问 |
| 19 | libarchive/archive_read_support_format_7zip.c:2705 | read_SubStreamsInfo | calloc | write | 4 | 1 | unknown | yes | 分配 unpack_streams 计数缓冲；无索引访问 |
| 20 | libarchive/archive_read_support_format_7zip.c:2707 | read_SubStreamsInfo | calloc | write | 4 | 1 | unknown | yes | 分配 unpack_streams 计数缓冲；无索引访问 |
| 21 | libarchive/archive_read_support_format_rar5.c:2736 | init_unpack | calloc | write | 4 | 3 | unknown | yes | 按头部声明的 window_size 分配；无索引访问 |
| 22 | libarchive/archive_read_support_format_rar5.c:2739 | init_unpack | calloc | write | 4 | 3 | unknown | yes | 按头部声明的 window_size 分配；无索引访问 |
| 23 | libarchive/archive_read_support_format_7zip.c:1073 | archive_read_format_7zip_read_header | realloc | write | 2 | 1 | unknown | yes | symname 扩容；重分配本身无索引访问 |
| 24 | libarchive/archive_read_support_format_7zip.c:2982 | read_Header | calloc | write | 2 | 1 | unknown | yes | 2979 files_info_numfiles_is_sane 后分配；无索引访问 |
| 25 | libarchive/archive_read_support_format_7zip.c:3010 | read_Header | calloc | write | 2 | 1 | unknown | yes | 分配 numFiles/empty_streams 布尔位；无索引访问 |
| 26 | libarchive/archive_read_support_format_7zip.c:3032 | read_Header | calloc | write | 2 | 1 | unknown | yes | 分配 numFiles/empty_streams 布尔位；无索引访问 |
| 27 | libarchive/archive_read_support_format_7zip.c:3048 | read_Header | calloc | write | 2 | 1 | unknown | yes | 分配 numFiles/empty_streams 布尔位；无索引访问 |
| 28 | libarchive/archive_read_support_format_7zip.c:3132 | read_Header | calloc | write | 2 | 1 | unknown | yes | 分配 numFiles/empty_streams 布尔位；无索引访问 |
| 29 | libarchive/archive_read_support_format_7zip.c:4981 | Bcj2_Decode | array_index_write | write | 3660 | 3 | guarded | yes | 4980 odd_bcj_size>0 && outPos<outSize |
| 30 | libarchive/archive_read_support_format_7zip.c:5003 | Bcj2_Decode | array_index_write | write | 3660 | 3 | guarded | yes | 4996-4998 limit=min(size0-inPos,outSize-outPos)；5001 limit!=0 |
| 31 | libarchive/archive_read_support_format_7zip.c:1821 | decompress | memcpy | write | 1830 | 3 | guarded | yes | 1820-1822 bytes=min(t_avail_in,t_avail_out) |
| 32 | libarchive/archive_read_support_format_7zip.c:2078 | decompress | memcpy | write | 1830 | 3 | guarded | yes | 2075-2076 odd_bcj_size<=sizeof(zip->odd_bcj) |
| 33 | libarchive/archive_read_support_format_7zip.c:3714 | extract_pack_stream | memmove | write | 1830 | 3 | guarded | yes | 3688-3692 used=已消费偏移，remaining=未消费字节 |
| 34 | libarchive/archive_read_support_format_7zip.c:4379 | x86_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4336 limit=data+size-4；4338 p<limit，写 p[1..4] |
| 35 | libarchive/archive_read_support_format_7zip.c:4380 | x86_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4336 limit=data+size-4；4338 p<limit，写 p[1..4] |
| 36 | libarchive/archive_read_support_format_7zip.c:4381 | x86_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4336 limit=data+size-4；4338 p<limit，写 p[1..4] |
| 37 | libarchive/archive_read_support_format_7zip.c:4382 | x86_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4336 limit=data+size-4；4338 p<limit，写 p[1..4] |
| 38 | libarchive/archive_read_support_format_7zip.c:4474 | armthumb_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4464 i+4<=size |
| 39 | libarchive/archive_read_support_format_7zip.c:4475 | armthumb_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4464 i+4<=size |
| 40 | libarchive/archive_read_support_format_7zip.c:4476 | armthumb_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4464 i+4<=size |
| 41 | libarchive/archive_read_support_format_7zip.c:4477 | armthumb_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4464 i+4<=size |
| 42 | libarchive/archive_read_support_format_7zip.c:4637 | powerpc_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4621 size&=~3；4624 i<size，写 i..i+3 |
| 43 | libarchive/archive_read_support_format_7zip.c:4638 | powerpc_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4621 size&=~3；4624 i<size，写 i..i+3 |
| 44 | libarchive/archive_read_support_format_7zip.c:4639 | powerpc_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4621 size&=~3；4624 i<size，写 i..i+3 |
| 45 | libarchive/archive_read_support_format_7zip.c:4641 | powerpc_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4621 size&=~3；4624 i<size，写 i..i+3 |
| 46 | libarchive/archive_read_support_format_7zip.c:4688 | riscv_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4666-4668 size<8 早退且 size-=8；4671 i<=size，写 i+3<=原size-5 |
| 47 | libarchive/archive_read_support_format_7zip.c:4690 | riscv_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4666-4668 size<8 早退且 size-=8；4671 i<=size，写 i+3<=原size-5 |
| 48 | libarchive/archive_read_support_format_7zip.c:4693 | riscv_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4666-4668 size<8 早退且 size-=8；4671 i<=size，写 i+3<=原size-5 |
| 49 | libarchive/archive_read_support_format_7zip.c:4833 | ia64_Convert | array_index_write | write | 1830 | 3 | guarded | yes | 4799 size&=~15；4801 i<size；byte_pos∈{0,5,10}、j<6（4810-4811） |
| 50 | libarchive/archive_read_support_format_7zip.c:4870 | delta_Decode | array_index_write | write | 1830 | 3 | guarded | yes | 4869 i<size；4871 下标 &0xFF；4872 delta_pos 为 uint8_t（366-367），history[256] |
| 51 | libarchive/archive_read_support_format_7zip.c:4872 | delta_Decode | array_index_write | write | 1830 | 3 | guarded | yes | 4869 i<size；4871 下标 &0xFF；4872 delta_pos 为 uint8_t（366-367），history[256] |
| 52 | libarchive/archive_read_support_format_7zip.c:4081 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | 4074-4076 前置 numCoders==4 && numOutStreams==4；下标为常量 0..2 |
| 53 | libarchive/archive_read_support_format_7zip.c:4082 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | 4074-4076 前置 numCoders==4 && numOutStreams==4；下标为常量 0..2 |
| 54 | libarchive/archive_read_support_format_7zip.c:4083 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | 4074-4076 前置 numCoders==4 && numOutStreams==4；下标为常量 0..2 |
| 55 | libarchive/archive_read_support_format_7zip.c:4084 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | 4074-4076 前置 numCoders==4 && numOutStreams==4；下标为常量 0..2 |
| 56 | libarchive/archive_read_support_format_7zip.c:4178 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | b[i]，i<3（4148/4208 循环） |
| 57 | libarchive/archive_read_support_format_7zip.c:4201 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | s[i]，i<3（4148 循环） |
| 58 | libarchive/archive_read_support_format_7zip.c:4209 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | i<3；4209/4211 的 idx[] 取值为 {0,1,2}（4072/4080） |
| 59 | libarchive/archive_read_support_format_7zip.c:4210 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | i<3；4209/4211 的 idx[] 取值为 {0,1,2}（4072/4080） |
| 60 | libarchive/archive_read_support_format_7zip.c:4211 | setup_decode_folder | array_index_write | write | 158 | 3 | guarded | yes | i<3；4209/4211 的 idx[] 取值为 {0,1,2}（4072/4080） |
| 61 | libarchive/archive_read_support_format_rar5.c:1321 | parse_file_extra_hash | memcpy | write | 36 | 3 | guarded | yes | 1315 hash_size=sizeof(blake2sp)=32 常量 |
| 62 | libarchive/archive_read_support_format_rar5.c:2814 | create_decode_tables | array_index_write | write | 20 | 3 | guarded | yes | 2810 i<16；decode_len[16] |
| 63 | libarchive/archive_read_support_format_rar5.c:2834 | create_decode_tables | array_index_write | write | 20 | 3 | guarded | yes | 2833-2835 last_pos<size（size<=HUFF_NC=306）；decode_num[306] |
| 64 | libarchive/archive_read_support_format_rar5.c:2857 | create_decode_tables | array_index_write | write | 20 | 3 | guarded | yes | 2856 pos<size 且 cur_len<16；2800 quick_bits<=10，quick_num[1024] |
| 65 | libarchive/archive_read_support_format_rar5.c:540 | circular_memcpy | memcpy | write | 16 | 3 | guarded | yes | 535-537 环形切分，len1+len2=end-start；542 长度=end-start（filter 块内） |
| 66 | libarchive/archive_read_support_format_rar5.c:3313 | copy_string | array_index_write | write | 12 | 3 | guarded | yes | 3311-3312 write_idx/read_idx 与 cmask 位与 |
| 67 | libarchive/archive_read_support_format_7zip.c:2225 | read_Bools | array_index_write | write | 11 | 1 | guarded | yes | 2218 i<num；5 个调用方均按同一 num 分配 |
| 68 | libarchive/archive_read_support_format_rar5.c:539 | circular_memcpy | memcpy | write | 8 | 3 | guarded | yes | 535-537 环形切分，len1+len2=end-start；542 长度=end-start（filter 块内） |
| 69 | libarchive/archive_read_support_format_rar5.c:542 | circular_memcpy | memcpy | write | 8 | 3 | guarded | yes | 535-537 环形切分，len1+len2=end-start；542 长度=end-start（filter 块内） |
| 70 | libarchive/archive_read_support_format_7zip.c:2270 | read_Digests | array_index_write | write | 6 | 1 | guarded | yes | 2266 i<num；2263 digests=calloc(num) |
| 71 | libarchive/archive_read_support_format_7zip.c:2449 | read_Folder | memcpy | write | 4 | 1 | guarded | yes | 2446 malloc(propertiesSize)；2442-2443 同长度 header_bytes |
| 72 | libarchive/archive_read_support_format_7zip.c:2826 | read_StreamsInfo | array_index_write | write | 4 | 1 | guarded | yes | 2825 i<pi.numPackStreams；2318 positions=calloc(numPackStreams) |
| 73 | libarchive/archive_read_support_format_rar5.c:592 | run_delta_filter | array_index_write | write | 4 | 3 | guarded | yes | 581-583 dest_pos<block_length；685 filtered_buf=malloc(block_length) |
| 74 | libarchive/archive_read_support_format_rar5.c:843 | dist_cache_push | array_index_write | write | 4 | 3 | guarded | yes | 常量下标 0..3；dist_cache[4] |
| 75 | libarchive/archive_read_support_format_rar5.c:844 | dist_cache_push | array_index_write | write | 4 | 3 | guarded | yes | 常量下标 0..3；dist_cache[4] |
| 76 | libarchive/archive_read_support_format_rar5.c:845 | dist_cache_push | array_index_write | write | 4 | 3 | guarded | yes | 常量下标 0..3；dist_cache[4] |
| 77 | libarchive/archive_read_support_format_rar5.c:846 | dist_cache_push | array_index_write | write | 4 | 3 | guarded | yes | 常量下标 0..3；dist_cache[4] |
| 78 | libarchive/archive_read_support_format_rar5.c:854 | dist_cache_touch | array_index_write | write | 4 | 3 | guarded | yes | 853 i>0，q[i-1] 下标非负；注意 851 q[idx] 的 idx 上界未见本地检查 |
| 79 | libarchive/archive_read_support_format_rar5.c:856 | dist_cache_touch | array_index_write | write | 4 | 3 | guarded | yes | q[0] 常量下标 |
| 80 | libarchive/archive_read_support_format_rar5.c:2964 | parse_tables | array_index_write | write | 4 | 3 | guarded | yes | 2923 循环条件 w<HUFF_BC；2914 bit_length[HUFF_BC] |
| 81 | libarchive/archive_read_support_format_rar5.c:3087 | parse_block_header | memcpy | write | 4 | 3 | guarded | yes | 3840 read_ahead(a,6) 预取；sizeof(compressed_block_header)=2 |
| 82 | libarchive/archive_read_support_format_rar5.c:3764 | merge_block | memcpy | write | 4 | 3 | guarded | yes | 3753 partial_offset+cur_block_size>block_size 拒绝；3710 malloc(block_size+8) |
| 83 | libarchive/archive_read_support_format_7zip.c:3095 | read_Header | memcpy | write | 1 | 1 | guarded | yes | 3076 entry_names=malloc(ll)；3087-3097 nb 递减到 0，共写 ll |
| 84 | libarchive/archive_read_support_format_7zip.c:1821 | decompress | memcpy | read | 1814 | 3 | guarded | yes | 1820-1822 bytes=min(t_avail_in,t_avail_out) |
| 85 | libarchive/archive_read_support_format_rar5.c:1560 | parse_file_extra_redir | memcpy | read | 36 | 3 | guarded | yes | 1537 target_size<=MAX_NAME_IN_CHARS-1；1513 target_utf8_buf[MAX_NAME_IN_BYTES] |
| 86 | libarchive/archive_read_support_format_rar5.c:1639 | parse_file_extra_owner | memcpy | read | 36 | 3 | guarded | yes | 1633-1637 name_len<=OWNER_MAXNAMELEN-1；1601 namebuf[OWNER_MAXNAMELEN] |
| 87 | libarchive/archive_read_support_format_rar5.c:1670 | parse_file_extra_owner | memcpy | read | 36 | 3 | guarded | yes | 1664-1668 同上钳制 |
| 88 | libarchive/archive_read_support_format_rar5.c:2115 | process_head_file | memcpy | read | 36 | 3 | guarded | yes | 2098 name_size<=MAX_NAME_IN_CHARS-1；1839 name_utf8_buf[MAX_NAME_IN_BYTES] |
| 89 | libarchive/archive_read_support_format_rar5.c:2828 | create_decode_tables | memcpy | read | 20 | 3 | guarded | yes | 2794 decode_pos_clone 与 table->decode_pos 同尺寸 |
| 90 | libarchive/archive_read_support_filter_xz.c:480 | xz_lzma_bidder_init | free | write | 16 | 1 | unknown | no | 错误路径释放；无索引访问 |
| 91 | libarchive/archive_read_support_format_rar5.c:539 | circular_memcpy | memcpy | read | 16 | 3 | guarded | yes | 535-537 环形切分，len1+len2=end-start；542 长度=end-start（filter 块内） |
| 92 | libarchive/archive_read_support_format_rar5.c:540 | circular_memcpy | memcpy | read | 16 | 3 | guarded | yes | 535-537 环形切分，len1+len2=end-start；542 长度=end-start（filter 块内） |
| 93 | libarchive/archive_read_support_format_rar5.c:542 | circular_memcpy | memcpy | read | 16 | 3 | guarded | yes | 535-537 环形切分，len1+len2=end-start；542 长度=end-start（filter 块内） |
| 94 | libarchive/archive_read_support_format_rar5.c:503 | cdeque_free | free | write | 8 | 2 | unknown | no | cdeque_free；无索引访问 |
| 95 | libarchive/archive_read_support_format_rar5.c:2730 | init_unpack | free | write | 8 | 3 | unknown | no | init_unpack 释放旧窗口/filter 缓冲；无索引访问 |
| 96 | libarchive/archive_read_support_format_rar5.c:3704 | merge_block | free | write | 8 | 3 | unknown | no | merge_block 释放旧 push_buf；无索引访问 |
| 97 | libarchive/archive_read_support_format_rar5.c:2729 | init_unpack | free | write | 4 | 3 | unknown | no | init_unpack 释放旧窗口/filter 缓冲；无索引访问 |
| 98 | libarchive/archive_read_support_format_rar5.c:3087 | parse_block_header | memcpy | read | 4 | 3 | guarded | yes | 3840 read_ahead(a,6) 预取；sizeof(compressed_block_header)=2 |
| 99 | libarchive/archive_read_support_format_7zip.c:2234 | free_Digest | free | write | 3 | 2 | unknown | no | free_Digest；无索引访问 |
| 100 | libarchive/archive_read_support_format_7zip.c:2280 | free_PackInfo | free | write | 3 | 2 | unknown | no | free_PackInfo；无索引访问 |
| 101 | libarchive/archive_read_support_format_7zip.c:2366 | free_Folder | free | write | 3 | 2 | unknown | no | free_Folder；无索引访问 |
| 102 | libarchive/archive_read_support_format_7zip.c:2368 | free_Folder | free | write | 3 | 2 | unknown | no | free_Folder；无索引访问 |
| 103 | libarchive/archive_read_support_format_7zip.c:2370 | free_Folder | free | write | 3 | 2 | unknown | no | free_Folder；无索引访问 |
| 104 | libarchive/archive_read_support_format_7zip.c:2651 | free_SubStreamsInfo | free | write | 3 | 2 | unknown | no | free_SubStreamsInfo；无索引访问 |
| 105 | libarchive/archive_read_support_format_7zip.c:2652 | free_SubStreamsInfo | free | write | 3 | 2 | unknown | no | free_SubStreamsInfo；无索引访问 |
| 106 | libarchive/archive_read_support_filter_xz.c:474 | xz_lzma_bidder_init | calloc | write | 2 | 1 | unknown | no | bidder 状态分配；无索引访问 |
| 107 | libarchive/archive_read_support_format_7zip.c:3095 | read_Header | memcpy | read | 2 | 1 | guarded | yes | 3076 entry_names=malloc(ll)；3087-3097 nb 递减到 0，共写 ll |
| 108 | libarchive/archive_read_support_format_7zip.c:492 | archive_read_support_format_7zip | calloc | write | 1 | 1 | unknown | no | 格式初始化分配；无索引访问 |
| 109 | libarchive/archive_read_support_format_7zip.c:1215 | archive_read_format_7zip_cleanup | free | write | 1 | 1 | unknown | no | cleanup 释放；无索引访问 |
| 110 | libarchive/archive_read_support_format_7zip.c:1216 | archive_read_format_7zip_cleanup | free | write | 1 | 1 | unknown | no | cleanup 释放；无索引访问 |
| 111 | libarchive/archive_read_support_format_7zip.c:1218 | archive_read_format_7zip_cleanup | free | write | 1 | 1 | unknown | no | cleanup 释放；无索引访问 |
| 112 | libarchive/archive_read_support_format_7zip.c:1219 | archive_read_format_7zip_cleanup | free | write | 1 | 1 | unknown | no | cleanup 释放；无索引访问 |
| 113 | libarchive/archive_read_support_format_7zip.c:1220 | archive_read_format_7zip_cleanup | free | write | 1 | 1 | unknown | no | cleanup 释放；无索引访问 |
| 114 | libarchive/archive_read_support_format_7zip.c:1221 | archive_read_format_7zip_cleanup | free | write | 1 | 1 | unknown | no | cleanup 释放；无索引访问 |
| 115 | libarchive/archive_read_support_format_rar5.c:4597 | rar5_cleanup | free | write | 1 | 1 | unknown | no | rar5_cleanup；无索引访问 |
| 116 | libarchive/archive_read_support_format_rar5.c:4598 | rar5_cleanup | free | write | 1 | 1 | unknown | no | rar5_cleanup；无索引访问 |
| 117 | libarchive/archive_read_support_format_rar5.c:4658 | archive_read_support_format_rar5 | malloc | write | 1 | 1 | unknown | no | rar5 上下文分配；无索引访问 |

## 说明

- 全表按上述优先级排序；同组内按路径数降序。
- `unknown` 的高位条目多为分配/释放（`free` / `calloc` / `malloc` / `realloc`），它们不是索引型 sink，但按本表口径不能写成 `guarded`。
- 唯一一条“索引写入但本地无断言”的是 `setup_decode_folder` `7zip.c:4200`（158 条），它的上界是 `extract_pack_stream` 的 `folder_outbytes_remaining` 上限与 `get_uncompressed_data` 的消费计数这一跨函数不变量，未在本行断言，故记 `unknown`。
- 本表不改变任何漏洞状态；它只是冻结 basis 上的静态聚合，不构成确认或拒绝。
