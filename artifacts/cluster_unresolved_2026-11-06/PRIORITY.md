# PRIORITY — 259 条未判项排序（写死判据）

排序键（从上到下逐级比较）：

1. 缺失事实类型：`copy_length_not_bounded` → `copy_destination_has_offset` → `index_unbounded` → `no_capacity_fact_for_container` → `not_index_sink`（最后，批量说明）
2. 同类型内：`min_cross_function_edges` 降序
3. 再按 `path_count` 降序
4. 再按函数名、行号升序（仅用于稳定次序）

已排除上一轮已判 3 条（7z:4209、7z:2745、7z:4074）。

| 类型 | 条数 |
|---|---|
| `copy_length_not_bounded` | 3 |
| `copy_destination_has_offset` | 1 |
| `index_unbounded` | 82 |
| `no_capacity_fact_for_container` | 108 |
| `not_index_sink` | 65 |
| **合计** | **259** |

| # | 函数 | 行 | 字段 | 类型 | cross | paths | max_path |
|---|---|---|---|---|---|---|---|
| 1 | archive_read_support_format_rar5.create_decode_tables | 2828 | `table->decode_pos` | `copy_length_not_bounded` | 6 | 20 | 7 |
| 2 | archive_read_support_format_7zip.extract_pack_stream | 3714 | `zip->uncompressed_buffer_bytes_remaining` | `copy_length_not_bounded` | 2 | 1830 | 7 |
| 3 | archive_read_support_format_7zip.read_Header | 3095 | `p` | `copy_length_not_bounded` | 2 | 2 | 3 |
| 4 | archive_read_support_format_7zip.setup_decode_folder | 4200 | `b[i]+s[i]` | `copy_destination_has_offset` | 2 | 158 | 4 |
| 5 | archive_read_support_format_rar5.write_filter_data | 556 | `rar5->cstate.filtered_buf[offset]` | `index_unbounded` | 7 | 12 | 7 |
| 6 | archive_read_support_format_rar5.create_decode_tables | 2803 | `lc[bit_length[i] & 15]` | `index_unbounded` | 6 | 40 | 7 |
| 7 | archive_read_support_format_rar5.push_data_ready | 4029 | `rar5->cstate.dready[i]` | `index_unbounded` | 6 | 28 | 7 |
| 8 | archive_read_support_format_rar5.create_decode_tables | 2833 | `decode_pos_clone[clen]` | `index_unbounded` | 6 | 20 | 7 |
| 9 | archive_read_support_format_rar5.create_decode_tables | 2834 | `table->decode_num[last_pos]` | `index_unbounded` | 6 | 20 | 10 |
| 10 | archive_read_support_format_rar5.create_decode_tables | 2835 | `decode_pos_clone[clen]` | `index_unbounded` | 6 | 20 | 7 |
| 11 | archive_read_support_format_rar5.create_decode_tables | 2846 | `table->decode_len[cur_len]` | `index_unbounded` | 6 | 20 | 7 |
| 12 | archive_read_support_format_rar5.create_decode_tables | 2852 | `table->decode_len[cur_len - 1]` | `index_unbounded` | 6 | 20 | 7 |
| 13 | archive_read_support_format_rar5.create_decode_tables | 2855 | `table->decode_pos[cur_len & 15]` | `index_unbounded` | 6 | 20 | 7 |
| 14 | archive_read_support_format_rar5.create_decode_tables | 2857 | `table->quick_num[code]` | `index_unbounded` | 6 | 20 | 10 |
| 15 | archive_read_support_format_rar5.create_decode_tables | 2857 | `table->decode_num[pos]` | `index_unbounded` | 6 | 20 | 7 |
| 16 | archive_read_support_format_rar5.decode_number | 2880 | `table->decode_len[table->quick_bits]` | `index_unbounded` | 6 | 20 | 7 |
| 17 | archive_read_support_format_rar5.decode_number | 2898 | `table->decode_len[bits - 1]` | `index_unbounded` | 6 | 20 | 7 |
| 18 | archive_read_support_format_rar5.decode_number | 2900 | `table->decode_pos[bits]` | `index_unbounded` | 6 | 20 | 7 |
| 19 | archive_read_support_format_rar5.copy_string | 3313 | `rar5->cstate.window_buf[write_idx]` | `index_unbounded` | 6 | 12 | 10 |
| 20 | archive_read_support_format_rar5.copy_string | 3314 | `rar5->cstate.window_buf[read_idx]` | `index_unbounded` | 6 | 12 | 7 |
| 21 | archive_read_support_format_rar5.run_arm_filter | 659 | `rar5->cstate.window_buf[ (rar5->cstate.solid_offset + flt->block_start + i + 3) & rar5->cstate.window_mask]` | `index_unbounded` | 6 | 4 | 7 |
| 22 | archive_read_support_format_rar5.run_delta_filter | 587 | `rar5->cstate.window_buf[ (rar5->cstate.solid_offset + flt->block_start + src_pos) & rar5->cstate.window_mask]` | `index_unbounded` | 6 | 4 | 7 |
| 23 | archive_read_support_format_rar5.run_delta_filter | 592 | `rar5->cstate.filtered_buf[dest_pos]` | `index_unbounded` | 6 | 4 | 10 |
| 24 | archive_read_support_format_rar5.run_e8e9_filter | 612 | `rar5->cstate.window_buf[ (rar5->cstate.solid_offset + flt->block_start + i++) & rar5->cstate.window_mask]` | `index_unbounded` | 6 | 4 | 7 |
| 25 | archive_read_support_format_rar5.cdeque_front_fast | 434 | `d->arr[d->beg_pos]` | `index_unbounded` | 5 | 8 | 6 |
| 26 | archive_read_support_format_rar5.merge_block | 3720 | `rar5->vol.push_buf[block_size]` | `index_unbounded` | 5 | 4 | 6 |
| 27 | archive_read_support_format_rar5.merge_block | 3764 | `rar5->vol.push_buf[partial_offset]` | `index_unbounded` | 5 | 4 | 6 |
| 28 | archive_read_support_format_rar5.parse_tables | 2964 | `bit_length[w++]` | `index_unbounded` | 5 | 4 | 9 |
| 29 | archive_read_support_format_rar5.parse_tables | 3012 | `table[i - 1]` | `index_unbounded` | 5 | 4 | 6 |
| 30 | archive_read_support_format_rar5.parse_tables | 3044 | `table[idx]` | `index_unbounded` | 5 | 4 | 6 |
| 31 | archive_read_support_format_rar5.parse_tables | 3053 | `table[idx]` | `index_unbounded` | 5 | 4 | 6 |
| 32 | archive_read_support_format_rar5.parse_tables | 3062 | `table[idx]` | `index_unbounded` | 5 | 4 | 6 |
| 33 | archive_read_support_format_rar5.parse_tables | 3071 | `table[idx]` | `index_unbounded` | 5 | 4 | 6 |
| 34 | archive_read_support_format_7zip.Bcj2_Decode | 4981 | `zip->odd_bcj[i]` | `index_unbounded` | 4 | 3660 | 5 |
| 35 | archive_read_support_format_7zip.ia64_Convert | 4802 | `branch_table[buf[i] & 0x1F]` | `index_unbounded` | 4 | 3660 | 5 |
| 36 | archive_read_support_format_7zip.x86_Convert | 4351 | `p[4 - kMaskToBitNumber[prevMask]]` | `index_unbounded` | 4 | 3660 | 5 |
| 37 | archive_read_support_format_7zip.delta_Decode | 4870 | `zip->delta_history[ (zip->delta_dist + zip->delta_pos) & 0xFF]` | `index_unbounded` | 4 | 1830 | 5 |
| 38 | archive_read_support_format_7zip.delta_Decode | 4872 | `zip->delta_history[zip->delta_pos--]` | `index_unbounded` | 4 | 1830 | 8 |
| 39 | archive_read_support_format_7zip.x86_Convert | 4363 | `p[4]` | `index_unbounded` | 4 | 1830 | 5 |
| 40 | archive_read_support_format_7zip.x86_Convert | 4373 | `kMaskToBitNumber[prevMask]` | `index_unbounded` | 4 | 1830 | 5 |
| 41 | archive_read_support_format_7zip.x86_Convert | 4379 | `p[4]` | `index_unbounded` | 4 | 1830 | 8 |
| 42 | archive_read_support_format_7zip.x86_Convert | 4380 | `p[3]` | `index_unbounded` | 4 | 1830 | 8 |
| 43 | archive_read_support_format_7zip.x86_Convert | 4381 | `p[2]` | `index_unbounded` | 4 | 1830 | 8 |
| 44 | archive_read_support_format_7zip.x86_Convert | 4382 | `p[1]` | `index_unbounded` | 4 | 1830 | 8 |
| 45 | archive_read_support_format_7zip.read_CodersInfo | 2612 | `digest.defineds[i]` | `index_unbounded` | 4 | 4 | 4 |
| 46 | archive_read_support_format_7zip.read_CodersInfo | 2613 | `digest.digests[i]` | `index_unbounded` | 4 | 4 | 4 |
| 47 | archive_read_support_format_7zip.decompress | 1758 | `zip->odd_bcj[i]` | `index_unbounded` | 3 | 1830 | 7 |
| 48 | archive_read_support_format_7zip.folder_uncompressed_size | 2639 | `f->bindPairs[i]` | `index_unbounded` | 3 | 320 | 4 |
| 49 | archive_read_support_format_7zip.folder_uncompressed_size | 2643 | `f->unPackSize[n]` | `index_unbounded` | 3 | 320 | 4 |
| 50 | archive_read_support_format_7zip.init_decompression | 1668 | `coder1->properties[0]` | `index_unbounded` | 3 | 316 | 4 |
| 51 | archive_read_support_format_7zip.init_decompression | 1669 | `coder1->properties[1]` | `index_unbounded` | 3 | 316 | 4 |
| 52 | archive_read_support_format_7zip.init_decompression | 1406 | `coder2->properties[0]` | `index_unbounded` | 3 | 158 | 4 |
| 53 | archive_read_support_format_7zip.init_decompression | 1495 | `coder2->properties[0]` | `index_unbounded` | 3 | 158 | 4 |
| 54 | archive_read_support_format_7zip.init_decompression | 1547 | `filters[fi]` | `index_unbounded` | 3 | 158 | 4 |
| 55 | archive_read_support_format_7zip.init_decompression | 1548 | `filters[fi]` | `index_unbounded` | 3 | 158 | 4 |
| 56 | archive_read_support_format_rar5.cdeque_pop_front_fast | 465 | `d->arr[d->beg_pos]` | `index_unbounded` | 3 | 41 | 7 |
| 57 | archive_read_support_format_7zip.seek_pack | 3810 | `zip->si.pi.sizes[zip->pack_stream_index]` | `index_unbounded` | 2 | 456 | 3 |
| 58 | archive_read_support_format_7zip.seek_pack | 3811 | `zip->si.pi.positions[zip->pack_stream_index]` | `index_unbounded` | 2 | 456 | 3 |
| 59 | archive_read_support_format_7zip.setup_decode_folder | 4211 | `s[idx[i]]` | `index_unbounded` | 2 | 316 | 3 |
| 60 | archive_read_support_format_7zip.setup_decode_folder | 4032 | `folder->coders[0]` | `index_unbounded` | 2 | 158 | 3 |
| 61 | archive_read_support_format_7zip.setup_decode_folder | 4033 | `folder->coders[1]` | `index_unbounded` | 2 | 158 | 3 |
| 62 | archive_read_support_format_7zip.setup_decode_folder | 4038 | `folder->coders[0]` | `index_unbounded` | 2 | 158 | 3 |
| 63 | archive_read_support_format_7zip.setup_decode_folder | 4039 | `folder->coders[1]` | `index_unbounded` | 2 | 158 | 3 |
| 64 | archive_read_support_format_7zip.setup_decode_folder | 4050 | `folder->coders[0]` | `index_unbounded` | 2 | 158 | 3 |
| 65 | archive_read_support_format_7zip.setup_decode_folder | 4052 | `folder->coders[1]` | `index_unbounded` | 2 | 158 | 3 |
| 66 | archive_read_support_format_7zip.setup_decode_folder | 4078 | `folder->bindPairs[0]` | `index_unbounded` | 2 | 158 | 3 |
| 67 | archive_read_support_format_7zip.setup_decode_folder | 4083 | `folder->unPackSize[1]` | `index_unbounded` | 2 | 158 | 3 |
| 68 | archive_read_support_format_7zip.setup_decode_folder | 4084 | `folder->unPackSize[0]` | `index_unbounded` | 2 | 158 | 3 |
| 69 | archive_read_support_format_7zip.setup_decode_folder | 4107 | `folder->coders[2]` | `index_unbounded` | 2 | 158 | 3 |
| 70 | archive_read_support_format_7zip.setup_decode_folder | 4110 | `folder->coders[1]` | `index_unbounded` | 2 | 158 | 3 |
| 71 | archive_read_support_format_7zip.setup_decode_folder | 4113 | `folder->coders[0]` | `index_unbounded` | 2 | 158 | 3 |
| 72 | archive_read_support_format_7zip.setup_decode_folder | 4123 | `folder->unPackSize[2]` | `index_unbounded` | 2 | 158 | 3 |
| 73 | archive_read_support_format_7zip.setup_decode_folder | 4128 | `folder->unPackSize[0]` | `index_unbounded` | 2 | 158 | 3 |
| 74 | archive_read_support_format_7zip.read_Header | 3222 | `entries[i].utf16name[entries[i].name_len-1]` | `index_unbounded` | 2 | 6 | 2 |
| 75 | archive_read_support_format_7zip.check_7zip_header_in_sfx | 630 | `p[5]` | `index_unbounded` | 2 | 2 | 3 |
| 76 | archive_read_support_format_7zip.decode_encoded_header_info | 3349 | `si->pi.sizes[0]` | `index_unbounded` | 2 | 2 | 2 |
| 77 | archive_read_support_format_7zip.read_Header | 3206 | `h->emptyFileBools[eindex]` | `index_unbounded` | 2 | 2 | 2 |
| 78 | archive_read_support_format_7zip.read_Header | 3253 | `folders[folderIndex]` | `index_unbounded` | 2 | 1 | 2 |
| 79 | archive_read_support_format_rar5.use_data | 3985 | `rar5->cstate.dready[i]` | `index_unbounded` | 1 | 7 | 5 |
| 80 | archive_read_support_format_7zip.slurp_central_directory | 3486 | `p[0]` | `index_unbounded` | 1 | 2 | 1 |
| 81 | archive_read_support_format_7zip.slurp_central_directory | 3503 | `zip->si.ci.folders[0]` | `index_unbounded` | 1 | 2 | 1 |
| 82 | archive_read_support_format_7zip.slurp_central_directory | 3504 | `zip->si.ci.folders[0]` | `index_unbounded` | 1 | 2 | 1 |
| 83 | archive_read_support_format_7zip.slurp_central_directory | 3560 | `p[0]` | `index_unbounded` | 1 | 2 | 1 |
| 84 | archive_read_support_format_7zip.archive_read_format_7zip_read_data | 1164 | `zip->si.ss.digests[zip->entry->ssIndex]` | `index_unbounded` | 0 | 6 | 1 |
| 85 | archive_read_support_format_7zip.archive_read_format_7zip_read_data | 1169 | `zip->si.ss.digests[ zip->entry->ssIndex]` | `index_unbounded` | 0 | 6 | 1 |
| 86 | archive_read_support_format_7zip.archive_read_format_7zip_read_header | 1016 | `zip->si.ss.unpackSizes[zip_entry->ssIndex]` | `index_unbounded` | 0 | 2 | 0 |
| 87 | archive_read_support_format_rar5.circular_memcpy | 539 | `window[start & mask]` | `no_capacity_fact_for_container` | 7 | 16 | 7 |
| 88 | archive_read_support_format_rar5.circular_memcpy | 540 | `dst + len1` | `no_capacity_fact_for_container` | 7 | 16 | 12 |
| 89 | archive_read_support_format_rar5.circular_memcpy | 542 | `window[start & mask]` | `no_capacity_fact_for_container` | 7 | 16 | 7 |
| 90 | archive_read_support_format_rar5.circular_memcpy | 539 | `dst` | `no_capacity_fact_for_container` | 7 | 8 | 12 |
| 91 | archive_read_support_format_rar5.circular_memcpy | 542 | `dst` | `no_capacity_fact_for_container` | 7 | 8 | 12 |
| 92 | archive_read_support_format_rar5.create_decode_tables | 2831 | `bit_length[i]` | `no_capacity_fact_for_container` | 6 | 20 | 7 |
| 93 | archive_read_support_format_7zip.decode_codec_id | 1305 | `codecId[i]` | `no_capacity_fact_for_container` | 6 | 4 | 6 |
| 94 | archive_read_support_format_rar5.dist_cache_push | 843 | `q[3]` | `no_capacity_fact_for_container` | 6 | 4 | 10 |
| 95 | archive_read_support_format_rar5.dist_cache_push | 843 | `q[2]` | `no_capacity_fact_for_container` | 6 | 4 | 7 |
| 96 | archive_read_support_format_rar5.dist_cache_push | 844 | `q[2]` | `no_capacity_fact_for_container` | 6 | 4 | 10 |
| 97 | archive_read_support_format_rar5.dist_cache_push | 844 | `q[1]` | `no_capacity_fact_for_container` | 6 | 4 | 7 |
| 98 | archive_read_support_format_rar5.dist_cache_push | 845 | `q[1]` | `no_capacity_fact_for_container` | 6 | 4 | 10 |
| 99 | archive_read_support_format_rar5.dist_cache_push | 845 | `q[0]` | `no_capacity_fact_for_container` | 6 | 4 | 7 |
| 100 | archive_read_support_format_rar5.dist_cache_push | 846 | `q[0]` | `no_capacity_fact_for_container` | 6 | 4 | 10 |
| 101 | archive_read_support_format_rar5.dist_cache_touch | 851 | `q[idx]` | `no_capacity_fact_for_container` | 6 | 4 | 7 |
| 102 | archive_read_support_format_rar5.dist_cache_touch | 854 | `q[i]` | `no_capacity_fact_for_container` | 6 | 4 | 10 |
| 103 | archive_read_support_format_rar5.dist_cache_touch | 854 | `q[i - 1]` | `no_capacity_fact_for_container` | 6 | 4 | 7 |
| 104 | archive_read_support_format_rar5.dist_cache_touch | 856 | `q[0]` | `no_capacity_fact_for_container` | 6 | 4 | 10 |
| 105 | archive_read_support_format_rar5.read_bits_32 | 1073 | `p[rar5->bits.in_addr + 4]` | `no_capacity_fact_for_container` | 6 | 4 | 7 |
| 106 | archive_read_support_format_rar5.parse_block_header | 3087 | `p` | `no_capacity_fact_for_container` | 5 | 4 | 7 |
| 107 | archive_read_support_format_rar5.parse_block_header | 3102 | `p[2]` | `no_capacity_fact_for_container` | 5 | 4 | 6 |
| 108 | archive_read_support_format_rar5.parse_block_header | 3107 | `p[2]` | `no_capacity_fact_for_container` | 5 | 4 | 6 |
| 109 | archive_read_support_format_rar5.parse_block_header | 3112 | `p[2]` | `no_capacity_fact_for_container` | 5 | 4 | 6 |
| 110 | archive_read_support_format_rar5.parse_tables | 2932 | `p[i]` | `no_capacity_fact_for_container` | 5 | 4 | 6 |
| 111 | archive_read_support_format_rar5.parse_tables | 2944 | `p[i]` | `no_capacity_fact_for_container` | 5 | 4 | 6 |
| 112 | archive_read_support_format_7zip.Bcj2_Decode | 4981 | `outBuf[outPos++]` | `no_capacity_fact_for_container` | 4 | 3660 | 8 |
| 113 | archive_read_support_format_7zip.Bcj2_Decode | 5002 | `buf0[inPos]` | `no_capacity_fact_for_container` | 4 | 3660 | 5 |
| 114 | archive_read_support_format_7zip.Bcj2_Decode | 5003 | `outBuf[outPos++]` | `no_capacity_fact_for_container` | 4 | 3660 | 8 |
| 115 | archive_read_support_format_7zip.Bcj2_Decode | 5018 | `buf0[inPos++]` | `no_capacity_fact_for_container` | 4 | 3660 | 5 |
| 116 | archive_read_support_format_7zip.arm_Convert | 4422 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 117 | archive_read_support_format_7zip.armthumb_Convert | 4465 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 118 | archive_read_support_format_7zip.armthumb_Convert | 4466 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 119 | archive_read_support_format_7zip.armthumb_Convert | 4467 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 120 | archive_read_support_format_7zip.armthumb_Convert | 4468 | `buf[i]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 121 | archive_read_support_format_7zip.armthumb_Convert | 4469 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 122 | archive_read_support_format_7zip.armthumb_Convert | 4470 | `buf[i + 2]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 123 | archive_read_support_format_7zip.armthumb_Convert | 4474 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 124 | archive_read_support_format_7zip.armthumb_Convert | 4475 | `buf[i]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 125 | archive_read_support_format_7zip.armthumb_Convert | 4476 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 126 | archive_read_support_format_7zip.armthumb_Convert | 4477 | `buf[i + 2]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 127 | archive_read_support_format_7zip.delta_Decode | 4870 | `buf[i]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 128 | archive_read_support_format_7zip.delta_Decode | 4872 | `buf[i]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 129 | archive_read_support_format_7zip.ia64_Convert | 4811 | `buf[i + j + byte_pos]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 130 | archive_read_support_format_7zip.ia64_Convert | 4833 | `buf[i + j + byte_pos]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 131 | archive_read_support_format_7zip.powerpc_Convert | 4626 | `buf[i]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 132 | archive_read_support_format_7zip.powerpc_Convert | 4627 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 133 | archive_read_support_format_7zip.powerpc_Convert | 4630 | `buf[i + 0]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 134 | archive_read_support_format_7zip.powerpc_Convert | 4631 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 135 | archive_read_support_format_7zip.powerpc_Convert | 4632 | `buf[i + 2]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 136 | archive_read_support_format_7zip.powerpc_Convert | 4633 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 137 | archive_read_support_format_7zip.powerpc_Convert | 4637 | `buf[i + 0]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 138 | archive_read_support_format_7zip.powerpc_Convert | 4638 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 139 | archive_read_support_format_7zip.powerpc_Convert | 4639 | `buf[i + 2]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 140 | archive_read_support_format_7zip.powerpc_Convert | 4641 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 141 | archive_read_support_format_7zip.riscv_Convert | 4672 | `buf[i]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 142 | archive_read_support_format_7zip.riscv_Convert | 4676 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 143 | archive_read_support_format_7zip.riscv_Convert | 4681 | `buf[i + 2]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 144 | archive_read_support_format_7zip.riscv_Convert | 4682 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 145 | archive_read_support_format_7zip.riscv_Convert | 4688 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 146 | archive_read_support_format_7zip.riscv_Convert | 4690 | `buf[i + 2]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 147 | archive_read_support_format_7zip.riscv_Convert | 4693 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 8 |
| 148 | archive_read_support_format_7zip.riscv_Convert | 4702 | `buf[i + 1]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 149 | archive_read_support_format_7zip.riscv_Convert | 4703 | `buf[i + 2]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 150 | archive_read_support_format_7zip.riscv_Convert | 4704 | `buf[i + 3]` | `no_capacity_fact_for_container` | 4 | 1830 | 5 |
| 151 | archive_read_support_format_rar5.parse_file_extra_owner | 1639 | `p` | `no_capacity_fact_for_container` | 4 | 36 | 5 |
| 152 | archive_read_support_format_rar5.parse_file_extra_owner | 1670 | `p` | `no_capacity_fact_for_container` | 4 | 36 | 5 |
| 153 | archive_read_support_format_rar5.parse_file_extra_redir | 1560 | `p` | `no_capacity_fact_for_container` | 4 | 36 | 5 |
| 154 | archive_read_support_format_7zip.read_SubStreamsInfo | 2765 | `f[i]` | `no_capacity_fact_for_container` | 4 | 8 | 4 |
| 155 | archive_read_support_format_7zip.read_SubStreamsInfo | 2679 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 156 | archive_read_support_format_7zip.read_SubStreamsInfo | 2682 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 157 | archive_read_support_format_7zip.read_SubStreamsInfo | 2696 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 158 | archive_read_support_format_7zip.read_SubStreamsInfo | 2719 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 159 | archive_read_support_format_7zip.read_SubStreamsInfo | 2724 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 160 | archive_read_support_format_7zip.read_SubStreamsInfo | 2731 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 161 | archive_read_support_format_7zip.read_SubStreamsInfo | 2747 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 162 | archive_read_support_format_7zip.read_SubStreamsInfo | 2767 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 163 | archive_read_support_format_7zip.read_SubStreamsInfo | 2771 | `f[i]` | `no_capacity_fact_for_container` | 4 | 4 | 4 |
| 164 | archive_read_support_format_7zip.decompress | 1821 | `t_next_out` | `no_capacity_fact_for_container` | 3 | 1830 | 8 |
| 165 | archive_read_support_format_7zip.decompress | 1821 | `t_next_in` | `no_capacity_fact_for_container` | 3 | 1814 | 5 |
| 166 | archive_read_support_format_rar5.read_var | 983 | `p[i]` | `no_capacity_fact_for_container` | 3 | 1543 | 7 |
| 167 | archive_read_support_format_7zip.read_Bools | 2225 | `data[i]` | `no_capacity_fact_for_container` | 3 | 11 | 3 |
| 168 | archive_read_support_format_7zip.read_StreamsInfo | 2851 | `f[i]` | `no_capacity_fact_for_container` | 3 | 4 | 3 |
| 169 | archive_read_support_format_7zip.setup_decode_folder | 4081 | `fc[1]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 170 | archive_read_support_format_7zip.setup_decode_folder | 4082 | `fc[0]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 171 | archive_read_support_format_7zip.setup_decode_folder | 4085 | `fc[2]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 172 | archive_read_support_format_7zip.setup_decode_folder | 4105 | `fc[0]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 173 | archive_read_support_format_7zip.setup_decode_folder | 4106 | `fc[1]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 174 | archive_read_support_format_7zip.setup_decode_folder | 4108 | `fc[0]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 175 | archive_read_support_format_7zip.setup_decode_folder | 4109 | `fc[2]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 176 | archive_read_support_format_7zip.setup_decode_folder | 4111 | `fc[1]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 177 | archive_read_support_format_7zip.setup_decode_folder | 4112 | `fc[2]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 178 | archive_read_support_format_7zip.setup_decode_folder | 4122 | `fc[3]` | `no_capacity_fact_for_container` | 2 | 158 | 3 |
| 179 | archive_read_support_format_rar5.process_head_file | 2115 | `p` | `no_capacity_fact_for_container` | 2 | 36 | 7 |
| 180 | archive_read_support_format_rar5.scan_for_signature | 3577 | `p[i]` | `no_capacity_fact_for_container` | 2 | 17 | 7 |
| 181 | archive_read_support_filter_xz.lzip_has_member | 358 | `buffer[4]` | `no_capacity_fact_for_container` | 2 | 4 | 2 |
| 182 | archive_read_support_format_7zip.get_pe_sfx_offset | 673 | `h[0]` | `no_capacity_fact_for_container` | 2 | 4 | 3 |
| 183 | archive_read_support_format_7zip.get_pe_sfx_offset | 690 | `h[offset]` | `no_capacity_fact_for_container` | 2 | 4 | 3 |
| 184 | archive_read_support_filter_xz.lzip_has_member | 363 | `buffer[5]` | `no_capacity_fact_for_container` | 2 | 2 | 2 |
| 185 | archive_read_support_format_7zip.get_elf_sfx_offset | 772 | `h[ELF_HDR_EI_CLASS_OFFSET]` | `no_capacity_fact_for_container` | 2 | 2 | 3 |
| 186 | archive_read_support_format_7zip.get_elf_sfx_offset | 773 | `h[ELF_HDR_EI_DATA_OFFSET]` | `no_capacity_fact_for_container` | 2 | 2 | 3 |
| 187 | archive_read_support_format_7zip.read_Header | 3109 | `np[0]` | `no_capacity_fact_for_container` | 2 | 2 | 2 |
| 188 | archive_read_support_format_7zip.read_Header | 3095 | `np` | `no_capacity_fact_for_container` | 2 | 1 | 3 |
| 189 | archive_read_support_format_7zip.get_data_offset | 570 | `h[1]` | `no_capacity_fact_for_container` | 1 | 4 | 2 |
| 190 | archive_read_support_format_rar5.bid_sfx | 1168 | `h[0]` | `no_capacity_fact_for_container` | 1 | 2 | 1 |
| 191 | archive_read_support_format_rar5.try_skip_sfx | 2639 | `p[0]` | `no_capacity_fact_for_container` | 1 | 2 | 1 |
| 192 | archive_read_support_filter_xz.lzip_init | 543 | `h[4]` | `no_capacity_fact_for_container` | 1 | 1 | 1 |
| 193 | archive_read_support_filter_xz.lzip_init | 551 | `h[5]` | `no_capacity_fact_for_container` | 1 | 1 | 1 |
| 194 | archive_read_support_filter_xz.lzip_init | 556 | `h[5]` | `no_capacity_fact_for_container` | 1 | 1 | 1 |
| 195 | archive_read_support_format_7zip.extract_pack_stream | 3672 | `new_size` | `not_index_sink` | 6 | 40 | 7 |
| 196 | archive_read_support_format_7zip.extract_pack_stream | 3701 | `new_size` | `not_index_sink` | 6 | 40 | 7 |
| 197 | archive_read_support_format_7zip.read_Digests | 2263 | `sizeof(*d->digests)` | `not_index_sink` | 5 | 10 | 6 |
| 198 | archive_read_support_format_7zip.read_Digests | 2248 | `num` | `not_index_sink` | 5 | 8 | 6 |
| 199 | archive_read_support_format_rar5.merge_block | 3704 | `rar5->file.bytes_remaining` | `not_index_sink` | 5 | 8 | 32 |
| 200 | archive_read_support_format_rar5.run_filter | 683 | `rar5->cstate.filtered_buf` | `not_index_sink` | 5 | 8 | 29 |
| 201 | archive_read_support_format_7zip.read_Folder | 2394 | `sizeof(*f->coders)` | `not_index_sink` | 5 | 4 | 6 |
| 202 | archive_read_support_format_7zip.read_Folder | 2446 | `f->coders[i].propertiesSize` | `not_index_sink` | 5 | 4 | 6 |
| 203 | archive_read_support_format_7zip.read_Folder | 2469 | `sizeof(*f->bindPairs)` | `not_index_sink` | 5 | 4 | 6 |
| 204 | archive_read_support_format_rar5.init_unpack | 2730 | `rar5->cstate.window_size` | `not_index_sink` | 4 | 8 | 22 |
| 205 | archive_read_support_format_7zip.read_CodersInfo | 2558 | `sizeof(*ci->folders)` | `not_index_sink` | 4 | 4 | 5 |
| 206 | archive_read_support_format_7zip.read_CodersInfo | 2591 | `sizeof(*folder->unPackSize)` | `not_index_sink` | 4 | 4 | 5 |
| 207 | archive_read_support_format_7zip.read_PackInfo | 2335 | `sizeof(*pi->digest.defineds)` | `not_index_sink` | 4 | 4 | 5 |
| 208 | archive_read_support_format_7zip.read_PackInfo | 2337 | `sizeof(*pi->digest.digests)` | `not_index_sink` | 4 | 4 | 5 |
| 209 | archive_read_support_format_7zip.read_SubStreamsInfo | 2703 | `sizeof(*ss->unpackSizes)` | `not_index_sink` | 4 | 4 | 5 |
| 210 | archive_read_support_format_7zip.read_SubStreamsInfo | 2705 | `sizeof(*ss->digestsDefined)` | `not_index_sink` | 4 | 4 | 5 |
| 211 | archive_read_support_format_7zip.read_SubStreamsInfo | 2707 | `sizeof(*ss->digests)` | `not_index_sink` | 4 | 4 | 5 |
| 212 | archive_read_support_format_rar5.init_unpack | 2729 | `rar5->cstate.filtered_buf` | `not_index_sink` | 4 | 4 | 22 |
| 213 | archive_read_support_format_rar5.init_unpack | 2736 | `rar5->cstate.window_size` | `not_index_sink` | 4 | 4 | 9 |
| 214 | archive_read_support_format_rar5.init_unpack | 2739 | `rar5->cstate.window_size` | `not_index_sink` | 4 | 4 | 9 |
| 215 | archive_read_support_format_7zip.free_Digest | 2234 | `d->digests` | `not_index_sink` | 3 | 3 | 21 |
| 216 | archive_read_support_format_7zip.free_Folder | 2366 | `f->coders` | `not_index_sink` | 3 | 3 | 22 |
| 217 | archive_read_support_format_7zip.free_Folder | 2368 | `f->bindPairs` | `not_index_sink` | 3 | 3 | 22 |
| 218 | archive_read_support_format_7zip.free_Folder | 2370 | `f->unPackSize` | `not_index_sink` | 3 | 3 | 22 |
| 219 | archive_read_support_format_7zip.setup_decode_folder | 3977 | `zip->has_encrypted_entries` | `not_index_sink` | 2 | 3476 | 18 |
| 220 | archive_read_support_format_7zip.setup_decode_folder | 4178 | `(size_t)zip->folder_outbytes_remaining` | `not_index_sink` | 2 | 158 | 4 |
| 221 | archive_read_support_format_7zip.setup_decode_folder | 4218 | `zip->tmp_stream_buff_size` | `not_index_sink` | 2 | 158 | 4 |
| 222 | archive_read_support_format_rar5.process_head_file | 2014 | `(size_t) window_size` | `not_index_sink` | 2 | 36 | 8 |
| 223 | archive_read_support_format_rar5.scan_for_signature | 3577 | `&p[i]` | `not_index_sink` | 2 | 17 | 7 |
| 224 | archive_read_support_format_rar5.cdeque_free | 503 | `d->beg_pos` | `not_index_sink` | 2 | 8 | 7 |
| 225 | archive_read_support_format_rar5.verify_checksums | 4421 | `&rar5->file.blake2sp` | `not_index_sink` | 2 | 4 | 7 |
| 226 | archive_read_support_format_7zip.free_PackInfo | 2280 | `pi->positions` | `not_index_sink` | 2 | 3 | 20 |
| 227 | archive_read_support_format_7zip.free_SubStreamsInfo | 2651 | `ss->digestsDefined` | `not_index_sink` | 2 | 3 | 20 |
| 228 | archive_read_support_format_7zip.free_SubStreamsInfo | 2652 | `ss->digests` | `not_index_sink` | 2 | 3 | 20 |
| 229 | archive_read_support_filter_xz.lzip_has_member | 353 | `buffer` | `not_index_sink` | 2 | 2 | 3 |
| 230 | archive_read_support_format_7zip.check_7zip_header_in_sfx | 632 | `p` | `not_index_sink` | 2 | 2 | 4 |
| 231 | archive_read_support_format_7zip.get_elf_sfx_offset | 769 | `h` | `not_index_sink` | 2 | 2 | 4 |
| 232 | archive_read_support_format_7zip.get_elf_sfx_offset | 855 | `h + offset` | `not_index_sink` | 2 | 2 | 4 |
| 233 | archive_read_support_format_7zip.read_Header | 2982 | `sizeof(*zip->entries)` | `not_index_sink` | 2 | 2 | 3 |
| 234 | archive_read_support_format_7zip.read_Header | 3010 | `sizeof(*h->emptyStreamBools)` | `not_index_sink` | 2 | 2 | 3 |
| 235 | archive_read_support_format_7zip.read_Header | 3032 | `sizeof(*h->emptyFileBools)` | `not_index_sink` | 2 | 2 | 3 |
| 236 | archive_read_support_format_7zip.read_Header | 3048 | `sizeof(*h->antiBools)` | `not_index_sink` | 2 | 2 | 3 |
| 237 | archive_read_support_format_7zip.read_Header | 3132 | `sizeof(*h->attrBools)` | `not_index_sink` | 2 | 2 | 3 |
| 238 | archive_read_support_filter_xz.xz_lzma_bidder_init | 480 | `xz->in_stream` | `not_index_sink` | 1 | 16 | 2 |
| 239 | archive_read_support_filter_xz.xz_lzma_bidder_init | 474 | `sizeof(*xz)` | `not_index_sink` | 1 | 2 | 2 |
| 240 | archive_read_support_format_7zip.get_data_offset | 557 | `h` | `not_index_sink` | 1 | 2 | 3 |
| 241 | archive_read_support_format_7zip.get_data_offset | 572 | `h` | `not_index_sink` | 1 | 2 | 3 |
| 242 | archive_read_support_format_7zip.slurp_central_directory | 3424 | `p` | `not_index_sink` | 1 | 2 | 2 |
| 243 | archive_read_support_format_rar5.bid_sfx | 1168 | `h` | `not_index_sink` | 1 | 1 | 2 |
| 244 | archive_read_support_format_rar5.bid_sfx | 1191 | `h + offset` | `not_index_sink` | 1 | 1 | 2 |
| 245 | archive_read_support_format_rar5.bid_standard | 1155 | `h` | `not_index_sink` | 1 | 1 | 2 |
| 246 | archive_read_support_format_rar5.try_skip_sfx | 2639 | `p` | `not_index_sink` | 1 | 1 | 2 |
| 247 | archive_read_support_format_rar5.try_skip_sfx | 2668 | `p` | `not_index_sink` | 1 | 1 | 2 |
| 248 | archive_read_support_filter_xz.xz_bidder_bid | 214 | `buffer` | `not_index_sink` | 0 | 2 | 1 |
| 249 | archive_read_support_format_7zip.archive_read_format_7zip_read_header | 1073 | `symsize + size + 1` | `not_index_sink` | 0 | 2 | 1 |
| 250 | archive_read_support_format_7zip.archive_read_format_7zip_cleanup | 1215 | `zip->entry_names` | `not_index_sink` | 0 | 1 | 2 |
| 251 | archive_read_support_format_7zip.archive_read_format_7zip_cleanup | 1216 | `zip->uncompressed_buffer` | `not_index_sink` | 0 | 1 | 2 |
| 252 | archive_read_support_format_7zip.archive_read_format_7zip_cleanup | 1218 | `zip->sub_stream_buff[0]` | `not_index_sink` | 0 | 1 | 2 |
| 253 | archive_read_support_format_7zip.archive_read_format_7zip_cleanup | 1219 | `zip->sub_stream_buff[1]` | `not_index_sink` | 0 | 1 | 2 |
| 254 | archive_read_support_format_7zip.archive_read_format_7zip_cleanup | 1220 | `zip->sub_stream_buff[2]` | `not_index_sink` | 0 | 1 | 2 |
| 255 | archive_read_support_format_7zip.archive_read_format_7zip_cleanup | 1221 | `zip->tmp_stream_buff` | `not_index_sink` | 0 | 1 | 2 |
| 256 | archive_read_support_format_7zip.archive_read_support_format_7zip | 492 | `sizeof(*zip)` | `not_index_sink` | 0 | 1 | 1 |
| 257 | archive_read_support_format_rar5.archive_read_support_format_rar5 | 4658 | `sizeof(*rar5)` | `not_index_sink` | 0 | 1 | 1 |
| 258 | archive_read_support_format_rar5.rar5_cleanup | 4597 | `rar5->cstate.filtered_buf` | `not_index_sink` | 0 | 1 | 2 |
| 259 | archive_read_support_format_rar5.rar5_cleanup | 4598 | `rar5->vol.push_buf` | `not_index_sink` | 0 | 1 | 2 |
