# DRAFT — uavs3d decoder crashes on crafted AVS3 NAL (NOT sent upstream)

> Per project rules this is a draft only; no report has been submitted.

## Summary
While fuzzing the uavs3d AVS3-P2 software decoder (master HEAD 0e20d2c2,
2025-12-13) with ASan, we found four memory-safety issues reachable by feeding a
single crafted NAL unit to `uavs3d_create()` -> `uavs3d_decode()`. All are READ-side
faults (over-read or NULL/wild-pointer deref) that crash the decoder; no write or
control-flow hijack was observed.

## 1. heap-buffer-overflow READ in dec_bs_demulate (bitstream.c:264)
- Input: 245-byte NAL, sha256 eba097f7… (attached as PoC).
- `for(i=0; i+1<len; i+=5)` issues `AV_RN32A(start+i)` which reads 4 bytes; the
  guard only guarantees 2. On a short NAL it reads up to 3 bytes past the buffer.
- Suggested fix: guard `i+4 <= len` before the 4-byte look-ahead.

## 2. heap-buffer-overflow READ in uavs3d_decode (uavs3d.c:887)
- Input: 1-byte NAL, sha256 6e340b9c…
- After `dec_bs_init`, the code reads `bs->cur[3]` to classify NAL type without
  first checking `bs_len >= 4`. Same unguarded pattern at lines 918/922/944.
- Suggested fix: reject NALs shorter than 4 bytes before reading `cur[3]`.

## 3. SEGV in dec_parse_run_length_cc (parser.c:1985)
- Input: 186-byte crafted slice, sha256 b8b4de7f…
- `scanp = g_tbl_scan + g_tbl_scan_blkpos[log2_h-1][log2_w-1]`; a malformed slice
  yields out-of-range log2_w/log2_h, making scanp a wild pointer; the subsequent
  `scanp[scan_pos_offset]` read faults.
- Suggested fix: validate log2_w/log2_h against the blockpos table bounds before the
  lookup.

## 4. SEGV in lbac_read_truncate_unary_sym (parser.c:1743)
- Input: 231-byte crafted slice, sha256 0a098d3f…
- Reading the LBAC probability model `*ctx` faults on a malformed slice, likely
  because the channel/transform configuration skips initializing the context array.
- Suggested fix: ensure the LBAC context array for the decoded channel/mode is
  initialized/valid before dereferencing.

## Reproduction
Build with clang ASan/UBSan and the harness entry over the public
`uavs3d_create`/`uavs3d_decode` API, then run each attached PoC. Stack traces and
input hashes are recorded in the attached reproducer logs.

Note: we are not certain these are previously unreported; this report is to make
the project aware so the decoder can reject or bounds-check these malformed inputs.
