# Issue Draft: uavs3d — memory-safety bugs on short/malformed NAL units

> **DRAFT — do not send without user approval.** Prepared 2026-10-16 by an
> automated closed-loop fuzzing pipeline. Responsible-disclosure preparation.

## Summary

Two memory-safety issues are confirmed by the formal same-input replay in
`verdict.json`: input-bounds over-reads in the NAL front end. Two further
candidate wild-pointer reads were reproduced in a separate deep-path replay with
a local bounds-hardening patch; they share one signed-overflow root-cause family
(Bug 3/Bug 4) and are not yet reflected in `verdict.json`. All four inputs are
malformed-local-input cases; ASan/UBSan reported reads only, and no write
primitive or control-flow hijack was observed.

## Environment

- Target: uavs3d (AVS3-P2 software decoder)
- Version / commit: `0e20d2c291853f196c68922a264bcd8471d75b68` (tag `v1.2`, 2025-12-13; snapshot cloned 2026-10-15)
- Build: clang 18.1.3, `-O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fsanitize=fuzzer-no-link`
- OS: Ubuntu 24.04 (container), libFuzzer
- Fuzzer harness: persistent decoder; per call feed a valid sequence-header NAL
  (to initialize), then feed the fuzzed NAL as `frm.bs` / `frm.bs_len`.
- Source provenance: the local snapshot keeps no `.git`; the commit, tag, and
  date above cannot be re-verified inside this repository. The replay logs
  confirm only the library version string `1.2.0_release`.
- Upstream status: not checked (offline audit, no network). This draft makes no
  claim that upstream master is fixed or unfixed and asserts no upstream fix
  commit.
- Harness type_origin: not recorded in the run metadata (the pipeline-derived
  value would be `unknown`); static inspection of the harness suggests `clean`,
  but this must not be treated as a validity gate.

## Bug 1 — `dec_bs_demulate` 4-byte lookahead over-read

**Location:** `source/decoder/bitstream.c:264` (`dec_bs_demulate`), called from `uavs3d.c:891`.

**Root cause:** the emulation-prevention scan reads `AV_RN32A(start+i)` (4 bytes)
while the loop guard only guarantees `i+1 < len`. On a short NAL the tail
lookahead reads past the buffer.

**Minimal PoC (6 bytes):** `00 00 01 b0 00 00` (start code + sequence-header
type `0xb0` + 2 body bytes). Sizes 4/5 do not trigger it; size 6 does.

**ASan output:**
```
AddressSanitizer: heap-buffer-overflow READ of size 4 at bitstream.c:264
#0 dec_bs_demulate   source/decoder/bitstream.c:264:17
#1 uavs3d_decode     source/decoder/uavs3d.c:891:19
0x... located 0 bytes after 6-byte region
SUMMARY: heap-buffer-overflow bitstream.c:264:17 in dec_bs_demulate
```

**Suggested fix:** require 4 in-range bytes before the lookahead — loop guard
`i+1 < len` → `i+4 <= len`; return `end` when fewer than 3 bytes remain (no
complete `00 00 02/03` emulation pattern possible) — tail check `i+1 >= len` →
`i+3 >= len`.

## Bug 2 — `uavs3d_decode` short-NAL header over-read

**Location:** `source/decoder/uavs3d.c:887`.

**Root cause:** after `dec_bs_init`, the NAL type is read at `bs->cur[3]` with no
check that the NAL is at least 4 bytes long.

**Minimal PoC (1 byte):** `00` (harness entry rejects size 0, so 1 byte is the
floor).

**ASan output:**
```
AddressSanitizer: heap-buffer-overflow READ of size 1 at uavs3d.c:887
#0 uavs3d_decode  source/decoder/uavs3d.c:887:9
SUMMARY: heap-buffer-overflow uavs3d.c:887:9 in uavs3d_decode
```

**Suggested fix:** reject NALs shorter than the 4-byte start-code + type header
up front: `if (frm_io->bs_len < 4) return ERR_UNKNOWN_NAL;` immediately after
`dec_bs_init`.

## Bug 3 — wild-pointer read in `lbac_read_truncate_unary_sym` (entropy decode)

**Location:** `source/decoder/parser.c:1743`, reached via
`dec_parse_run` → `dec_parse_run_length_cc` (slice decode).

**PoC (238 bytes):** fuzzed slice body; corpus sample id `…e692d8867266cb47b1f2618eac64fd88ae28eae9`.
Reaching the slice path requires the fixed sequence-header NAL and the hand-built
zero-body picture header prepended by `harness/deep_fuzzer.c`; the 238 bytes are
the mutated slice body, not a standalone decodable stream. A bit-exact
spec-valid stream was not part of this run.

**Root cause:** in `dec_parse_run_length_cc`, `ctx_add = prev_level << 1` indexes
the LBAC run/level context arrays (`run[]` / `level[]`, each
`LBAC_CTX_NUM_RUN/LEVEL = RANK_NUM*4 = 24` entries, 12 per plane). A malformed
slice makes the exp-golomb extension in `dec_parse_level` produce a very large
value; it is stored into the **signed `int abs_level`** and overflows to a large
negative number. `prev_level = COM_MIN(abs_level - 1, 5)` keeps the negative
value, so `ctx_run + (negative << 1)` is a wild pointer; `*ctx` at parser.c:1743
SEGVs. (UBSan immediately before the crash: `left shift of negative value
-362724611` at parser.c:1977; `shift exponent 720` at parser.c:1899.)

**ASan output:**
```
AddressSanitizer: SEGV on unknown address ... (READ)
#0 lbac_read_truncate_unary_sym  parser.c:1743:26
#1 dec_parse_run                 parser.c:1884:19
#2 dec_parse_run_length_cc       parser.c:1978:25
#3 dec_cu                         uavs3d.c:351:25
#4 decode_cu_tree                uavs3d.c:499:15
SUMMARY: SEGV parser.c:1743:26 in lbac_read_truncate_unary_sym
```

**Suggested fix:** bound the context index —
`int ctx_add = (prev_level < 0 ? 0 : prev_level) << 1; if (ctx_add > 22) ctx_add = 22;`
and clamp at assignment `prev_level = COM_MIN(abs_level - 1, 5); if (prev_level < 0) prev_level = 0;`.
More generally, the exp-golomb `golomb_order` / decoded level should be clamped
to the ranges the context tables support.

## Bug 4 — wild read `scanp[negative]` in `dec_parse_run_length_cc`

**Location:** `source/decoder/parser.c:1985`, reached via `dec_cu` → `decode_cu_tree`.

**PoC (200 bytes):** fuzzed slice body; corpus sample id `…c82f87b3f0806bb1b776b8a513db56c6f8def22b`.
It shares the same deep-harness precondition as Bug 3 (fixed sequence header +
hand-built zero-body picture header); the 200 bytes are not a standalone
decodable stream.

**Root cause:** same overflow family. `run = dec_parse_run(...)` is stored into
signed `int` and overflows negative on a malformed slice. `scan_pos_offset += run`
goes negative, and `COM_MIN(scan_pos_offset, num_coeff)` leaves it negative, so
`scanp[scan_pos_offset]` reads before the static scan table `g_tbl_scan` and
SEGVs.

**ASan output:**
```
AddressSanitizer: SEGV on unknown address ... (READ)
#0 dec_parse_run_length_cc  parser.c:1985:20
#1 dec_cu                    uavs3d.c:429:25
#2 decode_cu_tree            uavs3d.c:499:15
SUMMARY: SEGV parser.c:1985:20 in dec_parse_run_length_cc
```

**Suggested fix:** clamp the scan index —
`scan_pos_offset += run; if (scan_pos_offset < 0) scan_pos_offset = 0; scan_pos_offset = COM_MIN(scan_pos_offset, num_coeff - 1);`
plus the defensive range checks on `log2_w/log2_h ∈ [2,6]` and `qp ∈ [0,63]`
before indexing `g_tbl_scan_blkpos[][]`, `tbl_dq_scale[]`, `tbl_dq_shift[]`.

## Verification (same-input vuln-vs-fixed)

For all four inputs (the two confirmed front-end bugs and the two deep-path
candidates) the identical trigger bytes were re-fed to (a) the original ASan
build and (b) a locally patched bounds-hardened build of the same source tree.
The authoritative final runs are `build/fixed_replay.log` (primary front-end
input; fixed clean, 14 ms), the standalone front-end PoC replays under
`pocs/` (`poc1_demulate_bitstream264.bin.fixed.replay.txt`, 15 ms;
`poc2_short_nal_uavs3d887.bin.fixed.replay.txt`, 11 ms), and
`build/deep_fixed_replay3.log` (deep pair; fixed clean, 40 ms / 39 ms). Earlier
patch iterations in `build/deep_fixed_replay.log` and
`build/deep_fixed_replay2.log` still crashed on the fixed build (counter-examples,
retained as patch-iteration history) and are superseded by
`build/deep_fixed_replay3.log`. "Fixed clean" here means no AddressSanitizer
abort; the fixed replays still contain pre-existing UBSan reports (misaligned
loads at `bitstream.c:264`, negative/oversized shifts), which are not the
reported memory-safety faults. These residual UBSan reports appear in the
standalone `pocs/` fixed replays.

## How to reproduce

See `harness/uavs3d_fuzzer.c` and the build recipe recorded in `verdict.json`
(`build_config`): compile `source/decoder/*.c` plus `source/decore/*.c` with
`-fsanitize=address,undefined,fuzzer` (the original build used
`-fsanitize=fuzzer-no-link`), excluding SIMD subdirectories and providing empty
SSE/AVX2 dispatch stubs. Then run:

```
UBSAN_OPTIONS=halt_on_error=0 ./uavs3d_fuzzer poc.bin
```

For the front-end bugs, feed a valid sequence-header NAL first so the decoder is
initialized, then the truncated trigger NAL. For the slice bugs, feed a valid
sequence-header NAL, then a picture-header NAL (`00 00 01 b3 …`), then the slice
NAL `00 00 01 00` + fuzzed body.

## Novelty / notes

- These were found by fuzzing from format skeleton / minimal seed input, not from
  any existing PoC or known answer.
- No public-issue or CVE search was performed for this draft (offline run); we
  therefore make **no novelty claim** for these uavs3d faults. We do not assert a
  0-day or severity rating here — maintainers are invited to assess impact.
- For the observed inputs, ASan/UBSan reported reads only; no write primitive
  was observed. This is a memory-safety observation, not an exploitability
  assessment; remote or unauthenticated reachability was not tested.
- No CVE id is asserted or requested in this report.

## Contact

Prepared by an automated fuzzing pipeline. Reply here if you would like the exact
minimal reproducer bytes and the patch diff.
