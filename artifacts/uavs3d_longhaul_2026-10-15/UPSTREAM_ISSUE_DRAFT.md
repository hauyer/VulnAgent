# Issue Draft: uavs3d — heap-buffer-overflow READ in NAL parsing (short/malformed input)

> **DRAFT — do not send without user approval.** Prepared 2026-10-16 by VulnAgent
> closed-loop fuzzing. This is a responsible-disclosure preparation artifact.

## Summary

Two independent ASan heap-buffer-overflow READs were found in uavs3d
(`master` snapshot cloned 2026-10-15) when decoding short or malformed NAL
units. Both are input-bounds gaps in the AVS3 NAL front-end.

## Environment

- Target: uavs3d (AVS3-P2 software decoder), git master snapshot
- Build: clang 18.1.3, `-O1 -fsanitize=address,undefined -fsanitize=fuzzer-no-link`
- OS: Ubuntu 24.04 (container)
- Fuzzer: libFuzzer, harness over `uavs3d_create()` / `uavs3d_decode()` feeding
  fuzz bytes directly as one NALU buffer

## Bug 1 — `dec_bs_demulate` 4-byte lookahead over-read

**Location:** `source/decoder/bitstream.c:264` in `dec_bs_demulate()`

**Root cause:** The emulation-prevention scan uses `AV_RN32A(start+i)` to read
4 bytes, but the loop guard only guarantees `i+1 < len`. On a short NAL, this
reads up to 3 bytes past the NAL end.

**ASan output:**
```
AddressSanitizer: heap-buffer-overflow READ of size 4 at bitstream.c:264
in dec_bs_demulate (0 bytes after a 245-byte region)
```

**Input:** 245-byte malformed NAL unit (sha256 `eba097f7c92161bf…`).

**Suggested fix:** Require 4 in-range bytes before the 4-byte lookahead
(`i+4 <= len`), and return end when fewer than 3 bytes remain (no complete
`00 00 02/03` pattern possible).

## Bug 2 — `uavs3d_decode` short NAL header over-read

**Location:** `source/decoder/uavs3d.c:887`

**Root cause:** After `dec_bs_init`, the code reads `bs->cur[3]` to determine
the NAL type without first checking that the NAL is at least 4 bytes long.
A 1-byte input triggers an over-read.

**ASan output:**
```
AddressSanitizer: heap-buffer-overflow READ of size 1 at uavs3d.c:887
in uavs3d_decode (1-byte NAL input)
```

**Input:** 1-byte malformed NAL unit.

**Suggested fix:** Reject NALs with `bs_len < 4` before reading the NAL-type
byte at `cur[3]`.

## Verification

Both bugs were found by libFuzzer from a format-skeleton seed (fixed start
code `00 00 01 B0` + tolerant sequence-header body, no PoC input). The same
input bytes were replayed on:

1. **Original build** — reproduces the ASan heap-buffer-overflow READ.
2. **Bounds-hardened build** (independent patch, same source tree) — executes
   the identical input cleanly (14 ms, no ASan/UBSan).

Same-input vuln-vs-fixed comparison holds for both bugs.

## Severity

Low. Both are over-READs (no write, no control-flow hijack) triggered by
short/malformed NAL units. Genuine input-bounds gaps in a ~5-year-unmaintained
decoder.

## Contact

Prepared by an automated fuzzing pipeline. Please reply to this issue if you
would like the minimal reproducer inputs or the exact patch diff.
