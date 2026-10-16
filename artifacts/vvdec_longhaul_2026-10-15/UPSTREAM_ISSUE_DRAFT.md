# Issue Draft: VVdeC v3.1.0 — heap-buffer-overflow READs in NAL/RBSP front-end

> **DRAFT — do not send without user approval.** Prepared 2026-10-16 by VulnAgent
> closed-loop fuzzing. This is a responsible-disclosure preparation artifact.

## Summary

Two independent ASan heap-buffer-overflow READs were found in VVdeC v3.1.0
(Fraunhofer H.266/VVC software decoder) when decoding malformed Annex-B NAL
units. Both are input-bounds gaps in the VVC NAL/RBSP front-end.

## Environment

- Target: VVdeC v3.1.0 (`https://github.com/fraunhoferhhi/vvdec`, tag v3.1.0)
- Source sha256: `e3e5093acfdcbfd2159f3d0166d451d7ccabd293ed30f3762b481c9c6c0a7512`
- Build: clang 18.1.3, `-O1 -fsanitize=address,undefined -fsanitize=fuzzer-no-link`
- OS: Ubuntu 24.04 (container)
- Harness: libFuzzer over public C ABI (`vvdec_decoder_open` → `vvdec_decode`
  → `vvdec_flush` loop → `vvdec_decoder_close`), threads=1, SIMD off

## Bug A — `xConvertPayloadToRBSP` backward-strip underflow

**Location:** `source/Lib/DecoderLib/vvdecimpl.cpp:1428`

**Root cause:** When a VCL NAL payload ends in `00 00 03` (an
emulation-prevention byte at the boundary), the copy loop `break`s early with
`it_write` not at the true end. The trailing `cabac_zero_word` strip
`while(it_write[-1] == 0x00)` then walks backward **with no lower bound**,
decrementing past `nalUnitBuf.begin()` and reading before the RBSP buffer.

**ASan output:**
```
AddressSanitizer: heap-buffer-overflow READ in vvdec::VVDecImpl::xConvertPayloadToRBSP
at vvdecimpl.cpp:1428
```

**Input:** 49-byte malformed VCL NAL (sha256 `58366f90…bce8b`).

**Suggested fix:** Add lower bound to the strip loop:
`while (it_write > nalUnitBuf.begin() && it_write[-1] == 0x00)`.

## Bug B — `decode()` short NAL header read

**Location:** `source/Lib/DecoderLib/vvdecimpl.cpp:372`

**Root cause:** The loop guards on `if (numNaluBytes)` (>0) but then reads
`naluData[1]` unconditionally. A NAL with exactly 1 payload byte after its
start code makes `naluData[1]` read one byte past the NAL boundary.

**ASan output:**
```
AddressSanitizer: heap-buffer-overflow READ in vvdec::VVDecImpl::decode
at vvdecimpl.cpp:372
```

**Input:** 18-byte malformed NAL unit (sha256 `359c3bc1…0d6082`).

**Suggested fix:** Change guard to `if (numNaluBytes >= 2)` before reading
`naluData[1]`.

## Verification

Both bugs were found by libFuzzer from an Annex-B start-code + NAL-header
format skeleton (5 NAL types, zero payload). The same input bytes were
replayed on:

1. **Original v3.1.0 build** — reproduces the ASan heap-buffer-overflow READ.
2. **Bounds-guarded build** (independent patch, same source tree) — executes
   the identical input cleanly (no sanitizer error).

Same-input vuln-vs-fixed comparison holds for both bugs.

## Severity

Low. Both are over-READs (no write, no control-flow hijack) triggered by
short/malformed NAL units. Genuine input-bounds gaps in the VVC reference
decoder front-end.

## Contact

Prepared by an automated fuzzing pipeline. Please reply to this issue if you
would like the minimal reproducer inputs or the exact patch diff.
