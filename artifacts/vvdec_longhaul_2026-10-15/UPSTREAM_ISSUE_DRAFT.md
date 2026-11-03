<!-- DRAFT ONLY — prepared for review, not sent. No CVE id, no severity rating. -->

# Two heap-buffer-overflow READs in the VVC NAL/RBSP front-end (v3.1.0)

## Summary

While fuzzing the public decoder API of **VVdeC v3.1.0** with a libFuzzer
harness (clang 18 + AddressSanitizer/UBSan, single-threaded, SIMD disabled),
two distinct heap-buffer-overflow READs were found in the NAL-unit / RBSP
conversion front-end. Both are reachable through the public `vvdec_decode()`
API from a locally supplied, short malformed Annex-B bitstream. Remote or
unauthenticated reachability was not assessed. Minimal inputs are 6 and 7 bytes.

## Environment

- Project: VVdeC (Fraunhofer HHI H.266/VVC software decoder)
- Version: v3.1.0 (release tag `v3.1.0`)
- Source sha256: `e3e5093acfdcbfd2159f3d0166d451d7ccabd293ed30f3762b481c9c6c0a7512`
  (matches the local `vvdec-3.1.0.tar.gz` tarball; verified 2026-11-03)
- Provenance: the tarball contains no `.git/` repository metadata, so no git
  commit is recorded.
  Upstream master/HEAD was not checked offline; no statement is made about
  whether upstream already contains equivalent guards, and no upstream fix
  commit is asserted.
- Build: clang 18, `-g -O1 -fsanitize=address,undefined`
- Configuration: single-threaded decode, SIMD off
- Harness: feeds one access unit whose payload aliases the fuzzer buffer, then
  drains with `vvdec_flush()`.
- Harness type_origin: not recorded in the run metadata (the pipeline-derived
  value would be `unknown`); static inspection of the harness suggests `clean`
  (payload is a byte array), but this must not be treated as a validity gate.

## Finding 1 — RBSP conversion backward-strip underflow

**Location:** `source/Lib/vvdec/vvdecimpl.cpp:1428` in
`VVDecImpl::xConvertPayloadToRBSP` (v3.1.0 tarball). Note: the local extracted
`buildtree` is already post-fix — line 1428 there is the guarded loop carrying a
`FIX(replay)` comment; the vulnerable `while (it_write[-1] == 0x00)` quoted below
exists in the v3.1.0 tarball but not in the local extracted `buildtree`.

**Minimal input (6 bytes):**
```
00 00 01 00 00 03
```

**Issue:** when the RBSP payload ends in `00 00 03` (an emulation-prevention
byte at the very end), the emulation-prevention removal loop hits
`pos >= payloadLen` and breaks early. Afterwards the `cabac_zero_word` strip
runs:
```c
while (it_write[-1] == 0x00) { it_write--; }
```
There is no lower bound check against `nalUnitBuf.begin()`. For a VCL NAL whose
written bytes are all zeros, the loop decrements `it_write` below `begin()` and
reads before the heap-allocated RBSP buffer — a heap-buffer-overflow READ.

**Suggested fix:**
```c
while (it_write > nalUnitBuf.begin() && it_write[-1] == 0x00) { it_write--; }
```

## Finding 2 — short NAL header read in decode()

**Location:** `source/Lib/vvdec/vvdecimpl.cpp:372` in `VVDecImpl::decode`
(v3.1.0 tarball). Note: the local `buildtree` already carries the
`numNaluBytes >= 2` guard at :369, so the vulnerable `if (numNaluBytes)` quoted
below exists in the v3.1.0 tarball but not in the local extracted `buildtree`.

**Minimal input (7 bytes):**
```
00 00 01 00 00 01 01
```

**Issue:** the AU iteration computes
`numNaluBytes = iAUEndPosVec[iAU] - iStartCodePosVec[iAU]` and guards with
`if (numNaluBytes)`, but then reads `naluData[1]` unconditionally to derive the
NAL unit type:
```c
if (numNaluBytes) {
  const uint8_t* naluData = &rcAccessUnit.payload[iStartCodePosVec[iAU]];
  const NalUnitType nut = (NalUnitType)((naluData[1] >> 3) & 0x1f);
```
A NAL unit whose payload is exactly one byte after its start code makes
`naluData[1]` read one byte past the NAL boundary — a heap-buffer-overflow READ.

**Suggested fix:** require both NAL-header bytes to be present:
```c
if (numNaluBytes >= 2) {
```

## Reproduction

Build the decoder with sanitizers and feed either input through
`harness/vvdec_fuzzer.cpp`, which calls the public C ABI
(`vvdec_decoder_open` → `vvdec_decode` → `vvdec_flush` → `vvdec_decoder_close`).
The harness rejects inputs shorter than 6 bytes at the top of
`LLVMFuzzerTestOneInput`, so the 6-byte input is exactly at the threshold. Link
the harness with `-fsanitize=address,undefined,fuzzer`; the cmake flags below
configure only the library's sanitizer instrumentation:

```sh
# configure (single-threaded, SIMD off, ASan/UBSan)
cmake -S vvdec-3.1.0 -B build \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-g -O1 -fsanitize=address,undefined" \
  -DCMAKE_CXX_FLAGS="-g -O1 -fsanitize=address,undefined" \
  -DVVDEC_ENABLE_X86_SIMD=OFF
cmake --build build -j

# feed the minimal input (bytes above) via the decode API; AddressSanitizer
# reports heap-buffer-overflow at the line numbers given above.
```

## ASan output (Finding 1, 6-byte input)

```
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
READ of size 1 at 0x... thread T0
    #0 vvdec::VVDecImpl::xConvertPayloadToRBSP(...)
        source/Lib/vvdec/vvdecimpl.cpp:1428:12
    #1 vvdec::VVDecImpl::decode(vvdecAccessUnit&, vvdecFrame**)
        source/Lib/vvdec/vvdecimpl.cpp:374:20
    #2 vvdec_decode source/Lib/vvdec/vvdec.cpp:294:13
SUMMARY: AddressSanitizer: heap-buffer-overflow ... vvdecimpl.cpp:1428:12
```

## ASan output (Finding 2, 7-byte input)

```
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
READ of size 1 at 0x... thread T0
    #0 vvdec::VVDecImpl::decode(vvdecAccessUnit&, vvdecFrame**)
        source/Lib/vvdec/vvdecimpl.cpp:372:58
    #1 vvdec_decode source/Lib/vvdec/vvdec.cpp:294:13
SUMMARY: AddressSanitizer: heap-buffer-overflow ... vvdecimpl.cpp:372:58
```

## Verification

Both findings were validated by rebuilding the **locally patched** source tree
with the one-line guards shown above: the same inputs no longer trigger
AddressSanitizer, while the unpatched local build crashes on each input. This is
a local-patch contrast only: it does **not** show that upstream master (or a
released v3.1.x) contains these fixes, and no upstream fix commit was checked.
A patch and the harness can be provided if useful.
