# vvdec novelty audit — 2026-10-18

Target: Fraunhofer HHI VVdeC, our snapshot release **v3.1.0**
(tarball sha256 `e3e5093acfdcbfd2159f3d0166d451d7ccabd293ed30f3762b481c9c6c0a7512`).

## Method
1. Fetched upstream `master` vvdecimpl.cpp live (raw.githubusercontent.com) and
   cloned tag **v3.2.0** (--depth 1) inside a brief networked container.
2. Compared the exact buggy lines.
3. Searched NVD/CVE for existing reports.

## Upstream status (decisive)
- Latest release: **v3.2.0** (tarball refs/tags/v3.2.0; Homebrew bottle updated
  2026-10-08). v3.1.0 dated 2026-06-15.
- Both NAL front-end boundary defects present in v3.1.0 are **already fixed** in
  upstream master / v3.2.0.

## Bug A — xConvertPayloadToRBSP backward-strip underflow (vvdecimpl.cpp:1428)
- v3.1.0: trailing cabac_zero_word strip
  `while (it_write[-1] == 0x00)` walks backward with no lower bound → reads 1 byte
  before the RBSP buffer (ASan: "1 byte before 1-byte region").
- Upstream v3.2.0 line 1458:
  ```c
  while (it_write != nalUnitBuf.begin() && it_write[-1] == 0x00)
  ```
  plus an explicit `if (it_write == nalUnitBuf.begin()) { msg(ERROR,...); return -1; }`.
- **Conclusion: known-fixed.** The defect no longer exists in upstream master/v3.2.0.
  NOT a 0day. (No public CVE surfaced for this exact function; Fraunhofer appears to
  have fixed it as part of ongoing hardening between v3.1.0 and v3.2.0.)

## Bug B — decode() short NAL header read (vvdecimpl.cpp:372)
- v3.1.0: loop guarded on `if (numNaluBytes)` (>0) but read `naluData[1]`
  unconditionally → for a 1-byte NAL payload reads 1 byte past (ASan: "0 bytes after
  18-byte region").
- Upstream v3.2.0 line 397-398:
  ```c
  size_t numNaluBytes = iAUEndPosVec[iAU] - iStartCodePosVec[iAU];
  if( numNaluBytes >= 2 )
  {
      const uint8_t* naluData = &rcAccessUnit.payload[iStartCodePosVec[iAU]];
      const NalUnitType nut = (NalUnitType)( ( naluData[1] >> 3 ) & 0x1f );
  ```
- **Conclusion: known-fixed.** The guard is `numNaluBytes >= 2` in upstream.
  NOT a 0day.

## Honesty notes
- Both bugs are heap over-read READs only (low severity) and are fixed in current
  upstream. They demonstrate that our harness correctly reaches and triggers the VVC
  NAL/RBSP front-end, but they must NOT be reported as 0day or as vulnerabilities in
  current vvdec.
- The local bounds guards from 2026-10-15 matched the upstream fix shape but were
  written independently from our ASan stacks, not copied from an upstream commit.
