# uavs3d novelty audit — 2026-10-18

Target: uavs3/uavs3d (AVS3-P2 software decoder), our snapshot git HEAD
`0e20d2c291853f196c68922a264bcd8471d75b68`.

## Method
1. Re-cloned upstream `https://github.com/uavs3/uavs3d.git` (--depth 1) inside a
   brief networked container on 2026-10-18.
2. Compared the exact buggy lines against upstream current master.
3. Searched OSV / NVD / GitHub issues / CVE for existing reports.

## Upstream HEAD status (decisive)
- Fresh clone HEAD = `0e20d2c291853f196c68922a264bcd8471d75b68`
- Last commit date: **2025-12-13 15:23 +08:00**, message "Update CMakeLists.txt".
- This is **identical to our snapshot commit** → our snapshot was already at upstream
  HEAD; there is no newer upstream code. The repo is effectively unmaintained since
  Dec 2025 (and per project history ~5 years of low activity).

## Bug 1 — dec_bs_demulate 4-byte over-read (bitstream.c:264)
- Upstream current line 263-264:
  ```c
  for (i = 0; i + 1 < len; i += 5) {
      if (!((~AV_RN32A(start + i) & (AV_RN32A(start + i) - 0x01000101U)) & 0x80008080U)) {
  ```
- Loop guard `i + 1 < len` permits i = len-2, but `AV_RN32A(start+i)` reads 4 bytes
  → reads up to 3 bytes past the NAL buffer end. **Unchanged in upstream HEAD.**
- Search: no CVE, no GitHub issue, no OSV entry found for uavs3d. uavs3d is not in
  OSS-Fuzz.
- **Conclusion: novel-candidate (unverified).** Bug still present at upstream HEAD,
  no public report found. Low severity (heap over-read READ, up to 3 bytes, ASan
  abort on crafted input; no write / no control-flow hijack).

## Bug 2 — uavs3d_decode short-NAL cur[3] read (uavs3d.c:887)
- Upstream current line 885-887:
  ```c
  dec_bs_init(bs, frm_io->bs, frm_io->bs_len);
  if (bs->cur[3] == 0xB0) {
  ```
- No `bs_len >= 4` guard before reading `bs->cur[3]`; same unguarded pattern repeated
  at lines 918, 922, 944. A 1-byte NAL input reads 3 bytes past the heap region.
  **Unchanged in upstream HEAD.**
- Search: no CVE / issue / OSV entry.
- **Conclusion: novel-candidate (unverified).** Still present at upstream HEAD, no
  public report found. Low severity (heap over-read READ).

## Honesty caveats
- "novel-candidate" means: not fixed upstream + no public CVE/issue found by web
  search on 2026-10-18. It is NOT a verified 0day: we did not exhaustively read every
  GitHub issue (only search-engine-indexed results), and the bugs are low-severity
  over-reads that are unlikely to have drawn fuzzing attention but cannot be proven
  undisclosed.
- Both bugs are READ-only over-reads → must not be reported as High/Critical.
- The local bounds guards from 2026-10-15 were hand-written, not upstream.
