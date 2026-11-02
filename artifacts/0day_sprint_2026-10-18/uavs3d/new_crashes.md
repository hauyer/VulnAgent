# uavs3d NEW crashes found in 2026-10-18 long-haul fuzz

Build: same deep_fuzzer ASan build (build id 0a5050f1295ba3814d2ec0f9e0707e7a55225aae),
source HEAD 0e20d2c291853f196c68922a264bcd8471d75b68 (= upstream master HEAD).

## How they were found
- Structure-aware seed (gen_seed.py: legal AVS3 seq-header NAL `00 00 01 B0` +
  decoded pic-header fields) + accumulated deep_corpus (32 seeds) fed to
  deep_fuzzer for 2x600s chunks (offline, --network none).
- Coverage: libFuzzer edge cov jumped from 1012 (2026-10-15) to **7911**,
  feature count ft 1487 -> **29352**, corpus grew to 358 units. For the first time
  the fuzzer reached dec_pic -> decode_cu_tree -> dec_cu -> the chroma
  run-length / LBAC decode path (previously 0-covered).

## New crash C — wild scan-pointer deref in dec_parse_run_length_cc
- input (original): new_crashes/uavs_runlength186B_5b343b6e.bin, 186 B,
  sha256 b8b4de7f10a74de227d9b90766b4760b54b1b9f789dac424e776aecd978cdd3a
- minimized: new_crashes/minC_runlength_131B.bin, 131 B,
  sha256 bf9259a7c966d1239db02b0e62f8156abd5b3c25388f032d8ef20c5b00fb5124
  (note: the 131B minimizer output did not reproduce on replay; the 186B original
   reproduces reliably and is the authoritative PoC).
- ASan: SEGV on unknown address, READ, at
  parser.c:1985:20 `dec_parse_run_length_cc` (`scan_idx = scanp[scan_pos_offset]`).
- call chain: dec_cu (uavs3d.c:433) <- decode_cu_tree (uavs3d.c:492/485) <-
  dec_pic (uavs3d.c:720) <- uavs3d_decode (uavs3d.c:976).
- root cause hypothesis: `scanp = g_tbl_scan + g_tbl_scan_blkpos[log2_h-1][log2_w-1]`
  (parser.c:1937). A malformed slice yields an out-of-range log2_w/log2_h, so the
  blockpos table index is out of bounds -> scanp becomes a wild pointer -> the
  subsequent `scanp[scan_pos_offset]` read faults. No bounds check on the transform
  block dimensions before the table lookup.
- severity: crash (DoS) on crafted input; READ fault, no write observed. Honest:
  low-to-medium (decoder crash). Not RCE on current evidence.

## New crash D — wild LBAC context deref in dec_parse_run_length_cc
- input (original): new_crashes/uavs_lbac231B_d80a9d22.bin, 231 B,
  sha256 0a098d3f6877f34af832b3239205d216670e432d978c1573e83f319ae7078723
- minimized (reproduces): new_crashes/minD_lbac_217B.bin, 217 B,
  sha256 8df33b0e6e3f30dbdc48b71b2aff5446ec1d5b14b87a4070fcf8f0be95ce4d28.
- ASan: SEGV on unknown address, READ, at
  parser.c:1743:26 `lbac_read_truncate_unary_sym` (`s32 RangeLPS = *ctx`).
- call chain: dec_parse_run_length_cc (parser.c:1978) <- dec_parse_run (:1884) <-
  dec_cu (uavs3d.c:429) <- decode_cu_tree (:499/:485) <- dec_pic (:720).
- root cause hypothesis: malformed slice drives the LBAC context array pointer
  (model + ctx offset per ch_type) to an unmapped/garbage value, so reading the
  probability model `*ctx` faults. Likely a channel/transform-mode setup path that
  skips initializing the LBAC context for the decoded configuration.
- severity: crash (DoS) on crafted input; READ fault. Honest: low-to-medium.

## Novelty of the 2 new crashes
- Upstream master HEAD = 0e20d2c2 (last commit 2025-12-13 "Update CMakeLists.txt"),
  identical to our snapshot. parser.c around 1743/1937/1985 is unchanged upstream.
- No CVE / GitHub issue / OSV entry found in web search on 2026-10-18.
- Conclusion: **novel-candidate (unverified)**. Real fuzz-discovered decoder crashes
  in a previously-uncovered path, not fixed upstream, no public report found.
- Honesty: they are READ SEGVs (DoS), not proven write/RCE; "novel-candidate" not
  "0day" until an upstream maintainer confirms.

## Upstream-fix comparison
- There is no upstream fix (HEAD == snapshot). A minimal conditional guard
  (validate log2_w/log2_h against the blockpos table bounds; initialize/NULL-check
  LBAC context before deref) would be the fix shape, but it is a LOCAL patch, not
  an upstream commit -> mark unverified, not "upstream fixed".
