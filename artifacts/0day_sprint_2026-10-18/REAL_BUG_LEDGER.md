# REAL_BUG_LEDGER.md — 0day sprint 2026-10-18

All findings reproduced on real ASan instrumented builds inside `research-base:m1`
(Ubuntu 24.04, clang 18.1.3), `--network none` during build/replay. Input sha256,
binary sha256 and source identity bound per target in the per-target
`crash_manifest.json`. No issue was sent upstream (draft only, per AGENTS.md §11).

## Reproduce one-liner (pattern)
```
docker run --rm --network none --entrypoint sh \
  -v <host_workspace>:/workspace research-base:m1 -c \
  'ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-18 \
   ASAN_OPTIONS=symbolize=1:detect_leaks=0 \
   /workspace/build/<fuzzer> <input>'
```

## Ledger

| # | target | version / source id | location | R/W | severity basis | upstream fixed? | novelty conclusion |
|---|--------|--------------------|----------|-----|----------------|-----------------|--------------------|
| 1 | uavs3d (uavs3/uavs3d) | HEAD 0e20d2c2 (2025-12-13) | bitstream.c:264 dec_bs_demulate | READ (4B over-read, 0B past 245B heap region) | over-read READ only; ASan abort on crafted NAL; no write / no control-flow hijack. LOW | **No** — guard still `i+1<len` with AV_RN32A 4B read at upstream HEAD | **novel-candidate (unverified)** |
| 2 | uavs3d | HEAD 0e20d2c2 | uavs3d.c:887 uavs3d_decode | READ (1B, 2B past 1B heap region; reads cur[3] with no bs_len>=4 check) | over-read READ only. LOW | **No** — `if(bs->cur[3]==0xB0)` still unguarded at upstream HEAD | **novel-candidate (unverified)** |
| 3 | uavs3d | HEAD 0e20d2c2 | parser.c:1985 dec_parse_run_length_cc | READ SEGV (wild scanp pointer) | crash/DoS on crafted slice; no write observed. LOW-MED | **No** — same code at upstream HEAD | **novel-candidate (unverified, NEW this sprint)** |
| 4 | uavs3d | HEAD 0e20d2c2 | parser.c:1743 lbac_read_truncate_unary_sym (called from dec_parse_run_length_cc:1978) | READ SEGV (wild LBAC ctx pointer) | crash/DoS on crafted slice; no write observed. LOW-MED | **No** — same code at upstream HEAD | **novel-candidate (unverified, NEW this sprint)** |
| 5 | vvdec | v3.1.0 tarball sha256 e3e5093a… | vvdecimpl.cpp:1428 xConvertPayloadToRBSP | READ (1B backward, 1B before 1B region) | over-read READ only. LOW | **YES** — v3.2.0/master has `while(it_write != nalUnitBuf.begin() && it_write[-1]==0x00)` + begin() guard | **known-fixed** (not 0day) |
| 6 | vvdec | v3.1.0 | vvdecimpl.cpp:372 decode | READ (1B, 0B past 18B region; numNaluBytes>0 but naluData[1] unguarded) | over-read READ only. LOW | **YES** — v3.2.0/master has `if(numNaluBytes >= 2)` | **known-fixed** (not 0day) |

## Crash input identity

| # | input file (under sprint dir) | size | input sha256 |
|---|-------------------------------|------|--------------|
| 1 | uavs3d/crash_inputs/uavs_demu_245B_eba097f7.bin | 245 | eba097f7c92161bfca2deb327f1177dd6049838533cf97ea59f84c31d75e0ced |
| 2 | uavs3d/crash_inputs/uavs_short1B_6e340b9c.bin | 1 | 6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d |
| 3 | uavs3d/new_crashes/uavs_runlength186B_5b343b6e.bin | 186 | b8b4de7f10a74de227d9b90766b4760b54b1b9f789dac424e776aecd978cdd3a |
| 4 | uavs3d/new_crashes/uavs_lbac231B_d80a9d22.bin | 231 | 0a098d3f6877f34af832b3239205d216670e432d978c1573e83f319ae7078723 |
| 5 | vvdec/crash_inputs/vvdec_rbsp49B_58366f90.bin | 49 | 58366f90027b3aba92afd5c6438afed88d48c45e144b780cb53e881eccebce8b |
| 6 | vvdec/crash_inputs/vvdec_decode18B_359c3bc1.bin | 18 | 359c3bc115d498a9cc5775fad6096018423f876506c1ce79251d2c60310d6082 |

## Build identity

| target | binary | binary sha256 | build id |
|--------|--------|---------------|----------|
| uavs3d (bugs 1,2) | workspace/build/uavs3d_fuzzer | 1394c256b633aa4d18ace6f7ca1f2bd1398ea48550b320a31e3c045b0d65e312 | c3b29183… |
| uavs3d (bugs 3,4) | workspace/build/deep_fuzzer | (deep build id 0a5050f1295ba3814d2ec0f9e0707e7a55225aae) | 0a5050f1… |
| vvdec (bugs 5,6) | workspace/build/vvdec_fuzzer | 624d335baa659ea36b30407ca6e7f631bb1e45b07723753b723306b6f25502cc | d9385bc7… |

## Coverage (libFuzzer edge coverage, not llvm-cov function %)

| phase | target | cov (edges) | ft | corpus | reached |
|-------|--------|-------------|----|--------|---------|
| 2026-10-15 baseline | uavs3d | 1012 | 1487 | ~16 | seq-header/bitstream front-end only (8.2% fn cov, 312 slice funcs unhit) |
| 2026-10-18 sprint | uavs3d | **7911** | **29352** | 358 | dec_pic -> decode_cu_tree -> dec_cu -> chroma run-length / LBAC (new crashes 3,4) |

vvdec was not re-run long-haul this sprint (its 2 bugs are already known-fixed
upstream; value is coverage-only).

## Real-corpus status (honest)
- Neither upstream repo bundles conformance bitstreams: uavs3d/test contains only
  utest.c/utest.h; vvdec v3.2.0 ships no .266/.bin test streams (they are downloaded
  on demand, disabled in our build). Official AVS3/VVC conformance streams require
  separate WG/Fraunhofer access and could not be fetched here.
- Seeds used: the structure-aware legal-seq-header skeleton (gen_seed.py) plus the
  accumulated fuzzer corpus (32 starting units, grown to 358). These are NOT official
  conformance samples; they are format-skeleton + coverage-growth units. No
  fuzz-generated sample is mislabeled as official corpus.

## What counts as a "system-real, real vulnerability"
- **System-real打通 (real bugs, replay-confirmed)**: all 6 above reproduce on the
  ASan build with bound input/source/binary identity.
- **Usable as 0day / novel candidate**: bugs 1-4 (uavs3d). Still present at upstream
  HEAD, no CVE/issue/OSV found. But: all are READ faults (over-read or SEGV DoS),
  low severity, and only "novel-candidate/unverified" — not confirmed undisclosed.
- **Must be honestly downgraded**: bugs 5-6 (vvdec) are **known-fixed** upstream in
  v3.2.0; they must NOT be reported as 0day or as bugs in current vvdec. They only
  demonstrate the harness reaches the VVC NAL front-end.

## Open items / limitations
- No llvm-cov function-coverage re-measurement this sprint (edge-cov jump + new
  reachable functions logged above); a fresh llvm-cov run would quantify function %
  precisely.
- Minimized C PoC (131B) did not replay; the 186B original is authoritative.
- uavs3d repo appears effectively unmaintained (last commit 2025-12-13); an upstream
  report may go unanswered. Issue drafted but NOT sent.
- No new target (parson/mujs/etc.) fuzzed this sprint — time went to re-reproduction,
  novelty audit and the uavs3d long haul that produced crashes 3,4.
