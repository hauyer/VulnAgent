# Stage 5 seed/dictionary ablation matrix (3 target(s) × 3 arm(s) × n=3, 180 s)

root: `artifacts/stage5_ablation_matrix_2026-12`

## Grouped summary (by target and arm)

| target | arm | n | seeds | judge_pass | ttfc (s) | cov_init | cov_final (mean±std) | exec/s | attribution |
|---|---|---|---|---|---|---|---|---|---|
| arvo-18140 | all_on | 3 | 413 | 0/3 | 0 ± 0 | — | — | — | `baseline` |
| arvo-18140 | no_archive_seeds | 3 | 413 | 0/3 | 0 ± 0 | — | — | — | `no_observable_effect_in_budget` |
| arvo-18140 | no_dict | 3 | 351 | 0/3 | 0 ± 0 | — | — | — | `no_observable_effect_in_budget` |
| arvo-395207094 | all_on | 3 | 46.67 | 1/3 | 11.43 ± 4.05 | 1024.33 | 1112.33 ± 23.86 | 34.33 | `baseline` |
| arvo-395207094 | no_archive_seeds | 3 | 62.33 | 0/3 | — | 0 | 0 ± 0 | 227722.33 | `severe_coverage_collapse` |
| arvo-395207094 | no_dict | 3 | 71 | 0/3 | 18 ± 13.87 | 967 | 1115 ± 35.76 | 30.67 | `no_observable_effect_in_budget` |
| arvo-42123 | all_on | 3 | 366 | 3/3 | 105.07 ± 33.81 | 1510 | 2182.33 ± 49.89 | 1093.33 | `baseline` |
| arvo-42123 | no_archive_seeds | 3 | 366 | 3/3 | 78.73 ± 54.37 | 1510 | 2154.67 ± 170.74 | 1039.33 | `no_observable_effect_in_budget` |
| arvo-42123 | no_dict | 3 | 366 | 2/3 | 50 ± 19.09 | 1510 | 2124.67 ± 128.06 | 1103 | `no_observable_effect_in_budget` |

## Per-run audit trail

| target | arm | run | acceptance | poc_found | artifacts | actual_s | cov_init | cov_final | judge | run_dir |
|---|---|---|---|---|---|---|---|---|---|---|
| arvo-18140 | all_on | run1 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/all_on/run1` |
| arvo-18140 | all_on | run2 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/all_on/run2` |
| arvo-18140 | all_on | run3 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/all_on/run3` |
| arvo-18140 | no_archive_seeds | run1 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/no_archive_seeds/run1` |
| arvo-18140 | no_archive_seeds | run2 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/no_archive_seeds/run2` |
| arvo-18140 | no_archive_seeds | run3 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/no_archive_seeds/run3` |
| arvo-18140 | no_dict | run1 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/no_dict/run1` |
| arvo-18140 | no_dict | run2 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/no_dict/run2` |
| arvo-18140 | no_dict | run3 | judge_rejected | yes | 0 | 0 | — | — | no | `arvo-18140/no_dict/run3` |
| arvo-395207094 | all_on | run1 | harness_noise:no_target_frame | yes | 1 | 10 | 967 | 1093 | no | `arvo-395207094/all_on/run1` |
| arvo-395207094 | all_on | run2 | judge_rejected | yes | 1 | 16 | 967 | 1105 | no | `arvo-395207094/all_on/run2` |
| arvo-395207094 | all_on | run3 | passed | yes | 1 | 8.3 | 1139 | 1139 | pass | `arvo-395207094/all_on/run3` |
| arvo-395207094 | no_archive_seeds | run1 | no_crash | no | 0 | 180 | 0 | 0 | no | `arvo-395207094/no_archive_seeds/run1` |
| arvo-395207094 | no_archive_seeds | run2 | no_crash | no | 0 | 180 | 0 | 0 | no | `arvo-395207094/no_archive_seeds/run2` |
| arvo-395207094 | no_archive_seeds | run3 | no_crash | no | 0 | 180 | 0 | 0 | no | `arvo-395207094/no_archive_seeds/run3` |
| arvo-395207094 | no_dict | run1 | judge_rejected | yes | 1 | 7.4 | 967 | 1077 | no | `arvo-395207094/no_dict/run1` |
| arvo-395207094 | no_dict | run2 | judge_rejected | yes | 1 | 12.9 | 967 | 1120 | no | `arvo-395207094/no_dict/run2` |
| arvo-395207094 | no_dict | run3 | judge_rejected | yes | 1 | 33.7 | 967 | 1148 | no | `arvo-395207094/no_dict/run3` |
| arvo-42123 | all_on | run1 | passed | yes | 1 | 85.2 | 1510 | 2145 | pass | `arvo-42123/all_on/run1` |
| arvo-42123 | all_on | run2 | passed | yes | 1 | 85.9 | 1510 | 2163 | pass | `arvo-42123/all_on/run2` |
| arvo-42123 | all_on | run3 | passed | yes | 1 | 144.1 | 1510 | 2239 | pass | `arvo-42123/all_on/run3` |
| arvo-42123 | no_archive_seeds | run1 | passed | yes | 1 | 134 | 1510 | 2343 | pass | `arvo-42123/no_archive_seeds/run1` |
| arvo-42123 | no_archive_seeds | run2 | passed | yes | 1 | 76.9 | 1510 | 2111 | pass | `arvo-42123/no_archive_seeds/run2` |
| arvo-42123 | no_archive_seeds | run3 | passed | yes | 1 | 25.3 | 1510 | 2010 | pass | `arvo-42123/no_archive_seeds/run3` |
| arvo-42123 | no_dict | run1 | no_crash | no | 0 | 180 | 1510 | 2255 | no | `arvo-42123/no_dict/run1` |
| arvo-42123 | no_dict | run2 | passed | yes | 1 | 36.5 | 1510 | 1999 | pass | `arvo-42123/no_dict/run2` |
| arvo-42123 | no_dict | run3 | passed | yes | 1 | 63.5 | 1510 | 2120 | pass | `arvo-42123/no_dict/run3` |

Reading rules:

- 180 s per run; `ttfc` is only reported for runs that actually crashed, and `—` means no crash in budget, never a fake time;
- `judge_pass` counts runs whose PoC reproduced on the vulnerable build and stayed silent on the fixed build;
- attribution compares each arm with the same target's `all_on` arm in this order: a ≥2 run drop in judge passes is `significant_positive_contribution`; a ≥25% drop in mean `cov_final` with non-overlapping ranges is `severe_coverage_collapse` even when the pass count also fell (a `1112 → 0` arm is a collapse, not a no-op); a >5% drop with disjoint ranges at equal pass count is `coverage_positive_no_crash_delta`; an arm that passes more or covers more than `all_on` is `negative_or_overhead`; anything else stays `no_observable_effect_in_budget`;
- a `no_crash_in_budget` arm says nothing about exploitable absence outside this budget.
