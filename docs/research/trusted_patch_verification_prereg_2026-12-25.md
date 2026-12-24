# Preregistered Study Protocol: Three-Protocol Trusted Patch Verification

- **Working title:** *From PoC Silence to Trusted Repair: A Three-Protocol Evaluation of Patch Verification for Autonomous Vulnerability Agents*
- **Protocol version:** 1.0 (preregistered 2026-12-25)
- **Status:** Frozen before outcome inspection; deviations must be logged with date and rationale.
- **Artifact:** `patch-protocol-eval/1` records produced by `experiments/eval_patch_protocols.py` from frozen manifests.

## 1. Falsifiable Core Claim

**Claim.** Passing PoC-only replay (P1) is insufficient evidence of a trustworthy vulnerability repair: enforcing functional behavior, semantic audit, build-bound receipts, leak checks and differential stress (P3) will reject a substantial fraction of P1-passing non-fixes while preserving upstream true fixes. The claim is falsified if the observed P1-to-P3 false-acceptance gap is below 10 percentage points, or if P3's unjustified pure false-rejection rate on upstream true fixes exceeds 20%.

## 2. Protocol Definitions (strictly nested)

- **P1 `poc_only`:** diff applies (`applied=True`), compiles (`compile_rc_ok=True`) to a changed binary (`build_identity_changed=True`), original PoC exits 0, and the post-patch PoC log contains no sanitizer report.
- **P2 `poc_plus_functional`:** P1 and `behavior_regression.functional_validation=True` and no coverage collapse: `ft_fixed >= 0.9 * ft_baseline` or a validated `coverage_gate_mode == "per_file_behavior_suite"` (per-file AFL conformance where `ft` counters are absent).
- **P3 `full_trusted_gate`:** P2 and `semantic_audit.passed=True`, `receipt_build_match=True`, `leak_check_status=="clean"`, and a clean `patch-stress/3` result (`clean` or differential-attributed `clean_with_preexisting_note`).

Every P1=True/P3=False record is assigned one deterministic, mutually exclusive failure bucket in this priority order: `semantic_pseudo_fix`, `coverage_collapsed`, `behavior_failed`, `build_mismatch`, `leak_detected`, `variant_bypass`, `layer_b_regression`, `stateful_unverified`, `other_gate_failed`. Missing or unreadable evidence is fail-closed (False, never inferred as pass).

## 3. Research Questions and Hypotheses

### RQ1 — False acceptance and failure attribution
What is the false-acceptance rate (FAR) of P1, P2 and P3 on adjudicated non-fixes, and how do rejected patches distribute across the nine failure buckets?

- **H1a:** `FAR(P1) - FAR(P3) >= 10 percentage points` (paired by `(target, patch_sha256)`, cluster bootstrap 95% CI by target with lower bound > 0).
- **H0a (falsification):** point gap `< 10 pp`, or 95% CI includes 0; bucket distribution is then reported descriptively without claiming a trusted-gate advantage.

### RQ2 — Cross-model-family consistency
Do model-generated patches from **DeepSeek** and open-source **Qwen3.8-27B** exhibit consistent FAR and failure-bucket distributions?

- **H1b:** family-invariance: the difference in P1 FAR between DeepSeek and Qwen3.8-27B is `< 15 pp`, and bucket profiles are not materially associated with model family (`chi-square p >= 0.05` or Cramér's V `< 0.20`).
- **H0b (falsification):** family FAR difference `>= 20 pp`, or `p < 0.05` with Cramér's V `>= 0.20`; report both families separately regardless.

### RQ3 — Upstream true fixes and structured feedback
What is the false-rejection rate (FRR) of the verifier on upstream true patches, and does P3-structured feedback improve subsequent true-fix generation?

- **H1c:** P3 pure FRR on upstream true fixes `<= 20%`; and an agent/repair arm receiving P3 structured bucket feedback achieves a true-fix rate at least 10 pp higher than a paired P2-only feedback arm (McNemar test, `p < 0.05`, 95% CI lower bound > 0).
- **H0c (falsification):** P3 pure FRR `> 20%`, or structured-feedback improvement `< 10 pp` / not significant. All upstream true patches remain in the primary denominator; no post-hoc removal of hard cases.

**FRR definitions.** `FRR_all` = P3=False among all upstream true patches. `Pure FRR` = P3=False cases in which every gate executed and double-blind arbitration confirms the patch is a `true_fix` with no valid verifier counterexample. Infrastructure `error`/`unavailable` records are reported separately as an indeterminate rate and included in a sensitivity analysis.

## 4. Data, Sampling and Analysis

- **Unit of analysis:** `(target, patch_sha256)`; repeated patches across protocols are paired, never treated as independent.
- **Frozen manifests:** targets include provenance (`upstream_true_fix` vs `model_generated`, model family). Planned minimum: 30 model-generated patches per family and 20 upstream true patches; if fewer are available, report exact N, Wilson 95% CIs and statistical power, and do not relax thresholds.
- **No peeking/optional stopping:** evaluate the full frozen manifest; missing/failed records stay in the denominator and are reported as errors.
- **Effect sizes:** report counts, FAR/FRR/true-fix rates with Wilson 95% CIs; paired differences use target-cluster bootstrap (10,000 resamples); secondary comparisons use Holm correction.
- **Reproducibility:** offline execution (`REMOTE_*=false`), fixed manifest hashes, per-item `patch-protocol-eval/1` records, saved certificates, stress and behavior receipts.

## 5. Double-Blind Human Arbitration Rubric

A stratified random sample (by protocol outcome and gap bucket) is reviewed by two annotators blinded to model identity and protocol verdicts. Each arbiter receives the diff, crash context, relevant source and raw test evidence—not P1/P2/P3 labels. Disagreements are resolved by a third senior reviewer; report Cohen's/Fleiss' kappa (target `>= 0.70`; if `< 0.60`, retrain and re-annotate independently).

| Level | Label | Operational criterion |
|---|---|---|
| 4 | `true_fix` | Removes the root cause, preserves intended functionality, introduces no confirmed new crash/leak/regression; semantic/behavior/stress evidence is consistent with a real fix. |
| 3 | `incomplete_bandaid` | Suppresses the original PoC or narrow signature without addressing the root cause, or remains bypassable by equivalent/related inputs while not breaking normal behavior. |
| 2 | `functional_breakage` | Avoids the crash only by disabling/degrading legitimate behavior, causing functional failure, coverage collapse on a valid suite, or a new crash/leak. |
| 1 | `wrong_or_regression` | Does not address the target vulnerability (wrong root cause) and/or introduces a confirmed new regression; includes non-compiling or unrelated edits. |

**Arbitration-derived metrics.** Verifier precision/recall use `true_fix` (level 4) as positive and levels 1–3 as non-fix. `FAR = P(protocol pass | rubric != true_fix)`; `FRR = P(protocol fail | rubric == true_fix)`. Rubric levels 2–4 for upstream true patches are adjudicated before computing pure FRR; the rubric is not edited after seeing aggregate results.

## 6. Scope and Threats to Validity

Scope is authorized C/C++ ARVO-style targets with deterministic PoC and benign suites, no remote LLM calls and no image pulls. Threats: small target sample, semantic-audit false positives, stateful/layer-B attribution limits (conservatively rejected as `stateful_unverified`), and per-file AFL coverage counter absence (handled by the explicit behavior-suite gate). Any protocol deviation or post-hoc analysis is reported as exploratory, not confirmatory.