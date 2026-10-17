# P2-1: Agent-Evolution Comparison Benchmark

A small, comparable evaluation set for the V0.2 evolution guide (P0/P1
conclusions).  It quantifies two variables with a **2x2** design on the same
samples, same prompt skeleton, same model per profile.

## Design

| variable | levels | mechanism under test |
|---|---|---|
| A — reasoning budget | `thinking off` vs `thinking on` (graded knob, P0-1) | whether deep reasoning improves detection vs. cost |
| B — candidate CWE hints | no hints vs trigger-injected CWE quick reference (P1-2) | whether JIT knowledge injection helps semantic review |

Pipeline per sample: deterministic rule auditor (static baseline)
→ advisory LLM pass (the variable under test) → merged detections.

## Samples

15 self-written C/C++ micro-samples in `samples/`, each with a single
intended CWE (plus one clean baseline for the false-positive metric):

- 11 **rule-direct** samples (CWE-125, 787, 416, 476, 119, 89, 190, 120, 78,
  415, 369) that the conservative rule auditor recovers directly.
- 3 **semantic** samples (`semantic_obfuscated_copy.c`, `semantic_null_through_call.c`,
  `semantic_split_command.c`) reached through indirection / call boundaries
  (function-pointer copy, NULL through a call, `popen`) that the rule
  baseline intentionally misses.  They give the reasoning knob (variable A) a
  measurable margin instead of a ceiling effect.
- 1 clean baseline for the false-positive metric.

Ground truth lives in `manifest.json` (id, function, sink, description).  The
samples are course-lab benchmarks for static analysis only; they are never
executed.  Comments are stripped before rule auditing so self-referencing
rule keywords in comments cannot be mistaken for real call sites.

## Metrics

`metrics.py` computes per-run confusion (TP/FP/FN at sample granularity),
precision, recall, F1, plus wall-clock time and estimated prompt tokens
(controlled cost proxy).

## Run

```bash
python benchmarks/agent_evolution/runner.py --profile mock --max-concurrency 4   # offline framework validation
python benchmarks/agent_evolution/runner.py --profile stub --max-concurrency 4   # deterministic simulated model, 2x2 differences visible
python benchmarks/agent_evolution/runner.py --profile real  --max-concurrency 4  # real model (needs .env LLM config)
python benchmarks/agent_evolution/runner.py --profile real --model deepseek-reasoner --auditor ast --evidence lines  # upgraded stack
```

Options:

- `--model NAME` — override the provider model (e.g. `deepseek-reasoner`)
  without touching `.env`.
- `--auditor {regex,ast,both}` — static engine: `regex` (legacy
  `BuiltinRuleAuditor`, the documented baseline), `ast` (function-level
  tree-sitter engine in `ast_auditor.py`, recovers the 3 semantic samples on
  its own: function-pointer alias → CWE-120, NULL across a call → CWE-476,
  `popen` → CWE-78), `both` (union).
- `--evidence {none,lines}` — U2 evidence-guided advisory: inject the
  static engine's source windows (call-boundary / data-flow clues) into the
  advisory prompt, turning the review from a whole-file guess into a focused
  check.  Default `none` keeps legacy runs identical.

Sample execution is a **bounded fan-out** (P1-3): `FanoutManager.run_bounded`
caps concurrency via `--max-concurrency` (default 4, `max_depth=1`,
`max_items=len(samples)`).

Outputs land in `output/`: `results.json` (full detections per run, fanout
settings, per-run metrics) and `comparison.md` (the four-group comparison
table).  `output/dynamic_evidence.{json,md}` are produced by the dynamic
verification harness below.

## Dynamic verification (U4)

`dynamic_check.py` compiles every sample with the local clang, runs it under
a table-driven trigger input that reaches the intended sink, and records the
OS-level crash signal as dynamic evidence — hard proof for NULL-deref
(0xC0000005), double-free (0xC0000374), integer divide-by-zero (0xC0000094)
and stack-overflow (0xC0000005) classes.  Self-written course-lab benchmarks
only; no public targets, no payload generation beyond a trigger input
(AGENTS.md §10/§11).  Honest limits: this llvm-mingw build ships no ASan
runtime, so plain stack overflows that do not fault are reported as PASS with
the static engine carrying the conclusion.

## Reading the results

- **mock profile**: validates the framework and metric pipeline; the mock
  advisory deterministically "confirms" the baseline when a knowledge block
  is injected, so the table shape is demonstrative, not a model verdict.
- **stub profile**: a deterministic simulated model.  `thinking=on` recovers
  the 3 semantic samples the rule baseline misses (11/14 → 14/14 recall),
  which is *simulated* behavior that demonstrates the shape of the P0-1
  knob's recall gain; hints only changes estimated token cost.  Useful for
  CI assertions and for validating that the 2x2 design actually separates
  the two variables.
- **real profile**: replace `--profile` with real-model runs; detections
  become model-dependent.  Keep the same model and prompt skeleton across
  the four runs so the two variables stay the only differences.  Measured on
  DeepSeek: `deepseek-v4-flash` and `deepseek-reasoner` both stay at 11/14
  with the regex baseline (reasoning knob no gain at this model tier — honest
  negative result); the upgraded stack (`--auditor ast --evidence lines`)
  reaches 14/14 offline (mock) because the AST engine supplies the correct
  candidate and the evidence windows focus the advisory pass.

## Controls and red lines

- Same samples, same prompt skeleton, same model per profile.
- Detections never mutate project state; the runner only reads sample files.
- Advisory output is auxiliary evidence; no verdict authority is claimed.
