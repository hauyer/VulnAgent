# WP0-E blind offline observation — 2026-10-28

## Scope and identity

- Run ID: `20261028T114602-738ddf`
- Selected public entry: `entry-00437`; selection mode was `blind_public`, `strict_blind=true`, with no manual report filter. The case-history ledger had no prior entry/report use for this selection.
- Source acquisition reused the local snapshot cache. Downloads were disabled. The target was not built or executed; Docker was not used.
- The seed was selected after checking which unconsumed entries had local source snapshots. The case is ledger-fresh and blind, but this cache-conditioned single sample is not representative of the dataset.
- Manifest SHA-256: `a24de57d78babbf448e150747c1c3e55237ed246e8e2be986ad06339d6697464`
- Post-run score SHA-256: `a7eda79720ff9ce6e401c9a7ff9e83f8a77d1a5e76f3649df59bc4c900e99bbe`

## Model channel result

DeepSeek `deepseek-flash` at reasoning effort `high` returned HTTP 200, but no final answer. Usage was 2,089 prompt tokens and 4,096 completion tokens (6,185 total), estimated USD 0.0055419. The adapter classified this as `reasoning_only_response`, recorded provider-response availability as 1/1 and final-content availability as 0/1, and did not pass the reasoning text to localization parsing or persist it. The fallback proceeded through deterministic synthesis and static augmentation.

## TypeScript relation result

The optional TypeScript AST adapter parsed 1,120 of 1,120 inventoried files with TypeScript 5.9.3 / Node v24.15.0, recognizing 285 route declarations and 653 category-matched sink calls. Parsing and source identity checks were complete. The 200 pre-relation candidates yielded 159 `typescript_route_not_resolved` and 41 `typescript_sink_not_ast_confirmed`; no candidate had a verified route-to-sink path, so no finding was emitted.

Synthesis reached its 200-candidate total cap: 361 candidates were truncated before the relation gate and the static-augmentation cap was reached. The official post-run scorer reported 0/1 entry recall, 0/1 sink recall, 0/1 joint endpoint hit and 0/1 same-finding pair recall. Pair precision is undefined because the run emitted zero findings. The same-run candidate comparison was 200 to 0, with no endpoint hits on either side; this is not a precision improvement.

## Engineering follow-up

After this run, bounded route-to-sink generation was added to the formal batch path. It recovers mislocalized TypeScript candidates only when none resolve, and can produce a small empty-pool fallback from Python AST or TypeScript/JavaScript AST when model plus static augmentation return no candidates. Both use bounded callgraph traversal and source-hash checks, exclude test/fixture paths, record distinct Evidence/origin labels, reserve a capped portion of the candidate budget, and include generated pairs in the pre-relation scoring artifact. They indicate static route-to-sink reachability, not taint flow or vulnerability confirmation. Synthetic acceptance covers both generation modes, Evidence flow and candidate-artifact accounting. This real run predates these changes and does not validate their benchmark quality; both still require different, unconsumed local cases. The course cache inventory currently contains no remaining unconsumed source-cache hit; no download was performed.
