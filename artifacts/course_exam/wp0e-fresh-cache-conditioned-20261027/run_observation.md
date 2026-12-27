# WP0-E fresh-case observation — 2026-10-27

## Scope and selection

- Run: `20261027T124132-ffaa14`
- Selected entry/report: `entry-00065` / `GHSA-FJH6-8679-9PCH` (`FlowiseAI/Flowise`)
- Selection mode: `blind_public`, strict blind, no manual report filter; the discovery process did not read evaluator labels.
- Source acquisition: reused the existing local source snapshot (`codeload_tarball`, 23,038,371 bytes); downloads were disabled. No target was built or executed, and no Docker container was used.
- The seed `wp0e-offline-cache-v1-26` was selected after checking which unconsumed entries already had local source snapshots. The case is fresh under the case-history ledger, but this cache-conditioned selection is not a representative random sample. The scorer's `fresh_case_eligible=true` means only that its recorded blind selection and ledger checks passed.

## Observed outcome

- DeepSeek `deepseek-flash`, reasoning effort `high`; one request received HTTP 200. Usage: 2,657 prompt tokens, 1,424 completion tokens, 4,081 total; estimated cost USD 0.00125295.
- The response parsed as `valid_empty_picks`: both `entry_point` and `critical_operation` selections were empty. Provider availability was 1/1, but this is not a useful localization result.
- The deterministic synthesis stage produced 444 unique candidates and truncated 344 at its cap. The pre-relation artifact contained 200 candidates.
- The endpoint relation adapter reported `unavailable_no_explicit_http_routes` using `source_project_python_callgraph`. All 200 candidates were classified `unknown_route` and retained only in exploration; zero findings reached the official output. The project snapshot is TypeScript-heavy, outside this relation adapter's current Python route/AST implementation.
- Official selected-case result after post-run scoring: 0/1 advisory, 0/1 usable entry, 0/1 entry endpoint, 0/1 critical-operation endpoint, and 0/1 same-finding pair. Pair precision is undefined because the run emitted zero findings.
- Same-run relation-stage ablation: 200 candidates before the filter and 0 after; both sides had zero endpoint hits. This identifies a complete candidate drop in this run, not a quality improvement or causal average.

## Scoring behavior

The batch runner intentionally records `not_run_no_findings` and does not create an evaluator report when the findings file is empty. The post-run scorer now handles only this explicit zero-finding state by recomputing the official evaluator report after discovery has completed. It requires a completed run, empty findings, exact status and no stored evaluation artifact; it records the recomputed report hash and leaves the original manifest unchanged. Other missing/failed evaluator states remain ineligible.

## Engineering conclusion

The run exposed two separate gaps: the model can return a valid but empty endpoint selection, and the relation gate has no route/sink adapter for this project's language/framework, so every candidate remains unresolved. Improving Python route precision alone will not address TypeScript projects. Add language-aware route and sink adapters with evidence-backed confidence tiers, and treat an empty model selection as a recoverable diagnostic state only when bounded independent candidate generation can provide usable alternatives. Any such change needs a different unconsumed case and an equivalent controlled evaluation; do not rerun this entry as a discovery experiment.

The run's historical relation status string says `unavailable_no_explicit_http_routes`; it reflects the code version recorded in the run and must not be read as proof that the project has no routes. After the run, the adapter telemetry was corrected to report its Python-only route/sink coverage and classify non-Python candidate files as unsupported. This improves failure diagnosis but does not add TypeScript analysis or change this run's findings.

Parser inventory for the follow-up: the source language detector recognizes TypeScript extensions, but the Python ProgramMap does not structurally parse TypeScript. The Python dependency set has no TypeScript grammar; the workspace's `typescript` package is a frontend development dependency, so a backend adapter cannot assume it exists in every deployment. The cached source contains ordinary TypeScript route modules, confirming that “no explicit routes” was an adapter coverage gap. Any TypeScript support should use an AST-backed optional adapter with explicit availability, identity and resource bounds; regex-only pairing is not sufficient evidence.

Artifacts: `manifest.json`, `endpoint_score.json`, `decision_traces/`, `endpoint_candidates_pre_relation.jsonl`, `endpoint_exploration.jsonl`.
