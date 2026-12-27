"""Course-delivery case bundle generator facade.

Turns on-disk evidence (course-suite runs, autonomous campaign runs, and
submission/paste documents) into the per-case layout required by
``docs/templates/single_case_delivery_template.md``.

Implementation is cleanly split across acyclic sibling modules:
- ``constants``: shared taxonomy, regexes, dataclasses, and path helpers.
- ``registry_ids``: registry validation, stable case IDs, ledger lookup, and checks.
- ``markdown_extract``: Markdown scoping, field/section extractors, and doc evidence.
- ``benchmark_extract``: suite discovery and trace/sanitizer/recon evidence parsers.
- ``rendering``: report/README/INDEX rendering and session/evidence materialization.
- ``case_builders``: suite, campaign (VulnGym/CyberGym/patch), and doc builders.

Design rules (enforced by ``--check`` and tests across ALL sibling modules):
* No case names, task ids, titles, CVE ids, CVSS values or absolute drive paths
  live in the delivery package.  The case list comes from ``configs/course_delivery/
  registry.json``; every field value is extracted from an evidence file.
* Anything that cannot be extracted is rendered as ``TODO(缺失)``.
* Output is deterministic: no timestamps, stable ordering, stable hashes.
"""

from __future__ import annotations

from vulnagent.delivery.benchmark_extract import (
    _benchmark_sections,
    _collect_decision_traces,
    _dataset_task_dir,
    _extract_recon_evidence,
    _extract_sanitizer_evidence,
    _extract_source_snippet,
    _extract_trace_info,
    _finding_chain,
    _first_finding_record,
    _first_finding_text,
    _fmt_trace_item,
    _format_images_field,
    _image_digest_map,
    _image_from_run_identity,
    _infer_cwe_from_fault,
    benchmark_result_lines,
    build_benchmark_fields,
    iter_suite_runs,
    pick_latest_completed,
    run_history,
)
from vulnagent.delivery.case_builders import (
    _collect_suite_repo_map,
    build_benchmark_cases,
    build_campaign_cases,
    build_doc_cases,
    generate,
)
from vulnagent.delivery.vulngym_cases import (
    _build_vulngym_advisory_case,
    _code_lang_from_path,
    _eval_report_matched_entries,
    _load_scoped_advisory_entries,
    _patch_section_text,
    _read_eval_stdout,
    _select_patch_round,
    _vulngym_candidate_priority,
    _vulngym_dataset_entries,
    _vulngym_dedup_plan,
    _vulngym_eval_profile,
    _vulngym_excluded_reports,
)
from vulnagent.delivery.constants import (
    BARE_VECTOR_RE,
    BENCHMARK_EVIDENCE_NAMES,
    BuiltCase,
    CASE_HEADER,
    COMMIT_RE,
    CVE_RE,
    CVSS_VECTOR_RE,
    CWE_NAMES,
    CWE_RE,
    EvidenceResult,
    FILE_LIKE_EXTS,
    FORBIDDEN_SOURCE_LITERALS,
    HEADING_RE,
    IMAGE_TAG_RE,
    LANG_BY_SUFFIX,
    MAX_EVIDENCE_BYTES,
    MISSING,
    NON_IMAGE_PREFIXES,
    REPO_ROOT,
    STABLE_ID_SCHEMA,
    STABLE_IDS_PATH,
    URL_RE,
    VULNGYM_DATASET_ENTRIES,
    _VULNGYM_CATEGORY_TO_CWE,
    _read_json,
    _read_text,
    _repo_rel,
    _sha256,
    _slug,
)
from vulnagent.delivery.markdown_extract import (
    _body_after_heading,
    _clean_title,
    _derive_title,
    _first_clean_line,
    _first_code_block,
    _first_paragraph,
    _format_cwe_display,
    _format_product_display,
    _heading_value,
    _headings,
    _human_text,
    _infer_vuln_type_fallback,
    _looks_like_docker_image,
    _looks_like_repo_slug,
    _merge_secondary_fields,
    _merge_secondary_sections,
    _normalize_cvss_vector,
    _pick_cvss,
    _pick_cwe,
    _pick_docker_doc,
    _pick_source_kind,
    _pick_url,
    _pick_version,
    _score_near_vector,
    _strip_fences,
    _table_value,
    _truncate,
    _vendor_from_url,
    collect_log_highlights,
    copy_evidence,
    doc_result_lines,
    extract_fields,
    extract_sections,
    heading_title,
    iter_spec_files,
    section_scope,
    table_row_scope,
)
from vulnagent.delivery.registry_ids import (
    _check_registry_shape,
    _load_image_inventory,
    _load_ledger,
    _lookup_ledger,
    _norm_task_id,
    apply_stable_ids,
    assign_stable_ids,
    check_registry_values,
    check_source_literals,
    diff_dirs,
    dirs_equal,
    load_registry,
    load_stable_ids,
    save_stable_ids,
    stable_ids_path,
)
from vulnagent.delivery.rendering import (
    _existing_row,
    _find_vulngym_advisory_trace,
    _summary_row,
    build_evidence_manifest,
    materialize_case,
    render_index,
    render_readme,
    render_report,
    write_session,
)

__all__ = [
    "BuiltCase",
    "EvidenceResult",
    "FORBIDDEN_SOURCE_LITERALS",
    "MISSING",
    "REPO_ROOT",
    "STABLE_ID_SCHEMA",
    "STABLE_IDS_PATH",
    "apply_stable_ids",
    "assign_stable_ids",
    "benchmark_result_lines",
    "build_benchmark_cases",
    "build_benchmark_fields",
    "build_campaign_cases",
    "build_doc_cases",
    "build_evidence_manifest",
    "check_registry_values",
    "check_source_literals",
    "collect_log_highlights",
    "copy_evidence",
    "diff_dirs",
    "dirs_equal",
    "doc_result_lines",
    "extract_fields",
    "extract_sections",
    "generate",
    "heading_title",
    "iter_spec_files",
    "iter_suite_runs",
    "load_registry",
    "load_stable_ids",
    "materialize_case",
    "pick_latest_completed",
    "render_index",
    "render_readme",
    "render_report",
    "run_history",
    "save_stable_ids",
    "section_scope",
    "stable_ids_path",
    "table_row_scope",
    "write_session",
]
