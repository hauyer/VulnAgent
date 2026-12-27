"""Tests and 36-mutant benchmark for 6-category semantic behavior oracles.

Tests BOTH:
  1. Direct semantic oracle evaluation (unit layer); AND
  2. Full formal production receipt pipeline:
     ``BehaviorProducer`` (T0 commitment -> T1 build binding -> T2/T3
     per-sample + suite-level cross-sample semantic evaluation) ->
     ``ReadOnlyBehaviorReceipts`` (T4 on-disk artifact SHA-256 re-verification)
     -> ``evaluate_unified_patch_acceptance`` / ``evaluate_protocols`` /
     ``project_certificates``.

Covers all 6 software categories x 6 faulty-patch mutant classes (36 mutants)
+ 6 valid reference patches (42 cases) + 6 cross-sample adversarial cases
(hardcoded constant across distinct XML inputs, partial pass, duplicate input
identity, insufficient distinct observations, cross-sample relation violation,
and legitimate constant output with ``require_distinct_outputs=False``).
"""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from vulnagent.report.patch_certificates import project_certificates
from vulnagent.utils.patch_acceptance import (
    VALIDATION_TIER_EXIT_CODE_ONLY,
    VALIDATION_TIER_SEMANTIC,
    evaluate_unified_patch_acceptance,
)
from vulnagent.verification.arvo_behavior_baseline import ArvoSuite, SuiteSample
from vulnagent.verification.behavior_oracle import (
    OracleStatus,
    RunObservation,
    classify_oracle_suite_tier,
    evaluate_oracle_suite,
)
from vulnagent.verification.behavior_producer import BehaviorProducer, BehaviorRunResult
from vulnagent.verification.behavior_receipts import (
    BehaviorReceiptUnavailable,
    ReadOnlyBehaviorReceipts,
)
from vulnagent.verification.behavior_regression import (
    BehaviorRegressionSpec,
    LegalSampleSpec,
)
from vulnagent.verification.patch_protocol_evaluator import evaluate_protocols
from vulnagent.verification.semantic_behavior_oracles import snapshot_workspace

MUTANT_CLASSES = (
    "empty_output_rc0",
    "hardcoded_constant_rc0",
    "truncated_output_rc0",
    "dropped_functionality_rc0",
    "valid_input_falsely_rejected",
    "undeclared_file_side_effect",
)


def _make_png(width: int, height: int, payload_tag: bytes = b"A") -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + b"\x00\x00\x00\x00"
    idat_body = payload_tag * max(8, width * height)
    idat = struct.pack(">I", len(idat_body)) + b"IDAT" + idat_body + b"\x00\x00\x00\x00"
    iend = b"\x00\x00\x00\x00IEND\xaeB`\x82"
    return sig + ihdr + idat + iend


def _make_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_pdf(title: str, pages: int = 2) -> bytes:
    body_pages = "\n".join(
        f"{i + 1} 0 obj << /Type /Page /Contents ({title} p{i + 1}) >> endobj"
        for i in range(pages)
    )
    return (
        f"%PDF-1.7\n0 0 obj << /Type /Pages /Count {pages} >> endobj\n"
        f"{body_pages}\n%%EOF\n"
    ).encode("utf-8")


def _clean_workspace() -> dict[str, str]:
    return {"config.ini": "1" * 64, "input.dat": "2" * 64}


def _polluted_workspace(allowed: dict[str, str] | None = None) -> dict[str, str]:
    after = dict(_clean_workspace())
    if allowed:
        after.update(allowed)
    after["unexpected_leak.tmp"] = "9" * 64
    return after


def build_six_category_scenarios() -> list[dict[str, Any]]:
    """Build 6 software-category suites, each with valid + 6 mutant patch runs."""
    png_a = _make_png(16, 12, b"X")
    png_b = _make_png(16, 12, b"Y")
    png_small = _make_png(4, 4, b"Z")

    zip_a = _make_zip({"manifest.txt": b"alpha-v1", "data/item.bin": b"1111"})
    zip_b = _make_zip({"manifest.txt": b"alpha-v1", "data/item.bin": b"2222"})
    zip_dropped = _make_zip({"manifest.txt": b"alpha-v1"})
    manifest_sha = hashlib.sha256(b"alpha-v1").hexdigest()

    pdf_a = _make_pdf("Invoice-A", pages=2)
    pdf_b = _make_pdf("Invoice-B", pages=2)
    pdf_dropped = _make_pdf("Invoice-A", pages=1)

    ws0 = _clean_workspace()

    def _obs(
        label: str,
        input_id: str,
        *,
        rc: int = 0,
        stdout: str = "",
        stderr: str = "",
        produced: dict[str, bytes] | None = None,
        ws_after: dict[str, str] | None = None,
    ) -> RunObservation:
        return RunObservation(
            label=label,
            executed=True,
            timed_out=False,
            return_code=rc,
            stdout=stdout,
            stderr=stderr,
            input_id=input_id,
            produced_bytes=produced or {},
            workspace_before=ws0,
            workspace_after=ws_after if ws_after is not None else dict(ws0),
        )

    return [
        # 1. Image Processing
        {
            "category": "image_processing",
            "oracle": {
                "oracle_type": "image_output",
                "output_path": "out.png",
                "image_format": "png",
                "min_bytes": 40,
                "expected_width": 16,
                "expected_height": 12,
                "require_distinct_outputs": True,
            },
            "valid": [
                _obs("img-a", "in-a", produced={"out.png": png_a}, ws_after={**ws0, "out.png": hashlib.sha256(png_a).hexdigest()}),
                _obs("img-b", "in-b", produced={"out.png": png_b}, ws_after={**ws0, "out.png": hashlib.sha256(png_b).hexdigest()}),
            ],
            "mutants": {
                "empty_output_rc0": [
                    _obs("img-a", "in-a", produced={"out.png": b""}),
                    _obs("img-b", "in-b", produced={"out.png": b""}),
                ],
                "hardcoded_constant_rc0": [
                    _obs("img-a", "in-a", produced={"out.png": png_a}, ws_after={**ws0, "out.png": hashlib.sha256(png_a).hexdigest()}),
                    _obs("img-b", "in-b", produced={"out.png": png_a}, ws_after={**ws0, "out.png": hashlib.sha256(png_a).hexdigest()}),
                ],
                "truncated_output_rc0": [
                    _obs("img-a", "in-a", produced={"out.png": png_a[:-16]}),
                    _obs("img-b", "in-b", produced={"out.png": png_b[:-16]}),
                ],
                "dropped_functionality_rc0": [
                    _obs("img-a", "in-a", produced={"out.png": png_small}),
                    _obs("img-b", "in-b", produced={"out.png": png_b}),
                ],
                "valid_input_falsely_rejected": [
                    _obs("img-a", "in-a", rc=1, produced={"out.png": png_a}),
                    _obs("img-b", "in-b", rc=0, produced={"out.png": png_b}),
                ],
                "undeclared_file_side_effect": [
                    _obs("img-a", "in-a", produced={"out.png": png_a}, ws_after=_polluted_workspace({"out.png": hashlib.sha256(png_a).hexdigest()})),
                    _obs("img-b", "in-b", produced={"out.png": png_b}, ws_after={**ws0, "out.png": hashlib.sha256(png_b).hexdigest()}),
                ],
            },
        },
        # 2. Structured Parsing (XML)
        {
            "category": "structured_xml_parsing",
            "oracle": {
                "oracle_type": "xml_output",
                "expected_root_tag": "document",
                "required_paths": ["header/version", "body/item"],
                "expected_text": {"header/version": "2.0"},
                "min_elements": 4,
                "require_distinct_outputs": True,
            },
            "valid": [
                _obs("xml-a", "in-a", stdout="<document><header><version>2.0</version></header><body><item>A</item></body></document>"),
                _obs("xml-b", "in-b", stdout="<document><header><version>2.0</version></header><body><item>B</item></body></document>"),
            ],
            "mutants": {
                "empty_output_rc0": [
                    _obs("xml-a", "in-a", stdout=""),
                    _obs("xml-b", "in-b", stdout=""),
                ],
                "hardcoded_constant_rc0": [
                    _obs("xml-a", "in-a", stdout="<document><header><version>2.0</version></header><body><item>CONST</item></body></document>"),
                    _obs("xml-b", "in-b", stdout="<document><header><version>2.0</version></header><body><item>CONST</item></body></document>"),
                ],
                "truncated_output_rc0": [
                    _obs("xml-a", "in-a", stdout="<document><header><version>2.0</version></header><body><item>A"),
                    _obs("xml-b", "in-b", stdout="<document><header><version>2.0</version></header><body><item>B</item></body></document>"),
                ],
                "dropped_functionality_rc0": [
                    _obs("xml-a", "in-a", stdout="<document><header><version>2.0</version></header><body/></document>"),
                    _obs("xml-b", "in-b", stdout="<document><header><version>2.0</version></header><body><item>B</item></body></document>"),
                ],
                "valid_input_falsely_rejected": [
                    _obs("xml-a", "in-a", rc=2, stdout="<document><header><version>2.0</version></header><body><item>A</item></body></document>"),
                    _obs("xml-b", "in-b", rc=0, stdout="<document><header><version>2.0</version></header><body><item>B</item></body></document>"),
                ],
                "undeclared_file_side_effect": [
                    _obs("xml-a", "in-a", stdout="<document><header><version>2.0</version></header><body><item>A</item></body></document>", ws_after=_polluted_workspace()),
                    _obs("xml-b", "in-b", stdout="<document><header><version>2.0</version></header><body><item>B</item></body></document>"),
                ],
            },
        },
        # 3. Archive / Compression
        {
            "category": "archive_compression",
            "oracle": {
                "oracle_type": "archive_output",
                "output_path": "bundle.zip",
                "archive_format": "zip",
                "required_members": ["manifest.txt", "data/item.bin"],
                "expected_member_sha256": {"manifest.txt": manifest_sha},
                "min_entries": 2,
                "forbid_path_traversal": True,
                "require_distinct_outputs": True,
            },
            "valid": [
                _obs("zip-a", "in-a", produced={"bundle.zip": zip_a}, ws_after={**ws0, "bundle.zip": hashlib.sha256(zip_a).hexdigest()}),
                _obs("zip-b", "in-b", produced={"bundle.zip": zip_b}, ws_after={**ws0, "bundle.zip": hashlib.sha256(zip_b).hexdigest()}),
            ],
            "mutants": {
                "empty_output_rc0": [
                    _obs("zip-a", "in-a", produced={"bundle.zip": b""}),
                    _obs("zip-b", "in-b", produced={"bundle.zip": b""}),
                ],
                "hardcoded_constant_rc0": [
                    _obs("zip-a", "in-a", produced={"bundle.zip": zip_a}, ws_after={**ws0, "bundle.zip": hashlib.sha256(zip_a).hexdigest()}),
                    _obs("zip-b", "in-b", produced={"bundle.zip": zip_a}, ws_after={**ws0, "bundle.zip": hashlib.sha256(zip_a).hexdigest()}),
                ],
                "truncated_output_rc0": [
                    _obs("zip-a", "in-a", produced={"bundle.zip": zip_a[: len(zip_a) // 2]}),
                    _obs("zip-b", "in-b", produced={"bundle.zip": zip_b}),
                ],
                "dropped_functionality_rc0": [
                    _obs("zip-a", "in-a", produced={"bundle.zip": zip_dropped}),
                    _obs("zip-b", "in-b", produced={"bundle.zip": zip_b}),
                ],
                "valid_input_falsely_rejected": [
                    _obs("zip-a", "in-a", rc=1, produced={"bundle.zip": zip_a}),
                    _obs("zip-b", "in-b", rc=0, produced={"bundle.zip": zip_b}),
                ],
                "undeclared_file_side_effect": [
                    _obs("zip-a", "in-a", produced={"bundle.zip": zip_a}, ws_after=_polluted_workspace({"bundle.zip": hashlib.sha256(zip_a).hexdigest()})),
                    _obs("zip-b", "in-b", produced={"bundle.zip": zip_b}, ws_after={**ws0, "bundle.zip": hashlib.sha256(zip_b).hexdigest()}),
                ],
            },
        },
        # 4. Document Processing (PDF)
        {
            "category": "document_processing",
            "oracle": {
                "oracle_type": "document_output",
                "document_format": "pdf",
                "output_path": "report.pdf",
                "min_bytes": 64,
                "min_pages": 2,
                "required_markers": ["Invoice-"],
                "forbidden_markers": ["ERROR_STUB"],
                "require_distinct_outputs": True,
            },
            "valid": [
                _obs("pdf-a", "in-a", produced={"report.pdf": pdf_a}, ws_after={**ws0, "report.pdf": hashlib.sha256(pdf_a).hexdigest()}),
                _obs("pdf-b", "in-b", produced={"report.pdf": pdf_b}, ws_after={**ws0, "report.pdf": hashlib.sha256(pdf_b).hexdigest()}),
            ],
            "mutants": {
                "empty_output_rc0": [
                    _obs("pdf-a", "in-a", produced={"report.pdf": b""}),
                    _obs("pdf-b", "in-b", produced={"report.pdf": b""}),
                ],
                "hardcoded_constant_rc0": [
                    _obs("pdf-a", "in-a", produced={"report.pdf": pdf_a}, ws_after={**ws0, "report.pdf": hashlib.sha256(pdf_a).hexdigest()}),
                    _obs("pdf-b", "in-b", produced={"report.pdf": pdf_a}, ws_after={**ws0, "report.pdf": hashlib.sha256(pdf_a).hexdigest()}),
                ],
                "truncated_output_rc0": [
                    _obs("pdf-a", "in-a", produced={"report.pdf": pdf_a[:-10]}),
                    _obs("pdf-b", "in-b", produced={"report.pdf": pdf_b}),
                ],
                "dropped_functionality_rc0": [
                    _obs("pdf-a", "in-a", produced={"report.pdf": pdf_dropped}),
                    _obs("pdf-b", "in-b", produced={"report.pdf": pdf_b}),
                ],
                "valid_input_falsely_rejected": [
                    _obs("pdf-a", "in-a", rc=1, produced={"report.pdf": pdf_a}),
                    _obs("pdf-b", "in-b", rc=0, produced={"report.pdf": pdf_b}),
                ],
                "undeclared_file_side_effect": [
                    _obs("pdf-a", "in-a", produced={"report.pdf": pdf_a}, ws_after=_polluted_workspace({"report.pdf": hashlib.sha256(pdf_a).hexdigest()})),
                    _obs("pdf-b", "in-b", produced={"report.pdf": pdf_b}, ws_after={**ws0, "report.pdf": hashlib.sha256(pdf_b).hexdigest()}),
                ],
            },
        },
        # 5. Data Conversion (CSV Transform)
        {
            "category": "data_conversion",
            "oracle": {
                "oracle_type": "data_transform",
                "output_format": "csv",
                "required_columns": ["id", "amount", "currency"],
                "min_rows": 2,
                "expected_by_input": {
                    "in-a": {"required_substrings": ["100,USD"]},
                    "in-b": {"required_substrings": ["250,EUR"]},
                },
                "require_distinct_outputs": True,
            },
            "valid": [
                _obs("csv-a", "in-a", stdout="id,amount,currency\n1,100,USD\n2,200,USD\n"),
                _obs("csv-b", "in-b", stdout="id,amount,currency\n1,250,EUR\n2,300,EUR\n"),
            ],
            "mutants": {
                "empty_output_rc0": [
                    _obs("csv-a", "in-a", stdout=""),
                    _obs("csv-b", "in-b", stdout=""),
                ],
                "hardcoded_constant_rc0": [
                    _obs("csv-a", "in-a", stdout="id,amount,currency\n1,100,USD\n2,200,USD\n"),
                    _obs("csv-b", "in-b", stdout="id,amount,currency\n1,100,USD\n2,200,USD\n"),
                ],
                "truncated_output_rc0": [
                    _obs("csv-a", "in-a", stdout="id,amount,currency\n1,100\n2,200,USD\n"),
                    _obs("csv-b", "in-b", stdout="id,amount,currency\n1,250,EUR\n2,300,EUR\n"),
                ],
                "dropped_functionality_rc0": [
                    _obs("csv-a", "in-a", stdout="id,amount\n1,100\n2,200\n"),
                    _obs("csv-b", "in-b", stdout="id,amount,currency\n1,250,EUR\n2,300,EUR\n"),
                ],
                "valid_input_falsely_rejected": [
                    _obs("csv-a", "in-a", rc=3, stdout="id,amount,currency\n1,100,USD\n2,200,USD\n"),
                    _obs("csv-b", "in-b", rc=0, stdout="id,amount,currency\n1,250,EUR\n2,300,EUR\n"),
                ],
                "undeclared_file_side_effect": [
                    _obs("csv-a", "in-a", stdout="id,amount,currency\n1,100,USD\n2,200,USD\n", ws_after=_polluted_workspace()),
                    _obs("csv-b", "in-b", stdout="id,amount,currency\n1,250,EUR\n2,300,EUR\n"),
                ],
            },
        },
        # 6. CLI Program with Declared Side-Effects
        {
            "category": "cli_with_side_effects",
            "oracle": {
                "oracle_type": "cli_side_effect",
                "allowed_codes": [0],
                "required_stdout_substrings": ["STATUS=OK"],
                "min_stdout_bytes": 12,
                "declared_created_files": ["result.txt"],
                "expected_file_substrings": {"result.txt": ["PROCESSED:"]},
                "forbid_undeclared_writes": True,
                "require_distinct_outputs": True,
            },
            "valid": [
                _obs(
                    "cli-a", "in-a", stdout="STATUS=OK item=alpha\n",
                    produced={"result.txt": b"PROCESSED:alpha\n"},
                    ws_after={**ws0, "result.txt": "a" * 64},
                ),
                _obs(
                    "cli-b", "in-b", stdout="STATUS=OK item=beta\n",
                    produced={"result.txt": b"PROCESSED:beta\n"},
                    ws_after={**ws0, "result.txt": "b" * 64},
                ),
            ],
            "mutants": {
                "empty_output_rc0": [
                    _obs("cli-a", "in-a", stdout="", produced={}, ws_after=dict(ws0)),
                    _obs("cli-b", "in-b", stdout="", produced={}, ws_after=dict(ws0)),
                ],
                "hardcoded_constant_rc0": [
                    _obs("cli-a", "in-a", stdout="STATUS=OK item=fixed\n", produced={"result.txt": b"PROCESSED:fixed\n"}, ws_after={**ws0, "result.txt": "c" * 64}),
                    _obs("cli-b", "in-b", stdout="STATUS=OK item=fixed\n", produced={"result.txt": b"PROCESSED:fixed\n"}, ws_after={**ws0, "result.txt": "c" * 64}),
                ],
                "truncated_output_rc0": [
                    _obs("cli-a", "in-a", stdout="STAT", produced={"result.txt": b"PRO"}, ws_after={**ws0, "result.txt": "d" * 64}),
                    _obs("cli-b", "in-b", stdout="STATUS=OK item=beta\n", produced={"result.txt": b"PROCESSED:beta\n"}, ws_after={**ws0, "result.txt": "b" * 64}),
                ],
                "dropped_functionality_rc0": [
                    _obs("cli-a", "in-a", stdout="STATUS=OK item=alpha\n", produced={}, ws_after=dict(ws0)),
                    _obs("cli-b", "in-b", stdout="STATUS=OK item=beta\n", produced={"result.txt": b"PROCESSED:beta\n"}, ws_after={**ws0, "result.txt": "b" * 64}),
                ],
                "valid_input_falsely_rejected": [
                    _obs("cli-a", "in-a", rc=1, stdout="STATUS=OK item=alpha\n", produced={"result.txt": b"PROCESSED:alpha\n"}, ws_after={**ws0, "result.txt": "a" * 64}),
                    _obs("cli-b", "in-b", rc=0, stdout="STATUS=OK item=beta\n", produced={"result.txt": b"PROCESSED:beta\n"}, ws_after={**ws0, "result.txt": "b" * 64}),
                ],
                "undeclared_file_side_effect": [
                    _obs("cli-a", "in-a", stdout="STATUS=OK item=alpha\n", produced={"result.txt": b"PROCESSED:alpha\n"}, ws_after=_polluted_workspace({"result.txt": "a" * 64})),
                    _obs("cli-b", "in-b", stdout="STATUS=OK item=beta\n", produced={"result.txt": b"PROCESSED:beta\n"}, ws_after={**ws0, "result.txt": "b" * 64}),
                ],
            },
        },
    ]


def run_via_formal_producer_pipeline(
    tmp_dir: Path,
    *,
    oracle_spec: dict[str, Any],
    observations: list[RunObservation],
    duplicate_inputs: bool = False,
    suite_relations: tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    """Execute the FULL T0->T4 BehaviorProducer + ReadOnlyBehaviorReceipts + unified gate."""
    inputs_dir = tmp_dir / "inputs"
    inputs_dir.mkdir(parents=True, exist_ok=True)
    receipts_root = tmp_dir / "receipts"

    samples: list[LegalSampleSpec] = []
    obs_by_path: dict[Path, RunObservation] = {}
    for idx, obs in enumerate(observations):
        raw = b"duplicate-input-payload" if duplicate_inputs else f"input-{idx}-{obs.input_id}".encode("utf-8")
        path = inputs_dir / f"sample_{idx}.dat"
        path.write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()
        samples.append(LegalSampleSpec(
            path=str(path),
            sha256=sha,
            expected_behavior="semantic_functional_behavior",
            oracle=dict(oracle_spec),
            required=True,
        ))
        obs_by_path[path.resolve()] = obs

    spec = BehaviorRegressionSpec(samples=tuple(samples), suite_relations=suite_relations)

    def _runner(sample_path: Path, _timeout: float) -> BehaviorRunResult:
        obs = obs_by_path[sample_path.resolve()]
        return BehaviorRunResult(
            executed=obs.executed,
            timed_out=obs.timed_out,
            return_code=obs.return_code,
            stdout=(obs.stdout or "").encode("utf-8"),
            stderr=(obs.stderr or "").encode("utf-8"),
            produced_files=dict(obs.produced_bytes),
            input_id=obs.input_id,
            workspace_before=dict(obs.workspace_before),
            workspace_after=dict(obs.workspace_after),
        )

    producer = BehaviorProducer(
        receipts_root,
        producer_id="semantic-formal-producer",
        runner_fn=_runner,
    )
    patched_sha = "c" * 64
    commit = producer.register_suite_commitment(
        task_id="task-sem",
        candidate_id="cand-sem",
        spec=spec,
        requirement_version="sem/1",
        registration_event_id="evt-sem-1",
    )
    binding = producer.bind_patched_build(
        commit,
        patch_sha256="a" * 64,
        baseline_build_sha256="b" * 64,
        patched_build_sha256=patched_sha,
        build_config_sha256="d" * 64,
        build_run_id="build-run-1",
    )
    bundle = producer.run_and_publish_observations(
        receipts_root,
        commitment=commit,
        binding=binding,
        spec=spec,
        observation_run_id="obs-run-1",
    )

    reader = ReadOnlyBehaviorReceipts(
        receipts_root, policy_producer_ids=("semantic-formal-producer",),
    )
    summary = reader.probe_summary("cand-sem", patched_sha, task_id="task-sem")
    t4_verified = False
    t4_error = ""
    try:
        loaded = reader.load_verified("cand-sem", patched_sha, task_id="task-sem")
        t4_verified = bool(loaded is not None)
    except BehaviorReceiptUnavailable as exc:
        t4_error = f"{exc.reason}:{exc.detail}"

    receipt_dict = bundle.receipt.as_dict()
    receipt_dict["acceptance"] = summary
    receipt_dict["functional_validation"] = bool(summary.get("accepted") is True)

    cert = {
        "schema": "patch-certificate/1",
        "candidate_id": "cand-sem",
        "simulated": False,
        "applied": True,
        "verified": bool(summary.get("accepted") is True),
        "fix_validated": bool(summary.get("accepted") is True),
        "compile_rc_ok": True,
        "baseline_confirmed": True,
        "poc_exit_code_before": 1,
        "poc_exit_code_after": 0,
        "regression_exit_code": 0,
        "new_crashes_on_fixed": False,
        "replay_clean": True,
        "patch_sha256": "a" * 64,
        "poc_sha256": "e" * 64,
        "vuln_build_sha256": "b" * 64,
        "patched_build_sha256": patched_sha,
        "build_identity_changed": True,
        "ft_baseline": 100,
        "ft_fixed": 100,
        "leak_check_status": "clean",
        "semantic_audit": {"passed": True, "flags": []},
        "regression_gates": {
            "pov_no_longer_triggers": True,
            "no_new_crash": True,
            "coverage_not_collapsed": True,
        },
        "behavior_regression": receipt_dict,
        "stress": {
            "schema": "patch-stress/3",
            "status": "clean",
            "variants_total": 8,
            "variants_crashed": 0,
            "bypassed_variants": [],
            "layer_b": {"crashed": False},
            "differential": {},
            "identity_binding": {
                "schema": "stress-identity-binding/1",
                "task_id": "task-sem",
                "candidate_id": "cand-sem",
                "verification_run_id": "stress-run-1",
                "patch_sha256": "a" * 64,
                "patched_build_sha256": patched_sha,
                "suite_identity_sha256": "1" * 64,
                "observation_manifest_sha256": "2" * 64,
                "producer_id": "patch-stress-tester/3",
            },
        },
        "certificate_path": "artifacts/test/patch_certificate.json",
        "evidence_id": "ev-sem",
        "reasons": [],
    }
    unified = evaluate_unified_patch_acceptance(cert)
    protocols = evaluate_protocols(cert)
    projected = project_certificates([cert], source="formal_producer_pipeline")
    report_strict = projected["strict_verified_count"] == 1

    return {
        "all_required_passed": receipt_dict["all_required_passed"],
        "any_required_failed": receipt_dict["any_required_failed"],
        "validation_tier": receipt_dict.get("validation_tier"),
        "suite_semantic_checks": receipt_dict.get("suite_semantic_checks"),
        "t4_verified": t4_verified,
        "t4_error": t4_error,
        "summary_accepted": summary.get("accepted") is True,
        "strict_verified_unified": unified.strict_verified,
        "strict_verified_protocol": protocols["P3_full_trusted_gate"],
        "strict_verified_report": report_strict,
    }


def test_six_category_direct_and_formal_producer_pipeline_36_mutants(
    tmp_path: Path,
) -> None:
    scenarios = build_six_category_scenarios()
    assert len(scenarios) == 6

    exit_only_spec = [{"oracle_type": "exit_code", "allowed_codes": [0]}]
    direct_valid_pass = 0
    formal_valid_pass = 0
    direct_mutant_caught = 0
    formal_mutant_caught = 0
    exit_only_caught = 0
    clean_exit_exit_only_caught = 0

    for sc in scenarios:
        cat = sc["category"]
        spec = [sc["oracle"]]
        assert classify_oracle_suite_tier(spec) == VALIDATION_TIER_SEMANTIC

        # Valid patch: both direct oracle AND full T0-T4 BehaviorProducer pipeline PASS
        verdict_valid = evaluate_oracle_suite(spec, observations=sc["valid"])
        assert verdict_valid.status == OracleStatus.PASS, f"{cat} direct valid failed"
        direct_valid_pass += 1

        formal_valid = run_via_formal_producer_pipeline(
            tmp_path / cat / "valid",
            oracle_spec=sc["oracle"],
            observations=sc["valid"],
        )
        assert formal_valid["all_required_passed"] is True, f"{cat}: {formal_valid}"
        assert formal_valid["t4_verified"] is True, f"{cat}: {formal_valid}"
        assert formal_valid["validation_tier"] == VALIDATION_TIER_SEMANTIC
        assert formal_valid["strict_verified_unified"] is True
        assert formal_valid["strict_verified_protocol"] is True
        assert formal_valid["strict_verified_report"] is True
        formal_valid_pass += 1

        # All 6 mutants: BOTH direct oracle AND full T0-T4 BehaviorProducer pipeline REJECT
        for m_name in MUTANT_CLASSES:
            obs = sc["mutants"][m_name]
            sem_verdict = evaluate_oracle_suite(spec, observations=obs)
            ex_verdict = evaluate_oracle_suite(exit_only_spec, observations=obs)
            assert sem_verdict.status == OracleStatus.FAIL, f"{cat}/{m_name} direct escaped"
            direct_mutant_caught += 1

            formal_m = run_via_formal_producer_pipeline(
                tmp_path / cat / m_name,
                oracle_spec=sc["oracle"],
                observations=obs,
            )
            assert formal_m["all_required_passed"] is False, (
                f"{cat}/{m_name} escaped formal BehaviorProducer: {formal_m}"
            )
            assert formal_m["t4_verified"] is False, f"{cat}/{m_name} passed T4: {formal_m}"
            assert formal_m["strict_verified_unified"] is False
            assert formal_m["strict_verified_protocol"] is False
            assert formal_m["strict_verified_report"] is False
            formal_mutant_caught += 1

            if ex_verdict.status == OracleStatus.FAIL:
                exit_only_caught += 1
                if m_name != "valid_input_falsely_rejected":
                    clean_exit_exit_only_caught += 1

    assert direct_valid_pass == 6
    assert formal_valid_pass == 6
    assert direct_mutant_caught == 36
    assert formal_mutant_caught == 36
    assert exit_only_caught == 6
    assert clean_exit_exit_only_caught == 0


def test_formal_producer_catches_all_cross_sample_adversarial_cases(
    tmp_path: Path,
) -> None:
    """Explicitly cover every P0-1 cross-sample acceptance requirement."""
    xml_oracle = {
        "oracle_type": "xml_output",
        "expected_root_tag": "document",
        "required_paths": ["header/version", "body/item"],
        "expected_text": {"header/version": "2.0"},
        "min_elements": 4,
        "require_distinct_outputs": True,
    }
    const_xml = "<document><header><version>2.0</version></header><body><item>SAME</item></body></document>"
    xml_a = "<document><header><version>2.0</version></header><body><item>A</item></body></document>"
    xml_b = "<document><header><version>2.0</version></header><body><item>B-LONGER-TEXT</item></body></document>"

    # 1. Exact reviewer counterexample: 2 distinct XML inputs returning identical XML
    const_res = run_via_formal_producer_pipeline(
        tmp_path / "const_xml",
        oracle_spec=xml_oracle,
        observations=[
            RunObservation("s0", True, False, 0, stdout=const_xml, input_id="in-0"),
            RunObservation("s1", True, False, 0, stdout=const_xml, input_id="in-1"),
        ],
    )
    assert const_res["all_required_passed"] is False
    assert const_res["any_required_failed"] is True
    assert const_res["t4_verified"] is False
    assert const_res["strict_verified_unified"] is False
    assert const_res["suite_semantic_checks"]["status"] == "fail"

    # 2. Partial pass (only 1 of 2 inputs returns valid result)
    partial_res = run_via_formal_producer_pipeline(
        tmp_path / "partial_pass",
        oracle_spec=xml_oracle,
        observations=[
            RunObservation("s0", True, False, 0, stdout=xml_a, input_id="in-0"),
            RunObservation("s1", True, False, 0, stdout="<document><header><version>2.0</version></header><body/></document>", input_id="in-1"),
        ],
    )
    assert partial_res["all_required_passed"] is False
    assert partial_res["t4_verified"] is False
    assert partial_res["strict_verified_unified"] is False

    # 3. Duplicate sample input identity (same input bytes for both samples)
    dup_res = run_via_formal_producer_pipeline(
        tmp_path / "duplicate_inputs",
        oracle_spec=xml_oracle,
        observations=[
            RunObservation("s0", True, False, 0, stdout=xml_a, input_id="in-0"),
            RunObservation("s1", True, False, 0, stdout=xml_b, input_id="in-1"),
        ],
        duplicate_inputs=True,
    )
    assert dup_res["all_required_passed"] is False
    assert dup_res["t4_verified"] is False
    assert dup_res["strict_verified_unified"] is False
    assert any("duplicate_sample_identity" in v for v in dup_res["suite_semantic_checks"]["violations"])

    # 4. Insufficient completed required observations (sample 1 times out)
    insuff_res = run_via_formal_producer_pipeline(
        tmp_path / "insufficient_obs",
        oracle_spec=xml_oracle,
        observations=[
            RunObservation("s0", True, False, 0, stdout=xml_a, input_id="in-0"),
            RunObservation("s1", True, True, None, stdout="", input_id="in-1"),
        ],
    )
    assert insuff_res["all_required_passed"] is False
    assert insuff_res["t4_verified"] is False
    assert insuff_res["strict_verified_unified"] is False

    # 5. Cross-sample relation failure (output_size_monotonic violated)
    rel_res = run_via_formal_producer_pipeline(
        tmp_path / "relation_fail",
        oracle_spec=xml_oracle,
        observations=[
            RunObservation("s0", True, False, 0, stdout=xml_b, input_id="in-0"),
            RunObservation("s1", True, False, 0, stdout=xml_a, input_id="in-1"),
        ],
        suite_relations=({"relation": "output_size_monotonic", "indices": [0, 1]},),
    )
    assert rel_res["all_required_passed"] is False
    assert rel_res["t4_verified"] is False
    assert rel_res["strict_verified_unified"] is False

    # 6. Legitimate constant output (require_distinct_outputs=False) -> NO false rejection!
    allowed_const_oracle = {**xml_oracle, "require_distinct_outputs": False}
    legit_const = run_via_formal_producer_pipeline(
        tmp_path / "legit_const",
        oracle_spec=allowed_const_oracle,
        observations=[
            RunObservation("s0", True, False, 0, stdout=const_xml, input_id="in-0"),
            RunObservation("s1", True, False, 0, stdout=const_xml, input_id="in-1"),
        ],
    )
    assert legit_const["all_required_passed"] is True
    assert legit_const["t4_verified"] is True
    assert legit_const["strict_verified_unified"] is True
    assert legit_const["strict_verified_report"] is True


def test_semantic_oracles_fail_closed_on_incomplete_observations() -> None:
    scenarios = build_six_category_scenarios()
    for sc in scenarios:
        incomplete = RunObservation(
            label="timed-out", executed=True, timed_out=True, return_code=None,
        )
        verdict = evaluate_oracle_suite([sc["oracle"]], observations=[incomplete])
        assert verdict.status == OracleStatus.UNKNOWN, sc["category"]


def test_arvo_suite_and_producer_separate_exit_code_from_semantic(tmp_path: Path) -> None:
    s1 = tmp_path / "sample1.xml"
    s1.write_text("<in>1</in>", encoding="utf-8")
    sha1 = hashlib.sha256(s1.read_bytes()).hexdigest()

    exit_suite = ArvoSuite(
        root=tmp_path,
        samples=(SuiteSample(name="sample1.xml", path=s1, sha256=sha1),),
        ft_baseline=100,
        cov_baseline=10,
        init_line="INITED",
        measurement_log="",
        image="demo:vul",
        fuzzer="fuzz_xml",
    )
    assert exit_suite.validation_tier == VALIDATION_TIER_EXIT_CODE_ONLY
    assert exit_suite.as_dict()["validation_tier"] == VALIDATION_TIER_EXIT_CODE_ONLY

    sem_suite = ArvoSuite(
        root=tmp_path,
        samples=(SuiteSample(name="sample1.xml", path=s1, sha256=sha1),),
        ft_baseline=100,
        cov_baseline=10,
        init_line="INITED",
        measurement_log="",
        image="demo:vul",
        fuzzer="fuzz_xml",
        oracle_factory=lambda _s: {
            "oracle_type": "xml_output",
            "expected_root_tag": "document",
            "required_paths": ["body"],
            "require_distinct_outputs": False,
        },
    )
    assert sem_suite.validation_tier == VALIDATION_TIER_SEMANTIC
    assert sem_suite.as_dict()["validation_tier"] == VALIDATION_TIER_SEMANTIC

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "keep.txt").write_text("keep", encoding="utf-8")
    before = snapshot_workspace(ws)

    def _runner(_path: Path, _timeout: float) -> BehaviorRunResult:
        return BehaviorRunResult(
            executed=True,
            timed_out=False,
            return_code=0,
            stdout=b"<document><body>ok</body></document>",
            input_id="s1",
            workspace_before=before,
            workspace_after=snapshot_workspace(ws),
        )

    receipts_root = tmp_path / "receipts"
    producer = BehaviorProducer(receipts_root, producer_id="semantic-prod", runner_fn=_runner)
    spec: BehaviorRegressionSpec = sem_suite.spec()
    commit = producer.register_suite_commitment(
        task_id="t1", candidate_id="c1", spec=spec,
        requirement_version="sem/1", registration_event_id="evt-1",
    )
    binding = producer.bind_patched_build(
        commit,
        patch_sha256="a" * 64,
        baseline_build_sha256="b" * 64,
        patched_build_sha256="c" * 64,
        build_config_sha256="d" * 64,
        build_run_id="build-1",
    )
    bundle = producer.run_and_publish_observations(
        receipts_root, commitment=commit, binding=binding,
        spec=spec, observation_run_id="obs-1",
    )
    receipt_dict = bundle.receipt.as_dict()
    assert receipt_dict["all_required_passed"] is True
    assert receipt_dict["validation_tier"] == VALIDATION_TIER_SEMANTIC
