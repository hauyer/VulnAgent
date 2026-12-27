"""Tests and 36-mutant benchmark for 6-category semantic behavior oracles.

Covers all 6 software categories x 6 faulty-patch mutant classes (36 mutants)
plus 6 valid reference patches (42 total cases) and verifies:
  * 100% valid reference patch acceptance (0% false rejection);
  * >= 95% (36/36 = 100%) faulty mutant rejection by semantic oracles vs
    exit-code-only baseline catching 0% of clean-exit faulty mutants;
  * strict separation of ``exit_code_only`` vs ``semantic`` validation tiers in
    ``ArvoSuite``, ``BehaviorProducer``, and ``evaluate_unified_patch_acceptance``.
"""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from vulnagent.utils.patch_acceptance import (
    VALIDATION_TIER_EXIT_CODE_ONLY,
    VALIDATION_TIER_SEMANTIC,
)
from vulnagent.verification.arvo_behavior_baseline import ArvoSuite, SuiteSample
from vulnagent.verification.behavior_oracle import (
    OracleStatus,
    RunObservation,
    classify_oracle_suite_tier,
    evaluate_oracle_suite,
)
from vulnagent.verification.behavior_producer import BehaviorProducer, BehaviorRunResult
from vulnagent.verification.behavior_regression import (
    BehaviorRegressionSpec,
    LegalSampleSpec,
)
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

    scenarios: list[dict[str, Any]] = [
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
                    _obs("img-a", "in-a", produced={"out.png": png_a}),
                    _obs("img-b", "in-b", produced={"out.png": png_a}),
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
                    _obs("zip-a", "in-a", produced={"bundle.zip": zip_a}),
                    _obs("zip-b", "in-b", produced={"bundle.zip": zip_a}),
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
                    _obs("pdf-a", "in-a", produced={"report.pdf": pdf_a}),
                    _obs("pdf-b", "in-b", produced={"report.pdf": pdf_a}),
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
    return scenarios


def test_six_category_valid_patches_all_pass_and_36_mutants_all_fail() -> None:
    scenarios = build_six_category_scenarios()
    assert len(scenarios) == 6

    exit_only_spec = [{"oracle_type": "exit_code", "allowed_codes": [0]}]
    valid_pass = 0
    mutant_detected_semantic = 0
    mutant_detected_exit_only = 0
    clean_exit_mutants = 0
    clean_exit_caught_exit_only = 0
    total_mutants = 0

    for sc in scenarios:
        cat = sc["category"]
        spec = [sc["oracle"]]
        assert classify_oracle_suite_tier(spec) == VALIDATION_TIER_SEMANTIC

        verdict_valid = evaluate_oracle_suite(spec, observations=sc["valid"])
        assert verdict_valid.status == OracleStatus.PASS, f"{cat} valid failed: {verdict_valid}"
        valid_pass += 1

        for m_name in MUTANT_CLASSES:
            total_mutants += 1
            obs = sc["mutants"][m_name]
            sem_verdict = evaluate_oracle_suite(spec, observations=obs)
            ex_verdict = evaluate_oracle_suite(exit_only_spec, observations=obs)
            assert sem_verdict.status == OracleStatus.FAIL, (
                f"{cat}/{m_name} escaped semantic oracle: {sem_verdict}"
            )
            mutant_detected_semantic += 1
            if ex_verdict.status == OracleStatus.FAIL:
                mutant_detected_exit_only += 1
            if m_name != "valid_input_falsely_rejected":
                clean_exit_mutants += 1
                if ex_verdict.status == OracleStatus.FAIL:
                    clean_exit_caught_exit_only += 1

    assert valid_pass == 6
    assert total_mutants == 36
    assert mutant_detected_semantic == 36
    assert clean_exit_mutants == 30
    assert clean_exit_caught_exit_only == 0
    assert mutant_detected_exit_only == 6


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

    # End-to-end BehaviorProducer execution with semantic oracle + workspace guard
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
