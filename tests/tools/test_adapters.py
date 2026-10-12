"""Adapter tests driven by fake runners (no real binaries required)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnagent.tools.base import ToolRequest
from vulnagent.tools.codeql_adapter import CodeQLAdapter
from vulnagent.tools.coverage_adapter import CoverageAdapter
from vulnagent.tools.fuzz_adapter import FuzzAdapter
from vulnagent.tools.ghidra_adapter import GhidraAdapter
from vulnagent.tools.introspector_adapter import IntrospectorAdapter
from vulnagent.tools.symbol_adapter import SymbolAdapter
from vulnagent.tools.triage_adapter import TriageAdapter
from vulnagent.tools.runners import bytes_outcome

from .helpers import fake_runner


# ---------------------------------------------------------------- CodeQL
def test_codeql_create_database_command() -> None:
    calls: list[list[str]] = []
    adapter = CodeQLAdapter(runner=fake_runner(returncode=0, record=calls))
    import asyncio

    outcome = asyncio.run(
        adapter.run(
            ToolRequest(
                action="create_database",
                params={"database": "/workspace/db", "language": "c", "source": "/workspace/target"},
                timeout_s=600,
            )
        )
    )
    assert outcome.status == "ok"
    argv = calls[0]
    assert argv[:3] == ["codeql", "database", "create"]
    assert "--language=c" in argv


def test_codeql_parse_sarif(tmp_path: Path) -> None:
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"rules": [{"id": "cpp/path-injection", "shortDescription": {"text": "Path injection"}}]}},
                "results": [
                    {
                        "ruleId": "cpp/path-injection",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/parser.c"},
                                    "region": {"startLine": 88},
                                }
                            }
                        ],
                        "message": {"text": "flow from getenv to fopen"},
                    }
                ],
            }
        ]
    }
    result = CodeQLAdapter().parse(json.dumps(sarif).encode())
    assert result.status == "ok"
    assert result.fields["findings"] == 1
    assert result.fields["top_rules"] == ["cpp/path-injection"]


# ---------------------------------------------------------------- Ghidra
def test_ghidra_parse_export() -> None:
    export = {
        "functions": [{"name": "parse_xml"}, {"name": "free_doc"}],
        "calls": [{"caller": "parse_xml", "callee": "memcpy"}],
        "strings": [{"address": "0x1000", "value": "Usage: "}],
    }
    result = GhidraAdapter().parse(json.dumps(export).encode())
    assert result.status == "ok"
    assert result.fields["functions"] == 2
    assert "parse_xml" in result.fields["sample_functions"]


# ---------------------------------------------------------------- Fuzz
def test_fuzz_build_harness_command() -> None:
    calls: list[list[str]] = []
    adapter = FuzzAdapter(runner=fake_runner(returncode=0, record=calls))
    import asyncio

    outcome = asyncio.run(
        adapter.run(
            ToolRequest(
                action="build_harness",
                params={
                    "sources": ["/workspace/harness/fuzz_xml.cpp"],
                    "include_dirs": ["/workspace/target/src"],
                    "output": "/workspace/build/fuzz_xml",
                    "sanitizers": ["address", "undefined"],
                },
                timeout_s=300,
            )
        )
    )
    assert outcome.status == "ok"
    argv = calls[0]
    assert argv[0] == "clang++-18"
    assert "-fsanitize=address,undefined" in argv
    assert "-fsanitize=fuzzer" in argv
    assert "/workspace/harness/fuzz_xml.cpp" in argv


def test_fuzz_run_parses_crash() -> None:
    libfuzzer_out = """INFO: Running with entropic power schedule
#1000 pulse  cov: 45 corp: 3/180b
==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000f0
    #0 0x5555 in parse_text src/xml.cpp:120
    #1 0x7777 in XMLDocument::Parse src/xml.cpp:88
Test unit written to ./crashes/crash-abc123
"""
    adapter = FuzzAdapter(runner=fake_runner(stdout=libfuzzer_out, returncode=1))
    import asyncio

    outcome = asyncio.run(
        adapter.run(
            ToolRequest(
                action="run",
                params={"binary": "/workspace/build/fuzz_xml", "corpus": "/workspace/corpus"},
                timeout_s=1200,
            )
        )
    )
    assert outcome.status == "ok"
    assert "CRASH heap-buffer-overflow" in outcome.summary
    assert outcome.fields["runs"] == 1000
    assert outcome.fields["coverage"] == 45
    assert outcome.fields["sanitizer_kind"] == "heap-buffer-overflow"
    assert outcome.artifacts[0]["evidence_hint"] == "fuzz_input"
    assert "crash-abc123" in outcome.artifacts[0]["path"]


def test_fuzz_fixed_compare_clean() -> None:
    plain_out = "#10 DONE  cov: 40 corp: 2/100b\n"
    adapter = FuzzAdapter(runner=fake_runner(stdout=plain_out, returncode=0))
    import asyncio

    outcome = asyncio.run(
        adapter.run(
            ToolRequest(
                action="fixed_compare",
                params={"binary": "/workspace/build/fuzz_xml_fixed", "input": "/workspace/artifacts/crashes/crash-abc123"},
                timeout_s=300,
            )
        )
    )
    assert outcome.status == "ok"
    assert "clean" in outcome.summary
    assert outcome.fields["fixed_outcome"] == "clean"


# ---------------------------------------------------------------- Coverage
def test_coverage_parse_summary() -> None:
    export = {
        "data": [
            {
                "totals": {
                    "functions": {"count": 200, "covered": 150, "percent": 75.0}
                }
            }
        ]
    }
    result = CoverageAdapter().parse(json.dumps(export).encode())
    assert result.status == "ok"
    assert result.fields["covered_functions"] == 150
    assert result.fields["percent"] == 75.0


# ---------------------------------------------------------------- Introspector
def test_introspector_gap_detection() -> None:
    doc = {
        "Fuzzers": [
            {
                "functions": [
                    {"functionName": "parse_text", "reachable": True, "runtime_coverage": False},
                    {"functionName": "parse_comment", "reachable": True, "runtime_coverage": True},
                    {"functionName": "free_doc", "reachable": False, "runtime_coverage": False},
                ]
            }
        ]
    }
    result = IntrospectorAdapter().parse(json.dumps(doc).encode())
    assert result.status == "ok"
    assert result.fields["gap_functions"] == ["parse_text"]
    assert result.fields["gap_count"] == 1


# ---------------------------------------------------------------- Triage
def test_triage_asan_classification() -> None:
    report = """==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020000000f0
    #0 0x5555 in use_after_free src/list.c:42
    #1 0x7777 in process src/main.c:88
"""
    adapter = TriageAdapter()
    import asyncio

    outcome = asyncio.run(
        adapter.run(
            ToolRequest(
                action="classify",
                params={"report": _write_tmp(report)},
                timeout_s=30,
            )
        )
    )
    assert outcome.fields["sanitizer_kind"] == "heap-use-after-free"
    assert outcome.fields["top_frame"] == "use_after_free"
    assert len(outcome.fields["stack_hash"]) == 16


def _write_tmp(text: str) -> str:
    path = Path(__import__("tempfile").mkdtemp()) / "report.txt"
    path.write_text(text, encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------- Symbol
def test_symbol_get_function(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "xml.cpp").write_text(
        "int parse_text(const char* data, size_t len) {\n  return (int)len;\n}\n",
        encoding="utf-8",
    )
    adapter = SymbolAdapter(workspace_root=str(tmp_path))
    import asyncio

    outcome = asyncio.run(
        adapter.run(
            ToolRequest(
                action="get_function",
                params={"symbol": "parse_text"},
                timeout_s=30,
            )
        )
    )
    assert outcome.status == "ok"
    assert outcome.fields["matches"][0]["file"].endswith("src/xml.cpp:1")
    assert "int parse_text" in outcome.fields["matches"][0]["code"]


def test_symbol_search(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "main.c").write_text("char* p = getenv(\"PATH\");\n", encoding="utf-8")
    adapter = SymbolAdapter(workspace_root=str(target))
    import asyncio

    outcome = asyncio.run(
        adapter.run(ToolRequest(action="search", params={"pattern": "getenv"}, timeout_s=30))
    )
    assert outcome.status == "ok"
    assert len(outcome.fields["hits"]) == 1
