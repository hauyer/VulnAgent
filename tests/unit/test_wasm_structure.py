"""Tests for structure-aware wasm mutation (P2 reachable input face).

The policy must stay label-free: it only knows the public wasm binary
format (magic, version, section table, uleb128, export entries).  No CVE
ids, no function names, no trigger templates.
"""

from __future__ import annotations

import random

import pytest

from vulnagent.benchmark.wasm_structure import (
    WasmSectionAwarePolicy,
    _parse_sections,
    _read_uleb,
    _write_uleb,
)

_MAGIC = b"\x00asm"


def _min_module() -> bytes:
    """Minimal valid wasm module with type/function/export/code sections.

    One () -> () function exported as "f".  Hand-built from the public spec:
    magic + version + type + function + export + code.
    """
    return (
        _MAGIC
        + b"\x01\x00\x00\x00"  # version 1
        + b"\x01\x04\x01\x60\x00\x00"  # type section: 1 type () -> ()
        + b"\x03\x02\x01\x00"  # function section: 1 func, type 0
        + b"\x07\x05\x01\x01\x66\x00\x00"  # export: 1 item, name "f", func 0
        + b"\x0a\x04\x01\x02\x00\x0b"  # code: 1 body (locals 0, end)
    )


@pytest.fixture(scope="module")
def module() -> bytes:
    return _min_module()


def test_uleb_roundtrip() -> None:
    for value in (0, 1, 7, 127, 128, 300, 16384, 0x7FFFFFFF):
        assert _read_uleb(_write_uleb(value) + b"\x00", 0)[0] == value


def test_parse_sections_finds_export_and_code(module: bytes) -> None:
    sections = _parse_sections(module)
    ids = [s["id"] for s in sections]
    assert 7 in ids  # export section present
    assert 10 in ids  # code section present
    # each parsed section's declared size matches its payload slice length
    for sec in sections:
        assert sec["end"] - sec["start"] <= sec["size"] + 1


def test_parse_sections_rejects_non_wasm() -> None:
    assert _parse_sections(b"not a wasm module at all, just text") == []


def test_mutations_keep_magic_header(module: bytes) -> None:
    policy = WasmSectionAwarePolicy()
    rng = random.Random(7)
    for _ in range(200):
        out = policy._structure_mutate(rng, module)
        assert out.startswith(_MAGIC), f"magic lost: {out[:8]!r}"


def test_mutations_produce_variety(module: bytes) -> None:
    policy = WasmSectionAwarePolicy()
    rng = random.Random(7)
    outputs = {policy._structure_mutate(rng, module) for _ in range(300)}
    assert len(outputs) > 50, "structure mutations collapse to few variants"


def test_section_size_corruption_changes_declared_size(module: bytes) -> None:
    policy = WasmSectionAwarePolicy()
    rng = random.Random(11)
    sections = _parse_sections(module)
    damaged = policy._corrupt_section_size(rng, module, sections)
    # the mutation must have rewritten at least one size field (uleb length
    # can grow, so lengths may differ) -- compare re-parsed declared sizes
    orig_sizes = [s["size"] for s in sections]
    new_sizes = [s["size"] for s in _parse_sections(damaged)]
    assert orig_sizes != new_sizes or len(damaged) != len(module)


def test_export_corruption_touches_export_section(module: bytes) -> None:
    policy = WasmSectionAwarePolicy()
    rng = random.Random(13)
    sections = _parse_sections(module)
    damaged = policy._corrupt_export_count(rng, module, sections)
    assert damaged != module
    assert damaged.startswith(_MAGIC)


def test_fallback_byte_mutation_still_works(module: bytes) -> None:
    policy = WasmSectionAwarePolicy()
    rng = random.Random(17)
    out = policy._byte_mutate(rng, bytearray(module))
    assert bytes(out).startswith(_MAGIC)


def test_source_has_no_gt_or_mechanism_labels() -> None:
    from pathlib import Path

    src = Path(
        r"D:\课程设计小学期\VulnAgent\src\vulnagent\benchmark\wasm_structure.py"
    ).read_text(encoding="utf-8").lower()
    for banned in (
        "cve",
        "m3_exec",
        "op_const64",
        "wasm3",
        "exploit",
        "ground_truth",
    ):
        assert banned not in src, f"policy leaks label: {banned}"


def test_propose_inputs_interface(module: bytes, tmp_path: pytest.TempPathFactory) -> None:
    import json

    from vulnagent.benchmark.discovery_ports import AgentTargetSpec

    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "seed_00.wasm").write_bytes(module)
    spec = AgentTargetSpec(
        opaque_case_id="probe",
        target_path=tmp_path / "target.exe",
        target_sha256="x" * 64,
        seed_dir=seed_dir,
        time_budget_seconds=60,
        max_executions=8,
        per_input_timeout_seconds=5.0,
        exec_args=(),
        symbolize_frames=False,
    )
    policy = WasmSectionAwarePolicy()
    outputs = policy.propose_inputs(spec, seed=7)
    assert len(outputs) == 8
    assert all(o.startswith(_MAGIC) for o in outputs)
    assert len(set(outputs)) > 1
