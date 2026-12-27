"""F03.1: dictionary tokens must come from real samples, with provenance."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from vulnagent.fuzz.dict_extract import (
    DICT_PROVENANCE_SCHEMA,
    DictExtractionError,
    CorpusSample,
    extract_dictionary,
    load_manifest_samples,
    write_dictionary,
)


def _sample(name: str, data: bytes) -> CorpusSample:
    return CorpusSample(path=name, sha256=hashlib.sha256(data).hexdigest(), data=data)


def _lines(dict_path: Path) -> list[str]:
    return [
        line
        for line in dict_path.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]


def _sample_map(samples) -> dict[str, CorpusSample]:
    return {sample.sha256: sample for sample in samples}


SAMPLE_A = _sample("units/a.bin", b"AAAAAA")
SAMPLE_B = _sample("units/b.bin", b"BBBB\x00CCCC")


def test_every_token_has_provenance(tmp_path):
    samples = (SAMPLE_A, SAMPLE_B)

    extraction = extract_dictionary(samples)

    assert extraction.accepted > 0
    assert extraction.dropped == 0
    by_sha = _sample_map(samples)
    for token in extraction.tokens:
        assert token.source_files
        assert token.offsets
        assert token.sample_sha256
        for sha in token.sample_sha256:
            assert sha in by_sha
            assert token.raw in by_sha[sha].data
        assert any(
            sample.data[offset: offset + len(token.raw)] == token.raw
            for sample in samples
            for offset in token.offsets
        )

    _, provenance_path = write_dictionary(extraction, tmp_path)
    document = json.loads(provenance_path.read_text(encoding="utf-8"))
    assert document["schema"] == DICT_PROVENANCE_SCHEMA
    assert len(document["entries"]) == extraction.accepted
    assert all(entry["source_files"] for entry in document["entries"])
    assert all(entry["offsets"] for entry in document["entries"])
    assert all(entry["sample_sha256"] for entry in document["entries"])


def test_token_without_offset_is_dropped(tmp_path):
    extraction = extract_dictionary(
        (SAMPLE_A,),
        extra_tokens=[
            {
                "token": "NOOFFSET",
                "source_files": [SAMPLE_A.path],
                "sample_sha256": [SAMPLE_A.sha256],
            }
        ],
    )

    assert extraction.drop_reasons.get("dropped_unprovenanced") == 1
    assert all("NOOFFSET" not in token.line for token in extraction.tokens)

    dict_path, _ = write_dictionary(extraction, tmp_path)
    assert "NOOFFSET" not in dict_path.read_text(encoding="utf-8")


def test_unprovenanced_token_is_dropped_and_counted(tmp_path):
    extraction = extract_dictionary((SAMPLE_A,), extra_tokens=[{"token": "ZZZZ"}])

    assert extraction.dropped == 1
    assert extraction.drop_reasons == {"dropped_unprovenanced": 1}
    assert extraction.accepted == extraction.total_tokens - 1

    dict_path, provenance_path = write_dictionary(extraction, tmp_path)
    assert "ZZZZ" not in dict_path.read_text(encoding="utf-8")
    document = json.loads(provenance_path.read_text(encoding="utf-8"))
    assert document["drop_reasons"] == {"dropped_unprovenanced": 1}
    assert all("ZZZZ" not in entry["token"] for entry in document["entries"])


def test_magic_prefix_uses_head_bytes_only():
    head = b"7z\xbc\xaf\x27\x1c"
    sample = _sample("units/7z.bin", head + b"\x00" + b"MIDDLE_RUN")

    extraction = extract_dictionary((sample,))

    token = next(token for token in extraction.tokens if token.line == r'"\x37\x7a\xbc\xaf\x27\x1c"')
    assert token.methods == ("magic_prefix",)
    assert token.offsets == (0,)


def test_ordering_by_sample_count_then_byte_order():
    first = _sample("units/1.bin", b"COMMON")
    second = _sample("units/2.bin", b"COMMON")
    third = _sample("units/3.bin", b"COMMON")
    rare = _sample("units/4.bin", b"RARE1")

    extraction = extract_dictionary((first, second, third, rare))

    assert extraction.tokens[0].raw == b"COMMON"
    assert len(extraction.tokens[0].source_files) == 3
    assert extraction.tokens[-1].raw == b"RARE1"


def test_token_limit_is_counted():
    sample = _sample("units/many.bin", b"AAAA\x00BBBB\x00CCCC\x00DDDD")

    extraction = extract_dictionary((sample,), max_tokens=1)

    assert extraction.accepted == 1
    assert extraction.drop_reasons.get("dropped_token_limit") == extraction.dropped


def test_dict_file_parses_as_libfuzzer_format(tmp_path):
    extraction = extract_dictionary((SAMPLE_A, SAMPLE_B))
    dict_path, _ = write_dictionary(extraction, tmp_path)

    lines = _lines(dict_path)

    assert lines
    for line in lines:
        assert re.fullmatch(r'"(?:[^"\\]|\\.)*"', line), line


def test_manifest_sample_sha_mismatch_rejected(tmp_path):
    manifest_dir = tmp_path / "corpus"
    (manifest_dir / "units").mkdir(parents=True)
    (manifest_dir / "units" / "x.bin").write_bytes(b"real")
    manifest = {
        "entries": [
            {
                "unit_path": "units/x.bin",
                "sha256": "0" * 64,
            }
        ]
    }
    manifest_path = manifest_dir / "corpus_manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(DictExtractionError) as excinfo:
        load_manifest_samples(manifest_path)

    assert excinfo.value.code == "dict_manifest_sha_mismatch"
