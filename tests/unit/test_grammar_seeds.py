"""Stage A2: grammar-based *valid* seed corpus generator tests.

The core promise of ``vulnagent.research.grammar_seeds`` is that every sample it
emits is a **syntactically valid** document for its format. We enforce that
here by re-parsing every generated sample with the standard library parser --
a generated corpus that fails to parse is, by definition, not a valid warm-up
seed set.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

import pytest
import yaml

from vulnagent.research.grammar_seeds import (
    SUPPORTED_FORMATS,
    generate_corpus,
    write_corpus,
)

# The leak-audit isolation contract forbids *answers* (CVE ids, function
# names, patch hashes, trigger shapes), not the occasional letter sequence a
# random valid document happens to contain. We therefore only assert against
# the one strong, unambiguous answer marker that can never arise by chance:
# a CVE id. (Substring-matching whole target names would misfire on random
# valid text -- e.g. "yajl" can appear by chance across unrelated tokens.)
_FORBIDDEN_SUBSTRINGS = ("CVE-",)


def _must_parse(kind: str, blob: bytes):
    text = blob.decode("utf-8")
    if kind == "json":
        return json.loads(text)
    if kind == "xml":
        return ET.fromstring(text)
    return list(yaml.safe_load_all(text))


@pytest.mark.parametrize("kind", SUPPORTED_FORMATS)
class TestValidity:
    def test_every_sample_parses(self, kind: str) -> None:
        """Every generated sample must be accepted by the format parser."""
        bad = []
        for seed in (1, 7, 42, 2026):
            for name, blob in generate_corpus(kind=kind, n=25, seed=seed):
                try:
                    _must_parse(kind, blob)
                except Exception as exc:  # noqa: BLE001 - we want any parse error
                    bad.append((seed, name, str(exc), blob[:120]))
        assert bad == [], f"invalid samples: {bad[:5]}"

    def test_no_forbidden_target_internals(self, kind: str) -> None:
        joined = " ".join(
            blob.decode("utf-8", errors="replace")
            for _, blob in generate_corpus(kind=kind, n=20, seed=11)
        ).lower()
        hits = [tok for tok in _FORBIDDEN_SUBSTRINGS if tok in joined]
        assert hits == [], f"seed corpus leaked target-internal tokens: {hits}"


class TestDeterminism:
    def test_same_seed_is_byte_identical(self) -> None:
        for kind in SUPPORTED_FORMATS:
            a = generate_corpus(kind=kind, n=12, seed=123)
            b = generate_corpus(kind=kind, n=12, seed=123)
            assert a == b

    def test_different_seeds_differ(self) -> None:
        for kind in SUPPORTED_FORMATS:
            a = generate_corpus(kind=kind, n=12, seed=1)
            b = generate_corpus(kind=kind, n=12, seed=2)
            # Not a guarantee of statistical independence, but the two corpora
            # should not be literally identical.
            assert a != b

    def test_names_unique_and_nonempty(self) -> None:
        for kind in SUPPORTED_FORMATS:
            samples = generate_corpus(kind=kind, n=20, seed=5)
            names = [n for n, _ in samples]
            assert len(names) == len(set(names))
            assert all(blob for _, blob in samples)


class TestApi:
    def test_unsupported_format_rejected(self) -> None:
        with pytest.raises(ValueError):
            generate_corpus(kind="zip", n=4, seed=1)

    def test_bad_n_rejected(self) -> None:
        with pytest.raises(ValueError):
            generate_corpus(kind="json", n=0, seed=1)


class TestWriteCorpus:
    def test_writes_parseable_files_with_extensions(self, tmp_path) -> None:
        for kind in SUPPORTED_FORMATS:
            out = write_corpus(kind=kind, out_dir=tmp_path / kind, n=10, seed=9)
            files = sorted(p for p in out.iterdir() if p.is_file())
            assert len(files) == 10
            ext = {"json": ".json", "yaml": ".yaml", "xml": ".xml"}[kind]
            assert all(p.suffix == ext for p in files)
            # Every written file re-parses.
            for p in files:
                _must_parse(kind, p.read_bytes())
