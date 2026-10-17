"""P0-7: independent verifier fail-closed tests."""

from __future__ import annotations

import hashlib

from vulnagent.research.verifier_checker import EvidenceRef, verify_evidence_refs

def _h(p) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16]


class TestVerifierChecker:
    def test_valid_refs_pass(self, tmp_path) -> None:
        f = tmp_path / "parse.c"
        f.write_text("int main(){\nreturn 0;\n}")
        h = _h(f)
        res = verify_evidence_refs(
            [EvidenceRef("parse.c", 1, h)], root=tmp_path
        )
        assert res.ok is True

    def test_missing_file_fails_closed(self, tmp_path) -> None:
        res = verify_evidence_refs(
            [EvidenceRef("nope.c", 1, "abc")], root=tmp_path
        )
        assert res.ok is False
        assert any("missing" in x for x in res.failures)

    def test_hash_mismatch_fails_closed(self, tmp_path) -> None:
        f = tmp_path / "parse.c"
        f.write_text("int main(){}")
        res = verify_evidence_refs(
            [EvidenceRef("parse.c", 1, "0000000000000000")], root=tmp_path
        )
        assert res.ok is False
        assert any("hash" in x for x in res.failures)

    def test_out_of_range_line_fails_closed(self, tmp_path) -> None:
        f = tmp_path / "parse.c"
        f.write_text("int main(){}")
        h = _h(f)
        res = verify_evidence_refs(
            [EvidenceRef("parse.c", 999, h)], root=tmp_path
        )
        assert res.ok is False
        assert any("range" in x for x in res.failures)
