"""P1-1: evidence retriever tests."""

from __future__ import annotations

from vulnagent.research.evidence_retriever import retrieve_callsite_evidence


class TestEvidenceRetriever:
    def test_provided_body_is_fact(self) -> None:
        items = retrieve_callsite_evidence(
            callsite_file="parse.c", callsite_line=42, source_hash="abc",
            function_body="int parse(...) { ... }",
        )
        body = [i for i in items if i.kind == "function_body"][0]
        assert body.classification == "fact"
        assert body.location == "parse.c:42"

    def test_missing_length_check_is_inference_not_fact(self) -> None:
        items = retrieve_callsite_evidence(
            callsite_file="parse.c", callsite_line=42, source_hash="abc",
        )
        lc = [i for i in items if i.kind == "length_check"][0]
        assert lc.classification == "inference"

    def test_unknown_when_not_retrieved(self) -> None:
        items = retrieve_callsite_evidence(
            callsite_file="parse.c", callsite_line=42, source_hash="abc",
        )
        assert any(i.kind == "param_origin" and i.classification == "unknown" for i in items)

    def test_every_item_carries_source_hash(self) -> None:
        items = retrieve_callsite_evidence(
            callsite_file="parse.c", callsite_line=42, source_hash="abc",
            function_body="x", param_origins=("arg0 from input",),
        )
        assert all(i.source_hash == "abc" for i in items)
