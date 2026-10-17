"""Unit tests for :mod:`vulnagent.research.cve_lookup` (W9 four-state)."""

from __future__ import annotations

import json

import pytest

from vulnagent.research.cve_lookup import (
    MATCH_KNOWN,
    MATCH_NO_ADVISORY,
    MATCH_PENDING,
    MATCH_UNAVAILABLE,
    UpstreamAudit,
    audit_crash,
)


def test_no_http_post_is_unavailable_not_novel() -> None:
    result = audit_crash(
        product="sqlite3",
        cwe_id="CWE-119",
        crash_signature="SEGV in parse_node",
        http_post=None,
    )
    assert isinstance(result, UpstreamAudit)
    assert result.source == "unavailable"
    assert result.match_state == MATCH_UNAVAILABLE
    assert result.known is False
    assert result.novel is False
    assert result.cves == ()
    assert result.is_zero_day_claim() is False


def test_osv_empty_vulns_is_no_advisory_not_novel() -> None:
    """W9: an empty OSV result is 'no_advisory_match / 待复核', never 0day."""
    calls: list[str] = []

    def fake_post(url: str, body: str) -> str:
        calls.append(url)
        return json.dumps({"vulns": []})

    result = audit_crash(
        product="some-fresh-product",
        cwe_id=None,
        crash_signature="unique crash",
        http_post=fake_post,
    )
    assert calls and calls[0].endswith("/v1/query")
    assert result.source == "osv"
    assert result.match_state == MATCH_NO_ADVISORY
    assert result.known is False
    # The core W9 fix: empty result MUST NOT set novel / 0day.
    assert result.novel is False
    assert result.is_zero_day_claim() is False
    assert result.cves == ()


def test_osv_empty_object_is_no_advisory_not_novel() -> None:
    def fake_post(url: str, body: str) -> str:
        return json.dumps({})

    result = audit_crash(
        product="x", cwe_id=None, crash_signature="s", http_post=fake_post
    )
    assert result.match_state == MATCH_NO_ADVISORY
    assert result.novel is False


def test_product_has_advisory_but_no_context_is_pending_not_known() -> None:
    """W9 defect fix: product has *any* advisory but no version/location ->
    pending_review, NOT known_match (and NOT novel)."""

    def fake_post(url: str, body: str) -> str:
        return json.dumps({"vulns": [{"id": "CVE-2024-1234"}]})

    result = audit_crash(
        product="sqlite3",
        cwe_id="CWE-120",
        crash_signature="heap overflow",
        http_post=fake_post,
    )
    assert result.source == "osv"
    assert result.match_state == MATCH_PENDING
    assert result.known is False
    assert result.novel is False
    assert result.cves == ("CVE-2024-1234",)
    assert len(result.candidates) == 1


def test_structured_known_match() -> None:
    """Version affected AND location/cwe consistent -> known_match."""

    def fake_post(url: str, body: str) -> str:
        return json.dumps({
            "vulns": [
                {
                    "id": "CVE-2024-9999",
                    "summary": "Heap buffer overflow in parse_node at node.c",
                    "database_specific": {"cwe_ids": ["CWE-122"]},
                    "affected": [
                        {
                            "ranges": [
                                {"events": [{"introduced": "0"}, {"fixed": "1.4.0"}]}
                            ]
                        }
                    ],
                    "references": [{"type": "patch", "url": "https://x/commit/abc"}],
                }
            ]
        })

    result = audit_crash(
        product="libpng",
        cwe_id="CWE-122",
        crash_signature="heap overflow",
        http_post=fake_post,
        version="1.3.1",
        crash_location="node.c:120:parse_node",
    )
    assert result.match_state == MATCH_KNOWN
    assert result.known is True
    assert result.novel is False
    assert result.cves == ("CVE-2024-9999",)
    assert result.candidates[0]["patch_refs"]


def test_version_not_affected_is_pending_not_novel() -> None:
    """Advisory exists and version context supplied, but version is the FIXED
    release -> pending_review (this bug was fixed before this version)."""

    def fake_post(url: str, body: str) -> str:
        return json.dumps({
            "vulns": [
                {
                    "id": "CVE-2023-0001",
                    "summary": "overflow in node.c",
                    "database_specific": {"cwe_ids": ["CWE-122"]},
                    "affected": [
                        {
                            "ranges": [
                                {"events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}
                            ]
                        }
                    ],
                }
            ]
        })

    result = audit_crash(
        product="libpng",
        cwe_id="CWE-122",
        crash_signature="heap overflow",
        http_post=fake_post,
        version="1.3.1",  # AFTER the fixed release -> not affected
        crash_location="node.c:1",
    )
    assert result.match_state == MATCH_PENDING
    assert result.known is False
    assert result.novel is False


def test_osv_oserror_is_unavailable() -> None:
    def boom(url: str, body: str) -> str:
        raise OSError("network unreachable")

    result = audit_crash(
        product="sqlite3", cwe_id=None, crash_signature="sig", http_post=boom
    )
    assert result.source == "unavailable"
    assert result.match_state == MATCH_UNAVAILABLE
    assert result.known is False
    assert result.novel is False
    assert result.cves == ()


def test_osv_bad_json_is_unavailable_not_novel() -> None:
    def bad_json(url: str, body: str) -> str:
        return "<html>502 Bad Gateway</html>"

    result = audit_crash(
        product="sqlite3", cwe_id=None, crash_signature="sig", http_post=bad_json
    )
    assert result.source == "unavailable"
    assert result.match_state == MATCH_UNAVAILABLE
    assert result.novel is False


def test_osv_missing_vulns_key_is_unavailable() -> None:
    def weird(url: str, body: str) -> str:
        return json.dumps({"unrelated": True})

    result = audit_crash(
        product="sqlite3", cwe_id=None, crash_signature="sig", http_post=weird
    )
    assert result.source == "unavailable"
    assert result.novel is False


def test_osv_multiple_ids_collected_as_candidates() -> None:
    def fake_post(url: str, body: str) -> str:
        return json.dumps(
            {
                "vulns": [
                    {"id": "CVE-2024-1"},
                    {"id": "CVE-2024-2"},
                    "not-a-dict-entry",
                ]
            }
        )

    result = audit_crash(
        product="libpng",
        cwe_id="CWE-190",
        crash_signature="integer overflow",
        http_post=fake_post,
    )
    # No structured context -> pending, but both ids collected as candidates.
    assert result.match_state == MATCH_PENDING
    assert result.known is False
    assert result.novel is False
    assert result.cves == ("CVE-2024-1", "CVE-2024-2")


def test_upstream_audit_is_frozen_slots() -> None:
    result = audit_crash(
        product="x", cwe_id=None, crash_signature="s", http_post=None
    )
    with pytest.raises((AttributeError, Exception)):
        result.known = True  # type: ignore[misc]
