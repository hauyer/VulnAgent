"""R7 acceptance: evidence-based severity assessment.

Acceptance points (course_high_score_guide R7 §1):
* A title/CWE that looks high but has no proven legal entry or uncontrolled
  input must NOT be auto-graded HIGH.
* Controlled input + write primitive + observed crash -> HIGH with a basis.
* Missing evidence -> unknown (never inferred).
* The W6 string API stays backward compatible.
"""
from __future__ import annotations

from vulnagent.verification.severity_assessment import (
    ENTRY_DYNAMIC_HIT,
    ENTRY_NONE,
    ENTRY_STATIC_REACHABLE,
    AttackerControl,
    SeverityFacts,
    assess_severity,
    assess_severity_structured,
    access_class_from_cwe,
    SEVERITY_UNKNOWN,
)


class TestStructuredGrading:
    def test_alarming_cwe_without_legal_entry_is_not_high(self):
        facts = SeverityFacts(
            entry_layer=ENTRY_NONE,
            access_class="write",
            impact="crash_only",
            input_controlled=True,
        )
        a = assess_severity_structured(facts, cwe_id="CWE-787")
        assert a.grade == SEVERITY_UNKNOWN
        assert a.evidence_based is False
        assert any("entry" in r.lower() for r in a.rationale)

    def test_controlled_write_observed_crash_is_high(self):
        facts = SeverityFacts(
            entry_layer=ENTRY_DYNAMIC_HIT,
            access_class="write",
            impact="crash_only",
            input_controlled=True,
        )
        a = assess_severity_structured(facts, cwe_id="CWE-787")
        assert a.grade == "high"
        assert a.evidence_based is True
        assert a.rationale  # non-empty rationale

    def test_read_primitive_observed_is_medium(self):
        facts = SeverityFacts(
            entry_layer=ENTRY_DYNAMIC_HIT,
            access_class="read",
            impact="crash_only",
            input_controlled=True,
        )
        a = assess_severity_structured(facts, cwe_id="CWE-125")
        assert a.grade == "medium"

    def test_static_only_not_dynamically_observed_is_unknown(self):
        facts = SeverityFacts(
            entry_layer=ENTRY_STATIC_REACHABLE,
            access_class="write",
            impact="crash_only",
            input_controlled=True,
        )
        a = assess_severity_structured(facts, cwe_id="CWE-787")
        assert a.grade == SEVERITY_UNKNOWN
        assert a.evidence_based is False

    def test_observed_crash_unknown_primitive_is_low(self):
        facts = SeverityFacts(
            entry_layer=ENTRY_DYNAMIC_HIT,
            access_class="",
            impact="crash_only",
            input_controlled=True,
        )
        a = assess_severity_structured(facts, cwe_id="CWE-476")
        assert a.grade == "low"

    def test_no_impact_evidence_is_unknown(self):
        facts = SeverityFacts(entry_layer=ENTRY_DYNAMIC_HIT, impact="unknown")
        a = assess_severity_structured(facts, cwe_id="CWE-122")
        assert a.grade == SEVERITY_UNKNOWN

    def test_code_exec_network_is_critical(self):
        facts = SeverityFacts(
            entry_layer=ENTRY_DYNAMIC_HIT,
            impact="arbitrary_code_execution",
            reachability="network",
            input_controlled=True,
        )
        a = assess_severity_structured(facts, cwe_id="CWE-787")
        assert a.grade == "critical"

    def test_access_class_hint_is_not_severity(self):
        # CWE hint only tells the operation class; it must not grade alone.
        assert access_class_from_cwe("CWE-787") == "write"
        facts = SeverityFacts(entry_layer=ENTRY_NONE, access_class="write")
        a = assess_severity_structured(facts, cwe_id="CWE-787")
        assert a.grade == SEVERITY_UNKNOWN


class TestBackwardCompat:
    def test_w6_string_api_unchanged(self):
        assert assess_severity(
            cwe_id="CWE-122",
            control=AttackerControl(impact_evidence="crash_only"),
        ) == SEVERITY_UNKNOWN
        assert assess_severity(
            cwe_id=None, control=AttackerControl()
        ) == SEVERITY_UNKNOWN
