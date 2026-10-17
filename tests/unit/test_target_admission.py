"""Stage F: new-target admission tests."""

from __future__ import annotations

from vulnagent.research.target_admission import assess_target_admission


class TestTargetAdmission:
    def test_clean_target_admitted(self) -> None:
        a = assess_target_admission(
            "fresh-parser",
            license="mit",
            rationale="new parser, low fuzz coverage",
            no_answer_contact=True,
            oss_fuzz_covered=False,
        )
        assert a.admitted is True
        assert a.verdict == "admitted"

    def test_unknown_license_rejected(self) -> None:
        a = assess_target_admission(
            "proprietary-lib",
            license="proprietary",
            rationale="looks fun",
            no_answer_contact=True,
            oss_fuzz_covered=False,
        )
        assert a.admitted is False
        assert any("license" in n for n in a.notes)

    def test_no_rationale_rejected(self) -> None:
        a = assess_target_admission(
            "lib-x",
            license="bsd",
            rationale="",
            no_answer_contact=True,
            oss_fuzz_covered=False,
        )
        assert a.admitted is False
        assert any("rationale" in n for n in a.notes)

    def test_touched_answers_rejected(self) -> None:
        a = assess_target_admission(
            "lib-y",
            license="apache-2.0",
            rationale="good target",
            no_answer_contact=False,
            oss_fuzz_covered=False,
        )
        assert a.admitted is False
