"""0day upgrade tests: patch-diff, polymorphic mutation, orchestrated
zero-day study, and driver wiring. All deterministic.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.contracts.research import Budget
from vulnagent.llm.mock import MockLLM
from vulnagent.research.attack_surface import infer_syntax
from vulnagent.research.driver import ResearchDriver
from vulnagent.research.loop import ResearchLoop
from vulnagent.research.patch_diff import (
    deep_path_inputs,
    diff_sources,
    patch_leads,
)
from vulnagent.research.zero_day import (
    EvidenceChain,
    polymorphic_mutation,
    run_zero_day_study,
)


VUL = """void parse(char *p, int n) {
    char buf[16];
    memcpy(buf, p, n);
}
"""

FIX = """void parse(char *p, int n) {
    char buf[16];
    if (n > 16) return;
    memcpy(buf, p, n);
}
"""


class TestPatchDiff:
    def test_changed_function_detected(self) -> None:
        diff = diff_sources(VUL, FIX)
        assert "parse" in diff.changed_functions
        assert diff.added >= 1

    def test_guard_lead(self) -> None:
        leads = patch_leads(diff_sources(VUL, FIX))
        assert leads[0].function == "parse"
        assert leads[0].kind in ("guard_added", "length_check")

    def test_deep_path_inputs(self) -> None:
        inputs = deep_path_inputs(capacity=16, depth_levels=2)
        labels = {l for l, _ in inputs}
        assert "depth1-15" in labels and "depth2-17" in labels
        assert any(length == 17 for _, length in inputs)


class TestPolymorphicMutation:
    def test_delimiter_swap(self) -> None:
        syntax = infer_syntax(accepted_seeds=("a,b;c",))
        out = polymorphic_mutation("a,b;c", syntax=syntax)
        assert "a;b;c" in out

    def test_nesting_wrap(self) -> None:
        syntax = infer_syntax(accepted_seeds=("a,b", "[a,b]"))
        out = polymorphic_mutation("a,b", syntax=syntax)
        assert any(v.startswith("[") and v.endswith("]") for v in out)

    def test_keyword_case_flip(self) -> None:
        syntax = infer_syntax(
            accepted_seeds=("BEGIN x",), tokens=("BEGIN",)
        )
        out = polymorphic_mutation("BEGIN x", syntax=syntax)
        assert "begin x" in out


class TestOrchestratedStudy:
    def _study(self, observations):
        return run_zero_day_study(
            target="demo",
            entries=("parse",),
            reach_map={"parse": ("memcpy",)},
            reachable_map={"parse": True},
            accepted_seeds=("a,b",),
            format_tokens=(),
            fixed_source=FIX, vulnerable_source=VUL,
            capacity=16,
            observations=observations,
        )

    def test_patch_leads_present(self) -> None:
        study = self._study({})
        assert any(l.startswith("parse:") for l in study.patch_leads)
        assert "parse" in study.ranked_entries

    def test_crash_produces_finding(self) -> None:
        # deep_path_inputs order: depth1 edges 15,16,17 then depth2...
        # the first label is depth1-15.
        obs = {
            "depth1-15": {
                "crashed": True,
                "signature": "heap-buffer-overflow",
                "stack_frames": ["parse", "LLVMFuzzerTestOneInput"],
                "access": "write",
                "controllable_offset": True,
                "artifacts": ["artifacts-crash-x"],
            },
        }
        study = self._study(obs)
        assert len(study.findings) == 1
        f = study.findings[0]
        assert f.cwe_id == "CWE-787"
        # P1-B: a single original crash input has no independent neighbor
        # reproducing the same signature, so stability is NOT established and
        # the result is only "probably_exploitable", never "exploitable".
        assert f.exploitability == "probably_exploitable"
        assert f.evidence.artifact_refs == ("artifacts-crash-x",)

    def test_stable_reproduction_requires_independent_neighbor(self) -> None:
        # An independent neighbor (depth1-16) reproducing the SAME signature
        # is what establishes stability and unlocks "exploitable".
        obs = {
            "depth1-15": {
                "crashed": True,
                "signature": "heap-buffer-overflow",
                "stack_frames": ["parse", "LLVMFuzzerTestOneInput"],
                "access": "write",
                "controllable_offset": True,
                "artifacts": ["artifacts-crash-x"],
            },
            "depth1-16": {
                "crashed": True,
                "signature": "heap-buffer-overflow",
                "stack_frames": ["parse", "LLVMFuzzerTestOneInput"],
                "access": "write",
                "controllable_offset": True,
                "artifacts": ["artifacts-crash-y"],
            },
        }
        study = self._study(obs)
        findings = {f.input_label: f for f in study.findings}
        assert "depth1-15" in findings
        assert findings["depth1-15"].exploitability == "exploitable"

    def test_non_crash_is_unobserved_not_absence(self) -> None:
        study = self._study({})
        assert "depth1-15" in study.unobserved
        assert "do not prove" in study.note

    def test_harness_crash_not_counted(self) -> None:
        obs = {
            "depth1-15": {
                "crashed": True,
                "signature": "stack-buffer-overflow",
                "stack_frames": ["LLVMFuzzerTestOneInput"],
            },
        }
        study = self._study(obs)
        assert study.findings == ()


def _driver() -> ResearchDriver:
    from vulnagent.llm.router import LLMRouter

    router = LLMRouter()
    router.configure_tiers(reasoner="mock", default="mock")
    router.register("mock", MockLLM())
    loop = ResearchLoop(
        task_id="zd", budget=Budget(wallclock_s=600, actions=100)
    )
    return ResearchDriver(loop, router=router, work_dir=Path("tmp"))


class TestDriverWiring:
    def test_driver_run_zero_day(self) -> None:
        driver = _driver()
        study = driver.run_zero_day(
            target="demo", entries=("parse",),
            reach_map={"parse": ("memcpy",)},
            reachable_map={"parse": True},
            accepted_seeds=("a,b",),
            fixed_source=FIX, vulnerable_source=VUL,
            capacity=16, observations={},
        )
        assert study.target == "demo"
        assert any(l.startswith("parse:") for l in study.patch_leads)
