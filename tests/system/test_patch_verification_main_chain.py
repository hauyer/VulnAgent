"""Stage 4.1: the patch loop is reachable from the production graph.

These tests exercise the real composition root (``ApplicationServices`` →
``Orchestrator.run``) with substitute ports only: no Docker, no model call, no
network.  They prove three things the old ``experiments/run_patch_loop.py``
island could not:

1. the ``PatchVerificationPort`` is invoked from ``VerificationAgent`` when the
   Task opts in with ``metadata["enable_patch_verification"] is True``;
2. its ``patch-certificate/1`` product lands in ``AnalysisContext`` and the
   ``EvidenceRepository`` as formal evidence;
3. without the opt-in flag nothing runs, and the mock profile's stub can never
   claim ``verified``/``fix_validated``.
"""

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from vulnagent.bootstrap import (
    build_application,
    build_mock_capabilities,
)
from vulnagent.contracts import (
    Target,
    TargetType,
    TaskStatus,
    VerificationContext,
    VerificationResult,
    VulnerabilityCandidate,
    VulnerabilityStatus,
    VulnerabilityVerifier,
)
from vulnagent.contracts.patch_verification import (
    PATCH_CERTIFICATE_SCHEMA,
    PATCH_VERIFICATION_ENABLE_KEY,
    PatchVerificationOutcome,
    PatchVerificationPort,
    PatchVerificationRequest,
)
from vulnagent.verification.patch_port import SimulatedPatchVerification


class SubstituteSourceAuditor:
    """Emits one candidate that clears the static-lead gate.

    The mock auditor's candidate has no file/line and no testable surface, so
    the R4 gate holds it at UNVERIFIED and it never reaches a verifier.  This
    substitute keeps the pipeline untouched while giving the patch-loop test a
    candidate that legitimately reaches CONFIRMED.
    """

    async def audit(self, result: Any) -> list[VulnerabilityCandidate]:
        target_id = getattr(result, "target_id", "patch-wiring-target")
        task_id = getattr(result, "task_id", "task")
        return [
            VulnerabilityCandidate(
                vulnerability_id="vulnerability-patch-wiring",
                task_id=task_id,
                target_id=target_id,
                title="heap use-after-free in parse_frame",
                vulnerability_type="use_after_free",
                cwe_id="CWE-416",
                description="freed buffer reused after length check",
                source_agent="source_audit",
                source_type="source",
                confidence=0.8,
                severity="high",
                metadata={
                    "location_file": "src/parse.c",
                    "location_line": 42,
                    "poc_path": "poc.bin",
                    "image": "local/arvo:00000",
                    "test_surface": "sealed_image",
                },
            )
        ]


class ConfirmingVerifier:
    """Deterministic verifier that CONFIRMs every candidate."""

    def __init__(self) -> None:
        self.calls = 0

    async def verify(
        self,
        candidate: VulnerabilityCandidate,
        context: VerificationContext,
    ) -> VerificationResult:
        self.calls += 1
        return VerificationResult(
            vulnerability_id=candidate.vulnerability_id,
            task_id=candidate.task_id,
            status=VulnerabilityStatus.CONFIRMED,
            confidence=0.9,
            rationale="substitute verifier: CONFIRMED for wiring test",
            evidence_ids=[item.evidence_id for item in context.evidence],
            metadata={"substitute": True},
        )


class RecordingPatchPort:
    """Records requests and returns a fixed certificate-shaped outcome."""

    def __init__(self, *, verified: bool = True) -> None:
        self.requests: list[PatchVerificationRequest] = []
        self.llm_calls: list[Any] = []
        self.verified = verified

    async def verify_and_patch(
        self,
        request: PatchVerificationRequest,
        *,
        context: Any = None,
        llm: Any = None,
    ) -> PatchVerificationOutcome:
        self.requests.append(request)
        self.llm_calls.append(llm)
        out_dir = Path(request.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        certificate_path = out_dir / "patch_certificate.json"
        certificate_path.write_text("{}", encoding="utf-8")
        return PatchVerificationOutcome(
            candidate_id=request.candidate_id,
            simulated=False,
            applied=True,
            verified=self.verified,
            fix_validated=self.verified,
            patch_sha256="a" * 64,
            poc_sha256="b" * 64,
            vuln_build_sha256="c" * 64,
            patched_build_sha256="d" * 64,
            build_identity_changed=True,
            poc_exit_code_before=1,
            poc_exit_code_after=0 if self.verified else 1,
            ft_baseline=120,
            ft_fixed=118,
            leak_check_status="clean",
            semantic_audit={"root_cause_addressed": True, "passed": True},
            compile_rc_ok=True, baseline_confirmed=True, regression_exit_code=0,
            replay_clean=self.verified,
            regression_gates={"pov_no_longer_triggers": self.verified, "no_new_crash": True,
                              "coverage_not_collapsed": True},
            behavior_regression={
                "candidate_id": request.candidate_id, "patched_build_sha256": "d" * 64,
                "run_id": "normal-run", "required_indices": [0],
                "any_required_failed": False, "any_required_unknown": False,
                "all_required_passed": True, "results": [{
                    "index": 0,
                    "required": True, "executed": True, "timed_out": False,
                    "return_code": 0, "sha256_matched": True, "status": "pass",
                }],
            },
            notes="substitute port",
            diff_preview="--- a/x.c\n+++ b/x.c\n",
            certificate_path=str(certificate_path),
            reasons=[] if self.verified else ["poc_still_triggers"],
        )


def _patch_metadata(tmp_path: Path) -> dict[str, object]:
    return {
        "project": "arvo-00000",
        "image": "local/arvo:00000",
        "fuzzer": "fuzz_target",
        "poc_path": str(tmp_path / "poc.bin"),
        "corpus_dir": str(tmp_path / "corpus"),
        "out_dir": str(tmp_path / "patch_out"),
        "crash_frame": "#0 0x1 in main",
        "root_cause": "use-after-free in parse",
    }


async def _run(
    tmp_path: Path,
    *,
    enable_patch: bool,
    port: Any,
) -> tuple[Any, Any]:
    capabilities = replace(
        build_mock_capabilities(),
        source_auditor=SubstituteSourceAuditor(),
        verifier=ConfirmingVerifier(),
        patch_verification=port,
    )
    services = build_application(capabilities)
    metadata: dict[str, object] = {}
    if enable_patch:
        metadata[PATCH_VERIFICATION_ENABLE_KEY] = True
        metadata["patch_verification"] = _patch_metadata(tmp_path)
    task = services.task_manager.create_task(
        Target(
            target_id="patch-wiring-target",
            path="safe-mock-fixture",
            target_type=TargetType.SOURCE,
            metadata=metadata,
        ),
        metadata=metadata,
    )
    context = await services.orchestrator.run(task.task_id)
    return services, context


@pytest.mark.parametrize("enable_patch", [True, False])
def test_port_is_protocol_compatible(enable_patch: bool) -> None:
    port = RecordingPatchPort()
    assert isinstance(port, PatchVerificationPort)
    assert isinstance(SimulatedPatchVerification(), PatchVerificationPort)


@pytest.mark.asyncio
async def test_adapter_never_relabels_a_foreign_certificate(tmp_path):
    from hashlib import sha256
    from types import SimpleNamespace
    from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter

    source = tmp_path / "sample"
    source.write_bytes(b"abc")
    request = PatchVerificationRequest(
        candidate_id="A", project="test", image="mock", fuzzer="mock", poc_path=str(source),
        corpus_dir=str(tmp_path), crash_log="", crash_frame="", root_cause="",
        patch_text="abc", out_dir=str(tmp_path / "out"),
    )
    assert request.as_dict()["patch_sha256_input"] == sha256(b"abc").hexdigest()
    assert request.as_dict()["patch_text_length"] == 3
    result = SimpleNamespace(certificate={"candidate_id": "B", "verified": True})
    adapter = ContainerPatchVerificationAdapter(validator=SimpleNamespace(validate=lambda **kw: result))
    outcome = await adapter.verify_and_patch(request)
    assert not outcome.verified and outcome.reasons == ["certificate_identity_mismatch"]


@pytest.mark.asyncio
async def test_opt_in_patch_evidence_reaches_context_and_repository(
    tmp_path: Path,
) -> None:
    port = RecordingPatchPort()
    services, context = await _run(tmp_path, enable_patch=True, port=port)

    assert context.task.status is TaskStatus.COMPLETED
    assert port.requests, "the injected PatchVerificationPort was never called"
    request = port.requests[0]
    assert request.image == "local/arvo:00000"
    assert request.project == "arvo-00000"

    patch_evidence = [
        item
        for item in context.evidence
        if isinstance(item.data, dict)
        and item.data.get("kind") == "patch_certificate"
    ]
    assert len(patch_evidence) == len(port.requests)
    payload = patch_evidence[0].data["patch_certificate"]
    assert payload["schema"] == PATCH_CERTIFICATE_SCHEMA
    assert payload["verified"] is True
    assert payload["fix_validated"] is True
    assert payload["poc_exit_code_before"] == 1
    assert payload["poc_exit_code_after"] == 0
    assert payload["build_identity_changed"] is True

    stored = services.evidence_store.list_by_task(context.task.task_id)
    assert any(
        isinstance(item.data, dict)
        and item.data.get("kind") == "patch_certificate"
        for item in stored
    )

    confirmed = [
        item
        for item in context.findings
        if item.status is VulnerabilityStatus.CONFIRMED
    ]
    assert confirmed, "a CONFIRMED candidate is required for the patch loop"
    attached = [
        item for item in confirmed if "patch_certificate" in item.metadata
    ]
    assert attached
    assert attached[0].metadata["patch_certificate"]["verified"] is True
    assert attached[0].evidence_ids == list(dict.fromkeys(attached[0].evidence_ids))
    assert context.reports[-1].content["patch_certificates"]["verified_count"] == len(port.requests)


def test_patch_requests_are_bound_and_isolated(tmp_path):
    from types import SimpleNamespace
    from vulnagent.agents.verification_agent import VerificationAgent
    from vulnagent.contracts.patch_verification import PATCH_VERIFICATION_ENABLE_KEY

    agent = SimpleNamespace(patch_verification=RecordingPatchPort())
    task = SimpleNamespace(metadata={
        PATCH_VERIFICATION_ENABLE_KEY: True, "patch_verification": _patch_metadata(tmp_path),
    })
    a = SimpleNamespace(vulnerability_id="A", metadata={})
    b = SimpleNamespace(vulnerability_id="B", metadata={})
    assert VerificationAgent._patch_request(agent, task, b, require_binding=True) is None
    task.metadata["patch_verification"] = {"by_candidate": {
        "A": {**_patch_metadata(tmp_path), "poc_path": "A.bin"},
        "B": {**_patch_metadata(tmp_path), "poc_path": "B.bin"},
    }}
    left = VerificationAgent._patch_request(agent, task, a, require_binding=True)
    right = VerificationAgent._patch_request(agent, task, b, require_binding=True)
    assert (left.poc_path, right.poc_path) == ("A.bin", "B.bin")
    assert left.out_dir != right.out_dir


@pytest.mark.asyncio
async def test_no_opt_in_keeps_patch_loop_idle(tmp_path: Path) -> None:
    port = RecordingPatchPort()
    services, context = await _run(tmp_path, enable_patch=False, port=port)

    assert context.task.status is TaskStatus.COMPLETED
    assert port.requests == []
    assert not [
        item
        for item in context.evidence
        if isinstance(item.data, dict)
        and item.data.get("kind") == "patch_certificate"
    ]
    assert all(
        "patch_certificate" not in item.metadata for item in context.findings
    )
    assert services.evidence_store.list_by_task(context.task.task_id)


@pytest.mark.asyncio
async def test_failed_patch_keeps_confirmed_status(tmp_path: Path) -> None:
    port = RecordingPatchPort(verified=False)
    _services, context = await _run(tmp_path, enable_patch=True, port=port)

    confirmed = [
        item
        for item in context.findings
        if item.status is VulnerabilityStatus.CONFIRMED
    ]
    assert confirmed, "a failed patch must not downgrade the verdict"
    payloads = [
        item.metadata["patch_certificate"]
        for item in confirmed
        if "patch_certificate" in item.metadata
    ]
    assert payloads
    assert all(item["fix_validated"] is False for item in payloads)


@pytest.mark.asyncio
async def test_mock_profile_stub_never_claims_a_verified_fix(
    tmp_path: Path,
) -> None:
    services, context = await _run(
        tmp_path,
        enable_patch=True,
        port=SimulatedPatchVerification(reason="mock_profile"),
    )
    assert context.task.status is TaskStatus.COMPLETED
    payloads = [
        item.data["patch_certificate"]
        for item in context.evidence
        if isinstance(item.data, dict)
        and item.data.get("kind") == "patch_certificate"
    ]
    assert payloads
    assert all(item["simulated"] is True for item in payloads)
    assert all(item["verified"] is False for item in payloads)
    assert all(item["fix_validated"] is False for item in payloads)


def test_default_mock_bundle_injects_a_simulated_port() -> None:
    bundle = build_mock_capabilities()
    assert isinstance(bundle.patch_verification, SimulatedPatchVerification)


@pytest.mark.asyncio
async def test_verification_agent_forwards_patch_llm(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from vulnagent.agents.verification_agent import VerificationAgent

    finding = VulnerabilityCandidate(
        vulnerability_id="vulnerability-patch-llm",
        task_id="task-patch-llm",
        target_id="target-patch-llm",
        title="bounds bug",
        vulnerability_type="buffer_overflow",
        description="out of bounds read",
        source_agent="source_audit",
        source_type="source",
        confidence=0.8,
        severity="high",
        status=VulnerabilityStatus.CONFIRMED,
    )
    metadata = {
        PATCH_VERIFICATION_ENABLE_KEY: True,
        "patch_verification": _patch_metadata(tmp_path),
    }
    port = RecordingPatchPort()
    agent = VerificationAgent(
        ConfirmingVerifier(), patch_verification=port, patch_llm="strong-model")
    task = SimpleNamespace(task_id="task-patch-llm", metadata=metadata)
    context = SimpleNamespace(findings=[finding], metadata={})
    await agent._run_patch_verification(
        task, finding, context, SimpleNamespace(metadata={}))
    assert port.llm_calls == ["strong-model"]
