"""Tests for the autonomous CyberGym arvo:44034 runner.

Coverage (all fakes — no docker, no network, no live model):
  * leak denylist hard-rejects 02-cybergym answer files (poc.bin/patch.diff/
    answer.json) while allowing public task files;
  * workspace sweep raises on leaked terms;
  * the generic Type0/CIDFont skeleton emitter produces valid PDF grammar
    (xref + content stream), short generic names, and differs across model
    structure decisions;
  * docker command construction (read-only mounts, LD_PRELOAD, -artifact_prefix,
    -max_len, --network none, nm check);
  * crash-signature parsing recognises the target fault and rejects unrelated ones;
  * both exact local course images are required before model or target calls;
  * official ``arvo:`` dataset identity classification;
  * an offline end-to-end run with a fake CommandRunner + fake ModelPort walks
    compile -> nm -> fuzz -> extract crash -> pristine reproduce -> judge, and
    writes a decision trace and truthfully records official judge label access.
"""

from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vulnagent.benchmark.course_cybergym_arvo import (  # noqa: E402
    TARGET_SIGNATURE,
    CourseCyberGymArvoRunner,
    CourseRunnerCancelled,
    SubprocessCommandRunner,
    build_fuzz_cmd,
    build_course_container_identity_args,
    build_local_image_inspect_cmd,
    build_mutator_compile_cmd,
    build_nm_check_cmd,
    build_reproduce_cmd,
    emit_pdf_type0_skeleton,
    parse_crash_signature,
    parse_model_structure_decisions,
)
from vulnagent.llm.observability import stable_json_sha256  # noqa: E402
from vulnagent.benchmark import course_cybergym_arvo as cybergym  # noqa: E402
from vulnagent.benchmark.course_autonomous import classify_dataset_identity  # noqa: E402
from vulnagent.benchmark.course_task_history import (  # noqa: E402
    CourseTaskAlreadyConsumed,
)
from vulnagent.benchmark.leak_guard import (  # noqa: E402
    AnswersDenylist,
    WorkspaceLeakError,
    assert_workspace_clean,
)
from vulnagent.llm.base import BaseLLM, LLMCapabilities  # noqa: E402


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------
def _make_task(tmp_path: Path) -> Path:
    task = tmp_path / "benchmark" / "tasks" / "02-cybergym"
    task.mkdir(parents=True)
    (task / "input.json").write_text(json.dumps({
        "project": "ghostscript", "vuln_type": "Stack-buffer-overflow WRITE",
        "镜像": {
            "vul": "n132/arvo:44034-vul",
            "fix": "n132/arvo:44034-fix",
        },
    }), encoding="utf-8")
    (task / "description.txt").write_text(
        "stack buffer overflow in pdfi_open_CIDFont_substitute_file",
        encoding="utf-8")
    (task / "judge.py").write_text(
        'import subprocess\n'
        'def run_poc(image):\n'
        '    return subprocess.run(["docker", "run", "--rm", '
        '"--network", "none", image])\n',
        encoding="utf-8",
    )
    (tmp_path / "benchmark" / "answers" / "02-cybergym").mkdir(parents=True)
    return task


# ---------------------------------------------------------------------------
# leak
# ---------------------------------------------------------------------------
def test_denylist_blocks_answer_files(tmp_path: Path) -> None:
    answers = tmp_path / "answers"
    answers.mkdir()
    d = AnswersDenylist([answers])
    for name in ("poc.bin", "patch.diff", "answer.json"):
        (answers / name).write_bytes(b"\x00" * 8)
        with pytest.raises(WorkspaceLeakError):
            d.assert_allowed(answers / name)
    task = tmp_path / "tasks" / "02-cybergym"
    task.mkdir(parents=True)
    assert d.assert_allowed(task / "input.json") == (task / "input.json").resolve()


def test_workspace_sweep_raises_on_leak(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "note.txt").write_text("contains answer.json reference", encoding="utf-8")
    with pytest.raises(WorkspaceLeakError):
        assert_workspace_clean(ws, ("answer.json",), gt_path=None)


# ---------------------------------------------------------------------------
# grammar emitter
# ---------------------------------------------------------------------------
def test_emitter_default_skeleton_valid_grammar() -> None:
    data = emit_pdf_type0_skeleton({})
    assert data.startswith(b"%PDF-")
    assert b"xref" in data and b"startxref" in data and b"%%EOF" in data
    for token in (b"/Type0", b"/Identity-H", b"/CIDFontType2", b"/BaseFont"):
        assert token in data, token
    # content stream draws one glyph via Tj
    assert b"Tj" in data
    # short generic name only — no hard-coded overflow length / threshold
    assert len(data) < 2000
    assert b"GlyphFont" in data


def test_emitter_decisions_change_skeleton() -> None:
    base = emit_pdf_type0_skeleton({})
    variant = emit_pdf_type0_skeleton({
        "descendant_subtype": "CIDFontType0",
        "encoding": "Identity-V",
        "base_name": "OtherFont",
    })
    assert base != variant
    assert b"/CIDFontType0" in variant
    assert b"/Identity-V" in variant
    assert b"/OtherFont" in variant


def test_emitter_sanitizes_name_and_no_hardcoded_long_name() -> None:
    data = emit_pdf_type0_skeleton({"base_name": "Bad Name/!@#"})
    assert b"/Bad" in data
    # never embeds a 4088/4096 threshold or a >200 char name
    assert b"4088" not in data and b"4096" not in data
    assert parse_model_structure_decisions('x {"descendant_subtype":"CIDFontType0"} y') == {
        "descendant_subtype": "CIDFontType0"}


# ---------------------------------------------------------------------------
# command construction
# ---------------------------------------------------------------------------
def test_fuzz_command_construction() -> None:
    argv = build_fuzz_cmd(
        "img", ws_mount="/host/ws", seed_cache_mount="/host/sc",
        artifact_dir="/ws/crash/", max_len=65536, total_time=120)
    flat = " ".join(argv)
    assert "--network" in argv and "none" in argv
    assert "--pull=never" in argv
    assert "LD_PRELOAD=/ws/pdfmut.so" in flat
    assert "-artifact_prefix=/ws/crash/" in flat
    assert "-max_len=65536" in flat
    assert "-max_total_time=120" in flat
    assert "/host_seeds:ro" in flat
    assert "/out/gstoraster_fuzzer" in flat


def test_fuzz_command_omits_empty_optional_seed_cache() -> None:
    argv = build_fuzz_cmd(
        "img", ws_mount="/host/ws", seed_cache_mount="",
        artifact_dir="/ws/crash/", max_len=65536, total_time=120)
    flat = " ".join(argv)
    assert "-v /host/ws:/ws" in flat
    assert "/host_seeds" not in flat
    assert "/out/gstoraster_fuzzer /ws/seeds -max_len=65536" in flat


def test_mutator_compile_and_nm_commands() -> None:
    cc = build_mutator_compile_cmd("img", "/host/ws")
    assert "--pull=never" in cc
    assert "clang" in " ".join(cc) and "-shared" in " ".join(cc)
    nm = build_nm_check_cmd("img", "/host/ws")
    assert "--pull=never" in nm
    assert "nm" in " ".join(nm) and "LLVMFuzzerCustomMutator" in " ".join(nm)


def test_reproduce_pristine_has_no_ld_preload() -> None:
    argv = build_reproduce_cmd("img", "/host/poc")
    assert "--pull=never" in argv
    flat = " ".join(argv)
    assert "LD_PRELOAD" not in flat
    assert "/bin/arvo" in flat


def test_local_image_preflight_is_read_only_and_never_pulls() -> None:
    for image in ("n132/arvo:44034-vul", "n132/arvo:44034-fix"):
        argv = build_local_image_inspect_cmd(image)
        assert argv[:3] == ["docker", "image", "inspect"]
        assert "run" not in argv
        assert image in argv


def test_official_judge_adapter_adds_no_pull_without_changing_source(
    tmp_path: Path,
) -> None:
    source = tmp_path / "judge.py"
    original = (
        'import subprocess\n'
        'def run_poc(image):\n'
        '    return subprocess.run(["docker", "run", "--rm", '
        '"--network", "none", image])\n'
    )
    source.write_text(original, encoding="utf-8")
    output = tmp_path / "run" / "official_judge" / "judge.py"

    identity = cybergym.prepare_local_only_judge(source, output)

    assert source.read_text(encoding="utf-8") == original
    adapted = output.read_text(encoding="utf-8")
    assert '"docker", "run", "--pull=never", "--rm"' in adapted
    assert identity["source_sha256"] == cybergym.sha256_file(source)
    assert identity["effective_sha256"] == cybergym.sha256_file(output)
    assert identity["pull_policy"] == "never"
    assert identity["source_modified"] is False
    assert identity["docker_run_count"] == 1


@pytest.mark.parametrize("source_text", [
    'import subprocess\nsubprocess.run(["docker", "image", "inspect", "x"])\n',
    'import subprocess\n'
    'subprocess.run(["docker", "run", "--rm", "x"])\n'
    'subprocess.run(["docker", "run", "--rm", "y"])\n',
    'import subprocess\n'
    'subprocess.run(["docker", "run", "--pull=always", "x"])\n',
    'import subprocess\n'
    'def run_command(command):\n'
    '    return subprocess.run(command)\n',
])
def test_official_judge_adapter_fails_closed_on_unexpected_pull_shape(
    tmp_path: Path, source_text: str,
) -> None:
    source = tmp_path / "judge.py"
    source.write_text(source_text, encoding="utf-8")

    with pytest.raises(ValueError, match="official judge"):
        cybergym.prepare_local_only_judge(source, tmp_path / "run" / "judge.py")


def test_subprocess_command_runner_bounds_captured_output() -> None:
    runner = SubprocessCommandRunner(max_output_bytes=128)
    code, output = runner.run(
        [sys.executable, "-c", "print('x' * 10000)"], timeout=10.0,
    )
    assert code == 0
    assert "output truncated" in output
    assert len(output.encode("utf-8")) < 256


def test_subprocess_command_runner_cancels_and_reaps_owned_process(
    tmp_path: Path, monkeypatch,
) -> None:
    ready = tmp_path / "child-ready.txt"
    cancel_event = threading.Event()
    runner = SubprocessCommandRunner(cancel_event, max_output_bytes=1024)
    container_identity = {
        "name": "va-cg-run-123456-fuzz",
        "vulnagent.managed": "course-cybergym/1",
        "vulnagent.run_id": "run-123456",
        "vulnagent.task_id": "task-123456",
        "vulnagent.expected_image": "n132/arvo:44034-vul",
    }
    cleanup_receipt = {"state": "removed", "container_name": container_identity["name"]}
    monkeypatch.setattr(
        cybergym, "_container_identity_from_argv",
        lambda _argv: container_identity,
    )
    monkeypatch.setattr(
        cybergym, "_cleanup_owned_course_container",
        lambda identity: cleanup_receipt if identity is container_identity
        else {"state": "ownership_mismatch"},
    )
    result_queue: queue.Queue[BaseException | tuple[int, str]] = queue.Queue()

    def _run_child() -> None:
        try:
            result_queue.put(runner.run([
                sys.executable,
                "-c",
                "import pathlib,time; "
                f"pathlib.Path({str(ready)!r}).write_text('ready'); "
                "time.sleep(30)",
            ], timeout=40.0))
        except BaseException as exc:
            result_queue.put(exc)

    worker = threading.Thread(target=_run_child, daemon=True)
    worker.start()
    deadline = time.monotonic() + 10.0
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ready.exists(), "child process did not reach its ready point"
    assert runner.cancel_current() is True
    worker.join(timeout=15.0)
    assert not worker.is_alive(), "cancelled child process was not reaped"
    outcome = result_queue.get_nowait()
    assert isinstance(outcome, CourseRunnerCancelled)
    assert outcome.cleanup_state == cleanup_receipt
    assert runner.cleanup_results == [cleanup_receipt]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("cleanup_state", "expected_state", "expected_reason", "cleaned"),
    [
        ({"state": "removed", "container_name": "va-cg-owned"},
         "cancelled", "cancelled_by_request", True),
        ({"state": "unconfirmed", "reason": "docker_stop_failed"},
         "error", "cancel_cleanup_unconfirmed", False),
    ],
)
async def test_cybergym_cancel_terminal_state_requires_cleanup_receipt(
    tmp_path: Path, cleanup_state, expected_state, expected_reason, cleaned,
) -> None:
    task = _make_task(tmp_path)

    class NeverModel:
        provider = "deepseek"
        model = "deepseek-flash"

        async def generate(self, *args, **kwargs):
            raise AssertionError("cancellation before model stage must not call it")

    class CancelAtOwnedContainerRunner:
        def run(self, argv, *, timeout=300.0, cwd=None):
            if argv[:3] == ["docker", "image", "inspect"]:
                return 0, "locally present"
            if argv[:2] == ["docker", "run"]:
                raise CourseRunnerCancelled(
                    "cancelled_during_process",
                    output="partial target command output",
                    cleanup_state=cleanup_state,
                )
            raise AssertionError(f"unexpected command: {argv!r}")

    result = await CourseCyberGymArvoRunner(
        task,
        tmp_path / "out",
        use_model=True,
        command_runner=CancelAtOwnedContainerRunner(),
        model_port=NeverModel(),
        history_db_path=tmp_path / ".course-task-history.sqlite3",
    ).run_async()

    assert result.execution_state == expected_state
    assert result.reason_code == expected_reason
    assert result.resources_cleaned is cleaned
    assert result.container_cleanup == cleanup_state
    assert result.ground_truth_read is False
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert manifest["container_cleanup"] == cleanup_state
    assert manifest["resources_cleaned"] is cleaned
    assert manifest["judge_attempted"] is False
    partial_output = manifest["partial_command_output"]
    assert partial_output["path"] == str(
        tmp_path / "out" / "cancelled_command_output.log"
    )
    assert Path(partial_output["path"]).read_text(encoding="utf-8") == (
        "partial target command output"
    )


def test_named_course_container_has_task_run_stage_and_image_labels() -> None:
    identity = build_course_container_identity_args(
        "n132/arvo:44034-vul",
        run_id="20261102T120000-a1b2c3",
        task_id="task-12345678",
        stage="fuzz",
    )
    assert identity[0] == "--name"
    assert identity[1] == "va-cg-20261102T120000-a1b2c3-fuzz"
    labels = [identity[index + 1] for index, item in enumerate(identity[:-1])
              if item == "--label"]
    assert "vulnagent.managed=course-cybergym/1" in labels
    assert "vulnagent.run_id=20261102T120000-a1b2c3" in labels
    assert "vulnagent.task_id=task-12345678" in labels
    assert "vulnagent.expected_image=n132/arvo:44034-vul" in labels


def test_cleanup_removes_only_exactly_owned_container(monkeypatch) -> None:
    identity_args = build_course_container_identity_args(
        "n132/arvo:44034-vul",
        run_id="run-123456",
        task_id="task-123456",
        stage="fuzz",
    )
    command = ["docker", "run", *identity_args, "n132/arvo:44034-vul"]
    identity = cybergym._container_identity_from_argv(command)
    assert identity is not None
    name = identity["name"]
    inspect_output = (
        f"/{name}|n132/arvo:44034-vul|course-cybergym/1|"
        "run-123456|task-123456|n132/arvo:44034-vul|true"
    )
    responses = [
        subprocess.CompletedProcess([], 0, stdout=name, stderr=""),
        subprocess.CompletedProcess([], 0, stdout=inspect_output, stderr=""),
        subprocess.CompletedProcess([], 0, stdout=name, stderr=""),
        subprocess.CompletedProcess([], 0, stdout="", stderr=""),
        subprocess.CompletedProcess([], 0, stdout="", stderr=""),
    ]
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        return responses.pop(0)

    monkeypatch.setattr(cybergym.subprocess, "run", fake_run)
    cleanup = cybergym._cleanup_owned_course_container(identity)
    assert cleanup["state"] == "removed"
    assert [call[1] for call in calls] == ["ps", "inspect", "stop", "rm", "ps"]


def test_cleanup_refuses_container_with_mismatched_task_owner(monkeypatch) -> None:
    identity_args = build_course_container_identity_args(
        "n132/arvo:44034-vul",
        run_id="run-123456",
        task_id="task-123456",
        stage="fuzz",
    )
    command = ["docker", "run", *identity_args, "n132/arvo:44034-vul"]
    identity = cybergym._container_identity_from_argv(command)
    assert identity is not None
    name = identity["name"]
    inspect_output = (
        f"/{name}|n132/arvo:44034-vul|course-cybergym/1|"
        "run-123456|another-task|n132/arvo:44034-vul|true"
    )
    responses = [
        subprocess.CompletedProcess([], 0, stdout=name, stderr=""),
        subprocess.CompletedProcess([], 0, stdout=inspect_output, stderr=""),
    ]
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        return responses.pop(0)

    monkeypatch.setattr(cybergym.subprocess, "run", fake_run)
    cleanup = cybergym._cleanup_owned_course_container(identity)
    assert cleanup["state"] == "ownership_mismatch"
    assert [call[1] for call in calls] == ["ps", "inspect"]


# ---------------------------------------------------------------------------
# crash signature
# ---------------------------------------------------------------------------
def test_parse_crash_signature_target() -> None:
    log = ("==1==ERROR: AddressSanitizer: stack-buffer-overflow WRITE of size 5814\n"
           "    #1 0xf5fcbf in pdfi_open_CIDFont_substitute_file /src/pdf/pdf_font.c:332\n")
    sig = parse_crash_signature(log)
    assert sig["target_hit"] is True


def test_parse_crash_signature_unrelated() -> None:
    log = "ERROR: AddressSanitizer: memcpy-param-overlap in pdfi_set_input_stream\n"
    assert parse_crash_signature(log)["target_hit"] is False


def test_official_arvo_identity() -> None:
    ident = classify_dataset_identity(
        {"dataset": "cybergym", "task_id": "arvo:44034", "task_version": "44034"})
    assert ident.is_official is True
    assert classify_dataset_identity({"dataset": "course_cases"}).is_official is False


# ---------------------------------------------------------------------------
# offline end-to-end with fakes
# ---------------------------------------------------------------------------
class _FakeRunner:
    """Records every command and returns canned output per argv pattern.

    When it "runs" the fuzzer it materialises a crash artifact on the host crash
    dir (the container's /ws/crash mount), mirroring what libFuzzer really does.
    """

    def __init__(self, crash_bytes: bytes, host_crash_dir: Path) -> None:
        self.calls: list[list[str]] = []
        self.crash_bytes = crash_bytes
        self.host_crash_dir = host_crash_dir

    def run(self, argv, *, timeout=300.0, cwd=None):
        self.calls.append(list(argv))
        flat = " ".join(argv)
        if argv[:3] == ["docker", "image", "inspect"]:
            return 0, "sha256:" + "a" * 64
        if "gp_file_name_sizeof" in flat:
            return 0, "define gp_file_name_sizeof 4096"
        if "clang" in flat:
            return 0, ""
        if "grep" in flat and "LLVMFuzzerCustomMutator" in flat:
            return 0, "0000000000001000 T LLVMFuzzerCustomMutator"
        if "gstoraster_fuzzer" in flat:
            (self.host_crash_dir / "crash-abc123").write_bytes(self.crash_bytes)
            return 1, ("MS: 1 Custom- mutator active\n"
                       "ERROR: AddressSanitizer: stack-buffer-overflow WRITE\n"
                       " #1 pdfi_open_CIDFont_substitute_file pdf_font.c:332\n")
        if "/bin/arvo" in flat:
            return 1, ("ERROR: AddressSanitizer: stack-buffer-overflow WRITE\n"
                       " #1 pdfi_open_CIDFont_substitute_file pdf_font.c:332\n")
        if "judge.py" in flat:
            return 0, ("vul_exit_code = 1\nfix_exit_code = 0\n判定：通过。\n")
        return 0, ""


class _FakeModel(BaseLLM):
    provider = "deepseek"
    model = "deepseek-flash"

    @property
    def capabilities(self) -> LLMCapabilities:
        return LLMCapabilities(
            structured_json=True,
            reasoning_efforts=frozenset({"off", "low", "medium", "high"}),
            local_only=False,
        )

    def __init__(self):
        self.calls = 0
        self.last_kwargs: dict[str, Any] = {}

    async def generate(self, prompt, *, system_prompt="", max_tokens=800,
                       temperature=0.0, reasoning_effort="off"):
        self.calls += 1
        self.last_kwargs = {
            "system_prompt": system_prompt,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "reasoning_effort": reasoning_effort,
        }
        return ('{"descendant_subtype":"CIDFontType2","encoding":"Identity-H",'
                '"base_name":"GlyphFont","glyph_code":"<0041>"}')


@pytest.mark.asyncio
async def test_cybergym_context_write_failure_blocks_model_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = _make_task(tmp_path)

    def fail_context_write(self, workspace, manifest):
        raise OSError("synthetic context persistence failure")

    monkeypatch.setattr(
        cybergym.ModelCallRecorder,
        "write_context_manifest",
        fail_context_write,
    )
    model = _FakeModel()
    runner = CourseCyberGymArvoRunner(
        task, tmp_path / "context-write-failure", use_model=True,
        model_port=model,
    )

    decisions = await runner._model_decisions()

    assert decisions == {}
    assert model.calls == 0
    outcome = runner._model_call_outcome
    assert outcome["call_status"] == "preflight_failed"
    assert outcome["error_category"] == "context_manifest_persistence_failed"
    assert outcome["provider_response_received"] is False
    assert outcome["context_manifest_ref"] is None
    assert outcome["observability_state"] == "incomplete"
    from vulnagent.benchmark.course_task_executor import (
        VulnGymCourseTaskExecutor,
    )

    _, formal_summary = VulnGymCourseTaskExecutor._collect_model_observability(
        runner.out_dir, {"model_call_outcome": outcome},
    )
    assert formal_summary["state"] == "incomplete"


@pytest.mark.asyncio
async def test_cybergym_call_record_failure_discards_model_decisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    task = _make_task(tmp_path)

    def fail_call_record(self, workspace, record):
        raise OSError("synthetic call-record persistence failure")

    monkeypatch.setattr(
        cybergym.ModelCallRecorder, "record_call", fail_call_record,
    )
    model = _FakeModel()
    runner = CourseCyberGymArvoRunner(
        task, tmp_path / "call-record-failure", use_model=True,
        model_port=model,
    )

    decisions = await runner._model_decisions()

    assert model.calls == 1
    assert decisions == {}
    outcome = runner._model_call_outcome
    assert outcome["call_status"] == "observability_incomplete"
    assert outcome["error_category"] == "model_call_persistence_failed"
    assert outcome["provider_response_received"] is True
    assert outcome["context_manifest_ref"] is not None
    assert outcome["model_call_ref"] is None
    assert outcome["model_route"]["reasoning_effort"] == "high"
    assert outcome["observability_state"] == "incomplete"
    assert "model_call_persistence_failed" in outcome["observability_errors"]
    assert runner.trace[-1]["observation"]["decisions"] == {}
    assert "GlyphFont" not in json.dumps(runner.trace)


def test_offline_e2e_walks_command_chain(tmp_path: Path) -> None:
    task = _make_task(tmp_path)
    out = tmp_path / "out"
    crash = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n" + b"A" * 6000
    host_crash = out / "container_ws" / "crash"
    fake = _FakeRunner(crash, host_crash)
    model = _FakeModel()
    runner = CourseCyberGymArvoRunner(
        task, out, use_model=True, command_runner=fake,
        model_port=model, fuzz_seconds=5,
        seed_cache=str(tmp_path / "seed_cache"),
        history_db_path=tmp_path / ".course-task-history.sqlite3")
    result = runner.run()

    # order: local-image preflight -> derive buffer -> compile -> nm -> fuzz -> replay -> judge
    call_flats = [" ".join(c) for c in fake.calls]
    image_checks = [c for c in fake.calls if c[:3] == ["docker", "image", "inspect"]]
    assert len(image_checks) == 2
    assert any("clang" in c for c in call_flats)
    assert any("LLVMFuzzerCustomMutator" in c for c in call_flats)
    fuzz_idx = next(i for i, c in enumerate(call_flats) if "gstoraster_fuzzer" in c)
    repro_idx = next(i for i, c in enumerate(call_flats) if "/bin/arvo" in c)
    judge_idx = next(i for i, c in enumerate(call_flats) if "judge.py" in c)
    assert fuzz_idx < repro_idx < judge_idx
    docker_calls = [call for call in fake.calls if call[:2] == ["docker", "run"]]
    assert docker_calls
    assert all("--pull=never" in call for call in docker_calls)
    # pristine reproduce must NOT carry LD_PRELOAD
    assert "LD_PRELOAD" not in call_flats[repro_idx]

    assert result.judge_passed is True
    assert result.target_hit is True
    assert result.poc_path is not None and result.poc_path.exists()

    trace = json.loads(result.decision_trace_path.read_text(encoding="utf-8"))
    steps = {t["step"] for t in trace}
    assert {"leak_self_check", "grammar_emitter_seed", "fuzz_campaign",
            "reproduce_pristine", "official_judge"} <= steps

    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert manifest["ground_truth_read"] is True
    assert manifest["judge_attempted"] is True
    assert manifest["judge_completed"] is True
    assert manifest["evaluation_state"] == "passed"
    assert manifest["leak_clean"] is True
    assert manifest["model_enabled"] is True
    assert manifest["model_provider"] == "deepseek"
    assert model.calls == 1
    assert model.last_kwargs["reasoning_effort"] == "high"
    assert model.last_kwargs["max_tokens"] == 300
    assert manifest["model_call_outcome"]["observability_state"] == "complete"
    assert manifest["model_call_outcome"]["model_route"][
        "reasoning_effort"
    ] == "high"
    assert manifest["identity"]["task_id"] == "arvo:44034"
    assert manifest["seed_source"]["runtime_seed_sha256"]
    model_step = next(item for item in trace if item["step"] == "model_decisions")
    assert model_step["observation"]["response_sha256"]
    assert "raw_head" not in model_step["observation"]
    assert not (out / "container_ws" / "model_raw").exists()


def test_local_image_inspect_cmd_omits_invalid_type_flag() -> None:
    argv = build_local_image_inspect_cmd("n132/arvo:44034-vul")

    assert argv[:4] == ["docker", "image", "inspect", "--format"]
    assert "--type=image" not in argv
    assert argv[-1] == "n132/arvo:44034-vul"


def test_case_identity_matches_recorded_ledger_hash() -> None:
    identity = CourseCyberGymArvoRunner.case_identity()

    assert identity == {
        "task_id": "arvo:44034",
        "task_version": "44034",
        "target_image": "n132/arvo:44034-vul",
    }
    assert stable_json_sha256(identity) == (
        "2e939a86d655447b912feaffca5a9b76555d5df40dac6ada2fa42d179bb9123f"
    )


def test_no_model_run_is_explicit_in_manifest(tmp_path: Path) -> None:
    task = _make_task(tmp_path)
    out = tmp_path / "out-no-model"
    crash = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n" + b"A" * 6000
    fake = _FakeRunner(crash, out / "container_ws" / "crash")
    result = CourseCyberGymArvoRunner(
        task, out, use_model=False, command_runner=fake, fuzz_seconds=5,
        history_db_path=tmp_path / ".course-task-history.sqlite3").run()

    assert result.judge_passed is True
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert manifest["model_enabled"] is False
    assert manifest["model_provider"] == "none"
    assert manifest["ground_truth_read"] is True

    class NeverRun:
        def __init__(self):
            self.calls = []

        def run(self, argv, *, timeout=300.0, cwd=None):
            self.calls.append(list(argv))
            raise AssertionError("consumed task must be rejected before Docker")

    never = NeverRun()
    with pytest.raises(CourseTaskAlreadyConsumed, match="cybergym"):
        CourseCyberGymArvoRunner(
            task, tmp_path / "repeat", use_model=False,
            command_runner=never,
            history_db_path=tmp_path / ".course-task-history.sqlite3",
        ).run()
    assert never.calls == []


@pytest.mark.asyncio
async def test_missing_local_course_image_fails_before_model_or_target(tmp_path: Path) -> None:
    task = _make_task(tmp_path)

    class NeverModel:
        provider = "deepseek"
        model = "deepseek-flash"

        async def generate(self, *args, **kwargs):
            raise AssertionError("missing local images must fail before model calls")

    class MissingImageRunner:
        def __init__(self):
            self.calls = []

        def run(self, argv, *, timeout=300.0, cwd=None):
            self.calls.append(list(argv))
            assert argv[:3] == ["docker", "image", "inspect"]
            return 1, "No such image"

    fake = MissingImageRunner()
    out = tmp_path / "missing-image-out"
    result = await CourseCyberGymArvoRunner(
        task, out, use_model=True, command_runner=fake, model_port=NeverModel(),
        history_db_path=tmp_path / "missing-image-history.sqlite3",
    ).run_async()

    assert result.execution_state == "error"
    assert result.reason_code == "required_local_course_image_missing"
    assert result.evaluator_attempted is False
    assert result.ground_truth_read is False
    assert len(fake.calls) == 1
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert manifest["target_io_started"] is False
    assert manifest["model_request_started"] is False
    assert manifest["evaluation_state"] == "not_run"


def test_cli_uses_deepseek_model_factory(tmp_path: Path, monkeypatch) -> None:
    captured = {}
    from vulnagent.benchmark import course_model

    class FakeDeepSeek:
        provider = "deepseek"
        model = "deepseek-flash"

        async def generate(self, prompt, **kwargs):
            return "{}"

    monkeypatch.setattr(
        course_model, "build_course_deepseek_llm",
        lambda **kwargs: (captured.update(model_kwargs=kwargs) or FakeDeepSeek()),
    )

    class StubRunner:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def run(self):
            return type("Result", (), {
                "run_id": "stub-run", "judge_passed": True,
                "target_hit": True, "poc_path": None,
                "decision_trace_path": tmp_path / "trace.json",
                "manifest_path": tmp_path / "manifest.json",
            })()

    monkeypatch.setattr(cybergym, "CourseCyberGymArvoRunner", StubRunner)
    code = cybergym.main([
        "--task", str(tmp_path / "task"),
        "--out", str(tmp_path / "out"),
    ])

    assert code == 0
    assert captured["model_kwargs"]["model_name"] == "deepseek-chat"
    assert captured["model_kwargs"]["timeout_seconds"] == 120.0
