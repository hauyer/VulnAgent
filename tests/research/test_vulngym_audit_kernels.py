"""Synthetic repository tests for the Stage 1 VulnGym audit kernels."""

from __future__ import annotations

from pathlib import Path

from vulnagent.research.auth_matrix_analyzer import analyze_auth_matrix
from vulnagent.research.config_surface_analyzer import analyze_config_surface
from vulnagent.research.program_graph import build_program_graph
from vulnagent.research.repo_slice_engine import slice_repository


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_auth_matrix_flags_missing_auth_sibling_route(tmp_path: Path) -> None:
    _write(
        tmp_path / "app.py",
        """
from fastapi import APIRouter, Depends, Request

router = APIRouter(prefix="/api/admin")

def require_auth(request: Request):
    token = request.headers.get("authorization")
    if not token:
        raise PermissionError("missing auth")
    return request.user

def check_owner(request: Request, item_id: str):
    return request.user.id == item_id

@router.get("/items/{item_id}")
def get_item(item_id: str, request: Request = Depends(require_auth)):
    check_owner(request, item_id)
    return {"id": item_id}

@router.delete("/users/{user_id}")
def delete_user(user_id: str):
    db.delete(user_id)
    return {"deleted": user_id}
""",
    )
    report = analyze_auth_matrix(tmp_path)
    assert report.endpoints
    gaps = [gap for gap in report.gaps if "users" in gap.route.path]
    assert len(gaps) == 1
    gap = gaps[0]
    assert gap.missing_auth is True
    assert gap.cwe_guess == "CWE-862"
    assert gap.sibling_count >= 1
    assert gap.sibling_auth_coverage >= 0.5
    assert gap.route.method == "DELETE"
    assert gap.handler_line >= gap.route.line
    assert gap.sibling_reference is not None
    assert gap.sibling_reference["has_auth"] is True
    assert "delete" in gap.reason or gap.route.method.lower() in gap.reason


def test_slice_engine_finds_pure_python_library_path_traversal(tmp_path: Path) -> None:
    _write(
        tmp_path / "pkg" / "files.py",
        """
import os

BASE = "/srv/data"

def read_user_file(name):
    return open(os.path.join(BASE, name)).read()
""",
    )
    graph = build_program_graph(tmp_path)
    report = slice_repository(tmp_path, graph=graph)
    packets = [
        packet for packet in report.packets
        if packet.entry_kind == "public_api" and packet.sink_kind == "path"
    ]
    assert packets, report.as_dict()
    packet = packets[0]
    assert "read_user_file" in packet.entry_node
    assert packet.cwe_guess == "CWE-22"
    assert packet.unguarded is True
    assert packet.hop_count >= 1
    assert any("open" in snippet["text"] for snippet in packet.snippets)
    assert all(len(snippet["sha256"]) == 64 for snippet in packet.snippets)


def test_slice_engine_tracks_ts_two_hop_command_injection(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "export.ts",
        """
import { build } from './exec';

export function runTask(name: string) {
  return build(name);
}
""",
    )
    _write(
        tmp_path / "src" / "exec.ts",
        """
import { execSync } from 'child_process';

export function build(name: string) {
  return execSync(name);
}
""",
    )
    packets = slice_repository(tmp_path)
    command = [
        packet for packet in packets.packets
        if packet.entry_kind == "public_api"
        and packet.sink_kind == "command"
        and "runTask" in packet.entry_node
    ]
    assert command, packets.as_dict()
    packet = command[0]
    assert "runTask" in packet.entry_node
    assert any("build" in node for node in packet.call_path)
    assert packet.hop_count == 2
    assert packet.cwe_guess == "CWE-78"
    assert packet.unguarded is True


def test_slice_engine_marks_deterministic_guard(tmp_path: Path) -> None:
    _write(
        tmp_path / "pkg" / "guarded.py",
        """
import os

BASE = "/srv/data"

def read_guarded(name):
    target = os.path.realpath(os.path.join(BASE, name))
    if not target.startswith(BASE + os.sep):
        raise ValueError("path escape")
    return open(target).read()
""",
    )
    packets = slice_repository(tmp_path).packets
    path_packets = [packet for packet in packets if packet.sink_kind == "path"]
    assert path_packets
    assert path_packets[0].unguarded is False
    assert any(guard["pattern"].lower().startswith("realpath") for guard in path_packets[0].guards)


def test_config_surface_flags_workflow_injection_defaults_merge_and_eval(tmp_path: Path) -> None:
    _write(
        tmp_path / ".github" / "workflows" / "ci.yml",
        """
name: CI
on: [issue_comment]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.comment.body }}"
""",
    )
    _write(
        tmp_path / "web" / "app.ts",
        """
const config: Record<string, unknown> = { debug: true, allow_origins: ['*'] };

export function mergeSettings(req: any) {
  Object.assign(config, req.body);
}

export function render(input: string) {
  return eval(input);
}
""",
    )
    report = analyze_config_surface(tmp_path)
    kinds = {packet.kind for packet in report.packets}
    assert report.workflow_files == 1
    assert {"ci_workflow", "insecure_default", "prototype_merge", "template_sandbox"} <= kinds
    workflow = next(packet for packet in report.packets if packet.kind == "ci_workflow")
    assert workflow.file.endswith(".github/workflows/ci.yml")
    assert "github.event.comment.body" in workflow.evidence
    merge = next(packet for packet in report.packets if packet.kind == "prototype_merge")
    assert "Object.assign" in merge.evidence
    template = next(packet for packet in report.packets if packet.kind == "template_sandbox")
    assert "eval" in template.evidence


def test_slice_first_bundle_formats_and_seeds_disk_verified_packets(tmp_path: Path) -> None:
    from vulnagent.benchmark.vulngym.slice_first import (
        build_audit_bundle,
        format_packet_brief,
        packet_seed_candidates,
    )

    _write(
        tmp_path / "app.py",
        """
from fastapi import APIRouter, Depends, Request

router = APIRouter(prefix="/api/admin")

def require_auth(request: Request):
    token = request.headers.get("authorization")
    if not token:
        raise PermissionError("missing auth")
    return request.user

def check_owner(request: Request, item_id: str):
    return request.user.id == item_id

@router.get("/items/{item_id}")
def get_item(item_id: str, request: Request = Depends(require_auth)):
    check_owner(request, item_id)
    return {"id": item_id}

@router.delete("/users/{user_id}")
def delete_user(user_id: str):
    db.delete(user_id)
    return {"deleted": user_id}
""",
    )
    public = {"repo_url": "https://example.invalid/repo", "commit": "a" * 40}
    bundle = build_audit_bundle(tmp_path)
    assert bundle["schema"] == "vulngym-slice-first/1"
    assert bundle["summary"]["auth_gaps"] >= 1
    brief = format_packet_brief(bundle)
    assert "AUTH GAP PACKETS" in brief
    seeds = packet_seed_candidates(bundle, tmp_path, public)
    assert seeds
    auth_seed = next(seed for seed in seeds if seed["packet_kind"] == "auth_gap")
    assert auth_seed["origin"] == "interactive_code_browser:slice_first_packet"
    assert auth_seed["entry_point"]["file"] == "app.py"
    assert auth_seed["critical_operation"]["line"] >= auth_seed["entry_point"]["line"]
    assert "missing_auth=True" in auth_seed["guard_context"]
    assert len(auth_seed["note"]) <= 160


def test_adapter_defaults_use_slice_first_skeptic_top10() -> None:
    import inspect

    from vulnagent.benchmark import course_vulngym_batch as batch
    from vulnagent.benchmark.vulngym import interactive_adapter as adapter

    public = inspect.signature(adapter.interactive_localize_with_code_browser)
    assert "audit_bundle" in public.parameters
    assert public.parameters["skeptic_top_k"].default == 10
    dual = inspect.signature(adapter._run_dual_parallel_localization)
    assert "audit_bundle" in dual.parameters
    assert dual.parameters["skeptic_top_k"].default == 10
    args = batch._build_parser().parse_args(["--vendor", "v", "--out", "o"])
    assert args.enable_skeptic is True
    assert args.skeptic_top_k == 10
    assert args.enable_slice_first is True
    assert args.neural_rerank is True
    runner_sig = inspect.signature(batch.CourseVulnGymBatchRunner.__init__)
    assert runner_sig.parameters["skeptic_top_k"].default == 10
    assert runner_sig.parameters["enable_slice_first"].default is True