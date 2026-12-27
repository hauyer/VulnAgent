from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from vulnagent.benchmark.endpoint_relations import link_findings_to_route_callgraph
from vulnagent.research.program_model import ProgramMap, ProgramModelProvider, RepoSnapshot


@pytest.mark.asyncio
async def test_only_callgraph_reachable_route_sink_pairs_enter_prediction_pool(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n"
        "import subprocess\n"
        "app = Flask(__name__)\n"
        "@app.route('/run', methods=['POST'])\n"
        "def handle_run():\n"
        "    return execute_job()\n"
        "def execute_job():\n"
        "    return subprocess.run('echo ok', shell=True)\n"
        "def unrelated():\n"
        "    return 'no sink'\n",
        encoding="utf-8",
    )
    program_map = await ProgramModelProvider().build(
        tmp_path,
        project_identity="synthetic-vulngym-fixture",
        commit="synthetic-commit",
        task_id="test",
        target_id="synthetic",
        source_snapshot_id="synthetic-source-snapshot",
    )
    with pytest.raises(ValueError, match="project does not match source"):
        link_findings_to_route_callgraph(
            [], program_map, source_root=tmp_path,
            sink_patterns=(r"subprocess\.run",), max_generated_candidates=1,
            empty_pool_candidate_template={
                "finding_id": "mismatched-template",
                "repo_url": "https://example.invalid/other-project",
                "commit": "synthetic-commit",
            },
        )
    candidates = [
        {
            "repo_url": "https://example.invalid/synthetic",
            "commit": "synthetic-commit",
            "entry_point": {"file": "app.py", "line": 5},
            "critical_operation": {"file": "app.py", "line": 8},
            "finding_id": "resolved",
            "origin": "static",
        },
        {
            "repo_url": "https://example.invalid/synthetic",
            "commit": "synthetic-commit",
            "entry_point": {"file": "app.py", "line": 10},
            "critical_operation": {"file": "app.py", "line": 8},
            "finding_id": "unrelated-entry",
            "origin": "static",
        },
    ]

    result = link_findings_to_route_callgraph(
        candidates,
        program_map,
        source_root=tmp_path,
        sink_patterns=(r"subprocess\.run",),
        max_generated_candidates=1,
    )

    assert len(result.findings) == 1
    assert result.findings[0]["entry_point"] == {"file": "app.py", "line": 5}
    assert result.findings[0]["critical_operation"] == {
        "file": "app.py", "line": 8,
    }
    assert result.evidence[0]["basis"] == "static_call_graph"
    assert result.evidence[0]["path"] == [
        "app.handle_run", "app.execute_job",
    ]
    assert result.evidence[0]["entry"]["methods"] == ["POST"]
    assert result.exploration[0]["candidate"]["finding_id"] == "unrelated-entry"
    assert result.exploration[0]["reason"] == "candidate_entry_not_inside_http_route"
    assert result.summary["resolved_candidate_count"] == 1
    assert result.summary["exploration_candidate_count"] == 1
    assert result.summary["route_sink_generation"]["status"] == "disabled"


@pytest.mark.asyncio
async def test_empty_pool_fallback_generates_identity_bound_python_candidate(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n"
        "import subprocess\n"
        "app = Flask(__name__)\n"
        "@app.post('/run')\n"
        "def handle_run():\n"
        "    return execute_job()\n"
        "def execute_job():\n"
        "    return subprocess.run('echo ok', shell=True)\n",
        encoding="utf-8",
    )
    project = "https://example.invalid/python-empty-fallback"
    program_map = await ProgramModelProvider().build(
        tmp_path,
        project_identity=project,
        commit="synthetic-python-commit",
        task_id="test",
        target_id="synthetic-python-empty-fallback",
        source_snapshot_id="synthetic-python-snapshot",
    )

    result = link_findings_to_route_callgraph(
        [],
        program_map,
        source_root=tmp_path,
        sink_patterns=(r"subprocess\.run",),
        max_generated_candidates=2,
        empty_pool_candidate_template={
            "finding_id": "entry-python-route-fallback",
            "repo_url": project,
            "commit": "synthetic-python-commit",
        },
    )

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding["origin"] == "python_route_sink_empty_pool_fallback"
    assert finding["entry_point"] == {"file": "app.py", "line": 5}
    assert finding["critical_operation"] == {"file": "app.py", "line": 8}
    assert result.evidence[0]["basis"] == (
        "python_ast_route_sink_empty_pool_fallback"
    )
    assert result.evidence[0]["path"] == [
        "app.handle_run", "app.execute_job",
    ]
    assert result.evidence[0]["source_file_hashes"]["app.py"]
    generation = result.summary["route_sink_generation"]
    assert generation["status"] == "used"
    assert generation["generated_candidate_counts_by_origin"][
        "python_route_sink_empty_pool_fallback"
    ] == 1
    assert generation["search"]["python"]["relation_pairs_examined"] == 1

    (tmp_path / "app.py").write_text(
        (tmp_path / "app.py").read_text(encoding="utf-8") + "# changed\n",
        encoding="utf-8",
    )
    stale = link_findings_to_route_callgraph(
        [],
        program_map,
        source_root=tmp_path,
        sink_patterns=(r"subprocess\.run",),
        max_generated_candidates=2,
        empty_pool_candidate_template={
            "finding_id": "entry-python-route-fallback",
            "repo_url": project,
            "commit": "synthetic-python-commit",
        },
    )
    assert stale.findings == ()
    assert stale.summary["route_sink_generation"]["status"] == "no_candidates"
    assert stale.summary["route_sink_generation"]["search"]["python"][
        "identity_mismatch_count"
    ] > 0


@pytest.mark.asyncio
async def test_python_unresolved_candidate_triggers_bounded_route_sink_recovery(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n"
        "import subprocess\n"
        "app = Flask(__name__)\n"
        "@app.post('/run')\n"
        "def handle_run():\n"
        "    return execute_job()\n"
        "def execute_job():\n"
        "    return subprocess.run('echo ok', shell=True)\n"
        "def unrelated():\n"
        "    return 'not the route'\n",
        encoding="utf-8",
    )
    project = "https://example.invalid/python-mislocalized-recovery"
    program_map = await ProgramModelProvider().build(
        tmp_path,
        project_identity=project,
        commit="synthetic-python-commit",
        task_id="test",
        target_id="synthetic",
        source_snapshot_id="synthetic-python-snapshot",
    )

    result = link_findings_to_route_callgraph(
        [{
            "finding_id": "entry-model-pick",
            "repo_url": project,
            "commit": "synthetic-python-commit",
            "origin": "llm",
            "trace": "untrusted model response",
            "reasoning": "must not enter generated candidate",
            "entry_point": {"file": "app.py", "line": 9},
            "critical_operation": {"file": "app.py", "line": 8},
        }],
        program_map,
        source_root=tmp_path,
        sink_patterns=(r"subprocess\.run",),
        max_generated_candidates=1,
    )

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding["origin"] == "python_route_sink_recovery"
    assert finding["entry_point"] == {"file": "app.py", "line": 5}
    assert finding["critical_operation"] == {"file": "app.py", "line": 8}
    assert "trace" not in finding and "reasoning" not in finding
    assert result.exploration[0]["candidate"]["finding_id"] == "entry-model-pick"
    assert result.evidence[0]["basis"] == "python_ast_route_sink_closure"
    assert result.evidence[0]["path"] == [
        "app.handle_run", "app.execute_job",
    ]
    generation = result.summary["route_sink_generation"]
    assert generation["candidate_mode"] == "mislocalized_candidate_recovery"
    assert generation["generated_candidate_count"] == 1
    assert generation["generated_candidate_counts_by_origin"][
        "python_route_sink_recovery"
    ] == 1

    stale_identity = link_findings_to_route_callgraph(
        [{
            "finding_id": "entry-model-pick",
            "repo_url": project,
            "commit": "different-commit",
            "entry_point": {"file": "app.py", "line": 9},
            "critical_operation": {"file": "app.py", "line": 8},
        }],
        program_map,
        source_root=tmp_path,
        sink_patterns=(r"subprocess\.run",),
        max_generated_candidates=1,
    )
    assert stale_identity.findings == ()
    assert stale_identity.summary["route_sink_generation"]["status"] == (
        "identity_mismatch"
    )
    assert stale_identity.summary["route_sink_generation"]["search"]["python"][
        "identity_mismatch_count"
    ] == 1


@pytest.mark.asyncio
async def test_route_linker_rejects_source_changed_after_program_map_build(
    tmp_path: Path,
) -> None:
    source = tmp_path / "app.py"
    source.write_text(
        "@app.post('/run')\n"
        "def handler():\n"
        "    return execute()\n"
        "def execute():\n"
        "    return subprocess.run('ok')\n",
        encoding="utf-8",
    )
    program_map = await ProgramModelProvider().build(
        tmp_path,
        project_identity="synthetic-vulngym-fixture",
        commit="synthetic-commit",
        task_id="test",
        target_id="synthetic",
        source_snapshot_id="synthetic-source-snapshot",
    )
    source.write_text(source.read_text(encoding="utf-8") + "# changed\n")

    result = link_findings_to_route_callgraph(
        [{
            "entry_point": {"file": "app.py", "line": 2},
            "critical_operation": {"file": "app.py", "line": 5},
            "finding_id": "changed-source",
            "origin": "llm",
        }],
        program_map,
        source_root=tmp_path,
        sink_patterns=(r"subprocess\.run",),
    )

    assert result.findings == ()
    assert result.exploration[0]["reason"] == "source_identity_mismatch"


def test_typescript_route_import_callgraph_and_sink_are_identity_bound(
    tmp_path: Path,
) -> None:
    from vulnagent.benchmark.typescript_endpoint_relations import _typescript_entry

    if shutil.which("node") is None or _typescript_entry() is None:
        pytest.skip("workspace-local Node.js TypeScript compiler is unavailable")

    route_source = tmp_path / "routes.ts"
    controller_source = tmp_path / "controller.ts"
    route_source.write_text(
        "import { handleRun } from './controller';\n"
        "const router = { post: (_path: string, ..._handlers: unknown[]) => undefined };\n"
        "function requireAuth(): void {}\n"
        "router.post('/run', requireAuth, handleRun);\n",
        encoding="utf-8",
    )
    controller_source.write_text(
        "export function handleRun(req: any): unknown {\n"
        "  return executeCommand(req.body.command);\n"
        "}\n"
        "function executeCommand(command: string): unknown {\n"
        "  return process.execSync(command);\n"
        "}\n",
        encoding="utf-8",
    )
    file_hashes = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (route_source, controller_source)
    }
    program_map = ProgramMap(snapshot=RepoSnapshot(
        snapshot_id="synthetic-typescript-snapshot",
        project_identity="synthetic-typescript-project",
        commit="synthetic-commit",
        target_dir=str(tmp_path),
        files=("controller.ts", "routes.ts"),
        file_hashes=file_hashes,
        full_file_hashes=file_hashes,
        scanned=True,
    ))
    candidate = {
        "finding_id": "typescript-import-callgraph",
        "repo_url": "https://example.invalid/synthetic",
        "commit": "synthetic-commit",
        "entry_point": {"file": "controller.ts", "line": 1},
        "critical_operation": {"file": "controller.ts", "line": 5},
        "origin": "static",
    }

    linked = link_findings_to_route_callgraph(
        [candidate], program_map, source_root=tmp_path,
        sink_patterns=(r"process\.execSync",),
    )
    assert len(linked.findings) == 1
    assert linked.findings[0]["entry_point"] == {
        "file": "controller.ts", "line": 1,
    }
    assert linked.findings[0]["critical_operation"] == {
        "file": "controller.ts", "line": 5,
    }
    assert linked.evidence[0]["basis"] == "typescript_ast_import_callgraph"
    assert linked.evidence[0]["path"] == [
        "controller.ts::handleRun@1",
        "controller.ts::executeCommand@4",
    ]
    assert linked.summary["route_parser_languages"] == ["python", "typescript"]

    controller_source.write_text(
        controller_source.read_text(encoding="utf-8") + "// changed after snapshot\n",
        encoding="utf-8",
    )
    stale = link_findings_to_route_callgraph(
        [candidate], program_map, source_root=tmp_path,
        sink_patterns=(r"process\.execSync",),
    )
    assert stale.findings == ()
    assert stale.exploration[0]["reason"] == "source_identity_mismatch"
