from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from vulnagent.api.app import create_app
from vulnagent.automation.cli import run_pipeline
from vulnagent.bootstrap import build_research_application
from vulnagent.contracts import Evidence, EvidenceType, FuzzRequest, FuzzResult
from vulnagent.settings import Settings


class RouteEvidenceEngine:
    """Synthetic producer for checking the shared CLI/API Evidence contract."""

    async def run(self, request: FuzzRequest) -> FuzzResult:
        rows = [
            {
                "purpose": "fact_extract",
                "provider": "ollama",
                "model": "installed-local-test",
                "reasoning_effort": "off",
                "max_output_tokens": 512,
                "route_role": "assistant",
                "route_fallback_status": "none",
                "route_degradation": "none",
                "route_data_policy": "local_only",
            },
            {
                "purpose": "action_select",
                "provider": "deepseek",
                "model": "configured-test-model",
                "reasoning_effort": "high",
                "max_output_tokens": 2_048,
                "route_role": "primary",
                "route_fallback_status": "none",
                "route_degradation": "none",
                "route_data_policy": "remote_allowed",
            },
        ]
        evidence = [
            Evidence(
                evidence_id=f"ev-route-{row['purpose']}",
                task_id=request.task_id,
                evidence_type=EvidenceType.TOOL_RESULT,
                source="model_gateway",
                description=f"Synthetic {row['purpose']} route record",
                data={"stage": "model_call", "status": "validated_success", **row},
                reliability=1.0,
                created_by="model_gateway",
            )
            for row in rows
        ]
        return FuzzResult(
            task_id=request.task_id,
            target_id=request.target_id,
            evidence=evidence,
            metadata={
                "analysis_mode": "research",
                "run_id": "synthetic-model-route-run",
                "artifact_directory": "synthetic",
                "stages": {"model_policy": {"status": "active"}},
            },
        )


def test_cli_export_and_api_read_the_same_task_route_evidence(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.c").write_text(
        "int parse_input(const char *data) { return data != 0; }\n",
        encoding="utf-8",
    )
    (project / "CMakeLists.txt").write_text("project(route_fixture C)\n")
    output = tmp_path / "cli-export"
    settings = Settings(
        _env_file=None,
        vulnagent_profile="research",
        llm_provider="mock",
        storage_backend="memory",
        research_workspace_root=str(tmp_path / "research-workspaces"),
    )
    services = build_research_application(
        settings=settings,
        discovery_engine=RouteEvidenceEngine(),
    )

    assert run_pipeline(
        ["--target", str(project), "--out", str(output)],
        services=services,
    ) == 0
    task = json.loads((output / "task.json").read_text(encoding="utf-8"))
    task_id = task["task_id"]
    cli_evidence = json.loads(
        (output / "evidence.json").read_text(encoding="utf-8")
    )
    cli_routes = [
        item for item in cli_evidence
        if item.get("data", {}).get("stage") == "model_call"
    ]

    with TestClient(create_app(services=services)) as client:
        response = client.get(f"/api/tasks/{task_id}/evidence")
    assert response.status_code == 200
    api_routes = [
        item for item in response.json()
        if item.get("data", {}).get("stage") == "model_call"
    ]

    assert len(cli_routes) == 2
    assert {
        item["evidence_id"]: item for item in cli_routes
    } == {
        item["evidence_id"]: item for item in api_routes
    }
    assert {item["data"]["purpose"] for item in api_routes} == {
        "fact_extract", "action_select",
    }
    assert {item["data"]["route_role"] for item in api_routes} == {
        "assistant", "primary",
    }
    assert all("route_degradation" in item["data"] for item in api_routes)
