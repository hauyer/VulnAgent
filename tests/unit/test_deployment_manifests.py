"""Deployment manifest tests."""

from __future__ import annotations

from pathlib import Path


class TestDeploymentManifests:
    def test_docker_compose_exists(self) -> None:
        p = Path("deploy/docker-compose.yml")
        assert p.exists()
        content = p.read_text(encoding="utf-8")
        assert "vulnagent-api" in content
        assert "fuzz-worker" in content

    def test_k8s_manifest_exists(self) -> None:
        p = Path("deploy/k8s/deployment.yaml")
        assert p.exists()
        content = p.read_text(encoding="utf-8")
        assert "Deployment" in content
        assert "HorizontalPodAutoscaler" in content
