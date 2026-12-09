from pathlib import Path

from fastapi.testclient import TestClient

from vulnagent.api.app import create_app


def test_health_and_task_workflow() -> None:
    sample = Path(__file__).parents[2] / "samples" / "source_demo"
    with TestClient(create_app()) as client:
        assert client.get("/health").json() == {"status": "ok", "service": "vulnagent"}
        created = client.post(
            "/tasks",
            json={
                "target_path": str(sample),
                "target_type": "source",
                "metadata": {"admitted": True},
            },
        )
        assert created.status_code == 201
        task_id = created.json()["task_id"]
        run = client.post(f"/tasks/{task_id}/run")
        assert run.status_code == 200
        assert run.json()["status"] == "completed"
        assert client.get(f"/tasks/{task_id}").json()["task_id"] == task_id
        assert len(client.get(f"/tasks/{task_id}/findings").json()) >= 1
        events = client.get(f"/tasks/{task_id}/events").json()
        assert events[0]["event_type"] == "task_started"
        assert any(item["event_type"] == "evidence_added" for item in events)
        assert client.get(f"/api/tasks/{task_id}/trace").json() == events
        assert client.get(f"/api/tasks/{task_id}/evidence").status_code == 200
        assert client.get(f"/api/tasks/{task_id}/verifications").status_code == 200
        report = client.get(f"/api/tasks/{task_id}/report")
        assert report.status_code == 200
        assert report.json()["task_id"] == task_id
        assert report.json()["content"]["task"]["status"] == "completed"
        html_report = client.get(f"/api/tasks/{task_id}/report.html")
        assert html_report.status_code == 200
        assert html_report.headers["content-type"].startswith("text/html")
        assert "Content-Security-Policy" in html_report.text
        assert "inline;" in html_report.headers["content-disposition"]
        pdf_report = client.get(f"/api/tasks/{task_id}/report.pdf")
        if pdf_report.status_code == 503:
            # PDF export is optional; JSON and HTML remain usable without the
            # report-export package installed in this environment.
            error = pdf_report.json()
            assert error["code"] == "INTERNAL_ERROR"
            assert "report-export" in error["message"]
        else:
            assert pdf_report.status_code == 200, pdf_report.text
            assert pdf_report.headers["content-type"] == "application/pdf"
            assert pdf_report.content.startswith(b"%PDF-")
            assert "attachment;" in pdf_report.headers["content-disposition"]
