from __future__ import annotations

from pathlib import Path

from vulnagent.benchmark.course_vulngym_localize import (
    expand_typescript_route_controller_findings,
)


def test_route_controller_service_fallback(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "packages/server/src/routes/leads").mkdir(parents=True)
    (root / "packages/server/src/controllers/leads").mkdir(parents=True)
    (root / "packages/server/src/services/leads").mkdir(parents=True)

    (root / "packages/server/src/routes/leads/index.ts").write_text(
        "import express from 'express'\n"
        "import leadsController from '../../controllers/leads'\n"
        "const router = express.Router()\n"
        "router.post('/', leadsController.createLeadInChatflow)\n"
        "export default router\n",
        encoding="utf-8",
    )
    (root / "packages/server/src/controllers/leads/index.ts").write_text(
        "import leadsService from '../../services/leads'\n"
        "const createLeadInChatflow = async (req, res) => {\n"
        "  try {\n"
        "    if (!req.body) { throw new Error('missing') }\n"
        "    const apiResponse = await leadsService.createLead(req.body)\n"
        "    return res.json(apiResponse)\n"
        "  } catch (error) { next(error) }\n"
        "}\n"
        "export default { createLeadInChatflow }\n",
        encoding="utf-8",
    )
    (root / "packages/server/src/services/leads/index.ts").write_text(
        "const createLead = async (body) => {\n"
        "  try {\n"
        "    const newLead = new Lead()\n"
        "    Object.assign(newLead, body)\n"
        "    const appServer = getRunningExpressApp()\n"
        "    const lead = appServer.AppDataSource.getRepository(Lead).create(newLead)\n"
        "    const dbResponse = await appServer.AppDataSource.getRepository(Lead).save(lead)\n"
        "    return dbResponse\n"
        "  } catch (error) { throw error }\n"
        "}\n"
        "export default { createLead }\n",
        encoding="utf-8",
    )

    public = {
        "repo_url": "https://github.com/example/repo",
        "commit": "a" * 40,
        "vuln_title": "Mass assignment in /api/v1/leads",
        "entry_id": "entry-test",
    }
    findings = expand_typescript_route_controller_findings(
        public, [], root, limit=20,
    )
    assert findings
    assert any(
        item["entry_point"]["file"].endswith("controllers/leads/index.ts")
        and item["critical_operation"]["file"].endswith("services/leads/index.ts")
        and item["critical_operation"]["line"] >= 4
        for item in findings
    )
    assert all(item["origin"] == "typescript_route_controller_fallback" for item in findings)
