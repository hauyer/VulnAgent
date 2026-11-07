"""Unit tests for the target-family audit pipeline."""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path

from vulnagent.target_audit import (
    AuditCandidate,
    DedupResult,
    ProbeBundle,
    RepoScanResult,
    TargetDescriptor,
    VerifyResult,
    build_bundle,
    dedup_candidates,
    prepare_probes,
    scan_repository,
)
from vulnagent.target_audit.cli import main
from vulnagent.target_audit.pipeline import run_target_pipeline


def _write(root: Path, relative: str, text: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_java_path_starts_with_is_detected(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/ZipUtil.java",
        """
public class ZipUtil {
    void unzip(Path base, String name) {
        Path target = base.resolve(name);
        if (!target.startsWith(base)) {
            throw new IllegalArgumentException("zip slip");
        }
    }
}
""",
    )
    result = scan_repository(tmp_path)
    hits = [item for item in result.candidates if item.pattern == "path_check_startsWith"]
    assert len(hits) == 1
    assert hits[0].line == 5


def test_java_path_starts_with_normalized_is_not_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/ZipUtil.java",
        """
public class ZipUtil {
    void unzip(Path base, String name) {
        Path target = base.resolve(name).normalize();
        if (!target.startsWith(base)) {
            throw new IllegalArgumentException("zip slip");
        }
    }
}
""",
    )
    result = scan_repository(tmp_path)
    assert not [item for item in result.candidates if item.pattern == "path_check_startsWith"]


def test_xml_parser_without_hardening_is_detected(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/Parser.java",
        """
public class Parser {
    Object read(InputStream in) {
        return new SAXReader().read(in);
    }
}
""",
    )
    result = scan_repository(tmp_path)
    hits = [item for item in result.candidates if item.pattern == "xml_parser_unhardened"]
    assert len(hits) == 1
    assert hits[0].line == 4


def test_xml_parser_with_hardening_is_not_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/Parser.java",
        """
public class Parser {
    Object read(InputStream in) throws Exception {
        SAXReader reader = new SAXReader();
        reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return reader.read(in);
    }
}
""",
    )
    result = scan_repository(tmp_path)
    assert not [item for item in result.candidates if item.pattern == "xml_parser_unhardened"]


def test_unbounded_scanf_and_indexed_copy_are_detected(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "main.c",
        """
#include <stdio.h>
#include <string.h>
char buf[256];
char names[4][256];
int main(void) {
    FILE *f = fopen("x", "r");
    int i = 0;
    fscanf(f, "%s", buf);
    strcpy(names[i], buf);
    fscanf(f, "%255s", buf);
    return 0;
}
""",
    )
    result = scan_repository(tmp_path)
    hits = [item for item in result.candidates if item.pattern == "unbounded_buf_read"]
    subtypes = {item.subtype for item in hits}
    assert "scanf_without_width" in subtypes
    assert "indexed_copy_without_bounds_check" in subtypes
    # The width-limited scanf must not produce a second scanf candidate.
    assert len([item for item in hits if item.subtype == "scanf_without_width"]) == 1


def test_sql_denylist_gap_is_detected(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "include/sql.class.php",
        """
<?php
function CheckSql($s) {
    $notallow1 = "[^0-9a-z@\\._-]{1,}(union|sleep|benchmark|load_file|outfile)[^0-9a-z@\\.-]{1,}";
    if (preg_match($notallow1, $s)) { exit(); }
}
""",
    )
    result = scan_repository(tmp_path)
    hits = [item for item in result.candidates if item.subtype == "sql_denylist_gap"]
    assert len(hits) == 1
    assert "intersect" in hits[0].missing
    assert "except" in hits[0].missing


def test_sql_denylist_gap_is_not_flagged_when_set_ops_are_present(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "include/sql.class.php",
        """
<?php
function CheckSql($s) {
    $notallow1 = "(union|sleep|benchmark|load_file|outfile|intersect|except)";
    if (preg_match($notallow1, $s)) { exit(); }
}
""",
    )
    result = scan_repository(tmp_path)
    assert not [item for item in result.candidates if item.subtype == "sql_denylist_gap"]


def test_sql_sibling_guard_gap_is_detected(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "comment/api/index.php",
        """
<?php
$type = (isset($type) && is_numeric($type)) ? $type : 1;
$id = is_numeric($id) ? $id : 0;
$uname = $row['username'];
$sql1 = "select * from t where type=$type and id=$id";
$rs1 = $dsql->GetOne($sql1);
$sql2 = "select * from m where username='$uname'";
$rs2 = $dsql->GetOne($sql2);
""",
    )
    result = scan_repository(tmp_path)
    hits = [item for item in result.candidates if item.subtype == "sql_sibling_guard_gap"]
    assert len(hits) == 1
    assert hits[0].line == 8
    assert "$uname" in hits[0].extra["variables"]


def test_java_authorization_annotation_gap_is_detected(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/DemoController.java",
        """
@RestController
public class DemoController {
    @PreAuthorize("@ss.hasPermi('demo:add')")
    @PostMapping("/add")
    public void add() {
    }

    @PostMapping("/delete")
    public void delete() {
    }
}
""",
    )
    result = scan_repository(tmp_path)
    hits = [item for item in result.candidates if item.subtype == "authorization_annotation_gap"]
    assert len(hits) == 1
    assert hits[0].line == 9


def test_scan_cli_writes_json(tmp_path: Path) -> None:
    _write(tmp_path, "src/Parser.java", "class P { Object x(){ return new SAXReader(); } }\n")
    output = tmp_path / "out"
    assert main(["scan", "--repo", str(tmp_path), "--output", str(output)]) == 0
    payload = json.loads((output / "scan.json").read_text(encoding="utf-8"))
    assert payload["candidate_count"] == 1
    assert payload["pattern_counts"]["xml_parser_unhardened"] == 1


def test_probe_without_assets_fails_closed(tmp_path: Path) -> None:
    _write(tmp_path, "foo.c", 'int main(){char b[8]; scanf("%s", b); return 0;}\n')
    scan = scan_repository(tmp_path)
    target = TargetDescriptor(name="fixture", repo_root=str(tmp_path), family="c")
    bundle = prepare_probes(target, scan.candidates, tmp_path / "out")
    assert bundle.cases == []
    assert bundle.skipped
    assert all("reason" in item for item in bundle.skipped)


def test_static_pipeline_and_bundle_are_fail_closed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo,
        "include/sql.class.php",
        """
<?php
function CheckSql($s) {
    $notallow1 = "(union|sleep|benchmark|load_file|outfile)";
    if (preg_match($notallow1, $s)) { exit(); }
}
""",
    )
    target = TargetDescriptor(name="fixture", repo_root=str(repo), family="php")
    summary = run_target_pipeline(
        target,
        tmp_path / "out",
        skip_dedup=True,
        static_only=True,
    )
    assert summary["scan_candidates"] == 1
    verify = json.loads((tmp_path / "out" / "e2e_fixture" / "verify.json").read_text(encoding="utf-8"))
    assert verify["cases"][0]["status"] == "static_confirmed"
    form = (tmp_path / "out" / "e2e_fixture" / "bundle" / "FORM.md").read_text(encoding="utf-8")
    assert "SUBMISSION_STATUS=NOT_SENT" in form
    assert "CNVD/CNNVD: `unknown`" in form


def test_dedup_offline_stays_unknown(tmp_path: Path) -> None:
    def offline(url: str, timeout: float) -> dict[str, object]:
        raise urllib.error.URLError("offline in test")

    candidates = [
        AuditCandidate(
            pattern="xml_parser_unhardened",
            subtype="dom4j SAXReader",
            path="a.java",
            line=1,
            function="f",
            language="java",
            evidence="new SAXReader()",
            missing="hardening",
            reason="test",
        )
    ]
    result = dedup_candidates("fixture", candidates, tmp_path / "out", transport=offline)
    assert result.status == "degraded"
    assert result.conclusion == "unknown"
    assert result.cnvd_status == "unknown"
    assert all(item.status == "unreachable" for item in result.queries)


def test_bundle_never_reports_external_actions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    candidate = AuditCandidate(
        pattern="path_check_startsWith",
        subtype="prefix_without_canonicalisation",
        path="ZipUtil.java",
        line=10,
        function="unzip",
        language="java",
        evidence="target.startsWith(base)",
        missing="normalize",
        reason="test",
    )
    scan = RepoScanResult(root=str(repo), candidates=[candidate], files_scanned=1)
    probe = ProbeBundle(target="fixture", status="static_only")
    verify = VerifyResult(target="fixture", status="unverified")
    dedup = DedupResult(
        target="fixture",
        status="skipped",
        conclusion="unknown",
        cnvd_status="unknown",
    )
    target = TargetDescriptor(name="fixture", repo_root=str(repo), family="java")
    index = build_bundle(target, scan, probe, verify, dedup, tmp_path / "out")
    assert index["submission_status"] == "NOT_SENT"
    assert index["external_actions"] == []
    form = (tmp_path / "out" / "bundle" / "FORM.md").read_text(encoding="utf-8")
    assert "No platform, vendor, or mailing list was contacted" in form
