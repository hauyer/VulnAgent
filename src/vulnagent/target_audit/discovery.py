"""Target discovery heuristics.

Discovery is deliberately conservative: it ranks local directories that look
like source repositories with parsers/upload/entry points, but it does not
claim that a target is "domestic" or that it is safe to execute.  Execution
authorization remains an operator decision.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

from .models import TargetDescriptor
from .source import LANGUAGE_BY_SUFFIX, language_for

_ENTRY_TOKENS = (
    "main",
    "index",
    "controller",
    "api",
    "upload",
    "install",
    "parser",
    "parse",
    "unzip",
    "extract",
    "archive",
    "zip",
    "xml",
    "pack",
    "merge",
    "read",
    "loader",
)

_FAMILY_BY_HUNT = {
    "php": "php-web",
    "ofd": "java-ofd",
    "ofd2": "java-ofd",
    "java": "java-framework",
    "firmware": "native-parser",
}

_CJK = re.compile(r"[\u4e00-\u9fff]")

CANONICAL_TARGETS: tuple[dict[str, str], ...] = (
    {
        "name": "seacms",
        "family": "php-web",
        "relative": "artifacts/cnvd_hunt_php_2026-11-07/src",
    },
    {
        "name": "ofdrw",
        "family": "java-ofd",
        "relative": "artifacts/cnvd_hunt_ofd2_2026-11-07/src",
    },
    {
        "name": "rkdeveloptool",
        "family": "native-parser",
        "relative": "artifacts/cnvd_hunt_firmware_2026-11-07/src",
    },
    {
        "name": "java",
        "family": "java-framework",
        "relative": "artifacts/cnvd_hunt_java_2026-11-07/src",
    },
)


def _source_stats(root: Path) -> tuple[dict[str, int], float | None, int]:
    counts: dict[str, int] = {}
    newest: float | None = None
    total = 0
    for path in root.rglob("*"):
        try:
            if not path.is_file():
                continue
            language = language_for(path)
            if language is None:
                continue
            counts[language] = counts.get(language, 0) + 1
            total += 1
            mtime = path.stat().st_mtime
            newest = mtime if newest is None else max(newest, mtime)
        except OSError:
            continue
    return counts, newest, total


def _entry_hits(root: Path) -> list[str]:
    hits: list[str] = []
    for path in root.rglob("*"):
        try:
            if not path.is_file() or language_for(path) is None:
                continue
        except OSError:
            continue
        lowered = path.name.lower()
        if any(token in lowered for token in _ENTRY_TOKENS):
            hits.append(path.relative_to(root).as_posix())
            if len(hits) >= 12:
                break
    return hits


def _member_repos(root: Path) -> list[Path]:
    children = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        if any(language_for(path) for path in child.rglob("*") if path.is_file()):
            children.append(child)
    if children:
        return children
    return [root]


def _cjk_sample(root: Path, limit: int = 40) -> tuple[int, int]:
    """Count sampled source files that contain CJK characters.

    This is the only offline proxy for "domestic origin" we use.  It is a weak
    signal and is reported as such; it never authorises execution.
    """

    with_cjk = 0
    sampled = 0
    for path in root.rglob("*"):
        try:
            if not path.is_file() or language_for(path) is None:
                continue
            if path.stat().st_size > 200_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        sampled += 1
        if _CJK.search(text):
            with_cjk += 1
        if sampled >= limit:
            break
    return with_cjk, sampled


def _family_for(counts: dict[str, int], slug: str) -> str:
    if not counts:
        return "unknown"
    dominant = max(counts, key=lambda key: counts[key])
    suffix = slug.split("_")[-1]
    if dominant == "php":
        return "php-web"
    if dominant == "java":
        return "java-ofd" if suffix in {"ofd", "ofd2"} else "java-framework"
    if dominant in {"c", "cpp"}:
        return "native-parser"
    if dominant == "python":
        return "python-tool"
    return _FAMILY_BY_HUNT.get(suffix, "unknown")


def describe_target(
    name: str,
    repo_root: Path,
    family: str | None = None,
    date_tag: str | None = None,
) -> TargetDescriptor:
    counts, newest, total = _source_stats(repo_root)
    if family is None:
        family = _family_for(counts, name)
    hits = _entry_hits(repo_root)
    reasons = [
        f"{total} source files",
        "languages: " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())),
    ]
    if hits:
        reasons.append("entry/parser-like files: " + ", ".join(hits[:6]))
    score = total
    score += 4 * sum(1 for token in ("parser", "parse", "unzip", "extract", "upload") if any(token in hit.lower() for hit in hits))
    score += min(20, len(hits))

    with_cjk, sampled = _cjk_sample(repo_root)
    if sampled:
        reasons.append(f"chinese-language markers: {with_cjk}/{sampled} sampled files")
        score += int(20 * with_cjk / sampled)

    if newest is not None:
        newest_text = time.strftime("%Y-%m-%d", time.localtime(newest))
        reasons.append(f"newest source file: {newest_text}")
        if date_tag:
            try:
                age_days = time.mktime(time.strptime(date_tag, "%Y-%m-%d")) - newest
            except ValueError:
                age_days = None
            if age_days is not None:
                if age_days <= 7 * 86400:
                    reasons.append("recent update (<=7 days before the audit date)")
                    score += 15
                elif age_days <= 30 * 86400:
                    reasons.append("recent update (<=30 days before the audit date)")
                    score += 8

    return TargetDescriptor(
        name=name,
        repo_root=str(repo_root.resolve()),
        family=family,
        score=score,
        reasons=reasons,
        language_counts=counts,
        newest_mtime=newest,
        members=[str(member.resolve()) for member in _member_repos(repo_root)],
    )


def discover_targets(workspace: str | Path, date_tag: str) -> list[TargetDescriptor]:
    """Rank ``artifacts/*_<date>/src`` trees by source and entry-point density."""

    root = Path(workspace).resolve()
    found: list[TargetDescriptor] = []
    artifacts = root / "artifacts"
    if not artifacts.is_dir():
        return found
    pattern = re.compile(rf"^(?P<slug>.+?)_(?P<date>\d{{4}}-\d{{2}}-\d{{2}})$")
    for hunt_dir in sorted(artifacts.iterdir()):
        if not hunt_dir.is_dir():
            continue
        match = pattern.match(hunt_dir.name)
        if not match or match.group("date") != date_tag:
            continue
        src = hunt_dir / "src"
        if not src.is_dir():
            continue
        slug = match.group("slug")
        found.append(describe_target(slug, src, None, date_tag))
    found.sort(key=lambda item: (-item.score, item.name))
    return found


def canonical_targets(workspace: str | Path) -> tuple[list[TargetDescriptor], list[str]]:
    """Resolve the four frozen 2026-11-07 regression targets."""

    root = Path(workspace).resolve()
    targets: list[TargetDescriptor] = []
    missing: list[str] = []
    for entry in CANONICAL_TARGETS:
        repo_root = root / entry["relative"]
        if not repo_root.is_dir():
            missing.append(f"{entry['name']}: {repo_root}")
            continue
        targets.append(describe_target(entry["name"], repo_root, entry["family"]))
    return targets, missing


def utc_plus_8_now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
