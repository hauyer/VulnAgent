"""W1: VulnGym course-task adapter (self-authored, not a frozen contract).

Reads the course ``input.json`` contract, validates the checked-out target
revision, normalizes course paths to the upstream evaluator's convention and
manages a *neutral* agent workspace that never exposes answer artifacts.

Answer isolation is a first-class boundary here, not a ``cwd`` convention:

- ``answers/`` (reference answers), ``demo/findings.jsonl`` and
  ``demo/run.jsonl`` (the demo agent's complete run), ``vendor/VulnGym``
  (evaluation labels), ``judge.py`` (the task verifier containing the
  ground-truth replay) and the missing ``finding.schema.json`` are treated as
  hard leaks.
- ``CourseWorkspace.verify_isolation()`` walks the *actual* workspace tree
  and reports every matching path; the ``discover`` stage refuses to run when
  the report is not clean.  Only a workspace whose visible tree has been
  enumerated can claim logical isolation.

The course judge and the VulnGym ground truth are evaluator-side inputs:
they are consumed only by the ``evaluate`` stage and never copied into the
workspace that the ``discover`` stage sees.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# path normalization (kept in lockstep with VulnGym/examples/evaluate.py)
# ---------------------------------------------------------------------------

_LEADING_DOT_SLASH = re.compile(r"^(?:\./)+")
_MULTI_SLASH = re.compile(r"/+")


def normalize_course_path(p: str) -> str:
    """Canonicalize a course path for equality and containment checks.

    - convert backslashes to forward slashes,
    - strip one or more leading ``./``,
    - collapse repeated slashes,
    - do NOT lowercase (target filesystems are case-sensitive).

    Matches the upstream evaluator's ``normalize_path`` policy so that the
    exported ``findings.jsonl`` uses the same comparison key.
    """
    if not isinstance(p, str):
        return ""
    p = p.replace("\\", "/")
    p = _LEADING_DOT_SLASH.sub("", p)
    p = _MULTI_SLASH.sub("/", p)
    return p


def normalize_commit(c: str) -> str:
    return c.strip().lower() if isinstance(c, str) else ""


def normalize_repo(r: str) -> str:
    """Normalize a repo URL the same way the upstream evaluator keys it."""
    if not isinstance(r, str):
        return ""
    r = r.strip()
    if r.endswith(".git"):
        r = r[:-4]
    if r.endswith("/"):
        r = r[:-1]
    return r


# ---------------------------------------------------------------------------
# course input contract (public, from the task directory)
# ---------------------------------------------------------------------------


class CourseInput(BaseModel):
    """The single file the course passes to the agent (``input.json``)."""

    repo_url: str
    commit: str
    project: str
    source_tree: dict[str, Any] = Field(default_factory=dict)
    service: dict[str, Any] = Field(default_factory=dict)


class CourseWorkspaceLayout:
    """Stable sub-directory names for a course run artifact tree."""

    PREPARE = "prepare"
    DISCOVER = "discover"
    EXPORT = "export"
    EVALUATE = "evaluate"


# ---------------------------------------------------------------------------
# isolation
# ---------------------------------------------------------------------------

# Hard-leak path suffixes: any of these present under the workspace root
# means the workspace exposes an answer artifact.
ISOLATED_PATH_SUFFIXES: tuple[tuple[str, ...], ...] = (
    ("answers",),
    ("demo", "findings.jsonl"),
    ("demo", "run.jsonl"),
    ("vendor", "VulnGym"),
    ("judge.py",),
    ("finding.schema.json",),
    ("exploitgym_gt.py",),
    ("wasm3_gt.py",),
)

# Substrings that must never appear in any visible relative path.
ISOLATED_SUBSTRINGS: tuple[str, ...] = (
    "vendor/VulnGym",
    "exploitgym_gt",
    "wasm3_gt",
    "ground_truth",
    "answers/01-vulngym",
)


class IsolationReport(BaseModel):
    clean: bool
    violations: list[str] = Field(default_factory=list)
    visible_relative_paths: list[str] = Field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return self.model_dump()


@dataclass(slots=True)
class CourseWorkspace:
    """Neutral workspace for one course task run.

    Args:
        root: artifact root for this run (e.g. ``artifacts/experiments/
            course-vulngym-<run_id>``).  ``prepare/`` holds the public input
            and environment facts; the agent workspace lives under it.
        source_tree: checked-out target source root (the white-box tree).
        repo_url / commit / project: public task identity used for validation.
        agent_workspace_dir: sub-directory handed to the agent (default
            ``discover/agent_workspace``).
    """

    root: Path
    source_tree: Path
    repo_url: str
    commit: str
    project: str
    agent_workspace_dir: Path = field(default_factory=lambda: Path("discover/agent_workspace"))

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        self.source_tree = Path(self.source_tree)

    # -- layout helpers ------------------------------------------------

    def prepare_dir(self) -> Path:
        return self.root / CourseWorkspaceLayout.PREPARE

    def discover_dir(self) -> Path:
        return self.root / CourseWorkspaceLayout.DISCOVER

    def export_dir(self) -> Path:
        return self.root / CourseWorkspaceLayout.EXPORT

    def evaluate_dir(self) -> Path:
        return self.root / CourseWorkspaceLayout.EVALUATE

    def agent_workspace(self) -> Path:
        path = self.root / self.agent_workspace_dir
        return path

    # -- setup ---------------------------------------------------------

    def ensure_layout(self) -> None:
        for directory in (
            self.prepare_dir(),
            self.discover_dir(),
            self.export_dir(),
            self.evaluate_dir(),
            self.agent_workspace(),
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def write_public_input(self, course_input: CourseInput) -> Path:
        target = self.prepare_dir() / "input.json"
        target.write_text(
            json.dumps(course_input.model_dump(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return target

    # -- isolation -----------------------------------------------------

    def verify_isolation(self) -> IsolationReport:
        """Walk the actual visible tree and report every hard-leak match.

        Only the *agent-visible* portion is checked: the prepare/export/
        evaluate dirs may legitimately hold course output, but the discover
        workspace must not.  For a strong check we also walk the whole root
        and flag answer artifacts anywhere inside it.
        """
        violations: list[str] = []
        visible: list[str] = []

        def walk(root: Path) -> None:
            if not root.exists():
                return
            for child in sorted(root.rglob("*")):
                if not child.is_file() and not child.is_dir():
                    continue
                rel = child.relative_to(root).as_posix()
                if child.is_file():
                    visible.append(rel)
                norm = normalize_course_path(rel)
                if any(seq and self._matches_sequence(norm, seq) for seq in ISOLATED_PATH_SUFFIXES):
                    violations.append(rel)
                if any(term in norm for term in ISOLATED_SUBSTRINGS):
                    violations.append(rel)

        # The agent workspace itself must be clean.
        agent_ws = self.agent_workspace()
        agent_ws.mkdir(parents=True, exist_ok=True)
        walk(agent_ws)

        # The run root as a whole must not contain answer artifacts either.
        walk(self.root)

        deduped = sorted(set(violations))
        return IsolationReport(
            clean=not deduped,
            violations=deduped,
            visible_relative_paths=sorted(set(visible)),
        )

    @staticmethod
    def _matches_sequence(norm_path: str, sequence: tuple[str, ...]) -> bool:
        parts = [p for p in norm_path.split("/") if p]
        if len(parts) < len(sequence):
            return False
        return tuple(parts[-len(sequence):]) == sequence

    # -- environment facts ---------------------------------------------

    def snapshot_environment(
        self,
        *,
        docker_available: bool | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record environment facts that make a run reproducible."""
        facts: dict[str, Any] = {
            "repo_url": self.repo_url,
            "commit": self.commit,
            "project": self.project,
            "source_tree": str(self.source_tree),
            "source_tree_sha256": self._sha256_of_tree(self.source_tree),
            "workspace_root": str(self.root),
            "docker_available": docker_available,
        }
        if extra:
            facts.update(extra)
        return facts

    @staticmethod
    def _sha256_of_tree(root: Path) -> str:
        """Cheap deterministic tree fingerprint over file (path, bytes)."""
        hasher = hashlib.sha256()
        if not root.is_dir():
            return hasher.hexdigest()
        for child in sorted(root.rglob("*")):
            if not child.is_file():
                continue
            rel = child.relative_to(root).as_posix().encode("utf-8", "replace")
            hasher.update(rel)
            try:
                hasher.update(child.read_bytes())
            except OSError:
                continue
        return hasher.hexdigest()


def load_course_input(path: str | Path) -> CourseInput:
    """Parse and validate the public course ``input.json``."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return CourseInput(**raw)


def verify_target_revision(source_tree: str | Path, expected_commit: str) -> tuple[bool, str]:
    """Verify the checked-out source tree matches the declared commit.

    Returns ``(ok, detail)``; ``detail`` carries the actual HEAD when it
    differs or an explanation when the tree has no git metadata.
    """
    root = Path(source_tree)
    head_file = root / ".git" / "HEAD"
    if not root.is_dir():
        return False, "source tree missing"
    if not (root / ".git").exists():
        return False, "source tree has no git metadata (checkout not performed)"
    try:
        # prefer git when available; fall back to the HEAD ref file
        import subprocess

        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode == 0:
            head = result.stdout.strip()
        else:
            head = head_file.read_text(encoding="utf-8", errors="replace").strip()
            if head.startswith("ref: "):
                ref_path = root / ".git" / head[len("ref: "):]
                head = ref_path.read_text(encoding="utf-8", errors="replace").strip() if ref_path.exists() else ""
    except Exception as error:  # pragma: no cover - platform specific
        return False, f"git resolution failed: {type(error).__name__}"
    if normalize_commit(head) != normalize_commit(expected_commit):
        return False, f"HEAD={head} != declared {expected_commit}"
    return True, head


__all__ = [
    "CourseInput",
    "CourseWorkspace",
    "CourseWorkspaceLayout",
    "IsolationReport",
    "ISOLATED_PATH_SUFFIXES",
    "ISOLATED_SUBSTRINGS",
    "load_course_input",
    "normalize_commit",
    "normalize_course_path",
    "normalize_repo",
    "verify_target_revision",
]
