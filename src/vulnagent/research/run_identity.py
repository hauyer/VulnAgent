"""Stage P0-7: run identity & workspace isolation (roadmap 2026-10-14 P0-7).

Every run gets a unique, non-shared workspace and an identity record that
binds the target source, harness, build/sanitizer config and seed corpus.
Resuming a checkpoint whose identity drifted is refused instead of silently
continuing.

W0 (2026-10-16): the record now also carries the environment needed to answer
"which code, which target, which toolchain/image, which model, under which
authorization produced this run".  These fields are OPTIONAL and default to an
empty/"unavailable" value -- a missing piece is recorded honestly, never
fabricated.  Secrets, API keys and raw provider URLs are NEVER written.
"""

from __future__ import annotations

import hashlib
import json
import logging
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

__all__ = [
    "RunIdentity",
    "build_run_identity",
    "build_research_run_record",
    "run_workspace",
    "verify_identity",
    "write_run_identity_json",
    "collect_code_identity",
]

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RunIdentity:
    """What makes one run reproducible and resumable.

    The first seven fields are the core reproducibility identity used by
    checkpoint drift checks.  The W0 environment fields are informational and
    default to empty (unavailable) so existing callers are unaffected.
    """

    run_id: str
    episode_id: str
    target_hash: str
    harness_hash: str
    build_config: str
    sanitizer: str
    seed_corpus_hash: str
    # --- W0 environment identity (all optional, never fabricated) ---------
    timestamp: str = ""
    code_commit: str = ""
    code_dirty: bool = False
    code_tree_hash: str = ""
    target_name: str = ""
    target_version: str = ""
    target_url: str = ""
    target_commit: str = ""
    toolchain: tuple[str, ...] = ()
    image: str = ""
    image_digest: str = ""
    llm_model: str = ""
    llm_provider: str = ""
    analysis_mode: str = ""
    profile: str = ""
    execute_enabled: bool = False
    model_generation_enabled: bool = False
    network_enabled: bool = False
    authorization_source: str = ""


def build_run_identity(
    *,
    run_id: str,
    episode_id: str,
    target_hash: str,
    harness_hash: str,
    build_config: str,
    sanitizer: str,
    seed_corpus_hash: str,
) -> RunIdentity:
    """Build the core reproducibility identity (backward compatible)."""
    return RunIdentity(
        run_id=run_id,
        episode_id=episode_id,
        target_hash=target_hash,
        harness_hash=harness_hash,
        build_config=build_config,
        sanitizer=sanitizer,
        seed_corpus_hash=seed_corpus_hash,
    )


def run_workspace(base: str | Path, identity: RunIdentity) -> Path:
    """Unique, non-shared workspace for this run+episode."""
    ws = Path(base) / "artifacts" / "runs" / identity.run_id / "episodes" / identity.episode_id
    ws.mkdir(parents=True, exist_ok=False)  # fail if it already exists
    return ws


def verify_identity(expected: RunIdentity, actual: RunIdentity) -> list[str]:
    """Return drifted CORE identity fields (empty = safe to resume)."""
    drift: list[str] = []
    for field_name in (
        "run_id", "episode_id", "target_hash", "harness_hash",
        "build_config", "sanitizer", "seed_corpus_hash",
    ):
        if getattr(expected, field_name) != getattr(actual, field_name):
            drift.append(field_name)
    return drift


def collect_image_digest(image: str) -> str:
    """Best-effort docker image digest/ID for reproducibility.

    Returns the image ``Id`` (``sha256:...``) on success, or ``unavailable:<reason>``
    when docker is absent or the image is not present -- NEVER an empty string and
    never a fabricated digest.
    """
    if not image:
        return "unavailable:empty_image_name"
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True, text=True, timeout=20,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
        return f"unavailable:inspect_rc={res.returncode}"
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable:{type(exc).__name__}"


def collect_code_identity(repo_root: str | Path) -> dict:
    """Best-effort identity of the VulnAgent code that produced this run.

    Returns ``{commit, dirty, tree_hash}``.  Any failure (no git, not a repo,
    timeout) degrades to empty strings / ``dirty=False`` rather than raising --
    a research run must not abort because the identity probe could not run.
    The dirty tree hash is the content fingerprint of ``git diff HEAD`` so a
    dirty workspace is still explicitly recorded as replayable-with-caveat.
    """
    out = {"commit": "", "dirty": False, "tree_hash": ""}
    root = Path(repo_root)
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(root), capture_output=True,
            text=True, timeout=10,
        )
        if commit.returncode == 0:
            out["commit"] = commit.stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=str(root), capture_output=True,
            text=True, timeout=10,
        )
        if status.returncode == 0 and status.stdout.strip():
            out["dirty"] = True
            # Content fingerprint of the working-tree changes (staged+unstaged).
            diff = subprocess.run(
                ["git", "diff", "HEAD"], cwd=str(root), capture_output=True,
                text=True, timeout=10,
            )
            if diff.returncode == 0:
                out["tree_hash"] = hashlib.sha256(
                    diff.stdout.encode("utf-8", errors="replace")
                ).hexdigest()[:16]
    except (OSError, subprocess.SubprocessError) as exc:
        logger.info("code identity probe unavailable: %s", exc)
    return out


def build_research_run_record(
    *,
    run_id: str,
    target_hash: str,
    harness_hash: str,
    build_config: str,
    sanitizer: str,
    seed_corpus_hash: str,
    target_name: str = "",
    target_version: str = "",
    target_url: str = "",
    target_commit: str = "",
    toolchain: tuple[str, ...] = (),
    image: str = "",
    image_digest: str = "",
    llm_model: str = "",
    llm_provider: str = "",
    analysis_mode: str = "",
    profile: str = "",
    execute_enabled: bool = False,
    model_generation_enabled: bool = False,
    network_enabled: bool = False,
    authorization_source: str = "",
    repo_root: str | Path | None = None,
) -> RunIdentity:
    """Assemble the full W0 run identity for a research discovery run.

    ``repo_root`` triggers :func:`collect_code_identity`; pass ``None`` (or an
    unreadable path) to leave code identity as unavailable.
    """
    code = collect_code_identity(repo_root) if repo_root else {
        "commit": "", "dirty": False, "tree_hash": "",
    }
    return RunIdentity(
        run_id=run_id,
        episode_id=run_id,
        target_hash=target_hash,
        harness_hash=harness_hash,
        build_config=build_config,
        sanitizer=sanitizer,
        seed_corpus_hash=seed_corpus_hash,
        timestamp=datetime.now(timezone.utc).isoformat(),
        code_commit=code["commit"],
        code_dirty=code["dirty"],
        code_tree_hash=code["tree_hash"],
        target_name=target_name,
        target_version=target_version,
        target_url=target_url,
        target_commit=target_commit,
        toolchain=tuple(toolchain),
        image=image,
        image_digest=image_digest,
        llm_model=llm_model,
        llm_provider=llm_provider,
        analysis_mode=analysis_mode,
        profile=profile,
        execute_enabled=execute_enabled,
        model_generation_enabled=model_generation_enabled,
        network_enabled=network_enabled,
        authorization_source=authorization_source,
    )


def write_run_identity_json(path: str | Path, identity: RunIdentity) -> Path:
    """Persist the identity as UTF-8 (no BOM) JSON next to the run artifacts."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = asdict(identity)
    data["toolchain"] = list(identity.toolchain)
    p.write_text(
        json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
        newline="\n",
    )
    return p
