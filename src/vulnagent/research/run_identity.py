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
    "collect_target_identity",
    "collect_vuln_source_snapshot",
    "collect_target_input_constraints_identity",
    "collect_model_identity",
]

logger = logging.getLogger(__name__)

from vulnagent.llm.base import normalize_provider_identity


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
    harness_generation_requested: bool = False
    harness_model_call_count: int = 0
    llm_seed_generation_enabled: bool = True
    llm_seed_generation_call_count: int = 0
    network_enabled: bool = False
    authorization_source: str = ""
    # --- R9 reproducibility extension (all optional, never fabricated) ---
    # Reference to the complete content manifest (incl. untracked files);
    # code_tree_hash above is the legacy git-diff-HEAD fingerprint.
    code_manifest_path: str = ""
    code_manifest_tree_hash: str = ""
    # Target source identity: when the target has no known git commit we keep
    # the downloaded source archive path plus a full tree hash and mark
    # target_commit_known=False.
    target_archive_path: str = ""
    target_commit_known: bool = True
    target_tree_hash: str = ""
    target_repo_root: str = ""
    target_dirty: bool = False
    # Vuln-source snapshot anchor recorded at ingest/build time. Keys are
    # relative to the snapshot root; ``status=missing`` is fail-closed and is
    # never accompanied by empty per-file hash strings.
    vuln_sources: tuple[str, ...] = ()
    vuln_sources_sha256: dict[str, str] = field(default_factory=dict)
    vuln_source_identity_status: str = "unavailable"
    vuln_source_identity_reason: str = ""
    # Model identity beyond the bare tag: digest (sha256 modelfile digest or
    # "unknown"), sampling params, prompt/template identity and call path.
    model_digest: str = ""
    model_params: dict = field(default_factory=dict)
    model_template: str = ""
    model_invocation: str = ""
    research_random_seed: int | None = None
    # WP0-F: bind research artifacts to the formal Task and its absolute
    # execution envelope. Empty values mean unavailable, never inferred.
    task_id: str = ""
    task_execution_schema: str = ""
    task_execution_started_at: str = ""
    task_deadline_at: str = ""
    requested_task_budget_seconds: int | None = None
    # Stable, secret-free execution configuration. Workspace host paths are
    # intentionally omitted; mutable project state has its own content hashes.
    runner_identity_status: str = "unavailable"
    runner_identity: dict[str, object] = field(default_factory=dict)
    runner_identity_sha256: str = ""
    # Explicit, owner-supplied input recipes that influence generated probes.
    target_input_constraints_status: str = "unavailable"
    target_input_constraints_sha256: str = ""


def collect_vuln_source_snapshot(source_root: str | Path) -> dict[str, object]:
    """Hash a source snapshot at ingest/build time (never post-hoc).

    Returns ``status=available`` with per-file ``sha256`` keyed by paths
    relative to ``source_root``, or ``status=missing`` with a reason.  Missing
    is fail-closed: no empty hash strings are ever returned.
    """
    root = Path(source_root)
    if not root.is_dir():
        return {
            "status": "missing",
            "reason": "source_root_absent",
            "files": {},
            "file_count": 0,
            "tree_hash": "",
        }
    try:
        from vulnagent.research.content_manifest import build_content_manifest

        manifest = build_content_manifest(root)
    except Exception as exc:  # noqa: BLE001 - fail closed and keep the reason
        return {
            "status": "missing",
            "reason": f"manifest_failed:{type(exc).__name__}",
            "files": {},
            "file_count": 0,
            "tree_hash": "",
        }
    files: dict[str, str] = {}
    for item in manifest.get("files", []):
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "")
        digest = str(item.get("sha256") or "").lower()
        if path and digest:
            files[path] = digest
    if not files:
        return {
            "status": "missing",
            "reason": "no_source_files",
            "files": {},
            "file_count": 0,
            "tree_hash": str(manifest.get("tree_hash") or ""),
        }
    return {
        "status": "available",
        "reason": "",
        "files": files,
        "file_count": len(files),
        "tree_hash": str(manifest.get("tree_hash") or ""),
    }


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
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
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
            text=True, encoding="utf-8", errors="replace", timeout=10,
        )
        if commit.returncode == 0:
            out["commit"] = commit.stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=str(root), capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=10,
        )
        if status.returncode == 0 and status.stdout.strip():
            out["dirty"] = True
            # Content fingerprint of the working-tree changes (staged+unstaged).
            diff = subprocess.run(
                ["git", "diff", "HEAD"], cwd=str(root), capture_output=True,
                text=True, encoding="utf-8", errors="replace", timeout=10,
            )
            if diff.returncode == 0:
                out["tree_hash"] = hashlib.sha256(
                    diff.stdout.encode("utf-8", errors="replace")
                ).hexdigest()[:16]
    except (OSError, subprocess.SubprocessError) as exc:
        logger.info("code identity probe unavailable: %s", exc)
    return out


def collect_target_identity(
    target_dir: str | Path,
    *,
    source_archive: str | Path | None = None,
) -> dict:
    """R9.2: identity of the TARGET source tree under study.

    Returns::

        {"commit": "<sha>" | "",
         "commit_known": bool,          # False == no git / no checkout
         "archive_path": "<tarball>" | "",
         "tree_hash": "<full content tree sha256>" | "",
         "repo_root": "<containing git repository, if any>",
         "dirty": bool}

    Always records the complete target-directory content hash. A Git commit
    identifies its containing repository revision; it does not replace the
    exact target snapshot, especially when the target is a subdirectory.
    """
    out = {"commit": "", "commit_known": False,
           "archive_path": str(source_archive or ""), "tree_hash": "",
           "repo_root": "", "dirty": False}
    root = Path(target_dir)
    if not root.is_dir():
        return out
    # The target may be a temporary subdirectory nested under a larger
    # repository. Keep that repository identity separate from the exact tree.
    try:
        repo = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"], cwd=str(root),
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
        )
        if repo.returncode == 0 and repo.stdout.strip():
            repo_root = Path(repo.stdout.strip()).resolve()
            out["repo_root"] = str(repo_root)
            commit = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=str(repo_root),
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
            )
            if commit.returncode == 0 and commit.stdout.strip():
                out["commit"] = commit.stdout.strip()
                out["commit_known"] = True
            relative_target = root.resolve().relative_to(repo_root).as_posix()
            status = subprocess.run(
                ["git", "status", "--porcelain", "--untracked-files=all",
                 "--ignored=matching",
                 "--", relative_target or "."],
                cwd=str(repo_root), capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=10,
            )
            out["dirty"] = status.returncode == 0 and bool(status.stdout.strip())
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.info("target git identity probe unavailable: %s", exc)

    # Always hash the exact tree, including tracked edits and untracked files.
    try:
        from .content_manifest import build_content_manifest

        out["tree_hash"] = build_content_manifest(root)["tree_hash"]
    except Exception as exc:  # never abort a run over identity probing
        logger.info("target tree hash unavailable: %s", exc)
        out["tree_hash"] = f"unavailable:{type(exc).__name__}"
    return out


def collect_model_identity(
    tag: str,
    *,
    provider: str = "",
    params: dict | None = None,
    template: str = "",
    invocation: str = "",
) -> dict:
    """R9.2: identity of the MODEL that produced decisions in this run.

    Records the model ``tag`` (e.g. ``qwen2.5:7b-instruct-q4_K_M``), a best
    effort content ``digest`` (parsed from ``ollama show --modelfile``'s
    ``FROM sha256:...`` line), sampling ``params``, the prompt/template
    identity (``template``) and the code path used (``invocation``).

    The digest is NEVER fabricated. Local Ollama models are resolved through
    ``ollama show``; hosted providers do not expose a local content digest, so
    their digest is recorded as unavailable without probing the local Ollama
    installation.
    """
    digest = "unknown"
    normalized_provider = normalize_provider_identity(provider)
    local_ollama = normalized_provider in {"", "ollama"}
    if local_ollama:
        try:
            res = subprocess.run(
                ["ollama", "show", tag, "--modelfile"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("FROM sha256:"):
                        digest = stripped.split("FROM", 1)[1].strip()
                        break
        except (OSError, subprocess.SubprocessError) as exc:
            logger.info("local model digest probe unavailable: %s", exc)
            digest = "unknown"
    elif normalized_provider:
        digest = "unavailable:provider_does_not_expose_local_digest"
    return {
        "tag": tag,
        "digest": digest,
        "provider": provider,
        "params": dict(params or {}),
        "template": template,
        "invocation": invocation,
    }


def collect_target_input_constraints_identity(value: object) -> dict[str, str]:
    """Hash explicit recipe metadata without persisting its original file path.

    Missing/empty constraints are recorded as absent. Non-empty mappings are
    canonicalized with stable JSON ordering; unsupported objects remain
    unavailable instead of receiving a fabricated digest.
    """
    from collections.abc import Mapping

    if value is None:
        mapping: dict[str, object] = {}
        status = "absent"
    elif isinstance(value, Mapping):
        mapping = dict(value)
        status = "available" if mapping else "absent"
    else:
        return {"status": "unavailable", "sha256": ""}
    try:
        canonical = json.dumps(
            mapping, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError):
        return {"status": "unavailable", "sha256": ""}
    digest_input = (
        "vulnagent-target-input-constraints/1\0" + canonical
    ).encode("utf-8")
    return {
        "status": status,
        "sha256": hashlib.sha256(digest_input).hexdigest(),
    }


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
    harness_generation_requested: bool = False,
    harness_model_call_count: int = 0,
    llm_seed_generation_enabled: bool = True,
    llm_seed_generation_call_count: int = 0,
    network_enabled: bool = False,
    authorization_source: str = "",
    repo_root: str | Path | None = None,
    code_manifest_path: str = "",
    code_manifest_tree_hash: str = "",
    target_archive_path: str = "",
    target_commit_known: bool = True,
    target_tree_hash: str = "",
    target_repo_root: str = "",
    target_dirty: bool = False,
    vuln_sources: tuple[str, ...] = (),
    vuln_sources_sha256: dict[str, str] | None = None,
    vuln_source_identity_status: str = "unavailable",
    vuln_source_identity_reason: str = "",
    model_digest: str = "",
    model_params: dict | None = None,
    model_template: str = "",
    model_invocation: str = "",
    research_random_seed: int | None = None,
    task_id: str = "",
    task_execution_schema: str = "",
    task_execution_started_at: str = "",
    task_deadline_at: str = "",
    requested_task_budget_seconds: int | None = None,
    runner_identity_status: str = "unavailable",
    runner_identity: dict[str, object] | None = None,
    runner_identity_sha256: str = "",
    target_input_constraints_status: str = "absent",
    target_input_constraints_sha256: str | None = None,
) -> RunIdentity:
    """Assemble the full W0 run identity for a research discovery run.

    ``repo_root`` triggers :func:`collect_code_identity`; pass ``None`` (or an
    unreadable path) to leave code identity as unavailable.

    R9 fields (``code_manifest_*``, target source identity, ``model_*``)
    default to empty/unset so existing
    callers keep producing the same records; they are filled by callers that
    ran the content manifest / target / model identity probes.
    """
    code = collect_code_identity(repo_root) if repo_root else {
        "commit": "", "dirty": False, "tree_hash": "",
    }
    constraints_sha256 = target_input_constraints_sha256
    if constraints_sha256 is None:
        constraints_sha256 = (
            collect_target_input_constraints_identity(None)["sha256"]
            if target_input_constraints_status == "absent" else ""
        )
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
        harness_generation_requested=harness_generation_requested,
        harness_model_call_count=harness_model_call_count,
        llm_seed_generation_enabled=llm_seed_generation_enabled,
        llm_seed_generation_call_count=llm_seed_generation_call_count,
        network_enabled=network_enabled,
        authorization_source=authorization_source,
        code_manifest_path=code_manifest_path,
        code_manifest_tree_hash=code_manifest_tree_hash,
        target_archive_path=target_archive_path,
        target_commit_known=target_commit_known,
        target_tree_hash=target_tree_hash,
        target_repo_root=target_repo_root,
        target_dirty=target_dirty,
        vuln_sources=tuple(vuln_sources),
        vuln_sources_sha256=dict(vuln_sources_sha256 or {}),
        vuln_source_identity_status=vuln_source_identity_status,
        vuln_source_identity_reason=vuln_source_identity_reason,
        model_digest=model_digest,
        model_params=dict(model_params or {}),
        model_template=model_template,
        model_invocation=model_invocation,
        research_random_seed=research_random_seed,
        task_id=task_id,
        task_execution_schema=task_execution_schema,
        task_execution_started_at=task_execution_started_at,
        task_deadline_at=task_deadline_at,
        requested_task_budget_seconds=requested_task_budget_seconds,
        runner_identity_status=runner_identity_status,
        runner_identity=dict(runner_identity or {}),
        runner_identity_sha256=runner_identity_sha256,
        target_input_constraints_status=target_input_constraints_status,
        target_input_constraints_sha256=constraints_sha256,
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
