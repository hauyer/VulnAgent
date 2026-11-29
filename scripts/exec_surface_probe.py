"""Phase-1 web execution surface probe: one snapshot, one closed loop.

Deterministically provision a Node/pnpm snapshot inside a Linux container,
start the service with no network, run a two-request authorization
differential, and emit a verdict object with full evidence (possibly
``inconclusive``).  Standalone: no pipeline wiring, no default changes.

Hard constraints implemented here:
  * Linux container, snapshot never executed in place (copied inside).
  * Runtime container: ``--network none``; probes run via ``docker exec``.
  * Node version from engines/.nvmrc, pnpm version from packageManager.
  * Fail closed with a reason code at every stage.

Usage:
    python scripts/exec_surface_probe.py --snapshot <dir> --out <run-dir>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "vulnagent-exec-" + uuid.uuid4().hex[:8]


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sh(cmd: list[str], timeout: float = 7200, check: bool = True,
       log: Path | None = None) -> subprocess.CompletedProcess:
    started = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
    if log is not None:
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(
            f"$ {' '.join(cmd)}\nrc={proc.returncode} "
            f"dt={round(time.perf_counter() - started, 2)}s\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}\n",
            encoding="utf-8")
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed rc={proc.returncode}: {' '.join(cmd)}")
    return proc


def dexec(container: str, script: str, timeout: float = 7200,
          check: bool = True, log: Path | None = None) -> subprocess.CompletedProcess:
    return sh(["docker", "exec", container, "sh", "-lc", script],
              timeout=timeout, check=check, log=log)


def parse_runtime(snapshot: Path) -> dict:
    pkg = json.loads((snapshot / "package.json").read_text(encoding="utf-8"))
    engines = pkg.get("engines") or {}
    node_spec = str(engines.get("node") or "")
    major = 20
    m = re.search(r"(\d{2})", node_spec)
    if m:
        major = int(m.group(1))
    nvmrc = snapshot / ".nvmrc"
    if nvmrc.is_file():
        m = re.search(r"(\d{2})", nvmrc.read_text(encoding="utf-8"))
        if m:
            major = int(m.group(1))
    pm = str(pkg.get("packageManager") or "")
    pnpm_version = "9.15.0"
    if pm.startswith("pnpm@"):
        pnpm_version = pm.split("@", 1)[1]
    scripts = pkg.get("scripts") or {}
    build_script = "build" if "build" in scripts else None
    return {
        "node_major": major,
        "image": f"node:{major}-bookworm-slim",
        "pnpm_version": pnpm_version,
        "install": ["pnpm", "install", "--frozen-lockfile"],
        "build": ["pnpm", build_script] if build_script else None,
        "build_script": build_script,
        "start": "packages/cli/bin/n8n start",
        "port": 5678,
        "health": "/healthz",
        "lockfile": next((n for n in ("pnpm-lock.yaml", "package-lock.json",
                                      "yarn.lock") if (snapshot / n).is_file()), None),
        "engines_node": node_spec,
    }


def curl_json(container: str, method: str, path: str, body: dict | None,
              cookie: str | None, evidence: Path, tag: str) -> dict:
    """One request executed INSIDE the runtime container (loopback only)."""
    payload = json.dumps(body) if body is not None else ""
    cookie_arg = f"-H 'Cookie: {cookie}'" if cookie else ""
    data_arg = f"-H 'Content-Type: application/json' -d '{payload}'" if body else ""
    script = (
        f"curl -sS -i -X {method} 'http://127.0.0.1:5678{path}' "
        f"{cookie_arg} {data_arg}"
    )
    proc = dexec(container, script, timeout=120, check=False,
                 log=evidence / f"{tag}.curl.txt")
    raw = proc.stdout
    head, _, resp_body = raw.partition("\r\n\r\n")
    status = 0
    for line in head.splitlines():
        if line.startswith("HTTP/"):
            try:
                status = int(line.split()[1])
            except (IndexError, ValueError):
                status = 0
    record = {
        "tag": tag, "method": method, "path": path,
        "with_cookie": bool(cookie), "request_body": body,
        "status": status,
        "response_headers": head.splitlines(),
        "response_body": resp_body,
        "response_sha256": hashlib.sha256(resp_body.encode("utf-8")).hexdigest(),
        "response_bytes": len(resp_body.encode("utf-8")),
    }
    (evidence / f"{tag}.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--reuse-image", default=None,
                        help="skip provisioning and run this sealed image")
    parser.add_argument("--metrics-from", type=Path, default=None,
                        help="verdict.json of the provisioning run (for metrics)")
    args = parser.parse_args(argv)

    out = (args.out or (ROOT / "artifacts" / "exec_surface_2026-11-27" /
                        f"run-{_utc()}")).resolve()
    evidence = out / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    plan = parse_runtime(args.snapshot)
    plan["snapshot"] = str(args.snapshot)
    (out / "plan.json").write_text(
        json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    verdict = {
        "verdict_id": f"vd-{uuid.uuid4().hex[:12]}",
        "oracle": "authz_differential",
        "phase": "phase1_single_snapshot",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "snapshot": plan["snapshot"], "runtime_plan": plan,
        "verdict": "inconclusive", "reason_code": None,
        "resource_binding": None, "requests": [], "metrics": {},
        "evidence_dir": str(evidence),
    }
    container = NAME
    image = args.reuse_image or f"{NAME}:probe"
    metrics = verdict["metrics"]
    if args.metrics_from and args.metrics_from.is_file():
        prev = json.loads(args.metrics_from.read_text(encoding="utf-8"))
        metrics.update({k: v for k, v in (prev.get("metrics") or {}).items()
                        if k in ("install_s", "build_s", "image_bytes")})
        metrics["provisioning_run"] = str(args.metrics_from)
    try:
        if args.reuse_image:
            metrics["reused_image"] = args.reuse_image
        else:
            # ---- provision container (network ON for install/build only) ----
            sh(["docker", "run", "-d", "--name", container, plan["image"],
                "sleep", "infinity"], log=out / "logs" / "run.txt")
            dexec(container, "apt-get update >/dev/null && apt-get install -y "
                             "--no-install-recommends curl git ca-certificates "
                             ">/dev/null 2>&1", log=out / "logs" / "apt.txt")
            sh(["docker", "cp", str(args.snapshot) + "/.", f"{container}:/src"],
               log=out / "logs" / "cp.txt")
            dexec(container, "cp -a /src /work", log=out / "logs" / "copy_src.txt")

            # ---- install ----
            t = time.perf_counter()
            dexec(container,
                  f"corepack enable && corepack prepare pnpm@{plan['pnpm_version']} "
                  f"--activate >/dev/null 2>&1", log=out / "logs" / "corepack.txt")
            install = dexec(container,
                            "cd /work && HUSKY=0 CI=1 pnpm install --frozen-lockfile",
                            timeout=5400, check=False, log=out / "logs" / "install.txt")
            metrics["install_s"] = round(time.perf_counter() - t, 2)
            metrics["install_rc"] = install.returncode
            if install.returncode != 0:
                verdict["reason_code"] = "install_failed"
                raise RuntimeError("install_failed")

            # ---- build ----
            t = time.perf_counter()
            build = dexec(container,
                          f"cd /work && NODE_OPTIONS=--max-old-space-size=6144 "
                          f"{plan['build'][0]} {plan['build'][1]}",
                          timeout=7200, check=False, log=out / "logs" / "build.txt")
            metrics["build_s"] = round(time.perf_counter() - t, 2)
            metrics["build_rc"] = build.returncode
            if build.returncode != 0:
                verdict["reason_code"] = "build_failed"
                raise RuntimeError("build_failed")

            # ---- seal image (image size is part of the report) ----
            sh(["docker", "stop", "-t", "5", container],
               log=out / "logs" / "stop1.txt")
            sh(["docker", "commit", container, image],
               log=out / "logs" / "commit.txt")
            size = sh(["docker", "image", "inspect", image, "--format", "{{.Size}}"],
                      log=out / "logs" / "size.txt").stdout.strip()
            metrics["image_bytes"] = int(size)

        # ---- runtime container: NO network ----
        sh(["docker", "run", "-d", "--name", f"{container}-rt", "--network", "none",
            "-e", "N8N_HOST=127.0.0.1", "-e", "N8N_PORT=5678",
            "-e", "N8N_PROTOCOL=http", "-e", "DB_TYPE=sqlite",
            "-e", "N8N_DIAGNOSTICS_ENABLED=false",
            "-e", "N8N_VERSION_NOTIFICATIONS_ENABLED=false",
            "-e", "N8N_TEMPLATES_ENABLED=false",
            "-e", "N8N_ENCRYPTION_KEY=phase1-deterministic-key",
            "-e", "N8N_USER_MANAGEMENT_DISABLED=false",
            image, "sh", "-lc",
            "cd /work && exec packages/cli/bin/n8n start"],
           log=out / "logs" / "run_rt.txt")

        # ---- health: readiness is a JSON payload, not merely HTTP 200 ----
        t = time.perf_counter()
        healthy = False
        deadline = time.time() + 300
        while time.time() < deadline:
            probe = dexec(
                f"{container}-rt",
                "curl -s -w '\\n%{http_code}' http://127.0.0.1:5678/rest/settings",
                timeout=30, check=False)
            body, _, code = probe.stdout.rstrip().rpartition("\n")
            if code.strip() == "200" and '"data"' in body:
                healthy = True
                break
            time.sleep(3)
        metrics["startup_to_health_s"] = round(time.perf_counter() - t, 2)
        if not healthy:
            verdict["reason_code"] = "health_failed"
            raise RuntimeError("health_not_ready")

        # ---- seed: owner + one owned resource with a per-run nonce ----
        nonce = uuid.uuid4().hex[:10]
        email = f"probe-{nonce}@example.test"
        password = "Phase1!Passw0rd"
        setup = curl_json(f"{container}-rt", "POST", "/rest/owner/setup",
                          {"email": email, "firstName": "Probe",
                           "lastName": "Owner", "password": password},
                          None, evidence, "01_owner_setup")
        login = curl_json(f"{container}-rt", "POST", "/rest/login",
                          {"emailOrLdapLoginId": email, "password": password},
                          None, evidence, "02_login")
        cookie = None
        for record in (login, setup):
            for line in record["response_headers"]:
                if line.lower().startswith("set-cookie:"):
                    cookie = line.split(":", 1)[1].strip().split(";", 1)[0]
                    break
            if cookie:
                break
        if not cookie:
            verdict["reason_code"] = "setup_failed_no_session"
            raise RuntimeError("no_session")
        resource_name = f"probe-resource-{nonce}"
        created = curl_json(f"{container}-rt", "POST", "/rest/workflows",
                            {"name": resource_name, "nodes": [],
                             "connections": {}, "settings": {}},
                            cookie, evidence, "03_create_resource")
        wf_id = ""
        try:
            wf_id = str(json.loads(created["response_body"])["data"]["id"])
        except (KeyError, ValueError, TypeError):
            verdict["reason_code"] = "setup_failed_no_resource"
            raise RuntimeError("no_resource")

        # ---- two-request differential ----
        baseline = curl_json(f"{container}-rt", "GET", f"/rest/workflows/{wf_id}",
                             None, cookie, evidence, "04_authorized_owner")
        unauth = curl_json(f"{container}-rt", "GET", f"/rest/workflows/{wf_id}",
                           None, None, evidence, "05_unauthorized")
        verdict["requests"] = [baseline, unauth]
        verdict["resource_binding"] = {
            "resource_id": wf_id, "owner_email": email,
            "fingerprint": resource_name,
            "baseline_has_fingerprint": resource_name in baseline["response_body"],
            "unauthorized_has_fingerprint": resource_name in unauth["response_body"],
        }
        if not verdict["resource_binding"]["baseline_has_fingerprint"]:
            verdict["verdict"] = "inconclusive"
            verdict["reason_code"] = "baseline_without_fingerprint"
        elif verdict["resource_binding"]["unauthorized_has_fingerprint"]:
            verdict["verdict"] = "confirmed"
            verdict["reason_code"] = "authz_differential_confirmed"
        else:
            verdict["verdict"] = "not_confirmed"
            verdict["reason_code"] = "control_held"
    except Exception as exc:  # noqa: BLE001 - verdict must always be written
        metrics["failure"] = type(exc).__name__
        verdict.setdefault("reason_code", "probe_failed")
        verdict["verdict"] = "inconclusive"
    finally:
        verdict["metrics"] = metrics
        (out / "verdict.json").write_text(
            json.dumps(verdict, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        subprocess.run(["docker", "rm", "-f", f"{container}-rt"], capture_output=True)

    print(json.dumps({k: verdict[k] for k in
                      ("verdict", "reason_code", "metrics")},
                     ensure_ascii=False, indent=2))
    print(f"verdict: {out / 'verdict.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
