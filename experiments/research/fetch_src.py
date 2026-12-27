"""Resilient source fetcher: multi-mirror fallback with retries.

Usage: python experiments/research/fetch_src.py <out-rel-path> <github-org/repo> <ref> <file-in-repo>
Example:
  python experiments/research/fetch_src.py artifacts/cve_repro/src/libyaml-0.2.5/src/api.c yaml/libyaml 0.2.5 src/api.c
"""

from __future__ import annotations

import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MIRRORS = [
    "https://raw.githubusercontent.com/{repo}/{ref}/{path}",
    "https://cdn.jsdelivr.net/gh/{repo}@{ref}/{path}",
    "https://ghproxy.net/https://raw.githubusercontent.com/{repo}/{ref}/{path}",
    "https://mirror.ghproxy.com/https://raw.githubusercontent.com/{repo}/{ref}/{path}",
]


def fetch(out_rel: str, repo: str, ref: str, path: str) -> None:
    out = Path(out_rel)
    out.parent.mkdir(parents=True, exist_ok=True)
    last_err: Exception | None = None
    for mirror in MIRRORS:
        url = mirror.format(repo=repo, ref=ref, path=path)
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "vulnagent-bench"})
                with urllib.request.urlopen(req, timeout=60) as resp:
                    body = resp.read()
                if body.startswith(b"404:") or len(body) < 20:
                    raise RuntimeError(f"mirror returned stub/empty body: {body[:40]!r}")
                out.write_bytes(body)
                print(f"OK  {out_rel}  ({len(body)} bytes) via {url.split('/')[2]}")
                return
            except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
                last_err = exc
                time.sleep(2)
    raise SystemExit(f"all mirrors failed for {out_rel}: {last_err}")


if __name__ == "__main__":
    fetch(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])
