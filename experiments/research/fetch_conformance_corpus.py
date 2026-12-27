"""Stage A1: merge public, valid conformance corpora (roadmap §2 A1).

Downloads *valid* (answer-free) public conformance samples and drops them into
``experiments/research/seeds_conformance/<format>/``. These are third-party
well-formed inputs that exercise parser paths our hand-written seeds do not
cover; they are read-only warm-up corpus data.

ISOLATION CONTRACT: we only pull the *valid* acceptance set (JSONTestSuite
``y_*``), never the failure set, and never any target's own bug corpus / CVE /
PoC. Nothing here names a holdout target, function, or trigger.

Rollback: this only writes a new corpus directory. To use it, pass it as
``extra_seeds`` to ``run_track``; to roll back, just don't pass it.

Usage:
  python experiments/research/fetch_conformance_corpus.py [--offline]
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_OUT = REPO / "experiments" / "research" / "seeds_conformance"

# Public valid corpora. Each entry: (format, github-api dir url, filename
# prefix that marks a *valid* sample). Raw content is fetched from
# raw.githubusercontent.com.
_CORPORA = [
    {
        "format": "json",
        "api": "https://api.github.com/repos/nst/JSONTestSuite/contents/test_parsing?ref=master",
        "valid_prefix": "y_",
        "raw_base": "https://raw.githubusercontent.com/nst/JSONTestSuite/master/test_parsing/",
        "ext": ".json",
    },
    {
        "format": "yaml",
        "api": "https://api.github.com/repos/yaml/yaml-test-suite/contents/data?ref=main",
        "valid_prefix": "",  # every .input under data/ is a well-formed YAML doc
        "raw_base": "https://raw.githubusercontent.com/yaml/yaml-test-suite/main/data/",
        "ext": ".input",
    },
    {
        "format": "xml",
        "api": "https://api.github.com/repos/dighat/xml-conformance/contents/tests?ref=main",
        "valid_prefix": "",
        "raw_base": "https://raw.githubusercontent.com/dighat/xml-conformance/main/tests/",
        "ext": ".xml",
    },
]

_UA = {"User-Agent": "vulnagent-conformance-fetch"}


def _get_json(url: str) -> list:
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def fetch_corpus(out_dir: Path, spec: dict, max_bytes: int = 65_536) -> int:
    """Generic valid-set downloader: list the API dir, keep valid files, fetch.

    Each source declares its ``raw_base`` and file ``ext``; we keep files whose
    name starts with ``valid_prefix`` (empty prefix = all files of that ext).
    Network failures are skipped idempotently (the script can be re-run to
    backfill).
    """
    entries = _get_json(spec["api"])
    prefix = spec.get("valid_prefix", "")
    ext = spec.get("ext", "")
    valid = [
        e["name"] for e in entries
        if e["name"].startswith(prefix) and e["name"].endswith(ext)
    ]
    written = 0
    for name in valid:
        try:
            data = _get_bytes(spec["raw_base"] + name)
        except Exception as exc:  # noqa: BLE001
            print(f"  skip {name}: {exc}")
            continue
        if len(data) > max_bytes:
            continue
        (out_dir / name).write_bytes(data)
        written += 1
    return written


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--offline", action="store_true",
                    help="only print what would be fetched (no network)")
    args = ap.parse_args()

    total = 0
    for spec in _CORPORA:
        fmt = spec["format"]
        out = args.out_dir / fmt
        if args.offline:
            print(f"[offline] would fetch {fmt} valid set -> {out}")
            continue
        out.mkdir(parents=True, exist_ok=True)
        n = fetch_corpus(out, spec)
        total += n
        print(f"{fmt:5s}: wrote {n} valid samples -> {out.relative_to(REPO)}")
    print(f"total: {total} valid conformance samples")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
