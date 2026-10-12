"""Evidence Watcher tests: content fingerprinting and idempotent index."""

from __future__ import annotations

from pathlib import Path

from vulnagent.harness.watcher import EvidenceWatcher


def _artifacts(tmp_path: Path) -> Path:
    root = tmp_path / "artifacts"
    (root / "crashes").mkdir(parents=True)
    (root / "sanitizer").mkdir()
    return root


def test_registers_asan_and_ubsan_files(tmp_path: Path) -> None:
    root = _artifacts(tmp_path)
    (root / "crashes" / "a.txt").write_text(
        "==ERROR: AddressSanitizer: heap-use-after-free on address 0x7f...",
        encoding="utf-8",
    )
    (root / "sanitizer" / "b.txt").write_text(
        "runtime error: signed integer overflow: 2147483647 + 1",
        encoding="utf-8",
    )
    (root / "crashes" / "c.txt").write_text("normal log line", encoding="utf-8")

    watcher = EvidenceWatcher(root)
    rows = watcher.scan()
    kinds = {row["evidence_kind"] for row in rows}
    assert kinds == {"sanitizer_output"}
    assert len(rows) == 2

    index = (root / "INDEX.jsonl").read_text(encoding="utf-8")
    assert "heap-use-after-free" in index
    assert "signed integer overflow" in index


def test_scan_is_idempotent(tmp_path: Path) -> None:
    root = _artifacts(tmp_path)
    (root / "crashes" / "a.txt").write_text(
        "==ERROR: AddressSanitizer: stack-buffer-overflow",
        encoding="utf-8",
    )
    watcher = EvidenceWatcher(root)
    assert len(watcher.scan()) == 1
    assert len(watcher.scan()) == 0  # second pass registers nothing new
    assert len(watcher.scan()) == 0


def test_sha256_stable(tmp_path: Path) -> None:
    root = _artifacts(tmp_path)
    (root / "crashes" / "a.txt").write_text(
        "==ERROR: AddressSanitizer: global-buffer-overflow", encoding="utf-8"
    )
    watcher = EvidenceWatcher(root)
    rows = watcher.scan()
    assert len(rows) == 1
    assert len(rows[0]["sha256"]) == 64
