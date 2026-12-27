"""Stage I-3: reproducibility fingerprint tests."""

from __future__ import annotations

from pathlib import Path

from experiments.research.repro_fingerprint import (
    compute_repro,
    dir_fingerprint,
    file_sha256,
    verify_repro,
)


class TestReproFingerprint:
    def test_file_sha256_stable(self, tmp_path: Path) -> None:
        p = tmp_path / "h.c"
        p.write_text("int main(){return 0;}")
        assert file_sha256(p) == file_sha256(p)
        assert len(file_sha256(p)) == 16

    def test_dir_fingerprint_deterministic(self, tmp_path: Path) -> None:
        (tmp_path / "a.c").write_text("x")
        (tmp_path / "b.c").write_text("y")
        assert dir_fingerprint(tmp_path) == dir_fingerprint(tmp_path)

    def test_dir_fingerprint_changes_on_content(self, tmp_path: Path) -> None:
        d = tmp_path / "src"
        d.mkdir()
        (d / "a.c").write_text("x")
        before = dir_fingerprint(d)
        (d / "b.c").write_text("y")
        after = dir_fingerprint(d)
        assert before != after

    def test_verify_repro_detects_drift(self) -> None:
        expected = {"git_commit": "abc", "target_src": "1111", "random_seed": 42}
        actual_same = {"git_commit": "abc", "target_src": "1111", "random_seed": 42}
        actual_diff = {"git_commit": "abc", "target_src": "2222", "random_seed": 42}
        assert verify_repro(expected, actual_same) == []
        drift = verify_repro(expected, actual_diff)
        assert len(drift) == 1
        assert "target_src" in drift[0]

    def test_compute_repro_smoke(self, tmp_path: Path) -> None:
        target = tmp_path / "src"
        target.mkdir()
        (target / "main.c").write_text("int main(){}")
        repro = compute_repro(target, random_seed=7)
        assert repro["random_seed"] == 7
        assert "target_src" in repro
        assert repro["git_commit"]  # may be unknown, but present
