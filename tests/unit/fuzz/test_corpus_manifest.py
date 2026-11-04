"""F04 真实语料清单的定向测试。

F04.1 部分只验证 artifacts 侧脚本的 CLI 契约，不依赖 495 个真实 fixture：用
临时目录里的两个极小 `.uu` 复现同样的元数据形态，并实测篡改检测。

F04.2 部分验证 manifest 接入语料装载路径：去重、200/32 MiB/512 MiB 运行时
上限、确定性裁剪，以及 `real_primary` 空真实池 fail-closed。全程无网络、无
容器、不启动 fuzzer。
"""

from __future__ import annotations

import binascii
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnagent.fuzz.corpus import (
    CorpusLimits,
    CorpusSelectionError,
    load_manifest_corpus,
    materialize_corpus,
)
from vulnagent.fuzz.engines.native_campaign import _populate_corpus

SCRIPT = (
    Path(__file__).resolve().parents[3]
    / "artifacts"
    / "native_corpus_2026-11-04"
    / "build_corpus.py"
)
SCHEMA = "vulnagent.native_corpus.manifest"


def _write_fixture(root: Path, stem: str, declared: str, payload: bytes) -> Path:
    encoded = b"".join(
        binascii.b2a_uu(payload[i : i + 45]) for i in range(0, len(payload), 45)
    )
    path = root / f"{stem}.uu"
    path.write_bytes(b"begin 644 " + declared.encode() + b"\n" + encoded + b"end\n")
    return path


def _build(tmp_path: Path) -> tuple[dict, Path, Path]:
    src = tmp_path / "src"
    out = tmp_path / "out"
    src.mkdir()
    _write_fixture(
        src,
        "test_read_format_7zip_tiny.7z",
        "test_read_format_7zip_tiny.7z",
        b"7z\xbc\xaf\x27\x1c" * 8,
    )
    _write_fixture(
        src,
        "test_read_format_iso_tiny.iso",
        "test_read_format_iso_tiny.iso",
        b"\x00\x00\x00CD001" + b"\x00" * 40,
    )
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--source-root", str(src), "--out-dir", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    manifest = json.loads((out / "corpus_manifest.json").read_text(encoding="utf-8"))
    return manifest, src, out / "corpus_manifest.json"


def test_every_entry_has_origin_and_sha(tmp_path: Path) -> None:
    manifest, _src, _manifest_path = _build(tmp_path)
    assert manifest["schema"] == SCHEMA
    assert manifest["version"] == "1.0"
    entries = manifest["entries"]
    assert entries, "manifest must contain at least one entry"
    for entry in entries:
        assert entry["origin"] == "libarchive_test"
        assert entry["origin_kind"] == "upstream_test_fixture"
        assert len(entry["sha256"]) == 64
        assert len(entry["source_sha256"]) == 64
        assert entry["size_bytes"] > 0
        assert entry["real"] is True
        assert entry["real_basis"] == "upstream_test_fixture"
        assert entry["unit_path"].startswith("units/")
    assert manifest["totals"]["real_units"] == len(entries)
    assert manifest["totals"]["synthetic_units"] == 0
    # F04.2 上限（2026-11-04 拍板）必须写进 manifest，供后续沿用。
    assert manifest["limits"]["max_units_per_format"] == 200
    assert manifest["limits"]["max_file_bytes"] == 32 * 1024 * 1024
    assert manifest["limits"]["max_total_bytes"] == 512 * 1024 * 1024


def test_fixture_name_exists_in_source_tree(tmp_path: Path) -> None:
    manifest, src, manifest_path = _build(tmp_path)
    src_root = src.resolve()
    for entry in manifest["entries"]:
        source = Path(entry["source_path"])
        if not source.is_absolute():
            source = SCRIPT.parents[2] / source
        assert source.is_file(), entry["source_path"]
        assert source.resolve().parent == src_root

    # 反向验收：改掉 manifest 里任意一条 sha256 必须非 0 退出并指名到该条目。
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    first = data["entries"][0]
    first["sha256"] = "0" * 64
    tampered = manifest_path.with_name("_tampered_manifest.json")
    tampered.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--verify", "--manifest", str(tampered)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1, proc.stdout
    assert "FAIL" in proc.stdout
    assert first["fixture"] in proc.stdout, proc.stdout


# ---------------------------------------------------------------------------
# F04.2: manifest -> runtime corpus directory
# ---------------------------------------------------------------------------


def _unit(root: Path, payload: bytes) -> dict[str, object]:
    digest = hashlib.sha256(payload).hexdigest()
    path = root / "units" / f"{digest}.bin"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return {
        "unit_path": f"units/{digest}.bin",
        "sha256": digest,
        "size_bytes": len(payload),
    }


def _entry(unit: dict[str, object], *, fixture: str, format: str = "tar",
           real: bool = True) -> dict[str, object]:
    return {"fixture": fixture, "format": format, "real": real, **unit}


def _manifest(root: Path, entries: list[dict[str, object]]) -> Path:
    path = root / "corpus_manifest.json"
    path.write_text(
        json.dumps({"schema": SCHEMA, "version": "1.0", "entries": entries}),
        encoding="utf-8",
    )
    return path


def test_duplicate_sha_kept_once(tmp_path: Path) -> None:
    unit = _unit(tmp_path, b"same bytes")
    path = _manifest(
        tmp_path,
        [_entry(unit, fixture="a.tar"), _entry(unit, fixture="b.tar")],
    )
    selection = load_manifest_corpus(path)
    assert selection.totals["unique_units"] == 1
    assert len(selection.units) == 1
    assert selection.skipped["duplicate"] == 1


def test_over_limit_truncation_is_deterministic(tmp_path: Path) -> None:
    entries = [
        _entry(_unit(tmp_path, f"unit-{index:04d}".encode()), fixture=f"f{index}.tar")
        for index in range(600)
    ]
    path = _manifest(tmp_path, entries)
    first = load_manifest_corpus(path)
    second = load_manifest_corpus(path)

    # 600 个不同 sha：单格式上限 200 生效，且不超过全池 512 的硬闸。
    assert first.totals["unique_units"] == 600
    assert len(first.units) == 200
    assert len(first.units) <= 512
    assert first.truncated == {"tar": {"input": 600, "kept": 200}}
    assert [unit.sha256 for unit in first.units] == [
        unit.sha256 for unit in second.units
    ]
    assert first.truncated == second.truncated

    names_a = [p.name for p in materialize_corpus(first, tmp_path / "a")]
    names_b = [p.name for p in materialize_corpus(second, tmp_path / "b")]
    assert names_a == names_b
    assert len(names_a) == 200


def test_runtime_limits_are_enforced(tmp_path: Path) -> None:
    limits = CorpusLimits()
    assert (
        limits.max_units_per_format,
        limits.max_file_bytes,
        limits.max_total_bytes,
    ) == (200, 32 * 1024 * 1024, 512 * 1024 * 1024)

    small = _unit(tmp_path, b"ok")
    big = _unit(tmp_path, b"x" * 40)
    path = _manifest(tmp_path, [_entry(small, fixture="s.tar"), _entry(big, fixture="b.tar")])
    oversize = load_manifest_corpus(path, limits=CorpusLimits(max_file_bytes=32))
    assert len(oversize.units) == 1
    assert oversize.skipped["oversize"] == 1

    units = [_entry(_unit(tmp_path, f"payload-{index}".encode()), fixture=f"p{index}.tar")
             for index in range(3)]
    path = _manifest(tmp_path, units)
    total = load_manifest_corpus(path, limits=CorpusLimits(max_total_bytes=10))
    assert len(total.units) == 1
    assert total.skipped["total_bytes"] == 2


def test_real_primary_rejects_empty_real_pool(tmp_path: Path) -> None:
    unit = _unit(tmp_path, b"synthetic sample")
    path = _manifest(tmp_path, [_entry(unit, fixture="synthetic.tar", real=False)])

    # 默认 existing 模式仍可装载，但 real_units 必须如实为 0。
    existing = load_manifest_corpus(path)
    assert existing.totals["real_units"] == 0
    assert existing.totals["synthetic_units"] == 1

    with pytest.raises(CorpusSelectionError) as excinfo:
        load_manifest_corpus(path, corpus_mode="real_primary")
    assert excinfo.value.code == "real_primary_requires_real_samples"
    assert "real_primary_requires_real_samples" in str(excinfo.value)


def test_populate_corpus_uses_manifest_instead_of_bootstrap(tmp_path: Path) -> None:
    unit = _unit(tmp_path, b"real sample")
    manifest = _manifest(tmp_path, [_entry(unit, fixture="real.tar")])
    spec = SimpleNamespace(
        corpus_manifest=manifest, corpus_mode="real_primary", seed_corpus=()
    )
    corpus_dir = tmp_path / "corpus"
    record = _populate_corpus(spec, corpus_dir)
    files = sorted(path.name for path in corpus_dir.iterdir())
    assert "bootstrap.bin" not in files
    assert len(files) == 1
    assert record["source"] == "manifest"
    assert record["written"] == 1
    assert record["real_units"] == 1


def test_populate_corpus_keeps_bootstrap_when_manifest_absent(tmp_path: Path) -> None:
    spec = SimpleNamespace(corpus_manifest=None, corpus_mode="existing", seed_corpus=())
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()  # _execute_campaign creates the dir before calling this.
    record = _populate_corpus(spec, corpus_dir)
    assert (corpus_dir / "bootstrap.bin").is_file()
    assert record["source"] == "bootstrap_placeholder"


# ---------------------------------------------------------------------------
# F04.3: synthetic_only degraded marking + real_primary synthetic ratio
# ---------------------------------------------------------------------------


def _pool(root: Path, real_count: int, synthetic_count: int) -> Path:
    root.mkdir(parents=True)
    entries: list[dict[str, object]] = []
    for index in range(real_count):
        entries.append(
            _entry(_unit(root, f"real-{index:04d}".encode()), fixture=f"r{index}.tar")
        )
    for index in range(synthetic_count):
        entries.append(
            _entry(
                _unit(root, f"syn-{index:04d}".encode()),
                fixture=f"s{index}.tar",
                real=False,
            )
        )
    return _manifest(root, entries)


def test_synthetic_only_is_marked_degraded(tmp_path: Path) -> None:
    path = _pool(tmp_path / "pool", 0, 1)
    selection = load_manifest_corpus(path, corpus_mode="synthetic_only")
    assert selection.degraded is True
    assert selection.degradation_reason == "synthetic_only_corpus"
    record = selection.record()
    assert record["degraded"] is True
    assert record["degradation_reason"] == "synthetic_only_corpus"
    assert record["synthetic_ratio"] == 1.0

    # 上层可读：装载路径返回的 metadata["corpus"] 记录同样带 degraded。
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    spec = SimpleNamespace(
        corpus_manifest=path, corpus_mode="synthetic_only", seed_corpus=()
    )
    assert _populate_corpus(spec, corpus_dir)["degraded"] is True

    # existing 模式行为不变：不标 degraded。
    existing = load_manifest_corpus(path)
    assert existing.degraded is False
    assert existing.record()["degraded"] is False


def test_real_primary_rejects_synthetic_ratio_over_limit(tmp_path: Path) -> None:
    path = _pool(tmp_path / "pool", 1, 1)  # 1 real + 1 synthetic -> 50%
    with pytest.raises(CorpusSelectionError) as excinfo:
        load_manifest_corpus(path, corpus_mode="real_primary")
    assert excinfo.value.code == "real_primary_synthetic_ratio_exceeded:50"
    assert "50%" in str(excinfo.value)
    assert "20%" in str(excinfo.value)


def test_real_primary_synthetic_ratio_boundary(tmp_path: Path) -> None:
    # 4 real + 1 synthetic = 20.0%：等号放行。
    path = _pool(tmp_path / "ok", 4, 1)
    selection = load_manifest_corpus(path, corpus_mode="real_primary")
    assert selection.kept_units == 5
    assert selection.synthetic_ratio == pytest.approx(0.2)
    assert selection.record()["synthetic_ratio"] == 0.2
    assert selection.degraded is False

    # 799 real + 201 synthetic = 20.1%：必须拒绝。1000 个同格式单元超过默认
    # 单格式 200 上限，因此这里只放宽单元数上限，字节上限保持默认。
    path = _pool(tmp_path / "bad", 799, 201)
    generous = CorpusLimits(max_units_per_format=1000)
    with pytest.raises(CorpusSelectionError) as excinfo:
        load_manifest_corpus(path, corpus_mode="real_primary", limits=generous)
    assert excinfo.value.code == "real_primary_synthetic_ratio_exceeded:20.1"
    assert "20.1%" in str(excinfo.value)
    assert "20%" in str(excinfo.value)
