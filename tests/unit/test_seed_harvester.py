"""Deterministic tests for ``vulnagent.automation.seed_harvester``.

No network, no docker, no subprocess: every test builds a fake source tree in
``tmp_path`` and exercises pure classification / command-construction /
assembly logic. A fake downloader stands in for public corpus fetching.
"""

from __future__ import annotations

import gzip
import binascii
import io
import json
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

from vulnagent.automation.seed_harvester import (
    CorpusSeed,
    HarvestedSeed,
    SeedVerdict,
    apply_verdicts,
    assemble_seed_corpus,
    bundled_samples,
    classify_seed_run,
    classify_seed_file,
    dict_tokens,
    fetch_public_seed_corpus,
    find_seed_dirs,
    format_family,
    harvest_script_body,
    harvest_seeds,
    infer_expected_formats,
    nul_terminated_twins,
    parse_harvest_report,
    select_harvested,
    sniff_magic,
    validate_seed_command,
)


def _wav_bytes() -> bytes:
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)
    data = b"\x80" * 16
    riff = b"RIFF" + struct.pack("<I", 4 + len(fmt) + 8 + len(data)) + b"WAVE"
    return riff + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(data)) + data


def _make_fake_tree(root: Path) -> None:
    """Lay down a synthetic project tree with known-good / known-bad samples."""
    root.mkdir(parents=True, exist_ok=True)
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    (root / "build" / "CMakeFiles").mkdir(parents=True)
    (root / "build" / "CMakeFiles" / "foo.cmake").write_text("# noise\n", encoding="utf-8")

    tests_data = root / "tests" / "data"
    tests_data.mkdir(parents=True)
    (tests_data / "good.json").write_bytes(b'{"a":1}')
    (tests_data / "dup.json").write_bytes(b'{"a":1}')          # duplicate of good.json
    (tests_data / "note.txt").write_bytes(b"hello world\n")
    (tests_data / "big.bin").write_bytes(b"\x00" * (3 * 1024 * 1024))  # oversized
    (tests_data / "crash.o").write_bytes(b"\x7fELF object")   # object file -> excluded
    (tests_data / "harness.c").write_text("int main(){}\n", encoding="utf-8")
    # Wrong extension but correct gzip magic -> must classify by file head.
    (tests_data / "mislabeled.png").write_bytes(gzip.compress(b"real gzip payload"))

    (root / "examples").mkdir()
    (root / "examples" / "sample.wav").write_bytes(_wav_bytes())

    corpus = root / "fuzzing" / "corpus"
    corpus.mkdir(parents=True)
    (corpus / "raw01").write_bytes(b"\xde\xad\xbe\xef raw blob")  # no extension

    (root / "regression").mkdir()
    # .bin extension but PNG magic -> magic wins.
    png = bundled_samples("png")[0]
    (root / "regression" / "case1.bin").write_bytes(png)


class TestFindSeedDirs:
    def test_finds_expected_categories(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        _make_fake_tree(root)
        found = {d.relpath: d.category for d in find_seed_dirs(root)}
        assert found["tests"] == "tests"
        assert found["tests/data"] == "data"
        assert found["examples"] == "examples"
        assert found["fuzzing"] == "fuzz-corpus"
        assert found["fuzzing/corpus"] == "corpus"
        assert found["regression"] == "regression"

    def test_skips_build_and_vcs_dirs(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        _make_fake_tree(root)
        rels = {d.relpath for d in find_seed_dirs(root)}
        assert not any(r.startswith(".git") for r in rels)
        assert not any(r.startswith("build") for r in rels)

    def test_missing_root_returns_empty(self, tmp_path: Path) -> None:
        assert find_seed_dirs(tmp_path / "nope") == []


class TestHarvest:
    def test_harvests_dedupes_and_filters(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        _make_fake_tree(root)
        seeds = harvest_seeds(root, max_bytes=1024 * 1024)
        rels = {s.relpath: s for s in seeds}

        # good.json / dup.json are byte-identical: exactly one survives sha256 dedup.
        json_seeds = [s for s in seeds if s.fmt == "json"]
        assert len(json_seeds) == 1
        assert json_seeds[0].data == b'{"a":1}'
        assert "tests/data/dup.json" not in rels or "tests/data/good.json" not in rels
        # oversized object / source files excluded.
        assert "tests/data/big.bin" not in rels
        assert "tests/data/crash.o" not in rels
        assert "tests/data/harness.c" not in rels
        # extensionless corpus blob accepted as binary.
        assert "fuzzing/corpus/raw01" in rels
        assert rels["fuzzing/corpus/raw01"].fmt == "binary"
        # deepest-dir-first provenance + sha256 identity on the json sample.
        j = json_seeds[0]
        assert j.source_category == "data"
        assert len(j.sha256) == 64
        assert j.size == len(j.data)

    def test_magic_wins_over_extension(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        _make_fake_tree(root)
        seeds = {s.relpath: s for s in harvest_seeds(root)}
        # .png extension but gzip content -> classified gz.
        assert seeds["tests/data/mislabeled.png"].fmt == "gz"
        # .bin extension but PNG content -> classified png.
        assert seeds["regression/case1.bin"].fmt == "png"

    def test_text_vs_binary_split(self, tmp_path: Path) -> None:
        assert sniff_magic(b"\x89PNG\r\n\x1a\n") == "png"
        assert sniff_magic(b"\x1f\x8b") == "gz"
        assert sniff_magic(b"Rar!\x1a\x07\x01\x00") == "rar5"
        assert sniff_magic(b"7z\xbc\xaf\x27\x1c") == "7z"
        assert sniff_magic(b"\xfd7zXZ\x00") == "xz"
        p = tmp_path / "plain.txt"
        p.write_text("just text\n", encoding="utf-8")
        assert classify_seed_file(p) == "txt"

    def test_harvest_decodes_uuencoded_archive_fixtures_in_memory(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        sample = b"7z\xbc\xaf\x27\x1c" + bytes(range(64))
        fixture = root / "tests" / "test_archive.7z.uu"
        fixture.parent.mkdir(parents=True)
        lines = [b"begin 644 test_archive.7z\n"]
        lines.extend(
            binascii.b2a_uu(sample[offset:offset + 45])
            for offset in range(0, len(sample), 45)
        )
        lines.append(b"end\n")
        fixture.write_bytes(b"".join(lines))

        seeds = harvest_seeds(root, max_bytes=1024)
        assert len(seeds) == 1
        assert seeds[0].relpath == "tests/test_archive.7z.uu"
        assert seeds[0].fmt == "7z"
        assert seeds[0].data == sample
        assert seeds[0].size == len(sample)

    def test_format_pin_filters_unrelated(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        _make_fake_tree(root)
        seeds = harvest_seeds(root, fmt="json", max_bytes=1024 * 1024)
        fmts = {s.fmt for s in seeds}
        assert "json" in fmts
        # wav / gz / png / binary blobs must not leak into a json-pinned set.
        assert "wav" not in fmts
        assert "gz" not in fmts
        assert "png" not in fmts
        # generic text stays allowed.
        assert "txt" in fmts

    def test_max_files_cap(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        _make_fake_tree(root)
        assert len(harvest_seeds(root, max_bytes=1024 * 1024, max_files=2)) == 2

    def test_empty_tree_returns_empty(self, tmp_path: Path) -> None:
        root = tmp_path / "empty"
        root.mkdir()
        assert harvest_seeds(root) == []


class TestBundledSamples:
    def test_json_xml_parse(self) -> None:
        json.loads(bundled_samples("json")[0].decode())
        ET.fromstring(bundled_samples("xml")[0])

    def test_gzip_zip_zlib_roundtrip(self) -> None:
        assert gzip.decompress(bundled_samples("gz")[0])
        with zipfile.ZipFile(io.BytesIO(bundled_samples("zip")[0])) as zf:
            assert zf.namelist()
        assert zlib.decompress(bundled_samples("zlib")[0])

    def test_png_is_structurally_valid(self) -> None:
        blob = bundled_samples("png")[0]
        assert blob.startswith(b"\x89PNG\r\n\x1a\n")
        # IDAT chunk must inflate (skip 8-byte signature + IHDR chunk header).
        idat_start = blob.index(b"IDAT") + 4
        length = struct.unpack(">I", blob[idat_start - 4:idat_start])[0]
        zlib.decompress(blob[idat_start:idat_start + length])

    def test_wav_has_riff_header(self) -> None:
        wav = bundled_samples("wav")[0]
        assert wav[:4] == b"RIFF" and wav[8:12] == b"WAVE"

    def test_unknown_format_returns_empty(self) -> None:
        assert bundled_samples("does-not-exist") == []


class TestValidateAndClassify:
    def test_command_shape(self) -> None:
        cmd = validate_seed_command("/sbin/harness", "/work/seed", timeout_s=5)
        assert cmd[0] == "/sbin/harness"
        assert cmd[1] == "-timeout=5"
        assert cmd[-1] == "/work/seed"

    def test_ok(self) -> None:
        assert classify_seed_run(0, "", "") is SeedVerdict.OK

    def test_crash_from_asan(self) -> None:
        stderr = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address"
        assert classify_seed_run(1, "", stderr) is SeedVerdict.CRASH

    def test_crash_from_signal(self) -> None:
        assert classify_seed_run(-11, "", "") is SeedVerdict.CRASH

    def test_timeout(self) -> None:
        assert classify_seed_run(124, "", "libFuzzer: timeout") is SeedVerdict.TIMEOUT

    def test_harness_error(self) -> None:
        stderr = "/sbin/harness: undefined symbol: LLVMFuzzerTestOneInput"
        assert classify_seed_run(1, "", stderr) is SeedVerdict.HARNESS_ERROR


class TestCorpusSplit:
    def test_crash_seeds_quarantined_not_in_normal(self) -> None:
        items = (
            CorpusSeed("a", b"aaa", "h1", 3, "json", "harvested:tests"),
            CorpusSeed("b", b"bbb", "h2", 3, "json", "bundled"),
        )
        verdicts = {"h1": SeedVerdict.CRASH, "h2": SeedVerdict.OK}
        split = apply_verdicts(items, verdicts)
        assert [i.name for i in split.normal] == ["b"]
        assert [i.name for i in split.crash_seeds] == ["a"]
        assert split.rejected == ()

    def test_harness_error_rejected(self) -> None:
        items = (CorpusSeed("c", b"ccc", "h3", 3, "txt", "bundled"),)
        split = apply_verdicts(items, {"h3": SeedVerdict.HARNESS_ERROR})
        assert split.normal == ()
        assert split.rejected[0].name == "c"


class TestPublicCorpus:
    def test_no_downloader_is_safe_offline(self) -> None:
        result = fetch_public_seed_corpus("json")
        assert result.status == "unavailable"
        assert result.files == ()

    def test_unsupported_format(self) -> None:
        result = fetch_public_seed_corpus("weirdfmt")
        assert result.status == "unsupported"

    def test_fake_downloader_writes_and_dedupes(self, tmp_path: Path) -> None:
        written: list[str] = []

        def fake_dl(url: str, dest: Path) -> None:
            written.append(url)
            dest.write_bytes(b"same public bytes")

        result = fetch_public_seed_corpus("json", downloader=fake_dl, dest=tmp_path / "pub")
        assert result.status == "fetched"
        assert written, "downloader must be invoked with the mapped URL"
        data = Path(result.files[0]).read_bytes()
        # identical public bytes dedupe against themselves.
        asm = assemble_seed_corpus(public_seeds=[data, data])
        assert asm.total_candidates == 2
        assert asm.total_after_dedup == 1
        assert asm.by_provenance == {"public": 1}


class TestAssembly:
    def test_provenance_and_dedup_counts(self, tmp_path: Path) -> None:
        root = tmp_path / "src"
        _make_fake_tree(root)
        harvested = harvest_seeds(root, max_bytes=1024 * 1024)
        asm = assemble_seed_corpus(
            harvested=harvested,
            bundled=bundled_samples("json"),
            public_seeds=[b"public blob"],
        )
        prov_keys = set(asm.by_provenance)
        assert any(k.startswith("harvested:") for k in prov_keys)
        assert "bundled" in prov_keys
        assert "public" in prov_keys
        # no candidate silently lost; kept == after dedup.
        assert asm.total_after_dedup == len(asm.items)
        # every item carries provenance + sha256 identity.
        assert all(i.sha256 and i.provenance for i in asm.items)


class TestHarvestReport:
    def test_parses_identity_and_category(self) -> None:
        sha = "a" * 64
        out = (
            f"HARVEST\t{sha}\t12\ttests/data/doc.xml\n"
            f"HARVEST\t{sha}\t12\ttests/data/doc.xml\n"          # duplicate
            "HARVEST\tdeadbeef\t12\ttests/x\n"                   # bad sha
            "HARVEST\t" + "b" * 64 + "\tzero\ttests/x\n"         # bad size
            "noise line\n"
            "HARVEST\t" + "c" * 64 + "\t3\texamples/run.js\n"
        )
        entries = parse_harvest_report(out)
        assert [e.relpath for e in entries] == [
            "tests/data/doc.xml", "examples/run.js"]
        assert entries[0].category == "tests"
        assert entries[1].category == "examples"

    def test_referenced_fallback_category(self) -> None:
        sha = "d" * 64
        entries = parse_harvest_report(f"HARVEST\t{sha}\t4\tdocs/sample.txt\n")
        assert entries[0].category == "referenced"


class TestHarvestSelection:
    def _seed(self, sha_char: str, size: int, category: str,
              fmt: str = "xml") -> HarvestedSeed:
        data = bytes([ord(sha_char)]) * size
        return HarvestedSeed(
            relpath=f"{category}/f_{sha_char}_{size}", data=data,
            sha256=sha_char * 64, size=size, source_category=category,
            fmt=fmt)

    def test_format_family_filter(self) -> None:
        seeds = [
            self._seed("a", 10, "tests", fmt="xml"),
            self._seed("b", 10, "examples", fmt="png"),
            self._seed("c", 10, "tests", fmt=""),
        ]
        sel = select_harvested(seeds, expected_formats={"text"})
        assert [s.sha256[0] for s in sel.selected] == ["a"]
        assert sel.dropped["format_mismatch"] == 1
        assert sel.dropped["unclassified"] == 1

    def test_size_bucket_diversity_beats_one_dir(self) -> None:
        # 10 tiny + 10 medium files from the same category. With a per-bucket
        # cap of 2 the selection must keep small and medium, not only the
        # first directory's tiny files.
        seeds = [self._seed(chr(ord("a") + i), 8, "tests") for i in range(10)]
        seeds += [self._seed(chr(ord("k") + i), 3000, "tests") for i in range(10)]
        sel = select_harvested(
            seeds, max_files=10, per_size_bucket_cap=2, per_category_cap=10)
        sizes = [s.size for s in sel.selected]
        assert sizes.count(8) == 2 and sizes.count(3000) == 2
        assert sel.dropped["size_bucket_cap"] == 16

    def test_category_cap_and_max_files(self) -> None:
        seeds = [self._seed(chr(ord("a") + i), 8 + i, "tests") for i in range(6)]
        seeds += [self._seed(chr(ord("a") + i), 4000 + i, "examples")
                  for i in range(4)]
        sel = select_harvested(
            seeds, max_files=3, per_category_cap=2,
            per_size_bucket_cap=99)
        assert sel.kept == 3
        assert sel.by_category.get("tests", 0) <= 2
        assert sel.dropped["category_cap"] + sel.dropped["max_files"] > 0

    def test_expectation_inference(self) -> None:
        assert format_family("js") == "text"
        assert format_family("png") == "binary"
        assert infer_expected_formats(["js", "xml"]) == frozenset(
            {"js", "xml", "text"})
        assert infer_expected_formats([]) == frozenset()


class TestDictTokens:
    def test_parses_named_and_bare_tokens(self) -> None:
        tokens = dict_tokens(
            '# comment\nnode="<root>"\n"<?xml"\nempty=""\nnode="<root>"\n')
        assert tokens == ["<root>", "<?xml"]

    def test_escaped_bytes_decode(self) -> None:
        assert dict_tokens('x="\\x00abc"') == ["\x00abc"]

    def test_limit(self) -> None:
        text = "\n".join(f't{i}="t{i}"' for i in range(10))
        assert len(dict_tokens(text, limit=3)) == 3

    def test_assembly_labels_zip_and_dict(self) -> None:
        asm = assemble_seed_corpus(
            zip_seeds=[("a.js", b"var x = 1;")],
            dict_seeds=[("tok", b"var")],
            expected_formats={"text"},
        )
        assert asm.by_provenance == {"zip": 1, "dict": 1}
        assert {i.fmt for i in asm.items} == {"js", "txt"}

    def test_zip_seed_survives_mismatched_expected_formats(self) -> None:
        # wavpack: shipped .wv seeds are unclassified binary, the .dict tokens
        # classify as text, so a text-only expectation used to delete the
        # fuzzer's own corpus (coverage 967 -> 131 edges, no crash in 300s).
        wv = b"wvpk" + bytes(range(256)) * 4
        asm = assemble_seed_corpus(
            zip_seeds=[("dsd.wv", wv)],
            dict_seeds=[("tok", b"wvpk")],
            expected_formats={"txt", "text"},
        )
        assert asm.by_provenance == {"zip": 1, "dict": 1}
        assert [i.data for i in asm.items if i.provenance == "zip"] == [wv]
        assert asm.skipped["fmt_filter"] == 0


class TestNulTwins:
    def test_adds_twin_for_text_only(self) -> None:
        items = (
            CorpusSeed("a", b"var x=1;", "h1", 8, "js", "zip"),
            CorpusSeed("b", b"\x89PNG\r\n\x1a\n", "h2", 8, "png", "harvested:tests"),
            CorpusSeed("c", b"done\x00", "h3", 5, "txt", "dict"),
        )
        twins, by_source = nul_terminated_twins(items)
        assert len(twins) == 1
        assert twins[0].data == b"var x=1;\x00"
        assert twins[0].provenance == "zip+nul"
        assert by_source == {"zip+nul": 1}

    def test_twin_follows_format_family(self) -> None:
        items = (
            CorpusSeed("a", b"<r/>", "h1", 4, "xml", "harvested:test"),
            CorpusSeed("b", b"x", "h2", 1, "gz", "zip"),
        )
        twins, _ = nul_terminated_twins(items)
        assert [t.fmt for t in twins] == ["xml"]


class TestHarvestScript:
    def test_script_is_target_agnostic_and_role_based(self) -> None:
        body = "\n".join(harvest_script_body()).lower()
        assert "harvest_index.tsv" in body
        assert "/src/*/" in body
        # framework trees are excluded by role, not by target id
        assert "llvm-project" in body and "compiler-rt" in body
        for literal in ("libxml2", "quickjs", "pcre2", "1972", "65393"):
            assert literal not in body

    def test_script_covers_semantic_and_reference_signals(self) -> None:
        body = "\n".join(harvest_script_body())
        assert "regextype posix-extended" in body
        assert "tests?|testdata" in body
        assert "harvest_refnames.txt" in body

