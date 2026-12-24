from __future__ import annotations

from pathlib import Path

from vulnagent.verification.leak_ownership import (
    LeakAllocation,
    LeakOwnershipContextBuilder,
)


def _leak_log() -> str:
    return (
        "==1==ERROR: LeakSanitizer: detected memory leaks\n\n"
        "Direct leak of 64 byte(s) in 1 object(s) allocated from:\n"
        "    #0 0x500000 in malloc\n"
        "    #1 0x401000 in alloc_small /src/proj/small.c:12\n\n"
        "Direct leak of 36944 byte(s) in 1 object(s) allocated from:\n"
        "    #0 0x500000 in malloc\n"
        "    #1 0x402000 in unpack_init /src/proj/unpack_utils.c:154\n"
        "    #2 0x403000 in main /src/proj/main.c:20\n\n"
        "SUMMARY: AddressSanitizer: 37008 byte(s) leaked in 2 allocation(s).\n"
    )


def test_largest_direct_leak_picks_first_project_frame() -> None:
    alloc = LeakOwnershipContextBuilder().largest_direct_leak(_leak_log())
    assert alloc == LeakAllocation(
        bytes=36944, function="unpack_init",
        file="/src/proj/unpack_utils.c", line=154)
    assert LeakOwnershipContextBuilder().largest_direct_leak("no leaks") is None


def test_ownership_map_extracts_symbols_and_cleanup_sites(tmp_path: Path) -> None:
    source = tmp_path / "unpack_utils.c"
    source.write_text(
        "#include <stdlib.h>\n"
        "int unpack_init(ctx *c) {\n"
        "    c->blockbuff = malloc(36944);\n"
        "    c->handle = pthread_create(NULL, NULL, worker, c);\n"
        "    return 0;\n"
        "}\n"
        "void unpack_free(ctx *c) {\n"
        "    free(c->blockbuff);\n"
        "    pthread_join(c->handle, NULL);\n"
        "}\n",
        encoding="utf-8",
    )
    hits = {
        "blockbuff": [
            {"path": "unpack_utils.c", "line": 8, "text": "free(c->blockbuff);"},
            {"path": "unpack_utils.c", "line": 3, "text": "c->blockbuff = malloc(...)"},
        ],
        "handle": [
            {"path": "unpack_utils.c", "line": 9,
             "text": "pthread_join(c->handle, NULL);"},
        ],
    }
    builder = LeakOwnershipContextBuilder(tmp_path)
    text = builder.build(_leak_log(), lambda q: {"hits": hits.get(q, [])})
    assert text.startswith("[ALLOCATION-DEALLOCATION OWNERSHIP MAP]")
    assert "36944 bytes allocated at /src/proj/unpack_utils.c:154" in text
    assert "blockbuff" in text and "handle" in text
    assert "free(c->blockbuff);" in text
    assert "pthread_join(c->handle, NULL);" in text
    assert "c->blockbuff = malloc" not in text
    assert len(text) <= 2500


def test_ownership_map_bounded_and_empty_when_unparseable(tmp_path: Path) -> None:
    builder = LeakOwnershipContextBuilder(tmp_path, max_chars=600)
    assert builder.build("garbage log without leak blocks", lambda q: []) == ""
    long_hits = [{"path": f"very/long/directory/name_{i}.c", "line": i,
                  "text": "free(blockbuff); " + "x" * 200} for i in range(50)]
    text = builder.build(_leak_log(), lambda q: {"hits": long_hits})
    assert text.startswith("[ALLOCATION-DEALLOCATION OWNERSHIP MAP]")
    assert len(text) <= 600