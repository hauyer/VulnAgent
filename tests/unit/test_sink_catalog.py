"""Stage II-1: dangerous sink catalog tests."""

from __future__ import annotations

from vulnagent.research.program_model import ProgramMap, RepoSnapshot, SymbolRef
from vulnagent.research.sink_catalog import DANGEROUS_SINKS, scan_sinks


def _pm(symbols: list[SymbolRef]) -> ProgramMap:
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id="s", project_identity="t", commit="", target_dir=".",
        ),
        symbols=tuple(symbols),
    )


def _sym(name: str) -> SymbolRef:
    return SymbolRef(
        name=name, qualified_name=name, kind="function",
        file="f.c", line_start=1, line_end=1, file_hash="h",
    )


class TestSinkCatalog:
    def test_sinks_have_argument_index(self) -> None:
        memcpy = next(s for s in DANGEROUS_SINKS if s.name == "memcpy")
        # memcpy(dst, src, n) -> length arg is the 3rd parameter.
        assert memcpy.arg_index == 2
        assert memcpy.cwe == "CWE-119"

    def test_scan_locates_dangerous_symbols(self) -> None:
        pm = _pm([_sym("strcpy"), _sym("cJSON_Parse"), _sym("memcpy")])
        sites = scan_sinks(pm)
        names = {s.sink.name for s in sites}
        assert "strcpy" in names
        assert "memcpy" in names
        # Each site binds a real location symbol.
        assert all(s.location.file for s in sites)

    def test_scan_ignores_benign_functions(self) -> None:
        pm = _pm([_sym("cJSON_Parse"), _sym("main")])
        assert scan_sinks(pm) == ()

    def test_no_duplicate_sink_sites(self) -> None:
        pm = _pm([_sym("strcpy"), _sym("strcpy"), _sym("memcpy")])
        names = {s.sink.name for s in scan_sinks(pm)}
        assert names == {"strcpy", "memcpy"}
