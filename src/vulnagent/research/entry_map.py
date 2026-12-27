"""Stage P0-2: explicit harness entry map (roadmap 2026-10-14 P0-2).

Real fuzz targets (libraries) have no ``main``. The entry points are defined by
the harness: ``LLVMFuzzerTestOneInput`` -> the public API under test. This
module records that mapping explicitly and audibly (harness file + hash + build
config provenance), instead of inferring entries from filenames or falling back
to "no entry -> unreachable".

When no entry mapping is available, reachability must return ``unknown`` —
never silently conclude ``statically_unreachable``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["EntryPoint", "EntryMap", "build_entry_map"]


@dataclass(frozen=True, slots=True)
class EntryPoint:
    """One harness entry -> public API mapping.

    Attributes:
        name: stable entry id (e.g. "entry-0").
        public_api: the public API actually called by the harness.
        harness_file: path to the harness source.
        harness_hash: sha256 of the harness file.
        provenance: e.g. "harness:LLVMFuzzerTestOneInput".
        symbol_id: unified symbol identity (qualified name) when locatable.
        callsite_id: unified call-site identity (CallSiteId) when the call
            expression was located in the harness; empty if unknown.
        line: 1-based line of the real call expression, 0 if unknown.
    """

    name: str
    public_api: str
    harness_file: str
    harness_hash: str
    provenance: str
    symbol_id: str = ""
    callsite_id: str = ""
    line: int = 0


@dataclass(frozen=True, slots=True)
class EntryMap:
    """The provenance-bearing entry map for one fuzz target."""

    entries: tuple[EntryPoint, ...]
    harness_file: str
    harness_hash: str
    build_config: str
    #: WP1 full entry classification (auditable): calls that did not match a
    #: unique function symbol, split into unmatched / ambiguous / indirect.
    unmatched: tuple[str, ...] = ()
    ambiguous: tuple[str, ...] = ()
    indirect_calls: tuple[str, ...] = ()
    has_syntax_error: bool = False

    def has_entries(self) -> bool:
        return len(self.entries) > 0

    def entry_names(self) -> tuple[str, ...]:
        return tuple(e.public_api for e in self.entries)


def _callsite_id(harness_file: str, api: str, line: int) -> str:
    import hashlib

    h = hashlib.sha256(f"{harness_file}|{api}|{line}".encode()).hexdigest()[:12]
    return f"cs-{h}"


def build_entry_map(
    *,
    harness_file: str,
    harness_hash: str,
    public_api_names: list[str],
    build_config: str = "",
    symbol_ids: dict[str, str] | None = None,
    callsites: dict[str, tuple[str, int, int | None]] | None = None,
    unmatched: tuple[str, ...] = (),
    ambiguous: tuple[str, ...] = (),
    indirect_calls: tuple[str, ...] = (),
    has_syntax_error: bool = False,
) -> EntryMap:
    """Build an EntryMap from the harness's declared public-API calls.

    Args:
        harness_file: path to the fuzz harness source.
        harness_hash: sha256 of the harness file.
        public_api_names: public APIs the harness invokes (TestOneInput -> API).
        build_config: compiler/sanitizer config string.
        symbol_ids: optional public_api -> unified symbol (qualified) name.
        callsites: optional public_api -> (file, line, column) of the real
            call expression; line/column unknown are kept as 0/None, never
            guessed.
        unmatched/ambiguous/indirect_calls: WP1 classification of calls that
            did not resolve to a unique function symbol.
        has_syntax_error: whether the harness parse tree reported errors.
    """
    entries = tuple(
        EntryPoint(
            name=f"entry-{i}",
            public_api=api,
            harness_file=harness_file,
            harness_hash=harness_hash,
            provenance=f"harness:{harness_file}::{api}",
            symbol_id=(symbol_ids or {}).get(api, ""),
            callsite_id=(
                _callsite_id(harness_file, api, (callsites or {}).get(api, ("", 0, None))[1])
                if api in (callsites or {})
                else ""
            ),
            line=(callsites or {}).get(api, ("", 0, None))[1] or 0,
        )
        for i, api in enumerate(public_api_names)
    )
    return EntryMap(
        entries=entries,
        harness_file=harness_file,
        harness_hash=harness_hash,
        build_config=build_config,
        unmatched=unmatched,
        ambiguous=ambiguous,
        indirect_calls=indirect_calls,
        has_syntax_error=has_syntax_error,
    )
