"""WP2 composition tests: one ProgramMap / TargetRef registry per task.

Acceptance (architecture_repair_plan_2026-10-16.md WP2):

* the same physical call site referenced by parsing, planning and verification
  resolves to the SAME stable id;
* two calls on the same line are NOT merged;
* a missing / unknown source location stays ``unresolved`` -- never guessed;
* a header *declaration* is not an AST call site: it is never resolved by
  ``file:line`` and its id does not depend on scan order.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.automation.target_ingest import TargetIngestor
from vulnagent.research.call_site import extract_call_sites
from vulnagent.research.program_index import (
    build_program_index,
    index_from_ingest_and_map,
)
from vulnagent.research.program_facts import build_sync_program_index
from vulnagent.research.hypothesis_generator import build_pre_execution_hypothesis_set
from vulnagent.research.program_model import ProgramMap, RepoSnapshot
from vulnagent.research.target_ref import (
    AMBIGUOUS,
    RESOLVED,
    UNRESOLVED,
    TargetRef,
    stable_callsite_id,
)


def _fact(*, callee, file, line, column=5, enclosing="parse", file_hash="hh"):
    return {
        "callee": callee,
        "file": file,
        "line": line,
        "column": column,
        "qualified_function": enclosing,
        "function": enclosing,
        "arguments": ["a", "b", "n"],
        "file_hash": file_hash,
    }


def _pm(*facts, snapshot_id="snap-map", call_graph=None):
    return ProgramMap(
        snapshot=RepoSnapshot(
            snapshot_id=snapshot_id, project_identity="t", commit="c1",
            target_dir=".",
            file_hashes={f["file"]: f["file_hash"] for f in facts},
        ),
        call_graph=call_graph or {},
        call_facts=tuple(facts),
    )


def _declared(name, header="libx.h", hhash="h1"):
    sid = stable_callsite_id(
        source_snapshot_id="snap-map", file_path=header, file_hash=hhash,
        enclosing_function="(public-entry)", callee_name=name,
        line_start=0, line_end=0, column=-1, occurrence=0,
    )
    return TargetRef(
        source_location=f"{header}:0", stable_callsite_id=sid,
        enclosing_function="(public-entry)", callee_name=name,
        file=header, line=None, column=None, file_hash=hhash,
        source_snapshot_id="snap-map", entry_api=name,
    )


class TestUnifiedIdentity:
    def test_same_callsite_id_across_parse_plan_verify(self) -> None:
        """parse (extract) -> plan (locate) -> verify (id lookup) all land on
        the same stable id through the shared registry."""
        pm = _pm(_fact(callee="strcpy", file="parse.c", line=42, column=7))
        # parse stage
        parsed = extract_call_sites(pm, {"strcpy"})
        assert len(parsed) == 1
        # assemble the one index
        index = index_from_ingest_and_map(None, pm)
        # plan stage resolves file:line
        planned = index.locate(file="parse.c", line=42)
        assert planned["status"] == RESOLVED
        # verify stage looks the id back up
        verified = index.registry.lookup_by_id(planned["callsite_id"])
        assert verified is not None
        # all three agree on the identity
        assert planned["callsite_id"] == parsed[0].site_id == verified.stable_callsite_id
        assert verified.file == "parse.c" and verified.line == 42

    def test_two_calls_same_line_not_merged(self) -> None:
        """Two sibling calls on the same line (different columns) stay two
        distinct sites -- the registry reports the line as ambiguous rather
        than collapsing them."""
        pm = _pm(
            _fact(callee="memcpy", file="util.c", line=10, column=5),
            _fact(callee="memcpy", file="util.c", line=10, column=40),
        )
        sites = extract_call_sites(pm, {"memcpy"})
        assert len(sites) == 2
        assert sites[0].site_id != sites[1].site_id

        index = index_from_ingest_and_map(None, pm)
        ids = {ref.stable_callsite_id for ref in index.call_sites}
        assert len(ids) == 2  # not collapsed to one
        # The line holds two sites -> the caller must disambiguate by id,
        # never by guessing which one.
        assert index.registry.resolve_status("util.c", 10) == AMBIGUOUS
        assert index.registry.resolve("util.c", 10) is None

    def test_missing_source_stays_unresolved(self) -> None:
        """A call fact without a real file / line is emitted unresolved and is
        never resolved by a file:line lookup; an unknown id stays unresolved."""
        pm = _pm(
            _fact(callee="strcpy", file="parse.c", line=42, column=7),
            _fact(callee="free", file="unknown", line=None, column=None),
        )
        index = index_from_ingest_and_map(None, pm)
        unknown = [r for r in index.call_sites if r.callee_name == "free"]
        assert len(unknown) == 1
        assert unknown[0].resolution_status == UNRESOLVED

        # No registered site at an invented location -> unresolved, not guessed.
        assert index.locate(file="nope.c", line=999)["status"] == UNRESOLVED
        # An id that does not exist in the shared registry -> unresolved.
        assert index.locate(callsite_id="cs-does-not-exist")["status"] == UNRESOLVED

    def test_semantic_context_never_joins_facts_from_another_file_hash(self) -> None:
        """Same file/line text under a different source hash is not evidence."""
        call = {
            **_fact(
                callee="memcpy", file="parse.c", line=42, column=7,
                enclosing="parse", file_hash="hh",
            ),
            "kind": "call",
            "arguments": ["dst", "src", "size"],
            "argument_identifiers": [["dst"], ["src"], ["size"]],
        }
        ref = extract_call_sites(_pm(call), {"memcpy"})[0].to_target_ref()
        changed_fact = {**call, "file_hash": "changed-hash"}
        index = build_program_index(
            source_snapshot_id="snap-map",
            call_sites=(ref,),
            parser="tree_sitter",
            source_facts=(changed_fact,),
        )

        context = index.semantic_context_for_callsite(ref.stable_callsite_id)

        assert context["status"] == "unavailable"
        assert context["reason"] == "sink_call_fact_missing"
        assert context["facts"] == []

    def test_semantic_context_cache_is_bounded_and_drops_raw_parser_facts(self) -> None:
        """Long-running tasks retain compact lead slices, not the full AST facts."""
        facts = [
            {
                **_fact(
                    callee="memcpy", file="parse.c", line=10 + index,
                    column=7, enclosing="parse", file_hash="hh",
                ),
                "kind": "call",
                "arguments": ["dst", "src", "size"],
                "argument_identifiers": [["dst"], ["src"], ["size"]],
            }
            for index in range(17)
        ]
        index = index_from_ingest_and_map(None, _pm(*facts))

        assert index.source_facts == ()
        assert len(index.semantic_contexts) == 16
        assert index.semantic_contexts_truncated is True
        outside_cap = index.semantic_context_for_callsite(
            index.call_sites[-1].stable_callsite_id,
        )
        assert outside_cap["status"] == "unavailable"
        assert outside_cap["reason"] == "semantic_context_not_materialized_within_cap"


class TestDeclaredEntrySeparation:
    def test_declared_entry_is_not_a_call_site(self) -> None:
        """A header declaration has line=None: it is selectable as a harness
        entry but can never be resolved by file:line (not a vuln location)."""
        index = build_program_index(
            source_snapshot_id="snap-map",
            declared_entries=(_declared("x_open"), _declared("x_close")),
            call_sites=(),
        )
        assert set(index.entry_api_names) == {"x_open", "x_close"}
        # file:line lookup never returns a declaration.
        assert index.registry.resolve("libx.h", 0) is None
        assert index.registry.resolve_status("libx.h", 0) == UNRESOLVED
        # but the declaration id is reachable by id (harness entry selection).
        ref = index.registry.lookup_by_id(index.declared_entries[0].stable_callsite_id)
        assert ref is not None and ref.entry_api == "x_open"

    def test_declared_entry_id_independent_of_scan_order(self) -> None:
        """Reversing the declaration scan order must not shift the ids."""
        first = build_program_index(
            source_snapshot_id="snap-map",
            declared_entries=(_declared("a"), _declared("b"), _declared("c")),
        )
        second = build_program_index(
            source_snapshot_id="snap-map",
            declared_entries=(_declared("c"), _declared("b"), _declared("a")),
        )
        assert {r.stable_callsite_id for r in first.declared_entries} == {
            r.stable_callsite_id for r in second.declared_entries
        }


class TestIngestAndMapFold:
    def test_ingest_declarations_and_map_share_one_snapshot_id(
        self, tmp_path: Path
    ) -> None:
        """The ingest registry (header declarations) and the ProgramMap (AST
        facts) fold into one index under one snapshot identity."""
        proj = tmp_path / "libx-1.0"
        (proj / "include").mkdir(parents=True)
        (proj / "include" / "libx.h").write_text(
            "x_ctx *x_open(const uint8_t *data, size_t size);\n"
            "void x_close(x_ctx *ctx);\n",
            encoding="utf-8",
        )
        (proj / "libx.c").write_text(
            "void x_parse(x_ctx *c){strcpy(c->buf, c->in);}\n", encoding="utf-8"
        )
        ingest = TargetIngestor(tmp_path / "ws").ingest(str(proj))

        pm = _pm(
            _fact(callee="strcpy", file="libx.c", line=1, column=0,
                  enclosing="x_parse", file_hash="lc"),
            snapshot_id="snap-map",
            call_graph={"x_open": ("x_parse",)},
        )
        index = index_from_ingest_and_map(ingest, pm)

        # One unified identity, taken from the ProgramMap snapshot.
        assert index.source_snapshot_id == "snap-map"
        for ref in index.declared_entries:
            assert ref.source_snapshot_id == "snap-map"
        # Both populations live in the same registry.
        assert len(index.call_sites) == 1
        assert set(index.entry_api_names) >= {"x_open", "x_close"}
        # The AST call site resolves by file:line.
        located = index.locate(file="libx.c", line=1)
        assert located["status"] == RESOLVED
        site = index.registry.lookup_by_id(located["callsite_id"])
        assert site is not None
        assert site.entry_api == "x_open"
        assert site.entry_to_callsite_path == ("x_open", "x_parse")
        hypothesis_set = build_pre_execution_hypothesis_set(index, run_id="path-test")
        assert hypothesis_set.hypotheses[0].callsite_id == site.stable_callsite_id
        assert hypothesis_set.hypotheses[0].callsite == "libx.c:1"

    def test_multiple_declared_entry_paths_remain_unresolved(self, tmp_path: Path) -> None:
        """A positive graph with multiple possible public roots is not
        arbitrarily attributed to one harness entry."""
        proj = tmp_path / "libx-ambiguous"
        (proj / "include").mkdir(parents=True)
        (proj / "include" / "libx.h").write_text(
            "void x_open(void);\nvoid x_close(void);\n", encoding="utf-8",
        )
        (proj / "libx.c").write_text("void x_parse(void){strcpy(a,b);}\n", encoding="utf-8")
        ingest = TargetIngestor(tmp_path / "ws").ingest(str(proj))
        pm = _pm(
            _fact(callee="strcpy", file="libx.c", line=1, column=20,
                  enclosing="x_parse", file_hash="lc"),
            snapshot_id="snap-map",
            call_graph={"x_open": ("x_parse",), "x_close": ("x_parse",)},
        )

        index = index_from_ingest_and_map(ingest, pm)
        site = index.call_sites[0]
        assert site.entry_api == ""
        assert site.entry_to_callsite_path == ()

    def test_formal_sync_builder_uses_native_callgraph_for_entry_path(
        self, tmp_path: Path,
    ) -> None:
        """The production sync adapter must prefer native call facts and
        resolve a positive public-entry -> wrapper -> sink path."""
        project = tmp_path / "libx-native"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "static void x_parse_inner(const uint8_t *data, size_t size) {\n"
            "    char dst[8];\n"
            "    int state = STATE_HEADER;\n"
            "    if (state != STATE_HEADER) return;\n"
            "    state = STATE_BODY;\n"
            "    size_t copy_len = data[2];\n"
            "    if (copy_len > sizeof(dst)) return;\n"
            "    memcpy(dst, data + 3, copy_len);\n"
            "    reset_state(&state);\n"
            "}\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            "    x_parse_inner(data, size);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "native-ws").ingest(str(project))

        index = build_sync_program_index(
            source_dir=project, ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )

        assert index.parser == "tree_sitter"
        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        assert site.source_snapshot_id == index.source_snapshot_id
        assert site.path_resolved is True
        assert site.entry_api == "x_open"
        assert site.entry_to_callsite_path == (
            "src.libx.x_open", "src.libx.x_parse_inner",
        )
        semantic = index.semantic_context_for_callsite(site.stable_callsite_id)
        assert semantic["status"] == "available"
        assert semantic["source_snapshot_id"] == index.source_snapshot_id
        assert semantic["callsite"]["file_hash"] == site.file_hash
        assert semantic["size_arguments"] == [{
            "position": 2,
            "expression": "copy_len",
            "identifiers": ["copy_len"],
            "basis": "callee_name_convention_unverified",
        }]
        assert {item["name"] for item in semantic["input_parameter_candidates"]} >= {
            "data",
        }
        data_parameter = next(
            item for item in semantic["input_parameter_candidates"]
            if item["name"] == "data"
        )
        assert "*" in data_parameter["declarator"]
        assert semantic["input_origin_statuses"] == [
            "entry_function_parameter_candidate",
        ]
        assert len(semantic["call_argument_bindings"]) == 1
        assert all(
            item["relation"] == "static_call_argument_binding"
            and item["control_status"] == "not_proven"
            for item in semantic["call_argument_bindings"]
        )
        assert {item["kind"] for item in semantic["facts"]} >= {
            "assignment", "condition",
        }
        condition = next(
            item for item in semantic["facts"]
            if item["kind"] == "condition"
        )
        assert condition["comparisons"] == [{
            "operator": ">",
            "left": "copy_len",
            "right": "sizeof(dst)",
            "left_identifiers": ["copy_len"],
            "right_identifiers": ["dst"],
            "size_argument_identifier_overlap": ["copy_len"],
            "sink_destination_identifier_overlap": ["dst"],
            "basis": "native_ast_syntax_only",
        }]
        assert condition["comparisons_truncated"] is False
        source_assignment = next(
            item for item in semantic["facts"]
            if item["kind"] == "assignment"
            and item["targets"] == ["copy_len"]
        )
        assert source_assignment["index_expressions"] == [{
            "container": "data",
            "index": "2",
            "container_identifiers": ["data"],
            "index_identifiers": [],
            "basis": "native_ast_index_expression",
        }]
        destination = next(
            item for item in semantic["facts"]
            if item["kind"] == "array_declaration"
        )
        assert destination["name"] == "dst"
        assert destination["declared_size"] == "8"
        assert destination["declared_capacity_literal"] == 8
        assert destination["sink_destination_match"] is True
        assert destination["relation"] == "sink_destination_name_overlap_unverified"
        chain = semantic["length_semantics"]
        assert chain["schema"] == "length-semantics-candidates/1"
        assert chain["status"] == "connected"
        assert chain["input_parameter_origins"] == [{
            "function": "src.libx.x_parse_inner",
            "name": "data",
            "position": 0,
            "file_hash": site.file_hash,
            "type": "uint8_t",
            "declarator": "*data",
            "origin_status": "entry_function_parameter_candidate",
            "entry_parameter": {
                "function": "src.libx.x_open",
                "name": "data",
                "position": 0,
                "type": "uint8_t",
                "declarator": "*data",
                "file": "src/libx.c",
                "file_hash": site.file_hash,
            },
        }]
        assert chain["source_assignments"][0]["index_expressions"][0]["index"] == "2"
        assert chain["boundary_comparisons"][0]["operator"] == ">"
        assert chain["destination_declarations"][0]["declared_capacity_literal"] == 8
        assert chain["external_control"] == "unknown"
        assert chain["control_flow"] == "not_proven"
        cfg_projection = semantic["control_flow_projection"]
        assert cfg_projection["schema"] == "callsite-control-flow/1"
        assert cfg_projection["status"] == "available"
        cfg_guard = next(
            item for item in cfg_projection["candidates"]
            if item["condition"] == "(copy_len > sizeof(dst))"
        )
        assert cfg_guard["status"] == "bounded_syntax_candidate"
        assert cfg_guard["true_branch_reaches_sink"] is False
        assert cfg_guard["false_branch_reaches_sink"] is True
        assert cfg_guard["entry_reaches_sink_without_condition"] is False
        lifecycle = semantic["state_lifecycle_projection"]
        assert lifecycle["schema"] == "state-lifecycle-candidates/1"
        assert lifecycle["status"] == "available"
        state_candidate = lifecycle["state_write_guard_candidates"][0]
        assert state_candidate["state_identifier"] == "state"
        assert state_candidate["compared_value"] == "STATE_HEADER"
        assert state_candidate["operator"] == "!="
        assert state_candidate["write_expression"] == "STATE_HEADER"
        assert state_candidate["basis"] == (
            "same_function_write_and_equality_syntax_candidate"
        )
        state_cfg = state_candidate["condition_to_sink_control_flow"]
        assert state_cfg["status"] == "bounded_syntax_candidate"
        assert state_cfg["entry_reaches_condition"] is True
        assert state_cfg["true_branch_reaches_sink"] is False
        assert state_cfg["false_branch_reaches_sink"] is True
        assert state_cfg["entry_reaches_sink_without_condition"] is False
        reset_candidate = next(
            item for item in lifecycle["related_call_candidates"]
            if item["callee"] == "reset_state"
        )
        assert reset_candidate["name_hint"] == "reset_name_candidate"
        assert reset_candidate["related_identifiers"] == ["state"]
        assert lifecycle["source_snapshot_id"] == index.source_snapshot_id
        assert lifecycle["callsite_id"] == site.stable_callsite_id
        assert all(
            item["file_hash"] == site.file_hash
            and item["relation"] in {
                "same_function_identifier_overlap",
                "sink_destination_name_overlap_unverified",
            }
            for item in semantic["facts"]
        )

        from copy import deepcopy
        from vulnagent.research.input_recipe import resolve_binary_length_recipe

        binary_condition = (
            "binary_length_field_offset=2; width=1; endian=little; "
            "capacity=8; payload_offset=3; magic_hex=4c58; length_unit=bytes"
        )
        assert resolve_binary_length_recipe(
            {"default": binary_condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is not None

        assert resolve_binary_length_recipe(
            {"default": binary_condition.replace("capacity=8", "capacity=16")},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is None
        assert resolve_binary_length_recipe(
            {"default": binary_condition.replace(
                "field_offset=2", "field_offset=1",
            )},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is None
        unresolved_origin = deepcopy(semantic)
        unresolved_origin["length_semantics"]["input_parameter_origins"][0][
            "origin_status"
        ] = "entry_path_unresolved"
        assert resolve_binary_length_recipe(
            {"default": binary_condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=unresolved_origin,
        ) is None
        scalar_input_origin = deepcopy(semantic)
        scalar_data = next(
            item for item in scalar_input_origin["input_parameter_candidates"]
            if item["name"] == "data"
        )
        scalar_data["declarator"] = "data"
        assert resolve_binary_length_recipe(
            {"default": binary_condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=scalar_input_origin,
        ) is None
        ambiguous_index = deepcopy(semantic)
        ambiguous_index["length_semantics"]["source_assignments"][0][
            "index_expressions"
        ].append({
            "container": "data",
            "index": "2",
            "container_identifiers": ["data"],
            "index_identifiers": [],
            "basis": "native_ast_index_expression",
        })
        assert resolve_binary_length_recipe(
            {"default": binary_condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=ambiguous_index,
        ) is None
        offset_index_container = deepcopy(semantic)
        offset_index_container["length_semantics"]["source_assignments"][0][
            "index_expressions"
        ][0]["container"] = "(data + 3)"
        assert resolve_binary_length_recipe(
            {"default": binary_condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=offset_index_container,
        ) is None
        assert resolve_binary_length_recipe(
            {
                site.stable_callsite_id: "invalid",
                "default": binary_condition,
            },
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is None

        hypothesis_set = build_pre_execution_hypothesis_set(
            index, run_id="semantic-context-test",
        )
        hypothesis_evidence = next(
            item for item in hypothesis_set.evidence_refs
            if item["callsite_id"] == site.stable_callsite_id
        )
        assert hypothesis_evidence["semantic_context"] == semantic
        semantic["facts"].clear()
        assert index.semantic_context_for_callsite(
            site.stable_callsite_id,
        )["facts"]

    def test_state_lifecycle_projection_rejects_other_identity_facts(self) -> None:
        from vulnagent.research.program_index import (
            _project_state_lifecycle_candidates,
        )

        facts = [
            {
                "kind": "assignment", "line": 4, "function": "parse",
                "file_hash": "other-file", "targets": ["state"],
                "expression": "STATE_HEADER",
            },
            {
                "kind": "condition", "line": 5, "function": "other",
                "file_hash": "same-file", "expression": "state == STATE_HEADER",
                "comparisons": [{
                    "operator": "==", "left": "state",
                    "right": "STATE_HEADER",
                }],
            },
            {
                "kind": "call", "line": 8, "function": "parse",
                "file_hash": "same-file", "callee": "reset_state",
                "argument_identifiers": [["state"]],
            },
        ]

        projection = _project_state_lifecycle_candidates(
            local_facts=facts,
            function="parse",
            file_hash="same-file",
            callsite_line=8,
            source_snapshot_id="snapshot-current",
            callsite_id="callsite-current",
            related_identifiers=set(),
        )

        assert projection["status"] == "no_related_candidates"
        assert projection["state_write_guard_candidates"] == []
        assert projection["related_call_candidates"] == []

    def test_state_lifecycle_projection_marks_fact_cap_as_partial(self) -> None:
        from vulnagent.research.program_index import (
            _project_state_lifecycle_candidates,
        )

        facts = [
            {
                "kind": "assignment", "line": 10, "function": "parse",
                "file_hash": "same-file", "targets": [f"state_{i}"],
                "expression": "STATE_HEADER",
            }
            for i in range(385)
        ]

        projection = _project_state_lifecycle_candidates(
            local_facts=facts,
            function="parse",
            file_hash="same-file",
            callsite_line=10,
            source_snapshot_id="snapshot-current",
            callsite_id="callsite-current",
            related_identifiers=set(),
        )

        assert projection["status"] == "partial"
        assert projection["reason"] == "candidate_or_fact_cap_reached"
        assert projection["examined_fact_count"] == projection["fact_cap"] == 384
        assert projection["truncated"] is True

    def test_bounded_caller_assignments_reach_binary_field_recipe(
        self, tmp_path: Path,
    ) -> None:
        """Follow one bounded wrapper assignment without claiming taint."""
        project = tmp_path / "libx-wrapper-assignment"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "static void x_parse_inner(const uint8_t *payload, size_t copy_len) {\n"
            "    char dst[8];\n"
            "    if (copy_len > 9) return;\n"
            "    memcpy(dst, payload, copy_len);\n"
            "}\n"
            "static void x_parse_wrapper(const uint8_t *payload, size_t copy_len) {\n"
            "    x_parse_inner(payload + 2, copy_len);\n"
            "}\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            "    size_t copy_len = data[2];\n"
            "    x_parse_wrapper(data + 1, copy_len);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "wrapper-assignment-ws").ingest(
            str(project),
        )
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )

        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        semantic = index.semantic_context_for_callsite(site.stable_callsite_id)
        length = semantic["length_semantics"]
        assert site.entry_to_callsite_path == (
            "src.libx.x_open", "src.libx.x_parse_wrapper",
            "src.libx.x_parse_inner",
        )
        assert length["status"] == "connected"
        assert set(length["input_origin_statuses"]) == {
            "entry_function_parameter_candidate",
            "entry_function_assignment_candidate",
        }
        origins = {item["name"]: item for item in length["input_parameter_origins"]}
        assert origins["payload"]["entry_parameter"]["name"] == "data"
        assert origins["copy_len"]["entry_parameter"]["name"] == "data"
        assert origins["copy_len"]["assignment_chain"][0]["expression"] == (
            "data[2]"
        )
        assert {item["argument_expression"] for item in semantic[
            "call_argument_bindings"
        ]} >= {
            "payload + 2", "data + 1",
        }
        assert length["input_origin_assignments"]
        assert any(
            item["sink_parameter"] == "copy_len"
            and item["index_expressions"][0]["index"] == "2"
            for item in length["input_origin_assignments"]
        )
        assert any(
            item["targets"] == ["copy_len"]
            and item["basis"] == "bounded_call_argument_source_assignment"
            for item in length["source_assignments"]
        )
        assert length["external_control"] == "unknown"
        payload_projection = length["payload_offset_projection"]
        assert payload_projection["status"] == "available"
        assert payload_projection["candidates"][0]["offset"] == 3
        assert payload_projection["candidates"][0]["entry_type"] == "uint8_t"
        assert [step["expression"] for step in payload_projection[
            "candidates"
        ][0]["trace"]] == ["payload + 2", "data + 1"]
        assert any(
            "caller assignments require one same-file source assignment" in item
            for item in length["limitations"]
        )

        from vulnagent.research.input_recipe import resolve_binary_length_recipe

        condition = (
            "binary_length_field_offset=2; width=1; endian=little; "
            "capacity=8; payload_offset=3; magic_hex=4c58; length_unit=bytes"
        )
        assert resolve_binary_length_recipe(
            {"default": condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is not None
        assert resolve_binary_length_recipe(
            {"default": condition.replace("payload_offset=3", "payload_offset=4")},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is None
        from copy import deepcopy

        non_byte_addressed = deepcopy(semantic)
        non_byte_addressed["length_semantics"]["payload_offset_projection"][
            "candidates"
        ][0]["entry_parameter"]["type"] = "uint32_t"
        non_byte_addressed["length_semantics"]["payload_offset_projection"][
            "candidates"
        ][0]["entry_type"] = "uint32_t"
        assert resolve_binary_length_recipe(
            {"default": condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=non_byte_addressed,
        ) is None
        non_byte_wrapper_parameter = deepcopy(semantic)
        non_byte_wrapper_parameter["length_semantics"][
            "payload_offset_projection"
        ]["candidates"][0]["offset_components"][0]["type"] = "uint32_t"
        assert resolve_binary_length_recipe(
            {"default": condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=non_byte_wrapper_parameter,
        ) is None
        unrelated_entry_path = deepcopy(semantic)
        unrelated_entry_path["length_semantics"]["entry_to_callsite_path"][0] = (
            "src.libx.x_other"
        )
        assert resolve_binary_length_recipe(
            {"default": condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=unrelated_entry_path,
        ) is None

    def test_non_parameter_pointer_arithmetic_does_not_claim_byte_offset(
        self, tmp_path: Path,
    ) -> None:
        project = tmp_path / "libx-local-pointer-offset"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            "    char dst[8];\n"
            "    const uint8_t *payload = data + 1;\n"
            "    size_t copy_len = data[2];\n"
            "    if (copy_len > 9) return 0;\n"
            "    memcpy(dst, payload + 2, copy_len);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "local-pointer-ws").ingest(
            str(project),
        )
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )
        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        semantic = index.semantic_context_for_callsite(site.stable_callsite_id)
        assert semantic["length_semantics"]["payload_offset_projection"][
            "status"
        ] == "unavailable"
        from vulnagent.research.input_recipe import resolve_binary_length_recipe

        condition = (
            "binary_length_field_offset=2; width=1; endian=little; "
            "capacity=8; payload_offset=3; magic_hex=4c58; length_unit=bytes"
        )
        assert resolve_binary_length_recipe(
            {"default": condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is None

    def test_entry_field_read_cfg_is_preserved_through_sink_path(
        self, tmp_path: Path,
    ) -> None:
        project = tmp_path / "libx-entry-field-cfg"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "static int x_parse(const uint8_t *payload, size_t copy_len) {\n"
            "    char dst[8];\n"
            "    memcpy(dst, payload, copy_len);\n"
            "    return 0;\n"
            "}\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            "    if (size < 3) return -1;\n"
            "    size_t copy_len = data[2];\n"
            "    return x_parse(data + 3, copy_len);\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "entry-field-cfg-ws").ingest(
            str(project),
        )
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )
        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        semantic = index.semantic_context_for_callsite(site.stable_callsite_id)
        length = semantic["length_semantics"]
        assert length["external_control"] == "unknown"
        assert length["input_origin_assignments"][0]["basis"] == (
            "bounded_cfg_dominance_candidate"
        )
        projection = length["input_extent_projection"]
        assert projection["status"] == "available"
        candidate = projection["field_candidates"][0]
        assert candidate["entry_parameter_indexed_fields"] == [2]
        check = candidate["extent_check_candidates"][0]
        flow = check["field_read_control_flow"]
        assert flow["status"] == "bounded_syntax_cfg_candidate"
        assert flow["true_branch_reaches_field_read"] is False
        assert flow["false_branch_reaches_field_read"] is True
        assert flow["entry_reaches_field_read_without_condition"] is False
        assert flow["control_flow"] == "not_proven"
        assert flow["dominance"] == "not_proven"
        assert flow["external_control"] == "unknown"

    def test_caller_cfg_rejects_assignment_bypass_path(self) -> None:
        from vulnagent.research.program_index import (
            _bounded_cfg_assignment_dominates_call,
        )

        identity = {
            "function": "src.libx.x_open",
            "qualified_function": "src.libx.x_open",
            "file_hash": "a1b2c3d4",
        }
        facts = [
            {
                **identity,
                "kind": "cfg_manifest",
                "basis": "native_statement_cfg/1",
                "node_count": 6,
                "edge_count": 6,
                "truncated": False,
                "unsupported_node_types": [],
            },
            *[
                {
                    **identity,
                    "kind": "cfg_node",
                    "node_id": node_id,
                    "node_type": node_type,
                    "text": text,
                    "line": line,
                }
                for node_id, node_type, text, line in [
                    ("cfg-1", "entry", "x_open", 1),
                    ("cfg-2", "condition", "size < 3", 2),
                    ("cfg-3", "assignment", "size_t copy_len = data[2];", 3),
                    ("cfg-4", "join", "if-join", 3),
                    ("cfg-5", "call", "x_parse(data + 3, copy_len);", 4),
                    ("cfg-6", "exit", "x_open", 1),
                ]
            ],
            *[
                {
                    **identity,
                    "kind": "cfg_edge",
                    "source": source,
                    "target": target,
                    "edge_kind": edge_kind,
                }
                for source, target, edge_kind in [
                    ("cfg-1", "cfg-2", "next"),
                    ("cfg-2", "cfg-3", "true"),
                    ("cfg-2", "cfg-4", "false"),
                    ("cfg-3", "cfg-4", "next"),
                    ("cfg-4", "cfg-5", "next"),
                    ("cfg-5", "cfg-6", "return"),
                ]
            ],
        ]
        assignment = {
            **identity,
            "kind": "assignment",
            "line": 3,
            "targets": ["copy_len"],
            "expression": "data[2]",
        }
        call = {
            **identity,
            "kind": "call",
            "line": 4,
            "callee": "x_parse",
        }
        assert not _bounded_cfg_assignment_dominates_call(
            all_facts=facts,
            function="src.libx.x_open",
            file_hash="a1b2c3d4",
            assignment=assignment,
            call=call,
        )

    @pytest.mark.parametrize(
        ("extent_guard", "expected_branches"),
        [
            ("if (size < 3) return -1;\n", (False, True, False)),
            (
                "if (size >= 3) { (void)size; } else return -1;\n",
                (True, False, False),
            ),
            ("if (size < 3) { (void)size; }\n", (True, True, False)),
            ("", None),
        ],
        ids=[
            "early-return-guard", "positive-branch-guard",
            "comparison-does-not-block-read", "no-comparison",
        ],
    )
    def test_input_extent_projection_keeps_comparisons_as_unproven_candidates(
        self, tmp_path: Path, extent_guard: str,
        expected_branches: tuple[bool, bool, bool] | None,
    ) -> None:
        project = tmp_path / "libx-input-extent"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            "    char dst[8];\n"
            f"    {extent_guard}"
            "    size_t copy_len = data[2];\n"
            "    if (copy_len > 9) return -1;\n"
            "    memcpy(dst, data + 3, copy_len);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "input-extent-ws").ingest(
            str(project),
        )
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )
        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        semantic = index.semantic_context_for_callsite(site.stable_callsite_id)
        projection = semantic["length_semantics"]["input_extent_projection"]
        assert projection["status"] == "available"
        assert len(projection["field_candidates"]) == 1
        field = projection["field_candidates"][0]
        assert field["entry_parameter_indexed_fields"] == [2]
        assert field["required_input_bytes_candidate"] == 3
        assert field["sufficiency"] == "unknown"
        assert field["extent_check_status"] == (
            "available" if expected_branches is not None else "no_candidate"
        )
        assert len(field["extent_check_candidates"]) == (
            1 if expected_branches is not None else 0
        )
        if expected_branches is not None:
            check = field["extent_check_candidates"][0]
            assert check["parameter"] == "size"
            assert check["constant"] == 3
            assert check["external_control"] == "unknown"
            flow = check["field_read_control_flow"]
            assert flow["status"] == "bounded_syntax_cfg_candidate"
            assert flow["control_flow"] == "not_proven"
            assert flow["dominance"] == "not_proven"
            assert flow["external_control"] == "unknown"
            assert (
                flow["true_branch_reaches_field_read"],
                flow["false_branch_reaches_field_read"],
                flow["entry_reaches_field_read_without_condition"],
            ) == expected_branches

    def test_input_extent_projection_rejects_offset_index_container(
        self, tmp_path: Path,
    ) -> None:
        project = tmp_path / "libx-offset-input-extent"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            "    char dst[8];\n"
            "    size_t copy_len = (data + 3)[2];\n"
            "    memcpy(dst, data + 6, copy_len);\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "offset-input-extent-ws").ingest(
            str(project),
        )
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )
        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        context = index.semantic_context_for_callsite(site.stable_callsite_id)
        if index.parser == "tree_sitter":
            projection = context["length_semantics"]["input_extent_projection"]
            assert projection["status"] == "unavailable"
            assert projection["reason"] == "input_field_source_unresolved"
            assert projection["field_candidates"] == []
        else:
            assert context["reason"] == "native_ast_facts_unavailable"
            assert "length_semantics" not in context

    @pytest.mark.parametrize(
        "pointer_rebind",
        ["x_advance(&data);", "data++;"],
        ids=["address-escape-to-call", "direct-pointer-increment"],
    )
    def test_input_extent_and_payload_offsets_reject_rebound_entry_pointer(
        self, tmp_path: Path, pointer_rebind: str,
    ) -> None:
        project = tmp_path / "libx-rebound-input-pointer"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "void x_open(uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "static void x_advance(uint8_t **cursor) { *cursor += 3; }\n"
            "void x_open(uint8_t *data, size_t size) {\n"
            "    char dst[8];\n"
            f"    {pointer_rebind}\n"
            "    size_t copy_len = data[2];\n"
            "    memcpy(dst, data + 6, copy_len);\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "rebound-input-pointer-ws").ingest(
            str(project),
        )
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )
        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        context = index.semantic_context_for_callsite(site.stable_callsite_id)
        if "length_semantics" not in context:
            assert index.parser == "regex-static"
            assert context["reason"] == "native_ast_facts_unavailable"
            return
        semantics = context["length_semantics"]

        assert semantics["input_extent_projection"]["status"] == "unavailable"
        assert semantics["input_extent_projection"]["reason"] == (
            "input_byte_pointer_reassigned_before_field_read"
        )
        assert semantics["payload_offset_projection"]["status"] == "unavailable"
        assert semantics["payload_offset_projection"]["reason"] == (
            "source_pointer_reassigned_before_callsite"
        )

    @pytest.mark.parametrize(
        "caller_body",
        [
            "size_t copy_len = data[2]; copy_len = data[1]; "
            "const uint8_t *payload = data + 3; "
            "x_parse_inner(payload, copy_len);",
            "size_t copy_len; if (size > 0) { copy_len = data[2]; } "
            "else { copy_len = data[1]; } "
            "const uint8_t *payload = data + 3; "
            "x_parse_inner(payload, copy_len);",
        ],
        ids=["multiple-definitions", "branch-dependent-definition"],
    )
    def test_ambiguous_caller_assignments_do_not_authorize_binary_recipe(
        self, tmp_path: Path, caller_body: str,
    ) -> None:
        project = tmp_path / "libx-ambiguous-wrapper"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "int x_open(const uint8_t *data, size_t size);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "static void x_parse_inner(const uint8_t *payload, size_t copy_len) {\n"
            "    char dst[8];\n"
            "    if (copy_len > 9) return;\n"
            "    memcpy(dst, payload, copy_len);\n"
            "}\n"
            "int x_open(const uint8_t *data, size_t size) {\n"
            f"    {caller_body}\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "ambiguous-wrapper-ws").ingest(
            str(project),
        )
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )
        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        semantic = index.semantic_context_for_callsite(site.stable_callsite_id)
        origins = {
            item["name"]: item
            for item in semantic["length_semantics"]["input_parameter_origins"]
        }
        assert origins["copy_len"]["origin_status"] not in {
            "entry_function_parameter_candidate",
            "entry_function_assignment_candidate",
        }
        from vulnagent.research.input_recipe import resolve_binary_length_recipe

        condition = (
            "binary_length_field_offset=2; width=1; endian=little; "
            "capacity=8; payload_offset=3; magic_hex=4c58; length_unit=bytes"
        )
        assert resolve_binary_length_recipe(
            {"default": condition},
            callsite_id=site.stable_callsite_id,
            locator=f"{site.file}:{site.line}",
            semantic_context=semantic,
        ) is None

    def test_semantic_context_degrades_cfg_when_switch_flow_is_unsupported(
        self, tmp_path: Path,
    ) -> None:
        project = tmp_path / "libx-switch"
        (project / "include").mkdir(parents=True)
        (project / "src").mkdir()
        (project / "include" / "libx.h").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "void x_parse(const uint8_t *data, size_t size, int value);\n",
            encoding="utf-8",
        )
        (project / "src" / "libx.c").write_text(
            "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n"
            "void x_parse(const uint8_t *data, size_t size, int value) {\n"
            "    char dst[8];\n"
            "    int state = STATE_HEADER;\n"
            "    if (state != STATE_HEADER) return;\n"
            "    state = STATE_BODY;\n"
            "    if (size < 3) return;\n"
            "    uint8_t length = data[2];\n"
            "    switch (value) {\n"
            "    case 0: memcpy(dst, data + 3, length); break;\n"
            "    default: memset(dst, 0, sizeof(dst));\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        ingest = TargetIngestor(tmp_path / "switch-ws").ingest(str(project))
        index = build_sync_program_index(
            source_dir=project,
            ingest_result=ingest,
            source_snapshot_id=ingest.spec.source_snapshot_id,
        )

        site = next(ref for ref in index.call_sites if ref.callee_name == "memcpy")
        semantics = index.semantic_context_for_callsite(site.stable_callsite_id)
        projection = semantics["control_flow_projection"]

        assert projection["status"] == "unavailable"
        assert projection["reason"] == "unsupported_control_construct"
        assert "switch_statement" in projection["unsupported_node_types"]
        assert projection["candidates"] == []
        lifecycle = semantics["state_lifecycle_projection"]
        assert lifecycle["state_write_guard_candidates"]
        state_guard = lifecycle["state_write_guard_candidates"][0]
        assert state_guard["condition_to_sink_control_flow"]["status"] == (
            "unavailable"
        )
        assert state_guard["condition_to_sink_control_flow"]["reason"] == (
            "unsupported_control_construct"
        )
        extent = semantics["length_semantics"]["input_extent_projection"]
        candidate = extent["field_candidates"][0]["extent_check_candidates"][0]
        assert candidate["parameter"] == "size"
        assert candidate["field_read_control_flow"]["status"] == "unavailable"
        assert candidate["field_read_control_flow"]["reason"] == (
            "unsupported_control_construct"
        )
