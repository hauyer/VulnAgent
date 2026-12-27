"""Normalized C/C++/Go AST and CFG coverage."""

from pathlib import Path

import pytest

from vulnagent.analyzers.source.parser import SourceProjectParser
from vulnagent.contracts import ProjectInput


async def _analyze(path: Path):
    return await SourceProjectParser().analyze(
        ProjectInput(task_id="task-native", target_id="target-native", project_path=str(path))
    )


@pytest.mark.asyncio
async def test_c_parser_exports_ast_cfg_symbols_dependencies_and_facts(tmp_path: Path) -> None:
    source = tmp_path / "copy.c"
    source.write_text(
        """#include <string.h>
int copy_value(const char *input, int n) {
    char buffer[16];
    if (n > 0) {
        memcpy(buffer, input, n);
    }
    return buffer[0];
}
""",
        encoding="utf-8",
    )

    result = await _analyze(source)
    native = result.metadata["native_analysis"]["files"]["copy.c"]
    function = native["functions"][0]

    assert result.languages == ["c"]
    assert result.dependencies == ["string.h"]
    assert function["qualified_name"] == "copy.copy_value"
    assert [item["name"] for item in function["parameters"]] == ["input", "n"]
    assert native["ast"]["nodes"][0]["node_type"] == "translation_unit"
    assert {item["node_type"] for item in function["cfg"]["nodes"]} >= {
        "entry",
        "condition",
        "exit",
    }
    assert function["cfg"]["edges"]
    assert function["cfg"]["truncated"] is False
    assert function["cfg"]["unsupported_node_types"] == []
    assert "true" in {item["kind"] for item in function["cfg"]["edges"]}
    assert "false" in {item["kind"] for item in function["cfg"]["edges"]}
    assert any(item["kind"] == "call" and item["callee"] == "memcpy" for item in function["facts"])
    assert any(item["kind"] == "array_declaration" for item in function["facts"])
    condition = next(
        item for item in function["facts"]
        if item["kind"] == "condition" and "n > 0" in item["expression"]
    )
    assert condition["comparisons"] == [{
        "operator": ">",
        "left": "n",
        "right": "0",
        "left_identifiers": ["n"],
        "right_identifiers": [],
        "node_type": "binary_expression",
    }]


@pytest.mark.asyncio
async def test_cpp_constructor_declaration_is_an_assignment_fact(tmp_path: Path) -> None:
    source = tmp_path / "construct.cpp"
    source.write_text(
        "#include <string>\n"
        "void consume(const char *data, unsigned size) {\n"
        "    std::string data_string(data, size);\n"
        "    void prototype(int a);\n"
        "}\n",
        encoding="utf-8",
    )

    result = await _analyze(source)
    function = result.metadata["native_analysis"]["files"]["construct.cpp"]["functions"][0]

    constructions = [
        item for item in function["facts"]
        if item.get("declaration_kind") == "constructor"
    ]
    assert len(constructions) == 1
    fact = constructions[0]
    assert fact["kind"] == "assignment"
    assert fact["targets"] == ["data_string"]
    assert {"data", "size"} <= set(fact["expression_identifiers"])
    # A typed in-body prototype is a declaration too, but it is not a
    # constructor call and must stay fact-free.
    assert not any("prototype" in str(item.get("text") or "") for item in function["facts"])


@pytest.mark.asyncio
async def test_go_parser_exports_function_cfg_import_and_index_fact(tmp_path: Path) -> None:
    source = tmp_path / "handler.go"
    source.write_text(
        """package demo

import "net/http"

func handler(w http.ResponseWriter, r *http.Request, index int) byte {
    data := []byte("safe")
    if index >= 0 && index < len(data) {
        return data[index]
    }
    return 0
}
""",
        encoding="utf-8",
    )

    result = await _analyze(source)
    native = result.metadata["native_analysis"]["files"]["handler.go"]
    function = native["functions"][0]

    assert result.languages == ["go"]
    assert result.dependencies == ["net/http"]
    assert function["name"] == "handler"
    assert {item["name"] for item in function["parameters"]} >= {"w", "r", "index"}
    assert any(item["kind"] == "condition" for item in function["facts"])
    condition = next(
        item for item in function["facts"]
        if item["kind"] == "condition"
    )
    assert {
        (item["operator"], item["left"], item["right"])
        for item in condition["comparisons"]
    } == {
        (">=", "index", "0"),
        ("<", "index", "len(data)"),
    }
    assert any(item["kind"] == "index" and item["index"] == "index" for item in function["facts"])
    assert function["cfg"]["nodes"]


@pytest.mark.asyncio
async def test_cfg_node_and_edge_budget_is_explicit(tmp_path: Path) -> None:
    source = tmp_path / "bounded.c"
    body = "\n".join("    value++;" for _ in range(300))
    source.write_text(
        "int parse(int value) {\n" + body + "\n    return value;\n}\n",
        encoding="utf-8",
    )

    result = await _analyze(source)
    cfg = result.metadata["native_analysis"]["files"]["bounded.c"]["functions"][0]["cfg"]

    assert cfg["truncated"] is True
    assert len(cfg["nodes"]) == 256
    assert len(cfg["edges"]) <= 512


@pytest.mark.asyncio
async def test_cfg_marks_control_constructs_it_does_not_model(tmp_path: Path) -> None:
    source = tmp_path / "switch.c"
    source.write_text(
        "void parse(int value) {\n"
        "    switch (value) {\n"
        "    case 0: value++; break;\n"
        "    default: value--;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    result = await _analyze(source)
    cfg = result.metadata["native_analysis"]["files"]["switch.c"]["functions"][0]["cfg"]

    assert cfg["truncated"] is False
    assert "switch_statement" in cfg["unsupported_node_types"]


@pytest.mark.asyncio
async def test_condition_comparison_projection_is_bounded_and_marks_truncation(
    tmp_path: Path,
) -> None:
    source = tmp_path / "bounded.c"
    comparisons = " && ".join(f"value > {index}" for index in range(9))
    source.write_text(
        f"int bounded(int value) {{ if ({comparisons}) return 1; return 0; }}\n",
        encoding="utf-8",
    )

    result = await _analyze(source)
    function = result.metadata["native_analysis"]["files"]["bounded.c"]["functions"][0]
    condition = next(item for item in function["facts"] if item["kind"] == "condition")

    assert len(condition["comparisons"]) == 8
    assert condition["comparisons_truncated"] is True


@pytest.mark.asyncio
async def test_deep_condition_ast_scan_stops_at_node_limit_and_marks_unknown(
    tmp_path: Path,
) -> None:
    source = tmp_path / "deep.c"
    wrapped = "(" * 300 + "value > 0" + ")" * 300
    source.write_text(
        f"int deep(int value) {{ if ({wrapped}) return 1; return 0; }}\n",
        encoding="utf-8",
    )

    result = await _analyze(source)
    function = result.metadata["native_analysis"]["files"]["deep.c"]["functions"][0]
    condition = next(item for item in function["facts"] if item["kind"] == "condition")

    assert condition["comparisons"] == []
    assert condition["comparisons_truncated"] is True


@pytest.mark.asyncio
async def test_recoverable_native_syntax_error_is_explicit(tmp_path: Path) -> None:
    source = tmp_path / "broken.cpp"
    source.write_text("int broken( { return 1; }", encoding="utf-8")

    result = await _analyze(source)

    assert result.metadata["parsed_file_count"] == 1
    assert result.metadata["error_count"] == 1
    assert result.metadata["parse_errors"][0]["error_type"] == "TreeSitterSyntaxError"
    assert result.metadata["native_analysis"]["files"]["broken.cpp"]["has_syntax_error"] is True
