"""T1: additive ``return`` and LHS ``write_targets`` facts (syntax only).

These facts are the backing-store evidence a later taint stage needs:
* ``kind="return"`` with ``expression`` / ``expression_identifiers``;
* ``kind="assignment"`` gains ``write_targets`` recording the *shape* of the
  left-hand side (``name`` / ``field`` / ``index`` / ``deref``).

The contract is **additive**: every pre-existing assignment field
(``targets``, ``expression``, ``expression_identifiers``, ``index_expressions``,
``index_expressions_truncated``) keeps its exact value.
"""

from pathlib import Path

import pytest

from vulnagent.analyzers.source.parser import SourceProjectParser
from vulnagent.contracts import ProjectInput


async def _facts(path: Path, name: str = "t1.c") -> list[dict]:
    result = await SourceProjectParser().analyze(
        ProjectInput(task_id="task-t1", target_id="target-t1", project_path=str(path))
    )
    native = result.metadata["native_analysis"]["files"][name]
    return native["functions"][0]["facts"]


@pytest.mark.asyncio
async def test_return_fact_records_expression_and_identifiers(tmp_path: Path) -> None:
    (tmp_path / "t1.c").write_text(
        "int parse(const char *in, int off) { return in + off; }\n",
        encoding="utf-8",
    )

    facts = await _facts(tmp_path)
    returns = [item for item in facts if item["kind"] == "return"]

    assert len(returns) == 1
    fact = returns[0]
    assert fact["expression"] == "in + off"
    assert fact["expression_identifiers"] == ["in", "off"]
    assert fact["line"] == 1
    assert fact["text"].startswith("return")


@pytest.mark.asyncio
async def test_return_without_value_is_empty_and_bounded(tmp_path: Path) -> None:
    body = "\n".join(f"    total += v{i};" for i in range(4))
    (tmp_path / "t1.c").write_text(
        "void drain(int v0, int v1, int v2, int v3) {\n"
        "    int total = 0;\n"
        f"{body}\n"
        "    return;\n"
        "}\n",
        encoding="utf-8",
    )

    facts = await _facts(tmp_path)
    fact = next(item for item in facts if item["kind"] == "return")

    assert fact["expression"] == ""
    assert fact["expression_identifiers"] == []


@pytest.mark.asyncio
async def test_write_targets_index_shape(tmp_path: Path) -> None:
    (tmp_path / "t1.c").write_text(
        "void put(char *buf, int i, char tainted) { buf[i] = tainted; }\n",
        encoding="utf-8",
    )

    facts = await _facts(tmp_path)
    assignment = next(item for item in facts if item["kind"] == "assignment")
    target = assignment["write_targets"][0]

    assert target["kind"] == "index"
    assert target["base"] == "buf"
    assert target["field_path"] == []
    assert target["index"] == "i"
    assert target["text"] == "buf[i]"


@pytest.mark.asyncio
async def test_write_targets_struct_field_shapes(tmp_path: Path) -> None:
    (tmp_path / "t1.c").write_text(
        "struct box { int len; };\n"
        "void fill(struct box *s, int tainted) { s->len = tainted; }\n"
        "void fill_dot(struct box s, int tainted) { s.len = tainted; }\n",
        encoding="utf-8",
    )

    result = await SourceProjectParser().analyze(
        ProjectInput(task_id="task-t1", target_id="target-t1", project_path=str(tmp_path))
    )
    functions = result.metadata["native_analysis"]["files"]["t1.c"]["functions"]
    by_name = {item["name"]: item for item in functions}

    arrow = next(
        item for item in by_name["fill"]["facts"] if item["kind"] == "assignment"
    )["write_targets"][0]
    assert arrow["kind"] == "field"
    assert arrow["base"] == "s"
    assert arrow["field_path"] == ["len"]
    assert arrow["index"] is None

    dot = next(
        item for item in by_name["fill_dot"]["facts"] if item["kind"] == "assignment"
    )["write_targets"][0]
    assert dot["kind"] == "field"
    assert dot["base"] == "s"
    assert dot["field_path"] == ["len"]


@pytest.mark.asyncio
async def test_write_targets_pointer_deref_shape(tmp_path: Path) -> None:
    (tmp_path / "t1.c").write_text(
        "void poke(char *p, char tainted) { *p = tainted; }\n",
        encoding="utf-8",
    )

    facts = await _facts(tmp_path)
    assignment = next(item for item in facts if item["kind"] == "assignment")
    target = assignment["write_targets"][0]

    assert target["kind"] == "deref"
    assert target["base"] == "p"
    assert target["field_path"] == []
    assert target["index"] is None


@pytest.mark.asyncio
async def test_write_targets_nested_field_index_shape(tmp_path: Path) -> None:
    (tmp_path / "t1.c").write_text(
        "struct box { char data[16]; };\n"
        "void put(struct box *s, int i, char tainted) { s->data[i] = tainted; }\n",
        encoding="utf-8",
    )

    result = await SourceProjectParser().analyze(
        ProjectInput(task_id="task-t1", target_id="target-t1", project_path=str(tmp_path))
    )
    function = next(
        item
        for item in result.metadata["native_analysis"]["files"]["t1.c"]["functions"]
        if item["name"] == "put"
    )
    assignment = next(item for item in function["facts"] if item["kind"] == "assignment")
    target = assignment["write_targets"][0]

    assert target["kind"] == "index"
    assert target["base"] == "s"
    assert target["field_path"] == ["data"]
    assert target["index"] == "i"


@pytest.mark.asyncio
async def test_existing_assignment_fields_are_unchanged(tmp_path: Path) -> None:
    (tmp_path / "t1.c").write_text(
        "void put(char *buf, int i, char tainted) { buf[i] = tainted; }\n",
        encoding="utf-8",
    )

    facts = await _facts(tmp_path)
    assignment = next(item for item in facts if item["kind"] == "assignment")

    # Pre-existing fields keep their exact values (additive change only).
    assert assignment["targets"] == ["buf", "i"]
    assert assignment["expression"] == "tainted"
    assert assignment["expression_identifiers"] == ["tainted"]
    assert assignment["index_expressions"] == []
    assert assignment["index_expressions_truncated"] is False
    assert assignment["text"] == "buf[i] = tainted"
    # And the new field is present with one bounded entry.
    assert len(assignment["write_targets"]) == 1
