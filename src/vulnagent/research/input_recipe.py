"""WP4: inputs generated from a recipe, selected from observations.

The old closed loop effectively ran a fixed sequence: the second input was
preselected, not derived from what the first run observed. This module makes
the input causal chain explicit:

  * :class:`InputRecipe` — a small, explainable input specification:
    structure / field offsets / variable ranges / length partitions /
    required syntax / target predicate / why this input changes.
  * boundary generators — capacity edges (C-1/C/C+1), empty/minimal/maximal,
    signed-integer boundaries, and pre/post-free sequences.
  * :class:`InputProvenance` — every input records its source (manual / seed /
    mutation / recipe / previous-input mutation), its parent hash and the
    generation parameters.
  * :class:`Observation` — a normalized observation of one run (entry
    reached, call site reached, predicate, coverage delta, exit code, fault
    signature, stack frames, environment failure; unknown is allowed).
  * :func:`select_next_input` — the next plan must cite the prior
    observation ("which new information -> which change"); when no causal
    link exists the sequence is labeled a planned/static sequence, never
    "feedback-driven".
  * :func:`critic_refute` — the Critic rebuts a specific hypothesis and
    proposes the lowest-cost distinguishing experiment, which still passes
    the ExperimentSpec gate.

No external model is required: every rule here is deterministic.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum

__all__ = [
    "InputRecipe",
    "InputProvenance",
    "Observation",
    "capacity_boundaries",
    "empty_minimal_maximal",
    "integer_signed_boundaries",
    "free_sequence",
    "materialize",
    "parse_json_capacity_condition",
    "parse_binary_length_condition",
    "materialize_experiment_inputs",
    "resolve_json_capacity_recipe",
    "resolve_binary_length_recipe",
    "select_next_input",
    "critic_refute",
    "FeedbackDecision",
]

# Recipe materialization runs before a bounded fuzz action. Keep malformed or
# externally influenced recipe sizes from allocating an unbounded host buffer.
_MAX_RECIPE_INPUT_BYTES = 1024 * 1024
_MAX_RECIPE_SYNTAX_ITEMS = 256
_MAX_RECIPE_FIELDS = 128
_MAX_RECIPE_PARTITION_ITEMS = 256
_MAX_INTEGER_BOUNDARY_BITS = 128
_SIGNED_RECIPE_FIELD_MIN = -(2 ** 31)
_SIGNED_RECIPE_FIELD_MAX = (2 ** 31) - 1


class InputSource(str, Enum):
    MANUAL = "manual"
    SEED = "seed"
    MUTATION = "mutation"
    RECIPE = "recipe"
    PREV_MUTATION = "previous_input_mutation"


@dataclass(frozen=True, slots=True)
class InputRecipe:
    """A small, explainable input specification.

    Attributes:
        recipe_id: stable id.
        structure: named structural parts and their byte content (e.g.
            {"header": "len-prefix", "body": "variable"}).
        field_offsets: field name -> byte offset.
        variable_ranges: variable name -> (min, max) inclusive range.
        length_partitions: length values to try (e.g. C-1/C/C+1).
        required_syntax: tokens that must appear for the parser to accept.
        target_predicate: the predicate this input is meant to exercise.
        change_reason: why this input differs from the previous one.
    """

    recipe_id: str
    structure: dict = field(default_factory=dict)
    field_offsets: dict = field(default_factory=dict)
    variable_ranges: dict = field(default_factory=dict)
    length_partitions: tuple[int, ...] = ()
    required_syntax: tuple[str, ...] = ()
    target_predicate: str = ""
    change_reason: str = ""


@dataclass(frozen=True, slots=True)
class InputProvenance:
    """Provenance of one concrete input."""

    source: InputSource
    content_hash: str
    parent_hash: str | None = None
    generation_params: dict = field(default_factory=dict)
    recipe_id: str = ""

    def as_dict(self) -> dict:
        return {
            "source": self.source.value,
            "content_hash": self.content_hash,
            "parent_hash": self.parent_hash,
            "generation_params": self.generation_params,
            "recipe_id": self.recipe_id,
        }


# ---------------------------------------------------------------------------
# boundary generators
# ---------------------------------------------------------------------------


def capacity_boundaries(capacity: int) -> tuple[int, int, int]:
    """Capacity edge lengths: C-1, C, C+1."""
    if type(capacity) is not int or not 1 <= capacity < _MAX_RECIPE_INPUT_BYTES:
        raise ValueError("capacity must be an integer in 1..1MiB-1")
    return (capacity - 1, capacity, capacity + 1)


def empty_minimal_maximal(max_len: int) -> tuple[int, int, int]:
    """Empty (0), minimal (1), and maximal (max_len) lengths."""
    if type(max_len) is not int or not 1 <= max_len <= _MAX_RECIPE_INPUT_BYTES:
        raise ValueError("max_len must be an integer in 1..1MiB")
    return (0, 1, max_len)


def integer_signed_boundaries(bits: int) -> tuple[int, ...]:
    """Signed-integer edge values for a given bit width (and 0)."""
    if type(bits) is not int or not 1 <= bits <= _MAX_INTEGER_BOUNDARY_BITS:
        raise ValueError("integer width must be an integer in 1..128 bits")
    lo = -(2 ** (bits - 1))
    hi = 2 ** (bits - 1) - 1
    return (lo, lo + 1, 0, hi - 1, hi)


def _validate_length_partition(lengths: object, *, label: str) -> tuple[int, ...]:
    """Validate a bounded, non-empty sequence of recipe input lengths."""
    if not isinstance(lengths, (tuple, list)) or not lengths:
        raise ValueError(f"{label} must be a non-empty length sequence")
    if len(lengths) > _MAX_RECIPE_PARTITION_ITEMS:
        raise ValueError(f"{label} exceeds {_MAX_RECIPE_PARTITION_ITEMS} values")
    if any(
        type(length) is not int or not 0 <= length <= _MAX_RECIPE_INPUT_BYTES
        for length in lengths
    ):
        raise ValueError(
            f"{label} values must be integers in 0..{_MAX_RECIPE_INPUT_BYTES}"
        )
    return tuple(lengths)


def free_sequence() -> tuple[str, str]:
    """Operation order around a free: use-before-free and use-after-free."""
    return ("use->free", "free->use")


# ---------------------------------------------------------------------------
# materialization
# ---------------------------------------------------------------------------


def materialize(
    recipe: InputRecipe,
    *,
    length: int,
    fill: bytes = b"\x41",
) -> bytes:
    """Produce concrete input bytes for a recipe at a given length.

    P1-A: the recipe is now honored, not just padded. Required-syntax tokens
    are placed up front so the parser actually accepts the input (a bare
    padding byte is rejected by most grammars), and boundary values from
    ``variable_ranges`` are encoded in little-endian at their field offsets.
    The result is still padded to ``length``; the caller attaches an
    :class:`InputProvenance` with the content hash.
    """
    if not isinstance(recipe, InputRecipe):
        raise TypeError("recipe must be an InputRecipe")
    if type(length) is not int:
        raise TypeError("recipe input length must be an integer")
    if length < 0:
        raise ValueError("recipe input length must be non-negative")
    if length > _MAX_RECIPE_INPUT_BYTES:
        raise ValueError(
            f"recipe input length exceeds {_MAX_RECIPE_INPUT_BYTES} bytes"
        )
    if not isinstance(fill, bytes) or not fill:
        raise ValueError("recipe fill must be a non-empty bytes value")
    if not isinstance(recipe.required_syntax, (tuple, list)):
        raise ValueError("recipe required_syntax must be a sequence")
    if len(recipe.required_syntax) > _MAX_RECIPE_SYNTAX_ITEMS or any(
        not isinstance(token, str) for token in recipe.required_syntax
    ):
        raise ValueError("recipe required_syntax is invalid or exceeds its limit")
    if sum(len(token) for token in recipe.required_syntax) > (
        _MAX_RECIPE_INPUT_BYTES // 4
    ):
        raise ValueError("recipe required_syntax exceeds its byte budget")
    if not isinstance(recipe.variable_ranges, Mapping):
        raise ValueError("recipe variable_ranges must be a mapping")
    if not isinstance(recipe.field_offsets, Mapping):
        raise ValueError("recipe field_offsets must be a mapping")
    if (
        len(recipe.variable_ranges) > _MAX_RECIPE_FIELDS
        or len(recipe.field_offsets) > _MAX_RECIPE_FIELDS
    ):
        raise ValueError("recipe field count exceeds its limit")
    normalized_fields: list[tuple[str, int, int]] = []
    for field_name, field_off in recipe.field_offsets.items():
        if (
            not isinstance(field_name, str)
            or not field_name
            or len(field_name) > 128
            or type(field_off) is not int
            or field_off < 0
        ):
            raise ValueError("recipe field offset mapping is invalid")
    for var_name, rng in recipe.variable_ranges.items():
        if not isinstance(var_name, str) or not var_name or len(var_name) > 128:
            raise ValueError("recipe variable names must be non-empty strings")
        if var_name not in recipe.field_offsets:
            raise ValueError(f"recipe field offset is missing for {var_name!r}")
        field_off = recipe.field_offsets[var_name]
        if (
            not isinstance(rng, (tuple, list))
            or len(rng) != 2
            or any(type(value) is not int for value in rng)
            or rng[0] > rng[1]
        ):
            raise ValueError(f"recipe integer range is invalid for {var_name!r}")
        if any(
            not _SIGNED_RECIPE_FIELD_MIN <= endpoint <= _SIGNED_RECIPE_FIELD_MAX
            for endpoint in rng
        ):
            raise ValueError(
                f"recipe integer range exceeds signed 32-bit field for {var_name!r}"
            )
        normalized_fields.append((var_name, field_off, rng[1]))
    if length == 0:
        return b""
    body = bytearray(length)
    written = bytearray(length)  # 1 where an explicit recipe value was placed
    # 1) Required syntax / structural tokens up front (acceptance check).
    offset = 0
    for token in recipe.required_syntax:
        tb = token.encode("utf-8", errors="replace")
        room = length - offset
        if room <= 0:
            break
        n = min(len(tb), room)
        body[offset:offset + n] = tb[:n]
        written[offset:offset + n] = b"\x01" * n
        offset += n
    # 2) Boundary / range values at their field offsets (little-endian int).
    for var_name, field_off, value in normalized_fields:
        if field_off >= length:
            continue
        # Use the upper edge of the range as the pressure value.
        encoded = value.to_bytes(4, byteorder="little", signed=True)
        room = length - field_off
        n = min(len(encoded), room)
        body[field_off:field_off + n] = encoded[:n]
        written[field_off:field_off + n] = b"\x01" * n
    # 3) Fill only the positions NOT explicitly written above.
    for i in range(length):
        if not written[i]:
            body[i] = fill[0]
    return bytes(body)


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class ExperimentInput:
    """One content-addressed input materialized from an ExperimentSpec."""

    data: bytes
    content_sha256: str
    logical_length: int
    boundary: str
    recipe_id: str


_JSON_CAPACITY_CONDITION = re.compile(
    r"json_field=(?P<field>[A-Za-z_][A-Za-z0-9_]{0,63});\s*"
    r"capacity=(?P<capacity>[0-9]{1,4});\s*"
    r"length_unit=utf8_bytes\Z"
)
_BINARY_LENGTH_CONDITION = re.compile(
    r"binary_length_field_offset=(?P<field_offset>0|[1-9][0-9]{0,3});\s*"
    r"width=(?P<width>1|2|4);\s*"
    r"endian=(?P<endianness>little|big);\s*"
    r"capacity=(?P<capacity>[1-9][0-9]{0,3});\s*"
    r"payload_offset=(?P<payload_offset>[1-9][0-9]{0,3});\s*"
    r"magic_hex=(?P<magic_hex>(?:[0-9A-Fa-f]{2}){1,32});\s*"
    r"length_unit=bytes\Z"
)


def parse_json_capacity_condition(required_conditions: str) -> dict | None:
    """Parse the deliberately narrow, explicit JSON size-relation contract.

    Accepted form: ``json_field=data; capacity=16; length_unit=utf8_bytes``.
    Free-form prose is not guessed into a recipe. ``None`` means this
    ExperimentSpec needs a different supported adapter or remains untestable.
    """
    match = _JSON_CAPACITY_CONDITION.fullmatch(
        str(required_conditions or "").strip())
    if match is None:
        return None
    field_name = match.group("field")
    capacity = int(match.group("capacity"))
    # Keep the serialized JSON document under the standard libFuzzer max_len.
    if capacity < 1 or capacity > 4000:
        return None
    condition = (
        f"json_field={field_name}; capacity={capacity}; "
        "length_unit=utf8_bytes"
    )
    return {
        "kind": "json_capacity_partition",
        "field": field_name,
        "capacity": capacity,
        "length_unit": "utf8_bytes",
        "condition": condition,
        "recipe_id": f"json-capacity:{field_name}:{capacity}",
    }


def resolve_json_capacity_recipe(
    target_input_constraints: object,
    *,
    callsite_id: str,
    locator: str,
    fallback_conditions: str = "",
) -> dict | None:
    """Resolve an explicit JSON capacity recipe for one stable callsite.

    ``target_input_constraints`` is a mapping from stable ProgramIndex
    callsite IDs (preferred) or exact ``file:line`` locators to the narrow
    condition DSL accepted by :func:`parse_json_capacity_condition`. Values
    are never interpreted as prose or inferred from source text. If an exact
    mapping exists but is malformed, fail closed instead of falling through
    to a different constraint. The hypothesis condition remains a compatible
    explicit fallback for existing callers.
    """
    if isinstance(target_input_constraints, Mapping):
        for key in (callsite_id, locator):
            if key and key in target_input_constraints:
                value = target_input_constraints[key]
                return parse_json_capacity_condition(
                    value if isinstance(value, str) else "")
    return parse_json_capacity_condition(fallback_conditions)


def parse_binary_length_condition(required_conditions: str) -> dict | None:
    """Parse an explicit, bounded binary length-field recipe declaration.

    Accepted fields identify an unsigned 1/2/4-byte length field, byte order,
    payload offset, capacity boundary, and required leading magic bytes. This
    is a seed layout contract supplied by the target owner; it is never
    inferred from model prose or a static comparison alone.
    """
    match = _BINARY_LENGTH_CONDITION.fullmatch(
        str(required_conditions or "").strip())
    if match is None:
        return None
    field_offset = int(match.group("field_offset"))
    width = int(match.group("width"))
    endianness = match.group("endianness")
    capacity = int(match.group("capacity"))
    payload_offset = int(match.group("payload_offset"))
    magic_hex = match.group("magic_hex").lower()
    magic = bytes.fromhex(magic_hex)
    max_declared = (1 << (width * 8)) - 1
    max_input = 1024
    if (
        field_offset > 256
        or payload_offset > 256
        or field_offset < len(magic)
        or field_offset + width > payload_offset
        or capacity + 1 > max_declared
        or payload_offset + capacity + 1 > max_input
    ):
        return None
    condition = (
        f"binary_length_field_offset={field_offset}; width={width}; "
        f"endian={endianness}; capacity={capacity}; "
        f"payload_offset={payload_offset}; magic_hex={magic_hex}; "
        "length_unit=bytes"
    )
    recipe_id = "binary-length:" + hashlib.sha256(
        condition.encode("ascii")
    ).hexdigest()[:16]
    return {
        "kind": "binary_length_partition",
        "field_offset": field_offset,
        "width": width,
        "endianness": endianness,
        "capacity": capacity,
        "payload_offset": payload_offset,
        "magic_hex": magic_hex,
        "length_unit": "bytes",
        "condition": condition,
        "recipe_id": recipe_id,
    }


def resolve_binary_length_recipe(
    target_input_constraints: object,
    *,
    callsite_id: str,
    locator: str,
    fallback_conditions: str = "",
    semantic_context: object | None = None,
) -> dict | None:
    """Resolve an explicit binary recipe and bind it to available source facts.

    Exact callsite constraints take priority; a malformed exact declaration
    blocks fallback. A default mapping can supply target-wide byte layout
    facts, but only when the semantic context connects its declared capacity
    and input field offset to one unique sink destination and source assignment.
    Without semantic context this function preserves the low-level parser
    adapter contract and performs only layout validation.
    """
    def resolve(value: object) -> dict | None:
        if not isinstance(value, str):
            return None
        recipe = parse_binary_length_condition(value)
        if recipe is None:
            return None
        if semantic_context is not None and not _binary_recipe_matches_semantics(
            recipe, semantic_context, callsite_id=callsite_id,
        ):
            return None
        return recipe

    if isinstance(target_input_constraints, Mapping):
        for key in (callsite_id, locator):
            if key and key in target_input_constraints:
                return resolve(target_input_constraints[key])
        if "default" in target_input_constraints:
            return resolve(target_input_constraints["default"])
    return resolve(fallback_conditions)


def _binary_recipe_matches_semantics(
    recipe: Mapping[str, object],
    semantic_context: object,
    *,
    callsite_id: str,
) -> bool:
    """Require one identity-matched source length, field, and array capacity."""
    if not isinstance(semantic_context, Mapping):
        return False
    context_callsite = semantic_context.get("callsite")
    length = semantic_context.get("length_semantics")
    if not isinstance(context_callsite, Mapping) or not isinstance(length, Mapping):
        return False
    snapshot_id = semantic_context.get("source_snapshot_id")
    file_hash = context_callsite.get("file_hash")
    if (
        semantic_context.get("status") != "available"
        or semantic_context.get("parser") != "tree_sitter"
        or semantic_context.get("callsite_id") != callsite_id
        or length.get("callsite_id") != callsite_id
        or length.get("source_snapshot_id") != snapshot_id
        or not isinstance(snapshot_id, str) or not snapshot_id
        or not isinstance(file_hash, str)
        # ProgramIndex's established file identity is the first 16 lowercase
        # hex characters of SHA-256; accept its full 64-character form too.
        or re.fullmatch(r"(?:[0-9a-f]{16}|[0-9a-f]{64})", file_hash) is None
        or length.get("status") != "connected"
        or semantic_context.get("truncated") is True
        or length.get("truncated") is True
        or length.get("external_control") != "unknown"
        or length.get("control_flow") != "not_proven"
    ):
        return False

    declarations = length.get("destination_declarations")
    if not isinstance(declarations, list) or len(declarations) != 1:
        return False
    declaration = declarations[0]
    if (
        not isinstance(declaration, Mapping)
        or declaration.get("file_hash") != file_hash
        or type(declaration.get("declared_capacity_literal")) is not int
        or declaration.get("declared_capacity_literal") != recipe.get("capacity")
    ):
        return False

    size_variables: set[str] = set()
    size_arguments = length.get("size_arguments")
    if not isinstance(size_arguments, list):
        return False
    for argument in size_arguments:
        if isinstance(argument, Mapping):
            identifiers = argument.get("identifiers")
            if isinstance(identifiers, list):
                size_variables.update(
                    item for item in identifiers if isinstance(item, str)
                )
    if not size_variables:
        return False

    input_parameters = length.get("input_parameter_candidates")
    if not isinstance(input_parameters, list):
        return False
    callsite_function = context_callsite.get("function")
    entry_path = length.get("entry_to_callsite_path")
    if (
        not isinstance(callsite_function, str)
        or not isinstance(entry_path, list)
        or not entry_path
        or any(not isinstance(item, str) or not item for item in entry_path)
        or entry_path[-1] != callsite_function
    ):
        return False
    entry_path_functions = set(entry_path)
    origins = length.get("input_parameter_origins")
    if not isinstance(origins, list):
        return False
    callsite_input_parameters = {
        (
            item.get("function"), item.get("name"), item.get("position"),
            item.get("file_hash"),
        ): item
        for item in input_parameters
        if isinstance(item, Mapping)
        and item.get("external_control") == "unknown"
        and item.get("function") == callsite_function
        and item.get("file_hash") == file_hash
        and isinstance(item.get("name"), str)
        and isinstance(item.get("declarator"), str)
        and ("*" in item.get("declarator", "")
             or "[" in item.get("declarator", ""))
    }
    accepted_origin_statuses = {
        "entry_function_parameter_candidate",
        "entry_function_assignment_candidate",
    }
    input_names: set[str] = set()
    accepted_origins: list[Mapping[str, object]] = []
    for origin in origins:
        if not isinstance(origin, Mapping):
            continue
        origin_key = (
            origin.get("function"), origin.get("name"), origin.get("position"),
            origin.get("file_hash"),
        )
        callsite_parameter = callsite_input_parameters.get(origin_key)
        if (
            origin.get("origin_status") not in accepted_origin_statuses
            or callsite_parameter is None
        ):
            continue
        entry_parameter = origin.get("entry_parameter")
        if not isinstance(entry_parameter, Mapping):
            # Preserve compatibility for older internal semantic contexts where
            # the sensitive call is itself the declared entry function.
            entry_parameter = callsite_parameter
        entry_name = entry_parameter.get("name")
        entry_declarator = entry_parameter.get("declarator")
        entry_position = entry_parameter.get("position")
        if (
            not isinstance(entry_parameter.get("function"), str)
            or entry_parameter.get("function") != entry_path[0]
            or not isinstance(entry_name, str)
            or not entry_name
            or type(entry_position) is not int
            or entry_parameter.get("file_hash") != file_hash
            or not isinstance(entry_declarator, str)
            or ("*" not in entry_declarator and "[" not in entry_declarator)
        ):
            continue
        input_names.add(entry_name)
        accepted_origins.append(origin)
    if not input_names:
        return False

    assignments = length.get("source_assignments")
    if not isinstance(assignments, list):
        return False
    field_offsets: set[int] = set()
    matched_assignments = 0
    target_assignment_count = 0
    for assignment in assignments:
        if not isinstance(assignment, Mapping):
            continue
        if (
            assignment.get("file_hash") != file_hash
            or assignment.get("function") not in entry_path_functions
        ):
            return False
        targets = assignment.get("targets")
        if not isinstance(targets, list):
            continue
        if not size_variables.intersection(
            item for item in targets if isinstance(item, str)
        ):
            continue
        target_assignment_count += 1
        indexes = assignment.get("index_expressions")
        if (
            not isinstance(indexes, list)
            or assignment.get("index_expressions_truncated") is True
        ):
            return False
        assignment_offsets: set[int] = set()
        input_indexes: list[Mapping[str, object]] = []
        for index in indexes:
            if not isinstance(index, Mapping):
                continue
            container_ids = index.get("container_identifiers")
            container = index.get("container")
            container_name = container.strip() if isinstance(container, str) else ""
            matched_inputs = (
                {container_name}
                if (
                    re.fullmatch(
                        r"[A-Za-z_][A-Za-z0-9_]*", container_name,
                    ) is not None
                    and container_ids == [container_name]
                    and container_name in input_names
                )
                else set()
            )
            if len(matched_inputs) == 1:
                input_indexes.append(index)
            raw_index = index.get("index")
            if len(matched_inputs) != 1 or not isinstance(raw_index, str) or re.fullmatch(
                r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)", raw_index,
            ) is None:
                continue
            try:
                assignment_offsets.add(int(
                    raw_index,
                    16 if raw_index.lower().startswith("0x") else 10,
                ))
            except ValueError:
                continue
        if (
            len(input_indexes) == recipe.get("width")
            and len(input_indexes) == len(indexes)
            and len(assignment_offsets) == len(input_indexes)
            and assignment_offsets
        ):
            matched_assignments += 1
            field_offsets.update(assignment_offsets)
        else:
            return False
    if matched_assignments != 1 or target_assignment_count != 1:
        return False
    field_offset = recipe.get("field_offset")
    width = recipe.get("width")
    if type(field_offset) is not int or type(width) is not int:
        return False
    expected_offsets = set(range(field_offset, field_offset + width))
    if field_offsets != expected_offsets:
        return False
    payload_projection = length.get("payload_offset_projection")
    if not isinstance(payload_projection, Mapping):
        return False
    payload_candidates = payload_projection.get("candidates")
    if (
        payload_projection.get("status") != "available"
        or not isinstance(payload_candidates, list)
        or len(payload_candidates) != 1
    ):
        return False
    payload_candidate = payload_candidates[0]
    entry_parameter = (
        payload_candidate.get("entry_parameter")
        if isinstance(payload_candidate, Mapping) else None
    )
    entry_type = (
        entry_parameter.get("type")
        if isinstance(entry_parameter, Mapping) else None
    )
    normalized_entry_type = (
        re.sub(r"\b(const|volatile|restrict|__restrict__)\b", " ", entry_type)
        if isinstance(entry_type, str) else ""
    )
    normalized_entry_type = " ".join(normalized_entry_type.split())
    byte_type_pattern = (
        r"(?:(?:std::)?u?int8_t|unsigned char|signed char|char|std::byte)"
    )
    entry_declarator = (
        entry_parameter.get("declarator")
        if isinstance(entry_parameter, Mapping) else None
    )
    offset_components = (
        payload_candidate.get("offset_components")
        if isinstance(payload_candidate, Mapping) else None
    )
    component_total = 0
    if isinstance(offset_components, list):
        for component in offset_components:
            if not isinstance(component, Mapping):
                return False
            component_type = component.get("type")
            component_declarator = component.get("declarator")
            component_expression = component.get("expression")
            normalized_component_type = (
                re.sub(
                    r"\b(const|volatile|restrict|__restrict__)\b",
                    " ", component_type,
                )
                if isinstance(component_type, str) else ""
            )
            normalized_component_type = " ".join(
                normalized_component_type.split()
            )
            parsed_component = (
                re.fullmatch(
                    r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*\+\s*"
                    r"(0[xX][0-9A-Fa-f]+|[0-9]+))?",
                    component_expression.strip(),
                )
                if isinstance(component_expression, str) else None
            )
            component_offset = component.get("offset")
            if (
                component.get("basis") != "byte_parameter_pointer_arithmetic"
                or component.get("file_hash") != file_hash
                or component.get("function") not in entry_path_functions
                or not isinstance(component.get("identifier"), str)
                or parsed_component is None
                or parsed_component.group(1) != component.get("identifier")
                or type(component_offset) is not int
                or component_offset <= 0
                or not isinstance(component_declarator, str)
                or ("*" not in component_declarator
                    and "[" not in component_declarator)
                or re.fullmatch(byte_type_pattern, normalized_component_type) is None
            ):
                return False
            raw_offset = parsed_component.group(2)
            parsed_offset = (
                0 if raw_offset is None else int(
                    raw_offset,
                    16 if raw_offset.lower().startswith("0x") else 10,
                )
            )
            if parsed_offset != component_offset:
                return False
            component_total += component_offset
    if (
        not isinstance(payload_candidate, Mapping)
        or payload_candidate.get("status") != "bounded_syntax_candidate"
        or payload_candidate.get("file_hash") != file_hash
        or type(payload_candidate.get("offset")) is not int
        or payload_candidate.get("offset") != recipe.get("payload_offset")
        or payload_candidate.get("offset") != component_total
        or not isinstance(entry_declarator, str)
        or ("*" not in entry_declarator and "[" not in entry_declarator)
        or re.fullmatch(byte_type_pattern, normalized_entry_type) is None
    ):
        return False
    origin_statuses = length.get("input_origin_statuses")
    return (
        isinstance(origin_statuses, list)
        and any(
            status in accepted_origin_statuses for status in origin_statuses
        )
        and bool(accepted_origins)
    )


def materialize_experiment_inputs(
    spec, *, max_len: int = 4096,
) -> tuple[ExperimentInput, ...]:
    """Materialize an explicitly supported boundary recipe in a READY spec.

    The recipe, declared input constraint and predicate are checked together.
    JSON recipes emit documents with exact UTF-8 byte lengths. Binary recipes
    emit the declared magic, fixed-width length and payload layout. Unsupported
    or inconsistent specs yield no inputs and cannot be called targeted.
    """
    if (not bool(getattr(spec, "is_testable", False))
            or getattr(spec, "input_strategy", "") != "size_partition"):
        return ()
    if type(max_len) is not int or not 1 <= max_len <= _MAX_RECIPE_INPUT_BYTES:
        return ()
    recipe = getattr(spec, "input_recipe", None)
    if not isinstance(recipe, dict):
        return ()
    condition = recipe.get("condition")
    constraints = getattr(spec, "input_constraints", ())
    predicate = getattr(spec, "predicate", "")
    if (
        not isinstance(condition, str)
        or not isinstance(constraints, (tuple, list))
        or condition not in constraints
        or not isinstance(predicate, str)
        or not predicate.strip()
    ):
        return ()

    if recipe.get("kind") == "json_capacity_partition":
        canonical = parse_json_capacity_condition(condition)
        if canonical is None or canonical != recipe:
            return ()
        field_name = canonical["field"]
        capacity = canonical["capacity"]
        expected_predicate = (
            f"UTF-8 byte length of JSON field $.{field_name} "
            f"around capacity {capacity}"
        )
        if predicate != expected_predicate:
            return ()
        result: list[ExperimentInput] = []
        for boundary, length in zip(("below", "at", "above"),
                                    capacity_boundaries(capacity)):
            value = "A" * length
            data = json.dumps(
                {field_name: value}, ensure_ascii=True, separators=(",", ":"),
            ).encode("ascii")
            if len(data) > max_len:
                return ()
            result.append(ExperimentInput(
                data=data,
                content_sha256=hashlib.sha256(data).hexdigest(),
                logical_length=length,
                boundary=boundary,
                recipe_id=canonical["recipe_id"],
            ))
        return tuple(result)

    if recipe.get("kind") != "binary_length_partition":
        return ()
    canonical = parse_binary_length_condition(condition)
    if canonical is None or canonical != recipe:
        return ()
    field_offset = canonical["field_offset"]
    width = canonical["width"]
    capacity = canonical["capacity"]
    payload_offset = canonical["payload_offset"]
    magic = bytes.fromhex(canonical["magic_hex"])
    byteorder = canonical["endianness"]
    expected_predicate = (
        f"binary length field at offset {field_offset} "
        f"({width} bytes, {byteorder}) around payload capacity {capacity}"
    )
    if predicate != expected_predicate:
        return ()
    result: list[ExperimentInput] = []
    for boundary, length in zip(("below", "at", "above"), capacity_boundaries(capacity)):
        data = bytearray(payload_offset + length)
        data[:len(magic)] = magic
        data[field_offset:field_offset + width] = length.to_bytes(
            width, byteorder=byteorder, signed=False,
        )
        data[payload_offset:] = b"A" * length
        if len(data) > max_len:
            return ()
        materialized = bytes(data)
        result.append(ExperimentInput(
            data=materialized,
            content_sha256=hashlib.sha256(materialized).hexdigest(),
            logical_length=length,
            boundary=boundary,
            recipe_id=canonical["recipe_id"],
        ))
    return tuple(result)


# ---------------------------------------------------------------------------
# normalized observation
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Observation:
    """Normalized observation of one run. Unknown is allowed (None).

    Attributes:
        input_hash: the input this run consumed.
        entry_reached: the harness entry was reached.
        callsite_reached: the target call site was reached.
        predicate: the predicate under test was satisfied (True/False/None).
        coverage_delta: newly covered features vs. the previous run.
        exit_code: process exit code.
        fault_signature: detected fault signature (e.g. heap-buffer-overflow).
        stack_frames: relevant stack frames.
        environment_failure: a toolchain/sandbox failure (not a result).
    """

    input_hash: str
    input_length: int | None = None
    entry_reached: bool | None = None
    callsite_reached: bool | None = None
    predicate: bool | None = None
    coverage_delta: int = 0
    exit_code: int | None = None
    fault_signature: str | None = None
    stack_frames: tuple[str, ...] = ()
    environment_failure: bool = False

    @property
    def new_information(self) -> list[str]:
        """The concrete new facts this observation contributes."""
        info: list[str] = []
        if self.callsite_reached is False:
            info.append("callsite_not_reached")
        if self.predicate is False:
            info.append("predicate_false")
        if self.coverage_delta:
            info.append(f"coverage+{self.coverage_delta}")
        if self.fault_signature:
            info.append(f"fault:{self.fault_signature}")
        if self.environment_failure:
            info.append("environment_failure")
        return info


# ---------------------------------------------------------------------------
# feedback-driven selection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeedbackDecision:
    """The next input and the explicit causal justification.

    mode is "feedback_driven" only when a prior observation caused the
    change; otherwise it is "planned_sequence" / "static_plan" and must not
    be called feedback-driven.
    """

    recipe_id: str
    length: int
    mode: str
    justification: str
    parent_hash: str | None = None


def select_next_input(
    recipe: InputRecipe,
    prior: Observation | None,
    *,
    lengths: tuple[int, ...],
) -> FeedbackDecision:
    """Select the next input from the prior observation.

    The decision cites which new information drove which change. With no
    prior observation (or no new information) the length is simply the next
    in the planned partition and the mode is ``planned_sequence`` — never
    feedback-driven.
    """
    if not isinstance(recipe, InputRecipe):
        raise TypeError("recipe must be an InputRecipe")
    lengths = _validate_length_partition(lengths, label="lengths")
    if prior is None or not prior.new_information:
        return FeedbackDecision(
            recipe_id=recipe.recipe_id, length=lengths[0],
            mode="planned_sequence",
            justification=(
                "no prior observation; first value of the planned partition"
            ),
            parent_hash=None,
        )
    info = prior.new_information
    # Targeted reaction:
    # * call site reached but predicate false -> grow to the next edge to
    #   try to satisfy the predicate;
    # * coverage increased without a fault -> continue the edge walk;
    # * a fault was observed -> repeat the same edge to confirm stability.
    if prior.fault_signature:
        length = lengths[min(len(lengths) - 1, _index_of(prior, lengths))]
        return FeedbackDecision(
            recipe_id=recipe.recipe_id, length=length,
            mode="feedback_driven",
            justification=(
                f"prior observation {info}: fault observed; repeat edge "
                "to confirm stability"
            ),
            parent_hash=prior.input_hash,
        )
    nxt = _next_length(prior, lengths)
    if "callsite_not_reached" in info or "predicate_false" in info:
        why = "reach/predicate not satisfied"
    else:
        why = "coverage increased without fault"
    return FeedbackDecision(
        recipe_id=recipe.recipe_id, length=nxt,
        mode="feedback_driven",
        justification=(
            f"prior observation {info}: {why} -> advance to next edge {nxt}"
        ),
        parent_hash=prior.input_hash,
    )


def _index_of(prior: Observation, lengths: tuple[int, ...]) -> int:
    """Locate the prior input's position in the planned partition.

    P1-A: the observation now records ``input_length``; without it we could
    never repeat the same edge (a fault at the 2nd/3rd boundary was
    unreproducible) or advance past it. Falls back to 0 only when the length
    was not recorded.
    """
    if prior.input_length is not None:
        for idx, val in enumerate(lengths):
            if val == prior.input_length:
                return idx
    return 0


def _next_length(prior: Observation, lengths: tuple[int, ...]) -> int:
    """Advance one edge in the partition; stay at the last edge when the
    walk is exhausted.

    P1-A: advances from the PRIOR input's recorded length, not hard-coded to
    the second element, so a third/fourth round keeps walking the partition.
    """
    if not lengths:
        return 0
    idx = _index_of(prior, lengths)
    nxt = min(len(lengths) - 1, idx + 1)
    return lengths[nxt]


# ---------------------------------------------------------------------------
# Critic
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CriticVerdict:
    """The Critic's rebuttal and the lowest-cost distinguishing experiment."""

    hypothesis_id: str
    challenged: bool
    reason: str
    cheapest_experiment: dict
    gate_status: str  # must still pass the ExperimentSpec gate


def critic_refute(
    hypothesis_id: str,
    observations: list[Observation],
    *,
    candidates: tuple[int, ...],
) -> CriticVerdict:
    """Rebut a specific hypothesis and propose the cheapest experiment that
    would distinguish the competing explanations.

    The experiment is a specification (an edge to try), not a direct run:
    it still passes the ExperimentSpec gate. When the call site was never
    reached, the cheapest experiment is the smallest edge that reaches it;
    when it was reached without a fault, the next edge is proposed.
    """
    candidates = _validate_length_partition(candidates, label="candidates")
    latest = observations[-1] if observations else None
    if latest is None:
        return CriticVerdict(
            hypothesis_id, True,
            "no observation yet; hypothesis is ungrounded",
            {"length": candidates[0], "action": "try_smallest_edge"},
            gate_status="ready",
        )
    if latest.callsite_reached is False or latest.entry_reached is False:
        return CriticVerdict(
            hypothesis_id, True,
            "entry/call site not reached; the mechanism cannot have been tested",
            {"length": candidates[0], "action": "reach_with_minimal_edge"},
            gate_status="ready",
        )
    if latest.fault_signature:
        return CriticVerdict(
            hypothesis_id, False,
            "fault observed; hypothesis supported, confirm stability",
            {"length": candidates[0], "action": "repeat_edge"},
            gate_status="ready",
        )
    nxt = candidates[1] if len(candidates) > 1 else candidates[0]
    return CriticVerdict(
        hypothesis_id, True,
        "call site reached without a fault; test the next edge to distinguish "
        "a benign guard from a missing one",
        {"length": nxt, "action": "next_edge"},
        gate_status="ready",
    )
