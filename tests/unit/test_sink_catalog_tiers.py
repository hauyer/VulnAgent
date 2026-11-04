"""AUD-15 T2: sink tier layering and lead-surface derivation.

The catalog is the single source of truth. These tests pin three things that
must not drift:
* the original 16 entries keep their position, name, kind, arg_index and CWE;
* every entry declares an explicit tier from ``write > exec > leak > read``;
* ``hypothesis_generator.DANGEROUS`` is derived (legacy seven ∪ write/exec),
  only ever adds names, and never pulls ``printf``/``fprintf`` into the lead
  surface.
"""

from __future__ import annotations

import dataclasses

from vulnagent.research.hypothesis_generator import DANGEROUS
from vulnagent.research.sink_catalog import (
    DANGEROUS_SINKS,
    SINK_BY_NAME,
    SINK_TIER_ORDER,
    Sink,
)

_LEGACY = {"strcpy", "strcat", "sprintf", "memcpy", "memmove", "free", "malloc"}

#: Original 16 entries, in their original order (name, kind, arg_index, cwe).
_ORIGINAL_16 = [
    ("strcpy", "str_write", 0, "CWE-120"),
    ("strcat", "str_write", 0, "CWE-120"),
    ("sprintf", "str_write", 0, "CWE-120"),
    ("vsprintf", "str_write", 0, "CWE-120"),
    ("gets", "str_write", 0, "CWE-120"),
    ("scanf", "str_write", 0, "CWE-120"),
    ("sscanf", "str_write", 0, "CWE-120"),
    ("memcpy", "memcpy", 2, "CWE-119"),
    ("memmove", "memcpy", 2, "CWE-119"),
    ("bcopy", "memcpy", 2, "CWE-119"),
    ("printf", "fmt", 0, "CWE-134"),
    ("fprintf", "fmt", 1, "CWE-134"),
    ("malloc", "alloc", 0, "CWE-190"),
    ("calloc", "alloc", 1, "CWE-190"),
    ("realloc", "alloc", 1, "CWE-190"),
    ("free", "free", 0, "CWE-415"),
]

_DERIVED_NEW = {
    "vsprintf", "gets", "scanf", "sscanf", "bcopy", "calloc", "realloc",
    # exec / path / privilege family appended by AUD-15
    "system", "popen",
    "execl", "execlp", "execle", "execv", "execvp", "execve",
    "fopen", "open", "unlink", "rename", "remove", "chdir",
    "chmod", "fchmod", "chown", "fchown",
}


class TestTierDefinition:
    def test_tier_order_is_write_exec_leak_read(self) -> None:
        assert SINK_TIER_ORDER == ("write", "exec", "leak", "read")
        rank = {tier: position for position, tier in enumerate(SINK_TIER_ORDER)}
        assert rank["write"] < rank["exec"] < rank["leak"] < rank["read"]

    def test_every_catalog_entry_declares_a_known_tier(self) -> None:
        tiers = {sink.tier for sink in DANGEROUS_SINKS}
        assert tiers <= set(SINK_TIER_ORDER)
        # Every hazard tier that can come from a *call* is represented in the
        # catalog. ``read`` is a taint-side bucket (index/deref reads), not a
        # call-shaped sink, so it has no catalog entry by design.
        assert tiers == {"write", "exec", "leak"}


class TestOriginalEntriesUnchanged:
    def test_original_16_keep_position_and_semantics(self) -> None:
        first16 = [(s.name, s.kind, s.arg_index, s.cwe) for s in DANGEROUS_SINKS[:16]]
        assert first16 == _ORIGINAL_16

    def test_original_16_keep_length_check_flag(self) -> None:
        lengths = [(s.name, s.needs_length_check) for s in DANGEROUS_SINKS[:16]]
        assert dict(lengths) == {
            "strcpy": True, "strcat": True, "sprintf": True, "vsprintf": True,
            "gets": True, "scanf": True, "sscanf": True,
            "memcpy": True, "memmove": True, "bcopy": True,
            "printf": False, "fprintf": False,
            "malloc": True, "calloc": True, "realloc": True,
            "free": False,
        }

    def test_memcpy_keeps_length_index_and_adds_danger_index(self) -> None:
        memcpy = SINK_BY_NAME["memcpy"]
        # arg_index is the *length* argument (pre-existing semantics).
        assert memcpy.arg_index == 2
        # danger_arg_indices is authoritative: written destination AND source.
        assert memcpy.danger_arg_indices == (0, 1)
        # danger_arg_index stays as the legacy first-entry view.
        assert memcpy.danger_arg_index == 0
        assert memcpy.tier == "write"
        assert memcpy.subtype == "memcpy_dst"

    def test_danger_arg_indices_is_the_only_authority(self) -> None:
        # D-6: the tuple is a real dataclass field; the single value is derived.
        fields = {item.name for item in dataclasses.fields(Sink)}
        assert "danger_arg_indices" in fields
        assert "danger_arg_index" not in fields
        for sink in DANGEROUS_SINKS:
            assert isinstance(sink.danger_arg_indices, tuple)
            assert sink.danger_arg_index == sink.danger_arg_indices[0]
        # An entry with no declared dangerous argument derives ``None``.
        assert Sink("noop", "call", 0, "", False).danger_arg_index is None

    def test_names_are_unique(self) -> None:
        names = [s.name for s in DANGEROUS_SINKS]
        assert len(names) == len(set(names))
        assert set(SINK_BY_NAME) == set(names)


class TestTierAssignment:
    def test_write_family_tier(self) -> None:
        for name in (
            "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf",
            "sscanf", "memcpy", "memmove", "bcopy", "malloc", "calloc",
            "realloc", "free",
        ):
            assert SINK_BY_NAME[name].tier == "write"

    def test_format_family_is_leak_and_not_lead_surface(self) -> None:
        for name in ("printf", "fprintf", "vfprintf", "syslog"):
            assert SINK_BY_NAME[name].tier == "leak"
        assert "printf" not in DANGEROUS
        assert "fprintf" not in DANGEROUS

    def test_exec_family_tier_and_danger_argument(self) -> None:
        expected_indices = {
            "system": (0,), "popen": (0,),
            "execl": (0,), "execlp": (0,), "execle": (0,),
            "execv": (0, 1), "execvp": (0, 1), "execve": (0, 1, 2),
            "fopen": (0,), "open": (0,), "unlink": (0,), "remove": (0,),
            "chdir": (0,), "rename": (0, 1),
            "chmod": (0, 1), "fchmod": (1,),
            "chown": (0, 1, 2), "fchown": (1, 2),
        }
        for name, indices in expected_indices.items():
            sink = SINK_BY_NAME[name]
            assert sink.tier == "exec"
            assert sink.danger_arg_indices == indices
            assert sink.danger_arg_index == indices[0]
        assert SINK_BY_NAME["system"].cwe == "CWE-78"
        assert SINK_BY_NAME["system"].subtype == "command_exec"
        assert SINK_BY_NAME["fopen"].cwe == "CWE-22"
        assert SINK_BY_NAME["fopen"].subtype == "path_traversal"
        assert SINK_BY_NAME["chmod"].subtype == "privilege_change"

    def test_open_ended_indices_and_shape_label(self) -> None:
        # scanf/sscanf output buffers start after the format string; the tuple
        # is the authority, the label only says the dangerous set is open-ended.
        assert SINK_BY_NAME["scanf"].danger_arg_indices == (1,)
        assert SINK_BY_NAME["sscanf"].danger_arg_indices == (2,)
        assert SINK_BY_NAME["scanf"].danger_arg_index == 1
        assert SINK_BY_NAME["sscanf"].danger_arg_index == 2
        for name in ("scanf", "sscanf", "execl", "execlp", "execle"):
            assert SINK_BY_NAME[name].pattern == "varargs"
        # A fixed format format-string position is not an open-ended set.
        for name in ("printf", "fprintf", "vfprintf", "syslog", "popen"):
            assert SINK_BY_NAME[name].pattern == "call"


class TestDerivedLeadSurface:
    def test_dangerous_contains_legacy_seven(self) -> None:
        assert _LEGACY <= DANGEROUS

    def test_dangerous_equals_legacy_plus_write_exec_tiers(self) -> None:
        derived = {s.name for s in DANGEROUS_SINKS if s.tier in {"write", "exec"}}
        assert DANGEROUS == _LEGACY | derived

    def test_derived_additions_are_exact(self) -> None:
        assert DANGEROUS - _LEGACY == _DERIVED_NEW

    def test_all_derived_names_exist_in_catalog(self) -> None:
        assert DANGEROUS <= set(SINK_BY_NAME)

    def test_read_only_and_leak_sinks_stay_out_of_lead_surface(self) -> None:
        assert "printf" not in DANGEROUS
        assert "fprintf" not in DANGEROUS
        assert "vfprintf" not in DANGEROUS
        assert "syslog" not in DANGEROUS
