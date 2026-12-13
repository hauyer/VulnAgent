"""The fix gate reads only injected trusted receipts; the default graph wires one."""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnagent.bootstrap import REPOSITORY_ROOT, build_v03_source_capabilities
from vulnagent.settings import Settings
from vulnagent.verification.behavior_receipts import ReadOnlyBehaviorReceipts
from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter


def test_adapter_forwards_behavior_reader_to_its_default_validator():
    calls: list[tuple[str, str]] = []

    def reader(candidate: str, build: str):
        calls.append((candidate, build))
        raise RuntimeError("not reached in this test")

    adapter = ContainerPatchVerificationAdapter(behavior_reader=reader)
    assert adapter.validator.behavior_reader is reader
    assert adapter.behavior_reader is reader


def test_adapter_rejects_ambiguous_double_injection():
    with pytest.raises(ValueError):
        ContainerPatchVerificationAdapter(
            validator=object(), behavior_reader=lambda candidate, build: None)


def test_default_v03_graph_injects_a_read_only_receipt_store(tmp_path: Path):
    settings = Settings(behavior_receipts_root=str(tmp_path / "receipts"))
    bundle = build_v03_source_capabilities(settings)
    adapter = bundle.patch_verification
    assert isinstance(adapter, ContainerPatchVerificationAdapter)
    reader = adapter.validator.behavior_reader
    assert isinstance(reader, ReadOnlyBehaviorReceipts)
    assert reader.root == tmp_path / "receipts"
    assert reader.expectations_root == tmp_path / "receipts" / "expectations"


def test_default_receipt_root_stays_inside_the_repository():
    bundle = build_v03_source_capabilities(Settings())
    reader = bundle.patch_verification.validator.behavior_reader
    assert reader.root == REPOSITORY_ROOT / "artifacts" / "behavior_receipts"
    assert REPOSITORY_ROOT in reader.root.parents


def test_strict_bundle_settings_are_wired_to_reader_and_validator(tmp_path: Path):
    settings = Settings(
        behavior_receipts_root=str(tmp_path / "receipts"),
        behavior_require_observation_bundle=True,
        behavior_trusted_producers=" producer-a, producer-b ,, ",
    )
    bundle = build_v03_source_capabilities(settings)
    adapter = bundle.patch_verification
    assert adapter.require_observation_bundle is True
    assert adapter.validator.require_observation_bundle is True
    assert adapter.validator.behavior_reader.policy_producer_ids == (
        "producer-a", "producer-b")

