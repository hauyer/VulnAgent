"""Remote call authorization is independent, explicit and default-closed."""

from __future__ import annotations

import pytest

from vulnagent.llm.remote_policy import (
    POLICY_SCHEMA,
    RemoteCallDenied,
    RemoteCallPolicy,
)
from vulnagent.settings import Settings


def _settings(**kwargs: object) -> Settings:
    return Settings(_env_file=None, **kwargs)


def test_default_settings_deny_every_remote_operation() -> None:
    policy = RemoteCallPolicy.from_settings(_settings())
    for operation in ("chat", "embedding", "rerank"):
        with pytest.raises(RemoteCallDenied) as excinfo:
            policy.require(operation)
        assert excinfo.value.reason == "remote_calls_disabled"
        assert excinfo.value.code == "REMOTE_CALL_DENIED"
    assert policy.as_dict()["schema"] == POLICY_SCHEMA
    assert policy.as_dict()["allow_source_upload"] is False


def test_operations_are_independent() -> None:
    policy = RemoteCallPolicy.from_settings(_settings(
        remote_model_calls_enabled=True,
        remote_embedding_enabled=False,
        remote_rerank_enabled=True,
    ))
    policy.require("rerank")
    policy.require("chat")
    with pytest.raises(RemoteCallDenied) as excinfo:
        policy.require("embedding")
    assert excinfo.value.reason == "operation_not_authorized"


def test_source_upload_needs_its_own_authorization() -> None:
    policy = RemoteCallPolicy.from_settings(_settings(
        remote_model_calls_enabled=True,
        remote_embedding_enabled=True,
        remote_code_upload_enabled=False,
    ))
    # Public advisory text is allowed...
    policy.require("embedding", contains_source=False)
    # ...but the target's source code is not.
    with pytest.raises(RemoteCallDenied) as excinfo:
        policy.require("embedding", contains_source=True)
    assert excinfo.value.reason == "source_upload_disabled"


def test_permissive_is_an_explicit_opt_in() -> None:
    policy = RemoteCallPolicy.permissive()
    for operation in ("chat", "embedding", "rerank"):
        policy.require(operation, contains_source=True)
    assert policy.enabled is True


def test_unknown_operation_is_denied() -> None:
    policy = RemoteCallPolicy.permissive()
    with pytest.raises(RemoteCallDenied):
        policy.require("fine_tune")  # type: ignore[arg-type]
