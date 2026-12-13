"""Per-operation authorization for remote model calls (COST-01/COST-08).

Why a separate policy
---------------------
Capability switches (``--semantic-search``, ``--neural-rerank``) answer "does
this stage want the feature?". They do **not** answer "is this process allowed
to send this data to a third-party endpoint, and is that operation paid for?".
The measured cost audit showed the two questions being conflated: one flag
enabled two remote models, and a settings field that looked like a master switch
was never consulted on the request path.

This module is the single answer to the second question. It is deliberately
pure (no HTTP, no state): the retrieval client, the benchmark runner and the
application assembly all ask the *same* object, and every actual request checks
it again immediately before sending.

Defaults deny everything. A caller that constructs a client directly (offline
tests with ``httpx.MockTransport``) opts in explicitly through
:meth:`RemoteCallPolicy.permissive`, which keeps the "explicit construction is
explicit authorization" rule while production paths go through
:class:`vulnagent.settings.Settings` and start closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from vulnagent.settings import Settings

POLICY_SCHEMA = "model-policy/2"

RemoteOperation = Literal["chat", "embedding", "rerank"]


class RemoteCallDenied(RuntimeError):
    """The current remote request has no explicit authorization.

    ``code`` follows the structured API error vocabulary so an upper layer can
    surface it as a *blocked by policy* state instead of a generic failure. It
    must never be caught by a fallback that silently starts another paid path.
    """

    code = "REMOTE_CALL_DENIED"

    def __init__(self, reason: str, *, operation: str | None = None) -> None:
        self.reason = reason
        self.operation = operation
        super().__init__(
            f"{reason}:{operation}" if operation else reason)


@dataclass(frozen=True, slots=True)
class RemoteCallPolicy:
    """Explicit allow-list for remote operations.

    ``allow_source_upload`` is checked separately from the operation because
    embedding *public advisory text* and embedding *the target's source code*
    are different data-export decisions that happen to use one endpoint.
    """

    enabled: bool = False
    allow_chat: bool = False
    allow_embedding: bool = False
    allow_rerank: bool = False
    allow_source_upload: bool = False

    # ------------------------------------------------------------- factories
    @classmethod
    def permissive(cls) -> "RemoteCallPolicy":
        """All operations allowed.

        Only for code that already opted in by constructing its own transport
        (tests, offline tooling). Never use it in an application entry point.
        """

        return cls(
            enabled=True,
            allow_chat=True,
            allow_embedding=True,
            allow_rerank=True,
            allow_source_upload=True,
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> "RemoteCallPolicy":
        """Build the policy from configuration.

        ``remote_model_calls_enabled`` is the master switch; the per-operation
        flags stay independent so enabling rerank cannot enable embedding.
        """

        return cls(
            enabled=bool(getattr(settings, "remote_model_calls_enabled", False)),
            allow_chat=bool(getattr(settings, "remote_model_calls_enabled", False)),
            allow_embedding=bool(
                getattr(settings, "remote_embedding_enabled", False)),
            allow_rerank=bool(getattr(settings, "remote_rerank_enabled", False)),
            allow_source_upload=bool(
                getattr(settings, "remote_code_upload_enabled", False)),
        )

    # --------------------------------------------------------------- queries
    def allows(self, operation: RemoteOperation) -> bool:
        if not self.enabled:
            return False
        return {
            "chat": self.allow_chat,
            "embedding": self.allow_embedding,
            "rerank": self.allow_rerank,
        }.get(operation, False) is True

    def require(
        self,
        operation: RemoteOperation,
        *,
        contains_source: bool = False,
    ) -> None:
        """Raise :class:`RemoteCallDenied` unless this exact request is allowed.

        ``contains_source`` must be decided by the code that builds the request
        payload from the real data, never copied from task metadata.
        """

        if not self.enabled:
            raise RemoteCallDenied("remote_calls_disabled", operation=operation)
        if contains_source and not self.allow_source_upload:
            raise RemoteCallDenied("source_upload_disabled", operation=operation)
        if not self.allows(operation):
            raise RemoteCallDenied("operation_not_authorized", operation=operation)

    # ------------------------------------------------------------ disclosure
    def as_dict(self) -> dict[str, Any]:
        """Non-secret configuration snapshot for run manifests."""

        return {
            "schema": POLICY_SCHEMA,
            "remote_calls_enabled": self.enabled,
            "allow_chat": self.allow_chat,
            "allow_embedding": self.allow_embedding,
            "allow_rerank": self.allow_rerank,
            "allow_source_upload": self.allow_source_upload,
        }


__all__ = [
    "POLICY_SCHEMA",
    "RemoteCallDenied",
    "RemoteCallPolicy",
    "RemoteOperation",
]
