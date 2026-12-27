"""Expected agent runtime failures."""


class AgentRuntimeError(RuntimeError):
    """Base error raised by the bounded agent runtime."""


class AgentStepLimitReached(AgentRuntimeError):
    """Raised only when callers explicitly request hard step-limit failure."""


class ToolRegistrationError(AgentRuntimeError):
    """A logical capability tool could not be registered or resolved."""


class ToolExecutionError(AgentRuntimeError):
    """A logical capability call failed; carries an ACI recovery hint.

    ``hint`` is a short actionable instruction (never raw exception text) so
    an agent can recover without re-sending the whole failure body.
    """

    def __init__(self, tool_name: str, hint: str) -> None:
        self.tool_name = tool_name
        self.hint = hint
        super().__init__(f"{tool_name}: {hint}")
