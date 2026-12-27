"""Three-layer prompt architecture (P1-2).

Layer 1: stable cacheable prefix (``STABLE_PREFIX``).
Layer 2: per-role instructions (``ROLE_INSTRUCTIONS``).
Layer 3: per-delegation structured messages (``DelegationMessage``).
Plus trigger-injected knowledge modules (``inject_knowledge``).
"""

from vulnagent.prompts.delegation import (
    DELEGATION_SPECS,
    DelegationMessage,
    delegation_spec,
)
from vulnagent.prompts.instructions import (
    ROLE_INSTRUCTIONS,
    role_instructions,
)
from vulnagent.prompts.knowledge import (
    CWE_REFERENCE,
    DANGEROUS_API_TABLE,
    inject_knowledge,
)
from vulnagent.prompts.prefix import STABLE_PREFIX

__all__ = [
    "CWE_REFERENCE",
    "DANGEROUS_API_TABLE",
    "DELEGATION_SPECS",
    "DelegationMessage",
    "ROLE_INSTRUCTIONS",
    "STABLE_PREFIX",
    "delegation_spec",
    "inject_knowledge",
    "role_instructions",
]
