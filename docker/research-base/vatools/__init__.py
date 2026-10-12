"""vatools: container-side importable tool library (section 7.3).

Agent-written code in the kernel does ``from vatools import ...`` and
combines capabilities instead of issuing fixed function calls. M0 ships
the package skeleton with the filesystem/process helpers used by the
supervisor; capability modules (codeql/fuzz/cov/triage/...) arrive with
their adapters in M1.
"""

from __future__ import annotations

from .fs import read, write
from .process import run

__all__ = ["read", "run", "write"]
