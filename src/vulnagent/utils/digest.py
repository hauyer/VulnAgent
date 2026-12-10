"""Single authoritative byte/file digest helpers.

``benchmark``, ``research`` and ``verification`` had each grown a private
``sha256_file``/``sha256_bytes`` wrapper.  They all agreed on the semantics
(sha256 over raw bytes, hexdigest, streaming optional) but drifted in naming
and in chunk size, which made it easy to add a fourth copy.  Digests are an
identity primitive here -- evidence, build identity and certificates compare
them -- so they live in exactly one module.

Callers keep their existing public names as thin forwards; nothing about the
returned value changed, so previously written artifacts stay comparable.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

__all__ = ["sha256_bytes", "sha256_file"]

_CHUNK_SIZE = 1 << 20


def sha256_bytes(data: bytes) -> str:
    """Return the sha256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str, *, chunk_size: int = _CHUNK_SIZE) -> str:
    """Return the sha256 hex digest of a file, streamed in ``chunk_size`` blocks.

    Streaming keeps peak memory flat for multi-hundred-MB images while producing
    exactly the same digest as hashing the whole file at once.
    """
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()