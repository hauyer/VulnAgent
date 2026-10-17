"""Stage harness-gen: minimal harness template generator.

Every fuzz target needs a harness. This generator produces a minimal
LLVMFuzzerTestOneInput template that calls the target public API, so the
research loop does not block on hand-writing one per target.
"""

from __future__ import annotations

__all__ = ["generate_harness_template"]


def generate_harness_template(
    *,
    target_api: str,
    include_header: str = "",
) -> str:
    """Generate a minimal fuzz harness template for a public API.

    Args:
        target_api: the public function to fuzz, e.g. "cJSON_Parse".
        include_header: optional header include line.

    Returns:
        C source string for LLVMFuzzerTestOneInput.
    """
    include = f'#include "{include_header}"\n' if include_header else ""
    return f'''#include <stdint.h>
#include <stddef.h>
{include}
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{
    // Auto-generated harness: calls {target_api} on the fuzz input.
    {target_api}((const char *)data, size);
    return 0;
}}
'''
