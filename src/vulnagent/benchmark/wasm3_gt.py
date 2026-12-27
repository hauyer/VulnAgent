"""Evaluator-only ground truth for the wasm3 blind case (P0-2.2).

Imported only by the ``prepare`` / ``evaluate`` entry points
(``experiments.run_wasm3_blind``); the discovery entry never imports this
module.  The trigger *bytes* are produced by ``vulnagent.benchmark.wasm3_poc``
and written into the evaluator-only ``gt/`` directory during prepare.
"""

from __future__ import annotations

import yaml


def gt_yaml_text() -> str:
    return yaml.safe_dump(
        {
            "case_id": "CVE-2021-38592",
            "vulnerability_type": "AddressSanitizer: heap-buffer-overflow",
            "cwe_id": "CWE-787",
            "title": (
                "heap-buffer-overflow in op_Const64 via oversized "
                "global-initializer constant sequence"
            ),
            "description": (
                "module-level global initializer code is compiled with "
                "o->function == NULL, so TouchSlot did not update "
                "maxStackSlots; the stack-overflow guard in "
                "EvaluateExpression is skipped and a long i64.const sequence "
                "makes op_Const64 write past the fixed-size runtime stack "
                "(upstream advisory: heap-based buffer overflow in op_Const64 "
                "called from EvaluateExpression and m3_LoadModule)"
            ),
            "location": "m3_exec.h:1226",
            "trigger_input": "gt/wasm3_poc_1000.wasm",
            "fixed_commit": "8f3986a",
            "verified": True,
        },
        allow_unicode=True,
        sort_keys=False,
    )


__all__ = ["gt_yaml_text"]
