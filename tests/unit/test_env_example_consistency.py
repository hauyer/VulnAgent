"""The documented model-governance knobs must exist in ``Settings``.

``.env.example`` is the only place an operator learns the budget contract; a key
that no longer exists silently does nothing, and a knob that exists but is never
documented cannot be discovered. This test keeps the two lists honest without
requiring every unrelated setting to be documented.
"""

from __future__ import annotations

from pathlib import Path

from vulnagent.settings import Settings

ROOT = Path(__file__).resolve().parents[2]


def _documented_keys() -> set[str]:
    keys: set[str] = set()
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        if stripped.startswith("#"):
            continue
        keys.add(stripped.split("=", 1)[0].strip().upper())
    return keys


def test_every_documented_model_budget_key_exists_in_settings() -> None:
    fields = {name.upper() for name in Settings.model_fields}
    documented = {key for key in _documented_keys() if key.startswith("MODEL_")}
    unknown = documented - fields
    assert not unknown, f".env.example documents unknown settings: {sorted(unknown)}"


def test_account_lifetime_caps_are_documented() -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    fields = {name.upper() for name in Settings.model_fields}
    for key in (
        "MODEL_ACCOUNT_REQUEST_BUDGET",
        "MODEL_ACCOUNT_UPLOAD_BYTES",
        "MODEL_ACCOUNT_TOKEN_BUDGET",
    ):
        assert key in text and key in fields


def test_rerank_unmetered_switch_is_documented_and_default_closed() -> None:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    fields = {name.upper() for name in Settings.model_fields}
    assert "RERANK_ALLOW_UNMETERED_USAGE" in text
    assert "RERANK_ALLOW_UNMETERED_USAGE" in fields
    assert "RERANK_ALLOW_UNMETERED_USAGE=false" in text
    assert Settings(_env_file=None).rerank_allow_unmetered_usage is False
