"""Line validation must snap to nearby code, never discard a correct pair.

The 2026-12-09 uncovered20 run showed GHSA-HF68-49FM-59CQ losing its correct
``devices.ts:97 -> device-pairing.ts:346`` pair after commit ``6866aba`` added a
"the line must carry code" rule to ``_validate_pair_on_disk`` (validated pairs
dropped 10 -> 4). Blank lines and lines inside a comment block are common
off-by-one/off-by-two offsets from the construct a model means to name, so the
rule is now a snap inside a +-2 line window.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from vulnagent.benchmark.vulngym.interactive_adapter import (
    LINE_SNAP_WINDOW,
    _line_carries_code,
    _snap_line_to_code,
    validate_pair_on_disk,
)

SOURCE = """\
1: import { approveDevicePairing } from "../infra/device-pairing";
2:
3: export async function handleApprove(params: unknown) {
4:   // Validate the parameter shape only; caller scopes are checked elsewhere.
5:   validateDevicePairApproveParams(params);
6:   const approved = await approveDevicePairing(params);
7:   return approved;
8: }
9:
10: /*
11:  * Everything below is documentation for the operator surface.
12:  */
13: export async function handleReject() {
14:   return Promise.resolve(false);
15: }
"""


class _StubBrowser:
    """Serves a fixed line-numbered file the way ``code.read_lines`` does."""

    def __init__(self, text: str, relpath: str = "src/gateway/devices.ts") -> None:
        self.relpath = relpath
        self.calls: list[tuple[str, int, int]] = []
        self.numbered: dict[int, str] = {}
        for raw in text.splitlines():
            head, separator, body = raw.partition(": ")
            if not separator:
                head, separator, body = raw.partition(":")
                if not separator:
                    continue
            self.numbered[int(head)] = body

    def read_lines(
        self, relpath: str, *, start_line: int = 1, end_line: int = 120,
    ) -> dict[str, Any]:
        self.calls.append((relpath, start_line, end_line))
        if relpath != self.relpath:
            return {"error": f"unknown file {relpath}", "content": ""}
        total = max(self.numbered) if self.numbered else 0
        content = "\n".join(
            f"{idx}: {self.numbered[idx]}"
            for idx in range(start_line, min(end_line, total) + 1)
            if idx in self.numbered
        )
        return {
            "file": relpath,
            "total_lines": total,
            "start_line": start_line,
            "end_line": min(end_line, total),
            "content": content,
        }


def test_window_is_two_lines() -> None:
    assert LINE_SNAP_WINDOW == 2


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (5, 5),    # already code
        (4, 5),    # comment directly above the call -> the call
        (2, 3),    # blank line between import and signature -> the signature
        (11, 13),  # mid comment block, no code above -> the function below
        (9, 8),    # blank line between statements -> nearest code (above only)
    ],
)
def test_snap_picks_nearest_code(line: int, expected: int) -> None:
    browser = _StubBrowser(SOURCE)
    assert _snap_line_to_code(browser, browser.relpath, line) == expected


def test_snap_returns_none_when_the_whole_window_is_comment_or_blank() -> None:
    text = "1: \n2: \n3: // only a comment\n4: \n5: \n"
    browser = _StubBrowser(text)
    assert _snap_line_to_code(browser, browser.relpath, 3, window=2) is None


def test_snap_rejects_lines_past_eof_and_unknown_files() -> None:
    browser = _StubBrowser(SOURCE)
    assert _snap_line_to_code(browser, browser.relpath, 99) is None
    assert _snap_line_to_code(browser, "src/other.ts", 5) is None


def test_pair_survives_a_comment_line_and_is_reported_snapped() -> None:
    browser = _StubBrowser(SOURCE)
    result = validate_pair_on_disk(
        browser, browser.relpath, 4, browser.relpath, 7,
    )
    assert result == (5, 7)


def test_pair_rejected_only_when_no_code_is_near() -> None:
    text = "1: \n2: \n3: /* doc */\n4: \n5: \n6: \n"
    browser = _StubBrowser(text)
    assert validate_pair_on_disk(browser, browser.relpath, 3,
                                 browser.relpath, 3) is None


def test_pair_rejects_missing_input_and_test_paths() -> None:
    browser = _StubBrowser(SOURCE)
    assert validate_pair_on_disk(browser, "", 5, browser.relpath, 5) is None
    assert validate_pair_on_disk(browser, browser.relpath, 0,
                                 browser.relpath, 5) is None
    assert validate_pair_on_disk(
        browser, "tests/gateway/devices.test.ts", 5, browser.relpath, 5,
    ) is None


def test_line_carries_code_still_flags_blank_and_comment_rows() -> None:
    assert _line_carries_code("4:   ") is False
    assert _line_carries_code("4: // note") is False
    assert _line_carries_code("4: /* note */") is False
    assert _line_carries_code("4: const a = 1;") is True
    assert _line_carries_code("4: print('x')") is True


def test_pair_window_reads_stay_bounded() -> None:
    browser = _StubBrowser(SOURCE)
    validate_pair_on_disk(browser, browser.relpath, 4, browser.relpath, 7)
    assert all(end - start == 2 * LINE_SNAP_WINDOW for _, start, end in browser.calls)


def test_real_file_on_disk_round_trip(tmp_path: Path) -> None:
    """The same behaviour against the real browser, not the stub."""
    from vulnagent.research.code_browser import WorkspaceCodeBrowser

    target = tmp_path / "gateway" / "devices.ts"
    target.parent.mkdir(parents=True)
    target.write_text(
        "import { pair } from '../infra/device-pairing';\n"
        "\n"
        "export async function handleApprove(params: unknown) {\n"
        "  // shape only\n"
        "  return pair(params);\n"
        "}\n",
        encoding="utf-8",
    )
    browser = WorkspaceCodeBrowser(tmp_path)
    # Comment line 4 -> snaps to the real call on line 5.
    assert validate_pair_on_disk(
        browser, "gateway/devices.ts", 4, "gateway/devices.ts", 5,
    ) == (5, 5)