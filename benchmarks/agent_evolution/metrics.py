"""Comparison metrics for the agent-evolution benchmark (P2-1).

Ground truth is per-sample intended CWE; detections are the CWE ids a run
reported for that sample.  Metrics are computed at sample granularity:
a sample is a true positive when any reported CWE matches its ground truth.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Confusion:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        if self.tp + self.fp == 0:
            return 0.0
        return self.tp / (self.tp + self.fp)

    @property
    def recall(self) -> float:
        if self.tp + self.fn == 0:
            return 0.0
        return self.tp / (self.tp + self.fn)

    @property
    def f1(self) -> float:
        if self.precision + self.recall == 0.0:
            return 0.0
        return 2 * self.precision * self.recall / (self.precision + self.recall)


def evaluate_run(
    *,
    samples: list[dict[str, Any]],
    detections: dict[str, set[str]],
) -> tuple[Confusion, dict[str, str]]:
    """Return (confusion, per-sample verdicts).

    ``detections`` maps sample id -> set of reported CWE ids.  An empty
    ground truth (clean sample) reported with anything is a false positive;
    a vulnerable sample never reported is a false negative.
    """
    confusion = Confusion()
    verdicts: dict[str, str] = {}
    for sample in samples:
        sample_id = sample["id"]
        truth = {item["cwe_id"] for item in sample.get("ground_truth", [])}
        found = detections.get(sample_id, set())
        if truth:
            hit = bool(truth.intersection(found))
            if hit:
                confusion = Confusion(
                    tp=confusion.tp + 1, fp=confusion.fp, fn=confusion.fn
                )
                verdicts[sample_id] = "TP"
            else:
                confusion = Confusion(
                    tp=confusion.tp, fp=confusion.fp, fn=confusion.fn + 1
                )
                verdicts[sample_id] = "FN"
        else:
            if found:
                confusion = Confusion(
                    tp=confusion.tp, fp=confusion.fp + 1, fn=confusion.fn
                )
                verdicts[sample_id] = "FP"
            else:
                verdicts[sample_id] = "TN"
    return confusion, verdicts


def markdown_comparison_table(
    rows: list[dict[str, Any]],
) -> str:
    """Render the four-run comparison as a Markdown table.

    Each row carries run_name / precision / recall / f1 / detected / total
    vulnerable / seconds / est_tokens.
    """
    header = (
        "| run (thinking x CWE hints) | precision | recall | F1 | "
        "detected / vulnerable | unavailable | seconds | est. tokens |\n"
        "|---|---|---|---|---|---|---|---|"
    )
    lines = [header]
    for row in rows:
        lines.append(
            f"| {row['run_name']} | {row['precision']:.2f} | "
            f"{row['recall']:.2f} | {row['f1']:.2f} | "
            f"{row['detected']} / {row['vulnerable']} | "
            f"{row.get('unavailable', 0)} | "
            f"{row['seconds']:.2f} | {row['est_tokens']} |"
        )
    return "\n".join(lines)
