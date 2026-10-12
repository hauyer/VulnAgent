"""Variant playbook (M3, plan section 6.1 VARIANT + section 3.4 #5).

Turns ONE confirmed bug shape (expressed as a PatternCard + the finding's
surface/sink context) into a list of *variant hypotheses* — the highest
value research posture available to an LLM-led loop (Big Sleep used it on
SQLite). The playbook is deterministic and generic: it consumes ONLY the
pattern card and caller-supplied sibling/context names, NEVER any holdout
target's known-answer information (leak-audit contract).

Each suggestion carries concrete falsification criteria so it can be
converted into an admissible HypothesisRecord (contracts/research.py gate).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from vulnagent.knowledge.patterns import PatternCard

# Variant templates: (title, presumed_path template, rationale template,
# falsification criteria templates, input hint template). {surface},
# {sink}, {sibling} placeholders are filled by the playbook.
_VARIANT_TEMPLATES: tuple[tuple[str, str, str, tuple[str, ...], str], ...] = (
    (
        "同函数族变体",
        "{surface} -> {sibling} 同族处理路径 -> {sink}",
        "已确认缺陷所在函数 {sink} 的同族函数 {sibling} 共享解析/长度/写入逻辑，"
        "缺陷形态（{card_name}）可能复现于相邻路径",
        (
            "{sibling} 在相同预算下运行 0 崩溃且覆盖其全部分支",
            "对 {sibling} 定向输入 {input_hint} 无对应 fault 签名",
        ),
        "聚焦与已确认缺陷输入同构的输入（同字段位置、同边界值），覆盖 {sibling}",
    ),
    (
        "边界翻转变体",
        "{surface} -> {sink} 的边界比较（< vs <=, len vs len+1）-> 越界",
        "已确认缺陷附近的边界处理在 ±1 处可能有对称错误（off-by-one 类）",
        (
            "边界翻转输入（恰好填满 / 恰好超一字节）不触发 fault",
            "插桩显示 {sink} 实际比较关系为严格小于且分配含 +1",
        ),
        "输入长度取 {容量, 容量-1, 容量+1} 三档，遍历 {sink} 边界比较",
    ),
    (
        "编码/进制分支变体",
        "{surface} -> 同语义不同进制/转义处理路径 -> {sink}",
        "已确认缺陷在十进制/十六进制/转义某条编码分支触发；"
        "同函数的其它编码分支可能缺失同一校验（{card_name} 族）",
        (
            "其余编码分支在等量定向输入下 0 崩溃",
            "对每条编码分支用 {input_hint} 均无 fault 签名",
        ),
        "输入分别用 decimal/hex/base64/escape 表示同一数值字段",
    ),
    (
        "长度字段复用变体",
        "{surface} -> {sink} 在解析不同阶段复用同一长度字段 -> 越界",
        "已确认缺陷中长度字段在一次使用后被复用；"
        "复用点若未重新校验即进入第二次消费（{card_name} 族）",
        (
            "二次消费点插桩显示长度在两次使用间被重新校验",
            "构造 第一次合法 + 第二次非法 的输入不触发 fault",
        ),
        "输入中同一长度字段在前段声明小值、后段消费大值",
    ),
    (
        "错误路径变体",
        "{surface} -> {sink} 的错误处理分支 -> 缺校验的继续使用",
        "已确认缺陷沿正常路径触发；错误路径若吞掉校验失败后继续处理，"
        "可能以未初始化/未清空状态进入 {sink}（{card_name} 族）",
        (
            "构造错误码后继续执行的输入不触发 fault",
            "错误分支返回前无继续消费 {sink} 的可达路径",
        ),
        "输入以合法头 + 非法中段 + 可继续解析的尾段组成",
    ),
)


@dataclass(frozen=True, slots=True)
class VariantSuggestion:
    """One playbook-generated variant hypothesis seed (pre-HypothesisRecord)."""

    variant_id: str
    kind: str
    title: str
    source: str
    sink: str
    presumed_path: list[str]
    rationale: str
    falsification_criteria: list[str]
    input_hint: str
    pattern_card_refs: list[str] = field(default_factory=list)


class VariantPlaybook:
    """Deterministic variant generator: PatternCard + context -> suggestions."""

    def __init__(self) -> None:
        self._counter = 0

    def _fill(self, template: str, *, fill: dict[str, str]) -> str:
        out = template
        for placeholder, value in fill.items():
            out = out.replace(placeholder, value)
        return out

    def generate(
        self,
        *,
        card: PatternCard,
        source: str,
        sink: str,
        surface: str,
        sibling_functions: Iterable[str] = (),
    ) -> list[VariantSuggestion]:
        """Generate variant suggestions for one confirmed bug shape.

        ``sibling_functions`` is caller-supplied (e.g. functions sharing the
        confirmed sink's parsing family in the target); the playbook itself
        never names target-specific functions.
        """
        suggestions: list[VariantSuggestion] = []
        for kind, path_t, rationale_t, fals_t, input_t in _VARIANT_TEMPLATES:
            self._counter += 1
            sibling = "同族函数"
            if kind == "同函数族变体":
                sibling = next(iter(sibling_functions), "同族函数")
            fill = {
                "{surface}": surface,
                "{sink}": sink,
                "{sibling}": sibling,
                "{card_name}": card.name,
                "{input_hint}": card.input_strategy,
            }
            presumed_path = [
                self._fill(p, fill=fill) for p in path_t.split(" -> ")
            ]
            falsification = [self._fill(f, fill=fill) for f in fals_t]
            rationale = self._fill(rationale_t, fill=fill)
            suggestions.append(
                VariantSuggestion(
                    variant_id=f"var-{card.cwe.casefold().replace('-', '')}-{self._counter:03d}",
                    kind=kind,
                    title=f"{card.cwe} {kind}",
                    source=source,
                    sink=sink,
                    presumed_path=presumed_path,
                    rationale=rationale,
                    falsification_criteria=falsification,
                    input_hint=input_t.replace("{input_hint}", card.input_strategy),
                    pattern_card_refs=[card.cwe],
                )
            )
        return suggestions
