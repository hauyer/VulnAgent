"""Generate publication-style figures for the VulnAgent stage report."""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "artifacts" / "report_assets"
OUT.mkdir(parents=True, exist_ok=True)
FONT = "C:/Windows/Fonts/msyh.ttc"
BOLD = "C:/Windows/Fonts/msyhbd.ttc"
MONO = "C:/Windows/Fonts/consola.ttf"

INK = "#14213d"
MUTED = "#52627a"
TEAL = "#0f766e"
TEAL_LIGHT = "#e6f4f1"
BLUE = "#1d4ed8"
BLUE_LIGHT = "#e8efff"
AMBER = "#b45309"
AMBER_LIGHT = "#fff4dd"
RED = "#b91c1c"
RED_LIGHT = "#fde8e8"
SLATE = "#334155"
SLATE_LIGHT = "#f1f5f9"
WHITE = "#ffffff"
LINE = "#94a3b8"


def font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    path = MONO if mono else (BOLD if bold else FONT)
    return ImageFont.truetype(path, size)


def text_size(draw: ImageDraw.ImageDraw, text: str, fnt: ImageFont.FreeTypeFont) -> tuple[int, int]:
    box = draw.textbbox((0, 0), text, font=fnt)
    return box[2] - box[0], box[3] - box[1]


def fit_font(
    draw: ImageDraw.ImageDraw,
    text: str,
    max_width: int,
    start: int,
    *,
    bold: bool = False,
    min_size: int = 18,
) -> ImageFont.FreeTypeFont:
    size = start
    while size > min_size:
        fnt = font(size, bold)
        if text_size(draw, text, fnt)[0] <= max_width:
            return fnt
        size -= 2
    return font(min_size, bold)


def wrap_text(draw: ImageDraw.ImageDraw, text: str, fnt: ImageFont.FreeTypeFont, max_width: int) -> list[str]:
    lines: list[str] = []
    current = ""
    for char in text:
        candidate = current + char
        if text_size(draw, candidate, fnt)[0] <= max_width or not current:
            current = candidate
        else:
            lines.append(current)
            current = char
    if current:
        lines.append(current)
    return lines


def box(
    draw: ImageDraw.ImageDraw,
    xy: tuple[int, int, int, int],
    title: str,
    subtitle: str | None = None,
    *,
    fill: str = WHITE,
    outline: str = LINE,
    title_color: str = INK,
    subtitle_color: str = MUTED,
    title_size: int = 34,
    subtitle_size: int = 26,
    radius: int = 16,
    width: int = 2,
    align: str = "center",
    mono: bool = False,
) -> None:
    x1, y1, x2, y2 = xy
    draw.rounded_rectangle((x1 + 4, y1 + 5, x2 + 4, y2 + 5), radius=radius, fill="#dbe3ec")
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=width)
    inner_w = x2 - x1 - 28
    title_font = fit_font(draw, title, inner_w, title_size, bold=True, min_size=14)
    title_lines = [title]
    line_h = text_size(draw, "国", title_font)[1] + 6
    sub_font = font(subtitle_size)
    sub_lines = wrap_text(draw, subtitle, sub_font, inner_w)[:2] if subtitle else []
    sub_h = (text_size(draw, "国", sub_font)[1] + 4) * len(sub_lines) if sub_lines else 0
    total_h = line_h * len(title_lines) + (10 if sub_lines else 0) + sub_h
    cy = y1 + (y2 - y1 - total_h) / 2
    for i, line in enumerate(title_lines):
        anchor = "mm" if align == "center" else "lm"
        tx = (x1 + x2) / 2 if align == "center" else x1 + 16
        draw.text((tx, cy + i * line_h + line_h / 2), line, font=title_font,
                  fill=title_color, anchor=anchor)
    if sub_lines:
        sy = cy + line_h * len(title_lines) + 8
        for i, line in enumerate(sub_lines):
            anchor = "mm" if align == "center" else "lm"
            tx = (x1 + x2) / 2 if align == "center" else x1 + 16
            draw.text((tx, sy + i * (text_size(draw, "国", sub_font)[1] + 4) + 12),
                      line, font=sub_font, fill=subtitle_color, anchor=anchor)


def arrow(
    draw: ImageDraw.ImageDraw,
    start: tuple[float, float],
    end: tuple[float, float],
    *,
    color: str = LINE,
    width: int = 4,
    dashed: bool = False,
    head: int = 16,
    label: str | None = None,
    label_color: str | None = None,
    label_size: int = 24,
    label_offset: tuple[int, int] = (10, -18),
) -> None:
    x1, y1 = start
    x2, y2 = end
    dx, dy = x2 - x1, y2 - y1
    length = math.hypot(dx, dy)
    if length == 0:
        return
    ux, uy = dx / length, dy / length
    shaft_end = (x2 - ux * head, y2 - uy * head)
    if dashed:
        dash, gap = 16, 12
        pos = 0.0
        while pos < length - head:
            seg_start = (x1 + ux * pos, y1 + uy * pos)
            seg_end = (x1 + ux * min(pos + dash, length - head),
                       y1 + uy * min(pos + dash, length - head))
            draw.line([seg_start, seg_end], fill=color, width=width)
            pos += dash + gap
    else:
        draw.line([start, shaft_end], fill=color, width=width)
    left = (x2 - ux * head - uy * head * 0.62, y2 - uy * head + ux * head * 0.62)
    right = (x2 - ux * head + uy * head * 0.62, y2 - uy * head - ux * head * 0.62)
    draw.polygon([end, left, right], fill=color)
    if label:
        lf = font(label_size)
        tw, th = text_size(draw, label, lf)
        lx = (x1 + x2) / 2 + label_offset[0]
        ly = (y1 + y2) / 2 + label_offset[1]
        draw.rounded_rectangle((lx - tw / 2 - 8, ly - th / 2 - 5, lx + tw / 2 + 8, ly + th / 2 + 7),
                               radius=7, fill=WHITE, outline=LINE, width=1)
        draw.text((lx, ly), label, font=lf, fill=label_color or MUTED, anchor="mm")


def diamond(
    draw: ImageDraw.ImageDraw,
    center: tuple[int, int],
    w: int,
    h: int,
    text: str,
    *,
    fill: str = AMBER_LIGHT,
    outline: str = AMBER,
) -> None:
    cx, cy = center
    points = [(cx, cy - h // 2), (cx + w // 2, cy), (cx, cy + h // 2), (cx - w // 2, cy)]
    draw.polygon(points, fill=fill, outline=outline)
    draw.line(points + [points[0]], fill=outline, width=3)
    fnt = fit_font(draw, text, w - 24, 28, bold=True, min_size=18)
    lines = wrap_text(draw, text, fnt, w - 30)
    th = text_size(draw, "国", fnt)[1] + 4
    for i, line in enumerate(lines):
        draw.text((cx, cy - (len(lines) - 1) * th / 2 + i * th), line,
                  font=fnt, fill=INK, anchor="mm")


def panel_label(draw: ImageDraw.ImageDraw, x: int, y: int, text: str) -> None:
    draw.rounded_rectangle((x, y, x + 12, y + 44), radius=4, fill=TEAL)
    draw.text((x + 24, y + 22), text, font=font(40, True), fill=INK, anchor="lm")


def legend(draw: ImageDraw.ImageDraw, y: int) -> None:
    x = 70
    draw.line([(x, y), (x + 80, y)], fill=SLATE, width=5)
    draw.text((x + 95, y), "控制流", font=font(26), fill=MUTED, anchor="lm")
    x += 300
    arrow(draw, (x, y), (x + 80, y), color=AMBER, width=4, dashed=True, head=12)
    draw.text((x + 95, y), "证据 / 反馈", font=font(26), fill=MUTED, anchor="lm")
    x += 360
    draw.rounded_rectangle((x, y - 18, x + 40, y + 18), radius=6, fill=RED_LIGHT, outline=RED, width=3)
    draw.text((x + 55, y), "唯一确认边界", font=font(26), fill=MUTED, anchor="lm")


def fig1() -> Path:
    W, H = 2400, 1700
    img = Image.new("RGB", (W, H), "#fbfcfe")
    d = ImageDraw.Draw(img)
    panel_label(d, 60, 45, "A  Agent 编排架构")
    d.text((60, 100), "控制面 / 数据面 / 执行面分层；Verification 是唯一 CONFIRMED 边界",
           font=font(25), fill=MUTED)

    # layer 1
    d.text((60, 185), "交互层", font=font(30, True), fill=TEAL, anchor="lm")
    box(d, (230, 140, 850, 250), "Web GUI", "课程工作台 / 案例 / 运行", fill=SLATE_LIGHT)
    box(d, (880, 140, 1500, 250), "REST API", "FastAPI / 只读投影", fill=SLATE_LIGHT)
    box(d, (1530, 140, 2340, 250), "CLI / Runner", "automation / benchmark adapters", fill=SLATE_LIGHT)

    # orchestration
    d.rounded_rectangle((230, 300, 2340, 900), radius=22, fill="#f7fafc", outline="#cbd5e1", width=2)
    d.text((260, 330), "任务与编排层", font=font(32, True), fill=TEAL, anchor="lm")
    box(d, (260, 380, 620, 510), "TaskManager", "Task 生命周期 / 状态", fill=WHITE)
    box(d, (660, 380, 1020, 510), "Orchestrator", "预算 / 路由 / 终态", fill=WHITE)
    d.rounded_rectangle((1060, 360, 2310, 860), radius=16, fill="#f0fdfa", outline=TEAL, width=2)
    d.text((1085, 390), "AgentRuntime", font=font(30, True), fill=INK, anchor="lm")
    d.text((1085, 420), "LangGraph StateGraph · Supervisor / 有界路由", font=font(20), fill=TEAL, anchor="lm")
    box(d, (1090, 445, 2280, 515), "Supervisor / Router", None,
        fill=TEAL_LIGHT, outline=TEAL, title_size=28, subtitle_size=22)

    routes = [
        ("Planner", "目标 / 计划"), ("SourceAudit", "入口 / 数据流"), ("CodeAudit", "规则 / 语义"),
        ("BinaryAnalysis", "反汇编 / 调用"), ("ProgramRestore", "IR / 结构"), ("Deobfuscation", "混淆还原"),
        ("CourseTask", "三基准适配"), ("Fuzz", "Harness / 变异"), ("LLMVuln", "假设 / 候选"),
        ("Verification", "vuln vs fix"), ("Reviewer", "证据完整性"), ("Report", "报告 / 台账"),
    ]
    x0, y0, bw, bh, gx, gy = 1090, 535, 280, 82, 14, 14
    for i, (title, sub) in enumerate(routes):
        row, col = divmod(i, 4)
        x = x0 + col * (bw + gx)
        y = y0 + row * (bh + gy)
        fill = WHITE
        outline = LINE
        if title == "Verification":
            fill, outline = RED_LIGHT, RED
        elif title in ("Reviewer", "Report"):
            fill, outline = SLATE_LIGHT, SLATE
        elif title == "Fuzz":
            fill, outline = TEAL_LIGHT, TEAL
        box(d, (x, y, x + bw, y + bh), title, sub, fill=fill, outline=outline,
            title_size=28, subtitle_size=20)

    # arrows orchestration
    arrow(d, (620, 445), (660, 445), color=SLATE, width=5)
    arrow(d, (1020, 445), (1060, 445), color=SLATE, width=5)
    # route arrows from supervisor down
    arrow(d, (1685, 515), (1685, 535), color=TEAL, width=4, dashed=True)
    # feedback loop: draw outside the route grid, label below it
    arrow(d, (2320, 830), (2320, 430), color=AMBER, width=4, dashed=True)
    d.rounded_rectangle((2140, 872, 2335, 910), radius=7, fill=WHITE, outline=AMBER, width=1)
    d.text((2237, 891), "反馈 / 重规划", font=font(18), fill=AMBER, anchor="mm")

    # state layer
    d.rounded_rectangle((230, 940, 2340, 1080), radius=20, fill="#f8fafc", outline="#cbd5e1", width=2)
    d.text((260, 970), "共享状态与证据（只读投影 / 追加写）", font=font(28, True), fill=TEAL, anchor="lm")
    for i, (t, s) in enumerate([
        ("TaskState", "阶段 / 预算 / 终止原因"),
        ("AnalysisContext", "ProgramMap / 假设 / 候选"),
        ("Evidence Store", "输入 / 日志 / 栈 / 哈希"),
        ("EventBus / Repos", "事件 / 统一持久化"),
    ]):
        box(d, (260 + i * 520, 995, 260 + i * 520 + 490, 1065), t, s,
            fill=WHITE, title_size=26, subtitle_size=19)

    # tools layer
    d.rounded_rectangle((230, 1130, 2340, 1370), radius=20, fill="#f8fafc", outline="#cbd5e1", width=2)
    d.text((260, 1160), "执行与工具适配", font=font(28, True), fill=TEAL, anchor="lm")
    tools = [
        ("ProgramIndex / Map", "调用图 / 入口 / 类型"),
        ("Harness / FuzzEngine", "种子 / 变异 / 覆盖率"),
        ("Container / Replay", "隔离执行 / 同输入复跑"),
        ("Benchmark Adapters", "VulnGym / CyberGym / ExploitGym"),
        ("LLM Providers", "BaseLLM / 结构化输出"),
    ]
    for i, (t, s) in enumerate(tools):
        box(d, (255 + i * 414, 1200, 255 + i * 414 + 390, 1300), t, s,
            fill=WHITE, title_size=24, subtitle_size=18)

    # target layer
    d.rounded_rectangle((230, 1420, 2340, 1555), radius=20, fill="#f8fafc", outline="#cbd5e1", width=2)
    d.text((260, 1450), "目标与产物", font=font(28, True), fill=TEAL, anchor="lm")
    for i, (t, s) in enumerate([
        ("课程三基准", "VulnGym / CyberGym / ExploitGym"),
        ("授权源码 / 二进制", "固定 commit / 镜像 digest"),
        ("运行日志 / 证据", "run_id / sha256 / judge"),
    ]):
        box(d, (270 + i * 690, 1480, 270 + i * 690 + 650, 1535), t, s,
            fill=WHITE, title_size=24, subtitle_size=18)

    # inter-layer arrows
    arrow(d, (1285, 250), (1285, 300), color=SLATE, width=6)
    arrow(d, (1285, 900), (1285, 940), color=TEAL, width=5, dashed=True)
    arrow(d, (1285, 1080), (1285, 1130), color=SLATE, width=5)
    arrow(d, (1285, 1370), (1285, 1420), color=SLATE, width=5)

    legend(d, 1625)
    path = OUT / "fig1_agent_architecture.png"
    img.save(path, dpi=(300, 300))
    return path


def fig2() -> Path:
    W, H = 2300, 1580
    img = Image.new("RGB", (W, H), "#fbfcfe")
    d = ImageDraw.Draw(img)
    panel_label(d, 60, 45, "B  端到端运行流程")
    d.text((60, 100), "目标 → 程序理解 → 假设 → 实验 → 观测 → 独立验证 → 报告；失败保留真实状态并进入负记忆",
           font=font(24), fill=MUTED)

    x1, x2 = 390, 1350
    stages = [
        ("任务接入", "Web GUI / API / CLI；Task 与预算", SLATE_LIGHT, SLATE),
        ("目标准入", "preflight：镜像 / 源码 / 服务 / 授权", SLATE_LIGHT, SLATE),
        ("程序理解", "TargetIngestor → ProgramIndex → 调用图 / 入口", BLUE_LIGHT, BLUE),
        ("假设图", "≤8 条可证伪假设；证据缺口 / 成本", BLUE_LIGHT, BLUE),
        ("实验规划", "静态 / 差分 / Fuzz / Replay 选择", TEAL_LIGHT, TEAL),
        ("执行与观测", "Harness → build → smoke → fuzz → container", TEAL_LIGHT, TEAL),
        ("候选生成", "VulnerabilityCandidate（CANDIDATE）", AMBER_LIGHT, AMBER),
        ("独立验证", "同输入 vuln vs fix；VerificationAgent", RED_LIGHT, RED),
        ("评审与证据", "Reviewer：完整性 / 根因 / 身份", SLATE_LIGHT, SLATE),
        ("报告与台账", "Report：HTML / PDF / MD / Case Pack", WHITE, SLATE),
    ]
    top, h, gap = 150, 88, 30
    centers = []
    for i, (title, sub, fill, outline) in enumerate(stages):
        y = top + i * (h + gap)
        box(d, (x1, y, x2, y + h), title, sub, fill=fill, outline=outline,
            title_size=32, subtitle_size=21)
        centers.append((x1 + x2) // 2)
        if i:
            prev_bottom = top + (i - 1) * (h + gap) + h
            arrow(d, (centers[-1], prev_bottom), (centers[-1], y), color=SLATE, width=5)

    gates = [
        (312, "准入通过？", "否→blocked", 420, 96),
        (902, "目标帧 &\n可复现？", "否→负记忆", 470, 96),
        (1020, "vuln/fix\n通过？", "否→rejected", 470, 96),
        (1138, "证据完整？", "否→补证据", 470, 96),
    ]
    for cy, label, no_text, gw, gh in gates:
        diamond(d, (1570, cy), gw, gh, label, fill=AMBER_LIGHT)
        arrow(d, (x2, cy), (1430, cy), color=AMBER, width=4, dashed=True)
        d.text((1855, cy), "是", font=font(22, True), fill=TEAL, anchor="lm")
        d.text((1570, cy + gh // 2 + 14), no_text, font=font(18), fill=RED, anchor="mm")

    # evidence rail: read-only projection, no arrow spaghetti
    rail_x1, rail_x2 = 1930, 2220
    d.rounded_rectangle((rail_x1, 150, rail_x2, 1350), radius=18, fill="#f8fafc", outline="#cbd5e1", width=2)
    d.text((rail_x1 + 24, 180), "状态与证据", font=font(26, True), fill=TEAL, anchor="lm")
    d.text((rail_x1 + 24, 215), "每个阶段追加写 / 只读投影", font=font(18), fill=MUTED, anchor="lm")
    for i, (t, s) in enumerate([
        ("TaskState", "阶段 / 预算 / 终止"),
        ("AnalysisContext", "ProgramMap / 假设"),
        ("Evidence Store", "日志 / 栈 / 哈希"),
        ("EventBus", "运行事件"),
        ("Case Pack", "JSON / 报告 / 轨迹"),
    ]):
        box(d, (rail_x1 + 20, 250 + i * 210, rail_x2 - 20, 390 + i * 210), t, s,
            fill=WHITE, title_size=23, subtitle_size=17)
    d.text((rail_x1 + 24, 1305), "Reviewer / Report / UI 只读消费", font=font(18), fill=MUTED, anchor="lm")

    # bottom adaptation strip
    d.rounded_rectangle((60, 1390, 1730, 1460), radius=12, fill="#f8fafc", outline="#cbd5e1", width=2)
    d.text((90, 1425), "适配层", font=font(24, True), fill=TEAL, anchor="lm")
    d.text((220, 1425), "VulnGym 静态定位 · CyberGym ARVO harness · ExploitGym exp.none / flag",
           font=font(22), fill=MUTED, anchor="lm")

    d.text((60, 1510), "确认权限：只有 VerificationAgent 能写 CONFIRMED；Reviewer / Report / UI 只读消费。",
           font=font(24, True), fill=RED, anchor="lm")
    legend(d, 1550)
    path = OUT / "fig2_end_to_end_workflow.png"
    img.save(path, dpi=(300, 300))
    return path


if __name__ == "__main__":
    print(fig1())
    print(fig2())
