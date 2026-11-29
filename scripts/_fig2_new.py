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
        (312, "准入通过？", "否 → blocked / 报告缺口", 420, 120),
        (902, "目标帧 &\n可复现？", "否 → negative memory", 470, 126),
        (1020, "vuln/fix\n通过？", "否 → rejected / uncertain", 470, 126),
        (1138, "证据完整？", "否 → 补证据 / 重放", 470, 126),
    ]
    for cy, label, no_text, gw, gh in gates:
        diamond(d, (1570, cy), gw, gh, label, fill=AMBER_LIGHT)
        arrow(d, (x2, cy), (1430, cy), color=AMBER, width=4, dashed=True)
        d.text((1855, cy), "是", font=font(22, True), fill=TEAL, anchor="lm")
        d.text((1570, cy + gh // 2 + 22), no_text, font=font(22), fill=RED, anchor="mm")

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
