import io
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.benchmark.course_vulngym_localize import (
    classify_category, find_source_root, scan_tree, title_file_hints,
)

REPOS = ROOT / "artifacts" / "vulngym" / "repos"

checks = [
    ("onnx__onnx", "文件操作安全/TOCTOU / 符号链接跟随 / 路径穿越", "save_external_data TOCTOU - external_data_helper.py"),
    ("PrefectHQ__fastmcp@c861862aed", "SSRF/路径穿越辅助 SSRF", "OpenAPIProvider 路径参数未编码 - director.py"),
    ("PrefectHQ__fastmcp@c861862aed", "业务逻辑/BL-ORIGIN-INTEGRITY", "JWT audience - oauth_proxy.py"),
]

for slug, cat, title in checks:
    snap = next(REPOS.glob(slug + "*"), None)
    if snap is None:
        print(f"NO SNAP for {slug}"); continue
    src = find_source_root(snap)
    kn = classify_category(cat)
    hints = title_file_hints(title)
    ranked = scan_tree(src, kn, hints)
    print(f"\n=== {title[:50]} | hints={hints}")
    for h in ranked[:6]:
        print(f"  score={h.score:>4} sink={h.sink_lines[:8]} src={h.source_lines[:5]} {h.relpath}")
