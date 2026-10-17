import io
import re
import sys
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
ROOT = Path(__file__).resolve().parents[2]
f = next((ROOT / "artifacts/vulngym/repos").glob("onnx__onnx*/**/external_data_helper.py"))
text = f.read_text(encoding="utf-8").splitlines()
sink = re.compile(
    r"open\s*\(|os\.path\.join|os\.remove|os\.rename|shutil\.|extract(all)?\s*\(|"
    r"tarfile\.|zipfile\.|symlink|save_external|external_data"
)
src = re.compile(r"^\s*def\s+|^\s*async\s+def\s+", re.M)
sl = [i + 1 for i, l in enumerate(text) if sink.search(l)]
dl = [i + 1 for i, l in enumerate(text) if src.search(l)]
print("n sink lines =", len(sl))
print("sink lines =", sl)
print("def lines =", dl)
print("total lines =", len(text))
