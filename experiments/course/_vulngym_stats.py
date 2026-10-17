import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
m = json.loads((ROOT / "artifacts/vulngym/localize_manifest.json").read_text(encoding="utf-8"))
ok = sum(1 for pe in m["per_entry"] if not pe.get("model_error"))
err = sum(1 for pe in m["per_entry"] if pe.get("model_error"))
pick = sum(1 for pe in m["per_entry"]
           if (pe.get("model_picks") or {}).get("entry_point")
           or (pe.get("model_picks") or {}).get("critical_operation"))
for k in ("run_id", "model", "llm_endpoint", "autonomy",
          "ground_truth_used_in_localization", "n_entries", "n_findings"):
    print(f"{k} = {m[k]}")
print(f"model_calls_ok = {ok}")
print(f"model_calls_error = {err}")
print(f"entries_nonempty_model_picks = {pick}")
