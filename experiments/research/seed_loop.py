"""AIxCC/ELFuzz seed-script loop (host orchestrator version).

The host only talks to local Ollama and drives docker; all clang-18 builds,
libFuzzer runs, and execution of the LLM-written generator happen inside the
offline research-base:m1 container (--network none).

Flow:
  host:   T2 local 7b writes generate() -> list[bytes]        (writes _gen.py)
  host:   docker run  run_holdout_track.py baseline           (records ft)
  host:   docker run  python3 _wrapper.py  (exec _gen.py in container)
  host:   docker run  run_holdout_track.py arm --extra-seeds  (records ft)
  host:   read both manifest.json fuzz.ft -> print verdict.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE  # noqa: E402

IMAGE = DEFAULT_RESEARCH_IMAGE

ALLOWED_IMPORTS = {"string", "random", "struct", "math", "json", "itertools"}
FORBIDDEN_CALLS = {"open", "exec", "eval", "__import__", "input", "compile", "exit", "quit"}

WRAPPER = '''import os
ns = {{}}
exec(open("/repo/{gen_path}").read(), ns)
gen = ns.get("generate", lambda: [])()
out = "/repo/{out_dir}"
os.makedirs(out, exist_ok=True)
n = 0
for i, b in enumerate(gen):
    if isinstance(b, (bytes, bytearray)):
        with open(os.path.join(out, "seed_{{:04d}}".format(i)), "wb") as f:
            f.write(bytes(b))
        n += 1
print("WROTE={{}}".format(n))
'''

PROMPT = (
    "Write a SHORT Python script (under 60 lines) defining generate() that "
    "returns a Python list of 15 diverse, valid JSON inputs, each element "
    "bytes. Include: nested objects/arrays, depth ~8, a long string, unicode "
    "escapes, negative/float/large numbers, escaped quotes, empty array, "
    "duplicate keys. Use only string/random. NO nested helper functions, "
    "NO file IO, NO imports beyond string/random. Output ONLY the code."
)


def validate_script(src: str) -> tuple[bool, str]:
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return False, f"syntax error: {exc}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in ALLOWED_IMPORTS:
                    return False, f"disallowed import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod not in ALLOWED_IMPORTS:
                return False, f"disallowed from-import: {node.module}"
        elif isinstance(node, ast.Call):
            func = node.func
            name = getattr(func, "id", None) or getattr(func, "attr", None)
            if name in FORBIDDEN_CALLS:
                return False, f"disallowed call: {name}"
    if "def generate" not in src:
        return False, "generate() not defined"
    return True, "ok"


async def ask_script() -> str:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    from vulnagent.llm.router import LLMRouter, ModelTier
    from vulnagent.settings import Settings

    settings = Settings()
    router = LLMRouter.from_settings(settings)
    router.configure_tiers(
        reasoner=settings.reasoner_provider,
        default=settings.llm_provider,
        local=settings.local_model_provider,
    )
    llm = router.get_tier(ModelTier.T2)
    out = await llm.generate(
        PROMPT,
        system_prompt="You write minimal, safe Python input generators for fuzzing.",
        max_tokens=4096,
        temperature=0.7,
    )
    t = out.strip()
    if t.startswith("```"):
        parts = t.split("```")
        t = parts[1] if len(parts) > 1 else t.strip("`")
        if t.startswith("python"):
            t = t[6:]
    return t.strip()


def docker_py(args: list[str]) -> subprocess.CompletedProcess:
    cmd = [
        "docker", "run", "--rm", "--network", "none",
        "-v", f"{REPO_ROOT}:/repo", "-w", "/repo",
        "--entrypoint", "python3", IMAGE, *args,
    ]
    print("[docker]", " ".join(args))
    return subprocess.run(cmd, capture_output=True, text=True, timeout=600)


def read_ft(workdir_rel: str, target: str) -> int | None:
    mf = REPO_ROOT / workdir_rel / target / "manifest.json"
    if not mf.is_file():
        return None
    data = json.loads(mf.read_text(encoding="utf-8"))
    return data.get("fuzz", {}).get("ft")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--round", default="p0")
    args = ap.parse_args()

    llm_seed_dir = REPO_ROOT / "artifacts" / "holdout" / "llm_seeds" / args.target
    llm_seed_dir.mkdir(parents=True, exist_ok=True)
    for old in llm_seed_dir.glob("seed_*"):
        old.unlink()

    # host: ask local 7b for a generator script
    gen_src = asyncio.run(ask_script())
    gen_path = REPO_ROOT / "artifacts" / "holdout" / "llm_seeds" / "_gen.py"
    gen_path.write_text(gen_src, encoding="utf-8")
    ok, why = validate_script(gen_src)
    print(f"[script] validation: {why}\n{gen_src[:600]}")

    wd_base = f"artifacts/holdout/work/{args.target}-{args.round}"

    # baseline fuzz in container
    r_base = docker_py([
        "experiments/research/run_holdout_track.py",
        "--target", args.target,
        "--workdir", f"{wd_base}-baseline",
        "--seconds", str(args.seconds),
    ])
    print("[baseline rc]", r_base.returncode, (r_base.stderr or "")[-300:])
    ft_base = read_ft(f"{wd_base}-baseline", args.target)

    ft_arm = None
    n_seeds = 0
    if ok:
        wrapper = WRAPPER.format(
            gen_path="artifacts/holdout/llm_seeds/_gen.py",
            out_dir=f"artifacts/holdout/llm_seeds/{args.target}",
        )
        wrapper_path = REPO_ROOT / "artifacts" / "holdout" / "llm_seeds" / "_wrapper.py"
        wrapper_path.write_text(wrapper, encoding="utf-8")
        r_gen = docker_py(["/repo/artifacts/holdout/llm_seeds/_wrapper.py"])
        print("[generate rc]", r_gen.returncode, (r_gen.stdout or "")[-200:])
        n_seeds = len(list(llm_seed_dir.glob("seed_*")))

        # arm fuzz in container with LLM seeds
        r_arm = docker_py([
            "experiments/research/run_holdout_track.py",
            "--target", args.target,
            "--workdir", f"{wd_base}-arm",
            "--seconds", str(args.seconds),
            "--extra-seeds", f"/repo/artifacts/holdout/llm_seeds/{args.target}",
        ])
        print("[arm rc]", r_arm.returncode, (r_arm.stderr or "")[-300:])
        ft_arm = read_ft(f"{wd_base}-arm", args.target)

    verdict = {
        "target": args.target,
        "seconds": args.seconds,
        "ft_baseline": ft_base,
        "ft_with_llm_seeds": ft_arm,
        "llm_seed_count": n_seeds,
        "script_valid": ok,
        "script_note": why,
        "delta_ft": (ft_arm - ft_base) if (ft_arm and ft_base) else None,
    }
    out = REPO_ROOT / "artifacts" / "holdout" / f"seedloop_{args.target}_{args.round}.json"
    out.write_text(json.dumps(verdict, ensure_ascii=False, indent=2), encoding="utf-8")
    print("=== SEED LOOP VERDICT ===")
    print(json.dumps(verdict, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
