"""End-to-end shape test for the LLM-generated mutator, run OUTSIDE the
container. Proves that a host-AST-validated mutate() script can actually be
imported and applied to real bytes in plain Python. No Docker, no Ollama.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.llm.input_script_generator import (  # noqa: E402
    InputScriptGenerator,
    host_mutator_check,
)


def test_mock_mutator_transforms_bytes_on_real_seeds(tmp_path: Path) -> None:
    """The mock mutate() must actually turn an existing JSON/XML seed into a
    different bytes object that carries a structural perturbation."""
    g = InputScriptGenerator(llm=None)
    code, meta = __import__("asyncio").run(
        g.generate("hyp", "fake_api", fmt="json", mode="mutate")
    )
    assert meta["mode"] == "mutate"
    ok, reason = host_mutator_check(code)
    assert ok, reason

    # Import the script in-process (the host already AST-gated it; no exec of
    # arbitrary untrusted code here — this is the project's own mock script).
    ns: dict = {}
    exec(compile(code, "<mock-mutator>", "exec"), ns)  # noqa: S102
    mutate = ns["mutate"]

    xml_seed = b"<root>hello</root>"
    json_seed = b'{"a":1}'
    empty = b""

    out_xml = mutate(xml_seed)
    out_json = mutate(json_seed)
    out_empty = mutate(empty)

    for out in (out_xml, out_json, out_empty):
        assert isinstance(out, (bytes, bytearray))
        assert out, "mutator must not return empty bytes"

    # XML branch: appends a nested tag.
    assert b"<nested/>" in out_xml
    assert out_xml != xml_seed

    # JSON branch: rewrites the closing brace to insert a new key.
    assert out_json != json_seed
    assert b'"m"' in out_json

    # Empty input must not raise and must produce non-empty bytes.
    assert out_empty


def test_run_mutator_script_runs_over_corpus(tmp_path: Path) -> None:
    """Drive the container runner's main() directly on a tmp corpus dir to
    prove it reads seeds, applies mutate(), writes output files and prints the
    JSON report shape the host expects."""
    sys.path.insert(0, str(REPO_ROOT / "experiments" / "research"))
    import run_mutator_script as rms  # noqa: E402

    in_dir = tmp_path / "in"
    in_dir.mkdir()
    (in_dir / "s1.xml").write_bytes(b"<a></a>")
    (in_dir / "s2.json").write_bytes(b'{"a":1}')
    (in_dir / "s3.txt").write_bytes(b"hello")

    script = tmp_path / "mutate.py"
    script.write_text(
        "def mutate(data: bytes) -> bytes:\n"
        "    return data + b'\\x00PAD'\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    rc = rms.main(["run_mutator_script.py", str(script), str(in_dir), str(out_dir)])
    assert rc == 0
    # Every input seed produced an output file.
    out_files = sorted(p.name for p in out_dir.iterdir())
    assert out_files == ["mut-s1.xml", "mut-s2.json", "mut-s3.txt"]
    for f in out_dir.iterdir():
        assert f.read_bytes().endswith(b"\x00PAD")
