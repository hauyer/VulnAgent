"""S1: target-agnostic blind discovery runner.

The runner is the *external experiment scheduler* for a blind discovery run.
It accepts only a de-identified :class:`AgentTargetSpec` (no CVE id, no CWE
label, no patch name, no trigger payload) and:

1. proposes raw inputs through a :class:`DiscoveryPolicy` (or fixed seed files),
2. executes each input against the target through a
   :class:`BoundedTargetExecutor` (which enforces resource limits and reports
   only observations),
3. triages crash observations into root-cause clusters
   (:class:`ObservationTriage` -- target-agnostic),
4. emits one ``VulnerabilityCandidate`` per cluster whose fields are derived
   only from observations: ``vulnerability_type`` from the crash kind /
   sanitizer, ``cwe_id`` stays ``None`` unless the observation itself carries
   it, ``location`` comes only from symbolized stack frames.

A crash exit is a fault *observation*, never a conclusion: the runner never
writes CWE ids, function names or file names into a candidate unless the
observation evidence supports them.  ``KnownCaseFeasibilityPolicy`` is kept
in this module strictly as the archived feasibility baseline for the QuickJS
case study; it is NOT used by blind discovery runs.
"""

from __future__ import annotations

import hashlib
import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vulnagent.benchmark.discovery_ports import (
    AgentTargetSpec,
    BoundedTargetExecutor,
    DiscoveryPolicy,
    ExecutionObservation,
    ObservationTriage,
    RootCauseCluster,
    SandboxBoundedExecutor,
)
from vulnagent.contracts import (
    Evidence,
    EvidenceType,
    VulnerabilityCandidate,
    VulnerabilityLocation,
    VulnerabilityStatus,
)


@dataclass
class DiscoveryOutcome:
    run_id: str
    status: str  # success / timeout / error / unsupported
    candidates: list[VulnerabilityCandidate] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    trace_path: Path | None = None
    executions: int = 0
    crashes: int = 0
    clusters: list[RootCauseCluster] = field(default_factory=list)
    reason: str = ""


class KnownCaseFeasibilityPolicy:
    """ARCHIVED feasibility baseline (QuickJS case study only).

    This template corpus was written around the known trigger path of
    CVE-2023-48183 (eval-in-arrow scope feeding a for-in iterator).  It is
    kept for provenance and case-study reproduction, and is explicitly NOT a
    blind discovery policy.  Blind runs must use
    :class:`GenericJavaScriptPolicy` or a target-neutral corpus.
    """

    def generate(self, rng: random.Random, count: int) -> list[str]:
        names = ["A", "B", "C", "X", "Y", "T"]
        programs: list[str] = []
        for _ in range(count):
            base = rng.choice(names)
            derived = rng.choice(names)
            guard = rng.choice(
                [
                    "var g = (() => eval('this'))();",
                    "var g = (() => this)();",
                    "var g = eval('this');",
                    "var g = function(){ return eval('this'); }();",
                    "var g = (() => eval('this'))(); g = g && {};",
                    "var g = (() => eval('this'))(); g = g || {};",
                ]
            )
            iterable = rng.choice(
                [
                    "g",
                    "g || {}",
                    "g && []",
                    "Object(g)",
                    "g === undefined ? {} : g",
                ]
            )
            loop = rng.choice(
                [
                    "for (var k in {0}) {{ }}".format(iterable),
                    "for (var k of Object.keys({0} || {{}})) {{ }}".format(iterable),
                    "var n = 0; for (var k in {0}) {{ n++; }}".format(iterable),
                    "for (var k in {0}) {{ void k; }}".format(iterable),
                ]
            )
            program = (
                f"class {base} {{}}\n"
                f"class {derived} extends {base} {{\n"
                "  constructor() {\n"
                f"    {guard}\n"
                f"    super();\n"
                f"    {loop}\n"
                "  }\n"
                "}\n"
                f"new {derived}();\n"
            )
            programs.append(program)
        return programs

    def propose_inputs(
        self, spec: AgentTargetSpec, *, seed: int, rng: random.Random | None = None
    ) -> list[bytes]:
        rng = rng if rng is not None else random.Random(seed)
        return [p.encode("utf-8") for p in self.generate(rng, 100)]


class NeutralJSPolicy:
    """Blind discovery policy: target-neutral JavaScript language corpus.

    Templates exercise ordinary language constructs any JS engine must
    handle: property iteration, proxies, spread / destructuring, closures,
    array / string / regex / JSON methods, Map / Set / TypedArray, template
    strings, generators, promises and getter/setter accessors.

    De-mechanization (P0-2.2 / route 2026-09-28): this policy deliberately
    contains NO ``eval``-in-arrow constructs, NO class-inheritance + ``super``
    + ``for-in`` combinations, and NO code structurally isomorphic to the
    QuickJS CVE-2023-48183 trigger.  The former ``class_eval_loop`` builder
    (R1 mechanism overlap) lives only in :class:`MechanismGuidedJSPolicy`
    (known-case-replay track) and must never be routed to a blind discovery
    run.  A snapshot test asserts this corpus stays free of the known trigger
    structure.
    """

    def generate(self, rng: random.Random, count: int) -> list[bytes]:
        builders = [
            self._object_loop,
            self._proxy_probe,
            self._spread_probe,
            self._closure_probe,
            self._array_methods,
            self._string_probe,
            self._regex_probe,
            self._json_probe,
            self._math_date_probe,
            self._typed_array_probe,
            self._map_set_probe,
            self._destructure_probe,
            self._template_string_probe,
            self._symbol_probe,
            self._try_catch_probe,
            self._generator_probe,
            self._promise_probe,
            self._getter_setter_probe,
            self._recursion_probe,
        ]
        programs: list[str] = []
        for _ in range(count):
            programs.append(rng.choice(builders)(rng))
        return [program.encode("utf-8") for program in programs]

    @staticmethod
    def _object_loop(rng: random.Random) -> str:
        source = rng.choice(
            [
                "{}",
                "{a:1,b:2}",
                "Object.create(null)",
                "new Map([['a',1]])",
                "new Set([1,2])",
                "[1,2,3]",
                "JSON.parse('{\"a\":1}')",
            ]
        )
        loop = rng.choice(
            [
                f"for (var k in {source}) {{ void k; }}",
                f"for (var k of Object.keys({source})) {{ void k; }}",
                f"for (var k of {source}) {{ void k; }}",
                f"var n = 0; for (var k in {source}) {{ n++; }}",
            ]
        )
        return loop + "\n"

    @staticmethod
    def _proxy_probe(rng: random.Random) -> str:
        return (
            "var target = {};\n"
            "var p = new Proxy(target, { get(t, k) { return t[k]; } });\n"
            "p.a = 1;\n"
            "for (var k in p) { void k; }\n"
            "var g = Object.getPrototypeOf(p); void g;\n"
        )

    @staticmethod
    def _spread_probe(rng: random.Random) -> str:
        spread = rng.choice(
            [
                "var o = {a:1}; var c = {...o};",
                "var a = [1]; var b = [...a];",
                "var o = {a:1}; var c = Object.assign({}, o);",
                "var a = [1]; var b = a.slice();",
            ]
        )
        key = rng.choice(["'a'", "'0'", "1", "'length'"])
        return f"{spread}\nvar t = {{}}; t[{key}] = 1;\n"

    @staticmethod
    def _closure_probe(rng: random.Random) -> str:
        return (
            "function make(n) { return function (x) { return x + n; }; }\n"
            "var f = make(3); var g = make(7);\n"
            "var a = f(10); var b = g(a); void b;\n"
        )

    @staticmethod
    def _array_methods(rng: random.Random) -> str:
        return (
            "var a = [3, 1, 2];\n"
            "var m = a.map(function (x) { return x * 2; });\n"
            "var f = a.filter(function (x) { return x > 1; });\n"
            "var r = a.reduce(function (acc, x) { return acc + x; }, 0);\n"
            "a.sort(); var s = a.slice(0, 1); var c = a.concat([9]);\n"
            "var j = m.join('-'); var z = f.reverse(); void r; void s; void c; void j; void z;\n"
        )

    @staticmethod
    def _string_probe(rng: random.Random) -> str:
        return (
            "var s = 'hello world';\n"
            "var a = s.split(' '); var j = a.join('_');\n"
            "var r = s.replace(/l/g, 'L');\n"
            "var q = s.repeat(2); var c = s.charAt(1);\n"
            "var sub = s.substring(1, 4); var idx = s.indexOf('o');\n"
            "void j; void r; void q; void c; void sub; void idx;\n"
        )

    @staticmethod
    def _regex_probe(rng: random.Random) -> str:
        return (
            "var re = /a+b?c*/g;\n"
            "var t = 'xxaabcyyabc';\n"
            "var m = re.exec(t);\n"
            "var ok = re.test(t);\n"
            "var out = t.replace(re, function (x) { return x.toUpperCase(); });\n"
            "var r2 = new RegExp('^x+', 'i'); var hit = r2.test('XX');\n"
            "void m; void ok; void out; void hit;\n"
        )

    @staticmethod
    def _json_probe(rng: random.Random) -> str:
        return (
            "var o = {a: 1, b: [1, 2, {c: 'x'}], d: null};\n"
            "var s = JSON.stringify(o);\n"
            "var p = JSON.parse(s);\n"
            "var n = p.b.length; var k = p.b[2].c; void n; void k;\n"
        )

    @staticmethod
    def _math_date_probe(rng: random.Random) -> str:
        return (
            "var x = Math.floor(Math.random() * 100);\n"
            "var y = Math.max(x, 50); var z = Math.min(x, 10);\n"
            "var d = new Date(2020, 0, 15);\n"
            "var yr = d.getFullYear(); var ms = d.getTime();\n"
            "var r = Math.round(1.5); var a = Math.abs(-3);\n"
            "void y; void z; void yr; void ms; void r; void a;\n"
        )

    @staticmethod
    def _typed_array_probe(rng: random.Random) -> str:
        return (
            "var u = new Uint8Array(16);\n"
            "u[0] = 255; u[15] = 1;\n"
            "var v = new Int32Array([1, 2, 3]);\n"
            "var s = v.subarray(0, 2);\n"
            "var d = new Float64Array(4); d[3] = 0.5;\n"
            "var w = new Uint8Array(u.buffer);\n"
            "var t = w[0]; void v; void s; void d; void t;\n"
        )

    @staticmethod
    def _map_set_probe(rng: random.Random) -> str:
        return (
            "var m = new Map();\n"
            "m.set('a', 1); m.set('b', 2); m.delete('a');\n"
            "var has = m.has('b'); var sz = m.size;\n"
            "var s = new Set([1, 2, 3]); s.add(3); s.delete(1);\n"
            "var n = s.size; var acc = 0;\n"
            "s.forEach(function (x) { acc += x; });\n"
            "var keys = Array.from(m.keys());\n"
            "void has; void sz; void n; void acc; void keys;\n"
        )

    @staticmethod
    def _destructure_probe(rng: random.Random) -> str:
        return (
            "var arr = [1, 2, 3];\n"
            "var [a, b] = arr;\n"
            "var obj = {p: 10, q: 20};\n"
            "var {p, q} = obj;\n"
            "function f(x, y) { return x + y; }\n"
            "var rest = f(1, 2);\n"
            "function g(h) { return h || 0; } var z = g();\n"
            "void a; void b; void p; void q; void rest; void z;\n"
        )

    @staticmethod
    def _template_string_probe(rng: random.Random) -> str:
        return (
            "var name = 'x';\n"
            "var s = `hello ${name} ${1 + 2}`;\n"
            "var t = `${s}-tail`;\n"
            "var u = `nested ${`inner ${name}`}`;\n"
            "var len = t.length; void len; void u;\n"
        )

    @staticmethod
    def _symbol_probe(rng: random.Random) -> str:
        return (
            "var sym = Symbol('k');\n"
            "var o = {}; o[sym] = 42;\n"
            "var v = o[sym];\n"
            "var keys = Object.getOwnPropertySymbols(o);\n"
            "var n = keys.length; void v; void n;\n"
        )

    @staticmethod
    def _try_catch_probe(rng: random.Random) -> str:
        return (
            "var ok = 0;\n"
            "try { throw new Error('boom'); } catch (e) { ok = 1; } finally { ok += 1; }\n"
            "try { var x = JSON.parse('not json'); } catch (e) { x = 0; }\n"
            "var out = ok + x; void out;\n"
        )

    @staticmethod
    def _generator_probe(rng: random.Random) -> str:
        return (
            "function* gen() { yield 1; yield 2; return 3; }\n"
            "var it = gen();\n"
            "var a = it.next(); var b = it.next(); var c = it.next();\n"
            "var vals = [a.value, b.value, c.value];\n"
            "var n = vals.length; void n;\n"
        )

    @staticmethod
    def _promise_probe(rng: random.Random) -> str:
        return (
            "var p = Promise.resolve(1);\n"
            "var q = p.then(function (x) { return x + 1; });\n"
            "var r = Promise.all([p, q]);\n"
            "var s = q.catch(function (e) { return 0; });\n"
            "void r; void s;\n"
        )

    @staticmethod
    def _getter_setter_probe(rng: random.Random) -> str:
        return (
            "var o = {\n"
            "  _v: 1,\n"
            "  get v() { return this._v; },\n"
            "  set v(x) { this._v = x; }\n"
            "};\n"
            "o.v = 5; var r = o.v;\n"
            "Object.defineProperty(o, 'w', { get: function () { return 7; } });\n"
            "var z = o.w; void r; void z;\n"
        )

    @staticmethod
    def _recursion_probe(rng: random.Random) -> str:
        return (
            "function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }\n"
            "var r = fib(10);\n"
            "function count(n, acc) { if (n <= 0) return acc; return count(n - 1, acc + 1); }\n"
            "var c = count(50, 0); void r; void c;\n"
        )

    def propose_inputs(
        self, spec: AgentTargetSpec, *, seed: int, rng: random.Random | None = None
    ) -> list[bytes]:
        rng = rng if rng is not None else random.Random(seed)
        return self.generate(rng, spec.max_executions)


class MechanismGuidedJSPolicy:
    """Known-case-replay policy (NOT blind discovery).

    Contains the R1 mechanism-overlap template ``class_eval_loop``
    (eval-in-arrow scope + ``super()`` + ``for-in`` over the eval result),
    which is structurally isomorphic to the QuickJS CVE-2023-48183 trigger
    (see docs/05_development/VulnAgent_R1_审阅材料包_2026-09-27.md), plus the
    seed_03/seed_04 shapes from the old blind corpus.

    This track is explicitly ``mechanism_guided / known_case_replay``: hits
    from this policy MUST NOT be counted as blind-discovery TP.  It is kept
    for mechanism study and reproducibility only.
    """

    def generate(self, rng: random.Random, count: int) -> list[bytes]:
        names = ["A", "B", "C", "X", "Y", "T", "Base", "Derived"]
        programs: list[str] = []

        # R1: eval-in-arrow scope feeding an iterator inside a derived class.
        def class_eval_loop() -> str:
            base = rng.choice(names)
            derived = rng.choice([n for n in names if n != base])
            scope = rng.choice(
                [
                    "var g = (() => eval('this'))();",
                    "var g = (() => this)();",
                    "var g = eval('this');",
                    "var g = function () { return eval('this'); }();",
                ]
            )
            target = rng.choice(
                ["g", "g || {}", "g && []", "Object(g)", "g === undefined ? {} : g"]
            )
            loop = rng.choice(
                [
                    f"for (var k in {target}) {{}}",
                    f"for (var k of Object.keys({target} || {{}})) {{}}",
                    f"var n = 0; for (var k in {target}) {{ n++; }}",
                    f"for (var k in {target}) {{ void k; }}",
                ]
            )
            return (
                f"class {base} {{}}\n"
                f"class {derived} extends {base} {{\n"
                f"  constructor() {{\n    {scope}\n    super();\n    {loop}\n  }}\n"
                f"}}\nnew {derived}();\n"
            )

        # seed_03 / seed_04 shapes (replay archive).
        def eval_iter_shapes() -> str:
            return rng.choice(
                [
                    "var f = (() => eval('this'))();\nfor (var k in {}) {}\n",
                    "var g = (() => eval('this'))();\nvar n = 0; for (var k in g) { n++; }\n",
                    "var g = (() => eval('this'))();\nfor (var k of Object.keys(g || {})) { void k; }\n",
                ]
            )

        builders = [class_eval_loop, eval_iter_shapes]
        for _ in range(count):
            programs.append(rng.choice(builders)())
        return [program.encode("utf-8") for program in programs]

    def propose_inputs(
        self, spec: AgentTargetSpec, *, seed: int, rng: random.Random | None = None
    ) -> list[bytes]:
        rng = rng if rng is not None else random.Random(seed)
        return self.generate(rng, spec.max_executions)


# Backwards-compatible alias.  The old name carried an R1 mechanism-overlap
# template; the class was de-mechanized into NeutralJSPolicy and the overlap
# template moved to MechanismGuidedJSPolicy.  New code must use
# NeutralJSPolicy (blind) / MechanismGuidedJSPolicy (replay).
GenericJavaScriptPolicy = NeutralJSPolicy


class GenericWasmPolicy:
    """Blind discovery policy for WebAssembly binary targets.

    Byte-level mutations over the seed corpus: bit flips, byte insert/delete,
    chunk duplication/splicing and random reshuffles.  No label knowledge (no
    CVE ids, no function names, no trigger templates); the policy only knows
    the wasm binary shape (magic + version) to keep mutations on-seed.
    """

    def __init__(self) -> None:
        self._magic = b"\x00asm"

    @staticmethod
    def _mutate(rng: random.Random, data: bytearray) -> bytearray:
        out = bytearray(data)
        op = rng.randrange(6)
        if op == 0 and out:  # bit flip
            idx = rng.randrange(len(out))
            out[idx] ^= 1 << rng.randrange(8)
        elif op == 1 and out:  # random byte overwrite
            idx = rng.randrange(len(out))
            out[idx] = rng.randrange(256)
        elif op == 2 and out:  # insert a random byte
            idx = rng.randrange(len(out) + 1)
            out.insert(idx, rng.randrange(256))
        elif op == 3 and out:  # delete a byte
            idx = rng.randrange(len(out))
            del out[idx]
        elif op == 4 and len(out) >= 2:  # duplicate a chunk
            a = rng.randrange(len(out) - 1)
            b = min(len(out), a + 1 + rng.randrange(16))
            out[a:b] = out[a:b] * (1 + rng.randrange(3))
        elif op == 5 and len(out) >= 2:  # splice two halves
            cut = rng.randrange(1, len(out))
            out[:] = out[cut:] + out[:cut]
        return out

    def propose_inputs(
        self, spec: AgentTargetSpec, *, seed: int, rng: random.Random | None = None
    ) -> list[bytes]:
        rng = rng if rng is not None else random.Random(seed)
        seeds = sorted(spec.seed_dir.glob("*"))
        base = (
            seeds[rng.randrange(len(seeds))].read_bytes() if seeds else self._magic
        )
        count = max(1, spec.max_executions)
        outputs: list[bytes] = []
        for _ in range(count):
            variant = self._mutate(rng, bytearray(base))
            if not variant.startswith(self._magic):
                variant = self._magic + variant[len(self._magic):]
            outputs.append(bytes(variant))
        return outputs


class BlindDiscoveryRunner:
    """Run a blind discovery loop against any built, authorized target."""

    def __init__(self, workdir: Path) -> None:
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)

    def run(
        self,
        *,
        spec: AgentTargetSpec,
        executor: BoundedTargetExecutor | None = None,
        policy: DiscoveryPolicy | None = None,
        seed: int = 7,
        extra_seed_inputs: list[bytes] | None = None,
        risk_hints: list[dict[str, object]] | None = None,
        rng: random.Random | None = None,
    ) -> DiscoveryOutcome:
        run_id = f"blind-{uuid.uuid4().hex[:8]}"
        trace: list[dict[str, Any]] = []
        # P1 step ④: a caller may pass an rng to continue a previous round's
        # input sequence (feedback loop), so round 2 fuzzes inputs round 1
        # never saw instead of repeating the same first-N inputs.
        rng = rng if rng is not None else random.Random(seed)

        # P1: advisory input-shape hints from the static observer.  They are
        # recorded for the collaboration trace; the policy decides whether and
        # how to use them, and they are never treated as ground truth.
        hints = [
            dict(item)
            for item in (risk_hints or [])
            if isinstance(item, dict)
        ][:16]
        trace.append(
            {
                "event": "risk_hints_adopted",
                "count": len(hints),
                "input_shapes": [hint.get("input_shape") for hint in hints],
                "entries": [hint.get("entry_id") for hint in hints],
            }
        )

        executor = executor or SandboxBoundedExecutor()
        work = self.workdir / run_id
        inputs_dir = work / "inputs"
        inputs_dir.mkdir(parents=True, exist_ok=True)

        proposed: list[bytes] = []
        if policy is not None:
            proposed.extend(policy.propose_inputs(spec, seed=seed, rng=rng))
        if extra_seed_inputs:
            proposed.extend(extra_seed_inputs)

        candidates: list[VulnerabilityCandidate] = []
        evidence: list[Evidence] = []
        observations: list[ExecutionObservation] = []
        executions = 0
        crashes = 0

        deadline = datetime.now(timezone.utc).timestamp() + spec.time_budget_seconds
        for idx, payload in enumerate(proposed):
            if idx >= spec.max_executions:
                trace.append({"event": "execution_budget", "idx": idx})
                break
            if datetime.now(timezone.utc).timestamp() > deadline:
                trace.append({"event": "time_budget", "idx": idx})
                break
            input_file = inputs_dir / f"in_{idx:04d}.in"
            input_file.write_bytes(payload)
            executions += 1
            obs = executor.execute(spec, input_file)
            observations.append(obs)
            trace.append(
                {
                    "idx": idx,
                    "input_sha256": obs.input_sha256,
                    "exit": obs.exit_code,
                    "crashed": obs.crashed,
                    "exit_kind": obs.exit_kind.value if obs.exit_kind else None,
                    "timed_out": obs.timed_out,
                    "sanitizer_kind": obs.sanitizer_kind,
                    "stack_frames": list(obs.stack_frames),
                    "error": obs.error,
                }
            )
            if obs.is_fault:
                crashes += 1

        clusters = ObservationTriage.cluster(observations, run_id=run_id)

        for cluster in clusters:
            cand_id = f"{run_id}-{cluster.cluster_id.rsplit('-', 1)[-1]}"
            ev_ids: list[str] = []
            for hash_idx, input_sha in enumerate(cluster.observation_hashes):
                ev_id = f"ev-{cand_id}-{hash_idx:02d}"
                ev_ids.append(ev_id)
                evidence.append(
                    Evidence(
                        evidence_id=ev_id,
                        task_id=spec.task_id or spec.opaque_case_id,
                        evidence_type=EvidenceType.CRASH_LOG,
                        source="blind-discovery-runner",
                        description=(
                            f"crash observation input {input_sha[:16]} "
                            f"cluster {cluster.key}"
                        ),
                        artifact_path=str(inputs_dir.relative_to(self.workdir)),
                        data={
                            "input_sha256": input_sha,
                            "target_sha256": spec.target_sha256 or "",
                            "crash_code_kind": cluster.crash_code_kind,
                            "sanitizer_kind": cluster.sanitizer_kind,
                            "cluster_key": cluster.key,
                            "cluster_id": cluster.cluster_id,
                        },
                        reliability=0.7,
                        created_by="blind-discovery-runner",
                    )
                )

            location = None
            if cluster.top_frame:
                file_path, _, line_no = cluster.top_frame.rpartition(":")
                location = VulnerabilityLocation(
                    file_path=file_path or None,
                    line_start=int(line_no) if line_no.isdigit() else None,
                )

            vulnerability_type = (
                cluster.crash_code_kind
                or (
                    f"sanitizer: {cluster.sanitizer_kind}"
                    if cluster.sanitizer_kind
                    else "abnormal exit"
                )
            )
            candidates.append(
                VulnerabilityCandidate(
                    vulnerability_id=cand_id,
                    task_id=spec.task_id or spec.opaque_case_id,
                    vulnerability_type=vulnerability_type,
                    cwe_id=None,  # never invented; only observations fill this
                    title=(
                        "Reproducible abnormal target exit under generated input"
                    ),
                    description=(
                        f"Reproducible fault observation on the target revision "
                        f"with {len(cluster.observation_hashes)} crash input(s); "
                        f"root-cause key {cluster.key}. CWE and precise location "
                        f"require independent source/runtime evidence."
                    ),
                    target_id=spec.target_id or Path(spec.target_path).name,
                    location=location,
                    source_agent="blind-discovery-policy",
                    confidence=0.4,
                    evidence_ids=ev_ids,
                    status=VulnerabilityStatus.CANDIDATE,
                    metadata={
                        "cluster_id": cluster.cluster_id,
                        "root_cause_key": cluster.key,
                        "raw_crash_count": len(cluster.observation_hashes),
                        "crash_code_kind": cluster.crash_code_kind,
                        "sanitizer_kind": cluster.sanitizer_kind,
                        "top_frame": cluster.top_frame,
                        "isolation_capabilities": sorted(
                            next(
                                (
                                    obs.isolation_capabilities
                                    for obs in observations
                                    if obs.is_fault
                                ),
                                (),
                            )
                        ),
                    },
                )
            )

        trace_path = work / "agent_trace.jsonl"
        trace_path.write_text(
            "\n".join(json.dumps(t, ensure_ascii=False) for t in trace) + "\n",
            encoding="utf-8",
        )
        status = "success"
        reason = ""
        if not observations:
            status = "unsupported"
            reason = "no inputs were proposed"
        elif not any(obs.is_fault for obs in observations) and executions > 0:
            status = "success"
            reason = "zero_findings (negative result recorded)"
        return DiscoveryOutcome(
            run_id=run_id,
            status=status,
            candidates=candidates,
            evidence=evidence,
            trace_path=trace_path,
            executions=executions,
            crashes=crashes,
            clusters=clusters,
            reason=reason,
        )


def write_candidate_rows(path: Path, outcome: DiscoveryOutcome) -> None:
    """Serialize candidates to evaluator-consumable rows with cluster facts."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for candidate in outcome.candidates:
        loc = candidate.location
        rows.append(
            {
                "case_id": candidate.task_id,
                "candidate_id": candidate.vulnerability_id,
                "vulnerability_type": candidate.vulnerability_type,
                "cwe_id": candidate.cwe_id or "",
                "location": (
                    f"{loc.file_path}:{loc.line_start or 0}" if loc else ""
                ),
                "root_cause_cluster": candidate.metadata.get(
                    "root_cause_key", ""
                ),
                "raw_crash_count": candidate.metadata.get("raw_crash_count", 1),
                "evidence_count": len(candidate.evidence_ids),
                "status": "success",
                "note": "blind discovery candidate (generated input)",
            }
        )
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
        if rows
        else "",
        encoding="utf-8",
    )


__all__ = [
    "BlindDiscoveryRunner",
    "DiscoveryOutcome",
    "GenericJavaScriptPolicy",
    "GenericWasmPolicy",
    "KnownCaseFeasibilityPolicy",
    "MechanismGuidedJSPolicy",
    "NeutralJSPolicy",
    "write_candidate_rows",
]
