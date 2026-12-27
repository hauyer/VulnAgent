"""Generic API create -> use -> destroy lifecycle inference.

``harness_lifecycle.py`` ships hand-written, target-family official lifecycles
(mined from mujs ``src/main.c``, oniguruma ``sample/simple.c``, ...). Those are
precise but cover only the families a developer annotated by hand. This module
infers the same shape *generically* from the public headers stage 1 already
ingested, so the degraded template harness can build a legal call sequence for
families nobody mined yet:

1. cluster public symbols by naming family (the token before the first
   underscore: ``onig_*``, ``js_*``, ``duk_*``, ``cgltf_*``, ...);
2. inside one family, separate state/context constructors
   (``*_new``/``*_create``/``*_open``/...), data-processing entries
   (parse/decode/eval/compile/search/...), and teardown
   (``*_free``/``*_destroy``/``*_close``/...);
3. when a family has all three, render a :class:`LifecyclePlan` whose C
   statements can be dropped straight into a libFuzzer harness:
   build the context -> feed the fuzz bytes to the parse entry -> release.

Out-parameter constructors (``int onig_new(OnigRegex**, ...)``) are handled by
declaring the storage variable and passing its address (``&reg``) -- the old
arity-guessed skeleton passed a bare NULL and crashed on the first seed.

When the evidence is incomplete (no constructor / no work entry / no teardown
in any family, or the shape cannot be trusted) the plan is
``status="unknown"``: the caller falls back to context-free calls. We never
fabricate a call sequence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from vulnagent.automation.target_ingest import EntryFunction

__all__ = ["LifecyclePlan", "infer_lifecycle"]

#: Work-entry name surface (matched underscore-insensitively). JS engines
#: ingest input through eval/compile/peval/dostring rather than *parse*, regex
#: engines through compile/search/match -- the name surface must cover both
#: families, not just file-format decoders.
_WORK_HINTS = (
    "parse", "decode", "load", "read", "unpack", "import", "eval",
    "compile", "match", "search", "exec", "tokenize", "pattern", "regex",
    "interpret", "dostring", "dofile", "dolib", "loadstring", "loadbuffer",
    "ploadstring", "ploadfile", "pload", "peval", "evalstring",
)

#: Tokens that mark a constructor (state/context factory). ``newstate`` splits
#: into [js, new, state]; ``create_heap`` into [duk, create, heap].
_CTOR_TOKENS = frozenset({
    "new", "create", "open", "alloc", "init", "begin", "setup",
})

#: Teardown tokens. ``free``/``destroy``/``close`` as the *last* token are the
#: primary destructors; middle tokens (``js_freestate``, ``duk_destroy_heap``)
#: are accepted as fallback.
_DTOR_END_TOKENS = frozenset({
    "free", "destroy", "close", "uninit", "release", "finish",
})
_DTOR_TOKENS = _DTOR_END_TOKENS | frozenset({"gc", "end"})

#: Words that are type/qualifier noise, not a parameter name.
_TYPE_NOISE = frozenset({
    "const", "restrict", "volatile", "unsigned", "signed", "struct", "enum",
    "void",
})


def _norm(name: str) -> str:
    """Underscore-insensitive surface: ``eval_string`` == ``evalstring``."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _tokens(name: str) -> list[str]:
    return [t for t in re.split(r"[^A-Za-z0-9]+", name) if t]


def _family(name: str) -> str:
    toks = _tokens(name)
    return toks[0].lower() if toks else ""


def _params_of(ef: EntryFunction) -> list[str]:
    if "(" not in ef.signature:
        return []
    inner = ef.signature.split("(", 1)[1].rsplit(")", 1)[0].strip()
    if not inner or inner == "void":
        return []
    return [p.strip() for p in inner.split(",") if p.strip()]


def _ptype(param: str) -> str:
    """Best-effort pointee/base type of one parameter, without stars, const
    qualifiers and the declared parameter name.

    ``OnigRegex** reg`` -> ``OnigRegex``; ``const OnigUChar* pattern`` ->
    ``OnigUChar``; ``js_State *J`` -> ``js_State``; ``int option`` -> ``int``.
    Unnamed params (``P_((OnigRegex*))``) keep the type token.
    """
    toks = re.findall(r"[A-Za-z_]\w*", param.replace("*", " "))
    toks = [t for t in toks if t not in _TYPE_NOISE]
    if len(toks) >= 2:
        toks = toks[:-1]  # last token is the declared parameter name
    return " ".join(toks) if toks else "void"


def _is_work(ef: EntryFunction) -> bool:
    n = _norm(ef.name)
    return any(h in n for h in _WORK_HINTS)


def _contains_token_word(ef: EntryFunction, words: frozenset[str]) -> bool:
    """True when any underscore-separated token contains one of the words,
    matching compounds too: ``js_newstate`` contains ``new``, ``js_freestate``
    contains ``free``, ``duk_destroy_heap`` contains ``destroy``. Whole-token
    equality would miss every concatenated-family name."""
    return any(any(w in t.lower() for w in words) for t in _tokens(ef.name))


def _is_ctor(ef: EntryFunction) -> bool:
    return _contains_token_word(ef, _CTOR_TOKENS) and not _contains_token_word(ef, _DTOR_TOKENS)


def _is_dtor(ef: EntryFunction) -> bool:
    return _contains_token_word(ef, _DTOR_TOKENS)


def _ctor_handle_base(ctor: EntryFunction) -> str:
    """The object type this ctor produces, either from a pointer return type
    (``js_State *js_newstate(...)`` -> ``js_State``) or from its first
    non-const pointer out-parameter (``int onig_new(OnigRegex**, ...)`` ->
    ``OnigRegex``)."""
    ret = ctor.return_type or ""
    if "*" in ret:
        return ret.replace("*", " ").strip()
    for p in _params_of(ctor):
        if "*" in p and "const" not in p:
            return _ptype(p)
    return ""


def _render_args(
    ef: EntryFunction,
    *,
    var: str,
    handle_base: str,
    out_param: bool,
    use_text: bool,
) -> list[str]:
    """Render the argument list for one call, type-driven.

    * a parameter whose pointee/base type equals the constructor's handle type
      receives the live resource variable (the context);
    * the declared out-parameter receives ``&var`` (address of our storage);
    * const text/byte buffers receive the fuzz-derived ``g_text`` buffer;
    * end/limit pointers receive ``g_text + n``;
    * other pointers NULL, other scalars 0.
    """
    args: list[str] = []
    text_used = False
    for i, p in enumerate(_params_of(ef)):
        is_ptr = "*" in p
        is_const = "const" in p
        base = _ptype(p)
        pname = _tokens(p.lower())[-1] if _tokens(p.lower()) else ""
        if out_param and is_ptr and not is_const and i == 0:
            args.append(f"&{var}")
        elif handle_base and base and base.lower() == handle_base.lower():
            args.append(var)
        elif is_const and is_ptr and not text_used and use_text:
            args.append("(const char *)g_text")
            text_used = True
        elif is_const and is_ptr and re.search(r"(end|limit)$", pname):
            args.append("g_text + n")
        elif is_ptr:
            args.append("(void *)0")
        elif re.search(r"(len|size|count)$", pname) or "size_t" in base:
            args.append("n" if use_text else "size")
        else:
            args.append("0")
    return args


@dataclass(frozen=True, slots=True)
class LifecyclePlan:
    """One inferred create -> use -> destroy sequence.

    Attributes:
        status: ``"ready"`` when a full family lifecycle was inferred;
            ``"unknown"`` otherwise (caller must NOT emit a lifecycle harness,
            and must NOT treat this as a discovered call sequence).
        family: naming family the plan was built from (``onig`` / ``js`` / ...).
        setup_calls: C statements that create the context (plus the NULL /
            error guard), e.g. ``js_State *js_ctx = js_newstate(NULL, NULL, 0);``.
        work_call: the single C statement that hands the fuzz-derived buffer
            to the data-processing entry.
        teardown_calls: C statements releasing the context.
        resource_vars: the live handle variables the harness owns.
        ctor / work / dtors: the ingested entry functions this plan was built
            from, so the renderer can resolve their public headers.
        reason: human-readable why when status == ``unknown``.
    """

    status: str
    family: str
    setup_calls: tuple[str, ...]
    work_call: str
    teardown_calls: tuple[str, ...]
    resource_vars: tuple[str, ...]
    ctor: EntryFunction | None = None
    work: EntryFunction | None = None
    dtors: tuple[EntryFunction, ...] = ()
    reason: str = ""


def _work_context_base(work: EntryFunction, ctor_bases: set[str]) -> str:
    """The handle type a work entry actually consumes: the first parameter
    whose pointee/base type equals one of the constructor-produced bases."""
    for p in _params_of(work):
        b = _ptype(p).lower()
        if b in ctor_bases:
            return b
    return ""


def _choose_family(members: list[EntryFunction]) -> tuple[EntryFunction, EntryFunction, EntryFunction, str] | None:
    """Resolve (ctor, work, dtor, handle_base) inside one naming family.

    Selection is work-driven: the work entry fixes the required handle type,
    and only ctors/dtors producing/consuming that exact type are paired --
    otherwise a side-context factory such as ``onig_region_new`` would win the
    constructor slot by arity alone.
    """
    ctors = [e for e in members if _is_ctor(e)]
    dtors = [e for e in members if _is_dtor(e)]
    works = [e for e in members if _is_work(e)]
    if not ctors or not dtors or not works:
        return None
    # lower-cased base -> original-case base (rendering C declarations needs
    # the original spelling: ``OnigRegex``, not ``onigregex``).
    ctor_base_map: dict[str, str] = {}
    for c in ctors:
        b = _ctor_handle_base(c)
        if b:
            ctor_base_map.setdefault(b.lower(), b)
    ctor_bases = set(ctor_base_map)

    def work_score(e: EntryFunction) -> tuple[int, int, str]:
        has_ctx = bool(_work_context_base(e, ctor_bases))
        has_text = any("const" in p and "*" in p for p in _params_of(e))
        return (0 if has_ctx else 1, 0 if has_text else 1, e.name)

    works.sort(key=work_score)
    work = works[0]
    handle_base_lower = _work_context_base(work, ctor_bases)

    matching_ctors = [c for c in ctors
                      if handle_base_lower and _ctor_handle_base(c).lower() == handle_base_lower]
    ctor_pool = matching_ctors or ctors
    # Handle factories (return a pointer) preferred over out-param ctors.
    ptr = [c for c in ctor_pool if "*" in (c.return_type or "")]
    ctor_pool = ptr or ctor_pool
    ctor_pool.sort(key=lambda e: (len(_params_of(e)), e.name))
    ctor = ctor_pool[0]
    handle_base = (ctor_base_map.get(handle_base_lower)
                   if handle_base_lower else _ctor_handle_base(ctor))

    matching_dtors = [d for d in dtors if handle_base and (
        _ptype(_params_of(d)[0] if _params_of(d) else "").lower() == handle_base.lower()
    )]
    dtor_pool = matching_dtors or dtors
    strong = [d for d in dtor_pool if _tokens(d.name.lower())[-1] in _DTOR_END_TOKENS]
    dtor_pool = strong or dtor_pool
    dtor_pool.sort(key=lambda e: (len(_params_of(e)), e.name))
    dtor = dtor_pool[0]
    return ctor, work, dtor, handle_base


def infer_lifecycle(entries: tuple[EntryFunction, ...]) -> LifecyclePlan:
    """Infer the create -> use -> destroy plan from ingested public entries.

    Pure text logic, no I/O. Returns ``status="unknown"`` (with a reason)
    whenever no naming family provides all three roles, so the caller can
    degrade to context-free calls instead of inventing a sequence.
    """
    groups: dict[str, list[EntryFunction]] = {}
    for ef in entries:
        fam = _family(ef.name)
        if fam:
            groups.setdefault(fam, []).append(ef)

    resolved = None
    best_work_count = -1
    best_family = ""
    for fam, members in groups.items():
        if not (any(_is_ctor(e) for e in members)
                and any(_is_dtor(e) for e in members)
                and any(_is_work(e) for e in members)):
            continue
        n_work = sum(1 for e in members if _is_work(e))
        chosen = _choose_family(members)
        if chosen is not None and n_work > best_work_count:
            resolved = chosen
            best_work_count = n_work
            best_family = fam

    if resolved is None:
        return LifecyclePlan(
            status="unknown", family="", setup_calls=(), work_call="",
            teardown_calls=(), resource_vars=(),
            reason="no naming family exposes a constructor, a data-processing "
                   "entry and a teardown together",
        )

    ctor, work, dtor, handle_base = resolved
    family = best_family
    var = f"{family}_ctx"
    out_param = "*" not in (ctor.return_type or "")
    # Out-param ctors compile the fuzz input themselves (onig_new compiles the
    # pattern); handle factories take config only and get no input yet.
    setup_args = _render_args(ctor, var=var, handle_base=handle_base,
                              out_param=out_param, use_text=out_param)
    setup: list[str] = []
    if out_param:
        setup.append(f"    {handle_base} {var};")
        rc = f"{family}_rc"
        setup.append(
            f"    int {rc} = {ctor.name}({', '.join(setup_args)});"
        )
        setup.append(f"    if ({rc} != 0) return 0;  /* legal reject of bad input */")
    else:
        ret = (ctor.return_type or "void *").strip()
        setup.append(f"    {ret} {var} = {ctor.name}({', '.join(setup_args)});")
        setup.append(f"    if (!{var}) return 0;")

    work_args = _render_args(work, var=var, handle_base=handle_base,
                            out_param=False, use_text=True)
    work_call = f"    {work.name}({', '.join(work_args)});"

    # Only the primary destructor runs: auxiliary contexts (oniguruma's
    # OnigRegion) are never created by this generic skeleton, so their
    # teardown must not be called on uninitialized storage.
    teardown: list[str] = []
    d_args = _render_args(dtor, var=var, handle_base=handle_base,
                          out_param=False, use_text=False)
    teardown.append(f"    {dtor.name}({', '.join(d_args)});")

    return LifecyclePlan(
        status="ready",
        family=family,
        setup_calls=tuple(setup),
        work_call=work_call,
        teardown_calls=tuple(teardown),
        resource_vars=(var,),
        ctor=ctor,
        work=work,
        dtors=(dtor,),
        reason="",
    )
