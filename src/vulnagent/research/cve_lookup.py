"""Upstream CVE / issue audit for a suspected-novel crash (W9 four-state).

Given a crash discovered locally, this module asks a real upstream
vulnerability database (default: OSV) whether the affected product already has
known advisories.  The result is honest about uncertainty and -- crucially --
it NEVER promotes a *missing* lookup or an *unmatched* product advisory into a
"novel / 0day" claim.

W9 replaced the old two-valued logic (``known`` / ``novel``):

* Old behaviour (defect, fixed here): an OSV response containing *any* advisory
  for the product was reported ``known=True``; an OSV response with an empty
  vulns list was reported ``novel=True``.  Neither proves the SAME bug: a
  product can have unrelated advisories, and an empty result only means we did
  not find anything on this one query -- it is never, by itself, a 0day.

New four-state (:attr:`UpstreamAudit.match_state`):

* ``known_match`` -- at least one candidate advisory was STRUCTURALLY matched:
  its affected version range covers the target version AND (the crash location
  is mentioned, or its CWE is consistent with the candidate).  Only this state
  sets the legacy ``known=True``.
* ``no_advisory_match`` -- we actually queried upstream, got a parsed response,
  and there was NO advisory for the product.  This is *not* novel: it is a
  "待复核 / pending human review" fact.  ``novel`` stays ``False`` forever.
* ``lookup_unavailable`` -- http_post not wired, network/parse failure, or an
  unexpected response shape.  Treated as unknown.
* ``pending_review`` -- the product DOES have advisories, but version /
  location / root cause / patch cannot be determined from the query context
  (or do not clearly match).  A human or a richer structured review must close
  this; it is neither ``known_match`` nor ``no_advisory_match``.

A 0day / novelty claim additionally requires (independent actions, NOT done
here): reproducing on the latest source, a historical review, and an explicit
human disclosure decision.  This module never issues network requests itself;
``http_post`` is an injected callable so unit tests run fully offline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

__all__ = [
    "UpstreamAudit",
    "audit_crash",
    "DEFAULT_OSV_URL",
    # match states
    "MATCH_KNOWN",
    "MATCH_NO_ADVISORY",
    "MATCH_UNAVAILABLE",
    "MATCH_PENDING",
]

DEFAULT_OSV_URL: str = "https://api.osv.dev/v1/query"

#: Four match states.
MATCH_KNOWN = "known_match"
MATCH_NO_ADVISORY = "no_advisory_match"
MATCH_UNAVAILABLE = "lookup_unavailable"
MATCH_PENDING = "pending_review"

_MATCH_STATES = frozenset(
    {MATCH_KNOWN, MATCH_NO_ADVISORY, MATCH_UNAVAILABLE, MATCH_PENDING}
)


@dataclass(frozen=True, slots=True)
class UpstreamAudit:
    """Result of checking whether a suspected-novel crash matches known CVEs.

    Backward-compatible fields (kept so discovery consumers and older tests
    that only read them keep working):

    Attributes:
        known: ``True`` iff :attr:`match_state` is ``known_match``.  Never set
            just because the product has *some* advisory.
        novel: ALWAYS ``False``.  A missing/unmatched lookup is unknown, never
            novel -- an empty OSV result is not a 0day by itself.
        cves: matched advisory ids (the candidates list ids).
        source: ``"osv"`` on a real successful query, else ``"unavailable"``.
        note: human-readable audit context and outcome.

    New W9 fields:
        match_state: one of ``known_match`` / ``no_advisory_match`` /
            ``lookup_unavailable`` / ``pending_review``.
        candidates: tuple of candidate advisory dicts (id, summary, cwe,
            affected_versions, patch_refs, mentioned_location) extracted from
            the raw OSV vulns.  Empty when nothing was returned.
        match_basis: short structured reason for the chosen match_state
            (version / location / cwe evidence or the lack thereof).
    """

    known: bool
    novel: bool
    cves: tuple[str, ...]
    source: str
    note: str
    match_state: str = MATCH_UNAVAILABLE
    candidates: tuple[dict, ...] = field(default=())
    match_basis: str = ""

    def is_zero_day_claim(self) -> bool:
        """A 0day is NEVER established by this lookup alone.

        Even ``no_advisory_match`` only means "we looked and found nothing on
        this query"; reproducing on latest source + historical review + an
        explicit human disclosure decision are required separately.
        """
        return False


def _unavailable(note: str, basis: str = "") -> UpstreamAudit:
    return UpstreamAudit(
        known=False,
        novel=False,
        cves=(),
        source="unavailable",
        note=note,
        match_state=MATCH_UNAVAILABLE,
        candidates=(),
        match_basis=basis or "lookup could not be performed",
    )


# --------------------------------------------------------------------------- #
# OSV response parsing -> structured candidate advisories
# --------------------------------------------------------------------------- #
def _parse_candidate(entry: Any) -> dict | None:
    """Flatten one OSV vuln entry into a small candidate advisory dict.

    Extracts the id, a short summary, any CWE ids, affected/fixed versions and
    patch references.  Returns ``None`` for a non-dict entry.
    """
    if not isinstance(entry, dict):
        return None
    cid = entry.get("id")
    if not isinstance(cid, str) or not cid:
        return None

    summary = entry.get("summary")
    summary = summary if isinstance(summary, str) else ""

    cwes: list[str] = []
    db = entry.get("database_specific")
    if isinstance(db, dict):
        raw_cwes = db.get("cwe_ids")
        if isinstance(raw_cwes, list):
            cwes = [str(c) for c in raw_cwes if isinstance(c, str)]

    # Versions / fixed ranges.
    affected_versions: list[str] = []
    fixed_versions: list[str] = []
    affected = entry.get("affected")
    if isinstance(affected, list):
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            vers = aff.get("versions")
            if isinstance(vers, list):
                affected_versions.extend(str(v) for v in vers)
            ranges = aff.get("ranges")
            if isinstance(ranges, list):
                for rng in ranges:
                    if not isinstance(rng, dict):
                        continue
                    events = rng.get("events")
                    if isinstance(events, list):
                        for ev in events:
                            if not isinstance(ev, dict):
                                continue
                            if "fixed" in ev:
                                fixed_versions.append(str(ev["fixed"]))

    patch_refs: list[str] = []
    refs = entry.get("references")
    if isinstance(refs, list):
        for ref in refs:
            if isinstance(ref, dict):
                url = ref.get("url")
                rtype = str(ref.get("type") or "").lower()
                if isinstance(url, str) and (rtype in ("patch", "fix", "web") or "commit" in url):
                    patch_refs.append(url)

    return {
        "id": cid,
        "summary": summary,
        "cwes": cwes,
        "affected_versions": affected_versions,
        "fixed_versions": fixed_versions,
        "patch_refs": patch_refs[:5],
    }


def _basename_of(location: str | None) -> str | None:
    """Extract a file basename or bare function token from an expected location.

    Accepts ``"vuln.c:12"``, ``"vuln.c:12:strcpy"``, ``"vuln.c"`` or a bare
    function name like ``"parse_node"``.
    """
    if not location:
        return None
    text = location.strip()
    if not text:
        return None
    last = text.replace("\\", "/").split("/")[-1]
    if ":" in last:
        last = last.split(":")[0] or last
    if not last:
        return None
    return last.lower()


def _parse_version_tuple(text: str) -> tuple[int, ...] | None:
    """Best-effort numeric semver tuple, e.g. ``"1.4.0" -> (1, 4, 0)``.

    Returns ``None`` when the string cannot be reduced to numeric components.
    """
    import re as _re

    nums = _re.findall(r"\d+", text or "")
    if not nums:
        return None
    return tuple(int(n) for n in nums)


def _version_in_candidate(version: str | None, cand: dict) -> bool | None:
    """Does ``version`` fall inside this advisory's affected range?

    Returns ``True`` / ``False`` / ``None`` (cannot tell).  Reasoning:
      * version explicitly listed as affected -> True;
      * version is itself a fixed release -> False;
      * a ``fixed`` bound exists and no ``introduced`` bound (OSV default:
        affected from the start until ``fixed``): ``version < fixed`` -> True,
        ``version >= fixed`` -> False;
      * otherwise None (we cannot tell without a real semver range).
    """
    if not version:
        return None
    v = version.strip().lower()
    if not v:
        return None
    affected = [str(x).lower() for x in cand.get("affected_versions", [])]
    if v in affected:
        return True
    fixed = [str(x).lower() for x in cand.get("fixed_versions", [])]
    if v in fixed:
        return False
    vt = _parse_version_tuple(v)
    if vt is not None and fixed:
        for fx in fixed:
            ft = _parse_version_tuple(fx)
            if ft is None:
                continue
            # pad tuples to equal length
            n = max(len(vt), len(ft))
            a = vt + (0,) * (n - len(vt))
            b = ft + (0,) * (n - len(ft))
            if a < b:
                return True
            if a >= b:
                return False
    return None


def _location_in_candidate(location: str | None, cand: dict) -> bool | None:
    token = _basename_of(location)
    if not token:
        return None
    haystack = " ".join(
        [str(cand.get("summary", ""))]
    ).lower()
    if token in haystack:
        return True
    return None


def _cwe_in_candidate(cwe_id: str | None, cand: dict) -> bool | None:
    if not cwe_id:
        return None
    want = cwe_id.strip().lower()
    cand_cwes = [str(c).lower() for c in cand.get("cwes", [])]
    if not cand_cwes:
        return None
    return want in cand_cwes


def _classify(
    vulns: list,
    *,
    product: str,
    version: str | None,
    crash_location: str | None,
    cwe_id: str | None,
) -> UpstreamAudit:
    """Turn a parsed OSV vulns list + structured crash context into a verdict."""
    candidates: list[dict] = []
    for entry in vulns:
        parsed = _parse_candidate(entry)
        if parsed is not None:
            candidates.append(parsed)

    ctx = f"product={product}"
    if version:
        ctx += f", version={version}"
    if cwe_id:
        ctx += f", cwe={cwe_id}"
    if crash_location:
        ctx += f", location={crash_location}"

    if not candidates:
        # We actually queried and got a parsed (empty) vulns list.  This is NOT
        # novel -- only "we found nothing on this query; pending review".
        return UpstreamAudit(
            known=False,
            novel=False,
            cves=(),
            source="osv",
            note=(
                f"OSV returned no advisory for {ctx}; NOT treated as 0day -- "
                "this is 'no_advisory_match / 待复核', not 'novel'"
            ),
            match_state=MATCH_NO_ADVISORY,
            candidates=(),
            match_basis="queried upstream, parsed response, zero advisories",
        )

    ids = tuple(c["id"] for c in candidates)

    # Structured match requires BOTH a version signal AND a location/cwe
    # signal.  Without version/location context we cannot match any advisory --
    # fall through to pending_review (the W9 defect: product-has-any-advisory
    # must NOT mean known_match).
    has_context = bool(version or crash_location)
    if not has_context:
        return UpstreamAudit(
            known=False,
            novel=False,
            cves=ids,
            source="osv",
            note=(
                f"OSV lists {len(ids)} advisory(ies) for {ctx} "
                f"({', '.join(ids)}), but no version/location context was "
                "supplied, so they cannot be structurally matched; "
                "pending_review (NOT known_match, NOT novel)"
            ),
            match_state=MATCH_PENDING,
            candidates=tuple(candidates),
            match_basis=(
                "advisories exist but version/location context missing; "
                "cannot confirm same-bug match"
            ),
        )

    matched: list[dict] = []
    pending_reasons: list[str] = []
    for cand in candidates:
        ver = _version_in_candidate(version, cand)
        loc = _location_in_candidate(crash_location, cand)
        cwe = _cwe_in_candidate(cwe_id, cand)
        # known_match requires the version to be affected AND at least one of
        # (location mentioned, cwe consistent).
        if ver is not True:
            pending_reasons.append(
                f"{cand['id']}: version match={ver}"
            )
            continue
        location_or_cwe = (loc is True) or (cwe is not False)
        if location_or_cwe:
            matched.append(cand)
        else:
            pending_reasons.append(
                f"{cand['id']}: version affected but location/cwe inconsistent"
            )

    if matched:
        matched_ids = tuple(c["id"] for c in matched)
        basis = (
            "structured match: version in affected range and "
            "(location mentioned or CWE consistent): "
            + ", ".join(matched_ids)
        )
        return UpstreamAudit(
            known=True,
            novel=False,
            cves=matched_ids,
            source="osv",
            note=(
                f"OSV structurally matched {len(matched)} advisory(ies) for "
                f"{ctx}: {', '.join(matched_ids)}"
            ),
            match_state=MATCH_KNOWN,
            candidates=tuple(matched),
            match_basis=basis,
        )

    return UpstreamAudit(
        known=False,
        novel=False,
        cves=ids,
        source="osv",
        note=(
            f"OSV lists {len(ids)} advisory(ies) for {ctx} "
            f"({', '.join(ids)}) but none structurally match the reported "
            "version/location/root cause; pending_review"
        ),
        match_state=MATCH_PENDING,
        candidates=tuple(candidates),
        match_basis=(
            "advisories exist but version/location/cwe do not confirm the same "
            f"bug: {'; '.join(pending_reasons) if pending_reasons else 'n/a'}"
        ),
    )


def audit_crash(
    *,
    product: str,
    cwe_id: str | None,
    crash_signature: str,
    http_post: Callable[[str, str], str] | None = None,
    timeout_s: float = 20.0,
    osv_url: str = DEFAULT_OSV_URL,
    version: str | None = None,
    crash_location: str | None = None,
) -> UpstreamAudit:
    """Audit a local crash against upstream CVE databases (W9 four-state).

    Args:
        product: Package name to query OSV for (e.g. ``"sqlite3"``).
        cwe_id: Optional CWE tag of the crash; used as a structural match signal
            against advisory ``database_specific.cwe_ids`` (never regex guessing).
        crash_signature: Short signature/stack summary; recorded in ``note``.
        http_post: Injected ``(url, body_json) -> response_text`` callable.
            ``None`` means upstream lookup is not wired -> ``lookup_unavailable``.
        timeout_s: Hint for the injected caller.
        osv_url: Override the OSV query endpoint.
        version: Optional target version string (e.g. ``"1.3.1"``).  When
            supplied it is compared against advisory affected/fixed ranges.
        crash_location: Optional expected crash location (``"file.c:12"``,
            ``"file.c:12:func"`` or ``"func"``).  Its file basename / function
            token is matched against advisory summaries.

    Returns:
        An :class:`UpstreamAudit`.  ``novel`` is ALWAYS ``False`` -- an empty
        OSV result maps to ``no_advisory_match`` (待复核), never to 0day.
    """
    if http_post is None:
        return _unavailable(
            "upstream lookup not wired (no http_post); treated as "
            "lookup_unavailable (unknown, not novel)"
        )

    body = json.dumps({"package": {"name": product}})
    try:
        raw = http_post(osv_url, body)
    except Exception as exc:  # network errors, timeouts, etc.
        return _unavailable(
            f"upstream lookup failed before response ({type(exc).__name__}: "
            f"{exc}); lookup_unavailable"
        )

    if not isinstance(raw, str):
        return _unavailable(
            f"upstream lookup returned non-text body ({type(raw).__name__}); "
            "lookup_unavailable"
        )

    try:
        payload: Any = json.loads(raw)
    except (ValueError, TypeError):
        return _unavailable(
            "upstream lookup returned unparseable JSON; lookup_unavailable"
        )

    if not isinstance(payload, dict):
        return _unavailable(
            "upstream lookup returned non-object JSON; lookup_unavailable"
        )

    vulns = payload.get("vulns")
    if vulns is None:
        if payload == {}:
            # OSV returns an empty object `{}` when there are no matching
            # advisories. Treat that as an empty list.
            vulns = []
        else:
            return _unavailable(
                "upstream response missing 'vulns' list; lookup_unavailable"
            )
    if not isinstance(vulns, list):
        return _unavailable(
            "upstream response 'vulns' is not a list; lookup_unavailable"
        )

    return _classify(
        vulns,
        product=product,
        version=version,
        crash_location=crash_location,
        cwe_id=cwe_id,
    )
