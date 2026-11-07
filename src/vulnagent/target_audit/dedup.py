"""NVD/GitHub de-duplication with cache, rate limiting and fail-closed status."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from .models import AuditCandidate, DedupQuery, DedupResult

Transport = Callable[[str, float], dict[str, object]]

_LAST_REQUEST: dict[str, float] = {}
_MIN_INTERVAL = {"services.nvd.nist.gov": 6.5, "api.github.com": 2.5}


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _default_transport(url: str, timeout: float) -> dict[str, object]:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "VulnAgent-Audit/0.1 (local research; no external submission)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode("utf-8", errors="replace")
    return {"status": response.status, "body": body}


def _keywords(candidates: list[AuditCandidate]) -> str:
    patterns = {candidate.pattern for candidate in candidates}
    words: list[str] = []
    if "path_check_startsWith" in patterns:
        words.append("zip slip path traversal")
    if "xml_parser_unhardened" in patterns:
        words.append("XXE")
    if "unbounded_buf_read" in patterns:
        words.append("buffer overflow")
    if "partial_fix_marker" in patterns:
        words.append("SQL injection authorization")
    return " ".join(words) or "vulnerability"


class DedupClient:
    """Query NVD and GitHub with a small cache; never claims novelty."""

    def __init__(
        self,
        cache_dir: str | Path,
        transport: Transport | None = None,
        timeout: float = 12.0,
        max_queries: int = 2,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.transport = transport or _default_transport
        self.timeout = timeout
        self.max_queries = max_queries

    def _cache_path(self, url: str) -> Path:
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:24]
        return self.cache_dir / f"{digest}.json"

    def _fetch(self, url: str) -> tuple[dict[str, object], bool, str]:
        cache = self._cache_path(url)
        if cache.is_file():
            try:
                payload = json.loads(cache.read_text(encoding="utf-8"))
                if time.time() - float(payload.get("fetched_at", 0)) < 86400:
                    return payload, True, ""
            except (OSError, ValueError, TypeError):
                pass
        host = urllib.parse.urlparse(url).hostname or ""
        last = _LAST_REQUEST.get(host, 0.0)
        delay = _MIN_INTERVAL.get(host, 1.0) - (time.time() - last)
        if delay > 0:
            time.sleep(min(delay, 10.0))
        try:
            response = self.transport(url, self.timeout)
        except urllib.error.HTTPError as exc:
            return {"status": exc.code, "body": ""}, False, f"HTTPError {exc.code}"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {"status": 0, "body": ""}, False, f"unreachable: {exc}"
        finally:
            _LAST_REQUEST[host] = time.time()
        fetched_at = time.time()
        payload = {
            "url": url,
            "fetched_at": fetched_at,
            "status": response.get("status", 0),
            "body": response.get("body", ""),
        }
        try:
            cache.write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass
        status = int(response.get("status", 0) or 0)
        if status >= 400:
            return payload, False, f"HTTP {status}"
        return payload, False, ""

    @staticmethod
    def _parse(source: str, body: str) -> list[dict[str, object]]:
        try:
            data = json.loads(body)
        except (TypeError, ValueError):
            return []
        records: list[dict[str, object]] = []
        if source == "nvd":
            for item in data.get("vulnerabilities", [])[:20]:
                cve = item.get("cve", {}) if isinstance(item, dict) else {}
                descriptions = cve.get("descriptions", [])
                text = descriptions[0].get("value", "") if descriptions else ""
                records.append({"id": cve.get("id", ""), "title": text[:300]})
        elif source == "github":
            for item in data.get("items", [])[:20]:
                if not isinstance(item, dict):
                    continue
                records.append(
                    {
                        "id": str(item.get("number", "")),
                        "title": str(item.get("title", ""))[:300],
                        "url": item.get("html_url", ""),
                        "state": item.get("state", ""),
                    }
                )
        return records

    def query(self, source: str, query: str) -> DedupQuery:
        if source == "nvd":
            url = (
                "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch="
                + urllib.parse.quote(query)
            )
        else:
            url = (
                "https://api.github.com/search/issues?q="
                + urllib.parse.quote(query + " in:title")
                + "&per_page=10"
            )
        payload, from_cache, error = self._fetch(url)
        status = "cached" if from_cache else ("ok" if not error else "unreachable")
        if error and str(error).startswith("HTTP"):
            status = "http_error"
        records = self._parse(source, str(payload.get("body", "")))
        return DedupQuery(
            source=source,
            query=query,
            url=url,
            status=status,
            records=records,
            error=error,
            queried_at=_now(),
            from_cache=from_cache,
        )


def dedup_candidates(
    target_name: str,
    candidates: list[AuditCandidate],
    output_dir: str | Path,
    transport: Transport | None = None,
    max_queries: int = 2,
) -> DedupResult:
    started = time.perf_counter()
    cache_dir = Path(output_dir).resolve() / ".cache" / "dedup"
    client = DedupClient(cache_dir, transport=transport, max_queries=max_queries)
    query = f"{target_name} {_keywords(candidates)}".strip()
    result = DedupResult(target=target_name, status="completed")
    sources = ["nvd", "github"][: max(1, min(max_queries, 2))]
    for source in sources:
        result.queries.append(client.query(source, query))

    records = sum(len(item.records) for item in result.queries)
    failed = [item for item in result.queries if item.status not in {"ok", "cached"}]
    if failed:
        result.status = "degraded"
        result.conclusion = "unknown"
    elif records:
        result.conclusion = "public_records_found"
    else:
        result.conclusion = "no_public_record_found"
    result.cnvd_status = "unknown"
    result.cnvd_checked_at = _now()
    result.duration_s = round(time.perf_counter() - started, 3)
    return result
