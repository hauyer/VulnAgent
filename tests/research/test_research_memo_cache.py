from __future__ import annotations

from vulnagent.research import memo_cache as memo_cache_module
from vulnagent.research.memo_cache import ResearchMemoCache


def test_memo_cache_persists_across_instances_and_expires(tmp_path, monkeypatch):
    now = [1000]
    monkeypatch.setattr(memo_cache_module.time, "time", lambda: now[0])
    path = tmp_path / "memo.sqlite3"
    first = ResearchMemoCache(path)
    assert first.put("triage", "same-input", {"rank": ["xz"]}, ttl_seconds=10)

    second = ResearchMemoCache(path)
    assert second.get("triage", "same-input") == {"rank": ["xz"]}
    now[0] += 10
    assert second.get("triage", "same-input") is None


def test_memo_cache_enforces_entry_count_and_payload_caps(tmp_path):
    cache = ResearchMemoCache(
        tmp_path / "memo.sqlite3", max_entries=2,
        max_total_bytes=128, max_entry_bytes=96,
    )
    assert not cache.put("large", "x", {"value": "z" * 120}, ttl_seconds=20)
    assert cache.put("probe", "one", {"value": 1}, ttl_seconds=20)
    assert cache.put("probe", "two", {"value": 2}, ttl_seconds=20)
    assert cache.put("probe", "three", {"value": 3}, ttl_seconds=20)
    assert cache.get("probe", "one") is None
    assert cache.get("probe", "two") == {"value": 2}
    assert cache.get("probe", "three") == {"value": 3}


def test_memo_cache_rejects_non_json_payloads(tmp_path):
    cache = ResearchMemoCache(tmp_path / "memo.sqlite3")
    assert not cache.put("bad", "nan", {"value": float("nan")}, ttl_seconds=30)


def test_stored_payload_is_compact_json(tmp_path):
    cache = ResearchMemoCache(tmp_path / "memo.sqlite3")
    assert cache.put("probe", "key", {"variables": {"HAVE_A": "1"}}, ttl_seconds=60)
    raw = cache.path.read_bytes()
    assert len(raw) < 64 * 1024
    assert cache.get("probe", "key") == {"variables": {"HAVE_A": "1"}}
