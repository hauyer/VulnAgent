from __future__ import annotations

from pathlib import Path

from vulnagent.sandbox.auto_dict import (
    collect_source_keywords,
    generate_auto_dict,
    merge_auto_dict_text,
)


def test_collect_source_keywords_finds_benign_constants(tmp_path: Path) -> None:
    (tmp_path / "parser.c").write_text(
        'static const char *magic = "PK\\x03\\x04";\n'
        'char *signature = "ELF";\n'
        'void parse(const char *s) {\n'
        '  switch (s[0]) {\n'
        '    case "GET": break;\n'
        '    case "POST": break;\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    tokens, stats = collect_source_keywords(tmp_path)
    assert stats["files_scanned"] >= 1
    assert "GET" in tokens
    assert "POST" in tokens


def test_generate_auto_dict_preserves_existing_tokens(tmp_path: Path) -> None:
    (tmp_path / "x.c").write_text('void f(void){ switch(*""){ case "AAAA": break; } }\n', encoding="utf-8")
    existing = '"OLD_TOKEN"\n'
    result = generate_auto_dict(tmp_path, existing_dict_text=existing)
    assert "AAAA" in result.tokens
    assert "OLD_TOKEN" in result.tokens
    assert "AAAA" in result.dict_text
    assert "OLD_TOKEN" in result.dict_text
    assert all(len(token.encode("utf-8")) <= 32 for token in result.tokens)


def test_merge_auto_dict_is_deterministic_and_deduped() -> None:
    merged = merge_auto_dict_text('"B"\n"AAA"\n', '"AAA"\n"CCC"\n', max_tokens=2)
    assert merged == '"AAA"\n"CCC"\n'
    assert merge_auto_dict_text(merged, merged) == merged


def test_generate_auto_dict_missing_source_is_empty_not_error(tmp_path: Path) -> None:
    result = generate_auto_dict(tmp_path / "missing")
    assert result.tokens == ()
    assert result.dict_text == ""
    assert result.source_files_scanned == 0