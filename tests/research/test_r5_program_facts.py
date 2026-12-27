"""R5.1: program facts are real source facts, not regex noise.

Acceptance (course guide R5 / P1-E):
* comments, string literals, char literals and preprocessor/macro lines cannot
  produce a false call site;
* every call fact carries a real enclosing function;
* file-scope prototypes / typedefs are declarations, NOT call sites;
* C/C++ and single-header sources (.c/.cc/.cpp/.cxx/.h/.hpp/.hxx) are scanned,
  including C++ namespaces and methods; a header declaration does not double-count
  a definition.
"""
from __future__ import annotations

from pathlib import Path

from vulnagent.research.program_facts import (
    mask_source_code,
    scan_dangerous_call_facts,
)

DANGEROUS = {"strcpy", "memcpy", "sprintf", "free", "malloc", "strcat"}


def _facts_text(root: Path) -> list[dict]:
    return scan_dangerous_call_facts(root, dangerous=DANGEROUS)


class TestPseudoSymbolsExcluded:
    def test_comment_string_macro_not_call_sites(self, tmp_path: Path) -> None:
        src = """\
/* strcpy in a block comment -- must NOT count */
#include <string.h>
// strcpy line comment must not count
#define COPY(d, s) strcpy((d), (s))
void parse(const char *in) {
  char buf[64];
  strcpy(buf, in);                 // real call, line 7
  const char *fmt = "sprintf string";
  sprintf(buf, "%s", in);          // real call, line 9
}
void helper(const char *x) {
  free(NULL);                      // real call, line 12
}
"""
        (tmp_path / "a.c").write_text(src, encoding="utf-8")
        facts = _facts_text(tmp_path)
        callees = {(f["callee"], f["line"], f["qualified_function"]) for f in facts}
        # Only the three real in-body calls; comments/macros/strings excluded.
        assert ("strcpy", 7, "parse") in callees
        assert ("sprintf", 9, "parse") in callees
        assert ("free", 12, "helper") in callees
        # No fact from the comment/macro/string lines.
        assert not any(f["line"] in (1, 2, 3, 4) for f in facts)

    def test_prototype_is_declaration_not_call(self, tmp_path: Path) -> None:
        src = """\
size_t strcpy(char *d, const char *s);   /* prototype at file scope */
void use(const char *in) {
  char b[8];
  strcpy(b, in);
}
"""
        (tmp_path / "a.c").write_text(src, encoding="utf-8")
        facts = _facts_text(tmp_path)
        lines = {f["line"] for f in facts}
        # The prototype line 1 must not be a call site.
        assert 1 not in lines
        assert 4 in lines  # the real call


class TestEnclosingFunction:
    def test_enclosing_function_filled(self, tmp_path: Path) -> None:
        src = """\
void alpha(const char *in) {
  char b[8];
  strcpy(b, in);
}
void beta(const char *in) {
  memcpy(b, in, 4);
}
"""
        (tmp_path / "a.c").write_text(src, encoding="utf-8")
        facts = _facts_text(tmp_path)
        by_line = {f["line"]: f["qualified_function"] for f in facts}
        assert by_line[3] == "alpha"
        assert by_line[6] == "beta"
        # No fact with an empty enclosing function.
        assert all(f["qualified_function"] for f in facts)


class TestCppAndSingleHeader:
    def test_cpp_namespace_and_method(self, tmp_path: Path) -> None:
        cpp = """\
namespace x {
void Parser::parse(const char *in) {
  memcpy(this->b, in, 8);
}
}
"""
        (tmp_path / "b.cpp").write_text(cpp, encoding="utf-8")
        facts = _facts_text(tmp_path)
        assert len(facts) == 1
        f = facts[0]
        assert f["callee"] == "memcpy"
        assert f["file"].endswith("b.cpp")
        # Method name resolved despite the namespace wrapper.
        assert f["qualified_function"] == "Parser::parse"

    def test_header_prototype_not_double_counted(self, tmp_path: Path) -> None:
        hpp = """\
// single-header style: declarations only here.
void x_parse(const char *in);
void x_close(void);
"""
        (tmp_path / "x.hpp").write_text(hpp, encoding="utf-8")
        (tmp_path / "x.c").write_text(
            "void x_parse(const char *in){char b[4];strcpy(b,in);}\n",
            encoding="utf-8",
        )
        facts = _facts_text(tmp_path)
        # The header has only declarations -> no call fact from x.hpp.
        assert all(not f["file"].endswith(".hpp") for f in facts)
        # The .c definition's real call IS captured once.
        assert len(facts) == 1
        assert facts[0]["callee"] == "strcpy"


class TestMask:
    def test_mask_preserves_length_and_blanks_comments(self) -> None:
        src = 'a /* block */ "strcpy" b // strcpy\nc'
        masked = mask_source_code(src)
        assert len(masked) == len(src)
        assert "strcpy" not in masked
        # Newline preserved.
        assert masked.count("\n") == 1
