"""Static pattern recognisers for the target-family audit.

The four public pattern names are stable:

``path_check_startsWith``
    A path containment check based on a prefix comparison without
    canonicalisation/normalisation.

``xml_parser_unhardened``
    An XML parser entry point without the usual XXE hardening switches.

``unbounded_buf_read``
    A scanf-family conversion without a field width, or an unbounded
    string copy into a fixed/indexed destination.

``partial_fix_marker``
    Sibling call sites in the same file where one side carries a guard and
    the other does not (SQL sibling guards, SQL keyword denylist gaps, and
    controller authorization annotation gaps).
"""

from __future__ import annotations

import re
from collections import defaultdict

from .models import AuditCandidate
from .source import SourceFile, clip, context_text, declared_arrays, function_at, window

# ---------------------------------------------------------------------------
# path_check_startsWith
# ---------------------------------------------------------------------------

_JAVA_STARTS = re.compile(r"\.startsWith\s*\(")
_PHP_PREFIX = re.compile(
    r"(?:str_starts_with\s*\(|strpos\s*\(|strncmp\s*\(|substr\s*\([^)]*strlen\s*\()"
)
_PY_STARTS = re.compile(r"\.startswith\s*\(")
_C_PREFIX = re.compile(r"\bstrncmp\s*\(")

_PATH_TOKENS = (
    "path",
    "file",
    "dir",
    "folder",
    "base",
    "root",
    "dest",
    "target",
    "upload",
    "entry",
    "zip",
    "unzip",
    "extract",
    "resolve",
    "filename",
    "canonical",
)
_PATH_GUARDS = (
    "normalize(",
    "normalize ()",
    "toRealPath",
    "getCanonicalFile",
    "getCanonicalPath",
    "canonicalize",
    "realpath(",
    "os.path.realpath",
    "basename(",
    "commonpath(",
)

_NON_PATH_LITERALS = ("http://", "https://", "Bearer ", "Basic ", "select ", "insert ")


def _literal_argument(line: str, marker: str) -> str | None:
    start = line.find(marker)
    if start < 0:
        return None
    rest = line[start + len(marker) :].lstrip()
    if not rest:
        return None
    if rest[0] in ("'", '"'):
        quote = rest[0]
        end = rest.find(quote, 1)
        if end > 0:
            return rest[1:end]
    return None


def _first_argument(line: str, marker: str) -> str:
    start = line.find(marker)
    if start < 0:
        return ""
    rest = line[start + len(marker) :]
    depth = 1
    collected: list[str] = []
    for char in rest:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
            if depth == 0:
                break
        collected.append(char)
    return "".join(collected).strip()


def _split_args(text: str) -> list[str]:
    args: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        if char == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if current:
        args.append("".join(current).strip())
    return args


_PHP_PATH_VAR = re.compile(
    r"\$(?:path|file|filename|filepath|dir|directory|upload\w*|dest\w*|target\w*|"
    r"root\w*|base\w*|realpath|loc|location|zip\w*|entry\w*|save\w*|tmp\w*)",
    re.I,
)

_JAVA_PATH_ARG = re.compile(
    r"(path|file|dir|folder|root|base|dest|target|upload|entry|zip|loc)",
    re.I,
)


def _php_path_check(line: str) -> bool:
    """Return True for a likely path-containment prefix comparison."""

    match = re.search(r"\b(str_starts_with|strpos|strncmp|substr)\s*\(", line)
    if not match:
        return False
    call = match.group(1)
    args = _split_args(_first_argument(line, match.group(0)))
    if not args or not _PHP_PATH_VAR.search(args[0]):
        return False
    if call in {"strpos", "strncmp"}:
        if len(args) < 2:
            return False
        second = args[1]
        if not second.startswith("$") and "/" not in second and "\\" not in second:
            return False
        return bool(re.search(r"===?\s*0\b", line))
    if call == "substr":
        return bool(re.search(r"strlen\s*\(", line)) and bool(re.search(r"===?\s*0\b", line))
    if len(args) >= 2 and args[1].strip() in {"'/'", '"\\"', "'\\'", '"/"'}:
        return False
    return True


def detect_path_check_starts_with(source: SourceFile) -> list[AuditCandidate]:
    candidates: list[AuditCandidate] = []
    language = source.language
    for idx, line in enumerate(source.lines):
        if line.lstrip().startswith(("*", "//", "#", "/*")):
            continue
        marker: str | None = None
        if language == "java" and _JAVA_STARTS.search(line):
            marker = ".startsWith("
        elif language == "php":
            if not _php_path_check(line):
                continue
            if "str_starts_with" in line:
                marker = "str_starts_with("
            elif "strpos" in line:
                marker = "strpos("
            elif "strncmp" in line:
                marker = "strncmp("
            else:
                marker = "substr("
        elif language == "python" and _PY_STARTS.search(line):
            marker = ".startswith("
        elif language in {"c", "cpp"} and _C_PREFIX.search(line):
            marker = "strncmp("
        if marker is None:
            continue

        nearby = context_text(source.lines, idx, before=6, after=6).lower()
        if not any(token in nearby for token in _PATH_TOKENS):
            continue
        literal = _literal_argument(line, marker)
        if literal and any(token in literal.lower() for token in _NON_PATH_LITERALS):
            continue
        if literal and "/" not in literal and "\\" not in literal and "." not in literal:
            # A plain string prefix (e.g. startsWith("v")) is not a path guard.
            continue
        argument = _first_argument(line, marker)
        if argument.startswith(("'", '"')):
            plain = argument.strip("'\"")
            if plain in {"/", "\\", "..", "."}:
                continue
        elif re.match(r"^[A-Z_]", argument) or "Prefix" in argument or "prefix" in argument:
            # Constant container/file-name prefixes are not user-controlled
            # containment checks.
            continue
        if language == "java":
            if not _JAVA_PATH_ARG.search(argument):
                continue
            lowered_argument = argument.lower()
            if ("hex" in lowered_argument or "prefix" in lowered_argument) and "path" not in lowered_argument:
                continue
            if literal is not None and "/" not in literal and "\\" not in literal:
                continue
        guarded = any(token.lower() in nearby for token in _PATH_GUARDS)
        if guarded:
            continue
        candidates.append(
            AuditCandidate(
                pattern="path_check_startsWith",
                subtype="prefix_without_canonicalisation",
                path=source.rel,
                line=idx + 1,
                function=function_at(source.lines, idx, language),
                language=language,
                evidence=clip(line),
                missing=(
                    "no normalize()/toRealPath()/getCanonicalFile()/realpath() before "
                    "the prefix comparison"
                ),
                reason=(
                    "prefix comparison is used as a path containment check; a value such as "
                    "'<base>/../x' still starts with '<base>' without canonicalisation"
                ),
                confidence="high" if language == "java" else "medium",
                extra={"context": clip(nearby, 400)},
            )
        )
    return candidates


# ---------------------------------------------------------------------------
# xml_parser_unhardened
# ---------------------------------------------------------------------------

_JAVA_XML_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\bnew\s+SAXReader\s*\("), "dom4j SAXReader", "high"),
    (re.compile(r"\bDocumentBuilderFactory\s*\.\s*newInstance\s*\("), "DocumentBuilderFactory", "medium"),
    (re.compile(r"\bSAXParserFactory\s*\.\s*newInstance\s*\("), "SAXParserFactory", "medium"),
    (re.compile(r"\bXMLInputFactory\s*\.\s*newInstance\s*\("), "XMLInputFactory", "medium"),
    (re.compile(r"\bTransformerFactory\s*\.\s*newInstance\s*\("), "TransformerFactory", "medium"),
    (re.compile(r"\bXMLReaderFactory\s*\.\s*createXMLReader\s*\("), "XMLReaderFactory", "medium"),
)

_PY_XML_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b(?:xml\.etree\.ElementTree|ET)\s*\.\s*(?:parse|fromstring|XML)\s*\("), "ElementTree", "medium"),
    (re.compile(r"\bminidom\s*\.\s*(?:parse|parseString)\s*\("), "minidom", "medium"),
    (re.compile(r"\blxml\.etree\s*\.\s*(?:parse|fromstring)\s*\("), "lxml.etree", "medium"),
    (re.compile(r"\bxmltodict\s*\.\s*parse\s*\("), "xmltodict", "low"),
)

_XML_GUARDS = (
    "disallow-doctype-decl",
    "external-general-entities",
    "external-parameter-entities",
    "load-external-dtd",
    "access_external_dtd",
    "feature_secure_processing",
    "setexpandentityreferences(false",
    "saxreaderfactory.create",
    "defusedxml",
    "resolve_entities=false",
    "resolve_entities = false",
    "disable_entities=true",
    "disable_entities = true",
    "no_network=true",
    "no_network = true",
    "forbid_dtd",
    "forbid_entities",
)


def detect_xml_parser_unhardened(source: SourceFile) -> list[AuditCandidate]:
    candidates: list[AuditCandidate] = []
    patterns = _JAVA_XML_PATTERNS if source.language == "java" else _PY_XML_PATTERNS
    if source.language not in {"java", "python"}:
        return candidates
    for idx, line in enumerate(source.lines):
        if line.lstrip().startswith(("*", "//", "#", "/*")):
            continue
        for regex, label, confidence in patterns:
            if not regex.search(line):
                continue
            nearby = context_text(source.lines, idx, before=14, after=14).lower()
            if any(token in nearby for token in _XML_GUARDS):
                continue
            candidates.append(
                AuditCandidate(
                    pattern="xml_parser_unhardened",
                    subtype=label,
                    path=source.rel,
                    line=idx + 1,
                    function=function_at(source.lines, idx, source.language),
                    language=source.language,
                    evidence=clip(line),
                    missing=(
                        "no disallow-doctype-decl / external-entity / secure-processing "
                        "hardening within the surrounding block"
                    ),
                    reason=(
                        f"{label} is created without the usual XXE hardening switches; "
                        "untrusted XML may resolve external entities"
                    ),
                    confidence=confidence,
                    extra={"parser": label},
                )
            )
            break
    return candidates


# ---------------------------------------------------------------------------
# unbounded_buf_read
# ---------------------------------------------------------------------------

_SCANF = re.compile(r"\b(scanf|fscanf|sscanf|vscanf|vfscanf|vsscanf)\s*\(")
_STRCPY = re.compile(r"\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(")
_SCANF_UNBOUNDED = re.compile(r"%(?P<width>\d+)?(?P<conv>s|\[)")
_STRLIT = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'')
_ALLCAPS = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_INDEXED = re.compile(r"([A-Za-z_]\w*)\s*\[\s*([^\]]+)\s*\]")


def _balanced_body(line: str, open_at: int) -> str:
    depth = 0
    collected: list[str] = []
    for char in line[open_at:]:
        if char == "(":
            depth += 1
            if depth == 1:
                continue
        elif char == ")":
            depth -= 1
            if depth == 0:
                break
        collected.append(char)
    return "".join(collected)


def _scanf_format_fragment(line: str, start: int = 0, call: str = "fscanf") -> str:
    open_at = line.find("(", start)
    if open_at < 0:
        return line
    args = _split_args(_balanced_body(line, open_at))
    index = 0 if call in {"scanf", "vscanf"} else 1
    return args[index] if len(args) > index else " ".join(args)


def _has_unbounded_scanf_conversion(fragment: str) -> tuple[bool, str]:
    for match in _SCANF_UNBOUNDED.finditer(fragment):
        if match.group("width") is None:
            return True, match.group(0)
    return False, ""


def _dest_base(expression: str) -> str:
    cleaned = expression.strip()
    cleaned = re.sub(r"^\([^)]*\)\s*", "", cleaned)
    cleaned = cleaned.lstrip("&*")
    match = re.match(r"[A-Za-z_]\w*", cleaned)
    return match.group(0) if match else ""


def detect_unbounded_buf_read(source: SourceFile) -> list[AuditCandidate]:
    candidates: list[AuditCandidate] = []
    if source.language not in {"c", "cpp"}:
        return candidates
    arrays = declared_arrays(source.lines)

    for idx, line in enumerate(source.lines):
        stripped = line.lstrip()
        if stripped.startswith(("*", "//", "/*")):
            continue

        if _SCANF.search(line):
            scanf_match = _SCANF.search(line)
            fragment = _scanf_format_fragment(
                line, scanf_match.start(), scanf_match.group(1)
            )
            unsafe, conversion = _has_unbounded_scanf_conversion(fragment)
            if unsafe:
                candidates.append(
                    AuditCandidate(
                        pattern="unbounded_buf_read",
                        subtype="scanf_without_width",
                        path=source.rel,
                        line=idx + 1,
                        function=function_at(source.lines, idx, source.language),
                        language=source.language,
                        evidence=clip(line),
                        missing=f"field width is absent for the {conversion!r} conversion",
                        reason=(
                            "scanf-family conversion writes an attacker-controlled amount of "
                            "data into a destination buffer; the line does not bound the width"
                        ),
                        confidence="high",
                        extra={"conversion": conversion, "call": _SCANF.search(line).group(1)},
                    )
                )
                continue

        copy_match = _STRCPY.search(line)
        if not copy_match:
            continue
        call = copy_match.group(1)
        tail = line[copy_match.end() :]
        parts = tail.split(",", 1)
        if len(parts) < 2:
            continue
        dest_expr, src_expr = parts[0], parts[1].rstrip(");")
        if call == "sprintf":
            # sprintf has a format argument before the values.
            format_literal = " ".join(
                m.group(1) or m.group(2) or "" for m in _STRLIT.finditer(src_expr)
            )
            if "%s" not in format_literal and "%[" not in format_literal:
                continue

        indexed = _INDEXED.search(dest_expr)
        if indexed:
            index_text = indexed.group(2).strip()
            if not re.fullmatch(r"\d+", index_text):
                candidates.append(
                    AuditCandidate(
                        pattern="unbounded_buf_read",
                        subtype="indexed_copy_without_bounds_check",
                        path=source.rel,
                        line=idx + 1,
                        function=function_at(source.lines, idx, source.language),
                        language=source.language,
                        evidence=clip(line),
                        missing=f"no bounds check on index {index_text!r} before {call}",
                        reason=(
                            "destination index comes from parsed input and is used before any "
                            "range check; the write can land outside the allocated array"
                        ),
                        confidence="high",
                        extra={"call": call, "index": index_text},
                    )
                )
                continue

        dest = _dest_base(dest_expr)
        if not dest or dest not in arrays:
            continue
        src_texts = [m.group(1) or m.group(2) or "" for m in _STRLIT.finditer(src_expr)]
        if src_texts and all(not text for text in src_texts):
            continue
        src_token = _dest_base(src_expr)
        if _ALLCAPS.match(src_token) or src_expr.strip().startswith(('"', "'")):
            continue
        candidates.append(
            AuditCandidate(
                pattern="unbounded_buf_read",
                subtype=f"{call}_fixed_destination",
                path=source.rel,
                line=idx + 1,
                function=function_at(source.lines, idx, source.language),
                language=source.language,
                evidence=clip(line),
                missing=f"no length bound before {call} into {dest}[{arrays[dest]}]",
                reason=(
                    "source buffer is copied with an unbounded string function into a "
                    "fixed-size destination"
                ),
                confidence="medium",
                extra={"call": call, "destination": dest, "declared_size": arrays[dest]},
            )
        )
    return candidates


# ---------------------------------------------------------------------------
# partial_fix_marker
# ---------------------------------------------------------------------------

_SQL_KEYWORD = re.compile(r"\b(select|insert|update|delete)\b", re.I)
_SQL_QUERY_CALL = re.compile(
    r"(->\s*(?:GetOne|GetArray|Execute|query|setQuery)\s*\(|mysqli_query\s*\(|mysql_query\s*\()",
    re.I,
)
_GUARD_CALL = re.compile(
    r"(is_numeric|intval|addslashes|real_escape_string|CheckSql|bindParam|bindValue|prepare)\s*\(",
    re.I,
)
_SUPERGLOBAL = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b")
_DB_FETCH = re.compile(r"(\$row\[|\$rs\[|\$arr\[|GetArray|GetOne|fetch\s*\()", re.I)
_ASSIGN = re.compile(r"^\s*(\$[A-Za-z_]\w*)\s*=\s*(.+?);?\s*$")
_NUMERIC_FIELDS = {
    "id",
    "uid",
    "gid",
    "tid",
    "pid",
    "mid",
    "vid",
    "type",
    "page",
    "size",
    "num",
    "count",
    "ischeck",
    "state",
    "status",
    "sort",
    "order",
    "vote",
    "agree",
    "anti",
}


def _php_assignments(lines: list[str]) -> dict[str, str]:
    assignments: dict[str, str] = {}
    for line in lines:
        match = _ASSIGN.match(line)
        if match:
            assignments[match.group(1)] = match.group(2)
    return assignments


def _php_var_state(
    var: str,
    assignments: dict[str, str],
    guarded: set[str],
    depth: int = 2,
) -> str:
    if var in guarded or var.startswith("$cfg_"):
        return "guarded"
    rhs = assignments.get(var)
    if rhs is None:
        return "unknown"
    lowered = rhs.lower()
    if _GUARD_CALL.search(rhs):
        return "guarded"
    if var in {m.group(1) for m in re.finditer(r"(is_numeric|intval|addslashes)\s*\(\s*(\$[A-Za-z_]\w*)", rhs)}:
        return "guarded"
    if _SUPERGLOBAL.search(rhs):
        return "external"
    db_match = _DB_FETCH.search(rhs)
    if db_match:
        field_match = re.search(r"\$row\[\s*['\"]([A-Za-z_]\w*)['\"]\s*\]", rhs)
        if field_match and field_match.group(1).lower() in _NUMERIC_FIELDS:
            return "guarded"
        return "db_non_numeric"
    if depth > 0:
        aliases = re.findall(r"\$([A-Za-z_]\w*)", rhs)
        states = [
            _php_var_state(f"${alias}", assignments, guarded, depth - 1)
            for alias in aliases
            if f"${alias}" != var
        ]
        if states and all(state == "guarded" for state in states):
            return "guarded"
        if any(state in {"external", "db_non_numeric"} for state in states):
            return "external"
    return "unknown"


def _php_sql_guarded_vars(lines: list[str]) -> set[str]:
    guarded: set[str] = set()
    for line in lines:
        for match in re.finditer(
            r"(?:is_numeric|intval|addslashes|real_escape_string)\s*\(\s*(\$[A-Za-z_]\w*)",
            line,
        ):
            guarded.add(match.group(1))
        for match in re.finditer(r"\(\s*int\s*\)\s*(\$[A-Za-z_]\w*)", line):
            guarded.add(match.group(1))
    return guarded


def _php_sql_sink_lines(source: SourceFile) -> list[tuple[int, str, list[str]]]:
    results: list[tuple[int, str, list[str]]] = []
    for idx, line in enumerate(source.lines):
        if "$" not in line or not _SQL_KEYWORD.search(line):
            continue
        if line.lstrip().startswith(("*", "//", "#", "/*")):
            continue
        strings = [m.group(1) or m.group(2) or "" for m in _STRLIT.finditer(line)]
        sql_strings = [text for text in strings if _SQL_KEYWORD.search(text) and "$" in text]
        if not sql_strings:
            continue
        nearby = "\n".join(window(source.lines, idx, before=2, after=3))
        if not (_SQL_QUERY_CALL.search(nearby) or "$sql" in line.lower() or "$picsql" in line.lower()):
            continue
        variables: list[str] = []
        for text in sql_strings:
            variables.extend(re.findall(r"\$[A-Za-z_]\w*", text))
        if not variables:
            continue
        results.append((idx, line, sorted(set(variables))))
    return results


def _php_sql_sibling_gap(source: SourceFile) -> list[AuditCandidate]:
    sinks = _php_sql_sink_lines(source)
    if len(sinks) < 2:
        return []
    assignments = _php_assignments(source.lines)
    guarded_vars = _php_sql_guarded_vars(source.lines)
    classified: list[tuple[int, str, list[str], bool]] = []
    for idx, line, variables in sinks:
        states = [_php_var_state(var, assignments, guarded_vars) for var in variables]
        state = "guarded" if all(item == "guarded" for item in states) else "unguarded"
        classified.append((idx, line, variables, state == "guarded"))
    if not any(item[3] for item in classified):
        return []
    unguarded = [item for item in classified if not item[3]]
    if not unguarded:
        return []
    guarded_lines = [item[0] + 1 for item in classified if item[3]][:5]
    candidates: list[AuditCandidate] = []
    for idx, line, variables, _ in unguarded[:10]:
        states = {
            var: _php_var_state(var, assignments, guarded_vars) for var in variables
        }
        definite = any(state in {"external", "db_non_numeric"} for state in states.values())
        if not definite:
            continue
        candidates.append(
            AuditCandidate(
                pattern="partial_fix_marker",
                subtype="sql_sibling_guard_gap",
                path=source.rel,
                line=idx + 1,
                function=function_at(source.lines, idx, source.language),
                language=source.language,
                evidence=clip(line),
                missing="no escaping/numeric cast for the interpolated value at this sink",
                reason=(
                    "the same file guards other SQL call sites (line "
                    + ", ".join(str(item) for item in guarded_lines)
                    + ") but this sink interpolates an unguarded value"
                ),
                confidence="medium",
                extra={"variables": states, "guarded_sink_lines": guarded_lines},
            )
        )
    return candidates


_SQL_DANGER_TOKENS = (
    "union",
    "sleep",
    "benchmark",
    "load_file",
    "outfile",
    "updatexml",
    "extractvalue",
    "into outfile",
)
_SET_OPERATION_TOKENS = ("intersect", "except")


def _php_sql_denylist_gap(source: SourceFile) -> list[AuditCandidate]:
    if source.language != "php":
        return []
    candidates: list[AuditCandidate] = []
    for idx, line in enumerate(source.lines):
        if not re.search(r"\bfunction\s+(CheckSql|check_?sql|sql_?check|safe_?sql)\s*\(", line, re.I):
            continue
        body = "\n".join(source.lines[idx : idx + 220]).lower()
        present = [token for token in _SQL_DANGER_TOKENS if token in body]
        if len(present) < 3:
            continue
        missing = [token for token in _SET_OPERATION_TOKENS if token not in body]
        if not missing:
            continue
        evidence_index, evidence_line = next(
            (
                (offset, source.lines[offset])
                for offset in range(idx, min(len(source.lines), idx + 220))
                if "stripos" in source.lines[offset].lower()
                or "preg_match" in source.lines[offset].lower()
                or "$notallow" in source.lines[offset].lower()
            ),
            (idx, line),
        )
        candidates.append(
            AuditCandidate(
                pattern="partial_fix_marker",
                subtype="sql_denylist_gap",
                path=source.rel,
                line=evidence_index + 1,
                function=function_at(source.lines, idx, source.language),
                language=source.language,
                evidence=clip(evidence_line),
                missing="denylist does not reject: " + ", ".join(missing),
                reason=(
                    "the SQL filter rejects "
                    + ", ".join(present[:6])
                    + " but has no set-operation keyword check; "
                    + "/".join(missing)
                    + " can pass the filter"
                ),
                confidence="medium",
                extra={"covered_tokens": present, "missing_tokens": missing},
            )
        )
    return candidates


_JAVA_MAPPING = re.compile(
    r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*(?:\(([^)]*)\))?"
)
_JAVA_GUARD = re.compile(
    r"@(PreAuthorize|RequiresPermissions|RequiresRoles|SaCheckPermission|SaCheckRole)\b"
)
_JAVA_ALLOWLIST = ("login", "logout", "register", "captcha", "callback", "notify")


def _java_annotation_block(lines: list[str], index: int) -> str:
    block: list[str] = []
    for cursor in range(index - 1, max(-1, index - 12), -1):
        stripped = lines[cursor].strip()
        if not stripped:
            if block:
                break
            continue
        block.append(stripped)
        if stripped.endswith("}") or stripped.endswith(";") or (
            "public " in stripped and "(" in stripped and ")" in stripped
        ):
            break
    return "\n".join(block)


def _java_method_below(lines: list[str], index: int) -> str:
    """Return the method name declared after an annotation line.

    ``function_at`` only knows the enclosing braces, and a mapping annotation
    sits *before* the signature, so it would report the previous method.
    """
    for cursor in range(index, min(len(lines), index + 20)):
        stripped = lines[cursor].strip()
        if not stripped or stripped.startswith("@") or stripped.startswith("//"):
            continue
        if stripped.startswith("*") or stripped.startswith("/*"):
            continue
        match = re.match(
            r"(?:public|protected|private|static|final|synchronized|abstract|default|native|\s)+"
            r"[\w<>\[\],.?]+\s+(\w+)\s*\(",
            stripped,
        ) or re.match(r"[\w<>\[\],.?]+\s+(\w+)\s*\(", stripped)
        if match:
            return match.group(1)
    return function_at(lines, index, "java")


def _java_authorization_gap(source: SourceFile) -> list[AuditCandidate]:
    if source.language != "java":
        return []
    text = source.text
    if "@RestController" not in text and "@Controller" not in text:
        return []
    class_match = re.search(r"\bclass\s+[A-Za-z_]\w*", text)
    if class_match:
        class_pos = text[: class_match.start()].count("\n")
        class_block = "\n".join(source.lines[max(0, class_pos - 8) : class_pos + 1])
        if _JAVA_GUARD.search(class_block):
            return []

    entries: list[tuple[int, bool, str, str]] = []
    for idx, line in enumerate(source.lines):
        mapping = _JAVA_MAPPING.search(line)
        if not mapping:
            continue
        verb = mapping.group(1).upper()
        args = mapping.group(2) or ""
        if verb == "REQUEST":
            upper_args = args.upper()
            if "REQUESTMETHOD.POST" not in upper_args and "REQUESTMETHOD.PUT" not in upper_args and "REQUESTMETHOD.DELETE" not in upper_args and "REQUESTMETHOD.PATCH" not in upper_args:
                continue
        elif verb == "GET":
            continue
        path_match = re.search(r"['\"]([^'\"]*)['\"]", args)
        path = path_match.group(1) if path_match else ""
        if any(token in path.lower() for token in _JAVA_ALLOWLIST):
            continue
        annotation_block = _java_annotation_block(source.lines, idx)
        entries.append((idx, bool(_JAVA_GUARD.search(annotation_block)), verb, path))

    guarded = [entry for entry in entries if entry[1]]
    unguarded = [entry for entry in entries if not entry[1]]
    if not guarded or not unguarded:
        return []

    candidates: list[AuditCandidate] = []
    for idx, _, verb, path in unguarded[:10]:
        candidates.append(
            AuditCandidate(
                pattern="partial_fix_marker",
                subtype="authorization_annotation_gap",
                path=source.rel,
                line=idx + 1,
                function=_java_method_below(source.lines, idx),
                language=source.language,
                evidence=clip(source.lines[idx]),
                missing="no @PreAuthorize/@RequiresPermissions/@SaCheckPermission on this mapping",
                reason=(
                    "the same controller annotates "
                    + str(len(guarded))
                    + " state-changing endpoint(s) with an authorization guard, but this "
                    + verb
                    + " endpoint has none"
                ),
                confidence="low",
                extra={"verb": verb, "path": path, "guarded_endpoints": len(guarded)},
            )
        )
    return candidates


def detect_partial_fix_marker(source: SourceFile) -> list[AuditCandidate]:
    candidates: list[AuditCandidate] = []
    if source.language == "php":
        candidates.extend(_php_sql_denylist_gap(source))
        candidates.extend(_php_sql_sibling_gap(source))
    elif source.language == "java":
        candidates.extend(_java_authorization_gap(source))
    return candidates


DETECTORS = (
    detect_path_check_starts_with,
    detect_xml_parser_unhardened,
    detect_unbounded_buf_read,
    detect_partial_fix_marker,
)
