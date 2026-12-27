"""Markdown scoping, structured field/section extraction, and doc evidence copying."""

from __future__ import annotations

import fnmatch
from pathlib import Path
import re
import shutil
from typing import Iterable

from vulnagent.delivery.constants import (
    BARE_VECTOR_RE,
    COMMIT_RE,
    CVSS_VECTOR_RE,
    CWE_NAMES,
    CWE_RE,
    EvidenceResult,
    FILE_LIKE_EXTS,
    HEADING_RE,
    IMAGE_TAG_RE,
    MAX_EVIDENCE_BYTES,
    MISSING,
    NON_IMAGE_PREFIXES,
    URL_RE,
    _repo_rel,
    _sha256,
    get_repo_root,
)


def _headings(lines: list[str]) -> list[tuple[int, int, str]]:
    out = []
    for idx, line in enumerate(lines):
        m = HEADING_RE.match(line)
        if m:
            out.append((idx, len(m.group(1)), m.group(2).strip()))
    return out


def section_scope(text: str, prefix: str) -> str:
    """Return the heading block whose title starts with ``prefix``."""
    if prefix == "*":
        return text
    lines = text.splitlines()
    heads = _headings(lines)
    for pos, (idx, level, title) in enumerate(heads):
        if title.startswith(prefix):
            end = len(lines)
            for nidx, nlevel, _ in heads[pos + 1:]:
                if nlevel <= level:
                    end = nidx
                    break
            return "\n".join(lines[idx:end])
    return ""


def heading_title(text: str, prefix: str) -> str:
    if prefix == "*":
        for _, _, title in _headings(text.splitlines()):
            return title
        return ""
    lines = text.splitlines()
    for _, _, title in _headings(lines):
        if title.startswith(prefix):
            return title
    return ""


def table_row_scope(text: str, token: str) -> str:
    """Return header + separator + the first data row whose first cell matches."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 2:
            continue
        first = cells[0].strip("* ").strip()
        if first.startswith(token):
            start = i
            while start > 0 and lines[start - 1].strip().startswith("|"):
                start -= 1
            header = lines[start:min(start + 2, len(lines))]
            return "\n".join(header + [s])
    return ""


def _table_value(text: str, keys: Iterable[str]) -> str:
    wanted = [k.strip("* ").rstrip(":：").strip() for k in keys]
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 2:
            continue
        first = cells[0].strip("* ").rstrip(":：").strip()
        matched = False
        for key in wanted:
            if first == key:
                matched = True
                break
            if first.startswith(key) and len(first) > len(key) and first[len(key)] in "（(":
                matched = True
                break
        if matched:
            value = cells[1].strip().strip("*").replace("`", "").strip()
            if value and value not in {"-", "—", "（留空）", "待填", "待定"}:
                return value
    return ""


def _body_after_heading(text: str, keywords: Iterable[str], limit: int = 3000) -> str:
    lines = text.splitlines()
    heads = _headings(lines)
    for pos, (idx, level, title) in enumerate(heads):
        if not any(k in title for k in keywords):
            continue
        end = len(lines)
        for nidx, nlevel, _ in heads[pos + 1:]:
            if nlevel <= level:
                end = nidx
                break
        body = "\n".join(lines[idx + 1:end]).strip()
        if body:
            return body[:limit]
    return ""


def _first_paragraph(text: str, limit: int = 600) -> str:
    para: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if (
            not s or s.startswith("#") or s.startswith("|") or s.startswith(">")
            or s.startswith("```") or set(s) <= set("-=*_ ")
        ):
            if para:
                break
            continue
        para.append(s)
        if len("\n".join(para)) >= limit:
            break
    if not para:
        for line in text.splitlines():
            s = line.strip()
            if s.startswith(">"):
                q = s.lstrip("> ").strip()
                if q:
                    para.append(q)
                    if len("\n".join(para)) >= limit:
                        break
    return "\n".join(para)[:limit]


def _first_code_block(text: str) -> tuple[str, str]:
    blocks = list(re.finditer(r"```([A-Za-z0-9_+-]*)\n(.*?)```", text, re.S))
    if not blocks:
        return "", ""
    for m in blocks:
        lang = (m.group(1) or "").strip()
        body = m.group(2).strip()
        if not body:
            continue
        if lang and lang.lower() not in {"text", "txt"}:
            return lang, body
        if "\n" in body or len(body) >= 60:
            return lang or "text", body
    m0 = blocks[0]
    return m0.group(1) or "text", m0.group(2).strip()


def _clean_title(raw: str) -> str:
    s = raw.strip()
    s = re.sub(r"^#+\s*", "", s)
    s = re.sub(r"^[\d]+(\.[\d]+)*[.、)]?\s*", "", s)
    s = s.replace("**", "").replace("`", "")
    s = re.sub(r"^条目[一二三四五六七八九十\d]+(?:（[^）]*）|\([^)]*\))?[：:]\s*", "", s)
    s = re.sub(
        r"^(?:CNVD|CNNVD)\s*(?:字段粘贴版|提交字段|通用型漏洞报送表单|事件型漏洞提交表单)"
        r"(?:（[^）]*）|\([^)]*\))?[：:—\-]*\s*",
        "",
        s,
    )
    s = re.sub(r"\s*[—-]+\s*真实请求验证报告$", "", s)
    s = re.sub(r"\s+", " ", s).strip(" -—:：")
    return s


def _normalize_cvss_vector(vec: str) -> str:
    return re.sub(r"^CVSS:3\.[01]/", "", vec.strip())


def _score_near_vector(line: str) -> str:
    patterns = (
        r"(?<![.\d])(\d\.\d|10\.0)(?![.\d])\s*[（(][^）)\n]{0,30}(?:CVSS:3\.[01]/)?AV:[NALP]/",
        r"(?:CVSS:3\.[01]/)?AV:[NALP]/[^\n]{10,80}?=\s*\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
        r"(?:CVSS:3\.[01]/)?AV:[NALP]/[^\n]{10,80}?(?:约\s*|\|\s*)\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
        r"CVSS\s*3\.[01][^\n]{0,35}?\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
    )
    for pat in patterns:
        m = re.search(pat, line)
        if m:
            return m.group(1)
    return ""


def _pick_cvss(text: str) -> str:
    for line in text.splitlines():
        vm = CVSS_VECTOR_RE.search(line) or BARE_VECTOR_RE.search(line)
        if vm:
            sc = _score_near_vector(line)
            if sc:
                return f"{sc}({_normalize_cvss_vector(vm.group(0))})"

    vector = CVSS_VECTOR_RE.search(text) or BARE_VECTOR_RE.search(text)
    score = ""
    score_patterns = (
        r"CVSS\s*3\.[01][^\n]{0,35}?\**(?<![.\d])(\d\.\d|10\.0)\**(?![.\d])",
        r"(?<![.\d])(\d\.\d|10\.0)(?![.\d])\s*\**\s*(?:→|->)\s*\**\s*(?:Critical|High|Medium|Low|严重|高危|中危|低危)",
        r"(?<![.\d])(\d\.\d|10\.0)(?![.\d])\s*[（(]\s*(?:CVSS:3\.[01]/)?AV:[NALP]/",
    )
    for pat in score_patterns:
        m = re.search(pat, text)
        if m:
            score = m.group(1)
            break

    if vector and score:
        return f"{score}({_normalize_cvss_vector(vector.group(0))})"
    if vector:
        return f"{_normalize_cvss_vector(vector.group(0))}（分值：{MISSING}）"
    if score:
        return f"{score}（向量：{MISSING}）"
    cvss_row = _table_value(text, ["CVSS", "CVSS 3.1", "CVSS 向量/分值"])
    if cvss_row and any(k in cvss_row for k in ("未评分", "未填写", "未给正式评分")):
        return "未评分（原文）"
    if any(k in text for k in ("未评分", "未编造 CVSS", "不含 CVSS", "未填写 CVSS")):
        return "未评分（原文）"
    return MISSING


def _pick_cwe(text: str) -> str:
    ids = CWE_RE.findall(text)
    if not ids:
        return MISSING
    uniq: list[str] = []
    for item in ids:
        if item not in uniq:
            uniq.append(item)
    return " / ".join(uniq[:4])


def _format_cwe_display(raw: str) -> str:
    if not raw or MISSING in raw:
        return raw or MISSING
    parts = [p.strip() for p in raw.split("/") if p.strip()]
    out: list[str] = []
    for part in parts:
        m = CWE_RE.fullmatch(part)
        if m and part in CWE_NAMES:
            out.append(f"{part} : {CWE_NAMES[part]}")
        else:
            out.append(part)
    return " / ".join(out) if out else raw


def _format_product_display(fields: dict) -> str:
    product = fields.get("产品") or MISSING
    vendor = fields.get("厂商") or MISSING
    if product == MISSING:
        return MISSING
    if vendor == MISSING or not vendor.strip():
        return product
    v_clean = vendor.strip()
    p_clean = product.strip()
    if v_clean.casefold() == p_clean.casefold():
        return p_clean
    if p_clean.startswith(v_clean + " :") or p_clean.startswith(v_clean + ":"):
        return p_clean
    return f"{v_clean} : {p_clean}"


def _looks_like_repo_slug(slug: str) -> bool:
    if "/" not in slug or slug.startswith("/") or ".." in slug:
        return False
    owner, repo = slug.split("/", 1)
    if not owner or not repo or "/" in repo:
        return False
    lower = slug.lower()
    if any(lower.endswith(ext) for ext in FILE_LIKE_EXTS):
        return False
    return True


def _pick_url(text: str) -> str:
    named_patterns = (
        r"(?:\bGitHub|\bGitlab|\brepo|仓库|目标)\s*(?:组织|仓库)?\s*[：:]\s*[`\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
        r"(?:\bGitHub|\bGitlab|GitHub\s*仓库|Gitlab\s*仓库|仓库)\s+[`\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
    )
    for pat in named_patterns:
        for m in re.finditer(pat, text):
            slug = m.group(1).rstrip(".,;:，。；、")
            if _looks_like_repo_slug(slug):
                return f"https://github.com/{slug}"

    preferred = re.compile(
        r"github\.com|gitlab\.com|gitee\.com|sourceforge\.net|bitbucket\.org"
    )
    candidates: list[str] = []
    for match in URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:，。；、")
        if preferred.search(url):
            candidates.append(url)
    for url in candidates:
        if re.search(r"(?:github|gitlab|gitee)\.com/[^/]+/[^/]+(?:\.git)?$", url):
            return url
    if candidates:
        return candidates[0]

    skip_hosts = (
        "127.0.0.1", "localhost", "example.test", "example.invalid",
        "nvd.nist.gov", "cve.org", "sentinelone.com", "apache.org",
    )
    ref_cell = _table_value(text, ["参考链接", "官网", "项目地址", "网址", "官方地址"])
    for search_text in (ref_cell, text):
        if not search_text:
            continue
        for match in URL_RE.finditer(search_text):
            url = match.group(0).rstrip(".,;:，。；、")
            if not any(h in url.lower() for h in skip_hosts):
                if search_text is ref_cell or "官网" in text:
                    return url
    return MISSING


def _first_clean_line(text: str) -> str:
    for line in text.splitlines():
        s = line.strip().lstrip("-* ").strip()
        if s and not s.startswith(">"):
            return s.replace("`", "").replace("**", "").strip()
    return ""


def _pick_version(text: str) -> str:
    value = _table_value(
        text, ["受影响版本", "影响版本", "产品版本", "版本", "受影响版本区间", "最新版本状态"]
    )
    if value:
        return value
    headed = _first_clean_line(_heading_value(text, ("产品版本", "受影响版本", "影响版本")))
    if headed:
        return headed
    inline = re.search(
        r"(?:^|\n)\s*(?:[-*]\s*)?\**(?:审计版本|受影响版本|影响版本)\**[：:]\s*([^\n]+)",
        text,
    )
    if inline:
        val = inline.group(1).replace("`", "").replace("**", "").strip()
        if val:
            return val
    commit_labeled = re.search(r"\bcommit\s+[`'\"]?([0-9a-f]{7,40})[`'\"]?", text, re.I)
    if commit_labeled:
        return f"commit {commit_labeled.group(1)}"
    m = COMMIT_RE.search(text)
    if m:
        return m.group(0)
    tagged = re.search(r"\b[Vv]\d+(?:\.\d+){1,3}\b", text)
    if tagged:
        return tagged.group(0)
    skip_prefix = re.compile(
        r"(?:CVSS|clang|GCC|LLVM|JDK|Python|PHP|MySQL|Redis|Spring|Temurin|Java|HTTP|HttpClient)\s*$",
        re.I,
    )
    for semver in re.finditer(r"\b\d+\.\d+\.\d+(?:[.-][A-Za-z0-9._-]+)?\b", text):
        before = text[max(0, semver.start() - 24):semver.start()]
        if not skip_prefix.search(before):
            return semver.group(0)
    return MISSING


def _pick_source_kind(text: str) -> str:
    if any(k in text for k in ("已知编号", "已知 CVE", "已知CVE", "不是新漏洞", "这不是新漏洞")):
        return "已知编号未修复"
    value = _table_value(text, ["是否原创", "原创性"])
    if value:
        if "是" in value and "否" in value:
            return "原创（部分条目否定，见原文）"
        if value.startswith("否"):
            return "已知编号未修复"
        if value.startswith("是"):
            return "原创"
    if "原创性" in text and "否" in text:
        return "原创（部分条目否定，见原文）"
    if any(k in text for k in ("修复不完整", "补丁绕过残留", "已知漏洞（")):
        return "已知编号未修复"
    if any(k in text for k in ("基于本机源码审计", "本机源码审计 + 自建", "本机源码审计与本地")):
        return "原创"
    return MISSING


def _looks_like_docker_image(cand: str) -> bool:
    if ":" not in cand:
        return False
    name, tag = cand.rsplit(":", 1)
    if not name or not tag or tag.isdigit():
        return False
    lower_name = name.lower()
    if any(lower_name.endswith(ext) for ext in FILE_LIKE_EXTS):
        return False
    prefix = lower_name.split("/", 1)[0]
    if prefix in NON_IMAGE_PREFIXES or prefix.isdigit():
        return False
    return True


def _pick_docker_doc(text: str) -> str:
    explicit = _table_value(text, ["Docker", "镜像"])
    if explicit:
        return explicit
    for line in text.splitlines():
        if not any(k in line for k in ("测试环境", "运行环境", "镜像", "Docker", "容器")):
            continue
        for m in IMAGE_TAG_RE.finditer(line):
            cand = m.group(1)
            if _looks_like_docker_image(cand):
                return f"{cand}（镜像 sha256：{MISSING}）"
    if any(k in text for k in (
        "本地 Docker", "本机 Docker", "Docker Desktop", "环境：Docker",
        "Linux 容器", "容器内构建", "<MYSQL_CONTAINER>", "<PHP_IMAGE>",
    )):
        return f"本地 Docker 容器（见 §3.1；镜像 sha256：{MISSING}）"
    if any(k in text for k in ("Windows、JDK", "JDK 8", "JDK 24")):
        return "无（本机非 Docker 环境，见 §3.1）"
    return MISSING


def _strip_fences(text: str) -> str:
    if "```" not in text:
        return text.strip()
    text = re.sub(r"^```[A-Za-z0-9_+-]*\s*$", "", text, flags=re.M)
    return text.replace("```", "").strip()


def _heading_value(text: str, keywords: Iterable[str]) -> str:
    body = _body_after_heading(text, keywords, limit=1200)
    return _strip_fences(body) if body else ""


def _derive_title(doc_text: str, unit_scope: str, prefix: str, product: str,
                  vuln_type: str) -> str:
    named = _heading_value(doc_text, ("漏洞名称",))
    if named:
        return _clean_title(named.splitlines()[0]) or MISSING
    if prefix != "*":
        return _clean_title(heading_title(doc_text, prefix)) or MISSING
    name = _table_value(doc_text, ["漏洞名称"])
    if name:
        return _clean_title(name)
    h1 = heading_title(doc_text, "*") if doc_text.lstrip().startswith("#") else ""
    h1_clean = _clean_title(h1)
    if h1_clean and not any(k in h1_clean for k in ("表单", "提交", "报送", "成品值")):
        return h1_clean
    if "—" in h1_clean:
        tail = h1_clean.split("—")[-1].strip()
        if tail:
            return tail
    if product != MISSING and vuln_type != MISSING:
        return f"{product} {vuln_type}"
    if product != MISSING:
        return product
    return h1_clean or MISSING


def _infer_vuln_type_fallback(ctx: str, cwe: str, title: str = "") -> str:
    if cwe != MISSING:
        names = [CWE_NAMES[c] for c in CWE_RE.findall(cwe) if c in CWE_NAMES]
        if names:
            uniq = list(dict.fromkeys(names))
            return " / ".join(uniq[:3])
    keyword_map = (
        ("认证绕过", "认证绕过 / 访问控制不当"),
        ("权限缺失", "缺失授权 / 越权访问"),
        ("水平越权", "水平越权 / 权限绕过"),
        ("SQL 注入", "SQL 注入"),
        ("SQL注入", "SQL 注入"),
        ("SSRF", "服务端请求伪造（SSRF）"),
        ("路径穿越", "路径穿越 / 任意文件写"),
    )
    for scope in (title, ctx):
        if not scope:
            continue
        for token, label in keyword_map:
            if token in scope:
                return label
    return MISSING


def _vendor_from_url(url: str) -> str:
    m = re.match(r"https?://(?:github|gitlab|gitee)\.com/([^/]+)/[^/]+", url)
    return m.group(1) if m else ""


def extract_fields(doc_text: str, unit_scope: str, prefix: str,
                   context_scopes: list[str]) -> dict[str, str]:
    ctx = "\n".join([unit_scope] + context_scopes)
    product = _table_value(
        ctx,
        ["产品名称", "影响产品", "产品", "产品/组件", "涉事单位", "影响对象", "所属产品"],
    )
    if not product:
        product = _first_clean_line(_heading_value(ctx, ("产品名称", "影响产品")))
    if not product:
        m = re.search(r"目标\s*[：:]\s*[`\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", ctx)
        if m:
            product = m.group(1)
    if not product:
        ver_raw = _table_value(ctx, ["影响版本", "受影响版本"])
        m = re.match(r"^([A-Za-z][A-Za-z0-9_.-]{1,40})\s+v?\d+\.\d+", ver_raw)
        if m:
            product = m.group(1)
    if not product:
        m = re.search(r"\borg\.[A-Za-z0-9_.]+(?::[A-Za-z0-9_.-]+)?", ctx)
        product = m.group(0) if m else MISSING

    vuln_type = _table_value(ctx, ["漏洞类型", "缺陷类型", "类型", "存在"])
    if not vuln_type:
        raw_vt = _heading_value(unit_scope, ("漏洞类型", "缺陷类型"))
        if raw_vt:
            vt_lines = [
                ln.strip().lstrip("-* ").strip()
                for ln in raw_vt.splitlines()
                if ln.strip() and not ln.strip().startswith(">")
            ]
            vuln_type = "；".join(vt_lines[:2])[:200]

    vendor = _table_value(ctx, ["厂商", "厂商名称", "厂商主体", "公司"])
    if not vendor:
        cand_vendor = _first_clean_line(_heading_value(ctx, ("厂商 /", "厂商名称", "厂商主体")))
        if not cand_vendor:
            cand_vendor = _first_clean_line(_heading_value(ctx, ("厂商",)))
        if cand_vendor and "](" not in cand_vendor and "。" not in cand_vendor and len(cand_vendor) <= 100:
            vendor = cand_vendor
    url = _pick_url(ctx)
    if not vendor and url != MISSING:
        vendor = _vendor_from_url(url)

    version = _pick_version(ctx)
    cwe = _pick_cwe(ctx)
    title = _derive_title(doc_text, unit_scope, prefix, product, vuln_type or MISSING)
    if not vuln_type:
        vuln_type = _infer_vuln_type_fallback(ctx, cwe, title)

    fields = {
        "产品": product,
        "厂商": vendor or MISSING,
        "网址": url,
        "CVSS": _pick_cvss(ctx),
        "CWE": cwe,
        "模型": _table_value(ctx, ["模型", "模型id", "模型 ID"]) or MISSING,
        "Docker": _pick_docker_doc(ctx),
        "受影响版本": version,
        "漏洞类型": vuln_type or MISSING,
        "来源": _pick_source_kind(ctx),
    }
    fields["标题"] = title
    return fields


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit]
    idx = max(cut.rfind("。"), cut.rfind("\n"))
    if idx > limit // 2:
        cut = cut[: idx + 1]
    return cut.rstrip() + "\n\n……（原文截断，完整内容见原始材料）"


def _human_text(raw: str) -> str:
    items: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("|") and s.count("|") >= 3:
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells if c):
                continue
            cells = [c for c in cells if c]
            if cells:
                items.append("- " + "：".join(cells[:2]))
            continue
        items.append(s if s.startswith("-") else "- " + s)
    return "\n".join(items[:10])


def extract_sections(doc_text: str, unit_scope: str) -> dict[str, str]:
    desc = _body_after_heading(unit_scope, ("漏洞描述", "描述", "简述"), limit=1600)
    desc = _strip_fences(desc)
    if not desc:
        desc = _body_after_heading(
            unit_scope, ("结论", "摘要", "一句话", "等级词", "危害", "影响说明"), limit=1200
        )
        desc = _strip_fences(desc)
    if not desc:
        desc = _first_paragraph(_strip_fences(unit_scope), 900)
    desc = _truncate(desc, 1600)
    principle = _body_after_heading(
        unit_scope, ("漏洞原理", "根因", "原理", "代码定位", "成因"), limit=4000
    )
    principle = _strip_fences(principle)
    if not principle:
        principle = desc
    principle = _truncate(principle, 4000)
    chain = ""
    for line in principle.splitlines():
        s = line.strip()
        if s.startswith("|") or len(s) > 300:
            continue
        if "->" in s or "→" in s:
            chain = s
            break
    lang, code = _first_code_block(unit_scope)
    env = _body_after_heading(unit_scope, ("测试环境", "复现环境", "环境"), limit=2000)
    if not env:
        env_lines = []
        for raw in unit_scope.splitlines():
            line = raw.strip()
            if not line or line.startswith("|") or line.startswith("```"):
                continue
            if re.match(
                r"^(?:[-*]\s*)?(?:环境|版本|镜像|JDK|Docker|容器|操作系统|运行环境|实测环境|测试环境)[：:]"
                r"|^实测版本[：:]|^运行[:：]",
                line,
            ) or (
                line.startswith(">")
                and ("自建实例" in line or "环境" in line)
                and len(line) <= 200
            ):
                env_lines.append(line.lstrip("> ").strip())
        if not env_lines:
            for raw in unit_scope.splitlines():
                line = raw.strip()
                if not line.startswith("-") or "**" in line or len(line) > 140:
                    continue
                if re.search(r"运行状态|JDK|镜像|版本[：:]", line):
                    env_lines.append(line)
        env = "\n".join(env_lines[:10])
    steps = _body_after_heading(
        unit_scope, ("复现", "验证步骤", "验证过程", "触发", "利用步骤", "攻击步骤", "命令", "实测结果"),
        limit=3000,
    )
    steps = _truncate(_strip_fences(steps), 3000)
    human = _body_after_heading(unit_scope, ("人工介入",), limit=800)
    if not human:
        human_lines = []
        method = _table_value(unit_scope, ["发现方式"])
        if method:
            human_lines.append(f"发现与复现方式：{method}")
        for ln in unit_scope.splitlines():
            s = ln.strip()
            if s.startswith("#") or s.startswith("|") or "标记图例" in s:
                continue
            if re.search(r"人工介入|需用户本人|需你本人|人工确认|人工补全|手动|测试者按产品", s):
                human_lines.append(s)
        human = "\n".join(human_lines[:8])
    return {
        "description": desc,
        "principle": principle,
        "chain": chain,
        "code_lang": lang,
        "code": code,
        "environment": env,
        "steps": steps,
        "human": _human_text(human),
    }


def _merge_secondary_fields(primary: dict[str, str], secondary: dict[str, str]) -> None:
    """Fill only missing (or partial) primary fields from a secondary doc."""
    for key in ("产品", "厂商", "网址", "CWE", "模型", "Docker", "受影响版本", "漏洞类型", "来源"):
        cur = primary.get(key, MISSING)
        cand = secondary.get(key, MISSING)
        if not cand or cand == MISSING:
            continue
        if cur == MISSING or (key == "Docker" and MISSING in cur and MISSING not in cand):
            primary[key] = cand

    cur_cvss = primary.get("CVSS", MISSING)
    cand_cvss = secondary.get("CVSS", MISSING)
    if cand_cvss and cand_cvss != MISSING:
        if cur_cvss == MISSING:
            primary["CVSS"] = cand_cvss
        elif MISSING in cur_cvss and MISSING not in cand_cvss and cand_cvss != "未评分（原文）":
            primary["CVSS"] = cand_cvss


def _merge_secondary_sections(primary: dict[str, str], secondary: dict[str, str]) -> None:
    """Only borrow shared operational sections (never another vuln's code/chain)."""
    for key in ("environment", "steps", "human"):
        if not primary.get(key) and secondary.get(key):
            primary[key] = secondary[key]


def iter_spec_files(spec: dict) -> Iterable[Path]:
    """Yield the on-disk files selected by one registry evidence spec."""
    repo_root = get_repo_root()
    for item in spec.get("evidence", []):
        src = (repo_root / item["path"]).resolve()
        include = item.get("include") or ["*"]
        if src.is_file():
            candidates = [src]
        elif src.is_dir():
            candidates = sorted(p for p in src.rglob("*") if p.is_file())
        else:
            continue
        for path in candidates:
            rel = path.name if src.is_file() else str(path.relative_to(src))
            if any(
                fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(path.name, pat)
                for pat in include
            ):
                yield path


def copy_evidence(specs: list[dict], dest_root: Path) -> EvidenceResult:
    repo_root = get_repo_root()
    result = EvidenceResult()
    for spec in specs:
        src = (repo_root / spec["path"]).resolve()
        dest_sub = spec.get("dest", "")
        if not src.exists():
            result.skipped.append({
                "source": spec["path"], "reason": "path missing on disk", "bytes": 0,
            })
            continue
        for path in iter_spec_files({"evidence": [spec]}):
            rel = path.name if src.is_file() else str(path.relative_to(src))
            size = path.stat().st_size
            rel_dest = Path(dest_sub) / rel if dest_sub else Path(rel)
            if size > MAX_EVIDENCE_BYTES:
                result.skipped.append({
                    "source": _repo_rel(path),
                    "reason": f"larger than {MAX_EVIDENCE_BYTES} bytes",
                    "bytes": size,
                })
                continue
            target = dest_root / rel_dest
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
            result.copied.append({
                "dest": str(rel_dest).replace("\\", "/"),
                "source": _repo_rel(path),
                "bytes": size,
                "sha256": _sha256(target),
            })
    result.copied.sort(key=lambda item: item["dest"])
    result.skipped.sort(key=lambda item: item["source"])
    return result


def collect_log_highlights(paths: list[Path], limit: int = 8) -> list[str]:
    pattern = re.compile(
        r"EXISTS=true|rc=\d+|判定[：:]|CONFIRMED|PASS|FAIL|flag|ASan|AddressSanitizer"
        r"|stack-buffer-overflow|heap-buffer-overflow|heap-use-after-free|Segmentation fault"
    )
    hits: list[str] = []
    for path in paths:
        if path.suffix.lower() not in {".txt", ".out", ".log", ".md"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if pattern.search(line):
                hits.append(f"- `{path.name}`: {line.strip()[:220]}")
                break
        if len(hits) >= limit:
            break
    return hits


def doc_result_lines(spec: dict, doc_scope: str, limit: int = 8) -> list[str]:
    lines = collect_log_highlights(list(iter_spec_files(spec)), limit=limit)
    for raw in doc_scope.splitlines():
        line = raw.strip()
        if not line or line.startswith("```") or line.startswith("|"):
            continue
        if "可直接填" in line or "需你本人" in line:
            continue
        if re.search(
            r"EXISTS=true|\b3/3\b|结论[：:]|未修复|已实测通过|CONFIRMED|\bPASS\b|\bFAIL\b",
            line,
        ):
            display = re.sub(r"^[-*]\s+", "", line)
            lines.append(f"- 原文：{display[:220]}")
            if len(lines) >= limit:
                break
    seen: list[str] = []
    for item in lines:
        if item not in seen:
            seen.append(item)
    return seen[:limit]
