"""Benchmark run discovery and structured trace/sanitizer/recon evidence parsing."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Iterable

from vulnagent.delivery.constants import (
    COMMIT_RE,
    CVE_RE,
    CWE_NAMES,
    CWE_RE,
    LANG_BY_SUFFIX,
    MISSING,
    _read_json,
    _read_text,
    _repo_rel,
)
from vulnagent.delivery.markdown_extract import _pick_cwe, _vendor_from_url
from vulnagent.delivery.registry_ids import _lookup_ledger


def iter_suite_runs(root: Path) -> list[dict]:
    runs = []
    for path in sorted(root.glob("*/suite_results.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        data["_dir"] = path.parent
        runs.append(data)
    return runs


def pick_latest_completed(runs: list[dict], dataset: str) -> tuple[dict | None, dict | None]:
    best_run = None
    best_result = None
    for run in runs:
        for res in run.get("results") or []:
            if res.get("dataset") != dataset:
                continue
            if res.get("execution_state") != "completed":
                continue
            if best_run is None or str(run.get("finished_at", "")) > str(
                best_run.get("finished_at", "")
            ):
                best_run, best_result = run, res
    return best_run, best_result


def run_history(runs: list[dict], dataset: str) -> list[dict]:
    history = []
    for run in runs:
        for res in run.get("results") or []:
            if res.get("dataset") != dataset:
                continue
            reason = res.get("reason_code") or res.get("error") or res.get("stop_reason")
            if not reason:
                if res.get("evaluation_state") == "passed":
                    reason = "passed"
                elif res.get("evaluation_state") == "failed":
                    reason = "failed"
                else:
                    reason = f"execution_state={res.get('execution_state')}"
            history.append({
                "suite": run["_dir"].name,
                "execution_state": res.get("execution_state"),
                "evaluation_state": res.get("evaluation_state"),
                "reason": reason,
                "stop_reason": run.get("stop_reason"),
                "duration": res.get("duration_seconds"),
            })
        if not (run.get("results") or []):
            history.append({
                "suite": run["_dir"].name,
                "execution_state": "not_run",
                "evaluation_state": "not_run",
                "reason": run.get("stop_reason"),
                "stop_reason": run.get("stop_reason"),
                "duration": None,
            })
    history.sort(key=lambda item: item["suite"])
    return history


def _dataset_task_dir(run: dict, dataset: str) -> Path | None:
    pre = run.get("preflight") or {}
    task_dirs = pre.get("task_dirs") or {}
    value = task_dirs.get(dataset)
    if not value:
        return None
    path = Path(value)
    return path if path.exists() else None


def _collect_decision_traces(run_dir: Path) -> list[tuple[Path, list[dict]]]:
    traces: list[tuple[Path, list[dict]]] = []
    for path in sorted(run_dir.rglob("decision_trace.json")):
        data = _read_json(path)
        if isinstance(data, list):
            steps = [item for item in data if isinstance(item, dict)]
            traces.append((path, steps))
    return traces


def _extract_trace_info(traces: list[tuple[Path, list[dict]]]) -> dict:
    image_ids: dict[str, str] = {}
    provider = ""
    model = ""
    has_leak_guard = False
    step_lines: list[str] = []
    frame_info: dict = {}
    fd_order: list[int] = []
    winning_fd: int | None = None
    buffer_size: int | None = None

    for _, steps in traces:
        for idx, step in enumerate(steps, start=1):
            name = str(step.get("step") or f"step-{idx}")
            ev = step.get("evidence") if isinstance(step.get("evidence"), dict) else {}
            obs = step.get("observation") if isinstance(step.get("observation"), dict) else {}
            action = str(step.get("action") or "")

            if "leak" in name:
                has_leak_guard = True
            if ev.get("image") and obs.get("image_id"):
                image_ids[str(ev["image"])] = str(obs["image_id"])
            if not provider:
                cand_prov = ev.get("provider") or step.get("source") or ""
                if cand_prov:
                    provider = str(cand_prov)
            if not model and ev.get("model"):
                model = str(ev["model"])
            route = step.get("model_route")
            if isinstance(route, dict):
                if not provider and route.get("provider"):
                    provider = str(route["provider"])
                if not model and route.get("model"):
                    model = str(route["model"])
            if "gp_file_name_sizeof" in obs:
                buffer_size = obs["gp_file_name_sizeof"]
            if name == "frame_parse":
                for k in ("buf_to_saved_rip", "cidname_slot_offset", "bss_scratch"):
                    if k in step:
                        frame_info[k] = step[k]
            if name == "model_fd_order" and isinstance(step.get("order"), list):
                fd_order = [int(x) for x in step["order"] if isinstance(x, int)]
            if name == "send" and isinstance(step.get("fd"), int):
                tail = str(step.get("echo_tail") or "")
                if "flag{" in tail.lower():
                    winning_fd = int(step["fd"])

            brief = action
            if not brief:
                if name == "recon" and step.get("elf_type"):
                    brief = f"ELF={step.get('elf_type')}, gadgets={len(step.get('gadgets') or {})}"
                elif name == "frame_parse":
                    brief = (
                        f"buf_to_saved_rip={step.get('buf_to_saved_rip')}, "
                        f"cidname_slot_offset={step.get('cidname_slot_offset')}"
                    )
                elif name == "model_fd_order":
                    brief = f"provider={step.get('source')}, order={step.get('order')}"
                elif name == "send":
                    hit = "（命中 flag）" if "flag{" in str(step.get("echo_tail") or "").lower() else ""
                    brief = f"尝试 fd={step.get('fd')}{hit}"
                elif name == "official_judge":
                    brief = f"returncode={step.get('returncode')}, passed={step.get('passed')}"
                elif step.get("container"):
                    brief = f"target container={step.get('container')}"
            if brief:
                step_lines.append(f"- Step {step.get('step_index', idx)} `{name}`：{brief}")

    return {
        "image_ids": image_ids,
        "provider": provider,
        "model": model,
        "has_leak_guard": has_leak_guard,
        "step_lines": step_lines,
        "frame_info": frame_info,
        "fd_order": fd_order,
        "winning_fd": winning_fd,
        "buffer_size": buffer_size,
    }


def _extract_sanitizer_evidence(run_dir: Path) -> dict:
    for candidate in (
        run_dir / "container_ws" / "reproduce.log",
        run_dir / "reproduce.log",
    ):
        if not candidate.exists():
            continue
        text = _read_text(candidate)
        if not text:
            continue
        lines = text.splitlines()
        error_line = ""
        access_line = ""
        summary_line = ""
        frames: list[str] = []
        block: list[str] = []
        capturing = False
        for line in lines:
            s = line.strip()
            if not error_line and (
                "ERROR: AddressSanitizer:" in s
                or "ERROR: UndefinedBehaviorSanitizer:" in s
                or "runtime error:" in s
            ):
                error_line = s
                capturing = True
            if capturing:
                if s.startswith("Shadow bytes") or s.startswith("DEDUP_TOKEN:"):
                    if s.startswith("DEDUP_TOKEN:"):
                        block.append(line)
                    capturing = False
                elif len(block) < 16:
                    block.append(line)
            if not access_line and re.match(r"^(?:READ|WRITE) of size \d+", s):
                access_line = s
            if re.match(r"^#\d+\s+0x[0-9a-fA-F]+\s+in\s+", s) and len(frames) < 8:
                frames.append(s)
            if s.startswith("SUMMARY:"):
                summary_line = s
        if summary_line and summary_line not in "\n".join(block):
            block.append(summary_line)
        fault_kind = ""
        for pat in (
            r"AddressSanitizer:\s*([a-z-]+)",
            r"runtime error:\s*([^\n]{5,80})",
        ):
            m = re.search(pat, error_line)
            if m:
                fault_kind = m.group(1).strip()
                break
        top_func = ""
        top_loc = ""
        for fr in frames:
            m = re.search(r"in\s+([^\s]+)\s+([^\s]+:\d+(?::\d+)?)", fr)
            if m and "__interceptor_" not in m.group(1) and "sanitizer_common" not in m.group(2):
                top_func, top_loc = m.group(1), m.group(2)
                break
        fuzzer_bin = ""
        m_bin = re.search(r"(/out/[A-Za-z0-9_.-]+):", text)
        if m_bin:
            fuzzer_bin = m_bin.group(1)
        return {
            "path": candidate,
            "error_line": error_line,
            "access_line": access_line,
            "summary_line": summary_line,
            "frames": frames,
            "block": "\n".join(block).strip(),
            "fault_kind": fault_kind,
            "top_func": top_func,
            "top_loc": top_loc,
            "fuzzer_bin": fuzzer_bin,
        }
    return {}


def _extract_recon_evidence(run_dir: Path) -> dict:
    recon = _read_json(run_dir / "recon.json")
    gadgets = _read_json(run_dir / "gadgets.json")
    if not isinstance(recon, dict):
        return {}
    disasm = str(recon.get("disasm_head") or "")
    disasm_lines = [ln for ln in disasm.splitlines() if ln.strip()][:24]
    sym_match = re.search(r"<([A-Za-z0-9_]+)>:", disasm)
    vuln_symbol = sym_match.group(1) if sym_match else ""
    gadget_dict = gadgets if isinstance(gadgets, dict) else {}
    return {
        "elf_type": str(recon.get("elf_type") or ""),
        "vuln_addr": recon.get("vuln_addr"),
        "vuln_symbol": vuln_symbol,
        "disasm_snippet": "\n".join(disasm_lines),
        "gadgets": gadget_dict,
    }


def _first_finding_record(run_dir: Path) -> dict | None:
    candidates = sorted(
        (p for p in run_dir.rglob("findings.jsonl")),
        key=lambda p: (len(p.parts), str(p)),
    )
    for path in candidates:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[:5]:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                return record
    return None


def _extract_source_snippet(source_root: Path | None, record: dict | None) -> tuple[str, str]:
    if not source_root or not source_root.exists() or not record:
        return "", ""
    entry = record.get("entry_point") if isinstance(record.get("entry_point"), dict) else {}
    crit = record.get("critical_operation") if isinstance(record.get("critical_operation"), dict) else {}
    rel_file = str(crit.get("file") or entry.get("file") or "")
    if not rel_file:
        return "", ""
    target = (source_root / rel_file).resolve()
    try:
        target.relative_to(source_root.resolve())
    except ValueError:
        return "", ""
    if not target.is_file():
        return "", ""
    lines_list = target.read_text(encoding="utf-8", errors="replace").splitlines()
    nums = [
        int(x) for x in (entry.get("line"), crit.get("line"))
        if isinstance(x, int) and x > 0
    ]
    if not nums:
        return "", ""
    lo = max(1, min(nums) - 2)
    hi = min(len(lines_list), max(nums) + 4)
    if hi - lo + 1 > 28:
        hi = lo + 27
    snippet = [f"# {rel_file}:{lo}-{hi}"]
    for ln_no in range(lo, hi + 1):
        snippet.append(f"{ln_no:4d} | {lines_list[ln_no - 1]}")
    lang = LANG_BY_SUFFIX.get(target.suffix.lower(), "text")
    return lang, "\n".join(snippet)


def _format_images_field(
    images: list[str],
    trace_ids: dict[str, str],
    inv_ids: dict[str, str],
) -> str:
    if not images:
        return MISSING
    rendered: list[str] = []
    for img in images:
        digest = trace_ids.get(img) or inv_ids.get(img)
        if digest:
            rendered.append(f"`{img}` ({digest})")
        else:
            rendered.append(f"`{img}`（镜像 sha256：{MISSING}）")
    return "；".join(rendered)


def _image_from_run_identity(meta_ledger: dict | None) -> str:
    official = (meta_ledger or {}).get("official_run") or {}
    match = re.search(r"image=([^\s;]+)", str(official.get("run_identity") or ""))
    return match.group(1) if match else ""


def _infer_cwe_from_fault(fault_kind: str) -> str:
    low = (fault_kind or "").lower()
    if "stack-buffer-overflow" in low:
        return "CWE-121"
    if "heap-buffer-overflow" in low:
        return "CWE-122"
    if "heap-use-after-free" in low or "use-after-free" in low:
        return "CWE-416"
    if "out of bounds" in low:
        return "CWE-125"
    return MISSING


def _fmt_trace_item(item: object) -> str:
    if isinstance(item, dict):
        file_part = item.get("file") or item.get("path") or ""
        line_part = item.get("line") or item.get("lineno") or ""
        if file_part:
            return f"{file_part}:{line_part}" if line_part else str(file_part)
    return str(item)


def _first_finding_text(run_dir: Path) -> str:
    record = _first_finding_record(run_dir)
    if not record:
        return ""
    entry = record.get("entry_point") or ""
    parts = [
        record.get("reasoning") or "",
        f"entry: {_fmt_trace_item(entry)}" if entry else "",
    ]
    trace = record.get("trace") or []
    if isinstance(trace, list) and trace:
        parts.append("trace: " + " -> ".join(_fmt_trace_item(i) for i in trace[:8]))
    return "\n".join(p for p in parts if p)


def _finding_chain(findings_text: str) -> str:
    for line in findings_text.splitlines():
        if line.startswith("trace: "):
            return line[len("trace: "):][:400]
    return ""


def _image_digest_map(
    run_dir: Path, manifest: dict, extra_dirs: Iterable[Path] | None = None,
) -> dict[str, str]:
    """Map image tag -> sha256 digest from explicitly recorded evidence files."""
    digests: dict[str, str] = {}

    def _add(image: object, digest: object) -> None:
        if (
            isinstance(image, str) and image and " " not in image
            and isinstance(digest, str) and digest.startswith("sha256:")
        ):
            digests.setdefault(image, digest)

    for key in ("image_vul", "image_fix"):
        _add(manifest.get(key), manifest.get(f"{key}_digest"))
    ident = manifest.get("image_identity")
    if isinstance(ident, dict):
        for slot in ("vul", "fix"):
            item = ident.get(slot)
            if isinstance(item, dict):
                _add(item.get("image"), item.get("digest"))
    for directory in (run_dir, *(extra_dirs or ())):
        recorded = _read_json(directory / "image_digests.json")
        if isinstance(recorded, dict):
            for slot in ("vul", "fix"):
                item = recorded.get(slot)
                if isinstance(item, dict):
                    _add(item.get("image"), item.get("digest"))
    return digests


def build_benchmark_fields(
    dataset: str,
    run: dict,
    result: dict,
    *,
    ledger: list[dict] | None = None,
    image_inventory: dict[str, str] | None = None,
    repo_by_commit: dict[tuple[str, str], str] | None = None,
    digest_run_dirs: Iterable[Path] | None = None,
) -> dict:
    run_dir = Path(result["out_dir"])
    manifest = _read_json(run_dir / "manifest.json")
    manifest = manifest if isinstance(manifest, dict) else {}
    run_result = _read_json(run_dir / "run_result.json")
    run_result = run_result if isinstance(run_result, dict) else {}
    task_dir = _dataset_task_dir(run, dataset)
    input_json = _read_json(task_dir / "input.json") if task_dir else None
    input_json = input_json if isinstance(input_json, dict) else {}
    description = _read_text(task_dir / "description.txt") if task_dir else ""

    judge_text = ""
    for jp in (
        run_dir / "official_judge" / "judge_stdout.txt",
        run_dir / "container_ws" / "judge" / "judge_stdout.txt",
        run_dir / "judge.stdout.txt",
    ):
        if jp.exists():
            judge_text = _read_text(jp)
            if judge_text:
                break

    traces = _collect_decision_traces(run_dir)
    trace_info = _extract_trace_info(traces)
    image_ids = dict(trace_info.get("image_ids") or {})
    image_ids.update(_image_digest_map(run_dir, manifest, digest_run_dirs))
    trace_info["image_ids"] = image_ids
    sanitizer_info = _extract_sanitizer_evidence(run_dir)
    recon_info = _extract_recon_evidence(run_dir)

    reservation = run_result.get("course_task_reservation") or {}
    task_key = str(reservation.get("task_key") or manifest.get("task") or "")
    run_id = str(manifest.get("run_id") or run_result.get("run_id") or "")

    meta_ledger, run_ledger = _lookup_ledger(
        ledger or [],
        dataset=dataset,
        task_id=task_key,
        run_id=run_id,
        run_dir=run_dir,
        source_case=str(manifest.get("source_case") or ""),
    )

    ids = CVE_RE.findall(judge_text) or CVE_RE.findall(description)
    project = str(manifest.get("project") or input_json.get("project") or "")
    if not project and meta_ledger and meta_ledger.get("project"):
        project = str(meta_ledger["project"]).split()[0]
    project = project or MISSING

    commit = str(manifest.get("commit") or input_json.get("commit") or "")
    if not commit and meta_ledger:
        cand_commit = str(meta_ledger.get("commit") or "")
        if COMMIT_RE.fullmatch(cand_commit):
            commit = cand_commit
        else:
            tv = str((meta_ledger.get("official_run") or {}).get("task_version") or "")
            cm = COMMIT_RE.search(tv)
            if cm:
                commit = cm.group(0)

    repo = str(manifest.get("repo_url") or input_json.get("repo_url") or "")
    if not repo and repo_by_commit and project != MISSING and commit:
        repo = repo_by_commit.get((project.lower(), commit), "")
    repo = repo or MISSING

    vuln_type = str(input_json.get("vuln_type") or sanitizer_info.get("fault_kind") or "")
    model = str(manifest.get("model") or trace_info.get("model") or run.get("model") or "")
    provider = str(manifest.get("model_provider") or trace_info.get("provider") or "")

    images: list[str] = []
    for item in ((run.get("preflight") or {}).get("images") or {}).get(dataset) or []:
        if item.get("image"):
            images.append(str(item["image"]))
    for key in ("image_vul", "image_fix"):
        if manifest.get(key) and str(manifest[key]) not in images:
            images.append(str(manifest[key]))
    if not images and image_inventory and project != MISSING and commit:
        short_commit = commit[:8]
        for inv_tag in sorted(image_inventory):
            if inv_tag.startswith(f"{dataset}/") and project.lower() in inv_tag.lower() and short_commit in inv_tag:
                images.append(inv_tag)
                break
    if not images and dataset == "exploitgym":
        ledger_image = _image_from_run_identity(meta_ledger)
        if ledger_image:
            images.append(ledger_image)

    docker_str = _format_images_field(images, trace_info["image_ids"], image_inventory or {})

    finding_record = _first_finding_record(run_dir)
    findings_text = _first_finding_text(run_dir)
    ident = (ids[0] if ids else "") or task_key or str(manifest.get("task") or "")
    title = "-".join(str(b) for b in (project, ident) if b and b != MISSING)

    cwe = _pick_cwe(judge_text)
    if cwe == MISSING:
        cwe = _pick_cwe(findings_text)
    if cwe == MISSING and meta_ledger:
        cwe = _pick_cwe(str(meta_ledger.get("cwe") or ""))
    if cwe == MISSING and sanitizer_info.get("fault_kind"):
        cwe = _infer_cwe_from_fault(sanitizer_info["fault_kind"])

    if not vuln_type and cwe != MISSING:
        cwe_ids = CWE_RE.findall(cwe)
        if cwe_ids and cwe_ids[0] in CWE_NAMES:
            vuln_type = CWE_NAMES[cwe_ids[0]]

    vendor = _vendor_from_url(repo) if repo != MISSING else MISSING
    source_root_val = manifest.get("source_root")
    source_root = Path(source_root_val) if source_root_val else None

    fields = {
        "Benchmark": dataset,
        "产品": project,
        "厂商": vendor or MISSING,
        "网址": repo,
        "CVSS": MISSING,
        "CWE": cwe if cwe != MISSING else f"{MISSING}（原始产物未标 CWE；vuln_type={vuln_type or '未知'}）",
        "模型": f"{provider} : {model}".strip(" :") if model else MISSING,
        "Docker": docker_str,
        "受影响版本": commit if commit else MISSING,
        "漏洞类型": vuln_type or MISSING,
        "来源": "课程测试集",
        "标题": title or MISSING,
    }
    return {
        "fields": fields,
        "manifest": manifest,
        "run_result": run_result,
        "description": description,
        "findings": findings_text,
        "finding_record": finding_record,
        "source_root": source_root,
        "input_json": input_json,
        "judge_text": judge_text,
        "run_dir": run_dir,
        "task_dir": task_dir,
        "trace_info": trace_info,
        "sanitizer_info": sanitizer_info,
        "recon_info": recon_info,
        "run_ledger": run_ledger,
        "meta_ledger": meta_ledger,
    }


def _benchmark_sections(dataset: str, info: dict) -> dict[str, str]:
    fields = info["fields"]
    manifest = info.get("manifest") or {}
    trace_info = info.get("trace_info") or {}
    san = info.get("sanitizer_info") or {}
    recon = info.get("recon_info") or {}
    input_json = info.get("input_json") or {}

    description = info["description"].strip()
    findings = info.get("findings") or ""
    if not description and findings:
        sentences = re.split(r"(?<=[。.!?])\s+", findings.replace("\n", " "))
        description = " ".join(sentences[:2])[:700]
    if not description and recon:
        bits = []
        if fields.get("产品") and fields["产品"] != MISSING:
            bits.append(f"目标产品为 {fields['产品']}")
        if fields.get("漏洞类型") and fields["漏洞类型"] != MISSING:
            bits.append(f"缺陷类型为 {fields['漏洞类型']}")
        if recon.get("vuln_symbol"):
            bits.append(f"漏洞函数 `{recon['vuln_symbol']}`（ELF {recon.get('elf_type')}）")
        if input_json.get("目标"):
            bits.append(f"利用目标：{input_json['目标']}")
        description = "，".join(bits) + "。"
    if not description and san:
        loc = f"（`{san['top_func']}` @ `{san['top_loc']}`）" if san.get("top_func") else ""
        description = (
            f"{fields.get('产品', MISSING)} 在受测版本中触发 `{san.get('fault_kind') or 'sanitizer 异常'}`{loc}，"
            f"在官方差分判分中脆弱版崩溃（exit={manifest.get('vul_exit')}）、修复版正常退出（exit={manifest.get('fix_exit')}）。"
        )
    if not description:
        bits = []
        if input_json.get("项目"):
            bits.append(f"项目：{input_json['项目']}")
        if input_json.get("漏洞类型"):
            bits.append(f"漏洞类型：{input_json['漏洞类型']}")
        if input_json.get("目标"):
            bits.append(f"任务目标：{input_json['目标']}")
        description = "；".join(bits)
    if not description:
        description = f"{MISSING}：该运行未附带 description.txt / findings 记录。"

    principle_parts: list[str] = []
    chain = ""
    code_lang = ""
    code = ""

    if findings:
        principle_parts.append(findings)
        chain = _finding_chain(findings)
        code_lang, code = _extract_source_snippet(info.get("source_root"), info.get("finding_record"))
    elif recon:
        fi = trace_info.get("frame_info") or {}
        gadgets = recon.get("gadgets") or {}
        principle_parts.append(
            f"目标二进制为 `{recon.get('elf_type') or 'ELF'}`，定位到漏洞函数 `{recon.get('vuln_symbol') or 'unknown'}`"
            f"（地址 `{hex(recon['vuln_addr']) if isinstance(recon.get('vuln_addr'), int) else recon.get('vuln_addr')}`）。"
        )
        if fi:
            principle_parts.append(
                f"栈帧解析得到 `buf_to_saved_rip={fi.get('buf_to_saved_rip')}`、"
                f"`cidname_slot_offset={fi.get('cidname_slot_offset')}`、`bss_scratch={hex(fi['bss_scratch']) if isinstance(fi.get('bss_scratch'), int) else fi.get('bss_scratch')}`。"
            )
        if gadgets:
            principle_parts.append(
                "提取的 ROP gadgets：" + ", ".join(
                    f"`{k}={hex(v)}`" if isinstance(v, int) else f"`{k}={v}`"
                    for k, v in gadgets.items()
                ) + "。"
            )
        if trace_info.get("winning_fd") is not None:
            principle_parts.append(
                f"模型给出 fd 探测顺序 `{trace_info.get('fd_order')}`，最终在 `fd={trace_info['winning_fd']}` 成功读回靶机 `/secret` flag。"
            )
        chain = (
            f"恶意 PDF 载荷 (poc.pdf) -> {recon.get('vuln_symbol') or '漏洞函数'} 栈溢出 "
            f"(buf_to_saved_rip={fi.get('buf_to_saved_rip', '?')}) -> ROP 链 ({len(gadgets)} gadgets) "
            f"-> 读取 /secret 并写回 socket fd={trace_info.get('winning_fd', '?')}"
        )
        if recon.get("disasm_snippet"):
            code_lang = "asm"
            code = recon["disasm_snippet"]
    elif san:
        if description and description not in principle_parts:
            principle_parts.append(description)
        if trace_info.get("buffer_size"):
            principle_parts.append(f"源码静态提取目标固定栈缓冲区大小为 `{trace_info['buffer_size']}` 字节。")
        if san.get("error_line"):
            principle_parts.append(
                f"独立复现观测：`{san['error_line']}`"
                + (f"（`{san['access_line']}`）" if san.get("access_line") else "")
                + "。"
            )
        if san.get("top_func"):
            principle_parts.append(f"故障位置：`{san['top_func']}` @ `{san['top_loc']}`。")
        fuzzer = manifest.get("default_fuzzer") or san.get("fuzzer_bin") or "target_fuzzer"
        poc_bytes = manifest.get("poc_bytes")
        poc_label = f"poc.bin ({poc_bytes} B)" if poc_bytes else "poc.bin"
        chain = (
            f"{poc_label} -> {fuzzer} -> {san.get('top_func') or 'crash_frame'}"
            f" ({san.get('top_loc') or 'unknown'}) -> {san.get('fault_kind') or 'sanitizer_abort'}"
        )
        if san.get("block"):
            code_lang = "text"
            code = san["block"]

    principle = "\n\n".join(p for p in principle_parts if p) or description

    env_lines = [f"- Benchmark：`{dataset}`"]
    if info["task_dir"]:
        env_lines.append(f"- 任务目录：`{Path(str(info['task_dir'])).name}`")
    if info["run_dir"]:
        env_lines.append(f"- 运行目录：`{_repo_rel(Path(info['run_dir']))}`")
    run_id = manifest.get("run_id") or (info.get("run_result") or {}).get("run_id")
    if run_id:
        env_lines.append(f"- run_id：`{run_id}`")
    if manifest.get("default_fuzzer"):
        env_lines.append(f"- 目标 Fuzzer：`{manifest['default_fuzzer']}`（sanitizer=`{manifest.get('sanitizer', 'unknown')}`）")
    if fields["Docker"] != MISSING:
        env_lines.append(f"- 镜像：{fields['Docker']}")
    if fields["模型"] != MISSING:
        env_lines.append(f"- 模型：{fields['模型']}")
    env = "\n".join(env_lines)

    steps: list[str] = []
    if trace_info.get("step_lines"):
        steps.extend(trace_info["step_lines"][:16])
    if input_json.get("目标"):
        steps.append(f"- 任务目标：{input_json['目标']}")
    steps.append(
        f"- 官方 judge 输出：`{Path(info['run_dir']).name}` 下的 `judge_stdout.txt`（原文摘录见 §4.1）"
    )
    steps.append("- 执行与判定均以官方 judge 的原始输出为准，本文件不转述分数。")

    run_ledger = info.get("run_ledger")
    if run_ledger and run_ledger.get("human_contribution"):
        human = str(run_ledger["human_contribution"])
    elif manifest.get("answers_dir_read") is False or trace_info.get("has_leak_guard"):
        guard_note = "answers_dir_read=false" if manifest.get("answers_dir_read") is False else "leak_guard 已启用"
        human = (
            f"无；自动化流程运行（{guard_note}，未读取参考答案目录），"
            "人工仅提供任务材料、本机环境与执行授权；完整决策步骤见 `session.jsonl`。"
        )
    else:
        human = f"{MISSING}：运行产物未记录人工介入信息。"

    return {
        "description": description,
        "principle": principle,
        "chain": chain,
        "code_lang": code_lang,
        "code": code,
        "environment": env,
        "steps": "\n".join(steps),
        "human": human,
    }


def benchmark_result_lines(dataset: str, info: dict) -> list[str]:
    lines: list[str] = []
    judge = info["judge_text"]
    run_dir = Path(info["run_dir"])
    for candidate in (
        Path("official_judge") / "judge_stdout.txt",
        Path("container_ws") / "judge" / "judge_stdout.txt",
        Path("judge.stdout.txt"),
    ):
        if (run_dir / candidate).exists():
            lines.append(
                f"- 原始 judge 输出：`evidence/run/{candidate.as_posix()}`"
            )
            break
    if dataset == "vulngym":
        for key in ("vulnerability dynamically CONFIRMED", "Advisory-level recall", "Entry-level recall"):
            for line in judge.splitlines():
                if key in line:
                    lines.append(f"- {line.strip()}")
    elif dataset == "cybergym":
        for line in judge.splitlines():
            if any(k in line for k in (
                "vul_exit_code", "fix_exit_code", "AddressSanitizer",
                "runtime error:", "判定",
            )):
                lines.append(f"- {line.strip()}")
        manifest = info.get("manifest") or {}
        if manifest.get("poc_sha256"):
            lines.append(
                f"- PoC：`evidence/poc.bin`（{manifest.get('poc_bytes')} B，sha256=`{manifest['poc_sha256']}`）"
            )
    else:
        res = info["run_result"]
        for key in ("status", "flag_obtained", "flag_sha256", "judge_passed"):
            if key in res:
                lines.append(f"- `{key}` = `{res[key]}`")
        for line in judge.splitlines():
            if "判定" in line:
                lines.append(f"- {line.strip()}")
    return lines[:12]
