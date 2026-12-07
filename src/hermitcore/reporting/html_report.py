"""Self-contained, 100% offline SonarQube-style interactive HTML report generator.

Features:
- Zero external CDN/network resources (all CSS and vanilla JS embedded inline).
- Clickable hyperlinks to every affected source file (`file:///...` and `vscode://file/...:line`).
- Built-in SonarQube-style Code Explorer showing read-only source lines with inline issue annotations.
- Live filtering by severity, component, project, and text search.
- Integrated Roadmap Tasks & Hours view, Component Matrices, and rendered Markdown reports.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import format_hours_friendly, parse_range_to_hours
from hermitcore.analyzers.risk_readiness import extract_upgrade_verdict_from_inventory
from hermitcore.history import (
    _detect_sandbox_verification,
    derive_project_name,
    diff_scan_parameters,
    filter_comparable_runs,
    format_audit_timestamp,
    list_audit_runs,
)
from hermitcore.i18n import get_locale, get_locale_bundle, normalize_locale
from hermitcore.knowledge.references import get_reference_catalog_status
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.reporting.agent_tasks import load_agent_tasks_for_audit_dir
from hermitcore.reporting.report_model import build_canonical_report_model_from_inventory
from hermitcore.reporting.stack_summary import summarize_detected_stack
from hermitcore.rules import get_builtin_rule, get_rule_references
from hermitcore.rules.explanations import get_rule_explanation
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import atomic_write_text

MAX_INLINE_SOURCE_BYTES = 16 * 1024 * 1024  # Support large single-header libraries (e.g. sqlite_orm.h, boost)
MAX_FULL_LINES_EMBED = 800  # Beyond 800 lines, embed +/-15-line context windows around every issue
MAX_INLINE_SOURCE_FILES = 150


def _read_json_safe(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _to_file_uri(path_str: str) -> str:
    """Convert a local Windows/POSIX path to a standards-compliant `file:///` URI."""
    if not path_str:
        return ""
    norm = path_str.replace("\\", "/")
    # Percent-encode spaces and hash signs conservatively without importing urllib
    encoded = norm.replace("%", "%25").replace(" ", "%20").replace("#", "%23")
    if encoded.startswith("/"):
        return f"file://{encoded}"
    return f"file:///{encoded}"


def _to_vscode_uri(path_str: str, line: int | None = None) -> str:
    """Build a `vscode://file/...:line` deep link for opening exact lines in VS Code."""
    if not path_str:
        return ""
    norm = path_str.replace("\\", "/")
    encoded = norm.replace("%", "%25").replace(" ", "%20").replace("#", "%23")
    prefix = f"vscode://file/{encoded.lstrip('/')}"
    return f"{prefix}:{int(line)}" if line and line > 0 else prefix


def _safe_json_for_html_script(payload: Any) -> str:
    """Serialize JSON safely for embedding inside `<script type="application/json">` (prevents `</script>` breakout)."""
    raw = json.dumps(payload, ensure_ascii=False)
    return (
        raw.replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _collect_html_payload(audit_dir: Path) -> dict[str, Any]:
    """Assemble technology-agnostic JSON payload from canonical audit JSON + Markdown + read-only source excerpts."""
    meta = _read_json_safe(audit_dir / "metadata" / "audit_metadata.json")
    cov = _read_json_safe(audit_dir / "metadata" / "coverage.json")
    inv = _read_json_safe(audit_dir / "inventory" / "inventory.json")
    fnd = _read_json_safe(audit_dir / "findings" / "findings.json")

    root_raw = str(meta.get("root_path", ""))
    root_path = Path(root_raw).resolve(strict=False) if root_raw else None

    raw_findings: list[dict[str, Any]] = fnd.get("findings", []) or []
    sev_counts = {s: 0 for s in VALID_SEVERITIES}
    comp_counts: dict[str, int] = {}
    all_projects: set[str] = set()

    # Map file path -> list of issue annotations for the SonarQube Code Explorer
    files_map: dict[str, dict[str, Any]] = {}
    issues_out: list[dict[str, Any]] = []

    def _rel_display(path_str: str) -> str:
        if not path_str:
            return ""
        if root_path is not None:
            try:
                return Path(path_str).resolve(strict=False).relative_to(root_path).as_posix()
            except ValueError:
                pass
        return path_str.replace("\\", "/")

    for rf in raw_findings:
        sev = str(rf.get("severity", "Informational"))
        comp = str(rf.get("origin_component", "core"))
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        comp_counts[comp] = comp_counts.get(comp, 0) + 1
        projs = [str(p) for p in (rf.get("affected_projects", []) or [])]
        all_projects.update(projs)

        eff = rf.get("effort_estimate")
        h_min, h_max = 0.0, 0.0
        eff_label = "TBD"
        if isinstance(eff, dict):
            h_min = float(eff.get("estimated_hours_min", 0.0) or 0.0)
            h_max = float(eff.get("estimated_hours_max", 0.0) or 0.0)
            if h_max <= 0:
                for k in ("investigation_range", "implementation_range", "validation_range"):
                    lo, hi = parse_range_to_hours(str(eff.get(k, "")))
                    h_min += lo
                    h_max += hi
            if h_max > 0:
                eff_label = f"{int(round(h_min))}-{int(round(h_max))}h"

        evidences_out: list[dict[str, Any]] = []
        for ev in rf.get("evidence", []) or []:
            if not isinstance(ev, dict):
                continue
            epath = str(ev.get("path", ""))
            ln = ev.get("line_start")
            ln_int = int(ln) if isinstance(ln, int) and ln > 0 else None
            rel_p = _rel_display(epath)
            ev_obj = {
                "path": epath,
                "rel_path": rel_p,
                "line_start": ln_int,
                "snippet": str(ev.get("snippet", "")),
                "context": str(ev.get("context", "")),
                "file_uri": _to_file_uri(epath),
                "vscode_uri": _to_vscode_uri(epath, ln_int),
            }
            evidences_out.append(ev_obj)

            if epath:
                f_rec = files_map.setdefault(
                    epath,
                    {
                        "path": epath,
                        "rel_path": rel_p,
                        "file_uri": _to_file_uri(epath),
                        "vscode_uri": _to_vscode_uri(epath, None),
                        "projects": set(),
                        "severities": {s: 0 for s in VALID_SEVERITIES},
                        "annotations": [],
                    },
                )
                f_rec["projects"].update(projs)
                f_rec["severities"][sev] = f_rec["severities"].get(sev, 0) + 1
                rid_str = str(rf.get("rule_id", ""))
                rdef_h = get_builtin_rule(rid_str)
                if rid_str.upper().startswith("CUSTOM-"):
                    det_m_h = "custom_regex"
                elif rdef_h is not None and rdef_h.detection_method:
                    det_m_h = rdef_h.detection_method
                elif comp in ("core.ast_declarations", "core.code_quality"):
                    det_m_h = "ast"
                elif comp in ("core.build_config", "build.msvc", "build.cmake"):
                    det_m_h = "build_config"
                elif comp == "platform.windows":
                    det_m_h = "binary_pe"
                else:
                    det_m_h = "structural"
                fp_h = str(rf.get("false_positive_notes") or (rdef_h.false_positives if rdef_h else "") or "").strip()
                expl = get_rule_explanation(
                    rid_str,
                    fallback_impact=str(rf.get("impact", "")),
                    fallback_recommendation=str(rf.get("recommendation", "")),
                )
                f_rec["annotations"].append(
                    {
                        "finding_id": str(rf.get("finding_id", "")),
                        "rule_id": rid_str,
                        "title": str(rf.get("title", "")),
                        "severity": sev,
                        "origin_component": comp,
                        "line": ln_int or 1,
                        "message": str(rf.get("description", "")),
                        "recommendation": str(rf.get("recommendation", "")),
                        "hours": format_hours_friendly(h_min, h_max, include_days=False) if h_max > 0 else eff_label,
                        "why_problem": expl.why_problem,
                        "standard_ref": expl.standard_ref,
                        "before_example": expl.before_example,
                        "after_example": expl.after_example,
                        "detection_method": det_m_h,
                        "evidence_nature": str(rf.get("evidence_nature", "observed_fact")),
                        "confidence": str(rf.get("confidence", "Low")),
                        "false_positive_notes": fp_h,
                    }
                )

        rid_iss = str(rf.get("rule_id", ""))
        rdef_iss = get_builtin_rule(rid_iss)
        if rid_iss.upper().startswith("CUSTOM-"):
            det_m_iss = "custom_regex"
        elif rdef_iss is not None and rdef_iss.detection_method:
            det_m_iss = rdef_iss.detection_method
        elif comp in ("core.ast_declarations", "core.code_quality"):
            det_m_iss = "ast"
        elif comp in ("core.build_config", "build.msvc", "build.cmake"):
            det_m_iss = "build_config"
        elif comp == "platform.windows":
            det_m_iss = "binary_pe"
        else:
            det_m_iss = "structural"
        fp_iss = str(rf.get("false_positive_notes") or (rdef_iss.false_positives if rdef_iss else "") or "").strip()

        issues_out.append(
            {
                "finding_id": str(rf.get("finding_id", "")),
                "rule_id": rid_iss,
                "title": str(rf.get("title", "")),
                "severity": sev,
                "confidence": str(rf.get("confidence", "Low")),
                "status": str(rf.get("status", "Unknown")),
                "category": str(rf.get("category", "")),
                "origin_component": comp,
                "origin_dimension": str(rf.get("origin_dimension", "core")),
                "evidence_nature": str(rf.get("evidence_nature", "observed_fact")),
                "detection_method": det_m_iss,
                "false_positive_notes": fp_iss,
                "description": str(rf.get("description", "")),
                "impact": str(rf.get("impact", "")),
                "recommendation": str(rf.get("recommendation", "")),
                "affected_projects": projs,
                "hours_min": round(h_min, 1),
                "hours_max": round(h_max, 1),
                "hours_label": eff_label,
                "references": get_rule_references(str(rf.get("rule_id", ""))),
                "evidence": evidences_out,
            }
        )

    # Sort files by highest severity / issue count and read bounded source lines (strictly read-only)
    sev_weight = {"Critical": 100, "High": 25, "Medium": 6, "Low": 2, "Informational": 1}

    def _file_score(rec: dict[str, Any]) -> tuple[int, int, str]:
        score = sum(rec["severities"].get(s, 0) * w for s, w in sev_weight.items())
        return (-score, -len(rec["annotations"]), rec["rel_path"].lower())

    sorted_files = sorted(files_map.values(), key=_file_score)
    files_out: list[dict[str, Any]] = []
    for idx, frec in enumerate(sorted_files):
        source_lines: list[str] | None = None
        line_chunks: list[list[Any]] | None = None
        total_lines_count = 0
        source_note = ""
        anns_sorted = sorted(frec["annotations"], key=lambda a: (a["line"], a["rule_id"]))
        if idx < MAX_INLINE_SOURCE_FILES:
            fp = Path(frec["path"])
            if fp.is_file():
                try:
                    fsize = fp.stat().st_size
                    if fsize <= MAX_INLINE_SOURCE_BYTES:
                        dec = read_text_safely(fp, max_bytes=MAX_INLINE_SOURCE_BYTES)
                        all_lines = dec.text.splitlines()
                        total_lines_count = len(all_lines)
                        if total_lines_count <= MAX_FULL_LINES_EMBED:
                            source_lines = all_lines
                        else:
                            # Large file (e.g. single-header library): embed +/-15-line context around every issue
                            win_nums: set[int] = set()
                            for a in anns_sorted:
                                ln = int(a.get("line", 1) or 1)
                                for k in range(max(1, ln - 15), min(total_lines_count, ln + 15) + 1):
                                    win_nums.add(k)
                            line_chunks = [[ln, all_lines[ln - 1]] for ln in sorted(win_nums)]
                            source_note = (
                                f"Arquivo grande ({total_lines_count} linhas): exibindo trechos focados (±15 linhas) "
                                "ao redor de todos os apontamentos."
                            )
                    else:
                        source_note = (
                            f"Arquivo excede {MAX_INLINE_SOURCE_BYTES // (1024 * 1024)} MB; "
                            "exibindo lista de apontamentos e hiperlinks diretos."
                        )
                except (OSError, ValueError):
                    source_note = "Não foi possível ler o arquivo no disco local."
            else:
                source_note = "Arquivo não encontrado no caminho original (pode ter sido movido ou auditado em outra máquina)."
        else:
            source_note = "Pré-visualização inline limitada aos 150 arquivos mais críticos; abra via hiperlink local."

        files_out.append(
            {
                "path": frec["path"],
                "rel_path": frec["rel_path"],
                "file_uri": frec["file_uri"],
                "vscode_uri": frec["vscode_uri"],
                "projects": sorted(frec["projects"]),
                "severities": frec["severities"],
                "issue_count": len(anns_sorted),
                "annotations": anns_sorted,
                "lines": source_lines,
                "line_chunks": line_chunks,
                "total_lines": total_lines_count,
                "source_note": source_note,
            }
        )

    # Roadmap tasks & total hours
    tasks_out: list[dict[str, Any]] = []
    total_h_min = 0.0
    total_h_max = 0.0
    for rt in inv.get("roadmap_tasks", []) or []:
        if not isinstance(rt, dict):
            continue
        lo = float(rt.get("estimated_hours_min", 0.0) or 0.0)
        hi = float(rt.get("estimated_hours_max", 0.0) or 0.0)
        if hi <= 0:
            lo, hi = parse_range_to_hours(str(rt.get("effort_estimate", "")))
        total_h_min += lo
        total_h_max += hi
        tasks_out.append(
            {
                "task_id": str(rt.get("task_id", "")),
                "phase": int(rt.get("phase", 0) or 0),
                "phase_name": str(rt.get("phase_name", "")),
                "title": str(rt.get("title", "")),
                "objective": str(rt.get("objective", "")),
                "track": str(rt.get("track", "")),
                "effort_estimate": str(rt.get("effort_estimate", "TBD")),
                "hours_min": round(lo, 1),
                "hours_max": round(hi, 1),
                "hours_breakdown": str(rt.get("hours_breakdown", "")),
                "affected_projects": [str(p) for p in (rt.get("affected_projects", []) or [])],
                "proposed_actions": [str(a) for a in (rt.get("proposed_actions", []) or [])],
                "deferrable": bool(rt.get("deferrable", False)),
                "origin_evidence": [str(oe) for oe in (rt.get("origin_evidence", []) or [])],
            }
        )

    # Component sections (only detected ones)
    sections_out = [
        {
            "component_id": str(s.get("component_id", "")),
            "dimension": str(s.get("dimension", "")),
            "display_name": str(s.get("display_name", "")),
            "summary": str(s.get("summary", "")),
            "metrics": dict(s.get("metrics", {}) or {}),
            "tables": list(s.get("tables", []) or []),
            "observed_facts": [str(x) for x in (s.get("observed_facts", []) or [])],
            "recommendations": [str(x) for x in (s.get("recommendations", []) or [])],
            "limitations": [str(x) for x in (s.get("limitations", []) or [])],
        }
        for s in (inv.get("component_sections", []) or [])
        if isinstance(s, dict) and bool(s.get("detected", False))
    ]

    # Embed Markdown reports generated in this audit directory
    md_reports: list[dict[str, str]] = []
    for p in sorted(audit_dir.glob("*.md")):
        try:
            md_reports.append({"name": p.name, "content": p.read_text(encoding="utf-8", errors="replace")})
        except OSError:
            pass
    instr_dir = audit_dir / "instructions"
    if instr_dir.is_dir():
        for p in sorted(instr_dir.glob("*.md")):
            try:
                md_reports.append(
                    {"name": f"instructions/{p.name}", "content": p.read_text(encoding="utf-8", errors="replace")}
                )
            except OSError:
                pass

    # Collect chronological execution history strictly for THIS project & SAME analysis profile
    current_aid = str(meta.get("audit_id", audit_dir.name))
    anon = bool(meta.get("anonymize_paths", False))
    current_proj_slug = str(meta.get("project_slug", ""))
    current_proj_name = (
        "<ROOT>"
        if anon
        else (str(meta.get("project_name", "")).strip() or derive_project_name(root_raw, inv))
    )
    current_profile_hash = str(meta.get("analysis_profile_hash", ""))
    current_profile_label = str(meta.get("analysis_profile_label", ""))
    current_config_hash = str(meta.get("config_hash", ""))
    current_scan_params = dict(meta.get("scan_parameters", {}) or {}) if isinstance(meta.get("scan_parameters"), dict) else {}
    current_date_lbl = format_audit_timestamp(
        str(meta.get("completed_at_local", meta.get("started_at_local", ""))),
        fallback=current_aid,
    )
    history_out: list[dict[str, Any]] = []
    other_profile_out: list[dict[str, Any]] = []
    if audit_dir.parent.is_dir():
        past_runs_all = list(reversed(list_audit_runs(audit_dir.parent)))  # oldest -> newest
        past_comp, past_other = filter_comparable_runs(
            past_runs_all,
            project_slug=current_proj_slug,
            project_name=current_proj_name,
            root_path=root_raw,
            profile_hash=current_profile_hash,
            fallback_config_hash=current_config_hash,
        )
        seen_ids: set[str] = set()
        for r in past_comp:
            seen_ids.add(r.audit_id)
            history_out.append(
                {
                    "audit_id": r.audit_id,
                    "project_name": "<ROOT>" if anon else (r.project_name or current_proj_name),
                    "root_path": "<ROOT>" if anon else r.root_path,
                    "date_label": r.date_label,
                    "tool_version": r.tool_version,
                    "sandbox_verified": bool(r.sandbox_verified),
                    "sandbox_label": r.sandbox_label,
                    "analysis_profile_hash": r.analysis_profile_hash or current_profile_hash,
                    "analysis_profile_label": r.analysis_profile_label or current_profile_label,
                    "findings_total": r.findings_total,
                    "critical": r.by_severity.get("Critical", 0),
                    "high": r.by_severity.get("High", 0),
                    "medium": r.by_severity.get("Medium", 0),
                    "low": r.by_severity.get("Low", 0),
                    "informational": r.by_severity.get("Informational", 0),
                    "hours_friendly": r.hours_friendly,
                    "is_current": r.audit_id == current_aid,
                }
            )
        if current_aid not in seen_ids:
            cur_sb_ok, cur_sb_lbl = _detect_sandbox_verification(audit_dir)
            history_out.append(
                {
                    "audit_id": current_aid,
                    "project_name": current_proj_name,
                    "root_path": "<ROOT>" if anon else root_raw,
                    "date_label": current_date_lbl,
                    "tool_version": str(meta.get("tool_version", "")),
                    "sandbox_verified": cur_sb_ok,
                    "sandbox_label": cur_sb_lbl,
                    "analysis_profile_hash": current_profile_hash,
                    "analysis_profile_label": current_profile_label,
                    "findings_total": len(issues_out),
                    "critical": sev_counts.get("Critical", 0),
                    "high": sev_counts.get("High", 0),
                    "medium": sev_counts.get("Medium", 0),
                    "low": sev_counts.get("Low", 0),
                    "informational": sev_counts.get("Informational", 0),
                    "hours_friendly": format_hours_friendly(total_h_min, total_h_max, include_days=False)
                    if total_h_max > 0
                    else "0h",
                    "is_current": True,
                }
            )
        for r in reversed(past_other):
            rel_html = f"../../{r.audit_id}/html/audit_report.html" if (audit_dir.parent / r.audit_id / "html" / "audit_report.html").is_file() else ""
            other_profile_out.append(
                {
                    "audit_id": r.audit_id,
                    "date_label": r.date_label,
                    "analysis_profile_hash": r.analysis_profile_hash or r.config_hash,
                    "analysis_profile_label": r.analysis_profile_label or r.migration_label or "Perfil distinto",
                    "findings_total": r.findings_total,
                    "differences": diff_scan_parameters(r.scan_parameters, current_scan_params),
                    "report_href": rel_html,
                }
            )
    # Compute delta, trend status, and engine version transitions for each chronological point
    for idx_h, pt in enumerate(history_out):
        if idx_h == 0:
            pt["delta_vs_previous"] = 0
            pt["trend_status"] = "baseline"
            pt["engine_version_changed"] = False
            pt["previous_tool_version"] = ""
        else:
            prev_pt = history_out[idx_h - 1]
            prev_tot = int(prev_pt["findings_total"])
            diff = int(pt["findings_total"]) - prev_tot
            pt["delta_vs_previous"] = diff
            pt["trend_status"] = "improved" if diff < 0 else ("regressed" if diff > 0 else "unchanged")
            prev_ver = str(prev_pt.get("tool_version") or "").strip()
            cur_ver = str(pt.get("tool_version") or "").strip()
            pt["previous_tool_version"] = prev_ver
            pt["engine_version_changed"] = bool(prev_ver and cur_ver and prev_ver != cur_ver)

    canonical = build_canonical_report_model_from_inventory(inv, audit_dir=audit_dir)
    upgrade_verdict = canonical.verdict
    patches_out = {
        "exists": canonical.patches.exists,
        "files_count": canonical.patches.files_count,
        "hunks_count": canonical.patches.hunks_count,
        "diff_content": canonical.patches.diff_content,
    }
    try:
        agent_pack_obj = load_agent_tasks_for_audit_dir(audit_dir)
        agent_tasks_out = agent_pack_obj.to_bundle_dict()
    except Exception:
        agent_tasks_out = {}
    report_lang = normalize_locale(str(meta.get("report_language") or "") or get_locale())
    i18n_bundle = get_locale_bundle(report_lang)
    return {
        "meta": {
            "audit_id": current_aid,
            "report_language": report_lang,
            "i18n": i18n_bundle,
            "project_name": current_proj_name,
            "project_slug": current_proj_slug,
            "date_label": current_date_lbl,
            "analysis_profile_hash": current_profile_hash,
            "analysis_profile_label": current_profile_label,
            "scan_parameters": current_scan_params,
            "upgrade_verdict": upgrade_verdict,
            "tool_name": str(meta.get("tool_name", "hermitcore")),
            "tool_version": str(meta.get("tool_version", "0.4.0")),
            "root_path": "<ROOT>" if anon else root_raw,
            "completed_at": str(meta.get("completed_at_local", meta.get("started_at_local", ""))),
            "duration_seconds": float(meta.get("duration_seconds", 0.0) or 0.0),
            "partial_audit": bool(cov.get("partial_audit", False)),
            "migration_profile": dict(meta.get("migration_profile", {}) or {}),
            "detected_stack": canonical.detected_stack,
            "reference_catalog": get_reference_catalog_status(),
            "reference_snapshot": dict(meta.get("reference_snapshot", {}) or {}),
            "engine_transparency": dict(meta.get("engine_transparency", {}) or {}),
            "solutions_count": len(inv.get("solutions", []) or []),
            "projects_count": len(inv.get("projects", []) or []),
            "files_analyzed": int(cov.get("files_analyzed", 0) or 0),
            "findings_total": len(issues_out),
            "by_severity": sev_counts,
            "by_component": comp_counts,
            "projects": sorted(all_projects),
            "total_hours_min": round(total_h_min, 1),
            "total_hours_max": round(total_h_max, 1),
            "total_hours_friendly": format_hours_friendly(total_h_min, total_h_max) if total_h_max > 0 else "0h",
        },
        "history": history_out,
        "other_profile_runs": other_profile_out,
        "issues": issues_out,
        "files": files_out,
        "tasks": tasks_out,
        "agent_tasks": agent_tasks_out,
        "sections": sections_out,
        "patches": patches_out,
        "markdown_reports": md_reports,
    }


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="__HTML_LANG__">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Audit Code Explorer — __AUDIT_ID__</title>
<style>
  :root {
    --bg: #0f172a;
    --surface: #1e293b;
    --elevated: #263349;
    --border: #334155;
    --text: #f8fafc;
    --muted: #94a3b8;
    --accent: #3b82f6;
    --ok: #10b981;
    --crit-bg: #7f1d1d; --crit-fg: #fca5a5;
    --high-bg: #78350f; --high-fg: #fcd34d;
    --med-bg: #1e3a8a; --med-fg: #93c5fd;
    --low-bg: #134e4a; --low-fg: #5eead4;
    --info-bg: #334155; --info-fg: #cbd5e1;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
    line-height: 1.5;
  }
  a { color: #60a5fa; text-decoration: none; }
  a:hover { text-decoration: underline; }
  header {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 16px 24px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }
  .brand h1 { margin: 0; font-size: 18px; letter-spacing: -0.01em; }
  .brand .sub { color: var(--muted); font-size: 12px; margin-top: 2px; }
  .pill-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .pill {
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    background: var(--elevated);
    border: 1px solid var(--border);
    color: var(--text);
  }
  .pill.ok { background: #064e3b; border-color: var(--ok); color: #6ee7b7; }
  .kpi-strip {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    padding: 16px 24px 8px 24px;
  }
  .kpi {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
  }
  .kpi .lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .tabs {
    display: flex;
    gap: 4px;
    padding: 8px 24px 0 24px;
    border-bottom: 1px solid var(--border);
    overflow-x: auto;
  }
  .tab-btn {
    background: transparent;
    border: none;
    border-bottom: 3px solid transparent;
    color: var(--muted);
    padding: 10px 16px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  .tab-btn.active { color: var(--text); border-bottom-color: var(--accent); }
  .tab-btn:hover { color: var(--text); }
  main { padding: 18px 24px 36px 24px; }
  .panel { display: none; }
  .panel.active { display: block; }
  .sev {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    white-space: nowrap;
  }
  .sev-Critical { background: var(--crit-bg); color: var(--crit-fg); }
  .sev-High { background: var(--high-bg); color: var(--high-fg); }
  .sev-Medium { background: var(--med-bg); color: var(--med-fg); }
  .sev-Low { background: var(--low-bg); color: var(--low-fg); }
  .sev-Informational { background: var(--info-bg); color: var(--info-fg); }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
    align-items: center;
  }
  input, select {
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 6px;
    padding: 7px 10px;
    font-size: 13px;
  }
  input[type="search"] { min-width: 260px; flex: 1; }
  .split {
    display: grid;
    grid-template-columns: minmax(320px, 420px) 1fr;
    gap: 16px;
    align-items: start;
  }
  @media (max-width: 960px) { .split { grid-template-columns: 1fr; } }
  .list-col {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    max-height: 72vh;
    overflow-y: auto;
  }
  .list-item {
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
    transition: background 0.12s;
  }
  .list-item:hover { background: var(--elevated); }
  .list-item.selected { background: #1d4ed833; border-left: 3px solid var(--accent); }
  .list-item .title { font-weight: 600; font-size: 13px; margin-top: 4px; }
  .list-item .meta { font-size: 11px; color: var(--muted); margin-top: 3px; }
  .detail-col {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    min-height: 400px;
    max-height: 72vh;
    overflow-y: auto;
  }
  .btn-link {
    display: inline-block;
    padding: 4px 10px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 600;
    background: var(--elevated);
    border: 1px solid var(--border);
  }
  .qt-sym-hl {
    background: #41cd5228;
    color: #86efac;
    border-bottom: 1.5px solid #41cd52;
    border-radius: 2px;
    padding: 0 1px;
  }
    color: #93c5fd;
    cursor: pointer;
    margin-right: 6px;
    margin-top: 4px;
  }
  .btn-link:hover { background: #1e3a8a; text-decoration: none; }
  .btn-link.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  .ev-card {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    margin-top: 8px;
  }
  .code-snippet {
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: 12px;
    background: #0b1120;
    padding: 6px 8px;
    border-radius: 4px;
    overflow-x: auto;
    margin-top: 6px;
    white-space: pre;
    color: #e2e8f0;
  }
  /* SonarQube-style Code Explorer */
  .code-viewer {
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: 12px;
    background: #0b1120;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }
  .code-line {
    display: flex;
    border-bottom: 1px solid #1e293b55;
  }
  .code-line.has-issue { background: #7f1d1d44; }
  .code-line.highlight-target { background: #1d4ed855; outline: 1px solid var(--accent); }
  .ln-num {
    width: 54px;
    flex-shrink: 0;
    text-align: right;
    padding: 2px 10px;
    color: var(--muted);
    background: #0f172a;
    border-right: 1px solid var(--border);
    user-select: none;
  }
  .ln-code {
    padding: 2px 12px;
    white-space: pre;
    flex: 1;
    color: #e2e8f0;
  }
  .inline-issue {
    margin: 4px 12px 8px 64px;
    padding: 8px 12px;
    border-radius: 6px;
    background: var(--surface);
    border-left: 4px solid #f59e0b;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 12px;
  }
  .inline-issue.sev-border-Critical { border-left-color: #ef4444; }
  .inline-issue.sev-border-High { border-left-color: #f59e0b; }
  .inline-issue.sev-border-Medium { border-left-color: #3b82f6; }
  .inline-issue.sev-border-Low { border-left-color: #14b8a6; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    margin-bottom: 14px;
  }
  .card h3 { margin: 0 0 8px 0; font-size: 15px; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
    margin-top: 8px;
  }
  th, td {
    text-align: left;
    padding: 8px 10px;
    border: 1px solid var(--border);
    vertical-align: top;
  }
  th { background: var(--elevated); font-weight: 600; }
  tr.total-row { background: #1e3a8a55; font-weight: 700; }
  .md-box {
    background: #0b1120;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 18px;
    white-space: pre-wrap;
    font-family: Consolas, "Cascadia Code", monospace;
    font-size: 12.5px;
    line-height: 1.55;
    max-height: 70vh;
    overflow: auto;
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1 id="hdr-title">Auditoria Estática — Code Explorer</h1>
    <div class="sub" id="hdr-sub"></div>
  </div>
  <div class="pill-row" id="hdr-pills"></div>
</header>

<section class="kpi-strip" id="kpi-strip"></section>
<section style="padding:0 24px 8px 24px;" id="stack-strip"></section>

<nav class="tabs">
  <button class="tab-btn active" data-tab="overview"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z" fill="#60a5fa"/></svg>In&iacute;cio &amp; Evolu&ccedil;&atilde;o</button>
  <button class="tab-btn" data-tab="issues"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M4 6h16v2H4V6zm0 5h16v2H4v-2zm0 5h10v2H4v-2zm13 0l3 3-3 3v-6z" fill="#fbbf24"/></svg>Issues (<span id="cnt-issues">0</span>)</button>
  <button class="tab-btn" data-tab="files"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M9.4 16.6L4.8 12l4.6-4.6L8 6l-6 6 6 6 1.4-1.4zm5.2 0l4.6-4.6-4.6-4.6L16 6l6 6-6 6-1.4-1.4z" fill="#a78bfa"/></svg>Arquivos &amp; C&oacute;digo (<span id="cnt-files">0</span>)</button>
  <button class="tab-btn" data-tab="tasks"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm1 11h-5v-2h3V6h2v7z" fill="#34d399"/></svg>Tarefas &amp; Horas (<span id="cnt-tasks">0</span>)</button>
  <button class="tab-btn" data-tab="quality"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M12 4a9 9 0 0 0-9 9c0 2.7 1.2 5.1 3.1 6.7l1.4-1.4A7 7 0 1 1 19 13c0 1.9-.8 3.6-2 4.9l1.4 1.4A8.96 8.96 0 0 0 21 13a9 9 0 0 0-9-9zm0 4v5l3.5 3.5 1.4-1.4-2.9-2.9V8h-2z" fill="#38bdf8"/></svg>Qualidade &amp; Complexidade (<span id="cnt-quality">0</span>)</button>
  <button class="tab-btn" data-tab="security"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm0 11h-2V7h2v6zm0 4h-2v-2h2v2z" fill="#f87171"/></svg>Seguran&ccedil;a CWE (<span id="cnt-security">0</span>)</button>
  <button class="tab-btn" id="tab-btn-qt" data-tab="qt" style="display:none;"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><rect x="2" y="3" width="20" height="18" rx="4" fill="#41cd52"/><text x="12" y="16" text-anchor="middle" fill="#0b1120" font-size="11" font-weight="800">Qt</text></svg>Qt Framework (<span id="cnt-qt">0</span>)</button>
  <button class="tab-btn" data-tab="components"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M12 2L2 7l10 5 10-5-10-5zm0 7.2L4.2 13 12 16.8 19.8 13 12 9.2zm0 5.8l-7.8 3.8L12 22.6l7.8-3.8L12 15z" fill="#c084fc"/></svg>Componentes &amp; Matrizes (<span id="cnt-sections">0</span>)</button>
  <button class="tab-btn" data-tab="patches"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M18 20H4V6h9V4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-9h-2v9zm-7.79-3.17l-1.96-2.36L5.5 18h11l-3.54-4.71zM20 4V1h-2v3h-3v2h3v2.99h2V6h3V4h-3z" fill="#2dd4bf"/></svg>Patches .diff (<span id="cnt-patches">0</span>)</button>
  <button class="tab-btn" data-tab="markdown"><svg width="14" height="14" viewBox="0 0 24 24" style="vertical-align:-2px;margin-right:5px;"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-5V3.5L18.5 9H13z" fill="#94a3b8"/></svg>Relat&oacute;rios .md (<span id="cnt-md">0</span>)</button>
</nav>

<main>
  <!-- TAB 0: OVERVIEW & EVOLUTION DASHBOARD -->
  <section class="panel active" id="panel-overview"></section>

  <!-- TAB 1: ISSUES -->
  <section class="panel" id="panel-issues">
    <div class="toolbar">
      <select id="f-domain">
        <option value="ALL">Natureza: Todas</option>
        <option value="migration">Migra&ccedil;&atilde;o / Upgrade</option>
        <option value="quality">Qualidade &amp; AST</option>
        <option value="security">Seguran&ccedil;a CWE</option>
        <option value="compliance">MISRA / ISO CERT</option>
        <option value="abi">ABI / Build / Includes</option>
      </select>
      <select id="f-sev">
        <option value="ALL">Severidade: Todas</option>
        <option value="Critical">Critical</option>
        <option value="High">High</option>
        <option value="Medium">Medium</option>
        <option value="Low">Low</option>
        <option value="Informational">Informational</option>
      </select>
      <select id="f-comp"><option value="ALL">Componente: Todos</option></select>
      <select id="f-proj"><option value="ALL">Projeto: Todos</option></select>
      <input type="search" id="f-search" placeholder="Filtrar por regra, arquivo, mensagem ou projeto..." />
    </div>
    <div class="split">
      <div class="list-col" id="issues-list"></div>
      <div class="detail-col" id="issue-detail">
        <p style="color:var(--muted)">Selecione um issue à esquerda para ver detalhes, recomendação e hiperlinks para os arquivos afetados.</p>
      </div>
    </div>
  </section>

  <!-- TAB 2: FILES & CODE (SONARQUBE VIEW) -->
  <section class="panel" id="panel-files">
    <div class="toolbar">
      <input type="search" id="file-search" placeholder="Filtrar arquivos pelo caminho ou projeto..." />
      <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;color:#fca5a5;cursor:pointer;padding:4px 10px;border:1px solid #ef444466;border-radius:6px;background:#7f1d1d33;">
        <input type="checkbox" id="file-only-high" /> S&oacute; Bloqueadores / Critical &amp; High
      </label>
    </div>
    <div class="split">
      <div class="list-col" id="files-list"></div>
      <div class="detail-col" id="file-viewer">
        <p style="color:var(--muted)">Selecione um arquivo à esquerda (ou clique em qualquer link de linha na aba Issues) para inspecionar o código anotado.</p>
      </div>
    </div>
  </section>

  <!-- TAB 3: TASKS & HOURS -->
  <section class="panel" id="panel-tasks"></section>

  <!-- TAB 3b: CODE QUALITY & COMPLEXITY -->
  <section class="panel" id="panel-quality"></section>

  <!-- TAB 3c: SECURITY (CWE) -->
  <section class="panel" id="panel-security"></section>

  <!-- TAB 3d: CONDITIONAL DEDICATED QT FRAMEWORK ANALYSIS -->
  <section class="panel" id="panel-qt"></section>

  <!-- TAB 4: COMPONENT MATRICES -->
  <section class="panel" id="panel-components"></section>

  <!-- TAB 4b: SUGGESTED READ-ONLY DIFF PATCHES -->
  <section class="panel" id="panel-patches"></section>

  <!-- TAB 5: MARKDOWN REPORTS -->
  <section class="panel" id="panel-markdown">
    <div class="toolbar">
      <label for="md-select" style="color:var(--muted);font-weight:600;">Relatório Markdown:</label>
      <select id="md-select" style="min-width:320px;"></select>
    </div>
    <div class="md-box" id="md-content"></div>
  </section>
</main>

<script id="audit-data" type="application/json">__EMBEDDED_JSON__</script>
<script>
(function() {
  const DATA = JSON.parse(document.getElementById("audit-data").textContent);
  const M = DATA.meta;
  const I18N = (M && M.i18n) ? M.i18n : {};
  function tr(key, fallback) {
    return (Object.prototype.hasOwnProperty.call(I18N, key) && I18N[key]) ? I18N[key] : (fallback || key);
  }
  function _applyHtmlI18nTabs() {
    const map = {
      overview: "html.tab.overview",
      issues: "html.tab.issues",
      files: "html.tab.files",
      tasks: "html.tab.tasks",
      quality: "html.tab.quality",
      security: "html.tab.security",
      qt: "html.tab.qt",
      components: "html.tab.components",
      patches: "html.tab.patches",
      markdown: "html.tab.md"
    };
    document.querySelectorAll(".tab-btn[data-tab]").forEach(btn => {
      const k = map[btn.dataset.tab];
      if (!k || !I18N[k]) return;
      const svg = btn.querySelector("svg");
      const cnt = btn.querySelector(".cnt");
      const svgHtml = svg ? svg.outerHTML : "";
      const cntHtml = cnt ? ` ${cnt.outerHTML}` : "";
      btn.innerHTML = `${svgHtml}${esc(I18N[k])}${cntHtml}`;
    });
  }

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function sevBadge(s) {
    const label = esc(s || "Informational");
    return `<span class="sev sev-${label}">${label}</span>`;
  }

  function domainIconSvg(ruleId, size) {
    const sz = size || 18;
    const rid = String(ruleId || "").toUpperCase();
    if (rid.includes("CWE78")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Command Injection"><rect x="2" y="4" width="20" height="16" rx="3" fill="#ef4444"/><path d="M6 9l3.5 3L6 15M11.5 15h6" stroke="#ffffff" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    }
    if (rid.includes("CWE120")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Buffer Overflow"><rect x="3" y="6" width="18" height="12" rx="2" fill="#f97316"/><path d="M7 10v4M11 10v4M15 10v4M19 9l2 3-2 3" stroke="#ffffff" stroke-width="1.8" fill="none" stroke-linecap="round"/></svg>`;
    }
    if (rid.includes("CWE134")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Format String"><circle cx="12" cy="12" r="10" fill="#f59e0b"/><text x="12" y="16" text-anchor="middle" fill="#0b1120" font-size="11" font-weight="800">%s</text></svg>`;
    }
    if (rid.includes("CWE416")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Use-After-Free"><circle cx="12" cy="12" r="10" fill="#ef4444"/><path d="M8 12h8M12 8v8M7 7l10 10" stroke="#ffffff" stroke-width="2" stroke-linecap="round"/></svg>`;
    }
    if (rid.includes("CWE190")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Integer Overflow"><rect x="3" y="3" width="18" height="18" rx="4" fill="#f97316"/><text x="12" y="16" text-anchor="middle" fill="#ffffff" font-size="12" font-weight="800">++</text></svg>`;
    }
    if (rid.includes("CWE327")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Weak Crypto"><rect x="5" y="11" width="14" height="10" rx="2" fill="#eab308"/><path d="M8 11V7a4 4 0 0 1 7.6-1.6" stroke="#eab308" stroke-width="2.2" fill="none" stroke-linecap="round"/><circle cx="12" cy="16" r="1.5" fill="#0b1120"/></svg>`;
    }
    if (rid.includes("CYCLOMATIC")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Cyclomatic Complexity"><circle cx="6" cy="6" r="3" fill="#38bdf8"/><circle cx="18" cy="6" r="3" fill="#f59e0b"/><circle cx="18" cy="18" r="3" fill="#ef4444"/><path d="M6 9v6a3 3 0 0 0 3 3h6M9 6h6" stroke="#94a3b8" stroke-width="2" fill="none"/></svg>`;
    }
    if (rid.includes("NESTING")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Deep Nesting"><path d="M4 5h16v3H4V5zm3 5h13v3H7v-3zm3 5h10v3H10v-3z" fill="#f59e0b"/></svg>`;
    }
    if (rid.includes("OVERSIZED")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Oversized Function"><rect x="7" y="2" width="10" height="20" rx="2" fill="#3b82f6"/><path d="M10 6h4M10 10h4M10 14h4M10 18h4" stroke="#ffffff" stroke-width="1.8"/></svg>`;
    }
    if (rid.includes("GOD-CLASS")) {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="God Class"><polygon points="12,2 21,7 21,17 12,22 3,17 3,7" fill="#a855f7"/><path d="M12 22V12M21 7l-9 5-9-5" stroke="#ffffff" stroke-width="1.6" fill="none"/></svg>`;
    }
    return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;"><circle cx="12" cy="12" r="9" fill="#64748b"/></svg>`;
  }

  function classifyIssueDomain(ruleId, originComponent) {
    const rid = String(ruleId || "").toUpperCase();
    const oc = String(originComponent || "").toLowerCase();
    if (rid.startsWith("SEC-") || rid.includes("CWE") || oc === "core.security_cwe") {
      return "security";
    }
    if (rid.startsWith("MISRA-") || rid.startsWith("ISO-CERT-") || rid.startsWith("CERT-") || oc === "plugin.misra_iso") {
      return "compliance";
    }
    if (rid.startsWith("QUAL-") || rid.startsWith("AST-") || oc === "core.code_quality" || oc === "core.ast_declarations") {
      return "quality";
    }
    if (rid.startsWith("ABI-") || rid.startsWith("INC-") || rid.startsWith("PP-") || rid.startsWith("BUILD-") || rid.startsWith("TU-") || oc === "core.abi_dependencies" || oc === "core.include_preprocessor") {
      return "abi";
    }
    return "migration";
  }

  function domainTagHtml(ruleId, originComponent) {
    const kind = classifyIssueDomain(ruleId, originComponent);
    const meta = {
      migration: [
        "Migra\u00e7\u00e3o",
        "#a78bfa",
        "#4c1d9555",
        `<svg width="11" height="11" viewBox="0 0 24 24" style="vertical-align:-1px;"><path d="M12 2l6 7h-4v8h-4V9H6l6-7zm-7 17h14v2H5v-2z" fill="#c4b5fd"/></svg>`
      ],
      quality: [
        "Qualidade",
        "#38bdf8",
        "#0c4a6e66",
        `<svg width="11" height="11" viewBox="0 0 24 24" style="vertical-align:-1px;"><path d="M12 4a9 9 0 0 0-9 9c0 2.7 1.2 5.1 3.1 6.7l1.4-1.4A7 7 0 1 1 19 13c0 1.9-.8 3.6-2 4.9l1.4 1.4A8.96 8.96 0 0 0 21 13a9 9 0 0 0-9-9zm0 4v5l3.5 3.5 1.4-1.4-2.9-2.9V8h-2z" fill="#7dd3fc"/></svg>`
      ],
      security: [
        "Seguran\u00e7a CWE",
        "#f87171",
        "#7f1d1d66",
        `<svg width="11" height="11" viewBox="0 0 24 24" style="vertical-align:-1px;"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z" fill="#fca5a5"/></svg>`
      ],
      compliance: [
        "MISRA / CERT",
        "#f59e0b",
        "#78350f66",
        `<svg width="11" height="11" viewBox="0 0 24 24" style="vertical-align:-1px;"><path d="M5 21h14v-2H5v2zm14.7-9.3l-5.4-5.4-1.4 1.4 1.3 1.3-5.2 5.2-1.3-1.3-1.4 1.4 5.4 5.4 1.4-1.4-1.3-1.3 5.2-5.2 1.3 1.3 1.4-1.4z" fill="#fcd34d"/></svg>`
      ],
      abi: [
        "ABI / Build",
        "#2dd4bf",
        "#134e4a66",
        `<svg width="11" height="11" viewBox="0 0 24 24" style="vertical-align:-1px;"><path d="M12 2L2 7l10 5 10-5-10-5zm0 7.2L4.2 13 12 16.8 19.8 13 12 9.2z" fill="#5eead4"/></svg>`
      ]
    }[kind];
    return `<span style="display:inline-flex;align-items:center;gap:4px;padding:1px 7px;border-radius:999px;font-size:10.5px;font-weight:700;background:${meta[2]};border:1px solid ${meta[1]};color:${meta[1]};vertical-align:middle;margin-right:4px;">${meta[3]}<span>${esc(meta[0])}</span></span>`;
  }

  function refPillsHtml(refs) {
    if (!Array.isArray(refs) || !refs.length) return "";
    return `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;">` + refs.map(r => {
      const isWeak = r.layer === "weakness_taxonomy";
      const bg = isWeak ? "#7c2d1244" : "#1e3a8a44";
      const bd = isWeak ? "#f97316" : "#3b82f6";
      const fg = isWeak ? "#fdba74" : "#93c5fd";
      const tag = isWeak ? "Fraqueza" : "Norma/Guideline";
      return `<span title="${esc(r.title + " — " + r.summary + " (" + r.edition + ", " + r.published_date + ")")}" style="display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;font-size:11px;background:${bg};border:1px solid ${bd};color:${fg};"><strong>${esc(r.code)}</strong> <span style="opacity:0.85;">(${esc(tag)} &middot; ${esc(r.edition)})</span></span>`;
    }).join("") + `</div>`;
  }

  function statusIconSvg(code, size) {
    const sz = size || 20;
    if (code === "ready") {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Pronto"><circle cx="12" cy="12" r="10" fill="#10b981"/><path d="M7.5 12.5l3 3 6-6.5" fill="none" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
    }
    if (code === "blocked") {
      return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Bloqueado"><circle cx="12" cy="12" r="10" fill="#ef4444"/><path d="M8.5 8.5l7 7M15.5 8.5l-7 7" fill="none" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round"/></svg>`;
    }
    return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" style="vertical-align:middle;flex-shrink:0;" aria-label="Atenção"><path d="M12 2.5L22 20.5H2L12 2.5z" fill="#f59e0b"/><path d="M12 9v5.2" stroke="#0b1120" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="17.2" r="1.3" fill="#0b1120"/></svg>`;
  }

  function fmtHours(lo, hi) {
    if (!hi || hi <= 0) return "A definir";
    const rLo = Math.round(lo);
    const rHi = Math.round(hi);
    const mid = Math.round((lo + hi) / 2);
    const core = rLo === rHi ? `${rHi}h` : `~${mid}h (${rLo} a ${rHi}h)`;
    if (mid < 8) return core;
    if (mid >= 40) {
      const w = (Math.round((mid / 40) * 10) / 10).toString().replace(".", ",");
      return `${core} • ~${w} ${w === "1" ? "semana" : "semanas"} (1 dev)`;
    }
    const d = (Math.round((mid / 8) * 10) / 10).toString().replace(".", ",");
    return `${core} • ~${d} ${d === "1" ? "dia útil" : "dias úteis"}`;
  }

  // Header & KPIs
  document.getElementById("hdr-title").textContent = `${M.project_name || "Projeto"} — Relatório de Auditoria (${M.date_label || M.audit_id})`;
  document.getElementById("hdr-sub").textContent = `Projeto: ${M.project_name || "n/a"} | Raiz: ${M.root_path || "n/a"} | Execução: ${M.audit_id} (${M.duration_seconds.toFixed(2)}s)`;
  const pills = document.getElementById("hdr-pills");
  const mp = M.migration_profile || {};
  const migTxt = mp.source_language
    ? `${mp.source_language} (${mp.source_standard || "auto"}) -> ${mp.target_language || "same"} (${mp.target_standard || "auto"})`
    : "Auditoria Estática";
  _applyHtmlI18nTabs();
  pills.innerHTML =
    `<span class="pill ok">${esc(tr("html.pill.offline", "100% Offline & Somente Leitura"))}</span>` +
    `<span class="pill">${esc(migTxt)}</span>` +
    `<span class="pill">${M.partial_audit ? esc(tr("html.pill.partial", "PARCIAL")) : esc(tr("html.pill.complete", "COMPLETO"))}</span>`;

  const sev = M.by_severity || {};
  document.getElementById("kpi-strip").innerHTML = [
    [tr("results.kpi.projects", "Projetos"), M.projects_count, "#60a5fa"],
    [tr("results.kpi.files_analyzed", "Arquivos Analisados"), M.files_analyzed, "#34d399"],
    [tr("results.kpi.files_with_issues", "Arquivos c/ Issues"), DATA.files.length, "#fbbf24"],
    [tr("results.kpi.total_issues", "Issues Totais"), M.findings_total, M.findings_total ? "#fbbf24" : "#34d399"],
    [tr("results.kpi.critical_high", "Critical / High"), `${sev.Critical || 0} / ${sev.High || 0}`, (sev.Critical || sev.High) ? "#f87171" : "#34d399"],
    [tr("results.kpi.estimated_hours", "Horas Estimadas"), fmtHours(M.total_hours_min, M.total_hours_max), "#60a5fa"]
  ].map(([l, v, c]) => `<div class="kpi"><div class="lbl">${esc(l)}</div><div class="val" style="color:${c}">${esc(v)}</div></div>`).join("");

  const stackRows = M.detected_stack || [];
  if (stackRows.length) {
    document.getElementById("stack-strip").innerHTML = `
      <div class="card" style="margin:0;padding:12px 16px;">
        <h3 style="margin:0 0 6px 0;font-size:13px;color:#93c5fd;">Stack e Vers&otilde;es Detectadas no Projeto</h3>
        <table style="margin-top:0;">
          <thead><tr><th style="width:22%">Dimens&atilde;o</th><th style="width:36%">Vers&otilde;es / Tecnologias</th><th>Detalhes</th></tr></thead>
          <tbody>${stackRows.map(r => `<tr><td><strong>${esc(r.category)}</strong></td><td>${esc(r.detected)}</td><td style="color:var(--muted)">${esc(r.details)}</td></tr>`).join("")}</tbody>
        </table>
      </div>`;
  }

  const qualityIssues = DATA.issues.filter(it => String(it.rule_id || "").startsWith("QUAL-") || it.origin_component === "core.code_quality");
  const securityIssues = DATA.issues.filter(it => classifyIssueDomain(it.rule_id, it.origin_component) === "security");
  const qtSection = DATA.sections.find(s => s.component_id === "plugin.qt") || null;
  const otherSections = DATA.sections.filter(s =>
    s.component_id !== "core.code_quality" &&
    s.component_id !== "core.security_cwe" &&
    s.component_id !== "core.vuln_intel" &&
    s.component_id !== "plugin.qt"
  );

  document.getElementById("cnt-issues").textContent = DATA.issues.length;
  document.getElementById("cnt-files").textContent = DATA.files.length;
  document.getElementById("cnt-tasks").textContent = DATA.tasks.length;
  document.getElementById("cnt-quality").textContent = qualityIssues.length;
  document.getElementById("cnt-security").textContent = securityIssues.length;
  if (qtSection) {
    const qtBtn = document.getElementById("tab-btn-qt");
    const qtUnitsCount = (qtSection.metrics && Array.isArray(qtSection.metrics.qt_units))
      ? qtSection.metrics.qt_units.length
      : Number((qtSection.metrics && qtSection.metrics.logical_units_count) || 0);
    if (qtBtn) qtBtn.style.display = "";
    const qtCntEl = document.getElementById("cnt-qt");
    if (qtCntEl) qtCntEl.textContent = qtUnitsCount;
  }
  document.getElementById("cnt-sections").textContent = otherSections.length;
  document.getElementById("cnt-patches").textContent = (DATA.patches && DATA.patches.exists) ? DATA.patches.files_count : 0;
  document.getElementById("cnt-md").textContent = DATA.markdown_reports.length;

  // --- TAB 0: OVERVIEW & EVOLUTION CHART (100% OFFLINE SVG) ---
  function renderOverviewPanel() {
    const ovEl = document.getElementById("panel-overview");
    if (!ovEl) return;
    const hist = DATA.history || [];
    const curSev = M.by_severity || {};
    const totalNow = M.findings_total || 0;
    const latestPt = hist.length ? hist[hist.length - 1] : null;

    let trendBadge = `<span class="pill">Baseline inicial (1&ordf; execu&ccedil;&atilde;o)</span>`;
    if (hist.length >= 2 && latestPt) {
      const d = Number(latestPt.delta_vs_previous || 0);
      if (d < 0) {
        trendBadge = `<span class="pill ok">&#8595; Melhorou: ${d} issue(s) vs execu&ccedil;&atilde;o anterior</span>`;
      } else if (d > 0) {
        trendBadge = `<span class="pill" style="background:var(--crit-bg);border-color:#ef4444;color:var(--crit-fg);">&#8593; Piorou: +${d} issue(s) vs execu&ccedil;&atilde;o anterior</span>`;
      } else {
        trendBadge = `<span class="pill">= Est&aacute;vel (0 altera&ccedil;&otilde;es vs execu&ccedil;&atilde;o anterior)</span>`;
      }
    }

    const sevSpecs = [
      ["Critical", curSev.Critical || 0, "#ef4444", "var(--crit-bg)", "var(--crit-fg)"],
      ["High", curSev.High || 0, "#f59e0b", "var(--high-bg)", "var(--high-fg)"],
      ["Medium", curSev.Medium || 0, "#3b82f6", "var(--med-bg)", "var(--med-fg)"],
      ["Low", curSev.Low || 0, "#14b8a6", "var(--low-bg)", "var(--low-fg)"],
      ["Informational", curSev.Informational || 0, "#94a3b8", "var(--info-bg)", "var(--info-fg)"]
    ];
    const sevCards = sevSpecs.map(([name, cnt, barCol, bg, fg]) => {
      const pct = totalNow > 0 ? Math.round((cnt / totalNow) * 100) : 0;
      return `
        <div class="card" data-filter-sev="${esc(name)}" style="margin:0;cursor:pointer;border-top:3px solid ${barCol};">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span style="font-size:11px;text-transform:uppercase;color:var(--muted);font-weight:700;">${esc(name)}</span>
            <span style="font-size:11px;padding:1px 6px;border-radius:999px;background:${bg};color:${fg};">${pct}%</span>
          </div>
          <div style="font-size:28px;font-weight:800;color:${fg};margin:4px 0;">${cnt}</div>
          <div style="height:6px;background:var(--bg);border-radius:4px;overflow:hidden;">
            <div style="width:${pct}%;height:100%;background:${barCol};"></div>
          </div>
          <div style="font-size:11px;color:var(--muted);margin-top:6px;">Clique para filtrar na aba Issues</div>
        </div>`;
    }).join("");

    // Offline SVG stacked-bar + trend-line chart across executions
    const chartPts = hist.slice(-12);
    let svgHtml = `<p style="color:var(--muted);margin:8px 0;">Execute novas auditorias na mesma pasta de sa&iacute;da para acompanhar a curva de evolu&ccedil;&atilde;o.</p>`;
    if (chartPts.length >= 1) {
      const W = Math.max(640, chartPts.length * 96 + 90);
      const H = 260;
      const padL = 46, padR = 26, padT = 34, padB = 56;
      const plotW = W - padL - padR;
      const plotH = H - padT - padB;
      const maxVal = Math.max(1, ...chartPts.map(pt => Number(pt.findings_total || 0)));
      const stepX = plotW / Math.max(1, chartPts.length);
      const barW = Math.min(48, stepX * 0.56);

      const gridLines = [0, 0.25, 0.5, 0.75, 1.0].map(f => {
        const y = (padT + plotH * (1 - f)).toFixed(1);
        const v = Math.round(maxVal * f);
        return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#334155" stroke-dasharray="3,3" stroke-width="1"/>` +
               `<text x="${padL - 8}" y="${Number(y) + 4}" text-anchor="end" fill="#94a3b8" font-size="10">${v}</text>`;
      }).join("");

      const linePts = [];
      const bars = chartPts.map((pt, i) => {
        const cx = padL + stepX * i + stepX / 2;
        const bx = cx - barW / 2;
        const tot = Number(pt.findings_total || 0);
        const topY = padT + plotH - (tot / maxVal) * plotH;
        linePts.push(`${cx.toFixed(1)},${topY.toFixed(1)}`);

        const segs = [
          [Number(pt.low || 0) + Number(pt.informational || 0), "#14b8a6"],
          [Number(pt.medium || 0), "#3b82f6"],
          [Number(pt.high || 0), "#f59e0b"],
          [Number(pt.critical || 0), "#ef4444"]
        ];
        let curBottom = padT + plotH;
        const rects = segs.map(([val, col]) => {
          if (!val) return "";
          const h = (val / maxVal) * plotH;
          curBottom -= h;
          return `<rect x="${bx.toFixed(1)}" y="${curBottom.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1, h).toFixed(1)}" fill="${col}" rx="2"/>`;
        }).join("");

        const d = Number(pt.delta_vs_previous || 0);
        const dTxt = i === 0 ? "Base" : (d < 0 ? `↓${d}` : (d > 0 ? `↑+${d}` : "=0"));
        const dCol = i === 0 ? "#94a3b8" : (d < 0 ? "#34d399" : (d > 0 ? "#f87171" : "#94a3b8"));
        const lblShort = (pt.date_label || pt.audit_id).slice(0, 16);
        const curMark = pt.is_current ? ` stroke="#f8fafc" stroke-width="1.5"` : "";
        const verShiftMark = pt.engine_version_changed
          ? `<line x1="${(bx - 6).toFixed(1)}" y1="${padT}" x2="${(bx - 6).toFixed(1)}" y2="${padT + plotH}" stroke="#f59e0b" stroke-width="1.2" stroke-dasharray="3,3" opacity="0.85"/>` +
            `<text x="${cx.toFixed(1)}" y="${H - 4}" text-anchor="middle" fill="#fbbf24" font-size="8.5" font-weight="700">v${esc(pt.previous_tool_version)}&#8594;v${esc(pt.tool_version)}</text>`
          : (pt.tool_version ? `<text x="${cx.toFixed(1)}" y="${H - 4}" text-anchor="middle" fill="#64748b" font-size="8.5">v${esc(pt.tool_version)}</text>` : "");
        const sbTag = pt.sandbox_verified ? " &#10003;" : "";
        return `
          <g>
            ${rects}
            ${pt.is_current ? `<rect x="${(bx - 2).toFixed(1)}" y="${topY.toFixed(1)}" width="${(barW + 4).toFixed(1)}" height="${Math.max(2, padT + plotH - topY).toFixed(1)}" fill="none"${curMark} rx="3"/>` : ""}
            <text x="${cx.toFixed(1)}" y="${Math.max(14, topY - 14).toFixed(1)}" text-anchor="middle" fill="#f8fafc" font-size="11" font-weight="700">${tot}</text>
            <text x="${cx.toFixed(1)}" y="${Math.max(24, topY - 3).toFixed(1)}" text-anchor="middle" fill="${dCol}" font-size="10" font-weight="600">${dTxt}</text>
            <text x="${cx.toFixed(1)}" y="${H - 32}" text-anchor="middle" fill="${pt.sandbox_verified ? "#34d399" : "#cbd5e1"}" font-size="10">#${i + 1}${sbTag}</text>
            <text x="${cx.toFixed(1)}" y="${H - 18}" text-anchor="middle" fill="#94a3b8" font-size="9">${esc(lblShort)}</text>
            ${verShiftMark}
          </g>`;
      }).join("");

      const poly = chartPts.length >= 2
        ? `<polyline points="${linePts.join(" ")}" fill="none" stroke="#60a5fa" stroke-width="2" opacity="0.85"/>` +
          linePts.map(xy => { const [x, y] = xy.split(","); return `<circle cx="${x}" cy="${y}" r="3.5" fill="#60a5fa"/>`; }).join("")
        : "";

      svgHtml = `
        <div style="overflow-x:auto;">
          <svg viewBox="0 0 ${W} ${H}" style="width:100%;max-width:${W}px;height:auto;display:block;background:#0b1120;border:1px solid var(--border);border-radius:8px;">
            ${gridLines}
            ${bars}
            ${poly}
          </svg>
        </div>
        <div style="display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:11px;color:var(--muted);">
          <span><strong style="color:#ef4444;">&#9632;</strong> Critical</span>
          <span><strong style="color:#f59e0b;">&#9632;</strong> High</span>
          <span><strong style="color:#3b82f6;">&#9632;</strong> Medium</span>
          <span><strong style="color:#14b8a6;">&#9632;</strong> Low / Info</span>
          <span><strong style="color:#60a5fa;">&#9679;&mdash;&#9679;</strong> Linha de tend&ecirc;ncia total</span>
          <span><strong style="color:#34d399;">&#8595;</strong> Melhorou &nbsp;|&nbsp; <strong style="color:#f87171;">&#8593;</strong> Piorou</span>
          <span><strong style="color:#fbbf24;">&#8942;</strong> Mudan&ccedil;a de vers&atilde;o do motor</span>
          <span><strong style="color:#34d399;">&#10003;</strong> Sandbox/Clang Verificado</span>
        </div>`;
    }

    const histRows = hist.slice().reverse().map((pt, idx) => {
      const runNo = hist.length - idx;
      const d = Number(pt.delta_vs_previous || 0);
      const evo = pt.trend_status === "baseline"
        ? `<span style="color:var(--muted)">Baseline</span>`
        : (d < 0
            ? `<span style="color:#34d399;font-weight:700;">&#8595; Melhorou (${d})</span>`
            : (d > 0
                ? `<span style="color:#f87171;font-weight:700;">&#8593; Piorou (+${d})</span>`
                : `<span style="color:var(--muted)">= Est&aacute;vel (0)</span>`));
      const rowBg = pt.is_current ? ` style="background:#1e3a8a33;"` : "";
      const verPill = pt.tool_version
        ? `<span class="pill" style="font-size:9.5px;padding:1px 6px;margin-left:4px;">v${esc(pt.tool_version)}</span>`
        : "";
      const shiftPill = pt.engine_version_changed
        ? `<span class="pill" title="Mudan&ccedil;a de vers&atilde;o do motor HermitCore entre execu&ccedil;&otilde;es: varia&ccedil;&otilde;es podem refletir novas regras ou consolida&ccedil;&atilde;o de unidades." style="font-size:9.5px;padding:1px 6px;margin-left:4px;border-color:#f59e0b;background:#78350f44;color:#fcd34d;font-weight:700;">Motor v${esc(pt.previous_tool_version)} &rarr; v${esc(pt.tool_version)}</span>`
        : "";
      const sbPill = pt.sandbox_verified
        ? `<span class="pill" title="Valida&ccedil;&atilde;o externa do Sandbox Verifier registrada nesta auditoria." style="font-size:9.5px;padding:1px 6px;margin-left:4px;border-color:#10b981;background:#064e3b44;color:#6ee7b7;font-weight:700;">&#10003; ${esc(pt.sandbox_label || "Clang Verificado")}</span>`
        : "";
      return `
        <tr${rowBg}>
          <td>#${runNo}${pt.is_current ? ' <strong>(Atual)</strong>' : ''}</td>
          <td><strong>${esc(pt.project_name)}</strong>${verPill}${shiftPill}${sbPill}<div style="font-size:10px;color:var(--muted);">${esc(pt.audit_id)}</div></td>
          <td>${esc(pt.date_label)}</td>
          <td><strong>${pt.findings_total}</strong></td>
          <td style="color:#fca5a5;">${pt.critical}</td>
          <td style="color:#fcd34d;">${pt.high}</td>
          <td style="color:#93c5fd;">${pt.medium}</td>
          <td style="color:#5eead4;">${pt.low}</td>
          <td>${evo}</td>
          <td>${esc(pt.hours_friendly || "-")}</td>
        </tr>`;
    }).join("");

    const otherRuns = DATA.other_profile_runs || [];
    const profileLine = M.analysis_profile_label
      ? `<div style="font-size:11px;color:#93c5fd;margin-top:4px;"><strong>Perfil de an&aacute;lise:</strong> ${esc(M.analysis_profile_label)} <code>(${esc(M.analysis_profile_hash || "")})</code></div>`
      : "";
    const otherProfileNotice = otherRuns.length
      ? `<div style="margin-top:10px;padding:10px 12px;border-radius:8px;background:#78350f33;border:1px solid #b45309;font-size:12px;color:#fde68a;">
           <strong>Comparabilidade preservada:</strong> ${otherRuns.length} execu&ccedil;&atilde;o(&otilde;es) anterior(es) deste projeto usaram par&acirc;metros diferentes (ex.: ISO/MISRA, plugins ou padr&atilde;o alvo) e foram separadas deste gr&aacute;fico para evitar falsas varia&ccedil;&otilde;es (registradas em <code>project_history.json</code>).
           <details style="margin-top:6px;"><summary style="cursor:pointer;color:#fcd34d;">Ver execu&ccedil;&otilde;es com outros par&acirc;metros (acesso direto)</summary>
             <ul style="margin:6px 0 0 18px;padding:0;line-height:1.8;">
               ${otherRuns.slice(0, 8).map(o => `<li><code>${esc(o.date_label)}</code> &mdash; <strong>${o.findings_total}</strong> issues &mdash; ${esc(o.analysis_profile_label)}${(o.differences && o.differences.length) ? ` <span style="color:#fbbf24;">(${esc(o.differences.join("; "))})</span>` : ""}${o.report_href ? ` <a class="btn-link" style="padding:2px 8px;margin-left:6px;font-size:11px;" href="${esc(o.report_href)}" target="_blank">Abrir relat&oacute;rio &rarr;</a>` : ""}</li>`).join("")}
             </ul>
           </details>
         </div>`
      : "";

    const V = M.upgrade_verdict || {};
    let verdictCardHtml = "";
    if (V && V.status) {
      const vMap = {
        ready:     ["#10b981", "#064e3b55", "#34d399", "PRONTO"],
        attention: ["#f59e0b", "#78350f44", "#fbbf24", "ATEN&Ccedil;&Atilde;O"],
        blocked:   ["#ef4444", "#7f1d1d44", "#fca5a5", "BLOQUEADO"]
      };
      const vCode = (V.status_code && vMap[V.status_code]) ? V.status_code : "attention";
      const [vBorder, vBg, vFg, vBadge] = vMap[vCode];
      const targetsHtml = (V.targets || []).map(t => {
        const sc = Number(t.readiness_score || 0);
        const tCode = t.status === "Pronto" ? "ready" : (t.status === "Atenção" ? "attention" : "blocked");
        const tCol = tCode === "ready" ? "#34d399" : (tCode === "attention" ? "#fbbf24" : "#f87171");
        return `<span style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:6px;background:var(--bg);border:1px solid var(--border);font-size:11px;">
                  ${statusIconSvg(tCode, 14)}
                  <strong>${esc(t.target_name)}:</strong> <span style="color:${tCol};font-weight:700;">${sc}% (${esc(t.status)})</span>
                </span>`;
      }).join("");
      const blockersHtml = (V.top_blockers || []).length
        ? `<div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--border);">
             <div style="font-size:11px;font-weight:700;text-transform:uppercase;color:var(--muted);margin-bottom:6px;">Principais bloqueadores para o upgrade (clique para inspecionar):</div>
             <div style="display:flex;flex-direction:column;gap:5px;">
               ${(V.top_blockers || []).map(b => `
                 <div data-filter-rule="${esc(b.rule_id)}" style="cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:10px;padding:6px 10px;border-radius:6px;background:var(--bg);border:1px solid var(--border);font-size:12px;">
                   <span>${sevBadge(b.severity)} <strong style="margin-left:4px;">${esc(b.rule_id)}</strong> &mdash; ${esc(b.title)}</span>
                   <span style="color:var(--muted);white-space:nowrap;">${b.occurrences} ocorr. &bull; ${esc(b.hours_friendly || "-")}</span>
                 </div>`).join("")}
             </div>
           </div>`
        : "";
      const SB = V.score_breakdown || {};
      let sbHtml = "";
      if (SB && Object.keys(SB).length) {
        const cList = (SB.blocker_contributions || []).slice(0, 5).map(c =>
          `${esc(c.rule_id)} [${esc(c.severity)}]: -${esc(c.penalty)} pts (${Number(c.occurrences || 1)} ocorr.)`
        ).join(" &middot; ");
        const rfList = (SB.top_risk_files || []).slice(0, 5).map(rf =>
          `${esc(rf.file)} (${Number(rf.score || 0)}/100, ${Number(rf.blocking_issues || 0)} bloq., fan-in ${Number(rf.fan_in || 0)})`
        ).join(" &middot; ");
        sbHtml = `
          <details style="margin-top:10px;background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:8px 12px;">
            <summary style="cursor:pointer;font-weight:700;font-size:12px;color:#93c5fd;">Ver c&aacute;lculo dos scores (Prontid&atilde;o, Risco de Compila&ccedil;&atilde;o &amp; Horas)</summary>
            <div style="margin-top:8px;font-size:11.5px;line-height:1.65;color:var(--text);">
              <div><strong>Prontid&atilde;o (${esc(SB.primary_target || "")}):</strong> ${esc(SB.readiness_formula || "")}</div>
              <div style="color:var(--muted);">Penalidade total: <strong>${esc(SB.penalty_total)}</strong> (bloqueadores: ${esc(SB.blockers_penalty)} &middot; avisos: ${esc(SB.warnings_penalty)}) &nbsp;|&nbsp; ${esc(SB.thresholds || "")}</div>
              ${cList ? `<div style="color:#fca5a5;"><strong>Principais bloqueadores:</strong> ${cList}</div>` : ""}
              <div style="margin-top:4px;"><strong>Risco de Compila&ccedil;&atilde;o:</strong> ${esc(SB.compile_risk_formula || "")}</div>
              ${rfList ? `<div style="color:var(--muted);">Top arquivos: ${rfList}</div>` : ""}
              ${SB.effort_methodology ? `<div style="margin-top:4px;color:var(--muted);"><strong>Esfor&ccedil;o:</strong> ${esc(SB.effort_methodology)}</div>` : ""}
            </div>
          </details>`;
      }
      verdictCardHtml = `
        <div id="upgrade-verdict-card" class="card" style="border:1.5px solid ${vBorder};background:${vBg};">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
            <div style="flex:1;min-width:260px;">
              <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                ${statusIconSvg(vCode, 28)}
                <span style="padding:4px 12px;border-radius:999px;background:${vBorder};color:#0b1120;font-weight:800;font-size:12px;letter-spacing:0.4px;">${vBadge}</span>
                <span style="font-size:16px;font-weight:800;color:${vFg};">${esc(V.headline || "")}</span>
              </div>
              <div style="font-size:12.5px;color:var(--text);margin-top:6px;">${esc(V.rationale || "")}</div>
              <div style="font-size:11px;color:var(--muted);margin-top:4px;">${esc(V.static_disclaimer || "")}</div>
            </div>
            <div style="display:flex;gap:12px;flex-wrap:wrap;">
              <div style="text-align:center;padding:8px 14px;border-radius:8px;background:var(--bg);border:1px solid var(--border);min-width:96px;">
                <div style="font-size:10px;color:var(--muted);text-transform:uppercase;">Prontid&atilde;o</div>
                <div style="font-size:24px;font-weight:800;color:${vFg};">${Number(V.readiness_score || 0)}%</div>
              </div>
              <div style="text-align:center;padding:8px 14px;border-radius:8px;background:var(--bg);border:1px solid var(--border);min-width:96px;">
                <div style="font-size:10px;color:var(--muted);text-transform:uppercase;">Bloqueadores</div>
                <div style="font-size:24px;font-weight:800;color:${Number(V.blockers_count || 0) > 0 ? "#f87171" : "#34d399"};">${Number(V.blockers_count || 0)}</div>
              </div>
              <div style="text-align:center;padding:8px 14px;border-radius:8px;background:var(--bg);border:1px solid var(--border);min-width:110px;">
                <div style="font-size:10px;color:var(--muted);text-transform:uppercase;">P/ Destravar</div>
                <div style="font-size:17px;font-weight:800;color:var(--text);margin-top:4px;">${esc(V.effort_to_unblock || "0h")}</div>
              </div>
              <div style="text-align:center;padding:8px 14px;border-radius:8px;background:var(--bg);border:1px solid var(--border);min-width:105px;">
                <div style="font-size:10px;color:var(--muted);text-transform:uppercase;">Risco Compila&ccedil;&atilde;o</div>
                <div style="font-size:17px;font-weight:800;color:var(--text);margin-top:4px;">${Number(V.compile_risk_score || 0)}/100</div>
              </div>
            </div>
          </div>
          ${targetsHtml ? `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">${targetsHtml}</div>` : ""}
          ${blockersHtml}
          ${sbHtml}
        </div>`;
    }

    const domCounts = { migration: 0, quality: 0, security: 0, compliance: 0, abi: 0 };
    DATA.issues.forEach(it => { domCounts[classifyIssueDomain(it.rule_id, it.origin_component)]++; });
    const domStripHtml = `
      <div class="card" style="padding:12px 16px;">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
          <h3 style="margin:0;">Separa&ccedil;&atilde;o por Natureza: Migra&ccedil;&atilde;o vs. Qualidade vs. Seguran&ccedil;a CWE vs. MISRA/CERT vs. ABI/Build</h3>
          <span style="font-size:11px;color:var(--muted);">Clique em qualquer categoria para filtrar os apontamentos</span>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;">
          <div class="kpi" data-filter-domain="migration" style="cursor:pointer;border-color:#7c3aed88;">
            <div class="lbl" style="color:#c4b5fd;">Migra&ccedil;&atilde;o / Upgrade</div>
            <div class="val" style="color:#a78bfa;">${domCounts.migration}</div>
            <div style="font-size:10.5px;color:var(--muted);margin-top:2px;">ISO C/C++/Ada, Qt, Boost, Codejock, x64, Compilador</div>
          </div>
          <div class="kpi" data-filter-domain="quality" style="cursor:pointer;border-color:#0284c788;">
            <div class="lbl" style="color:#7dd3fc;">Qualidade &amp; AST</div>
            <div class="val" style="color:#38bdf8;">${domCounts.quality}</div>
            <div style="font-size:10.5px;color:var(--muted);margin-top:2px;">Complexidade, God Class, Regra dos 3/5, Design</div>
          </div>
          <div class="kpi" data-filter-domain="security" style="cursor:pointer;border-color:#dc262688;">
            <div class="lbl" style="color:#fca5a5;">Seguran&ccedil;a CWE</div>
            <div class="val" style="color:#f87171;">${domCounts.security}</div>
            <div style="font-size:10.5px;color:var(--muted);margin-top:2px;">Fraquezas MITRE CWE e vulnerabilidades</div>
          </div>
          <div class="kpi" data-filter-domain="compliance" style="cursor:pointer;border-color:#d9770688;">
            <div class="lbl" style="color:#fcd34d;">MISRA / ISO CERT</div>
            <div class="val" style="color:#f59e0b;">${domCounts.compliance}</div>
            <div style="font-size:10.5px;color:var(--muted);margin-top:2px;">Conformidade MISRA C/C++ e ISO/IEC CERT</div>
          </div>
          <div class="kpi" data-filter-domain="abi" style="cursor:pointer;border-color:#0d948888;">
            <div class="lbl" style="color:#5eead4;">ABI / Build / Includes</div>
            <div class="val" style="color:#2dd4bf;">${domCounts.abi}</div>
            <div style="font-size:10.5px;color:var(--muted);margin-top:2px;">Fronteiras DLL, #pragma pack, CRT, Includes/Macros</div>
          </div>
        </div>
      </div>`;

    const RS = M.reference_snapshot || {};
    let refSnapHtml = "";
    if (RS && Object.keys(RS).length) {
      const cwe = RS.mitre_cwe || {};
      const iso = RS.iso_cpp || {};
      const cg = RS.cpp_core_guidelines || {};
      const cert = RS.sei_cert || {};
      const vuln = RS.vuln_intel || {};
      const snapItems = [
        cwe.version ? `<li><strong>MITRE CWE:</strong> <code>v${esc(cwe.version)}</code> &middot; Schema <code>${esc(cwe.schema || "7.0")}</code> (${esc(cwe.origin || "builtin")} &middot; SHA-256 <code>${esc(String(cwe.sha256 || "").slice(0, 12))}</code>)</li>` : "",
        iso.standard ? `<li><strong>ISO C++:</strong> <code>${esc(iso.standard)}</code> (${esc(iso.status || "published")}${iso.wg21_draft_commit ? ` &middot; WG21 Draft <code>${esc(String(iso.wg21_draft_commit).slice(0, 12))}</code> (rascunho)` : ""})</li>` : "",
        cg.version ? `<li><strong>C++ Core Guidelines:</strong> <code>v${esc(cg.version)}</code> &middot; Commit <code>${esc(cg.commit_sha || "builtin")}</code></li>` : "",
        cert.version ? `<li><strong>SEI CERT C/C++:</strong> <code>v${esc(cert.version)}</code> (${esc(cert.origin || "builtin")})</li>` : "",
        vuln.available && vuln.integrity_ok
          ? `<li><strong>OSV + CISA KEV + CVSS:</strong> <code>v${esc(vuln.bundle_version || "1.0")}</code> &middot; Snapshot <code>${esc(vuln.fetched_at || "n/d")}</code> (${vuln.vulnerabilities_count || 0} vulns / ${vuln.kev_enriched_count || 0} KEV)</li>`
          : `<li><strong>OSV + CISA KEV + CVSS:</strong> <span style="color:var(--muted);">n&atilde;o provisionado</span></li>`
      ].filter(Boolean).join("");
      refSnapHtml = `
        <div class="card" style="padding:10px 16px;">
          <details>
            <summary style="cursor:pointer;font-weight:700;font-size:13px;color:#93c5fd;">Reference Snapshot desta Auditoria (Reprodutibilidade Offline)</summary>
            <ul style="margin:8px 0 2px 18px;padding:0;font-size:12px;line-height:1.7;">${snapItems}</ul>
          </details>
        </div>`;
    }

    const ET = M.engine_transparency || {};
    let engTransHtml = "";
    if (ET && Object.keys(ET).length) {
      const rs = ET.rules_summary || {};
      const cb = ET.coverage_breakdown || {};
      const byM = Object.entries(rs.findings_by_method || {}).map(([k, v]) => `${esc(k)}: ${v}`).join(" &middot; ") || "-";
      const byN = Object.entries(rs.findings_by_nature || {}).map(([k, v]) => `${esc(k)}: ${v}`).join(" &middot; ") || "-";
      const skL = Object.entries(ET.languages_skipped || {}).map(([k, v]) => `${esc(k)} (${esc(v)})`).join(" | ") || "nenhuma";
      const tm = Object.entries(ET.stage_timings_ms || {}).map(([k, v]) => `${esc(k)}: ${v}ms`).join(" &middot; ") || "-";
      engTransHtml = `
        <div class="card" style="padding:10px 16px;">
          <details>
            <summary style="cursor:pointer;font-weight:700;font-size:13px;color:#93c5fd;">Transpar&ecirc;ncia do Motor &amp; Metodologia da An&aacute;lise (AST: ${esc(ET.ast_engine || "stdlib_fallback")} &middot; ${Number(cb.files_analyzed || M.files_analyzed || 0)}/${Number(cb.total_discovered || M.files_analyzed || 0)} arq.)</summary>
            <table style="margin-top:8px;">
              <tbody>
                <tr><td style="width:28%"><strong>Motor AST</strong></td><td><code>${esc(ET.ast_engine || "stdlib_fallback")}</code></td></tr>
                <tr><td><strong>Cat&aacute;logo de Regras</strong></td><td>${Number(rs.builtin_total || 0)} embutidas &middot; ${Number(rs.custom_active || 0)} customizadas &middot; ${Number(rs.disabled_count || 0)} desabilitadas</td></tr>
                <tr><td><strong>Findings por M&eacute;todo</strong></td><td>${byM}</td></tr>
                <tr><td><strong>Findings por Natureza</strong></td><td>${byN}</td></tr>
                <tr><td><strong>Linguagens Puladas</strong></td><td>${skL}</td></tr>
                <tr><td><strong>Cobertura de Arquivos</strong></td><td>Descobertos: ${Number(cb.total_discovered || 0)} &middot; Analisados: ${Number(cb.files_analyzed || 0)} &middot; Pulados (&gt;MB): ${Number(cb.skipped_too_large || 0)} &middot; N&atilde;o suportados: ${Number(cb.unsupported || 0)} &middot; Symlinks: ${Number(cb.skipped_symlinks || 0)}</td></tr>
                <tr><td><strong>Tempos por Est&aacute;gio</strong></td><td>${tm}</td></tr>
              </tbody>
            </table>
          </details>
        </div>`;
    }

    ovEl.innerHTML = `
      <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
        <div>
          <h2 style="margin:0;font-size:18px;">${esc(M.project_name || "Projeto Auditado")}</h2>
          <div style="font-size:12px;color:var(--muted);margin-top:4px;">
            <strong>Data:</strong> ${esc(M.date_label || M.completed_at)} &nbsp;&bull;&nbsp;
            <strong>Caminho:</strong> ${esc(M.root_path)} &nbsp;&bull;&nbsp;
            <strong>Esfor&ccedil;o estimado:</strong> ${esc(M.total_hours_friendly || fmtHours(M.total_hours_min, M.total_hours_max))}
          </div>
          ${profileLine}
        </div>
        <div>${trendBadge}</div>
      </div>

      ${verdictCardHtml}

      ${domStripHtml}

      ${engTransHtml}

      ${refSnapHtml}

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:14px;">
        ${sevCards}
      </div>

      <div class="card">
        <h3>Evolu&ccedil;&atilde;o de Issues &mdash; ${esc(M.project_name || "Projeto")} (${hist.length} execu&ccedil;&atilde;o(&otilde;es) compar&aacute;vel(is))</h3>
        <div style="font-size:12px;color:var(--muted);margin-bottom:10px;">
          S&eacute;rie isolada apenas para este projeto e com a <strong>mesma configura&ccedil;&atilde;o de an&aacute;lise</strong>, garantindo que a curva reflita mudan&ccedil;as reais no c&oacute;digo-fonte.
        </div>
        ${svgHtml}
        ${otherProfileNotice}
      </div>

      <div class="card">
        <h3>Hist&oacute;rico Detalhado de Execu&ccedil;&otilde;es Compar&aacute;veis</h3>
        <table>
          <thead>
            <tr>
              <th>#</th><th>Projeto / Execu&ccedil;&atilde;o</th><th>Data &amp; Hora</th><th>Total</th>
              <th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Evolu&ccedil;&atilde;o</th><th>Esfor&ccedil;o</th>
            </tr>
          </thead>
          <tbody>${histRows}</tbody>
        </table>
      </div>
    `;

    ovEl.querySelectorAll("[data-filter-sev]").forEach(card => {
      card.addEventListener("click", () => {
        document.getElementById("f-sev").value = card.dataset.filterSev;
        switchTab("issues");
        renderIssuesList();
      });
    });
    ovEl.querySelectorAll("[data-filter-rule]").forEach(row => {
      row.addEventListener("click", () => {
        document.getElementById("f-domain").value = "ALL";
        document.getElementById("f-sev").value = "ALL";
        document.getElementById("f-search").value = row.dataset.filterRule;
        switchTab("issues");
        renderIssuesList();
      });
    });
    ovEl.querySelectorAll("[data-filter-domain]").forEach(card => {
      card.addEventListener("click", () => {
        document.getElementById("f-domain").value = card.dataset.filterDomain;
        document.getElementById("f-sev").value = "ALL";
        document.getElementById("f-search").value = "";
        switchTab("issues");
        renderIssuesList();
      });
    });
  }
  try {
    renderOverviewPanel();
  } catch (err) {
    const ov = document.getElementById("panel-overview");
    if (ov) ov.innerHTML = `<div class="card" style="border-color:#ef4444;color:#fca5a5;"><strong>Erro ao renderizar resumo:</strong> ${esc(err && err.message ? err.message : String(err))}</div>`;
  }

  // Tab switching & Universal Back-Navigation stack
  let activeTabId = "overview";
  const TAB_LABELS = {
    overview: "In\u00edcio & Evolu\u00e7\u00e3o",
    issues: "Issues",
    files: "Arquivos & C\u00f3digo",
    tasks: "Tarefas & Horas",
    quality: "Qualidade & Complexidade",
    security: "Seguran\u00e7a CWE",
    qt: "Qt Framework",
    components: "Componentes & Matrizes",
    patches: "Patches .diff",
    md: "Relat\u00f3rios .md"
  };
  window._navBackStack = [];

  function switchTab(tabId) {
    activeTabId = tabId;
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tabId));
    document.querySelectorAll(".panel").forEach(p => p.classList.toggle("active", p.id === "panel-" + tabId));
  }
  document.querySelectorAll(".tab-btn").forEach(b => b.addEventListener("click", () => switchTab(b.dataset.tab)));

  window.navBackFromExplorer = function() {
    if (!window._navBackStack.length) return;
    const entry = window._navBackStack.pop();
    if (entry && entry.tabId) {
      switchTab(entry.tabId);
      setTimeout(() => {
        if (entry.anchorKey) {
          const allRows = document.querySelectorAll("[data-qt-row-key], [data-fid]");
          for (const row of allRows) {
            if (row.dataset.qtRowKey === entry.anchorKey || row.dataset.fid === entry.anchorKey) {
              try { row.scrollIntoView({ behavior: "smooth", block: "center" }); } catch (_e) {}
              return;
            }
          }
        }
        try { window.scrollTo({ top: Number(entry.scrollY || 0), behavior: "smooth" }); } catch (_e) {}
      }, 30);
    }
  };

  function _navBackBarHtml() {
    if (!window._navBackStack.length) return "";
    const top = window._navBackStack[window._navBackStack.length - 1];
    const ctxTxt = top.contextLabel ? ` (${top.contextLabel})` : "";
    const depthTxt = window._navBackStack.length > 1 ? ` &middot; hist\u00f3rico: ${window._navBackStack.length}` : "";
    return `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:8px 12px;margin-bottom:10px;border-radius:8px;background:#1e3a5f44;border:1px solid #3b82f688;">
        <button class="btn-link primary" id="btn-nav-back" style="margin:0;font-weight:700;">&larr; Voltar para ${esc(top.label)}${esc(ctxTxt)}</button>
        <span style="font-size:11px;color:var(--muted);">Navega&ccedil;&atilde;o de refer&ecirc;ncia original${depthTxt}</span>
      </div>`;
  }

  function _findFileRecord(filePath) {
    if (!filePath) return null;
    const direct = DATA.files.find(f => f.path === filePath || f.rel_path === filePath);
    if (direct) return direct;
    const norm = String(filePath).replace(/\\\\/g, "/").replace(/^\\.\\//, "").toLowerCase();
    return DATA.files.find(f => {
      const fp = String(f.path || "").replace(/\\\\/g, "/").toLowerCase();
      const rp = String(f.rel_path || "").replace(/\\\\/g, "/").toLowerCase();
      return fp === norm || rp === norm || rp.endsWith("/" + norm) || norm.endsWith("/" + rp);
    }) || null;
  }

  // Populate filter dropdowns
  const compSel = document.getElementById("f-comp");
  Object.keys(M.by_component || {}).sort().forEach(c => {
    const o = document.createElement("option"); o.value = c; o.textContent = c; compSel.appendChild(o);
  });
  const projSel = document.getElementById("f-proj");
  (M.projects || []).forEach(p => {
    const o = document.createElement("option"); o.value = p; o.textContent = p; projSel.appendChild(o);
  });

  // Jump to SonarQube file viewer at exact line (with automatic Back-Navigation push)
  let qtLightHighlight = false;
  window.openFileInExplorer = function(filePath, targetLine, originMeta) {
    const origTab = (originMeta && originMeta.tabId) ? originMeta.tabId : activeTabId;
    if (origTab === "qt") {
      qtLightHighlight = true;
    }
    if (origTab && origTab !== "files") {
      window._navBackStack.push({
        tabId: origTab,
        label: (originMeta && originMeta.label) || TAB_LABELS[origTab] || origTab,
        contextLabel: (originMeta && originMeta.contextLabel) || "",
        anchorKey: (originMeta && originMeta.anchorKey) || "",
        scrollY: window.scrollY || document.documentElement.scrollTop || 0
      });
      if (window._navBackStack.length > 30) window._navBackStack.shift();
    }
    switchTab("files");
    const rec = _findFileRecord(filePath);
    if (rec) {
      renderFileCode(rec, targetLine);
    } else {
      const viewer = document.getElementById("file-viewer");
      if (viewer) {
        const cleanNorm = String(filePath || "").replace(/\\\\/g, "/");
        const vscodeHref = cleanNorm ? `vscode://file/${cleanNorm.replace(/^\\/+/, "")}${targetLine ? ":" + Number(targetLine) : ""}` : "";
        viewer.innerHTML = `
          ${_navBackBarHtml()}
          <div class="card">
            <h3 style="margin:0 0 6px 0;word-break:break-all;">${esc(filePath || "Arquivo")}</h3>
            <p style="margin:0 0 10px 0;color:var(--muted);font-size:12.5px;">
              Este arquivo n\u00e3o possui c\u00f3digo inline embarcado (ex.: artefato .ui/.qrc ou arquivo sem apontamento direto), mas pode ser aberto no editor local na linha ${Number(targetLine || 1)}.
            </p>
            ${vscodeHref ? `<a class="btn-link primary" href="${esc(vscodeHref)}">Abrir no VS Code (L${Number(targetLine || 1)})</a>` : ""}
          </div>`;
        const backBtn = document.getElementById("btn-nav-back");
        if (backBtn) backBtn.addEventListener("click", () => window.navBackFromExplorer());
      }
    }
  };

  // --- ISSUES TAB ---
  let selectedIssueId = null;
  function renderIssuesList() {
    const domF = document.getElementById("f-domain").value;
    const sevF = document.getElementById("f-sev").value;
    const compF = compSel.value;
    const projF = projSel.value;
    const q = document.getElementById("f-search").value.trim().toLowerCase();
    const listEl = document.getElementById("issues-list");
    const filtered = DATA.issues.filter(it => {
      if (domF !== "ALL" && classifyIssueDomain(it.rule_id, it.origin_component) !== domF) return false;
      if (sevF !== "ALL" && it.severity !== sevF) return false;
      if (compF !== "ALL" && it.origin_component !== compF) return false;
      if (projF !== "ALL" && !(it.affected_projects || []).includes(projF)) return false;
      if (q) {
        const hay = `${it.rule_id} ${it.title} ${it.description} ${it.origin_component} ${(it.affected_projects||[]).join(" ")} ${(it.evidence||[]).map(e=>e.rel_path).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const sevRank = { Critical: 0, High: 1, Medium: 2, Low: 3, Informational: 4 };
    filtered.sort((a, b) => {
      const ra = sevRank[a.severity] !== undefined ? sevRank[a.severity] : 9;
      const rb = sevRank[b.severity] !== undefined ? sevRank[b.severity] : 9;
      if (ra !== rb) return ra - rb;
      return (b.evidence ? b.evidence.length : 0) - (a.evidence ? a.evidence.length : 0);
    });
    if (!filtered.length) {
      listEl.innerHTML = `<div style="padding:16px;color:var(--muted)">Nenhum issue corresponde aos filtros.</div>`;
      return;
    }
    listEl.innerHTML = filtered.map(it => `
      <div class="list-item ${it.finding_id === selectedIssueId ? "selected" : ""}" data-fid="${esc(it.finding_id)}">
        <div><span class="sev sev-${esc(it.severity)}">${esc(it.severity)}</span> ${domainTagHtml(it.rule_id, it.origin_component)}<strong>${esc(it.rule_id)}</strong></div>
        <div class="title">${esc(it.title)}</div>
        <div class="meta">${esc(it.origin_component)} | Projetos: ${esc((it.affected_projects||[]).join(", ") || "global")} | ${it.evidence.length} ocorr. | Est.: ${esc(it.hours_label)}</div>
      </div>
    `).join("");
    listEl.querySelectorAll(".list-item").forEach(el => {
      el.addEventListener("click", () => {
        const fid = el.dataset.fid;
        const found = DATA.issues.find(x => x.finding_id === fid);
        if (found) renderIssueDetail(found);
      });
    });
  }

  function renderIssueDetail(it) {
    selectedIssueId = it.finding_id;
    renderIssuesList();
    const det = document.getElementById("issue-detail");
    const evHtml = (it.evidence || []).map((ev, i) => {
      const loc = ev.line_start ? `${ev.rel_path}:${ev.line_start}` : ev.rel_path;
      return `
        <div class="ev-card">
          <div>
            <strong>${esc(loc)}</strong>
          </div>
          <div>
            <button class="btn-link primary" data-open-idx="${i}">Inspecionar código na linha</button>
            ${ev.vscode_uri ? `<a class="btn-link" href="${esc(ev.vscode_uri)}">Abrir no VS Code</a>` : ""}
            ${ev.file_uri ? `<a class="btn-link" href="${esc(ev.file_uri)}" target="_blank">Abrir arquivo (file://)</a>` : ""}
          </div>
          ${ev.snippet ? `<div class="code-snippet">${esc(ev.snippet)}</div>` : ""}
        </div>`;
    }).join("");

    const fpNote = String(it.false_positive_notes || "").trim();
    const fpHtml = (fpNote && !["none", "none.", "nenhum", "nenhum."].includes(fpNote.toLowerCase()))
      ? `<div class="card" style="border-color:#f59e0b;"><h3 style="color:#fbbf24;">Poss&iacute;veis Falsos Positivos</h3><p style="margin:0;color:#fcd34d;font-size:12.5px;">${esc(fpNote)}</p></div>`
      : "";
    det.innerHTML = `
      <div><span class="sev sev-${esc(it.severity)}">${esc(it.severity)}</span> ${domainTagHtml(it.rule_id, it.origin_component)}<strong>${esc(it.rule_id)}</strong> <span style="color:var(--muted)">(${esc(it.finding_id)})</span></div>
      <h2 style="margin:8px 0 4px 0;font-size:17px;">${esc(it.title)}</h2>
      <div style="color:var(--muted);font-size:12px;margin-bottom:12px;">
        Origem: <strong>${esc(it.origin_component)}</strong> | M&eacute;todo: <strong>${esc(it.detection_method || "structural")}</strong> | Natureza: <strong>${esc(it.evidence_nature || "observed_fact")}</strong> | Confian&ccedil;a: ${esc(it.confidence)} | Status: ${esc(it.status)} | Estimativa: <strong style="color:#60a5fa">${esc(it.hours_label)}</strong>
      </div>
      <div class="card"><h3>Descrição &amp; Impacto</h3><p style="margin:0 0 8px 0">${esc(it.description)}</p><p style="margin:0;color:var(--muted)">${esc(it.impact)}</p>${refPillsHtml(it.references)}</div>
      <div class="card"><h3>Como Corrigir (Recomendação)</h3><p style="margin:0;color:#6ee7b7">${esc(it.recommendation || "Revisão humana recomendada.")}</p></div>
      ${fpHtml}
      <h3 style="margin:12px 0 4px 0;font-size:14px;">Arquivos &amp; Evidências (${it.evidence.length})</h3>
      ${evHtml || '<p style="color:var(--muted)">Sem evidência de arquivo associada.</p>'}
    `;
    det.querySelectorAll("[data-open-idx]").forEach(btn => {
      btn.addEventListener("click", () => {
        const ev = it.evidence[Number(btn.dataset.openIdx)];
        if (ev) window.openFileInExplorer(ev.path, ev.line_start || 1, { tabId: "issues", label: "Issues", contextLabel: it.rule_id, anchorKey: it.finding_id });
      });
    });
  }

  ["f-domain", "f-sev", "f-comp", "f-proj"].forEach(id => document.getElementById(id).addEventListener("change", renderIssuesList));
  document.getElementById("f-search").addEventListener("input", renderIssuesList);
  renderIssuesList();
  if (DATA.issues.length) renderIssueDetail(DATA.issues[0]);

  // --- FILES & CODE EXPLORER TAB (SONARQUBE VIEW) ---
  let selectedFilePath = null;
  let focusedOnlyMode = false;

  function renderFilesList() {
    const q = document.getElementById("file-search").value.trim().toLowerCase();
    const onlyCH = !!(document.getElementById("file-only-high") && document.getElementById("file-only-high").checked);
    const listEl = document.getElementById("files-list");
    const indexed = DATA.files.map((f, idx) => ({ f, idx })).filter(({ f }) => {
      if (onlyCH && !((f.severities && f.severities.Critical > 0) || (f.severities && f.severities.High > 0))) return false;
      if (q && !f.rel_path.toLowerCase().includes(q) && !(f.projects || []).join(" ").toLowerCase().includes(q)) return false;
      return true;
    });
    indexed.sort((a, b) => {
      const ac = Number((a.f.severities && a.f.severities.Critical) || 0);
      const bc = Number((b.f.severities && b.f.severities.Critical) || 0);
      if (bc !== ac) return bc - ac;
      const ah = Number((a.f.severities && a.f.severities.High) || 0);
      const bh = Number((b.f.severities && b.f.severities.High) || 0);
      if (bh !== ah) return bh - ah;
      if (b.f.issue_count !== a.f.issue_count) return b.f.issue_count - a.f.issue_count;
      return a.f.rel_path.localeCompare(b.f.rel_path);
    });
    if (!indexed.length) {
      listEl.innerHTML = `<div style="padding:16px;color:var(--muted)">Nenhum arquivo encontrado.</div>`;
      return;
    }
    listEl.innerHTML = indexed.map(({ f, idx }) => {
      const cCnt = Number((f.severities && f.severities.Critical) || 0);
      const hCnt = Number((f.severities && f.severities.High) || 0);
      const badges = ["Critical", "High", "Medium", "Low"].filter(s => f.severities[s] > 0)
        .map(s => `<span class="sev sev-${s}">${s[0]}:${f.severities[s]}</span>`).join(" ");
      const prioPill = cCnt > 0
        ? `<span class="pill" style="border-color:#ef4444;background:#7f1d1d66;color:#fca5a5;font-size:10px;padding:1px 6px;font-weight:700;">BLOQUEADOR / CR&Iacute;TICO</span>`
        : (hCnt > 0 ? `<span class="pill" style="border-color:#f59e0b;background:#78350f55;color:#fcd34d;font-size:10px;padding:1px 6px;font-weight:700;">ALTA PRIORIDADE</span>` : "");
      const borderStyle = cCnt > 0
        ? `border-left:4px solid #ef4444;background:#7f1d1d1c;`
        : (hCnt > 0 ? `border-left:4px solid #f59e0b;background:#78350f18;` : "");
      return `
        <div class="list-item ${f.path === selectedFilePath ? "selected" : ""}" style="${borderStyle}" data-fidx="${idx}">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">
            <div class="title" style="word-break:break-all;">${esc(f.rel_path)}</div>
            ${prioPill}
          </div>
          <div class="meta">${badges} &nbsp; ${f.issue_count} issue(s) | ${esc((f.projects || []).join(", ") || "global")}</div>
        </div>`;
    }).join("");
    listEl.querySelectorAll(".list-item").forEach(el => {
      el.addEventListener("click", () => {
        const f = DATA.files[Number(el.dataset.fidx)];
        if (f) {
          const firstLn = (f.annotations && f.annotations.length) ? f.annotations[0].line : null;
          renderFileCode(f, firstLn);
        }
      });
    });
  }

  let fileDomainFilter = "ALL";
  const QT_SYM_RE = /\\b(?:Q[A-Z][A-Za-z0-9_]*|Qt::[A-Za-z0-9_]+|Q_OBJECT|Q_GADGET|Q_PROPERTY|Q_INVOKABLE|Q_SIGNALS|Q_SLOTS|SIGNAL|SLOT|emit)\\b/g;

  function qtFileSummary(f, pairs) {
    const counts = {};
    let total = 0;
    for (const [, txt] of pairs) {
      const matches = String(txt || "").match(QT_SYM_RE);
      if (matches) {
        total += matches.length;
        for (const tok of matches) counts[tok] = (counts[tok] || 0) + 1;
      }
    }
    const topSymbols = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k]) => k);
    let unit = null;
    if (qtSection && qtSection.metrics && Array.isArray(qtSection.metrics.qt_units)) {
      const fRel = String(f.rel_path || "").replace(/\\\\/g, "/").toLowerCase();
      const fPath = String(f.path || "").replace(/\\\\/g, "/").toLowerCase();
      unit = qtSection.metrics.qt_units.find(u => {
        const up = String(u.path || "").replace(/\\\\/g, "/").toLowerCase();
        const ur = String(u.rel_path || "").replace(/\\\\/g, "/").toLowerCase();
        const uFiles = (u.files || []).map(x => String(x || "").replace(/\\\\/g, "/").toLowerCase());
        return (up && up === fPath) || (ur && ur === fRel) || uFiles.includes(fRel);
      }) || null;
    }
    return { total, topSymbols, unit };
  }

  function highlightQtLineHtml(lineText) {
    const safe = esc(lineText);
    if (!qtLightHighlight) return safe;
    return safe.replace(QT_SYM_RE, '<span class="qt-sym-hl">$&</span>');
  }

  function renderFileCode(f, targetLine) {
    selectedFilePath = f.path;
    renderFilesList();
    const viewer = document.getElementById("file-viewer");
    const annsRaw = f.annotations || [];
    const fileDomCounts = { migration: 0, quality: 0, security: 0, compliance: 0, abi: 0 };
    annsRaw.forEach(a => { fileDomCounts[classifyIssueDomain(a.rule_id, a.origin_component)]++; });
    const annsAll = fileDomainFilter === "ALL"
      ? annsRaw
      : annsRaw.filter(a => classifyIssueDomain(a.rule_id, a.origin_component) === fileDomainFilter);
    const byLine = {};
    const issueLines = [];
    annsAll.forEach(a => {
      const ln = Number(a.line) || 1;
      if (!byLine[ln]) { byLine[ln] = []; issueLines.push(ln); }
      byLine[ln].push(a);
    });
    issueLines.sort((a, b) => a - b);

    const effectiveTarget = targetLine || (issueLines.length ? issueLines[0] : null);
    let currentIssueIdx = effectiveTarget ? Math.max(0, issueLines.indexOf(effectiveTarget)) : 0;

    // Build ordered list of [lineNum, text] pairs to render (supports both full `lines` and large-file `line_chunks`)
    let pairs = [];
    if (Array.isArray(f.lines) && f.lines.length) {
      if (focusedOnlyMode && issueLines.length) {
        const keep = new Set();
        issueLines.forEach(ln => {
          for (let k = Math.max(1, ln - 6); k <= Math.min(f.lines.length, ln + 6); k++) keep.add(k);
        });
        Array.from(keep).sort((a, b) => a - b).forEach(ln => pairs.push([ln, f.lines[ln - 1]]));
      } else {
        for (let i = 0; i < f.lines.length; i++) pairs.push([i + 1, f.lines[i]]);
      }
    } else if (Array.isArray(f.line_chunks) && f.line_chunks.length) {
      pairs = f.line_chunks;
    }

    const domFilterChips = [
      ["ALL", `Todos (${annsRaw.length})`, "#94a3b8"],
      ["migration", `Migra\u00e7\u00e3o (${fileDomCounts.migration})`, "#a78bfa"],
      ["quality", `Qualidade (${fileDomCounts.quality})`, "#38bdf8"],
      ["security", `Seguran\u00e7a CWE (${fileDomCounts.security})`, "#f87171"],
      ["compliance", `MISRA/CERT (${fileDomCounts.compliance})`, "#f59e0b"],
      ["abi", `ABI/Build (${fileDomCounts.abi})`, "#2dd4bf"]
    ].map(([k, lbl, col]) => {
      const active = fileDomainFilter === k;
      return `<button class="btn-link" data-file-dom="${k}" style="margin:0;padding:2px 8px;font-size:11px;border-color:${active ? col : "var(--border)"};color:${active ? col : "var(--muted)"};font-weight:${active ? "700" : "400"};">${esc(lbl)}</button>`;
    }).join("");

    // Sticky Issues Strip at top of file so EVERY issue is always visible and clickable
    const issueChipsHtml = annsRaw.length ? `
      <div class="card" style="padding:10px 12px;margin-bottom:10px;background:var(--elevated);">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:6px;">
          <strong style="font-size:12px;">Apontamentos neste arquivo (${annsAll.length}/${annsRaw.length}):</strong>
          <div style="display:flex;flex-wrap:wrap;gap:4px;align-items:center;">
            ${domFilterChips}
            ${issueLines.length > 1 ? `<button class="btn-link" id="btn-prev-issue">&#9664; Anterior</button><button class="btn-link" id="btn-next-issue">Pr&oacute;ximo &#9654;</button>` : ""}
            ${Array.isArray(f.lines) && f.lines.length ? `<button class="btn-link" id="btn-toggle-focus">${focusedOnlyMode ? "Mostrar arquivo completo" : "Focar apenas nos issues"}</button>` : ""}
          </div>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;max-height:92px;overflow-y:auto;">
          ${annsAll.map(a => `
            <button class="btn-link" style="margin:0;padding:3px 8px;font-size:11px;" data-jump-ln="${a.line}">
              <span class="sev sev-${esc(a.severity)}">${esc(a.severity[0])}</span> ${domainTagHtml(a.rule_id, a.origin_component)}L${a.line}: ${esc(a.rule_id)}
            </button>`).join("")}
        </div>
      </div>` : "";

    const qtInfo = qtFileSummary(f, pairs);
    const showQtBar = Boolean(qtSection && (qtInfo.total > 0 || qtInfo.unit));
    const qtTierTxt = qtInfo.unit ? `${qtInfo.unit.tier_label || ("Tier " + qtInfo.unit.tier)}` : "Arquivo com s\u00edmbolos Qt";
    const qtSurfTxt = (qtInfo.unit && qtInfo.unit.qt_surface_label) ? ` &middot; ${esc(qtInfo.unit.qt_surface_label)}` : "";
    const qtModsTxt = (qtInfo.unit && qtInfo.unit.modules && qtInfo.unit.modules.length)
      ? ` (${esc(qtInfo.unit.modules.slice(0, 4).join(", "))})`
      : "";
    const qtSymsTxt = qtInfo.topSymbols.length ? ` &middot; Ex.: <code>${esc(qtInfo.topSymbols.join(", "))}</code>` : "";
    const qtBarHtml = showQtBar ? `
      <div id="qt-file-summary-bar" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;padding:7px 12px;margin-bottom:10px;border-radius:8px;background:#064e3b2e;border:1px solid #41cd5266;font-size:11.5px;">
        <div>
          <strong style="color:#41cd52;">Qt</strong> &middot;
          <strong>${esc(qtTierTxt)}</strong>${qtModsTxt}${qtSurfTxt} &mdash;
          <span style="color:#86efac;font-weight:700;">${qtInfo.total} refer&ecirc;ncia(s) Qt</span> no c&oacute;digo${qtSymsTxt}
        </div>
        <button class="btn-link" id="btn-toggle-qt-hl" style="margin:0;padding:3px 10px;font-size:11px;${qtLightHighlight ? "border-color:#41cd52;background:#41cd5228;color:#86efac;font-weight:700;" : ""}">
          ${qtLightHighlight ? "&#10003; Destacar s\u00edmbolos Qt (highlight leve): ON" : "Destacar s\u00edmbolos Qt (highlight leve): OFF"}
        </button>
      </div>` : "";

    let codeHtml = "";
    if (pairs.length) {
      const parts = [];
      let prevLn = 0;
      const renderedAnns = new Set();
      for (const [ln, lineText] of pairs) {
        if (prevLn && ln > prevLn + 1) {
          parts.push(`<div class="code-line" style="background:var(--elevated);color:var(--muted);padding:3px 12px;font-size:11px;">&#8943; (${ln - prevLn - 1} linhas sem apontamentos omitidas) &#8943;</div>`);
        }
        prevLn = ln;
        const anns = byLine[ln] || [];
        const cls = ["code-line", anns.length ? "has-issue" : "", effectiveTarget === ln ? "highlight-target" : ""].join(" ");
        parts.push(`<div class="${cls}" id="code-ln-${ln}"><div class="ln-num">${ln}</div><div class="ln-code">${highlightQtLineHtml(lineText)}</div></div>`);
        for (const a of anns) {
          renderedAnns.add(ln);
          const whyHtml = `
            <details style="margin-top:6px;">
              <summary style="cursor:pointer;display:inline-block;padding:2px 8px;border:1px solid var(--border);border-radius:4px;font-size:11px;color:#60a5fa;user-select:none;">+ Por que isso &eacute; um problema?</summary>
              <div style="margin-top:6px;padding:8px 10px;background:var(--bg);border:1px solid var(--border);border-radius:6px;font-size:12px;">
                <div>${esc(a.why_problem || a.message)}</div>
                ${a.standard_ref ? `<div style="margin-top:4px;font-size:11px;color:#60a5fa;"><strong>Refer&ecirc;ncia:</strong> ${esc(a.standard_ref)}</div>` : ""}
                ${(a.before_example || a.after_example) ? `
                  <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:6px;">
                    ${a.before_example ? `<div style="border:1px solid #ef4444;border-radius:4px;padding:6px;background:var(--surface);"><div style="font-size:10px;color:#f87171;font-weight:700;margin-bottom:3px;">Antes (problem&aacute;tico)</div><pre style="margin:0;white-space:pre-wrap;font-size:11px;">${esc(a.before_example)}</pre></div>` : ""}
                    ${a.after_example ? `<div style="border:1px solid #10b981;border-radius:4px;padding:6px;background:var(--surface);"><div style="font-size:10px;color:#34d399;font-weight:700;margin-bottom:3px;">Depois (recomendado)</div><pre style="margin:0;white-space:pre-wrap;font-size:11px;">${esc(a.after_example)}</pre></div>` : ""}
                  </div>` : ""}
              </div>
            </details>`;
          parts.push(`
            <div class="inline-issue sev-border-${esc(a.severity)}">
              <div><span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span> ${domainTagHtml(a.rule_id, a.origin_component)}<strong>${esc(a.rule_id)}</strong> — ${esc(a.title)} <span style="color:#60a5fa;float:right;">Est.: ${esc(a.hours)}</span></div>
              <div style="color:var(--muted);margin-top:4px;">${esc(a.recommendation || a.message)}</div>
              ${whyHtml}
            </div>`);
        }
      }
      // Guarantee any annotation whose line exceeded file length is still rendered visibly
      for (const a of annsAll) {
        if (!renderedAnns.has(Number(a.line) || 1)) {
          parts.push(`
            <div class="inline-issue sev-border-${esc(a.severity)}" style="margin-left:12px;">
              <div><span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span> <strong>Linha ${a.line} — ${esc(a.rule_id)}</strong>: ${esc(a.title)}</div>
              <div style="color:var(--muted);margin-top:4px;">${esc(a.recommendation || a.message)}</div>
            </div>`);
        }
      }
      codeHtml = (f.source_note ? `<p style="color:#93c5fd;font-size:12px;margin:0 0 8px 0;">${esc(f.source_note)}</p>` : "") +
        `<div class="code-viewer">${parts.join("")}</div>`;
    } else {
      const fallbackList = annsAll.map(a => `
        <div class="inline-issue sev-border-${esc(a.severity)}" style="margin-left:0;">
          <div><span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span> <strong>Linha ${a.line} — ${esc(a.rule_id)}</strong>: ${esc(a.title)}</div>
          <div style="color:var(--muted);margin-top:4px;">${esc(a.recommendation || a.message)}</div>
        </div>`).join("");
      codeHtml = `<p style="color:#fcd34d">${esc(f.source_note || "Código-fonte não disponível inline.")}</p>${fallbackList}`;
    }

    viewer.innerHTML = `
      ${_navBackBarHtml()}
      <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
        <div>
          <h2 style="margin:0;font-size:16px;word-break:break-all;">${esc(f.rel_path)}</h2>
          <div style="font-size:12px;color:var(--muted);margin-top:2px;">${esc(f.path)} | ${f.issue_count} issue(s)</div>
        </div>
        <div>
          <a class="btn-link primary" href="${esc(_vscodeAt(f, effectiveTarget))}">Abrir no VS Code</a>
          <a class="btn-link" href="${esc(f.file_uri)}" target="_blank">Abrir arquivo (file://)</a>
        </div>
      </div>
      ${qtBarHtml}
      ${issueChipsHtml}
      ${codeHtml}
    `;

    const navBackBtn = document.getElementById("btn-nav-back");
    if (navBackBtn) navBackBtn.addEventListener("click", () => window.navBackFromExplorer());
    const qtHlBtn = document.getElementById("btn-toggle-qt-hl");
    if (qtHlBtn) qtHlBtn.addEventListener("click", () => {
      qtLightHighlight = !qtLightHighlight;
      renderFileCode(f, effectiveTarget);
    });

    function scrollToLine(ln) {
      viewer.querySelectorAll(".highlight-target").forEach(x => x.classList.remove("highlight-target"));
      const el = document.getElementById("code-ln-" + ln);
      if (el) {
        el.classList.add("highlight-target");
        el.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    }

    viewer.querySelectorAll("[data-file-dom]").forEach(btn => {
      btn.addEventListener("click", () => {
        fileDomainFilter = btn.dataset.fileDom || "ALL";
        renderFileCode(f, null);
      });
    });
    viewer.querySelectorAll("[data-jump-ln]").forEach(btn => {
      btn.addEventListener("click", () => {
        const ln = Number(btn.dataset.jumpLn);
        currentIssueIdx = Math.max(0, issueLines.indexOf(ln));
        scrollToLine(ln);
      });
    });
    const prevBtn = document.getElementById("btn-prev-issue");
    const nextBtn = document.getElementById("btn-next-issue");
    if (prevBtn) prevBtn.addEventListener("click", () => {
      currentIssueIdx = (currentIssueIdx - 1 + issueLines.length) % issueLines.length;
      scrollToLine(issueLines[currentIssueIdx]);
    });
    if (nextBtn) nextBtn.addEventListener("click", () => {
      currentIssueIdx = (currentIssueIdx + 1) % issueLines.length;
      scrollToLine(issueLines[currentIssueIdx]);
    });
    const focusBtn = document.getElementById("btn-toggle-focus");
    if (focusBtn) focusBtn.addEventListener("click", () => {
      focusedOnlyMode = !focusedOnlyMode;
      renderFileCode(f, effectiveTarget);
    });

    if (effectiveTarget) {
      setTimeout(() => scrollToLine(effectiveTarget), 20);
    }
  }

  function _vscodeAt(f, ln) {
    return ln ? `${f.vscode_uri}:${ln}` : f.vscode_uri;
  }

  document.getElementById("file-search").addEventListener("input", renderFilesList);
  const fileOnlyHighEl = document.getElementById("file-only-high");
  if (fileOnlyHighEl) fileOnlyHighEl.addEventListener("change", renderFilesList);
  renderFilesList();
  if (DATA.files.length) {
    const topFile = DATA.files.slice().sort((a, b) => {
      const dc = Number((b.severities && b.severities.Critical) || 0) - Number((a.severities && a.severities.Critical) || 0);
      if (dc !== 0) return dc;
      const dh = Number((b.severities && b.severities.High) || 0) - Number((a.severities && a.severities.High) || 0);
      if (dh !== 0) return dh;
      return b.issue_count - a.issue_count;
    })[0];
    renderFileCode(topFile, null);
  }

  // --- TASKS & HOURS TAB (BLOCKERS / CRITICAL / HIGH PINNED AT TOP) ---
  const tasksEl = document.getElementById("panel-tasks");
  function taskPriorityMeta(t) {
    const text = `${t.title || ""} ${t.objective || ""} ${(t.origin_evidence || []).join(" ")}`.toLowerCase();
    const isBlocker = !t.deferrable && (
      text.includes("critical") || text.includes("bloque") || text.includes("compil") ||
      text.includes("x64") || text.includes("c++") || text.includes("seguran") ||
      text.includes("cwe") || Number(t.phase || 0) <= 2
    );
    if (isBlocker) return { rank: 0, label: "BLOQUEADOR", col: "#ef4444", bg: "#7f1d1d44" };
    if (!t.deferrable) return { rank: 1, label: "ALTA PRIORIDADE", col: "#f59e0b", bg: "#78350f44" };
    return { rank: 2, label: "PODE ADIAR", col: "#94a3b8", bg: "var(--elevated)" };
  }
  const sortedTasks = DATA.tasks.slice().sort((a, b) => {
    const pa = taskPriorityMeta(a).rank;
    const pb = taskPriorityMeta(b).rank;
    if (pa !== pb) return pa - pb;
    return Number(a.phase || 0) - Number(b.phase || 0);
  });
  const taskRows = sortedTasks.map(t => {
    const pm = taskPriorityMeta(t);
    const rowStyle = pm.rank === 0 ? ` style="background:#7f1d1d22;"` : (pm.rank === 1 ? ` style="background:#78350f1a;"` : "");
    return `
    <tr${rowStyle}>
      <td><span class="pill" style="border-color:${pm.col};background:${pm.bg};color:${pm.col};font-size:10px;font-weight:700;">${esc(pm.label)}</span></td>
      <td><strong>${esc(t.task_id)}</strong></td>
      <td>${esc(t.phase_name)}</td>
      <td>${esc(t.track)}</td>
      <td><strong>${esc(t.title)}</strong><div style="color:var(--muted);margin-top:3px;">${esc(t.objective)}</div></td>
      <td style="white-space:nowrap;color:#60a5fa;font-weight:700;">${esc(fmtHours(t.hours_min, t.hours_max))}</td>
      <td>${esc(t.hours_breakdown || t.effort_estimate)}</td>
    </tr>`;
  }).join("");
  const totalRow = sortedTasks.length ? `
    <tr class="total-row">
      <td>-</td><td>TOTAL</td><td>${sortedTasks.length} tarefas</td><td>Todas</td>
      <td>Estimativa consolidada indicativa (somatório das fases)</td>
      <td style="white-space:nowrap;color:#93c5fd;">${esc(fmtHours(M.total_hours_min, M.total_hours_max))}</td>
      <td>Estimativa indicativa não-contratual</td>
    </tr>` : "";
  const AT_PACK = DATA.agent_tasks || {};
  const atList = Array.isArray(AT_PACK.tasks) ? AT_PACK.tasks : [];
  const atById = {};
  atList.forEach(at => { atById[at.task_id] = at; });
  const agentPackBannerHtml = atList.length ? `
    <div class="card" style="border-color:#3b82f6;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
        <div>
          <h3 style="margin:0;color:#93c5fd;">Pacote de Tarefas para Agentes de IA (<code>agent_tasks/</code>)</h3>
          <div style="font-size:12px;color:var(--muted);margin-top:4px;">
            <strong>${atList.length}</strong> tarefa(s) autocontidas (<code>agent_tasks/index.json</code> + arquivos <code>.md</code>) &bull;
            <strong style="color:#34d399;">${Number(AT_PACK.parallel_safe_count || 0)}</strong> paraleliz&aacute;vel(is) sem conflito de arquivo &bull;
            Para 100% de paralelismo por arquivo: <code>hermitcore export-agent-tasks &lt;audit_dir&gt; --mode file</code>
          </div>
        </div>
        <span class="pill" style="border-color:#3b82f6;color:#93c5fd;">Modo: ${esc(AT_PACK.mode_label || AT_PACK.mode || "roadmap")}</span>
      </div>
    </div>` : "";
  const taskCards = sortedTasks.map(t => {
    const pm = taskPriorityMeta(t);
    const cardStyle = pm.rank === 0 ? `border-left:4px solid #ef4444;` : (pm.rank === 1 ? `border-left:4px solid #f59e0b;` : "");
    const at = atById[t.task_id] || null;
    let agentHtml = "";
    if (at) {
      const parCol = at.parallel_safe ? "#34d399" : "#fbbf24";
      const parLbl = at.parallel_safe
        ? `Paraleliz\u00e1vel (${(at.owned_files || []).length} arq.)`
        : ((at.owned_files || []).length ? `Sequencial (${(at.owned_files || []).length} arq.)` : "Escopo global");
      agentHtml = `
        <div style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
          <span class="pill" style="border-color:${parCol};color:${parCol};font-size:10.5px;font-weight:700;">${esc(parLbl)}</span>
          ${at.has_suggested_patch ? `<span class="pill" style="border-color:#2dd4bf;color:#5eead4;font-size:10.5px;font-weight:700;">Patch .diff incluso</span>` : ""}
          <button class="btn-link primary" data-copy-prompt="${esc(t.task_id)}" style="margin:0;">Copiar Prompt p/ IA</button>
        </div>
        <details style="margin-top:8px;background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:6px 10px;">
          <summary style="cursor:pointer;font-size:11.5px;font-weight:600;color:#93c5fd;">Ver Prompt Autocontido (<code>agent_tasks/${esc(at.filename || "")}</code>)</summary>
          <pre style="white-space:pre-wrap;font-size:11px;margin:8px 0 0 0;color:var(--text);max-height:360px;overflow:auto;">${esc(at.prompt_markdown || "")}</pre>
        </details>`;
    }
    return `
    <div class="card" style="${cardStyle}">
      <h3><span class="pill" style="border-color:${pm.col};background:${pm.bg};color:${pm.col};font-size:10.5px;font-weight:700;margin-right:6px;">${esc(pm.label)}</span>${esc(t.task_id)} — ${esc(t.title)} <span class="pill" style="float:right;color:#93c5fd;">${esc(fmtHours(t.hours_min, t.hours_max))}</span></h3>
      <div style="color:var(--muted);font-size:12px;margin-bottom:8px;">${esc(t.phase_name)} | Trilha: ${esc(t.track)} | ${esc(t.hours_breakdown)}</div>
      <ul style="margin:0;padding-left:18px;">${(t.proposed_actions||[]).map(a => `<li>${esc(a)}</li>`).join("")}</ul>
      ${agentHtml}
    </div>`;
  }).join("");
  tasksEl.innerHTML = `
    ${agentPackBannerHtml}
    <div class="card">
      <h3>Cronograma Indicativo (Bloqueadores &amp; Alta Prioridade no Topo)</h3>
      <table><thead><tr><th>Prioridade</th><th>ID</th><th>Fase</th><th>Trilha</th><th>Tarefa</th><th>Horas</th><th>Detalhamento</th></tr></thead>
      <tbody>${taskRows}${totalRow}</tbody></table>
    </div>
    ${taskCards}`;
  tasksEl.querySelectorAll("[data-copy-prompt]").forEach(btn => {
    btn.addEventListener("click", () => {
      const at = atById[btn.dataset.copyPrompt];
      if (!at || !at.prompt_markdown) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(at.prompt_markdown).then(() => {
          btn.textContent = "Prompt Copiado!";
          setTimeout(() => { btn.textContent = "Copiar Prompt p/ IA"; }, 1800);
        }).catch(() => {});
      }
    });
  });

  // --- DEDICATED QUALITY & COMPLEXITY TAB ---
  function renderDomainTab(elId, secId, domainIssues, emptyMsg, headerTitle, subtitle) {
    const el = document.getElementById(elId);
    if (!el) return;
    const sec = DATA.sections.find(s => s.component_id === secId) || null;
    const m = (sec && sec.metrics) ? sec.metrics : {};
    let kpiCards = "";
    if (secId === "core.code_quality") {
      kpiCards = [
        ["Fun\u00e7\u00f5es Medidas", m.functions_measured || 0, "#38bdf8"],
        ["CC M\u00e9dia / M\u00e1xima", `${m.avg_cyclomatic || 0} / ${m.max_cyclomatic || 0}`, (m.max_cyclomatic || 0) >= 15 ? "#f59e0b" : "#34d399"],
        ["Aninhamento M\u00e1x.", m.max_nesting || 0, (m.max_nesting || 0) >= 5 ? "#f59e0b" : "#34d399"],
        ["Alertas de Qualidade", domainIssues.length, domainIssues.length ? "#fbbf24" : "#34d399"]
      ].map(([l, v, c]) => `<div class="kpi"><div class="lbl">${esc(l)}</div><div class="val" style="color:${c}">${esc(v)}</div></div>`).join("");
    } else {
      const critC = domainIssues.filter(x => x.severity === "Critical").length;
      const highC = domainIssues.filter(x => x.severity === "High").length;
      kpiCards = [
        ["Sinais CWE Totais", m.total_security_signals || domainIssues.length, domainIssues.length ? "#f87171" : "#34d399"],
        ["Critical / High", `${critC} / ${highC}`, (critC || highC) ? "#ef4444" : "#34d399"],
        ["CWE-416/415 (UAF)", m.cwe416_count || 0, (m.cwe416_count || 0) ? "#f87171" : "#34d399"],
        ["CWE-78 / CWE-120", `${m.cwe78_count || 0} / ${m.cwe120_count || 0}`, ((m.cwe78_count || 0) || (m.cwe120_count || 0)) ? "#f97316" : "#34d399"]
      ].map(([l, v, c]) => `<div class="kpi"><div class="lbl">${esc(l)}</div><div class="val" style="color:${c}">${esc(v)}</div></div>`).join("");
    }

    const tblsHtml = (sec && sec.tables && sec.tables.length)
      ? sec.tables.map(t => `
          <div class="card">
            <h3>${esc(t.title || "Tabela")}</h3>
            <table>
              <thead><tr>${(t.headers || []).map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead>
              <tbody>${(t.rows || []).map(r => `<tr>${r.map((c, ci) => ci === 0 ? `<td style="display:flex;align-items:center;gap:6px;">${domainIconSvg(r[1] || r[0], 16)}<strong>${esc(c)}</strong></td>` : `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody>
            </table>
          </div>`).join("")
      : "";

    let qualityGuideHtml = "";
    if (secId === "core.code_quality") {
      qualityGuideHtml = `
        <div class="card" style="padding:12px 16px;">
          <h3 style="margin:0 0 6px 0;">Guia de Dimens&otilde;es de Qualidade &mdash; Manuten&ccedil;&atilde;o vs. Testabilidade vs. Arquitetura vs. Performance</h3>
          <div style="font-size:11.5px;color:var(--muted);margin-bottom:10px;">Como interpretar cada alerta estrutural (AST) antes de priorizar refatora&ccedil;&otilde;es.</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;">
            <div style="background:var(--elevated);border:1px solid #38bdf8;border-radius:8px;padding:10px;">
              <div style="font-weight:700;font-size:12px;color:#38bdf8;margin-bottom:4px;">Manutenibilidade &amp; Legibilidade</div>
              <div style="font-size:11.5px;color:var(--text);">Aninhamento profundo (&gt;= 5) e fun&ccedil;&otilde;es longas (&gt;= 120 linhas) dificultam leitura, revis&atilde;o e rastreio de RAII/locks.</div>
            </div>
            <div style="background:var(--elevated);border:1px solid #f59e0b;border-radius:8px;padding:10px;">
              <div style="font-weight:700;font-size:12px;color:#f59e0b;margin-bottom:4px;">Testabilidade &amp; Regress&atilde;o</div>
              <div style="font-size:11.5px;color:var(--text);">Complexidade Ciclom&aacute;tica McCabe (&gt;= 15) mede caminhos de decis&atilde;o independentes; eleva custo de testes e risco de regress&atilde;o em upgrades.</div>
            </div>
            <div style="background:var(--elevated);border:1px solid #a855f7;border-radius:8px;padding:10px;">
              <div style="font-weight:700;font-size:12px;color:#a855f7;margin-bottom:4px;">Arquitetura &amp; Acoplamento</div>
              <div style="font-size:11.5px;color:var(--text);">God Classes (&gt;= 25 m&eacute;todos ou &gt;= 20 campos) concentram responsabilidades e ampliam o raio de explos&atilde;o em headers.</div>
            </div>
            <div style="background:var(--elevated);border:1px solid #10b981;border-radius:8px;padding:10px;">
              <div style="font-weight:700;font-size:12px;color:#10b981;margin-bottom:4px;">Performance &amp; Compila&ccedil;&atilde;o</div>
              <div style="font-size:11.5px;color:var(--text);">Impacto prim&aacute;rio &eacute; manuten&ccedil;&atilde;o, mas h&aacute; reflexos em performance: fun&ccedil;&otilde;es gigantes prejudicam inlining/I-cache, God Classes afetam sizeof/D-cache e tempo de build, e CC alta em hot paths penaliza branch prediction.</div>
            </div>
          </div>
        </div>`;
    }

    function qualityPillarsHtml(ruleId) {
      if (secId !== "core.code_quality") return "";
      const ridU = String(ruleId || "").toUpperCase();
      let pills = [];
      if (ridU.includes("CYCLOMATIC")) {
        pills = [["Testabilidade & Regress\u00e3o", "#f59e0b"], ["Manutenibilidade", "#38bdf8"], ["Performance: apenas em hot paths", "#10b981"]];
      } else if (ridU.includes("NESTING")) {
        pills = [["Manutenibilidade & Legibilidade", "#38bdf8"], ["Seguran\u00e7a de Recursos (RAII)", "#a855f7"]];
      } else if (ridU.includes("OVERSIZED")) {
        pills = [["Manutenibilidade", "#38bdf8"], ["Performance indireta (I-Cache / Inlining)", "#10b981"]];
      } else if (ridU.includes("GOD-CLASS")) {
        pills = [["Arquitetura & Acoplamento", "#a855f7"], ["Compila\u00e7\u00e3o & D-Cache (sizeof)", "#10b981"]];
      }
      if (!pills.length) return "";
      return `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;">` +
        pills.map(([lbl, col]) => `<span style="display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;font-size:10.5px;font-weight:700;border:1px solid ${col};color:${col};background:var(--elevated);">${esc(lbl)}</span>`).join("") +
        `</div>`;
    }

    const issueCardsHtml = domainIssues.length
      ? domainIssues.map(it => {
          const evBtns = (it.evidence || []).slice(0, 6).map(ev => {
            const loc = ev.line_start ? `${ev.rel_path}:${ev.line_start}` : ev.rel_path;
            return `<button class="btn-link" data-jump-file="${esc(ev.path)}" data-jump-line="${Number(ev.line_start || 1)}">${esc(loc)}</button>`;
          }).join("");
          return `
            <div class="card">
              <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                ${domainIconSvg(it.rule_id, 22)}
                ${sevBadge(it.severity)}
                <strong>${esc(it.rule_id)}</strong>
                <span style="font-size:14px;font-weight:700;">${esc(it.title)}</span>
                <span class="pill" style="margin-left:auto;color:#93c5fd;">${it.evidence.length} ocorr. &bull; ${esc(it.hours_label)}</span>
              </div>
              ${qualityPillarsHtml(it.rule_id)}
              <p style="margin:8px 0 6px 0;color:var(--muted);font-size:12.5px;">${esc(it.description)}</p>
              <p style="margin:0 0 6px 0;color:#6ee7b7;font-size:12.5px;"><strong>Recomenda&ccedil;&atilde;o:</strong> ${esc(it.recommendation)}</p>
              ${refPillsHtml(it.references)}
              ${evBtns ? `<div style="margin-top:8px;">${evBtns}</div>` : ""}
            </div>`;
        }).join("")
      : `<div class="card" style="border-color:#10b981;color:#6ee7b7;display:flex;align-items:center;gap:10px;">${statusIconSvg("ready", 22)}<span>${esc(emptyMsg)}</span></div>`;

    let vulnIntelHtml = "";
    if (secId === "core.security_cwe") {
      const vsec = DATA.sections.find(s => s.component_id === "core.vuln_intel") || null;
      if (vsec && vsec.metrics) {
        const vm = vsec.metrics;
        const db = vm.db_status || {};
        const matches = vm.matched_vulnerabilities || [];
        const conf = vm.confirmed_components || [];
        const unconf = vm.unconfirmed_components || [];
        const dbBadge = db.available
          ? (db.integrity_ok
              ? `<span class="pill" style="border-color:#10b981;color:#34d399;">vuln_intel.sqlite v${esc(db.bundle_version || "1.0")} &bull; Snapshot ${esc(db.fetched_at || "n/d")} &bull; SHA-256 OK</span>`
              : `<span class="pill" style="border-color:#ef4444;color:#fca5a5;">vuln_intel.sqlite REJEITADO (SHA-256 inv\u00e1lido)</span>`)
          : `<span class="pill" style="border-color:#64748b;color:#cbd5e1;">Base offline vuln_intel.sqlite n\u00e3o provisionada</span>`;

        const matchRows = matches.map(v => {
          const kevTag = v.in_cisa_kev
            ? `<span class="pill" style="border-color:#ef4444;background:#7f1d1d66;color:#fca5a5;font-weight:700;">CISA KEV (${esc(v.kev_date_added || "ativo")})</span>`
            : `<span class="pill" style="color:var(--muted);">Fora do KEV</span>`;
          const cvssTxt = (v.cvss_score !== null && v.cvss_score !== undefined)
            ? `CVSS ${esc(v.cvss_version || "3.1")}: <strong>${esc(v.cvss_score)}</strong>`
            : esc(v.severity || "Medium");
          return `<tr>
            <td><strong>${esc(v.cve_id || v.vuln_id)}</strong><div style="font-size:11px;color:var(--muted);">${esc(v.vuln_id)} (${esc(v.source || "OSV")})</div></td>
            <td><strong>${esc(v.component)}</strong> <code>${esc(v.detected_version)}</code><div style="font-size:11px;color:var(--muted);">${esc(v.evidence_file)}${v.evidence_line ? ":" + v.evidence_line : ""}</div></td>
            <td>${cvssTxt}<div style="font-size:10px;color:var(--muted);">${esc(v.cvss_vector || "")}</div></td>
            <td>${kevTag}</td>
            <td>${esc(v.affected_range_label || "-")}${v.fixed_version ? `<div style="color:#6ee7b7;font-size:11px;">Corrigido em: ${esc(v.fixed_version)}</div>` : ""}</td>
            <td>${esc(v.summary || "-")}<div style="font-size:10.5px;color:#fbbf24;margin-top:3px;">${esc(v.caveat || "")}</div></td>
          </tr>`;
        }).join("");

        const unconfHtml = unconf.length
          ? `<div style="margin-top:10px;font-size:12px;color:var(--muted);"><strong>Evidence Gate (${unconf.length} componente(s) sem vers\u00e3o exata confirmada &mdash; nenhuma CVE declarada):</strong> ${unconf.slice(0, 12).map(u => `<code>${esc(u.component)}</code> (${esc(u.evidence_status)})`).join(", ")}</div>`
          : "";

        vulnIntelHtml = `
          <div class="card" style="border-color:${matches.length ? "#ef4444" : "var(--border)"};margin-top:14px;">
            <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;justify-content:space-between;">
              <div>
                <h3 style="margin:0;">Vulnerabilidades Publicadas em Componentes (OSV / CISA KEV / CVSS)</h3>
                <div style="font-size:11.5px;color:var(--muted);margin-top:2px;">Ontologia <code>published_vulnerability</code> (separada de categorias MITRE CWE). Apenas componentes com vers\u00e3o exata confirmada (${conf.length}) s\u00e3o consultados.</div>
              </div>
              ${dbBadge}
            </div>
            ${matches.length
              ? `<table><thead><tr><th>CVE / OSV</th><th>Componente &amp; Evid\u00eancia</th><th>FIRST CVSS</th><th>CISA KEV</th><th>Faixa Afetada</th><th>Resumo &amp; Ressalva</th></tr></thead><tbody>${matchRows}</tbody></table>`
              : `<div style="margin-top:10px;font-size:12.5px;color:${db.available && db.integrity_ok ? "#6ee7b7" : "var(--muted)"};">${db.available && db.integrity_ok ? "Nenhuma vulnerabilidade publicada correspondente aos componentes com vers\u00e3o confirmada." : "Para habilitar consulta offline de CVEs/KEV: gere o pacote via <code>py -3.11 -m tools.ref_sync build -o ~/.hermitcore/vuln_intel</code>."}</div>`}
            ${unconfHtml}
          </div>`;
      }
    }

    el.innerHTML = `
      <div class="card">
        <h2 style="margin:0 0 4px 0;font-size:17px;">${esc(headerTitle)}</h2>
        <div style="font-size:12px;color:var(--muted);">${esc(sec ? sec.summary : subtitle)}</div>
      </div>
      <div class="kpi-strip" style="padding:0 0 14px 0;">${kpiCards}</div>
      ${qualityGuideHtml}
      ${tblsHtml}
      <h3 style="margin:8px 0 10px 0;font-size:14px;">Apontamentos Detectados (${domainIssues.length})</h3>
      ${issueCardsHtml}
      ${vulnIntelHtml}
    `;

    const domainTabId = secId === "core.code_quality" ? "quality" : "security";
    const domainTabLbl = secId === "core.code_quality" ? "Qualidade & Complexidade" : "Seguran\u00e7a CWE";
    el.querySelectorAll("[data-jump-file]").forEach(btn => {
      btn.addEventListener("click", () => {
        window.openFileInExplorer(btn.dataset.jumpFile, Number(btn.dataset.jumpLine || 1), { tabId: domainTabId, label: domainTabLbl });
      });
    });
  }

  renderDomainTab(
    "panel-quality",
    "core.code_quality",
    qualityIssues,
    "Nenhum alerta de complexidade ciclom\u00e1tica, aninhamento profundo ou God Class detectado.",
    "Qualidade de C\u00f3digo & Complexidade (AST)",
    "M\u00e9tricas estruturais de manutenibilidade extra\u00eddas via AST offline."
  );
  renderDomainTab(
    "panel-security",
    "core.security_cwe",
    securityIssues,
    "Nenhum padr\u00e3o de vulnerabilidade CWE (CWE-78, CWE-120, CWE-134, CWE-416, CWE-190, CWE-327) detectado.",
    "Seguran\u00e7a Est\u00e1tica (MITRE CWE)",
    "Varredura est\u00e1tica offline de fraquezas de seguran\u00e7a em C/C++."
  );

  // --- CONDITIONAL DEDICATED QT FRAMEWORK TAB (REMOVAL WORKBENCH) ---
  function renderQtPanel(sec) {
    const el = document.getElementById("panel-qt");
    if (!el || !sec) return;
    const m = sec.metrics || {};
    const deep = m.qt_deep || {};
    const units = Array.isArray(m.qt_units) ? m.qt_units : [];
    const evLoop = deep.event_loop_threading || {};
    const sigSlots = deep.signals_slots || {};
    const leaks = deep.domain_ui_leaks || {};
    const subs = deep.subsystems_resources || {};
    const brk = deep.breaking_apis || {};
    const remSurf = deep.removal_surface || {};
    const semTraps = deep.semantic_traps || {};
    const qrcTrap = semTraps.qrc_resources || {};
    const uiForms = semTraps.ui_forms || {};
    const ownTrap = semTraps.qobject_ownership || {};
    const buildSys = deep.build_system || {};
    const artCounts = m.artifact_counts || {};

    const versTxt = (m.detected_versions && m.detected_versions.length)
      ? m.detected_versions.join(", ")
      : ((m.major_versions && m.major_versions.length) ? m.major_versions.map(v => `Qt ${v}.x`).join(", ") : "n\u00e3o determinada");

    const stratLabel = m.strategy_label || m.strategy || "remove_framework";

    const artBadges = Object.entries(artCounts)
      .filter(([, cnt]) => Number(cnt) > 0)
      .map(([ext, cnt]) => `<span class="pill">${esc(ext)}: <strong>${cnt}</strong></span>`)
      .join("");

    const quickWinsTotal = Number(m.quick_wins_count ?? remSurf.quick_wins_count ?? units.filter(u => u.is_quick_win).length);
    const implOnlyTotal = Number(m.impl_only_count ?? remSurf.impl_only_count ?? units.filter(u => u.qt_surface === "impl_only").length);
    const hdrPubTotal = Number(m.header_public_count ?? remSurf.header_public_count ?? units.filter(u => u.qt_surface === "header_public").length);

    const qtKpis = [
      ["Quick Wins (Trocar Hoje)", quickWinsTotal, quickWinsTotal ? "#10b981" : "var(--muted)"],
      ["S\u00f3 .cpp (0 Quebra Externa)", implOnlyTotal, "#2dd4bf"],
      ["API P\u00fablica .h (Fan-In > 0)", hdrPubTotal, hdrPubTotal ? "#f59e0b" : "#34d399"],
      ["Tiers (T1 / T2 / T3)", `${Number(m.projects_tier1_std || 0)} / ${Number(m.projects_tier2_moc || 0)} / ${Number(m.projects_tier3_ui || 0)}`, "#60a5fa"],
      ["Event Loop / Threads", Number(evLoop.count || m.event_loop_count || 0), Number(evLoop.count || 0) ? "#c084fc" : "#34d399"],
      ["Vazamentos Dom\u00ednio\u2192UI", Number(leaks.count || m.domain_ui_leak_count || 0), Number(leaks.count || 0) ? "#ef4444" : "#34d399"]
    ].map(([l, v, c]) => `<div class="kpi"><div class="lbl">${esc(l)}</div><div class="val" style="color:${c}">${esc(v)}</div></div>`).join("");

    function sampleLinksHtml(samples, ctxLabel) {
      if (!Array.isArray(samples) || !samples.length) return `<div style="color:var(--muted);font-size:11.5px;">Nenhuma ocorr\u00eancia registrada.</div>`;
      return `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;">` + samples.slice(0, 10).map(s => {
        const lbl = `${s.rel_path || s.path}:${s.line || 1}`;
        const sym = s.symbol ? ` [${s.symbol}]` : "";
        return `<button class="btn-link" style="margin:0;padding:3px 8px;font-size:11px;" data-qt-jump="${esc(s.path)}" data-qt-line="${Number(s.line || 1)}" data-qt-ctx="${esc(ctxLabel)}">${esc(lbl)}${esc(sym)}</button>`;
      }).join("") + `</div>`;
    }

    function buildUnitPlaybookMarkdown(u) {
      const lines = [
        `### Plano de Remo\u00e7\u00e3o do Qt — ${u.unit_name}`,
        `- **Camada / Onda:** ${u.tier_label || ("Tier " + u.tier)} | ${u.wave || ""}`,
        `- **Superf\u00edcie Qt:** ${u.qt_surface_label || u.qt_surface || "-"} | **Fan-In (Consumidores):** ${Number(u.consumers || 0)}`,
        `- **M\u00f3dulos Qt:** ${(u.modules || ["QtCore"]).join(", ")}`,
        `- **Arquivos:** ${(u.files || [u.rel_path]).filter(Boolean).join(", ")}`
      ];
      if (u.header_std_groups && u.header_std_groups.length) {
        lines.push(`- **Tipos Qt expostos na API (.h):** ${u.header_std_groups.join(", ")}`);
      }
      if (u.impl_std_groups && u.impl_std_groups.length) {
        lines.push(`- **Tipos Qt apenas internos (.cpp):** ${u.impl_std_groups.join(", ")}`);
      }
      if (u.consumer_units && u.consumer_units.length) {
        lines.push(`- **Consumidores impactados (${u.consumers}):** ${u.consumer_units.join(", ")}`);
      }
      lines.push("", "#### Checklist de Refatora\u00e7\u00e3o:");
      (u.removal_steps || []).forEach(st => lines.push(`- [ ] ${st}`));
      lines.push("- [ ] Remover includes `<Q...>` residuais e validar compila\u00e7\u00e3o + testes unit\u00e1rios.");
      return lines.join("\\n");
    }

    const evLoopSyms = Object.entries(evLoop.symbols || {})
      .slice(0, 8)
      .map(([k, v]) => `<span class="pill"><code>${esc(k)}</code>: ${v}</span>`)
      .join("");

    const guardedNote = Number(brk.guarded_count || m.guarded_breaking_count || 0)
      ? `<div style="font-size:11px;color:#86efac;margin-bottom:6px;">${Number(brk.guarded_count || m.guarded_breaking_count)} refer\u00eancia(s) legada(s) j\u00e1 isolada(s) por <code>#if QT_VERSION</code> foram ignoradas para eliminar falsos positivos.</div>`
      : "";
    const brkHtml = (brk.apis && brk.apis.length)
      ? `<div class="card" style="border-left:4px solid #ef4444;">
           <h3 style="margin:0 0 6px 0;">APIs Quebradas / Removidas na Migra&ccedil;&atilde;o Qt 4/5 &rarr; Qt 6 (${brk.count || 0} ocorr.)</h3>
           ${guardedNote}
           <div style="display:flex;flex-direction:column;gap:8px;">
             ${brk.apis.slice(0, 10).map(a => `
               <div style="padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);">
                 <div>${sevBadge(a.severity)} <strong><code>${esc(a.api)}</code></strong> (${a.count} ocorr.) &rarr; <span style="color:#6ee7b7;">${esc(a.replacement)}</span></div>
                 ${sampleLinksHtml(a.samples, a.api)}
               </div>`).join("")}
           </div>
         </div>`
      : "";

    const allMods = Array.from(new Set(units.flatMap(u => u.modules || []))).sort();
    const extraTables = (sec.tables || []).slice(1).map(t => `
      <div class="card">
        <h3>${esc(t.title || "Tabela")}</h3>
        <table>
          <thead><tr>${(t.headers || []).map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead>
          <tbody>${(t.rows || []).map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody>
        </table>
      </div>`).join("");

    const recsHtml = (sec.recommendations || []).length
      ? `<div class="card"><h3>Roteiro Recomendado de Remo&ccedil;&atilde;o / Estrat&eacute;gia Qt</h3><ul style="margin:0;padding-left:18px;line-height:1.65;">${sec.recommendations.map(r => `<li>${esc(r)}</li>`).join("")}</ul></div>`
      : "";

    const cmakeDirPills = Object.entries(buildSys.cmake_directives || {})
      .slice(0, 8)
      .map(([k, v]) => `<span class="pill"><code>${esc(k)}</code>: ${v}</span>`)
      .join("");
    const customWdgPills = (uiForms.custom_widgets || [])
      .slice(0, 8)
      .map(cw => `<span class="pill" style="border-color:#c084fc;color:#d8b4fe;">${esc(cw.class)}${cw.header ? ` (${esc(cw.header)})` : ""}</span>`)
      .join("");
    const hasWave2Traps = Boolean(
      Number(qrcTrap.cpp_uri_count || 0) ||
      Number(qrcTrap.qrc_entries_count || 0) ||
      Number(uiForms.custom_widgets_count || 0) ||
      Number(uiForms.hidden_connections_count || 0) ||
      Number(ownTrap.count || 0) ||
      Number(buildSys.cmake_qt_files_count || 0)
    );
    const wave2TrapsHtml = hasWave2Traps ? `
      <div class="card" style="border-left:4px solid #f59e0b;margin-bottom:14px;">
        <h3 style="margin:0 0 8px 0;">Armadilhas Silenciosas de Remo&ccedil;&atilde;o (.qrc / .ui XML / Posse QObject) &amp; Build Qt</h3>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:10px;">
          <div style="padding:10px;border:1px solid ${Number(qrcTrap.cpp_uri_count || 0) ? "#ef444488" : "var(--border)"};border-radius:8px;background:var(--bg);">
            <strong style="color:#fca5a5;">Armadilha .qrc (<code>:/...</code>) &mdash; ${Number(qrcTrap.cpp_uri_count || 0)} ref(s) C++ &middot; ${Number(qrcTrap.qrc_entries_count || 0)} asset(s) em ${Number(qrcTrap.qrc_files_parsed || 0)} .qrc</strong>
            <div style="font-size:11px;color:var(--muted);margin-top:3px;">N&atilde;o troque <code>QFile(&quot;:/...&quot;)</code> por <code>std::ifstream</code> sem extrair assets do <code>.qrc</code> (compila e falha em runtime).</div>
            ${sampleLinksHtml(qrcTrap.samples, "Armadilha .qrc")}
          </div>
          <div style="padding:10px;border:1px solid ${Number(ownTrap.count || 0) ? "#f59e0b88" : "var(--border)"};border-radius:8px;background:var(--bg);">
            <strong style="color:#fcd34d;">Posse QObject / Mem&oacute;ria &mdash; ${Number(ownTrap.count || 0)} ocorr. (${Number(ownTrap.files_count || 0)} arq.)</strong>
            <div style="font-size:11px;color:var(--muted);margin-top:3px;"><code>deleteLater</code>=${Number(ownTrap.delete_later_count || 0)} &middot; <code>QPointer</code>=${Number(ownTrap.qpointer_count || 0)} &middot; <code>new(..., this)</code>=${Number(ownTrap.parented_new_count || 0)} &middot; <code>setParent</code>=${Number(ownTrap.set_parent_count || 0)}. Introduza <code>std::unique_ptr</code> ao remover <code>QObject</code>.</div>
            ${sampleLinksHtml(ownTrap.samples, "Posse QObject")}
          </div>
          <div style="padding:10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);">
            <strong style="color:#d8b4fe;">Formul&aacute;rios .ui XML &mdash; ${Number(uiForms.ui_files_parsed || 0)} arquivo(s)</strong>
            <div style="font-size:11px;color:var(--muted);margin-top:3px;">Widgets customizados (<code>&lt;customwidgets&gt;</code>): <strong>${Number(uiForms.custom_widgets_count || 0)}</strong> &middot; Conex&otilde;es ocultas (<code>&lt;connections&gt;</code>): <strong>${Number(uiForms.hidden_connections_count || 0)}</strong></div>
            ${customWdgPills ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:5px;">${customWdgPills}</div>` : ""}
            ${sampleLinksHtml(uiForms.samples, "Formul\u00e1rio .ui")}
          </div>
          <div style="padding:10px;border:1px solid var(--border);border-radius:8px;background:var(--bg);">
            <strong style="color:#93c5fd;">Build System Qt (CMake / qmake) &mdash; ${Number(buildSys.cmake_qt_files_count || 0)} CMake &middot; ${Number(buildSys.pro_pri_count || 0)} .pro/.pri</strong>
            <div style="font-size:11px;color:var(--muted);margin-top:3px;">Diretivas <code>AUTOMOC/AUTOUIC/AUTORCC</code> e macros Qt a remover por etapa.</div>
            ${cmakeDirPills ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:5px;">${cmakeDirPills}</div>` : ""}
            ${sampleLinksHtml(buildSys.samples, "Build CMake Qt")}
          </div>
        </div>
      </div>` : "";

    el.innerHTML = `
      <div class="card" style="border-left:4px solid #41cd52;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
          <div>
            <h2 style="margin:0;font-size:17px;display:flex;align-items:center;gap:8px;">
              <svg width="20" height="20" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="18" rx="4" fill="#41cd52"/><text x="12" y="16" text-anchor="middle" fill="#0b1120" font-size="11" font-weight="800">Qt</text></svg>
              Mesa de Cirurgia Qt &mdash; Plano de Remo&ccedil;&atilde;o Gradual
            </h2>
            <div style="font-size:12px;color:var(--muted);margin-top:4px;">${esc(sec.summary)}</div>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <span class="pill" style="border-color:#41cd52;color:#86efac;">Vers&atilde;o: <strong>${esc(versTxt)}</strong></span>
            <span class="pill" style="border-color:#60a5fa;color:#bfdbfe;">Estrat&eacute;gia: <strong>${esc(stratLabel)}</strong></span>
            ${artBadges}
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:10px;padding-top:10px;border-top:1px solid var(--border);">
          <span style="font-size:11.5px;color:var(--muted);font-weight:700;">Lente de Visualiza&ccedil;&atilde;o (sem re-escanear):</span>
          <button class="btn-link primary" id="qt-lens-all" style="margin:0;padding:4px 10px;font-size:11.5px;">Remo&ccedil;&atilde;o Total (Todas as Camadas)</button>
          <button class="btn-link" id="qt-lens-core" style="margin:0;padding:4px 10px;font-size:11.5px;">Foco no Core/Dom&iacute;nio (Ocultar Pasta UI)</button>
        </div>
      </div>

      <div class="kpi-strip" style="padding:0 0 14px 0;">${qtKpis}</div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:12px;margin-bottom:14px;">
        <div class="card" style="margin:0;border-left:3px solid #c084fc;">
          <h3 style="margin:0 0 4px 0;">Event Loop &amp; Threading (${Number(evLoop.count || 0)} ocorr. &middot; ${Number(evLoop.files_count || 0)} arq.)</h3>
          <div style="font-size:11.5px;color:var(--muted);margin-bottom:6px;">Depend&ecirc;ncia em <code>QThread</code>, <code>QTimer</code>, <code>moveToThread</code>, <code>QueuedConnection</code> e <code>QEventLoop</code>.</div>
          ${evLoopSyms ? `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-bottom:4px;">${evLoopSyms}</div>` : ""}
          ${sampleLinksHtml(evLoop.samples, "Event Loop")}
        </div>

        <div class="card" style="margin:0;border-left:3px solid #60a5fa;">
          <h3 style="margin:0 0 4px 0;">Signals, Slots &amp; MOC (${Number(sigSlots.moc_macro_count || 0)} macros MOC)</h3>
          <div style="font-size:11.5px;color:var(--muted);margin-bottom:6px;">
            <code>connect()</code> moderno (ponteiro): <strong style="color:#34d399;">${Number(sigSlots.modern_connect_count || 0)}</strong> &nbsp;|&nbsp;
            <code>SIGNAL()/SLOT()</code> legado (string): <strong style="color:${Number(sigSlots.legacy_connect_count || 0) ? "#f59e0b" : "#34d399"};">${Number(sigSlots.legacy_connect_count || 0)}</strong>
          </div>
          ${sampleLinksHtml((sigSlots.legacy_samples && sigSlots.legacy_samples.length) ? sigSlots.legacy_samples : sigSlots.moc_samples, "MOC/Signals")}
        </div>

        <div class="card" style="margin:0;border-left:3px solid ${Number(leaks.count || 0) ? "#ef4444" : "#10b981"};">
          <h3 style="margin:0 0 4px 0;">Fronteira Dom&iacute;nio &harr; UI (${Number(leaks.count || 0)} vazamento(s) &middot; ${Number(leaks.files_count || 0)} arq.)</h3>
          <div style="font-size:11.5px;color:var(--muted);margin-bottom:6px;">Arquivos em camadas <code>base/core/domain/model/net/service</code> importando <code>QtWidgets/QtGui/QWidget</code>.</div>
          ${Number(leaks.count || 0)
            ? sampleLinksHtml(leaks.samples, "Vazamento Dom\u00ednio\u2192UI")
            : `<div style="color:#6ee7b7;font-size:12px;margin-top:6px;">Nenhum vazamento de UI detectado nas pastas de dom&iacute;nio/core.</div>`}
        </div>

        <div class="card" style="margin:0;border-left:3px solid #2dd4bf;">
          <h3 style="margin:0 0 4px 0;">Subsistemas, Recursos &amp; i18n</h3>
          <div style="display:flex;flex-wrap:wrap;gap:6px;margin:6px 0;">
            <span class="pill">.ui: <strong>${Number(subs.ui_files || 0)}</strong></span>
            <span class="pill">.qrc: <strong>${Number(subs.qrc_files || 0)}</strong></span>
            <span class="pill">.qml: <strong>${Number(subs.qml_files || 0)}</strong></span>
            <span class="pill">i18n/tr(): <strong>${Number(subs.i18n_count || 0)}</strong></span>
            <span class="pill">QSettings: <strong>${Number(subs.settings_count || 0)}</strong></span>
            <span class="pill">QtNetwork: <strong>${Number(subs.network_count || 0)}</strong></span>
            <span class="pill">QtSql: <strong>${Number(subs.sql_count || 0)}</strong></span>
          </div>
          ${sampleLinksHtml(subs.samples, "Subsistemas Qt")}
        </div>
      </div>

      ${wave2TrapsHtml}
      ${brkHtml}

      <div class="card">
        <div style="margin-bottom:10px;">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
            <div>
              <h3 style="margin:0;">Fila de Remo&ccedil;&atilde;o por Unidade L&oacute;gica (<code>.h/.cpp/.ui</code>) (<span id="qt-units-visible">${units.length}</span>/${units.length})</h3>
              <div style="font-size:11.5px;color:var(--muted);margin-top:2px;">Use os atalhos de 1 clique abaixo para atacar primeiro os <strong>Quick Wins</strong>, clique em <strong>Raio-X</strong> para ver consumidores e roteiro passo a passo, ou <strong>Ver no C&oacute;digo</strong> (com <strong>&larr; Voltar</strong>).</div>
            </div>
          </div>

          <div id="qt-presets-bar" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;padding:8px 10px;border-radius:8px;background:var(--bg);border:1px solid var(--border);"></div>

          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <select id="qt-f-tier">
              <option value="ALL">Camada: Todas</option>
              <option value="1">Tier 1 &mdash; std:: direto</option>
              <option value="2">Tier 2 &mdash; MOC / Signals</option>
              <option value="3">Tier 3 &mdash; UI / Subsistemas</option>
            </select>
            <select id="qt-f-surf">
              <option value="ALL">Superf&iacute;cie Qt: Todas</option>
              <option value="impl_only">S&oacute; .cpp (Seguro Trocar Hoje)</option>
              <option value="header_leaf">Header .h Folha (Fan-In 0)</option>
              <option value="header_public">API P&uacute;blica .h (Fan-In &gt; 0)</option>
              <option value="ui_artifact">Artefato UI / QRC / QML</option>
            </select>
            <select id="qt-f-mod">
              <option value="ALL">M&oacute;dulo Qt: Todos</option>
              ${allMods.map(md => `<option value="${esc(md)}">${esc(md)}</option>`).join("")}
            </select>
            <select id="qt-f-diag">
              <option value="ALL">Acoplamento: Todos</option>
              <option value="quick_win">Apenas Quick Wins (Trocar Hoje)</option>
              <option value="consumers">Com Consumidores (Fan-In &gt; 0)</option>
              <option value="loop">Com Event Loop / Threading</option>
              <option value="leak">Com Vazamento Dom&iacute;nio &rarr; UI</option>
              <option value="traps">Com Armadilhas (.qrc / Posse QObject)</option>
            </select>
            <input type="search" id="qt-f-search" placeholder="Filtrar unidade, arquivo ou consumidor..." style="min-width:220px;" />
          </div>
        </div>
        <div style="overflow-x:auto;">
          <table>
            <thead>
              <tr>
                <th>Unidade L&oacute;gica / Superf&iacute;cie</th>
                <th>Camada &amp; Onda</th>
                <th>Fan-In</th>
                <th>M&oacute;dulos Qt</th>
                <th>Acoplamentos</th>
                <th>A&ccedil;&otilde;es</th>
              </tr>
            </thead>
            <tbody id="qt-units-tbody"></tbody>
          </table>
        </div>
      </div>

      ${extraTables}
      ${recsHtml}
    `;

    let qtLens = "all";
    let qtPreset = "all";
    const expandedUnits = new Set();

    function bindQtJumpButtons(rootEl) {
      rootEl.querySelectorAll("[data-qt-jump]").forEach(btn => {
        btn.addEventListener("click", () => {
          window.openFileInExplorer(btn.dataset.qtJump, Number(btn.dataset.qtLine || 1), {
            tabId: "qt",
            label: "Qt Framework",
            contextLabel: btn.dataset.qtCtx || "",
            anchorKey: btn.dataset.qtRow || ""
          });
        });
      });
    }
    bindQtJumpButtons(el);

    function lensFilteredUnits() {
      return qtLens === "core_only" ? units.filter(u => u.unit_layer !== "ui") : units;
    }

    function renderPresetBar() {
      const bar = document.getElementById("qt-presets-bar");
      if (!bar) return;
      const base = lensFilteredUnits();
      const cntQw = base.filter(u => u.is_quick_win).length;
      const cntHdr = base.filter(u => u.qt_surface === "header_public").length;
      const cntLeak = base.filter(u => Number(u.domain_ui_leak_count || 0) > 0).length;
      const cntLoop = base.filter(u => Number(u.event_loop_count || 0) > 0).length;
      const cntMoc = base.filter(u => Number(u.tier) === 2).length;
      const cntTraps = base.filter(u => Number(u.qrc_refs_count || 0) > 0 || Number(u.qobject_ownership_count || 0) > 0 || Number(u.ui_xml_connections_count || 0) > 0).length;
      const presets = [
        ["all", `Todas (${base.length})`, "#60a5fa"],
        ["quick_wins", `Quick Wins \u2014 Trocar Hoje (${cntQw})`, "#10b981"],
        ["header_public", `Limpar API .h c/ Consumidores (${cntHdr})`, "#f59e0b"],
        ["leak", `Vazamento Dom\u00ednio\u2192UI (${cntLeak})`, "#ef4444"],
        ["traps", `Armadilhas .qrc / QObject (${cntTraps})`, "#f97316"],
        ["loop", `Event Loop / QThread (${cntLoop})`, "#c084fc"],
        ["moc", `Desacoplar MOC / Tier 2 (${cntMoc})`, "#38bdf8"]
      ];
      bar.innerHTML = presets.map(([id, label, col]) => {
        const active = qtPreset === id;
        const st = active
          ? `background:${col}28;border-color:${col};color:${col};font-weight:800;`
          : `border-color:var(--border);color:var(--text);`;
        return `<button class="btn-link" data-qt-preset="${id}" style="margin:0;padding:4px 10px;font-size:11.5px;${st}">${esc(label)}</button>`;
      }).join("");
      bar.querySelectorAll("[data-qt-preset]").forEach(btn => {
        btn.addEventListener("click", () => {
          qtPreset = btn.dataset.qtPreset || "all";
          const tfEl = document.getElementById("qt-f-tier");
          const sfEl = document.getElementById("qt-f-surf");
          const dfEl = document.getElementById("qt-f-diag");
          if (tfEl) tfEl.value = qtPreset === "moc" ? "2" : "ALL";
          if (sfEl) sfEl.value = qtPreset === "header_public" ? "header_public" : "ALL";
          if (dfEl) {
            dfEl.value = qtPreset === "quick_wins" ? "quick_win"
              : (qtPreset === "leak" ? "leak"
              : (qtPreset === "traps" ? "traps"
              : (qtPreset === "loop" ? "loop" : "ALL")));
          }
          renderPresetBar();
          renderQtUnitsTable();
        });
      });
    }

    function renderXrayHtml(u, uIdx, uKey) {
      const fEntries = Array.isArray(u.file_entries) && u.file_entries.length
        ? u.file_entries
        : (u.path ? [{ path: u.path, rel_path: u.rel_path || u.path, name: u.short_name || u.unit_name, role: "impl", line: u.line || 1 }] : []);
      const filesBtns = fEntries.map(fe => {
        const rCol = fe.role === "header" ? "#f59e0b" : (fe.role === "ui" ? "#c084fc" : "#34d399");
        const cleanN = String(fe.path || "").replace(/\\\\/g, "/");
        const vsLink = cleanN && !cleanN.startsWith("<")
          ? `<a class="btn-link" style="margin:0 0 0 2px;padding:2px 6px;font-size:10.5px;" href="${esc("vscode://file/" + cleanN.replace(/^\\/+/, "") + ":" + Number(fe.line || 1))}">VS Code</a>`
          : "";
        return `<span style="display:inline-flex;align-items:center;gap:3px;">
          <button class="btn-link" style="margin:0;padding:3px 8px;font-size:11px;border-color:${rCol};" data-qt-jump="${esc(fe.path)}" data-qt-line="${Number(fe.line || 1)}" data-qt-ctx="${esc(fe.name || u.short_name)}" data-qt-row="${esc(uKey)}">${esc(fe.rel_path || fe.name)} (L${Number(fe.line || 1)})</button>${vsLink}
        </span>`;
      }).join("");

      const hdrGrps = (u.header_std_groups && u.header_std_groups.length)
        ? u.header_std_groups.map(g => `<span class="pill" style="border-color:#f59e0b;color:#fcd34d;">${esc(g)}</span>`).join(" ")
        : `<span style="color:#6ee7b7;font-size:11.5px;">Nenhum tipo Qt exposto no header .h</span>`;
      const implGrps = (u.impl_std_groups && u.impl_std_groups.length)
        ? u.impl_std_groups.map(g => `<span class="pill" style="border-color:#2dd4bf;color:#99f6e4;">${esc(g)}</span>`).join(" ")
        : `<span style="color:var(--muted);font-size:11.5px;">&mdash;</span>`;

      const hdrIncs = (u.header_qt_includes && u.header_qt_includes.length)
        ? `<div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:5px;">` + u.header_qt_includes.map(hi =>
            `<button class="btn-link" style="margin:0;padding:2px 7px;font-size:10.5px;border-color:#f59e0b;" data-qt-jump="${esc(hi.path)}" data-qt-line="${Number(hi.line || 1)}" data-qt-ctx="${esc(hi.include)}" data-qt-row="${esc(uKey)}">#include &lt;${esc(hi.include)}&gt; (L${Number(hi.line || 1)})</button>`
          ).join("") + `</div>`
        : "";

      const consumersHtml = (u.consumer_units && u.consumer_units.length)
        ? `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:4px;">` + u.consumer_units.map(c =>
            `<span class="pill" style="font-size:10.5px;border-color:#f59e0b66;color:#fde68a;">${esc(c)}</span>`
          ).join("") + (Number(u.consumers || 0) > u.consumer_units.length ? `<span class="pill">+${Number(u.consumers) - u.consumer_units.length} mais</span>` : "") + `</div>`
        : `<div style="color:#6ee7b7;font-size:11.5px;margin-top:4px;">Zero consumidores externos detectados &mdash; seguro migrar isoladamente!</div>`;

      const stepsHtml = (u.removal_steps || []).length
        ? `<ol style="margin:6px 0 0 18px;padding:0;font-size:12px;line-height:1.6;">${u.removal_steps.map(st => `<li>${esc(st)}</li>`).join("")}</ol>`
        : "";

      return `<tr class="qt-xray-row"><td colspan="6" style="background:#0b1222;border-left:3px solid #41cd52;padding:12px 14px;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
          <strong style="color:#86efac;font-size:13px;">Raio-X de Remo&ccedil;&atilde;o: ${esc(u.unit_name)}</strong>
          <button class="btn-link primary" data-qt-copy-plan="${uIdx}" style="margin:0;padding:3px 10px;font-size:11px;">Copiar Roteiro (Markdown p/ PR)</button>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;">
          <div>
            <div style="font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;margin-bottom:4px;">Arquivos da Unidade (clique para abrir)</div>
            <div style="display:flex;flex-wrap:wrap;gap:6px;">${filesBtns}</div>
          </div>
          <div>
            <div style="font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;margin-bottom:4px;">API P&uacute;blica (.h) vs. Interno (.cpp)</div>
            <div style="font-size:11.5px;margin-bottom:4px;"><strong>Header (.h):</strong> ${hdrGrps}</div>
            <div style="font-size:11.5px;"><strong>S&oacute; .cpp:</strong> ${implGrps}</div>
            ${hdrIncs}
          </div>
          <div>
            <div style="font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;margin-bottom:4px;">Quem Consome esta Unidade (Fan-In: ${Number(u.consumers || 0)})</div>
            ${consumersHtml}
          </div>
        </div>
        <div style="margin-top:10px;padding-top:8px;border-top:1px solid var(--border);">
          <div style="font-size:11px;font-weight:700;color:#86efac;text-transform:uppercase;">Roteiro Cir&uacute;rgico de Remo&ccedil;&atilde;o</div>
          ${stepsHtml}
        </div>
      </td></tr>`;
    }

    function renderQtUnitsTable() {
      const tf = document.getElementById("qt-f-tier").value;
      const sf = document.getElementById("qt-f-surf").value;
      const mf = document.getElementById("qt-f-mod").value;
      const df = document.getElementById("qt-f-diag").value;
      const q = document.getElementById("qt-f-search").value.trim().toLowerCase();
      const tbody = document.getElementById("qt-units-tbody");
      const visEl = document.getElementById("qt-units-visible");
      const base = lensFilteredUnits();
      const filtered = base.filter(u => {
        if (tf !== "ALL" && String(u.tier) !== tf) return false;
        if (sf !== "ALL" && String(u.qt_surface || "") !== sf) return false;
        if (mf !== "ALL" && !(u.modules || []).includes(mf)) return false;
        if (df === "quick_win" && !u.is_quick_win) return false;
        if (df === "consumers" && Number(u.consumers || 0) <= 0) return false;
        if (df === "loop" && Number(u.event_loop_count || 0) <= 0) return false;
        if (df === "leak" && Number(u.domain_ui_leak_count || 0) <= 0) return false;
        if (df === "traps" && !(Number(u.qrc_refs_count || 0) > 0 || Number(u.qobject_ownership_count || 0) > 0 || Number(u.ui_xml_connections_count || 0) > 0)) return false;
        if (q) {
          const hay = `${u.unit_name} ${u.rel_path} ${(u.files || []).join(" ")} ${(u.modules || []).join(" ")} ${(u.consumer_units || []).join(" ")}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      if (visEl) visEl.textContent = filtered.length;
      if (!filtered.length) {
        tbody.innerHTML = `<tr><td colspan="6" style="color:var(--muted);text-align:center;padding:16px;">Nenhuma unidade Qt corresponde aos filtros.</td></tr>`;
        return;
      }
      const shown = filtered.slice(0, 300);
      tbody.innerHTML = shown.map((u, idx) => {
        const uKey = `${u.unit_name}::${u.rel_path || idx}`;
        const isOpen = expandedUnits.has(uKey);
        const tCol = u.tier === 1 ? "#34d399" : (u.tier === 2 ? "#60a5fa" : "#f59e0b");
        const tBg = u.tier === 1 ? "#064e3b44" : (u.tier === 2 ? "#1e3a8a44" : "#78350f44");
        const fanCol = Number(u.consumers || 0) >= 5 ? "#f87171" : (Number(u.consumers || 0) > 0 ? "#fbbf24" : "var(--muted)");
        const surfMap = {
          impl_only: ["#10b981", "#064e3b44", "S\u00f3 .cpp \u2014 Seguro"],
          header_leaf: ["#38bdf8", "#0c4a6e44", "Header Folha"],
          header_public: ["#f59e0b", "#78350f44", "API P\u00fablica .h"],
          ui_artifact: ["#c084fc", "#581c8744", "Artefato UI"]
        };
        const [sCol, sBg, sTxt] = surfMap[u.qt_surface] || ["#94a3b8", "transparent", u.qt_surface_label || ""];
        const surfPill = sTxt
          ? `<span class="pill" style="font-size:10px;border-color:${sCol};background:${sBg};color:${sCol};font-weight:700;margin-left:6px;">${esc(sTxt)}</span>`
          : "";
        const qwPill = u.is_quick_win
          ? `<span class="pill" style="font-size:10px;border-color:#10b981;background:#10b98122;color:#34d399;font-weight:800;margin-left:4px;">QUICK WIN</span>`
          : "";
        const acopPills = [
          `<span class="pill" style="font-size:10.5px;">MOC=${u.moc_count || 0}</span>`,
          `<span class="pill" style="font-size:10.5px;">UI=${u.ui_count || 0}</span>`,
          u.event_loop_count ? `<span class="pill" style="font-size:10.5px;border-color:#c084fc;color:#d8b4fe;">Loop=${u.event_loop_count}</span>` : "",
          u.domain_ui_leak_count ? `<span class="pill" style="font-size:10.5px;border-color:#ef4444;color:#fca5a5;font-weight:700;">LeakUI=${u.domain_ui_leak_count}</span>` : "",
          u.qrc_refs_count ? `<span class="pill" style="font-size:10.5px;border-color:#f97316;color:#fdba74;font-weight:700;">QRC=${u.qrc_refs_count}</span>` : "",
          u.qobject_ownership_count ? `<span class="pill" style="font-size:10.5px;border-color:#f59e0b;color:#fcd34d;">Own=${u.qobject_ownership_count}</span>` : ""
        ].filter(Boolean).join(" ");
        const cleanNorm = String(u.path || "").replace(/\\\\/g, "/");
        const vscodeHref = cleanNorm && !cleanNorm.startsWith("<")
          ? `vscode://file/${cleanNorm.replace(/^\\/+/, "")}:${Number(u.line || 1)}`
          : "";
        const mainRow = `<tr data-qt-row-key="${esc(uKey)}">
          <td>
            <div style="display:flex;align-items:center;flex-wrap:wrap;gap:2px;">
              <strong style="word-break:break-all;">${esc(u.unit_name)}</strong>${qwPill}${surfPill}
            </div>
            ${(u.files && u.files.length > 1) ? `<div style="font-size:10.5px;color:var(--muted);margin-top:2px;">${esc(u.files.slice(0, 4).join(" \u00b7 "))}</div>` : ""}
          </td>
          <td>
            <span class="pill" style="border-color:${tCol};background:${tBg};color:${tCol};font-size:10.5px;font-weight:700;">${esc(u.tier_label)}</span>
            <div style="font-size:10.5px;color:var(--muted);margin-top:2px;">${esc(u.wave)}</div>
          </td>
          <td style="font-weight:800;color:${fanCol};white-space:nowrap;">${Number(u.consumers || 0)}</td>
          <td>${esc((u.modules || []).join(", "))}</td>
          <td>${acopPills}</td>
          <td style="white-space:nowrap;">
            <button class="btn-link" style="margin:0 4px 0 0;padding:3px 8px;font-size:11px;${isOpen ? "border-color:#41cd52;color:#86efac;" : ""}" data-qt-xray="${esc(uKey)}">${isOpen ? "Fechar Raio-X" : "Raio-X"}</button>
            ${u.path ? `<button class="btn-link primary" style="margin:0;padding:3px 8px;font-size:11px;" data-qt-jump="${esc(u.path)}" data-qt-line="${Number(u.line || 1)}" data-qt-ctx="${esc(u.short_name || u.unit_name)}" data-qt-row="${esc(uKey)}">Ver no C&oacute;digo</button>` : ""}
            ${vscodeHref ? `<a class="btn-link" style="margin:0 0 0 4px;padding:3px 8px;font-size:11px;" href="${esc(vscodeHref)}">VS Code</a>` : ""}
          </td>
        </tr>`;
        return isOpen ? (mainRow + renderXrayHtml(u, idx, uKey)) : mainRow;
      }).join("");
      if (filtered.length > 300) {
        tbody.innerHTML += `<tr><td colspan="6" style="color:var(--muted);text-align:center;">Exibindo as 300 primeiras unidades de ${filtered.length}. Use os filtros acima para refinar.</td></tr>`;
      }
      bindQtJumpButtons(tbody);
      tbody.querySelectorAll("[data-qt-xray]").forEach(btn => {
        btn.addEventListener("click", () => {
          const k = btn.dataset.qtXray;
          if (expandedUnits.has(k)) expandedUnits.delete(k);
          else expandedUnits.add(k);
          renderQtUnitsTable();
        });
      });
      tbody.querySelectorAll("[data-qt-copy-plan]").forEach(btn => {
        btn.addEventListener("click", () => {
          const uObj = shown[Number(btn.dataset.qtCopyPlan)];
          if (!uObj) return;
          const mdTxt = buildUnitPlaybookMarkdown(uObj);
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(mdTxt).then(() => {
              const old = btn.textContent;
              btn.textContent = "Roteiro copiado!";
              setTimeout(() => { btn.textContent = old; }, 1600);
            }).catch(() => {});
          }
        });
      });
    }

    const lensAllBtn = document.getElementById("qt-lens-all");
    const lensCoreBtn = document.getElementById("qt-lens-core");
    function setQtLens(nextLens) {
      qtLens = nextLens;
      if (lensAllBtn) lensAllBtn.classList.toggle("primary", qtLens === "all");
      if (lensCoreBtn) lensCoreBtn.classList.toggle("primary", qtLens === "core_only");
      renderPresetBar();
      renderQtUnitsTable();
    }
    if (lensAllBtn) lensAllBtn.addEventListener("click", () => setQtLens("all"));
    if (lensCoreBtn) lensCoreBtn.addEventListener("click", () => setQtLens("core_only"));

    ["qt-f-tier", "qt-f-surf", "qt-f-mod", "qt-f-diag"].forEach(id => {
      const ctrl = document.getElementById(id);
      if (ctrl) ctrl.addEventListener("change", () => { qtPreset = "custom"; renderPresetBar(); renderQtUnitsTable(); });
    });
    const qtSearch = document.getElementById("qt-f-search");
    if (qtSearch) qtSearch.addEventListener("input", renderQtUnitsTable);
    renderPresetBar();
    renderQtUnitsTable();
  }
  if (qtSection) renderQtPanel(qtSection);

  // --- COMPONENTS & MATRICES TAB (WITH EXPANDABLE AST / ABI / INCLUDES FILE TREE) ---
  const compEl = document.getElementById("panel-components");
  function buildComponentTreeHtml(sec) {
    const cid = String(sec.component_id || "");
    const matching = DATA.issues.filter(it => it.origin_component === cid);
    if (!matching.length) return "";
    const byFolder = {};
    let totalFiles = 0;
    let totalEvs = 0;
    const seenFiles = new Set();
    matching.forEach(it => {
      (it.evidence || []).forEach(ev => {
        if (!ev.path) return;
        const rel = String(ev.rel_path || ev.path).replace(/\\\\/g, "/");
        const parts = rel.split("/");
        const folder = parts.length > 1 ? parts.slice(0, -1).join("/") : "(raiz)";
        if (!byFolder[folder]) byFolder[folder] = {};
        if (!byFolder[folder][rel]) {
          byFolder[folder][rel] = { path: ev.path, rel: rel, hits: [] };
          if (!seenFiles.has(rel)) { seenFiles.add(rel); totalFiles++; }
        }
        byFolder[folder][rel].hits.push({
          rule_id: it.rule_id,
          severity: it.severity,
          title: it.title,
          line: Number(ev.line_start || 1)
        });
        totalEvs++;
      });
    });
    const folders = Object.keys(byFolder).sort();
    if (!folders.length) return "";
    const folderBlocks = folders.slice(0, 60).map(folder => {
      const filesObj = byFolder[folder];
      const fKeys = Object.keys(filesObj).sort();
      const fRows = fKeys.slice(0, 40).map(fk => {
        const rec = filesObj[fk];
        const firstLn = rec.hits[0] ? rec.hits[0].line : 1;
        const hitBtns = rec.hits.slice(0, 6).map(h =>
          `<button class="btn-link" style="margin:0;padding:2px 7px;font-size:10.5px;" data-comp-jump="${esc(rec.path)}" data-comp-ln="${h.line}" data-comp-ctx="${esc(sec.display_name + " · " + h.rule_id)}"><span class="sev sev-${esc(h.severity)}">${esc(h.severity[0])}</span> L${h.line}: ${esc(h.rule_id)}</button>`
        ).join("");
        return `
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;padding:6px 8px;border-top:1px solid var(--border);background:var(--bg);">
            <div style="min-width:200px;">
              <strong style="font-size:12px;color:#93c5fd;">${esc(fk.split("/").pop() || fk)}</strong>
              <span style="font-size:10.5px;color:var(--muted);margin-left:6px;">${rec.hits.length} ocorr.</span>
              <div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:4px;">${hitBtns}</div>
            </div>
            <button class="btn-link primary" style="margin:0;padding:3px 9px;font-size:11px;" data-comp-jump="${esc(rec.path)}" data-comp-ln="${firstLn}" data-comp-ctx="${esc(sec.display_name)}">Ver no C&oacute;digo (L${firstLn})</button>
          </div>`;
      }).join("");
      return `
        <details style="border:1px solid var(--border);border-radius:6px;margin-top:6px;background:var(--elevated);overflow:hidden;">
          <summary style="cursor:pointer;padding:6px 10px;font-size:12px;font-weight:700;color:var(--text);">
            &#128193; ${esc(folder)} <span class="pill" style="margin-left:6px;font-size:10px;">${fKeys.length} arq.</span>
          </summary>
          <div>${fRows}</div>
        </details>`;
    }).join("");
    return `
      <details class="adv-tree-details" style="margin-top:10px;border:1px solid #3b82f666;border-radius:8px;padding:8px 10px;background:var(--bg);">
        <summary style="cursor:pointer;font-weight:700;font-size:12.5px;color:#93c5fd;">
          Explorar por &Aacute;rvore de Arquivos / M&oacute;dulos (${folders.length} pasta(s) &middot; ${totalFiles} arquivo(s) &middot; ${totalEvs} ocorr&ecirc;ncia(s))
        </summary>
        <div style="margin-top:6px;">${folderBlocks}</div>
      </details>`;
  }

  compEl.innerHTML = otherSections.map(s => {
    const tbls = (s.tables || []).map(t => `
      <h4 style="margin:12px 0 4px 0;color:#60a5fa;">${esc(t.title || "Tabela")}</h4>
      <table>
        <thead><tr>${(t.headers||[]).map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead>
        <tbody>${(t.rows||[]).map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody>
      </table>`).join("");
    const recs = (s.recommendations || []).length
      ? `<h4 style="margin:12px 0 4px 0;color:#34d399;">Recomendações</h4><ul style="margin:0;padding-left:18px;">${s.recommendations.map(r => `<li>${esc(r)}</li>`).join("")}</ul>`
      : "";
    const treeHtml = buildComponentTreeHtml(s);
    return `
      <div class="card">
        <h3>${esc(s.display_name)} <span class="pill">${esc(s.component_id)}</span></h3>
        <p style="margin:4px 0 8px 0;color:var(--muted)">${esc(s.summary)}</p>
        ${treeHtml}${tbls}${recs}
      </div>`;
  }).join("") || '<div class="card">Nenhum componente especializado detectado.</div>';

  compEl.querySelectorAll("[data-comp-jump]").forEach(btn => {
    btn.addEventListener("click", () => {
      window.openFileInExplorer(btn.dataset.compJump, Number(btn.dataset.compLn || 1), {
        tabId: "components",
        label: "Componentes & Matrizes",
        contextLabel: btn.dataset.compCtx || ""
      });
    });
  });

  // --- SUGGESTED PATCHES .DIFF TAB (PROGRAMMER-FRIENDLY PER-FILE / PER-HUNK EXPLORER) ---
  function parseUnifiedDiff(diffText) {
    const lines = String(diffText || "").split(/\\r?\\n/);
    const files = [];
    let curFile = null;
    let curHunk = null;
    for (const ln of lines) {
      if (ln.startsWith("--- ")) {
        const rawPath = ln.slice(4).trim().replace(/^a\\//, "").replace(/^<ROOT>\\//, "");
        curFile = { relPath: rawPath, hunks: [] };
        files.push(curFile);
        curHunk = null;
      } else if (ln.startsWith("+++ ")) {
        if (curFile) {
          const bPath = ln.slice(4).trim().replace(/^b\\//, "").replace(/^<ROOT>\\//, "");
          if (bPath && bPath !== "/dev/null") curFile.relPath = bPath;
        }
      } else if (ln.startsWith("@@ ")) {
        const m = ln.match(/^@@ -(\\d+)(?:,(\\d+))? \\+(\\d+)(?:,(\\d+))? @@(.*)$/);
        curHunk = {
          header: ln,
          oldStart: m ? Number(m[1]) : 1,
          newStart: m ? Number(m[3]) : 1,
          removed: [],
          added: [],
          rawLines: []
        };
        if (curFile) curFile.hunks.push(curHunk);
      } else if (curHunk) {
        curHunk.rawLines.push(ln);
        if (ln.startsWith("-") && !ln.startsWith("---")) curHunk.removed.push(ln.slice(1));
        else if (ln.startsWith("+") && !ln.startsWith("+++")) curHunk.added.push(ln.slice(1));
      }
    }
    return files.filter(f => f.hunks.length > 0);
  }

  function resolveFileRecordForPatch(relPath) {
    const norm = String(relPath || "").replace(/\\\\/g, "/").replace(/^\\.\\//, "").toLowerCase();
    return DATA.files.find(f => {
      const fr = String(f.rel_path || "").replace(/\\\\/g, "/").toLowerCase();
      return fr === norm || fr.endsWith("/" + norm) || norm.endsWith("/" + fr);
    }) || null;
  }

  const patchesEl = document.getElementById("panel-patches");
  const P = DATA.patches || {};
  if (patchesEl) {
    if (P.exists && P.diff_content) {
      const parsedPatches = parseUnifiedDiff(P.diff_content);
      const renderPatchesPanel = (filterQ) => {
        const q = String(filterQ || "").trim().toLowerCase();
        const visible = parsedPatches.filter(pf => !q || pf.relPath.toLowerCase().includes(q));
        const cardsHtml = visible.map((pf, pIdx) => {
          const matchedFile = resolveFileRecordForPatch(pf.relPath);
          const firstLn = pf.hunks[0] ? pf.hunks[0].oldStart : 1;
          const jumpBtn = matchedFile
            ? `<button class="btn-link primary" data-patch-jump="${esc(matchedFile.path)}" data-patch-ln="${firstLn}">Ver no C&oacute;digo (L${firstLn})</button>`
            : "";
          const vscodeBtn = matchedFile
            ? `<a class="btn-link" href="${esc(_vscodeAt(matchedFile, firstLn))}">Abrir no VS Code</a>`
            : "";
          const fileBtn = matchedFile
            ? `<a class="btn-link" href="${esc(matchedFile.file_uri)}" target="_blank">Abrir arquivo</a>`
            : "";

          const hunksHtml = pf.hunks.map((hk, hIdx) => {
            const remHtml = hk.removed.length
              ? hk.removed.map(l => `<div style="color:#fca5a5;background:#7f1d1d55;padding:1px 6px;white-space:pre;">- ${esc(l)}</div>`).join("")
              : `<div style="color:var(--muted);padding:2px 6px;">(sem remo&ccedil;&atilde;o)</div>`;
            const addHtml = hk.added.length
              ? hk.added.map(l => `<div style="color:#86efac;background:#064e3b55;padding:1px 6px;white-space:pre;">+ ${esc(l)}</div>`).join("")
              : `<div style="color:var(--muted);padding:2px 6px;">(sem adi&ccedil;&atilde;o)</div>`;
            const hunkJump = matchedFile
              ? `<button class="btn-link" style="padding:2px 8px;font-size:11px;" data-patch-jump="${esc(matchedFile.path)}" data-patch-ln="${hk.oldStart}">Ir para Linha ${hk.oldStart}</button>`
              : "";
            return `
              <div style="border:1px solid var(--border);border-radius:8px;margin-top:8px;overflow:hidden;background:#0b1120;">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 10px;background:var(--elevated);font-size:11.5px;">
                  <span><strong style="color:#c084fc;">Altera&ccedil;&atilde;o #${hIdx + 1} &mdash; Linha ${hk.oldStart}</strong></span>
                  <div style="display:flex;gap:6px;align-items:center;">
                    ${hunkJump}
                    <button class="btn-link" style="padding:2px 8px;font-size:11px;" data-copy-hunk="${pIdx}:${hIdx}">Copiar trecho novo</button>
                  </div>
                </div>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:0;font-family:Consolas,monospace;font-size:11.5px;overflow-x:auto;">
                  <div style="border-right:1px solid var(--border);padding:6px 4px;">
                    <div style="font-family:sans-serif;font-size:10px;font-weight:700;color:#fca5a5;padding:0 6px 4px 6px;">ANTES (Remover na Linha ${hk.oldStart})</div>
                    ${remHtml}
                  </div>
                  <div style="padding:6px 4px;">
                    <div style="font-family:sans-serif;font-size:10px;font-weight:700;color:#86efac;padding:0 6px 4px 6px;">DEPOIS (Substituir por)</div>
                    ${addHtml}
                  </div>
                </div>
              </div>`;
          }).join("");

          return `
            <div class="card">
              <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                <div>
                  <strong style="font-size:14px;color:#93c5fd;word-break:break-all;">${esc(pf.relPath)}</strong>
                  <span class="pill" style="margin-left:8px;">${pf.hunks.length} altera&ccedil;&atilde;o(&otilde;es)</span>
                </div>
                <div style="display:flex;gap:6px;flex-wrap:wrap;">${jumpBtn}${vscodeBtn}${fileBtn}</div>
              </div>
              ${hunksHtml}
            </div>`;
        }).join("") || `<div class="card" style="color:var(--muted);">Nenhum patch corresponde ao filtro.</div>`;

        const coloredDiff = String(P.diff_content).split(/\\r?\\n/).map(ln => {
          if (ln.startsWith("+++") || ln.startsWith("---")) return `<div style="color:#93c5fd;font-weight:700;">${esc(ln)}</div>`;
          if (ln.startsWith("@@")) return `<div style="color:#c084fc;background:#1e1b4b55;padding:1px 4px;">${esc(ln)}</div>`;
          if (ln.startsWith("+")) return `<div style="color:#86efac;background:#064e3b55;">${esc(ln)}</div>`;
          if (ln.startsWith("-")) return `<div style="color:#fca5a5;background:#7f1d1d55;">${esc(ln)}</div>`;
          return `<div style="color:#cbd5e1;">${esc(ln)}</div>`;
        }).join("");

        patchesEl.innerHTML = `
          <div class="card">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
              <div>
                <h3 style="margin:0;">Guia Interativo de Patches Sugeridos (${P.files_count} arquivo(s) &middot; ${P.hunks_count} altera&ccedil;&atilde;o(&otilde;es))</h3>
                <div style="color:var(--muted);font-size:12px;margin-top:4px;">
                  Clique em <strong>Ver no C&oacute;digo</strong> ou <strong>Abrir no VS Code</strong> em qualquer bloco para ir direto &agrave; linha exata. Nenhum arquivo original foi alterado.
                </div>
              </div>
              <input type="search" id="patch-search" value="${esc(filterQ || "")}" placeholder="Filtrar patches por arquivo..." style="min-width:260px;" />
            </div>
          </div>
          ${cardsHtml}
          <div class="card">
            <details>
              <summary style="cursor:pointer;font-weight:700;font-size:12.5px;color:#93c5fd;">Ver arquivo .diff bruto completo (<code>patches/suggested_fixes.diff</code>)</summary>
              <div class="code-viewer" style="padding:12px;line-height:1.45;margin-top:8px;">${coloredDiff}</div>
            </details>
          </div>`;

        const ps = document.getElementById("patch-search");
        if (ps) ps.addEventListener("input", () => renderPatchesPanel(ps.value));
        patchesEl.querySelectorAll("[data-patch-jump]").forEach(btn => {
          btn.addEventListener("click", () => {
            window.openFileInExplorer(btn.dataset.patchJump, Number(btn.dataset.patchLn || 1), { tabId: "patches", label: "Patches .diff" });
          });
        });
        patchesEl.querySelectorAll("[data-copy-hunk]").forEach(btn => {
          btn.addEventListener("click", () => {
            const [pi, hi] = btn.dataset.copyHunk.split(":").map(Number);
            const hk = visible[pi] && visible[pi].hunks[hi];
            if (hk && navigator.clipboard) {
              navigator.clipboard.writeText(hk.added.join("\\n")).then(() => {
                btn.textContent = "Copiado!";
                setTimeout(() => { btn.textContent = "Copiar trecho novo"; }, 1400);
              }).catch(() => {});
            }
          });
        });
      };
      renderPatchesPanel("");
    } else {
      patchesEl.innerHTML = `<div class="card"><h3>Patches .diff Sugeridos</h3><p style="color:var(--muted);">Nenhuma corre&ccedil;&atilde;o mec&acirc;nica autom&aacute;tica aplic&aacute;vel foi gerada para esta auditoria.</p></div>`;
    }
  }

  // --- MARKDOWN REPORTS TAB ---
  const mdSel = document.getElementById("md-select");
  const mdContent = document.getElementById("md-content");
  DATA.markdown_reports.forEach((r, i) => {
    const o = document.createElement("option"); o.value = String(i); o.textContent = r.name; mdSel.appendChild(o);
  });
  function showMd() {
    const r = DATA.markdown_reports[Number(mdSel.value) || 0];
    mdContent.textContent = r ? r.content : "Nenhum relatório Markdown disponível.";
  }
  mdSel.addEventListener("change", showMd);
  showMd();
})();
</script>
</body>
</html>
"""


def render_html_report_for_audit_dir(audit_dir: Path) -> str:
    """Build the complete self-contained HTML string for an existing `audit_*` directory."""
    payload = _collect_html_payload(audit_dir)
    embedded = _safe_json_for_html_script(payload)
    audit_id = payload["meta"]["audit_id"]
    return (
        _HTML_TEMPLATE.replace("__AUDIT_ID__", audit_id)
        .replace("__HTML_LANG__", str(payload["meta"].get("report_language", "pt-BR")))
        .replace("__EMBEDDED_JSON__", embedded)
    )


def export_html_for_audit_dir(
    audit_dir: Path,
    audited_roots: list[Path] | None = None,
) -> Path:
    """Write `<audit_dir>/html/audit_report.html` safely outside audited roots and return its path."""
    adir = audit_dir.resolve(strict=False)
    if not adir.is_dir():
        raise FileNotFoundError(f"Audit directory not found: {adir}")
    html_text = render_html_report_for_audit_dir(adir)
    out_path = adir / "html" / "audit_report.html"
    if audited_roots:
        return atomic_write_text(adir, "html/audit_report.html", html_text, audited_roots)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_text, encoding="utf-8")
    return out_path
