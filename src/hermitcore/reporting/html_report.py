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
from hermitcore.history import (
    _detect_sandbox_verification,
    derive_project_name,
    diff_scan_parameters,
    filter_comparable_runs,
    format_audit_timestamp,
    list_audit_runs,
)
from hermitcore.knowledge.references import get_reference_catalog_status
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.reporting.report_model import build_canonical_report_model_from_inventory
from hermitcore.rules import get_rule_references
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


_FILE_SEV_WEIGHT: dict[str, int] = {
    "Critical": 100,
    "High": 25,
    "Medium": 6,
    "Low": 2,
    "Informational": 1,
}


def _resolve_rel_display(path_str: str, root_path: Path | None) -> str:
    if not path_str:
        return ""
    if root_path is not None:
        try:
            return Path(path_str).resolve(strict=False).relative_to(root_path).as_posix()
        except ValueError:
            pass
    return path_str.replace("\\", "/")


def _compute_finding_effort(eff: Any) -> tuple[float, float, str]:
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
    return h_min, h_max, eff_label


def _collect_issues_and_files_map(
    raw_findings: list[dict[str, Any]],
    root_path: Path | None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, int], dict[str, int], set[str]]:
    sev_counts = {s: 0 for s in VALID_SEVERITIES}
    comp_counts: dict[str, int] = {}
    all_projects: set[str] = set()
    files_map: dict[str, dict[str, Any]] = {}
    issues_out: list[dict[str, Any]] = []

    for rf in raw_findings:
        sev = str(rf.get("severity", "Informational"))
        comp = str(rf.get("origin_component", "core"))
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        comp_counts[comp] = comp_counts.get(comp, 0) + 1
        projs = [str(p) for p in (rf.get("affected_projects", []) or [])]
        all_projects.update(projs)

        h_min, h_max, eff_label = _compute_finding_effort(rf.get("effort_estimate"))
        rid_str = str(rf.get("rule_id", ""))
        evidences_out: list[dict[str, Any]] = []

        for ev in rf.get("evidence", []) or []:
            if not isinstance(ev, dict):
                continue
            epath = str(ev.get("path", ""))
            ln = ev.get("line_start")
            ln_int = int(ln) if isinstance(ln, int) and ln > 0 else None
            rel_p = _resolve_rel_display(epath, root_path)
            evidences_out.append(
                {
                    "path": epath,
                    "rel_path": rel_p,
                    "line_start": ln_int,
                    "snippet": str(ev.get("snippet", "")),
                    "context": str(ev.get("context", "")),
                    "file_uri": _to_file_uri(epath),
                    "vscode_uri": _to_vscode_uri(epath, ln_int),
                }
            )
            if not epath:
                continue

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
                }
            )

        issues_out.append(
            {
                "finding_id": str(rf.get("finding_id", "")),
                "rule_id": rid_str,
                "title": str(rf.get("title", "")),
                "severity": sev,
                "confidence": str(rf.get("confidence", "Low")),
                "status": str(rf.get("status", "Unknown")),
                "category": str(rf.get("category", "")),
                "origin_component": comp,
                "origin_dimension": str(rf.get("origin_dimension", "core")),
                "description": str(rf.get("description", "")),
                "impact": str(rf.get("impact", "")),
                "recommendation": str(rf.get("recommendation", "")),
                "affected_projects": projs,
                "hours_min": round(h_min, 1),
                "hours_max": round(h_max, 1),
                "hours_label": eff_label,
                "references": get_rule_references(rid_str),
                "evidence": evidences_out,
            }
        )

    return issues_out, files_map, sev_counts, comp_counts, all_projects


def _load_inline_source_preview(
    fp: Path,
    anns_sorted: list[dict[str, Any]],
) -> tuple[list[str] | None, list[list[Any]] | None, int, str]:
    if not fp.is_file():
        return None, None, 0, "Arquivo não encontrado no caminho original (pode ter sido movido ou auditado em outra máquina)."
    try:
        if fp.stat().st_size > MAX_INLINE_SOURCE_BYTES:
            note = (
                f"Arquivo excede {MAX_INLINE_SOURCE_BYTES // (1024 * 1024)} MB; "
                "exibindo lista de apontamentos e hiperlinks diretos."
            )
            return None, None, 0, note
        dec = read_text_safely(fp, max_bytes=MAX_INLINE_SOURCE_BYTES)
        all_lines = dec.text.splitlines()
        total_lines_count = len(all_lines)
        if total_lines_count <= MAX_FULL_LINES_EMBED:
            return all_lines, None, total_lines_count, ""
        win_nums: set[int] = set()
        for a in anns_sorted:
            ln = int(a.get("line", 1) or 1)
            for k in range(max(1, ln - 15), min(total_lines_count, ln + 15) + 1):
                win_nums.add(k)
        line_chunks = [[ln, all_lines[ln - 1]] for ln in sorted(win_nums)]
        note = (
            f"Arquivo grande ({total_lines_count} linhas): exibindo trechos focados (±15 linhas) "
            "ao redor de todos os apontamentos."
        )
        return None, line_chunks, total_lines_count, note
    except (OSError, ValueError):
        return None, None, 0, "Não foi possível ler o arquivo no disco local."


def _build_files_payload(files_map: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    def _file_score(rec: dict[str, Any]) -> tuple[int, int, str]:
        score = sum(rec["severities"].get(s, 0) * w for s, w in _FILE_SEV_WEIGHT.items())
        return (-score, -len(rec["annotations"]), rec["rel_path"].lower())

    files_out: list[dict[str, Any]] = []
    for idx, frec in enumerate(sorted(files_map.values(), key=_file_score)):
        anns_sorted = sorted(frec["annotations"], key=lambda a: (a["line"], a["rule_id"]))
        if idx < MAX_INLINE_SOURCE_FILES:
            source_lines, line_chunks, total_lines_count, source_note = _load_inline_source_preview(
                Path(frec["path"]), anns_sorted
            )
        else:
            source_lines, line_chunks, total_lines_count = None, None, 0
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
    return files_out


def _collect_roadmap_tasks(inv: dict[str, Any]) -> tuple[list[dict[str, Any]], float, float]:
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
    return tasks_out, total_h_min, total_h_max


def _format_active_sections(active_sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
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
        for s in active_sections
    ]


def _collect_markdown_reports(audit_dir: Path) -> list[dict[str, str]]:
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
    return md_reports


def _annotate_history_trends(history_out: list[dict[str, Any]]) -> None:
    for idx_h, pt in enumerate(history_out):
        if idx_h == 0:
            pt["delta_vs_previous"] = 0
            pt["trend_status"] = "baseline"
            pt["engine_version_changed"] = False
            pt["previous_tool_version"] = ""
            continue
        prev_pt = history_out[idx_h - 1]
        diff = int(pt["findings_total"]) - int(prev_pt["findings_total"])
        pt["delta_vs_previous"] = diff
        pt["trend_status"] = "improved" if diff < 0 else ("regressed" if diff > 0 else "unchanged")
        prev_ver = str(prev_pt.get("tool_version") or "").strip()
        cur_ver = str(pt.get("tool_version") or "").strip()
        pt["previous_tool_version"] = prev_ver
        pt["engine_version_changed"] = bool(prev_ver and cur_ver and prev_ver != cur_ver)


def _collect_history_series(
    audit_dir: Path,
    meta: dict[str, Any],
    *,
    root_raw: str,
    current_aid: str,
    current_proj_slug: str,
    current_proj_name: str,
    current_profile_hash: str,
    current_profile_label: str,
    current_config_hash: str,
    current_scan_params: dict[str, Any],
    current_date_lbl: str,
    anon: bool,
    issues_count: int,
    sev_counts: dict[str, int],
    total_h_min: float,
    total_h_max: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history_out: list[dict[str, Any]] = []
    other_profile_out: list[dict[str, Any]] = []
    if not audit_dir.parent.is_dir():
        return history_out, other_profile_out

    past_runs_all = list(reversed(list_audit_runs(audit_dir.parent)))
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
                "findings_total": issues_count,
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
        rel_html = (
            f"../../{r.audit_id}/html/audit_report.html"
            if (audit_dir.parent / r.audit_id / "html" / "audit_report.html").is_file()
            else ""
        )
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

    _annotate_history_trends(history_out)
    return history_out, other_profile_out


def _collect_html_payload(audit_dir: Path) -> dict[str, Any]:
    """Assemble technology-agnostic JSON payload from canonical audit JSON + Markdown + read-only source excerpts."""
    meta = _read_json_safe(audit_dir / "metadata" / "audit_metadata.json")
    cov = _read_json_safe(audit_dir / "metadata" / "coverage.json")
    inv = _read_json_safe(audit_dir / "inventory" / "inventory.json")
    fnd = _read_json_safe(audit_dir / "findings" / "findings.json")

    root_raw = str(meta.get("root_path", ""))
    root_path = Path(root_raw).resolve(strict=False) if root_raw else None
    raw_findings: list[dict[str, Any]] = fnd.get("findings", []) or []

    issues_out, files_map, sev_counts, comp_counts, all_projects = _collect_issues_and_files_map(
        raw_findings, root_path
    )
    files_out = _build_files_payload(files_map)
    tasks_out, total_h_min, total_h_max = _collect_roadmap_tasks(inv)
    canonical = build_canonical_report_model_from_inventory(inv, audit_dir=audit_dir)
    sections_out = _format_active_sections(canonical.active_sections)
    md_reports = _collect_markdown_reports(audit_dir)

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
    current_scan_params = (
        dict(meta.get("scan_parameters", {}) or {}) if isinstance(meta.get("scan_parameters"), dict) else {}
    )
    current_date_lbl = format_audit_timestamp(
        str(meta.get("completed_at_local", meta.get("started_at_local", ""))),
        fallback=current_aid,
    )

    history_out, other_profile_out = _collect_history_series(
        audit_dir,
        meta,
        root_raw=root_raw,
        current_aid=current_aid,
        current_proj_slug=current_proj_slug,
        current_proj_name=current_proj_name,
        current_profile_hash=current_profile_hash,
        current_profile_label=current_profile_label,
        current_config_hash=current_config_hash,
        current_scan_params=current_scan_params,
        current_date_lbl=current_date_lbl,
        anon=anon,
        issues_count=len(issues_out),
        sev_counts=sev_counts,
        total_h_min=total_h_min,
        total_h_max=total_h_max,
    )

    patches_out = {
        "exists": canonical.patches.exists,
        "files_count": canonical.patches.files_count,
        "hunks_count": canonical.patches.hunks_count,
        "diff_content": canonical.patches.diff_content,
    }
    return {
        "meta": {
            "audit_id": current_aid,
            "project_name": current_proj_name,
            "project_slug": current_proj_slug,
            "date_label": current_date_lbl,
            "analysis_profile_hash": current_profile_hash,
            "analysis_profile_label": current_profile_label,
            "scan_parameters": current_scan_params,
            "upgrade_verdict": canonical.verdict,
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
        "sections": sections_out,
        "patches": patches_out,
        "markdown_reports": md_reports,
    }


_HTML_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "html_report.html"


def _load_html_template() -> str:
    """Carrega o template HTML estático padrão do relatório."""
    return _HTML_TEMPLATE_PATH.read_text(encoding="utf-8")


_HTML_TEMPLATE: str = _load_html_template()


def render_html_report_for_audit_dir(audit_dir: Path) -> str:
    """Build the complete self-contained HTML string for an existing `audit_*` directory."""
    payload = _collect_html_payload(audit_dir)
    embedded = _safe_json_for_html_script(payload)
    audit_id = payload["meta"]["audit_id"]
    return (
        _HTML_TEMPLATE.replace("__AUDIT_ID__", audit_id)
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
