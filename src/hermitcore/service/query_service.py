"""Segregated service for read-only audit queries, report exports, comparisons, and session logs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import (
    format_hours_breakdown,
    format_hours_friendly,
    parse_range_to_hours,
)
from hermitcore.history import (
    compare_audits,
    diff_scan_parameters,
    filter_comparable_runs,
    list_audit_runs,
    load_preferences,
)
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.reporting.html_report import export_html_for_audit_dir
from hermitcore.reporting.pdf_report import export_pdfs_for_audit_dir
from hermitcore.reporting.report_model import build_canonical_report_model_from_inventory
from hermitcore.rules import get_rule_references
from hermitcore.rules.explanations import get_rule_explanation
from hermitcore.service._shared import _read_json_dict
from hermitcore.service.contracts import (
    AffectedFileSummaryDTO,
    AuditDetailView,
    AuditRunOverview,
    ComparisonDeltaDTO,
    ComponentSectionDTO,
    EvidenceDTO,
    FindingItemDTO,
    ProgressTimelinePointDTO,
    ProjectProgressSummaryDTO,
    RoadmapTaskDTO,
    SourceAnnotationDTO,
    SourceFileViewDTO,
)
from hermitcore.session_log import (
    get_active_session,
    install_unhandled_exception_hooks,
    start_session as _start_session,
)
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import UnsafePathError, canonical_key, is_subpath_or_equal
from hermitcore.validator import validate_audit_directory

class AuditQueryService:
    """Service querying audit history, findings, annotated source code, and session logs."""

    def list_history(self, output_dir: str) -> list[AuditRunOverview]:
        parent = Path(output_dir).resolve(strict=False)
        runs = list_audit_runs(parent)
        out: list[AuditRunOverview] = []
        for r in runs:
            meta = _read_json_dict(Path(r.path) / "metadata" / "audit_metadata.json")
            mig = meta.get("migration_profile")
            mig_lbl = ""
            if isinstance(mig, dict) and mig:
                src_l = mig.get("source_language", "auto")
                tgt_l = mig.get("target_language", "same")
                src_s = mig.get("source_standard", "auto")
                tgt_s = mig.get("target_standard", "auto")
                if tgt_l not in ("", "same", "auto") and tgt_l != src_l:
                    mig_lbl = f"{src_l} ({src_s}) -> {tgt_l} ({tgt_s})"
                else:
                    mig_lbl = f"{src_l}: {src_s} -> {tgt_s}"
            out.append(
                AuditRunOverview(
                    audit_id=r.audit_id,
                    path=r.path,
                    root_path=r.root_path,
                    project_name=r.project_name,
                    project_slug=r.project_slug,
                    started_at_local=r.started_at_local,
                    completed_at_local=r.completed_at_local,
                    date_label=r.date_label,
                    duration_seconds=r.duration_seconds,
                    solutions=r.solutions,
                    projects=r.projects,
                    findings_total=r.findings_total,
                    by_severity=dict(r.by_severity),
                    hours_friendly=r.hours_friendly,
                    partial=r.partial,
                    has_pdf=r.has_pdf,
                    tool_version=r.tool_version,
                    sandbox_verified=r.sandbox_verified,
                    sandbox_label=r.sandbox_label,
                    migration_label=mig_lbl or r.migration_label,
                    analysis_profile_hash=r.analysis_profile_hash,
                    analysis_profile_label=r.analysis_profile_label,
                )
            )
        return out

    def load_audit_detail(self, audit_dir: str) -> AuditDetailView:
        adir = Path(audit_dir).resolve(strict=False)
        if not adir.is_dir():
            raise FileNotFoundError(f"Diretório de auditoria não encontrado: {adir}")

        meta = _read_json_dict(adir / "metadata" / "audit_metadata.json")
        cov = _read_json_dict(adir / "metadata" / "coverage.json")
        inv = _read_json_dict(adir / "inventory" / "inventory.json")
        fnd_payload = _read_json_dict(adir / "findings" / "findings.json")

        raw_findings: list[dict[str, Any]] = fnd_payload.get("findings", []) or []
        by_sev = {s: 0 for s in VALID_SEVERITIES}
        by_comp: dict[str, int] = {}
        finding_dtos: list[FindingItemDTO] = []

        for rf in raw_findings:
            sev = str(rf.get("severity", "Informational"))
            comp = str(rf.get("origin_component", "core"))
            by_sev[sev] = by_sev.get(sev, 0) + 1
            by_comp[comp] = by_comp.get(comp, 0) + 1
            evs = [
                EvidenceDTO(
                    path=str(e.get("path", "")),
                    line_start=e.get("line_start"),
                    line_end=e.get("line_end"),
                    snippet=str(e.get("snippet", "")),
                    context=str(e.get("context", "")),
                )
                for e in (rf.get("evidence", []) or [])
                if isinstance(e, dict)
            ]
            eff_raw = rf.get("effort_estimate")
            h_min = 0.0
            h_max = 0.0
            eff_summary = ""
            if isinstance(eff_raw, dict):
                h_min = float(eff_raw.get("estimated_hours_min", 0.0) or 0.0)
                h_max = float(eff_raw.get("estimated_hours_max", 0.0) or 0.0)
                if h_max <= 0:
                    for key in ("investigation_range", "implementation_range", "validation_range"):
                        lo, hi = parse_range_to_hours(str(eff_raw.get(key, "")))
                        h_min += lo
                        h_max += hi
                eff_summary = (
                    f"{format_hours_friendly(h_min, h_max)}  "
                    f"({format_hours_breakdown(h_min, h_max)})"
                    if h_max > 0
                    else "A definir"
                )

            finding_dtos.append(
                FindingItemDTO(
                    finding_id=str(rf.get("finding_id", "")),
                    rule_id=str(rf.get("rule_id", "")),
                    title=str(rf.get("title", "")),
                    severity=sev,
                    confidence=str(rf.get("confidence", "Low")),
                    status=str(rf.get("status", "Unknown")),
                    category=str(rf.get("category", "")),
                    origin_component=comp,
                    origin_dimension=str(rf.get("origin_dimension", "core")),
                    evidence_nature=str(rf.get("evidence_nature", "observed_fact")),
                    description=str(rf.get("description", "")),
                    impact=str(rf.get("impact", "")),
                    recommendation=str(rf.get("recommendation", "")),
                    affected_projects=[str(p) for p in (rf.get("affected_projects", []) or [])],
                    evidence=evs,
                    limitations=str(rf.get("limitations", "")),
                    estimated_hours_min=round(h_min, 1),
                    estimated_hours_max=round(h_max, 1),
                    hours_friendly=format_hours_friendly(h_min, h_max, include_days=False),
                    effort_summary=eff_summary,
                    references=get_rule_references(str(rf.get("rule_id", ""))),
                )
            )

        section_dtos: list[ComponentSectionDTO] = []
        for cs in inv.get("component_sections", []) or []:
            if not isinstance(cs, dict):
                continue
            section_dtos.append(
                ComponentSectionDTO(
                    component_id=str(cs.get("component_id", "")),
                    dimension=str(cs.get("dimension", "")),
                    display_name=str(cs.get("display_name", "")),
                    summary=str(cs.get("summary", "")),
                    detected=bool(cs.get("detected", False)),
                    metrics=dict(cs.get("metrics", {}) or {}),
                    tables=list(cs.get("tables", []) or []),
                    observed_facts=[str(x) for x in (cs.get("observed_facts", []) or [])],
                    inferences=[str(x) for x in (cs.get("inferences", []) or [])],
                    recommendations=[str(x) for x in (cs.get("recommendations", []) or [])],
                    limitations=[str(x) for x in (cs.get("limitations", []) or [])],
                )
            )

        task_dtos: list[RoadmapTaskDTO] = []
        total_task_h_min = 0.0
        total_task_h_max = 0.0
        for rt in inv.get("roadmap_tasks", []) or []:
            if not isinstance(rt, dict):
                continue
            th_min = float(rt.get("estimated_hours_min", 0.0) or 0.0)
            th_max = float(rt.get("estimated_hours_max", 0.0) or 0.0)
            if th_max <= 0:
                th_min, th_max = parse_range_to_hours(str(rt.get("effort_estimate", "")))
            total_task_h_min += th_min
            total_task_h_max += th_max
            task_dtos.append(
                RoadmapTaskDTO(
                    task_id=str(rt.get("task_id", "")),
                    phase=int(rt.get("phase", 0) or 0),
                    phase_name=str(rt.get("phase_name", "")),
                    title=str(rt.get("title", "")),
                    objective=str(rt.get("objective", "")),
                    track=str(rt.get("track", "")),
                    effort_estimate=str(rt.get("effort_estimate", "TBD")),
                    estimated_hours_min=round(th_min, 1),
                    estimated_hours_max=round(th_max, 1),
                    hours_friendly=format_hours_friendly(th_min, th_max),
                    hours_breakdown=str(rt.get("hours_breakdown", "")) or (format_hours_breakdown(th_min, th_max) if th_max > 0 else ""),
                    affected_projects=[str(p) for p in (rt.get("affected_projects", []) or [])],
                    proposed_actions=[str(a) for a in (rt.get("proposed_actions", []) or [])],
                    prerequisites=[str(pr) for pr in (rt.get("prerequisites", []) or [])],
                    deferrable=bool(rt.get("deferrable", False)),
                    origin_evidence=[str(oe) for oe in (rt.get("origin_evidence", []) or [])],
                )
            )

        affected_files = self._build_affected_files(
            root_path=str(meta.get("root_path", "")),
            findings=finding_dtos,
        )

        md_files = sorted(p.name for p in adir.glob("*.md"))
        instr_dir = adir / "instructions"
        if instr_dir.is_dir():
            md_files.extend(sorted(f"instructions/{p.name}" for p in instr_dir.glob("*.md")))

        pdf_dir = adir / "pdf"
        pdf_files = sorted(str(p) for p in pdf_dir.glob("*.pdf")) if pdf_dir.is_dir() else []
        html_file = adir / "html" / "audit_report.html"
        html_str = str(html_file) if html_file.is_file() else ""

        mmd_path = adir / "graph" / "dependency_graph.mmd"
        mermaid = mmd_path.read_text(encoding="utf-8", errors="replace") if mmd_path.is_file() else ""
        canonical = build_canonical_report_model_from_inventory(inv, audit_dir=adir)

        detail = AuditDetailView(
            audit_id=str(meta.get("audit_id", adir.name)),
            audit_dir=str(adir),
            root_path=str(meta.get("root_path", "")),
            completed_at_local=str(meta.get("completed_at_local", meta.get("started_at_local", ""))),
            duration_seconds=float(meta.get("duration_seconds", 0.0) or 0.0),
            partial_audit=bool(cov.get("partial_audit", False)),
            migration_profile=dict(meta.get("migration_profile", {}) or {}),
            detected_stack=canonical.detected_stack,
            upgrade_verdict=canonical.verdict,
            solutions_count=len(inv.get("solutions", []) or []),
            projects_count=len(inv.get("projects", []) or []),
            files_discovered=int(cov.get("total_files_discovered", 0) or 0),
            files_analyzed=int(cov.get("files_analyzed", 0) or 0),
            edges_count=len(inv.get("dependencies", []) or []),
            findings_total=len(finding_dtos),
            by_severity=by_sev,
            by_component=by_comp,
            component_sections=section_dtos,
            findings=finding_dtos,
            roadmap_tasks=task_dtos,
            total_estimated_hours_min=round(total_task_h_min, 1),
            total_estimated_hours_max=round(total_task_h_max, 1),
            total_hours_friendly=format_hours_friendly(total_task_h_min, total_task_h_max),
            affected_files=affected_files,
            markdown_reports=md_files,
            html_report_path=html_str,
            pdf_files=pdf_files,
            mermaid_graph=mermaid,
            suggested_patch_path=canonical.patches.diff_path,
            suggested_patch_files_count=canonical.patches.files_count,
            suggested_patch_hunks_count=canonical.patches.hunks_count,
            suggested_patch_content=canonical.patches.diff_content,
            reference_snapshot=dict(meta.get("reference_snapshot", {}) or {}),
        )
        get_active_session().log_activity(
            "audit.load",
            details={
                "audit_id": detail.audit_id,
                "findings_total": detail.findings_total,
                "files_analyzed": detail.files_analyzed,
                "partial_audit": detail.partial_audit,
            },
        )
        return detail

    def filter_findings(
        self,
        detail: AuditDetailView,
        *,
        severity: str = "ALL",
        component: str = "ALL",
        search: str = "",
    ) -> list[FindingItemDTO]:
        sev_f = severity.strip()
        comp_f = component.strip()
        q = search.strip().lower()
        out: list[FindingItemDTO] = []
        for f in detail.findings:
            if sev_f and sev_f != "ALL" and f.severity != sev_f:
                continue
            if comp_f and comp_f != "ALL" and f.origin_component != comp_f:
                continue
            if q:
                hay = f"{f.rule_id} {f.title} {f.description} {f.origin_component} {' '.join(f.affected_projects)}".lower()
                if q not in hay:
                    continue
            out.append(f)
        return out

    def read_markdown_report(self, audit_dir: str, relative_name: str) -> str:
        base = Path(audit_dir).resolve(strict=False)
        target = (base / relative_name).resolve(strict=False)
        # Strict containment: prevent path traversal outside `audit_dir`
        try:
            target.relative_to(base)
        except ValueError as exc:
            raise UnsafePathError(f"Requested report escapes audit directory: {relative_name}") from exc
        if not target.is_file():
            raise FileNotFoundError(f"Report not found: {relative_name}")
        return target.read_text(encoding="utf-8", errors="replace")

    def export_pdf(
        self,
        audit_dir: str,
        *,
        mode: str = "all",
        view: str = "full",
    ) -> list[str]:
        sess = get_active_session()
        try:
            paths = export_pdfs_for_audit_dir(Path(audit_dir), mode=mode, view=view)
        except Exception as exc:
            sess.log_error("export.pdf_error", exc, details={"mode": mode, "view": view})
            raise
        sess.log_activity("export.pdf", details={"mode": mode, "view": view, "files_count": len(paths)})
        return [str(p) for p in paths]

    def export_html(self, audit_dir: str) -> str:
        sess = get_active_session()
        try:
            out_path = export_html_for_audit_dir(Path(audit_dir))
        except Exception as exc:
            sess.log_error("export.html_error", exc)
            raise
        sess.log_activity("export.html", details={"file": out_path.name})
        return str(out_path)

    def compare_runs(self, baseline_dir: str, current_dir: str) -> ComparisonDeltaDTO:
        sess = get_active_session()
        try:
            comp = compare_audits(Path(baseline_dir), Path(current_dir))
        except Exception as exc:
            sess.log_error("compare.error", exc)
            raise
        sess.log_activity(
            "compare.runs",
            details={
                "baseline_id": comp.baseline_id,
                "current_id": comp.current_id,
                "new_count": len(comp.new_findings),
                "resolved_count": len(comp.resolved_findings),
                "comparable": bool(comp.comparable),
            },
        )
        return ComparisonDeltaDTO(
            baseline_id=comp.baseline_id,
            current_id=comp.current_id,
            solutions_delta=comp.solutions_delta,
            projects_delta=comp.projects_delta,
            severity_delta=dict(comp.severity_delta),
            new_findings=[
                {
                    "rule_id": fk.rule_id,
                    "scope": fk.scope,
                    "title": fk.title,
                    "severity": fk.severity,
                }
                for fk in comp.new_findings
            ],
            resolved_findings=[
                {
                    "rule_id": fk.rule_id,
                    "scope": fk.scope,
                    "title": fk.title,
                    "severity": fk.severity,
                }
                for fk in comp.resolved_findings
            ],
            persisting_count=len(comp.persisting_findings),
            same_project=comp.same_project,
            comparable=comp.comparable,
            baseline_profile_hash=comp.baseline_profile_hash,
            current_profile_hash=comp.current_profile_hash,
            parameter_differences=list(comp.parameter_differences),
        )

    def validate_audit_dir(self, audit_dir: str) -> tuple[bool, list[str]]:
        ok, issues = validate_audit_directory(Path(audit_dir))
        get_active_session().log_activity(
            "audit.validate",
            details={"ok": ok, "issues_count": len(issues)},
            level="INFO" if ok else "WARNING",
        )
        return ok, issues

    def start_session(self, mode: str = "service", details: dict[str, Any] | None = None) -> str:
        install_unhandled_exception_hooks()
        sess = _start_session(mode=mode, details=details)
        return str(sess.log_path)

    def log_activity(
        self,
        event: str,
        message: str = "",
        details: dict[str, Any] | None = None,
        level: str = "INFO",
    ) -> None:
        get_active_session().log_activity(event, message=message, details=details, level=level)

    def log_error(
        self,
        event: str,
        message: str = "",
        error_type: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        get_active_session().log_error(event, message=message, error_type=error_type, details=details)

    def get_session_log_path(self) -> str:
        return str(get_active_session().log_path)

    def _build_affected_files(
        self,
        root_path: str,
        findings: list[FindingItemDTO],
    ) -> list[AffectedFileSummaryDTO]:
        root_p = Path(root_path).resolve(strict=False) if root_path else None
        by_path: dict[str, dict[str, Any]] = {}
        for f in findings:
            seen_in_finding: set[str] = set()
            for ev in f.evidence:
                if not ev.path:
                    continue
                rec = by_path.get(ev.path)
                if rec is None:
                    rel = ev.path.replace("\\", "/")
                    if root_p is not None:
                        try:
                            rel = Path(ev.path).resolve(strict=False).relative_to(root_p).as_posix()
                        except ValueError:
                            pass
                    rec = {
                        "path": ev.path,
                        "rel_path": rel,
                        "projects": set(),
                        "issue_count": 0,
                        "by_severity": {s: 0 for s in VALID_SEVERITIES},
                        "h_min": 0.0,
                        "h_max": 0.0,
                    }
                    by_path[ev.path] = rec
                rec["projects"].update(f.affected_projects)
                rec["issue_count"] += 1
                rec["by_severity"][f.severity] = rec["by_severity"].get(f.severity, 0) + 1
                if ev.path not in seen_in_finding:
                    rec["h_min"] += f.estimated_hours_min
                    rec["h_max"] += f.estimated_hours_max
                    seen_in_finding.add(ev.path)

        sev_w = {"Critical": 100, "High": 25, "Medium": 6, "Low": 2, "Informational": 1}

        def _score(r: dict[str, Any]) -> tuple[int, int, str]:
            sc = sum(r["by_severity"].get(s, 0) * w for s, w in sev_w.items())
            return (-sc, -r["issue_count"], r["rel_path"].lower())

        return [
            AffectedFileSummaryDTO(
                path=r["path"],
                rel_path=r["rel_path"],
                projects=sorted(r["projects"]),
                issue_count=r["issue_count"],
                by_severity=r["by_severity"],
                estimated_hours_min=round(r["h_min"], 1),
                estimated_hours_max=round(r["h_max"], 1),
                hours_friendly=format_hours_friendly(r["h_min"], r["h_max"], include_days=False),
            )
            for r in sorted(by_path.values(), key=_score)
        ]

    def list_affected_files(self, audit_dir: str) -> list[AffectedFileSummaryDTO]:
        return self.load_audit_detail(audit_dir).affected_files

    def read_source_file_annotated(
        self,
        audit_dir: str,
        file_path: str,
        *,
        max_mb: float = 16.0,
    ) -> SourceFileViewDTO:
        detail = self.load_audit_detail(audit_dir)
        target = Path(file_path).resolve(strict=False)
        target_ck = canonical_key(target)

        # Security check: only allow reading files referenced by this audit or inside its audited root
        allowed_keys = {canonical_key(af.path) for af in detail.affected_files}
        root_p = Path(detail.root_path).resolve(strict=False) if detail.root_path else None
        in_root = root_p is not None and is_subpath_or_equal(target, root_p)
        if target_ck not in allowed_keys and not in_root:
            raise UnsafePathError(f"Requested source file is outside the audited scope: {file_path}")

        rel_display = file_path.replace("\\", "/")
        if root_p is not None:
            try:
                rel_display = target.relative_to(root_p).as_posix()
            except ValueError:
                pass

        annotations: list[SourceAnnotationDTO] = []
        projs: set[str] = set()
        prefs_ov: dict[str, dict[str, Any]] = {}
        try:
            prefs_ov = load_preferences().rule_overrides or {}
        except OSError:
            prefs_ov = {}

        for f in detail.findings:
            expl = get_rule_explanation(
                f.rule_id,
                fallback_impact=f.impact,
                fallback_recommendation=f.recommendation,
            )
            ov = prefs_ov.get(f.rule_id, {}) if isinstance(prefs_ov.get(f.rule_id), dict) else {}
            eff_why = str(ov.get("why_problem") or "").strip() or expl.why_problem
            eff_rec = str(ov.get("recommendation") or "").strip() or f.recommendation
            refs = list(f.references) if f.references else get_rule_references(f.rule_id)
            if refs and not any(r.get("example") for r in refs):
                enriched = {r["ref_id"]: r for r in get_rule_references(f.rule_id) if isinstance(r, dict) and r.get("ref_id")}
                refs = [
                    {**r, "example": enriched[r["ref_id"]].get("example", "")}
                    if isinstance(r, dict) and r.get("ref_id") in enriched
                    else r
                    for r in refs
                ]
            for ev in f.evidence:
                if ev.path and canonical_key(ev.path) == target_ck:
                    projs.update(f.affected_projects)
                    annotations.append(
                        SourceAnnotationDTO(
                            finding_id=f.finding_id,
                            rule_id=f.rule_id,
                            title=f.title,
                            severity=f.severity,
                            origin_component=f.origin_component,
                            line=int(ev.line_start) if ev.line_start and ev.line_start > 0 else 1,
                            message=f.description,
                            recommendation=eff_rec,
                            hours_friendly=f.hours_friendly,
                            why_problem=eff_why,
                            standard_ref=expl.standard_ref,
                            before_example=expl.before_example,
                            after_example=expl.after_example,
                            references=refs,
                        )
                    )
        annotations.sort(key=lambda a: (a.line, a.rule_id))

        effective_mb = max(1.0, float(max_mb or 16.0))
        max_bytes = int(effective_mb * 1024 * 1024)
        if not target.is_file():
            return SourceFileViewDTO(
                path=str(target),
                rel_path=rel_display,
                projects=sorted(projs),
                lines=[],
                total_lines=0,
                annotations=annotations,
                source_available=False,
                note="Arquivo não encontrado no disco local (pode ter sido movido ou auditado em outra máquina).",
            )
        try:
            size = target.stat().st_size
            if size > max_bytes:
                size_mb = round(size / (1024 * 1024), 2)
                return SourceFileViewDTO(
                    path=str(target),
                    rel_path=rel_display,
                    projects=sorted(projs),
                    lines=[],
                    total_lines=0,
                    annotations=annotations,
                    source_available=False,
                    note=(
                        f"Arquivo tem {size_mb} MB (acima do limite configurado de {effective_mb:g} MB). "
                        "Aumente o limite no menu Configurações para inspecionar o código completo; "
                        "todos os apontamentos continuam listados abaixo."
                    ),
                )
            dec = read_text_safely(target, max_bytes=max_bytes)
            lines = dec.text.splitlines()
            note = (
                f"Arquivo grande ({len(lines)} linhas): exibindo trechos focados ao redor dos apontamentos para navegação fluida."
                if len(lines) > 600
                else ""
            )
            return SourceFileViewDTO(
                path=str(target),
                rel_path=rel_display,
                projects=sorted(projs),
                lines=lines,
                total_lines=len(lines),
                annotations=annotations,
                source_available=True,
                note=note,
            )
        except (OSError, ValueError) as exc:
            return SourceFileViewDTO(
                path=str(target),
                rel_path=rel_display,
                projects=sorted(projs),
                lines=[],
                total_lines=0,
                annotations=annotations,
                source_available=False,
                note=f"Não foi possível ler o arquivo no visualizador: {exc}",
            )

    def get_project_progress(
        self,
        output_dir: str,
        *,
        project_slug: str = "",
        profile_hash: str = "",
    ) -> ProjectProgressSummaryDTO:
        parent = Path(output_dir).resolve(strict=False)
        raw_runs_desc = list_audit_runs(parent)
        if not raw_runs_desc:
            return ProjectProgressSummaryDTO(output_dir=output_dir)

        available_projects = sorted({r.project_name or r.project_slug for r in raw_runs_desc if r.project_name or r.project_slug})
        anchor = raw_runs_desc[0]
        if project_slug:
            for cand in raw_runs_desc:
                if (cand.project_slug or cand.project_name).strip().lower() == project_slug.strip().lower():
                    anchor = cand
                    break

        all_asc = list(reversed(raw_runs_desc))
        comp_asc, other_prof_asc = filter_comparable_runs(
            all_asc,
            project_slug=project_slug or anchor.project_slug,
            project_name=anchor.project_name,
            root_path=anchor.root_path,
            profile_hash=profile_hash or anchor.analysis_profile_hash,
            fallback_config_hash=anchor.config_hash,
        )
        excluded_other_proj = max(0, len(all_asc) - len(comp_asc) - len(other_prof_asc))
        if not comp_asc:
            return ProjectProgressSummaryDTO(output_dir=output_dir, available_projects=available_projects)

        timeline: list[ProgressTimelinePointDTO] = []
        prev_path: str | None = None
        last_vs_prev: ComparisonDeltaDTO | None = None

        for r in comp_asc:
            inv = _read_json_dict(Path(r.path) / "inventory" / "inventory.json")
            tasks = inv.get("roadmap_tasks", []) or []
            h_min = 0.0
            h_max = 0.0
            for t in tasks:
                if not isinstance(t, dict):
                    continue
                lo = float(t.get("estimated_hours_min", 0.0) or 0.0)
                hi = float(t.get("estimated_hours_max", 0.0) or 0.0)
                if hi <= 0:
                    lo, hi = parse_range_to_hours(str(t.get("effort_estimate", "")))
                h_min += lo
                h_max += hi
            h_mid = round((h_min + h_max) / 2.0, 1)

            res_prev = 0
            new_prev = 0
            delta_prev_total = 0
            trend_st = "baseline"
            if prev_path is not None:
                delta_prev = self.compare_runs(prev_path, r.path)
                res_prev = len(delta_prev.resolved_findings)
                new_prev = len(delta_prev.new_findings)
                last_vs_prev = delta_prev
                delta_prev_total = r.findings_total - timeline[-1].findings_total
                if delta_prev_total < 0:
                    trend_st = "improved"
                elif delta_prev_total > 0:
                    trend_st = "regressed"
                else:
                    trend_st = "unchanged"

            ts_lbl = r.date_label or (r.completed_at_local or r.started_at_local or r.audit_id).replace("T", " ")[:16]
            prev_ver = timeline[-1].tool_version if timeline else ""
            ver_changed = bool(prev_ver and r.tool_version and prev_ver != r.tool_version)
            timeline.append(
                ProgressTimelinePointDTO(
                    audit_id=r.audit_id,
                    path=r.path,
                    timestamp_label=ts_lbl,
                    project_name=r.project_name,
                    project_slug=r.project_slug,
                    root_path=r.root_path,
                    analysis_profile_hash=r.analysis_profile_hash,
                    analysis_profile_label=r.analysis_profile_label,
                    findings_total=r.findings_total,
                    critical=r.by_severity.get("Critical", 0),
                    high=r.by_severity.get("High", 0),
                    medium=r.by_severity.get("Medium", 0),
                    low=r.by_severity.get("Low", 0),
                    informational=r.by_severity.get("Informational", 0),
                    estimated_hours_min=round(h_min, 1),
                    estimated_hours_max=round(h_max, 1),
                    hours_mid=h_mid,
                    hours_friendly=format_hours_friendly(h_min, h_max),
                    resolved_vs_previous=res_prev,
                    new_vs_previous=new_prev,
                    delta_vs_previous=delta_prev_total,
                    trend_status=trend_st,
                    tool_version=r.tool_version,
                    previous_tool_version=prev_ver,
                    engine_version_changed=ver_changed,
                    sandbox_verified=r.sandbox_verified,
                    sandbox_label=r.sandbox_label,
                )
            )
            prev_path = r.path

        first = timeline[0]
        latest = timeline[-1]
        latest_vs_base: ComparisonDeltaDTO | None = (
            self.compare_runs(first.path, latest.path) if len(timeline) >= 2 else None
        )
        resolved_since_base = len(latest_vs_base.resolved_findings) if latest_vs_base else 0
        new_since_base = len(latest_vs_base.new_findings) if latest_vs_base else 0

        if first.findings_total > 0:
            net_reduced = max(0, first.findings_total - latest.findings_total)
            pct = round(min(100.0, (net_reduced / first.findings_total) * 100.0), 1)
        else:
            pct = 100.0 if latest.findings_total == 0 else 0.0

        hours_saved = max(0.0, round(first.hours_mid - latest.hours_mid, 1))
        latest_run = comp_asc[-1]
        other_prof_payload = [
            {
                "audit_id": o.audit_id,
                "path": o.path,
                "date_label": o.date_label or o.audit_id,
                "findings_total": o.findings_total,
                "analysis_profile_label": o.analysis_profile_label or o.migration_label or "Outro perfil",
                "differences": diff_scan_parameters(o.scan_parameters, latest_run.scan_parameters),
            }
            for o in reversed(other_prof_asc)
        ]
        return ProjectProgressSummaryDTO(
            output_dir=output_dir,
            runs_count=len(timeline),
            project_name=latest_run.project_name,
            project_slug=latest_run.project_slug,
            latest_root_path=latest_run.root_path,
            analysis_profile_hash=latest_run.analysis_profile_hash,
            analysis_profile_label=latest_run.analysis_profile_label,
            excluded_other_profile_count=len(other_prof_asc),
            excluded_other_project_count=excluded_other_proj,
            available_projects=available_projects,
            baseline_id=first.audit_id,
            latest_id=latest.audit_id,
            baseline_findings=first.findings_total,
            latest_findings=latest.findings_total,
            findings_resolved_since_baseline=resolved_since_base,
            findings_new_since_baseline=new_since_base,
            completion_percent=pct,
            hours_baseline_mid=first.hours_mid,
            hours_remaining_mid=latest.hours_mid,
            hours_saved_mid=hours_saved,
            hours_remaining_friendly=latest.hours_friendly,
            hours_saved_friendly=f"~{int(round(hours_saved))}h economizadas" if hours_saved > 0 else "0h",
            timeline=timeline,
            other_profile_runs=other_prof_payload,
            latest_vs_previous=last_vs_prev,
            latest_vs_baseline=latest_vs_base,
        )
