"""Concrete, pure-Python implementation of `AuditBackendProtocol` (zero GUI/network/subprocess dependencies)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from hermitcore import __tool_name__, __version__
from hermitcore.config import (
    VALID_MIGRATION_MODES,
    AuditConfig,
    ConfigError,
    RuleOverride,
    load_config,
)
from hermitcore.core.registry import ComponentRegistry, build_default_registry
from hermitcore.history import (
    compare_audits,
    diff_scan_parameters,
    export_preferences_json,
    filter_comparable_runs,
    import_preferences_json,
    list_audit_runs,
    load_preferences,
    preferences_path,
    run_environment_diagnostics,
    save_preferences,
)
from hermitcore.i18n import list_locales, normalize_locale, set_locale, t as _t
from hermitcore.languages.common.standards import LANGUAGE_STANDARD_TIMELINES
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.analyzers.effort import (
    format_hours_breakdown,
    format_hours_friendly,
    format_hours_range,
    parse_range_to_hours,
)
from hermitcore.analyzers.risk_readiness import (
    extract_upgrade_verdict_from_inventory,
    extract_upgrade_verdict_from_result,
)
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.plugins.misra_iso.plugin import VALID_MISRA_PROFILES
from hermitcore.plugins.qt.plugin import QT_STRATEGY_LABELS, VALID_QT_STRATEGIES
from hermitcore.reporting.agent_tasks import (
    AgentTaskPack,
    export_agent_tasks_for_audit_dir,
    load_agent_tasks_for_audit_dir,
)
from hermitcore.reporting.html_report import export_html_for_audit_dir
from hermitcore.reporting.report_model import build_canonical_report_model_from_inventory
from hermitcore.reporting.stack_summary import summarize_detected_stack
from hermitcore.reporting.pdf_report import (
    export_pdfs_for_audit_dir,
    is_pdf_backend_available,
)
from hermitcore.rules import get_builtin_rule, get_rule_references, load_catalog
from hermitcore.rules.explanations import get_rule_explanation
from hermitcore.session_log import (
    get_active_session,
    install_unhandled_exception_hooks,
    list_session_log_files,
    read_recent_session_events,
    start_session as _start_session,
)
from hermitcore.themes import list_theme_entries, normalize_theme_mode
from hermitcore.service.contracts import (
    AffectedFileSummaryDTO,
    AgentTaskItemDTO,
    AgentTaskPackDTO,
    AuditDetailView,
    AuditRunOverview,
    CatalogInfoDTO,
    ComparisonDeltaDTO,
    ComponentSectionDTO,
    EnvironmentInfoDTO,
    EvidenceDTO,
    FindingItemDTO,
    ProgressCallback,
    ProgressTimelinePointDTO,
    ProjectProgressSummaryDTO,
    RoadmapTaskDTO,
    RuleCatalogEntryDTO,
    ScanJobResult,
    ScanProgressEvent,
    ScanRequest,
    ScanValidationResult,
    SourceAnnotationDTO,
    SourceFileViewDTO,
    WorkspacePreferencesDTO,
)
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import (
    UnsafePathError,
    canonical_key,
    is_subpath_or_equal,
    validate_output_outside_roots,
)
from hermitcore.validator import validate_audit_directory


def _read_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


class AuditBackendService:
    """Stateless, thread-safe application facade backing any CLI, Desktop, or Web frontend."""

    def __init__(self, registry: ComponentRegistry | None = None) -> None:
        self._registry = registry or build_default_registry()

    def _build_config_from_request(self, request: ScanRequest) -> AuditConfig:
        cfg_path = Path(request.config_path).resolve(strict=False) if request.config_path.strip() else None
        cfg = load_config(cfg_path)

        if request.include_roots:
            for ir in request.include_roots:
                cleaned = ir.strip()
                if cleaned and cleaned not in cfg.include_roots:
                    cfg.include_roots.append(cleaned)

        for pat in request.excludes:
            p = pat.strip()
            if not p:
                continue
            if any(ch in p for ch in ("*", "?", "/", "\\")):
                if p not in cfg.excluded_globs:
                    cfg.excluded_globs.append(p)
            elif p not in cfg.excluded_dirs:
                cfg.excluded_dirs.append(p)

        cfg.migration.mode = (request.migration_mode or "upgrade").strip().lower()
        cfg.migration.source_language = (request.source_language or "auto").strip().lower()
        cfg.migration.target_language = (request.target_language or "same").strip().lower()
        cfg.migration.source_standard = (request.source_standard or "auto").strip().lower()
        cfg.migration.target_standard = (request.target_standard or "c++23").strip().lower()
        cfg.migration.target_toolchain = (request.target_toolchain or "").strip()

        if request.enabled_languages:
            cfg.enabled_languages = list(request.enabled_languages)
        if request.disabled_languages:
            cfg.disabled_languages = list(request.disabled_languages)
        if request.enabled_plugins:
            cfg.enabled_plugins = list(request.enabled_plugins)
        if request.disabled_plugins:
            cfg.disabled_plugins = list(request.disabled_plugins)

        if request.qt_strategy:
            cfg.plugin_config.setdefault("qt", {})["strategy"] = request.qt_strategy.strip().lower()
        if request.misra_profile:
            cfg.plugin_config.setdefault("misra_iso", {})["profile"] = request.misra_profile.strip().lower()

        cfg.generate_pdf = bool(request.generate_pdf)
        cfg.report_language = normalize_locale(getattr(request, "report_language", "pt-BR"))
        cfg.pdf_mode = request.pdf_mode or "all"
        cfg.pdf_view = request.pdf_view or "full"
        cfg.hash_binaries = bool(request.hash_binaries)
        cfg.inspect_binaries = bool(request.inspect_binaries)
        cfg.anonymize_paths = bool(request.anonymize_paths)

        # Apply persisted & request-level rule overrides and safe custom rules
        merged_ov: dict[str, dict[str, Any]] = {}
        merged_cr: list[dict[str, Any]] = []
        try:
            prefs = load_preferences()
            merged_ov.update(prefs.rule_overrides or {})
            merged_cr.extend(prefs.custom_rules or [])
        except OSError:
            pass
        if request.rule_overrides:
            merged_ov.update(request.rule_overrides)
        if request.custom_rules:
            merged_cr = list(request.custom_rules)

        for rid, ov in merged_ov.items():
            if not isinstance(ov, dict):
                continue
            sev_ov = str(ov.get("severity_override") or "").strip() or None
            cfg.rule_overrides[rid] = RuleOverride(
                enabled=bool(ov.get("enabled", True)),
                justification=str(ov.get("justification") or ""),
                severity_override=sev_ov,
                display_name=str(ov.get("display_name") or ""),
                why_problem=str(ov.get("why_problem") or ""),
                recommendation=str(ov.get("recommendation") or ""),
            )
        if merged_cr:
            cfg.custom_rules = list(merged_cr)

        cfg.validate()
        return cfg

    def get_catalog_info(self) -> CatalogInfoDTO:
        return CatalogInfoDTO(
            tool_name=__tool_name__,
            tool_version=__version__,
            languages=[
                {
                    "id": m.language_id,
                    "component_id": m.component_id,
                    "display_name": m.display_name,
                }
                for m in self._registry.language_modules
            ],
            plugins=[
                {
                    "id": p.component_id,
                    "display_name": p.display_name,
                    "supported_languages": list(p.supported_languages),
                }
                for p in self._registry.technology_plugins
            ],
            build_systems=[
                {"id": b.component_id, "display_name": b.display_name}
                for b in self._registry.build_integrations
            ],
            platforms=[
                {"id": a.component_id, "display_name": a.display_name}
                for a in self._registry.platform_analyzers
            ],
            standards_by_language={
                lang: [spec.canonical for spec in specs]
                for lang, specs in LANGUAGE_STANDARD_TIMELINES.items()
            },
            migration_modes=list(VALID_MIGRATION_MODES),
            qt_strategies=list(VALID_QT_STRATEGIES),
            qt_strategy_labels=dict(QT_STRATEGY_LABELS),
            misra_profiles=list(VALID_MISRA_PROFILES),
            pdf_modes=["all", "dossier", "individual"],
            pdf_views=["full", "executive", "technical"],
            themes=[entry.to_dict() for entry in list_theme_entries()],
            locales=list_locales(),
        )

    def get_environment_info(self) -> EnvironmentInfoDTO:
        return EnvironmentInfoDTO(
            diagnostics=run_environment_diagnostics(),
            pdf_available=is_pdf_backend_available(),
        )

    def validate_scan_request(self, request: ScanRequest) -> ScanValidationResult:
        errors: list[str] = []
        warnings: list[str] = []

        if not request.root_path.strip():
            errors.append("Informe o diretório raiz do projeto a auditar.")
        if not request.output_dir.strip():
            errors.append("Informe o diretório externo de saída dos relatórios.")
        if errors:
            return ScanValidationResult(valid=False, errors=errors, warnings=warnings)

        root = Path(request.root_path).resolve(strict=False)
        out = Path(request.output_dir).resolve(strict=False)
        if not root.exists() or not root.is_dir():
            errors.append(f"Diretório raiz não encontrado ou inválido: {root}")

        try:
            cfg = self._build_config_from_request(request)
        except ConfigError as exc:
            errors.append(f"Configuração inválida: {exc}")
            return ScanValidationResult(valid=False, errors=errors, warnings=warnings)

        extra_roots: list[Path] = []
        for ir in cfg.include_roots:
            irp = Path(ir).resolve(strict=False)
            if not irp.exists() or not irp.is_dir():
                errors.append(f"Diretório --include-root inválido: {irp}")
            else:
                extra_roots.append(irp)

        if not errors:
            try:
                validate_output_outside_roots(out, [root, *extra_roots])
            except UnsafePathError as exc:
                errors.append(f"Violação de segurança somente leitura: {exc}")

        if request.generate_pdf and not is_pdf_backend_available():
            warnings.append(
                "Backend PDF (fpdf2) não encontrado neste ambiente; a geração de PDF será ignorada ou falhará."
            )

        return ScanValidationResult(valid=not errors, errors=errors, warnings=warnings)

    def preview_effective_config_toml(self, request: ScanRequest) -> str:
        cfg = self._build_config_from_request(request)
        return cfg.to_toml_string()

    def run_scan(
        self,
        request: ScanRequest,
        on_progress: ProgressCallback | None = None,
    ) -> ScanJobResult:
        loc = normalize_locale(getattr(request, "report_language", "pt-BR"))

        def _emit(stage: str, msg: str, pct: float) -> None:
            if on_progress is not None:
                on_progress(ScanProgressEvent(stage=stage, message=msg, percent=pct))

        _emit("validate", _t("progress.validate", locale=loc), 0.05)
        sess = get_active_session()
        sess.log_activity(
            "scan.start",
            details={
                "root": "<ROOT>" if request.anonymize_paths else Path(request.root_path).name,
                "source_language": request.source_language,
                "target_language": request.target_language,
                "target_standard": request.target_standard,
                "migration_mode": request.migration_mode,
                "generate_pdf": bool(request.generate_pdf),
                "anonymize_paths": bool(request.anonymize_paths),
            },
        )
        check = self.validate_scan_request(request)
        if not check.valid:
            sess.log_activity(
                "scan.validation_failed",
                message="; ".join(check.errors),
                details={"errors_count": len(check.errors)},
                level="WARNING",
            )
            return ScanJobResult(success=False, exit_code=1, error_message="\n".join(check.errors))

        try:
            cfg = self._build_config_from_request(request)
            if cfg.generate_pdf and not is_pdf_backend_available():
                cfg.generate_pdf = False
            root = Path(request.root_path).resolve(strict=False)
            out = Path(request.output_dir).resolve(strict=False)

            result, run_dir = run_audit_pipeline(
                root=root,
                output_parent=out,
                config=cfg,
                quiet=True,
                registry=self._registry,
                on_progress=_emit,
            )

            by_sev = {s: 0 for s in VALID_SEVERITIES}
            for f in result.findings:
                by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

            total_h_min = round(sum(t.estimated_hours_min for t in result.roadmap_tasks), 1)
            total_h_max = round(sum(t.estimated_hours_max for t in result.roadmap_tasks), 1)

            pdf_dir = run_dir / "pdf"
            pdfs = sorted(str(p) for p in pdf_dir.glob("*.pdf")) if pdf_dir.is_dir() else []
            html_file = run_dir / "html" / "audit_report.html"
            html_str = str(html_file) if html_file.is_file() else ""

            self.save_workspace_preferences(str(root), str(out))

            verdict = extract_upgrade_verdict_from_result(result)
            _emit(
                "done",
                _t("progress.done", locale=loc, findings=len(result.findings), tasks=len(result.roadmap_tasks)),
                1.0,
            )
            sess.log_activity(
                "scan.complete",
                details={
                    "audit_id": result.metadata.audit_id,
                    "exit_code": result.metadata.exit_code,
                    "partial_audit": bool(result.coverage.partial_audit),
                    "duration_s": round(float(result.metadata.duration_seconds or 0.0), 2),
                    "files_analyzed": result.coverage.files_analyzed,
                    "findings_total": len(result.findings),
                    "tasks_count": len(result.roadmap_tasks),
                    "pdf_count": len(pdfs),
                    "verdict": str(verdict.get("status", "")),
                },
            )
            return ScanJobResult(
                success=True,
                audit_id=result.metadata.audit_id,
                run_dir=str(run_dir),
                exit_code=result.metadata.exit_code,
                partial_audit=result.coverage.partial_audit,
                duration_seconds=result.metadata.duration_seconds,
                solutions_count=len(result.solutions),
                projects_count=len(result.projects),
                files_analyzed=result.coverage.files_analyzed,
                findings_total=len(result.findings),
                by_severity=by_sev,
                tasks_count=len(result.roadmap_tasks),
                total_estimated_hours_min=total_h_min,
                total_estimated_hours_max=total_h_max,
                total_hours_friendly=format_hours_friendly(total_h_min, total_h_max),
                html_report_path=html_str,
                pdf_files=pdfs,
                verdict_status=str(verdict.get("status", "")),
                verdict_code=str(verdict.get("status_code", "")),
                verdict_score=int(verdict.get("readiness_score", 0) or 0),
                verdict_blockers=int(verdict.get("blockers_count", 0) or 0),
                verdict_headline=str(verdict.get("headline", "")),
                verdict_effort_to_unblock=str(verdict.get("effort_to_unblock", "")),
            )
        except Exception as exc:
            sess.log_error("scan.error", exc)
            _emit("error", _t("progress.error", locale=loc, error=exc), 1.0)
            return ScanJobResult(success=False, exit_code=2, error_message=str(exc))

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

            rid_str = str(rf.get("rule_id", ""))
            rdef = get_builtin_rule(rid_str)
            if rid_str.upper().startswith("CUSTOM-"):
                det_method = "custom_regex"
            elif rdef is not None and rdef.detection_method:
                det_method = rdef.detection_method
            elif comp in ("core.ast_declarations", "core.code_quality"):
                det_method = "ast"
            elif comp in ("core.build_config", "build.msvc", "build.cmake"):
                det_method = "build_config"
            elif comp == "platform.windows":
                det_method = "binary_pe"
            else:
                det_method = "structural"
            fp_notes = str(rf.get("false_positive_notes") or (rdef.false_positives if rdef else "") or "").strip()

            finding_dtos.append(
                FindingItemDTO(
                    finding_id=str(rf.get("finding_id", "")),
                    rule_id=rid_str,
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
                    detection_method=det_method,
                    false_positive_notes=fp_notes,
                    references=get_rule_references(rid_str),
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

        eng_trans = dict(meta.get("engine_transparency", {}) or {})
        if not eng_trans:
            # Backward-compatible synthesis for audits created before engine_transparency was persisted
            by_m: dict[str, int] = {}
            by_n: dict[str, int] = {}
            for fd in finding_dtos:
                by_m[fd.detection_method or "structural"] = by_m.get(fd.detection_method or "structural", 0) + 1
                by_n[fd.evidence_nature or "observed_fact"] = by_n.get(fd.evidence_nature or "observed_fact", 0) + 1
            eng_trans = {
                "ast_engine": "não registrado (auditoria anterior)",
                "languages_executed": [s.component_id for s in section_dtos if s.dimension == "language" and s.detected],
                "languages_skipped": {},
                "plugins_executed": [s.component_id for s in section_dtos if s.dimension == "technology_plugin" and s.detected],
                "plugins_disabled": [],
                "rules_summary": {
                    "findings_by_method": by_m,
                    "findings_by_nature": by_n,
                },
                "coverage_breakdown": {
                    "total_discovered": int(cov.get("total_files_discovered", 0) or 0),
                    "files_analyzed": int(cov.get("files_analyzed", 0) or 0),
                    "files_discovered_only": int(cov.get("files_discovered_only", 0) or 0),
                    "skipped_too_large": int(cov.get("files_skipped_too_large", 0) or 0),
                    "unsupported": int(cov.get("files_unsupported", 0) or 0),
                    "inaccessible": int(cov.get("files_inaccessible", 0) or 0),
                    "parse_failed": int(cov.get("files_parse_failed", 0) or 0),
                    "excluded_dirs": int(cov.get("excluded_directories_count", 0) or 0),
                    "excluded_files": int(cov.get("excluded_files_count", 0) or 0),
                    "skipped_symlinks": int(cov.get("skipped_symlinks_count", 0) or 0),
                    "includes_resolved": int(cov.get("includes_resolved", 0) or 0),
                    "includes_unresolved": int(cov.get("includes_unresolved", 0) or 0),
                },
                "stage_timings_ms": {},
            }

        try:
            agent_pack_dto: AgentTaskPackDTO | None = self._pack_to_dto(load_agent_tasks_for_audit_dir(adir))
        except Exception:
            agent_pack_dto = None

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
            engine_transparency=eng_trans,
            agent_tasks_pack=agent_pack_dto,
            report_language=normalize_locale(str(meta.get("report_language") or "pt-BR")),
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

    @staticmethod
    def _pack_to_dto(pack: AgentTaskPack) -> AgentTaskPackDTO:
        return AgentTaskPackDTO(
            audit_id=pack.audit_id,
            mode=pack.mode,
            mode_label=pack.mode_label,
            anonymize_paths=pack.anonymize_paths,
            output_dir=pack.output_dir,
            index_path=pack.index_path,
            bundle_path=pack.bundle_path,
            readme_path=pack.readme_path,
            total_tasks=pack.total_tasks,
            parallel_safe_count=pack.parallel_safe_count,
            blocking_count=pack.blocking_count,
            tasks=[
                AgentTaskItemDTO(
                    task_id=t.task_id,
                    filename=t.filename,
                    title=t.title,
                    mode=t.mode,
                    wave=t.wave,
                    blocking=t.blocking,
                    risk_tier=t.risk_tier,
                    parallel_safe=t.parallel_safe,
                    owned_files=list(t.owned_files),
                    conflicts_with=list(t.conflicts_with),
                    depends_on=list(t.depends_on),
                    rule_ids=list(t.rule_ids),
                    occurrences_count=t.occurrences_count,
                    estimated_hours_min=t.estimated_hours_min,
                    estimated_hours_max=t.estimated_hours_max,
                    hours_friendly=t.hours_friendly,
                    has_suggested_patch=t.has_suggested_patch,
                    objective=t.objective,
                    prompt_markdown=t.prompt_markdown,
                )
                for t in pack.tasks
            ],
        )

    def export_agent_tasks(
        self,
        audit_dir: str,
        *,
        mode: str = "roadmap",
        language: str | None = None,
    ) -> AgentTaskPackDTO:
        sess = get_active_session()
        try:
            pack = export_agent_tasks_for_audit_dir(Path(audit_dir), mode=mode, language=language)
        except Exception as exc:
            sess.log_error("export.agent_tasks_error", exc, details={"mode": mode})
            raise
        sess.log_activity(
            "export.agent_tasks",
            details={
                "mode": pack.mode,
                "total_tasks": pack.total_tasks,
                "parallel_safe_count": pack.parallel_safe_count,
                "language": language or "",
            },
        )
        return self._pack_to_dto(pack)

    def load_agent_tasks(self, audit_dir: str) -> AgentTaskPackDTO:
        return self._pack_to_dto(load_agent_tasks_for_audit_dir(Path(audit_dir)))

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

    def list_session_logs(self, limit: int = 10) -> list[dict[str, Any]]:
        return list_session_log_files(limit=limit)

    def get_recent_session_events(
        self,
        *,
        limit: int = 25,
        errors_only: bool = False,
    ) -> list[dict[str, Any]]:
        return read_recent_session_events(limit=limit, errors_only=errors_only)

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
                            false_positive_notes=f.false_positive_notes,
                            detection_method=f.detection_method,
                            evidence_nature=f.evidence_nature,
                            confidence=f.confidence,
                            status=f.status,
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

    def get_workspace_preferences(self) -> WorkspacePreferencesDTO:
        try:
            prefs = load_preferences()
        except OSError:
            return WorkspacePreferencesDTO(preferences_file=str(preferences_path()))
        return WorkspacePreferencesDTO(
            last_root_path=prefs.last_root_path or (prefs.recent_roots[0] if prefs.recent_roots else ""),
            last_output_dir=prefs.last_output_dir or prefs.default_output or (prefs.recent_outputs[0] if prefs.recent_outputs else ""),
            last_history_dir=prefs.last_history_dir or prefs.last_output_dir or prefs.default_output or "",
            last_config_file=prefs.last_config_file or prefs.default_config or "",
            recent_roots=list(prefs.recent_roots),
            recent_outputs=list(prefs.recent_outputs),
            source_language=str(prefs.source_language or "auto"),
            target_language=str(prefs.target_language or "same"),
            source_standard=str(prefs.source_standard or "auto"),
            target_standard=str(prefs.target_standard or "c++23"),
            migration_mode=str(prefs.migration_mode or "upgrade"),
            enabled_languages=list(prefs.enabled_languages),
            enabled_plugins=list(prefs.enabled_plugins),
            theme_mode=normalize_theme_mode(prefs.theme_mode),
            ui_language=normalize_locale(prefs.ui_language),
            code_font_size=int(prefs.code_font_size or 12),
            source_max_mb=float(prefs.source_max_mb or 16.0),
            source_context_lines=int(prefs.source_context_lines or 10),
            generate_pdf=bool(prefs.generate_pdf),
            pdf_mode=str(prefs.pdf_mode or "all"),
            pdf_view=str(prefs.pdf_view or "full"),
            anonymize_paths=bool(prefs.anonymize_paths),
            hash_binaries=bool(prefs.hash_binaries),
            default_qt_strategy=str(prefs.default_qt_strategy or "remove_framework"),
            default_misra_profile=str(prefs.default_misra_profile or "all"),
            kb_auto_update_enabled=bool(prefs.kb_auto_update_enabled),
            rule_overrides=dict(prefs.rule_overrides),
            custom_rules=list(prefs.custom_rules),
            preferences_file=str(preferences_path()),
        )

    def save_workspace_preferences(self, root_path: str, output_dir: str) -> None:
        try:
            prefs = load_preferences()
            if root_path.strip():
                prefs.remember_root(root_path.strip())
            if output_dir.strip():
                prefs.remember_output(output_dir.strip())
            save_preferences(prefs)
        except OSError:
            pass

    def save_app_settings(self, settings: WorkspacePreferencesDTO) -> WorkspacePreferencesDTO:
        try:
            prefs = load_preferences()
            if settings.last_root_path.strip():
                prefs.remember_root(settings.last_root_path.strip())
            else:
                prefs.last_root_path = ""
            if settings.last_output_dir.strip():
                prefs.remember_output(settings.last_output_dir.strip())
            else:
                prefs.last_output_dir = ""
                prefs.default_output = ""
            prefs.last_history_dir = settings.last_history_dir.strip() or prefs.last_output_dir
            prefs.last_config_file = settings.last_config_file.strip()
            prefs.default_config = prefs.last_config_file
            prefs.source_language = settings.source_language or "auto"
            prefs.target_language = settings.target_language or "same"
            prefs.source_standard = settings.source_standard or "auto"
            prefs.target_standard = settings.target_standard or "c++23"
            prefs.migration_mode = settings.migration_mode or "upgrade"
            if settings.enabled_languages:
                prefs.enabled_languages = list(settings.enabled_languages)
            if settings.enabled_plugins:
                prefs.enabled_plugins = list(settings.enabled_plugins)
            prefs.theme_mode = normalize_theme_mode(settings.theme_mode)
            prefs.ui_language = normalize_locale(settings.ui_language)
            set_locale(prefs.ui_language)
            prefs.code_font_size = max(10, min(18, int(settings.code_font_size or 12)))
            prefs.source_max_mb = max(1.0, min(64.0, float(settings.source_max_mb or 16.0)))
            prefs.source_context_lines = max(3, min(40, int(settings.source_context_lines or 10)))
            prefs.generate_pdf = bool(settings.generate_pdf)
            prefs.pdf_mode = settings.pdf_mode if settings.pdf_mode in ("all", "dossier", "individual") else "all"
            prefs.pdf_view = settings.pdf_view if settings.pdf_view in ("full", "executive", "technical") else "full"
            prefs.anonymize_paths = bool(settings.anonymize_paths)
            prefs.hash_binaries = bool(settings.hash_binaries)
            prefs.default_qt_strategy = settings.default_qt_strategy or "remove_framework"
            prefs.default_misra_profile = settings.default_misra_profile or "all"
            prefs.kb_auto_update_enabled = bool(settings.kb_auto_update_enabled)
            if settings.rule_overrides is not None:
                prefs.rule_overrides = dict(settings.rule_overrides)
            if settings.custom_rules is not None:
                prefs.custom_rules = list(settings.custom_rules)
            save_preferences(prefs)
            get_active_session().log_activity(
                "settings.save",
                details={
                    "theme_mode": prefs.theme_mode,
                    "target_standard": prefs.target_standard,
                    "generate_pdf": bool(prefs.generate_pdf),
                    "rule_overrides_count": len(prefs.rule_overrides or {}),
                    "custom_rules_count": len(prefs.custom_rules or []),
                },
            )
        except OSError as exc:
            get_active_session().log_error("settings.save_error", exc)
        return self.get_workspace_preferences()

    def _origin_label(self, rule_id: str, category: str, origin_hint: str) -> str:
        rid = rule_id.upper()
        cat = category.lower()
        if rid.startswith("CUSTOM-"):
            return "Customizada"
        if rid.startswith("MISRA-") or rid.startswith("ISO-CERT-") or "misra" in cat:
            return "MISRA / ISO CERT"
        if rid.startswith("X64-") or "x64" in cat:
            return "Portabilidade x64"
        if rid.startswith("C-") or rid.startswith("C11-") or rid.startswith("C23-") or cat.startswith("c_"):
            return "Linguagem C"
        if rid.startswith("CPP") or cat.startswith("cpp"):
            return "Linguagem C++"
        if rid.startswith("BUILD-") or rid.startswith("PROJ-") or "build" in cat or "inventory" in cat:
            return "Build & Projeto"
        if rid.startswith("INC-") or "include" in cat:
            return "Includes"
        if rid.startswith("PP-") or "preprocessor" in cat:
            return "Pré-processador"
        if rid.startswith("COMP-") or "compiler_compat" in cat:
            return "Compiladores"
        if rid.startswith("QT-") or "qt" in cat:
            return "Plugin Qt"
        if rid.startswith("BOOST-") or "boost" in cat:
            return "Plugin Boost"
        if rid.startswith("CODEJOCK-") or "codejock" in cat:
            return "Plugin Codejock"
        if rid.startswith("AST-") or "ast_declarations" in cat:
            return "AST & Declarações"
        if rid.startswith("ABI-") or "abi_dependencies" in cat:
            return "Dependências & ABI"
        if rid.startswith("QUAL-") or "code_quality" in cat:
            return "Qualidade de Código"
        if rid.startswith("SEC-") or "security_cwe" in cat:
            return "Segurança (CWE)"
        if rid.startswith("ADA-") or "ada" in cat:
            return "Linguagem Ada"
        return origin_hint or "Core"

    def list_rule_definitions(self) -> list[RuleCatalogEntryDTO]:
        """Collect all built-in (unified JSON catalog) + custom user rules with safe override state and explanations."""
        from hermitcore.rules import list_all_builtin_rules

        prefs = load_preferences()
        overrides = prefs.rule_overrides or {}

        entries: list[RuleCatalogEntryDTO] = []
        for rdef in sorted(list_all_builtin_rules(), key=lambda r: r.rule_id):
            rid = rdef.rule_id
            ov = overrides.get(rid, {}) if isinstance(overrides.get(rid), dict) else {}
            enabled = bool(ov.get("enabled", True))
            sev_ov = str(ov.get("severity_override") or "").strip()
            eff_sev = sev_ov if sev_ov in VALID_SEVERITIES else rdef.default_severity
            disp_name = str(ov.get("display_name") or "").strip() or rdef.title
            just = str(ov.get("justification") or "").strip()
            expl = get_rule_explanation(
                rid,
                fallback_impact=rdef.description,
                fallback_recommendation=rdef.investigation_guidance,
            )
            why_ov = str(ov.get("why_problem") or "").strip()
            rec_ov = str(ov.get("recommendation") or "").strip()
            eff_why = why_ov or expl.why_problem
            eff_rec = rec_ov or rdef.investigation_guidance
            is_mod = (
                (not enabled)
                or (eff_sev != rdef.default_severity)
                or (disp_name != rdef.title)
                or bool(just)
                or (bool(why_ov) and why_ov != expl.why_problem)
                or (bool(rec_ov) and rec_ov != rdef.investigation_guidance)
            )
            entries.append(
                RuleCatalogEntryDTO(
                    rule_id=rid,
                    display_name=disp_name,
                    default_title=rdef.title,
                    category=rdef.category,
                    origin=rdef.origin_label or self._origin_label(rid, rdef.category, "Core"),
                    default_severity=rdef.default_severity,
                    effective_severity=eff_sev,
                    enabled=enabled,
                    justification=just,
                    standard_ref=expl.standard_ref,
                    why_problem=eff_why,
                    recommendation=eff_rec,
                    pattern=rdef.pattern or "",
                    applicable_extensions=list(rdef.applicable_extensions),
                    is_custom=False,
                    is_modified=is_mod,
                )
            )

        for cr in prefs.custom_rules or []:
            if not isinstance(cr, dict):
                continue
            rid = str(cr.get("rule_id") or "").strip()
            if not rid:
                continue
            ov = overrides.get(rid, {}) if isinstance(overrides.get(rid), dict) else {}
            sev_base = str(cr.get("severity") or "Medium")
            sev_ov = str(ov.get("severity_override") or "").strip()
            eff_sev = sev_ov if sev_ov in VALID_SEVERITIES else sev_base
            enabled = bool(ov.get("enabled", cr.get("enabled", True)))
            title = str(ov.get("display_name") or cr.get("title") or rid).strip()
            entries.append(
                RuleCatalogEntryDTO(
                    rule_id=rid,
                    display_name=title,
                    default_title=str(cr.get("title") or rid),
                    category=str(cr.get("category") or "cpp_compatibility"),
                    origin="Customizada",
                    default_severity=sev_base,
                    effective_severity=eff_sev,
                    enabled=enabled,
                    justification=str(ov.get("justification") or ""),
                    standard_ref="Regra Customizada do Usuário",
                    why_problem=str(cr.get("why_problem") or "Regra customizada definida pelo usuário."),
                    recommendation=str(cr.get("recommendation") or ""),
                    pattern=str(cr.get("pattern") or ""),
                    applicable_extensions=list(cr.get("applicable_extensions") or [".c", ".cpp", ".h", ".hpp"]),
                    is_custom=True,
                    is_modified=True,
                )
            )

        return entries

    def save_rule_override(
        self,
        rule_id: str,
        *,
        enabled: bool,
        severity_override: str = "",
        display_name: str = "",
        justification: str = "",
        why_problem: str = "",
        recommendation: str = "",
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        from hermitcore.rules import get_builtin_rule

        rid = (rule_id or "").strip()
        if not rid:
            return (False, "ID da regra inválido.", self.list_rule_definitions())
        sev = (severity_override or "").strip()
        if sev and sev not in VALID_SEVERITIES:
            return (False, f"Severidade inválida: {sev}.", self.list_rule_definitions())
        clean_name = (display_name or "").strip()
        if len(clean_name) > 160:
            return (False, "O nome da regra deve ter no máximo 160 caracteres.", self.list_rule_definitions())
        clean_why = (why_problem or "").strip()[:800]
        clean_rec = (recommendation or "").strip()[:400]

        prefs = load_preferences()
        # Look up default metadata so returning to default cleanly removes redundant override
        current_rules = {r.rule_id: r for r in self.list_rule_definitions()}
        base = current_rules.get(rid)
        builtin_def = get_builtin_rule(rid)
        default_why = ""
        default_rec = ""
        if builtin_def is not None:
            default_expl = get_rule_explanation(
                rid,
                fallback_impact=builtin_def.description,
                fallback_recommendation=builtin_def.investigation_guidance,
            )
            default_why = default_expl.why_problem
            default_rec = builtin_def.investigation_guidance

        eff_why_ov = "" if (not clean_why or clean_why == default_why) else clean_why
        eff_rec_ov = "" if (not clean_rec or clean_rec == default_rec) else clean_rec

        is_default = (
            base is not None
            and not base.is_custom
            and enabled is True
            and (not sev or sev == base.default_severity)
            and (not clean_name or clean_name == base.default_title)
            and not justification.strip()
            and not eff_why_ov
            and not eff_rec_ov
        )
        if is_default:
            prefs.rule_overrides.pop(rid, None)
        else:
            prefs.rule_overrides[rid] = {
                "enabled": bool(enabled),
                "severity_override": "" if (base and sev == base.default_severity) else sev,
                "display_name": "" if (base and clean_name == base.default_title) else clean_name,
                "justification": justification.strip()[:400],
                "why_problem": eff_why_ov,
                "recommendation": eff_rec_ov,
            }
        # Keep custom rule's own enabled flag in sync so orchestrator respects re-enabling/disabling cleanly
        if base is not None and base.is_custom:
            for cr in prefs.custom_rules or []:
                if isinstance(cr, dict) and str(cr.get("rule_id", "")).strip().upper() == rid.upper():
                    cr["enabled"] = bool(enabled)
        save_preferences(prefs)
        get_active_session().log_activity(
            "rules.override",
            details={"rule_id": rid, "enabled": bool(enabled), "severity_override": sev or "default"},
        )
        return (True, f"Regra '{rid}' atualizada.", self.list_rule_definitions())

    def reset_rule_override(self, rule_id: str | None = None) -> list[RuleCatalogEntryDTO]:
        prefs = load_preferences()
        if rule_id is None:
            prefs.rule_overrides.clear()
        else:
            prefs.rule_overrides.pop(rule_id.strip(), None)
        save_preferences(prefs)
        get_active_session().log_activity(
            "rules.reset",
            details={"rule_id": rule_id.strip() if rule_id else "ALL"},
        )
        return self.list_rule_definitions()

    def save_custom_rule(self, rule_data: dict[str, Any]) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        """Safely validate and save a user-defined lexical rule into the unified JSON config."""
        rid = str(rule_data.get("rule_id") or "").strip().upper()
        if not rid:
            return (False, "Informe um ID único para a regra (ex.: CUSTOM-NO-BAN-API).", self.list_rule_definitions())
        if not rid.startswith("CUSTOM-"):
            rid = f"CUSTOM-{rid}"
        if not re.fullmatch(r"[A-Z0-9][A-Z0-9._-]{2,48}", rid):
            return (False, "O ID da regra deve conter apenas letras maiúsculas, números, '-', '_' ou '.'.", self.list_rule_definitions())

        title = str(rule_data.get("title") or "").strip()
        if len(title) < 3:
            return (False, "Informe um nome descritivo com pelo menos 3 caracteres.", self.list_rule_definitions())

        pat = str(rule_data.get("pattern") or "").strip()
        if not pat:
            return (False, "Informe o padrão regex para detecção.", self.list_rule_definitions())
        if len(pat) > 500:
            return (False, "O padrão regex excede o limite seguro de 500 caracteres.", self.list_rule_definitions())
        try:
            re.compile(pat, re.MULTILINE)
        except re.error as exc:
            return (False, f"Regex inválida: {exc}", self.list_rule_definitions())

        sev = str(rule_data.get("severity") or "Medium").strip()
        if sev not in VALID_SEVERITIES:
            return (False, f"Severidade inválida: {sev}.", self.list_rule_definitions())

        exts_raw = rule_data.get("applicable_extensions") or [".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"]
        if isinstance(exts_raw, str):
            exts = [x.strip().lower() for x in exts_raw.split(",") if x.strip()]
        else:
            exts = [str(x).strip().lower() for x in exts_raw if str(x).strip()]
        exts = [x if x.startswith(".") else f".{x}" for x in exts]
        if not exts:
            exts = [".c", ".cpp", ".h", ".hpp"]

        prefs = load_preferences()
        cleaned = {
            "rule_id": rid,
            "title": title[:160],
            "pattern": pat,
            "severity": sev,
            "category": str(rule_data.get("category") or "cpp_compatibility").strip(),
            "detection_method": "regex_raw" if rule_data.get("detection_method") == "regex_raw" else "regex_code",
            "applicable_extensions": exts,
            "why_problem": str(rule_data.get("why_problem") or "").strip()[:800],
            "recommendation": str(rule_data.get("recommendation") or "").strip()[:400],
            "enabled": bool(rule_data.get("enabled", True)),
        }
        prefs.custom_rules = [c for c in (prefs.custom_rules or []) if str(c.get("rule_id", "")).upper() != rid]
        prefs.custom_rules.append(cleaned)
        # Clear stale display_name/severity_override on this custom rule so edited fields take immediate effect
        just_txt = str(rule_data.get("justification") or "").strip()[:400]
        if just_txt:
            prefs.rule_overrides[rid] = {
                "enabled": bool(cleaned["enabled"]),
                "severity_override": "",
                "display_name": "",
                "justification": just_txt,
            }
        else:
            prefs.rule_overrides.pop(rid, None)
        save_preferences(prefs)
        get_active_session().log_activity(
            "rules.custom_save",
            details={"rule_id": rid, "severity": sev, "enabled": bool(cleaned["enabled"])},
        )
        return (True, f"Regra customizada '{rid}' salva.", self.list_rule_definitions())

    def delete_custom_rule(self, rule_id: str) -> list[RuleCatalogEntryDTO]:
        rid = (rule_id or "").strip().upper()
        prefs = load_preferences()
        prefs.custom_rules = [c for c in (prefs.custom_rules or []) if str(c.get("rule_id", "")).upper() != rid]
        prefs.rule_overrides.pop(rid, None)
        save_preferences(prefs)
        get_active_session().log_activity("rules.custom_delete", details={"rule_id": rid})
        return self.list_rule_definitions()

    def export_settings_json(self, target_path: str) -> str:
        sess = get_active_session()
        try:
            prefs = load_preferences()
            saved = export_preferences_json(prefs, Path(target_path))
        except Exception as exc:
            sess.log_error("settings.export_error", exc)
            raise
        sess.log_activity("settings.export", details={"file": saved.name})
        return str(saved)

    def import_settings_json(self, source_path: str) -> WorkspacePreferencesDTO:
        sess = get_active_session()
        try:
            import_preferences_json(Path(source_path))
        except Exception as exc:
            sess.log_error("settings.import_error", exc)
            raise
        sess.log_activity("settings.import", details={"file": Path(source_path).name})
        return self.get_workspace_preferences()
