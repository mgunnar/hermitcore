"""Segregated service for scan validation and audit pipeline execution."""

from __future__ import annotations

from hermitcore.service.contracts import WorkspacePreferencesProtocol
from hermitcore.service.preferences_service import WorkspacePreferencesService
from pathlib import Path

from hermitcore.analyzers.effort import format_hours_friendly
from hermitcore.analyzers.risk_readiness import extract_upgrade_verdict_from_result
from hermitcore.config import ConfigError
from hermitcore.core.registry import ComponentRegistry
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.reporting.pdf_capabilities import is_pdf_backend_available
from hermitcore.service._shared import build_config_from_request
from hermitcore.service.contracts import (
    ProgressCallback,
    ScanJobResult,
    ScanProgressEvent,
    ScanRequest,
    ScanValidationResult,
)
from hermitcore.session_log import get_active_session
from hermitcore.util.safe_paths import UnsafePathError, validate_output_outside_roots

class ScanExecutionService:
    """Service validating scan requests and executing read-only audit runs."""

    def __init__(
        self,
        registry: ComponentRegistry | None = None,
        preferences_service: WorkspacePreferencesProtocol | None = None,
    ) -> None:
        self._registry = registry
        self._preferences = preferences_service or WorkspacePreferencesService()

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
            cfg = build_config_from_request(request)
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

    def run_scan(
        self,
        request: ScanRequest,
        on_progress: ProgressCallback | None = None,
    ) -> ScanJobResult:
        def _emit(stage: str, msg: str, pct: float) -> None:
            if on_progress is not None:
                on_progress(ScanProgressEvent(stage=stage, message=msg, percent=pct))

        _emit("validate", "Validando caminhos e fronteira somente leitura...", 0.05)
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
            cfg = build_config_from_request(request)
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

            self._preferences.save_workspace_preferences(str(root), str(out))

            verdict = extract_upgrade_verdict_from_result(result)
            _emit("done", f"Análise concluída: {len(result.findings)} finding(s) | {len(result.roadmap_tasks)} tarefa(s).", 1.0)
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
            _emit("error", f"Falha na auditoria: {exc}", 1.0)
            return ScanJobResult(success=False, exit_code=2, error_message=str(exc))
