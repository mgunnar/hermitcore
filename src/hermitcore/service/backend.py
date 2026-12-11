"""Slim backward-compatible Facade delegating to ISP-segregated backend services."""

from __future__ import annotations

from typing import Any

from hermitcore.config import AuditConfig
from hermitcore.core.registry import ComponentRegistry
from hermitcore.service._shared import _read_json_dict, build_config_from_request
from hermitcore.service.catalog_service import RuleCatalogService
from hermitcore.service.contracts import (
    AffectedFileSummaryDTO,
    AuditDetailView,
    AuditRunOverview,
    CatalogInfoDTO,
    ComparisonDeltaDTO,
    EnvironmentInfoDTO,
    FindingItemDTO,
    ProgressCallback,
    ProjectProgressSummaryDTO,
    RuleCatalogEntryDTO,
    ScanJobResult,
    ScanRequest,
    ScanValidationResult,
    SourceFileViewDTO,
    WorkspacePreferencesDTO,
)
from hermitcore.service.preferences_service import WorkspacePreferencesService
from hermitcore.service.query_service import AuditQueryService
from hermitcore.service.scan_service import ScanExecutionService

__all__ = ["AuditBackendService", "_read_json_dict"]


class AuditBackendService:
    """Composite Facade preserving the 30-method contract while delegating to focused services."""

    def __init__(self, registry: ComponentRegistry | None = None) -> None:
        self._registry = registry
        self.preferences = WorkspacePreferencesService()
        self.scanner = ScanExecutionService(registry=registry, preferences_service=self.preferences)
        self.catalog = RuleCatalogService(registry=registry)
        self.queries = AuditQueryService()

    def _build_config_from_request(self, request: ScanRequest) -> AuditConfig:
        return build_config_from_request(request)

    # --- RuleCatalogProtocol ---

    def get_catalog_info(self) -> CatalogInfoDTO:
        return self.catalog.get_catalog_info()

    def list_rule_definitions(self) -> list[RuleCatalogEntryDTO]:
        return self.catalog.list_rule_definitions()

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
        return self.catalog.save_rule_override(
            rule_id,
            enabled=enabled,
            severity_override=severity_override,
            display_name=display_name,
            justification=justification,
            why_problem=why_problem,
            recommendation=recommendation,
        )

    def reset_rule_override(self, rule_id: str | None = None) -> list[RuleCatalogEntryDTO]:
        return self.catalog.reset_rule_override(rule_id)

    def save_custom_rule(
        self, rule_data: dict[str, Any]
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        return self.catalog.save_custom_rule(rule_data)

    def delete_custom_rule(self, rule_id: str) -> list[RuleCatalogEntryDTO]:
        return self.catalog.delete_custom_rule(rule_id)

    # --- WorkspacePreferencesProtocol ---

    def get_environment_info(self) -> EnvironmentInfoDTO:
        return self.preferences.get_environment_info()

    def preview_effective_config_toml(self, request: ScanRequest) -> str:
        return self.preferences.preview_effective_config_toml(request)

    def get_workspace_preferences(self) -> WorkspacePreferencesDTO:
        return self.preferences.get_workspace_preferences()

    def save_workspace_preferences(self, root_path: str, output_dir: str) -> None:
        self.preferences.save_workspace_preferences(root_path, output_dir)

    def save_app_settings(self, settings: WorkspacePreferencesDTO) -> WorkspacePreferencesDTO:
        return self.preferences.save_app_settings(settings)

    def export_settings_json(self, target_path: str) -> str:
        return self.preferences.export_settings_json(target_path)

    def import_settings_json(self, source_path: str) -> WorkspacePreferencesDTO:
        return self.preferences.import_settings_json(source_path)

    # --- ScanExecutionProtocol ---

    def validate_scan_request(self, request: ScanRequest) -> ScanValidationResult:
        return self.scanner.validate_scan_request(request)

    def run_scan(
        self,
        request: ScanRequest,
        on_progress: ProgressCallback | None = None,
    ) -> ScanJobResult:
        return self.scanner.run_scan(request, on_progress=on_progress)

    # --- AuditQueryProtocol ---

    def list_history(self, output_dir: str) -> list[AuditRunOverview]:
        return self.queries.list_history(output_dir)

    def load_audit_detail(self, audit_dir: str) -> AuditDetailView:
        return self.queries.load_audit_detail(audit_dir)

    def filter_findings(
        self,
        detail: AuditDetailView,
        *,
        severity: str = "ALL",
        component: str = "ALL",
        search: str = "",
    ) -> list[FindingItemDTO]:
        return self.queries.filter_findings(
            detail,
            severity=severity,
            component=component,
            search=search,
        )

    def read_markdown_report(self, audit_dir: str, relative_name: str) -> str:
        return self.queries.read_markdown_report(audit_dir, relative_name)

    def export_pdf(
        self,
        audit_dir: str,
        *,
        mode: str = "all",
        view: str = "full",
    ) -> list[str]:
        return self.queries.export_pdf(audit_dir, mode=mode, view=view)

    def export_html(self, audit_dir: str) -> str:
        return self.queries.export_html(audit_dir)

    def compare_runs(self, baseline_dir: str, current_dir: str) -> ComparisonDeltaDTO:
        return self.queries.compare_runs(baseline_dir, current_dir)

    def validate_audit_dir(self, audit_dir: str) -> tuple[bool, list[str]]:
        return self.queries.validate_audit_dir(audit_dir)

    def start_session(self, mode: str = "service", details: dict[str, Any] | None = None) -> str:
        return self.queries.start_session(mode=mode, details=details)

    def log_activity(
        self,
        event: str,
        message: str = "",
        details: dict[str, Any] | None = None,
        level: str = "INFO",
    ) -> None:
        self.queries.log_activity(event, message=message, details=details, level=level)

    def log_error(
        self,
        event: str,
        message: str = "",
        error_type: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        self.queries.log_error(event, message=message, error_type=error_type, details=details)

    def get_session_log_path(self) -> str:
        return self.queries.get_session_log_path()

    def list_affected_files(self, audit_dir: str) -> list[AffectedFileSummaryDTO]:
        return self.queries.list_affected_files(audit_dir)

    def read_source_file_annotated(
        self,
        audit_dir: str,
        file_path: str,
        *,
        max_mb: float = 16.0,
    ) -> SourceFileViewDTO:
        return self.queries.read_source_file_annotated(audit_dir, file_path, max_mb=max_mb)

    def get_project_progress(
        self,
        output_dir: str,
        *,
        project_slug: str = "",
        profile_hash: str = "",
    ) -> ProjectProgressSummaryDTO:
        return self.queries.get_project_progress(
            output_dir,
            project_slug=project_slug,
            profile_hash=profile_hash,
        )
