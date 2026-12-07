"""Pure-Python frontend ViewModel/Controller decoupled from Flet widgets.

Talks EXCLUSIVELY to `AuditBackendProtocol` so the entire UI logic is testable without
launching a GUI window and trivially portable to any other desktop framework.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from hermitcore.service import (
    AuditBackendProtocol,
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
    SourceAnnotationDTO,
    SourceFileViewDTO,
    WorkspacePreferencesDTO,
    normalize_locale,
    normalize_theme_mode,
    set_locale,
)


@dataclass
class AuditAppState:
    """Shared client-side state consumed by views (Flet or any future desktop frontend)."""

    backend: AuditBackendProtocol
    catalog: CatalogInfoDTO = field(init=False)
    environment: EnvironmentInfoDTO = field(init=False)

    # Scan form fields (persisted automatically into unified JSON config)
    root_path: str = ""
    output_dir: str = ""
    config_path: str = ""
    recent_roots: list[str] = field(default_factory=list)
    recent_outputs: list[str] = field(default_factory=list)
    migration_mode: str = "upgrade"
    source_language: str = "auto"
    target_language: str = "same"
    source_standard: str = "auto"
    target_standard: str = "c++23"
    target_toolchain: str = ""
    enabled_languages: set[str] = field(default_factory=set)
    enabled_plugins: set[str] = field(default_factory=set)
    qt_strategy: str = "remove_framework"
    misra_profile: str = "all"
    kb_auto_update_enabled: bool = False
    generate_pdf: bool = True
    pdf_mode: str = "all"
    pdf_view: str = "full"
    hash_binaries: bool = False
    inspect_binaries: bool = True
    anonymize_paths: bool = False

    # Runtime / Loaded data
    is_scanning: bool = False
    last_job_result: ScanJobResult | None = None
    active_audit: AuditDetailView | None = None
    history_dir: str = ""
    history_runs: list[AuditRunOverview] = field(default_factory=list)
    progress_summary: ProjectProgressSummaryDTO | None = None
    last_comparison: ComparisonDeltaDTO | None = None
    active_source_file: SourceFileViewDTO | None = None
    selected_source_line: int | None = None

    # App UI preferences & rule customizations (persisted in unified JSON outside audited repos)
    theme_mode: str = "system"  # system | dark | light | <theme_id from themes.json>
    ui_language: str = "pt-BR"  # pt-BR | en-US | ...
    code_font_size: int = 12
    source_max_mb: float = 16.0
    source_context_lines: int = 10
    rule_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    custom_rules: list[dict[str, Any]] = field(default_factory=list)
    preferences_file: str = ""

    # Findings filter state
    filter_severity: str = "ALL"
    filter_component: str = "ALL"
    filter_search: str = ""

    def __post_init__(self) -> None:
        self.catalog = self.backend.get_catalog_info()
        self.environment = self.backend.get_environment_info()
        self.enabled_languages = {str(l["id"]) for l in self.catalog.languages}
        self.enabled_plugins = {str(p["id"]) for p in self.catalog.plugins}
        self.apply_preferences_dto(self.backend.get_workspace_preferences())

    def apply_preferences_dto(self, prefs: WorkspacePreferencesDTO) -> None:
        all_langs = {str(l["id"]) for l in self.catalog.languages}
        all_plugs = {str(p["id"]) for p in self.catalog.plugins}
        self.theme_mode = normalize_theme_mode(prefs.theme_mode)
        self.ui_language = normalize_locale(prefs.ui_language)
        set_locale(self.ui_language)
        self.code_font_size = prefs.code_font_size
        self.source_max_mb = prefs.source_max_mb
        self.source_context_lines = prefs.source_context_lines
        self.qt_strategy = prefs.default_qt_strategy or self.qt_strategy
        self.misra_profile = prefs.default_misra_profile or self.misra_profile
        self.kb_auto_update_enabled = bool(prefs.kb_auto_update_enabled)
        self.pdf_mode = prefs.pdf_mode or self.pdf_mode
        self.pdf_view = prefs.pdf_view or self.pdf_view
        self.anonymize_paths = prefs.anonymize_paths
        self.hash_binaries = prefs.hash_binaries
        self.generate_pdf = bool(prefs.generate_pdf) if self.environment.pdf_available else False
        self.source_language = prefs.source_language or "auto"
        self.target_language = prefs.target_language or "same"
        self.source_standard = prefs.source_standard or "auto"
        self.target_standard = prefs.target_standard or "c++23"
        self.migration_mode = prefs.migration_mode or "upgrade"
        if prefs.enabled_languages:
            kept_l = set(prefs.enabled_languages) & all_langs
            if kept_l:
                self.enabled_languages = kept_l
        if prefs.enabled_plugins:
            kept_p = set(prefs.enabled_plugins) & all_plugs
            if kept_p:
                self.enabled_plugins = kept_p
        self.recent_roots = list(prefs.recent_roots)
        self.recent_outputs = list(prefs.recent_outputs)
        self.root_path = prefs.last_root_path or self.root_path
        self.output_dir = prefs.last_output_dir or self.output_dir
        self.history_dir = prefs.last_history_dir or prefs.last_output_dir or self.history_dir
        self.config_path = prefs.last_config_file or self.config_path
        self.rule_overrides = dict(prefs.rule_overrides)
        self.custom_rules = list(prefs.custom_rules)
        self.preferences_file = prefs.preferences_file

    def save_app_settings(self) -> WorkspacePreferencesDTO:
        dto = WorkspacePreferencesDTO(
            last_root_path=self.root_path.strip(),
            last_output_dir=self.output_dir.strip(),
            last_history_dir=(self.history_dir or self.output_dir).strip(),
            last_config_file=self.config_path.strip(),
            source_language=self.source_language,
            target_language=self.target_language,
            source_standard=self.source_standard,
            target_standard=self.target_standard,
            migration_mode=self.migration_mode,
            enabled_languages=sorted(self.enabled_languages),
            enabled_plugins=sorted(self.enabled_plugins),
            theme_mode=self.theme_mode,
            ui_language=normalize_locale(self.ui_language),
            code_font_size=self.code_font_size,
            source_max_mb=self.source_max_mb,
            source_context_lines=self.source_context_lines,
            generate_pdf=self.generate_pdf,
            pdf_mode=self.pdf_mode,
            pdf_view=self.pdf_view,
            anonymize_paths=self.anonymize_paths,
            hash_binaries=self.hash_binaries,
            default_qt_strategy=self.qt_strategy,
            default_misra_profile=self.misra_profile,
            kb_auto_update_enabled=bool(self.kb_auto_update_enabled),
            rule_overrides=dict(self.rule_overrides),
            custom_rules=list(self.custom_rules),
        )
        saved = self.backend.save_app_settings(dto)
        self.recent_roots = list(saved.recent_roots)
        self.recent_outputs = list(saved.recent_outputs)
        self.preferences_file = saved.preferences_file
        return saved

    def export_settings_json(self, target_path: str) -> str:
        self.save_app_settings()
        return self.backend.export_settings_json(target_path)

    def import_settings_json(self, source_path: str) -> WorkspacePreferencesDTO:
        loaded = self.backend.import_settings_json(source_path)
        self.apply_preferences_dto(loaded)
        return loaded

    def list_rules(self) -> list[RuleCatalogEntryDTO]:
        return self.backend.list_rule_definitions()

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
        ok, msg, rules = self.backend.save_rule_override(
            rule_id,
            enabled=enabled,
            severity_override=severity_override,
            display_name=display_name,
            justification=justification,
            why_problem=why_problem,
            recommendation=recommendation,
        )
        prefs = self.backend.get_workspace_preferences()
        self.rule_overrides = dict(prefs.rule_overrides)
        return ok, msg, rules

    def reset_rule_override(self, rule_id: str | None = None) -> list[RuleCatalogEntryDTO]:
        rules = self.backend.reset_rule_override(rule_id)
        prefs = self.backend.get_workspace_preferences()
        self.rule_overrides = dict(prefs.rule_overrides)
        return rules

    def save_custom_rule(self, rule_data: dict[str, Any]) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        ok, msg, rules = self.backend.save_custom_rule(rule_data)
        prefs = self.backend.get_workspace_preferences()
        self.custom_rules = list(prefs.custom_rules)
        return ok, msg, rules

    def delete_custom_rule(self, rule_id: str) -> list[RuleCatalogEntryDTO]:
        rules = self.backend.delete_custom_rule(rule_id)
        prefs = self.backend.get_workspace_preferences()
        self.custom_rules = list(prefs.custom_rules)
        self.rule_overrides = dict(prefs.rule_overrides)
        return rules

    def standards_for_language(self, language_id: str) -> list[str]:
        lang = (language_id or "").strip().lower()
        if lang in ("", "auto", "same"):
            merged: list[str] = []
            for stds in self.catalog.standards_by_language.values():
                for s in stds:
                    if s not in merged:
                        merged.append(s)
            return merged
        return list(self.catalog.standards_by_language.get(lang, []))

    def build_scan_request(self) -> ScanRequest:
        all_langs = {str(l["id"]) for l in self.catalog.languages}
        all_plugs = {str(p["id"]) for p in self.catalog.plugins}
        disabled_langs = sorted(all_langs - self.enabled_languages)
        disabled_plugs = sorted(all_plugs - self.enabled_plugins)
        return ScanRequest(
            root_path=self.root_path.strip(),
            output_dir=self.output_dir.strip(),
            config_path=self.config_path.strip(),
            migration_mode=self.migration_mode,
            source_language=self.source_language,
            target_language=self.target_language,
            source_standard=self.source_standard,
            target_standard=self.target_standard,
            target_toolchain=self.target_toolchain.strip(),
            disabled_languages=disabled_langs,
            disabled_plugins=disabled_plugs,
            qt_strategy=self.qt_strategy,
            misra_profile=self.misra_profile,
            generate_pdf=self.generate_pdf,
            pdf_mode=self.pdf_mode,
            pdf_view=self.pdf_view,
            hash_binaries=self.hash_binaries,
            inspect_binaries=self.inspect_binaries,
            anonymize_paths=self.anonymize_paths,
            report_language=normalize_locale(self.ui_language),
            rule_overrides=dict(self.rule_overrides),
            custom_rules=list(self.custom_rules),
        )

    def validate_current_request(self) -> ScanValidationResult:
        return self.backend.validate_scan_request(self.build_scan_request())

    def preview_toml(self) -> str:
        return self.backend.preview_effective_config_toml(self.build_scan_request())

    def execute_scan(self, on_progress: ProgressCallback | None = None) -> ScanJobResult:
        self.is_scanning = True
        try:
            self.save_app_settings()
            req = self.build_scan_request()
            job = self.backend.run_scan(req, on_progress=on_progress)
            self.last_job_result = job
            if job.success and job.run_dir:
                self.active_audit = self.backend.load_audit_detail(job.run_dir)
                self.history_dir = req.output_dir
                self.history_runs = self.backend.list_history(req.output_dir)
                self.progress_summary = self.backend.get_project_progress(req.output_dir)
                self.save_app_settings()
            return job
        finally:
            self.is_scanning = False

    def load_audit(self, audit_dir: str) -> AuditDetailView:
        detail = self.backend.load_audit_detail(audit_dir)
        self.active_audit = detail
        self.active_source_file = None
        self.selected_source_line = None
        self.filter_severity = "ALL"
        self.filter_component = "ALL"
        self.filter_search = ""
        if detail.root_path:
            self.root_path = detail.root_path
            self.save_app_settings()
        return detail

    def open_source_file(self, file_path: str, line: int | None = None) -> SourceFileViewDTO | None:
        if self.active_audit is None:
            return None
        sf = self.backend.read_source_file_annotated(
            self.active_audit.audit_dir,
            file_path,
            max_mb=self.source_max_mb,
        )
        self.active_source_file = sf
        self.selected_source_line = line
        return sf

    def refresh_history(self, output_dir: str | None = None) -> list[AuditRunOverview]:
        target = (output_dir if output_dir is not None else self.history_dir or self.output_dir).strip()
        self.history_dir = target
        if target:
            self.save_app_settings()
        self.history_runs = self.backend.list_history(target) if target else []
        self.progress_summary = self.backend.get_project_progress(target) if target else None
        return self.history_runs

    def get_filtered_findings(self) -> list[FindingItemDTO]:
        if self.active_audit is None:
            return []
        return self.backend.filter_findings(
            self.active_audit,
            severity=self.filter_severity,
            component=self.filter_component,
            search=self.filter_search,
        )

    def compare_runs(self, baseline_dir: str, current_dir: str) -> ComparisonDeltaDTO:
        delta = self.backend.compare_runs(baseline_dir, current_dir)
        self.last_comparison = delta
        return delta
