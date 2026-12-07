"""Frontend-agnostic backend service DTOs and protocol contract.

Any UI (Flet, PySide6/Qt, Tauri, Electron, React/FastAPI, CLI, WPF) interacts exclusively
with these typed, JSON-serializable DTOs and `AuditBackendProtocol` — never with internal
pipeline, consolidator, or reporting modules directly.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Protocol, runtime_checkable


@dataclass
class ScanRequest:
    """Declarative request submitted by any frontend to launch a read-only static audit."""

    root_path: str
    output_dir: str
    config_path: str = ""
    include_roots: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    migration_mode: str = "upgrade"  # upgrade | cross_language | audit_only
    source_language: str = "auto"  # auto | cpp | c | ada
    target_language: str = "same"  # same | cpp | c | ada
    source_standard: str = "auto"
    target_standard: str = "c++23"
    target_toolchain: str = ""
    enabled_languages: list[str] = field(default_factory=list)
    disabled_languages: list[str] = field(default_factory=list)
    enabled_plugins: list[str] = field(default_factory=list)
    disabled_plugins: list[str] = field(default_factory=list)
    qt_strategy: str = "remove_framework"  # remove_framework | upgrade | audit_only
    misra_profile: str = "all"  # all | misra_c_2012 | misra_cpp_2023 | iso_cert
    generate_pdf: bool = True
    pdf_mode: str = "all"  # all | dossier | individual
    pdf_view: str = "full"  # full | executive | technical
    hash_binaries: bool = False
    inspect_binaries: bool = True
    anonymize_paths: bool = False
    report_language: str = "pt-BR"
    rule_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    custom_rules: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanProgressEvent:
    """Incremental status notification emitted to a frontend during scan execution."""

    stage: str
    message: str
    percent: float  # 0.0 .. 1.0


ProgressCallback = Callable[[ScanProgressEvent], None]


@dataclass
class ScanValidationResult:
    """Pre-flight validation outcome before running an audit."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class ScanJobResult:
    """Result returned after executing a static audit scan."""

    success: bool
    audit_id: str = ""
    run_dir: str = ""
    exit_code: int = 0
    partial_audit: bool = False
    duration_seconds: float = 0.0
    solutions_count: int = 0
    projects_count: int = 0
    files_analyzed: int = 0
    findings_total: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    tasks_count: int = 0
    total_estimated_hours_min: float = 0.0
    total_estimated_hours_max: float = 0.0
    total_hours_friendly: str = ""
    html_report_path: str = ""
    pdf_files: list[str] = field(default_factory=list)
    verdict_status: str = ""  # PRONTO | ATENÇÃO | BLOQUEADO
    verdict_code: str = ""  # ready | attention | blocked
    verdict_score: int = 0
    verdict_blockers: int = 0
    verdict_headline: str = ""
    verdict_effort_to_unblock: str = ""
    error_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditRunOverview:
    """Lightweight summary of a persisted audit directory for history listings."""

    audit_id: str
    path: str
    root_path: str = ""
    project_name: str = ""
    project_slug: str = ""
    started_at_local: str = ""
    completed_at_local: str = ""
    date_label: str = ""
    duration_seconds: float = 0.0
    solutions: int = 0
    projects: int = 0
    findings_total: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    hours_friendly: str = ""
    partial: bool = False
    has_pdf: bool = False
    tool_version: str = ""
    sandbox_verified: bool = False
    sandbox_label: str = ""
    migration_label: str = ""
    analysis_profile_hash: str = ""
    analysis_profile_label: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceDTO:
    """Single source location backing a finding."""

    path: str
    line_start: int | None = None
    line_end: int | None = None
    snippet: str = ""
    context: str = ""


@dataclass
class FindingItemDTO:
    """Normalized finding entry for UI tables and detail drawers."""

    finding_id: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    status: str
    category: str
    origin_component: str
    origin_dimension: str
    evidence_nature: str
    description: str
    impact: str
    recommendation: str
    affected_projects: list[str] = field(default_factory=list)
    evidence: list[EvidenceDTO] = field(default_factory=list)
    limitations: str = ""
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0
    hours_friendly: str = ""
    effort_summary: str = ""
    detection_method: str = ""
    false_positive_notes: str = ""
    references: list[dict[str, str]] = field(default_factory=list)


@dataclass
class AgentTaskItemDTO:
    """Self-contained task prompt and parallelism metadata ready for an independent AI coding agent."""

    task_id: str
    filename: str
    title: str
    mode: str
    wave: int
    blocking: bool
    risk_tier: str
    parallel_safe: bool
    owned_files: list[str] = field(default_factory=list)
    conflicts_with: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    occurrences_count: int = 0
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0
    hours_friendly: str = ""
    has_suggested_patch: bool = False
    objective: str = ""
    prompt_markdown: str = ""


@dataclass
class AgentTaskPackDTO:
    """Exported pack of AI-agent-ready tasks (`<audit_dir>/agent_tasks/`)."""

    audit_id: str
    mode: str
    mode_label: str
    anonymize_paths: bool = False
    output_dir: str = ""
    index_path: str = ""
    bundle_path: str = ""
    readme_path: str = ""
    total_tasks: int = 0
    parallel_safe_count: int = 0
    blocking_count: int = 0
    tasks: list[AgentTaskItemDTO] = field(default_factory=list)


@dataclass
class RoadmapTaskDTO:
    """Actionable migration task with explicit numeric and friendly hour estimates."""

    task_id: str
    phase: int
    phase_name: str
    title: str
    objective: str
    track: str
    effort_estimate: str
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0
    hours_friendly: str = ""
    hours_breakdown: str = ""
    affected_projects: list[str] = field(default_factory=list)
    proposed_actions: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    deferrable: bool = False
    origin_evidence: list[str] = field(default_factory=list)


@dataclass
class AffectedFileSummaryDTO:
    """Summary of a single source/build file referenced by findings (for SonarQube-style navigation)."""

    path: str
    rel_path: str
    projects: list[str] = field(default_factory=list)
    issue_count: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0
    hours_friendly: str = ""


@dataclass
class SourceAnnotationDTO:
    """Inline issue annotation anchored to a specific line in a source file."""

    finding_id: str
    rule_id: str
    title: str
    severity: str
    origin_component: str
    line: int
    message: str
    recommendation: str
    hours_friendly: str = ""
    why_problem: str = ""
    standard_ref: str = ""
    before_example: str = ""
    after_example: str = ""
    false_positive_notes: str = ""
    detection_method: str = ""
    evidence_nature: str = "observed_fact"
    confidence: str = "Medium"
    status: str = "Confirmed"
    references: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class SourceFileViewDTO:
    """Read-only source file contents + inline issue annotations for in-GUI code browsing."""

    path: str
    rel_path: str
    projects: list[str] = field(default_factory=list)
    lines: list[str] = field(default_factory=list)
    total_lines: int = 0
    annotations: list[SourceAnnotationDTO] = field(default_factory=list)
    source_available: bool = True
    note: str = ""


@dataclass
class ProgressTimelinePointDTO:
    """Single chronological run point in a project's remediation burn-down history."""

    audit_id: str
    path: str
    timestamp_label: str
    project_name: str = ""
    project_slug: str = ""
    root_path: str = ""
    analysis_profile_hash: str = ""
    analysis_profile_label: str = ""
    findings_total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0
    hours_mid: float = 0.0
    hours_friendly: str = ""
    resolved_vs_previous: int = 0
    new_vs_previous: int = 0
    delta_vs_previous: int = 0
    trend_status: str = "baseline"  # baseline | improved | regressed | unchanged
    tool_version: str = ""
    previous_tool_version: str = ""
    engine_version_changed: bool = False
    sandbox_verified: bool = False
    sandbox_label: str = ""


@dataclass
class ProjectProgressSummaryDTO:
    """Aggregated remediation progress across chronological comparable runs of one project and profile."""

    output_dir: str
    runs_count: int = 0
    project_name: str = ""
    project_slug: str = ""
    latest_root_path: str = ""
    analysis_profile_hash: str = ""
    analysis_profile_label: str = ""
    excluded_other_profile_count: int = 0
    excluded_other_project_count: int = 0
    available_projects: list[str] = field(default_factory=list)
    baseline_id: str = ""
    latest_id: str = ""
    baseline_findings: int = 0
    latest_findings: int = 0
    findings_resolved_since_baseline: int = 0
    findings_new_since_baseline: int = 0
    completion_percent: float = 0.0
    hours_baseline_mid: float = 0.0
    hours_remaining_mid: float = 0.0
    hours_saved_mid: float = 0.0
    hours_remaining_friendly: str = ""
    hours_saved_friendly: str = ""
    timeline: list[ProgressTimelinePointDTO] = field(default_factory=list)
    other_profile_runs: list[dict[str, Any]] = field(default_factory=list)
    latest_vs_previous: ComparisonDeltaDTO | None = None
    latest_vs_baseline: ComparisonDeltaDTO | None = None


@dataclass
class RuleCatalogEntryDTO:
    """Clear, editable rule metadata exposed safely to any frontend Rule Editor."""

    rule_id: str
    display_name: str
    default_title: str
    category: str
    origin: str
    default_severity: str
    effective_severity: str
    enabled: bool = True
    justification: str = ""
    standard_ref: str = ""
    why_problem: str = ""
    recommendation: str = ""
    pattern: str = ""
    applicable_extensions: list[str] = field(default_factory=list)
    is_custom: bool = False
    is_modified: bool = False


@dataclass
class WorkspacePreferencesDTO:
    """Unified persisted JSON configuration: paths, scan profile, UI, and rule customizations."""

    last_root_path: str = ""
    last_output_dir: str = ""
    last_history_dir: str = ""
    last_config_file: str = ""
    recent_roots: list[str] = field(default_factory=list)
    recent_outputs: list[str] = field(default_factory=list)
    source_language: str = "auto"
    target_language: str = "same"
    source_standard: str = "auto"
    target_standard: str = "c++23"
    migration_mode: str = "upgrade"
    enabled_languages: list[str] = field(default_factory=list)
    enabled_plugins: list[str] = field(default_factory=list)
    theme_mode: str = "system"  # system | dark | light | <theme_id from themes.json>
    ui_language: str = "pt-BR"  # pt-BR | en-US | ...
    code_font_size: int = 12
    source_max_mb: float = 16.0
    source_context_lines: int = 10
    generate_pdf: bool = True
    pdf_mode: str = "all"
    pdf_view: str = "full"
    anonymize_paths: bool = False
    hash_binaries: bool = False
    default_qt_strategy: str = "remove_framework"
    default_misra_profile: str = "all"
    kb_auto_update_enabled: bool = False
    rule_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    custom_rules: list[dict[str, Any]] = field(default_factory=list)
    preferences_file: str = ""


@dataclass
class ComponentSectionDTO:
    """Agnostic component report section (C++, C, Ada, Qt, Boost, Visual Studio, GNAT, Windows, etc.)."""

    component_id: str
    dimension: str
    display_name: str
    summary: str
    detected: bool
    metrics: dict[str, Any] = field(default_factory=dict)
    tables: list[dict[str, Any]] = field(default_factory=list)
    observed_facts: list[str] = field(default_factory=list)
    inferences: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


@dataclass
class AuditDetailView:
    """Complete view-model payload for inspecting a generated audit run in any GUI."""

    audit_id: str
    audit_dir: str
    root_path: str
    completed_at_local: str
    duration_seconds: float
    partial_audit: bool
    migration_profile: dict[str, str] = field(default_factory=dict)
    detected_stack: list[dict[str, str]] = field(default_factory=list)
    upgrade_verdict: dict[str, Any] = field(default_factory=dict)
    solutions_count: int = 0
    projects_count: int = 0
    files_discovered: int = 0
    files_analyzed: int = 0
    edges_count: int = 0
    findings_total: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    by_component: dict[str, int] = field(default_factory=dict)
    component_sections: list[ComponentSectionDTO] = field(default_factory=list)
    findings: list[FindingItemDTO] = field(default_factory=list)
    roadmap_tasks: list[RoadmapTaskDTO] = field(default_factory=list)
    total_estimated_hours_min: float = 0.0
    total_estimated_hours_max: float = 0.0
    total_hours_friendly: str = ""
    affected_files: list[AffectedFileSummaryDTO] = field(default_factory=list)
    markdown_reports: list[str] = field(default_factory=list)
    html_report_path: str = ""
    pdf_files: list[str] = field(default_factory=list)
    mermaid_graph: str = ""
    suggested_patch_path: str = ""
    suggested_patch_files_count: int = 0
    suggested_patch_hunks_count: int = 0
    suggested_patch_content: str = ""
    reference_snapshot: dict[str, Any] = field(default_factory=dict)
    engine_transparency: dict[str, Any] = field(default_factory=dict)
    agent_tasks_pack: AgentTaskPackDTO | None = None
    report_language: str = "pt-BR"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ComparisonDeltaDTO:
    """Delta comparison between two audit runs."""

    baseline_id: str
    current_id: str
    solutions_delta: int
    projects_delta: int
    severity_delta: dict[str, int] = field(default_factory=dict)
    new_findings: list[dict[str, str]] = field(default_factory=list)
    resolved_findings: list[dict[str, str]] = field(default_factory=list)
    persisting_count: int = 0
    same_project: bool = True
    comparable: bool = True
    baseline_profile_hash: str = ""
    current_profile_hash: str = ""
    parameter_differences: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ThemeDefinitionDTO:
    """Frontend-agnostic UI theme definition loaded from the JSON theme catalog."""

    id: str
    name: str
    description: str
    base_mode: str  # "dark" | "light"
    colors: dict[str, Any] = field(default_factory=dict)
    preview_swatches: list[str] = field(default_factory=list)


@dataclass
class CatalogInfoDTO:
    """Metadata describing available languages, standards, plugins, themes, and options for dynamic UI rendering."""

    tool_name: str
    tool_version: str
    languages: list[dict[str, Any]] = field(default_factory=list)
    plugins: list[dict[str, Any]] = field(default_factory=list)
    build_systems: list[dict[str, str]] = field(default_factory=list)
    platforms: list[dict[str, str]] = field(default_factory=list)
    standards_by_language: dict[str, list[str]] = field(default_factory=dict)
    migration_modes: list[str] = field(default_factory=list)
    qt_strategies: list[str] = field(default_factory=list)
    qt_strategy_labels: dict[str, str] = field(default_factory=dict)
    misra_profiles: list[str] = field(default_factory=list)
    pdf_modes: list[str] = field(default_factory=list)
    pdf_views: list[str] = field(default_factory=list)
    themes: list[dict[str, Any]] = field(default_factory=list)
    locales: list[dict[str, str]] = field(default_factory=list)


@dataclass
class EnvironmentInfoDTO:
    """Passive offline environment diagnostics (`doctor`)."""

    diagnostics: dict[str, str] = field(default_factory=dict)
    pdf_available: bool = False


@runtime_checkable
class AuditBackendProtocol(Protocol):
    """Strict boundary contract between the audit backend and any replaceable GUI/frontend."""

    def get_catalog_info(self) -> CatalogInfoDTO: ...

    def get_environment_info(self) -> EnvironmentInfoDTO: ...

    def validate_scan_request(self, request: ScanRequest) -> ScanValidationResult: ...

    def preview_effective_config_toml(self, request: ScanRequest) -> str: ...

    def run_scan(
        self,
        request: ScanRequest,
        on_progress: ProgressCallback | None = None,
    ) -> ScanJobResult: ...

    def list_history(self, output_dir: str) -> list[AuditRunOverview]: ...

    def load_audit_detail(self, audit_dir: str) -> AuditDetailView: ...

    def filter_findings(
        self,
        detail: AuditDetailView,
        *,
        severity: str = "ALL",
        component: str = "ALL",
        search: str = "",
    ) -> list[FindingItemDTO]: ...

    def read_markdown_report(self, audit_dir: str, relative_name: str) -> str: ...

    def export_pdf(
        self,
        audit_dir: str,
        *,
        mode: str = "all",
        view: str = "full",
    ) -> list[str]: ...

    def export_html(self, audit_dir: str) -> str: ...

    def export_agent_tasks(
        self,
        audit_dir: str,
        *,
        mode: str = "roadmap",
        language: str | None = None,
    ) -> AgentTaskPackDTO: ...

    def load_agent_tasks(self, audit_dir: str) -> AgentTaskPackDTO: ...

    def compare_runs(self, baseline_dir: str, current_dir: str) -> ComparisonDeltaDTO: ...

    def get_project_progress(self, output_dir: str) -> ProjectProgressSummaryDTO: ...

    def list_affected_files(self, audit_dir: str) -> list[AffectedFileSummaryDTO]: ...

    def read_source_file_annotated(
        self,
        audit_dir: str,
        file_path: str,
        *,
        max_mb: float = 16.0,
    ) -> SourceFileViewDTO: ...

    def get_workspace_preferences(self) -> WorkspacePreferencesDTO: ...

    def save_workspace_preferences(self, root_path: str, output_dir: str) -> None: ...

    def save_app_settings(self, settings: WorkspacePreferencesDTO) -> WorkspacePreferencesDTO: ...

    def list_rule_definitions(self) -> list[RuleCatalogEntryDTO]: ...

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
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]: ...

    def reset_rule_override(self, rule_id: str | None = None) -> list[RuleCatalogEntryDTO]: ...

    def save_custom_rule(self, rule_data: dict[str, Any]) -> tuple[bool, str, list[RuleCatalogEntryDTO]]: ...

    def delete_custom_rule(self, rule_id: str) -> list[RuleCatalogEntryDTO]: ...

    def export_settings_json(self, target_path: str) -> str: ...

    def import_settings_json(self, source_path: str) -> WorkspacePreferencesDTO: ...

    def validate_audit_dir(self, audit_dir: str) -> tuple[bool, list[str]]: ...

    def start_session(self, mode: str = "service", details: dict[str, Any] | None = None) -> str: ...

    def log_activity(
        self,
        event: str,
        message: str = "",
        details: dict[str, Any] | None = None,
        level: str = "INFO",
    ) -> None: ...

    def log_error(
        self,
        event: str,
        message: str = "",
        error_type: str = "",
        details: dict[str, Any] | None = None,
    ) -> None: ...

    def get_session_log_path(self) -> str: ...

    def list_session_logs(self, limit: int = 10) -> list[dict[str, Any]]: ...

    def get_recent_session_events(
        self,
        *,
        limit: int = 25,
        errors_only: bool = False,
    ) -> list[dict[str, Any]]: ...
