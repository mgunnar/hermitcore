"""Aggregate audit models: files, coverage, binary artifacts, third-party catalogs, and roadmap."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from hermitcore.models.dependency import DependencyEdge, GraphNode, ImpactSummary
from hermitcore.models.finding import Finding
from hermitcore.models.project import Project
from hermitcore.models.solution import Solution


@dataclass
class DiscoveredFile:
    """Single file discovered during workspace scanning."""

    path: str
    relative_path: str
    category: str
    extension: str
    size_bytes: int = 0
    status: str = "discovered_only"
    encoding_used: str = ""
    encoding_replaced: bool = False
    sha256: str = ""
    owning_projects: list[str] = field(default_factory=list)
    owning_project_ids: list[str] = field(default_factory=list)
    detected_language: str = ""
    language_uncertainty: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExcludedEntry:
    """Directory, file, or symlink skipped during deep scan with explicit reason."""

    path: str
    reason: str
    entry_type: str = "directory"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UnresolvedReference:
    """Unresolved project, include, library, or macro reference for human review."""

    source_id: str
    source_path: str
    reference_type: str
    raw_reference: str
    context: str = ""
    line_number: int | None = None
    possible_causes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BinaryArtifact:
    """Inspected PE (.exe/.dll/.ocx) or COFF (.lib/.obj) binary artifact."""

    id: str
    path: str
    name: str
    artifact_type: str = "other_binary"
    architecture: str = "unknown"
    parse_status: str = "not_inspected"
    pe_subsystem: str = ""
    is_large_address_aware: bool | None = None
    timestamp_raw: int | None = None
    imported_dlls: list[str] = field(default_factory=list)
    delay_loaded_dlls: list[str] = field(default_factory=list)
    imported_symbols_sample: list[str] = field(default_factory=list)
    exported_symbols_sample: list[str] = field(default_factory=list)
    exported_symbol_count: int = 0
    target_dll_from_import_lib: list[str] = field(default_factory=list)
    member_count: int = 0
    sha256: str = ""
    referenced_by_projects: list[str] = field(default_factory=list)
    is_candidate_legacy_x86: bool = False
    has_matching_workspace_project: bool = False
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BoostComponentUsage:
    """Component-level Boost usage across projects and files."""

    component: str
    headers_detected: list[str] = field(default_factory=list)
    linkage_model: str = "unknown"
    linked_libraries: list[str] = field(default_factory=list)
    direct_projects: list[str] = field(default_factory=list)
    transitive_projects: list[str] = field(default_factory=list)
    files_using: list[str] = field(default_factory=list)
    std_equivalent_candidate: str = ""
    recommended_strategy: str = ""
    migration_risks: str = ""
    legacy_api_notes: str = ""
    confidence: str = "High"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CodejockUsage:
    """Codejock Xtreme ToolkitPro usage summary."""

    detected: bool = False
    version_status: str = "not_detected"
    detected_version: str = ""
    informed_version: str = "11.1.3"
    modules_used: list[str] = field(default_factory=list)
    headers_detected: list[str] = field(default_factory=list)
    symbols_detected: list[str] = field(default_factory=list)
    linked_libraries: list[str] = field(default_factory=list)
    library_architectures: dict[str, str] = field(default_factory=dict)
    direct_projects: list[str] = field(default_factory=list)
    transitive_projects: list[str] = field(default_factory=list)
    solutions_affected: list[str] = field(default_factory=list)
    files_using: list[str] = field(default_factory=list)
    mfc_modes_in_consumers: list[str] = field(default_factory=list)
    resource_files_referencing: list[str] = field(default_factory=list)
    compatibility_status: str = "unverified"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ThirdPartyDependency:
    """General third-party or external binary/SDK dependency entry."""

    name: str
    kind: str
    version: str = "unknown"
    version_source: str = "unknown"
    architecture: str = "unknown"
    resolution_status: str = "unresolved"
    paths: list[str] = field(default_factory=list)
    consumers: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ArchitectureCompatibilityRow:
    """Per-(project, configuration) x86/x64 static compatibility matrix row."""

    project_id: str
    project_name: str
    configuration_name: str
    declared_architecture: str
    binary_dependencies: list[dict[str, str]] = field(default_factory=list)
    static_result: str = "unknown"
    migration_track: str = "Track A"
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RoadmapTask:
    """Actionable human-verified migration task in the phased roadmap."""

    task_id: str
    phase: int
    phase_name: str
    title: str
    objective: str
    origin_evidence: list[str] = field(default_factory=list)
    affected_projects: list[str] = field(default_factory=list)
    affected_solutions: list[str] = field(default_factory=list)
    affected_files: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    proposed_actions: list[str] = field(default_factory=list)
    risk_and_impact: str = ""
    completion_criteria: list[str] = field(default_factory=list)
    effort_estimate: str = "TBD"
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0
    hours_breakdown: str = ""
    task_dependencies: list[str] = field(default_factory=list)
    deferrable: bool = False
    track: str = "General"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UnresolvedQuestion:
    """Explicit question requiring human confirmation before or during migration."""

    question_id: str
    category: str
    question: str
    why_it_matters: str
    related_items: list[str] = field(default_factory=list)
    how_to_verify_offline: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CoverageStats:
    """Transparency metrics showing analyzed, skipped, unsupported, and failed items."""

    total_files_discovered: int = 0
    files_analyzed: int = 0
    files_discovered_only: int = 0
    files_skipped_too_large: int = 0
    files_unsupported: int = 0
    files_inaccessible: int = 0
    files_parse_failed: int = 0
    excluded_directories_count: int = 0
    excluded_files_count: int = 0
    skipped_symlinks_count: int = 0
    solutions_total: int = 0
    solutions_ok: int = 0
    solutions_partial_or_failed: int = 0
    projects_total: int = 0
    projects_ok: int = 0
    projects_partial_or_failed: int = 0
    projects_unsupported: int = 0
    includes_resolved: int = 0
    includes_unresolved: int = 0
    binaries_inspected: int = 0
    binaries_unknown_arch: int = 0
    partial_audit: bool = False
    limitations_triggered: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditMetadata:
    """Run metadata stored in metadata/audit_metadata.json."""

    audit_id: str
    tool_name: str
    tool_version: str
    started_at_local: str
    completed_at_local: str
    duration_seconds: float
    root_path: str
    output_dir: str
    include_roots: list[str] = field(default_factory=list)
    config_hash: str = ""
    ruleset_version: str = ""
    knowledge_base_version: str = ""
    anonymize_paths: bool = False
    migration_profile: dict[str, str] = field(default_factory=dict)
    detected_local_toolchains: dict[str, str] = field(default_factory=dict)
    exit_code: int = 0
    project_name: str = ""
    project_slug: str = ""
    analysis_profile_hash: str = ""
    analysis_profile_label: str = ""
    scan_parameters: dict[str, Any] = field(default_factory=dict)
    reference_snapshot: dict[str, Any] = field(default_factory=dict)
    engine_transparency: dict[str, Any] = field(default_factory=dict)
    report_language: str = "pt-BR"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ComponentSection:
    """Technology-agnostic structured report contribution from a language, plugin, build, or platform component."""

    component_id: str
    dimension: str  # language | technology_plugin | build_system | platform
    display_name: str
    summary: str = ""
    detected: bool = True
    metrics: dict[str, Any] = field(default_factory=dict)
    tables: list[dict[str, Any]] = field(default_factory=list)
    observed_facts: list[str] = field(default_factory=list)
    inferences: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    undetermined_items: list[str] = field(default_factory=list)
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditResult:
    """Complete canonical in-memory result of an audit run."""

    metadata: AuditMetadata
    coverage: CoverageStats
    solutions: list[Solution] = field(default_factory=list)
    projects: list[Project] = field(default_factory=list)
    discovered_files: list[DiscoveredFile] = field(default_factory=list)
    excluded_entries: list[ExcludedEntry] = field(default_factory=list)
    unresolved_references: list[UnresolvedReference] = field(default_factory=list)
    graph_nodes: list[GraphNode] = field(default_factory=list)
    dependency_edges: list[DependencyEdge] = field(default_factory=list)
    impact_by_node: dict[str, ImpactSummary] = field(default_factory=dict)
    graph_cycles: list[list[str]] = field(default_factory=list)
    include_cycles: list[list[str]] = field(default_factory=list)
    binaries: list[BinaryArtifact] = field(default_factory=list)
    boost_version_status: str = "not_detected"
    boost_detected_versions: list[str] = field(default_factory=list)
    boost_components: list[BoostComponentUsage] = field(default_factory=list)
    codejock_usage: CodejockUsage = field(default_factory=CodejockUsage)
    third_party_dependencies: list[ThirdPartyDependency] = field(default_factory=list)
    windows_api_summary: dict[str, list[str]] = field(default_factory=dict)
    arch_compatibility_matrix: list[ArchitectureCompatibilityRow] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    roadmap_tasks: list[RoadmapTask] = field(default_factory=list)
    unresolved_questions: list[UnresolvedQuestion] = field(default_factory=list)
    component_sections: list[ComponentSection] = field(default_factory=list)
    active_components: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
