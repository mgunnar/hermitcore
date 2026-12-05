"""Data models for logical C++/Visual Studio projects and per-configuration build properties."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class ResolvedValue:
    """Preserves both original raw property/path text and conservative static resolution."""

    raw: str
    resolved: str | None = None
    status: str = "unresolved"
    unresolved_macros: list[str] = field(default_factory=list)
    env_dependent: bool = False
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProjectConfigDetails:
    """Per-Configuration|Platform build settings extracted from .vcproj / .vcxproj."""

    name: str
    configuration: str
    platform: str
    configuration_type: str = "Unknown"
    toolset: str = "unknown"
    output_directory: ResolvedValue | None = None
    intermediate_directory: ResolvedValue | None = None
    target_name: str = ""
    target_ext: str = ""
    output_file: ResolvedValue | None = None
    runtime_library: str = "unknown"
    character_set: str = "unknown"
    use_of_mfc: str = "unknown"
    use_of_atl: str = "unknown"
    precompiled_header: str = "unknown"
    precompiled_header_through: str = ""
    precompiled_header_file: str = ""
    language_standard: str = "default_legacy"
    include_directories: list[ResolvedValue] = field(default_factory=list)
    library_directories: list[ResolvedValue] = field(default_factory=list)
    preprocessor_definitions: list[str] = field(default_factory=list)
    link_dependencies: list[ResolvedValue] = field(default_factory=list)
    delay_load_dlls: list[str] = field(default_factory=list)
    target_machine: str = "NotSet"
    module_definition_file: str = ""
    import_library: ResolvedValue | None = None
    inherited_property_sheets: list[ResolvedValue] = field(default_factory=list)
    detect_64bit_portability_problems: bool = False
    treat_wchar_t_as_builtin: bool | None = None
    force_conformance_for_loop: bool | None = None
    rtti: bool | None = None
    exception_handling: str = ""
    additional_compiler_options: str = ""
    additional_linker_options: str = ""
    raw_properties: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProjectFileEntry:
    """Source, header, or resource file listed inside a project."""

    raw_path: str
    resolved_path: str | None = None
    role: str = "source"
    filter_name: str = ""
    excluded_configs: list[str] = field(default_factory=list)
    pch_override: dict[str, str] = field(default_factory=dict)
    exists_on_disk: bool = False
    line_number: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProjectReferenceEntry:
    """Explicit project-to-project reference inside a project file."""

    raw_path: str
    resolved_path: str | None = None
    target_project_id: str | None = None
    referenced_guid: str = ""
    resolution_status: str = "unresolved"
    line_number: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SolutionUsageContext:
    """Records how a shared or standalone project is referenced in a specific .sln."""

    solution_id: str
    solution_path: str
    solution_name: str
    declared_guid_in_sln: str = ""
    declared_name_in_sln: str = ""
    config_mappings: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Project:
    """Global deduplicated logical project entity keyed by canonical path."""

    id: str
    path: str
    canonical_path: str
    name: str
    project_guid: str = ""
    project_type: str = "Unknown"
    project_format: str = "vcproj"
    format_version: str = "unknown"
    keyword: str = ""
    root_namespace: str = ""
    declared_configurations: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)
    toolset: str = "unknown"
    runtime_library: str = "unknown"
    character_set: str = "unknown"
    use_of_mfc: str = "unknown"
    configurations: dict[str, ProjectConfigDetails] = field(default_factory=dict)
    include_directories: list[str] = field(default_factory=list)
    library_directories: list[str] = field(default_factory=list)
    preprocessor_definitions: list[str] = field(default_factory=list)
    project_references: list[ProjectReferenceEntry] = field(default_factory=list)
    link_dependencies: list[str] = field(default_factory=list)
    source_files: list[ProjectFileEntry] = field(default_factory=list)
    header_files: list[ProjectFileEntry] = field(default_factory=list)
    resource_files: list[ProjectFileEntry] = field(default_factory=list)
    solutions_using_it: list[SolutionUsageContext] = field(default_factory=list)
    is_external: bool = False
    encoding_used: str = "utf-8"
    encoding_replaced: bool = False
    parse_status: str = "ok"
    unresolved_macros: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
