"""Frontend-agnostic backend service layer for CLI, Desktop (Flet/Qt/Tauri), and Web UIs."""

from hermitcore.i18n import (
    DEFAULT_LOCALE,
    get_locale,
    list_locales,
    normalize_locale,
    set_locale,
    t,
)
from hermitcore.service.backend import AuditBackendService
from hermitcore.service.contracts import (
    AffectedFileSummaryDTO,
    AgentTaskItemDTO,
    AgentTaskPackDTO,
    AuditBackendProtocol,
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
    ThemeDefinitionDTO,
    WorkspacePreferencesDTO,
)
from hermitcore.themes import (
    get_system_theme_option,
    get_valid_theme_ids,
    list_theme_entries,
    normalize_theme_mode,
)


def list_theme_definitions() -> list[ThemeDefinitionDTO]:
    """Return all validated UI theme definitions loaded from the JSON theme catalog."""
    return [
        ThemeDefinitionDTO(
            id=entry.id,
            name=entry.name,
            description=entry.description,
            base_mode=entry.base_mode,
            colors=entry.to_dict()["colors"],
            preview_swatches=list(entry.preview_swatches),
        )
        for entry in list_theme_entries()
    ]


__all__ = [
    "AffectedFileSummaryDTO",
    "AgentTaskItemDTO",
    "AgentTaskPackDTO",
    "AuditBackendProtocol",
    "AuditBackendService",
    "AuditDetailView",
    "AuditRunOverview",
    "CatalogInfoDTO",
    "ComparisonDeltaDTO",
    "ComponentSectionDTO",
    "EnvironmentInfoDTO",
    "EvidenceDTO",
    "FindingItemDTO",
    "ProgressCallback",
    "ProgressTimelinePointDTO",
    "ProjectProgressSummaryDTO",
    "RoadmapTaskDTO",
    "RuleCatalogEntryDTO",
    "ScanJobResult",
    "ScanProgressEvent",
    "ScanRequest",
    "ScanValidationResult",
    "SourceAnnotationDTO",
    "SourceFileViewDTO",
    "ThemeDefinitionDTO",
    "WorkspacePreferencesDTO",
    "get_system_theme_option",
    "get_valid_theme_ids",
    "list_theme_definitions",
    "normalize_theme_mode",
    "DEFAULT_LOCALE",
    "get_locale",
    "list_locales",
    "normalize_locale",
    "set_locale",
    "t",
]
