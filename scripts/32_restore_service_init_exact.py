"""Restore complete `src/hermitcore/service/__init__.py` combining original exports, theme helpers, and ISP services.

Updates:
- src/hermitcore/service/__init__.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
INIT_PATH: Path = PROJECT_ROOT / "src" / "hermitcore" / "service" / "__init__.py"

SERVICE_INIT_CODE = '''"""Frontend-agnostic backend service layer for CLI, Desktop (Flet/Qt/Tauri), and Web UIs."""

from __future__ import annotations

from hermitcore.service.backend import AuditBackendService
from hermitcore.service.catalog_service import RuleCatalogService
from hermitcore.service.contracts import (
    AffectedFileSummaryDTO,
    AuditBackendProtocol,
    AuditDetailView,
    AuditQueryProtocol,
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
    RuleCatalogProtocol,
    ScanExecutionProtocol,
    ScanJobResult,
    ScanProgressEvent,
    ScanRequest,
    ScanValidationResult,
    SourceAnnotationDTO,
    SourceFileViewDTO,
    ThemeDefinitionDTO,
    WorkspacePreferencesDTO,
    WorkspacePreferencesProtocol,
)
from hermitcore.service.preferences_service import WorkspacePreferencesService
from hermitcore.service.query_service import AuditQueryService
from hermitcore.service.scan_service import ScanExecutionService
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
    "AuditBackendProtocol",
    "AuditBackendService",
    "AuditDetailView",
    "AuditQueryProtocol",
    "AuditQueryService",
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
    "RuleCatalogProtocol",
    "ScanExecutionProtocol",
    "ScanExecutionService",
    "ScanJobResult",
    "ScanProgressEvent",
    "ScanRequest",
    "ScanValidationResult",
    "SourceAnnotationDTO",
    "SourceFileViewDTO",
    "ThemeDefinitionDTO",
    "WorkspacePreferencesDTO",
    "WorkspacePreferencesProtocol",
    "WorkspacePreferencesService",
    "get_system_theme_option",
    "get_valid_theme_ids",
    "list_theme_definitions",
    "normalize_theme_mode",
]
'''


def main() -> None:
    INIT_PATH.write_text(SERVICE_INIT_CODE, encoding="utf-8")
    print(f"Updated -> {INIT_PATH.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()