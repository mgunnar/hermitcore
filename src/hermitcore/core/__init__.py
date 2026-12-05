"""Core platform contracts, explicit component registry, and global result consolidator."""

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import (
    AnalysisContext,
    BuildIntegration,
    LanguageModule,
    PlatformAnalyzer,
    TechnologyPlugin,
)
from hermitcore.core.registry import ComponentRegistry

__all__ = [
    "AnalysisContext",
    "AuditConsolidator",
    "BuildIntegration",
    "ComponentRegistry",
    "LanguageModule",
    "PlatformAnalyzer",
    "TechnologyPlugin",
]
