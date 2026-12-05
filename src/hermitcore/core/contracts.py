"""Lean, segregated contracts separating Core from languages, technology plugins, build systems, and platforms."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from hermitcore.config import AuditConfig
from hermitcore.models.audit import AuditResult, DiscoveredFile
from hermitcore.models.project import Project
from hermitcore.rules import LoadedCatalog, RuleDefinition
from hermitcore.util.safe_paths import canonical_key

if TYPE_CHECKING:
    from hermitcore.core.consolidator import AuditConsolidator


@dataclass
class AnalysisContext:
    """Shared read-mostly context passed to specialized analysis components.

    Exposes deterministic canonical-ID lookups so components never collide when
    distinct projects share identical display names in different directories.
    """

    root: Path
    authorized_roots: list[Path]
    config: AuditConfig
    catalog: LoadedCatalog
    result: AuditResult
    logger: logging.Logger
    shared_artifacts: dict[str, Any] = field(default_factory=dict)
    _project_by_id: dict[str, Project] = field(default_factory=dict, repr=False)
    _file_to_projects: dict[str, list[Project]] = field(default_factory=dict, repr=False)
    _file_by_canon: dict[str, DiscoveredFile] = field(default_factory=dict, repr=False)

    def rebuild_indexes(self) -> None:
        """Rebuild canonical project and file indexes from `self.result`."""
        self._project_by_id = {p.id: p for p in self.result.projects}
        self._file_by_canon = {canonical_key(df.path): df for df in self.result.discovered_files}
        f2p: dict[str, list[Project]] = {}
        for proj in self.result.projects:
            for fe in (*proj.source_files, *proj.header_files, *proj.resource_files):
                if fe.resolved_path:
                    key = canonical_key(fe.resolved_path)
                    bucket = f2p.setdefault(key, [])
                    if proj not in bucket:
                        bucket.append(proj)
        # Also honor owning_project_ids populated on DiscoveredFile
        for df in self.result.discovered_files:
            key = canonical_key(df.path)
            if df.owning_project_ids:
                bucket = f2p.setdefault(key, [])
                for pid in df.owning_project_ids:
                    proj = self._project_by_id.get(pid)
                    if proj and proj not in bucket:
                        bucket.append(proj)
        self._file_to_projects = f2p

    @property
    def project_by_id(self) -> dict[str, Project]:
        if not self._project_by_id and self.result.projects:
            self.rebuild_indexes()
        return self._project_by_id

    def get_project(self, project_id: str) -> Project | None:
        return self.project_by_id.get(project_id)

    def projects_for_file(self, file_path: str | Path) -> list[Project]:
        if not self._file_to_projects and self.result.projects:
            self.rebuild_indexes()
        return list(self._file_to_projects.get(canonical_key(file_path), ()))

    def discovered_file_for(self, file_path: str | Path) -> DiscoveredFile | None:
        if not self._file_by_canon and self.result.discovered_files:
            self.rebuild_indexes()
        return self._file_by_canon.get(canonical_key(file_path))

    def solutions_for_projects(self, projects: list[Project]) -> list[str]:
        return sorted({u.solution_name for p in projects for u in p.solutions_using_it})

    def downstream_consumer_count(self, projects: list[Project]) -> int:
        total = 0
        for p in projects:
            imp = self.result.impact_by_node.get(p.id)
            if imp:
                total += len(imp.direct_consumers) + len(imp.transitive_consumers)
        return total

    def plugin_settings(self, plugin_id: str) -> dict[str, Any]:
        return dict(self.config.plugin_config.get(plugin_id, {}))

    def language_settings(self, language_id: str) -> dict[str, Any]:
        return dict(self.config.language_config.get(language_id, {}))

    @property
    def migration_profile(self):
        return self.config.migration


@runtime_checkable
class BuildIntegration(Protocol):
    """Contract for build system integrations (Visual Studio/MSBuild, CMake, Makefile, etc.)."""

    component_id: str
    display_name: str

    def discover_projects(
        self,
        context: AnalysisContext,
        scan_by_category: dict[str, list[DiscoveredFile]],
        projects_by_canon: dict[str, Project],
    ) -> None:
        """Parse solutions/projects of this build system into `projects_by_canon` and `context.result`."""
        ...

    def analyze_build_settings(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        """Analyze build configurations specific to this build integration."""
        ...


@runtime_checkable
class LanguageModule(Protocol):
    """Contract for language-specific static analyzers (C, C++, future languages)."""

    component_id: str
    language_id: str
    display_name: str

    def get_rules(self) -> list[RuleDefinition]:
        """Return rule definitions owned by this language module."""
        ...

    def analyze(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        """Analyze files belonging to this language and submit findings/edges/sections."""
        ...


@runtime_checkable
class TechnologyPlugin(Protocol):
    """Contract for framework/library/SDK technology plugins (Boost, Codejock, future plugins)."""

    component_id: str
    display_name: str
    supported_languages: tuple[str, ...]

    def get_rules(self) -> list[RuleDefinition]:
        """Return rule definitions owned by this plugin."""
        ...

    def analyze(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        """Inspect context artifacts and emit findings/sections without coupling to other plugins."""
        ...


@runtime_checkable
class PlatformAnalyzer(Protocol):
    """Contract for platform/architecture/binary analyzers (Windows PE/COFF, x64, future OS/ABI)."""

    component_id: str
    display_name: str

    def get_rules(self) -> list[RuleDefinition]:
        """Return rule definitions owned by this platform analyzer."""
        ...

    def analyze(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        """Analyze platform APIs, binary formats, ABI, and architecture constraints."""
        ...
