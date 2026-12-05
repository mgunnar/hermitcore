"""CMake build system integration."""

from __future__ import annotations

from pathlib import Path

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.discovery.build_script_parser import parse_cmake_file
from hermitcore.models.audit import ComponentSection, DiscoveredFile
from hermitcore.models.project import Project
from hermitcore.util.safe_paths import canonical_key


class CMakeBuildIntegration:
    """Static build integration for `CMakeLists.txt` projects."""

    component_id = "build.cmake"
    display_name = "CMake"

    def discover_projects(
        self,
        context: AnalysisContext,
        scan_by_category: dict[str, list[DiscoveredFile]],
        projects_by_canon: dict[str, Project],
    ) -> None:
        config = context.config
        max_text_bytes = int(config.max_file_size_mb * 1024 * 1024)
        for cdf in scan_by_category.get("cmake", []):
            if Path(cdf.path).name.lower() == "cmakelists.txt" and cdf.status != "skipped_too_large":
                c_path = Path(cdf.path)
                c_canon = canonical_key(c_path)
                if c_canon not in projects_by_canon:
                    projects_by_canon[c_canon] = parse_cmake_file(
                        c_path,
                        context.root,
                        context.authorized_roots,
                        config.path_aliases,
                        max_text_bytes,
                        config.fallback_encoding,
                    )

    def analyze_build_settings(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        cmake_projs = [p for p in context.result.projects if p.project_format == "cmake"]
        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="build_system",
                display_name=self.display_name,
                summary=(
                    f"Catalogados {len(cmake_projs)} projeto(s) `CMakeLists.txt` de forma estática."
                    if cmake_projs
                    else "Nenhum projeto CMake detectado."
                ),
                detected=bool(cmake_projs),
                metrics={"cmake_projects": len(cmake_projs)},
                limitations=[
                    "Parser estático de CMakeLists.txt extrai comandos principais sem executar o interpretador CMake nem avaliar geradores/variáveis dinâmicas.",
                ],
            )
        )
