"""Makefile / NMake build system integration."""

from __future__ import annotations

from pathlib import Path

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.discovery.build_script_parser import parse_makefile_basic
from hermitcore.models.audit import ComponentSection, DiscoveredFile
from hermitcore.models.project import Project
from hermitcore.util.safe_paths import canonical_key


class MakefileBuildIntegration:
    """Static build integration for `Makefile`, `.mak`, and `.mk` build files."""

    component_id = "build.makefile"
    display_name = "Makefile / NMake"

    def discover_projects(
        self,
        context: AnalysisContext,
        scan_by_category: dict[str, list[DiscoveredFile]],
        projects_by_canon: dict[str, Project],
    ) -> None:
        config = context.config
        max_text_bytes = int(config.max_file_size_mb * 1024 * 1024)
        for mdf in scan_by_category.get("makefile", []):
            if mdf.status != "skipped_too_large":
                m_path = Path(mdf.path)
                m_canon = canonical_key(m_path)
                if m_canon not in projects_by_canon:
                    projects_by_canon[m_canon] = parse_makefile_basic(
                        m_path, max_text_bytes, config.fallback_encoding
                    )

    def analyze_build_settings(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        make_projs = [p for p in context.result.projects if p.project_format == "makefile"]
        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="build_system",
                display_name=self.display_name,
                summary=(
                    f"Catalogados {len(make_projs)} arquivo(s) Makefile/NMake de forma estática."
                    if make_projs
                    else "Nenhum Makefile detectado."
                ),
                detected=bool(make_projs),
                metrics={"makefile_projects": len(make_projs)},
                limitations=[
                    "Parser básico de Makefiles extrai flags `-I` e bibliotecas sem executar `make`/`nmake` nem expandir regras condicionais.",
                ],
            )
        )
