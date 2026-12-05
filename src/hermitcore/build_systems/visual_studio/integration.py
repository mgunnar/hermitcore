"""Visual Studio / MSBuild build integration (.sln, .vcproj/.vsprops, .vcxproj, build settings)."""

from __future__ import annotations

from pathlib import Path

from hermitcore.analyzers.build_settings import run_build_settings_analysis
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.discovery.build_script_parser import create_non_cpp_project_stub
from hermitcore.discovery.path_resolver import MacroContext, resolve_filesystem_reference
from hermitcore.discovery.solution_parser import parse_solution_file
from hermitcore.discovery.vcproj_parser import parse_vcproj_file
from hermitcore.discovery.vcxproj_parser import parse_vcxproj_file
from hermitcore.models.audit import ComponentSection, DiscoveredFile, UnresolvedReference
from hermitcore.models.project import Project, SolutionUsageContext
from hermitcore.util.safe_paths import canonical_key, is_subpath_or_equal


class VisualStudioBuildIntegration:
    """Build integration owning Visual Studio solutions, `.vcproj`/`.vcxproj` parsing, and MSBuild settings audits."""

    component_id = "build.visual_studio"
    display_name = "Visual Studio / MSBuild"

    def _parse_project(
        self,
        proj_path: Path,
        context: AnalysisContext,
        solution_path: Path | None,
        max_bytes: int,
    ) -> Project:
        ext = proj_path.suffix.lower()
        cfg = context.config
        if ext == ".vcproj":
            proj = parse_vcproj_file(
                proj_path,
                primary_root=context.root,
                authorized_roots=context.authorized_roots,
                path_aliases=cfg.path_aliases,
                solution_path=solution_path,
                max_bytes=max_bytes,
                fallback_encoding=cfg.fallback_encoding,
            )
        elif ext == ".vcxproj":
            proj = parse_vcxproj_file(
                proj_path,
                primary_root=context.root,
                authorized_roots=context.authorized_roots,
                path_aliases=cfg.path_aliases,
                solution_path=solution_path,
                max_bytes=max_bytes,
                fallback_encoding=cfg.fallback_encoding,
            )
        else:
            proj = create_non_cpp_project_stub(proj_path)

        proj.is_external = not is_subpath_or_equal(proj_path, context.root)
        return proj

    def discover_projects(
        self,
        context: AnalysisContext,
        scan_by_category: dict[str, list[DiscoveredFile]],
        projects_by_canon: dict[str, Project],
    ) -> None:
        config = context.config
        result = context.result
        max_text_bytes = int(config.max_file_size_mb * 1024 * 1024)

        # 1. Parse all discovered .sln files
        for sln_df in scan_by_category.get("solution", []):
            if sln_df.status == "skipped_too_large":
                result.coverage.partial_audit = True
                continue
            sln_path = Path(sln_df.path)
            sol = parse_solution_file(
                sln_path, max_bytes=max_text_bytes, fallback_encoding=config.fallback_encoding
            )
            sln_df.encoding_used = sol.encoding_used
            sln_df.encoding_replaced = sol.encoding_replaced
            if sol.parse_status == "failed":
                sln_df.status = "parse_failed"
                result.coverage.files_parse_failed += 1
                result.coverage.solutions_partial_or_failed += 1
                result.coverage.partial_audit = True
            else:
                sln_df.status = "analyzed"
                result.coverage.files_analyzed += 1
                if sol.parse_status == "ok":
                    result.coverage.solutions_ok += 1
                else:
                    result.coverage.solutions_partial_or_failed += 1
                    result.coverage.partial_audit = True

            result.solutions.append(sol)
            result.coverage.solutions_total += 1

            sln_ctx = MacroContext(
                primary_root=context.root,
                authorized_roots=context.authorized_roots,
                path_aliases=config.path_aliases,
                solution_path=sln_path,
            )
            for pref in sol.projects:
                if pref.entry_kind == "solution_folder":
                    continue
                rv = resolve_filesystem_reference(pref.raw_path, sln_path.parent, sln_ctx)
                pref.resolved_path = rv.resolved
                if rv.status in ("resolved", "external_authorized") and rv.resolved:
                    pref.resolution_status = (
                        "resolved" if rv.status == "resolved" else "external_authorized"
                    )
                    p_path = Path(rv.resolved)
                    p_canon = canonical_key(p_path)
                    if p_canon not in projects_by_canon:
                        proj = self._parse_project(p_path, context, sln_path, max_text_bytes)
                        projects_by_canon[p_canon] = proj
                    else:
                        proj = projects_by_canon[p_canon]
                    pref.project_id = proj.id
                    proj.solutions_using_it.append(
                        SolutionUsageContext(
                            solution_id=sol.id,
                            solution_path=sol.path,
                            solution_name=sol.name,
                            declared_guid_in_sln=pref.project_guid,
                            declared_name_in_sln=pref.name,
                            config_mappings=pref.config_mappings,
                        )
                    )
                else:
                    pref.resolution_status = (
                        "external_unauthorized"
                        if rv.status == "external_unauthorized"
                        else "unresolved"
                    )
                    result.unresolved_references.append(
                        UnresolvedReference(
                            source_id=sol.id,
                            source_path=sol.path,
                            reference_type="solution_project",
                            raw_reference=pref.raw_path,
                            context=sol.name,
                            line_number=pref.line_start,
                            possible_causes=rv.notes or f"Resolution status: {rv.status}",
                        )
                    )

        # 2. Parse standalone/orphan VS projects not referenced by any .sln
        for cat in ("vcproj", "vcxproj", "other_vs_project"):
            for pdf in scan_by_category.get(cat, []):
                if pdf.status == "skipped_too_large":
                    result.coverage.partial_audit = True
                    continue
                p_path = Path(pdf.path)
                p_canon = canonical_key(p_path)
                if p_canon not in projects_by_canon:
                    projects_by_canon[p_canon] = self._parse_project(p_path, context, None, max_text_bytes)

    def analyze_build_settings(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        run_build_settings_analysis(
            catalog=context.catalog,
            result=context.result,
            consolidator=consolidator,
        )

        vs_projs = [p for p in context.result.projects if p.project_format in ("vcproj", "vcxproj")]
        vcproj_cnt = sum(1 for p in vs_projs if p.project_format == "vcproj")
        vcxproj_cnt = sum(1 for p in vs_projs if p.project_format == "vcxproj")
        shared_cnt = sum(1 for p in vs_projs if len(p.solutions_using_it) > 1)
        toolsets = sorted({p.toolset for p in vs_projs if p.toolset and p.toolset != "unknown"})

        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="build_system",
                display_name=self.display_name,
                summary=(
                    f"{len(context.result.solutions)} solução(ões) `.sln`, {vcproj_cnt} projeto(s) `.vcproj` "
                    f"e {vcxproj_cnt} projeto(s) `.vcxproj`; {shared_cnt} projeto(s) compartilhado(s) entre soluções."
                    if (vs_projs or context.result.solutions)
                    else "Nenhuma solução ou projeto Visual Studio (.sln/.vcproj/.vcxproj) detectado."
                ),
                detected=bool(vs_projs or context.result.solutions),
                metrics={
                    "solutions": len(context.result.solutions),
                    "vcproj_projects": vcproj_cnt,
                    "vcxproj_projects": vcxproj_cnt,
                    "shared_projects": shared_cnt,
                    "toolsets": toolsets,
                },
                observed_facts=(
                    [
                        f"Toolsets identificados: {', '.join(toolsets) or 'desconhecido'}.",
                        f"Projetos compartilhados por múltiplas soluções: {shared_cnt}.",
                    ]
                    if vs_projs
                    else []
                ),
                recommendations=(
                    [
                        "Converter projetos `.vcproj` em cópia isolada preservando inicialmente a plataforma atual antes de habilitar x64.",
                        "Alinhar RuntimeLibrary (/MD vs /MT), CharacterSet e IntermediateDirectory exclusivo por projeto/configuração.",
                    ]
                    if vcproj_cnt
                    else []
                ),
                limitations=[
                    "Análise estática de XML MSBuild/VS não executa o motor MSBuild nem avalia funções de propriedade condicionais arbitrárias.",
                ],
            )
        )
