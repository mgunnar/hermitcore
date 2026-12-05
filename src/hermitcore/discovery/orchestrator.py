"""Discovery stage orchestrator: scanning, parsing, canonical deduplication, and identity findings."""

from __future__ import annotations

import logging
from pathlib import Path

from hermitcore.build_systems import (
    CMakeBuildIntegration,
    MakefileBuildIntegration,
    VisualStudioBuildIntegration,
)
from hermitcore.config import AuditConfig
from hermitcore.core.contracts import AnalysisContext, BuildIntegration
from hermitcore.discovery.scanner import scan_workspace
from hermitcore.models.audit import AuditResult, DiscoveredFile, UnresolvedReference
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project
from hermitcore.rules import LoadedCatalog
from hermitcore.util.safe_paths import canonical_key


def _parse_project_by_path(
    proj_path: Path,
    primary_root: Path,
    authorized_roots: list[Path],
    config: AuditConfig,
    solution_path: Path | None,
    max_bytes: int,
) -> Project:
    """Backward-compatible wrapper delegating project parsing to VisualStudioBuildIntegration."""
    ctx = AnalysisContext(
        root=primary_root,
        authorized_roots=authorized_roots,
        config=config,
        catalog=LoadedCatalog("1.0.0", "1.0", "1.0.0", {}, {}),
        result=AuditResult(metadata=None, coverage=None),  # type: ignore[arg-type]
        logger=logging.getLogger("hermitcore"),
    )
    return VisualStudioBuildIntegration()._parse_project(proj_path, ctx, solution_path, max_bytes)


def run_discovery_stage(
    root: Path,
    authorized_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
    logger: logging.Logger,
    build_integrations: list[BuildIntegration] | None = None,
) -> None:
    """Execute recursive workspace discovery via registered build integrations and project deduplication."""
    scan_out = scan_workspace(root, authorized_roots, config, result.coverage, logger)
    result.discovered_files = scan_out.files
    result.excluded_entries = scan_out.excluded

    file_by_canon: dict[str, DiscoveredFile] = {
        canonical_key(f.path): f for f in result.discovered_files
    }

    integrations = build_integrations if build_integrations is not None else [
        VisualStudioBuildIntegration(),
        CMakeBuildIntegration(),
        MakefileBuildIntegration(),
    ]
    ctx = AnalysisContext(
        root=root,
        authorized_roots=authorized_roots,
        config=config,
        catalog=catalog,
        result=result,
        logger=logger,
    )
    projects_by_canon: dict[str, Project] = {}
    for integration in integrations:
        integration.discover_projects(ctx, scan_out.by_category, projects_by_canon)

    # 4. Finalize project list, link project-to-project references, update file statuses & coverage
    result.projects = sorted(projects_by_canon.values(), key=lambda p: (p.name.lower(), p.canonical_path))
    guid_to_projects: dict[str, list[Project]] = {}
    name_to_projects: dict[str, list[Project]] = {}

    for proj in result.projects:
        result.coverage.projects_total += 1
        if proj.project_guid:
            guid_to_projects.setdefault(proj.project_guid.upper(), []).append(proj)
        name_to_projects.setdefault(proj.name.lower(), []).append(proj)

        pdf = file_by_canon.get(proj.canonical_path)
        if proj.parse_status == "ok":
            result.coverage.projects_ok += 1
            if pdf and pdf.status == "discovered_only":
                pdf.status = "analyzed"
                pdf.encoding_used = proj.encoding_used
                pdf.encoding_replaced = proj.encoding_replaced
                result.coverage.files_analyzed += 1
        elif proj.parse_status == "unsupported":
            result.coverage.projects_unsupported += 1
        else:
            result.coverage.projects_partial_or_failed += 1
            result.coverage.partial_audit = True
            if pdf:
                pdf.status = "parse_failed"
                result.coverage.files_parse_failed += 1

        # Associate owned source/header/resource files with this project
        for entry in (*proj.source_files, *proj.header_files, *proj.resource_files):
            if entry.resolved_path and entry.exists_on_disk:
                f_canon = canonical_key(entry.resolved_path)
                owned_df = file_by_canon.get(f_canon)
                if owned_df:
                    if proj.name not in owned_df.owning_projects:
                        owned_df.owning_projects.append(proj.name)
                    if proj.id not in owned_df.owning_project_ids:
                        owned_df.owning_project_ids.append(proj.id)
            elif not entry.exists_on_disk:
                result.unresolved_references.append(
                    UnresolvedReference(
                        source_id=proj.id,
                        source_path=proj.path,
                        reference_type=f"project_{entry.role}_file",
                        raw_reference=entry.raw_path,
                        context=proj.name,
                        line_number=entry.line_number,
                        possible_causes="Listed in project XML but file not found on disk.",
                    )
                )

    # Link ProjectReferenceEntry target_project_id by canonical path or unambiguous GUID
    for proj in result.projects:
        for pref in proj.project_references:
            if pref.resolved_path:
                target = projects_by_canon.get(canonical_key(pref.resolved_path))
                if target:
                    pref.target_project_id = target.id
                    pref.resolution_status = "resolved"
                    continue
            if pref.referenced_guid:
                candidates = guid_to_projects.get(pref.referenced_guid.upper(), [])
                if len(candidates) == 1:
                    pref.target_project_id = candidates[0].id
                    pref.resolution_status = "resolved"
                elif len(candidates) > 1:
                    pref.resolution_status = "ambiguous"

    # 5. Emit identity findings: PROJ-DUP-GUID and PROJ-DUP-NAME
    _emit_identity_findings(guid_to_projects, name_to_projects, catalog, result)

    # Recompute files_discovered_only accurately
    result.coverage.files_discovered_only = sum(
        1 for f in result.discovered_files if f.status == "discovered_only"
    )
    logger.info(
        "Discovery completed: %d solutions, %d unique projects, %d discovered files",
        len(result.solutions),
        len(result.projects),
        len(result.discovered_files),
    )


def _emit_identity_findings(
    guid_to_projects: dict[str, list[Project]],
    name_to_projects: dict[str, list[Project]],
    catalog: LoadedCatalog,
    result: AuditResult,
) -> None:
    if catalog.is_enabled("PROJ-DUP-GUID"):
        rule = catalog.get_rule("PROJ-DUP-GUID")
        assert rule is not None
        for guid, projs in sorted(guid_to_projects.items()):
            if len(projs) > 1:
                fid = f"F-ID-{len(result.findings) + 1:04d}"
                sols = sorted({u.solution_name for p in projs for u in p.solutions_using_it})
                result.findings.append(
                    Finding(
                        finding_id=fid,
                        rule_id=rule.rule_id,
                        title=f"{rule.title}: {guid}",
                        description=(
                            f"GUID {guid} is shared by {len(projs)} distinct canonical projects: "
                            + ", ".join(p.path for p in projs)
                        ),
                        category=rule.category,
                        severity=rule.effective_severity,
                        confidence=rule.default_confidence,
                        status="Confirmed",
                        evidence=[
                            EvidenceItem(
                                path=p.path,
                                line_start=1,
                                line_end=1,
                                snippet=f"ProjectGUID={guid} Name={p.name}",
                                property_name="ProjectGUID",
                            )
                            for p in projs
                        ],
                        affected_projects=[p.name for p in projs],
                        affected_project_ids=[p.id for p in projs],
                        affected_solutions=sols,
                        impact="Ambiguous GUID references in .sln ProjectDependencies or MSBuild project references.",
                        recommendation=rule.investigation_guidance,
                        false_positive_notes=rule.false_positives,
                        origin_component="core.discovery",
                        origin_dimension="core",
                    )
                )

    if catalog.is_enabled("PROJ-DUP-NAME"):
        rule = catalog.get_rule("PROJ-DUP-NAME")
        assert rule is not None
        for _name_l, projs in sorted(name_to_projects.items()):
            if len(projs) > 1:
                fid = f"F-ID-{len(result.findings) + 1:04d}"
                sols = sorted({u.solution_name for p in projs for u in p.solutions_using_it})
                result.findings.append(
                    Finding(
                        finding_id=fid,
                        rule_id=rule.rule_id,
                        title=f"{rule.title}: '{projs[0].name}'",
                        description=(
                            f"Project name '{projs[0].name}' appears in {len(projs)} distinct directories; "
                            "kept separate by canonical path."
                        ),
                        category=rule.category,
                        severity=rule.effective_severity,
                        confidence=rule.default_confidence,
                        status="Confirmed",
                        evidence=[
                            EvidenceItem(
                                path=p.path,
                                line_start=1,
                                line_end=1,
                                snippet=f"Name={p.name}",
                                property_name="Name",
                            )
                            for p in projs
                        ],
                        affected_projects=[p.name for p in projs],
                        affected_project_ids=[p.id for p in projs],
                        affected_solutions=sols,
                        impact="Potential human confusion or output target filename collision if built into a shared directory.",
                        recommendation=rule.investigation_guidance,
                        false_positive_notes=rule.false_positives,
                        origin_component="core.discovery",
                        origin_dimension="core",
                    )
                )
