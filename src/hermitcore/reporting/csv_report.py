"""CSV report emitters for human-reviewable inventories and findings."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Iterable

from hermitcore.models.audit import AuditResult
from hermitcore.util.safe_paths import atomic_write_text


def _render_csv(headers: list[str], rows: Iterable[list[object]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow(["" if v is None else str(v) for v in row])
    return buf.getvalue()


def write_csv_reports(
    run_dir: Path,
    audited_roots: list[Path],
    result: AuditResult,
) -> None:
    """Write CSV inventories (solutions, projects, files, dependencies, unresolved, findings)."""
    sol_csv = _render_csv(
        [
            "solution_id",
            "name",
            "path",
            "format_version",
            "visual_studio_label",
            "project_count",
            "declared_configurations",
            "encoding_used",
            "parse_status",
            "warnings_count",
        ],
        (
            [
                s.id,
                s.name,
                s.path,
                s.format_version,
                s.visual_studio_label,
                len([p for p in s.projects if p.entry_kind != "solution_folder"]),
                ";".join(s.declared_configurations),
                s.encoding_used,
                s.parse_status,
                len(s.parse_warnings),
            ]
            for s in result.solutions
        ),
    )
    atomic_write_text(run_dir, "inventory/solutions.csv", sol_csv, audited_roots)

    proj_csv = _render_csv(
        [
            "project_id",
            "name",
            "path",
            "project_guid",
            "project_format",
            "project_type",
            "toolset",
            "platforms",
            "declared_configurations",
            "runtime_library",
            "character_set",
            "use_of_mfc",
            "solutions_count",
            "solutions_using_it",
            "source_count",
            "header_count",
            "parse_status",
            "unresolved_macros",
        ],
        (
            [
                p.id,
                p.name,
                p.path,
                p.project_guid,
                p.project_format,
                p.project_type,
                p.toolset,
                ";".join(p.platforms),
                ";".join(p.declared_configurations),
                p.runtime_library,
                p.character_set,
                p.use_of_mfc,
                len(p.solutions_using_it),
                ";".join(u.solution_name for u in p.solutions_using_it),
                len(p.source_files),
                len(p.header_files),
                p.parse_status,
                ";".join(p.unresolved_macros),
            ]
            for p in result.projects
        ),
    )
    atomic_write_text(run_dir, "inventory/projects.csv", proj_csv, audited_roots)

    files_csv = _render_csv(
        [
            "relative_path",
            "path",
            "category",
            "extension",
            "size_bytes",
            "status",
            "encoding_used",
            "encoding_replaced",
            "owning_projects",
            "sha256",
        ],
        (
            [
                f.relative_path,
                f.path,
                f.category,
                f.extension,
                f.size_bytes,
                f.status,
                f.encoding_used,
                f.encoding_replaced,
                ";".join(f.owning_projects),
                f.sha256,
            ]
            for f in result.discovered_files
        ),
    )
    atomic_write_text(run_dir, "inventory/files.csv", files_csv, audited_roots)

    deps_csv = _render_csv(
        [
            "edge_id",
            "source_id",
            "target_id",
            "unresolved_target",
            "edge_type",
            "resolution_status",
            "confidence",
            "context",
            "evidence_path",
            "line_start",
            "line_end",
        ],
        (
            [
                e.edge_id,
                e.source_id,
                e.target_id or "",
                e.unresolved_target or "",
                e.edge_type,
                e.resolution_status,
                e.confidence,
                e.context,
                e.evidence_path,
                e.line_start or "",
                e.line_end or "",
            ]
            for e in result.dependency_edges
        ),
    )
    atomic_write_text(run_dir, "inventory/dependencies.csv", deps_csv, audited_roots)

    unres_csv = _render_csv(
        [
            "source_id",
            "source_path",
            "reference_type",
            "raw_reference",
            "context",
            "line_number",
            "possible_causes",
        ],
        (
            [
                u.source_id,
                u.source_path,
                u.reference_type,
                u.raw_reference,
                u.context,
                u.line_number or "",
                u.possible_causes,
            ]
            for u in result.unresolved_references
        ),
    )
    atomic_write_text(run_dir, "inventory/unresolved_references.csv", unres_csv, audited_roots)

    findings_csv = _render_csv(
        [
            "finding_id",
            "rule_id",
            "severity",
            "confidence",
            "status",
            "category",
            "title",
            "affected_projects",
            "affected_solutions",
            "origin_component",
            "origin_dimension",
            "primary_evidence_path",
            "primary_evidence_line",
            "recommendation",
        ],
        (
            [
                f.finding_id,
                f.rule_id,
                f.severity,
                f.confidence,
                f.status,
                f.category,
                f.title,
                ";".join(f.affected_projects),
                ";".join(f.affected_solutions),
                f.origin_component,
                f.origin_dimension,
                f.evidence[0].path if f.evidence else "",
                f.evidence[0].line_start if (f.evidence and f.evidence[0].line_start) else "",
                f.recommendation,
            ]
            for f in result.findings
        ),
    )
    atomic_write_text(run_dir, "findings/findings.csv", findings_csv, audited_roots)
