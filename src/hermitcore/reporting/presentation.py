"""Technology-agnostic presentation models feeding PDF and consolidated reports without coupling to plugins/languages."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from hermitcore.config import AuditConfig
from hermitcore.history import filter_comparable_runs, list_audit_runs
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import VALID_FINDING_CONFIDENCES, VALID_SEVERITIES
from hermitcore.reporting.presentation_chapters import (
    append_executive_summary_chapter,
    append_inventory_chapter,
    append_architecture_chapter,
    append_dimensions_chapter,
    append_findings_chapter,
    append_roadmap_chapter,
    append_coverage_chapter,
    append_history_chapter,
)
from hermitcore.reporting.presentation_models import (
    AuditReportDocument,
    ChartSpec,
    KpiCard,
    PresentationBlock,
    ReportChapter,
    VALID_REPORT_VIEWS,
    _SEV_COLORS,
    _anon,
    _read_json_safe,
)

__all__ = [
    "VALID_REPORT_VIEWS",
    "KpiCard",
    "ChartSpec",
    "PresentationBlock",
    "ReportChapter",
    "AuditReportDocument",
    "build_presentation_from_data",
    "build_presentation_from_result",
    "build_presentation_from_audit_dir",
]


def build_presentation_from_data(
    *,
    meta: dict[str, Any],
    coverage: dict[str, Any],
    inventory: dict[str, Any],
    findings_payload: dict[str, Any],
    view: str = "full",
    anonymize: bool = False,
    history_runs: list[dict[str, Any]] | None = None,
) -> AuditReportDocument:
    """Build an adaptive, technology-agnostic `AuditReportDocument` from canonical JSON dictionaries."""
    if view not in VALID_REPORT_VIEWS:
        raise ValueError(f"Invalid report view '{view}'. Expected one of {VALID_REPORT_VIEWS}.")

    audit_id = str(meta.get("audit_id", "n/a"))
    tool_name = str(meta.get("tool_name", "hermitcore"))
    tool_ver = str(meta.get("tool_version", "0.1.0"))
    root_raw = str(meta.get("root_path", ""))
    root_path = Path(root_raw) if root_raw else None
    disp_root = _anon(root_raw, root_path, anonymize) or "n/a"
    partial = bool(coverage.get("partial_audit", False))
    status_label = "PARCIAL (verificar lacunas de cobertura)" if partial else "COMPLETO (escopo estático)"

    solutions: list[dict[str, Any]] = inventory.get("solutions", []) or []
    projects: list[dict[str, Any]] = inventory.get("projects", []) or []
    edges: list[dict[str, Any]] = inventory.get("dependencies", []) or []
    cycles: list[list[str]] = inventory.get("graph_cycles", []) or []
    include_cycles: list[list[str]] = inventory.get("include_cycles", []) or []
    impact_by_node: dict[str, dict[str, Any]] = inventory.get("impact_by_node", {}) or {}
    unresolved_refs: list[dict[str, Any]] = inventory.get("unresolved_references", []) or []
    component_sections: list[dict[str, Any]] = inventory.get("component_sections", []) or []
    roadmap_tasks: list[dict[str, Any]] = inventory.get("roadmap_tasks", []) or []
    unresolved_questions: list[dict[str, Any]] = inventory.get("unresolved_questions", []) or []
    arch_matrix: list[dict[str, Any]] = inventory.get("arch_compatibility_matrix", []) or []
    findings: list[dict[str, Any]] = findings_payload.get("findings", []) or []

    sev_counts = {s: 0 for s in VALID_SEVERITIES}
    conf_counts = {c: 0 for c in VALID_FINDING_CONFIDENCES}
    dim_counts: dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity", "Informational"))
        c = str(f.get("confidence", "Low"))
        d = str(f.get("origin_dimension", "core"))
        sev_counts[s] = sev_counts.get(s, 0) + 1
        conf_counts[c] = conf_counts.get(c, 0) + 1
        dim_counts[d] = dim_counts.get(d, 0) + 1

    view_titles = {
        "full": "Relatório Completo de Auditoria Técnica",
        "executive": "Relatório Executivo de Auditoria Técnica",
        "technical": "Relatório Técnico de Engenharia e Arquitetura",
    }

    doc = AuditReportDocument(
        title=view_titles[view],
        subtitle="Auditoria Estática de Arquitetura, Dependências, Compatibilidade e Modernização",
        view=view,
        audit_id=audit_id,
        tool_label=f"{tool_name} v{tool_ver}",
        generated_at=str(meta.get("completed_at_local", meta.get("started_at_local", "n/a"))),
        scope_label=disp_root,
        status_label=status_label,
        config_hash=str(meta.get("config_hash", "n/a")),
        catalog_label=f"ruleset v{meta.get('ruleset_version', '1.0.0')} / kb v{meta.get('knowledge_base_version', '1.0.0')}",
        disclaimer=(
            "AVISO METODOLÓGICO: Auditoria estática, offline e somente leitura. Nenhum arquivo analisado foi alterado "
            "nem compilado. Valores numéricos refletem exclusivamente os dados coletados; faixas de esforço e itens "
            "classificados como inferência ou não determinados exigem validação humana."
        ),
        metadata_rows=[
            ["ID da Auditoria", audit_id],
            ["Ferramenta", f"{tool_name} v{tool_ver}"],
            ["Visão do Relatório", view.capitalize()],
            ["Escopo Analisado", disp_root],
            ["Data / Hora Local", str(meta.get("completed_at_local", meta.get("started_at_local", "n/a")))],
            ["Duração", f"{float(meta.get('duration_seconds', 0.0) or 0.0):.2f}s"],
            ["Catálogo / KB", f"ruleset v{meta.get('ruleset_version', '1.0.0')} / kb v{meta.get('knowledge_base_version', '1.0.0')}"],
            ["Hash de Configuração", str(meta.get("config_hash", "n/a"))],
            ["Status da Execução", status_label],
        ],
    )
    mig = meta.get("migration_profile")
    if isinstance(mig, dict) and mig:
        src_l = str(mig.get("source_language", "auto"))
        tgt_l = str(mig.get("target_language", "same"))
        src_s = str(mig.get("source_standard", "auto"))
        tgt_s = str(mig.get("target_standard", "auto"))
        mode_s = str(mig.get("mode", "upgrade"))
        if tgt_l not in ("", "same", "auto") and tgt_l.lower() != src_l.lower():
            mig_label = f"{src_l} ({src_s}) -> {tgt_l} ({tgt_s}) [{mode_s}]"
        else:
            mig_label = f"{src_l}: {src_s} -> {tgt_s} [{mode_s}]"
        doc.metadata_rows.append(["Perfil de Migração", mig_label])

    detected_sections = append_executive_summary_chapter(doc=doc, component_sections=component_sections, coverage=coverage, findings=findings, inventory=inventory, meta=meta, projects=projects, sev_counts=sev_counts, solutions=solutions)
    append_inventory_chapter(doc=doc, anonymize=anonymize, projects=projects, root_path=root_path, solutions=solutions)
    append_architecture_chapter(doc=doc, anonymize=anonymize, arch_matrix=arch_matrix, cycles=cycles, edges=edges, impact_by_node=impact_by_node, include_cycles=include_cycles, root_path=root_path, view=view)
    append_dimensions_chapter(doc=doc, detected_sections=detected_sections, dim_counts=dim_counts, view=view)
    append_findings_chapter(doc=doc, anonymize=anonymize, findings=findings, root_path=root_path, view=view)
    append_roadmap_chapter(doc=doc, roadmap_tasks=roadmap_tasks, view=view)
    append_coverage_chapter(doc=doc, component_sections=component_sections, coverage=coverage, unresolved_questions=unresolved_questions, unresolved_refs=unresolved_refs)
    append_history_chapter(doc=doc, anonymize=anonymize, history_runs=history_runs)

    return doc


def build_presentation_from_result(
    result: AuditResult,
    config: AuditConfig | None = None,
    view: str = "full",
    output_parent: Path | None = None,
) -> AuditReportDocument:
    """Build `AuditReportDocument` directly from an in-memory `AuditResult`."""
    inventory = {
        "solutions": [s.to_dict() for s in result.solutions],
        "projects": [p.to_dict() for p in result.projects],
        "dependencies": [e.to_dict() for e in result.dependency_edges],
        "impact_by_node": {k: v.to_dict() for k, v in result.impact_by_node.items()},
        "graph_cycles": result.graph_cycles,
        "include_cycles": result.include_cycles,
        "unresolved_references": [u.to_dict() for u in result.unresolved_references],
        "arch_compatibility_matrix": [m.to_dict() for m in result.arch_compatibility_matrix],
        "roadmap_tasks": [t.to_dict() for t in result.roadmap_tasks],
        "unresolved_questions": [q.to_dict() for q in result.unresolved_questions],
        "component_sections": [s.to_dict() for s in result.component_sections],
    }
    findings_payload = {
        "findings_count": len(result.findings),
        "findings": [f.to_dict() for f in result.findings],
    }
    hist_all = list(reversed(list_audit_runs(output_parent))) if output_parent else []
    hist_comp, _ = filter_comparable_runs(
        hist_all,
        project_slug=result.metadata.project_slug,
        project_name=result.metadata.project_name,
        root_path=result.metadata.root_path,
        profile_hash=result.metadata.analysis_profile_hash,
        fallback_config_hash=result.metadata.config_hash,
    )
    hist = [r.to_dict() for r in reversed(hist_comp)]
    anonymize = bool(config.anonymize_paths) if config else bool(result.metadata.anonymize_paths)
    return build_presentation_from_data(
        meta=result.metadata.to_dict(),
        coverage=result.coverage.to_dict(),
        inventory=inventory,
        findings_payload=findings_payload,
        view=view,
        anonymize=anonymize,
        history_runs=hist,
    )


def build_presentation_from_audit_dir(
    audit_dir: Path,
    view: str = "full",
) -> AuditReportDocument:
    """Build `AuditReportDocument` from canonical JSON files inside an existing `analysis-*` or `audit_*` directory."""
    meta = _read_json_safe(audit_dir / "metadata" / "audit_metadata.json")
    coverage = _read_json_safe(audit_dir / "metadata" / "coverage.json")
    inventory = _read_json_safe(audit_dir / "inventory" / "inventory.json")
    findings_payload = _read_json_safe(audit_dir / "findings" / "findings.json")
    hist_all = list(reversed(list_audit_runs(audit_dir.parent))) if audit_dir.parent.is_dir() else []
    hist_comp, _ = filter_comparable_runs(
        hist_all,
        project_slug=str(meta.get("project_slug", "")),
        project_name=str(meta.get("project_name", "")),
        root_path=str(meta.get("root_path", "")),
        profile_hash=str(meta.get("analysis_profile_hash", "")),
        fallback_config_hash=str(meta.get("config_hash", "")),
    )
    hist = [r.to_dict() for r in reversed(hist_comp)]
    anonymize = bool(meta.get("anonymize_paths", False))
    return build_presentation_from_data(
        meta=meta,
        coverage=coverage,
        inventory=inventory,
        findings_payload=findings_payload,
        view=view,
        anonymize=anonymize,
        history_runs=hist,
    )
