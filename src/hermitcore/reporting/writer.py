"""Master report writer coordinating JSON, CSV, DOT/Mermaid, Markdown, and Phase Instructions."""

from __future__ import annotations

import logging
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.graph.exporters import write_graph_exports
from hermitcore.history import summarize_audit_dir, update_project_history_json
from hermitcore.models.audit import AuditResult
from hermitcore.reporting.csv_report import write_csv_reports
from hermitcore.reporting.html_report import export_html_for_audit_dir
from hermitcore.reporting.json_report import write_json_reports
from hermitcore.reporting.markdown import synthesize_roadmap_and_questions, write_markdown_reports
from hermitcore.rules import LoadedCatalog


def write_all_reports(
    run_dir: Path,
    audited_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
    logger: logging.Logger,
) -> None:
    """Synthesize roadmap/unresolved questions and emit all output artifacts."""
    synthesize_roadmap_and_questions(config=config, result=result)
    logger.debug("Writing canonical JSON artifacts...")
    write_json_reports(run_dir, audited_roots, config, catalog, result)
    logger.debug("Updating project-level history JSON...")
    try:
        proj_hist = update_project_history_json(
            run_dir.parent,
            audited_roots,
            summarize_audit_dir(run_dir),
        )
        logger.debug("Updated project history JSON at %s", proj_hist)
    except Exception as exc:
        logger.warning("Could not update project_history.json: %s", exc)
    logger.debug("Writing CSV inventories...")
    write_csv_reports(run_dir, audited_roots, result)
    logger.debug("Writing DOT and Mermaid dependency graphs...")
    write_graph_exports(run_dir, audited_roots, result)
    logger.debug("Writing Markdown reports and phased instructions...")
    write_markdown_reports(run_dir, audited_roots, config, catalog, result)
    logger.debug("Writing interactive offline HTML report...")
    html_path = export_html_for_audit_dir(audit_dir=run_dir, audited_roots=audited_roots)
    logger.info("Exported interactive HTML report to %s", html_path)
    if config.generate_pdf:
        from hermitcore.reporting.pdf_report import export_pdfs_for_audit_dir

        logger.debug("Exporting PDF reports (mode=%s, view=%s)...", config.pdf_mode, config.pdf_view)
        pdfs = export_pdfs_for_audit_dir(
            audit_dir=run_dir,
            mode=config.pdf_mode,
            view=config.pdf_view,
            audited_roots=audited_roots,
            result=result,
            config=config,
        )
        logger.info("Exported %d PDF report(s) into %s", len(pdfs), run_dir / "pdf")
