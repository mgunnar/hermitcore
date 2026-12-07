"""Master report writer coordinating JSON, CSV, DOT/Mermaid, Markdown, and Phase Instructions."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Callable

from hermitcore.analyzers.suppressions import build_baseline_snapshot_payload
from hermitcore.config import AuditConfig
from hermitcore.graph.exporters import write_graph_exports
from hermitcore.history import summarize_audit_dir, update_project_history_json
from hermitcore.i18n import t as _t
from hermitcore.models.audit import AuditResult
from hermitcore.reporting.agent_tasks import export_agent_tasks_for_audit_dir
from hermitcore.reporting.csv_report import write_csv_reports
from hermitcore.reporting.html_report import export_html_for_audit_dir
from hermitcore.reporting.json_report import write_json_reports
from hermitcore.reporting.markdown import synthesize_roadmap_and_questions, write_markdown_reports
from hermitcore.reporting.patch_suggestions import write_suggested_patches
from hermitcore.rules import LoadedCatalog
from hermitcore.util.safe_paths import validate_output_outside_roots


def write_all_reports(
    run_dir: Path,
    audited_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
    logger: logging.Logger,
    on_progress: Callable[[str, str, float], None] | None = None,
) -> None:
    """Synthesize roadmap/unresolved questions and emit all output artifacts."""
    loc = config.report_language

    def _prog(stage: str, msg: str, pct: float) -> None:
        if on_progress is not None:
            on_progress(stage, msg, pct)

    _prog("reports_json", _t("progress.reports_json", locale=loc), 0.87)
    synthesize_roadmap_and_questions(config=config, result=result)
    logger.debug("Writing canonical JSON artifacts...")
    write_json_reports(run_dir, audited_roots, config, catalog, result)
    # Wave 3: Emit ready-to-use baseline snapshot JSON & read-only suggested `.diff` patches inside run_dir
    try:
        root_for_base = Path(result.metadata.root_path).resolve(strict=False) if result.metadata.root_path else audited_roots[0]
        base_payload = build_baseline_snapshot_payload(result, root_for_base, anonymize_paths=config.anonymize_paths)
        base_path = run_dir / "inventory" / "baseline_snapshot.json"
        validate_output_outside_roots(base_path, audited_roots)
        base_path.write_text(json.dumps(base_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:
        logger.warning("Could not write baseline_snapshot.json: %s", exc)
    try:
        patch_sum = write_suggested_patches(run_dir, audited_roots, config, result)
        if patch_sum.files_patched > 0:
            logger.info(
                "Generated read-only suggested patches (%d file(s), %d hunk(s)) at %s",
                patch_sum.files_patched,
                patch_sum.hunks_applied,
                patch_sum.diff_path,
            )
    except Exception as exc:
        logger.warning("Could not write suggested_fixes.diff: %s", exc)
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
    _prog("reports_csv_graph", _t("progress.reports_csv_graph", locale=loc), 0.90)
    logger.debug("Writing CSV inventories...")
    write_csv_reports(run_dir, audited_roots, result)
    logger.debug("Writing DOT and Mermaid dependency graphs...")
    write_graph_exports(run_dir, audited_roots, result)
    _prog("reports_markdown", _t("progress.reports_markdown", locale=loc), 0.93)
    logger.debug("Writing Markdown reports and phased instructions...")
    write_markdown_reports(run_dir, audited_roots, config, catalog, result)
    try:
        agent_pack = export_agent_tasks_for_audit_dir(
            audit_dir=run_dir,
            mode="roadmap",
            audited_roots=audited_roots,
        )
        logger.info(
            "Exported %d AI agent task(s) (%d parallel-safe) into %s",
            agent_pack.total_tasks,
            agent_pack.parallel_safe_count,
            agent_pack.output_dir,
        )
    except Exception as exc:
        logger.warning("Could not write agent_tasks pack: %s", exc)
    _prog("reports_html", _t("progress.reports_html", locale=loc), 0.96)
    logger.debug("Writing interactive offline HTML report...")
    html_path = export_html_for_audit_dir(audit_dir=run_dir, audited_roots=audited_roots)
    logger.info("Exported interactive HTML report to %s", html_path)
    if config.generate_pdf:
        from hermitcore.reporting.pdf_report import export_pdfs_for_audit_dir

        _prog("reports_pdf", _t("progress.reports_pdf", locale=loc), 0.98)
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
