"""Explicit audit pipeline orchestrating Discovery -> Graph -> Component Analyzers -> Consolidation -> Reports."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Callable

from hermitcore import __tool_name__, __version__
from hermitcore.analyzers.orchestrator import run_analyzers_stage
from hermitcore.config import AuditConfig
from hermitcore.core.registry import ComponentRegistry, build_default_registry
from hermitcore.discovery.orchestrator import run_discovery_stage
from hermitcore.graph.builder import run_graph_stage
from hermitcore.logging_config import configure_logging
from hermitcore.models.audit import AuditMetadata, AuditResult, CoverageStats
from hermitcore.reporting.writer import write_all_reports
from hermitcore.rules import load_catalog
from hermitcore.util.environment import detect_local_toolchains_passively
from hermitcore.util.safe_paths import validate_output_outside_roots


def create_unique_run_dir(output_parent: Path, audited_roots: list[Path]) -> tuple[str, Path]:
    """Create a unique, non-overwriting `audit_YYYYMMDD_HHMMSS_<id>` directory outside audited roots."""
    validate_output_outside_roots(output_parent, audited_roots)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    short_id = uuid.uuid4().hex[:8]
    audit_id = f"audit_{ts}_{short_id}"
    run_dir = output_parent / audit_id
    validate_output_outside_roots(run_dir, audited_roots)
    run_dir.mkdir(parents=True, exist_ok=False)
    return audit_id, run_dir


def run_audit_pipeline(
    root: Path,
    output_parent: Path,
    config: AuditConfig,
    logger: logging.Logger | None = None,
    verbose: bool = False,
    quiet: bool = False,
    registry: ComponentRegistry | None = None,
    on_progress: Callable[[str, str, float], None] | None = None,
) -> tuple[AuditResult, Path]:
    """Execute the complete static read-only audit pipeline."""
    def _prog(stage: str, msg: str, pct: float) -> None:
        if on_progress is not None:
            on_progress(stage, msg, pct)

    started_perf = time.perf_counter()
    started_dt = datetime.now().astimezone().isoformat(timespec="seconds")
    _prog("init", "Preparando execução isolada e carregando catálogo de regras...", 0.08)

    authorized_roots = [root.resolve(strict=False)] + [
        Path(p).resolve(strict=False) for p in config.include_roots
    ]
    audit_id, run_dir = create_unique_run_dir(output_parent, authorized_roots)
    log_path = run_dir / "metadata" / "audit.log"
    active_logger = configure_logging(verbose=verbose, quiet=quiet, log_file=log_path)
    logger = active_logger
    active_registry = registry or build_default_registry()

    try:
        catalog = load_catalog(config)
        logger.info(
            "Starting %s v%s (audit_id=%s, ruleset=%s, root=%s)",
            __tool_name__,
            __version__,
            audit_id,
            catalog.catalog_version,
            root,
        )

        coverage = CoverageStats()
        metadata = AuditMetadata(
            audit_id=audit_id,
            tool_name=__tool_name__,
            tool_version=__version__,
            started_at_local=started_dt,
            completed_at_local=started_dt,
            duration_seconds=0.0,
            root_path=str(root),
            output_dir=str(run_dir),
            include_roots=[str(p) for p in authorized_roots[1:]],
            config_hash=config.config_hash(),
            ruleset_version=catalog.catalog_version,
            knowledge_base_version=catalog.knowledge_base_version,
            anonymize_paths=config.anonymize_paths,
            migration_profile=config.migration.to_dict(),
            detected_local_toolchains=detect_local_toolchains_passively(),
            exit_code=0,
        )

        result = AuditResult(metadata=metadata, coverage=coverage)

        # Stage 1 & 2: Workspace Scan + Build System Discovery & Canonical Deduplication
        _prog("discovery", "Varrendo diretórios e descobrindo soluções/projetos...", 0.16)
        run_discovery_stage(
            root=root,
            authorized_roots=authorized_roots,
            config=config,
            catalog=catalog,
            result=result,
            logger=logger,
            build_integrations=active_registry.build_integrations,
        )

        # Stage 3: Global Multigraph & Impact Analysis
        _prog("graph", f"Construindo grafo global ({len(result.projects)} projeto(s))...", 0.28)
        run_graph_stage(
            root=root,
            authorized_roots=authorized_roots,
            config=config,
            catalog=catalog,
            result=result,
            logger=logger,
        )

        # Stage 4 & 5: Language Modules, Build Settings, Platform/Binary Analyzers, Technology Plugins & Consolidation
        run_analyzers_stage(
            root=root,
            authorized_roots=authorized_roots,
            config=config,
            catalog=catalog,
            result=result,
            logger=logger,
            registry=active_registry,
            on_progress=on_progress,
        )

        # Stage 6: Report Synthesis & Output Emission
        completed_dt = datetime.now().astimezone().isoformat(timespec="seconds")
        duration = round(time.perf_counter() - started_perf, 3)
        result.metadata.completed_at_local = completed_dt
        result.metadata.duration_seconds = duration
        result.metadata.exit_code = 3 if result.coverage.partial_audit else 0

        _prog("reports", "Gerando relatórios JSON, CSV, Markdown, Grafos e PDFs...", 0.88)
        write_all_reports(
            run_dir=run_dir,
            audited_roots=authorized_roots,
            config=config,
            catalog=catalog,
            result=result,
            logger=logger,
        )
        _prog("complete", "Relatórios e artefatos salvos com sucesso.", 0.98)

        logger.info(
            "Audit finished in %.3fs (solutions=%d, projects=%d, findings=%d, partial=%s)",
            duration,
            len(result.solutions),
            len(result.projects),
            len(result.findings),
            result.coverage.partial_audit,
        )
    finally:
        # Always close file handlers so Windows directories are never locked even on error
        for handler in list(logger.handlers):
            if isinstance(handler, logging.FileHandler):
                handler.close()
                logger.removeHandler(handler)

    return result, run_dir
