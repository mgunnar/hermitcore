"""Explicit audit pipeline orchestrating Discovery -> Graph -> Component Analyzers -> Consolidation -> Reports."""

from __future__ import annotations

import logging
import re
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
from hermitcore.knowledge.snapshots import build_audit_reference_snapshot
from hermitcore.logging_config import configure_logging
from hermitcore.models.audit import AuditMetadata, AuditResult, CoverageStats
from hermitcore.reporting.writer import write_all_reports
from hermitcore.rules import load_catalog
from hermitcore.util.environment import detect_local_toolchains_passively
from hermitcore.util.hashing import sha256_text
from hermitcore.util.debug_trace import (
    RuleTraceFilter,
    activate_rule_trace,
    reset_rule_trace,
)
from hermitcore.util.safe_paths import validate_output_outside_roots

_SLUG_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def derive_project_slug(root: Path, *, anonymize_paths: bool = False) -> str:
    """Derive a safe, deterministic folder slug per audited project (anonymized when requested)."""
    resolved = root.resolve(strict=False)
    if anonymize_paths:
        return f"project_{sha256_text(str(resolved).lower())[:8]}"
    raw_name = resolved.name or "project"
    cleaned = _SLUG_SANITIZE_RE.sub("_", raw_name).strip("._- ")
    if not cleaned:
        cleaned = f"project_{sha256_text(str(resolved).lower())[:8]}"
    return cleaned[:48]


def create_unique_run_dir(
    output_parent: Path,
    audited_roots: list[Path],
    *,
    project_slug: str = "",
) -> tuple[str, Path]:
    """Create a unique, non-overwriting `<project_slug>/analysis-YYYY-MM-DD-HHMMSS_<id>` directory outside audited roots."""
    validate_output_outside_roots(output_parent, audited_roots)
    ts = datetime.now().strftime("%Y-%m-%d-%H%M%S")
    short_id = uuid.uuid4().hex[:8]
    audit_id = f"analysis-{ts}_{short_id}"
    base_dir = output_parent
    if project_slug:
        # Avoid double-nesting when the caller already pointed `output_parent` directly to `<out>/<project_slug>`
        already_project_dir = (
            output_parent.name.lower() == project_slug.lower()
            and (output_parent / "project_history.json").is_file()
        )
        base_dir = output_parent if already_project_dir else (output_parent / project_slug)
    run_dir = base_dir / audit_id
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
    log_level: str | None = None,
    trace_rules: tuple[str, ...] | list[str] = (),
    trace_files: tuple[str, ...] | list[str] = (),
    debug_jsonl: bool = False,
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
    project_slug = derive_project_slug(root, anonymize_paths=config.anonymize_paths)
    project_name = "<ROOT>" if config.anonymize_paths else (root.resolve(strict=False).name or project_slug)
    audit_id, run_dir = create_unique_run_dir(
        output_parent,
        authorized_roots,
        project_slug=project_slug,
    )
    trace_filter = RuleTraceFilter.from_inputs(
        rule_ids=trace_rules,
        file_substrings=trace_files,
        trace_all=bool(debug_jsonl and not trace_rules and not trace_files),
    )
    log_path = run_dir / "metadata" / "audit.log"
    debug_jsonl_path = (run_dir / "metadata" / "debug.jsonl") if (debug_jsonl or trace_filter.enabled) else None
    active_logger = configure_logging(
        verbose=verbose,
        quiet=quiet,
        log_file=log_path,
        log_level=log_level,
        debug_jsonl_path=debug_jsonl_path,
        authorized_roots=authorized_roots,
    )
    logger = active_logger
    active_registry = registry or build_default_registry()
    _trace_token = activate_rule_trace(trace_filter)

    try:
        catalog = load_catalog(config)
        active_summary = active_registry.active_summary(config)
        active_langs = active_summary.get("languages", [])
        active_plugs = active_summary.get("technology_plugins", active_summary.get("plugins", []))
        scan_params = config.analysis_parameters_snapshot(
            active_languages=active_langs,
            active_plugins=active_plugs,
            ruleset_version=catalog.catalog_version,
        )
        profile_hash = config.analysis_profile_hash(
            active_languages=active_langs,
            active_plugins=active_plugs,
            ruleset_version=catalog.catalog_version,
        )
        profile_label = config.describe_analysis_profile(
            active_languages=active_langs,
            active_plugins=active_plugs,
        )
        logger.info(
            "Starting %s v%s (audit_id=%s, project=%s, profile=%s, ruleset=%s, root=%s)",
            __tool_name__,
            __version__,
            audit_id,
            project_slug,
            profile_hash,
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
            project_name=project_name,
            project_slug=project_slug,
            analysis_profile_hash=profile_hash,
            analysis_profile_label=profile_label,
            scan_parameters=scan_params,
            reference_snapshot=build_audit_reference_snapshot(vuln_db_dir=config.vuln_db_dir or None),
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

        _prog("reports", "Gerando relatórios JSON, CSV, Markdown, HTML e PDFs...", 0.86)
        write_all_reports(
            run_dir=run_dir,
            audited_roots=authorized_roots,
            config=config,
            catalog=catalog,
            result=result,
            logger=logger,
            on_progress=_prog,
        )
        _prog("complete", "Relatórios e artefatos salvos com sucesso.", 0.99)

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
        reset_rule_trace(_trace_token)

    return result, run_dir
