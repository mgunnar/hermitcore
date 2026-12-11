"""Analyzers stage orchestrator: executes the 6-stage rule evaluation pipeline.

Canonical Rule Execution Flow
-----------------------------
1. Ingestion & Context: `build_translation_unit_contexts` reads build metadata (`compile_commands.json`,
   `.vcxproj`/`.vcproj`/CMake) and indexes discovered workspace files (read-only).
2. Two-Layer Sanitization: `ensure_c_family_lexical_artifacts` runs `scan_c_family_workspace`,
   producing comment/string-stripped code (`sanitized_code_by_file`), comment-only-stripped code
   (`raw_no_comments_by_file`), and active `#ifdef` guards (`line_guards_by_file`).
3. Catalog Resolution: `LoadedCatalog` (built-in 20 domain JSONs + external JSON rule packs +
   `AuditConfig.rule_overrides`) is passed into `AuditConsolidator`.
4. Evaluation (3 tracks):
   - Lexical track: language modules, platform checks, external JSON rule packs, and custom rules
     via `hermitcore.languages.common.rule_runner.evaluate_lexical_rules`.
   - Unit-rule track: registered `UnitRuleEvaluatorPort` classes via `run_default_unit_rule_stage`.
   - Programmatic track: pre/post-graph C/C++ passes, platform analyzers, plugins, and vuln intel.
5. Consolidation: `consolidator.finalize()` deduplicates findings and assigns deterministic IDs.
6. Post-processing: `apply_suppressions_and_baseline` applies inline `hermitcore-ignore` and
   baseline filters, followed by `compute_compile_risk_and_readiness`.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Callable

from hermitcore.analyzers.c_family_passes import (
    ensure_c_family_lexical_artifacts,
    run_post_graph_c_family_passes,
    run_pre_graph_c_family_passes,
)
from hermitcore.analyzers.component_versions import run_component_version_and_vuln_intel_analysis
from hermitcore.analyzers.custom_rules import run_custom_lexical_rules
from hermitcore.analyzers.risk_readiness import compute_compile_risk_and_readiness
from hermitcore.analyzers.suppressions import apply_suppressions_and_baseline
from hermitcore.analyzers.translation_unit import build_translation_unit_contexts
from hermitcore.analyzers.unit_rule_stage import run_default_unit_rule_stage
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.core.registry import ComponentRegistry, build_default_registry
from hermitcore.graph.builder import recompute_graph_metrics_and_impact
from hermitcore.models.audit import AuditResult
from hermitcore.platform.windows.constants import LEGACY_MSVC_RUNTIMES, STANDARD_WINDOWS_SDK_LIBS
from hermitcore.plugins.third_party_catalog import catalog_other_third_party_deps
from hermitcore.rules import LoadedCatalog
from hermitcore.util.debug_trace import StageTimer

ProgressReporter = Callable[[str, str, float], None]


def _select_active_languages(
    active_registry: ComponentRegistry,
    config: AuditConfig,
    result: AuditResult,
    logger: logging.Logger,
) -> list:
    """Auto-skip languages with zero discovered files unless explicitly requested in config."""
    discovered_cats = {df.category for df in result.discovered_files}
    has_c_ext = "c_source" in discovered_cats
    has_cpp_ext = ("cpp_source" in discovered_cats) or ("cpp_header" in discovered_cats)
    has_ada_ext = (
        ("ada_source" in discovered_cats)
        or ("ada_spec" in discovered_cats)
        or ("gpr_project" in discovered_cats)
    )
    explicit_langs = {lang.lower() for lang in (config.enabled_languages or [])}

    active_langs = []
    for lang_mod in active_registry.active_language_modules(config):
        lid = lang_mod.language_id.lower()
        if not explicit_langs:
            if lid == "ada" and not has_ada_ext:
                logger.debug("Auto-skipping language module '%s' (no Ada files discovered).", lang_mod.component_id)
                continue
            if lid == "c" and not has_c_ext and has_cpp_ext:
                logger.debug("Auto-skipping language module '%s' (pure C++ workspace, no .c files).", lang_mod.component_id)
                continue
        active_langs.append(lang_mod)
    return active_langs


def _run_language_modules(
    active_registry: ComponentRegistry,
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    report_progress: ProgressReporter,
) -> None:
    active_langs = _select_active_languages(active_registry, context.config, context.result, context.logger)
    for idx, lang_mod in enumerate(active_langs):
        report_progress(
            "languages",
            f"Analisando linguagem: {lang_mod.display_name}...",
            0.36 + (0.14 * (idx / max(1, len(active_langs)))),
        )
        context.logger.debug("Running language module '%s'...", lang_mod.component_id)
        lang_mod.analyze(context, consolidator)


def _run_build_integrations(
    active_registry: ComponentRegistry,
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    report_progress: ProgressReporter,
) -> None:
    report_progress("build", "Auditando configurações de build...", 0.52)
    for build_int in active_registry.build_integrations:
        context.logger.debug("Running build settings analyzer '%s'...", build_int.component_id)
        build_int.analyze_build_settings(context, consolidator)


def _run_platform_analyzers(
    active_registry: ComponentRegistry,
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    report_progress: ProgressReporter,
) -> None:
    report_progress("platform", "Analisando plataforma, ABI e binários PE/COFF...", 0.62)
    for plat_an in active_registry.platform_analyzers:
        context.logger.debug("Running platform analyzer '%s'...", plat_an.component_id)
        plat_an.analyze(context, consolidator)


def _run_technology_plugins(
    active_registry: ComponentRegistry,
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    report_progress: ProgressReporter,
) -> None:
    active_plugins = active_registry.active_technology_plugins(context.config)
    for idx, plugin in enumerate(active_plugins):
        report_progress(
            "plugins",
            f"Executando plugin: {plugin.display_name}...",
            0.68 + (0.12 * (idx / max(1, len(active_plugins)))),
        )
        context.logger.debug("Running technology plugin '%s'...", plugin.component_id)
        plugin.analyze(context, consolidator)


def _catalog_external_dependencies(context: AnalysisContext) -> None:
    legacy_rtimes = {
        x.lower() for x in context.catalog.knowledge_base.get("msvc_legacy_runtimes", [])
    } | set(LEGACY_MSVC_RUNTIMES)
    catalog_other_third_party_deps(context, STANDARD_WINDOWS_SDK_LIBS, legacy_rtimes)


def run_analyzers_stage(
    root: Path,
    authorized_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
    logger: logging.Logger,
    registry: ComponentRegistry | None = None,
    on_progress: Callable[[str, str, float], None] | None = None,
) -> None:
    """Execute registered language modules, build settings analyzers, platform analyzers, and technology plugins."""
    def _prog(stage: str, msg: str, pct: float) -> None:
        if on_progress is not None:
            on_progress(stage, msg, pct)

    active_registry = registry or build_default_registry()
    context = AnalysisContext(
        root=root,
        authorized_roots=authorized_roots,
        config=config,
        catalog=catalog,
        result=result,
        logger=logger,
    )
    context.rebuild_indexes()
    consolidator = AuditConsolidator(result=result, catalog=catalog, config=config)
    result.active_components = active_registry.active_summary(config)

    stage_log = logging.getLogger("hermitcore.orchestrator")

    _prog("tu_context", "Construindo TranslationUnitContext e lendo compile_commands.json...", 0.32)
    with StageTimer(stage_log, "tu_context"):
        build_artifacts = build_translation_unit_contexts(context, consolidator)

    with StageTimer(stage_log, "language_modules"):
        _run_language_modules(active_registry, context, consolidator, _prog)
    with StageTimer(stage_log, "build_integrations"):
        _run_build_integrations(active_registry, context, consolidator, _prog)

    with StageTimer(stage_log, "lexical_and_pre_graph_c_family"):
        c_art = ensure_c_family_lexical_artifacts(context, consolidator)
        run_pre_graph_c_family_passes(context, consolidator, c_art, build_artifacts, _prog)

    with StageTimer(stage_log, "platform_analyzers"):
        _run_platform_analyzers(active_registry, context, consolidator, _prog)

    _prog("graph_recompute", "Recalculando grafo de impacto transitivo...", 0.65)
    with StageTimer(stage_log, "graph_recompute"):
        recompute_graph_metrics_and_impact(result)

    with StageTimer(stage_log, "post_graph_c_family"):
        run_post_graph_c_family_passes(context, consolidator, c_art, _prog)
    with StageTimer(stage_log, "unit_rule_stage"):
        run_default_unit_rule_stage(root, config, result, consolidator, context=context)

    with StageTimer(stage_log, "technology_plugins"):
        _run_technology_plugins(active_registry, context, consolidator, _prog)
    with StageTimer(stage_log, "custom_and_external_lexical_rules"):
        run_custom_lexical_rules(context, consolidator)
    with StageTimer(stage_log, "external_dependencies_catalog"):
        _catalog_external_dependencies(context)

    _prog("vuln_intel", "Extraindo versões confirmadas e consultando base offline de vulnerabilidades...", 0.80)
    with StageTimer(stage_log, "vuln_intel"):
        run_component_version_and_vuln_intel_analysis(context, consolidator)

    _prog("consolidate", "Consolidando findings, supressões e estimativas...", 0.82)
    with StageTimer(stage_log, "consolidate_and_suppressions"):
        consolidator.finalize()
        apply_suppressions_and_baseline(context)

    _prog("risk_readiness", "Calculando Risco de Compilação e Matriz de Prontidão...", 0.85)
    with StageTimer(stage_log, "risk_readiness"):
        compute_compile_risk_and_readiness(context)

    result.coverage.files_discovered_only = sum(
        1 for f in result.discovered_files if f.status == "discovered_only"
    )
