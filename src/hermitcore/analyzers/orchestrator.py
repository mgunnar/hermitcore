"""Analyzers stage orchestrator: executes registered language, build, platform, and plugin components."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Callable

from hermitcore.analyzers.abi_dependencies import run_abi_and_dependencies_analysis
from hermitcore.analyzers.ast_declarations import run_ast_declarations_analysis
from hermitcore.analyzers.code_quality import run_code_quality_analysis
from hermitcore.analyzers.compiler_compat import run_compiler_compatibility_analysis
from hermitcore.analyzers.component_versions import run_component_version_and_vuln_intel_analysis
from hermitcore.analyzers.include_preprocessor import run_include_and_preprocessor_analysis
from hermitcore.analyzers.risk_readiness import compute_compile_risk_and_readiness
from hermitcore.analyzers.security_cwe import run_security_cwe_analysis
from hermitcore.analyzers.suppressions import apply_suppressions_and_baseline
from hermitcore.analyzers.translation_unit import build_translation_unit_contexts
from hermitcore.application.hexagonal_audit_stage import HexagonalAuditStageConfig
from hermitcore.application.hexagonal_consolidator_bridge import (
    execute_and_consolidate_hexagonal_stage,
)
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.core.registry import ComponentRegistry, build_default_registry
from hermitcore.graph.builder import recompute_graph_metrics_and_impact
from hermitcore.languages.common.lexer import LexicalScanArtifacts, scan_c_family_workspace
from hermitcore.models.audit import AuditResult, ComponentSection
from hermitcore.platform.windows.constants import LEGACY_MSVC_RUNTIMES, STANDARD_WINDOWS_SDK_LIBS
from hermitcore.plugins.third_party_catalog import catalog_other_third_party_deps
from hermitcore.rules import LoadedCatalog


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

    # 0. Wave 1: Build TranslationUnitContext + ingest compile_commands.json (provides extra -I dirs before lexical scan)
    _prog("tu_context", "Construindo TranslationUnitContext e lendo compile_commands.json...", 0.32)
    build_artifacts = build_translation_unit_contexts(context, consolidator)

    # 1. Active language modules (Auto-skip languages with zero discovered files to avoid wasted CPU & report noise)
    discovered_cats = {df.category for df in result.discovered_files}
    has_c_ext = "c_source" in discovered_cats
    has_cpp_ext = ("cpp_source" in discovered_cats) or ("cpp_header" in discovered_cats)
    has_ada_ext = ("ada_source" in discovered_cats) or ("ada_spec" in discovered_cats) or ("gpr_project" in discovered_cats)
    explicit_langs = {l.lower() for l in (config.enabled_languages or [])}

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

    for idx, lang_mod in enumerate(active_langs):
        _prog("languages", f"Analisando linguagem: {lang_mod.display_name}...", 0.36 + (0.14 * (idx / max(1, len(active_langs)))))
        logger.debug("Running language module '%s'...", lang_mod.component_id)
        lang_mod.analyze(context, consolidator)

    # 2. Build system settings analysis (Visual Studio/MSBuild, CMake, Makefile, GNAT GPR)
    _prog("build", "Auditando configurações de build...", 0.52)
    for build_int in active_registry.build_integrations:
        logger.debug("Running build settings analyzer '%s'...", build_int.component_id)
        build_int.analyze_build_settings(context, consolidator)

    # 2b. Wave 1: Include Analysis v2, Preprocessor Analysis, and Compiler Compatibility (Layer 1)
    c_art = context.shared_artifacts.get("c_family_lexical")
    if not isinstance(c_art, LexicalScanArtifacts):
        c_art = scan_c_family_workspace(context, consolidator)
    if c_art.scanned_files or build_artifacts.translation_units:
        _prog("include_pp", "Analisando Includes v2, Pré-processador e Compatibilidade de Compiladores...", 0.56)
        run_include_and_preprocessor_analysis(context, consolidator, c_art, build_artifacts)
        run_compiler_compatibility_analysis(context, consolidator, c_art, build_artifacts)

    # 2c. Wave 2: AST Declaration/Definition Analysis (tree-sitter optional offline engine + stdlib fallback)
    if c_art.scanned_files:
        _prog("ast_decl", "Analisando AST de declarações e definições C/C++...", 0.59)
        run_ast_declarations_analysis(context, consolidator, c_art)

    # 3. Platform & architecture analyzers (Windows API/PE-COFF/x64, future platforms)
    _prog("platform", "Analisando plataforma, ABI e binários PE/COFF...", 0.62)
    for plat_an in active_registry.platform_analyzers:
        logger.debug("Running platform analyzer '%s'...", plat_an.component_id)
        plat_an.analyze(context, consolidator)

    # 4. Recompute graph cycles & transitive consumer blast radius with all include/pragma/LoadLibrary/PE edges
    _prog("graph_recompute", "Recalculando grafo de impacto transitivo...", 0.65)
    recompute_graph_metrics_and_impact(result)

    # 4b. Wave 2: Dependency & ABI Compatibility Analysis (reuses cached AST models + finalized project graph)
    if c_art.scanned_files or result.projects:
        _prog("abi_deps", "Auditando fronteiras ABI, #pragma pack e drift CRT entre projetos...", 0.66)
        run_abi_and_dependencies_analysis(context, consolidator, c_art)

    # 4c. Wave 3: Code Quality (AST complexity) & Offline Security (CWE) Analysis (reuses cached AST models)
    if c_art.scanned_files:
        _prog("quality_security", "Auditando complexidade (AST) e padrões de segurança CWE...", 0.68)
        run_code_quality_analysis(context, consolidator, c_art)
        run_security_cwe_analysis(context, consolidator, c_art)

    # 4d. Hexagonal Decoupled Rule Engine (normalized source units + deterministic parallel rules)
    discovered_rel_paths = [df.relative_path for df in result.discovered_files] if result.discovered_files else None
    # Execute non-overlapping Hexagonal rules alongside legacy stages 1-4c (Strangler Fig coexistence)
    hex_stage_cfg = HexagonalAuditStageConfig(
        target_standard=getattr(config, 'target_standard', 'c++17') or 'c++17',
        enabled_rule_ids=frozenset({"INC-MISSING-GUARD"}),
        enable_ast_parsing=False,
    )
    _hex_outcome, hex_summary = execute_and_consolidate_hexagonal_stage(
        workspace_root=root,
        consolidator=consolidator,
        config=hex_stage_cfg,
        candidate_relative_paths=discovered_rel_paths,
    )
    consolidator.add_section(
        ComponentSection(
            component_id="core.hexagonal_rules",
            dimension="core",
            display_name="Hexagonal Decoupled Rule Engine",
            summary=(
                f"Evaluated {hex_summary.evaluated_units} normalized unit(s); "
                f"consolidated {hex_summary.accepted_findings} finding(s)."
            ),
            detected=hex_summary.accepted_findings > 0,
            metrics={
                "evaluated_units": hex_summary.evaluated_units,
                "accepted_findings": hex_summary.accepted_findings,
                "cache_hits": hex_summary.cache_hits,
                "cache_misses": hex_summary.cache_misses,
                "diagnostics_count": hex_summary.diagnostics_count,
            },
        )
    )

    # 5. Active technology plugins (Boost, Codejock, Qt, MISRA/ISO, future plugins)
    active_plugins = active_registry.active_technology_plugins(config)
    for idx, plugin in enumerate(active_plugins):
        _prog("plugins", f"Executando plugin: {plugin.display_name}...", 0.68 + (0.12 * (idx / max(1, len(active_plugins)))))
        logger.debug("Running technology plugin '%s'...", plugin.component_id)
        plugin.analyze(context, consolidator)

    # 5b. Safe user-defined custom lexical rules (from unified JSON config, regex-validated)
    if config.custom_rules:
        import re as _re
        from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
        from hermitcore.rules import RuleDefinition

        c_art: LexicalScanArtifacts = context.shared_artifacts.get("c_family_lexical", LexicalScanArtifacts())
        if c_art.scanned_files:
            custom_defs: list[RuleDefinition] = []
            for raw_cr in config.custom_rules:
                if not isinstance(raw_cr, dict) or not raw_cr.get("enabled", True):
                    continue
                rid = str(raw_cr.get("rule_id", "")).strip()
                pat = str(raw_cr.get("pattern", "")).strip()
                if not rid or not pat:
                    continue
                try:
                    _re.compile(pat, _re.MULTILINE)
                except _re.error:
                    logger.warning("Skipping invalid custom rule regex for '%s'.", rid)
                    continue
                sev = str(raw_cr.get("severity", "Medium"))
                if sev not in ("Critical", "High", "Medium", "Low", "Informational"):
                    sev = "Medium"
                exts_raw = raw_cr.get("applicable_extensions") or [".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"]
                exts = tuple(str(x).strip().lower() for x in exts_raw if str(x).strip())
                custom_defs.append(
                    RuleDefinition(
                        rule_id=rid,
                        title=str(raw_cr.get("title") or rid),
                        description=str(raw_cr.get("why_problem") or raw_cr.get("description") or "Regra customizada definida pelo usuário."),
                        category=str(raw_cr.get("category") or "cpp_compatibility"),
                        default_severity=sev,
                        default_confidence="Medium",
                        applicable_extensions=exts,
                        detection_method="regex_code" if raw_cr.get("detection_method") != "regex_raw" else "regex_raw",
                        pattern=pat,
                        message=str(raw_cr.get("message") or raw_cr.get("title") or rid),
                        investigation_guidance=str(raw_cr.get("recommendation") or "Revisar ocorrência conforme regra customizada."),
                        false_positives=str(raw_cr.get("false_positives") or "Validar contexto da regra customizada."),
                        validation_status="custom",
                    )
                )
            if custom_defs:
                consolidator.register_rules(custom_defs)
                evaluate_lexical_rules(
                    files=c_art.scanned_files,
                    rules=custom_defs,
                    artifacts=c_art,
                    context=context,
                    consolidator=consolidator,
                    origin_component="custom_rules",
                    origin_dimension="core",
                    limitations_note="Regra lexical customizada definida pelo usuário via Editor Seguro de Regras.",
                )

    # 6. Generic catalog of remaining external libraries & legacy runtimes
    legacy_rtimes = {x.lower() for x in catalog.knowledge_base.get("msvc_legacy_runtimes", [])} | set(
        LEGACY_MSVC_RUNTIMES
    )
    catalog_other_third_party_deps(context, STANDARD_WINDOWS_SDK_LIBS, legacy_rtimes)

    # 6b. Phase 2 Reference Intelligence: Strict component version extraction + offline SHA-256 SQLite vuln matching
    _prog("vuln_intel", "Extraindo versões confirmadas e consultando base offline de vulnerabilidades...", 0.80)
    run_component_version_and_vuln_intel_analysis(context, consolidator)

    # 7. Final deterministic ordering and stable ID assignment
    _prog("consolidate", "Consolidando findings, supressões e estimativas...", 0.82)
    consolidator.finalize()

    # 7b. Wave 3: Transparent inline suppressions (`hermitcore-ignore`) & baseline filtering
    apply_suppressions_and_baseline(context)

    # 8. Wave 1: Compile Risk Prediction (blocking findings x blast radius) & Modernization Readiness Matrix
    _prog("risk_readiness", "Calculando Risco de Compilação e Matriz de Prontidão...", 0.85)
    compute_compile_risk_and_readiness(context)

    result.coverage.files_discovered_only = sum(
        1 for f in result.discovered_files if f.status == "discovered_only"
    )
