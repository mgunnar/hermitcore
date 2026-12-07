"""Analyzers stage orchestrator: executes registered language, build, platform, and plugin components."""

from __future__ import annotations

import logging
import time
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
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.core.registry import ComponentRegistry, build_default_registry
from hermitcore.graph.builder import recompute_graph_metrics_and_impact
from hermitcore.languages.common.lexer import LexicalScanArtifacts, scan_c_family_workspace
from hermitcore.models.audit import AuditResult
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
    stage_timings_ms: dict[str, int] = {}

    def _mark_stage(stage_key: str, t0: float) -> None:
        stage_timings_ms[stage_key] = int(round((time.perf_counter() - t0) * 1000.0))

    # 0. Wave 1: Build TranslationUnitContext + ingest compile_commands.json (provides extra -I dirs before lexical scan)
    _t0 = time.perf_counter()
    _prog("tu_context", "Construindo TranslationUnitContext e lendo compile_commands.json...", 0.32)
    build_artifacts = build_translation_unit_contexts(context, consolidator)
    _mark_stage("tu_context", _t0)

    # 1. Active language modules (Auto-skip languages with zero discovered files to avoid wasted CPU & report noise)
    discovered_cats = {df.category for df in result.discovered_files}
    has_c_ext = "c_source" in discovered_cats
    has_cpp_ext = ("cpp_source" in discovered_cats) or ("cpp_header" in discovered_cats)
    has_ada_ext = ("ada_source" in discovered_cats) or ("ada_spec" in discovered_cats) or ("gpr_project" in discovered_cats)
    explicit_langs = {l.lower() for l in (config.enabled_languages or [])}

    active_langs = []
    skipped_languages: dict[str, str] = {}
    for lang_mod in active_registry.active_language_modules(config):
        lid = lang_mod.language_id.lower()
        if not explicit_langs:
            if lid == "ada" and not has_ada_ext:
                logger.debug("Auto-skipping language module '%s' (no Ada files discovered).", lang_mod.component_id)
                skipped_languages[lang_mod.component_id] = "nenhum arquivo Ada (.adb/.ads/.gpr) descoberto"
                continue
            if lid == "c" and not has_c_ext and has_cpp_ext:
                logger.debug("Auto-skipping language module '%s' (pure C++ workspace, no .c files).", lang_mod.component_id)
                skipped_languages[lang_mod.component_id] = "workspace C++ puro (nenhum arquivo .c encontrado)"
                continue
        active_langs.append(lang_mod)

    _t0 = time.perf_counter()
    for idx, lang_mod in enumerate(active_langs):
        _prog("languages", f"Analisando linguagem: {lang_mod.display_name}...", 0.36 + (0.14 * (idx / max(1, len(active_langs)))))
        logger.debug("Running language module '%s'...", lang_mod.component_id)
        lang_mod.analyze(context, consolidator)
    _mark_stage("languages", _t0)

    # 2. Build system settings analysis (Visual Studio/MSBuild, CMake, Makefile, GNAT GPR)
    _t0 = time.perf_counter()
    _prog("build", "Auditando configurações de build...", 0.52)
    for build_int in active_registry.build_integrations:
        logger.debug("Running build settings analyzer '%s'...", build_int.component_id)
        build_int.analyze_build_settings(context, consolidator)
    _mark_stage("build", _t0)

    # 2b. Wave 1: Include Analysis v2, Preprocessor Analysis, and Compiler Compatibility (Layer 1)
    c_art = context.shared_artifacts.get("c_family_lexical")
    if not isinstance(c_art, LexicalScanArtifacts):
        c_art = scan_c_family_workspace(context, consolidator)
    if c_art.scanned_files or build_artifacts.translation_units:
        _t0 = time.perf_counter()
        _prog("include_pp", "Analisando Includes v2, Pré-processador e Compatibilidade de Compiladores...", 0.56)
        run_include_and_preprocessor_analysis(context, consolidator, c_art, build_artifacts)
        run_compiler_compatibility_analysis(context, consolidator, c_art, build_artifacts)
        _mark_stage("include_pp", _t0)

    # 2c. Wave 2: AST Declaration/Definition Analysis (tree-sitter optional offline engine + stdlib fallback)
    if c_art.scanned_files:
        _t0 = time.perf_counter()
        _prog("ast_decl", "Analisando AST de declarações e definições C/C++...", 0.59)
        run_ast_declarations_analysis(context, consolidator, c_art)
        _mark_stage("ast_decl", _t0)

    # 3. Platform & architecture analyzers (Windows API/PE-COFF/x64, future platforms)
    _t0 = time.perf_counter()
    _prog("platform", "Analisando plataforma, ABI e binários PE/COFF...", 0.62)
    for plat_an in active_registry.platform_analyzers:
        logger.debug("Running platform analyzer '%s'...", plat_an.component_id)
        plat_an.analyze(context, consolidator)
    _mark_stage("platform", _t0)

    # 4. Recompute graph cycles & transitive consumer blast radius with all include/pragma/LoadLibrary/PE edges
    _t0 = time.perf_counter()
    _prog("graph_recompute", "Recalculando grafo de impacto transitivo...", 0.65)
    recompute_graph_metrics_and_impact(result)
    _mark_stage("graph", _t0)

    # 4b. Wave 2: Dependency & ABI Compatibility Analysis (reuses cached AST models + finalized project graph)
    if c_art.scanned_files or result.projects:
        _t0 = time.perf_counter()
        _prog("abi_deps", "Auditando fronteiras ABI, #pragma pack e drift CRT entre projetos...", 0.66)
        run_abi_and_dependencies_analysis(context, consolidator, c_art)
        _mark_stage("abi_deps", _t0)

    # 4c. Wave 3: Code Quality (AST complexity) & Offline Security (CWE) Analysis (reuses cached AST models)
    if c_art.scanned_files:
        _t0 = time.perf_counter()
        _prog("quality_security", "Auditando complexidade (AST) e padrões de segurança CWE...", 0.68)
        run_code_quality_analysis(context, consolidator, c_art)
        run_security_cwe_analysis(context, consolidator, c_art)
        _mark_stage("quality_security", _t0)

    # 5. Active technology plugins (Boost, Codejock, Qt, MISRA/ISO, future plugins)
    active_plugins = active_registry.active_technology_plugins(config)
    _t0 = time.perf_counter()
    for idx, plugin in enumerate(active_plugins):
        _prog("plugins", f"Executando plugin: {plugin.display_name}...", 0.68 + (0.12 * (idx / max(1, len(active_plugins)))))
        logger.debug("Running technology plugin '%s'...", plugin.component_id)
        plugin.analyze(context, consolidator)
    _mark_stage("plugins", _t0)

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
    _t0 = time.perf_counter()
    _prog("vuln_intel", "Extraindo versões confirmadas e consultando base offline de vulnerabilidades...", 0.80)
    run_component_version_and_vuln_intel_analysis(context, consolidator)
    _mark_stage("vuln_intel", _t0)

    # 7. Final deterministic ordering and stable ID assignment
    _prog("consolidate", "Consolidando findings, supressões e estimativas...", 0.82)
    consolidator.finalize()

    # 7b. Wave 3: Transparent inline suppressions (`hermitcore-ignore`) & baseline filtering
    apply_suppressions_and_baseline(context)

    # 8. Wave 1: Compile Risk Prediction (blocking findings x blast radius) & Modernization Readiness Matrix
    _t0 = time.perf_counter()
    _prog("risk_readiness", "Calculando Risco de Compilação e Matriz de Prontidão...", 0.85)
    compute_compile_risk_and_readiness(context)
    _mark_stage("risk_readiness", _t0)

    result.coverage.files_discovered_only = sum(
        1 for f in result.discovered_files if f.status == "discovered_only"
    )

    # 9. Populate transparent engine methodology & coverage summary on metadata
    from hermitcore.ast_engine import is_tree_sitter_available
    from hermitcore.rules import get_builtin_rule, list_all_builtin_rules

    all_builtins = list_all_builtin_rules()
    active_custom_cnt = sum(1 for r in (config.custom_rules or []) if isinstance(r, dict) and r.get("enabled", True))
    disabled_rules_cnt = sum(1 for ov in (config.rule_overrides or {}).values() if not ov.enabled)
    overridden_rules_cnt = len(config.rule_overrides or {})

    by_method: dict[str, int] = {}
    by_nature: dict[str, int] = {}
    for f in result.findings:
        rdef = get_builtin_rule(f.rule_id)
        if f.rule_id.upper().startswith("CUSTOM-"):
            dm = "custom_regex"
        elif rdef is not None and rdef.detection_method:
            dm = rdef.detection_method
        elif f.origin_component in ("core.ast_declarations", "core.code_quality"):
            dm = "ast"
        elif f.origin_component in ("core.build_config", "build.msvc", "build.cmake"):
            dm = "build_config"
        elif f.origin_component == "platform.windows":
            dm = "binary_pe"
        else:
            dm = "structural"
        by_method[dm] = by_method.get(dm, 0) + 1
        nat = f.evidence_nature or "observed_fact"
        by_nature[nat] = by_nature.get(nat, 0) + 1

    ast_sec = next((s for s in result.component_sections if s.component_id == "core.ast_declarations"), None)
    ast_backend_used = (
        str((ast_sec.metrics or {}).get("ast_engine", ""))
        if ast_sec is not None
        else ("tree-sitter" if is_tree_sitter_available() else "stdlib_fallback")
    )
    if not ast_backend_used:
        ast_backend_used = "tree-sitter" if is_tree_sitter_available() else "stdlib_fallback"

    all_plugin_ids = [p.component_id for p in active_registry.technology_plugins]
    active_plugin_ids = [p.component_id for p in active_plugins]
    disabled_plugin_ids = [pid for pid in all_plugin_ids if pid not in active_plugin_ids]
    misra_profile_eff = str(context.plugin_settings("misra_iso").get("profile", "all"))

    result.metadata.engine_transparency = {
        "ast_engine": ast_backend_used,
        "languages_executed": [lm.component_id for lm in active_langs],
        "languages_skipped": skipped_languages,
        "plugins_executed": active_plugin_ids,
        "plugins_disabled": disabled_plugin_ids,
        "misra_profile": misra_profile_eff,
        "rules_summary": {
            "builtin_total": len(all_builtins),
            "custom_active": active_custom_cnt,
            "disabled_count": disabled_rules_cnt,
            "overridden_count": overridden_rules_cnt,
            "findings_by_method": by_method,
            "findings_by_nature": by_nature,
        },
        "coverage_breakdown": {
            "total_discovered": result.coverage.total_files_discovered,
            "files_analyzed": result.coverage.files_analyzed,
            "files_discovered_only": result.coverage.files_discovered_only,
            "skipped_too_large": result.coverage.files_skipped_too_large,
            "unsupported": result.coverage.files_unsupported,
            "inaccessible": result.coverage.files_inaccessible,
            "parse_failed": result.coverage.files_parse_failed,
            "excluded_dirs": result.coverage.excluded_directories_count,
            "excluded_files": result.coverage.excluded_files_count,
            "skipped_symlinks": result.coverage.skipped_symlinks_count,
            "includes_resolved": result.coverage.includes_resolved,
            "includes_unresolved": result.coverage.includes_unresolved,
        },
        "stage_timings_ms": stage_timings_ms,
    }
