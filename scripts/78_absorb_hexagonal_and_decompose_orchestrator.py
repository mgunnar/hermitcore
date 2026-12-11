"""Wave 17 (Script 78): Complete Path A consolidation and decompose analyzers/orchestrator.py.

- Moves `adapters/cache/sqlite_cache.py` -> `src/hermitcore/cache.py`.
- Consolidates `application/hexagonal_audit_stage.py` + `hexagonal_consolidator_bridge.py`
  into `src/hermitcore/analyzers/unit_rule_stage.py`.
- Extracts `src/hermitcore/analyzers/custom_rules.py` and `src/hermitcore/analyzers/c_family_passes.py`.
- Decomposes `src/hermitcore/analyzers/orchestrator.py` into focused stage helpers.
- Updates TDD test imports, prunes `src/hermitcore/application/` and `src/hermitcore/adapters/`,
  and updates architectural boundary tests.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import shutil
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "hermitcore"
TESTS = ROOT / "tests"
TESTS_ARCH = TESTS / "architecture" / "test_architectural_boundaries.py"

CACHE_PATH = SRC / "cache.py"
UNIT_STAGE_PATH = SRC / "analyzers" / "unit_rule_stage.py"
CUSTOM_RULES_PATH = SRC / "analyzers" / "custom_rules.py"
C_FAMILY_PASSES_PATH = SRC / "analyzers" / "c_family_passes.py"
ORCHESTRATOR_PATH = SRC / "analyzers" / "orchestrator.py"

OLD_APP_DIR = SRC / "application"
OLD_ADAPTERS_DIR = SRC / "adapters"

TDD_TEST_PATHS: tuple[Path, ...] = (
    TESTS / "unit" / "test_tdd_hexagonal_audit_stage.py",
    TESTS / "unit" / "test_tdd_hexagonal_consolidator_bridge.py",
    TESTS / "unit" / "test_tdd_unit_rule_engine.py",
)

CACHE_CONTENT = '''"""SQLite-backed incremental cache store for cross-run deterministic static analysis."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from hermitcore.core.incremental_cache import deserialize_finding_drafts, serialize_finding_drafts
from hermitcore.core.pipeline_contracts import RuleFindingDraft
from hermitcore.util.safe_paths import validate_output_outside_roots

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS unit_findings_cache (
    cache_key TEXT PRIMARY KEY,
    findings_json TEXT NOT NULL
);
"""


class SqliteIncrementalCache:
    """Persistent IncrementalCachePort backed by Python's standard library sqlite3."""

    def __init__(self, database_path: Path, authorized_roots: list[Path] | None = None) -> None:
        if authorized_roots:
            validate_output_outside_roots(database_path.parent, authorized_roots)
        self._database_path = database_path
        with self._connect() as conn:
            conn.execute(_SCHEMA_SQL)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self._database_path))

    def lookup(self, cache_key: str) -> tuple[RuleFindingDraft, ...] | None:
        """Return cached finding drafts for `cache_key`, or None on miss."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT findings_json FROM unit_findings_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
        if row is None:
            return None
        return deserialize_finding_drafts(str(row[0]))

    def store(self, cache_key: str, findings: tuple[RuleFindingDraft, ...]) -> None:
        """Insert or replace serialized finding drafts under `cache_key`."""
        serialized = serialize_finding_drafts(findings)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO unit_findings_cache (cache_key, findings_json)
                VALUES (?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET findings_json = excluded.findings_json
                """,
                (cache_key, serialized),
            )
'''

UNIT_STAGE_CONTENT = '''"""Normalized unit-rule static analysis stage and consolidator integration.

Coordinates read-only file ingestion, source normalization, deterministic parallel rule
execution with optional content-addressed caching, and consolidation into AuditConsolidator.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from hermitcore.analyzers.rules import (
    DeprecatedAutoPtrRule,
    MissingHeaderIncludeGuardRule,
    NonLiteralFormatStringRule,
    UnboundedCStringCopyRule,
    WindowsBackslashIncludeRule,
)
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.finding_draft_adapter import convert_drafts_to_findings
from hermitcore.core.pipeline_contracts import (
    IncrementalCachePort,
    NormalizedSourceUnit,
    ParseDiagnostic,
    RuleEvaluationContext,
    UnitRuleEvaluatorPort,
)
from hermitcore.core.unit_rule_engine import DeterministicUnitRuleEngine
from hermitcore.discovery.source_normalizer import (
    LegacySourceUnitNormalizer,
    detect_source_language,
)
from hermitcore.models.audit import AuditResult, ComponentSection
from hermitcore.models.finding import Finding
from hermitcore.reporting.sarif_report import build_sarif_payload

DEFAULT_IGNORED_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "build",
        "dist",
        "out",
        "Debug",
        "Release",
        "x64",
        "x86",
    }
)

DEFAULT_HEXAGONAL_RULES: tuple[UnitRuleEvaluatorPort, ...] = (
    WindowsBackslashIncludeRule(),
    MissingHeaderIncludeGuardRule(),
    UnboundedCStringCopyRule(),
    NonLiteralFormatStringRule(),
    DeprecatedAutoPtrRule(),
)


@dataclass(frozen=True, slots=True)
class HexagonalAuditStageConfig:
    """Immutable configuration governing the unit-rule static analysis stage."""

    target_standard: str = "c++17"
    migration_profile: str = "vs2005_to_modern"
    enabled_rule_ids: frozenset[str] = field(default_factory=frozenset)
    compiler_defines: dict[str, str] = field(default_factory=dict)
    max_workers: int = 4
    enable_ast_parsing: bool = True
    rule_catalog_version: str = "1.0.0"
    tool_version: str = "0.2.0"
    ignored_directories: frozenset[str] = DEFAULT_IGNORED_DIRECTORIES
    include_sarif: bool = True


@dataclass(frozen=True, slots=True)
class HexagonalAuditStageOutcome:
    """Deterministic aggregate output produced by HexagonalStaticAuditStage."""

    findings: tuple[Finding, ...]
    diagnostics: tuple[ParseDiagnostic, ...]
    evaluated_units: int
    cache_hits: int
    cache_misses: int
    sarif_payload: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ConsolidatedHexagonalSummary:
    """Metrics describing findings merged from HexagonalStaticAuditStage into AuditConsolidator."""

    evaluated_units: int
    cache_hits: int
    cache_misses: int
    emitted_findings: int
    accepted_findings: int
    skipped_disabled_rules: int
    diagnostics_count: int


@dataclass(frozen=True, slots=True)
class HexagonalStaticAuditStage:
    """Stateless service executing normalized unit ingestion and deterministic rule evaluation."""

    rules: tuple[UnitRuleEvaluatorPort, ...] = DEFAULT_HEXAGONAL_RULES
    cache: IncrementalCachePort | None = None

    def run_on_workspace(
        self,
        workspace_root: Path,
        config: HexagonalAuditStageConfig | None = None,
        candidate_relative_paths: Sequence[str] | None = None,
    ) -> HexagonalAuditStageOutcome:
        """Analyze supported source files under `workspace_root` in strictly read-only mode."""
        effective_config = config or HexagonalAuditStageConfig()
        resolved_root = workspace_root.resolve()

        rel_paths = (
            self._filter_explicit_paths(candidate_relative_paths, effective_config.ignored_directories)
            if candidate_relative_paths is not None
            else self._discover_supported_files(resolved_root, effective_config.ignored_directories)
        )

        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=effective_config.enable_ast_parsing)
        units: list[NormalizedSourceUnit] = []
        io_diagnostics: list[ParseDiagnostic] = []

        for rel_path in rel_paths:
            unit, read_diag = self._ingest_single_file(resolved_root, rel_path, normalizer)
            if read_diag is not None:
                io_diagnostics.append(read_diag)
            elif unit is not None:
                units.append(unit)

        active_rules = self._select_active_rules(effective_config.enabled_rule_ids)
        rule_context = RuleEvaluationContext(
            target_standard=effective_config.target_standard,
            migration_profile=effective_config.migration_profile,
            enabled_rule_ids=frozenset(rule.rule_id for rule in active_rules),
            compiler_defines=dict(effective_config.compiler_defines),
        )

        engine = DeterministicUnitRuleEngine(
            rules=active_rules,
            rule_catalog_version=effective_config.rule_catalog_version,
            cache=self.cache,
            max_workers=effective_config.max_workers,
        )
        engine_report = engine.evaluate_units(units, rule_context)

        domain_findings = tuple(
            convert_drafts_to_findings(engine_report.findings, workspace_root=resolved_root)
        )
        all_diagnostics = tuple(
            sorted(
                (*io_diagnostics, *engine_report.diagnostics),
                key=lambda diag: (diag.relative_path, diag.line, diag.stage, diag.message),
            )
        )

        sarif_doc = (
            build_sarif_payload(
                cast(AuditResult, SimpleNamespace(findings=list(domain_findings))),
                tool_version=effective_config.tool_version,
            )
            if effective_config.include_sarif
            else {}
        )

        return HexagonalAuditStageOutcome(
            findings=domain_findings,
            diagnostics=all_diagnostics,
            evaluated_units=engine_report.evaluated_units,
            cache_hits=engine_report.cache_hits,
            cache_misses=engine_report.cache_misses,
            sarif_payload=sarif_doc,
        )

    def _select_active_rules(
        self,
        enabled_rule_ids: frozenset[str],
    ) -> tuple[UnitRuleEvaluatorPort, ...]:
        if not enabled_rule_ids:
            return self.rules
        return tuple(rule for rule in self.rules if rule.rule_id in enabled_rule_ids)

    def _is_ignored_relative_path(self, rel_posix: str, ignored_dirs: frozenset[str]) -> bool:
        parts = Path(rel_posix).parts[:-1]
        return any(part in ignored_dirs for part in parts)

    def _filter_explicit_paths(
        self,
        candidate_paths: Sequence[str],
        ignored_dirs: frozenset[str],
    ) -> list[str]:
        accepted: list[str] = []
        for raw_rel in sorted(set(candidate_paths)):
            rel_posix = raw_rel.replace("\\\\", "/")
            if self._is_ignored_relative_path(rel_posix, ignored_dirs):
                continue
            if detect_source_language(rel_posix) != "unknown":
                accepted.append(rel_posix)
        return accepted

    def _discover_supported_files(
        self,
        resolved_root: Path,
        ignored_dirs: frozenset[str],
    ) -> list[str]:
        if not resolved_root.exists() or not resolved_root.is_dir():
            return []

        discovered: list[str] = []
        for path in resolved_root.rglob("*"):
            if not path.is_file():
                continue
            rel_posix = path.relative_to(resolved_root).as_posix()
            if self._is_ignored_relative_path(rel_posix, ignored_dirs):
                continue
            if detect_source_language(rel_posix) != "unknown":
                discovered.append(rel_posix)

        return sorted(discovered)

    def _ingest_single_file(
        self,
        resolved_root: Path,
        rel_posix: str,
        normalizer: LegacySourceUnitNormalizer,
    ) -> tuple[NormalizedSourceUnit | None, ParseDiagnostic | None]:
        candidate_path = (resolved_root / rel_posix).resolve()
        try:
            candidate_path.relative_to(resolved_root)
        except ValueError:
            return (
                None,
                ParseDiagnostic(
                    relative_path=rel_posix,
                    stage="discovery",
                    message="Blocked path traversal outside audited workspace root.",
                    line=1,
                    recoverable=False,
                ),
            )

        try:
            raw_bytes = candidate_path.read_bytes()
        except OSError as exc:
            return (
                None,
                ParseDiagnostic(
                    relative_path=rel_posix,
                    stage="io",
                    message=f"Unreadable source file skipped safely: {exc}",
                    line=1,
                    recoverable=True,
                ),
            )

        return (normalizer.normalize(rel_posix, raw_bytes), None)


def execute_and_consolidate_hexagonal_stage(
    workspace_root: Path,
    consolidator: AuditConsolidator,
    *,
    stage: HexagonalStaticAuditStage | None = None,
    config: HexagonalAuditStageConfig | None = None,
    candidate_relative_paths: Sequence[str] | None = None,
) -> tuple[HexagonalAuditStageOutcome, ConsolidatedHexagonalSummary]:
    """Run HexagonalStaticAuditStage and merge enabled findings into `consolidator`."""
    active_stage = stage or HexagonalStaticAuditStage()
    outcome = active_stage.run_on_workspace(
        workspace_root=workspace_root,
        config=config,
        candidate_relative_paths=candidate_relative_paths,
    )

    accepted_count = 0
    skipped_disabled = 0

    for finding in outcome.findings:
        if not consolidator.is_rule_enabled(finding.rule_id):
            skipped_disabled += 1
            continue

        resolved_severity = consolidator.effective_severity(finding.rule_id, finding.severity)
        adjusted_finding: Finding = (
            dataclasses.replace(finding, severity=resolved_severity)
            if resolved_severity != finding.severity
            else finding
        )
        stored = consolidator.add_finding(adjusted_finding)
        if stored is not None:
            accepted_count += 1

    summary = ConsolidatedHexagonalSummary(
        evaluated_units=outcome.evaluated_units,
        cache_hits=outcome.cache_hits,
        cache_misses=outcome.cache_misses,
        emitted_findings=len(outcome.findings),
        accepted_findings=accepted_count,
        skipped_disabled_rules=skipped_disabled,
        diagnostics_count=len(outcome.diagnostics),
    )
    return (outcome, summary)


def build_default_hexagonal_stage(
    rules: tuple[UnitRuleEvaluatorPort, ...] | None = None,
    cache: IncrementalCachePort | None = None,
) -> HexagonalStaticAuditStage:
    """Factory creating a HexagonalStaticAuditStage with optional rule and cache overrides."""
    if rules is None:
        return HexagonalStaticAuditStage(cache=cache)
    return HexagonalStaticAuditStage(rules=rules, cache=cache)


def run_default_unit_rule_stage(
    root: Path,
    config: AuditConfig,
    result: AuditResult,
    consolidator: AuditConsolidator,
) -> ConsolidatedHexagonalSummary:
    """Execute the non-overlapping normalized unit rules and register their summary section."""
    discovered_rel_paths = [df.relative_path for df in result.discovered_files] if result.discovered_files else None
    stage_cfg = HexagonalAuditStageConfig(
        target_standard=getattr(config, "target_standard", "c++17") or "c++17",
        enabled_rule_ids=frozenset({"INC-MISSING-GUARD"}),
        enable_ast_parsing=False,
        include_sarif=False,
    )
    _outcome, summary = execute_and_consolidate_hexagonal_stage(
        workspace_root=root,
        consolidator=consolidator,
        config=stage_cfg,
        candidate_relative_paths=discovered_rel_paths,
    )
    consolidator.add_section(
        ComponentSection(
            component_id="core.hexagonal_rules",
            dimension="core",
            display_name="Hexagonal Decoupled Rule Engine",
            summary=(
                f"Evaluated {summary.evaluated_units} normalized unit(s); "
                f"consolidated {summary.accepted_findings} finding(s)."
            ),
            detected=summary.accepted_findings > 0,
            metrics={
                "evaluated_units": summary.evaluated_units,
                "accepted_findings": summary.accepted_findings,
                "cache_hits": summary.cache_hits,
                "cache_misses": summary.cache_misses,
                "diagnostics_count": summary.diagnostics_count,
            },
        )
    )
    return summary
'''

CUSTOM_RULES_CONTENT = '''"""Compilation and evaluation of user-defined custom lexical rules."""

from __future__ import annotations

import logging
import re
from typing import Any

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.rules import RuleDefinition

_DEFAULT_C_FAMILY_EXTENSIONS: tuple[str, ...] = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
)


def compile_custom_rule_definitions(
    raw_rules: list[dict[str, Any]],
    logger: logging.Logger,
) -> list[RuleDefinition]:
    """Validate and translate raw custom-rule dicts into `RuleDefinition` instances."""
    custom_defs: list[RuleDefinition] = []
    for raw_cr in raw_rules:
        if not isinstance(raw_cr, dict) or not raw_cr.get("enabled", True):
            continue
        rid = str(raw_cr.get("rule_id", "")).strip()
        pat = str(raw_cr.get("pattern", "")).strip()
        if not rid or not pat:
            continue
        try:
            re.compile(pat, re.MULTILINE)
        except re.error:
            logger.warning("Skipping invalid custom rule regex for '%s'.", rid)
            continue

        sev = str(raw_cr.get("severity", "Medium"))
        if sev not in VALID_SEVERITIES:
            sev = "Medium"

        exts_raw = raw_cr.get("applicable_extensions") or _DEFAULT_C_FAMILY_EXTENSIONS
        exts = tuple(str(x).strip().lower() for x in exts_raw if str(x).strip())

        custom_defs.append(
            RuleDefinition(
                rule_id=rid,
                title=str(raw_cr.get("title") or rid),
                description=str(
                    raw_cr.get("why_problem")
                    or raw_cr.get("description")
                    or "Regra customizada definida pelo usuário."
                ),
                category=str(raw_cr.get("category") or "cpp_compatibility"),
                default_severity=sev,
                default_confidence="Medium",
                applicable_extensions=exts,
                detection_method="regex_code" if raw_cr.get("detection_method") != "regex_raw" else "regex_raw",
                pattern=pat,
                message=str(raw_cr.get("message") or raw_cr.get("title") or rid),
                investigation_guidance=str(
                    raw_cr.get("recommendation") or "Revisar ocorrência conforme regra customizada."
                ),
                false_positives=str(
                    raw_cr.get("false_positives") or "Validar contexto da regra customizada."
                ),
                validation_status="custom",
            )
        )
    return custom_defs


def run_custom_lexical_rules(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
) -> int:
    """Register and evaluate safe user-defined custom lexical rules over scanned C-family files."""
    if not context.config.custom_rules:
        return 0
    c_art = context.shared_artifacts.get("c_family_lexical")
    if not isinstance(c_art, LexicalScanArtifacts) or not c_art.scanned_files:
        return 0

    custom_defs = compile_custom_rule_definitions(context.config.custom_rules, context.logger)
    if not custom_defs:
        return 0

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
    return len(custom_defs)
'''

C_FAMILY_PASSES_CONTENT = '''"""Coordinated C/C++ static analysis passes (pre-graph and post-graph stages)."""

from __future__ import annotations

from typing import Any, Callable

from hermitcore.analyzers.abi_dependencies import run_abi_and_dependencies_analysis
from hermitcore.analyzers.ast_declarations import run_ast_declarations_analysis
from hermitcore.analyzers.code_quality import run_code_quality_analysis
from hermitcore.analyzers.compiler_compat import run_compiler_compatibility_analysis
from hermitcore.analyzers.include_preprocessor import run_include_and_preprocessor_analysis
from hermitcore.analyzers.security_cwe import run_security_cwe_analysis
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts, scan_c_family_workspace

ProgressReporter = Callable[[str, str, float], None]


def ensure_c_family_lexical_artifacts(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
) -> LexicalScanArtifacts:
    """Return cached C-family lexical scan artifacts, scanning the workspace on demand."""
    c_art = context.shared_artifacts.get("c_family_lexical")
    if isinstance(c_art, LexicalScanArtifacts):
        return c_art
    return scan_c_family_workspace(context, consolidator)


def run_pre_graph_c_family_passes(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_art: LexicalScanArtifacts,
    build_artifacts: Any,
    report_progress: ProgressReporter,
) -> None:
    """Execute Include/Preprocessor, Compiler Compatibility, and AST Declaration passes."""
    if c_art.scanned_files or build_artifacts.translation_units:
        report_progress(
            "include_pp",
            "Analisando Includes v2, Pré-processador e Compatibilidade de Compiladores...",
            0.56,
        )
        run_include_and_preprocessor_analysis(context, consolidator, c_art, build_artifacts)
        run_compiler_compatibility_analysis(context, consolidator, c_art, build_artifacts)

    if c_art.scanned_files:
        report_progress("ast_decl", "Analisando AST de declarações e definições C/C++...", 0.59)
        run_ast_declarations_analysis(context, consolidator, c_art)


def run_post_graph_c_family_passes(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_art: LexicalScanArtifacts,
    report_progress: ProgressReporter,
) -> None:
    """Execute ABI/Dependency, Code Quality, and Offline Security (CWE) passes."""
    if c_art.scanned_files or context.result.projects:
        report_progress(
            "abi_deps",
            "Auditando fronteiras ABI, #pragma pack e drift CRT entre projetos...",
            0.66,
        )
        run_abi_and_dependencies_analysis(context, consolidator, c_art)

    if c_art.scanned_files:
        report_progress(
            "quality_security",
            "Auditando complexidade (AST) e padrões de segurança CWE...",
            0.68,
        )
        run_code_quality_analysis(context, consolidator, c_art)
        run_security_cwe_analysis(context, consolidator, c_art)
'''

ORCHESTRATOR_CONTENT = '''"""Analyzers stage orchestrator: executes registered language, build, platform, and plugin components."""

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

    _prog("tu_context", "Construindo TranslationUnitContext e lendo compile_commands.json...", 0.32)
    build_artifacts = build_translation_unit_contexts(context, consolidator)

    _run_language_modules(active_registry, context, consolidator, _prog)
    _run_build_integrations(active_registry, context, consolidator, _prog)

    c_art = ensure_c_family_lexical_artifacts(context, consolidator)
    run_pre_graph_c_family_passes(context, consolidator, c_art, build_artifacts, _prog)

    _run_platform_analyzers(active_registry, context, consolidator, _prog)

    _prog("graph_recompute", "Recalculando grafo de impacto transitivo...", 0.65)
    recompute_graph_metrics_and_impact(result)

    run_post_graph_c_family_passes(context, consolidator, c_art, _prog)
    run_default_unit_rule_stage(root, config, result, consolidator)

    _run_technology_plugins(active_registry, context, consolidator, _prog)
    run_custom_lexical_rules(context, consolidator)
    _catalog_external_dependencies(context)

    _prog("vuln_intel", "Extraindo versões confirmadas e consultando base offline de vulnerabilidades...", 0.80)
    run_component_version_and_vuln_intel_analysis(context, consolidator)

    _prog("consolidate", "Consolidando findings, supressões e estimativas...", 0.82)
    consolidator.finalize()
    apply_suppressions_and_baseline(context)

    _prog("risk_readiness", "Calculando Risco de Compilação e Matriz de Prontidão...", 0.85)
    compute_compile_risk_and_readiness(context)

    result.coverage.files_discovered_only = sum(
        1 for f in result.discovered_files if f.status == "discovered_only"
    )
'''

NO_LEGACY_LAYERS_TEST = '''

def test_no_legacy_hexagonal_layers_remain() -> None:
    """Path A architecture guard: legacy partial hexagonal layers must stay consolidated."""
    forbidden_dirs = ("domain", "application", "adapters")
    present = [name for name in forbidden_dirs if (SRC_ROOT / name).exists()]
    assert not present, f"Legacy hexagonal layer directory(ies) reintroduced: {present}"
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def write_if_changed(path: Path, content: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def _assert_no_orchestrator_monkeypatches() -> None:
    moved_symbols = (
        "run_abi_and_dependencies_analysis",
        "run_ast_declarations_analysis",
        "run_code_quality_analysis",
        "run_compiler_compatibility_analysis",
        "run_include_and_preprocessor_analysis",
        "run_security_cwe_analysis",
    )
    hits: list[str] = []
    for py_file in sorted(TESTS.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        for sym in moved_symbols:
            if f"orchestrator.{sym}" in text:
                hits.append(f"{py_file.relative_to(ROOT).as_posix()}: references orchestrator.{sym}")
    if hits:
        raise RuntimeError("Found test references to moved orchestrator symbols:\n" + "\n".join(hits))


def _format_from_import(module: str, names: list[tuple[str, str | None]]) -> str:
    rendered = [f"{orig} as {alias}" if alias else orig for orig, alias in names]
    single = f"from {module} import {', '.join(rendered)}"
    if len(single) <= 105:
        return single
    body = "\n".join(f"    {item}," for item in rendered)
    return f"from {module} import (\n{body}\n)"


def rewrite_tdd_test_imports(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    lines = text.splitlines(keepends=True)

    replacements: list[tuple[int, int, str]] = []
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom) or not node.module or node.end_lineno is None:
            continue
        if node.module == "hermitcore.adapters.cache.sqlite_cache":
            items = [(a.name, a.asname) for a in node.names]
            replacements.append((node.lineno - 1, node.end_lineno, _format_from_import("hermitcore.cache", items) + "\n"))
        elif node.module == "hermitcore.application.hexagonal_audit_stage":
            items = [(a.name, a.asname) for a in node.names]
            replacements.append(
                (node.lineno - 1, node.end_lineno, _format_from_import("hermitcore.analyzers.unit_rule_stage", items) + "\n")
            )
        elif node.module == "hermitcore.application.hexagonal_consolidator_bridge":
            sarif_items = [(a.name, a.asname) for a in node.names if a.name == "export_audit_result_to_sarif"]
            stage_items = [(a.name, a.asname) for a in node.names if a.name != "export_audit_result_to_sarif"]
            stmt_lines: list[str] = []
            if stage_items:
                stmt_lines.append(_format_from_import("hermitcore.analyzers.unit_rule_stage", stage_items))
            if sarif_items:
                stmt_lines.append(_format_from_import("hermitcore.reporting.sarif_report", sarif_items))
            replacements.append((node.lineno - 1, node.end_lineno, "\n".join(stmt_lines) + "\n"))

    if not replacements:
        return False

    for start_idx, end_idx, new_text in reversed(replacements):
        lines[start_idx:end_idx] = [new_text]

    path.write_text("".join(lines), encoding="utf-8")
    return True


def _assert_zero_legacy_layer_refs() -> None:
    prefixes = ("hermitcore.application", "hermitcore.adapters")
    hits: list[str] = []
    for base in (ROOT / "src", TESTS):
        for py_file in sorted(base.rglob("*.py")):
            if OLD_APP_DIR in py_file.parents or OLD_ADAPTERS_DIR in py_file.parents:
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if any(alias.name == p or alias.name.startswith(p + ".") for p in prefixes):
                            hits.append(f"{py_file.relative_to(ROOT).as_posix()}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if any(node.module == p or node.module.startswith(p + ".") for p in prefixes):
                        hits.append(f"{py_file.relative_to(ROOT).as_posix()}:{node.lineno}: from {node.module}")
    if hits:
        raise RuntimeError("Remaining references to legacy application/adapters layers:\n" + "\n".join(hits))


def update_arch_tests() -> bool:
    text = TESTS_ARCH.read_text(encoding="utf-8")
    updated = text
    updated = updated.replace('    "application",\n', "")
    if "def test_no_legacy_hexagonal_layers_remain(" not in updated:
        updated = updated.rstrip() + "\n" + NO_LEGACY_LAYERS_TEST.lstrip("\n")
    if updated == text:
        return False
    TESTS_ARCH.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    _assert_no_orchestrator_monkeypatches()

    changed: list[Path] = []
    for path, content in (
        (CACHE_PATH, CACHE_CONTENT),
        (UNIT_STAGE_PATH, UNIT_STAGE_CONTENT),
        (CUSTOM_RULES_PATH, CUSTOM_RULES_CONTENT),
        (C_FAMILY_PASSES_PATH, C_FAMILY_PASSES_CONTENT),
        (ORCHESTRATOR_PATH, ORCHESTRATOR_CONTENT),
    ):
        if write_if_changed(path, content):
            changed.append(path)

    for test_path in TDD_TEST_PATHS:
        if test_path.exists() and rewrite_tdd_test_imports(test_path):
            changed.append(test_path)

    if update_arch_tests():
        changed.append(TESTS_ARCH)

    _assert_zero_legacy_layer_refs()

    removed_dirs: list[Path] = []
    for legacy_dir in (OLD_APP_DIR, OLD_ADAPTERS_DIR):
        if legacy_dir.exists():
            shutil.rmtree(legacy_dir)
            removed_dirs.append(legacy_dir)

    validate_targets = [
        CACHE_PATH,
        UNIT_STAGE_PATH,
        CUSTOM_RULES_PATH,
        C_FAMILY_PASSES_PATH,
        ORCHESTRATOR_PATH,
        TESTS_ARCH,
        *[p for p in TDD_TEST_PATHS if p.exists()],
    ]
    for target in validate_targets:
        validate_python_file(target)

    if changed or removed_dirs:
        if changed:
            print("Created/modified and validated:")
            for p in changed:
                print(f"  - {p.relative_to(ROOT).as_posix()}")
        if removed_dirs:
            print("Removed consolidated legacy directories:")
            for d in removed_dirs:
                print(f"  - {d.relative_to(ROOT).as_posix()}/")
    else:
        print("No changes needed (already idempotent). All targets validated.")


if __name__ == "__main__":
    main()