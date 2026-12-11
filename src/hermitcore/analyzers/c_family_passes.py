"""Coordinated C/C++ static analysis passes (pre-graph and post-graph stages)."""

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
