"""Backward-compatible facade delegating lexical C/C++ analysis to `languages.common`, `languages.c`, and `languages.cpp`."""

from __future__ import annotations

import logging
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.c.module import CLanguageModule
from hermitcore.languages.common.lexer import (
    KNOWN_SYSTEM_HEADERS,
    LexicalScanArtifacts,
    resolve_include_path as _resolve_include_path,
    scan_c_family_workspace,
    strip_comments_and_strings,
)
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.languages.cpp.module import CPP_LANGUAGE_CATEGORIES, CppLanguageModule
from hermitcore.models.audit import AuditResult
from hermitcore.rules import LoadedCatalog

__all__ = [
    "KNOWN_SYSTEM_HEADERS",
    "LexicalScanArtifacts",
    "run_cpp_lexical_analysis",
    "strip_comments_and_strings",
]


def run_cpp_lexical_analysis(
    root: Path,
    authorized_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
    context: AnalysisContext | None = None,
) -> LexicalScanArtifacts:
    """Run C-family lexical scan plus distinct C and C++ language modules (compatibility wrapper)."""
    ctx = context or AnalysisContext(
        root=root,
        authorized_roots=authorized_roots,
        config=config,
        catalog=catalog,
        result=result,
        logger=logging.getLogger("hermitcore"),
    )
    cons = consolidator or AuditConsolidator(result=result, catalog=catalog, config=config)

    artifacts = scan_c_family_workspace(ctx, cons)
    CLanguageModule().analyze(ctx, cons)
    CppLanguageModule().analyze(ctx, cons)

    # Evaluate remaining non-language-specific lexical rules (e.g. x64_portability) until PlatformAnalyzer runs them
    extra_lexical_rules = [
        r
        for r in catalog.rules.values()
        if r.category not in CPP_LANGUAGE_CATEGORIES and r.detection_method in ("regex_code", "regex_raw")
    ]
    if extra_lexical_rules:
        evaluate_lexical_rules(
            files=artifacts.scanned_files,
            rules=extra_lexical_rules,
            artifacts=artifacts,
            context=ctx,
            consolidator=cons,
            origin_component="platform.windows_x64",
            origin_dimension="platform",
            limitations_note=(
                "Lexical portability heuristics cannot evaluate typedef chains or full type widths; "
                "verify under native x64 compilation."
            ),
        )

    return artifacts
