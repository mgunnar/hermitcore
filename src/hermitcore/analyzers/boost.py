"""Backward-compatible wrapper delegating Boost analysis to `hermitcore.plugins.boost.BoostPlugin`."""

from __future__ import annotations

import logging
from pathlib import Path

from hermitcore.analyzers.cpp_lexical import LexicalScanArtifacts
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import AuditResult
from hermitcore.plugins.boost.plugin import (
    BoostPlugin,
    _classify_boost_header,
    _decode_boost_version_int,
)
from hermitcore.rules import LoadedCatalog

__all__ = [
    "BoostPlugin",
    "_classify_boost_header",
    "_decode_boost_version_int",
    "run_boost_analysis",
]


def run_boost_analysis(
    authorized_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    artifacts: LexicalScanArtifacts,
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
    context: AnalysisContext | None = None,
) -> None:
    """Execute BoostPlugin using an existing or ad-hoc AnalysisContext."""
    root = authorized_roots[0] if authorized_roots else Path(result.metadata.root_path or ".")
    ctx = context or AnalysisContext(
        root=root,
        authorized_roots=authorized_roots,
        config=config,
        catalog=catalog,
        result=result,
        logger=logging.getLogger("hermitcore"),
        shared_artifacts={"c_family_lexical": artifacts},
    )
    if "c_family_lexical" not in ctx.shared_artifacts:
        ctx.shared_artifacts["c_family_lexical"] = artifacts
    cons = consolidator or AuditConsolidator(result=result, catalog=catalog, config=config)
    BoostPlugin().analyze(ctx, cons)
