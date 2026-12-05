"""Backward-compatible wrapper delegating Codejock analysis to `CodejockPlugin` and generic third-party cataloging."""

from __future__ import annotations

import logging
from pathlib import Path

from hermitcore.analyzers.cpp_lexical import LexicalScanArtifacts
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.graph.builder import STANDARD_WINDOWS_SDK_LIBS
from hermitcore.models.audit import AuditResult
from hermitcore.plugins.codejock.plugin import CodejockPlugin
from hermitcore.plugins.third_party_catalog import catalog_other_third_party_deps
from hermitcore.rules import LoadedCatalog

__all__ = [
    "CodejockPlugin",
    "_catalog_other_third_party_deps",
    "run_codejock_and_third_party_analysis",
]


def _catalog_other_third_party_deps(
    legacy_msvc_rtimes: set[str],
    bins_by_name: dict[str, object],
    result: AuditResult,
) -> None:
    """Backward-compatible wrapper delegating to `catalog_other_third_party_deps`."""
    del bins_by_name
    ctx = AnalysisContext(
        root=Path(result.metadata.root_path or "."),
        authorized_roots=[],
        config=AuditConfig(),
        catalog=LoadedCatalog("1.0.0", "1.0", "1.0.0", {}, {}),
        result=result,
        logger=logging.getLogger("hermitcore"),
    )
    catalog_other_third_party_deps(ctx, STANDARD_WINDOWS_SDK_LIBS, legacy_msvc_rtimes)


def run_codejock_and_third_party_analysis(
    authorized_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    artifacts: LexicalScanArtifacts,
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
    context: AnalysisContext | None = None,
) -> None:
    """Execute CodejockPlugin and generic third-party dependency cataloger."""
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
    CodejockPlugin().analyze(ctx, cons)
    legacy_rtimes = {x.lower() for x in catalog.knowledge_base.get("msvc_legacy_runtimes", [])}
    catalog_other_third_party_deps(ctx, STANDARD_WINDOWS_SDK_LIBS, legacy_rtimes)
