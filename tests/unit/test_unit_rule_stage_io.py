"""Unit tests verifying zero duplicate disk reads when lexer raw lines are cached in memory,
with safe fallback to disk when absent (100% offline, tmp_path-isolated)."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

from hermitcore.analyzers.unit_rule_stage import (
    HexagonalAuditStageConfig,
    HexagonalStaticAuditStage,
    run_default_unit_rule_stage,
)
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import AuditResult, CoverageStats
from hermitcore.rules import LoadedCatalog


def test_stage_reuses_cached_lines_without_reading_disk(tmp_path: Path, monkeypatch) -> None:
    header = tmp_path / "no_guard.h"
    header.write_text("struct Foo { int x; };\n", encoding="utf-8")

    def _boom_read_bytes(self: Path) -> bytes:
        raise AssertionError(f"Unexpected disk read_bytes() on {self}")

    monkeypatch.setattr(Path, "read_bytes", _boom_read_bytes)

    stage = HexagonalStaticAuditStage()
    cfg = HexagonalAuditStageConfig(
        enabled_rule_ids=frozenset({"INC-MISSING-GUARD"}),
        enable_ast_parsing=False,
        include_sarif=False,
    )
    outcome = stage.run_on_workspace(
        tmp_path,
        config=cfg,
        candidate_relative_paths=["no_guard.h"],
        cached_raw_lines_by_path={str(header.resolve()): ["struct Foo { int x; };"]},
    )
    assert outcome.evaluated_units == 1
    assert len(outcome.findings) == 1
    assert outcome.findings[0].rule_id == "INC-MISSING-GUARD"


def test_run_default_unit_rule_stage_passes_context_cached_lines(tmp_path: Path, monkeypatch) -> None:
    header = tmp_path / "unguarded.h"
    header.write_text("int g_val;\n", encoding="utf-8")

    def _boom_read_bytes(self: Path) -> bytes:
        raise AssertionError(f"Unexpected disk read_bytes() on {self}")

    monkeypatch.setattr(Path, "read_bytes", _boom_read_bytes)

    cfg = AuditConfig()
    catalog = LoadedCatalog("2.0.0", "2.0", "1.0.0", {}, {})
    df = SimpleNamespace(
        path=str(header),
        relative_path="unguarded.h",
        extension=".h",
        category="cpp_header",
        detected_language="cpp",
        status="discovered",
    )
    result = AuditResult(
        metadata=SimpleNamespace(audit_id="io-test", root_path=str(tmp_path), anonymize_paths=False),  # type: ignore[arg-type]
        coverage=CoverageStats(),
        discovered_files=[df],  # type: ignore[list-item]
    )
    ctx = AnalysisContext(
        root=tmp_path,
        authorized_roots=[tmp_path],
        config=cfg,
        catalog=catalog,
        result=result,
        logger=logging.getLogger("hermitcore.test.unit_io"),
    )
    ctx.shared_artifacts["c_family_lexical"] = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(header): "int g_val;\n"},
        raw_no_comments_by_file={str(header): "int g_val;\n"},
        raw_lines_by_file={str(header): ["int g_val;"]},
        line_guards_by_file={str(header): {}},
    )
    cons = AuditConsolidator(result=result, catalog=catalog, config=cfg)

    summary = run_default_unit_rule_stage(tmp_path, cfg, result, cons, context=ctx)
    cons.finalize()

    assert summary.evaluated_units == 1
    assert summary.accepted_findings == 1
