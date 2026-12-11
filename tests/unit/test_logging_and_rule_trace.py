"""Positive and negative unit tests for structured logging, debug.jsonl output,
StageTimer, surgical rule/file tracing, and CLI trace flags (100% offline, tmp_path-isolated)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from hermitcore.cli import build_parser
from hermitcore.config import AuditConfig, RuleOverride
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.languages.common.rule_runner import MAX_EVIDENCE_PER_SCOPE, evaluate_lexical_rules
from hermitcore.logging_config import close_logging_handlers, configure_logging, resolve_log_level
from hermitcore.models.audit import AuditResult, CoverageStats
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.rules import LoadedCatalog, RuleDefinition
from hermitcore.util.debug_trace import (
    RuleTraceFilter,
    StageTimer,
    get_active_rule_trace,
    rule_trace_scope,
)
from hermitcore.util.safe_paths import UnsafePathError


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _make_rule(
    rule_id: str,
    *,
    pattern: str | None = r"\blegacy_fn\s*\(",
    exts: tuple[str, ...] = (".cpp",),
    enabled: bool = True,
) -> RuleDefinition:
    return RuleDefinition(
        rule_id=rule_id,
        title=f"Title {rule_id}",
        description=f"Desc {rule_id}",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=exts,
        detection_method="regex_code",
        pattern=pattern,
        message=f"Hit {rule_id}",
        investigation_guidance="Fix it.",
        false_positives="None.",
        validation_status="validated",
        enabled=enabled,
    )


def test_configure_logging_levels_and_no_duplicate_handlers(tmp_path: Path) -> None:
    try:
        assert resolve_log_level() == logging.INFO
        assert resolve_log_level(verbose=True) == logging.DEBUG
        assert resolve_log_level(quiet=True) == logging.ERROR
        assert resolve_log_level(log_level="warning") == logging.WARNING

        log_path = tmp_path / "out" / "audit.log"
        jsonl_path = tmp_path / "out" / "debug.jsonl"
        logger = configure_logging(log_level="WARNING", log_file=log_path, debug_jsonl_path=jsonl_path)
        assert len(logger.handlers) == 3

        # Reconfiguring must not stack duplicate handlers
        logger = configure_logging(log_level="DEBUG", log_file=log_path, debug_jsonl_path=jsonl_path)
        assert len(logger.handlers) == 3
    finally:
        close_logging_handlers()


@pytest.mark.parametrize("bad_level", ["", "   ", "TRACE", "VERBOSE", "999"])
def test_negative_invalid_log_level_raises_without_breaking_handlers(bad_level: str) -> None:
    try:
        logger = configure_logging(verbose=False)
        before_count = len(logger.handlers)
        with pytest.raises(ValueError, match="Invalid log_level"):
            configure_logging(log_level=bad_level)
        assert len(logger.handlers) == before_count
    finally:
        close_logging_handlers()


def test_negative_log_files_inside_audited_root_are_blocked(tmp_path: Path) -> None:
    audited_root = tmp_path / "repo"
    audited_root.mkdir()
    try:
        with pytest.raises(UnsafePathError):
            configure_logging(
                log_file=audited_root / "audit.log",
                authorized_roots=[audited_root],
            )
        with pytest.raises(UnsafePathError):
            configure_logging(
                debug_jsonl_path=audited_root / "debug.jsonl",
                authorized_roots=[audited_root],
            )
    finally:
        close_logging_handlers()


def test_rule_trace_filter_normalization_and_empty_inputs() -> None:
    empty_filter = RuleTraceFilter.from_inputs(["", "   "], ["  "])
    assert not empty_filter.enabled
    assert not empty_filter.is_filtered
    assert not empty_filter.matches(rule_id="R1", file_path="a.cpp")

    f = RuleTraceFilter.from_inputs(["  ext-01 "], ["src\\Core"])
    assert f.enabled and f.is_filtered
    assert f.matches(rule_id="EXT-01", file_path="C:\\repo\\src\\core\\main.cpp")
    assert not f.matches(rule_id="EXT-02", file_path="C:\\repo\\src\\core\\main.cpp")
    assert not f.matches(rule_id="EXT-01", file_path="C:\\repo\\other\\main.cpp")
    assert f.matches(rule_id="EXT-01", file_path="", global_rule_event=True)


def test_stage_timer_records_ok_and_error_in_debug_jsonl(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "debug.jsonl"
    try:
        configure_logging(log_level="ERROR", debug_jsonl_path=jsonl_path)
        stage_logger = logging.getLogger("hermitcore.test.stage")

        with StageTimer(stage_logger, "demo_ok", details={"items": 3}):
            pass

        with pytest.raises(RuntimeError, match="boom"):
            with StageTimer(stage_logger, "demo_fail"):
                raise RuntimeError("boom")
    finally:
        close_logging_handlers()

    records = _read_jsonl(jsonl_path)
    events = [r["event"] for r in records if isinstance(r.get("event"), dict)]
    completed = {e["stage"]: e for e in events if e.get("event") == "stage.completed"}
    assert completed["demo_ok"]["status"] == "ok"
    assert completed["demo_ok"]["items"] == 3
    assert completed["demo_ok"]["duration_ms"] >= 0.0
    assert completed["demo_fail"]["status"] == "error"
    assert completed["demo_fail"]["error_type"] == "RuntimeError"


def test_rule_runner_trace_records_hits_misses_skips_and_cap_in_debug_jsonl(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "trace_runner.jsonl"
    fp_hit = tmp_path / "hit.cpp"
    fp_miss = tmp_path / "miss.cpp"
    fp_wrong_ext = tmp_path / "notes.adb"
    fp_missing_art = tmp_path / "missing.cpp"

    r_hit = _make_rule("TR-HIT", pattern=r"\blegacy_fn\s*\(", exts=(".cpp",))
    r_disabled = _make_rule("TR-DISABLED", pattern=r"\blegacy_fn\s*\(", exts=(".cpp",))
    r_bad_re = _make_rule("TR-BADRE", pattern="[unclosed(", exts=(".cpp",))

    cfg = AuditConfig(
        rule_overrides={"TR-DISABLED": RuleOverride(enabled=False, justification="Disabled in test")}
    )
    catalog = LoadedCatalog(
        catalog_version="2.0.0",
        schema_version="2.0",
        knowledge_base_version="1.0.0",
        rules={r.rule_id: r for r in (r_hit, r_disabled, r_bad_re)},
        knowledge_base={},
    )
    result = AuditResult(
        metadata=SimpleNamespace(audit_id="t", root_path=str(tmp_path), anonymize_paths=False),  # type: ignore[arg-type]
        coverage=CoverageStats(),
    )
    ctx = AnalysisContext(
        root=tmp_path,
        authorized_roots=[tmp_path],
        config=cfg,
        catalog=catalog,
        result=result,
        logger=logging.getLogger("hermitcore.test.runner"),
    )
    consolidator = AuditConsolidator(result=result, catalog=catalog, config=cfg)

    def _df(p: Path, ext: str) -> SimpleNamespace:
        return SimpleNamespace(
            path=str(p),
            relative_path=p.name,
            extension=ext,
            category="cpp_source",
            detected_language="cpp",
            owning_projects=[],
        )

    files = [
        _df(fp_hit, ".cpp"),
        _df(fp_miss, ".cpp"),
        _df(fp_wrong_ext, ".adb"),
        _df(fp_missing_art, ".cpp"),
    ]
    hit_lines = ["legacy_fn();" for _ in range(MAX_EVIDENCE_PER_SCOPE + 1)]
    arts = LexicalScanArtifacts(
        scanned_files=files,  # type: ignore[arg-type]
        sanitized_code_by_file={
            str(fp_hit): "\n".join(hit_lines) + "\n",
            str(fp_miss): "int clean = 42;\n",
            str(fp_wrong_ext): "legacy_fn();\n",
        },
        raw_no_comments_by_file={
            str(fp_hit): "\n".join(hit_lines) + "\n",
            str(fp_miss): "int clean = 42;\n",
            str(fp_wrong_ext): "legacy_fn();\n",
        },
        raw_lines_by_file={
            str(fp_hit): hit_lines,
            str(fp_miss): ["int clean = 42;"],
            str(fp_wrong_ext): ["legacy_fn();"],
        },
        line_guards_by_file={str(fp_hit): {}, str(fp_miss): {}, str(fp_wrong_ext): {}},
    )

    try:
        configure_logging(log_level="ERROR", debug_jsonl_path=jsonl_path)
        with rule_trace_scope(RuleTraceFilter(trace_all=True)):
            evaluate_lexical_rules(
                files=files,  # type: ignore[arg-type]
                rules=[r_hit, r_disabled, r_bad_re],
                artifacts=arts,
                context=ctx,
                consolidator=consolidator,
                origin_component="test",
                origin_dimension="core",
                limitations_note="Test.",
            )
    finally:
        close_logging_handlers()

    events = [r["event"] for r in _read_jsonl(jsonl_path) if isinstance(r.get("event"), dict)]
    assert any(e.get("event") == "rule.skipped" and e.get("rule_id") == "TR-DISABLED" and e["details"]["reason"] == "disabled" for e in events)
    assert any(e.get("event") == "rule.skipped" and e.get("rule_id") == "TR-BADRE" and e["details"]["reason"] == "invalid_regex" for e in events)
    assert any(e.get("event") == "file.skipped" and "missing.cpp" in e.get("file_path", "") for e in events)
    assert any(e.get("event") == "rule.skipped" and e.get("rule_id") == "TR-HIT" and e["details"]["reason"] == "extension_mismatch" for e in events)
    assert any(e.get("event") == "rule.no_match" and e.get("rule_id") == "TR-HIT" and "miss.cpp" in e.get("file_path", "") for e in events)
    assert any(e.get("event") == "rule.match" and e.get("rule_id") == "TR-HIT" and e["details"]["capped"] is True for e in events)


def test_consolidator_trace_records_accepted_merged_override_and_disabled(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "trace_cons.jsonl"
    cfg = AuditConfig(
        rule_overrides={
            "C-OV": RuleOverride(enabled=True, severity_override="Critical", justification="Escalate"),
            "C-OFF": RuleOverride(enabled=False, justification="Mute"),
        }
    )
    catalog = LoadedCatalog("2.0.0", "2.0", "1.0.0", {}, {})
    result = AuditResult(
        metadata=SimpleNamespace(audit_id="t", root_path=str(tmp_path), anonymize_paths=False),  # type: ignore[arg-type]
        coverage=CoverageStats(),
    )
    cons = AuditConsolidator(result=result, catalog=catalog, config=cfg)

    def _finding(rid: str, line: int) -> Finding:
        return Finding(
            finding_id="F-TMP",
            rule_id=rid,
            title=rid,
            description=rid,
            category="cpp_compatibility",
            severity="Medium",
            confidence="High",
            status="Confirmed",
            evidence=[EvidenceItem(path=str(tmp_path / "a.cpp"), line_start=line, line_end=line, snippet="x()")],
            affected_projects=["App"],
            affected_project_ids=["proj_1"],
        )

    try:
        configure_logging(log_level="ERROR", debug_jsonl_path=jsonl_path)
        with rule_trace_scope(RuleTraceFilter(trace_all=True)):
            assert cons.add_finding(_finding("C-OFF", 1)) is None
            assert cons.add_finding(_finding("C-OV", 2)) is not None
            assert cons.add_finding(_finding("C-OV", 3)) is not None
    finally:
        close_logging_handlers()

    events = [r["event"] for r in _read_jsonl(jsonl_path) if isinstance(r.get("event"), dict)]
    assert any(e.get("event") == "consolidator.suppressed_disabled" and e.get("rule_id") == "C-OFF" for e in events)
    assert any(e.get("event") == "consolidator.severity_overridden" and e.get("rule_id") == "C-OV" for e in events)
    assert any(e.get("event") == "consolidator.accepted" and e.get("rule_id") == "C-OV" for e in events)
    assert any(e.get("event") == "consolidator.merged_duplicate" and e.get("rule_id") == "C-OV" for e in events)


def test_cli_parses_logging_and_trace_flags_and_rejects_invalid_level() -> None:
    parser = build_parser()
    ns = parser.parse_args(
        [
            "scan",
            "C:/dummy/repo",
            "--output",
            "C:/dummy/out",
            "--log-level",
            "debug",
            "--trace-rule",
            "CPP-001",
            "--trace-rule",
            "INC-MISSING-GUARD",
            "--trace-file",
            "widget.cpp",
            "--debug-jsonl",
        ]
    )
    assert ns.log_level == "DEBUG"
    assert ns.trace_rule == ["CPP-001", "INC-MISSING-GUARD"]
    assert ns.trace_file == ["widget.cpp"]
    assert ns.debug_jsonl is True

    with pytest.raises(SystemExit):
        parser.parse_args(["scan", "C:/dummy/repo", "--output", "C:/dummy/out", "--log-level", "INVALID"])


def test_pipeline_writes_debug_jsonl_and_resets_trace_context(tmp_path: Path) -> None:
    repo = tmp_path / "mini_repo"
    out = tmp_path / "audit_out"
    repo.mkdir()
    out.mkdir()
    (repo / "legacy.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    cfg = AuditConfig()
    try:
        _res, run_dir = run_audit_pipeline(
            root=repo,
            output_parent=out,
            config=cfg,
            quiet=True,
            debug_jsonl=True,
            trace_files=("legacy.cpp",),
        )
    finally:
        close_logging_handlers()

    assert not get_active_rule_trace().enabled
    jsonl_path = run_dir / "metadata" / "debug.jsonl"
    assert jsonl_path.is_file()
    records = _read_jsonl(jsonl_path)
    assert len(records) > 0
    assert any(
        isinstance(r.get("event"), dict) and r["event"].get("event") == "stage.completed"
        for r in records
    )
