"""Wave 20 (Script 81): Create positive, edge-case, and negative tests for `rule_runner.py`
without overwriting the Wave 82 trace instrumentation.

Idempotent script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_RUNNER_PATH = ROOT / "tests" / "unit" / "test_rule_runner_edge_and_negative.py"

TEST_RUNNER_CONTENT = r'''"""Positive, edge-case, and negative unit tests for `languages/common/rule_runner.py`
(deterministic, offline, tmp_path-isolated)."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from hermitcore.config import AuditConfig, RuleOverride
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.languages.common.rule_runner import (
    MAX_EVIDENCE_PER_SCOPE,
    _line_number_at,
    _newline_offsets,
    evaluate_lexical_rules,
)
from hermitcore.models.audit import AuditResult, CoverageStats
from hermitcore.rules import LoadedCatalog, RuleDefinition

_ISOLATED_TEST_LOGGER = "test_rule_runner_isolated"


def _make_rule(
    rule_id: str = "TST-LEX-01",
    *,
    detection_method: str = "regex_code",
    pattern: str | None = r"\blegacy_fn\s*\(",
    applicable_extensions: tuple[str, ...] = (".cpp", ".h"),
    category: str = "cpp_compatibility",
    default_severity: str = "High",
    default_confidence: str = "High",
    enabled: bool = True,
) -> RuleDefinition:
    return RuleDefinition(
        rule_id=rule_id,
        title=f"Title for {rule_id}",
        description=f"Description for {rule_id}",
        category=category,
        default_severity=default_severity,
        default_confidence=default_confidence,
        applicable_extensions=applicable_extensions,
        detection_method=detection_method,
        pattern=pattern,
        message=f"Matched {rule_id}",
        investigation_guidance="Migrate away.",
        false_positives="None.",
        validation_status="validated",
        enabled=enabled,
    )


def _build_env(
    tmp_path: Path,
    rules: list[RuleDefinition],
    *,
    overrides: dict[str, RuleOverride] | None = None,
) -> tuple[AnalysisContext, AuditConsolidator, AuditResult]:
    cfg = AuditConfig(rule_overrides=overrides or {})
    rule_map = {}
    for r in rules:
        ov = cfg.rule_overrides.get(r.rule_id)
        if ov is not None and not ov.enabled:
            rule_map[r.rule_id] = RuleDefinition(**{**r.__dict__, "enabled": False})
        else:
            rule_map[r.rule_id] = r
    catalog = LoadedCatalog(
        catalog_version="2.0.0",
        schema_version="2.0",
        knowledge_base_version="1.0.0",
        rules=rule_map,
        knowledge_base={},
    )
    result = AuditResult(
        metadata=SimpleNamespace(audit_id="test", root_path=str(tmp_path), anonymize_paths=False),  # type: ignore[arg-type]
        coverage=CoverageStats(),
    )
    context = AnalysisContext(
        root=tmp_path,
        authorized_roots=[tmp_path],
        config=cfg,
        catalog=catalog,
        result=result,
        logger=logging.getLogger(_ISOLATED_TEST_LOGGER),
    )
    consolidator = AuditConsolidator(result=result, catalog=catalog, config=cfg)
    return context, consolidator, result


def _make_df(path: Path, ext: str = ".cpp", detected_language: str = "cpp") -> SimpleNamespace:
    return SimpleNamespace(
        path=str(path),
        relative_path=path.name,
        extension=ext,
        category="cpp_source" if ext != ".h" else "cpp_header",
        detected_language=detected_language,
        owning_projects=[],
    )


def test_bisect_line_lookup_matches_linear_count_on_crlf_and_multiline() -> None:
    sample = "line1\r\nline2\n\nline4_token\r\nline5"
    offsets = _newline_offsets(sample)
    for idx in range(len(sample) + 1):
        assert _line_number_at(offsets, idx) == sample.count("\n", 0, idx) + 1


def test_regex_code_ignores_strings_while_regex_raw_inspects_strings(tmp_path: Path) -> None:
    fp = tmp_path / "main.cpp"
    raw_lines = [
        '// legacy_fn("comment")',
        'const char* s = "legacy_fn()";',
        "int x = legacy_fn();",
    ]
    sanitized_code = '\nconst char* s = "";\nint x = legacy_fn();\n'
    raw_no_comments = '\nconst char* s = "legacy_fn()";\nint x = legacy_fn();\n'

    r_code = _make_rule("TST-CODE", detection_method="regex_code", pattern=r"\blegacy_fn\s*\(")
    r_raw = _make_rule("TST-RAW", detection_method="regex_raw", pattern=r'"legacy_fn\(\)"')
    ctx, cons, res = _build_env(tmp_path, [r_code, r_raw])
    df = _make_df(fp)
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): sanitized_code},
        raw_no_comments_by_file={str(fp): raw_no_comments},
        raw_lines_by_file={str(fp): raw_lines},
        line_guards_by_file={str(fp): {}},
    )

    emitted = evaluate_lexical_rules(
        files=[df],  # type: ignore[list-item]
        rules=[r_code, r_raw],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test run.",
    )
    cons.finalize()

    assert emitted == 2
    by_id = {f.rule_id: f for f in res.findings}
    assert [e.line_start for e in by_id["TST-CODE"].evidence] == [3]
    assert [e.line_start for e in by_id["TST-RAW"].evidence] == [2]


def test_duplicate_extensions_in_rule_do_not_double_match(tmp_path: Path) -> None:
    fp = tmp_path / "dup.cpp"
    rule = _make_rule("TST-DUPEXT", applicable_extensions=(".cpp", ".CPP", " .cpp "))
    ctx, cons, res = _build_env(tmp_path, [rule])
    df = _make_df(fp)
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): "legacy_fn();\n"},
        raw_no_comments_by_file={str(fp): "legacy_fn();\n"},
        raw_lines_by_file={str(fp): ["legacy_fn();"]},
        line_guards_by_file={str(fp): {}},
    )

    evaluate_lexical_rules(
        files=[df],  # type: ignore[list-item]
        rules=[rule],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test.",
    )
    cons.finalize()

    assert len(res.findings) == 1
    assert len(res.findings[0].evidence) == 1


def test_evidence_cap_enforced_at_max_per_scope(tmp_path: Path) -> None:
    fp = tmp_path / "many.cpp"
    lines = ["legacy_fn();" for _ in range(MAX_EVIDENCE_PER_SCOPE + 25)]
    code = "\n".join(lines) + "\n"
    rule = _make_rule("TST-CAP")
    ctx, cons, res = _build_env(tmp_path, [rule])
    df = _make_df(fp)
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): code},
        raw_no_comments_by_file={str(fp): code},
        raw_lines_by_file={str(fp): lines},
        line_guards_by_file={str(fp): {}},
    )

    evaluate_lexical_rules(
        files=[df],  # type: ignore[list-item]
        rules=[rule],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test.",
    )
    cons.finalize()

    assert len(res.findings) == 1
    assert len(res.findings[0].evidence) == MAX_EVIDENCE_PER_SCOPE
    assert res.findings[0].evidence[0].line_start == 1
    assert res.findings[0].evidence[-1].line_start == MAX_EVIDENCE_PER_SCOPE


def test_x86_guard_and_ambiguous_header_downgrade_to_needs_review(tmp_path: Path) -> None:
    fp_x86 = tmp_path / "x86_only.cpp"
    fp_hdr = tmp_path / "shared.h"
    rule = _make_rule("TST-DOWNGRADE", default_confidence="High")
    ctx, cons, res = _build_env(tmp_path, [rule])
    df_x86 = _make_df(fp_x86, ext=".cpp", detected_language="cpp")
    df_hdr = _make_df(fp_hdr, ext=".h", detected_language="ambiguous_c_or_cpp")
    arts = LexicalScanArtifacts(
        scanned_files=[df_x86, df_hdr],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp_x86): "legacy_fn();\n", str(fp_hdr): "legacy_fn();\n"},
        raw_no_comments_by_file={str(fp_x86): "legacy_fn();\n", str(fp_hdr): "legacy_fn();\n"},
        raw_lines_by_file={str(fp_x86): ["legacy_fn();"], str(fp_hdr): ["legacy_fn();"]},
        line_guards_by_file={str(fp_x86): {1: "#ifdef _M_IX86"}, str(fp_hdr): {}},
    )

    evaluate_lexical_rules(
        files=[df_x86, df_hdr],  # type: ignore[list-item]
        rules=[rule],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Base note.",
    )
    cons.finalize()

    by_path = {f.evidence[0].path: f for f in res.findings}
    assert by_path[str(fp_x86)].status == "NeedsReview"
    assert by_path[str(fp_hdr)].status == "NeedsReview"
    assert by_path[str(fp_hdr)].confidence == "Medium"
    assert "ambiguous .h" in by_path[str(fp_hdr)].limitations


def test_universal_rule_with_empty_extensions_matches_any_extension(tmp_path: Path) -> None:
    fp = tmp_path / "custom.inl"
    rule = _make_rule("TST-UNIV", applicable_extensions=())
    ctx, cons, res = _build_env(tmp_path, [rule])
    df = _make_df(fp, ext=".inl")
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): "legacy_fn();\n"},
        raw_no_comments_by_file={str(fp): "legacy_fn();\n"},
        raw_lines_by_file={str(fp): ["legacy_fn();"]},
        line_guards_by_file={str(fp): {}},
    )

    emitted = evaluate_lexical_rules(
        files=[df],  # type: ignore[list-item]
        rules=[rule],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test.",
    )
    assert emitted == 1


# --- Negative & defensive tests ---


def test_negative_disabled_rule_emits_nothing(tmp_path: Path) -> None:
    fp = tmp_path / "a.cpp"
    rule = _make_rule("TST-DISABLED")
    ctx, cons, res = _build_env(
        tmp_path,
        [rule],
        overrides={"TST-DISABLED": RuleOverride(enabled=False, justification="Suppressed")},
    )
    df = _make_df(fp)
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): "legacy_fn();\n"},
        raw_no_comments_by_file={str(fp): "legacy_fn();\n"},
        raw_lines_by_file={str(fp): ["legacy_fn();"]},
        line_guards_by_file={str(fp): {}},
    )

    emitted = evaluate_lexical_rules(
        files=[df],  # type: ignore[list-item]
        rules=[rule],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test.",
    )
    assert emitted == 0
    assert res.findings == []


def test_negative_non_matching_extension_emits_nothing(tmp_path: Path) -> None:
    fp = tmp_path / "unit.adb"
    rule = _make_rule("TST-CPP-ONLY", applicable_extensions=(".cpp",))
    ctx, cons, res = _build_env(tmp_path, [rule])
    df = _make_df(fp, ext=".adb")
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): "legacy_fn();\n"},
        raw_no_comments_by_file={str(fp): "legacy_fn();\n"},
        raw_lines_by_file={str(fp): ["legacy_fn();"]},
        line_guards_by_file={str(fp): {}},
    )

    assert evaluate_lexical_rules(
        files=[df],  # type: ignore[list-item]
        rules=[rule],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test.",
    ) == 0


def test_negative_invalid_regex_logs_warning_and_does_not_crash(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    fp = tmp_path / "a.cpp"
    bad_rule = _make_rule("TST-BAD-RE", pattern="[broken(")
    good_rule = _make_rule("TST-GOOD-RE", pattern=r"\blegacy_fn\s*\(")
    ctx, cons, res = _build_env(tmp_path, [bad_rule, good_rule])
    df = _make_df(fp)
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): "legacy_fn();\n"},
        raw_no_comments_by_file={str(fp): "legacy_fn();\n"},
        raw_lines_by_file={str(fp): ["legacy_fn();"]},
        line_guards_by_file={str(fp): {}},
    )

    with caplog.at_level(logging.WARNING, logger=_ISOLATED_TEST_LOGGER):
        emitted = evaluate_lexical_rules(
            files=[df],  # type: ignore[list-item]
            rules=[bad_rule, good_rule],
            artifacts=arts,
            context=ctx,
            consolidator=cons,
            origin_component="test",
            origin_dimension="core",
            limitations_note="Test.",
        )

    assert emitted == 1
    assert any("TST-BAD-RE" in rec.message for rec in caplog.records)


def test_negative_structural_and_empty_pattern_rules_are_skipped(tmp_path: Path) -> None:
    fp = tmp_path / "a.cpp"
    r_struct = _make_rule("TST-STRUCT", detection_method="structural", pattern=r"\blegacy_fn\b")
    r_nopat = _make_rule("TST-NOPAT", detection_method="regex_code", pattern=None)
    ctx, cons, res = _build_env(tmp_path, [r_struct, r_nopat])
    df = _make_df(fp)
    arts = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp): "legacy_fn();\n"},
        raw_no_comments_by_file={str(fp): "legacy_fn();\n"},
        raw_lines_by_file={str(fp): ["legacy_fn();"]},
        line_guards_by_file={str(fp): {}},
    )

    assert evaluate_lexical_rules(
        files=[df],  # type: ignore[list-item]
        rules=[r_struct, r_nopat],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test.",
    ) == 0


def test_negative_missing_artifact_and_empty_file_skipped_safely(tmp_path: Path) -> None:
    fp_missing = tmp_path / "missing.cpp"
    fp_empty = tmp_path / "empty.cpp"
    rule = _make_rule("TST-SAFE")
    ctx, cons, res = _build_env(tmp_path, [rule])
    df_missing = _make_df(fp_missing)
    df_empty = _make_df(fp_empty)
    arts = LexicalScanArtifacts(
        scanned_files=[df_missing, df_empty],  # type: ignore[list-item]
        sanitized_code_by_file={str(fp_empty): ""},
        raw_no_comments_by_file={str(fp_empty): ""},
        raw_lines_by_file={str(fp_empty): []},
        line_guards_by_file={str(fp_empty): {}},
    )

    assert evaluate_lexical_rules(
        files=[df_missing, df_empty],  # type: ignore[list-item]
        rules=[rule],
        artifacts=arts,
        context=ctx,
        consolidator=cons,
        origin_component="test",
        origin_dimension="core",
        limitations_note="Test.",
    ) == 0
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def main() -> None:
    if TEST_RUNNER_PATH.exists() and TEST_RUNNER_PATH.read_text(encoding="utf-8") == TEST_RUNNER_CONTENT:
        validate_python_file(TEST_RUNNER_PATH)
        print("No changes needed (already idempotent). Test file validated.")
        return

    TEST_RUNNER_PATH.parent.mkdir(parents=True, exist_ok=True)
    TEST_RUNNER_PATH.write_text(TEST_RUNNER_CONTENT, encoding="utf-8")
    validate_python_file(TEST_RUNNER_PATH)
    print(f"Created and validated: {TEST_RUNNER_PATH.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()