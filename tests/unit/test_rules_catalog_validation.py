"""Positive and negative validation tests for the rule catalog, external JSON rule packs,
and declarative unit-rule registry (deterministic, offline, tmp_path-isolated)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from hermitcore.analyzers.custom_rules import run_custom_lexical_rules
from hermitcore.analyzers.rules import (
    get_registered_unit_rule,
    get_registered_unit_rules,
    list_registered_unit_rule_ids,
    register_unit_rule,
    unregister_unit_rule,
)
from hermitcore.config import AuditConfig, RuleOverride, load_config
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import AuditResult, CoverageStats
from hermitcore.rules import (
    RuleValidationError,
    list_all_builtin_rules,
    load_catalog,
    load_external_rule_packs,
    load_rule_pack_file,
)


def _valid_rule_dict(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "rule_id": "EXT-TEST-001",
        "title": "Banned legacy token",
        "description": "Detects banned legacy_call() usage.",
        "category": "cpp_compatibility",
        "default_severity": "High",
        "default_confidence": "High",
        "applicable_extensions": [".cpp", ".h"],
        "detection_method": "regex_code",
        "pattern": r"\blegacy_call\s*\(",
        "message": "Found legacy_call() invocation.",
        "investigation_guidance": "Replace with modern_call().",
        "false_positives": "Custom member function with same name.",
        "validation_status": "validated",
        "tags": ["legacy"],
        "references": [],
    }
    base.update(overrides)
    return base


def _write_pack(path: Path, payload: object) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def test_all_builtin_domain_rules_pass_strict_schema_validation() -> None:
    builtin = list_all_builtin_rules()
    assert len(builtin) > 50
    ids = [r.rule_id for r in builtin]
    assert len(ids) == len(set(ids))


def test_load_external_rule_pack_file_and_dir_with_overrides(tmp_path: Path) -> None:
    file_pack = _write_pack(
        tmp_path / "single_pack.json",
        {
            "schema_version": "2.0",
            "domain": "ext_single",
            "owner_component": "external_rule_pack",
            "rules": [_valid_rule_dict(rule_id="EXT-FILE-01", default_severity="Medium")],
        },
    )
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    _write_pack(
        packs_dir / "b_pack.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-DIR-02", pattern=r"\bfoo_legacy\b")]},
    )
    _write_pack(
        packs_dir / "a_pack.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-DIR-01", pattern=r"\bbar_legacy\b")]},
    )

    cfg = AuditConfig(
        external_rule_files=[str(file_pack)],
        external_rule_dirs=[str(packs_dir)],
        rule_overrides={
            "EXT-FILE-01": RuleOverride(enabled=True, severity_override="Critical", justification="Policy"),
            "EXT-DIR-02": RuleOverride(enabled=False, justification="Muted"),
        },
    )
    catalog = load_catalog(cfg)

    assert {"EXT-FILE-01", "EXT-DIR-01", "EXT-DIR-02"} == catalog.external_rule_ids
    ext_rule = catalog.get_rule("EXT-FILE-01")
    assert ext_rule is not None
    assert ext_rule.effective_severity == "Critical"
    assert not catalog.is_enabled("EXT-DIR-02")
    active_ext_ids = {r.rule_id for r in catalog.external_lexical_rules()}
    assert active_ext_ids == {"EXT-FILE-01", "EXT-DIR-01"}


def test_config_loads_external_rule_files_and_dirs_from_toml(tmp_path: Path) -> None:
    toml_path = tmp_path / "hermitcore.toml"
    toml_path.write_text(
        'external_rule_files = ["pack_a.json"]\nexternal_rule_dirs = ["packs_dir"]\n',
        encoding="utf-8",
    )
    cfg = load_config(toml_path)
    assert cfg.external_rule_files == ["pack_a.json"]
    assert cfg.external_rule_dirs == ["packs_dir"]
    rendered = cfg.to_toml_string()
    assert "external_rule_files" in rendered
    assert "external_rule_dirs" in rendered


def test_external_rule_pack_executes_through_lexical_pipeline(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "company.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-RUN-01", pattern=r"\bforbidden_api\s*\(")]},
    )
    src_file = tmp_path / "sample.cpp"
    src_file.write_text("// forbidden_api() in comment\nint x = forbidden_api(1);\n", encoding="utf-8")

    cfg = AuditConfig(external_rule_files=[str(pack)])
    catalog = load_catalog(cfg)
    df = SimpleNamespace(
        path=str(src_file),
        relative_path="sample.cpp",
        extension=".cpp",
        category="cpp_source",
        detected_language="cpp",
        owning_projects=[],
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
        logger=logging.getLogger("hermitcore.test"),
    )
    context.shared_artifacts["c_family_lexical"] = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(src_file): "\nint x = forbidden_api(1);\n"},
        raw_no_comments_by_file={str(src_file): "\nint x = forbidden_api(1);\n"},
        raw_lines_by_file={str(src_file): ["// forbidden_api() in comment", "int x = forbidden_api(1);"]},
        line_guards_by_file={str(src_file): {}},
    )
    consolidator = AuditConsolidator(result=result, catalog=catalog, config=cfg)

    count = run_custom_lexical_rules(context, consolidator)
    consolidator.finalize()

    assert count == 1
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "EXT-RUN-01"
    assert result.findings[0].evidence[0].line_start == 2


# --- Negative validation tests ---


def test_negative_missing_external_rule_file_raises(tmp_path: Path) -> None:
    with pytest.raises(RuleValidationError, match="not found"):
        load_rule_pack_file(tmp_path / "does_not_exist.json")


def test_negative_missing_external_rule_dir_raises(tmp_path: Path) -> None:
    with pytest.raises(RuleValidationError, match="directory not found"):
        load_external_rule_packs(rule_dirs=[str(tmp_path / "missing_dir")])


def test_negative_malformed_json_raises(tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(RuleValidationError, match="Failed to parse"):
        load_rule_pack_file(bad)


def test_negative_non_object_root_and_non_list_rules_raise(tmp_path: Path) -> None:
    list_root = _write_pack(tmp_path / "list_root.json", [1, 2, 3])
    with pytest.raises(RuleValidationError, match="JSON object"):
        load_rule_pack_file(list_root)

    bad_rules = _write_pack(tmp_path / "bad_rules.json", {"rules": {"not": "a list"}})
    with pytest.raises(RuleValidationError, match="JSON list"):
        load_rule_pack_file(bad_rules)


def test_negative_non_dict_rule_entry_raises(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path / "bad_entry.json", {"rules": ["not_an_object"]})
    with pytest.raises(RuleValidationError, match="must be a JSON object"):
        load_rule_pack_file(pack)


def test_negative_missing_required_fields_raises(tmp_path: Path) -> None:
    incomplete = _valid_rule_dict()
    incomplete.pop("category")
    pack = _write_pack(tmp_path / "missing_field.json", {"rules": [incomplete]})
    with pytest.raises(RuleValidationError, match="missing required field"):
        load_rule_pack_file(pack)


def test_negative_empty_rule_id_raises(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path / "empty_id.json", {"rules": [_valid_rule_dict(rule_id="   ")]})
    with pytest.raises(RuleValidationError, match="empty 'rule_id'"):
        load_rule_pack_file(pack)


def test_negative_invalid_severity_raises(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "bad_sev.json",
        {"rules": [_valid_rule_dict(default_severity="Catastrophic")]},
    )
    with pytest.raises(RuleValidationError, match="invalid default_severity"):
        load_rule_pack_file(pack)


@pytest.mark.parametrize("method,bad_pattern", [
    ("regex_code", None),
    ("regex_code", "   "),
    ("regex_raw", ""),
    ("regex_code", "[unclosed_group("),
])
def test_negative_invalid_regex_pattern_raises(tmp_path: Path, method: str, bad_pattern: object) -> None:
    pack = _write_pack(
        tmp_path / "bad_regex.json",
        {"rules": [_valid_rule_dict(detection_method=method, pattern=bad_pattern)]},
    )
    with pytest.raises(RuleValidationError, match="pattern"):
        load_rule_pack_file(pack)


def test_negative_invalid_applicable_extensions_raises(tmp_path: Path) -> None:
    pack_str = _write_pack(
        tmp_path / "ext_str.json",
        {"rules": [_valid_rule_dict(applicable_extensions=".cpp")]},
    )
    with pytest.raises(RuleValidationError, match="applicable_extensions"):
        load_rule_pack_file(pack_str)

    pack_empty = _write_pack(
        tmp_path / "ext_empty.json",
        {"rules": [_valid_rule_dict(applicable_extensions=[".cpp", "   "])]},
    )
    with pytest.raises(RuleValidationError, match="invalid extension entry"):
        load_rule_pack_file(pack_empty)


def test_negative_duplicate_rule_id_within_pack_and_against_builtin_raises(tmp_path: Path) -> None:
    dup_pack = _write_pack(
        tmp_path / "dup.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-DUP-01"), _valid_rule_dict(rule_id="EXT-DUP-01")]},
    )
    with pytest.raises(RuleValidationError, match="Duplicate rule_id"):
        load_rule_pack_file(dup_pack)

    existing_builtin_id = list_all_builtin_rules()[0].rule_id
    collide_pack = _write_pack(
        tmp_path / "collide.json",
        {"rules": [_valid_rule_dict(rule_id=existing_builtin_id)]},
    )
    with pytest.raises(RuleValidationError, match="collides with an existing built-in rule"):
        load_catalog(AuditConfig(external_rule_files=[str(collide_pack)]))


def test_unit_rule_registry_positive_and_negative() -> None:
    baseline_ids = list_registered_unit_rule_ids()
    assert "INC-MISSING-GUARD" in baseline_ids
    assert len(get_registered_unit_rules()) == len(baseline_ids)

    class _EmptyIdRule:
        rule_id = "   "
        supported_languages = frozenset({"cpp"})

        def evaluate(self, unit, context):
            return ()

    with pytest.raises(ValueError, match="non-empty 'rule_id'"):
        register_unit_rule(_EmptyIdRule)  # type: ignore[arg-type]

    class _DupRule:
        rule_id = "INC-MISSING-GUARD"
        supported_languages = frozenset({"cpp"})

        def evaluate(self, unit, context):
            return ()

    with pytest.raises(ValueError, match="Duplicate unit rule_id"):
        register_unit_rule(_DupRule)  # type: ignore[arg-type]

    class _TempCustomUnitRule:
        rule_id = "TEMP-UNIT-TEST-99"
        supported_languages = frozenset({"cpp"})

        def evaluate(self, unit, context):
            return ()

    try:
        register_unit_rule(_TempCustomUnitRule)  # type: ignore[arg-type]
        assert get_registered_unit_rule("TEMP-UNIT-TEST-99") is not None
    finally:
        unregister_unit_rule("TEMP-UNIT-TEST-99")

    assert get_registered_unit_rule("TEMP-UNIT-TEST-99") is None
