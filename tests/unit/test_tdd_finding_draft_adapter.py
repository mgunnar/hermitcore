"""End-to-end TDD verification of Hexagonal normalization -> parallel rules -> domain Finding -> SARIF."""

from __future__ import annotations

from types import SimpleNamespace
from typing import cast

import pytest

from hermitcore.analyzers.rules import (
    DeprecatedAutoPtrRule,
    MissingHeaderIncludeGuardRule,
    NonLiteralFormatStringRule,
    UnboundedCStringCopyRule,
    WindowsBackslashIncludeRule,
)
from hermitcore.core.finding_draft_adapter import (
    convert_drafts_to_findings,
    normalize_confidence_for_domain,
    normalize_severity_for_domain,
)
from hermitcore.core.pipeline_contracts import ConfidenceLevel, RuleEvaluationContext, SeverityLevel
from hermitcore.core.unit_rule_engine import DeterministicUnitRuleEngine, InMemoryIncrementalCache
from hermitcore.discovery.source_normalizer import LegacySourceUnitNormalizer
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import VALID_FINDING_CONFIDENCES, VALID_SEVERITIES
from hermitcore.reporting.sarif_report import build_sarif_payload


@pytest.mark.parametrize("level", ["critical", "high", "medium", "low", "info"])
def test_all_hexagonal_severity_levels_map_to_valid_domain_severities(level: SeverityLevel) -> None:
    """Every Hexagonal SeverityLevel must resolve to an accepted Finding severity."""
    assert normalize_severity_for_domain(level) in VALID_SEVERITIES


@pytest.mark.parametrize("level", ["high", "medium", "low"])
def test_all_hexagonal_confidence_levels_map_to_valid_domain_confidences(level: ConfidenceLevel) -> None:
    """Every Hexagonal ConfidenceLevel must resolve to an accepted Finding confidence."""
    assert normalize_confidence_for_domain(level) in VALID_FINDING_CONFIDENCES


def test_end_to_end_hexagonal_pipeline_emits_valid_findings_and_sarif() -> None:
    """Verify full flow from raw legacy C++ bytes to domain Finding models and SARIF 2.1.0."""
    normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)
    header_unit = normalizer.normalize(
        r"include\legacy_api.h",
        b'#include "win32\\types.h"\nstruct Packet { char name[32]; };\n',
    )
    cpp_unit = normalizer.normalize(
        r"src\legacy_api.cpp",
        (
            b"#include <memory>\n"
            b"#include <cstdio>\n"
            b"void handle(const char* input) {\n"
            b"    std::auto_ptr<int> ptr(new int(7));\n"
            b"    char buf[16];\n"
            b"    strcpy(buf, input);\n"
            b"    printf(input);\n"
            b"}\n"
        ),
    )

    rules = (
        WindowsBackslashIncludeRule(),
        MissingHeaderIncludeGuardRule(),
        UnboundedCStringCopyRule(),
        NonLiteralFormatStringRule(),
        DeprecatedAutoPtrRule(),
    )
    context = RuleEvaluationContext(
        target_standard="c++17",
        migration_profile="vs2005_to_modern",
        enabled_rule_ids=frozenset(rule.rule_id for rule in rules),
    )

    engine = DeterministicUnitRuleEngine(
        rules=rules,
        cache=InMemoryIncrementalCache(),
        max_workers=2,
    )
    execution = engine.evaluate_units([header_unit, cpp_unit], context)

    assert len(execution.findings) == 5
    domain_findings = convert_drafts_to_findings(execution.findings)
    assert len(domain_findings) == 5
    assert all(len(item.evidence) == 1 for item in domain_findings)

    sarif_doc = build_sarif_payload(cast(AuditResult, SimpleNamespace(findings=domain_findings)))
    sarif_rule_ids = [res["ruleId"] for res in sarif_doc["runs"][0]["results"]]
    assert sarif_rule_ids == [
        "INC-BACKSLASH-PATH",
        "INC-MISSING-GUARD",
        "CPP98-AUTO-PTR",
        "CWE-120",
        "CWE-134",
    ]
