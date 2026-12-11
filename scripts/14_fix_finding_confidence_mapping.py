"""Align RuleFindingDraft confidence normalization with hermitcore.models.finding.VALID_FINDING_CONFIDENCES.

Updates:
- src/hermitcore/core/finding_draft_adapter.py
- tests/unit/test_tdd_finding_draft_adapter.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

FINDING_DRAFT_ADAPTER_CODE = r'''"""Anti-corruption adapter translating pure RuleFindingDraft objects into legacy Finding models.

Bridges the decoupled Hexagonal rule evaluation pipeline with existing consolidation,
baseline filtering, and multi-format reporting (HTML, PDF, JSON, CSV, SARIF).
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from typing import Any

from hermitcore.core.pipeline_contracts import RuleFindingDraft
from hermitcore.models.finding import (
    VALID_FINDING_CONFIDENCES,
    VALID_SEVERITIES,
    EvidenceItem,
    Finding,
)

_SEVERITY_CANDIDATE_ALIASES: dict[str, tuple[str, ...]] = {
    "critical": ("critical", "CRITICAL", "blocker", "BLOCKER", "high", "HIGH"),
    "high": ("high", "HIGH", "major", "MAJOR", "error", "ERROR"),
    "medium": ("medium", "MEDIUM", "moderate", "MODERATE", "warning", "WARNING", "minor", "MINOR"),
    "low": ("low", "LOW", "minor", "MINOR", "note", "NOTE"),
    "info": ("info", "INFO", "informational", "INFORMATIONAL", "note", "NOTE"),
}

_CONFIDENCE_CANDIDATE_ALIASES: dict[str, tuple[str, ...]] = {
    "high": ("high", "HIGH", "confirmed", "CONFIRMED", "certain", "CERTAIN", "definitive", "DEFINITIVE"),
    "medium": ("medium", "MEDIUM", "probable", "PROBABLE", "likely", "LIKELY", "moderate", "MODERATE"),
    "low": ("low", "LOW", "heuristic", "HEURISTIC", "possible", "POSSIBLE", "tentative", "TENTATIVE"),
}


def _resolve_domain_enum_value(
    raw_value: str,
    allowed_values: Sequence[str] | set[str] | frozenset[str],
    aliases_by_key: dict[str, tuple[str, ...]],
) -> str:
    cleaned = raw_value.strip()
    for direct_candidate in (cleaned, cleaned.upper(), cleaned.lower(), cleaned.capitalize()):
        if direct_candidate in allowed_values:
            return direct_candidate

    for alias in aliases_by_key.get(cleaned.lower(), ()):
        if alias in allowed_values:
            return alias

    return sorted(allowed_values)[0]


def normalize_severity_for_domain(raw_severity: str) -> str:
    """Map a Hexagonal SeverityLevel onto a member accepted by `VALID_SEVERITIES`."""
    return _resolve_domain_enum_value(raw_severity, VALID_SEVERITIES, _SEVERITY_CANDIDATE_ALIASES)


def normalize_confidence_for_domain(raw_confidence: str) -> str:
    """Map a Hexagonal ConfidenceLevel onto a member accepted by `VALID_FINDING_CONFIDENCES`."""
    return _resolve_domain_enum_value(
        raw_confidence, VALID_FINDING_CONFIDENCES, _CONFIDENCE_CANDIDATE_ALIASES
    )


def _instantiate_dataclass_from_candidates(
    dataclass_type: type[Any],
    candidates: dict[str, Any],
) -> Any:
    """Instantiate a dataclass matching only its declared init fields."""
    kwargs: dict[str, Any] = {}
    for field_info in dataclasses.fields(dataclass_type):
        if not field_info.init:
            continue
        name = field_info.name
        if name in candidates:
            kwargs[name] = candidates[name]
        elif (
            field_info.default is dataclasses.MISSING
            and field_info.default_factory is dataclasses.MISSING
        ):
            type_hint = str(field_info.type)
            if "int" in type_hint:
                kwargs[name] = 0
            elif "float" in type_hint:
                kwargs[name] = 0.0
            elif "bool" in type_hint:
                kwargs[name] = False
            elif "list" in type_hint:
                kwargs[name] = []
            else:
                kwargs[name] = ""
    return dataclass_type(**kwargs)


def _infer_category_from_draft(draft: RuleFindingDraft) -> str:
    if draft.cwe_ids or "security" in draft.tags:
        return "security"
    if "preprocessor" in draft.tags or "portability" in draft.tags:
        return "preprocessor_portability"
    if "cpp98" in draft.tags or "cpp17-blocker" in draft.tags:
        return "language_modernization"
    return "static_analysis"


def convert_draft_to_finding(draft: RuleFindingDraft, origin: str = "hexagonal_rule_engine") -> Finding:
    """Convert a single pure RuleFindingDraft into a domain Finding entity."""
    evidence_candidates: dict[str, Any] = {
        "file_path": draft.location.relative_path,
        "path": draft.location.relative_path,
        "file": draft.location.relative_path,
        "relative_path": draft.location.relative_path,
        "line": draft.location.line,
        "column": draft.location.column,
        "snippet": draft.snippet,
        "symbol": draft.location.symbol_name,
    }
    evidence_item = _instantiate_dataclass_from_candidates(EvidenceItem, evidence_candidates)

    domain_severity = normalize_severity_for_domain(draft.severity)
    domain_confidence = normalize_confidence_for_domain(draft.confidence)
    category = _infer_category_from_draft(draft)
    finding_candidates: dict[str, Any] = {
        "finding_id": f"{draft.rule_id}:{draft.fingerprint}" if draft.fingerprint else draft.rule_id,
        "rule_id": draft.rule_id,
        "title": draft.title,
        "category": category,
        "severity": domain_severity,
        "confidence": domain_confidence,
        "summary": draft.message,
        "description": draft.message,
        "evidence": [evidence_item],
        "fingerprint": draft.fingerprint,
        "origin": origin,
        "cwe_ids": list(draft.cwe_ids),
        "tags": list(draft.tags),
    }
    return _instantiate_dataclass_from_candidates(Finding, finding_candidates)


def convert_drafts_to_findings(
    drafts: Sequence[RuleFindingDraft],
    origin: str = "hexagonal_rule_engine",
) -> list[Finding]:
    """Convert a sequence of RuleFindingDraft objects into Finding entities preserving order."""
    return [convert_draft_to_finding(draft, origin=origin) for draft in drafts]
'''

ADAPTER_E2E_TEST_CODE = r'''"""End-to-end TDD verification of Hexagonal normalization -> parallel rules -> domain Finding -> SARIF."""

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
'''


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (PROJECT_ROOT / "src" / "hermitcore" / "core" / "finding_draft_adapter.py", FINDING_DRAFT_ADAPTER_CODE),
        (PROJECT_ROOT / "tests" / "unit" / "test_tdd_finding_draft_adapter.py", ADAPTER_E2E_TEST_CODE),
    ]
    for path, content in targets:
        path.write_text(content, encoding="utf-8")
        print(f"Updated -> {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()