"""Replace dynamic reflection in finding_draft_adapter with explicit schema mapping and fix SARIF writer.

Updates:
- src/hermitcore/core/finding_draft_adapter.py
- src/hermitcore/reporting/sarif_report.py
- tests/unit/test_tdd_pipeline_contracts_and_sarif.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

FINDING_DRAFT_ADAPTER_CODE = r'''"""Explicit anti-corruption adapter translating RuleFindingDraft into domain Finding entities.

Maps normalized Hexagonal rule outputs onto the immutable schema defined in
`hermitcore.models.finding` without runtime reflection.
"""

from __future__ import annotations

from collections.abc import Sequence

from hermitcore.core.pipeline_contracts import ConfidenceLevel, RuleFindingDraft, SeverityLevel
from hermitcore.models.finding import EvidenceItem, Finding

_DOMAIN_SEVERITY_BY_LEVEL: dict[SeverityLevel, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}

_DOMAIN_CONFIDENCE_BY_LEVEL: dict[ConfidenceLevel, str] = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}


def normalize_severity_for_domain(raw_severity: SeverityLevel) -> str:
    """Translate a Hexagonal SeverityLevel to a canonical Finding severity."""
    return _DOMAIN_SEVERITY_BY_LEVEL[raw_severity]


def normalize_confidence_for_domain(raw_confidence: ConfidenceLevel) -> str:
    """Translate a Hexagonal ConfidenceLevel to a canonical Finding confidence."""
    return _DOMAIN_CONFIDENCE_BY_LEVEL[raw_confidence]


def _infer_category_from_draft(draft: RuleFindingDraft) -> str:
    if draft.cwe_ids or "security" in draft.tags:
        return "security"
    if "preprocessor" in draft.tags or "portability" in draft.tags:
        return "preprocessor_portability"
    if "cpp98" in draft.tags or "cpp17-blocker" in draft.tags:
        return "language_modernization"
    return "static_analysis"


def convert_draft_to_finding(
    draft: RuleFindingDraft,
    origin_component: str = "hexagonal_rule_engine",
    origin_dimension: str = "core",
) -> Finding:
    """Convert a single pure RuleFindingDraft into a domain Finding entity."""
    end_line = draft.location.end_line if draft.location.end_line is not None else draft.location.line
    evidence_item = EvidenceItem(
        path=draft.location.relative_path,
        line_start=draft.location.line,
        line_end=end_line,
        snippet=draft.snippet,
        context=draft.location.symbol_name,
    )

    finding_id = f"{draft.rule_id}:{draft.fingerprint}" if draft.fingerprint else draft.rule_id

    return Finding(
        finding_id=finding_id,
        rule_id=draft.rule_id,
        title=draft.title,
        description=draft.message,
        category=_infer_category_from_draft(draft),
        severity=normalize_severity_for_domain(draft.severity),
        confidence=normalize_confidence_for_domain(draft.confidence),
        status="Confirmed",
        evidence=[evidence_item],
        origin_component=origin_component,
        origin_dimension=origin_dimension,
        evidence_nature="observed_fact",
    )


def convert_drafts_to_findings(
    drafts: Sequence[RuleFindingDraft],
    origin_component: str = "hexagonal_rule_engine",
    origin_dimension: str = "core",
) -> list[Finding]:
    """Convert a sequence of RuleFindingDraft objects into Finding entities preserving order."""
    return [
        convert_draft_to_finding(
            draft,
            origin_component=origin_component,
            origin_dimension=origin_dimension,
        )
        for draft in drafts
    ]
'''

SARIF_EXPORTER_CODE = r'''"""SARIF 2.1.0 report renderer and writer for CI/CD and IDE interoperability.

Produces deterministic Static Analysis Results Interchange Format (SARIF v2.1.0)
documents from Hermitcore AuditResult models using only the Python standard library.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import Finding
from hermitcore.util.safe_paths import atomic_write_text, validate_output_outside_roots

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "info": "note",
}


def _map_severity_to_sarif_level(severity: str) -> str:
    return _SEVERITY_TO_SARIF_LEVEL.get(severity.strip().lower(), "warning")


def _extract_fingerprint_hash(finding: Finding) -> str:
    if ":" in finding.finding_id:
        return finding.finding_id.split(":", maxsplit=1)[1]
    return finding.finding_id


def _build_sarif_result_entry(finding: Finding) -> dict[str, Any]:
    locations: list[dict[str, Any]] = []
    for ev in finding.evidence:
        rel_uri = ev.path.replace("\\", "/")
        start_line = max(1, ev.line_start) if ev.line_start is not None else 1
        region: dict[str, Any] = {"startLine": start_line}
        if ev.line_end is not None and ev.line_end >= start_line:
            region["endLine"] = ev.line_end
        if ev.snippet:
            region["snippet"] = {"text": ev.snippet}
        locations.append(
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": rel_uri},
                    "region": region,
                }
            }
        )

    entry: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _map_severity_to_sarif_level(finding.severity),
        "message": {"text": finding.description or finding.title},
        "locations": locations,
        "properties": {
            "category": finding.category,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "status": finding.status,
            "originComponent": finding.origin_component,
        },
    }
    fingerprint_hash = _extract_fingerprint_hash(finding)
    if fingerprint_hash:
        entry["partialFingerprints"] = {"primaryLocationLineHash": fingerprint_hash}
    return entry


def build_sarif_payload(audit_result: AuditResult, tool_version: str = "0.2.0") -> dict[str, Any]:
    """Convert an AuditResult into a deterministic SARIF 2.1.0 dictionary."""
    sorted_findings = sorted(
        audit_result.findings,
        key=lambda f: (
            f.evidence[0].path.replace("\\", "/") if f.evidence else "",
            (f.evidence[0].line_start or 0) if f.evidence else 0,
            f.rule_id,
            f.finding_id,
        ),
    )

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in sorted_findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "defaultConfiguration": {
                    "level": _map_severity_to_sarif_level(finding.severity)
                },
            }
        results.append(_build_sarif_result_entry(finding))

    ordered_rules = [rules_by_id[rule_id] for rule_id in sorted(rules_by_id)]

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Hermitcore",
                        "version": tool_version,
                        "informationUri": "https://github.com/hermitcore/hermitcore",
                        "rules": ordered_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif_json(audit_result: AuditResult, tool_version: str = "0.2.0") -> str:
    """Serialize an AuditResult to a deterministic, formatted SARIF 2.1.0 JSON string."""
    payload = build_sarif_payload(audit_result, tool_version=tool_version)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def write_sarif_report(
    audit_result: AuditResult,
    output_dir: Path,
    authorized_roots: list[Path],
    tool_version: str = "0.2.0",
) -> Path:
    """Safely write `hermitcore_report.sarif` outside audited source roots."""
    validate_output_outside_roots(output_dir, authorized_roots)
    rendered_json = render_sarif_json(audit_result, tool_version=tool_version)
    return atomic_write_text(output_dir, "hermitcore_report.sarif", rendered_json, authorized_roots)
'''

SARIF_TDD_TEST_CODE = r'''"""TDD test suite for deterministic pipeline contracts, incremental cache, and SARIF 2.1.0 export."""

from __future__ import annotations

import json
import random
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from hermitcore.core.finding_draft_adapter import convert_draft_to_finding
from hermitcore.core.incremental_cache import (
    compute_unit_cache_key,
    deserialize_finding_drafts,
    serialize_finding_drafts,
)
from hermitcore.core.pipeline_contracts import (
    NormalizedSourceUnit,
    ParseDiagnostic,
    RuleFindingDraft,
    SourceLocation,
    sort_findings_deterministically,
)
from hermitcore.models.audit import AuditResult
from hermitcore.reporting.sarif_report import build_sarif_payload, write_sarif_report
from hermitcore.util.safe_paths import UnsafePathError


def _sample_draft(path: str, line: int, column: int, rule_id: str, fingerprint: str) -> RuleFindingDraft:
    return RuleFindingDraft(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        severity="high",
        confidence="high",
        location=SourceLocation(relative_path=path, line=line, column=column, symbol_name="legacy_fn"),
        message="Legacy construct detected",
        snippet="char buf[16]; strcpy(buf, input);",
        fingerprint=fingerprint,
        cwe_ids=("CWE-120",),
        tags=("security", "cpp98"),
    )


class TestDeterministicPipelineContracts:
    """Verify deterministic ordering and non-fatal parse diagnostic semantics."""

    def test_sort_findings_is_invariant_under_parallel_worker_shuffling(self) -> None:
        canonical = [
            _sample_draft("src/a.cpp", 10, 5, "CWE-120", "fp1"),
            _sample_draft("src/a.cpp", 10, 12, "CWE-120", "fp2"),
            _sample_draft("src/a.cpp", 25, 1, "CPP98-AUTO-PTR", "fp3"),
            _sample_draft("src/b.cpp", 3, 1, "ADA-PRAGMA", "fp4"),
        ]
        shuffled = list(canonical)
        random.Random(42).shuffle(shuffled)

        assert sort_findings_deterministically(shuffled) == canonical

    def test_normalized_unit_distinguishes_recoverable_and_fatal_parse_diagnostics(self) -> None:
        recoverable_unit = NormalizedSourceUnit(
            relative_path="src/legacy_macro.cpp",
            language="cpp",
            content_sha256="abc123",
            detected_encoding="cp1252",
            raw_line_count=40,
            comment_stripped_text="int x = 0;",
            diagnostics=(
                ParseDiagnostic(
                    relative_path="src/legacy_macro.cpp",
                    stage="ast",
                    message="Unexpanded vendor macro skipped",
                    line=14,
                    recoverable=True,
                ),
            ),
        )
        fatal_unit = NormalizedSourceUnit(
            relative_path="src/corrupt.cpp",
            language="cpp",
            content_sha256="def456",
            detected_encoding="binary",
            raw_line_count=0,
            comment_stripped_text="",
            diagnostics=(
                ParseDiagnostic(
                    relative_path="src/corrupt.cpp",
                    stage="decode",
                    message="Null bytes detected in source file",
                    line=1,
                    recoverable=False,
                ),
            ),
        )

        assert recoverable_unit.has_parse_errors is False
        assert fatal_unit.has_parse_errors is True


class TestIncrementalCacheDeterminism:
    """Verify content-addressed cache key sensitivity and lossless JSON round-tripping."""

    def test_cache_key_changes_when_content_rules_or_config_change(self) -> None:
        base_key = compute_unit_cache_key("hash_v1", "rules_1.0", "cfg_cpp17")

        assert compute_unit_cache_key("hash_v1", "rules_1.0", "cfg_cpp17") == base_key
        assert compute_unit_cache_key("hash_v2", "rules_1.0", "cfg_cpp17") != base_key
        assert compute_unit_cache_key("hash_v1", "rules_1.1", "cfg_cpp17") != base_key
        assert compute_unit_cache_key("hash_v1", "rules_1.0", "cfg_cpp20") != base_key

    def test_finding_drafts_roundtrip_through_canonical_json_without_loss(self) -> None:
        drafts = (
            _sample_draft("src/legacy.cpp", 42, 9, "CWE-120", "fp_abc"),
            _sample_draft("include/api.h", 7, 1, "ABI-PACK", "fp_def"),
        )
        serialized = serialize_finding_drafts(drafts)
        restored = deserialize_finding_drafts(serialized)

        assert restored == drafts


class TestSarifExporter:
    """Verify SARIF 2.1.0 schema structure, Windows URI normalization, and read-only boundary."""

    def _build_mock_audit_result(self) -> AuditResult:
        draft_for_scope = RuleFindingDraft(
            rule_id="CPP98-FOR-SCOPE",
            title="Legacy MSVC for-loop variable scope leak",
            severity="medium",
            confidence="high",
            location=SourceLocation(relative_path=r"src\legacy\engine.cpp", line=88, column=5),
            message="Loop variable used outside for-statement header.",
            snippet="for (int i = 0; i < 10; ++i) {} return i;",
            fingerprint="fp_for_scope",
            tags=("cpp98",),
        )
        draft_strcpy = RuleFindingDraft(
            rule_id="CWE-120",
            title="Unbounded strcpy buffer copy",
            severity="critical",
            confidence="high",
            location=SourceLocation(relative_path=r"src\core\buffer.cpp", line=19, column=5),
            message="strcpy writes without destination bounds checking.",
            snippet="strcpy(dst, src);",
            fingerprint="fp_strcpy",
            cwe_ids=("CWE-120",),
        )
        findings = [
            convert_draft_to_finding(draft_for_scope),
            convert_draft_to_finding(draft_strcpy),
        ]
        return cast(AuditResult, SimpleNamespace(findings=findings))

    def test_sarif_payload_normalizes_windows_paths_maps_severities_and_sorts_deterministically(self) -> None:
        mock_result = self._build_mock_audit_result()
        payload = build_sarif_payload(mock_result, tool_version="0.2.0")

        assert payload["version"] == "2.1.0"
        run = payload["runs"][0]
        assert run["tool"]["driver"]["name"] == "Hermitcore"

        # driver.rules is sorted alphabetically by ruleId; results are sorted by physical file path.
        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        assert rule_ids == ["CPP98-FOR-SCOPE", "CWE-120"]

        results = run["results"]
        assert [r["ruleId"] for r in results] == ["CWE-120", "CPP98-FOR-SCOPE"]
        assert results[0]["level"] == "error"
        assert results[1]["level"] == "warning"

        uri_0 = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri_0 == "src/core/buffer.cpp"
        assert "\\" not in uri_0

    def test_write_sarif_report_blocks_writing_inside_audited_workspace(self, tmp_path: Path) -> None:
        audited_root = tmp_path / "legacy_repo"
        audited_root.mkdir()
        unsafe_output = audited_root / "reports"
        mock_result = self._build_mock_audit_result()

        with pytest.raises(UnsafePathError):
            write_sarif_report(mock_result, unsafe_output, authorized_roots=[audited_root])

        safe_output = tmp_path / "audit_out"
        written_path = write_sarif_report(mock_result, safe_output, authorized_roots=[audited_root])
        parsed = json.loads(written_path.read_text(encoding="utf-8"))
        assert parsed["version"] == "2.1.0"
'''


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (PROJECT_ROOT / "src" / "hermitcore" / "core" / "finding_draft_adapter.py", FINDING_DRAFT_ADAPTER_CODE),
        (PROJECT_ROOT / "src" / "hermitcore" / "reporting" / "sarif_report.py", SARIF_EXPORTER_CODE),
        (PROJECT_ROOT / "tests" / "unit" / "test_tdd_pipeline_contracts_and_sarif.py", SARIF_TDD_TEST_CODE),
    ]
    for path, content in targets:
        path.write_text(content, encoding="utf-8")
        print(f"Updated -> {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()