"""Generate unit and edge-case TDD tests for Hexagonal pipeline contracts, incremental cache, and SARIF 2.1.0."""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

TEST_SUITE_CODE = '''"""TDD test suite for deterministic pipeline contracts, incremental cache, and SARIF 2.1.0 export."""

from __future__ import annotations

import json
import random
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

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
from hermitcore.models.finding import EvidenceItem, Finding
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
        findings = [
            Finding(
                id="F-002",
                rule_id="CPP98-FOR-SCOPE",
                title="Legacy MSVC for-loop variable scope leak",
                category="compiler_compat",
                severity="medium",
                summary="Loop variable used outside for-statement header.",
                evidence=[
                    EvidenceItem(
                        file=r"src\\legacy\\engine.cpp",
                        line=88,
                        snippet="for (int i = 0; i < 10; ++i) {} return i;",
                    )
                ],
                fingerprint="fp_for_scope",
            ),
            Finding(
                id="F-001",
                rule_id="CWE-120",
                title="Unbounded strcpy buffer copy",
                category="security",
                severity="critical",
                summary="strcpy writes without destination bounds checking.",
                evidence=[
                    EvidenceItem(
                        file=r"src\\core\\buffer.cpp",
                        line=19,
                        snippet="strcpy(dst, src);",
                    )
                ],
                fingerprint="fp_strcpy",
            ),
        ]
        return cast(AuditResult, SimpleNamespace(findings=findings))

    def test_sarif_payload_normalizes_windows_paths_maps_severities_and_sorts_deterministically(self) -> None:
        mock_result = self._build_mock_audit_result()
        payload = build_sarif_payload(mock_result, tool_version="0.2.0")

        assert payload["version"] == "2.1.0"
        run = payload["runs"][0]
        assert run["tool"]["driver"]["name"] == "Hermitcore"

        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        assert rule_ids == ["CWE-120", "CPP98-FOR-SCOPE"]

        results = run["results"]
        assert [r["ruleId"] for r in results] == ["CWE-120", "CPP98-FOR-SCOPE"]
        assert results[0]["level"] == "error"
        assert results[1]["level"] == "warning"

        uri_0 = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri_0 == "src/core/buffer.cpp"
        assert "\\\\" not in uri_0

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
    target = PROJECT_ROOT / "tests" / "unit" / "test_tdd_pipeline_contracts_and_sarif.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(TEST_SUITE_CODE, encoding="utf-8")
    print(f"Generated TDD suite -> {target.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()