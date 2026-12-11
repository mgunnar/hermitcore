"""Scaffold Hexagonal pipeline contracts, incremental cache, and SARIF 2.1.0 exporter.

Creates:
- src/hermitcore/core/pipeline_contracts.py
- src/hermitcore/core/incremental_cache.py
- src/hermitcore/reporting/sarif_report.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

PIPELINE_CONTRACTS_CODE = '''"""Hexagonal ports and immutable pipeline artifacts for deterministic static analysis.

Separates source normalization/parsing from rule evaluation, baseline filtering,
incremental caching, and multi-format report exporting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

if TYPE_CHECKING:
    from hermitcore.ast_engine.models import AstFileModel
    from hermitcore.models.audit import AuditResult

SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
ConfidenceLevel = Literal["high", "medium", "low"]


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """Exact deterministic location of a finding or diagnostic inside an audited workspace."""

    relative_path: str
    line: int
    column: int = 1
    end_line: int | None = None
    end_column: int | None = None
    symbol_name: str = ""

    def sort_key(self) -> tuple[str, int, int, str]:
        """Return a canonical tuple for deterministic ordering across parallel runs."""
        return (self.relative_path, self.line, self.column, self.symbol_name)


@dataclass(frozen=True, slots=True)
class ParseDiagnostic:
    """Non-fatal diagnostic emitted when a legacy or incomplete file cannot be fully parsed."""

    relative_path: str
    stage: str
    message: str
    line: int = 1
    recoverable: bool = True


@dataclass(frozen=True, slots=True)
class NormalizedSourceUnit:
    """Immutable, parser-normalized representation of a single source file.

    Produced once per file during the Parsing/Normalization stage and shared across
    all rule evaluators to avoid redundant disk reads, decoding, or regex stripping.
    """

    relative_path: str
    language: str
    content_sha256: str
    detected_encoding: str
    raw_line_count: int
    comment_stripped_text: str
    ast_model: AstFileModel | None = None
    diagnostics: tuple[ParseDiagnostic, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def has_parse_errors(self) -> bool:
        """Return True if non-recoverable parsing issues occurred on this unit."""
        return any(not diag.recoverable for diag in self.diagnostics)


@dataclass(frozen=True, slots=True)
class RuleFindingDraft:
    """Pure, deterministic finding emitted by an isolated rule evaluator."""

    rule_id: str
    title: str
    severity: SeverityLevel
    confidence: ConfidenceLevel
    location: SourceLocation
    message: str
    snippet: str = ""
    fingerprint: str = ""
    cwe_ids: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def deterministic_order_key(self) -> tuple[str, int, int, str, str]:
        """Canonical sort key ensuring identical output regardless of worker scheduling."""
        return (
            self.location.relative_path,
            self.location.line,
            self.location.column,
            self.rule_id,
            self.fingerprint,
        )


def sort_findings_deterministically(findings: list[RuleFindingDraft]) -> list[RuleFindingDraft]:
    """Return a deterministically sorted copy of rule findings."""
    return sorted(findings, key=lambda item: item.deterministic_order_key())


@dataclass(frozen=True, slots=True)
class RuleEvaluationContext:
    """Read-only configuration snapshot passed to rule evaluators."""

    target_standard: str
    migration_profile: str
    enabled_rule_ids: frozenset[str]
    compiler_defines: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class SourceUnitNormalizerPort(Protocol):
    """Port for converting raw workspace files into NormalizedSourceUnit instances."""

    def normalize(self, relative_path: str, raw_bytes: bytes) -> NormalizedSourceUnit:
        """Decode, strip comments/strings, and parse AST/IR without mutating disk."""
        ...


@runtime_checkable
class UnitRuleEvaluatorPort(Protocol):
    """Port for an isolated, stateless static analysis rule or visitor."""

    @property
    def rule_id(self) -> str:
        """Unique stable identifier for the rule (e.g., 'CPP98-FOR-SCOPE')."""
        ...

    @property
    def supported_languages(self) -> frozenset[str]:
        """Languages handled by this rule (e.g., frozenset({'c', 'cpp'}))."""
        ...

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Evaluate a normalized unit and return deterministic finding drafts."""
        ...


@runtime_checkable
class IncrementalCachePort(Protocol):
    """Port for content-addressed incremental caching of per-unit findings."""

    def lookup(self, cache_key: str) -> tuple[RuleFindingDraft, ...] | None:
        """Return cached findings for a unit key, or None on cache miss."""
        ...

    def store(self, cache_key: str, findings: tuple[RuleFindingDraft, ...]) -> None:
        """Persist findings under a deterministic content+rules+config key."""
        ...


@runtime_checkable
class ReportExporterPort(Protocol):
    """Port for serializing a completed AuditResult into an external format (JSON, SARIF, HTML, PDF)."""

    @property
    def format_id(self) -> str:
        """Format identifier (e.g., 'sarif', 'json', 'html', 'pdf', 'markdown')."""
        ...

    def render(self, audit_result: AuditResult) -> str | bytes:
        """Render the audit result deterministically in memory."""
        ...
'''

INCREMENTAL_CACHE_CODE = '''"""Deterministic content-addressed cache keys for incremental static analysis."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from typing import Any

from hermitcore.core.pipeline_contracts import RuleFindingDraft, SourceLocation


def compute_unit_cache_key(
    content_sha256: str,
    rule_catalog_version: str,
    config_fingerprint: str,
) -> str:
    """Compute a deterministic SHA-256 key combining file content, rules, and config."""
    payload = f"{content_sha256}:{rule_catalog_version}:{config_fingerprint}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def serialize_finding_drafts(findings: tuple[RuleFindingDraft, ...]) -> str:
    """Serialize finding drafts to canonical JSON for cache storage."""
    serializable: list[dict[str, Any]] = [asdict(item) for item in findings]
    return json.dumps(serializable, sort_keys=True, separators=(",", ":"))


def deserialize_finding_drafts(raw_json: str) -> tuple[RuleFindingDraft, ...]:
    """Reconstruct immutable RuleFindingDraft instances from cached JSON."""
    records: list[dict[str, Any]] = json.loads(raw_json)
    restored: list[RuleFindingDraft] = []
    for rec in records:
        loc_data = rec["location"]
        location = SourceLocation(
            relative_path=loc_data["relative_path"],
            line=int(loc_data["line"]),
            column=int(loc_data.get("column", 1)),
            end_line=loc_data.get("end_line"),
            end_column=loc_data.get("end_column"),
            symbol_name=loc_data.get("symbol_name", ""),
        )
        restored.append(
            RuleFindingDraft(
                rule_id=rec["rule_id"],
                title=rec["title"],
                severity=rec["severity"],
                confidence=rec.get("confidence", "high"),
                location=location,
                message=rec["message"],
                snippet=rec.get("snippet", ""),
                fingerprint=rec.get("fingerprint", ""),
                cwe_ids=tuple(rec.get("cwe_ids", ())),
                tags=tuple(rec.get("tags", ())),
            )
        )
    return tuple(restored)
'''

SARIF_EXPORTER_CODE = '''"""SARIF 2.1.0 report renderer and writer for CI/CD and IDE interoperability.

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
    "info": "note",
}


def _map_severity_to_sarif_level(severity: str) -> str:
    return _SEVERITY_TO_SARIF_LEVEL.get(severity.strip().lower(), "warning")


def _build_sarif_result_entry(finding: Finding) -> dict[str, Any]:
    locations: list[dict[str, Any]] = []
    for ev in finding.evidence:
        rel_uri = ev.file.replace("\\\\", "/")
        region: dict[str, Any] = {"startLine": max(1, int(ev.line))}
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
        "message": {"text": finding.summary or finding.title},
        "locations": locations,
        "properties": {
            "category": finding.category,
            "severity": finding.severity,
            "origin": finding.origin,
        },
    }
    if finding.fingerprint:
        entry["partialFingerprints"] = {"primaryLocationLineHash": finding.fingerprint}
    return entry


def build_sarif_payload(audit_result: AuditResult, tool_version: str = "0.2.0") -> dict[str, Any]:
    """Convert an AuditResult into a deterministic SARIF 2.1.0 dictionary."""
    sorted_findings = sorted(
        audit_result.findings,
        key=lambda f: (
            f.evidence[0].file if f.evidence else "",
            f.evidence[0].line if f.evidence else 0,
            f.rule_id,
            f.fingerprint,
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
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\\n"


def write_sarif_report(
    audit_result: AuditResult,
    output_dir: Path,
    authorized_roots: list[Path],
    tool_version: str = "0.2.0",
) -> Path:
    """Safely write `hermitcore_report.sarif` outside audited source roots."""
    validate_output_outside_roots(output_dir, authorized_roots)
    target_path = output_dir / "hermitcore_report.sarif"
    atomic_write_text(target_path, render_sarif_json(audit_result, tool_version=tool_version))
    return target_path
'''


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (PROJECT_ROOT / "src" / "hermitcore" / "core" / "pipeline_contracts.py", PIPELINE_CONTRACTS_CODE),
        (PROJECT_ROOT / "src" / "hermitcore" / "core" / "incremental_cache.py", INCREMENTAL_CACHE_CODE),
        (PROJECT_ROOT / "src" / "hermitcore" / "reporting" / "sarif_report.py", SARIF_EXPORTER_CODE),
    ]
    for path, content in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote -> {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()