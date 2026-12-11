"""Resolve EvidenceItem line attribute dynamically in SARIF exporter and print exact domain schemas.

Updates:
- src/hermitcore/reporting/sarif_report.py
- src/hermitcore/core/finding_draft_adapter.py
"""

from __future__ import annotations

import json
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

SARIF_EXPORTER_CODE = r'''"""SARIF 2.1.0 report renderer and writer for CI/CD and IDE interoperability.

Produces deterministic Static Analysis Results Interchange Format (SARIF v2.1.0)
documents from Hermitcore AuditResult models using only the Python standard library.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import EvidenceItem, Finding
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


def _extract_evidence_path(evidence: EvidenceItem) -> str:
    for attr_name in ("file_path", "path", "file", "relative_path", "target"):
        value = getattr(evidence, attr_name, None)
        if isinstance(value, str) and value:
            return value
    return ""


def _extract_evidence_line(evidence: EvidenceItem) -> int:
    for attr_name in ("line", "line_number", "start_line", "lineno"):
        value = getattr(evidence, attr_name, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return max(1, value)
    return 1


def _extract_evidence_snippet(evidence: EvidenceItem) -> str:
    for attr_name in ("snippet", "code", "excerpt", "text"):
        value = getattr(evidence, attr_name, None)
        if isinstance(value, str) and value:
            return value
    return ""


def _build_sarif_result_entry(finding: Finding) -> dict[str, Any]:
    locations: list[dict[str, Any]] = []
    for ev in finding.evidence:
        rel_uri = _extract_evidence_path(ev).replace("\\", "/")
        region: dict[str, Any] = {"startLine": _extract_evidence_line(ev)}
        snippet_text = _extract_evidence_snippet(ev)
        if snippet_text:
            region["snippet"] = {"text": snippet_text}
        locations.append(
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": rel_uri},
                    "region": region,
                }
            }
        )

    message_text = (
        getattr(finding, "summary", "")
        or getattr(finding, "description", "")
        or finding.title
    )
    entry: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _map_severity_to_sarif_level(finding.severity),
        "message": {"text": message_text},
        "locations": locations,
        "properties": {
            "category": getattr(finding, "category", "static_analysis"),
            "severity": finding.severity,
            "origin": getattr(finding, "origin", "builtin"),
        },
    }
    fingerprint = getattr(finding, "fingerprint", "")
    if fingerprint:
        entry["partialFingerprints"] = {"primaryLocationLineHash": fingerprint}
    return entry


def build_sarif_payload(audit_result: AuditResult, tool_version: str = "0.2.0") -> dict[str, Any]:
    """Convert an AuditResult into a deterministic SARIF 2.1.0 dictionary."""
    sorted_findings = sorted(
        audit_result.findings,
        key=lambda f: (
            _extract_evidence_path(f.evidence[0]) if f.evidence else "",
            _extract_evidence_line(f.evidence[0]) if f.evidence else 0,
            f.rule_id,
            getattr(f, "fingerprint", ""),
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
    target_path = output_dir / "hermitcore_report.sarif"
    atomic_write_text(target_path, render_sarif_json(audit_result, tool_version=tool_version))
    return target_path
'''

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
    VALID_FINDING_STATUSES,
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

_STATUS_CANDIDATE_ALIASES: dict[str, tuple[str, ...]] = {
    "open": ("open", "OPEN", "active", "ACTIVE", "new", "NEW", "detected", "DETECTED", "unresolved", "UNRESOLVED"),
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


def normalize_status_for_domain(raw_status: str = "open") -> str:
    """Map an initial finding status onto a member accepted by `VALID_FINDING_STATUSES`."""
    return _resolve_domain_enum_value(raw_status, VALID_FINDING_STATUSES, _STATUS_CANDIDATE_ALIASES)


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
        "line_number": draft.location.line,
        "start_line": draft.location.line,
        "lineno": draft.location.line,
        "column": draft.location.column,
        "snippet": draft.snippet,
        "code": draft.snippet,
        "excerpt": draft.snippet,
        "symbol": draft.location.symbol_name,
    }
    evidence_item = _instantiate_dataclass_from_candidates(EvidenceItem, evidence_candidates)

    domain_severity = normalize_severity_for_domain(draft.severity)
    domain_confidence = normalize_confidence_for_domain(draft.confidence)
    domain_status = normalize_status_for_domain("open")
    category = _infer_category_from_draft(draft)

    finding_candidates: dict[str, Any] = {
        "finding_id": f"{draft.rule_id}:{draft.fingerprint}" if draft.fingerprint else draft.rule_id,
        "rule_id": draft.rule_id,
        "title": draft.title,
        "category": category,
        "severity": domain_severity,
        "confidence": domain_confidence,
        "status": domain_status,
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


def main() -> None:
    sarif_path = PROJECT_ROOT / "src" / "hermitcore" / "reporting" / "sarif_report.py"
    sarif_path.write_text(SARIF_EXPORTER_CODE, encoding="utf-8")
    print(f"Updated -> {sarif_path.relative_to(PROJECT_ROOT)}")

    adapter_path = PROJECT_ROOT / "src" / "hermitcore" / "core" / "finding_draft_adapter.py"
    adapter_path.write_text(FINDING_DRAFT_ADAPTER_CODE, encoding="utf-8")
    print(f"Updated -> {adapter_path.relative_to(PROJECT_ROOT)}")

    schema_file = PROJECT_ROOT / "artifacts" / "domain_models_schema.json"
    if schema_file.exists():
        schema_data = json.loads(schema_file.read_text(encoding="utf-8"))
        print("\n--- Finding Constants ---")
        print(json.dumps(schema_data.get("finding_constants", {}), indent=2))
        for model_key in ("hermitcore.models.finding.EvidenceItem", "hermitcore.models.finding.Finding"):
            print(f"\n--- {model_key} ---")
            print(json.dumps(schema_data.get("dataclasses", {}).get(model_key, []), indent=2))


if __name__ == "__main__":
    main()