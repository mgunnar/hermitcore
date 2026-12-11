"""Map Finding.status against VALID_FINDING_STATUSES and export exact domain model schemas.

Updates:
- src/hermitcore/core/finding_draft_adapter.py

Creates:
- artifacts/domain_models_schema.json
"""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path
from typing import Any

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
        "column": draft.location.column,
        "snippet": draft.snippet,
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


def _export_domain_models_schema() -> Path:
    src_dir = PROJECT_ROOT / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))

    from hermitcore.models import audit as audit_mod
    from hermitcore.models import finding as finding_mod

    schema_snapshot: dict[str, Any] = {
        "finding_constants": {
            name: sorted(val) if isinstance(val, (set, frozenset, list, tuple)) else val
            for name, val in vars(finding_mod).items()
            if name.startswith("VALID_")
        },
        "dataclasses": {},
    }

    for mod in (finding_mod, audit_mod):
        for attr_name, obj in vars(mod).items():
            if dataclasses.is_dataclass(obj) and isinstance(obj, type):
                schema_snapshot["dataclasses"][f"{mod.__name__}.{attr_name}"] = [
                    {
                        "name": f.name,
                        "type": str(f.type),
                        "required": (
                            f.default is dataclasses.MISSING
                            and f.default_factory is dataclasses.MISSING
                        ),
                    }
                    for f in dataclasses.fields(obj)
                ]

    artifacts_dir = PROJECT_ROOT / "artifacts"
    artifacts_dir.mkdir(exist_ok=True)
    out_file = artifacts_dir / "domain_models_schema.json"
    out_file.write_text(json.dumps(schema_snapshot, indent=2), encoding="utf-8")
    return out_file


def main() -> None:
    adapter_path = PROJECT_ROOT / "src" / "hermitcore" / "core" / "finding_draft_adapter.py"
    adapter_path.write_text(FINDING_DRAFT_ADAPTER_CODE, encoding="utf-8")
    print(f"Updated -> {adapter_path.relative_to(PROJECT_ROOT)}")

    schema_path = _export_domain_models_schema()
    print(f"Exported domain schema -> {schema_path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()