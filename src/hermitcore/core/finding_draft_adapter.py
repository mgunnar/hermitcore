"""Explicit anti-corruption adapter translating RuleFindingDraft into domain Finding entities.

Maps normalized Hexagonal rule outputs onto the immutable schema defined in
`hermitcore.models.finding` without runtime reflection.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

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
    workspace_root: Path | None = None,
) -> Finding:
    """Convert a single pure RuleFindingDraft into a domain Finding entity."""
    if workspace_root is not None:
        evidence_path = str((workspace_root / draft.location.relative_path).resolve(strict=False))
    else:
        evidence_path = draft.location.relative_path

    end_line = draft.location.end_line if draft.location.end_line is not None else draft.location.line
    evidence_item = EvidenceItem(
        path=evidence_path,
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
    workspace_root: Path | None = None,
) -> list[Finding]:
    """Convert a sequence of RuleFindingDraft objects into Finding entities preserving order."""
    return [
        convert_draft_to_finding(
            draft,
            origin_component=origin_component,
            origin_dimension=origin_dimension,
            workspace_root=workspace_root,
        )
        for draft in drafts
    ]
