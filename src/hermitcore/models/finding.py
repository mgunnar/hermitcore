"""Data models for audit findings, evidence, and transparent effort estimates."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
VALID_FINDING_CONFIDENCES = ("High", "Medium", "Low")
VALID_FINDING_STATUSES = ("Confirmed", "Suspected", "NeedsReview", "Unknown")
VALID_EVIDENCE_NATURES = ("observed_fact", "inference", "recommendation", "undetermined")
VALID_ORIGIN_DIMENSIONS = ("core", "language", "technology_plugin", "build_system", "platform")


@dataclass
class EvidenceItem:
    """Traceable file/line or XML property evidence supporting a finding."""

    path: str
    line_start: int | None = None
    line_end: int | None = None
    snippet: str = ""
    property_name: str | None = None
    context: str = ""

    def __post_init__(self) -> None:
        if len(self.snippet) > 240:
            self.snippet = self.snippet[:237] + "..."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EffortEstimate:
    """Approximate engineering effort range with explicit factors and confidence."""

    investigation_range: str = "TBD"
    implementation_range: str = "TBD"
    validation_range: str = "TBD"
    confidence: str = "Low"
    factors: list[str] = field(default_factory=list)
    missing_data: str = ""
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """Mandatory audit finding structure per 07_REPORTS_RISK_AND_MIGRATION_ROADMAP.md."""

    finding_id: str
    rule_id: str
    title: str
    description: str
    category: str
    severity: str
    confidence: str
    status: str
    evidence: list[EvidenceItem] = field(default_factory=list)
    affected_projects: list[str] = field(default_factory=list)
    affected_solutions: list[str] = field(default_factory=list)
    affected_configurations: list[str] = field(default_factory=list)
    impact: str = ""
    recommendation: str = ""
    prerequisites: list[str] = field(default_factory=list)
    false_positive_notes: str = ""
    effort_estimate: EffortEstimate | None = None
    related_dependencies: list[str] = field(default_factory=list)
    affected_project_ids: list[str] = field(default_factory=list)
    origin_component: str = "core"
    origin_dimension: str = "core"
    evidence_nature: str = "observed_fact"
    limitations: str = ""

    def __post_init__(self) -> None:
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")
        if self.confidence not in VALID_FINDING_CONFIDENCES:
            raise ValueError(f"Invalid confidence: {self.confidence}")
        if self.status not in VALID_FINDING_STATUSES:
            raise ValueError(f"Invalid status: {self.status}")
        if self.evidence_nature not in VALID_EVIDENCE_NATURES:
            raise ValueError(f"Invalid evidence_nature: {self.evidence_nature}")
        if self.origin_dimension not in VALID_ORIGIN_DIMENSIONS:
            raise ValueError(f"Invalid origin_dimension: {self.origin_dimension}")
        # Spec 07 §3 invariant: without direct evidence, a finding is an explicit
        # hypothesis and MUST NOT claim High confidence or Confirmed status.
        if not self.evidence:
            if self.confidence == "High":
                self.confidence = "Low"
            if self.status == "Confirmed":
                self.status = "NeedsReview"
            if self.evidence_nature == "observed_fact":
                self.evidence_nature = "undetermined"
            if "[HIPÓTESE]" not in self.description and "[HYPOTHESIS]" not in self.description:
                self.description = f"[HIPÓTESE] {self.description}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
