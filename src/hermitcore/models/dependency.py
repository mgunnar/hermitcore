"""Data models for the global dependency multigraph and impact analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_EDGE_TYPES = frozenset(
    {
        "solution_contains",
        "project_reference",
        "build_dependency",
        "include",
        "link_library",
        "imports_dll",
        "runtime_load",
        "inferred",
    }
)

VALID_RESOLUTION_STATUSES = frozenset({"resolved", "unresolved", "external", "ambiguous"})
VALID_CONFIDENCES = frozenset({"high", "medium", "low"})


@dataclass
class GraphNode:
    """Node in the global ecosystem graph."""

    id: str
    label: str
    node_type: str
    path: str | None = None
    architecture: str = "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DependencyEdge:
    """Typed directed dependency edge with traceable evidence and confidence."""

    edge_id: str
    source_id: str
    edge_type: str
    evidence_path: str
    resolution_status: str = "resolved"
    confidence: str = "high"
    target_id: str | None = None
    unresolved_target: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    context: str = ""
    notes: str = ""
    origin_component: str = "core"
    origin_dimension: str = "core"

    def __post_init__(self) -> None:
        if self.edge_type not in VALID_EDGE_TYPES:
            raise ValueError(f"Unsupported edge_type: {self.edge_type}")
        if self.resolution_status not in VALID_RESOLUTION_STATUSES:
            raise ValueError(f"Unsupported resolution_status: {self.resolution_status}")
        if self.confidence not in VALID_CONFIDENCES:
            raise ValueError(f"Unsupported confidence: {self.confidence}")
        if not self.target_id and not self.unresolved_target:
            raise ValueError("DependencyEdge requires either target_id or unresolved_target")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ImpactSummary:
    """Blast-radius breakdown distinguishing direct, transitive, co-located, and inferred consumers."""

    node_id: str
    direct_consumers: list[str] = field(default_factory=list)
    transitive_consumers: list[str] = field(default_factory=list)
    colocated_in_solutions: list[str] = field(default_factory=list)
    presumed_consumers: list[str] = field(default_factory=list)
    solutions_affected: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
