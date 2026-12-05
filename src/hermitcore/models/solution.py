"""Data models for Visual Studio solutions (.sln)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class SolutionProjectRef:
    """Reference to a project entry inside a .sln file."""

    name: str
    raw_path: str
    project_guid: str
    type_guid: str
    entry_kind: str = "cpp_project"
    resolved_path: str | None = None
    project_id: str | None = None
    solution_dependencies: list[str] = field(default_factory=list)
    config_mappings: dict[str, dict[str, Any]] = field(default_factory=dict)
    resolution_status: str = "unresolved"
    line_start: int = 1
    line_end: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Solution:
    """Parsed Visual Studio solution."""

    id: str
    path: str
    name: str
    format_version: str = "unknown"
    visual_studio_label: str = ""
    declared_configurations: list[str] = field(default_factory=list)
    projects: list[SolutionProjectRef] = field(default_factory=list)
    encoding_used: str = "utf-8"
    encoding_replaced: bool = False
    parse_status: str = "ok"
    parse_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
