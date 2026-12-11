"""Modelos de apresentação e utilitários compartilhados dos relatórios."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from hermitcore.util.safe_paths import anonymize_path_str


VALID_REPORT_VIEWS = ("full", "executive", "technical")


@dataclass
class KpiCard:
    """Single top-level numeric indicator displayed on executive dashboards."""

    label: str
    value: str
    accent: str = "neutral"  # neutral | critical | high | medium | low | ok


@dataclass
class ChartSpec:
    """Data-driven chart specification rendered natively as vector graphics in PDF."""

    chart_type: str  # horizontal_bar | stacked_bar | matrix_heatmap | trend_bar
    title: str
    subtitle: str = ""
    labels: list[str] = field(default_factory=list)
    values: list[int] = field(default_factory=list)
    colors: list[tuple[int, int, int]] = field(default_factory=list)
    matrix_rows: list[str] = field(default_factory=list)
    matrix_cols: list[str] = field(default_factory=list)
    matrix_values: list[list[int]] = field(default_factory=list)


@dataclass
class PresentationBlock:
    """Generic layout block (zero knowledge of Boost, Codejock, C++, or Visual Studio)."""

    kind: str  # heading | paragraph | callout | bullets | table | code | chart | kpi_row | finding_card
    title: str = ""
    text: str = ""
    items: list[str] = field(default_factory=list)
    headers: list[str] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)
    col_weights: list[float] = field(default_factory=list)
    severity: str = ""
    badge_meta: dict[str, str] = field(default_factory=dict)
    chart: ChartSpec | None = None
    kpis: list[KpiCard] = field(default_factory=list)


@dataclass
class ReportChapter:
    """Single non-empty chapter included in the rendered audit report."""

    chapter_id: str
    title: str
    subtitle: str = ""
    blocks: list[PresentationBlock] = field(default_factory=list)


@dataclass
class AuditReportDocument:
    """Complete presentation document decoupled from specific technologies and ready for rendering."""

    title: str
    subtitle: str
    view: str
    audit_id: str
    tool_label: str
    generated_at: str
    scope_label: str
    status_label: str
    config_hash: str
    catalog_label: str
    disclaimer: str
    metadata_rows: list[list[str]] = field(default_factory=list)
    chapters: list[ReportChapter] = field(default_factory=list)


_SEV_COLORS: dict[str, tuple[int, int, int]] = {
    "Critical": (185, 28, 28),
    "High": (217, 119, 6),
    "Medium": (37, 99, 235),
    "Low": (15, 118, 110),
    "Informational": (100, 116, 139),
}


def _read_json_safe(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _anon(path_str: str, root: Path | None, enabled: bool) -> str:
    if not path_str or not enabled or root is None:
        return path_str
    return anonymize_path_str(path_str, root, True)
