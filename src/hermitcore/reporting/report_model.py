"""Single Source of Truth (Canonical Report Model) shared by Markdown, HTML, PDF, and Service DTOs.

Ensures every export format renders the exact same Upgrade Readiness Verdict, traffic-light visual icons,
detected stack rows, filtered active component sections, suggested `.diff` patch summary, and clickable
history links across profiles.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.analyzers.risk_readiness import (
    extract_upgrade_verdict_from_inventory,
    extract_upgrade_verdict_from_result,
)
from hermitcore.reporting.stack_summary import summarize_detected_stack, summarize_detected_stack_from_result

# Canonical traffic-light visual tokens shared across Markdown, HTML, PDF, and GUI
VERDICT_VISUALS: dict[str, dict[str, Any]] = {
    "ready": {
        "status": "PRONTO",
        "md_icon": "🟢",
        "hex": "#10b981",
        "fg_hex": "#34d399",
        "bg_hex": "#064e3b55",
        "rgb": (16, 185, 129),
        "bg_rgb": (236, 253, 245),
        "pdf_symbol": "check",
    },
    "attention": {
        "status": "ATENÇÃO",
        "md_icon": "🟡",
        "hex": "#f59e0b",
        "fg_hex": "#fbbf24",
        "bg_hex": "#78350f44",
        "rgb": (217, 119, 6),
        "bg_rgb": (255, 251, 235),
        "pdf_symbol": "warn",
    },
    "blocked": {
        "status": "BLOQUEADO",
        "md_icon": "🔴",
        "hex": "#ef4444",
        "fg_hex": "#fca5a5",
        "bg_hex": "#7f1d1d44",
        "rgb": (220, 38, 38),
        "bg_rgb": (254, 242, 242),
        "pdf_symbol": "cross",
    },
}


def status_code_from_label(status_text: str) -> str:
    low = (status_text or "").strip().lower()
    if low in ("ready", "pronto"):
        return "ready"
    if low in ("blocked", "bloqueado"):
        return "blocked"
    return "attention"


def markdown_status_badge(status_text: str, *, bold: bool = False) -> str:
    code = status_code_from_label(status_text)
    vis = VERDICT_VISUALS[code]
    label = f"**{status_text}**" if bold else status_text
    return f"{vis['md_icon']} {label}"


@dataclass
class SuggestedPatchAsset:
    """Metadata and preview for `<audit_dir>/patches/suggested_fixes.diff` (if generated)."""

    exists: bool = False
    diff_path: str = ""
    readme_path: str = ""
    files_count: int = 0
    hunks_count: int = 0
    diff_content: str = ""


@dataclass
class CanonicalReportModel:
    """Unified, format-agnostic data model backing Markdown, HTML, PDF, and GUI."""

    verdict: dict[str, Any] = field(default_factory=dict)
    verdict_visual: dict[str, Any] = field(default_factory=dict)
    detected_stack: list[dict[str, str]] = field(default_factory=list)
    active_sections: list[dict[str, Any]] = field(default_factory=list)
    patches: SuggestedPatchAsset = field(default_factory=SuggestedPatchAsset)


def inspect_suggested_patches(audit_dir: Path, *, max_chars: int = 120_000) -> SuggestedPatchAsset:
    """Inspect `<audit_dir>/patches/suggested_fixes.diff` safely (read-only)."""
    diff_file = audit_dir / "patches" / "suggested_fixes.diff"
    readme_file = audit_dir / "patches" / "README.md"
    if not diff_file.is_file():
        return SuggestedPatchAsset()
    try:
        raw = diff_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return SuggestedPatchAsset()
    files_cnt = sum(1 for ln in raw.splitlines() if ln.startswith("--- "))
    hunks_cnt = sum(1 for ln in raw.splitlines() if ln.startswith("@@ "))
    return SuggestedPatchAsset(
        exists=True,
        diff_path=str(diff_file),
        readme_path=str(readme_file) if readme_file.is_file() else "",
        files_count=files_cnt,
        hunks_count=hunks_cnt,
        diff_content=raw[:max_chars],
    )


def build_canonical_report_model_from_inventory(
    inventory: dict[str, Any],
    *,
    audit_dir: Path | None = None,
) -> CanonicalReportModel:
    """Construct the single-source-of-truth report model from a persisted `inventory.json` dict."""
    verdict = extract_upgrade_verdict_from_inventory(inventory)
    v_code = status_code_from_label(str(verdict.get("status_code") or verdict.get("status") or "attention"))
    sections_raw = inventory.get("component_sections", []) or []
    active_sections = [s for s in sections_raw if isinstance(s, dict) and bool(s.get("detected", False))]
    patches = inspect_suggested_patches(audit_dir) if audit_dir is not None else SuggestedPatchAsset()
    return CanonicalReportModel(
        verdict=verdict,
        verdict_visual=dict(VERDICT_VISUALS[v_code]) if verdict else {},
        detected_stack=summarize_detected_stack(inventory),
        active_sections=active_sections,
        patches=patches,
    )


def build_canonical_report_model_from_result(
    result: Any,
    *,
    audit_dir: Path | None = None,
) -> CanonicalReportModel:
    """Construct the single-source-of-truth report model directly from an in-memory `AuditResult`."""
    verdict = extract_upgrade_verdict_from_result(result)
    v_code = status_code_from_label(str(verdict.get("status_code") or verdict.get("status") or "attention"))
    active_sections = [
        s.to_dict() for s in (getattr(result, "component_sections", []) or []) if getattr(s, "detected", False)
    ]
    patches = inspect_suggested_patches(audit_dir) if audit_dir is not None else SuggestedPatchAsset()
    return CanonicalReportModel(
        verdict=verdict,
        verdict_visual=dict(VERDICT_VISUALS[v_code]) if verdict else {},
        detected_stack=summarize_detected_stack_from_result(result),
        active_sections=active_sections,
        patches=patches,
    )
