"""Pure formatting, domain classification, path splitting, and diff parsing helpers for ResultsView."""

from __future__ import annotations

import asyncio
import queue
import re
import threading
from pathlib import Path
from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import (
    info_banner,
    kpi_card,
    severity_badge,
    styled_data_table,
    surface_card,
)
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import (
    icon,
    open_local_file,
    palette,
    path_to_file_uri,
)
from frontend.flet_app.verifier_bridge import (
    detect_sandbox_toolchain,
    run_optional_sandbox_verification,
)
from hermitcore.service import AffectedFileSummaryDTO, FindingItemDTO

def _fmt_hours_short(lo: float, hi: float, friendly: str = "") -> str:
    if friendly:
        return friendly
    if hi <= 0:
        return "A definir"
    r_lo = int(round(lo))
    r_hi = int(round(hi))
    mid = int(round((lo + hi) / 2.0))
    return f"{r_hi}h" if r_lo == r_hi else f"~{mid}h ({r_lo} a {r_hi}h)"


def _fmt_kpi_hours(lo: float, hi: float) -> str:
    if hi <= 0:
        return "A definir"
    return f"~{int(round((lo + hi) / 2.0))}h"


def _classify_issue_domain(rule_id: str, origin_component: str = "") -> str:
    rid = (rule_id or "").upper()
    oc = (origin_component or "").lower()
    if rid.startswith("SEC-") or "CWE" in rid or oc == "core.security_cwe":
        return "security"
    if rid.startswith(("MISRA-", "ISO-CERT-", "CERT-")) or oc == "plugin.misra_iso":
        return "compliance"
    if rid.startswith(("QUAL-", "AST-")) or oc in ("core.code_quality", "core.ast_declarations"):
        return "quality"
    if rid.startswith(("ABI-", "INC-", "PP-", "BUILD-", "TU-")) or oc in (
        "core.abi_dependencies",
        "core.include_preprocessor",
    ):
        return "abi"
    return "migration"


def _domain_badge(rule_id: str, origin_component: str = "") -> ft.Control:
    p = palette()
    kind = _classify_issue_domain(rule_id, origin_component)
    meta = {
        "migration": ("Migração", "#A78BFA", "UPGRADE"),
        "quality": ("Qualidade", "#38BDF8", "SPEED"),
        "security": ("Segurança CWE", "#F87171", "SECURITY"),
        "compliance": ("MISRA / CERT", "#F59E0B", "GAVEL"),
        "abi": ("ABI / Build", "#2DD4BF", "ACCOUNT_TREE"),
    }[kind]
    return ft.Container(
        bgcolor=p.bg_elevated,
        border=ft.Border.all(1, meta[1]),
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=7, vertical=2),
        content=ft.Row(
            tight=True,
            spacing=4,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                ft.Icon(icon(meta[2]), size=12, color=meta[1]),
                ft.Text(meta[0], size=10, weight=ft.FontWeight.BOLD, color=meta[1]),
            ],
        ),
    )


def _parse_unified_diff_blocks(diff_text: str) -> list[dict[str, Any]]:
    """Parse a unified `.diff` into structured per-file / per-hunk blocks for programmer-friendly UI."""
    files: list[dict[str, Any]] = []
    cur_file: dict[str, Any] | None = None
    cur_hunk: dict[str, Any] | None = None
    hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
    for raw_ln in (diff_text or "").splitlines():
        if raw_ln.startswith("--- "):
            p_raw = raw_ln[4:].strip()
            for pfx in ("a/", "<ROOT>/"):
                if p_raw.startswith(pfx):
                    p_raw = p_raw[len(pfx) :]
            cur_file = {"rel_path": p_raw, "hunks": []}
            files.append(cur_file)
            cur_hunk = None
        elif raw_ln.startswith("+++ "):
            if cur_file is not None:
                p_raw = raw_ln[4:].strip()
                for pfx in ("b/", "<ROOT>/"):
                    if p_raw.startswith(pfx):
                        p_raw = p_raw[len(pfx) :]
                if p_raw and p_raw != "/dev/null":
                    cur_file["rel_path"] = p_raw
        elif raw_ln.startswith("@@ "):
            m = hunk_re.match(raw_ln)
            cur_hunk = {
                "header": raw_ln,
                "old_start": int(m.group(1)) if m else 1,
                "new_start": int(m.group(3)) if m else 1,
                "removed": [],
                "added": [],
            }
            if cur_file is not None:
                cur_file["hunks"].append(cur_hunk)
        elif cur_hunk is not None:
            if raw_ln.startswith("-") and not raw_ln.startswith("---"):
                cur_hunk["removed"].append(raw_ln[1:])
            elif raw_ln.startswith("+") and not raw_ln.startswith("+++"):
                cur_hunk["added"].append(raw_ln[1:])
    return [f for f in files if f["hunks"]]


def _split_dir_and_name(rel_path: str) -> tuple[str, str]:
    norm = rel_path.replace("\\", "/")
    if "/" not in norm:
        return "(raiz)", norm
    folder, fname = norm.rsplit("/", 1)
    return folder, fname

_QT_SYM_HL_RE = re.compile(
    r"\b(?:Q[A-Z][A-Za-z0-9_]*|Qt::[A-Za-z0-9_]+|Q_OBJECT|Q_GADGET|Q_PROPERTY|Q_INVOKABLE|Q_SIGNALS|Q_SLOTS|SIGNAL|SLOT|emit)\b"
)

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}

