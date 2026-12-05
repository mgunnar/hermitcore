"""Dynamic Dark/Light theme palette, Flet version-safe icon helpers, and local file hyperlink opener."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import flet as ft

COLORS = getattr(ft, "Colors", getattr(ft, "colors", None))
ICONS = getattr(ft, "Icons", getattr(ft, "icons", None))


@dataclass(frozen=True)
class ThemePalette:
    mode: str
    bg_primary: str
    bg_surface: str
    bg_elevated: str
    bg_code: str
    border_subtle: str
    text_primary: str
    text_muted: str
    accent_primary: str
    accent_success: str
    accent_warning: str
    accent_danger: str
    issue_line_bg: str
    target_line_bg: str
    selected_bg: str
    badge_hours_bg: str
    badge_hours_fg: str
    severity_colors: dict[str, tuple[str, str]]
    banner_colors: dict[str, tuple[str, str, str]]


DARK_PALETTE = ThemePalette(
    mode="dark",
    bg_primary="#0F172A",
    bg_surface="#1E293B",
    bg_elevated="#263349",
    bg_code="#0B1120",
    border_subtle="#334155",
    text_primary="#F8FAFC",
    text_muted="#94A3B8",
    accent_primary="#3B82F6",
    accent_success="#10B981",
    accent_warning="#F59E0B",
    accent_danger="#EF4444",
    issue_line_bg="#7F1D1D44",
    target_line_bg="#1D4ED844",
    selected_bg="#1D4ED833",
    badge_hours_bg="#1E3A8A",
    badge_hours_fg="#93C5FD",
    severity_colors={
        "Critical": ("#7F1D1D", "#FCA5A5"),
        "High": ("#78350F", "#FCD34D"),
        "Medium": ("#1E3A8A", "#93C5FD"),
        "Low": ("#134E4A", "#5EEAD4"),
        "Informational": ("#334155", "#CBD5E1"),
    },
    banner_colors={
        "info": ("#1E3A8A", "#60A5FA", "INFO_OUTLINE"),
        "success": ("#064E3B", "#10B981", "CHECK_CIRCLE_OUTLINE"),
        "warning": ("#78350F", "#F59E0B", "WARNING_AMBER"),
        "error": ("#7F1D1D", "#EF4444", "ERROR_OUTLINE"),
    },
)

LIGHT_PALETTE = ThemePalette(
    mode="light",
    bg_primary="#F1F5F9",
    bg_surface="#FFFFFF",
    bg_elevated="#E2E8F0",
    bg_code="#F8FAFC",
    border_subtle="#CBD5E1",
    text_primary="#0F172A",
    text_muted="#475569",
    accent_primary="#2563EB",
    accent_success="#059669",
    accent_warning="#D97706",
    accent_danger="#DC2626",
    issue_line_bg="#FEE2E2",
    target_line_bg="#DBEAFE",
    selected_bg="#DBEAFE",
    badge_hours_bg="#DBEAFE",
    badge_hours_fg="#1D4ED8",
    severity_colors={
        "Critical": ("#FEE2E2", "#991B1B"),
        "High": ("#FEF3C7", "#92400E"),
        "Medium": ("#DBEAFE", "#1E40AF"),
        "Low": ("#CCFBF1", "#115E59"),
        "Informational": ("#E2E8F0", "#334155"),
    },
    banner_colors={
        "info": ("#EFF6FF", "#2563EB", "INFO_OUTLINE"),
        "success": ("#ECFDF5", "#059669", "CHECK_CIRCLE_OUTLINE"),
        "warning": ("#FFFBEB", "#D97706", "WARNING_AMBER"),
        "error": ("#FEF2F2", "#DC2626", "ERROR_OUTLINE"),
    },
)

_ACTIVE_PALETTE: ThemePalette = DARK_PALETTE

# Backward-compatible module-level constants (kept synced by `set_theme_mode`)
BG_PRIMARY = DARK_PALETTE.bg_primary
BG_SURFACE = DARK_PALETTE.bg_surface
BG_ELEVATED = DARK_PALETTE.bg_elevated
BORDER_SUBTLE = DARK_PALETTE.border_subtle
TEXT_PRIMARY = DARK_PALETTE.text_primary
TEXT_MUTED = DARK_PALETTE.text_muted
ACCENT_PRIMARY = DARK_PALETTE.accent_primary
ACCENT_SUCCESS = DARK_PALETTE.accent_success
ACCENT_WARNING = DARK_PALETTE.accent_warning
ACCENT_DANGER = DARK_PALETTE.accent_danger


def detect_os_theme_mode() -> str:
    """Passively detect Windows App theme ('light' or 'dark') via HKCU registry; falls back to 'dark'."""
    try:
        import winreg  # Windows stdlib only

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return "light" if int(val) == 1 else "dark"
    except Exception:
        return "dark"


def resolve_effective_theme(mode: str) -> str:
    """Resolve 'system' to the active OS theme ('light' or 'dark')."""
    m = str(mode or "system").strip().lower()
    if m in ("light", "dark"):
        return m
    return detect_os_theme_mode()


def set_theme_mode(mode: str) -> ThemePalette:
    """Switch active palette ('system' follows Windows OS theme, or explicit 'dark'/'light')."""
    global _ACTIVE_PALETTE, BG_PRIMARY, BG_SURFACE, BG_ELEVATED, BORDER_SUBTLE
    global TEXT_PRIMARY, TEXT_MUTED, ACCENT_PRIMARY, ACCENT_SUCCESS, ACCENT_WARNING, ACCENT_DANGER
    eff = resolve_effective_theme(mode)
    _ACTIVE_PALETTE = LIGHT_PALETTE if eff == "light" else DARK_PALETTE
    BG_PRIMARY = _ACTIVE_PALETTE.bg_primary
    BG_SURFACE = _ACTIVE_PALETTE.bg_surface
    BG_ELEVATED = _ACTIVE_PALETTE.bg_elevated
    BORDER_SUBTLE = _ACTIVE_PALETTE.border_subtle
    TEXT_PRIMARY = _ACTIVE_PALETTE.text_primary
    TEXT_MUTED = _ACTIVE_PALETTE.text_muted
    ACCENT_PRIMARY = _ACTIVE_PALETTE.accent_primary
    ACCENT_SUCCESS = _ACTIVE_PALETTE.accent_success
    ACCENT_WARNING = _ACTIVE_PALETTE.accent_warning
    ACCENT_DANGER = _ACTIVE_PALETTE.accent_danger
    return _ACTIVE_PALETTE


def palette() -> ThemePalette:
    """Return the active Dark or Light ThemePalette."""
    return _ACTIVE_PALETTE


def icon(name: str):
    """Resolve a Flet icon constant safely across Flet releases."""
    if ICONS is None:
        return name.lower()
    return getattr(ICONS, name, getattr(ICONS, name.upper(), name.lower()))


def severity_colors(severity: str) -> tuple[str, str]:
    """Return `(background_hex, text_hex)` for a finding severity in the active theme."""
    return _ACTIVE_PALETTE.severity_colors.get(
        severity,
        _ACTIVE_PALETTE.severity_colors["Informational"],
    )


def path_to_file_uri(path_str: str) -> str:
    """Convert local path to a `file:///` URI suitable for Flet hyperlink buttons."""
    if not path_str:
        return ""
    norm = str(Path(path_str).resolve(strict=False)).replace("\\", "/")
    encoded = norm.replace("%", "%25").replace(" ", "%20").replace("#", "%23")
    return f"file://{encoded}" if encoded.startswith("/") else f"file:///{encoded}"


def open_local_file(path_str: str) -> tuple[bool, str]:
    """Open a generated report (.html, .pdf, .md) in the OS default viewer (desktop convenience)."""
    if not path_str:
        return False, "Caminho de arquivo vazio."
    p = Path(path_str)
    if not p.exists():
        return False, f"Arquivo não encontrado: {p}"
    try:
        if hasattr(os, "startfile"):
            os.startfile(str(p))  # type: ignore[attr-defined]
            return True, f"Abrindo {p.name}..."
        return False, f"Abra manualmente: {path_to_file_uri(str(p))}"
    except OSError as exc:
        return False, f"Não foi possível abrir {p.name}: {exc}"
