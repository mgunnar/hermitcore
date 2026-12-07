"""Dynamic JSON-backed theme palettes, Flet version-safe icon helpers, and local file hyperlink opener."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import flet as ft

from hermitcore.service import (
    ThemeDefinitionDTO,
    get_system_theme_option,
    get_valid_theme_ids,
    list_theme_definitions,
    normalize_theme_mode,
)

COLORS = getattr(ft, "Colors", getattr(ft, "colors", None))
ICONS = getattr(ft, "Icons", getattr(ft, "icons", None))


@dataclass(frozen=True)
class ThemePalette:
    mode: str  # "dark" | "light" (controls Flet ThemeMode brightness)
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
    theme_id: str = "dark"
    name: str = ""


def _palette_from_dto(dto: ThemeDefinitionDTO) -> ThemePalette:
    c = dto.colors
    sev_raw = c.get("severity_colors") or {}
    ban_raw = c.get("banner_colors") or {}
    return ThemePalette(
        mode="light" if dto.base_mode == "light" else "dark",
        bg_primary=str(c["bg_primary"]),
        bg_surface=str(c["bg_surface"]),
        bg_elevated=str(c["bg_elevated"]),
        bg_code=str(c["bg_code"]),
        border_subtle=str(c["border_subtle"]),
        text_primary=str(c["text_primary"]),
        text_muted=str(c["text_muted"]),
        accent_primary=str(c["accent_primary"]),
        accent_success=str(c["accent_success"]),
        accent_warning=str(c["accent_warning"]),
        accent_danger=str(c["accent_danger"]),
        issue_line_bg=str(c["issue_line_bg"]),
        target_line_bg=str(c["target_line_bg"]),
        selected_bg=str(c["selected_bg"]),
        badge_hours_bg=str(c["badge_hours_bg"]),
        badge_hours_fg=str(c["badge_hours_fg"]),
        severity_colors={str(k): (str(v[0]), str(v[1])) for k, v in sev_raw.items()},
        banner_colors={str(k): (str(v[0]), str(v[1]), str(v[2])) for k, v in ban_raw.items()},
        theme_id=dto.id,
        name=dto.name,
    )


def _load_palettes() -> dict[str, ThemePalette]:
    return {dto.id: _palette_from_dto(dto) for dto in list_theme_definitions()}


PALETTES: dict[str, ThemePalette] = _load_palettes()
DARK_PALETTE: ThemePalette = PALETTES["dark"]
LIGHT_PALETTE: ThemePalette = PALETTES["light"]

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
    """Resolve `'system'` to OS `'light'`/`'dark'`, or return a valid concrete theme ID from the JSON catalog."""
    canonical = normalize_theme_mode(mode)
    if canonical == "system":
        return detect_os_theme_mode()
    if canonical in PALETTES:
        return canonical
    return detect_os_theme_mode()


def get_theme_palette(mode: str) -> ThemePalette:
    """Return the `ThemePalette` for the given mode/theme ID without mutating active state."""
    eff = resolve_effective_theme(mode)
    return PALETTES.get(eff, DARK_PALETTE)


def list_theme_options() -> list[dict[str, Any]]:
    """Return selectable theme options (`'system'` + all JSON-defined themes) with preview swatches."""
    sys_opt = get_system_theme_option()
    options: list[dict[str, Any]] = [
        {
            "id": "system",
            "name": sys_opt["name"],
            "description": sys_opt["description"],
            "base_mode": "system",
            "preview_swatches": [
                DARK_PALETTE.bg_primary,
                DARK_PALETTE.accent_primary,
                LIGHT_PALETTE.bg_primary,
                LIGHT_PALETTE.accent_primary,
            ],
        }
    ]
    for dto in list_theme_definitions():
        options.append(
            {
                "id": dto.id,
                "name": dto.name,
                "description": dto.description,
                "base_mode": dto.base_mode,
                "preview_swatches": list(dto.preview_swatches),
            }
        )
    return options


def get_theme_label(mode: str) -> str:
    """Return the human-readable display name for a theme ID."""
    canonical = normalize_theme_mode(mode)
    for opt in list_theme_options():
        if opt["id"] == canonical:
            return str(opt["name"])
    return canonical


def get_available_theme_ids() -> tuple[str, ...]:
    """Return all accepted theme IDs (`'system'` + every concrete theme from JSON)."""
    return get_valid_theme_ids()


def set_theme_mode(mode: str) -> ThemePalette:
    """Switch active palette (`'system'` follows Windows OS theme, or any theme ID from `themes.json`)."""
    global _ACTIVE_PALETTE, BG_PRIMARY, BG_SURFACE, BG_ELEVATED, BORDER_SUBTLE
    global TEXT_PRIMARY, TEXT_MUTED, ACCENT_PRIMARY, ACCENT_SUCCESS, ACCENT_WARNING, ACCENT_DANGER
    _ACTIVE_PALETTE = get_theme_palette(mode)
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
    """Return the active `ThemePalette`."""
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
