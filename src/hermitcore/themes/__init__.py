"""Declarative JSON-backed UI theme catalog (pure stdlib, frontend-agnostic).

Adding a new theme only requires appending an entry to `themes.json`. Any omitted color
token automatically inherits from the base `"dark"` or `"light"` palette defaults.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

THEMES_JSON_PATH = Path(__file__).resolve().parent / "themes.json"

SYSTEM_THEME_ID = "system"

_BASE_COLOR_KEYS: tuple[str, ...] = (
    "bg_primary",
    "bg_surface",
    "bg_elevated",
    "bg_code",
    "border_subtle",
    "text_primary",
    "text_muted",
    "accent_primary",
    "accent_success",
    "accent_warning",
    "accent_danger",
    "issue_line_bg",
    "target_line_bg",
    "selected_bg",
    "badge_hours_bg",
    "badge_hours_fg",
)

_FALLBACK_DARK_COLORS: dict[str, Any] = {
    "bg_primary": "#0F172A",
    "bg_surface": "#1E293B",
    "bg_elevated": "#263349",
    "bg_code": "#0B1120",
    "border_subtle": "#334155",
    "text_primary": "#F8FAFC",
    "text_muted": "#94A3B8",
    "accent_primary": "#3B82F6",
    "accent_success": "#10B981",
    "accent_warning": "#F59E0B",
    "accent_danger": "#EF4444",
    "issue_line_bg": "#7F1D1D44",
    "target_line_bg": "#1D4ED844",
    "selected_bg": "#1D4ED833",
    "badge_hours_bg": "#1E3A8A",
    "badge_hours_fg": "#93C5FD",
    "severity_colors": {
        "Critical": ["#7F1D1D", "#FCA5A5"],
        "High": ["#78350F", "#FCD34D"],
        "Medium": ["#1E3A8A", "#93C5FD"],
        "Low": ["#134E4A", "#5EEAD4"],
        "Informational": ["#334155", "#CBD5E1"],
    },
    "banner_colors": {
        "info": ["#1E3A8A", "#60A5FA", "INFO_OUTLINE"],
        "success": ["#064E3B", "#10B981", "CHECK_CIRCLE_OUTLINE"],
        "warning": ["#78350F", "#F59E0B", "WARNING_AMBER"],
        "error": ["#7F1D1D", "#EF4444", "ERROR_OUTLINE"],
    },
}

_FALLBACK_LIGHT_COLORS: dict[str, Any] = {
    "bg_primary": "#F1F5F9",
    "bg_surface": "#FFFFFF",
    "bg_elevated": "#E2E8F0",
    "bg_code": "#F8FAFC",
    "border_subtle": "#CBD5E1",
    "text_primary": "#0F172A",
    "text_muted": "#475569",
    "accent_primary": "#2563EB",
    "accent_success": "#059669",
    "accent_warning": "#D97706",
    "accent_danger": "#DC2626",
    "issue_line_bg": "#FEE2E2",
    "target_line_bg": "#DBEAFE",
    "selected_bg": "#DBEAFE",
    "badge_hours_bg": "#DBEAFE",
    "badge_hours_fg": "#1D4ED8",
    "severity_colors": {
        "Critical": ["#FEE2E2", "#991B1B"],
        "High": ["#FEF3C7", "#92400E"],
        "Medium": ["#DBEAFE", "#1E40AF"],
        "Low": ["#CCFBF1", "#115E59"],
        "Informational": ["#E2E8F0", "#334155"],
    },
    "banner_colors": {
        "info": ["#EFF6FF", "#2563EB", "INFO_OUTLINE"],
        "success": ["#ECFDF5", "#059669", "CHECK_CIRCLE_OUTLINE"],
        "warning": ["#FFFBEB", "#D97706", "WARNING_AMBER"],
        "error": ["#FEF2F2", "#DC2626", "ERROR_OUTLINE"],
    },
}


@dataclass(frozen=True)
class ThemeCatalogEntry:
    """Validated theme definition loaded from `themes.json`."""

    id: str
    name: str
    description: str
    base_mode: str  # "dark" | "light"
    colors: dict[str, Any]
    preview_swatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "base_mode": self.base_mode,
            "colors": {
                k: (
                    {sk: list(sv) for sk, sv in v.items()}
                    if isinstance(v, dict)
                    else v
                )
                for k, v in self.colors.items()
            },
            "preview_swatches": list(self.preview_swatches),
        }


def _merge_colors(raw_colors: dict[str, Any], base_mode: str) -> dict[str, Any]:
    """Merge partial theme color overrides onto the base dark/light defaults."""
    base = _FALLBACK_LIGHT_COLORS if base_mode == "light" else _FALLBACK_DARK_COLORS
    merged: dict[str, Any] = {}
    for key in _BASE_COLOR_KEYS:
        val = raw_colors.get(key)
        merged[key] = str(val).strip() if isinstance(val, str) and val.strip() else str(base[key])

    raw_sev = raw_colors.get("severity_colors") if isinstance(raw_colors.get("severity_colors"), dict) else {}
    sev_out: dict[str, list[str]] = {}
    for sev_key, default_pair in base["severity_colors"].items():
        pair = raw_sev.get(sev_key)
        if isinstance(pair, (list, tuple)) and len(pair) == 2 and all(isinstance(x, str) and x.strip() for x in pair):
            sev_out[sev_key] = [pair[0].strip(), pair[1].strip()]
        else:
            sev_out[sev_key] = list(default_pair)
    merged["severity_colors"] = sev_out

    raw_ban = raw_colors.get("banner_colors") if isinstance(raw_colors.get("banner_colors"), dict) else {}
    ban_out: dict[str, list[str]] = {}
    for ban_key, default_triple in base["banner_colors"].items():
        triple = raw_ban.get(ban_key)
        if (
            isinstance(triple, (list, tuple))
            and len(triple) == 3
            and all(isinstance(x, str) and x.strip() for x in triple)
        ):
            ban_out[ban_key] = [triple[0].strip(), triple[1].strip(), triple[2].strip()]
        else:
            ban_out[ban_key] = list(default_triple)
    merged["banner_colors"] = ban_out
    return merged


def _build_entry(raw: dict[str, Any]) -> ThemeCatalogEntry | None:
    tid = str(raw.get("id") or "").strip().lower()
    if not tid or tid == SYSTEM_THEME_ID:
        return None
    base_mode = "light" if str(raw.get("base_mode") or "dark").strip().lower() == "light" else "dark"
    name = str(raw.get("name") or tid.replace("_", " ").title()).strip()
    description = str(raw.get("description") or "").strip()
    raw_colors = raw.get("colors") if isinstance(raw.get("colors"), dict) else {}
    colors = _merge_colors(raw_colors, base_mode)
    raw_swatches = raw.get("preview_swatches")
    if isinstance(raw_swatches, list) and all(isinstance(s, str) and s.strip() for s in raw_swatches) and raw_swatches:
        swatches = tuple(s.strip() for s in raw_swatches)
    else:
        swatches = (
            colors["bg_primary"],
            colors["bg_surface"],
            colors["accent_primary"],
            colors["accent_success"],
            colors["accent_danger"],
        )
    return ThemeCatalogEntry(
        id=tid,
        name=name,
        description=description,
        base_mode=base_mode,
        colors=colors,
        preview_swatches=swatches,
    )


def _fallback_entries() -> tuple[ThemeCatalogEntry, ...]:
    return (
        ThemeCatalogEntry(
            id="dark",
            name="Modo Escuro",
            description="Tema escuro padrão do HermitCore.",
            base_mode="dark",
            colors=_merge_colors({}, "dark"),
            preview_swatches=(
                _FALLBACK_DARK_COLORS["bg_primary"],
                _FALLBACK_DARK_COLORS["bg_surface"],
                _FALLBACK_DARK_COLORS["accent_primary"],
                _FALLBACK_DARK_COLORS["accent_success"],
                _FALLBACK_DARK_COLORS["accent_danger"],
            ),
        ),
        ThemeCatalogEntry(
            id="light",
            name="Modo Claro",
            description="Tema claro padrão do HermitCore.",
            base_mode="light",
            colors=_merge_colors({}, "light"),
            preview_swatches=(
                _FALLBACK_LIGHT_COLORS["bg_primary"],
                _FALLBACK_LIGHT_COLORS["bg_surface"],
                _FALLBACK_LIGHT_COLORS["accent_primary"],
                _FALLBACK_LIGHT_COLORS["accent_success"],
                _FALLBACK_LIGHT_COLORS["accent_danger"],
            ),
        ),
    )


def load_themes_from_file(path: Path) -> tuple[dict[str, str], tuple[ThemeCatalogEntry, ...]]:
    """Parse a themes JSON file safely, returning `(system_option, theme_entries)`."""
    default_sys = {
        "id": SYSTEM_THEME_ID,
        "name": "Seguir tema do Windows (Padrão)",
        "description": "Alterna automaticamente entre Modo Claro e Modo Escuro conforme o sistema operacional.",
    }
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default_sys, _fallback_entries()

    if not isinstance(payload, dict):
        return default_sys, _fallback_entries()

    raw_sys = payload.get("system_option")
    if isinstance(raw_sys, dict):
        sys_opt = {
            "id": SYSTEM_THEME_ID,
            "name": str(raw_sys.get("name") or default_sys["name"]).strip(),
            "description": str(raw_sys.get("description") or default_sys["description"]).strip(),
        }
    else:
        sys_opt = default_sys

    entries: list[ThemeCatalogEntry] = []
    seen: set[str] = set()
    raw_themes = payload.get("themes")
    if isinstance(raw_themes, list):
        for item in raw_themes:
            if not isinstance(item, dict):
                continue
            entry = _build_entry(item)
            if entry is not None and entry.id not in seen:
                entries.append(entry)
                seen.add(entry.id)

    # Guarantee base dark and light themes always exist for system resolution & fallback
    for fb in _fallback_entries():
        if fb.id not in seen:
            entries.insert(0, fb)
            seen.add(fb.id)

    return sys_opt, tuple(entries)


@lru_cache(maxsize=1)
def _cached_catalog() -> tuple[dict[str, str], tuple[ThemeCatalogEntry, ...]]:
    return load_themes_from_file(THEMES_JSON_PATH)


def get_system_theme_option() -> dict[str, str]:
    """Return metadata for the virtual `'system'` auto-detect theme option."""
    return dict(_cached_catalog()[0])


def list_theme_entries() -> tuple[ThemeCatalogEntry, ...]:
    """Return all validated concrete themes defined in `themes.json`."""
    return _cached_catalog()[1]


def get_valid_theme_ids() -> tuple[str, ...]:
    """Return all accepted `theme_mode` IDs (`'system'` + every JSON theme ID)."""
    return (SYSTEM_THEME_ID, *(entry.id for entry in list_theme_entries()))


def normalize_theme_mode(mode: str | None) -> str:
    """Return a valid canonical `theme_mode` ID, falling back safely to `'system'`."""
    cleaned = str(mode or SYSTEM_THEME_ID).strip().lower()
    if cleaned in get_valid_theme_ids():
        return cleaned
    return SYSTEM_THEME_ID


__all__ = [
    "SYSTEM_THEME_ID",
    "THEMES_JSON_PATH",
    "ThemeCatalogEntry",
    "get_system_theme_option",
    "get_valid_theme_ids",
    "list_theme_entries",
    "load_themes_from_file",
    "normalize_theme_mode",
]
