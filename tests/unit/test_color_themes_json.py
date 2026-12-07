"""Tests for JSON-backed color themes, easy theme extensibility, persistence, and Settings theme selector."""

from __future__ import annotations

import json
import re
from pathlib import Path

import flet as ft
import pytest

from frontend.flet_app.app import create_flet_app
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import (
    DARK_PALETTE,
    LIGHT_PALETTE,
    get_theme_label,
    list_theme_options,
    palette,
    resolve_effective_theme,
    set_theme_mode,
)
from frontend.flet_app.views.settings_view import build_settings_view
from hermitcore.service import (
    AuditBackendService,
    get_valid_theme_ids,
    list_theme_definitions,
    normalize_theme_mode,
)
from hermitcore.themes import THEMES_JSON_PATH, load_themes_from_file

_HEX_RE = re.compile(r"^#[0-9A-Fa-f]{6}([0-9A-Fa-f]{2})?$")


def _walk_controls(ctrl: object) -> list[object]:
    out: list[object] = [ctrl]
    for attr in ("content", "title", "subtitle", "leading", "trailing"):
        child = getattr(ctrl, attr, None)
        if child is not None and not isinstance(child, (str, int, float, bool)):
            out.extend(_walk_controls(child))
    for attr in ("controls", "tabs", "actions"):
        items = getattr(ctrl, attr, None)
        if isinstance(items, list):
            for item in items:
                out.extend(_walk_controls(item))
    return out


def test_themes_json_catalog_contains_required_palettes_and_valid_tokens() -> None:
    assert THEMES_JSON_PATH.is_file()
    defs = list_theme_definitions()
    by_id = {d.id: d for d in defs}

    expected = {"dark", "light", "dracula", "solarized_dark", "catppuccin_latte"}
    assert expected <= set(by_id.keys())
    assert set(get_valid_theme_ids()) >= (expected | {"system"})

    # Preserve exact original Dark & Light baseline hexes
    assert DARK_PALETTE.bg_primary == "#0F172A"
    assert DARK_PALETTE.accent_primary == "#3B82F6"
    assert LIGHT_PALETTE.bg_primary == "#F1F5F9"
    assert LIGHT_PALETTE.accent_primary == "#2563EB"

    # Brightness mapping for Flet ThemeMode
    assert by_id["dracula"].base_mode == "dark"
    assert by_id["solarized_dark"].base_mode == "dark"
    assert by_id["catppuccin_latte"].base_mode == "light"

    # Every theme has valid hex colors, severity levels, banner kinds, and swatches
    for dto in defs:
        assert dto.name
        assert dto.description
        assert len(dto.preview_swatches) >= 4
        for sw in dto.preview_swatches:
            assert _HEX_RE.match(sw), f"Invalid swatch {sw} in {dto.id}"
        colors = dto.colors
        for key in ("bg_primary", "bg_surface", "bg_elevated", "bg_code", "text_primary", "accent_primary"):
            assert _HEX_RE.match(str(colors[key])), f"Invalid {key}={colors[key]} in {dto.id}"
        sev = colors["severity_colors"]
        assert {"Critical", "High", "Medium", "Low", "Informational"} <= set(sev.keys())
        for pair in sev.values():
            assert len(pair) == 2 and all(_HEX_RE.match(x) for x in pair)
        ban = colors["banner_colors"]
        assert {"info", "success", "warning", "error"} <= set(ban.keys())
        for triple in ban.values():
            assert len(triple) == 3 and _HEX_RE.match(triple[0]) and _HEX_RE.match(triple[1])


def test_partial_json_theme_inherits_base_defaults_and_handles_corrupt_json(tmp_path: Path) -> None:
    custom_json = tmp_path / "themes.json"
    custom_json.write_text(
        json.dumps(
            {
                "themes": [
                    {
                        "id": "nord_mini",
                        "name": "Nord Mini",
                        "base_mode": "dark",
                        "colors": {
                            "bg_primary": "#2E3440",
                            "accent_primary": "#88C0D0",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    _sys_opt, entries = load_themes_from_file(custom_json)
    by_id = {e.id: e for e in entries}
    assert {"dark", "light", "nord_mini"} <= set(by_id.keys())
    nord = by_id["nord_mini"]
    assert nord.colors["bg_primary"] == "#2E3440"
    assert nord.colors["accent_primary"] == "#88C0D0"
    # Omitted tokens seamlessly inherit from dark defaults
    assert nord.colors["text_primary"] == "#F8FAFC"
    assert "Critical" in nord.colors["severity_colors"]

    # Corrupt JSON falls back safely to built-in dark & light
    bad_json = tmp_path / "corrupt.json"
    bad_json.write_text("{not-valid-json", encoding="utf-8")
    _sys_opt2, fallback_entries = load_themes_from_file(bad_json)
    assert {e.id for e in fallback_entries} == {"dark", "light"}


@pytest.mark.parametrize(
    ("theme_id", "expected_mode", "expected_bg"),
    [
        ("dracula", "dark", "#282A36"),
        ("solarized_dark", "dark", "#002B36"),
        ("catppuccin_latte", "light", "#E8EBF4"),
        ("dark", "dark", "#0F172A"),
        ("light", "light", "#F1F5F9"),
    ],
)
def test_theme_persistence_roundtrip_and_dynamic_palette_switch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    theme_id: str,
    expected_mode: str,
    expected_bg: str,
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / f"home_{theme_id}"))
    backend = AuditBackendService()
    cat = backend.get_catalog_info()
    assert any(t["id"] == theme_id for t in cat.themes)

    state = AuditAppState(backend=backend)
    state.theme_mode = theme_id
    saved = state.save_app_settings()
    assert saved.theme_mode == theme_id

    reloaded = AuditAppState(backend=backend)
    assert reloaded.theme_mode == theme_id

    assert resolve_effective_theme(theme_id) == theme_id
    pal = set_theme_mode(theme_id)
    assert pal.theme_id == theme_id
    assert pal.mode == expected_mode
    assert pal.bg_primary == expected_bg
    assert palette().bg_primary == expected_bg

    # Export / Import JSON roundtrip preserves custom color themes
    exported = tmp_path / f"export_{theme_id}.json"
    state.export_settings_json(str(exported))
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / f"import_home_{theme_id}"))
    state2 = AuditAppState(backend=AuditBackendService())
    imported = state2.import_settings_json(str(exported))
    assert imported.theme_mode == theme_id
    assert state2.theme_mode == theme_id


def test_invalid_theme_mode_falls_back_safely_to_system(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hc_home = tmp_path / "invalid_theme_home"
    hc_home.mkdir(parents=True)
    (hc_home / "preferences.json").write_text(
        json.dumps({"theme_mode": "unknown_theme_xyz"}),
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMITCORE_HOME", str(hc_home))

    assert normalize_theme_mode("unknown_theme_xyz") == "system"
    assert normalize_theme_mode("") == "system"
    assert normalize_theme_mode(None) == "system"

    backend = AuditBackendService()
    state = AuditAppState(backend=backend)
    assert state.theme_mode == "system"
    assert resolve_effective_theme("unknown_theme_xyz") in ("dark", "light")


def test_settings_theme_picker_button_opens_dialog_and_applies_theme(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "ui_theme_home"))
    backend = AuditBackendService()
    state = AuditAppState(backend=backend)

    class _DummyWindow:
        width = 1340
        height = 860

    class _DummyPage:
        def __init__(self) -> None:
            self.title = ""
            self.padding = 0
            self.bgcolor = None
            self.theme_mode = None
            self.window = _DummyWindow()
            self.services: list[object] = []
            self.controls: list[object] = []
            self.dialogs: list[object] = []
            self.pop_count = 0

        def add(self, *c: object) -> None:
            self.controls.extend(c)

        def update(self) -> None:
            pass

        def show_dialog(self, d: object) -> None:
            self.dialogs.append(d)

        def pop_dialog(self) -> None:
            self.pop_count += 1

        def run_thread(self, fn: object, *a: object, **kw: object) -> None:
            pass

    page = _DummyPage()
    applied: list[str] = []
    fp = ft.FilePicker()
    sv = build_settings_view(page, state, file_picker=fp, on_theme_changed=applied.append)

    nodes = _walk_controls(sv)
    theme_btn = next(
        n
        for n in nodes
        if isinstance(n, ft.FilledButton) and "Selecionar Tema" in str(n.content)
    )
    assert get_theme_label("system") in str(theme_btn.content)

    # Clicking the button opens the visual theme selector dialog with all JSON themes
    theme_btn.on_click(None)
    assert len(page.dialogs) == 1
    dlg = page.dialogs[0]
    assert isinstance(dlg, ft.AlertDialog)

    dlg_nodes = _walk_controls(dlg)
    dlg_texts = [str(n.value) for n in dlg_nodes if isinstance(n, ft.Text)]
    for opt in list_theme_options():
        assert opt["name"] in dlg_texts

    # Find the clickable card for Dracula and click it
    dracula_card = next(
        n
        for n in dlg_nodes
        if isinstance(n, ft.Container)
        and callable(getattr(n, "on_click", None))
        and any(isinstance(t, ft.Text) and t.value == "Dracula" for t in _walk_controls(n))
    )
    dracula_card.on_click(None)

    assert page.pop_count == 1
    assert state.theme_mode == "dracula"
    assert applied == ["dracula"]

    # Confirm live app shell respects light/dark ThemeMode for new themes
    page2 = _DummyPage()
    state.theme_mode = "catppuccin_latte"
    state.save_app_settings()
    create_flet_app(backend)(page2)
    assert page2.theme_mode == ft.ThemeMode.LIGHT
    assert page2.bgcolor == "#E8EBF4"

    page3 = _DummyPage()
    state.theme_mode = "solarized_dark"
    state.save_app_settings()
    create_flet_app(backend)(page3)
    assert page3.theme_mode == ft.ThemeMode.DARK
    assert page3.bgcolor == "#002B36"
