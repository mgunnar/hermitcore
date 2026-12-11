"""App Settings menu: Unified JSON Config (Export/Import), Auto-Saved Paths, Safe Rule Editor, and Environment."""

from __future__ import annotations

from typing import Callable
import flet as ft
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon, palette
from frontend.flet_app.views.settings_kb_tab import build_kb_sources_tab
from frontend.flet_app.views.settings_plugins_tab import build_env_tab, build_plugins_tab
from frontend.flet_app.views.settings_prefs_tab import build_general_prefs_tab
from frontend.flet_app.views.settings_rules_tab import build_rules_editor_tab

_VALID_SEVS = ("Critical", "High", "Medium", "Low", "Informational")

__all__ = ["build_settings_view", "_VALID_SEVS"]


def build_settings_view(
    page: ft.Page,
    state: AuditAppState,
    *,
    file_picker: ft.FilePicker,
    on_theme_changed: Callable[[str], None],
) -> ft.Control:
    """Build the 'Configurações e Ambiente' screen with Unified JSON Export/Import and Safe Rule Editor."""
    p = palette()
    save_feedback = ft.Column(spacing=6)

    tab_rules, _reload_rules_list = build_rules_editor_tab(
        page=page,
        state=state,
        p=p,
    )
    tab_prefs, qt_labels = build_general_prefs_tab(
        page=page,
        state=state,
        file_picker=file_picker,
        on_theme_changed=on_theme_changed,
        p=p,
        save_feedback=save_feedback,
        _reload_rules_list=_reload_rules_list,
    )
    tab_plugins = build_plugins_tab(
        page=page,
        state=state,
        p=p,
        qt_labels=qt_labels,
    )
    tab_env = build_env_tab(state=state)
    tab_kb_sources = build_kb_sources_tab(
        page=page,
        state=state,
        file_picker=file_picker,
        p=p,
    )

    tab_bodies: list[ft.Control] = [tab_prefs, tab_plugins, tab_rules, tab_kb_sources, tab_env]
    tab_host = ft.Container(expand=True, padding=ft.Padding.only(top=12), content=tab_bodies[0])

    def _on_settings_tab_change(e) -> None:
        raw_idx = getattr(e.control, "selected_index", None)
        if raw_idx is None:
            raw_idx = getattr(e, "data", 0)
        try:
            idx = int(raw_idx)
        except (TypeError, ValueError):
            idx = 0
        if 0 <= idx < len(tab_bodies):
            tab_host.content = tab_bodies[idx]
            page.update()

    tabs = ft.Tabs(
        length=len(tab_bodies),
        selected_index=0,
        animation_duration=0,
        on_change=_on_settings_tab_change,
        expand=True,
        content=ft.Column(
            expand=True,
            spacing=0,
            controls=[
                ft.TabBar(
                    tabs=[
                        ft.Tab(label="Geral, Caminhos & JSON", icon=icon("SETTINGS")),
                        ft.Tab(label="Plugins & Linguagens", icon=icon("EXTENSION")),
                        ft.Tab(label="Editor de Regras", icon=icon("TUNE")),
                        ft.Tab(label="Fontes de Conhecimento", icon=icon("MENU_BOOK")),
                        ft.Tab(label="Ambiente & Catálogo", icon=icon("INFO_OUTLINE")),
                    ]
                ),
                tab_host,
            ],
        ),
    )

    return ft.Column(
        expand=True,
        spacing=12,
        controls=[
            ft.Text("Configurações, Regras e Ambiente", size=22, weight=ft.FontWeight.BOLD, color=p.text_primary),
            tabs,
        ],
    )
