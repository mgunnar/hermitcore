"""Flet 1.x application shell with live Dark/Light mode switching and modular views."""

from __future__ import annotations

import flet as ft

from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon, palette, set_theme_mode
from frontend.flet_app.views.history_view import build_history_view
from frontend.flet_app.views.results_view import build_results_view
from frontend.flet_app.views.scan_view import build_scan_view
from frontend.flet_app.views.settings_view import build_settings_view
from hermitcore.service import (
    AuditBackendProtocol,
    AuditBackendService,
    normalize_locale,
    normalize_theme_mode,
    set_locale,
    t,
)


def create_flet_app(backend: AuditBackendProtocol | None = None):
    """Return a Flet `main(page)` entry point wired to the given `AuditBackendProtocol`."""
    svc = backend or AuditBackendService()

    def main(page: ft.Page) -> None:
        state = AuditAppState(backend=svc)
        set_locale(state.ui_language)
        p = set_theme_mode(state.theme_mode)
        svc.start_session(
            mode="gui",
            details={
                "theme_mode": state.theme_mode,
                "ui_language": state.ui_language,
                "tool_version": state.catalog.tool_version,
            },
        )
        page.on_error = lambda e: svc.log_error(
            "gui.page_error",
            message=str(getattr(e, "data", e) or "Flet page error"),
            error_type="FletPageError",
        )

        page.title = t("app.title", tool_name=state.catalog.tool_name)
        page.theme_mode = (
            ft.ThemeMode.SYSTEM
            if state.theme_mode == "system"
            else (ft.ThemeMode.LIGHT if p.mode == "light" else ft.ThemeMode.DARK)
        )
        page.bgcolor = p.bg_primary
        page.padding = 0
        page.window.width = 1340
        page.window.height = 860

        file_picker = ft.FilePicker()
        page.services.append(file_picker)

        content_host = ft.Container(expand=True, padding=24)
        divider = ft.VerticalDivider(width=1, color=p.border_subtle)
        active_index = {"idx": 0}

        theme_toggle_btn = ft.IconButton(
            icon=icon("LIGHT_MODE" if p.mode == "dark" else "DARK_MODE"),
            tooltip=t("theme.to_light") if p.mode == "dark" else t("theme.to_dark"),
            icon_color=p.accent_primary,
        )
        brand_icon = ft.Icon(icon("SECURITY"), color=p.accent_primary, size=28)
        brand_title = ft.Text("HermitCore", size=12, weight=ft.FontWeight.BOLD, color=p.text_primary)
        brand_ver = ft.Text(f"v{state.catalog.tool_version}", size=10, color=p.text_muted)

        def _apply_theme(new_mode: str) -> None:
            norm_mode = normalize_theme_mode(new_mode)
            pal = set_theme_mode(norm_mode)
            state.theme_mode = norm_mode
            svc.log_activity("gui.theme_change", details={"theme_mode": norm_mode, "base_mode": pal.mode})
            page.theme_mode = (
                ft.ThemeMode.SYSTEM
                if norm_mode == "system"
                else (ft.ThemeMode.LIGHT if pal.mode == "light" else ft.ThemeMode.DARK)
            )
            page.bgcolor = pal.bg_primary
            rail.bgcolor = pal.bg_surface
            rail.indicator_color = pal.accent_primary
            divider.color = pal.border_subtle
            brand_icon.color = pal.accent_primary
            brand_title.color = pal.text_primary
            brand_ver.color = pal.text_muted
            theme_toggle_btn.icon = icon("LIGHT_MODE" if pal.mode == "dark" else "DARK_MODE")
            theme_toggle_btn.icon_color = pal.accent_primary
            theme_toggle_btn.tooltip = (
                t("theme.to_light") if pal.mode == "dark" else t("theme.to_dark")
            )
            _render_route(active_index["idx"])

        def _apply_language(new_lang: str) -> None:
            norm_lang = normalize_locale(new_lang)
            set_locale(norm_lang)
            state.ui_language = norm_lang
            svc.log_activity("gui.language_change", details={"ui_language": norm_lang})
            page.title = t("app.title", tool_name=state.catalog.tool_name)
            cur_pal = palette()
            theme_toggle_btn.tooltip = t("theme.to_light") if cur_pal.mode == "dark" else t("theme.to_dark")
            nav_keys = ("nav.scan", "nav.results", "nav.history", "nav.settings")
            for dest, nk in zip(rail.destinations, nav_keys):
                dest.label = t(nk)
            _render_route(active_index["idx"])

        def _quick_toggle_theme(_e) -> None:
            next_mode = "light" if palette().mode == "dark" else "dark"
            state.theme_mode = next_mode
            state.save_app_settings()
            _apply_theme(next_mode)

        theme_toggle_btn.on_click = _quick_toggle_theme

        _ROUTE_NAMES = {0: "scan", 1: "results", 2: "history", 3: "settings"}

        def _render_route(index: int) -> None:
            active_index["idx"] = index
            rail.selected_index = index
            route_name = _ROUTE_NAMES.get(index, f"route_{index}")
            svc.log_activity("gui.navigate", details={"route": route_name})
            try:
                if index == 0:
                    content_host.content = build_scan_view(
                        page,
                        state,
                        file_picker=file_picker,
                        on_scan_completed=lambda: _render_route(1),
                    )
                elif index == 1:
                    content_host.content = build_results_view(
                        page,
                        state,
                        file_picker=file_picker,
                        on_reload=lambda: _render_route(1),
                    )
                elif index == 2:
                    content_host.content = build_history_view(
                        page,
                        state,
                        file_picker=file_picker,
                        on_open_audit=lambda adir: (state.load_audit(adir), _render_route(1)),
                    )
                else:
                    content_host.content = build_settings_view(
                        page,
                        state,
                        file_picker=file_picker,
                        on_theme_changed=_apply_theme,
                        on_language_changed=_apply_language,
                    )
                page.update()
            except Exception as exc:
                svc.log_error(
                    "gui.route_error",
                    message=str(exc),
                    error_type=type(exc).__name__,
                    details={"route": route_name},
                )
                raise

        rail = ft.NavigationRail(
            selected_index=0,
            label_type=ft.NavigationRailLabelType.ALL,
            min_width=96,
            min_extended_width=200,
            bgcolor=p.bg_surface,
            indicator_color=p.accent_primary,
            leading=ft.Container(
                padding=ft.Padding.symmetric(vertical=14, horizontal=8),
                content=ft.Column(
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=4,
                    controls=[
                        brand_icon,
                        brand_title,
                        brand_ver,
                    ],
                ),
            ),
            trailing=ft.Container(
                padding=ft.Padding.only(bottom=14),
                content=theme_toggle_btn,
            ),
            pin_trailing_to_bottom=True,
            destinations=[
                ft.NavigationRailDestination(
                    icon=icon("PLAY_CIRCLE_OUTLINE"),
                    selected_icon=icon("PLAY_CIRCLE"),
                    label=t("nav.scan"),
                ),
                ft.NavigationRailDestination(
                    icon=icon("ANALYTICS_OUTLINED"),
                    selected_icon=icon("ANALYTICS"),
                    label=t("nav.results"),
                ),
                ft.NavigationRailDestination(
                    icon=icon("TRENDING_UP"),
                    selected_icon=icon("TRENDING_UP"),
                    label=t("nav.history"),
                ),
                ft.NavigationRailDestination(
                    icon=icon("SETTINGS_OUTLINED"),
                    selected_icon=icon("SETTINGS"),
                    label=t("nav.settings"),
                ),
            ],
            on_change=lambda e: _render_route(int(e.control.selected_index or 0)),
        )

        page.add(
            ft.Row(
                expand=True,
                spacing=0,
                controls=[
                    rail,
                    divider,
                    content_host,
                ],
            )
        )
        _render_route(0)

    return main
