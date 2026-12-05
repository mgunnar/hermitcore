"""Reusable, theme-aware Flet 1.x UI components decoupled from backend business logic."""

from __future__ import annotations

from typing import Any

import flet as ft

from frontend.flet_app.theme import icon, palette, severity_colors


def kpi_card(label: str, value: str, accent: str | None = None, icon_name: str | None = None) -> ft.Container:
    """Compact metric card adapting dynamically to Dark or Light mode."""
    p = palette()
    eff_accent = accent or p.accent_primary
    header_items: list[ft.Control] = []
    if icon_name:
        header_items.append(ft.Icon(icon(icon_name), color=eff_accent, size=18))
    header_items.append(ft.Text(label, size=12, color=p.text_muted, weight=ft.FontWeight.W_500))

    return ft.Container(
        bgcolor=p.bg_surface,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=10,
        padding=ft.Padding.symmetric(horizontal=16, vertical=14),
        expand=True,
        content=ft.Column(
            spacing=6,
            controls=[
                ft.Row(spacing=6, controls=header_items),
                ft.Text(value, size=24, weight=ft.FontWeight.BOLD, color=eff_accent),
            ],
        ),
    )


def severity_badge(severity: str) -> ft.Container:
    """Pill badge styled by severity level and active theme."""
    bg, fg = severity_colors(severity)
    return ft.Container(
        bgcolor=bg,
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=10, vertical=3),
        content=ft.Text(severity, size=11, weight=ft.FontWeight.W_600, color=fg),
    )


def surface_card(
    title: str,
    content: ft.Control,
    subtitle: str = "",
    trailing: ft.Control | None = None,
) -> ft.Container:
    """Standard bordered section container with title header."""
    p = palette()
    title_col = ft.Column(
        spacing=2,
        expand=True,
        controls=[
            ft.Text(title, size=15, weight=ft.FontWeight.W_600, color=p.text_primary),
            *([ft.Text(subtitle, size=12, color=p.text_muted)] if subtitle else []),
        ],
    )
    header_controls: list[ft.Control] = [title_col]
    if trailing is not None:
        header_controls.append(trailing)

    return ft.Container(
        bgcolor=p.bg_surface,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=12,
        padding=16,
        content=ft.Column(
            spacing=12,
            controls=[
                ft.Row(alignment=ft.MainAxisAlignment.SPACE_BETWEEN, controls=header_controls),
                ft.Divider(height=1, color=p.border_subtle),
                content,
            ],
        ),
    )


def info_banner(message: str, kind: str = "info") -> ft.Container:
    """Status callout banner (`info` | `success` | `warning` | `error`)."""
    p = palette()
    bg, accent, ic = p.banner_colors.get(kind, p.banner_colors["info"])
    return ft.Container(
        bgcolor=bg,
        border=ft.Border.all(1, accent),
        border_radius=8,
        padding=ft.Padding.symmetric(horizontal=14, vertical=10),
        content=ft.Row(
            spacing=10,
            controls=[
                ft.Icon(icon(ic), color=accent, size=20),
                ft.Text(message, size=13, color=p.text_primary, expand=True),
            ],
        ),
    )


def styled_data_table(headers: list[str], rows: list[list[Any]], max_rows: int = 50) -> ft.Control:
    """Horizontally scrollable theme-aware DataTable for agnostic component tables."""
    p = palette()
    if not headers:
        return ft.Text("Sem dados tabulares.", size=12, color=p.text_muted)

    columns = [
        ft.DataColumn(label=ft.Text(str(h), size=12, weight=ft.FontWeight.W_600, color=p.text_primary))
        for h in headers
    ]
    data_rows: list[ft.DataRow] = []
    for row in rows[:max_rows]:
        cells = []
        for idx in range(len(headers)):
            val = str(row[idx]) if idx < len(row) else ""
            cells.append(ft.DataCell(ft.Text(val, size=12, color=p.text_primary)))
        data_rows.append(ft.DataRow(cells=cells))

    table = ft.DataTable(
        columns=columns,
        rows=data_rows,
        heading_row_color=p.bg_elevated,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=8,
        column_spacing=18,
        data_row_min_height=36,
    )
    return ft.Row(scroll=ft.ScrollMode.AUTO, controls=[table])
