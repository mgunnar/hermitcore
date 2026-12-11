"""Aba exploradora de código (árvore de diretórios, navegação e jump-to-code)."""

from __future__ import annotations

import re
from typing import Any
import flet as ft
from frontend.flet_app.components import info_banner
from frontend.flet_app.theme import icon
from hermitcore.service import AffectedFileSummaryDTO
from frontend.flet_app.views.results_code_viewer import render_source_viewer
from frontend.flet_app.views.results_helpers import _split_dir_and_name


def _make_file_tile_impl(af, short_label, selected_p, *, _render_source_viewer: Any, p: Any) -> Any:
    c_cnt = af.by_severity.get("Critical", 0)
    h_cnt = af.by_severity.get("High", 0)
    m_cnt = af.by_severity.get("Medium", 0)
    is_sel = af.path == selected_p
    sev_bits = []
    if c_cnt:
        sev_bits.append(f"C:{c_cnt}")
    if h_cnt:
        sev_bits.append(f"H:{h_cnt}")
    if m_cnt:
        sev_bits.append(f"M:{m_cnt}")
    sev_txt = " ".join(sev_bits) if sev_bits else f"{af.issue_count}x"
    accent = p.accent_danger if c_cnt else (p.accent_warning if h_cnt else p.accent_primary)
    prio_badge = (
        ft.Container(
            bgcolor="#7F1D1D66",
            border=ft.Border.all(1, p.accent_danger),
            border_radius=4,
            padding=ft.Padding.symmetric(horizontal=5, vertical=1),
            content=ft.Text("CRÍTICO", size=9, weight=ft.FontWeight.BOLD, color="#FCA5A5"),
        )
        if c_cnt
        else (
            ft.Container(
                bgcolor="#78350F55",
                border=ft.Border.all(1, p.accent_warning),
                border_radius=4,
                padding=ft.Padding.symmetric(horizontal=5, vertical=1),
                content=ft.Text("ALTA", size=9, weight=ft.FontWeight.BOLD, color="#FCD34D"),
            )
            if h_cnt
            else None
        )
    )
    return ft.Container(
        bgcolor=p.selected_bg if is_sel else p.bg_surface,
        border=ft.Border.all(1.5 if (is_sel or c_cnt) else 1, p.accent_primary if is_sel else (p.accent_danger if c_cnt else (p.accent_warning if h_cnt else p.border_subtle))),
        border_radius=6,
        padding=ft.Padding.symmetric(horizontal=10, vertical=7),
        ink=True,
        on_click=lambda _ev, _fp=af.path: _render_source_viewer(_fp, None),
        content=ft.Row(
            spacing=6,
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            controls=[
                ft.Icon(icon("WARNING_AMBER" if (c_cnt or h_cnt) else "DESCRIPTION_OUTLINED"), size=14, color=accent),
                ft.Column(
                    spacing=1,
                    expand=True,
                    controls=[
                        ft.Text(
                            short_label,
                            size=12,
                            weight=ft.FontWeight.W_600 if (is_sel or c_cnt or h_cnt) else ft.FontWeight.W_500,
                            color=p.text_primary,
                            overflow=ft.TextOverflow.ELLIPSIS,
                        ),
                        ft.Text(
                            f"{af.issue_count} issue(s) • {af.hours_friendly}",
                            size=10,
                            color=p.text_muted,
                        ),
                    ],
                ),
                *([prio_badge] if prio_badge is not None else []),
                ft.Container(
                    bgcolor=p.bg_elevated,
                    border_radius=6,
                    padding=ft.Padding.symmetric(horizontal=6, vertical=2),
                    content=ft.Text(sev_txt, size=10, weight=ft.FontWeight.BOLD, color=accent),
                ),
            ],
        ),
    )


def _rebuild_files_nav_impl(_e, *, _make_file_tile: Any, audit: Any, files_nav_col: Any, nav_state: Any, p: Any, state: Any) -> Any:
    q = nav_state["q"].strip().lower()
    only_high = bool(nav_state.get("only_high", False))
    selected_p = state.active_source_file.path if state.active_source_file else ""
    filtered = [
        af
        for af in audit.affected_files
        if (not only_high or af.by_severity.get("Critical", 0) > 0 or af.by_severity.get("High", 0) > 0)
        and (not q or q in af.rel_path.lower() or q in " ".join(af.projects).lower())
    ]
    # Always pin Critical & High blocking files to the top!
    filtered.sort(
        key=lambda af: (
            -int(af.by_severity.get("Critical", 0)),
            -int(af.by_severity.get("High", 0)),
            -int(af.issue_count),
            af.rel_path.lower(),
        )
    )
    if not filtered:
        files_nav_col.controls = [info_banner("Nenhum arquivo corresponde ao filtro.", "info")]
        return

    if not nav_state["tree_mode"]:
        files_nav_col.controls = [
            _make_file_tile(af, af.rel_path, selected_p) for af in filtered
        ]
        return

    # Group files into collapsible directory tree nodes (`ExpansionTile`), pinning folders with Critical/High to top
    by_dir: dict[str, list[tuple[AffectedFileSummaryDTO, str]]] = {}
    for af in filtered:
        folder, fname = _split_dir_and_name(af.rel_path)
        by_dir.setdefault(folder, []).append((af, fname))

    sorted_dirs = sorted(
        by_dir.items(),
        key=lambda kv: (
            -sum(af.by_severity.get("Critical", 0) for af, _ in kv[1]),
            -sum(af.by_severity.get("High", 0) for af, _ in kv[1]),
            -sum(af.issue_count for af, _ in kv[1]),
            kv[0].lower(),
        ),
    )

    tree_controls: list[ft.Control] = []
    for idx_dir, (folder, entries) in enumerate(sorted_dirs):
        dir_crit = sum(af.by_severity.get("Critical", 0) for af, _ in entries)
        dir_high = sum(af.by_severity.get("High", 0) for af, _ in entries)
        total_iss = sum(af.issue_count for af, _ in entries)
        has_sel = any(af.path == selected_p for af, _ in entries)
        tile_children = [
            ft.Container(
                padding=ft.Padding.only(left=8, right=4, bottom=4),
                content=_make_file_tile(af, fname, selected_p),
            )
            for af, fname in entries
        ]
        dir_col = p.accent_danger if dir_crit else (p.accent_warning if dir_high else p.accent_primary)
        dir_sub = f"{len(entries)} arq. • {total_iss} issue(s)" + (f" • C:{dir_crit}" if dir_crit else "") + (f" H:{dir_high}" if dir_high else "")
        tree_controls.append(
            ft.Container(
                bgcolor=p.bg_surface,
                border=ft.Border.all(1, dir_col if (dir_crit or dir_high) else p.border_subtle),
                border_radius=8,
                content=ft.ExpansionTile(
                    leading=ft.Icon(icon("FOLDER_OPEN" if (has_sel or idx_dir == 0 or bool(q)) else "FOLDER"), size=16, color=dir_col),
                    title=ft.Text(folder, size=12, weight=ft.FontWeight.W_600, color=p.text_primary),
                    subtitle=ft.Text(dir_sub, size=10, color=dir_col if (dir_crit or dir_high) else p.text_muted),
                    expanded=has_sel or idx_dir == 0 or bool(q),
                    tile_padding=ft.Padding.symmetric(horizontal=10, vertical=2),
                    controls=tile_children,
                ),
            )
        )
    files_nav_col.controls = tree_controls


def _jump_to_code_impl(file_path, line, *, origin_tab_id: Any, origin_label: Any, origin_context: Any, origin_scroll_key: Any, _render_source_viewer: Any, current_tab_state: Any, nav_back_stack: Any, page: Any, qt_highlight_state: Any, tab_index_by_id: Any, tab_labels_by_idx: Any, tabs_ref: Any) -> Any:
    if origin_tab_id == "qt":
        qt_highlight_state["enabled"] = True
    code_idx = tab_index_by_id.get("code", 2)
    if origin_tab_id and origin_tab_id in tab_index_by_id:
        orig_idx = tab_index_by_id[origin_tab_id]
    else:
        orig_idx = int(current_tab_state.get("index", 0))
    if orig_idx != code_idx:
        lbl = origin_label or tab_labels_by_idx.get(orig_idx, "Origem")
        nav_back_stack.append(
            {
                "tab_idx": orig_idx,
                "tab_id": origin_tab_id or "",
                "label": lbl,
                "context": origin_context,
                "scroll_key": origin_scroll_key,
            }
        )
        if len(nav_back_stack) > 30:
            nav_back_stack.pop(0)
    _render_source_viewer(file_path, line)
    switch_fn = tabs_ref.get("switch")
    if callable(switch_fn):
        switch_fn(code_idx)
    elif "tabs" in tabs_ref:
        tabs_ref["tabs"].selected_index = code_idx
        current_tab_state["index"] = code_idx
        page.update()


def build_code_explorer_tab(*, _open_file_action: Any, _pop_nav_back: Any, audit: Any, current_tab_state: Any, nav_back_stack: Any, p: Any, page: Any, sec_by_cid: Any, state: Any, tab_index_by_id: Any, tab_labels_by_idx: Any, tabs_ref: Any) -> Any:
    """Tab 2: Árvore de Arquivos e Visualizador de Código Navegável."""
    nav_state = {"q": "", "tree_mode": True}
    qt_highlight_state = {"enabled": False}
    _QT_SYM_HL_RE = re.compile(
        r"\b(?:Q[A-Z][A-Za-z0-9_]*|Qt::[A-Za-z0-9_]+|Q_OBJECT|Q_GADGET|Q_PROPERTY|Q_INVOKABLE|Q_SIGNALS|Q_SLOTS|SIGNAL|SLOT|emit)\b"
    )
    files_nav_col = ft.Column(spacing=4, scroll=ft.ScrollMode.ALWAYS, expand=True)
    code_viewer_box = ft.Container(
        bgcolor=p.bg_code,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=10,
        padding=12,
        expand=True,
        content=ft.Text(
            "Selecione um arquivo na árvore à esquerda para inspecionar o código-fonte anotado.",
            size=12,
            color=p.text_muted,
        ),
    )

    def _make_file_tile(af: AffectedFileSummaryDTO, short_label: str, selected_p: str) -> ft.Control:
        return _make_file_tile_impl(af, short_label, selected_p, _render_source_viewer=_render_source_viewer, p=p)

    def _rebuild_files_nav(_e=None) -> None:
        return _rebuild_files_nav_impl(_e, _make_file_tile=_make_file_tile, audit=audit, files_nav_col=files_nav_col, nav_state=nav_state, p=p, state=state)

    def _render_source_viewer(file_path: str, focus_line: int | None = None) -> None:
        render_source_viewer(
            file_path,
            focus_line,
            page=page,
            state=state,
            p=p,
            sec_by_cid=sec_by_cid,
            code_viewer_box=code_viewer_box,
            qt_highlight_state=qt_highlight_state,
            nav_back_stack=nav_back_stack,
            on_open_file=_open_file_action,
            on_pop_nav_back=_pop_nav_back,
            on_rebuild_files_nav=_rebuild_files_nav,
            on_select_file=_render_source_viewer,
        )

    tree_mode_btn = ft.IconButton(
        icon=icon("ACCOUNT_TREE"),
        tooltip="Alternar Árvore de Pastas / Lista Plana",
        icon_color=p.accent_primary,
    )

    def _toggle_tree_mode(_e) -> None:
        nav_state["tree_mode"] = not nav_state["tree_mode"]
        tree_mode_btn.icon = icon("ACCOUNT_TREE" if nav_state["tree_mode"] else "VIEW_LIST")
        _rebuild_files_nav()
        page.update()

    tree_mode_btn.on_click = _toggle_tree_mode

    _rebuild_files_nav()
    if audit.affected_files and state.active_source_file is None:
        _render_source_viewer(audit.affected_files[0].path, None)

    left_file_pane = ft.Container(
        width=330,
        expand=False,
        content=ft.Column(
            expand=True,
            spacing=8,
            controls=[
                ft.Row(
                    spacing=4,
                    controls=[
                        ft.TextField(
                            dense=True,
                            hint_text="Filtrar arquivos...",
                            border_color=p.border_subtle,
                            expand=True,
                            on_change=lambda e: (nav_state.__setitem__("q", e.control.value or ""), _rebuild_files_nav(), page.update()),
                        ),
                        tree_mode_btn,
                    ],
                ),
                ft.Checkbox(
                    label="Só Bloqueadores / Critical & High",
                    value=False,
                    on_change=lambda e: (nav_state.__setitem__("only_high", bool(e.control.value)), _rebuild_files_nav(), page.update()),
                ),
                files_nav_col,
            ],
        ),
    )

    # Full-height split Row (`expand=True` — utilizes 100% of window space!)
    tab_code = ft.Row(
        spacing=12,
        expand=True,
        vertical_alignment=ft.CrossAxisAlignment.STRETCH,
        controls=[
            left_file_pane,
            code_viewer_box,
        ],
    )

    def _jump_to_code(
        file_path: str,
        line: int | None,
        *,
        origin_tab_id: str | None = None,
        origin_label: str | None = None,
        origin_context: str = "",
        origin_scroll_key: str = "",
    ) -> None:
        return _jump_to_code_impl(file_path, line, origin_tab_id=origin_tab_id, origin_label=origin_label, origin_context=origin_context, origin_scroll_key=origin_scroll_key, _render_source_viewer=_render_source_viewer, current_tab_state=current_tab_state, nav_back_stack=nav_back_stack, page=page, qt_highlight_state=qt_highlight_state, tab_index_by_id=tab_index_by_id, tab_labels_by_idx=tab_labels_by_idx, tabs_ref=tabs_ref)
    return (_jump_to_code, tab_code)
