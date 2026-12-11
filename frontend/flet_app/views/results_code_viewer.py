"""Annotated source code viewer, inline diff renderer, and reference hover card for ResultsView."""

from __future__ import annotations

from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import info_banner, severity_badge
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon
from frontend.flet_app.views.results_helpers import _QT_SYM_HL_RE, _domain_badge


def _build_qt_summary_bar(*, eff_focus: Any, on_select_file: Any, p: Any, qt_highlight_state: Any, qt_sec_for_hl: Any, sf: Any) -> Any:
    """Constrói a barra de destaque de referências Qt no visualizador de código."""
    qt_summary_bar: Any = None
    if qt_sec_for_hl is not None and sf.source_available and sf.lines:
        qt_sym_counts: dict[str, int] = {}
        qt_total_refs = 0
        for ln_s in sf.lines:
            for m_q in _QT_SYM_HL_RE.finditer(ln_s):
                tok_q = m_q.group(0)
                qt_sym_counts[tok_q] = qt_sym_counts.get(tok_q, 0) + 1
                qt_total_refs += 1
        matched_qt_unit: dict | None = None
        qt_units_all = list((qt_sec_for_hl.metrics or {}).get("qt_units") or [])
        sf_rel_l = (sf.rel_path or "").replace("\\", "/").lower()
        sf_path_l = (sf.path or "").replace("\\", "/").lower()
        for u_cand in qt_units_all:
            up = str(u_cand.get("path") or "").replace("\\", "/").lower()
            ur = str(u_cand.get("rel_path") or "").replace("\\", "/").lower()
            ufiles = [str(x).replace("\\", "/").lower() for x in (u_cand.get("files") or [])]
            if (up and up == sf_path_l) or (ur and ur == sf_rel_l) or (sf_rel_l in ufiles):
                matched_qt_unit = u_cand
                break
        if qt_total_refs > 0 or matched_qt_unit is not None:
            top_q_syms = [k for k, _ in sorted(qt_sym_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]]
            tier_desc = (
                str(matched_qt_unit.get("tier_label") or f"Tier {matched_qt_unit.get('tier', 3)}")
                if matched_qt_unit
                else "Arquivo com símbolos Qt"
            )
            mods_desc = (
                f" ({', '.join((matched_qt_unit.get('modules') or [])[:4])})"
                if matched_qt_unit and matched_qt_unit.get("modules")
                else ""
            )
            surf_desc = (
                f" · {matched_qt_unit.get('qt_surface_label')}"
                if matched_qt_unit and matched_qt_unit.get("qt_surface_label")
                else ""
            )
            syms_desc = f" · Ex.: {', '.join(top_q_syms)}" if top_q_syms else ""
            hl_on = bool(qt_highlight_state["enabled"])

            def _toggle_qt_hl(_e, _fp=sf.path, _fl=eff_focus) -> None:
                qt_highlight_state["enabled"] = not qt_highlight_state["enabled"]
                on_select_file(_fp, _fl)

            hl_btn = (
                ft.FilledButton(
                    content="✓ Destacar símbolos Qt (highlight leve): ON",
                    bgcolor="#41CD52",
                    color="#0B1120",
                    on_click=_toggle_qt_hl,
                )
                if hl_on
                else ft.OutlinedButton(
                    content="Destacar símbolos Qt (highlight leve): OFF",
                    on_click=_toggle_qt_hl,
                )
            )
            qt_summary_bar = ft.Container(
                bgcolor="#064E3B33",
                border=ft.Border.all(1, "#41CD52"),
                border_radius=8,
                padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=8,
                    controls=[
                        ft.Text(
                            f"Qt · {tier_desc}{mods_desc}{surf_desc} — {qt_total_refs} referência(s) Qt{syms_desc}",
                            size=11.5,
                            color=p.text_primary,
                            weight=ft.FontWeight.W_600,
                            expand=True,
                        ),
                        hl_btn,
                    ],
                ),
            )
    return qt_summary_bar


def _build_issue_nav_bar(*, cur_idx: Any, eff_focus: Any, on_select_file: Any, p: Any, sf: Any, unique_issue_lines: Any) -> Any:
    """Constrói a barra de navegação entre anotações do arquivo."""
    nav_bar: Any = None
    if sf.annotations:
        issue_options = [
            ft.DropdownOption(
                key=str(a.line),
                text=f"Linha {a.line} — [{a.severity}] {a.rule_id}: {a.title[:52]}",
            )
            for a in sf.annotations
        ]
        # Deduplicate keys keeping first annotation per line cleanly for Dropdown
        seen_keys: set[str] = set()
        dedup_opts: list[ft.DropdownOption] = []
        for opt in issue_options:
            if opt.key not in seen_keys:
                seen_keys.add(str(opt.key))
                dedup_opts.append(opt)

        def _go_issue_index(new_idx: int) -> None:
            if not unique_issue_lines:
                return
            wrapped = new_idx % len(unique_issue_lines)
            on_select_file(sf.path, unique_issue_lines[wrapped])

        nav_bar = ft.Container(
            bgcolor=p.bg_elevated,
            border=ft.Border.all(1, p.border_subtle),
            border_radius=8,
            padding=ft.Padding.symmetric(horizontal=8, vertical=4),
            content=ft.Row(
                spacing=6,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.IconButton(
                        icon=icon("CHEVRON_LEFT"),
                        tooltip="Apontamento anterior",
                        icon_size=18,
                        disabled=len(unique_issue_lines) <= 1,
                        on_click=lambda _e: _go_issue_index(cur_idx - 1),
                    ),
                    ft.Dropdown(
                        dense=True,
                        value=str(eff_focus) if eff_focus and str(eff_focus) in seen_keys else (dedup_opts[0].key if dedup_opts else None),
                        options=dedup_opts,
                        expand=True,
                        on_select=lambda e: on_select_file(sf.path, int(e.control.value)) if e.control.value else None,
                    ),
                    ft.IconButton(
                        icon=icon("CHEVRON_RIGHT"),
                        tooltip="Próximo apontamento",
                        icon_size=18,
                        disabled=len(unique_issue_lines) <= 1,
                        on_click=lambda _e: _go_issue_index(cur_idx + 1),
                    ),
                    ft.Text(
                        f"{cur_idx + 1}/{len(unique_issue_lines)}" if unique_issue_lines else "0/0",
                        size=11,
                        weight=ft.FontWeight.BOLD,
                        color=p.accent_primary,
                    ),
                ],
            ),
        )
    return nav_bar


def _build_annotation_detail_panel(*, a: Any, detail_blocks: Any, p: Any, page: Any) -> Any:
    """Monta detalhes técnicos, referência e exemplos antes/depois da anotação."""
    if a.standard_ref or a.references:
        ref_label = a.standard_ref or ", ".join(
            str(r.get("code") or r.get("ref_id") or "")
            for r in (a.references or [])
            if isinstance(r, dict)
        )
        ref_items_controls: list[ft.Control] = []
        structured_refs = [r for r in (a.references or []) if isinstance(r, dict)]
        if structured_refs:
            for idx_ref, rinfo in enumerate(structured_refs[:4]):
                if idx_ref > 0:
                    ref_items_controls.append(ft.Divider(height=1, color=p.border_subtle))
                r_code = str(rinfo.get("code") or rinfo.get("ref_id") or "")
                r_title = str(rinfo.get("title") or "")
                r_src = str(rinfo.get("source_name") or "")
                r_ed = str(rinfo.get("edition") or "")
                r_sum = str(rinfo.get("summary") or "")
                r_loc = str(rinfo.get("official_locator") or "")
                r_ex = str(rinfo.get("example") or "").strip()
                if not r_ex and (a.before_example or a.after_example):
                    parts_ex: list[str] = []
                    if a.before_example:
                        parts_ex.append(f"// Evitar:\n{a.before_example}")
                    if a.after_example:
                        parts_ex.append(f"// Recomendado:\n{a.after_example}")
                    r_ex = "\n\n".join(parts_ex)

                meta_line = " • ".join(x for x in (r_src, r_ed) if x)
                entry_col_controls: list[ft.Control] = [
                    ft.Row(
                        spacing=6,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        controls=[
                            ft.Container(
                                bgcolor=p.bg_surface,
                                border=ft.Border.all(1, p.accent_primary),
                                border_radius=999,
                                padding=ft.Padding.symmetric(horizontal=7, vertical=1),
                                content=ft.Text(
                                    r_code,
                                    size=10,
                                    weight=ft.FontWeight.BOLD,
                                    color=p.accent_primary,
                                ),
                            ),
                            ft.Text(
                                r_title,
                                size=11,
                                weight=ft.FontWeight.W_600,
                                color=p.text_primary,
                                expand=True,
                                selectable=True,
                            ),
                        ],
                    ),
                ]
                if meta_line:
                    entry_col_controls.append(
                        ft.Text(meta_line, size=10, color=p.text_muted)
                    )
                if r_sum:
                    entry_col_controls.append(
                        ft.Text(r_sum, size=11, color=p.text_primary, selectable=True)
                    )
                if r_ex:
                    entry_col_controls.append(
                        ft.Container(
                            bgcolor=p.bg_code,
                            border=ft.Border.all(1, p.border_subtle),
                            border_radius=6,
                            padding=8,
                            content=ft.Column(
                                spacing=3,
                                controls=[
                                    ft.Text(
                                        "Exemplo",
                                        size=10,
                                        weight=ft.FontWeight.BOLD,
                                        color=p.accent_success,
                                    ),
                                    ft.Text(
                                        r_ex,
                                        size=10,
                                        font_family="Consolas",
                                        color=p.text_primary,
                                        selectable=True,
                                    ),
                                ],
                            ),
                        )
                    )
                if r_loc:
                    entry_col_controls.append(
                        ft.Text(f"Fonte offline: {r_loc}", size=9, color=p.text_muted, selectable=True)
                    )
                ref_items_controls.append(ft.Column(spacing=4, controls=entry_col_controls))
        else:
            fb_controls: list[ft.Control] = [
                ft.Text(
                    ref_label,
                    size=11,
                    weight=ft.FontWeight.W_600,
                    color=p.accent_primary,
                    selectable=True,
                ),
                ft.Text(
                    a.why_problem or a.recommendation or a.message,
                    size=11,
                    color=p.text_primary,
                    selectable=True,
                ),
            ]
            if a.before_example or a.after_example:
                parts_ex = []
                if a.before_example:
                    parts_ex.append(f"// Evitar:\n{a.before_example}")
                if a.after_example:
                    parts_ex.append(f"// Recomendado:\n{a.after_example}")
                fb_controls.append(
                    ft.Container(
                        bgcolor=p.bg_code,
                        border=ft.Border.all(1, p.border_subtle),
                        border_radius=6,
                        padding=8,
                        content=ft.Column(
                            spacing=3,
                            controls=[
                                ft.Text("Exemplo", size=10, weight=ft.FontWeight.BOLD, color=p.accent_success),
                                ft.Text(
                                    "\n\n".join(parts_ex),
                                    size=10,
                                    font_family="Consolas",
                                    color=p.text_primary,
                                    selectable=True,
                                ),
                            ],
                        ),
                    )
                )
            ref_items_controls.append(ft.Column(spacing=4, controls=fb_controls))

        ref_hover_state = {"dismissed": False}
        ref_popup_card = ft.Container(
            visible=False,
            bgcolor=p.bg_elevated,
            border=ft.Border.all(1.5, p.accent_primary),
            border_radius=8,
            padding=10,
            shadow=ft.BoxShadow(
                spread_radius=1,
                blur_radius=10,
                color="#00000044",
            ),
        )

        def _close_ref_popup(_ev, _card=ref_popup_card, _st=ref_hover_state) -> None:
            _st["dismissed"] = True
            _card.visible = False
            page.update()

        ref_popup_card.content = ft.Column(
            spacing=6,
            controls=[
                ft.Row(
                    spacing=6,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        ft.Icon(icon("MENU_BOOK"), size=15, color=p.accent_primary),
                        ft.Text(
                            f"Detalhes da Referência — {ref_label}",
                            size=11,
                            weight=ft.FontWeight.BOLD,
                            color=p.text_primary,
                            expand=True,
                        ),
                        ft.IconButton(
                            icon=icon("CLOSE"),
                            icon_size=16,
                            icon_color=p.text_muted,
                            tooltip="Fechar referência",
                            on_click=_close_ref_popup,
                            style=ft.ButtonStyle(padding=ft.Padding.all(2)),
                        ),
                    ],
                ),
                ft.Divider(height=1, color=p.border_subtle),
                *ref_items_controls,
            ],
        )

        ref_trigger = ft.Container(
            bgcolor=p.bg_elevated,
            border=ft.Border.all(1, p.border_subtle),
            border_radius=6,
            padding=ft.Padding.symmetric(horizontal=8, vertical=4),
            ink=True,
            tooltip="Passe o mouse ou clique para ver a referência e exemplo",
            content=ft.Row(
                spacing=6,
                tight=True,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.Icon(icon("MENU_BOOK"), size=13, color=p.accent_primary),
                    ft.Text(
                        f"Referência: {ref_label}",
                        size=10,
                        weight=ft.FontWeight.W_600,
                        color=p.accent_primary,
                    ),
                    ft.Icon(icon("INFO_OUTLINE"), size=12, color=p.text_muted),
                ],
            ),
        )

        def _on_ref_hover(
            e,
            _card=ref_popup_card,
            _trig=ref_trigger,
            _st=ref_hover_state,
        ) -> None:
            entering = e.data is True or str(e.data).lower() == "true"
            if entering:
                _trig.border = ft.Border.all(1, p.accent_primary)
                if not _st["dismissed"] and not _card.visible:
                    _card.visible = True
                page.update()
            else:
                _trig.border = ft.Border.all(1, p.border_subtle)
                _st["dismissed"] = False
                page.update()

        def _toggle_ref_popup(
            _ev,
            _card=ref_popup_card,
            _st=ref_hover_state,
        ) -> None:
            _card.visible = not _card.visible
            _st["dismissed"] = not _card.visible
            page.update()

        ref_trigger.on_hover = _on_ref_hover
        ref_trigger.on_click = _toggle_ref_popup

        detail_blocks.append(ft.Row(spacing=6, controls=[ref_trigger]))
        detail_blocks.append(ref_popup_card)


def _render_single_annotation_card(*, a: Any, line_controls: Any, p: Any, page: Any) -> Any:
    """Renderiza o cartão detalhado de uma anotação vinculada a uma linha de código."""
    border_col = (
        p.accent_danger
        if a.severity == "Critical"
        else (p.accent_warning if a.severity == "High" else p.accent_primary)
    )
    detail_blocks: list[ft.Control] = [
        ft.Divider(height=1, color=p.border_subtle),
        ft.Text("Por que isso é um problema?", size=11, weight=ft.FontWeight.BOLD, color=border_col),
        ft.Text(
            a.why_problem or a.message,
            size=11,
            color=p.text_primary,
            selectable=True,
        ),
    ]

    _build_annotation_detail_panel(a=a, detail_blocks=detail_blocks, p=p, page=page)

    if a.before_example or a.after_example:
        ex_controls: list[ft.Control] = []
        if a.before_example:
            ex_controls.append(
                ft.Container(
                    expand=True,
                    bgcolor=p.bg_code,
                    border=ft.Border.all(1, p.accent_danger),
                    border_radius=6,
                    padding=6,
                    content=ft.Column(
                        spacing=2,
                        controls=[
                            ft.Text("Antes (problemático)", size=10, weight=ft.FontWeight.BOLD, color=p.accent_danger),
                            ft.Text(a.before_example, size=10, font_family="Consolas", color=p.text_primary, selectable=True),
                        ],
                    ),
                )
            )
        if a.after_example:
            ex_controls.append(
                ft.Container(
                    expand=True,
                    bgcolor=p.bg_code,
                    border=ft.Border.all(1, p.accent_success),
                    border_radius=6,
                    padding=6,
                    content=ft.Column(
                        spacing=2,
                        controls=[
                            ft.Text("Depois (recomendado)", size=10, weight=ft.FontWeight.BOLD, color=p.accent_success),
                            ft.Text(a.after_example, size=10, font_family="Consolas", color=p.text_primary, selectable=True),
                        ],
                    ),
                )
            )
        detail_blocks.append(ft.Row(spacing=8, vertical_alignment=ft.CrossAxisAlignment.START, controls=ex_controls))

    why_panel = ft.Container(
        visible=False,
        padding=ft.Padding.only(top=6),
        content=ft.Column(spacing=4, controls=detail_blocks),
    )
    more_btn = ft.OutlinedButton(
        content="+ Por quê?",
        tooltip="Explicar por que isso é um problema e ver exemplo de correção",
        style=ft.ButtonStyle(padding=ft.Padding.symmetric(horizontal=8, vertical=2)),
    )

    def _toggle_why(_e, _panel=why_panel, _btn=more_btn) -> None:
        _panel.visible = not _panel.visible
        _btn.content = "− Ocultar" if _panel.visible else "+ Por quê?"
        page.update()

    more_btn.on_click = _toggle_why

    line_controls.append(
        ft.Container(
            margin=ft.Margin.only(left=48, top=2, bottom=6, right=8)
            if hasattr(ft, "Margin")
            else None,
            bgcolor=p.bg_surface,
            border=ft.Border.all(1, border_col),
            border_radius=6,
            padding=8,
            content=ft.Column(
                spacing=4,
                controls=[
                    ft.Row(
                        spacing=8,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        controls=[
                            severity_badge(a.severity),
                            _domain_badge(a.rule_id, a.origin_component),
                            ft.Text(
                                f"{a.rule_id} — {a.title}",
                                size=12,
                                weight=ft.FontWeight.W_600,
                                color=p.text_primary,
                                expand=True,
                            ),
                            ft.Text(
                                a.hours_friendly,
                                size=11,
                                color=p.accent_primary,
                                weight=ft.FontWeight.W_600,
                            ),
                            more_btn,
                        ],
                    ),
                    ft.Text(a.recommendation or a.message, size=11, color=p.text_muted),
                    why_panel,
                ],
            ),
        )
    )


def _populate_source_lines(*, by_line: Any, ctx_lines: Any, eff_focus: Any, font_sz: Any, line_controls: Any, p: Any, page: Any, qt_highlight_state: Any, sf: Any) -> Any:
    """Popula as linhas de código, marcadores de lacuna e cartões de anotação."""
    if sf.source_available and sf.lines:
        max_full = 600
        if len(sf.lines) <= max_full:
            visible_line_nums = list(range(1, len(sf.lines) + 1))
        else:
            win: set[int] = set()
            for ln_ann in by_line:
                for k in range(max(1, ln_ann - ctx_lines), min(len(sf.lines), ln_ann + ctx_lines) + 1):
                    win.add(k)
            if eff_focus:
                for k in range(max(1, eff_focus - ctx_lines), min(len(sf.lines), eff_focus + ctx_lines) + 1):
                    win.add(k)
            visible_line_nums = sorted(win) or list(range(1, min(len(sf.lines), 200) + 1))

        prev_ln = 0
        for ln in visible_line_nums:
            if prev_ln and ln > prev_ln + 1:
                line_controls.append(
                    ft.Container(
                        bgcolor=p.bg_elevated,
                        padding=ft.Padding.symmetric(horizontal=10, vertical=2),
                        content=ft.Text(
                            f"⋯ ({ln - prev_ln - 1} linhas sem apontamentos omitidas) ⋯",
                            size=10,
                            color=p.text_muted,
                        ),
                    )
                )
            prev_ln = ln
            anns = by_line.get(ln, [])
            is_target = eff_focus == ln
            row_bg = p.target_line_bg if is_target else (p.issue_line_bg if anns else None)
            raw_code_ln = sf.lines[ln - 1]
            if qt_highlight_state["enabled"] and _QT_SYM_HL_RE.search(raw_code_ln):
                code_spans: list[ft.TextSpan] = []
                last_pos = 0
                for m_hl in _QT_SYM_HL_RE.finditer(raw_code_ln):
                    if m_hl.start() > last_pos:
                        code_spans.append(
                            ft.TextSpan(
                                raw_code_ln[last_pos : m_hl.start()],
                                style=ft.TextStyle(font_family="Consolas", size=font_sz, color=p.text_primary),
                            )
                        )
                    code_spans.append(
                        ft.TextSpan(
                            m_hl.group(0),
                            style=ft.TextStyle(
                                font_family="Consolas",
                                size=font_sz,
                                color="#41CD52",
                                bgcolor="#41CD5224",
                                decoration=ft.TextDecoration.UNDERLINE,
                                decoration_color="#41CD52",
                                weight=ft.FontWeight.W_600,
                            ),
                        )
                    )
                    last_pos = m_hl.end()
                if last_pos < len(raw_code_ln):
                    code_spans.append(
                        ft.TextSpan(
                            raw_code_ln[last_pos:],
                            style=ft.TextStyle(font_family="Consolas", size=font_sz, color=p.text_primary),
                        )
                    )
                code_text_ctrl = ft.Text(spans=code_spans, selectable=True, expand=True)
            else:
                code_text_ctrl = ft.Text(
                    raw_code_ln,
                    size=font_sz,
                    font_family="Consolas",
                    color=p.text_primary,
                    selectable=True,
                    expand=True,
                )
            line_controls.append(
                ft.Container(
                    key=ft.ScrollKey(f"ln-{ln}") if hasattr(ft, "ScrollKey") else f"ln-{ln}",
                    bgcolor=row_bg,
                    padding=ft.Padding.symmetric(horizontal=6, vertical=2),
                    content=ft.Row(
                        spacing=10,
                        vertical_alignment=ft.CrossAxisAlignment.START,
                        controls=[
                            ft.Text(
                                f"{ln:>5}",
                                size=max(10, font_sz - 1),
                                font_family="Consolas",
                                color=p.accent_primary if is_target else p.text_muted,
                                weight=ft.FontWeight.BOLD if (is_target or anns) else None,
                                width=44,
                            ),
                            code_text_ctrl,
                        ],
                    ),
                )
            )
            for a in anns:
                _render_single_annotation_card(a=a, line_controls=line_controls, p=p, page=page)
    else:
        line_controls.append(info_banner(sf.note or "Código-fonte indisponível no disco.", "warning"))
        for a in sf.annotations:
            line_controls.append(
                ft.Container(
                    bgcolor=p.bg_surface,
                    border=ft.Border.all(1, p.border_subtle),
                    border_radius=6,
                    padding=8,
                    content=ft.Column(
                        spacing=3,
                        controls=[
                            ft.Row(
                                spacing=8,
                                controls=[
                                    severity_badge(a.severity),
                                    _domain_badge(a.rule_id, a.origin_component),
                                    ft.Text(f"Linha {a.line} — {a.rule_id}: {a.title}", size=12, weight=ft.FontWeight.W_600, color=p.text_primary, expand=True),
                                ],
                            ),
                            ft.Text(a.recommendation or a.message, size=11, color=p.text_muted),
                        ],
                    ),
                )
            )


def render_source_viewer(
    file_path: str,
    focus_line: int | None = None,
    *,
    page: ft.Page,
    state: AuditAppState,
    p: dict[str, str],
    sec_by_cid: dict[str, Any],
    code_viewer_box: ft.Container,
    qt_highlight_state: dict[str, bool],
    nav_back_stack: list[dict[str, Any]],
    on_open_file: Callable[[str], None],
    on_pop_nav_back: Callable[[Any], None],
    on_rebuild_files_nav: Callable[[], None],
    on_select_file: Callable[[str, int | None], None],
) -> None:
    try:
        sf = state.open_source_file(file_path, line=focus_line)
    except Exception as exc:
        code_viewer_box.content = info_banner(f"Não foi possível abrir o arquivo: {exc}", "error")
        page.update()
        return
    if sf is None:
        return

    by_line: dict[int, list] = {}
    for ann in sf.annotations:
        by_line.setdefault(ann.line, []).append(ann)

    unique_issue_lines = sorted(by_line.keys())
    eff_focus = focus_line if (focus_line and focus_line in by_line) else (
        focus_line or (unique_issue_lines[0] if unique_issue_lines else None)
    )
    cur_idx = unique_issue_lines.index(eff_focus) if eff_focus in unique_issue_lines else 0

    # Compact 1-line file header (no wasted vertical banner!)
    subtitle_bits = [f"{sf.total_lines} linhas", f"{len(sf.annotations)} apontamento(s)"]
    if sf.note and sf.source_available:
        subtitle_bits.append(f"Contexto ±{state.source_context_lines} linhas")
    header = ft.Row(
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
        spacing=8,
        controls=[
            ft.Column(
                spacing=1,
                expand=True,
                controls=[
                    ft.Text(sf.rel_path, size=14, weight=ft.FontWeight.BOLD, color=p.text_primary),
                    ft.Text(" • ".join(subtitle_bits), size=11, color=p.text_muted, selectable=True),
                ],
            ),
            ft.OutlinedButton(
                content="Abrir Arquivo",
                icon=icon("OPEN_IN_NEW"),
                on_click=lambda _e, _fp=sf.path: on_open_file(_fp),
            ),
        ],
    )

    # Compact Qt File Summary & Light Highlight Toggle (never creates noisy inline error boxes!)
    qt_summary_bar: ft.Control | None = None
    qt_sec_for_hl = sec_by_cid.get("plugin.qt")

    qt_summary_bar = _build_qt_summary_bar(eff_focus=eff_focus, on_select_file=on_select_file, p=p, qt_highlight_state=qt_highlight_state, qt_sec_for_hl=qt_sec_for_hl, sf=sf)

    nav_bar: ft.Control | None = None
    if sf.annotations:
        issue_options = [
            ft.DropdownOption(
                key=str(a.line),
                text=f"Linha {a.line} — [{a.severity}] {a.rule_id}: {a.title[:52]}",
            )
            for a in sf.annotations
        ]
        # Deduplicate keys keeping first annotation per line cleanly for Dropdown
        seen_keys: set[str] = set()
        dedup_opts: list[ft.DropdownOption] = []
        for opt in issue_options:
            if opt.key not in seen_keys:
                seen_keys.add(str(opt.key))
                dedup_opts.append(opt)

        def _go_issue_index(new_idx: int) -> None:
            if not unique_issue_lines:
                return
            wrapped = new_idx % len(unique_issue_lines)
            on_select_file(sf.path, unique_issue_lines[wrapped])

        nav_bar = ft.Container(
            bgcolor=p.bg_elevated,
            border=ft.Border.all(1, p.border_subtle),
            border_radius=8,
            padding=ft.Padding.symmetric(horizontal=8, vertical=4),
            content=ft.Row(
                spacing=6,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.IconButton(
                        icon=icon("CHEVRON_LEFT"),
                        tooltip="Apontamento anterior",
                        icon_size=18,
                        disabled=len(unique_issue_lines) <= 1,
                        on_click=lambda _e: _go_issue_index(cur_idx - 1),
                    ),
                    ft.Dropdown(
                        dense=True,
                        value=str(eff_focus) if eff_focus and str(eff_focus) in seen_keys else (dedup_opts[0].key if dedup_opts else None),
                        options=dedup_opts,
                        expand=True,
                        on_select=lambda e: on_select_file(sf.path, int(e.control.value)) if e.control.value else None,
                    ),
                    ft.IconButton(
                        icon=icon("CHEVRON_RIGHT"),
                        tooltip="Próximo apontamento",
                        icon_size=18,
                        disabled=len(unique_issue_lines) <= 1,
                        on_click=lambda _e: _go_issue_index(cur_idx + 1),
                    ),
                    ft.Text(
                        f"{cur_idx + 1}/{len(unique_issue_lines)}" if unique_issue_lines else "0/0",
                        size=11,
                        weight=ft.FontWeight.BOLD,
                        color=p.accent_primary,
                    ),
                ],
            ),
        )

    ctx_lines = max(3, int(state.source_context_lines or 10))
    font_sz = max(10, int(state.code_font_size or 12))
    line_controls: list[ft.Control] = []

    nav_bar = _build_issue_nav_bar(cur_idx=cur_idx, eff_focus=eff_focus, on_select_file=on_select_file, p=p, sf=sf, unique_issue_lines=unique_issue_lines)

    _populate_source_lines(by_line=by_line, ctx_lines=ctx_lines, eff_focus=eff_focus, font_sz=font_sz, line_controls=line_controls, p=p, page=page, qt_highlight_state=qt_highlight_state, sf=sf)

    code_scroll_col = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=1,
        controls=line_controls,
    )
    back_bar_controls: list[ft.Control] = []
    if nav_back_stack:
        top_back = nav_back_stack[-1]
        back_lbl = str(top_back.get("label") or "Origem")
        ctx_lbl = str(top_back.get("context") or "")
        btn_text = f"Voltar para {back_lbl}" + (f" ({ctx_lbl})" if ctx_lbl else "")
        depth_txt = f"  •  histórico: {len(nav_back_stack)}" if len(nav_back_stack) > 1 else ""
        back_bar_controls.append(
            ft.Container(
                bgcolor="#1E3A5F44",
                border=ft.Border.all(1, p.accent_primary),
                border_radius=8,
                padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=8,
                    controls=[
                        ft.FilledButton(
                            content=btn_text,
                            icon=icon("ARROW_BACK"),
                            bgcolor=p.accent_primary,
                            color="#FFFFFF",
                            on_click=on_pop_nav_back,
                        ),
                        ft.Text(
                            f"Retornar à referência original{depth_txt}",
                            size=11,
                            color=p.text_muted,
                        ),
                    ],
                ),
            )
        )

    code_viewer_box.content = ft.Column(
        spacing=8,
        expand=True,
        controls=[
            *back_bar_controls,
            header,
            *([qt_summary_bar] if qt_summary_bar is not None else []),
            *([nav_bar] if nav_bar is not None else []),
            ft.Divider(height=1, color=p.border_subtle),
            code_scroll_col,
        ],
    )
    on_rebuild_files_nav()
    page.update()
    if eff_focus and sf.source_available and hasattr(page, "run_task") and hasattr(code_scroll_col, "scroll_to"):
        target_key = f"ln-{eff_focus}"

        async def _scroll_to_focus() -> None:
            try:
                await code_scroll_col.scroll_to(scroll_key=target_key, duration=150)
            except Exception:
                pass

        try:
            page.run_task(_scroll_to_focus)
        except Exception:
            pass
