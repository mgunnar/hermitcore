"""Abas de tarefas de roadmap e explorador interativo de findings."""

from __future__ import annotations

from typing import Any
import flet as ft
from frontend.flet_app.components import info_banner, severity_badge, surface_card
from frontend.flet_app.theme import icon
from hermitcore.service import FindingItemDTO
from frontend.flet_app.views.results_helpers import _classify_issue_domain, _domain_badge, _fmt_hours_short


def build_tasks_tab(*, audit: Any, p: Any) -> Any:
    """Tab 3: Roadmap de Tarefas e Estimativa de Esforço."""
    def _task_priority(t) -> tuple[int, str, str]:
        txt = f"{t.title} {t.objective} {' '.join(t.origin_evidence or [])}".lower()
        is_blocker = (not bool(getattr(t, "deferrable", False))) and (
            any(k in txt for k in ("critical", "bloque", "compil", "x64", "c++", "seguran", "cwe"))
            or int(getattr(t, "phase", 0) or 0) <= 2
        )
        if is_blocker:
            return (0, "BLOQUEADOR", p.accent_danger)
        if not bool(getattr(t, "deferrable", False)):
            return (1, "ALTA PRIORIDADE", p.accent_warning)
        return (2, "PODE ADIAR", p.text_muted)

    sorted_tasks = sorted(audit.roadmap_tasks, key=lambda t: (_task_priority(t)[0], int(t.phase or 0)))
    max_task_mid = max(
        [((t.estimated_hours_min + t.estimated_hours_max) / 2.0) for t in sorted_tasks] or [1.0]
    )
    task_cards: list[ft.Control] = []
    for t in sorted_tasks:
        t_rank, t_lbl, t_col = _task_priority(t)
        mid_h = (t.estimated_hours_min + t.estimated_hours_max) / 2.0
        ratio = min(1.0, max(0.05, mid_h / max(1.0, max_task_mid)))
        friendly_h = _fmt_hours_short(t.estimated_hours_min, t.estimated_hours_max, t.hours_friendly)
        actions_list = [ft.Text(f"• {a}", size=12, color=p.text_primary) for a in t.proposed_actions]
        prio_chip = ft.Container(
            bgcolor="#7F1D1D55" if t_rank == 0 else ("#78350F55" if t_rank == 1 else p.bg_elevated),
            border=ft.Border.all(1, t_col),
            border_radius=999,
            padding=ft.Padding.symmetric(horizontal=8, vertical=2),
            content=ft.Text(t_lbl, size=10, weight=ft.FontWeight.BOLD, color=t_col),
        )
        task_cards.append(
            surface_card(
                f"{t.task_id} — {t.title}",
                subtitle=f"{t.phase_name}  •  Trilha: {t.track}  •  Projetos: {', '.join(t.affected_projects[:6]) or 'escopo global'}",
                trailing=ft.Row(
                    tight=True,
                    spacing=8,
                    controls=[
                        prio_chip,
                        ft.Container(
                            bgcolor=p.badge_hours_bg,
                            border_radius=8,
                            padding=ft.Padding.symmetric(horizontal=12, vertical=6),
                            content=ft.Text(friendly_h, size=12, weight=ft.FontWeight.BOLD, color=p.badge_hours_fg),
                        ),
                    ],
                ),
                content=ft.Column(
                    spacing=8,
                    controls=[
                        ft.ProgressBar(value=ratio, height=6, color=t_col if t_rank < 2 else p.accent_primary, bgcolor=p.bg_elevated),
                        ft.Text(t.objective, size=12, color=p.text_muted),
                        *(
                            [ft.Text(t.hours_breakdown, size=12, color=p.accent_success, weight=ft.FontWeight.W_600)]
                            if t.hours_breakdown
                            else []
                        ),
                        *actions_list,
                    ],
                ),
            )
        )

    total_friendly = audit.total_hours_friendly or _fmt_hours_short(
        audit.total_estimated_hours_min, audit.total_estimated_hours_max
    )
    tab_tasks = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=[
            info_banner(
                f"Esforço consolidado estimado ({len(audit.roadmap_tasks)} tarefas): {total_friendly}. "
                "Estimativa indicativa baseada nas evidências estáticas (calibrar com o contexto da equipe).",
                "info",
            ),
            *task_cards,
        ],
    )
    return tab_tasks


def _show_finding_detail_impl(f, scroll_key, *, _apply_finding_selection_styles: Any, _finding_identity: Any, _jump_to_code: Any, finding_detail_box: Any, p: Any, page: Any, selected_finding_state: Any) -> Any:
    fid = _finding_identity(f)
    selected_finding_state["identity"] = fid
    if scroll_key:
        selected_finding_state["scroll_key"] = scroll_key
    _apply_finding_selection_styles()
    target_skey = selected_finding_state.get("scroll_key") or scroll_key
    ev_controls: list[ft.Control] = []
    for ev in f.evidence[:20]:
        loc = f"{ev.path}:{ev.line_start}" if ev.line_start else ev.path
        ev_controls.append(
            ft.Container(
                bgcolor=p.bg_surface,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=6,
                padding=8,
                content=ft.Column(
                    spacing=4,
                    controls=[
                        ft.Row(
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                            controls=[
                                ft.Text(loc, size=11, color=p.accent_primary, weight=ft.FontWeight.W_600, expand=True),
                                ft.OutlinedButton(
                                    content="Ver no Código",
                                    icon=icon("CODE"),
                                    on_click=lambda _e, _p=ev.path, _ln=ev.line_start, _rid=f.rule_id, _sk=target_skey: _jump_to_code(
                                        _p,
                                        _ln,
                                        origin_tab_id="findings",
                                        origin_label="Findings",
                                        origin_context=_rid,
                                        origin_scroll_key=_sk,
                                    ),
                                ),
                            ],
                        ),
                        *(
                            [ft.Text(ev.snippet, size=11, font_family="Consolas", color=p.text_primary)]
                            if ev.snippet
                            else []
                        ),
                    ],
                ),
            )
        )
    finding_detail_box.content = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=8,
        controls=[
            ft.Row(
                spacing=8,
                wrap=True,
                controls=[
                    severity_badge(f.severity),
                    _domain_badge(f.rule_id, f.origin_component),
                    ft.Text(f.rule_id, size=13, weight=ft.FontWeight.BOLD, color=p.text_primary),
                ],
            ),
            ft.Text(f.title, size=14, weight=ft.FontWeight.W_600, color=p.text_primary),
            ft.Text(f"Origem: {f.origin_component} | Confiança: {f.confidence} | Status: {f.status}", size=11, color=p.text_muted),
            *(
                [ft.Text(f"Tempo estimado: {f.effort_summary}", size=12, weight=ft.FontWeight.W_600, color=p.accent_primary)]
                if f.effort_summary
                else []
            ),
            ft.Divider(height=1, color=p.border_subtle),
            ft.Text("Descrição", size=12, weight=ft.FontWeight.W_600, color=p.text_muted),
            ft.Text(f.description, size=12, color=p.text_primary),
            ft.Text("Recomendação", size=12, weight=ft.FontWeight.W_600, color=p.accent_success),
            ft.Text(f.recommendation or "Revisão humana recomendada.", size=12, color=p.text_primary),
            ft.Text(f"Evidências ({len(f.evidence)})", size=12, weight=ft.FontWeight.W_600, color=p.text_muted),
            *ev_controls,
        ],
    )
    page.update()


def _rebuild_findings_list_impl(_e, *, _SEV_ORDER: Any, _finding_identity: Any, _show_finding_detail: Any, finding_row_containers: Any, findings_count_lbl: Any, findings_domain_state: Any, findings_list: Any, p: Any, page: Any, selected_finding_state: Any, state: Any) -> Any:
    raw_filtered = state.get_filtered_findings()
    dom_f = findings_domain_state["domain"]
    filtered = [
        f
        for f in raw_filtered
        if dom_f == "ALL" or _classify_issue_domain(f.rule_id, f.origin_component) == dom_f
    ]
    # Always preserve strict severity ordering: Critical -> High -> Medium -> Low -> Informational
    filtered.sort(
        key=lambda f: (
            _SEV_ORDER.get(f.severity, 9),
            -len(f.evidence),
            f.rule_id,
        )
    )
    findings_count_lbl.value = f"Exibindo {min(len(filtered), 200)} de {len(filtered)} finding(s) (ordenado por severidade)"
    finding_row_containers.clear()
    sel_id = selected_finding_state.get("identity") or ""
    items: list[ft.Control] = []
    for idx, f in enumerate(filtered[:200]):
        fid = _finding_identity(f)
        row_skey = f"finding-row-{idx}"
        is_sel = bool(sel_id) and (fid == sel_id)
        if is_sel:
            selected_finding_state["scroll_key"] = row_skey
        hrs_lbl = _fmt_hours_short(f.estimated_hours_min, f.estimated_hours_max, f.hours_friendly)
        card = ft.Container(
            key=ft.ScrollKey(row_skey) if hasattr(ft, "ScrollKey") else row_skey,
            bgcolor=p.selected_bg if is_sel else p.bg_surface,
            border=ft.Border.all(2, p.accent_primary) if is_sel else ft.Border.all(1, p.border_subtle),
            border_radius=8,
            padding=10,
            ink=True,
            on_click=lambda _ev, _f=f, _sk=row_skey: _show_finding_detail(_f, _sk),
            content=ft.Row(
                spacing=10,
                controls=[
                    severity_badge(f.severity),
                    _domain_badge(f.rule_id, f.origin_component),
                    ft.Column(
                        spacing=2,
                        expand=True,
                        controls=[
                            ft.Text(f"{f.rule_id} — {f.title}", size=12, weight=ft.FontWeight.W_600, color=p.text_primary),
                            ft.Text(
                                f"{f.origin_component}  •  Projetos: {', '.join(f.affected_projects) or 'global'}  •  "
                                f"{len(f.evidence)} evidência(s)  •  {hrs_lbl}",
                                size=11,
                                color=p.text_muted,
                            ),
                        ],
                    ),
                ],
            ),
        )
        finding_row_containers[fid] = card
        items.append(card)
    findings_list.controls = items or [info_banner("Nenhum finding corresponde aos filtros selecionados.", "info")]
    page.update()


def build_findings_tab(*, _jump_to_code: Any, audit: Any, p: Any, page: Any, state: Any, tab_scroll_containers: Any) -> Any:
    """Tab 4: Explorador Interativo de Findings."""
    findings_list = ft.Column(spacing=8, scroll=ft.ScrollMode.ALWAYS, expand=True)
    tab_scroll_containers["findings"] = findings_list
    selected_finding_state: dict[str, str] = {"identity": "", "scroll_key": ""}
    finding_row_containers: dict[str, ft.Container] = {}

    def _finding_identity(f: FindingItemDTO) -> str:
        fid = str(getattr(f, "finding_id", "") or "").strip()
        if fid:
            return fid
        return f"{f.rule_id}|{f.origin_component}|{','.join(f.affected_projects or [])}|{f.title}"

    def _apply_finding_selection_styles() -> None:
        sel_id = selected_finding_state.get("identity") or ""
        for fid, card in finding_row_containers.items():
            is_sel = bool(sel_id) and (fid == sel_id)
            card.bgcolor = p.selected_bg if is_sel else p.bg_surface
            card.border = ft.Border.all(2, p.accent_primary) if is_sel else ft.Border.all(1, p.border_subtle)

    finding_detail_box = ft.Container(
        bgcolor=p.bg_elevated,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=10,
        padding=14,
        expand=True,
        content=ft.Text(
            "Selecione um finding à esquerda para ver evidências, esforço amigável e abrir o código-fonte na linha exata.",
            size=12,
            color=p.text_muted,
        ),
    )

    def _show_finding_detail(f: FindingItemDTO, scroll_key: str = "") -> None:
        return _show_finding_detail_impl(f, scroll_key, _apply_finding_selection_styles=_apply_finding_selection_styles, _finding_identity=_finding_identity, _jump_to_code=_jump_to_code, finding_detail_box=finding_detail_box, p=p, page=page, selected_finding_state=selected_finding_state)

    _SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    findings_domain_state = {"domain": "ALL"}
    findings_count_lbl = ft.Text("", size=11, color=p.text_muted)

    def _rebuild_findings_list(_e=None) -> None:
        return _rebuild_findings_list_impl(_e, _SEV_ORDER=_SEV_ORDER, _finding_identity=_finding_identity, _show_finding_detail=_show_finding_detail, finding_row_containers=finding_row_containers, findings_count_lbl=findings_count_lbl, findings_domain_state=findings_domain_state, findings_list=findings_list, p=p, page=page, selected_finding_state=selected_finding_state, state=state)

    domain_filter = ft.Dropdown(
        label="Natureza",
        dense=True,
        value="ALL",
        width=200,
        options=[
            ft.DropdownOption(key="ALL", text="Todas"),
            ft.DropdownOption(key="migration", text="Apenas Migração"),
            ft.DropdownOption(key="security", text="Apenas Segurança CWE"),
            ft.DropdownOption(key="compliance", text="Apenas MISRA / ISO CERT"),
            ft.DropdownOption(key="quality", text="Apenas Qualidade & AST"),
            ft.DropdownOption(key="abi", text="Apenas ABI / Build"),
        ],
        on_select=lambda e: (findings_domain_state.__setitem__("domain", e.control.value or "ALL"), _rebuild_findings_list()),
    )
    sev_filter = ft.Dropdown(
        label="Severidade",
        dense=True,
        value=state.filter_severity,
        width=150,
        options=[ft.DropdownOption(key=s, text=s) for s in ("ALL", "Critical", "High", "Medium", "Low", "Informational")],
        on_select=lambda e: (setattr(state, "filter_severity", e.control.value or "ALL"), _rebuild_findings_list()),
    )
    comp_filter = ft.Dropdown(
        label="Componente",
        dense=True,
        value=state.filter_component,
        width=210,
        options=[ft.DropdownOption(key="ALL", text="ALL")]
        + [ft.DropdownOption(key=c, text=c) for c in sorted(audit.by_component.keys())],
        on_select=lambda e: (setattr(state, "filter_component", e.control.value or "ALL"), _rebuild_findings_list()),
    )
    search_tf = ft.TextField(
        label="Buscar regra, projeto ou texto...",
        dense=True,
        value=state.filter_search,
        expand=True,
        border_color=p.border_subtle,
        on_change=lambda e: (setattr(state, "filter_search", e.control.value or ""), _rebuild_findings_list()),
    )
    _rebuild_findings_list()

    tab_findings = ft.Column(
        spacing=10,
        expand=True,
        controls=[
            ft.Row(spacing=10, controls=[domain_filter, sev_filter, comp_filter, search_tf]),
            findings_count_lbl,
            ft.Row(
                spacing=12,
                expand=True,
                vertical_alignment=ft.CrossAxisAlignment.STRETCH,
                controls=[
                    ft.Container(expand=3, content=findings_list),
                    ft.Container(expand=2, content=finding_detail_box),
                ],
            ),
        ],
    )
    return (selected_finding_state, tab_findings)
