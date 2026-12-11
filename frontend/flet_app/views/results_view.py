"""Interactive results explorer (Flet 1.x): Stack Summary, Folder Tree View Code Explorer, full-height layout, and direct links."""

from __future__ import annotations

import asyncio
from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import info_banner, kpi_card
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon, open_local_file, palette
from hermitcore.service import FindingItemDTO
from frontend.flet_app.views.results_domain_tabs import build_domain_tab as _build_domain_tab_impl
from frontend.flet_app.views.results_helpers import _classify_issue_domain, _domain_badge, _fmt_kpi_hours
from frontend.flet_app.views.results_qt_tab import build_qt_tab as _build_qt_tab_impl
from frontend.flet_app.views.results_code_explorer_tab import build_code_explorer_tab
from frontend.flet_app.views.results_findings_tab import build_findings_tab, build_tasks_tab
from frontend.flet_app.views.results_overview_tab import build_overview_tab, build_verdict_strip
from frontend.flet_app.views.results_reports_tab import build_patches_tab, build_reports_tab

__all__ = ['build_results_view', '_classify_issue_domain', '_domain_badge']


def _build_empty_audit_view(*, _open_existing_audit: Any, p: Any) -> Any:
    """Renderiza tela de estado vazio quando nenhuma auditoria está carregada."""
    return ft.Column(
        spacing=16,
        controls=[
            ft.Text("Resultados da Auditoria", size=22, weight=ft.FontWeight.BOLD, color=p.text_primary),
            info_banner(
                "Nenhuma auditoria carregada ainda. Execute uma 'Nova Auditoria' ou abra uma pasta `audit_*` existente.",
                "info",
            ),
            ft.FilledButton(
                content="Abrir Pasta de Auditoria Existente (audit_*)",
                icon=icon("FOLDER_OPEN"),
                on_click=_open_existing_audit,
            ),
        ],
    )


def _build_kpis_row(*, audit: Any, p: Any) -> Any:
    """Monta a faixa superior de KPIs da auditoria."""
    kpis = ft.Row(
        spacing=10,
        controls=[
            kpi_card("Projetos", str(audit.projects_count), p.accent_primary, "LAYERS"),
            kpi_card("Arquivos c/ Issues", str(len(audit.affected_files)), p.accent_warning if audit.affected_files else p.accent_success, "CODE"),
            kpi_card("Findings", str(audit.findings_total), p.accent_warning if audit.findings_total else p.accent_success, "BUG_REPORT"),
            kpi_card(
                "Critical / High",
                f"{audit.by_severity.get('Critical', 0)} / {audit.by_severity.get('High', 0)}",
                p.accent_danger if (audit.by_severity.get("Critical") or audit.by_severity.get("High")) else p.accent_success,
                "WARNING_AMBER",
            ),
            kpi_card("Esforço Provável", _fmt_kpi_hours(audit.total_estimated_hours_min, audit.total_estimated_hours_max), p.accent_primary, "SCHEDULE"),
        ],
    )
    return kpis


def _pop_nav_back_impl(_e, *, current_tab_state: Any, nav_back_stack: Any, page: Any, tab_scroll_containers: Any, tabs_ref: Any) -> Any:
    if not nav_back_stack:
        return
    entry = nav_back_stack.pop()
    target_idx = int(entry.get("tab_idx", 0))
    target_tab_id = str(entry.get("tab_id") or "")
    target_scroll_key = str(entry.get("scroll_key") or "")
    switch_fn = tabs_ref.get("switch")
    if callable(switch_fn):
        switch_fn(target_idx)
    elif "tabs" in tabs_ref:
        tabs_ref["tabs"].selected_index = target_idx
        current_tab_state["index"] = target_idx
        page.update()
    if target_scroll_key and target_tab_id:
        scroll_col = tab_scroll_containers.get(target_tab_id)
        if scroll_col is not None and hasattr(page, "run_task") and hasattr(scroll_col, "scroll_to"):
            async def _restore_origin_scroll(_col=scroll_col, _key=target_scroll_key) -> None:
                await asyncio.sleep(0.08)
                try:
                    await _col.scroll_to(scroll_key=_key, duration=150)
                except Exception:
                    pass

            try:
                page.run_task(_restore_origin_scroll)
            except Exception:
                pass


def _build_results_shell(*, _open_existing_audit: Any, _open_sandbox_verifier_dialog: Any, audit: Any, kpis: Any, p: Any, tabs: Any, verdict_strip: Any) -> Any:
    """Monta o cabeçalho principal e o layout raiz da ResultsView."""
    mig_desc = ""
    if audit.migration_profile:
        mp = audit.migration_profile
        mig_desc = f" | Perfil: {mp.get('source_language', 'auto')} ({mp.get('source_standard', 'auto')}) -> {mp.get('target_language', 'same')} ({mp.get('target_standard', 'auto')})"

    return ft.Column(
        expand=True,
        spacing=10,
        controls=[
            ft.Row(
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                controls=[
                    ft.Column(
                        spacing=2,
                        controls=[
                            ft.Text(f"Auditoria: {audit.audit_id}", size=19, weight=ft.FontWeight.BOLD, color=p.text_primary),
                            ft.Text(f"Raiz: {audit.root_path}{mig_desc}", size=11, color=p.text_muted),
                        ],
                    ),
                    ft.Row(
                        tight=True,
                        spacing=8,
                        controls=[
                            ft.OutlinedButton(
                                content="Validar com Clang/Compilador (Sandbox)",
                                icon=icon("VERIFIED_USER"),
                                on_click=_open_sandbox_verifier_dialog,
                            ),
                            ft.OutlinedButton(
                                content="Abrir Outra Auditoria",
                                icon=icon("FOLDER_OPEN"),
                                on_click=_open_existing_audit,
                            ),
                        ],
                    ),
                ],
            ),
            *verdict_strip,
            kpis,
            tabs,
        ],
    )


def build_results_view(
    page: ft.Page,
    state: AuditAppState,
    *,
    file_picker: ft.FilePicker,
    on_reload: Callable[[], None],
) -> ft.Control:
    """Build full-height Results dashboard with Stack Summary, Folder Tree Code Explorer, and direct links."""
    p = palette()
    audit = state.active_audit
    def _notify(msg: str) -> None:
        page.show_dialog(ft.SnackBar(content=ft.Text(msg)))
    def _open_file_action(path_str: str) -> None:
        ok, msg = open_local_file(path_str)
        if not ok:
            _notify(msg)
    async def _open_existing_audit(_e) -> None:
        chosen = await file_picker.get_directory_path(dialog_title="Selecionar pasta audit_*")
        if not chosen:
            return
        try:
            state.load_audit(chosen)
            on_reload()
        except Exception as exc:
            _notify(f"Erro ao abrir auditoria: {exc}")
    if audit is None:
        return _build_empty_audit_view(_open_existing_audit=_open_existing_audit, p=p)
    kpis = _build_kpis_row(audit=audit, p=p)
    tabs_ref: dict[str, object] = {}
    nav_back_stack: list[dict[str, object]] = []
    current_tab_state: dict[str, int] = {"index": 0}
    tab_index_by_id: dict[str, int] = {}
    tab_labels_by_idx: dict[int, str] = {}
    tab_scroll_containers: dict[str, ft.Column] = {}
    def _pop_nav_back(_e=None) -> None:
        return _pop_nav_back_impl(_e, current_tab_state=current_tab_state, nav_back_stack=nav_back_stack, page=page, tab_scroll_containers=tab_scroll_containers, tabs_ref=tabs_ref)
    verdict = audit.upgrade_verdict or {}

    _jump_to_code_holder: dict[str, Any] = {}
    def _jump_to_code_proxy(*args: Any, **kwargs: Any) -> Any:
        return _jump_to_code_holder["fn"](*args, **kwargs)

    verdict_strip = build_verdict_strip(p=p, verdict=verdict)
    sec_by_cid, tab_overview = build_overview_tab(_jump_to_code=_jump_to_code_proxy, audit=audit, p=p, verdict=verdict)
    _jump_to_code, tab_code = build_code_explorer_tab(_open_file_action=_open_file_action, _pop_nav_back=_pop_nav_back, audit=audit, current_tab_state=current_tab_state, nav_back_stack=nav_back_stack, p=p, page=page, sec_by_cid=sec_by_cid, state=state, tab_index_by_id=tab_index_by_id, tab_labels_by_idx=tab_labels_by_idx, tabs_ref=tabs_ref)
    _jump_to_code_holder["fn"] = _jump_to_code
    tab_tasks = build_tasks_tab(audit=audit, p=p)
    selected_finding_state, tab_findings = build_findings_tab(_jump_to_code=_jump_to_code, audit=audit, p=p, page=page, state=state, tab_scroll_containers=tab_scroll_containers)
    _open_sandbox_verifier_dialog, pdf_drawer, pdf_toggle_btn, tab_reports = build_reports_tab(_notify=_notify, _open_file_action=_open_file_action, audit=audit, p=p, page=page, state=state)
    tab_patches = build_patches_tab(_jump_to_code=_jump_to_code, _open_file_action=_open_file_action, _open_sandbox_verifier_dialog=_open_sandbox_verifier_dialog, audit=audit, p=p, page=page)

    def _build_domain_tab(
        sec_id: str,
        domain_findings: list[FindingItemDTO],
        title_txt: str,
        empty_txt: str,
    ) -> ft.Control:
        return _build_domain_tab_impl(
            sec_id,
            domain_findings,
            title_txt,
            empty_txt,
            p=p,
            sec_by_cid=sec_by_cid,
            jump_to_code=_jump_to_code,
        )

    quality_findings = [
        f for f in audit.findings if f.rule_id.startswith("QUAL-") or f.origin_component == "core.code_quality"
    ]
    security_findings = [
        f for f in audit.findings if _classify_issue_domain(f.rule_id, f.origin_component) == "security"
    ]
    tab_quality = _build_domain_tab(
        "core.code_quality",
        quality_findings,
        "Qualidade de Código & Complexidade (AST)",
        "Nenhum alerta de complexidade ciclomática, aninhamento profundo ou classe monolítica encontrado.",
    )
    tab_security = _build_domain_tab(
        "core.security_cwe",
        security_findings,
        "Segurança Estática (MITRE CWE)",
        "Nenhum padrão de vulnerabilidade CWE (CWE-78, CWE-120, CWE-134, CWE-416, CWE-190, CWE-327) detectado.",
    )

    def _build_qt_tab(qt_sec) -> tuple[ft.Control, int]:
        return _build_qt_tab_impl(
            qt_sec,
            page=page,
            p=p,
            jump_to_code=_jump_to_code,
            open_file_action=_open_file_action,
        )

    qt_sec_detected = sec_by_cid.get("plugin.qt")
    qt_tab_entry: list[tuple[str, str, ft.Tab, ft.Control]] = []
    if qt_sec_detected is not None:
        tab_qt, qt_units_cnt = _build_qt_tab(qt_sec_detected)
        if isinstance(tab_qt, ft.Column):
            tab_scroll_containers["qt"] = tab_qt
        qt_tab_entry.append(
            ("qt", "Qt Framework", ft.Tab(label=f"Qt Framework ({qt_units_cnt})", icon=icon("WIDGETS")), tab_qt)
        )

    tab_specs: list[tuple[str, str, ft.Tab, ft.Control]] = [
        ("overview", "Stack & Componentes", ft.Tab(label="Stack & Componentes", icon=icon("DASHBOARD")), tab_overview),
        ("findings", "Findings", ft.Tab(label=f"Findings ({audit.findings_total})", icon=icon("LIST_ALT")), tab_findings),
        ("code", "Arquivos & Código", ft.Tab(label=f"Arquivos & Código ({len(audit.affected_files)})", icon=icon("CODE")), tab_code),
        ("tasks", "Tarefas & Horas", ft.Tab(label=f"Tarefas & Horas ({len(audit.roadmap_tasks)})", icon=icon("SCHEDULE")), tab_tasks),
        ("quality", "Qualidade", ft.Tab(label=f"Qualidade ({len(quality_findings)})", icon=icon("SPEED")), tab_quality),
        ("security", "Segurança CWE", ft.Tab(label=f"Segurança CWE ({len(security_findings)})", icon=icon("SECURITY")), tab_security),
        *qt_tab_entry,
        ("patches", "Patches .diff", ft.Tab(label=f"Patches .diff ({audit.suggested_patch_files_count})", icon=icon("DIFFERENCE")), tab_patches),
        ("reports", "Relatórios (.md / HTML / PDF)", ft.Tab(label="Relatórios (.md / HTML / PDF)", icon=icon("DESCRIPTION")), tab_reports),
    ]
    tab_bodies: list[ft.Control] = []
    tab_headers: list[ft.Tab] = []
    for _tidx, (_tid, _tlbl, _thdr, _tbody) in enumerate(tab_specs):
        tab_index_by_id[_tid] = _tidx
        tab_labels_by_idx[_tidx] = _tlbl
        tab_headers.append(_thdr)
        tab_bodies.append(_tbody)

    tab_body_host = ft.Container(
        expand=True,
        padding=ft.Padding.only(top=10),
        content=tab_bodies[0],
    )

    def _switch_tab(idx: int) -> None:
        safe_idx = max(0, min(len(tab_bodies) - 1, int(idx)))
        current_tab_state["index"] = safe_idx
        tabs.selected_index = safe_idx
        tab_body_host.content = tab_bodies[safe_idx]
        page.update()

    def _on_tab_change(e) -> None:
        raw_idx = getattr(e.control, "selected_index", None)
        if raw_idx is None:
            raw_idx = getattr(e, "data", 0)
        try:
            idx = int(raw_idx)
        except (TypeError, ValueError):
            idx = 0
        if 0 <= idx < len(tab_bodies):
            current_tab_state["index"] = idx
            tab_body_host.content = tab_bodies[idx]
            page.update()

    tabs = ft.Tabs(
        length=len(tab_bodies),
        selected_index=0,
        animation_duration=0,
        on_change=_on_tab_change,
        expand=True,
        content=ft.Column(
            expand=True,
            spacing=0,
            controls=[
                ft.TabBar(tabs=tab_headers),
                tab_body_host,
            ],
        ),
    )
    tabs_ref["tabs"] = tabs
    tabs_ref["switch"] = _switch_tab
    tabs_ref["tab_index_by_id"] = tab_index_by_id
    tabs_ref["nav_back_stack"] = nav_back_stack
    tabs_ref["pop_nav_back"] = _pop_nav_back
    tabs_ref["tab_scroll_containers"] = tab_scroll_containers
    tabs_ref["selected_finding_state"] = selected_finding_state
    tabs_ref["pdf_drawer"] = pdf_drawer
    tabs_ref["pdf_toggle_btn"] = pdf_toggle_btn

    return _build_results_shell(_open_existing_audit=_open_existing_audit, _open_sandbox_verifier_dialog=_open_sandbox_verifier_dialog, audit=audit, kpis=kpis, p=p, tabs=tabs, verdict_strip=verdict_strip)
