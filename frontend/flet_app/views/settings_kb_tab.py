"""Aba de gestão de fontes de conhecimento (Knowledge Base Update Manager)."""

from __future__ import annotations

import asyncio
import queue
import threading
from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import info_banner, surface_card
from frontend.flet_app.kb_manager_bridge import apply_knowledge_update, check_all_knowledge_sources, check_knowledge_source, import_offline_knowledge_package, list_knowledge_sources_offline, rollback_knowledge_source
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon


def _run_kb_async_impl(
    worker_fn,
    on_done,
    busy_msg,
    *,
    kb_busy: Any,
    kb_feedback: Any,
    p: Any,
    page: Any,
) -> Any:
    if kb_busy["running"]:
        return
    kb_busy["running"] = True
    kb_feedback.controls = [
        ft.Row(
            spacing=8,
            controls=[
                ft.ProgressRing(width=16, height=16, stroke_width=2),
                ft.Text(busy_msg, size=12, color=p.accent_primary),
            ],
        )
    ]
    page.update()
    res_q: queue.Queue[tuple[str, Any]] = queue.Queue()

    def _bg() -> None:
        try:
            res_q.put(("ok", worker_fn()))
        except Exception as exc:
            res_q.put(("err", str(exc)))

    async def _poll() -> None:
        while True:
            try:
                kind, payload = res_q.get_nowait()
                break
            except queue.Empty:
                await asyncio.sleep(0.12)
        kb_busy["running"] = False
        on_done(kind, payload)
        page.update()

    threading.Thread(target=_bg, daemon=True).start()
    page.run_task(_poll)


def _open_kb_preview_dialog_impl(
    card,
    preview,
    *,
    _render_kb_cards: Any,
    _run_kb_async: Any,
    p: Any,
    page: Any,
) -> Any:
    sid = str(card.get("source_id") or "")
    has_changes = bool(preview.get("has_changes"))
    changes = preview.get("changes") or []
    lic_note = str(preview.get("license_notice") or "")
    is_draft = bool(preview.get("is_draft_non_normative"))
    rinfo = preview.get("remote_info")

    dlg_status = ft.Column(spacing=6)
    btn_install = ft.FilledButton(
        content="Confirmar e Instalar (Validar SHA-256)",
        icon=icon("DOWNLOAD_DONE"),
        bgcolor=p.accent_primary,
        color="#FFFFFF",
        disabled=(not has_changes) or (sid == "sei_cert"),
    )

    def _close_dlg(_ev=None) -> None:
        dlg.open = False
        page.update()

    def _do_install(_ev=None) -> None:
        btn_install.disabled = True
        dlg_status.controls = [
            ft.Row(
                spacing=8,
                controls=[
                    ft.ProgressRing(width=16, height=16, stroke_width=2),
                    ft.Text("Baixando em staging, validando schema/SHA-256 e gravando snapshot imutável...", size=11, color=p.accent_primary),
                ],
            )
        ]
        page.update()

        def _after_install(kind: str, payload: Any) -> None:
            if kind == "err":
                dlg_status.controls = [info_banner(f"Erro na instalação: {payload}", "error")]
                btn_install.disabled = False
                return
            tx = payload if isinstance(payload, dict) else {}
            if tx.get("success"):
                steps_txt = "\n".join(f"• {s}" for s in (tx.get("steps_completed") or []))
                dlg_status.controls = [
                    info_banner(
                        f"Snapshot '{tx.get('snapshot_id')}' ativado com SHA-256 verificado! Versão anterior preservada.",
                        "success",
                    ),
                    ft.Text(steps_txt, size=11, color=p.text_muted, selectable=True),
                ]
                _render_kb_cards()
            else:
                dlg_status.controls = [
                    info_banner("Validação falhou (snapshot anterior preservado): " + "; ".join(tx.get("errors") or []), "error")
                ]
                btn_install.disabled = False

        _run_kb_async(
            lambda: apply_knowledge_update(sid, rinfo),
            _after_install,
            f"Atualizando {card.get('display_name')} (etapas 4–7)...",
        )

    btn_install.on_click = _do_install
    body_items: list[ft.Control] = [
        ft.Text(
            f"Local: {preview.get('local_version') or '-'}  →  Remoto: {preview.get('remote_version') or preview.get('remote_commit_sha', '')[:12] or '-'}",
            size=12,
            weight=ft.FontWeight.BOLD,
            color=p.text_primary,
        ),
        ft.Column(
            spacing=3,
            controls=[ft.Text(f"• {c}", size=12, color=p.text_primary) for c in changes],
        ),
    ]
    if is_draft:
        body_items.append(
            info_banner(
                "Rascunho público WG21 — identificado explicitamente como draft não-normativo (não é publicação oficial ISO).",
                "warning",
            )
        )
    if lic_note:
        body_items.append(ft.Text(lic_note, size=11, color=p.text_muted))
    body_items.append(dlg_status)

    dlg = ft.AlertDialog(
        modal=True,
        title=ft.Text(f"Pré-visualização — {card.get('display_name')}", size=16, weight=ft.FontWeight.BOLD),
        content=ft.Container(
            width=540,
            content=ft.Column(tight=True, spacing=10, scroll=ft.ScrollMode.AUTO, controls=body_items),
        ),
        actions=[
            ft.OutlinedButton(content="Fechar", on_click=_close_dlg),
            btn_install,
        ],
    )
    page.show_dialog(dlg)


def _render_kb_cards_impl(
    cards_data,
    *,
    _TRANSPORT_LABELS: Any,
    _kb_status_pill: Any,
    _on_check_single: Any,
    _on_import_offline: Any,
    _on_rollback: Any,
    kb_cards_col: Any,
    kb_footer_lbl: Any,
    p: Any,
    state: Any,
) -> Any:
    cards = cards_data if cards_data is not None else list_knowledge_sources_offline()
    last_times = [str(c.get("last_checked_at") or "") for c in cards if c.get("last_checked_at")]
    last_str = max(last_times) if last_times else "ainda não verificado (modo 100% offline)"
    kb_footer_lbl.value = f"Última verificação: {last_str}  •  {len(cards)} fontes registradas"

    rendered: list[ft.Control] = []
    for c in cards:
        sid = str(c.get("source_id") or "")
        dname = str(c.get("display_name") or sid)
        st_code = str(c.get("status_code") or "not_checked")
        st_label = str(c.get("status_label") or "Offline (não verificado)")
        tr_lbl = _TRANSPORT_LABELS.get(str(c.get("transport") or ""), str(c.get("transport") or ""))
        rem_line = ""
        if c.get("remote_version") or c.get("remote_commit_sha"):
            rem_id = c.get("remote_version") or str(c.get("remote_commit_sha") or "")[:12]
            rem_schema = f" · Schema {c['remote_schema']}" if c.get("remote_schema") else ""
            rem_line = f"Remoto: {rem_id}{rem_schema}"
        elif c.get("remote_summary"):
            rem_line = str(c.get("remote_summary"))

        snaps_cnt = int(c.get("snapshots_count", 0) or 0)
        origin_txt = f"origem: {c.get('local_origin', 'builtin')}" + (f" · {snaps_cnt} snapshot(s) local(is)" if snaps_cnt else "")

        async def _imp_handler(_ev, _sid=sid, _dn=dname) -> None:
            await _on_import_offline(_sid, _dn)

        rendered.append(
            ft.Container(
                bgcolor=p.bg_elevated,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=10,
                padding=14,
                content=ft.Column(
                    spacing=6,
                    controls=[
                        ft.Row(
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            controls=[
                                ft.Row(
                                    spacing=8,
                                    controls=[
                                        ft.Text(dname, size=15, weight=ft.FontWeight.BOLD, color=p.text_primary),
                                        ft.Container(
                                            bgcolor=p.bg_surface,
                                            border=ft.Border.all(1, p.border_subtle),
                                            border_radius=999,
                                            padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                                            content=ft.Text(tr_lbl, size=10, color=p.text_muted),
                                        ),
                                    ],
                                ),
                                _kb_status_pill(st_code, st_label),
                            ],
                        ),
                        ft.Text(str(c.get("detail_line") or ""), size=12, color=p.text_primary),
                        *(
                            [ft.Text(rem_line, size=11, weight=ft.FontWeight.W_600, color=p.accent_primary)]
                            if rem_line
                            else []
                        ),
                        *(
                            [ft.Text(f"Erro: {c.get('error')}", size=11, color=p.accent_danger)]
                            if c.get("error")
                            else []
                        ),
                        ft.Text(
                            f"{origin_txt}  •  SHA-256: {str(c.get('local_sha256') or 'n/d')[:14]}",
                            size=10,
                            color=p.text_muted,
                        ),
                        ft.Row(
                            wrap=True,
                            spacing=8,
                            controls=[
                                ft.FilledButton(
                                    content=str(c.get("action_label") or "Verificar atualizações"),
                                    icon=icon("SYNC"),
                                    disabled=not state.kb_auto_update_enabled,
                                    tooltip=(
                                        "Consultar fonte remota oficial (pré-visualização obrigatória antes de instalar)"
                                        if state.kb_auto_update_enabled
                                        else "Desativado por padrão (modo offline) — ative 'Atualizações automáticas' acima ou use 'Importar offline'"
                                    ),
                                    bgcolor=p.accent_primary if (st_code == "update_available" and state.kb_auto_update_enabled) else p.bg_surface,
                                    color="#FFFFFF" if (st_code == "update_available" and state.kb_auto_update_enabled) else p.text_primary,
                                    on_click=lambda _e, _sid=sid, _dn=dname: _on_check_single(_sid, _dn),
                                ),
                                ft.OutlinedButton(
                                    content="Importar offline",
                                    icon=icon("UPLOAD_FILE"),
                                    on_click=_imp_handler,
                                ),
                                ft.OutlinedButton(
                                    content="Reverter snapshot",
                                    icon=icon("HISTORY"),
                                    disabled=snaps_cnt == 0,
                                    on_click=lambda _e, _sid=sid, _dn=dname: _on_rollback(_sid, _dn),
                                ),
                            ],
                        ),
                    ],
                ),
            )
        )
    kb_cards_col.controls = rendered


def build_kb_sources_tab(
    *,
    page: ft.Page,
    state: AuditAppState,
    file_picker: ft.FilePicker,
    p: Any,
) -> ft.Control:
    """Aba de Fontes de Conhecimento (Knowledge Base Update Manager)."""
    kb_feedback = ft.Column(spacing=6)
    kb_cards_col = ft.Column(spacing=10)
    kb_footer_lbl = ft.Text("", size=11, color=p.text_muted)
    kb_busy = {"running": False}

    _TRANSPORT_LABELS = {
        "official_download": "Download Oficial",
        "rss_atom": "RSS / Metadados + WG21 Draft",
        "git_or_github_api": "Commit SHA (GitHub)",
        "rest_api": "REST API (OSV / KEV)",
    }

    def _kb_status_pill(status_code: str, status_label: str) -> ft.Control:
        style_map = {
            "up_to_date": (p.accent_success, "CHECK_CIRCLE"),
            "update_available": (p.accent_warning, "SYSTEM_UPDATE_ALT"),
            "draft_in_development": ("#38BDF8", "NEW_RELEASES"),
            "error": (p.accent_danger, "ERROR_OUTLINE"),
            "not_checked": (p.text_muted, "CLOUD_OFF"),
        }
        col, ic_name = style_map.get(status_code, (p.text_muted, "CLOUD_OFF"))
        return ft.Container(
            bgcolor=p.bg_elevated,
            border=ft.Border.all(1, col),
            border_radius=999,
            padding=ft.Padding.symmetric(horizontal=9, vertical=3),
            content=ft.Row(
                tight=True,
                spacing=5,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.Icon(icon(ic_name), size=13, color=col),
                    ft.Text(status_label, size=11, weight=ft.FontWeight.BOLD, color=col),
                ],
            ),
        )

    def _run_kb_async(worker_fn: Callable[[], Any], on_done: Callable[[str, Any], None], busy_msg: str) -> None:
        return _run_kb_async_impl(worker_fn, on_done, busy_msg, kb_busy=kb_busy, kb_feedback=kb_feedback, p=p, page=page)

    def _open_kb_preview_dialog(card: dict[str, Any], preview: dict[str, Any]) -> None:
        return _open_kb_preview_dialog_impl(card, preview, _render_kb_cards=_render_kb_cards, _run_kb_async=_run_kb_async, p=p, page=page)

    def _on_check_single(source_id: str, display_name: str) -> None:
        if not state.kb_auto_update_enabled:
            kb_feedback.controls = [
                info_banner(
                    "Atualizações automáticas/online estão DESATIVADAS por padrão (modo offline). "
                    "Ative a opção acima ou use 'Importar offline' para carregar um pacote local.",
                    "warning",
                )
            ]
            page.update()
            return

        def _done(kind: str, payload: Any) -> None:
            if kind == "err":
                kb_feedback.controls = [info_banner(f"Erro ao verificar {display_name}: {payload}", "error")]
                return
            card, preview = payload
            kb_feedback.controls = [
                info_banner(f"{display_name}: {card.get('status_label')}", "success" if card.get("status_code") != "error" else "error")
            ]
            _render_kb_cards()
            _open_kb_preview_dialog(card, preview)

        _run_kb_async(
            lambda: check_knowledge_source(source_id),
            _done,
            f"Consultando versão/status remoto de {display_name}...",
        )

    def _on_check_all(_e=None) -> None:
        if not state.kb_auto_update_enabled:
            kb_feedback.controls = [
                info_banner(
                    "Atualizações automáticas/online estão DESATIVADAS por padrão (modo offline). "
                    "Ative o interruptor acima para autorizar consultas de rede às fontes oficiais.",
                    "warning",
                )
            ]
            page.update()
            return

        def _done(kind: str, payload: Any) -> None:
            if kind == "err":
                kb_feedback.controls = [info_banner(f"Erro ao verificar fontes: {payload}", "error")]
                return
            kb_feedback.controls = [info_banner("Verificação de todas as fontes concluída.", "success")]
            _render_kb_cards(payload)

        _run_kb_async(check_all_knowledge_sources, _done, "Verificando todas as fontes de conhecimento...")

    async def _on_import_offline(source_id: str, display_name: str) -> None:
        picked = await file_picker.pick_files(
            dialog_title=f"Importar pacote offline para {display_name}",
            allow_multiple=False,
        )
        if not picked:
            return
        fpath = picked[0].path
        if not fpath:
            return

        def _done(kind: str, payload: Any) -> None:
            if kind == "err":
                kb_feedback.controls = [info_banner(f"Erro na importação offline: {payload}", "error")]
                return
            tx = payload if isinstance(payload, dict) else {}
            if tx.get("success"):
                kb_feedback.controls = [
                    info_banner(
                        f"{display_name}: pacote offline validado (SHA-256 OK) e ativado em '{tx.get('snapshot_id')}'.",
                        "success",
                    )
                ]
                _render_kb_cards()
            else:
                kb_feedback.controls = [
                    info_banner("Importação rejeitada: " + "; ".join(tx.get("errors") or []), "error")
                ]

        _run_kb_async(
            lambda: import_offline_knowledge_package(source_id, fpath),
            _done,
            f"Validando e importando pacote offline para {display_name}...",
        )

    def _on_rollback(source_id: str, display_name: str) -> None:
        res = rollback_knowledge_source(source_id)
        if res.get("success"):
            kb_feedback.controls = [
                info_banner(f"{display_name}: revertido para '{res.get('snapshot_id')}'.", "success")
            ]
        else:
            kb_feedback.controls = [
                info_banner(f"Não foi possível reverter {display_name}: " + "; ".join(res.get("errors") or []), "warning")
            ]
        _render_kb_cards()
        page.update()

    def _render_kb_cards(cards_data: list[dict[str, Any]] | None = None) -> None:
        return _render_kb_cards_impl(cards_data, _TRANSPORT_LABELS=_TRANSPORT_LABELS, _kb_status_pill=_kb_status_pill, _on_check_single=_on_check_single, _on_import_offline=_on_import_offline, _on_rollback=_on_rollback, kb_cards_col=kb_cards_col, kb_footer_lbl=kb_footer_lbl, p=p, state=state)

    kb_check_all_btn = ft.FilledButton(
        content="Verificar todas as fontes",
        icon=icon("REFRESH"),
        disabled=not state.kb_auto_update_enabled,
        tooltip=(
            "Consultar versão/status de todas as fontes configuradas"
            if state.kb_auto_update_enabled
            else "Desativado por padrão (modo offline) — ative o interruptor acima para consultar a rede"
        ),
        bgcolor=p.accent_primary,
        color="#FFFFFF",
        on_click=_on_check_all,
    )

    def _on_toggle_kb_auto(e) -> None:
        state.kb_auto_update_enabled = bool(e.control.value)
        state.save_app_settings()
        kb_check_all_btn.disabled = not state.kb_auto_update_enabled
        kb_check_all_btn.tooltip = (
            "Consultar versão/status de todas as fontes configuradas"
            if state.kb_auto_update_enabled
            else "Desativado por padrão (modo offline) — ative o interruptor acima para consultar a rede"
        )
        kb_feedback.controls = [
            info_banner(
                "Atualizações automáticas/online da Base de Conhecimento ATIVADAS. "
                "Nenhuma alteração é aplicada sem pré-visualização, validação SHA-256 e snapshot de rollback."
                if state.kb_auto_update_enabled
                else "Atualizações automáticas/online DESATIVADAS (modo 100% offline). "
                "Importação manual de pacotes offline e rollback de snapshots continuam disponíveis.",
                "warning" if state.kb_auto_update_enabled else "info",
            )
        ]
        _render_kb_cards()
        page.update()

    kb_auto_update_card = surface_card(
        "Política de Atualização da Base de Conhecimento",
        subtitle="Padrão de fábrica: DESATIVADO (100% offline até autorização explícita do usuário).",
        content=ft.Column(
            spacing=8,
            controls=[
                ft.Switch(
                    label="Permitir atualizações automáticas / consultas online da Base de Conhecimento",
                    value=bool(state.kb_auto_update_enabled),
                    on_change=_on_toggle_kb_auto,
                ),
                info_banner(
                    "ATENÇÃO (Privacidade, Modo Offline e Reprodutibilidade): esta opção vem DESATIVADA por padrão "
                    "para impedir qualquer acesso externo inesperado e manter o catálogo congelado entre auditorias. "
                    "Ao ativar, o gerenciador externo (tools/kb_manager, isolado do núcleo offline) poderá consultar "
                    "APIs/RSS/GitHub oficiais. Toda atualização exige pré-visualização, validação de schema/SHA-256 "
                    "e preserva a versão anterior em snapshot imutável para rollback.",
                    "warning",
                ),
            ],
        ),
    )

    _render_kb_cards()

    tab_kb_sources = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=12,
        controls=[
            kb_auto_update_card,
            kb_feedback,
            kb_cards_col,
            ft.Container(
                bgcolor=p.bg_surface,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=10,
                padding=12,
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        kb_footer_lbl,
                        kb_check_all_btn,
                    ],
                ),
            ),
        ],
    )
    return tab_kb_sources
