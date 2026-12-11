"""Aba do editor seguro de regras nativas e customizadas."""

from __future__ import annotations

from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import info_banner, severity_badge
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon
from hermitcore.service import RuleCatalogEntryDTO

_VALID_SEVS = ("Critical", "High", "Medium", "Low", "Informational")


def _open_edit_rule_dialog_impl(
    rule,
    *,
    _render_rules_list: Any,
    p: Any,
    page: Any,
    rule_feedback: Any,
    rules_cache: Any,
    state: Any,
) -> Any:
    try:
        name_tf = ft.TextField(
            label="Nome de Identificação da Regra",
            value=rule.display_name,
            helper=f"Nome original: {rule.default_title}",
            multiline=True,
            min_lines=1,
            max_lines=3,
            width=520,
        )
        sev_dd = ft.Dropdown(
            label="Severidade Efetiva",
            value=rule.effective_severity,
            width=220,
            options=[ft.DropdownOption(key=s, text=s) for s in _VALID_SEVS],
        )
        en_sw = ft.Switch(label="Regra ativa nas auditorias", value=rule.enabled)
        why_tf = ft.TextField(
            label="Descrição / Por que isso é um problema?",
            value=rule.why_problem or "",
            multiline=True,
            min_lines=3,
            max_lines=5,
            width=520,
        )
        rec_tf = ft.TextField(
            label="Recomendação de Correção",
            value=rule.recommendation or "",
            multiline=True,
            min_lines=2,
            max_lines=4,
            width=520,
        )
        just_tf = ft.TextField(
            label="Justificativa da Customização (auditoria / rastreabilidade)",
            value=rule.justification,
            multiline=True,
            min_lines=2,
            max_lines=3,
            width=520,
        )
        pat_tf: ft.TextField | None = None
        ext_tf: ft.TextField | None = None
        custom_edit_controls: list[ft.Control] = []
        if rule.is_custom:
            pat_tf = ft.TextField(
                label="Padrão Regex",
                value=rule.pattern or "",
                width=520,
            )
            ext_tf = ft.TextField(
                label="Extensões Alvo",
                value=", ".join(rule.applicable_extensions or [".c", ".cpp", ".h", ".hpp"]),
                width=520,
            )
            custom_edit_controls = [pat_tf, ext_tf]

        dlg_err = ft.Text("", size=12, color=p.accent_danger)

        def _confirm_edit(_e) -> None:
            try:
                if rule.is_custom and pat_tf is not None and ext_tf is not None:
                    ok, msg, updated = state.save_custom_rule(
                        {
                            "rule_id": rule.rule_id,
                            "title": str(name_tf.value or ""),
                            "pattern": str(pat_tf.value or ""),
                            "severity": str(sev_dd.value or rule.default_severity),
                            "category": rule.category or "cpp_compatibility",
                            "applicable_extensions": str(ext_tf.value or ".c,.cpp,.h,.hpp"),
                            "why_problem": str(why_tf.value or ""),
                            "recommendation": str(rec_tf.value or ""),
                            "justification": str(just_tf.value or ""),
                            "enabled": bool(en_sw.value),
                        }
                    )
                else:
                    ok, msg, updated = state.save_rule_override(
                        rule.rule_id,
                        enabled=bool(en_sw.value),
                        severity_override=str(sev_dd.value or rule.default_severity),
                        display_name=str(name_tf.value or ""),
                        justification=str(just_tf.value or ""),
                        why_problem=str(why_tf.value or ""),
                        recommendation=str(rec_tf.value or ""),
                    )
                if not ok:
                    dlg_err.value = msg
                    page.update()
                    return
                rules_cache["items"] = updated
                page.pop_dialog()
                rule_feedback.controls = [info_banner(msg, "success")]
                _render_rules_list()
                page.update()
            except Exception as exc:
                dlg_err.value = f"Erro ao salvar regra: {exc}"
                page.update()

        def _restore_one(_e) -> None:
            rules_cache["items"] = state.reset_rule_override(rule.rule_id)
            page.pop_dialog()
            rule_feedback.controls = [info_banner(f"Regra '{rule.rule_id}' restaurada para o padrão original.", "info")]
            _render_rules_list()
            page.update()

        def _delete_custom(_e) -> None:
            rules_cache["items"] = state.delete_custom_rule(rule.rule_id)
            page.pop_dialog()
            rule_feedback.controls = [info_banner(f"Regra customizada '{rule.rule_id}' removida.", "warning")]
            _render_rules_list()
            page.update()

        actions: list[ft.Control] = [
            ft.TextButton(content="Cancelar", on_click=lambda _: (page.pop_dialog(), page.update())),
        ]
        if rule.is_custom:
            actions.append(
                ft.OutlinedButton(content="Excluir Regra", icon=icon("DELETE"), on_click=_delete_custom)
            )
        elif rule.is_modified:
            actions.append(
                ft.OutlinedButton(content="Restaurar Padrão", icon=icon("REFRESH"), on_click=_restore_one)
            )
        actions.append(
            ft.FilledButton(
                content="Salvar",
                icon=icon("SAVE"),
                bgcolor=p.accent_primary,
                color="#FFFFFF",
                on_click=_confirm_edit,
            )
        )

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text(f"Editar Regra: {rule.rule_id}", size=16, weight=ft.FontWeight.BOLD),
            content=ft.Container(
                width=560,
                content=ft.Column(
                    tight=True,
                    spacing=10,
                    scroll=ft.ScrollMode.AUTO,
                    controls=[
                        ft.Text(
                            f"Origem: {rule.origin}  •  Categoria: {rule.category}"
                            + (f"  •  Ref.: {rule.standard_ref}" if rule.standard_ref else ""),
                            size=11,
                            color=p.accent_primary,
                        ),
                        name_tf,
                        ft.Row(spacing=16, controls=[sev_dd, en_sw]),
                        *custom_edit_controls,
                        why_tf,
                        rec_tf,
                        just_tf,
                        dlg_err,
                    ],
                ),
            ),
            actions=actions,
        )
        page.show_dialog(dlg)
        page.update()
    except Exception as exc:
        rule_feedback.controls = [info_banner(f"Não foi possível abrir o editor da regra '{rule.rule_id}': {exc}", "error")]
        page.update()


def _open_new_custom_rule_dialog_impl(
    _e,
    *,
    _render_rules_list: Any,
    p: Any,
    page: Any,
    rule_feedback: Any,
    rules_cache: Any,
    state: Any,
) -> Any:
    try:
        id_tf = ft.TextField(label="ID Único da Regra (prefixo CUSTOM- automático)", hint_text="Ex.: CUSTOM-BAN-LEGACY-LOG", width=520)
        title_tf = ft.TextField(label="Nome da Regra", hint_text="Ex.: Proibir uso de LegacyLog() fora do módulo core", width=520)
        pat_tf = ft.TextField(label="Padrão Regex", hint_text=r"Ex.: \bLegacyLog\s*\(", width=520)
        sev_dd = ft.Dropdown(
            label="Severidade",
            value="Medium",
            width=200,
            options=[ft.DropdownOption(key=s, text=s) for s in _VALID_SEVS],
        )
        ext_tf = ft.TextField(label="Extensões Alvo", value=".c, .cc, .cpp, .cxx, .h, .hpp", width=300)
        why_tf = ft.TextField(
            label="Por que isso é um problema? (exibido no botão '+ Por quê?')",
            multiline=True,
            min_lines=2,
            max_lines=3,
            width=520,
        )
        rec_tf = ft.TextField(label="Recomendação de Correção", width=520)
        err_lbl = ft.Text("", size=12, color=p.accent_danger)

        def _create_rule(_ev) -> None:
            try:
                ok, msg, updated = state.save_custom_rule(
                    {
                        "rule_id": id_tf.value or "",
                        "title": title_tf.value or "",
                        "pattern": pat_tf.value or "",
                        "severity": sev_dd.value or "Medium",
                        "applicable_extensions": ext_tf.value or ".c,.cpp,.h,.hpp",
                        "why_problem": why_tf.value or "",
                        "recommendation": rec_tf.value or "",
                        "enabled": True,
                    }
                )
                if not ok:
                    err_lbl.value = msg
                    page.update()
                    return
                rules_cache["items"] = updated
                page.pop_dialog()
                rule_feedback.controls = [info_banner(msg, "success")]
                _render_rules_list()
                page.update()
            except Exception as exc:
                err_lbl.value = f"Erro ao criar regra: {exc}"
                page.update()

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("Nova Regra Customizada", size=16, weight=ft.FontWeight.BOLD),
            content=ft.Container(
                width=560,
                content=ft.Column(
                    tight=True,
                    spacing=8,
                    scroll=ft.ScrollMode.AUTO,
                    controls=[id_tf, title_tf, pat_tf, ft.Row(spacing=12, controls=[sev_dd, ext_tf]), why_tf, rec_tf, err_lbl],
                ),
            ),
            actions=[
                ft.TextButton(content="Cancelar", on_click=lambda _: (page.pop_dialog(), page.update())),
                ft.FilledButton(
                    content="Salvar Regra",
                    icon=icon("ADD"),
                    bgcolor=p.accent_primary,
                    color="#FFFFFF",
                    on_click=_create_rule,
                ),
            ],
        )
        page.show_dialog(dlg)
        page.update()
    except Exception as exc:
        rule_feedback.controls = [info_banner(f"Não foi possível abrir o diálogo de nova regra: {exc}", "error")]
        page.update()


def _render_rules_list_impl(
    *,
    _open_edit_rule_dialog: Any,
    _render_rules_list: Any,
    p: Any,
    page: Any,
    rule_feedback: Any,
    rule_origin_dd: Any,
    rule_search_tf: Any,
    rules_cache: Any,
    rules_count_lbl: Any,
    rules_list_col: Any,
    state: Any,
) -> Any:
    q = (rule_search_tf.value or "").strip().lower()
    orig_f = rule_origin_dd.value or "TODAS"
    all_r = rules_cache["items"]
    filtered: list[RuleCatalogEntryDTO] = []
    for r in all_r:
        if orig_f == "__MODIFIED__" and not r.is_modified:
            continue
        elif orig_f not in ("TODAS", "__MODIFIED__") and r.origin != orig_f:
            continue
        if q:
            hay = f"{r.rule_id} {r.display_name} {r.default_title} {r.origin} {r.category} {r.standard_ref}".lower()
            if q not in hay:
                continue
        filtered.append(r)

    mod_cnt = sum(1 for r in all_r if r.is_modified)
    rules_count_lbl.value = f"Exibindo {len(filtered)} de {len(all_r)} regra(s)  •  {mod_cnt} customizada(s)/modificada(s)"

    cards: list[ft.Control] = []
    for r in filtered:
        def _quick_toggle(e, _r=r) -> None:
            ok, msg, updated = state.save_rule_override(
                _r.rule_id,
                enabled=bool(e.control.value),
                severity_override=_r.effective_severity,
                display_name=_r.display_name,
                justification=_r.justification,
                why_problem=_r.why_problem,
                recommendation=_r.recommendation,
            )
            if ok:
                rules_cache["items"] = updated
                rule_feedback.controls = [info_banner(msg, "info")]
                _render_rules_list()
                page.update()

        def _quick_sev(e, _r=r) -> None:
            new_sev = str(e.control.value or _r.effective_severity)
            ok, msg, updated = state.save_rule_override(
                _r.rule_id,
                enabled=_r.enabled,
                severity_override=new_sev,
                display_name=_r.display_name,
                justification=_r.justification,
                why_problem=_r.why_problem,
                recommendation=_r.recommendation,
            )
            if ok:
                rules_cache["items"] = updated
                rule_feedback.controls = [info_banner(msg, "info")]
                _render_rules_list()
                page.update()

        tag_text = f"{r.origin}  •  {r.rule_id}"
        if r.standard_ref:
            tag_text += f"  •  {r.standard_ref}"
        status_chip = (
            ft.Container(
                bgcolor=p.bg_surface,
                border=ft.Border.all(1, p.accent_warning if not r.is_custom else p.accent_success),
                border_radius=999,
                padding=ft.Padding.symmetric(horizontal=7, vertical=2),
                content=ft.Text(
                    "Customizada" if r.is_custom else "Editada",
                    size=10,
                    weight=ft.FontWeight.W_600,
                    color=p.accent_success if r.is_custom else p.accent_warning,
                ),
            )
            if r.is_modified
            else None
        )

        cards.append(
            ft.Container(
                bgcolor=p.bg_elevated,
                border=ft.Border.all(1, p.accent_primary if r.is_modified else p.border_subtle),
                border_radius=8,
                padding=10,
                opacity=1.0 if r.enabled else 0.58,
                content=ft.Row(
                    spacing=10,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        ft.Switch(value=r.enabled, on_change=_quick_toggle),
                        ft.Column(
                            spacing=2,
                            expand=True,
                            controls=[
                                ft.Row(
                                    spacing=8,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                    controls=[
                                        severity_badge(r.effective_severity),
                                        ft.Text(
                                            r.display_name,
                                            size=13,
                                            weight=ft.FontWeight.W_600,
                                            color=p.text_primary,
                                            expand=True,
                                        ),
                                        *([status_chip] if status_chip is not None else []),
                                    ],
                                ),
                                ft.Text(tag_text, size=11, color=p.accent_primary),
                                ft.Text(
                                    (r.why_problem[:180] + "…") if len(r.why_problem) > 180 else r.why_problem,
                                    size=11,
                                    color=p.text_muted,
                                ),
                            ],
                        ),
                        ft.Dropdown(
                            value=r.effective_severity,
                            width=140,
                            dense=True,
                            options=[ft.DropdownOption(key=s, text=s) for s in _VALID_SEVS],
                            on_select=_quick_sev,
                        ),
                        ft.OutlinedButton(
                            content="Editar",
                            icon=icon("TUNE"),
                            on_click=lambda _ev, _r=r: _open_edit_rule_dialog(_r),
                        ),
                    ],
                ),
            )
        )
    rules_list_col.controls = cards or [info_banner("Nenhuma regra corresponde ao filtro atual.", "info")]


def build_rules_editor_tab(
    *,
    page: ft.Page,
    state: AuditAppState,
    p: Any,
) -> tuple[ft.Control, Callable[[], None]]:
    """Aba do Editor Seguro de Regras e Regras Customizadas."""
    rule_feedback = ft.Column(spacing=6)
    rules_list_col = ft.Column(scroll=ft.ScrollMode.ALWAYS, expand=True, spacing=8)
    rules_count_lbl = ft.Text("", size=12, color=p.text_muted)

    rule_search_tf = ft.TextField(
        hint_text="Buscar regra por ID, nome, categoria ou padrão ISO/MISRA...",
        dense=True,
        expand=True,
        border_color=p.border_subtle,
    )
    rule_origin_dd = ft.Dropdown(
        label="Grupo / Categoria",
        value="TODAS",
        width=220,
        dense=True,
        options=[
            ft.DropdownOption(key="TODAS", text="Todas as Regras"),
            ft.DropdownOption(key="Linguagem C++", text="Linguagem C++"),
            ft.DropdownOption(key="Linguagem C", text="Linguagem C"),
            ft.DropdownOption(key="MISRA / ISO CERT", text="MISRA / ISO CERT"),
            ft.DropdownOption(key="Portabilidade x64", text="Portabilidade x64"),
            ft.DropdownOption(key="Build & Projeto", text="Build & Projeto"),
            ft.DropdownOption(key="Customizada", text="Customizadas"),
            ft.DropdownOption(key="__MODIFIED__", text="Apenas Modificadas"),
        ],
    )

    rules_cache: dict[str, list[RuleCatalogEntryDTO]] = {"items": state.list_rules()}

    def _open_edit_rule_dialog(rule: RuleCatalogEntryDTO) -> None:
        return _open_edit_rule_dialog_impl(rule, _render_rules_list=_render_rules_list, p=p, page=page, rule_feedback=rule_feedback, rules_cache=rules_cache, state=state)

    def _open_new_custom_rule_dialog(_e) -> None:
        return _open_new_custom_rule_dialog_impl(_e, _render_rules_list=_render_rules_list, p=p, page=page, rule_feedback=rule_feedback, rules_cache=rules_cache, state=state)

    def _render_rules_list() -> None:
        return _render_rules_list_impl(_open_edit_rule_dialog=_open_edit_rule_dialog, _render_rules_list=_render_rules_list, p=p, page=page, rule_feedback=rule_feedback, rule_origin_dd=rule_origin_dd, rule_search_tf=rule_search_tf, rules_cache=rules_cache, rules_count_lbl=rules_count_lbl, rules_list_col=rules_list_col, state=state)

    def _reload_rules_list() -> None:
        rules_cache["items"] = state.list_rules()
        _render_rules_list()

    def _reset_all_rules(_e) -> None:
        rules_cache["items"] = state.reset_rule_override(None)
        rule_feedback.controls = [info_banner("Todos os overrides de regras padrão foram restaurados.", "info")]
        _render_rules_list()
        page.update()

    rule_search_tf.on_change = lambda _e: (_render_rules_list(), page.update())
    rule_origin_dd.on_select = lambda _e: (_render_rules_list(), page.update())
    _render_rules_list()

    tab_rules = ft.Column(
        expand=True,
        spacing=10,
        controls=[
            info_banner(
                "O catálogo original de regras nunca é sobrescrito. "
                "Personalizações de nome, descrição, severidade, ativação e regras customizadas ficam salvas no JSON unificado.",
                "info",
            ),
            ft.Row(
                spacing=8,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    rule_search_tf,
                    rule_origin_dd,
                    ft.FilledButton(
                        content="+ Nova Regra",
                        icon=icon("ADD"),
                        bgcolor=p.accent_primary,
                        color="#FFFFFF",
                        on_click=_open_new_custom_rule_dialog,
                    ),
                    ft.OutlinedButton(
                        content="Restaurar Padrões",
                        icon=icon("REFRESH"),
                        on_click=_reset_all_rules,
                    ),
                ],
            ),
            rules_count_lbl,
            rule_feedback,
            rules_list_col,
        ],
    )
    return tab_rules, _reload_rules_list
