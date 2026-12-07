"""App Settings menu: Unified JSON Config (Export/Import), Auto-Saved Paths, Safe Rule Editor, and Environment."""

from __future__ import annotations

import asyncio
import os
import queue
import threading
from pathlib import Path
from typing import Any, Callable

import flet as ft

from frontend.flet_app.components import info_banner, severity_badge, styled_data_table, surface_card
from frontend.flet_app.kb_manager_bridge import (
    apply_knowledge_update,
    check_all_knowledge_sources,
    check_knowledge_source,
    import_offline_knowledge_package,
    list_knowledge_sources_offline,
    rollback_knowledge_source,
)
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import get_theme_label, icon, list_theme_options, palette
from hermitcore.service import (
    RuleCatalogEntryDTO,
    get_locale,
    list_locales,
    normalize_locale,
    normalize_theme_mode,
    set_locale,
    t,
)

_VALID_SEVS = ("Critical", "High", "Medium", "Low", "Informational")


def build_settings_view(
    page: ft.Page,
    state: AuditAppState,
    *,
    file_picker: ft.FilePicker,
    on_theme_changed: Callable[[str], None],
    on_language_changed: Callable[[str], None] | None = None,
) -> ft.Control:
    """Build the 'Configurações e Ambiente' screen with Unified JSON Export/Import and Safe Rule Editor."""
    p = palette()
    is_en = get_locale().startswith("en")
    save_feedback = ft.Column(spacing=6)

    # =========================================================================
    # TAB 1: GERAL, CAMINHOS PERSISTIDOS & CONFIGURAÇÃO UNIFICADA (JSON)
    # =========================================================================
    theme_options = list_theme_options()
    current_theme_mode = normalize_theme_mode(state.theme_mode)

    def _apply_selected_theme(new_mode: str, *, close_dialog: bool = False) -> None:
        norm_mode = normalize_theme_mode(new_mode)
        state.theme_mode = norm_mode
        state.save_app_settings()
        theme_dd.value = norm_mode
        if close_dialog:
            page.pop_dialog()
        on_theme_changed(norm_mode)

    def _on_theme_select(e) -> None:
        _apply_selected_theme(str(e.control.value or "system"))

    theme_dd = ft.Dropdown(
        label="App Theme" if is_en else "Tema do Aplicativo",
        value=current_theme_mode,
        width=280,
        options=[
            ft.DropdownOption(key=str(opt["id"]), text=str(opt["name"]))
            for opt in theme_options
        ],
        on_select=_on_theme_select,
    )

    def _swatch_row(swatches: list[str], size: int = 16) -> ft.Row:
        return ft.Row(
            spacing=4,
            tight=True,
            controls=[
                ft.Container(
                    width=size,
                    height=size,
                    border_radius=4,
                    bgcolor=str(hex_color),
                    border=ft.Border.all(1, p.border_subtle),
                )
                for hex_color in swatches[:5]
            ],
        )

    def _open_theme_picker_dialog(_e) -> None:
        active_id = normalize_theme_mode(state.theme_mode)
        mode_labels = {"system": "Automático", "dark": "Escuro", "light": "Claro"}
        cards: list[ft.Control] = []
        for opt in theme_options:
            tid = str(opt["id"])
            tname = str(opt["name"])
            tdesc = str(opt.get("description") or "")
            tmode = str(opt.get("base_mode") or "dark")
            tswatches = [str(c) for c in (opt.get("preview_swatches") or [])]
            is_active = tid == active_id

            badge_text = mode_labels.get(tmode, tmode.title())
            status_ctrl: ft.Control = (
                ft.Container(
                    bgcolor=p.accent_primary,
                    border_radius=999,
                    padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                    content=ft.Row(
                        spacing=4,
                        tight=True,
                        controls=[
                            ft.Icon(icon("CHECK"), size=12, color="#FFFFFF"),
                            ft.Text("Ativo", size=11, weight=ft.FontWeight.W_600, color="#FFFFFF"),
                        ],
                    ),
                )
                if is_active
                else ft.Container(
                    bgcolor=p.bg_surface,
                    border=ft.Border.all(1, p.border_subtle),
                    border_radius=999,
                    padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                    content=ft.Text(badge_text, size=11, color=p.text_muted),
                )
            )

            cards.append(
                ft.Container(
                    bgcolor=p.selected_bg if is_active else p.bg_elevated,
                    border=ft.Border.all(2 if is_active else 1, p.accent_primary if is_active else p.border_subtle),
                    border_radius=10,
                    padding=12,
                    ink=True,
                    on_click=lambda _ev, _tid=tid: _apply_selected_theme(_tid, close_dialog=True),
                    content=ft.Row(
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        controls=[
                            _swatch_row(tswatches, size=18),
                            ft.Column(
                                spacing=2,
                                expand=True,
                                controls=[
                                    ft.Text(tname, size=13, weight=ft.FontWeight.W_600, color=p.text_primary),
                                    ft.Text(tdesc, size=11, color=p.text_muted),
                                ],
                            ),
                            status_ctrl,
                        ],
                    ),
                )
            )

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Row(
                spacing=8,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.Icon(icon("PALETTE"), color=p.accent_primary, size=22),
                    ft.Text("Selecionar Tema de Cores", size=16, weight=ft.FontWeight.BOLD),
                ],
            ),
            content=ft.Container(
                width=560,
                content=ft.Column(
                    tight=True,
                    spacing=8,
                    scroll=ft.ScrollMode.AUTO,
                    controls=[
                        ft.Text(
                            "Clique em qualquer tema abaixo para aplicar imediatamente (salvo no preferences.json).",
                            size=12,
                            color=p.text_muted,
                        ),
                        *cards,
                    ],
                ),
            ),
            actions=[
                ft.TextButton(content="Fechar", on_click=lambda _: (page.pop_dialog(), page.update())),
            ],
        )
        page.show_dialog(dlg)
        page.update()

    active_theme_swatches = next(
        (list(opt.get("preview_swatches") or []) for opt in theme_options if opt["id"] == current_theme_mode),
        [p.bg_primary, p.bg_surface, p.accent_primary, p.accent_success, p.accent_danger],
    )
    select_theme_btn = ft.FilledButton(
        content=f"{'Select Theme' if is_en else 'Selecionar Tema'} ({get_theme_label(current_theme_mode)})",
        icon=icon("PALETTE"),
        bgcolor=p.accent_primary,
        color="#FFFFFF",
        on_click=_open_theme_picker_dialog,
    )

    font_dd = ft.Dropdown(
        label="Code Font Size" if is_en else "Tamanho da Fonte no Código",
        value=str(state.code_font_size),
        width=200,
        options=[ft.DropdownOption(key=str(sz), text=f"{sz} px") for sz in (10, 11, 12, 13, 14, 16)],
        on_select=lambda e: (setattr(state, "code_font_size", int(e.control.value or 12)), state.save_app_settings()),
    )
    max_mb_dd = ft.Dropdown(
        label="Code Explorer Max File Limit" if is_en else "Limite Máx. de Arquivo no Code Explorer",
        value=str(int(round(state.source_max_mb))),
        width=250,
        options=[ft.DropdownOption(key=str(mb), text=f"{mb} MB") for mb in (4, 8, 16, 32, 64)],
        on_select=lambda e: (setattr(state, "source_max_mb", float(e.control.value or 16)), state.save_app_settings()),
    )
    ctx_dd = ft.Dropdown(
        label="Context Lines (Large Files)" if is_en else "Linhas de Contexto (Arquivos Grandes)",
        value=str(state.source_context_lines),
        width=250,
        options=[ft.DropdownOption(key=str(n), text=f"±{n} {'lines' if is_en else 'linhas'}") for n in (5, 10, 15, 25)],
        on_select=lambda e: (setattr(state, "source_context_lines", int(e.control.value or 10)), state.save_app_settings()),
    )

    # Auto-persisted paths (saved immediately into unified JSON)
    default_root_tf = ft.TextField(
        label="Project Root Folder (last audited project)" if is_en else "Pasta Raiz do Projeto (último projeto auditado)",
        value=state.root_path,
        expand=True,
        border_color=p.border_subtle,
        on_change=lambda e: setattr(state, "root_path", e.control.value or ""),
        on_blur=lambda _e: state.save_app_settings(),
    )
    default_out_tf = ft.TextField(
        label="Default Output / Audit History Folder" if is_en else "Pasta Padrão de Saída / Histórico das Auditorias",
        value=state.output_dir,
        expand=True,
        border_color=p.border_subtle,
        on_change=lambda e: (
            setattr(state, "output_dir", e.control.value or ""),
            setattr(state, "history_dir", e.control.value or ""),
        ),
        on_blur=lambda _e: state.save_app_settings(),
    )
    default_cfg_tf = ft.TextField(
        label="Extra TOML/JSON Configuration File (optional)" if is_en else "Arquivo de Configuração Extra TOML/JSON (opcional)",
        value=state.config_path,
        expand=True,
        border_color=p.border_subtle,
        on_change=lambda e: setattr(state, "config_path", e.control.value or ""),
        on_blur=lambda _e: state.save_app_settings(),
    )

    async def _pick_default_root(_e) -> None:
        chosen = await file_picker.get_directory_path(dialog_title="Selecionar pasta raiz padrão do projeto")
        if chosen:
            state.root_path = chosen
            default_root_tf.value = chosen
            state.save_app_settings()
            save_feedback.controls = [info_banner(f"Pasta raiz salva no JSON: {chosen}", "success")]
            page.update()

    async def _pick_default_out(_e) -> None:
        chosen = await file_picker.get_directory_path(dialog_title="Selecionar pasta padrão de saída")
        if chosen:
            state.output_dir = chosen
            state.history_dir = chosen
            default_out_tf.value = chosen
            state.save_app_settings()
            save_feedback.controls = [info_banner(f"Pasta de saída salva no JSON: {chosen}", "success")]
            page.update()

    async def _pick_default_cfg(_e) -> None:
        files = await file_picker.pick_files(
            dialog_title="Selecionar configuração TOML/JSON",
            allowed_extensions=["toml", "json"],
        )
        if files and files[0].path:
            state.config_path = files[0].path
            default_cfg_tf.value = files[0].path
            state.save_app_settings()
            page.update()

    pdf_default_sw = ft.Switch(
        label="Gerar PDFs automaticamente em toda auditoria",
        value=state.generate_pdf,
        disabled=not state.environment.pdf_available,
        on_change=lambda e: (setattr(state, "generate_pdf", bool(e.control.value)), state.save_app_settings()),
    )
    pdf_mode_dd = ft.Dropdown(
        label="Modo PDF Padrão",
        value=state.pdf_mode,
        width=160,
        options=[ft.DropdownOption(key=m, text=m) for m in state.catalog.pdf_modes],
        on_select=lambda e: (setattr(state, "pdf_mode", e.control.value or "all"), state.save_app_settings()),
    )
    pdf_view_dd = ft.Dropdown(
        label="Visão PDF Padrão",
        value=state.pdf_view,
        width=160,
        options=[ft.DropdownOption(key=v, text=v) for v in state.catalog.pdf_views],
        on_select=lambda e: (setattr(state, "pdf_view", e.control.value or "full"), state.save_app_settings()),
    )
    qt_labels = state.catalog.qt_strategy_labels or {}
    qt_def_dd = ft.Dropdown(
        label="Estratégia Qt Padrão",
        value=state.qt_strategy,
        width=310,
        options=[ft.DropdownOption(key=s, text=qt_labels.get(s, s)) for s in state.catalog.qt_strategies],
        on_select=lambda e: (setattr(state, "qt_strategy", e.control.value or "remove_framework"), state.save_app_settings()),
    )
    misra_def_dd = ft.Dropdown(
        label="Perfil MISRA/ISO Padrão",
        value=state.misra_profile,
        width=200,
        options=[ft.DropdownOption(key=m, text=m) for m in (state.catalog.misra_profiles or ["all"])],
        on_select=lambda e: (setattr(state, "misra_profile", e.control.value or "all"), state.save_app_settings()),
    )
    anon_def_sw = ft.Switch(
        label="Anonimizar caminhos nos relatórios por padrão",
        value=state.anonymize_paths,
        on_change=lambda e: (setattr(state, "anonymize_paths", bool(e.control.value)), state.save_app_settings()),
    )
    hash_def_sw = ft.Switch(
        label="Calcular SHA-256 de binários por padrão",
        value=state.hash_binaries,
        on_change=lambda e: (setattr(state, "hash_binaries", bool(e.control.value)), state.save_app_settings()),
    )

    def _save_all(_e) -> None:
        saved = state.save_app_settings()
        save_feedback.controls = [
            info_banner(
                f"Configurações salvas em: {saved.preferences_file}",
                "success",
            )
        ]
        page.update()

    async def _export_json(_e) -> None:
        dest = await file_picker.save_file(
            dialog_title="Exportar todas as configurações em JSON",
            file_name="hermitcore_settings.json",
            allowed_extensions=["json"],
        )
        if not dest:
            return
        try:
            exported = state.export_settings_json(dest)
            save_feedback.controls = [
                info_banner(f"Configurações exportadas em: {exported}", "success")
            ]
        except Exception as exc:
            save_feedback.controls = [info_banner(f"Erro ao exportar JSON: {exc}", "error")]
        page.update()

    async def _import_json(_e) -> None:
        files = await file_picker.pick_files(
            dialog_title="Importar configurações JSON exportadas",
            allowed_extensions=["json"],
        )
        if not files or not files[0].path:
            return
        try:
            loaded = state.import_settings_json(files[0].path)
            default_root_tf.value = loaded.last_root_path
            default_out_tf.value = loaded.last_output_dir
            default_cfg_tf.value = loaded.last_config_file
            theme_dd.value = normalize_theme_mode(loaded.theme_mode)
            font_dd.value = str(loaded.code_font_size)
            max_mb_dd.value = str(int(round(loaded.source_max_mb)))
            ctx_dd.value = str(loaded.source_context_lines)
            pdf_default_sw.value = loaded.generate_pdf
            pdf_mode_dd.value = loaded.pdf_mode
            pdf_view_dd.value = loaded.pdf_view
            qt_def_dd.value = loaded.default_qt_strategy
            misra_def_dd.value = loaded.default_misra_profile
            anon_def_sw.value = loaded.anonymize_paths
            hash_def_sw.value = loaded.hash_binaries
            _reload_rules_list()
            save_feedback.controls = [
                info_banner(
                    f"Configurações importadas ({len(loaded.rule_overrides)} override(s), "
                    f"{len(loaded.custom_rules)} regra(s) customizada(s)).",
                    "success",
                )
            ]
            on_theme_changed(loaded.theme_mode)
        except Exception as exc:
            save_feedback.controls = [info_banner(f"JSON inválido ou incompatível: {exc}", "error")]
            page.update()

    locale_options = list_locales()

    def _on_lang_select(e) -> None:
        chosen_lang = normalize_locale(e.control.value or state.ui_language)
        state.ui_language = chosen_lang
        set_locale(chosen_lang)
        state.save_app_settings()
        if on_language_changed is not None:
            on_language_changed(chosen_lang)
        else:
            page.update()

    lang_dd = ft.Dropdown(
        label=t("settings.language.dropdown_label"),
        value=normalize_locale(state.ui_language),
        width=280,
        options=[
            ft.DropdownOption(key=loc["id"], text=loc["native_name"])
            for loc in locale_options
        ],
        on_select=_on_lang_select,
    )

    tab_prefs = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=[
            surface_card(
                t("settings.language.card_title"),
                subtitle=t("settings.language.card_subtitle"),
                content=ft.Row(
                    wrap=True,
                    spacing=12,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[lang_dd],
                ),
            ),
            surface_card(
                t("settings.json.card_title"),
                subtitle=(
                    f"All preferences, folder paths, rule overrides, and custom rules are stored in a single JSON file: "
                    f"{state.preferences_file or '~/.hermitcore/preferences.json'}"
                    if is_en
                    else f"Todas as preferências, caminhos de pastas, overrides de regras e regras customizadas ficam em um único JSON: "
                    f"{state.preferences_file or '~/.hermitcore/preferences.json'}"
                ),
                content=ft.Column(
                    spacing=10,
                    controls=[
                        ft.Row(
                            wrap=True,
                            spacing=10,
                            controls=[
                                ft.FilledButton(
                                    content=t("settings.json.save_all"),
                                    icon=icon("SAVE"),
                                    bgcolor=p.accent_primary,
                                    color="#FFFFFF",
                                    on_click=_save_all,
                                ),
                                ft.OutlinedButton(
                                    content=t("settings.json.export"),
                                    icon=icon("DOWNLOAD"),
                                    on_click=_export_json,
                                ),
                                ft.OutlinedButton(
                                    content=t("settings.json.import"),
                                    icon=icon("UPLOAD_FILE"),
                                    on_click=_import_json,
                                ),
                            ],
                        ),
                        save_feedback,
                    ],
                ),
            ),
            surface_card(
                t("settings.paths.card_title"),
                subtitle=t("settings.paths.card_subtitle"),
                content=ft.Column(
                    spacing=10,
                    controls=[
                        ft.Row(
                            spacing=8,
                            controls=[
                                default_root_tf,
                                ft.OutlinedButton(content=t("settings.paths.pick_root"), icon=icon("FOLDER_OPEN"), on_click=_pick_default_root),
                            ],
                        ),
                        ft.Row(
                            spacing=8,
                            controls=[
                                default_out_tf,
                                ft.OutlinedButton(content=t("settings.paths.pick_out"), icon=icon("FOLDER_OPEN"), on_click=_pick_default_out),
                            ],
                        ),
                        ft.Row(
                            spacing=8,
                            controls=[
                                default_cfg_tf,
                                ft.OutlinedButton(content=t("settings.paths.pick_cfg"), icon=icon("ARTICLE"), on_click=_pick_default_cfg),
                            ],
                        ),
                    ],
                ),
            ),
            surface_card(
                t("settings.appearance.card_title"),
                subtitle=(
                    "Choose a color theme (JSON catalog) or follow Windows; adjust large-header limits and code font."
                    if is_en
                    else "Escolha o tema de cores (catálogo JSON) ou siga o Windows; ajuste limites para headers grandes e fonte."
                ),
                content=ft.Column(
                    spacing=12,
                    controls=[
                        ft.Row(
                            wrap=True,
                            spacing=12,
                            run_spacing=10,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            controls=[
                                select_theme_btn,
                                _swatch_row(active_theme_swatches, size=18),
                                theme_dd,
                            ],
                        ),
                        ft.Row(
                            wrap=True,
                            spacing=12,
                            run_spacing=12,
                            controls=[max_mb_dd, ctx_dd, font_dd],
                        ),
                    ],
                ),
            ),
            surface_card(
                "Padrões de Auditoria e Relatórios",
                subtitle="HTML interativo é gerado automaticamente; configure PDF, plugins e opções de segurança.",
                content=ft.Column(
                    spacing=10,
                    controls=[
                        ft.Row(wrap=True, spacing=14, controls=[pdf_default_sw, pdf_mode_dd, pdf_view_dd]),
                        ft.Row(wrap=True, spacing=14, controls=[qt_def_dd, misra_def_dd]),
                        ft.Row(wrap=True, spacing=18, controls=[anon_def_sw, hash_def_sw]),
                    ],
                ),
            ),
        ],
    )

    # =========================================================================
    # TAB 2: EDITOR SEGURO DE REGRAS (DENTRO DE CONFIGURAÇÕES)
    # =========================================================================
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

    def _open_new_custom_rule_dialog(_e) -> None:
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

    def _render_rules_list() -> None:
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

    # =========================================================================
    # TAB 2: PLUGINS & DETECÇÃO AUTOMÁTICA DE LINGUAGENS
    # =========================================================================
    plugin_feedback = ft.Column(spacing=6)
    plugin_switches: list[ft.Control] = []
    for plug in state.catalog.plugins:
        pid = str(plug["id"])
        pname = str(plug["display_name"])
        pdesc = str(plug.get("description", ""))

        def _on_plug_switch(e, _pid=pid) -> None:
            if e.control.value:
                state.enabled_plugins.add(_pid)
            else:
                state.enabled_plugins.discard(_pid)
            state.save_app_settings()
            plugin_feedback.controls = [
                info_banner("Preferências de plugins salvas automaticamente no JSON.", "success")
            ]
            page.update()

        plugin_switches.append(
            ft.Container(
                bgcolor=p.bg_elevated,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=8,
                padding=10,
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    controls=[
                        ft.Column(
                            spacing=2,
                            expand=True,
                            controls=[
                                ft.Text(f"{pname} ({pid})", size=13, weight=ft.FontWeight.W_600, color=p.text_primary),
                                ft.Text(
                                    pdesc or "Detectado automaticamente no projeto quando ativo; omitido do relatório se ausente.",
                                    size=11,
                                    color=p.text_muted,
                                ),
                            ],
                        ),
                        ft.Switch(value=pid in state.enabled_plugins, on_change=_on_plug_switch),
                    ],
                ),
            )
        )

    lang_switches: list[ft.Control] = []
    for lang in state.catalog.languages:
        lid = str(lang["id"])
        lname = str(lang["display_name"])

        def _on_lang_switch(e, _lid=lid) -> None:
            if e.control.value:
                state.enabled_languages.add(_lid)
            else:
                state.enabled_languages.discard(_lid)
            state.save_app_settings()
            plugin_feedback.controls = [
                info_banner("Preferências de linguagens salvas no JSON.", "success")
            ]
            page.update()

        lang_switches.append(
            ft.Checkbox(
                label=f"{lname} ({lid})",
                value=lid in state.enabled_languages,
                on_change=_on_lang_switch,
            )
        )

    qt_strat_dd = ft.Dropdown(
        label="Estratégia Qt",
        value=state.qt_strategy,
        width=310,
        options=[ft.DropdownOption(key=s, text=qt_labels.get(s, s)) for s in state.catalog.qt_strategies],
        on_select=lambda e: (setattr(state, "qt_strategy", e.control.value or "remove_framework"), state.save_app_settings()),
    )
    misra_prof_dd = ft.Dropdown(
        label="Perfil MISRA / ISO",
        value=state.misra_profile,
        width=210,
        options=[ft.DropdownOption(key=pr, text=pr) for pr in (state.catalog.misra_profiles or ["all"])],
        on_select=lambda e: (setattr(state, "misra_profile", e.control.value or "all"), state.save_app_settings()),
    )

    def _reset_auto_plugins(_e) -> None:
        state.enabled_plugins = {str(pl["id"]) for pl in state.catalog.plugins}
        state.enabled_languages = {str(lg["id"]) for lg in state.catalog.languages}
        state.source_language = "auto"
        state.source_standard = "auto"
        state.save_app_settings()
        plugin_feedback.controls = [
            info_banner("Modo Detecção Automática restaurado (linguagens e plugins presentes serão reconhecidos automaticamente).", "success")
        ]
        page.update()

    tab_plugins = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=[
            info_banner(
                "Por padrão, o HermitCore reconhece automaticamente as linguagens e frameworks presentes no projeto "
                "(Boost, Qt, Codejock, MFC etc.) sem desperdiçar CPU em módulos ausentes e omitindo ruído do relatório final. "
                "Use esta aba apenas se quiser desativar algum plugin específico ou ajustar estratégias.",
                "info",
            ),
            *([plugin_feedback] if True else []),
            surface_card(
                "Plugins Tecnológicos e Conformidade",
                subtitle="Ative/desative plugins específicos. Plugins habilitados só aparecem no relatório quando detectados no projeto.",
                trailing=ft.OutlinedButton(
                    content="Restaurar Detecção Automática",
                    icon=icon("AUTO_FIX_HIGH"),
                    on_click=_reset_auto_plugins,
                ),
                content=ft.Column(
                    spacing=10,
                    controls=[
                        *plugin_switches,
                        ft.Row(wrap=True, spacing=16, controls=[qt_strat_dd, misra_prof_dd]),
                    ],
                ),
            ),
            surface_card(
                "Linguagens Suportadas (Auto-Detecção por Extensão)",
                subtitle="Quando nenhuma restrição manual for necessária, linguagens sem arquivos no projeto são ignoradas automaticamente.",
                content=ft.Row(wrap=True, spacing=18, controls=lang_switches),
            ),
        ],
    )

    # =========================================================================
    # TAB 3: AMBIENTE & CATÁLOGO
    # =========================================================================
    env = state.backend.get_environment_info()
    cat = state.catalog
    diag_rows = [[k, v] for k, v in env.diagnostics.items()]
    comp_rows = (
        [["Linguagem", l["id"], l["display_name"]] for l in cat.languages]
        + [["Plugin", pl["id"], pl["display_name"]] for pl in cat.plugins]
        + [["Build", b["id"], b["display_name"]] for b in cat.build_systems]
        + [["Plataforma", a["id"], a["display_name"]] for a in cat.platforms]
    )

    logs_dir_str = str(env.diagnostics.get("session_logs_dir") or "")
    cur_log_path = state.backend.get_session_log_path()
    logs_filter_state = {"errors_only": False}
    logs_events_col = ft.Column(spacing=4)
    logs_meta_lbl = ft.Text(
        f"Pasta: {logs_dir_str or '(padrão)'}  •  Sessão ativa: {Path(cur_log_path).name if cur_log_path else '-'}",
        size=11,
        color=p.text_muted,
        selectable=True,
    )

    def _rebuild_session_logs_panel(_e=None) -> None:
        evts = state.backend.get_recent_session_events(limit=20, errors_only=logs_filter_state["errors_only"])
        if not evts:
            logs_events_col.controls = [
                ft.Text(
                    "Nenhum erro registrado nesta sessão."
                    if logs_filter_state["errors_only"]
                    else "Nenhum evento de sessão registrado ainda.",
                    size=11.5,
                    color=p.accent_success if logs_filter_state["errors_only"] else p.text_muted,
                )
            ]
        else:
            rows_ev: list[ft.Control] = []
            for ev in reversed(evts):
                lvl = str(ev.get("level", "INFO")).upper()
                lvl_col = (
                    p.accent_danger
                    if lvl == "ERROR"
                    else (p.accent_warning if lvl == "WARNING" else p.accent_primary)
                )
                ts_short = str(ev.get("ts", ""))[11:19] or str(ev.get("ts", ""))
                ev_name = str(ev.get("event", ""))
                msg = str(ev.get("message") or "")
                det = ev.get("details")
                if not msg and isinstance(det, dict) and det:
                    msg = ", ".join(f"{k}={v}" for k, v in list(det.items())[:4])
                rows_ev.append(
                    ft.Container(
                        bgcolor=p.bg_elevated,
                        border=ft.Border.all(1, lvl_col if lvl == "ERROR" else p.border_subtle),
                        border_radius=6,
                        padding=ft.Padding.symmetric(horizontal=8, vertical=4),
                        content=ft.Row(
                            spacing=8,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            controls=[
                                ft.Text(ts_short, size=10, font_family="Consolas", color=p.text_muted),
                                ft.Text(lvl, size=10, weight=ft.FontWeight.BOLD, color=lvl_col),
                                ft.Text(ev_name, size=11, weight=ft.FontWeight.W_600, color=p.text_primary),
                                ft.Text(msg, size=10.5, color=p.text_muted, expand=True, max_lines=2, overflow=ft.TextOverflow.ELLIPSIS),
                            ],
                        ),
                    )
                )
            logs_events_col.controls = rows_ev
        page.update()

    def _open_logs_folder(_e) -> None:
        target_dir = Path(logs_dir_str) if logs_dir_str else Path(cur_log_path).parent
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            if hasattr(os, "startfile"):
                os.startfile(str(target_dir))  # type: ignore[attr-defined]
        except OSError:
            pass

    only_err_cb = ft.Checkbox(
        label=t("settings.logs.only_errors"),
        value=False,
        on_change=lambda e: (
            logs_filter_state.__setitem__("errors_only", bool(e.control.value)),
            _rebuild_session_logs_panel(),
        ),
    )
    _rebuild_session_logs_panel()

    tab_env = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=[
            info_banner(
                (
                    "Isolated Flet frontend under `frontend/flet_app/`, consuming exclusively `AuditBackendProtocol` "
                    "(`src/hermitcore/service/`). 100% offline, read-only, and replaceable core."
                    if is_en
                    else "Frontend Flet isolado em `frontend/flet_app/`, consumindo exclusivamente `AuditBackendProtocol` "
                    "(`src/hermitcore/service/`). Núcleo 100% offline, somente leitura e substituível."
                ),
                "success",
            ),
            surface_card(
                t("settings.logs.title"),
                subtitle=(
                    "Compact per-session JSONL log (max 1 MiB/session · 30 files retention · outside audited projects)."
                    if is_en
                    else "Registro JSONL compacto por sessão (máx. 1 MiB/sessão · retenção de 30 arquivos · fora dos projetos auditados)."
                ),
                trailing=ft.Row(
                    tight=True,
                    spacing=8,
                    controls=[
                        only_err_cb,
                        ft.OutlinedButton(content=t("settings.logs.refresh"), icon=icon("REFRESH"), on_click=_rebuild_session_logs_panel),
                        ft.FilledButton(
                            content=t("settings.logs.open_folder"),
                            icon=icon("FOLDER_OPEN"),
                            bgcolor=p.accent_primary,
                            color="#FFFFFF",
                            on_click=_open_logs_folder,
                        ),
                    ],
                ),
                content=ft.Column(spacing=8, controls=[logs_meta_lbl, logs_events_col]),
            ),
            surface_card(
                t("settings.env.doctor_title"),
                content=styled_data_table(
                    ["Item", "Detected Value"] if is_en else ["Item", "Valor Detectado"],
                    diag_rows,
                ),
            ),
            surface_card(
                t("settings.env.catalog_title", tool_name=cat.tool_name, tool_version=cat.tool_version),
                content=styled_data_table(
                    ["Dimension", "ID", "Description"] if is_en else ["Dimensão", "ID", "Descrição"],
                    comp_rows,
                ),
            ),
        ],
    )

    # =========================================================================
    # TAB 4: FONTES DE CONHECIMENTO (KNOWLEDGE BASE UPDATE MANAGER)
    # =========================================================================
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

    def _open_kb_preview_dialog(card: dict[str, Any], preview: dict[str, Any]) -> None:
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

    # Fixed container tabs (zero accidental horizontal TabBarView slide!)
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
                        ft.Tab(label=t("settings.tab.general"), icon=icon("SETTINGS")),
                        ft.Tab(label=t("settings.tab.plugins"), icon=icon("EXTENSION")),
                        ft.Tab(label=t("settings.tab.rules"), icon=icon("TUNE")),
                        ft.Tab(label=t("settings.tab.kb"), icon=icon("MENU_BOOK")),
                        ft.Tab(label=t("settings.tab.env"), icon=icon("INFO_OUTLINE")),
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
            ft.Text(t("settings.title"), size=22, weight=ft.FontWeight.BOLD, color=p.text_primary),
            tabs,
        ],
    )
