"""Aba de preferências gerais, tema, caminhos persistidos e import/export JSON."""

from __future__ import annotations

from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import info_banner, surface_card
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import get_theme_label, icon, list_theme_options
from hermitcore.service import normalize_theme_mode


def _open_theme_picker_dialog_impl(
    _e,
    *,
    _apply_selected_theme: Any,
    _swatch_row: Any,
    p: Any,
    page: Any,
    state: Any,
    theme_options: Any,
) -> Any:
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


async def _import_json_impl(
    _e,
    *,
    _reload_rules_list: Any,
    anon_def_sw: Any,
    ctx_dd: Any,
    default_cfg_tf: Any,
    default_out_tf: Any,
    default_root_tf: Any,
    file_picker: Any,
    font_dd: Any,
    hash_def_sw: Any,
    max_mb_dd: Any,
    misra_def_dd: Any,
    on_theme_changed: Any,
    page: Any,
    pdf_default_sw: Any,
    pdf_mode_dd: Any,
    pdf_view_dd: Any,
    qt_def_dd: Any,
    save_feedback: Any,
    state: Any,
    theme_dd: Any,
) -> Any:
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


def build_general_prefs_tab(
    *,
    page: ft.Page,
    state: AuditAppState,
    file_picker: ft.FilePicker,
    on_theme_changed: Callable[[str], None],
    p: Any,
    save_feedback: ft.Text,
    _reload_rules_list: Callable[[], None],
) -> tuple[ft.Control, dict[str, str]]:
    """Aba Geral, Caminhos Persistidos e Configuração Unificada (JSON)."""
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
        label="Tema do Aplicativo",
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
        return _open_theme_picker_dialog_impl(_e, _apply_selected_theme=_apply_selected_theme, _swatch_row=_swatch_row, p=p, page=page, state=state, theme_options=theme_options)

    active_theme_swatches = next(
        (list(opt.get("preview_swatches") or []) for opt in theme_options if opt["id"] == current_theme_mode),
        [p.bg_primary, p.bg_surface, p.accent_primary, p.accent_success, p.accent_danger],
    )
    select_theme_btn = ft.FilledButton(
        content=f"Selecionar Tema ({get_theme_label(current_theme_mode)})",
        icon=icon("PALETTE"),
        bgcolor=p.accent_primary,
        color="#FFFFFF",
        on_click=_open_theme_picker_dialog,
    )

    font_dd = ft.Dropdown(
        label="Tamanho da Fonte no Código",
        value=str(state.code_font_size),
        width=200,
        options=[ft.DropdownOption(key=str(sz), text=f"{sz} px") for sz in (10, 11, 12, 13, 14, 16)],
        on_select=lambda e: (setattr(state, "code_font_size", int(e.control.value or 12)), state.save_app_settings()),
    )
    max_mb_dd = ft.Dropdown(
        label="Limite Máx. de Arquivo no Code Explorer",
        value=str(int(round(state.source_max_mb))),
        width=250,
        options=[ft.DropdownOption(key=str(mb), text=f"{mb} MB") for mb in (4, 8, 16, 32, 64)],
        on_select=lambda e: (setattr(state, "source_max_mb", float(e.control.value or 16)), state.save_app_settings()),
    )
    ctx_dd = ft.Dropdown(
        label="Linhas de Contexto (Arquivos Grandes)",
        value=str(state.source_context_lines),
        width=250,
        options=[ft.DropdownOption(key=str(n), text=f"±{n} linhas") for n in (5, 10, 15, 25)],
        on_select=lambda e: (setattr(state, "source_context_lines", int(e.control.value or 10)), state.save_app_settings()),
    )

    # Auto-persisted paths (saved immediately into unified JSON)
    default_root_tf = ft.TextField(
        label="Pasta Raiz do Projeto (último projeto auditado)",
        value=state.root_path,
        expand=True,
        border_color=p.border_subtle,
        on_change=lambda e: setattr(state, "root_path", e.control.value or ""),
        on_blur=lambda _e: state.save_app_settings(),
    )
    default_out_tf = ft.TextField(
        label="Pasta Padrão de Saída / Histórico das Auditorias",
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
        label="Arquivo de Configuração Extra TOML/JSON (opcional)",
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
        return await _import_json_impl(_e, _reload_rules_list=_reload_rules_list, anon_def_sw=anon_def_sw, ctx_dd=ctx_dd, default_cfg_tf=default_cfg_tf, default_out_tf=default_out_tf, default_root_tf=default_root_tf, file_picker=file_picker, font_dd=font_dd, hash_def_sw=hash_def_sw, max_mb_dd=max_mb_dd, misra_def_dd=misra_def_dd, on_theme_changed=on_theme_changed, page=page, pdf_default_sw=pdf_default_sw, pdf_mode_dd=pdf_mode_dd, pdf_view_dd=pdf_view_dd, qt_def_dd=qt_def_dd, save_feedback=save_feedback, state=state, theme_dd=theme_dd)

    tab_prefs = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=[
            surface_card(
                "Configuração Unificada (JSON) — Exportar & Importar",
                subtitle=(
                    f"Todas as preferências, caminhos de pastas, overrides de regras e regras customizadas ficam em um único JSON: "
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
                                    content="Salvar Tudo no JSON",
                                    icon=icon("SAVE"),
                                    bgcolor=p.accent_primary,
                                    color="#FFFFFF",
                                    on_click=_save_all,
                                ),
                                ft.OutlinedButton(
                                    content="Exportar Configurações (.json)",
                                    icon=icon("DOWNLOAD"),
                                    on_click=_export_json,
                                ),
                                ft.OutlinedButton(
                                    content="Importar Configurações (.json)",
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
                "Caminhos de Pastas Persistidos",
                subtitle="Salvos automaticamente no JSON a cada seleção/alteração para não se perderem ao reabrir o app.",
                content=ft.Column(
                    spacing=10,
                    controls=[
                        ft.Row(
                            spacing=8,
                            controls=[
                                default_root_tf,
                                ft.OutlinedButton(content="Escolher Raiz", icon=icon("FOLDER_OPEN"), on_click=_pick_default_root),
                            ],
                        ),
                        ft.Row(
                            spacing=8,
                            controls=[
                                default_out_tf,
                                ft.OutlinedButton(content="Escolher Saída", icon=icon("FOLDER_OPEN"), on_click=_pick_default_out),
                            ],
                        ),
                        ft.Row(
                            spacing=8,
                            controls=[
                                default_cfg_tf,
                                ft.OutlinedButton(content="Escolher Arquivo", icon=icon("ARTICLE"), on_click=_pick_default_cfg),
                            ],
                        ),
                    ],
                ),
            ),
            surface_card(
                "Aparência & Visualizador de Código",
                subtitle="Escolha o tema de cores (catálogo JSON) ou siga o Windows; ajuste limites para headers grandes e fonte.",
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
    return tab_prefs, qt_labels
