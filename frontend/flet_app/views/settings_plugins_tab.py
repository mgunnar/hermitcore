"""Abas de plugins/linguagens e informações de ambiente/catálogo."""

from __future__ import annotations

from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import info_banner, styled_data_table, surface_card
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon


def build_plugins_tab(
    *,
    page: ft.Page,
    state: AuditAppState,
    p: Any,
    qt_labels: dict[str, str],
) -> ft.Control:
    """Aba de Plugins e Detecção Automática de Linguagens."""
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
    return tab_plugins


def build_env_tab(*, state: AuditAppState) -> ft.Control:
    """Aba de Ambiente e Catálogo."""
    env = state.backend.get_environment_info()
    cat = state.catalog
    diag_rows = [[k, v] for k, v in env.diagnostics.items()]
    comp_rows = (
        [["Linguagem", l["id"], l["display_name"]] for l in cat.languages]
        + [["Plugin", pl["id"], pl["display_name"]] for pl in cat.plugins]
        + [["Build", b["id"], b["display_name"]] for b in cat.build_systems]
        + [["Plataforma", a["id"], a["display_name"]] for a in cat.platforms]
    )

    tab_env = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=[
            info_banner(
                "Frontend Flet isolado em `frontend/flet_app/`, consumindo exclusivamente `AuditBackendProtocol` "
                "(`src/hermitcore/service/`). Núcleo 100% offline, somente leitura e substituível.",
                "success",
            ),
            surface_card(
                "Diagnóstico Passivo do Ambiente (doctor)",
                content=styled_data_table(["Item", "Valor Detectado"], diag_rows),
            ),
            surface_card(
                f"Catálogo Registrado no Backend ({cat.tool_name} v{cat.tool_version})",
                content=styled_data_table(["Dimensão", "ID", "Descrição"], comp_rows),
            ),
        ],
    )
    return tab_env
