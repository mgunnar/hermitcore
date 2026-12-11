"""Dedicated Qt Framework migration & removal workbench tab builder for ResultsView."""

from __future__ import annotations

import asyncio
import queue
import re
import threading
from pathlib import Path
from typing import Any, Callable
import flet as ft
from frontend.flet_app.components import (
    info_banner,
    kpi_card,
    severity_badge,
    styled_data_table,
    surface_card,
)
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import (
    icon,
    open_local_file,
    palette,
    path_to_file_uri,
)
from frontend.flet_app.verifier_bridge import (
    detect_sandbox_toolchain,
    run_optional_sandbox_verification,
)
from hermitcore.service import AffectedFileSummaryDTO, FindingItemDTO

from frontend.flet_app.views.results_helpers import (
    _classify_issue_domain,
    _domain_badge,
    _fmt_hours_short,
    _fmt_kpi_hours,
    _parse_unified_diff_blocks,
    _split_dir_and_name,
)


def build_qt_tab(
    qt_sec: Any,
    *,
    page: ft.Page,
    p: dict[str, str],
    jump_to_code: Callable[..., None],
    open_file_action: Callable[[str], None],
) -> tuple[ft.Control, int]:
    m = qt_sec.metrics or {}
    deep = m.get("qt_deep") or {}
    qt_units: list[dict] = list(m.get("qt_units") or [])
    ev_loop = deep.get("event_loop_threading") or {}
    sig_slots = deep.get("signals_slots") or {}
    leaks = deep.get("domain_ui_leaks") or {}
    subs = deep.get("subsystems_resources") or {}
    brk = deep.get("breaking_apis") or {}
    rem_surf = deep.get("removal_surface") or {}
    sem_traps = deep.get("semantic_traps") or {}
    qrc_trap = sem_traps.get("qrc_resources") or {}
    ui_forms = sem_traps.get("ui_forms") or {}
    own_trap = sem_traps.get("qobject_ownership") or {}
    build_sys = deep.get("build_system") or {}
    art_counts = m.get("artifact_counts") or {}

    vers_list = m.get("detected_versions") or []
    maj_list = m.get("major_versions") or []
    vers_txt = (
        ", ".join(str(v) for v in vers_list)
        if vers_list
        else (", ".join(f"Qt {v}.x" for v in maj_list) if maj_list else "não determinada")
    )
    strat_label = str(m.get("strategy_label") or m.get("strategy") or "remove_framework")
    art_summary = "  •  ".join(f"{ext}: {cnt}" for ext, cnt in art_counts.items() if int(cnt or 0) > 0)

    quick_wins_total = int(
        m.get("quick_wins_count", rem_surf.get("quick_wins_count", sum(1 for u in qt_units if u.get("is_quick_win")))) or 0
    )
    impl_only_total = int(
        m.get("impl_only_count", rem_surf.get("impl_only_count", sum(1 for u in qt_units if u.get("qt_surface") == "impl_only"))) or 0
    )
    hdr_pub_total = int(
        m.get("header_public_count", rem_surf.get("header_public_count", sum(1 for u in qt_units if u.get("qt_surface") == "header_public"))) or 0
    )

    # Register a reusable Clipboard service on page.services when available (Flet 1.1.4 async API)
    clipboard_svc: ft.Clipboard | None = None
    if hasattr(ft, "Clipboard"):
        existing_svcs = getattr(page, "services", None)
        if isinstance(existing_svcs, list):
            for svc_obj in existing_svcs:
                if isinstance(svc_obj, ft.Clipboard):
                    clipboard_svc = svc_obj
                    break
            if clipboard_svc is None:
                clipboard_svc = ft.Clipboard()
                existing_svcs.append(clipboard_svc)
        else:
            clipboard_svc = ft.Clipboard()

    def _build_unit_playbook_md(u: dict) -> str:
        lines = [
            f"### Plano de Remoção do Qt — {u.get('unit_name', '')}",
            f"- **Camada / Onda:** {u.get('tier_label') or ('Tier ' + str(u.get('tier', 3)))} | {u.get('wave', '')}",
            f"- **Superfície Qt:** {u.get('qt_surface_label') or u.get('qt_surface') or '-'} | **Fan-In (Consumidores):** {int(u.get('consumers', 0) or 0)}",
            f"- **Módulos Qt:** {', '.join(u.get('modules') or ['QtCore'])}",
            f"- **Arquivos:** {', '.join(u.get('files') or [str(u.get('rel_path') or '')])}",
        ]
        if u.get("header_std_groups"):
            lines.append(f"- **Tipos Qt expostos na API (.h):** {', '.join(u['header_std_groups'])}")
        if u.get("impl_std_groups"):
            lines.append(f"- **Tipos Qt apenas internos (.cpp):** {', '.join(u['impl_std_groups'])}")
        if u.get("consumer_units"):
            lines.append(f"- **Consumidores impactados ({u.get('consumers', 0)}):** {', '.join(u['consumer_units'])}")
        lines.append("")
        lines.append("#### Checklist de Refatoração:")
        for st in (u.get("removal_steps") or []):
            lines.append(f"- [ ] {st}")
        lines.append("- [ ] Remover includes `<Q...>` residuais e validar compilação + testes unitários.")
        return "\n".join(lines)

    def _sample_btn_row(samples: list[dict], ctx_lbl: str, scroll_key: str = "") -> ft.Control:
        if not samples:
            return ft.Text("Nenhuma ocorrência registrada.", size=11, color=p.text_muted)
        btns: list[ft.Control] = []
        for s in samples[:8]:
            sp = str(s.get("path") or "")
            sr = str(s.get("rel_path") or sp)
            sln = int(s.get("line") or 1)
            sym = str(s.get("symbol") or "")
            lbl = f"{Path(sr).name}:{sln}" + (f" [{sym[:22]}]" if sym else "")
            btns.append(
                ft.OutlinedButton(
                    content=lbl,
                    icon=icon("CODE"),
                    on_click=lambda _e, _fp=sp, _ln=sln, _ctx=ctx_lbl, _sk=scroll_key: jump_to_code(
                        _fp,
                        _ln,
                        origin_tab_id="qt",
                        origin_label="Qt Framework",
                        origin_context=_ctx,
                        origin_scroll_key=_sk,
                    ),
                )
            )
        return ft.Row(wrap=True, spacing=6, run_spacing=6, controls=btns)

    qt_kpis = ft.Row(
        spacing=8,
        controls=[
            kpi_card(
                "Quick Wins (Hoje)",
                str(quick_wins_total),
                p.accent_success if quick_wins_total else p.text_muted,
                "CHECK_CIRCLE",
            ),
            kpi_card("Só .cpp (0 Quebra)", str(impl_only_total), "#2DD4BF", "CODE"),
            kpi_card(
                "API Pública .h",
                str(hdr_pub_total),
                p.accent_warning if hdr_pub_total else p.accent_success,
                "HUB",
            ),
            kpi_card(
                "Tiers (T1/T2/T3)",
                f"{m.get('projects_tier1_std', 0)}/{m.get('projects_tier2_moc', 0)}/{m.get('projects_tier3_ui', 0)}",
                p.accent_primary,
                "WIDGETS",
            ),
            kpi_card(
                "Event Loop / Threads",
                str(ev_loop.get("count", m.get("event_loop_count", 0))),
                "#C084FC" if int(ev_loop.get("count", 0) or 0) else p.accent_success,
                "SYNC",
            ),
            kpi_card(
                "Vazamentos Domínio→UI",
                str(leaks.get("count", m.get("domain_ui_leak_count", 0))),
                p.accent_danger if int(leaks.get("count", 0) or 0) else p.accent_success,
                "REPORT_PROBLEM",
            ),
        ],
    )

    # Deep Coupling Diagnostic Cards (wrapped with ScrollKey so Back restores exact card!)
    ev_syms = ", ".join(f"{k}={v}" for k, v in list((ev_loop.get("symbols") or {}).items())[:8]) or "nenhum"
    diag_cards: list[ft.Control] = [
        ft.Container(
            key=ft.ScrollKey("qt-diag-loop") if hasattr(ft, "ScrollKey") else "qt-diag-loop",
            content=surface_card(
                f"Event Loop & Threading ({ev_loop.get('count', 0)} ocorr. · {ev_loop.get('files_count', 0)} arq.)",
                subtitle=f"Símbolos: {ev_syms}",
                content=_sample_btn_row(list(ev_loop.get("samples") or []), "Event Loop", "qt-diag-loop"),
            ),
        ),
        ft.Container(
            key=ft.ScrollKey("qt-diag-moc") if hasattr(ft, "ScrollKey") else "qt-diag-moc",
            content=surface_card(
                f"Signals, Slots & MOC ({sig_slots.get('moc_macro_count', 0)} macros MOC)",
                subtitle=(
                    f"connect() moderno (ponteiro): {sig_slots.get('modern_connect_count', 0)}  •  "
                    f"SIGNAL()/SLOT() legado (string): {sig_slots.get('legacy_connect_count', 0)}"
                ),
                content=_sample_btn_row(
                    list(sig_slots.get("legacy_samples") or sig_slots.get("moc_samples") or []),
                    "MOC/Signals",
                    "qt-diag-moc",
                ),
            ),
        ),
        ft.Container(
            key=ft.ScrollKey("qt-diag-leak") if hasattr(ft, "ScrollKey") else "qt-diag-leak",
            content=surface_card(
                f"Fronteira Domínio ↔ UI ({leaks.get('count', 0)} vazamento(s) · {leaks.get('files_count', 0)} arq.)",
                subtitle="Arquivos em base/core/domain/model/net/service importando QtWidgets/QtGui/QWidget.",
                content=(
                    _sample_btn_row(list(leaks.get("samples") or []), "Vazamento Domínio→UI", "qt-diag-leak")
                    if int(leaks.get("count", 0) or 0) > 0
                    else ft.Text(
                        "Nenhum vazamento de UI detectado nas pastas de domínio/core.",
                        size=12,
                        color=p.accent_success,
                        weight=ft.FontWeight.W_600,
                    )
                ),
            ),
        ),
        ft.Container(
            key=ft.ScrollKey("qt-diag-subs") if hasattr(ft, "ScrollKey") else "qt-diag-subs",
            content=surface_card(
                "Subsistemas, Recursos & i18n",
                subtitle=(
                    f".ui={subs.get('ui_files', 0)}  •  .qrc={subs.get('qrc_files', 0)}  •  "
                    f".qml={subs.get('qml_files', 0)}  •  tr()/i18n={subs.get('i18n_count', 0)}  •  "
                    f"QSettings={subs.get('settings_count', 0)}  •  QtNetwork={subs.get('network_count', 0)}  •  "
                    f"QtSql={subs.get('sql_count', 0)}"
                ),
                content=_sample_btn_row(list(subs.get("samples") or []), "Subsistemas Qt", "qt-diag-subs"),
            ),
        ),
    ]

    has_wave2_traps = bool(
        int(qrc_trap.get("cpp_uri_count", 0) or 0)
        or int(qrc_trap.get("qrc_entries_count", 0) or 0)
        or int(ui_forms.get("custom_widgets_count", 0) or 0)
        or int(ui_forms.get("hidden_connections_count", 0) or 0)
        or int(own_trap.get("count", 0) or 0)
        or int(build_sys.get("cmake_qt_files_count", 0) or 0)
    )
    if has_wave2_traps:
        cmake_dirs_txt = ", ".join(
            f"{k}={v}" for k, v in list((build_sys.get("cmake_directives") or {}).items())[:8]
        ) or "nenhuma"
        cw_names = ", ".join(str(cw.get("class", "")) for cw in (ui_forms.get("custom_widgets") or [])[:6]) or "nenhum"
        diag_cards.append(
            ft.Container(
                key=ft.ScrollKey("qt-diag-traps") if hasattr(ft, "ScrollKey") else "qt-diag-traps",
                content=surface_card(
                    "Armadilhas Silenciosas de Remoção (.qrc / .ui XML / Posse QObject) & Build Qt",
                    subtitle="Pontos onde uma substituição mecânica de Qt para std:: pode falhar em runtime ou vazar memória.",
                    content=ft.Column(
                        spacing=8,
                        controls=[
                            ft.Text(
                                f"• Armadilha .qrc (:/...): {qrc_trap.get('cpp_uri_count', 0)} ref(s) C++ · "
                                f"{qrc_trap.get('qrc_entries_count', 0)} asset(s) em {qrc_trap.get('qrc_files_parsed', 0)} .qrc "
                                "(NÃO trocar QFile por std::ifstream sem extrair assets).",
                                size=11.5,
                                color=p.accent_danger if int(qrc_trap.get("cpp_uri_count", 0) or 0) else p.text_primary,
                                weight=ft.FontWeight.W_600 if int(qrc_trap.get("cpp_uri_count", 0) or 0) else None,
                            ),
                            _sample_btn_row(list(qrc_trap.get("samples") or []), "Armadilha .qrc", "qt-diag-traps"),
                            ft.Text(
                                f"• Posse QObject / Memória: {own_trap.get('count', 0)} ocorr. ({own_trap.get('files_count', 0)} arq.) — "
                                f"deleteLater={own_trap.get('delete_later_count', 0)} · QPointer={own_trap.get('qpointer_count', 0)} · "
                                f"new(..., this)={own_trap.get('parented_new_count', 0)} · setParent={own_trap.get('set_parent_count', 0)}.",
                                size=11.5,
                                color=p.accent_warning if int(own_trap.get("count", 0) or 0) else p.text_primary,
                                weight=ft.FontWeight.W_600 if int(own_trap.get("count", 0) or 0) else None,
                            ),
                            _sample_btn_row(list(own_trap.get("samples") or []), "Posse QObject", "qt-diag-traps"),
                            ft.Text(
                                f"• Formulários .ui XML ({ui_forms.get('ui_files_parsed', 0)} arq.): "
                                f"customwidgets={ui_forms.get('custom_widgets_count', 0)} ({cw_names}) · "
                                f"<connections> ocultas={ui_forms.get('hidden_connections_count', 0)}.",
                                size=11.5,
                                color=p.text_primary,
                            ),
                            ft.Text(
                                f"• Build System Qt: {build_sys.get('cmake_qt_files_count', 0)} CMake · "
                                f"{build_sys.get('pro_pri_count', 0)} .pro/.pri · Diretivas: {cmake_dirs_txt}.",
                                size=11.5,
                                color=p.text_muted,
                            ),
                        ],
                    ),
                ),
            )
        )

    if brk.get("apis"):
        guarded_n = int(brk.get("guarded_count", m.get("guarded_breaking_count", 0)) or 0)
        brk_sub = (
            f"Substitua antes de avançar a versão principal do Qt. ({guarded_n} uso(s) já isolado(s) por #if QT_VERSION foram ignorados.)"
            if guarded_n
            else "Substitua antes de avançar a versão principal do Qt."
        )
        brk_rows = [
            [
                str(a.get("api", "")),
                str(a.get("severity", "High")),
                str(a.get("count", 0)),
                str(a.get("replacement", "")),
            ]
            for a in (brk.get("apis") or [])[:15]
        ]
        diag_cards.append(
            surface_card(
                f"APIs Quebradas / Removidas na Migração Qt 4/5 → Qt 6 ({brk.get('count', 0)} ocorr.)",
                subtitle=brk_sub,
                content=styled_data_table(["API Legada", "Severidade", "Ocorr.", "Substituição Recomendada"], brk_rows),
            )
        )

    # Interactive Removal Workbench State (fixed widths inside Row(wrap=True) — NEVER expand=True!)
    qt_filter_state: dict[str, str] = {
        "lens": "all",
        "preset": "all",
        "tier": "ALL",
        "surf": "ALL",
        "mod": "ALL",
        "diag": "ALL",
        "q": "",
    }
    expanded_units: set[str] = set()
    all_qt_mods = sorted({str(md) for u in qt_units for md in (u.get("modules") or [])})
    units_count_txt = ft.Text(
        f"Exibindo {len(qt_units)} de {len(qt_units)} unidade(s) lógica(s) pareada(s)",
        size=11,
        color=p.text_muted,
    )
    presets_row = ft.Row(wrap=True, spacing=6, run_spacing=6)
    units_list_col = ft.Column(spacing=6)

    tier_dd = ft.Dropdown(
        width=195,
        dense=True,
        value="ALL",
        options=[
            ft.DropdownOption("ALL", "Camada: Todas"),
            ft.DropdownOption("1", "Tier 1 — std:: direto"),
            ft.DropdownOption("2", "Tier 2 — MOC / Signals"),
            ft.DropdownOption("3", "Tier 3 — UI / Subsistemas"),
        ],
    )
    surf_dd = ft.Dropdown(
        width=225,
        dense=True,
        value="ALL",
        options=[
            ft.DropdownOption("ALL", "Superfície Qt: Todas"),
            ft.DropdownOption("impl_only", "Só .cpp (Seguro Trocar Hoje)"),
            ft.DropdownOption("header_leaf", "Header .h Folha (Fan-In 0)"),
            ft.DropdownOption("header_public", "API Pública .h (Fan-In > 0)"),
            ft.DropdownOption("ui_artifact", "Artefato UI / QRC / QML"),
        ],
    )
    mod_dd = ft.Dropdown(
        width=185,
        dense=True,
        value="ALL",
        options=[ft.DropdownOption("ALL", "Módulo Qt: Todos")]
        + [ft.DropdownOption(md, md) for md in all_qt_mods],
    )
    diag_dd = ft.Dropdown(
        width=225,
        dense=True,
        value="ALL",
        options=[
            ft.DropdownOption("ALL", "Acoplamento: Todos"),
            ft.DropdownOption("quick_win", "Apenas Quick Wins (Hoje)"),
            ft.DropdownOption("consumers", "Com Consumidores (Fan-In > 0)"),
            ft.DropdownOption("loop", "Com Event Loop / Threading"),
            ft.DropdownOption("leak", "Com Vazamento Domínio → UI"),
            ft.DropdownOption("traps", "Com Armadilhas (.qrc / Posse QObject)"),
        ],
    )
    search_tf = ft.TextField(
        width=240,
        dense=True,
        hint_text="Filtrar unidade, arquivo ou consumidor...",
        border_color=p.border_subtle,
    )

    def _lens_units() -> list[dict]:
        if qt_filter_state["lens"] == "core_only":
            return [u for u in qt_units if u.get("unit_layer") != "ui"]
        return qt_units

    def _apply_preset(preset_id: str) -> None:
        qt_filter_state["preset"] = preset_id
        qt_filter_state["tier"] = "2" if preset_id == "moc" else "ALL"
        qt_filter_state["surf"] = "header_public" if preset_id == "header_public" else "ALL"
        qt_filter_state["diag"] = (
            "quick_win"
            if preset_id == "quick_wins"
            else (
                "leak"
                if preset_id == "leak"
                else (
                    "traps"
                    if preset_id == "traps"
                    else ("loop" if preset_id == "loop" else "ALL")
                )
            )
        )
        tier_dd.value = qt_filter_state["tier"]
        surf_dd.value = qt_filter_state["surf"]
        diag_dd.value = qt_filter_state["diag"]
        _rebuild_presets_bar()
        _rebuild_qt_units()
        page.update()

    def _rebuild_presets_bar() -> None:
        base = _lens_units()
        cnt_qw = sum(1 for u in base if u.get("is_quick_win"))
        cnt_hdr = sum(1 for u in base if u.get("qt_surface") == "header_public")
        cnt_leak = sum(1 for u in base if int(u.get("domain_ui_leak_count", 0) or 0) > 0)
        cnt_loop = sum(1 for u in base if int(u.get("event_loop_count", 0) or 0) > 0)
        cnt_moc = sum(1 for u in base if int(u.get("tier", 3) or 3) == 2)
        cnt_traps = sum(
            1
            for u in base
            if int(u.get("qrc_refs_count", 0) or 0) > 0
            or int(u.get("qobject_ownership_count", 0) or 0) > 0
            or int(u.get("ui_xml_connections_count", 0) or 0) > 0
        )
        specs = [
            ("all", f"Todas ({len(base)})", p.accent_primary),
            ("quick_wins", f"Quick Wins — Trocar Hoje ({cnt_qw})", p.accent_success),
            ("header_public", f"Limpar API .h c/ Consumidores ({cnt_hdr})", p.accent_warning),
            ("leak", f"Vazamento Domínio→UI ({cnt_leak})", p.accent_danger),
            ("traps", f"Armadilhas .qrc / QObject ({cnt_traps})", "#F97316"),
            ("loop", f"Event Loop / QThread ({cnt_loop})", "#C084FC"),
            ("moc", f"Desacoplar MOC / Tier 2 ({cnt_moc})", "#38BDF8"),
        ]
        p_btns: list[ft.Control] = []
        for pid, plbl, pcol in specs:
            is_act = qt_filter_state["preset"] == pid
            if is_act:
                p_btns.append(
                    ft.FilledButton(
                        content=plbl,
                        bgcolor=pcol,
                        color="#0B1120" if pcol in (p.accent_success, p.accent_warning, "#38BDF8") else "#FFFFFF",
                        on_click=lambda _e, _pid=pid: _apply_preset(_pid),
                    )
                )
            else:
                p_btns.append(
                    ft.OutlinedButton(
                        content=plbl,
                        on_click=lambda _e, _pid=pid: _apply_preset(_pid),
                    )
                )
        presets_row.controls = p_btns

    def _build_xray_panel(u: dict, u_scroll_key: str) -> ft.Control:
        f_entries = list(u.get("file_entries") or [])
        if not f_entries and u.get("path"):
            f_entries = [
                {
                    "path": u.get("path"),
                    "rel_path": u.get("rel_path") or u.get("path"),
                    "name": u.get("short_name") or u.get("unit_name"),
                    "role": "impl",
                    "line": u.get("line") or 1,
                }
            ]
        file_btns: list[ft.Control] = []
        for fe in f_entries[:10]:
            fp = str(fe.get("path") or "")
            fln = int(fe.get("line") or 1)
            frel = str(fe.get("rel_path") or fe.get("name") or fp)
            fname = str(fe.get("name") or frel)
            file_btns.append(
                ft.OutlinedButton(
                    content=f"{frel} (L{fln})",
                    icon=icon("CODE"),
                    on_click=lambda _e, _fp=fp, _ln=fln, _ctx=fname, _sk=u_scroll_key: jump_to_code(
                        _fp,
                        _ln,
                        origin_tab_id="qt",
                        origin_label="Qt Framework",
                        origin_context=_ctx,
                        origin_scroll_key=_sk,
                    ),
                )
            )

        hdr_grps = list(u.get("header_std_groups") or [])
        impl_grps = list(u.get("impl_std_groups") or [])
        hdr_incs = list(u.get("header_qt_includes") or [])
        consumers_list = list(u.get("consumer_units") or [])
        steps_list = list(u.get("removal_steps") or [])

        hdr_inc_btns: list[ft.Control] = []
        for hi in hdr_incs[:8]:
            hip = str(hi.get("path") or "")
            hiln = int(hi.get("line") or 1)
            hinc = str(hi.get("include") or "")
            hdr_inc_btns.append(
                ft.OutlinedButton(
                    content=f"#include <{hinc}> (L{hiln})",
                    on_click=lambda _e, _fp=hip, _ln=hiln, _ctx=hinc, _sk=u_scroll_key: jump_to_code(
                        _fp,
                        _ln,
                        origin_tab_id="qt",
                        origin_label="Qt Framework",
                        origin_context=_ctx,
                        origin_scroll_key=_sk,
                    ),
                )
            )

        cons_chips: list[ft.Control] = [
            ft.Container(
                bgcolor=p.bg_surface,
                border=ft.Border.all(1, p.accent_warning),
                border_radius=999,
                padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                content=ft.Text(str(cn), size=10, color=p.accent_warning, weight=ft.FontWeight.W_600),
            )
            for cn in consumers_list[:15]
        ]

        copy_status_txt = ft.Text("", size=11, color=p.accent_success, weight=ft.FontWeight.W_600)

        async def _copy_unit_plan(_e, _u=u, _st=copy_status_txt) -> None:
            md_txt = _build_unit_playbook_md(_u)
            try:
                if clipboard_svc is not None:
                    await clipboard_svc.set(md_txt)
                    _st.value = "Roteiro Markdown copiado para a área de transferência!"
                    page.update()
                    return
            except Exception:
                pass
            _st.value = "Roteiro pronto (selecione abaixo se a área de transferência estiver indisponível)."
            page.update()

        copy_btn = ft.FilledButton(
            content="Copiar Roteiro (Markdown p/ PR)",
            icon=icon("CONTENT_COPY"),
            bgcolor=p.accent_success,
            color="#0B1120",
            on_click=_copy_unit_plan,
        )

        xray_blocks: list[ft.Control] = [
            ft.Divider(height=1, color=p.border_subtle),
            ft.Row(
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                controls=[
                    ft.Text(
                        f"Raio-X de Remoção — {u.get('qt_surface_label') or u.get('qt_surface') or ''}",
                        size=12,
                        weight=ft.FontWeight.BOLD,
                        color="#41CD52",
                    ),
                    ft.Row(tight=True, spacing=8, controls=[copy_status_txt, copy_btn]),
                ],
            ),
            ft.Text("Arquivos da Unidade (clique para abrir):", size=11, weight=ft.FontWeight.BOLD, color=p.text_muted),
            ft.Row(wrap=True, spacing=6, run_spacing=6, controls=file_btns) if file_btns else ft.Container(),
            ft.Text(
                f"API Pública (.h): {', '.join(hdr_grps) if hdr_grps else 'Nenhum tipo Qt exposto no header .h'}  •  "
                f"Só interno (.cpp): {', '.join(impl_grps) if impl_grps else '—'}",
                size=11,
                color=p.text_primary,
            ),
        ]
        if hdr_inc_btns:
            xray_blocks.append(ft.Row(wrap=True, spacing=6, run_spacing=6, controls=hdr_inc_btns))

        xray_blocks.append(
            ft.Text(
                f"Quem Consome esta Unidade (Fan-In: {int(u.get('consumers', 0) or 0)}):",
                size=11,
                weight=ft.FontWeight.BOLD,
                color=p.text_muted,
            )
        )
        if cons_chips:
            xray_blocks.append(ft.Row(wrap=True, spacing=6, run_spacing=6, controls=cons_chips))
        else:
            xray_blocks.append(
                ft.Text(
                    "Zero consumidores externos detectados — seguro migrar isoladamente!",
                    size=11,
                    color=p.accent_success,
                    weight=ft.FontWeight.W_600,
                )
            )

        xray_blocks.append(
            ft.Text("Roteiro Cirúrgico de Remoção:", size=11, weight=ft.FontWeight.BOLD, color="#41CD52")
        )
        for idx_s, st_txt in enumerate(steps_list, start=1):
            xray_blocks.append(ft.Text(f"{idx_s}. {st_txt}", size=11.5, color=p.text_primary, selectable=True))

        return ft.Container(
            margin=ft.Margin.only(top=8) if hasattr(ft, "Margin") else None,
            bgcolor=p.bg_surface,
            border=ft.Border.all(1, "#41CD52"),
            border_radius=6,
            padding=10,
            content=ft.Column(spacing=6, controls=xray_blocks),
        )

    def _rebuild_qt_units() -> None:
        tf = qt_filter_state["tier"]
        sf = qt_filter_state["surf"]
        mf = qt_filter_state["mod"]
        df = qt_filter_state["diag"]
        q = qt_filter_state["q"].strip().lower()
        base = _lens_units()
        visible: list[dict] = []
        for u in base:
            if tf != "ALL" and str(u.get("tier", "")) != tf:
                continue
            if sf != "ALL" and str(u.get("qt_surface", "")) != sf:
                continue
            if mf != "ALL" and mf not in (u.get("modules") or []):
                continue
            if df == "quick_win" and not u.get("is_quick_win"):
                continue
            if df == "consumers" and int(u.get("consumers", 0) or 0) <= 0:
                continue
            if df == "loop" and int(u.get("event_loop_count", 0) or 0) <= 0:
                continue
            if df == "leak" and int(u.get("domain_ui_leak_count", 0) or 0) <= 0:
                continue
            if df == "traps" and not (
                int(u.get("qrc_refs_count", 0) or 0) > 0
                or int(u.get("qobject_ownership_count", 0) or 0) > 0
                or int(u.get("ui_xml_connections_count", 0) or 0) > 0
            ):
                continue
            if q:
                hay = (
                    f"{u.get('unit_name', '')} {u.get('rel_path', '')} "
                    f"{' '.join(u.get('files') or [])} {' '.join(u.get('modules') or [])} "
                    f"{' '.join(u.get('consumer_units') or [])}"
                ).lower()
                if q not in hay:
                    continue
            visible.append(u)

        shown = visible[:120]
        units_count_txt.value = (
            f"Exibindo {len(shown)} de {len(visible)} unidade(s) filtrada(s) (escopo atual: {len(base)}, total: {len(qt_units)})"
        )
        rows_ui: list[ft.Control] = []
        surf_style = {
            "impl_only": (p.accent_success, "Só .cpp — Seguro"),
            "header_leaf": ("#38BDF8", "Header Folha"),
            "header_public": (p.accent_warning, "API Pública .h"),
            "ui_artifact": ("#C084FC", "Artefato UI"),
        }
        for idx_u, u in enumerate(shown):
            u_key = f"{u.get('unit_name', '')}::{u.get('rel_path', idx_u)}"
            u_scroll_key = f"qt-unit-{idx_u}"
            is_open = u_key in expanded_units
            tier_i = int(u.get("tier", 3) or 3)
            t_col = p.accent_success if tier_i == 1 else (p.accent_primary if tier_i == 2 else p.accent_warning)
            fan_in = int(u.get("consumers", 0) or 0)
            fan_col = p.accent_danger if fan_in >= 5 else (p.accent_warning if fan_in > 0 else p.text_muted)
            u_path = str(u.get("path") or "")
            u_line = int(u.get("line") or 1)
            u_short = str(u.get("short_name") or u.get("unit_name") or "Unidade Qt")
            s_col, s_lbl = surf_style.get(str(u.get("qt_surface") or ""), (p.text_muted, str(u.get("qt_surface_label") or "")))
            acop = (
                f"MOC={u.get('moc_count', 0)} · UI={u.get('ui_count', 0)}"
                + (f" · Loop={u.get('event_loop_count', 0)}" if int(u.get("event_loop_count", 0) or 0) else "")
                + (f" · LeakUI={u.get('domain_ui_leak_count', 0)}" if int(u.get("domain_ui_leak_count", 0) or 0) else "")
                + (f" · QRC={u.get('qrc_refs_count', 0)}" if int(u.get("qrc_refs_count", 0) or 0) else "")
                + (f" · Own={u.get('qobject_ownership_count', 0)}" if int(u.get("qobject_ownership_count", 0) or 0) else "")
            )

            def _toggle_xray(_e, _k=u_key) -> None:
                if _k in expanded_units:
                    expanded_units.remove(_k)
                else:
                    expanded_units.add(_k)
                _rebuild_qt_units()
                page.update()

            u_btns: list[ft.Control] = [
                ft.OutlinedButton(
                    content="Fechar Raio-X" if is_open else "Raio-X",
                    icon=icon("VISIBILITY_OFF" if is_open else "SEARCH"),
                    on_click=_toggle_xray,
                )
            ]
            if u_path:
                u_btns.append(
                    ft.FilledButton(
                        content=f"Ver no Código (L{u_line})",
                        icon=icon("CODE"),
                        bgcolor=p.accent_primary,
                        color="#FFFFFF",
                        on_click=lambda _e, _fp=u_path, _ln=u_line, _ctx=u_short, _sk=u_scroll_key: jump_to_code(
                            _fp,
                            _ln,
                            origin_tab_id="qt",
                            origin_label="Qt Framework",
                            origin_context=_ctx,
                            origin_scroll_key=_sk,
                        ),
                    )
                )
                if not u_path.startswith("<"):
                    u_btns.append(
                        ft.OutlinedButton(
                            content="Abrir",
                            icon=icon("OPEN_IN_NEW"),
                            on_click=lambda _e, _fp=u_path: open_file_action(_fp),
                        )
                    )

            badges_row: list[ft.Control] = [
                ft.Container(
                    bgcolor=p.bg_surface,
                    border=ft.Border.all(1, t_col),
                    border_radius=999,
                    padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                    content=ft.Text(f"Tier {tier_i}", size=10, weight=ft.FontWeight.BOLD, color=t_col),
                )
            ]
            if u.get("is_quick_win"):
                badges_row.append(
                    ft.Container(
                        bgcolor="#10B98122",
                        border=ft.Border.all(1, p.accent_success),
                        border_radius=999,
                        padding=ft.Padding.symmetric(horizontal=7, vertical=2),
                        content=ft.Text("QUICK WIN", size=9.5, weight=ft.FontWeight.BOLD, color=p.accent_success),
                    )
                )
            if s_lbl:
                badges_row.append(
                    ft.Container(
                        bgcolor=p.bg_surface,
                        border=ft.Border.all(1, s_col),
                        border_radius=999,
                        padding=ft.Padding.symmetric(horizontal=7, vertical=2),
                        content=ft.Text(s_lbl, size=9.5, weight=ft.FontWeight.W_600, color=s_col),
                    )
                )
            badges_row.append(
                ft.Text(
                    str(u.get("unit_name") or ""),
                    size=12,
                    weight=ft.FontWeight.BOLD,
                    color=p.text_primary,
                    expand=True,
                )
            )

            card_inner: list[ft.Control] = [
                ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=10,
                    controls=[
                        ft.Column(
                            spacing=2,
                            expand=True,
                            controls=[
                                ft.Row(
                                    spacing=6,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                    controls=badges_row,
                                ),
                                ft.Text(
                                    f"{u.get('wave', '')}  •  Fan-In: {fan_in}  •  "
                                    f"Módulos: {', '.join(u.get('modules') or ['QtCore'])}  •  {acop}",
                                    size=11,
                                    color=fan_col if fan_in > 0 else p.text_muted,
                                ),
                            ],
                        ),
                        ft.Row(tight=True, spacing=6, controls=u_btns),
                    ],
                )
            ]
            if is_open:
                card_inner.append(_build_xray_panel(u, u_scroll_key))

            rows_ui.append(
                ft.Container(
                    key=ft.ScrollKey(u_scroll_key) if hasattr(ft, "ScrollKey") else u_scroll_key,
                    bgcolor=p.bg_elevated,
                    border=ft.Border.all(
                        1,
                        p.accent_danger
                        if int(u.get("domain_ui_leak_count", 0) or 0)
                        else (p.accent_success if u.get("is_quick_win") else p.border_subtle),
                    ),
                    border_radius=8,
                    padding=ft.Padding.symmetric(horizontal=10, vertical=8),
                    content=ft.Column(spacing=4, controls=card_inner),
                )
            )
        if not rows_ui:
            rows_ui.append(info_banner("Nenhuma unidade lógica Qt corresponde aos filtros aplicados.", "info"))
        elif len(visible) > 120:
            rows_ui.append(
                ft.Text(
                    f"Exibindo as 120 primeiras de {len(visible)} unidades. Use os filtros acima para refinar.",
                    size=11,
                    color=p.text_muted,
                )
            )
        units_list_col.controls = rows_ui

    tier_dd.on_select = lambda e: (
        qt_filter_state.__setitem__("tier", e.control.value or "ALL"),
        qt_filter_state.__setitem__("preset", "custom"),
        _rebuild_presets_bar(),
        _rebuild_qt_units(),
        page.update(),
    )
    surf_dd.on_select = lambda e: (
        qt_filter_state.__setitem__("surf", e.control.value or "ALL"),
        qt_filter_state.__setitem__("preset", "custom"),
        _rebuild_presets_bar(),
        _rebuild_qt_units(),
        page.update(),
    )
    mod_dd.on_select = lambda e: (
        qt_filter_state.__setitem__("mod", e.control.value or "ALL"),
        _rebuild_qt_units(),
        page.update(),
    )
    diag_dd.on_select = lambda e: (
        qt_filter_state.__setitem__("diag", e.control.value or "ALL"),
        qt_filter_state.__setitem__("preset", "custom"),
        _rebuild_presets_bar(),
        _rebuild_qt_units(),
        page.update(),
    )
    search_tf.on_change = lambda e: (
        qt_filter_state.__setitem__("q", e.control.value or ""),
        _rebuild_qt_units(),
        page.update(),
    )

    lens_bar = ft.Row(wrap=True, spacing=8, run_spacing=6)

    def _set_lens(next_lens: str) -> None:
        qt_filter_state["lens"] = next_lens
        _rebuild_lens_bar()
        _rebuild_presets_bar()
        _rebuild_qt_units()
        page.update()

    def _rebuild_lens_bar() -> None:
        is_all = qt_filter_state["lens"] == "all"
        lens_bar.controls = [
            ft.Text("Lente de Remoção (sem re-escanear):", size=11, weight=ft.FontWeight.BOLD, color=p.text_muted),
            (
                ft.FilledButton(
                    content="Remoção Total (Todas as Camadas)",
                    bgcolor=p.accent_primary,
                    color="#FFFFFF",
                    on_click=lambda _e: _set_lens("all"),
                )
                if is_all
                else ft.OutlinedButton(
                    content="Remoção Total (Todas as Camadas)",
                    on_click=lambda _e: _set_lens("all"),
                )
            ),
            (
                ft.FilledButton(
                    content="Foco no Core/Domínio (Ocultar Pasta UI)",
                    bgcolor="#41CD52",
                    color="#0B1120",
                    on_click=lambda _e: _set_lens("core_only"),
                )
                if not is_all
                else ft.OutlinedButton(
                    content="Foco no Core/Domínio (Ocultar Pasta UI)",
                    on_click=lambda _e: _set_lens("core_only"),
                )
            ),
        ]

    _rebuild_lens_bar()
    _rebuild_presets_bar()
    _rebuild_qt_units()

    qt_filter_bar = ft.Row(
        wrap=True,
        spacing=8,
        run_spacing=8,
        controls=[tier_dd, surf_dd, mod_dd, diag_dd, search_tf],
    )

    qt_cards: list[ft.Control] = [
        surface_card(
            f"Mesa de Cirurgia Qt — Versão: {vers_txt} · Estratégia: {strat_label}",
            subtitle=qt_sec.summary + (f"  •  Artefatos: {art_summary}" if art_summary else ""),
            content=ft.Column(spacing=10, controls=[lens_bar, qt_kpis]),
        ),
        *diag_cards,
        surface_card(
            "Fila de Remoção por Unidade Lógica (.h / .cpp / .ui) & Raio-X",
            subtitle="Use os atalhos de 1 clique para atacar os Quick Wins, clique em 'Raio-X' para ver consumidores e roteiro passo a passo, ou 'Ver no Código' (com '← Voltar').",
            content=ft.Column(
                spacing=8,
                controls=[
                    presets_row,
                    qt_filter_bar,
                    units_count_txt,
                    units_list_col,
                ],
            ),
        ),
    ]

    # Append concrete Qt -> std:: mapping table and Qt Modules reach table
    for tbl in (qt_sec.tables or [])[1:]:
        qt_cards.append(
            surface_card(
                str(tbl.get("title", "Tabela Qt")),
                content=styled_data_table(
                    list(tbl.get("headers", [])),
                    list(tbl.get("rows", [])),
                ),
            )
        )

    if qt_sec.recommendations:
        qt_cards.append(
            surface_card(
                "Roteiro Recomendado de Remoção / Estratégia Qt",
                content=ft.Column(
                    spacing=4,
                    controls=[ft.Text(f"• {r}", size=12, color=p.text_primary) for r in qt_sec.recommendations],
                ),
            )
        )

    return ft.Column(scroll=ft.ScrollMode.ALWAYS, expand=True, spacing=12, controls=qt_cards), len(qt_units)
