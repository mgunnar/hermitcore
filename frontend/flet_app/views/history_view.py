"""Project History & Remediation Burn-down Progress view (Flet 1.x) with one-click Re-Scan."""

from __future__ import annotations

import threading
import time
from typing import Callable

import flet as ft

from frontend.flet_app.components import info_banner, kpi_card, severity_badge, surface_card
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon, palette
from hermitcore.service import ScanProgressEvent, get_locale, t


def build_history_view(
    page: ft.Page,
    state: AuditAppState,
    *,
    file_picker: ft.FilePicker,
    on_open_audit: Callable[[str], None],
) -> ft.Control:
    """Build the 'Histórico & Progresso' burn-down dashboard with live Re-Scan."""
    pal = palette()
    ACCENT_DANGER = pal.accent_danger
    ACCENT_PRIMARY = pal.accent_primary
    ACCENT_SUCCESS = pal.accent_success
    ACCENT_WARNING = pal.accent_warning
    BG_ELEVATED = pal.bg_elevated
    BG_SURFACE = pal.bg_surface
    BORDER_SUBTLE = pal.border_subtle
    TEXT_MUTED = pal.text_muted
    TEXT_PRIMARY = pal.text_primary
    is_en = get_locale().startswith("en")
    hist_tf = ft.TextField(
        label=t("history.field.dir"),
        value=state.history_dir or state.output_dir,
        expand=True,
        border_color=BORDER_SUBTLE,
    )
    progress_area = ft.Column(spacing=12)
    runs_col = ft.Column(spacing=8)
    compare_box = ft.Column(spacing=8)
    baseline_dd = ft.Dropdown(label=t("history.dd.baseline"), width=290, options=[])
    current_dd = ft.Dropdown(label=t("history.dd.current"), width=290, options=[])

    def _render_progress_dashboard() -> None:
        prog = state.progress_summary
        if prog is None or prog.runs_count == 0:
            progress_area.controls = [
                info_banner(t("history.empty"), "info")
            ]
            return

        # KPI cards for remediation progress
        pct_str = f"{prog.completion_percent:.0f}%"
        delta_txt = (
            f"{prog.baseline_findings} → {prog.latest_findings}"
            if prog.runs_count >= 2
            else f"{prog.latest_findings} (baseline)"
        )
        kpis = ft.Row(
            spacing=12,
            controls=[
                kpi_card(t("history.kpi.progress"), pct_str, ACCENT_SUCCESS if prog.completion_percent > 0 else ACCENT_PRIMARY, "TRENDING_UP"),
                kpi_card(t("history.kpi.issues_delta"), delta_txt, ACCENT_SUCCESS if prog.latest_findings < prog.baseline_findings else ACCENT_WARNING, "BUG_REPORT"),
                kpi_card(t("history.kpi.resolved"), str(prog.findings_resolved_since_baseline), ACCENT_SUCCESS, "CHECK_CIRCLE_OUTLINE"),
                kpi_card(t("history.kpi.remaining"), f"~{int(round(prog.hours_remaining_mid))}h" if prog.hours_remaining_mid > 0 else "0h", ACCENT_PRIMARY, "SCHEDULE"),
                kpi_card(t("history.kpi.saved"), prog.hours_saved_friendly, ACCENT_SUCCESS if prog.hours_saved_mid > 0 else TEXT_MUTED, "SAVINGS"),
            ],
        )

        # Visual Burn-down Bars per chronological execution
        max_f = max([pt.findings_total for pt in prog.timeline] or [1]) or 1
        bar_rows: list[ft.Control] = []
        for idx, pt in enumerate(prog.timeline, start=1):
            ratio = min(1.0, pt.findings_total / max_f)
            if idx == 1:
                evo_txt = "Initial baseline" if is_en else "Baseline inicial"
                evo_col = TEXT_MUTED
            elif pt.delta_vs_previous < 0:
                evo_txt = (
                    f"↓ Improved ({pt.delta_vs_previous} issues · -{pt.resolved_vs_previous} resolved)"
                    if is_en
                    else f"↓ Melhorou ({pt.delta_vs_previous} issues · -{pt.resolved_vs_previous} resolvido(s))"
                )
                evo_col = ACCENT_SUCCESS
            elif pt.delta_vs_previous > 0:
                evo_txt = (
                    f"↑ Regressed (+{pt.delta_vs_previous} issues · +{pt.new_vs_previous} new)"
                    if is_en
                    else f"↑ Piorou (+{pt.delta_vs_previous} issues · +{pt.new_vs_previous} novo(s))"
                )
                evo_col = ACCENT_DANGER
            else:
                evo_txt = "= Stable (0 changes)" if is_en else "= Estável (0 alterações)"
                evo_col = TEXT_MUTED
            bar_color = ACCENT_SUCCESS if pt.trend_status == "improved" else (ACCENT_DANGER if pt.trend_status == "regressed" else ACCENT_PRIMARY)
            proj_lbl = pt.project_name or prog.project_name or ("Project" if is_en else "Projeto")
            meta_badges: list[ft.Control] = []
            if pt.tool_version:
                meta_badges.append(
                    ft.Container(
                        bgcolor=BG_SURFACE,
                        border=ft.Border.all(1, BORDER_SUBTLE),
                        border_radius=999,
                        padding=ft.Padding.symmetric(horizontal=6, vertical=1),
                        content=ft.Text(f"v{pt.tool_version}", size=9.5, color=TEXT_MUTED, weight=ft.FontWeight.W_600),
                    )
                )
            if pt.engine_version_changed:
                meta_badges.append(
                    ft.Container(
                        bgcolor="#78350F44",
                        border=ft.Border.all(1, ACCENT_WARNING),
                        border_radius=999,
                        padding=ft.Padding.symmetric(horizontal=7, vertical=1),
                        tooltip=(
                            "Mudança de versão do motor HermitCore entre execuções: "
                            "variações podem refletir novas regras ou consolidação de unidades."
                        ),
                        content=ft.Text(
                            f"Motor v{pt.previous_tool_version} → v{pt.tool_version}",
                            size=9.5,
                            color=ACCENT_WARNING,
                            weight=ft.FontWeight.BOLD,
                        ),
                    )
                )
            if pt.sandbox_verified:
                meta_badges.append(
                    ft.Container(
                        bgcolor="#064E3B44",
                        border=ft.Border.all(1, ACCENT_SUCCESS),
                        border_radius=999,
                        padding=ft.Padding.symmetric(horizontal=7, vertical=1),
                        tooltip="Artefatos de validação do Sandbox Verifier encontrados nesta auditoria.",
                        content=ft.Text(
                            f"✓ {pt.sandbox_label or 'Clang Verificado'}",
                            size=9.5,
                            color=ACCENT_SUCCESS,
                            weight=ft.FontWeight.BOLD,
                        ),
                    )
                )
            bar_rows.append(
                ft.Container(
                    bgcolor=BG_ELEVATED,
                    border=ft.Border.all(1, ACCENT_WARNING if pt.engine_version_changed else BORDER_SUBTLE),
                    border_radius=8,
                    padding=10,
                    content=ft.Column(
                        spacing=4,
                        controls=[
                            ft.Row(
                                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                                controls=[
                                    ft.Row(
                                        spacing=6,
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        controls=[
                                            ft.Text(
                                                f"#{idx}  {proj_lbl}  •  {pt.timestamp_label}  ({pt.audit_id})",
                                                size=12,
                                                weight=ft.FontWeight.W_600,
                                                color=TEXT_PRIMARY,
                                            ),
                                            *meta_badges,
                                        ],
                                    ),
                                    ft.Text(
                                        f"{pt.findings_total} issues (Crit:{pt.critical} High:{pt.high} Med:{pt.medium} Low:{pt.low})  •  {pt.hours_friendly}  |  {evo_txt}",
                                        size=11,
                                        color=evo_col,
                                        weight=ft.FontWeight.W_600 if idx > 1 else None,
                                    ),
                                ],
                            ),
                            ft.ProgressBar(value=ratio, height=8, color=bar_color, bgcolor=BG_SURFACE),
                        ],
                    ),
                )
            )

        # Show what changed in the most recent re-scan automatically!
        recent_changes: list[ft.Control] = []
        if prog.latest_vs_previous is not None:
            d = prog.latest_vs_previous
            res_list = [
                ft.Row(spacing=8, controls=[severity_badge(f["severity"]), ft.Text(f"{'Resolved' if is_en else 'Resolvido'}: {f['rule_id']} ({f['scope']})", size=12, color=ACCENT_SUCCESS)])
                for f in d.resolved_findings[:10]
            ]
            new_list = [
                ft.Row(spacing=8, controls=[severity_badge(f["severity"]), ft.Text(f"{'New' if is_en else 'Novo'}: {f['rule_id']} ({f['scope']})", size=12, color=ACCENT_DANGER)])
                for f in d.new_findings[:10]
            ]
            recent_changes.append(
                surface_card(
                    (
                        f"What changed in the latest re-audit ({d.baseline_id} → {d.current_id})"
                        if is_en
                        else f"O que mudou na última re-análise ({d.baseline_id} → {d.current_id})"
                    ),
                    content=ft.Column(
                        spacing=6,
                        controls=[
                            ft.Text(
                                (
                                    f"Resolved: {len(d.resolved_findings)}  •  New: {len(d.new_findings)}  •  Persisting: {d.persisting_count}"
                                    if is_en
                                    else f"Resolvidos: {len(d.resolved_findings)}  •  Novos: {len(d.new_findings)}  •  Persistentes: {d.persisting_count}"
                                ),
                                size=12,
                                weight=ft.FontWeight.W_600,
                                color=TEXT_PRIMARY,
                            ),
                            *res_list,
                            *new_list,
                            *(
                                [ft.Text(
                                    "No finding changes detected between the last two executions."
                                    if is_en
                                    else "Nenhuma alteração de findings detectada entre as duas últimas execuções.",
                                    size=12,
                                    color=TEXT_MUTED,
                                )]
                                if not res_list and not new_list
                                else []
                            ),
                        ],
                    ),
                )
            )

        scope_notes: list[ft.Control] = []
        if prog.excluded_other_project_count > 0:
            scope_notes.append(
                info_banner(
                    f"Série isolada apenas para o projeto '{prog.project_name}' "
                    f"({prog.excluded_other_project_count} execução(ões) de outro(s) projeto(s) na mesma pasta de saída foram separadas).",
                    "info",
                )
            )
        if prog.excluded_other_profile_count > 0:
            other_rows: list[ft.Control] = []
            for o in (prog.other_profile_runs or [])[:6]:
                diffs = o.get("differences") or []
                diff_txt = f" ({'; '.join(diffs)})" if diffs else ""
                other_rows.append(
                    ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        spacing=8,
                        controls=[
                            ft.Text(
                                f"• {o.get('date_label', o.get('audit_id', ''))} — {o.get('findings_total', 0)} issues — "
                                f"{o.get('analysis_profile_label', 'Outro perfil')}{diff_txt}",
                                size=11,
                                color=TEXT_PRIMARY,
                                expand=True,
                            ),
                            ft.OutlinedButton(
                                content=t("history.btn.open"),
                                icon=icon("OPEN_IN_NEW"),
                                on_click=lambda _ev, _p=str(o.get("path", "")): on_open_audit(_p),
                            ),
                        ],
                    )
                )
            scope_notes.append(
                surface_card(
                    (
                        f"Comparability Preserved — {prog.excluded_other_profile_count} execution(s) with different parameters"
                        if is_en
                        else f"Comparabilidade Preservada — {prog.excluded_other_profile_count} execução(ões) com outros parâmetros"
                    ),
                    subtitle=(
                        "Separated from this chart to avoid distorting the progress curve; click 'Open' to inspect directly."
                        if is_en
                        else "Separadas deste gráfico para evitar distorção da curva de progresso; clique em 'Abrir' para inspecionar diretamente."
                    ),
                    content=ft.Column(spacing=6, controls=other_rows),
                )
            )
        prof_sub = (
            (
                f"Root: {prog.latest_root_path}  •  {prog.runs_count} comparable run(s)"
                + (f"  •  Profile: {prog.analysis_profile_label}" if prog.analysis_profile_label else "")
            )
            if is_en
            else (
                f"Raiz: {prog.latest_root_path}  •  {prog.runs_count} execução(ões) comparável(is)"
                + (f"  •  Perfil: {prog.analysis_profile_label}" if prog.analysis_profile_label else "")
            )
        )
        progress_area.controls = [
            kpis,
            *scope_notes,
            surface_card(
                (
                    f"Overall Progress — {prog.project_name or 'Project'} ({pct_str} completed since baseline)"
                    if is_en
                    else f"Progresso Geral — {prog.project_name or 'Projeto'} ({pct_str} concluído desde o baseline)"
                ),
                subtitle=prof_sub,
                content=ft.Column(
                    spacing=10,
                    controls=[
                        ft.ProgressBar(
                            value=min(1.0, max(0.0, prog.completion_percent / 100.0)),
                            height=12,
                            color=ACCENT_SUCCESS,
                            bgcolor=BG_ELEVATED,
                        ),
                        *bar_rows,
                    ],
                ),
            ),
            *recent_changes,
        ]

    def _load_history(_e=None) -> None:
        runs = state.refresh_history(hist_tf.value or "")
        if runs and runs[0].root_path and not state.root_path:
            state.root_path = runs[0].root_path
        if hist_tf.value:
            state.output_dir = hist_tf.value
            state.history_dir = hist_tf.value
            state.save_app_settings()
        _render_progress_dashboard()

        opts = [
            ft.DropdownOption(
                key=r.path,
                text=f"{r.project_name or 'Projeto'} • {r.date_label or r.audit_id} ({r.findings_total} issues)",
            )
            for r in runs
        ]
        baseline_dd.options = opts
        current_dd.options = opts
        if len(runs) >= 2:
            current_dd.value = runs[0].path
            baseline_dd.value = runs[1].path
        elif len(runs) == 1:
            current_dd.value = runs[0].path
            baseline_dd.value = runs[0].path

        cards: list[ft.Control] = []
        for r in runs:
            crit_c = r.by_severity.get("Critical", 0)
            high_c = r.by_severity.get("High", 0)
            med_c = r.by_severity.get("Medium", 0)
            low_c = r.by_severity.get("Low", 0)
            run_badges: list[ft.Control] = []
            if r.tool_version:
                run_badges.append(
                    ft.Container(
                        bgcolor=BG_SURFACE,
                        border=ft.Border.all(1, BORDER_SUBTLE),
                        border_radius=999,
                        padding=ft.Padding.symmetric(horizontal=6, vertical=1),
                        content=ft.Text(f"v{r.tool_version}", size=9.5, color=TEXT_MUTED, weight=ft.FontWeight.W_600),
                    )
                )
            if r.sandbox_verified:
                run_badges.append(
                    ft.Container(
                        bgcolor="#064E3B44",
                        border=ft.Border.all(1, ACCENT_SUCCESS),
                        border_radius=999,
                        padding=ft.Padding.symmetric(horizontal=7, vertical=1),
                        content=ft.Text(
                            f"✓ {r.sandbox_label or 'Clang Verificado'}",
                            size=9.5,
                            color=ACCENT_SUCCESS,
                            weight=ft.FontWeight.BOLD,
                        ),
                    )
                )
            cards.append(
                ft.Container(
                    bgcolor=BG_ELEVATED,
                    border=ft.Border.all(1, BORDER_SUBTLE),
                    border_radius=8,
                    padding=12,
                    content=ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        controls=[
                            ft.Column(
                                spacing=2,
                                expand=True,
                                controls=[
                                    ft.Row(
                                        spacing=6,
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        controls=[
                                            ft.Text(
                                                f"{r.project_name or 'Projeto'}  —  {r.date_label or r.audit_id}",
                                                size=13,
                                                weight=ft.FontWeight.W_600,
                                                color=TEXT_PRIMARY,
                                            ),
                                            *run_badges,
                                        ],
                                    ),
                                    ft.Text(
                                        (
                                            f"ID: {r.audit_id}  •  Issues: {r.findings_total} "
                                            f"(Crit:{crit_c} High:{high_c} Med:{med_c} Low:{low_c})  •  "
                                            f"Effort: {r.hours_friendly or '-'}  •  PDF: {'Yes' if r.has_pdf else 'No'}"
                                            + (
                                                f"  •  Profile: {r.analysis_profile_label}"
                                                if r.analysis_profile_label
                                                else (f"  •  {r.migration_label}" if r.migration_label else "")
                                            )
                                        )
                                        if is_en
                                        else (
                                            f"ID: {r.audit_id}  •  Issues: {r.findings_total} "
                                            f"(Crit:{crit_c} High:{high_c} Med:{med_c} Low:{low_c})  •  "
                                            f"Esforço: {r.hours_friendly or '-'}  •  PDF: {'Sim' if r.has_pdf else 'Não'}"
                                            + (
                                                f"  •  Perfil: {r.analysis_profile_label}"
                                                if r.analysis_profile_label
                                                else (f"  •  {r.migration_label}" if r.migration_label else "")
                                            )
                                        ),
                                        size=11,
                                        color=TEXT_MUTED,
                                    ),
                                ],
                            ),
                            ft.FilledButton(
                                content=t("history.btn.open"),
                                icon=icon("OPEN_IN_NEW"),
                                on_click=lambda _ev, _p=r.path: on_open_audit(_p),
                            ),
                        ],
                    ),
                )
            )
        runs_col.controls = cards or [info_banner(t("history.no_runs"), "info")]
        page.update()

    async def _pick_hist_dir(_e) -> None:
        chosen = await file_picker.get_directory_path(
            dialog_title="Select project history folder" if is_en else "Selecionar pasta de histórico do projeto"
        )
        if chosen:
            hist_tf.value = chosen
            _load_history()

    def _rescan_now(_e) -> None:
        """Re-run analysis on the same project after code edits to measure progress immediately."""
        if state.is_scanning:
            return
        if state.progress_summary and state.progress_summary.latest_root_path:
            state.root_path = state.progress_summary.latest_root_path
        if hist_tf.value:
            state.output_dir = hist_tf.value
        val = state.validate_current_request()
        if not val.valid:
            page.show_dialog(
                ft.AlertDialog(
                    title=ft.Text(t("history.rescan.cannot")),
                    content=ft.Text("\n".join(val.errors)),
                    actions=[ft.FilledButton(content="OK", on_click=lambda _: (page.pop_dialog(), page.update()))],
                )
            )
            page.update()
            return

        pct_txt = ft.Text("5%", size=20, weight=ft.FontWeight.BOLD, color=ACCENT_PRIMARY)
        stg_txt = ft.Text(
            t("history.rescan.measuring"),
            size=13,
            color=TEXT_PRIMARY,
            expand=True,
            max_lines=2,
            overflow=ft.TextOverflow.ELLIPSIS,
        )
        bar = ft.ProgressBar(value=0.05, width=460, height=10, color=ACCENT_PRIMARY, bgcolor=BG_ELEVATED)
        loading_dlg = ft.AlertDialog(
            modal=True,
            bgcolor=BG_SURFACE,
            title=ft.Row(
                spacing=10,
                controls=[
                    ft.ProgressRing(width=22, height=22, stroke_width=3, color=ACCENT_PRIMARY),
                    ft.Text(t("history.rescan.running"), size=16, weight=ft.FontWeight.BOLD, color=TEXT_PRIMARY),
                ],
            ),
            content=ft.Container(
                width=460,
                content=ft.Column(
                    tight=True,
                    spacing=10,
                    horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                    controls=[
                        ft.Row(alignment=ft.MainAxisAlignment.SPACE_BETWEEN, spacing=10, controls=[stg_txt, pct_txt]),
                        bar,
                    ],
                ),
            ),
        )
        page.show_dialog(loading_dlg)
        page.update()

        prog_state = {"pct": 5}

        def _on_prog(ev: ScanProgressEvent) -> None:
            pct = max(prog_state["pct"], max(0, min(100, int(round(ev.percent * 100)))))
            prog_state["pct"] = pct
            pct_txt.value = f"{pct}%"
            stg_txt.value = ev.message
            bar.value = pct / 100.0
            page.update()
            time.sleep(0.015)

        def _worker() -> None:
            time.sleep(0.03)
            job = state.execute_scan(on_progress=_on_prog)
            if hasattr(page, "pop_dialog"):
                page.pop_dialog()
            _load_history()
            prog = state.progress_summary
            msg = (
                f"Nova análise concluída ({job.audit_id})!\n"
                f"Findings atuais: {job.findings_total} | Esforço restante: {job.total_hours_friendly}"
            )
            if prog and prog.latest_vs_previous is not None:
                d = prog.latest_vs_previous
                msg += (
                    f"\nComparado à execução anterior: "
                    f"{len(d.resolved_findings)} resolvido(s), {len(d.new_findings)} novo(s)."
                )
            done_dlg = ft.AlertDialog(
                modal=True,
                bgcolor=BG_SURFACE,
                icon=ft.Icon(icon("CHECK_CIRCLE"), color=ACCENT_SUCCESS, size=38),
                title=ft.Text(t("history.rescan.done_title"), weight=ft.FontWeight.BOLD, color=TEXT_PRIMARY),
                content=ft.Text(msg if job.success else f"{'Error' if is_en else 'Erro'}: {job.error_message}", size=13, color=TEXT_PRIMARY),
                actions=[
                    ft.OutlinedButton(content=t("history.rescan.stay"), on_click=lambda _: (page.pop_dialog(), page.update())),
                    *(
                        [
                            ft.FilledButton(
                                content=t("history.rescan.open_results"),
                                bgcolor=ACCENT_SUCCESS,
                                color=TEXT_PRIMARY,
                                on_click=lambda _: (page.pop_dialog(), on_open_audit(job.run_dir)),
                            )
                        ]
                        if job.success
                        else []
                    ),
                ],
            )
            page.show_dialog(done_dlg)
            page.update()

        if hasattr(page, "run_thread"):
            page.run_thread(_worker)
        else:
            threading.Thread(target=_worker, daemon=True).start()

    def _run_compare(_e) -> None:
        if not baseline_dd.value or not current_dd.value:
            compare_box.controls = [info_banner(t("history.compare.select_two"), "warning")]
            page.update()
            return
        try:
            delta = state.compare_runs(baseline_dd.value, current_dd.value)
            sev_chips = [
                ft.Container(
                    bgcolor=BG_SURFACE,
                    border=ft.Border.all(1, BORDER_SUBTLE),
                    border_radius=6,
                    padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                    content=ft.Text(
                        f"{sev}: {'+' if val > 0 else ''}{val}",
                        size=12,
                        color=ACCENT_DANGER if val > 0 else (ACCENT_SUCCESS if val < 0 else TEXT_MUTED),
                        weight=ft.FontWeight.W_600,
                    ),
                )
                for sev, val in delta.severity_delta.items()
            ]
            resolved_items = [
                ft.Row(spacing=8, controls=[severity_badge(f["severity"]), ft.Text(f"{f['rule_id']} ({f['scope']})", size=12, color=ACCENT_SUCCESS)])
                for f in delta.resolved_findings[:20]
            ]
            new_items = [
                ft.Row(spacing=8, controls=[severity_badge(f["severity"]), ft.Text(f"{f['rule_id']} ({f['scope']})", size=12, color=ACCENT_DANGER)])
                for f in delta.new_findings[:20]
            ]
            warn_banners: list[ft.Control] = []
            if not delta.comparable:
                diff_txt = "; ".join(delta.parameter_differences) or "Parâmetros de análise distintos."
                warn_banners.append(
                    info_banner(
                        f"Atenção — Comparação com parâmetros/projetos distintos ({diff_txt}). "
                        "A diferença de achados pode não refletir alteração no código-fonte.",
                        "warning",
                    )
                )
            compare_box.controls = [
                *warn_banners,
                info_banner(
                    f"Delta {delta.baseline_id} → {delta.current_id}: "
                    f"Resolvidos={len(delta.resolved_findings)}, Novos={len(delta.new_findings)}, "
                    f"Persistentes={delta.persisting_count}.",
                    "success" if (delta.comparable and len(delta.resolved_findings) >= len(delta.new_findings)) else "warning",
                ),
                ft.Row(wrap=True, spacing=8, controls=sev_chips),
                *(
                    [ft.Text("Findings Resolvidos:", size=12, weight=ft.FontWeight.W_600, color=ACCENT_SUCCESS), *resolved_items]
                    if resolved_items
                    else []
                ),
                *(
                    [ft.Text("Novos Findings:", size=12, weight=ft.FontWeight.W_600, color=ACCENT_DANGER), *new_items]
                    if new_items
                    else []
                ),
            ]
        except Exception as exc:
            compare_box.controls = [info_banner(f"Erro na comparação: {exc}", "error")]
        page.update()

    if hist_tf.value:
        _load_history()
    else:
        _render_progress_dashboard()

    return ft.Column(
        scroll=ft.ScrollMode.AUTO,
        expand=True,
        spacing=16,
        controls=[
            ft.Row(
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                controls=[
                    ft.Text(t("history.title"), size=22, weight=ft.FontWeight.BOLD, color=TEXT_PRIMARY),
                    ft.FilledButton(
                        content=t("history.btn.rescan"),
                        icon=icon("REFRESH"),
                        bgcolor=ACCENT_SUCCESS,
                        color=TEXT_PRIMARY,
                        on_click=_rescan_now,
                    ),
                ],
            ),
            ft.Row(
                spacing=8,
                controls=[
                    hist_tf,
                    ft.OutlinedButton(content=t("history.btn.folder"), icon=icon("FOLDER_OPEN"), on_click=_pick_hist_dir),
                    ft.FilledButton(content=t("history.btn.refresh"), icon=icon("SEARCH"), on_click=_load_history),
                ],
            ),
            progress_area,
            surface_card(t("history.card.runs"), content=runs_col),
            surface_card(
                t("history.card.compare"),
                content=ft.Column(
                    spacing=12,
                    controls=[
                        ft.Row(
                            wrap=True,
                            spacing=12,
                            controls=[
                                baseline_dd,
                                current_dd,
                                ft.FilledButton(
                                    content=t("history.btn.compare"),
                                    icon=icon("COMPARE_ARROWS"),
                                    bgcolor=ACCENT_PRIMARY,
                                    color=TEXT_PRIMARY,
                                    on_click=_run_compare,
                                ),
                            ],
                        ),
                        compare_box,
                    ],
                ),
            ),
        ],
    )
