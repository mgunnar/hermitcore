"""Scan configuration & execution view (Flet 1.x) with live modal progress and completion popup."""

from __future__ import annotations

import asyncio
import queue
import threading
import time
from typing import Callable

import flet as ft

from frontend.flet_app.components import info_banner, surface_card
from frontend.flet_app.state import AuditAppState
from frontend.flet_app.theme import icon, open_local_file, palette
from hermitcore.service import ScanJobResult, ScanProgressEvent, get_locale, t


def _fmt_hours(lo: float, hi: float, friendly: str = "") -> str:
    if friendly:
        return friendly
    is_en = get_locale().startswith("en")
    if hi <= 0:
        return "TBD" if is_en else "A definir"
    r_lo = int(round(lo))
    r_hi = int(round(hi))
    mid = int(round((lo + hi) / 2.0))
    if is_en:
        core = f"{r_hi}h" if r_lo == r_hi else f"~{mid}h ({r_lo} to {r_hi}h)"
        if mid >= 40:
            w = str(round(mid / 40.0, 1))
            return f"{core} • ~{w} weeks (1 dev)"
        if mid >= 8:
            d = str(round(mid / 8.0, 1))
            return f"{core} • ~{d} work days"
        return core
    core = f"{r_hi}h" if r_lo == r_hi else f"~{mid}h ({r_lo} a {r_hi}h)"
    if mid >= 40:
        w = str(round(mid / 40.0, 1)).replace(".", ",")
        return f"{core} • ~{w} semanas (1 dev)"
    if mid >= 8:
        d = str(round(mid / 8.0, 1)).replace(".", ",")
        return f"{core} • ~{d} dias úteis"
    return core


def build_scan_view(
    page: ft.Page,
    state: AuditAppState,
    *,
    file_picker: ft.FilePicker,
    on_scan_completed: Callable[[], None],
) -> ft.Control:
    """Build the 'Nova Auditoria' screen with live modal progress dialog and completion popup."""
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
    status_box = ft.Column(spacing=8)
    toml_preview = ft.TextField(
        multiline=True,
        read_only=True,
        min_lines=8,
        max_lines=14,
        text_style=ft.TextStyle(font_family="Consolas", size=12, color=TEXT_PRIMARY),
        border_color=BORDER_SUBTLE,
        visible=False,
    )

    def _on_root_change(e) -> None:
        state.root_path = (e.control.value or "").strip()

    def _on_root_blur(_e) -> None:
        if state.root_path:
            state.save_app_settings()

    def _on_out_change(e) -> None:
        val = (e.control.value or "").strip()
        state.output_dir = val
        if val:
            state.history_dir = val

    def _on_out_blur(_e) -> None:
        if state.output_dir:
            state.save_app_settings()

    def _on_cfg_change(e) -> None:
        state.config_path = e.control.value or ""

    def _on_cfg_blur(_e) -> None:
        state.save_app_settings()

    root_tf = ft.TextField(
        label=t("scan.field.root"),
        value=state.root_path,
        hint_text=t("scan.field.root_hint"),
        expand=True,
        border_color=BORDER_SUBTLE,
        on_change=_on_root_change,
        on_blur=_on_root_blur,
    )
    out_tf = ft.TextField(
        label=t("scan.field.output"),
        value=state.output_dir,
        hint_text=t("scan.field.output_hint"),
        expand=True,
        border_color=BORDER_SUBTLE,
        on_change=_on_out_change,
        on_blur=_on_out_blur,
    )
    cfg_tf = ft.TextField(
        label=t("scan.field.config"),
        value=state.config_path,
        hint_text=t("scan.field.config_hint"),
        expand=True,
        border_color=BORDER_SUBTLE,
        on_change=_on_cfg_change,
        on_blur=_on_cfg_blur,
    )

    async def _pick_root(_e) -> None:
        chosen = await file_picker.get_directory_path(dialog_title=t("scan.dlg.pick_root"))
        if chosen:
            state.root_path = chosen
            root_tf.value = chosen
            state.save_app_settings()
            page.update()

    async def _pick_out(_e) -> None:
        chosen = await file_picker.get_directory_path(dialog_title=t("scan.dlg.pick_output"))
        if chosen:
            state.output_dir = chosen
            state.history_dir = chosen
            out_tf.value = chosen
            state.save_app_settings()
            page.update()

    async def _pick_cfg(_e) -> None:
        files = await file_picker.pick_files(
            dialog_title=t("scan.dlg.pick_config"),
            allowed_extensions=["toml", "json"],
        )
        if files and files[0].path:
            state.config_path = files[0].path
            cfg_tf.value = files[0].path
            state.save_app_settings()
            page.update()

    # Migration profile dropdowns (populated dynamically from Backend CatalogInfoDTO)
    lang_ids = [str(l["id"]) for l in state.catalog.languages]
    mode_dd = ft.Dropdown(
        label=t("scan.field.migration_mode"),
        value=state.migration_mode,
        width=190,
        options=[ft.DropdownOption(key=m, text=m) for m in state.catalog.migration_modes],
        on_select=lambda e: setattr(state, "migration_mode", e.control.value or "upgrade"),
    )
    src_lang_dd = ft.Dropdown(
        label=t("scan.field.source_lang"),
        value=state.source_language,
        width=180,
        options=[ft.DropdownOption(key="auto", text="auto")]
        + [ft.DropdownOption(key=l, text=l) for l in lang_ids],
    )
    tgt_lang_dd = ft.Dropdown(
        label=t("scan.field.target_lang"),
        value=state.target_language,
        width=180,
        options=[ft.DropdownOption(key="same", text="same")]
        + [ft.DropdownOption(key=l, text=l) for l in lang_ids],
    )
    src_std_dd = ft.Dropdown(
        label=t("scan.field.source_std"),
        value=state.source_standard,
        width=180,
        options=[ft.DropdownOption(key="auto", text="auto")]
        + [ft.DropdownOption(key=s, text=s) for s in state.standards_for_language(state.source_language)],
        on_select=lambda e: setattr(state, "source_standard", e.control.value or "auto"),
    )
    tgt_std_dd = ft.Dropdown(
        label=t("scan.field.target_std"),
        value=state.target_standard,
        width=180,
        options=[ft.DropdownOption(key=s, text=s) for s in state.standards_for_language(state.target_language)],
        on_select=lambda e: setattr(state, "target_standard", e.control.value or "c++23"),
    )

    def _sync_standard_dropdowns(_e=None) -> None:
        state.source_language = src_lang_dd.value or "auto"
        state.target_language = tgt_lang_dd.value or "same"

        src_opts = ["auto"] + state.standards_for_language(state.source_language)
        src_std_dd.options = [ft.DropdownOption(key=s, text=s) for s in src_opts]
        if state.source_standard not in src_opts:
            state.source_standard = "auto"
            src_std_dd.value = "auto"

        eff_tgt_lang = (
            state.source_language if state.target_language == "same" else state.target_language
        )
        tgt_opts = state.standards_for_language(eff_tgt_lang)
        tgt_std_dd.options = [ft.DropdownOption(key=s, text=s) for s in tgt_opts]
        if tgt_opts and state.target_standard not in tgt_opts:
            state.target_standard = tgt_opts[-1]
            tgt_std_dd.value = state.target_standard

        if (
            state.target_language != "same"
            and state.source_language != "auto"
            and state.target_language != state.source_language
        ):
            state.migration_mode = "cross_language"
            mode_dd.value = "cross_language"
        page.update()

    src_lang_dd.on_select = _sync_standard_dropdowns
    tgt_lang_dd.on_select = _sync_standard_dropdowns

    # Language & Plugin checkboxes
    lang_checks: list[ft.Control] = []
    for lang in state.catalog.languages:
        lid = str(lang["id"])

        def _toggle_lang(e, _lid=lid) -> None:
            if e.control.value:
                state.enabled_languages.add(_lid)
            else:
                state.enabled_languages.discard(_lid)

        lang_checks.append(
            ft.Checkbox(
                label=f"{lang['display_name']} ({lid})",
                value=lid in state.enabled_languages,
                on_change=_toggle_lang,
            )
        )

    plugin_checks: list[ft.Control] = []
    for plug in state.catalog.plugins:
        pid = str(plug["id"])

        def _toggle_plug(e, _pid=pid) -> None:
            if e.control.value:
                state.enabled_plugins.add(_pid)
            else:
                state.enabled_plugins.discard(_pid)

        plugin_checks.append(
            ft.Checkbox(
                label=f"{plug['display_name']} ({pid})",
                value=pid in state.enabled_plugins,
                on_change=_toggle_plug,
            )
        )

    qt_labels = state.catalog.qt_strategy_labels or {}
    qt_strategy_dd = ft.Dropdown(
        label=t("scan.field.qt_strategy"),
        value=state.qt_strategy,
        width=310,
        options=[
            ft.DropdownOption(key=s, text=qt_labels.get(s, s))
            for s in state.catalog.qt_strategies
        ],
        on_select=lambda e: (
            setattr(state, "qt_strategy", e.control.value or "remove_framework"),
            state.save_app_settings(),
        ),
    )
    misra_profile_dd = ft.Dropdown(
        label=t("scan.field.misra_profile"),
        value=state.misra_profile,
        width=190,
        options=[ft.DropdownOption(key=p, text=p) for p in (state.catalog.misra_profiles or ["all"])],
        on_select=lambda e: setattr(state, "misra_profile", e.control.value or "all"),
    )

    pdf_switch = ft.Switch(
        label=t("scan.switch.pdf"),
        value=state.generate_pdf,
        disabled=not state.environment.pdf_available,
        on_change=lambda e: setattr(state, "generate_pdf", bool(e.control.value)),
    )
    pdf_mode_dd = ft.Dropdown(
        label=t("scan.field.pdf_mode"),
        value=state.pdf_mode,
        width=150,
        options=[ft.DropdownOption(key=m, text=m) for m in state.catalog.pdf_modes],
        on_select=lambda e: setattr(state, "pdf_mode", e.control.value or "all"),
    )
    pdf_view_dd = ft.Dropdown(
        label=t("scan.field.pdf_view"),
        value=state.pdf_view,
        width=150,
        options=[ft.DropdownOption(key=v, text=v) for v in state.catalog.pdf_views],
        on_select=lambda e: setattr(state, "pdf_view", e.control.value or "full"),
    )
    hash_bin_sw = ft.Switch(
        label=t("scan.switch.hash_bin"),
        value=state.hash_binaries,
        on_change=lambda e: setattr(state, "hash_binaries", bool(e.control.value)),
    )
    anon_sw = ft.Switch(
        label=t("scan.switch.anon"),
        value=state.anonymize_paths,
        on_change=lambda e: setattr(state, "anonymize_paths", bool(e.control.value)),
    )

    run_btn = ft.FilledButton(
        content=t("scan.btn.run"),
        icon=icon("PLAY_ARROW"),
        bgcolor=ACCENT_PRIMARY,
        color=TEXT_PRIMARY,
    )

    def _toggle_toml_preview(_e) -> None:
        if toml_preview.visible:
            toml_preview.visible = False
        else:
            try:
                toml_preview.value = state.preview_toml()
                toml_preview.visible = True
            except Exception as exc:
                status_box.controls = [info_banner(f"Erro ao gerar preview TOML: {exc}", "error")]
        page.update()

    def _show_completion_popup(job: ScanJobResult) -> None:
        def _close_only(_e) -> None:
            if hasattr(page, "pop_dialog"):
                page.pop_dialog()
            page.update()

        def _go_results(_e) -> None:
            if hasattr(page, "pop_dialog"):
                page.pop_dialog()
            on_scan_completed()

        if job.success:
            hours_txt = _fmt_hours(job.total_estimated_hours_min, job.total_estimated_hours_max, job.total_hours_friendly)
            crit = job.by_severity.get("Critical", 0)
            high = job.by_severity.get("High", 0)
            med = job.by_severity.get("Medium", 0)
            low = job.by_severity.get("Low", 0)
            verdict_block: list[ft.Control] = []
            if job.verdict_status:
                v_color = (
                    ACCENT_SUCCESS
                    if job.verdict_code == "ready"
                    else (ACCENT_DANGER if job.verdict_code == "blocked" else ACCENT_WARNING)
                )
                v_icon_name = (
                    "CHECK_CIRCLE"
                    if job.verdict_code == "ready"
                    else ("CANCEL" if job.verdict_code == "blocked" else "WARNING_AMBER")
                )
                verdict_block.append(
                    ft.Container(
                        bgcolor=BG_ELEVATED,
                        border=ft.Border.all(1.5, v_color),
                        border_radius=8,
                        padding=10,
                        content=ft.Column(
                            spacing=4,
                            controls=[
                                ft.Row(
                                    spacing=8,
                                    controls=[
                                        ft.Icon(icon(v_icon_name), color=v_color, size=24),
                                        ft.Container(
                                            bgcolor=v_color,
                                            border_radius=999,
                                            padding=ft.Padding.symmetric(horizontal=10, vertical=3),
                                            content=ft.Text(
                                                f"{job.verdict_status} ({job.verdict_score}%)",
                                                size=11,
                                                weight=ft.FontWeight.BOLD,
                                                color="#0B1120",
                                            ),
                                        ),
                                        ft.Text(
                                            job.verdict_headline or f"Status de Upgrade: {job.verdict_status}",
                                            size=12,
                                            weight=ft.FontWeight.BOLD,
                                            color=v_color,
                                            expand=True,
                                        ),
                                    ],
                                ),
                                ft.Text(
                                    t(
                                        "scan.done.blockers",
                                        count=job.verdict_blockers,
                                        effort=job.verdict_effort_to_unblock or "0h",
                                    ),
                                    size=11,
                                    color=TEXT_MUTED,
                                ),
                            ],
                        ),
                    )
                )
            dlg = ft.AlertDialog(
                modal=True,
                bgcolor=BG_SURFACE,
                icon=ft.Icon(icon("CHECK_CIRCLE"), color=ACCENT_SUCCESS, size=40),
                title=ft.Text(t("scan.done.title"), weight=ft.FontWeight.BOLD, color=TEXT_PRIMARY),
                content=ft.Container(
                    width=500,
                    content=ft.Column(
                        tight=True,
                        spacing=10,
                        controls=[
                            *verdict_block,
                            ft.Text(
                                t("scan.done.summary", duration=f"{job.duration_seconds:.2f}"),
                                size=13,
                                color=TEXT_MUTED,
                            ),
                            ft.Divider(height=1, color=BORDER_SUBTLE),
                            ft.Text(t("scan.done.run_id", audit_id=job.audit_id), size=12, color=TEXT_PRIMARY),
                            ft.Text(
                                t(
                                    "scan.done.scope",
                                    solutions=job.solutions_count,
                                    projects=job.projects_count,
                                    files=job.files_analyzed,
                                ),
                                size=12,
                                color=TEXT_PRIMARY,
                            ),
                            ft.Text(
                                t(
                                    "scan.done.findings",
                                    total=job.findings_total,
                                    crit=crit,
                                    high=high,
                                    med=med,
                                    low=low,
                                ),
                                size=12,
                                weight=ft.FontWeight.W_600,
                                color=TEXT_PRIMARY,
                            ),
                            ft.Text(
                                t("scan.done.plan", tasks=job.tasks_count, hours=hours_txt),
                                size=13,
                                weight=ft.FontWeight.BOLD,
                                color=ACCENT_PRIMARY,
                            ),
                            ft.Text(
                                t("scan.done.html", path=job.html_report_path or "html/audit_report.html"),
                                size=11,
                                color=ACCENT_PRIMARY,
                                selectable=True,
                            ),
                            ft.Text(t("scan.done.pdfs", count=len(job.pdf_files)), size=12, color=TEXT_MUTED),
                            ft.Text(t("scan.done.out_dir", path=job.run_dir), size=11, color=TEXT_MUTED, selectable=True),
                        ],
                    ),
                ),
                actions=[
                    ft.OutlinedButton(content=t("scan.done.btn_close"), on_click=_close_only),
                    *(
                        [
                            ft.OutlinedButton(
                                content=t("scan.done.btn_open_html"),
                                icon=icon("OPEN_IN_BROWSER"),
                                on_click=lambda _e, _hp=job.html_report_path: open_local_file(_hp),
                            )
                        ]
                        if job.html_report_path
                        else []
                    ),
                    ft.FilledButton(
                        content=t("scan.done.btn_view_results"),
                        icon=icon("ANALYTICS"),
                        bgcolor=ACCENT_SUCCESS,
                        color="#FFFFFF",
                        on_click=_go_results,
                    ),
                ],
                actions_alignment=ft.MainAxisAlignment.END,
            )
        else:
            dlg = ft.AlertDialog(
                modal=True,
                bgcolor=BG_SURFACE,
                icon=ft.Icon(icon("ERROR_OUTLINE"), color=ACCENT_DANGER, size=40),
                title=ft.Text(t("scan.fail.title"), weight=ft.FontWeight.BOLD, color=TEXT_PRIMARY),
                content=ft.Container(
                    width=480,
                    content=ft.Text(job.error_message or t("scan.fail.unexpected"), size=13, color=TEXT_PRIMARY),
                ),
                actions=[ft.FilledButton(content=t("scan.done.btn_close"), on_click=_close_only)],
            )
        page.show_dialog(dlg)
        page.update()

    def _start_scan(_e) -> None:
        if state.is_scanning:
            return
        validation = state.validate_current_request()
        if not validation.valid:
            status_box.controls = [info_banner("\n".join(validation.errors), "error")]
            page.update()
            return

        status_box.controls = [*(info_banner(w, "warning") for w in validation.warnings)]
        run_btn.disabled = True

        # Prominent live loading modal dialog with percentage, elapsed timer, spinner, bar, and full-width stage log
        modal_pct_text = ft.Text("5%", size=22, weight=ft.FontWeight.BOLD, color=ACCENT_PRIMARY)
        modal_elapsed_text = ft.Text("0.0s", size=11, color=TEXT_MUTED)
        modal_stage_text = ft.Text(
            t("scan.modal.starting"),
            size=13,
            weight=ft.FontWeight.W_600,
            color=TEXT_PRIMARY,
            expand=True,
            max_lines=2,
            overflow=ft.TextOverflow.ELLIPSIS,
        )
        modal_bar = ft.ProgressBar(value=0.05, width=480, height=10, color=ACCENT_PRIMARY, bgcolor=BG_ELEVATED)
        stage_log_col = ft.Column(
            spacing=4,
            scroll=ft.ScrollMode.AUTO,
            auto_scroll=True,
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
            controls=[
                ft.Text(t("scan.modal.preparing"), size=11, color=TEXT_MUTED),
            ],
        )

        loading_dialog = ft.AlertDialog(
            modal=True,
            bgcolor=BG_SURFACE,
            title=ft.Row(
                spacing=12,
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                controls=[
                    ft.Row(
                        spacing=12,
                        controls=[
                            ft.ProgressRing(width=24, height=24, stroke_width=3, color=ACCENT_PRIMARY),
                            ft.Text(t("scan.modal.running_title"), size=17, weight=ft.FontWeight.BOLD, color=TEXT_PRIMARY),
                        ],
                    ),
                    modal_elapsed_text,
                ],
            ),
            content=ft.Container(
                width=480,
                content=ft.Column(
                    tight=True,
                    spacing=12,
                    horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                    controls=[
                        ft.Row(
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            spacing=12,
                            controls=[modal_stage_text, modal_pct_text],
                        ),
                        modal_bar,
                        ft.Container(
                            width=480,
                            height=150,
                            bgcolor=BG_ELEVATED,
                            border=ft.Border.all(1, BORDER_SUBTLE),
                            border_radius=8,
                            padding=10,
                            alignment=ft.Alignment.TOP_LEFT,
                            content=stage_log_col,
                        ),
                        ft.Text(
                            t("scan.modal.readonly_note"),
                            size=11,
                            color=TEXT_MUTED,
                        ),
                    ],
                ),
            ),
        )
        page.show_dialog(loading_dialog)
        page.update()

        progress_queue: queue.Queue[ScanProgressEvent] = queue.Queue()
        progress_state = {"pct": 5, "last_msg": ""}
        started_t = time.perf_counter()

        def _enqueue_progress(ev: ScanProgressEvent) -> None:
            # Never touch Flet controls directly from a worker thread; push into thread-safe queue
            progress_queue.put(ev)

        def _apply_progress_on_ui_loop(ev: ScanProgressEvent) -> None:
            pct = max(progress_state["pct"], max(0, min(100, int(round(ev.percent * 100)))))
            progress_state["pct"] = pct
            modal_pct_text.value = f"{pct}%"
            modal_stage_text.value = ev.message
            modal_bar.value = pct / 100.0
            if ev.message != progress_state["last_msg"]:
                progress_state["last_msg"] = ev.message
                stage_log_col.controls.append(
                    ft.Text(f"• [{pct:3d}%] {ev.message}", size=11, color=TEXT_PRIMARY)
                )

        def _finalize_on_ui_loop(job: ScanJobResult) -> None:
            run_btn.disabled = False
            if hasattr(page, "pop_dialog"):
                page.pop_dialog()
            if job.success:
                hours_txt = _fmt_hours(job.total_estimated_hours_min, job.total_estimated_hours_max, job.total_hours_friendly)
                status_box.controls = [
                    info_banner(
                        t(
                            "scan.banner.done",
                            audit_id=job.audit_id,
                            duration=f"{job.duration_seconds:.2f}",
                            projects=job.projects_count,
                            findings=job.findings_total,
                            tasks=job.tasks_count,
                            hours=hours_txt,
                        ),
                        "success",
                    )
                ]
            else:
                status_box.controls = [info_banner(t("scan.banner.error", error=job.error_message), "error")]
            page.update()
            _show_completion_popup(job)

        async def _run_scan_async() -> None:
            # Yield once so Flutter paints the opening modal frame before heavy scan starts
            await asyncio.sleep(0.05)
            worker_task = asyncio.create_task(
                asyncio.to_thread(state.execute_scan, on_progress=_enqueue_progress)
            )
            last_timer_tick = 0.0
            while not worker_task.done():
                drained = False
                while True:
                    try:
                        ev = progress_queue.get_nowait()
                    except queue.Empty:
                        break
                    _apply_progress_on_ui_loop(ev)
                    drained = True

                now = time.perf_counter()
                elapsed = now - started_t
                if drained or (now - last_timer_tick >= 0.25):
                    modal_elapsed_text.value = f"{elapsed:.1f}s"
                    last_timer_tick = now
                    try:
                        loading_dialog.update()
                    except Exception:
                        pass
                    page.update()

                await asyncio.sleep(0.05)

            # Drain any final events emitted right before worker completion
            while True:
                try:
                    ev = progress_queue.get_nowait()
                except queue.Empty:
                    break
                _apply_progress_on_ui_loop(ev)
            try:
                loading_dialog.update()
            except Exception:
                pass
            page.update()

            job = await worker_task
            _finalize_on_ui_loop(job)

        if hasattr(page, "run_task"):
            page.run_task(_run_scan_async)
        else:
            def _fallback_worker() -> None:
                job = state.execute_scan(on_progress=_apply_progress_on_ui_loop)
                _finalize_on_ui_loop(job)

            threading.Thread(target=_fallback_worker, daemon=True).start()

    run_btn.on_click = _start_scan

    paths_card = surface_card(
        t("scan.card.scope.title"),
        subtitle=t("scan.card.scope.subtitle"),
        content=ft.Column(
            spacing=12,
            controls=[
                ft.Row(
                    spacing=8,
                    controls=[
                        root_tf,
                        ft.OutlinedButton(content=t("scan.btn.pick_root"), icon=icon("FOLDER_OPEN"), on_click=_pick_root),
                    ],
                ),
                ft.Row(
                    spacing=8,
                    controls=[
                        out_tf,
                        ft.OutlinedButton(content=t("scan.btn.pick_output"), icon=icon("CREATE_NEW_FOLDER"), on_click=_pick_out),
                    ],
                ),
                ft.Row(
                    spacing=8,
                    controls=[
                        cfg_tf,
                        ft.OutlinedButton(content=t("scan.btn.pick_config"), icon=icon("DESCRIPTION"), on_click=_pick_cfg),
                    ],
                ),
            ],
        ),
    )

    active_plugs_txt = ", ".join(sorted(state.enabled_plugins)) if state.enabled_plugins else t("scan.none")
    migration_card = surface_card(
        t("scan.card.target.title"),
        subtitle=t("scan.card.target.subtitle"),
        content=ft.Column(
            spacing=12,
            controls=[
                info_banner(
                    t("scan.card.target.autodetect_banner", plugins=active_plugs_txt),
                    "info",
                ),
                ft.Row(
                    wrap=True,
                    spacing=12,
                    run_spacing=12,
                    controls=[mode_dd, src_lang_dd, tgt_lang_dd, src_std_dd, tgt_std_dd],
                ),
            ],
        ),
    )

    options_card = surface_card(
        t("scan.card.options.title"),
        content=ft.Column(
            spacing=10,
            controls=[
                ft.Row(wrap=True, spacing=16, controls=[pdf_switch, pdf_mode_dd, pdf_view_dd]),
                ft.Row(wrap=True, spacing=20, controls=[hash_bin_sw, anon_sw]),
                ft.Row(
                    spacing=12,
                    controls=[
                        run_btn,
                        ft.OutlinedButton(
                            content=t("scan.btn.preview_toml"),
                            icon=icon("CODE"),
                            on_click=_toggle_toml_preview,
                        ),
                    ],
                ),
                status_box,
                toml_preview,
            ],
        ),
    )

    return ft.Column(
        scroll=ft.ScrollMode.AUTO,
        expand=True,
        spacing=16,
        controls=[
            ft.Text(t("scan.title"), size=22, weight=ft.FontWeight.BOLD, color=TEXT_PRIMARY),
            paths_card,
            migration_card,
            options_card,
        ],
    )
