"""Abas de relatórios (Markdown/HTML/PDF) e patches sugeridos .diff."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
import flet as ft
from frontend.flet_app.components import info_banner, surface_card
from frontend.flet_app.theme import icon, path_to_file_uri
from hermitcore.service import AffectedFileSummaryDTO
from frontend.flet_app.views.results_helpers import _parse_unified_diff_blocks
from frontend.flet_app.views.results_sandbox_dialog import open_sandbox_verifier_dialog


def build_reports_tab(*, _notify: Any, _open_file_action: Any, audit: Any, p: Any, page: Any, state: Any) -> Any:
    """Tab 5: Relatórios Markdown, HTML e Drawer PDF + Sandbox Verifier."""
    md_view = ft.Markdown(
        value="",
        selectable=True,
        extension_set=ft.MarkdownExtensionSet.GITHUB_WEB,
    )
    md_picker = ft.Dropdown(
        label="Relatório Markdown",
        dense=True,
        width=360,
        options=[ft.DropdownOption(key=m, text=m) for m in audit.markdown_reports],
        value=audit.markdown_reports[0] if audit.markdown_reports else None,
    )

    def _load_md(_e=None) -> None:
        if not md_picker.value:
            return
        try:
            md_view.value = state.backend.read_markdown_report(audit.audit_dir, md_picker.value)
        except Exception as exc:
            md_view.value = f"Erro ao ler relatório: {exc}"
        page.update()

    md_picker.on_select = _load_md
    if audit.markdown_reports:
        try:
            md_view.value = state.backend.read_markdown_report(audit.audit_dir, audit.markdown_reports[0])
        except Exception:
            md_view.value = ""

    tab_md = ft.Column(
        spacing=10,
        expand=True,
        controls=[
            ft.Row(
                spacing=10,
                controls=[
                    md_picker,
                    ft.OutlinedButton(
                        content="Abrir .md externamente",
                        icon=icon("OPEN_IN_NEW"),
                        on_click=lambda _e: _open_file_action(
                            str(Path(audit.audit_dir) / (md_picker.value or "00_executive_summary.md"))
                        ),
                    ),
                ],
            ),
            ft.Container(
                bgcolor=p.bg_surface,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=10,
                padding=16,
                expand=True,
                content=ft.Column(scroll=ft.ScrollMode.ALWAYS, expand=True, controls=[md_view]),
            ),
        ],
    )

    # --- Unified Tab 5: Markdown (.md) + Compact Collapsible HTML & PDF Drawer ---
    html_file_path = audit.html_report_path or str(Path(audit.audit_dir) / "html" / "audit_report.html")
    html_exists = Path(html_file_path).is_file()

    pdf_status = ft.Column(spacing=4, visible=False, tight=True)
    pdf_links_col = ft.Column(spacing=4, scroll=ft.ScrollMode.AUTO, expand=True)
    pdf_drawer_state: dict[str, bool] = {"open": False}
    pdf_toggle_btn = ft.OutlinedButton(
        content=f"PDFs gerados ({len(audit.pdf_files or [])})",
        icon=icon("EXPAND_MORE"),
    )
    pdf_drawer = ft.Container(
        visible=False,
        height=170,
        bgcolor=p.bg_elevated,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=8,
        padding=8,
        content=pdf_links_col,
    )

    def _sync_pdf_toggle_label(pdf_count: int) -> None:
        pdf_toggle_btn.content = f"PDFs gerados ({pdf_count})"
        pdf_toggle_btn.icon = icon("EXPAND_LESS") if pdf_drawer_state["open"] else icon("EXPAND_MORE")

    def _toggle_pdf_drawer(_e=None) -> None:
        pdf_drawer_state["open"] = not pdf_drawer_state["open"]
        pdf_drawer.visible = pdf_drawer_state["open"]
        _sync_pdf_toggle_label(len(audit.pdf_files or []))
        page.update()

    pdf_toggle_btn.on_click = _toggle_pdf_drawer

    def _populate_pdf_links(pdf_paths: list[str]) -> None:
        _sync_pdf_toggle_label(len(pdf_paths or []))
        if not pdf_paths:
            pdf_links_col.controls = [
                ft.Text("Nenhum PDF gerado nesta execução (habilite PDF em Config. ou clique em Exportar / Atualizar PDFs).", size=12, color=p.text_muted)
            ]
            return
        rows: list[ft.Control] = []
        for pp in pdf_paths:
            rows.append(
                ft.Row(
                    spacing=8,
                    controls=[
                        ft.Icon(icon("PICTURE_AS_PDF"), color=p.accent_danger, size=16),
                        ft.TextButton(
                            content=Path(pp).name,
                            url=path_to_file_uri(pp),
                            on_click=lambda _e, _pp=pp: _open_file_action(_pp),
                        ),
                        ft.Text(pp, size=11, color=p.text_muted, expand=True, selectable=True),
                    ],
                )
            )
        pdf_links_col.controls = rows

    _populate_pdf_links(audit.pdf_files)

    def _export_pdf_now(_e) -> None:
        pdf_status.visible = True
        pdf_status.controls = [info_banner("Exportando relatórios PDF...", "info")]
        page.update()

        def _worker() -> None:
            try:
                pdfs = state.backend.export_pdf(audit.audit_dir, mode=state.pdf_mode, view=state.pdf_view)
                audit.pdf_files = pdfs
                _populate_pdf_links(pdfs)
                pdf_drawer_state["open"] = True
                pdf_drawer.visible = True
                _sync_pdf_toggle_label(len(pdfs))
                pdf_status.visible = True
                pdf_status.controls = [info_banner(f"{len(pdfs)} PDF(s) prontos para abrir abaixo.", "success")]
            except Exception as exc:
                pdf_status.visible = True
                pdf_status.controls = [info_banner(f"Erro ao exportar PDF: {exc}", "error")]
            page.update()

        if hasattr(page, "run_thread"):
            page.run_thread(_worker)
        else:
            threading.Thread(target=_worker, daemon=True).start()

    # Unified Reports Tab: single-line HTML & PDF strip (PDFs collapsed by default) + full-height Markdown (.md) reader below
    tab_reports_exports_bar = ft.Container(
        bgcolor=p.bg_surface,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=10,
        padding=ft.Padding.symmetric(horizontal=10, vertical=8),
        content=ft.Column(
            spacing=6,
            tight=True,
            controls=[
                ft.Row(
                    wrap=True,
                    spacing=8,
                    run_spacing=6,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        ft.Text("HTML & PDF:", size=12, weight=ft.FontWeight.BOLD, color=p.text_primary),
                        ft.FilledButton(
                            content="Abrir HTML Interativo",
                            icon=icon("OPEN_IN_BROWSER"),
                            bgcolor=p.accent_primary,
                            color="#FFFFFF",
                            disabled=not html_exists,
                            on_click=lambda _e, _hp=html_file_path: _open_file_action(_hp),
                        ),
                        ft.OutlinedButton(
                            content="Exportar / Atualizar PDFs",
                            icon=icon("PICTURE_AS_PDF"),
                            disabled=not state.environment.pdf_available,
                            on_click=_export_pdf_now,
                        ),
                        pdf_toggle_btn,
                        ft.TextButton(
                            content=Path(html_file_path).name if html_exists else "HTML não encontrado",
                            url=path_to_file_uri(html_file_path) if html_exists else None,
                            on_click=lambda _e, _hp=html_file_path: _open_file_action(_hp) if html_exists else None,
                        ),
                    ],
                ),
                pdf_status,
                pdf_drawer,
            ],
        ),
    )

    tab_reports = ft.Column(
        expand=True,
        spacing=8,
        controls=[
            tab_reports_exports_bar,
            ft.Container(expand=True, content=tab_md),
        ],
    )

    def _open_sandbox_verifier_dialog(_e=None) -> None:
        open_sandbox_verifier_dialog(
            page=page,
            audit=audit,
            p=p,
            notify=_notify,
            open_file_action=_open_file_action,
        )
    return (_open_sandbox_verifier_dialog, pdf_drawer, pdf_toggle_btn, tab_reports)


def build_patches_tab(*, _jump_to_code: Any, _open_file_action: Any, _open_sandbox_verifier_dialog: Any, audit: Any, p: Any, page: Any) -> Any:
    """Tab 6: Sugestões de Patches .diff por Arquivo/Hunk."""
    tab_patches: Any = None
    if audit.suggested_patch_path and audit.suggested_patch_content:
        parsed_patch_files = _parse_unified_diff_blocks(audit.suggested_patch_content)
        af_by_rel: dict[str, AffectedFileSummaryDTO] = {
            af.rel_path.replace("\\", "/").lower(): af for af in audit.affected_files
        }

        def _resolve_patch_target(rel_p: str) -> str:
            norm = rel_p.replace("\\", "/").lstrip("./").lower()
            if norm in af_by_rel:
                return af_by_rel[norm].path
            for k_rel, af_obj in af_by_rel.items():
                if k_rel.endswith("/" + norm) or norm.endswith("/" + k_rel):
                    return af_obj.path
            if audit.root_path and not str(audit.root_path).startswith("<ROOT>"):
                cand = Path(audit.root_path) / rel_p
                if cand.is_file():
                    return str(cand)
            return ""

        patch_cards_col = ft.Column(spacing=10)
        patch_filter_tf = ft.TextField(
            dense=True,
            width=320,
            hint_text="Filtrar patches por nome de arquivo...",
            border_color=p.border_subtle,
        )

        def _render_patch_cards(_e=None) -> None:
            q = (patch_filter_tf.value or "").strip().lower()
            vis = [pf for pf in parsed_patch_files if not q or q in pf["rel_path"].lower()]
            cards_ui: list[ft.Control] = []
            for pf in vis[:80]:
                rel_p = str(pf["rel_path"])
                hunks = pf["hunks"]
                abs_target = _resolve_patch_target(rel_p)
                first_ln = int(hunks[0]["old_start"]) if hunks else 1

                hunk_widgets: list[ft.Control] = []
                for h_idx, hk in enumerate(hunks[:15]):
                    old_ln = int(hk["old_start"])
                    rem_lines = [
                        ft.Text(f"- {ln}", size=11, font_family="Consolas", color="#FCA5A5", selectable=True)
                        for ln in hk["removed"][:12]
                    ] or [ft.Text("(sem remoção)", size=10, color=p.text_muted)]
                    add_lines = [
                        ft.Text(f"+ {ln}", size=11, font_family="Consolas", color="#86EFAC", selectable=True)
                        for ln in hk["added"][:12]
                    ] or [ft.Text("(sem adição)", size=10, color=p.text_muted)]

                    hunk_widgets.append(
                        ft.Container(
                            bgcolor=p.bg_code,
                            border=ft.Border.all(1, p.border_subtle),
                            border_radius=8,
                            padding=8,
                            content=ft.Column(
                                spacing=6,
                                controls=[
                                    ft.Row(
                                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                                        controls=[
                                            ft.Text(
                                                f"Alteração #{h_idx + 1} — Linha {old_ln}",
                                                size=11,
                                                weight=ft.FontWeight.BOLD,
                                                color="#C084FC",
                                            ),
                                            *(
                                                [
                                                    ft.OutlinedButton(
                                                        content=f"Ir para Linha {old_ln}",
                                                        icon=icon("CODE"),
                                                        on_click=lambda _ev, _fp=abs_target, _ln=old_ln: _jump_to_code(
                                                            _fp,
                                                            _ln,
                                                            origin_tab_id="patches",
                                                            origin_label="Patches .diff",
                                                        ),
                                                    )
                                                ]
                                                if abs_target
                                                else []
                                            ),
                                        ],
                                    ),
                                    ft.Row(
                                        spacing=8,
                                        vertical_alignment=ft.CrossAxisAlignment.START,
                                        controls=[
                                            ft.Container(
                                                expand=True,
                                                bgcolor="#7F1D1D33",
                                                border=ft.Border.all(1, "#EF444466"),
                                                border_radius=6,
                                                padding=6,
                                                content=ft.Column(
                                                    spacing=2,
                                                    controls=[
                                                        ft.Text(f"ANTES (Remover na L{old_ln})", size=10, weight=ft.FontWeight.BOLD, color="#FCA5A5"),
                                                        *rem_lines,
                                                    ],
                                                ),
                                            ),
                                            ft.Container(
                                                expand=True,
                                                bgcolor="#064E3B33",
                                                border=ft.Border.all(1, "#10B98166"),
                                                border_radius=6,
                                                padding=6,
                                                content=ft.Column(
                                                    spacing=2,
                                                    controls=[
                                                        ft.Text("DEPOIS (Substituir por)", size=10, weight=ft.FontWeight.BOLD, color="#86EFAC"),
                                                        *add_lines,
                                                    ],
                                                ),
                                            ),
                                        ],
                                    ),
                                ],
                            ),
                        )
                    )

                action_btns: list[ft.Control] = []
                if abs_target:
                    action_btns.append(
                        ft.FilledButton(
                            content=f"Ver no Código (L{first_ln})",
                            icon=icon("CODE"),
                            bgcolor=p.accent_primary,
                            color="#FFFFFF",
                            on_click=lambda _ev, _fp=abs_target, _ln=first_ln: _jump_to_code(
                                _fp,
                                _ln,
                                origin_tab_id="patches",
                                origin_label="Patches .diff",
                            ),
                        )
                    )
                    action_btns.append(
                        ft.OutlinedButton(
                            content="Abrir Arquivo",
                            icon=icon("OPEN_IN_NEW"),
                            on_click=lambda _ev, _fp=abs_target: _open_file_action(_fp),
                        )
                    )

                cards_ui.append(
                    surface_card(
                        rel_p,
                        subtitle=f"{len(hunks)} alteração(ões) sugerida(s) — primeira ocorrência na linha {first_ln}",
                        trailing=ft.Row(tight=True, spacing=8, controls=action_btns) if action_btns else None,
                        content=ft.Column(spacing=8, controls=hunk_widgets),
                    )
                )
            patch_cards_col.controls = cards_ui or [info_banner("Nenhum patch corresponde ao filtro.", "info")]

        patch_filter_tf.on_change = lambda _e: (_render_patch_cards(), page.update())
        _render_patch_cards()

        raw_diff_box = ft.Container(
            visible=False,
            bgcolor=p.bg_code,
            border=ft.Border.all(1, p.border_subtle),
            border_radius=8,
            padding=8,
            content=ft.Text(audit.suggested_patch_content[:12000], size=11, font_family="Consolas", color=p.text_primary, selectable=True),
        )

        def _toggle_raw_diff(_e) -> None:
            raw_diff_box.visible = not raw_diff_box.visible
            page.update()

        tab_patches = ft.Column(
            scroll=ft.ScrollMode.ALWAYS,
            expand=True,
            spacing=12,
            controls=[
                info_banner(
                    f"Guia Interativo de Patches ({audit.suggested_patch_files_count} arquivo(s), "
                    f"{audit.suggested_patch_hunks_count} bloco(s)) — clique em 'Ver no Código' em qualquer card para ir direto à linha. "
                    "Nenhum arquivo original foi modificado.",
                    "success",
                ),
                ft.Row(
                    spacing=8,
                    wrap=True,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        patch_filter_tf,
                        ft.OutlinedButton(
                            content="Validar com Clang/Compilador (Sandbox)",
                            icon=icon("VERIFIED_USER"),
                            on_click=_open_sandbox_verifier_dialog,
                        ),
                        ft.OutlinedButton(
                            content="Ver .diff Bruto",
                            icon=icon("DIFFERENCE"),
                            on_click=_toggle_raw_diff,
                        ),
                        ft.FilledButton(
                            content="Abrir .diff",
                            icon=icon("OPEN_IN_NEW"),
                            on_click=lambda _e, _p=audit.suggested_patch_path: _open_file_action(_p),
                        ),
                    ],
                ),
                raw_diff_box,
                patch_cards_col,
            ],
        )
    else:
        tab_patches = ft.Column(
            spacing=12,
            controls=[
                info_banner(
                    "Nenhum patch mecânico automático aplicável foi gerado para esta auditoria.",
                    "info",
                )
            ],
        )
    return tab_patches
