"""Read-only sandbox compiler / clang-tidy verifier dialog for ResultsView."""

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


def open_sandbox_verifier_dialog(
    *,
    page: ft.Page,
    audit: AuditDetailView,
    p: dict[str, str],
    notify: Callable[[str], None],
    open_file_action: Callable[[str], None],
) -> None:
    """Open optional Companion Sandbox Verifier dialog (runs strictly on a disposable copy outside <ROOT>)."""
    if not audit.root_path or str(audit.root_path).startswith("<ROOT>"):
        notify("Caminho raiz anonimizado ou indisponível; execute o verifier via CLI apontando para a pasta original.")
        return

    tc = detect_sandbox_toolchain()
    tools_found = tc.get("tools") or {}
    tools_text = (
        ", ".join(f"{k}" for k in sorted(tools_found.keys()))
        if tools_found
        else "Nenhum compilador C/C++ ou clang-tidy encontrado no PATH (re-auditoria estática A/B ainda disponível)."
    )
    default_std = (
        str((audit.migration_profile or {}).get("target_standard") or "c++20").strip().lower()
        if (audit.migration_profile or {}).get("target_standard")
        else "c++20"
    )
    if not default_std.startswith(("c++", "c1", "c2")):
        default_std = "c++20"

    dd_compiler = ft.Dropdown(
        label="Compilador na Sandbox",
        value="auto",
        dense=True,
        options=[
            ft.dropdown.Option("auto", "Automático (clang++ > g++ > cl)"),
            ft.dropdown.Option("clang++", "clang++ (LLVM)"),
            ft.dropdown.Option("g++", "g++ (MinGW / GCC)"),
            ft.dropdown.Option("cl", "cl.exe (MSVC)"),
            ft.dropdown.Option("none", "Sem compilador (apenas estático/clang-tidy)"),
        ],
    )
    dd_mode = ft.Dropdown(
        label="Modo de Verificação",
        value="syntax_only",
        dense=True,
        options=[
            ft.dropdown.Option("syntax_only", "Verificação Sintática/Tipos (-fsyntax-only / /Zs)"),
            ft.dropdown.Option("sanitizers", "Compilar c/ Sanitizers (ASan/UBSan)"),
            ft.dropdown.Option("none", "Pular compilação"),
        ],
    )
    chk_clang_tidy = ft.Checkbox(
        label="Executar clang-tidy na sandbox" + (" (detectado)" if tc.get("has_clang_tidy") else " (não detectado no PATH)"),
        value=bool(tc.get("has_clang_tidy")),
    )
    chk_apply_patch = ft.Checkbox(
        label=f"Aplicar patches sugeridos ({audit.suggested_patch_hunks_count} bloco(s)) na cópia sandbox",
        value=bool(audit.suggested_patch_path and audit.suggested_patch_hunks_count > 0),
        disabled=not bool(audit.suggested_patch_path),
    )
    status_col = ft.Column(spacing=6)
    btn_run = ft.FilledButton(
        content="Executar na Sandbox",
        icon=icon("PLAY_ARROW"),
        bgcolor=p.accent_primary,
        color="#FFFFFF",
    )

    def _close_dlg(_ev=None) -> None:
        dlg.open = False
        page.update()

    def _start_run(_ev=None) -> None:
        btn_run.disabled = True
        status_col.controls = [
            ft.Row(
                spacing=8,
                controls=[
                    ft.ProgressRing(width=18, height=18, stroke_width=2),
                    ft.Text(
                        "Copiando projeto para sandbox temporária fora de <ROOT> e executando validação...",
                        size=12,
                        color=p.accent_primary,
                    ),
                ],
            )
        ]
        page.update()

        result_q: queue.Queue[tuple[str, object]] = queue.Queue()
        sel_compiler = dd_compiler.value or "auto"
        sel_mode = dd_mode.value or "syntax_only"
        sel_ct = bool(chk_clang_tidy.value)
        sel_patch = audit.suggested_patch_path if bool(chk_apply_patch.value) else ""

        def _worker() -> None:
            try:
                res = run_optional_sandbox_verification(
                    root_path=audit.root_path,
                    audit_dir=audit.audit_dir,
                    patch_file=sel_patch,
                    compiler=sel_compiler,
                    mode=sel_mode,
                    target_standard=default_std,
                    run_clang_tidy=sel_ct,
                )
                result_q.put(("ok", res))
            except Exception as exc:
                result_q.put(("err", str(exc)))

        async def _poll_result() -> None:
            while True:
                try:
                    kind, payload = result_q.get_nowait()
                    break
                except queue.Empty:
                    await asyncio.sleep(0.15)
            btn_run.disabled = False
            if kind == "err":
                status_col.controls = [info_banner(f"Erro na verificação sandbox: {payload}", "error")]
            else:
                res_d = payload if isinstance(payload, dict) else {}
                rep = res_d.get("report") or {}
                ov = str(rep.get("overall_status") or "INCONCLUSIVE")
                tone = "success" if ov in ("VERIFIED", "IMPROVED") else ("error" if ov in ("REGRESSION", "PATCH_FAILED") else "warning")
                cb = rep.get("compiler_before") or {}
                ca = rep.get("compiler_after") or {}
                ctb = rep.get("clang_tidy_before") or {}
                cta = rep.get("clang_tidy_after") or {}
                md_path = str(res_d.get("markdown_report") or "")
                lines_ui: list[ft.Control] = [
                    info_banner(f"Status: {ov} — {rep.get('headline', '')}", tone),
                    ft.Text(
                        f"Integridade <ROOT> (SHA-256): {'OK — 0 bytes alterados' if rep.get('root_integrity_verified') else 'FALHOU'}",
                        size=11,
                        weight=ft.FontWeight.BOLD,
                        color=p.accent_success if rep.get("root_integrity_verified") else p.accent_danger,
                    ),
                ]
                if cb:
                    lines_ui.append(
                        ft.Text(
                            f"Compilador ({cb.get('compiler_family') or 'indisponível'}): "
                            f"antes={cb.get('status')} (erros={cb.get('total_errors', 0)})"
                            + (f" -> depois={ca.get('status')} (erros={ca.get('total_errors', 0)})" if ca else ""),
                            size=11,
                            color=p.text_primary,
                        )
                    )
                if ctb:
                    lines_ui.append(
                        ft.Text(
                            f"clang-tidy: antes={ctb.get('status')} ({ctb.get('diagnostics_count', 0)} diag.)"
                            + (f" -> depois={cta.get('status')} ({cta.get('diagnostics_count', 0)} diag.)" if cta else ""),
                            size=11,
                            color=p.text_primary,
                        )
                    )
                if md_path:
                    lines_ui.append(
                        ft.OutlinedButton(
                            content="Abrir VERIFICATION_REPORT.md",
                            icon=icon("OPEN_IN_NEW"),
                            on_click=lambda _e, _mp=md_path: open_file_action(_mp),
                        )
                    )
                status_col.controls = lines_ui
            page.update()

        threading.Thread(target=_worker, daemon=True).start()
        page.run_task(_poll_result)

    btn_run.on_click = _start_run
    dlg = ft.AlertDialog(
        modal=True,
        title=ft.Text("Validar com Clang / Compilador (Sandbox Isolada)", size=16, weight=ft.FontWeight.BOLD),
        content=ft.Container(
            width=560,
            content=ft.Column(
                tight=True,
                spacing=10,
                scroll=ft.ScrollMode.AUTO,
                controls=[
                    info_banner(
                        "Execução opcional externa ao Core (`tools/verifier/`): cria uma cópia descartável fora de <ROOT> "
                        "com prova criptográfica SHA-256 de que o projeto original nunca será alterado.",
                        "info",
                    ),
                    ft.Text(f"Ferramentas detectadas no PATH: {tools_text}", size=11, color=p.text_muted),
                    dd_compiler,
                    dd_mode,
                    chk_clang_tidy,
                    chk_apply_patch,
                    status_col,
                ],
            ),
        ),
        actions=[
            ft.OutlinedButton(content="Fechar", on_click=_close_dlg),
            btn_run,
        ],
    )
    page.show_dialog(dlg)
