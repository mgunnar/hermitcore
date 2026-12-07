"""Interactive results explorer (Flet 1.x): Stack Summary, Folder Tree View Code Explorer, full-height layout, and direct links."""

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
from hermitcore.service import AffectedFileSummaryDTO, FindingItemDTO, get_locale, t as _t


def _fmt_hours_short(lo: float, hi: float, friendly: str = "") -> str:
    if friendly:
        return friendly
    if hi <= 0:
        return "A definir"
    r_lo = int(round(lo))
    r_hi = int(round(hi))
    mid = int(round((lo + hi) / 2.0))
    return f"{r_hi}h" if r_lo == r_hi else f"~{mid}h ({r_lo} a {r_hi}h)"


def _fmt_kpi_hours(lo: float, hi: float) -> str:
    if hi <= 0:
        return "A definir"
    return f"~{int(round((lo + hi) / 2.0))}h"


def _classify_issue_domain(rule_id: str, origin_component: str = "") -> str:
    rid = (rule_id or "").upper()
    oc = (origin_component or "").lower()
    if rid.startswith("SEC-") or "CWE" in rid or oc == "core.security_cwe":
        return "security"
    if rid.startswith(("MISRA-", "ISO-CERT-", "CERT-")) or oc == "plugin.misra_iso":
        return "compliance"
    if rid.startswith(("QUAL-", "AST-")) or oc in ("core.code_quality", "core.ast_declarations"):
        return "quality"
    if rid.startswith(("ABI-", "INC-", "PP-", "BUILD-", "TU-")) or oc in (
        "core.abi_dependencies",
        "core.include_preprocessor",
    ):
        return "abi"
    return "migration"


_DETECTION_METHOD_LABELS: dict[str, tuple[str, str]] = {
    "regex_code": ("Léxico (código sanitizado)", "#38BDF8"),
    "regex_raw": ("Léxico (texto raw)", "#60A5FA"),
    "custom_regex": ("Regex Customizada", "#C084FC"),
    "ast": ("AST Estrutural", "#A855F7"),
    "build_config": ("Build / Config", "#2DD4BF"),
    "binary_pe": ("Binário PE/COFF", "#F59E0B"),
    "structural": ("Estrutural / Grafo", "#94A3B8"),
}

_EVIDENCE_NATURE_LABELS: dict[str, tuple[str, str]] = {
    "observed_fact": ("Fato Observado", "#10B981"),
    "inference": ("Inferência", "#F59E0B"),
    "recommendation": ("Recomendação", "#38BDF8"),
    "undetermined": ("Indeterminado", "#94A3B8"),
}


def _meta_pill(label: str, color: str) -> ft.Control:
    p = palette()
    return ft.Container(
        bgcolor=p.bg_elevated,
        border=ft.Border.all(1, color),
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=7, vertical=1.5),
        content=ft.Text(label, size=9.5, weight=ft.FontWeight.W_600, color=color),
    )


def _evidence_meta_row(
    detection_method: str,
    evidence_nature: str,
    confidence: str = "",
) -> ft.Control:
    pills: list[ft.Control] = []
    dm_lbl, dm_col = _DETECTION_METHOD_LABELS.get(
        (detection_method or "").strip().lower(),
        (detection_method or "Estrutural", "#94A3B8"),
    )
    pills.append(_meta_pill(f"Método: {dm_lbl}", dm_col))
    nat_lbl, nat_col = _EVIDENCE_NATURE_LABELS.get(
        (evidence_nature or "observed_fact").strip().lower(),
        ("Fato Observado", "#10B981"),
    )
    pills.append(_meta_pill(f"Natureza: {nat_lbl}", nat_col))
    if confidence:
        c_col = "#10B981" if confidence == "High" else ("#F59E0B" if confidence == "Medium" else "#94A3B8")
        pills.append(_meta_pill(f"Confiança: {confidence}", c_col))
    return ft.Row(wrap=True, spacing=6, run_spacing=4, controls=pills)


def _domain_badge(rule_id: str, origin_component: str = "") -> ft.Control:
    p = palette()
    kind = _classify_issue_domain(rule_id, origin_component)
    meta = {
        "migration": (_t("results.domain.migration"), "#A78BFA", "UPGRADE"),
        "quality": (_t("results.domain.quality"), "#38BDF8", "SPEED"),
        "security": (_t("results.domain.security"), "#F87171", "SECURITY"),
        "compliance": (_t("results.domain.compliance"), "#F59E0B", "GAVEL"),
        "abi": (_t("results.domain.abi"), "#2DD4BF", "ACCOUNT_TREE"),
    }[kind]
    return ft.Container(
        bgcolor=p.bg_elevated,
        border=ft.Border.all(1, meta[1]),
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=7, vertical=2),
        content=ft.Row(
            tight=True,
            spacing=4,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
            controls=[
                ft.Icon(icon(meta[2]), size=12, color=meta[1]),
                ft.Text(meta[0], size=10, weight=ft.FontWeight.BOLD, color=meta[1]),
            ],
        ),
    )


def _parse_unified_diff_blocks(diff_text: str) -> list[dict[str, Any]]:
    """Parse a unified `.diff` into structured per-file / per-hunk blocks for programmer-friendly UI."""
    files: list[dict[str, Any]] = []
    cur_file: dict[str, Any] | None = None
    cur_hunk: dict[str, Any] | None = None
    hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
    for raw_ln in (diff_text or "").splitlines():
        if raw_ln.startswith("--- "):
            p_raw = raw_ln[4:].strip()
            for pfx in ("a/", "<ROOT>/"):
                if p_raw.startswith(pfx):
                    p_raw = p_raw[len(pfx) :]
            cur_file = {"rel_path": p_raw, "hunks": []}
            files.append(cur_file)
            cur_hunk = None
        elif raw_ln.startswith("+++ "):
            if cur_file is not None:
                p_raw = raw_ln[4:].strip()
                for pfx in ("b/", "<ROOT>/"):
                    if p_raw.startswith(pfx):
                        p_raw = p_raw[len(pfx) :]
                if p_raw and p_raw != "/dev/null":
                    cur_file["rel_path"] = p_raw
        elif raw_ln.startswith("@@ "):
            m = hunk_re.match(raw_ln)
            cur_hunk = {
                "header": raw_ln,
                "old_start": int(m.group(1)) if m else 1,
                "new_start": int(m.group(3)) if m else 1,
                "removed": [],
                "added": [],
            }
            if cur_file is not None:
                cur_file["hunks"].append(cur_hunk)
        elif cur_hunk is not None:
            if raw_ln.startswith("-") and not raw_ln.startswith("---"):
                cur_hunk["removed"].append(raw_ln[1:])
            elif raw_ln.startswith("+") and not raw_ln.startswith("+++"):
                cur_hunk["added"].append(raw_ln[1:])
    return [f for f in files if f["hunks"]]


def _split_dir_and_name(rel_path: str) -> tuple[str, str]:
    norm = rel_path.replace("\\", "/")
    if "/" not in norm:
        return "(raiz)", norm
    folder, fname = norm.rsplit("/", 1)
    return folder, fname


def build_results_view(
    page: ft.Page,
    state: AuditAppState,
    *,
    file_picker: ft.FilePicker,
    on_reload: Callable[[], None],
) -> ft.Control:
    """Build full-height Results dashboard with Stack Summary, Folder Tree Code Explorer, and direct links."""
    p = palette()
    is_en = get_locale().startswith("en")
    audit = state.active_audit

    def _notify(msg: str) -> None:
        page.show_dialog(ft.SnackBar(content=ft.Text(msg)))

    def _open_file_action(path_str: str) -> None:
        ok, msg = open_local_file(path_str)
        if not ok:
            _notify(msg)

    async def _open_existing_audit(_e) -> None:
        chosen = await file_picker.get_directory_path(dialog_title="Selecionar pasta audit_*")
        if not chosen:
            return
        try:
            state.load_audit(chosen)
            on_reload()
        except Exception as exc:
            _notify(f"Erro ao abrir auditoria: {exc}")

    if audit is None:
        return ft.Column(
            spacing=16,
            controls=[
                ft.Text(
                    "Audit Results" if is_en else "Resultados da Auditoria",
                    size=22,
                    weight=ft.FontWeight.BOLD,
                    color=p.text_primary,
                ),
                info_banner(
                    "No audit loaded yet. Run a 'New Static Audit' or open an existing `audit_*` folder."
                    if is_en
                    else "Nenhuma auditoria carregada ainda. Execute uma 'Nova Auditoria' ou abra uma pasta `audit_*` existente.",
                    "info",
                ),
                ft.FilledButton(
                    content="Open Existing Audit Folder (audit_*)" if is_en else "Abrir Pasta de Auditoria Existente (audit_*)",
                    icon=icon("FOLDER_OPEN"),
                    on_click=_open_existing_audit,
                ),
            ],
        )

    # Compact KPI Row
    kpis = ft.Row(
        spacing=10,
        controls=[
            kpi_card(_t("results.kpi.projects"), str(audit.projects_count), p.accent_primary, "LAYERS"),
            kpi_card(_t("results.kpi.files_with_issues"), str(len(audit.affected_files)), p.accent_warning if audit.affected_files else p.accent_success, "CODE"),
            kpi_card(_t("results.kpi.findings"), str(audit.findings_total), p.accent_warning if audit.findings_total else p.accent_success, "BUG_REPORT"),
            kpi_card(
                _t("results.kpi.critical_high"),
                f"{audit.by_severity.get('Critical', 0)} / {audit.by_severity.get('High', 0)}",
                p.accent_danger if (audit.by_severity.get("Critical") or audit.by_severity.get("High")) else p.accent_success,
                "WARNING_AMBER",
            ),
            kpi_card(_t("results.kpi.effort"), _fmt_kpi_hours(audit.total_estimated_hours_min, audit.total_estimated_hours_max), p.accent_primary, "SCHEDULE"),
        ],
    )

    tabs_ref: dict[str, object] = {}
    nav_back_stack: list[dict[str, object]] = []
    current_tab_state: dict[str, int] = {"index": 0}
    tab_index_by_id: dict[str, int] = {}
    tab_labels_by_idx: dict[int, str] = {}
    tab_scroll_containers: dict[str, ft.Column] = {}

    def _pop_nav_back(_e=None) -> None:
        if not nav_back_stack:
            return
        entry = nav_back_stack.pop()
        target_idx = int(entry.get("tab_idx", 0))
        target_tab_id = str(entry.get("tab_id") or "")
        target_scroll_key = str(entry.get("scroll_key") or "")
        switch_fn = tabs_ref.get("switch")
        if callable(switch_fn):
            switch_fn(target_idx)
        elif "tabs" in tabs_ref:
            tabs_ref["tabs"].selected_index = target_idx
            current_tab_state["index"] = target_idx
            page.update()
        if target_scroll_key and target_tab_id:
            scroll_col = tab_scroll_containers.get(target_tab_id)
            if scroll_col is not None and hasattr(page, "run_task") and hasattr(scroll_col, "scroll_to"):
                async def _restore_origin_scroll(_col=scroll_col, _key=target_scroll_key) -> None:
                    await asyncio.sleep(0.08)
                    try:
                        await _col.scroll_to(scroll_key=_key, duration=150)
                    except Exception:
                        pass

                try:
                    page.run_task(_restore_origin_scroll)
                except Exception:
                    pass

    # Compact executive Upgrade Readiness Verdict banner with clear traffic-light icon (red/yellow/green)
    verdict = audit.upgrade_verdict or {}
    verdict_strip: list[ft.Control] = []
    if verdict and verdict.get("status"):
        v_code = str(verdict.get("status_code", "attention"))
        v_col = (
            p.accent_success
            if v_code == "ready"
            else (p.accent_danger if v_code == "blocked" else p.accent_warning)
        )
        v_icon_name = (
            "CHECK_CIRCLE"
            if v_code == "ready"
            else ("CANCEL" if v_code == "blocked" else "WARNING_AMBER")
        )
        verdict_strip.append(
            ft.Container(
                bgcolor=p.bg_elevated,
                border=ft.Border.all(1.5, v_col),
                border_radius=8,
                padding=ft.Padding.symmetric(horizontal=12, vertical=8),
                content=ft.Row(
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=12,
                    controls=[
                        ft.Row(
                            spacing=10,
                            expand=True,
                            controls=[
                                ft.Icon(icon(v_icon_name), color=v_col, size=28),
                                ft.Container(
                                    bgcolor=v_col,
                                    border_radius=999,
                                    padding=ft.Padding.symmetric(horizontal=10, vertical=4),
                                    content=ft.Text(
                                        f"{verdict.get('status')}  {verdict.get('readiness_score', 0)}%",
                                        size=11,
                                        weight=ft.FontWeight.BOLD,
                                        color="#0B1120",
                                    ),
                                ),
                                ft.Column(
                                    spacing=1,
                                    expand=True,
                                    controls=[
                                        ft.Text(
                                            str(verdict.get("headline", "")),
                                            size=13,
                                            weight=ft.FontWeight.BOLD,
                                            color=v_col,
                                        ),
                                        ft.Text(
                                            str(verdict.get("rationale", "")),
                                            size=11,
                                            color=p.text_muted,
                                            max_lines=2,
                                            overflow=ft.TextOverflow.ELLIPSIS,
                                        ),
                                    ],
                                ),
                            ],
                        ),
                        ft.Text(
                            (
                                f"Blockers: {verdict.get('blockers_count', 0)}  •  "
                                f"To Unblock: {verdict.get('effort_to_unblock', '0h')}  •  "
                                f"Compile Risk: {verdict.get('compile_risk_score', 0)}/100"
                            )
                            if is_en
                            else (
                                f"Bloqueadores: {verdict.get('blockers_count', 0)}  •  "
                                f"P/ Destravar: {verdict.get('effort_to_unblock', '0h')}  •  "
                                f"Risco Compilação: {verdict.get('compile_risk_score', 0)}/100"
                            ),
                            size=11,
                            weight=ft.FontWeight.W_600,
                            color=p.text_primary,
                        ),
                    ],
                ),
            )
        )

    # --- Tab 1: Detected Stack & Versions + Agnostic Component Sections ---
    overview_cards: list[ft.Control] = []
    if verdict and verdict.get("status"):
        v_targets = verdict.get("targets") or []
        v_blockers = verdict.get("top_blockers") or []
        v_chips = []
        for t in v_targets:
            t_st = str(t.get("status", ""))
            t_col = p.accent_success if t_st == "Pronto" else (p.accent_danger if t_st == "Bloqueado" else p.accent_warning)
            t_ic = "CHECK_CIRCLE" if t_st == "Pronto" else ("CANCEL" if t_st == "Bloqueado" else "WARNING_AMBER")
            v_chips.append(
                ft.Container(
                    bgcolor=p.bg_surface,
                    border=ft.Border.all(1, t_col),
                    border_radius=6,
                    padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                    content=ft.Row(
                        tight=True,
                        spacing=6,
                        controls=[
                            ft.Icon(icon(t_ic), color=t_col, size=15),
                            ft.Text(
                                f"{t.get('target_name')}: {t.get('readiness_score', 0)}% ({t_st}) — {t.get('blockers_count', 0)} bloq.",
                                size=11,
                                weight=ft.FontWeight.W_600,
                                color=p.text_primary,
                            ),
                        ],
                    ),
                )
            )
        b_rows = [
            ft.Row(
                spacing=8,
                controls=[
                    severity_badge(str(b.get("severity", "High"))),
                    ft.Text(
                        f"{b.get('rule_id')} — {b.get('title')} ({b.get('occurrences', 1)} ocorr. · {b.get('hours_friendly', '-')})",
                        size=12,
                        color=p.text_primary,
                        expand=True,
                    ),
                ],
            )
            for b in v_blockers
        ]
        sb = verdict.get("score_breakdown") or {}
        score_breakdown_controls: list[ft.Control] = []
        if isinstance(sb, dict) and sb:
            sb_lines: list[ft.Control] = [
                ft.Text(
                    f"Prontidão ({sb.get('primary_target', verdict.get('primary_target_name', ''))}): "
                    f"{sb.get('readiness_formula', '')}",
                    size=11,
                    color=p.text_primary,
                ),
                ft.Text(
                    f"Penalidade total: {sb.get('penalty_total', 0)} "
                    f"(bloqueadores: {sb.get('blockers_penalty', 0)} · avisos: {sb.get('warnings_penalty', 0)})  |  "
                    f"Limiares: {sb.get('thresholds', '')}",
                    size=11,
                    color=p.text_muted,
                ),
            ]
            contribs = sb.get("blocker_contributions") or []
            if contribs:
                sb_lines.append(
                    ft.Text(
                        "Contribuição dos principais bloqueadores: "
                        + " · ".join(
                            f"{c.get('rule_id')} [{c.get('severity')}]: -{c.get('penalty')} pts ({c.get('occurrences')} ocorr.)"
                            for c in contribs[:5]
                        ),
                        size=11,
                        color=p.accent_danger,
                    )
                )
            sb_lines.append(
                ft.Text(
                    f"Risco de Compilação ({verdict.get('compile_risk_score', 0)}/100): {sb.get('compile_risk_formula', '')}",
                    size=11,
                    color=p.text_primary,
                )
            )
            trf = sb.get("top_risk_files") or []
            if trf:
                sb_lines.append(
                    ft.Text(
                        "Top arquivos que compõem o risco: "
                        + " · ".join(
                            f"{rf.get('file')} ({rf.get('score')}/100, {rf.get('blocking_issues')} bloq., fan-in {rf.get('fan_in')})"
                            for rf in trf[:5]
                        ),
                        size=11,
                        color=p.text_muted,
                    )
                )
            if sb.get("effort_methodology"):
                sb_lines.append(
                    ft.Text(f"Estimativa de Horas: {sb.get('effort_methodology')}", size=11, color=p.text_muted)
                )
            score_breakdown_controls.append(
                ft.Container(
                    bgcolor=p.bg_elevated,
                    border=ft.Border.all(1, p.border_subtle),
                    border_radius=8,
                    content=ft.ExpansionTile(
                        leading=ft.Icon(icon("CALCULATE"), size=16, color=p.accent_primary),
                        title=ft.Text(
                            _t("results.verdict.calc_scores"),
                            size=11.5,
                            weight=ft.FontWeight.W_600,
                            color=p.accent_primary,
                        ),
                        expanded=False,
                        tile_padding=ft.Padding.symmetric(horizontal=10, vertical=2),
                        controls_padding=ft.Padding.only(left=12, right=12, bottom=10),
                        controls=[ft.Column(spacing=4, controls=sb_lines)],
                    ),
                )
            )

        overview_cards.append(
            surface_card(
                (
                    f"Upgrade Readiness Verdict — {verdict.get('status')} ({verdict.get('readiness_score', 0)}%)"
                    if is_en
                    else f"Veredito de Prontidão para Upgrade — {verdict.get('status')} ({verdict.get('readiness_score', 0)}%)"
                ),
                subtitle=str(verdict.get("static_disclaimer", "")),
                content=ft.Column(
                    spacing=8,
                    controls=[
                        ft.Row(wrap=True, spacing=8, run_spacing=8, controls=v_chips),
                        *(
                            [
                                ft.Text(
                                    "Top blockers for upgrade:" if is_en else "Principais bloqueadores para o upgrade:",
                                    size=12,
                                    weight=ft.FontWeight.W_600,
                                    color=p.text_muted,
                                ),
                                *b_rows,
                            ]
                            if b_rows
                            else [
                                ft.Text(
                                    "No static blockers detected for the configured target."
                                    if is_en
                                    else "Nenhum bloqueador estático detectado para o alvo configurado.",
                                    size=12,
                                    color=p.accent_success,
                                    weight=ft.FontWeight.W_600,
                                )
                            ]
                        ),
                        *score_breakdown_controls,
                    ],
                ),
            )
        )
    if audit.detected_stack:
        overview_cards.append(
            surface_card(
                _t("results.stack.title"),
                subtitle=_t("results.stack.subtitle"),
                content=styled_data_table(
                    ["Dimension", "Detected Versions / Technologies", "Details"]
                    if is_en
                    else ["Dimensão", "Versões / Tecnologias Encontradas", "Detalhes"],
                    [[r["category"], r["detected"], r["details"]] for r in audit.detected_stack],
                ),
            )
        )

    et = audit.engine_transparency or {}
    if isinstance(et, dict) and et:
        rs = et.get("rules_summary") or {}
        cb = et.get("coverage_breakdown") or {}
        timings = et.get("stage_timings_ms") or {}
        langs_exec = et.get("languages_executed") or []
        langs_skip = et.get("languages_skipped") or {}
        plugs_exec = et.get("plugins_executed") or []
        plugs_dis = et.get("plugins_disabled") or []

        by_method = rs.get("findings_by_method") or {}
        by_nature = rs.get("findings_by_nature") or {}
        method_str = " · ".join(
            f"{_DETECTION_METHOD_LABELS.get(k, (k, ''))[0]}: {v}"
            for k, v in sorted(by_method.items(), key=lambda kv: -kv[1])
        ) or "nenhum finding"
        nature_str = " · ".join(
            f"{_EVIDENCE_NATURE_LABELS.get(k, (k, ''))[0]}: {v}"
            for k, v in sorted(by_nature.items(), key=lambda kv: -kv[1])
        ) or "nenhum finding"
        skipped_str = (
            " | ".join(f"{k} ({reason})" for k, reason in langs_skip.items())
            if isinstance(langs_skip, dict) and langs_skip
            else "nenhuma linguagem pulada"
        )
        timings_str = (
            " · ".join(f"{k}: {v}ms" for k, v in timings.items())
            if isinstance(timings, dict) and timings
            else "não registrado"
        )
        trans_rows = [
            ["Motor AST utilizado", str(et.get("ast_engine") or "stdlib_fallback")],
            [
                "Catálogo de Regras",
                f"{rs.get('builtin_total', '-')} embutidas · {rs.get('custom_active', 0)} customizadas · "
                f"{rs.get('disabled_count', 0)} desabilitadas · {rs.get('overridden_count', 0)} sobrescritas",
            ],
            ["Findings por Método de Detecção", method_str],
            ["Findings por Natureza de Evidência", nature_str],
            ["Linguagens Executadas", ", ".join(langs_exec) or "-"],
            ["Linguagens Puladas (Auto-skip)", skipped_str],
            [
                "Plugins Executados / Desabilitados",
                f"Ativos: {', '.join(plugs_exec) or '-'} | Desabilitados: {', '.join(plugs_dis) or 'nenhum'} "
                f"(MISRA: {et.get('misra_profile', 'all')})",
            ],
            [
                "Cobertura de Arquivos",
                f"Descobertos: {cb.get('total_discovered', audit.files_discovered)} · "
                f"Analisados: {cb.get('files_analyzed', audit.files_analyzed)} · "
                f"Somente descobertos: {cb.get('files_discovered_only', 0)} · "
                f"Pulados (>limite MB): {cb.get('skipped_too_large', 0)} · "
                f"Não suportados: {cb.get('unsupported', 0)} · "
                f"Falha parse/leitura: {int(cb.get('parse_failed', 0) or 0) + int(cb.get('inaccessible', 0) or 0)} · "
                f"Symlinks pulados: {cb.get('skipped_symlinks', 0)}",
            ],
            [
                "Resolução de #include",
                f"Resolvidos: {cb.get('includes_resolved', 0)} · Não resolvidos: {cb.get('includes_unresolved', 0)}",
            ],
            ["Tempos por Estágio", timings_str],
        ]
        overview_cards.append(
            ft.Container(
                bgcolor=p.bg_surface,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=10,
                content=ft.ExpansionTile(
                    leading=ft.Icon(icon("FACT_CHECK"), size=18, color=p.accent_primary),
                    title=ft.Text(
                        _t("results.transparency.title"),
                        size=13,
                        weight=ft.FontWeight.BOLD,
                        color=p.text_primary,
                    ),
                    subtitle=ft.Text(
                        f"AST: {et.get('ast_engine', 'stdlib_fallback')} · "
                        f"Analisados: {cb.get('files_analyzed', audit.files_analyzed)}/{cb.get('total_discovered', audit.files_discovered)} arq. · "
                        "Clique para inspecionar motores, cobertura, regras e tempos",
                        size=11,
                        color=p.text_muted,
                    ),
                    expanded=False,
                    controls_padding=ft.Padding.only(left=12, right=12, bottom=12),
                    controls=[styled_data_table(["Aspecto do Motor", "Fato Observado na Execução"], trans_rows)],
                ),
            )
        )

    detected_sections = [s for s in audit.component_sections if s.detected]
    # Compact executive highlight strip for Wave 2 & Wave 3 specialized analyses (AST, ABI, Quality, CWE, Suppressions)
    _SPECIALIZED_IDS = (
        "core.ast_declarations",
        "core.abi_dependencies",
        "core.code_quality",
        "core.security_cwe",
        "core.vuln_intel",
        "core.suppressions",
        "plugin.qt",
    )
    spec_cards: list[ft.Control] = []
    sec_by_cid = {s.component_id: s for s in detected_sections}
    for cid in _SPECIALIZED_IDS:
        sc = sec_by_cid.get(cid)
        if sc is None:
            continue
        spec_cards.append(
            ft.Container(
                bgcolor=p.bg_elevated,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=8,
                padding=10,
                width=290,
                content=ft.Column(
                    spacing=4,
                    controls=[
                        ft.Text(sc.display_name, size=12, weight=ft.FontWeight.BOLD, color=p.accent_primary),
                        ft.Text(sc.summary, size=11, color=p.text_primary, max_lines=3, overflow=ft.TextOverflow.ELLIPSIS),
                    ],
                ),
            )
        )
    if spec_cards:
        # Build collapsed-by-default expandable file/module tree for Advanced Structural Analyses (AST / ABI / Includes)
        _ADV_TREE_COMPONENTS = frozenset({
            "core.ast_declarations",
            "core.abi_dependencies",
            "core.include_preprocessor",
            "core.x64",
            "core.compiler_compat",
        })
        adv_findings = [
            f
            for f in audit.findings
            if f.origin_component in _ADV_TREE_COMPONENTS
            or f.rule_id.startswith(("AST-", "ABI-", "INC-"))
        ]
        adv_tree_controls: list[ft.Control] = []
        if adv_findings:
            by_folder_adv: dict[str, dict[str, dict[str, Any]]] = {}
            root_norm_adv = (audit.root_path or "").replace("\\", "/").rstrip("/")
            total_adv_evs = 0
            for af_item in adv_findings:
                for ev in af_item.evidence[:25]:
                    if not ev.path:
                        continue
                    ev_norm = ev.path.replace("\\", "/")
                    if root_norm_adv and ev_norm.lower().startswith(root_norm_adv.lower() + "/"):
                        rel_ev = ev_norm[len(root_norm_adv) + 1 :]
                    else:
                        rel_ev = Path(ev.path).name
                    parts_ev = rel_ev.split("/")
                    folder_ev = "/".join(parts_ev[:-1]) if len(parts_ev) > 1 else "(raiz)"
                    fmap = by_folder_adv.setdefault(folder_ev, {})
                    rec = fmap.setdefault(rel_ev, {"path": ev.path, "rel": rel_ev, "hits": []})
                    rec["hits"].append(
                        {
                            "rule_id": af_item.rule_id,
                            "severity": af_item.severity,
                            "line": int(ev.line_start or 1),
                        }
                    )
                    total_adv_evs += 1

            total_adv_files = sum(len(fm) for fm in by_folder_adv.values())
            folder_tiles_adv: list[ft.Control] = []
            for folder_k in sorted(by_folder_adv.keys())[:50]:
                fmap = by_folder_adv[folder_k]
                file_rows_adv: list[ft.Control] = []
                for rel_k in sorted(fmap.keys())[:35]:
                    rec = fmap[rel_k]
                    first_ln_adv = int(rec["hits"][0]["line"]) if rec["hits"] else 1
                    hit_btns: list[ft.Control] = []
                    for h in rec["hits"][:6]:
                        hit_btns.append(
                            ft.OutlinedButton(
                                content=f"[{h['severity'][0]}] L{h['line']}: {h['rule_id']}",
                                on_click=lambda _e, _fp=rec["path"], _ln=h["line"], _rid=h["rule_id"]: _jump_to_code(
                                    _fp,
                                    _ln,
                                    origin_tab_id="overview",
                                    origin_label="Stack & Componentes",
                                    origin_context=_rid,
                                ),
                            )
                        )
                    file_rows_adv.append(
                        ft.Container(
                            bgcolor=p.bg_surface,
                            border=ft.Border.all(1, p.border_subtle),
                            border_radius=6,
                            padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                            content=ft.Column(
                                spacing=4,
                                controls=[
                                    ft.Row(
                                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        controls=[
                                            ft.Text(
                                                f"{Path(rel_k).name}  ({len(rec['hits'])} ocorr.)",
                                                size=12,
                                                weight=ft.FontWeight.W_600,
                                                color=p.accent_primary,
                                                expand=True,
                                            ),
                                            ft.FilledButton(
                                                content=f"Ver no Código (L{first_ln_adv})",
                                                icon=icon("CODE"),
                                                bgcolor=p.accent_primary,
                                                color="#FFFFFF",
                                                on_click=lambda _e, _fp=rec["path"], _ln=first_ln_adv, _nm=Path(rel_k).name: _jump_to_code(
                                                    _fp,
                                                    _ln,
                                                    origin_tab_id="overview",
                                                    origin_label="Stack & Componentes",
                                                    origin_context=f"AST/ABI · {_nm}",
                                                ),
                                            ),
                                        ],
                                    ),
                                    ft.Row(wrap=True, spacing=6, run_spacing=4, controls=hit_btns),
                                ],
                            ),
                        )
                    )
                folder_tiles_adv.append(
                    ft.Container(
                        bgcolor=p.bg_elevated,
                        border=ft.Border.all(1, p.border_subtle),
                        border_radius=8,
                        content=ft.ExpansionTile(
                            leading=ft.Icon(icon("FOLDER"), size=16, color=p.accent_primary),
                            title=ft.Text(folder_k, size=12, weight=ft.FontWeight.W_600, color=p.text_primary),
                            subtitle=ft.Text(f"{len(fmap)} arquivo(s)", size=10, color=p.text_muted),
                            expanded=False,
                            tile_padding=ft.Padding.symmetric(horizontal=10, vertical=2),
                            controls=file_rows_adv,
                        ),
                    )
                )

            if folder_tiles_adv:
                adv_tree_controls.append(
                    ft.Container(
                        margin=ft.Margin.only(top=8) if hasattr(ft, "Margin") else None,
                        bgcolor=p.bg_surface,
                        border=ft.Border.all(1, p.accent_primary),
                        border_radius=8,
                        content=ft.ExpansionTile(
                            leading=ft.Icon(icon("ACCOUNT_TREE"), size=18, color=p.accent_primary),
                            title=ft.Text(
                                f"Explorar por Árvore de Arquivos / Módulos — AST, ABI & Includes "
                                f"({len(by_folder_adv)} pasta(s) · {total_adv_files} arquivo(s) · {total_adv_evs} ocorr.)",
                                size=12,
                                weight=ft.FontWeight.BOLD,
                                color=p.accent_primary,
                            ),
                            subtitle=ft.Text(
                                "Expanda para navegar por pasta/arquivo e saltar direto ao código (com '← Voltar para Stack & Componentes').",
                                size=10.5,
                                color=p.text_muted,
                            ),
                            expanded=False,
                            controls=folder_tiles_adv,
                        ),
                    )
                )

        overview_cards.append(
            surface_card(
                "Análises Avançadas (AST, ABI, Qualidade, Segurança CWE & Supressões)",
                subtitle="Resumo executivo das camadas estruturais e de segurança executadas 100% offline.",
                content=ft.Column(
                    spacing=8,
                    controls=[
                        ft.Row(wrap=True, spacing=10, run_spacing=10, controls=spec_cards),
                        *adv_tree_controls,
                    ],
                ),
            )
        )

    for sec in detected_sections:
        if sec.component_id in ("core.code_quality", "core.security_cwe", "core.vuln_intel", "plugin.qt"):
            continue
        body_controls: list[ft.Control] = [
            ft.Text(sec.summary, size=13, color=p.text_primary),
        ]
        if sec.tables:
            for tbl in sec.tables:
                t_title = str(tbl.get("title", "Tabela"))
                body_controls.append(
                    ft.Text(t_title, size=13, weight=ft.FontWeight.W_600, color=p.accent_primary)
                )
                body_controls.append(
                    styled_data_table(
                        list(tbl.get("headers", [])),
                        list(tbl.get("rows", [])),
                    )
                )
        if sec.observed_facts:
            body_controls.append(ft.Text("Fatos Observados:", size=12, weight=ft.FontWeight.W_600, color=p.text_muted))
            body_controls.extend(ft.Text(f"• {fact}", size=12, color=p.text_primary) for fact in sec.observed_facts[:6])
        if sec.recommendations:
            body_controls.append(ft.Text("Recomendações:", size=12, weight=ft.FontWeight.W_600, color=p.accent_success))
            body_controls.extend(ft.Text(f"→ {rec}", size=12, color=p.text_primary) for rec in sec.recommendations[:5])

        overview_cards.append(
            surface_card(
                f"{sec.display_name} ({sec.component_id})",
                subtitle=f"Dimensão: {sec.dimension}",
                content=ft.Column(spacing=10, controls=body_controls),
            )
        )

    tab_overview = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=overview_cards or [info_banner("Nenhuma seção de componente detectada.", "info")],
    )

    # --- Tab 2: Full-Height Folder Tree View + 1-Row Issue Navigator Code Explorer ---
    nav_state = {"q": "", "tree_mode": True}
    qt_highlight_state = {"enabled": False}
    _QT_SYM_HL_RE = re.compile(
        r"\b(?:Q[A-Z][A-Za-z0-9_]*|Qt::[A-Za-z0-9_]+|Q_OBJECT|Q_GADGET|Q_PROPERTY|Q_INVOKABLE|Q_SIGNALS|Q_SLOTS|SIGNAL|SLOT|emit)\b"
    )
    files_nav_col = ft.Column(spacing=4, scroll=ft.ScrollMode.ALWAYS, expand=True)
    code_viewer_box = ft.Container(
        bgcolor=p.bg_code,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=10,
        padding=12,
        expand=True,
        content=ft.Text(
            "Selecione um arquivo na árvore à esquerda para inspecionar o código-fonte anotado.",
            size=12,
            color=p.text_muted,
        ),
    )

    def _make_file_tile(af: AffectedFileSummaryDTO, short_label: str, selected_p: str) -> ft.Control:
        c_cnt = af.by_severity.get("Critical", 0)
        h_cnt = af.by_severity.get("High", 0)
        m_cnt = af.by_severity.get("Medium", 0)
        is_sel = af.path == selected_p
        sev_bits = []
        if c_cnt:
            sev_bits.append(f"C:{c_cnt}")
        if h_cnt:
            sev_bits.append(f"H:{h_cnt}")
        if m_cnt:
            sev_bits.append(f"M:{m_cnt}")
        sev_txt = " ".join(sev_bits) if sev_bits else f"{af.issue_count}x"
        accent = p.accent_danger if c_cnt else (p.accent_warning if h_cnt else p.accent_primary)
        prio_badge = (
            ft.Container(
                bgcolor="#7F1D1D66",
                border=ft.Border.all(1, p.accent_danger),
                border_radius=4,
                padding=ft.Padding.symmetric(horizontal=5, vertical=1),
                content=ft.Text("CRÍTICO", size=9, weight=ft.FontWeight.BOLD, color="#FCA5A5"),
            )
            if c_cnt
            else (
                ft.Container(
                    bgcolor="#78350F55",
                    border=ft.Border.all(1, p.accent_warning),
                    border_radius=4,
                    padding=ft.Padding.symmetric(horizontal=5, vertical=1),
                    content=ft.Text("ALTA", size=9, weight=ft.FontWeight.BOLD, color="#FCD34D"),
                )
                if h_cnt
                else None
            )
        )
        return ft.Container(
            bgcolor=p.selected_bg if is_sel else p.bg_surface,
            border=ft.Border.all(1.5 if (is_sel or c_cnt) else 1, p.accent_primary if is_sel else (p.accent_danger if c_cnt else (p.accent_warning if h_cnt else p.border_subtle))),
            border_radius=6,
            padding=ft.Padding.symmetric(horizontal=10, vertical=7),
            ink=True,
            on_click=lambda _ev, _fp=af.path: _render_source_viewer(_fp, None),
            content=ft.Row(
                spacing=6,
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                controls=[
                    ft.Icon(icon("WARNING_AMBER" if (c_cnt or h_cnt) else "DESCRIPTION_OUTLINED"), size=14, color=accent),
                    ft.Column(
                        spacing=1,
                        expand=True,
                        controls=[
                            ft.Text(
                                short_label,
                                size=12,
                                weight=ft.FontWeight.W_600 if (is_sel or c_cnt or h_cnt) else ft.FontWeight.W_500,
                                color=p.text_primary,
                                overflow=ft.TextOverflow.ELLIPSIS,
                            ),
                            ft.Text(
                                f"{af.issue_count} issue(s) • {af.hours_friendly}",
                                size=10,
                                color=p.text_muted,
                            ),
                        ],
                    ),
                    *([prio_badge] if prio_badge is not None else []),
                    ft.Container(
                        bgcolor=p.bg_elevated,
                        border_radius=6,
                        padding=ft.Padding.symmetric(horizontal=6, vertical=2),
                        content=ft.Text(sev_txt, size=10, weight=ft.FontWeight.BOLD, color=accent),
                    ),
                ],
            ),
        )

    def _rebuild_files_nav(_e=None) -> None:
        q = nav_state["q"].strip().lower()
        only_high = bool(nav_state.get("only_high", False))
        selected_p = state.active_source_file.path if state.active_source_file else ""
        filtered = [
            af
            for af in audit.affected_files
            if (not only_high or af.by_severity.get("Critical", 0) > 0 or af.by_severity.get("High", 0) > 0)
            and (not q or q in af.rel_path.lower() or q in " ".join(af.projects).lower())
        ]
        # Always pin Critical & High blocking files to the top!
        filtered.sort(
            key=lambda af: (
                -int(af.by_severity.get("Critical", 0)),
                -int(af.by_severity.get("High", 0)),
                -int(af.issue_count),
                af.rel_path.lower(),
            )
        )
        if not filtered:
            files_nav_col.controls = [info_banner("Nenhum arquivo corresponde ao filtro.", "info")]
            return

        if not nav_state["tree_mode"]:
            files_nav_col.controls = [
                _make_file_tile(af, af.rel_path, selected_p) for af in filtered
            ]
            return

        # Group files into collapsible directory tree nodes (`ExpansionTile`), pinning folders with Critical/High to top
        by_dir: dict[str, list[tuple[AffectedFileSummaryDTO, str]]] = {}
        for af in filtered:
            folder, fname = _split_dir_and_name(af.rel_path)
            by_dir.setdefault(folder, []).append((af, fname))

        sorted_dirs = sorted(
            by_dir.items(),
            key=lambda kv: (
                -sum(af.by_severity.get("Critical", 0) for af, _ in kv[1]),
                -sum(af.by_severity.get("High", 0) for af, _ in kv[1]),
                -sum(af.issue_count for af, _ in kv[1]),
                kv[0].lower(),
            ),
        )

        tree_controls: list[ft.Control] = []
        for idx_dir, (folder, entries) in enumerate(sorted_dirs):
            dir_crit = sum(af.by_severity.get("Critical", 0) for af, _ in entries)
            dir_high = sum(af.by_severity.get("High", 0) for af, _ in entries)
            total_iss = sum(af.issue_count for af, _ in entries)
            has_sel = any(af.path == selected_p for af, _ in entries)
            tile_children = [
                ft.Container(
                    padding=ft.Padding.only(left=8, right=4, bottom=4),
                    content=_make_file_tile(af, fname, selected_p),
                )
                for af, fname in entries
            ]
            dir_col = p.accent_danger if dir_crit else (p.accent_warning if dir_high else p.accent_primary)
            dir_sub = f"{len(entries)} arq. • {total_iss} issue(s)" + (f" • C:{dir_crit}" if dir_crit else "") + (f" H:{dir_high}" if dir_high else "")
            tree_controls.append(
                ft.Container(
                    bgcolor=p.bg_surface,
                    border=ft.Border.all(1, dir_col if (dir_crit or dir_high) else p.border_subtle),
                    border_radius=8,
                    content=ft.ExpansionTile(
                        leading=ft.Icon(icon("FOLDER_OPEN" if (has_sel or idx_dir == 0 or bool(q)) else "FOLDER"), size=16, color=dir_col),
                        title=ft.Text(folder, size=12, weight=ft.FontWeight.W_600, color=p.text_primary),
                        subtitle=ft.Text(dir_sub, size=10, color=dir_col if (dir_crit or dir_high) else p.text_muted),
                        expanded=has_sel or idx_dir == 0 or bool(q),
                        tile_padding=ft.Padding.symmetric(horizontal=10, vertical=2),
                        controls=tile_children,
                    ),
                )
            )
        files_nav_col.controls = tree_controls

    def _render_source_viewer(file_path: str, focus_line: int | None = None) -> None:
        try:
            sf = state.open_source_file(file_path, line=focus_line)
        except Exception as exc:
            code_viewer_box.content = info_banner(f"Não foi possível abrir o arquivo: {exc}", "error")
            page.update()
            return
        if sf is None:
            return

        by_line: dict[int, list] = {}
        for ann in sf.annotations:
            by_line.setdefault(ann.line, []).append(ann)

        unique_issue_lines = sorted(by_line.keys())
        eff_focus = focus_line if (focus_line and focus_line in by_line) else (
            focus_line or (unique_issue_lines[0] if unique_issue_lines else None)
        )
        cur_idx = unique_issue_lines.index(eff_focus) if eff_focus in unique_issue_lines else 0

        # Compact 1-line file header (no wasted vertical banner!)
        subtitle_bits = [f"{sf.total_lines} linhas", f"{len(sf.annotations)} apontamento(s)"]
        if sf.note and sf.source_available:
            subtitle_bits.append(f"Contexto ±{state.source_context_lines} linhas")
        header = ft.Row(
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            spacing=8,
            controls=[
                ft.Column(
                    spacing=1,
                    expand=True,
                    controls=[
                        ft.Text(sf.rel_path, size=14, weight=ft.FontWeight.BOLD, color=p.text_primary),
                        ft.Text(" • ".join(subtitle_bits), size=11, color=p.text_muted, selectable=True),
                    ],
                ),
                ft.OutlinedButton(
                    content="Abrir Arquivo",
                    icon=icon("OPEN_IN_NEW"),
                    on_click=lambda _e, _fp=sf.path: _open_file_action(_fp),
                ),
            ],
        )

        # Compact Qt File Summary & Light Highlight Toggle (never creates noisy inline error boxes!)
        qt_summary_bar: ft.Control | None = None
        qt_sec_for_hl = sec_by_cid.get("plugin.qt")
        if qt_sec_for_hl is not None and sf.source_available and sf.lines:
            qt_sym_counts: dict[str, int] = {}
            qt_total_refs = 0
            for ln_s in sf.lines:
                for m_q in _QT_SYM_HL_RE.finditer(ln_s):
                    tok_q = m_q.group(0)
                    qt_sym_counts[tok_q] = qt_sym_counts.get(tok_q, 0) + 1
                    qt_total_refs += 1
            matched_qt_unit: dict | None = None
            qt_units_all = list((qt_sec_for_hl.metrics or {}).get("qt_units") or [])
            sf_rel_l = (sf.rel_path or "").replace("\\", "/").lower()
            sf_path_l = (sf.path or "").replace("\\", "/").lower()
            for u_cand in qt_units_all:
                up = str(u_cand.get("path") or "").replace("\\", "/").lower()
                ur = str(u_cand.get("rel_path") or "").replace("\\", "/").lower()
                ufiles = [str(x).replace("\\", "/").lower() for x in (u_cand.get("files") or [])]
                if (up and up == sf_path_l) or (ur and ur == sf_rel_l) or (sf_rel_l in ufiles):
                    matched_qt_unit = u_cand
                    break
            if qt_total_refs > 0 or matched_qt_unit is not None:
                top_q_syms = [k for k, _ in sorted(qt_sym_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]]
                tier_desc = (
                    str(matched_qt_unit.get("tier_label") or f"Tier {matched_qt_unit.get('tier', 3)}")
                    if matched_qt_unit
                    else "Arquivo com símbolos Qt"
                )
                mods_desc = (
                    f" ({', '.join((matched_qt_unit.get('modules') or [])[:4])})"
                    if matched_qt_unit and matched_qt_unit.get("modules")
                    else ""
                )
                surf_desc = (
                    f" · {matched_qt_unit.get('qt_surface_label')}"
                    if matched_qt_unit and matched_qt_unit.get("qt_surface_label")
                    else ""
                )
                syms_desc = f" · Ex.: {', '.join(top_q_syms)}" if top_q_syms else ""
                hl_on = bool(qt_highlight_state["enabled"])

                def _toggle_qt_hl(_e, _fp=sf.path, _fl=eff_focus) -> None:
                    qt_highlight_state["enabled"] = not qt_highlight_state["enabled"]
                    _render_source_viewer(_fp, _fl)

                hl_btn = (
                    ft.FilledButton(
                        content="✓ Destacar símbolos Qt (highlight leve): ON",
                        bgcolor="#41CD52",
                        color="#0B1120",
                        on_click=_toggle_qt_hl,
                    )
                    if hl_on
                    else ft.OutlinedButton(
                        content="Destacar símbolos Qt (highlight leve): OFF",
                        on_click=_toggle_qt_hl,
                    )
                )
                qt_summary_bar = ft.Container(
                    bgcolor="#064E3B33",
                    border=ft.Border.all(1, "#41CD52"),
                    border_radius=8,
                    padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                    content=ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        spacing=8,
                        controls=[
                            ft.Text(
                                f"Qt · {tier_desc}{mods_desc}{surf_desc} — {qt_total_refs} referência(s) Qt{syms_desc}",
                                size=11.5,
                                color=p.text_primary,
                                weight=ft.FontWeight.W_600,
                                expand=True,
                            ),
                            hl_btn,
                        ],
                    ),
                )

        # Ultra-compact 1-row Issue Navigator (replaces multi-row pill wall so >85% is pure source code!)
        nav_bar: ft.Control | None = None
        if sf.annotations:
            issue_options = [
                ft.DropdownOption(
                    key=str(a.line),
                    text=f"Linha {a.line} — [{a.severity}] {a.rule_id}: {a.title[:52]}",
                )
                for a in sf.annotations
            ]
            # Deduplicate keys keeping first annotation per line cleanly for Dropdown
            seen_keys: set[str] = set()
            dedup_opts: list[ft.DropdownOption] = []
            for opt in issue_options:
                if opt.key not in seen_keys:
                    seen_keys.add(str(opt.key))
                    dedup_opts.append(opt)

            def _go_issue_index(new_idx: int) -> None:
                if not unique_issue_lines:
                    return
                wrapped = new_idx % len(unique_issue_lines)
                _render_source_viewer(sf.path, unique_issue_lines[wrapped])

            nav_bar = ft.Container(
                bgcolor=p.bg_elevated,
                border=ft.Border.all(1, p.border_subtle),
                border_radius=8,
                padding=ft.Padding.symmetric(horizontal=8, vertical=4),
                content=ft.Row(
                    spacing=6,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        ft.IconButton(
                            icon=icon("CHEVRON_LEFT"),
                            tooltip="Apontamento anterior",
                            icon_size=18,
                            disabled=len(unique_issue_lines) <= 1,
                            on_click=lambda _e: _go_issue_index(cur_idx - 1),
                        ),
                        ft.Dropdown(
                            dense=True,
                            value=str(eff_focus) if eff_focus and str(eff_focus) in seen_keys else (dedup_opts[0].key if dedup_opts else None),
                            options=dedup_opts,
                            expand=True,
                            on_select=lambda e: _render_source_viewer(sf.path, int(e.control.value)) if e.control.value else None,
                        ),
                        ft.IconButton(
                            icon=icon("CHEVRON_RIGHT"),
                            tooltip="Próximo apontamento",
                            icon_size=18,
                            disabled=len(unique_issue_lines) <= 1,
                            on_click=lambda _e: _go_issue_index(cur_idx + 1),
                        ),
                        ft.Text(
                            f"{cur_idx + 1}/{len(unique_issue_lines)}" if unique_issue_lines else "0/0",
                            size=11,
                            weight=ft.FontWeight.BOLD,
                            color=p.accent_primary,
                        ),
                    ],
                ),
            )

        ctx_lines = max(3, int(state.source_context_lines or 10))
        font_sz = max(10, int(state.code_font_size or 12))
        line_controls: list[ft.Control] = []

        if sf.source_available and sf.lines:
            max_full = 600
            if len(sf.lines) <= max_full:
                visible_line_nums = list(range(1, len(sf.lines) + 1))
            else:
                win: set[int] = set()
                for ln_ann in by_line:
                    for k in range(max(1, ln_ann - ctx_lines), min(len(sf.lines), ln_ann + ctx_lines) + 1):
                        win.add(k)
                if eff_focus:
                    for k in range(max(1, eff_focus - ctx_lines), min(len(sf.lines), eff_focus + ctx_lines) + 1):
                        win.add(k)
                visible_line_nums = sorted(win) or list(range(1, min(len(sf.lines), 200) + 1))

            prev_ln = 0
            for ln in visible_line_nums:
                if prev_ln and ln > prev_ln + 1:
                    line_controls.append(
                        ft.Container(
                            bgcolor=p.bg_elevated,
                            padding=ft.Padding.symmetric(horizontal=10, vertical=2),
                            content=ft.Text(
                                f"⋯ ({ln - prev_ln - 1} linhas sem apontamentos omitidas) ⋯",
                                size=10,
                                color=p.text_muted,
                            ),
                        )
                    )
                prev_ln = ln
                anns = by_line.get(ln, [])
                is_target = eff_focus == ln
                row_bg = p.target_line_bg if is_target else (p.issue_line_bg if anns else None)
                raw_code_ln = sf.lines[ln - 1]
                if qt_highlight_state["enabled"] and _QT_SYM_HL_RE.search(raw_code_ln):
                    code_spans: list[ft.TextSpan] = []
                    last_pos = 0
                    for m_hl in _QT_SYM_HL_RE.finditer(raw_code_ln):
                        if m_hl.start() > last_pos:
                            code_spans.append(
                                ft.TextSpan(
                                    raw_code_ln[last_pos : m_hl.start()],
                                    style=ft.TextStyle(font_family="Consolas", size=font_sz, color=p.text_primary),
                                )
                            )
                        code_spans.append(
                            ft.TextSpan(
                                m_hl.group(0),
                                style=ft.TextStyle(
                                    font_family="Consolas",
                                    size=font_sz,
                                    color="#41CD52",
                                    bgcolor="#41CD5224",
                                    decoration=ft.TextDecoration.UNDERLINE,
                                    decoration_color="#41CD52",
                                    weight=ft.FontWeight.W_600,
                                ),
                            )
                        )
                        last_pos = m_hl.end()
                    if last_pos < len(raw_code_ln):
                        code_spans.append(
                            ft.TextSpan(
                                raw_code_ln[last_pos:],
                                style=ft.TextStyle(font_family="Consolas", size=font_sz, color=p.text_primary),
                            )
                        )
                    code_text_ctrl = ft.Text(spans=code_spans, selectable=True, expand=True)
                else:
                    code_text_ctrl = ft.Text(
                        raw_code_ln,
                        size=font_sz,
                        font_family="Consolas",
                        color=p.text_primary,
                        selectable=True,
                        expand=True,
                    )
                line_controls.append(
                    ft.Container(
                        key=ft.ScrollKey(f"ln-{ln}") if hasattr(ft, "ScrollKey") else f"ln-{ln}",
                        bgcolor=row_bg,
                        padding=ft.Padding.symmetric(horizontal=6, vertical=2),
                        content=ft.Row(
                            spacing=10,
                            vertical_alignment=ft.CrossAxisAlignment.START,
                            controls=[
                                ft.Text(
                                    f"{ln:>5}",
                                    size=max(10, font_sz - 1),
                                    font_family="Consolas",
                                    color=p.accent_primary if is_target else p.text_muted,
                                    weight=ft.FontWeight.BOLD if (is_target or anns) else None,
                                    width=44,
                                ),
                                code_text_ctrl,
                            ],
                        ),
                    )
                )
                for a in anns:
                    border_col = (
                        p.accent_danger
                        if a.severity == "Critical"
                        else (p.accent_warning if a.severity == "High" else p.accent_primary)
                    )
                    detail_blocks: list[ft.Control] = [
                        ft.Divider(height=1, color=p.border_subtle),
                        _evidence_meta_row(a.detection_method, a.evidence_nature, a.confidence),
                        ft.Text("Por que isso é um problema?", size=11, weight=ft.FontWeight.BOLD, color=border_col),
                        ft.Text(
                            a.why_problem or a.message,
                            size=11,
                            color=p.text_primary,
                            selectable=True,
                        ),
                    ]
                    if a.false_positive_notes and a.false_positive_notes.lower() not in ("none", "none.", "nenhum", "nenhum."):
                        detail_blocks.append(
                            ft.Container(
                                bgcolor=p.bg_elevated,
                                border=ft.Border.all(1, p.accent_warning),
                                border_radius=6,
                                padding=ft.Padding.symmetric(horizontal=8, vertical=5),
                                content=ft.Text(
                                    f"Possíveis falsos positivos: {a.false_positive_notes}",
                                    size=10.5,
                                    color=p.accent_warning,
                                    selectable=True,
                                ),
                            )
                        )
                    if a.standard_ref or a.references:
                        ref_label = a.standard_ref or ", ".join(
                            str(r.get("code") or r.get("ref_id") or "")
                            for r in (a.references or [])
                            if isinstance(r, dict)
                        )
                        ref_items_controls: list[ft.Control] = []
                        structured_refs = [r for r in (a.references or []) if isinstance(r, dict)]
                        if structured_refs:
                            for idx_ref, rinfo in enumerate(structured_refs[:4]):
                                if idx_ref > 0:
                                    ref_items_controls.append(ft.Divider(height=1, color=p.border_subtle))
                                r_code = str(rinfo.get("code") or rinfo.get("ref_id") or "")
                                r_title = str(rinfo.get("title") or "")
                                r_src = str(rinfo.get("source_name") or "")
                                r_ed = str(rinfo.get("edition") or "")
                                r_sum = str(rinfo.get("summary") or "")
                                r_loc = str(rinfo.get("official_locator") or "")
                                r_ex = str(rinfo.get("example") or "").strip()
                                if not r_ex and (a.before_example or a.after_example):
                                    parts_ex: list[str] = []
                                    if a.before_example:
                                        parts_ex.append(f"// Evitar:\n{a.before_example}")
                                    if a.after_example:
                                        parts_ex.append(f"// Recomendado:\n{a.after_example}")
                                    r_ex = "\n\n".join(parts_ex)

                                meta_line = " • ".join(x for x in (r_src, r_ed) if x)
                                entry_col_controls: list[ft.Control] = [
                                    ft.Row(
                                        spacing=6,
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        controls=[
                                            ft.Container(
                                                bgcolor=p.bg_surface,
                                                border=ft.Border.all(1, p.accent_primary),
                                                border_radius=999,
                                                padding=ft.Padding.symmetric(horizontal=7, vertical=1),
                                                content=ft.Text(
                                                    r_code,
                                                    size=10,
                                                    weight=ft.FontWeight.BOLD,
                                                    color=p.accent_primary,
                                                ),
                                            ),
                                            ft.Text(
                                                r_title,
                                                size=11,
                                                weight=ft.FontWeight.W_600,
                                                color=p.text_primary,
                                                expand=True,
                                                selectable=True,
                                            ),
                                        ],
                                    ),
                                ]
                                if meta_line:
                                    entry_col_controls.append(
                                        ft.Text(meta_line, size=10, color=p.text_muted)
                                    )
                                if r_sum:
                                    entry_col_controls.append(
                                        ft.Text(r_sum, size=11, color=p.text_primary, selectable=True)
                                    )
                                if r_ex:
                                    entry_col_controls.append(
                                        ft.Container(
                                            bgcolor=p.bg_code,
                                            border=ft.Border.all(1, p.border_subtle),
                                            border_radius=6,
                                            padding=8,
                                            content=ft.Column(
                                                spacing=3,
                                                controls=[
                                                    ft.Text(
                                                        "Exemplo",
                                                        size=10,
                                                        weight=ft.FontWeight.BOLD,
                                                        color=p.accent_success,
                                                    ),
                                                    ft.Text(
                                                        r_ex,
                                                        size=10,
                                                        font_family="Consolas",
                                                        color=p.text_primary,
                                                        selectable=True,
                                                    ),
                                                ],
                                            ),
                                        )
                                    )
                                if r_loc:
                                    entry_col_controls.append(
                                        ft.Text(f"Fonte offline: {r_loc}", size=9, color=p.text_muted, selectable=True)
                                    )
                                ref_items_controls.append(ft.Column(spacing=4, controls=entry_col_controls))
                        else:
                            fb_controls: list[ft.Control] = [
                                ft.Text(
                                    ref_label,
                                    size=11,
                                    weight=ft.FontWeight.W_600,
                                    color=p.accent_primary,
                                    selectable=True,
                                ),
                                ft.Text(
                                    a.why_problem or a.recommendation or a.message,
                                    size=11,
                                    color=p.text_primary,
                                    selectable=True,
                                ),
                            ]
                            if a.before_example or a.after_example:
                                parts_ex = []
                                if a.before_example:
                                    parts_ex.append(f"// Evitar:\n{a.before_example}")
                                if a.after_example:
                                    parts_ex.append(f"// Recomendado:\n{a.after_example}")
                                fb_controls.append(
                                    ft.Container(
                                        bgcolor=p.bg_code,
                                        border=ft.Border.all(1, p.border_subtle),
                                        border_radius=6,
                                        padding=8,
                                        content=ft.Column(
                                            spacing=3,
                                            controls=[
                                                ft.Text("Exemplo", size=10, weight=ft.FontWeight.BOLD, color=p.accent_success),
                                                ft.Text(
                                                    "\n\n".join(parts_ex),
                                                    size=10,
                                                    font_family="Consolas",
                                                    color=p.text_primary,
                                                    selectable=True,
                                                ),
                                            ],
                                        ),
                                    )
                                )
                            ref_items_controls.append(ft.Column(spacing=4, controls=fb_controls))

                        ref_hover_state = {"dismissed": False}
                        ref_popup_card = ft.Container(
                            visible=False,
                            bgcolor=p.bg_elevated,
                            border=ft.Border.all(1.5, p.accent_primary),
                            border_radius=8,
                            padding=10,
                            shadow=ft.BoxShadow(
                                spread_radius=1,
                                blur_radius=10,
                                color="#00000044",
                            ),
                        )

                        def _close_ref_popup(_ev, _card=ref_popup_card, _st=ref_hover_state) -> None:
                            _st["dismissed"] = True
                            _card.visible = False
                            page.update()

                        ref_popup_card.content = ft.Column(
                            spacing=6,
                            controls=[
                                ft.Row(
                                    spacing=6,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                    controls=[
                                        ft.Icon(icon("MENU_BOOK"), size=15, color=p.accent_primary),
                                        ft.Text(
                                            f"Detalhes da Referência — {ref_label}",
                                            size=11,
                                            weight=ft.FontWeight.BOLD,
                                            color=p.text_primary,
                                            expand=True,
                                        ),
                                        ft.IconButton(
                                            icon=icon("CLOSE"),
                                            icon_size=16,
                                            icon_color=p.text_muted,
                                            tooltip="Fechar referência",
                                            on_click=_close_ref_popup,
                                            style=ft.ButtonStyle(padding=ft.Padding.all(2)),
                                        ),
                                    ],
                                ),
                                ft.Divider(height=1, color=p.border_subtle),
                                *ref_items_controls,
                            ],
                        )

                        ref_trigger = ft.Container(
                            bgcolor=p.bg_elevated,
                            border=ft.Border.all(1, p.border_subtle),
                            border_radius=6,
                            padding=ft.Padding.symmetric(horizontal=8, vertical=4),
                            ink=True,
                            tooltip="Passe o mouse ou clique para ver a referência e exemplo",
                            content=ft.Row(
                                spacing=6,
                                tight=True,
                                vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                controls=[
                                    ft.Icon(icon("MENU_BOOK"), size=13, color=p.accent_primary),
                                    ft.Text(
                                        f"Referência: {ref_label}",
                                        size=10,
                                        weight=ft.FontWeight.W_600,
                                        color=p.accent_primary,
                                    ),
                                    ft.Icon(icon("INFO_OUTLINE"), size=12, color=p.text_muted),
                                ],
                            ),
                        )

                        def _on_ref_hover(
                            e,
                            _card=ref_popup_card,
                            _trig=ref_trigger,
                            _st=ref_hover_state,
                        ) -> None:
                            entering = e.data is True or str(e.data).lower() == "true"
                            if entering:
                                _trig.border = ft.Border.all(1, p.accent_primary)
                                if not _st["dismissed"] and not _card.visible:
                                    _card.visible = True
                                page.update()
                            else:
                                _trig.border = ft.Border.all(1, p.border_subtle)
                                _st["dismissed"] = False
                                page.update()

                        def _toggle_ref_popup(
                            _ev,
                            _card=ref_popup_card,
                            _st=ref_hover_state,
                        ) -> None:
                            _card.visible = not _card.visible
                            _st["dismissed"] = not _card.visible
                            page.update()

                        ref_trigger.on_hover = _on_ref_hover
                        ref_trigger.on_click = _toggle_ref_popup

                        detail_blocks.append(ft.Row(spacing=6, controls=[ref_trigger]))
                        detail_blocks.append(ref_popup_card)
                    if a.before_example or a.after_example:
                        ex_controls: list[ft.Control] = []
                        if a.before_example:
                            ex_controls.append(
                                ft.Container(
                                    expand=True,
                                    bgcolor=p.bg_code,
                                    border=ft.Border.all(1, p.accent_danger),
                                    border_radius=6,
                                    padding=6,
                                    content=ft.Column(
                                        spacing=2,
                                        controls=[
                                            ft.Text("Antes (problemático)", size=10, weight=ft.FontWeight.BOLD, color=p.accent_danger),
                                            ft.Text(a.before_example, size=10, font_family="Consolas", color=p.text_primary, selectable=True),
                                        ],
                                    ),
                                )
                            )
                        if a.after_example:
                            ex_controls.append(
                                ft.Container(
                                    expand=True,
                                    bgcolor=p.bg_code,
                                    border=ft.Border.all(1, p.accent_success),
                                    border_radius=6,
                                    padding=6,
                                    content=ft.Column(
                                        spacing=2,
                                        controls=[
                                            ft.Text("Depois (recomendado)", size=10, weight=ft.FontWeight.BOLD, color=p.accent_success),
                                            ft.Text(a.after_example, size=10, font_family="Consolas", color=p.text_primary, selectable=True),
                                        ],
                                    ),
                                )
                            )
                        detail_blocks.append(ft.Row(spacing=8, vertical_alignment=ft.CrossAxisAlignment.START, controls=ex_controls))

                    why_panel = ft.Container(
                        visible=False,
                        padding=ft.Padding.only(top=6),
                        content=ft.Column(spacing=4, controls=detail_blocks),
                    )
                    more_btn = ft.OutlinedButton(
                        content="+ Por quê?",
                        tooltip="Explicar por que isso é um problema e ver exemplo de correção",
                        style=ft.ButtonStyle(padding=ft.Padding.symmetric(horizontal=8, vertical=2)),
                    )

                    def _toggle_why(_e, _panel=why_panel, _btn=more_btn) -> None:
                        _panel.visible = not _panel.visible
                        _btn.content = "− Ocultar" if _panel.visible else "+ Por quê?"
                        page.update()

                    more_btn.on_click = _toggle_why

                    line_controls.append(
                        ft.Container(
                            margin=ft.Margin.only(left=48, top=2, bottom=6, right=8)
                            if hasattr(ft, "Margin")
                            else None,
                            bgcolor=p.bg_surface,
                            border=ft.Border.all(1, border_col),
                            border_radius=6,
                            padding=8,
                            content=ft.Column(
                                spacing=4,
                                controls=[
                                    ft.Row(
                                        spacing=8,
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                        controls=[
                                            severity_badge(a.severity),
                                            _domain_badge(a.rule_id, a.origin_component),
                                            ft.Text(
                                                f"{a.rule_id} — {a.title}",
                                                size=12,
                                                weight=ft.FontWeight.W_600,
                                                color=p.text_primary,
                                                expand=True,
                                            ),
                                            ft.Text(
                                                a.hours_friendly,
                                                size=11,
                                                color=p.accent_primary,
                                                weight=ft.FontWeight.W_600,
                                            ),
                                            more_btn,
                                        ],
                                    ),
                                    ft.Text(a.recommendation or a.message, size=11, color=p.text_muted),
                                    why_panel,
                                ],
                            ),
                        )
                    )
        else:
            line_controls.append(info_banner(sf.note or "Código-fonte indisponível no disco.", "warning"))
            for a in sf.annotations:
                line_controls.append(
                    ft.Container(
                        bgcolor=p.bg_surface,
                        border=ft.Border.all(1, p.border_subtle),
                        border_radius=6,
                        padding=8,
                        content=ft.Column(
                            spacing=3,
                            controls=[
                                ft.Row(
                                    spacing=8,
                                    controls=[
                                        severity_badge(a.severity),
                                        _domain_badge(a.rule_id, a.origin_component),
                                        ft.Text(f"Linha {a.line} — {a.rule_id}: {a.title}", size=12, weight=ft.FontWeight.W_600, color=p.text_primary, expand=True),
                                    ],
                                ),
                                ft.Text(a.recommendation or a.message, size=11, color=p.text_muted),
                            ],
                        ),
                    )
                )

        code_scroll_col = ft.Column(
            scroll=ft.ScrollMode.ALWAYS,
            expand=True,
            spacing=1,
            controls=line_controls,
        )
        back_bar_controls: list[ft.Control] = []
        if nav_back_stack:
            top_back = nav_back_stack[-1]
            back_lbl = str(top_back.get("label") or "Origem")
            ctx_lbl = str(top_back.get("context") or "")
            btn_text = f"Voltar para {back_lbl}" + (f" ({ctx_lbl})" if ctx_lbl else "")
            depth_txt = f"  •  histórico: {len(nav_back_stack)}" if len(nav_back_stack) > 1 else ""
            back_bar_controls.append(
                ft.Container(
                    bgcolor="#1E3A5F44",
                    border=ft.Border.all(1, p.accent_primary),
                    border_radius=8,
                    padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                    content=ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        spacing=8,
                        controls=[
                            ft.FilledButton(
                                content=btn_text,
                                icon=icon("ARROW_BACK"),
                                bgcolor=p.accent_primary,
                                color="#FFFFFF",
                                on_click=_pop_nav_back,
                            ),
                            ft.Text(
                                f"Retornar à referência original{depth_txt}",
                                size=11,
                                color=p.text_muted,
                            ),
                        ],
                    ),
                )
            )

        code_viewer_box.content = ft.Column(
            spacing=8,
            expand=True,
            controls=[
                *back_bar_controls,
                header,
                *([qt_summary_bar] if qt_summary_bar is not None else []),
                *([nav_bar] if nav_bar is not None else []),
                ft.Divider(height=1, color=p.border_subtle),
                code_scroll_col,
            ],
        )
        _rebuild_files_nav()
        page.update()
        if eff_focus and sf.source_available and hasattr(page, "run_task") and hasattr(code_scroll_col, "scroll_to"):
            target_key = f"ln-{eff_focus}"

            async def _scroll_to_focus() -> None:
                try:
                    await code_scroll_col.scroll_to(scroll_key=target_key, duration=150)
                except Exception:
                    pass

            try:
                page.run_task(_scroll_to_focus)
            except Exception:
                pass

    tree_mode_btn = ft.IconButton(
        icon=icon("ACCOUNT_TREE"),
        tooltip="Alternar Árvore de Pastas / Lista Plana",
        icon_color=p.accent_primary,
    )

    def _toggle_tree_mode(_e) -> None:
        nav_state["tree_mode"] = not nav_state["tree_mode"]
        tree_mode_btn.icon = icon("ACCOUNT_TREE" if nav_state["tree_mode"] else "VIEW_LIST")
        _rebuild_files_nav()
        page.update()

    tree_mode_btn.on_click = _toggle_tree_mode

    _rebuild_files_nav()
    if audit.affected_files and state.active_source_file is None:
        _render_source_viewer(audit.affected_files[0].path, None)

    left_file_pane = ft.Container(
        width=330,
        expand=False,
        content=ft.Column(
            expand=True,
            spacing=8,
            controls=[
                ft.Row(
                    spacing=4,
                    controls=[
                        ft.TextField(
                            dense=True,
                            hint_text=_t("results.code.filter_files"),
                            border_color=p.border_subtle,
                            expand=True,
                            on_change=lambda e: (nav_state.__setitem__("q", e.control.value or ""), _rebuild_files_nav(), page.update()),
                        ),
                        tree_mode_btn,
                    ],
                ),
                ft.Checkbox(
                    label=_t("results.code.only_blockers"),
                    value=False,
                    on_change=lambda e: (nav_state.__setitem__("only_high", bool(e.control.value)), _rebuild_files_nav(), page.update()),
                ),
                files_nav_col,
            ],
        ),
    )

    # Full-height split Row (`expand=True` — utilizes 100% of window space!)
    tab_code = ft.Row(
        spacing=12,
        expand=True,
        vertical_alignment=ft.CrossAxisAlignment.STRETCH,
        controls=[
            left_file_pane,
            code_viewer_box,
        ],
    )

    def _jump_to_code(
        file_path: str,
        line: int | None,
        *,
        origin_tab_id: str | None = None,
        origin_label: str | None = None,
        origin_context: str = "",
        origin_scroll_key: str = "",
    ) -> None:
        if origin_tab_id == "qt":
            qt_highlight_state["enabled"] = True
        code_idx = tab_index_by_id.get("code", 2)
        if origin_tab_id and origin_tab_id in tab_index_by_id:
            orig_idx = tab_index_by_id[origin_tab_id]
        else:
            orig_idx = int(current_tab_state.get("index", 0))
        if orig_idx != code_idx:
            lbl = origin_label or tab_labels_by_idx.get(orig_idx, "Origem")
            nav_back_stack.append(
                {
                    "tab_idx": orig_idx,
                    "tab_id": origin_tab_id or "",
                    "label": lbl,
                    "context": origin_context,
                    "scroll_key": origin_scroll_key,
                }
            )
            if len(nav_back_stack) > 30:
                nav_back_stack.pop(0)
        _render_source_viewer(file_path, line)
        switch_fn = tabs_ref.get("switch")
        if callable(switch_fn):
            switch_fn(code_idx)
        elif "tabs" in tabs_ref:
            tabs_ref["tabs"].selected_index = code_idx
            current_tab_state["index"] = code_idx
            page.update()

    # --- Tab 3: Friendly Roadmap Tasks & Hours (Blockers / Critical / High pinned to top!) ---
    def _task_priority(t) -> tuple[int, str, str]:
        txt = f"{t.title} {t.objective} {' '.join(t.origin_evidence or [])}".lower()
        is_blocker = (not bool(getattr(t, "deferrable", False))) and (
            any(k in txt for k in ("critical", "bloque", "compil", "x64", "c++", "seguran", "cwe"))
            or int(getattr(t, "phase", 0) or 0) <= 2
        )
        if is_blocker:
            return (0, "BLOQUEADOR", p.accent_danger)
        if not bool(getattr(t, "deferrable", False)):
            return (1, "ALTA PRIORIDADE", p.accent_warning)
        return (2, "PODE ADIAR", p.text_muted)

    sorted_tasks = sorted(audit.roadmap_tasks, key=lambda t: (_task_priority(t)[0], int(t.phase or 0)))
    max_task_mid = max(
        [((t.estimated_hours_min + t.estimated_hours_max) / 2.0) for t in sorted_tasks] or [1.0]
    )

    agent_pack_state: dict[str, Any] = {
        "pack": audit.agent_tasks_pack,
        "mode": (audit.agent_tasks_pack.mode if audit.agent_tasks_pack else "roadmap"),
    }
    agent_pack_by_tid: dict[str, Any] = (
        {at.task_id: at for at in audit.agent_tasks_pack.tasks}
        if audit.agent_tasks_pack is not None
        else {}
    )

    def _open_agent_prompt_dialog(task_item: Any) -> None:
        prompt_txt = str(getattr(task_item, "prompt_markdown", "") or "")
        copy_status_lbl = ft.Text("", size=11, color=p.accent_success)

        async def _copy_prompt_async() -> None:
            try:
                cb = getattr(ft, "Clipboard", None)
                if cb is not None and hasattr(cb, "set"):
                    await cb().set(prompt_txt)
                elif hasattr(page, "set_clipboard"):
                    res = page.set_clipboard(prompt_txt)
                    if asyncio.iscoroutine(res):
                        await res
                copy_status_lbl.value = "Prompt copiado para a área de transferência."
                page.update()
            except Exception:
                copy_status_lbl.value = "Selecione o texto acima (Ctrl+A / Ctrl+C) para copiar."
                page.update()

        def _on_copy_click(_e) -> None:
            if hasattr(page, "run_task"):
                try:
                    page.run_task(_copy_prompt_async)
                    return
                except Exception:
                    pass
            copy_status_lbl.value = "Selecione o texto acima (Ctrl+A / Ctrl+C) para copiar."
            page.update()

        def _close_dlg(_e) -> None:
            if hasattr(page, "pop_dialog"):
                page.pop_dialog()
            page.update()

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text(f"Prompt para Agente de IA — {task_item.task_id}", size=15, weight=ft.FontWeight.BOLD),
            content=ft.Container(
                width=780,
                height=520,
                content=ft.Column(
                    spacing=8,
                    expand=True,
                    controls=[
                        ft.Text(
                            f"Arquivo: agent_tasks/{task_item.filename}  •  "
                            f"Wave {task_item.wave}  •  Risco: {task_item.risk_tier}  •  "
                            f"{'Paralelizável' if task_item.parallel_safe else 'Sequencial / Conflito'} "
                            f"({len(task_item.owned_files)} arq.)",
                            size=11,
                            color=p.text_muted,
                        ),
                        ft.Container(
                            expand=True,
                            bgcolor=p.bg_code,
                            border=ft.Border.all(1, p.border_subtle),
                            border_radius=8,
                            padding=10,
                            content=ft.Column(
                                scroll=ft.ScrollMode.ALWAYS,
                                expand=True,
                                controls=[
                                    ft.Text(
                                        prompt_txt or "(Prompt indisponível)",
                                        size=11,
                                        font_family="Consolas",
                                        color=p.text_primary,
                                        selectable=True,
                                    )
                                ],
                            ),
                        ),
                        copy_status_lbl,
                    ],
                ),
            ),
            actions=[
                ft.OutlinedButton(content=_t("scan.done.btn_close"), on_click=_close_dlg),
                ft.FilledButton(
                    content=_t("results.agent_pack.copy_prompt"),
                    icon=icon("CONTENT_COPY"),
                    bgcolor=p.accent_primary,
                    color="#FFFFFF",
                    on_click=_on_copy_click,
                ),
            ],
        )
        if hasattr(page, "show_dialog"):
            page.show_dialog(dlg)
        page.update()

    agent_pack_status_lbl = ft.Text("", size=11, color=p.text_muted)
    agent_pack_list_col = ft.Column(spacing=6)

    def _refresh_agent_pack_ui() -> None:
        pk = agent_pack_state["pack"]
        if pk is None:
            agent_pack_status_lbl.value = "Clique em 'Exportar Pacote' para gerar prompts autocontidos em agent_tasks/."
            agent_pack_list_col.controls = []
            return
        agent_pack_status_lbl.value = (
            f"Pacote ativo ({pk.mode_label}): {pk.total_tasks} tarefa(s)  •  "
            f"{pk.blocking_count} bloqueadora(s)  •  "
            f"{pk.parallel_safe_count} paralelizável(is) sem conflito de arquivo  •  "
            f"Pasta: agent_tasks/ (index.json + *.md)"
        )
        rows_pk: list[ft.Control] = []
        for at in pk.tasks[:40]:
            par_col = p.accent_success if at.parallel_safe else p.accent_warning
            par_lbl = (
                f"Paralelizável ({len(at.owned_files)} arq.)"
                if at.parallel_safe
                else (f"Conflito c/ {len(at.conflicts_with)} tarefa(s)" if at.conflicts_with else "Escopo global")
            )
            rows_pk.append(
                ft.Container(
                    bgcolor=p.bg_elevated,
                    border=ft.Border.all(1, p.border_subtle),
                    border_radius=8,
                    padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                    content=ft.Row(
                        spacing=8,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        controls=[
                            _meta_pill(f"Wave {at.wave}", p.accent_danger if at.blocking else p.accent_primary),
                            _meta_pill(par_lbl, par_col),
                            *([_meta_pill("Patch .diff", "#2DD4BF")] if at.has_suggested_patch else []),
                            ft.Text(
                                f"{at.task_id} — {at.title}",
                                size=11.5,
                                weight=ft.FontWeight.W_600,
                                color=p.text_primary,
                                expand=True,
                                max_lines=2,
                                overflow=ft.TextOverflow.ELLIPSIS,
                            ),
                            ft.OutlinedButton(
                                content=_t("results.agent_pack.prompt_btn"),
                                icon=icon("SMART_TOY"),
                                on_click=lambda _e, _at=at: _open_agent_prompt_dialog(_at),
                            ),
                        ],
                    ),
                )
            )
        agent_pack_list_col.controls = rows_pk

    agent_mode_dd = ft.Dropdown(
        label=_t("results.agent_pack.granularity"),
        dense=True,
        width=260,
        value=agent_pack_state["mode"],
        options=[
            ft.DropdownOption(key="roadmap", text=_t("results.agent_pack.mode.roadmap")),
            ft.DropdownOption(key="rule", text=_t("results.agent_pack.mode.rule")),
            ft.DropdownOption(key="file", text=_t("results.agent_pack.mode.file")),
        ],
        on_select=lambda e: agent_pack_state.__setitem__("mode", e.control.value or "roadmap"),
    )

    def _export_agent_pack(_e) -> None:
        try:
            pk = state.backend.export_agent_tasks(audit.audit_dir, mode=agent_pack_state["mode"])
            agent_pack_state["pack"] = pk
            audit.agent_tasks_pack = pk
            _refresh_agent_pack_ui()
            agent_pack_status_lbl.color = p.accent_success
            agent_pack_status_lbl.value = (
                f"Exportado com sucesso ({pk.mode_label}): {pk.total_tasks} arquivo(s) .md + index.json em {pk.output_dir}"
            )
        except Exception as exc:
            agent_pack_status_lbl.color = p.accent_danger
            agent_pack_status_lbl.value = f"Erro ao exportar agent_tasks/: {exc}"
        page.update()

    def _open_agent_tasks_folder(_e) -> None:
        pk = agent_pack_state["pack"]
        target_dir = Path(pk.output_dir) if pk and pk.output_dir else (Path(audit.audit_dir) / "agent_tasks")
        if not target_dir.is_dir():
            _export_agent_pack(_e)
        open_local_file(str(target_dir))

    _refresh_agent_pack_ui()

    agent_pack_card = surface_card(
        _t("results.agent_pack.title"),
        subtitle=(
            "Gera arquivos Markdown autocontidos + index.json com propriedade exclusiva de arquivos (owned_files), "
            "detecção de conflitos para execução paralela, patches .diff embutidos e guardrails de falsos positivos."
        ),
        content=ft.Column(
            spacing=10,
            controls=[
                ft.Row(
                    wrap=True,
                    spacing=10,
                    run_spacing=8,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    controls=[
                        agent_mode_dd,
                        ft.FilledButton(
                            content=_t("results.agent_pack.export_btn"),
                            icon=icon("SMART_TOY"),
                            bgcolor=p.accent_primary,
                            color="#FFFFFF",
                            on_click=_export_agent_pack,
                        ),
                        ft.OutlinedButton(
                            content=_t("results.agent_pack.open_btn"),
                            icon=icon("FOLDER_OPEN"),
                            on_click=_open_agent_tasks_folder,
                        ),
                    ],
                ),
                agent_pack_status_lbl,
                ft.Container(
                    bgcolor=p.bg_surface,
                    border=ft.Border.all(1, p.border_subtle),
                    border_radius=8,
                    content=ft.ExpansionTile(
                        leading=ft.Icon(icon("SMART_TOY"), size=16, color=p.accent_primary),
                        title=ft.Text(
                            "Inspecionar / Copiar Prompts Individuais do Pacote",
                            size=12,
                            weight=ft.FontWeight.W_600,
                            color=p.text_primary,
                        ),
                        expanded=False,
                        controls_padding=ft.Padding.only(left=10, right=10, bottom=10),
                        controls=[agent_pack_list_col],
                    ),
                ),
            ],
        ),
    )

    task_cards: list[ft.Control] = []
    for t in sorted_tasks:
        t_rank, t_lbl, t_col = _task_priority(t)
        mid_h = (t.estimated_hours_min + t.estimated_hours_max) / 2.0
        ratio = min(1.0, max(0.05, mid_h / max(1.0, max_task_mid)))
        friendly_h = _fmt_hours_short(t.estimated_hours_min, t.estimated_hours_max, t.hours_friendly)
        actions_list = [ft.Text(f"• {a}", size=12, color=p.text_primary) for a in t.proposed_actions]
        prio_chip = ft.Container(
            bgcolor="#7F1D1D55" if t_rank == 0 else ("#78350F55" if t_rank == 1 else p.bg_elevated),
            border=ft.Border.all(1, t_col),
            border_radius=999,
            padding=ft.Padding.symmetric(horizontal=8, vertical=2),
            content=ft.Text(t_lbl, size=10, weight=ft.FontWeight.BOLD, color=t_col),
        )
        matched_agent_task = agent_pack_by_tid.get(t.task_id)
        agent_badges: list[ft.Control] = []
        if matched_agent_task is not None:
            par_c = p.accent_success if matched_agent_task.parallel_safe else p.accent_warning
            par_t = (
                f"Paralelizável ({len(matched_agent_task.owned_files)} arq.)"
                if matched_agent_task.parallel_safe
                else (
                    f"Sequencial ({len(matched_agent_task.owned_files)} arq.)"
                    if matched_agent_task.owned_files
                    else "Escopo global"
                )
            )
            agent_badges.append(_meta_pill(par_t, par_c))
            if matched_agent_task.has_suggested_patch:
                agent_badges.append(_meta_pill("Patch .diff incluso", "#2DD4BF"))
            agent_badges.append(
                ft.OutlinedButton(
                    content=_t("results.agent_pack.prompt_btn"),
                    icon=icon("SMART_TOY"),
                    on_click=lambda _e, _at=matched_agent_task: _open_agent_prompt_dialog(_at),
                )
            )
        task_cards.append(
            surface_card(
                f"{t.task_id} — {t.title}",
                subtitle=f"{t.phase_name}  •  Trilha: {t.track}  •  Projetos: {', '.join(t.affected_projects[:6]) or 'escopo global'}",
                trailing=ft.Row(
                    tight=True,
                    spacing=8,
                    controls=[
                        prio_chip,
                        ft.Container(
                            bgcolor=p.badge_hours_bg,
                            border_radius=8,
                            padding=ft.Padding.symmetric(horizontal=12, vertical=6),
                            content=ft.Text(friendly_h, size=12, weight=ft.FontWeight.BOLD, color=p.badge_hours_fg),
                        ),
                    ],
                ),
                content=ft.Column(
                    spacing=8,
                    controls=[
                        ft.ProgressBar(value=ratio, height=6, color=t_col if t_rank < 2 else p.accent_primary, bgcolor=p.bg_elevated),
                        *(
                            [ft.Row(wrap=True, spacing=8, run_spacing=4, vertical_alignment=ft.CrossAxisAlignment.CENTER, controls=agent_badges)]
                            if agent_badges
                            else []
                        ),
                        ft.Text(t.objective, size=12, color=p.text_muted),
                        *(
                            [ft.Text(t.hours_breakdown, size=12, color=p.accent_success, weight=ft.FontWeight.W_600)]
                            if t.hours_breakdown
                            else []
                        ),
                        *actions_list,
                    ],
                ),
            )
        )

    total_friendly = audit.total_hours_friendly or _fmt_hours_short(
        audit.total_estimated_hours_min, audit.total_estimated_hours_max
    )
    tab_tasks = ft.Column(
        scroll=ft.ScrollMode.ALWAYS,
        expand=True,
        spacing=14,
        controls=[
            info_banner(
                f"Esforço consolidado estimado ({len(audit.roadmap_tasks)} tarefas): {total_friendly}. "
                "Estimativa indicativa baseada nas evidências estáticas (calibrar com o contexto da equipe).",
                "info",
            ),
            agent_pack_card,
            *task_cards,
        ],
    )

    # --- Tab 4: Interactive Findings Explorer (Full-Height!) ---
    findings_list = ft.Column(spacing=8, scroll=ft.ScrollMode.ALWAYS, expand=True)
    tab_scroll_containers["findings"] = findings_list
    selected_finding_state: dict[str, str] = {"identity": "", "scroll_key": ""}
    finding_row_containers: dict[str, ft.Container] = {}

    def _finding_identity(f: FindingItemDTO) -> str:
        fid = str(getattr(f, "finding_id", "") or "").strip()
        if fid:
            return fid
        return f"{f.rule_id}|{f.origin_component}|{','.join(f.affected_projects or [])}|{f.title}"

    def _apply_finding_selection_styles() -> None:
        sel_id = selected_finding_state.get("identity") or ""
        for fid, card in finding_row_containers.items():
            is_sel = bool(sel_id) and (fid == sel_id)
            card.bgcolor = p.selected_bg if is_sel else p.bg_surface
            card.border = ft.Border.all(2, p.accent_primary) if is_sel else ft.Border.all(1, p.border_subtle)

    finding_detail_box = ft.Container(
        bgcolor=p.bg_elevated,
        border=ft.Border.all(1, p.border_subtle),
        border_radius=10,
        padding=14,
        expand=True,
        content=ft.Text(
            "Selecione um finding à esquerda para ver evidências, esforço amigável e abrir o código-fonte na linha exata.",
            size=12,
            color=p.text_muted,
        ),
    )

    def _show_finding_detail(f: FindingItemDTO, scroll_key: str = "") -> None:
        fid = _finding_identity(f)
        selected_finding_state["identity"] = fid
        if scroll_key:
            selected_finding_state["scroll_key"] = scroll_key
        _apply_finding_selection_styles()
        target_skey = selected_finding_state.get("scroll_key") or scroll_key
        ev_controls: list[ft.Control] = []
        for ev in f.evidence[:20]:
            loc = f"{ev.path}:{ev.line_start}" if ev.line_start else ev.path
            ev_controls.append(
                ft.Container(
                    bgcolor=p.bg_surface,
                    border=ft.Border.all(1, p.border_subtle),
                    border_radius=6,
                    padding=8,
                    content=ft.Column(
                        spacing=4,
                        controls=[
                            ft.Row(
                                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                                controls=[
                                    ft.Text(loc, size=11, color=p.accent_primary, weight=ft.FontWeight.W_600, expand=True),
                                    ft.OutlinedButton(
                                        content="Ver no Código",
                                        icon=icon("CODE"),
                                        on_click=lambda _e, _p=ev.path, _ln=ev.line_start, _rid=f.rule_id, _sk=target_skey: _jump_to_code(
                                            _p,
                                            _ln,
                                            origin_tab_id="findings",
                                            origin_label="Findings",
                                            origin_context=_rid,
                                            origin_scroll_key=_sk,
                                        ),
                                    ),
                                ],
                            ),
                            *(
                                [ft.Text(ev.snippet, size=11, font_family="Consolas", color=p.text_primary)]
                                if ev.snippet
                                else []
                            ),
                        ],
                    ),
                )
            )
        finding_detail_box.content = ft.Column(
            scroll=ft.ScrollMode.ALWAYS,
            expand=True,
            spacing=8,
            controls=[
                ft.Row(
                    spacing=8,
                    wrap=True,
                    controls=[
                        severity_badge(f.severity),
                        _domain_badge(f.rule_id, f.origin_component),
                        ft.Text(f.rule_id, size=13, weight=ft.FontWeight.BOLD, color=p.text_primary),
                    ],
                ),
                ft.Text(f.title, size=14, weight=ft.FontWeight.W_600, color=p.text_primary),
                _evidence_meta_row(f.detection_method, f.evidence_nature, f.confidence),
                ft.Text(f"Origem: {f.origin_component} | Status: {f.status}", size=11, color=p.text_muted),
                *(
                    [ft.Text(f"Tempo estimado: {f.effort_summary}", size=12, weight=ft.FontWeight.W_600, color=p.accent_primary)]
                    if f.effort_summary
                    else []
                ),
                ft.Divider(height=1, color=p.border_subtle),
                ft.Text("Descrição", size=12, weight=ft.FontWeight.W_600, color=p.text_muted),
                ft.Text(f.description, size=12, color=p.text_primary),
                ft.Text("Recomendação", size=12, weight=ft.FontWeight.W_600, color=p.accent_success),
                ft.Text(f.recommendation or "Revisão humana recomendada.", size=12, color=p.text_primary),
                *(
                    [
                        ft.Container(
                            bgcolor=p.bg_elevated,
                            border=ft.Border.all(1, p.accent_warning),
                            border_radius=6,
                            padding=ft.Padding.symmetric(horizontal=10, vertical=6),
                            content=ft.Text(
                                f"Possíveis falsos positivos: {f.false_positive_notes}",
                                size=11,
                                color=p.accent_warning,
                                selectable=True,
                            ),
                        )
                    ]
                    if f.false_positive_notes and f.false_positive_notes.lower() not in ("none", "none.", "nenhum", "nenhum.")
                    else []
                ),
                ft.Text(f"Evidências ({len(f.evidence)})", size=12, weight=ft.FontWeight.W_600, color=p.text_muted),
                *ev_controls,
            ],
        )
        page.update()

    _SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    findings_domain_state = {"domain": "ALL"}
    findings_count_lbl = ft.Text("", size=11, color=p.text_muted)

    def _rebuild_findings_list(_e=None) -> None:
        raw_filtered = state.get_filtered_findings()
        dom_f = findings_domain_state["domain"]
        filtered = [
            f
            for f in raw_filtered
            if dom_f == "ALL" or _classify_issue_domain(f.rule_id, f.origin_component) == dom_f
        ]
        # Always preserve strict severity ordering: Critical -> High -> Medium -> Low -> Informational
        filtered.sort(
            key=lambda f: (
                _SEV_ORDER.get(f.severity, 9),
                -len(f.evidence),
                f.rule_id,
            )
        )
        findings_count_lbl.value = f"Exibindo {min(len(filtered), 200)} de {len(filtered)} finding(s) (ordenado por severidade)"
        finding_row_containers.clear()
        sel_id = selected_finding_state.get("identity") or ""
        items: list[ft.Control] = []
        for idx, f in enumerate(filtered[:200]):
            fid = _finding_identity(f)
            row_skey = f"finding-row-{idx}"
            is_sel = bool(sel_id) and (fid == sel_id)
            if is_sel:
                selected_finding_state["scroll_key"] = row_skey
            hrs_lbl = _fmt_hours_short(f.estimated_hours_min, f.estimated_hours_max, f.hours_friendly)
            card = ft.Container(
                key=ft.ScrollKey(row_skey) if hasattr(ft, "ScrollKey") else row_skey,
                bgcolor=p.selected_bg if is_sel else p.bg_surface,
                border=ft.Border.all(2, p.accent_primary) if is_sel else ft.Border.all(1, p.border_subtle),
                border_radius=8,
                padding=10,
                ink=True,
                on_click=lambda _ev, _f=f, _sk=row_skey: _show_finding_detail(_f, _sk),
                content=ft.Row(
                    spacing=10,
                    controls=[
                        severity_badge(f.severity),
                        _domain_badge(f.rule_id, f.origin_component),
                        ft.Column(
                            spacing=2,
                            expand=True,
                            controls=[
                                ft.Text(f"{f.rule_id} — {f.title}", size=12, weight=ft.FontWeight.W_600, color=p.text_primary),
                                ft.Text(
                                    f"{f.origin_component}  •  Projetos: {', '.join(f.affected_projects) or 'global'}  •  "
                                    f"{len(f.evidence)} evidência(s)  •  {hrs_lbl}",
                                    size=11,
                                    color=p.text_muted,
                                ),
                            ],
                        ),
                    ],
                ),
            )
            finding_row_containers[fid] = card
            items.append(card)
        findings_list.controls = items or [info_banner("Nenhum finding corresponde aos filtros selecionados.", "info")]
        page.update()

    domain_filter = ft.Dropdown(
        label=_t("results.filter.domain"),
        dense=True,
        value="ALL",
        width=200,
        options=[
            ft.DropdownOption(key="ALL", text="All" if is_en else "Todas"),
            ft.DropdownOption(key="migration", text="Migration Only" if is_en else "Apenas Migração"),
            ft.DropdownOption(key="security", text="Security CWE Only" if is_en else "Apenas Segurança CWE"),
            ft.DropdownOption(key="compliance", text="MISRA / ISO CERT Only" if is_en else "Apenas MISRA / ISO CERT"),
            ft.DropdownOption(key="quality", text="Quality & AST Only" if is_en else "Apenas Qualidade & AST"),
            ft.DropdownOption(key="abi", text="ABI / Build Only" if is_en else "Apenas ABI / Build"),
        ],
        on_select=lambda e: (findings_domain_state.__setitem__("domain", e.control.value or "ALL"), _rebuild_findings_list()),
    )
    sev_filter = ft.Dropdown(
        label=_t("results.filter.severity"),
        dense=True,
        value=state.filter_severity,
        width=150,
        options=[ft.DropdownOption(key=s, text=s) for s in ("ALL", "Critical", "High", "Medium", "Low", "Informational")],
        on_select=lambda e: (setattr(state, "filter_severity", e.control.value or "ALL"), _rebuild_findings_list()),
    )
    comp_filter = ft.Dropdown(
        label=_t("results.filter.component"),
        dense=True,
        value=state.filter_component,
        width=210,
        options=[ft.DropdownOption(key="ALL", text="ALL")]
        + [ft.DropdownOption(key=c, text=c) for c in sorted(audit.by_component.keys())],
        on_select=lambda e: (setattr(state, "filter_component", e.control.value or "ALL"), _rebuild_findings_list()),
    )
    search_tf = ft.TextField(
        label=_t("results.filter.search"),
        dense=True,
        value=state.filter_search,
        expand=True,
        border_color=p.border_subtle,
        on_change=lambda e: (setattr(state, "filter_search", e.control.value or ""), _rebuild_findings_list()),
    )
    _rebuild_findings_list()

    tab_findings = ft.Column(
        spacing=10,
        expand=True,
        controls=[
            ft.Row(spacing=10, controls=[domain_filter, sev_filter, comp_filter, search_tf]),
            findings_count_lbl,
            ft.Row(
                spacing=12,
                expand=True,
                vertical_alignment=ft.CrossAxisAlignment.STRETCH,
                controls=[
                    ft.Container(expand=3, content=findings_list),
                    ft.Container(expand=2, content=finding_detail_box),
                ],
            ),
        ],
    )

    # --- Tab 5: Markdown Reports ---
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
        """Open optional Companion Sandbox Verifier dialog (runs strictly on a disposable copy outside <ROOT>)."""
        if not audit.root_path or str(audit.root_path).startswith("<ROOT>"):
            _notify("Caminho raiz anonimizado ou indisponível; execute o verifier via CLI apontando para a pasta original.")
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
                                on_click=lambda _e, _mp=md_path: _open_file_action(_mp),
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

    # --- Tab 6: Programmer-Friendly Per-File / Per-Hunk Suggested `.diff` Patches ---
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

    def _domain_rule_icon(rule_id: str) -> tuple[str, str]:
        rid = (rule_id or "").upper()
        if "CWE78" in rid:
            return ("TERMINAL", p.accent_danger)
        if "CWE120" in rid:
            return ("MEMORY", "#F97316")
        if "CWE134" in rid:
            return ("TEXT_FIELDS", p.accent_warning)
        if "CWE416" in rid:
            return ("BUG_REPORT", p.accent_danger)
        if "CWE190" in rid:
            return ("CALCULATE", "#F97316")
        if "CWE327" in rid:
            return ("LOCK_OPEN", "#EAB308")
        if "CYCLOMATIC" in rid:
            return ("ACCOUNT_TREE", "#38BDF8")
        if "NESTING" in rid:
            return ("LAYERS", p.accent_warning)
        if "OVERSIZED" in rid:
            return ("STRAIGHTEN", p.accent_primary)
        if "GOD-CLASS" in rid:
            return ("VIEW_IN_AR", "#A855F7")
        return ("INFO_OUTLINE", p.text_muted)

    def _build_domain_tab(
        sec_id: str,
        domain_findings: list[FindingItemDTO],
        title_txt: str,
        empty_txt: str,
    ) -> ft.Control:
        sec = sec_by_cid.get(sec_id)
        m = sec.metrics if sec else {}
        if sec_id == "core.code_quality":
            kpi_strip = ft.Row(
                spacing=10,
                controls=[
                    kpi_card("Funções Medidas", str(m.get("functions_measured", 0)), p.accent_primary, "FUNCTIONS"),
                    kpi_card(
                        "CC Média / Máx.",
                        f"{m.get('avg_cyclomatic', 0)} / {m.get('max_cyclomatic', 0)}",
                        p.accent_warning if int(m.get("max_cyclomatic", 0) or 0) >= 15 else p.accent_success,
                        "ACCOUNT_TREE",
                    ),
                    kpi_card(
                        "Aninhamento Máx.",
                        str(m.get("max_nesting", 0)),
                        p.accent_warning if int(m.get("max_nesting", 0) or 0) >= 5 else p.accent_success,
                        "LAYERS",
                    ),
                    kpi_card(
                        "Alertas Qualidade",
                        str(len(domain_findings)),
                        p.accent_warning if domain_findings else p.accent_success,
                        "SPEED",
                    ),
                ],
            )
        else:
            crit_c = sum(1 for x in domain_findings if x.severity == "Critical")
            high_c = sum(1 for x in domain_findings if x.severity == "High")
            kpi_strip = ft.Row(
                spacing=10,
                controls=[
                    kpi_card(
                        "Sinais CWE Totais",
                        str(m.get("total_security_signals", len(domain_findings))),
                        p.accent_danger if domain_findings else p.accent_success,
                        "SECURITY",
                    ),
                    kpi_card(
                        "Critical / High",
                        f"{crit_c} / {high_c}",
                        p.accent_danger if (crit_c or high_c) else p.accent_success,
                        "GPP_MAYBE",
                    ),
                    kpi_card(
                        "CWE-416/415 (UAF)",
                        str(m.get("cwe416_count", 0)),
                        p.accent_danger if int(m.get("cwe416_count", 0) or 0) > 0 else p.accent_success,
                        "BUG_REPORT",
                    ),
                    kpi_card(
                        "CWE-78 / CWE-120",
                        f"{m.get('cwe78_count', 0)} / {m.get('cwe120_count', 0)}",
                        "#F97316" if (int(m.get("cwe78_count", 0) or 0) or int(m.get("cwe120_count", 0) or 0)) else p.accent_success,
                        "TERMINAL",
                    ),
                ],
            )

        cards: list[ft.Control] = [
            kpi_strip,
        ]
        if sec_id == "core.code_quality":
            _qual_pillars_guide = [
                (
                    "Manutenibilidade & Legibilidade",
                    "#38BDF8",
                    "LAYERS",
                    "Aninhamento profundo (>= 5) e funções longas (>= 120 linhas) dificultam leitura, revisão, raciocínio sobre RAII/locks e evolução segura do código.",
                ),
                (
                    "Testabilidade & Risco de Regressão",
                    "#F59E0B",
                    "ACCOUNT_TREE",
                    "Complexidade Ciclomática McCabe (>= 15) mede caminhos independentes de decisão (if/for/case/&&). Quanto maior a CC, mais testes são necessários e maior o risco de regressão em upgrades.",
                ),
                (
                    "Arquitetura & Acoplamento",
                    "#A855F7",
                    "VIEW_IN_AR",
                    "God Classes (>= 25 métodos ou >= 20 campos) concentram responsabilidades demais e aumentam o raio de explosão de qualquer mudança em headers.",
                ),
                (
                    "Performance & Tempo de Compilação",
                    "#10B981",
                    "SPEED",
                    "Alertas aqui são primariamente de manutenção/arquitetura, mas têm reflexos de performance: funções gigantes prejudicam inlining/I-cache, God Classes aumentam sizeof/D-cache e recompilações em cascata, e ramos excessivos em hot paths penalizam branch prediction.",
                ),
            ]
            guide_boxes: list[ft.Control] = []
            for g_title, g_col, g_icon, g_desc in _qual_pillars_guide:
                guide_boxes.append(
                    ft.Container(
                        width=300,
                        bgcolor=p.bg_elevated,
                        border=ft.Border.all(1, g_col),
                        border_radius=8,
                        padding=10,
                        content=ft.Column(
                            spacing=4,
                            controls=[
                                ft.Row(
                                    spacing=6,
                                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                    controls=[
                                        ft.Icon(icon(g_icon), size=16, color=g_col),
                                        ft.Text(g_title, size=11.5, weight=ft.FontWeight.BOLD, color=g_col),
                                    ],
                                ),
                                ft.Text(g_desc, size=11, color=p.text_primary),
                            ],
                        ),
                    )
                )
            cards.append(
                surface_card(
                    _t("results.quality.guide_title"),
                    subtitle=_t("results.quality.guide_subtitle"),
                    content=ft.Row(wrap=True, spacing=10, run_spacing=10, controls=guide_boxes),
                )
            )

        if sec and sec.tables:
            for tbl in sec.tables:
                cards.append(
                    surface_card(
                        str(tbl.get("title", title_txt)),
                        subtitle=sec.summary,
                        content=styled_data_table(list(tbl.get("headers", [])), list(tbl.get("rows", []))),
                    )
                )

        def _quality_pillar_chips(rule_id: str) -> list[ft.Control]:
            rid_u = (rule_id or "").upper()
            specs: list[tuple[str, str]] = []
            if "CYCLOMATIC" in rid_u:
                specs = [
                    ("Testabilidade & Regressão", "#F59E0B"),
                    ("Manutenibilidade", "#38BDF8"),
                    ("Performance: apenas em hot paths", "#10B981"),
                ]
            elif "NESTING" in rid_u:
                specs = [
                    ("Manutenibilidade & Legibilidade", "#38BDF8"),
                    ("Segurança de Recursos (RAII)", "#A855F7"),
                ]
            elif "OVERSIZED" in rid_u:
                specs = [
                    ("Manutenibilidade", "#38BDF8"),
                    ("Performance indireta (I-Cache / Inlining)", "#10B981"),
                ]
            elif "GOD-CLASS" in rid_u:
                specs = [
                    ("Arquitetura & Acoplamento", "#A855F7"),
                    ("Compilação & D-Cache (sizeof)", "#10B981"),
                ]
            return [
                ft.Container(
                    bgcolor=p.bg_elevated,
                    border=ft.Border.all(1, col),
                    border_radius=999,
                    padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                    content=ft.Text(lbl, size=10, weight=ft.FontWeight.BOLD, color=col),
                )
                for lbl, col in specs
            ]

        if domain_findings:
            for f_item in domain_findings:
                ic_name, ic_col = _domain_rule_icon(f_item.rule_id)
                pillar_chips = _quality_pillar_chips(f_item.rule_id) if sec_id == "core.code_quality" else []
                ev_buttons: list[ft.Control] = []
                for ev in f_item.evidence[:5]:
                    if not ev.path:
                        continue
                    lbl = f"{Path(ev.path).name}:{ev.line_start or 1}"
                    ev_buttons.append(
                        ft.OutlinedButton(
                            content=lbl,
                            icon=icon("CODE"),
                            on_click=lambda _e, _fp=ev.path, _ln=(ev.line_start or 1), _sid=sec_id, _rid=f_item.rule_id: _jump_to_code(
                                _fp,
                                _ln,
                                origin_tab_id="quality" if _sid == "core.code_quality" else "security",
                                origin_label="Qualidade" if _sid == "core.code_quality" else "Segurança CWE",
                                origin_context=_rid,
                            ),
                        )
                    )
                ref_chips: list[ft.Control] = []
                for ref in (f_item.references or [])[:6]:
                    is_weak = ref.get("layer") == "weakness_taxonomy"
                    r_col = "#F97316" if is_weak else p.accent_primary
                    r_lbl = f"{ref.get('code', ref.get('ref_id', ''))} · {ref.get('edition', '')}".strip(" ·")
                    ref_chips.append(
                        ft.Container(
                            bgcolor=p.bg_elevated,
                            border=ft.Border.all(1, r_col),
                            border_radius=999,
                            padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                            tooltip=f"{ref.get('title', '')} ({ref.get('source_name', '')}, {ref.get('published_date', '')})",
                            content=ft.Text(r_lbl, size=10, weight=ft.FontWeight.W_600, color=r_col),
                        )
                    )
                cards.append(
                    surface_card(
                        f"{f_item.rule_id} — {f_item.title}",
                        subtitle=f"{len(f_item.evidence)} ocorrência(s)  •  Esforço: {f_item.hours_friendly or '-'}",
                        trailing=ft.Row(
                            tight=True,
                            spacing=8,
                            controls=[
                                ft.Icon(icon(ic_name), color=ic_col, size=22),
                                severity_badge(f_item.severity),
                            ],
                        ),
                        content=ft.Column(
                            spacing=6,
                            controls=[
                                *([ft.Row(wrap=True, spacing=6, controls=pillar_chips)] if pillar_chips else []),
                                ft.Text(f_item.description, size=12, color=p.text_muted),
                                ft.Text(f"Recomendação: {f_item.recommendation}", size=12, color=p.accent_success),
                                *([ft.Row(wrap=True, spacing=6, controls=ref_chips)] if ref_chips else []),
                                *(
                                    [ft.Row(wrap=True, spacing=8, controls=ev_buttons)]
                                    if ev_buttons
                                    else []
                                ),
                            ],
                        ),
                    )
                )
        else:
            cards.append(info_banner(empty_txt, "success"))

        if sec_id == "core.security_cwe":
            vsec = sec_by_cid.get("core.vuln_intel")
            if vsec and isinstance(vsec.metrics, dict):
                vm = vsec.metrics
                vdb = vm.get("db_status") or {}
                vmatches = vm.get("matched_vulnerabilities") or []
                vconf = vm.get("confirmed_components") or []
                vunconf = vm.get("unconfirmed_components") or []
                db_label = (
                    f"vuln_intel.sqlite v{vdb.get('bundle_version', '1.0')} · Snapshot {vdb.get('fetched_at', 'n/d')} · SHA-256 OK"
                    if vdb.get("available") and vdb.get("integrity_ok")
                    else (
                        "vuln_intel.sqlite REJEITADO (SHA-256 inválido)"
                        if vdb.get("available")
                        else "Base offline vuln_intel.sqlite não provisionada (gere via tools.ref_sync)"
                    )
                )
                v_body: list[ft.Control] = [
                    ft.Text(
                        f"Ontologia: published_vulnerability (separada de categorias CWE)  •  "
                        f"Confirmados: {len(vconf)}  •  Sob Evidence Gate: {len(vunconf)}  •  {db_label}",
                        size=11,
                        color=p.text_muted,
                    )
                ]
                if vmatches:
                    v_rows = [
                        [
                            str(m_item.get("cve_id") or m_item.get("vuln_id") or "-"),
                            f"{m_item.get('component', '')} {m_item.get('detected_version', '')}",
                            f"{m_item.get('cvss_score', '-')} ({m_item.get('severity', '')})",
                            f"SIM ({m_item.get('kev_date_added', '')})" if m_item.get("in_cisa_kev") else "Não",
                            str(m_item.get("fixed_version") or m_item.get("affected_range_label") or "-"),
                        ]
                        for m_item in vmatches[:30]
                    ]
                    v_body.append(
                        styled_data_table(
                            ["CVE / OSV", "Componente", "CVSS", "CISA KEV", "Correção / Faixa"],
                            v_rows,
                        )
                    )
                elif vdb.get("available") and vdb.get("integrity_ok"):
                    v_body.append(
                        ft.Text(
                            "Nenhuma vulnerabilidade publicada correspondente aos componentes com versão exata confirmada.",
                            size=12,
                            color=p.accent_success,
                        )
                    )
                if vunconf:
                    v_body.append(
                        ft.Text(
                            "Evidence Gate (sem versão exata confirmada — CVE não declarada): "
                            + ", ".join(f"{u.get('component', '')} [{u.get('evidence_status', '')}]" for u in vunconf[:10]),
                            size=11,
                            color=p.text_muted,
                        )
                    )
                if vsec.recommendations:
                    for vrec in vsec.recommendations[:3]:
                        v_body.append(ft.Text(f"→ {vrec}", size=11, color=p.accent_success))
                cards.append(
                    surface_card(
                        "Vulnerabilidades Publicadas em Componentes (OSV / CISA KEV / CVSS)",
                        subtitle=vsec.summary,
                        content=ft.Column(spacing=8, controls=v_body),
                    )
                )

        return ft.Column(scroll=ft.ScrollMode.ALWAYS, expand=True, spacing=12, controls=cards)

    quality_findings = [
        f for f in audit.findings if f.rule_id.startswith("QUAL-") or f.origin_component == "core.code_quality"
    ]
    security_findings = [
        f for f in audit.findings if _classify_issue_domain(f.rule_id, f.origin_component) == "security"
    ]
    tab_quality = _build_domain_tab(
        "core.code_quality",
        quality_findings,
        "Qualidade de Código & Complexidade (AST)",
        "Nenhum alerta de complexidade ciclomática, aninhamento profundo ou classe monolítica encontrado.",
    )
    tab_security = _build_domain_tab(
        "core.security_cwe",
        security_findings,
        "Segurança Estática (MITRE CWE)",
        "Nenhum padrão de vulnerabilidade CWE (CWE-78, CWE-120, CWE-134, CWE-416, CWE-190, CWE-327) detectado.",
    )

    def _build_qt_tab(qt_sec) -> tuple[ft.Control, int]:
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
                        on_click=lambda _e, _fp=sp, _ln=sln, _ctx=ctx_lbl, _sk=scroll_key: _jump_to_code(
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
                        on_click=lambda _e, _fp=fp, _ln=fln, _ctx=fname, _sk=u_scroll_key: _jump_to_code(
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
                        on_click=lambda _e, _fp=hip, _ln=hiln, _ctx=hinc, _sk=u_scroll_key: _jump_to_code(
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
                            on_click=lambda _e, _fp=u_path, _ln=u_line, _ctx=u_short, _sk=u_scroll_key: _jump_to_code(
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
                                on_click=lambda _e, _fp=u_path: _open_file_action(_fp),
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

    qt_sec_detected = sec_by_cid.get("plugin.qt")
    qt_tab_entry: list[tuple[str, str, ft.Tab, ft.Control]] = []
    if qt_sec_detected is not None:
        tab_qt, qt_units_cnt = _build_qt_tab(qt_sec_detected)
        if isinstance(tab_qt, ft.Column):
            tab_scroll_containers["qt"] = tab_qt
        qt_tab_entry.append(
            ("qt", "Qt Framework", ft.Tab(label=f"Qt Framework ({qt_units_cnt})", icon=icon("WIDGETS")), tab_qt)
        )

    tab_specs: list[tuple[str, str, ft.Tab, ft.Control]] = [
        ("overview", _t("results.tab.overview"), ft.Tab(label=_t("results.tab.overview"), icon=icon("DASHBOARD")), tab_overview),
        ("findings", "Findings", ft.Tab(label=_t("results.tab.findings", count=audit.findings_total), icon=icon("LIST_ALT")), tab_findings),
        ("code", _t("results.tab.code", count=len(audit.affected_files)), ft.Tab(label=_t("results.tab.code", count=len(audit.affected_files)), icon=icon("CODE")), tab_code),
        ("tasks", _t("results.tab.tasks", count=len(audit.roadmap_tasks)), ft.Tab(label=_t("results.tab.tasks", count=len(audit.roadmap_tasks)), icon=icon("SCHEDULE")), tab_tasks),
        ("quality", _t("results.domain.quality"), ft.Tab(label=_t("results.tab.quality", count=len(quality_findings)), icon=icon("SPEED")), tab_quality),
        ("security", _t("results.domain.security"), ft.Tab(label=_t("results.tab.security", count=len(security_findings)), icon=icon("SECURITY")), tab_security),
        *qt_tab_entry,
        ("patches", "Patches .diff", ft.Tab(label=_t("results.tab.patches", count=audit.suggested_patch_files_count), icon=icon("DIFFERENCE")), tab_patches),
        ("reports", _t("results.tab.reports"), ft.Tab(label=_t("results.tab.reports"), icon=icon("DESCRIPTION")), tab_reports),
    ]
    tab_bodies: list[ft.Control] = []
    tab_headers: list[ft.Tab] = []
    for _tidx, (_tid, _tlbl, _thdr, _tbody) in enumerate(tab_specs):
        tab_index_by_id[_tid] = _tidx
        tab_labels_by_idx[_tidx] = _tlbl
        tab_headers.append(_thdr)
        tab_bodies.append(_tbody)

    tab_body_host = ft.Container(
        expand=True,
        padding=ft.Padding.only(top=10),
        content=tab_bodies[0],
    )

    def _switch_tab(idx: int) -> None:
        safe_idx = max(0, min(len(tab_bodies) - 1, int(idx)))
        current_tab_state["index"] = safe_idx
        tabs.selected_index = safe_idx
        tab_body_host.content = tab_bodies[safe_idx]
        page.update()

    def _on_tab_change(e) -> None:
        raw_idx = getattr(e.control, "selected_index", None)
        if raw_idx is None:
            raw_idx = getattr(e, "data", 0)
        try:
            idx = int(raw_idx)
        except (TypeError, ValueError):
            idx = 0
        if 0 <= idx < len(tab_bodies):
            current_tab_state["index"] = idx
            tab_body_host.content = tab_bodies[idx]
            page.update()

    tabs = ft.Tabs(
        length=len(tab_bodies),
        selected_index=0,
        animation_duration=0,
        on_change=_on_tab_change,
        expand=True,
        content=ft.Column(
            expand=True,
            spacing=0,
            controls=[
                ft.TabBar(tabs=tab_headers),
                tab_body_host,
            ],
        ),
    )
    tabs_ref["tabs"] = tabs
    tabs_ref["switch"] = _switch_tab
    tabs_ref["tab_index_by_id"] = tab_index_by_id
    tabs_ref["nav_back_stack"] = nav_back_stack
    tabs_ref["pop_nav_back"] = _pop_nav_back
    tabs_ref["tab_scroll_containers"] = tab_scroll_containers
    tabs_ref["selected_finding_state"] = selected_finding_state
    tabs_ref["pdf_drawer"] = pdf_drawer
    tabs_ref["pdf_toggle_btn"] = pdf_toggle_btn

    mig_desc = ""
    if audit.migration_profile:
        mp = audit.migration_profile
        prof_lbl = "Profile" if is_en else "Perfil"
        mig_desc = f" | {prof_lbl}: {mp.get('source_language', 'auto')} ({mp.get('source_standard', 'auto')}) -> {mp.get('target_language', 'same')} ({mp.get('target_standard', 'auto')})"

    return ft.Column(
        expand=True,
        spacing=10,
        controls=[
            ft.Row(
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                controls=[
                    ft.Column(
                        spacing=2,
                        controls=[
                            ft.Text(f"{'Audit' if is_en else 'Auditoria'}: {audit.audit_id}", size=19, weight=ft.FontWeight.BOLD, color=p.text_primary),
                            ft.Text(f"{'Root' if is_en else 'Raiz'}: {audit.root_path}{mig_desc}", size=11, color=p.text_muted),
                        ],
                    ),
                    ft.Row(
                        tight=True,
                        spacing=8,
                        controls=[
                            ft.OutlinedButton(
                                content=_t("results.btn.sandbox_verify"),
                                icon=icon("VERIFIED_USER"),
                                on_click=_open_sandbox_verifier_dialog,
                            ),
                            ft.OutlinedButton(
                                content=_t("results.btn.open_other"),
                                icon=icon("FOLDER_OPEN"),
                                on_click=_open_existing_audit,
                            ),
                        ],
                    ),
                ],
            ),
            *verdict_strip,
            kpis,
            tabs,
        ],
    )
