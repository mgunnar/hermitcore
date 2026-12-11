"""Faixa de veredito e aba de Visão Geral de ResultsView."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import flet as ft
from frontend.flet_app.components import info_banner, severity_badge, styled_data_table, surface_card
from frontend.flet_app.theme import icon


def build_verdict_strip(*, p: Any, verdict: Any) -> Any:
    """Constrói a faixa de veredito de prontidão para upgrade."""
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
                            f"Bloqueadores: {verdict.get('blockers_count', 0)}  •  "
                            f"P/ Destravar: {verdict.get('effort_to_unblock', '0h')}  •  "
                            f"Risco Compilação: {verdict.get('compile_risk_score', 0)}/100",
                            size=11,
                            weight=ft.FontWeight.W_600,
                            color=p.text_primary,
                        ),
                    ],
                ),
            )
        )
    return verdict_strip


def _append_specialized_cards_block(*, _jump_to_code: Any, audit: Any, overview_cards: Any, p: Any, spec_cards: Any) -> Any:
    """Renderiza os cards de análises especializadas da aba Visão Geral."""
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


def build_overview_tab(*, _jump_to_code: Any, audit: Any, p: Any, verdict: Any) -> Any:
    """Tab 1: Visão Geral, Stack Detectada e Seções Agnósticas."""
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
        overview_cards.append(
            surface_card(
                f"Veredito de Prontidão para Upgrade — {verdict.get('status')} ({verdict.get('readiness_score', 0)}%)",
                subtitle=str(verdict.get("static_disclaimer", "")),
                content=ft.Column(
                    spacing=8,
                    controls=[
                        ft.Row(wrap=True, spacing=8, run_spacing=8, controls=v_chips),
                        *(
                            [
                                ft.Text(
                                    "Principais bloqueadores para o upgrade:",
                                    size=12,
                                    weight=ft.FontWeight.W_600,
                                    color=p.text_muted,
                                ),
                                *b_rows,
                            ]
                            if b_rows
                            else [
                                ft.Text(
                                    "Nenhum bloqueador estático detectado para o alvo configurado.",
                                    size=12,
                                    color=p.accent_success,
                                    weight=ft.FontWeight.W_600,
                                )
                            ]
                        ),
                    ],
                ),
            )
        )
    if audit.detected_stack:
        overview_cards.append(
            surface_card(
                "Stack e Versões Detectadas no Projeto",
                subtitle="Resumo consolidado das linguagens, padrões ISO, sistemas de build, frameworks e plataformas identificados.",
                content=styled_data_table(
                    ["Dimensão", "Versões / Tecnologias Encontradas", "Detalhes"],
                    [[r["category"], r["detected"], r["details"]] for r in audit.detected_stack],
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
    _append_specialized_cards_block(_jump_to_code=_jump_to_code, audit=audit, overview_cards=overview_cards, p=p, spec_cards=spec_cards)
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
    return (sec_by_cid, tab_overview)
