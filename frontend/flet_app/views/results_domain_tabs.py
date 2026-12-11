"""Specialized Quality and Security CWE domain tab builders for ResultsView."""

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


def _domain_rule_icon_with_palette(p: dict[str, str], rule_id: str) -> tuple[str, str]:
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



def build_domain_tab(
    sec_id: str,
    domain_findings: list[FindingItemDTO],
    title_txt: str,
    empty_txt: str,
    *,
    p: dict[str, str],
    sec_by_cid: dict[str, Any],
    jump_to_code: Callable[..., None],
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
                "Guia de Dimensões de Qualidade — Manutenção vs. Testabilidade vs. Arquitetura vs. Performance",
                subtitle="Como interpretar os indicadores estruturais extraídos via AST offline antes de priorizar refatorações.",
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
            ic_name, ic_col = _domain_rule_icon_with_palette(p, f_item.rule_id)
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
                        on_click=lambda _e, _fp=ev.path, _ln=(ev.line_start or 1), _sid=sec_id, _rid=f_item.rule_id: jump_to_code(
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
