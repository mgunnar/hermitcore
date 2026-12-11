"""Builders modulares por capítulo do documento de apresentação."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from hermitcore.models.finding import VALID_FINDING_CONFIDENCES, VALID_SEVERITIES
from hermitcore.reporting.report_model import build_canonical_report_model_from_inventory
from hermitcore.reporting.stack_summary import summarize_detected_stack
from hermitcore.reporting.presentation_models import (
    AuditReportDocument,
    ChartSpec,
    KpiCard,
    PresentationBlock,
    ReportChapter,
    _SEV_COLORS,
    _anon,
)


def append_executive_summary_chapter(
    *,
    doc: AuditReportDocument,
    component_sections: Any,
    coverage: Any,
    findings: Any,
    inventory: Any,
    meta: Any,
    projects: Any,
    sev_counts: Any,
    solutions: Any,
) -> Any:
    """Chapter 1: Executive Summary & KPIs (always present)."""
    ch_exec = ReportChapter(
        chapter_id="executive_summary",
        title="Resumo Executivo e Indicadores",
        subtitle="Veredito de prontidão para upgrade, panorama quantitativo e prioridades imediatas.",
    )
    out_dir_str = str(meta.get("output_dir", "") or "").strip()
    audit_dir_opt = Path(out_dir_str) if out_dir_str and Path(out_dir_str).is_dir() else None
    canonical = build_canonical_report_model_from_inventory(inventory, audit_dir=audit_dir_opt)
    verdict = canonical.verdict
    if verdict and verdict.get("status"):
        v_status = str(verdict.get("status", "ATENÇÃO"))
        v_sev = "Low" if verdict.get("status_code") == "ready" else ("Critical" if verdict.get("status_code") == "blocked" else "High")
        ch_exec.blocks.append(
            PresentationBlock(
                kind="callout",
                title=f"Veredito de Prontidão para Upgrade: {v_status} ({verdict.get('readiness_score', 0)}%)",
                text=(
                    f"{verdict.get('headline', '')}. {verdict.get('rationale', '')} "
                    f"Bloqueadores: {verdict.get('blockers_count', 0)} | "
                    f"Esforço para destravar: {verdict.get('effort_to_unblock', '0h')} | "
                    f"Risco de compilação: {verdict.get('compile_risk_score', 0)}/100."
                ),
                severity=v_sev,
            )
        )
        v_targets = verdict.get("targets") or []
        if v_targets:
            ch_exec.blocks.append(
                PresentationBlock(
                    kind="table",
                    title="Prontidão de Modernização por Alvo",
                    headers=["Alvo", "Prontidão", "Status", "Bloqueadores", "Esforço"],
                    col_weights=[3.2, 1.2, 1.4, 1.3, 1.8],
                    rows=[
                        [
                            str(t.get("target_name", "")),
                            f"{t.get('readiness_score', 0)}%",
                            str(t.get("status", "")),
                            str(t.get("blockers_count", 0)),
                            str(t.get("estimated_hours_friendly", "0h")),
                        ]
                        for t in v_targets
                    ],
                )
            )
    if canonical.patches.exists:
        ch_exec.blocks.append(
            PresentationBlock(
                kind="callout",
                title="Patches .diff Sugeridos Disponíveis (Somente Leitura)",
                text=(
                    f"Foram geradas sugestões mecânicas em patches/suggested_fixes.diff "
                    f"({canonical.patches.files_count} arquivo(s), {canonical.patches.hunks_count} hunk(s)). "
                    "Nenhum arquivo do projeto auditado foi modificado."
                ),
                severity="Medium",
            )
        )
    ch_exec.blocks.append(
        PresentationBlock(
            kind="kpi_row",
            kpis=[
                KpiCard("Soluções", str(len(solutions)), "neutral"),
                KpiCard("Projetos Únicos", str(len(projects)), "neutral"),
                KpiCard("Arquivos Analisados", str(coverage.get("files_analyzed", 0)), "ok"),
                KpiCard("Findings Totais", str(len(findings)), "high" if findings else "ok"),
                KpiCard("Críticos", str(sev_counts["Critical"]), "critical" if sev_counts["Critical"] else "ok"),
                KpiCard("Altos", str(sev_counts["High"]), "high" if sev_counts["High"] else "ok"),
            ],
        )
    )
    detected_stack = summarize_detected_stack(inventory)
    if detected_stack:
        ch_exec.blocks.append(
            PresentationBlock(
                kind="table",
                title="Stack e Versões Detectadas no Projeto",
                headers=["Dimensão", "Versões / Tecnologias Encontradas", "Detalhes"],
                col_weights=[2.1, 3.4, 3.5],
                rows=[[r["category"], r["detected"], r["details"]] for r in detected_stack],
            )
        )
    if findings:
        ch_exec.blocks.append(
            PresentationBlock(
                kind="chart",
                chart=ChartSpec(
                    chart_type="horizontal_bar",
                    title="Distribuição de Findings por Severidade",
                    subtitle="Contagem real consolidada (sem duplicações por projeto/regra)",
                    labels=list(VALID_SEVERITIES),
                    values=[sev_counts[s] for s in VALID_SEVERITIES],
                    colors=[_SEV_COLORS[s] for s in VALID_SEVERITIES],
                ),
            )
        )
        # Risk x Confidence matrix heatmap
        matrix_vals = [
            [
                sum(1 for f in findings if f.get("severity") == sev and f.get("confidence") == conf)
                for conf in VALID_FINDING_CONFIDENCES
            ]
            for sev in VALID_SEVERITIES
        ]
        ch_exec.blocks.append(
            PresentationBlock(
                kind="chart",
                chart=ChartSpec(
                    chart_type="matrix_heatmap",
                    title="Matriz Severidade x Confiança da Evidência",
                    subtitle="Separa impacto potencial (linhas) de força da evidência estática (colunas)",
                    matrix_rows=list(VALID_SEVERITIES),
                    matrix_cols=list(VALID_FINDING_CONFIDENCES),
                    matrix_values=matrix_vals,
                ),
            )
        )
    else:
        ch_exec.blocks.append(
            PresentationBlock(
                kind="callout",
                title="Sem Findings Registrados",
                text="Nenhum finding foi emitido pelas regras ativas nesta execução. Isso não substitui compilação ou testes funcionais.",
            )
        )

    # Top priority findings summary table
    top_f = [f for f in findings if f.get("severity") in ("Critical", "High")][:10]
    if top_f:
        ch_exec.blocks.append(
            PresentationBlock(
                kind="table",
                title="Principais Pontos Críticos e de Alta Prioridade",
                headers=["ID", "Sev.", "Regra", "Origem", "Título", "Projetos"],
                col_weights=[0.9, 1.0, 1.8, 1.5, 3.6, 1.8],
                rows=[
                    [
                        str(f.get("finding_id", "")),
                        str(f.get("severity", "")),
                        str(f.get("rule_id", "")),
                        str(f.get("origin_component", "core")),
                        str(f.get("title", "")),
                        ", ".join(f.get("affected_projects", [])[:4]) or "n/a",
                    ]
                    for f in top_f
                ],
            )
        )

    # Active dimensions summary
    detected_sections = [s for s in component_sections if s.get("detected")]
    if detected_sections:
        ch_exec.blocks.append(
            PresentationBlock(
                kind="table",
                title="Dimensões e Componentes com Evidências Detectadas",
                headers=["Dimensão", "Componente", "Resumo Consolidado"],
                col_weights=[1.6, 2.0, 5.4],
                rows=[
                    [
                        str(s.get("dimension", "")),
                        str(s.get("display_name", s.get("component_id", ""))),
                        str(s.get("summary", "")),
                    ]
                    for s in detected_sections
                ],
            )
        )
    doc.chapters.append(ch_exec)
    return detected_sections


def append_inventory_chapter(
    *,
    doc: AuditReportDocument,
    anonymize: Any,
    projects: Any,
    root_path: Any,
    solutions: Any,
) -> None:
    """Chapter 2: Inventory of Solutions and Projects (only if non-empty)."""
    if solutions or projects:
        ch_inv = ReportChapter(
            chapter_id="inventory",
            title="Inventário de Soluções e Projetos",
            subtitle="Identidade canônica deduplicada por caminho normalizado, destacando projetos compartilhados.",
        )
        if solutions:
            ch_inv.blocks.append(
                PresentationBlock(
                    kind="table",
                    title=f"Soluções Descobertas ({len(solutions)})",
                    headers=["Solução", "Formato", "Projetos", "Status", "Caminho"],
                    col_weights=[2.0, 1.4, 0.9, 1.0, 3.7],
                    rows=[
                        [
                            str(s.get("name", "")),
                            str(s.get("format_version", "n/a")),
                            str(len([p for p in s.get("projects", []) if p.get("entry_kind") != "solution_folder"])),
                            str(s.get("parse_status", "")),
                            _anon(str(s.get("path", "")), root_path, anonymize),
                        ]
                        for s in solutions
                    ],
                )
            )
        if projects:
            shared = [p for p in projects if len(p.get("solutions_using_it", [])) > 1]
            ch_inv.blocks.append(
                PresentationBlock(
                    kind="paragraph",
                    text=(
                        f"Total de {len(projects)} projeto(s) lógico(s) único(s), dos quais "
                        f"{len(shared)} são compartilhados por múltiplas soluções."
                    ),
                )
            )
            ch_inv.blocks.append(
                PresentationBlock(
                    kind="table",
                    title=f"Projetos Lógicos Deduplicados ({len(projects)})",
                    headers=["Projeto", "Formato", "Tipo", "Plataformas", "Toolset", "Soluções", "Status"],
                    col_weights=[2.2, 1.0, 1.5, 1.4, 1.5, 0.8, 1.0],
                    rows=[
                        [
                            str(p.get("name", "")),
                            str(p.get("project_format", "")),
                            str(p.get("project_type", "")),
                            ",".join(p.get("platforms", [])) or "n/a",
                            str(p.get("toolset", "unknown")),
                            str(len(p.get("solutions_using_it", []))),
                            str(p.get("parse_status", "")),
                        ]
                        for p in projects
                    ],
                )
            )
        doc.chapters.append(ch_inv)


def append_architecture_chapter(
    *,
    doc: AuditReportDocument,
    anonymize: Any,
    arch_matrix: Any,
    cycles: Any,
    edges: Any,
    impact_by_node: Any,
    include_cycles: Any,
    root_path: Any,
    view: Any,
) -> None:
    """Chapter 3: Architecture, Dependencies & Impact (only if edges/nodes exist)."""
    if edges or cycles or include_cycles:
        ch_arch = ReportChapter(
            chapter_id="architecture_dependencies",
            title="Arquitetura, Dependências e Raio de Impacto",
            subtitle="Grafo consolidado entre soluções, projetos, headers e binários, incluindo ciclos e centralidade.",
        )
        edge_types: dict[str, int] = {}
        for e in edges:
            et = str(e.get("edge_type", "other"))
            edge_types[et] = edge_types.get(et, 0) + 1
        if edge_types:
            ordered_et = sorted(edge_types.items(), key=lambda kv: (-kv[1], kv[0]))
            ch_arch.blocks.append(
                PresentationBlock(
                    kind="chart",
                    chart=ChartSpec(
                        chart_type="horizontal_bar",
                        title="Arestas do Grafo de Dependências por Tipo",
                        subtitle="Total de relacionamentos consolidados entre componentes",
                        labels=[k for k, _ in ordered_et],
                        values=[v for _, v in ordered_et],
                        colors=[(37, 99, 235) for _ in ordered_et],
                    ),
                )
            )

        if cycles:
            ch_arch.blocks.append(
                PresentationBlock(
                    kind="bullets",
                    title=f"Ciclos de Dependência entre Projetos ({len(cycles)})",
                    items=[" -> ".join(c) for c in cycles[:20]],
                )
            )
        if include_cycles:
            ch_arch.blocks.append(
                PresentationBlock(
                    kind="bullets",
                    title=f"Ciclos de #include entre Headers ({len(include_cycles)})",
                    items=[" -> ".join(_anon(p, root_path, anonymize) for p in c) for c in include_cycles[:15]],
                )
            )

        ranked_imp = sorted(
            impact_by_node.values(),
            key=lambda imp: (
                len(imp.get("transitive_consumers", [])),
                len(imp.get("direct_consumers", [])),
            ),
            reverse=True,
        )
        non_zero_imp = [
            imp
            for imp in ranked_imp
            if imp.get("direct_consumers") or imp.get("transitive_consumers")
        ][:15]
        if non_zero_imp:
            ch_arch.blocks.append(
                PresentationBlock(
                    kind="table",
                    title="Nós com Maior Raio de Impacto (Consumidores Diretos e Transitivos)",
                    headers=["Nó", "Diretos", "Transitivos", "Co-localizados", "Soluções Afetadas"],
                    col_weights=[3.4, 1.1, 1.3, 1.5, 1.7],
                    rows=[
                        [
                            str(imp.get("node_id", "")),
                            str(len(imp.get("direct_consumers", []))),
                            str(len(imp.get("transitive_consumers", []))),
                            str(len(imp.get("colocated_in_solutions", []))),
                            str(len(imp.get("solutions_affected", []))),
                        ]
                        for imp in non_zero_imp
                    ],
                )
            )

        if arch_matrix:
            status_counts: dict[str, int] = {}
            for row in arch_matrix:
                st = str(row.get("static_result", "unknown"))
                status_counts[st] = status_counts.get(st, 0) + 1
            status_palette = {
                "blocked_by_x86_dependency": (185, 28, 28),
                "mixed_architecture": (185, 28, 28),
                "likely_blocked": (217, 119, 6),
                "unknown": (100, 116, 139),
                "compatible_by_architecture": (15, 118, 110),
            }
            ordered_st = sorted(status_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            ch_arch.blocks.append(
                PresentationBlock(
                    kind="chart",
                    chart=ChartSpec(
                        chart_type="horizontal_bar",
                        title="Compatibilidade Arquitetural por Projeto/Configuração",
                        subtitle="Resultado estático de compatibilidade binária (não substitui validação ABI/CRT)",
                        labels=[k for k, _ in ordered_st],
                        values=[v for _, v in ordered_st],
                        colors=[status_palette.get(k, (51, 65, 85)) for k, _ in ordered_st],
                    ),
                )
            )
            if view != "executive":
                ch_arch.blocks.append(
                    PresentationBlock(
                        kind="table",
                        title="Matriz de Compatibilidade Arquitetural",
                        headers=["Projeto", "Configuração", "Arq.", "Resultado Estático", "Trilha"],
                        col_weights=[2.0, 1.8, 0.9, 2.3, 2.5],
                        rows=[
                            [
                                str(r.get("project_name", "")),
                                str(r.get("configuration_name", "")),
                                str(r.get("declared_architecture", "")),
                                str(r.get("static_result", "")),
                                str(r.get("migration_track", "")),
                            ]
                            for r in arch_matrix
                        ],
                    )
                )
        doc.chapters.append(ch_arch)


def append_dimensions_chapter(
    *,
    doc: AuditReportDocument,
    detected_sections: Any,
    dim_counts: Any,
    view: Any,
) -> None:
    """Chapter 4: Specialized Analyses by Dimension (completely plugin/language-agnostic!)."""
    if detected_sections:
        ch_dims = ReportChapter(
            chapter_id="specialized_analyses",
            title="Análises por Linguagem, Tecnologia, Build e Plataforma",
            subtitle="Contribuições consolidadas produzidas pelos componentes especializados ativos.",
        )
        if dim_counts:
            ordered_dims = sorted(dim_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            ch_dims.blocks.append(
                PresentationBlock(
                    kind="chart",
                    chart=ChartSpec(
                        chart_type="horizontal_bar",
                        title="Findings por Dimensão de Origem",
                        subtitle="Rastreabilidade entre Core, Linguagens, Plugins Tecnológicos, Build e Plataforma",
                        labels=[k for k, _ in ordered_dims],
                        values=[v for _, v in ordered_dims],
                        colors=[(30, 58, 138) for _ in ordered_dims],
                    ),
                )
            )
        for sec in detected_sections:
            dim_lbl = str(sec.get("dimension", ""))
            disp = str(sec.get("display_name", sec.get("component_id", "")))
            ch_dims.blocks.append(
                PresentationBlock(
                    kind="heading",
                    title=f"{disp} ({dim_lbl})",
                    text=str(sec.get("summary", "")),
                )
            )
            for tbl in sec.get("tables", []) or []:
                rows = tbl.get("rows", [])
                if rows:
                    ch_dims.blocks.append(
                        PresentationBlock(
                            kind="table",
                            title=str(tbl.get("title", "")),
                            headers=[str(h) for h in tbl.get("headers", [])],
                            rows=[[str(c) for c in r] for r in rows],
                        )
                    )
            if sec.get("observed_facts"):
                ch_dims.blocks.append(
                    PresentationBlock(
                        kind="bullets",
                        title="Fatos Observados",
                        items=[str(x) for x in sec["observed_facts"]],
                    )
                )
            if sec.get("inferences"):
                ch_dims.blocks.append(
                    PresentationBlock(
                        kind="bullets",
                        title="Inferências",
                        items=[str(x) for x in sec["inferences"]],
                    )
                )
            if sec.get("recommendations"):
                ch_dims.blocks.append(
                    PresentationBlock(
                        kind="bullets",
                        title="Recomendações",
                        items=[str(x) for x in sec["recommendations"]],
                    )
                )
            if sec.get("limitations") and view != "executive":
                ch_dims.blocks.append(
                    PresentationBlock(
                        kind="callout",
                        title="Limitações Analíticas do Componente",
                        text=" ".join(str(x) for x in sec["limitations"]),
                    )
                )
        doc.chapters.append(ch_dims)


def append_findings_chapter(
    *,
    doc: AuditReportDocument,
    anonymize: Any,
    findings: Any,
    root_path: Any,
    view: Any,
) -> None:
    """Chapter 5: Detailed Findings & Evidence (technical & full views; compact in executive)."""
    if findings:
        ch_find = ReportChapter(
            chapter_id="findings_and_evidence",
            title="Findings, Riscos e Evidências Rastreáveis",
            subtitle="Lista ordenada por severidade com origem do componente, evidência em arquivo/linha e estimativa aproximada.",
        )
        selected_findings = (
            [f for f in findings if f.get("severity") in ("Critical", "High", "Medium")]
            if view == "executive"
            else findings
        )
        for f in selected_findings[:120]:
            ev_lines: list[str] = []
            for ev in (f.get("evidence") or [])[:4]:
                ep = _anon(str(ev.get("path", "")), root_path, anonymize)
                ln = ev.get("line_start")
                loc = f"{ep}:{ln}" if ln else ep
                snip = str(ev.get("snippet", "")).strip()
                ev_lines.append(f"{loc} | {snip}" if snip else loc)
            extra_ev = len(f.get("evidence") or []) - len(ev_lines)
            if extra_ev > 0:
                ev_lines.append(f"... (+{extra_ev} ocorrência(s) em findings/findings.json)")

            eff = f.get("effort_estimate")
            eff_str = "TBD"
            if isinstance(eff, dict):
                eff_str = (
                    f"Inv: {eff.get('investigation_range', 'TBD')} | "
                    f"Impl: {eff.get('implementation_range', 'TBD')} | "
                    f"Val: {eff.get('validation_range', 'TBD')} "
                    f"(Confiança: {eff.get('confidence', 'Low')})"
                )

            ch_find.blocks.append(
                PresentationBlock(
                    kind="finding_card",
                    title=f"{f.get('finding_id', '')} — {f.get('title', '')}",
                    severity=str(f.get("severity", "Informational")),
                    text=str(f.get("description", "")),
                    items=ev_lines,
                    badge_meta={
                        "Regra": str(f.get("rule_id", "")),
                        "Confiança": str(f.get("confidence", "")),
                        "Status": str(f.get("status", "")),
                        "Origem": f"{f.get('origin_component', 'core')} ({f.get('origin_dimension', 'core')})",
                        "Natureza": str(f.get("evidence_nature", "observed_fact")),
                        "Projetos": ", ".join(f.get("affected_projects") or []) or "n/a",
                        "Recomendação": str(f.get("recommendation", "")),
                        "Esforço (estimativa)": eff_str,
                        "Limitações": str(f.get("limitations", "")),
                    },
                )
            )
        if len(selected_findings) > 120:
            ch_find.blocks.append(
                PresentationBlock(
                    kind="callout",
                    title="Lista Completa Disponível em JSON/CSV",
                    text=f"Foram exibidos os primeiros 120 findings prioritários. Consulte `findings/findings.json` para todos os {len(selected_findings)} registros.",
                )
            )
        doc.chapters.append(ch_find)


def append_roadmap_chapter(
    *,
    doc: AuditReportDocument,
    roadmap_tasks: Any,
    view: Any,
) -> None:
    """Chapter 6: Roadmap & Recommendations (if roadmap_tasks exist and view != technical-only? Include in full/executive)."""
    if roadmap_tasks and view in ("full", "executive"):
        ch_plan = ReportChapter(
            chapter_id="roadmap_planning",
            title="Planejamento e Roteiro Faseado",
            subtitle="Sequenciamento incremental em fases e trilhas paralelas, com estimativas indicativas de horas (não contratuais).",
        )
        total_h_min = sum(float(t.get("estimated_hours_min", 0.0) or 0.0) for t in roadmap_tasks)
        total_h_max = sum(float(t.get("estimated_hours_max", 0.0) or 0.0) for t in roadmap_tasks)
        plan_rows = [
            [
                str(t.get("task_id", "")),
                str(t.get("phase_name", "")),
                str(t.get("track", "")),
                str(t.get("title", t.get("objective", ""))),
                str(t.get("effort_estimate", "TBD")),
            ]
            for t in roadmap_tasks
        ]
        if total_h_max > 0:
            mid_h = int(round((total_h_min + total_h_max) / 2.0))
            if mid_h >= 40:
                w = round(mid_h / 40.0, 1)
                pace = f"~{str(w).replace('.', ',')} semanas (1 dev)"
            else:
                d = round(mid_h / 8.0, 1)
                pace = f"~{str(d).replace('.', ',')} dias úteis"
            plan_rows.append(
                [
                    "TOTAL",
                    f"{len(roadmap_tasks)} tarefas",
                    "Todas",
                    "Estimativa consolidada indicativa (somatório das fases)",
                    f"~{mid_h}h ({int(round(total_h_min))} a {int(round(total_h_max))}h | {pace})",
                ]
            )
        ch_plan.blocks.append(
            PresentationBlock(
                kind="table",
                title="Visão Geral das Fases e Estimativa de Horas",
                headers=["Tarefa", "Fase", "Trilha", "Escopo / Tarefa", "Estimativa (Horas)"],
                col_weights=[1.1, 1.9, 1.2, 3.3, 2.0],
                rows=plan_rows,
            )
        )
        doc.chapters.append(ch_plan)


def append_coverage_chapter(
    *,
    doc: AuditReportDocument,
    component_sections: Any,
    coverage: Any,
    unresolved_questions: Any,
    unresolved_refs: Any,
) -> None:
    """Chapter 7: Coverage, Limitations & Undetermined Items (always present)."""
    ch_cov = ReportChapter(
        chapter_id="coverage_and_limitations",
        title="Cobertura, Limitações e Itens Não Determinados",
        subtitle="Transparência sobre escopo efetivamente inspecionado, exclusões aplicadas e incertezas abertas.",
    )
    ch_cov.blocks.append(
        PresentationBlock(
            kind="table",
            title="Métricas de Cobertura da Execução",
            headers=["Indicador", "Valor"],
            col_weights=[6.5, 2.5],
            rows=[
                ["Total de arquivos descobertos", str(coverage.get("total_files_discovered", 0))],
                ["Arquivos analisados profundamente", str(coverage.get("files_analyzed", 0))],
                ["Arquivos apenas catalogados", str(coverage.get("files_discovered_only", 0))],
                ["Ignorados por tamanho excessivo", str(coverage.get("files_skipped_too_large", 0))],
                ["Formatos não suportados", str(coverage.get("files_unsupported", 0))],
                ["Inacessíveis / falha de parsing", str(int(coverage.get("files_inaccessible", 0)) + int(coverage.get("files_parse_failed", 0)))],
                ["Diretórios excluídos / symlinks ignorados", f"{coverage.get('excluded_directories_count', 0)} / {coverage.get('skipped_symlinks_count', 0)}"],
                ["Diretivas #include resolvidas / não resolvidas", f"{coverage.get('includes_resolved', 0)} / {coverage.get('includes_unresolved', 0)}"],
                ["Binários inspecionados / arquitetura unknown", f"{coverage.get('binaries_inspected', 0)} / {coverage.get('binaries_unknown_arch', 0)}"],
                ["Referências não resolvidas registradas", str(len(unresolved_refs))],
            ],
        )
    )
    undetermined_all: list[str] = []
    for s in component_sections:
        for item in s.get("undetermined_items") or []:
            undetermined_all.append(f"[{s.get('display_name', s.get('component_id'))}] {item}")
    if undetermined_all:
        ch_cov.blocks.append(
            PresentationBlock(
                kind="bullets",
                title="Itens Não Determinados Estaticamente",
                items=undetermined_all[:30],
            )
        )
    if unresolved_questions:
        ch_cov.blocks.append(
            PresentationBlock(
                kind="table",
                title="Perguntas Abertas para Confirmação Humana",
                headers=["ID", "Categoria", "Pergunta", "Como Verificar Offline"],
                col_weights=[0.8, 1.5, 3.8, 3.4],
                rows=[
                    [
                        str(q.get("question_id", "")),
                        str(q.get("category", "")),
                        str(q.get("question", "")),
                        str(q.get("how_to_verify_offline", "")),
                    ]
                    for q in unresolved_questions
                ],
            )
        )
    doc.chapters.append(ch_cov)


def append_history_chapter(
    *,
    doc: AuditReportDocument,
    anonymize: Any,
    history_runs: Any,
) -> None:
    """Chapter 8: Historical Evolution (only if >= 2 runs available)."""
    if history_runs and len(history_runs) >= 2:
        recent = list(reversed(history_runs[:8]))  # oldest -> newest
        ch_hist = ReportChapter(
            chapter_id="historical_evolution",
            title="Evolução Histórica de Auditorias",
            subtitle="Comparação objetiva de severidades (Critical / High / Medium / Low) e tendência entre execuções.",
        )
        hist_table_rows: list[list[str]] = []
        prev_tot: int | None = None
        for r in recent:
            tot = int(r.get("findings_total", 0))
            sev_r = r.get("by_severity", {}) or {}
            if prev_tot is None:
                evo = "Baseline"
            else:
                d = tot - prev_tot
                evo = f"Melhorou ({d})" if d < 0 else (f"Piorou (+{d})" if d > 0 else "Estável (0)")
            prev_tot = tot
            disp_proj = "<ROOT>" if anonymize else str(r.get("project_name") or r.get("audit_id", ""))[:24]
            hist_table_rows.append(
                [
                    disp_proj,
                    str(r.get("date_label") or r.get("audit_id", ""))[:18],
                    str(tot),
                    str(sev_r.get("Critical", 0)),
                    str(sev_r.get("High", 0)),
                    str(sev_r.get("Medium", 0)),
                    str(sev_r.get("Low", 0)),
                    evo,
                ]
            )
        ch_hist.blocks.append(
            PresentationBlock(
                kind="table",
                title="Histórico Preciso por Execução",
                headers=["Projeto", "Data/Hora", "Total", "Crit", "High", "Med", "Low", "Evolução"],
                col_weights=[2.2, 2.0, 0.9, 0.8, 0.8, 0.8, 0.8, 1.7],
                rows=hist_table_rows,
            )
        )
        ch_hist.blocks.append(
            PresentationBlock(
                kind="chart",
                chart=ChartSpec(
                    chart_type="horizontal_bar",
                    title="Total de Findings por Execução Histórica",
                    subtitle="Da execução mais antiga (topo) até a mais recente (base)",
                    labels=[
                        f"{str(r.get('date_label') or r.get('audit_id', ''))[:16]}"
                        + ("" if anonymize else f" ({str(r.get('project_name', ''))[:12]})")
                        for r in recent
                    ],
                    values=[int(r.get("findings_total", 0)) for r in recent],
                    colors=[(30, 64, 175) for _ in recent],
                ),
            )
        )
        doc.chapters.append(ch_hist)
