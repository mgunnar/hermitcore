"""Modular Markdown report renderers and phased human instruction emitters."""

from __future__ import annotations

from pathlib import Path

from hermitcore.analyzers.risk_readiness import extract_upgrade_verdict_from_result
from hermitcore.config import AuditConfig
from hermitcore.graph.exporters import render_mermaid
from hermitcore.history import (
    AuditRunSummary,
    derive_project_name,
    filter_comparable_runs,
    format_audit_timestamp,
    list_audit_runs,
)
from hermitcore.knowledge.snapshots import format_reference_snapshot_lines
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import VALID_FINDING_CONFIDENCES, VALID_SEVERITIES, Finding
from hermitcore.reporting.planning import synthesize_roadmap_and_questions
from hermitcore.reporting.report_model import (
    build_canonical_report_model_from_result,
    markdown_status_badge,
)
from hermitcore.reporting.stack_summary import summarize_detected_stack_from_result
from hermitcore.rules import LoadedCatalog
from hermitcore.util.safe_paths import anonymize_path_str, atomic_write_text

__all__ = [
    "_fmt_evidence",
    "synthesize_roadmap_and_questions",
    "write_markdown_reports",
]

_SEV_RANK = {s: idx for idx, s in enumerate(VALID_SEVERITIES)}


def _fmt_evidence(f: Finding, root: Path, anonymize: bool) -> str:
    if not f.evidence:
        return "_Sem evidência direta de linha (hipótese explícita)_"
    parts: list[str] = []
    for ev in f.evidence[:5]:
        p = anonymize_path_str(ev.path, root, anonymize)
        loc = f"{p}:{ev.line_start}" if ev.line_start else p
        prop = f" [{ev.property_name}]" if ev.property_name else ""
        snip = f" — `{ev.snippet}`" if ev.snippet else ""
        parts.append(f"`{loc}`{prop}{snip}")
    if len(f.evidence) > 5:
        parts.append(f"(+{len(f.evidence) - 5} ocorrência(s) em `findings.json`)")
    return "; ".join(parts)


def _render_executive_summary(
    result: AuditResult,
    config: AuditConfig,
    root: Path,
    anon: bool,
) -> str:
    disp_root = anonymize_path_str(result.metadata.root_path, root, anon)
    sev_counts = {s: 0 for s in VALID_SEVERITIES}
    conf_counts = {c: 0 for c in VALID_FINDING_CONFIDENCES}
    for f in result.findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        conf_counts[f.confidence] = conf_counts.get(f.confidence, 0) + 1

    sol_proj_assocs = sum(
        len([r for r in s.projects if r.entry_kind != "solution_folder"]) for s in result.solutions
    )
    src_count = sum(1 for d in result.discovered_files if d.category in ("c_source", "cpp_source"))
    hdr_count = sum(1 for d in result.discovered_files if d.category == "cpp_header")
    bin_count = len(result.binaries)
    shared_projs = sorted(
        [p for p in result.projects if len(p.solutions_using_it) > 1],
        key=lambda p: len(p.solutions_using_it),
        reverse=True,
    )
    central_nodes = sorted(
        result.impact_by_node.values(),
        key=lambda imp: (len(imp.transitive_consumers), len(imp.direct_consumers)),
        reverse=True,
    )[:10]

    project_name = "<ROOT>" if anon else derive_project_name(result.metadata.root_path)
    date_label = format_audit_timestamp(
        result.metadata.completed_at_local or result.metadata.started_at_local,
        fallback=result.metadata.audit_id,
    )

    # Historical evolution table strictly scoped to the SAME project & SAME analysis profile
    out_parent = Path(result.metadata.output_dir).parent if result.metadata.output_dir else None
    hist_lines: list[str] = []
    if out_parent and out_parent.is_dir():
        all_past_asc = list(reversed(list_audit_runs(out_parent)))
        if not any(r.audit_id == result.metadata.audit_id for r in all_past_asc):
            all_past_asc.append(
                AuditRunSummary(
                    audit_id=result.metadata.audit_id,
                    path=result.metadata.output_dir,
                    root_path=result.metadata.root_path,
                    project_name=project_name,
                    project_slug=result.metadata.project_slug,
                    date_label=date_label,
                    config_hash=result.metadata.config_hash,
                    analysis_profile_hash=result.metadata.analysis_profile_hash,
                    analysis_profile_label=result.metadata.analysis_profile_label,
                    findings_total=len(result.findings),
                    by_severity=dict(sev_counts),
                )
            )
        past_asc, other_prof_runs = filter_comparable_runs(
            all_past_asc,
            project_slug=result.metadata.project_slug,
            project_name=project_name,
            root_path=result.metadata.root_path,
            profile_hash=result.metadata.analysis_profile_hash,
            fallback_config_hash=result.metadata.config_hash,
        )
        if past_asc:
            prof_tag = result.metadata.analysis_profile_label or result.metadata.analysis_profile_hash or "padrão"
            hist_lines.extend(
                [
                    "## 1.2 Histórico e Evolução das Execuções (Mesmo Projeto e Perfil)",
                    "",
                    f"- **Perfil de comparação:** `{prof_tag}` (`{result.metadata.analysis_profile_hash or result.metadata.config_hash}`)",
                ]
            )
            if other_prof_runs:
                hist_lines.append(
                    f"- **Nota de comparabilidade:** {len(other_prof_runs)} execução(ões) anterior(es) deste projeto "
                    "utilizaram parâmetros diferentes e foram separadas desta série para evitar falsas variações:"
                )
                for o in list(reversed(other_prof_runs))[:5]:
                    o_rel = f"../{o.audit_id}/html/audit_report.html"
                    hist_lines.append(
                        f"  - `{o.date_label or o.audit_id}` — **{o.findings_total}** issues (`{o.analysis_profile_label or 'outro perfil'}`) — [Abrir relatório HTML]({o_rel})"
                    )
            hist_lines.extend(
                [
                    "",
                    "| # | Projeto | Data / Hora | Total | Critical | High | Medium | Low | Evolução vs Anterior |",
                    "|---:|---|---|---:|---:|---:|---:|---:|---|",
                ]
            )
            prev_tot: int | None = None
            for idx_h, hr in enumerate(past_asc, start=1):
                if prev_tot is None:
                    evo = "Baseline"
                else:
                    d = hr.findings_total - prev_tot
                    evo = f"↓ Melhorou ({d})" if d < 0 else (f"↑ Piorou (+{d})" if d > 0 else "= Estável (0)")
                prev_tot = hr.findings_total
                cur_tag = " **(Atual)**" if hr.audit_id == result.metadata.audit_id else ""
                disp_proj = "<ROOT>" if anon else (hr.project_name or project_name)
                hist_lines.append(
                    f"| {idx_h}{cur_tag} | {disp_proj} | {hr.date_label or hr.audit_id} | "
                    f"**{hr.findings_total}** | {hr.by_severity.get('Critical', 0)} | {hr.by_severity.get('High', 0)} | "
                    f"{hr.by_severity.get('Medium', 0)} | {hr.by_severity.get('Low', 0)} | {evo} |"
                )
            hist_lines.append("")

    audit_out_path = Path(result.metadata.output_dir) if result.metadata.output_dir else None
    canonical_model = build_canonical_report_model_from_result(result, audit_dir=audit_out_path)
    verdict = canonical_model.verdict
    verdict_lines: list[str] = []
    if verdict and verdict.get("status"):
        v_badge = markdown_status_badge(str(verdict["status"]), bold=True)
        verdict_lines.extend(
            [
                "## 1.0 Veredito de Prontidão para Upgrade",
                "",
                f"> **Veredito:** {v_badge} — {verdict.get('headline', '')}  ",
                f"> **Prontidão ({verdict.get('primary_target_name', '')}):** `{verdict.get('readiness_score', 0)}%` · "
                f"**Bloqueadores:** `{verdict.get('blockers_count', 0)}` · "
                f"**Esforço p/ Destravar:** `{verdict.get('effort_to_unblock', '0h')}` · "
                f"**Risco de Compilação:** `{verdict.get('compile_risk_score', 0)}/100 ({verdict.get('compile_risk_tier', 'Low')})`  ",
                f"> {verdict.get('rationale', '')}",
                "",
            ]
        )
        top_b = verdict.get("top_blockers") or []
        if top_b:
            verdict_lines.append("**Principais bloqueadores a resolver antes do upgrade:**")
            verdict_lines.append("")
            for b in top_b:
                verdict_lines.append(
                    f"- `[{b['severity']}]` **{b['rule_id']}** — {b['title']} ({b['occurrences']} ocorrência(s), {b['hours_friendly']})"
                )
            verdict_lines.append("")
        t_rows = verdict.get("targets") or []
        if t_rows:
            verdict_lines.extend(
                [
                    "| Alvo de Modernização | Prontidão | Status | Bloqueadores | Esforço Estimado |",
                    "|---|---:|---|---:|---|",
                    *[
                        f"| {t['target_name']} | **{t['readiness_score']}%** | {markdown_status_badge(str(t['status']))} | {t['blockers_count']} | {t['estimated_hours_friendly']} |"
                        for t in t_rows
                    ],
                    "",
                ]
            )
    if canonical_model.patches.exists:
        verdict_lines.extend(
            [
                "## 1.0.1 Patches `.diff` Sugeridos (Somente Leitura)",
                "",
                f"- **Arquivo gerado:** `patches/suggested_fixes.diff` ({canonical_model.patches.files_count} arquivo(s), {canonical_model.patches.hunks_count} bloco(s)/hunk(s)).",
                "- **Garantia Read-Only:** nenhum arquivo em `<ROOT>` foi modificado; revise em `patches/README.md` ou valide em cópia isolada com `py -3.11 -m tools.verifier`.",
                "",
            ]
        )

    ref_snap_lines: list[str] = []
    if result.metadata.reference_snapshot:
        snap_bullets = format_reference_snapshot_lines(result.metadata.reference_snapshot)
        if snap_bullets:
            ref_snap_lines = [
                "### 1.0.2 Reference Snapshot (Reprodutibilidade Offline)",
                "",
                "Versões exatas das bases de conhecimento utilizadas nesta execução:",
                "",
                *snap_bullets,
                "",
            ]

    lines = [
        "# 00 — Sumário Executivo da Auditoria Técnica",
        "",
        "> **Nota de Escopo e Segurança:** Esta auditoria foi executada de forma **100% estática, offline e somente leitura**. Nenhum arquivo da árvore analisada foi modificado, compilado ou executado. Ausência de alerta estático não certifica compilação ou compatibilidade em runtime.",
        "",
        *verdict_lines,
        "## 1. Metadados da Execução",
        "",
        "| Campo | Valor |",
        "|---|---|",
        f"| Projeto Escaneado | **{project_name}** |",
        f"| Data e Hora da Execução | `{date_label}` ({result.metadata.duration_seconds:.2f}s) |",
        f"| ID da Auditoria | `{result.metadata.audit_id}` |",
        f"| Perfil de Análise | `{result.metadata.analysis_profile_label or 'padrão'}` (`{result.metadata.analysis_profile_hash or result.metadata.config_hash}`) |",
        f"| Ferramenta / Versão | `{result.metadata.tool_name} {result.metadata.tool_version}` |",
        f"| Catálogo de Regras / KB | `ruleset v{result.metadata.ruleset_version}` / `kb v{result.metadata.knowledge_base_version}` |",
        f"| Hash de Configuração | `{result.metadata.config_hash}` |",
        f"| Diretório Raiz Analisado | `{disp_root}` |",
        f"| Resumo de Issues | **Total: {len(result.findings)}** (Critical: {sev_counts['Critical']} · High: {sev_counts['High']} · Medium: {sev_counts['Medium']} · Low: {sev_counts['Low']}) |",
        f"| Status Global | `{'PARCIAL (verificar cobertura)' if result.coverage.partial_audit else 'COMPLETO (dentro do escopo estático)'}` |",
        "",
        *ref_snap_lines,
        "## 1.1 Stack e Versões Detectadas no Projeto",
        "",
        "| Dimensão | Versões / Tecnologias Encontradas | Detalhes |",
        "|---|---|---|",
        *[
            f"| **{row['category']}** | {row['detected']} | {row['details']} |"
            for row in summarize_detected_stack_from_result(result)
        ],
        "",
        *hist_lines,
        "## 2. Panorama Quantitativo do Ecossistema",
        "",
        "| Métrica | Quantidade |",
        "|---|---|",
        f"| Soluções (`.sln`) descobertas | {len(result.solutions)} |",
        f"| Projetos lógicos únicos (deduplicados por caminho canônico) | {len(result.projects)} |",
        f"| Associações Solução → Projeto | {sol_proj_assocs} |",
        f"| Projetos compartilhados por 2+ soluções | {len(shared_projs)} |",
        f"| Arquivos-fonte C/C++ (`.c/.cpp/.cxx` etc.) | {src_count} |",
        f"| Headers C/C++ (`.h/.hpp/.inl` etc.) | {hdr_count} |",
        f"| Artefatos binários inventariados | {bin_count} |",
        f"| Arestas no grafo global de dependências | {len(result.dependency_edges)} |",
        f"| Referências / includes / macros não resolvidos | {len(result.unresolved_references)} |",
        "",
        "## 3. Cobertura de Parsing",
        "",
        f"- **Arquivos totais descobertos:** {result.coverage.total_files_discovered}",
        f"- **Analisados profundamente:** {result.coverage.files_analyzed}",
        f"- **Apenas inventariados:** {result.coverage.files_discovered_only}",
        f"- **Ignorados por tamanho excessivo:** {result.coverage.files_skipped_too_large}",
        f"- **Formato não suportado:** {result.coverage.files_unsupported}",
        f"- **Inacessíveis / falha de parsing:** {result.coverage.files_inaccessible + result.coverage.files_parse_failed}",
        f"- **Diretórios excluídos da varredura textual:** {result.coverage.excluded_directories_count}",
        "",
        "## 4. Distribuição de Findings (Severidade e Confiança)",
        "",
        "Não utilizamos uma nota única artificial de compatibilidade; a priorização separa **impacto potencial (Severidade)** de **força da evidência (Confiança)**:",
        "",
        "| Severidade | Contagem |",
        "|---|---|",
        *[f"| {sev} | {sev_counts.get(sev, 0)} |" for sev in VALID_SEVERITIES],
        "",
        "| Confiança | Contagem |",
        "|---|---|",
        *[f"| {conf} | {conf_counts.get(conf, 0)} |" for conf in VALID_FINDING_CONFIDENCES],
        "",
        "## 5. Principais Bloqueios Potenciais e Pontos de Atenção",
        "",
    ]

    min_rank = _SEV_RANK.get(config.min_summary_severity, _SEV_RANK["Low"])
    # Highlight Critical/High first, honoring min_summary_severity cap
    max_summary_rank = min(_SEV_RANK["High"], min_rank)
    top_findings = [f for f in result.findings if _SEV_RANK.get(f.severity, 9) <= max_summary_rank][:12]
    if top_findings:
        for tf in top_findings:
            lines.append(
                f"- **[{tf.severity} / Confiança {tf.confidence} / {tf.status}] `{tf.rule_id}` ({tf.origin_component}) — {tf.title}:** {tf.description}"
            )
    else:
        lines.append("- Nenhum finding Critical/High registrado nesta execução.")

    detected_secs = [s for s in result.component_sections if s.detected]
    if detected_secs:
        lines.extend(["", "### Dimensões e Componentes Ativos com Evidências", ""])
        for sec in detected_secs:
            lines.append(f"- **{sec.display_name}** (`{sec.dimension}`): {sec.summary}")

    lines.extend(["", "## 6. Projetos Compartilhados e Nós de Maior Centralidade", ""])
    if shared_projs:
        for sp in shared_projs[:10]:
            lines.append(
                f"- **`{sp.name}`** (`{anonymize_path_str(sp.path, root, anon)}`): compartilhado em **{len(sp.solutions_using_it)}** soluções ({', '.join(u.solution_name for u in sp.solutions_using_it[:6])})."
            )
    else:
        lines.append("- Nenhum projeto compartilhado entre múltiplas soluções foi detectado.")

    if central_nodes:
        lines.append("")
        lines.append("### Maior raio de impacto transitivo no grafo")
        for imp in central_nodes[:8]:
            if imp.direct_consumers or imp.transitive_consumers:
                lines.append(
                    f"- Nó `{imp.node_id}`: {len(imp.direct_consumers)} consumidor(es) direto(s), {len(imp.transitive_consumers)} transitivo(s)."
                )

    lines.extend(
        [
            "",
            "## 7. Mapa de Relatórios Detalhados",
            "",
            "- `01_coverage_and_limitations.md` — Cobertura, exclusões e limitações da análise estática",
            "- `02_solution_inventory.md` — Inventário das soluções `.sln`",
            "- `03_project_inventory.md` — Inventário global deduplicado de projetos",
            "- `04_dependency_graph.md` — Grafo global, ciclos e análise de impacto",
            "- `05_build_configuration_analysis.md` — Configurações de build, toolsets, CRT, MFC e divergências",
            "- `06_cpp_compatibility.md` — Compatibilidade C/C++ e extensões de compilador",
            "- `07_boost_analysis.md` — Auditoria por componente do plugin Boost",
            "- `08_codejock_analysis.md` — Auditoria do plugin Codejock e catálogo de terceiros",
            "- `09_binary_and_x64_analysis.md` — Inspeção PE/COFF, matriz x64 e isolamento 32-bit",
            "- `10_risk_assessment.md` — Matriz completa de findings, evidências e estimativas de esforço",
            "- `11_migration_roadmap.md` — Roteiro faseado (Fases 0 a 6) e trilhas paralelas (A, B, C, D)",
            "- `12_unresolved_questions.md` — Perguntas abertas para confirmação humana",
            "- `instructions/phase_00_baseline.md` .. `phase_06_validation.md` — Planos operacionais por fase",
        ]
    )
    return "\n".join(lines) + "\n"


def _render_coverage(result: AuditResult, config: AuditConfig, root: Path, anon: bool) -> str:
    cov = result.coverage
    lines = [
        "# 01 — Cobertura, Exclusões e Limitações Metodológicas",
        "",
        "## 1. Métricas de Cobertura",
        "",
        "| Categoria | Quantidade |",
        "|---|---|",
        f"| Total de arquivos encontrados | {cov.total_files_discovered} |",
        f"| Arquivos analisados | {cov.files_analyzed} |",
        f"| Arquivos apenas catalogados | {cov.files_discovered_only} |",
        f"| Ignorados por exceder limite (`{config.max_file_size_mb} MB`) | {cov.files_skipped_too_large} |",
        f"| Formatos não suportados | {cov.files_unsupported} |",
        f"| Arquivos inacessíveis | {cov.files_inaccessible} |",
        f"| Arquivos com erro de parsing | {cov.files_parse_failed} |",
        f"| Diretórios excluídos na varredura textual | {cov.excluded_directories_count} |",
        f"| Links simbólicos / junctions ignorados por segurança | {cov.skipped_symlinks_count} |",
        f"| Soluções OK / Parciais ou Falhas | {cov.solutions_ok} / {cov.solutions_partial_or_failed} |",
        f"| Projetos OK / Parciais ou Falhos / Não suportados | {cov.projects_ok} / {cov.projects_partial_or_failed} / {cov.projects_unsupported} |",
        f"| Diretivas `#include` resolvidas / não resolvidas | {cov.includes_resolved} / {cov.includes_unresolved} |",
        f"| Binários inspecionados / arquitetura `unknown` | {cov.binaries_inspected} / {cov.binaries_unknown_arch} |",
        "",
        "## 2. Exclusões Configuradas e Aplicadas",
        "",
        f"- **Diretórios excluídos por padrão/configuração:** `{', '.join(config.excluded_dirs)}`",
        f"- **Globs excluídos:** `{', '.join(config.excluded_globs)}`",
        "- **Nota importante:** Diretórios `lib`, `libs`, `bin` e `third_party` **não** são descartados automaticamente, e binários diretamente referenciados por projetos ainda são inspecionados quando acessíveis dentro das raízes autorizadas.",
        "",
    ]
    if result.excluded_entries:
        lines.append("### Amostra de entradas ignoradas/excluídas")
        for ex in result.excluded_entries[:30]:
            lines.append(f"- `{anonymize_path_str(ex.path, root, anon)}` ({ex.entry_type}): {ex.reason}")
        if len(result.excluded_entries) > 30:
            lines.append(
                f"- _(... mais {len(result.excluded_entries) - 30} entrada(s) detalhadas em `metadata/coverage.json`)_"
            )
        lines.append("")

    lines.extend(
        [
            "## 3. Ambiente Local Detectado Passivamente",
            "",
            *[f"- **{k}:** `{v}`" for k, v in sorted(result.metadata.detected_local_toolchains.items())],
            "",
            "## 4. Limitações Obrigatórias da Análise Estática",
            "",
            "1. **Não substitui compilador nem testes:** Os analisadores lexicais C e C++ não executam pré-processamento completo, instanciação de templates, resolução de sobrecarga ou análise semântica AST.",
            "2. **Ambiguidade de headers `.h`:** A extensão `.h` sozinha não determina linguagem; quando o contexto de projeto/compilação é insuficiente, a incerteza é registrada explicitamente.",
            "3. **Binários e `.lib`:** A compatibilidade estática de arquitetura (`x86` vs `x64`) não comprova compatibilidade de ABI, CRT (`/MD` vs `/MT`), versão de compilador ou comportamento funcional.",
            "4. **Bibliotecas sem código-fonte:** Tratadas estritamente como caixa-preta; decisões de isolamento via processo auxiliar x86 dependem de confirmação humana sobre API e restrições de execução.",
        ]
    )
    return "\n".join(lines) + "\n"


def _render_solution_inventory(result: AuditResult, root: Path, anon: bool) -> str:
    lines = [
        "# 02 — Inventário de Soluções (`.sln`)",
        "",
        "| ID | Solução | Versão Formato | Projetos | Configurações Declaradas | Status | Caminho |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in result.solutions:
        p_cnt = len([p for p in s.projects if p.entry_kind != "solution_folder"])
        lines.append(
            f"| `{s.id}` | `{s.name}` | `{s.format_version}` ({s.visual_studio_label or 'n/a'}) | {p_cnt} | `{', '.join(s.declared_configurations[:6])}` | `{s.parse_status}` | `{anonymize_path_str(s.path, root, anon)}` |"
        )
    if not result.solutions:
        lines.append("| — | Nenhuma solução `.sln` encontrada | — | 0 | — | — | — |")
    for s in result.solutions:
        if s.parse_warnings:
            lines.extend(["", f"### Avisos em `{s.name}`"])
            for w in s.parse_warnings:
                lines.append(f"- {w}")
    return "\n".join(lines) + "\n"


def _render_project_inventory(result: AuditResult, root: Path, anon: bool) -> str:
    shared_projs = sorted(
        [p for p in result.projects if len(p.solutions_using_it) > 1],
        key=lambda p: len(p.solutions_using_it),
        reverse=True,
    )
    lines = [
        "# 03 — Inventário Global Deduplicado de Projetos",
        "",
        "Cada projeto lógico aparece **uma única vez** por caminho canônico normalizado, preservando todas as soluções em que é referenciado.",
        "",
        "| Projeto | Formato | Tipo | Plataformas | Toolset | Runtime | MFC | Soluções | Status | Caminho |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for p in result.projects:
        lines.append(
            f"| `{p.name}` | `{p.project_format}` | `{p.project_type}` | `{','.join(p.platforms)}` | `{p.toolset}` | `{p.runtime_library}` | `{p.use_of_mfc}` | {len(p.solutions_using_it)} | `{p.parse_status}` | `{anonymize_path_str(p.path, root, anon)}` |"
        )
    if not result.projects:
        lines.append("| — | — | — | — | — | — | — | 0 | — | Nenhum projeto encontrado |")

    if shared_projs:
        lines.extend(["", "## Projetos Compartilhados entre Múltiplas Soluções", ""])
        for sp in shared_projs:
            lines.append(f"### `{sp.name}` (`{anonymize_path_str(sp.path, root, anon)}`)")
            for u in sp.solutions_using_it:
                mappings_str = ", ".join(
                    f"{k} -> {v.get('active_cfg', '?')} (build={v.get('build', False)})"
                    for k, v in sorted(u.config_mappings.items())
                )
                lines.append(
                    f"- Solução **`{u.solution_name}`** (GUID na solução: `{u.declared_guid_in_sln}`): {mappings_str or 'sem mapeamento explícito'}"
                )
            lines.append("")
    return "\n".join(lines) + "\n"


def _render_dependency_graph(result: AuditResult, root: Path, anon: bool) -> str:
    edge_by_type: dict[str, int] = {}
    for e in result.dependency_edges:
        edge_by_type[e.edge_type] = edge_by_type.get(e.edge_type, 0) + 1
    lines = [
        "# 04 — Grafo Global de Dependências e Impacto",
        "",
        "Arquivos exportados: `graph/dependency_graph.dot` (Graphviz DOT) e `graph/dependency_graph.mmd` (Mermaid).",
        "",
        "## 1. Contagem de Arestas por Tipo",
        "",
        "| Tipo de Aresta | Quantidade |",
        "|---|---|",
        *[f"| `{et}` | {cnt} |" for et, cnt in sorted(edge_by_type.items())],
        "",
        "## 2. Ciclos Detectados",
        "",
    ]
    if result.graph_cycles:
        lines.append("### Ciclos entre projetos/módulos")
        for cyc in result.graph_cycles[:20]:
            lines.append(f"- `{' -> '.join(cyc)}`")
    else:
        lines.append("- Nenhum ciclo de dependência entre projetos detectado.")
    if result.include_cycles:
        lines.append("")
        lines.append("### Ciclos de `#include` entre headers")
        for cyc in result.include_cycles[:20]:
            lines.append(f"- `{' -> '.join(anonymize_path_str(p, root, anon) for p in cyc)}`")
    lines.extend(
        [
            "",
            "## 3. Análise de Impacto (Consumidores Diretos, Transitivos, Co-localizados e Presumidos)",
            "",
            "| Nó / Projeto | Diretos | Transitivos | Co-localizados (mesma `.sln`) | Presumidos (`inferred`) | Soluções Afetadas |",
            "|---|---|---|---|---|---|",
        ]
    )
    for node in result.graph_nodes:
        if node.node_type not in ("project", "binary_lib", "binary_dll"):
            continue
        imp = result.impact_by_node.get(node.id)
        if not imp:
            continue
        lines.append(
            f"| `{node.label}` (`{node.id}`) | {len(imp.direct_consumers)} | {len(imp.transitive_consumers)} | {len(imp.colocated_in_solutions)} | {len(imp.presumed_consumers)} | {len(imp.solutions_affected)} |"
        )
    lines.extend(
        [
            "",
            "## 4. Visualização Resumida (Mermaid)",
            "",
            "```mermaid",
            render_mermaid(result, max_edges=80).rstrip(),
            "```",
        ]
    )
    return "\n".join(lines) + "\n"


def _render_build_configurations(result: AuditResult, root: Path, anon: bool) -> str:
    build_findings = [
        f for f in result.findings if f.category in ("build_configuration", "inventory_identity")
    ]
    lines = [
        "# 05 — Análise de Configurações de Build e Consistência entre Soluções",
        "",
        "## 1. Matriz de Configurações por Projeto",
        "",
        "| Projeto | Configuração | Tipo | Toolset | Runtime | Charset | MFC | PCH | Machine |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for p in result.projects:
        for cfg_name, cd in sorted(p.configurations.items()):
            lines.append(
                f"| `{p.name}` | `{cfg_name}` | `{cd.configuration_type}` | `{cd.toolset}` | `{cd.runtime_library}` | `{cd.character_set}` | `{cd.use_of_mfc}` | `{cd.precompiled_header}` | `{cd.target_machine}` |"
            )
    lines.extend(["", "## 2. Findings de Build e Identidade", ""])
    if build_findings:
        for bf in build_findings:
            lines.append(
                f"- **`{bf.finding_id}` (`{bf.rule_id}`, {bf.severity}, Confiança {bf.confidence}, {bf.status}) — {bf.title}:** {bf.description} — Evidência: {_fmt_evidence(bf, root, anon)}"
            )
    else:
        lines.append("- Nenhum finding estrutural de configuração registrado.")
    return "\n".join(lines) + "\n"


def _render_cpp_compatibility(result: AuditResult, root: Path, anon: bool) -> str:
    lang_f = [
        f
        for f in result.findings
        if f.category in ("cpp_compatibility", "modernization_candidate", "c_compatibility", "c_modernization")
    ]
    lines = [
        "# 06 — Compatibilidade de Linguagens C e C++",
        "",
        "## 1. Escopo dos Módulos de Linguagem (C e C++ Separados)",
        "",
        "- Arquivos `.c` e headers exclusivamente C são avaliados estritamente pelo **Módulo C** (`language.c`), evitando falsos positivos de regras exclusivas de C++.",
        "- Arquivos `.cpp`/`.cxx`/`.hpp` e headers C++ são avaliados pelo **Módulo C++** (`language.cpp`), destacando recursos removidos no C++17/C++20, extensões não padronizadas sob `/permissive-` e travas de `_MSC_VER`.",
        "- O suporte exato a recursos de C++23 ou C17/C23 depende da versão específica do compilador alvo instalado.",
        "",
        "## 2. Sub-sistemas Windows / MFC / ATL / COM Inventariados",
        "",
    ]
    if result.windows_api_summary:
        for api_cat, items in sorted(result.windows_api_summary.items()):
            lines.append(f"- **{api_cat}:** {', '.join(f'`{x}`' for x in items[:15])}")
    else:
        lines.append("- Nenhum uso específico de APIs Windows/MFC/ATL catalogado nos fontes analisados.")

    lines.extend(["", "## 3. Findings de Linguagem C / C++ e Oportunidades de Modernização", ""])
    if lang_f:
        for f in lang_f:
            lines.extend(
                [
                    f"### `{f.finding_id}` — `{f.rule_id}`: {f.title}",
                    f"- **Classificação:** Severidade `{f.severity}` | Confiança `{f.confidence}` | Status `{f.status}` | Origem `{f.origin_component}`",
                    f"- **Projetos afetados:** {', '.join(f'`{p}`' for p in f.affected_projects) or 'n/a'}",
                    f"- **Descrição:** {f.description}",
                    f"- **Evidência:** {_fmt_evidence(f, root, anon)}",
                    f"- **Orientação:** {f.recommendation}",
                    f"- **Falsos positivos conhecidos:** {f.false_positive_notes}",
                    "",
                ]
            )
    else:
        lines.append("- Nenhuma ocorrência das regras lexicais C/C++ foi detectada.")
    return "\n".join(lines) + "\n"


def _render_boost_analysis(result: AuditResult, config: AuditConfig) -> str:
    lines = [
        "# 07 — Análise de Uso do Boost (Plugin `boost`)",
        "",
        f"- **Versão informada em premissa/configuração:** `{config.informed_boost_version}`",
        f"- **Status de verificação local (`boost/version.hpp` / artefatos):** `{result.boost_version_status}`",
        f"- **Versões detectadas localmente:** `{', '.join(result.boost_detected_versions) if result.boost_detected_versions else 'nenhuma verificada em disco'}`",
        "",
        "## Componentes Detectados e Estratégia por Componente",
        "",
        "Estratégias possíveis (nunca atualizar ou substituir monoliticamente sem validação por componente):",
        "1. Manter temporariamente para estabilizar a migração; 2. Atualizar para versão compatível com o toolset alvo após validação local; 3. Substituir por equivalente padrão C++ demonstrado; 4. Substituir por outra biblioteca (ex.: Signals → Signals2); 5. Retirar se comprovadamente sem uso.",
        "",
    ]
    if result.boost_components:
        for bc in result.boost_components:
            lines.extend(
                [
                    f"### Componente `boost::{bc.component}`",
                    f"- **Modelo de ligação:** `{bc.linkage_model}`",
                    f"- **Headers detectados:** {', '.join(f'`{h}`' for h in bc.headers_detected[:10])}",
                    f"- **Bibliotecas vinculadas:** {', '.join(f'`{l}`' for l in bc.linked_libraries) or 'nenhuma explícita (header-only ou autolink implícito)'}",
                    f"- **Projetos consumidores diretos:** {', '.join(f'`{p}`' for p in bc.direct_projects) or 'n/a'}",
                    f"- **Projetos consumidores transitivos:** {', '.join(f'`{p}`' for p in bc.transitive_projects) or 'nenhum'}",
                    f"- **Candidato na biblioteca padrão C++ (a confirmar caso a caso):** {bc.std_equivalent_candidate or 'Sem equivalente direto'}",
                    f"- **Estratégia recomendada:** `{bc.recommended_strategy}`",
                    f"- **Riscos e notas Boost 1.42:** {bc.legacy_api_notes}",
                    "",
                ]
            )
    else:
        lines.append("Nenhum uso de Boost foi detectado nos arquivos analisados.")
    return "\n".join(lines) + "\n"


def _render_codejock_analysis(result: AuditResult, root: Path, anon: bool) -> str:
    cj = result.codejock_usage
    lines = [
        "# 08 — Análise do Codejock Xtreme ToolkitPro (Plugin `codejock`) e Terceiros",
        "",
        f"- **Detectado no ecossistema:** `{'Sim' if cj.detected else 'Não'}`",
        f"- **Versão informada:** `{cj.informed_version}` | **Status de versão local:** `{cj.version_status}` (`{cj.detected_version or 'não verificada em headers locais'}`)",
        f"- **Compatibilidade com Visual Studio 2022:** **`{cj.compatibility_status}` (Não verificada — idade por si só não prova incompatibilidade, mas libs binárias `vc80` exigem recompilação/atualização para `v143`)**",
        "",
    ]
    if cj.detected:
        lines.extend(
            [
                "## 1. Pegada Técnica Detectada",
                "",
                f"- **Módulos identificados:** {', '.join(f'`{m}`' for m in cj.modules_used) or 'Core/Geral'}",
                f"- **Headers detectados:** {', '.join(f'`{h}`' for h in cj.headers_detected[:15])}",
                f"- **Símbolos `CXTP*` / `XTP*` (amostra):** {', '.join(f'`{s}`' for s in cj.symbols_detected[:20])}",
                f"- **Bibliotecas vinculadas:** {', '.join(f'`{l}`' for l in cj.linked_libraries) or 'nenhuma explícita (verificar autolink em XTToolkitPro.h)'}",
                f"- **Arquitetura das libs encontradas:** `{cj.library_architectures or 'não determinada localmente'}`",
                f"- **Projetos consumidores diretos:** {', '.join(f'`{p}`' for p in cj.direct_projects)}",
                f"- **Projetos consumidores transitivos:** {', '.join(f'`{p}`' for p in cj.transitive_projects) or 'nenhum'}",
                f"- **Modos MFC nos consumidores:** {', '.join(f'`{m}`' for m in cj.mfc_modes_in_consumers) or 'desconhecido'}",
                f"- **Arquivos `.rc`/recursos associados:** {', '.join(f'`{anonymize_path_str(r, root, anon)}`' for r in cj.resource_files_referencing[:10]) or 'nenhum'}",
                "",
            ]
        )
    lines.extend(
        [
            "## 2. Plano de Investigação Controlada (Processo Humano Offline)",
            "",
            "1. Localizar no acervo interno o pacote/instalador do Codejock (código-fonte completo ou binários) e respectiva documentação.",
            "2. Confirmar se a licença vigente inclui código-fonte compilável ou atualização oficial com suporte ao toolset alvo (`v143`) em `Win32` e `x64`.",
            "3. Validar correspondência exata de MFC (`StaticMFC` vs `SharedMFCDLL`) e `CharacterSet` (`Unicode` vs `MBCS`).",
            "4. Caso atualize para versão recente, revisar renomeações conhecidas (ex.: `ReportControl` / `GridControl`, temas Ribbon e recursos `.rc`).",
            "5. Testar compilação isolada em projeto piloto na cópia de trabalho (Fase 3), fora desta auditoria.",
            "",
            "## 3. Catálogo de Outras Dependências Externas e Runtimes Legados",
            "",
            "| Dependência | Tipo | Versão / Origem | Arquitetura | Status | Consumidores |",
            "|---|---|---|---|---|---|",
        ]
    )
    if result.third_party_dependencies:
        for tp in result.third_party_dependencies:
            lines.append(
                f"| `{tp.name}` | `{tp.kind}` | `{tp.version}` (`{tp.version_source}`) | `{tp.architecture}` | `{tp.resolution_status}` | `{', '.join(tp.consumers[:8])}` |"
            )
    else:
        lines.append("| — | — | — | — | — | Nenhuma outra dependência externa catalogada |")
    return "\n".join(lines) + "\n"


def _render_binary_x64_analysis(result: AuditResult, root: Path, anon: bool) -> str:
    lines = [
        "# 09 — Inspeção Binária PE/COFF, Compatibilidade x64 e Biblioteca 32-Bit Sem Código-Fonte",
        "",
        "## 1. Artefatos Binários Inspecionados",
        "",
        "| Artefato | Tipo | Arquitetura | Status | DLLs Importadas / Alvo | Candidato Legado x86 | Caminho |",
        "|---|---|---|---|---|---|---|",
    ]
    for b in result.binaries:
        targets = ", ".join((b.imported_dlls + b.delay_loaded_dlls + b.target_dll_from_import_lib)[:5])
        lines.append(
            f"| `{b.name}` | `{b.artifact_type}` | `{b.architecture}` | `{b.parse_status}` | `{targets}` | `{'SIM' if b.is_candidate_legacy_x86 else 'não'}` | `{anonymize_path_str(b.path, root, anon)}` |"
        )
    if not result.binaries:
        lines.append("| — | — | — | — | — | — | Nenhum binário inspecionado |")

    cand_x86_bins = [b for b in result.binaries if b.is_candidate_legacy_x86]
    lines.extend(["", "### Candidatos a Biblioteca 32-Bit Caixa-Preta (Sem Projeto-Fonte Correspondente na Árvore)", ""])
    if cand_x86_bins:
        for cb in cand_x86_bins:
            imp_c = result.impact_by_node.get(cb.id)
            dir_c = imp_c.direct_consumers if imp_c else cb.referenced_by_projects
            trn_c = imp_c.transitive_consumers if imp_c else []
            lines.append(
                f"- **`{cb.name}`** (`{cb.artifact_type}`, arq=`{cb.architecture}`, caminho=`{anonymize_path_str(cb.path, root, anon)}`): "
                f"consumidores diretos={dir_c or 'nenhum explícito'}, consumidores transitivos={trn_c or 'nenhum'}."
            )
    else:
        lines.append("- Nenhum candidato binário x86 isolado foi detectado automaticamente em disco.")

    lines.extend(
        [
            "",
            "## 2. Matriz de Compatibilidade Arquitetural por Projeto/Configuração",
            "",
            "> **Regras arquiteturais imutáveis no Windows:** Uma DLL `x86` **não** pode ser carregada dentro de um processo `x64` (e vice-versa). Uma biblioteca estática `x86` **não** pode ser linkada em binário `x64`. **WOW64** permite rodar processos inteiros de 32 bits no Windows 64 bits, mas **jamais** misturar módulos 32-bit e 64-bit no mesmo processo.",
            "",
            "| Projeto | Configuração | Arq. Declarada | Dependências Binárias | Resultado Estático | Trilha Sugerida |",
            "|---|---|---|---|---|---|",
        ]
    )
    for row in result.arch_compatibility_matrix:
        deps_fmt = ", ".join(
            f"{d.get('name', '?')}:{d.get('arch', 'unknown')}" for d in row.binary_dependencies[:6]
        )
        lines.append(
            f"| `{row.project_name}` | `{row.configuration_name}` | `{row.declared_architecture}` | `{deps_fmt or 'nenhuma binária direta'}` | **`{row.static_result}`** | `{row.migration_track}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Avaliação Conceitual do Workaround: Processo Auxiliar x86 (Bridge IPC)",
            "",
            "```text",
            "Aplicação principal x64",
            "        │ protocolo IPC documentado (Named Pipes / RPC / mensagens serializadas)",
            "        ▼",
            "Processo auxiliar x86 (bridge/worker)",
            "        │",
            "        ▼",
            "Biblioteca legada x86 (DLL ou LIB sem código-fonte)",
            "```",
            "",
            "### Checklist obrigatório antes de escolher o bridge IPC",
            "1. Existe API C/C++ exportada/documentada suficiente para encapsular as operações no worker x86?",
            "2. A biblioteca exige afinidade com janela (`HWND`) ou renderização GUI in-place?",
            "3. Há ponteiros brutos, objetos C++ ou `HANDLE`s na interface que precisem virar IDs opacos e buffers de largura fixa?",
            "4. Chamadas são síncronas ou assíncronas com callbacks reversos?",
            "5. Há estado global por sessão, requisitos de reentrância, acesso a drivers 32-bit / `Wow6432Node` ou restrições contratuais de licença?",
            "",
            "## 4. Trilhas Independentes de Migração",
            "",
            "- **Trilha A:** Transição Win32 no Visual Studio 2022 (estabiliza toolset `v143` sem exigir 64 bits imediato).",
            "- **Trilha B:** Migração direta para `x64` dos projetos e bibliotecas independentes da dependência 32-bit.",
            "- **Trilha C:** Isolamento do subsistema dependente da biblioteca 32-bit em worker `x86` via IPC.",
            "- **Trilha D:** Substituição ou remoção planejada da biblioteca 32-bit no médio/longo prazo.",
        ]
    )
    return "\n".join(lines) + "\n"


def _render_risk_assessment(result: AuditResult, root: Path, anon: bool) -> str:
    lines = [
        "# 10 — Matriz de Riscos, Findings Detalhados e Estimativa Transparente",
        "",
        "## 1. Matriz Severidade × Confiança",
        "",
        "| Severidade \\ Confiança | High | Medium | Low |",
        "|---|---|---|---|",
    ]
    for sev in VALID_SEVERITIES:
        row_counts = [
            sum(1 for f in result.findings if f.severity == sev and f.confidence == c)
            for c in VALID_FINDING_CONFIDENCES
        ]
        lines.append(f"| **{sev}** | {row_counts[0]} | {row_counts[1]} | {row_counts[2]} |")

    lines.extend(
        [
            "",
            "## 2. Metodologia e Premissas de Estimativa de Esforço",
            "",
            "- As faixas de esforço são **aproximações de engenharia** baseadas em quantidade de arquivos/ocorrências, número de consumidores no grafo e incertezas de dependências externas.",
            "- Cada estimativa separa **Investigação**, **Implementação** e **Validação**, indicando **Confiança** (`Low`, `Medium`, `High`) ou `TBD` quando faltam dados locais.",
            "- **Não somar cegamente** as faixas individuais: múltiplos findings no mesmo projeto/arquivo frequentemente são resolvidos na mesma tarefa de refatoração, e este relatório **não constitui cronograma contratual**.",
            "",
            "## 3. Catálogo Completo de Findings Desta Execução",
            "",
        ]
    )
    if result.findings:
        for f in result.findings:
            eff_str = "TBD"
            if f.effort_estimate:
                eff_str = (
                    f"Investigação `{f.effort_estimate.investigation_range}`, "
                    f"Implementação `{f.effort_estimate.implementation_range}`, "
                    f"Validação `{f.effort_estimate.validation_range}` "
                    f"(Confiança: `{f.effort_estimate.confidence}`)"
                )
            lines.extend(
                [
                    f"### `{f.finding_id}` — [{f.severity} / Confiança {f.confidence} / {f.status}] {f.title}",
                    f"- **Regra:** `{f.rule_id}` (`{f.category}`) | **Origem:** `{f.origin_component}` (`{f.origin_dimension}`) | **Natureza:** `{f.evidence_nature}`",
                    f"- **Descrição:** {f.description}",
                    f"- **Impacto:** {f.impact}",
                    f"- **Projetos afetados:** {', '.join(f'`{p}`' for p in f.affected_projects) or 'n/a'}",
                    f"- **Soluções afetadas:** {', '.join(f'`{s}`' for s in f.affected_solutions) or 'n/a'}",
                    f"- **Evidências:** {_fmt_evidence(f, root, anon)}",
                    f"- **Próxima ação recomendada:** {f.recommendation}",
                    f"- **Falsos positivos conhecidos:** {f.false_positive_notes or 'n/a'}",
                    f"- **Estimativa aproximada:** {eff_str}",
                    "",
                ]
            )
    else:
        lines.append("Nenhum finding registrado nesta auditoria.")

    vuln_sec = next((s for s in result.component_sections if s.component_id == "core.vuln_intel" and s.detected), None)
    if vuln_sec is not None:
        vm = vuln_sec.metrics or {}
        vmatches = vm.get("matched_vulnerabilities") or []
        vunconf = vm.get("unconfirmed_components") or []
        lines.extend(
            [
                "",
                "## 4. Inteligência de Vulnerabilidades Publicadas (OSV / CISA KEV / CVSS)",
                "",
                f"> **Separação Ontológica (`published_vulnerability`):** separada de normas ISO/CERT e categorias MITRE CWE. {vuln_sec.summary}",
                "",
            ]
        )
        for fact in vuln_sec.observed_facts:
            lines.append(f"- {fact}")
        if vmatches:
            lines.extend(
                [
                    "",
                    "| CVE / OSV | Componente | Versão Confirmada | CVSS | CISA KEV | Faixa / Correção | Evidência |",
                    "|---|---|---|---|---|---|---|",
                ]
            )
            for m_item in vmatches[:40]:
                cid = m_item.get("cve_id") or m_item.get("vuln_id") or "-"
                cvss = (
                    f"{m_item.get('cvss_score')} ({m_item.get('severity', '')})"
                    if m_item.get("cvss_score") is not None
                    else str(m_item.get("severity") or "-")
                )
                kev = f"SIM ({m_item.get('kev_date_added', '')})" if m_item.get("in_cisa_kev") else "Não"
                fix = m_item.get("fixed_version") or m_item.get("affected_range_label") or "-"
                ev_loc = f"`{m_item.get('evidence_file', '')}:{m_item.get('evidence_line', 0)}`"
                lines.append(
                    f"| `{cid}` | {m_item.get('component', '')} | `{m_item.get('detected_version', '')}` | {cvss} | {kev} | `{fix}` | {ev_loc} |"
                )
            lines.extend(
                [
                    "",
                    "> **Ressalva:** Correspondência baseada na versão declarada no código/manifesto; confirmar se há backport ou patch de segurança aplicado pelo vendor/distribuição.",
                ]
            )
        if vunconf:
            lines.extend(
                [
                    "",
                    "### Evidence Gate — Componentes sem Versão Exata Confirmada (Nenhuma CVE Declarada)",
                    "",
                ]
            )
            for u in vunconf[:20]:
                lines.append(f"- `{u.get('component', '')}` (`{u.get('evidence_status', '')}`): {u.get('reason', '')}")
    return "\n".join(lines) + "\n"


def _render_roadmap(result: AuditResult) -> str:
    lines = [
        "# 11 — Roteiro Faseado de Migração",
        "",
        "As fases abaixo admitem execução em **trilhas paralelas** conforme o grafo de dependências (Trilha A: Win32 em VS2022; Trilha B: módulos independentes x64; Trilha C: isolamento IPC x86; Trilha D: substituição futura).",
        "",
    ]
    for task in result.roadmap_tasks:
        lines.extend(
            [
                f"## `{task.task_id}` — {task.phase_name}: {task.title}",
                f"- **Trilha:** `{task.track}` | **Pode ser adiada sem bloquear outras trilhas?** `{'Sim' if task.deferrable else 'Não'}`",
                f"- **Objetivo:** {task.objective}",
                f"- **Evidência de origem:** {'; '.join(task.origin_evidence)}",
                f"- **Projetos afetados (amostra):** {', '.join(f'`{p}`' for p in task.affected_projects[:12]) or 'Escopo geral'}",
                f"- **Pré-requisitos:** {', '.join(task.prerequisites) or 'Nenhum'}",
                f"- **Dependências de tarefas:** {', '.join(f'`{d}`' for d in task.task_dependencies) or 'Nenhuma'}",
                "- **Ações propostas:**",
                *[f"  - {act}" for act in task.proposed_actions],
                f"- **Risco e impacto esperado:** {task.risk_and_impact}",
                "- **Critérios verificáveis de conclusão:**",
                *[f"  - [ ] {crit}" for crit in task.completion_criteria],
                f"- **Estimativa aproximada:** {task.effort_estimate}",
                "",
            ]
        )
    return "\n".join(lines) + "\n"


def _render_unresolved_questions(result: AuditResult, root: Path, anon: bool) -> str:
    lines = [
        "# 12 — Perguntas Não Resolvidas e Pontos para Confirmação Humana",
        "",
        "Estes itens não podem ser provados apenas por inspeção estática local e requerem resposta da equipe ou verificação documental antes de decisões irreversíveis de arquitetura:",
        "",
    ]
    for q in result.unresolved_questions:
        lines.extend(
            [
                f"## `{q.question_id}` ({q.category}) — {q.question}",
                f"- **Por que importa:** {q.why_it_matters}",
                f"- **Itens relacionados:** {', '.join(f'`{anonymize_path_str(i, root, anon)}`' for i in q.related_items) or 'Escopo global'}",
                f"- **Como verificar offline:** {q.how_to_verify_offline}",
                "",
            ]
        )
    return "\n".join(lines) + "\n"


def _write_phase_instructions(run_dir: Path, audited_roots: list[Path], result: AuditResult) -> None:
    phase_files = [
        (0, "instructions/phase_00_baseline.md", "Fase 0 — Preservação e Baseline"),
        (1, "instructions/phase_01_inventory_review.md", "Fase 1 — Revisão de Inventário e Referências"),
        (2, "instructions/phase_02_vs2022_transition.md", "Fase 2 — Transição de Projetos para VS2022 (Win32)"),
        (3, "instructions/phase_03_dependencies.md", "Fase 3 — Boost, Codejock e Dependências de Terceiros"),
        (4, "instructions/phase_04_cpp_modernization.md", "Fase 4 — Compatibilidade C/C++ e Modernização Gradual"),
        (5, "instructions/phase_05_x64.md", "Fase 5 — Migração x64 e Isolamento da Biblioteca 32-Bit"),
        (6, "instructions/phase_06_validation.md", "Fase 6 — Integração, Persistência e Regressão"),
    ]
    for p_num, rel_path, title in phase_files:
        p_tasks = [t for t in result.roadmap_tasks if t.phase == p_num]
        inst_lines = [
            f"# Guia Operacional Humano — {title}",
            "",
            "> Documento de instruções para execução humana controlada em cópia/branch de migração. **Não executado automaticamente por `hermitcore`.**",
            "",
        ]
        for t in p_tasks:
            inst_lines.extend(
                [
                    f"## `{t.task_id}` — {t.title}",
                    f"**Objetivo:** {t.objective}",
                    "",
                    "### Pré-requisitos",
                    *[f"- {pr}" for pr in t.prerequisites],
                    "",
                    "### Passos Recomendados",
                    *[f"1. {act}" for act in t.proposed_actions],
                    "",
                    "### Critérios de Conclusão",
                    *[f"- [ ] {cr}" for cr in t.completion_criteria],
                    "",
                    f"**Estimativa:** {t.effort_estimate}",
                    "",
                ]
            )
        atomic_write_text(run_dir, rel_path, "\n".join(inst_lines) + "\n", audited_roots)


def write_markdown_reports(
    run_dir: Path,
    audited_roots: list[Path],
    config: AuditConfig,
    catalog: LoadedCatalog,
    result: AuditResult,
) -> None:
    """Render all 13 primary Markdown reports and 7 phase instruction files."""
    del catalog
    root = audited_roots[0]
    anon = config.anonymize_paths

    reports = {
        "00_executive_summary.md": _render_executive_summary(result, config, root, anon),
        "01_coverage_and_limitations.md": _render_coverage(result, config, root, anon),
        "02_solution_inventory.md": _render_solution_inventory(result, root, anon),
        "03_project_inventory.md": _render_project_inventory(result, root, anon),
        "04_dependency_graph.md": _render_dependency_graph(result, root, anon),
        "05_build_configuration_analysis.md": _render_build_configurations(result, root, anon),
        "06_cpp_compatibility.md": _render_cpp_compatibility(result, root, anon),
        "07_boost_analysis.md": _render_boost_analysis(result, config),
        "08_codejock_analysis.md": _render_codejock_analysis(result, root, anon),
        "09_binary_and_x64_analysis.md": _render_binary_x64_analysis(result, root, anon),
        "10_risk_assessment.md": _render_risk_assessment(result, root, anon),
        "11_migration_roadmap.md": _render_roadmap(result),
        "12_unresolved_questions.md": _render_unresolved_questions(result, root, anon),
    }
    for rel_name, content in reports.items():
        atomic_write_text(run_dir, rel_name, content, audited_roots)

    _write_phase_instructions(run_dir, audited_roots, result)
