"""Wave 3: AST-based Code Quality & Maintainability Analyzer.

Reuses cached Wave 2 `AstFileModel` instances (zero double parsing) to detect:
- QUAL-HIGH-CYCLOMATIC-COMPLEXITY (CC >= 15)
- QUAL-DEEP-NESTING-DEPTH (nesting depth >= 5)
- QUAL-OVERSIZED-FUNCTION (function >= 120 lines)
- QUAL-GOD-CLASS-SURFACE (class/struct >= 25 methods or >= 20 fields)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from hermitcore.analyzers.ast_declarations import build_workspace_ast_models
from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.safe_paths import canonical_key

WAVE3_QUALITY_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("core.code_quality")

CYCLOMATIC_THRESHOLD = 15
NESTING_THRESHOLD = 5
FUNCTION_LINES_THRESHOLD = 120
GOD_CLASS_METHODS_THRESHOLD = 25
GOD_CLASS_FIELDS_THRESHOLD = 20


@dataclass
class CodeQualitySummary:
    """Aggregated Wave 3 Code Quality metrics."""

    functions_measured: int = 0
    classes_measured: int = 0
    avg_cyclomatic: float = 0.0
    max_cyclomatic: int = 0
    max_nesting: int = 0
    high_complexity_count: int = 0
    deep_nesting_count: int = 0
    oversized_function_count: int = 0
    god_class_count: int = 0
    counts_by_rule: dict[str, int] = field(default_factory=dict)


def run_code_quality_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_artifacts: LexicalScanArtifacts,
    *,
    force_fallback: bool = False,
) -> CodeQualitySummary:
    """Audit function complexity, nesting depth, function length, and class surface via AST."""
    consolidator.register_rules(WAVE3_QUALITY_RULES)
    rules_by_id = {r.rule_id: r for r in WAVE3_QUALITY_RULES}

    models = build_workspace_ast_models(context, c_artifacts, force_fallback=force_fallback)
    summary = CodeQualitySummary()
    if not models:
        context.shared_artifacts["code_quality_summary"] = summary
        return summary

    evs_cc: list[EvidenceItem] = []
    evs_nest: list[EvidenceItem] = []
    evs_long: list[EvidenceItem] = []
    evs_god: list[EvidenceItem] = []
    hotspots: list[tuple[int, int, int, str, str, int]] = []  # (cc, nest, lines, name, path, line)

    cc_sum = 0
    for fpath, model in models.items():
        for fm in model.function_metrics:
            summary.functions_measured += 1
            cc_sum += fm.cyclomatic_complexity
            if fm.cyclomatic_complexity > summary.max_cyclomatic:
                summary.max_cyclomatic = fm.cyclomatic_complexity
            if fm.max_nesting_depth > summary.max_nesting:
                summary.max_nesting = fm.max_nesting_depth
            hotspots.append(
                (fm.cyclomatic_complexity, fm.max_nesting_depth, fm.line_count, fm.name, fpath, fm.line_start)
            )

            if fm.cyclomatic_complexity >= CYCLOMATIC_THRESHOLD:
                summary.high_complexity_count += 1
                if len(evs_cc) < 40:
                    evs_cc.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=fm.line_start,
                            line_end=fm.line_end,
                            snippet=f"{fm.name}(): CC={fm.cyclomatic_complexity}, linhas={fm.line_count}, aninhamento={fm.max_nesting_depth}",
                            context=f"cc={fm.cyclomatic_complexity}",
                        )
                    )

            if fm.max_nesting_depth >= NESTING_THRESHOLD:
                summary.deep_nesting_count += 1
                if len(evs_nest) < 40:
                    evs_nest.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=fm.line_start,
                            line_end=fm.line_end,
                            snippet=f"{fm.name}(): profundidade de aninhamento={fm.max_nesting_depth} (limite < {NESTING_THRESHOLD})",
                            context=f"nesting={fm.max_nesting_depth}",
                        )
                    )

            if fm.line_count >= FUNCTION_LINES_THRESHOLD:
                summary.oversized_function_count += 1
                if len(evs_long) < 40:
                    evs_long.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=fm.line_start,
                            line_end=fm.line_end,
                            snippet=f"{fm.name}(): {fm.line_count} linhas (CC={fm.cyclomatic_complexity})",
                            context=f"lines={fm.line_count}",
                        )
                    )

        for cls in model.classes:
            summary.classes_measured += 1
            m_cnt = len(cls.methods)
            f_cnt = len(cls.fields)
            if m_cnt >= GOD_CLASS_METHODS_THRESHOLD or f_cnt >= GOD_CLASS_FIELDS_THRESHOLD:
                summary.god_class_count += 1
                if len(evs_god) < 40:
                    evs_god.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=cls.line,
                            line_end=cls.end_line,
                            snippet=f"{cls.kind} {cls.name}: {m_cnt} método(s), {f_cnt} campo(s)",
                            context=f"methods={m_cnt},fields={f_cnt}",
                        )
                    )

    if summary.functions_measured > 0:
        summary.avg_cyclomatic = round(cc_sum / summary.functions_measured, 2)

    summary.counts_by_rule = {
        "QUAL-HIGH-CYCLOMATIC-COMPLEXITY": summary.high_complexity_count,
        "QUAL-DEEP-NESTING-DEPTH": summary.deep_nesting_count,
        "QUAL-OVERSIZED-FUNCTION": summary.oversized_function_count,
        "QUAL-GOD-CLASS-SURFACE": summary.god_class_count,
    }

    def _emit(rule_id: str, total_count: int, evs: list[EvidenceItem]) -> None:
        if not evs or not consolidator.is_rule_enabled(rule_id):
            return
        rdef = rules_by_id.get(rule_id)
        if rdef is None:
            return
        distinct_files = len({canonical_key(e.path) for e in evs})
        projs: set[str] = set()
        pids: set[str] = set()
        for e in evs[:40]:
            for op in context.projects_for_file(e.path):
                projs.add(op.name)
                pids.add(op.id)
        consolidator.add_finding(
            Finding(
                finding_id=f"F-{rule_id}",
                rule_id=rule_id,
                title=f"{rdef.title} ({total_count} ocorrência(s))",
                description=f"{rdef.description} Detectadas {total_count} ocorrência(s) estruturais.",
                category=rdef.category,
                severity=rdef.default_severity,
                confidence=rdef.default_confidence,
                status="Confirmed",
                evidence=evs[:40],
                affected_projects=sorted(projs),
                affected_project_ids=sorted(pids),
                impact=rdef.message,
                recommendation=rdef.investigation_guidance,
                effort_estimate=estimate_rule_effort(
                    total_count,
                    len(projs),
                    rdef.default_severity,
                    rdef.default_confidence,
                    rule_id=rule_id,
                    distinct_files=distinct_files,
                    effort_profile=rdef.effort_profile,
                ),
                origin_component="core.code_quality",
                origin_dimension="core",
            )
        )

    _emit("QUAL-HIGH-CYCLOMATIC-COMPLEXITY", summary.high_complexity_count, evs_cc)
    _emit("QUAL-DEEP-NESTING-DEPTH", summary.deep_nesting_count, evs_nest)
    _emit("QUAL-OVERSIZED-FUNCTION", summary.oversized_function_count, evs_long)
    _emit("QUAL-GOD-CLASS-SURFACE", summary.god_class_count, evs_god)

    hotspots.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3].lower()))
    tables = [
        {
            "title": "Indicadores de Qualidade & Manutenibilidade",
            "headers": ["Regra", "Dimensão Principal", "Indicador", "Impacto (Manutenção vs. Performance)", "Ocorrências"],
            "rows": [
                [
                    "QUAL-HIGH-CYCLOMATIC-COMPLEXITY",
                    "Manutenibilidade & Testabilidade",
                    f"Complexidade ciclomática >= {CYCLOMATIC_THRESHOLD}",
                    "Manutenção/testes (risco de regressão); performance apenas se em hot path (branch misprediction).",
                    str(summary.high_complexity_count),
                ],
                [
                    "QUAL-DEEP-NESTING-DEPTH",
                    "Manutenibilidade & Legibilidade",
                    f"Aninhamento de controle >= {NESTING_THRESHOLD}",
                    "Manutenção/RAII (dificulta rastrear liberações/locks e facilita vazamentos).",
                    str(summary.deep_nesting_count),
                ],
                [
                    "QUAL-OVERSIZED-FUNCTION",
                    "Manutenibilidade & Performance (I-Cache)",
                    f"Funções longas >= {FUNCTION_LINES_THRESHOLD} linhas",
                    "Manutenção + performance indireta (dificulta inlining e aumenta pressão no cache de instruções).",
                    str(summary.oversized_function_count),
                ],
                [
                    "QUAL-GOD-CLASS-SURFACE",
                    "Arquitetura, Compilação & Cache (D-Cache)",
                    f"Classes extensas (>= {GOD_CLASS_METHODS_THRESHOLD} métodos ou >= {GOD_CLASS_FIELDS_THRESHOLD} campos)",
                    "Arquitetura/acoplamento + tempo de compilação (fan-in) e localidade de dados (sizeof / D-cache).",
                    str(summary.god_class_count),
                ],
            ],
        }
    ]
    if hotspots:
        tables.append(
            {
                "title": "Top Funções Mais Complexas (Hotspots de Refatoração)",
                "headers": ["Função", "CC", "Aninhamento", "Linhas", "Linha Inicial"],
                "rows": [
                    [name, str(cc), str(nest), str(lines), str(ln)]
                    for cc, nest, lines, name, _p, ln in hotspots[:10]
                ],
            }
        )

    consolidator.add_section(
        ComponentSection(
            component_id="core.code_quality",
            dimension="core",
            display_name="Qualidade de Código & Complexidade",
            summary=(
                f"{summary.functions_measured} função(ões) e {summary.classes_measured} classe(s) medidas | "
                f"CC média: {summary.avg_cyclomatic} (máx: {summary.max_cyclomatic}) | "
                f"Aninhamento máx: {summary.max_nesting} | Alertas: {sum(summary.counts_by_rule.values())}."
            ),
            detected=True,
            metrics={
                "functions_measured": summary.functions_measured,
                "classes_measured": summary.classes_measured,
                "avg_cyclomatic": summary.avg_cyclomatic,
                "max_cyclomatic": summary.max_cyclomatic,
                "max_nesting": summary.max_nesting,
                "high_complexity_count": summary.high_complexity_count,
                "deep_nesting_count": summary.deep_nesting_count,
                "oversized_function_count": summary.oversized_function_count,
                "god_class_count": summary.god_class_count,
            },
            tables=tables,
            observed_facts=[
                f"Total de definições de funções medidas via AST: {summary.functions_measured} (CC média {summary.avg_cyclomatic}, pico {summary.max_cyclomatic}).",
                f"Classes/structs avaliadas: {summary.classes_measured} ({summary.god_class_count} acima do limiar monolítico).",
            ],
            recommendations=[
                "Refatorar primeiro funções com CC alta que também apareçam no topo de Risco de Compilação/Blast Radius.",
                "Aplicar guard clauses e extração de sub-funções antes de migrar ownership de ponteiros ou ABI.",
            ],
            limitations=[
                "Complexidade calculada sobre AST sem expansão de macros que introduzam ramificações ocultas.",
            ],
        )
    )

    context.shared_artifacts["code_quality_summary"] = summary
    return summary
