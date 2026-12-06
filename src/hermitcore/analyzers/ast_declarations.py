"""Wave 2: AST Declaration & Definition Analyzer (tree-sitter optional offline engine + stdlib fallback).

Detects semantic C/C++ declaration/definition risks without executing any compiler:
- AST-VIRTUAL-DTOR-MISSING: polymorphic class lacking virtual destructor
- AST-RULE-OF-THREE-FIVE: incomplete user-declared special member functions
- AST-MISSING-OVERRIDE: virtual method in derived class missing override/final
- AST-HEADER-NON-INLINE-DEF: non-inline free function definition in header (ODR risk)
- AST-IMPLICIT-SINGLE-ARG-CTOR: single-argument constructor without explicit
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.ast_engine import AstFileModel, get_ast_engine_name, parse_c_family_ast
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.safe_paths import canonical_key

WAVE2_AST_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("core.ast_declarations")

_HEADER_EXTENSIONS = frozenset({".h", ".hh", ".hpp", ".hxx"})


@dataclass
class AstDeclarationsSummary:
    """Aggregated Wave 2 AST Declaration/Definition metrics."""

    engine_used: str = "stdlib_fallback"
    files_parsed: int = 0
    classes_analyzed: int = 0
    free_functions_analyzed: int = 0
    parse_errors: int = 0
    virtual_dtor_missing_count: int = 0
    rule_of_three_five_count: int = 0
    missing_override_count: int = 0
    header_non_inline_def_count: int = 0
    implicit_ctor_count: int = 0
    counts_by_rule: dict[str, int] = field(default_factory=dict)


def build_workspace_ast_models(
    context: AnalysisContext,
    c_artifacts: LexicalScanArtifacts,
    *,
    force_fallback: bool = False,
) -> dict[str, AstFileModel]:
    """Parse all scanned C/C++ files once and cache normalized AST models in `context.shared_artifacts`."""
    if not force_fallback:
        cached = context.shared_artifacts.get("ast_models_by_file")
        if isinstance(cached, dict) and cached:
            return cached

    models: dict[str, AstFileModel] = {}
    for df in c_artifacts.scanned_files:
        # Use comment-stripped text with preserved string literals (`extern "C"`) and exact line numbers.
        src_text = c_artifacts.raw_no_comments_by_file.get(df.path, "")
        if not src_text:
            continue
        ext = df.extension.lower() if df.extension else Path(df.path).suffix.lower()
        # Parse headers as C++ so both C structs/functions and C++ classes/methods are modeled accurately.
        lang = "c" if ext == ".c" else "cpp"
        models[df.path] = parse_c_family_ast(src_text, lang, df.path, force_fallback=force_fallback)

    if not force_fallback:
        context.shared_artifacts["ast_models_by_file"] = models
    return models


def _unqualified_name(type_name: str) -> str:
    return type_name.split("::")[-1].strip()


def run_ast_declarations_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_artifacts: LexicalScanArtifacts,
    *,
    force_fallback: bool = False,
) -> AstDeclarationsSummary:
    """Run Wave 2 AST declaration & definition checks across C/C++ workspace files."""
    consolidator.register_rules(WAVE2_AST_RULES)
    rules_by_id = {r.rule_id: r for r in WAVE2_AST_RULES}

    models = build_workspace_ast_models(context, c_artifacts, force_fallback=force_fallback)
    engine_used = get_ast_engine_name(force_fallback=force_fallback)
    summary = AstDeclarationsSummary(
        engine_used=engine_used,
        files_parsed=len(models),
    )

    if not models:
        context.shared_artifacts["ast_declarations_summary"] = summary
        return summary

    # Workspace-wide class index so derived classes inheriting a virtual dtor from a workspace base are not flagged.
    workspace_class_names: set[str] = set()
    classes_with_virtual_dtor: set[str] = set()
    for model in models.values():
        summary.parse_errors += model.parse_errors
        summary.classes_analyzed += len(model.classes)
        summary.free_functions_analyzed += len(model.free_functions)
        for cls in model.classes:
            workspace_class_names.add(cls.name)
            if any(m.is_destructor and (m.is_virtual or m.is_override) for m in cls.methods):
                classes_with_virtual_dtor.add(cls.name)

    evs_virtual_dtor: list[EvidenceItem] = []
    evs_rule35: list[EvidenceItem] = []
    evs_override: list[EvidenceItem] = []
    evs_header_odr: list[EvidenceItem] = []
    evs_implicit_ctor: list[EvidenceItem] = []

    for fpath, model in models.items():
        ext = Path(fpath).suffix.lower()
        is_header = ext in _HEADER_EXTENSIONS

        # 1. Class/Struct declaration checks
        for cls in model.classes:
            dtor = next((m for m in cls.methods if m.is_destructor), None)
            copy_ctor = next((m for m in cls.methods if m.is_copy_ctor), None)
            copy_assign = next((m for m in cls.methods if m.is_copy_assign), None)
            base_short = [_unqualified_name(b) for b in cls.base_classes]

            # 1a. AST-VIRTUAL-DTOR-MISSING
            has_virtual_method = any(m.is_virtual and not m.is_destructor for m in cls.methods)
            if has_virtual_method:
                has_own_vdtor = dtor is not None and (dtor.is_virtual or dtor.is_override)
                inherits_known_vdtor = any(b in classes_with_virtual_dtor for b in base_short)
                inherits_external_only = bool(base_short) and not any(b in workspace_class_names for b in base_short)
                # Flag if: no virtual dtor AND (root class, OR workspace base lacks vdtor, OR explicit non-virtual dtor)
                if not has_own_vdtor and not inherits_known_vdtor and (not inherits_external_only or dtor is not None):
                    summary.virtual_dtor_missing_count += 1
                    if len(evs_virtual_dtor) < 40:
                        dtor_note = "destrutor não-virtual declarado" if dtor is not None else "sem destrutor virtual"
                        evs_virtual_dtor.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=dtor.line if dtor is not None else cls.line,
                                snippet=f"{cls.kind} {cls.name} ({dtor_note})",
                                context=f"engine={model.engine}",
                            )
                        )

            # 1b. AST-RULE-OF-THREE-FIVE
            is_noncopyable_base = any("noncopyable" in b.lower() or "uncopyable" in b.lower() for b in base_short)
            if not is_noncopyable_base:
                custom_dtor = dtor is not None and not dtor.is_defaulted and not dtor.is_deleted
                custom_copy_ctor = copy_ctor is not None and not copy_ctor.is_defaulted and not copy_ctor.is_deleted
                custom_copy_assign = (
                    copy_assign is not None and not copy_assign.is_defaulted and not copy_assign.is_deleted
                )
                # Ignore pure abstract interfaces with no fields that only have an empty virtual destructor
                is_pure_interface_dtor = (
                    custom_dtor
                    and dtor is not None
                    and dtor.is_virtual
                    and not cls.fields
                    and any(m.is_pure_virtual for m in cls.methods)
                )
                has_custom_dtor_risk = custom_dtor and not is_pure_interface_dtor
                copy_explicitly_handled = (copy_ctor is not None) and (copy_assign is not None)

                violation_reason = ""
                ev_line = cls.line
                if has_custom_dtor_risk and not copy_explicitly_handled:
                    missing = []
                    if copy_ctor is None:
                        missing.append("construtor de cópia")
                    if copy_assign is None:
                        missing.append("operator=")
                    violation_reason = f"~{cls.name}() customizado sem {', '.join(missing)}"
                    ev_line = dtor.line if dtor is not None else cls.line
                elif custom_copy_ctor and copy_assign is None:
                    violation_reason = f"construtor de cópia customizado sem operator= em {cls.name}"
                    ev_line = copy_ctor.line if copy_ctor is not None else cls.line
                elif custom_copy_assign and copy_ctor is None:
                    violation_reason = f"operator= customizado sem construtor de cópia em {cls.name}"
                    ev_line = copy_assign.line if copy_assign is not None else cls.line

                if violation_reason:
                    summary.rule_of_three_five_count += 1
                    if len(evs_rule35) < 40:
                        evs_rule35.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=ev_line,
                                snippet=violation_reason,
                                context=f"engine={model.engine}",
                            )
                        )

            # 1c. AST-MISSING-OVERRIDE
            if cls.base_classes:
                for m in cls.methods:
                    if (
                        m.is_virtual
                        and not m.is_destructor
                        and not m.is_pure_virtual
                        and not m.is_override
                        and not m.is_final
                    ):
                        summary.missing_override_count += 1
                        if len(evs_override) < 40:
                            evs_override.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=m.line,
                                    snippet=f"{cls.name}::{m.name} — {m.signature_text[:100]}",
                                    context=f"bases={','.join(base_short[:3])}",
                                )
                            )

            # 1d. AST-IMPLICIT-SINGLE-ARG-CTOR
            for m in cls.methods:
                if (
                    m.is_constructor
                    and not m.is_copy_ctor
                    and not m.is_move_ctor
                    and not m.is_explicit
                    and not m.is_deleted
                    and m.required_param_count == 1
                ):
                    summary.implicit_ctor_count += 1
                    if len(evs_implicit_ctor) < 40:
                        evs_implicit_ctor.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=m.line,
                                snippet=f"{cls.name}: {m.signature_text[:100]}",
                                context=f"engine={model.engine}",
                            )
                        )

        # 2. Header ODR check (AST-HEADER-NON-INLINE-DEF)
        if is_header:
            for fn in model.free_functions:
                if (
                    fn.has_body
                    and not fn.is_inline
                    and not fn.is_static
                    and not fn.is_constexpr
                    and not fn.is_template
                    and fn.name != "main"
                ):
                    summary.header_non_inline_def_count += 1
                    if len(evs_header_odr) < 40:
                        evs_header_odr.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=fn.line,
                                snippet=f"{fn.return_type} {fn.name}{fn.params_text}".strip()[:120],
                                context=f"engine={model.engine}",
                            )
                        )

    summary.counts_by_rule = {
        "AST-VIRTUAL-DTOR-MISSING": summary.virtual_dtor_missing_count,
        "AST-RULE-OF-THREE-FIVE": summary.rule_of_three_five_count,
        "AST-MISSING-OVERRIDE": summary.missing_override_count,
        "AST-HEADER-NON-INLINE-DEF": summary.header_non_inline_def_count,
        "AST-IMPLICIT-SINGLE-ARG-CTOR": summary.implicit_ctor_count,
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
                description=f"{rdef.description} Detectadas {total_count} ocorrência(s) via AST ({engine_used}).",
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
                origin_component="core.ast_declarations",
                origin_dimension="core",
            )
        )

    _emit("AST-VIRTUAL-DTOR-MISSING", summary.virtual_dtor_missing_count, evs_virtual_dtor)
    _emit("AST-RULE-OF-THREE-FIVE", summary.rule_of_three_five_count, evs_rule35)
    _emit("AST-MISSING-OVERRIDE", summary.missing_override_count, evs_override)
    _emit("AST-HEADER-NON-INLINE-DEF", summary.header_non_inline_def_count, evs_header_odr)
    _emit("AST-IMPLICIT-SINGLE-ARG-CTOR", summary.implicit_ctor_count, evs_implicit_ctor)

    consolidator.add_section(
        ComponentSection(
            component_id="core.ast_declarations",
            dimension="core",
            display_name="AST & Análise de Declarações/Definições",
            summary=(
                f"Engine AST: {summary.engine_used} | {summary.files_parsed} arquivo(s) analisado(s), "
                f"{summary.classes_analyzed} classe(s)/struct(s) e {summary.free_functions_analyzed} função(ões) livre(s). "
                f"Sinais: {sum(summary.counts_by_rule.values())} ocorrência(s)."
            ),
            detected=True,
            metrics={
                "ast_engine": summary.engine_used,
                "files_parsed": summary.files_parsed,
                "classes_analyzed": summary.classes_analyzed,
                "free_functions_analyzed": summary.free_functions_analyzed,
                "parse_errors": summary.parse_errors,
                "virtual_dtor_missing_count": summary.virtual_dtor_missing_count,
                "rule_of_three_five_count": summary.rule_of_three_five_count,
                "missing_override_count": summary.missing_override_count,
                "header_non_inline_def_count": summary.header_non_inline_def_count,
                "implicit_ctor_count": summary.implicit_ctor_count,
            },
            tables=[
                {
                    "title": f"Resumo Estrutural AST (Engine: {summary.engine_used})",
                    "headers": ["Regra AST", "Descrição", "Ocorrências"],
                    "rows": [
                        ["AST-VIRTUAL-DTOR-MISSING", "Classe polimórfica sem destrutor virtual", str(summary.virtual_dtor_missing_count)],
                        ["AST-RULE-OF-THREE-FIVE", "Violação da Regra dos 3/5 (cópia/destrutor)", str(summary.rule_of_three_five_count)],
                        ["AST-MISSING-OVERRIDE", "Método virtual em derivada sem override/final", str(summary.missing_override_count)],
                        ["AST-HEADER-NON-INLINE-DEF", "Função livre não-inline definida em header (ODR)", str(summary.header_non_inline_def_count)],
                        ["AST-IMPLICIT-SINGLE-ARG-CTOR", "Construtor de 1 argumento sem explicit", str(summary.implicit_ctor_count)],
                    ],
                }
            ],
            observed_facts=[
                f"Engine AST ativa: `{summary.engine_used}` (100% offline, sem execução de compilador).",
                f"Total estrutural inspecionado: {summary.classes_analyzed} classe(s)/struct(s) e {summary.free_functions_analyzed} função(ões) livre(s) em {summary.files_parsed} arquivo(s).",
            ],
            recommendations=[
                "Corrigir primeiro definições não-inline em headers (`AST-HEADER-NON-INLINE-DEF`) e destrutores virtuais ausentes (`AST-VIRTUAL-DTOR-MISSING`).",
                "Adotar Regra do 0 (`std::unique_ptr`/`std::vector`) ou declarar `= delete` onde cópia não fizer sentido.",
            ],
            limitations=[
                "Análise AST tolerante a erros (`tree-sitter` / fallback stdlib) não expande macros de pré-processador complexas nem faz resolução completa de templates.",
            ],
        )
    )

    context.shared_artifacts["ast_declarations_summary"] = summary
    return summary
