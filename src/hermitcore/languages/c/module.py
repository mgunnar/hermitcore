"""Dedicated C language static analysis module (ISO C89/C99/C11/C17/C23 — distinct from C++)."""

from __future__ import annotations

from typing import Any

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.knowledge import load_knowledge
from hermitcore.languages.common.lexer import scan_c_family_workspace
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.languages.common.standards import (
    compute_upgrade_hops,
    get_standard_order,
    normalize_standard,
)
from hermitcore.models.audit import ComponentSection
from hermitcore.rules import RuleDefinition, get_rules_for_owner

C_ANALYTICAL_LIMITATION = (
    "Lexical and structural C analysis only: does not execute a full C preprocessor, "
    "macro expansion, or semantic AST/type-checker."
)

C_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("language.c")


def load_c_knowledge() -> dict[str, Any]:
    """Load centralized offline ISO C standard knowledge."""
    return load_knowledge("c_standards")


class CLanguageModule:
    """Language module dedicated strictly to C translation units and C headers (ISO C89..C23)."""

    component_id = "language.c"
    language_id = "c"
    display_name = "Linguagem C (ISO C)"

    def get_rules(self) -> list[RuleDefinition]:
        return list(C_RULES)

    def _effective_standards(self, context: AnalysisContext) -> tuple[str, str, int]:
        mig = context.migration_profile
        lcfg = context.language_settings("c")
        raw_src = str(lcfg.get("source_standard") or mig.source_standard or "auto")
        raw_tgt = str(lcfg.get("target_standard") or mig.target_standard or "c17")
        src_spec = normalize_standard("c", raw_src)
        tgt_spec = normalize_standard("c", raw_tgt) or normalize_standard("c", "c17")
        assert tgt_spec is not None
        return (src_spec.canonical if src_spec else "auto", tgt_spec.canonical, tgt_spec.order)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        artifacts = scan_c_family_workspace(context, consolidator)
        kb = load_c_knowledge()
        src_std, tgt_std, tgt_order = self._effective_standards(context)

        c_files = [
            df for df in artifacts.scanned_files if df.detected_language in ("c", "c_and_cpp")
        ]
        c_only_sources = [df for df in c_files if df.extension == ".c"]
        c_only_headers = [df for df in c_files if df.extension != ".c" and df.detected_language == "c"]
        shared_headers = [df for df in c_files if df.detected_language == "c_and_cpp"]
        ambiguous_headers = [
            df for df in artifacts.scanned_files if df.detected_language == "ambiguous_c_or_cpp"
        ]

        if not c_files:
            consolidator.add_section(
                ComponentSection(
                    component_id=self.component_id,
                    dimension="language",
                    display_name=self.display_name,
                    summary="Nenhum arquivo-fonte ou header exclusivamente C foi detectado neste workspace.",
                    detected=False,
                    metrics={
                        "c_source_files": 0,
                        "c_headers": 0,
                        "shared_c_cpp_headers": 0,
                        "ambiguous_headers": len(ambiguous_headers),
                    },
                    limitations=[C_ANALYTICAL_LIMITATION],
                    undetermined_items=[
                        f"{df.relative_path}: {df.language_uncertainty}" for df in ambiguous_headers[:20]
                    ],
                )
            )
            return

        # Filter standard-gated rules cleanly (e.g., C23 keywords only when targeting C23)
        rule_meta: dict[str, dict[str, Any]] = kb.get("iso_rule_references", {})
        active_rules: list[RuleDefinition] = []
        for r in C_RULES:
            b_in = str(rule_meta.get(r.rule_id, {}).get("breaking_in", ""))
            b_ord = get_standard_order("c", b_in, default_order=0)
            if r.rule_id == "C23-NEW-KEYWORDS" and b_ord and tgt_order < b_ord:
                continue
            active_rules.append(r)

        findings_count = evaluate_lexical_rules(
            files=c_files,
            rules=active_rules,
            artifacts=artifacts,
            context=context,
            consolidator=consolidator,
            origin_component=self.component_id,
            origin_dimension="language",
            limitations_note=C_ANALYTICAL_LIMITATION,
        )

        c_findings = consolidator.findings_for_component(self.component_id)
        hops = compute_upgrade_hops("c", None if src_std == "auto" else src_std, tgt_std)
        switches: dict[str, dict[str, str]] = kb.get("compiler_switches", {})
        hop_rows: list[list[str]] = []
        for h in hops:
            if h.order <= 1989:
                continue
            sw = switches.get(h.canonical, {})
            sw_txt = f"{sw.get('msvc', '-')} | {sw.get('gcc_clang', '-')}" if sw else "-"
            matching_ids = sorted(
                {
                    f.rule_id
                    for f in c_findings
                    if str(rule_meta.get(f.rule_id, {}).get("breaking_in", "")) == h.canonical
                }
            )
            hop_rows.append(
                [h.display, str(len(matching_ids)), ", ".join(matching_ids) or "Sem bloqueadores detectados", sw_txt]
            )

        tables: list[dict[str, Any]] = []
        if hop_rows:
            tables.append(
                {
                    "title": f"Matriz ISO C ({src_std} -> {tgt_std})",
                    "headers": ["Padrão ISO C", "Regras Acionadas", "IDs", "Flags (MSVC | GCC/Clang)"],
                    "rows": hop_rows,
                }
            )

        c_findings = consolidator.findings_for_component(self.component_id)
        sev_ord = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
        c_recs: list[str] = []
        if c_findings:
            for f in sorted(c_findings, key=lambda x: (-sev_ord.get(x.severity, 0), -len(x.evidence), x.rule_id))[:5]:
                c_recs.append(f"[{f.severity}] **{f.rule_id}** ({len(f.evidence)} ocorr.): {f.recommendation}")
        else:
            c_recs.append(
                f"Nenhum bloqueador ISO C foi encontrado nos {len(c_only_sources)} arquivo(s) `.c` para o alvo `{tgt_std}`."
            )

        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="language",
                display_name=self.display_name,
                summary=(
                    f"Analisados {len(c_only_sources)} arquivo(s) `.c`, {len(c_only_headers)} header(s) C "
                    f"e {len(shared_headers)} header(s) compartilhados C/C++ (trilha ISO C: `{src_std}` -> `{tgt_std}`); "
                    f"{findings_count} finding(s) de linguagem C."
                ),
                detected=True,
                metrics={
                    "c_source_files": len(c_only_sources),
                    "c_headers": len(c_only_headers),
                    "shared_c_cpp_headers": len(shared_headers),
                    "ambiguous_headers": len(ambiguous_headers),
                    "findings_emitted": findings_count,
                    "target_standard": tgt_std,
                },
                tables=tables,
                observed_facts=[
                    f"Arquivos `.c` analisados estritamente com regras ISO C ({len(active_rules)} regras ativas): {len(c_only_sources)}.",
                    f"Headers C dedicados: {len(c_only_headers)} | Headers compartilhados C/C++: {len(shared_headers)}.",
                ],
                recommendations=c_recs,
                limitations=[C_ANALYTICAL_LIMITATION],
                undetermined_items=[
                    f"{df.relative_path}: {df.language_uncertainty}" for df in ambiguous_headers[:20]
                ],
            )
        )
