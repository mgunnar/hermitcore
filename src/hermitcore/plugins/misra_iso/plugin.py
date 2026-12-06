"""Modular MISRA C:2012, MISRA C++:2023, and ISO/IEC TS 17961 (CERT C/C++) static compliance plugin.

Configurable via `[plugins.misra_iso]` (`profile = "all" | "misra_c_2012" | "misra_cpp_2023" | "iso_cert"`),
and cleanly toggleable via `--enable-plugin` / `--disable-plugin misra_iso`.
"""

from __future__ import annotations

from typing import Any

from hermitcore.analyzers.effort import format_hours_range, sum_findings_hours
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.knowledge import load_knowledge
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.models.audit import ComponentSection
from hermitcore.rules import RuleDefinition, get_rules_for_owner

VALID_MISRA_PROFILES = ("all", "misra_c_2012", "misra_cpp_2023", "iso_cert")

MISRA_LIMITATION = (
    "Lexical static compliance screening for MISRA C:2012 / MISRA C++:2023 / ISO CERT C/C++: "
    "does not perform full semantic AST/control-flow/data-flow proof and does not replace a certified MISRA checker."
)

MISRA_ISO_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("plugin.misra_iso")


def load_misra_iso_knowledge() -> dict[str, Any]:
    """Load centralized offline MISRA C:2012 / MISRA C++:2023 / ISO CERT metadata."""
    return load_knowledge("misra_iso")


class MisraIsoPlugin:
    """Modular compliance plugin for MISRA C:2012, MISRA C++:2023, and ISO/IEC CERT C/C++."""

    component_id = "misra_iso"
    display_name = "MISRA C/C++ & ISO CERT"
    supported_languages = ("c", "cpp")

    def get_rules(self) -> list[RuleDefinition]:
        return list(MISRA_ISO_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        kb = load_misra_iso_knowledge()
        rules_meta: dict[str, dict[str, Any]] = kb.get("rules_metadata", {})

        plugin_cfg = context.plugin_settings("misra_iso")
        profile = str(plugin_cfg.get("profile", "all")).strip().lower()
        if profile not in VALID_MISRA_PROFILES:
            profile = "all"

        artifacts: LexicalScanArtifacts = context.shared_artifacts.get(
            "c_family_lexical", LexicalScanArtifacts()
        )
        c_family_files = list(artifacts.scanned_files)
        if not c_family_files:
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.misra_iso",
                    dimension="technology_plugin",
                    display_name=self.display_name,
                    summary="Nenhum arquivo C/C++ disponível para verificação MISRA/ISO CERT neste workspace.",
                    detected=False,
                    metrics={"profile": profile, "findings_emitted": 0},
                    limitations=[MISRA_LIMITATION],
                )
            )
            return

        # Select rules matching active profile
        c_rules: list[RuleDefinition] = []
        cpp_rules: list[RuleDefinition] = []
        for rule in MISRA_ISO_RULES:
            meta = rules_meta.get(rule.rule_id, {})
            profs = meta.get("profiles", ["all"])
            if profile != "all" and profile not in profs:
                continue
            langs = meta.get("languages", ["c", "cpp"])
            if "c" in langs:
                c_rules.append(rule)
            if "cpp" in langs:
                cpp_rules.append(rule)

        c_files = [df for df in c_family_files if df.detected_language == "c"]
        cpp_files = [
            df for df in c_family_files if df.detected_language in ("cpp", "c_and_cpp", "ambiguous_c_or_cpp")
        ]

        emitted = 0
        if c_files and c_rules:
            emitted += evaluate_lexical_rules(
                files=c_files,
                rules=c_rules,
                artifacts=artifacts,
                context=context,
                consolidator=consolidator,
                origin_component="plugin.misra_iso",
                origin_dimension="technology_plugin",
                limitations_note=MISRA_LIMITATION,
            )
        if cpp_files and cpp_rules:
            emitted += evaluate_lexical_rules(
                files=cpp_files,
                rules=cpp_rules,
                artifacts=artifacts,
                context=context,
                consolidator=consolidator,
                origin_component="plugin.misra_iso",
                origin_dimension="technology_plugin",
                limitations_note=MISRA_LIMITATION,
            )

        own_findings = consolidator.findings_for_component("plugin.misra_iso")
        if not own_findings:
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.misra_iso",
                    dimension="technology_plugin",
                    display_name=self.display_name,
                    summary=(
                        f"Verificação MISRA/ISO CERT (perfil `{profile}`) concluída em "
                        f"{len(c_family_files)} arquivo(s) C/C++ sem desvios lexicais detectados."
                    ),
                    detected=False,
                    metrics={"profile": profile, "files_checked": len(c_family_files), "findings_emitted": 0},
                    limitations=[MISRA_LIMITATION],
                )
            )
            return

        # Group compliance matrix by rule_id
        by_rule: dict[str, list[Any]] = {}
        for f in own_findings:
            by_rule.setdefault(f.rule_id, []).append(f)

        matrix_rows: list[list[str]] = []
        for rid, flist in sorted(by_rule.items()):
            meta = rules_meta.get(rid, {})
            occ = sum(len(f.evidence) for f in flist)
            projs = sorted({p for f in flist for p in f.affected_projects})
            lo, hi = sum_findings_hours(flist)
            matrix_rows.append(
                [
                    rid,
                    str(meta.get("official_ref", meta.get("standard", "MISRA/ISO"))),
                    str(meta.get("obligation", "Required")),
                    str(occ),
                    ", ".join(projs[:4]) or "global",
                    format_hours_range(lo, hi),
                ]
            )

        tot_lo, tot_hi = sum_findings_hours(own_findings)
        consolidator.add_section(
            ComponentSection(
                component_id="plugin.misra_iso",
                dimension="technology_plugin",
                display_name=self.display_name,
                summary=(
                    f"Perfil `{profile}` avaliado em {len(c_family_files)} arquivo(s) C/C++: "
                    f"{len(own_findings)} finding(s) em {len(by_rule)} regra(s) MISRA/ISO CERT "
                    f"(estimativa total de remediação: {format_hours_range(tot_lo, tot_hi)})."
                ),
                detected=True,
                metrics={
                    "profile": profile,
                    "files_checked": len(c_family_files),
                    "rules_triggered": len(by_rule),
                    "findings_emitted": len(own_findings),
                    "estimated_hours_min": tot_lo,
                    "estimated_hours_max": tot_hi,
                },
                tables=[
                    {
                        "title": f"Matriz de Conformidade MISRA C/C++ & ISO CERT (Perfil: {profile})",
                        "headers": ["Regra", "Referência Oficial", "Categoria", "Ocorrências", "Projetos", "Horas Est."],
                        "rows": matrix_rows,
                    }
                ],
                observed_facts=[
                    f"Arquivos C/C++ inspecionados sob perfil `{profile}`: {len(c_family_files)}.",
                    f"Estimativa agregada indicativa de remediação MISRA/ISO: {format_hours_range(tot_lo, tot_hi)}.",
                ],
                recommendations=[
                    "Priorizar regras `Required` com impacto direto de segurança (`setjmp`/`longjmp`, `system()`/`abort()`, `atoi()` sem validação e funções não-reentrantes).",
                    "Registrar desvios formalmente justificados (MISRA deviation records) apenas para código de baixo nível/FFI inevitável.",
                    "Para desativar esta camada em projetos não-críticos, utilize `--disable-plugin misra_iso` ou o seletor na GUI.",
                ],
                limitations=[MISRA_LIMITATION],
            )
        )
