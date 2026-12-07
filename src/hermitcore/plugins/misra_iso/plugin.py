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

MISRA_PROFILE_LABELS: dict[str, str] = {
    "all": "MISRA C:2012 (C) + MISRA C++:2023 (C++) + ISO/IEC CERT (C/C++)",
    "misra_c_2012": "MISRA C:2012 (foco em linguagem C)",
    "misra_cpp_2023": "MISRA C++:2023 (foco em linguagem C++)",
    "iso_cert": "ISO/IEC TS 17961 / SEI CERT C/C++",
}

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

        active_std_label = MISRA_PROFILE_LABELS.get(profile, profile)
        matrix_rows: list[list[str]] = []
        for rid, flist in sorted(by_rule.items()):
            meta = rules_meta.get(rid, {})
            occ = sum(len(f.evidence) for f in flist)
            projs = sorted({p for f in flist for p in f.affected_projects})
            lo, hi = sum_findings_hours(flist)
            langs_m = meta.get("languages", ["c", "cpp"])
            lang_scope = "C/C++" if ("c" in langs_m and "cpp" in langs_m) else ("C++" if "cpp" in langs_m else "C")
            std_name = str(meta.get("standard") or ("ISO/IEC CERT" if rid.startswith("ISO-CERT-") else "MISRA"))
            matrix_rows.append(
                [
                    rid,
                    f"{std_name} ({lang_scope})",
                    str(meta.get("official_ref", std_name)),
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
                    f"Perfil ativo `{profile}` [{active_std_label}] avaliado em {len(c_family_files)} arquivo(s) "
                    f"({len(c_files)} C, {len(cpp_files)} C++/headers): "
                    f"{len(own_findings)} finding(s) em {len(by_rule)} regra(s) "
                    f"(estimativa total de remediação: {format_hours_range(tot_lo, tot_hi)})."
                ),
                detected=True,
                metrics={
                    "profile": profile,
                    "active_standards_label": active_std_label,
                    "files_checked": len(c_family_files),
                    "c_files_checked": len(c_files),
                    "cpp_files_checked": len(cpp_files),
                    "rules_triggered": len(by_rule),
                    "findings_emitted": len(own_findings),
                    "estimated_hours_min": tot_lo,
                    "estimated_hours_max": tot_hi,
                },
                tables=[
                    {
                        "title": f"Matriz de Conformidade MISRA C/C++ & ISO CERT — Perfil `{profile}` ({active_std_label})",
                        "headers": ["Regra", "Norma / Escopo", "Referência Oficial", "Categoria", "Ocorrências", "Projetos", "Horas Est."],
                        "rows": matrix_rows,
                    }
                ],
                observed_facts=[
                    f"Normas ativas nesta execução (perfil `{profile}`): {active_std_label}.",
                    f"Escopo analisado: {len(c_files)} arquivo(s) C e {len(cpp_files)} arquivo(s) C++/headers compartilhados (total {len(c_family_files)}).",
                    "Regras `MISRA-C-*` verificam construções de C (MISRA C:2012) com equivalentes mapeados em MISRA C++:2023 quando aplicáveis a C++; regras `MISRA-CPP-*` aplicam-se exclusivamente a C++.",
                    f"Estimativa agregada indicativa de remediação MISRA/ISO: {format_hours_range(tot_lo, tot_hi)}.",
                ],
                recommendations=[
                    "Se desejar restringir a auditoria a uma única norma, selecione `misra_cpp_2023` (apenas C++), `misra_c_2012` (apenas C) ou `iso_cert` (apenas CERT) no perfil MISRA/ISO antes do scan.",
                    "Priorizar regras `Required` com impacto direto de segurança (`setjmp`/`longjmp`, `system()`/`abort()`, `atoi()` sem validação e funções não-reentrantes).",
                    "Registrar desvios formalmente justificados (MISRA deviation records) apenas para código de baixo nível/FFI inevitável.",
                    "Para desativar esta camada em projetos não-críticos, utilize `--disable-plugin misra_iso` ou o seletor na GUI.",
                ],
                limitations=[MISRA_LIMITATION],
            )
        )
