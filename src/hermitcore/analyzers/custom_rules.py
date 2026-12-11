"""Compilation and evaluation of external JSON rule packs and user-defined custom lexical rules.

Pipeline role (Stage 4 — Lexical Evaluation):
- Runs enabled lexical rules (`regex_code` / `regex_raw`) loaded from external JSON rule packs
  (`config.external_rule_files` / `config.external_rule_dirs`) via `LoadedCatalog`.
- Validates, compiles, and runs inline user-defined regex rules (`config.custom_rules`).
- Both paths reuse the exact same sanitized `LexicalScanArtifacts` and `evaluate_lexical_rules`
  pipeline used by built-in language modules.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.rules import RuleDefinition

_DEFAULT_C_FAMILY_EXTENSIONS: tuple[str, ...] = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
)


def compile_custom_rule_definitions(
    raw_rules: list[dict[str, Any]],
    logger: logging.Logger,
) -> list[RuleDefinition]:
    """Validate and translate raw custom-rule dicts into `RuleDefinition` instances."""
    custom_defs: list[RuleDefinition] = []
    for raw_cr in raw_rules:
        if not isinstance(raw_cr, dict) or not raw_cr.get("enabled", True):
            continue
        rid = str(raw_cr.get("rule_id", "")).strip()
        pat = str(raw_cr.get("pattern", "")).strip()
        if not rid or not pat:
            continue
        try:
            re.compile(pat, re.MULTILINE)
        except re.error:
            logger.warning("Skipping invalid custom rule regex for '%s'.", rid)
            continue

        sev = str(raw_cr.get("severity", "Medium"))
        if sev not in VALID_SEVERITIES:
            sev = "Medium"

        exts_raw = raw_cr.get("applicable_extensions") or _DEFAULT_C_FAMILY_EXTENSIONS
        exts = tuple(str(x).strip().lower() for x in exts_raw if str(x).strip())

        custom_defs.append(
            RuleDefinition(
                rule_id=rid,
                title=str(raw_cr.get("title") or rid),
                description=str(
                    raw_cr.get("why_problem")
                    or raw_cr.get("description")
                    or "Regra customizada definida pelo usuário."
                ),
                category=str(raw_cr.get("category") or "cpp_compatibility"),
                default_severity=sev,
                default_confidence="Medium",
                applicable_extensions=exts,
                detection_method="regex_code" if raw_cr.get("detection_method") != "regex_raw" else "regex_raw",
                pattern=pat,
                message=str(raw_cr.get("message") or raw_cr.get("title") or rid),
                investigation_guidance=str(
                    raw_cr.get("recommendation") or "Revisar ocorrência conforme regra customizada."
                ),
                false_positives=str(
                    raw_cr.get("false_positives") or "Validar contexto da regra customizada."
                ),
                validation_status="custom",
            )
        )
    return custom_defs


def run_custom_lexical_rules(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
) -> int:
    """Evaluate external JSON rule-pack lexical rules and inline user-defined custom lexical rules."""
    c_art = context.shared_artifacts.get("c_family_lexical")
    if not isinstance(c_art, LexicalScanArtifacts) or not c_art.scanned_files:
        return 0

    total_rules = 0

    external_getter = getattr(context.catalog, "external_lexical_rules", None)
    external_rules = external_getter() if callable(external_getter) else ()
    if external_rules:
        evaluate_lexical_rules(
            files=c_art.scanned_files,
            rules=external_rules,
            artifacts=c_art,
            context=context,
            consolidator=consolidator,
            origin_component="external_rule_pack",
            origin_dimension="core",
            limitations_note="Regra lexical carregada de arquivo/diretório externo de regras JSON.",
        )
        total_rules += len(external_rules)

    if context.config.custom_rules:
        custom_defs = compile_custom_rule_definitions(context.config.custom_rules, context.logger)
        if custom_defs:
            consolidator.register_rules(custom_defs)
            evaluate_lexical_rules(
                files=c_art.scanned_files,
                rules=custom_defs,
                artifacts=c_art,
                context=context,
                consolidator=consolidator,
                origin_component="custom_rules",
                origin_dimension="core",
                limitations_note="Regra lexical customizada definida pelo usuário via Editor Seguro de Regras.",
            )
            total_rules += len(custom_defs)

    return total_rules
