"""Segregated service for rule catalog inspection, overrides, and custom rule persistence."""

from __future__ import annotations

from hermitcore.core.registry import build_default_registry
import re
from typing import Any

from hermitcore import __tool_name__, __version__
from hermitcore.config import VALID_MIGRATION_MODES
from hermitcore.core.registry import ComponentRegistry
from hermitcore.history import load_preferences, save_preferences
from hermitcore.languages.common.standards import LANGUAGE_STANDARD_TIMELINES
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.plugins.misra_iso.plugin import VALID_MISRA_PROFILES
from hermitcore.plugins.qt.plugin import QT_STRATEGY_LABELS, VALID_QT_STRATEGIES
from hermitcore.rules.explanations import get_rule_explanation
from hermitcore.service.contracts import CatalogInfoDTO, RuleCatalogEntryDTO
from hermitcore.session_log import get_active_session
from hermitcore.themes import list_theme_entries

class RuleCatalogService:
    """Service managing built-in rule definitions, overrides, and custom lexical rules."""

    def __init__(self, registry: ComponentRegistry | None = None) -> None:
        self._registry = registry or build_default_registry()

    def get_catalog_info(self) -> CatalogInfoDTO:
        return CatalogInfoDTO(
            tool_name=__tool_name__,
            tool_version=__version__,
            languages=[
                {
                    "id": m.language_id,
                    "component_id": m.component_id,
                    "display_name": m.display_name,
                }
                for m in self._registry.language_modules
            ],
            plugins=[
                {
                    "id": p.component_id,
                    "display_name": p.display_name,
                    "supported_languages": list(p.supported_languages),
                }
                for p in self._registry.technology_plugins
            ],
            build_systems=[
                {"id": b.component_id, "display_name": b.display_name}
                for b in self._registry.build_integrations
            ],
            platforms=[
                {"id": a.component_id, "display_name": a.display_name}
                for a in self._registry.platform_analyzers
            ],
            standards_by_language={
                lang: [spec.canonical for spec in specs]
                for lang, specs in LANGUAGE_STANDARD_TIMELINES.items()
            },
            migration_modes=list(VALID_MIGRATION_MODES),
            qt_strategies=list(VALID_QT_STRATEGIES),
            qt_strategy_labels=dict(QT_STRATEGY_LABELS),
            misra_profiles=list(VALID_MISRA_PROFILES),
            pdf_modes=["all", "dossier", "individual"],
            pdf_views=["full", "executive", "technical"],
            themes=[entry.to_dict() for entry in list_theme_entries()],
        )

    def _origin_label(self, rule_id: str, category: str, origin_hint: str) -> str:
        rid = rule_id.upper()
        cat = category.lower()
        if rid.startswith("CUSTOM-"):
            return "Customizada"
        if rid.startswith("MISRA-") or rid.startswith("ISO-CERT-") or "misra" in cat:
            return "MISRA / ISO CERT"
        if rid.startswith("X64-") or "x64" in cat:
            return "Portabilidade x64"
        if rid.startswith("C-") or rid.startswith("C11-") or rid.startswith("C23-") or cat.startswith("c_"):
            return "Linguagem C"
        if rid.startswith("CPP") or cat.startswith("cpp"):
            return "Linguagem C++"
        if rid.startswith("BUILD-") or rid.startswith("PROJ-") or "build" in cat or "inventory" in cat:
            return "Build & Projeto"
        if rid.startswith("INC-") or "include" in cat:
            return "Includes"
        if rid.startswith("PP-") or "preprocessor" in cat:
            return "Pré-processador"
        if rid.startswith("COMP-") or "compiler_compat" in cat:
            return "Compiladores"
        if rid.startswith("QT-") or "qt" in cat:
            return "Plugin Qt"
        if rid.startswith("BOOST-") or "boost" in cat:
            return "Plugin Boost"
        if rid.startswith("CODEJOCK-") or "codejock" in cat:
            return "Plugin Codejock"
        if rid.startswith("AST-") or "ast_declarations" in cat:
            return "AST & Declarações"
        if rid.startswith("ABI-") or "abi_dependencies" in cat:
            return "Dependências & ABI"
        if rid.startswith("QUAL-") or "code_quality" in cat:
            return "Qualidade de Código"
        if rid.startswith("SEC-") or "security_cwe" in cat:
            return "Segurança (CWE)"
        if rid.startswith("ADA-") or "ada" in cat:
            return "Linguagem Ada"
        return origin_hint or "Core"

    def list_rule_definitions(self) -> list[RuleCatalogEntryDTO]:
        """Collect all built-in (unified JSON catalog) + custom user rules with safe override state and explanations."""
        from hermitcore.rules import list_all_builtin_rules

        prefs = load_preferences()
        overrides = prefs.rule_overrides or {}

        entries: list[RuleCatalogEntryDTO] = []
        for rdef in sorted(list_all_builtin_rules(), key=lambda r: r.rule_id):
            rid = rdef.rule_id
            ov = overrides.get(rid, {}) if isinstance(overrides.get(rid), dict) else {}
            enabled = bool(ov.get("enabled", True))
            sev_ov = str(ov.get("severity_override") or "").strip()
            eff_sev = sev_ov if sev_ov in VALID_SEVERITIES else rdef.default_severity
            disp_name = str(ov.get("display_name") or "").strip() or rdef.title
            just = str(ov.get("justification") or "").strip()
            expl = get_rule_explanation(
                rid,
                fallback_impact=rdef.description,
                fallback_recommendation=rdef.investigation_guidance,
            )
            why_ov = str(ov.get("why_problem") or "").strip()
            rec_ov = str(ov.get("recommendation") or "").strip()
            eff_why = why_ov or expl.why_problem
            eff_rec = rec_ov or rdef.investigation_guidance
            is_mod = (
                (not enabled)
                or (eff_sev != rdef.default_severity)
                or (disp_name != rdef.title)
                or bool(just)
                or (bool(why_ov) and why_ov != expl.why_problem)
                or (bool(rec_ov) and rec_ov != rdef.investigation_guidance)
            )
            entries.append(
                RuleCatalogEntryDTO(
                    rule_id=rid,
                    display_name=disp_name,
                    default_title=rdef.title,
                    category=rdef.category,
                    origin=rdef.origin_label or self._origin_label(rid, rdef.category, "Core"),
                    default_severity=rdef.default_severity,
                    effective_severity=eff_sev,
                    enabled=enabled,
                    justification=just,
                    standard_ref=expl.standard_ref,
                    why_problem=eff_why,
                    recommendation=eff_rec,
                    pattern=rdef.pattern or "",
                    applicable_extensions=list(rdef.applicable_extensions),
                    is_custom=False,
                    is_modified=is_mod,
                )
            )

        for cr in prefs.custom_rules or []:
            if not isinstance(cr, dict):
                continue
            rid = str(cr.get("rule_id") or "").strip()
            if not rid:
                continue
            ov = overrides.get(rid, {}) if isinstance(overrides.get(rid), dict) else {}
            sev_base = str(cr.get("severity") or "Medium")
            sev_ov = str(ov.get("severity_override") or "").strip()
            eff_sev = sev_ov if sev_ov in VALID_SEVERITIES else sev_base
            enabled = bool(ov.get("enabled", cr.get("enabled", True)))
            title = str(ov.get("display_name") or cr.get("title") or rid).strip()
            entries.append(
                RuleCatalogEntryDTO(
                    rule_id=rid,
                    display_name=title,
                    default_title=str(cr.get("title") or rid),
                    category=str(cr.get("category") or "cpp_compatibility"),
                    origin="Customizada",
                    default_severity=sev_base,
                    effective_severity=eff_sev,
                    enabled=enabled,
                    justification=str(ov.get("justification") or ""),
                    standard_ref="Regra Customizada do Usuário",
                    why_problem=str(cr.get("why_problem") or "Regra customizada definida pelo usuário."),
                    recommendation=str(cr.get("recommendation") or ""),
                    pattern=str(cr.get("pattern") or ""),
                    applicable_extensions=list(cr.get("applicable_extensions") or [".c", ".cpp", ".h", ".hpp"]),
                    is_custom=True,
                    is_modified=True,
                )
            )

        return entries

    def save_rule_override(
        self,
        rule_id: str,
        *,
        enabled: bool,
        severity_override: str = "",
        display_name: str = "",
        justification: str = "",
        why_problem: str = "",
        recommendation: str = "",
    ) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        from hermitcore.rules import get_builtin_rule

        rid = (rule_id or "").strip()
        if not rid:
            return (False, "ID da regra inválido.", self.list_rule_definitions())
        sev = (severity_override or "").strip()
        if sev and sev not in VALID_SEVERITIES:
            return (False, f"Severidade inválida: {sev}.", self.list_rule_definitions())
        clean_name = (display_name or "").strip()
        if len(clean_name) > 160:
            return (False, "O nome da regra deve ter no máximo 160 caracteres.", self.list_rule_definitions())
        clean_why = (why_problem or "").strip()[:800]
        clean_rec = (recommendation or "").strip()[:400]

        prefs = load_preferences()
        # Look up default metadata so returning to default cleanly removes redundant override
        current_rules = {r.rule_id: r for r in self.list_rule_definitions()}
        base = current_rules.get(rid)
        builtin_def = get_builtin_rule(rid)
        default_why = ""
        default_rec = ""
        if builtin_def is not None:
            default_expl = get_rule_explanation(
                rid,
                fallback_impact=builtin_def.description,
                fallback_recommendation=builtin_def.investigation_guidance,
            )
            default_why = default_expl.why_problem
            default_rec = builtin_def.investigation_guidance

        eff_why_ov = "" if (not clean_why or clean_why == default_why) else clean_why
        eff_rec_ov = "" if (not clean_rec or clean_rec == default_rec) else clean_rec

        is_default = (
            base is not None
            and not base.is_custom
            and enabled is True
            and (not sev or sev == base.default_severity)
            and (not clean_name or clean_name == base.default_title)
            and not justification.strip()
            and not eff_why_ov
            and not eff_rec_ov
        )
        if is_default:
            prefs.rule_overrides.pop(rid, None)
        else:
            prefs.rule_overrides[rid] = {
                "enabled": bool(enabled),
                "severity_override": "" if (base and sev == base.default_severity) else sev,
                "display_name": "" if (base and clean_name == base.default_title) else clean_name,
                "justification": justification.strip()[:400],
                "why_problem": eff_why_ov,
                "recommendation": eff_rec_ov,
            }
        # Keep custom rule's own enabled flag in sync so orchestrator respects re-enabling/disabling cleanly
        if base is not None and base.is_custom:
            for cr in prefs.custom_rules or []:
                if isinstance(cr, dict) and str(cr.get("rule_id", "")).strip().upper() == rid.upper():
                    cr["enabled"] = bool(enabled)
        save_preferences(prefs)
        get_active_session().log_activity(
            "rules.override",
            details={"rule_id": rid, "enabled": bool(enabled), "severity_override": sev or "default"},
        )
        return (True, f"Regra '{rid}' atualizada.", self.list_rule_definitions())

    def reset_rule_override(self, rule_id: str | None = None) -> list[RuleCatalogEntryDTO]:
        prefs = load_preferences()
        if rule_id is None:
            prefs.rule_overrides.clear()
        else:
            prefs.rule_overrides.pop(rule_id.strip(), None)
        save_preferences(prefs)
        get_active_session().log_activity(
            "rules.reset",
            details={"rule_id": rule_id.strip() if rule_id else "ALL"},
        )
        return self.list_rule_definitions()

    def save_custom_rule(self, rule_data: dict[str, Any]) -> tuple[bool, str, list[RuleCatalogEntryDTO]]:
        """Safely validate and save a user-defined lexical rule into the unified JSON config."""
        rid = str(rule_data.get("rule_id") or "").strip().upper()
        if not rid:
            return (False, "Informe um ID único para a regra (ex.: CUSTOM-NO-BAN-API).", self.list_rule_definitions())
        if not rid.startswith("CUSTOM-"):
            rid = f"CUSTOM-{rid}"
        if not re.fullmatch(r"[A-Z0-9][A-Z0-9._-]{2,48}", rid):
            return (False, "O ID da regra deve conter apenas letras maiúsculas, números, '-', '_' ou '.'.", self.list_rule_definitions())

        title = str(rule_data.get("title") or "").strip()
        if len(title) < 3:
            return (False, "Informe um nome descritivo com pelo menos 3 caracteres.", self.list_rule_definitions())

        pat = str(rule_data.get("pattern") or "").strip()
        if not pat:
            return (False, "Informe o padrão regex para detecção.", self.list_rule_definitions())
        if len(pat) > 500:
            return (False, "O padrão regex excede o limite seguro de 500 caracteres.", self.list_rule_definitions())
        try:
            re.compile(pat, re.MULTILINE)
        except re.error as exc:
            return (False, f"Regex inválida: {exc}", self.list_rule_definitions())

        sev = str(rule_data.get("severity") or "Medium").strip()
        if sev not in VALID_SEVERITIES:
            return (False, f"Severidade inválida: {sev}.", self.list_rule_definitions())

        exts_raw = rule_data.get("applicable_extensions") or [".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"]
        if isinstance(exts_raw, str):
            exts = [x.strip().lower() for x in exts_raw.split(",") if x.strip()]
        else:
            exts = [str(x).strip().lower() for x in exts_raw if str(x).strip()]
        exts = [x if x.startswith(".") else f".{x}" for x in exts]
        if not exts:
            exts = [".c", ".cpp", ".h", ".hpp"]

        prefs = load_preferences()
        cleaned = {
            "rule_id": rid,
            "title": title[:160],
            "pattern": pat,
            "severity": sev,
            "category": str(rule_data.get("category") or "cpp_compatibility").strip(),
            "detection_method": "regex_raw" if rule_data.get("detection_method") == "regex_raw" else "regex_code",
            "applicable_extensions": exts,
            "why_problem": str(rule_data.get("why_problem") or "").strip()[:800],
            "recommendation": str(rule_data.get("recommendation") or "").strip()[:400],
            "enabled": bool(rule_data.get("enabled", True)),
        }
        prefs.custom_rules = [c for c in (prefs.custom_rules or []) if str(c.get("rule_id", "")).upper() != rid]
        prefs.custom_rules.append(cleaned)
        # Clear stale display_name/severity_override on this custom rule so edited fields take immediate effect
        just_txt = str(rule_data.get("justification") or "").strip()[:400]
        if just_txt:
            prefs.rule_overrides[rid] = {
                "enabled": bool(cleaned["enabled"]),
                "severity_override": "",
                "display_name": "",
                "justification": just_txt,
            }
        else:
            prefs.rule_overrides.pop(rid, None)
        save_preferences(prefs)
        get_active_session().log_activity(
            "rules.custom_save",
            details={"rule_id": rid, "severity": sev, "enabled": bool(cleaned["enabled"])},
        )
        return (True, f"Regra customizada '{rid}' salva.", self.list_rule_definitions())

    def delete_custom_rule(self, rule_id: str) -> list[RuleCatalogEntryDTO]:
        rid = (rule_id or "").strip().upper()
        prefs = load_preferences()
        prefs.custom_rules = [c for c in (prefs.custom_rules or []) if str(c.get("rule_id", "")).upper() != rid]
        prefs.rule_overrides.pop(rid, None)
        save_preferences(prefs)
        get_active_session().log_activity("rules.custom_delete", details={"rule_id": rid})
        return self.list_rule_definitions()
