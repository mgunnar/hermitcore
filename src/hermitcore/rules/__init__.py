"""Unified declarative Rule Registry loader (100% stdlib, explicit static manifest, cached).

Loads all domain JSON rule files under `hermitcore.rules` (core, languages, platform, plugins)
together with the centralized offline Knowledge Base (`hermitcore.knowledge`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

from hermitcore.config import AuditConfig
from hermitcore.knowledge import KNOWLEDGE_BASE_VERSION, load_combined_knowledge_base

CATALOG_VERSION = "2.0.0"
SCHEMA_VERSION = "2.0"

# Explicit static manifest of all embedded rule domain JSONs (preserves D-02 determinism & PyInstaller safety)
RULE_CATALOG_FILES: tuple[str, ...] = (
    # Core domains
    "core/build_configuration.json",
    "core/include_hygiene.json",
    "core/preprocessor_risk.json",
    "core/compiler_compatibility.json",
    "core/x64_portability.json",
    "core/ast_declarations.json",
    "core/abi_dependencies.json",
    "core/code_quality.json",
    "core/security_cwe.json",
    # Language domains
    "languages/cpp_legacy_98_14.json",
    "languages/cpp_modern_17_23.json",
    "languages/c_compatibility.json",
    "languages/ada.json",
    # Platform domains
    "platform/windows.json",
    # Plugin domains
    "plugins/boost.json",
    "plugins/codejock.json",
    "plugins/qt.json",
    "plugins/misra_c_2012.json",
    "plugins/misra_cpp_2023.json",
    "plugins/iso_cert.json",
)


@dataclass(frozen=True)
class RuleExplanation:
    """Detailed didactic rationale shown when inspecting a rule or clicking '+' inside a code highlight."""

    rule_id: str
    why_problem: str
    standard_ref: str = ""
    before_example: str = ""
    after_example: str = ""


@dataclass(frozen=True)
class RuleDefinition:
    """Declarative static analysis rule metadata (single source of truth)."""

    rule_id: str
    title: str
    description: str
    category: str
    default_severity: str
    default_confidence: str
    applicable_extensions: tuple[str, ...]
    detection_method: str
    pattern: str | None
    message: str
    investigation_guidance: str
    false_positives: str
    validation_status: str
    enabled: bool = True
    override_justification: str = ""
    owner_component: str = "core"
    origin_label: str = "Core"
    effort_profile: str = ""
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    explanation: RuleExplanation | None = None

    @property
    def effective_severity(self) -> str:
        return self.default_severity


@dataclass(frozen=True)
class LoadedCatalog:
    """Versioned ruleset and centralized offline knowledge base."""

    catalog_version: str
    schema_version: str
    knowledge_base_version: str
    rules: dict[str, RuleDefinition]
    knowledge_base: dict[str, Any]

    def is_enabled(self, rule_id: str) -> bool:
        rule = self.rules.get(rule_id)
        return bool(rule and rule.enabled)

    def get_rule(self, rule_id: str) -> RuleDefinition | None:
        return self.rules.get(rule_id)


def _parse_rule_entry(entry: dict[str, Any], default_owner: str) -> RuleDefinition:
    rid = str(entry["rule_id"]).strip()
    raw_expl = entry.get("explanation")
    expl: RuleExplanation | None = None
    if isinstance(raw_expl, dict) and raw_expl.get("why_problem"):
        expl = RuleExplanation(
            rule_id=rid,
            why_problem=str(raw_expl.get("why_problem", "")),
            standard_ref=str(raw_expl.get("standard_ref", "")),
            before_example=str(raw_expl.get("before_example", "")),
            after_example=str(raw_expl.get("after_example", "")),
        )
    return RuleDefinition(
        rule_id=rid,
        title=str(entry["title"]),
        description=str(entry["description"]),
        category=str(entry["category"]),
        default_severity=str(entry["default_severity"]),
        default_confidence=str(entry["default_confidence"]),
        applicable_extensions=tuple(str(x).lower() for x in entry.get("applicable_extensions", [])),
        detection_method=str(entry["detection_method"]),
        pattern=entry.get("pattern"),
        message=str(entry["message"]),
        investigation_guidance=str(entry["investigation_guidance"]),
        false_positives=str(entry["false_positives"]),
        validation_status=str(entry["validation_status"]),
        enabled=True,
        override_justification="",
        owner_component=str(entry.get("owner_component") or default_owner),
        origin_label=str(entry.get("origin_label") or "Core"),
        effort_profile=str(entry.get("effort_profile") or ""),
        tags=tuple(str(t) for t in entry.get("tags", [])),
        references=tuple(str(r).strip() for r in entry.get("references", []) if str(r).strip()),
        explanation=expl,
    )


@lru_cache(maxsize=1)
def _load_domain_index() -> tuple[dict[str, RuleDefinition], dict[str, tuple[RuleDefinition, ...]]]:
    """Load and validate all embedded domain JSON files once per process."""
    pkg = resources.files("hermitcore.rules")
    by_id: dict[str, RuleDefinition] = {}
    by_domain: dict[str, tuple[RuleDefinition, ...]] = {}

    for rel_path in RULE_CATALOG_FILES:
        res = pkg
        for part in rel_path.split("/"):
            res = res / part
        payload = json.loads(res.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError(f"Rule domain file '{rel_path}' must contain a JSON object.")
        default_owner = str(payload.get("owner_component") or "core")
        domain_rules: list[RuleDefinition] = []
        for entry in payload.get("rules", []):
            if not isinstance(entry, dict):
                continue
            rdef = _parse_rule_entry(entry, default_owner=default_owner)
            if rdef.rule_id in by_id:
                raise ValueError(f"Duplicate rule_id '{rdef.rule_id}' found in '{rel_path}'.")
            by_id[rdef.rule_id] = rdef
            domain_rules.append(rdef)
        by_domain[rel_path] = tuple(domain_rules)

    return by_id, by_domain


def list_all_builtin_rules() -> tuple[RuleDefinition, ...]:
    """Return every built-in rule from all domain JSONs in deterministic manifest order."""
    by_id, _ = _load_domain_index()
    return tuple(by_id.values())


def get_builtin_rule(rule_id: str) -> RuleDefinition | None:
    """Return the built-in `RuleDefinition` for `rule_id`, or `None` if unknown."""
    by_id, _ = _load_domain_index()
    return by_id.get((rule_id or "").strip())


def get_rule_references(rule_id: str) -> list[dict[str, Any]]:
    """Resolve structured offline Reference Intelligence entries (ISO, Core Guidelines, SEI CERT, MITRE CWE) for a rule."""
    from hermitcore.knowledge.references import resolve_references_for_rule
    from hermitcore.knowledge.references.examples import get_reference_example

    rdef = get_builtin_rule(rule_id)
    std_ref = rdef.explanation.standard_ref if (rdef and rdef.explanation) else ""
    explicit = rdef.references if rdef else ()
    entries = resolve_references_for_rule(rule_id, standard_ref=std_ref, explicit_refs=explicit)
    out: list[dict[str, Any]] = []
    for e in entries:
        item = e.to_dict()
        item["example"] = get_reference_example(e.ref_id)
        out.append(item)
    return out


def get_rules_for_owner(owner_component: str) -> tuple[RuleDefinition, ...]:
    """Return all built-in rules owned by `owner_component` (e.g. 'language.cpp', 'plugin.misra_iso')."""
    by_id, _ = _load_domain_index()
    target = owner_component.strip()
    return tuple(r for r in by_id.values() if r.owner_component == target)


def get_rules_from_domain(relative_json_path: str) -> tuple[RuleDefinition, ...]:
    """Return all built-in rules from a specific domain JSON in `RULE_CATALOG_FILES`."""
    _, by_domain = _load_domain_index()
    if relative_json_path not in by_domain:
        raise KeyError(f"Unknown rule domain file '{relative_json_path}'.")
    return by_domain[relative_json_path]


def load_catalog(config: AuditConfig | None = None) -> LoadedCatalog:
    """Load all embedded domain rule JSONs and centralized Knowledge Base, applying user overrides."""
    by_id, _ = _load_domain_index()
    overrides = config.rule_overrides if config else {}
    rules: dict[str, RuleDefinition] = {}

    for rid, base in by_id.items():
        ov = overrides.get(rid)
        if ov is None:
            rules[rid] = base
            continue
        sev = ov.severity_override if ov.severity_override else base.default_severity
        eff_expl = base.explanation
        if ov.why_problem:
            if eff_expl is not None:
                eff_expl = RuleExplanation(
                    rule_id=eff_expl.rule_id,
                    why_problem=ov.why_problem,
                    standard_ref=eff_expl.standard_ref,
                    before_example=eff_expl.before_example,
                    after_example=eff_expl.after_example,
                )
            else:
                eff_expl = RuleExplanation(rule_id=base.rule_id, why_problem=ov.why_problem)
        rules[rid] = RuleDefinition(
            rule_id=base.rule_id,
            title=ov.display_name or base.title,
            description=base.description,
            category=base.category,
            default_severity=sev,
            default_confidence=base.default_confidence,
            applicable_extensions=base.applicable_extensions,
            detection_method=base.detection_method,
            pattern=base.pattern,
            message=base.message,
            investigation_guidance=ov.recommendation or base.investigation_guidance,
            false_positives=base.false_positives,
            validation_status=base.validation_status,
            enabled=ov.enabled,
            override_justification=ov.justification,
            owner_component=base.owner_component,
            origin_label=base.origin_label,
            effort_profile=base.effort_profile,
            tags=base.tags,
            references=base.references,
            explanation=eff_expl,
        )

    return LoadedCatalog(
        catalog_version=CATALOG_VERSION,
        schema_version=SCHEMA_VERSION,
        knowledge_base_version=KNOWLEDGE_BASE_VERSION,
        rules=rules,
        knowledge_base=load_combined_knowledge_base(),
    )
