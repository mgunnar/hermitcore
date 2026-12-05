"""Loader for embedded declarative ruleset.json and knowledge_base.json."""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources
from typing import Any

from hermitcore.config import AuditConfig


@dataclass(frozen=True)
class RuleDefinition:
    """Declarative static analysis rule metadata."""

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

    @property
    def effective_severity(self) -> str:
        return self.default_severity


@dataclass(frozen=True)
class LoadedCatalog:
    """Versioned ruleset and third-party knowledge base."""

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


def load_catalog(config: AuditConfig | None = None) -> LoadedCatalog:
    """Load embedded ruleset.json and knowledge_base.json, applying user overrides."""
    pkg = resources.files("hermitcore.rules")
    ruleset_raw = json.loads((pkg / "ruleset.json").read_text(encoding="utf-8"))
    kb_raw = json.loads((pkg / "knowledge_base.json").read_text(encoding="utf-8"))

    overrides = config.rule_overrides if config else {}
    rules: dict[str, RuleDefinition] = {}
    for entry in ruleset_raw.get("rules", []):
        rid = str(entry["rule_id"])
        ov = overrides.get(rid)
        enabled = ov.enabled if ov is not None else True
        sev = (
            ov.severity_override
            if (ov is not None and ov.severity_override)
            else str(entry["default_severity"])
        )
        just = ov.justification if ov is not None else ""
        rules[rid] = RuleDefinition(
            rule_id=rid,
            title=str(entry["title"]),
            description=str(entry["description"]),
            category=str(entry["category"]),
            default_severity=sev,
            default_confidence=str(entry["default_confidence"]),
            applicable_extensions=tuple(str(x).lower() for x in entry.get("applicable_extensions", [])),
            detection_method=str(entry["detection_method"]),
            pattern=entry.get("pattern"),
            message=str(entry["message"]),
            investigation_guidance=str(entry["investigation_guidance"]),
            false_positives=str(entry["false_positives"]),
            validation_status=str(entry["validation_status"]),
            enabled=enabled,
            override_justification=just,
        )

    return LoadedCatalog(
        catalog_version=str(ruleset_raw.get("catalog_version", "1.0.0")),
        schema_version=str(ruleset_raw.get("schema_version", "1.0")),
        knowledge_base_version=str(kb_raw.get("knowledge_base_version", "1.0.0")),
        rules=rules,
        knowledge_base=kb_raw,
    )
