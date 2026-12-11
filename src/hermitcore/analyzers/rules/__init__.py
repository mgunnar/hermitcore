"""Declarative registry of atomic Python static analysis rules (`UnitRuleEvaluatorPort`).

How to add a new programmatic Python rule:
1. Create a module under `src/hermitcore/analyzers/rules/` implementing `UnitRuleEvaluatorPort`
   (`rule_id`, `supported_languages`, `evaluate(unit, context)`).
2. Register the class with `@register_unit_rule` (or call `register_unit_rule(MyRule)` here).
3. Import the module in this package so static bundlers (e.g., PyInstaller) include it reliably.
   `analyzers/unit_rule_stage.py` automatically consumes `get_registered_unit_rules()`.
"""

from __future__ import annotations

from typing import TypeVar

from hermitcore.analyzers.rules.cpp_security_modernization_rules import (
    DeprecatedAutoPtrRule,
    NonLiteralFormatStringRule,
    UnboundedCStringCopyRule,
)
from hermitcore.analyzers.rules.include_hygiene_rules import (
    MissingHeaderIncludeGuardRule,
    WindowsBackslashIncludeRule,
)
from hermitcore.core.pipeline_contracts import UnitRuleEvaluatorPort

RuleClassT = TypeVar("RuleClassT", bound=type[UnitRuleEvaluatorPort])

_REGISTERED_UNIT_RULES: dict[str, UnitRuleEvaluatorPort] = {}


def register_unit_rule(
    rule_cls: RuleClassT,
    *,
    allow_override: bool = False,
) -> RuleClassT:
    """Validate and register a `UnitRuleEvaluatorPort` implementation by its deterministic `rule_id`."""
    if not isinstance(rule_cls, type):
        raise ValueError("register_unit_rule expects a rule class.")

    instance = rule_cls()
    rule_id = str(getattr(instance, "rule_id", "") or "").strip()
    if not rule_id:
        raise ValueError(f"Unit rule class '{rule_cls.__name__}' must define a non-empty 'rule_id'.")
    if not callable(getattr(instance, "evaluate", None)):
        raise ValueError(f"Unit rule class '{rule_cls.__name__}' must define a callable 'evaluate' method.")

    existing = _REGISTERED_UNIT_RULES.get(rule_id)
    if existing is not None and type(existing) is not rule_cls and not allow_override:
        raise ValueError(
            f"Duplicate unit rule_id '{rule_id}': already registered by '{type(existing).__name__}'."
        )

    _REGISTERED_UNIT_RULES[rule_id] = instance
    return rule_cls


def unregister_unit_rule(rule_id: str) -> None:
    """Remove a registered unit rule by `rule_id` (primarily for isolated test cleanup)."""
    _REGISTERED_UNIT_RULES.pop((rule_id or "").strip(), None)


def get_registered_unit_rules() -> tuple[UnitRuleEvaluatorPort, ...]:
    """Return all registered unit rule evaluators in deterministic registration order."""
    return tuple(_REGISTERED_UNIT_RULES.values())


def get_registered_unit_rule(rule_id: str) -> UnitRuleEvaluatorPort | None:
    """Lookup a single registered unit rule evaluator by `rule_id`."""
    return _REGISTERED_UNIT_RULES.get((rule_id or "").strip())


def list_registered_unit_rule_ids() -> tuple[str, ...]:
    """Return registered unit rule IDs in deterministic registration order."""
    return tuple(_REGISTERED_UNIT_RULES.keys())


# Built-in unit rules registered in canonical deterministic order
for _builtin_rule_cls in (
    WindowsBackslashIncludeRule,
    MissingHeaderIncludeGuardRule,
    UnboundedCStringCopyRule,
    NonLiteralFormatStringRule,
    DeprecatedAutoPtrRule,
):
    register_unit_rule(_builtin_rule_cls)


__all__ = [
    "DeprecatedAutoPtrRule",
    "MissingHeaderIncludeGuardRule",
    "NonLiteralFormatStringRule",
    "UnboundedCStringCopyRule",
    "WindowsBackslashIncludeRule",
    "get_registered_unit_rule",
    "get_registered_unit_rules",
    "list_registered_unit_rule_ids",
    "register_unit_rule",
    "unregister_unit_rule",
]
