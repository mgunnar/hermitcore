"""Offline technical explanations facade backed by the unified JSON rule catalog."""

from __future__ import annotations

from hermitcore.rules import RuleExplanation, get_builtin_rule, list_all_builtin_rules

__all__ = ["RuleExplanation", "all_rule_explanations", "get_rule_explanation"]


def all_rule_explanations() -> dict[str, RuleExplanation]:
    """Return a mapping of `rule_id -> RuleExplanation` for all built-in rules."""
    return {
        r.rule_id: r.explanation
        for r in list_all_builtin_rules()
        if r.explanation is not None
    }


def get_rule_explanation(
    rule_id: str,
    *,
    fallback_impact: str = "",
    fallback_recommendation: str = "",
) -> RuleExplanation:
    """Return rich explanation metadata for `rule_id`, with safe fallback for custom/unknown rules."""
    rid = (rule_id or "").strip()
    rule = get_builtin_rule(rid)
    if rule is not None and rule.explanation is not None:
        return rule.explanation
    why = fallback_impact.strip() or (
        "Esta construção foi sinalizada por potencial incompatibilidade de compilação, portabilidade ou segurança "
        "no padrão alvo selecionado."
    )
    return RuleExplanation(
        rule_id=rid,
        why_problem=why,
        standard_ref="",
        before_example="",
        after_example=fallback_recommendation.strip(),
    )
