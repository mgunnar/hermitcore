"""Integrity and architecture tests for the centralized Rules (`rules/`) and Knowledge Base (`knowledge/`) catalogs."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hermitcore.analyzers.effort import resolve_effort_profile
from hermitcore.knowledge import (
    ALL_KNOWLEDGE_MANIFEST_FILES,
    KNOWLEDGE_MANIFEST,
    list_knowledge_domains,
    load_combined_knowledge_base,
    load_knowledge,
)
from hermitcore.models.finding import VALID_FINDING_CONFIDENCES, VALID_SEVERITIES
from hermitcore.rules import (
    RULE_CATALOG_FILES,
    get_builtin_rule,
    get_rules_for_owner,
    list_all_builtin_rules,
    load_catalog,
)
from hermitcore.rules.explanations import all_rule_explanations, get_rule_explanation
from hermitcore.service import AuditBackendService

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "hermitcore"
VALID_EFFORT_PROFILES = frozenset({"mechanical", "localized", "semantic", "architectural"})


def test_all_json_files_are_centralized_and_declared_in_static_manifests() -> None:
    """Every JSON asset under src/hermitcore/ must live strictly inside rules/ or knowledge/ and be listed in its manifest."""
    rules_dir = SRC_ROOT / "rules"
    kb_dir = SRC_ROOT / "knowledge"

    disk_rule_files = sorted(p.relative_to(rules_dir).as_posix() for p in rules_dir.rglob("*.json"))
    assert set(disk_rule_files) == set(RULE_CATALOG_FILES), (
        f"Mismatch between disk JSONs and RULE_CATALOG_FILES: "
        f"unlisted={set(disk_rule_files) - set(RULE_CATALOG_FILES)}, "
        f"missing={set(RULE_CATALOG_FILES) - set(disk_rule_files)}"
    )

    disk_kb_files = sorted(p.relative_to(kb_dir).as_posix() for p in kb_dir.rglob("*.json"))
    assert set(disk_kb_files) == set(ALL_KNOWLEDGE_MANIFEST_FILES), (
        f"Mismatch between disk KBs and ALL_KNOWLEDGE_MANIFEST_FILES: "
        f"unlisted={set(disk_kb_files) - set(ALL_KNOWLEDGE_MANIFEST_FILES)}"
    )

    # Zero stray JSONs left in languages/, plugins/, platform/, or analyzers/
    for sub in ("languages", "plugins", "platform", "analyzers"):
        stray = list((SRC_ROOT / sub).rglob("*.json"))
        assert stray == [], f"Unexpected stray JSON files outside rules/ and knowledge/: {stray}"


def test_all_builtin_rules_schema_regex_safety_effort_and_explanations() -> None:
    """Verify 100% of built-in rules have valid schema, safe regex (no `^\\s*`), valid effort profile, and full explanation."""
    rules = list_all_builtin_rules()
    assert len(rules) >= 141

    seen_ids: set[str] = set()
    for r in rules:
        assert r.rule_id and r.rule_id not in seen_ids
        seen_ids.add(r.rule_id)

        assert r.title.strip()
        assert r.description.strip()
        assert r.category.strip()
        assert r.owner_component.strip()
        assert r.origin_label.strip()
        assert r.default_severity in VALID_SEVERITIES, f"{r.rule_id}: invalid severity {r.default_severity}"
        assert r.default_confidence in VALID_FINDING_CONFIDENCES, f"{r.rule_id}: invalid confidence"
        assert r.effort_profile in VALID_EFFORT_PROFILES, f"{r.rule_id}: invalid effort_profile '{r.effort_profile}'"
        assert resolve_effort_profile(rule_id=r.rule_id, category=r.category) == r.effort_profile

        # Complete didactic explanation embedded in JSON (zero missing explanations!)
        assert r.explanation is not None, f"{r.rule_id}: missing embedded explanation"
        assert len(r.explanation.why_problem.strip()) >= 20, f"{r.rule_id}: why_problem too short"
        assert r.explanation.standard_ref.strip(), f"{r.rule_id}: missing standard_ref"
        assert r.explanation.before_example.strip(), f"{r.rule_id}: missing before_example"
        assert r.explanation.after_example.strip(), f"{r.rule_id}: missing after_example"
        assert get_rule_explanation(r.rule_id) == r.explanation

        # Regex compilation + catastrophic-backtracking guard (`^\s*` forbidden under re.MULTILINE)
        if r.pattern:
            assert not r.pattern.startswith(r"^\s*"), (
                f"{r.rule_id}: regex starts with '^\\s*' (catastrophic backtracking risk; use '^[ \\t]*')"
            )
            assert r"|^\s*" not in r.pattern, (
                f"{r.rule_id}: regex contains '|^\\s*' (use '^[ \\t]*')"
            )
            compiled = re.compile(r.pattern, re.MULTILINE)
            assert compiled is not None

    # Exact parity with explanations facade & service catalog
    expl_map = all_rule_explanations()
    assert set(expl_map.keys()) == seen_ids

    svc = AuditBackendService()
    svc_ids = {entry.rule_id for entry in svc.list_rule_definitions()}
    assert seen_ids.issubset(svc_ids)
    # Platform Windows rules are now cleanly surfaced in the Safe Rule Editor too
    assert "BIN-X86-IN-X64" in svc_ids


def test_no_hardcoded_rule_definitions_remain_in_domain_modules() -> None:
    """Confirm all domain modules load rules declaratively from `hermitcore.rules` instead of hardcoding `RuleDefinition(`."""
    checked_files = [
        SRC_ROOT / "languages" / "c" / "module.py",
        SRC_ROOT / "languages" / "cpp" / "module.py",
        SRC_ROOT / "languages" / "ada" / "module.py",
        SRC_ROOT / "platform" / "windows" / "analyzer.py",
        SRC_ROOT / "plugins" / "boost" / "plugin.py",
        SRC_ROOT / "plugins" / "codejock" / "plugin.py",
        SRC_ROOT / "plugins" / "qt" / "plugin.py",
        SRC_ROOT / "plugins" / "misra_iso" / "plugin.py",
        SRC_ROOT / "analyzers" / "translation_unit.py",
        SRC_ROOT / "analyzers" / "include_preprocessor.py",
        SRC_ROOT / "analyzers" / "compiler_compat.py",
        SRC_ROOT / "analyzers" / "ast_declarations.py",
        SRC_ROOT / "analyzers" / "abi_dependencies.py",
        SRC_ROOT / "analyzers" / "code_quality.py",
        SRC_ROOT / "analyzers" / "security_cwe.py",
    ]
    for path in checked_files:
        text = path.read_text(encoding="utf-8")
        assert "RuleDefinition(" not in text, f"Found hardcoded RuleDefinition(...) in {path}"


def test_centralized_knowledge_base_single_source_and_defensive_copies() -> None:
    """Verify centralized knowledge loader returns defensive copies and preserves combined KB compatibility."""
    domains = list_knowledge_domains()
    assert set(domains) == {
        "cpp_standards",
        "c_standards",
        "ada_standards",
        "windows_runtimes",
        "boost",
        "codejock",
        "qt",
        "misra_iso",
    }
    for dom in domains:
        data = load_knowledge(dom)
        assert isinstance(data, dict) and data

    # Mutating a loaded copy must never corrupt cached data
    b1 = load_knowledge("boost")
    b1["boost_components"]["_injected"] = True
    b2 = load_knowledge("boost")
    assert "_injected" not in b2["boost_components"]

    # Combined KB matches individual domain JSONs with zero drift
    combined = load_combined_knowledge_base()
    cat = load_catalog()
    assert cat.knowledge_base["boost_components"] == b2["boost_components"]
    assert cat.knowledge_base["codejock_modules"] == load_knowledge("codejock")["codejock_modules"]
    assert cat.knowledge_base["msvc_legacy_runtimes"] == load_knowledge("windows_runtimes")["msvc_legacy_runtimes"]
    assert combined["knowledge_base_version"] == cat.knowledge_base_version


def test_owner_component_queries_cover_all_dimensions() -> None:
    for owner in (
        "core.build_config",
        "core.include_preprocessor",
        "core.compiler_compat",
        "core.ast_declarations",
        "core.abi_dependencies",
        "core.code_quality",
        "core.security_cwe",
        "core.x64",
        "language.cpp",
        "language.c",
        "language.ada",
        "platform.windows",
        "plugin.boost",
        "plugin.codejock",
        "plugin.qt",
        "plugin.misra_iso",
    ):
        owned = get_rules_for_owner(owner)
        assert len(owned) >= 1, f"Expected >= 1 rule for owner '{owner}'"
        assert all(get_builtin_rule(r.rule_id) == r for r in owned)

    # Confirm valid JSON syntax for every file directly on disk
    for rel in RULE_CATALOG_FILES:
        raw = json.loads((SRC_ROOT / "rules" / rel).read_text(encoding="utf-8"))
        assert raw["schema_version"] == "2.0"
        assert isinstance(raw["rules"], list) and raw["rules"]
