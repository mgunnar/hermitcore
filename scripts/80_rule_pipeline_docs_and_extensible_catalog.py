"""Wave 19 (Script 80): Document the 6-stage rule pipeline, add strict schema validation,
support external JSON rule packs, introduce declarative unit-rule registration, and add
comprehensive positive/negative validation unit tests.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "hermitcore"
DOCS_PATH = ROOT / "docs" / "RULE_PIPELINE_AND_AUTHORING.md"
TEST_VALIDATION_PATH = ROOT / "tests" / "unit" / "test_rules_catalog_validation.py"

CONFIG_PATH = SRC / "config.py"
RULES_INIT_PATH = SRC / "rules" / "__init__.py"
UNIT_RULES_INIT_PATH = SRC / "analyzers" / "rules" / "__init__.py"
UNIT_STAGE_PATH = SRC / "analyzers" / "unit_rule_stage.py"
CUSTOM_RULES_PATH = SRC / "analyzers" / "custom_rules.py"
ORCHESTRATOR_PATH = SRC / "analyzers" / "orchestrator.py"
RULE_RUNNER_PATH = SRC / "languages" / "common" / "rule_runner.py"

RULES_INIT_CONTENT = r'''"""Unified declarative Rule Registry loader (100% stdlib, explicit static manifest, cached).

Rule Application Pipeline (6 canonical stages)
==============================================
1. Discovery & Read (`hermitcore.discovery.*`):
   Enumerates workspace files honoring `excluded_dirs` / `excluded_globs` and decodes text safely.
2. Two-Layer Sanitization (`hermitcore.languages.common.lexer.scan_c_family_workspace`):
   Produces `LexicalScanArtifacts` preserving exact 1-based line numbers:
   - `sanitized_code_by_file`: comments AND string literals stripped (used by `regex_code` rules).
   - `raw_no_comments_by_file`: comments stripped, strings preserved (used by `regex_raw` rules).
   - `line_guards_by_file`: active preprocessor guards per line (e.g. `#ifdef _M_IX86`).
3. Catalog Resolution (`hermitcore.rules.load_catalog` — this module):
   Loads the 20 embedded domain JSON files (`RULE_CATALOG_FILES`), validates and merges any
   user-configured external JSON rule packs (`external_rule_files` / `external_rule_dirs`),
   and applies `AuditConfig.rule_overrides` (enable/disable, severity, justification).
4. Evaluation (3 parallel tracks orchestrated by `hermitcore.analyzers.orchestrator`):
   - Lexical track (`languages/common/rule_runner.py`): runs `regex_code` / `regex_raw` rules
     from built-in domains, external JSON rule packs, and inline `config.custom_rules`.
   - Unit-rule track (`analyzers/unit_rule_stage.py` + `analyzers/rules/`): runs Python
     `UnitRuleEvaluatorPort` classes registered via `@register_unit_rule`.
   - Programmatic track (`analyzers/*.py`, `plugins/*`): AST, build-system, binary, and graph checks.
5. Consolidation & Overrides (`hermitcore.core.consolidator.AuditConsolidator`):
   Deduplicates findings, enforces overrides, assigns deterministic `finding_id` values.
6. Suppressions & Baseline (`hermitcore.analyzers.suppressions.apply_suppressions_and_baseline`):
   Applies inline `hermitcore-ignore` pragmas and baseline diff filtering before reporting.

Adding New Rules
================
- Declarative regex/catalog rule without editing Python: create a `.json` file matching the
  domain schema (`schema_version`, `domain`, `owner_component`, `rules: [...]`) and register it
  via `external_rule_files` or `external_rule_dirs` in `hermitcore.toml` / JSON config.
- Built-in domain rule: append to the matching JSON under `src/hermitcore/rules/<layer>/`.
- Programmatic Python rule: create a class implementing `UnitRuleEvaluatorPort` under
  `src/hermitcore/analyzers/rules/` and decorate it with `@register_unit_rule`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from hermitcore.config import AuditConfig
from hermitcore.knowledge import KNOWLEDGE_BASE_VERSION, load_combined_knowledge_base
from hermitcore.models.finding import VALID_SEVERITIES

CATALOG_VERSION = "2.0.0"
SCHEMA_VERSION = "2.0"

_REQUIRED_RULE_KEYS: tuple[str, ...] = (
    "rule_id",
    "title",
    "description",
    "category",
    "default_severity",
    "default_confidence",
    "detection_method",
    "message",
    "investigation_guidance",
    "false_positives",
    "validation_status",
)

_REGEX_DETECTION_METHODS: frozenset[str] = frozenset({"regex_code", "regex_raw"})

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


class RuleValidationError(ValueError):
    """Raised when a built-in or external JSON rule pack violates the rule schema."""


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
    external_rule_ids: frozenset[str] = field(default_factory=frozenset)

    def is_enabled(self, rule_id: str) -> bool:
        rule = self.rules.get(rule_id)
        return bool(rule and rule.enabled)

    def get_rule(self, rule_id: str) -> RuleDefinition | None:
        return self.rules.get(rule_id)

    def external_lexical_rules(self) -> tuple[RuleDefinition, ...]:
        """Return enabled external rule-pack entries evaluated by the lexical rule runner."""
        return tuple(
            self.rules[rid]
            for rid in sorted(self.external_rule_ids)
            if rid in self.rules
            and self.rules[rid].enabled
            and self.rules[rid].detection_method in _REGEX_DETECTION_METHODS
            and self.rules[rid].pattern
        )


def _parse_rule_entry(
    entry: dict[str, Any],
    default_owner: str,
    *,
    source_label: str = "<rule>",
) -> RuleDefinition:
    if not isinstance(entry, dict):
        raise RuleValidationError(f"Rule entry in '{source_label}' must be a JSON object.")

    missing = [key for key in _REQUIRED_RULE_KEYS if key not in entry]
    if missing:
        raise RuleValidationError(
            f"Rule entry in '{source_label}' is missing required field(s): {', '.join(missing)}."
        )

    rid = str(entry["rule_id"] or "").strip()
    if not rid:
        raise RuleValidationError(f"Rule entry in '{source_label}' has an empty 'rule_id'.")

    title = str(entry["title"] or "").strip()
    if not title:
        raise RuleValidationError(f"Rule '{rid}' in '{source_label}' has an empty 'title'.")

    category = str(entry["category"] or "").strip()
    if not category:
        raise RuleValidationError(f"Rule '{rid}' in '{source_label}' has an empty 'category'.")

    default_severity = str(entry["default_severity"] or "").strip()
    if default_severity not in VALID_SEVERITIES:
        raise RuleValidationError(
            f"Rule '{rid}' in '{source_label}' has invalid default_severity '{default_severity}'. "
            f"Expected one of {VALID_SEVERITIES}."
        )

    detection_method = str(entry["detection_method"] or "").strip()
    if not detection_method:
        raise RuleValidationError(f"Rule '{rid}' in '{source_label}' has an empty 'detection_method'.")

    raw_pattern = entry.get("pattern")
    if raw_pattern is not None and not isinstance(raw_pattern, str):
        raise RuleValidationError(f"Rule '{rid}' in '{source_label}' must have a string or null 'pattern'.")

    if detection_method in _REGEX_DETECTION_METHODS:
        if not raw_pattern or not raw_pattern.strip():
            raise RuleValidationError(
                f"Rule '{rid}' in '{source_label}' uses '{detection_method}' but defines no regex 'pattern'."
            )
        try:
            re.compile(raw_pattern, re.MULTILINE)
        except re.error as exc:
            raise RuleValidationError(
                f"Rule '{rid}' in '{source_label}' has an invalid regex pattern: {exc}."
            ) from exc

    raw_exts = entry.get("applicable_extensions", [])
    if not isinstance(raw_exts, (list, tuple)):
        raise RuleValidationError(
            f"Rule '{rid}' in '{source_label}' must define 'applicable_extensions' as a list of strings."
        )
    norm_exts: list[str] = []
    for ext in raw_exts:
        if not isinstance(ext, str) or not ext.strip():
            raise RuleValidationError(
                f"Rule '{rid}' in '{source_label}' contains invalid extension entry {ext!r}."
            )
        norm_exts.append(ext.strip().lower())

    raw_tags = entry.get("tags", [])
    if not isinstance(raw_tags, (list, tuple)):
        raise RuleValidationError(f"Rule '{rid}' in '{source_label}' must define 'tags' as a list.")

    raw_refs = entry.get("references", [])
    if not isinstance(raw_refs, (list, tuple)):
        raise RuleValidationError(f"Rule '{rid}' in '{source_label}' must define 'references' as a list.")

    raw_expl = entry.get("explanation")
    expl: RuleExplanation | None = None
    if raw_expl is not None and not isinstance(raw_expl, dict):
        raise RuleValidationError(f"Rule '{rid}' in '{source_label}' must define 'explanation' as an object or null.")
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
        title=title,
        description=str(entry["description"]),
        category=category,
        default_severity=default_severity,
        default_confidence=str(entry["default_confidence"]),
        applicable_extensions=tuple(norm_exts),
        detection_method=detection_method,
        pattern=raw_pattern,
        message=str(entry["message"]),
        investigation_guidance=str(entry["investigation_guidance"]),
        false_positives=str(entry["false_positives"]),
        validation_status=str(entry["validation_status"]),
        enabled=True,
        override_justification="",
        owner_component=str(entry.get("owner_component") or default_owner),
        origin_label=str(entry.get("origin_label") or "Core"),
        effort_profile=str(entry.get("effort_profile") or ""),
        tags=tuple(str(t) for t in raw_tags),
        references=tuple(str(r).strip() for r in raw_refs if str(r).strip()),
        explanation=expl,
    )


def _parse_rule_pack_payload(payload: Any, *, source_label: str) -> tuple[RuleDefinition, ...]:
    if not isinstance(payload, dict):
        raise RuleValidationError(f"Rule domain file '{source_label}' must contain a JSON object.")

    raw_rules = payload.get("rules")
    if not isinstance(raw_rules, list):
        raise RuleValidationError(f"Rule domain file '{source_label}' must define 'rules' as a JSON list.")

    default_owner = str(payload.get("owner_component") or "core")
    seen_in_file: set[str] = set()
    parsed: list[RuleDefinition] = []
    for entry in raw_rules:
        rdef = _parse_rule_entry(entry, default_owner=default_owner, source_label=source_label)
        if rdef.rule_id in seen_in_file:
            raise RuleValidationError(f"Duplicate rule_id '{rdef.rule_id}' found in '{source_label}'.")
        seen_in_file.add(rdef.rule_id)
        parsed.append(rdef)
    return tuple(parsed)


def load_rule_pack_file(pack_path: Path) -> tuple[RuleDefinition, ...]:
    """Read and strictly validate a standalone external JSON rule pack (read-only)."""
    if not pack_path.exists() or not pack_path.is_file():
        raise RuleValidationError(f"External rule pack file not found: {pack_path}")
    try:
        payload = json.loads(pack_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise RuleValidationError(f"Failed to parse external rule pack '{pack_path}': {exc}") from exc
    return _parse_rule_pack_payload(payload, source_label=str(pack_path))


def load_external_rule_packs(
    rule_files: tuple[str, ...] | list[str] = (),
    rule_dirs: tuple[str, ...] | list[str] = (),
) -> tuple[RuleDefinition, ...]:
    """Load and validate external JSON rule packs from explicit files and directories deterministically."""
    resolved_files: list[Path] = []
    seen_paths: set[Path] = set()

    for raw_file in rule_files:
        cleaned = str(raw_file or "").strip()
        if not cleaned:
            continue
        fp = Path(cleaned).resolve(strict=False)
        if fp not in seen_paths:
            seen_paths.add(fp)
            resolved_files.append(fp)

    for raw_dir in rule_dirs:
        cleaned = str(raw_dir or "").strip()
        if not cleaned:
            continue
        dp = Path(cleaned).resolve(strict=False)
        if not dp.exists() or not dp.is_dir():
            raise RuleValidationError(f"External rule pack directory not found: {dp}")
        for fp in sorted(dp.glob("*.json"), key=lambda p: p.name.lower()):
            res_fp = fp.resolve(strict=False)
            if res_fp not in seen_paths:
                seen_paths.add(res_fp)
                resolved_files.append(res_fp)

    loaded: list[RuleDefinition] = []
    seen_ids: set[str] = set()
    for fp in resolved_files:
        for rdef in load_rule_pack_file(fp):
            if rdef.rule_id in seen_ids:
                raise RuleValidationError(
                    f"Duplicate external rule_id '{rdef.rule_id}' found across external rule packs ({fp})."
                )
            seen_ids.add(rdef.rule_id)
            loaded.append(rdef)
    return tuple(loaded)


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
        domain_rules = _parse_rule_pack_payload(payload, source_label=rel_path)
        for rdef in domain_rules:
            if rdef.rule_id in by_id:
                raise RuleValidationError(f"Duplicate rule_id '{rdef.rule_id}' found in '{rel_path}'.")
            by_id[rdef.rule_id] = rdef
        by_domain[rel_path] = domain_rules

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
    """Load embedded domain rule JSONs, optional external JSON rule packs, and Knowledge Base with overrides."""
    by_id, _ = _load_domain_index()
    combined: dict[str, RuleDefinition] = dict(by_id)
    external_ids: set[str] = set()

    if config and (config.external_rule_files or config.external_rule_dirs):
        for ext_rule in load_external_rule_packs(
            rule_files=config.external_rule_files,
            rule_dirs=config.external_rule_dirs,
        ):
            if ext_rule.rule_id in combined:
                raise RuleValidationError(
                    f"External rule_id '{ext_rule.rule_id}' collides with an existing built-in rule."
                )
            combined[ext_rule.rule_id] = ext_rule
            external_ids.add(ext_rule.rule_id)

    overrides = config.rule_overrides if config else {}
    rules: dict[str, RuleDefinition] = {}

    for rid, base in combined.items():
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
        external_rule_ids=frozenset(external_ids),
    )
'''

UNIT_RULES_INIT_CONTENT = r'''"""Declarative registry of atomic Python static analysis rules (`UnitRuleEvaluatorPort`).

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
'''

CUSTOM_RULES_CONTENT = r'''"""Compilation and evaluation of external JSON rule packs and user-defined custom lexical rules.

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
'''

ORCHESTRATOR_DOCSTRING = '''"""Analyzers stage orchestrator: executes the 6-stage rule evaluation pipeline.

Canonical Rule Execution Flow
-----------------------------
1. Ingestion & Context: `build_translation_unit_contexts` reads build metadata (`compile_commands.json`,
   `.vcxproj`/`.vcproj`/CMake) and indexes discovered workspace files (read-only).
2. Two-Layer Sanitization: `ensure_c_family_lexical_artifacts` runs `scan_c_family_workspace`,
   producing comment/string-stripped code (`sanitized_code_by_file`), comment-only-stripped code
   (`raw_no_comments_by_file`), and active `#ifdef` guards (`line_guards_by_file`).
3. Catalog Resolution: `LoadedCatalog` (built-in 20 domain JSONs + external JSON rule packs +
   `AuditConfig.rule_overrides`) is passed into `AuditConsolidator`.
4. Evaluation (3 tracks):
   - Lexical track: language modules, platform checks, external JSON rule packs, and custom rules
     via `hermitcore.languages.common.rule_runner.evaluate_lexical_rules`.
   - Unit-rule track: registered `UnitRuleEvaluatorPort` classes via `run_default_unit_rule_stage`.
   - Programmatic track: pre/post-graph C/C++ passes, platform analyzers, plugins, and vuln intel.
5. Consolidation: `consolidator.finalize()` deduplicates findings and assigns deterministic IDs.
6. Post-processing: `apply_suppressions_and_baseline` applies inline `hermitcore-ignore` and
   baseline filters, followed by `compute_compile_risk_and_readiness`.
"""'''

RULE_RUNNER_DOCSTRING = '''"""Shared lexical regex rule evaluator (Stage 4 of the HermitCore rule pipeline).

Input -> Output Flow
--------------------
1. Filter rules: keeps only rules enabled in `AuditConsolidator` with `detection_method` in
   `("regex_code", "regex_raw")` and a non-empty `pattern`.
2. Select sanitized haystack per file (from `LexicalScanArtifacts`):
   - `regex_code` -> `sanitized_code_by_file` (comments and string literals stripped; line count preserved).
   - `regex_raw`  -> `raw_no_comments_by_file` (comments stripped; string literals preserved).
3. Match & capture evidence: computes 1-based line numbers, grabs original raw source line snippet,
   attaches active preprocessor guard context (`line_guards_by_file`), and caps at 100 evidences/scope.
4. Scope & downgrade heuristics: groups hits by `(rule_id, owning_project_scope)` and downgrades
   status to `NeedsReview` when all occurrences are guarded by `_M_IX86` or come from ambiguous `.h` files.
5. Submit to `AuditConsolidator.add_finding()` for deduplication and override enforcement.
"""'''

_DOCS_TEMPLATE = r'''# HermitCore — Pipeline de Regras e Guia de Autoria

## 1. Fluxo Completo de Aplicação de Regras (6 Estágios)

Todo achado (`Finding`) emitido pelo HermitCore atravessa seis estágios determinísticos e **100% somente leitura**:

__FENCE__text
[1] Descoberta & Leitura      (src/hermitcore/discovery/)
        |  filtra excluded_dirs/globs e decodifica com read_text_safely()
        v
[2] Sanitização em 2 Camadas  (src/hermitcore/languages/common/lexer.py)
        |  preserva contagem exata de linhas e captura diretivas #ifdef
        +- sanitized_code_by_file   (sem comentários E sem strings -> regex_code)
        +- raw_no_comments_by_file  (sem comentários, COM strings  -> regex_raw)
        v
[3] Resolução do Catálogo     (src/hermitcore/rules/__init__.py)
        |  20 domínios JSON built-in + external_rule_files/dirs + rule_overrides
        v
[4] Avaliação em 3 Trilhas    (src/hermitcore/analyzers/orchestrator.py)
        +- Trilha Lexical       -> languages/common/rule_runner.py
        +- Trilha Unit Rules    -> analyzers/unit_rule_stage.py + analyzers/rules/
        +- Trilha Programática  -> analyzers/*.py e plugins/*
        v
[5] Consolidação & Overrides  (src/hermitcore/core/consolidator.py)
        |  deduplica, aplica disable/severidade, ordena e gera finding_id estável
        v
[6] Supressões & Baseline     (src/hermitcore/analyzers/suppressions.py)
           aplica hermitcore-ignore inline e filtro de baseline antes dos relatórios
__FENCE__

### Diferença entre `regex_code` e `regex_raw`
- Use **`regex_code`** para quase todas as regras de código (APIs proibidas, palavras-chave legadas, casts inseguros): literais de string e comentários já foram removidos pelo lexer, evitando falsos positivos em logs e mensagens.
- Use **`regex_raw`** quando o padrão precisa inspecionar conteúdo dentro de aspas (ex.: `#include "foo\bar.h"` ou format strings). Comentários continuam removidos.

---

## 2. Como Adicionar uma Nova Regra

### Via A — Rule Pack JSON Externo (Recomendado — zero edição em Python)

1. Crie um arquivo `.json` (ou uma pasta com vários `.json`) usando o mesmo schema dos domínios built-in:

__FENCE__json
{
  "schema_version": "2.0",
  "domain": "company_cpp_standards",
  "owner_component": "external_rule_pack",
  "description": "Regras internas de modernização C++",
  "rules": [
    {
      "rule_id": "CORP-BAN-GETS",
      "title": "Uso proibido de gets()",
      "description": "gets() não limita tamanho do buffer e foi removida em C11/C++14.",
      "category": "security",
      "default_severity": "Critical",
      "default_confidence": "High",
      "applicable_extensions": [".c", ".cpp", ".h", ".hpp"],
      "detection_method": "regex_code",
      "pattern": "\\bgets\\s*\\(",
      "message": "Chamada insegura à função gets().",
      "investigation_guidance": "Substituir por fgets() ou std::getline().",
      "false_positives": "Funções-membro homônimas com escopo próprio.",
      "validation_status": "validated",
      "tags": ["security", "buffer_overflow"]
    }
  ]
}
__FENCE__

2. Aponte no seu arquivo de configuração (`hermitcore.toml` ou `.json`):

__FENCE__toml
external_rule_files = ["C:/regras/company_cpp.json"]
external_rule_dirs  = ["C:/regras/packs"]
__FENCE__

3. O `load_catalog()` valida o schema e o regex na carga (`RuleValidationError` em caso de erro), aplica `rule_overrides` normalmente e o `orchestrator.py` avalia as regras lexicais automaticamente.

---

### Via B — Regra Declarativa Built-in (no repositório)

1. Escolha o domínio apropriado em `src/hermitcore/rules/{core,languages,platform,plugins}/*.json`.
2. Adicione a entrada no array `"rules"` com um `rule_id` único.
3. Se criar um arquivo de domínio novo, registre o caminho relativo em `RULE_CATALOG_FILES` em `src/hermitcore/rules/__init__.py` (manifesto estático explícito para determinismo e compatibilidade com PyInstaller).

---

### Via C — Regra Programática em Python (AST / multi-linha / contexto estrutural)

1. Crie um módulo em `src/hermitcore/analyzers/rules/` implementando `UnitRuleEvaluatorPort`:

__FENCE__python
from hermitcore.analyzers.rules import register_unit_rule
from hermitcore.core.pipeline_contracts import NormalizedSourceUnit, RuleEvaluationContext, RuleFindingDraft


@register_unit_rule
class MyStructuralRule:
    rule_id = "CUSTOM-STRUCT-01"
    supported_languages = frozenset({"cpp", "c"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        ...
__FENCE__

2. Importe o módulo em `src/hermitcore/analyzers/rules/__init__.py`.
3. `analyzers/unit_rule_stage.py` carrega automaticamente todas as regras via `get_registered_unit_rules()`.

---

## 3. Regras de Ouro de Qualidade
- **100% `stdlib` e somente leitura:** nenhuma regra pode importar libs externas ou gravar em disco (`test_architectural_boundaries.py` bloqueia violações).
- **Determinismo:** todo resultado deve ser independente de ordem do sistema de arquivos, rede ou fuso horário.
- **Testes obrigatórios:** adicione testes positivos (match esperado) e negativos (comentário/string não dispara, schema inválido falha rápido) em `tests/unit/`.
'''

DOCS_RULE_PIPELINE_CONTENT = _DOCS_TEMPLATE.replace("__FENCE__", "\x60" * 3)

TEST_VALIDATION_CONTENT = r'''"""Positive and negative validation tests for the rule catalog, external JSON rule packs,
and declarative unit-rule registry (deterministic, offline, tmp_path-isolated)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from hermitcore.analyzers.custom_rules import run_custom_lexical_rules
from hermitcore.analyzers.rules import (
    get_registered_unit_rule,
    get_registered_unit_rules,
    list_registered_unit_rule_ids,
    register_unit_rule,
    unregister_unit_rule,
)
from hermitcore.config import AuditConfig, RuleOverride, load_config
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import AuditResult, CoverageStats
from hermitcore.rules import (
    RuleValidationError,
    list_all_builtin_rules,
    load_catalog,
    load_external_rule_packs,
    load_rule_pack_file,
)


def _valid_rule_dict(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "rule_id": "EXT-TEST-001",
        "title": "Banned legacy token",
        "description": "Detects banned legacy_call() usage.",
        "category": "cpp_compatibility",
        "default_severity": "High",
        "default_confidence": "High",
        "applicable_extensions": [".cpp", ".h"],
        "detection_method": "regex_code",
        "pattern": r"\blegacy_call\s*\(",
        "message": "Found legacy_call() invocation.",
        "investigation_guidance": "Replace with modern_call().",
        "false_positives": "Custom member function with same name.",
        "validation_status": "validated",
        "tags": ["legacy"],
        "references": [],
    }
    base.update(overrides)
    return base


def _write_pack(path: Path, payload: object) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def test_all_builtin_domain_rules_pass_strict_schema_validation() -> None:
    builtin = list_all_builtin_rules()
    assert len(builtin) > 50
    ids = [r.rule_id for r in builtin]
    assert len(ids) == len(set(ids))


def test_load_external_rule_pack_file_and_dir_with_overrides(tmp_path: Path) -> None:
    file_pack = _write_pack(
        tmp_path / "single_pack.json",
        {
            "schema_version": "2.0",
            "domain": "ext_single",
            "owner_component": "external_rule_pack",
            "rules": [_valid_rule_dict(rule_id="EXT-FILE-01", default_severity="Medium")],
        },
    )
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    _write_pack(
        packs_dir / "b_pack.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-DIR-02", pattern=r"\bfoo_legacy\b")]},
    )
    _write_pack(
        packs_dir / "a_pack.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-DIR-01", pattern=r"\bbar_legacy\b")]},
    )

    cfg = AuditConfig(
        external_rule_files=[str(file_pack)],
        external_rule_dirs=[str(packs_dir)],
        rule_overrides={
            "EXT-FILE-01": RuleOverride(enabled=True, severity_override="Critical", justification="Policy"),
            "EXT-DIR-02": RuleOverride(enabled=False, justification="Muted"),
        },
    )
    catalog = load_catalog(cfg)

    assert {"EXT-FILE-01", "EXT-DIR-01", "EXT-DIR-02"} == catalog.external_rule_ids
    ext_rule = catalog.get_rule("EXT-FILE-01")
    assert ext_rule is not None
    assert ext_rule.effective_severity == "Critical"
    assert not catalog.is_enabled("EXT-DIR-02")
    active_ext_ids = {r.rule_id for r in catalog.external_lexical_rules()}
    assert active_ext_ids == {"EXT-FILE-01", "EXT-DIR-01"}


def test_config_loads_external_rule_files_and_dirs_from_toml(tmp_path: Path) -> None:
    toml_path = tmp_path / "hermitcore.toml"
    toml_path.write_text(
        'external_rule_files = ["pack_a.json"]\nexternal_rule_dirs = ["packs_dir"]\n',
        encoding="utf-8",
    )
    cfg = load_config(toml_path)
    assert cfg.external_rule_files == ["pack_a.json"]
    assert cfg.external_rule_dirs == ["packs_dir"]
    rendered = cfg.to_toml_string()
    assert "external_rule_files" in rendered
    assert "external_rule_dirs" in rendered


def test_external_rule_pack_executes_through_lexical_pipeline(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "company.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-RUN-01", pattern=r"\bforbidden_api\s*\(")]},
    )
    src_file = tmp_path / "sample.cpp"
    src_file.write_text("// forbidden_api() in comment\nint x = forbidden_api(1);\n", encoding="utf-8")

    cfg = AuditConfig(external_rule_files=[str(pack)])
    catalog = load_catalog(cfg)
    df = SimpleNamespace(
        path=str(src_file),
        relative_path="sample.cpp",
        extension=".cpp",
        category="cpp_source",
        detected_language="cpp",
        owning_projects=[],
    )
    result = AuditResult(
        metadata=SimpleNamespace(audit_id="test", root_path=str(tmp_path), anonymize_paths=False),  # type: ignore[arg-type]
        coverage=CoverageStats(),
    )
    context = AnalysisContext(
        root=tmp_path,
        authorized_roots=[tmp_path],
        config=cfg,
        catalog=catalog,
        result=result,
        logger=logging.getLogger("hermitcore.test"),
    )
    context.shared_artifacts["c_family_lexical"] = LexicalScanArtifacts(
        scanned_files=[df],  # type: ignore[list-item]
        sanitized_code_by_file={str(src_file): "\nint x = forbidden_api(1);\n"},
        raw_no_comments_by_file={str(src_file): "\nint x = forbidden_api(1);\n"},
        raw_lines_by_file={str(src_file): ["// forbidden_api() in comment", "int x = forbidden_api(1);"]},
        line_guards_by_file={str(src_file): {}},
    )
    consolidator = AuditConsolidator(result=result, catalog=catalog, config=cfg)

    count = run_custom_lexical_rules(context, consolidator)
    consolidator.finalize()

    assert count == 1
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "EXT-RUN-01"
    assert result.findings[0].evidence[0].line_start == 2


# --- Negative validation tests ---


def test_negative_missing_external_rule_file_raises(tmp_path: Path) -> None:
    with pytest.raises(RuleValidationError, match="not found"):
        load_rule_pack_file(tmp_path / "does_not_exist.json")


def test_negative_missing_external_rule_dir_raises(tmp_path: Path) -> None:
    with pytest.raises(RuleValidationError, match="directory not found"):
        load_external_rule_packs(rule_dirs=[str(tmp_path / "missing_dir")])


def test_negative_malformed_json_raises(tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(RuleValidationError, match="Failed to parse"):
        load_rule_pack_file(bad)


def test_negative_non_object_root_and_non_list_rules_raise(tmp_path: Path) -> None:
    list_root = _write_pack(tmp_path / "list_root.json", [1, 2, 3])
    with pytest.raises(RuleValidationError, match="JSON object"):
        load_rule_pack_file(list_root)

    bad_rules = _write_pack(tmp_path / "bad_rules.json", {"rules": {"not": "a list"}})
    with pytest.raises(RuleValidationError, match="JSON list"):
        load_rule_pack_file(bad_rules)


def test_negative_non_dict_rule_entry_raises(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path / "bad_entry.json", {"rules": ["not_an_object"]})
    with pytest.raises(RuleValidationError, match="must be a JSON object"):
        load_rule_pack_file(pack)


def test_negative_missing_required_fields_raises(tmp_path: Path) -> None:
    incomplete = _valid_rule_dict()
    incomplete.pop("category")
    pack = _write_pack(tmp_path / "missing_field.json", {"rules": [incomplete]})
    with pytest.raises(RuleValidationError, match="missing required field"):
        load_rule_pack_file(pack)


def test_negative_empty_rule_id_raises(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path / "empty_id.json", {"rules": [_valid_rule_dict(rule_id="   ")]})
    with pytest.raises(RuleValidationError, match="empty 'rule_id'"):
        load_rule_pack_file(pack)


def test_negative_invalid_severity_raises(tmp_path: Path) -> None:
    pack = _write_pack(
        tmp_path / "bad_sev.json",
        {"rules": [_valid_rule_dict(default_severity="Catastrophic")]},
    )
    with pytest.raises(RuleValidationError, match="invalid default_severity"):
        load_rule_pack_file(pack)


@pytest.mark.parametrize("method,bad_pattern", [
    ("regex_code", None),
    ("regex_code", "   "),
    ("regex_raw", ""),
    ("regex_code", "[unclosed_group("),
])
def test_negative_invalid_regex_pattern_raises(tmp_path: Path, method: str, bad_pattern: object) -> None:
    pack = _write_pack(
        tmp_path / "bad_regex.json",
        {"rules": [_valid_rule_dict(detection_method=method, pattern=bad_pattern)]},
    )
    with pytest.raises(RuleValidationError, match="pattern"):
        load_rule_pack_file(pack)


def test_negative_invalid_applicable_extensions_raises(tmp_path: Path) -> None:
    pack_str = _write_pack(
        tmp_path / "ext_str.json",
        {"rules": [_valid_rule_dict(applicable_extensions=".cpp")]},
    )
    with pytest.raises(RuleValidationError, match="applicable_extensions"):
        load_rule_pack_file(pack_str)

    pack_empty = _write_pack(
        tmp_path / "ext_empty.json",
        {"rules": [_valid_rule_dict(applicable_extensions=[".cpp", "   "])]},
    )
    with pytest.raises(RuleValidationError, match="invalid extension entry"):
        load_rule_pack_file(pack_empty)


def test_negative_duplicate_rule_id_within_pack_and_against_builtin_raises(tmp_path: Path) -> None:
    dup_pack = _write_pack(
        tmp_path / "dup.json",
        {"rules": [_valid_rule_dict(rule_id="EXT-DUP-01"), _valid_rule_dict(rule_id="EXT-DUP-01")]},
    )
    with pytest.raises(RuleValidationError, match="Duplicate rule_id"):
        load_rule_pack_file(dup_pack)

    existing_builtin_id = list_all_builtin_rules()[0].rule_id
    collide_pack = _write_pack(
        tmp_path / "collide.json",
        {"rules": [_valid_rule_dict(rule_id=existing_builtin_id)]},
    )
    with pytest.raises(RuleValidationError, match="collides with an existing built-in rule"):
        load_catalog(AuditConfig(external_rule_files=[str(collide_pack)]))


def test_unit_rule_registry_positive_and_negative() -> None:
    baseline_ids = list_registered_unit_rule_ids()
    assert "INC-MISSING-GUARD" in baseline_ids
    assert len(get_registered_unit_rules()) == len(baseline_ids)

    class _EmptyIdRule:
        rule_id = "   "
        supported_languages = frozenset({"cpp"})

        def evaluate(self, unit, context):
            return ()

    with pytest.raises(ValueError, match="non-empty 'rule_id'"):
        register_unit_rule(_EmptyIdRule)  # type: ignore[arg-type]

    class _DupRule:
        rule_id = "INC-MISSING-GUARD"
        supported_languages = frozenset({"cpp"})

        def evaluate(self, unit, context):
            return ()

    with pytest.raises(ValueError, match="Duplicate unit rule_id"):
        register_unit_rule(_DupRule)  # type: ignore[arg-type]

    class _TempCustomUnitRule:
        rule_id = "TEMP-UNIT-TEST-99"
        supported_languages = frozenset({"cpp"})

        def evaluate(self, unit, context):
            return ()

    try:
        register_unit_rule(_TempCustomUnitRule)  # type: ignore[arg-type]
        assert get_registered_unit_rule("TEMP-UNIT-TEST-99") is not None
    finally:
        unregister_unit_rule("TEMP-UNIT-TEST-99")

    assert get_registered_unit_rule("TEMP-UNIT-TEST-99") is None
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def write_if_changed(path: Path, content: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def replace_module_docstring(path: Path, new_docstring: str) -> bool:
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    if (
        not tree.body
        or not isinstance(tree.body[0], ast.Expr)
        or not isinstance(tree.body[0].value, ast.Constant)
        or not isinstance(tree.body[0].value.value, str)
    ):
        raise RuntimeError(f"Expected module docstring as first statement in {path}")

    doc_node = tree.body[0]
    if doc_node.end_lineno is None:
        raise RuntimeError(f"Missing end_lineno on module docstring in {path}")

    lines = text.splitlines(keepends=True)
    current = "".join(lines[doc_node.lineno - 1 : doc_node.end_lineno]).rstrip("\r\n")
    if current == new_docstring:
        return False

    updated = "".join(lines[: doc_node.lineno - 1]) + new_docstring + "\n" + "".join(lines[doc_node.end_lineno :])
    path.write_text(updated, encoding="utf-8")
    return True


def update_config_for_external_rule_packs() -> bool:
    text = CONFIG_PATH.read_text(encoding="utf-8")
    updated = text

    if "external_rule_files: list[str]" not in updated:
        anchor = "    custom_rules: list[dict[str, Any]] = field(default_factory=list)\n"
        addition = (
            anchor
            + "    external_rule_files: list[str] = field(default_factory=list)\n"
            + "    external_rule_dirs: list[str] = field(default_factory=list)\n"
        )
        if anchor not in updated:
            raise RuntimeError("Could not locate `custom_rules` field in config.py")
        updated = updated.replace(anchor, addition, 1)

    if '"external_rule_files",' not in updated:
        anchor_list = '    "disabled_plugins",\n)'
        replacement_list = (
            '    "disabled_plugins",\n'
            '    "external_rule_files",\n'
            '    "external_rule_dirs",\n)'
        )
        if anchor_list not in updated:
            raise RuntimeError("Could not locate `_STR_LIST_KEYS` anchor in config.py")
        updated = updated.replace(anchor_list, replacement_list, 1)

    if 'snap["external_rule_files"]' not in updated:
        snap_anchor = (
            '            "custom_rules": norm_custom,\n'
            '            "ruleset_version": ruleset_version,\n'
            "        }\n"
        )
        old_return = '        return {\n            "migration": self.migration.to_dict(),'
        if old_return in updated and snap_anchor in updated:
            updated = updated.replace(
                old_return,
                '        snap: dict[str, Any] = {\n            "migration": self.migration.to_dict(),',
                1,
            )
            updated = updated.replace(
                snap_anchor,
                snap_anchor
                + "        if self.external_rule_files:\n"
                + '            snap["external_rule_files"] = sorted({x.strip() for x in self.external_rule_files if x.strip()})\n'
                + "        if self.external_rule_dirs:\n"
                + '            snap["external_rule_dirs"] = sorted({x.strip() for x in self.external_rule_dirs if x.strip()})\n'
                + "        return snap\n",
                1,
            )

    toml_section = updated.split("def to_toml_string", 1)[1]
    if "external_rule_files =" not in toml_section:
        toml_anchor = '            f"include_roots = {json.dumps(self.include_roots)}",\n'
        toml_addition = (
            toml_anchor
            + '            *([f"external_rule_files = {json.dumps(self.external_rule_files)}"] if self.external_rule_files else []),\n'
            + '            *([f"external_rule_dirs = {json.dumps(self.external_rule_dirs)}"] if self.external_rule_dirs else []),\n'
        )
        if toml_anchor not in updated:
            raise RuntimeError("Could not locate `to_toml_string` include_roots anchor in config.py")
        updated = updated.replace(toml_anchor, toml_addition, 1)

    if updated == text:
        return False
    CONFIG_PATH.write_text(updated, encoding="utf-8")
    return True


def update_unit_stage_to_use_registry() -> bool:
    text = UNIT_STAGE_PATH.read_text(encoding="utf-8")
    updated = text

    old_imports = (
        "from hermitcore.analyzers.rules import (\n"
        "    DeprecatedAutoPtrRule,\n"
        "    MissingHeaderIncludeGuardRule,\n"
        "    NonLiteralFormatStringRule,\n"
        "    UnboundedCStringCopyRule,\n"
        "    WindowsBackslashIncludeRule,\n"
        ")\n"
    )
    new_imports = "from hermitcore.analyzers.rules import get_registered_unit_rules\n"
    if old_imports in updated:
        updated = updated.replace(old_imports, new_imports, 1)

    old_tuple = (
        "DEFAULT_HEXAGONAL_RULES: tuple[UnitRuleEvaluatorPort, ...] = (\n"
        "    WindowsBackslashIncludeRule(),\n"
        "    MissingHeaderIncludeGuardRule(),\n"
        "    UnboundedCStringCopyRule(),\n"
        "    NonLiteralFormatStringRule(),\n"
        "    DeprecatedAutoPtrRule(),\n"
        ")\n"
    )
    new_tuple = "DEFAULT_HEXAGONAL_RULES: tuple[UnitRuleEvaluatorPort, ...] = get_registered_unit_rules()\n"
    if old_tuple in updated:
        updated = updated.replace(old_tuple, new_tuple, 1)

    if updated == text:
        return False
    UNIT_STAGE_PATH.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    changed: list[Path] = []

    if update_config_for_external_rule_packs():
        changed.append(CONFIG_PATH)

    for path, content in (
        (RULES_INIT_PATH, RULES_INIT_CONTENT),
        (UNIT_RULES_INIT_PATH, UNIT_RULES_INIT_CONTENT),
        (CUSTOM_RULES_PATH, CUSTOM_RULES_CONTENT),
        (TEST_VALIDATION_PATH, TEST_VALIDATION_CONTENT),
        (DOCS_PATH, DOCS_RULE_PIPELINE_CONTENT),
    ):
        if write_if_changed(path, content):
            changed.append(path)

    if update_unit_stage_to_use_registry():
        changed.append(UNIT_STAGE_PATH)

    if replace_module_docstring(ORCHESTRATOR_PATH, ORCHESTRATOR_DOCSTRING):
        changed.append(ORCHESTRATOR_PATH)
    if replace_module_docstring(RULE_RUNNER_PATH, RULE_RUNNER_DOCSTRING):
        changed.append(RULE_RUNNER_PATH)

    for py_target in (
        CONFIG_PATH,
        RULES_INIT_PATH,
        UNIT_RULES_INIT_PATH,
        UNIT_STAGE_PATH,
        CUSTOM_RULES_PATH,
        ORCHESTRATOR_PATH,
        RULE_RUNNER_PATH,
        TEST_VALIDATION_PATH,
    ):
        validate_python_file(py_target)

    if changed:
        print("Created/updated and validated:")
        for p in changed:
            print(f"  - {p.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). All targets validated.")


if __name__ == "__main__":
    main()