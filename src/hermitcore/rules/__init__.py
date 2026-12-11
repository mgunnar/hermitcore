"""Unified declarative Rule Registry loader (100% stdlib, explicit static manifest, cached).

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
