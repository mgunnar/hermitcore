"""Wave 16 (Script 77): Dismantle the `service/_shared.py` re-export barrel.

- Rewrites imports in `catalog_service.py`, `preferences_service.py`, `query_service.py`,
  and `scan_service.py` to import directly from canonical origin modules.
- Trims `service/_shared.py` down to the 3 internal dependencies actually needed by
  `_read_json_dict` and `build_config_from_request`.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE_DIR = ROOT / "src" / "hermitcore" / "service"
SHARED_PATH = SERVICE_DIR / "_shared.py"

CONSUMER_PATHS: tuple[Path, ...] = (
    SERVICE_DIR / "catalog_service.py",
    SERVICE_DIR / "preferences_service.py",
    SERVICE_DIR / "query_service.py",
    SERVICE_DIR / "scan_service.py",
)

# Maps imported name from `hermitcore.service._shared` -> (module, original_name, default_alias_or_None)
# If original_name is None, emits `import <module>` instead of `from <module> import ...`.
SYMBOL_ORIGIN: dict[str, tuple[str, str | None, str | None]] = {
    # Stdlib
    "Any": ("typing", "Any", None),
    "Path": ("pathlib", "Path", None),
    "re": ("re", None, None),
    # Kept in _shared
    "_read_json_dict": ("hermitcore.service._shared", "_read_json_dict", None),
    "build_config_from_request": ("hermitcore.service._shared", "build_config_from_request", None),
    # Root package
    "__tool_name__": ("hermitcore", "__tool_name__", None),
    "__version__": ("hermitcore", "__version__", None),
    # Config
    "VALID_MIGRATION_MODES": ("hermitcore.config", "VALID_MIGRATION_MODES", None),
    "AuditConfig": ("hermitcore.config", "AuditConfig", None),
    "ConfigError": ("hermitcore.config", "ConfigError", None),
    "RuleOverride": ("hermitcore.config", "RuleOverride", None),
    "load_config": ("hermitcore.config", "load_config", None),
    # Core
    "ComponentRegistry": ("hermitcore.core.registry", "ComponentRegistry", None),
    "build_default_registry": ("hermitcore.core.registry", "build_default_registry", None),
    # History
    "compare_audits": ("hermitcore.history", "compare_audits", None),
    "diff_scan_parameters": ("hermitcore.history", "diff_scan_parameters", None),
    "export_preferences_json": ("hermitcore.history", "export_preferences_json", None),
    "filter_comparable_runs": ("hermitcore.history", "filter_comparable_runs", None),
    "import_preferences_json": ("hermitcore.history", "import_preferences_json", None),
    "list_audit_runs": ("hermitcore.history", "list_audit_runs", None),
    "load_preferences": ("hermitcore.history", "load_preferences", None),
    "preferences_path": ("hermitcore.history", "preferences_path", None),
    "run_environment_diagnostics": ("hermitcore.history", "run_environment_diagnostics", None),
    "save_preferences": ("hermitcore.history", "save_preferences", None),
    # Languages / Models
    "LANGUAGE_STANDARD_TIMELINES": ("hermitcore.languages.common.standards", "LANGUAGE_STANDARD_TIMELINES", None),
    "VALID_SEVERITIES": ("hermitcore.models.finding", "VALID_SEVERITIES", None),
    # Analyzers
    "format_hours_breakdown": ("hermitcore.analyzers.effort", "format_hours_breakdown", None),
    "format_hours_friendly": ("hermitcore.analyzers.effort", "format_hours_friendly", None),
    "format_hours_range": ("hermitcore.analyzers.effort", "format_hours_range", None),
    "parse_range_to_hours": ("hermitcore.analyzers.effort", "parse_range_to_hours", None),
    "extract_upgrade_verdict_from_inventory": (
        "hermitcore.analyzers.risk_readiness",
        "extract_upgrade_verdict_from_inventory",
        None,
    ),
    "extract_upgrade_verdict_from_result": (
        "hermitcore.analyzers.risk_readiness",
        "extract_upgrade_verdict_from_result",
        None,
    ),
    # Pipeline / Plugins
    "run_audit_pipeline": ("hermitcore.pipeline", "run_audit_pipeline", None),
    "VALID_MISRA_PROFILES": ("hermitcore.plugins.misra_iso.plugin", "VALID_MISRA_PROFILES", None),
    "QT_STRATEGY_LABELS": ("hermitcore.plugins.qt.plugin", "QT_STRATEGY_LABELS", None),
    "VALID_QT_STRATEGIES": ("hermitcore.plugins.qt.plugin", "VALID_QT_STRATEGIES", None),
    # Reporting
    "export_html_for_audit_dir": ("hermitcore.reporting.html_report", "export_html_for_audit_dir", None),
    "build_canonical_report_model_from_inventory": (
        "hermitcore.reporting.report_model",
        "build_canonical_report_model_from_inventory",
        None,
    ),
    "summarize_detected_stack": ("hermitcore.reporting.stack_summary", "summarize_detected_stack", None),
    "export_pdfs_for_audit_dir": ("hermitcore.reporting.pdf_report", "export_pdfs_for_audit_dir", None),
    "is_pdf_backend_available": ("hermitcore.reporting.pdf_capabilities", "is_pdf_backend_available", None),
    # Rules / Session / Themes
    "get_rule_references": ("hermitcore.rules", "get_rule_references", None),
    "load_catalog": ("hermitcore.rules", "load_catalog", None),
    "get_rule_explanation": ("hermitcore.rules.explanations", "get_rule_explanation", None),
    "get_active_session": ("hermitcore.session_log", "get_active_session", None),
    "install_unhandled_exception_hooks": ("hermitcore.session_log", "install_unhandled_exception_hooks", None),
    "_start_session": ("hermitcore.session_log", "start_session", "_start_session"),
    "list_theme_entries": ("hermitcore.themes", "list_theme_entries", None),
    "normalize_theme_mode": ("hermitcore.themes", "normalize_theme_mode", None),
    # Service contracts
    "AffectedFileSummaryDTO": ("hermitcore.service.contracts", "AffectedFileSummaryDTO", None),
    "AuditDetailView": ("hermitcore.service.contracts", "AuditDetailView", None),
    "AuditRunOverview": ("hermitcore.service.contracts", "AuditRunOverview", None),
    "CatalogInfoDTO": ("hermitcore.service.contracts", "CatalogInfoDTO", None),
    "ComparisonDeltaDTO": ("hermitcore.service.contracts", "ComparisonDeltaDTO", None),
    "ComponentSectionDTO": ("hermitcore.service.contracts", "ComponentSectionDTO", None),
    "EnvironmentInfoDTO": ("hermitcore.service.contracts", "EnvironmentInfoDTO", None),
    "EvidenceDTO": ("hermitcore.service.contracts", "EvidenceDTO", None),
    "FindingItemDTO": ("hermitcore.service.contracts", "FindingItemDTO", None),
    "ProgressCallback": ("hermitcore.service.contracts", "ProgressCallback", None),
    "ProgressTimelinePointDTO": ("hermitcore.service.contracts", "ProgressTimelinePointDTO", None),
    "ProjectProgressSummaryDTO": ("hermitcore.service.contracts", "ProjectProgressSummaryDTO", None),
    "RoadmapTaskDTO": ("hermitcore.service.contracts", "RoadmapTaskDTO", None),
    "RuleCatalogEntryDTO": ("hermitcore.service.contracts", "RuleCatalogEntryDTO", None),
    "ScanJobResult": ("hermitcore.service.contracts", "ScanJobResult", None),
    "ScanProgressEvent": ("hermitcore.service.contracts", "ScanProgressEvent", None),
    "ScanRequest": ("hermitcore.service.contracts", "ScanRequest", None),
    "ScanValidationResult": ("hermitcore.service.contracts", "ScanValidationResult", None),
    "SourceAnnotationDTO": ("hermitcore.service.contracts", "SourceAnnotationDTO", None),
    "SourceFileViewDTO": ("hermitcore.service.contracts", "SourceFileViewDTO", None),
    "WorkspacePreferencesDTO": ("hermitcore.service.contracts", "WorkspacePreferencesDTO", None),
    # Util / Validator
    "read_text_safely": ("hermitcore.util.encoding", "read_text_safely", None),
    "UnsafePathError": ("hermitcore.util.safe_paths", "UnsafePathError", None),
    "canonical_key": ("hermitcore.util.safe_paths", "canonical_key", None),
    "is_subpath_or_equal": ("hermitcore.util.safe_paths", "is_subpath_or_equal", None),
    "validate_output_outside_roots": ("hermitcore.util.safe_paths", "validate_output_outside_roots", None),
    "validate_audit_directory": ("hermitcore.validator", "validate_audit_directory", None),
}

SHARED_MINIMAL_HEADER = '''"""Shared service helpers for JSON loading and ScanRequest-to-AuditConfig translation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hermitcore.config import AuditConfig, RuleOverride, load_config
from hermitcore.history import load_preferences
from hermitcore.service.contracts import ScanRequest


'''

SHARED_OWN_EXPORTS = frozenset({"_read_json_dict", "build_config_from_request"})


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def _format_from_import(module: str, items: list[tuple[str, str | None]]) -> str:
    rendered = [f"{orig} as {alias}" if alias else orig for orig, alias in sorted(items)]
    single_line = f"from {module} import {', '.join(rendered)}"
    if len(single_line) <= 105:
        return single_line
    body = "\n".join(f"    {entry}," for entry in rendered)
    return f"from {module} import (\n{body}\n)"

def _has_global_runtime_ref(source: str, filename: str, symbol: str) -> bool:
    top = symtable.symtable(source, filename, "exec")
    if symbol in top.get_identifiers() and top.lookup(symbol).is_referenced():
        return True

    def _walk(tbl: symtable.SymbolTable) -> bool:
        for child in tbl.get_children():
            if symbol in child.get_identifiers():
                sym = child.lookup(symbol)
                if sym.is_global() and sym.is_referenced():
                    return True
            if _walk(child):
                return True
        return False

    return _walk(top)

def rewrite_consumer(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))

    shared_nodes = [
        n
        for n in tree.body
        if isinstance(n, ast.ImportFrom) and n.module == "hermitcore.service._shared"
    ]
    if not shared_nodes:
        return False

    # Already cleaned if every import from `_shared` only fetches `_shared`'s own helpers
    all_names = {a.name for n in shared_nodes for a in n.names}
    if all_names.issubset(SHARED_OWN_EXPORTS):
        return False

    body_names = {
        sub.id
        for stmt in tree.body
        if not isinstance(stmt, (ast.Import, ast.ImportFrom))
        for sub in ast.walk(stmt)
        if isinstance(sub, ast.Name)
    }

    plain_imports: list[str] = []
    stdlib_from: dict[str, list[tuple[str, str | None]]] = defaultdict(list)
    internal_from: dict[str, list[tuple[str, str | None]]] = defaultdict(list)

    for node in shared_nodes:
        for alias in node.names:
            name = alias.name
            if name == "annotations":
                if _has_global_runtime_ref(text, str(path), "annotations"):
                    raise RuntimeError(f"Unexpected global runtime reference to `annotations` in {path}")
                continue
            if name not in SYMBOL_ORIGIN:
                raise RuntimeError(f"Unmapped symbol `{name}` imported from _shared in {path}")

            mod, orig_name, default_as = SYMBOL_ORIGIN[name]
            effective_as = alias.asname or default_as
            if orig_name is None:
                stmt = f"import {mod} as {effective_as}" if effective_as else f"import {mod}"
                if stmt not in plain_imports:
                    plain_imports.append(stmt)
            else:
                target_bucket = internal_from if mod.startswith("hermitcore") else stdlib_from
                entry = (orig_name, effective_as)
                if entry not in target_bucket[mod]:
                    target_bucket[mod].append(entry)

    blocks: list[str] = []
    stdlib_lines = sorted(plain_imports) + [
        _format_from_import(mod, items) for mod, items in sorted(stdlib_from.items())
    ]
    if stdlib_lines:
        blocks.append("\n".join(stdlib_lines))

    internal_lines = [
        _format_from_import(mod, items) for mod, items in sorted(internal_from.items())
    ]
    if internal_lines:
        blocks.append("\n".join(internal_lines))

    replacement = "\n\n".join(blocks) + "\n"

    lines = text.splitlines(keepends=True)
    # Replace first `_shared` import node with direct imports and delete any subsequent `_shared` nodes
    first = shared_nodes[0]
    if first.end_lineno is None:
        raise RuntimeError(f"Missing end_lineno on ImportFrom in {path}")

    for extra in reversed(shared_nodes[1:]):
        if extra.end_lineno is not None:
            del lines[extra.lineno - 1 : extra.end_lineno]

    updated = "".join(lines[: first.lineno - 1]) + replacement + "".join(lines[first.end_lineno :])
    path.write_text(updated, encoding="utf-8")
    return True


def trim_shared_module() -> bool:
    text = SHARED_PATH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(SHARED_PATH))

    first_def = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_read_json_dict"),
        None,
    )
    if first_def is None:
        raise RuntimeError("Could not locate `_read_json_dict` in service/_shared.py")

    lines = text.splitlines(keepends=True)
    current_header = "".join(lines[: first_def.lineno - 1])
    if current_header == SHARED_MINIMAL_HEADER:
        return False

    updated = SHARED_MINIMAL_HEADER + "".join(lines[first_def.lineno - 1 :])
    SHARED_PATH.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    changed: list[Path] = []

    for consumer in CONSUMER_PATHS:
        if rewrite_consumer(consumer):
            changed.append(consumer)
        validate_python_file(consumer)

    if trim_shared_module():
        changed.append(SHARED_PATH)
    validate_python_file(SHARED_PATH)

    if changed:
        print("Dismantled _shared barrel and validated:")
        for p in changed:
            print(f"  - {p.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). All service modules validated.")


if __name__ == "__main__":
    main()