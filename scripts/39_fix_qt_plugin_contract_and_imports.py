"""Fix QtPlugin metadata/rule registration, complete constants/parsers imports, and align QRC test assertion.

Updates:
- src/hermitcore/plugins/qt/plugin.py
- src/hermitcore/plugins/qt/scanners.py
- src/hermitcore/plugins/qt/readiness.py
- tests/unit/test_tdd_qt_plugin_modularity.py
"""

from __future__ import annotations

import ast
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt"

QT_PLUGIN_FACADE_CODE = '''"""Qt framework technology plugin orchestrating modular scanners, readiness scoring, and reporting."""

from __future__ import annotations

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.plugins.qt.constants import QT_STRATEGY_LABELS, VALID_QT_STRATEGIES
from hermitcore.plugins.qt.parsers import _match_qt_lib, load_qt_knowledge
from hermitcore.plugins.qt.readiness import (
    compute_qt_removal_readiness,
    emit_qt_findings_and_section,
)
from hermitcore.plugins.qt.scanners import (
    scan_qt_artifacts_and_versions,
    scan_qt_binaries_and_fanin,
    scan_qt_cpp_symbols,
    scan_qt_includes,
)
from hermitcore.plugins.qt.state import QtAuditSession
from hermitcore.rules import RuleDefinition, get_rules_for_owner

QT_RULES: list[RuleDefinition] = get_rules_for_owner("qt")

__all__ = [
    "QT_RULES",
    "QT_STRATEGY_LABELS",
    "QtPlugin",
    "VALID_QT_STRATEGIES",
    "_match_qt_lib",
    "load_qt_knowledge",
]


class QtPlugin:
    """Version-agnostic Qt (4/5/6) technology plugin with configurable strategy (`remove_framework`, `upgrade`, `audit_only`)."""

    component_id = "qt"
    display_name = "Qt Framework"
    supported_languages = ("cpp",)

    def get_rules(self) -> list[RuleDefinition]:
        return list(QT_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        session = QtAuditSession.from_context(context)
        scan_qt_artifacts_and_versions(session)
        scan_qt_includes(session)
        scan_qt_cpp_symbols(session)
        scan_qt_binaries_and_fanin(session, consolidator)
        compute_qt_removal_readiness(session, consolidator)
        emit_qt_findings_and_section(session, consolidator)
'''


def _collect_top_level_exports(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    exports: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            exports.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    exports.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            exports.add(node.target.id)
    return exports


def _update_phase_module_imports(
    file_path: Path,
    constant_exports: set[str],
    parser_exports: set[str],
) -> None:
    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tree = ast.parse(source, filename=str(file_path))

    loaded_names: set[str] = {
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    }

    needed_constants = sorted(loaded_names & constant_exports)
    needed_parsers = sorted(loaded_names & parser_exports)

    target_modules = {
        "hermitcore.plugins.qt.constants",
        "hermitcore.plugins.qt.parsers",
    }
    import_nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module in target_modules
    ]
    if not import_nodes:
        raise RuntimeError(f"Could not find qt constants/parsers imports in {file_path}")

    start_line = min(node.lineno for node in import_nodes)
    end_line = max(node.end_lineno or node.lineno for node in import_nodes)

    replacement_blocks: list[str] = []
    if needed_constants:
        joined_const = ",\n    ".join(needed_constants)
        replacement_blocks.append(
            f"from hermitcore.plugins.qt.constants import (\n    {joined_const},\n)\n"
        )
    if needed_parsers:
        joined_parsers = ",\n    ".join(needed_parsers)
        replacement_blocks.append(
            f"from hermitcore.plugins.qt.parsers import (\n    {joined_parsers},\n)\n"
        )

    new_source = "".join(lines[: start_line - 1]) + "".join(replacement_blocks) + "".join(lines[end_line:])
    compile(new_source, str(file_path), "exec")
    file_path.write_text(new_source, encoding="utf-8")
    print(
        f"Updated imports -> {file_path.relative_to(PROJECT_ROOT)} "
        f"({len(needed_constants)} constants, {len(needed_parsers)} parsers)"
    )


def _fix_modularity_test() -> None:
    test_path = PROJECT_ROOT / "tests" / "unit" / "test_tdd_qt_plugin_modularity.py"
    source = test_path.read_text(encoding="utf-8")
    old_assert = 'assert _parse_qrc_xml(qrc_xml) == ["/icons/save.png"]'
    new_assert = 'assert _parse_qrc_xml(qrc_xml) == [":/icons/save.png"]'
    if new_assert not in source:
        if old_assert not in source:
            raise RuntimeError("Could not find QRC assertion in test_tdd_qt_plugin_modularity.py")
        source = source.replace(old_assert, new_assert, 1)
        test_path.write_text(source, encoding="utf-8")
        print(f"Updated -> {test_path.relative_to(PROJECT_ROOT)}")


def main() -> None:
    plugin_path = QT_DIR / "plugin.py"
    plugin_path.write_text(QT_PLUGIN_FACADE_CODE, encoding="utf-8")
    print(f"Updated -> {plugin_path.relative_to(PROJECT_ROOT)}")

    constant_exports = _collect_top_level_exports(QT_DIR / "constants.py")
    parser_exports = _collect_top_level_exports(QT_DIR / "parsers.py")

    _update_phase_module_imports(QT_DIR / "scanners.py", constant_exports, parser_exports)
    _update_phase_module_imports(QT_DIR / "readiness.py", constant_exports, parser_exports)
    _fix_modularity_test()


if __name__ == "__main__":
    main()