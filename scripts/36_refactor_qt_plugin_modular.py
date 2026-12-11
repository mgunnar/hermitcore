"""Decompose `src/hermitcore/plugins/qt/plugin.py` (1,846 LOC) into focused submodules.

Creates:
- src/hermitcore/plugins/qt/constants.py
- src/hermitcore/plugins/qt/parsers.py
- src/hermitcore/plugins/qt/state.py
- src/hermitcore/plugins/qt/scanners.py
- src/hermitcore/plugins/qt/readiness.py
- tests/unit/test_tdd_qt_plugin_modularity.py

Updates:
- src/hermitcore/plugins/qt/plugin.py
- src/hermitcore/plugins/qt/__init__.py
"""

from __future__ import annotations

import ast
import io
import textwrap
import tokenize
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt"
PLUGIN_PATH: Path = QT_DIR / "plugin.py"

CROSS_PHASE_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("qt_libs_seen", "set[str]", "field(default_factory=set)"),
    ("any_qt_detected", "bool", "False"),
    ("include_fan_in_by_scope", "dict[str, int]", "field(default_factory=dict)"),
    ("includer_label_by_scope", "dict[str, str]", "field(default_factory=dict)"),
    ("tier_rows", "list[dict[str, Any]]", "field(default_factory=list)"),
    ("qt_units", "list[dict[str, Any]]", "field(default_factory=list)"),
    ("tier_counts", "dict[str, int]", "field(default_factory=dict)"),
    ("quick_wins_count", "int", "0"),
    ("impl_only_count", "int", "0"),
    ("header_public_count", "int", "0"),
    ("core_units_count", "int", "0"),
)

HELPER_METHOD_MAP: dict[str, str] = {
    "_rel_display": "session.rel_display",
    "_safe_path": "session.safe_path",
    "_scope_keys_for_file": "session.scope_keys_for_file",
    "_record_scope_file": "session.record_scope_file",
}

QT_INIT_CODE = '''"""Qt framework technology plugin (version-agnostic Qt 4/5/6, supporting framework removal, upgrade, and audit)."""

from __future__ import annotations

from hermitcore.plugins.qt.constants import QT_STRATEGY_LABELS, VALID_QT_STRATEGIES
from hermitcore.plugins.qt.parsers import _match_qt_lib, load_qt_knowledge
from hermitcore.plugins.qt.plugin import QtPlugin

__all__ = [
    "QT_STRATEGY_LABELS",
    "QtPlugin",
    "VALID_QT_STRATEGIES",
    "_match_qt_lib",
    "load_qt_knowledge",
]
'''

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
    """Deep Qt 4 / Qt 5 / Qt 6 audit, removal-readiness, and upgrade compatibility plugin."""

    component_id = "plugin.qt"
    display_name = "Qt Framework (Qt 4/5/6)"
    supported_languages = ("c", "cpp")

    def get_rules(self) -> list[RuleDefinition]:
        return list(QT_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        session = QtAuditSession.from_context(context)
        scan_qt_artifacts_and_versions(session)
        scan_qt_includes(session)
        scan_qt_cpp_symbols(session)
        scan_qt_binaries_and_fanin(session, consolidator)
        compute_qt_removal_readiness(session, consolidator)
        emit_qt_findings_and_section(session, consolidator)
'''

QT_MODULARITY_TEST_CODE = '''"""TDD verification of modular decomposition for `hermitcore.plugins.qt`."""

from __future__ import annotations

from pathlib import Path

from hermitcore.plugins.qt import (
    QT_STRATEGY_LABELS,
    QtPlugin,
    VALID_QT_STRATEGIES,
    _match_qt_lib,
    load_qt_knowledge,
)
from hermitcore.plugins.qt.parsers import (
    _classify_qt_header,
    _decode_qt_hex_version,
    _is_domain_layer_path,
    _is_qt_version_guarded,
    _is_ui_layer_path,
    _parse_qrc_xml,
    _parse_ui_xml,
)


class TestQtPluginModularity:
    """Ensure `plugin.py` is a compact orchestrator and pure helpers remain independently testable."""

    def test_plugin_orchestrator_file_is_under_100_loc(self) -> None:
        plugin_file = Path(__file__).resolve().parents[2] / "src" / "hermitcore" / "plugins" / "qt" / "plugin.py"
        loc = len(plugin_file.read_text(encoding="utf-8").splitlines())
        assert loc < 100, f"Expected slim QtPlugin orchestrator under 100 LOC, got {loc}"

    def test_backward_compatible_reexports_from_package_and_plugin_module(self) -> None:
        from hermitcore.plugins.qt import plugin as plugin_mod

        assert plugin_mod.QtPlugin is QtPlugin
        assert plugin_mod.VALID_QT_STRATEGIES == VALID_QT_STRATEGIES
        assert plugin_mod.QT_STRATEGY_LABELS == QT_STRATEGY_LABELS
        assert plugin_mod.load_qt_knowledge is load_qt_knowledge
        assert plugin_mod._match_qt_lib is _match_qt_lib

    def test_pure_qt_parsers_and_classifiers_behave_deterministically(self) -> None:
        kb = load_qt_knowledge()
        qt_modules = kb.get("qt_modules", {})

        assert _decode_qt_hex_version("0x050f02") == "5.15.2"
        assert _is_qt_version_guarded("QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)") is True
        assert _is_domain_layer_path("src/domain/order_service.cpp") is True
        assert _is_ui_layer_path("src/ui/main_window.cpp") is True
        assert _classify_qt_header("QtWidgets/QMainWindow", qt_modules) == "QtWidgets"

        lib_match = _match_qt_lib("Qt5Core.lib", qt_modules)
        assert lib_match is not None
        assert lib_match[0] == "QtCore"

        qrc_xml = "<RCC><qresource prefix='/icons'><file>save.png</file></qresource></RCC>"
        assert _parse_qrc_xml(qrc_xml) == ["/icons/save.png"]

        ui_xml = (
            "<ui version='4.0'>"
            "<customwidgets><customwidget><class>MyPlotWidget</class></customwidget></customwidgets>"
            "<connections><connection><sender>btn</sender></connection></connections>"
            "</ui>"
        )
        custom_widgets, conn_count = _parse_ui_xml(ui_xml)
        assert conn_count == 1
        assert custom_widgets[0]["class"] == "MyPlotWidget"
'''


def _rewrite_session_references(
    code_block: str,
    session_fields: set[str],
    helper_map: dict[str, str],
) -> str:
    """Rewrite references to `session_fields` and `helper_map` using exact token positions."""
    lines = code_block.splitlines(keepends=True)
    tokens = list(tokenize.generate_tokens(io.StringIO(code_block).readline))

    significant = [
        tok
        for tok in tokens
        if tok.type
        not in (
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.COMMENT,
            tokenize.ENCODING,
        )
    ]

    edits_by_line: dict[int, list[tuple[int, int, str]]] = {}

    for idx, tok in enumerate(significant):
        if tok.type != tokenize.NAME:
            continue

        prev_tok = significant[idx - 1] if idx > 0 else None
        next_tok = significant[idx + 1] if idx + 1 < len(significant) else None

        if prev_tok is not None and prev_tok.string in (".", "def", "class", "for"):
            continue

        if (
            prev_tok is not None
            and prev_tok.string in ("(", ",")
            and next_tok is not None
            and next_tok.string == "="
        ):
            continue

        replacement: str | None = None
        if tok.string in helper_map:
            replacement = helper_map[tok.string]
        elif tok.string in session_fields:
            replacement = f"session.{tok.string}"

        if replacement is not None:
            line_no, col_start = tok.start
            _, col_end = tok.end
            edits_by_line.setdefault(line_no, []).append((col_start, col_end, replacement))

    for line_no, edits in edits_by_line.items():
        line_text = lines[line_no - 1]
        for col_start, col_end, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
            line_text = line_text[:col_start] + replacement + line_text[col_end:]
        lines[line_no - 1] = line_text

    return "".join(lines)


def _extract_assigned_session_fields(init_source: str) -> list[tuple[str, str]]:
    """Extract `(field_name, annotation_str)` in order from `QtPlugin.analyze` initialization block."""
    tree = ast.parse(init_source)
    fields: list[tuple[str, str]] = []
    seen: set[str] = set()

    for stmt in tree.body:
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            if name not in seen:
                seen.add(name)
                fields.append((name, ast.unparse(stmt.annotation)))
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id not in seen:
                    seen.add(target.id)
                    fields.append((target.id, "Any"))
    return fields


def main() -> None:
    print(f"[Script 36] Inspecting {PLUGIN_PATH.relative_to(PROJECT_ROOT)}...")
    source = PLUGIN_PATH.read_text(encoding="utf-8")
    total_lines = len(source.splitlines())
    if total_lines < 300:
        print(f"[Script 36] plugin.py already has {total_lines} LOC (< 300); skipping extraction.")
        return

    lines = source.splitlines(keepends=True)

    def slice_lines(start_1based: int, end_1based: int) -> str:
        return "".join(lines[start_1based - 1 : end_1based])

    imports_block = slice_lines(1, 20).rstrip() + "\n"

    # 1. constants.py (L0021-L0101)
    constants_body = slice_lines(21, 101).rstrip() + "\n"
    constants_code = (
        '"""Constants, strategy definitions, and compiled regexes for the Qt plugin."""\n\n'
        "from __future__ import annotations\n\n"
        "import re\n\n"
        f"{constants_body}"
    )
    ast.parse(constants_code)
    (QT_DIR / "constants.py").write_text(constants_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\plugins\\qt\\constants.py")

    # 2. parsers.py (L0103-L0176 and L0181-L0229, omitting line 178 QT_RULES)
    parsers_part1 = slice_lines(103, 176).rstrip() + "\n\n\n"
    parsers_part2 = slice_lines(181, 229).rstrip() + "\n"
    parsers_code = (
        '"""Pure XML, version-decoding, layer-classification, and Qt library/header matching helpers."""\n\n'
        "from __future__ import annotations\n\n"
        "import xml.etree.ElementTree as ET\n"
        "from pathlib import Path\n"
        "from typing import Any\n\n"
        "from hermitcore.knowledge import load_knowledge\n"
        "from hermitcore.plugins.qt.constants import (\n"
        "    _DOMAIN_PATH_SEGMENTS,\n"
        "    _QT_LIB_RE,\n"
        "    _QT_UNIT_PAIR_EXTS,\n"
        "    _QT_VERSION_GUARD_RE,\n"
        "    _UI_PATH_SEGMENTS,\n"
        ")\n\n"
        f"{parsers_part1}{parsers_part2}"
    )
    ast.parse(parsers_code)
    (QT_DIR / "parsers.py").write_text(parsers_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\plugins\\qt\\parsers.py")

    # 3. state.py (L0244-L0390)
    raw_init_block = textwrap.dedent(slice_lines(244, 353))
    init_fields = _extract_assigned_session_fields(raw_init_block)
    all_field_names: set[str] = (
        {"context"}
        | {name for name, _ in init_fields}
        | {name for name, _, _ in CROSS_PHASE_FIELDS}
    )

    dataclass_field_lines: list[str] = ["    context: AnalysisContext"]
    for fname, ftype in init_fields:
        dataclass_field_lines.append(f"    {fname}: {ftype}")
    for fname, ftype, fdefault in CROSS_PHASE_FIELDS:
        dataclass_field_lines.append(f"    {fname}: {ftype} = {fdefault}")

    constructor_kwargs = ",\n            ".join(
        ["context=context"] + [f"{fname}={fname}" for fname, _ in init_fields]
    )
    indented_init = textwrap.indent(raw_init_block.rstrip(), "        ")

    raw_helpers_block = textwrap.dedent(slice_lines(355, 390))
    rewritten_helpers = _rewrite_session_references(
        raw_helpers_block,
        session_fields=all_field_names,
        helper_map=HELPER_METHOD_MAP,
    )
    method_defs_lines: list[str] = []
    for line in rewritten_helpers.splitlines():
        if line.startswith("def _"):
            stripped_def = line.replace("def _", "def ", 1)
            paren_idx = stripped_def.index("(")
            after_paren = stripped_def[paren_idx + 1 :]
            if after_paren.lstrip().startswith(")"):
                stripped_def = stripped_def[: paren_idx + 1] + "self" + after_paren
            else:
                stripped_def = stripped_def[: paren_idx + 1] + "self, " + after_paren
            method_defs_lines.append("    " + stripped_def)
        else:
            method_defs_lines.append(("    " + line).replace("session.", "self."))

    methods_code = "\n".join(method_defs_lines).rstrip() + "\n"

    state_code = (
        '"""Typed audit session state and path/scope tracking helpers for the Qt plugin."""\n\n'
        "from __future__ import annotations\n\n"
        "from dataclasses import dataclass, field\n"
        "from pathlib import Path\n"
        "from typing import Any\n\n"
        "from hermitcore.config import AuditConfig\n"
        "from hermitcore.core.contracts import AnalysisContext\n"
        "from hermitcore.languages.common.lexer import LexicalScanArtifacts\n"
        "from hermitcore.models.audit import AuditResult\n"
        "from hermitcore.models.finding import EvidenceItem\n"
        "from hermitcore.plugins.qt.constants import (\n"
        "    QT_STRATEGY_LABELS,\n"
        "    VALID_QT_STRATEGIES,\n"
        "    _QT_HEADER_EXTS,\n"
        "    _QT_UNIT_PAIR_EXTS,\n"
        ")\n"
        "from hermitcore.plugins.qt.parsers import _logical_unit_key_for_unowned, load_qt_knowledge\n"
        "from hermitcore.util.safe_paths import anonymize_path_str, canonical_key\n\n\n"
        "@dataclass\n"
        "class QtAuditSession:\n"
        '    """Mutable per-audit session holding Qt metrics, evidences, and scope mappings."""\n\n'
        + "\n".join(dataclass_field_lines)
        + "\n\n    @classmethod\n"
        + "    def from_context(cls, context: AnalysisContext) -> QtAuditSession:\n"
        + f"{indented_init}\n"
        + "        return cls(\n"
        + f"            {constructor_kwargs},\n"
        + "        )\n\n"
        + f"{methods_code}"
    )
    ast.parse(state_code)
    (QT_DIR / "state.py").write_text(state_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\plugins\\qt\\state.py")

    constants_tree = ast.parse(constants_code)
    constant_exports = sorted(
        target.id
        for node in constants_tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    )
    parsers_tree = ast.parse(parsers_code)
    parser_exports = sorted(
        node.name
        for node in parsers_tree.body
        if isinstance(node, ast.FunctionDef)
    )

    shared_phase_header = (
        f"{imports_block}\n"
        "from hermitcore.plugins.qt.constants import (\n"
        f"    {',\n    '.join(constant_exports)},\n"
        ")\n"
        "from hermitcore.plugins.qt.parsers import (\n"
        f"    {',\n    '.join(parser_exports)},\n"
        ")\n"
        "from hermitcore.plugins.qt.state import QtAuditSession\n\n"
    )

    def build_phase_fn(fn_sig: str, start_ln: int, end_ln: int) -> str:
        raw_block = slice_lines(start_ln, end_ln)
        rewritten = _rewrite_session_references(
            raw_block,
            session_fields=all_field_names,
            helper_map=HELPER_METHOD_MAP,
        )
        return f"{fn_sig}:\n{rewritten.rstrip()}\n"

    # 4. scanners.py (Phases 1, 2, 3, 4-5)
    p1_fn = build_phase_fn("def scan_qt_artifacts_and_versions(session: QtAuditSession) -> None", 392, 544)
    p2_fn = build_phase_fn("def scan_qt_includes(session: QtAuditSession) -> None", 546, 617)
    p3_fn = build_phase_fn("def scan_qt_cpp_symbols(session: QtAuditSession) -> None", 619, 909)
    p45_fn = build_phase_fn(
        "def scan_qt_binaries_and_fanin(session: QtAuditSession, consolidator: AuditConsolidator) -> None",
        911,
        1066,
    )
    scanners_code = (
        '"""Modular Qt source, build-system, binary, and include-fan-in scanners (Phases 1-5)."""\n\n'
        f"{shared_phase_header}\n"
        f"{p1_fn}\n\n"
        f"{p2_fn}\n\n"
        f"{p3_fn}\n\n"
        f"{p45_fn}"
    )
    ast.parse(scanners_code)
    (QT_DIR / "scanners.py").write_text(scanners_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\plugins\\qt\\scanners.py")

    # 5. readiness.py (Phases 6 & 7)
    p6_fn = build_phase_fn(
        "def compute_qt_removal_readiness(session: QtAuditSession, consolidator: AuditConsolidator) -> None",
        1068,
        1585,
    )
    p7_fn = build_phase_fn(
        "def emit_qt_findings_and_section(session: QtAuditSession, consolidator: AuditConsolidator) -> None",
        1587,
        1846,
    )
    readiness_code = (
        '"""Qt 3-tier removal readiness scoring, wave planning, and finding/section emission (Phases 6-7)."""\n\n'
        f"{shared_phase_header}\n"
        f"{p6_fn}\n\n"
        f"{p7_fn}"
    )
    ast.parse(readiness_code)
    (QT_DIR / "readiness.py").write_text(readiness_code, encoding="utf-8")
    print("Wrote -> src\\hermitcore\\plugins\\qt\\readiness.py")

    # 6. Replace plugin.py and __init__.py
    PLUGIN_PATH.write_text(QT_PLUGIN_FACADE_CODE, encoding="utf-8")
    print("Updated -> src\\hermitcore\\plugins\\qt\\plugin.py")

    (QT_DIR / "__init__.py").write_text(QT_INIT_CODE, encoding="utf-8")
    print("Updated -> src\\hermitcore\\plugins\\qt\\__init__.py")

    # 7. Write TDD modularity test suite
    test_path = PROJECT_ROOT / "tests" / "unit" / "test_tdd_qt_plugin_modularity.py"
    test_path.write_text(QT_MODULARITY_TEST_CODE, encoding="utf-8")
    print(f"Wrote -> {test_path.relative_to(PROJECT_ROOT)}")
    print("[Script 36] Done.")


if __name__ == "__main__":
    main()