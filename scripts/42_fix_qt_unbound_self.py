"""Detect and fix unbound `self` references in extracted Qt plugin functions.

Updates:
- src/hermitcore/plugins/qt/constants.py
- src/hermitcore/plugins/qt/scanners.py
- src/hermitcore/plugins/qt/readiness.py
"""

from __future__ import annotations

import ast
import io
import tokenize
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt"
SERVICE_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "service"

QT_METADATA_CONSTANTS_BLOCK = '''QT_COMPONENT_ID: str = "qt"
QT_DISPLAY_NAME: str = "Qt Framework"
QT_SUPPORTED_LANGUAGES: tuple[str, ...] = ("cpp",)
'''

SELF_ATTR_REPLACEMENTS: dict[str, str] = {
    "component_id": "QT_COMPONENT_ID",
    "display_name": "QT_DISPLAY_NAME",
    "supported_languages": "QT_SUPPORTED_LANGUAGES",
}


def _find_unbound_self_lines(file_path: Path) -> list[tuple[int, str]]:
    """Return `(lineno, line_text)` for any `Name(id='self')` outside a method taking `self`."""
    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines()
    tree = ast.parse(source, filename=str(file_path))

    unbound_linenos: set[int] = set()

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self._has_self_stack: list[bool] = [False]

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            args = node.args.posonlyargs + node.args.args
            has_self = bool(args and args[0].arg == "self")
            self._has_self_stack.append(has_self or self._has_self_stack[-1])
            self.generic_visit(node)
            self._has_self_stack.pop()

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            args = node.args.posonlyargs + node.args.args
            has_self = bool(args and args[0].arg == "self")
            self._has_self_stack.append(has_self or self._has_self_stack[-1])
            self.generic_visit(node)
            self._has_self_stack.pop()

        def visit_Name(self, node: ast.Name) -> None:
            if node.id == "self" and not self._has_self_stack[-1]:
                unbound_linenos.add(node.lineno)

    _Visitor().visit(tree)
    return [(ln, lines[ln - 1]) for ln in sorted(unbound_linenos)]


def _ensure_qt_metadata_constants() -> None:
    constants_path = QT_DIR / "constants.py"
    source = constants_path.read_text(encoding="utf-8")
    if "QT_COMPONENT_ID" in source:
        return

    anchor = "VALID_QT_STRATEGIES"
    idx = source.find(anchor)
    if idx == -1:
        raise RuntimeError("Could not locate VALID_QT_STRATEGIES in constants.py")

    updated = source[:idx] + QT_METADATA_CONSTANTS_BLOCK + "\n" + source[idx:]
    compile(updated, str(constants_path), "exec")
    constants_path.write_text(updated, encoding="utf-8")
    print(f"Updated -> {constants_path.relative_to(PROJECT_ROOT)}")


def _replace_unbound_self_in_file(file_path: Path) -> int:
    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))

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
    used_constants: set[str] = set()

    idx = 0
    while idx < len(significant):
        tok = significant[idx]
        if tok.type == tokenize.NAME and tok.string == "self":
            if (
                idx + 2 < len(significant)
                and significant[idx + 1].string == "."
                and significant[idx + 2].type == tokenize.NAME
                and significant[idx + 2].string in SELF_ATTR_REPLACEMENTS
            ):
                attr_tok = significant[idx + 2]
                const_name = SELF_ATTR_REPLACEMENTS[attr_tok.string]
                used_constants.add(const_name)
                line_no, col_start = tok.start
                _, col_end = attr_tok.end
                edits_by_line.setdefault(line_no, []).append((col_start, col_end, const_name))
                idx += 3
                continue
        idx += 1

    if not edits_by_line:
        return 0

    for line_no, edits in edits_by_line.items():
        line_text = lines[line_no - 1]
        for col_start, col_end, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
            line_text = line_text[:col_start] + replacement + line_text[col_end:]
        lines[line_no - 1] = line_text

    updated = "".join(lines)

    # Ensure used metadata constants are imported from hermitcore.plugins.qt.constants
    tree = ast.parse(updated, filename=str(file_path))
    updated_lines = updated.splitlines(keepends=True)
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "hermitcore.plugins.qt.constants":
            existing = {alias.name for alias in node.names}
            merged = sorted(existing | used_constants)
            joined = ",\n    ".join(merged)
            import_block = f"from hermitcore.plugins.qt.constants import (\n    {joined},\n)\n"
            start_ln = node.lineno
            end_ln = node.end_lineno or node.lineno
            updated = (
                "".join(updated_lines[: start_ln - 1])
                + import_block
                + "".join(updated_lines[end_ln:])
            )
            break

    compile(updated, str(file_path), "exec")
    file_path.write_text(updated, encoding="utf-8")
    return sum(len(v) for v in edits_by_line.values())


def main() -> None:
    print("=== 1. Scanning Refactored Packages for Unbound `self` References ===")
    for pkg_dir in (QT_DIR, SERVICE_DIR):
        for py_file in sorted(pkg_dir.glob("*.py")):
            hits = _find_unbound_self_lines(py_file)
            for ln, text in hits:
                print(f"  FOUND {py_file.relative_to(PROJECT_ROOT)}:L{ln}: {text.strip()}")

    _ensure_qt_metadata_constants()

    for filename in ("scanners.py", "readiness.py"):
        target = QT_DIR / filename
        count = _replace_unbound_self_in_file(target)
        if count:
            print(f"Updated -> {target.relative_to(PROJECT_ROOT)} ({count} replacement(s))")

    print("\n=== 2. Post-Fix Verification ===")
    remaining_total = 0
    for pkg_dir in (QT_DIR, SERVICE_DIR):
        for py_file in sorted(pkg_dir.glob("*.py")):
            hits = _find_unbound_self_lines(py_file)
            remaining_total += len(hits)
            for ln, text in hits:
                print(f"  REMAINING {py_file.relative_to(PROJECT_ROOT)}:L{ln}: {text.strip()}")

    if remaining_total > 0:
        raise RuntimeError(f"Unbound `self` references still remain: {remaining_total}")
    print("Verified: 0 unbound `self` references in plugins/qt/ and service/.")


if __name__ == "__main__":
    main()