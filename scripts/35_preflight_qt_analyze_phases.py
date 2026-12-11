"""Read-only inspection of internal section markers and local variables in `QtPlugin.analyze()`."""

from __future__ import annotations

import ast
import re
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_PLUGIN_PATH: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt" / "plugin.py"

_SECTION_COMMENT_RE = re.compile(r"^\s*#\s*(?:[-=]{3,}|(?:\d+[a-z]?|[A-Z])\.\s+.+|Phase\s+\d+.+|Step\s+\d+.+|Section\s+.+)", re.IGNORECASE)


def main() -> None:
    source = QT_PLUGIN_PATH.read_text(encoding="utf-8")
    lines = source.splitlines()
    tree = ast.parse(source, filename=str(QT_PLUGIN_PATH))

    qt_cls = next(
        node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "QtPlugin"
    )
    analyze_fn = next(
        node
        for node in qt_cls.body
        if isinstance(node, ast.FunctionDef) and node.name == "analyze"
    )

    print(f"=== QtPlugin.analyze() Lines {analyze_fn.lineno}-{analyze_fn.end_lineno} ===\n")
    print("--- Section Comments Inside analyze() ---")
    for lineno in range(analyze_fn.lineno, (analyze_fn.end_lineno or len(lines)) + 1):
        raw = lines[lineno - 1]
        stripped = raw.strip()
        if stripped.startswith("#") and (
            _SECTION_COMMENT_RE.match(raw) or len(stripped) > 45
        ):
            print(f"  L{lineno:04d}: {stripped}")

    print("\n--- Top-Level Statements & Local Variables in analyze() ---")
    for stmt in analyze_fn.body:
        end_ln = getattr(stmt, "end_lineno", stmt.lineno)
        loc = end_ln - stmt.lineno + 1
        kind = type(stmt).__name__
        label = ""
        if isinstance(stmt, ast.Assign):
            targets = [ast.unparse(t) for t in stmt.targets]
            label = f"assign {', '.join(targets)}"
        elif isinstance(stmt, ast.AnnAssign):
            label = f"ann_assign {ast.unparse(stmt.target)}"
        elif isinstance(stmt, ast.FunctionDef):
            label = f"nested_def {stmt.name}()"
        elif isinstance(stmt, ast.For):
            label = f"for {ast.unparse(stmt.target)} in ..."
        elif isinstance(stmt, ast.If):
            label = f"if {ast.unparse(stmt.test)[:60]}"
        if loc >= 8 or isinstance(stmt, (ast.FunctionDef, ast.Assign, ast.AnnAssign)):
            print(f"  L{stmt.lineno:04d}-L{end_ln:04d} ({loc:03d} LOC) [{kind}] {label}")


if __name__ == "__main__":
    main()