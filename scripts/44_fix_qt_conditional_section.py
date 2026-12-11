"""Restore conditional emission of Qt `ComponentSection` only when Qt is detected.

Updates:
- src/hermitcore/plugins/qt/readiness.py
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
READINESS_PATH: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt" / "readiness.py"


def _git_show_head_plugin() -> list[str]:
    proc = subprocess.run(
        ["git", "show", "HEAD:src/hermitcore/plugins/qt/plugin.py"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.splitlines()


def main() -> None:
    head_lines = _git_show_head_plugin()
    print("=== 1. Git HEAD QtPlugin.analyze Tail (L1755-L1846) ===")
    for ln in range(1755, len(head_lines) + 1):
        print(f"{ln:04d}: {head_lines[ln - 1]}")

    source = READINESS_PATH.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tree = ast.parse(source, filename=str(READINESS_PATH))

    emit_fn = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "emit_qt_findings_and_section"
    )

    # Locate the last `consolidator.<method>(...)` call in `emit_qt_findings_and_section`
    consolidator_calls: list[ast.Expr] = []
    for node in ast.walk(emit_fn):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            func = node.value.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "consolidator"
            ):
                consolidator_calls.append(node)

    if not consolidator_calls:
        raise RuntimeError("Could not locate any `consolidator.<method>(...)` call in emit_qt_findings_and_section")

    consolidator_calls.sort(key=lambda n: n.lineno)
    target_stmt = consolidator_calls[-1]
    method_name = target_stmt.value.func.attr  # type: ignore[union-attr]
    start_ln = target_stmt.lineno
    end_ln = target_stmt.end_lineno or start_ln

    prev_line = lines[start_ln - 2].strip() if start_ln >= 2 else ""
    if "any_qt_detected" in prev_line and prev_line.startswith("if "):
        print(f"\nGuard already present at L{start_ln - 1}: {prev_line}")
        return

    first_line = lines[start_ln - 1]
    indent = first_line[: len(first_line) - len(first_line.lstrip())]
    indented_block = "".join("    " + line for line in lines[start_ln - 1 : end_ln])
    guarded_block = (
        f"{indent}if (\n"
        f"{indent}    session.any_qt_detected\n"
        f"{indent}    or bool(session.tier_rows)\n"
        f"{indent}    or bool(session.qt_libs_seen)\n"
        f"{indent}    or bool(session.detected_versions)\n"
        f"{indent}):\n"
        f"{indented_block}"
    )

    updated = "".join(lines[: start_ln - 1]) + guarded_block + "".join(lines[end_ln:])
    compile(updated, str(READINESS_PATH), "exec")
    READINESS_PATH.write_text(updated, encoding="utf-8")
    print(
        f"\nUpdated -> {READINESS_PATH.relative_to(PROJECT_ROOT)} "
        f"(guarded `consolidator.{method_name}(...)` at L{start_ln}-L{end_ln})"
    )


if __name__ == "__main__":
    main()