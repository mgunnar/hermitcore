"""Fix `from __future__ import annotations` placement in split Qt plugin modules.

Updates:
- src/hermitcore/plugins/qt/scanners.py
- src/hermitcore/plugins/qt/readiness.py
"""

from __future__ import annotations

import ast
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt"


def _normalize_module_header(file_path: Path) -> None:
    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tree = ast.parse(source, filename=str(file_path))

    if not tree.body:
        return

    first_stmt = tree.body[0]
    if (
        isinstance(first_stmt, ast.Expr)
        and isinstance(first_stmt.value, ast.Constant)
        and isinstance(first_stmt.value.value, str)
    ):
        doc_block = "".join(lines[first_stmt.lineno - 1 : first_stmt.end_lineno]).rstrip()
        scan_start_idx = 1
        cut_after_line = first_stmt.end_lineno or first_stmt.lineno
    else:
        doc_block = '"""Qt plugin module."""'
        scan_start_idx = 0
        cut_after_line = 0

    for stmt in tree.body[scan_start_idx:]:
        is_str_expr = (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )
        is_future_import = isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__"
        if is_str_expr or is_future_import:
            cut_after_line = stmt.end_lineno or stmt.lineno
        else:
            break

    remaining_body = "".join(lines[cut_after_line:]).lstrip("\r\n")
    fixed_source = f"{doc_block}\n\nfrom __future__ import annotations\n\n{remaining_body}"

    compile(fixed_source, str(file_path), "exec")
    file_path.write_text(fixed_source, encoding="utf-8")
    print(f"Fixed & compiled -> {file_path.relative_to(PROJECT_ROOT)}")


def main() -> None:
    for filename in ("scanners.py", "readiness.py"):
        _normalize_module_header(QT_DIR / filename)

    for py_file in sorted(QT_DIR.glob("*.py")):
        compile(py_file.read_text(encoding="utf-8"), str(py_file), "exec")
    print("All files in src/hermitcore/plugins/qt/ compiled cleanly.")


if __name__ == "__main__":
    main()