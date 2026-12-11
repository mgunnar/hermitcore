"""Sync missing `constants.py` and `parsers.py` imports in `src/hermitcore/plugins/qt/state.py`.

Updates:
- src/hermitcore/plugins/qt/state.py
"""

from __future__ import annotations

import ast
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt"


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


def _sync_qt_imports(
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
        raise RuntimeError(f"Could not locate qt constants/parsers imports in {file_path}")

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

    updated = "".join(lines[: start_line - 1]) + "".join(replacement_blocks) + "".join(lines[end_line:])
    compile(updated, str(file_path), "exec")
    file_path.write_text(updated, encoding="utf-8")
    print(
        f"Updated -> {file_path.relative_to(PROJECT_ROOT)} "
        f"(constants={needed_constants}, parsers={needed_parsers})"
    )


def _verify_no_missing_qt_symbols(
    constant_exports: set[str],
    parser_exports: set[str],
) -> None:
    for py_file in sorted(QT_DIR.glob("*.py")):
        if py_file.name in ("__init__.py", "constants.py"):
            continue
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))

        defined_or_imported: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    defined_or_imported.add(alias.asname or alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    defined_or_imported.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined_or_imported.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        defined_or_imported.add(target.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                defined_or_imported.add(node.target.id)

        loaded = {
            node.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        expected_qt_symbols = loaded & (constant_exports | parser_exports)
        missing = sorted(expected_qt_symbols - defined_or_imported)
        if missing:
            raise RuntimeError(f"Unimported Qt symbols in {py_file.name}: {missing}")
    print("Verified: all Qt submodules import 100% of referenced constants and parsers.")


def main() -> None:
    constant_exports = _collect_top_level_exports(QT_DIR / "constants.py")
    parser_exports = _collect_top_level_exports(QT_DIR / "parsers.py")

    _sync_qt_imports(QT_DIR / "state.py", constant_exports, parser_exports)
    _verify_no_missing_qt_symbols(constant_exports, parser_exports)


if __name__ == "__main__":
    main()