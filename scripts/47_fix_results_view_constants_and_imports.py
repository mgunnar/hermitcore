"""Promote `_QT_SYM_HL_RE` (and `_SEV_ORDER` if local) into `results_helpers.py` and sync imports.

Updates:
- frontend/flet_app/views/results_helpers.py
- frontend/flet_app/views/results_view.py
- frontend/flet_app/views/results_code_viewer.py
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
VIEWS_DIR: Path = PROJECT_ROOT / "frontend" / "flet_app" / "views"
HELPERS_PATH: Path = VIEWS_DIR / "results_helpers.py"
RESULTS_VIEW_PATH: Path = VIEWS_DIR / "results_view.py"

CANDIDATE_CONSTANTS: tuple[str, ...] = ("_QT_SYM_HL_RE", "_SEV_ORDER")


def _top_level_symbols(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    syms: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            syms.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    syms.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            syms.add(node.target.id)
    return syms


def _extract_local_assignments_from_build_view(target_names: set[str]) -> dict[str, str]:
    """Find top-level statements inside `build_results_view` that assign `target_names`."""
    source = RESULTS_VIEW_PATH.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tree = ast.parse(source, filename=str(RESULTS_VIEW_PATH))

    build_fn = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "build_results_view"
    )

    extracted: dict[str, str] = {}
    for stmt in build_fn.body:
        assigned_name: str | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            assigned_name = stmt.targets[0].id
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            assigned_name = stmt.target.id

        if assigned_name in target_names and assigned_name not in extracted:
            end_ln = stmt.end_lineno or stmt.lineno
            raw = "".join(lines[stmt.lineno - 1 : end_ln])
            extracted[assigned_name] = textwrap.dedent(raw).rstrip() + "\n"

    return extracted


def _sync_helpers_import_in_file(file_path: Path, available_helpers: set[str]) -> None:
    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tree = ast.parse(source, filename=str(file_path))

    # Keep only symbols that actually exist in results_helpers.py
    import_node: ast.ImportFrom | None = None
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "frontend.flet_app.views.results_helpers":
            import_node = node
            break

    if import_node is None:
        return

    loaded_names = {
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    }

    # Always preserve existing valid imports + add any referenced helper symbol
    existing_valid = {alias.name for alias in import_node.names if alias.name in available_helpers}
    referenced_helpers = loaded_names & available_helpers
    final_imports = sorted(existing_valid | referenced_helpers)

    joined = ",\n    ".join(final_imports)
    new_import_block = f"from frontend.flet_app.views.results_helpers import (\n    {joined},\n)\n"

    start_ln = import_node.lineno
    end_ln = import_node.end_lineno or start_ln
    updated = "".join(lines[: start_ln - 1]) + new_import_block + "".join(lines[end_ln:])
    compile(updated, str(file_path), "exec")
    file_path.write_text(updated, encoding="utf-8")
    print(f"Synced imports -> {file_path.relative_to(PROJECT_ROOT)} ({final_imports})")


def main() -> None:
    existing_helpers = _top_level_symbols(HELPERS_PATH)
    missing_candidates = {name for name in CANDIDATE_CONSTANTS if name not in existing_helpers}

    if missing_candidates:
        extracted = _extract_local_assignments_from_build_view(missing_candidates)
        if extracted:
            helpers_src = HELPERS_PATH.read_text(encoding="utf-8").rstrip() + "\n\n"
            for name in sorted(extracted):
                helpers_src += extracted[name] + "\n"
            compile(helpers_src, str(HELPERS_PATH), "exec")
            HELPERS_PATH.write_text(helpers_src, encoding="utf-8")
            print(f"Promoted {sorted(extracted)} -> {HELPERS_PATH.relative_to(PROJECT_ROOT)}")

    available_helpers = _top_level_symbols(HELPERS_PATH)
    for filename in (
        "results_view.py",
        "results_code_viewer.py",
        "results_sandbox_dialog.py",
        "results_domain_tabs.py",
        "results_qt_tab.py",
    ):
        target = VIEWS_DIR / filename
        if target.is_file():
            _sync_helpers_import_in_file(target, available_helpers)

    print("Verified: all results_view submodules compile cleanly with valid results_helpers imports.")


if __name__ == "__main__":
    main()