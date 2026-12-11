"""Script 58: Corrige fixture inventory no TDD de presentation via AST e limpa snapshot duplicado."""

from __future__ import annotations

import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_presentation_modularity.py"
HISTORY_FILE = ROOT / "scripts" / ".refactor_history.json"

NEW_INVENTORY_EXPR = '{"solutions": [], "projects": [], "dependencies": [], "graph_cycles": []}'


def _fix_smoke_fixture() -> None:
    src = TEST_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TEST_PATH))

    target_stmt: ast.Assign | None = None
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.FunctionDef)
            and node.name == "test_build_presentation_from_data_views_smoke"
        ):
            for stmt in node.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and stmt.targets[0].id == "inventory"
                ):
                    target_stmt = stmt
                    break

    if target_stmt is None or target_stmt.lineno is None or target_stmt.end_lineno is None:
        raise RuntimeError(f"Atribuição 'inventory = ...' não encontrada em {TEST_PATH}")

    current_val = ast.get_source_segment(src, target_stmt.value) or ""
    if '"graph_cycles"' in current_val and '"dependencies": []' in current_val:
        print(f"No changes needed -> {TEST_PATH.relative_to(ROOT)}")
        return

    nl = "\r\n" if "\r\n" in src else "\n"
    indent = " " * target_stmt.col_offset
    lines = src.splitlines(keepends=True)
    lines[target_stmt.lineno - 1 : target_stmt.end_lineno] = [
        f"{indent}inventory = {NEW_INVENTORY_EXPR}{nl}"
    ]
    updated_src = "".join(lines)
    compile(updated_src, str(TEST_PATH), "exec")
    TEST_PATH.write_text(updated_src, encoding="utf-8")
    print(f"Updated -> {TEST_PATH.relative_to(ROOT)} (fixture inventory alinhada ao contrato real)")


def _prune_empty_wave6_snapshot() -> None:
    if not HISTORY_FILE.exists():
        return
    data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    if not isinstance(data, list) or len(data) < 2:
        return
    last = data[-1]
    prev = data[-2]
    if (
        last.get("label") == "Onda 6 - presentation.py modularizado"
        and last.get("summary") == prev.get("summary")
    ):
        data.pop()
        HISTORY_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Cleaned -> snapshot duplicado/vazio removido de {HISTORY_FILE.relative_to(ROOT)}")


def main() -> None:
    _fix_smoke_fixture()
    _prune_empty_wave6_snapshot()


if __name__ == "__main__":
    main()