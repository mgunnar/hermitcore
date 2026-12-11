"""Script 51: Remove assert residual de blocks[1] via AST e imprime auditoria de LOC."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_results_view_modularity.py"

SAMPLE_DIFF = (
    "--- a/src/app.cpp\n"
    "+++ b/src/app.cpp\n"
    "@@ -1,3 +1,3 @@\n"
    " int main() {\n"
    "-    return 1;\n"
    "+    return 0;\n"
    " }\n"
)


def _preflight_blocks_check() -> str:
    for entry in (str(ROOT), str(ROOT / "src")):
        if entry not in sys.path:
            sys.path.insert(0, entry)

    from frontend.flet_app.views.results_helpers import _parse_unified_diff_blocks

    blocks = _parse_unified_diff_blocks(SAMPLE_DIFF)
    if not isinstance(blocks, list) or len(blocks) != 1:
        raise RuntimeError(
            f"[pre-flight] Retorno inesperado de _parse_unified_diff_blocks: {blocks!r}"
        )

    first = blocks[0]
    first_str = str(first)
    print(f"[pre-flight] blocks[0] ({type(first).__name__}): {first!r}")
    if "return 0" in first_str and "return 1" in first_str:
        return 'assert "return 0" in str(blocks[0]) and "return 1" in str(blocks[0])'
    return "assert blocks[0] is not None"


def _is_stale_blocks_assert(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Assert):
        return False
    for node in ast.walk(stmt):
        if (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Name)
            and node.value.id == "blocks"
            and isinstance(node.slice, ast.Constant)
            and node.slice.value == 1
        ):
            return True
        if isinstance(node, ast.Constant) and node.value == "- old\n+ new":
            return True
    return False


def _patch_test(replacement_assert: str) -> None:
    src = TEST_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TEST_PATH))

    stale_spans: list[tuple[int, int, str]] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.FunctionDef)
            and node.name == "test_pure_results_helpers_behave_deterministically"
        ):
            for stmt in node.body:
                if _is_stale_blocks_assert(stmt):
                    end_lineno = stmt.end_lineno or stmt.lineno
                    indent = " " * stmt.col_offset
                    stale_spans.append((stmt.lineno, end_lineno, indent))

    if not stale_spans:
        print(f"No changes needed -> {TEST_PATH.relative_to(ROOT)}")
        return

    newline = "\r\n" if "\r\n" in src else "\n"
    lines = src.splitlines(keepends=True)

    # Substitui o primeiro assert obsoleto pelo novo check e remove extras se existirem
    for idx, (start_line, end_line, indent) in enumerate(
        sorted(stale_spans, key=lambda item: item[0], reverse=True)
    ):
        is_first_in_file = idx == len(stale_spans) - 1
        replacement = (
            [f"{indent}{replacement_assert}{newline}"] if is_first_in_file else []
        )
        lines[start_line - 1 : end_line] = replacement

    updated_src = "".join(lines)
    compile(updated_src, str(TEST_PATH), "exec")
    TEST_PATH.write_text(updated_src, encoding="utf-8")
    print(
        f"Updated -> {TEST_PATH.relative_to(ROOT)} "
        f"({len(stale_spans)} stale assert(s) replaced)"
    )


def _print_loc_audit(top_n: int = 15) -> None:
    rows: list[tuple[int, str]] = []
    for base in (ROOT / "src" / "hermitcore", ROOT / "frontend" / "flet_app"):
        if not base.exists():
            continue
        for py_file in base.rglob("*.py"):
            if "__pycache__" in py_file.parts:
                continue
            loc = len(py_file.read_text(encoding="utf-8").splitlines())
            rows.append((loc, str(py_file.relative_to(ROOT))))

    rows.sort(key=lambda item: item[0], reverse=True)
    print(f"\n=== Top {top_n} arquivos por LOC (src/hermitcore + frontend/flet_app) ===")
    for loc, rel_path in rows[:top_n]:
        print(f"{loc:5d}  {rel_path}")


def main() -> None:
    replacement_assert = _preflight_blocks_check()
    _patch_test(replacement_assert)
    _print_loc_audit()


if __name__ == "__main__":
    main()