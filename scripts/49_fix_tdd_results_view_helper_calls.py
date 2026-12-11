"""Script 49: Alinha chamadas de helpers em test_tdd_results_view_modularity.py via AST."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPERS_PATH = ROOT / "frontend" / "flet_app" / "views" / "results_helpers.py"
TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_results_view_modularity.py"
TARGET_HELPERS = ("_fmt_hours_short", "_fmt_kpi_hours")


def _inspect_required_positional_args(src: str) -> dict[str, tuple[int, list[str]]]:
    tree = ast.parse(src, filename=str(HELPERS_PATH))
    specs: dict[str, tuple[int, list[str]]] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in TARGET_HELPERS:
            pos_params = [a.arg for a in (node.args.posonlyargs + node.args.args)]
            req_count = len(pos_params) - len(node.args.defaults)
            specs[node.name] = (req_count, pos_params)
    return specs


def _apply_span_replacements(src: str, edits: list[tuple[int, int, int, int, str]]) -> str:
    lines = src.splitlines(keepends=True)
    # Ordena do fim para o início para preservar offsets
    for lineno, col_off, end_lineno, end_col_off, replacement in sorted(
        edits, key=lambda item: (item[0], item[1]), reverse=True
    ):
        start_idx = lineno - 1
        end_idx = end_lineno - 1
        start_bytes = lines[start_idx].encode("utf-8")
        end_bytes = lines[end_idx].encode("utf-8")
        prefix = start_bytes[:col_off].decode("utf-8")
        suffix = end_bytes[end_col_off:].decode("utf-8")
        lines[start_idx : end_idx + 1] = [prefix + replacement + suffix]
    return "".join(lines)


def main() -> None:
    helpers_src = HELPERS_PATH.read_text(encoding="utf-8")
    specs = _inspect_required_positional_args(helpers_src)
    missing = [name for name in TARGET_HELPERS if name not in specs]
    if missing:
        raise RuntimeError(f"Helpers não encontrados em {HELPERS_PATH}: {missing}")

    test_src = TEST_PATH.read_text(encoding="utf-8")
    test_tree = ast.parse(test_src, filename=str(TEST_PATH))

    edits: list[tuple[int, int, int, int, str]] = []
    for node in ast.walk(test_tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Name) or node.func.id not in specs:
            continue
        if any(isinstance(arg, ast.Starred) for arg in node.args):
            continue

        req_count, _ = specs[node.func.id]
        if len(node.args) >= req_count:
            continue

        arg_texts = [
            ast.get_source_segment(test_src, arg) or "0.0"
            for arg in node.args
        ]
        pad_val = arg_texts[-1] if arg_texts else "0.0"
        while len(arg_texts) < req_count:
            arg_texts.append(pad_val)

        kw_texts = [
            ast.get_source_segment(test_src, kw) or ""
            for kw in node.keywords
        ]
        all_parts = [part for part in (*arg_texts, *kw_texts) if part]
        new_call = f"{node.func.id}({', '.join(all_parts)})"

        if (
            node.lineno is None
            or node.col_offset is None
            or node.end_lineno is None
            or node.end_col_offset is None
        ):
            raise RuntimeError(f"Offsets AST ausentes para chamada {node.func.id}")

        edits.append(
            (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset, new_call)
        )

    if not edits:
        print(f"No changes needed -> {TEST_PATH.relative_to(ROOT)} (specs={specs})")
        return

    updated_src = _apply_span_replacements(test_src, edits)
    compile(updated_src, str(TEST_PATH), "exec")
    TEST_PATH.write_text(updated_src, encoding="utf-8")
    print(
        f"Updated -> {TEST_PATH.relative_to(ROOT)} "
        f"({len(edits)} call(s) aligned; specs={specs})"
    )


if __name__ == "__main__":
    main()