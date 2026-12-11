"""Comment out optional tree-sitter skipped test in `test_wave2_ast_and_abi.py` and inspect `results_view` closures.

Updates:
- tests/unit/test_wave2_ast_and_abi.py
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
WAVE2_TEST_PATH: Path = PROJECT_ROOT / "tests" / "unit" / "test_wave2_ast_and_abi.py"
SEAMS_PATH: Path = PROJECT_ROOT / "artifacts" / "results_view_seams.json"


def _comment_skipped_treesitter_test() -> None:
    source = WAVE2_TEST_PATH.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tree = ast.parse(source, filename=str(WAVE2_TEST_PATH))

    target_fn: ast.FunctionDef | None = None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            end_ln = node.end_lineno or node.lineno
            if node.lineno <= 166 <= end_ln:
                target_fn = node
                break

    if target_fn is None:
        print("No active test function enclosing line 166 in test_wave2_ast_and_abi.py (already commented).")
        return

    start_ln = (
        min(d.lineno for d in target_fn.decorator_list)
        if target_fn.decorator_list
        else target_fn.lineno
    )
    end_ln = target_fn.end_lineno or target_fn.lineno

    banner = (
        "# [Disabled - Zero-Dependency Policy] Optional tree-sitter test commented out because\n"
        "# optional tree-sitter packages are not installed in this pure-stdlib environment.\n"
    )
    commented_block = banner + "".join(
        f"# {line}" if line.strip() else "#\n"
        for line in lines[start_ln - 1 : end_ln]
    )

    updated = "".join(lines[: start_ln - 1]) + commented_block + "".join(lines[end_ln:])
    compile(updated, str(WAVE2_TEST_PATH), "exec")
    WAVE2_TEST_PATH.write_text(updated, encoding="utf-8")
    print(
        f"Updated -> {WAVE2_TEST_PATH.relative_to(PROJECT_ROOT)} "
        f"(commented `{target_fn.name}` at L{start_ln}-L{end_ln})"
    )


def _inspect_results_view_seams() -> None:
    data = json.loads(SEAMS_PATH.read_text(encoding="utf-8"))

    print("\n=== 1. Inbound Imports of `results_view` ===")
    for item in data["inbound_imports"]:
        print(f"  {item['file']}:L{item['lineno']} -> from {item['module']} import {item['names']}")

    build_fn = next(f for f in data["functions"] if f["name"] == "build_results_view")
    internals = build_fn["internals"]

    print("\n=== 2. Heavy Closures & Captured Outer State in `build_results_view` ===")
    for cl in internals["nested_closures"]:
        print(
            f"  * {cl['name']} (L{cl['lineno']:04d}-L{cl['end_lineno']:04d}, {cl['loc']:03d} LOC)\n"
            f"      sig      : {cl['signature']}\n"
            f"      nonlocals: {cl['nonlocals']}\n"
            f"      siblings : {cl['calls_sibling_closures']}\n"
            f"      captures : {cl['captured_outer_vars']}"
        )

    print("\n=== 3. Major Section Comments in `build_results_view` ===")
    for sc in internals["section_comments"]:
        print(f"  L{sc['lineno']:04d}: {sc['text']}")


def main() -> None:
    _comment_skipped_treesitter_test()
    _inspect_results_view_seams()


if __name__ == "__main__":
    main()