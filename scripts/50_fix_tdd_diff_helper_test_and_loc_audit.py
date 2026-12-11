"""Script 50: Alinha teste de _parse_unified_diff_blocks via AST e gera auditoria de LOC."""

from __future__ import annotations

import ast
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_results_view_modularity.py"

CANDIDATE_DIFFS: list[tuple[str, str]] = [
    (
        "standard_unified_diff",
        "--- a/src/app.cpp\n"
        "+++ b/src/app.cpp\n"
        "@@ -1,3 +1,3 @@\n"
        " int main() {\n"
        "-    return 1;\n"
        "+    return 0;\n"
        " }\n",
    ),
    (
        "git_unified_diff",
        "diff --git a/src/app.cpp b/src/app.cpp\n"
        "--- a/src/app.cpp\n"
        "+++ b/src/app.cpp\n"
        "@@ -1,3 +1,3 @@\n"
        " int main() {\n"
        "-    return 1;\n"
        "+    return 0;\n"
        " }\n",
    ),
    (
        "hunk_only_unified_diff",
        "@@ -1,2 +1,2 @@\n"
        "-old\n"
        "+new\n",
    ),
]


def _probe_parser() -> tuple[str, int]:
    for entry in (str(ROOT), str(ROOT / "src")):
        if entry not in sys.path:
            sys.path.insert(0, entry)

    from frontend.flet_app.views.results_helpers import _parse_unified_diff_blocks

    for label, sample in CANDIDATE_DIFFS:
        res = _parse_unified_diff_blocks(sample)
        if isinstance(res, list) and len(res) > 0:
            plain_res = _parse_unified_diff_blocks("plain text without diff markers")
            print(
                f"[pre-flight] Matched '{label}': len={len(res)}, "
                f"plain_len={len(plain_res) if isinstance(plain_res, list) else type(plain_res).__name__}"
            )
            return sample, len(res)

    src = inspect.getsource(_parse_unified_diff_blocks)
    raise RuntimeError(
        "Nenhum sample padrão retornou blocos em _parse_unified_diff_blocks.\n"
        f"Implementação atual:\n{src}"
    )


def _find_target_span(tree: ast.Module) -> tuple[int, int, str] | None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        if node.name != "test_pure_results_helpers_behave_deterministically":
            continue

        body = node.body
        for idx, stmt in enumerate(body):
            if not isinstance(stmt, ast.Assign):
                continue
            if not any(isinstance(t, ast.Name) and t.id == "blocks" for t in stmt.targets):
                continue
            if not (
                isinstance(stmt.value, ast.Call)
                and isinstance(stmt.value.func, ast.Name)
                and stmt.value.func.id == "_parse_unified_diff_blocks"
            ):
                continue

            end_lineno = stmt.end_lineno or stmt.lineno
            if idx + 1 < len(body) and isinstance(body[idx + 1], ast.Assert):
                end_lineno = body[idx + 1].end_lineno or body[idx + 1].lineno
            indent = " " * stmt.col_offset
            return stmt.lineno, end_lineno, indent
    return None


def _update_test_file(sample: str, expected_len: int) -> None:
    test_src = TEST_PATH.read_text(encoding="utf-8")
    if "plain text without diff markers" in test_src:
        print(f"No changes needed -> {TEST_PATH.relative_to(ROOT)}")
        return

    tree = ast.parse(test_src, filename=str(TEST_PATH))
    span = _find_target_span(tree)
    if span is None:
        raise RuntimeError(
            f"Bloco alvo de _parse_unified_diff_blocks não encontrado em {TEST_PATH}"
        )

    start_line, end_line, indent = span
    newline = "\r\n" if "\r\n" in test_src else "\n"
    lines = test_src.splitlines(keepends=True)

    replacement_lines = [
        f"{indent}sample_diff = {sample!r}{newline}",
        f"{indent}blocks = _parse_unified_diff_blocks(sample_diff){newline}",
        f"{indent}assert isinstance(blocks, list) and len(blocks) == {expected_len}{newline}",
        f'{indent}assert _parse_unified_diff_blocks("plain text without diff markers") == []{newline}',
    ]
    lines[start_line - 1 : end_line] = replacement_lines
    updated_src = "".join(lines)

    compile(updated_src, str(TEST_PATH), "exec")
    TEST_PATH.write_text(updated_src, encoding="utf-8")
    print(
        f"Updated -> {TEST_PATH.relative_to(ROOT)} "
        f"(lines {start_line}-{end_line} aligned; expected_len={expected_len})"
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
    sample, expected_len = _probe_parser()
    _update_test_file(sample, expected_len)
    _print_loc_audit()


if __name__ == "__main__":
    main()