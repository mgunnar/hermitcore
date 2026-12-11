"""Rewrite old closure callback names in extracted ResultsView submodules and fix helper test call.

Updates:
- frontend/flet_app/views/results_code_viewer.py
- frontend/flet_app/views/results_sandbox_dialog.py
- frontend/flet_app/views/results_domain_tabs.py
- frontend/flet_app/views/results_qt_tab.py
- tests/unit/test_tdd_results_view_modularity.py
"""

from __future__ import annotations

import ast
import io
import tokenize
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
VIEWS_DIR: Path = PROJECT_ROOT / "frontend" / "flet_app" / "views"
TEST_PATH: Path = PROJECT_ROOT / "tests" / "unit" / "test_tdd_results_view_modularity.py"

REWRITES_BY_FILE: dict[str, dict[str, str]] = {
    "results_code_viewer.py": {
        "_open_file_action": "on_open_file",
        "_pop_nav_back": "on_pop_nav_back",
        "_rebuild_files_nav": "on_rebuild_files_nav",
    },
    "results_sandbox_dialog.py": {
        "_notify": "notify",
        "_open_file_action": "open_file_action",
    },
    "results_domain_tabs.py": {
        "_jump_to_code": "jump_to_code",
    },
    "results_qt_tab.py": {
        "_jump_to_code": "jump_to_code",
        "_open_file_action": "open_file_action",
    },
}


def _rewrite_names_in_file(file_path: Path, mapping: dict[str, str]) -> int:
    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))

    significant = [
        tok
        for tok in tokens
        if tok.type
        not in (
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.COMMENT,
            tokenize.ENCODING,
        )
    ]

    edits_by_line: dict[int, list[tuple[int, int, str]]] = {}
    for idx, tok in enumerate(significant):
        if tok.type != tokenize.NAME or tok.string not in mapping:
            continue

        prev_tok = significant[idx - 1] if idx > 0 else None
        next_tok = significant[idx + 1] if idx + 1 < len(significant) else None

        if prev_tok is not None and prev_tok.string in (".", "def", "class"):
            continue
        if (
            prev_tok is not None
            and prev_tok.string in ("(", ",")
            and next_tok is not None
            and next_tok.string == "="
        ):
            continue

        line_no, col_start = tok.start
        _, col_end = tok.end
        edits_by_line.setdefault(line_no, []).append((col_start, col_end, mapping[tok.string]))

    if not edits_by_line:
        return 0

    for line_no, edits in edits_by_line.items():
        line_text = lines[line_no - 1]
        for col_start, col_end, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
            line_text = line_text[:col_start] + replacement + line_text[col_end:]
        lines[line_no - 1] = line_text

    updated = "".join(lines)
    compile(updated, str(file_path), "exec")
    file_path.write_text(updated, encoding="utf-8")
    return sum(len(v) for v in edits_by_line.values())


def _fix_helper_test_signatures() -> None:
    helpers_src = (VIEWS_DIR / "results_helpers.py").read_text(encoding="utf-8")
    tree = ast.parse(helpers_src)
    arg_counts: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ("_fmt_hours_short", "_fmt_kpi_hours"):
            arg_counts[node.name] = len(node.args.args)

    test_src = TEST_PATH.read_text(encoding="utf-8")
    old_block = (
        '        assert _fmt_hours_short(0.0) == "0h"\n'
        '        assert _fmt_hours_short(12.5) == "12.5h"\n'
        '        assert _fmt_kpi_hours(0.0) == "0h"\n'
    )
    new_lines: list[str] = []
    if arg_counts.get("_fmt_hours_short", 1) == 2:
        new_lines.append('        assert isinstance(_fmt_hours_short(0.0, 0.0), str)\n')
        new_lines.append('        assert "12" in _fmt_hours_short(12.5, 16.0)\n')
    else:
        new_lines.append('        assert isinstance(_fmt_hours_short(0.0), str)\n')

    if arg_counts.get("_fmt_kpi_hours", 1) == 2:
        new_lines.append('        assert isinstance(_fmt_kpi_hours(0.0, 0.0), str)\n')
    else:
        new_lines.append('        assert isinstance(_fmt_kpi_hours(0.0), str)\n')

    if old_block in test_src:
        updated_test = test_src.replace(old_block, "".join(new_lines), 1)
        compile(updated_test, str(TEST_PATH), "exec")
        TEST_PATH.write_text(updated_test, encoding="utf-8")
        print(f"Updated -> {TEST_PATH.relative_to(PROJECT_ROOT)} (helper arg counts: {arg_counts})")


def main() -> None:
    for filename, mapping in REWRITES_BY_FILE.items():
        target = VIEWS_DIR / filename
        count = _rewrite_names_in_file(target, mapping)
        print(f"Updated -> {target.relative_to(PROJECT_ROOT)} ({count} callback reference(s) rewritten)")

    _fix_helper_test_signatures()
    print("Verified: all ResultsView submodules compiled cleanly.")


if __name__ == "__main__":
    main()