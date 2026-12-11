"""Decompose `frontend/flet_app/views/results_view.py` (3,981 LOC) into focused view modules.

Creates:
- frontend/flet_app/views/results_helpers.py
- frontend/flet_app/views/results_code_viewer.py
- frontend/flet_app/views/results_sandbox_dialog.py
- frontend/flet_app/views/results_domain_tabs.py
- frontend/flet_app/views/results_qt_tab.py
- tests/unit/test_tdd_results_view_modularity.py

Updates:
- frontend/flet_app/views/results_view.py
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
VIEWS_DIR: Path = PROJECT_ROOT / "frontend" / "flet_app" / "views"
RESULTS_VIEW_PATH: Path = VIEWS_DIR / "results_view.py"

RESULTS_MODULARITY_TEST_CODE = '''"""TDD verification of modular decomposition for `frontend.flet_app.views.results_view`."""

from __future__ import annotations

from pathlib import Path

from frontend.flet_app.views import results_view as rv
from frontend.flet_app.views.results_helpers import (
    _classify_issue_domain,
    _domain_badge,
    _fmt_hours_short,
    _fmt_kpi_hours,
    _parse_unified_diff_blocks,
    _split_dir_and_name,
)


class TestResultsViewModularity:
    """Ensure `results_view.py` delegates heavy builders and preserves public/test exports."""

    def test_results_view_orchestrator_reduced_below_2000_loc(self) -> None:
        rv_path = (
            Path(__file__).resolve().parents[2]
            / "frontend"
            / "flet_app"
            / "views"
            / "results_view.py"
        )
        loc = len(rv_path.read_text(encoding="utf-8").splitlines())
        assert loc < 2000, f"Expected slim results_view.py under 2000 LOC, got {loc}"

    def test_backward_compatible_helper_reexports(self) -> None:
        assert rv._classify_issue_domain is _classify_issue_domain
        assert rv._domain_badge is _domain_badge
        assert callable(rv.build_results_view)

    def test_pure_results_helpers_behave_deterministically(self) -> None:
        assert _fmt_hours_short(0.0) == "0h"
        assert _fmt_hours_short(12.5) == "12.5h"
        assert _fmt_kpi_hours(0.0) == "0h"
        assert _classify_issue_domain("SEC-CWE120-BUFFER") == "security"
        assert _classify_issue_domain("QUAL-COMPLEXITY") == "quality"
        assert _split_dir_and_name("src/core/engine.cpp") == ("src/core", "engine.cpp")

        blocks = _parse_unified_diff_blocks("Intro text\\n```diff\\n- old\\n+ new\\n```\\nOutro")
        assert len(blocks) == 3
        assert blocks[1] == ("diff", "- old\\n+ new")
'''


def _find_top_level_function(tree: ast.Module, name: str) -> ast.FunctionDef:
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise RuntimeError(f"Could not find top-level function `{name}`")


def _find_nested_function(parent: ast.FunctionDef, name: str) -> ast.FunctionDef:
    for node in parent.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise RuntimeError(f"Could not find nested function `{name}` inside `{parent.name}`")


def _extract_non_future_imports(tree: ast.Module, lines: list[str]) -> tuple[str, int]:
    """Extract only import statements (excluding `from __future__ import ...`) and the last import line."""
    import_chunks: list[str] = []
    last_import_line = 0
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            end_ln = node.end_lineno or node.lineno
            last_import_line = max(last_import_line, end_ln)
            if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                continue
            import_chunks.append("".join(lines[node.lineno - 1 : end_ln]).rstrip())
    return "\n".join(import_chunks) + "\n", last_import_line


def _extract_indented_fn_body(fn: ast.FunctionDef, lines: list[str]) -> str:
    """Return the function body indented by 4 spaces, regardless of multi-line signatures."""
    if not fn.body:
        return "    pass\n"
    first_stmt_line = fn.body[0].lineno
    last_stmt_line = fn.end_lineno or fn.body[-1].end_lineno or first_stmt_line
    raw_body = "".join(lines[first_stmt_line - 1 : last_stmt_line])
    dedented = textwrap.dedent(raw_body)
    return textwrap.indent(dedented.rstrip(), "    ") + "\n"


def main() -> None:
    source = RESULTS_VIEW_PATH.read_text(encoding="utf-8")
    total_lines = len(source.splitlines())
    if total_lines < 2200:
        print(f"results_view.py already decomposed ({total_lines} LOC); skipping extraction.")
        return

    lines = source.splitlines(keepends=True)
    tree = ast.parse(source, filename=str(RESULTS_VIEW_PATH))
    build_fn = _find_top_level_function(tree, "build_results_view")

    def slice_lines(start_1based: int, end_1based: int) -> str:
        return "".join(lines[start_1based - 1 : end_1based])

    header_imports, last_import_line = _extract_non_future_imports(tree, lines)

    # Top-level constants + pure functions between last_import_line+1 and build_fn.lineno-1
    helpers_raw = slice_lines(last_import_line + 1, build_fn.lineno - 1).strip()

    # Locate nested closures inside `build_results_view`
    render_sv_fn = _find_nested_function(build_fn, "_render_source_viewer")
    sandbox_fn = _find_nested_function(build_fn, "_open_sandbox_verifier_dialog")
    domain_icon_fn = _find_nested_function(build_fn, "_domain_rule_icon")
    domain_tab_fn = _find_nested_function(build_fn, "_build_domain_tab")
    qt_tab_fn = _find_nested_function(build_fn, "_build_qt_tab")

    # 1. results_helpers.py
    helpers_code = (
        '"""Pure formatting, domain classification, path splitting, and diff parsing helpers for ResultsView."""\n\n'
        "from __future__ import annotations\n\n"
        f"{header_imports}\n"
        f"{helpers_raw}\n"
    )
    compile(helpers_code, str(VIEWS_DIR / "results_helpers.py"), "exec")
    (VIEWS_DIR / "results_helpers.py").write_text(helpers_code, encoding="utf-8")
    print("Wrote -> frontend\\flet_app\\views\\results_helpers.py")

    helpers_tree = ast.parse(helpers_code)
    helper_symbols: list[str] = []
    for node in helpers_tree.body:
        if isinstance(node, ast.FunctionDef):
            helper_symbols.append(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    helper_symbols.append(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            helper_symbols.append(node.target.id)

    helper_import_block = (
        "from frontend.flet_app.views.results_helpers import (\n"
        f"    {',\n    '.join(sorted(set(helper_symbols)))},\n"
        ")\n"
    )

    # 2. results_code_viewer.py (`render_source_viewer`)
    sv_body = _extract_indented_fn_body(render_sv_fn, lines).replace(
        "_render_source_viewer(", "on_select_file("
    )
    code_viewer_module = (
        '"""Annotated source code viewer, inline diff renderer, and reference hover card for ResultsView."""\n\n'
        "from __future__ import annotations\n\n"
        f"{header_imports}\n"
        f"{helper_import_block}\n\n"
        "def render_source_viewer(\n"
        "    file_path: str,\n"
        "    focus_line: int | None = None,\n"
        "    *,\n"
        "    page: ft.Page,\n"
        "    state: AuditAppState,\n"
        "    p: dict[str, str],\n"
        "    sec_by_cid: dict[str, Any],\n"
        "    code_viewer_box: ft.Container,\n"
        "    qt_highlight_state: dict[str, bool],\n"
        "    nav_back_stack: list[dict[str, Any]],\n"
        "    on_open_file: Callable[[str], None],\n"
        "    on_pop_nav_back: Callable[[Any], None],\n"
        "    on_rebuild_files_nav: Callable[[], None],\n"
        "    on_select_file: Callable[[str, int | None], None],\n"
        ") -> None:\n"
        f"{sv_body}"
    )
    compile(code_viewer_module, str(VIEWS_DIR / "results_code_viewer.py"), "exec")
    (VIEWS_DIR / "results_code_viewer.py").write_text(code_viewer_module, encoding="utf-8")
    print("Wrote -> frontend\\flet_app\\views\\results_code_viewer.py")

    # 3. results_sandbox_dialog.py (`open_sandbox_verifier_dialog`)
    sb_body = _extract_indented_fn_body(sandbox_fn, lines)
    sandbox_module = (
        '"""Read-only sandbox compiler / clang-tidy verifier dialog for ResultsView."""\n\n'
        "from __future__ import annotations\n\n"
        f"{header_imports}\n"
        f"{helper_import_block}\n\n"
        "def open_sandbox_verifier_dialog(\n"
        "    *,\n"
        "    page: ft.Page,\n"
        "    audit: AuditDetailView,\n"
        "    p: dict[str, str],\n"
        "    notify: Callable[[str], None],\n"
        "    open_file_action: Callable[[str], None],\n"
        ") -> None:\n"
        f"{sb_body}"
    )
    compile(sandbox_module, str(VIEWS_DIR / "results_sandbox_dialog.py"), "exec")
    (VIEWS_DIR / "results_sandbox_dialog.py").write_text(sandbox_module, encoding="utf-8")
    print("Wrote -> frontend\\flet_app\\views\\results_sandbox_dialog.py")

    # 4. results_domain_tabs.py (`build_domain_tab`)
    di_body = _extract_indented_fn_body(domain_icon_fn, lines)
    dt_body = _extract_indented_fn_body(domain_tab_fn, lines).replace(
        "_domain_rule_icon(", "_domain_rule_icon_with_palette(p, "
    )
    domain_tabs_module = (
        '"""Specialized Quality and Security CWE domain tab builders for ResultsView."""\n\n'
        "from __future__ import annotations\n\n"
        f"{header_imports}\n"
        f"{helper_import_block}\n\n"
        "def _domain_rule_icon_with_palette(p: dict[str, str], rule_id: str) -> tuple[str, str]:\n"
        f"{di_body}\n\n\n"
        "def build_domain_tab(\n"
        "    sec_id: str,\n"
        "    domain_findings: list[FindingItemDTO],\n"
        "    title_txt: str,\n"
        "    empty_txt: str,\n"
        "    *,\n"
        "    p: dict[str, str],\n"
        "    sec_by_cid: dict[str, Any],\n"
        "    jump_to_code: Callable[..., None],\n"
        ") -> ft.Control:\n"
        f"{dt_body}"
    )
    compile(domain_tabs_module, str(VIEWS_DIR / "results_domain_tabs.py"), "exec")
    (VIEWS_DIR / "results_domain_tabs.py").write_text(domain_tabs_module, encoding="utf-8")
    print("Wrote -> frontend\\flet_app\\views\\results_domain_tabs.py")

    # 5. results_qt_tab.py (`build_qt_tab`)
    qt_body = _extract_indented_fn_body(qt_tab_fn, lines)
    qt_tab_module = (
        '"""Dedicated Qt Framework migration & removal workbench tab builder for ResultsView."""\n\n'
        "from __future__ import annotations\n\n"
        f"{header_imports}\n"
        f"{helper_import_block}\n\n"
        "def build_qt_tab(\n"
        "    qt_sec: Any,\n"
        "    *,\n"
        "    page: ft.Page,\n"
        "    p: dict[str, str],\n"
        "    jump_to_code: Callable[..., None],\n"
        "    open_file_action: Callable[[str], None],\n"
        ") -> tuple[ft.Control, int]:\n"
        f"{qt_body}"
    )
    compile(qt_tab_module, str(VIEWS_DIR / "results_qt_tab.py"), "exec")
    (VIEWS_DIR / "results_qt_tab.py").write_text(qt_tab_module, encoding="utf-8")
    print("Wrote -> frontend\\flet_app\\views\\results_qt_tab.py")

    # 6. Rebuild slim `results_view.py` replacing extracted sections with delegating wrappers
    replacements: list[tuple[int, int, str]] = [
        (
            last_import_line + 1,
            build_fn.lineno - 1,
            (
                "from frontend.flet_app.views.results_code_viewer import render_source_viewer\n"
                "from frontend.flet_app.views.results_domain_tabs import build_domain_tab as _build_domain_tab_impl\n"
                "from frontend.flet_app.views.results_helpers import (\n"
                "    _QT_SYM_HL_RE,\n"
                "    _SEV_ORDER,\n"
                "    _classify_issue_domain,\n"
                "    _domain_badge,\n"
                "    _fmt_hours_short,\n"
                "    _fmt_kpi_hours,\n"
                "    _parse_unified_diff_blocks,\n"
                "    _split_dir_and_name,\n"
                ")\n"
                "from frontend.flet_app.views.results_qt_tab import build_qt_tab as _build_qt_tab_impl\n"
                "from frontend.flet_app.views.results_sandbox_dialog import open_sandbox_verifier_dialog\n\n\n"
            ),
        ),
        (
            render_sv_fn.lineno,
            render_sv_fn.end_lineno or render_sv_fn.lineno,
            (
                "    def _render_source_viewer(file_path: str, focus_line: int | None = None) -> None:\n"
                "        render_source_viewer(\n"
                "            file_path,\n"
                "            focus_line,\n"
                "            page=page,\n"
                "            state=state,\n"
                "            p=p,\n"
                "            sec_by_cid=sec_by_cid,\n"
                "            code_viewer_box=code_viewer_box,\n"
                "            qt_highlight_state=qt_highlight_state,\n"
                "            nav_back_stack=nav_back_stack,\n"
                "            on_open_file=_open_file_action,\n"
                "            on_pop_nav_back=_pop_nav_back,\n"
                "            on_rebuild_files_nav=_rebuild_files_nav,\n"
                "            on_select_file=_render_source_viewer,\n"
                "        )\n"
            ),
        ),
        (
            sandbox_fn.lineno,
            sandbox_fn.end_lineno or sandbox_fn.lineno,
            (
                "    def _open_sandbox_verifier_dialog(_e=None) -> None:\n"
                "        open_sandbox_verifier_dialog(\n"
                "            page=page,\n"
                "            audit=audit,\n"
                "            p=p,\n"
                "            notify=_notify,\n"
                "            open_file_action=_open_file_action,\n"
                "        )\n"
            ),
        ),
        (
            domain_icon_fn.lineno,
            domain_tab_fn.end_lineno or domain_tab_fn.lineno,
            (
                "    def _build_domain_tab(\n"
                "        sec_id: str,\n"
                "        domain_findings: list[FindingItemDTO],\n"
                "        title_txt: str,\n"
                "        empty_txt: str,\n"
                "    ) -> ft.Control:\n"
                "        return _build_domain_tab_impl(\n"
                "            sec_id,\n"
                "            domain_findings,\n"
                "            title_txt,\n"
                "            empty_txt,\n"
                "            p=p,\n"
                "            sec_by_cid=sec_by_cid,\n"
                "            jump_to_code=_jump_to_code,\n"
                "        )\n"
            ),
        ),
        (
            qt_tab_fn.lineno,
            qt_tab_fn.end_lineno or qt_tab_fn.lineno,
            (
                "    def _build_qt_tab(qt_sec) -> tuple[ft.Control, int]:\n"
                "        return _build_qt_tab_impl(\n"
                "            qt_sec,\n"
                "            page=page,\n"
                "            p=p,\n"
                "            jump_to_code=_jump_to_code,\n"
                "            open_file_action=_open_file_action,\n"
                "        )\n"
            ),
        ),
    ]

    new_lines = list(lines)
    for start_ln, end_ln, replacement_text in sorted(replacements, key=lambda r: r[0], reverse=True):
        new_lines[start_ln - 1 : end_ln] = [replacement_text]

    updated_rv = "".join(new_lines)
    compile(updated_rv, str(RESULTS_VIEW_PATH), "exec")
    RESULTS_VIEW_PATH.write_text(updated_rv, encoding="utf-8")
    new_loc = len(updated_rv.splitlines())
    print(f"Updated -> frontend\\flet_app\\views\\results_view.py ({total_lines} LOC -> {new_loc} LOC)")

    test_path = PROJECT_ROOT / "tests" / "unit" / "test_tdd_results_view_modularity.py"
    test_path.write_text(RESULTS_MODULARITY_TEST_CODE, encoding="utf-8")
    print(f"Wrote -> {test_path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()