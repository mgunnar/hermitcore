"""Script 68: Cria teste TDD de decomposição interna Onda 9 para results_code_viewer.py (idempotente)."""

from __future__ import annotations

import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _refactor_kit import ROOT, write_verified_python

TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_code_viewer_wave9_modularity.py"

TEST_CONTENT = '''"""Testes TDD de decomposição interna Onda 9 e contratos de results_code_viewer."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from frontend.flet_app.views import results_code_viewer

REPO_ROOT = Path(__file__).resolve().parents[2]
VIEWER_PATH = REPO_ROOT / "frontend" / "flet_app" / "views" / "results_code_viewer.py"

EXPECTED_PRIVATE_HELPERS = (
    "_build_qt_summary_bar",
    "_build_issue_nav_bar",
    "_render_single_annotation_card",
    "_populate_source_lines",
)


def _node_loc(node: ast.AST) -> int:
    start = getattr(node, "lineno", 0) or 0
    end = getattr(node, "end_lineno", start) or start
    return max(1, end - start + 1)


def _imported_hermitcore_modules(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("hermitcore"):
                    mods.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module.startswith("hermitcore"):
                mods.add(node.module)
    return mods


class TestCodeViewerWave9Modularity:
    def test_service_boundary_preserved(self) -> None:
        hc_imports = _imported_hermitcore_modules(VIEWER_PATH)
        illegal = {
            m
            for m in hc_imports
            if m != "hermitcore.service" and not m.startswith("hermitcore.service.")
        }
        assert not illegal, f"Import fora da fronteira hermitcore.service em results_code_viewer.py: {illegal}"

    def test_functions_stay_below_critical_threshold(self) -> None:
        tree = ast.parse(VIEWER_PATH.read_text(encoding="utf-8"), filename=str(VIEWER_PATH))
        fn_locs = {
            node.name: _node_loc(node)
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        assert "render_source_viewer" in fn_locs
        assert fn_locs["render_source_viewer"] < 240, (
            f"render_source_viewer ainda longa ({fn_locs['render_source_viewer']} LOC)."
        )
        for helper_name in EXPECTED_PRIVATE_HELPERS:
            assert helper_name in fn_locs, f"Sub-builder esperado ausente: {helper_name}"
            assert fn_locs[helper_name] < 240, (
                f"{helper_name} excede o teto de 240 LOC ({fn_locs[helper_name]} LOC)."
            )

    def test_public_signature_preserved(self) -> None:
        assert callable(getattr(results_code_viewer, "render_source_viewer", None))
        sig = inspect.signature(results_code_viewer.render_source_viewer)
        params = sig.parameters
        assert list(params.keys()) == [
            "file_path",
            "focus_line",
            "page",
            "state",
            "p",
            "sec_by_cid",
            "code_viewer_box",
            "qt_highlight_state",
            "nav_back_stack",
            "on_open_file",
            "on_pop_nav_back",
            "on_rebuild_files_nav",
            "on_select_file",
        ]
        assert params["focus_line"].default is None
        assert params["page"].kind == inspect.Parameter.KEYWORD_ONLY
        assert params["on_select_file"].kind == inspect.Parameter.KEYWORD_ONLY
'''


def main() -> None:
    print(write_verified_python(TEST_PATH, TEST_CONTENT, verify_symbols=False))


if __name__ == "__main__":
    main()