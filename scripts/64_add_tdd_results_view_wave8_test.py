"""Script 64: Cria teste TDD de modularidade Onda 8 para results_view (idempotente)."""

from __future__ import annotations

import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _refactor_kit import ROOT, write_verified_python

TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_results_view_wave8_modularity.py"

TEST_CONTENT = '''"""Testes TDD de modularidade Onda 8, fronteira GUI->Service e teto de LOC em results_view."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from frontend.flet_app.views import results_view

REPO_ROOT = Path(__file__).resolve().parents[2]
VIEWS_DIR = REPO_ROOT / "frontend" / "flet_app" / "views"

EXPECTED_WAVE8_MODULES = {
    "results_overview_tab.py": ("build_verdict_strip", "build_overview_tab"),
    "results_code_explorer_tab.py": ("build_code_explorer_tab",),
    "results_findings_tab.py": ("build_tasks_tab", "build_findings_tab"),
    "results_reports_tab.py": ("build_reports_tab", "build_patches_tab"),
}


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


class TestResultsViewWave8Modularity:
    def test_wave8_submodules_exist_and_respect_service_boundary(self) -> None:
        for filename in EXPECTED_WAVE8_MODULES:
            path = VIEWS_DIR / filename
            assert path.exists(), f"Submódulo Onda 8 ausente: {filename}"

            hc_imports = _imported_hermitcore_modules(path)
            illegal = {
                m
                for m in hc_imports
                if m != "hermitcore.service" and not m.startswith("hermitcore.service.")
            }
            assert not illegal, f"Import fora da fronteira hermitcore.service em {filename}: {illegal}"

    def test_facade_and_extracted_functions_stay_below_critical_threshold(self) -> None:
        facade_path = VIEWS_DIR / "results_view.py"
        facade_src = facade_path.read_text(encoding="utf-8")
        assert len(facade_src.splitlines()) < 480, (
            f"results_view.py ainda está extenso ({len(facade_src.splitlines())} LOC)."
        )

        targets = [facade_path, *(VIEWS_DIR / name for name in EXPECTED_WAVE8_MODULES)]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_loc = _node_loc(node)
                    assert fn_loc < 250, (
                        f"{path.name}:{node.name} excede o teto crítico ({fn_loc} LOC >= 250)."
                    )

    def test_wave8_builders_are_exported_and_callable(self) -> None:
        from frontend.flet_app.views import (
            results_code_explorer_tab,
            results_findings_tab,
            results_overview_tab,
            results_reports_tab,
        )

        modules = {
            "results_overview_tab.py": results_overview_tab,
            "results_code_explorer_tab.py": results_code_explorer_tab,
            "results_findings_tab.py": results_findings_tab,
            "results_reports_tab.py": results_reports_tab,
        }
        for filename, expected_fns in EXPECTED_WAVE8_MODULES.items():
            mod = modules[filename]
            for fn_name in expected_fns:
                assert callable(getattr(mod, fn_name, None)), (
                    f"Builder '{fn_name}' ausente ou não chamável em {filename}"
                )

    def test_public_signature_and_reexports_preserved(self) -> None:
        for sym in ("build_results_view", "_classify_issue_domain", "_domain_badge"):
            assert callable(getattr(results_view, sym, None)), f"Símbolo público ausente: {sym}"

        sig = inspect.signature(results_view.build_results_view)
        params = sig.parameters
        assert list(params.keys()) == ["page", "state", "file_picker", "on_reload"]
        assert params["file_picker"].kind == inspect.Parameter.KEYWORD_ONLY
        assert params["on_reload"].kind == inspect.Parameter.KEYWORD_ONLY
'''


def main() -> None:
    print(write_verified_python(TEST_PATH, TEST_CONTENT, verify_symbols=False))


if __name__ == "__main__":
    main()