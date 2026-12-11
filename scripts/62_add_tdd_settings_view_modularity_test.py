"""Script 62: Cria teste TDD de modularidade e contratos para settings_view (idempotente)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_settings_view_modularity.py"

TEST_CONTENT = '''"""Testes TDD de modularidade, fronteira GUI->Service e contratos de settings_view."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from frontend.flet_app.views import settings_view

REPO_ROOT = Path(__file__).resolve().parents[2]
VIEWS_DIR = REPO_ROOT / "frontend" / "flet_app" / "views"

EXPECTED_SUBMODULES = {
    "settings_prefs_tab.py": ("build_general_prefs_tab",),
    "settings_rules_tab.py": ("build_rules_editor_tab",),
    "settings_plugins_tab.py": ("build_plugins_tab", "build_env_tab"),
    "settings_kb_tab.py": ("build_kb_sources_tab",),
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


class TestSettingsViewModularity:
    def test_submodules_exist_and_respect_service_boundary(self) -> None:
        for filename in EXPECTED_SUBMODULES:
            path = VIEWS_DIR / filename
            assert path.exists(), f"Submódulo esperado não foi extraído: {filename}"

            hc_imports = _imported_hermitcore_modules(path)
            illegal = {m for m in hc_imports if m != "hermitcore.service" and not m.startswith("hermitcore.service.")}
            assert not illegal, f"Import fora da fronteira hermitcore.service em {filename}: {illegal}"

    def test_settings_view_facade_is_compact(self) -> None:
        facade_path = VIEWS_DIR / "settings_view.py"
        src = facade_path.read_text(encoding="utf-8")
        assert len(src.splitlines()) < 220, "settings_view.py ainda está monolítico."

        tree = ast.parse(src, filename=str(facade_path))
        build_fn = next(
            (
                n
                for n in tree.body
                if isinstance(n, ast.FunctionDef) and n.name == "build_settings_view"
            ),
            None,
        )
        assert build_fn is not None
        assert _node_loc(build_fn) < 180, (
            f"build_settings_view ainda muito longa ({_node_loc(build_fn)} LOC)."
        )

    def test_submodule_builders_are_exported_and_callable(self) -> None:
        from frontend.flet_app.views import (
            settings_kb_tab,
            settings_plugins_tab,
            settings_prefs_tab,
            settings_rules_tab,
        )

        modules = {
            "settings_prefs_tab.py": settings_prefs_tab,
            "settings_rules_tab.py": settings_rules_tab,
            "settings_plugins_tab.py": settings_plugins_tab,
            "settings_kb_tab.py": settings_kb_tab,
        }
        for filename, expected_fns in EXPECTED_SUBMODULES.items():
            mod = modules[filename]
            for fn_name in expected_fns:
                assert callable(getattr(mod, fn_name, None)), (
                    f"Builder '{fn_name}' ausente ou não chamável em {filename}"
                )

    def test_public_signature_and_constants_preserved(self) -> None:
        assert hasattr(settings_view, "_VALID_SEVS")
        assert tuple(settings_view._VALID_SEVS) == (
            "Critical",
            "High",
            "Medium",
            "Low",
            "Informational",
        )

        sig = inspect.signature(settings_view.build_settings_view)
        params = sig.parameters
        assert list(params.keys()) == ["page", "state", "file_picker", "on_theme_changed"]
        assert params["file_picker"].kind == inspect.Parameter.KEYWORD_ONLY
        assert params["on_theme_changed"].kind == inspect.Parameter.KEYWORD_ONLY
'''


def main() -> None:
    compile(TEST_CONTENT, str(TEST_PATH), "exec")
    if TEST_PATH.exists() and TEST_PATH.read_text(encoding="utf-8") == TEST_CONTENT:
        print(f"No changes needed -> {TEST_PATH.relative_to(ROOT)}")
        return
    TEST_PATH.write_text(TEST_CONTENT, encoding="utf-8")
    print(f"Created/Updated -> {TEST_PATH.relative_to(ROOT)}")


if __name__ == "__main__":
    main()