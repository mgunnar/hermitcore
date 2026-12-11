"""Script 56: Cria teste TDD de modularidade e contratos para reporting/presentation (idempotente)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_presentation_modularity.py"

TEST_CONTENT = '''"""Testes TDD de modularidade, fronteira stdlib e contratos de reporting.presentation."""

from __future__ import annotations

import ast
from pathlib import Path

from hermitcore.reporting import presentation

REPO_ROOT = Path(__file__).resolve().parents[2]
REPORTING_DIR = REPO_ROOT / "src" / "hermitcore" / "reporting"
FORBIDDEN_IMPORTS = {"flet", "fpdf", "pytest", "numpy", "pandas", "matplotlib"}

EXPECTED_CHAPTER_BUILDERS = (
    "append_executive_summary_chapter",
    "append_inventory_chapter",
    "append_architecture_chapter",
    "append_dimensions_chapter",
    "append_findings_chapter",
    "append_roadmap_chapter",
    "append_coverage_chapter",
    "append_history_chapter",
)


def _node_loc(node: ast.AST) -> int:
    start = getattr(node, "lineno", 0) or 0
    end = getattr(node, "end_lineno", start) or start
    return max(1, end - start + 1)


def _imported_roots(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class TestPresentationModularity:
    def test_submodules_exist_and_keep_core_stdlib_only(self) -> None:
        models_file = REPORTING_DIR / "presentation_models.py"
        chapters_file = REPORTING_DIR / "presentation_chapters.py"

        assert models_file.exists(), "presentation_models.py não foi extraído."
        assert chapters_file.exists(), "presentation_chapters.py não foi extraído."

        for target in (models_file, chapters_file, REPORTING_DIR / "presentation.py"):
            used = _imported_roots(target)
            assert used.isdisjoint(FORBIDDEN_IMPORTS), (
                f"Dependência externa proibida em {target.name}: {used & FORBIDDEN_IMPORTS}"
            )

    def test_presentation_facade_and_chapter_builders_stay_compact(self) -> None:
        facade_path = REPORTING_DIR / "presentation.py"
        chapters_path = REPORTING_DIR / "presentation_chapters.py"

        facade_src = facade_path.read_text(encoding="utf-8")
        assert len(facade_src.splitlines()) < 400, "presentation.py ainda está monolítico."

        facade_tree = ast.parse(facade_src, filename=str(facade_path))
        build_fn = next(
            (
                n
                for n in facade_tree.body
                if isinstance(n, ast.FunctionDef) and n.name == "build_presentation_from_data"
            ),
            None,
        )
        assert build_fn is not None
        assert _node_loc(build_fn) < 170, (
            f"build_presentation_from_data ainda muito longa ({_node_loc(build_fn)} LOC)."
        )

        chapters_tree = ast.parse(chapters_path.read_text(encoding="utf-8"), filename=str(chapters_path))
        chapter_fns = {
            n.name: _node_loc(n)
            for n in chapters_tree.body
            if isinstance(n, ast.FunctionDef)
        }
        for name in EXPECTED_CHAPTER_BUILDERS:
            assert name in chapter_fns, f"Builder esperado ausente: {name}"
            assert chapter_fns[name] < 220, f"{name} excede 220 LOC ({chapter_fns[name]})."

    def test_public_reexports_and_identity_preserved(self) -> None:
        from hermitcore.reporting import presentation_models

        for sym in (
            "VALID_REPORT_VIEWS",
            "KpiCard",
            "ChartSpec",
            "PresentationBlock",
            "ReportChapter",
            "AuditReportDocument",
        ):
            assert hasattr(presentation, sym), f"Re-export ausente em presentation: {sym}"
            assert getattr(presentation, sym) is getattr(presentation_models, sym)

        for fn_name in (
            "build_presentation_from_data",
            "build_presentation_from_result",
            "build_presentation_from_audit_dir",
        ):
            assert callable(getattr(presentation, fn_name, None))

    def test_build_presentation_from_data_views_smoke(self) -> None:
        meta = {
            "project_name": "SampleLegacy",
            "audit_id": "2026-12-11_120000",
            "root_path": "C:/sample/repo",
        }
        coverage = {"files_scanned": 5, "files_total": 5}
        inventory = {"solutions": [], "projects": [], "dependencies": {"edges": [], "cycles": []}}
        findings_payload = {"findings": []}

        for view in presentation.VALID_REPORT_VIEWS:
            doc = presentation.build_presentation_from_data(
                meta=meta,
                coverage=coverage,
                inventory=inventory,
                findings_payload=findings_payload,
                view=view,
            )
            assert isinstance(doc, presentation.AuditReportDocument)
            assert doc.view == view
            assert len(doc.chapters) >= 2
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