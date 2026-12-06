"""Tests for technology-agnostic presentation models, native vector charts, and professional PDF reports."""

from __future__ import annotations

import builtins
import json
from pathlib import Path

import pytest

from hermitcore.cli import EXIT_OK, EXIT_USAGE_OR_CONFIG_ERROR, main
from hermitcore.config import AuditConfig
from hermitcore.models.audit import ComponentSection
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.reporting.pdf_report import (
    PdfDependencyError,
    export_pdfs_for_audit_dir,
    is_pdf_backend_available,
    render_document_to_pdf_bytes,
    render_markdown_to_pdf_bytes,
)
from hermitcore.reporting.presentation import (
    build_presentation_from_audit_dir,
    build_presentation_from_result,
)


def test_pdf_generator_has_no_hardcoded_technology_coupling() -> None:
    """06_REPORTING.md: PDF engine must not contain Boost, Codejock, VS2005, or C++-specific logic."""
    rep_dir = Path(__file__).resolve().parents[2] / "src" / "hermitcore" / "reporting"
    for fname in ("pdf_report.py", "pdf_charts.py"):
        content = (rep_dir / fname).read_text(encoding="utf-8").lower()
        for forbidden in ("boost", "codejock", "vcproj", "vs2005", "cpp_lexical", "toolkitpro"):
            assert forbidden not in content, f"Forbidden technology coupling '{forbidden}' in {fname}"


def test_adaptive_chapters_omit_empty_sections_for_empty_workspace(tmp_path: Path) -> None:
    root = tmp_path / "empty_ws"
    out = tmp_path / "out"
    root.mkdir()
    result, run_dir = run_audit_pipeline(root, out, AuditConfig(), quiet=True)
    doc = build_presentation_from_result(result, view="full")
    chapter_ids = [c.chapter_id for c in doc.chapters]

    assert "executive_summary" in chapter_ids
    assert "coverage_and_limitations" in chapter_ids
    # No solutions/projects, no edges, no findings -> those chapters MUST be omitted (no empty chapters)
    assert "inventory" not in chapter_ids
    assert "architecture_dependencies" not in chapter_ids
    assert "findings_and_evidence" not in chapter_ids

    if is_pdf_backend_available():
        pdf_bytes = render_document_to_pdf_bytes(doc)
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 2000


def test_full_synthetic_ecosystem_pdfs_all_views_modes_and_cli(
    synthetic_workspace: Path, tmp_path: Path
) -> None:
    if not is_pdf_backend_available():
        pytest.skip("Optional fpdf2 backend not installed in this Python interpreter")

    out = tmp_path / "audit_out"
    # Run 1 via CLI with --pdf --pdf-mode dossier --pdf-view executive
    rc1 = main(
        [
            "scan",
            str(synthetic_workspace),
            "--output",
            str(out),
            "--pdf",
            "--pdf-mode",
            "dossier",
            "--pdf-view",
            "executive",
            "--quiet",
        ]
    )
    assert rc1 == EXIT_OK
    run1 = next((out / synthetic_workspace.name).glob("analysis-*"))
    exec_pdf = run1 / "pdf" / "audit_report_executive.pdf"
    assert exec_pdf.is_file()
    exec_bytes = exec_pdf.read_bytes()
    assert exec_bytes.startswith(b"%PDF-")
    assert len(exec_bytes) > 5000

    # Run 2 to create >= 2 runs for historical evolution chart, then export full + individual PDFs via CLI
    rc2 = main(["scan", str(synthetic_workspace), "--output", str(out), "--quiet"])
    assert rc2 == EXIT_OK
    run2 = sorted(p for p in (out / synthetic_workspace.name).glob("analysis-*") if p != run1)[0]

    rc_exp = main(["export-pdf", str(run2), "--mode", "all", "--view", "full"])
    assert rc_exp == EXIT_OK
    full_pdf = run2 / "pdf" / "audit_report.pdf"
    assert full_pdf.is_file()
    assert full_pdf.read_bytes().startswith(b"%PDF-")

    # Individual chapter PDFs created without empty chapters
    indiv_pdfs = sorted((run2 / "pdf").glob("0*.pdf"))
    assert len(indiv_pdfs) >= 5
    for p in indiv_pdfs:
        assert p.read_bytes().startswith(b"%PDF-")

    # Technical view also renders cleanly and includes historical chapter (2 runs present)
    doc_tech = build_presentation_from_audit_dir(run2, view="technical")
    ch_ids = [c.chapter_id for c in doc_tech.chapters]
    assert "historical_evolution" in ch_ids
    assert "roadmap_planning" not in ch_ids  # technical view omits roadmap overview
    tech_bytes = render_document_to_pdf_bytes(doc_tech)
    assert tech_bytes.startswith(b"%PDF-")


def test_custom_plugin_section_appears_in_pdf_automatically(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if not is_pdf_backend_available():
        pytest.skip("Optional fpdf2 backend not installed")

    # Exercise core-font fallback path as well (portable Linux/headless compatibility)
    monkeypatch.setenv("HERMITCORE_FORCE_CORE_FONTS", "1")

    root = tmp_path / "repo"
    out = tmp_path / "out"
    root.mkdir()
    result, run_dir = run_audit_pipeline(root, out, AuditConfig(), quiet=True)
    result.component_sections.append(
        ComponentSection(
            component_id="plugin.future_sdk",
            dimension="technology_plugin",
            display_name="Future SDK Plugin",
            summary="Detected 3 modules from Future SDK.",
            detected=True,
            tables=[{"title": "SDK Modules", "headers": ["Module", "Count"], "rows": [["Core", "3"]]}],
            observed_facts=["Observed header include <future_sdk.h>."],
            inferences=["Likely requires v2 runtime."],
            recommendations=["Upgrade to Future SDK v3."],
            limitations=["Static header check only."],
            undetermined_items=["Runtime license tier unverified."],
        )
    )
    doc = build_presentation_from_result(result, view="full")
    assert any(c.chapter_id == "specialized_analyses" for c in doc.chapters)
    pdf_bytes = render_document_to_pdf_bytes(doc)
    assert pdf_bytes.startswith(b"%PDF-")

    # Standalone Markdown-to-PDF helper also works with core fonts
    md_pdf = render_markdown_to_pdf_bytes(
        "Sample Report",
        "# Title\n## Section\n### Sub\n> Quote line\n- Bullet item\n```cpp\nint x = 1;\n```\n| A | B |\n|---|---|\n| 1 | 2 |\nParagraph text.\n",
    )
    assert md_pdf.startswith(b"%PDF-")


def test_pdf_export_validation_and_missing_dependency_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="Invalid PDF export mode"):
        export_pdfs_for_audit_dir(tmp_path, mode="bogus")
    with pytest.raises(ValueError, match="Invalid PDF view"):
        export_pdfs_for_audit_dir(tmp_path, view="bogus")
    with pytest.raises(FileNotFoundError):
        export_pdfs_for_audit_dir(tmp_path / "missing_dir")

    assert main(["export-pdf", str(tmp_path / "missing_dir")]) == EXIT_USAGE_OR_CONFIG_ERROR

    # Simulate missing fpdf2
    real_import = builtins.__import__

    def _no_fpdf(name: str, *args: object, **kwargs: object) -> object:
        if name == "fpdf" or name.startswith("fpdf."):
            raise ImportError("No module named 'fpdf'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_fpdf)
    assert is_pdf_backend_available() is False
    with pytest.raises(PdfDependencyError, match="fpdf2"):
        export_pdfs_for_audit_dir(tmp_path, mode="dossier")
