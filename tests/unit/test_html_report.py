"""Tests for the offline SonarQube-style interactive HTML report generator."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hermitcore.cli import EXIT_OK, main
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.reporting.html_report import export_html_for_audit_dir


def test_html_report_generated_offline_with_hyperlinks_code_viewer_md_and_xss_safety(tmp_path: Path) -> None:
    ws = tmp_path / "html_ws"
    out = tmp_path / "html_out"
    ws.mkdir()

    # Include `</script><img onerror=alert(1)>` in a string/comment to prove XSS/script-breakout safety
    (ws / "risky.cpp").write_text(
        '#include <memory>\n'
        '// </script><script>alert("xss")</script>\n'
        'void run() {\n'
        '    std::auto_ptr<int> p(new int(1));\n'
        '    int x = atoi("42");\n'
        '    (void)p; (void)x;\n'
        '}\n',
        encoding="utf-8",
    )

    result, run_dir = run_audit_pipeline(ws, out, AuditConfig(), quiet=True)
    html_path = run_dir / "html" / "audit_report.html"
    assert html_path.is_file()

    content = html_path.read_text(encoding="utf-8")
    assert content.startswith("<!DOCTYPE html>")

    # 100% offline: no external CDN script/stylesheet links
    assert "http://" not in content
    assert "https://" not in content

    # XSS safety: raw `</script>` from source file must be escaped inside embedded JSON
    m = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', content, re.DOTALL)
    assert m is not None
    embedded_raw = m.group(1)
    assert "</script>" not in embedded_raw

    payload = json.loads(embedded_raw)
    assert payload["meta"]["audit_id"] == result.metadata.audit_id
    assert payload["meta"]["total_hours_max"] > 0

    # Clickable hyperlinks (`file:///` and `vscode://file/...:line`) and inline code lines present
    assert len(payload["files"]) >= 1
    risky_file = next(f for f in payload["files"] if f["rel_path"].endswith("risky.cpp"))
    assert risky_file["file_uri"].startswith("file:///")
    assert risky_file["vscode_uri"].startswith("vscode://file/")
    assert isinstance(risky_file["lines"], list) and len(risky_file["lines"]) >= 5
    assert any(a["rule_id"] == "CPP-AUTO-PTR" and a["line"] == 4 for a in risky_file["annotations"])

    # Embedded Markdown reports included
    md_names = {r["name"] for r in payload["markdown_reports"]}
    assert "00_executive_summary.md" in md_names
    assert "11_migration_roadmap.md" in md_names

    # CLI `export-html` works cleanly on an existing audit directory
    html_path.unlink()
    rc = main(["export-html", str(run_dir)])
    assert rc == EXIT_OK
    assert html_path.is_file()
    # Direct API export also works
    p2 = export_html_for_audit_dir(run_dir)
    assert p2 == html_path


def test_large_single_header_file_opens_cleanly_in_html_and_backend(tmp_path: Path) -> None:
    """Reproduces sqlite_orm.h (>300KB, >1000 lines) to guarantee zero max-text-size errors."""
    ws = tmp_path / "big_hdr_ws"
    out = tmp_path / "big_hdr_out"
    ws.mkdir()

    # ~350 KB, ~6000 lines single-header file with an issue near line 3500
    filler = [f"// padding line {i:05d} " + ("x" * 45) for i in range(1, 3500)]
    filler.append("std::auto_ptr<int> big_header_issue(new int(7));")
    filler.extend([f"// trailing line {i:05d} " + ("y" * 45) for i in range(3501, 6000)])
    big_hdr = ws / "mega_header.hpp"
    big_hdr.write_text("\n".join(filler) + "\n", encoding="utf-8")
    assert big_hdr.stat().st_size > 300 * 1024

    from hermitcore.service import AuditBackendService

    _, run_dir = run_audit_pipeline(ws, out, AuditConfig(), quiet=True)

    # Backend source viewer opens >300KB file cleanly with zero error
    svc = AuditBackendService()
    sf = svc.read_source_file_annotated(str(run_dir), str(big_hdr))
    assert sf.source_available is True
    assert sf.total_lines >= 5999
    assert any(a.rule_id == "CPP-AUTO-PTR" and a.line == 3500 for a in sf.annotations)

    # HTML report embeds focused line_chunks around line 3500 + always-visible issue strip
    html_text = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "Apontamentos neste arquivo" in html_text
    m = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_text, re.DOTALL)
    assert m is not None
    payload = json.loads(m.group(1))
    big_rec = next(f for f in payload["files"] if f["rel_path"].endswith("mega_header.hpp"))
    assert big_rec["line_chunks"] is not None
    assert any(ln == 3500 for ln, _txt in big_rec["line_chunks"])


def test_detected_stack_and_versions_in_markdown_html_pdf_and_service(tmp_path: Path) -> None:
    """Verifies C++14 / CMake 3.16 / Qt6 detection appears clearly at the top of MD, HTML, PDF, and Service."""
    ws = tmp_path / "cmake_cpp14_ws"
    out = tmp_path / "cmake_cpp14_out"
    (ws / "src" / "core").mkdir(parents=True)
    (ws / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(DemoApp LANGUAGES CXX)\n"
        "set(CMAKE_CXX_STANDARD 14)\n"
        "find_package(Qt6 6.5 COMPONENTS Core Widgets REQUIRED)\n"
        "add_executable(demo src/core/app.cpp)\n",
        encoding="utf-8",
    )
    (ws / "src" / "core" / "app.cpp").write_text(
        "#include <QString>\n"
        "#include <memory>\n"
        "int main() {\n"
        "    std::auto_ptr<int> legacy(new int(42));\n"
        "    QString title = \"hello\";\n"
        "    return *legacy + title.size();\n"
        "}\n",
        encoding="utf-8",
    )

    from hermitcore.reporting.presentation import build_presentation_from_audit_dir
    from hermitcore.service import AuditBackendService

    result, run_dir = run_audit_pipeline(ws, out, AuditConfig(), quiet=True)

    # 1. Markdown Executive Summary Section 1.1
    exec_md = (run_dir / "00_executive_summary.md").read_text(encoding="utf-8")
    assert "Stack e Versões Detectadas no Projeto" in exec_md
    assert "C++14" in exec_md
    assert "CMake" in exec_md
    assert "3.16" in exec_md

    # 2. Interactive HTML Report meta.detected_stack & #stack-strip
    html_text = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "stack-strip" in html_text
    m = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_text, re.DOTALL)
    assert m is not None
    payload = json.loads(m.group(1))
    stack_rows = payload["meta"]["detected_stack"]
    assert len(stack_rows) >= 3
    joined_stack = " ".join(f"{r['detected']} {r['details']}" for r in stack_rows)
    assert "C++14" in joined_stack
    assert "3.16" in joined_stack
    assert "Qt" in joined_stack

    # 3. PDF Presentation Document includes detected_stack table block in Chapter 1
    doc = build_presentation_from_audit_dir(run_dir)
    stack_blocks = [
        b for b in doc.chapters[0].blocks if b.kind == "table" and "Stack e Versões" in b.title
    ]
    assert len(stack_blocks) == 1
    flat_pdf_stack = " ".join(" ".join(row) for row in stack_blocks[0].rows)
    assert "C++14" in flat_pdf_stack
    assert "3.16" in flat_pdf_stack

    # 4. Backend Service AuditDetailView exposes detected_stack
    svc = AuditBackendService()
    detail = svc.load_audit_detail(str(run_dir))
    assert len(detail.detected_stack) >= 3
    assert any("C++14" in row["details"] or "C++14" in row["detected"] for row in detail.detected_stack)


