"""Tests for the executive Upgrade Readiness Verdict across HTML, Markdown, PDF, Service, and Flet GUI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from frontend.flet_app.state import AuditAppState
from hermitcore.reporting.presentation import build_presentation_from_audit_dir
from hermitcore.service import AuditBackendService, ScanRequest


def test_clean_cpp_project_verdict_is_pronto_across_all_surfaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home_clean"))
    ws = tmp_path / "clean_cpp"
    out = tmp_path / "clean_out"
    ws.mkdir()
    (ws / "math_util.hpp").write_text(
        "#pragma once\n"
        "#include <string>\n"
        "inline std::string greet() { return \"ok\"; }\n",
        encoding="utf-8",
    )
    (ws / "main.cpp").write_text(
        '#include "math_util.hpp"\n'
        "int main() { return greet().empty() ? 1 : 0; }\n",
        encoding="utf-8",
    )

    svc = AuditBackendService()
    job = svc.run_scan(ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False))
    assert job.success is True
    assert job.verdict_status == "PRONTO"
    assert job.verdict_code == "ready"
    assert job.verdict_score >= 85
    assert job.verdict_blockers == 0

    detail = svc.load_audit_detail(job.run_dir)
    assert detail.upgrade_verdict["status"] == "PRONTO"
    assert detail.upgrade_verdict["blockers_count"] == 0

    # HTML contains verdict card at top of Overview
    html_txt = (Path(job.run_dir) / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert 'id="upgrade-verdict-card"' in html_txt
    m = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_txt, re.DOTALL)
    assert m is not None
    payload = json.loads(m.group(1))
    assert payload["meta"]["upgrade_verdict"]["status"] == "PRONTO"

    # Markdown starts with Section 1.0 Veredito de Prontidão para Upgrade
    md_txt = (Path(job.run_dir) / "00_executive_summary.md").read_text(encoding="utf-8")
    assert "## 1.0 Veredito de Prontidão para Upgrade" in md_txt
    assert "**PRONTO**" in md_txt
    assert md_txt.index("## 1.0 Veredito") < md_txt.index("## 1. Metadados")

    # PDF Presentation Chapter 1 starts with Upgrade Verdict callout & readiness table
    doc = build_presentation_from_audit_dir(Path(job.run_dir), view="executive")
    ch1 = doc.chapters[0]
    assert ch1.blocks[0].kind == "callout"
    assert "PRONTO" in ch1.blocks[0].title

    # Flet results_view renders verdict strip cleanly without RuntimeWarning
    import flet as ft
    from frontend.flet_app.views.results_view import build_results_view

    class _DummyPage:
        def update(self) -> None:
            pass

        def show_dialog(self, _d: object) -> None:
            pass

        def pop_dialog(self) -> None:
            pass

        def run_task(self, _fn: object, *_a: object, **_kw: object) -> None:
            pass

    st = AuditAppState(backend=svc)
    st.load_audit(job.run_dir)
    view = build_results_view(_DummyPage(), st, file_picker=ft.FilePicker(), on_reload=lambda: None)
    assert view is not None


def test_legacy_cpp_project_verdict_is_bloqueado_with_top_blockers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home_legacy"))
    ws = tmp_path / "legacy_cpp"
    out = tmp_path / "legacy_out"
    ws.mkdir()
    (ws / "legacy.cpp").write_text(
        "#include <memory>\n"
        "#include <algorithm>\n"
        "void main() {\n"
        "    register int i = 0;\n"
        "    std::auto_ptr<int> p(new int(i));\n"
        "    __asm { nop }\n"
        "}\n",
        encoding="utf-8",
    )

    svc = AuditBackendService()
    job = svc.run_scan(ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False))
    assert job.success is True
    assert job.verdict_status == "BLOQUEADO"
    assert job.verdict_code == "blocked"
    assert job.verdict_blockers >= 3
    assert job.verdict_effort_to_unblock not in ("", "0h")

    detail = svc.load_audit_detail(job.run_dir)
    v = detail.upgrade_verdict
    assert v["status"] == "BLOQUEADO"
    assert v["critical_blockers_count"] >= 1
    top_rids = {b["rule_id"] for b in v["top_blockers"]}
    assert "CPP-INLINE-ASM" in top_rids

    md_txt = (Path(job.run_dir) / "00_executive_summary.md").read_text(encoding="utf-8")
    assert "**BLOQUEADO**" in md_txt
    assert "CPP-INLINE-ASM" in md_txt


def test_pure_c_project_verdict_targets_iso_c_and_detects_blockers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "home_c"))
    ws = tmp_path / "legacy_c"
    out = tmp_path / "legacy_c_out"
    ws.mkdir()
    (ws / "old.c").write_text(
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "int add(a, b)\n"
        "int a;\n"
        "int b;\n"
        "{\n"
        "    char buf[32];\n"
        "    gets(buf);\n"
        "    void* p = malloc(16);\n"
        "    p = realloc(p, 0);\n"
        "    return a + b;\n"
        "}\n",
        encoding="utf-8",
    )

    svc = AuditBackendService()
    job = svc.run_scan(ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False))
    assert job.success is True
    detail = svc.load_audit_detail(job.run_dir)
    v = detail.upgrade_verdict
    assert v["primary_target_id"] == "iso_c"
    assert v["status"] == "BLOQUEADO"
    assert v["blockers_count"] >= 3
