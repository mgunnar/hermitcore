"""Regression tests for HTML report JS integrity, single-source report parity, traffic-light icons, precise stack traceability, real recommendations, and clickable cross-profile links."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.reporting.pdf_report import export_pdfs_for_audit_dir
from hermitcore.service import AuditBackendService


def test_html_report_js_defines_sevbadge_and_renders_blocked_verdict_cleanly(tmp_path: Path) -> None:
    """Blocked projects with `top_blockers` must embed valid JSON and define every helper called in the inline JS."""
    ws = tmp_path / "blocked_cpp"
    ws.mkdir()
    (ws / "bad.cpp").write_text(
        "#include <memory>\n"
        "void main() {\n"
        "    register int i = 0;\n"
        "    std::auto_ptr<int> p(new int(i));\n"
        "}\n",
        encoding="utf-8",
    )

    _res, run_dir = run_audit_pipeline(ws, tmp_path / "out_html", AuditConfig(), quiet=True)
    html_path = run_dir / "html" / "audit_report.html"
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")

    # 1. Embedded JSON must parse cleanly and include `upgrade_verdict.top_blockers` + `patches`
    m_json = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html, re.DOTALL)
    assert m_json is not None
    payload = json.loads(m_json.group(1))
    verdict = payload["meta"]["upgrade_verdict"]
    assert verdict["status"] in ("BLOQUEADO", "ATENÇÃO")
    assert len(verdict["top_blockers"]) >= 1
    assert payload["patches"]["exists"] is True

    # 2. Inline script must define every helper including `sevBadge` and `statusIconSvg`
    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(scripts) == 1
    js = scripts[0]
    for fn_name in (
        "esc",
        "sevBadge",
        "domainIconSvg",
        "classifyIssueDomain",
        "domainTagHtml",
        "taskPriorityMeta",
        "parseUnifiedDiff",
        "statusIconSvg",
        "fmtHours",
        "renderOverviewPanel",
        "renderDomainTab",
        "switchTab",
        "renderIssuesList",
        "renderFileCode",
    ):
        assert f"function {fn_name}(" in js, f"Missing JS function definition: {fn_name}"

    assert 'id="panel-quality"' in html
    assert 'id="panel-security"' in html
    assert 'id="f-domain"' in html
    tab_buttons = re.findall(r'<button class="tab-btn[^"]*" data-tab="[^"]+">.*?</button>', html, re.DOTALL)
    assert len(tab_buttons) == 9
    assert all("<svg " in tb for tb in tab_buttons), "Every HTML tab button must have an inline SVG icon"

    assert js.index("function sevBadge(") < js.index("sevBadge(b.severity)")
    assert "http://" not in html and "https://" not in html

    # Real JavaScript syntax validation via Node.js (catches unescaped newlines/tokens immediately!)
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "check_inline.js"
        js_tmp.write_text(js, encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"Inline HTML JavaScript has SyntaxError:\n{proc.stderr}"

    # 3. Markdown, PDF, and Service DTOs share the exact same canonical verdict, traffic-light icons, and patches
    md_text = (run_dir / "00_executive_summary.md").read_text(encoding="utf-8")
    assert ("🔴" in md_text) or ("🟡" in md_text) or ("🟢" in md_text)
    assert "patches/suggested_fixes.diff" in md_text

    pdfs = export_pdfs_for_audit_dir(audit_dir=run_dir, mode="dossier", view="executive")
    assert len(pdfs) == 1 and pdfs[0].is_file()

    svc = AuditBackendService()
    detail = svc.load_audit_detail(str(run_dir))
    assert detail.upgrade_verdict["status"] == verdict["status"]
    assert detail.suggested_patch_files_count >= 1
    assert detail.suggested_patch_hunks_count >= 1
    assert "std::unique_ptr<" in detail.suggested_patch_content


def test_cmake_cxx_standard_detection_precise_stack_auto_skip_and_no_generic_recommendations(tmp_path: Path) -> None:
    """Pure C++ CMake project detects CXX_STANDARD 20 with origin, auto-skips Ada/C, and never emits phantom auto_ptr recommendations."""
    ws = tmp_path / "modern_cmake_cpp"
    ws.mkdir()
    (ws / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\n"
        "project(ModernApp)\n"
        "add_executable(ModernApp main.cpp)\n"
        "set_target_properties(ModernApp PROPERTIES CXX_STANDARD 20)\n"
        "find_package(Qt6 REQUIRED COMPONENTS Core)\n",
        encoding="utf-8",
    )
    (ws / "main.cpp").write_text(
        "#include <iostream>\n"
        "int main() { std::cout << 1; return 0; }\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_cmake"
    res, run_dir = run_audit_pipeline(ws, out_dir, AuditConfig(), quiet=True)

    # Auto-skip: pure C++ project should NOT emit C or Ada language sections
    lang_section_ids = {s.component_id for s in res.component_sections if s.dimension == "language" and s.detected}
    assert "language.cpp" in lang_section_ids
    assert "language.ada" not in lang_section_ids
    assert "language.c" not in lang_section_ids

    # CMake CXX_STANDARD 20 detected with source origin in detected_stack
    svc = AuditBackendService()
    detail = svc.load_audit_detail(str(run_dir))
    lang_row = next(r for r in detail.detected_stack if r["category"] == "Linguagens Detectadas")
    assert "C++20" in lang_row["details"]
    assert "CMakeLists.txt" in lang_row["details"]
    assert "1 arq." in lang_row["detected"]

    # No generic/phantom recommendations about `std::auto_ptr` when the project has zero auto_ptr issues
    cpp_sec = next(s for s in res.component_sections if s.component_id == "language.cpp")
    joined_recs = "\n".join(cpp_sec.recommendations)
    assert "std::auto_ptr" not in joined_recs
    assert "random_shuffle" not in joined_recs

    # Second run with different profile (e.g. target c++17) produces clickable direct link in HTML & Service DTO
    cfg2 = AuditConfig()
    cfg2.migration.target_standard = "c++17"
    _res2, run_dir2 = run_audit_pipeline(ws, out_dir, cfg2, quiet=True)
    html2 = (run_dir2 / "html" / "audit_report.html").read_text(encoding="utf-8")
    m_json2 = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html2, re.DOTALL)
    assert m_json2 is not None
    p2 = json.loads(m_json2.group(1))
    assert len(p2["other_profile_runs"]) >= 1
    assert p2["other_profile_runs"][0]["report_href"].endswith("/html/audit_report.html")

    prog = svc.get_project_progress(str(out_dir))
    assert prog.excluded_other_profile_count >= 1
    assert len(prog.other_profile_runs) >= 1
    assert Path(prog.other_profile_runs[0]["path"]).is_dir()
