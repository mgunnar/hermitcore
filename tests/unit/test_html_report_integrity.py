"""Regression tests for HTML report JS integrity (prevents ReferenceError like missing `sevBadge` on BLOCKED projects)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline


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

    # 1. Embedded JSON must parse cleanly and include `upgrade_verdict.top_blockers`
    m_json = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html, re.DOTALL)
    assert m_json is not None
    payload = json.loads(m_json.group(1))
    verdict = payload["meta"]["upgrade_verdict"]
    assert verdict["status"] in ("BLOQUEADO", "ATENÇÃO")
    assert len(verdict["top_blockers"]) >= 1

    # 2. Inline script must define `sevBadge`, `esc`, `fmtHours`, `renderOverviewPanel`, `switchTab`
    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(scripts) == 1
    js = scripts[0]
    for fn_name in ("esc", "sevBadge", "fmtHours", "renderOverviewPanel", "switchTab", "renderIssuesList", "renderFileCode"):
        assert f"function {fn_name}(" in js, f"Missing JS function definition: {fn_name}"

    # Ensure `function sevBadge(` is declared BEFORE its call in `renderOverviewPanel`
    assert js.index("function sevBadge(") < js.index("sevBadge(b.severity)")

    # Offline guarantee: zero external CDN/http links in HTML
    assert "http://" not in html and "https://" not in html
