"""Regression tests for domain badge classification vs. Security CWE tab parity (GUI + HTML report)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import flet as ft
import pytest

from frontend.flet_app.state import AuditAppState
from frontend.flet_app.views.results_view import (
    _classify_issue_domain,
    _domain_badge,
    build_results_view,
)
from hermitcore.service import AuditBackendService, ScanRequest


def _walk_controls(root: Any) -> list[Any]:
    out: list[Any] = []
    stack: list[Any] = [root]
    seen: set[int] = set()
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        out.append(node)
        for attr in ("content", "title", "subtitle", "leading", "trailing"):
            child = getattr(node, attr, None)
            if child is not None:
                stack.append(child)
        for attr in ("controls", "tabs", "actions", "items"):
            children = getattr(node, attr, None)
            if isinstance(children, (list, tuple)):
                stack.extend(children)
    return out


class _DummyPage:
    def __init__(self) -> None:
        self.updates = 0
        self.dialogs: list[Any] = []
        self.snackbars: list[Any] = []
        self.services: list[Any] = []

    def update(self) -> None:
        self.updates += 1

    def show_dialog(self, dlg: Any) -> None:
        self.dialogs.append(dlg)

    def pop_dialog(self) -> None:
        if self.dialogs:
            self.dialogs.pop()

    def run_task(self, _coro_fn: Any, *_args: Any, **_kwargs: Any) -> None:
        return None


def _badge_label(rule_id: str, origin_component: str = "") -> str:
    badge = _domain_badge(rule_id, origin_component)
    texts = [str(t.value) for t in _walk_controls(badge) if isinstance(t, ft.Text)]
    return texts[0] if texts else ""


def test_domain_classification_separates_misra_cert_from_security_cwe() -> None:
    # Genuine MITRE CWE security findings -> security / "Segurança CWE"
    assert _classify_issue_domain("SEC-CWE78-COMMAND-INJECTION", "core.security_cwe") == "security"
    assert _badge_label("SEC-CWE78-COMMAND-INJECTION", "core.security_cwe") == "Segurança CWE"
    assert _classify_issue_domain("CUSTOM-CWE-999", "custom") == "security"
    assert _badge_label("CUSTOM-CWE-999", "custom") == "Segurança CWE"

    # MISRA C/C++ and ISO CERT compliance rules -> compliance / "MISRA / CERT" (never "Segurança CWE" or "Migração")
    for rid in (
        "MISRA-C-21.8-SYSTEM-ABORT-EXIT",
        "MISRA-C-15.1-GOTO",
        "MISRA-CPP-12.3-UNION-USAGE",
        "ISO-CERT-NON-REENTRANT-C",
        "ISO-CERT-UNCHECKED-CONVERSION",
        "ISO-CERT-INSECURE-MEMSET-ZEROIZE",
        "ISO-CERT-HARDCODED-CREDENTIAL",
    ):
        assert _classify_issue_domain(rid, "plugin.misra_iso") == "compliance", rid
        assert _classify_issue_domain(rid, "") == "compliance", rid
        assert _badge_label(rid, "plugin.misra_iso") == "MISRA / CERT", rid

    # Other domains preserved
    assert _classify_issue_domain("QUAL-CYCLOMATIC-COMPLEXITY", "core.code_quality") == "quality"
    assert _classify_issue_domain("AST-RULE-OF-THREE-FIVE", "core.ast_declarations") == "quality"
    assert _classify_issue_domain("ABI-DLL-BOUNDARY", "core.abi_dependencies") == "abi"
    assert _classify_issue_domain("CPP-AUTO-PTR", "language.cpp") == "migration"


def test_gui_and_html_misra_exit_shows_misra_cert_badge_and_matches_zero_security_cwe_tab(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))

    ws = tmp_path / "misra_exit_ws"
    out = tmp_path / "misra_exit_out"
    ws.mkdir()
    main_cpp = ws / "main.cpp"
    main_cpp.write_text(
        "#include <cstdlib>\n"
        "int main() {\n"
        "    exit(EXIT_FAILURE);\n"
        "}\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    job = backend.run_scan(
        ScanRequest(
            root_path=str(ws),
            output_dir=str(out),
            misra_profile="all",
            generate_pdf=False,
        )
    )
    assert job.success is True

    state = AuditAppState(backend=backend)
    state.load_audit(job.run_dir)
    assert state.active_audit is not None
    rids = {f.rule_id for f in state.active_audit.findings}
    assert "MISRA-C-21.8-SYSTEM-ABORT-EXIT" in rids
    assert not any(f.origin_component == "core.security_cwe" for f in state.active_audit.findings)

    page = _DummyPage()
    rv = build_results_view(page, state, file_picker=ft.FilePicker(), on_reload=lambda: None)
    all_nodes = _walk_controls(rv)

    # 1. Security CWE tab must show 0 findings
    tabs_list = [n for n in all_nodes if isinstance(n, ft.Tab)]
    sec_tab = next(t for t in tabs_list if str(t.label or "").startswith("Segurança CWE"))
    assert str(sec_tab.label) == "Segurança CWE (0)"

    # 2. Switch to "Arquivos & Código" tab and open `main.cpp`
    tabs_ctrl = next(n for n in all_nodes if isinstance(n, ft.Tabs))

    class _TabEvt:
        def __init__(self, idx: int) -> None:
            self.control = tabs_ctrl
            self.data = str(idx)

    tabs_ctrl.selected_index = 2
    tabs_ctrl.on_change(_TabEvt(2))

    file_item = next(
        n
        for n in _walk_controls(rv)
        if isinstance(n, ft.Container)
        and callable(getattr(n, "on_click", None))
        and any(isinstance(t, ft.Text) and "main.cpp" in str(t.value or "") for t in _walk_controls(n))
    )
    file_item.on_click(None)

    code_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("MISRA-C-21.8-SYSTEM-ABORT-EXIT" in txt for txt in code_texts)
    assert "MISRA / CERT" in code_texts
    assert "Segurança CWE" not in code_texts

    # 3. Switch to "Findings" tab: domain dropdown exposes "compliance" and matches security=0 / compliance>=1
    tabs_ctrl.selected_index = 1
    tabs_ctrl.on_change(_TabEvt(1))

    domain_dd = next(
        n
        for n in _walk_controls(rv)
        if isinstance(n, ft.Dropdown) and getattr(n, "label", "") == "Natureza"
    )
    opt_keys = [opt.key for opt in (domain_dd.options or [])]
    assert "compliance" in opt_keys

    class _DdEvt:
        def __init__(self, ctrl: Any) -> None:
            self.control = ctrl

    domain_dd.value = "security"
    domain_dd.on_select(_DdEvt(domain_dd))
    sec_filtered_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("Exibindo 0 de 0 finding(s)" in txt for txt in sec_filtered_texts)

    domain_dd.value = "compliance"
    domain_dd.on_select(_DdEvt(domain_dd))
    comp_filtered_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("MISRA-C-21.8-SYSTEM-ABORT-EXIT" in txt for txt in comp_filtered_texts)
    assert "MISRA / CERT" in comp_filtered_texts

    # 4. HTML report parity: compliance domain present, zero external URLs, valid JS syntax
    html_path = Path(job.run_dir) / "html" / "audit_report.html"
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")
    assert 'value="compliance"' in html
    assert 'data-filter-domain="compliance"' in html
    assert "MISRA / CERT" in html
    assert "http://" not in html and "https://" not in html

    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(scripts) == 1
    js = scripts[0]
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "check_domain_js.js"
        js_tmp.write_text(js, encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"Inline HTML JS SyntaxError:\n{proc.stderr}"
