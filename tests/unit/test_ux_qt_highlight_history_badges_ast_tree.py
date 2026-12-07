"""Unit & integration tests for UX upgrades:
1. Qt light symbol highlight & compact Qt summary bar in Code Viewer (HTML + Flet)
2. Discrete engine version change marker (vX -> vY) & Clang/Sandbox verified badge in history
3. Expandable AST/ABI/Includes file tree inside Stack & Componentes / Componentes & Matrizes
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.reporting.html_report import export_html_for_audit_dir


def _build_qt_ast_abi_workspace(root: Path) -> None:
    (root / "src" / "core").mkdir(parents=True)
    (root / "src" / "gui").mkdir(parents=True)
    (root / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "find_package(Qt6 REQUIRED COMPONENTS Core Widgets)\n"
        "add_executable(UxDemo src/core/header_abi.h src/gui/theme_mgr.cpp)\n",
        encoding="utf-8",
    )
    # Triggers AST/ABI/Includes findings (AST-IMPLICIT-SINGLE-ARG-CTOR, ABI-PRAGMA-PACK-UNBALANCED, INC-BACKSLASH-SEPARATOR)
    (root / "src" / "core" / "header_abi.h").write_text(
        "#pragma once\n"
        '#include "sub\\defs.h"\n'
        "#pragma pack(push, 1)\n"
        "struct Packet {\n"
        "    int len;\n"
        "    Packet(int n) : len(n) {}\n"
        "};\n",
        encoding="utf-8",
    )
    # Triggers Qt Tier 3 UI with many Qt symbols in body
    (root / "src" / "gui" / "theme_mgr.cpp").write_text(
        "#include <QWidget>\n"
        "#include <QPalette>\n"
        "#include <QString>\n"
        "void apply_theme(QWidget* w, const QString& name) {\n"
        "    QPalette pal = w->palette();\n"
        "    QColor bg(30, 30, 30);\n"
        "    pal.setColor(QPalette::Window, bg);\n"
        "    w->setPalette(pal);\n"
        "    w->setWindowTitle(name);\n"
        "}\n",
        encoding="utf-8",
    )


def test_history_engine_version_marker_sandbox_badge_and_html_ux(tmp_path: Path) -> None:
    from hermitcore.service import AuditBackendService

    root = tmp_path / "ux_demo_proj"
    out = tmp_path / "out_ux"
    _build_qt_ast_abi_workspace(root)

    cfg = AuditConfig()
    _, run1_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

    # Simulate run1 having been executed by an older HermitCore engine version (0.9.1)
    meta1_p = run1_dir / "metadata" / "audit_metadata.json"
    meta1 = json.loads(meta1_p.read_text(encoding="utf-8"))
    meta1["tool_version"] = "0.9.1"
    meta1_p.write_text(json.dumps(meta1, indent=2), encoding="utf-8")

    # Run #2 on current version + simulate external Sandbox Verifier Clang report inside run2_dir
    _, run2_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)
    sb_dir = run2_dir / "sandbox_verification" / "run_001"
    sb_dir.mkdir(parents=True)
    (sb_dir / "verification_report.json").write_text(
        json.dumps({"compiler_used": "clang++", "clang_tidy_executed": True, "status": "passed"}),
        encoding="utf-8",
    )

    # Re-export HTML for run2 so it picks up the sandbox report & v0.9.1 -> current transition
    html_path = export_html_for_audit_dir(run2_dir)
    html_text = html_path.read_text(encoding="utf-8")

    # 1. Verify backend history & progress DTOs
    svc = AuditBackendService()
    runs = svc.list_history(str(out))
    assert len(runs) == 2
    by_id = {r.audit_id: r for r in runs}
    assert by_id[run1_dir.name].tool_version == "0.9.1"
    assert by_id[run1_dir.name].sandbox_verified is False
    assert by_id[run2_dir.name].sandbox_verified is True
    assert by_id[run2_dir.name].sandbox_label == "Clang Verificado"

    prog = svc.get_project_progress(str(out))
    assert prog.runs_count == 2
    assert prog.timeline[0].engine_version_changed is False
    assert prog.timeline[1].engine_version_changed is True
    assert prog.timeline[1].previous_tool_version == "0.9.1"
    assert prog.timeline[1].sandbox_verified is True
    assert prog.timeline[1].sandbox_label == "Clang Verificado"

    # 2. Verify HTML payload, markers, Qt light highlight, AST/ABI tree, offline hygiene & JS syntax
    assert "http://" not in html_text and "https://" not in html_text
    assert "qt-sym-hl" in html_text
    assert "btn-toggle-qt-hl" in html_text
    assert "adv-tree-details" in html_text
    assert "Clang Verificado" in html_text

    m_json = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_text, re.DOTALL)
    assert m_json is not None
    payload = json.loads(m_json.group(1).replace("<\\/", "</"))
    hist_pts = payload["history"]
    assert len(hist_pts) == 2
    assert hist_pts[1]["engine_version_changed"] is True
    assert hist_pts[1]["previous_tool_version"] == "0.9.1"
    assert hist_pts[1]["sandbox_verified"] is True
    assert hist_pts[1]["sandbox_label"] == "Clang Verificado"

    scripts = re.findall(r"<script(?![^>]*application/json)[^>]*>(.*?)</script>", html_text, re.DOTALL)
    assert scripts
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "ux_check.js"
        js_tmp.write_text("\n".join(scripts), encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"HTML JS syntax error: {proc.stderr}"


def test_flet_gui_qt_light_highlight_history_badges_and_ast_tree(tmp_path: Path) -> None:
    import flet as ft
    from frontend.flet_app.state import AuditAppState
    from frontend.flet_app.views.history_view import build_history_view
    from frontend.flet_app.views.results_view import build_results_view
    from hermitcore.service import AuditBackendService

    root = tmp_path / "flet_ux_proj"
    out = tmp_path / "out_flet_ux"
    _build_qt_ast_abi_workspace(root)

    _, run1_dir = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
    meta1_p = run1_dir / "metadata" / "audit_metadata.json"
    meta1 = json.loads(meta1_p.read_text(encoding="utf-8"))
    meta1["tool_version"] = "0.9.1"
    meta1_p.write_text(json.dumps(meta1, indent=2), encoding="utf-8")

    _, run2_dir = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
    sb_dir = run2_dir / "sandbox_verification" / "run_001"
    sb_dir.mkdir(parents=True)
    (sb_dir / "verification_report.json").write_text(
        json.dumps({"compiler_used": "clang++", "clang_tidy_executed": True}),
        encoding="utf-8",
    )

    class _DummyPage:
        def __init__(self) -> None:
            self.overlay: list = []
            self.services: list = []

        def update(self) -> None:
            pass

        def run_task(self, _coro, *_a, **_kw) -> None:
            pass

        def show_dialog(self, dlg) -> None:
            self.overlay.append(dlg)

        def pop_dialog(self) -> None:
            if self.overlay:
                self.overlay.pop()

    def _walk_texts(ctrl) -> list[str]:
        found: list[str] = []
        if isinstance(ctrl, ft.Text):
            if ctrl.value:
                found.append(str(ctrl.value))
            if ctrl.spans:
                found.append("".join(str(sp.text or "") for sp in ctrl.spans))
        if isinstance(ctrl, (ft.FilledButton, ft.OutlinedButton)) and isinstance(ctrl.content, str):
            found.append(ctrl.content)
        for attr in ("title", "subtitle", "content", "controls"):
            child = getattr(ctrl, attr, None)
            if isinstance(child, list):
                for c in child:
                    found.extend(_walk_texts(c))
            elif child is not None and not isinstance(child, str):
                found.extend(_walk_texts(child))
        return found

    svc = AuditBackendService()
    st = AuditAppState(backend=svc)
    st.history_dir = str(out)
    st.load_audit(str(run2_dir))

    pg = _DummyPage()
    fp = ft.FilePicker()
    res_view = build_results_view(pg, st, file_picker=fp, on_reload=lambda: None)
    res_texts = "\n".join(_walk_texts(res_view))
    assert "Explorar por Árvore de Arquivos / Módulos — AST, ABI & Includes" in res_texts

    hist_view = build_history_view(pg, st, file_picker=fp, on_open_audit=lambda _p: None)
    hist_texts = "\n".join(_walk_texts(hist_view))
    assert "Motor v0.9.1 →" in hist_texts
    assert "Clang Verificado" in hist_texts


def test_kb_auto_update_default_off_alert_and_qt_scroll_restore(tmp_path: Path) -> None:
    import flet as ft
    from frontend.flet_app.state import AuditAppState
    from frontend.flet_app.views.results_view import build_results_view
    from frontend.flet_app.views.settings_view import build_settings_view
    from hermitcore.service import AuditBackendService

    # 1. KB auto-update MUST default to False and persist cleanly
    svc = AuditBackendService()
    st = AuditAppState(backend=svc)
    assert st.kb_auto_update_enabled is False
    st.kb_auto_update_enabled = True
    st.save_app_settings()
    st_reloaded = AuditAppState(backend=svc)
    assert st_reloaded.kb_auto_update_enabled is True
    st_reloaded.kb_auto_update_enabled = False
    st_reloaded.save_app_settings()
    assert AuditAppState(backend=svc).kb_auto_update_enabled is False

    class _DummyPage:
        def __init__(self) -> None:
            self.overlay: list = []
            self.services: list = []
            self.tasks: list = []

        def update(self) -> None:
            pass

        def run_task(self, coro, *_a, **_kw) -> None:
            self.tasks.append(coro)

        def show_dialog(self, dlg) -> None:
            self.overlay.append(dlg)

        def pop_dialog(self) -> None:
            if self.overlay:
                self.overlay.pop()

    def _walk_controls(ctrl):
        yield ctrl
        for attr in ("title", "subtitle", "content", "controls"):
            child = getattr(ctrl, attr, None)
            if isinstance(child, list):
                for c in child:
                    yield from _walk_controls(c)
            elif child is not None and not isinstance(child, str):
                yield from _walk_controls(child)

    from types import SimpleNamespace

    pg = _DummyPage()
    fp = ft.FilePicker()
    st_fresh = AuditAppState(backend=svc)
    settings_ctrl = build_settings_view(pg, st_fresh, file_picker=fp, on_theme_changed=lambda _m: None)
    # Switch Settings tabs to index 3 ("Fontes de Conhecimento") so tab_host mounts tab_kb_sources
    set_tabs = next(c for c in _walk_controls(settings_ctrl) if isinstance(c, ft.Tabs))
    set_tabs.on_change(SimpleNamespace(control=SimpleNamespace(selected_index=3), data=3))
    all_set_ctrls = list(_walk_controls(settings_ctrl))
    # Switch defaults to OFF and warning alert is present
    kb_switches = [c for c in all_set_ctrls if isinstance(c, ft.Switch) and "Base de Conhecimento" in str(c.label or "")]
    assert len(kb_switches) == 1
    assert kb_switches[0].value is False
    # Network button "Verificar todas as fontes" MUST be disabled when default OFF
    check_all_btns = [
        c for c in all_set_ctrls if isinstance(c, ft.FilledButton) and str(c.content or "") == "Verificar todas as fontes"
    ]
    assert len(check_all_btns) == 1
    assert check_all_btns[0].disabled is True

    # 2. Verify Qt unit cards carry ScrollKey and HTML carries data-qt-row-key / anchorKey
    root = tmp_path / "qt_scroll_proj"
    out = tmp_path / "out_qt_scroll"
    _build_qt_ast_abi_workspace(root)
    _, run_dir = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
    html_text = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "data-qt-row-key" in html_text
    assert "anchorKey" in html_text

    st_fresh.load_audit(str(run_dir))
    res_view = build_results_view(pg, st_fresh, file_picker=fp, on_reload=lambda: None)
    res_tabs = next(c for c in _walk_controls(res_view) if isinstance(c, ft.Tabs))
    tab_bar = res_tabs.content.controls[0]
    qt_idx = next(i for i, t in enumerate(tab_bar.tabs) if str(t.label).startswith("Qt Framework"))
    res_tabs.on_change(SimpleNamespace(control=SimpleNamespace(selected_index=qt_idx), data=qt_idx))
    all_res_ctrls = list(_walk_controls(res_view))
    scroll_keys = [
        getattr(c.key, "value", str(c.key))
        for c in all_res_ctrls
        if getattr(c, "key", None) is not None
    ]
    assert any(str(k).startswith("qt-unit-") for k in scroll_keys)
    assert "qt-diag-loop" in scroll_keys

