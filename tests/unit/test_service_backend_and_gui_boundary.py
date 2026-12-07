"""Tests for the decoupled Backend Service (`hermitcore.service`) and strict Frontend/Backend boundary."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from frontend.flet_app.state import AuditAppState
from hermitcore.service import (
    AuditBackendProtocol,
    AuditBackendService,
    ScanProgressEvent,
    ScanRequest,
)
from hermitcore.util.safe_paths import UnsafePathError

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_strict_backend_frontend_decoupling_ast() -> None:
    """Prove via AST that:
    1. `frontend/flet_app/` only imports from `hermitcore.service` (never internal backend modules).
    2. `src/hermitcore/` never imports `flet` or `frontend`.
    3. All Flet frontend Python files have valid syntax.
    """
    frontend_dir = REPO_ROOT / "frontend" / "flet_app"
    frontend_files = list(frontend_dir.rglob("*.py"))
    assert len(frontend_files) >= 8

    for py_file in frontend_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("hermitcore"):
                        assert alias.name == "hermitcore.service" or alias.name.startswith(
                            "hermitcore.service."
                        ), f"Frontend {py_file} violates backend boundary by importing '{alias.name}'"
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith("hermitcore"):
                    assert node.module == "hermitcore.service" or node.module.startswith(
                        "hermitcore.service."
                    ), f"Frontend {py_file} violates backend boundary by importing from '{node.module}'"

    backend_dir = REPO_ROOT / "src" / "hermitcore"
    for py_file in backend_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in ("flet", "frontend"), f"Backend {py_file} must not import '{alias.name}'"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in ("flet", "frontend"), f"Backend {py_file} must not import from '{node.module}'"


def test_backend_service_end_to_end_scan_detail_filter_history_and_security(tmp_path: Path) -> None:
    backend = AuditBackendService()
    assert isinstance(backend, AuditBackendProtocol)

    cat = backend.get_catalog_info()
    assert {"c", "cpp", "ada"} <= {l["id"] for l in cat.languages}
    assert {"boost", "codejock", "qt"} <= {p["id"] for p in cat.plugins}
    assert "c++20" in cat.standards_by_language["cpp"]
    assert "ada2022" in cat.standards_by_language["ada"]

    env = backend.get_environment_info()
    assert "python_version" in env.diagnostics

    # Create tiny C++98 workspace
    ws = tmp_path / "repo_ws"
    out = tmp_path / "audit_out"
    ws.mkdir()
    (ws / "legacy.cpp").write_text(
        "#include <memory>\nvoid f() { std::auto_ptr<int> p(new int(1)); }\n",
        encoding="utf-8",
    )

    # Reject unsafe output inside audited root
    bad_req = ScanRequest(root_path=str(ws), output_dir=str(ws / "inside_out"))
    bad_val = backend.validate_scan_request(bad_req)
    assert bad_val.valid is False
    assert any("segurança" in e.lower() or "outside" in e.lower() for e in bad_val.errors)

    # Valid scan with progress events
    events: list[ScanProgressEvent] = []
    req = ScanRequest(
        root_path=str(ws),
        output_dir=str(out),
        source_language="cpp",
        source_standard="c++98",
        target_standard="c++20",
        qt_strategy="remove_framework",
        generate_pdf=False,
    )
    toml_preview = backend.preview_effective_config_toml(req)
    assert 'target_standard = "c++20"' in toml_preview
    assert 'strategy = "remove_framework"' in toml_preview

    job1 = backend.run_scan(req, on_progress=events.append)
    assert job1.success is True
    assert job1.findings_total >= 1
    assert any(e.stage == "done" and e.percent == 1.0 for e in events)

    # Load full detail view and filter findings
    detail = backend.load_audit_detail(job1.run_dir)
    assert detail.audit_id == job1.audit_id
    assert detail.findings_total == job1.findings_total
    assert "00_executive_summary.md" in detail.markdown_reports
    high_hits = backend.filter_findings(detail, severity="High", search="auto_ptr")
    assert len(high_hits) == 1
    assert high_hits[0].rule_id == "CPP-AUTO-PTR"

    # Markdown reader works and blocks path traversal
    summary_md = backend.read_markdown_report(job1.run_dir, "00_executive_summary.md")
    assert "Sumário Executivo" in summary_md
    with pytest.raises(UnsafePathError):
        backend.read_markdown_report(job1.run_dir, "../../outside.txt")

    # Second run -> history & comparison
    job2 = backend.run_scan(req)
    assert job2.success is True
    runs = backend.list_history(str(out))
    assert len(runs) == 2
    delta = backend.compare_runs(job1.run_dir, job2.run_dir)
    assert delta.new_findings == []
    assert delta.resolved_findings == []


def test_flet_viewmodel_state_works_headlessly_via_backend_protocol(tmp_path: Path) -> None:
    ws = tmp_path / "vm_ws"
    out = tmp_path / "vm_out"
    ws.mkdir()
    (ws / "sample.cpp").write_text(
        "#include <memory>\nvoid g() { std::auto_ptr<int> x(new int(2)); }\n",
        encoding="utf-8",
    )

    state = AuditAppState(backend=AuditBackendService())
    state.root_path = str(ws)
    state.output_dir = str(out)
    state.source_language = "cpp"
    state.source_standard = "c++98"
    state.target_standard = "c++17"
    state.generate_pdf = False

    assert state.validate_current_request().valid is True
    job = state.execute_scan()
    assert job.success is True
    assert state.active_audit is not None
    assert len(state.history_runs) == 1

    state.filter_severity = "High"
    filtered = state.get_filtered_findings()
    assert any(f.rule_id == "CPP-AUTO-PTR" for f in filtered)


def test_progress_burndown_after_code_fix_and_annotated_source_viewer(tmp_path: Path) -> None:
    ws = tmp_path / "prog_ws"
    out = tmp_path / "prog_out"
    ws.mkdir()
    src = ws / "module.cpp"
    src.write_text(
        "#include <memory>\n"
        "#include <cstdlib>\n"
        "int compute(const char* s) {\n"
        "    std::auto_ptr<int> p(new int(atoi(s)));\n"
        "    return *p;\n"
        "}\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    req = ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False)

    # Run 1 (baseline with auto_ptr + atoi)
    j1 = backend.run_scan(req)
    assert j1.success is True
    assert "~" in j1.total_hours_friendly

    # Browse annotated source file via Backend Service
    files = backend.list_affected_files(j1.run_dir)
    assert len(files) == 1
    assert files[0].rel_path.endswith("module.cpp")

    sf = backend.read_source_file_annotated(j1.run_dir, str(src))
    assert sf.source_available is True
    assert len(sf.lines) == 6
    assert any(a.rule_id == "CPP-AUTO-PTR" and a.line == 4 for a in sf.annotations)

    # Security: reading arbitrary file outside audited workspace must be blocked
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")
    with pytest.raises(UnsafePathError):
        backend.read_source_file_annotated(j1.run_dir, str(outside))

    # User fixes the code (replaces auto_ptr and atoi with modern C++)
    src.write_text(
        "#include <memory>\n"
        "#include <string>\n"
        "int compute(const char* s) {\n"
        "    auto p = std::make_unique<int>(std::stoi(s));\n"
        "    return *p;\n"
        "}\n",
        encoding="utf-8",
    )

    # Run 2 (re-analysis after edits -> progress burn-down reaches 100%!)
    j2 = backend.run_scan(req)
    assert j2.success is True
    assert j2.findings_total < j1.findings_total

    prog = backend.get_project_progress(str(out))
    assert prog.runs_count == 2
    assert prog.latest_findings < prog.baseline_findings
    assert prog.findings_resolved_since_baseline >= 2
    assert prog.completion_percent > 0.0
    assert prog.latest_vs_previous is not None
    assert len(prog.latest_vs_previous.resolved_findings) >= 2
    assert len(prog.timeline) == 2


def test_app_settings_persistence_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "app_home"))
    backend = AuditBackendService()
    state = AuditAppState(backend=backend)
    state.theme_mode = "light"
    state.code_font_size = 14
    state.source_max_mb = 32.0
    state.source_context_lines = 15
    state.qt_strategy = "upgrade"
    state.misra_profile = "iso_cert"
    saved = state.save_app_settings()
    assert saved.theme_mode == "light"
    assert saved.code_font_size == 14
    assert saved.source_max_mb == 32.0

    # Reload into a brand-new AuditAppState -> persisted settings apply automatically
    reloaded = AuditAppState(backend=backend)
    assert reloaded.theme_mode == "light"
    assert reloaded.code_font_size == 14
    assert reloaded.source_max_mb == 32.0
    assert reloaded.source_context_lines == 15
    assert reloaded.qt_strategy == "upgrade"
    assert reloaded.misra_profile == "iso_cert"


def test_default_system_theme_bottom_left_toggle_and_tree_view_code_explorer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verifies:
    1. Fresh app defaults to 'system' (follows Windows OS theme).
    2. Dark/light toggle lives in rail.trailing with pin_trailing_to_bottom=True (bottom-left).
    3. Results view builds collapsible folder Tree View + 1-row Dropdown issue navigator for dense files.
    """
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "fresh_home"))

    import flet as ft
    from frontend.flet_app.app import create_flet_app
    from frontend.flet_app.theme import resolve_effective_theme
    from frontend.flet_app.views.results_view import build_results_view
    from frontend.flet_app.views.settings_view import build_settings_view

    backend = AuditBackendService()
    state = AuditAppState(backend=backend)
    assert state.theme_mode == "system"
    assert resolve_effective_theme("system") in ("dark", "light")

    # Build workspace with nested folders and 15+ issues in a single file
    ws = tmp_path / "dense_ws"
    out = tmp_path / "dense_out"
    (ws / "src" / "detail").mkdir(parents=True)
    (ws / "src" / "ui").mkdir(parents=True)
    many_issues = "\n".join(
        ["#include <memory>", "void f() {"]
        + [f"    std::auto_ptr<int> p{i}(new int({i}));" for i in range(18)]
        + ["}"]
    )
    (ws / "src" / "detail" / "Namespace.h").write_text(many_issues + "\n", encoding="utf-8")
    (ws / "src" / "ui" / "Dialog.cpp").write_text(
        "#include <cstdlib>\nint g(const char* s) { return atoi(s); }\n",
        encoding="utf-8",
    )

    job = backend.run_scan(ScanRequest(root_path=str(ws), output_dir=str(out), generate_pdf=False))
    assert job.success is True
    detail = backend.load_audit_detail(job.run_dir)
    assert len(detail.affected_files) == 2

    class _DummyWindow:
        width = 1340
        height = 860

    class _DummyPage:
        def __init__(self) -> None:
            self.title = ""
            self.padding = 0
            self.bgcolor = None
            self.theme_mode = None
            self.window = _DummyWindow()
            self.services: list[object] = []
            self.controls: list[object] = []

        def add(self, *c: object) -> None:
            self.controls.extend(c)

        def clean(self) -> None:
            self.controls.clear()

        def update(self) -> None:
            pass

        def show_dialog(self, d: object) -> None:
            pass

        def pop_dialog(self) -> None:
            pass

        def run_thread(self, fn: object, *a: object, **kw: object) -> None:
            pass

    page = _DummyPage()
    create_flet_app(backend)(page)
    assert page.theme_mode == ft.ThemeMode.SYSTEM
    rail = page.controls[0].controls[0]
    assert isinstance(rail, ft.NavigationRail)
    assert rail.pin_trailing_to_bottom is True
    assert rail.trailing is not None

    # Walk built results_view tree to verify ExpansionTile (Tree View) and Dropdown (1-row issue nav)
    state.active_audit = detail
    fp = ft.FilePicker()
    rv = build_results_view(page, state, file_picker=fp, on_reload=lambda: None)
    sv = build_settings_view(page, state, file_picker=fp, on_theme_changed=lambda _: None)

    def _walk(ctrl: object) -> list[object]:
        out_list: list[object] = [ctrl]
        for attr in ("content", "title", "subtitle", "leading", "trailing"):
            child = getattr(ctrl, attr, None)
            if child is not None and not isinstance(child, (str, int, float, bool)):
                out_list.extend(_walk(child))
        for attr in ("controls", "tabs"):
            items = getattr(ctrl, attr, None)
            if isinstance(items, list):
                for item in items:
                    out_list.extend(_walk(item))
        return out_list

    # Verify Tab 1 is Findings (2nd tab) and Tab 2 is Arquivos & Código (Tree View + 1-row issue nav, no TabBarView)
    tabs_ctrl = next(n for n in _walk(rv) if isinstance(n, ft.Tabs))
    tab_bar = next(n for n in _walk(tabs_ctrl) if isinstance(n, ft.TabBar))
    assert "Findings" in str(tab_bar.tabs[1].label)
    assert "Arquivos" in str(tab_bar.tabs[2].label)

    class _TabEvt:
        control = tabs_ctrl
        data = "2"

    tabs_ctrl.selected_index = 2
    tabs_ctrl.on_change(_TabEvt())

    rv_nodes = _walk(rv)
    assert any(isinstance(n, ft.ExpansionTile) for n in rv_nodes)
    assert any(isinstance(n, ft.Dropdown) for n in rv_nodes)

    sv_nodes = _walk(sv)
    theme_dds = [n for n in sv_nodes if isinstance(n, ft.Dropdown) and n.value == "system"]
    assert len(theme_dds) >= 1



