"""Tests for Wave A — Engine Transparency, Score Breakdown, Auxiliary CMake Detection, Evidence Metadata, and Session Logs UI."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import flet as ft
import pytest

from frontend.flet_app.state import AuditAppState
from frontend.flet_app.views.results_view import build_results_view
from frontend.flet_app.views.settings_view import build_settings_view
from hermitcore.service import AuditBackendService, ScanRequest
from hermitcore.session_log import reset_active_session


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


def test_wave_a_auxiliary_cmake_standard_transparency_breakdown_evidence_and_logs_ui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "wave_a_home"))
    reset_active_session()

    ws = tmp_path / "aux_cmake_ws"
    out = tmp_path / "aux_cmake_out"
    (ws / "cmake" / "Modules").mkdir(parents=True)

    # CMakeLists delegates C++ standard to cmake/Modules/CompilerFlags.cmake
    (ws / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(AuxStdApp)\n"
        "include(cmake/Modules/CompilerFlags.cmake)\n"
        "add_executable(AuxStdApp app.cpp)\n",
        encoding="utf-8",
    )
    (ws / "cmake" / "Modules" / "CompilerFlags.cmake").write_text(
        "set(CMAKE_CXX_STANDARD 20)\n"
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)\n",
        encoding="utf-8",
    )
    (ws / "app.cpp").write_text(
        "#include <type_traits>\n"
        "#include <cstdlib>\n"
        "template<typename F>\n"
        "using LegacyRes = std::result_of<F()>::type;\n"
        "int main() {\n"
        "    exit(1);\n"
        "}\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
    backend.start_session("gui")
    backend.log_error("test.simulated_err", message="Simulated error for filter test", error_type="DemoError")

    job = backend.run_scan(
        ScanRequest(
            root_path=str(ws),
            output_dir=str(out),
            source_language="auto",
            target_standard="c++23",
            misra_profile="all",
            generate_pdf=False,
        )
    )
    assert job.success is True

    state = AuditAppState(backend=backend)
    state.load_audit(job.run_dir)
    detail = state.active_audit
    assert detail is not None

    # 1. Auxiliary `.cmake` module detected C++20 with exact file origin
    lang_row = next(r for r in detail.detected_stack if r["category"] == "Linguagens Detectadas")
    assert "C++20" in lang_row["details"]
    assert "cmake/Modules/CompilerFlags.cmake" in lang_row["details"]

    # 2. Engine transparency metadata populated on AuditDetailView
    et = detail.engine_transparency
    assert et.get("ast_engine")
    assert "language.cpp" in (et.get("languages_executed") or [])
    assert "language.ada" in (et.get("languages_skipped") or {})
    assert (et.get("rules_summary") or {}).get("builtin_total", 0) >= 140
    assert (et.get("rules_summary") or {}).get("findings_by_method")
    assert (et.get("coverage_breakdown") or {}).get("files_analyzed", 0) >= 1
    assert isinstance(et.get("stage_timings_ms"), dict) and len(et["stage_timings_ms"]) >= 3

    # 3. Score breakdown populated on UpgradeReadinessVerdict
    sb = detail.upgrade_verdict.get("score_breakdown") or {}
    assert sb.get("readiness_formula")
    assert sb.get("compile_risk_formula")
    assert sb.get("effort_methodology")
    assert isinstance(sb.get("blocker_contributions"), list)

    # 4. Finding & SourceAnnotation DTOs expose detection_method, evidence_nature, and false_positive_notes
    misra_finding = next(f for f in detail.findings if f.rule_id == "MISRA-C-21.8-SYSTEM-ABORT-EXIT")
    assert misra_finding.detection_method == "regex_code"
    assert misra_finding.evidence_nature in ("observed_fact", "inference", "recommendation", "undetermined")
    assert misra_finding.false_positive_notes

    sf = state.open_source_file(str(ws / "app.cpp"), line=6)
    assert sf is not None
    ann = next(a for a in sf.annotations if a.rule_id == "MISRA-C-21.8-SYSTEM-ABORT-EXIT")
    assert ann.detection_method == "regex_code"
    assert ann.false_positive_notes

    # 5. GUI ResultsView renders Transparency panel, Score Breakdown tile, and Evidence metadata + False Positive notes
    page = _DummyPage()
    rv = build_results_view(page, state, file_picker=ft.FilePicker(), on_reload=lambda: None)
    ov_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("Transparência do Motor & Metodologia da Análise" in txt for txt in ov_texts)
    assert any("Ver cálculo dos scores" in txt for txt in ov_texts)

    # Open Arquivos & Código tab and check evidence metadata pills + false positive callout
    tabs_ctrl = next(n for n in _walk_controls(rv) if isinstance(n, ft.Tabs))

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
        and any(isinstance(t, ft.Text) and "app.cpp" in str(t.value or "") for t in _walk_controls(n))
    )
    file_item.on_click(None)
    code_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("Método: Léxico (código sanitizado)" in txt for txt in code_texts)
    assert any("Possíveis falsos positivos:" in txt for txt in code_texts)

    # 6. GUI SettingsView Diagnostics tab exposes Session Logs panel & Only-Errors toggle via service
    sv = build_settings_view(page, state, file_picker=ft.FilePicker(), on_theme_changed=lambda _m: None)
    st_tabs = next(n for n in _walk_controls(sv) if isinstance(n, ft.Tabs))
    st_tabs.selected_index = 4

    class _StTabEvt:
        control = st_tabs
        data = "4"

    st_tabs.on_change(_StTabEvt())
    sv_texts = [str(t.value) for t in _walk_controls(sv) if isinstance(t, ft.Text)]
    assert any("Logs de Sessão (Atividades & Erros)" in txt for txt in sv_texts)
    assert any("test.simulated_err" in txt for txt in sv_texts)

    only_err_cb = next(
        n for n in _walk_controls(sv) if isinstance(n, ft.Checkbox) and getattr(n, "label", "") == "Apenas Erros"
    )
    only_err_cb.value = True

    class _CbEvt:
        control = only_err_cb

    only_err_cb.on_change(_CbEvt())
    err_texts = [str(t.value) for t in _walk_controls(sv) if isinstance(t, ft.Text)]
    assert any("test.simulated_err" in txt for txt in err_texts)
    assert not any("scan.complete" in txt for txt in err_texts)

    # 7. HTML report parity: transparency details, score breakdown, false positives, zero external URLs, valid JS
    html_path = Path(job.run_dir) / "html" / "audit_report.html"
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")
    assert "engine_transparency" in html
    assert "score_breakdown" in html
    assert "Transpar&ecirc;ncia do Motor" in html
    assert "Poss&iacute;veis Falsos Positivos" in html
    assert "http://" not in html and "https://" not in html

    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(scripts) == 1
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "check_wave_a.js"
        js_tmp.write_text(scripts[0], encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"Inline HTML JS SyntaxError:\n{proc.stderr}"
