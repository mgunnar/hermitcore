"""Regression tests for:
1. C++23 cumulative readiness label/rationale + source-code C++ standard floor inference.
2. MISRA active standard clarity (`Norma / Escopo`, profile label, C vs C++ counts).
3. `core.vuln_intel` placement in Security tab (not duplicated in Stack & Componentes) + CMake noise filter.
4. Quality tab dimensions guide (Maintainability vs Testability vs Architecture vs Performance) + pillar badges.
"""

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


def test_cpp23_clarity_standard_inference_misra_vuln_placement_and_quality_guide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))

    ws = tmp_path / "mixed_cpp_ws"
    out = tmp_path / "mixed_cpp_out"
    ws.mkdir()

    # CMakeLists WITHOUT explicit CXX_STANDARD, and with generator expressions/flags that must NOT pollute vuln_intel
    (ws / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(DemoApp)\n"
        "add_executable(DemoApp main.cpp)\n"
        "target_link_libraries(DemoApp PRIVATE $<IF:$<TARGET_EXISTS:ZLIB::ZLIB>,ZLIB::ZLIB,ZLIB::ZLIBSTATIC> ${AppKit_LIBRARY} -framework OpenSSL::SSL)\n",
        encoding="utf-8",
    )

    # C++20 code (<span> + std::span + if constexpr) that ALSO uses removed C++20 std::result_of,
    # MISRA exit(), and a high-cyclomatic-complexity function!
    branches = "\n".join(f"    if (x == {i}) acc += {i};" for i in range(18))
    (ws / "main.cpp").write_text(
        "#include <span>\n"
        "#include <type_traits>\n"
        "#include <cstdlib>\n"
        "template<typename F>\n"
        "using OldRes = std::result_of<F()>::type;\n"
        "int complex_fn(int x, std::span<const int> buf) {\n"
        "    int acc = static_cast<int>(buf.size());\n"
        f"{branches}\n"
        "    if (acc < 0) exit(1);\n"
        "    return acc;\n"
        "}\n",
        encoding="utf-8",
    )

    backend = AuditBackendService()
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

    # 1. C++23 target label + cumulative explanation + source-code C++20 floor inference
    assert detail.upgrade_verdict["primary_target_name"] == "ISO C++23"
    assert "cumulativos" in detail.upgrade_verdict["rationale"]
    lang_row = next(r for r in detail.detected_stack if r["category"] == "Linguagens Detectadas")
    assert "Inferido no código-fonte: mínimo ISO C++20" in lang_row["details"]

    cpp_sec = next(s for s in detail.component_sections if s.component_id == "language.cpp")
    assert cpp_sec.metrics.get("inferred_min_standard") == "c++20"

    # 2. MISRA active standards clearly exposed in summary, metrics, and matrix headers
    misra_sec = next(s for s in detail.component_sections if s.component_id == "plugin.misra_iso")
    assert "MISRA C:2012 (C) + MISRA C++:2023 (C++) + ISO/IEC CERT (C/C++)" in misra_sec.summary
    assert misra_sec.tables
    assert "Norma / Escopo" in misra_sec.tables[0]["headers"]

    # 3. CMake noise filtered from vuln_intel Evidence Gate + vuln_intel NOT duplicated as full card in Stack & Componentes
    vsec = next(s for s in detail.component_sections if s.component_id == "core.vuln_intel")
    unconf_names = [u.get("component", "") for u in vsec.metrics.get("unconfirmed_components", [])]
    assert not any("$<" in n or "${" in n or n.startswith("-") for n in unconf_names), unconf_names

    # 4. Quality analyzer table includes dimension & practical impact columns
    qsec = next(s for s in detail.component_sections if s.component_id == "core.code_quality")
    assert "Dimensão Principal" in qsec.tables[0]["headers"]
    assert "Impacto (Manutenção vs. Performance)" in qsec.tables[0]["headers"]

    # GUI verification across Overview (Tab 0), Quality (Tab 4), Security (Tab 5)
    page = _DummyPage()
    rv = build_results_view(page, state, file_picker=ft.FilePicker(), on_reload=lambda: None)
    tabs_ctrl = next(n for n in _walk_controls(rv) if isinstance(n, ft.Tabs))

    class _TabEvt:
        def __init__(self, idx: int) -> None:
            self.control = tabs_ctrl
            self.data = str(idx)

    # Tab 0 (Stack & Componentes): full raw `(core.vuln_intel)` section card must NOT be duplicated here
    overview_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert not any("(core.vuln_intel)" in txt for txt in overview_texts)

    # Tab 4 (Qualidade): shows dimensions guide + pillar badges
    tabs_ctrl.selected_index = 4
    tabs_ctrl.on_change(_TabEvt(4))
    qual_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("Guia de Dimensões de Qualidade" in txt for txt in qual_texts)
    assert "Performance & Tempo de Compilação" in qual_texts
    assert "Testabilidade & Regressão" in qual_texts

    # Tab 5 (Segurança CWE): shows consolidated Published Vulnerabilities section
    tabs_ctrl.selected_index = 5
    tabs_ctrl.on_change(_TabEvt(5))
    sec_texts = [str(t.value) for t in _walk_controls(rv) if isinstance(t, ft.Text)]
    assert any("Vulnerabilidades Publicadas em Componentes" in txt for txt in sec_texts)

    # HTML report parity & JS syntax check
    html_path = Path(job.run_dir) / "html" / "audit_report.html"
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")
    assert "Guia de Dimens" in html
    assert "qualityPillarsHtml" in html
    assert "http://" not in html and "https://" not in html

    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(scripts) == 1
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "check_ux_js.js"
        js_tmp.write_text(scripts[0], encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"Inline HTML JS SyntaxError:\n{proc.stderr}"
