"""Unit & integration tests for Wave 2 of Qt Removal Workbench:
1. Offline XML parsing of .qrc and .ui files (embedded :/ resources, customwidgets, hidden XML connections)
2. QObject parent-child ownership / deleteLater() / QPointer<T> semantic removal trap detection
3. CMake Qt build directives inventory (AUTOMOC / AUTOUIC / AUTORCC / qt5_wrap_cpp)
4. Read-only conservative mechanical Qt .diff patch generation (QScopedPointer, QLinkedList, QPair, Q_FOREACH, deterministic self-connect)
5. HTML + Flet GUI surfacing, node --check, offline hygiene, and --anonymize-paths compliance
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline


def _build_wave2_qt_workspace(root: Path) -> dict[str, str]:
    (root / "src" / "core").mkdir(parents=True)
    (root / "src" / "gui").mkdir(parents=True)
    (root / "resources").mkdir(parents=True)

    cmake_txt = (
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(Wave2App)\n"
        "set(CMAKE_AUTOMOC ON)\n"
        "set(CMAKE_AUTOUIC ON)\n"
        "set(CMAKE_AUTORCC ON)\n"
        "find_package(Qt5 REQUIRED COMPONENTS Core Widgets)\n"
        "qt5_wrap_cpp(MOC_SRCS src/core/service.h)\n"
        "add_executable(Wave2App src/core/service.cpp src/core/containers.cpp src/gui/panel.cpp)\n"
    )
    (root / "CMakeLists.txt").write_text(cmake_txt, encoding="utf-8")

    qrc_txt = (
        '<RCC>\n'
        '  <qresource prefix="/assets">\n'
        '    <file>logo.png</file>\n'
        '    <file alias="dark.qss">themes/dark.qss</file>\n'
        '  </qresource>\n'
        '</RCC>\n'
    )
    (root / "resources" / "app.qrc").write_text(qrc_txt, encoding="utf-8")

    ui_txt = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<ui version="4.0">\n'
        '  <class>PanelForm</class>\n'
        '  <widget class="QWidget" name="PanelForm"/>\n'
        '  <customwidgets>\n'
        '    <customwidget>\n'
        '      <class>FancyPlotWidget</class>\n'
        '      <extends>QWidget</extends>\n'
        '      <header>fancyplotwidget.h</header>\n'
        '    </customwidget>\n'
        '  </customwidgets>\n'
        '  <connections>\n'
        '    <connection>\n'
        '      <sender>btnOk</sender><signal>clicked()</signal>\n'
        '      <receiver>PanelForm</receiver><slot>accept()</slot>\n'
        '    </connection>\n'
        '  </connections>\n'
        '</ui>\n'
    )
    (root / "src" / "gui" / "panel.ui").write_text(ui_txt, encoding="utf-8")
    (root / "src" / "gui" / "panel.cpp").write_text(
        "#include <QWidget>\nvoid init_panel() { QWidget w; (void)w; }\n",
        encoding="utf-8",
    )

    service_h = (
        "#pragma once\n"
        "#include <QObject>\n"
        "#include <QPointer>\n"
        "class MyService : public QObject {\n"
        "    Q_OBJECT\n"
        "public:\n"
        "    void init();\n"
        "signals:\n"
        "    void ready();\n"
        "public slots:\n"
        "    void onReady();\n"
        "};\n"
    )
    service_cpp = (
        '#include "service.h"\n'
        "#include <QFile>\n"
        "void MyService::init() {\n"
        '    QFile theme(":/assets/dark.qss");\n'
        "    auto* child = new QObject(this);\n"
        "    QPointer<QObject> guard(child);\n"
        "    child->deleteLater();\n"
        "    connect(this, SIGNAL(ready()), this, SLOT(onReady()));\n"
        "}\n"
    )
    (root / "src" / "core" / "service.h").write_text(service_h, encoding="utf-8")
    (root / "src" / "core" / "service.cpp").write_text(service_cpp, encoding="utf-8")

    containers_cpp = (
        "#include <QScopedPointer>\n"
        "#include <QLinkedList>\n"
        "#include <QPair>\n"
        "#include <QList>\n"
        "void process(const QList<int>& items) {\n"
        "    QScopedPointer<int> ptr(new int(42));\n"
        "    QLinkedList<int> list;\n"
        "    QPair<int, int> pair = qMakePair(1, 2);\n"
        "    Q_FOREACH (int v, items) {\n"
        "        list.append(v);\n"
        "    }\n"
        "    (void)ptr; (void)pair;\n"
        "}\n"
    )
    (root / "src" / "core" / "containers.cpp").write_text(containers_cpp, encoding="utf-8")
    return {
        "service.cpp": service_cpp,
        "containers.cpp": containers_cpp,
    }


def test_wave2_qt_traps_xml_parsers_and_mechanical_patches(tmp_path: Path) -> None:
    root = tmp_path / "qt_wave2_repo"
    out = tmp_path / "out_wave2"
    originals = _build_wave2_qt_workspace(root)

    cfg = AuditConfig()
    result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

    # 1. Verify strictly read-only over <ROOT>
    assert (root / "src" / "core" / "service.cpp").read_text(encoding="utf-8") == originals["service.cpp"]
    assert (root / "src" / "core" / "containers.cpp").read_text(encoding="utf-8") == originals["containers.cpp"]

    # 2. Verify Wave 2 findings & semantic trap metrics
    rule_ids = {f.rule_id for f in result.findings}
    assert "QT-QRC-EMBEDDED-RESOURCE-TRAP" in rule_ids
    assert "QT-QOBJECT-OWNERSHIP-TRAP" in rule_ids

    qt_sec = next(s for s in result.component_sections if s.component_id == "plugin.qt")
    m = qt_sec.metrics
    deep = m["qt_deep"]
    traps = deep["semantic_traps"]
    build_sys = deep["build_system"]

    # .qrc XML + C++ :/ trap
    qrc_info = traps["qrc_resources"]
    assert qrc_info["qrc_files_parsed"] == 1
    assert qrc_info["qrc_entries_count"] == 2
    assert ":/assets/dark.qss" in qrc_info["qrc_entries_sample"]
    assert qrc_info["cpp_uri_count"] >= 1
    assert m["qrc_trap_count"] >= 1

    # .ui XML customwidgets + hidden <connections>
    ui_info = traps["ui_forms"]
    assert ui_info["ui_files_parsed"] == 1
    assert ui_info["custom_widgets_count"] == 1
    assert ui_info["custom_widgets"][0]["class"] == "FancyPlotWidget"
    assert ui_info["hidden_connections_count"] == 1

    # QObject ownership trap
    own_info = traps["qobject_ownership"]
    assert own_info["count"] >= 3
    assert own_info["delete_later_count"] >= 1
    assert own_info["qpointer_count"] >= 1
    assert own_info["parented_new_count"] >= 1

    # CMake build system directives
    assert build_sys["cmake_qt_files_count"] == 1
    assert build_sys["cmake_directives"].get("CMAKE_AUTOMOC", 0) >= 1
    assert build_sys["cmake_directives"].get("CMAKE_AUTOUIC", 0) >= 1
    assert build_sys["cmake_directives"].get("CMAKE_AUTORCC", 0) >= 1
    assert build_sys["cmake_directives"].get("qt5_wrap_cpp", 0) >= 1

    # Per-unit removal_steps include Wave 2 trap warnings
    units_by_short = {u["short_name"]: u for u in m["qt_units"]}
    svc_u = units_by_short["service"]
    assert svc_u["qrc_refs_count"] >= 1
    assert svc_u["qobject_ownership_count"] >= 3
    assert any("ARMADILHA .qrc" in st for st in svc_u["removal_steps"])
    assert any("ARMADILHA DE MEMÓRIA" in st for st in svc_u["removal_steps"])
    panel_u = units_by_short["panel"]
    assert "FancyPlotWidget" in panel_u["ui_custom_widgets"]
    assert panel_u["ui_xml_connections_count"] == 1

    # 3. Verify conservative read-only mechanical Qt .diff patches were generated
    diff_path = run_dir / "patches" / "suggested_fixes.diff"
    assert diff_path.is_file()
    diff_txt = diff_path.read_text(encoding="utf-8")
    assert "+    std::unique_ptr<int> ptr(new int(42));" in diff_txt
    assert "+    std::list<int> list;" in diff_txt
    assert "+    std::pair<int, int> pair = std::make_pair(1, 2);" in diff_txt
    assert "+    for (int v : std::as_const(items)) {" in diff_txt
    assert "+    connect(this, &MyService::ready, this, &MyService::onReady);" in diff_txt

    # 4. Verify HTML rendering, zero http:// links, and valid JS syntax via node --check
    html_text = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "http://" not in html_text and "https://" not in html_text
    assert "Armadilhas Silenciosas" in html_text
    assert "FancyPlotWidget" in html_text

    scripts = re.findall(r"<script(?![^>]*application/json)[^>]*>(.*?)</script>", html_text, re.DOTALL)
    assert scripts
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "wave2_check.js"
        js_tmp.write_text("\n".join(scripts), encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"HTML JS syntax error: {proc.stderr}"


def test_wave2_flet_gui_and_anonymize_paths(tmp_path: Path) -> None:
    import flet as ft
    from frontend.flet_app.state import AuditAppState
    from frontend.flet_app.views.results_view import build_results_view
    from hermitcore.service import AuditBackendService

    secret_root_name = "confidential_wave2_qt_secret_999"
    root = tmp_path / secret_root_name
    out = tmp_path / "out_wave2_anon"
    _build_wave2_qt_workspace(root)

    cfg = AuditConfig(anonymize_paths=True)
    result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

    # Anonymization hygiene: secret root name must NOT appear in qt metrics or Markdown
    qt_sec = next(s for s in result.component_sections if s.component_id == "plugin.qt")
    assert secret_root_name not in json.dumps(qt_sec.metrics, ensure_ascii=False)
    for md_f in run_dir.glob("*.md"):
        assert secret_root_name not in md_f.read_text(encoding="utf-8")

    # Flet GUI Qt tab renders Wave 2 trap card cleanly without RuntimeWarnings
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

    def _walk(ctrl):
        yield ctrl
        for attr in ("title", "subtitle", "content", "controls"):
            child = getattr(ctrl, attr, None)
            if isinstance(child, list):
                for c in child:
                    yield from _walk(c)
            elif child is not None and not isinstance(child, str):
                yield from _walk(child)

    st = AuditAppState(backend=AuditBackendService())
    st.load_audit(str(run_dir))
    res_view = build_results_view(_DummyPage(), st, file_picker=ft.FilePicker(), on_reload=lambda: None)
    tabs = next(c for c in _walk(res_view) if isinstance(c, ft.Tabs))
    qt_idx = next(i for i, t in enumerate(tabs.content.controls[0].tabs) if str(t.label).startswith("Qt Framework"))
    tabs.on_change(SimpleNamespace(control=SimpleNamespace(selected_index=qt_idx), data=qt_idx))
    texts = [str(c.value) for c in _walk(res_view) if isinstance(c, ft.Text) and c.value]
    joined = "\n".join(texts)
    assert "Armadilhas Silenciosas de Remoção" in joined
    assert "FancyPlotWidget" in joined
