"""Tests for deep Qt analysis (logical unit pairing, #include fan-in, coupling diagnostics) and universal Back-Navigation."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline


def _build_qt_cmake_workspace(root: Path) -> None:
    """Create a realistic CMake Qt project mirroring real-world patterns (dialogs, core base, fan-in, leaks, event loop)."""
    (root / "src" / "gui").mkdir(parents=True)
    (root / "src" / "base" / "bittorrent").mkdir(parents=True)
    (root / "src" / "core").mkdir(parents=True)

    (root / "CMakeLists.txt").write_text(
        "project(SampleQtClient)\n"
        "find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Network)\n",
        encoding="utf-8",
    )

    # 1. Paired GUI dialog: aboutdialog.h + aboutdialog.cpp + aboutdialog.ui
    # aboutdialog.cpp ONLY uses QString directly; without pairing it would be misclassified as Tier 1!
    (root / "src" / "gui" / "aboutdialog.h").write_text(
        "#pragma once\n"
        "#include <QDialog>\n"
        "class AboutDialog : public QDialog {\n"
        "    Q_OBJECT\n"
        "public:\n"
        "    explicit AboutDialog(QWidget *parent = nullptr);\n"
        "};\n",
        encoding="utf-8",
    )
    (root / "src" / "gui" / "aboutdialog.cpp").write_text(
        '#include "aboutdialog.h"\n'
        '#include "base/bittorrent/session.h"\n'
        "#include <QString>\n"
        "AboutDialog::AboutDialog(QWidget *parent) : QDialog(parent) {\n"
        '    QString title = tr("About");\n'
        "}\n",
        encoding="utf-8",
    )
    (root / "src" / "gui" / "aboutdialog.ui").write_text(
        '<ui version="4.0"><class>AboutDialog</class></ui>\n',
        encoding="utf-8",
    )

    # 2. High-fan-in core/base header with Event Loop + modern & legacy connect + Domain->UI leak!
    (root / "src" / "base" / "bittorrent" / "session.h").write_text(
        "#pragma once\n"
        "#include <QObject>\n"
        "#include <QTimer>\n"
        "#include <QWidget>\n"
        "class Session : public QObject {\n"
        "    Q_OBJECT\n"
        "public:\n"
        "    void start();\n"
        "signals:\n"
        "    void torrentAdded();\n"
        "};\n",
        encoding="utf-8",
    )
    (root / "src" / "base" / "bittorrent" / "session.cpp").write_text(
        '#include "session.h"\n'
        "#include <QThread>\n"
        "#include <QSettings>\n"
        "#include <QNetworkAccessManager>\n"
        "void Session::start() {\n"
        "    auto *workerThread = new QThread(this);\n"
        "    this->moveToThread(workerThread);\n"
        "    QTimer timer;\n"
        "    QSettings cfg;\n"
        "    QNetworkAccessManager net;\n"
        "    connect(this, &Session::torrentAdded, this, &Session::start, Qt::QueuedConnection);\n"
        "    connect(this, SIGNAL(torrentAdded()), this, SLOT(deleteLater()));\n"
        "}\n",
        encoding="utf-8",
    )

    # 3. Two additional consumers including base/bittorrent/session.h -> fan-in >= 3 (aboutdialog + worker1 + worker2)
    (root / "src" / "core" / "worker1.cpp").write_text(
        '#include "base/bittorrent/session.h"\n'
        "#include <QString>\n"
        "QString w1() { return QString(); }\n",
        encoding="utf-8",
    )
    (root / "src" / "core" / "worker2.cpp").write_text(
        '#include "base/bittorrent/session.h"\n'
        "#include <QByteArray>\n"
        "QByteArray w2() { return QByteArray(); }\n",
        encoding="utf-8",
    )


def test_qt_deep_logical_unit_pairing_fan_in_and_coupling_diagnostics(tmp_path: Path) -> None:
    root = tmp_path / "secret_qt_client_repo"
    out = tmp_path / "out_dir"
    _build_qt_cmake_workspace(root)

    cfg = AuditConfig(plugin_config={"qt": {"strategy": "remove_framework"}})
    result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

    qt_sec = next(s for s in result.component_sections if s.component_id == "plugin.qt")
    assert qt_sec.detected is True

    units = qt_sec.metrics.get("qt_units") or []
    assert len(units) >= 4

    # 1. Logical Unit Pairing: aboutdialog.{h,cpp,ui} MUST be paired into ONE Tier 3 unit (never Tier 1!)
    about_units = [u for u in units if "aboutdialog" in u["unit_name"].lower()]
    assert len(about_units) == 1, f"Expected 1 paired aboutdialog unit, got {about_units}"
    about_u = about_units[0]
    assert about_u["tier"] == 3
    assert about_u["moc_count"] >= 1
    assert about_u["ui_count"] >= 1
    assert about_u["files_count"] == 3

    # 2. Real #include Fan-In: base/bittorrent/session is included by aboutdialog, worker1, worker2 -> consumers >= 3
    session_units = [u for u in units if "session" in u["unit_name"].lower()]
    assert len(session_units) == 1
    sess_u = session_units[0]
    assert sess_u["consumers"] >= 3, f"Expected real #include fan-in >= 3, got {sess_u['consumers']}"
    assert sess_u["event_loop_count"] >= 3
    assert sess_u["domain_ui_leak_count"] >= 1

    # 3. Pure std::-replaceable leaf workers remain Tier 1
    worker1_u = next(u for u in units if "worker1" in u["unit_name"].lower())
    assert worker1_u["tier"] == 1
    assert worker1_u["consumers"] == 0

    # 4. Deep diagnostics breakdown
    deep = qt_sec.metrics.get("qt_deep") or {}
    assert deep["event_loop_threading"]["count"] >= 3
    assert "QThread" in deep["event_loop_threading"]["symbols"]
    assert "moveToThread" in deep["event_loop_threading"]["symbols"]
    assert "QTimer" in deep["event_loop_threading"]["symbols"]
    assert deep["signals_slots"]["modern_connect_count"] >= 1
    assert deep["signals_slots"]["legacy_connect_count"] >= 1
    assert deep["domain_ui_leaks"]["count"] >= 1
    # GUI folder (aboutdialog.h) must NOT be flagged as a domain->UI leak!
    leak_paths = [s["rel_path"].lower() for s in deep["domain_ui_leaks"]["samples"]]
    assert all("aboutdialog" not in lp for lp in leak_paths)
    assert any("session.h" in lp for lp in leak_paths)
    assert deep["subsystems_resources"]["ui_files"] == 1
    assert deep["subsystems_resources"]["settings_count"] >= 1
    assert deep["subsystems_resources"]["network_count"] >= 1
    assert deep["subsystems_resources"]["i18n_count"] >= 1

    # 5. HTML report contains universal back-navigation stack, conditional Qt tab & passes `node --check`
    html_file = run_dir / "html" / "audit_report.html"
    assert html_file.is_file()
    html_text = html_file.read_text(encoding="utf-8")
    assert "window._navBackStack" in html_text
    assert "window.navBackFromExplorer" in html_text
    assert "btn-nav-back" in html_text
    assert 'id="tab-btn-qt"' in html_text
    assert 'id="panel-qt"' in html_text
    assert "function renderQtPanel" in html_text
    assert "http://" not in html_text and "https://" not in html_text

    node_bin = shutil.which("node")
    if node_bin:
        scripts = re.findall(r"<script(?![^>]*application/json)[^>]*>(.*?)</script>", html_text, re.DOTALL)
        assert scripts
        js_tmp = tmp_path / "check_html.js"
        js_tmp.write_text("\n".join(scripts), encoding="utf-8")
        proc = subprocess.run([node_bin, "--check", str(js_tmp)], capture_output=True, text=True)
        assert proc.returncode == 0, f"HTML JS syntax error:\n{proc.stderr}"


def test_qt_dedicated_tab_is_conditional_in_html_and_flet_gui(tmp_path: Path) -> None:
    """Dedicated Qt Framework tab appears ONLY when Qt is detected and stays hidden on non-Qt projects."""
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    import flet as ft
    from hermitcore.service import AuditBackendService
    from frontend.flet_app.state import AuditAppState
    from frontend.flet_app.views.results_view import build_results_view

    class _DummyPage:
        def __init__(self) -> None:
            self.overlay: list = []
            self.services: list = []
            self.theme_mode = ft.ThemeMode.DARK

        def update(self) -> None:
            pass

        def show_dialog(self, dlg) -> None:
            self.overlay.append(dlg)

        def pop_dialog(self) -> None:
            if self.overlay:
                self.overlay.pop()

    def _find_tabs(ctrl):
        if isinstance(ctrl, ft.Tabs):
            return ctrl
        for attr in ("content", "controls"):
            child = getattr(ctrl, attr, None)
            if isinstance(child, list):
                for c in child:
                    found = _find_tabs(c)
                    if found is not None:
                        return found
            elif child is not None:
                found = _find_tabs(child)
                if found is not None:
                    return found
        return None

    # A. Qt project -> Qt Framework tab MUST be rendered in Flet GUI (10 tabs)
    qt_root = tmp_path / "with_qt"
    qt_out = tmp_path / "out_with_qt"
    _build_qt_cmake_workspace(qt_root)
    _, qt_run_dir = run_audit_pipeline(
        root=qt_root,
        output_parent=qt_out,
        config=AuditConfig(plugin_config={"qt": {"strategy": "remove_framework"}}),
        quiet=True,
    )
    st_qt = AuditAppState(backend=AuditBackendService())
    st_qt.load_audit(str(qt_run_dir))
    view_qt = build_results_view(_DummyPage(), st_qt, file_picker=ft.FilePicker(), on_reload=lambda: None)
    tabs_qt = _find_tabs(view_qt)
    assert tabs_qt is not None
    qt_tab_bar = tabs_qt.content.controls[0]
    qt_labels = [str(t.label) for t in qt_tab_bar.tabs]
    assert len(qt_labels) == 9
    assert qt_labels[1].startswith("Findings")
    assert qt_labels[2].startswith("Arquivos & Código")
    assert any(lbl.startswith("Qt Framework (") for lbl in qt_labels)
    assert "Relatórios (.md / HTML / PDF)" in qt_labels
    assert "Markdown (.md)" not in qt_labels and "HTML & PDF" not in qt_labels

    # B. Pure non-Qt C++ project -> Qt Framework tab MUST NOT appear (9 standard tabs)
    no_qt_root = tmp_path / "no_qt_cpp"
    no_qt_out = tmp_path / "out_no_qt"
    no_qt_root.mkdir()
    (no_qt_root / "plain.cpp").write_text(
        "#include <vector>\nint sum(const std::vector<int>& v) { int s = 0; for (int x : v) s += x; return s; }\n",
        encoding="utf-8",
    )
    _, no_qt_run_dir = run_audit_pipeline(root=no_qt_root, output_parent=no_qt_out, config=AuditConfig(), quiet=True)
    st_plain = AuditAppState(backend=AuditBackendService())
    st_plain.load_audit(str(no_qt_run_dir))
    view_plain = build_results_view(_DummyPage(), st_plain, file_picker=ft.FilePicker(), on_reload=lambda: None)
    tabs_plain = _find_tabs(view_plain)
    assert tabs_plain is not None
    plain_labels = [str(t.label) for t in tabs_plain.content.controls[0].tabs]
    assert len(plain_labels) == 8
    assert all("Qt Framework" not in lbl for lbl in plain_labels)
    assert "Relatórios (.md / HTML / PDF)" in plain_labels

    # Also verify non-Qt HTML payload has no plugin.qt section (so #tab-btn-qt remains display:none)
    html_plain = (no_qt_run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    m_json = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html_plain, re.DOTALL)
    assert m_json is not None
    payload_plain = json.loads(m_json.group(1).replace("<\\/", "</"))
    assert all(s.get("component_id") != "plugin.qt" for s in payload_plain.get("sections", []))


def test_qt_deep_metrics_respect_anonymize_paths(tmp_path: Path) -> None:
    secret_name = "super_confidential_qt_root_xyz"
    root = tmp_path / secret_name
    out = tmp_path / "out_anon"
    _build_qt_cmake_workspace(root)

    cfg = AuditConfig(anonymize_paths=True, plugin_config={"qt": {"strategy": "remove_framework"}})
    result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

    qt_sec = next(s for s in result.component_sections if s.component_id == "plugin.qt")
    serialized_metrics = json.dumps(qt_sec.metrics, ensure_ascii=False)
    serialized_tables = json.dumps(qt_sec.tables, ensure_ascii=False)
    assert secret_name not in serialized_metrics
    assert secret_name not in serialized_tables
    for md_file in run_dir.glob("*.md"):
        assert secret_name not in md_file.read_text(encoding="utf-8")


def test_qt_removal_workbench_surfaces_consumers_guards_and_html_xray(tmp_path: Path) -> None:
    root = tmp_path / "qt_removal_workbench"
    out = tmp_path / "out_workbench"
    (root / "src" / "base").mkdir(parents=True)
    (root / "src" / "app").mkdir(parents=True)
    (root / "src" / "gui").mkdir(parents=True)

    (root / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "find_package(Qt6 REQUIRED COMPONENTS Core Widgets)\n"
        "add_executable(WorkbenchApp src/base/string_helper.cpp src/base/public_api.cpp src/app/consumer_one.cpp src/app/consumer_two.cpp src/gui/dialog.cpp)\n",
        encoding="utf-8",
    )

    # 1. Pure .cpp-only Tier 1 Quick Win (header is 100% pure std::, Qt is ONLY inside .cpp)
    (root / "src" / "base" / "string_helper.h").write_text(
        "#pragma once\n#include <string>\nstd::string normalize_key(const std::string& raw);\n",
        encoding="utf-8",
    )
    (root / "src" / "base" / "string_helper.cpp").write_text(
        '#include "string_helper.h"\n#include <QString>\n'
        "std::string normalize_key(const std::string& raw) {\n"
        "    QString s = QString::fromStdString(raw).trimmed().toLower();\n"
        "    return s.toStdString();\n"
        "}\n",
        encoding="utf-8",
    )

    # 2. Public .h API exposing QString to 2 downstream consumers
    (root / "src" / "base" / "public_api.h").write_text(
        "#pragma once\n#include <QString>\n#include <QHash>\n"
        "QString lookup_value(const QHash<QString, QString>& map, const QString& k);\n",
        encoding="utf-8",
    )
    (root / "src" / "base" / "public_api.cpp").write_text(
        '#include "public_api.h"\n'
        "QString lookup_value(const QHash<QString, QString>& map, const QString& k) { return map.value(k); }\n",
        encoding="utf-8",
    )
    (root / "src" / "app" / "consumer_one.cpp").write_text(
        '#include "base/public_api.h"\nvoid c1() { QHash<QString, QString> h; (void)lookup_value(h, QString()); }\n',
        encoding="utf-8",
    )
    (root / "src" / "app" / "consumer_two.cpp").write_text(
        '#include "base/public_api.h"\nvoid c2() { QHash<QString, QString> h; (void)lookup_value(h, QString()); }\n',
        encoding="utf-8",
    )

    # 3. UI unit with guarded QRegExp (#if QT_VERSION < ...) and unguarded QTextCodec
    (root / "src" / "gui" / "dialog.h").write_text(
        "#pragma once\n#include <QDialog>\nclass PrefsDialog : public QDialog { Q_OBJECT };\n",
        encoding="utf-8",
    )
    (root / "src" / "gui" / "dialog.cpp").write_text(
        '#include "dialog.h"\n#include <QTextCodec>\n'
        "#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)\n"
        "#include <QRegExp>\n"
        "static QRegExp legacy_rx(\"^a$\");\n"
        "#endif\n"
        "void decode_ui() { QTextCodec* c = QTextCodec::codecForName(\"UTF-8\"); (void)c; }\n",
        encoding="utf-8",
    )

    # Default strategy MUST remain remove_framework
    cfg = AuditConfig()
    result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)
    qt_sec = next(s for s in result.component_sections if s.component_id == "plugin.qt")
    assert qt_sec.metrics["strategy"] == "remove_framework"
    assert qt_sec.metrics["quick_wins_count"] >= 1
    assert qt_sec.metrics["impl_only_count"] >= 1
    assert qt_sec.metrics["header_public_count"] >= 1
    assert qt_sec.metrics["guarded_breaking_count"] >= 1

    # Guarded QRegExp MUST be excluded from unguarded breaking APIs, while unguarded QTextCodec IS present
    brk_apis = {a["api"] for a in qt_sec.metrics["qt_deep"]["breaking_apis"]["apis"]}
    assert "QTextCodec" in brk_apis
    assert "QRegExp" not in brk_apis

    units_by_short = {u["short_name"]: u for u in qt_sec.metrics["qt_units"]}
    helper_u = units_by_short["string_helper"]
    assert helper_u["tier"] == 1
    assert helper_u["qt_surface"] == "impl_only"
    assert helper_u["is_quick_win"] is True
    assert helper_u["header_std_groups"] == []
    assert "QString" in helper_u["impl_std_groups"]
    assert len(helper_u["removal_steps"]) >= 1

    pub_u = units_by_short["public_api"]
    assert pub_u["tier"] == 1
    assert pub_u["qt_surface"] == "header_public"
    assert pub_u["consumers"] >= 2
    assert any("consumer_one" in c for c in pub_u["consumer_units"])
    assert any("consumer_two" in c for c in pub_u["consumer_units"])
    assert "QString" in pub_u["header_std_groups"]
    assert len(pub_u["file_entries"]) >= 2

    # Verify HTML Removal Workbench UI & valid JS syntax
    html_text = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "http://" not in html_text and "https://" not in html_text
    assert "qt-lens-core" in html_text
    assert "qt-presets-bar" in html_text
    assert "data-qt-xray" in html_text
    assert "data-qt-copy-plan" in html_text

    scripts = re.findall(r"<script(?![^>]*application/json)[^>]*>(.*?)</script>", html_text, re.DOTALL)
    assert scripts
    node_exe = shutil.which("node")
    if node_exe:
        js_tmp = tmp_path / "workbench_check.js"
        js_tmp.write_text("\n".join(scripts), encoding="utf-8")
        proc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"HTML JS syntax error: {proc.stderr}"


def test_qt_decouple_core_strategy_and_friendly_labels_in_gui(tmp_path: Path) -> None:
    import flet as ft
    from frontend.flet_app.state import AuditAppState
    from frontend.flet_app.views.results_view import build_results_view
    from frontend.flet_app.views.scan_view import build_scan_view
    from frontend.flet_app.views.settings_view import build_settings_view
    from hermitcore.service import AuditBackendService

    root = tmp_path / "qt_decouple_proj"
    out = tmp_path / "out_decouple"
    (root / "src" / "core").mkdir(parents=True)
    (root / "src" / "gui").mkdir(parents=True)
    (root / "CMakeLists.txt").write_text("find_package(Qt6 REQUIRED COMPONENTS Core Widgets)\n", encoding="utf-8")
    (root / "src" / "core" / "calc.cpp").write_text(
        "#include <QString>\nQString calc() { return QString(\"ok\"); }\n",
        encoding="utf-8",
    )
    (root / "src" / "gui" / "window.cpp").write_text(
        "#include <QWidget>\n#include <QTextCodec>\n"
        "void show_ui() { QWidget w; QTextCodec* c = QTextCodec::codecForName(\"UTF-8\"); (void)w; (void)c; }\n",
        encoding="utf-8",
    )

    cfg = AuditConfig(plugin_config={"qt": {"strategy": "decouple_core"}})
    result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)
    qt_sec = next(s for s in result.component_sections if s.component_id == "plugin.qt")
    assert qt_sec.metrics["strategy"] == "decouple_core"

    # Core unit gets QT-STD-REPLACEABLE; UI unit does NOT get QT-STD-REPLACEABLE, gets QT-UPGRADE-BREAKING-API
    std_findings = [f for f in result.findings if f.rule_id == "QT-STD-REPLACEABLE"]
    assert any("calc" in f.title for f in std_findings)
    assert all("window" not in f.title for f in std_findings)
    brk_findings = [f for f in result.findings if f.rule_id == "QT-UPGRADE-BREAKING-API"]
    assert any("window" in f.title for f in brk_findings)

    # Flet GUI views render with friendly strategy labels & Removal Workbench without warnings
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

    svc = AuditBackendService()
    cat = svc.get_catalog_info()
    assert "remove_framework" in cat.qt_strategies
    assert "decouple_core" in cat.qt_strategies
    assert cat.qt_strategy_labels.get("remove_framework", "").startswith("Remover Qt")

    st = AuditAppState(backend=svc)
    assert st.qt_strategy == "remove_framework"
    st.load_audit(str(run_dir))

    pg = _DummyPage()
    fp = ft.FilePicker()
    v_scan = build_scan_view(pg, st, file_picker=fp, on_scan_completed=lambda: None)
    v_set = build_settings_view(pg, st, file_picker=fp, on_theme_changed=lambda _m: None)
    v_res = build_results_view(pg, st, file_picker=fp, on_reload=lambda: None)
    assert v_scan is not None and v_set is not None and v_res is not None
