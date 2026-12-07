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

    # 5. HTML report contains universal back-navigation stack & passes `node --check`
    html_file = run_dir / "html" / "audit_report.html"
    assert html_file.is_file()
    html_text = html_file.read_text(encoding="utf-8")
    assert "window._navBackStack" in html_text
    assert "window.navBackFromExplorer" in html_text
    assert "btn-nav-back" in html_text
    assert "http://" not in html_text and "https://" not in html_text

    node_bin = shutil.which("node")
    if node_bin:
        scripts = re.findall(r"<script(?![^>]*application/json)[^>]*>(.*?)</script>", html_text, re.DOTALL)
        assert scripts
        js_tmp = tmp_path / "check_html.js"
        js_tmp.write_text("\n".join(scripts), encoding="utf-8")
        proc = subprocess.run([node_bin, "--check", str(js_tmp)], capture_output=True, text=True)
        assert proc.returncode == 0, f"HTML JS syntax error:\n{proc.stderr}"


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
