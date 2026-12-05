"""Unit and integration tests for the version-agnostic Qt (4/5/6) technology plugin."""

from __future__ import annotations

import ast
from pathlib import Path

from hermitcore.config import AuditConfig, RuleOverride
from hermitcore.core import TechnologyPlugin
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.plugins.qt import QtPlugin
from hermitcore.reporting.pdf_report import export_pdfs_for_audit_dir, is_pdf_backend_available
from hermitcore.reporting.presentation import build_presentation_from_result


def test_qt_plugin_implements_contract_and_is_isolated() -> None:
    plugin = QtPlugin()
    assert isinstance(plugin, TechnologyPlugin)
    assert plugin.component_id == "qt"

    qt_src = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "hermitcore"
        / "plugins"
        / "qt"
        / "plugin.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(qt_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "boost" not in node.module.lower()
            assert "codejock" not in node.module.lower()
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert "boost" not in alias.name.lower()
                assert "codejock" not in alias.name.lower()


def test_qt6_remove_framework_3_tiers_waves_header_leakage_and_pdf(tmp_path: Path) -> None:
    """End-to-end test: modern Qt 6 workspace analyzed with `strategy = remove_framework`."""
    root = tmp_path / "qt6_workspace"
    out = tmp_path / "out"
    (root / "CoreUtils").mkdir(parents=True)
    (root / "DomainEngine").mkdir(parents=True)
    (root / "DesktopGui").mkdir(parents=True)
    (root / "third_party" / "qt6" / "include" / "QtCore").mkdir(parents=True)

    # Local Qt 6.7.2 qglobal.h
    (root / "third_party" / "qt6" / "include" / "QtCore" / "qglobal.h").write_text(
        '#define QT_VERSION_STR "6.7.2"\n#define QT_VERSION 0x060702\n',
        encoding="utf-8",
    )

    # Tier 1 project: uses ONLY std::-replaceable QtCore types, leaks <QString> in header
    (root / "CoreUtils" / "parser.h").write_text(
        "#include <QString>\n#include <QVector>\nQVector<QString> split_tokens(const QString& in);\n",
        encoding="utf-8",
    )
    (root / "CoreUtils" / "parser.cpp").write_text(
        '#include "parser.h"\n'
        "#include <QFile>\n#include <QMutex>\n#include <QSharedPointer>\n"
        "QVector<QString> split_tokens(const QString& in) {\n"
        "    QMutex mtx;\n"
        "    QFile f(in);\n"
        "    QSharedPointer<int> p(new int(1));\n"
        "    return QVector<QString>();\n"
        "}\n",
        encoding="utf-8",
    )
    g_core = "{10000000-0000-0000-0000-000000000001}"
    (root / "CoreUtils" / "CoreUtils.vcproj").write_text(
        f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="CoreUtils" ProjectGUID="{g_core}">
  <Platforms><Platform Name="x64"/></Platforms>
  <Configurations><Configuration Name="Release|x64" ConfigurationType="4" CharacterSet="1">
    <Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/>
    <Tool Name="VCLinkerTool" AdditionalDependencies="Qt6Core.lib"/>
  </Configuration></Configurations>
  <Files><File RelativePath=".\\parser.cpp"/><File RelativePath=".\\parser.h"/></Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )

    # Tier 2 project: MOC coupling (Q_OBJECT, signals/slots, legacy SIGNAL/SLOT)
    (root / "DomainEngine" / "engine.h").write_text(
        "#include <QObject>\n"
        "class Engine : public QObject {\n"
        "    Q_OBJECT\n"
        "signals:\n"
        "    void finished();\n"
        "};\n",
        encoding="utf-8",
    )
    (root / "DomainEngine" / "engine.cpp").write_text(
        '#include "engine.h"\n'
        "void wire(Engine* e) { QObject::connect(e, SIGNAL(finished()), e, SLOT(deleteLater())); }\n",
        encoding="utf-8",
    )
    g_dom = "{20000000-0000-0000-0000-000000000002}"
    (root / "DomainEngine" / "DomainEngine.vcproj").write_text(
        f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="DomainEngine" ProjectGUID="{g_dom}">
  <Platforms><Platform Name="x64"/></Platforms>
  <Configurations><Configuration Name="Release|x64" ConfigurationType="4" CharacterSet="1">
    <Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/>
    <Tool Name="VCLinkerTool" AdditionalDependencies="Qt6Core.lib CoreUtils.lib"/>
  </Configuration></Configurations>
  <Files><File RelativePath=".\\engine.cpp"/><File RelativePath=".\\engine.h"/></Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )

    # Tier 3 project: UI Widgets + .ui + .qrc + Debug Qt6Cored.lib linked in Release!
    (root / "DesktopGui" / "main.cpp").write_text(
        "#include <QtWidgets/QMainWindow>\n#include <QApplication>\n"
        "int main(int argc, char** argv) { QApplication app(argc, argv); QMainWindow w; return app.exec(); }\n",
        encoding="utf-8",
    )
    (root / "DesktopGui" / "mainwindow.ui").write_text("<ui version=\"4.0\"></ui>\n", encoding="utf-8")
    (root / "DesktopGui" / "icons.qrc").write_text("<RCC></RCC>\n", encoding="utf-8")
    g_gui = "{30000000-0000-0000-0000-000000000003}"
    (root / "DesktopGui" / "DesktopGui.vcproj").write_text(
        f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="DesktopGui" ProjectGUID="{g_gui}">
  <Platforms><Platform Name="x64"/></Platforms>
  <Configurations><Configuration Name="Release|x64" ConfigurationType="1" CharacterSet="1">
    <Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/>
    <Tool Name="VCLinkerTool" AdditionalDependencies="Qt6Widgets.lib Qt6Cored.lib DomainEngine.lib"/>
  </Configuration></Configurations>
  <Files><File RelativePath=".\\main.cpp"/></Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )

    cfg = AuditConfig(plugin_config={"qt": {"strategy": "remove_framework"}})
    result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

    qt_sec = next(s for s in result.component_sections if s.component_id == "plugin.qt")
    assert qt_sec.detected is True
    assert qt_sec.metrics["strategy"] == "remove_framework"
    assert qt_sec.metrics["detected_versions"] == ["6.7.2"]
    assert qt_sec.metrics["projects_tier1_std"] >= 1
    assert qt_sec.metrics["projects_tier2_moc"] >= 1
    assert qt_sec.metrics["projects_tier3_ui"] >= 1
    assert len(qt_sec.tables) == 3  # Removal plan, Qt->std:: map, Modules table

    rule_ids = {f.rule_id for f in result.findings}
    assert "QT-STD-REPLACEABLE" in rule_ids
    assert "QT-HEADER-LEAKAGE" in rule_ids
    assert "QT-MOC-COUPLING" in rule_ids
    assert "QT-UI-NO-STD-EQUIVALENT" in rule_ids
    assert "QT-LEGACY-STRING-CONNECT" in rule_ids
    assert "QT-DEBUG-RELEASE-LIB-MISMATCH" in rule_ids

    # Presentation & PDF render the Qt section automatically with zero PDF engine changes
    doc = build_presentation_from_result(result, config=cfg, view="full")
    spec_ch = next(c for c in doc.chapters if c.chapter_id == "specialized_analyses")
    assert any("Qt Framework" in b.title for b in spec_ch.blocks)
    if is_pdf_backend_available():
        pdfs = export_pdfs_for_audit_dir(run_dir, mode="dossier", view="full", result=result, config=cfg)
        assert len(pdfs) == 1 and pdfs[0].read_bytes().startswith(b"%PDF-")


def test_qt_upgrade_and_audit_only_strategies_and_multi_version(tmp_path: Path) -> None:
    root = tmp_path / "qt_cmake_qmake"
    out = tmp_path / "out"
    root.mkdir()

    (root / "CMakeLists.txt").write_text(
        "project(LegacyQtApp)\n"
        "find_package(Qt5 REQUIRED COMPONENTS Core Widgets WebKit)\n"
        "find_package(Qt6 COMPONENTS Core)\n"
        "add_executable(LegacyQtApp main.cpp)\n",
        encoding="utf-8",
    )
    (root / "app.pro").write_text("QT += core widgets network\n", encoding="utf-8")
    (root / "main.cpp").write_text(
        "#include <QRegExp>\n#include <QTextCodec>\n#include <QWebView>\n"
        "void f() {\n"
        "    QRegExp rx(\"abc\");\n"
        "    QTextCodec* c = QTextCodec::codecForName(\"UTF-8\");\n"
        "    QWebView* v = nullptr;\n"
        "}\n",
        encoding="utf-8",
    )

    # 1. strategy = upgrade -> emits QT-UPGRADE-BREAKING-API + DEP-QT-MULTI-VERSION, NOT QT-STD-REPLACEABLE
    cfg_upg = AuditConfig(plugin_config={"qt": {"strategy": "upgrade"}})
    res_upg, _ = run_audit_pipeline(root=root, output_parent=out, config=cfg_upg, quiet=True)
    upg_rules = {f.rule_id for f in res_upg.findings}
    assert "QT-UPGRADE-BREAKING-API" in upg_rules
    assert "DEP-QT-MULTI-VERSION" in upg_rules
    assert "QT-STD-REPLACEABLE" not in upg_rules

    # 2. strategy = audit_only -> detects Qt & modules without removal/upgrade findings
    cfg_aud = AuditConfig(plugin_config={"qt": {"strategy": "audit_only"}})
    res_aud, _ = run_audit_pipeline(root=root, output_parent=out, config=cfg_aud, quiet=True)
    aud_rules = {f.rule_id for f in res_aud.findings}
    assert "QT-STD-REPLACEABLE" not in aud_rules
    assert "QT-UPGRADE-BREAKING-API" not in aud_rules
    qt_sec = next(s for s in res_aud.component_sections if s.component_id == "plugin.qt")
    assert qt_sec.detected is True
    assert qt_sec.metrics["modules_detected"] >= 3

    # 3. Rule override disables QT-UPGRADE-BREAKING-API cleanly
    cfg_ov = AuditConfig(
        plugin_config={"qt": {"strategy": "upgrade"}},
        rule_overrides={"QT-UPGRADE-BREAKING-API": RuleOverride(enabled=False, justification="Deferred")},
    )
    res_ov, _ = run_audit_pipeline(root=root, output_parent=out, config=cfg_ov, quiet=True)
    assert "QT-UPGRADE-BREAKING-API" not in {f.rule_id for f in res_ov.findings}
