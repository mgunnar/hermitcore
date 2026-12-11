"""TDD verification of modular decomposition for `hermitcore.plugins.qt`."""

from __future__ import annotations

from pathlib import Path

from hermitcore.plugins.qt import (
    QT_STRATEGY_LABELS,
    QtPlugin,
    VALID_QT_STRATEGIES,
    _match_qt_lib,
    load_qt_knowledge,
)
from hermitcore.plugins.qt.parsers import (
    _classify_qt_header,
    _decode_qt_hex_version,
    _is_domain_layer_path,
    _is_qt_version_guarded,
    _is_ui_layer_path,
    _parse_qrc_xml,
    _parse_ui_xml,
)


class TestQtPluginModularity:
    """Ensure `plugin.py` is a compact orchestrator and pure helpers remain independently testable."""

    def test_plugin_orchestrator_file_is_under_100_loc(self) -> None:
        plugin_file = Path(__file__).resolve().parents[2] / "src" / "hermitcore" / "plugins" / "qt" / "plugin.py"
        loc = len(plugin_file.read_text(encoding="utf-8").splitlines())
        assert loc < 100, f"Expected slim QtPlugin orchestrator under 100 LOC, got {loc}"

    def test_backward_compatible_reexports_from_package_and_plugin_module(self) -> None:
        from hermitcore.plugins.qt import plugin as plugin_mod

        assert plugin_mod.QtPlugin is QtPlugin
        assert plugin_mod.VALID_QT_STRATEGIES == VALID_QT_STRATEGIES
        assert plugin_mod.QT_STRATEGY_LABELS == QT_STRATEGY_LABELS
        assert plugin_mod.load_qt_knowledge is load_qt_knowledge
        assert plugin_mod._match_qt_lib is _match_qt_lib

    def test_pure_qt_parsers_and_classifiers_behave_deterministically(self) -> None:
        kb = load_qt_knowledge()
        qt_modules = kb.get("qt_modules", {})

        assert _decode_qt_hex_version("0x050f02") == "5.15.2"
        assert _is_qt_version_guarded("QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)") is True
        assert _is_domain_layer_path("src/domain/order_service.cpp") is True
        assert _is_ui_layer_path("src/ui/main_window.cpp") is True
        assert _classify_qt_header("QtWidgets/QMainWindow", qt_modules) == "QtWidgets"

        lib_match = _match_qt_lib("Qt5Core.lib", qt_modules)
        assert lib_match is not None
        assert lib_match[0] == "QtCore"

        qrc_xml = "<RCC><qresource prefix='/icons'><file>save.png</file></qresource></RCC>"
        assert _parse_qrc_xml(qrc_xml) == [":/icons/save.png"]

        ui_xml = (
            "<ui version='4.0'>"
            "<customwidgets><customwidget><class>MyPlotWidget</class></customwidget></customwidgets>"
            "<connections><connection><sender>btn</sender></connection></connections>"
            "</ui>"
        )
        custom_widgets, conn_count = _parse_ui_xml(ui_xml)
        assert conn_count == 1
        assert custom_widgets[0]["class"] == "MyPlotWidget"
