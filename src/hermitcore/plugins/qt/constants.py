"""Constants, strategy definitions, and compiled regexes for the Qt plugin."""

from __future__ import annotations

import re

QT_COMPONENT_ID: str = "qt"
QT_DISPLAY_NAME: str = "Qt Framework"
QT_SUPPORTED_LANGUAGES: tuple[str, ...] = ("cpp",)

VALID_QT_STRATEGIES = ("remove_framework", "decouple_core", "upgrade", "audit_only")

QT_STRATEGY_LABELS: dict[str, str] = {
    "remove_framework": "Remover Qt Gradualmente (Padrão)",
    "decouple_core": "Desacoplar Core (C++ Puro) + Manter Qt na UI",
    "upgrade": "Upgrade de Versão Qt (Qt 4/5 → Qt 6)",
    "audit_only": "Apenas Inventário / Auditoria",
}

_QT_VERSION_GUARD_RE = re.compile(
    r"\b(?:QT_VERSION|QT_VERSION_CHECK|QT_MAJOR_VERSION|QT_DEPRECATED_SINCE|QT_DISABLE_DEPRECATED_BEFORE)\b",
    re.IGNORECASE,
)

_QT_VERSION_STR_RE = re.compile(r'#\s*define\s+QT_VERSION_STR\s+"([0-9]+\.[0-9]+(?:\.[0-9]+)?)"')
_QT_VERSION_HEX_RE = re.compile(r"#\s*define\s+QT_VERSION\s+0x([0-9A-Fa-f]{6})")
_QT_LIB_RE = re.compile(
    r"^(?:lib)?qt([456])?([a-z0-9_]+?)(4|5|6)?(d)?\.(?:lib|dll|so|dylib|a)$",
    re.IGNORECASE,
)
_QT_CMAKE_FIND_RE = re.compile(
    r"find_package\s*\(\s*(Qt[456]|QT)\b([^)]*)\)",
    re.IGNORECASE | re.DOTALL,
)
_QT_PRO_MODULES_RE = re.compile(r"^[ \t]*QT[ \t]*(?:\+|-)?=[ \t]*(.+)$", re.MULTILINE)
_QT_MOC_RE = re.compile(
    r"\b(?:Q_OBJECT|Q_GADGET|Q_PROPERTY|Q_INVOKABLE|Q_SIGNALS|Q_SLOTS)\b"
    r"|^[ \t]*(?:public|protected|private)?[ \t]*(?:signals|slots)[ \t]*:",
    re.MULTILINE,
)
_QT_SIGNAL_SLOT_MACRO_RE = re.compile(r"\b(?:SIGNAL|SLOT)\s*\([^)]*\)")
_QT_MODERN_CONNECT_RE = re.compile(
    r"\bconnect\s*\([^;\n]{0,240}&[A-Za-z_][A-Za-z0-9_:]*::[A-Za-z_][A-Za-z0-9_]*"
)
_QT_EVENT_LOOP_RE = re.compile(
    r"\b(?:QThread|QTimer|QEventLoop|QThreadPool|QRunnable|QFutureWatcher|QtConcurrent|"
    r"moveToThread|processEvents|QueuedConnection|BlockingQueuedConnection|invokeMethod)\b"
)
_QT_UI_TYPE_RE = re.compile(
    r"\b(?:QWidget|QDialog|QMainWindow|QApplication|QGuiApplication|QMessageBox|QFileDialog|"
    r"QPixmap|QImage|QIcon|QPainter|QMenu|QAction|QTreeView|QTableView|QListView|QLayout|QStyle)\b"
)
_QT_I18N_RE = re.compile(r"\b(?:QTranslator|QT_TR_NOOP|QT_TRANSLATE_NOOP|tr)\s*\(")
_QT_SETTINGS_RE = re.compile(r"\bQSettings\b")
_QT_NETWORK_RE = re.compile(
    r"\b(?:QNetworkAccessManager|QNetworkReply|QNetworkRequest|QTcpSocket|QTcpServer|QUdpSocket|QSslSocket|QWebSocket)\b"
)
_QT_SQL_RE = re.compile(r"\b(?:QSqlDatabase|QSqlQuery|QSqlTableModel)\b")
_QT_QRC_URI_RE = re.compile(r'"(?:qrc)?:/[^"\r\n]{1,200}"')
_QT_DELETE_LATER_RE = re.compile(r"\bdeleteLater\s*\(")
_QT_QPOINTER_RE = re.compile(r"\bQPointer\s*<")
_QT_SETPARENT_RE = re.compile(r"\bsetParent\s*\(")
_QT_PARENTED_NEW_RE = re.compile(
    r"\bnew[ \t]+(?:Q[A-Z][A-Za-z0-9_:]*|[A-Za-z_][A-Za-z0-9_:]*)[ \t]*\([^;\n]{0,160}\b(?:this|parent)\b[ \t]*\)"
)
_QT_FOREACH_RE = re.compile(r"\b(?:Q_FOREACH|foreach)[ \t]*\(")
_QT_CMAKE_AUTO_RE = re.compile(
    r"\b(CMAKE_AUTOMOC|CMAKE_AUTOUIC|CMAKE_AUTORCC|qt[456]?_wrap_cpp|qt[456]?_wrap_ui|"
    r"qt[456]?_add_resources|qt_add_executable|qt_add_library|qt_standard_project_setup)\b",
    re.IGNORECASE,
)
_QT_INCLUDE_RE = re.compile(
    r"^(?:qt[a-z0-9_]*/q[a-z0-9_.]*|q[a-z][a-z0-9_]*(?:\.h)?)$",
    re.IGNORECASE,
)
_QT_HEADER_EXTS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"})
_QT_UNIT_PAIR_EXTS = frozenset({
    ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp",
    ".c", ".cc", ".cpp", ".cxx", ".ui", ".qml",
})
_QT_ARTIFACT_EXTS = frozenset({".pro", ".pri", ".ui", ".qrc", ".qml"})
_DOMAIN_PATH_SEGMENTS = frozenset({
    "base", "core", "domain", "model", "models", "engine", "net", "network",
    "service", "services", "backend", "bittorrent", "rss", "search", "webui",
    "tracker", "storage", "logic", "common", "utils", "app",
})
_UI_PATH_SEGMENTS = frozenset({
    "gui", "ui", "widgets", "widget", "views", "view", "dialogs", "dialog",
    "qml", "desktop", "window", "windows", "tray", "forms", "frontend",
})
