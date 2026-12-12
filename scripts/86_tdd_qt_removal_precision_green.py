"""Wave 24 (Script 86 - TDD Green): Implement `hermitcore.plugins.qt.removal_analyzer`
with O(log N) line lookup, Qt context guard, event-loop/reentrancy trap detection,
contextless 3-arg lambda connect() detection, and file contamination profiling.

Idempotent script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "src" / "hermitcore" / "plugins" / "qt" / "removal_analyzer.py"

MODULE_CONTENT = r'''"""Focused, read-only Qt removal precision analyzer (100% stdlib, zero disk I/O).

Responsibilities (SRP):
- Map byte offsets to 1-based line numbers in O(log N) via `QtLineIndex`.
- Guard against false positives on pure C++ files (e.g., POSIX `connect()`).
- Detect high-risk Qt removal traps:
  * Event-loop reentrancy (`QCoreApplication::processEvents`, `QEventLoop` instances).
  * Contextless 3-argument lambda `connect()` calls prone to dangling `this` lifetimes.
- Classify each file's Qt contamination profile (`clean`, `impl_only_mechanical`,
  `public_header_leak`, `hybrid_ui_logic_mix`, `moc_or_event_loop_coupling`, `ui_only`)
  to guide wave-based Qt removal planning.
"""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import re

_HEADER_EXTENSIONS: frozenset[str] = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})

# Explicit Qt Core / STL-replaceable types
_QT_CORE_SYMBOL_RE = re.compile(
    r"\b(?:"
    r"QString|QStringView|QByteArray|QVector|QList|QLinkedList|QMap|QHash|QSet|QMultiMap|QMultiHash|"
    r"QPair|QFile|QDir|QFileInfo|QTextStream|QDataStream|QDateTime|QDate|QTime|QElapsedTimer|"
    r"QMutex|QMutexLocker|QReadWriteLock|QWaitCondition|QSemaphore|QThread|QFuture|QtConcurrent|"
    r"QSharedPointer|QScopedPointer|QWeakPointer|QPointer|QVariant|QRegExp|QRegularExpression|"
    r"QSettings|QUrl|QUuid|QJsonDocument|QJsonObject|QJsonArray|QDebug"
    r")\b"
)

# Meta-Object Compiler (MOC) and signal/slot infrastructure
_QT_MOC_SYMBOL_RE = re.compile(
    r"\b(?:"
    r"Q_OBJECT|Q_GADGET|Q_PROPERTY|Q_ENUM|Q_FLAGS|Q_INVOKABLE|Q_INTERFACES|"
    r"Q_DECLARE_METATYPE|Q_SIGNALS|Q_SLOTS|QObject|QMetaObject|qobject_cast|"
    r"QTimer|QEventLoop|QCoreApplication"
    r")\b"
)

# Qt UI, Graphics, QML, SQL, and Network subsystems (no STL equivalent)
_QT_UI_SYMBOL_RE = re.compile(
    r"\b(?:"
    r"QWidget|QMainWindow|QDialog|QMessageBox|QPushButton|QLabel|QLineEdit|QTextEdit|"
    r"QComboBox|QCheckBox|QRadioButton|QTableView|QTableWidget|QTreeView|QTreeWidget|"
    r"QListView|QListWidget|QLayout|QVBoxLayout|QHBoxLayout|QGridLayout|QAction|QMenu|"
    r"QToolBar|QStatusBar|QPainter|QPixmap|QImage|QIcon|QFont|QColor|QGraphicsView|"
    r"QGraphicsScene|QGraphicsItem|QApplication|QGuiApplication|QQmlEngine|QQuickView|"
    r"QQuickWidget|QSqlDatabase|QSqlQuery|QNetworkAccessManager|QWebEngineView"
    r")\b"
)

# Event-loop reentrancy traps
_PROCESS_EVENTS_RE = re.compile(
    r"\b(?:QCoreApplication|QApplication|QGuiApplication)\s*::\s*processEvents\s*\("
)
# Match QEventLoop type usage/instantiation, excluding enum qualifiers like QEventLoop::AllEvents
_NESTED_EVENT_LOOP_RE = re.compile(r"\bQEventLoop\b(?!\s*::)")

# 3-argument lambda connect(): connect(sender, &Sender::signal, [capture](...) { ... })
# Safe 4-argument form has a context object before the lambda, so arg 3 does not start with '['.
_CONTEXTLESS_LAMBDA_CONNECT_RE = re.compile(
    r"\b(?:QObject\s*::\s*)?connect\s*\(\s*[^,()]+\s*,\s*&[^,()]+\s*,\s*\[[^\]]*\]"
)


@dataclass(frozen=True, slots=True)
class QtLineIndex:
    """Precomputed newline offset table for O(log N) 1-based line lookups."""

    newline_offsets: tuple[int, ...]

    @classmethod
    def from_text(cls, text: str) -> QtLineIndex:
        offsets: list[int] = []
        pos = text.find("\n")
        while pos != -1:
            offsets.append(pos)
            pos = text.find("\n", pos + 1)
        return cls(newline_offsets=tuple(offsets))

    def line_at(self, offset: int) -> int:
        if offset <= 0 or not self.newline_offsets:
            return 1
        return bisect_left(self.newline_offsets, offset) + 1


@dataclass(frozen=True, slots=True)
class QtRemovalTrap:
    """Concrete semantic or lifetime hazard that complicates removing Qt."""

    trap_kind: str
    line: int
    symbol: str
    snippet: str
    guidance: str


@dataclass(frozen=True, slots=True)
class QtFileContamination:
    """Per-file Qt coupling and contamination profile for removal wave planning."""

    file_path: str
    is_header: bool
    has_qt_context: bool
    has_core_qt: bool
    has_moc_qt: bool
    has_ui_qt: bool
    is_hybrid_ui_logic: bool
    classification: str
    traps: tuple[QtRemovalTrap, ...] = ()


def _snippet_at(raw_lines: Sequence[str], line: int, fallback: str) -> str:
    if 1 <= line <= len(raw_lines):
        return raw_lines[line - 1].strip()
    return fallback.strip()


def has_qt_file_context(
    sanitized_code: str,
    *,
    qt_includes: Sequence[str] = (),
    project_has_qt: bool = False,
) -> bool:
    """Return True when the file has direct Qt evidence (includes or Qt-specific symbols).

    Prevents false positives on pure C++ files that call POSIX `connect()` or custom `emit`.
    """
    if qt_includes:
        return True
    if not sanitized_code:
        return False
    if (
        _QT_CORE_SYMBOL_RE.search(sanitized_code)
        or _QT_MOC_SYMBOL_RE.search(sanitized_code)
        or _QT_UI_SYMBOL_RE.search(sanitized_code)
    ):
        return True
    return bool(project_has_qt and "Qt::" in sanitized_code)


def detect_event_loop_traps(
    sanitized_code: str,
    *,
    raw_lines: Sequence[str] = (),
    qt_context: bool = True,
    line_index: QtLineIndex | None = None,
) -> tuple[QtRemovalTrap, ...]:
    """Detect `processEvents()` calls and local `QEventLoop` usages that hide reentrancy."""
    if not qt_context or not sanitized_code:
        return ()

    idx = line_index or QtLineIndex.from_text(sanitized_code)
    traps: list[QtRemovalTrap] = []

    for match in _PROCESS_EVENTS_RE.finditer(sanitized_code):
        ln = idx.line_at(match.start())
        sym = match.group(0).rstrip("(").strip()
        traps.append(
            QtRemovalTrap(
                trap_kind="event_loop_process_events",
                line=ln,
                symbol=sym,
                snippet=_snippet_at(raw_lines, ln, sym),
                guidance="Eliminate nested processEvents() pumping before removing Qt event loop; move blocking work to a worker thread.",
            )
        )

    for match in _NESTED_EVENT_LOOP_RE.finditer(sanitized_code):
        ln = idx.line_at(match.start())
        sym = match.group(0).strip()
        traps.append(
            QtRemovalTrap(
                trap_kind="nested_event_loop",
                line=ln,
                symbol=sym,
                snippet=_snippet_at(raw_lines, ln, sym),
                guidance="Replace synchronous QEventLoop::exec() waits with explicit callbacks, futures, or state machines.",
            )
        )

    traps.sort(key=lambda t: (t.line, t.trap_kind, t.symbol))
    return tuple(traps)


def detect_contextless_lambda_connects(
    sanitized_code: str,
    *,
    raw_lines: Sequence[str] = (),
    qt_context: bool = True,
    line_index: QtLineIndex | None = None,
) -> tuple[QtRemovalTrap, ...]:
    """Detect 3-argument lambda `connect(sender, &S::sig, [...](){...})` missing a context QObject."""
    if not qt_context or not sanitized_code:
        return ()

    idx = line_index or QtLineIndex.from_text(sanitized_code)
    traps: list[QtRemovalTrap] = []

    for match in _CONTEXTLESS_LAMBDA_CONNECT_RE.finditer(sanitized_code):
        ln = idx.line_at(match.start())
        sym = match.group(0).strip()
        traps.append(
            QtRemovalTrap(
                trap_kind="contextless_lambda_connect",
                line=ln,
                symbol=sym,
                snippet=_snippet_at(raw_lines, ln, sym),
                guidance="Track explicit subscription/lifetime handles when migrating contextless lambda connects to C++ observers.",
            )
        )

    traps.sort(key=lambda t: (t.line, t.symbol))
    return tuple(traps)


def analyze_qt_file_removal_profile(
    file_path: str,
    sanitized_code: str,
    *,
    raw_lines: Sequence[str] = (),
    qt_includes: Sequence[str] = (),
    project_has_qt: bool = False,
) -> QtFileContamination:
    """Compute a deterministic Qt contamination and trap profile for a single C/C++ file."""
    is_header = Path(file_path).suffix.lower() in _HEADER_EXTENSIONS

    if not sanitized_code.strip() and not qt_includes:
        return QtFileContamination(
            file_path=file_path,
            is_header=is_header,
            has_qt_context=False,
            has_core_qt=False,
            has_moc_qt=False,
            has_ui_qt=False,
            is_hybrid_ui_logic=False,
            classification="clean",
            traps=(),
        )

    qt_ctx = has_qt_file_context(
        sanitized_code,
        qt_includes=qt_includes,
        project_has_qt=project_has_qt,
    )
    if not qt_ctx:
        return QtFileContamination(
            file_path=file_path,
            is_header=is_header,
            has_qt_context=False,
            has_core_qt=False,
            has_moc_qt=False,
            has_ui_qt=False,
            is_hybrid_ui_logic=False,
            classification="clean",
            traps=(),
        )

    inc_joined = " ".join(qt_includes)
    has_core_qt = bool(_QT_CORE_SYMBOL_RE.search(sanitized_code) or _QT_CORE_SYMBOL_RE.search(inc_joined))
    has_moc_qt = bool(_QT_MOC_SYMBOL_RE.search(sanitized_code) or _QT_MOC_SYMBOL_RE.search(inc_joined))
    has_ui_qt = bool(_QT_UI_SYMBOL_RE.search(sanitized_code) or _QT_UI_SYMBOL_RE.search(inc_joined))
    is_hybrid = bool(has_ui_qt and (has_core_qt or has_moc_qt))

    line_index = QtLineIndex.from_text(sanitized_code)
    traps = tuple(
        sorted(
            (
                *detect_event_loop_traps(
                    sanitized_code,
                    raw_lines=raw_lines,
                    qt_context=True,
                    line_index=line_index,
                ),
                *detect_contextless_lambda_connects(
                    sanitized_code,
                    raw_lines=raw_lines,
                    qt_context=True,
                    line_index=line_index,
                ),
            ),
            key=lambda t: (t.line, t.trap_kind, t.symbol),
        )
    )

    if is_header:
        classification = "public_header_leak"
    elif is_hybrid:
        classification = "hybrid_ui_logic_mix"
    elif has_ui_qt:
        classification = "ui_only"
    elif has_moc_qt or traps:
        classification = "moc_or_event_loop_coupling"
    elif has_core_qt:
        classification = "impl_only_mechanical"
    else:
        classification = "clean"

    return QtFileContamination(
        file_path=file_path,
        is_header=is_header,
        has_qt_context=True,
        has_core_qt=has_core_qt,
        has_moc_qt=has_moc_qt,
        has_ui_qt=has_ui_qt,
        is_hybrid_ui_logic=is_hybrid,
        classification=classification,
        traps=traps,
    )
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def main() -> None:
    if MODULE_PATH.exists() and MODULE_PATH.read_text(encoding="utf-8") == MODULE_CONTENT:
        validate_python_file(MODULE_PATH)
        print("No changes needed (already idempotent). Module validated.")
        return

    MODULE_PATH.parent.mkdir(parents=True, exist_ok=True)
    MODULE_PATH.write_text(MODULE_CONTENT, encoding="utf-8")
    validate_python_file(MODULE_PATH)
    print(f"Created and validated: {MODULE_PATH.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()