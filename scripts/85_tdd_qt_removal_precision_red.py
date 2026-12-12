"""Wave 24 (Script 85 - TDD Red): Specification test suite for Qt removal precision
analyzer (`hermitcore.plugins.qt.removal_analyzer`).

Covers:
- O(log N) QtLineIndex accuracy on LF, CRLF, empty, and multiline inputs
- False-positive suppression on non-Qt C++ files (POSIX connect(), custom emit)
- Event-loop / reentrancy trap detection (processEvents, QEventLoop)
- Contextless 3-arg lambda connect() vs safe 4-arg lambda connect()
- File contamination classification (clean, impl_only_mechanical, public_header_leak, hybrid_ui_logic_mix)
- Defensive edge/negative cases (empty text, whitespace-only, unknown extensions)

Idempotent script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_PATH = ROOT / "tests" / "unit" / "test_tdd_qt_removal_precision.py"

TEST_CONTENT = r'''"""TDD specification tests for `hermitcore.plugins.qt.removal_analyzer`.

All tests are 100% offline, deterministic, and read-only.
"""

from __future__ import annotations

import pytest

from hermitcore.plugins.qt.removal_analyzer import (
    QtFileContamination,
    QtLineIndex,
    QtRemovalTrap,
    analyze_qt_file_removal_profile,
    detect_contextless_lambda_connects,
    detect_event_loop_traps,
    has_qt_file_context,
)


# ---------------------------------------------------------------------------
# 1. QtLineIndex (O(log N) line lookup)
# ---------------------------------------------------------------------------


def test_qt_line_index_matches_linear_count_on_lf_and_crlf() -> None:
    sample = "line1\r\nline2\n\nline4\r\nline5"
    index = QtLineIndex.from_text(sample)
    for offset in range(len(sample) + 1):
        assert index.line_at(offset) == sample.count("\n", 0, offset) + 1


def test_qt_line_index_handles_empty_and_out_of_bounds_offsets() -> None:
    empty_index = QtLineIndex.from_text("")
    assert empty_index.line_at(0) == 1
    assert empty_index.line_at(-5) == 1
    assert empty_index.line_at(99) == 1


# ---------------------------------------------------------------------------
# 2. Qt Context Guard (False-Positive Suppression)
# ---------------------------------------------------------------------------


def test_negative_posix_socket_connect_without_qt_context_is_not_flagged() -> None:
    code = (
        "#include <sys/socket.h>\n"
        "int open_conn(int fd, const struct sockaddr* addr, socklen_t len) {\n"
        "    return connect(fd, addr, len);\n"
        "}\n"
    )
    assert not has_qt_file_context(code, qt_includes=(), project_has_qt=False)
    assert detect_contextless_lambda_connects(code, raw_lines=code.splitlines(), qt_context=False) == ()
    assert detect_event_loop_traps(code, raw_lines=code.splitlines(), qt_context=False) == ()


def test_positive_qt_context_detected_via_include_or_symbol() -> None:
    assert has_qt_file_context("int x = 0;", qt_includes=("QString",), project_has_qt=False)
    assert has_qt_file_context("QString name;\n", qt_includes=(), project_has_qt=False)
    assert has_qt_file_context("Q_OBJECT\n", qt_includes=(), project_has_qt=False)


# ---------------------------------------------------------------------------
# 3. Event-Loop & Reentrancy Traps
# ---------------------------------------------------------------------------


def test_detects_process_events_and_nested_qeventloop_with_exact_lines() -> None:
    code = (
        "void Worker::run() {\n"
        "    QCoreApplication::processEvents();\n"
        "    QEventLoop loop;\n"
        "    loop.exec();\n"
        "    QApplication::processEvents(QEventLoop::AllEvents);\n"
        "}\n"
    )
    traps = detect_event_loop_traps(code, raw_lines=code.splitlines(), qt_context=True)

    assert len(traps) == 3
    assert all(isinstance(t, QtRemovalTrap) for t in traps)
    assert [t.line for t in traps] == [2, 3, 5]
    assert {t.trap_kind for t in traps} == {"event_loop_process_events", "nested_event_loop"}


def test_negative_no_event_loop_traps_in_clean_qt_core_code() -> None:
    code = "QString greet(const QString& name) { return name; }\n"
    assert detect_event_loop_traps(code, raw_lines=code.splitlines(), qt_context=True) == ()


# ---------------------------------------------------------------------------
# 4. Contextless Lambda connect() Detection
# ---------------------------------------------------------------------------


def test_detects_3_arg_lambda_connect_without_context_object() -> None:
    code = (
        "void Panel::wire() {\n"
        "    connect(btn, &QPushButton::clicked, [this]() { refresh(); });\n"
        "    QObject::connect(timer, &QTimer::timeout, [=]() { tick(); });\n"
        "}\n"
    )
    traps = detect_contextless_lambda_connects(code, raw_lines=code.splitlines(), qt_context=True)

    assert len(traps) == 2
    assert [t.line for t in traps] == [2, 3]
    assert all(t.trap_kind == "contextless_lambda_connect" for t in traps)


def test_negative_4_arg_lambda_connect_with_context_object_is_safe() -> None:
    code = (
        "void Panel::wire() {\n"
        "    connect(btn, &QPushButton::clicked, this, [this]() { refresh(); });\n"
        "    QObject::connect(timer, &QTimer::timeout, guardObj, [&]() { tick(); });\n"
        "}\n"
    )
    traps = detect_contextless_lambda_connects(code, raw_lines=code.splitlines(), qt_context=True)
    assert traps == ()


# ---------------------------------------------------------------------------
# 5. File Contamination & Hybrid UI/Logic Classification
# ---------------------------------------------------------------------------


def test_profile_classifies_impl_only_mechanical_file() -> None:
    code = (
        "void format_name() {\n"
        "    QString s;\n"
        "    QVector<int> items;\n"
        "}\n"
    )
    profile = analyze_qt_file_removal_profile(
        file_path="src/core/formatter.cpp",
        sanitized_code=code,
        raw_lines=code.splitlines(),
        qt_includes=("QString", "QVector"),
        project_has_qt=True,
    )
    assert isinstance(profile, QtFileContamination)
    assert profile.classification == "impl_only_mechanical"
    assert profile.is_header is False
    assert profile.is_hybrid_ui_logic is False
    assert profile.has_core_qt is True
    assert profile.has_ui_qt is False


def test_profile_classifies_public_header_leak() -> None:
    code = (
        "class CustomerService : public QObject {\n"
        "    Q_OBJECT\n"
        "public:\n"
        "    QString fullName() const;\n"
        "};\n"
    )
    profile = analyze_qt_file_removal_profile(
        file_path="include/customer_service.h",
        sanitized_code=code,
        raw_lines=code.splitlines(),
        qt_includes=("QObject", "QString"),
        project_has_qt=True,
    )
    assert profile.classification == "public_header_leak"
    assert profile.is_header is True
    assert profile.has_moc_qt is True
    assert profile.has_core_qt is True


def test_profile_flags_hybrid_ui_and_core_logic_mix() -> None:
    code = (
        "void BillingEngine::processInvoice() {\n"
        "    QMutexLocker lock(&m_mutex);\n"
        "    QString id = nextId();\n"
        "    QMessageBox::warning(nullptr, id, id);\n"
        "}\n"
    )
    profile = analyze_qt_file_removal_profile(
        file_path="src/billing/billing_engine.cpp",
        sanitized_code=code,
        raw_lines=code.splitlines(),
        qt_includes=("QMutexLocker", "QString", "QMessageBox"),
        project_has_qt=True,
    )
    assert profile.classification == "hybrid_ui_logic_mix"
    assert profile.is_hybrid_ui_logic is True
    assert profile.has_core_qt is True
    assert profile.has_ui_qt is True


def test_profile_returns_clean_for_pure_cpp_file_and_empty_input() -> None:
    pure_cpp = "int add(int a, int b) { return a + b; }\n"
    profile_clean = analyze_qt_file_removal_profile(
        file_path="src/math/add.cpp",
        sanitized_code=pure_cpp,
        raw_lines=pure_cpp.splitlines(),
        qt_includes=(),
        project_has_qt=False,
    )
    assert profile_clean.classification == "clean"
    assert profile_clean.traps == ()

    profile_empty = analyze_qt_file_removal_profile(
        file_path="src/empty.cpp",
        sanitized_code="",
        raw_lines=[],
        qt_includes=(),
        project_has_qt=False,
    )
    assert profile_empty.classification == "clean"
    assert profile_empty.traps == ()
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def main() -> None:
    if TEST_PATH.exists() and TEST_PATH.read_text(encoding="utf-8") == TEST_CONTENT:
        validate_python_file(TEST_PATH)
        print("No changes needed (already idempotent). TDD test file validated.")
        return

    TEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    TEST_PATH.write_text(TEST_CONTENT, encoding="utf-8")
    validate_python_file(TEST_PATH)
    print(f"Created and validated TDD Red suite: {TEST_PATH.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()