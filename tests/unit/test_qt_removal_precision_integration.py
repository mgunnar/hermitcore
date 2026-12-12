"""End-to-end integration tests for Qt removal precision metrics inside `run_audit_pipeline`
(100% offline, deterministic, tmp_path-isolated)."""

from __future__ import annotations

from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.logging_config import close_logging_handlers
from hermitcore.pipeline import run_audit_pipeline


def test_qt_plugin_exposes_removal_precision_metrics_and_suppresses_posix_false_positive(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "qt_legacy_repo"
    out = tmp_path / "audit_out"
    repo.mkdir()
    out.mkdir()

    # 1. Pure C++ file calling POSIX connect() — must stay 'clean' with zero lambda traps
    (repo / "pure_socket.cpp").write_text(
        "#include <sys/socket.h>\n"
        "int open_conn(int fd, const struct sockaddr* addr, int len) {\n"
        "    return connect(fd, addr, len);\n"
        "}\n",
        encoding="utf-8",
    )

    # 2. Implementation-only mechanical Qt Core usage
    (repo / "formatter.cpp").write_text(
        "#include <QString>\n"
        "#include <QVector>\n"
        "void format_all() {\n"
        "    QString s;\n"
        "    QVector<int> items;\n"
        "}\n",
        encoding="utf-8",
    )

    # 3. Public header leaking Qt types and Q_OBJECT
    (repo / "service.h").write_text(
        "#pragma once\n"
        "#include <QObject>\n"
        "#include <QString>\n"
        "class CustomerService : public QObject {\n"
        "    Q_OBJECT\n"
        "public:\n"
        "    QString fullName() const;\n"
        "};\n",
        encoding="utf-8",
    )

    # 4. Hybrid UI + core logic file with contextless 3-arg lambda connect() and processEvents()
    (repo / "billing.cpp").write_text(
        "#include <QMutexLocker>\n"
        "#include <QMessageBox>\n"
        "#include <QPushButton>\n"
        "#include <QCoreApplication>\n"
        "void BillingEngine::wire(QPushButton* btn) {\n"
        "    QMutexLocker lock(&m_mutex);\n"
        "    connect(btn, &QPushButton::clicked, [this]() { refresh(); });\n"
        "    QCoreApplication::processEvents();\n"
        "    QMessageBox::warning(nullptr, \"Err\", \"Fail\");\n"
        "}\n",
        encoding="utf-8",
    )

    cfg = AuditConfig()
    try:
        result, _run_dir = run_audit_pipeline(
            root=repo,
            output_parent=out,
            config=cfg,
            quiet=True,
        )
    finally:
        close_logging_handlers()

    qt_sections = [s for s in result.component_sections if s.component_id == "plugin.qt"]
    assert len(qt_sections) == 1
    metrics = qt_sections[0].metrics
    deep = metrics.get("qt_deep") or {}
    precision = deep.get("removal_precision")
    assert isinstance(precision, dict)

    counts = precision["file_contamination_counts"]
    assert counts.get("clean", 0) >= 1
    assert counts.get("impl_only_mechanical", 0) >= 1
    assert counts.get("public_header_leak", 0) >= 1
    assert counts.get("hybrid_ui_logic_mix", 0) >= 1
    assert precision["hybrid_ui_logic_count"] >= 1
    assert any("billing.cpp" in item["rel_path"] for item in precision["hybrid_ui_logic_files"])
    assert precision["contextless_lambda_connect_count"] == 1
    assert precision["contextless_lambda_connect_samples"][0]["line"] == 7
