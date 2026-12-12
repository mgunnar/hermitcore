"""Wave 25 (Script 87): Integrate `removal_analyzer.py` into Qt plugin (`state.py`,
`scanners.py`, `readiness.py`), upgrade line lookups to O(log N) `QtLineIndex`, and add
end-to-end integration tests.

Idempotent script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QT_DIR = ROOT / "src" / "hermitcore" / "plugins" / "qt"

STATE_PATH = QT_DIR / "state.py"
SCANNERS_PATH = QT_DIR / "scanners.py"
READINESS_PATH = QT_DIR / "readiness.py"
TEST_INT_PATH = ROOT / "tests" / "unit" / "test_qt_removal_precision_integration.py"

TEST_INT_CONTENT = r'''"""End-to-end integration tests for Qt removal precision metrics inside `run_audit_pipeline`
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
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def write_if_changed(path: Path, content: str) -> bool:
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def update_state() -> bool:
    text = STATE_PATH.read_text(encoding="utf-8")
    if "file_contamination_counts:" in text:
        return False

    anchor = "    tier_counts: dict[str, int] = field(default_factory=dict)\n"
    addition = (
        anchor
        + "    file_contamination_counts: dict[str, int] = field(default_factory=dict)\n"
        + "    hybrid_ui_logic_files: list[dict[str, Any]] = field(default_factory=list)\n"
        + "    contextless_lambda_connect_total: int = 0\n"
        + "    contextless_lambda_connect_samples: list[dict[str, Any]] = field(default_factory=list)\n"
    )
    if anchor not in text:
        raise RuntimeError("Could not locate `tier_counts` anchor in plugins/qt/state.py")
    STATE_PATH.write_text(text.replace(anchor, addition, 1), encoding="utf-8")
    return True


def update_scanners() -> bool:
    text = SCANNERS_PATH.read_text(encoding="utf-8")
    if "analyze_qt_file_removal_profile" in text and "QtLineIndex.from_text" in text:
        return False

    updated = text

    # 1. Import QtLineIndex and analyze_qt_file_removal_profile
    imp_anchor = "from hermitcore.plugins.qt.state import QtAuditSession\n"
    imp_add = (
        "from hermitcore.plugins.qt.removal_analyzer import (\n"
        "    QtLineIndex,\n"
        "    analyze_qt_file_removal_profile,\n"
        ")\n"
        + imp_anchor
    )
    if imp_anchor not in updated:
        raise RuntimeError("Could not locate `QtAuditSession` import anchor in plugins/qt/scanners.py")
    if "analyze_qt_file_removal_profile" not in updated:
        updated = updated.replace(imp_anchor, imp_add, 1)

    # 2. Build QtLineIndex once per file inside scan_qt_cpp_symbols
    loop_anchor = (
        "        for fpath, code_only in session.artifacts.sanitized_code_by_file.items():\n"
        "            raw_lines = session.artifacts.raw_lines_by_file.get(fpath, [])\n"
    )
    loop_new = (
        "        for fpath, code_only in session.artifacts.sanitized_code_by_file.items():\n"
        "            line_index = QtLineIndex.from_text(code_only)\n"
        "            raw_lines = session.artifacts.raw_lines_by_file.get(fpath, [])\n"
    )
    if loop_anchor not in updated:
        raise RuntimeError("Could not locate `sanitized_code_by_file` loop anchor in plugins/qt/scanners.py")
    updated = updated.replace(loop_anchor, loop_new, 1)

    # 3. Replace O(N) newline counts inside scan_qt_cpp_symbols with O(log N) line_index.line_at()
    updated = updated.replace('code_only.count("\\n", 0, m.start()) + 1', "line_index.line_at(m.start())")

    # 4. Run analyze_qt_file_removal_profile at the end of each file iteration in scan_qt_cpp_symbols
    end_anchor = (
        "                                    snippet=snip,\n"
        "                                    context=ln_guard,\n"
        "                                )\n"
        "                            )\n"
    )
    profile_block = end_anchor + (
        "\n"
        "            # 3h. Per-file Qt contamination profile & contextless lambda connect traps\n"
        "            qt_incs_for_file = tuple(\n"
        "                inc[1]\n"
        "                for inc in session.artifacts.includes_by_file.get(fpath, [])\n"
        "                if len(inc) >= 2 and isinstance(inc[1], str) and inc[1].startswith(\"Q\")\n"
        "            )\n"
        "            profile = analyze_qt_file_removal_profile(\n"
        "                file_path=fpath,\n"
        "                sanitized_code=code_only,\n"
        "                raw_lines=raw_lines,\n"
        "                qt_includes=qt_incs_for_file,\n"
        "                project_has_qt=any(sk in session.proj_modules for sk in scopes),\n"
        "            )\n"
        "            cls_key = profile.classification\n"
        "            session.file_contamination_counts[cls_key] = (\n"
        "                session.file_contamination_counts.get(cls_key, 0) + 1\n"
        "            )\n"
        "            if profile.is_hybrid_ui_logic and len(session.hybrid_ui_logic_files) < 50:\n"
        "                session.hybrid_ui_logic_files.append(\n"
        "                    {\n"
        "                        \"path\": safe_f,\n"
        "                        \"rel_path\": rel_f,\n"
        "                        \"classification\": cls_key,\n"
        "                        \"traps_count\": len(profile.traps),\n"
        "                    }\n"
        "                )\n"
        "            for trap in profile.traps:\n"
        "                if trap.trap_kind == \"contextless_lambda_connect\":\n"
        "                    session.contextless_lambda_connect_total += 1\n"
        "                    if len(session.contextless_lambda_connect_samples) < 30:\n"
        "                        session.contextless_lambda_connect_samples.append(\n"
        "                            {\n"
        "                                \"path\": safe_f,\n"
        "                                \"rel_path\": rel_f,\n"
        "                                \"line\": trap.line,\n"
        "                                \"symbol\": trap.symbol,\n"
        "                                \"snippet\": trap.snippet[:160],\n"
        "                            }\n"
        "                        )\n"
    )
    if end_anchor not in updated:
        raise RuntimeError("Could not locate end of `scan_qt_cpp_symbols` loop in plugins/qt/scanners.py")
    updated = updated.replace(end_anchor, profile_block, 1)

    SCANNERS_PATH.write_text(updated, encoding="utf-8")
    return True


def update_readiness() -> bool:
    text = READINESS_PATH.read_text(encoding="utf-8")
    if '"removal_precision": {' in text:
        return False

    anchor = (
        '            "breaking_apis": {\n'
        '                "count": sum(session.breaking_api_counts.values()),\n'
        '                "guarded_count": session.guarded_breaking_count,\n'
        '                "apis": breaking_deep_list[:25],\n'
    )
    addition = (
        '            "removal_precision": {\n'
        '                "file_contamination_counts": dict(sorted(session.file_contamination_counts.items())),\n'
        '                "hybrid_ui_logic_count": session.file_contamination_counts.get("hybrid_ui_logic_mix", 0),\n'
        '                "hybrid_ui_logic_files": session.hybrid_ui_logic_files[:30],\n'
        '                "contextless_lambda_connect_count": session.contextless_lambda_connect_total,\n'
        '                "contextless_lambda_connect_samples": session.contextless_lambda_connect_samples[:30],\n'
        '            },\n'
        + anchor
    )
    if anchor not in text:
        raise RuntimeError("Could not locate `breaking_apis` anchor in plugins/qt/readiness.py")
    READINESS_PATH.write_text(text.replace(anchor, addition, 1), encoding="utf-8")
    return True


def main() -> None:
    changed: list[Path] = []

    for path, updater in (
        (STATE_PATH, update_state),
        (SCANNERS_PATH, update_scanners),
        (READINESS_PATH, update_readiness),
    ):
        if updater():
            changed.append(path)

    if write_if_changed(TEST_INT_PATH, TEST_INT_CONTENT):
        changed.append(TEST_INT_PATH)

    for target in (STATE_PATH, SCANNERS_PATH, READINESS_PATH, TEST_INT_PATH):
        validate_python_file(target)

    if changed:
        print("Created/updated and validated:")
        for p in changed:
            print(f"  - {p.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). All targets validated.")


if __name__ == "__main__":
    main()