"""Tests for compact, size-bounded per-session activity and error logging (CLI, Service, GUI)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import flet as ft
import pytest

from frontend.flet_app.app import create_flet_app
from hermitcore.cli import EXIT_OK, EXIT_USAGE_OR_CONFIG_ERROR, main as cli_main
from hermitcore.service import AuditBackendService, ScanRequest
from hermitcore.session_log import (
    MAX_LIST_ITEMS,
    MAX_STR_LEN,
    MAX_TB_LEN,
    SessionActivityLogger,
    reset_active_session,
    sanitize_payload,
    session_logs_dir,
)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_session_logger_lifecycle_anti_bloat_and_caps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "hc_home"))
    reset_active_session()

    sess = SessionActivityLogger(mode="service", max_bytes=4096, max_files=5)
    assert sess.log_path.parent == (tmp_path / "hc_home" / "logs").resolve(strict=False)
    assert sess.log_path.is_file()

    # Log activity with huge strings, bulky keys, big lists, deep nesting -> must stay compact!
    huge_str = "A" * 10_000
    sess.log_activity(
        "test.bulky",
        message="M" * 2_000,
        details={
            "note": huge_str,
            "content": "int main() { return 0; }\n" * 500,
            "source": "raw source code" * 300,
            "diff": "--- a/x.cpp\n+++ b/x.cpp\n" * 300,
            "findings": list(range(500)),
            "items": list(range(50)),
            "nested": {"a": {"b": {"c": {"d": "deep"}}}},
        },
    )

    # Log exception with deep call stack -> traceback must be bounded!
    def _recurse(depth: int) -> None:
        if depth <= 0:
            raise RuntimeError("boom " + ("X" * 2000))
        _recurse(depth - 1)

    try:
        _recurse(15)
    except RuntimeError as exc:
        sess.log_error("test.error", exc, details={"step": "deep_call"})

    sess.close(details={"ok": True})

    records = _read_jsonl(sess.log_path)
    events = [r["event"] for r in records]
    assert events[0] == "session.start"
    assert "test.bulky" in events
    assert "test.error" in events
    assert events[-1] == "session.end"

    bulky = next(r for r in records if r["event"] == "test.bulky")
    det = bulky["details"]
    assert len(det["note"]) <= MAX_STR_LEN + 30
    assert det["content"].startswith("<omitted:")
    assert det["source"].startswith("<omitted:")
    assert det["diff"].startswith("<omitted:")
    assert det["findings"] == "<omitted: 500 items>"
    assert len(det["items"]) == MAX_LIST_ITEMS + 1
    assert det["items"][-1].startswith("... (+")

    err_rec = next(r for r in records if r["event"] == "test.error")
    assert err_rec["level"] == "ERROR"
    assert err_rec["error"]["type"] == "RuntimeError"
    assert len(err_rec["error"]["traceback"]) <= MAX_TB_LEN + 20
    assert "earlier frame(s) omitted" in err_rec["error"]["traceback"]

    end_rec = records[-1]
    assert end_rec["details"]["errors_count"] == 1
    assert end_rec["details"]["events_count"] >= 3

    # Size cap prevents runaway log growth
    capped = SessionActivityLogger(mode="service", max_bytes=4096, max_files=10)
    for i in range(120):
        capped.log_activity(f"spam.{i}", message="x" * 200)
    capped_recs = _read_jsonl(capped.log_path)
    assert any(r["event"] == "session.log_capped" for r in capped_recs)
    assert capped.log_path.stat().st_size < 8192

    # Retention pruning keeps at most max_files session files
    prune_dir = tmp_path / "prune_logs"
    for idx in range(7):
        s = SessionActivityLogger(mode="service", logs_dir=prune_dir, session_id=f"20261207_00000{idx}_aa{idx}", max_files=4)
        s.close()
    assert len(list(prune_dir.glob("session_*.jsonl"))) <= 4


def test_sanitize_payload_handles_paths_bytes_and_many_keys() -> None:
    raw = {f"k{i}": i for i in range(25)}
    clean = sanitize_payload(raw)
    assert "_truncated_keys" in clean
    assert sanitize_payload(b"binary-bytes") == "<bytes: 12>"
    assert "sample.cpp" in sanitize_payload(Path("a/b/sample.cpp"))


def test_cli_logs_session_activities_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "cli_home"))
    reset_active_session()

    rc_doc = cli_main(["doctor"])
    assert rc_doc == EXIT_OK

    rc_err = cli_main(["history", str(tmp_path / "does_not_exist")])
    assert rc_err == EXIT_USAGE_OR_CONFIG_ERROR

    log_files = sorted(session_logs_dir().glob("session_*.jsonl"))
    assert len(log_files) == 2

    all_events = [r["event"] for lf in log_files for r in _read_jsonl(lf)]
    assert "cli.doctor" in all_events
    assert "cli.history_error" in all_events
    assert all_events.count("session.end") == 2


def test_backend_service_logs_scan_anonymization_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "svc_home"))
    reset_active_session()

    ws = tmp_path / "secret_project_name"
    out = tmp_path / "audit_out"
    ws.mkdir()
    (ws / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    svc = AuditBackendService()
    log_path = Path(svc.start_session("service"))
    env = svc.get_environment_info()
    assert "session_logs_dir" in env.diagnostics

    # Validation failure logged
    bad_job = svc.run_scan(ScanRequest(root_path=str(ws), output_dir=str(ws / "inside")))
    assert bad_job.success is False

    # Successful anonymized scan must not leak root folder name in session log
    job = svc.run_scan(
        ScanRequest(
            root_path=str(ws),
            output_dir=str(out),
            anonymize_paths=True,
            generate_pdf=False,
        )
    )
    assert job.success is True

    # Error during export_html on missing dir is logged AND still raised (no error swallowing)
    with pytest.raises(Exception):
        svc.export_html(str(tmp_path / "nonexistent_audit"))

    records = _read_jsonl(log_path)
    events = [r["event"] for r in records]
    assert "scan.validation_failed" in events
    assert "scan.start" in events
    assert "scan.complete" in events
    assert "export.html_error" in events

    scan_starts = [r for r in records if r["event"] == "scan.start" and r.get("details", {}).get("anonymize_paths")]
    assert scan_starts and scan_starts[-1]["details"]["root"] == "<ROOT>"
    assert "secret_project_name" not in json.dumps(scan_starts[-1])


def test_gui_app_logs_session_navigation_and_page_errors_via_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HERMITCORE_HOME", str(tmp_path / "gui_home"))
    reset_active_session()

    class _FakeWindow:
        width = 0
        height = 0

    class _FakePage:
        def __init__(self) -> None:
            self.title = ""
            self.theme_mode = None
            self.bgcolor = None
            self.padding = None
            self.window = _FakeWindow()
            self.services: list[Any] = []
            self.controls: list[Any] = []
            self.on_error: Any = None

        def add(self, *ctrls: Any) -> None:
            self.controls.extend(ctrls)

        def update(self) -> None:
            return None

    svc = AuditBackendService()
    app_entry = create_flet_app(backend=svc)
    page = _FakePage()
    app_entry(page)

    assert callable(page.on_error)

    class _ErrEvt:
        data = "Simulated Flutter UI error"

    page.on_error(_ErrEvt())

    log_path = Path(svc.get_session_log_path())
    records = _read_jsonl(log_path)
    events = [r["event"] for r in records]
    assert "session.start" in events
    assert any(r["event"] == "session.start" and r["mode"] == "gui" for r in records)
    assert "gui.navigate" in events
    assert any(r["event"] == "gui.page_error" and r["level"] == "ERROR" for r in records)
