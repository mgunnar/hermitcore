"""Compact, bounded per-session activity and error logging for HermitCore.

Strictly offline, 100% stdlib, never writes inside any audited repository:
logs live exclusively under `<HERMITCORE_HOME>/logs/` (default `~/.hermitcore/logs/`).

Design principles:
- One compact JSONL file per session (`session_YYYYMMDD_HHMMSS_<pid>_<hex>.jsonl`).
- Automatic retention pruning (keeps the newest `MAX_SESSION_FILES` sessions).
- Strict anti-bloat sanitization: bulky keys (source code, diffs, HTML/Markdown, full
  findings/evidence) are summarized instead of dumped, strings/lists/dicts/tracebacks
  are bounded, and every session file has a hard byte cap (`MAX_SESSION_BYTES`).
- Completely fail-safe: I/O failures are silently ignored so logging never breaks or
  alters normal tool execution.
"""

from __future__ import annotations

import atexit
import json
import os
import platform
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from hermitcore import __version__

HERMITCORE_HOME_ENV = "HERMITCORE_HOME"
LOGS_SUBDIR = "logs"

MAX_SESSION_FILES = 30
MAX_SESSION_BYTES = 1_048_576  # 1 MiB per session hard ceiling
MAX_STR_LEN = 240
MAX_MSG_LEN = 400
MAX_TB_FRAMES = 6
MAX_TB_LEN = 1200
MAX_LIST_ITEMS = 8
MAX_DICT_KEYS = 16
MAX_DEPTH = 3

# Keys whose values can be huge (source files, reports, diffs, raw dumps) — always summarize
_BULKY_KEYS = frozenset(
    {
        "content",
        "source",
        "source_code",
        "lines",
        "diff",
        "patch",
        "patch_content",
        "html",
        "markdown",
        "raw_text",
        "evidence",
        "findings",
        "payload",
        "body",
        "code",
        "stdout",
        "stderr",
        "stack_full",
    }
)


def session_logs_dir() -> Path:
    """Return the external directory where per-session JSONL logs are stored."""
    base = os.environ.get(HERMITCORE_HOME_ENV)
    home = Path(base) if base else Path.home() / ".hermitcore"
    return home / LOGS_SUBDIR


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _truncate_str(text: str, max_len: int = MAX_STR_LEN) -> str:
    clean = " ".join(str(text).replace("\r", "\n").splitlines()).strip()
    if len(clean) <= max_len:
        return clean
    omitted = len(clean) - max_len
    return f"{clean[:max_len]}… [+{omitted} chars]"


def _summarize_bulky(value: Any) -> str:
    if isinstance(value, (str, bytes, bytearray)):
        return f"<omitted: {len(value)} chars>"
    if isinstance(value, (list, tuple, set, dict)):
        return f"<omitted: {len(value)} items>"
    return f"<omitted: {type(value).__name__}>"


def sanitize_payload(value: Any, *, _depth: int = 0) -> Any:
    """Recursively bound and sanitize arbitrary metadata so logs stay compact and readable."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, Path):
        return _truncate_str(str(value), MAX_STR_LEN)
    if isinstance(value, str):
        return _truncate_str(value, MAX_STR_LEN)
    if isinstance(value, (bytes, bytearray)):
        return f"<bytes: {len(value)}>"
    if _depth >= MAX_DEPTH:
        return _summarize_bulky(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        items = list(value.items())
        for idx, (k, v) in enumerate(items):
            if idx >= MAX_DICT_KEYS:
                out["_truncated_keys"] = len(items) - MAX_DICT_KEYS
                break
            key_str = _truncate_str(str(k), 64)
            if key_str.lower() in _BULKY_KEYS:
                out[key_str] = _summarize_bulky(v)
            else:
                out[key_str] = sanitize_payload(v, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        seq = list(value)
        clipped = [sanitize_payload(item, _depth=_depth + 1) for item in seq[:MAX_LIST_ITEMS]]
        if len(seq) > MAX_LIST_ITEMS:
            clipped.append(f"... (+{len(seq) - MAX_LIST_ITEMS} more)")
        return clipped
    return _truncate_str(repr(value), MAX_STR_LEN)


def format_compact_traceback(exc: BaseException) -> str:
    """Format only the last `MAX_TB_FRAMES` stack frames plus exception summary."""
    tb = exc.__traceback__
    if tb is None:
        return _truncate_str(f"{type(exc).__name__}: {exc}", MAX_TB_LEN)
    frames = traceback.extract_tb(tb)
    tail_frames = frames[-MAX_TB_FRAMES:]
    lines: list[str] = []
    if len(frames) > MAX_TB_FRAMES:
        lines.append(f"... ({len(frames) - MAX_TB_FRAMES} earlier frame(s) omitted)")
    for fr in tail_frames:
        fname = Path(fr.filename).name if fr.filename else "<unknown>"
        lines.append(f"  {fname}:{fr.lineno} in {fr.name}")
    lines.append(f"{type(exc).__name__}: {_truncate_str(str(exc), MAX_MSG_LEN)}")
    joined = "\n".join(lines)
    if len(joined) > MAX_TB_LEN:
        return joined[:MAX_TB_LEN] + "… [truncated]"
    return joined


def prune_old_session_logs(logs_dir: Path, *, max_files: int = MAX_SESSION_FILES) -> int:
    """Delete oldest `session_*.jsonl` files exceeding `max_files`. Returns count removed."""
    if max_files <= 0 or not logs_dir.is_dir():
        return 0
    try:
        candidates = sorted(
            logs_dir.glob("session_*.jsonl"),
            key=lambda p: (p.stat().st_mtime_ns, p.name),
        )
    except OSError:
        return 0
    excess = len(candidates) - max_files
    if excess <= 0:
        return 0
    removed = 0
    for old_file in candidates[:excess]:
        try:
            old_file.unlink()
            removed += 1
        except OSError:
            pass
    return removed


class SessionActivityLogger:
    """Thread-safe, size-bounded JSONL activity and error logger for a single tool session."""

    def __init__(
        self,
        *,
        mode: str = "service",
        logs_dir: Path | None = None,
        session_id: str | None = None,
        max_bytes: int = MAX_SESSION_BYTES,
        max_files: int = MAX_SESSION_FILES,
        startup_details: dict[str, Any] | None = None,
    ) -> None:
        now = datetime.now()
        short_hex = uuid.uuid4().hex[:6]
        stamp = now.strftime("%Y%m%d_%H%M%S")
        self.mode = (mode or "service").strip().lower()[:32]
        self.session_id = session_id or f"{stamp}_{os.getpid()}_{short_hex}"
        self.logs_dir = (logs_dir or session_logs_dir()).resolve(strict=False)
        self.log_path = self.logs_dir / f"session_{self.session_id}.jsonl"
        self.max_bytes = max(4096, int(max_bytes))
        self.max_files = max(1, int(max_files))

        self._lock = threading.Lock()
        self._started_mono = time.monotonic()
        self._bytes_written = 0
        self._events_count = 0
        self._errors_count = 0
        self._capped = False
        self._closed = False

        self._init_file()
        meta: dict[str, Any] = {
            "tool_version": __version__,
            "python": sys.version.split()[0],
            "platform": platform.system(),
            "pid": os.getpid(),
        }
        if startup_details:
            meta.update(startup_details)
        self.log_activity("session.start", message=f"HermitCore session started ({self.mode})", details=meta)

    def _init_file(self) -> None:
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            prune_old_session_logs(self.logs_dir, max_files=max(1, self.max_files - 1))
        except OSError:
            pass

    def _write_record(self, record: dict[str, Any], *, force: bool = False) -> bool:
        try:
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
            encoded = line.encode("utf-8", errors="replace")
        except Exception:
            return False

        with self._lock:
            if self._closed and not force:
                return False
            if self._capped and not force:
                return False
            if not force and (self._bytes_written + len(encoded) > self.max_bytes):
                self._capped = True
                cap_rec = {
                    "ts": _now_iso(),
                    "session_id": self.session_id,
                    "mode": self.mode,
                    "level": "WARNING",
                    "event": "session.log_capped",
                    "message": f"Session log reached byte ceiling ({self.max_bytes} bytes); further events omitted.",
                    "details": {
                        "events_count": self._events_count,
                        "errors_count": self._errors_count,
                    },
                }
                try:
                    cap_line = (json.dumps(cap_rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                    self.logs_dir.mkdir(parents=True, exist_ok=True)
                    with self.log_path.open("ab") as fh:
                        fh.write(cap_line)
                    self._bytes_written += len(cap_line)
                except OSError:
                    pass
                return False

            try:
                self.logs_dir.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("ab") as fh:
                    fh.write(encoded)
                self._bytes_written += len(encoded)
                self._events_count += 1
                if record.get("level") == "ERROR":
                    self._errors_count += 1
                return True
            except OSError:
                return False

    def log_activity(
        self,
        event: str,
        *,
        message: str = "",
        details: dict[str, Any] | None = None,
        level: str = "INFO",
    ) -> bool:
        """Record a compact activity event for the current session."""
        lvl = (level or "INFO").upper()
        if lvl not in ("DEBUG", "INFO", "WARNING", "ERROR"):
            lvl = "INFO"
        rec: dict[str, Any] = {
            "ts": _now_iso(),
            "session_id": self.session_id,
            "mode": self.mode,
            "level": lvl,
            "event": _truncate_str(event or "activity", 80),
        }
        if message:
            rec["message"] = _truncate_str(message, MAX_MSG_LEN)
        if details:
            rec["details"] = sanitize_payload(details)
        return self._write_record(rec)

    def log_error(
        self,
        event: str,
        exc: BaseException | str | None = None,
        *,
        message: str = "",
        error_type: str = "",
        details: dict[str, Any] | None = None,
    ) -> bool:
        """Record an error or exception for the current session with a bounded traceback."""
        err_info: dict[str, Any] = {}
        if isinstance(exc, BaseException):
            err_info["type"] = error_type or type(exc).__name__
            err_info["detail"] = _truncate_str(str(exc), MAX_MSG_LEN)
            err_info["traceback"] = format_compact_traceback(exc)
        elif exc is not None:
            err_info["type"] = error_type or "Error"
            err_info["detail"] = _truncate_str(str(exc), MAX_MSG_LEN)
        elif error_type or message:
            err_info["type"] = error_type or "Error"
            err_info["detail"] = _truncate_str(message, MAX_MSG_LEN)

        rec: dict[str, Any] = {
            "ts": _now_iso(),
            "session_id": self.session_id,
            "mode": self.mode,
            "level": "ERROR",
            "event": _truncate_str(event or "error", 80),
        }
        eff_msg = message or err_info.get("detail", "")
        if eff_msg:
            rec["message"] = _truncate_str(eff_msg, MAX_MSG_LEN)
        if err_info:
            rec["error"] = err_info
        if details:
            rec["details"] = sanitize_payload(details)
        return self._write_record(rec)

    def close(self, details: dict[str, Any] | None = None) -> None:
        """Emit `session.end` summary once and mark the session closed."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            duration_s = round(max(0.0, time.monotonic() - self._started_mono), 3)
            summary: dict[str, Any] = {
                "duration_s": duration_s,
                "events_count": self._events_count,
                "errors_count": self._errors_count,
            }
        if details:
            summary.update(sanitize_payload(details))
        rec: dict[str, Any] = {
            "ts": _now_iso(),
            "session_id": self.session_id,
            "mode": self.mode,
            "level": "INFO",
            "event": "session.end",
            "details": summary,
        }
        self._write_record(rec, force=True)


_GLOBAL_LOCK = threading.Lock()
_ACTIVE_SESSION: SessionActivityLogger | None = None
_ATEXIT_REGISTERED = False
_EXCEPTHOOKS_INSTALLED = False


def _atexit_close_session() -> None:
    with _GLOBAL_LOCK:
        sess = _ACTIVE_SESSION
    if sess is not None:
        sess.close()


def start_session(
    mode: str = "service",
    *,
    details: dict[str, Any] | None = None,
    logs_dir: Path | None = None,
) -> SessionActivityLogger:
    """Start a fresh active session logger (closing any previous session in this process)."""
    global _ACTIVE_SESSION, _ATEXIT_REGISTERED
    prev: SessionActivityLogger | None = None
    with _GLOBAL_LOCK:
        prev = _ACTIVE_SESSION
        sess = SessionActivityLogger(mode=mode, logs_dir=logs_dir, startup_details=details)
        _ACTIVE_SESSION = sess
        if not _ATEXIT_REGISTERED:
            atexit.register(_atexit_close_session)
            _ATEXIT_REGISTERED = True
    if prev is not None and prev is not sess:
        prev.close(details={"reason": "superseded"})
    return sess


def get_active_session(mode: str = "service") -> SessionActivityLogger:
    """Return the active process session logger, creating one lazily if needed or if HERMITCORE_HOME changed."""
    global _ACTIVE_SESSION, _ATEXIT_REGISTERED
    target_dir = session_logs_dir().resolve(strict=False)
    with _GLOBAL_LOCK:
        if _ACTIVE_SESSION is not None and not _ACTIVE_SESSION._closed and _ACTIVE_SESSION.logs_dir == target_dir:
            return _ACTIVE_SESSION
        prev = _ACTIVE_SESSION
        sess = SessionActivityLogger(mode=mode, logs_dir=target_dir)
        _ACTIVE_SESSION = sess
        if not _ATEXIT_REGISTERED:
            atexit.register(_atexit_close_session)
            _ATEXIT_REGISTERED = True
    if prev is not None and prev is not sess and not prev._closed:
        prev.close(details={"reason": "home_changed"})
    return sess


def end_active_session(details: dict[str, Any] | None = None) -> None:
    """Close and clear the active session logger."""
    global _ACTIVE_SESSION
    with _GLOBAL_LOCK:
        sess = _ACTIVE_SESSION
        _ACTIVE_SESSION = None
    if sess is not None:
        sess.close(details=details)


def reset_active_session() -> None:
    """Clear active session reference (helper for unit tests)."""
    end_active_session()


def list_session_log_files(*, limit: int = 12, logs_dir: Path | None = None) -> list[dict[str, Any]]:
    """Return metadata for the newest session log files under `<HERMITCORE_HOME>/logs/`."""
    target = (logs_dir or session_logs_dir()).resolve(strict=False)
    if not target.is_dir():
        return []
    try:
        files = sorted(
            target.glob("session_*.jsonl"),
            key=lambda p: (p.stat().st_mtime_ns, p.name),
            reverse=True,
        )
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for fp in files[: max(1, int(limit))]:
        try:
            st = fp.stat()
            out.append(
                {
                    "name": fp.name,
                    "path": str(fp),
                    "size_bytes": int(st.st_size),
                    "modified_local": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
        except OSError:
            continue
    return out


def read_recent_session_events(
    *,
    limit: int = 25,
    errors_only: bool = False,
    log_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Read the most recent compact JSONL events from the active or newest session log (read-only)."""
    target = log_path
    if target is None:
        with _GLOBAL_LOCK:
            if _ACTIVE_SESSION is not None and _ACTIVE_SESSION.log_path.is_file():
                target = _ACTIVE_SESSION.log_path
    if target is None:
        files = list_session_log_files(limit=1)
        if not files:
            return []
        target = Path(files[0]["path"])
    if not target.is_file():
        return []
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    records: list[dict[str, Any]] = []
    for raw in reversed(lines):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        if errors_only and str(rec.get("level", "")).upper() != "ERROR":
            continue
        records.append(rec)
        if len(records) >= max(1, int(limit)):
            break
    records.reverse()
    return records


def install_unhandled_exception_hooks() -> None:
    """Idempotently attach `sys.excepthook` and `threading.excepthook` to log unhandled crashes without swallowing them."""
    global _EXCEPTHOOKS_INSTALLED
    with _GLOBAL_LOCK:
        if _EXCEPTHOOKS_INSTALLED:
            return
        _EXCEPTHOOKS_INSTALLED = True

        orig_sys_hook = sys.excepthook

        def _sys_hook(exc_type: type[BaseException], exc_value: BaseException, exc_tb: Any) -> None:
            if not issubclass(exc_type, KeyboardInterrupt):
                try:
                    get_active_session().log_error(
                        "unhandled.exception",
                        exc_value,
                        error_type=exc_type.__name__,
                    )
                except Exception:
                    pass
            orig_sys_hook(exc_type, exc_value, exc_tb)

        sys.excepthook = _sys_hook

        orig_thread_hook = getattr(threading, "excepthook", None)
        if orig_thread_hook is not None:
            def _thread_hook(args: Any) -> None:
                exc_type = getattr(args, "exc_type", Exception)
                exc_value = getattr(args, "exc_value", None)
                thread = getattr(args, "thread", None)
                if not issubclass(exc_type, (KeyboardInterrupt, SystemExit)):
                    try:
                        get_active_session().log_error(
                            "unhandled.thread_exception",
                            exc_value,
                            error_type=exc_type.__name__,
                            details={"thread": getattr(thread, "name", "")},
                        )
                    except Exception:
                        pass
                orig_thread_hook(args)

            threading.excepthook = _thread_hook
