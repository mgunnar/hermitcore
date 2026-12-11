"""Structured logging configuration for hermitcore (100% stdlib).

Supports console logging, human-readable `audit.log`, and optional structured JSON Lines
(`debug.jsonl`) for surgical rule/file debugging. Enforces output-root boundary checks
whenever `authorized_roots` is supplied.
"""

from __future__ import annotations

from datetime import datetime
import json
import logging
from pathlib import Path
import sys
from typing import Any

from hermitcore.util.safe_paths import validate_output_outside_roots

VALID_LOG_LEVELS: tuple[str, ...] = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


class _JsonlLogFormatter(logging.Formatter):
    """Serialize LogRecords into deterministic, single-line JSON Lines records."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created).astimezone().isoformat(timespec="milliseconds")
        payload: dict[str, Any] = {
            "timestamp": ts,
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        hc_event = getattr(record, "hc_event", None)
        if isinstance(hc_event, dict):
            payload["event"] = hc_event
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def resolve_log_level(
    *,
    verbose: bool = False,
    quiet: bool = False,
    log_level: str | None = None,
) -> int:
    """Resolve and validate the effective console log level."""
    if log_level is not None:
        normalized = str(log_level).strip().upper()
        if normalized not in VALID_LOG_LEVELS:
            raise ValueError(
                f"Invalid log_level '{log_level}'. Expected one of {', '.join(VALID_LOG_LEVELS)}."
            )
        return int(getattr(logging, normalized))
    if quiet:
        return logging.ERROR
    if verbose:
        return logging.DEBUG
    return logging.INFO


def close_logging_handlers(logger_name: str = "hermitcore") -> None:
    """Close and detach all handlers on `logger_name` (safe cleanup for file handles)."""
    logger = logging.getLogger(logger_name)
    for existing in list(logger.handlers):
        try:
            existing.flush()
            existing.close()
        except Exception:
            pass
    logger.handlers.clear()


def configure_logging(
    verbose: bool = False,
    quiet: bool = False,
    log_file: Path | None = None,
    *,
    log_level: str | None = None,
    debug_jsonl_path: Path | None = None,
    authorized_roots: list[Path] | None = None,
) -> logging.Logger:
    """Configure console, optional text `audit.log`, and optional structured `debug.jsonl` logging.

    Never writes log files inside audited source roots; if `authorized_roots` is provided,
    both `log_file` and `debug_jsonl_path` are validated before opening any file handle.
    """
    console_level = resolve_log_level(verbose=verbose, quiet=quiet, log_level=log_level)

    if authorized_roots:
        if log_file is not None:
            validate_output_outside_roots(log_file, authorized_roots)
        if debug_jsonl_path is not None:
            validate_output_outside_roots(debug_jsonl_path, authorized_roots)

    logger = logging.getLogger("hermitcore")
    logger.setLevel(logging.DEBUG)
    close_logging_handlers("hermitcore")
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setLevel(console_level)
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    if debug_jsonl_path is not None:
        debug_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        jsonl_handler = logging.FileHandler(debug_jsonl_path, encoding="utf-8")
        jsonl_handler.setLevel(logging.DEBUG)
        jsonl_handler.setFormatter(_JsonlLogFormatter())
        logger.addHandler(jsonl_handler)

    return logger
