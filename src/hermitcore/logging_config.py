"""Logging configuration for hermitcore."""

from __future__ import annotations

import logging
import sys
from pathlib import Path


def configure_logging(
    verbose: bool = False,
    quiet: bool = False,
    log_file: Path | None = None,
) -> logging.Logger:
    """Configure structured console and optional output-directory file logging.

    Never writes log files inside the audited tree; `log_file`, if provided,
    must already be validated to reside inside the external output directory.
    """
    logger = logging.getLogger("hermitcore")
    logger.setLevel(logging.DEBUG)
    for existing in list(logger.handlers):
        try:
            existing.close()
        except Exception:
            pass
    logger.handlers.clear()
    logger.propagate = False

    if quiet:
        console_level = logging.ERROR
    elif verbose:
        console_level = logging.DEBUG
    else:
        console_level = logging.INFO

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

    return logger
