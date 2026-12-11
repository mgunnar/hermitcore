"""Read-only, stdlib-only structured debug tracing and stage timing utilities.

Provides ContextVar-scoped surgical filtering (`RuleTraceFilter`) so callers can trace
specific rule IDs and/or file path substrings across `rule_runner`, `consolidator`, and
`orchestrator` without altering internal analyzer signatures or performing disk I/O.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
import logging
import time
from typing import Any


@dataclass(frozen=True, slots=True)
class RuleTraceFilter:
    """Immutable filter selecting which rule/file trace events should be emitted."""

    rule_ids: frozenset[str] = frozenset()
    file_substrings: tuple[str, ...] = ()
    trace_all: bool = False

    @classmethod
    def from_inputs(
        cls,
        rule_ids: Iterable[str] = (),
        file_substrings: Iterable[str] = (),
        *,
        trace_all: bool = False,
    ) -> RuleTraceFilter:
        norm_rules = frozenset(
            cleaned.upper()
            for raw in rule_ids
            if (cleaned := str(raw or "").strip())
        )
        norm_files = tuple(
            dict.fromkeys(
                cleaned.replace("\\", "/").lower()
                for raw in file_substrings
                if (cleaned := str(raw or "").strip())
            )
        )
        return cls(rule_ids=norm_rules, file_substrings=norm_files, trace_all=bool(trace_all))

    @property
    def is_filtered(self) -> bool:
        """True when at least one explicit rule or file filter is configured."""
        return bool(self.rule_ids or self.file_substrings)

    @property
    def enabled(self) -> bool:
        """True when either surgical filters or full trace capture is active."""
        return self.trace_all or self.is_filtered

    def matches(
        self,
        *,
        rule_id: str = "",
        file_path: str = "",
        global_rule_event: bool = False,
    ) -> bool:
        """Return True if an event for `(rule_id, file_path)` passes this filter."""
        if not self.enabled:
            return False

        if self.rule_ids:
            rid = (rule_id or "").strip().upper()
            if not rid or rid not in self.rule_ids:
                return False

        if self.file_substrings:
            if not file_path:
                # Allow global rule lifecycle events (e.g., disabled/invalid_regex) when rule_id was explicitly requested
                if not (global_rule_event and self.rule_ids):
                    return False
            else:
                norm_path = file_path.replace("\\", "/").lower()
                if not any(sub in norm_path for sub in self.file_substrings):
                    return False

        return True


_INACTIVE_FILTER = RuleTraceFilter()
_ACTIVE_TRACE_FILTER: ContextVar[RuleTraceFilter] = ContextVar(
    "hermitcore_rule_trace_filter",
    default=_INACTIVE_FILTER,
)


def get_active_rule_trace() -> RuleTraceFilter:
    """Return the currently active `RuleTraceFilter` for this execution context."""
    return _ACTIVE_TRACE_FILTER.get()


def activate_rule_trace(trace_filter: RuleTraceFilter) -> Token[RuleTraceFilter]:
    """Activate `trace_filter` in the current ContextVar scope and return a reset token."""
    return _ACTIVE_TRACE_FILTER.set(trace_filter)


def reset_rule_trace(token: Token[RuleTraceFilter]) -> None:
    """Restore the previous `RuleTraceFilter` using the token from `activate_rule_trace`."""
    _ACTIVE_TRACE_FILTER.reset(token)


@contextmanager
def rule_trace_scope(trace_filter: RuleTraceFilter) -> Iterator[RuleTraceFilter]:
    """Context manager activating `trace_filter` and guaranteeing restoration on exit."""
    token = activate_rule_trace(trace_filter)
    try:
        yield trace_filter
    finally:
        reset_rule_trace(token)


def emit_trace_event(
    logger: logging.Logger,
    event: str,
    *,
    rule_id: str = "",
    file_path: str = "",
    details: dict[str, Any] | None = None,
    global_rule_event: bool = False,
) -> bool:
    """Emit a structured trace log record if the active `RuleTraceFilter` matches.

    Returns True when a record was emitted, False when filtered out (zero formatting overhead).
    """
    trace = _ACTIVE_TRACE_FILTER.get()
    if not trace.matches(
        rule_id=rule_id,
        file_path=file_path,
        global_rule_event=global_rule_event,
    ):
        return False

    norm_file = file_path.replace("\\", "/") if file_path else ""
    payload: dict[str, Any] = {"event": event}
    if rule_id:
        payload["rule_id"] = rule_id
    if norm_file:
        payload["file_path"] = norm_file
    if details:
        payload["details"] = details

    parts = [f"[TRACE] {event}"]
    if rule_id:
        parts.append(f"rule={rule_id}")
    if norm_file:
        parts.append(f"file={norm_file}")
    if details:
        kv = " ".join(f"{k}={v}" for k, v in sorted(details.items()))
        if kv:
            parts.append(kv)

    level = logging.INFO if trace.is_filtered else logging.DEBUG
    logger.log(level, " | ".join(parts), extra={"hc_event": payload})
    return True


class StageTimer:
    """Context manager logging stage execution duration (ms) and status as a structured DEBUG record."""

    def __init__(
        self,
        logger: logging.Logger,
        stage: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        self._logger = logger
        self._stage = stage
        self._details = dict(details) if details else {}
        self._start = 0.0

    def __enter__(self) -> StageTimer:
        self._start = time.perf_counter()
        self._logger.debug(
            "Stage '%s' started.",
            self._stage,
            extra={"hc_event": {"event": "stage.started", "stage": self._stage, **self._details}},
        )
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        elapsed_ms = round((time.perf_counter() - self._start) * 1000.0, 2)
        status = "error" if exc_type is not None else "ok"
        payload: dict[str, Any] = {
            "event": "stage.completed",
            "stage": self._stage,
            "duration_ms": elapsed_ms,
            "status": status,
            **self._details,
        }
        if exc_type is not None:
            payload["error_type"] = exc_type.__name__
            self._logger.debug(
                "Stage '%s' failed after %.2f ms (%s).",
                self._stage,
                elapsed_ms,
                exc_type.__name__,
                extra={"hc_event": payload},
            )
        else:
            self._logger.debug(
                "Stage '%s' completed in %.2f ms.",
                self._stage,
                elapsed_ms,
                extra={"hc_event": payload},
            )
