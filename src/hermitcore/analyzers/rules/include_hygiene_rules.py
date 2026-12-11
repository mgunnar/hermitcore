"""Atomic include-hygiene rules decoupled from filesystem I/O and raw comment stripping."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from hermitcore.core.pipeline_contracts import (
    NormalizedSourceUnit,
    RuleEvaluationContext,
    RuleFindingDraft,
    SourceLocation,
)

_BACKSLASH_INCLUDE_PATTERN = re.compile(
    r'^\s*#\s*include\s*[<"]([^">]*\\[^">]*)[>"]',
    re.MULTILINE,
)
_PRAGMA_ONCE_PATTERN = re.compile(r"^\s*#\s*pragma\s+once\b", re.MULTILINE)
_IFNDEF_PATTERN = re.compile(r"^\s*#\s*ifndef\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
_HEADER_EXTENSIONS: frozenset[str] = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})


def _compute_finding_fingerprint(rule_id: str, relative_path: str, line: int, snippet: str) -> str:
    normalized = f"{rule_id}:{relative_path}:{line}:{snippet.strip()}".encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class WindowsBackslashIncludeRule:
    """Detect non-portable Windows backslashes in `#include` directives."""

    rule_id: str = "INC-BACKSLASH-PATH"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Scan comment-stripped C/C++ source for backslash separators inside `#include`."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()

        findings: list[RuleFindingDraft] = []
        source_lines = unit.comment_stripped_text.splitlines()

        for match in _BACKSLASH_INCLUDE_PATTERN.finditer(unit.comment_stripped_text):
            line_number = unit.comment_stripped_text.count("\n", 0, match.start()) + 1
            raw_line = source_lines[line_number - 1] if line_number <= len(source_lines) else match.group(0)
            column_number = raw_line.find("#") + 1 if "#" in raw_line else 1
            include_target = match.group(1)

            findings.append(
                RuleFindingDraft(
                    rule_id=self.rule_id,
                    title="Non-portable Windows backslash in #include path",
                    severity="medium",
                    confidence="high",
                    location=SourceLocation(
                        relative_path=unit.relative_path,
                        line=line_number,
                        column=column_number,
                        symbol_name=include_target,
                    ),
                    message=(
                        f"Header include '{include_target}' uses Windows backslash separators; "
                        "replace with forward slashes '/' for cross-platform compilation."
                    ),
                    snippet=raw_line.strip(),
                    fingerprint=_compute_finding_fingerprint(
                        self.rule_id, unit.relative_path, line_number, raw_line
                    ),
                    tags=("portability", "preprocessor", "msvc-legacy"),
                )
            )

        return tuple(findings)


@dataclass(frozen=True, slots=True)
class MissingHeaderIncludeGuardRule:
    """Detect C/C++ header files lacking both `#pragma once` and `#ifndef` include guards."""

    rule_id: str = "INC-MISSING-GUARD"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Check non-empty C/C++ header units for multiple-inclusion protection."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()
        if Path(unit.relative_path).suffix.lower() not in _HEADER_EXTENSIONS:
            return ()
        if not unit.comment_stripped_text.strip():
            return ()

        has_pragma_once = _PRAGMA_ONCE_PATTERN.search(unit.comment_stripped_text) is not None
        ifndef_match = _IFNDEF_PATTERN.search(unit.comment_stripped_text)
        has_define_guard = False
        if ifndef_match is not None:
            guard_symbol = ifndef_match.group(1)
            define_pattern = re.compile(rf"^\s*#\s*define\s+{re.escape(guard_symbol)}\b", re.MULTILINE)
            has_define_guard = define_pattern.search(unit.comment_stripped_text) is not None

        if has_pragma_once or has_define_guard:
            return ()

        first_code_line = 1
        first_snippet = ""
        for idx, line_text in enumerate(unit.comment_stripped_text.splitlines(), start=1):
            if line_text.strip():
                first_code_line = idx
                first_snippet = line_text.strip()
                break

        return (
            RuleFindingDraft(
                rule_id=self.rule_id,
                title="Header file lacks #pragma once or #ifndef include guard",
                severity="low",
                confidence="high",
                location=SourceLocation(
                    relative_path=unit.relative_path,
                    line=first_code_line,
                    column=1,
                    symbol_name=Path(unit.relative_path).name,
                ),
                message=(
                    f"Header '{unit.relative_path}' has neither '#pragma once' nor an '#ifndef/#define' "
                    "include guard, risking duplicate symbol errors during compilation."
                ),
                snippet=first_snippet,
                fingerprint=_compute_finding_fingerprint(
                    self.rule_id, unit.relative_path, first_code_line, unit.relative_path
                ),
                tags=("preprocessor", "header-hygiene"),
            ),
        )
