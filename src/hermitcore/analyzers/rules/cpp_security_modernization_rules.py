"""Atomic C/C++98 security and modernization rule evaluators decoupled from filesystem I/O."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from hermitcore.core.pipeline_contracts import (
    NormalizedSourceUnit,
    RuleEvaluationContext,
    RuleFindingDraft,
    SourceLocation,
)

_UNBOUNDED_CSTRING_CALL_RE = re.compile(
    r"(?<![.\w>])\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\("
)
_FORMAT_CALL_RE = re.compile(
    r"(?<![.\w>])\b(printf|fprintf|sprintf|snprintf)\s*\("
)
_AUTO_PTR_RE = re.compile(r"\b(?:std\s*::\s*)?auto_ptr\s*<")

_FORMAT_ARG_INDEX_BY_FUNCTION: dict[str, int] = {
    "printf": 0,
    "fprintf": 1,
    "sprintf": 1,
    "snprintf": 2,
}


def _compute_fingerprint(rule_id: str, relative_path: str, line: int, symbol: str) -> str:
    payload = f"{rule_id}:{relative_path}:{line}:{symbol}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _extract_balanced_arguments(source_text: str, open_paren_index: int) -> list[str] | None:
    """Split top-level call arguments starting at `open_paren_index` ('(')."""
    if open_paren_index >= len(source_text) or source_text[open_paren_index] != "(":
        return None

    args: list[str] = []
    current: list[str] = []
    depth = 1
    idx = open_paren_index + 1

    while idx < len(source_text) and depth > 0:
        ch = source_text[idx]
        if ch == "(":
            depth += 1
            current.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(current).strip())
                return args
            current.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(current).strip())
            current.clear()
        else:
            current.append(ch)
        idx += 1

    return None


@dataclass(frozen=True, slots=True)
class UnboundedCStringCopyRule:
    """Detect unbounded C buffer copy/formatting calls (CWE-120)."""

    rule_id: str = "CWE-120"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Flag calls to `strcpy`, `strcat`, `sprintf`, `vsprintf`, and `gets`."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()

        findings: list[RuleFindingDraft] = []
        lines = unit.comment_stripped_text.splitlines()

        for match in _UNBOUNDED_CSTRING_CALL_RE.finditer(unit.comment_stripped_text):
            func_name = match.group(1)
            line_no = unit.comment_stripped_text.count("\n", 0, match.start()) + 1
            line_text = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
            col_no = line_text.find(func_name) + 1 if func_name in line_text else 1

            findings.append(
                RuleFindingDraft(
                    rule_id=self.rule_id,
                    title=f"Unbounded C buffer operation '{func_name}'",
                    severity="high",
                    confidence="high",
                    location=SourceLocation(
                        relative_path=unit.relative_path,
                        line=line_no,
                        column=col_no,
                        symbol_name=func_name,
                    ),
                    message=(
                        f"Call to '{func_name}' writes without destination buffer bounds validation; "
                        "replace with bounded equivalents (e.g., snprintf or std::string)."
                    ),
                    snippet=line_text.strip(),
                    fingerprint=_compute_fingerprint(self.rule_id, unit.relative_path, line_no, func_name),
                    cwe_ids=("CWE-120",),
                    tags=("security", "memory-safety", "cwe-120"),
                )
            )

        return tuple(findings)


@dataclass(frozen=True, slots=True)
class NonLiteralFormatStringRule:
    """Detect externally controlled or non-literal format strings in printf-family calls (CWE-134)."""

    rule_id: str = "CWE-134"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Inspect printf-family invocations and flag non-literal format arguments."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()

        findings: list[RuleFindingDraft] = []
        lines = unit.comment_stripped_text.splitlines()

        for match in _FORMAT_CALL_RE.finditer(unit.comment_stripped_text):
            func_name = match.group(1)
            fmt_idx = _FORMAT_ARG_INDEX_BY_FUNCTION[func_name]
            args = _extract_balanced_arguments(unit.comment_stripped_text, match.end() - 1)
            if args is None or len(args) <= fmt_idx:
                continue

            format_expr = args[fmt_idx].lstrip()
            # Stripped string literals retain their opening and closing double quotes.
            if format_expr.startswith('"'):
                continue

            line_no = unit.comment_stripped_text.count("\n", 0, match.start()) + 1
            line_text = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
            col_no = line_text.find(func_name) + 1 if func_name in line_text else 1

            findings.append(
                RuleFindingDraft(
                    rule_id=self.rule_id,
                    title=f"Non-literal format string passed to '{func_name}'",
                    severity="high",
                    confidence="high",
                    location=SourceLocation(
                        relative_path=unit.relative_path,
                        line=line_no,
                        column=col_no,
                        symbol_name=func_name,
                    ),
                    message=(
                        f"Format argument '{format_expr}' in '{func_name}' is not a string literal, "
                        "exposing the binary to format-string memory read/write attacks."
                    ),
                    snippet=line_text.strip(),
                    fingerprint=_compute_fingerprint(self.rule_id, unit.relative_path, line_no, func_name),
                    cwe_ids=("CWE-134",),
                    tags=("security", "format-string", "cwe-134"),
                )
            )

        return tuple(findings)


@dataclass(frozen=True, slots=True)
class DeprecatedAutoPtrRule:
    """Detect C++98 `std::auto_ptr` smart pointers removed in C++17."""

    rule_id: str = "CPP98-AUTO-PTR"
    supported_languages: frozenset[str] = frozenset({"cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Flag `std::auto_ptr` and unqualified `auto_ptr` template instantiations."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()

        findings: list[RuleFindingDraft] = []
        lines = unit.comment_stripped_text.splitlines()

        for match in _AUTO_PTR_RE.finditer(unit.comment_stripped_text):
            line_no = unit.comment_stripped_text.count("\n", 0, match.start()) + 1
            line_text = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
            col_no = line_text.find("auto_ptr") + 1 if "auto_ptr" in line_text else 1

            findings.append(
                RuleFindingDraft(
                    rule_id=self.rule_id,
                    title="Deprecated C++98 std::auto_ptr usage (removed in C++17)",
                    severity="medium",
                    confidence="high",
                    location=SourceLocation(
                        relative_path=unit.relative_path,
                        line=line_no,
                        column=col_no,
                        symbol_name="auto_ptr",
                    ),
                    message=(
                        "'std::auto_ptr' has broken copy-transfer semantics and was removed in C++17; "
                        "migrate to 'std::unique_ptr' with explicit 'std::move'."
                    ),
                    snippet=line_text.strip(),
                    fingerprint=_compute_fingerprint(self.rule_id, unit.relative_path, line_no, "auto_ptr"),
                    tags=("cpp98", "cpp17-blocker", "smart-pointers"),
                )
            )

        return tuple(findings)
