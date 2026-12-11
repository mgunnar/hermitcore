"""Scaffold SourceUnitNormalizer adapter, atomic include-hygiene rules, and fixture-driven TDD tests.

Creates:
- src/hermitcore/discovery/source_normalizer.py
- src/hermitcore/analyzers/rules/__init__.py
- src/hermitcore/analyzers/rules/include_hygiene_rules.py
- tests/unit/test_tdd_normalizer_and_include_rules.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

SOURCE_NORMALIZER_CODE = '''"""Read-only source normalizer converting raw file bytes into NormalizedSourceUnit artifacts.

Handles legacy Windows encodings (CP1252, UTF-8 BOM, UTF-16), detects binary payloads
without crashing, strips comments/string literals while preserving line numbers, and
attaches optional AST models with isolated non-fatal diagnostics.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from hermitcore.core.pipeline_contracts import NormalizedSourceUnit, ParseDiagnostic

if TYPE_CHECKING:
    from hermitcore.ast_engine.models import AstFileModel

_C_FAMILY_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl"}
)
_ADA_EXTENSIONS: frozenset[str] = frozenset({".adb", ".ads", ".ada"})


def detect_source_language(relative_path: str) -> str:
    """Infer normalized language identifier from a file extension."""
    suffix = Path(relative_path).suffix.lower()
    if suffix in {".c"}:
        return "c"
    if suffix in _C_FAMILY_EXTENSIONS:
        return "cpp"
    if suffix in _ADA_EXTENSIONS:
        return "ada"
    return "unknown"


def decode_legacy_source_bytes(raw_bytes: bytes) -> tuple[str, str, bool]:
    """Decode raw bytes safely without raising UnicodeDecodeError.

    Returns:
        Tuple of `(decoded_text, detected_encoding, is_binary)`.
    """
    if not raw_bytes:
        return ("", "empty", False)

    if raw_bytes.startswith(b"\\xff\\xfe") or raw_bytes.startswith(b"\\xfe\\xff"):
        return (raw_bytes.decode("utf-16", errors="replace"), "utf-16", False)

    if b"\\x00" in raw_bytes:
        return ("", "binary", True)

    if raw_bytes.startswith(b"\\xef\\xbb\\xbf"):
        return (raw_bytes.decode("utf-8-sig", errors="strict"), "utf-8-sig", False)

    try:
        return (raw_bytes.decode("utf-8", errors="strict"), "utf-8", False)
    except UnicodeDecodeError:
        return (raw_bytes.decode("cp1252", errors="replace"), "cp1252", False)


def strip_c_family_comments_preserving_lines(source_text: str) -> str:
    """Replace C/C++ comments and string literal bodies with spaces while keeping newlines intact."""
    output: list[str] = []
    length = len(source_text)
    index = 0

    while index < length:
        current = source_text[index]
        nxt = source_text[index + 1] if index + 1 < length else ""

        if current == "/" and nxt == "/":
            output.extend((" ", " "))
            index += 2
            while index < length and source_text[index] != "\\n":
                output.append(" ")
                index += 1
        elif current == "/" and nxt == "*":
            output.extend((" ", " "))
            index += 2
            while index < length:
                if source_text[index] == "*" and index + 1 < length and source_text[index + 1] == "/":
                    output.extend((" ", " "))
                    index += 2
                    break
                output.append("\\n" if source_text[index] == "\\n" else " ")
                index += 1
        elif current in {'"', "'"}:
            quote_char = current
            output.append(quote_char)
            index += 1
            while index < length:
                ch = source_text[index]
                if ch == "\\\\" and index + 1 < length:
                    nxt_ch = source_text[index + 1]
                    output.append("\\n" if nxt_ch == "\\n" else " ")
                    index += 2
                    continue
                if ch == quote_char:
                    output.append(quote_char)
                    index += 1
                    break
                output.append("\\n" if ch == "\\n" else " ")
                index += 1
        else:
            output.append(current)
            index += 1

    return "".join(output)


def strip_ada_comments_preserving_lines(source_text: str) -> str:
    """Replace Ada `--` comments and string literal bodies with spaces while keeping newlines."""
    output: list[str] = []
    length = len(source_text)
    index = 0

    while index < length:
        current = source_text[index]
        nxt = source_text[index + 1] if index + 1 < length else ""

        if current == "-" and nxt == "-":
            output.extend((" ", " "))
            index += 2
            while index < length and source_text[index] != "\\n":
                output.append(" ")
                index += 1
        elif current == '"':
            output.append('"')
            index += 1
            while index < length:
                ch = source_text[index]
                if ch == '"' and index + 1 < length and source_text[index + 1] == '"':
                    output.extend((" ", " "))
                    index += 2
                    continue
                if ch == '"':
                    output.append('"')
                    index += 1
                    break
                output.append("\\n" if ch == "\\n" else " ")
                index += 1
        else:
            output.append(current)
            index += 1

    return "".join(output)


@dataclass(frozen=True, slots=True)
class LegacySourceUnitNormalizer:
    """Stateless adapter turning raw source bytes into a NormalizedSourceUnit."""

    enable_ast_parsing: bool = True

    def normalize(self, relative_path: str, raw_bytes: bytes) -> NormalizedSourceUnit:
        """Normalize raw file bytes without mutating disk or propagating parser crashes."""
        normalized_rel = relative_path.replace("\\\\", "/")
        content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        language = detect_source_language(normalized_rel)
        decoded_text, encoding_name, is_binary = decode_legacy_source_bytes(raw_bytes)

        if is_binary:
            diagnostic = ParseDiagnostic(
                relative_path=normalized_rel,
                stage="decode",
                message="Binary payload detected; skipped lexical and AST analysis.",
                line=1,
                recoverable=False,
            )
            return NormalizedSourceUnit(
                relative_path=normalized_rel,
                language=language,
                content_sha256=content_sha256,
                detected_encoding=encoding_name,
                raw_line_count=0,
                comment_stripped_text="",
                ast_model=None,
                diagnostics=(diagnostic,),
            )

        canonical_text = decoded_text.replace("\\r\\n", "\\n").replace("\\r", "\\n")
        line_count = len(canonical_text.splitlines()) if canonical_text else 0

        if language in {"c", "cpp"}:
            stripped_text = strip_c_family_comments_preserving_lines(canonical_text)
        elif language == "ada":
            stripped_text = strip_ada_comments_preserving_lines(canonical_text)
        else:
            stripped_text = canonical_text

        ast_model, ast_diagnostics = self._parse_ast_safely(normalized_rel, language, canonical_text)

        return NormalizedSourceUnit(
            relative_path=normalized_rel,
            language=language,
            content_sha256=content_sha256,
            detected_encoding=encoding_name,
            raw_line_count=line_count,
            comment_stripped_text=stripped_text,
            ast_model=ast_model,
            diagnostics=ast_diagnostics,
        )

    def _parse_ast_safely(
        self,
        relative_path: str,
        language: str,
        canonical_text: str,
    ) -> tuple[AstFileModel | None, tuple[ParseDiagnostic, ...]]:
        if not self.enable_ast_parsing or language not in {"c", "cpp"} or not canonical_text.strip():
            return (None, ())
        try:
            from hermitcore.ast_engine import parse_c_family_ast

            model = parse_c_family_ast(canonical_text, file_path=relative_path)
            return (model, ())
        except Exception as exc:  # noqa: BLE001
            diagnostic = ParseDiagnostic(
                relative_path=relative_path,
                stage="ast",
                message=f"Recoverable AST fallback diagnostic: {exc}",
                line=1,
                recoverable=True,
            )
            return (None, (diagnostic,))
'''

RULES_INIT_CODE = '''"""Atomic, decoupled static analysis rule evaluators implementing UnitRuleEvaluatorPort."""

from __future__ import annotations

from hermitcore.analyzers.rules.include_hygiene_rules import (
    MissingHeaderIncludeGuardRule,
    WindowsBackslashIncludeRule,
)

__all__ = [
    "MissingHeaderIncludeGuardRule",
    "WindowsBackslashIncludeRule",
]
'''

INCLUDE_RULES_CODE = '''"""Atomic include-hygiene rules decoupled from filesystem I/O and raw comment stripping."""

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
    r'^\\s*#\\s*include\\s*[<"]([^">]*\\\\[^">]*)[>"]',
    re.MULTILINE,
)
_PRAGMA_ONCE_PATTERN = re.compile(r"^\\s*#\\s*pragma\\s+once\\b", re.MULTILINE)
_IFNDEF_PATTERN = re.compile(r"^\\s*#\\s*ifndef\\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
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
            line_number = unit.comment_stripped_text.count("\\n", 0, match.start()) + 1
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
            define_pattern = re.compile(rf"^\\s*#\\s*define\\s+{re.escape(guard_symbol)}\\b", re.MULTILINE)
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
'''

TDD_TEST_SUITE_CODE = '''"""Fixture-driven TDD suite for LegacySourceUnitNormalizer and atomic include hygiene rules."""

from __future__ import annotations

import pytest

from hermitcore.analyzers.rules.include_hygiene_rules import (
    MissingHeaderIncludeGuardRule,
    WindowsBackslashIncludeRule,
)
from hermitcore.core.pipeline_contracts import (
    RuleEvaluationContext,
    SourceUnitNormalizerPort,
    UnitRuleEvaluatorPort,
)
from hermitcore.discovery.source_normalizer import LegacySourceUnitNormalizer


def _default_context() -> RuleEvaluationContext:
    return RuleEvaluationContext(
        target_standard="c++17",
        migration_profile="vs2005_to_modern",
        enabled_rule_ids=frozenset({"INC-BACKSLASH-PATH", "INC-MISSING-GUARD"}),
    )


class TestProtocolConformance:
    """Verify concrete adapters and rules satisfy Hexagonal runtime protocols."""

    def test_adapters_implement_runtime_checkable_ports(self) -> None:
        assert isinstance(LegacySourceUnitNormalizer(enable_ast_parsing=False), SourceUnitNormalizerPort)
        assert isinstance(WindowsBackslashIncludeRule(), UnitRuleEvaluatorPort)
        assert isinstance(MissingHeaderIncludeGuardRule(), UnitRuleEvaluatorPort)


class TestLegacySourceUnitNormalizer:
    """Verify encoding resilience, line-preserving comment stripping, and binary isolation."""

    def test_decodes_cp1252_with_crlf_and_strips_comments_preserving_line_numbers(self) -> None:
        raw_cp1252 = (
            "// Comentário em Português: versão legada VS2005\\r\\n"
            "/* Bloco comentando #include \\"fake\\\\path.h\\"\\r\\n"
            "   segunda linha do bloco */\\r\\n"
            '#include "real\\\\subdir\\\\engine.h"\\r\\n'
            'const char* path = "C:\\\\temp\\\\ignored.h";\\r\\n'
        ).encode("cp1252")

        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)
        unit = normalizer.normalize(r"src\\legacy\\Main.cpp", raw_cp1252)

        assert unit.relative_path == "src/legacy/Main.cpp"
        assert unit.language == "cpp"
        assert unit.detected_encoding == "cp1252"
        assert unit.raw_line_count == 5
        assert unit.has_parse_errors is False

        lines = unit.comment_stripped_text.splitlines()
        assert len(lines) == 5
        assert "fake" not in lines[1]
        assert '#include "real\\\\subdir\\\\engine.h"' in lines[3]
        assert "temp" not in lines[4]

    def test_handles_utf8_bom_and_empty_files_cleanly(self) -> None:
        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)

        empty_unit = normalizer.normalize("include/empty.h", b"")
        assert empty_unit.detected_encoding == "empty"
        assert empty_unit.raw_line_count == 0
        assert empty_unit.has_parse_errors is False

        bom_bytes = b"\\xef\\xbb\\xbf#pragma once\\nint value = 1;\\n"
        bom_unit = normalizer.normalize("include/bom.h", bom_bytes)
        assert bom_unit.detected_encoding == "utf-8-sig"
        assert bom_unit.comment_stripped_text.startswith("#pragma once")

    def test_isolates_binary_payload_disguised_as_cpp_without_crashing(self) -> None:
        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)
        pe_header_bytes = b"MZ\\x90\\x00\\x03\\x00\\x00\\x00\\xff\\xfe\\x00\\x00PE\\x00\\x00"

        unit = normalizer.normalize("src/disguised_binary.cpp", pe_header_bytes)

        assert unit.detected_encoding == "binary"
        assert unit.has_parse_errors is True
        assert len(unit.diagnostics) == 1
        assert unit.diagnostics[0].stage == "decode"


class TestWindowsBackslashIncludeRule:
    """Fixture-driven TDD scenarios for INC-BACKSLASH-PATH."""

    def test_detects_backslash_include_with_exact_line_and_column(self) -> None:
        source = (
            "// Header dependencies\\n"
            "#include <vector>\\n"
            '  #include "core\\\\legacy_types.h"\\n'
        ).encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("src/app.cpp", source)

        findings = WindowsBackslashIncludeRule().evaluate(unit, _default_context())

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "INC-BACKSLASH-PATH"
        assert finding.location.line == 3
        assert finding.location.column == 3
        assert finding.location.symbol_name == r"core\\legacy_types.h"

    @pytest.mark.parametrize(
        ("fixture_name", "cpp_snippet"),
        [
            ("single_line_comment", '// #include "win32\\\\afxwin.h"\\nint ok = 1;\\n'),
            ("block_comment", '/* #include <sys\\\\stat.h> */\\nint ok = 1;\\n'),
            ("string_literal", 'const char* doc = "#include \\"foo\\\\bar.h\\"";\\n'),
            ("posix_forward_slash", '#include "core/legacy_types.h"\\n#include <sys/types.h>\\n'),
        ],
    )
    def test_produces_zero_false_positives_for_comments_strings_and_posix_paths(
        self,
        fixture_name: str,
        cpp_snippet: str,
    ) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            f"src/{fixture_name}.cpp", cpp_snippet.encode("utf-8")
        )
        findings = WindowsBackslashIncludeRule().evaluate(unit, _default_context())
        assert findings == ()


class TestMissingHeaderIncludeGuardRule:
    """Fixture-driven TDD scenarios for INC-MISSING-GUARD."""

    def test_flags_header_without_pragma_once_or_ifndef_guard(self) -> None:
        header_code = (
            "// Legacy struct declaration\\n"
            "struct TelemetryPacket {\\n"
            "    int sequence_id;\\n"
            "};\\n"
        ).encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("include/packet.h", header_code)

        findings = MissingHeaderIncludeGuardRule().evaluate(unit, _default_context())

        assert len(findings) == 1
        assert findings[0].rule_id == "INC-MISSING-GUARD"
        assert findings[0].location.line == 2

    @pytest.mark.parametrize(
        ("rel_path", "source_code"),
        [
            ("include/with_pragma.hpp", "#pragma once\\nstruct A {};\\n"),
            ("include/with_ifndef.h", "#ifndef PKG_WITH_IFNDEF_H\\n#define PKG_WITH_IFNDEF_H\\nstruct B {};\\n#endif\\n"),
            ("src/implementation.cpp", "int main() { return 0; }\\n"),
            ("include/empty_stub.h", "// Only comments in stub header\\n"),
        ],
    )
    def test_accepts_guarded_headers_implementation_files_and_comment_only_stubs(
        self,
        rel_path: str,
        source_code: str,
    ) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(rel_path, source_code.encode("utf-8"))
        findings = MissingHeaderIncludeGuardRule().evaluate(unit, _default_context())
        assert findings == ()

    def test_detects_commented_out_pragma_once_as_missing_guard(self) -> None:
        header_code = "// #pragma once\\nstruct Unprotected {};\\n".encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("include/tricky.h", header_code)

        findings = MissingHeaderIncludeGuardRule().evaluate(unit, _default_context())
        assert len(findings) == 1
'''


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (PROJECT_ROOT / "src" / "hermitcore" / "discovery" / "source_normalizer.py", SOURCE_NORMALIZER_CODE),
        (PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "rules" / "__init__.py", RULES_INIT_CODE),
        (PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "rules" / "include_hygiene_rules.py", INCLUDE_RULES_CODE),
        (PROJECT_ROOT / "tests" / "unit" / "test_tdd_normalizer_and_include_rules.py", TDD_TEST_SUITE_CODE),
    ]
    for path, content in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote -> {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()