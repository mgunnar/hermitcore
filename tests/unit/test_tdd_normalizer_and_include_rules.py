"""Fixture-driven TDD suite for LegacySourceUnitNormalizer and atomic include hygiene rules."""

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
            "// Comentário em Português: versão legada VS2005\r\n"
            "/* Bloco comentando #include \"fake\\path.h\"\r\n"
            "   segunda linha do bloco */\r\n"
            '#include "real\\subdir\\engine.h"\r\n'
            'const char* path = "C:\\temp\\ignored.h";\r\n'
        ).encode("cp1252")

        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)
        unit = normalizer.normalize(r"src\legacy\Main.cpp", raw_cp1252)

        assert unit.relative_path == "src/legacy/Main.cpp"
        assert unit.language == "cpp"
        assert unit.detected_encoding == "cp1252"
        assert unit.raw_line_count == 5
        assert unit.has_parse_errors is False

        lines = unit.comment_stripped_text.splitlines()
        assert len(lines) == 5
        assert "fake" not in lines[1]
        assert '#include "real\\subdir\\engine.h"' in lines[3]
        assert "temp" not in lines[4]

    def test_handles_utf8_bom_and_empty_files_cleanly(self) -> None:
        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)

        empty_unit = normalizer.normalize("include/empty.h", b"")
        assert empty_unit.detected_encoding == "empty"
        assert empty_unit.raw_line_count == 0
        assert empty_unit.has_parse_errors is False

        bom_bytes = b"\xef\xbb\xbf#pragma once\nint value = 1;\n"
        bom_unit = normalizer.normalize("include/bom.h", bom_bytes)
        assert bom_unit.detected_encoding == "utf-8-sig"
        assert bom_unit.comment_stripped_text.startswith("#pragma once")

    def test_isolates_binary_payload_disguised_as_cpp_without_crashing(self) -> None:
        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=False)
        pe_header_bytes = b"MZ\x90\x00\x03\x00\x00\x00\xff\xfe\x00\x00PE\x00\x00"

        unit = normalizer.normalize("src/disguised_binary.cpp", pe_header_bytes)

        assert unit.detected_encoding == "binary"
        assert unit.has_parse_errors is True
        assert len(unit.diagnostics) == 1
        assert unit.diagnostics[0].stage == "decode"


class TestWindowsBackslashIncludeRule:
    """Fixture-driven TDD scenarios for INC-BACKSLASH-PATH."""

    def test_detects_backslash_include_with_exact_line_and_column(self) -> None:
        source = (
            "// Header dependencies\n"
            "#include <vector>\n"
            '  #include "core\\legacy_types.h"\n'
        ).encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("src/app.cpp", source)

        findings = WindowsBackslashIncludeRule().evaluate(unit, _default_context())

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "INC-BACKSLASH-PATH"
        assert finding.location.line == 3
        assert finding.location.column == 3
        assert finding.location.symbol_name == r"core\legacy_types.h"

    @pytest.mark.parametrize(
        ("fixture_name", "cpp_snippet"),
        [
            ("single_line_comment", '// #include "win32\\afxwin.h"\nint ok = 1;\n'),
            ("block_comment", '/* #include <sys\\stat.h> */\nint ok = 1;\n'),
            ("string_literal", 'const char* doc = "#include \"foo\\bar.h\"";\n'),
            ("posix_forward_slash", '#include "core/legacy_types.h"\n#include <sys/types.h>\n'),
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
            "// Legacy struct declaration\n"
            "struct TelemetryPacket {\n"
            "    int sequence_id;\n"
            "};\n"
        ).encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("include/packet.h", header_code)

        findings = MissingHeaderIncludeGuardRule().evaluate(unit, _default_context())

        assert len(findings) == 1
        assert findings[0].rule_id == "INC-MISSING-GUARD"
        assert findings[0].location.line == 2

    @pytest.mark.parametrize(
        ("rel_path", "source_code"),
        [
            ("include/with_pragma.hpp", "#pragma once\nstruct A {};\n"),
            ("include/with_ifndef.h", "#ifndef PKG_WITH_IFNDEF_H\n#define PKG_WITH_IFNDEF_H\nstruct B {};\n#endif\n"),
            ("src/implementation.cpp", "int main() { return 0; }\n"),
            ("include/empty_stub.h", "// Only comments in stub header\n"),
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
        header_code = "// #pragma once\nstruct Unprotected {};\n".encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("include/tricky.h", header_code)

        findings = MissingHeaderIncludeGuardRule().evaluate(unit, _default_context())
        assert len(findings) == 1
