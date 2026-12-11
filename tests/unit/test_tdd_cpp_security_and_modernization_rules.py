"""Fixture-driven TDD suite for atomic C/C++98 security and modernization rules."""

from __future__ import annotations

import pytest

from hermitcore.analyzers.rules import (
    DeprecatedAutoPtrRule,
    NonLiteralFormatStringRule,
    UnboundedCStringCopyRule,
)
from hermitcore.core.pipeline_contracts import RuleEvaluationContext, UnitRuleEvaluatorPort
from hermitcore.discovery.source_normalizer import LegacySourceUnitNormalizer


def _context() -> RuleEvaluationContext:
    return RuleEvaluationContext(
        target_standard="c++17",
        migration_profile="vs2005_to_modern",
        enabled_rule_ids=frozenset({"CWE-120", "CWE-134", "CPP98-AUTO-PTR"}),
    )


class TestCppRuleContracts:
    """Verify all extracted C/C++ rules implement UnitRuleEvaluatorPort."""

    def test_rules_conform_to_port_protocol(self) -> None:
        assert isinstance(UnboundedCStringCopyRule(), UnitRuleEvaluatorPort)
        assert isinstance(NonLiteralFormatStringRule(), UnitRuleEvaluatorPort)
        assert isinstance(DeprecatedAutoPtrRule(), UnitRuleEvaluatorPort)


class TestUnboundedCStringCopyRule:
    """TDD scenarios for CWE-120 unbounded C string/buffer functions."""

    @pytest.mark.parametrize(
        ("func_name", "call_snippet"),
        [
            ("strcpy", "void f(const char* s) { char b[16]; strcpy(b, s); }\n"),
            ("strcat", "void f(const char* s) { char b[16] = {0}; strcat(b, s); }\n"),
            ("sprintf", 'void f(const char* s) { char b[16]; sprintf(b, "%s", s); }\n'),
            ("gets", "void f() { char b[16]; gets(b); }\n"),
        ],
    )
    def test_detects_unbounded_copy_calls(self, func_name: str, call_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/legacy_io.c", call_snippet.encode("utf-8")
        )
        findings = UnboundedCStringCopyRule().evaluate(unit, _context())

        assert len(findings) == 1
        assert findings[0].rule_id == "CWE-120"
        assert findings[0].location.symbol_name == func_name
        assert "CWE-120" in findings[0].cwe_ids

    @pytest.mark.parametrize(
        "safe_snippet",
        [
            'void f(const char* s) { char b[16]; snprintf(b, sizeof(b), "%s", s); }\n',
            "// strcpy(b, s); inside single-line comment\n",
            '/* sprintf(b, "%s", s); inside block comment */\n',
            'const char* doc = "gets(b) inside string literal";\n',
            "void f(MyBuffer& obj, const char* s) { obj.strcpy(s); }\n",
        ],
    )
    def test_ignores_bounded_calls_comments_strings_and_member_methods(self, safe_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/safe_io.cpp", safe_snippet.encode("utf-8")
        )
        assert UnboundedCStringCopyRule().evaluate(unit, _context()) == ()


class TestNonLiteralFormatStringRule:
    """TDD scenarios for CWE-134 format string vulnerabilities."""

    @pytest.mark.parametrize(
        ("func_name", "vulnerable_snippet"),
        [
            ("printf", "void log_msg(const char* msg) { printf(msg); }\n"),
            ("fprintf", "void log_err(const char* msg) { fprintf(stderr, msg); }\n"),
            ("snprintf", "void fmt(char* out, const char* user_fmt) { snprintf(out, 64, user_fmt); }\n"),
        ],
    )
    def test_detects_non_literal_format_arguments(self, func_name: str, vulnerable_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/logger.cpp", vulnerable_snippet.encode("utf-8")
        )
        findings = NonLiteralFormatStringRule().evaluate(unit, _context())

        assert len(findings) == 1
        assert findings[0].rule_id == "CWE-134"
        assert findings[0].location.symbol_name == func_name

    @pytest.mark.parametrize(
        "safe_snippet",
        [
            'void log_msg(const char* msg) { printf("%s\\n", msg); }\n',
            'void log_err(int code) { fprintf(stderr, "Error code: %d\\n", code); }\n',
            'void fmt(char* out, int v) { snprintf(out, 64, "val=%d", v); }\n',
            "// printf(user_controlled);\n",
        ],
    )
    def test_ignores_literal_format_strings_and_comments(self, safe_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/safe_logger.cpp", safe_snippet.encode("utf-8")
        )
        assert NonLiteralFormatStringRule().evaluate(unit, _context()) == ()


class TestDeprecatedAutoPtrRule:
    """TDD scenarios for CPP98-AUTO-PTR removal in C++17."""

    def test_detects_std_auto_ptr_and_unqualified_auto_ptr(self) -> None:
        legacy_cpp = (
            "#include <memory>\n"
            "void factory() {\n"
            "    std::auto_ptr<int> first(new int(1));\n"
            "    auto_ptr<int> second(first);\n"
            "}\n"
        ).encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("src/factory.cpp", legacy_cpp)

        findings = DeprecatedAutoPtrRule().evaluate(unit, _context())

        assert len(findings) == 2
        assert [f.location.line for f in findings] == [3, 4]
        assert all(f.rule_id == "CPP98-AUTO-PTR" for f in findings)

    def test_ignores_unique_ptr_comments_and_c_files(self) -> None:
        modern_cpp = (
            "#include <memory>\n"
            "// std::auto_ptr<int> legacy_comment;\n"
            "void factory() { auto ptr = std::make_unique<int>(42); }\n"
        ).encode("utf-8")
        cpp_unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("src/modern.cpp", modern_cpp)
        assert DeprecatedAutoPtrRule().evaluate(cpp_unit, _context()) == ()

        c_unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/plain.c", b"int auto_ptr = 0;\n"
        )
        assert DeprecatedAutoPtrRule().evaluate(c_unit, _context()) == ()
