"""Generate standardized TDD unit test suites covering happy paths, failures, and edge cases.

Usage:
    python scripts/04_generate_tdd_unit_suite.py --suite-name text_decoding --target-module hermitcore.util.encoding
"""

from __future__ import annotations

import argparse
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

TDD_TEMPLATE = '''"""Unit tests for `{target_module}` following TDD (happy path, failure modes, edge cases)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.fixtures.workspace_harness import SyntheticWorkspaceBuilder
# TODO(TDD-RED): Import the specific unit under test from `{target_module}`


class Test{class_name}HappyPath:
    """Verify expected behavior on well-formed legacy inputs."""

    def test_detects_valid_legacy_construct_accurately(self, tmp_path: Path) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path)
            .add_utf8_file("src/legacy_module.cpp", "// TODO: add representative legacy snippet\\n")
            .build()
        )
        assert workspace.exists()
        pytest.fail("TDD RED: implement happy-path assertion for {target_module}")


class Test{class_name}NegativeAndFalsePositives:
    """Ensure modern code, comments, and string literals do not trigger false positives."""

    @pytest.mark.parametrize(
        ("scenario", "source_snippet"),
        [
            ("line_comment", "// Legacy pattern mentioned inside a single-line comment\\n"),
            ("block_comment", "/* Multi-line block comment containing legacy keyword */\\n"),
            ("string_literal", 'const char* msg = "Legacy pattern inside string literal";\\n'),
            ("modern_cpp20", "#include <span>\\nvoid modern_fn(std::span<const int> items) noexcept {{}}\\n"),
        ],
    )
    def test_ignores_non_actionable_contexts(
        self,
        tmp_path: Path,
        scenario: str,
        source_snippet: str,
    ) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path)
            .add_utf8_file(f"src/{{scenario}}.cpp", source_snippet)
            .build()
        )
        assert workspace.exists()
        pytest.fail(f"TDD RED: assert zero false positives for scenario '{{scenario}}'")


class Test{class_name}EdgeCases:
    """Verify resilience against legacy encodings, mixed EOLs, BOMs, and empty files."""

    def test_handles_windows_cp1252_encoded_comments_without_decode_crash(self, tmp_path: Path) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path)
            .add_encoded_file(
                "src/win1252_header.h",
                "// Comentário legado em Português (ação / versão) com acentuação CP1252\\r\\n#pragma once\\r\\n",
                encoding="cp1252",
            )
            .build()
        )
        assert workspace.exists()
        pytest.fail("TDD RED: assert CP1252 file is decoded safely without losing line numbers")

    def test_handles_zero_byte_and_bom_only_files_gracefully(self, tmp_path: Path) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path)
            .add_empty_file("src/empty.cpp")
            .add_encoded_file("src/bom_only.h", "", encoding="utf-8", include_utf8_bom=True)
            .build()
        )
        assert workspace.exists()
        pytest.fail("TDD RED: assert empty and BOM-only files return clean empty results")


class Test{class_name}FailureModes:
    """Verify deterministic, safe behavior on corrupted, binary, or inaccessible files."""

    def test_handles_binary_payload_disguised_with_cpp_extension(self, tmp_path: Path) -> None:
        corrupt_payload = b"MZ\\x90\\x00\\x03\\x00\\x00\\x00\\xff\\xfe\\x00\\x00NOT_TEXT_SOURCE"
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path)
            .add_binary_file("src/corrupt_disguised.cpp", corrupt_payload)
            .build()
        )
        assert workspace.exists()
        pytest.fail("TDD RED: assert binary file disguised as .cpp does not crash the analyzer")
'''


def _to_pascal_case(snake_name: str) -> str:
    return "".join(part.capitalize() for part in snake_name.split("_") if part)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a TDD unit test file with edge/failure scenarios.")
    parser.add_argument("--suite-name", required=True, help="Snake_case name (e.g., text_decoding)")
    parser.add_argument("--target-module", required=True, help="Dotted module path (e.g., hermitcore.util.encoding)")
    args = parser.parse_args()

    output_path = PROJECT_ROOT / "tests" / "unit" / f"test_tdd_{args.suite_name}.py"
    if output_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing test suite: {output_path}")

    rendered = TDD_TEMPLATE.format(
        target_module=args.target_module,
        class_name=_to_pascal_case(args.suite_name),
    )
    output_path.write_text(rendered, encoding="utf-8")
    print(f"Generated TDD skeleton -> {output_path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()