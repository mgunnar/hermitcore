"""Adapt Wave 2 AST/ABI tests to treat tree-sitter as optional alongside stdlib fallback.

Updates:
- tests/unit/test_wave2_ast_and_abi.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
TARGET_TEST_FILE: Path = PROJECT_ROOT / "tests" / "unit" / "test_wave2_ast_and_abi.py"


def main() -> None:
    content = TARGET_TEST_FILE.read_text(encoding="utf-8")

    old_mode_check = (
        '    if not force_fallback:\n'
        '        assert is_tree_sitter_available(), "Expected optional tree-sitter packages installed in dev environment"\n'
        '        assert get_ast_engine_name(force_fallback=False) == "tree-sitter"'
    )
    new_mode_check = (
        '    if not force_fallback:\n'
        '        if not is_tree_sitter_available():\n'
        '            pytest.skip("Optional tree-sitter packages not installed in this environment")\n'
        '        assert get_ast_engine_name(force_fallback=False) == "tree-sitter"'
    )

    old_e2e_engine_assert = '    assert sec_by_id["core.ast_declarations"].metrics["ast_engine"] == "tree-sitter"'
    new_e2e_engine_assert = (
        '    expected_engine = "tree-sitter" if is_tree_sitter_available() else "stdlib_fallback"\n'
        '    assert sec_by_id["core.ast_declarations"].metrics["ast_engine"] == expected_engine'
    )

    old_doctor_assert = (
        '    assert diag["ast_engine_tree_sitter"] in ("available", "not_installed_using_stdlib_fallback")'
    )
    new_doctor_assert = (
        '    assert diag["ast_engine_tree_sitter"] in (\n'
        '        "available",\n'
        '        "missing (stdlib fallback active)",\n'
        '        "not_installed_using_stdlib_fallback",\n'
        '    )'
    )

    replacements = [
        (old_mode_check, new_mode_check, "optional tree-sitter skip in mode parametrization"),
        (old_e2e_engine_assert, new_e2e_engine_assert, "dynamic expected ast_engine in e2e test"),
        (old_doctor_assert, new_doctor_assert, "doctor diagnostic string for active stdlib fallback"),
    ]

    updated = content
    for old_snippet, new_snippet, label in replacements:
        if old_snippet not in updated:
            raise RuntimeError(f"Could not locate expected snippet for: {label}")
        updated = updated.replace(old_snippet, new_snippet, 1)

    TARGET_TEST_FILE.write_text(updated, encoding="utf-8")
    print(f"Updated -> {TARGET_TEST_FILE.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()