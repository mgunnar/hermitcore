"""Wave 4 tests: Companion Sandbox Verifier (isolated copy, SHA-256 <ROOT> proof, diff apply, instrumentation flags, A/B testing)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.util.safe_paths import UnsafePathError
from tools.verifier import (
    VerificationConfig,
    apply_unified_diff_to_directory,
    build_instrumentation_flags,
    detect_available_compilers,
    verify_recommendations_in_sandbox,
)
from tools.verifier.cli import main as verifier_cli_main


def _create_legacy_sample_workspace(ws: Path) -> None:
    (ws / "sub").mkdir(parents=True)
    (ws / "sub" / "util.h").write_text("#pragma once\ninline int util_val() { return 7; }\n", encoding="utf-8")
    (ws / "legacy.hpp").write_text(
        "#pragma once\n"
        '#include "sub\\util.h"\n'
        "#include <memory>\n"
        "class Box {\n"
        "public:\n"
        "    Box(int n) : n_(n) {}\n"
        "    int n_;\n"
        "};\n"
        "int helper_odr(int v) { return v + 1; }\n"
        "#pragma pack(push, 1)\n"
        "struct Packed { int a; };\n",
        encoding="utf-8",
    )
    (ws / "main.cpp").write_text(
        '#include "legacy.hpp"\n'
        "void main() {\n"
        "    register int idx = 0;\n"
        "    std::auto_ptr<int> p(new int(idx + helper_odr(1)));\n"
        "}\n",
        encoding="utf-8",
    )


def test_wave4_sandbox_verifier_applies_hermitcore_diff_reduces_findings_and_proves_root_untouched(
    tmp_path: Path,
) -> None:
    """End-to-end A/B flow: HermitCore generates `.diff` -> Sandbox Verifier applies it in isolated copy -> findings drop -> SHA-256 proves <ROOT> untouched."""
    ws = tmp_path / "legacy_app"
    _create_legacy_sample_workspace(ws)
    audit_out = tmp_path / "audit_out"
    verif_out = tmp_path / "verif_out"

    # Step 1: Run normal read-only HermitCore audit to produce patches/suggested_fixes.diff
    _audit_res, audit_run_dir = run_audit_pipeline(ws, audit_out, AuditConfig(), quiet=True)
    diff_file = audit_run_dir / "patches" / "suggested_fixes.diff"
    assert diff_file.is_file()

    # Step 2: Custom A/B check command (fails BEFORE patch when `std::auto_ptr` exists, PASSES AFTER patch!)
    ab_check_script = (
        "import pathlib, sys; "
        "txt = pathlib.Path('main.cpp').read_text(encoding='utf-8'); "
        "hdr = pathlib.Path('legacy.hpp').read_text(encoding='utf-8'); "
        "ok = ('std::unique_ptr<' in txt) and ('void main' not in txt) and ('#pragma pack(pop)' in hdr); "
        "sys.exit(0 if ok else 1)"
    )

    cfg = VerificationConfig(
        root_dir=str(ws),
        output_dir=str(verif_out),
        patch_file=str(diff_file),
        compiler="none",  # Deterministic across CI/dev machines regardless of compiler PATH
        mode="none",
        test_command=[sys.executable, "-c", ab_check_script],
        run_static_reaudit=True,
        keep_sandbox=False,
    )
    report, verif_run_dir = verify_recommendations_in_sandbox(cfg)

    # Cryptographic proof that <ROOT> was 100% untouched
    assert report.root_integrity_verified is True
    assert "std::auto_ptr<" in (ws / "main.cpp").read_text(encoding="utf-8")

    # Sandbox was automatically cleaned up
    assert report.sandbox_cleaned is True

    # Patch applied cleanly in sandbox
    assert report.patch_report is not None
    assert report.patch_report.success is True
    assert report.patch_report.files_applied == 2
    assert report.patch_report.hunks_applied >= 2

    # A/B test transitioned from FAIL (before patch) -> PASS (after patch)
    assert report.test_before is not None and report.test_before.passed is False
    assert report.test_after is not None and report.test_after.passed is True

    # Static re-audit proved concrete reduction in findings and eliminated patched rules
    assert report.static_delta.executed is True
    assert report.static_delta.after_findings_count < report.static_delta.before_findings_count
    assert "CPP-AUTO-PTR" in report.static_delta.resolved_rules
    assert "ABI-PRAGMA-PACK-UNBALANCED" in report.static_delta.resolved_rules
    assert report.overall_status == "VERIFIED"

    # Both JSON and Markdown verification reports emitted outside <ROOT>
    json_rep = verif_run_dir / "verification_report.json"
    md_rep = verif_run_dir / "VERIFICATION_REPORT.md"
    assert json_rep.is_file() and md_rep.is_file()
    parsed = json.loads(json_rep.read_text(encoding="utf-8"))
    assert parsed["overall_status"] == "VERIFIED"
    assert parsed["root_integrity_verified"] is True


def test_wave4_sandbox_blocks_output_or_sandbox_inside_root(tmp_path: Path) -> None:
    """Safety gate must reject any output or sandbox directory inside or overlapping `<ROOT>`."""
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "a.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    with pytest.raises(UnsafePathError):
        verify_recommendations_in_sandbox(
            VerificationConfig(
                root_dir=str(ws),
                output_dir=str(ws / "nested_out"),
                compiler="none",
                mode="none",
            )
        )


def test_wave4_patch_applier_rejects_path_traversal_outside_sandbox(tmp_path: Path) -> None:
    """Unified diff attempting `../escape.txt` must be blocked and never touch files outside sandbox."""
    outside_secret = tmp_path / "escape.txt"
    outside_secret.write_text("original\n", encoding="utf-8")

    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    evil_diff = tmp_path / "evil.diff"
    evil_diff.write_text(
        "--- a/../escape.txt\n"
        "+++ b/../escape.txt\n"
        "@@ -1,1 +1,1 @@\n"
        "-original\n"
        "+hacked\n",
        encoding="utf-8",
    )

    res = apply_unified_diff_to_directory(evil_diff, sandbox)
    assert res.success is False
    assert res.hunks_applied == 0
    assert res.hunks_failed == 1
    assert outside_secret.read_text(encoding="utf-8") == "original\n"


def test_wave4_instrumentation_flags_for_gcc_clang_and_msvc() -> None:
    """Verify ASan/UBSan and syntax-only flags for GCC, Clang, and MSVC."""
    gcc_san = build_instrumentation_flags("gcc", mode="sanitizers", target_standard="c++20")
    assert "-std=c++20" in gcc_san
    assert "-fsanitize=address,undefined" in gcc_san

    clang_syn = build_instrumentation_flags("clang", mode="syntax_only", target_standard="c++23")
    assert "-std=c++23" in clang_syn
    assert "-fsyntax-only" in clang_syn

    msvc_san = build_instrumentation_flags("msvc", mode="sanitizers", target_standard="c++20")
    assert "/std:c++20" in msvc_san
    assert "/permissive-" in msvc_san
    assert "/fsanitize=address" in msvc_san


def test_wave4_cli_detect_compilers_and_verify_command(tmp_path: Path) -> None:
    """CLI `detect-compilers` and `verify` execute cleanly without mutating `<ROOT>`."""
    rc_det = verifier_cli_main(["detect-compilers", "--json"])
    assert rc_det == 0
    assert isinstance(detect_available_compilers(), dict)

    ws = tmp_path / "cli_ws"
    _create_legacy_sample_workspace(ws)
    _res, audit_dir = run_audit_pipeline(ws, tmp_path / "cli_audit_out", AuditConfig(), quiet=True)
    diff_path = audit_dir / "patches" / "suggested_fixes.diff"

    rc_ver = verifier_cli_main(
        [
            "verify",
            str(ws),
            "--patch",
            str(diff_path),
            "-o",
            str(tmp_path / "cli_verif_out"),
            "--compiler",
            "none",
            "--mode",
            "none",
        ]
    )
    assert rc_ver == 0
