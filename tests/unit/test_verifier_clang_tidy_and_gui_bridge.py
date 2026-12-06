"""Tests for `clang-tidy` integration in `tools/verifier/` and the optional Flet GUI sandbox bridge."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

from frontend.flet_app.verifier_bridge import (
    detect_sandbox_toolchain,
    run_optional_sandbox_verification,
)
from tools.verifier.compiler_runner import parse_clang_tidy_output, run_clang_tidy_phase
from tools.verifier.models import CommandRunResult, VerificationConfig
from tools.verifier.runner import verify_recommendations_in_sandbox


def test_parse_clang_tidy_output_extracts_warnings_errors_and_checks(tmp_path: Path) -> None:
    ws = tmp_path / "sbx"
    sample = (
        f"{ws.as_posix()}/src/foo.cpp:12:5: warning: use auto when initializing with a cast [modernize-use-auto]\n"
        f"{ws.as_posix()}/src/foo.cpp:12:5: note: expanded from macro FOO\n"
        f"{ws.as_posix()}/src/bar.cpp:44:9: error: potential memory leak [clang-analyzer-cplusplus.NewDeleteLeaks]\n"
    )
    diags = parse_clang_tidy_output(sample, workspace=ws)
    assert len(diags) == 2
    assert diags[0].file == "src/foo.cpp"
    assert diags[0].line == 12
    assert diags[0].severity == "warning"
    assert diags[0].check_name == "modernize-use-auto"
    assert diags[1].file == "src/bar.cpp"
    assert diags[1].severity == "error"
    assert diags[1].check_name == "clang-analyzer-cplusplus.NewDeleteLeaks"


def test_run_clang_tidy_phase_handles_unavailable_and_compile_commands(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    # 1. Tool unavailable -> honest graceful report, never crashes
    with mock.patch("tools.verifier.compiler_runner.shutil.which", return_value=None):
        rep_missing = run_clang_tidy_phase(ws, phase="before", enabled=True)
        assert rep_missing.status == "tool_unavailable"
        assert any("clang-tidy" in n for n in rep_missing.notes)

    # 2. With compile_commands.json + mocked clang-tidy run -> passes `-p` and parses diagnostics
    (ws / "compile_commands.json").write_text("[]", encoding="utf-8")
    captured_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], *, cwd: Path, label: str, timeout_seconds: float = 45.0) -> CommandRunResult:
        captured_cmds.append(list(cmd))
        return CommandRunResult(
            label=label,
            command=cmd,
            returncode=0,
            stdout_excerpt=f"{ws.as_posix()}/main.cpp:1:5: warning: modernize sample [modernize-use-trailing-return-type]\n",
            warning_lines_count=1,
        )

    with mock.patch("tools.verifier.compiler_runner.run_sandbox_command", side_effect=_fake_run):
        rep_ok = run_clang_tidy_phase(
            ws,
            phase="before",
            enabled=True,
            clang_tidy_executable="clang-tidy",
        )
        assert rep_ok.status == "findings"
        assert rep_ok.used_compile_commands is True
        assert rep_ok.diagnostics_count == 1
        assert rep_ok.warnings_count == 1
        assert rep_ok.diagnostics_sample[0].check_name == "modernize-use-trailing-return-type"
        assert "-p" in captured_cmds[0]


def test_verifier_runner_with_clang_tidy_and_gui_sandbox_bridge(tmp_path: Path) -> None:
    root = tmp_path / "orig_repo"
    audit_dir = tmp_path / "audit_out"
    root.mkdir()
    audit_dir.mkdir()
    src = root / "sample.cpp"
    orig_code = "#include <memory>\nint main() { std::auto_ptr<int> p(new int(1)); return 0; }\n"
    src.write_text(orig_code, encoding="utf-8")

    # 1. Toolchain detection helper works cleanly
    tc = detect_sandbox_toolchain()
    assert tc["available"] is True
    assert isinstance(tc["tools"], dict)

    # 2. Runner with clang-tidy enabled keeps <ROOT> 100% untouched even if clang-tidy isn't installed
    cfg = VerificationConfig(
        root_dir=str(root),
        output_dir=str(tmp_path / "ver_out"),
        compiler="none",
        mode="none",
        run_clang_tidy=True,
        run_static_reaudit=True,
    )
    report, run_dir = verify_recommendations_in_sandbox(cfg)
    assert report.root_integrity_verified is True
    assert report.clang_tidy_before is not None
    assert (run_dir / "VERIFICATION_REPORT.md").is_file()
    md_text = (run_dir / "VERIFICATION_REPORT.md").read_text(encoding="utf-8")
    assert "clang-tidy" in md_text
    assert src.read_text(encoding="utf-8") == orig_code

    # 3. GUI bridge executes cleanly and returns structured summary + paths
    gui_res = run_optional_sandbox_verification(
        root_path=str(root),
        audit_dir=str(audit_dir),
        compiler="none",
        mode="none",
        run_clang_tidy=True,
        run_static_reaudit=False,
    )
    assert gui_res["ok"] is True
    assert gui_res["report"]["root_integrity_verified"] is True
    assert Path(gui_res["markdown_report"]).is_file()
    assert src.read_text(encoding="utf-8") == orig_code
