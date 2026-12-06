"""Optional GUI adapter to the external Wave 4 Companion Sandbox Verifier (`tools/verifier/`).

Strictly outside `src/hermitcore/` — preserves 100% of Core AST invariants (zero subprocess in Core)
and strict Backend<->Frontend boundary (never imports internal `hermitcore.*` modules).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def detect_sandbox_toolchain() -> dict[str, Any]:
    """Detect compilers and `clang-tidy` available on PATH for optional sandbox verification."""
    try:
        from tools.verifier.compiler_runner import detect_available_compilers
    except Exception as exc:
        return {
            "available": False,
            "tools": {},
            "has_clang": False,
            "has_clang_tidy": False,
            "error": str(exc),
        }

    tools = detect_available_compilers()
    return {
        "available": True,
        "tools": tools,
        "has_clang": bool(tools.get("clang++") or tools.get("clang")),
        "has_clang_tidy": bool(tools.get("clang-tidy")),
        "error": "",
    }


def run_optional_sandbox_verification(
    *,
    root_path: str,
    audit_dir: str,
    patch_file: str = "",
    compiler: str = "auto",
    mode: str = "syntax_only",
    target_standard: str = "c++20",
    run_clang_tidy: bool = True,
    run_static_reaudit: bool = True,
    timeout_seconds: float = 45.0,
) -> dict[str, Any]:
    """Execute `tools.verifier` on a disposable copy strictly outside `<ROOT>` and return a dict summary."""
    from tools.verifier.models import VerificationConfig
    from tools.verifier.runner import verify_recommendations_in_sandbox

    out_dir = Path(audit_dir).resolve(strict=False) / "sandbox_verification"
    cfg = VerificationConfig(
        root_dir=root_path,
        output_dir=str(out_dir),
        patch_file=patch_file,
        compiler=compiler,
        mode=mode,
        target_standard=target_standard or "c++20",
        run_static_reaudit=run_static_reaudit,
        run_clang_tidy=run_clang_tidy,
        timeout_seconds=timeout_seconds,
    )
    report, run_dir = verify_recommendations_in_sandbox(cfg)
    return {
        "ok": True,
        "run_dir": str(run_dir),
        "markdown_report": str(run_dir / "VERIFICATION_REPORT.md"),
        "json_report": str(run_dir / "verification_report.json"),
        "report": report.to_dict(),
    }
