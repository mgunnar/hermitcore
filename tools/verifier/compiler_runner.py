"""Sandboxed compiler, sanitizer (ASan/UBSan), and test-command runner (strictly external to `src/hermitcore/`)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from tools.verifier.models import ClangTidyDiagnostic, ClangTidyPhaseReport, CommandRunResult, CompilerPhaseReport

_ERROR_LINE_RE = re.compile(r"(?:^|\s)(?:fatal\s+)?error(?:\s+[A-Z]\d+|\s*:)", re.IGNORECASE)
_WARNING_LINE_RE = re.compile(r"(?:^|\s)warning(?:\s+[A-Z]\d+|\s*:)", re.IGNORECASE)
_CLANG_TIDY_DIAG_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+(?P<sev>error|warning|note):\s+(?P<msg>.+?)(?:\s+\[(?P<check>[A-Za-z0-9_.,*-]+)\])?\s*$"
)


def detect_available_compilers() -> dict[str, str]:
    """Detect available C/C++ compilers, `clang-tidy`, and build tools on the current machine PATH."""
    candidates = ("clang++", "clang-tidy", "g++", "cl", "clang", "gcc", "cmake", "msbuild")
    found: dict[str, str] = {}
    for name in candidates:
        resolved = shutil.which(name)
        if resolved:
            found[name] = resolved
    return found


def parse_clang_tidy_output(output_text: str, workspace: Path | None = None) -> list[ClangTidyDiagnostic]:
    """Parse structured `clang-tidy` diagnostic lines into `ClangTidyDiagnostic` items."""
    diags: list[ClangTidyDiagnostic] = []
    ws_str = workspace.as_posix().rstrip("/") if workspace else ""
    for raw_ln in (output_text or "").splitlines():
        m = _CLANG_TIDY_DIAG_RE.match(raw_ln.strip())
        if not m:
            continue
        sev = m.group("sev").lower()
        if sev == "note":
            continue
        fpath = m.group("file").replace("\\", "/")
        if ws_str and fpath.lower().startswith(ws_str.lower() + "/"):
            fpath = fpath[len(ws_str) + 1 :]
        diags.append(
            ClangTidyDiagnostic(
                file=fpath,
                line=int(m.group("line")),
                column=int(m.group("col")),
                severity=sev,
                message=m.group("msg").strip(),
                check_name=(m.group("check") or "").strip(),
            )
        )
    return diags


def run_clang_tidy_phase(
    workspace: Path,
    *,
    phase: str,
    enabled: bool = True,
    checks: str = "bugprone-*,modernize-*,clang-analyzer-*,cert-*",
    target_standard: str = "c++20",
    extra_flags: list[str] | None = None,
    timeout_seconds: float = 45.0,
    clang_tidy_executable: str = "",
) -> ClangTidyPhaseReport:
    """Execute `clang-tidy` inside the isolated sandbox copy with `shell=False` and strict timeout."""
    if not enabled:
        return ClangTidyPhaseReport(
            phase=phase,
            status="skipped",
            checks=checks,
            notes=["Análise `clang-tidy` desativada pela configuração."],
        )

    exe = clang_tidy_executable or shutil.which("clang-tidy") or ""
    if not exe:
        return ClangTidyPhaseReport(
            phase=phase,
            status="tool_unavailable",
            checks=checks,
            notes=[
                "`clang-tidy` não encontrado no PATH desta máquina. "
                "Instale LLVM/Clang (`winget install LLVM.LLVM` ou pacote LLVM) e adicione ao PATH para habilitar."
            ],
        )

    sources = _discover_compilable_sources(workspace)
    if not sources:
        return ClangTidyPhaseReport(
            phase=phase,
            status="skipped",
            tool_path=exe,
            checks=checks,
            notes=["Nenhum arquivo .c/.cpp encontrado na sandbox para `clang-tidy`."],
        )

    has_compile_db = (workspace / "compile_commands.json").is_file()
    std_clean = (target_standard or "c++20").strip().lower()
    gnu_std = std_clean if std_clean.startswith(("c++", "c1", "c2", "gnu")) else "c++20"

    report = ClangTidyPhaseReport(
        phase=phase,
        status="passed",
        tool_path=exe,
        checks=checks,
        used_compile_commands=has_compile_db,
    )

    all_diags: list[ClangTidyDiagnostic] = []
    for src in sources[:40]:
        rel = src.relative_to(workspace).as_posix()
        cmd = [exe, f"-checks={checks}"]
        if has_compile_db:
            cmd.extend(["-p", str(workspace), str(src)])
        else:
            cmd.extend([str(src), "--", f"-std={gnu_std}", f"-I{workspace}", *(extra_flags or [])])

        run_res = run_sandbox_command(cmd, cwd=workspace, label=f"{phase}:clang-tidy:{rel}", timeout_seconds=timeout_seconds)
        report.runs.append(run_res)
        report.files_checked += 1
        combined = f"{run_res.stdout_excerpt}\n{run_res.stderr_excerpt}"
        parsed = parse_clang_tidy_output(combined, workspace=workspace)
        all_diags.extend(parsed)
        report.errors_count += sum(1 for d in parsed if d.severity == "error")
        report.warnings_count += sum(1 for d in parsed if d.severity == "warning")

    report.diagnostics_count = len(all_diags)
    report.diagnostics_sample = all_diags[:60]
    if report.errors_count > 0 or report.warnings_count > 0:
        report.status = "findings"
    return report


def resolve_compiler_selection(requested: str = "auto") -> tuple[str, str]:
    """Return `(executable_path, family)` where family is `clang`, `gcc`, `msvc`, or `''`."""
    req = (requested or "auto").strip().lower()
    if req == "none":
        return ("", "")

    avail = detect_available_compilers()
    if req != "auto":
        exe = avail.get(req) or shutil.which(requested) or ""
        if not exe:
            return ("", "")
        if "clang" in req:
            return (exe, "clang")
        if req in ("cl", "cl.exe", "msvc"):
            return (exe, "msvc")
        return (exe, "gcc")

    for name, fam in (("clang++", "clang"), ("g++", "gcc"), ("cl", "msvc"), ("clang", "clang"), ("gcc", "gcc")):
        if name in avail:
            return (avail[name], fam)
    return ("", "")


def build_instrumentation_flags(
    compiler_family: str,
    *,
    mode: str = "syntax_only",
    target_standard: str = "c++20",
    extra_flags: list[str] | None = None,
) -> list[str]:
    """Build deterministic compiler and sanitizer instrumentation flags for GCC, Clang, or MSVC."""
    fam = compiler_family.lower()
    std_clean = (target_standard or "c++20").strip().lower()
    flags: list[str] = []

    if fam == "msvc":
        msvc_std = "c++latest" if "23" in std_clean else ("c++20" if "20" in std_clean else "c++17")
        flags.extend(["/nologo", f"/std:{msvc_std}", "/permissive-", "/EHsc", "/W4"])
        if mode == "syntax_only":
            flags.append("/Zs")
        elif mode == "sanitizers":
            flags.extend(["/fsanitize=address", "/Zi"])
    else:
        # GCC / Clang
        gnu_std = std_clean if std_clean.startswith(("c++", "c1", "c2", "gnu")) else "c++20"
        flags.extend([f"-std={gnu_std}", "-Wall", "-Wextra"])
        if mode == "syntax_only":
            flags.append("-fsyntax-only")
        elif mode == "sanitizers":
            flags.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g"])

    if extra_flags:
        flags.extend(extra_flags)
    return flags


def _count_diag_lines(text: str) -> tuple[int, int]:
    errs = 0
    warns = 0
    for ln in text.splitlines():
        if _ERROR_LINE_RE.search(ln):
            errs += 1
        elif _WARNING_LINE_RE.search(ln):
            warns += 1
    return errs, warns


def run_sandbox_command(
    command: list[str],
    *,
    cwd: Path,
    label: str,
    timeout_seconds: float = 45.0,
) -> CommandRunResult:
    """Execute one command inside `cwd` with `shell=False` and strict timeout."""
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            command,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=max(1.0, float(timeout_seconds)),
            check=False,
            shell=False,
        )
        dur = time.perf_counter() - t0
        combined = f"{proc.stdout}\n{proc.stderr}"
        err_cnt, warn_cnt = _count_diag_lines(combined)
        return CommandRunResult(
            label=label,
            command=list(command),
            returncode=proc.returncode,
            timed_out=False,
            duration_seconds=round(dur, 3),
            stdout_excerpt=proc.stdout[:2000],
            stderr_excerpt=proc.stderr[:2000],
            error_lines_count=err_cnt,
            warning_lines_count=warn_cnt,
        )
    except subprocess.TimeoutExpired as exc:
        dur = time.perf_counter() - t0
        out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandRunResult(
            label=label,
            command=list(command),
            returncode=124,
            timed_out=True,
            duration_seconds=round(dur, 3),
            stdout_excerpt=out_s[:2000],
            stderr_excerpt=(err_s or f"Timeout excedido ({timeout_seconds}s)")[:2000],
            error_lines_count=1,
            warning_lines_count=0,
        )
    except OSError as exc:
        dur = time.perf_counter() - t0
        return CommandRunResult(
            label=label,
            command=list(command),
            returncode=127,
            timed_out=False,
            duration_seconds=round(dur, 3),
            stderr_excerpt=str(exc)[:2000],
            error_lines_count=1,
            warning_lines_count=0,
        )


def _discover_compilable_sources(workspace: Path) -> list[Path]:
    exts = {".cpp", ".cc", ".cxx", ".c"}
    sources: list[Path] = []
    for dirpath, _dirnames, filenames in os.walk(workspace, followlinks=False):
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.suffix.lower() in exts:
                sources.append(p)
    return sorted(sources, key=lambda p: p.as_posix().lower())


def run_compiler_phase(
    workspace: Path,
    *,
    phase: str,
    compiler: str = "auto",
    mode: str = "syntax_only",
    target_standard: str = "c++20",
    extra_flags: list[str] | None = None,
    timeout_seconds: float = 45.0,
) -> CompilerPhaseReport:
    """Compile/check C/C++ files inside the sandbox copy using requested compiler and instrumentation mode."""
    if mode == "none" or compiler == "none":
        return CompilerPhaseReport(
            phase=phase,
            status="skipped",
            mode=mode,
            notes=["Verificação de compilação desativada pela configuração."],
        )

    exe, fam = resolve_compiler_selection(compiler)
    if not exe:
        return CompilerPhaseReport(
            phase=phase,
            status="compiler_unavailable",
            mode=mode,
            notes=[
                f"Nenhum compilador C/C++ compatível encontrado no PATH para '{compiler}'. "
                "Instale/carregue MSVC Developer Prompt, Clang ou MinGW/GCC para compilação real na sandbox."
            ],
        )

    inst_flags = build_instrumentation_flags(
        fam,
        mode=mode,
        target_standard=target_standard,
        extra_flags=extra_flags,
    )
    sources = _discover_compilable_sources(workspace)
    report = CompilerPhaseReport(
        phase=phase,
        status="passed" if sources else "skipped",
        compiler_used=exe,
        compiler_family=fam,
        mode=mode,
        instrumentation_flags=inst_flags,
    )

    if not sources:
        report.notes.append("Nenhum arquivo .c/.cpp encontrado na sandbox para compilação.")
        return report

    bin_out_dir = workspace.parent / f"build_{phase}"
    bin_out_dir.mkdir(parents=True, exist_ok=True)
    inc_flag = f"/I{workspace}" if fam == "msvc" else f"-I{workspace}"

    if mode in ("compile_and_link", "sanitizers") and len(sources) <= 30:
        out_bin = bin_out_dir / ("sandbox_app.exe" if os.name == "nt" else "sandbox_app")
        out_flag = [f"/Fe:{out_bin}"] if fam == "msvc" else ["-o", str(out_bin)]
        cmd = [exe, *inst_flags, inc_flag, *[str(s) for s in sources], *out_flag]
        run_res = run_sandbox_command(cmd, cwd=workspace, label=f"{phase}:link_all", timeout_seconds=timeout_seconds)
        report.runs.append(run_res)
        report.files_checked = len(sources)
        report.files_passed = len(sources) if run_res.passed else 0
        report.files_failed = 0 if run_res.passed else len(sources)
        report.total_errors = run_res.error_lines_count + (0 if run_res.passed else max(1, run_res.error_lines_count))
        report.total_warnings = run_res.warning_lines_count
        report.status = "passed" if run_res.passed else "failed"
        return report

    # Default: per-file syntax/type check
    for src in sources[:50]:
        rel = src.relative_to(workspace).as_posix()
        cmd = [exe, *inst_flags, inc_flag, str(src)]
        run_res = run_sandbox_command(cmd, cwd=workspace, label=f"{phase}:{rel}", timeout_seconds=timeout_seconds)
        report.runs.append(run_res)
        report.files_checked += 1
        if run_res.passed:
            report.files_passed += 1
        else:
            report.files_failed += 1
        report.total_errors += run_res.error_lines_count
        report.total_warnings += run_res.warning_lines_count

    report.status = "passed" if report.files_failed == 0 else "failed"
    return report
