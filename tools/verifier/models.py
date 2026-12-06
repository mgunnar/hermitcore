"""Data models for Wave 4 Companion Sandbox Verifier (strictly external to `src/hermitcore/`)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class VerificationConfig:
    """Configuration for one isolated A/B sandbox verification run."""

    root_dir: str
    output_dir: str
    patch_file: str = ""
    sandbox_parent: str = ""
    compiler: str = "auto"  # auto | g++ | clang++ | cl | gcc | clang | none
    mode: str = "syntax_only"  # syntax_only | compile_and_link | sanitizers | none
    target_standard: str = "c++20"
    extra_compiler_flags: list[str] = field(default_factory=list)
    test_command: list[str] = field(default_factory=list)
    run_static_reaudit: bool = True
    run_clang_tidy: bool = False
    clang_tidy_checks: str = "bugprone-*,modernize-*,clang-analyzer-*,cert-*"
    timeout_seconds: float = 45.0
    keep_sandbox: bool = False
    anonymize_paths: bool = False


@dataclass
class PatchFileResult:
    """Application result for one target file inside a unified `.diff`."""

    target_rel_path: str
    status: str  # applied | partial | failed | skipped
    hunks_total: int = 0
    hunks_applied: int = 0
    hunks_failed: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PatchApplyReport:
    """Aggregated result of applying a unified diff strictly inside the sandbox copy."""

    patch_path: str = ""
    dry_run: bool = False
    files_total: int = 0
    files_applied: int = 0
    hunks_total: int = 0
    hunks_applied: int = 0
    hunks_failed: int = 0
    file_results: list[PatchFileResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return self.hunks_failed == 0 and not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "patch_path": self.patch_path,
            "dry_run": self.dry_run,
            "files_total": self.files_total,
            "files_applied": self.files_applied,
            "hunks_total": self.hunks_total,
            "hunks_applied": self.hunks_applied,
            "hunks_failed": self.hunks_failed,
            "success": self.success,
            "file_results": [fr.to_dict() for fr in self.file_results],
            "errors": list(self.errors),
        }


@dataclass
class CommandRunResult:
    """Outcome of executing a sandboxed build, sanitizer, or test command."""

    label: str
    command: list[str]
    returncode: int
    timed_out: bool = False
    duration_seconds: float = 0.0
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    error_lines_count: int = 0
    warning_lines_count: int = 0

    @property
    def passed(self) -> bool:
        return (not self.timed_out) and self.returncode == 0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["passed"] = self.passed
        return d


@dataclass
class CompilerPhaseReport:
    """Aggregated compiler/sanitizer verification result for one phase (before or after patch)."""

    phase: str  # before | after
    status: str  # passed | failed | compiler_unavailable | skipped
    compiler_used: str = ""
    compiler_family: str = ""
    mode: str = "syntax_only"
    instrumentation_flags: list[str] = field(default_factory=list)
    files_checked: int = 0
    files_passed: int = 0
    files_failed: int = 0
    total_errors: int = 0
    total_warnings: int = 0
    runs: list[CommandRunResult] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "status": self.status,
            "compiler_used": self.compiler_used,
            "compiler_family": self.compiler_family,
            "mode": self.mode,
            "instrumentation_flags": list(self.instrumentation_flags),
            "files_checked": self.files_checked,
            "files_passed": self.files_passed,
            "files_failed": self.files_failed,
            "total_errors": self.total_errors,
            "total_warnings": self.total_warnings,
            "runs": [r.to_dict() for r in self.runs],
            "notes": list(self.notes),
        }


@dataclass
class ClangTidyDiagnostic:
    """One parsed diagnostic line emitted by `clang-tidy` inside the sandbox."""

    file: str
    line: int
    column: int
    severity: str  # error | warning | note
    message: str
    check_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ClangTidyPhaseReport:
    """Aggregated `clang-tidy` verification result for one phase (before or after patch)."""

    phase: str  # before | after
    status: str  # passed | findings | tool_unavailable | skipped
    tool_path: str = ""
    checks: str = ""
    used_compile_commands: bool = False
    files_checked: int = 0
    diagnostics_count: int = 0
    errors_count: int = 0
    warnings_count: int = 0
    diagnostics_sample: list[ClangTidyDiagnostic] = field(default_factory=list)
    runs: list[CommandRunResult] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "status": self.status,
            "tool_path": self.tool_path,
            "checks": self.checks,
            "used_compile_commands": self.used_compile_commands,
            "files_checked": self.files_checked,
            "diagnostics_count": self.diagnostics_count,
            "errors_count": self.errors_count,
            "warnings_count": self.warnings_count,
            "diagnostics_sample": [d.to_dict() for d in self.diagnostics_sample],
            "runs": [r.to_dict() for r in self.runs],
            "notes": list(self.notes),
        }


@dataclass
class StaticReauditDelta:
    """Before-vs-after HermitCore static audit comparison on the sandbox copy."""

    executed: bool = False
    before_findings_count: int = 0
    after_findings_count: int = 0
    before_evidence_count: int = 0
    after_evidence_count: int = 0
    resolved_rules: list[str] = field(default_factory=list)
    new_rules: list[str] = field(default_factory=list)
    before_readiness_score: int = 0
    after_readiness_score: int = 0
    before_verdict_status: str = ""
    after_verdict_status: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationReport:
    """Complete A/B sandbox verification report proving <ROOT> integrity and patch impact."""

    verification_id: str
    started_at: str
    completed_at: str
    duration_seconds: float
    root_dir: str
    sandbox_dir: str
    sandbox_cleaned: bool
    root_integrity_verified: bool
    root_integrity_details: str
    overall_status: str  # VERIFIED | IMPROVED | REGRESSION | PATCH_FAILED | INCONCLUSIVE
    headline: str
    patch_report: PatchApplyReport | None = None
    compiler_before: CompilerPhaseReport | None = None
    compiler_after: CompilerPhaseReport | None = None
    clang_tidy_before: ClangTidyPhaseReport | None = None
    clang_tidy_after: ClangTidyPhaseReport | None = None
    test_before: CommandRunResult | None = None
    test_after: CommandRunResult | None = None
    static_delta: StaticReauditDelta = field(default_factory=StaticReauditDelta)
    observed_facts: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verification_id": self.verification_id,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "root_dir": self.root_dir,
            "sandbox_dir": self.sandbox_dir,
            "sandbox_cleaned": self.sandbox_cleaned,
            "root_integrity_verified": self.root_integrity_verified,
            "root_integrity_details": self.root_integrity_details,
            "overall_status": self.overall_status,
            "headline": self.headline,
            "patch_report": self.patch_report.to_dict() if self.patch_report else None,
            "compiler_before": self.compiler_before.to_dict() if self.compiler_before else None,
            "compiler_after": self.compiler_after.to_dict() if self.compiler_after else None,
            "clang_tidy_before": self.clang_tidy_before.to_dict() if self.clang_tidy_before else None,
            "clang_tidy_after": self.clang_tidy_after.to_dict() if self.clang_tidy_after else None,
            "test_before": self.test_before.to_dict() if self.test_before else None,
            "test_after": self.test_after.to_dict() if self.test_after else None,
            "static_delta": self.static_delta.to_dict(),
            "observed_facts": list(self.observed_facts),
            "limitations": list(self.limitations),
        }
