"""HermitCore Wave 4 Companion Sandbox Verifier (strictly external to `src/hermitcore/`).

Tests HermitCore's suggested `.diff` patches and modernization targets inside a disposable copy
strictly outside `<ROOT>`, supporting compiler checks, ASan/UBSan instrumentation, custom tests,
static A/B re-audits, and cryptographic SHA-256 proof that `<ROOT>` remains 100% untouched.
"""

from __future__ import annotations

from tools.verifier.compiler_runner import build_instrumentation_flags, detect_available_compilers
from tools.verifier.models import (
    CommandRunResult,
    CompilerPhaseReport,
    PatchApplyReport,
    PatchFileResult,
    StaticReauditDelta,
    VerificationConfig,
    VerificationReport,
)
from tools.verifier.patch_applier import apply_unified_diff_to_directory
from tools.verifier.runner import verify_recommendations_in_sandbox
from tools.verifier.sandbox import create_isolated_sandbox_copy, snapshot_tree_hashes, verify_root_untouched

__all__ = [
    "CommandRunResult",
    "CompilerPhaseReport",
    "PatchApplyReport",
    "PatchFileResult",
    "StaticReauditDelta",
    "VerificationConfig",
    "VerificationReport",
    "apply_unified_diff_to_directory",
    "build_instrumentation_flags",
    "create_isolated_sandbox_copy",
    "detect_available_compilers",
    "snapshot_tree_hashes",
    "verify_recommendations_in_sandbox",
    "verify_root_untouched",
]
