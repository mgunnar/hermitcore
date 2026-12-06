"""External offline Vulnerability Intelligence synchronizer (`tools/ref_sync/`).

Strictly external to `src/hermitcore/` to preserve 100% of Core AST invariants (D-01: zero network
or subprocess imports in `src/hermitcore/`). Builds and verifies the offline `vuln_intel.sqlite`
bundle + `manifest.json` (SHA-256) from OSV, CISA KEV, and FIRST CVSS data.
"""

from __future__ import annotations

from tools.ref_sync.builder import (
    VulnBundleBuildResult,
    build_vuln_intel_bundle,
    compute_cvss31_base_score,
    verify_vuln_intel_bundle,
)

__all__ = [
    "VulnBundleBuildResult",
    "build_vuln_intel_bundle",
    "compute_cvss31_base_score",
    "verify_vuln_intel_bundle",
]
