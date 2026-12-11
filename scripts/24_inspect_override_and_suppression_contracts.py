"""Inspect exact contracts for RuleOverride, AuditConfig, consolidator deduplication, and suppressions."""

from __future__ import annotations

import dataclasses
import inspect
import sys
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]


def main() -> None:
    src_dir = PROJECT_ROOT / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))

    from hermitcore.config import AuditConfig, RuleOverride
    from hermitcore.core.consolidator import AuditConsolidator

    print("=== RuleOverride Fields ===")
    for f in dataclasses.fields(RuleOverride):
        print(f"  {f.name}: {f.type} (default={f.default!r})")

    print("\n=== AuditConfig Fields ===")
    for f in dataclasses.fields(AuditConfig):
        print(f"  {f.name}: {f.type}")

    print("\n=== AuditConsolidator.add_finding Source ===")
    print(inspect.getsource(AuditConsolidator.add_finding))

    print("=== src/hermitcore/analyzers/suppressions.py (lines 1-120) ===")
    supp_lines = (PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "suppressions.py").read_text(
        encoding="utf-8"
    ).splitlines()
    for idx, line in enumerate(supp_lines[:120], start=1):
        print(f"{idx:03d}: {line}")

    print("\n=== EvidenceItem construction in src/hermitcore/analyzers/security_cwe.py ===")
    cwe_lines = (PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "security_cwe.py").read_text(
        encoding="utf-8"
    ).splitlines()
    for idx, line in enumerate(cwe_lines, start=1):
        if "EvidenceItem(" in line:
            snippet = "\n".join(cwe_lines[max(0, idx - 2) : min(len(cwe_lines), idx + 6)])
            print(f"--- line {idx} ---\n{snippet}")
            break


if __name__ == "__main__":
    main()