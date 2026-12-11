"""Safely inspect and discard leftover i18n translation artifacts without touching refactoring work.

Usage:
    python scripts/18_discard_i18n_experiment.py          # Dry-run: list i18n artifacts and git status
    python scripts/18_discard_i18n_experiment.py --apply  # Remove rules/i18n and revert i18n-only paths
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
RULES_I18N_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "rules" / "i18n"


def _run_git(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _is_i18n_related(rel_path: str) -> bool:
    normalized = rel_path.replace("\\", "/").lower()
    return "i18n" in normalized or "en_us.json" in normalized or "pt_br.json" in normalized


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect and safely discard leftover i18n changes.")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually delete rules/i18n and revert tracked i18n paths.",
    )
    args = parser.parse_args()

    status_proc = _run_git(["status", "--porcelain"])
    if status_proc.returncode != 0:
        raise RuntimeError(f"Git status failed: {status_proc.stderr.strip()}")

    i18n_tracked: list[str] = []
    i18n_untracked: list[str] = []
    other_modified: list[str] = []

    for raw_line in status_proc.stdout.splitlines():
        if len(raw_line) < 4:
            continue
        code = raw_line[:2]
        rel_path = raw_line[3:].strip().strip('"')
        if _is_i18n_related(rel_path):
            if code == "??":
                i18n_untracked.append(rel_path)
            else:
                i18n_tracked.append(rel_path)
        elif code != "??":
            other_modified.append(f"{code} {rel_path}")

    print("=== i18n Untracked Targets ===")
    for item in i18n_untracked:
        print(f"  [UNTRACKED] {item}")
    if RULES_I18N_DIR.exists() and not i18n_untracked:
        print(f"  [DIR] {RULES_I18N_DIR.relative_to(PROJECT_ROOT)}")

    print("\n=== i18n Tracked Modifications ===")
    for item in i18n_tracked:
        print(f"  [TRACKED] {item}")

    print("\n=== Other Modified Tracked Files (Preserved) ===")
    for item in other_modified:
        print(f"  {item}")

    if not args.apply:
        print("\nDry-run complete. Re-run with '--apply' to discard only the i18n items above.")
        return

    if RULES_I18N_DIR.exists():
        shutil.rmtree(RULES_I18N_DIR)
        print(f"\nRemoved directory -> {RULES_I18N_DIR.relative_to(PROJECT_ROOT)}")

    for rel_path in i18n_untracked:
        target = PROJECT_ROOT / rel_path
        if target.is_dir():
            shutil.rmtree(target)
            print(f"Removed untracked dir -> {rel_path}")
        elif target.exists():
            target.unlink()
            print(f"Removed untracked file -> {rel_path}")

    for rel_path in i18n_tracked:
        _run_git(["restore", "--staged", "--worktree", rel_path])
        print(f"Reverted tracked file -> {rel_path}")

    print("\ni18n cleanup finished safely.")


if __name__ == "__main__":
    main()