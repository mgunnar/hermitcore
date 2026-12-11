"""Read-only pre-flight inspection of `src/hermitcore/service/` (working tree vs. Git HEAD).

Inspects:
- All files currently under src/hermitcore/service/
- Exact content of HEAD:src/hermitcore/service/__init__.py
- Top-level definitions across all service/*.py files on disk and in HEAD
- All inbound imports from `hermitcore.service` across src/, frontend/, and tests/
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
SERVICE_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "service"


def _git_show(rev_path: str) -> str | None:
    proc = subprocess.run(
        ["git", "show", rev_path],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else None


def _git_ls_tree(rel_dir: str) -> list[str]:
    proc = subprocess.run(
        ["git", "ls-tree", "--name-only", "HEAD", f"{rel_dir}/"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def main() -> None:
    print("=== 1. Working Tree Files in src/hermitcore/service/ ===")
    for p in sorted(SERVICE_DIR.glob("*.py")):
        print(f"  {p.name}")

    print("\n=== 2. Git HEAD Files in src/hermitcore/service/ ===")
    head_files = _git_ls_tree("src/hermitcore/service")
    for hf in head_files:
        print(f"  {hf}")

    print("\n=== 3. Content of HEAD:src/hermitcore/service/__init__.py ===")
    head_init = _git_show("HEAD:src/hermitcore/service/__init__.py")
    print(head_init if head_init is not None else "(not found in HEAD)")

    print("\n=== 4. Top-level Definitions Across All service/*.py (Disk & HEAD) ===")
    checked_sources: list[tuple[str, str]] = []
    for p in sorted(SERVICE_DIR.glob("*.py")):
        checked_sources.append((f"DISK:{p.name}", p.read_text(encoding="utf-8")))
    for hf in head_files:
        content = _git_show(f"HEAD:{hf}")
        if content is not None:
            checked_sources.append((f"HEAD:{Path(hf).name}", content))

    for label, src in checked_sources:
        tree = ast.parse(src)
        defs: list[str] = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defs.append(node.name)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        defs.append(t.id)
        print(f"  [{label}] -> {defs}")

    print("\n=== 5. All Inbound `from hermitcore.service import ...` in Repo ===")
    inbound: set[str] = set()
    for folder in ("src", "frontend", "tests"):
        base = PROJECT_ROOT / folder
        if not base.is_dir():
            continue
        for py_file in sorted(base.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "hermitcore.service":
                    names = [a.name for a in node.names]
                    inbound.update(names)
                    print(f"  {py_file.relative_to(PROJECT_ROOT).as_posix()}: {names}")
    print(f"\nUnique inbound symbols ({len(inbound)}): {sorted(inbound)}")


if __name__ == "__main__":
    main()