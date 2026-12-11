"""Read-only pre-flight check of `QtPlugin` class attributes in Git HEAD and symbols in `constants.py`."""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
CONSTANTS_PATH: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt" / "constants.py"
QT_TEST_PATH: Path = PROJECT_ROOT / "tests" / "unit" / "test_qt_plugin.py"


def main() -> None:
    proc = subprocess.run(
        ["git", "show", "HEAD:src/hermitcore/plugins/qt/plugin.py"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    head_lines = proc.stdout.splitlines()
    print("=== 1. HEAD:src/hermitcore/plugins/qt/plugin.py (lines 228-246) ===")
    for idx in range(228, min(247, len(head_lines) + 1)):
        print(f"{idx:03d}: {head_lines[idx - 1]}")

    print("\n=== 2. tests/unit/test_qt_plugin.py (lines 1-35) ===")
    test_lines = QT_TEST_PATH.read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(test_lines[:35], start=1):
        print(f"{idx:03d}: {line}")

    print("\n=== 3. All Top-Level Symbols in src/hermitcore/plugins/qt/constants.py ===")
    const_src = CONSTANTS_PATH.read_text(encoding="utf-8")
    tree = ast.parse(const_src, filename=str(CONSTANTS_PATH))
    symbols: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    symbols.append(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            symbols.append(node.target.id)
    print(f"Total ({len(symbols)}): {sorted(symbols)}")


if __name__ == "__main__":
    main()