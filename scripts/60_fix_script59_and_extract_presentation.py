"""Script 60: Corrige UnboundLocalError em Script 59 (assigned.update) e executa extração Onda 6."""

from __future__ import annotations

import ast
import re
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_59 = ROOT / "scripts" / "59_extract_presentation_modules_ast.py"


def _has_assigned_augassign(src: str) -> bool:
    tree = ast.parse(src, filename=str(SCRIPT_59))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "assigned"
        ):
            return True
    return False


def main() -> None:
    if not SCRIPT_59.exists():
        raise FileNotFoundError(f"Script 59 não encontrado: {SCRIPT_59}")

    src = SCRIPT_59.read_text(encoding="utf-8")
    if _has_assigned_augassign(src):
        updated = re.sub(
            r"(\bassigned)\s*\|=\s*(.+)",
            r"\1.update(\2)",
            src,
        )
        if _has_assigned_augassign(updated):
            raise RuntimeError("Ainda restam atribuições 'assigned |=' após substituição.")
        compile(updated, str(SCRIPT_59), "exec")
        SCRIPT_59.write_text(updated, encoding="utf-8")
        print(f"Patched -> {SCRIPT_59.relative_to(ROOT)} (assigned |= -> assigned.update)")
    else:
        compile(src, str(SCRIPT_59), "exec")
        print(f"No changes needed -> {SCRIPT_59.relative_to(ROOT)}")

    print("\n--- Executando Script 59 ---")
    runpy.run_path(str(SCRIPT_59), run_name="__main__")


if __name__ == "__main__":
    main()