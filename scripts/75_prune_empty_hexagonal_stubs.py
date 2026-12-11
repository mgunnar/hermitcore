"""Wave 14 (Script 75): Prune empty hexagonal stub packages and guard `application` stdlib boundary.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import shutil
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "hermitcore"
TESTS_ARCH = ROOT / "tests" / "architecture" / "test_architectural_boundaries.py"

STUB_PACKAGES: tuple[tuple[str, Path], ...] = (
    ("hermitcore.domain", SRC / "domain"),
    ("hermitcore.adapters.filesystem", SRC / "adapters" / "filesystem"),
    ("hermitcore.adapters.reporters", SRC / "adapters" / "reporters"),
    ("hermitcore.adapters.scanners", SRC / "adapters" / "scanners"),
    ("hermitcore.adapters.ui", SRC / "adapters" / "ui"),
)


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def _assert_no_references(module_names: tuple[str, ...]) -> None:
    hits: list[str] = []
    for base in (ROOT / "src", ROOT / "tests"):
        for py_file in sorted(base.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if any(alias.name == m or alias.name.startswith(m + ".") for m in module_names):
                            hits.append(f"{py_file.relative_to(ROOT).as_posix()}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if any(node.module == m or node.module.startswith(m + ".") for m in module_names):
                        hits.append(f"{py_file.relative_to(ROOT).as_posix()}:{node.lineno}: from {node.module}")
    if hits:
        raise RuntimeError("Refusing to prune referenced module(s):\n" + "\n".join(hits))


def _assert_stub_dir_is_empty(stub_dir: Path) -> None:
    for entry in stub_dir.iterdir():
        if entry.name == "__pycache__" and entry.is_dir():
            continue
        if entry.name == "__init__.py" and entry.is_file():
            tree = ast.parse(entry.read_text(encoding="utf-8"), filename=str(entry))
            if not tree.body:
                continue
            if (
                len(tree.body) == 1
                and isinstance(tree.body[0], ast.Expr)
                and isinstance(tree.body[0].value, ast.Constant)
                and isinstance(tree.body[0].value.value, str)
            ):
                continue
            raise RuntimeError(f"Refusing to prune non-empty initializer: {entry}")
        raise RuntimeError(f"Refusing to prune directory with unexpected content: {entry}")


def prune_stubs() -> list[Path]:
    existing = [(mod, path) for mod, path in STUB_PACKAGES if path.exists()]
    if not existing:
        return []

    _assert_no_references(tuple(mod for mod, _ in existing))

    removed: list[Path] = []
    for _, stub_dir in existing:
        _assert_stub_dir_is_empty(stub_dir)
        shutil.rmtree(stub_dir)
        removed.append(stub_dir)
    return removed


def guard_application_stdlib_boundary() -> bool:
    text = TESTS_ARCH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(TESTS_ARCH))

    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == "STDLIB_ONLY_PACKAGES" and isinstance(node.value, ast.Tuple):
                existing = {
                    elt.value
                    for elt in node.value.elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                }
                if "application" in existing:
                    return False

    anchor = '    "util",\n)'
    replacement = '    "util",\n    "application",\n)'
    if anchor not in text:
        raise RuntimeError("Could not locate STDLIB_ONLY_PACKAGES anchor in test_architectural_boundaries.py")

    TESTS_ARCH.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")
    return True


def main() -> None:
    removed = prune_stubs()
    updated_arch = guard_application_stdlib_boundary()
    validate_python_file(TESTS_ARCH)

    if removed or updated_arch:
        if removed:
            print("Pruned empty stub packages:")
            for p in removed:
                print(f"  - {p.relative_to(ROOT).as_posix()}/")
        if updated_arch:
            print(f"Updated stdlib boundary guard: {TESTS_ARCH.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). Architectural test validated.")


if __name__ == "__main__":
    main()