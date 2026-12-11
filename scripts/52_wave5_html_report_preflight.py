"""Script 52: Pre-flight AST e mapa de consumidores de html_report.py para Onda 5 (read-only)."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTING_DIR = ROOT / "src" / "hermitcore" / "reporting"
TARGET = REPORTING_DIR / "html_report.py"
SEARCH_ROOTS = (ROOT / "src", ROOT / "frontend", ROOT / "tests")


def _loc(node: ast.AST) -> int:
    start = getattr(node, "lineno", 0) or 0
    end = getattr(node, "end_lineno", start) or start
    return max(1, end - start + 1)


def _collect_top_level_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    names.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def _referenced_module_symbols(node: ast.AST, top_names: set[str], self_name: str) -> list[str]:
    used: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
            if child.id in top_names and child.id != self_name:
                used.add(child.id)
    return sorted(used)


def _scan_consumers() -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    imported_symbols: dict[str, set[str]] = defaultdict(set)
    attr_usages: dict[str, set[str]] = defaultdict(set)

    for base in SEARCH_ROOTS:
        if not base.exists():
            continue
        for py_file in sorted(base.rglob("*.py")):
            if py_file == TARGET or "__pycache__" in py_file.parts:
                continue
            src = py_file.read_text(encoding="utf-8", errors="replace")
            if "html_report" not in src:
                continue
            try:
                tree = ast.parse(src, filename=str(py_file))
            except SyntaxError:
                continue

            rel = py_file.relative_to(ROOT).as_posix()
            module_aliases: set[str] = set()

            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod.endswith("html_report"):
                        for alias in node.names:
                            imported_symbols[alias.name].add(rel)
                    elif mod.endswith("reporting"):
                        for alias in node.names:
                            if alias.name == "html_report":
                                module_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.endswith("html_report"):
                            module_aliases.add(alias.asname or alias.name)

            if module_aliases:
                for node in ast.walk(tree):
                    if (
                        isinstance(node, ast.Attribute)
                        and isinstance(node.value, ast.Name)
                        and node.value.id in module_aliases
                    ):
                        attr_usages[node.attr].add(rel)

    return imported_symbols, attr_usages


def main() -> None:
    if not TARGET.exists():
        raise FileNotFoundError(f"Alvo não encontrado: {TARGET}")

    print("=== 1. Arquivos atuais em src/hermitcore/reporting/ ===")
    for py in sorted(REPORTING_DIR.glob("*.py")):
        loc = len(py.read_text(encoding="utf-8", errors="replace").splitlines())
        print(f"  {loc:5d}  {py.name}")

    src = TARGET.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TARGET))
    top_names = _collect_top_level_names(tree)

    print(f"\n=== 2. Imports em {TARGET.relative_to(ROOT).as_posix()} ===")
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            print(f"  L{node.lineno}: {ast.unparse(node)}")

    print("\n=== 3. Constantes / Blocos top-level (LOC >= 5 ou UPPERCASE) ===")
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            n_loc = _loc(node)
            if any(t.isupper() or t == "__all__" for t in targets) or n_loc >= 5:
                vtype = type(node.value).__name__
                extra = ""
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    extra = f" str_chars={len(node.value.value)}"
                print(
                    f"  {', '.join(targets):32s} [{node.lineno}..{node.end_lineno}] "
                    f"({n_loc:4d} LOC) {vtype}{extra}"
                )
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            n_loc = _loc(node)
            if name.isupper() or n_loc >= 5:
                vtype = type(node.value).__name__ if node.value else "None"
                print(f"  {name:32s} [{node.lineno}..{node.end_lineno}] ({n_loc:4d} LOC) {vtype}")

    print("\n=== 4. Classes e Funções top-level (com closures e deps internas) ===")
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            print(f"  class {node.name} [{node.lineno}..{node.end_lineno}] ({_loc(node)} LOC)")
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    sig = ast.unparse(item.args)
                    print(
                        f"    def {item.name}({sig}) [{item.lineno}..{item.end_lineno}] "
                        f"({_loc(item)} LOC)"
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sig = ast.unparse(node.args)
            deps = _referenced_module_symbols(node, top_names, node.name)
            nested = [
                f"{n.name}[{n.lineno}..{n.end_lineno}]({_loc(n)})"
                for n in ast.walk(node)
                if n is not node and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            print(
                f"  def {node.name}({sig}) [{node.lineno}..{node.end_lineno}] ({_loc(node)} LOC)"
            )
            if nested:
                print(f"    closures ({len(nested)}): {', '.join(nested)}")
            if deps:
                print(f"    deps: {', '.join(deps)}")

    imported_symbols, attr_usages = _scan_consumers()
    print("\n=== 5. Símbolos importados diretamente de html_report ===")
    for sym in sorted(imported_symbols):
        files = sorted(imported_symbols[sym])
        print(f"  {sym:35s} <- {len(files)} file(s): {', '.join(files)}")

    print("\n=== 6. Acessos via atributo html_report.<attr> ===")
    if not attr_usages:
        print("  (nenhum)")
    else:
        for attr in sorted(attr_usages):
            files = sorted(attr_usages[attr])
            print(f"  .{attr:34s} <- {len(files)} file(s): {', '.join(files)}")


if __name__ == "__main__":
    main()