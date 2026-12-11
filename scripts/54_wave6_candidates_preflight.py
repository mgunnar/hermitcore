"""Script 54: Pre-flight AST e mapa de consumidores de presentation.py e settings_view.py (read-only)."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEARCH_ROOTS = (ROOT / "src", ROOT / "frontend", ROOT / "tests")
TARGETS = (
    ROOT / "src" / "hermitcore" / "reporting" / "presentation.py",
    ROOT / "frontend" / "flet_app" / "views" / "settings_view.py",
)


def _loc(node: ast.AST) -> int:
    start = getattr(node, "lineno", 0) or 0
    end = getattr(node, "end_lineno", start) or start
    return max(1, end - start + 1)


def _function_cc(fn_node: ast.AST) -> int:
    cc = 1
    stack = list(ast.iter_child_nodes(fn_node))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(
            node,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp),
        ):
            cc += 1
        elif isinstance(node, ast.BoolOp):
            cc += max(0, len(node.values) - 1)
        elif isinstance(node, ast.comprehension):
            cc += len(node.ifs)
        stack.extend(ast.iter_child_nodes(node))
    return cc


def _collect_nested_fns(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[str, int, int, int, int]]:
    found: list[tuple[str, int, int, int, int]] = []

    def _walk(stmts: list[ast.stmt], prefix: str) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{prefix}.{stmt.name}" if prefix else stmt.name
                found.append(
                    (
                        qname,
                        stmt.lineno,
                        stmt.end_lineno or stmt.lineno,
                        _loc(stmt),
                        _function_cc(stmt),
                    )
                )
                _walk(stmt.body, qname)
            else:
                for attr in ("body", "orelse", "finalbody"):
                    sub = getattr(stmt, attr, None)
                    if isinstance(sub, list):
                        _walk(sub, prefix)
                handlers = getattr(stmt, "handlers", None)
                if isinstance(handlers, list):
                    for h in handlers:
                        if isinstance(getattr(h, "body", None), list):
                            _walk(h.body, prefix)

    _walk(fn_node.body, "")
    return found


def _extract_section_comments(src_lines: list[str], start: int, end: int) -> list[tuple[int, str]]:
    markers: list[tuple[int, str]] = []
    for idx in range(max(1, start), min(len(src_lines), end) + 1):
        stripped = src_lines[idx - 1].strip()
        if stripped.startswith("# ---") or stripped.startswith("# ==="):
            markers.append((idx, stripped))
        elif stripped.startswith("# ") and len(stripped) <= 90:
            body = stripped[2:].strip()
            if body and (body[0].isdigit() and "." in body[:4]):
                markers.append((idx, stripped))
    return markers


def _scan_consumers(target: Path) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    stem = target.stem
    parent_name = target.parent.name
    imported_symbols: dict[str, set[str]] = defaultdict(set)
    attr_usages: dict[str, set[str]] = defaultdict(set)

    for base in SEARCH_ROOTS:
        if not base.exists():
            continue
        for py_file in sorted(base.rglob("*.py")):
            if py_file == target or "__pycache__" in py_file.parts:
                continue
            src = py_file.read_text(encoding="utf-8", errors="replace")
            if stem not in src:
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
                    if mod.endswith(f".{stem}") or mod == stem:
                        for alias in node.names:
                            imported_symbols[alias.name].add(rel)
                    elif mod.endswith(parent_name):
                        for alias in node.names:
                            if alias.name == stem:
                                module_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.endswith(f".{stem}") or alias.name == stem:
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


def _inspect_target(target: Path) -> None:
    if not target.exists():
        print(f"[skip] Não encontrado: {target}")
        return

    src = target.read_text(encoding="utf-8")
    src_lines = src.splitlines()
    tree = ast.parse(src, filename=str(target))
    rel = target.relative_to(ROOT).as_posix()

    print("=" * 80)
    print(f"ALVO: {rel} ({len(src_lines)} LOC)")
    print("=" * 80)

    print("\n[1] Top-level classes e funções:")
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            print(f"  class {node.name} [{node.lineno}..{node.end_lineno}] ({_loc(node)} LOC)")
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    print(
                        f"    def {item.name} [{item.lineno}..{item.end_lineno}] "
                        f"({_loc(item)} LOC, CC={_function_cc(item)})"
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sig = ast.unparse(node.args)
            n_loc = _loc(node)
            cc = _function_cc(node)
            print(f"  def {node.name}({sig}) [{node.lineno}..{node.end_lineno}] ({n_loc} LOC, CC={cc})")
            nested = _collect_nested_fns(node)
            if nested:
                print(f"    closures ({len(nested)}):")
                for qname, s, e, cloc, ccc in nested:
                    print(f"      - {qname:36s} [{s:4d}..{e:4d}] ({cloc:3d} LOC, CC={ccc})")
            if n_loc >= 200:
                markers = _extract_section_comments(src_lines, node.lineno, node.end_lineno or node.lineno)
                if markers:
                    print(f"    seções comentadas ({len(markers)}):")
                    for ln, txt in markers[:30]:
                        print(f"      L{ln:4d}: {txt}")

    imported_symbols, attr_usages = _scan_consumers(target)
    print("\n[2] Símbolos importados diretamente:")
    if not imported_symbols:
        print("  (nenhum)")
    else:
        for sym in sorted(imported_symbols):
            files = sorted(imported_symbols[sym])
            print(f"  {sym:40s} <- {len(files)} file(s): {', '.join(files)}")

    if attr_usages:
        print("\n[3] Acessos via atributo:")
        for attr in sorted(attr_usages):
            files = sorted(attr_usages[attr])
            print(f"  .{attr:39s} <- {len(files)} file(s): {', '.join(files)}")
    print()


def main() -> None:
    for target in TARGETS:
        _inspect_target(target)


if __name__ == "__main__":
    main()