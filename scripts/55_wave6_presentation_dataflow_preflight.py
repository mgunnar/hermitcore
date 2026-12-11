"""Script 55: Pre-flight de dataflow AST dos blocos de build_presentation_from_data (read-only)."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "src" / "hermitcore" / "reporting" / "presentation.py"


def _find_target_fn(tree: ast.Module) -> ast.FunctionDef:
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "build_presentation_from_data":
            return node
    raise RuntimeError("build_presentation_from_data não encontrada.")


def _find_section_headers(lines: list[str], start: int, end: int) -> list[tuple[int, str]]:
    """Detecta blocos no padrão '# --- / # Titulo / # ---'."""
    headers: list[tuple[int, str]] = []
    i = start
    while i <= end - 2:
        l1 = lines[i - 1].strip()
        l2 = lines[i].strip()
        l3 = lines[i + 1].strip()
        if l1.startswith("# ---") and l3.startswith("# ---") and l2.startswith("#"):
            title = l2.lstrip("#").strip()
            headers.append((i, title))
            i += 3
            continue
        i += 1
    return headers


def _collect_block_vars(stmts: list[ast.stmt]) -> tuple[set[str], set[str], set[str]]:
    """Retorna (loaded_before_store, stored_names, mutated_names) no bloco de statements."""
    stored: set[str] = set()
    loaded_external: set[str] = set()
    mutated: set[str] = set()
    mutating_methods = {"append", "extend", "update", "add", "insert", "pop", "setdefault", "sort"}

    for stmt in stmts:
        # Primeiro identifica loads e mutações em atributos/subscripts
        for node in ast.walk(stmt):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in mutating_methods and isinstance(node.func.value, ast.Name):
                    mutated.add(node.func.value.id)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                mutated.add(node.target.id)
                if node.target.id not in stored:
                    loaded_external.add(node.target.id)
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store):
                if isinstance(node.value, ast.Name):
                    mutated.add(node.value.id)

        # Separa loads antes de stores na ordem aproximada de statement
        stmt_loads: set[str] = set()
        stmt_stores: set[str] = set()
        for node in ast.walk(stmt):
            if isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Load):
                    stmt_loads.add(node.id)
                elif isinstance(node.ctx, ast.Store):
                    stmt_stores.add(node.id)

        loaded_external.update(stmt_loads - stored)
        stored.update(stmt_stores)

    return loaded_external, stored, mutated


def main() -> None:
    src = TARGET.read_text(encoding="utf-8")
    lines = src.splitlines()
    tree = ast.parse(src, filename=str(TARGET))

    print("=== 1. Imports e constantes top-level ===")
    top_symbols: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            print(f"  L{node.lineno:3d}: {ast.unparse(node)}")
            for alias in node.names:
                top_symbols.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            top_symbols.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    top_symbols.add(t.id)
                    print(f"  L{node.lineno:3d}: {t.id} = {ast.unparse(node.value)[:90]}")
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            top_symbols.add(node.target.id)
            val_txt = ast.unparse(node.value)[:80] if node.value else "None"
            print(f"  L{node.lineno:3d}: {node.target.id}: {ast.unparse(node.annotation)} = {val_txt}")

    fn = _find_target_fn(tree)
    fn_start = fn.lineno
    fn_end = fn.end_lineno or fn.lineno

    param_names = {
        a.arg for a in (fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs)
    }
    builtins_set = set(dir(__builtins__)) if isinstance(__builtins__, dict) else set(dir(__builtins__))
    ignore_globals = top_symbols | builtins_set

    headers = _find_section_headers(lines, fn_start, fn_end)
    boundaries: list[tuple[str, int, int]] = []
    if headers:
        boundaries.append(("0. Preâmbulo / Setup", fn_start, headers[0][0] - 1))
        for idx, (hline, title) in enumerate(headers):
            next_start = headers[idx + 1][0] - 1 if idx + 1 < len(headers) else fn_end
            boundaries.append((f"{idx + 1}. {title}", hline, next_start))
    else:
        boundaries.append(("0. Corpo completo", fn_start, fn_end))

    print(f"\n=== 2. Seções e Dataflow de build_presentation_from_data [{fn_start}..{fn_end}] ===")
    print(f"Parâmetros: {sorted(param_names)}\n")

    section_stats: list[tuple[str, int, int, list[ast.stmt], set[str], set[str], set[str]]] = []
    for title, s_line, e_line in boundaries:
        stmts = [st for st in fn.body if s_line <= st.lineno <= e_line]
        loads, stores, muts = _collect_block_vars(stmts)
        loads_local = loads - ignore_globals
        stores_local = stores - ignore_globals
        muts_local = muts - ignore_globals
        section_stats.append((title, s_line, e_line, stmts, loads_local, stores_local, muts_local))

    for idx, (title, s_line, e_line, stmts, loads, stores, muts) in enumerate(section_stats):
        # Quais variáveis definidas aqui são usadas em seções posteriores?
        future_loads: set[str] = set()
        for later in section_stats[idx + 1 :]:
            future_loads.update(later[4])
            future_loads.update(later[6])
        exported_to_later = sorted(stores & future_loads)
        has_return = any(isinstance(st, ast.Return) for st in stmts)

        print(f"[{title}] L{s_line}..L{e_line} ({e_line - s_line + 1} LOC, {len(stmts)} stmts, return={has_return})")
        print(f"  lê locais ({len(loads)}): {', '.join(sorted(loads))}")
        print(f"  muta ({len(muts)}): {', '.join(sorted(muts)) or '-'}")
        print(f"  passa p/ próximas ({len(exported_to_later)}): {', '.join(exported_to_later) or '-'}")

    print("\n=== 3. Retorno final (últimas 35 linhas de build_presentation_from_data) ===")
    tail_start = max(fn_start, fn_end - 34)
    for ln in range(tail_start, fn_end + 1):
        print(f"  {ln:4d}: {lines[ln - 1]}")


if __name__ == "__main__":
    main()