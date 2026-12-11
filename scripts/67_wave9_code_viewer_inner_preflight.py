"""Script 67: Raio-X AST interno do bloco L251..L730 de results_code_viewer.py (read-only)."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _refactor_kit import (
    ROOT,
    collect_all_loads_in_stmts,
    collect_scope_assigned,
    function_cc,
    node_loc,
)

TARGET = ROOT / "frontend" / "flet_app" / "views" / "results_code_viewer.py"


def _summarize_node(st: ast.stmt, depth: int = 0) -> None:
    indent = "  " * depth
    loc = node_loc(st)
    if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
        print(f"{indent}L{st.lineno:4d}..L{st.end_lineno:4d} ({loc:3d} LOC) def {st.name} (CC={function_cc(st)})")
        return
    if isinstance(st, ast.If):
        print(f"{indent}L{st.lineno:4d}..L{st.end_lineno:4d} ({loc:3d} LOC) if {ast.unparse(st.test)[:60]}")
        if loc >= 30 and depth < 3:
            for sub in st.body:
                if node_loc(sub) >= 15 or isinstance(sub, (ast.FunctionDef, ast.For, ast.If)):
                    _summarize_node(sub, depth + 1)
            if st.orelse:
                o_start = st.orelse[0].lineno
                o_end = st.orelse[-1].end_lineno or o_start
                print(f"{indent}  else [L{o_start}..L{o_end}] ({o_end - o_start + 1} LOC)")
                for sub in st.orelse:
                    if node_loc(sub) >= 15 or isinstance(sub, (ast.FunctionDef, ast.For, ast.If)):
                        _summarize_node(sub, depth + 2)
        return
    if isinstance(st, (ast.For, ast.AsyncFor)):
        print(
            f"{indent}L{st.lineno:4d}..L{st.end_lineno:4d} ({loc:3d} LOC) "
            f"for {ast.unparse(st.target)} in {ast.unparse(st.iter)[:50]}"
        )
        if loc >= 30 and depth < 3:
            for sub in st.body:
                if node_loc(sub) >= 15 or isinstance(sub, (ast.FunctionDef, ast.For, ast.If)):
                    _summarize_node(sub, depth + 1)
        return
    if isinstance(st, ast.Assign):
        targets = ", ".join(ast.unparse(t) for t in st.targets)
        print(f"{indent}L{st.lineno:4d}..L{st.end_lineno:4d} ({loc:3d} LOC) assign {targets[:55]}")
    elif isinstance(st, ast.Expr):
        print(f"{indent}L{st.lineno:4d}..L{st.end_lineno:4d} ({loc:3d} LOC) expr {ast.unparse(st.value)[:55]}")
    else:
        print(f"{indent}L{st.lineno:4d}..L{st.end_lineno:4d} ({loc:3d} LOC) {type(st).__name__}")


def main() -> None:
    src = TARGET.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TARGET))
    fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "render_source_viewer"
    )

    print("=== Sub-blocos pesados dentro de render_source_viewer ===")
    for st in fn.body:
        if node_loc(st) >= 30:
            _summarize_node(st, depth=1)

    # Verifica variáveis definidas antes de L251 usadas dentro do bloco L251..L730
    before_stmts = [st for st in fn.body if st.lineno < 251]
    main_if = next(st for st in fn.body if isinstance(st, ast.If) and node_loc(st) >= 400)
    after_stmts = [st for st in fn.body if st.lineno > (main_if.end_lineno or main_if.lineno)]

    param_names = {a.arg for a in (fn.args.args + fn.args.kwonlyargs)}
    avail_before = param_names | collect_scope_assigned(before_stmts)
    main_assigned = collect_scope_assigned([main_if])
    main_in = sorted(collect_all_loads_in_stmts([main_if], main_assigned) & avail_before)
    after_in = collect_all_loads_in_stmts(after_stmts, collect_scope_assigned(after_stmts))
    main_out = sorted(main_assigned & after_in)

    print(f"\n=== Dataflow do bloco principal L{main_if.lineno}..L{main_if.end_lineno} ===")
    print(f"  in ({len(main_in)}): {', '.join(main_in)}")
    print(f"  out ({len(main_out)}): {', '.join(main_out) or '-'}")


if __name__ == "__main__":
    main()