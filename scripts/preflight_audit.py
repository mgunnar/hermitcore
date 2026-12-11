"""Pre-flight AST genérico para qualquer módulo/função do hermitcore (read-only)."""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from _refactor_kit import (
    BUILTINS_SET,
    ROOT,
    collect_all_loads_in_stmts,
    collect_scope_assigned,
    find_section_headers,
    fn_arg_names,
    function_cc,
    node_loc,
    scan_consumers,
)


def _describe_stmt(st: ast.stmt) -> str:
    if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
        nonlocals: set[str] = set()
        for sub in ast.walk(st):
            if isinstance(sub, ast.Nonlocal):
                nonlocals.update(sub.names)
        nl_tag = f" [nonlocal: {', '.join(sorted(nonlocals))}]" if nonlocals else ""
        kw = "async def" if isinstance(st, ast.AsyncFunctionDef) else "def"
        return f"{kw} {st.name} (CC={function_cc(st)}){nl_tag}"
    if isinstance(st, ast.Assign):
        names = [ast.unparse(t) for t in st.targets]
        return f"assign {', '.join(names)[:65]}"
    if isinstance(st, ast.AnnAssign):
        return f"annassign {ast.unparse(st.target)[:65]}"
    if isinstance(st, ast.If):
        return f"if {ast.unparse(st.test)[:65]}"
    if isinstance(st, (ast.For, ast.AsyncFor)):
        return f"for {ast.unparse(st.target)} in {ast.unparse(st.iter)[:45]}"
    if isinstance(st, ast.Return):
        return "return <expr>"
    return type(st).__name__


def _resolve_target(raw_path: str) -> Path:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = (ROOT / candidate).resolve()
    if not candidate.exists():
        raise FileNotFoundError(f"Arquivo alvo não encontrado: {candidate}")
    return candidate


def _pick_target_function(
    tree: ast.Module,
    fn_name: str | None,
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    top_fns = [
        n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    if fn_name:
        for fn in top_fns:
            if fn.name == fn_name:
                return fn
        raise RuntimeError(f"Função top-level '{fn_name}' não encontrada.")
    if not top_fns:
        return None
    largest = max(top_fns, key=node_loc)
    return largest if node_loc(largest) >= 80 else None


def _print_function_deep_dive(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    lines: list[str],
    top_symbols: set[str],
    min_stmt_loc: int,
    tail_lines: int,
) -> None:
    fn_start, fn_end = fn.lineno, fn.end_lineno or fn.lineno
    params = fn_arg_names(fn.args)
    ignore = top_symbols | BUILTINS_SET

    print(
        f"\n=== 2. Função Alvo: {fn.name} [{fn_start}..{fn_end}] "
        f"({node_loc(fn)} LOC, CC={function_cc(fn)}) ==="
    )
    print(f"  args: {ast.unparse(fn.args)}")

    headers = find_section_headers(lines, fn_start, fn_end)
    sections: list[tuple[str, int, int]] = []
    if headers:
        if headers[0][0] > fn.body[0].lineno:
            sections.append(("0. Preâmbulo / Setup", fn_start, headers[0][0] - 1))
        for idx, (hline, title) in enumerate(headers):
            next_end = headers[idx + 1][0] - 1 if idx + 1 < len(headers) else fn_end
            sections.append((f"{idx + 1}. {title}", hline, next_end))

    if sections:
        analyzed: list[dict] = []
        for title, s_line, e_line in sections:
            stmts = [st for st in fn.body if s_line <= st.lineno <= e_line]
            assigned = collect_scope_assigned(stmts) - ignore
            ext_reads = collect_all_loads_in_stmts(stmts, assigned) - ignore
            closures = [
                st.name
                for st in stmts
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            analyzed.append(
                {
                    "title": title,
                    "start": s_line,
                    "end": e_line,
                    "loc": e_line - s_line + 1,
                    "stmts": len(stmts),
                    "assigned": assigned,
                    "ext_reads": ext_reads,
                    "closures": closures,
                }
            )

        print(f"\n=== 3. Seções e Dataflow ({len(analyzed)} blocos) ===")
        for idx, sec in enumerate(analyzed):
            from_params = sorted(sec["ext_reads"] & params)
            from_earlier: list[str] = []
            from_later: list[str] = []
            exported: set[str] = set()

            for o_idx, other in enumerate(analyzed):
                if o_idx == idx:
                    continue
                shared_in = sec["ext_reads"] & other["assigned"]
                if shared_in:
                    tag = f"S{o_idx}({', '.join(sorted(shared_in))})"
                    if o_idx < idx:
                        from_earlier.append(tag)
                    else:
                        from_later.append(tag)
                exported.update(sec["assigned"] & other["ext_reads"])

            print(
                f"  [{sec['title']}] L{sec['start']}..L{sec['end']} "
                f"({sec['loc']} LOC | {sec['stmts']} stmts | closures top={len(sec['closures'])})"
            )
            print(f"    params: {', '.join(from_params) or '-'}")
            print(f"    lê anteriores: {'; '.join(from_earlier) or '-'}")
            if from_later:
                print(f"    [!] forward refs: {'; '.join(from_later)}")
            print(f"    exporta ({len(exported)}): {', '.join(sorted(exported)) or '-'}")
    else:
        print("\n=== 3. Seções comentadas ===\n  (nenhum banner # === / # --- encontrado)")

    print(f"\n=== 4. Statements pesados (>={min_stmt_loc} LOC) e closures top-level ===")
    for st in fn.body:
        s_loc = node_loc(st)
        if s_loc >= min_stmt_loc or isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            print(f"  L{st.lineno:4d}..L{st.end_lineno:4d} ({s_loc:4d} LOC)  {_describe_stmt(st)}")

    if tail_lines > 0:
        tail_start = max(fn_start, fn_end - tail_lines + 1)
        print(f"\n=== 5. Últimas {fn_end - tail_start + 1} linhas de {fn.name} ===")
        for ln in range(tail_start, fn_end + 1):
            print(f"  {ln:4d}: {lines[ln - 1]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Pre-flight AST genérico do hermitcore.")
    parser.add_argument("target", help="Caminho do arquivo Python alvo (relativo à raiz ou absoluto)")
    parser.add_argument("--fn", default=None, help="Função top-level para raio-X detalhado (default: maior >=80 LOC)")
    parser.add_argument("--min-loc", type=int, default=15, help="LOC mínimo de statement pesado (default: 15)")
    parser.add_argument("--tail", type=int, default=55, help="Linhas finais exibidas da função alvo (default: 55)")
    args = parser.parse_args()

    target = _resolve_target(args.target)
    src = target.read_text(encoding="utf-8")
    lines = src.splitlines()
    tree = ast.parse(src, filename=str(target))
    rel = target.relative_to(ROOT).as_posix()

    print("=" * 84)
    print(f"PRE-FLIGHT AST: {rel} ({len(lines)} LOC)")
    print("=" * 84)

    top_symbols: set[str] = set()
    print("\n=== 1. Imports, Constantes e Definições Top-Level ===")
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            print(f"  L{node.lineno:4d}: {ast.unparse(node)}")
            for alias in node.names:
                top_symbols.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ClassDef):
            top_symbols.add(node.name)
            print(f"  L{node.lineno:4d}: class {node.name} [{node.lineno}..{node.end_lineno}] ({node_loc(node)} LOC)")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_symbols.add(node.name)
            print(
                f"  L{node.lineno:4d}: def {node.name} [{node.lineno}..{node.end_lineno}] "
                f"({node_loc(node)} LOC, CC={function_cc(node)})"
            )
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    top_symbols.add(t.id)
                    if t.id.isupper() or t.id == "__all__" or node_loc(node) >= 5:
                        print(f"  L{node.lineno:4d}: {t.id} [{node.lineno}..{node.end_lineno}] ({node_loc(node)} LOC)")
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            top_symbols.add(node.target.id)
            if node.target.id.isupper() or node_loc(node) >= 5:
                print(
                    f"  L{node.lineno:4d}: {node.target.id} [{node.lineno}..{node.end_lineno}] ({node_loc(node)} LOC)"
                )

    target_fn = _pick_target_function(tree, args.fn)
    if target_fn is not None:
        _print_function_deep_dive(target_fn, lines, top_symbols, args.min_loc, args.tail)

    imported_symbols, attr_usages = scan_consumers(target)
    print("\n=== 6. Consumidores no Repositório ===")
    if not imported_symbols and not attr_usages:
        print("  (nenhum)")
    for sym in sorted(imported_symbols):
        files = sorted(imported_symbols[sym])
        print(f"  {sym:38s} <- {len(files)} file(s): {', '.join(files)}")
    for attr in sorted(attr_usages):
        files = sorted(attr_usages[attr])
        print(f"  .{attr:37s} <- {len(files)} file(s): {', '.join(files)}")


if __name__ == "__main__":
    main()