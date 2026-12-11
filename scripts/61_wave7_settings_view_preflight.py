"""Script 61: Pre-flight AST de seções e captura de closures em settings_view.py (read-only)."""

from __future__ import annotations

import ast
import builtins
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "frontend" / "flet_app" / "views" / "settings_view.py"
BUILTINS_SET = set(dir(builtins))


def _target_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
            names.add(child.id)
    return names


def _fn_arg_names(args: ast.arguments) -> set[str]:
    names = {a.arg for a in (args.posonlyargs + args.args + args.kwonlyargs)}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def _collect_scope_assigned(stmts: list[ast.stmt]) -> set[str]:
    """Coleta nomes atribuídos diretamente no escopo atual (sem vazar de closures/comprehensions)."""
    assigned: set[str] = set()

    def _collect_walrus(expr: ast.AST | None) -> None:
        if expr is None:
            return
        for node in ast.walk(expr):
            if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                assigned.add(node.target.id)

    def _walk(body: list[ast.stmt]) -> None:
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                assigned.add(st.name)
                continue
            if isinstance(st, ast.Assign):
                for t in st.targets:
                    assigned.update(_target_names(t))
                _collect_walrus(st.value)
            elif isinstance(st, ast.AnnAssign):
                if st.value is not None:
                    assigned.update(_target_names(st.target))
                    _collect_walrus(st.value)
            elif isinstance(st, ast.AugAssign):
                assigned.update(_target_names(st.target))
                _collect_walrus(st.value)
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                assigned.update(_target_names(st.target))
                _collect_walrus(st.iter)
                _walk(st.body)
                _walk(st.orelse)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    _collect_walrus(item.context_expr)
                    if item.optional_vars is not None:
                        assigned.update(_target_names(item.optional_vars))
                _walk(st.body)
            elif isinstance(st, (ast.If, ast.While)):
                _collect_walrus(st.test)
                _walk(st.body)
                _walk(st.orelse)
            elif isinstance(st, ast.Try) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar)):
                _walk(st.body)
                for h in st.handlers:
                    if h.name:
                        assigned.add(h.name)
                    _walk(h.body)
                _walk(st.orelse)
                _walk(st.finalbody)
            elif isinstance(st, ast.Import):
                for alias in st.names:
                    assigned.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(st, ast.ImportFrom):
                for alias in st.names:
                    if alias.name != "*":
                        assigned.add(alias.asname or alias.name)
            else:
                _collect_walrus(st)

    _walk(stmts)
    return assigned


def _collect_all_loads_in_stmts(stmts: list[ast.stmt], bound: set[str]) -> set[str]:
    """Coleta todos os nomes lidos (incluindo capturas de closures aninhadas) fora de `bound`."""
    loads: set[str] = set()

    def _visit_expr(node: ast.AST | None, cur_bound: set[str]) -> None:
        if node is None:
            return
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load) and node.id not in cur_bound:
                loads.add(node.id)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            c_bound = set(cur_bound)
            for gen in node.generators:
                _visit_expr(gen.iter, c_bound)
                c_bound.update(_target_names(gen.target))
                for cond in gen.ifs:
                    _visit_expr(cond, c_bound)
            _visit_expr(node.elt, c_bound)
            return
        if isinstance(node, ast.DictComp):
            c_bound = set(cur_bound)
            for gen in node.generators:
                _visit_expr(gen.iter, c_bound)
                c_bound.update(_target_names(gen.target))
                for cond in gen.ifs:
                    _visit_expr(cond, c_bound)
            _visit_expr(node.key, c_bound)
            _visit_expr(node.value, c_bound)
            return
        if isinstance(node, ast.Lambda):
            l_bound = cur_bound | _fn_arg_names(node.args)
            for d in node.args.defaults + [x for x in node.args.kw_defaults if x is not None]:
                _visit_expr(d, cur_bound)
            _visit_expr(node.body, l_bound)
            return
        for child in ast.iter_child_nodes(node):
            _visit_expr(child, cur_bound)

    def _visit_stmts(body: list[ast.stmt], cur_bound: set[str]) -> None:
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in st.decorator_list:
                    _visit_expr(d, cur_bound)
                for d in st.args.defaults + [x for x in st.args.kw_defaults if x is not None]:
                    _visit_expr(d, cur_bound)
                nonlocals: set[str] = set()
                for sub in ast.walk(st):
                    if isinstance(sub, ast.Nonlocal):
                        nonlocals.update(sub.names)
                fn_locals = _collect_scope_assigned(st.body) - nonlocals
                fn_bound = cur_bound | _fn_arg_names(st.args) | fn_locals | {st.name}
                _visit_stmts(st.body, fn_bound)
            elif isinstance(st, ast.ClassDef):
                for b in st.bases:
                    _visit_expr(b, cur_bound)
                _visit_stmts(st.body, cur_bound | {st.name})
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                _visit_expr(st.iter, cur_bound)
                _visit_stmts(st.body, cur_bound | _target_names(st.target))
                _visit_stmts(st.orelse, cur_bound)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                w_bound = set(cur_bound)
                for item in st.items:
                    _visit_expr(item.context_expr, w_bound)
                    if item.optional_vars is not None:
                        w_bound.update(_target_names(item.optional_vars))
                _visit_stmts(st.body, w_bound)
            elif isinstance(st, (ast.If, ast.While)):
                _visit_expr(st.test, cur_bound)
                _visit_stmts(st.body, cur_bound)
                _visit_stmts(st.orelse, cur_bound)
            elif isinstance(st, ast.Try) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar)):
                _visit_stmts(st.body, cur_bound)
                for h in st.handlers:
                    if h.type is not None:
                        _visit_expr(h.type, cur_bound)
                    h_bound = cur_bound | ({h.name} if h.name else set())
                    _visit_stmts(h.body, h_bound)
                _visit_stmts(st.orelse, cur_bound)
                _visit_stmts(st.finalbody, cur_bound)
            else:
                _visit_expr(st, cur_bound)

    _visit_stmts(stmts, bound)
    return loads


def _find_banner_headers(lines: list[str], start: int, end: int) -> list[tuple[int, str]]:
    """Detecta separadores no padrão '# ===... / # Titulo / # ===...' ou '# ---...'."""
    headers: list[tuple[int, str]] = []
    i = start
    while i <= end - 2:
        l1 = lines[i - 1].strip()
        l2 = lines[i].strip()
        l3 = lines[i + 1].strip()
        if (
            (l1.startswith("# ===") and l3.startswith("# ==="))
            or (l1.startswith("# ---") and l3.startswith("# ---"))
        ) and l2.startswith("#"):
            headers.append((i, l2.lstrip("#").strip()))
            i += 3
            continue
        i += 1
    return headers


def main() -> None:
    if not TARGET.exists():
        raise FileNotFoundError(f"Alvo não encontrado: {TARGET}")

    src = TARGET.read_text(encoding="utf-8")
    lines = src.splitlines()
    tree = ast.parse(src, filename=str(TARGET))

    print(f"=== 1. Imports e símbolos top-level em {TARGET.relative_to(ROOT).as_posix()} ({len(lines)} LOC) ===")
    top_symbols: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            print(f"  L{node.lineno:3d}: {ast.unparse(node)}")
            for alias in node.names:
                top_symbols.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            top_symbols.add(node.name)
            if node.name != "build_settings_view":
                print(f"  L{node.lineno:3d}: def/class {node.name}")
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    top_symbols.add(t.id)
                    print(f"  L{node.lineno:3d}: {t.id} = {ast.unparse(node.value)[:80]}")
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            top_symbols.add(node.target.id)
            print(f"  L{node.lineno:3d}: {node.target.id}: {ast.unparse(node.annotation)}")

    fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build_settings_view"
    )
    fn_start, fn_end = fn.lineno, fn.end_lineno or fn.lineno
    params = _fn_arg_names(fn.args)
    ignore = top_symbols | BUILTINS_SET

    headers = _find_banner_headers(lines, fn_start, fn_end)
    sections: list[tuple[str, int, int]] = []
    if headers:
        sections.append(("0. Preâmbulo / Estado Compartilhado", fn_start, headers[0][0] - 1))
        for idx, (hline, title) in enumerate(headers):
            next_end = headers[idx + 1][0] - 1 if idx + 1 < len(headers) else fn_end
            sections.append((f"{idx + 1}. {title}", hline, next_end))
    else:
        sections.append(("0. Corpo completo", fn_start, fn_end))

    analyzed: list[dict] = []
    for title, s_line, e_line in sections:
        stmts = [st for st in fn.body if s_line <= st.lineno <= e_line]
        assigned = _collect_scope_assigned(stmts) - ignore
        ext_reads = _collect_all_loads_in_stmts(stmts, assigned) - ignore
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

    print(f"\n=== 2. Seções e Dataflow de build_settings_view (params={sorted(params)}) ===")
    for idx, sec in enumerate(analyzed):
        from_params = sorted(sec["ext_reads"] & params)
        from_earlier: list[str] = []
        from_later: list[str] = []
        exported_to_others: set[str] = set()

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
            shared_out = sec["assigned"] & other["ext_reads"]
            exported_to_others.update(shared_out)

        print(
            f"\n[{sec['title']}] L{sec['start']}..L{sec['end']} "
            f"({sec['loc']} LOC | {sec['stmts']} stmts | closures top={len(sec['closures'])})"
        )
        print(f"  params usados: {', '.join(from_params) or '-'}")
        print(f"  lê de seções anteriores: {'; '.join(from_earlier) or '-'}")
        if from_later:
            print(f"  [!] lê de seções POSTERIORES (forward ref): {'; '.join(from_later)}")
        print(f"  exporta p/ outras seções ({len(exported_to_others)}): {', '.join(sorted(exported_to_others)) or '-'}")

    print("\n=== 3. Montagem final de build_settings_view (últimas 65 linhas) ===")
    tail_start = max(fn_start, fn_end - 64)
    for ln in range(tail_start, fn_end + 1):
        print(f"  {ln:4d}: {lines[ln - 1]}")


if __name__ == "__main__":
    main()