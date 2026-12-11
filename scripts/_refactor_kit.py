"""Kit AST compartilhado para pre-flight e scripts de refatoração idempotentes (100% stdlib)."""

from __future__ import annotations

import ast
import builtins
import symtable
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEARCH_ROOTS = (ROOT / "src", ROOT / "frontend", ROOT / "tests")
BUILTINS_SET = set(dir(builtins))


def node_loc(node: ast.AST) -> int:
    start = getattr(node, "lineno", 0) or 0
    end = getattr(node, "end_lineno", start) or start
    return max(1, end - start + 1)


def function_cc(fn_node: ast.AST) -> int:
    """Complexidade ciclomática da função sem duplicar corpos de closures internas."""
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
        elif hasattr(ast, "TryStar") and isinstance(node, ast.TryStar):
            cc += len(node.handlers)
        elif hasattr(ast, "match_case") and isinstance(node, ast.match_case):
            is_wildcard = (
                isinstance(node.pattern, ast.MatchAs)
                and node.pattern.pattern is None
                and node.guard is None
            )
            if not is_wildcard:
                cc += 1
        stack.extend(ast.iter_child_nodes(node))
    return cc


def strip_base_indent(raw_lines: list[str], base_indent: str) -> str:
    return "\n".join(
        ln[len(base_indent) :] if ln.startswith(base_indent) else ln for ln in raw_lines
    )


def indent_block(code: str, prefix: str = "    ") -> str:
    return "\n".join((prefix + ln) if ln.strip() else "" for ln in code.splitlines())


def extract_source_slice(lines: list[str], node: ast.AST) -> str:
    start = node.lineno
    end = node.end_lineno or start
    decorators = getattr(node, "decorator_list", None) or []
    if decorators:
        start = min(start, min(d.lineno for d in decorators))
    return "\n".join(lines[start - 1 : end])


def target_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
            names.add(child.id)
    return names


def fn_arg_names(args: ast.arguments) -> set[str]:
    names = {a.arg for a in (args.posonlyargs + args.args + args.kwonlyargs)}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def collect_scope_assigned(stmts: list[ast.stmt]) -> set[str]:
    """Coleta nomes atribuídos no escopo atual (sem vazar de closures ou comprehensions)."""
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
                    assigned.update(target_names(t))
                _collect_walrus(st.value)
            elif isinstance(st, ast.AnnAssign):
                if st.value is not None:
                    assigned.update(target_names(st.target))
                    _collect_walrus(st.value)
            elif isinstance(st, ast.AugAssign):
                assigned.update(target_names(st.target))
                _collect_walrus(st.value)
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                assigned.update(target_names(st.target))
                _collect_walrus(st.iter)
                _walk(st.body)
                _walk(st.orelse)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    _collect_walrus(item.context_expr)
                    if item.optional_vars is not None:
                        assigned.update(target_names(item.optional_vars))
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


def collect_all_loads_in_stmts(stmts: list[ast.stmt], bound: set[str]) -> set[str]:
    """Coleta nomes lidos (incluindo capturas de closures aninhadas) fora de `bound`."""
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
                c_bound.update(target_names(gen.target))
                for cond in gen.ifs:
                    _visit_expr(cond, c_bound)
            _visit_expr(node.elt, c_bound)
            return
        if isinstance(node, ast.DictComp):
            c_bound = set(cur_bound)
            for gen in node.generators:
                _visit_expr(gen.iter, c_bound)
                c_bound.update(target_names(gen.target))
                for cond in gen.ifs:
                    _visit_expr(cond, c_bound)
            _visit_expr(node.key, c_bound)
            _visit_expr(node.value, c_bound)
            return
        if isinstance(node, ast.Lambda):
            l_bound = cur_bound | fn_arg_names(node.args)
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
                for arg in st.args.posonlyargs + st.args.args + st.args.kwonlyargs:
                    _visit_expr(arg.annotation, cur_bound)
                _visit_expr(st.returns, cur_bound)
                nonlocals: set[str] = set()
                for sub in ast.walk(st):
                    if isinstance(sub, ast.Nonlocal):
                        nonlocals.update(sub.names)
                fn_locals = collect_scope_assigned(st.body) - nonlocals
                fn_bound = cur_bound | fn_arg_names(st.args) | fn_locals | {st.name}
                _visit_stmts(st.body, fn_bound)
            elif isinstance(st, ast.ClassDef):
                for b in st.bases:
                    _visit_expr(b, cur_bound)
                _visit_stmts(st.body, cur_bound | {st.name})
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                _visit_expr(st.iter, cur_bound)
                _visit_stmts(st.body, cur_bound | target_names(st.target))
                _visit_stmts(st.orelse, cur_bound)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                w_bound = set(cur_bound)
                for item in st.items:
                    _visit_expr(item.context_expr, w_bound)
                    if item.optional_vars is not None:
                        w_bound.update(target_names(item.optional_vars))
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


def find_section_headers(lines: list[str], start: int, end: int) -> list[tuple[int, str]]:
    """Detecta cabeçalhos comentados de 3 linhas (# === / # Titulo / # ===) ou 1 linha (# --- Titulo ---)."""
    headers: list[tuple[int, str]] = []
    i = start
    while i <= end:
        l1 = lines[i - 1].strip()
        if l1.startswith(("# ===", "# ---")):
            if i + 2 <= end:
                l2 = lines[i].strip()
                l3 = lines[i + 1].strip()
                if l3.startswith(("# ===", "# ---")) and l2.startswith("#"):
                    title = l2.lstrip("#").strip()
                    if title:
                        headers.append((i, title))
                    i += 3
                    continue
            single = l1.lstrip("#=- ").rstrip("=- ").strip()
            if single:
                headers.append((i, single))
        i += 1
    return headers


def select_imports_for_symbols(
    import_nodes: list[ast.Import | ast.ImportFrom],
    needed_names: set[str],
) -> list[str]:
    selected: list[str] = []
    for node in import_nodes:
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            continue
        if isinstance(node, ast.Import):
            kept = [a for a in node.names if (a.asname or a.name.split(".")[0]) in needed_names]
            if kept:
                parts = [f"{a.name} as {a.asname}" if a.asname else a.name for a in kept]
                selected.append(f"import {', '.join(parts)}")
        elif isinstance(node, ast.ImportFrom):
            kept = [a for a in node.names if (a.asname or a.name) in needed_names]
            if kept:
                parts = [f"{a.name} as {a.asname}" if a.asname else a.name for a in kept]
                mod = "." * node.level + (node.module or "")
                selected.append(f"from {mod} import {', '.join(parts)}")
    return selected


def verify_module_symbols(code: str, filename: str) -> None:
    """Gate pré-gravação: valida sintaxe via compile() e símbolos não resolvidos via symtable."""
    compile(code, filename, "exec")
    mod_st = symtable.symtable(code, filename, "exec")
    defined_globals = {
        s.get_name()
        for s in mod_st.get_symbols()
        if s.is_assigned() or s.is_imported() or s.is_namespace()
    }
    allowed = defined_globals | BUILTINS_SET | {"__name__", "__file__", "__doc__", "__all__"}

    unresolved: list[tuple[str, str]] = []

    def _check_table(table: symtable.SymbolTable, outer_locals: set[str]) -> None:
        local_here = {
            s.get_name()
            for s in table.get_symbols()
            if s.is_local() and (s.is_assigned() or s.is_parameter() or s.is_imported())
        }
        bound = outer_locals | local_here
        for sym in table.get_symbols():
            name = sym.get_name()
            if sym.is_referenced() and name not in bound and name not in allowed:
                unresolved.append((table.get_name(), name))
        child_outer = outer_locals if table.get_type() == "class" else bound
        for child in table.get_children():
            _check_table(child, child_outer)

    for child in mod_st.get_children():
        _check_table(child, set())

    if unresolved:
        details = ", ".join(f"{scope}:{name}" for scope, name in sorted(set(unresolved)))
        raise RuntimeError(f"Símbolos não resolvidos em {filename}: {details}")


def write_verified_python(path: Path, content: str, *, verify_symbols: bool = True) -> str:
    """Valida via compile()/symtable antes de gravar; retorna status legível."""
    if verify_symbols:
        verify_module_symbols(content, str(path))
    else:
        compile(content, str(path), "exec")

    rel = path.relative_to(ROOT).as_posix()
    if path.exists():
        old = path.read_text(encoding="utf-8")
        if old == content:
            return f"No changes needed -> {rel} ({len(content.splitlines())} LOC)"
        old_loc = len(old.splitlines())
        path.write_text(content, encoding="utf-8")
        return f"Updated -> {rel} ({old_loc} LOC -> {len(content.splitlines())} LOC)"

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return f"Created -> {rel} ({len(content.splitlines())} LOC)"


def scan_consumers(target: Path) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Mapeia todos os imports diretos e acessos `modulo.<attr>` em src/, frontend/ e tests/."""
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