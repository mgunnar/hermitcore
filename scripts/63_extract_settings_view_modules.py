"""Script 63: Extrai submódulos de settings_view.py via AST + promoção segura de closures (idempotente)."""

from __future__ import annotations

import ast
import builtins
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VIEWS_DIR = ROOT / "frontend" / "flet_app" / "views"
TARGET = VIEWS_DIR / "settings_view.py"

PREFS_PATH = VIEWS_DIR / "settings_prefs_tab.py"
RULES_PATH = VIEWS_DIR / "settings_rules_tab.py"
PLUGINS_PATH = VIEWS_DIR / "settings_plugins_tab.py"
KB_PATH = VIEWS_DIR / "settings_kb_tab.py"

BUILTINS_SET = set(dir(builtins))
HOIST_MIN_LOC = 35


def _loc(node: ast.AST) -> int:
    start = getattr(node, "lineno", 0) or 0
    end = getattr(node, "end_lineno", start) or start
    return max(1, end - start + 1)


def _strip_base_indent(raw_lines: list[str], base_indent: str) -> str:
    return "\n".join(
        ln[len(base_indent) :] if ln.startswith(base_indent) else ln for ln in raw_lines
    )


def _indent_block(code: str, prefix: str = "    ") -> str:
    return "\n".join((prefix + ln) if ln.strip() else "" for ln in code.splitlines())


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
                for arg in st.args.posonlyargs + st.args.args + st.args.kwonlyargs:
                    _visit_expr(arg.annotation, cur_bound)
                _visit_expr(st.returns, cur_bound)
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
    headers: list[tuple[int, str]] = []
    i = start
    while i <= end - 2:
        l1 = lines[i - 1].strip()
        l2 = lines[i].strip()
        l3 = lines[i + 1].strip()
        if (l1.startswith("# ===") and l3.startswith("# ===")) and l2.startswith("#"):
            headers.append((i, l2.lstrip("#").strip()))
            i += 3
            continue
        i += 1
    return headers


def _verify_module_symbols(code: str, filename: str) -> None:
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
        for child in table.get_children():
            _check_table(child, bound)

    for child in mod_st.get_children():
        _check_table(child, set())

    if unresolved:
        details = ", ".join(f"{scope}:{name}" for scope, name in sorted(set(unresolved)))
        raise RuntimeError(f"Símbolos não resolvidos em {filename}: {details}")


def _select_imports_for_symbols(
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


def _hoist_large_nested_functions(
    body_code: str,
    tab_params: set[str],
    min_loc: int = HOIST_MIN_LOC,
) -> tuple[list[str], str, list[str]]:
    """Promove closures top-level >= min_loc (sem nonlocal externo) deixando delegados de 2 linhas."""
    tree = ast.parse(body_code, filename="<tab_body>")
    body_lines = body_code.splitlines()
    tab_scope_vars = tab_params | _collect_scope_assigned(tree.body)

    hoisted_blocks: list[str] = []
    hoisted_names: list[str] = []
    edits: list[tuple[int, int, str]] = []

    for st in tree.body:
        if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if _loc(st) < min_loc:
            continue
        if st.decorator_list or st.args.vararg is not None or st.args.kwarg is not None:
            continue
        if not st.body or st.body[0].lineno <= st.lineno:
            continue

        # Verifica se existe nonlocal alcançando variável fora de `st`
        own_nonlocals: set[str] = set()
        for sub in ast.walk(st):
            if isinstance(sub, ast.Nonlocal):
                own_nonlocals.update(sub.names)
        fn_locals = _collect_scope_assigned(st.body) - own_nonlocals
        fn_params = _fn_arg_names(st.args)
        outer_nonlocals = own_nonlocals - (fn_locals | fn_params)
        if outer_nonlocals:
            continue

        # Coleta variáveis do escopo da aba capturadas por `st` (e suas sub-closures)
        fn_bound = fn_params | fn_locals
        fn_ext_reads = _collect_all_loads_in_stmts(st.body, fn_bound)
        captured = sorted((fn_ext_reads & tab_scope_vars) - fn_params)

        impl_name = f"{st.name}_impl"
        is_async = isinstance(st, ast.AsyncFunctionDef)
        def_kw = "async def" if is_async else "def"
        await_kw = "await " if is_async else ""

        # Monta assinatura do _impl (todos os parâmetros originais sem defaults + capturados kw-only)
        impl_sig_parts: list[str] = []
        for a in st.args.posonlyargs:
            impl_sig_parts.append(a.arg)
        if st.args.posonlyargs:
            impl_sig_parts.append("/")
        for a in st.args.args:
            impl_sig_parts.append(a.arg)

        kwonly_names = [a.arg for a in st.args.kwonlyargs]
        all_kwonly = kwonly_names + captured
        if all_kwonly:
            impl_sig_parts.append("*")
            for k in all_kwonly:
                impl_sig_parts.append(f"{k}: Any")

        # Corpo da função promovida
        fn_body_start = st.body[0].lineno
        fn_body_end = st.end_lineno or fn_body_start
        inner_indent = " " * st.body[0].col_offset
        inner_body = _strip_base_indent(body_lines[fn_body_start - 1 : fn_body_end], inner_indent)

        impl_block = (
            f"{def_kw} {impl_name}(\n"
            + "".join(f"    {part},\n" for part in impl_sig_parts)
            + ") -> Any:\n"
            + _indent_block(inner_body, "    ")
        )
        hoisted_blocks.append(impl_block)
        hoisted_names.append(impl_name)

        # Monta delegado de 2 linhas preservando assinatura e defaults exatos
        orig_header = "\n".join(body_lines[st.lineno - 1 : fn_body_start - 1])
        call_args: list[str] = [a.arg for a in st.args.posonlyargs] + [a.arg for a in st.args.args]
        call_args.extend(f"{k}={k}" for k in kwonly_names)
        call_args.extend(f"{c}={c}" for c in captured)
        delegate_block = (
            f"{orig_header}\n"
            f"    return {await_kw}{impl_name}({', '.join(call_args)})"
        )
        edits.append((st.lineno, fn_body_end, delegate_block))

    if not edits:
        return [], body_code, []

    out_lines = list(body_lines)
    for start_ln, end_ln, replacement in sorted(edits, key=lambda x: x[0], reverse=True):
        out_lines[start_ln - 1 : end_ln] = replacement.splitlines()

    return hoisted_blocks, "\n".join(out_lines), hoisted_names


def _render_submodule(
    *,
    docstring: str,
    import_nodes: list[ast.Import | ast.ImportFrom],
    valid_sevs_line: str,
    top_blocks: list[str],
) -> str:
    body_text = "\n\n\n".join(top_blocks)
    mod_tree = ast.parse(body_text, filename="<submod>")
    defined_top = _collect_scope_assigned(mod_tree.body)
    ext_reads = _collect_all_loads_in_stmts(mod_tree.body, defined_top) - BUILTINS_SET

    needs_valid_sevs = "_VALID_SEVS" in ext_reads
    imports = _select_imports_for_symbols(
        import_nodes,
        (ext_reads | {"Any", "Callable", "ft", "AuditAppState"}) - {"_VALID_SEVS"},
    )

    parts: list[str] = [f'"""{docstring}"""', "", "from __future__ import annotations", ""]
    parts.extend(imports)
    if needs_valid_sevs:
        parts.extend(["", valid_sevs_line])
    parts.extend(["", "", body_text, ""])
    return "\n".join(parts)


def main() -> None:
    src = TARGET.read_text(encoding="utf-8")
    if (
        PREFS_PATH.exists()
        and RULES_PATH.exists()
        and PLUGINS_PATH.exists()
        and KB_PATH.exists()
        and "settings_prefs_tab" in src
        and "settings_rules_tab" in src
    ):
        for p in (PREFS_PATH, RULES_PATH, PLUGINS_PATH, KB_PATH, TARGET):
            _verify_module_symbols(p.read_text(encoding="utf-8"), str(p))
        print("No changes needed -> submódulos de settings_view e fachada já validados.")
        return

    lines = src.splitlines()
    old_loc = len(lines)
    tree = ast.parse(src, filename=str(TARGET))
    module_doc = ast.get_docstring(tree)

    import_nodes: list[ast.Import | ast.ImportFrom] = [
        n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
    ]
    valid_sevs_node = next(
        n
        for n in tree.body
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id == "_VALID_SEVS"
    )
    valid_sevs_line = "\n".join(
        lines[valid_sevs_node.lineno - 1 : (valid_sevs_node.end_lineno or valid_sevs_node.lineno)]
    )

    fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build_settings_view"
    )
    fn_start, fn_end = fn.lineno, fn.end_lineno or fn.lineno
    base_indent = " " * fn.body[0].col_offset

    headers = _find_banner_headers(lines, fn_start, fn_end)
    if len(headers) != 5:
        raise RuntimeError(f"Esperadas 5 seções demarcadas com '# ===', encontradas {len(headers)}.")

    # Localiza o início da montagem final de abas (`tab_bodies = ...`) dentro da seção 5
    tab_bodies_stmt = next(
        (
            st
            for st in fn.body
            if (
                isinstance(st, ast.AnnAssign)
                and isinstance(st.target, ast.Name)
                and st.target.id == "tab_bodies"
            )
            or (
                isinstance(st, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "tab_bodies" for t in st.targets)
            )
        ),
        None,
    )
    if tab_bodies_stmt is None:
        raise RuntimeError("Statement 'tab_bodies = ...' não encontrado em build_settings_view.")

    def _slice_stmts(s_line: int, e_line: int) -> str:
        stmts = [st for st in fn.body if s_line <= st.lineno <= e_line]
        if not stmts:
            raise RuntimeError(f"Faixa L{s_line}..L{e_line} sem statements.")
        a = stmts[0].lineno
        b = stmts[-1].end_lineno or stmts[-1].lineno
        return _strip_base_indent(lines[a - 1 : b], base_indent)

    preamble_code = _slice_stmts(fn.body[0].lineno, headers[0][0] - 1)
    sec1_code = _slice_stmts(headers[0][0], headers[1][0] - 1)
    sec2_code = _slice_stmts(headers[1][0], headers[2][0] - 1)
    sec3_code = _slice_stmts(headers[2][0], headers[3][0] - 1)
    sec4_code = _slice_stmts(headers[3][0], headers[4][0] - 1)
    sec5_code = _slice_stmts(headers[4][0], tab_bodies_stmt.lineno - 1)
    tail_code = _slice_stmts(tab_bodies_stmt.lineno, fn_end)

    # 1. settings_prefs_tab.py
    prefs_hoisted, prefs_body, prefs_hnames = _hoist_large_nested_functions(
        sec1_code,
        {"page", "state", "file_picker", "on_theme_changed", "p", "save_feedback", "_reload_rules_list"},
    )
    prefs_builder = (
        "def build_general_prefs_tab(\n"
        "    *,\n"
        "    page: ft.Page,\n"
        "    state: AuditAppState,\n"
        "    file_picker: ft.FilePicker,\n"
        "    on_theme_changed: Callable[[str], None],\n"
        "    p: Any,\n"
        "    save_feedback: ft.Text,\n"
        "    _reload_rules_list: Callable[[], None],\n"
        ") -> tuple[ft.Control, dict[str, str]]:\n"
        '    """Aba Geral, Caminhos Persistidos e Configuração Unificada (JSON)."""\n'
        + _indent_block(prefs_body, "    ")
        + "\n    return tab_prefs, qt_labels"
    )
    prefs_src = _render_submodule(
        docstring="Aba de preferências gerais, tema, caminhos persistidos e import/export JSON.",
        import_nodes=import_nodes,
        valid_sevs_line=valid_sevs_line,
        top_blocks=[*prefs_hoisted, prefs_builder],
    )

    # 2. settings_rules_tab.py
    rules_hoisted, rules_body, rules_hnames = _hoist_large_nested_functions(
        sec2_code,
        {"page", "state", "p"},
    )
    rules_builder = (
        "def build_rules_editor_tab(\n"
        "    *,\n"
        "    page: ft.Page,\n"
        "    state: AuditAppState,\n"
        "    p: Any,\n"
        ") -> tuple[ft.Control, Callable[[], None]]:\n"
        '    """Aba do Editor Seguro de Regras e Regras Customizadas."""\n'
        + _indent_block(rules_body, "    ")
        + "\n    return tab_rules, _reload_rules_list"
    )
    rules_src = _render_submodule(
        docstring="Aba do editor seguro de regras nativas e customizadas.",
        import_nodes=import_nodes,
        valid_sevs_line=valid_sevs_line,
        top_blocks=[*rules_hoisted, rules_builder],
    )

    # 3. settings_plugins_tab.py (Plugins + Ambiente & Catálogo)
    plugins_hoisted, plugins_body, plugins_hnames = _hoist_large_nested_functions(
        sec3_code,
        {"page", "state", "p", "qt_labels"},
    )
    plugins_builder = (
        "def build_plugins_tab(\n"
        "    *,\n"
        "    page: ft.Page,\n"
        "    state: AuditAppState,\n"
        "    p: Any,\n"
        "    qt_labels: dict[str, str],\n"
        ") -> ft.Control:\n"
        '    """Aba de Plugins e Detecção Automática de Linguagens."""\n'
        + _indent_block(plugins_body, "    ")
        + "\n    return tab_plugins"
    )
    env_builder = (
        "def build_env_tab(*, state: AuditAppState) -> ft.Control:\n"
        '    """Aba de Ambiente e Catálogo."""\n'
        + _indent_block(sec4_code, "    ")
        + "\n    return tab_env"
    )
    plugins_src = _render_submodule(
        docstring="Abas de plugins/linguagens e informações de ambiente/catálogo.",
        import_nodes=import_nodes,
        valid_sevs_line=valid_sevs_line,
        top_blocks=[*plugins_hoisted, plugins_builder, env_builder],
    )

    # 4. settings_kb_tab.py
    kb_hoisted, kb_body, kb_hnames = _hoist_large_nested_functions(
        sec5_code,
        {"page", "state", "file_picker", "p"},
    )
    kb_builder = (
        "def build_kb_sources_tab(\n"
        "    *,\n"
        "    page: ft.Page,\n"
        "    state: AuditAppState,\n"
        "    file_picker: ft.FilePicker,\n"
        "    p: Any,\n"
        ") -> ft.Control:\n"
        '    """Aba de Fontes de Conhecimento (Knowledge Base Update Manager)."""\n'
        + _indent_block(kb_body, "    ")
        + "\n    return tab_kb_sources"
    )
    kb_src = _render_submodule(
        docstring="Aba de gestão de fontes de conhecimento (Knowledge Base Update Manager).",
        import_nodes=import_nodes,
        valid_sevs_line=valid_sevs_line,
        top_blocks=[*kb_hoisted, kb_builder],
    )

    # 5. Fachada settings_view.py (preserva assinatura exata e _VALID_SEVS)
    fn_header = "\n".join(lines[fn.lineno - 1 : fn.body[0].lineno - 1])
    orchestration = "\n".join(
        [
            preamble_code,
            "",
            "tab_rules, _reload_rules_list = build_rules_editor_tab(",
            "    page=page,",
            "    state=state,",
            "    p=p,",
            ")",
            "tab_prefs, qt_labels = build_general_prefs_tab(",
            "    page=page,",
            "    state=state,",
            "    file_picker=file_picker,",
            "    on_theme_changed=on_theme_changed,",
            "    p=p,",
            "    save_feedback=save_feedback,",
            "    _reload_rules_list=_reload_rules_list,",
            ")",
            "tab_plugins = build_plugins_tab(",
            "    page=page,",
            "    state=state,",
            "    p=p,",
            "    qt_labels=qt_labels,",
            ")",
            "tab_env = build_env_tab(state=state)",
            "tab_kb_sources = build_kb_sources_tab(",
            "    page=page,",
            "    state=state,",
            "    file_picker=file_picker,",
            "    p=p,",
            ")",
            "",
            tail_code,
        ]
    )
    new_build_fn = fn_header + "\n" + _indent_block(orchestration, "    ")
    facade_tree = ast.parse(new_build_fn, filename="<facade>")
    facade_ext = (
        _collect_all_loads_in_stmts(facade_tree.body, {"build_settings_view"})
        - BUILTINS_SET
        - {
            "build_general_prefs_tab",
            "build_rules_editor_tab",
            "build_plugins_tab",
            "build_env_tab",
            "build_kb_sources_tab",
        }
    )
    facade_imports = _select_imports_for_symbols(
        import_nodes,
        facade_ext | {"Callable", "ft", "AuditAppState", "palette", "icon"},
    )
    doc_prefix = f'"""{module_doc}"""\n\n' if module_doc else ""
    facade_src = (
        doc_prefix
        + "from __future__ import annotations\n\n"
        + "\n".join(facade_imports)
        + "\nfrom frontend.flet_app.views.settings_kb_tab import build_kb_sources_tab\n"
        + "from frontend.flet_app.views.settings_plugins_tab import build_env_tab, build_plugins_tab\n"
        + "from frontend.flet_app.views.settings_prefs_tab import build_general_prefs_tab\n"
        + "from frontend.flet_app.views.settings_rules_tab import build_rules_editor_tab\n\n"
        + valid_sevs_line
        + "\n\n__all__ = [\"build_settings_view\", \"_VALID_SEVS\"]\n\n\n"
        + new_build_fn
        + "\n"
    )

    # Gate pré-gravação: compile() + symtable em todos os 5 arquivos
    outputs = (
        (PREFS_PATH, prefs_src, prefs_hnames),
        (RULES_PATH, rules_src, rules_hnames),
        (PLUGINS_PATH, plugins_src, plugins_hnames),
        (KB_PATH, kb_src, kb_hnames),
        (TARGET, facade_src, []),
    )
    for path, content, _ in outputs:
        _verify_module_symbols(content, str(path))

    for path, content, _ in outputs:
        path.write_text(content, encoding="utf-8")

    print("=== Extração Onda 7 concluída e verificada (AST + compile + symtable) ===")
    for path, content, hnames in outputs:
        tag = f" | hoisted: {', '.join(hnames)}" if hnames else ""
        if path == TARGET:
            print(f"  Updated -> {path.relative_to(ROOT)} ({old_loc} LOC -> {len(content.splitlines())} LOC)")
        else:
            print(f"  Created -> {path.relative_to(ROOT)} ({len(content.splitlines())} LOC{tag})")


if __name__ == "__main__":
    main()