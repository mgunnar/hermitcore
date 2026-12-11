"""Script 59: Extrai presentation_models.py e presentation_chapters.py via AST pura (idempotente)."""

from __future__ import annotations

import ast
import builtins
import json
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTING_DIR = ROOT / "src" / "hermitcore" / "reporting"
TARGET = REPORTING_DIR / "presentation.py"
MODELS_PATH = REPORTING_DIR / "presentation_models.py"
CHAPTERS_PATH = REPORTING_DIR / "presentation_chapters.py"
HISTORY_FILE = ROOT / "scripts" / ".refactor_history.json"

BUILTINS_SET = set(dir(builtins))

MODEL_SYMBOL_NAMES = {
    "VALID_REPORT_VIEWS",
    "KpiCard",
    "ChartSpec",
    "PresentationBlock",
    "ReportChapter",
    "AuditReportDocument",
    "_SEV_COLORS",
    "_read_json_safe",
    "_anon",
}

CHAPTER_FN_NAMES = (
    "append_executive_summary_chapter",
    "append_inventory_chapter",
    "append_architecture_chapter",
    "append_dimensions_chapter",
    "append_findings_chapter",
    "append_roadmap_chapter",
    "append_coverage_chapter",
    "append_history_chapter",
)


def _find_section_headers(lines: list[str], start: int, end: int) -> list[tuple[int, str]]:
    headers: list[tuple[int, str]] = []
    i = start
    while i <= end - 2:
        l1 = lines[i - 1].strip()
        l2 = lines[i].strip()
        l3 = lines[i + 1].strip()
        if l1.startswith("# ---") and l3.startswith("# ---") and l2.startswith("#"):
            headers.append((i, l2.lstrip("#").strip()))
            i += 3
            continue
        i += 1
    return headers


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


def _expr_loads(node: ast.AST | None, bound: set[str]) -> set[str]:
    if node is None:
        return set()
    loads: set[str] = set()

    def _visit(n: ast.AST, cur_bound: set[str]) -> None:
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Load) and n.id not in cur_bound:
                loads.add(n.id)
            return
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            comp_bound = set(cur_bound)
            for gen in n.generators:
                _visit(gen.iter, comp_bound)
                comp_bound |= _target_names(gen.target)
                for cond in gen.ifs:
                    _visit(cond, comp_bound)
            _visit(n.elt, comp_bound)
            return
        if isinstance(n, ast.DictComp):
            comp_bound = set(cur_bound)
            for gen in n.generators:
                _visit(gen.iter, comp_bound)
                comp_bound |= _target_names(gen.target)
                for cond in gen.ifs:
                    _visit(cond, comp_bound)
            _visit(n.key, comp_bound)
            _visit(n.value, comp_bound)
            return
        if isinstance(n, ast.Lambda):
            l_bound = cur_bound | _fn_arg_names(n.args)
            for d in n.args.defaults + [x for x in n.args.kw_defaults if x is not None]:
                _visit(d, cur_bound)
            _visit(n.body, l_bound)
            return
        for child in ast.iter_child_nodes(n):
            _visit(child, cur_bound)

    _visit(node, bound)
    return loads


def _collect_scope_assigned(stmts: list[ast.stmt]) -> set[str]:
    """Coleta nomes atribuídos no escopo atual (sem vazar alvos de comprehensions/nested defs)."""
    assigned: set[str] = set()

    def _collect_walrus(expr: ast.AST | None) -> None:
        if expr is None:
            return
        for node in ast.walk(expr):
            if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                assigned.add(node.target.id)

    def _walk_stmts(body: list[ast.stmt]) -> None:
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
                _walk_stmts(st.body)
                _walk_stmts(st.orelse)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    _collect_walrus(item.context_expr)
                    if item.optional_vars is not None:
                        assigned.update(_target_names(item.optional_vars))
                _walk_stmts(st.body)
            elif isinstance(st, (ast.If, ast.While)):
                _collect_walrus(st.test)
                _walk_stmts(st.body)
                _walk_stmts(st.orelse)
            elif isinstance(st, ast.Try) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar)):
                _walk_stmts(st.body)
                for h in st.handlers:
                    if h.name:
                        assigned.add(h.name)
                    _walk_stmts(h.body)
                _walk_stmts(st.orelse)
                _walk_stmts(st.finalbody)
            elif isinstance(st, ast.Import):
                for alias in st.names:
                    assigned.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(st, ast.ImportFrom):
                for alias in st.names:
                    if alias.name != "*":
                        assigned.add(alias.asname or alias.name)
            else:
                _collect_walrus(st)

    _walk_stmts(stmts)
    return assigned


def _analyze_block_ast(code_str: str) -> tuple[set[str], set[str], set[str]]:
    """Retorna (read_before_bound, all_assigned, definitely_bound) para um bloco de statements."""
    tree = ast.parse(code_str, filename="<block>")
    all_assigned = _collect_scope_assigned(tree.body)
    read_before_bound: set[str] = set()

    def _scan_stmts(stmts: list[ast.stmt], incoming_bound: set[str]) -> set[str]:
        cur_bound = set(incoming_bound)
        for st in stmts:
            if isinstance(st, ast.Assign):
                read_before_bound.update(_expr_loads(st.value, cur_bound))
                for t in st.targets:
                    if isinstance(t, (ast.Subscript, ast.Attribute)):
                        read_before_bound.update(_expr_loads(t.value, cur_bound))
                        if isinstance(t, ast.Subscript):
                            read_before_bound.update(_expr_loads(t.slice, cur_bound))
                    else:
                        cur_bound |= _target_names(t)
            elif isinstance(st, ast.AnnAssign):
                if st.value is not None:
                    read_before_bound.update(_expr_loads(st.value, cur_bound))
                    cur_bound |= _target_names(st.target)
            elif isinstance(st, ast.AugAssign):
                read_before_bound.update(_expr_loads(st.target, cur_bound))
                read_before_bound.update(_expr_loads(st.value, cur_bound))
                cur_bound |= _target_names(st.target)
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                read_before_bound.update(_expr_loads(st.iter, cur_bound))
                body_bound = cur_bound | _target_names(st.target)
                _scan_stmts(st.body, body_bound)
                _scan_stmts(st.orelse, cur_bound)
            elif isinstance(st, ast.If):
                read_before_bound.update(_expr_loads(st.test, cur_bound))
                b_true = _scan_stmts(st.body, cur_bound)
                if st.orelse:
                    b_false = _scan_stmts(st.orelse, cur_bound)
                    cur_bound |= b_true & b_false
            elif isinstance(st, ast.While):
                read_before_bound.update(_expr_loads(st.test, cur_bound))
                _scan_stmts(st.body, cur_bound)
                _scan_stmts(st.orelse, cur_bound)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                w_bound = set(cur_bound)
                for item in st.items:
                    read_before_bound.update(_expr_loads(item.context_expr, w_bound))
                    if item.optional_vars is not None:
                        w_bound |= _target_names(item.optional_vars)
                cur_bound |= _scan_stmts(st.body, w_bound)
            elif isinstance(st, ast.Try) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar)):
                _scan_stmts(st.body, cur_bound)
                for h in st.handlers:
                    if h.type is not None:
                        read_before_bound.update(_expr_loads(h.type, cur_bound))
                    h_bound = set(cur_bound)
                    if h.name:
                        h_bound.add(h.name)
                    _scan_stmts(h.body, h_bound)
                _scan_stmts(st.orelse, cur_bound)
                cur_bound |= _scan_stmts(st.finalbody, cur_bound)
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in st.decorator_list:
                    read_before_bound.update(_expr_loads(d, cur_bound))
                for d in st.args.defaults + [x for x in st.args.kw_defaults if x is not None]:
                    read_before_bound.update(_expr_loads(d, cur_bound))
                cur_bound.add(st.name)
                fn_bound = cur_bound | _fn_arg_names(st.args) | _collect_scope_assigned(st.body)
                _scan_stmts(st.body, fn_bound)
            else:
                read_before_bound.update(_expr_loads(st, cur_bound))
        return cur_bound

    definitely_bound = _scan_stmts(tree.body, set())
    return read_before_bound, all_assigned, definitely_bound


def _collect_module_external_refs(code_str: str) -> set[str]:
    """Coleta referências externas em definições top-level (funções, classes e anotações)."""
    tree = ast.parse(code_str, filename="<module>")
    top_defined = _collect_scope_assigned(tree.body)
    refs: set[str] = set()

    for st in tree.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in st.decorator_list:
                refs |= _expr_loads(d, top_defined)
            for d in st.args.defaults + [x for x in st.args.kw_defaults if x is not None]:
                refs |= _expr_loads(d, top_defined)
            for arg in st.args.posonlyargs + st.args.args + st.args.kwonlyargs:
                refs |= _expr_loads(arg.annotation, top_defined)
            refs |= _expr_loads(st.returns, top_defined)
            fn_bound = top_defined | _fn_arg_names(st.args)
            body_reads, _, _ = _analyze_block_ast(
                "\n".join(ast.unparse(s) for s in st.body) if st.body else "pass"
            )
            refs |= body_reads - fn_bound
        elif isinstance(st, ast.ClassDef):
            for d in st.decorator_list:
                refs |= _expr_loads(d, top_defined)
            for b in st.bases:
                refs |= _expr_loads(b, top_defined)
            for item in st.body:
                if isinstance(item, ast.AnnAssign):
                    refs |= _expr_loads(item.annotation, top_defined)
                    refs |= _expr_loads(item.value, top_defined)
                elif isinstance(item, ast.Assign):
                    refs |= _expr_loads(item.value, top_defined)
        else:
            refs |= _expr_loads(st, top_defined)

    return refs - BUILTINS_SET


def _verify_module_symbols(code: str, filename: str) -> None:
    """Compila e garante que nenhum global referenciado em funções ficou indefinido."""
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


def _extract_source_slice(lines: list[str], node: ast.AST) -> str:
    start = node.lineno
    end = node.end_lineno or start
    decorators = getattr(node, "decorator_list", None) or []
    if decorators:
        start = min(start, min(d.lineno for d in decorators))
    return "\n".join(lines[start - 1 : end])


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


def _prune_empty_wave6_snapshot() -> None:
    if not HISTORY_FILE.exists():
        return
    data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    if not isinstance(data, list) or len(data) < 2:
        return
    last, prev = data[-1], data[-2]
    if (
        last.get("label") == "Onda 6 - presentation.py modularizado"
        and last.get("summary") == prev.get("summary")
    ):
        data.pop()
        HISTORY_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Cleaned -> snapshot duplicado/vazio removido de {HISTORY_FILE.relative_to(ROOT)}")


def main() -> None:
    _prune_empty_wave6_snapshot()

    src = TARGET.read_text(encoding="utf-8")
    if (
        MODELS_PATH.exists()
        and CHAPTERS_PATH.exists()
        and "presentation_chapters" in src
        and "presentation_models" in src
    ):
        for p in (MODELS_PATH, CHAPTERS_PATH, TARGET):
            _verify_module_symbols(p.read_text(encoding="utf-8"), str(p))
        print("No changes needed -> presentation_models.py, presentation_chapters.py e presentation.py já validados.")
        return

    lines = src.splitlines()
    tree = ast.parse(src, filename=str(TARGET))
    old_loc = len(lines)

    import_nodes: list[ast.Import | ast.ImportFrom] = [
        n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
    ]
    module_doc = ast.get_docstring(tree)

    # 1. Monta presentation_models.py
    model_chunks: list[str] = []
    for node in tree.body:
        node_name: str | None = None
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            node_name = node.name
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            node_name = node.targets[0].id
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            node_name = node.target.id
        if node_name in MODEL_SYMBOL_NAMES:
            model_chunks.append(_extract_source_slice(lines, node))

    models_body = "\n\n\n".join(model_chunks)
    models_refs = _collect_module_external_refs(models_body) | {
        "dataclass",
        "field",
        "Path",
        "Any",
        "json",
        "anonymize_path_str",
    }
    models_imports = _select_imports_for_symbols(import_nodes, models_refs)
    models_src = (
        '"""Modelos de apresentação e utilitários compartilhados dos relatórios."""\n\n'
        "from __future__ import annotations\n\n"
        + "\n".join(models_imports)
        + "\n\n\n"
        + models_body
        + "\n"
    )

    # 2. Fatia build_presentation_from_data em Preâmbulo + 8 capítulos via AST pura
    build_fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build_presentation_from_data"
    )
    fn_start = build_fn.lineno
    fn_end = build_fn.end_lineno or fn_start
    headers = _find_section_headers(lines, fn_start, fn_end)
    if len(headers) != len(CHAPTER_FN_NAMES):
        raise RuntimeError(
            f"Esperados {len(CHAPTER_FN_NAMES)} capítulos demarcados com '# ---', encontrados {len(headers)}."
        )

    base_indent = " " * build_fn.body[0].col_offset
    first_header_line = headers[0][0]
    preamble_stmts = [st for st in build_fn.body if st.lineno < first_header_line]
    preamble_start = build_fn.body[0].lineno
    preamble_end = preamble_stmts[-1].end_lineno or preamble_stmts[-1].lineno
    preamble_raw = _strip_base_indent(lines[preamble_start - 1 : preamble_end], base_indent)

    param_names = _fn_arg_names(build_fn.args)
    _, preamble_locals, _ = _analyze_block_ast(preamble_raw)

    chapters_meta: list[dict] = []
    trailing_return_line = "return doc"
    for idx, (hline, title) in enumerate(headers):
        next_limit = headers[idx + 1][0] - 1 if idx + 1 < len(headers) else fn_end
        sec_stmts = [st for st in build_fn.body if hline <= st.lineno <= next_limit]
        if idx == len(headers) - 1 and sec_stmts and isinstance(sec_stmts[-1], ast.Return):
            ret_stmt = sec_stmts.pop()
            trailing_return_line = _strip_base_indent(
                lines[ret_stmt.lineno - 1 : (ret_stmt.end_lineno or ret_stmt.lineno)],
                base_indent,
            ).strip()
        if not sec_stmts:
            raise RuntimeError(f"Capítulo {idx + 1} ({title}) sem statements.")
        s_start = sec_stmts[0].lineno
        s_end = sec_stmts[-1].end_lineno or s_start
        code = _strip_base_indent(lines[s_start - 1 : s_end], base_indent)
        read_before, assigned_locals, def_bound = _analyze_block_ast(code)
        chapters_meta.append(
            {
                "fn_name": CHAPTER_FN_NAMES[idx],
                "title": title,
                "code": code,
                "read_before": read_before,
                "assigned_locals": assigned_locals,
                "def_bound": def_bound,
            }
        )

    # Calcula inputs e outputs reais ao longo do pipeline de capítulos
    available = param_names | preamble_locals
    for meta in chapters_meta:
        needed_from_outer = meta["read_before"] & available
        ordered_inputs = (["doc"] if "doc" in needed_from_outer else []) + sorted(
            needed_from_outer - {"doc"}
        )
        meta["inputs"] = ordered_inputs
        available = available | meta["assigned_locals"]

    for idx, meta in enumerate(chapters_meta):
        future_inputs: set[str] = set()
        for later in chapters_meta[idx + 1 :]:
            future_inputs.update(later["inputs"])
        outputs = sorted((meta["assigned_locals"] & future_inputs) - set(meta["inputs"]))
        meta["outputs"] = outputs

    # Monta presentation_chapters.py
    all_chapter_globals: set[str] = set()
    chapter_fn_blocks: list[str] = []

    print("=== Pre-flight de Contratos dos Capítulos (AST pura) ===")
    for meta in chapters_meta:
        fn_name = meta["fn_name"]
        inputs: list[str] = meta["inputs"]
        outputs: list[str] = meta["outputs"]
        code: str = meta["code"]
        def_bound: set[str] = meta["def_bound"]

        # Globais realmente externos (exclui inputs, builtins e locais atribuídos no capítulo)
        all_chapter_globals |= (
            meta["read_before"] - set(inputs) - meta["assigned_locals"] - BUILTINS_SET
        )

        typed_params = [
            "doc: AuditReportDocument" if p == "doc" else f"{p}: Any" for p in inputs
        ]
        sig_params = ",\n    ".join(typed_params)
        ret_ann = "Any" if outputs else "None"

        pre_inits = [f"{out_var}: Any = None" for out_var in outputs if out_var not in def_bound]
        body_parts: list[str] = [f'"""{meta["title"]}."""']
        body_parts.extend(pre_inits)
        body_parts.append(code)
        if len(outputs) == 1:
            body_parts.append(f"return {outputs[0]}")
        elif len(outputs) > 1:
            body_parts.append(f"return ({', '.join(outputs)})")

        fn_block = (
            f"def {fn_name}(\n"
            f"    *,\n"
            f"    {sig_params},\n"
            f") -> {ret_ann}:\n"
            + _indent_block("\n".join(body_parts), "    ")
        )
        chapter_fn_blocks.append(fn_block)
        print(
            f"  {fn_name:36s} | in({len(inputs):2d}): {', '.join(inputs)} "
            f"| out: {', '.join(outputs) or '-'}"
        )

    chapter_ext_imports = _select_imports_for_symbols(
        import_nodes,
        (all_chapter_globals | {"Any"}) - MODEL_SYMBOL_NAMES,
    )
    used_model_imports = sorted((all_chapter_globals | {"AuditReportDocument"}) & MODEL_SYMBOL_NAMES)

    chapters_src = (
        '"""Builders modulares por capítulo do documento de apresentação."""\n\n'
        "from __future__ import annotations\n\n"
        + "\n".join(chapter_ext_imports)
        + "\nfrom hermitcore.reporting.presentation_models import (\n"
        + "".join(f"    {sym},\n" for sym in used_model_imports)
        + ")\n\n\n"
        + "\n\n\n".join(chapter_fn_blocks)
        + "\n"
    )

    # 3. Reconstrói presentation.py preservando assinatura, re-exports e builders auxiliares
    header_end_line = build_fn.body[0].lineno - 1
    build_fn_header = "\n".join(lines[build_fn.lineno - 1 : header_end_line])

    call_lines: list[str] = []
    for meta in chapters_meta:
        fn_name = meta["fn_name"]
        inputs = meta["inputs"]
        outputs = meta["outputs"]
        kw_args = ", ".join(f"{p}={p}" for p in inputs)
        call_expr = f"{fn_name}({kw_args})"
        if len(outputs) == 1:
            call_lines.append(f"{outputs[0]} = {call_expr}")
        elif len(outputs) > 1:
            call_lines.append(f"{', '.join(outputs)} = {call_expr}")
        else:
            call_lines.append(call_expr)

    new_build_fn = (
        build_fn_header
        + "\n"
        + _indent_block(preamble_raw, "    ")
        + "\n\n"
        + _indent_block("\n".join(call_lines) + "\n\n" + trailing_return_line, "    ")
    )

    tail_fns = [
        _extract_source_slice(lines, n)
        for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and n.name in {"build_presentation_from_result", "build_presentation_from_audit_dir"}
    ]

    facade_body = new_build_fn + "\n\n\n" + "\n\n\n".join(tail_fns)
    facade_refs = _collect_module_external_refs(facade_body) | {
        "Path",
        "Any",
        "AuditConfig",
        "AuditResult",
    }
    facade_imports = _select_imports_for_symbols(
        import_nodes,
        facade_refs - MODEL_SYMBOL_NAMES,
    )

    reexport_names = sorted(MODEL_SYMBOL_NAMES)
    doc_prefix = f'"""{module_doc}"""\n\n' if module_doc else ""

    facade_src = (
        doc_prefix
        + "from __future__ import annotations\n\n"
        + "\n".join(facade_imports)
        + "\nfrom hermitcore.reporting.presentation_chapters import (\n"
        + "".join(f"    {name},\n" for name in CHAPTER_FN_NAMES)
        + ")\n"
        + "from hermitcore.reporting.presentation_models import (\n"
        + "".join(f"    {sym},\n" for sym in reexport_names)
        + ")\n\n"
        + "__all__ = [\n"
        + "".join(
            f'    "{sym}",\n'
            for sym in (
                "VALID_REPORT_VIEWS",
                "KpiCard",
                "ChartSpec",
                "PresentationBlock",
                "ReportChapter",
                "AuditReportDocument",
                "build_presentation_from_data",
                "build_presentation_from_result",
                "build_presentation_from_audit_dir",
            )
        )
        + "]\n\n\n"
        + facade_body
        + "\n"
    )

    # 4. Gate pré-gravação: compile() + symtable unresolved check nos 3 arquivos
    _verify_module_symbols(models_src, str(MODELS_PATH))
    _verify_module_symbols(chapters_src, str(CHAPTERS_PATH))
    _verify_module_symbols(facade_src, str(TARGET))

    MODELS_PATH.write_text(models_src, encoding="utf-8")
    CHAPTERS_PATH.write_text(chapters_src, encoding="utf-8")
    TARGET.write_text(facade_src, encoding="utf-8")

    print("\n=== Extração Onda 6 concluída e verificada (AST + compile + symtable) ===")
    print(f"  Created -> {MODELS_PATH.relative_to(ROOT)} ({len(models_src.splitlines())} LOC)")
    print(f"  Created -> {CHAPTERS_PATH.relative_to(ROOT)} ({len(chapters_src.splitlines())} LOC)")
    print(
        f"  Updated -> {TARGET.relative_to(ROOT)} "
        f"({old_loc} LOC -> {len(facade_src.splitlines())} LOC)"
    )


if __name__ == "__main__":
    main()