"""Script 57: Extrai presentation_models.py e presentation_chapters.py via AST + symtable (idempotente)."""

from __future__ import annotations

import ast
import builtins
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTING_DIR = ROOT / "src" / "hermitcore" / "reporting"
TARGET = REPORTING_DIR / "presentation.py"
MODELS_PATH = REPORTING_DIR / "presentation_models.py"
CHAPTERS_PATH = REPORTING_DIR / "presentation_chapters.py"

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
    stripped: list[str] = []
    for ln in raw_lines:
        if ln.startswith(base_indent):
            stripped.append(ln[len(base_indent) :])
        else:
            stripped.append(ln)
    return "\n".join(stripped)


def _indent_block(code: str, prefix: str = "    ") -> str:
    return "\n".join((prefix + ln) if ln.strip() else "" for ln in code.splitlines())


def _probe_symtable(code_str: str) -> tuple[set[str], set[str]]:
    """Retorna (external_refs, assigned_locals) via CPython symtable (incluindo genexprs)."""
    wrapped = "def _probe():\n" + _indent_block(code_str, "    ") + "\n"
    st = symtable.symtable(wrapped, "<probe>", "exec")
    fn_st = st.get_children()[0]

    assigned_locals = {
        s.get_name() for s in fn_st.get_symbols() if s.is_local() and s.is_assigned()
    }
    external_refs: set[str] = set()

    def _collect_refs(table: symtable.SymbolTable, bound_in_ancestors: set[str]) -> None:
        local_here = {
            s.get_name()
            for s in table.get_symbols()
            if s.is_local() and (s.is_assigned() or s.is_parameter() or s.is_imported())
        }
        all_bound = bound_in_ancestors | local_here
        for sym in table.get_symbols():
            name = sym.get_name()
            if sym.is_referenced() and name not in all_bound and not sym.is_imported():
                external_refs.add(name)
        for child in table.get_children():
            _collect_refs(child, all_bound)

    _collect_refs(fn_st, assigned_locals)
    return external_refs, assigned_locals


def _target_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
            names.add(child.id)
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
            l_bound = cur_bound | {
                a.arg for a in (n.args.posonlyargs + n.args.args + n.args.kwonlyargs)
            }
            if n.args.vararg:
                l_bound.add(n.args.vararg.arg)
            if n.args.kwarg:
                l_bound.add(n.args.kwarg.arg)
            for d in n.args.defaults + [x for x in n.args.kw_defaults if x is not None]:
                _visit(d, cur_bound)
            _visit(n.body, l_bound)
            return
        for child in ast.iter_child_nodes(n):
            _visit(child, cur_bound)

    _visit(node, bound)
    return loads


def _analyze_definite_binding(code_str: str) -> tuple[set[str], set[str]]:
    """Retorna (read_before_bound, definitely_bound) no nível superior do bloco."""
    tree = ast.parse(code_str, filename="<chapter>")
    def_bound: set[str] = set()
    read_before_bound: set[str] = set()

    def _scan_branch(stmts: list[ast.stmt], cur_bound: set[str]) -> None:
        local_bound = set(cur_bound)
        for st in stmts:
            if isinstance(st, ast.Assign):
                read_before_bound.update(_expr_loads(st.value, local_bound))
                for t in st.targets:
                    if isinstance(t, (ast.Subscript, ast.Attribute)):
                        read_before_bound.update(_expr_loads(t.value, local_bound))
                        if isinstance(t, ast.Subscript):
                            read_before_bound.update(_expr_loads(t.slice, local_bound))
                    else:
                        local_bound |= _target_names(t)
            elif isinstance(st, ast.AnnAssign):
                if st.value is not None:
                    read_before_bound.update(_expr_loads(st.value, local_bound))
                    local_bound |= _target_names(st.target)
            elif isinstance(st, ast.AugAssign):
                read_before_bound.update(_expr_loads(st.target, local_bound))
                read_before_bound.update(_expr_loads(st.value, local_bound))
                local_bound |= _target_names(st.target)
            elif isinstance(st, ast.For):
                read_before_bound.update(_expr_loads(st.iter, local_bound))
                b_bound = local_bound | _target_names(st.target)
                _scan_branch(st.body, b_bound)
                _scan_branch(st.orelse, local_bound)
            elif isinstance(st, ast.If):
                read_before_bound.update(_expr_loads(st.test, local_bound))
                _scan_branch(st.body, local_bound)
                _scan_branch(st.orelse, local_bound)
            elif isinstance(st, ast.While):
                read_before_bound.update(_expr_loads(st.test, local_bound))
                _scan_branch(st.body, local_bound)
                _scan_branch(st.orelse, local_bound)
            elif isinstance(st, ast.With):
                w_bound = set(local_bound)
                for item in st.items:
                    read_before_bound.update(_expr_loads(item.context_expr, w_bound))
                    if item.optional_vars is not None:
                        w_bound |= _target_names(item.optional_vars)
                _scan_branch(st.body, w_bound)
            elif isinstance(st, ast.Try):
                _scan_branch(st.body, local_bound)
                for h in st.handlers:
                    h_bound = set(local_bound)
                    if h.name:
                        h_bound.add(h.name)
                    _scan_branch(h.body, h_bound)
                _scan_branch(st.orelse, local_bound)
                _scan_branch(st.finalbody, local_bound)
            else:
                read_before_bound.update(_expr_loads(st, local_bound))

    for st in tree.body:
        if isinstance(st, ast.Assign):
            read_before_bound.update(_expr_loads(st.value, def_bound))
            for t in st.targets:
                if isinstance(t, (ast.Subscript, ast.Attribute)):
                    read_before_bound.update(_expr_loads(t.value, def_bound))
                    if isinstance(t, ast.Subscript):
                        read_before_bound.update(_expr_loads(t.slice, def_bound))
                else:
                    def_bound |= _target_names(t)
        elif isinstance(st, ast.AnnAssign):
            if st.value is not None:
                read_before_bound.update(_expr_loads(st.value, def_bound))
                def_bound |= _target_names(st.target)
        elif isinstance(st, ast.AugAssign):
            read_before_bound.update(_expr_loads(st.target, def_bound))
            read_before_bound.update(_expr_loads(st.value, def_bound))
            def_bound |= _target_names(st.target)
        else:
            _scan_branch([st], def_bound)

    return read_before_bound, def_bound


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
    # Inclui decoradores (@dataclass etc.)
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


def main() -> None:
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

    # 1. Coleta definições de modelos e utilitários base para presentation_models.py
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
    models_refs, _ = _probe_symtable(models_body)
    # Adiciona anotações usadas em dataclasses/signatures
    models_needed_imports = models_refs | {"dataclass", "field", "Path", "Any", "json", "anonymize_path_str"}
    models_imports = _select_imports_for_symbols(import_nodes, models_needed_imports)
    models_src = (
        '"""Modelos de apresentação e utilitários compartilhados dos relatórios."""\n\n'
        "from __future__ import annotations\n\n"
        + "\n".join(models_imports)
        + "\n\n\n"
        + models_body
        + "\n"
    )

    # 2. Fatiamento de build_presentation_from_data em Preâmbulo + 8 capítulos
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

    param_names = {
        a.arg for a in (build_fn.args.posonlyargs + build_fn.args.args + build_fn.args.kwonlyargs)
    }
    _, preamble_locals = _probe_symtable(preamble_raw)

    # Coleta blocos de cada capítulo (removendo o `return doc` final do último capítulo)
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
        ext_refs, assigned_locals = _probe_symtable(code)
        read_before, def_bound = _analyze_definite_binding(code)
        chapters_meta.append(
            {
                "fn_name": CHAPTER_FN_NAMES[idx],
                "title": title,
                "code": code,
                "ext_refs": ext_refs,
                "assigned_locals": assigned_locals,
                "read_before": read_before,
                "def_bound": def_bound,
            }
        )

    # Calcula exatamente inputs e outputs de cada capítulo no fluxo de dados
    available = param_names | preamble_locals
    for meta in chapters_meta:
        needed_from_outer = (meta["ext_refs"] | meta["read_before"]) & available
        # Ordem estável: `doc` sempre primeiro se presente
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

    print("=== Pre-flight de Contratos dos Capítulos (AST + symtable) ===")
    for meta in chapters_meta:
        fn_name = meta["fn_name"]
        inputs: list[str] = meta["inputs"]
        outputs: list[str] = meta["outputs"]
        code: str = meta["code"]
        def_bound: set[str] = meta["def_bound"]

        all_chapter_globals |= meta["ext_refs"] - set(inputs)

        typed_params = [
            f"doc: AuditReportDocument" if p == "doc" else f"{p}: Any" for p in inputs
        ]
        sig_params = ",\n    ".join(typed_params)
        ret_ann = "Any" if outputs else "None"

        pre_inits: list[str] = []
        for out_var in outputs:
            if out_var not in def_bound:
                pre_inits.append(f"{out_var}: Any = None")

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
            f"  {fn_name:36s} | in({len(inputs)}): {', '.join(inputs)} "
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
    # Extrai assinatura exata de build_presentation_from_data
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

    # Mantém build_presentation_from_result e build_presentation_from_audit_dir intactos
    tail_fns = [
        _extract_source_slice(lines, n)
        for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and n.name in {"build_presentation_from_result", "build_presentation_from_audit_dir"}
    ]

    facade_body = new_build_fn + "\n\n\n" + "\n\n\n".join(tail_fns)
    facade_refs, _ = _probe_symtable(facade_body)
    facade_imports = _select_imports_for_symbols(
        import_nodes,
        (facade_refs | {"Path", "Any", "AuditConfig", "AuditResult"}) - MODEL_SYMBOL_NAMES,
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
        + "".join(f'    "{sym}",\n' for sym in (
            "VALID_REPORT_VIEWS",
            "KpiCard",
            "ChartSpec",
            "PresentationBlock",
            "ReportChapter",
            "AuditReportDocument",
            "build_presentation_from_data",
            "build_presentation_from_result",
            "build_presentation_from_audit_dir",
        ))
        + "]\n\n\n"
        + facade_body
        + "\n"
    )

    # 4. Validação pré-gravação: compile() + symtable unresolved check nos 3 arquivos
    _verify_module_symbols(models_src, str(MODELS_PATH))
    _verify_module_symbols(chapters_src, str(CHAPTERS_PATH))
    _verify_module_symbols(facade_src, str(TARGET))

    MODELS_PATH.write_text(models_src, encoding="utf-8")
    CHAPTERS_PATH.write_text(chapters_src, encoding="utf-8")
    TARGET.write_text(facade_src, encoding="utf-8")

    print("\n=== Extração Onda 6 concluída e verificada (compile + symtable) ===")
    print(f"  Created -> {MODELS_PATH.relative_to(ROOT)} ({len(models_src.splitlines())} LOC)")
    print(f"  Created -> {CHAPTERS_PATH.relative_to(ROOT)} ({len(chapters_src.splitlines())} LOC)")
    print(
        f"  Updated -> {TARGET.relative_to(ROOT)} "
        f"({old_loc} LOC -> {len(facade_src.splitlines())} LOC)"
    )


if __name__ == "__main__":
    main()
    