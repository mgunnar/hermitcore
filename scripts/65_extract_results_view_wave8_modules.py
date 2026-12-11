"""Script 65: Extrai abas restantes de results_view.py usando _refactor_kit (idempotente)."""

from __future__ import annotations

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
    indent_block,
    node_loc,
    select_imports_for_symbols,
    strip_base_indent,
    verify_module_symbols,
    write_verified_python,
)

VIEWS_DIR = ROOT / "frontend" / "flet_app" / "views"
TARGET = VIEWS_DIR / "results_view.py"

OVERVIEW_PATH = VIEWS_DIR / "results_overview_tab.py"
CODE_TAB_PATH = VIEWS_DIR / "results_code_explorer_tab.py"
FINDINGS_PATH = VIEWS_DIR / "results_findings_tab.py"
REPORTS_PATH = VIEWS_DIR / "results_reports_tab.py"


def _assign_target_name(stmt: ast.stmt) -> str | None:
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
        return stmt.targets[0].id
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return stmt.target.id
    return None


def _slice_stmt_list(lines: list[str], stmts: list[ast.stmt], base_indent: str) -> str:
    if not stmts:
        raise RuntimeError("Lista de statements vazia para extração.")
    start = stmts[0].lineno
    end = stmts[-1].end_lineno or stmts[-1].lineno
    return strip_base_indent(lines[start - 1 : end], base_indent)


def _external_reads(stmts: list[ast.stmt], available_outer: set[str]) -> set[str]:
    """Lê variáveis vindas do escopo externo (exclui locais definidos no próprio bloco)."""
    assigned = collect_scope_assigned(stmts)
    return collect_all_loads_in_stmts(stmts, assigned) & available_outer


def _hoist_large_closures(
    body_code: str,
    outer_params: set[str],
    min_loc: int = 35,
) -> tuple[list[str], str, list[str]]:
    """Promove closures >= min_loc sem nonlocal externo, deixando delegados de 2 linhas."""
    tree = ast.parse(body_code, filename="<body_hoist>")
    body_lines = body_code.splitlines()
    scope_vars = outer_params | collect_scope_assigned(tree.body)

    hoisted_blocks: list[str] = []
    hoisted_names: list[str] = []
    edits: list[tuple[int, int, str]] = []

    for st in tree.body:
        if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node_loc(st) < min_loc:
            continue
        if st.decorator_list or st.args.vararg is not None or st.args.kwarg is not None:
            continue
        if not st.body or st.body[0].lineno <= st.lineno:
            continue

        own_nonlocals: set[str] = set()
        for sub in ast.walk(st):
            if isinstance(sub, ast.Nonlocal):
                own_nonlocals.update(sub.names)
        fn_locals = collect_scope_assigned(st.body) - own_nonlocals
        fn_params = fn_arg_names(st.args)
        if own_nonlocals - (fn_locals | fn_params):
            continue

        fn_ext = collect_all_loads_in_stmts(st.body, fn_params | fn_locals)
        captured = sorted((fn_ext & scope_vars) - fn_params)

        impl_name = f"{st.name}_impl"
        is_async = isinstance(st, ast.AsyncFunctionDef)
        def_kw = "async def" if is_async else "def"
        await_kw = "await " if is_async else ""

        sig_parts: list[str] = [a.arg for a in st.args.posonlyargs]
        if st.args.posonlyargs:
            sig_parts.append("/")
        sig_parts.extend(a.arg for a in st.args.args)
        kw_names = [a.arg for a in st.args.kwonlyargs]
        all_kw = kw_names + captured
        if all_kw:
            sig_parts.append("*")
            sig_parts.extend(f"{k}: Any" for k in all_kw)

        fn_body_start = st.body[0].lineno
        fn_body_end = st.end_lineno or fn_body_start
        inner_indent = " " * st.body[0].col_offset
        inner_body = strip_base_indent(body_lines[fn_body_start - 1 : fn_body_end], inner_indent)

        impl_block = (
            f"{def_kw} {impl_name}({', '.join(sig_parts)}) -> Any:\n"
            + indent_block(inner_body, "    ")
        )
        hoisted_blocks.append(impl_block)
        hoisted_names.append(impl_name)

        orig_header = "\n".join(body_lines[st.lineno - 1 : fn_body_start - 1])
        call_args = [a.arg for a in st.args.posonlyargs] + [a.arg for a in st.args.args]
        call_args.extend(f"{k}={k}" for k in kw_names)
        call_args.extend(f"{c}={c}" for c in captured)
        delegate = f"{orig_header}\n    return {await_kw}{impl_name}({', '.join(call_args)})"
        edits.append((st.lineno, fn_body_end, delegate))

    if not edits:
        return [], body_code, []

    out_lines = list(body_lines)
    for start_ln, end_ln, replacement in sorted(edits, key=lambda x: x[0], reverse=True):
        out_lines[start_ln - 1 : end_ln] = replacement.splitlines()

    return hoisted_blocks, "\n".join(out_lines), hoisted_names


def _make_builder_fn(
    name: str,
    docstring: str,
    inputs: list[str],
    outputs: list[str],
    body_code: str,
    *,
    pre_init_outputs: set[str] | None = None,
) -> str:
    sig_params = ", ".join(f"{p}: Any" for p in inputs)
    sig = f"def {name}(*, {sig_params}) -> Any:" if inputs else f"def {name}() -> Any:"

    parts: list[str] = [f'"""{docstring}"""']
    for out_v in sorted(pre_init_outputs or ()):
        if out_v not in inputs:
            parts.append(f"{out_v}: Any = None")
    parts.append(body_code)
    if len(outputs) == 1:
        parts.append(f"return {outputs[0]}")
    elif len(outputs) > 1:
        parts.append(f"return ({', '.join(outputs)})")

    return sig + "\n" + indent_block("\n".join(parts), "    ")


def _format_call(name: str, inputs: list[str], outputs: list[str], overrides: dict[str, str] | None = None) -> str:
    ov = overrides or {}
    args = ", ".join(f"{p}={ov.get(p, p)}" for p in inputs)
    expr = f"{name}({args})"
    if len(outputs) == 1:
        return f"{outputs[0]} = {expr}"
    if len(outputs) > 1:
        return f"{', '.join(outputs)} = {expr}"
    return expr


def _render_module(
    *,
    docstring: str,
    import_nodes: list[ast.Import | ast.ImportFrom],
    top_blocks: list[str],
    extra_imports: list[str] | None = None,
    force_import_names: set[str] | None = None,
    all_exports: list[str] | None = None,
) -> str:
    body_text = "\n\n\n".join(top_blocks)
    tree = ast.parse(body_text, filename="<gen_module>")
    defined_top = collect_scope_assigned(tree.body)
    ext_reads = collect_all_loads_in_stmts(tree.body, defined_top) - BUILTINS_SET

    needed = ext_reads | (force_import_names or set()) | {"Any"}
    imports = select_imports_for_symbols(import_nodes, needed)
    if extra_imports:
        imports.extend(extra_imports)

    parts: list[str] = [f'"""{docstring}"""', "", "from __future__ import annotations", ""]
    parts.extend(imports)
    if all_exports:
        parts.extend(["", f"__all__ = {all_exports!r}"])
    parts.extend(["", "", body_text, ""])
    return "\n".join(parts)


def main() -> None:
    src = TARGET.read_text(encoding="utf-8")
    if (
        OVERVIEW_PATH.exists()
        and CODE_TAB_PATH.exists()
        and FINDINGS_PATH.exists()
        and REPORTS_PATH.exists()
        and "results_overview_tab" in src
        and "results_reports_tab" in src
    ):
        for p in (OVERVIEW_PATH, CODE_TAB_PATH, FINDINGS_PATH, REPORTS_PATH, TARGET):
            verify_module_symbols(p.read_text(encoding="utf-8"), str(p))
        print("No changes needed -> submódulos Onda 8 e fachada results_view.py já validados.")
        return

    lines = src.splitlines()
    tree = ast.parse(src, filename=str(TARGET))
    module_doc = ast.get_docstring(tree) or "Results View for hermitcore Flet GUI."
    import_nodes: list[ast.Import | ast.ImportFrom] = [
        n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
    ]

    fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build_results_view"
    )
    fn_start, fn_end = fn.lineno, fn.end_lineno or fn.lineno
    base_indent = " " * fn.body[0].col_offset
    fn_params = fn_arg_names(fn.args)

    headers = find_section_headers(lines, fn_start, fn_end)
    if len(headers) != 7:
        raise RuntimeError(f"Esperados 7 banners de seção em build_results_view, encontrados {len(headers)}.")

    # Localiza fronteiras exatas no AST
    domain_tab_def = next(
        (st for st in fn.body if isinstance(st, ast.FunctionDef) and st.name == "_build_domain_tab"),
        None,
    )
    if domain_tab_def is None:
        raise RuntimeError("Closure '_build_domain_tab' não encontrada em build_results_view.")

    mig_desc_stmt = next(
        (st for st in fn.body if st.lineno > domain_tab_def.lineno and _assign_target_name(st) == "mig_desc"),
        None,
    )
    if mig_desc_stmt is None:
        raise RuntimeError("Statement 'mig_desc = ...' não encontrado no final de build_results_view.")

    def _stmts_in(s_line: int, e_line: int) -> list[ast.stmt]:
        return [st for st in fn.body if s_line <= st.lineno <= e_line]

    s0_all = _stmts_in(fn.body[0].lineno, headers[0][0] - 1)
    s1_stmts = _stmts_in(headers[0][0], headers[1][0] - 1)
    s2_stmts = _stmts_in(headers[1][0], headers[2][0] - 1)
    s3_stmts = _stmts_in(headers[2][0], headers[3][0] - 1)
    s4_stmts = _stmts_in(headers[3][0], headers[4][0] - 1)
    s56_stmts = _stmts_in(headers[4][0], headers[6][0] - 1)  # Tab 5 MD + Unified Tab 5 Reports
    s7_patches_stmts = _stmts_in(headers[6][0], domain_tab_def.lineno - 1)
    tail_core_stmts = _stmts_in(domain_tab_def.lineno, mig_desc_stmt.lineno - 1)
    shell_stmts = _stmts_in(mig_desc_stmt.lineno, fn_end)

    # Separa verdict_strip no fim de S0
    verdict_idx = next(
        (i for i, st in enumerate(s0_all) if _assign_target_name(st) == "verdict_strip"),
        None,
    )
    if verdict_idx is None:
        raise RuntimeError("Atribuição 'verdict_strip' não encontrada no preâmbulo (S0).")

    s0_setup_stmts = s0_all[:verdict_idx]
    s0_verdict_stmts = s0_all[verdict_idx:]

    # Dataflow exato entre todos os blocos na ordem de execução
    ordered_blocks: list[tuple[str, list[ast.stmt]]] = [
        ("setup", s0_setup_stmts),
        ("verdict", s0_verdict_stmts),
        ("overview", s1_stmts),
        ("code", s2_stmts),
        ("tasks", s3_stmts),
        ("findings", s4_stmts),
        ("reports", s56_stmts),
        ("patches", s7_patches_stmts),
        ("tail", tail_core_stmts),
        ("shell", shell_stmts),
    ]

    block_assigned: dict[str, set[str]] = {
        key: collect_scope_assigned(stmts) for key, stmts in ordered_blocks
    }
    all_local_vars = set(fn_params)
    for aset in block_assigned.values():
        all_local_vars.update(aset)

    # Inputs reais de cada bloco (incluindo forward ref S1 -> _jump_to_code)
    block_inputs: dict[str, list[str]] = {}
    for key, stmts in ordered_blocks:
        ext = _external_reads(stmts, all_local_vars)
        block_inputs[key] = sorted(ext)

    # Outputs reais de cada bloco (tudo que atribui e qualquer outro bloco lê)
    block_outputs: dict[str, list[str]] = {}
    for key, _ in ordered_blocks:
        used_elsewhere: set[str] = set()
        for other_key, _ in ordered_blocks:
            if other_key != key:
                used_elsewhere.update(block_inputs[other_key])
        block_outputs[key] = sorted(block_assigned[key] & used_elsewhere)

    print("=== Pre-flight Dataflow Onda 8 (via _refactor_kit) ===")
    for key, stmts in ordered_blocks:
        print(
            f"  {key:10s} ({len(stmts):2d} stmts) | in({len(block_inputs[key]):2d}): "
            f"{', '.join(block_inputs[key]) or '-'} | out: {', '.join(block_outputs[key]) or '-'}"
        )

    # 1. results_overview_tab.py: verdict_strip + overview (dividido no `if spec_cards` >=100 LOC)
    verdict_code = _slice_stmt_list(lines, s0_verdict_stmts, base_indent)
    verdict_fn = _make_builder_fn(
        "build_verdict_strip",
        "Constrói a faixa de veredito de prontidão para upgrade.",
        block_inputs["verdict"],
        block_outputs["verdict"],
        verdict_code,
    )

    spec_idx = next(
        (i for i, st in enumerate(s1_stmts) if isinstance(st, ast.If) and node_loc(st) >= 100),
        None,
    )
    if spec_idx is None:
        raise RuntimeError("Bloco grande 'if spec_cards' (>=100 LOC) não encontrado em S1.")

    s1_before = s1_stmts[:spec_idx]
    s1_spec = [s1_stmts[spec_idx]]
    s1_after = s1_stmts[spec_idx + 1 :]

    avail_before_spec = set(block_inputs["overview"]) | collect_scope_assigned(s1_before)
    spec_inputs = sorted(_external_reads(s1_spec, avail_before_spec))
    spec_assigned = collect_scope_assigned(s1_spec)
    after_reads = _external_reads(s1_after, avail_before_spec | spec_assigned)
    spec_outputs = sorted(spec_assigned & (after_reads | set(block_outputs["overview"])))

    spec_code = _slice_stmt_list(lines, s1_spec, base_indent)
    spec_helper_fn = _make_builder_fn(
        "_append_specialized_cards_block",
        "Renderiza os cards de análises especializadas da aba Visão Geral.",
        spec_inputs,
        spec_outputs,
        spec_code,
        pre_init_outputs=set(spec_outputs) - set(spec_inputs),
    )

    overview_parts: list[str] = []
    if s1_before:
        overview_parts.append(_slice_stmt_list(lines, s1_before, base_indent))
    overview_parts.append(_format_call("_append_specialized_cards_block", spec_inputs, spec_outputs))
    if s1_after:
        overview_parts.append(_slice_stmt_list(lines, s1_after, base_indent))
    overview_fn = _make_builder_fn(
        "build_overview_tab",
        "Tab 1: Visão Geral, Stack Detectada e Seções Agnósticas.",
        block_inputs["overview"],
        block_outputs["overview"],
        "\n".join(overview_parts),
    )

    overview_src = _render_module(
        docstring="Faixa de veredito e aba de Visão Geral de ResultsView.",
        import_nodes=import_nodes,
        top_blocks=[verdict_fn, spec_helper_fn, overview_fn],
    )

    # 2. results_code_explorer_tab.py: S2 com promoção de _make_file_tile e _rebuild_files_nav
    s2_code = _slice_stmt_list(lines, s2_stmts, base_indent)
    s2_hoisted, s2_slim, s2_hnames = _hoist_large_closures(s2_code, set(block_inputs["code"]), min_loc=35)
    code_fn = _make_builder_fn(
        "build_code_explorer_tab",
        "Tab 2: Árvore de Arquivos e Visualizador de Código Navegável.",
        block_inputs["code"],
        block_outputs["code"],
        s2_slim,
    )
    code_src = _render_module(
        docstring="Aba exploradora de código (árvore de diretórios, navegação e jump-to-code).",
        import_nodes=import_nodes,
        top_blocks=[*s2_hoisted, code_fn],
    )

    # 3. results_findings_tab.py: S3 (Tasks) + S4 (Findings com promoção de closures)
    s3_code = _slice_stmt_list(lines, s3_stmts, base_indent)
    tasks_fn = _make_builder_fn(
        "build_tasks_tab",
        "Tab 3: Roadmap de Tarefas e Estimativa de Esforço.",
        block_inputs["tasks"],
        block_outputs["tasks"],
        s3_code,
    )

    s4_code = _slice_stmt_list(lines, s4_stmts, base_indent)
    s4_hoisted, s4_slim, s4_hnames = _hoist_large_closures(s4_code, set(block_inputs["findings"]), min_loc=35)
    findings_fn = _make_builder_fn(
        "build_findings_tab",
        "Tab 4: Explorador Interativo de Findings.",
        block_inputs["findings"],
        block_outputs["findings"],
        s4_slim,
    )
    findings_src = _render_module(
        docstring="Abas de tarefas de roadmap e explorador interativo de findings.",
        import_nodes=import_nodes,
        top_blocks=[tasks_fn, *s4_hoisted, findings_fn],
    )

    # 4. results_reports_tab.py: S5+S6 (Reports) + S7 (Patches .diff)
    s56_code = _slice_stmt_list(lines, s56_stmts, base_indent)
    s56_hoisted, s56_slim, s56_hnames = _hoist_large_closures(s56_code, set(block_inputs["reports"]), min_loc=35)
    reports_fn = _make_builder_fn(
        "build_reports_tab",
        "Tab 5: Relatórios Markdown, HTML e Drawer PDF + Sandbox Verifier.",
        block_inputs["reports"],
        block_outputs["reports"],
        s56_slim,
    )

    s7_code = _slice_stmt_list(lines, s7_patches_stmts, base_indent)
    s7_hoisted, s7_slim, s7_hnames = _hoist_large_closures(s7_code, set(block_inputs["patches"]), min_loc=35)
    patches_fn = _make_builder_fn(
        "build_patches_tab",
        "Tab 6: Sugestões de Patches .diff por Arquivo/Hunk.",
        block_inputs["patches"],
        block_outputs["patches"],
        s7_slim,
        pre_init_outputs=set(block_outputs["patches"]),
    )
    reports_src = _render_module(
        docstring="Abas de relatórios (Markdown/HTML/PDF) e patches sugeridos .diff.",
        import_nodes=import_nodes,
        top_blocks=[*s56_hoisted, reports_fn, *s7_hoisted, patches_fn],
    )

    # 5. Fachada results_view.py (< 240 LOC em build_results_view)
    # Em s0_setup_stmts, extrai `if audit is None`, `kpis = ...` e promove `_pop_nav_back`
    empty_if_idx = next(
        (
            i
            for i, st in enumerate(s0_setup_stmts)
            if isinstance(st, ast.If) and node_loc(st) >= 10 and any(isinstance(sub, ast.Return) for sub in ast.walk(st))
        ),
        None,
    )
    kpis_idx = next(
        (i for i, st in enumerate(s0_setup_stmts) if _assign_target_name(st) == "kpis"),
        None,
    )

    facade_helpers: list[str] = []
    setup_chunks: list[str] = []
    avail_s0 = set(fn_params)

    for idx, st in enumerate(s0_setup_stmts):
        if idx == empty_if_idx:
            empty_body = _slice_stmt_list(lines, st.body, base_indent + "    ")
            empty_inputs = sorted(_external_reads(st.body, avail_s0))
            facade_helpers.append(
                _make_builder_fn(
                    "_build_empty_audit_view",
                    "Renderiza tela de estado vazio quando nenhuma auditoria está carregada.",
                    empty_inputs,
                    [],
                    empty_body,
                )
            )
            test_expr = ast.unparse(st.test)
            call_empty = _format_call("_build_empty_audit_view", empty_inputs, [])
            setup_chunks.append(f"if {test_expr}:\n    return {call_empty}")
        elif idx == kpis_idx:
            kpis_code = _slice_stmt_list(lines, [st], base_indent)
            kpis_inputs = sorted(_external_reads([st], avail_s0))
            facade_helpers.append(
                _make_builder_fn(
                    "_build_kpis_row",
                    "Monta a faixa superior de KPIs da auditoria.",
                    kpis_inputs,
                    ["kpis"],
                    kpis_code,
                )
            )
            setup_chunks.append(_format_call("_build_kpis_row", kpis_inputs, ["kpis"]))
            avail_s0.add("kpis")
        else:
            setup_chunks.append(_slice_stmt_list(lines, [st], base_indent))
            avail_s0.update(collect_scope_assigned([st]))

    setup_code_raw = "\n".join(setup_chunks)
    setup_hoisted, setup_code_slim, setup_hnames = _hoist_large_closures(
        setup_code_raw,
        set(fn_params),
        min_loc=20,
    )
    facade_helpers.extend(setup_hoisted)

    # Extrai _build_results_shell (mig_desc + return ft.Column(...))
    shell_code = _slice_stmt_list(lines, shell_stmts, base_indent)
    facade_helpers.append(
        _make_builder_fn(
            "_build_results_shell",
            "Monta o cabeçalho principal e o layout raiz da ResultsView.",
            block_inputs["shell"],
            [],
            shell_code,
        )
    )

    tail_core_code = _slice_stmt_list(lines, tail_core_stmts, base_indent)

    # Proxy late-binding para resolver forward ref S1 -> _jump_to_code (definido em S2)
    needs_jump_proxy = "_jump_to_code" in block_inputs["overview"]
    overview_overrides = {"_jump_to_code": "_jump_to_code_proxy"} if needs_jump_proxy else {}

    orchestration_parts: list[str] = [setup_code_slim, ""]
    if needs_jump_proxy:
        orchestration_parts.extend(
            [
                "_jump_to_code_holder: dict[str, Any] = {}",
                "def _jump_to_code_proxy(*args: Any, **kwargs: Any) -> Any:",
                '    return _jump_to_code_holder["fn"](*args, **kwargs)',
                "",
            ]
        )

    orchestration_parts.extend(
        [
            _format_call("build_verdict_strip", block_inputs["verdict"], block_outputs["verdict"]),
            _format_call("build_overview_tab", block_inputs["overview"], block_outputs["overview"], overview_overrides),
            _format_call("build_code_explorer_tab", block_inputs["code"], block_outputs["code"]),
        ]
    )
    if needs_jump_proxy:
        orchestration_parts.append('_jump_to_code_holder["fn"] = _jump_to_code')
    orchestration_parts.extend(
        [
            _format_call("build_tasks_tab", block_inputs["tasks"], block_outputs["tasks"]),
            _format_call("build_findings_tab", block_inputs["findings"], block_outputs["findings"]),
            _format_call("build_reports_tab", block_inputs["reports"], block_outputs["reports"]),
            _format_call("build_patches_tab", block_inputs["patches"], block_outputs["patches"]),
            "",
            tail_core_code,
            "",
            "return " + _format_call("_build_results_shell", block_inputs["shell"], []),
        ]
    )

    fn_header = "\n".join(lines[fn.lineno - 1 : fn.body[0].lineno - 1])
    new_build_fn = fn_header + "\n" + indent_block("\n".join(orchestration_parts), "    ")

    extra_facade_imports = [
        "from frontend.flet_app.views.results_code_explorer_tab import build_code_explorer_tab",
        "from frontend.flet_app.views.results_findings_tab import build_findings_tab, build_tasks_tab",
        "from frontend.flet_app.views.results_overview_tab import build_overview_tab, build_verdict_strip",
        "from frontend.flet_app.views.results_reports_tab import build_patches_tab, build_reports_tab",
    ]
    facade_src = _render_module(
        docstring=module_doc,
        import_nodes=import_nodes,
        top_blocks=[*facade_helpers, new_build_fn],
        extra_imports=extra_facade_imports,
        force_import_names={
            "Callable",
            "ft",
            "AuditAppState",
            "_classify_issue_domain",
            "_domain_badge",
        },
        all_exports=["build_results_view", "_classify_issue_domain", "_domain_badge"],
    )

    # Gate pré-gravação: valida TODOS os 5 arquivos antes de tocar no disco
    outputs = (
        (OVERVIEW_PATH, overview_src, []),
        (CODE_TAB_PATH, code_src, s2_hnames),
        (FINDINGS_PATH, findings_src, s4_hnames),
        (REPORTS_PATH, reports_src, [*s56_hnames, *s7_hnames]),
        (TARGET, facade_src, setup_hnames),
    )
    for path, content, _ in outputs:
        verify_module_symbols(content, str(path))

    print("\n=== Extração Onda 8 concluída e verificada (AST + compile + symtable) ===")
    for path, content, hnames in outputs:
        status = write_verified_python(path, content, verify_symbols=False)
        tag = f" | hoisted: {', '.join(hnames)}" if hnames else ""
        print(f"  {status}{tag}")


if __name__ == "__main__":
    main()