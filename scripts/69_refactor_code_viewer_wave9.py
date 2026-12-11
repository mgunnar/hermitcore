"""Script 69: Decompõe internamente render_source_viewer em results_code_viewer.py (idempotente)."""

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
    extract_source_slice,
    fn_arg_names,
    indent_block,
    node_loc,
    select_imports_for_symbols,
    strip_base_indent,
    verify_module_symbols,
    write_verified_python,
)

TARGET = ROOT / "frontend" / "flet_app" / "views" / "results_code_viewer.py"


def _slice_stmts(lines: list[str], stmts: list[ast.stmt], base_indent: str) -> str:
    if not stmts:
        raise RuntimeError("Lista de statements vazia.")
    start = stmts[0].lineno
    end = stmts[-1].end_lineno or stmts[-1].lineno
    return strip_base_indent(lines[start - 1 : end], base_indent)


def _external_reads(stmts: list[ast.stmt], available_outer: set[str]) -> set[str]:
    assigned = collect_scope_assigned(stmts)
    return collect_all_loads_in_stmts(stmts, assigned) & available_outer


def _build_helper_fn(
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


def _format_call(name: str, inputs: list[str], outputs: list[str]) -> str:
    args = ", ".join(f"{p}={p}" for p in inputs)
    expr = f"{name}({args})"
    if len(outputs) == 1:
        return f"{outputs[0]} = {expr}"
    if len(outputs) > 1:
        return f"{', '.join(outputs)} = {expr}"
    return expr


def _find_inner_for_a_in_anns(main_if: ast.If) -> ast.For | None:
    for node in ast.walk(main_if):
        if (
            isinstance(node, ast.For)
            and isinstance(node.target, ast.Name)
            and node.target.id == "a"
            and isinstance(node.iter, ast.Name)
            and node.iter.id == "anns"
            and node_loc(node) >= 150
        ):
            return node
    return None


def main() -> None:
    src = TARGET.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TARGET))

    already_refactored = any(
        isinstance(n, ast.FunctionDef) and n.name == "_render_single_annotation_card"
        for n in tree.body
    )
    if already_refactored:
        verify_module_symbols(src, str(TARGET))
        print(f"No changes needed -> {TARGET.relative_to(ROOT)} já decomposto na Onda 9.")
        return

    lines = src.splitlines()
    module_doc = ast.get_docstring(tree) or "Source code viewer for results_view."
    import_nodes: list[ast.Import | ast.ImportFrom] = [
        n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
    ]
    pre_viewer_blocks = [
        extract_source_slice(lines, n)
        for n in tree.body
        if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name != "render_source_viewer"
    ]

    fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "render_source_viewer"
    )
    base_indent = " " * fn.body[0].col_offset
    fn_params = fn_arg_names(fn.args)

    # Localiza os blocos pesados identificados no pre-flight do Script 67
    qt_if = next(
        (
            st
            for st in fn.body
            if isinstance(st, ast.If) and "qt_summary_bar" in collect_scope_assigned([st])
        ),
        None,
    )
    nav_if = next(
        (
            st
            for st in fn.body
            if isinstance(st, ast.If) and "nav_bar" in collect_scope_assigned([st])
        ),
        None,
    )
    main_if = next(
        (st for st in fn.body if isinstance(st, ast.If) and node_loc(st) >= 350),
        None,
    )
    if qt_if is None or nav_if is None or main_if is None:
        raise RuntimeError("Não foi possível localizar os blocos qt_if, nav_if ou main_if.")

    for_anns = _find_inner_for_a_in_anns(main_if)
    if for_anns is None:
        raise RuntimeError("Laço 'for a in anns' (>=150 LOC) não encontrado dentro do bloco principal.")

    # Ordena os 3 blocos de nível superior em render_source_viewer por linha inicial
    top_blocks_info: list[tuple[str, ast.If]] = sorted(
        [("qt_bar", qt_if), ("nav_bar", nav_if), ("source_lines", main_if)],
        key=lambda item: item[1].lineno,
    )

    first_blk_line = top_blocks_info[0][1].lineno
    last_blk_line = top_blocks_info[-1][1].lineno

    pre_stmts = [st for st in fn.body if st.lineno < first_blk_line]
    mid_stmts = [st for st in fn.body if first_blk_line < st.lineno < last_blk_line and st not in {qt_if, nav_if, main_if}]
    post_stmts = [st for st in fn.body if st.lineno > (main_if.end_lineno or main_if.lineno)]

    all_vars = set(fn_params)
    for st in fn.body:
        all_vars.update(collect_scope_assigned([st]))

    # 1. Extrai `_render_single_annotation_card` de dentro de `for a in anns`
    for_anns_indent = " " * for_anns.col_offset
    for_anns_inner_indent = for_anns_indent + "    "
    ann_card_code = _slice_stmts(lines, for_anns.body, for_anns_inner_indent)

    # Variáveis disponíveis dentro de `for a in anns`
    main_if_scope = collect_scope_assigned([main_if])
    ann_avail = (all_vars - main_if_scope) | {"a", "anns", "line_controls"}
    # Adiciona locais definidos no `for ln in visible_line_nums` antes de `for a in anns`
    for_ln_node = next(
        (n for n in ast.walk(main_if) if isinstance(n, ast.For) and node_loc(n) >= 300),
        None,
    )
    if for_ln_node is not None:
        before_anns_stmts = [s for s in for_ln_node.body if s.lineno < for_anns.lineno]
        ann_avail |= collect_scope_assigned(before_anns_stmts)

    ann_inputs = sorted(_external_reads(for_anns.body, ann_avail))
    ann_card_fn = _build_helper_fn(
        "_render_single_annotation_card",
        "Renderiza o cartão detalhado de uma anotação vinculada a uma linha de código.",
        ann_inputs,
        [],
        ann_card_code,
    )
    ann_call_line = f"{for_anns_inner_indent}{_format_call('_render_single_annotation_card', ann_inputs, [])}"

    # Reconstrói main_if substituindo o corpo de `for a in anns` pela chamada ao helper
    for_anns_header = lines[for_anns.lineno - 1]
    new_for_anns = f"{for_anns_header}\n{ann_call_line}"

    main_if_lines = lines[main_if.lineno - 1 : (main_if.end_lineno or main_if.lineno)]
    rel_start = for_anns.lineno - main_if.lineno
    rel_end = (for_anns.end_lineno or for_anns.lineno) - main_if.lineno + 1
    new_main_if_code = strip_base_indent(
        main_if_lines[:rel_start] + new_for_anns.splitlines() + main_if_lines[rel_end:],
        base_indent,
    )

    # Calcula entradas e saídas para qt_bar, nav_bar e source_lines
    avail_before_blocks = fn_params | collect_scope_assigned(pre_stmts) | collect_scope_assigned(mid_stmts)
    post_reads = _external_reads(post_stmts, all_vars)

    qt_inputs = sorted(_external_reads([qt_if], avail_before_blocks))
    qt_assigned = collect_scope_assigned([qt_if])
    qt_outputs = sorted(qt_assigned & (post_reads | _external_reads([nav_if, main_if], all_vars)))

    nav_inputs = sorted(_external_reads([nav_if], avail_before_blocks | qt_assigned))
    nav_assigned = collect_scope_assigned([nav_if])
    nav_outputs = sorted(nav_assigned & (post_reads | _external_reads([main_if], all_vars)))

    src_lines_inputs = sorted(_external_reads([main_if], avail_before_blocks | qt_assigned | nav_assigned))
    src_lines_assigned = collect_scope_assigned([main_if])
    src_lines_outputs = sorted(src_lines_assigned & post_reads)

    qt_helper_fn = _build_helper_fn(
        "_build_qt_summary_bar",
        "Constrói a barra de destaque de referências Qt no visualizador de código.",
        qt_inputs,
        qt_outputs,
        _slice_stmts(lines, [qt_if], base_indent),
        pre_init_outputs=set(qt_outputs) - set(qt_inputs),
    )
    nav_helper_fn = _build_helper_fn(
        "_build_issue_nav_bar",
        "Constrói a barra de navegação entre anotações do arquivo.",
        nav_inputs,
        nav_outputs,
        _slice_stmts(lines, [nav_if], base_indent),
        pre_init_outputs=set(nav_outputs) - set(nav_inputs),
    )
    lines_helper_fn = _build_helper_fn(
        "_populate_source_lines",
        "Popula as linhas de código, marcadores de lacuna e cartões de anotação.",
        src_lines_inputs,
        src_lines_outputs,
        new_main_if_code,
        pre_init_outputs=set(src_lines_outputs) - set(src_lines_inputs),
    )

    # Monta novo corpo de render_source_viewer em ordem cronológica de linhas
    ordered_emit: list[tuple[int, str]] = []
    if pre_stmts:
        ordered_emit.append((pre_stmts[0].lineno, _slice_stmts(lines, pre_stmts, base_indent)))
    if mid_stmts:
        ordered_emit.append((mid_stmts[0].lineno, _slice_stmts(lines, mid_stmts, base_indent)))
    ordered_emit.append((qt_if.lineno, _format_call("_build_qt_summary_bar", qt_inputs, qt_outputs)))
    ordered_emit.append((nav_if.lineno, _format_call("_build_issue_nav_bar", nav_inputs, nav_outputs)))
    ordered_emit.append(
        (main_if.lineno, _format_call("_populate_source_lines", src_lines_inputs, src_lines_outputs))
    )
    if post_stmts:
        ordered_emit.append((post_stmts[0].lineno, _slice_stmts(lines, post_stmts, base_indent)))

    ordered_emit.sort(key=lambda item: item[0])
    fn_header = "\n".join(lines[fn.lineno - 1 : fn.body[0].lineno - 1])
    new_viewer_fn = fn_header + "\n" + indent_block("\n\n".join(chunk for _, chunk in ordered_emit), "    ")

    all_top_blocks = [
        *pre_viewer_blocks,
        qt_helper_fn,
        nav_helper_fn,
        ann_card_fn,
        lines_helper_fn,
        new_viewer_fn,
    ]
    body_text = "\n\n\n".join(all_top_blocks)
    body_tree = ast.parse(body_text, filename="<viewer_body>")
    defined_top = collect_scope_assigned(body_tree.body)
    ext_reads = collect_all_loads_in_stmts(body_tree.body, defined_top) - BUILTINS_SET
    imports = select_imports_for_symbols(import_nodes, ext_reads | {"Any", "Callable", "ft"})

    final_src = "\n".join(
        [
            f'"""{module_doc}"""',
            "",
            "from __future__ import annotations",
            "",
            *imports,
            "",
            "",
            body_text,
            "",
        ]
    )

    print(write_verified_python(TARGET, final_src, verify_symbols=True))


if __name__ == "__main__":
    main()