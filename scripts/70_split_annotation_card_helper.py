"""Script 70: Divide _render_single_annotation_card em results_code_viewer.py via AST (idempotente)."""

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
    indent_block,
    node_loc,
    strip_base_indent,
    verify_module_symbols,
    write_verified_python,
)

TARGET = ROOT / "frontend" / "flet_app" / "views" / "results_code_viewer.py"


def _external_reads(stmts: list[ast.stmt], available_outer: set[str]) -> set[str]:
    assigned = collect_scope_assigned(stmts)
    return collect_all_loads_in_stmts(stmts, assigned) & available_outer


def _format_call(name: str, inputs: list[str], outputs: list[str]) -> str:
    args = ", ".join(f"{p}={p}" for p in inputs)
    expr = f"{name}({args})"
    if len(outputs) == 1:
        return f"{outputs[0]} = {expr}"
    if len(outputs) > 1:
        return f"{', '.join(outputs)} = {expr}"
    return expr


def _build_helper_def(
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


def main() -> None:
    src = TARGET.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TARGET))

    already_split = any(
        isinstance(n, ast.FunctionDef) and n.name == "_build_annotation_detail_panel"
        for n in tree.body
    )
    if already_split:
        verify_module_symbols(src, str(TARGET))
        print(f"No changes needed -> {TARGET.relative_to(ROOT)} já possui _build_annotation_detail_panel.")
        return

    card_fn = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_render_single_annotation_card"),
        None,
    )
    if card_fn is None or card_fn.lineno is None or card_fn.end_lineno is None:
        raise RuntimeError("_render_single_annotation_card não encontrada em results_code_viewer.py.")

    # Localiza o statement pesado (ex.: construção do painel 'Por quê?' / antes-depois) dentro da função
    candidates = [
        (idx, st)
        for idx, st in enumerate(card_fn.body)
        if node_loc(st) >= 70 and not isinstance(st, ast.Return)
    ]
    if not candidates:
        raise RuntimeError("Nenhum bloco >= 70 LOC encontrado dentro de _render_single_annotation_card.")

    start_idx = candidates[0][0]
    end_idx = candidates[-1][0]
    sub_stmts = card_fn.body[start_idx : end_idx + 1]

    lines = src.splitlines()
    card_indent = " " * card_fn.body[0].col_offset

    fn_params = {a.arg for a in (card_fn.args.args + card_fn.args.kwonlyargs)}
    before_stmts = card_fn.body[:start_idx]
    after_stmts = card_fn.body[end_idx + 1 :]

    avail_before = fn_params | collect_scope_assigned(before_stmts)
    sub_inputs = sorted(_external_reads(sub_stmts, avail_before))
    sub_assigned = collect_scope_assigned(sub_stmts)
    after_reads = _external_reads(after_stmts, avail_before | sub_assigned)
    sub_outputs = sorted(sub_assigned & after_reads)

    sub_start = sub_stmts[0].lineno
    sub_end = sub_stmts[-1].end_lineno or sub_start
    sub_body = strip_base_indent(lines[sub_start - 1 : sub_end], card_indent)

    detail_helper = _build_helper_def(
        "_build_annotation_detail_panel",
        "Monta detalhes técnicos, referência e exemplos antes/depois da anotação.",
        sub_inputs,
        sub_outputs,
        sub_body,
        pre_init_outputs=set(sub_outputs) - set(sub_inputs),
    )

    # Reconstrói _render_single_annotation_card substituindo a faixa extraída pela chamada
    card_header = "\n".join(lines[card_fn.lineno - 1 : card_fn.body[0].lineno - 1])
    before_code = strip_base_indent(
        lines[card_fn.body[0].lineno - 1 : (before_stmts[-1].end_lineno or before_stmts[-1].lineno)],
        card_indent,
    ) if before_stmts else ""
    call_line = _format_call("_build_annotation_detail_panel", sub_inputs, sub_outputs)
    after_code = strip_base_indent(
        lines[after_stmts[0].lineno - 1 : (after_stmts[-1].end_lineno or after_stmts[-1].lineno)],
        card_indent,
    ) if after_stmts else ""

    new_card_body = "\n\n".join(part for part in (before_code, call_line, after_code) if part)
    new_card_fn = card_header + "\n" + indent_block(new_card_body, "    ")

    card_start_ln = card_fn.lineno
    card_end_ln = card_fn.end_lineno
    out_lines = list(lines)
    insertion = f"{detail_helper}\n\n\n{new_card_fn}".splitlines()
    out_lines[card_start_ln - 1 : card_end_ln] = insertion

    updated_src = "\n".join(out_lines) + ("\n" if src.endswith("\n") else "")
    print(write_verified_python(TARGET, updated_src, verify_symbols=True))


if __name__ == "__main__":
    main()