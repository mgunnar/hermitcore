"""Script 66: Corrige _external_reads no Script 65 via AST + compile() e executa a Onda 8."""

from __future__ import annotations

import ast
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_65 = ROOT / "scripts" / "65_extract_results_view_wave8_modules.py"

FIXED_EXTERNAL_READS = (
    "def _external_reads(stmts: list[ast.stmt], available_outer: set[str]) -> set[str]:\n"
    '    """Lê variáveis vindas do escopo externo (exclui locais definidos no próprio bloco)."""\n'
    "    assigned = collect_scope_assigned(stmts)\n"
    "    return collect_all_loads_in_stmts(stmts, assigned) & available_outer\n"
)


def main() -> None:
    if not SCRIPT_65.exists():
        raise FileNotFoundError(f"Script 65 não encontrado: {SCRIPT_65}")

    src = SCRIPT_65.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(SCRIPT_65))

    target_fn = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_external_reads"),
        None,
    )
    if target_fn is None or target_fn.lineno is None or target_fn.end_lineno is None:
        raise RuntimeError("Função '_external_reads' não encontrada no Script 65.")

    nl = "\r\n" if "\r\n" in src else "\n"
    lines = src.splitlines(keepends=True)
    current_slice = "".join(lines[target_fn.lineno - 1 : target_fn.end_lineno])

    changed = False
    if "pure_locals" in current_slice:
        lines[target_fn.lineno - 1 : target_fn.end_lineno] = [
            FIXED_EXTERNAL_READS.replace("\n", nl)
        ]
        src = "".join(lines)
        changed = True

    old_patches_call = (
        '        block_outputs["patches"],\n'
        "        s7_slim,\n"
        "    )"
    ).replace("\n", nl)
    new_patches_call = (
        '        block_outputs["patches"],\n'
        "        s7_slim,\n"
        '        pre_init_outputs=set(block_outputs["patches"]),\n'
        "    )"
    ).replace("\n", nl)
    if old_patches_call in src and 'pre_init_outputs=set(block_outputs["patches"])' not in src:
        src = src.replace(old_patches_call, new_patches_call, 1)
        changed = True

    compile(src, str(SCRIPT_65), "exec")
    if changed:
        SCRIPT_65.write_text(src, encoding="utf-8")
        print(f"Patched -> {SCRIPT_65.relative_to(ROOT)} (_external_reads + pre_init_outputs)")
    else:
        print(f"No changes needed -> {SCRIPT_65.relative_to(ROOT)}")

    print("\n--- Executando Script 65 ---")
    runpy.run_path(str(SCRIPT_65), run_name="__main__")


if __name__ == "__main__":
    main()