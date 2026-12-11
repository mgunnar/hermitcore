"""Script 53: Extrai _HTML_TEMPLATE para templates/html_report.html (idempotente, AST + compile)."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "src" / "hermitcore" / "reporting" / "html_report.py"
TEMPLATE_DIR = ROOT / "src" / "hermitcore" / "reporting" / "templates"
TEMPLATE_FILE = TEMPLATE_DIR / "html_report.html"
PYPROJECT = ROOT / "pyproject.toml"


def _find_template_assignment(tree: ast.Module) -> tuple[ast.stmt, ast.AST | None] | None:
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "_HTML_TEMPLATE":
                    return node, node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "_HTML_TEMPLATE"
        ):
            return node, node.value
    return None


def _has_path_import(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "pathlib":
            if any(alias.name == "Path" for alias in node.names):
                return True
    return False


def _check_packaging_note() -> None:
    if not PYPROJECT.exists():
        return
    text = PYPROJECT.read_text(encoding="utf-8", errors="replace")
    if "templates/*.html" not in text and "*.html" not in text:
        print(
            "[info] Nota de empacotamento: se gerar wheel/sdist no futuro, "
            "inclua 'templates/*.html' em package-data no pyproject.toml."
        )


def main() -> None:
    src = TARGET.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(TARGET))

    found = _find_template_assignment(tree)
    if found is None:
        raise RuntimeError(f"_HTML_TEMPLATE não encontrado em {TARGET}")

    stmt, value_node = found

    # Idempotência: já extraído se carrega via _load_html_template()
    if (
        isinstance(value_node, ast.Call)
        and isinstance(value_node.func, ast.Name)
        and value_node.func.id == "_load_html_template"
    ):
        if not TEMPLATE_FILE.exists():
            raise RuntimeError(
                f"html_report.py já referencia _load_html_template(), "
                f"mas {TEMPLATE_FILE} não existe."
            )
        compile(src, str(TARGET), "exec")
        print(
            f"No changes needed -> {TARGET.relative_to(ROOT)} já usa "
            f"{TEMPLATE_FILE.relative_to(ROOT)} ({len(src.splitlines())} LOC)"
        )
        return

    if not (isinstance(value_node, ast.Constant) and isinstance(value_node.value, str)):
        raise RuntimeError(
            f"Atribuição inesperada para _HTML_TEMPLATE: {type(value_node).__name__}"
        )

    if not _has_path_import(tree):
        raise RuntimeError("Import 'from pathlib import Path' ausente em html_report.py")

    template_str = value_node.value
    if stmt.lineno is None or stmt.end_lineno is None:
        raise RuntimeError("Offsets AST ausentes para _HTML_TEMPLATE")

    # 1. Grava template estático e valida equivalência exata antes de alterar Python
    TEMPLATE_DIR.mkdir(parents=True, exist_ok=True)
    write_newline = "" if "\r" in template_str else "\n"
    with TEMPLATE_FILE.open("w", encoding="utf-8", newline=write_newline) as fh:
        fh.write(template_str)

    if "\r" in template_str:
        with TEMPLATE_FILE.open("r", encoding="utf-8", newline="") as fh:
            roundtrip = fh.read()
        loader_expr = (
            '    with _HTML_TEMPLATE_PATH.open("r", encoding="utf-8", newline="") as fh:\n'
            "        return fh.read()"
        )
    else:
        roundtrip = TEMPLATE_FILE.read_text(encoding="utf-8")
        loader_expr = '    return _HTML_TEMPLATE_PATH.read_text(encoding="utf-8")'

    if roundtrip != template_str:
        raise RuntimeError("Falha no pre-flight: roundtrip do template divergiu do literal original.")

    # 2. Substitui literal por loader padrão stdlib mantendo _HTML_TEMPLATE intacto
    nl = "\r\n" if "\r\n" in src else "\n"
    lines = src.splitlines(keepends=True)
    replacement = (
        '_HTML_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "html_report.html"\n'
        "\n"
        "\n"
        "def _load_html_template() -> str:\n"
        '    """Carrega o template HTML estático padrão do relatório."""\n'
        f"{loader_expr}\n"
        "\n"
        "\n"
        "_HTML_TEMPLATE: str = _load_html_template()\n"
    ).replace("\n", nl)

    old_loc = len(lines)
    lines[stmt.lineno - 1 : stmt.end_lineno] = [replacement]
    updated_src = "".join(lines)

    compile(updated_src, str(TARGET), "exec")
    TARGET.write_text(updated_src, encoding="utf-8")
    new_loc = len(updated_src.splitlines())

    print(
        f"Extracted -> {TEMPLATE_FILE.relative_to(ROOT)} "
        f"({len(template_str):,} chars, {len(template_str.splitlines())} lines)"
    )
    print(
        f"Updated   -> {TARGET.relative_to(ROOT)} "
        f"({old_loc} LOC -> {new_loc} LOC; -{old_loc - new_loc} LOC)"
    )
    print("Verified  -> roundtrip exato e compile() OK.")
    _check_packaging_note()


if __name__ == "__main__":
    main()