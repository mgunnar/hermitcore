"""Wave 11 (Script 72): Break history <-> reporting.pdf_* import cycle and add cycle fitness test.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "hermitcore"
TESTS_ARCH = ROOT / "tests" / "architecture" / "test_architectural_boundaries.py"

PDF_CAPABILITIES_PATH = SRC / "reporting" / "pdf_capabilities.py"
PDF_REPORT_PATH = SRC / "reporting" / "pdf_report.py"
PDF_CHARTS_PATH = SRC / "reporting" / "pdf_charts.py"
HISTORY_PATH = SRC / "history.py"

PDF_CAPABILITIES_CONTENT = '''"""Passive capability probe for the optional offline PDF backend (`fpdf2`)."""

from __future__ import annotations


def is_pdf_backend_available() -> bool:
    """Return True when dedicated `fpdf2` package is importable offline."""
    try:
        import fpdf  # noqa: F401
    except ImportError:
        return False
    return True
'''

CYCLE_TEST_SNIPPET = '''

def _resolve_module_name(py_file: Path) -> str:
    rel = py_file.relative_to(SRC_ROOT)
    parts = rel.with_suffix("").parts
    if parts == ("__init__",):
        return "hermitcore"
    if parts[-1] == "__init__":
        return "hermitcore." + ".".join(parts[:-1])
    return "hermitcore." + ".".join(parts)


def _find_internal_import_cycles() -> list[list[str]]:
    """Detect strongly connected components (import cycles) inside src/hermitcore via Tarjan SCC."""
    graph: dict[str, set[str]] = {}
    for py_file in _iter_python_files(SRC_ROOT):
        mod_name = _resolve_module_name(py_file)
        deps = graph.setdefault(mod_name, set())
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        is_pkg_init = py_file.name == "__init__.py"
        base_parts = mod_name.split(".") if is_pkg_init else mod_name.split(".")[:-1]

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "hermitcore" or alias.name.startswith("hermitcore."):
                        deps.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                target: str | None = None
                if node.level == 0 and node.module:
                    if node.module == "hermitcore" or node.module.startswith("hermitcore."):
                        target = node.module
                elif node.level > 0:
                    up = node.level - 1
                    prefix = base_parts[: len(base_parts) - up] if up < len(base_parts) else []
                    parts = prefix + ([node.module] if node.module else [])
                    candidate = ".".join(parts)
                    if candidate == "hermitcore" or candidate.startswith("hermitcore."):
                        target = candidate
                if target and target != mod_name:
                    deps.add(target)

    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)

        for w in sorted(graph.get(v, ())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])

        if lowlink[v] == indices[v]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                scc.append(w)
                if w == v:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for node in sorted(graph):
        if node not in indices:
            strongconnect(node)

    return cycles


def test_no_internal_import_cycles() -> None:
    """Acyclic Dependencies Principle: src/hermitcore must contain zero internal import cycles."""
    cycles = _find_internal_import_cycles()
    formatted = [" <-> ".join(cycle) for cycle in cycles]
    assert not cycles, "Internal import cycle(s) detected:\\n" + "\\n".join(formatted)
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def ensure_pdf_capabilities() -> bool:
    if PDF_CAPABILITIES_PATH.exists():
        if PDF_CAPABILITIES_PATH.read_text(encoding="utf-8") == PDF_CAPABILITIES_CONTENT:
            return False
    PDF_CAPABILITIES_PATH.write_text(PDF_CAPABILITIES_CONTENT, encoding="utf-8")
    return True


def update_pdf_report() -> bool:
    text = PDF_REPORT_PATH.read_text(encoding="utf-8")
    reexport_line = "from hermitcore.reporting.pdf_capabilities import is_pdf_backend_available"
    tree = ast.parse(text, filename=str(PDF_REPORT_PATH))

    func_node = next(
        (
            n for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "is_pdf_backend_available"
        ),
        None,
    )
    has_reexport = reexport_line in text

    if func_node is None and has_reexport:
        return False

    lines = text.splitlines(keepends=True)

    # 1. Remove inline definition if present
    if func_node is not None and func_node.end_lineno is not None:
        start_idx = func_node.lineno - 1
        end_idx = func_node.end_lineno
        # Collapse up to 2 trailing blank lines left by the removed function
        while end_idx < len(lines) and lines[end_idx].strip() == "" and (end_idx - func_node.end_lineno) < 2:
            end_idx += 1
        del lines[start_idx:end_idx]

    updated = "".join(lines)

    # 2. Add re-export near existing reporting imports if missing
    if reexport_line not in updated:
        anchor = "from hermitcore.reporting.pdf_charts import render_vector_chart\n"
        if anchor in updated:
            updated = updated.replace(anchor, f"{reexport_line}\n{anchor}", 1)
        else:
            updated = updated.replace(
                "from __future__ import annotations\n",
                f"from __future__ import annotations\n\n{reexport_line}\n",
                1,
            )

    PDF_REPORT_PATH.write_text(updated, encoding="utf-8")
    return True


def replace_exact(path: Path, old: str, new: str) -> bool:
    text = path.read_text(encoding="utf-8")
    if new in text and old not in text:
        return False
    if old not in text:
        raise RuntimeError(f"Expected snippet not found in {path}: {old!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return True


def update_architecture_tests() -> bool:
    text = TESTS_ARCH.read_text(encoding="utf-8")
    if "def test_no_internal_import_cycles(" in text:
        return False
    updated = text.rstrip() + "\n" + CYCLE_TEST_SNIPPET.lstrip("\n")
    TESTS_ARCH.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    changed: list[Path] = []

    if ensure_pdf_capabilities():
        changed.append(PDF_CAPABILITIES_PATH)
    if update_pdf_report():
        changed.append(PDF_REPORT_PATH)
    if replace_exact(
        HISTORY_PATH,
        "from hermitcore.reporting.pdf_report import is_pdf_backend_available",
        "from hermitcore.reporting.pdf_capabilities import is_pdf_backend_available",
    ):
        changed.append(HISTORY_PATH)
    if replace_exact(
        PDF_CHARTS_PATH,
        "from hermitcore.reporting.presentation import ChartSpec",
        "from hermitcore.reporting.presentation_models import ChartSpec",
    ):
        changed.append(PDF_CHARTS_PATH)
    if update_architecture_tests():
        changed.append(TESTS_ARCH)

    for target in (PDF_CAPABILITIES_PATH, PDF_REPORT_PATH, HISTORY_PATH, PDF_CHARTS_PATH, TESTS_ARCH):
        validate_python_file(target)

    if changed:
        print("Modified/created and validated:")
        for p in changed:
            print(f"  - {p.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). All targets validated.")


if __name__ == "__main__":
    main()