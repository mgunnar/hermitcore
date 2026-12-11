"""Read-only pre-flight AST inspection of `frontend/flet_app/views/results_view.py`.

Creates:
- artifacts/results_view_seams.json
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
VIEWS_DIR: Path = PROJECT_ROOT / "frontend" / "flet_app" / "views"
RESULTS_VIEW_PATH: Path = VIEWS_DIR / "results_view.py"

_SECTION_COMMENT_RE = re.compile(
    r"^\s*#\s*(?:[-=]{3,}|(?:\d+[a-z]?|[A-Z])\.\s+.+|Tab\s+\d+.+|Section\s+.+|---.+)",
    re.IGNORECASE,
)


def _format_arg(arg: ast.arg, default: ast.expr | None = None) -> str:
    rendered = arg.arg
    if arg.annotation is not None:
        rendered += f": {ast.unparse(arg.annotation)}"
    if default is not None:
        rendered += f" = {ast.unparse(default)}"
    return rendered


def _format_signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    parts: list[str] = []
    positional = list(fn.args.posonlyargs) + list(fn.args.args)
    defaults = [None] * (len(positional) - len(fn.args.defaults)) + list(fn.args.defaults)

    for idx, (arg, default) in enumerate(zip(positional, defaults, strict=True)):
        parts.append(_format_arg(arg, default))
        if fn.args.posonlyargs and idx == len(fn.args.posonlyargs) - 1:
            parts.append("/")

    if fn.args.vararg is not None:
        parts.append(f"*{_format_arg(fn.args.vararg)}")
    elif fn.args.kwonlyargs:
        parts.append("*")

    for kw_arg, kw_default in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True):
        parts.append(_format_arg(kw_arg, kw_default))

    if fn.args.kwarg is not None:
        parts.append(f"**{_format_arg(fn.args.kwarg)}")

    ret = f" -> {ast.unparse(fn.returns)}" if fn.returns is not None else ""
    prefix = "async def " if isinstance(fn, ast.AsyncFunctionDef) else "def "
    return f"{prefix}{fn.name}({', '.join(parts)}){ret}"


def _collect_inbound_results_view_imports() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for folder in ("src", "frontend", "tests"):
        base = PROJECT_ROOT / folder
        if not base.is_dir():
            continue
        for py_file in sorted(base.rglob("*.py")):
            if py_file.resolve() == RESULTS_VIEW_PATH.resolve():
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            rel = py_file.relative_to(PROJECT_ROOT).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and "results_view" in node.module:
                    records.append(
                        {
                            "file": rel,
                            "lineno": node.lineno,
                            "module": node.module,
                            "names": [a.name for a in node.names],
                        }
                    )
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if "results_view" in alias.name:
                            records.append(
                                {
                                    "file": rel,
                                    "lineno": node.lineno,
                                    "module": alias.name,
                                    "names": [alias.asname or alias.name],
                                }
                            )
    return records


def _collect_param_and_local_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names: set[str] = set()
    for arg in list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs):
        names.add(arg.arg)
    if fn.args.vararg:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        names.add(fn.args.kwarg.arg)

    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not fn:
            names.add(node.name)
    return names


def _analyze_large_function_internals(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    lines: list[str],
    top_level_names: set[str],
) -> dict[str, Any]:
    outer_locals: set[str] = set()
    for arg in list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs):
        outer_locals.add(arg.arg)
    if fn.args.vararg:
        outer_locals.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        outer_locals.add(fn.args.kwarg.arg)

    nested_defs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for stmt in fn.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nested_defs.append(stmt)
            outer_locals.add(stmt.name)
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    outer_locals.add(t.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            outer_locals.add(stmt.target.id)

    nested_names = {nd.name for nd in nested_defs}
    closures_report: list[dict[str, Any]] = []

    for nd in nested_defs:
        inner_bound = _collect_param_and_local_names(nd)
        nonlocals: set[str] = set()
        for sub in ast.walk(nd):
            if isinstance(sub, ast.Nonlocal):
                nonlocals.update(sub.names)

        loaded = {
            sub.id
            for sub in ast.walk(nd)
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load)
        }
        captured_outer = sorted((loaded - inner_bound) & outer_locals)
        captured_top = sorted((loaded - inner_bound) & top_level_names)
        calls_siblings = sorted(loaded & nested_names - {nd.name})

        closures_report.append(
            {
                "name": nd.name,
                "lineno": nd.lineno,
                "end_lineno": nd.end_lineno or nd.lineno,
                "loc": (nd.end_lineno or nd.lineno) - nd.lineno + 1,
                "signature": _format_signature(nd),
                "nonlocals": sorted(nonlocals),
                "captured_outer_vars": captured_outer,
                "calls_sibling_closures": calls_siblings,
                "references_top_level": captured_top,
            }
        )

    section_comments: list[dict[str, Any]] = []
    end_ln = fn.end_lineno or len(lines)
    for ln in range(fn.lineno, end_ln + 1):
        raw = lines[ln - 1]
        stripped = raw.strip()
        if stripped.startswith("#") and (_SECTION_COMMENT_RE.match(raw) or len(stripped) >= 48):
            section_comments.append({"lineno": ln, "text": stripped})

    return {
        "outer_local_count": len(outer_locals),
        "nested_closures": closures_report,
        "section_comments": section_comments,
    }


def main() -> None:
    source = RESULTS_VIEW_PATH.read_text(encoding="utf-8")
    lines = source.splitlines()
    tree = ast.parse(source, filename=str(RESULTS_VIEW_PATH))

    view_files = sorted(p.name for p in VIEWS_DIR.glob("*.py"))
    init_path = VIEWS_DIR / "__init__.py"
    init_content = init_path.read_text(encoding="utf-8") if init_path.is_file() else "(missing)"
    inbound = _collect_inbound_results_view_imports()

    top_level_names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            top_level_names.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    top_level_names.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            top_level_names.add(node.target.id)

    imports: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []
    classes: list[dict[str, Any]] = []
    functions: list[dict[str, Any]] = []

    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            imports.append({"module": node.module, "names": [a.name for a in node.names]})
        elif isinstance(node, ast.Import):
            imports.append({"module": "import", "names": [a.name for a in node.names]})
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if names:
                constants.append(
                    {
                        "names": names,
                        "lineno": node.lineno,
                        "end_lineno": node.end_lineno or node.lineno,
                        "loc": (node.end_lineno or node.lineno) - node.lineno + 1,
                    }
                )
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            constants.append(
                {
                    "names": [node.target.id],
                    "lineno": node.lineno,
                    "end_lineno": node.end_lineno or node.lineno,
                    "loc": (node.end_lineno or node.lineno) - node.lineno + 1,
                }
            )
        elif isinstance(node, ast.ClassDef):
            methods = [
                {
                    "name": item.name,
                    "lineno": item.lineno,
                    "end_lineno": item.end_lineno or item.lineno,
                    "loc": (item.end_lineno or item.lineno) - item.lineno + 1,
                    "signature": _format_signature(item),
                }
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            classes.append(
                {
                    "name": node.name,
                    "lineno": node.lineno,
                    "end_lineno": node.end_lineno or node.lineno,
                    "loc": (node.end_lineno or node.lineno) - node.lineno + 1,
                    "methods": methods,
                }
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            loc = (node.end_lineno or node.lineno) - node.lineno + 1
            fn_entry: dict[str, Any] = {
                "name": node.name,
                "lineno": node.lineno,
                "end_lineno": node.end_lineno or node.lineno,
                "loc": loc,
                "signature": _format_signature(node),
            }
            if loc >= 100:
                fn_entry["internals"] = _analyze_large_function_internals(node, lines, top_level_names)
            functions.append(fn_entry)

    payload = {
        "views_dir_files": view_files,
        "views_init_content": init_content,
        "inbound_imports": inbound,
        "total_lines": len(lines),
        "imports": imports,
        "constants": constants,
        "classes": classes,
        "functions": functions,
    }

    artifacts_dir = PROJECT_ROOT / "artifacts"
    artifacts_dir.mkdir(exist_ok=True)
    out_file = artifacts_dir / "results_view_seams.json"
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Exported results_view seams -> {out_file.relative_to(PROJECT_ROOT)}\n")
    print(f"=== 1. Files in frontend/flet_app/views/ ===\n  {view_files}\n")
    print(f"=== 2. Inbound Imports of results_view ({len(inbound)}) ===")
    for item in inbound:
        print(f"  {item['file']}:L{item['lineno']} -> from {item['module']} import {item['names']}")

    print(f"\n=== 3. Top-Level Structure of results_view.py ({len(lines)} LOC) ===")
    print(f"Constants ({len(constants)}):")
    for c in constants:
        print(f"  L{c['lineno']:04d}-L{c['end_lineno']:04d} ({c['loc']:03d} LOC): {c['names']}")

    print(f"\nClasses ({len(classes)}):")
    for cls in classes:
        print(f"  class {cls['name']} L{cls['lineno']:04d}-L{cls['end_lineno']:04d} ({cls['loc']:03d} LOC)")

    print(f"\nTop-Level Functions ({len(functions)}):")
    for fn in functions:
        print(f"  L{fn['lineno']:04d}-L{fn['end_lineno']:04d} ({fn['loc']:03d} LOC): {fn['signature']}")
        internals = fn.get("internals")
        if internals:
            print(f"    -> Outer locals: {internals['outer_local_count']}, Nested closures: {len(internals['nested_closures'])}")
            for cl in internals["nested_closures"]:
                print(
                    f"       * L{cl['lineno']:04d}-L{cl['end_lineno']:04d} ({cl['loc']:03d} LOC): {cl['name']}() "
                    f"| captures={len(cl['captured_outer_vars'])} | siblings={cl['calls_sibling_closures']}"
                )
            print(f"    -> Section comments ({len(internals['section_comments'])}):")
            for sc in internals["section_comments"]:
                print(f"       # L{sc['lineno']:04d}: {sc['text']}")


if __name__ == "__main__":
    main()