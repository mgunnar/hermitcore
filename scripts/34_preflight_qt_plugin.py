"""Read-only pre-flight AST inspection of `src/hermitcore/plugins/qt/` before modular decomposition.

Creates:
- artifacts/qt_plugin_seams.json
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_PKG_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt"
QT_PLUGIN_PATH: Path = QT_PKG_DIR / "plugin.py"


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


def _collect_inbound_qt_imports() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for folder in ("src", "frontend", "tests"):
        base = PROJECT_ROOT / folder
        if not base.is_dir():
            continue
        for py_file in sorted(base.rglob("*.py")):
            if py_file.parent == QT_PKG_DIR:
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            rel = py_file.relative_to(PROJECT_ROOT).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("hermitcore.plugins.qt"):
                    records.append(
                        {
                            "file": rel,
                            "lineno": node.lineno,
                            "module": node.module,
                            "names": [alias.name for alias in node.names],
                        }
                    )
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("hermitcore.plugins.qt"):
                            records.append(
                                {
                                    "file": rel,
                                    "lineno": node.lineno,
                                    "module": alias.name,
                                    "names": [alias.asname or alias.name],
                                }
                            )
    return records


def _inspect_qt_plugin(file_path: Path) -> dict[str, Any]:
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))

    imports: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []
    functions: list[dict[str, Any]] = []
    classes: list[dict[str, Any]] = []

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

    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            imports.append(
                {
                    "module": node.module,
                    "names": [a.name for a in node.names],
                }
            )
        elif isinstance(node, ast.Import):
            imports.append(
                {
                    "module": "import",
                    "names": [a.name for a in node.names],
                }
            )
        elif isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if targets:
                constants.append(
                    {
                        "names": targets,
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
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            refs = sorted(
                {
                    n.id
                    for n in ast.walk(node)
                    if isinstance(n, ast.Name) and n.id in top_level_names and n.id != node.name
                }
            )
            functions.append(
                {
                    "name": node.name,
                    "lineno": node.lineno,
                    "end_lineno": node.end_lineno or node.lineno,
                    "loc": (node.end_lineno or node.lineno) - node.lineno + 1,
                    "signature": _format_signature(node),
                    "references_top_level": refs,
                }
            )
        elif isinstance(node, ast.ClassDef):
            methods: list[dict[str, Any]] = []
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    refs = sorted(
                        {
                            n.id
                            for n in ast.walk(item)
                            if isinstance(n, ast.Name) and n.id in top_level_names
                        }
                    )
                    methods.append(
                        {
                            "name": item.name,
                            "lineno": item.lineno,
                            "end_lineno": item.end_lineno or item.lineno,
                            "loc": (item.end_lineno or item.lineno) - item.lineno + 1,
                            "signature": _format_signature(item),
                            "references_top_level": refs,
                        }
                    )
            classes.append(
                {
                    "name": node.name,
                    "bases": [ast.unparse(b) for b in node.bases],
                    "lineno": node.lineno,
                    "end_lineno": node.end_lineno or node.lineno,
                    "loc": (node.end_lineno or node.lineno) - node.lineno + 1,
                    "methods": methods,
                }
            )

    return {
        "relative_path": file_path.relative_to(PROJECT_ROOT).as_posix(),
        "total_lines": len(source.splitlines()),
        "imports": imports,
        "constants": constants,
        "functions": functions,
        "classes": classes,
    }


def main() -> None:
    pkg_files = sorted(p.name for p in QT_PKG_DIR.glob("*.py"))
    init_file = QT_PKG_DIR / "__init__.py"
    init_content = init_file.read_text(encoding="utf-8") if init_file.is_file() else "(missing)"

    inbound = _collect_inbound_qt_imports()
    plugin_report = _inspect_qt_plugin(QT_PLUGIN_PATH)

    payload = {
        "package_files": pkg_files,
        "init_content": init_content,
        "inbound_imports": inbound,
        "plugin": plugin_report,
    }

    artifacts_dir = PROJECT_ROOT / "artifacts"
    artifacts_dir.mkdir(exist_ok=True)
    out_file = artifacts_dir / "qt_plugin_seams.json"
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Exported Qt plugin seams -> {out_file.relative_to(PROJECT_ROOT)}\n")
    print(f"=== 1. Files in src/hermitcore/plugins/qt/ ===\n  {pkg_files}\n")
    print(f"=== 2. Content of src/hermitcore/plugins/qt/__init__.py ===\n{init_content}\n")

    print("=== 3. Inbound Imports in Repo ===")
    for item in inbound:
        print(f"  {item['file']}:L{item['lineno']} -> from {item['module']} import {item['names']}")

    print(f"\n=== 4. Top-Level Structure of plugin.py ({plugin_report['total_lines']} LOC) ===")
    print(f"Constants/Tables ({len(plugin_report['constants'])}):")
    for c in plugin_report["constants"]:
        print(f"  L{c['lineno']:04d}-L{c['end_lineno']:04d} ({c['loc']:03d} LOC): {c['names']}")

    print(f"\nTop-Level Functions ({len(plugin_report['functions'])}):")
    for fn in plugin_report["functions"]:
        print(
            f"  L{fn['lineno']:04d}-L{fn['end_lineno']:04d} ({fn['loc']:03d} LOC): "
            f"{fn['signature']} -> refs={fn['references_top_level']}"
        )

    print(f"\nClasses ({len(plugin_report['classes'])}):")
    for cls in plugin_report["classes"]:
        print(f"  class {cls['name']}({', '.join(cls['bases'])}) L{cls['lineno']:04d}-L{cls['end_lineno']:04d} ({cls['loc']} LOC)")
        for m in cls["methods"]:
            print(
                f"    L{m['lineno']:04d}-L{m['end_lineno']:04d} ({m['loc']:03d} LOC): "
                f"{m['signature']} -> refs={m['references_top_level']}"
            )


if __name__ == "__main__":
    main()