"""Inspect AST structure, method signatures, and internal state dependencies of the service layer.

Creates:
- artifacts/service_backend_seams.json
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
CONTRACTS_PATH: Path = PROJECT_ROOT / "src" / "hermitcore" / "service" / "contracts.py"
BACKEND_PATH: Path = PROJECT_ROOT / "src" / "hermitcore" / "service" / "backend.py"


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


def _analyze_method_body(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, list[str]]:
    called_self_methods: set[str] = set()
    accessed_self_attrs: set[str] = set()
    assigned_self_attrs: set[str] = set()

    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                called_self_methods.add(node.func.attr)
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                if isinstance(node.ctx, ast.Store):
                    assigned_self_attrs.add(node.attr)
                else:
                    accessed_self_attrs.add(node.attr)

    accessed_only = sorted(accessed_self_attrs - called_self_methods)
    return {
        "called_self_methods": sorted(called_self_methods),
        "accessed_self_attrs": accessed_only,
        "assigned_self_attrs": sorted(assigned_self_attrs),
    }


def _classify_isp_slice(method_name: str) -> str:
    lowered = method_name.lower()
    if any(tok in lowered for tok in ("scan", "verify", "verifier", "clang", "sandbox", "patch")):
        return "ScanExecutionService"
    if any(tok in lowered for tok in ("rule", "catalog", "kb", "knowledge", "vuln")):
        return "RuleCatalogService"
    if any(tok in lowered for tok in ("pref", "theme", "config", "setting", "doctor", "diagnos", "env")):
        return "WorkspacePreferencesService"
    return "AuditQueryService"


def _inspect_file(file_path: Path) -> dict[str, Any]:
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))

    top_functions: list[dict[str, Any]] = []
    classes: list[dict[str, Any]] = []

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_functions.append(
                {
                    "name": node.name,
                    "lineno": node.lineno,
                    "end_lineno": node.end_lineno or node.lineno,
                    "signature": _format_signature(node),
                }
            )
        elif isinstance(node, ast.ClassDef):
            bases = [ast.unparse(base) for base in node.bases]
            methods: list[dict[str, Any]] = []
            fields: list[str] = []

            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    fields.append(f"{item.target.id}: {ast.unparse(item.annotation)}")
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    body_deps = _analyze_method_body(item)
                    methods.append(
                        {
                            "name": item.name,
                            "is_public": not item.name.startswith("_"),
                            "lineno": item.lineno,
                            "end_lineno": item.end_lineno or item.lineno,
                            "loc": (item.end_lineno or item.lineno) - item.lineno + 1,
                            "signature": _format_signature(item),
                            "isp_slice": _classify_isp_slice(item.name)
                            if not item.name.startswith("_")
                            else "internal_helper",
                            **body_deps,
                        }
                    )

            classes.append(
                {
                    "name": node.name,
                    "bases": bases,
                    "lineno": node.lineno,
                    "end_lineno": node.end_lineno or node.lineno,
                    "fields": fields,
                    "methods": methods,
                }
            )

    return {
        "relative_path": file_path.relative_to(PROJECT_ROOT).as_posix(),
        "total_lines": len(source.splitlines()),
        "top_functions": top_functions,
        "classes": classes,
    }


def main() -> None:
    contracts_info = _inspect_file(CONTRACTS_PATH)
    backend_info = _inspect_file(BACKEND_PATH)

    payload = {
        "contracts": contracts_info,
        "backend": backend_info,
    }

    artifacts_dir = PROJECT_ROOT / "artifacts"
    artifacts_dir.mkdir(exist_ok=True)
    out_file = artifacts_dir / "service_backend_seams.json"
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"Exported service seams -> {out_file.relative_to(PROJECT_ROOT)}\n")

    print("=== contracts.py Protocols & DTOs ===")
    for cls in contracts_info["classes"]:
        method_names = [m["name"] for m in cls["methods"]]
        print(f"  {cls['name']} (bases={cls['bases']}): fields={len(cls['fields'])}, methods={method_names}")

    print("\n=== backend.py Classes & Proposed ISP Slices ===")
    for cls in backend_info["classes"]:
        print(f"\nClass {cls['name']} (lines {cls['lineno']}-{cls['end_lineno']}):")
        by_slice: dict[str, list[dict[str, Any]]] = {}
        for method in cls["methods"]:
            by_slice.setdefault(method["isp_slice"], []).append(method)

        for slice_name in (
            "ScanExecutionService",
            "AuditQueryService",
            "RuleCatalogService",
            "WorkspacePreferencesService",
            "internal_helper",
        ):
            items = by_slice.get(slice_name, [])
            if not items:
                continue
            print(f"  [{slice_name}] ({len(items)} method(s))")
            for m in items:
                deps = f" -> calls={m['called_self_methods']}" if m["called_self_methods"] else ""
                print(f"    L{m['lineno']:04d} ({m['loc']:03d} LOC): {m['signature']}{deps}")


if __name__ == "__main__":
    main()