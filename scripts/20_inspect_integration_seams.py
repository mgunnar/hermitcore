"""Inspect exact function signatures and class interfaces at pipeline/service integration seams.

Creates:
- artifacts/integration_seams.json
"""

from __future__ import annotations

import ast
import inspect
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

TARGET_MODULES: tuple[str, ...] = (
    "hermitcore.pipeline",
    "hermitcore.analyzers.orchestrator",
    "hermitcore.reporting.writer",
    "hermitcore.core.consolidator",
    "hermitcore.service.contracts",
)


def _describe_module_ast(rel_path: str) -> dict[str, Any]:
    file_path = PROJECT_ROOT / rel_path
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=rel_path)

    functions: list[dict[str, Any]] = []
    classes: list[dict[str, Any]] = []

    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            args = [arg.arg for arg in node.args.args]
            kwonly = [arg.arg for arg in node.args.kwonlyargs]
            functions.append(
                {
                    "name": node.name,
                    "lineno": node.lineno,
                    "args": args,
                    "kwonlyargs": kwonly,
                    "returns": ast.unparse(node.returns) if node.returns else None,
                }
            )
        elif isinstance(node, ast.ClassDef):
            methods = [
                item.name
                for item in node.body
                if isinstance(item, ast.FunctionDef) and not item.name.startswith("__")
            ]
            classes.append(
                {
                    "name": node.name,
                    "lineno": node.lineno,
                    "methods": methods,
                }
            )

    return {
        "relative_path": rel_path,
        "functions": functions,
        "classes": classes,
    }


def main() -> None:
    src_dir = PROJECT_ROOT / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))

    seams_report: dict[str, Any] = {
        "ast_structure": {},
        "runtime_signatures": {},
    }

    rel_paths = [
        "src/hermitcore/pipeline.py",
        "src/hermitcore/analyzers/orchestrator.py",
        "src/hermitcore/reporting/writer.py",
        "src/hermitcore/core/consolidator.py",
        "src/hermitcore/service/contracts.py",
    ]
    for rel_path in rel_paths:
        seams_report["ast_structure"][rel_path] = _describe_module_ast(rel_path)

    for mod_name in TARGET_MODULES:
        module = __import__(mod_name, fromlist=["*"])
        mod_sigs: dict[str, str] = {}
        for attr_name, obj in vars(module).items():
            if attr_name.startswith("_"):
                continue
            if inspect.isfunction(obj) and obj.__module__ == mod_name:
                mod_sigs[attr_name] = str(inspect.signature(obj))
            elif inspect.isclass(obj) and obj.__module__ == mod_name:
                for method_name, method_obj in vars(obj).items():
                    if not method_name.startswith("_") and inspect.isfunction(method_obj):
                        mod_sigs[f"{attr_name}.{method_name}"] = str(inspect.signature(method_obj))
        seams_report["runtime_signatures"][mod_name] = mod_sigs

    artifacts_dir = PROJECT_ROOT / "artifacts"
    artifacts_dir.mkdir(exist_ok=True)
    out_file = artifacts_dir / "integration_seams.json"
    out_file.write_text(json.dumps(seams_report, indent=2), encoding="utf-8")

    print(f"Exported integration seams -> {out_file.relative_to(PROJECT_ROOT)}\n")
    for mod_name, sigs in seams_report["runtime_signatures"].items():
        if mod_name == "hermitcore.service.contracts":
            print(f"[{mod_name}] ({len(sigs)} protocol/DTO methods recorded in JSON)")
            continue
        print(f"[{mod_name}]")
        for symbol, sig in sigs.items():
            print(f"  {symbol}{sig}")


if __name__ == "__main__":
    main()