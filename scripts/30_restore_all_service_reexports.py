"""Scan repo-wide imports from `hermitcore.service` and restore all required re-exports.

Updates:
- src/hermitcore/service/__init__.py
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
SERVICE_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "service"
CONTRACTS_PATH: Path = SERVICE_DIR / "contracts.py"
SHARED_PATH: Path = SERVICE_DIR / "_shared.py"
INIT_PATH: Path = SERVICE_DIR / "__init__.py"

SERVICE_EXPORTS: dict[str, str] = {
    "AuditBackendService": "hermitcore.service.backend",
    "RuleCatalogService": "hermitcore.service.catalog_service",
    "WorkspacePreferencesService": "hermitcore.service.preferences_service",
    "AuditQueryService": "hermitcore.service.query_service",
    "ScanExecutionService": "hermitcore.service.scan_service",
}


def _collect_module_symbols(file_path: Path) -> set[str]:
    if not file_path.is_file():
        return set()
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))

    symbols: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                symbols.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    symbols.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if not node.target.id.startswith("_"):
                symbols.add(node.target.id)
        elif hasattr(ast, "TypeAlias") and isinstance(node, ast.TypeAlias):
            if not node.name.id.startswith("_"):
                symbols.add(node.name.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                exported_name = alias.asname or alias.name.split(".")[0]
                if not exported_name.startswith("_"):
                    symbols.add(exported_name)
    return symbols


def _collect_repo_wide_service_imports() -> set[str]:
    needed: set[str] = set()
    for folder_name in ("src", "frontend", "tests"):
        base_dir = PROJECT_ROOT / folder_name
        if not base_dir.is_dir():
            continue
        for py_file in base_dir.rglob("*.py"):
            if py_file.resolve() == INIT_PATH.resolve():
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "hermitcore.service":
                    for alias in node.names:
                        if alias.name != "*":
                            needed.add(alias.name)
    return needed


def _collect_head_init_symbols() -> set[str]:
    proc = subprocess.run(
        ["git", "show", "HEAD:src/hermitcore/service/__init__.py"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return set()

    tree = ast.parse(proc.stdout)
    symbols: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    symbols.add(alias.asname or alias.name)
    return symbols


def _find_defining_module_in_src(symbol: str) -> str | None:
    src_root = PROJECT_ROOT / "src" / "hermitcore"
    for py_file in sorted(src_root.rglob("*.py")):
        if py_file.parent == SERVICE_DIR:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            defined = False
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == symbol:
                defined = True
            elif isinstance(node, ast.Assign):
                defined = any(isinstance(t, ast.Name) and t.id == symbol for t in node.targets)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == symbol:
                defined = True
            if defined:
                rel = py_file.relative_to(PROJECT_ROOT / "src").with_suffix("")
                parts = list(rel.parts)
                if parts[-1] == "__init__":
                    parts = parts[:-1]
                return ".".join(parts)
    return None


def main() -> None:
    contract_symbols = _collect_module_symbols(CONTRACTS_PATH)
    shared_symbols = _collect_module_symbols(SHARED_PATH)
    repo_needed = _collect_repo_wide_service_imports()
    head_symbols = _collect_head_init_symbols()

    requested_extra = (repo_needed | head_symbols) - set(SERVICE_EXPORTS) - contract_symbols

    imports_by_module: dict[str, list[str]] = {}

    for sym, mod in SERVICE_EXPORTS.items():
        imports_by_module.setdefault(mod, []).append(sym)

    for sym in sorted(contract_symbols):
        imports_by_module.setdefault("hermitcore.service.contracts", []).append(sym)

    unresolved: list[str] = []
    for sym in sorted(requested_extra):
        if sym in shared_symbols:
            imports_by_module.setdefault("hermitcore.service._shared", []).append(sym)
        else:
            defining_mod = _find_defining_module_in_src(sym)
            if defining_mod is not None:
                imports_by_module.setdefault(defining_mod, []).append(sym)
            else:
                unresolved.append(sym)

    if unresolved:
        raise RuntimeError(f"Could not resolve modules for symbols imported from hermitcore.service: {unresolved}")

    import_lines: list[str] = []
    all_symbols: list[str] = []

    for mod in sorted(imports_by_module):
        names = sorted(set(imports_by_module[mod]))
        all_symbols.extend(names)
        if len(names) == 1:
            import_lines.append(f"from {mod} import {names[0]}")
        else:
            joined = ",\n    ".join(names)
            import_lines.append(f"from {mod} import (\n    {joined},\n)")

    all_block = ",\n    ".join(f'"{sym}"' for sym in sorted(set(all_symbols)))
    init_code = (
        '"""Service layer exposing segregated ISP protocols, DTOs, theme helpers, and domain services."""\n\n'
        "from __future__ import annotations\n\n"
        + "\n".join(import_lines)
        + "\n\n__all__ = [\n"
        + f"    {all_block},\n"
        + "]\n"
    )

    INIT_PATH.write_text(init_code, encoding="utf-8")
    extra_resolved = sorted(requested_extra)
    print(f"Updated -> {INIT_PATH.relative_to(PROJECT_ROOT)} ({len(set(all_symbols))} total exports)")
    print(f"Restored extra re-exports: {extra_resolved}")


if __name__ == "__main__":
    main()