"""Restore backward-compatible DTO and type re-exports in `hermitcore.service.__init__`.

Updates:
- src/hermitcore/service/__init__.py
"""

from __future__ import annotations

import ast
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
SERVICE_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "service"
CONTRACTS_PATH: Path = SERVICE_DIR / "contracts.py"
INIT_PATH: Path = SERVICE_DIR / "__init__.py"


def _collect_public_contract_exports(contracts_file: Path) -> list[str]:
    source = contracts_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(contracts_file))

    exports: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                exports.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    exports.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if not node.target.id.startswith("_"):
                exports.add(node.target.id)
        elif hasattr(ast, "TypeAlias") and isinstance(node, ast.TypeAlias):
            if not node.name.id.startswith("_"):
                exports.add(node.name.id)

    return sorted(exports)


def main() -> None:
    contract_symbols = _collect_public_contract_exports(CONTRACTS_PATH)

    service_symbols = [
        "AuditBackendService",
        "AuditQueryService",
        "RuleCatalogService",
        "ScanExecutionService",
        "WorkspacePreferencesService",
    ]

    all_exports = sorted(set(contract_symbols) | set(service_symbols))

    contracts_import_block = ",\n    ".join(contract_symbols)
    all_block = ",\n    ".join(f'"{sym}"' for sym in all_exports)

    init_code = (
        '"""Service layer exposing segregated ISP protocols, DTOs, domain services, and composite Facade."""\n\n'
        "from __future__ import annotations\n\n"
        "from hermitcore.service.backend import AuditBackendService\n"
        "from hermitcore.service.catalog_service import RuleCatalogService\n"
        "from hermitcore.service.contracts import (\n"
        f"    {contracts_import_block},\n"
        ")\n"
        "from hermitcore.service.preferences_service import WorkspacePreferencesService\n"
        "from hermitcore.service.query_service import AuditQueryService\n"
        "from hermitcore.service.scan_service import ScanExecutionService\n\n"
        "__all__ = [\n"
        f"    {all_block},\n"
        "]\n"
    )

    INIT_PATH.write_text(init_code, encoding="utf-8")
    print(f"Updated -> {INIT_PATH.relative_to(PROJECT_ROOT)} ({len(all_exports)} exported symbols)")


if __name__ == "__main__":
    main()