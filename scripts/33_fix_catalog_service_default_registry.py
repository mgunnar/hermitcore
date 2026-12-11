"""Ensure RuleCatalogService initializes `self._registry` with `build_default_registry()` when omitted.

Updates:
- src/hermitcore/service/catalog_service.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
CATALOG_SERVICE_PATH: Path = PROJECT_ROOT / "src" / "hermitcore" / "service" / "catalog_service.py"


def main() -> None:
    source = CATALOG_SERVICE_PATH.read_text(encoding="utf-8")

    import_line = "from hermitcore.core.registry import build_default_registry\n"
    if import_line not in source:
        anchor = "from __future__ import annotations\n\n"
        if anchor not in source:
            raise RuntimeError("Could not locate future annotations header in catalog_service.py")
        source = source.replace(anchor, anchor + import_line, 1)

    old_init = "        self._registry = registry\n"
    new_init = "        self._registry = registry or build_default_registry()\n"
    if new_init not in source:
        if old_init not in source:
            raise RuntimeError("Could not locate `self._registry = registry` in catalog_service.py")
        source = source.replace(old_init, new_init, 1)

    CATALOG_SERVICE_PATH.write_text(source, encoding="utf-8")
    print(f"Updated -> {CATALOG_SERVICE_PATH.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()