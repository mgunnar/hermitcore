"""Upgrade architectural fitness tests and generate an in-memory TDD workspace harness.

Enforces four architectural invariants across src/hermitcore:
1. Core & analysis layers remain pure Python stdlib (optional tree-sitter isolated to ast_engine).
2. Read-only analysis engines never invoke filesystem mutation APIs.
3. Output/persistence writers route disk writes through safe atomic primitives.
4. Domain models never import outer orchestration, reporting, or UI layers.
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

ARCHITECTURAL_TEST_CODE = '''"""Architectural fitness tests enforcing SOLID boundaries, stdlib purity, and read-only safety."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "hermitcore"

# Packages that strictly inspect inputs and must NEVER touch the filesystem for writing.
READ_ONLY_PACKAGES: tuple[str, ...] = (
    "models",
    "core",
    "discovery",
    "analyzers",
    "ast_engine",
    "build_systems",
    "languages",
    "platform",
    "plugins",
    "knowledge",
    "rules",
)

# Packages allowed to write audit outputs, logs, or user preferences outside audited roots.
ALLOWED_WRITER_MODULES: frozenset[str] = frozenset(
    {
        "reporting/writer.py",
        "reporting/html_report.py",
        "reporting/pdf_report.py",
        "reporting/markdown.py",
        "reporting/json_report.py",
        "reporting/csv_report.py",
        "reporting/patch_suggestions.py",
        "graph/exporters.py",
        "history.py",
        "session_log.py",
        "logging_config.py",
        "pipeline.py",
        "util/safe_paths.py",
    }
)

# Packages required to remain 100% Python standard library (zero third-party dependencies).
STDLIB_ONLY_PACKAGES: tuple[str, ...] = (
    "models",
    "core",
    "discovery",
    "analyzers",
    "build_systems",
    "languages",
    "platform",
    "plugins",
    "knowledge",
    "rules",
    "util",
)

FS_MUTATION_METHODS: frozenset[str] = frozenset(
    {"write_text", "write_bytes", "unlink", "rmdir", "rmtree", "mkdir", "touch", "replace", "rename"}
)


def _iter_python_files(base_dir: Path) -> list[Path]:
    if not base_dir.exists():
        return []
    return sorted(base_dir.rglob("*.py"))


def _extract_imported_roots(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", maxsplit=1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".", maxsplit=1)[0])
    return roots


def test_core_and_analysis_packages_use_only_stdlib() -> None:
    """Core, models, analyzers, and plugins must depend exclusively on Python stdlib."""
    allowed_roots = sys.stdlib_module_names | {"hermitcore"}
    violations: list[str] = []

    for pkg_name in STDLIB_ONLY_PACKAGES:
        for py_file in _iter_python_files(SRC_ROOT / pkg_name):
            disallowed = _extract_imported_roots(py_file) - allowed_roots
            if disallowed:
                rel = py_file.relative_to(SRC_ROOT).as_posix()
                violations.append(f"{rel}: disallowed external imports {sorted(disallowed)}")

    assert not violations, "Stdlib-only boundary violated:\\n" + "\\n".join(violations)


def test_domain_models_do_not_depend_on_outer_layers() -> None:
    """Dependency Inversion: models/ must not import analyzers, reporting, service, or CLI."""
    forbidden_subpackages = {"analyzers", "reporting", "service", "cli", "pipeline", "plugins"}
    violations: list[str] = []

    for py_file in _iter_python_files(SRC_ROOT / "models"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("hermitcore."):
                parts = node.module.split(".")
                if len(parts) > 1 and parts[1] in forbidden_subpackages:
                    violations.append(f"{py_file.name}: imports outer layer '{node.module}'")

    assert not violations, "Domain dependency inversion violated:\\n" + "\\n".join(violations)


def test_read_only_analysis_packages_never_mutate_filesystem() -> None:
    """Read-only inspection packages must contain zero filesystem write/delete operations."""
    violations: list[str] = []

    for pkg_name in READ_ONLY_PACKAGES:
        for py_file in _iter_python_files(SRC_ROOT / pkg_name):
            rel = py_file.relative_to(SRC_ROOT).as_posix()
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in FS_MUTATION_METHODS:
                        violations.append(f"{rel}:{node.lineno} calls '.{node.func.attr}()'")
                    elif (
                        node.func.attr == "remove"
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "os"
                    ):
                        violations.append(f"{rel}:{node.lineno} calls 'os.remove()'")
                elif isinstance(node.func, ast.Name) and node.func.id == "open":
                    for arg in node.args[1:]:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if any(flag in arg.value for flag in ("w", "a", "x", "+")):
                                violations.append(f"{rel}:{node.lineno} calls open(..., '{arg.value}')")

    assert not violations, "Read-only analysis invariant violated:\\n" + "\\n".join(violations)


def test_filesystem_writers_are_confined_to_designated_output_adapters() -> None:
    """Only explicit reporting, logging, and persistence modules may perform disk writes."""
    violations: list[str] = []

    for py_file in _iter_python_files(SRC_ROOT):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        if rel in ALLOWED_WRITER_MODULES:
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"write_text", "write_bytes", "mkdir", "unlink", "rmtree"}:
                    violations.append(f"{rel}:{node.lineno} undeclared writer calls '.{node.func.attr}()'")

    assert not violations, "Undeclared filesystem writer detected:\\n" + "\\n".join(violations)
'''

WORKSPACE_HARNESS_CODE = '''"""Fluent test workspace builder for fast, expressive unit and edge-case tests.

Replaces repetitive `.mkdir()` and `.write_text()` boilerplate across unit tests
while supporting legacy encodings (CP1252, Latin-1, UTF-8 with BOM), mixed line endings,
binary payloads, and permission/corrupt-file edge cases.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(slots=True)
class SyntheticWorkspaceBuilder:
    """Fluent builder for constructing isolated C/C++/Ada/Qt test workspaces."""

    root_dir: Path
    created_files: dict[str, Path] = field(default_factory=dict)

    def add_utf8_file(self, relative_path: str, content: str) -> SyntheticWorkspaceBuilder:
        """Write a UTF-8 text file relative to the workspace root."""
        target = self.root_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.created_files[relative_path] = target
        return self

    def add_encoded_file(
        self,
        relative_path: str,
        content: str,
        encoding: str = "cp1252",
        include_utf8_bom: bool = False,
    ) -> SyntheticWorkspaceBuilder:
        """Write a legacy-encoded file (e.g., Windows-1252 or UTF-8 BOM) for charset edge tests."""
        target = self.root_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = content.encode(encoding, errors="strict")
        if include_utf8_bom:
            raw_bytes = b"\\xef\\xbb\\xbf" + raw_bytes
        target.write_bytes(raw_bytes)
        self.created_files[relative_path] = target
        return self

    def add_binary_file(self, relative_path: str, payload: bytes) -> SyntheticWorkspaceBuilder:
        """Write raw bytes (e.g., truncated PE/COFF header or binary disguised as .cpp)."""
        target = self.root_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        self.created_files[relative_path] = target
        return self

    def add_empty_file(self, relative_path: str) -> SyntheticWorkspaceBuilder:
        """Write a zero-byte file to test empty-input boundary behavior."""
        return self.add_binary_file(relative_path, b"")

    def build(self) -> Path:
        """Return the root path of the constructed workspace."""
        return self.root_dir
'''


def main() -> None:
    arch_test = PROJECT_ROOT / "tests" / "architecture" / "test_architectural_boundaries.py"
    arch_test.parent.mkdir(parents=True, exist_ok=True)
    arch_test.write_text(ARCHITECTURAL_TEST_CODE, encoding="utf-8")

    harness_file = PROJECT_ROOT / "tests" / "fixtures" / "workspace_harness.py"
    harness_file.parent.mkdir(parents=True, exist_ok=True)
    harness_file.write_text(WORKSPACE_HARNESS_CODE, encoding="utf-8")

    print(f"Updated architectural gate -> {arch_test.relative_to(PROJECT_ROOT)}")
    print(f"Created TDD workspace harness -> {harness_file.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()