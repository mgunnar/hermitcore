"""Bootstrap the modular Hexagonal/SOLID directory structure and architectural fitness tests.

This script is idempotent: it creates missing directories, package initializers,
a strict quality/coverage configuration file, and an AST-based architectural test suite
that enforces stdlib-only purity in the core and read-only filesystem guarantees.
"""

from __future__ import annotations

from pathlib import Path

TARGET_PACKAGES: tuple[str, ...] = (
    "src/hermitcore",
    "src/hermitcore/domain",
    "src/hermitcore/application",
    "src/hermitcore/adapters",
    "src/hermitcore/adapters/scanners",
    "src/hermitcore/adapters/filesystem",
    "src/hermitcore/adapters/reporters",
    "src/hermitcore/adapters/ui",
    "tests",
    "tests/unit",
    "tests/integration",
    "tests/architecture",
    "tests/fixtures",
)

PYPROJECT_TEMPLATE = """[build-system]
requires = ["setuptools>=68.0"]
build-backend = "setuptools.build_meta"

[project]
name = "hermitcore"
version = "0.2.0"
description = "Offline, read-only static code auditor for legacy C, C++, Ada, and Qt codebases."
requires-python = ">=3.11"
dependencies = [
    "flet==1.1.4",
    "fpdf2>=2.7.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.0.0",
    "pytest-cov>=5.0.0",
    "mypy>=1.10.0",
    "ruff>=0.5.0",
]

[tool.pytest.ini_options]
pythonpath = ["src"]
testpaths = ["tests"]
addopts = "-ra -q --strict-markers --cov=src/hermitcore --cov-branch --cov-report=term-missing"

[tool.coverage.run]
branch = true
source = ["src/hermitcore"]
omit = ["src/hermitcore/adapters/ui/*"]

[tool.coverage.report]
fail_under = 85
show_missing = true

[tool.mypy]
python_version = "3.11"
strict = true
warn_unreachable = true
disallow_any_generics = true

[tool.ruff]
line-length = 100
target-version = "py311"

[tool.ruff.lint]
select = ["E", "F", "I", "N", "UP", "B", "SIM", "ANN", "D"]
ignore = ["D100", "D104"]

[tool.ruff.lint.pydocstyle]
convention = "google"
"""

ARCHITECTURAL_TEST_TEMPLATE = '''"""Architectural fitness tests enforcing SOLID boundaries, stdlib purity, and read-only safety."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "hermitcore"
DOMAIN_DIR = SRC_ROOT / "domain"
APPLICATION_DIR = SRC_ROOT / "application"

FORBIDDEN_WRITE_ATTRS = frozenset(
    {"write_text", "write_bytes", "unlink", "rmdir", "remove", "rmtree", "mkdir", "touch"}
)


def _iter_python_files(directory: Path) -> list[Path]:
    if not directory.exists():
        return []
    return sorted(directory.rglob("*.py"))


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


def test_core_layers_use_only_python_stdlib() -> None:
    """Domain and Application layers must remain decoupled from UI, PDF, and external libraries."""
    allowed_roots = sys.stdlib_module_names | {"hermitcore"}
    violations: list[str] = []

    for layer_dir in (DOMAIN_DIR, APPLICATION_DIR):
        for py_file in _iter_python_files(layer_dir):
            imported = _extract_imported_roots(py_file)
            disallowed = imported - allowed_roots
            if disallowed:
                violations.append(f"{py_file.name}: disallowed imports {sorted(disallowed)}")

    assert not violations, "Core stdlib purity violated:\\n" + "\\n".join(violations)


def test_domain_does_not_depend_on_outer_layers() -> None:
    """Dependency Inversion Principle: Domain must not import from Application or Adapters."""
    violations: list[str] = []

    for py_file in _iter_python_files(DOMAIN_DIR):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if "application" in node.module or "adapters" in node.module:
                    violations.append(f"{py_file.name}: imports outer layer '{node.module}'")

    assert not violations, "Dependency Inversion violated:\\n" + "\\n".join(violations)


def test_production_code_enforces_read_only_invariant() -> None:
    """Hermitcore is a strictly read-only auditor; no filesystem mutation calls are allowed in src."""
    violations: list[str] = []

    for py_file in _iter_python_files(SRC_ROOT):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and node.func.attr in FORBIDDEN_WRITE_ATTRS:
                    violations.append(f"{py_file.name}:{node.lineno} calls '.{node.func.attr}()'")
                elif isinstance(node.func, ast.Name) and node.func.id == "open":
                    for arg in node.args[1:]:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if any(ch in arg.value for ch in ("w", "a", "x", "+")):
                                violations.append(
                                    f"{py_file.name}:{node.lineno} calls open(..., '{arg.value}')"
                                )

    assert not violations, "Read-only auditor invariant violated:\\n" + "\\n".join(violations)
'''


def bootstrap_architecture(project_root: Path) -> None:
    """Create modular folders, package files, configuration, and architectural tests."""
    for rel_dir in TARGET_PACKAGES:
        dir_path = project_root / rel_dir
        dir_path.mkdir(parents=True, exist_ok=True)
        init_file = dir_path / "__init__.py"
        if not init_file.exists():
            init_file.write_text('"""Package initializer."""\n', encoding="utf-8")

    pyproject_target = (
        project_root / "pyproject.refactor.toml"
        if (project_root / "pyproject.toml").exists()
        else project_root / "pyproject.toml"
    )
    pyproject_target.write_text(PYPROJECT_TEMPLATE, encoding="utf-8")

    arch_test_file = project_root / "tests" / "architecture" / "test_architectural_boundaries.py"
    arch_test_file.write_text(ARCHITECTURAL_TEST_TEMPLATE, encoding="utf-8")

    print(f"Created modular tree under {project_root / 'src' / 'hermitcore'}")
    print(f"Wrote quality/coverage config -> {pyproject_target.name}")
    print(f"Wrote architectural test suite -> {arch_test_file.relative_to(project_root)}")


if __name__ == "__main__":
    project_root = Path(__file__).resolve().parents[1]
    bootstrap_architecture(project_root)