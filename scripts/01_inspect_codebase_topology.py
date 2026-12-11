"""Inspect existing Python modules to produce a compact architectural topology map.

This read-only diagnostic script parses Python source files using the standard library
`ast` module, extracting classes, functions, branch complexity, non-stdlib imports,
potential filesystem write calls, and generic file naming anti-patterns.
"""

from __future__ import annotations

import ast
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

IGNORED_DIRECTORIES: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", "build", "dist"}
)

GENERIC_MODULE_NAMES: frozenset[str] = frozenset(
    {"utils", "util", "helpers", "helper", "common", "misc", "manager", "managers", "base"}
)

FORBIDDEN_WRITE_METHODS: frozenset[str] = frozenset(
    {"write_text", "write_bytes", "unlink", "rmdir", "remove", "rmtree", "mkdir", "touch"}
)

BRANCH_NODE_TYPES: tuple[type[ast.AST], ...] = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.ExceptHandler,
    ast.With,
    ast.AsyncWith,
    ast.Match,
)


@dataclass(frozen=True, slots=True)
class FunctionMetrics:
    """Structural metrics for a single function or method."""

    name: str
    line_count: int
    branch_count: int
    has_docstring: bool
    has_return_annotation: bool


@dataclass(frozen=True, slots=True)
class ClassMetrics:
    """Structural metrics for a class definition."""

    name: str
    method_count: int
    has_docstring: bool
    base_classes: list[str]


@dataclass(slots=True)
class ModuleTopology:
    """Architectural summary of a single Python source file."""

    relative_path: str
    lines_of_code: int
    stdlib_imports: list[str] = field(default_factory=list)
    third_party_or_local_imports: list[str] = field(default_factory=list)
    classes: list[ClassMetrics] = field(default_factory=list)
    top_level_functions: list[FunctionMetrics] = field(default_factory=list)
    architectural_flags: list[str] = field(default_factory=list)


def _extract_root_module(module_name: str) -> str:
    return module_name.split(".", maxsplit=1)[0]


def _count_branches(node: ast.AST) -> int:
    return sum(1 for child in ast.walk(node) if isinstance(child, BRANCH_NODE_TYPES))


def _evaluate_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> FunctionMetrics:
    end_line = node.end_lineno or node.lineno
    return FunctionMetrics(
        name=node.name,
        line_count=end_line - node.lineno + 1,
        branch_count=_count_branches(node),
        has_docstring=ast.get_docstring(node) is not None,
        has_return_annotation=node.returns is not None,
    )


def _detect_write_operations(tree: ast.AST) -> list[str]:
    flags: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in FORBIDDEN_WRITE_METHODS:
                flags.append(f"Potential write/delete call '.{node.func.attr}()' at line {node.lineno}")
            elif isinstance(node.func, ast.Name) and node.func.id == "open":
                for arg in node.args[1:]:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        if any(mode in arg.value for mode in ("w", "a", "x", "+")):
                            flags.append(f"Writable open(..., '{arg.value}') at line {node.lineno}")
    return flags


def inspect_python_file(file_path: Path, project_root: Path) -> ModuleTopology:
    """Parse a Python file and collect Clean Code and dependency metrics."""
    relative_path = file_path.relative_to(project_root).as_posix()
    source_code = file_path.read_text(encoding="utf-8", errors="replace")
    topology = ModuleTopology(
        relative_path=relative_path,
        lines_of_code=len(source_code.splitlines()),
    )

    if file_path.stem.lower() in GENERIC_MODULE_NAMES:
        topology.architectural_flags.append(f"Generic module name '{file_path.name}' violates Clean Code naming")

    try:
        syntax_tree = ast.parse(source_code, filename=relative_path)
    except SyntaxError as exc:
        topology.architectural_flags.append(f"SyntaxError at line {exc.lineno}: {exc.msg}")
        return topology

    stdlib_modules = sys.stdlib_module_names
    stdlib_set: set[str] = set()
    external_set: set[str] = set()

    for node in ast.walk(syntax_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_pkg = _extract_root_module(alias.name)
                (stdlib_set if root_pkg in stdlib_modules else external_set).add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            root_pkg = _extract_root_module(node.module)
            (stdlib_set if root_pkg in stdlib_modules else external_set).add(node.module)

    topology.stdlib_imports = sorted(stdlib_set)
    topology.third_party_or_local_imports = sorted(external_set)
    topology.architectural_flags.extend(_detect_write_operations(syntax_tree))

    for node in syntax_tree.body:
        if isinstance(node, ast.ClassDef):
            methods = [
                item for item in node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            bases = [ast.unparse(base) for base in node.bases]
            topology.classes.append(
                ClassMetrics(
                    name=node.name,
                    method_count=len(methods),
                    has_docstring=ast.get_docstring(node) is not None,
                    base_classes=bases,
                )
            )
            if len(methods) > 12:
                topology.architectural_flags.append(
                    f"Class '{node.name}' has {len(methods)} methods (possible SRP violation)"
                )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            metrics = _evaluate_function(node)
            topology.top_level_functions.append(metrics)
            if metrics.line_count > 40 or metrics.branch_count > 8:
                topology.architectural_flags.append(
                    f"Function '{metrics.name}' is complex ({metrics.line_count} LOC, {metrics.branch_count} branches)"
                )

    return topology


PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]


def scan_repository(project_root: Path) -> dict[str, object]:
    """Walk the repository and aggregate topology metrics across all Python files."""
    modules: list[ModuleTopology] = []
    scripts_dir = project_root / "scripts"

    for path in sorted(project_root.rglob("*.py")):
        if any(part in IGNORED_DIRECTORIES for part in path.parts):
            continue
        if path.is_relative_to(scripts_dir):
            continue
        modules.append(inspect_python_file(path, project_root))

    total_loc = sum(mod.lines_of_code for mod in modules)
    flagged_modules = [mod.relative_path for mod in modules if mod.architectural_flags]

    return {
        "summary": {
            "total_python_files": len(modules),
            "total_lines_of_code": total_loc,
            "flagged_files_count": len(flagged_modules),
        },
        "modules": [asdict(mod) for mod in modules],
    }


def main() -> None:
    report = scan_repository(PROJECT_ROOT)

    artifacts_dir = PROJECT_ROOT / "artifacts"
    artifacts_dir.mkdir(exist_ok=True)
    output_file = artifacts_dir / "codebase_topology.json"
    output_file.write_text(json.dumps(report, indent=2), encoding="utf-8")

    summary = report["summary"]
    print(f"Topology inspection completed -> {output_file}")
    print(
        f"Files: {summary['total_python_files']} | "
        f"LOC: {summary['total_lines_of_code']} | "
        f"Flagged: {summary['flagged_files_count']}"
    )

if __name__ == "__main__":
    main()