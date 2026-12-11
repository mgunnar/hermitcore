"""Architectural fitness tests enforcing SOLID boundaries, stdlib purity, read-only safety, and offline determinism."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "hermitcore"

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

ALLOWED_WRITER_MODULES: frozenset[str] = frozenset(
    {
        "reporting/writer.py",
        "reporting/html_report.py",
        "reporting/pdf_report.py",
        "reporting/markdown.py",
        "reporting/json_report.py",
        "reporting/csv_report.py",
        "reporting/sarif_report.py",
        "reporting/patch_suggestions.py",
        "graph/exporters.py",
        "history.py",
        "session_log.py",
        "logging_config.py",
        "pipeline.py",
        "util/safe_paths.py",
    }
)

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

FORBIDDEN_NETWORK_AND_LLM_ROOTS: frozenset[str] = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "openai",
        "anthropic",
        "ollama",
        "litellm",
    }
)

UNAMBIGUOUS_PATH_MUTATION_METHODS: frozenset[str] = frozenset(
    {"write_text", "write_bytes", "unlink", "rmdir", "rmtree", "mkdir", "touch"}
)

OS_MUTATION_FUNCTIONS: frozenset[str] = frozenset(
    {"remove", "unlink", "rmdir", "removedirs", "rename", "renames", "replace", "mkdir", "makedirs"}
)

SHUTIL_MUTATION_FUNCTIONS: frozenset[str] = frozenset(
    {"rmtree", "move", "copy", "copy2", "copyfile", "copytree"}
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


def _extract_writable_open_mode(call_node: ast.Call) -> str | None:
    mode_candidates: list[ast.expr] = []
    if len(call_node.args) >= 2:
        mode_candidates.append(call_node.args[1])
    for kw in call_node.keywords:
        if kw.arg == "mode":
            mode_candidates.append(kw.value)

    for candidate in mode_candidates:
        if isinstance(candidate, ast.Constant) and isinstance(candidate.value, str):
            if any(flag in candidate.value for flag in ("w", "a", "x", "+")):
                return candidate.value
    return None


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

    assert not violations, "Stdlib-only boundary violated:\n" + "\n".join(violations)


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

    assert not violations, "Domain dependency inversion violated:\n" + "\n".join(violations)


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
                    attr = node.func.attr
                    if attr in UNAMBIGUOUS_PATH_MUTATION_METHODS:
                        violations.append(f"{rel}:{node.lineno} calls '.{attr}()'")
                    elif isinstance(node.func.value, ast.Name):
                        owner = node.func.value.id
                        if owner == "os" and attr in OS_MUTATION_FUNCTIONS:
                            violations.append(f"{rel}:{node.lineno} calls 'os.{attr}()'")
                        elif owner == "shutil" and attr in SHUTIL_MUTATION_FUNCTIONS:
                            violations.append(f"{rel}:{node.lineno} calls 'shutil.{attr}()'")
                elif isinstance(node.func, ast.Name) and node.func.id == "open":
                    bad_mode = _extract_writable_open_mode(node)
                    if bad_mode is not None:
                        violations.append(f"{rel}:{node.lineno} calls open(..., '{bad_mode}')")

    assert not violations, "Read-only analysis invariant violated:\n" + "\n".join(violations)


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
                if node.func.attr in UNAMBIGUOUS_PATH_MUTATION_METHODS:
                    violations.append(f"{rel}:{node.lineno} undeclared writer calls '.{node.func.attr}()'")

    assert not violations, "Undeclared filesystem writer detected:\n" + "\n".join(violations)


def test_auditor_core_has_zero_network_or_llm_dependencies() -> None:
    """Offline & deterministic guarantee: src/hermitcore must never import network or LLM clients."""
    violations: list[str] = []

    for py_file in _iter_python_files(SRC_ROOT):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        forbidden = _extract_imported_roots(py_file) & FORBIDDEN_NETWORK_AND_LLM_ROOTS
        if forbidden:
            violations.append(f"{rel}: forbidden network/LLM import(s) {sorted(forbidden)}")

    assert not violations, "Offline/deterministic verdict boundary violated:\n" + "\n".join(violations)
def _resolve_module_name(py_file: Path) -> str:
    rel = py_file.relative_to(SRC_ROOT)
    parts = rel.with_suffix("").parts
    if parts == ("__init__",):
        return "hermitcore"
    if parts[-1] == "__init__":
        return "hermitcore." + ".".join(parts[:-1])
    return "hermitcore." + ".".join(parts)


def _find_internal_import_cycles() -> list[list[str]]:
    """Detect strongly connected components (import cycles) inside src/hermitcore via Tarjan SCC."""
    graph: dict[str, set[str]] = {}
    for py_file in _iter_python_files(SRC_ROOT):
        mod_name = _resolve_module_name(py_file)
        deps = graph.setdefault(mod_name, set())
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        is_pkg_init = py_file.name == "__init__.py"
        base_parts = mod_name.split(".") if is_pkg_init else mod_name.split(".")[:-1]

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "hermitcore" or alias.name.startswith("hermitcore."):
                        deps.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                target: str | None = None
                if node.level == 0 and node.module:
                    if node.module == "hermitcore" or node.module.startswith("hermitcore."):
                        target = node.module
                elif node.level > 0:
                    up = node.level - 1
                    prefix = base_parts[: len(base_parts) - up] if up < len(base_parts) else []
                    parts = prefix + ([node.module] if node.module else [])
                    candidate = ".".join(parts)
                    if candidate == "hermitcore" or candidate.startswith("hermitcore."):
                        target = candidate
                if target and target != mod_name:
                    deps.add(target)

    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)

        for w in sorted(graph.get(v, ())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])

        if lowlink[v] == indices[v]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                scc.append(w)
                if w == v:
                    break
            if len(scc) > 1:
                cycles.append(sorted(scc))

    for node in sorted(graph):
        if node not in indices:
            strongconnect(node)

    return cycles


def test_no_internal_import_cycles() -> None:
    """Acyclic Dependencies Principle: src/hermitcore must contain zero internal import cycles."""
    cycles = _find_internal_import_cycles()
    formatted = [" <-> ".join(cycle) for cycle in cycles]
    assert not cycles, "Internal import cycle(s) detected:\n" + "\n".join(formatted)
def test_reporting_does_not_depend_on_application() -> None:
    """Reporting layer must consume models/core directly and never import application/."""
    violations: list[str] = []

    for py_file in _iter_python_files(SRC_ROOT / "reporting"):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "hermitcore.application" or alias.name.startswith("hermitcore.application."):
                        violations.append(f"{rel}:{node.lineno} imports '{alias.name}'")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "hermitcore.application" or node.module.startswith("hermitcore.application."):
                    violations.append(f"{rel}:{node.lineno} imports from '{node.module}'")

    assert not violations, "Reporting -> application dependency detected:\n" + "\n".join(violations)
def test_no_legacy_hexagonal_layers_remain() -> None:
    """Path A architecture guard: legacy partial hexagonal layers must stay consolidated."""
    forbidden_dirs = ("domain", "application", "adapters")
    present = [name for name in forbidden_dirs if (SRC_ROOT / name).exists()]
    assert not present, f"Legacy hexagonal layer directory(ies) reintroduced: {present}"
