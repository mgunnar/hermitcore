"""Audit and promote cross-phase local variables onto `QtAuditSession` in `plugins/qt/`.

Updates:
- src/hermitcore/plugins/qt/state.py
- src/hermitcore/plugins/qt/scanners.py
- src/hermitcore/plugins/qt/readiness.py
"""

from __future__ import annotations

import ast
import builtins
import io
import tokenize
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]
QT_DIR: Path = PROJECT_ROOT / "src" / "hermitcore" / "plugins" / "qt"
BUILTIN_NAMES: set[str] = set(dir(builtins))


def _collect_module_scope(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def _collect_function_bound_and_loaded(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[set[str], set[str]]:
    bound: set[str] = set()
    for arg in list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs):
        bound.add(arg.arg)
    if fn.args.vararg is not None:
        bound.add(fn.args.vararg.arg)
    if fn.args.kwarg is not None:
        bound.add(fn.args.kwarg.arg)

    loaded: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                bound.add(node.id)
            elif isinstance(node.ctx, ast.Load):
                loaded.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not fn:
            bound.add(node.name)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bound.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                bound.add(alias.asname or alias.name.split(".")[0])
    return bound, loaded


def _find_undefined_names_in_module(file_path: Path) -> dict[str, set[str]]:
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))
    mod_scope = _collect_module_scope(tree)

    unresolved_by_fn: dict[str, set[str]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bound, loaded = _collect_function_bound_and_loaded(node)
            missing = loaded - bound - mod_scope - BUILTIN_NAMES
            if missing:
                unresolved_by_fn[node.name] = missing
    return unresolved_by_fn


def _promote_fields_in_state(field_names: list[str]) -> None:
    if not field_names:
        return
    state_path = QT_DIR / "state.py"
    source = state_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(state_path))

    session_cls = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "QtAuditSession"
    )
    existing_fields: set[str] = set()
    for item in session_cls.body:
        if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            existing_fields.add(item.target.id)

    to_add = [name for name in field_names if name not in existing_fields]
    if not to_add:
        return

    anchor = "    @classmethod\n    def from_context"
    idx = source.find(anchor)
    if idx == -1:
        raise RuntimeError("Could not locate `from_context` anchor in state.py")

    new_field_lines = "".join(f"    {name}: Any = None\n" for name in to_add)
    updated = source[:idx] + new_field_lines + "\n" + source[idx:]
    compile(updated, str(state_path), "exec")
    state_path.write_text(updated, encoding="utf-8")
    print(f"Updated -> {state_path.relative_to(PROJECT_ROOT)} (promoted fields: {to_add})")


def _rewrite_promoted_names(file_path: Path, promoted: set[str]) -> int:
    if not promoted:
        return 0
    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))

    significant = [
        tok
        for tok in tokens
        if tok.type
        not in (
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.COMMENT,
            tokenize.ENCODING,
        )
    ]

    edits_by_line: dict[int, list[tuple[int, int, str]]] = {}
    for idx, tok in enumerate(significant):
        if tok.type != tokenize.NAME or tok.string not in promoted:
            continue

        prev_tok = significant[idx - 1] if idx > 0 else None
        next_tok = significant[idx + 1] if idx + 1 < len(significant) else None

        if prev_tok is not None and prev_tok.string in (".", "def", "class"):
            continue
        if (
            prev_tok is not None
            and prev_tok.string in ("(", ",")
            and next_tok is not None
            and next_tok.string == "="
        ):
            continue

        line_no, col_start = tok.start
        _, col_end = tok.end
        edits_by_line.setdefault(line_no, []).append((col_start, col_end, f"session.{tok.string}"))

    if not edits_by_line:
        return 0

    for line_no, edits in edits_by_line.items():
        line_text = lines[line_no - 1]
        for col_start, col_end, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
            line_text = line_text[:col_start] + replacement + line_text[col_end:]
        lines[line_no - 1] = line_text

    updated = "".join(lines)
    compile(updated, str(file_path), "exec")
    file_path.write_text(updated, encoding="utf-8")
    return sum(len(v) for v in edits_by_line.values())


def main() -> None:
    phase_files = [QT_DIR / "scanners.py", QT_DIR / "readiness.py"]

    all_bound_in_phases: set[str] = set()
    all_missing: set[str] = set()

    for pf in phase_files:
        tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                bound, _ = _collect_function_bound_and_loaded(node)
                all_bound_in_phases.update(bound)
        for fn_name, missing in _find_undefined_names_in_module(pf).items():
            print(f"Detected unbound reads in {pf.name}:{fn_name} -> {sorted(missing)}")
            all_missing.update(missing)

    dead_branch_names = sorted(all_missing - all_bound_in_phases)
    if dead_branch_names:
        print(f"Skipping non-phase local identifiers (not bound in any phase): {dead_branch_names}")

    cross_phase_set = all_missing & all_bound_in_phases
    promoted_sorted = sorted(cross_phase_set)
    _promote_fields_in_state(promoted_sorted)

    for pf in phase_files:
        count = _rewrite_promoted_names(pf, cross_phase_set)
        if count:
            print(f"Updated -> {pf.relative_to(PROJECT_ROOT)} ({count} reference(s) rewritten to session.*)")

    for py_file in sorted(QT_DIR.glob("*.py")):
        compile(py_file.read_text(encoding="utf-8"), str(py_file), "exec")
        leftover_by_fn = _find_undefined_names_in_module(py_file)
        remaining_cross_phase = {
            fn: sorted(names & all_bound_in_phases)
            for fn, names in leftover_by_fn.items()
            if names & all_bound_in_phases
        }
        if remaining_cross_phase:
            raise RuntimeError(f"Remaining cross-phase names in {py_file.name}: {remaining_cross_phase}")

    print(f"Verified: promoted {promoted_sorted}; 0 unresolved cross-phase variables remain.")


if __name__ == "__main__":
    main()