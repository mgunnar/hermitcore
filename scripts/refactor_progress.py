"""Dashboard de progresso da refatoração (AST + LOC + complexidade + histórico por rodada)."""

from __future__ import annotations

import argparse
import ast
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_ROOTS = (ROOT / "src" / "hermitcore", ROOT / "frontend" / "flet_app")
HISTORY_FILE = ROOT / "scripts" / ".refactor_history.json"
STATIC_EXTS = {".html", ".css", ".js", ".svg", ".md", ".txt"}


@dataclass(frozen=True)
class FileReport:
    rel_path: str
    loc: int
    blob_loc: int
    effective_loc: int
    max_fn_loc: int
    max_fn_name: str
    nested_defs: int
    max_cc: int
    status: str
    risk_score: int


def _node_loc(node: ast.AST) -> int:
    start = getattr(node, "lineno", 0) or 0
    end = getattr(node, "end_lineno", start) or start
    return max(1, end - start + 1)


def _function_cc(fn_node: ast.AST) -> int:
    """Complexidade ciclomática aproximada sem duplicar corpos de closures internas."""
    cc = 1
    stack = list(ast.iter_child_nodes(fn_node))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(
            node,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp),
        ):
            cc += 1
        elif isinstance(node, ast.BoolOp):
            cc += max(0, len(node.values) - 1)
        elif isinstance(node, ast.comprehension):
            cc += len(node.ifs)
        elif hasattr(ast, "TryStar") and isinstance(node, ast.TryStar):
            cc += len(node.handlers)
        elif hasattr(ast, "match_case") and isinstance(node, ast.match_case):
            is_wildcard = (
                isinstance(node.pattern, ast.MatchAs)
                and node.pattern.pattern is None
                and node.guard is None
            )
            if not is_wildcard:
                cc += 1
        stack.extend(ast.iter_child_nodes(node))
    return cc


def _analyze_python_file(path: Path) -> FileReport | None:
    src = path.read_text(encoding="utf-8", errors="replace")
    loc = len(src.splitlines())
    try:
        tree = ast.parse(src, filename=str(path))
    except SyntaxError:
        return None

    blob_loc = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            n_loc = _node_loc(node)
            if n_loc >= 40:
                blob_loc += n_loc

    max_fn_loc = 0
    max_fn_name = "-"
    max_cc = 0
    nested_defs = 0

    def _visit_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef, qual_name: str, depth: int) -> None:
        nonlocal max_fn_loc, max_fn_name, max_cc, nested_defs
        if depth > 0:
            nested_defs += 1
        fn_loc = _node_loc(fn)
        if fn_loc > max_fn_loc:
            max_fn_loc = fn_loc
            max_fn_name = qual_name
        cc = _function_cc(fn)
        if cc > max_cc:
            max_cc = cc
        for child in fn.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _visit_fn(child, f"{qual_name}.{child.name}", depth + 1)
            else:
                for sub in ast.walk(child):
                    if sub is not child and isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        # Captura closures em blocos internos (if/try/for)
                        pass

    # Contagem exata de funções e closures em qualquer nível de bloco
    def _walk_scope(stmts: list[ast.stmt], prefix: str, fn_depth: int) -> None:
        nonlocal max_fn_loc, max_fn_name, max_cc, nested_defs
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                c_prefix = f"{prefix}.{stmt.name}" if prefix else stmt.name
                _walk_scope(stmt.body, c_prefix, fn_depth)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                f_name = f"{prefix}.{stmt.name}" if prefix else stmt.name
                if fn_depth > 0:
                    nested_defs += 1
                f_loc = _node_loc(stmt)
                if f_loc > max_fn_loc:
                    max_fn_loc = f_loc
                    max_fn_name = f_name
                cc = _function_cc(stmt)
                if cc > max_cc:
                    max_cc = cc
                _walk_scope(stmt.body, f_name, fn_depth + 1)
            else:
                for sub in ast.iter_child_nodes(stmt):
                    sub_body = getattr(sub, "body", None)
                    if isinstance(sub_body, list):
                        _walk_scope(sub_body, prefix, fn_depth)
                    sub_orelse = getattr(sub, "orelse", None)
                    if isinstance(sub_orelse, list):
                        _walk_scope(sub_orelse, prefix, fn_depth)
                    sub_finalbody = getattr(sub, "finalbody", None)
                    if isinstance(sub_finalbody, list):
                        _walk_scope(sub_finalbody, prefix, fn_depth)
                    sub_handlers = getattr(sub, "handlers", None)
                    if isinstance(sub_handlers, list):
                        for h in sub_handlers:
                            if isinstance(getattr(h, "body", None), list):
                                _walk_scope(h.body, prefix, fn_depth)

    _walk_scope(tree.body, "", 0)

    effective_loc = max(0, loc - blob_loc)

    if effective_loc >= 1500 or max_fn_loc >= 250 or nested_defs >= 15:
        status = "CRITICO"
    elif effective_loc >= 1000 or max_fn_loc >= 120 or nested_defs >= 8 or max_cc >= 30 or blob_loc >= 200:
        status = "ATENCAO"
    else:
        status = "SAUDAVEL"

    risk_score = (
        effective_loc // 10
        + max_fn_loc // 2
        + nested_defs * 15
        + max(0, max_cc - 15) * 4
        + blob_loc // 25
    )

    return FileReport(
        rel_path=path.relative_to(ROOT).as_posix(),
        loc=loc,
        blob_loc=blob_loc,
        effective_loc=effective_loc,
        max_fn_loc=max_fn_loc,
        max_fn_name=max_fn_name,
        nested_defs=nested_defs,
        max_cc=max_cc,
        status=status,
        risk_score=risk_score,
    )


def _count_static_templates() -> tuple[int, int]:
    files = 0
    lines = 0
    for base in SCAN_ROOTS:
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if p.is_file() and "templates" in p.parts and p.suffix.lower() in STATIC_EXTS:
                files += 1
                lines += len(p.read_text(encoding="utf-8", errors="replace").splitlines())
    return files, lines


def _run_pytest_summary() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--tb=no"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    out_lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return out_lines[-1] if out_lines else f"exit_code={proc.returncode}"


def _build_summary(reports: list[FileReport], tpl_files: int, tpl_lines: int) -> dict[str, int]:
    return {
        "py_files": len(reports),
        "py_loc": sum(r.loc for r in reports),
        "effective_loc": sum(r.effective_loc for r in reports),
        "blob_loc": sum(r.blob_loc for r in reports),
        "template_files": tpl_files,
        "template_lines": tpl_lines,
        "critico": sum(1 for r in reports if r.status == "CRITICO"),
        "atencao": sum(1 for r in reports if r.status == "ATENCAO"),
        "saudavel": sum(1 for r in reports if r.status == "SAUDAVEL"),
        "ge_1500": sum(1 for r in reports if r.loc >= 1500),
        "loc_1000_1499": sum(1 for r in reports if 1000 <= r.loc < 1500),
        "loc_500_999": sum(1 for r in reports if 500 <= r.loc < 1000),
        "lt_500": sum(1 for r in reports if r.loc < 500),
        "total_closures": sum(r.nested_defs for r in reports),
        "heavy_fns_120": sum(1 for r in reports if r.max_fn_loc >= 120),
    }


def _fmt_delta(curr: int, prev: int) -> str:
    diff = curr - prev
    if diff == 0:
        return "0"
    return f"+{diff}" if diff > 0 else str(diff)


def _load_history() -> list[dict]:
    if not HISTORY_FILE.exists():
        return []
    try:
        data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def main() -> None:
    parser = argparse.ArgumentParser(description="Dashboard de progresso de refatoração do hermitcore.")
    parser.add_argument("--top", type=int, default=12, help="Quantidade de hotspots exibidos (default: 12)")
    parser.add_argument("--snapshot", type=str, default="", help="Salva marco no histórico com este rótulo")
    parser.add_argument("--with-tests", action="store_true", help="Executa resumo rápido do pytest")
    args = parser.parse_args()

    reports: list[FileReport] = []
    for base in SCAN_ROOTS:
        if not base.exists():
            continue
        for py_file in sorted(base.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            rep = _analyze_python_file(py_file)
            if rep is not None:
                reports.append(rep)

    tpl_files, tpl_lines = _count_static_templates()
    summary = _build_summary(reports, tpl_files, tpl_lines)
    history = _load_history()

    print("=== HERMITCORE — PROGRESSO DE REFATORAÇÃO ===")
    print(
        f"Arquivos Python: {summary['py_files']} | LOC bruto: {summary['py_loc']:,} "
        f"(efetivo: {summary['effective_loc']:,}, blobs embutidos: {summary['blob_loc']:,})"
    )
    print(
        f"Templates estáticos extraídos: {summary['template_files']} arquivo(s), "
        f"{summary['template_lines']:,} linhas"
    )
    print(
        f"Saúde estrutural: {summary['critico']} CRITICO | "
        f"{summary['atencao']} ATENCAO | {summary['saudavel']} SAUDAVEL"
    )
    print(
        f"Faixas de LOC: >=1500: {summary['ge_1500']} | "
        f"1000-1499: {summary['loc_1000_1499']} | "
        f"500-999: {summary['loc_500_999']} | <500: {summary['lt_500']}"
    )
    print(
        f"Complexidade agregada: {summary['total_closures']} closures | "
        f"{summary['heavy_fns_120']} arquivo(s) com função >=120 LOC"
    )

    if history:
        prev = history[-1]
        ps = prev["summary"]
        print(f"\n--- Delta vs último snapshot: '{prev['label']}' ({prev['timestamp']}) ---")
        print(
            f"  LOC Python: {_fmt_delta(summary['py_loc'], ps['py_loc'])} | "
            f"Blobs: {_fmt_delta(summary['blob_loc'], ps['blob_loc'])} | "
            f"Templates: {_fmt_delta(summary['template_lines'], ps['template_lines'])} linhas"
        )
        print(
            f"  CRITICO: {_fmt_delta(summary['critico'], ps['critico'])} | "
            f"ATENCAO: {_fmt_delta(summary['atencao'], ps['atencao'])} | "
            f"Closures: {_fmt_delta(summary['total_closures'], ps['total_closures'])}"
        )

    ranked = sorted(reports, key=lambda r: (r.risk_score, r.loc), reverse=True)
    print(f"\n=== Top {args.top} Hotspots Estruturais (por risco AST, não só LOC) ===")
    print(f"{'STATUS':9s} {'LOC':>5s} {'BLOB':>5s} {'MAXFN':>5s} {'CLOS':>4s} {'CC':>3s}  ARQUIVO (maior função)")
    for r in ranked[: args.top]:
        fn_hint = f" [{r.max_fn_name}]" if r.max_fn_name != "-" else ""
        print(
            f"{r.status:9s} {r.loc:5d} {r.blob_loc:5d} {r.max_fn_loc:5d} "
            f"{r.nested_defs:4d} {r.max_cc:3d}  {r.rel_path}{fn_hint}"
        )

    if args.with_tests:
        print(f"\nPytest: {_run_pytest_summary()}")

    if args.snapshot:
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "label": args.snapshot,
            "summary": summary,
            "top5": [asdict(r) for r in ranked[:5]],
        }
        history.append(entry)
        HISTORY_FILE.write_text(json.dumps(history, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSnapshot salvo em {HISTORY_FILE.relative_to(ROOT)} (#{len(history)}: '{args.snapshot}')")


if __name__ == "__main__":
    main()