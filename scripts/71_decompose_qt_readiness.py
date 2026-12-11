from __future__ import annotations

import ast
import pathlib
import symtable
import sys

TARGET = pathlib.Path("src/hermitcore/plugins/qt/readiness.py")
SENTINEL = "# [wave10-script71-readiness-helpers]"

HELPERS_BLOCK = f'''{SENTINEL}
def _emit_legacy_sigslot_finding(
    session: QtAuditSession,
    consolidator: AuditConsolidator,
    sk: Any,
    p_name: str,
    p_names: list[str],
    p_ids: list[str],
    sols: list[str],
    consumers: int,
) -> None:
    evs = session.proj_sigslot_evs.get(sk)
    if session.strategy in ("remove_framework", "decouple_core", "upgrade") and evs:
        consolidator.add_finding(
            Finding(
                finding_id="F-QT-TMP",
                rule_id="QT-LEGACY-STRING-CONNECT",
                title=f"Legacy String-Based SIGNAL()/SLOT() Connections in {{p_name}}",
                description=f"Found {{len(evs)}} string-based SIGNAL()/SLOT() macro call(s).",
                category="third_party_qt",
                severity="Medium",
                confidence="High",
                status="Confirmed",
                evidence=evs[:30],
                affected_projects=p_names,
                affected_project_ids=p_ids,
                affected_solutions=sols,
                impact="Errors in signal/slot signatures are only detected at runtime, increasing risk during refactoring or Qt upgrades.",
                recommendation="Convert to function-pointer connect() or standard C++ callbacks/lambdas.",
                false_positive_notes="Dynamic QML connections.",
                effort_estimate=estimate_rule_effort(len(evs), consumers, "Medium", "High"),
                origin_component="plugin.qt",
                origin_dimension="technology_plugin",
                evidence_nature="observed_fact",
            )
        )


def _emit_breaking_api_finding(
    session: QtAuditSession,
    consolidator: AuditConsolidator,
    sk: Any,
    p_name: str,
    p_names: list[str],
    p_ids: list[str],
    sols: list[str],
    consumers: int,
    unit_layer: str,
) -> None:
    evs = session.proj_breaking_evs.get(sk)
    applies = session.strategy == "upgrade" or (session.strategy == "decouple_core" and unit_layer == "ui")
    if applies and evs:
        apis = sorted(session.proj_breaking_names.get(sk, set()))
        max_sev = "Critical" if any(session.breaking_apis[a].get("severity") == "Critical" for a in apis) else "High"
        repls = "; ".join(f"{{a}} -> {{session.breaking_apis[a].get('replacement')}}" for a in apis)
        consolidator.add_finding(
            Finding(
                finding_id="F-QT-TMP",
                rule_id="QT-UPGRADE-BREAKING-API",
                title=f"Qt Major-Version Breaking/Removed APIs in {{p_name}}: {{', '.join(apis[:5])}}",
                description=f"Detected {{len(evs)}} reference(s) to APIs removed or deprecated in Qt 6: {{repls}}.",
                category="third_party_qt",
                severity=max_sev,
                confidence="High",
                status="Confirmed",
                evidence=evs[:30],
                affected_projects=p_names,
                affected_project_ids=p_ids,
                affected_solutions=sols,
                impact="Blocks upgrading cleanly to Qt 6 without Qt5Compat shims or API rewrites.",
                recommendation=f"Replace legacy APIs: {{repls}}.",
                false_positive_notes="Inactive #if QT_VERSION < ... compatibility branches.",
                effort_estimate=estimate_rule_effort(len(evs), consumers, max_sev, "High"),
                origin_component="plugin.qt",
                origin_dimension="technology_plugin",
                evidence_nature="observed_fact",
            )
        )
'''


def validate_source(source: str, filename: str) -> None:
    tree = ast.parse(source, filename=filename)
    compile(tree, filename=filename, mode="exec")
    symtable.symtable(source, filename=filename, compile_type="exec")


def _extract_node_source(lines: list[str], node: ast.AST) -> str:
    start = node.lineno - 1
    end = node.end_lineno
    return "\n".join(lines[start:end])


def apply_refactor(source: str) -> str:
    if SENTINEL in source:
        return source

    validate_source(source, str(TARGET))
    tree = ast.parse(source, filename=str(TARGET))
    lines = source.splitlines()

    target_fn = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "compute_qt_removal_readiness"),
        None,
    )
    if target_fn is None:
        raise RuntimeError("Função compute_qt_removal_readiness não encontrada.")

    loop = next((n for n in ast.walk(target_fn) if isinstance(n, ast.For)), None)
    if loop is None:
        raise RuntimeError("Loop 'for sk in session.all_scopes' não encontrado.")

    sigslot_if: ast.If | None = None
    breaking_if: ast.If | None = None
    for stmt in loop.body:
        if isinstance(stmt, ast.If):
            chunk = _extract_node_source(lines, stmt)
            if "QT-LEGACY-STRING-CONNECT" in chunk:
                sigslot_if = stmt
            elif "QT-UPGRADE-BREAKING-API" in chunk:
                breaking_if = stmt

    if sigslot_if is None or breaking_if is None:
        raise RuntimeError("Blocos QT-LEGACY-STRING-CONNECT ou QT-UPGRADE-BREAKING-API não localizados.")

    indent = " " * loop.body[0].col_offset
    sigslot_call = (
        f"{indent}_emit_legacy_sigslot_finding("
        "session, consolidator, sk, p_name, p_names, p_ids, sols, consumers)"
    )
    breaking_call = (
        f"{indent}_emit_breaking_api_finding("
        "session, consolidator, sk, p_name, p_names, p_ids, sols, consumers, unit_layer)"
    )

    replacements: list[tuple[int, int, str]] = [
        (sigslot_if.lineno - 1, sigslot_if.end_lineno, sigslot_call),
        (breaking_if.lineno - 1, breaking_if.end_lineno, breaking_call),
    ]
    replacements.sort(key=lambda item: item[0], reverse=True)

    new_lines = list(lines)
    for start_idx, end_idx, replacement_text in replacements:
        new_lines[start_idx:end_idx] = [replacement_text]

    fn_start_idx = target_fn.lineno - 1
    new_lines[fn_start_idx:fn_start_idx] = [HELPERS_BLOCK.rstrip("\n"), ""]

    return "\n".join(new_lines) + "\n"


def main() -> int:
    if not TARGET.exists():
        print(f"Arquivo não encontrado: {TARGET}", file=sys.stderr)
        return 1

    original = TARGET.read_text(encoding="utf-8")
    updated = apply_refactor(original)

    if updated == original:
        print(f"Sem alterações necessárias (idempotente): {TARGET}")
        return 0

    validate_source(updated, str(TARGET))
    TARGET.write_text(updated, encoding="utf-8")
    print(f"Atualizado com sucesso: {TARGET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())