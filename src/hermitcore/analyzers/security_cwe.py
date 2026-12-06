"""Wave 3: Offline Security (CWE) Analyzer with intra-function Use-After-Free / Double-Free tracking.

Strictly offline, read-only, 100% stdlib over cached lexical & AST artifacts:
- SEC-CWE120-UNBOUNDED-COPY (strcpy/strcat/sprintf/vsprintf/gets/wcscpy/wcscat)
- SEC-CWE134-FORMAT-STRING (non-literal format arg to printf/fprintf/snprintf/syslog)
- SEC-CWE78-COMMAND-INJECTION (dynamic arg to system/popen/_popen/WinExec)
- SEC-CWE416-USE-AFTER-FREE-PATTERN (intra-function post-free/delete reuse or double-free)
- SEC-CWE190-ALLOC-INTEGER-OVERFLOW (unchecked multiplication in malloc/realloc)
- SEC-CWE327-WEAK-CRYPTO-OR-PRNG (MD5/SHA1/DES/RC4 or rand() in security context)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from hermitcore.analyzers.ast_declarations import build_workspace_ast_models
from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.safe_paths import canonical_key

WAVE3_SECURITY_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("core.security_cwe")

_CWE120_RE = re.compile(r"\b(strcpy|strcat|sprintf|vsprintf|gets|wcscpy|wcscat)\s*\(")
_CWE134_ARG1_RE = re.compile(r"\b(printf|vprintf)\s*\(([^;\n)]+)\)")
_CWE134_ARG2_RE = re.compile(r"\b(fprintf|vfprintf|syslog)\s*\(([^,;\n]+),([^;\n)]+)\)")
_CWE134_ARG3_RE = re.compile(r"\b(snprintf|vsnprintf|_snprintf)\s*\(([^,;\n]+),([^,;\n]+),([^;\n)]+)\)")
_CWE78_RE = re.compile(r"\b(system|_wsystem|popen|_popen|_wpopen|WinExec)\s*\(([^;\n)]+)\)")
_CWE190_CALL_RE = re.compile(r"\b(malloc|realloc|_aligned_malloc)\s*\(")
_CWE327_ALGO_RE = re.compile(
    r"\b(MD5_Init|MD5_Update|MD5_Final|EVP_md5|EVP_sha1|EVP_des_ecb|EVP_des_cbc|EVP_rc4|"
    r"SHA1_Init|CALG_MD5|CALG_SHA1|CALG_DES|CALG_RC4|BCRYPT_MD5_ALGORITHM|BCRYPT_SHA1_ALGORITHM|"
    r"DES_ecb_encrypt|RC4_set_key)\b"
)
_CWE327_RAND_RE = re.compile(r"\brand\s*\(\s*\)")
_SEC_CONTEXT_RE = re.compile(
    r"\b(?:token|key|secret|nonce|salt|passwd|password|auth|session|iv|crypto|cipher|csrf|otp)\b",
    re.IGNORECASE,
)

# Intra-function CWE-416 helpers
_FREE_CALL_RE = re.compile(r"\bfree\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_DELETE_STMT_RE = re.compile(r"\bdelete\s*(?:\[\s*\])?\s*([A-Za-z_][A-Za-z0-9_]*)\s*;")


@dataclass
class SecurityCweSummary:
    """Aggregated Wave 3 Security (CWE) metrics."""

    cwe120_count: int = 0
    cwe134_count: int = 0
    cwe78_count: int = 0
    cwe416_count: int = 0
    cwe190_count: int = 0
    cwe327_count: int = 0
    counts_by_rule: dict[str, int] = field(default_factory=dict)


def _is_string_literal_arg(arg: str) -> bool:
    s = arg.strip()
    if not s:
        return True
    if s.startswith(('"', 'L"', 'u8"', 'u"', 'U"', "_T(", "TEXT(", "_TEXT(", "PRI")):
        return True
    # Common safe literals / null checks
    if s in ("NULL", "nullptr", "0"):
        return True
    return False


def _first_top_level_arg(expr: str) -> str:
    depth = 0
    out: list[str] = []
    for ch in expr:
        if ch in "([<":
            depth += 1
        elif ch in ")]>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            break
        out.append(ch)
    return "".join(out).strip()


def _extract_balanced_call_arg(text: str, open_paren_idx: int) -> str:
    """Return substring inside `(...)` starting at `open_paren_idx` (handles nested `sizeof(...)`)."""
    depth = 0
    n = len(text)
    for i in range(open_paren_idx, min(n, open_paren_idx + 240)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i].strip()
        elif ch == "\n" or ch == ";":
            break
    return ""


def _is_pure_constant_mult(expr: str) -> bool:
    """Return True if multiplication involves only numeric constants and sizeof(...) (no runtime variable)."""
    stripped = re.sub(r"\bsizeof\s*\([^)]*\)", "1", expr)
    stripped = re.sub(r"\b0x[0-9A-Fa-f]+\b|\b\d+[uUlL]*\b", "1", stripped)
    return not bool(re.search(r"[A-Za-z_]", stripped))


def _scan_function_for_uaf(body_text: str, fn_start_line: int, fn_name: str) -> list[tuple[int, str]]:
    """Conservative intra-function CWE-416/CWE-415 detector over a function body."""
    hits: list[tuple[int, str]] = []
    # var_name -> (freed_line, brace_depth_when_freed)
    freed: dict[str, tuple[int, int]] = {}
    depth = 0
    reported: set[str] = set()

    for rel_idx, raw_line in enumerate(body_text.splitlines()):
        ln = fn_start_line + rel_idx
        line = raw_line.strip()
        if not line or line.startswith("#"):
            depth = max(0, depth + raw_line.count("{") - raw_line.count("}"))
            continue

        # Scope exit invalidates frees from deeper conditional/loop blocks
        open_br = raw_line.count("{")
        close_br = raw_line.count("}")
        if close_br > 0:
            new_depth = max(0, depth + open_br - close_br)
            for v in list(freed.keys()):
                if freed[v][1] > new_depth:
                    freed.pop(v, None)
        else:
            new_depth = depth + open_br

        # Early exit terminates current block flow
        if re.search(r"\b(?:return|throw|exit|abort|_exit)\b", line):
            # Check if the return expression itself dereferences a freed var before clearing
            for var, (fln, _fdepth) in list(freed.items()):
                if var in reported:
                    continue
                if re.search(rf"(?:\*\s*{re.escape(var)}\b|\b{re.escape(var)}\s*(?:->|\[))", line):
                    hits.append((ln, f"{fn_name}(): possível use-after-free de `{var}` (liberado na linha {fln})"))
                    reported.add(var)
            # Clear vars freed at current depth on unconditional exit
            for v in list(freed.keys()):
                if freed[v][1] >= depth:
                    freed.pop(v, None)
            depth = new_depth
            continue

        # Check uses / double-frees of already-freed variables BEFORE recording new frees on this line
        for var, (fln, _fdepth) in list(freed.items()):
            vrx = re.escape(var)
            # Reassignment (`var = ...;` excluding `==`, `!=`) clears freed state
            if re.search(rf"\b{vrx}\s*=(?!=)", line):
                freed.pop(var, None)
                continue
            if var in reported:
                continue
            # Double-free check
            if re.search(rf"\b(?:free\s*\(\s*{vrx}\s*\)|delete\s*(?:\[\s*\])?\s*{vrx}\s*;)", line):
                hits.append((ln, f"{fn_name}(): possível double-free (CWE-415) de `{var}` (já liberado na linha {fln})"))
                reported.add(var)
                continue
            # Dereference / subscript / call-argument use after free
            if re.search(rf"(?:\*\s*{vrx}\b|\b{vrx}\s*(?:->|\[))", line):
                hits.append((ln, f"{fn_name}(): possível use-after-free (CWE-416) de `{var}` (liberado na linha {fln})"))
                reported.add(var)
                continue
            # Passed to another function call (excluding `if (var)` null checks)
            if re.search(rf"\b[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\b{vrx}\b", line) and not re.match(
                r"^(?:if|while)\s*\(", line
            ):
                hits.append((ln, f"{fn_name}(): `{var}` passado para função após free/delete na linha {fln} (CWE-416)"))
                reported.add(var)

        # Record new free/delete on this line
        for m in _FREE_CALL_RE.finditer(line):
            v = m.group(1)
            if v not in ("NULL", "nullptr"):
                freed[v] = (ln, new_depth)
        for m in _DELETE_STMT_RE.finditer(line):
            v = m.group(1)
            if v not in ("NULL", "nullptr", "this"):
                freed[v] = (ln, new_depth)

        depth = new_depth

    return hits


def run_security_cwe_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_artifacts: LexicalScanArtifacts,
    *,
    force_fallback: bool = False,
) -> SecurityCweSummary:
    """Audit offline CWE security patterns across scanned C/C++ files and AST function bodies."""
    consolidator.register_rules(WAVE3_SECURITY_RULES)
    rules_by_id = {r.rule_id: r for r in WAVE3_SECURITY_RULES}

    models = build_workspace_ast_models(context, c_artifacts, force_fallback=force_fallback)
    summary = SecurityCweSummary()

    if not c_artifacts.scanned_files:
        context.shared_artifacts["security_cwe_summary"] = summary
        return summary

    evs_120: list[EvidenceItem] = []
    evs_134: list[EvidenceItem] = []
    evs_78: list[EvidenceItem] = []
    evs_416: list[EvidenceItem] = []
    evs_190: list[EvidenceItem] = []
    evs_327: list[EvidenceItem] = []

    for df in c_artifacts.scanned_files:
        fpath = df.path
        code_text = c_artifacts.sanitized_code_by_file.get(fpath, "")
        nc_text = c_artifacts.raw_no_comments_by_file.get(fpath, "")

        # 1. CWE-120: Unbounded copy
        for m in _CWE120_RE.finditer(code_text):
            ln = code_text.count("\n", 0, m.start()) + 1
            summary.cwe120_count += 1
            if len(evs_120) < 40:
                evs_120.append(
                    EvidenceItem(
                        path=fpath,
                        line_start=ln,
                        snippet=f"CWE-120: chamada `{m.group(1)}(...)` sem limite de buffer",
                        context="cwe-120",
                    )
                )

        # 2. CWE-134: Non-literal format string
        for rx, fmt_grp in ((_CWE134_ARG1_RE, 2), (_CWE134_ARG2_RE, 3), (_CWE134_ARG3_RE, 4)):
            for m in rx.finditer(nc_text):
                fmt_arg = _first_top_level_arg(m.group(fmt_grp))
                if not _is_string_literal_arg(fmt_arg):
                    ln = nc_text.count("\n", 0, m.start()) + 1
                    summary.cwe134_count += 1
                    if len(evs_134) < 40:
                        evs_134.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=ln,
                                snippet=f"CWE-134: `{m.group(1)}(...)` com formato dinâmico `{fmt_arg[:80]}`",
                                context="cwe-134",
                            )
                        )

        # 3. CWE-78: Dynamic command execution
        for m in _CWE78_RE.finditer(nc_text):
            cmd_arg = _first_top_level_arg(m.group(2))
            if not _is_string_literal_arg(cmd_arg):
                ln = nc_text.count("\n", 0, m.start()) + 1
                summary.cwe78_count += 1
                if len(evs_78) < 40:
                    evs_78.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=ln,
                            snippet=f"CWE-78: `{m.group(1)}({cmd_arg[:80]})` com argumento dinâmico",
                            context="cwe-78",
                        )
                    )

        # 4. CWE-190: Unchecked multiplication inside allocation (handles nested `sizeof(...)`)
        for m in _CWE190_CALL_RE.finditer(code_text):
            expr = _extract_balanced_call_arg(code_text, m.end() - 1)
            if not expr or "*" not in expr or _is_pure_constant_mult(expr):
                continue
            ln = code_text.count("\n", 0, m.start()) + 1
            summary.cwe190_count += 1
            if len(evs_190) < 40:
                evs_190.append(
                    EvidenceItem(
                        path=fpath,
                        line_start=ln,
                        snippet=f"CWE-190: `{m.group(1)}({expr[:90]})` sem proteção contra overflow",
                        context="cwe-190",
                    )
                )

        # 5. CWE-327 / CWE-338: Weak crypto or rand() in security context
        for m in _CWE327_ALGO_RE.finditer(code_text):
            ln = code_text.count("\n", 0, m.start()) + 1
            summary.cwe327_count += 1
            if len(evs_327) < 40:
                evs_327.append(
                    EvidenceItem(
                        path=fpath,
                        line_start=ln,
                        snippet=f"CWE-327: algoritmo criptográfico fraco `{m.group(1)}`",
                        context="cwe-327",
                    )
                )
        for idx_ln, raw_ln in enumerate(code_text.splitlines(), start=1):
            if _CWE327_RAND_RE.search(raw_ln) and _SEC_CONTEXT_RE.search(raw_ln):
                summary.cwe327_count += 1
                if len(evs_327) < 40:
                    evs_327.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=idx_ln,
                            snippet=f"CWE-338: `rand()` usado em contexto sensível: `{raw_ln.strip()[:90]}`",
                            context="cwe-338",
                        )
                    )

        # 6. CWE-416 / CWE-415: Intra-function use-after-free / double-free over AST function bodies
        model = models.get(fpath)
        if model is not None:
            for fm in model.function_metrics:
                if not fm.body_text or ("free" not in fm.body_text and "delete" not in fm.body_text):
                    continue
                for uaf_ln, uaf_msg in _scan_function_for_uaf(fm.body_text, fm.line_start, fm.name):
                    summary.cwe416_count += 1
                    if len(evs_416) < 40:
                        evs_416.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=uaf_ln,
                                snippet=uaf_msg,
                                context="cwe-416",
                            )
                        )

    summary.counts_by_rule = {
        "SEC-CWE120-UNBOUNDED-COPY": summary.cwe120_count,
        "SEC-CWE134-FORMAT-STRING": summary.cwe134_count,
        "SEC-CWE78-COMMAND-INJECTION": summary.cwe78_count,
        "SEC-CWE416-USE-AFTER-FREE-PATTERN": summary.cwe416_count,
        "SEC-CWE190-ALLOC-INTEGER-OVERFLOW": summary.cwe190_count,
        "SEC-CWE327-WEAK-CRYPTO-OR-PRNG": summary.cwe327_count,
    }

    def _emit(rule_id: str, total_count: int, evs: list[EvidenceItem]) -> None:
        if not evs or not consolidator.is_rule_enabled(rule_id):
            return
        rdef = rules_by_id.get(rule_id)
        if rdef is None:
            return
        distinct_files = len({canonical_key(e.path) for e in evs})
        projs: set[str] = set()
        pids: set[str] = set()
        for e in evs[:40]:
            for op in context.projects_for_file(e.path):
                projs.add(op.name)
                pids.add(op.id)
        consolidator.add_finding(
            Finding(
                finding_id=f"F-{rule_id}",
                rule_id=rule_id,
                title=f"{rdef.title} ({total_count} ocorrência(s))",
                description=f"{rdef.description} Detectadas {total_count} ocorrência(s) na auditoria CWE offline.",
                category=rdef.category,
                severity=rdef.default_severity,
                confidence=rdef.default_confidence,
                status="Confirmed",
                evidence=evs[:40],
                affected_projects=sorted(projs),
                affected_project_ids=sorted(pids),
                impact=rdef.message,
                recommendation=rdef.investigation_guidance,
                effort_estimate=estimate_rule_effort(
                    total_count,
                    len(projs),
                    rdef.default_severity,
                    rdef.default_confidence,
                    rule_id=rule_id,
                    distinct_files=distinct_files,
                    effort_profile=rdef.effort_profile,
                ),
                origin_component="core.security_cwe",
                origin_dimension="core",
            )
        )

    _emit("SEC-CWE120-UNBOUNDED-COPY", summary.cwe120_count, evs_120)
    _emit("SEC-CWE134-FORMAT-STRING", summary.cwe134_count, evs_134)
    _emit("SEC-CWE78-COMMAND-INJECTION", summary.cwe78_count, evs_78)
    _emit("SEC-CWE416-USE-AFTER-FREE-PATTERN", summary.cwe416_count, evs_416)
    _emit("SEC-CWE190-ALLOC-INTEGER-OVERFLOW", summary.cwe190_count, evs_190)
    _emit("SEC-CWE327-WEAK-CRYPTO-OR-PRNG", summary.cwe327_count, evs_327)

    total_sec = sum(summary.counts_by_rule.values())
    consolidator.add_section(
        ComponentSection(
            component_id="core.security_cwe",
            dimension="core",
            display_name="Segurança Estática (CWE)",
            summary=(
                f"Auditoria CWE offline concluída em {len(c_artifacts.scanned_files)} arquivo(s): "
                f"{total_sec} sinal(is) detectado(s) "
                f"(CWE-78: {summary.cwe78_count}, CWE-120: {summary.cwe120_count}, CWE-134: {summary.cwe134_count}, "
                f"CWE-416/415: {summary.cwe416_count}, CWE-190: {summary.cwe190_count}, CWE-327: {summary.cwe327_count})."
            ),
            detected=True,
            metrics={
                "cwe120_count": summary.cwe120_count,
                "cwe134_count": summary.cwe134_count,
                "cwe78_count": summary.cwe78_count,
                "cwe416_count": summary.cwe416_count,
                "cwe190_count": summary.cwe190_count,
                "cwe327_count": summary.cwe327_count,
                "total_security_signals": total_sec,
            },
            tables=[
                {
                    "title": "Matriz de Vulnerabilidades Estáticas (CWE)",
                    "headers": ["CWE", "Regra", "Severidade", "Ocorrências"],
                    "rows": [
                        ["CWE-78", "SEC-CWE78-COMMAND-INJECTION", "Critical", str(summary.cwe78_count)],
                        ["CWE-120", "SEC-CWE120-UNBOUNDED-COPY", "High", str(summary.cwe120_count)],
                        ["CWE-134", "SEC-CWE134-FORMAT-STRING", "High", str(summary.cwe134_count)],
                        ["CWE-416 / 415", "SEC-CWE416-USE-AFTER-FREE-PATTERN", "High", str(summary.cwe416_count)],
                        ["CWE-190", "SEC-CWE190-ALLOC-INTEGER-OVERFLOW", "High", str(summary.cwe190_count)],
                        ["CWE-327 / 338", "SEC-CWE327-WEAK-CRYPTO-OR-PRNG", "Medium", str(summary.cwe327_count)],
                    ],
                }
            ],
            observed_facts=[
                f"Verificação estática offline CWE executada sobre {len(c_artifacts.scanned_files)} arquivo(s) C/C++.",
                f"Total de sinais de segurança encontrados: {total_sec}.",
            ],
            recommendations=[
                "Priorizar correção imediata de CWE-78 (injeção de comando), CWE-416/415 (use-after-free/double-free) e CWE-120/134 antes de expor o binário modernizado.",
                "Usar `// hermitcore-ignore: <RULE-ID> -- justificativa` apenas para falsos positivos auditados e documentados.",
            ],
            limitations=[
                "Análise estática offline intra-função sem rastreamento interprocedural completo de alias/taint; complementar com ASan/UBSan em ambiente de testes.",
            ],
        )
    )

    context.shared_artifacts["security_cwe_summary"] = summary
    return summary
