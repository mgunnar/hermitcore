"""Wave 1: Include Analysis v2 and Preprocessor Analysis (100% stdlib, read-only, offline).

Performance rule: never use `^\\s*` with `re.MULTILINE` on sanitized code; always use `^[ \\t]*`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.analyzers.translation_unit import BuildConfigArtifacts
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.safe_paths import canonical_key

_PP_LINE_RE = re.compile(r"^[ \t]*#[ \t]*([a-zA-Z_]+)(?:[ \t]+(.*))?$")
_GUARD_MACRO_RE = re.compile(r"^[A-Z0-9_]*(?:_H|_HH|_HPP|_HXX|_INC|_INCLUDED|_GUARD)_*$")

# Known dangerous colliding macro names when defined inside headers
_POLLUTING_MACROS: frozenset[str] = frozenset(
    {
        "min",
        "max",
        "near",
        "far",
        "small",
        "interface",
        "yield",
        "emit",
        "slots",
        "signals",
        "ERROR",
        "DELETE",
        "IN",
        "OUT",
        "OPTIONAL",
        "STRICT",
        "Status",
        "None",
        "True",
        "False",
    }
)

# Standard symbol -> acceptable headers satisfying self-containment
_SELF_CONTAINMENT_CHECKS: tuple[tuple[str, re.Pattern[str], frozenset[str], str], ...] = (
    (
        "std::string",
        re.compile(r"\bstd::(?:w?string)\b"),
        frozenset({"string", "string_view", "iostream", "sstream", "fstream"}),
        "<string>",
    ),
    (
        "std::vector",
        re.compile(r"\bstd::vector\s*<"),
        frozenset({"vector"}),
        "<vector>",
    ),
    (
        "std::unique_ptr/shared_ptr",
        re.compile(r"\bstd::(?:unique_ptr|shared_ptr|weak_ptr)\s*<"),
        frozenset({"memory"}),
        "<memory>",
    ),
    (
        "std::map/set",
        re.compile(r"\bstd::(?:map|multimap)\s*<"),
        frozenset({"map"}),
        "<map>",
    ),
    (
        "std::unordered_map",
        re.compile(r"\bstd::unordered_map\s*<"),
        frozenset({"unordered_map"}),
        "<unordered_map>",
    ),
    (
        "fixed-width integers (uint32_t/int64_t)",
        re.compile(r"\b(?:u?int(?:8|16|32|64)_t)\b"),
        frozenset({"cstdint", "stdint.h", "cinttypes", "inttypes.h"}),
        "<cstdint>",
    ),
)

WAVE1_INCLUDE_PREPROCESSOR_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("core.include_preprocessor")

_BUILTIN_COMPILER_MACROS: frozenset[str] = frozenset(
    {
        "_MSC_VER",
        "_MSC_FULL_VER",
        "__GNUC__",
        "__clang__",
        "__cplusplus",
        "__STDC__",
        "__STDC_VERSION__",
        "_WIN32",
        "_WIN64",
        "WIN32",
        "__linux__",
        "__APPLE__",
        "__unix__",
        "_M_IX86",
        "_M_X64",
        "_M_ARM64",
        "__x86_64__",
        "__i386__",
        "__aarch64__",
    }
)


@dataclass
class IncludePreprocessorMetrics:
    """Summary metrics produced by Include Analysis v2 and Preprocessor Analysis."""

    headers_analyzed: int = 0
    missing_guards: int = 0
    case_mismatches: int = 0
    backslash_includes: int = 0
    high_fanin_headers: list[dict[str, Any]] = field(default_factory=list)
    self_containment_warnings: int = 0
    macro_pollutions: int = 0
    macro_redefinitions: int = 0
    reachable_errors: int = 0
    complex_ifdef_files: int = 0
    header_fanin_by_path: dict[str, int] = field(default_factory=dict)


def _actual_disk_rel_case(target: Path, depth: int) -> list[str] | None:
    """Return actual on-disk casing for the last `depth` path components (works on case-insensitive Windows)."""
    parts: list[str] = []
    cur = target
    for _ in range(depth):
        parent = cur.parent
        name = cur.name
        if not name or parent == cur:
            break
        try:
            matched = None
            name_low = name.lower()
            for entry in os.listdir(parent):
                if entry.lower() == name_low:
                    matched = entry
                    break
            parts.append(matched if matched is not None else name)
        except OSError:
            parts.append(name)
        cur = parent
    parts.reverse()
    return parts if len(parts) == depth else None


def _has_include_guard(nc_lines: list[str]) -> bool:
    """Check if header uses `#pragma once` or `#ifndef X` / `#if !defined(X)` + `#define X`."""
    saw_ifndef_macro: str | None = None
    non_empty_seen = 0
    for line in nc_lines[:120]:
        stripped = line.strip()
        if not stripped:
            continue
        non_empty_seen += 1
        pm = _PP_LINE_RE.match(line)
        if not pm:
            # First real code statement before any guard -> no top-level guard
            if non_empty_seen > 2 and saw_ifndef_macro is None:
                return False
            continue
        d = pm.group(1).lower()
        rest = (pm.group(2) or "").strip()
        if d == "pragma" and rest.lower().startswith("once"):
            return True
        if d == "ifndef" and rest:
            saw_ifndef_macro = rest.split()[0]
        elif d == "if" and "!defined" in rest.replace(" ", ""):
            m = re.search(r"!\s*defined\s*\(?\s*([A-Za-z_][A-Za-z0-9_]*)", rest)
            if m:
                saw_ifndef_macro = m.group(1)
        elif d == "define" and saw_ifndef_macro:
            defined_name = rest.split("(")[0].split()[0] if rest else ""
            if defined_name == saw_ifndef_macro:
                return True
    return False


def _evaluate_simple_guard_reachability(
    guard_expr: str,
    known_defines: set[str],
    has_build_defines: bool,
) -> tuple[bool, str]:
    """Conservatively check if a simple `#error` guard is reachable under known project defines."""
    expr = (guard_expr or "").strip()
    if not expr:
        return True, "diretiva `#error` incondicional"

    # Skip guards gated on built-in compiler/OS macros that static analysis does not synthesize
    for bm in _BUILTIN_COMPILER_MACROS:
        if re.search(rf"\b{re.escape(bm)}\b", expr):
            return False, ""

    # Simple `defined(FOO)` where FOO IS explicitly defined in project/compile_commands
    m_pos = re.fullmatch(r"defined\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", expr)
    if m_pos:
        macro = m_pos.group(1)
        if macro in known_defines:
            return True, f"macro `{macro}` está definida na configuração de build"
        return False, ""

    # Simple `!defined(FOO)` where build config has defines and FOO is missing
    m_neg = re.fullmatch(r"!defined\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", expr)
    if m_neg and has_build_defines:
        macro = m_neg.group(1)
        if macro not in known_defines:
            return True, f"macro obrigatória `{macro}` não aparece nos defines do build"
        return False, ""

    return False, ""


def run_include_and_preprocessor_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_artifacts: LexicalScanArtifacts,
    build_artifacts: BuildConfigArtifacts,
) -> IncludePreprocessorMetrics:
    """Execute Include Analysis v2 and Preprocessor Analysis over already-scanned C/C++ files."""
    consolidator.register_rules(WAVE1_INCLUDE_PREPROCESSOR_RULES)
    metrics = IncludePreprocessorMetrics()

    if not c_artifacts.scanned_files:
        return metrics

    # Build header fan-in map across all scanned files
    fanin_consumers: dict[str, set[str]] = {}
    for src_path, inc_list in c_artifacts.includes_by_file.items():
        for _ln, _raw, _delim, resolved, _guard in inc_list:
            if resolved:
                fanin_consumers.setdefault(canonical_key(resolved), set()).add(src_path)

    case_mismatch_evs: list[EvidenceItem] = []
    backslash_evs: list[EvidenceItem] = []
    missing_guard_evs: list[EvidenceItem] = []
    self_contain_evs: list[EvidenceItem] = []
    macro_pollute_evs: list[EvidenceItem] = []
    reachable_err_evs: list[EvidenceItem] = []
    complex_pp_evs: list[EvidenceItem] = []

    # Macro name -> body -> list[(file_path, line_no)] (headers only for cross-file redefinition)
    header_macro_bodies: dict[str, dict[str, list[tuple[str, int]]]] = {}

    known_build_defines = set(build_artifacts.all_defines.keys())
    has_build_defines = bool(known_build_defines)

    for df in c_artifacts.scanned_files:
        fpath = Path(df.path)
        ext = fpath.suffix.lower()
        is_header = ext in (".h", ".hh", ".hpp", ".hxx")
        code_text = c_artifacts.sanitized_code_by_file.get(df.path, "")
        nc_text = c_artifacts.raw_no_comments_by_file.get(df.path, "")
        nc_lines = nc_text.split("\n") if nc_text else []
        file_incs = c_artifacts.includes_by_file.get(df.path, [])

        # ------------------------------------------------------------------
        # 1. Include checks: backslash separators & case-sensitivity mismatch
        # ------------------------------------------------------------------
        for ln, raw_inc, delim, resolved, _guard in file_incs:
            if delim == "macro":
                continue
            if "\\" in raw_inc:
                metrics.backslash_includes += 1
                close_d = ">" if delim == "<" else '"'
                backslash_evs.append(
                    EvidenceItem(
                        path=df.path,
                        line_start=ln,
                        snippet=f"#include {delim}{raw_inc}{close_d}",
                        context="backslash_separator",
                    )
                )
            if resolved:
                inc_parts = [p for p in raw_inc.replace("\\", "/").split("/") if p and p not in (".", "..")]
                if inc_parts:
                    actual_parts = _actual_disk_rel_case(Path(resolved), len(inc_parts))
                    if actual_parts and actual_parts != inc_parts and [p.lower() for p in actual_parts] == [p.lower() for p in inc_parts]:
                        metrics.case_mismatches += 1
                        case_mismatch_evs.append(
                            EvidenceItem(
                                path=df.path,
                                line_start=ln,
                                snippet=f"#include \"{raw_inc}\" (no disco: {'/'.join(actual_parts)})",
                                context="case_mismatch",
                            )
                        )

        # ------------------------------------------------------------------
        # 2. Header-specific checks: guard, bloat/fan-in, self-containment
        # ------------------------------------------------------------------
        if is_header:
            metrics.headers_analyzed += 1
            ck = canonical_key(df.path)
            consumers = fanin_consumers.get(ck, set())
            fanin = len(consumers)
            metrics.header_fanin_by_path[df.path] = fanin

            non_empty_code_lines = sum(1 for l in code_text.splitlines() if l.strip())
            if non_empty_code_lines >= 3 and not _has_include_guard(nc_lines):
                metrics.missing_guards += 1
                missing_guard_evs.append(
                    EvidenceItem(
                        path=df.path,
                        line_start=1,
                        snippet=f"Header `{df.relative_path}` sem #pragma once ou #ifndef guard",
                        context=f"fan_in={fanin}",
                    )
                )

            # High fan-in header bloat (exclude typical PCH names)
            fname_low = fpath.name.lower()
            is_pch = fname_low in ("stdafx.h", "pch.h", "precomp.h")
            if not is_pch and fanin >= 5 and (len(file_incs) >= 8 or len(nc_lines) >= 1200):
                metrics.high_fanin_headers.append(
                    {
                        "path": df.path,
                        "rel_path": df.relative_path,
                        "fan_in": fanin,
                        "direct_includes": len(file_incs),
                        "lines": len(nc_lines),
                    }
                )

            # Self-containment check (only when header has no local project umbrella header include)
            included_std_names = {
                raw.replace("\\", "/").split("/")[-1].lower()
                for _ln, raw, _d, _res, _g in file_incs
            }
            has_local_quoted_inc = any(d == '"' for _ln, _raw, d, _res, _g in file_incs)
            if not has_local_quoted_inc and not is_pch:
                for sym_label, sym_rx, ok_headers, expected_hdr in _SELF_CONTAINMENT_CHECKS:
                    if not (included_std_names & ok_headers):
                        m_sym = sym_rx.search(code_text)
                        if m_sym:
                            ln_no = code_text.count("\n", 0, m_sym.start()) + 1
                            metrics.self_containment_warnings += 1
                            self_contain_evs.append(
                                EvidenceItem(
                                    path=df.path,
                                    line_start=ln_no,
                                    snippet=f"Usa `{sym_label}` sem incluir `{expected_hdr}` diretamente",
                                    context="self_containment",
                                )
                            )
                            break  # 1 representative alert per header to keep noise low

        # ------------------------------------------------------------------
        # 3. Preprocessor pass: macro pollution, redefs, #error, deep #ifdef / #if 0
        # ------------------------------------------------------------------
        undefs_in_file: set[str] = set()
        for line in nc_lines:
            pm = _PP_LINE_RE.match(line)
            if pm and pm.group(1).lower() == "undef":
                u_rest = (pm.group(2) or "").strip()
                if u_rest:
                    undefs_in_file.add(u_rest.split()[0])

        depth = 0
        max_depth = 0
        max_depth_line = 1
        if0_start: int | None = None
        if0_depth: int | None = None
        big_if0_line: int | None = None
        big_if0_len = 0
        guard_stack: list[str] = []

        # Per-file TU defines if available
        tu = build_artifacts.translation_units.get(canonical_key(df.path))
        eff_defines = set(known_build_defines)
        if tu is not None:
            eff_defines.update(tu.defines.keys())

        for idx, nc_line in enumerate(nc_lines):
            ln_no = idx + 1
            pm = _PP_LINE_RE.match(nc_line)
            if not pm:
                continue
            directive = pm.group(1).lower()
            rest = (pm.group(2) or "").strip()

            if directive in ("if", "ifdef", "ifndef"):
                depth += 1
                if depth > max_depth:
                    max_depth = depth
                    max_depth_line = ln_no
                if directive == "ifdef":
                    guard_stack.append(f"defined({rest.split()[0] if rest else '?'})")
                elif directive == "ifndef":
                    guard_stack.append(f"!defined({rest.split()[0] if rest else '?'})")
                else:
                    guard_stack.append(rest[:80])
                    if re.fullmatch(r"0+[uUlL]*", rest) and if0_start is None:
                        if0_start = ln_no
                        if0_depth = depth
            elif directive == "elif":
                if guard_stack:
                    guard_stack[-1] = rest[:80]
            elif directive == "else":
                if guard_stack:
                    guard_stack[-1] = f"!({guard_stack[-1]})"
            elif directive == "endif":
                if if0_start is not None and depth == if0_depth:
                    span = ln_no - if0_start
                    if span >= 25 and span > big_if0_len:
                        big_if0_len = span
                        big_if0_line = if0_start
                    if0_start = None
                    if0_depth = None
                if depth > 0:
                    depth -= 1
                if guard_stack:
                    guard_stack.pop()
            elif directive == "define" and rest and is_header:
                # Extract macro name & normalized body
                m_def = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\([^)]*\))?[ \t]*(.*)$", rest)
                if m_def:
                    mname = m_def.group(1)
                    mbody = " ".join(m_def.group(2).split())
                    if mname in _POLLUTING_MACROS and mname not in undefs_in_file:
                        metrics.macro_pollutions += 1
                        macro_pollute_evs.append(
                            EvidenceItem(
                                path=df.path,
                                line_start=ln_no,
                                snippet=f"#define {mname} {mbody}"[:140],
                                context="macro_pollution",
                            )
                        )
                    # Track non-guard, non-empty macro definitions across headers for redefinition conflicts
                    if (
                        mbody
                        and not _GUARD_MACRO_RE.match(mname)
                        and mname not in undefs_in_file
                        and not mname.startswith("__")
                    ):
                        header_macro_bodies.setdefault(mname, {}).setdefault(mbody, []).append((df.path, ln_no))
            elif directive == "error":
                active_guard = " && ".join(guard_stack) if guard_stack else ""
                is_reach, reason = _evaluate_simple_guard_reachability(
                    active_guard,
                    eff_defines,
                    has_build_defines=has_build_defines or (tu is not None and bool(tu.defines)),
                )
                if is_reach:
                    metrics.reachable_errors += 1
                    reachable_err_evs.append(
                        EvidenceItem(
                            path=df.path,
                            line_start=ln_no,
                            snippet=f"#error {rest[:100]} ({reason})",
                            context=active_guard or "unconditional",
                        )
                    )

        if max_depth >= 5 or big_if0_line is not None:
            metrics.complex_ifdef_files += 1
            parts = []
            if max_depth >= 5:
                parts.append(f"aninhamento #if/#ifdef profundidade {max_depth}")
            if big_if0_line is not None:
                parts.append(f"bloco morto `#if 0` com {big_if0_len} linhas")
            complex_pp_evs.append(
                EvidenceItem(
                    path=df.path,
                    line_start=max_depth_line if max_depth >= 5 else (big_if0_line or 1),
                    snippet="; ".join(parts),
                    context="preprocessor_complexity",
                )
            )

    # ------------------------------------------------------------------
    # 4. Cross-header conflicting macro redefinitions
    # ------------------------------------------------------------------
    redef_evs: list[EvidenceItem] = []
    for mname, bodies in sorted(header_macro_bodies.items()):
        if len(bodies) < 2:
            continue
        distinct_files = {fp for locs in bodies.values() for fp, _ in locs}
        if len(distinct_files) < 2:
            continue
        metrics.macro_redefinitions += 1
        sample_bodies = list(bodies.items())[:2]
        for body_txt, locs in sample_bodies:
            fp, ln = locs[0]
            redef_evs.append(
                EvidenceItem(
                    path=fp,
                    line_start=ln,
                    snippet=f"#define {mname} {body_txt[:60]} (conflito em {len(distinct_files)} header(s))",
                    context="macro_redefinition",
                )
            )

    # ------------------------------------------------------------------
    # 5. Emit consolidated Findings (respecting rule overrides)
    # ------------------------------------------------------------------
    def _emit_grouped(
        rule_id: str,
        evs: list[EvidenceItem],
        *,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        category: str,
        impact: str,
        recommendation: str,
        effort_profile: str,
    ) -> None:
        if not evs or not consolidator.is_rule_enabled(rule_id):
            return
        distinct_files = len({canonical_key(e.path) for e in evs})
        projs: set[str] = set()
        pids: set[str] = set()
        for e in evs[:50]:
            for op in context.projects_for_file(e.path):
                projs.add(op.name)
                pids.add(op.id)
        consolidator.add_finding(
            Finding(
                finding_id=f"F-{rule_id}",
                rule_id=rule_id,
                title=title,
                description=description,
                category=category,
                severity=severity,
                confidence=confidence,
                status="Confirmed" if confidence == "High" else "NeedsReview",
                evidence=evs[:40],
                affected_projects=sorted(projs),
                affected_project_ids=sorted(pids),
                impact=impact,
                recommendation=recommendation,
                effort_estimate=estimate_rule_effort(
                    len(evs),
                    len(projs),
                    severity,
                    confidence,
                    rule_id=rule_id,
                    distinct_files=distinct_files,
                    effort_profile=effort_profile,
                ),
                origin_component="core.include_preprocessor",
                origin_dimension="core",
            )
        )

    _emit_grouped(
        "INC-CASE-MISMATCH",
        case_mismatch_evs,
        title=f"Incompatibilidade de case-sensitivity em #include ({len(case_mismatch_evs)} ocorrência(s))",
        description=f"Detectadas {len(case_mismatch_evs)} diretiva(s) `#include` cuja capitalização diverge do nome real do arquivo no disco.",
        severity="High",
        confidence="High",
        category="include_hygiene",
        impact="Erro imediato de compilação (`No such file or directory`) em sistemas case-sensitive (Linux/macOS/CI).",
        recommendation="Corrigir a grafia das diretivas `#include` para coincidir exatamente com o nome real no sistema de arquivos.",
        effort_profile="mechanical",
    )
    _emit_grouped(
        "INC-BACKSLASH-SEPARATOR",
        backslash_evs,
        title=f"Separador '\\' não-portável em #include ({len(backslash_evs)} ocorrência(s))",
        description=f"Detectadas {len(backslash_evs)} diretiva(s) `#include` usando contrabarra Windows (`\\`) em vez de `/`.",
        severity="Medium",
        confidence="High",
        category="include_hygiene",
        impact="Falha de compilação em GCC/Clang no Linux e alertas de portabilidade em Clang/MSVC.",
        recommendation="Substituir `\\` por `/` em todas as diretivas `#include`.",
        effort_profile="mechanical",
    )
    _emit_grouped(
        "INC-MISSING-GUARD",
        missing_guard_evs,
        title=f"Headers C/C++ sem include guard ({len(missing_guard_evs)} arquivo(s))",
        description=f"{len(missing_guard_evs)} cabeçalho(s) não declaram `#pragma once` nem guarda `#ifndef/#define`.",
        severity="Medium",
        confidence="High",
        category="include_hygiene",
        impact="Risco de redefinição de tipos/funções quando incluídos indiretamente por múltiplos headers.",
        recommendation="Adicionar `#pragma once` ou include guard `#ifndef`/`#define`/`#endif` em cada header.",
        effort_profile="mechanical",
    )
    _emit_grouped(
        "INC-SELF-CONTAINMENT-RISK",
        self_contain_evs,
        title=f"Headers dependentes de include transitivo ({len(self_contain_evs)} arquivo(s))",
        description=(
            f"{len(self_contain_evs)} cabeçalho(s) utilizam tipos padrão da STL/C (`std::string`, `std::vector`, `uint32_t`, etc.) "
            "sem incluir explicitamente o cabeçalho padrão correspondente."
        ),
        severity="Medium",
        confidence="Medium",
        category="include_hygiene",
        impact="Quebras frequentes ao atualizar GCC (13/14), Clang ou MSVC STL quando headers transitivos são enxugados.",
        recommendation="Incluir explicitamente cada cabeçalho padrão utilizado diretamente no arquivo (princípio Include-What-You-Use).",
        effort_profile="mechanical",
    )
    if metrics.high_fanin_headers:
        metrics.high_fanin_headers.sort(key=lambda x: (-x["fan_in"], -x["direct_includes"]))
        bloat_evs = [
            EvidenceItem(
                path=h["path"],
                line_start=1,
                snippet=f"fan-in={h['fan_in']} consumidor(es), {h['direct_includes']} include(s) diretos, {h['lines']} linhas",
                context="include_bloat",
            )
            for h in metrics.high_fanin_headers[:20]
        ]
        _emit_grouped(
            "INC-BLOAT-HIGH-FANIN",
            bloat_evs,
            title=f"Headers pesados com alto fan-in / acoplamento ({len(metrics.high_fanin_headers)} header(s))",
            description=(
                f"{len(metrics.high_fanin_headers)} cabeçalho(s) são incluídos amplamente e puxam grande volume de código/includes transitivos."
            ),
            severity="Low",
            confidence="Medium",
            category="include_hygiene",
            impact="Aumenta o tempo de compilação e propaga erros/recompilações em cascata por toda a base.",
            recommendation="Reduzir includes diretos nesses headers usando forward declarations ou dividindo responsabilidades.",
            effort_profile="localized",
        )
    _emit_grouped(
        "PP-MACRO-POLLUTION",
        macro_pollute_evs,
        title=f"Macros colidentes / poluição de namespace em headers ({len(macro_pollute_evs)} ocorrência(s))",
        description=(
            f"Detectadas {len(macro_pollute_evs)} definição(ões) de macros com nomes genéricos/colidentes "
            "(`min`, `max`, `ERROR`, `near`, `far`, `yield`, etc.) em cabeçalhos sem `#undef`."
        ),
        severity="High",
        confidence="High",
        category="preprocessor_risk",
        impact="Substituição textual silenciosa quebra `std::min`, `std::max`, `std::numeric_limits` e bibliotecas modernas.",
        recommendation="Migrar para `constexpr`/`inline` em namespace do projeto ou prefixar macros de forma inequívoca.",
        effort_profile="localized",
    )
    _emit_grouped(
        "PP-MACRO-REDEFINITION",
        redef_evs,
        title=f"Macros com definições conflitantes entre headers ({metrics.macro_redefinitions} macro(s))",
        description=(
            f"{metrics.macro_redefinitions} macro(s) possuem corpos diferentes em múltiplos headers do repositório."
        ),
        severity="Medium",
        confidence="Medium",
        category="preprocessor_risk",
        impact="Gera warnings/erros de redefinição e altera semântica silenciosamente dependendo da ordem de `#include`.",
        recommendation="Unificar a definição da macro em um header único ou renomear macros específicas de cada módulo.",
        effort_profile="localized",
    )
    _emit_grouped(
        "PP-REACHABLE-ERROR-DIRECTIVE",
        reachable_err_evs,
        title=f"Diretivas #error potencialmente alcançáveis ({len(reachable_err_evs)} ocorrência(s))",
        description=(
            f"Detectadas {len(reachable_err_evs)} diretiva(s) `#error` incondicionais ou compatíveis com os defines do build."
        ),
        severity="High",
        confidence="Medium",
        category="preprocessor_risk",
        impact="Compilação é abortada imediatamente ao alcançar a diretiva `#error`.",
        recommendation="Revisar os defines exigidos pela guarda `#if/#ifdef` no build alvo ou atualizar o código condicional.",
        effort_profile="localized",
    )
    _emit_grouped(
        "PP-COMPLEX-IFDEF-NESTING",
        complex_pp_evs,
        title=f"Alta complexidade de pré-processador / blocos #if 0 ({len(complex_pp_evs)} arquivo(s))",
        description=(
            f"{len(complex_pp_evs)} arquivo(s) apresentam aninhamento >= 5 de `#if/#ifdef` ou blocos mortos extensos em `#if 0`."
        ),
        severity="Low",
        confidence="High",
        category="preprocessor_risk",
        impact="Dificulta leitura, análise estática e manutenção durante migrações de compilador/plataforma.",
        recommendation="Extrair variações de plataforma para unidades de tradução dedicadas e remover blocos `#if 0` obsoletos.",
        effort_profile="localized",
    )

    # Emit ComponentSection for reports/GUI
    tables: list[dict[str, Any]] = [
        {
            "title": "Resumo de Includes & Pré-processador",
            "headers": ["Métrica", "Valor"],
            "rows": [
                ["Headers analisados", str(metrics.headers_analyzed)],
                ["Headers sem include guard", str(metrics.missing_guards)],
                ["Conflitos de case-sensitivity em #include", str(metrics.case_mismatches)],
                ["#include com contrabarra '\\'", str(metrics.backslash_includes)],
                ["Headers com risco de self-containment", str(metrics.self_containment_warnings)],
                ["Headers pesados com alto fan-in", str(len(metrics.high_fanin_headers))],
                ["Macros poluentes em headers", str(metrics.macro_pollutions)],
                ["Macros redefinidas com conflito", str(metrics.macro_redefinitions)],
                ["Diretivas #error alcançáveis", str(metrics.reachable_errors)],
                ["Arquivos com #ifdef profundo / #if 0", str(metrics.complex_ifdef_files)],
            ],
        }
    ]
    if metrics.high_fanin_headers:
        tables.append(
            {
                "title": "Top Headers com Maior Fan-in / Acoplamento",
                "headers": ["Header", "Consumidores (Fan-in)", "Includes Diretos", "Linhas"],
                "rows": [
                    [h["rel_path"], str(h["fan_in"]), str(h["direct_includes"]), str(h["lines"])]
                    for h in metrics.high_fanin_headers[:12]
                ],
            }
        )

    consolidator.add_section(
        ComponentSection(
            component_id="core.include_preprocessor",
            dimension="core",
            display_name="Includes & Pré-processador",
            summary=(
                f"{metrics.headers_analyzed} header(s) analisados | "
                f"{metrics.case_mismatches} case-mismatch(es), {metrics.missing_guards} sem guard, "
                f"{metrics.macro_pollutions} macro(s) poluente(s), {metrics.reachable_errors} #error alcançável(is)."
            ),
            detected=True,
            metrics={
                "headers_analyzed": metrics.headers_analyzed,
                "missing_guards": metrics.missing_guards,
                "case_mismatches": metrics.case_mismatches,
                "backslash_includes": metrics.backslash_includes,
                "self_containment_warnings": metrics.self_containment_warnings,
                "high_fanin_headers_count": len(metrics.high_fanin_headers),
                "macro_pollutions": metrics.macro_pollutions,
                "macro_redefinitions": metrics.macro_redefinitions,
                "reachable_errors": metrics.reachable_errors,
                "complex_ifdef_files": metrics.complex_ifdef_files,
            },
            tables=tables,
            observed_facts=[
                f"Analisados {len(c_artifacts.scanned_files)} arquivo(s) C/C++ ({metrics.headers_analyzed} headers).",
                f"Ciclos de #include detectados: {len(context.result.include_cycles)}.",
            ],
            recommendations=[
                "Padronize `#pragma once` (ou include guards) e separador `/` em todos os `#include`.",
                "Elimine macros genéricas (`min`, `max`, `ERROR`, etc.) de cabeçalhos públicos.",
            ],
            limitations=[
                "Avaliação de `#error` e redefinições de macros não executa expansão completa do pré-processador C/C++."
            ],
        )
    )
    context.shared_artifacts["include_preprocessor_metrics"] = metrics
    return metrics
