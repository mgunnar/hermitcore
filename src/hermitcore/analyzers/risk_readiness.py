"""Wave 1: Compile Risk Prediction (blocking findings x blast radius) and Modernization Readiness Matrix.

Strictly read-only, 100% stdlib, deterministic, and technology-agnostic in its presentation contract.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import format_hours_friendly, sum_findings_hours
from hermitcore.analyzers.include_preprocessor import IncludePreprocessorMetrics
from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import Finding
from hermitcore.util.safe_paths import anonymize_path_str, canonical_key

_SEV_WEIGHT: dict[str, float] = {
    "Critical": 32.0,
    "High": 18.0,
    "Medium": 8.0,
    "Low": 3.0,
    "Informational": 1.0,
}

# Rule prefixes/IDs that directly risk breaking compilation (not merely style/runtime hygiene)
_COMPILE_BLOCKING_PREFIXES: tuple[str, ...] = (
    "CPP-AUTO-PTR",
    "CPP-FUNC-ADAPTERS",
    "CPP-RANDOM-SHUFFLE",
    "CPP-REGISTER-KEYWORD",
    "CPP-DYNAMIC-EXCEPT-SPEC",
    "CPP-TR1",
    "CPP-HASH-MAP",
    "CPP-INLINE-ASM",
    "CPP11-",
    "CPP14-",
    "CPP17-",
    "CPP20-",
    "CPP23-",
    "C23-",
    "INC-CASE-MISMATCH",
    "INC-BACKSLASH-SEPARATOR",
    "INC-MISSING-GUARD",
    "INC-SELF-CONTAINMENT-RISK",
    "PP-MACRO-POLLUTION",
    "PP-MACRO-REDEFINITION",
    "PP-REACHABLE-ERROR-DIRECTIVE",
    "COMP-",
    "BUILD-",
    "BIN-X86-IN-X64",
    "AST-HEADER-NON-INLINE-DEF",
    "ABI-DLLEXPORT-STL-MEMBER",
    "ABI-EXTERN-C-CPP-SIGNATURE",
    "ABI-PRAGMA-PACK-UNBALANCED",
    "ABI-CROSS-PROJECT-CRT-DRIFT",
)


def _is_compile_blocking(rule_id: str) -> bool:
    from hermitcore.rules import get_builtin_rule

    rdef = get_builtin_rule(rule_id)
    if rdef is not None:
        return "compile_blocking" in rdef.tags
    rid = (rule_id or "").upper()
    return any(rid.startswith(pref) for pref in _COMPILE_BLOCKING_PREFIXES)


def _risk_tier(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _readiness_status(score: int, blockers: int) -> str:
    if score >= 85 and blockers == 0:
        return "Pronto"
    if score >= 60:
        return "Atenção"
    return "Bloqueado"


@dataclass
class FileCompileRisk:
    """Predicted compile-breakage risk score for a single file incorporating blast radius."""

    path: str
    display_path: str
    risk_score: int
    risk_tier: str
    blocking_issues: int
    total_issues: int
    fan_in: int
    transitive_consumers: int
    in_include_cycle: bool
    top_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReadinessTargetRow:
    """Modernization readiness score and blockers for one concrete target."""

    target_id: str
    target_name: str
    readiness_score: int
    status: str  # Pronto | Atenção | Bloqueado
    blockers_count: int
    warnings_count: int
    estimated_hours_friendly: str
    key_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UpgradeReadinessVerdict:
    """Clear executive verdict answering whether the codebase is ready to upgrade or blocked."""

    status: str  # PRONTO | ATENÇÃO | BLOQUEADO
    status_code: str  # ready | attention | blocked
    primary_target_id: str
    primary_target_name: str
    migration_label: str
    readiness_score: int
    compile_risk_score: int
    compile_risk_tier: str
    blockers_count: int
    critical_blockers_count: int
    warnings_count: int
    effort_to_unblock: str
    headline: str
    rationale: str
    static_disclaimer: str
    top_blockers: list[dict[str, Any]] = field(default_factory=list)
    targets: list[dict[str, Any]] = field(default_factory=list)
    score_breakdown: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskReadinessReport:
    """Aggregated Compile Risk Prediction and Modernization Readiness output."""

    overall_compile_risk_score: int = 0
    overall_compile_risk_tier: str = "Low"
    overall_readiness_score: int = 100
    top_risk_files: list[FileCompileRisk] = field(default_factory=list)
    readiness_matrix: list[ReadinessTargetRow] = field(default_factory=list)
    upgrade_verdict: UpgradeReadinessVerdict | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_compile_risk_score": self.overall_compile_risk_score,
            "overall_compile_risk_tier": self.overall_compile_risk_tier,
            "overall_readiness_score": self.overall_readiness_score,
            "top_risk_files": [f.to_dict() for f in self.top_risk_files],
            "readiness_matrix": [r.to_dict() for r in self.readiness_matrix],
            "upgrade_verdict": self.upgrade_verdict.to_dict() if self.upgrade_verdict else {},
        }


def extract_upgrade_verdict_from_inventory(inventory: dict[str, Any]) -> dict[str, Any]:
    """Extract persisted `upgrade_verdict` from an audit `inventory.json` dict (empty dict for legacy runs)."""
    for sec in inventory.get("component_sections", []) or []:
        if not isinstance(sec, dict):
            continue
        if sec.get("component_id") == "core.compile_risk_readiness":
            raw = sec.get("raw_data")
            if isinstance(raw, dict):
                verdict = raw.get("upgrade_verdict")
                if isinstance(verdict, dict) and verdict:
                    return dict(verdict)
    return {}


def extract_upgrade_verdict_from_result(result: Any) -> dict[str, Any]:
    """Extract `upgrade_verdict` directly from an in-memory `AuditResult`."""
    for sec in getattr(result, "component_sections", []) or []:
        if getattr(sec, "component_id", "") == "core.compile_risk_readiness":
            raw = getattr(sec, "raw_data", None)
            if isinstance(raw, dict):
                verdict = raw.get("upgrade_verdict")
                if isinstance(verdict, dict) and verdict:
                    return dict(verdict)
    return {}


def _matches_any(rule_id: str, prefixes: tuple[str, ...]) -> bool:
    rid = (rule_id or "").upper()
    return any(rid.startswith(p) for p in prefixes)


def compute_compile_risk_and_readiness(context: AnalysisContext) -> RiskReadinessReport:
    """Compute Compile Risk Prediction and Modernization Readiness Matrix from finalized findings and graph."""
    result = context.result
    anon = bool(context.config.anonymize_paths)
    root = context.root

    inc_metrics: IncludePreprocessorMetrics | None = context.shared_artifacts.get("include_preprocessor_metrics")
    fanin_by_ck: dict[str, int] = {}
    if inc_metrics is not None:
        for p, cnt in inc_metrics.header_fanin_by_path.items():
            fanin_by_ck[canonical_key(p)] = cnt

    cycle_file_keys: set[str] = set()
    for cyc in result.include_cycles:
        for fp in cyc:
            cycle_file_keys.add(canonical_key(fp))

    # 1. Per-file Compile Risk Prediction = weighted blocking findings x blast radius
    file_acc: dict[str, dict[str, Any]] = {}
    for f in result.findings:
        sev_w = _SEV_WEIGHT.get(f.severity, 2.0)
        is_block = _is_compile_blocking(f.rule_id)
        seen_files_in_finding: set[str] = set()
        for ev in f.evidence:
            if not ev.path:
                continue
            ck = canonical_key(ev.path)
            if ck in seen_files_in_finding:
                continue
            seen_files_in_finding.add(ck)

            rec = file_acc.get(ck)
            if rec is None:
                if anon:
                    disp = anonymize_path_str(ev.path, root, True)
                else:
                    try:
                        disp = Path(ev.path).resolve(strict=False).relative_to(root).as_posix()
                    except ValueError:
                        disp = ev.path.replace("\\", "/")
                rec = {
                    "path": ev.path,
                    "display_path": disp,
                    "raw_weight": 0.0,
                    "blocking_issues": 0,
                    "total_issues": 0,
                    "rules": set(),
                }
                file_acc[ck] = rec

            rec["total_issues"] += 1
            rec["rules"].add(f.rule_id)
            if is_block:
                rec["blocking_issues"] += 1
                rec["raw_weight"] += sev_w
            else:
                rec["raw_weight"] += sev_w * 0.35

    risk_files: list[FileCompileRisk] = []
    for ck, rec in file_acc.items():
        fan_in = fanin_by_ck.get(ck, 0)
        trans_cons = 0
        for op in context.projects_for_file(rec["path"]):
            imp = result.impact_by_node.get(op.id)
            if imp is not None:
                trans_cons = max(trans_cons, len(imp.direct_consumers) + len(imp.transitive_consumers))
        in_cycle = ck in cycle_file_keys

        # Smooth blast-radius multiplier (1.0x .. 2.2x)
        blast_mult = 1.0 + min(0.75, 0.18 * math.log1p(fan_in + trans_cons)) + (0.25 if in_cycle else 0.0)
        raw_score = rec["raw_weight"] * blast_mult
        # Saturating curve mapping raw_score -> 0..100 cleanly
        norm_score = int(round(min(100.0, 100.0 * (1.0 - math.exp(-raw_score / 45.0)))))
        risk_files.append(
            FileCompileRisk(
                path=rec["path"],
                display_path=rec["display_path"],
                risk_score=norm_score,
                risk_tier=_risk_tier(norm_score),
                blocking_issues=rec["blocking_issues"],
                total_issues=rec["total_issues"],
                fan_in=fan_in,
                transitive_consumers=trans_cons,
                in_include_cycle=in_cycle,
                top_rules=sorted(rec["rules"])[:4],
            )
        )

    risk_files.sort(key=lambda r: (-r.risk_score, -r.blocking_issues, -r.fan_in, r.display_path.lower()))

    if risk_files:
        top_slice = risk_files[:5]
        overall_risk = int(round(sum(f.risk_score for f in top_slice) / len(top_slice)))
    else:
        overall_risk = 0

    # 2. Modernization Readiness Matrix across concrete targets
    has_c_sources = any(df.category == "c_source" for df in result.discovered_files)
    has_cpp_sources = any(df.category == "cpp_source" for df in result.discovered_files)
    has_c_findings = any(f.rule_id.upper().startswith(("C-", "C11-", "C23-")) for f in result.findings)
    mig = context.config.migration
    src_lang = (mig.source_language or "auto").strip().lower()
    tgt_lang = (mig.target_language or "same").strip().lower()
    tgt_std = (mig.target_standard or "c++23").strip().lower()

    if "23" in tgt_std and "c++" in tgt_std:
        cpp_modern_label = "ISO C++23"
    elif "20" in tgt_std and "c++" in tgt_std:
        cpp_modern_label = "ISO C++20"
    elif "26" in tgt_std and "c++" in tgt_std:
        cpp_modern_label = "ISO C++26"
    else:
        cpp_modern_label = "ISO C++20 / C++23"

    target_specs: list[tuple[str, str, tuple[str, ...], tuple[str, ...]]] = [
        (
            "cpp17",
            "ISO C++17",
            (
                "CPP-AUTO-PTR",
                "CPP-FUNC-ADAPTERS",
                "CPP-RANDOM-SHUFFLE",
                "CPP-REGISTER-KEYWORD",
                "CPP-DYNAMIC-EXCEPT-SPEC",
                "CPP17-",
                "CPP-TR1",
                "CPP-HASH-MAP",
                "CPP11-STRING-LITERAL-TO-CHAR-PTR",
                "PP-MACRO-POLLUTION",
                "PP-REACHABLE-ERROR-DIRECTIVE",
            ),
            ("CPP14-", "CPP-STRSTREAM", "INC-SELF-CONTAINMENT-RISK"),
        ),
        (
            "cpp20_23",
            cpp_modern_label,
            (
                "CPP-AUTO-PTR",
                "CPP-FUNC-ADAPTERS",
                "CPP-RANDOM-SHUFFLE",
                "CPP-REGISTER-KEYWORD",
                "CPP-DYNAMIC-EXCEPT-SPEC",
                "CPP17-",
                "CPP20-",
                "CPP23-",
                "COMP-STRICT-CONFORMANCE-RISK",
                "PP-MACRO-POLLUTION",
                "PP-REACHABLE-ERROR-DIRECTIVE",
            ),
            ("CPP14-", "INC-SELF-CONTAINMENT-RISK", "COMP-LEGACY-BUILD-FLAGS"),
        ),
        (
            "x64_portability",
            "Portabilidade x64 (64 bits)",
            (
                "BIN-X86-IN-X64",
                "BUILD-WIN32-ONLY",
                "CPP-INLINE-ASM",
                "X64-PTR-TO-32BIT-CAST",
                "X64-INT-TO-PTR-CAST",
                "ABI-PACKED-EXPORTED-LAYOUT-DRIFT",
            ),
            ("X64-",),
        ),
        (
            "cross_compiler",
            "Cross-Compiler (MSVC / GCC / Clang)",
            (
                "INC-CASE-MISMATCH",
                "INC-BACKSLASH-SEPARATOR",
                "COMP-MSVC-SPECIFIC-DIRECTIVES",
                "COMP-GCC-SPECIFIC-EXTENSIONS",
                "COMP-LEGACY-BUILD-FLAGS",
                "COMP-STRICT-CONFORMANCE-RISK",
                "AST-HEADER-NON-INLINE-DEF",
            ),
            ("CPP-MSVC-VERSION-LOCK", "C-MSVC-VERSION-LOCK", "INC-SELF-CONTAINMENT-RISK", "WIN32-", "MFC-"),
        ),
        (
            "abi_stability",
            "Estabilidade ABI & Declarações",
            (
                "ABI-DLLEXPORT-STL-MEMBER",
                "ABI-EXTERN-C-CPP-SIGNATURE",
                "ABI-PRAGMA-PACK-UNBALANCED",
                "ABI-CROSS-PROJECT-CRT-DRIFT",
                "AST-HEADER-NON-INLINE-DEF",
            ),
            (
                "ABI-PACKED-EXPORTED-LAYOUT-DRIFT",
                "AST-VIRTUAL-DTOR-MISSING",
                "AST-RULE-OF-THREE-FIVE",
                "AST-MISSING-OVERRIDE",
                "AST-IMPLICIT-SINGLE-ARG-CTOR",
            ),
        ),
        (
            "security_quality",
            "Segurança (CWE) & Qualidade",
            (
                "SEC-CWE78-",
                "SEC-CWE120-",
                "SEC-CWE134-",
                "SEC-CWE416-",
                "SEC-CWE190-",
            ),
            (
                "SEC-CWE327-",
                "QUAL-",
            ),
        ),
        (
            "build_hygiene",
            "Higiene de Build & Pré-processador",
            (
                "BUILD-TU-CONFIG-DIVERGENCE",
                "BUILD-RUNTIME-MISMATCH",
                "BUILD-SHARED-PROJECT-CONFLICT",
                "ABI-CROSS-PROJECT-CRT-DRIFT",
                "ABI-PRAGMA-PACK-UNBALANCED",
                "INC-MISSING-GUARD",
                "PP-MACRO-POLLUTION",
                "PP-MACRO-REDEFINITION",
                "PP-REACHABLE-ERROR-DIRECTIVE",
            ),
            ("INC-BLOAT-HIGH-FANIN", "PP-COMPLEX-IFDEF-NESTING", "BUILD-COMPILE-DB-ORPHAN-SOURCES"),
        ),
    ]

    include_iso_c = has_c_sources or has_c_findings or src_lang == "c" or tgt_lang == "c"
    if include_iso_c:
        target_specs.insert(
            0,
            (
                "iso_c",
                "ISO C (C11 / C17 / C23)",
                (
                    "C-REMOVED-GETS",
                    "C23-NEW-KEYWORDS",
                    "C23-KR-FUNCTION-DEF",
                    "C23-REALLOC-ZERO-UB",
                    "C23-TRIGRAPHS",
                    "C-LEGACY-BSD-STRINGS",
                    "PP-REACHABLE-ERROR-DIRECTIVE",
                    "COMP-STRICT-CONFORMANCE-RISK",
                ),
                ("C-SCANF-UNBOUNDED", "C-FORMAT-STRING-NONLITERAL", "C11-VLA-STACK-RISK", "C-ALLOCA-STACK-OVERFLOW", "C-UNSAFE-TEMP-FILE", "C-NONSTANDARD-POSIX"),
            ),
        )

    readiness_rows: list[ReadinessTargetRow] = []
    blockers_by_target: dict[str, list[Finding]] = {}
    warnings_by_target: dict[str, list[Finding]] = {}
    for tid, tname, blocker_prefs, warn_prefs in target_specs:
        matched_blockers: list[Finding] = []
        matched_warnings: list[Finding] = []
        for f in result.findings:
            if _matches_any(f.rule_id, blocker_prefs):
                matched_blockers.append(f)
            elif _matches_any(f.rule_id, warn_prefs):
                matched_warnings.append(f)
        blockers_by_target[tid] = matched_blockers
        warnings_by_target[tid] = matched_warnings

        penalty = 0.0
        for f in matched_blockers:
            penalty += _SEV_WEIGHT.get(f.severity, 8.0) * 0.9
        for f in matched_warnings:
            penalty += _SEV_WEIGHT.get(f.severity, 3.0) * 0.35
        if tid == "build_hygiene" and result.include_cycles:
            penalty += 12.0 * min(3, len(result.include_cycles))

        readiness = int(round(max(0.0, min(100.0, 100.0 * math.exp(-penalty / 55.0)))))
        lo_h, hi_h = sum_findings_hours(matched_blockers + matched_warnings)
        eff_str = format_hours_friendly(lo_h, hi_h, include_days=False) if hi_h > 0 else "0h"
        key_rules = sorted({f.rule_id for f in matched_blockers[:5]} or {f.rule_id for f in matched_warnings[:3]})

        readiness_rows.append(
            ReadinessTargetRow(
                target_id=tid,
                target_name=tname,
                readiness_score=readiness,
                status=_readiness_status(readiness, len(matched_blockers)),
                blockers_count=len(matched_blockers),
                warnings_count=len(matched_warnings),
                estimated_hours_friendly=eff_str,
                key_rules=key_rules,
            )
        )

    overall_readiness = (
        int(round(sum(r.readiness_score for r in readiness_rows) / len(readiness_rows)))
        if readiness_rows
        else 100
    )

    # 3. Synthesize clear executive UpgradeReadinessVerdict for the primary configured target
    is_pure_c_workspace = include_iso_c and (
        tgt_lang == "c"
        or (src_lang == "c" and tgt_lang in ("same", "auto"))
        or (has_c_sources and not has_cpp_sources and src_lang == "auto")
    )
    if is_pure_c_workspace:
        primary_tid = "iso_c"
    elif "17" in tgt_std and "c++" in tgt_std:
        primary_tid = "cpp17"
    else:
        primary_tid = "cpp20_23"

    row_by_id = {r.target_id: r for r in readiness_rows}
    primary_row = row_by_id.get(primary_tid, readiness_rows[0])
    primary_blockers = list(blockers_by_target.get(primary_row.target_id, []))
    primary_warnings = list(warnings_by_target.get(primary_row.target_id, []))

    # Also consider Critical global compile blockers (e.g., BIN-X86-IN-X64, CPP-INLINE-ASM) so the headline never misleads
    extra_critical_blockers = [
        f
        for f in result.findings
        if f.severity == "Critical" and _is_compile_blocking(f.rule_id) and f not in primary_blockers
    ]
    all_verdict_blockers = primary_blockers + extra_critical_blockers
    critical_blockers_cnt = sum(1 for f in all_verdict_blockers if f.severity == "Critical")
    high_blockers_cnt = sum(1 for f in all_verdict_blockers if f.severity == "High")

    verdict_score = primary_row.readiness_score
    if extra_critical_blockers:
        verdict_score = min(verdict_score, max(15, verdict_score - 20 * len(extra_critical_blockers)))

    has_earlier_cpp_blocker = primary_row.target_id == "cpp20_23" and "23" in tgt_std and any(
        f.rule_id.upper().startswith(("CPP17-", "CPP20-", "CPP-AUTO-PTR", "CPP-FUNC-ADAPTERS", "CPP-RANDOM-SHUFFLE", "CPP-REGISTER-KEYWORD", "CPP-DYNAMIC-EXCEPT-SPEC"))
        for f in all_verdict_blockers
    )
    cumul_note = (
        " Padrões ISO C++ são cumulativos: construções removidas em C++17/C++20 permanecem bloqueantes em C++23."
        if has_earlier_cpp_blocker
        else ""
    )

    if len(all_verdict_blockers) == 0 and verdict_score >= 85:
        v_status = "PRONTO"
        v_code = "ready"
        v_headline = f"PRONTO para iniciar o upgrade ({primary_row.target_name})"
        v_rationale = (
            f"Nenhum bloqueador estático conhecido foi encontrado para {primary_row.target_name} "
            f"(prontidão {verdict_score}% · {len(primary_warnings)} aviso(s) não bloqueante(s))."
        )
    elif critical_blockers_cnt > 0 or verdict_score < 60 or high_blockers_cnt >= 3:
        v_status = "BLOQUEADO"
        v_code = "blocked"
        v_headline = f"NÃO PRONTO (BLOQUEADO) para {primary_row.target_name}"
        v_rationale = (
            f"Foram detectados {len(all_verdict_blockers)} bloqueador(es) de compilação/portabilidade "
            f"(Critical: {critical_blockers_cnt}, High: {high_blockers_cnt}) que precisam ser resolvidos antes de trocar o padrão/compilador."
            f"{cumul_note}"
        )
    else:
        v_status = "ATENÇÃO"
        v_code = "attention"
        v_headline = f"QUASE PRONTO (ATENÇÃO) — ajustes pontuais antes de migrar para {primary_row.target_name}"
        v_rationale = (
            f"Foram encontrados {len(all_verdict_blockers)} bloqueador(es) pontuais e {len(primary_warnings)} aviso(s); "
            f"o upgrade é viável após endereçar os itens listados abaixo.{cumul_note}"
        )

    unblock_lo, unblock_hi = sum_findings_hours(all_verdict_blockers)
    effort_to_unblock = format_hours_friendly(unblock_lo, unblock_hi, include_days=False) if unblock_hi > 0 else "0h"

    sev_ord = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    sorted_blockers = sorted(
        all_verdict_blockers,
        key=lambda f: (sev_ord.get(f.severity, 9), -len(f.evidence), f.rule_id),
    )
    top_blockers_out: list[dict[str, Any]] = []
    for bf in sorted_blockers[:5]:
        b_lo, b_hi = sum_findings_hours([bf])
        top_blockers_out.append(
            {
                "rule_id": bf.rule_id,
                "title": bf.title,
                "severity": bf.severity,
                "occurrences": max(1, len(bf.evidence)),
                "hours_friendly": format_hours_friendly(b_lo, b_hi, include_days=False) if b_hi > 0 else "A definir",
            }
        )

    blocker_contributions: list[dict[str, Any]] = []
    blockers_penalty_sum = 0.0
    for bf in sorted_blockers[:8]:
        pen = round(_SEV_WEIGHT.get(bf.severity, 8.0) * 0.9, 1)
        blockers_penalty_sum += pen
        blocker_contributions.append(
            {
                "rule_id": bf.rule_id,
                "severity": bf.severity,
                "penalty": pen,
                "occurrences": max(1, len(bf.evidence)),
            }
        )
    warnings_penalty_sum = round(sum(_SEV_WEIGHT.get(wf.severity, 3.0) * 0.35 for wf in primary_warnings), 1)
    total_penalty_est = round(
        sum(_SEV_WEIGHT.get(bf.severity, 8.0) * 0.9 for bf in primary_blockers) + warnings_penalty_sum,
        1,
    )
    score_breakdown: dict[str, Any] = {
        "readiness_formula": "100 × exp(-penalidade / 55) — cada bloqueador soma peso_severidade × 0,9 e cada aviso soma peso_severidade × 0,35",
        "severity_weights": dict(_SEV_WEIGHT),
        "primary_target": primary_row.target_name,
        "penalty_total": total_penalty_est,
        "blockers_penalty": round(sum(_SEV_WEIGHT.get(bf.severity, 8.0) * 0.9 for bf in primary_blockers), 1),
        "warnings_penalty": warnings_penalty_sum,
        "extra_critical_blockers": len(extra_critical_blockers),
        "blocker_contributions": blocker_contributions,
        "thresholds": "PRONTO: >= 85% e 0 bloqueadores | ATENÇÃO: >= 60% | BLOQUEADO: < 60%, ou bloqueador Critical, ou >= 3 High",
        "compile_risk_formula": "média dos top-5 arquivos: 100 × (1 - exp(-(peso_severidade × blast_radius) / 45)), onde blast_radius = 1 + min(0,75; 0,18·ln(1 + fan_in + consumidores)) + 0,25 se em ciclo",
        "top_risk_files": [
            {
                "file": rf.display_path,
                "score": rf.risk_score,
                "tier": rf.risk_tier,
                "blocking_issues": rf.blocking_issues,
                "fan_in": rf.fan_in,
                "transitive_consumers": rf.transitive_consumers,
                "in_cycle": rf.in_include_cycle,
            }
            for rf in risk_files[:5]
        ],
        "effort_methodology": "Cada regra combina effort_profile (mechanical / localized / semantic / architectural), ocorrências, arquivos distintos, projetos e severidade em uma faixa [mín, máx] de horas.",
    }

    verdict = UpgradeReadinessVerdict(
        status=v_status,
        status_code=v_code,
        primary_target_id=primary_row.target_id,
        primary_target_name=primary_row.target_name,
        migration_label=mig.describe(),
        readiness_score=verdict_score,
        compile_risk_score=overall_risk,
        compile_risk_tier=_risk_tier(overall_risk),
        blockers_count=len(all_verdict_blockers),
        critical_blockers_count=critical_blockers_cnt,
        warnings_count=len(primary_warnings),
        effort_to_unblock=effort_to_unblock,
        headline=v_headline,
        rationale=v_rationale,
        static_disclaimer=(
            "Veredito baseado em análise estática offline (regras lexicais, AST, ABI, build e grafo). "
            "Ausência de bloqueador estático não substitui compilação e testes no toolchain alvo."
        ),
        top_blockers=top_blockers_out,
        targets=[r.to_dict() for r in readiness_rows],
        score_breakdown=score_breakdown,
    )

    report = RiskReadinessReport(
        overall_compile_risk_score=overall_risk,
        overall_compile_risk_tier=_risk_tier(overall_risk),
        overall_readiness_score=overall_readiness,
        top_risk_files=risk_files[:20],
        readiness_matrix=readiness_rows,
        upgrade_verdict=verdict,
    )

    # Emit structured ComponentSection so Markdown, HTML, PDF, and GUI display it automatically
    tables: list[dict[str, Any]] = [
        {
            "title": "Matriz de Prontidão de Modernização (Modernization Readiness)",
            "headers": ["Alvo de Modernização", "Prontidão", "Status", "Bloqueadores", "Avisos", "Esforço", "Regras-Chave"],
            "rows": [
                [
                    r.target_name,
                    f"{r.readiness_score}%",
                    r.status,
                    str(r.blockers_count),
                    str(r.warnings_count),
                    r.estimated_hours_friendly,
                    ", ".join(r.key_rules[:3]) or "-",
                ]
                for r in readiness_rows
            ],
        }
    ]
    if report.top_risk_files:
        tables.append(
            {
                "title": "Predição de Risco de Compilação & Blast Radius (Top Arquivos)",
                "headers": ["Arquivo", "Score (0-100)", "Nível", "Bloqueadores", "Fan-in", "Consumidores", "Regras"],
                "rows": [
                    [
                        f.display_path,
                        str(f.risk_score),
                        f.risk_tier,
                        str(f.blocking_issues),
                        str(f.fan_in),
                        str(f.transitive_consumers),
                        ", ".join(f.top_rules[:3]),
                    ]
                    for f in report.top_risk_files[:15]
                ],
            }
        )

    section = ComponentSection(
        component_id="core.compile_risk_readiness",
        dimension="core",
        display_name="Risco de Compilação & Prontidão de Modernização",
        summary=(
            f"Risco global de compilação: {report.overall_compile_risk_score}/100 ({report.overall_compile_risk_tier}) | "
            f"Prontidão média de modernização: {report.overall_readiness_score}%."
        ),
        detected=True,
        metrics={
            "overall_compile_risk_score": report.overall_compile_risk_score,
            "overall_compile_risk_tier": report.overall_compile_risk_tier,
            "overall_readiness_score": report.overall_readiness_score,
            "high_risk_files_count": sum(1 for f in report.top_risk_files if f.risk_tier in ("Critical", "High")),
            "targets_ready_count": sum(1 for r in readiness_rows if r.status == "Pronto"),
        },
        tables=tables,
        observed_facts=[
            f"Risco de compilação calculado sobre {len(file_acc)} arquivo(s) com apontamentos e métricas de grafo/fan-in.",
            f"Alvos avaliados na matriz de prontidão: {', '.join(f'{r.target_name} ({r.readiness_score}%)' for r in readiness_rows)}.",
        ],
        recommendations=[
            "Priorize primeiro os arquivos no topo da tabela de Risco de Compilação com maior Fan-in para evitar erros em cascata.",
            "Use a Matriz de Prontidão para escolher o próximo marco incremental (ex.: C++17 antes de C++20/23).",
        ],
        limitations=[
            "Predição estática baseada em findings confirmados/revisáveis e blast radius; não substitui compilação real no toolchain alvo."
        ],
        raw_data=report.to_dict(),
    )

    result.component_sections.append(section)
    context.shared_artifacts["risk_readiness_report"] = report
    return report
