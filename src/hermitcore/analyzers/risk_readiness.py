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
class RiskReadinessReport:
    """Aggregated Compile Risk Prediction and Modernization Readiness output."""

    overall_compile_risk_score: int = 0
    overall_compile_risk_tier: str = "Low"
    overall_readiness_score: int = 100
    top_risk_files: list[FileCompileRisk] = field(default_factory=list)
    readiness_matrix: list[ReadinessTargetRow] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_compile_risk_score": self.overall_compile_risk_score,
            "overall_compile_risk_tier": self.overall_compile_risk_tier,
            "overall_readiness_score": self.overall_readiness_score,
            "top_risk_files": [f.to_dict() for f in self.top_risk_files],
            "readiness_matrix": [r.to_dict() for r in self.readiness_matrix],
        }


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
            "ISO C++20 / C++23",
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
            ("BIN-X86-IN-X64", "BUILD-WIN32-ONLY", "CPP-INLINE-ASM", "X64-PTR-TO-32BIT-CAST", "X64-INT-TO-PTR-CAST"),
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
            ),
            ("CPP-MSVC-VERSION-LOCK", "C-MSVC-VERSION-LOCK", "INC-SELF-CONTAINMENT-RISK", "WIN32-", "MFC-"),
        ),
        (
            "build_hygiene",
            "Higiene de Build & Pré-processador",
            (
                "BUILD-TU-CONFIG-DIVERGENCE",
                "BUILD-RUNTIME-MISMATCH",
                "BUILD-SHARED-PROJECT-CONFLICT",
                "INC-MISSING-GUARD",
                "PP-MACRO-POLLUTION",
                "PP-MACRO-REDEFINITION",
                "PP-REACHABLE-ERROR-DIRECTIVE",
            ),
            ("INC-BLOAT-HIGH-FANIN", "PP-COMPLEX-IFDEF-NESTING", "BUILD-COMPILE-DB-ORPHAN-SOURCES"),
        ),
    ]

    readiness_rows: list[ReadinessTargetRow] = []
    for tid, tname, blocker_prefs, warn_prefs in target_specs:
        matched_blockers: list[Finding] = []
        matched_warnings: list[Finding] = []
        for f in result.findings:
            if _matches_any(f.rule_id, blocker_prefs):
                matched_blockers.append(f)
            elif _matches_any(f.rule_id, warn_prefs):
                matched_warnings.append(f)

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

    report = RiskReadinessReport(
        overall_compile_risk_score=overall_risk,
        overall_compile_risk_tier=_risk_tier(overall_risk),
        overall_readiness_score=overall_readiness,
        top_risk_files=risk_files[:20],
        readiness_matrix=readiness_rows,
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
