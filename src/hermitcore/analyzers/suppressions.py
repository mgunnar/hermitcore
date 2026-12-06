"""Wave 3: Transparent Inline Comment Suppressions (`hermitcore-ignore`) & Baseline Filtering (100% read-only).

Supports:
1. Inline comments in audited source files (never mutating any source file):
   - `// hermitcore-ignore: RULE-ID[, RULE-ID2]` or `/* hermitcore-ignore: * */` (suppresses same line)
   - `// hermitcore-ignore-next-line: RULE-ID` (suppresses immediately following line)
2. External JSON Baseline (`config.baseline_path`):
   - Fingerprints `(rule_id, rel_path_posix, line_start)` loaded from a previous run's `baseline_snapshot.json`
   - Any suppressed finding/evidence is logged transparently in `ComponentSection(component_id="core.suppressions")`
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import AuditResult, ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import anonymize_path_str, canonical_key

_INLINE_IGNORE_RE = re.compile(
    r"hermitcore-ignore(-next-line)?\s*:\s*([A-Za-z0-9_.*,\s-]+?)(?:\s*--|\s*\*/|$)",
    re.IGNORECASE,
)


@dataclass
class SuppressionSummary:
    """Audit trail of all suppressed evidence items and fully suppressed findings."""

    inline_evidence_suppressed: int = 0
    baseline_evidence_suppressed: int = 0
    findings_fully_suppressed: int = 0
    baseline_loaded_entries: int = 0
    baseline_path: str = ""
    suppressed_by_rule: dict[str, int] = field(default_factory=dict)


def _rel_posix_key(file_path: str, root: Path) -> str:
    try:
        return Path(file_path).resolve(strict=False).relative_to(root.resolve(strict=False)).as_posix().lower()
    except ValueError:
        return file_path.replace("\\", "/").lower()


def _parse_inline_suppressions(text: str) -> dict[int, set[str]]:
    """Return mapping `line_number -> set_of_suppressed_rule_ids_uppercase` (or `'*'`)."""
    suppressed: dict[int, set[str]] = {}
    for ln, raw_line in enumerate(text.splitlines(), start=1):
        if "hermitcore-ignore" not in raw_line.lower():
            continue
        for m in _INLINE_IGNORE_RE.finditer(raw_line):
            is_next = bool(m.group(1))
            target_ln = ln + 1 if is_next else ln
            raw_ids = m.group(2)
            ids = {tok.strip().upper() for tok in raw_ids.split(",") if tok.strip()}
            if ids:
                suppressed.setdefault(target_ln, set()).update(ids)
    return suppressed


def load_baseline_fingerprints(baseline_path: Path) -> set[tuple[str, str, int]]:
    """Load `(RULE_ID, rel_path_posix_lower, line_start)` fingerprints from a baseline JSON file."""
    if not baseline_path.is_file():
        return set()
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()

    entries = data.get("entries", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    fps: set[tuple[str, str, int]] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        rid = str(item.get("rule_id", "")).strip().upper()
        rpath = str(item.get("path", "")).strip().replace("\\", "/").lower()
        ln = int(item.get("line_start", 0) or 0)
        if rid and rpath:
            fps.add((rid, rpath, ln))
    return fps


def build_baseline_snapshot_payload(
    result: AuditResult,
    root: Path,
    *,
    anonymize_paths: bool = False,
) -> dict[str, Any]:
    """Generate a deterministic JSON baseline snapshot from the current audit's findings."""
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for f in result.findings:
        rid = f.rule_id.upper()
        for ev in f.evidence:
            if not ev.path:
                continue
            rel = _rel_posix_key(ev.path, root)
            if anonymize_paths:
                rel = anonymize_path_str(ev.path, root, True).replace("\\", "/").lower()
            ln = int(ev.line_start or 0)
            key = (rid, rel, ln)
            if key in seen:
                continue
            seen.add(key)
            entries.append(
                {
                    "rule_id": rid,
                    "path": rel,
                    "line_start": ln,
                    "severity": f.severity,
                }
            )
    entries.sort(key=lambda e: (e["rule_id"], e["path"], e["line_start"]))
    return {
        "schema_version": "1.0",
        "audit_id": result.metadata.audit_id,
        "entries_count": len(entries),
        "entries": entries,
    }


def apply_suppressions_and_baseline(context: AnalysisContext) -> SuppressionSummary:
    """Filter inline-suppressed and baselined evidence transparently before Risk/Readiness calculation."""
    result = context.result
    root = context.root
    summary = SuppressionSummary()

    baseline_fps: set[tuple[str, str, int]] = set()
    bpath_raw = (context.config.baseline_path or "").strip()
    if bpath_raw:
        bpath = Path(bpath_raw).resolve(strict=False)
        summary.baseline_path = str(bpath)
        baseline_fps = load_baseline_fingerprints(bpath)
        summary.baseline_loaded_entries = len(baseline_fps)

    # Read each unique evidence file at most once to check inline comments
    inline_cache: dict[str, dict[int, set[str]]] = {}
    max_bytes = int(context.config.max_file_size_mb * 1024 * 1024)

    def _get_inline_map(fpath: str) -> dict[int, set[str]]:
        ck = canonical_key(fpath)
        if ck in inline_cache:
            return inline_cache[ck]
        p = Path(fpath)
        if not p.is_file():
            inline_cache[ck] = {}
            return {}
        try:
            decoded = read_text_safely(p, max_bytes=max_bytes, fallback_encoding=context.config.fallback_encoding)
            parsed = _parse_inline_suppressions(decoded.text)
        except Exception:
            parsed = {}
        inline_cache[ck] = parsed
        return parsed

    kept_findings: list[Finding] = []
    for f in result.findings:
        rid_up = f.rule_id.upper()
        if not f.evidence:
            kept_findings.append(f)
            continue

        kept_evs: list[EvidenceItem] = []
        for ev in f.evidence:
            if not ev.path:
                kept_evs.append(ev)
                continue
            ln = int(ev.line_start or 0)
            inline_map = _get_inline_map(ev.path)
            line_ignores = inline_map.get(ln, set())
            if "*" in line_ignores or rid_up in line_ignores:
                summary.inline_evidence_suppressed += 1
                summary.suppressed_by_rule[f.rule_id] = summary.suppressed_by_rule.get(f.rule_id, 0) + 1
                continue

            if baseline_fps:
                rel = _rel_posix_key(ev.path, root)
                if (rid_up, rel, ln) in baseline_fps or (rid_up, rel, 0) in baseline_fps:
                    summary.baseline_evidence_suppressed += 1
                    summary.suppressed_by_rule[f.rule_id] = summary.suppressed_by_rule.get(f.rule_id, 0) + 1
                    continue

            kept_evs.append(ev)

        if kept_evs:
            f.evidence = kept_evs
            kept_findings.append(f)
        else:
            summary.findings_fully_suppressed += 1

    result.findings = kept_findings

    total_sup = summary.inline_evidence_suppressed + summary.baseline_evidence_suppressed
    if total_sup > 0 or summary.baseline_loaded_entries > 0:
        rows = [
            [rid, str(cnt)]
            for rid, cnt in sorted(summary.suppressed_by_rule.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        result.component_sections.append(
            ComponentSection(
                component_id="core.suppressions",
                dimension="core",
                display_name="Supressões Inline & Baseline",
                summary=(
                    f"{total_sup} evidência(s) suprimida(s) "
                    f"(inline: {summary.inline_evidence_suppressed}, baseline: {summary.baseline_evidence_suppressed}) | "
                    f"{summary.findings_fully_suppressed} finding(s) totalmente suprimido(s)."
                ),
                detected=True,
                metrics={
                    "inline_evidence_suppressed": summary.inline_evidence_suppressed,
                    "baseline_evidence_suppressed": summary.baseline_evidence_suppressed,
                    "findings_fully_suppressed": summary.findings_fully_suppressed,
                    "baseline_loaded_entries": summary.baseline_loaded_entries,
                },
                tables=(
                    [
                        {
                            "title": "Ocorrências Suprimidas por Regra (Trilha de Auditoria)",
                            "headers": ["Regra", "Evidências Suprimidas"],
                            "rows": rows,
                        }
                    ]
                    if rows
                    else []
                ),
                observed_facts=[
                    f"Comentários inline `hermitcore-ignore` suprimiram {summary.inline_evidence_suppressed} ocorrência(s).",
                    f"Baseline JSON ({summary.baseline_loaded_entries} entrada(s) carregadas) suprimiu {summary.baseline_evidence_suppressed} ocorrência(s).",
                ],
                recommendations=[
                    "Revisar periodicamente supressões inline e snapshots de baseline para evitar acúmulo de dívida técnica oculta.",
                ],
            )
        )

    context.shared_artifacts["suppression_summary"] = summary
    return summary
