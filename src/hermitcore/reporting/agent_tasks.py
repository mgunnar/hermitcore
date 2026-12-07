"""Offline, read-only AI Agent Task Pack generator (`agent_tasks/`).

Generates self-contained Markdown prompts + `index.json` + `agent_tasks_bundle.json`
inside the external audit output directory (`<audit_dir>/agent_tasks/`), enabling
independent AI coding agents to execute remediation tasks with strict file ownership,
parallel-safety metadata, embedded mechanical `.diff` patches, and false-positive guardrails.

Strictly 100% stdlib, 100% offline, never touches audited source trees, and respects
`anonymize_paths=True`.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import format_hours_friendly, parse_range_to_hours
from hermitcore.i18n import get_locale, normalize_locale, t as _tr
from hermitcore.reporting.stack_summary import summarize_detected_stack
from hermitcore.rules import get_builtin_rule
from hermitcore.rules.explanations import get_rule_explanation
from hermitcore.util.safe_paths import (
    anonymize_path_str,
    atomic_write_text,
    validate_output_outside_roots,
)

VALID_AGENT_TASK_MODES = ("roadmap", "rule", "file")

_MODE_LABELS: dict[str, str] = {
    "roadmap": "Por Tarefa do Roadmap",
    "rule": "Por Regra",
    "file": "Por Arquivo (100% Paralelizável)",
}

_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}


@dataclass
class AgentTaskSpec:
    """Single self-contained task ready to be handed to an independent AI coding agent."""

    task_id: str
    filename: str
    title: str
    mode: str
    wave: int
    blocking: bool
    risk_tier: str  # mechanical | localized | semantic | architectural
    parallel_safe: bool
    owned_files: list[str] = field(default_factory=list)
    conflicts_with: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    occurrences_count: int = 0
    estimated_hours_min: float = 0.0
    estimated_hours_max: float = 0.0
    hours_friendly: str = ""
    has_suggested_patch: bool = False
    objective: str = ""
    prompt_markdown: str = ""

    def to_index_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("prompt_markdown", None)
        return d

    def to_bundle_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AgentTaskPack:
    """Complete pack of AI-agent-ready tasks exported for an audit."""

    schema_version: str = "1.0"
    audit_id: str = ""
    mode: str = "roadmap"
    mode_label: str = ""
    anonymize_paths: bool = False
    output_dir: str = ""
    index_path: str = ""
    bundle_path: str = ""
    readme_path: str = ""
    total_tasks: int = 0
    parallel_safe_count: int = 0
    blocking_count: int = 0
    tasks: list[AgentTaskSpec] = field(default_factory=list)

    def to_index_dict(self) -> dict[str, Any]:
        waves_map: dict[str, list[str]] = {}
        for t in self.tasks:
            waves_map.setdefault(f"wave_{t.wave}", []).append(t.task_id)
        return {
            "schema_version": self.schema_version,
            "audit_id": self.audit_id,
            "mode": self.mode,
            "mode_label": self.mode_label,
            "anonymize_paths": self.anonymize_paths,
            "total_tasks": self.total_tasks,
            "parallel_safe_count": self.parallel_safe_count,
            "blocking_count": self.blocking_count,
            "waves": waves_map,
            "tasks": [t.to_index_dict() for t in self.tasks],
        }

    def to_bundle_dict(self) -> dict[str, Any]:
        data = self.to_index_dict()
        data["tasks"] = [t.to_bundle_dict() for t in self.tasks]
        return data


def _slugify(text: str, max_len: int = 44) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "_", (text or "").strip()).strip("_").lower()
    return (s[:max_len].rstrip("_")) or "task"


def _read_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _rel_display_path(raw_path: str, root_path: str, *, anonymize: bool) -> str:
    if not raw_path:
        return ""
    if anonymize and root_path:
        anon_s = anonymize_path_str(raw_path, Path(root_path), True)
        norm = anon_s.replace("\\", "/")
        for pfx in ("<AUDIT_ROOT>/", "<ROOT>/"):
            if norm.startswith(pfx):
                return norm[len(pfx) :]
        return norm
    norm = raw_path.replace("\\", "/")
    if root_path:
        try:
            rel = Path(raw_path).resolve(strict=False).relative_to(Path(root_path).resolve(strict=False)).as_posix()
            return rel
        except ValueError:
            pass
    return norm


def _scrub_secret_root(text: str, root_path: str, *, anonymize: bool) -> str:
    if not anonymize or not text or not root_path:
        return text
    out = anonymize_path_str(text, Path(root_path), True)
    rname = Path(root_path).name
    if rname and len(rname) >= 3:
        out = out.replace(rname, "<ROOT>")
    return out


def _parse_diff_by_file(diff_text: str) -> dict[str, str]:
    """Split unified `.diff` text into `{normalized_rel_path: full_file_diff_block}`."""
    if not diff_text:
        return {}
    blocks: dict[str, str] = {}
    cur_key = ""
    cur_lines: list[str] = []

    def _flush() -> None:
        if cur_key and cur_lines:
            blocks[cur_key] = "\n".join(cur_lines).strip()

    for ln in diff_text.splitlines():
        if ln.startswith("--- "):
            _flush()
            raw = ln[4:].strip()
            for pfx in ("a/", "<ROOT>/"):
                if raw.startswith(pfx):
                    raw = raw[len(pfx) :]
            cur_key = raw.replace("\\", "/")
            cur_lines = [ln]
        elif cur_key:
            cur_lines.append(ln)
    _flush()
    return blocks


def _infer_risk_tier(rule_ids: list[str]) -> str:
    rank = {"mechanical": 0, "localized": 1, "semantic": 2, "architectural": 3}
    best = "localized"
    best_r = -1
    for rid in rule_ids:
        rdef = get_builtin_rule(rid)
        prof = str(rdef.effort_profile if rdef else "localized").strip().lower()
        if prof not in rank:
            prof = "localized"
        if rank[prof] > best_r:
            best_r = rank[prof]
            best = prof
    return best


def _match_findings_for_roadmap_task(
    task: dict[str, Any],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Associate a roadmap task with its concrete findings using origin_evidence, rule prefixes, and track."""
    ev_tokens = [str(x).upper() for x in (task.get("origin_evidence") or [])]
    affected_projs = set(str(p) for p in (task.get("affected_projects") or []))
    text_blob = f"{task.get('title', '')} {task.get('objective', '')} {task.get('track', '')}".lower()

    matched: list[dict[str, Any]] = []
    seen_fids: set[str] = set()

    def _add(f: dict[str, Any]) -> None:
        fid = str(f.get("finding_id") or f.get("rule_id") or "")
        if fid and fid not in seen_fids:
            seen_fids.add(fid)
            matched.append(f)

    # 1. Exact finding_id / rule_id mentions in origin_evidence
    for f in findings:
        fid_u = str(f.get("finding_id", "")).upper()
        rid_u = str(f.get("rule_id", "")).upper()
        if any((fid_u and fid_u in tok) or (rid_u and rid_u in tok) for tok in ev_tokens):
            _add(f)

    if matched:
        return matched

    # 2. Semantic / domain prefix matching based on task title/track/objective
    prefix_groups: list[tuple[tuple[str, ...], tuple[str, ...]]] = [
        (("misra", "cert"), ("MISRA-", "ISO-CERT-")),
        (("cwe", "seguran", "security", "vulnerab"), ("SEC-",)),
        (("qualidade", "complex", "ciclom", "god class"), ("QUAL-",)),
        (("qt", "qobject", "signal", "slot"), ("QT-", "DEP-QT")),
        (("boost",), ("DEP-BOOST", "BOOST-")),
        (("codejock", "toolkitpro"), ("DEP-CODEJOCK", "CODEJOCK-")),
        (("x64", "64-bit", "64 bit", "ponteiro", "binár", "binary"), ("X64-", "BIN-")),
        (("abi", "dll", "pragma pack", "crt"), ("ABI-",)),
        (("include", "pré-process", "macro"), ("INC-", "PP-")),
        (("compil", "strict", "conformance", "msvc", "gcc", "clang"), ("COMP-", "BUILD-")),
        (("c++", "cpp", "padrão", "standard", "auto_ptr", "moderniz"), ("CPP", "AST-")),
        (("linguagem c", "iso c", "c23", "c11"), ("C-", "C11-", "C23-")),
        (("ada",), ("ADA-",)),
    ]
    wanted_prefixes: list[str] = []
    for kws, prefs in prefix_groups:
        if any(k in text_blob for k in kws):
            wanted_prefixes.extend(prefs)

    if wanted_prefixes:
        for f in findings:
            rid_u = str(f.get("rule_id", "")).upper()
            if any(rid_u.startswith(p) for p in wanted_prefixes):
                f_projs = set(str(p) for p in (f.get("affected_projects") or []))
                if not affected_projs or not f_projs or (affected_projs & f_projs):
                    _add(f)

    return matched


def _render_agent_prompt(
    *,
    spec: AgentTaskSpec,
    project_name: str,
    migration_desc: str,
    stack_summary_lines: list[str],
    findings: list[dict[str, Any]],
    root_path: str,
    anonymize: bool,
    proposed_actions: list[str],
    completion_criteria: list[str],
    diff_snippets: list[str],
    locale: str = "pt-BR",
) -> str:
    loc_id = normalize_locale(locale)
    lines: list[str] = [
        f"# {_tr('agent.heading', locale=loc_id)}: {spec.task_id} — {spec.title}",
        "",
        f"## {_tr('agent.sec.meta', locale=loc_id)}",
        f"- **Projeto / Project:** `{project_name}`",
        f"- **Perfil / Target:** `{migration_desc}`",
        f"- **Wave:** `Wave {spec.wave}` ({'BLOCKER' if (loc_id.startswith('en') and spec.blocking) else ('BLOQUEADOR' if spec.blocking else ('Non-blocking' if loc_id.startswith('en') else 'Não bloqueador'))})",
        f"- **Risk Tier:** `{spec.risk_tier}`",
        f"- **Parallel Safe:** `{'YES — exclusive owned_files' if (loc_id.startswith('en') and spec.parallel_safe) else ('SIM — arquivos exclusivos' if spec.parallel_safe else 'NO/NÃO — shared files: ' + ', '.join(spec.conflicts_with))}`",
        f"- **Depends On:** `{', '.join(spec.depends_on) if spec.depends_on else 'none'}`",
        f"- **Effort Estimate:** `{spec.hours_friendly or 'TBD'}` ({spec.occurrences_count} occurrence(s))",
        "",
        f"## {_tr('agent.sec.objective', locale=loc_id)}",
        spec.objective or "Resolve the static findings listed below while preserving functional equivalence and ABI safety.",
        "",
        _tr("agent.guardrails.header", locale=loc_id),
        _tr("agent.guardrails.scope", locale=loc_id),
        _tr("agent.guardrails.no_drift", locale=loc_id),
        _tr("agent.guardrails.fp", locale=loc_id),
        _tr("agent.guardrails.build", locale=loc_id),
        "",
        f"## {_tr('agent.sec.owned_files', locale=loc_id)}",
    ]
    if spec.owned_files:
        for of in spec.owned_files[:40]:
            lines.append(f"- `{of}`")
        if len(spec.owned_files) > 40:
            lines.append(f"- *... (+{len(spec.owned_files) - 40} arquivo(s) adicional(is))*")
    else:
        lines.append("- *(Escopo de projeto / build / revisão arquitetural — sem arquivo-fonte único fixado)*")

    if stack_summary_lines:
        lines.extend(["", f"## {_tr('agent.sec.context', locale=loc_id)}"])
        lines.extend(f"- {s}" for s in stack_summary_lines)

    if proposed_actions:
        lines.extend(["", f"## {_tr('agent.sec.actions', locale=loc_id)}"])
        for idx, act in enumerate(proposed_actions, start=1):
            lines.append(f"{idx}. {act}")

    if findings:
        lines.extend(["", f"## {_tr('agent.sec.evidence', locale=loc_id)}"])
        sorted_f = sorted(
            findings,
            key=lambda x: (_SEV_ORDER.get(str(x.get("severity", "Low")), 9), str(x.get("rule_id", ""))),
        )
        for f in sorted_f[:15]:
            rid = str(f.get("rule_id", ""))
            sev = str(f.get("severity", "Medium"))
            title = str(f.get("title", rid))
            rec = str(f.get("recommendation", ""))
            rdef = get_builtin_rule(rid)
            expl = get_rule_explanation(rid, fallback_impact=str(f.get("impact", "")), fallback_recommendation=rec)
            fp = str(f.get("false_positive_notes") or (rdef.false_positives if rdef else "") or "").strip()

            lines.append(f"### [{sev}] `{rid}` — {title}")
            if expl.why_problem:
                lines.append(f"- **Por que é problema:** {expl.why_problem}")
            if rec:
                lines.append(f"- **Como corrigir:** {rec}")
            if expl.standard_ref:
                lines.append(f"- **Referência:** `{expl.standard_ref}`")
            if fp and fp.lower() not in ("none", "none.", "nenhum", "nenhum."):
                lines.append(f"- **Atenção (falsos positivos conhecidos):** {fp}")

            evs = [e for e in (f.get("evidence") or []) if isinstance(e, dict)]
            if evs:
                lines.append("- **Ocorrências:**")
                for ev in evs[:15]:
                    rp = _rel_display_path(str(ev.get("path", "")), root_path, anonymize=anonymize)
                    ln = ev.get("line_start")
                    loc = f"{rp}:{ln}" if ln else rp
                    snip = str(ev.get("snippet", "")).strip()
                    if snip:
                        lines.append(f"  - `{loc}` — `{snip[:140]}`")
                    else:
                        lines.append(f"  - `{loc}`")
                if len(evs) > 15:
                    lines.append(f"  - *... (+{len(evs) - 15} ocorrência(s) adicional(is))*")

            if expl.before_example and expl.after_example:
                lines.extend(
                    [
                        "- **Padrão de correção (Antes → Depois):**",
                        "```cpp",
                        "// Antes (problemático):",
                        expl.before_example,
                        "// Depois (recomendado):",
                        expl.after_example,
                        "```",
                    ]
                )
            lines.append("")

    if diff_snippets:
        lines.extend(
            [
                f"## {_tr('agent.sec.patch', locale=loc_id)}",
                "Review before applying (`git apply --check`):" if loc_id.startswith("en") else "Revisar antes de aplicar (`git apply --check`):",
                "```diff",
                *diff_snippets[:6],
                "```",
                "",
            ]
        )

    lines.append(f"## {_tr('agent.sec.criteria', locale=loc_id)}")
    crit = completion_criteria or [
        "Todas as ocorrências válidas nos arquivos sob sua propriedade foram corrigidas (ou justificadas se falso positivo).",
        "O build do projeto compila sem novos erros/warnings no padrão/compilador alvo.",
        "Testes automatizados existentes permanecem verdes.",
        "Reexecução do HermitCore confirma redução/eliminação dos findings desta tarefa.",
    ]
    for c in crit:
        lines.append(f"- [ ] {c}")
    lines.append("")
    return "\n".join(lines)


def _compute_parallelism(tasks: list[AgentTaskSpec]) -> None:
    """Populate `conflicts_with` and `parallel_safe` by checking file-ownership intersections."""
    file_sets = {t.task_id: set(t.owned_files) for t in tasks}
    for t in tasks:
        own = file_sets[t.task_id]
        if not own:
            t.conflicts_with = []
            t.parallel_safe = False
            continue
        conflicts = sorted(
            other.task_id
            for other in tasks
            if other.task_id != t.task_id and bool(own & file_sets[other.task_id])
        )
        t.conflicts_with = conflicts
        t.parallel_safe = len(conflicts) == 0


def build_agent_task_pack_from_audit_dir(
    audit_dir: Path,
    *,
    mode: str = "roadmap",
    language: str | None = None,
) -> AgentTaskPack:
    """Build an in-memory `AgentTaskPack` strictly by reading persisted JSON/diff artifacts of `audit_dir`."""
    eff_mode = (mode or "roadmap").strip().lower()
    if eff_mode not in VALID_AGENT_TASK_MODES:
        eff_mode = "roadmap"

    adir = Path(audit_dir).resolve(strict=False)
    meta = _read_json_dict(adir / "metadata" / "audit_metadata.json")
    inv = _read_json_dict(adir / "inventory" / "inventory.json")
    fnd_payload = _read_json_dict(adir / "findings" / "findings.json")
    eff_lang = normalize_locale(language or str(meta.get("report_language") or "") or get_locale())

    raw_findings: list[dict[str, Any]] = [f for f in (fnd_payload.get("findings") or []) if isinstance(f, dict)]
    raw_tasks: list[dict[str, Any]] = [t for t in (inv.get("roadmap_tasks") or []) if isinstance(t, dict)]

    anon = bool(meta.get("anonymize_paths", False))
    root_path = str(meta.get("root_path", ""))
    project_name = "<ROOT>" if anon else (str(meta.get("project_name", "")) or (Path(root_path).name if root_path else "Projeto"))
    audit_id = str(meta.get("audit_id", adir.name))

    mig = meta.get("migration_profile") or {}
    if isinstance(mig, dict) and mig:
        mig_desc = (
            f"{mig.get('source_language', 'auto')} ({mig.get('source_standard', 'auto')}) -> "
            f"{mig.get('target_language', 'same')} ({mig.get('target_standard', 'auto')}) [modo: {mig.get('mode', 'upgrade')}]"
        )
    else:
        mig_desc = "Auditoria Estática"

    stack_rows = summarize_detected_stack(inv) if inv else []
    stack_lines = [f"**{r['category']}:** {r['detected']} ({r['details']})" for r in stack_rows[:4]]

    diff_file = adir / "patches" / "suggested_fixes.diff"
    diff_text = diff_file.read_text(encoding="utf-8", errors="replace") if diff_file.is_file() else ""
    diff_by_file = _parse_diff_by_file(diff_text)

    specs: list[AgentTaskSpec] = []

    if eff_mode == "roadmap":
        for rt in raw_tasks:
            tid = str(rt.get("task_id", "TASK"))
            title = str(rt.get("title", tid))
            phase = int(rt.get("phase", 2) or 2)
            deferrable = bool(rt.get("deferrable", False))
            matched_f = _match_findings_for_roadmap_task(rt, raw_findings)

            own_files_set: set[str] = set()
            for af in rt.get("affected_files") or []:
                rp = _rel_display_path(str(af), root_path, anonymize=anon)
                if rp:
                    own_files_set.add(rp)
            occ_cnt = 0
            rule_ids_set: set[str] = set()
            for mf in matched_f:
                rule_ids_set.add(str(mf.get("rule_id", "")))
                for ev in mf.get("evidence") or []:
                    if isinstance(ev, dict):
                        occ_cnt += 1
                        rp = _rel_display_path(str(ev.get("path", "")), root_path, anonymize=anon)
                        if rp:
                            own_files_set.add(rp)

            own_files = sorted(own_files_set)
            rule_ids = sorted(r for r in rule_ids_set if r)
            lo = float(rt.get("estimated_hours_min", 0.0) or 0.0)
            hi = float(rt.get("estimated_hours_max", 0.0) or 0.0)
            if hi <= 0:
                lo, hi = parse_range_to_hours(str(rt.get("effort_estimate", "")))
            h_friendly = format_hours_friendly(lo, hi, include_days=False) if hi > 0 else "A definir"

            txt_low = f"{title} {rt.get('objective', '')}".lower()
            is_blocking = (not deferrable) and (
                phase <= 2 or any(k in txt_low for k in ("critical", "bloque", "compil", "x64", "c++", "seguran", "cwe"))
            )
            wave = 1 if is_blocking else (3 if deferrable else 2)
            risk_tier = _infer_risk_tier(rule_ids) if rule_ids else ("architectural" if phase >= 4 else "localized")

            matched_diffs = [diff_by_file[f] for f in own_files if f in diff_by_file]
            fname = f"{tid}_{_slugify(title)}.md"
            spec = AgentTaskSpec(
                task_id=tid,
                filename=fname,
                title=title,
                mode=eff_mode,
                wave=wave,
                blocking=is_blocking,
                risk_tier=risk_tier,
                parallel_safe=False,
                owned_files=own_files,
                depends_on=[str(d) for d in (rt.get("task_dependencies") or [])],
                rule_ids=rule_ids,
                occurrences_count=occ_cnt,
                estimated_hours_min=round(lo, 1),
                estimated_hours_max=round(hi, 1),
                hours_friendly=h_friendly,
                has_suggested_patch=bool(matched_diffs),
                objective=str(rt.get("objective", "")),
            )
            specs.append(spec)
            spec._ctx = (matched_f, [str(a) for a in (rt.get("proposed_actions") or [])], [str(c) for c in (rt.get("completion_criteria") or [])], matched_diffs)  # type: ignore[attr-defined]

    elif eff_mode == "rule":
        by_rule: dict[str, list[dict[str, Any]]] = {}
        for f in raw_findings:
            rid = str(f.get("rule_id", "")).strip()
            if rid:
                by_rule.setdefault(rid, []).append(f)
        for rid, flist in sorted(
            by_rule.items(),
            key=lambda kv: (min(_SEV_ORDER.get(str(x.get("severity", "Low")), 9) for x in kv[1]), kv[0]),
        ):
            top_f = flist[0]
            rdef = get_builtin_rule(rid)
            own_files = sorted(
                {
                    _rel_display_path(str(ev.get("path", "")), root_path, anonymize=anon)
                    for f in flist
                    for ev in (f.get("evidence") or [])
                    if isinstance(ev, dict) and ev.get("path")
                }
            )
            occ_cnt = sum(len(f.get("evidence") or []) for f in flist)
            lo = sum(float((f.get("effort_estimate") or {}).get("estimated_hours_min", 0.0) or 0.0) for f in flist)
            hi = sum(float((f.get("effort_estimate") or {}).get("estimated_hours_max", 0.0) or 0.0) for f in flist)
            h_friendly = format_hours_friendly(lo, hi, include_days=False) if hi > 0 else "A definir"
            sev = str(top_f.get("severity", "Medium"))
            is_blocking = sev in ("Critical", "High") or bool(rdef and "compile_blocking" in rdef.tags)
            wave = 1 if is_blocking else (2 if sev == "Medium" else 3)
            matched_diffs = [diff_by_file[f] for f in own_files if f in diff_by_file]
            tid = f"RULE-{rid}"
            spec = AgentTaskSpec(
                task_id=tid,
                filename=f"{_slugify(tid, 60)}.md",
                title=f"Corrigir regra {rid}: {top_f.get('title', rid)}",
                mode=eff_mode,
                wave=wave,
                blocking=is_blocking,
                risk_tier=_infer_risk_tier([rid]),
                parallel_safe=False,
                owned_files=own_files,
                rule_ids=[rid],
                occurrences_count=occ_cnt,
                estimated_hours_min=round(lo, 1),
                estimated_hours_max=round(hi, 1),
                hours_friendly=h_friendly,
                has_suggested_patch=bool(matched_diffs),
                objective=str(top_f.get("recommendation") or top_f.get("description") or ""),
            )
            specs.append(spec)
            spec._ctx = (flist, [str(top_f.get("recommendation", ""))] if top_f.get("recommendation") else [], [], matched_diffs)  # type: ignore[attr-defined]

    else:  # eff_mode == "file" (100% disjoint file ownership -> parallel-safe by construction!)
        by_file: dict[str, list[dict[str, Any]]] = {}
        for f in raw_findings:
            seen_in_f: set[str] = set()
            for ev in f.get("evidence") or []:
                if not isinstance(ev, dict) or not ev.get("path"):
                    continue
                rp = _rel_display_path(str(ev.get("path", "")), root_path, anonymize=anon)
                if rp and rp not in seen_in_f:
                    seen_in_f.add(rp)
                    # Clone finding scoped strictly to evidences in THIS file
                    f_scoped = dict(f)
                    f_scoped["evidence"] = [
                        e
                        for e in (f.get("evidence") or [])
                        if isinstance(e, dict) and _rel_display_path(str(e.get("path", "")), root_path, anonymize=anon) == rp
                    ]
                    by_file.setdefault(rp, []).append(f_scoped)

        sorted_files = sorted(
            by_file.items(),
            key=lambda kv: (
                min(_SEV_ORDER.get(str(x.get("severity", "Low")), 9) for x in kv[1]),
                -sum(len(x.get("evidence") or []) for x in kv[1]),
                kv[0].lower(),
            ),
        )
        for idx, (rel_f, flist) in enumerate(sorted_files, start=1):
            rids = sorted({str(f.get("rule_id", "")) for f in flist if f.get("rule_id")})
            occ_cnt = sum(len(f.get("evidence") or []) for f in flist)
            top_sev = min((str(f.get("severity", "Low")) for f in flist), key=lambda s: _SEV_ORDER.get(s, 9))
            is_blocking = top_sev in ("Critical", "High")
            wave = 1 if is_blocking else (2 if top_sev == "Medium" else 3)
            lo = sum(float((f.get("effort_estimate") or {}).get("estimated_hours_min", 0.0) or 0.0) for f in flist)
            hi = sum(float((f.get("effort_estimate") or {}).get("estimated_hours_max", 0.0) or 0.0) for f in flist)
            h_friendly = format_hours_friendly(lo, hi, include_days=False) if hi > 0 else "A definir"
            matched_diffs = [diff_by_file[rel_f]] if rel_f in diff_by_file else []
            tid = f"FILE-{idx:03d}"
            spec = AgentTaskSpec(
                task_id=tid,
                filename=f"{tid}_{_slugify(Path(rel_f).stem)}.md",
                title=f"Remediar {rel_f} ({len(rids)} regra(s), {occ_cnt} ocorr.)",
                mode=eff_mode,
                wave=wave,
                blocking=is_blocking,
                risk_tier=_infer_risk_tier(rids),
                parallel_safe=True,
                owned_files=[rel_f],
                rule_ids=rids,
                occurrences_count=occ_cnt,
                estimated_hours_min=round(lo, 1),
                estimated_hours_max=round(hi, 1),
                hours_friendly=h_friendly,
                has_suggested_patch=bool(matched_diffs),
                objective=f"Resolver todos os apontamentos estáticos no arquivo exclusivo `{rel_f}` sem alterar outros arquivos.",
            )
            specs.append(spec)
            spec._ctx = (flist, [f"Corrigir os {occ_cnt} apontamento(s) em `{rel_f}` seguindo as recomendações abaixo."], [], matched_diffs)  # type: ignore[attr-defined]

    # Sort specs deterministically by wave -> blocking -> task_id and compute file-conflict parallelism graph
    specs.sort(key=lambda s: (s.wave, 0 if s.blocking else 1, s.task_id))
    _compute_parallelism(specs)

    for spec in specs:
        matched_f, actions, criteria, diffs = getattr(spec, "_ctx", ([], [], [], []))
        spec.title = _scrub_secret_root(spec.title, root_path, anonymize=anon)
        spec.objective = _scrub_secret_root(spec.objective, root_path, anonymize=anon)
        clean_actions = [_scrub_secret_root(a, root_path, anonymize=anon) for a in actions]
        clean_criteria = [_scrub_secret_root(c, root_path, anonymize=anon) for c in criteria]
        clean_diffs = [_scrub_secret_root(d, root_path, anonymize=anon) for d in diffs]
        spec.prompt_markdown = _scrub_secret_root(
            _render_agent_prompt(
                spec=spec,
                project_name=project_name,
                migration_desc=mig_desc,
                stack_summary_lines=[_scrub_secret_root(s, root_path, anonymize=anon) for s in stack_lines],
                findings=matched_f,
                root_path=root_path,
                anonymize=anon,
                proposed_actions=clean_actions,
                completion_criteria=clean_criteria,
                diff_snippets=clean_diffs,
                locale=eff_lang,
            ),
            root_path,
            anonymize=anon,
        )
        if hasattr(spec, "_ctx"):
            delattr(spec, "_ctx")

    return AgentTaskPack(
        audit_id=audit_id,
        mode=eff_mode,
        mode_label=_MODE_LABELS.get(eff_mode, eff_mode),
        anonymize_paths=anon,
        output_dir=str(adir / "agent_tasks"),
        index_path=str(adir / "agent_tasks" / "index.json"),
        bundle_path=str(adir / "agent_tasks" / "agent_tasks_bundle.json"),
        readme_path=str(adir / "agent_tasks" / "README.md"),
        total_tasks=len(specs),
        parallel_safe_count=sum(1 for s in specs if s.parallel_safe),
        blocking_count=sum(1 for s in specs if s.blocking),
        tasks=specs,
    )


def _render_pack_readme(pack: AgentTaskPack) -> str:
    lines = [
        f"# Pacote de Tarefas para Agentes de IA — `{pack.audit_id}`",
        "",
        f"- **Modo de Granularidade:** `{pack.mode}` ({pack.mode_label})",
        f"- **Total de Tarefas:** `{pack.total_tasks}` (`{pack.blocking_count}` bloqueadora(s) · `{pack.parallel_safe_count}` paralelizável(is) sem conflito de arquivo)",
        f"- **Manifesto Estruturado:** `index.json` (metadados + grafo de paralelismo) e `agent_tasks_bundle.json` (inclui prompts completos)",
        "",
        "## Como Usar com Agentes Independentes",
        "1. Execute primeiro as tarefas de **Wave 1** (bloqueadores de compilação/segurança).",
        "2. Tarefas marcadas como **`Paralelizável: Sim`** têm conjuntos disjuntos em `owned_files` e podem ser despachadas simultaneamente para múltiplos agentes sem conflito de merge.",
        "3. Para máxima paralelização (1 agente por arquivo, zero sobreposição), exporte no modo `--mode file`.",
        "",
        "## Índice de Tarefas",
        "",
        "| Wave | ID | Prioridade | Risco | Paralelizável | Arq. | Ocorr. | Horas | Arquivo de Prompt |",
        "|---|---|---|---|---|---:|---:|---|---|",
    ]
    for t in pack.tasks:
        prio = "BLOQUEADOR" if t.blocking else "Normal"
        par = "Sim" if t.parallel_safe else (f"Não ({len(t.conflicts_with)} confl.)" if t.conflicts_with else "Escopo global")
        lines.append(
            f"| Wave {t.wave} | `{t.task_id}` | {prio} | `{t.risk_tier}` | {par} | {len(t.owned_files)} | {t.occurrences_count} | {t.hours_friendly} | `{t.filename}` |"
        )
    lines.append("")
    return "\n".join(lines)


def export_agent_tasks_for_audit_dir(
    audit_dir: Path,
    *,
    mode: str = "roadmap",
    audited_roots: list[Path] | None = None,
    language: str | None = None,
) -> AgentTaskPack:
    """Generate and persist `<audit_dir>/agent_tasks/` safely outside any audited root."""
    adir = Path(audit_dir).resolve(strict=False)
    if not adir.is_dir():
        raise FileNotFoundError(f"Diretório de auditoria não encontrado: {adir}")

    out_dir = adir / "agent_tasks"
    roots = list(audited_roots or [])
    if not roots:
        meta = _read_json_dict(adir / "metadata" / "audit_metadata.json")
        rp = str(meta.get("root_path", "")).strip()
        if rp and not rp.startswith("<ROOT>"):
            roots.append(Path(rp))
    if roots:
        validate_output_outside_roots(out_dir, roots)

    pack = build_agent_task_pack_from_audit_dir(adir, mode=mode, language=language)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Clean stale `.md` task prompts from previous exports of another mode
    for old_md in out_dir.glob("*.md"):
        try:
            old_md.unlink()
        except OSError:
            pass

    for t in pack.tasks:
        atomic_write_text(adir, f"agent_tasks/{t.filename}", t.prompt_markdown, roots)

    atomic_write_text(adir, "agent_tasks/README.md", _render_pack_readme(pack), roots)
    atomic_write_text(adir, "agent_tasks/index.json", json.dumps(pack.to_index_dict(), indent=2, ensure_ascii=False), roots)
    atomic_write_text(
        adir,
        "agent_tasks/agent_tasks_bundle.json",
        json.dumps(pack.to_bundle_dict(), indent=2, ensure_ascii=False),
        roots,
    )
    return pack


def load_agent_tasks_for_audit_dir(audit_dir: Path) -> AgentTaskPack:
    """Load persisted `agent_tasks/agent_tasks_bundle.json` if present, else synthesize in-memory (mode='roadmap')."""
    adir = Path(audit_dir).resolve(strict=False)
    bundle_path = adir / "agent_tasks" / "agent_tasks_bundle.json"
    if bundle_path.is_file():
        data = _read_json_dict(bundle_path)
        raw_tasks = data.get("tasks")
        if isinstance(raw_tasks, list):
            specs = [
                AgentTaskSpec(
                    task_id=str(t.get("task_id", "")),
                    filename=str(t.get("filename", "")),
                    title=str(t.get("title", "")),
                    mode=str(t.get("mode", data.get("mode", "roadmap"))),
                    wave=int(t.get("wave", 2) or 2),
                    blocking=bool(t.get("blocking", False)),
                    risk_tier=str(t.get("risk_tier", "localized")),
                    parallel_safe=bool(t.get("parallel_safe", False)),
                    owned_files=[str(x) for x in (t.get("owned_files") or [])],
                    conflicts_with=[str(x) for x in (t.get("conflicts_with") or [])],
                    depends_on=[str(x) for x in (t.get("depends_on") or [])],
                    rule_ids=[str(x) for x in (t.get("rule_ids") or [])],
                    occurrences_count=int(t.get("occurrences_count", 0) or 0),
                    estimated_hours_min=float(t.get("estimated_hours_min", 0.0) or 0.0),
                    estimated_hours_max=float(t.get("estimated_hours_max", 0.0) or 0.0),
                    hours_friendly=str(t.get("hours_friendly", "")),
                    has_suggested_patch=bool(t.get("has_suggested_patch", False)),
                    objective=str(t.get("objective", "")),
                    prompt_markdown=str(t.get("prompt_markdown", "")),
                )
                for t in raw_tasks
                if isinstance(t, dict)
            ]
            eff_mode = str(data.get("mode", "roadmap"))
            return AgentTaskPack(
                schema_version=str(data.get("schema_version", "1.0")),
                audit_id=str(data.get("audit_id", adir.name)),
                mode=eff_mode,
                mode_label=str(data.get("mode_label") or _MODE_LABELS.get(eff_mode, eff_mode)),
                anonymize_paths=bool(data.get("anonymize_paths", False)),
                output_dir=str(adir / "agent_tasks"),
                index_path=str(adir / "agent_tasks" / "index.json"),
                bundle_path=str(bundle_path),
                readme_path=str(adir / "agent_tasks" / "README.md"),
                total_tasks=len(specs),
                parallel_safe_count=sum(1 for s in specs if s.parallel_safe),
                blocking_count=sum(1 for s in specs if s.blocking),
                tasks=specs,
            )
    return build_agent_task_pack_from_audit_dir(adir, mode="roadmap")
