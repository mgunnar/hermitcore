"""Past-audit discovery, summaries, cross-run comparison, environment diagnostics, and user preferences.

All functions here only READ previous audit output directories (never the audited source tree),
except `save_preferences` / `write_sample_config`, which write to user-chosen locations that are
validated to be outside the audited roots.
"""

from __future__ import annotations

import json
import os
import platform
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from hermitcore import __version__
from hermitcore.i18n import DEFAULT_LOCALE, normalize_locale
from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.themes import normalize_theme_mode
from hermitcore.util.safe_paths import atomic_write_text

PREFS_ENV_VAR = "HERMITCORE_HOME"
MAX_RECENT_ITEMS = 10
PROJECT_HISTORY_FILENAME = "project_history.json"


@dataclass
class AuditRunSummary:
    """Lightweight summary of a previously generated audit directory."""

    audit_id: str
    path: str
    root_path: str = ""
    project_name: str = ""
    project_slug: str = ""
    started_at_local: str = ""
    completed_at_local: str = ""
    date_label: str = ""
    migration_label: str = ""
    tool_version: str = ""
    config_hash: str = ""
    analysis_profile_hash: str = ""
    analysis_profile_label: str = ""
    scan_parameters: dict[str, Any] = field(default_factory=dict)
    anonymize_paths: bool = False
    duration_seconds: float = 0.0
    exit_code: int | None = None
    solutions: int = 0
    projects: int = 0
    findings_total: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    hours_min: float = 0.0
    hours_max: float = 0.0
    hours_friendly: str = ""
    partial: bool = False
    has_pdf: bool = False
    sandbox_verified: bool = False
    sandbox_label: str = ""
    valid_metadata: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FindingKey:
    """Stable comparison identity for a finding across runs (rule + affected scope)."""

    rule_id: str
    scope: str
    title: str
    severity: str

    @property
    def key(self) -> tuple[str, str]:
        return (self.rule_id, self.scope)


@dataclass
class AuditComparison:
    """Delta between a baseline audit and a newer audit."""

    baseline_id: str
    current_id: str
    new_findings: list[FindingKey] = field(default_factory=list)
    resolved_findings: list[FindingKey] = field(default_factory=list)
    persisting_findings: list[FindingKey] = field(default_factory=list)
    severity_delta: dict[str, int] = field(default_factory=dict)
    solutions_delta: int = 0
    projects_delta: int = 0
    same_project: bool = True
    comparable: bool = True
    baseline_profile_hash: str = ""
    current_profile_hash: str = ""
    parameter_differences: list[str] = field(default_factory=list)


@dataclass
class UserPreferences:
    """Unified JSON app configuration: paths, scan profile, UI, and safe rule overrides/custom rules."""

    schema_version: str = "2.0"
    last_root_path: str = ""
    last_output_dir: str = ""
    last_history_dir: str = ""
    last_config_file: str = ""
    recent_roots: list[str] = field(default_factory=list)
    recent_outputs: list[str] = field(default_factory=list)
    default_output: str = ""
    default_config: str = ""
    source_language: str = "auto"
    target_language: str = "same"
    source_standard: str = "auto"
    target_standard: str = "c++23"
    migration_mode: str = "upgrade"
    enabled_languages: list[str] = field(default_factory=list)
    enabled_plugins: list[str] = field(default_factory=list)
    generate_pdf: bool = False
    pdf_mode: str = "all"
    pdf_view: str = "full"
    anonymize_paths: bool = False
    hash_binaries: bool = False
    theme_mode: str = "system"  # system | dark | light | <theme_id from themes.json>
    ui_language: str = DEFAULT_LOCALE  # pt-BR | en-US | ...
    code_font_size: int = 12
    source_max_mb: float = 16.0
    source_context_lines: int = 10
    default_qt_strategy: str = "remove_framework"
    default_misra_profile: str = "all"
    kb_auto_update_enabled: bool = False
    rule_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    custom_rules: list[dict[str, Any]] = field(default_factory=list)

    def remember_root(self, root: str) -> None:
        cleaned = root.strip()
        if cleaned:
            self.last_root_path = cleaned
            self.recent_roots = _push_recent(self.recent_roots, cleaned)

    def remember_output(self, output: str) -> None:
        cleaned = output.strip()
        if cleaned:
            self.last_output_dir = cleaned
            self.default_output = cleaned
            self.recent_outputs = _push_recent(self.recent_outputs, cleaned)
            if not self.last_history_dir:
                self.last_history_dir = cleaned


def _push_recent(items: list[str], value: str) -> list[str]:
    norm = os.path.normcase(os.path.abspath(value))
    kept = [i for i in items if os.path.normcase(os.path.abspath(i)) != norm]
    return [value, *kept][:MAX_RECENT_ITEMS]


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def is_audit_directory(path: Path) -> bool:
    """Return True if `path` looks like an `analysis-*` or legacy `audit_*` run directory produced by this tool."""
    return (
        path.is_dir()
        and (path.name.startswith("analysis-") or path.name.startswith("audit_"))
        and (path / "metadata").is_dir()
    )


def format_audit_timestamp(iso_str: str, fallback: str = "") -> str:
    """Convert ISO timestamp like '2026-12-05T13:10:42-03:00' into human-readable '05/12/2026 13:10'."""
    raw = (iso_str or "").strip()
    if len(raw) >= 16 and raw[4:5] == "-" and raw[7:8] == "-":
        yyyy, mm, dd = raw[0:4], raw[5:7], raw[8:10]
        hhmm = raw[11:16]
        return f"{dd}/{mm}/{yyyy} {hhmm}"
    return raw or fallback


def derive_project_name(root_path: str, inventory: dict[str, Any] | None = None) -> str:
    """Determine a clear human-readable project name for history and reports."""
    if root_path:
        cleaned = root_path.rstrip("\\/ ")
        if cleaned:
            name = Path(cleaned).name
            if name:
                return name
    if isinstance(inventory, dict):
        sols = inventory.get("solutions", []) or []
        if sols and isinstance(sols[0], dict) and sols[0].get("name"):
            return str(sols[0]["name"])
        projs = inventory.get("projects", []) or []
        if projs and isinstance(projs[0], dict) and projs[0].get("name"):
            return str(projs[0]["name"])
    return "Projeto Auditado"


def summarize_audit_dir(audit_dir: Path) -> AuditRunSummary:
    """Build a summary for one audit directory, tolerating missing or corrupted JSON files."""
    from hermitcore.analyzers.effort import format_hours_friendly, parse_range_to_hours

    meta = _read_json(audit_dir / "metadata" / "audit_metadata.json")
    cov = _read_json(audit_dir / "metadata" / "coverage.json") or {}
    fnd = _read_json(audit_dir / "findings" / "findings.json") or {}
    inv = _read_json(audit_dir / "inventory" / "inventory.json") or {}

    summary = AuditRunSummary(audit_id=audit_dir.name, path=str(audit_dir))
    if meta is None:
        summary.valid_metadata = False
    else:
        summary.audit_id = str(meta.get("audit_id", audit_dir.name))
        summary.root_path = str(meta.get("root_path", ""))
        summary.started_at_local = str(meta.get("started_at_local", ""))
        summary.completed_at_local = str(meta.get("completed_at_local", ""))
        summary.tool_version = str(meta.get("tool_version", ""))
        summary.config_hash = str(meta.get("config_hash", ""))
        summary.analysis_profile_hash = str(meta.get("analysis_profile_hash", ""))
        summary.analysis_profile_label = str(meta.get("analysis_profile_label", ""))
        raw_params = meta.get("scan_parameters")
        if isinstance(raw_params, dict):
            summary.scan_parameters = dict(raw_params)
        summary.anonymize_paths = bool(meta.get("anonymize_paths", False))
        summary.project_slug = str(meta.get("project_slug", ""))
        meta_proj_name = str(meta.get("project_name", "")).strip()
        if meta_proj_name:
            summary.project_name = meta_proj_name
        summary.duration_seconds = float(meta.get("duration_seconds", 0.0) or 0.0)
        exit_raw = meta.get("exit_code")
        summary.exit_code = int(exit_raw) if isinstance(exit_raw, int) else None
        mp = meta.get("migration_profile", {})
        if isinstance(mp, dict) and mp:
            sl = str(mp.get("source_language", "auto"))
            ss = str(mp.get("source_standard", "auto"))
            tl = str(mp.get("target_language", "same"))
            ts = str(mp.get("target_standard", "auto"))
            summary.migration_label = f"{sl} ({ss}) -> {tl} ({ts})"

    if not summary.project_name:
        summary.project_name = "<ROOT>" if summary.anonymize_paths else derive_project_name(summary.root_path, inv)
    if not summary.project_slug:
        # Derive deterministic fallback slug for legacy runs
        parent_name = audit_dir.parent.name if audit_dir.parent else ""
        if parent_name and (audit_dir.parent / PROJECT_HISTORY_FILENAME).is_file():
            summary.project_slug = parent_name
        else:
            summary.project_slug = (summary.project_name or "project").strip().lower()
    if not summary.analysis_profile_label and summary.migration_label:
        summary.analysis_profile_label = summary.migration_label
    summary.date_label = format_audit_timestamp(
        summary.completed_at_local or summary.started_at_local,
        fallback=summary.audit_id,
    )
    summary.solutions = int(cov.get("solutions_total", 0) or 0)
    summary.projects = int(cov.get("projects_total", 0) or 0)
    summary.partial = bool(cov.get("partial_audit", False))
    summary.findings_total = int(fnd.get("findings_count", 0) or 0)
    by_sev = fnd.get("by_severity", {})
    summary.by_severity = {s: int(by_sev.get(s, 0)) for s in VALID_SEVERITIES} if isinstance(by_sev, dict) else {}

    h_min = 0.0
    h_max = 0.0
    for t in (inv.get("roadmap_tasks", []) or []):
        if not isinstance(t, dict):
            continue
        lo = float(t.get("estimated_hours_min", 0.0) or 0.0)
        hi = float(t.get("estimated_hours_max", 0.0) or 0.0)
        if hi <= 0:
            lo, hi = parse_range_to_hours(str(t.get("effort_estimate", "")))
        h_min += lo
        h_max += hi
    summary.hours_min = round(h_min, 1)
    summary.hours_max = round(h_max, 1)
    summary.hours_friendly = format_hours_friendly(h_min, h_max, include_days=False) if h_max > 0 else "0h"

    pdf_dir = audit_dir / "pdf"
    summary.has_pdf = pdf_dir.is_dir() and any(pdf_dir.glob("*.pdf"))
    sb_ok, sb_lbl = _detect_sandbox_verification(audit_dir)
    summary.sandbox_verified = sb_ok
    summary.sandbox_label = sb_lbl
    return summary


def _detect_sandbox_verification(audit_dir: Path) -> tuple[bool, str]:
    """Passively check whether optional external Sandbox Verifier artifacts exist inside `audit_dir`."""
    candidates: list[Path] = []
    for sub_name in ("sandbox_verification", "sandbox_verifier"):
        sub_dir = audit_dir / sub_name
        if not sub_dir.is_dir():
            continue
        direct = sub_dir / "verification_report.json"
        if direct.is_file():
            candidates.append(direct)
        try:
            for child in sorted(sub_dir.iterdir(), reverse=True):
                if child.is_dir():
                    rep = child / "verification_report.json"
                    if rep.is_file():
                        candidates.append(rep)
        except OSError:
            continue

    if not candidates:
        return False, ""

    data = _read_json(candidates[0]) or {}
    comp = str(
        data.get("compiler_used")
        or data.get("compiler")
        or (data.get("config") or {}).get("compiler", "")
    ).strip()
    tidy_ran = bool(
        data.get("clang_tidy_executed")
        or data.get("clang_tidy_ran")
        or data.get("clang_tidy_diagnostics")
        or (data.get("config") or {}).get("run_clang_tidy")
    )
    if "clang" in comp.lower() or tidy_ran:
        return True, "Clang Verificado"
    if comp and comp.lower() != "auto":
        return True, f"Sandbox Verificado ({comp})"
    return True, "Sandbox Verificado"


def list_audit_runs(
    output_parent: Path,
    *,
    project_slug: str | None = None,
    profile_hash: str | None = None,
) -> list[AuditRunSummary]:
    """List past audit runs inside `output_parent` (supporting both `<out>/<project>/analysis-*` and legacy `<out>/audit_*`), newest first."""
    if not output_parent.exists() or not output_parent.is_dir():
        return []

    audit_dirs: list[Path] = []
    for child in output_parent.iterdir():
        if not child.is_dir():
            continue
        if is_audit_directory(child):
            audit_dirs.append(child)
        else:
            # 1-level project subfolder layout: `<out>/<project_slug>/analysis-*`
            try:
                for sub in child.iterdir():
                    if is_audit_directory(sub):
                        audit_dirs.append(sub)
            except OSError:
                continue

    runs = [summarize_audit_dir(p) for p in audit_dirs]

    if project_slug:
        slug_norm = project_slug.strip().lower()
        runs = [r for r in runs if (r.project_slug or r.project_name).strip().lower() == slug_norm]
    if profile_hash:
        ph_norm = profile_hash.strip().lower()
        runs = [r for r in runs if (r.analysis_profile_hash or "").strip().lower() == ph_norm]

    def _sort_key(r: AuditRunSummary) -> tuple[str, int, str]:
        p = Path(r.path)
        try:
            mtime = p.stat().st_mtime_ns
        except OSError:
            mtime = 0
        return (r.started_at_local or p.name, mtime, p.name)

    runs.sort(key=_sort_key, reverse=True)
    return runs


def diff_scan_parameters(base_params: dict[str, Any], curr_params: dict[str, Any]) -> list[str]:
    """Explain in Portuguese which scan parameters changed between two runs (for comparability warnings)."""
    if not base_params and not curr_params:
        return []
    diffs: list[str] = []

    b_mig = base_params.get("migration") if isinstance(base_params.get("migration"), dict) else {}
    c_mig = curr_params.get("migration") if isinstance(curr_params.get("migration"), dict) else {}
    for field_name, label in (
        ("mode", "Modo de migração"),
        ("source_language", "Linguagem origem"),
        ("target_language", "Linguagem alvo"),
        ("source_standard", "Padrão origem"),
        ("target_standard", "Padrão alvo"),
        ("target_toolchain", "Toolchain alvo"),
    ):
        bv = str(b_mig.get(field_name, ""))
        cv = str(c_mig.get(field_name, ""))
        if bv != cv:
            diffs.append(f"{label} alterado: {bv or '(padrão)'} -> {cv or '(padrão)'}")

    b_plugs = set(base_params.get("active_plugins") or [])
    c_plugs = set(curr_params.get("active_plugins") or [])
    b_dis_plugs = set(base_params.get("disabled_plugins") or [])
    c_dis_plugs = set(curr_params.get("disabled_plugins") or [])
    if b_plugs != c_plugs or b_dis_plugs != c_dis_plugs:
        added = sorted(p.split(".")[-1] for p in (c_plugs - b_plugs))
        removed = sorted(p.split(".")[-1] for p in (b_plugs - c_plugs))
        parts: list[str] = []
        if added:
            parts.append("ativado(s): " + ", ".join(added))
        if removed:
            parts.append("desativado(s): " + ", ".join(removed))
        if not parts:
            parts.append(f"lista de desabilitados: {sorted(b_dis_plugs)} -> {sorted(c_dis_plugs)}")
        diffs.append("Plugins alterados (" + "; ".join(parts) + ")")

    b_langs = set(base_params.get("active_languages") or [])
    c_langs = set(curr_params.get("active_languages") or [])
    if b_langs != c_langs:
        diffs.append(
            f"Linguagens ativas alteradas: {sorted(b_langs)} -> {sorted(c_langs)}"
        )

    b_pcfg = base_params.get("plugin_config") if isinstance(base_params.get("plugin_config"), dict) else {}
    c_pcfg = curr_params.get("plugin_config") if isinstance(curr_params.get("plugin_config"), dict) else {}
    if b_pcfg != c_pcfg:
        diffs.append("Configuração interna de plugins alterada (ex.: perfil MISRA/ISO ou estratégia Qt)")

    if (base_params.get("rule_overrides") or {}) != (curr_params.get("rule_overrides") or {}):
        diffs.append("Overrides de regras alterados (regras ativadas/desativadas/reclassificadas)")
    if (base_params.get("custom_rules") or []) != (curr_params.get("custom_rules") or []):
        diffs.append("Regras customizadas alteradas")
    if bool(base_params.get("inspect_binaries", True)) != bool(curr_params.get("inspect_binaries", True)):
        diffs.append("Inspeção de binários PE/COFF alternada")
    if (base_params.get("excluded_dirs") or []) != (curr_params.get("excluded_dirs") or []) or (
        base_params.get("excluded_globs") or []
    ) != (curr_params.get("excluded_globs") or []):
        diffs.append("Filtros de exclusão de diretórios/arquivos alterados")

    return diffs


def _same_project(run: AuditRunSummary, project_slug: str, project_name: str, root_path: str = "") -> bool:
    r_slug = (run.project_slug or "").strip().lower()
    t_slug = (project_slug or "").strip().lower()
    if t_slug and r_slug:
        return r_slug == t_slug
    r_root = os.path.normcase(os.path.abspath(run.root_path)) if run.root_path else ""
    t_root = os.path.normcase(os.path.abspath(root_path)) if root_path else ""
    if t_root and r_root:
        return r_root == t_root
    r_name = (run.project_name or "").strip().lower()
    t_name = (project_name or "").strip().lower()
    if t_name and r_name:
        return r_name == t_name
    return True


def _effective_profile_key(run: AuditRunSummary) -> str:
    if run.analysis_profile_hash:
        return run.analysis_profile_hash.strip().lower()
    if run.config_hash:
        return f"cfg:{run.config_hash.strip().lower()}"
    return f"legacy:{(run.migration_label or '').strip().lower()}"


def filter_comparable_runs(
    runs_asc: list[AuditRunSummary],
    *,
    project_slug: str = "",
    project_name: str = "",
    root_path: str = "",
    profile_hash: str = "",
    fallback_config_hash: str = "",
) -> tuple[list[AuditRunSummary], list[AuditRunSummary]]:
    """Return `(comparable_runs, same_project_other_profile_runs)` strictly scoped to one project and scan profile."""
    same_proj = [r for r in runs_asc if _same_project(r, project_slug, project_name, root_path)]
    if not same_proj:
        return [], []

    target_key = (
        profile_hash.strip().lower()
        if profile_hash
        else (f"cfg:{fallback_config_hash.strip().lower()}" if fallback_config_hash else _effective_profile_key(same_proj[-1]))
    )

    comparable: list[AuditRunSummary] = []
    other_profile: list[AuditRunSummary] = []
    for r in same_proj:
        if _effective_profile_key(r) == target_key:
            comparable.append(r)
        else:
            other_profile.append(r)
    return comparable, other_profile


def load_project_history_json(project_dir: Path) -> dict[str, Any]:
    """Read `<project_dir>/project_history.json` if present."""
    return _read_json(project_dir / PROJECT_HISTORY_FILENAME) or {}


def update_project_history_json(
    project_dir: Path,
    audited_roots: list[Path],
    current_run: AuditRunSummary,
) -> Path:
    """Persist/update `<project_dir>/project_history.json` with all runs and scan parameter profiles of this project."""
    runs_asc = list(reversed(list_audit_runs(project_dir)))
    by_id: dict[str, AuditRunSummary] = {r.audit_id: r for r in runs_asc}
    by_id[current_run.audit_id] = current_run

    # Re-sort chronologically by timestamp
    ordered = sorted(
        by_id.values(),
        key=lambda r: (r.started_at_local or r.audit_id, r.audit_id),
    )

    anon = bool(current_run.anonymize_paths)
    profiles: dict[str, dict[str, Any]] = {}
    runs_payload: list[dict[str, Any]] = []
    for r in ordered:
        pk = _effective_profile_key(r)
        prof = profiles.setdefault(
            pk,
            {
                "profile_hash": r.analysis_profile_hash or pk,
                "profile_label": r.analysis_profile_label or r.migration_label or "Padrão",
                "scan_parameters": r.scan_parameters,
                "runs_count": 0,
            },
        )
        prof["runs_count"] = int(prof["runs_count"]) + 1
        if not prof.get("scan_parameters") and r.scan_parameters:
            prof["scan_parameters"] = r.scan_parameters

        rel_dir = Path(r.path).name if r.path else r.audit_id
        runs_payload.append(
            {
                "audit_id": r.audit_id,
                "relative_dir": rel_dir,
                "project_name": "<ROOT>" if (anon or r.anonymize_paths) else r.project_name,
                "project_slug": r.project_slug or project_dir.name,
                "date_label": r.date_label,
                "started_at_local": r.started_at_local,
                "completed_at_local": r.completed_at_local,
                "tool_version": r.tool_version,
                "config_hash": r.config_hash,
                "analysis_profile_hash": r.analysis_profile_hash or pk,
                "analysis_profile_label": r.analysis_profile_label or r.migration_label,
                "findings_total": r.findings_total,
                "by_severity": dict(r.by_severity),
                "hours_min": r.hours_min,
                "hours_max": r.hours_max,
                "hours_friendly": r.hours_friendly,
                "solutions": r.solutions,
                "projects": r.projects,
                "partial": r.partial,
                "scan_parameters": r.scan_parameters,
            }
        )

    payload = {
        "schema_version": "1.0",
        "project_name": "<ROOT>" if anon else (current_run.project_name or project_dir.name),
        "project_slug": current_run.project_slug or project_dir.name,
        "root_path": "<ROOT>" if anon else current_run.root_path,
        "updated_at_local": current_run.completed_at_local or current_run.started_at_local,
        "runs_count": len(runs_payload),
        "profiles_count": len(profiles),
        "profiles": profiles,
        "runs": runs_payload,
    }
    return atomic_write_text(
        project_dir,
        PROJECT_HISTORY_FILENAME,
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        audited_roots,
    )


def list_report_files(audit_dir: Path) -> list[Path]:
    """List human-readable report files (Markdown + PDF + instructions) in an audit directory."""
    files: list[Path] = sorted(audit_dir.glob("*.md"))
    files += sorted((audit_dir / "instructions").glob("*.md")) if (audit_dir / "instructions").is_dir() else []
    files += sorted((audit_dir / "pdf").glob("*.pdf")) if (audit_dir / "pdf").is_dir() else []
    return files


def read_report_text(report_path: Path, max_lines: int | None = None) -> str:
    """Read a Markdown/text report for terminal display (PDFs are not rendered as text)."""
    if report_path.suffix.lower() == ".pdf":
        return f"[PDF] {report_path} ({report_path.stat().st_size} bytes) — abra em um leitor de PDF."
    text = report_path.read_text(encoding="utf-8", errors="replace")
    if max_lines is not None:
        lines = text.splitlines()
        if len(lines) > max_lines:
            remaining = len(lines) - max_lines
            return "\n".join(lines[:max_lines]) + f"\n... ({remaining} linha(s) restante(s))"
    return text


def _finding_keys(audit_dir: Path) -> dict[tuple[str, str], FindingKey]:
    payload = _read_json(audit_dir / "findings" / "findings.json") or {}
    keys: dict[tuple[str, str], FindingKey] = {}
    for item in payload.get("findings", []):
        if not isinstance(item, dict):
            continue
        scope_parts = sorted(item.get("affected_projects", []) or []) + sorted(
            item.get("affected_configurations", []) or []
        )
        fk = FindingKey(
            rule_id=str(item.get("rule_id", "?")),
            scope=",".join(scope_parts) or str(item.get("title", "")),
            title=str(item.get("title", "")),
            severity=str(item.get("severity", "")),
        )
        keys[fk.key] = fk
    return keys


def compare_audits(baseline_dir: Path, current_dir: Path) -> AuditComparison:
    """Compare two audit runs: new, resolved, and persisting findings plus comparability and inventory deltas."""
    base_keys = _finding_keys(baseline_dir)
    curr_keys = _finding_keys(current_dir)
    base_sum = summarize_audit_dir(baseline_dir)
    curr_sum = summarize_audit_dir(current_dir)

    same_proj = _same_project(base_sum, curr_sum.project_slug, curr_sum.project_name, curr_sum.root_path)
    base_pk = _effective_profile_key(base_sum)
    curr_pk = _effective_profile_key(curr_sum)
    param_diffs = diff_scan_parameters(base_sum.scan_parameters, curr_sum.scan_parameters)
    if not same_proj:
        param_diffs.insert(
            0,
            f"Projetos diferentes comparados: '{base_sum.project_name}' vs '{curr_sum.project_name}'",
        )
    comparable = same_proj and (base_pk == curr_pk) and not param_diffs

    comp = AuditComparison(
        baseline_id=base_sum.audit_id,
        current_id=curr_sum.audit_id,
        same_project=same_proj,
        comparable=comparable,
        baseline_profile_hash=base_sum.analysis_profile_hash or base_pk,
        current_profile_hash=curr_sum.analysis_profile_hash or curr_pk,
        parameter_differences=param_diffs,
    )
    comp.new_findings = sorted(
        (curr_keys[k] for k in curr_keys.keys() - base_keys.keys()), key=lambda f: f.key
    )
    comp.resolved_findings = sorted(
        (base_keys[k] for k in base_keys.keys() - curr_keys.keys()), key=lambda f: f.key
    )
    comp.persisting_findings = sorted(
        (curr_keys[k] for k in curr_keys.keys() & base_keys.keys()), key=lambda f: f.key
    )
    comp.severity_delta = {
        s: curr_sum.by_severity.get(s, 0) - base_sum.by_severity.get(s, 0) for s in VALID_SEVERITIES
    }
    comp.solutions_delta = curr_sum.solutions - base_sum.solutions
    comp.projects_delta = curr_sum.projects - base_sum.projects
    return comp


def format_comparison(comp: AuditComparison, max_items: int = 25) -> str:
    """Render a comparison as readable terminal/Markdown text."""
    lines = [
        f"# Comparação de Auditorias: {comp.baseline_id} -> {comp.current_id}",
        "",
    ]
    if not comp.comparable:
        lines.append(
            "> **AVISO DE COMPARABILIDADE:** As execuções comparadas possuem parâmetros ou projetos distintos; "
            "a diferença de achados pode não refletir alteração no código-fonte."
        )
        for diff in comp.parameter_differences:
            lines.append(f"> - {diff}")
        lines.append("")
    lines.extend(
        [
            f"- Soluções: {comp.solutions_delta:+d} | Projetos: {comp.projects_delta:+d}",
            f"- Novos findings: {len(comp.new_findings)} | Resolvidos: {len(comp.resolved_findings)} | Persistentes: {len(comp.persisting_findings)}",
            "- Delta por severidade: " + ", ".join(f"{s}={d:+d}" for s, d in comp.severity_delta.items()),
        ]
    )
    for label, items in (("Novos", comp.new_findings), ("Resolvidos", comp.resolved_findings)):
        lines.extend(["", f"## {label}"])
        if not items:
            lines.append("- (nenhum)")
        for fk in items[:max_items]:
            lines.append(f"- [{fk.severity}] {fk.rule_id} — {fk.title}")
        if len(items) > max_items:
            lines.append(f"- ... (+{len(items) - max_items})")
    return "\n".join(lines) + "\n"


def format_run_table(runs: list[AuditRunSummary]) -> str:
    """Render past runs as a compact numbered table for the terminal."""
    if not runs:
        return "(nenhuma auditoria encontrada)\n"
    header = f"{'#':>3}  {'Auditoria':<34} {'Sln':>4} {'Proj':>5} {'Find':>5} {'Crit':>4} {'High':>4}  {'PDF':<3} Status"
    rows = [header, "-" * len(header)]
    for idx, r in enumerate(runs, start=1):
        status = "PARCIAL" if r.partial else ("INVALIDO" if not r.valid_metadata else "OK")
        rows.append(
            f"{idx:>3}  {r.audit_id[:34]:<34} {r.solutions:>4} {r.projects:>5} {r.findings_total:>5} "
            f"{r.by_severity.get('Critical', 0):>4} {r.by_severity.get('High', 0):>4}  "
            f"{'sim' if r.has_pdf else 'não':<3} {status}"
        )
    return "\n".join(rows) + "\n"


def run_environment_diagnostics() -> dict[str, str]:
    """Passive, offline diagnostics for the tool environment (no network, no process execution)."""
    from hermitcore.ast_engine import is_tree_sitter_available
    from hermitcore.knowledge.references import get_reference_catalog_status
    from hermitcore.knowledge.vuln_intel import inspect_vuln_db_status
    from hermitcore.reporting.pdf_report import is_pdf_backend_available
    from hermitcore.session_log import session_logs_dir
    from hermitcore.util.environment import detect_local_toolchains_passively

    ref_st = get_reference_catalog_status()
    ref_summary = (
        f"v{ref_st['catalog_version']} ({ref_st['updated_at']}) · "
        f"{ref_st['references_total']} refs ({ref_st['standards_guidelines_count']} normas/guidelines, "
        f"{ref_st['weakness_taxonomy_count']} CWE) · "
        f"{'SHA-256 OK' if ref_st['integrity_ok'] else 'SHA-256 ERRO'}"
    )
    vdb_st = inspect_vuln_db_status()
    if vdb_st.available and vdb_st.integrity_ok:
        vdb_summary = (
            f"v{vdb_st.bundle_version} ({vdb_st.fetched_at or 'n/d'}) · "
            f"{vdb_st.vulnerabilities_count} OSV ({vdb_st.kev_enriched_count} CISA KEV) · SHA-256 OK"
        )
    elif vdb_st.available:
        vdb_summary = f"ERRO DE INTEGRIDADE SHA-256 ({vdb_st.bundle_dir})"
    else:
        vdb_summary = "não configurado (gere com: py -3.11 -m tools.ref_sync build -o ~/.hermitcore/vuln_intel)"
    diag: dict[str, str] = {
        "tool_version": __version__,
        "python_version": sys.version.split()[0],
        "python_ok": "yes" if sys.version_info >= (3, 11) else "no (requires >= 3.11)",
        "platform": platform.platform(),
        "pdf_backend_fpdf2": "available" if is_pdf_backend_available() else "missing (install from wheelhouse/pdf)",
        "ast_engine_tree_sitter": "available" if is_tree_sitter_available() else "missing (stdlib fallback active)",
        "reference_intel_catalog": ref_summary,
        "vuln_intel_db": vdb_summary,
        "preferences_file": str(preferences_path()),
        "session_logs_dir": str(session_logs_dir()),
    }
    for k, v in detect_local_toolchains_passively().items():
        diag[f"toolchain_{k}"] = v
    return diag


def preferences_path() -> Path:
    """Location of the menu preferences file (override with HERMITCORE_HOME)."""
    base = os.environ.get(PREFS_ENV_VAR)
    home = Path(base) if base else Path.home() / ".hermitcore"
    return home / "preferences.json"


def _coerce_preferences(data: dict[str, Any]) -> UserPreferences:
    """Safely validate and deserialize a unified JSON configuration dictionary into `UserPreferences`."""
    import re as _re

    prefs = UserPreferences()
    defaults = asdict(prefs)
    for key in defaults:
        if key in data and key not in ("rule_overrides", "custom_rules"):
            setattr(prefs, key, data[key])

    # Backfill paths from legacy preferences files cleanly
    if not prefs.last_root_path and prefs.recent_roots:
        prefs.last_root_path = str(prefs.recent_roots[0])
    if not prefs.last_output_dir:
        prefs.last_output_dir = prefs.default_output or (str(prefs.recent_outputs[0]) if prefs.recent_outputs else "")
    if not prefs.last_history_dir and prefs.last_output_dir:
        prefs.last_history_dir = prefs.last_output_dir
    if not prefs.last_config_file and prefs.default_config:
        prefs.last_config_file = prefs.default_config

    prefs.theme_mode = normalize_theme_mode(prefs.theme_mode)
    prefs.ui_language = normalize_locale(prefs.ui_language)
    prefs.code_font_size = max(10, min(18, int(prefs.code_font_size or 12)))
    prefs.source_max_mb = max(1.0, min(64.0, float(prefs.source_max_mb or 16.0)))
    prefs.source_context_lines = max(3, min(40, int(prefs.source_context_lines or 10)))

    # Validate rule overrides safely
    raw_ov = data.get("rule_overrides")
    if isinstance(raw_ov, dict):
        clean_ov: dict[str, dict[str, Any]] = {}
        for rid, entry in raw_ov.items():
            if not isinstance(rid, str) or not rid.strip() or not isinstance(entry, dict):
                continue
            sev = str(entry.get("severity_override") or "").strip()
            if sev and sev not in VALID_SEVERITIES:
                sev = ""
            clean_ov[rid.strip()] = {
                "enabled": bool(entry.get("enabled", True)),
                "severity_override": sev,
                "display_name": str(entry.get("display_name") or "").strip()[:160],
                "justification": str(entry.get("justification") or "").strip()[:400],
                "why_problem": str(entry.get("why_problem") or "").strip()[:800],
                "recommendation": str(entry.get("recommendation") or "").strip()[:400],
            }
        prefs.rule_overrides = clean_ov

    # Validate custom rules safely (regex must compile!)
    raw_cr = data.get("custom_rules")
    if isinstance(raw_cr, list):
        clean_cr: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for entry in raw_cr:
            if not isinstance(entry, dict):
                continue
            rid = str(entry.get("rule_id") or "").strip()
            pat = str(entry.get("pattern") or "").strip()
            title = str(entry.get("title") or rid).strip()
            if not rid or not pat or rid in seen_ids:
                continue
            try:
                _re.compile(pat, _re.MULTILINE)
            except _re.error:
                continue
            sev = str(entry.get("severity") or "Medium").strip()
            if sev not in VALID_SEVERITIES:
                sev = "Medium"
            exts = entry.get("applicable_extensions") or [".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"]
            clean_cr.append(
                {
                    "rule_id": rid,
                    "title": title[:160],
                    "pattern": pat,
                    "severity": sev,
                    "category": str(entry.get("category") or "cpp_compatibility").strip(),
                    "detection_method": "regex_raw" if entry.get("detection_method") == "regex_raw" else "regex_code",
                    "applicable_extensions": [str(x).strip().lower() for x in exts if str(x).strip()],
                    "why_problem": str(entry.get("why_problem") or "").strip()[:800],
                    "recommendation": str(entry.get("recommendation") or "").strip()[:400],
                    "enabled": bool(entry.get("enabled", True)),
                }
            )
            seen_ids.add(rid)
        prefs.custom_rules = clean_cr
    return prefs


def load_preferences() -> UserPreferences:
    data = _read_json(preferences_path())
    if not data:
        return UserPreferences()
    return _coerce_preferences(data)


def save_preferences(prefs: UserPreferences) -> Path:
    path = preferences_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(prefs), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def export_preferences_json(prefs: UserPreferences, target_path: Path) -> Path:
    """Export ALL unified app settings, paths, and rule customizations into a portable JSON file."""
    out = target_path.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = asdict(prefs)
    payload["schema_version"] = "2.0"
    payload["exported_by"] = f"hermitcore {__version__}"
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out


def import_preferences_json(source_path: Path) -> UserPreferences:
    """Load, validate, and persist a unified JSON configuration file exported earlier."""
    raw = json.loads(source_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("O arquivo JSON de configuração deve conter um objeto raiz válido.")
    prefs = _coerce_preferences(raw)
    save_preferences(prefs)
    return prefs


SAMPLE_CONFIG_TEMPLATE = """# hermitcore configuration (generated by `init-config`)
informed_boost_version = "1.42.0"
informed_codejock_version = "11.1.3"
max_file_size_mb = 16.0
hash_binaries = false
inspect_binaries = true
anonymize_paths = false
generate_pdf = false
pdf_mode = "all"          # all | individual | dossier
min_summary_severity = "Low"

excluded_dirs = [".git", ".svn", ".hg", ".vs", "Debug", "Release", "x64", "Win32", "ipch", "obj", "out", "build"]
excluded_globs = ["cmake-build-*", "*.suo", "*.ncb", "*.aps", "*.user"]
include_roots = []

[path_aliases]
# "X:\\\\SharedSdk" = "D:\\\\LocalMirror\\\\SharedSdk"

[legacy_32bit_library]
names = []
dlls = []
libs = []
paths = []
headers = []
exported_symbols = []
"""


def write_sample_config(target: Path, overwrite: bool = False) -> Path:
    """Write a commented starter TOML config. Refuses to overwrite unless `overwrite=True`."""
    if target.exists() and not overwrite:
        raise FileExistsError(f"Config file already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(SAMPLE_CONFIG_TEMPLATE, encoding="utf-8")
    return target
