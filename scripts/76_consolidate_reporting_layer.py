"""Wave 15 (Script 76): Consolidate reporting layer.

- Moves `export_audit_result_to_sarif` into `reporting/sarif_report.py` (with temporary re-export in bridge).
- Removes `reporting/writer.py` dependency on `application/` and transitive `markdown` planning import.
- Guards `reporting/` against `application/` imports in `test_architectural_boundaries.py`.
- Decomposes `reporting/stack_summary.py:summarize_detected_stack` and `reporting/html_report.py:_collect_html_payload`.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "hermitcore"

SARIF_PATH = SRC / "reporting" / "sarif_report.py"
BRIDGE_PATH = SRC / "application" / "hexagonal_consolidator_bridge.py"
WRITER_PATH = SRC / "reporting" / "writer.py"
STACK_SUMMARY_PATH = SRC / "reporting" / "stack_summary.py"
HTML_REPORT_PATH = SRC / "reporting" / "html_report.py"
TESTS_ARCH = ROOT / "tests" / "architecture" / "test_architectural_boundaries.py"

SARIF_EXPORT_FN = '''

def export_audit_result_to_sarif(
    audit_result: AuditResult,
    run_dir: Path,
    audited_roots: list[Path],
    tool_version: str = "0.2.0",
) -> Path:
    """Write `sarif/hermitcore_report.sarif` inside `run_dir` after validating root boundaries."""
    sarif_subdir = run_dir / "sarif"
    return write_sarif_report(
        audit_result=audit_result,
        output_dir=sarif_subdir,
        authorized_roots=audited_roots,
        tool_version=tool_version,
    )
'''

ARCH_REPORTING_GUARD = '''

def test_reporting_does_not_depend_on_application() -> None:
    """Reporting layer must consume models/core directly and never import application/."""
    violations: list[str] = []

    for py_file in _iter_python_files(SRC_ROOT / "reporting"):
        rel = py_file.relative_to(SRC_ROOT).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "hermitcore.application" or alias.name.startswith("hermitcore.application."):
                        violations.append(f"{rel}:{node.lineno} imports '{alias.name}'")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "hermitcore.application" or node.module.startswith("hermitcore.application."):
                    violations.append(f"{rel}:{node.lineno} imports from '{node.module}'")

    assert not violations, "Reporting -> application dependency detected:\\n" + "\\n".join(violations)
'''

STACK_SUMMARY_DECOMPOSED = '''def _collect_detected_languages(
    sections: list[dict[str, Any]],
) -> tuple[list[str], str, list[str]]:
    detected_langs: list[str] = []
    inferred_cpp_disp = ""
    inferred_cpp_signals: list[str] = []

    for s in sections:
        if s.get("dimension") != "language" or not s.get("detected"):
            continue
        dname = str(s.get("display_name", s.get("component_id", "")))
        m = s.get("metrics") or {}
        cid = str(s.get("component_id", ""))
        if cid == "language.cpp":
            s_cnt = int(m.get("cpp_source_files", 0) or 0)
            h_cnt = int(m.get("cpp_headers", 0) or 0) + int(m.get("ambiguous_headers", 0) or 0)
            tot = s_cnt + h_cnt
            detected_langs.append(f"{dname} ({tot} arq.: {s_cnt} fonte, {h_cnt} header)" if tot else dname)
            inferred_cpp_disp = str(m.get("inferred_min_standard_display") or "").strip()
            raw_sigs = m.get("inferred_standard_signals") or []
            if isinstance(raw_sigs, list):
                inferred_cpp_signals = [str(x) for x in raw_sigs if str(x).strip()]
        elif cid == "language.c":
            s_cnt = int(m.get("c_source_files", 0) or 0)
            h_cnt = int(m.get("c_headers", 0) or 0)
            tot = s_cnt + h_cnt
            detected_langs.append(f"{dname} ({tot} arq.: {s_cnt} .c, {h_cnt} .h)" if tot else dname)
        elif cid == "language.ada":
            tot = int(m.get("ada_files", 0) or 0)
            detected_langs.append(f"{dname} ({tot} arq.)" if tot else dname)
        else:
            detected_langs.append(dname)

    return detected_langs, inferred_cpp_disp, inferred_cpp_signals


def _collect_declared_standards(projects: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    declared_stds: list[str] = []
    std_origins: list[str] = []

    for p in projects:
        cfgs = p.get("configurations") or {}
        if not isinstance(cfgs, dict):
            continue
        for cd in cfgs.values():
            if not isinstance(cd, dict):
                continue
            raw_std = str(cd.get("language_standard", "")).strip()
            if raw_std and raw_std.lower() not in ("default_legacy", "default_ada", "unknown", "none"):
                for part in raw_std.split(","):
                    pretty = _pretty_std(part.strip())
                    if pretty and pretty not in declared_stds:
                        declared_stds.append(pretty)
            raw_props = cd.get("raw_properties") or {}
            if isinstance(raw_props, dict):
                src_note = str(raw_props.get("language_standard_sources", "")).strip()
                if src_note and src_note not in std_origins:
                    std_origins.append(src_note)

    return declared_stds, std_origins


def _build_languages_row(
    sections: list[dict[str, Any]],
    projects: list[dict[str, Any]],
) -> dict[str, str]:
    detected_langs, inferred_cpp_disp, inferred_cpp_signals = _collect_detected_languages(sections)
    declared_stds, std_origins = _collect_declared_standards(projects)

    lang_txt = " | ".join(detected_langs) if detected_langs else "Não detectado"
    if declared_stds:
        origin_suffix = f" — origem: {'; '.join(std_origins[:3])}" if std_origins else ""
        std_txt = f"{', '.join(declared_stds)}{origin_suffix}"
    else:
        build_cnt = len(projects)
        std_txt = (
            f"Sem flag de padrão ISO explícita nos {build_cnt} arquivo(s) de build inspecionados (usa default do compilador)"
            if build_cnt
            else "Sem arquivos de build declarando padrão ISO explícito"
        )
    inferred_txt = ""
    if inferred_cpp_disp:
        sig_note = f" ({', '.join(inferred_cpp_signals[:2])})" if inferred_cpp_signals else ""
        inferred_txt = f" | Inferido no código-fonte: mínimo {inferred_cpp_disp}{sig_note}"
    return {
        "category": "Linguagens Detectadas",
        "detected": lang_txt,
        "details": f"Padrão no build: {std_txt}{inferred_txt}",
    }


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _build_systems_row(
    solutions: list[dict[str, Any]],
    projects: list[dict[str, Any]],
) -> tuple[dict[str, str] | None, int]:
    build_items: list[str] = []
    toolsets: list[str] = []
    counts = {"cmake": 0, "vcproj": 0, "vcxproj": 0, "makefile": 0}

    for sln in solutions:
        fv = str(sln.get("format_version", "")).strip()
        vs_lbl = str(sln.get("vs_version_label", "")).strip()
        label = vs_lbl or _VS_FORMAT_LABELS.get(fv, f"Visual Studio Solution ({fv})" if fv else "Visual Studio Solution")
        _append_unique(build_items, label)

    for p in projects:
        pf = str(p.get("project_format", "")).lower()
        fv = str(p.get("format_version", "")).strip()
        ts = str(p.get("toolset", "")).strip()
        if pf == "vcproj":
            counts["vcproj"] += 1
            lbl = _VS_FORMAT_LABELS.get(fv, f"Visual C++ .vcproj ({fv})" if fv else "Visual C++ .vcproj")
            _append_unique(build_items, lbl)
        elif pf == "vcxproj":
            counts["vcxproj"] += 1
            lbl = f"MSBuild .vcxproj ({_TOOLSET_LABELS.get(ts.lower(), ts)})" if ts and ts != "unknown" else "MSBuild .vcxproj"
            _append_unique(build_items, lbl)
        elif pf == "cmake":
            counts["cmake"] += 1
            lbl = fv if fv.lower().startswith("cmake") else "CMake"
            _append_unique(build_items, lbl)
        elif pf == "makefile":
            counts["makefile"] += 1
            _append_unique(build_items, "Makefile / NMake")
        elif pf == "gnat_gpr":
            _append_unique(build_items, "GNAT Project (.gpr)")

        if ts and ts.lower() not in ("unknown", "cmake", "nmake/make"):
            _append_unique(toolsets, _TOOLSET_LABELS.get(ts.lower(), ts))

    if not (build_items or toolsets):
        return None, counts["cmake"]

    build_counts_parts: list[str] = []
    if counts["cmake"]:
        build_counts_parts.append(f"{counts['cmake']} CMakeLists.txt")
    if counts["vcxproj"]:
        build_counts_parts.append(f"{counts['vcxproj']} .vcxproj")
    if counts["vcproj"]:
        build_counts_parts.append(f"{counts['vcproj']} .vcproj")
    if counts["makefile"]:
        build_counts_parts.append(f"{counts['makefile']} Makefile(s)")
    detail_parts: list[str] = []
    if build_counts_parts:
        detail_parts.append(f"Arquivos de build: {', '.join(build_counts_parts)}")
    if toolsets:
        detail_parts.append(f"Toolsets: {', '.join(toolsets)}")

    row = {
        "category": "Build System / IDE / Toolset",
        "detected": ", ".join(build_items[:6]) or "Build detectado",
        "details": " | ".join(detail_parts) if detail_parts else "Configuração de build estática",
    }
    return row, counts["cmake"]


def _build_frameworks_row(
    sections: list[dict[str, Any]],
    projects: list[dict[str, Any]],
) -> tuple[dict[str, str], set[str]]:
    frameworks: list[str] = []
    fw_details: list[str] = []
    for s in sections:
        if s.get("dimension") != "technology_plugin" or not s.get("detected"):
            continue
        name = str(s.get("display_name", s.get("component_id", "")))
        metrics = s.get("metrics") or {}
        ver = str(metrics.get("detected_version") or metrics.get("version") or "").strip()
        strat = str(metrics.get("strategy") or metrics.get("profile") or "").strip()
        frameworks.append(f"{name} ({ver})" if ver else name)
        if strat:
            fw_details.append(f"{name}: detectado automaticamente (modo `{strat}`)")
        else:
            fw_details.append(f"{name}: detectado no código/build")

    cmake_pkgs: list[str] = []
    mfc_modes: set[str] = set()
    platforms_seen: set[str] = set()
    for p in projects:
        for dep in p.get("link_dependencies") or []:
            d_str = str(dep)
            if d_str.startswith("cmake_package:"):
                _append_unique(cmake_pkgs, d_str.split(":", 1)[1].strip())
        mfc = str(p.get("use_of_mfc", "")).strip()
        if mfc and mfc.lower() not in ("unknown", "false", "notusingmfc", "standardwindows", ""):
            mfc_modes.add(mfc)
        for plat in p.get("platforms") or []:
            if plat and str(plat).lower() not in ("unknown", "cmake"):
                platforms_seen.add(str(plat))

    if mfc_modes:
        frameworks.append(f"MFC ({', '.join(sorted(mfc_modes))})")
    if cmake_pkgs:
        fw_details.append(f"Declarados via CMake find_package(): {', '.join(cmake_pkgs[:10])}")
        for pkg in cmake_pkgs[:6]:
            if not any(pkg.lower() in fw.lower() for fw in frameworks):
                frameworks.append(pkg)

    row = {
        "category": "Frameworks & Bibliotecas",
        "detected": ", ".join(frameworks) if frameworks else "Apenas biblioteca padrão / SDK de sistema",
        "details": " | ".join(fw_details) if fw_details else "Nenhum framework de terceiros (Boost/Qt/Codejock/MFC) encontrado",
    }
    return row, platforms_seen


def _api_count(val: Any) -> int:
    if isinstance(val, (list, tuple, set, dict)):
        return len(val)
    try:
        return int(val or 0)
    except (TypeError, ValueError):
        return 0


def _build_platform_row(
    inventory: dict[str, Any],
    platforms_seen: set[str],
    cmake_count: int,
) -> dict[str, str]:
    win_apis = inventory.get("windows_api_summary") or {}
    api_items = (
        [
            f"{k} ({_api_count(v)} ocorr.)"
            for k, v in sorted(win_apis.items(), key=lambda kv: (-_api_count(kv[1]), kv[0]))
            if _api_count(v) > 0
        ]
        if isinstance(win_apis, dict)
        else []
    )
    arch_txt = (
        ", ".join(sorted(platforms_seen))
        if platforms_seen
        else ("Multi-plataforma / CMake (definida em tempo de geração)" if cmake_count else "Não declarada explicitamente")
    )
    return {
        "category": "Arquiteturas & Plataforma",
        "detected": arch_txt,
        "details": (
            f"Chamadas de API Windows encontradas no código-fonte: {', '.join(api_items[:6])}"
            if api_items
            else "Sem chamadas proprietárias de SO catalogadas"
        ),
    }


def summarize_detected_stack(inventory: dict[str, Any]) -> list[dict[str, str]]:
    """Build a crisp, technology-agnostic list of detected versions, standards, build systems, and frameworks.

    Each item has keys: `category`, `detected`, `details`.
    """
    solutions: list[dict[str, Any]] = inventory.get("solutions", []) or []
    projects: list[dict[str, Any]] = inventory.get("projects", []) or []
    sections: list[dict[str, Any]] = inventory.get("component_sections", []) or []

    rows: list[dict[str, str]] = [_build_languages_row(sections, projects)]
    build_row, cmake_count = _build_systems_row(solutions, projects)
    if build_row is not None:
        rows.append(build_row)
    fw_row, platforms_seen = _build_frameworks_row(sections, projects)
    rows.append(fw_row)
    rows.append(_build_platform_row(inventory, platforms_seen, cmake_count))
    return rows
'''

HTML_COLLECT_DECOMPOSED = '''_FILE_SEV_WEIGHT: dict[str, int] = {
    "Critical": 100,
    "High": 25,
    "Medium": 6,
    "Low": 2,
    "Informational": 1,
}


def _resolve_rel_display(path_str: str, root_path: Path | None) -> str:
    if not path_str:
        return ""
    if root_path is not None:
        try:
            return Path(path_str).resolve(strict=False).relative_to(root_path).as_posix()
        except ValueError:
            pass
    return path_str.replace("\\\\", "/")


def _compute_finding_effort(eff: Any) -> tuple[float, float, str]:
    h_min, h_max = 0.0, 0.0
    eff_label = "TBD"
    if isinstance(eff, dict):
        h_min = float(eff.get("estimated_hours_min", 0.0) or 0.0)
        h_max = float(eff.get("estimated_hours_max", 0.0) or 0.0)
        if h_max <= 0:
            for k in ("investigation_range", "implementation_range", "validation_range"):
                lo, hi = parse_range_to_hours(str(eff.get(k, "")))
                h_min += lo
                h_max += hi
        if h_max > 0:
            eff_label = f"{int(round(h_min))}-{int(round(h_max))}h"
    return h_min, h_max, eff_label


def _collect_issues_and_files_map(
    raw_findings: list[dict[str, Any]],
    root_path: Path | None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, int], dict[str, int], set[str]]:
    sev_counts = {s: 0 for s in VALID_SEVERITIES}
    comp_counts: dict[str, int] = {}
    all_projects: set[str] = set()
    files_map: dict[str, dict[str, Any]] = {}
    issues_out: list[dict[str, Any]] = []

    for rf in raw_findings:
        sev = str(rf.get("severity", "Informational"))
        comp = str(rf.get("origin_component", "core"))
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        comp_counts[comp] = comp_counts.get(comp, 0) + 1
        projs = [str(p) for p in (rf.get("affected_projects", []) or [])]
        all_projects.update(projs)

        h_min, h_max, eff_label = _compute_finding_effort(rf.get("effort_estimate"))
        rid_str = str(rf.get("rule_id", ""))
        evidences_out: list[dict[str, Any]] = []

        for ev in rf.get("evidence", []) or []:
            if not isinstance(ev, dict):
                continue
            epath = str(ev.get("path", ""))
            ln = ev.get("line_start")
            ln_int = int(ln) if isinstance(ln, int) and ln > 0 else None
            rel_p = _resolve_rel_display(epath, root_path)
            evidences_out.append(
                {
                    "path": epath,
                    "rel_path": rel_p,
                    "line_start": ln_int,
                    "snippet": str(ev.get("snippet", "")),
                    "context": str(ev.get("context", "")),
                    "file_uri": _to_file_uri(epath),
                    "vscode_uri": _to_vscode_uri(epath, ln_int),
                }
            )
            if not epath:
                continue

            f_rec = files_map.setdefault(
                epath,
                {
                    "path": epath,
                    "rel_path": rel_p,
                    "file_uri": _to_file_uri(epath),
                    "vscode_uri": _to_vscode_uri(epath, None),
                    "projects": set(),
                    "severities": {s: 0 for s in VALID_SEVERITIES},
                    "annotations": [],
                },
            )
            f_rec["projects"].update(projs)
            f_rec["severities"][sev] = f_rec["severities"].get(sev, 0) + 1
            expl = get_rule_explanation(
                rid_str,
                fallback_impact=str(rf.get("impact", "")),
                fallback_recommendation=str(rf.get("recommendation", "")),
            )
            f_rec["annotations"].append(
                {
                    "finding_id": str(rf.get("finding_id", "")),
                    "rule_id": rid_str,
                    "title": str(rf.get("title", "")),
                    "severity": sev,
                    "origin_component": comp,
                    "line": ln_int or 1,
                    "message": str(rf.get("description", "")),
                    "recommendation": str(rf.get("recommendation", "")),
                    "hours": format_hours_friendly(h_min, h_max, include_days=False) if h_max > 0 else eff_label,
                    "why_problem": expl.why_problem,
                    "standard_ref": expl.standard_ref,
                    "before_example": expl.before_example,
                    "after_example": expl.after_example,
                }
            )

        issues_out.append(
            {
                "finding_id": str(rf.get("finding_id", "")),
                "rule_id": rid_str,
                "title": str(rf.get("title", "")),
                "severity": sev,
                "confidence": str(rf.get("confidence", "Low")),
                "status": str(rf.get("status", "Unknown")),
                "category": str(rf.get("category", "")),
                "origin_component": comp,
                "origin_dimension": str(rf.get("origin_dimension", "core")),
                "description": str(rf.get("description", "")),
                "impact": str(rf.get("impact", "")),
                "recommendation": str(rf.get("recommendation", "")),
                "affected_projects": projs,
                "hours_min": round(h_min, 1),
                "hours_max": round(h_max, 1),
                "hours_label": eff_label,
                "references": get_rule_references(rid_str),
                "evidence": evidences_out,
            }
        )

    return issues_out, files_map, sev_counts, comp_counts, all_projects


def _load_inline_source_preview(
    fp: Path,
    anns_sorted: list[dict[str, Any]],
) -> tuple[list[str] | None, list[list[Any]] | None, int, str]:
    if not fp.is_file():
        return None, None, 0, "Arquivo não encontrado no caminho original (pode ter sido movido ou auditado em outra máquina)."
    try:
        if fp.stat().st_size > MAX_INLINE_SOURCE_BYTES:
            note = (
                f"Arquivo excede {MAX_INLINE_SOURCE_BYTES // (1024 * 1024)} MB; "
                "exibindo lista de apontamentos e hiperlinks diretos."
            )
            return None, None, 0, note
        dec = read_text_safely(fp, max_bytes=MAX_INLINE_SOURCE_BYTES)
        all_lines = dec.text.splitlines()
        total_lines_count = len(all_lines)
        if total_lines_count <= MAX_FULL_LINES_EMBED:
            return all_lines, None, total_lines_count, ""
        win_nums: set[int] = set()
        for a in anns_sorted:
            ln = int(a.get("line", 1) or 1)
            for k in range(max(1, ln - 15), min(total_lines_count, ln + 15) + 1):
                win_nums.add(k)
        line_chunks = [[ln, all_lines[ln - 1]] for ln in sorted(win_nums)]
        note = (
            f"Arquivo grande ({total_lines_count} linhas): exibindo trechos focados (±15 linhas) "
            "ao redor de todos os apontamentos."
        )
        return None, line_chunks, total_lines_count, note
    except (OSError, ValueError):
        return None, None, 0, "Não foi possível ler o arquivo no disco local."


def _build_files_payload(files_map: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    def _file_score(rec: dict[str, Any]) -> tuple[int, int, str]:
        score = sum(rec["severities"].get(s, 0) * w for s, w in _FILE_SEV_WEIGHT.items())
        return (-score, -len(rec["annotations"]), rec["rel_path"].lower())

    files_out: list[dict[str, Any]] = []
    for idx, frec in enumerate(sorted(files_map.values(), key=_file_score)):
        anns_sorted = sorted(frec["annotations"], key=lambda a: (a["line"], a["rule_id"]))
        if idx < MAX_INLINE_SOURCE_FILES:
            source_lines, line_chunks, total_lines_count, source_note = _load_inline_source_preview(
                Path(frec["path"]), anns_sorted
            )
        else:
            source_lines, line_chunks, total_lines_count = None, None, 0
            source_note = "Pré-visualização inline limitada aos 150 arquivos mais críticos; abra via hiperlink local."

        files_out.append(
            {
                "path": frec["path"],
                "rel_path": frec["rel_path"],
                "file_uri": frec["file_uri"],
                "vscode_uri": frec["vscode_uri"],
                "projects": sorted(frec["projects"]),
                "severities": frec["severities"],
                "issue_count": len(anns_sorted),
                "annotations": anns_sorted,
                "lines": source_lines,
                "line_chunks": line_chunks,
                "total_lines": total_lines_count,
                "source_note": source_note,
            }
        )
    return files_out


def _collect_roadmap_tasks(inv: dict[str, Any]) -> tuple[list[dict[str, Any]], float, float]:
    tasks_out: list[dict[str, Any]] = []
    total_h_min = 0.0
    total_h_max = 0.0
    for rt in inv.get("roadmap_tasks", []) or []:
        if not isinstance(rt, dict):
            continue
        lo = float(rt.get("estimated_hours_min", 0.0) or 0.0)
        hi = float(rt.get("estimated_hours_max", 0.0) or 0.0)
        if hi <= 0:
            lo, hi = parse_range_to_hours(str(rt.get("effort_estimate", "")))
        total_h_min += lo
        total_h_max += hi
        tasks_out.append(
            {
                "task_id": str(rt.get("task_id", "")),
                "phase": int(rt.get("phase", 0) or 0),
                "phase_name": str(rt.get("phase_name", "")),
                "title": str(rt.get("title", "")),
                "objective": str(rt.get("objective", "")),
                "track": str(rt.get("track", "")),
                "effort_estimate": str(rt.get("effort_estimate", "TBD")),
                "hours_min": round(lo, 1),
                "hours_max": round(hi, 1),
                "hours_breakdown": str(rt.get("hours_breakdown", "")),
                "affected_projects": [str(p) for p in (rt.get("affected_projects", []) or [])],
                "proposed_actions": [str(a) for a in (rt.get("proposed_actions", []) or [])],
                "deferrable": bool(rt.get("deferrable", False)),
                "origin_evidence": [str(oe) for oe in (rt.get("origin_evidence", []) or [])],
            }
        )
    return tasks_out, total_h_min, total_h_max


def _format_active_sections(active_sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "component_id": str(s.get("component_id", "")),
            "dimension": str(s.get("dimension", "")),
            "display_name": str(s.get("display_name", "")),
            "summary": str(s.get("summary", "")),
            "metrics": dict(s.get("metrics", {}) or {}),
            "tables": list(s.get("tables", []) or []),
            "observed_facts": [str(x) for x in (s.get("observed_facts", []) or [])],
            "recommendations": [str(x) for x in (s.get("recommendations", []) or [])],
            "limitations": [str(x) for x in (s.get("limitations", []) or [])],
        }
        for s in active_sections
    ]


def _collect_markdown_reports(audit_dir: Path) -> list[dict[str, str]]:
    md_reports: list[dict[str, str]] = []
    for p in sorted(audit_dir.glob("*.md")):
        try:
            md_reports.append({"name": p.name, "content": p.read_text(encoding="utf-8", errors="replace")})
        except OSError:
            pass
    instr_dir = audit_dir / "instructions"
    if instr_dir.is_dir():
        for p in sorted(instr_dir.glob("*.md")):
            try:
                md_reports.append(
                    {"name": f"instructions/{p.name}", "content": p.read_text(encoding="utf-8", errors="replace")}
                )
            except OSError:
                pass
    return md_reports


def _annotate_history_trends(history_out: list[dict[str, Any]]) -> None:
    for idx_h, pt in enumerate(history_out):
        if idx_h == 0:
            pt["delta_vs_previous"] = 0
            pt["trend_status"] = "baseline"
            pt["engine_version_changed"] = False
            pt["previous_tool_version"] = ""
            continue
        prev_pt = history_out[idx_h - 1]
        diff = int(pt["findings_total"]) - int(prev_pt["findings_total"])
        pt["delta_vs_previous"] = diff
        pt["trend_status"] = "improved" if diff < 0 else ("regressed" if diff > 0 else "unchanged")
        prev_ver = str(prev_pt.get("tool_version") or "").strip()
        cur_ver = str(pt.get("tool_version") or "").strip()
        pt["previous_tool_version"] = prev_ver
        pt["engine_version_changed"] = bool(prev_ver and cur_ver and prev_ver != cur_ver)


def _collect_history_series(
    audit_dir: Path,
    meta: dict[str, Any],
    *,
    root_raw: str,
    current_aid: str,
    current_proj_slug: str,
    current_proj_name: str,
    current_profile_hash: str,
    current_profile_label: str,
    current_config_hash: str,
    current_scan_params: dict[str, Any],
    current_date_lbl: str,
    anon: bool,
    issues_count: int,
    sev_counts: dict[str, int],
    total_h_min: float,
    total_h_max: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    history_out: list[dict[str, Any]] = []
    other_profile_out: list[dict[str, Any]] = []
    if not audit_dir.parent.is_dir():
        return history_out, other_profile_out

    past_runs_all = list(reversed(list_audit_runs(audit_dir.parent)))
    past_comp, past_other = filter_comparable_runs(
        past_runs_all,
        project_slug=current_proj_slug,
        project_name=current_proj_name,
        root_path=root_raw,
        profile_hash=current_profile_hash,
        fallback_config_hash=current_config_hash,
    )
    seen_ids: set[str] = set()
    for r in past_comp:
        seen_ids.add(r.audit_id)
        history_out.append(
            {
                "audit_id": r.audit_id,
                "project_name": "<ROOT>" if anon else (r.project_name or current_proj_name),
                "root_path": "<ROOT>" if anon else r.root_path,
                "date_label": r.date_label,
                "tool_version": r.tool_version,
                "sandbox_verified": bool(r.sandbox_verified),
                "sandbox_label": r.sandbox_label,
                "analysis_profile_hash": r.analysis_profile_hash or current_profile_hash,
                "analysis_profile_label": r.analysis_profile_label or current_profile_label,
                "findings_total": r.findings_total,
                "critical": r.by_severity.get("Critical", 0),
                "high": r.by_severity.get("High", 0),
                "medium": r.by_severity.get("Medium", 0),
                "low": r.by_severity.get("Low", 0),
                "informational": r.by_severity.get("Informational", 0),
                "hours_friendly": r.hours_friendly,
                "is_current": r.audit_id == current_aid,
            }
        )
    if current_aid not in seen_ids:
        cur_sb_ok, cur_sb_lbl = _detect_sandbox_verification(audit_dir)
        history_out.append(
            {
                "audit_id": current_aid,
                "project_name": current_proj_name,
                "root_path": "<ROOT>" if anon else root_raw,
                "date_label": current_date_lbl,
                "tool_version": str(meta.get("tool_version", "")),
                "sandbox_verified": cur_sb_ok,
                "sandbox_label": cur_sb_lbl,
                "analysis_profile_hash": current_profile_hash,
                "analysis_profile_label": current_profile_label,
                "findings_total": issues_count,
                "critical": sev_counts.get("Critical", 0),
                "high": sev_counts.get("High", 0),
                "medium": sev_counts.get("Medium", 0),
                "low": sev_counts.get("Low", 0),
                "informational": sev_counts.get("Informational", 0),
                "hours_friendly": format_hours_friendly(total_h_min, total_h_max, include_days=False)
                if total_h_max > 0
                else "0h",
                "is_current": True,
            }
        )
    for r in reversed(past_other):
        rel_html = (
            f"../../{r.audit_id}/html/audit_report.html"
            if (audit_dir.parent / r.audit_id / "html" / "audit_report.html").is_file()
            else ""
        )
        other_profile_out.append(
            {
                "audit_id": r.audit_id,
                "date_label": r.date_label,
                "analysis_profile_hash": r.analysis_profile_hash or r.config_hash,
                "analysis_profile_label": r.analysis_profile_label or r.migration_label or "Perfil distinto",
                "findings_total": r.findings_total,
                "differences": diff_scan_parameters(r.scan_parameters, current_scan_params),
                "report_href": rel_html,
            }
        )

    _annotate_history_trends(history_out)
    return history_out, other_profile_out


def _collect_html_payload(audit_dir: Path) -> dict[str, Any]:
    """Assemble technology-agnostic JSON payload from canonical audit JSON + Markdown + read-only source excerpts."""
    meta = _read_json_safe(audit_dir / "metadata" / "audit_metadata.json")
    cov = _read_json_safe(audit_dir / "metadata" / "coverage.json")
    inv = _read_json_safe(audit_dir / "inventory" / "inventory.json")
    fnd = _read_json_safe(audit_dir / "findings" / "findings.json")

    root_raw = str(meta.get("root_path", ""))
    root_path = Path(root_raw).resolve(strict=False) if root_raw else None
    raw_findings: list[dict[str, Any]] = fnd.get("findings", []) or []

    issues_out, files_map, sev_counts, comp_counts, all_projects = _collect_issues_and_files_map(
        raw_findings, root_path
    )
    files_out = _build_files_payload(files_map)
    tasks_out, total_h_min, total_h_max = _collect_roadmap_tasks(inv)
    canonical = build_canonical_report_model_from_inventory(inv, audit_dir=audit_dir)
    sections_out = _format_active_sections(canonical.active_sections)
    md_reports = _collect_markdown_reports(audit_dir)

    current_aid = str(meta.get("audit_id", audit_dir.name))
    anon = bool(meta.get("anonymize_paths", False))
    current_proj_slug = str(meta.get("project_slug", ""))
    current_proj_name = (
        "<ROOT>"
        if anon
        else (str(meta.get("project_name", "")).strip() or derive_project_name(root_raw, inv))
    )
    current_profile_hash = str(meta.get("analysis_profile_hash", ""))
    current_profile_label = str(meta.get("analysis_profile_label", ""))
    current_config_hash = str(meta.get("config_hash", ""))
    current_scan_params = (
        dict(meta.get("scan_parameters", {}) or {}) if isinstance(meta.get("scan_parameters"), dict) else {}
    )
    current_date_lbl = format_audit_timestamp(
        str(meta.get("completed_at_local", meta.get("started_at_local", ""))),
        fallback=current_aid,
    )

    history_out, other_profile_out = _collect_history_series(
        audit_dir,
        meta,
        root_raw=root_raw,
        current_aid=current_aid,
        current_proj_slug=current_proj_slug,
        current_proj_name=current_proj_name,
        current_profile_hash=current_profile_hash,
        current_profile_label=current_profile_label,
        current_config_hash=current_config_hash,
        current_scan_params=current_scan_params,
        current_date_lbl=current_date_lbl,
        anon=anon,
        issues_count=len(issues_out),
        sev_counts=sev_counts,
        total_h_min=total_h_min,
        total_h_max=total_h_max,
    )

    patches_out = {
        "exists": canonical.patches.exists,
        "files_count": canonical.patches.files_count,
        "hunks_count": canonical.patches.hunks_count,
        "diff_content": canonical.patches.diff_content,
    }
    return {
        "meta": {
            "audit_id": current_aid,
            "project_name": current_proj_name,
            "project_slug": current_proj_slug,
            "date_label": current_date_lbl,
            "analysis_profile_hash": current_profile_hash,
            "analysis_profile_label": current_profile_label,
            "scan_parameters": current_scan_params,
            "upgrade_verdict": canonical.verdict,
            "tool_name": str(meta.get("tool_name", "hermitcore")),
            "tool_version": str(meta.get("tool_version", "0.4.0")),
            "root_path": "<ROOT>" if anon else root_raw,
            "completed_at": str(meta.get("completed_at_local", meta.get("started_at_local", ""))),
            "duration_seconds": float(meta.get("duration_seconds", 0.0) or 0.0),
            "partial_audit": bool(cov.get("partial_audit", False)),
            "migration_profile": dict(meta.get("migration_profile", {}) or {}),
            "detected_stack": canonical.detected_stack,
            "reference_catalog": get_reference_catalog_status(),
            "reference_snapshot": dict(meta.get("reference_snapshot", {}) or {}),
            "solutions_count": len(inv.get("solutions", []) or []),
            "projects_count": len(inv.get("projects", []) or []),
            "files_analyzed": int(cov.get("files_analyzed", 0) or 0),
            "findings_total": len(issues_out),
            "by_severity": sev_counts,
            "by_component": comp_counts,
            "projects": sorted(all_projects),
            "total_hours_min": round(total_h_min, 1),
            "total_hours_max": round(total_h_max, 1),
            "total_hours_friendly": format_hours_friendly(total_h_min, total_h_max) if total_h_max > 0 else "0h",
        },
        "history": history_out,
        "other_profile_runs": other_profile_out,
        "issues": issues_out,
        "files": files_out,
        "tasks": tasks_out,
        "sections": sections_out,
        "patches": patches_out,
        "markdown_reports": md_reports,
    }
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def _referenced_names_outside_imports(source: str) -> set[str]:
    tree = ast.parse(source)
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name):
                names.add(sub.id)
    return names


def update_sarif_report() -> bool:
    text = SARIF_PATH.read_text(encoding="utf-8")
    if "def export_audit_result_to_sarif(" in text:
        return False
    SARIF_PATH.write_text(text.rstrip() + "\n" + SARIF_EXPORT_FN.lstrip("\n"), encoding="utf-8")
    return True


def update_bridge_reexport() -> bool:
    text = BRIDGE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(BRIDGE_PATH))
    func_node = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "export_audit_result_to_sarif"),
        None,
    )
    reexport_import = "from hermitcore.reporting.sarif_report import export_audit_result_to_sarif, write_sarif_report"
    if func_node is None and reexport_import in text:
        return False

    lines = text.splitlines(keepends=True)
    if func_node is not None and func_node.end_lineno is not None:
        start_idx = func_node.lineno - 1
        while start_idx > 0 and lines[start_idx - 1].strip() == "":
            start_idx -= 1
        del lines[start_idx : func_node.end_lineno]
    updated = "".join(lines).rstrip() + "\n"

    old_imp = "from hermitcore.reporting.sarif_report import write_sarif_report"
    if old_imp in updated and reexport_import not in updated:
        updated = updated.replace(old_imp, reexport_import, 1)

    if "AuditResult" not in _referenced_names_outside_imports(updated):
        updated = updated.replace("from hermitcore.models.audit import AuditResult\n", "", 1)

    BRIDGE_PATH.write_text(updated, encoding="utf-8")
    return True


def update_writer_imports() -> bool:
    text = WRITER_PATH.read_text(encoding="utf-8")
    old_block = (
        "from hermitcore.reporting.markdown import synthesize_roadmap_and_questions, write_markdown_reports\n"
        "from hermitcore.application.hexagonal_consolidator_bridge import (\n"
        "    export_audit_result_to_sarif,\n"
        ")\n"
    )
    new_block = (
        "from hermitcore.reporting.markdown import write_markdown_reports\n"
        "from hermitcore.reporting.planning import synthesize_roadmap_and_questions\n"
        "from hermitcore.reporting.sarif_report import export_audit_result_to_sarif\n"
    )
    if new_block in text and old_block not in text:
        return False
    if old_block not in text:
        raise RuntimeError("Could not locate expected import block in reporting/writer.py")
    WRITER_PATH.write_text(text.replace(old_block, new_block, 1), encoding="utf-8")
    return True


def decompose_stack_summary() -> bool:
    text = STACK_SUMMARY_PATH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(STACK_SUMMARY_PATH))
    top_funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    if "_build_languages_row" in top_funcs and "summarize_detected_stack" in top_funcs:
        return False

    target = top_funcs.get("summarize_detected_stack")
    if target is None or target.end_lineno is None:
        raise RuntimeError("Could not locate `summarize_detected_stack` in stack_summary.py")

    lines = text.splitlines(keepends=True)
    updated = "".join(lines[: target.lineno - 1]) + STACK_SUMMARY_DECOMPOSED + "".join(lines[target.end_lineno :])
    if "re" not in _referenced_names_outside_imports(updated):
        updated = updated.replace("import re\n", "", 1)
    STACK_SUMMARY_PATH.write_text(updated, encoding="utf-8")
    return True


def decompose_html_report() -> bool:
    text = HTML_REPORT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(HTML_REPORT_PATH))
    top_funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    if "_collect_issues_and_files_map" in top_funcs and "_collect_html_payload" in top_funcs:
        return False

    target = top_funcs.get("_collect_html_payload")
    if target is None or target.end_lineno is None:
        raise RuntimeError("Could not locate `_collect_html_payload` in html_report.py")

    lines = text.splitlines(keepends=True)
    updated = "".join(lines[: target.lineno - 1]) + HTML_COLLECT_DECOMPOSED + "".join(lines[target.end_lineno :])

    referenced = _referenced_names_outside_imports(updated)
    for symbol, import_line in (
        (
            "extract_upgrade_verdict_from_inventory",
            "from hermitcore.analyzers.risk_readiness import extract_upgrade_verdict_from_inventory\n",
        ),
        (
            "summarize_detected_stack",
            "from hermitcore.reporting.stack_summary import summarize_detected_stack\n",
        ),
    ):
        if symbol not in referenced:
            updated = updated.replace(import_line, "", 1)

    HTML_REPORT_PATH.write_text(updated, encoding="utf-8")
    return True


def update_arch_tests() -> bool:
    text = TESTS_ARCH.read_text(encoding="utf-8")
    if "def test_reporting_does_not_depend_on_application(" in text:
        return False
    TESTS_ARCH.write_text(text.rstrip() + "\n" + ARCH_REPORTING_GUARD.lstrip("\n"), encoding="utf-8")
    return True


def main() -> None:
    targets = (
        (SARIF_PATH, update_sarif_report),
        (BRIDGE_PATH, update_bridge_reexport),
        (WRITER_PATH, update_writer_imports),
        (STACK_SUMMARY_PATH, decompose_stack_summary),
        (HTML_REPORT_PATH, decompose_html_report),
        (TESTS_ARCH, update_arch_tests),
    )

    changed: list[Path] = []
    for path, updater in targets:
        if updater():
            changed.append(path)
        validate_python_file(path)

    if changed:
        print("Modified and validated:")
        for p in changed:
            print(f"  - {p.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). All targets validated.")


if __name__ == "__main__":
    main()