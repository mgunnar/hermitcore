"""Static, read-only GNAT Project (.gpr) build system integration for Ada ecosystems."""

from __future__ import annotations

import re
from pathlib import Path

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import ComponentSection, DiscoveredFile
from hermitcore.models.project import (
    Project,
    ProjectConfigDetails,
    ProjectFileEntry,
    ProjectReferenceEntry,
)
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import canonical_key, stable_id_from_path

_GPR_PROJECT_RE = re.compile(
    r"^\s*(?:(?:abstract|standard|library|aggregate(?:\s+library)?)\s+)?project\s+([A-Za-z_][A-Za-z0-9_.]*)\s+(?:extends\s+\"([^\"]+)\"\s+)?is\b",
    re.IGNORECASE | re.MULTILINE,
)
_GPR_WITH_RE = re.compile(r'^\s*(?:limited\s+)?with\s+"([^"]+)"\s*;', re.IGNORECASE | re.MULTILINE)
_GPR_SOURCE_DIRS_RE = re.compile(
    r"for\s+Source_Dirs\s+use\s*\(([^)]*)\)\s*;",
    re.IGNORECASE | re.DOTALL,
)
_GPR_MAIN_RE = re.compile(r"for\s+Main\s+use\s*\(([^)]*)\)\s*;", re.IGNORECASE | re.DOTALL)
_GPR_LIB_NAME_RE = re.compile(r'for\s+Library_Name\s+use\s+"([^"]+)"\s*;', re.IGNORECASE)
_GPR_LIB_KIND_RE = re.compile(r'for\s+Library_Kind\s+use\s+"([^"]+)"\s*;', re.IGNORECASE)
_GPR_GNAT_STD_RE = re.compile(r"-gnat(83|95|05|2005|12|2012|22|2022)\b", re.IGNORECASE)
_QUOTED_STR_RE = re.compile(r'"([^"]+)"')


def _strip_gpr_comments(text: str) -> str:
    return "\n".join(line.split("--", 1)[0] for line in text.splitlines())


def _normalize_gnat_switch(num: str) -> str:
    mapping = {
        "83": "ada83",
        "95": "ada95",
        "05": "ada2005",
        "2005": "ada2005",
        "12": "ada2012",
        "2012": "ada2012",
        "22": "ada2022",
        "2022": "ada2022",
    }
    return mapping.get(num, f"ada{num}")


def parse_gpr_project(
    gpr_path: Path,
    max_bytes: int,
    fallback_encoding: str,
) -> Project:
    """Statically parse a GNAT .gpr project file into a canonical `Project` model."""
    resolved = gpr_path.resolve(strict=False)
    dec = read_text_safely(resolved, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    clean = _strip_gpr_comments(dec.text)

    proj_name = resolved.stem
    m_proj = _GPR_PROJECT_RE.search(clean)
    if m_proj:
        proj_name = m_proj.group(1)

    lib_name_m = _GPR_LIB_NAME_RE.search(clean)
    lib_kind_m = _GPR_LIB_KIND_RE.search(clean)
    main_m = _GPR_MAIN_RE.search(clean)
    if lib_name_m:
        kind = lib_kind_m.group(1).lower() if lib_kind_m else "static"
        cfg_type = "DynamicLibrary" if ("dynamic" in kind or "relocatable" in kind) else "StaticLibrary"
    elif main_m:
        cfg_type = "Application"
    else:
        cfg_type = "StaticLibrary"

    stds = sorted({_normalize_gnat_switch(m.group(1)) for m in _GPR_GNAT_STD_RE.finditer(clean)})
    declared_std = stds[0] if stds else "default_ada"

    proj = Project(
        id=stable_id_from_path("proj", resolved),
        path=str(resolved),
        canonical_path=canonical_key(resolved),
        name=proj_name,
        project_type=cfg_type,
        project_format="gnat_gpr",
        format_version="gpr",
        declared_configurations=["Default|GNAT"],
        platforms=["GNAT"],
        toolset="GNAT",
        encoding_used=dec.encoding_used,
        encoding_replaced=dec.used_replacement,
        parse_status="ok",
    )

    cfg_details = ProjectConfigDetails(
        name="Default|GNAT",
        configuration="Default",
        platform="GNAT",
        configuration_type=cfg_type,
        toolset="GNAT",
        language_standard=declared_std,
    )
    proj.configurations["Default|GNAT"] = cfg_details

    # Dependencies via `with "other.gpr";`
    for m_with in _GPR_WITH_RE.finditer(clean):
        raw_dep = m_with.group(1).strip()
        if not raw_dep:
            continue
        ln = clean.count("\n", 0, m_with.start()) + 1
        dep_file = raw_dep if raw_dep.lower().endswith(".gpr") else f"{raw_dep}.gpr"
        candidate = (resolved.parent / dep_file).resolve(strict=False)
        proj.project_references.append(
            ProjectReferenceEntry(
                raw_path=raw_dep,
                resolved_path=str(candidate) if candidate.exists() else None,
                resolution_status="resolved" if candidate.exists() else "unresolved",
                line_number=ln,
            )
        )

    # Source directories (defaults to the directory containing the .gpr file per GNAT semantics)
    src_dirs_raw: list[str] = []
    m_sd = _GPR_SOURCE_DIRS_RE.search(clean)
    if m_sd:
        src_dirs_raw = _QUOTED_STR_RE.findall(m_sd.group(1))
    if not src_dirs_raw:
        src_dirs_raw = ["."]

    seen_files: set[str] = set()
    for sdir_spec in src_dirs_raw:
        recursive = sdir_spec.endswith("**")
        clean_dir = sdir_spec.rstrip("*").rstrip("/\\") or "."
        target_dir = (resolved.parent / clean_dir).resolve(strict=False)
        if not target_dir.exists() or not target_dir.is_dir():
            continue
        iterator = target_dir.rglob("*") if recursive else target_dir.iterdir()
        for fpath in sorted(iterator, key=lambda p: str(p).lower()):
            if not fpath.is_file():
                continue
            ext_l = fpath.suffix.lower()
            if ext_l not in (".ads", ".adb", ".ada"):
                continue
            ck = canonical_key(fpath)
            if ck in seen_files:
                continue
            seen_files.add(ck)
            fe = ProjectFileEntry(
                raw_path=str(fpath),
                resolved_path=str(fpath.resolve(strict=False)),
                role="header" if ext_l == ".ads" else "source",
                exists_on_disk=True,
            )
            if ext_l == ".ads":
                proj.header_files.append(fe)
            else:
                proj.source_files.append(fe)

    return proj


class GnatGprBuildIntegration:
    """Build system integration for GNAT Project (.gpr) files used in Ada projects."""

    component_id = "build.gnat_gpr"
    display_name = "GNAT Project (GPR)"

    def discover_projects(
        self,
        context: AnalysisContext,
        scan_by_category: dict[str, list[DiscoveredFile]],
        projects_by_canon: dict[str, Project],
    ) -> None:
        max_bytes = int(context.config.max_file_size_mb * 1024 * 1024)
        newly_added: list[Project] = []
        for df in scan_by_category.get("gpr_project", []):
            if df.status == "skipped_too_large":
                continue
            p_path = Path(df.path)
            ck = canonical_key(p_path)
            if ck in projects_by_canon:
                continue
            try:
                proj = parse_gpr_project(
                    gpr_path=p_path,
                    max_bytes=max_bytes,
                    fallback_encoding=context.config.fallback_encoding,
                )
                projects_by_canon[ck] = proj
                newly_added.append(proj)
                df.status = "analyzed"
                context.result.coverage.files_analyzed += 1
            except Exception as exc:
                context.logger.warning("Failed to parse GNAT .gpr '%s': %s", p_path, exc)
                df.status = "parse_failed"
                df.notes = str(exc)
                context.result.coverage.files_parse_failed += 1
                context.result.coverage.partial_audit = True

        # Second pass: resolve `with "other.gpr"` references against discovered GNAT projects
        if newly_added:
            by_stem: dict[str, list[Project]] = {}
            for p in projects_by_canon.values():
                if p.project_format == "gnat_gpr":
                    by_stem.setdefault(Path(p.path).stem.lower(), []).append(p)
                    by_stem.setdefault(p.name.lower(), []).append(p)
            for proj in newly_added:
                for ref in proj.project_references:
                    if ref.resolved_path:
                        target = projects_by_canon.get(canonical_key(ref.resolved_path))
                        if target:
                            ref.target_project_id = target.id
                            ref.resolution_status = "resolved"
                            continue
                    stem = Path(ref.raw_path).stem.lower()
                    cands = list({p.id: p for p in by_stem.get(stem, [])}.values())
                    if len(cands) == 1:
                        ref.target_project_id = cands[0].id
                        ref.resolved_path = cands[0].path
                        ref.resolution_status = "resolved"
                    elif len(cands) > 1:
                        ref.resolution_status = "ambiguous"

    def analyze_build_settings(
        self,
        context: AnalysisContext,
        consolidator: AuditConsolidator,
    ) -> None:
        gpr_projects = [p for p in context.result.projects if p.project_format == "gnat_gpr"]
        if not gpr_projects:
            consolidator.add_section(
                ComponentSection(
                    component_id=self.component_id,
                    dimension="build_system",
                    display_name=self.display_name,
                    summary="Nenhum projeto GNAT (`.gpr`) foi detectado neste workspace.",
                    detected=False,
                    metrics={"gpr_projects": 0},
                )
            )
            return

        rows: list[list[str]] = []
        for p in sorted(gpr_projects, key=lambda x: x.name.lower()):
            cfg = next(iter(p.configurations.values()), None)
            std = cfg.language_standard if cfg and cfg.language_standard else "não declarado"
            ctype = cfg.configuration_type if cfg else p.project_type
            try:
                rel = Path(p.path).relative_to(context.root).as_posix()
            except ValueError:
                rel = p.path
            rows.append(
                [
                    p.name,
                    rel,
                    ctype,
                    std,
                    str(len(p.header_files)),
                    str(len(p.source_files)),
                    str(len(p.project_references)),
                ]
            )

        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="build_system",
                display_name=self.display_name,
                summary=f"Descobertos {len(gpr_projects)} projeto(s) GNAT (`.gpr`) em modo estático.",
                detected=True,
                metrics={"gpr_projects": len(gpr_projects)},
                tables=[
                    {
                        "title": "Inventário de Projetos GNAT (.gpr)",
                        "headers": ["Projeto", "Caminho", "Tipo", "Padrão Ada", "Specs (.ads)", "Bodies (.adb)", "Dependências (.gpr)"],
                        "rows": rows,
                    }
                ],
                observed_facts=[
                    f"Projetos GNAT `.gpr` analisados estaticamente: {len(gpr_projects)}.",
                ],
                limitations=[
                    "Parser estático de `.gpr` não executa `gprbuild` nem avalia expressões dinâmicas de variáveis de cenário (`external(...)`)."
                ],
            )
        )
