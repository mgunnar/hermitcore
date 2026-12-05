"""Parser for Visual Studio .sln files (VS2005 Format Version 9.00 through VS2022 12.00)."""

from __future__ import annotations

import re
from pathlib import Path

from hermitcore.models.solution import Solution, SolutionProjectRef
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import stable_id_from_path

SOLUTION_FOLDER_GUID = "{2150E333-8FDC-42A3-9474-1A3956D46DE8}"
CPP_PROJECT_GUIDS = {
    "{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}",
}
CSHARP_PROJECT_GUIDS = {
    "{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}",
    "{9A19103F-16F7-4668-BE54-9A1E7A4F7556}",
}

_FORMAT_HEADER_RE = re.compile(
    r"Microsoft Visual Studio Solution File,\s*Format Version\s*([0-9.]+)",
    re.IGNORECASE,
)
_VS_LABEL_RE = re.compile(r"^\s*#\s*(Visual Studio[^\r\n]*)", re.IGNORECASE)
_PROJECT_LINE_RE = re.compile(
    r'^\s*Project\(\s*"([^"]+)"\s*\)\s*=\s*"([^"]*)"\s*,\s*"([^"]*)"\s*,\s*"([^"]+)"\s*$'
)
_GUID_PAIR_RE = re.compile(r"^\s*(\{[0-9A-Fa-f\-]+\})\s*=\s*(\{[0-9A-Fa-f\-]+\})\s*$")
_PROJ_CFG_RE = re.compile(
    r"^\s*(\{[0-9A-Fa-f\-]+\})\.([^.=]+)\.(ActiveCfg|Build\.0)\s*=\s*(.+?)\s*$"
)


def _classify_project_entry(type_guid: str, raw_path: str) -> str:
    tg = type_guid.upper()
    if tg == SOLUTION_FOLDER_GUID:
        return "solution_folder"
    ext = Path(raw_path.replace("\\", "/")).suffix.lower()
    if tg in CPP_PROJECT_GUIDS or ext in (".vcproj", ".vcxproj", ".dsp"):
        return "cpp_project"
    if tg in CSHARP_PROJECT_GUIDS or ext == ".csproj":
        return "csharp_project"
    return "other_project"


def parse_solution_file(
    sln_path: Path,
    max_bytes: int | None = None,
    fallback_encoding: str = "cp1252",
) -> Solution:
    """Parse a `.sln` file into a `Solution` model without executing any commands."""
    sol_id = stable_id_from_path("sln", sln_path)
    sol = Solution(
        id=sol_id,
        path=str(sln_path),
        name=sln_path.stem,
    )

    try:
        decoded = read_text_safely(sln_path, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    except Exception as exc:
        sol.parse_status = "failed"
        sol.parse_warnings.append(f"Failed to read solution file: {exc}")
        return sol

    sol.encoding_used = decoded.encoding_used
    sol.encoding_replaced = decoded.used_replacement
    if decoded.used_replacement:
        sol.parse_warnings.append(
            f"Character replacement occurred while decoding with {decoded.encoding_used}."
        )

    lines = decoded.text.split("\n")
    in_project: SolutionProjectRef | None = None
    in_proj_deps = False
    in_global_section: str | None = None
    by_guid: dict[str, SolutionProjectRef] = {}
    saw_header = False

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        fmt_match = _FORMAT_HEADER_RE.search(stripped)
        if fmt_match:
            sol.format_version = fmt_match.group(1)
            saw_header = True
            continue

        vs_match = _VS_LABEL_RE.match(stripped)
        if vs_match and not sol.visual_studio_label:
            sol.visual_studio_label = vs_match.group(1).strip()
            continue

        if in_project is not None:
            if stripped == "EndProject":
                in_project.line_end = line_no
                sol.projects.append(in_project)
                by_guid[in_project.project_guid.upper()] = in_project
                in_project = None
                in_proj_deps = False
                continue
            if stripped.startswith("ProjectSection(ProjectDependencies)"):
                in_proj_deps = True
                continue
            if stripped == "EndProjectSection":
                in_proj_deps = False
                continue
            if in_proj_deps:
                dep_m = _GUID_PAIR_RE.match(stripped)
                if dep_m:
                    dep_guid = dep_m.group(1).upper()
                    if dep_guid not in in_project.solution_dependencies:
                        in_project.solution_dependencies.append(dep_guid)
                continue
            continue

        proj_m = _PROJECT_LINE_RE.match(stripped)
        if proj_m:
            type_guid, p_name, p_raw_path, p_guid = proj_m.groups()
            kind = _classify_project_entry(type_guid, p_raw_path)
            in_project = SolutionProjectRef(
                name=p_name,
                raw_path=p_raw_path,
                project_guid=p_guid.upper(),
                type_guid=type_guid.upper(),
                entry_kind=kind,
                resolution_status="virtual_folder" if kind == "solution_folder" else "unresolved",
                line_start=line_no,
                line_end=line_no,
            )
            continue

        if stripped.startswith("Project("):
            sol.parse_status = "partial"
            sol.parse_warnings.append(f"Malformed Project() header at line {line_no}: {stripped[:120]}")
            continue

        if stripped.startswith("GlobalSection("):
            sec_end = stripped.find(")")
            in_global_section = stripped[len("GlobalSection(") : sec_end] if sec_end != -1 else ""
            continue

        if stripped == "EndGlobalSection":
            in_global_section = None
            continue

        if in_global_section == "SolutionConfigurationPlatforms":
            if "=" in stripped:
                lhs = stripped.split("=", 1)[0].strip()
                if lhs and lhs not in sol.declared_configurations:
                    sol.declared_configurations.append(lhs)
        elif in_global_section == "ProjectConfigurationPlatforms":
            cfg_m = _PROJ_CFG_RE.match(stripped)
            if cfg_m:
                p_guid_raw, sol_cfg, prop_kind, target_cfg = cfg_m.groups()
                pref = by_guid.get(p_guid_raw.upper())
                if pref is not None:
                    entry = pref.config_mappings.setdefault(
                        sol_cfg, {"active_cfg": "", "build": False, "line": line_no}
                    )
                    if prop_kind == "ActiveCfg":
                        entry["active_cfg"] = target_cfg
                    elif prop_kind == "Build.0":
                        entry["build"] = True
                        if not entry["active_cfg"]:
                            entry["active_cfg"] = target_cfg

    if in_project is not None:
        sol.parse_status = "partial"
        sol.parse_warnings.append(
            f"Unclosed Project block starting at line {in_project.line_start} ({in_project.name})."
        )
        sol.projects.append(in_project)

    if not saw_header and not sol.projects:
        sol.parse_status = "failed"
        sol.parse_warnings.append("File does not contain a valid Visual Studio Solution header or Project entries.")

    return sol
