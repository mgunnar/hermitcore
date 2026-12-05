"""Agnostic detected-stack and versions synthesizer for Executive Summary, PDF, HTML, and GUI."""

from __future__ import annotations

import re
from typing import Any

from hermitcore.languages.common.standards import normalize_standard

_VS_FORMAT_LABELS = {
    "8.00": "Visual Studio 2005 (v80)",
    "9.00": "Visual Studio 2008 (v90)",
    "10.00": "Visual Studio 2010 (v100)",
    "11.00": "Visual Studio 2012 (v110)",
    "12.00": "Visual Studio 2013 (v120)",
    "14.00": "Visual Studio 2015 (v140)",
}

_TOOLSET_LABELS = {
    "vc80": "VS 2005 (vc80)",
    "v90": "VS 2008 (v90)",
    "v100": "VS 2010 (v100)",
    "v110": "VS 2012 (v110)",
    "v120": "VS 2013 (v120)",
    "v140": "VS 2015 (v140)",
    "v141": "VS 2017 (v141)",
    "v142": "VS 2019 (v142)",
    "v143": "VS 2022 (v143)",
    "v145": "VS 2026 / Next (v145)",
}


def _pretty_std(raw: str) -> str:
    for lang in ("cpp", "c", "ada"):
        spec = normalize_standard(lang, raw)
        if spec:
            return spec.display
    return raw


def summarize_detected_stack(inventory: dict[str, Any]) -> list[dict[str, str]]:
    """Build a crisp, technology-agnostic list of detected versions, standards, build systems, and frameworks.

    Each item has keys: `category`, `detected`, `details`.
    """
    solutions: list[dict[str, Any]] = inventory.get("solutions", []) or []
    projects: list[dict[str, Any]] = inventory.get("projects", []) or []
    sections: list[dict[str, Any]] = inventory.get("component_sections", []) or []

    rows: list[dict[str, str]] = []

    # 1. Languages & Declared Standards
    detected_langs: list[str] = []
    declared_stds: list[str] = []
    for s in sections:
        if s.get("dimension") == "language" and s.get("detected"):
            detected_langs.append(str(s.get("display_name", s.get("component_id", ""))))

    for p in projects:
        cfgs = p.get("configurations") or {}
        if isinstance(cfgs, dict):
            for cd in cfgs.values():
                if not isinstance(cd, dict):
                    continue
                raw_std = str(cd.get("language_standard", "")).strip()
                if raw_std and raw_std.lower() not in ("default_legacy", "default_ada", "unknown", "none"):
                    for part in raw_std.split(","):
                        pretty = _pretty_std(part.strip())
                        if pretty and pretty not in declared_stds:
                            declared_stds.append(pretty)

    lang_txt = ", ".join(detected_langs) if detected_langs else "Não detectado"
    std_txt = (
        ", ".join(declared_stds)
        if declared_stds
        else "Não declarado explicitamente nos arquivos de build (padrão legado/default do compilador)"
    )
    rows.append(
        {
            "category": "Linguagens Detectadas",
            "detected": lang_txt,
            "details": f"Padrões declarados no build: {std_txt}",
        }
    )

    # 2. Build Systems, IDEs & Toolsets
    build_items: list[str] = []
    toolsets: list[str] = []
    for sln in solutions:
        fv = str(sln.get("format_version", "")).strip()
        vs_lbl = str(sln.get("vs_version_label", "")).strip()
        label = vs_lbl or _VS_FORMAT_LABELS.get(fv, f"Visual Studio Solution ({fv})" if fv else "Visual Studio Solution")
        if label and label not in build_items:
            build_items.append(label)

    for p in projects:
        pf = str(p.get("project_format", "")).lower()
        fv = str(p.get("format_version", "")).strip()
        ts = str(p.get("toolset", "")).strip()
        if pf == "vcproj":
            lbl = _VS_FORMAT_LABELS.get(fv, f"Visual C++ .vcproj ({fv})" if fv else "Visual C++ .vcproj")
            if lbl not in build_items:
                build_items.append(lbl)
        elif pf == "vcxproj":
            lbl = f"MSBuild .vcxproj ({_TOOLSET_LABELS.get(ts.lower(), ts)})" if ts and ts != "unknown" else "MSBuild .vcxproj"
            if lbl not in build_items:
                build_items.append(lbl)
        elif pf == "cmake":
            lbl = fv if fv.lower().startswith("cmake") else "CMake"
            if lbl not in build_items:
                build_items.append(lbl)
        elif pf == "makefile":
            if "Makefile / NMake" not in build_items:
                build_items.append("Makefile / NMake")
        elif pf == "gnat_gpr":
            if "GNAT Project (.gpr)" not in build_items:
                build_items.append("GNAT Project (.gpr)")

        if ts and ts.lower() not in ("unknown", "cmake", "nmake/make"):
            pretty_ts = _TOOLSET_LABELS.get(ts.lower(), ts)
            if pretty_ts not in toolsets:
                toolsets.append(pretty_ts)

    if build_items or toolsets:
        rows.append(
            {
                "category": "Build System / IDE / Toolset",
                "detected": ", ".join(build_items[:6]) or "Build detectado",
                "details": f"Toolsets observados: {', '.join(toolsets)}" if toolsets else "Configuração de build estática",
            }
        )

    # 3. Frameworks, SDKs & Libraries (from detected plugins + CMake find_package + MFC/ATL)
    frameworks: list[str] = []
    fw_details: list[str] = []
    for s in sections:
        if s.get("dimension") == "technology_plugin" and s.get("detected"):
            name = str(s.get("display_name", s.get("component_id", "")))
            metrics = s.get("metrics") or {}
            ver = str(metrics.get("detected_version") or metrics.get("version") or "").strip()
            strat = str(metrics.get("strategy") or metrics.get("profile") or "").strip()
            label = f"{name} ({ver})" if ver else name
            frameworks.append(label)
            if strat:
                fw_details.append(f"{name}: modo `{strat}`")

    # CMake packages & MFC/ATL from projects
    cmake_pkgs: list[str] = []
    mfc_modes: set[str] = set()
    platforms_seen: set[str] = set()
    for p in projects:
        for dep in p.get("link_dependencies") or []:
            d_str = str(dep)
            if d_str.startswith("cmake_package:"):
                pkg = d_str.split(":", 1)[1].strip()
                if pkg and pkg not in cmake_pkgs:
                    cmake_pkgs.append(pkg)
        mfc = str(p.get("use_of_mfc", "")).strip()
        if mfc and mfc.lower() not in ("unknown", "false", "notusingmfc", "standardwindows", ""):
            mfc_modes.add(mfc)
        for plat in p.get("platforms") or []:
            if plat and str(plat).lower() not in ("unknown", "cmake"):
                platforms_seen.add(str(plat))

    if mfc_modes:
        frameworks.append(f"MFC ({', '.join(sorted(mfc_modes))})")
    if cmake_pkgs:
        fw_details.append(f"Pacotes CMake: {', '.join(cmake_pkgs[:10])}")
        if not frameworks:
            frameworks.extend(cmake_pkgs[:6])

    rows.append(
        {
            "category": "Frameworks & Bibliotecas",
            "detected": ", ".join(frameworks) if frameworks else "Nenhum framework de terceiros detectado pelos plugins ativos",
            "details": " | ".join(fw_details) if fw_details else "Apenas bibliotecas padrão / sistema detectadas",
        }
    )

    # 4. Target Architectures & Platform
    win_apis = inventory.get("windows_api_summary") or {}
    api_groups = sorted(k for k, v in win_apis.items() if v) if isinstance(win_apis, dict) else []
    arch_txt = ", ".join(sorted(platforms_seen)) if platforms_seen else "Não declarada explicitamente"
    rows.append(
        {
            "category": "Arquiteturas & Plataforma",
            "detected": arch_txt,
            "details": f"Subsistemas/APIs detectados: {', '.join(api_groups[:6])}" if api_groups else "Sem APIs específicas de SO catalogadas",
        }
    )

    return rows


def summarize_detected_stack_from_result(result: Any) -> list[dict[str, str]]:
    """Build detected stack rows directly from an in-memory `AuditResult`."""
    inv_like = {
        "solutions": [s.to_dict() for s in result.solutions],
        "projects": [p.to_dict() for p in result.projects],
        "component_sections": [c.to_dict() for c in result.component_sections],
        "windows_api_summary": dict(result.windows_api_summary),
    }
    return summarize_detected_stack(inv_like)
