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

    # 1. Languages & Declared Standards (with exact file counts & source build origins)
    detected_langs: list[str] = []
    declared_stds: list[str] = []
    std_origins: list[str] = []
    inferred_cpp_disp = ""
    inferred_cpp_signals: list[str] = []
    for s in sections:
        if s.get("dimension") == "language" and s.get("detected"):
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
                raw_props = cd.get("raw_properties") or {}
                if isinstance(raw_props, dict):
                    src_note = str(raw_props.get("language_standard_sources", "")).strip()
                    if src_note and src_note not in std_origins:
                        std_origins.append(src_note)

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
    rows.append(
        {
            "category": "Linguagens Detectadas",
            "detected": lang_txt,
            "details": f"Padrão no build: {std_txt}{inferred_txt}",
        }
    )

    # 2. Build Systems, IDEs & Toolsets (with counts and exact project types)
    build_items: list[str] = []
    toolsets: list[str] = []
    cmake_count = 0
    vcproj_count = 0
    vcxproj_count = 0
    make_count = 0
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
            vcproj_count += 1
            lbl = _VS_FORMAT_LABELS.get(fv, f"Visual C++ .vcproj ({fv})" if fv else "Visual C++ .vcproj")
            if lbl not in build_items:
                build_items.append(lbl)
        elif pf == "vcxproj":
            vcxproj_count += 1
            lbl = f"MSBuild .vcxproj ({_TOOLSET_LABELS.get(ts.lower(), ts)})" if ts and ts != "unknown" else "MSBuild .vcxproj"
            if lbl not in build_items:
                build_items.append(lbl)
        elif pf == "cmake":
            cmake_count += 1
            lbl = fv if fv.lower().startswith("cmake") else "CMake"
            if lbl not in build_items:
                build_items.append(lbl)
        elif pf == "makefile":
            make_count += 1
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
        build_counts_parts: list[str] = []
        if cmake_count:
            build_counts_parts.append(f"{cmake_count} CMakeLists.txt")
        if vcxproj_count:
            build_counts_parts.append(f"{vcxproj_count} .vcxproj")
        if vcproj_count:
            build_counts_parts.append(f"{vcproj_count} .vcproj")
        if make_count:
            build_counts_parts.append(f"{make_count} Makefile(s)")
        detail_parts: list[str] = []
        if build_counts_parts:
            detail_parts.append(f"Arquivos de build: {', '.join(build_counts_parts)}")
        if toolsets:
            detail_parts.append(f"Toolsets: {', '.join(toolsets)}")
        rows.append(
            {
                "category": "Build System / IDE / Toolset",
                "detected": ", ".join(build_items[:6]) or "Build detectado",
                "details": " | ".join(detail_parts) if detail_parts else "Configuração de build estática",
            }
        )

    # 3. Frameworks, SDKs & Libraries (only detected plugins + CMake find_package + MFC/ATL with clear origin)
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
                fw_details.append(f"{name}: detectado automaticamente (modo `{strat}`)")
            else:
                fw_details.append(f"{name}: detectado no código/build")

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
        fw_details.append(f"Declarados via CMake find_package(): {', '.join(cmake_pkgs[:10])}")
        for pkg in cmake_pkgs[:6]:
            if not any(pkg.lower() in fw.lower() for fw in frameworks):
                frameworks.append(pkg)

    rows.append(
        {
            "category": "Frameworks & Bibliotecas",
            "detected": ", ".join(frameworks) if frameworks else "Apenas biblioteca padrão / SDK de sistema",
            "details": " | ".join(fw_details) if fw_details else "Nenhum framework de terceiros (Boost/Qt/Codejock/MFC) encontrado",
        }
    )

    # 4. Target Architectures & Platform (with explicit occurrence counts per detected API family)
    win_apis = inventory.get("windows_api_summary") or {}

    def _api_count(val: Any) -> int:
        if isinstance(val, (list, tuple, set, dict)):
            return len(val)
        try:
            return int(val or 0)
        except (TypeError, ValueError):
            return 0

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
    rows.append(
        {
            "category": "Arquiteturas & Plataforma",
            "detected": arch_txt,
            "details": (
                f"Chamadas de API Windows encontradas no código-fonte: {', '.join(api_items[:6])}"
                if api_items
                else "Sem chamadas proprietárias de SO catalogadas"
            ),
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
