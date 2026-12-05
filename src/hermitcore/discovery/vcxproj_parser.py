"""Conservative parser for MSBuild .vcxproj and local .props files."""

from __future__ import annotations

import re
from pathlib import Path

from hermitcore.discovery.path_resolver import (
    MacroContext,
    resolve_filesystem_reference,
    resolve_link_dependency as _resolve_link_dep,
    split_linker_dependencies,
    split_vs_list,
    summarize_uniform_or_varies as _summarize_uniform_or_varies,
)
from hermitcore.discovery.xml_safe import SafeXmlNode, UnsafeOrMalformedXmlError, parse_xml_safely
from hermitcore.models.project import (
    Project,
    ProjectConfigDetails,
    ProjectFileEntry,
    ProjectReferenceEntry,
    ResolvedValue,
)
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import canonical_key, stable_id_from_path

_COND_CFG_PLAT_RE = re.compile(
    r"'\$\(Configuration\)\|\$\(Platform\)'\s*==\s*'([^'|]+)\|([^'|]+)'",
    re.IGNORECASE,
)


def _extract_cond_pair(condition: str) -> str | None:
    if not condition:
        return None
    m = _COND_CFG_PLAT_RE.search(condition)
    if m:
        return f"{m.group(1).strip()}|{m.group(2).strip()}"
    return "__conditional__"


def parse_vcxproj_file(
    vcxproj_path: Path,
    primary_root: Path,
    authorized_roots: list[Path],
    path_aliases: dict[str, str],
    solution_path: Path | None = None,
    max_bytes: int | None = None,
    fallback_encoding: str = "cp1252",
) -> Project:
    """Parse an MSBuild `.vcxproj` file conservatively without invoking MSBuild."""
    canon = canonical_key(vcxproj_path)
    proj = Project(
        id=stable_id_from_path("proj", vcxproj_path),
        path=str(vcxproj_path),
        canonical_path=canon,
        name=vcxproj_path.stem,
        project_format="vcxproj",
    )

    try:
        decoded = read_text_safely(vcxproj_path, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    except Exception as exc:
        proj.parse_status = "failed"
        proj.warnings.append(f"Failed to read .vcxproj: {exc}")
        return proj

    proj.encoding_used = decoded.encoding_used
    proj.encoding_replaced = decoded.used_replacement

    try:
        root_node = parse_xml_safely(decoded.text, source_label=str(vcxproj_path))
    except UnsafeOrMalformedXmlError as exc:
        proj.parse_status = "failed"
        proj.warnings.append(str(exc))
        return proj

    if root_node.tag.lower() != "project":
        proj.parse_status = "failed"
        proj.warnings.append(f"Unexpected root XML element '{root_node.raw_tag}' in .vcxproj")
        return proj

    proj.format_version = root_node.attrib.get("ToolsVersion", "msbuild")
    proj_dir = vcxproj_path.parent
    unresolved_macros_all: set[str] = set()

    # 1. Discover ProjectConfigurations
    for ig in root_node.find_children("ItemGroup"):
        for pc in ig.find_children("ProjectConfiguration"):
            inc = pc.attrib.get("Include", "").strip()
            if inc and "|" in inc:
                if inc not in proj.declared_configurations:
                    proj.declared_configurations.append(inc)
                plat = inc.split("|", 1)[1].strip()
                if plat and plat not in proj.platforms:
                    proj.platforms.append(plat)

    if not proj.declared_configurations:
        proj.declared_configurations = ["Debug|Win32", "Release|Win32"]
        proj.platforms = ["Win32"]

    for full_cfg in proj.declared_configurations:
        c_part, p_part = full_cfg.split("|", 1) if "|" in full_cfg else (full_cfg, "Win32")
        proj.configurations[full_cfg] = ProjectConfigDetails(
            name=full_cfg,
            configuration=c_part,
            platform=p_part,
        )

    # 2. Record <Import Project="..."/> conservatively
    base_ctx = MacroContext(
        primary_root=primary_root,
        authorized_roots=authorized_roots,
        path_aliases=path_aliases,
        solution_path=solution_path,
        project_path=vcxproj_path,
    )
    imported_props: list[ResolvedValue] = []
    for imp_node in root_node.find_children("Import"):
        imp_proj = imp_node.attrib.get("Project", "").strip()
        if not imp_proj:
            continue
        # Ignore standard MSBuild VCTargetsPath boilerplate imports
        if "$(VCTargetsPath)" in imp_proj or "Microsoft.Cpp" in imp_proj:
            continue
        rv_imp = resolve_filesystem_reference(imp_proj, proj_dir, base_ctx)
        imported_props.append(rv_imp)
        unresolved_macros_all.update(rv_imp.unresolved_macros)

    # 3. Parse PropertyGroup elements
    for pg in root_node.find_children("PropertyGroup"):
        cond_target = _extract_cond_pair(pg.attrib.get("Condition", ""))
        targets = (
            list(proj.configurations.values())
            if cond_target is None
            else [proj.configurations[cond_target]]
            if cond_target in proj.configurations
            else []
        )
        for child in pg.children:
            ctag = child.tag.lower()
            val = child.text
            if not val:
                continue
            if ctag == "projectguid":
                proj.project_guid = val.upper()
            elif ctag == "keyword":
                proj.keyword = val
            elif ctag == "rootnamespace":
                proj.root_namespace = val
            elif ctag == "projectname":
                proj.name = val
            for cd in targets:
                if ctag == "configurationtype":
                    cd.configuration_type = val
                elif ctag == "platformtoolset":
                    cd.toolset = val
                elif ctag == "characterset":
                    cd.character_set = val
                elif ctag == "useofmfc":
                    cd.use_of_mfc = val
                elif ctag == "useofatl":
                    cd.use_of_atl = val
                elif ctag == "outdir":
                    ctx = _cfg_ctx(vcxproj_path, solution_path, primary_root, authorized_roots, path_aliases, cd)
                    cd.output_directory = resolve_filesystem_reference(val, proj_dir, ctx)
                    unresolved_macros_all.update(cd.output_directory.unresolved_macros)
                elif ctag == "intdir":
                    ctx = _cfg_ctx(vcxproj_path, solution_path, primary_root, authorized_roots, path_aliases, cd)
                    cd.intermediate_directory = resolve_filesystem_reference(val, proj_dir, ctx)
                    unresolved_macros_all.update(cd.intermediate_directory.unresolved_macros)
                elif ctag == "targetname":
                    cd.target_name = val
                elif ctag == "targetext":
                    cd.target_ext = val

    # 4. Parse ItemDefinitionGroup elements
    all_inc: list[str] = []
    all_lib: list[str] = []
    all_pp: list[str] = []
    all_lnk: list[str] = []

    for idg in root_node.find_children("ItemDefinitionGroup"):
        cond_target = _extract_cond_pair(idg.attrib.get("Condition", ""))
        targets = (
            list(proj.configurations.values())
            if cond_target is None
            else [proj.configurations[cond_target]]
            if cond_target in proj.configurations
            else []
        )
        for cd in targets:
            cd.inherited_property_sheets.extend(imported_props)
            ctx = _cfg_ctx(vcxproj_path, solution_path, primary_root, authorized_roots, path_aliases, cd)
            cl = idg.find_first("ClCompile")
            if cl:
                for n in cl.children:
                    ntag = n.tag.lower()
                    if ntag == "additionalincludedirectories":
                        for raw_i in split_vs_list(n.text):
                            rv = resolve_filesystem_reference(raw_i, proj_dir, ctx)
                            cd.include_directories.append(rv)
                            unresolved_macros_all.update(rv.unresolved_macros)
                            s = rv.resolved or rv.raw
                            if s not in all_inc:
                                all_inc.append(s)
                    elif ntag == "preprocessordefinitions":
                        for pp in split_vs_list(n.text):
                            if pp not in cd.preprocessor_definitions:
                                cd.preprocessor_definitions.append(pp)
                            if pp not in all_pp:
                                all_pp.append(pp)
                    elif ntag == "runtimelibrary":
                        cd.runtime_library = n.text
                    elif ntag == "precompiledheader":
                        cd.precompiled_header = n.text or "Use"
                    elif ntag == "precompiledheaderfile":
                        cd.precompiled_header_through = n.text
                    elif ntag == "languagestandard":
                        cd.language_standard = n.text
                    elif ntag == "additionaloptions":
                        cd.additional_compiler_options = n.text

            lnk = idg.find_first("Link") or idg.find_first("Lib")
            if lnk:
                for n in lnk.children:
                    ntag = n.tag.lower()
                    if ntag == "additionallibrarydirectories":
                        for raw_l in split_vs_list(n.text):
                            rv = resolve_filesystem_reference(raw_l, proj_dir, ctx)
                            cd.library_directories.append(rv)
                            unresolved_macros_all.update(rv.unresolved_macros)
                            s = rv.resolved or rv.raw
                            if s not in all_lib:
                                all_lib.append(s)
                    elif ntag == "additionaldependencies":
                        search_dirs = [proj_dir] + [
                            Path(r.resolved)
                            for r in cd.library_directories
                            if r.status in ("resolved", "external_authorized") and r.resolved
                        ]
                        for raw_d in split_linker_dependencies(n.text):
                            rv = _resolve_link_dep(raw_d, search_dirs, ctx)
                            cd.link_dependencies.append(rv)
                            unresolved_macros_all.update(rv.unresolved_macros)
                            if raw_d not in all_lnk:
                                all_lnk.append(raw_d)
                    elif ntag == "targetmachine":
                        tm = n.text
                        cd.target_machine = "x86" if "X86" in tm.upper() else "x64" if "X64" in tm.upper() else tm
                    elif ntag == "delayloaddlls":
                        cd.delay_load_dlls.extend(split_vs_list(n.text))
                    elif ntag == "outputfile" and n.text:
                        cd.output_file = resolve_filesystem_reference(n.text, proj_dir, ctx)

    # 5. Parse ItemGroups for files and ProjectReferences
    for ig in root_node.find_children("ItemGroup"):
        for item in ig.children:
            itag = item.tag.lower()
            inc_attr = item.attrib.get("Include", "").strip()
            if not inc_attr:
                continue
            if itag == "projectreference":
                rv = resolve_filesystem_reference(inc_attr, proj_dir, base_ctx)
                guid_node = item.find_first("Project")
                proj.project_references.append(
                    ProjectReferenceEntry(
                        raw_path=inc_attr,
                        resolved_path=rv.resolved,
                        referenced_guid=guid_node.text.upper() if guid_node else "",
                        resolution_status=rv.status,
                        line_number=item.line,
                    )
                )
            elif itag in ("clcompile", "clinclude", "resourcecompile", "none", "manifest", "midl"):
                rv = resolve_filesystem_reference(inc_attr, proj_dir, base_ctx)
                excluded: list[str] = []
                for ex_node in item.find_children("ExcludedFromBuild"):
                    if ex_node.text.lower() == "true":
                        c_pair = _extract_cond_pair(ex_node.attrib.get("Condition", ""))
                        if c_pair:
                            excluded.append(c_pair)
                role = (
                    "source"
                    if itag == "clcompile"
                    else "header"
                    if itag == "clinclude"
                    else "resource"
                )
                fe = ProjectFileEntry(
                    raw_path=inc_attr,
                    resolved_path=rv.resolved,
                    role=role,
                    excluded_configs=excluded,
                    exists_on_disk=(rv.status in ("resolved", "external_authorized")),
                    line_number=item.line,
                )
                if role == "source":
                    proj.source_files.append(fe)
                elif role == "header":
                    proj.header_files.append(fe)
                else:
                    proj.resource_files.append(fe)

    proj.include_directories = all_inc
    proj.library_directories = all_lib
    proj.preprocessor_definitions = all_pp
    proj.link_dependencies = all_lnk
    proj.unresolved_macros = sorted(unresolved_macros_all)

    proj.project_type = _summarize_uniform_or_varies(
        [c.configuration_type for c in proj.configurations.values()]
    )
    proj.toolset = _summarize_uniform_or_varies([c.toolset for c in proj.configurations.values()])
    proj.runtime_library = _summarize_uniform_or_varies(
        [c.runtime_library for c in proj.configurations.values()]
    )
    proj.character_set = _summarize_uniform_or_varies(
        [c.character_set for c in proj.configurations.values()]
    )
    proj.use_of_mfc = _summarize_uniform_or_varies(
        [c.use_of_mfc for c in proj.configurations.values()]
    )
    return proj


def _cfg_ctx(
    vcxproj_path: Path,
    solution_path: Path | None,
    primary_root: Path,
    authorized_roots: list[Path],
    path_aliases: dict[str, str],
    cd: ProjectConfigDetails,
) -> MacroContext:
    return MacroContext(
        primary_root=primary_root,
        authorized_roots=authorized_roots,
        path_aliases=path_aliases,
        solution_path=solution_path,
        project_path=vcxproj_path,
        configuration=cd.configuration,
        platform=cd.platform,
        out_dir=cd.output_directory.resolved if (cd.output_directory and cd.output_directory.resolved) else "",
        int_dir=cd.intermediate_directory.resolved if (cd.intermediate_directory and cd.intermediate_directory.resolved) else "",
        target_name=cd.target_name or vcxproj_path.stem,
        target_ext=cd.target_ext,
    )
