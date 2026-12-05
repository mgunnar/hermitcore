"""Parser for Visual Studio 2005/2008 .vcproj and .vsprops XML files."""

from __future__ import annotations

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

_CONFIG_TYPE_MAP = {
    "0": "Makefile",
    "1": "Application",
    "2": "DynamicLibrary",
    "4": "StaticLibrary",
    "10": "Utility",
}

_RUNTIME_LIB_MAP = {
    "0": "MultiThreaded (/MT)",
    "1": "MultiThreadedDebug (/MTd)",
    "2": "MultiThreadedDLL (/MD)",
    "3": "MultiThreadedDebugDLL (/MDd)",
    "4": "SingleThreaded (/ML)",
    "5": "SingleThreadedDebug (/MLd)",
}

_CHARSET_MAP = {
    "0": "NotSet",
    "1": "Unicode",
    "2": "MBCS",
}

_MFC_MAP = {
    "0": "StandardWindows",
    "1": "StaticMFC",
    "2": "SharedMFCDLL",
}

_ATL_MAP = {
    "0": "NotUsingATL",
    "1": "StaticATL",
    "2": "DynamicATL",
}

_PCH_MAP = {
    "0": "None",
    "1": "Create",
    "2": "Use",
    "3": "Auto",
}

_TARGET_MACHINE_MAP = {
    "0": "NotSet",
    "1": "x86",
    "17": "x64",
}


def _infer_file_role(rel_path: str) -> str:
    ext = Path(rel_path.replace("\\", "/")).suffix.lower()
    if ext in (".c", ".cc", ".cpp", ".cxx"):
        return "source"
    if ext in (".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".ixx"):
        return "header"
    if ext in (".rc", ".rc2", ".mc"):
        return "resource"
    if ext == ".def":
        return "def"
    if ext == ".manifest":
        return "manifest"
    if ext in (".idl", ".odl"):
        return "idl"
    return "other"


def _parse_vsprops_file(
    vsprops_path: Path,
    max_bytes: int | None,
    fallback_encoding: str,
) -> tuple[dict[str, str], list[str], list[str], list[str], list[str]]:
    """Extract user macros and inherited compiler/linker lists from a VS2005 .vsprops sheet."""
    user_macros: dict[str, str] = {}
    inc_dirs: list[str] = []
    lib_dirs: list[str] = []
    pp_defs: list[str] = []
    link_deps: list[str] = []

    decoded = read_text_safely(vsprops_path, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    root_xml = parse_xml_safely(decoded.text, source_label=str(vsprops_path))
    for um in root_xml.iter_descendants("UserMacro"):
        m_name = um.attrib.get("Name", "").strip()
        m_val = um.attrib.get("Value", "")
        if m_name:
            user_macros[m_name] = m_val
    for tool in root_xml.iter_descendants("Tool"):
        t_name = tool.attrib.get("Name", "")
        if t_name == "VCCLCompilerTool":
            inc_dirs.extend(split_vs_list(tool.attrib.get("AdditionalIncludeDirectories", "")))
            pp_defs.extend(split_vs_list(tool.attrib.get("PreprocessorDefinitions", "")))
        elif t_name in ("VCLinkerTool", "VCLibrarianTool"):
            lib_dirs.extend(split_vs_list(tool.attrib.get("AdditionalLibraryDirectories", "")))
            link_deps.extend(split_linker_dependencies(tool.attrib.get("AdditionalDependencies", "")))
    return user_macros, inc_dirs, lib_dirs, pp_defs, link_deps


def _parse_bool_attr(raw: str | None) -> bool | None:
    if raw is None or raw == "":
        return None
    return raw.strip().lower() == "true"


def parse_vcproj_file(
    vcproj_path: Path,
    primary_root: Path,
    authorized_roots: list[Path],
    path_aliases: dict[str, str],
    solution_path: Path | None = None,
    max_bytes: int | None = None,
    fallback_encoding: str = "cp1252",
) -> Project:
    """Parse a VS2005/VS2008 `.vcproj` XML file into a `Project` model."""
    canon = canonical_key(vcproj_path)
    proj_id = stable_id_from_path("proj", vcproj_path)
    proj = Project(
        id=proj_id,
        path=str(vcproj_path),
        canonical_path=canon,
        name=vcproj_path.stem,
        project_format="vcproj",
    )

    try:
        decoded = read_text_safely(vcproj_path, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    except Exception as exc:
        proj.parse_status = "failed"
        proj.warnings.append(f"Failed to read .vcproj: {exc}")
        return proj

    proj.encoding_used = decoded.encoding_used
    proj.encoding_replaced = decoded.used_replacement
    if decoded.used_replacement:
        proj.warnings.append(f"Character replacement used during {decoded.encoding_used} decoding.")

    try:
        root_node = parse_xml_safely(decoded.text, source_label=str(vcproj_path))
    except UnsafeOrMalformedXmlError as exc:
        proj.parse_status = "failed"
        proj.warnings.append(str(exc))
        return proj

    if root_node.tag.lower() != "visualstudioproject":
        proj.parse_status = "failed"
        proj.warnings.append(f"Unexpected root XML element '{root_node.raw_tag}' in .vcproj")
        return proj

    proj.name = root_node.attrib.get("Name", vcproj_path.stem) or vcproj_path.stem
    proj.format_version = root_node.attrib.get("Version", "unknown").replace(",", ".")
    proj.project_guid = root_node.attrib.get("ProjectGUID", "").upper()
    proj.keyword = root_node.attrib.get("Keyword", "")
    proj.root_namespace = root_node.attrib.get("RootNamespace", "")

    # Map version -> toolset
    if proj.format_version.startswith("8."):
        default_toolset = "vc80 (VS2005)"
    elif proj.format_version.startswith("9."):
        default_toolset = "vc90 (VS2008)"
    elif proj.format_version.startswith("7."):
        default_toolset = "vc71 (VS2003)"
    else:
        default_toolset = f"vcproj_{proj.format_version}"
    proj.toolset = default_toolset

    platforms_node = root_node.find_first("Platforms")
    if platforms_node:
        for pnode in platforms_node.find_children("Platform"):
            pname = pnode.attrib.get("Name", "").strip()
            if pname and pname not in proj.platforms:
                proj.platforms.append(pname)

    proj_dir = vcproj_path.parent
    unresolved_macros_all: set[str] = set()
    all_inc_dirs: list[str] = []
    all_lib_dirs: list[str] = []
    all_pp_defs: list[str] = []
    all_link_deps: list[str] = []
    config_types_seen: list[str] = []

    configs_node = root_node.find_first("Configurations")
    if configs_node:
        for cfg_node in configs_node.find_children("Configuration"):
            full_name = cfg_node.attrib.get("Name", "").strip()
            if not full_name:
                continue
            if "|" in full_name:
                cfg_part, plat_part = [x.strip() for x in full_name.split("|", 1)]
            else:
                cfg_part, plat_part = full_name, (proj.platforms[0] if proj.platforms else "Win32")

            if full_name not in proj.declared_configurations:
                proj.declared_configurations.append(full_name)
            if plat_part and plat_part not in proj.platforms:
                proj.platforms.append(plat_part)

            cfg_type_code = cfg_node.attrib.get("ConfigurationType", "").strip()
            cfg_type = _CONFIG_TYPE_MAP.get(cfg_type_code, "Unknown")
            config_types_seen.append(cfg_type)

            default_ext = (
                ".exe"
                if cfg_type == "Application"
                else ".dll"
                if cfg_type == "DynamicLibrary"
                else ".lib"
                if cfg_type == "StaticLibrary"
                else ""
            )

            raw_out_dir = cfg_node.attrib.get("OutputDirectory", "")
            raw_int_dir = cfg_node.attrib.get("IntermediateDirectory", "")

            base_ctx = MacroContext(
                primary_root=primary_root,
                authorized_roots=authorized_roots,
                path_aliases=path_aliases,
                solution_path=solution_path,
                project_path=vcproj_path,
                configuration=cfg_part,
                platform=plat_part,
                out_dir=raw_out_dir,
                int_dir=raw_int_dir,
                target_name=proj.name,
                target_ext=default_ext,
            )

            # Parse inherited .vsprops property sheets if present locally
            inherited_sheets: list[ResolvedValue] = []
            vsprops_inc: list[str] = []
            vsprops_lib: list[str] = []
            vsprops_pp: list[str] = []
            vsprops_link: list[str] = []
            for raw_sheet in split_vs_list(cfg_node.attrib.get("InheritedPropertySheets", "")):
                rv_sheet = resolve_filesystem_reference(raw_sheet, proj_dir, base_ctx)
                inherited_sheets.append(rv_sheet)
                unresolved_macros_all.update(rv_sheet.unresolved_macros)
                if rv_sheet.status in ("resolved", "external_authorized") and rv_sheet.resolved:
                    try:
                        u_macros, s_inc, s_lib, s_pp, s_lnk = _parse_vsprops_file(
                            Path(rv_sheet.resolved), max_bytes, fallback_encoding
                        )
                        base_ctx.user_macros.update(u_macros)
                        vsprops_inc.extend(s_inc)
                        vsprops_lib.extend(s_lib)
                        vsprops_pp.extend(s_pp)
                        vsprops_link.extend(s_lnk)
                    except Exception as exc:
                        proj.warnings.append(f"Failed to parse .vsprops '{rv_sheet.resolved}': {exc}")

            out_dir_rv = resolve_filesystem_reference(raw_out_dir, proj_dir, base_ctx) if raw_out_dir else None
            int_dir_rv = resolve_filesystem_reference(raw_int_dir, proj_dir, base_ctx) if raw_int_dir else None
            if out_dir_rv:
                unresolved_macros_all.update(out_dir_rv.unresolved_macros)
                if out_dir_rv.resolved:
                    base_ctx.out_dir = out_dir_rv.resolved
            if int_dir_rv:
                unresolved_macros_all.update(int_dir_rv.unresolved_macros)
                if int_dir_rv.resolved:
                    base_ctx.int_dir = int_dir_rv.resolved

            cd = ProjectConfigDetails(
                name=full_name,
                configuration=cfg_part,
                platform=plat_part,
                configuration_type=cfg_type,
                toolset=default_toolset,
                output_directory=out_dir_rv,
                intermediate_directory=int_dir_rv,
                target_name=proj.name,
                target_ext=default_ext,
                character_set=_CHARSET_MAP.get(cfg_node.attrib.get("CharacterSet", ""), "NotSet"),
                use_of_mfc=_MFC_MAP.get(cfg_node.attrib.get("UseOfMFC", ""), "StandardWindows"),
                use_of_atl=_ATL_MAP.get(cfg_node.attrib.get("UseOfATL", ""), "NotUsingATL"),
                inherited_property_sheets=inherited_sheets,
                raw_properties={"_line": str(cfg_node.line), **cfg_node.attrib},
            )

            raw_inc_list = list(vsprops_inc)
            raw_lib_list = list(vsprops_lib)
            raw_pp_list = list(vsprops_pp)
            raw_dep_list = list(vsprops_link)

            for tool in cfg_node.find_children("Tool"):
                t_name = tool.attrib.get("Name", "")
                if t_name == "VCCLCompilerTool":
                    raw_inc_list.extend(split_vs_list(tool.attrib.get("AdditionalIncludeDirectories", "")))
                    raw_pp_list.extend(split_vs_list(tool.attrib.get("PreprocessorDefinitions", "")))
                    cd.runtime_library = _RUNTIME_LIB_MAP.get(
                        tool.attrib.get("RuntimeLibrary", ""), "unknown"
                    )
                    cd.precompiled_header = _PCH_MAP.get(
                        tool.attrib.get("UsePrecompiledHeader", ""), "None"
                    )
                    cd.precompiled_header_through = tool.attrib.get("PrecompiledHeaderThrough", "")
                    cd.precompiled_header_file = tool.attrib.get("PrecompiledHeaderFile", "")
                    cd.detect_64bit_portability_problems = (
                        tool.attrib.get("Detect64BitPortabilityProblems", "").lower() == "true"
                    )
                    cd.treat_wchar_t_as_builtin = _parse_bool_attr(
                        tool.attrib.get("TreatWChar_tAsBuiltInType")
                    )
                    cd.force_conformance_for_loop = _parse_bool_attr(
                        tool.attrib.get("ForceConformanceInForLoopScope")
                    )
                    cd.rtti = _parse_bool_attr(tool.attrib.get("RuntimeTypeInfo"))
                    cd.exception_handling = tool.attrib.get("ExceptionHandling", "")
                    cd.additional_compiler_options = tool.attrib.get("AdditionalOptions", "")
                elif t_name in ("VCLinkerTool", "VCLibrarianTool"):
                    raw_lib_list.extend(split_vs_list(tool.attrib.get("AdditionalLibraryDirectories", "")))
                    raw_dep_list.extend(
                        split_linker_dependencies(tool.attrib.get("AdditionalDependencies", ""))
                    )
                    raw_out_file = tool.attrib.get("OutputFile", "")
                    if raw_out_file:
                        cd.output_file = resolve_filesystem_reference(raw_out_file, proj_dir, base_ctx)
                        unresolved_macros_all.update(cd.output_file.unresolved_macros)
                    raw_imp = tool.attrib.get("ImportLibrary", "")
                    if raw_imp:
                        cd.import_library = resolve_filesystem_reference(raw_imp, proj_dir, base_ctx)
                        unresolved_macros_all.update(cd.import_library.unresolved_macros)
                    cd.target_machine = _TARGET_MACHINE_MAP.get(
                        tool.attrib.get("TargetMachine", ""), "NotSet"
                    )
                    cd.module_definition_file = tool.attrib.get("ModuleDefinitionFile", "")
                    cd.delay_load_dlls = split_vs_list(tool.attrib.get("DelayLoadDLLs", ""))
                    cd.additional_linker_options = tool.attrib.get("AdditionalOptions", "")
                elif t_name == "VCNMakeTool":
                    raw_nmake_out = tool.attrib.get("Output", "")
                    if raw_nmake_out:
                        cd.output_file = resolve_filesystem_reference(raw_nmake_out, proj_dir, base_ctx)

            for inc_raw in raw_inc_list:
                rv = resolve_filesystem_reference(inc_raw, proj_dir, base_ctx)
                cd.include_directories.append(rv)
                unresolved_macros_all.update(rv.unresolved_macros)
                val = rv.resolved or rv.raw
                if val not in all_inc_dirs:
                    all_inc_dirs.append(val)

            for lib_raw in raw_lib_list:
                rv = resolve_filesystem_reference(lib_raw, proj_dir, base_ctx)
                cd.library_directories.append(rv)
                unresolved_macros_all.update(rv.unresolved_macros)
                val = rv.resolved or rv.raw
                if val not in all_lib_dirs:
                    all_lib_dirs.append(val)

            for pp in raw_pp_list:
                if pp not in cd.preprocessor_definitions:
                    cd.preprocessor_definitions.append(pp)
                if pp not in all_pp_defs:
                    all_pp_defs.append(pp)

            # Resolve linker dependencies against library directories when possible
            search_lib_dirs = [proj_dir] + [
                Path(r.resolved)
                for r in cd.library_directories
                if r.status in ("resolved", "external_authorized") and r.resolved
            ]
            for dep_raw in raw_dep_list:
                dep_rv = _resolve_link_dep(dep_raw, search_lib_dirs, base_ctx)
                cd.link_dependencies.append(dep_rv)
                unresolved_macros_all.update(dep_rv.unresolved_macros)
                if dep_raw not in all_link_deps:
                    all_link_deps.append(dep_raw)

            proj.configurations[full_name] = cd

    # Project-level <References>
    refs_node = root_node.find_first("References")
    if refs_node:
        ref_ctx = MacroContext(
            primary_root=primary_root,
            authorized_roots=authorized_roots,
            path_aliases=path_aliases,
            solution_path=solution_path,
            project_path=vcproj_path,
        )
        for pr_node in refs_node.find_children("ProjectReference"):
            raw_rel = pr_node.attrib.get("RelativePathToProject", "")
            ref_guid = pr_node.attrib.get("ReferencedProjectIdentifier", "").upper()
            rv = resolve_filesystem_reference(raw_rel, proj_dir, ref_ctx) if raw_rel else None
            proj.project_references.append(
                ProjectReferenceEntry(
                    raw_path=raw_rel,
                    resolved_path=rv.resolved if rv else None,
                    referenced_guid=ref_guid,
                    resolution_status=rv.status if rv else "unresolved",
                    line_number=pr_node.line,
                )
            )

    # Project <Files> hierarchy
    files_node = root_node.find_first("Files")
    if files_node:
        file_ctx = MacroContext(
            primary_root=primary_root,
            authorized_roots=authorized_roots,
            path_aliases=path_aliases,
            solution_path=solution_path,
            project_path=vcproj_path,
        )
        _collect_vcproj_files(files_node, "", proj_dir, file_ctx, proj)

    proj.include_directories = all_inc_dirs
    proj.library_directories = all_lib_dirs
    proj.preprocessor_definitions = all_pp_defs
    proj.link_dependencies = all_link_deps
    proj.unresolved_macros = sorted(unresolved_macros_all)

    if config_types_seen:
        proj.project_type = _summarize_uniform_or_varies(config_types_seen)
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


def _collect_vcproj_files(
    parent_node: SafeXmlNode,
    filter_prefix: str,
    proj_dir: Path,
    ctx: MacroContext,
    proj: Project,
) -> None:
    for child in parent_node.children:
        tag_l = child.tag.lower()
        if tag_l == "filter":
            fname = child.attrib.get("Name", "")
            next_prefix = f"{filter_prefix}/{fname}" if filter_prefix else fname
            _collect_vcproj_files(child, next_prefix, proj_dir, ctx, proj)
        elif tag_l == "file":
            raw_rel = child.attrib.get("RelativePath", "").strip()
            if not raw_rel:
                continue
            rv = resolve_filesystem_reference(raw_rel, proj_dir, ctx)
            excluded_cfgs: list[str] = []
            pch_overrides: dict[str, str] = {}
            for fc in child.find_children("FileConfiguration"):
                fc_name = fc.attrib.get("Name", "")
                if fc.attrib.get("ExcludedFromBuild", "").lower() == "true" and fc_name:
                    excluded_cfgs.append(fc_name)
                for t in fc.find_children("Tool"):
                    if t.attrib.get("Name") == "VCCLCompilerTool" and "UsePrecompiledHeader" in t.attrib:
                        pch_overrides[fc_name] = _PCH_MAP.get(
                            t.attrib["UsePrecompiledHeader"], "unknown"
                        )

            role = _infer_file_role(raw_rel)
            entry = ProjectFileEntry(
                raw_path=raw_rel,
                resolved_path=rv.resolved,
                role=role,
                filter_name=filter_prefix,
                excluded_configs=excluded_cfgs,
                pch_override=pch_overrides,
                exists_on_disk=(rv.status in ("resolved", "external_authorized")),
                line_number=child.line,
            )
            if role == "source":
                proj.source_files.append(entry)
            elif role == "header":
                proj.header_files.append(entry)
            elif role in ("resource", "def", "manifest", "idl"):
                proj.resource_files.append(entry)
            else:
                proj.resource_files.append(entry)
