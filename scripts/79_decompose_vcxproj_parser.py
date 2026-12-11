"""Wave 18 (Script 79): Decompose discovery/vcxproj_parser.py:parse_vcxproj_file into focused stage helpers.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VCXPROJ_PATH = ROOT / "src" / "hermitcore" / "discovery" / "vcxproj_parser.py"

DECOMPOSED_VCXPROJ_BLOCK = '''_PROJECT_PROP_ATTRS: dict[str, str] = {
    "keyword": "keyword",
    "rootnamespace": "root_namespace",
    "projectname": "name",
}

_CONFIG_PROP_ATTRS: dict[str, str] = {
    "configurationtype": "configuration_type",
    "platformtoolset": "toolset",
    "characterset": "character_set",
    "useofmfc": "use_of_mfc",
    "useofatl": "use_of_atl",
    "targetname": "target_name",
    "targetext": "target_ext",
}

_CL_SCALAR_ATTRS: dict[str, str] = {
    "runtimelibrary": "runtime_library",
    "precompiledheaderfile": "precompiled_header_through",
    "languagestandard": "language_standard",
    "additionaloptions": "additional_compiler_options",
}

_PROJECT_FILE_TAGS: frozenset[str] = frozenset(
    {"clcompile", "clinclude", "resourcecompile", "none", "manifest", "midl"}
)


@dataclass
class _VcxprojAggregates:
    all_inc: list[str] = field(default_factory=list)
    all_lib: list[str] = field(default_factory=list)
    all_pp: list[str] = field(default_factory=list)
    all_lnk: list[str] = field(default_factory=list)
    unresolved_macros: set[str] = field(default_factory=set)


def _append_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def _load_vcxproj_root(
    vcxproj_path: Path,
    proj: Project,
    *,
    max_bytes: int | None,
    fallback_encoding: str,
) -> SafeXmlNode | None:
    try:
        decoded = read_text_safely(vcxproj_path, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    except Exception as exc:
        proj.parse_status = "failed"
        proj.warnings.append(f"Failed to read .vcxproj: {exc}")
        return None

    proj.encoding_used = decoded.encoding_used
    proj.encoding_replaced = decoded.used_replacement

    try:
        root_node = parse_xml_safely(decoded.text, source_label=str(vcxproj_path))
    except UnsafeOrMalformedXmlError as exc:
        proj.parse_status = "failed"
        proj.warnings.append(str(exc))
        return None

    if root_node.tag.lower() != "project":
        proj.parse_status = "failed"
        proj.warnings.append(f"Unexpected root XML element '{root_node.raw_tag}' in .vcxproj")
        return None

    return root_node


def _init_project_configurations(root_node: SafeXmlNode, proj: Project) -> None:
    for ig in root_node.find_children("ItemGroup"):
        for pc in ig.find_children("ProjectConfiguration"):
            inc = pc.attrib.get("Include", "").strip()
            if inc and "|" in inc:
                _append_unique(proj.declared_configurations, inc)
                plat = inc.split("|", 1)[1].strip()
                if plat:
                    _append_unique(proj.platforms, plat)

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


def _collect_imported_props(
    root_node: SafeXmlNode,
    proj_dir: Path,
    base_ctx: MacroContext,
    agg: _VcxprojAggregates,
) -> list[ResolvedValue]:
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
        agg.unresolved_macros.update(rv_imp.unresolved_macros)
    return imported_props


def _resolve_condition_targets(proj: Project, condition: str) -> list[ProjectConfigDetails]:
    cond_target = _extract_cond_pair(condition)
    if cond_target is None:
        return list(proj.configurations.values())
    if cond_target in proj.configurations:
        return [proj.configurations[cond_target]]
    return []


def _cfg_ctx_from_base(vcxproj_path: Path, base_ctx: MacroContext, cd: ProjectConfigDetails) -> MacroContext:
    return _cfg_ctx(
        vcxproj_path,
        base_ctx.solution_path,
        base_ctx.primary_root,
        base_ctx.authorized_roots,
        base_ctx.path_aliases,
        cd,
    )


def _apply_property_groups(
    root_node: SafeXmlNode,
    proj: Project,
    vcxproj_path: Path,
    base_ctx: MacroContext,
    agg: _VcxprojAggregates,
) -> None:
    proj_dir = vcxproj_path.parent
    for pg in root_node.find_children("PropertyGroup"):
        targets = _resolve_condition_targets(proj, pg.attrib.get("Condition", ""))
        for child in pg.children:
            val = child.text
            if not val:
                continue
            ctag = child.tag.lower()
            if ctag == "projectguid":
                proj.project_guid = val.upper()
            elif ctag in _PROJECT_PROP_ATTRS:
                setattr(proj, _PROJECT_PROP_ATTRS[ctag], val)

            for cd in targets:
                if ctag in _CONFIG_PROP_ATTRS:
                    setattr(cd, _CONFIG_PROP_ATTRS[ctag], val)
                elif ctag == "outdir":
                    ctx = _cfg_ctx_from_base(vcxproj_path, base_ctx, cd)
                    cd.output_directory = resolve_filesystem_reference(val, proj_dir, ctx)
                    agg.unresolved_macros.update(cd.output_directory.unresolved_macros)
                elif ctag == "intdir":
                    ctx = _cfg_ctx_from_base(vcxproj_path, base_ctx, cd)
                    cd.intermediate_directory = resolve_filesystem_reference(val, proj_dir, ctx)
                    agg.unresolved_macros.update(cd.intermediate_directory.unresolved_macros)


def _apply_cl_compile_settings(
    cl_node: SafeXmlNode,
    cd: ProjectConfigDetails,
    proj_dir: Path,
    ctx: MacroContext,
    agg: _VcxprojAggregates,
) -> None:
    for n in cl_node.children:
        ntag = n.tag.lower()
        if ntag == "additionalincludedirectories":
            for raw_i in split_vs_list(n.text):
                rv = resolve_filesystem_reference(raw_i, proj_dir, ctx)
                cd.include_directories.append(rv)
                agg.unresolved_macros.update(rv.unresolved_macros)
                _append_unique(agg.all_inc, rv.resolved or rv.raw)
        elif ntag == "preprocessordefinitions":
            for pp in split_vs_list(n.text):
                _append_unique(cd.preprocessor_definitions, pp)
                _append_unique(agg.all_pp, pp)
        elif ntag == "precompiledheader":
            cd.precompiled_header = n.text or "Use"
        elif ntag in _CL_SCALAR_ATTRS:
            setattr(cd, _CL_SCALAR_ATTRS[ntag], n.text)


def _apply_linker_settings(
    lnk_node: SafeXmlNode,
    cd: ProjectConfigDetails,
    proj_dir: Path,
    ctx: MacroContext,
    agg: _VcxprojAggregates,
) -> None:
    for n in lnk_node.children:
        ntag = n.tag.lower()
        if ntag == "additionallibrarydirectories":
            for raw_l in split_vs_list(n.text):
                rv = resolve_filesystem_reference(raw_l, proj_dir, ctx)
                cd.library_directories.append(rv)
                agg.unresolved_macros.update(rv.unresolved_macros)
                _append_unique(agg.all_lib, rv.resolved or rv.raw)
        elif ntag == "additionaldependencies":
            search_dirs = [proj_dir] + [
                Path(r.resolved)
                for r in cd.library_directories
                if r.status in ("resolved", "external_authorized") and r.resolved
            ]
            for raw_d in split_linker_dependencies(n.text):
                rv = _resolve_link_dep(raw_d, search_dirs, ctx)
                cd.link_dependencies.append(rv)
                agg.unresolved_macros.update(rv.unresolved_macros)
                _append_unique(agg.all_lnk, raw_d)
        elif ntag == "targetmachine":
            tm = n.text
            cd.target_machine = "x86" if "X86" in tm.upper() else "x64" if "X64" in tm.upper() else tm
        elif ntag == "delayloaddlls":
            cd.delay_load_dlls.extend(split_vs_list(n.text))
        elif ntag == "outputfile" and n.text:
            cd.output_file = resolve_filesystem_reference(n.text, proj_dir, ctx)


def _apply_item_definition_groups(
    root_node: SafeXmlNode,
    proj: Project,
    vcxproj_path: Path,
    base_ctx: MacroContext,
    imported_props: list[ResolvedValue],
    agg: _VcxprojAggregates,
) -> None:
    proj_dir = vcxproj_path.parent
    for idg in root_node.find_children("ItemDefinitionGroup"):
        targets = _resolve_condition_targets(proj, idg.attrib.get("Condition", ""))
        for cd in targets:
            cd.inherited_property_sheets.extend(imported_props)
            ctx = _cfg_ctx_from_base(vcxproj_path, base_ctx, cd)
            cl_node = idg.find_first("ClCompile")
            if cl_node:
                _apply_cl_compile_settings(cl_node, cd, proj_dir, ctx, agg)
            lnk_node = idg.find_first("Link") or idg.find_first("Lib")
            if lnk_node:
                _apply_linker_settings(lnk_node, cd, proj_dir, ctx, agg)


def _collect_item_group_entries(
    root_node: SafeXmlNode,
    proj: Project,
    proj_dir: Path,
    base_ctx: MacroContext,
) -> None:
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
            elif itag in _PROJECT_FILE_TAGS:
                rv = resolve_filesystem_reference(inc_attr, proj_dir, base_ctx)
                excluded: list[str] = []
                for ex_node in item.find_children("ExcludedFromBuild"):
                    if ex_node.text.lower() == "true":
                        c_pair = _extract_cond_pair(ex_node.attrib.get("Condition", ""))
                        if c_pair:
                            excluded.append(c_pair)
                role = "source" if itag == "clcompile" else "header" if itag == "clinclude" else "resource"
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


def _finalize_project_summaries(proj: Project, agg: _VcxprojAggregates) -> None:
    proj.include_directories = agg.all_inc
    proj.library_directories = agg.all_lib
    proj.preprocessor_definitions = agg.all_pp
    proj.link_dependencies = agg.all_lnk
    proj.unresolved_macros = sorted(agg.unresolved_macros)

    configs = list(proj.configurations.values())
    proj.project_type = _summarize_uniform_or_varies([c.configuration_type for c in configs])
    proj.toolset = _summarize_uniform_or_varies([c.toolset for c in configs])
    proj.runtime_library = _summarize_uniform_or_varies([c.runtime_library for c in configs])
    proj.character_set = _summarize_uniform_or_varies([c.character_set for c in configs])
    proj.use_of_mfc = _summarize_uniform_or_varies([c.use_of_mfc for c in configs])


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

    root_node = _load_vcxproj_root(
        vcxproj_path,
        proj,
        max_bytes=max_bytes,
        fallback_encoding=fallback_encoding,
    )
    if root_node is None:
        return proj

    proj.format_version = root_node.attrib.get("ToolsVersion", "msbuild")
    proj_dir = vcxproj_path.parent
    agg = _VcxprojAggregates()

    _init_project_configurations(root_node, proj)

    base_ctx = MacroContext(
        primary_root=primary_root,
        authorized_roots=authorized_roots,
        path_aliases=path_aliases,
        solution_path=solution_path,
        project_path=vcxproj_path,
    )
    imported_props = _collect_imported_props(root_node, proj_dir, base_ctx, agg)
    _apply_property_groups(root_node, proj, vcxproj_path, base_ctx, agg)
    _apply_item_definition_groups(root_node, proj, vcxproj_path, base_ctx, imported_props, agg)
    _collect_item_group_entries(root_node, proj, proj_dir, base_ctx)
    _finalize_project_summaries(proj, agg)
    return proj
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def decompose_vcxproj_parser() -> bool:
    text = VCXPROJ_PATH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(VCXPROJ_PATH))
    top_funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}

    if "_load_vcxproj_root" in top_funcs and "parse_vcxproj_file" in top_funcs:
        return False

    target = top_funcs.get("parse_vcxproj_file")
    if target is None or target.end_lineno is None:
        raise RuntimeError("Could not locate top-level `parse_vcxproj_file` in vcxproj_parser.py")

    lines = text.splitlines(keepends=True)
    updated = "".join(lines[: target.lineno - 1]) + DECOMPOSED_VCXPROJ_BLOCK + "".join(lines[target.end_lineno :])

    dc_import = "from dataclasses import dataclass, field\n"
    if dc_import not in updated:
        anchor = "import re\n"
        if anchor not in updated:
            raise RuntimeError("Could not locate `import re` anchor in vcxproj_parser.py")
        updated = updated.replace(anchor, f"{anchor}{dc_import}", 1)

    VCXPROJ_PATH.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    changed = decompose_vcxproj_parser()
    validate_python_file(VCXPROJ_PATH)

    if changed:
        print(f"Decomposed and validated: {VCXPROJ_PATH.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). vcxproj_parser.py validated.")


if __name__ == "__main__":
    main()