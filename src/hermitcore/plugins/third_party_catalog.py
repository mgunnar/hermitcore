"""Generic third-party library and legacy runtime cataloger (decoupled from Codejock plugin)."""

from __future__ import annotations

from pathlib import Path

from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import AuditResult, ThirdPartyDependency
from hermitcore.plugins.codejock.plugin import TOOLKITPRO_LIB_RE
from hermitcore.plugins.qt.plugin import _match_qt_lib, load_qt_knowledge


def catalog_other_third_party_deps(
    context: AnalysisContext,
    standard_os_libs: frozenset[str],
    legacy_runtime_dlls: set[str],
) -> None:
    """Catalog remaining non-OS, non-workspace, non-plugin-owned third-party dependencies."""
    result: AuditResult = context.result
    bins_by_name = {b.name.lower(): b for b in result.binaries}
    ws_stems = {p.name.lower() for p in result.projects}
    qt_modules = load_qt_knowledge().get("qt_modules", {})
    deps_map: dict[str, ThirdPartyDependency] = {}

    for proj in result.projects:
        for dep in proj.link_dependencies:
            raw_dep = str(dep or "").strip()
            if (
                not raw_dep
                or raw_dep.startswith(("-", "$", "/", "@"))
                or "$<" in raw_dep
                or "${" in raw_dep
            ):
                continue
            dname = Path(raw_dep.replace("\\", "/")).name
            dl = dname.lower()
            if (
                not dname
                or dname.startswith(("-", "$"))
                or dl in standard_os_libs
                or dl.startswith("boost_")
                or dl.startswith("libboost_")
                or TOOLKITPRO_LIB_RE.match(dname)
                or _match_qt_lib(dname, qt_modules) is not None
                or Path(dl).stem in ws_stems
                or raw_dep.startswith("cmake_package:")
            ):
                continue
            b_art = bins_by_name.get(dl)
            arch = b_art.architecture if b_art else "unknown"
            res_stat = "resolved" if b_art else "unresolved"
            b_paths = [b_art.path] if b_art else []
            entry = deps_map.setdefault(
                dl,
                ThirdPartyDependency(
                    name=dname,
                    kind="link_library",
                    architecture=arch,
                    resolution_status=res_stat,
                    paths=b_paths,
                ),
            )
            if proj.name not in entry.consumers:
                entry.consumers.append(proj.name)

    for b in result.binaries:
        for dll in (*b.imported_dlls, *b.delay_loaded_dlls):
            dl = dll.lower()
            if dl in legacy_runtime_dlls:
                entry = deps_map.setdefault(
                    dl,
                    ThirdPartyDependency(
                        name=dll,
                        kind="legacy_msvc_runtime_dll",
                        version="VC80 (VS2005)",
                        version_source="pe_import_table",
                        architecture=b.architecture,
                        resolution_status="external_redist",
                    ),
                )
                if b.name not in entry.consumers:
                    entry.consumers.append(b.name)

    result.third_party_dependencies = sorted(deps_map.values(), key=lambda x: x.name.lower())
