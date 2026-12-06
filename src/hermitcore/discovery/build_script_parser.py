"""Basic static inventory parsers for CMakeLists.txt, Makefiles, and non-C++ VS project stubs."""

from __future__ import annotations

import re
from pathlib import Path

from hermitcore.discovery.path_resolver import MacroContext, resolve_filesystem_reference
from hermitcore.models.project import Project, ProjectConfigDetails, ProjectReferenceEntry
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import canonical_key, stable_id_from_path

_CMAKE_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)", re.DOTALL)
_MAKE_INC_RE = re.compile(r"-I\s*([^\s\\]+)")
_MAKE_LIB_RE = re.compile(r"(?:-l\s*([^\s\\]+)|([^\s\\]+\.lib)\b)", re.IGNORECASE)


def parse_cmake_file(
    cmake_path: Path,
    primary_root: Path,
    authorized_roots: list[Path],
    path_aliases: dict[str, str],
    max_bytes: int | None = None,
    fallback_encoding: str = "cp1252",
) -> Project:
    """Statically extract targets, subdirectories, include dirs, and link libs from CMakeLists.txt."""
    proj = Project(
        id=stable_id_from_path("cmake", cmake_path),
        path=str(cmake_path),
        canonical_path=canonical_key(cmake_path),
        name=cmake_path.parent.name or "CMakeProject",
        project_format="cmake",
        project_type="CMakeBuild",
        toolset="cmake",
    )
    try:
        decoded = read_text_safely(cmake_path, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    except Exception as exc:
        proj.parse_status = "failed"
        proj.warnings.append(str(exc))
        return proj

    proj.encoding_used = decoded.encoding_used
    clean_lines = [line.split("#", 1)[0] for line in decoded.text.split("\n")]
    stripped_text = "\n".join(clean_lines)
    base_dir = cmake_path.parent
    ctx = MacroContext(
        primary_root=primary_root,
        authorized_roots=authorized_roots,
        path_aliases=path_aliases,
        project_path=cmake_path,
    )

    cmake_min_ver = ""
    detected_cpp_stds: list[str] = []
    detected_c_stds: list[str] = []
    std_sources: list[str] = []
    _STD_FLAG_RE = re.compile(r"(?:[-/]std[:=]|cxx_std_)(?:gnu\+\+|c\+\+)?(98|03|11|14|17|20|23|26|latest)", re.IGNORECASE)
    _C_STD_FLAG_RE = re.compile(r"(?:[-/]std[:=]|c_std_)(?:gnu|iso)?c?(89|90|99|11|17|18|23)", re.IGNORECASE)
    _PROP_CXX_STD_RE = re.compile(r"\bCXX_STANDARD\s+\"?(98|03|11|14|17|20|23|26)\"?", re.IGNORECASE)
    _PROP_C_STD_RE = re.compile(r"\bC_STANDARD\s+\"?(89|90|99|11|17|18|23)\"?", re.IGNORECASE)
    rel_cmake = cmake_path.name
    try:
        rel_cmake = cmake_path.resolve(strict=False).relative_to(primary_root.resolve(strict=False)).as_posix()
    except ValueError:
        pass

    def _add_cpp_std(tok: str, origin: str) -> None:
        if tok not in detected_cpp_stds:
            detected_cpp_stds.append(tok)
            std_sources.append(f"{tok} ({rel_cmake}: {origin})")

    def _add_c_std(tok: str, origin: str) -> None:
        if tok not in detected_c_stds:
            detected_c_stds.append(tok)
            std_sources.append(f"{tok} ({rel_cmake}: {origin})")

    # Scan full stripped text for `cxx_std_XX`, `c_std_XX`, and `CXX_STANDARD` / `C_STANDARD` properties
    # (handles nested generator expressions like `$<$<...>:cxx_std_20>` that break simple `([^)]*)` matching)
    for m_s in _STD_FLAG_RE.finditer(stripped_text):
        _add_cpp_std(f"c++{m_s.group(1).lower()}", m_s.group(0))
    for m_c in _C_STD_FLAG_RE.finditer(stripped_text):
        if "cxx" not in m_c.group(0).lower() and "++" not in m_c.group(0):
            _add_c_std(f"c{m_c.group(1).lower()}", m_c.group(0))
    for m_p in _PROP_CXX_STD_RE.finditer(stripped_text):
        _add_cpp_std(f"c++{m_p.group(1)}", f"CXX_STANDARD {m_p.group(1)}")
    for m_cp in _PROP_C_STD_RE.finditer(stripped_text):
        _add_c_std(f"c{m_cp.group(1)}", f"C_STANDARD {m_cp.group(1)}")

    for match in _CMAKE_CALL_RE.finditer(stripped_text):
        cmd = match.group(1).lower()
        args = [t.strip('"') for t in match.group(2).split() if t.strip()]
        if not args:
            continue
        if cmd == "cmake_minimum_required":
            for idx_a, tok in enumerate(args):
                if tok.upper() == "VERSION" and idx_a + 1 < len(args):
                    cmake_min_ver = args[idx_a + 1]
                    break
        elif cmd == "project":
            proj.name = args[0]
        elif cmd == "set" and len(args) >= 2:
            var = args[0].upper()
            val = args[1]
            if var == "CMAKE_CXX_STANDARD" and val.isdigit():
                _add_cpp_std(f"c++{val}", f"CMAKE_CXX_STANDARD={val}")
            elif var == "CMAKE_C_STANDARD" and val.isdigit():
                _add_c_std(f"c{val}", f"CMAKE_C_STANDARD={val}")
        elif cmd in ("target_compile_features", "target_compile_options", "add_compile_options"):
            joined = " ".join(args)
            for m_s in _STD_FLAG_RE.finditer(joined):
                _add_cpp_std(f"c++{m_s.group(1).lower()}", m_s.group(0))
            for m_c in _C_STD_FLAG_RE.finditer(joined):
                if "cxx" not in m_c.group(0).lower() and "++" not in m_c.group(0):
                    _add_c_std(f"c{m_c.group(1).lower()}", m_c.group(0))
        elif cmd == "add_executable":
            proj.project_type = "Application"
        elif cmd == "add_library":
            proj.project_type = "DynamicLibrary" if "SHARED" in args else "StaticLibrary"
        elif cmd == "add_subdirectory":
            sub_cm = base_dir / args[0] / "CMakeLists.txt"
            rv = resolve_filesystem_reference(str(sub_cm), base_dir, ctx)
            proj.project_references.append(
                ProjectReferenceEntry(
                    raw_path=args[0],
                    resolved_path=rv.resolved,
                    resolution_status=rv.status,
                )
            )
        elif cmd in ("include_directories", "target_include_directories"):
            for tok in args:
                if tok in ("PUBLIC", "PRIVATE", "INTERFACE", "BEFORE", "AFTER", "SYSTEM"):
                    continue
                if "$" not in tok:
                    rv = resolve_filesystem_reference(tok, base_dir, ctx)
                    val = rv.resolved or tok
                    if val not in proj.include_directories:
                        proj.include_directories.append(val)
        elif cmd == "target_link_libraries":
            for tok in args[1:]:
                if tok in ("PUBLIC", "PRIVATE", "INTERFACE", "debug", "optimized", "general"):
                    continue
                if tok not in proj.link_dependencies:
                    proj.link_dependencies.append(tok)
        elif cmd == "find_package":
            ver_part = ""
            if len(args) >= 2 and re.match(r"^\d+(?:\.\d+)*$", args[1]):
                ver_part = f" {args[1]}"
            pkg_dep = f"cmake_package:{args[0]}{ver_part}"
            if pkg_dep not in proj.link_dependencies:
                proj.link_dependencies.append(pkg_dep)

    if cmake_min_ver:
        proj.format_version = f"CMake >= {cmake_min_ver}"
    lang_std = ", ".join(detected_cpp_stds + detected_c_stds) if (detected_cpp_stds or detected_c_stds) else ""
    proj.declared_configurations = ["CMakeDefault"]
    proj.configurations["CMakeDefault"] = ProjectConfigDetails(
        name="CMakeDefault",
        configuration="Default",
        platform="cmake",
        configuration_type=proj.project_type,
        toolset="cmake",
        language_standard=lang_std or "default_legacy",
        raw_properties=(
            {"language_standard_sources": "; ".join(std_sources[:6])}
            if std_sources
            else {}
        ),
    )
    return proj


def parse_makefile_basic(
    makefile_path: Path,
    max_bytes: int | None = None,
    fallback_encoding: str = "cp1252",
) -> Project:
    """Statically catalog a Makefile/.mak without executing make/nmake."""
    proj = Project(
        id=stable_id_from_path("make", makefile_path),
        path=str(makefile_path),
        canonical_path=canonical_key(makefile_path),
        name=makefile_path.stem if makefile_path.suffix else f"Makefile_{makefile_path.parent.name}",
        project_format="makefile",
        project_type="Makefile",
        toolset="nmake/make",
    )
    try:
        decoded = read_text_safely(makefile_path, max_bytes=max_bytes, fallback_encoding=fallback_encoding)
    except Exception as exc:
        proj.parse_status = "failed"
        proj.warnings.append(str(exc))
        return proj

    proj.encoding_used = decoded.encoding_used
    for m in _MAKE_INC_RE.finditer(decoded.text):
        inc = m.group(1).strip('"')
        if inc not in proj.include_directories:
            proj.include_directories.append(inc)
    for m in _MAKE_LIB_RE.finditer(decoded.text):
        lib = (m.group(1) or m.group(2) or "").strip('"')
        if lib and lib not in proj.link_dependencies:
            proj.link_dependencies.append(lib)
    proj.declared_configurations = ["Makefile"]
    return proj


def create_non_cpp_project_stub(proj_path: Path) -> Project:
    """Register .csproj / .dsp / non-C++ project in the global inventory as unsupported/out-of-scope."""
    ext = proj_path.suffix.lower().lstrip(".") or "other"
    return Project(
        id=stable_id_from_path("proj", proj_path),
        path=str(proj_path),
        canonical_path=canonical_key(proj_path),
        name=proj_path.stem,
        project_format=ext,
        project_type="NonCpp" if ext in ("csproj", "vbproj") else "LegacyUnsupported",
        parse_status="unsupported",
        warnings=[
            f"Project format '.{ext}' cataloged in inventory but outside C++ .vcproj/.vcxproj deep analyzer scope."
        ],
    )
