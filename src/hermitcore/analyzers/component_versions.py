"""Strict Component Version Extractor & Offline Vulnerability Intelligence Analyzer (Phase 2+).

Strictly read-only and 100% offline. Extracts observed third-party library versions with exact
file/line evidence across 35+ C/C++ libraries and build manifests, separating:
  - `confirmed`: exact version from official version header macros, `vcpkg.json` overrides,
    `conanfile.txt`/`conanfile.py` pinned requirements, `pkg-config` (`*.pc`), CMake
    `find_package(... <ver> EXACT)`, or CMake `FetchContent_Declare(... GIT_TAG <semver>)`.
  - `minimum_constraint_only`: CMake `find_package(Pkg 1.74 REQUIRED)` or `vcpkg.json` `version>=`.
  - `unconfirmed`: dependency detected without exact version evidence.

NEVER declares a CVE applicable without `evidence_status == "confirmed"` (strict Evidence Gate).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.knowledge.vuln_intel import (
    DetectedComponentVersion,
    match_component_vulnerabilities,
    normalize_component_name,
)
from hermitcore.models.audit import ComponentSection
from hermitcore.util.safe_paths import anonymize_path_str


def _read_text_safely(path: Path, max_bytes: int = 2 * 1024 * 1024) -> str:
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return ""
        raw = path.read_bytes()
    except OSError:
        return ""
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


# Single-macro version header extractors:
# (component_display, component_norm, filename_matches, optional_path_hint, regex_patterns)
_HEADER_EXTRACTORS: tuple[tuple[str, str, tuple[str, ...], str, tuple[re.Pattern[str], ...]], ...] = (
    (
        "zlib",
        "zlib",
        ("zlib.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+ZLIB_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+[^"\s]*)"', re.MULTILINE),),
    ),
    (
        "LibreSSL",
        "libressl",
        ("opensslv.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBRESSL_VERSION_TEXT[ \t]+"LibreSSL[ \t]+([0-9]+(?:\.[0-9]+)+)', re.MULTILINE),),
    ),
    (
        "OpenSSL",
        "openssl",
        ("opensslv.h",),
        "",
        (
            re.compile(r'^[ \t]*#[ \t]*define[ \t]+OPENSSL_VERSION_STR[ \t]+"([0-9]+(?:\.[0-9]+)+[a-z]?)"', re.MULTILINE),
            re.compile(r'^[ \t]*#[ \t]*define[ \t]+OPENSSL_VERSION_TEXT[ \t]+"OpenSSL[ \t]+([0-9]+(?:\.[0-9]+)+[a-z]?)', re.MULTILINE),
        ),
    ),
    (
        "mbedTLS",
        "mbedtls",
        ("build_info.h", "version.h"),
        "mbedtls",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+MBEDTLS_VERSION_STRING[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "wolfSSL",
        "wolfssl",
        ("version.h",),
        "wolfssl",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBWOLFSSL_VERSION_STRING[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "Boost",
        "boost",
        ("version.hpp",),
        "boost",
        (
            re.compile(r'^[ \t]*#[ \t]*define[ \t]+BOOST_LIB_VERSION[ \t]+"(\d+_\d+(?:_\d+)?)"', re.MULTILINE),
            re.compile(r"^[ \t]*#[ \t]*define[ \t]+BOOST_VERSION[ \t]+(\d{6})\b", re.MULTILINE),
        ),
    ),
    (
        "SQLite",
        "sqlite",
        ("sqlite3.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+SQLITE_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "libcurl",
        "curl",
        ("curlver.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBCURL_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "libpng",
        "libpng",
        ("png.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+PNG_LIBPNG_VER_STRING[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "libxml2",
        "libxml2",
        ("xmlversion.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBXML_DOTTED_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "Qt",
        "qt",
        ("qglobal.h", "qconfig.h"),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+QT_VERSION_STR[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "libtorrent",
        "libtorrent",
        ("version.hpp",),
        "libtorrent",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBTORRENT_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+[^"\s]*)"', re.MULTILINE),),
    ),
    (
        "libjpeg-turbo",
        "libjpeg-turbo",
        ("jconfig.h", "jpeglib.h"),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBJPEG_TURBO_VERSION[ \t]+"?([0-9]+(?:\.[0-9]+)+)"?', re.MULTILINE),),
    ),
    (
        "libtiff",
        "libtiff",
        ("tiffvers.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+TIFFLIB_VERSION_STR[ \t]+"LIBTIFF,[ \t]+Version[ \t]+([0-9]+(?:\.[0-9]+)+)', re.MULTILINE),),
    ),
    (
        "bzip2",
        "bzip2",
        ("bzlib_private.h", "bzlib.h"),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+BZ_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)', re.MULTILINE),),
    ),
    (
        "RapidJSON",
        "rapidjson",
        ("rapidjson.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+RAPIDJSON_VERSION_STRING[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "fmt",
        "fmt",
        ("core.h", "base.h"),
        "fmt",
        (re.compile(r"^[ \t]*#[ \t]*define[ \t]+FMT_VERSION[ \t]+(\d{5,6})\b", re.MULTILINE),),
    ),
    (
        "Protobuf",
        "protobuf",
        ("port_def.inc", "common.h"),
        "protobuf",
        (re.compile(r"^[ \t]*#[ \t]*define[ \t]+GOOGLE_PROTOBUF_VERSION[ \t]+(\d{7})\b", re.MULTILINE),),
    ),
    (
        "ICU",
        "icu",
        ("uvernum.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+U_ICU_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "c-ares",
        "c-ares",
        ("ares_version.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+ARES_VERSION_STR[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "nghttp2",
        "nghttp2",
        ("nghttp2ver.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+NGHTTP2_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "OpenCV",
        "opencv",
        ("version.hpp", "cvver.h"),
        "opencv",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+CV_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "wxWidgets",
        "wxwidgets",
        ("version.h",),
        "wx",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+wxVERSION_NUM_DOT_STRING[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "FFmpeg",
        "ffmpeg",
        ("ffversion.h",),
        "",
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+FFMPEG_VERSION[ \t]+"n?([0-9]+(?:\.[0-9]+)+)', re.MULTILINE),),
    ),
    (
        "POCO",
        "poco",
        ("version.h",),
        "poco",
        (re.compile(r"^[ \t]*#[ \t]*define[ \t]+POCO_VERSION[ \t]+0x([0-9A-Fa-f]{8})\b", re.MULTILINE),),
    ),
)

# Triplet-macro version header extractors:
# (component_display, component_norm, filename_matches, optional_path_hint, major_macro, minor_macro, patch_macro)
_TRIPLET_HEADER_EXTRACTORS: tuple[tuple[str, str, tuple[str, ...], str, str, str, str], ...] = (
    ("zstd", "zstd", ("zstd.h",), "", "ZSTD_VERSION_MAJOR", "ZSTD_VERSION_MINOR", "ZSTD_VERSION_RELEASE"),
    ("lz4", "lz4", ("lz4.h",), "", "LZ4_VERSION_MAJOR", "LZ4_VERSION_MINOR", "LZ4_VERSION_RELEASE"),
    ("xz", "xz", ("version.h",), "lzma", "LZMA_VERSION_MAJOR", "LZMA_VERSION_MINOR", "LZMA_VERSION_PATCH"),
    ("Expat", "expat", ("expat.h",), "", "XML_MAJOR_VERSION", "XML_MINOR_VERSION", "XML_MICRO_VERSION"),
    ("nlohmann/json", "nlohmann_json", ("json.hpp",), "", "NLOHMANN_JSON_VERSION_MAJOR", "NLOHMANN_JSON_VERSION_MINOR", "NLOHMANN_JSON_VERSION_PATCH"),
    ("spdlog", "spdlog", ("version.h",), "spdlog", "SPDLOG_VER_MAJOR", "SPDLOG_VER_MINOR", "SPDLOG_VER_PATCH"),
    ("PCRE2", "pcre2", ("pcre2.h",), "", "PCRE2_MAJOR", "PCRE2_MINOR", ""),
    ("SDL", "sdl2", ("sdl_version.h",), "", "SDL_MAJOR_VERSION", "SDL_MINOR_VERSION", "SDL_PATCHLEVEL"),
    ("Eigen", "eigen", ("macros.h",), "eigen", "EIGEN_WORLD_VERSION", "EIGEN_MAJOR_VERSION", "EIGEN_MINOR_VERSION"),
    ("Codejock ToolkitPro", "codejock", ("xtpversion.h", "xttoolkitproversion.h"), "", "_XTPLIB_VERSION_MAJOR", "_XTPLIB_VERSION_MINOR", "_XTPLIB_VERSION_REVISION"),
)

_CMAKE_FIND_PKG_RE = re.compile(
    r"^[ \t]*find_package[ \t]*\([ \t]*([A-Za-z0-9_+-]+)(?:[ \t]+([0-9]+(?:\.[0-9]+)+))?([^\)]*)\)",
    re.MULTILINE | re.IGNORECASE,
)
_CMAKE_FETCHCONTENT_RE = re.compile(
    r"FetchContent_Declare[ \t]*\([ \t]*([A-Za-z0-9_+-]+)(.*?)\)",
    re.DOTALL | re.IGNORECASE,
)
_CMAKE_GIT_TAG_RE = re.compile(
    r"\bGIT_TAG[ \t]+(?:v|rel-|release-|boost-)?([0-9]+(?:\.[0-9]+)+[a-z]?)\b",
    re.IGNORECASE,
)
_CONAN_REQ_RE = re.compile(r"^[ \t]*([A-Za-z0-9_+-]+)/([0-9]+(?:\.[0-9]+)+[a-z]?)(?:@|\s|$)", re.MULTILINE)
_CONAN_PY_REQ_RE = re.compile(r"""["']([A-Za-z0-9_+-]+)/([0-9]+(?:\.[0-9]+)+[a-z]?)(?:@[^"']*)?["']""")
_PC_NAME_RE = re.compile(r"^[ \t]*Name[ \t]*:[ \t]*([^\r\n]+)", re.MULTILINE)
_PC_VER_RE = re.compile(r"^[ \t]*Version[ \t]*:[ \t]*v?([0-9]+(?:\.[0-9]+)+[a-z]?)", re.MULTILINE)


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _decode_encoded_version(comp_norm: str, raw: str) -> str:
    if comp_norm == "boost":
        if "_" in raw:
            parts = raw.split("_")
            return ".".join(parts + ["0"] if len(parts) == 2 else parts)
        if raw.isdigit() and len(raw) == 6:
            val = int(raw)
            return f"{val // 100000}.{(val // 100) % 1000}.{val % 100}"
    elif comp_norm == "fmt" and raw.isdigit() and len(raw) >= 5:
        val = int(raw)
        return f"{val // 10000}.{(val // 100) % 100}.{val % 100}"
    elif comp_norm == "protobuf" and raw.isdigit() and len(raw) == 7:
        val = int(raw)
        return f"{val // 1000000}.{(val // 1000) % 1000}.{val % 1000}"
    elif comp_norm == "poco" and len(raw) == 8:
        try:
            major = int(raw[0:2], 16)
            minor = int(raw[2:4], 16)
            patch = int(raw[4:6], 16)
            return f"{major}.{minor}.{patch}"
        except ValueError:
            return raw
    return raw


def _extract_macro_int(text: str, macro_name: str) -> tuple[str, int] | None:
    if not macro_name:
        return None
    m = re.search(rf"^[ \t]*#[ \t]*define[ \t]+{re.escape(macro_name)}[ \t]+(\d+)\b", text, re.MULTILINE)
    if not m:
        return None
    return (m.group(1), _line_number_at(text, m.start()))


def _display_path(path: Path, root: Path, anonymize: bool) -> str:
    if anonymize:
        return anonymize_path_str(str(path), root, True)
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def extract_component_versions_from_workspace(
    root: Path,
    *,
    discovered_paths: list[Path],
    anonymize_paths: bool = False,
) -> list[DetectedComponentVersion]:
    """Read-only extraction of observed component versions and unconfirmed component signals."""
    found_by_comp: dict[str, DetectedComponentVersion] = {}
    priority = {"confirmed": 3, "minimum_constraint_only": 2, "unconfirmed": 1}

    def _record(entry: DetectedComponentVersion) -> None:
        if not entry.component_norm:
            return
        prev = found_by_comp.get(entry.component_norm)
        if prev is None or priority.get(entry.evidence_status, 0) > priority.get(prev.evidence_status, 0):
            found_by_comp[entry.component_norm] = entry

    cand_paths: list[Path] = list(discovered_paths)
    for manifest_name in ("vcpkg.json", "conanfile.txt", "conanfile.py", "CMakeLists.txt"):
        p = root / manifest_name
        if p.is_file() and p not in cand_paths:
            cand_paths.append(p)

    seen_files: set[Path] = set()
    for fpath in cand_paths:
        if fpath in seen_files or not fpath.is_file():
            continue
        seen_files.add(fpath)
        fname = fpath.name
        fname_low = fname.lower()
        path_low = fpath.as_posix().lower()
        disp = _display_path(fpath, root, anonymize_paths)

        # 1. vcpkg.json (exact overrides & version-string)
        if fname_low == "vcpkg.json":
            txt = _read_text_safely(fpath)
            if not txt:
                continue
            try:
                vdata = json.loads(txt)
            except Exception:
                continue
            if isinstance(vdata, dict):
                for ov in vdata.get("overrides") or []:
                    if not isinstance(ov, dict):
                        continue
                    cname = str(ov.get("name") or "").strip()
                    cver = str(ov.get("version") or ov.get("version-string") or ov.get("version-semver") or "").strip()
                    cnorm = normalize_component_name(cname)
                    if cnorm and cver:
                        _record(
                            DetectedComponentVersion(
                                component=cname,
                                component_norm=cnorm,
                                version=cver,
                                evidence_status="confirmed",
                                source_kind="vcpkg_manifest",
                                file_path=disp,
                                line=1,
                                evidence_snippet=f'vcpkg.json override: "{cname}": "{cver}"',
                                reason="Versão exata fixada em `vcpkg.json` (`overrides`).",
                            )
                        )
                for dep in vdata.get("dependencies") or []:
                    if isinstance(dep, str) and dep.strip():
                        cname = dep.strip()
                        _record(
                            DetectedComponentVersion(
                                component=cname,
                                component_norm=normalize_component_name(cname),
                                version="",
                                evidence_status="unconfirmed",
                                source_kind="vcpkg_manifest",
                                file_path=disp,
                                line=1,
                                evidence_snippet=f'vcpkg.json dependency: "{cname}" (sem versão fixada)',
                                reason="Dependência listada em `vcpkg.json` sem override de versão exata.",
                            )
                        )
                    elif isinstance(dep, dict):
                        cname = str(dep.get("name") or "").strip()
                        min_ver = str(dep.get("version>=") or "").strip()
                        if cname:
                            _record(
                                DetectedComponentVersion(
                                    component=cname,
                                    component_norm=normalize_component_name(cname),
                                    version=min_ver,
                                    evidence_status="minimum_constraint_only" if min_ver else "unconfirmed",
                                    source_kind="vcpkg_manifest",
                                    file_path=disp,
                                    line=1,
                                    evidence_snippet=f'vcpkg.json dependency: "{cname}"' + (f' version>="{min_ver}"' if min_ver else ""),
                                    reason=(
                                        "Apenas piso mínimo `version>=` em `vcpkg.json` (versão efetiva depende do baseline/lock)."
                                        if min_ver
                                        else "Dependência sem versão fixada em `vcpkg.json`."
                                    ),
                                )
                            )
            continue

        # 2. conanfile.txt / conanfile.py (pinned package/version)
        if fname_low in ("conanfile.txt", "conanfile.py"):
            txt = _read_text_safely(fpath)
            if not txt:
                continue
            pat = _CONAN_REQ_RE if fname_low == "conanfile.txt" else _CONAN_PY_REQ_RE
            for m in pat.finditer(txt):
                cname, cver = m.group(1), m.group(2)
                cnorm = normalize_component_name(cname)
                if cnorm:
                    _record(
                        DetectedComponentVersion(
                            component=cname,
                            component_norm=cnorm,
                            version=cver,
                            evidence_status="confirmed",
                            source_kind="conan_manifest",
                            file_path=disp,
                            line=_line_number_at(txt, m.start()),
                            evidence_snippet=m.group(0).strip(),
                            reason=f"Versão fixada em `{fname}`.",
                        )
                    )
            continue

        # 3. pkg-config (*.pc)
        if fname_low.endswith(".pc"):
            txt = _read_text_safely(fpath)
            if txt:
                mn = _PC_NAME_RE.search(txt)
                mv = _PC_VER_RE.search(txt)
                if mn and mv:
                    cname = mn.group(1).strip()
                    cver = mv.group(1).strip()
                    cnorm = normalize_component_name(cname)
                    if cnorm:
                        _record(
                            DetectedComponentVersion(
                                component=cname,
                                component_norm=cnorm,
                                version=cver,
                                evidence_status="confirmed",
                                source_kind="pkg_config",
                                file_path=disp,
                                line=_line_number_at(txt, mv.start()),
                                evidence_snippet=f"{cname}: Version: {cver}",
                                reason=f"Versão declarada no descritor pkg-config `{fname}`.",
                            )
                        )
            continue

        # 4. CMakeLists.txt / *.cmake (`find_package` + `FetchContent_Declare`)
        if fname_low == "cmakelists.txt" or fname_low.endswith(".cmake"):
            txt = _read_text_safely(fpath)
            if not txt:
                continue
            for m in _CMAKE_FIND_PKG_RE.finditer(txt):
                cname = (m.group(1) or "").strip()
                cver = (m.group(2) or "").strip()
                rest = (m.group(3) or "").upper()
                cnorm = normalize_component_name(cname)
                if not cnorm or cnorm in ("threads", "pkgconfig", "doxygen", "git", "python", "python3"):
                    continue
                is_exact = bool(cver and re.search(r"\bEXACT\b", rest))
                if is_exact:
                    status = "confirmed"
                    skind = "cmake_exact"
                    reason = "Versão exata declarada via `find_package(... EXACT)`."
                elif cver:
                    status = "minimum_constraint_only"
                    skind = "cmake_min"
                    reason = "CMake `find_package` declara apenas versão mínima (não confirma a versão efetivamente linkada)."
                else:
                    status = "unconfirmed"
                    skind = "cmake_find_package"
                    reason = "CMake `find_package` sem versão declarada — Evidence Gate bloqueia atribuição de CVE."
                _record(
                    DetectedComponentVersion(
                        component=cname,
                        component_norm=cnorm,
                        version=cver,
                        evidence_status=status,
                        source_kind=skind,
                        file_path=disp,
                        line=_line_number_at(txt, m.start()),
                        evidence_snippet=m.group(0).strip()[:160],
                        reason=reason,
                    )
                )
            for fm in _CMAKE_FETCHCONTENT_RE.finditer(txt):
                cname = (fm.group(1) or "").strip()
                body = fm.group(2) or ""
                cnorm = normalize_component_name(cname)
                if not cnorm:
                    continue
                tm = _CMAKE_GIT_TAG_RE.search(body)
                if tm:
                    cver = tm.group(1).strip()
                    _record(
                        DetectedComponentVersion(
                            component=cname,
                            component_norm=cnorm,
                            version=cver,
                            evidence_status="confirmed",
                            source_kind="cmake_fetchcontent",
                            file_path=disp,
                            line=_line_number_at(txt, fm.start()),
                            evidence_snippet=f"FetchContent_Declare({cname} ... GIT_TAG {cver})",
                            reason="Tag semântica fixada em `FetchContent_Declare(... GIT_TAG ...)`.",
                        )
                    )
            continue

        # 5. Single-macro version headers (25+ libraries)
        txt_cache: str | None = None
        for comp_disp, comp_norm, fnames, path_hint, pats in _HEADER_EXTRACTORS:
            if fname_low not in fnames:
                continue
            if path_hint and path_hint not in path_low:
                continue
            if txt_cache is None:
                txt_cache = _read_text_safely(fpath)
            if not txt_cache:
                break
            for pat in pats:
                m = pat.search(txt_cache)
                if m:
                    raw_ver = m.group(1).strip()
                    ver = _decode_encoded_version(comp_norm, raw_ver)
                    _record(
                        DetectedComponentVersion(
                            component=comp_disp,
                            component_norm=comp_norm,
                            version=ver,
                            evidence_status="confirmed",
                            source_kind="version_header",
                            file_path=disp,
                            line=_line_number_at(txt_cache, m.start()),
                            evidence_snippet=m.group(0).strip()[:160],
                            reason=f"Macro oficial de versão observada diretamente no header `{fname}`.",
                        )
                    )
                    break

        # 6. Triplet-macro version headers (zstd, lz4, xz, expat, nlohmann/json, spdlog, pcre2, sdl, eigen, codejock)
        for comp_disp, comp_norm, fnames, path_hint, m_maj, m_min, m_pat in _TRIPLET_HEADER_EXTRACTORS:
            if fname_low not in fnames:
                continue
            if path_hint and path_hint not in path_low:
                continue
            if txt_cache is None:
                txt_cache = _read_text_safely(fpath)
            if not txt_cache:
                break
            maj = _extract_macro_int(txt_cache, m_maj)
            mino = _extract_macro_int(txt_cache, m_min)
            if maj and mino:
                pat_val = _extract_macro_int(txt_cache, m_pat) if m_pat else None
                ver = f"{maj[0]}.{mino[0]}.{pat_val[0]}" if pat_val else f"{maj[0]}.{mino[0]}"
                eff_norm = "sdl3" if (comp_norm == "sdl2" and maj[0] == "3") else comp_norm
                eff_disp = "SDL3" if eff_norm == "sdl3" else ("SDL2" if comp_norm == "sdl2" else comp_disp)
                _record(
                    DetectedComponentVersion(
                        component=eff_disp,
                        component_norm=eff_norm,
                        version=ver,
                        evidence_status="confirmed",
                        source_kind="version_header",
                        file_path=disp,
                        line=maj[1],
                        evidence_snippet=f"{m_maj}={maj[0]}, {m_min}={mino[0]}" + (f", {m_pat}={pat_val[0]}" if pat_val else ""),
                        reason=f"Macros oficiais MAJOR/MINOR/PATCH observadas diretamente no header `{fname}`.",
                    )
                )

    return sorted(found_by_comp.values(), key=lambda c: (0 if c.evidence_status == "confirmed" else 1, c.component.lower()))


def run_component_version_and_vuln_intel_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
) -> None:
    """Run strict component version extraction + offline SHA-256 SQLite vulnerability matching."""
    discovered_paths: list[Path] = []
    for df in context.result.discovered_files:
        rel = getattr(df, "relative_path", "") or ""
        if rel:
            p = context.root / rel
            if p.is_file():
                discovered_paths.append(p)
                continue
        raw_p = getattr(df, "path", "") or ""
        if raw_p and not raw_p.startswith("<ROOT>"):
            p = Path(raw_p)
            if p.is_file():
                discovered_paths.append(p)

    detected = extract_component_versions_from_workspace(
        context.root,
        discovered_paths=discovered_paths,
        anonymize_paths=context.config.anonymize_paths,
    )

    known_norms = {c.component_norm for c in detected}
    for tp in context.result.third_party_dependencies or []:
        cname = str(getattr(tp, "name", "") or "").strip()
        if not cname or cname.startswith(("-", "$", "/", "@")) or "$<" in cname or "${" in cname:
            continue
        cnorm = normalize_component_name(cname)
        if cnorm and cnorm not in known_norms:
            known_norms.add(cnorm)
            detected.append(
                DetectedComponentVersion(
                    component=cname,
                    component_norm=cnorm,
                    version="",
                    evidence_status="unconfirmed",
                    source_kind="third_party_signal",
                    file_path="",
                    line=0,
                    evidence_snippet=f"Dependência detectada ({getattr(tp, 'kind', 'third_party')}) sem versão observada",
                    reason="Dependência detectada no projeto sem versão confirmada — Evidence Gate impede declarar CVE.",
                )
            )

    vuln_db_dir = getattr(context.config, "vuln_db_dir", "") or None
    db_status, matches, skipped = match_component_vulnerabilities(detected, vuln_db_dir=vuln_db_dir)

    confirmed = [c for c in detected if c.evidence_status == "confirmed"]
    kev_matches = [m for m in matches if m.in_cisa_kev]

    facts: list[str] = []
    if confirmed:
        facts.append(
            f"Componentes com versão exata confirmada ({len(confirmed)}): "
            + ", ".join(f"{c.component} {c.version} ({c.source_kind})" for c in confirmed[:12])
            + "."
        )
    else:
        facts.append("Nenhum componente de terceiros teve versão exata confirmada por header/manifesto fixado.")

    if skipped:
        facts.append(
            f"Evidence Gate — {len(skipped)} componente(s) sem versão exata confirmada "
            "(nenhuma CVE declarada para evitar falsos positivos): "
            + ", ".join(f"{c.component} [{c.evidence_status}]" for c in skipped[:12])
            + "."
        )

    if db_status.available and db_status.integrity_ok:
        facts.append(
            f"Base offline `vuln_intel.sqlite` v{db_status.bundle_version} verificada (SHA-256 OK, "
            f"snapshot {db_status.fetched_at or 'n/d'}, {db_status.vulnerabilities_count} registros OSV / "
            f"{db_status.kev_enriched_count} CISA KEV)."
        )
        facts.append(
            f"Vulnerabilidades publicadas correspondentes (ontologia `published_vulnerability`): "
            f"{len(matches)} correspondência(s) ({len(kev_matches)} em CISA KEV)."
        )
    elif db_status.available and not db_status.integrity_ok:
        facts.append("Base offline `vuln_intel.sqlite` rejeitada por falha de integridade SHA-256 — consulta bloqueada.")
    else:
        facts.append(
            "Base offline `vuln_intel.sqlite` não configurada neste ambiente "
            "(gere offline/sob demanda via `py -3.11 -m tools.ref_sync build -o ~/.hermitcore/vuln_intel --preset cpp-core --fetch-kev`)."
        )

    recs: list[str] = []
    if kev_matches:
        recs.append(
            "Priorizar imediatamente a atualização dos componentes listados no catálogo **CISA KEV** "
            "(vulnerabilidades com exploração ativa conhecida) após confirmar ausência de backport de vendor."
        )
    if matches:
        recs.append(
            "Validar se cada versão reportada recebe patches/backports do vendor ou distro antes de concluir "
            "exposição em produção; atualizar para a versão `fixed` indicada."
        )
    if skipped and not confirmed:
        recs.append(
            "Para habilitar auditoria offline de CVEs com segurança, fixar versões explícitas em `vcpkg.json` "
            "(`overrides`), `conanfile.txt`, `FetchContent_Declare(... GIT_TAG ...)` ou preservar os headers oficiais de versão."
        )

    undetermined: list[str] = []
    for sk in skipped[:15]:
        undetermined.append(f"`{sk.component}` ({sk.evidence_status}): {sk.reason}")
    if not db_status.available:
        undetermined.append("Correspondência com OSV/CISA KEV não avaliada porque `vuln_intel.sqlite` ainda não foi provisionado.")
    elif not db_status.integrity_ok:
        undetermined.extend(db_status.errors)

    tables: list[dict[str, Any]] = []
    if matches:
        tables.append(
            {
                "title": "Vulnerabilidades Publicadas Correspondentes (OSV / CISA KEV / CVSS)",
                "headers": ["CVE / OSV", "Componente", "Versão", "CVSS", "CISA KEV", "Corrigido em"],
                "rows": [
                    [
                        m.cve_id or m.vuln_id,
                        m.component,
                        m.detected_version,
                        f"{m.cvss_score} ({m.severity})" if m.cvss_score is not None else m.severity,
                        f"SIM ({m.kev_date_added})" if m.in_cisa_kev else "Não",
                        m.fixed_version or m.affected_range_label,
                    ]
                    for m in matches[:40]
                ],
            }
        )

    should_detect = bool(detected or db_status.available)
    section = ComponentSection(
        component_id="core.vuln_intel",
        dimension="core",
        display_name="Inteligência de Vulnerabilidades Publicadas (OSV / CISA KEV / CVSS)",
        detected=should_detect,
        summary=(
            f"{len(confirmed)} componente(s) com versão confirmada, {len(skipped)} sob Evidence Gate (não avaliados para CVE), "
            f"{len(matches)} vulnerabilidade(s) publicada(s) ({len(kev_matches)} CISA KEV)."
        ),
        metrics={
            "ontology": "published_vulnerability",
            "db_status": db_status.to_dict(),
            "confirmed_components": [c.to_dict() for c in confirmed],
            "unconfirmed_components": [c.to_dict() for c in skipped],
            "matched_vulnerabilities": [m.to_dict() for m in matches],
            "confirmed_count": len(confirmed),
            "unconfirmed_count": len(skipped),
            "matched_count": len(matches),
            "kev_count": len(kev_matches),
        },
        tables=tables,
        observed_facts=facts,
        recommendations=recs,
        undetermined_items=undetermined,
    )
    consolidator.add_section(section)
    context.shared_artifacts["vuln_intel_summary"] = section.metrics
