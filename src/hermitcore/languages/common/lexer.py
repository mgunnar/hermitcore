"""Shared C/C++ lexical sanitizer, preprocessor tracker, and #include resolver."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.graph.builder import find_directed_cycles
from hermitcore.languages.common.header_classifier import (
    HeaderClassification,
    classify_c_family_file,
)
from hermitcore.models.audit import DiscoveredFile, UnresolvedReference
from hermitcore.models.dependency import DependencyEdge
from hermitcore.models.project import Project
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import canonical_key, is_within_authorized_roots

_PP_DIRECTIVE_RE = re.compile(r"^\s*#\s*([a-zA-Z_]+)\s*(.*)$")
_INCLUDE_LITERAL_RE = re.compile(r'^([<"])([^>"]+)[>"]')
_PRAGMA_COMMENT_LIB_RE = re.compile(
    r'^\s*#\s*pragma\s+comment\s*\(\s*lib\s*,\s*"([^"]+)"\s*\)',
    re.IGNORECASE,
)

# Known standard C, C++, CRT, Win32 SDK, MFC, and ATL headers so angle-bracket
# system includes are not misclassified as broken missing local files.
KNOWN_SYSTEM_HEADERS: frozenset[str] = frozenset(
    {
        # C / C++ Standard Library
        "algorithm", "any", "array", "atomic", "barrier", "bit", "bitset", "cassert",
        "cctype", "cerrno", "cfenv", "cfloat", "charconv", "chrono", "cinttypes",
        "climits", "clocale", "cmath", "codecvt", "compare", "complex", "concepts",
        "condition_variable", "coroutine", "csetjmp", "csignal", "cstdarg", "cstddef",
        "cstdint", "cstdio", "cstdlib", "cstring", "ctime", "cuchar", "cwchar",
        "cwctype", "deque", "exception", "execution", "expected", "filesystem",
        "format", "forward_list", "fstream", "functional", "future", "initializer_list",
        "iomanip", "ios", "iosfwd", "iostream", "istream", "iterator", "latch",
        "limits", "list", "locale", "map", "memory", "memory_resource", "mutex",
        "new", "numbers", "numeric", "optional", "ostream", "print", "queue",
        "random", "ranges", "ratio", "regex", "scoped_allocator", "semaphore", "set",
        "shared_mutex", "source_location", "span", "spanstream", "sstream", "stack",
        "stacktrace", "stdexcept", "stdfloat", "stop_token", "streambuf", "string",
        "string_view", "strstream", "syncstream", "system_error", "thread", "tuple",
        "type_traits", "typeindex", "typeinfo", "unordered_map", "unordered_set",
        "utility", "valarray", "variant", "vector", "version",
        "hash_map", "hash_set",
        # Standard C / MSVC CRT headers
        "assert.h", "complex.h", "conio.h", "crtdbg.h", "ctype.h", "direct.h", "dos.h",
        "errno.h", "fcntl.h", "fenv.h", "float.h", "intrin.h", "inttypes.h", "io.h",
        "iso646.h", "limits.h", "locale.h", "malloc.h", "math.h", "mbstring.h",
        "memory.h", "new.h", "process.h", "search.h", "setjmp.h", "share.h",
        "signal.h", "stdalign.h", "stdarg.h", "stdatomic.h", "stdbool.h", "stddef.h",
        "stdint.h", "stdio.h", "stdlib.h", "stdnoreturn.h", "string.h", "sys/stat.h",
        "sys/timeb.h", "sys/types.h", "sys/utime.h", "tchar.h", "tgmath.h", "threads.h",
        "time.h", "uchar.h", "wchar.h", "wctype.h", "eh.h", "excpt.h", "emmintrin.h",
        "xmmintrin.h", "immintrin.h",
        # Win32 / MFC / ATL / COM SDK headers
        "windows.h", "windowsx.h", "winsock.h", "winsock2.h", "ws2tcpip.h", "winbase.h",
        "winuser.h", "wingdi.h", "winreg.h", "wininet.h", "winhttp.h", "winioctl.h",
        "winerror.h", "winnt.h", "winsvc.h", "winspool.h", "winver.h", "wincrypt.h",
        "commctrl.h", "commdlg.h", "shellapi.h", "shlobj.h", "shlwapi.h", "shobjidl.h",
        "ole2.h", "oleauto.h", "olectl.h", "objbase.h", "objidl.h", "ocidl.h",
        "unknwn.h", "comdef.h", "comutil.h", "activscp.h", "dbghelp.h", "psapi.h",
        "tlhelp32.h", "iphlpapi.h", "mmsystem.h", "gdiplus.h", "uxtheme.h", "strsafe.h",
        "sddl.h", "accctrl.h", "aclapi.h", "setupapi.h", "rpc.h", "rpcdce.h",
        "sql.h", "sqlext.h", "sqltypes.h", "odbcinst.h",
        "afx.h", "afxwin.h", "afxext.h", "afxcmn.h", "afxdtctl.h", "afxdisp.h",
        "afxdlgs.h", "afxole.h", "afxodlgs.h", "afxdb.h", "afxdao.h", "afxinet.h",
        "afxsock.h", "afxmt.h", "afxtempl.h", "afxpriv.h", "afxctl.h", "afxcview.h",
        "afxrich.h", "afxcoll.h", "afxdhtml.h", "afxcontrolbars.h",
        "atlbase.h", "atlcom.h", "atlctl.h", "atlwin.h", "atlstr.h", "atlsafe.h",
        "atlconv.h", "atldef.h", "atlcoll.h", "atlfile.h", "atlpath.h", "atltime.h",
        "atlsync.h", "atlimage.h", "atlhost.h",
    }
)


@dataclass
class LexicalScanArtifacts:
    """Intermediate lexical extraction shared across C, C++, technology plugins, and platform analyzers."""

    includes_by_file: dict[str, list[tuple[int, str, str, str | None, str]]] = field(
        default_factory=dict
    )
    pragma_libs_by_file: dict[str, list[tuple[int, str, str]]] = field(default_factory=dict)
    macro_defs: dict[str, set[str]] = field(default_factory=dict)
    sanitized_code_by_file: dict[str, str] = field(default_factory=dict)
    raw_no_comments_by_file: dict[str, str] = field(default_factory=dict)
    raw_lines_by_file: dict[str, list[str]] = field(default_factory=dict)
    line_guards_by_file: dict[str, dict[int, str]] = field(default_factory=dict)
    classifications_by_file: dict[str, HeaderClassification] = field(default_factory=dict)
    scanned_files: list[DiscoveredFile] = field(default_factory=list)


def strip_comments_and_strings(text: str) -> tuple[str, str]:
    """Return `(no_comments, no_comments_or_strings)` preserving exact `\\n` line alignment."""
    n = len(text)
    out_nc: list[str] = []
    out_ncs: list[str] = []
    i = 0
    state = "code"

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if state == "code":
            if ch == "/" and nxt == "/":
                out_nc.extend((" ", " "))
                out_ncs.extend((" ", " "))
                i += 2
                state = "line_comment"
                continue
            if ch == "/" and nxt == "*":
                out_nc.extend((" ", " "))
                out_ncs.extend((" ", " "))
                i += 2
                state = "block_comment"
                continue
            if ch == '"':
                out_nc.append('"')
                out_ncs.append('"')
                i += 1
                state = "string"
                continue
            if ch == "'":
                out_nc.append("'")
                out_ncs.append("'")
                i += 1
                state = "char"
                continue
            out_nc.append(ch)
            out_ncs.append(ch)
            i += 1
        elif state == "line_comment":
            if ch == "\n":
                out_nc.append("\n")
                out_ncs.append("\n")
                state = "code"
            else:
                out_nc.append(" ")
                out_ncs.append(" ")
            i += 1
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                out_nc.extend((" ", " "))
                out_ncs.extend((" ", " "))
                i += 2
                state = "code"
            elif ch == "\n":
                out_nc.append("\n")
                out_ncs.append("\n")
                i += 1
            else:
                out_nc.append(" ")
                out_ncs.append(" ")
                i += 1
        elif state == "string":
            if ch == "\\" and i + 1 < n:
                out_nc.append(ch)
                out_nc.append(nxt)
                out_ncs.append(" " if ch != "\n" else "\n")
                out_ncs.append(" " if nxt != "\n" else "\n")
                i += 2
                continue
            if ch == '"':
                out_nc.append('"')
                out_ncs.append('"')
                state = "code"
            elif ch == "\n":
                out_nc.append("\n")
                out_ncs.append("\n")
                state = "code"
            else:
                out_nc.append(ch)
                out_ncs.append(" ")
            i += 1
        elif state == "char":
            if ch == "\\" and i + 1 < n:
                out_nc.append(ch)
                out_nc.append(nxt)
                out_ncs.append(" ")
                out_ncs.append(" " if nxt != "\n" else "\n")
                i += 2
                continue
            if ch == "'":
                out_nc.append("'")
                out_ncs.append("'")
                state = "code"
            elif ch == "\n":
                out_nc.append("\n")
                out_ncs.append("\n")
                state = "code"
            else:
                out_nc.append(ch)
                out_ncs.append(" ")
            i += 1

    return "".join(out_nc), "".join(out_ncs)


def scan_c_family_workspace(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
) -> LexicalScanArtifacts:
    """Read and lexically index all C/C++ source and header files once, classifying `.h` language context."""
    cached = context.shared_artifacts.get("c_family_lexical")
    if isinstance(cached, LexicalScanArtifacts):
        return cached

    artifacts = LexicalScanArtifacts()
    config = context.config
    result = context.result
    max_text_bytes = int(config.max_file_size_mb * 1024 * 1024)
    context.rebuild_indexes()

    proj_inc_dirs: dict[str, list[Path]] = {}
    for proj in result.projects:
        dirs: list[Path] = [Path(proj.path).parent]
        for cd in proj.configurations.values():
            for rv in cd.include_directories:
                if rv.status in ("resolved", "external_authorized") and rv.resolved:
                    p = Path(rv.resolved)
                    if p not in dirs:
                        dirs.append(p)
        proj_inc_dirs[proj.id] = dirs

    ext_inc_dirs = [Path(p) for p in config.include_roots]
    for tu_dir in context.shared_artifacts.get("tu_include_dirs", []) or []:
        p_dir = Path(tu_dir)
        if p_dir not in ext_inc_dirs:
            ext_inc_dirs.append(p_dir)
    include_file_adj: dict[str, set[str]] = {}

    c_family_files: list[DiscoveredFile] = [
        df
        for df in result.discovered_files
        if df.category in ("c_source", "cpp_source", "cpp_header") and df.status != "skipped_too_large"
    ]

    for df in c_family_files:
        fpath = Path(df.path)
        try:
            decoded = read_text_safely(
                fpath, max_bytes=max_text_bytes, fallback_encoding=config.fallback_encoding
            )
        except Exception as exc:
            df.status = "parse_failed"
            df.notes = str(exc)
            result.coverage.files_parse_failed += 1
            result.coverage.partial_audit = True
            continue

        df.status = "analyzed"
        df.encoding_used = decoded.encoding_used
        df.encoding_replaced = decoded.used_replacement
        result.coverage.files_analyzed += 1

        no_comments, no_comments_or_strings = strip_comments_and_strings(decoded.text)
        raw_lines = decoded.text.split("\n")
        nc_lines = no_comments.split("\n")

        owning_projs = context.projects_for_file(fpath)
        if not owning_projs and df.owning_projects:
            # Backward-compatible fallback when synthetic tests populate only owning_projects names
            by_name: dict[str, list[Project]] = {}
            for p in result.projects:
                by_name.setdefault(p.name, []).append(p)
            for pname in df.owning_projects:
                cands = by_name.get(pname, [])
                if len(cands) == 1:
                    owning_projs.append(cands[0])

        classification = classify_c_family_file(fpath, no_comments_or_strings, no_comments, owning_projs)
        df.detected_language = classification.language
        df.language_uncertainty = classification.uncertainty

        artifacts.sanitized_code_by_file[df.path] = no_comments_or_strings
        artifacts.raw_no_comments_by_file[df.path] = no_comments
        artifacts.raw_lines_by_file[df.path] = raw_lines
        artifacts.classifications_by_file[df.path] = classification
        artifacts.scanned_files.append(df)

        # Preprocessor pass (#if/#ifdef/#include/#define/#pragma)
        guard_stack: list[str] = []
        line_guards: dict[int, str] = {}
        file_includes: list[tuple[int, str, str, str | None, str]] = []
        file_pragmas: list[tuple[int, str, str]] = []

        for idx, nc_line in enumerate(nc_lines):
            line_no = idx + 1
            active_guard = " && ".join(guard_stack[-3:]) if guard_stack else ""
            if active_guard:
                line_guards[line_no] = active_guard

            pm = _PP_DIRECTIVE_RE.match(nc_line)
            if not pm:
                continue
            directive = pm.group(1).lower()
            rest = pm.group(2).strip()

            if directive == "ifdef":
                guard_stack.append(f"defined({rest.split()[0] if rest else '?'})")
            elif directive == "ifndef":
                guard_stack.append(f"!defined({rest.split()[0] if rest else '?'})")
            elif directive == "if":
                guard_stack.append(rest[:60])
            elif directive == "elif":
                if guard_stack:
                    guard_stack[-1] = rest[:60]
                else:
                    guard_stack.append(rest[:60])
            elif directive == "else":
                if guard_stack:
                    guard_stack[-1] = f"!({guard_stack[-1]})"
            elif directive == "endif":
                if guard_stack:
                    guard_stack.pop()
            elif directive == "define" and rest:
                mname = rest.split("(")[0].split()[0]
                if mname.isidentifier():
                    artifacts.macro_defs.setdefault(mname, set()).add(df.path)
            elif directive == "pragma":
                p_match = _PRAGMA_COMMENT_LIB_RE.match(nc_line)
                if p_match:
                    lib_name = p_match.group(1).strip()
                    file_pragmas.append((line_no, lib_name, active_guard))
                    for op in owning_projs:
                        if lib_name.lower() not in {x.lower() for x in op.link_dependencies}:
                            op.link_dependencies.append(lib_name)
                        consolidator.add_edge(
                            DependencyEdge(
                                edge_id="E-TMP",
                                source_id=op.id,
                                unresolved_target=lib_name,
                                edge_type="link_library",
                                evidence_path=df.path,
                                line_start=line_no,
                                line_end=line_no,
                                resolution_status="unresolved",
                                confidence="medium",
                                context=active_guard or "autolink_pragma",
                                notes="#pragma comment(lib, ...)",
                                origin_component="language.common",
                                origin_dimension="language",
                            )
                        )
            elif directive == "include" and rest:
                inc_m = _INCLUDE_LITERAL_RE.match(rest)
                if not inc_m:
                    file_includes.append((line_no, rest, "macro", None, active_guard))
                    result.coverage.includes_unresolved += 1
                    consolidator.add_unresolved_reference(
                        UnresolvedReference(
                            source_id=owning_projs[0].id if owning_projs else df.relative_path,
                            source_path=df.path,
                            reference_type="macro_include",
                            raw_reference=rest[:80],
                            context=active_guard,
                            line_number=line_no,
                            possible_causes="Computed #include macro cannot be resolved without full preprocessing.",
                        )
                    )
                    continue

                delim, inc_target = inc_m.groups()
                resolved_inc = resolve_include_path(
                    inc_target,
                    delim,
                    fpath.parent,
                    owning_projs,
                    proj_inc_dirs,
                    ext_inc_dirs,
                    context.authorized_roots,
                )
                file_includes.append((line_no, inc_target, delim, resolved_inc, active_guard))

                if resolved_inc:
                    result.coverage.includes_resolved += 1
                    include_file_adj.setdefault(df.path, set()).add(resolved_inc)
                    target_projs = context.projects_for_file(resolved_inc)
                    close_delim = ">" if delim == "<" else '"'
                    origin_lang = "language.c" if classification.language == "c" else "language.cpp"
                    for src_p in owning_projs:
                        for tgt_p in target_projs:
                            if src_p.id != tgt_p.id:
                                consolidator.add_edge(
                                    DependencyEdge(
                                        edge_id="E-TMP",
                                        source_id=src_p.id,
                                        target_id=tgt_p.id,
                                        edge_type="include",
                                        evidence_path=df.path,
                                        line_start=line_no,
                                        line_end=line_no,
                                        resolution_status="resolved",
                                        confidence="high",
                                        context=active_guard,
                                        notes=f"#include {delim}{inc_target}{close_delim}",
                                        origin_component=origin_lang,
                                        origin_dimension="language",
                                    )
                                )
                else:
                    norm_inc = inc_target.replace("\\", "/").lower()
                    if norm_inc in KNOWN_SYSTEM_HEADERS or norm_inc.startswith("tr1/"):
                        continue
                    result.coverage.includes_unresolved += 1
                    consolidator.add_unresolved_reference(
                        UnresolvedReference(
                            source_id=owning_projs[0].id if owning_projs else df.relative_path,
                            source_path=df.path,
                            reference_type="include_directive",
                            raw_reference=inc_target,
                            context=active_guard,
                            line_number=line_no,
                            possible_causes=(
                                "External library/SDK root not provided via --include-root, or generated header."
                            ),
                        )
                    )

        if line_guards:
            artifacts.line_guards_by_file[df.path] = line_guards
        if file_includes:
            artifacts.includes_by_file[df.path] = file_includes
        if file_pragmas:
            artifacts.pragma_libs_by_file[df.path] = file_pragmas

    # Detect circular #include chains (bounded by max_include_depth)
    result.include_cycles = find_directed_cycles(
        include_file_adj,
        max_cycles=min(30, max(5, config.max_include_depth)),
    )
    result.coverage.files_discovered_only = sum(
        1 for f in result.discovered_files if f.status == "discovered_only"
    )
    context.shared_artifacts["c_family_lexical"] = artifacts
    return artifacts


def resolve_include_path(
    inc_target: str,
    delim: str,
    current_dir: Path,
    owning_projs: list[Project],
    proj_inc_dirs: dict[str, list[Path]],
    ext_inc_dirs: list[Path],
    authorized_roots: list[Path],
) -> str | None:
    rel_norm = inc_target.replace("\\", os.sep).replace("/", os.sep)
    search_order: list[Path] = []
    if delim == '"':
        search_order.append(current_dir)
    for p in owning_projs:
        for d in proj_inc_dirs.get(p.id, []):
            if d not in search_order:
                search_order.append(d)
    if delim != '"':
        search_order.append(current_dir)
    for ed in ext_inc_dirs:
        if ed not in search_order:
            search_order.append(ed)

    for base in search_order:
        cand = (base / rel_norm).resolve(strict=False)
        if not is_within_authorized_roots(cand, authorized_roots):
            continue
        try:
            if cand.exists() and cand.is_file():
                return str(cand)
        except OSError:
            continue
    return None
