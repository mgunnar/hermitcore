"""Windows API, MFC, ATL, COM, Side-by-Side VC80 manifest, and dynamic LoadLibrary analyzer."""

from __future__ import annotations

import re
from pathlib import Path

from hermitcore.analyzers.cpp_lexical import LexicalScanArtifacts
from hermitcore.config import AuditConfig
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.models.audit import AuditResult
from hermitcore.models.dependency import DependencyEdge
from hermitcore.models.project import Project
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import canonical_key

_LOAD_LIBRARY_RE = re.compile(
    r'\b(LoadLibrary(?:Ex)?(?:A|W)?|AfxLoadLibrary)\s*\(\s*(?:_T\s*\(\s*|TEXT\s*\(\s*|L)?(?:"([^"]+)"|([A-Za-z_]\w*))',
)
_GET_PROC_ADDR_RE = re.compile(r'\bGetProcAddress\s*\(\s*[^,]+,\s*"([^"]+)"\s*\)')

_SUBSYSTEM_PATTERNS: dict[str, re.Pattern[str]] = {
    "MFC": re.compile(r"\b(?:CWinApp|CWnd|CDialog|CFrameWnd|CMDIFrameWnd|CView|CDocument|AfxBeginThread|AfxMessageBox|CString)\b"),
    "ATL_COM": re.compile(r"\b(?:IUnknown|IDispatch|CoCreateInstance|CoInitialize(?:Ex)?|CLSIDFromProgID|CComPtr|CComBSTR|__uuidof)\b"),
    "ActiveX_OLE": re.compile(r"\b(?:COleDispatchDriver|COleControl|AfxEnableControlContainer|DispInvoke)\b"),
    "Registry": re.compile(r"\b(?:RegOpenKey(?:Ex)?(?:A|W)?|RegQueryValue(?:Ex)?(?:A|W)?|RegSetValue(?:Ex)?(?:A|W)?)\b"),
    "Windows_Services": re.compile(r"\b(?:StartServiceCtrlDispatcher|RegisterServiceCtrlHandler|OpenSCManager|CreateService)\b"),
    "WinSock": re.compile(r"\b(?:WSAStartup|WSACleanup|getaddrinfo|gethostbyname|ioctlsocket)\b"),
    "WinINet_WinHTTP": re.compile(r"\b(?:InternetOpen(?:A|W)?|HttpOpenRequest(?:A|W)?|WinHttpOpen)\b"),
    "GDI": re.compile(r"\b(?:CreateCompatibleDC|BitBlt|SelectObject|CreateFontIndirect(?:A|W)?)\b"),
    "Shell_CommonControls": re.compile(r"\b(?:ShellExecute(?:Ex)?(?:A|W)?|SHGetFolderPath(?:A|W)?|InitCommonControls(?:Ex)?)\b"),
}

_VC80_MANIFEST_RE = re.compile(
    r"Microsoft\.VC80\.(?:CRT|DebugCRT|MFC|DebugMFC|ATL|OpenMP)",
    re.IGNORECASE,
)


def run_windows_api_analysis(
    config: AuditConfig,
    artifacts: LexicalScanArtifacts,
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
    context: AnalysisContext | None = None,
) -> None:
    """Inventory Windows/MFC/ATL/COM APIs, dynamic LoadLibrary edges, and VC80 SxS manifests."""
    file_to_projects: dict[str, list[Project]] = {}
    if context is None:
        for proj in result.projects:
            for fe in (*proj.source_files, *proj.header_files, *proj.resource_files):
                if fe.resolved_path:
                    file_to_projects.setdefault(canonical_key(fe.resolved_path), []).append(proj)

    summary_sets: dict[str, set[str]] = {
        k: set(v) for k, v in result.windows_api_summary.items()
    }

    # 1. Scan code without comments (keeping string literals for LoadLibrary("foo.dll"))
    for fpath, nc_text in artifacts.raw_no_comments_by_file.items():
        owning_projs = context.projects_for_file(fpath) if context else file_to_projects.get(canonical_key(fpath), [])
        code_only = artifacts.sanitized_code_by_file.get(fpath, "")

        for cat, pat in _SUBSYSTEM_PATTERNS.items():
            for m in pat.finditer(code_only):
                summary_sets.setdefault(cat, set()).add(m.group(0))

        for m in _LOAD_LIBRARY_RE.finditer(nc_text):
            api_name, dll_literal, var_arg = m.groups()
            line_no = nc_text.count("\n", 0, m.start()) + 1
            target_label = dll_literal or f"<dynamic_expr:{var_arg}>"
            summary_sets.setdefault("Dynamic_LoadLibrary", set()).add(f"{api_name}({target_label})")
            for op in owning_projs:
                edge = DependencyEdge(
                    edge_id=f"E-{len(result.dependency_edges) + 1:05d}",
                    source_id=op.id,
                    unresolved_target=target_label,
                    edge_type="runtime_load",
                    evidence_path=fpath,
                    line_start=line_no,
                    line_end=line_no,
                    resolution_status="unresolved",
                    confidence="high" if dll_literal else "low",
                    context=api_name,
                    notes="Dynamic DLL loading via Win32/MFC API",
                    origin_component="platform.windows",
                    origin_dimension="platform",
                )
                if consolidator is not None:
                    consolidator.add_edge(edge)
                else:
                    result.dependency_edges.append(edge)

        for gm in _GET_PROC_ADDR_RE.finditer(nc_text):
            sym_name = gm.group(1)
            summary_sets.setdefault("GetProcAddress_Symbols", set()).add(sym_name)

    # 2. Inspect .rc / .manifest / .idl resource files for VC80 Side-by-Side assemblies & ActiveX/TLB
    max_bytes = int(config.max_file_size_mb * 1024 * 1024)
    for df in result.discovered_files:
        if df.category != "resource" or df.status == "skipped_too_large":
            continue
        try:
            decoded = read_text_safely(
                Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding
            )
            df.status = "analyzed"
            df.encoding_used = decoded.encoding_used
            result.coverage.files_analyzed += 1
        except Exception:
            continue

        for vm in _VC80_MANIFEST_RE.finditer(decoded.text):
            summary_sets.setdefault("Legacy_VC80_SxS_Manifest", set()).add(vm.group(0))
        if "typelib" in decoded.text.lower() or df.extension in (".idl", ".odl"):
            summary_sets.setdefault("COM_TypeLib_IDL", set()).add(Path(df.path).name)

    result.windows_api_summary = {
        k: sorted(v) for k, v in sorted(summary_sets.items()) if v
    }
