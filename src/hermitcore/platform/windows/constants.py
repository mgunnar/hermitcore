"""Windows platform constants: standard SDK import libs, OS system DLLs, and legacy VC80 runtimes."""

from __future__ import annotations

STANDARD_WINDOWS_SDK_LIBS: frozenset[str] = frozenset(
    {
        "kernel32.lib", "user32.lib", "gdi32.lib", "winspool.lib", "comdlg32.lib",
        "advapi32.lib", "shell32.lib", "ole32.lib", "oleaut32.lib", "uuid.lib",
        "odbc32.lib", "odbccp32.lib", "comctl32.lib", "ws2_32.lib", "wsock32.lib",
        "shlwapi.lib", "version.lib", "winmm.lib", "rpcrt4.lib", "crypt32.lib",
        "wininet.lib", "winhttp.lib", "psapi.lib", "dbghelp.lib", "iphlpapi.lib",
        "mpr.lib", "netapi32.lib", "secur32.lib", "uxtheme.lib", "msimg32.lib",
        "gdiplus.lib", "imm32.lib", "setupapi.lib", "wtsapi32.lib", "userenv.lib",
        "powrprof.lib", "oleacc.lib", "urlmon.lib", "mswsock.lib", "htmlhelp.lib",
        "vfw32.lib", "opengl32.lib", "glu32.lib",
    }
)

OS_SYSTEM_DLLS: frozenset[str] = frozenset(
    {
        "kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll",
        "ole32.dll", "oleaut32.dll", "comctl32.dll", "comdlg32.dll", "ws2_32.dll",
        "wsock32.dll", "ntdll.dll", "shlwapi.dll", "version.dll", "winmm.dll",
        "rpcrt4.dll", "crypt32.dll", "wininet.dll", "winhttp.dll", "psapi.dll",
        "dbghelp.dll", "iphlpapi.dll", "mpr.dll", "netapi32.dll", "secur32.dll",
        "uxtheme.dll", "msimg32.dll", "gdiplus.dll", "imm32.dll", "winspool.drv",
    }
)

LEGACY_MSVC_RUNTIMES: frozenset[str] = frozenset(
    {
        "msvcr80.dll", "msvcr80d.dll", "msvcp80.dll", "msvcp80d.dll",
        "mfc80.dll", "mfc80u.dll", "mfc80d.dll", "mfc80ud.dll",
        "mfcm80.dll", "atl80.dll", "vcomp.dll",
        "microsoft.vc80.crt", "microsoft.vc80.debugcrt",
        "microsoft.vc80.mfc", "microsoft.vc80.debugmfc", "microsoft.vc80.atl",
    }
)
