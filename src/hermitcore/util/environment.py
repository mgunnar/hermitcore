"""Local passive environment detector (read-only filesystem checks, never executes compilers)."""

from __future__ import annotations

import os
from pathlib import Path


def detect_local_toolchains_passively() -> dict[str, str]:
    """Passively inspect standard Windows installation folders/env vars without running binaries."""
    detected: dict[str, str] = {}
    if os.name != "nt":
        detected["host_os"] = os.name
        return detected

    detected["host_os"] = "windows"
    vs80 = os.environ.get("VS80COMNTOOLS")
    if vs80 and Path(vs80).exists():
        detected["vs2005_env"] = "VS80COMNTOOLS directory present"

    program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")

    vs2005_dir = Path(program_files_x86) / "Microsoft Visual Studio 8"
    if vs2005_dir.exists():
        detected["vs2005_install"] = str(vs2005_dir)

    vs2022_base = Path(program_files) / "Microsoft Visual Studio" / "2022"
    if vs2022_base.exists():
        editions = [p.name for p in vs2022_base.iterdir() if p.is_dir()]
        detected["vs2022_install"] = (
            f"{vs2022_base} (editions: {', '.join(sorted(editions))})"
            if editions
            else str(vs2022_base)
        )
    else:
        detected["vs2022_install"] = "not_detected_in_default_path"

    return detected
