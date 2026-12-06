# -*- mode: python ; coding: utf-8 -*-
"""Offline PyInstaller spec (onedir / portable installation folder) for HermitCore.

Produces a complete standalone installation folder at `dist/HermitCore/` containing:
  - `HermitCore.exe`      (Flet native desktop GUI, windowed / no console)
  - `hermitcore-cli.exe`  (CLI binary for scripts/CI, sharing the same `_internal/`)
  - `config/`             (sample config + portable `preferences.json` created on first run)
  - `_internal/`          (Python runtime, Flet/Flutter desktop runtime, fpdf2, JSON rules/KBs)

Build command (from C:\\dev\\hermitcore\\hermitcore):
    pyinstaller --clean --noconfirm hermitcore.spec
"""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH)
PKG_ROOT = ROOT / "src" / "hermitcore"
FRONTEND_ROOT = ROOT / "frontend"

# 1. Collect all JSON rulesets & knowledge bases under src/hermitcore/
pkg_datas = [
    (str(json_file), str(Path("hermitcore") / json_file.parent.relative_to(PKG_ROOT)))
    for json_file in sorted(PKG_ROOT.rglob("*.json"))
]

# Include sample config inside the portable `config/` folder of the install directory
sample_cfg = ROOT / "examples" / "sample_config.toml"
if sample_cfg.is_file():
    pkg_datas.append((str(sample_cfg), "config"))

# 2. Collect Flet + Flet Desktop (Flutter Windows runtime) + optional fpdf2
gui_datas = list(pkg_datas)
gui_binaries = []
gui_hidden = [
    *collect_submodules("hermitcore"),
    *collect_submodules("frontend.flet_app"),
]

for _pkg_name in ("flet", "flet_desktop", "fpdf", "tree_sitter", "tree_sitter_c", "tree_sitter_cpp"):
    try:
        _d, _b, _h = collect_all(_pkg_name)
        gui_datas += _d
        gui_binaries += _b
        gui_hidden += _h
    except Exception:
        # Optional package (e.g. fpdf2) not installed in current build env
        pass

# 3. GUI Analysis (HermitCore.exe — windowed desktop app)
a_gui = Analysis(
    [str(FRONTEND_ROOT / "flet_app" / "run_gui.py")],
    pathex=[str(ROOT), str(ROOT / "src")],
    binaries=gui_binaries,
    datas=gui_datas,
    hiddenimports=gui_hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "pydoc", "pytest"],
    noarchive=False,
)
pyz_gui = PYZ(a_gui.pure)

exe_gui = EXE(
    pyz_gui,
    a_gui.scripts,
    [],
    exclude_binaries=True,
    name="HermitCore",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,  # Native desktop window without black console behind it
    disable_windowed_traceback=False,
)

# 4. CLI Analysis (hermitcore-cli.exe — console app sharing the same installation folder)
a_cli = Analysis(
    [str(PKG_ROOT / "__main__.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=pkg_datas,
    hiddenimports=collect_submodules("hermitcore"),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "pydoc", "pytest", "flet", "flet_desktop"],
    noarchive=False,
)
pyz_cli = PYZ(a_cli.pure)

exe_cli = EXE(
    pyz_cli,
    a_cli.scripts,
    [],
    exclude_binaries=True,
    name="hermitcore-cli",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)

# 5. Single unified portable installation folder: dist/HermitCore/
coll = COLLECT(
    exe_gui,
    a_gui.binaries,
    a_gui.datas,
    exe_cli,
    a_cli.binaries,
    a_cli.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="HermitCore",
)
