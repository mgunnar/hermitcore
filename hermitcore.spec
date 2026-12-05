# -*- mode: python ; coding: utf-8 -*-
"""Optional offline PyInstaller spec for building standalone Windows hermitcore.exe.

Build offline (after installing PyInstaller from a local wheelhouse on a build machine):
    pyinstaller --clean --noconfirm hermitcore.spec
"""

from pathlib import Path

ROOT = Path(SPECPATH)

a = Analysis(
    [str(ROOT / "src" / "hermitcore" / "__main__.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=[
        (str(ROOT / "src" / "hermitcore" / "rules" / "ruleset.json"), "hermitcore/rules"),
        (str(ROOT / "src" / "hermitcore" / "rules" / "knowledge_base.json"), "hermitcore/rules"),
        (str(ROOT / "src" / "hermitcore" / "languages" / "c" / "knowledge.json"), "hermitcore/languages/c"),
        (str(ROOT / "src" / "hermitcore" / "languages" / "cpp" / "knowledge.json"), "hermitcore/languages/cpp"),
        (str(ROOT / "src" / "hermitcore" / "languages" / "ada" / "knowledge.json"), "hermitcore/languages/ada"),
        (str(ROOT / "src" / "hermitcore" / "plugins" / "boost" / "knowledge.json"), "hermitcore/plugins/boost"),
        (str(ROOT / "src" / "hermitcore" / "plugins" / "codejock" / "knowledge.json"), "hermitcore/plugins/codejock"),
        (str(ROOT / "src" / "hermitcore" / "plugins" / "qt" / "knowledge.json"), "hermitcore/plugins/qt"),
        (str(ROOT / "src" / "hermitcore" / "plugins" / "misra_iso" / "knowledge.json"), "hermitcore/plugins/misra_iso"),
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "pydoc", "http", "urllib", "socket", "ftplib", "xmlrpc"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="hermitcore",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
)
