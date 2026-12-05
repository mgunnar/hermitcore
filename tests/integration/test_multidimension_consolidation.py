"""Integrated multi-dimension consolidation test: C++ + Boost + Visual Studio + Windows/x64."""

from __future__ import annotations

from pathlib import Path

from hermitcore.config import AuditConfig, Legacy32BitLibraryConfig
from hermitcore.pipeline import run_audit_pipeline
from tests.conftest import make_coff_archive, make_coff_import_payload, make_pe_binary


def test_cpp_boost_visual_studio_windows_x64_consolidated_without_duplication(tmp_path: Path) -> None:
    """Verify C++ language, Boost plugin, Visual Studio build, and Windows/x64 platform consolidate cleanly."""
    root = tmp_path / "integrated_repo"
    out = tmp_path / "out"
    (root / "app").mkdir(parents=True)
    (root / "third_party" / "boost" / "lib").mkdir(parents=True)
    (root / "third_party" / "hw32").mkdir(parents=True)

    # 1. Legacy 32-bit binary + header
    (root / "third_party" / "hw32" / "LegacyHw32.h").write_text("int HwInit(void);\n", encoding="utf-8")
    (root / "third_party" / "hw32" / "LegacyHw32.dll").write_bytes(make_pe_binary(machine=0x014C, is_dll=True))
    (root / "third_party" / "hw32" / "LegacyHw32.lib").write_bytes(
        make_coff_archive([("LegacyHw32.dll", make_coff_import_payload("HwInit", "LegacyHw32.dll", machine=0x014C))])
    )

    # 2. Boost 1.42 vc80 static lib (x86) + boost/version.hpp
    (root / "third_party" / "boost" / "version.hpp").write_text("#define BOOST_VERSION 104200\n", encoding="utf-8")
    (root / "third_party" / "boost" / "lib" / "libboost_filesystem-vc80-mt-1_42.lib").write_bytes(
        make_coff_archive([("fs.obj", make_coff_import_payload("fs_init", "boost_fs.dll", machine=0x014C))])
    )

    # 3. C++ source combining C++98 auto_ptr, Boost.Filesystem, Win32 PtrToLong + GetWindowLong, and LegacyHw32.h
    (root / "app" / "main.cpp").write_text(
        '#include <memory>\n'
        '#include <boost/filesystem.hpp>\n'
        '#include "LegacyHw32.h"\n'
        'void run(HWND hWnd, void* p) {\n'
        '    std::auto_ptr<int> a(new int(1));\n'
        '    DWORD x = reinterpret_cast<DWORD>(p);\n'
        '    long y = PtrToLong(p);\n'
        '    GetWindowLong(hWnd, GWL_USERDATA);\n'
        '    LoadLibraryA("LegacyHw32.dll");\n'
        '}\n',
        encoding="utf-8",
    )

    # 4. VS2005 .vcproj declaring x64 config linking x86 Boost & LegacyHw32
    guid = "{AAAA1111-2222-3333-4444-555566667777}"
    (root / "app" / "App.vcproj").write_text(
        f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="IntegratedApp" ProjectGUID="{guid}">
  <Platforms><Platform Name="x64"/></Platforms>
  <Configurations>
    <Configuration Name="Release|x64" ConfigurationType="1" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="..\\third_party\\hw32" RuntimeLibrary="2"/>
      <Tool Name="VCLinkerTool" AdditionalLibraryDirectories="..\\third_party\\boost\\lib;..\\third_party\\hw32" AdditionalDependencies="libboost_filesystem-vc80-mt-1_42.lib LegacyHw32.lib kernel32.lib" TargetMachine="17"/>
    </Configuration>
  </Configurations>
  <Files><File RelativePath=".\\main.cpp"/></Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )
    (root / "Integrated.sln").write_text(
        "Microsoft Visual Studio Solution File, Format Version 9.00\n"
        f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "IntegratedApp", "app\\App.vcproj", "{guid}"\nEndProject\n',
        encoding="utf-8",
    )

    cfg = AuditConfig(
        legacy_32bit_library=Legacy32BitLibraryConfig(
            names=["LegacyHw32"],
            dlls=["LegacyHw32.dll"],
            libs=["LegacyHw32.lib"],
            headers=["LegacyHw32.h"],
        )
    )
    result, _ = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

    # Verify all 4 dimensions contributed structured sections
    sections = {s.component_id: s for s in result.component_sections}
    assert sections["language.cpp"].detected is True
    assert sections["plugin.boost"].detected is True
    assert sections["build.visual_studio"].detected is True
    assert sections["platform.windows"].detected is True

    # Verify same project ID across findings from all 4 dimensions
    app_proj = next(p for p in result.projects if p.name == "IntegratedApp")
    by_rule = {f.rule_id: f for f in result.findings}

    assert "CPP-AUTO-PTR" in by_rule
    assert by_rule["CPP-AUTO-PTR"].origin_dimension == "language"
    assert app_proj.id in by_rule["CPP-AUTO-PTR"].affected_project_ids

    assert "DEP-BOOST-FILESYSTEM" in by_rule
    assert by_rule["DEP-BOOST-FILESYSTEM"].origin_dimension == "technology_plugin"
    assert app_proj.id in by_rule["DEP-BOOST-FILESYSTEM"].affected_project_ids

    assert "BUILD-LEGACY-TOOLSET" in by_rule
    assert by_rule["BUILD-LEGACY-TOOLSET"].origin_dimension == "build_system"
    assert app_proj.id in by_rule["BUILD-LEGACY-TOOLSET"].affected_project_ids

    assert "BIN-X86-IN-X64" in by_rule
    assert by_rule["BIN-X86-IN-X64"].origin_dimension == "platform"
    assert app_proj.id in by_rule["BIN-X86-IN-X64"].affected_project_ids

    assert "BIN-LEGACY-32BIT-HEADER" in by_rule
    assert app_proj.id in by_rule["BIN-LEGACY-32BIT-HEADER"].affected_project_ids

    # Verify X64-PTR-TO-32BIT-CAST was consolidated into ONE finding combining both lexical cast + PtrToLong evidence!
    ptr_findings = [f for f in result.findings if f.rule_id == "X64-PTR-TO-32BIT-CAST"]
    assert len(ptr_findings) == 1
    assert len(ptr_findings[0].evidence) == 2
    assert ptr_findings[0].confidence == "High"  # upgraded by PtrToLong!
