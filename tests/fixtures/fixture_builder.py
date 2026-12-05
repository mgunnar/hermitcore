"""Deterministic synthetic legacy C++ ecosystem generator for tests and example audit reports."""

from __future__ import annotations

import codecs
import shutil
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
ROOT_SRC = ROOT_DIR / "src"
for _p in (str(ROOT_DIR), str(ROOT_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tests.unit.test_phase_e_binaries_and_deps import (
    build_minimal_coff_archive,
    build_minimal_pe_bytes,
)


def populate_synthetic_ecosystem(root: Path, include_corrupt_artifact: bool = False) -> None:
    """Create a rich synthetic VS2005/C++98 multi-solution workspace with zero proprietary code."""
    if root.exists():
        shutil.rmtree(root)

    dirs = [
        root / "CommonCore",
        root / "DeviceGateway",
        root / "OperatorGui",
        root / "DiagLogger",
        root / "Tools" / "DiagLogger",
        root / "LegacyIo",
        root / "LegacyIoCopy",
        root / "ModernReport",
        root / "AdminTool",
        root / "Tools" / "CmakeHelper",
        root / "third_party" / "boost" / "boost",
        root / "third_party" / "boost" / "lib",
        root / "third_party" / "codejock" / "Include",
        root / "third_party" / "codejock" / "Lib",
        root / "third_party" / "hw32",
        root / "third_party" / "math64",
        root / "Debug",
    ]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)

    # Excluded build output file (must be counted as excluded directory)
    (root / "Debug" / "stale_generated.cpp").write_text("// excluded dir\n", encoding="utf-8")

    # 1. Boost 1.42.0 synthetic headers + vc80 lib stub
    (root / "third_party/boost/boost/version.hpp").write_text(
        "#pragma once\n#define BOOST_VERSION 104200\n#define BOOST_LIB_VERSION \"1_42\"\n",
        encoding="utf-8",
    )
    for bh in ("shared_ptr.hpp", "filesystem.hpp", "signals.hpp", "bind.hpp"):
        (root / f"third_party/boost/boost/{bh}").write_text("#pragma once\n", encoding="utf-8")
    (root / "third_party/boost/lib/libboost_filesystem-vc80-mt-1_42.lib").write_bytes(
        build_minimal_coff_archive(None, machine=0x014C)
    )

    # 2. Codejock 11.1.3 synthetic headers + vc80 lib stub
    (root / "third_party/codejock/Include/XTPVersion.h").write_text(
        "#pragma once\n#define _XTPLIB_VERSION_MAJOR 11\n#define _XTPLIB_VERSION_MINOR 1\n#define _XTPLIB_VERSION_REVISION 3\n",
        encoding="utf-8",
    )
    (root / "third_party/codejock/Include/XTToolkitPro.h").write_text("#pragma once\n", encoding="utf-8")
    (root / "third_party/codejock/Lib/ToolkitPro1113vc80U.lib").write_bytes(
        build_minimal_coff_archive("ToolkitPro1113vc80U.dll", machine=0x014C)
    )

    # 3. 32-bit black-box library without source code + 64-bit static math lib
    (root / "third_party/hw32/Dongle32Only.dll").write_bytes(
        build_minimal_pe_bytes(0x014C, is_dll=True, imported_dll=b"msvcr80.dll")
    )
    (root / "third_party/hw32/Dongle32Only.lib").write_bytes(
        build_minimal_coff_archive("Dongle32Only.dll", machine=0x014C)
    )
    (root / "third_party/math64/FastMath64.lib").write_bytes(
        build_minimal_coff_archive(None, machine=0x8664)
    )

    # 4. VS2005 Property Sheet (.vsprops)
    (root / "shared_settings.vsprops").write_text(
        """<?xml version="1.0" encoding="Windows-1252"?>
<VisualStudioPropertySheet ProjectType="Visual C++" Version="8.00" Name="SharedSettings">
  <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="$(SolutionDir)third_party\\boost"/>
  <UserMacro Name="THIRD_PARTY_ROOT" Value="$(SolutionDir)third_party"/>
</VisualStudioPropertySheet>
""",
        encoding="cp1252",
    )

    # 5. CommonCore (shared across all 3 solutions!) with circular include + C++98 idioms
    (root / "CommonCore/cycle_a.h").write_text('#include "cycle_b.h"\nstruct CycleA { int v; };\n', encoding="utf-8")
    (root / "CommonCore/cycle_b.h").write_text('#include "cycle_a.h"\nstruct CycleB { int v; };\n', encoding="utf-8")
    (root / "CommonCore/CommonCore.h").write_text(
        "#pragma once\n#include <boost/shared_ptr.hpp>\n#include <hash_map>\nint ComputeCoreChecksum();\n",
        encoding="utf-8",
    )
    (root / "CommonCore/CommonCore.cpp").write_bytes(
        (
            "// Código legado compartilhado (Windows-1252 com acentuação)\n"
            '#include "CommonCore.h"\n'
            '#include "cycle_a.h"\n'
            "#include <memory>\n"
            "#include <algorithm>\n"
            "#include <functional>\n"
            "#pragma pack(push, 1)\n"
            "struct LegacyPacket { void* pRawCtx; long timestamp32; };\n"
            "#pragma pack(pop)\n"
            "int ComputeCoreChecksum() throw() {\n"
            "    std::auto_ptr<int> pVal(new int(7));\n"
            "    stdext::hash_map<int, int> table;\n"
            "    register int acc = *pVal;\n"
            "    return acc;\n"
            "}\n"
        ).encode("cp1252")
    )
    (root / "CommonCore/CommonCore.vcproj").write_bytes(
        codecs.BOM_UTF8
        + """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="CommonCore" ProjectGUID="{10000000-0000-0000-0000-000000000001}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations>
    <Configuration Name="Debug|Win32" OutputDirectory="$(SolutionDir)bin\\Debug" IntermediateDirectory="Debug" ConfigurationType="4" CharacterSet="1" InheritedPropertySheets="..\\shared_settings.vsprops">
      <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="." PreprocessorDefinitions="WIN32;_DEBUG;_USE_32BIT_TIME_T" RuntimeLibrary="3" Detect64BitPortabilityProblems="true"/>
    </Configuration>
    <Configuration Name="Release|Win32" OutputDirectory="$(SolutionDir)bin\\Release" IntermediateDirectory="Release" ConfigurationType="4" CharacterSet="1" InheritedPropertySheets="..\\shared_settings.vsprops">
      <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="." PreprocessorDefinitions="WIN32;NDEBUG" RuntimeLibrary="2"/>
    </Configuration>
  </Configurations>
  <Files>
    <File RelativePath=".\\CommonCore.h"/>
    <File RelativePath=".\\CommonCore.cpp"/>
    <File RelativePath=".\\cycle_a.h"/>
    <File RelativePath=".\\cycle_b.h"/>
  </Files>
</VisualStudioProject>
""".encode("utf-8")
    )

    # 6. DeviceGateway (links 32-bit black-box Dongle32Only.lib in both Win32 and x64 + inline __asm + pointer truncation)
    (root / "DeviceGateway/Gateway.cpp").write_text(
        '#include "../CommonCore/CommonCore.h"\n'
        '#include <boost/filesystem.hpp>\n'
        '#include "missing_vendor_sdk.h"\n'
        "#ifdef _M_IX86\n"
        '#include "x86_fastpath_missing.h"\n'
        "#endif\n"
        "#define COMPUTED_HDR \"dynamic.h\"\n"
        "#include COMPUTED_HDR\n"
        "unsigned long CaptureContextId(void* pDeviceHandle) {\n"
        "    DWORD id32 = reinterpret_cast<DWORD>(pDeviceHandle);\n"
        "    printf(\"Packet size=%u\\n\", sizeof(pDeviceHandle));\n"
        '    HMODULE hMod = LoadLibraryA("Dongle32Only.dll");\n'
        "    __asm { pause }\n"
        "    return id32;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "DeviceGateway/DeviceGateway.vcproj").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="DeviceGateway" ProjectGUID="{10000000-0000-0000-0000-000000000002}">
  <Platforms><Platform Name="Win32"/><Platform Name="x64"/></Platforms>
  <Configurations>
    <Configuration Name="Release|Win32" ConfigurationType="2" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="..\\CommonCore;..\\third_party\\boost;$(EXTERNAL_LEGACY_SDK)\\include" RuntimeLibrary="2"/>
      <Tool Name="VCLinkerTool" AdditionalLibraryDirectories="..\\third_party\\hw32;..\\third_party\\boost\\lib" AdditionalDependencies="CommonCore.lib Dongle32Only.lib libboost_filesystem-vc80-mt-1_42.lib"/>
    </Configuration>
    <Configuration Name="Release|x64" ConfigurationType="2" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="..\\CommonCore;..\\third_party\\boost" RuntimeLibrary="2"/>
      <Tool Name="VCLinkerTool" AdditionalLibraryDirectories="..\\third_party\\hw32" AdditionalDependencies="CommonCore.lib Dongle32Only.lib"/>
    </Configuration>
  </Configurations>
  <Files><File RelativePath=".\\Gateway.cpp"/></Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )

    # 7. OperatorGui (MFC MBCS + Codejock 11.1.3 + Boost.Signals v1 + SetWindowLong + VC80 manifest)
    (root / "OperatorGui/MainFrm.cpp").write_text(
        "#include <afxwin.h>\n"
        "#include <XTToolkitPro.h>\n"
        "#include <boost/signals.hpp>\n"
        '#pragma comment(lib, "ToolkitPro1113vc80U.lib")\n'
        "void ConfigureFrame(HWND hWnd, CWnd* pFrame) {\n"
        "    CXTPCommandBars* pBars = 0;\n"
        "    CXTPRibbonBar* pRibbon = 0;\n"
        "    CXTPReportControl* pGrid = 0;\n"
        "    SetWindowLong(hWnd, GWL_USERDATA, PtrToLong(pFrame));\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "OperatorGui/GuiApp.rc").write_text('#include "XTToolkitPro.rc"\n', encoding="utf-8")
    (root / "OperatorGui/GuiApp.manifest").write_text(
        '<assembly><dependency><dependentAssembly><assemblyIdentity name="Microsoft.VC80.MFC" version="8.0.50727.762"/></dependentAssembly></dependency></assembly>\n',
        encoding="utf-8",
    )
    (root / "OperatorGui/OperatorGui.vcproj").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="OperatorGui" ProjectGUID="{10000000-0000-0000-0000-000000000003}" Keyword="MFCProj">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations>
    <Configuration Name="Release|Win32" ConfigurationType="1" UseOfMFC="2" CharacterSet="2">
      <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="..\\CommonCore;..\\third_party\\codejock\\Include;..\\third_party\\boost;C:\\DevMachine\\OldSdk\\inc" RuntimeLibrary="0"/>
      <Tool Name="VCLinkerTool" AdditionalLibraryDirectories="..\\third_party\\codejock\\Lib" AdditionalDependencies="CommonCore.lib DeviceGateway.lib"/>
    </Configuration>
  </Configurations>
  <Files>
    <File RelativePath=".\\MainFrm.cpp"/>
    <File RelativePath=".\\GuiApp.rc"/>
    <File RelativePath=".\\GuiApp.manifest"/>
  </Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )

    # 8. Two distinct projects sharing name 'DiagLogger' + two distinct projects sharing GUID
    for folder, guid in (
        (root / "DiagLogger", "{10000000-0000-0000-0000-000000000004}"),
        (root / "Tools/DiagLogger", "{10000000-0000-0000-0000-000000000005}"),
    ):
        (folder / "log.cpp").write_text("int log_init() { return 0; }\n", encoding="utf-8")
        (folder / "DiagLogger.vcproj").write_text(
            f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="DiagLogger" ProjectGUID="{guid}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations><Configuration Name="Release|Win32" ConfigurationType="4" CharacterSet="1"><Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/></Configuration></Configurations>
  <Files><File RelativePath=".\\log.cpp"/></Files>
</VisualStudioProject>
""",
            encoding="utf-8",
        )

    dup_guid = "{10000000-0000-0000-0000-000000000099}"
    for folder, pname in ((root / "LegacyIo", "LegacyIo"), (root / "LegacyIoCopy", "LegacyIoBackup")):
        (folder / "io.cpp").write_text("int io_ping() { return 1; }\n", encoding="utf-8")
        (folder / f"{pname}.vcproj").write_text(
            f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="{pname}" ProjectGUID="{dup_guid}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations><Configuration Name="Release|Win32" ConfigurationType="4" CharacterSet="1"><Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/></Configuration></Configurations>
  <Files><File RelativePath=".\\io.cpp"/></Files>
</VisualStudioProject>
""",
            encoding="utf-8",
        )

    # 9. Partially migrated .vcxproj (Track B x64 ready!), .csproj stub, and CMakeLists.txt
    (root / "ModernReport/report.cpp").write_text("int generate_report() { return 42; }\n", encoding="utf-8")
    (root / "ModernReport/ModernReport.vcxproj").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" ToolsVersion="17.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup Label="ProjectConfigurations">
    <ProjectConfiguration Include="Release|x64"><Configuration>Release</Configuration><Platform>x64</Platform></ProjectConfiguration>
  </ItemGroup>
  <PropertyGroup>
    <ProjectGuid>{10000000-0000-0000-0000-000000000008}</ProjectGuid>
    <ProjectName>ModernReport</ProjectName>
    <ConfigurationType>Application</ConfigurationType>
    <PlatformToolset>v143</PlatformToolset>
    <CharacterSet>Unicode</CharacterSet>
  </PropertyGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <ClCompile><RuntimeLibrary>MultiThreadedDLL</RuntimeLibrary><LanguageStandard>stdcpp20</LanguageStandard></ClCompile>
    <Link><AdditionalLibraryDirectories>..\\third_party\\math64</AdditionalLibraryDirectories><AdditionalDependencies>FastMath64.lib</AdditionalDependencies></Link>
  </ItemDefinitionGroup>
  <ItemGroup><ClCompile Include="report.cpp"/></ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    (root / "AdminTool/AdminTool.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n", encoding="utf-8")
    (root / "Tools/CmakeHelper/CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\nproject(CmakeHelper)\nadd_library(CmakeHelper STATIC helper.cpp)\n",
        encoding="utf-8",
    )
    (root / "Tools/CmakeHelper/helper.cpp").write_text("int cm_help() { return 0; }\n", encoding="utf-8")

    # 10. Three .sln files referencing shared CommonCore (with a configuration mapping conflict!)
    (root / "CorePlatform.sln").write_text(
        "Microsoft Visual Studio Solution File, Format Version 9.00\n"
        "# Visual Studio 2005\n"
        'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "CommonCore", "CommonCore\\CommonCore.vcproj", "{10000000-0000-0000-0000-000000000001}"\nEndProject\n'
        'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "DeviceGateway", "DeviceGateway\\DeviceGateway.vcproj", "{10000000-0000-0000-0000-000000000002}"\n'
        "\tProjectSection(ProjectDependencies) = postProject\n"
        "\t\t{10000000-0000-0000-0000-000000000001} = {10000000-0000-0000-0000-000000000001}\n"
        "\tEndProjectSection\n"
        "EndProject\n"
        "Global\n"
        "\tGlobalSection(SolutionConfigurationPlatforms) = preSolution\n"
        "\t\tRelease|Win32 = Release|Win32\n"
        "\tEndGlobalSection\n"
        "\tGlobalSection(ProjectConfigurationPlatforms) = postSolution\n"
        "\t\t{10000000-0000-0000-0000-000000000001}.Release|Win32.ActiveCfg = Release|Win32\n"
        "\t\t{10000000-0000-0000-0000-000000000001}.Release|Win32.Build.0 = Release|Win32\n"
        "\t\t{10000000-0000-0000-0000-000000000002}.Release|Win32.ActiveCfg = Release|Win32\n"
        "\t\t{10000000-0000-0000-0000-000000000002}.Release|Win32.Build.0 = Release|Win32\n"
        "\tEndGlobalSection\n"
        "EndGlobal\n",
        encoding="utf-8",
    )

    (root / "OperatorGuiSuite.sln").write_bytes(
        codecs.BOM_UTF16_LE
        + (
            "Microsoft Visual Studio Solution File, Format Version 9.00\n"
            "# Visual Studio 2005\n"
            'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "CommonCore", "CommonCore\\CommonCore.vcproj", "{10000000-0000-0000-0000-000000000001}"\nEndProject\n'
            'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "DeviceGateway", "DeviceGateway\\DeviceGateway.vcproj", "{10000000-0000-0000-0000-000000000002}"\nEndProject\n'
            'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "OperatorGui", "OperatorGui\\OperatorGui.vcproj", "{10000000-0000-0000-0000-000000000003}"\n'
            "\tProjectSection(ProjectDependencies) = postProject\n"
            "\t\t{10000000-0000-0000-0000-000000000002} = {10000000-0000-0000-0000-000000000002}\n"
            "\tEndProjectSection\n"
            "EndProject\n"
            'Project("{FAE04EC0-301F-11D3-BF4B-00A0C91BC942}") = "AdminTool", "AdminTool\\AdminTool.csproj", "{10000000-0000-0000-0000-000000000009}"\nEndProject\n'
            "Global\n"
            "\tGlobalSection(SolutionConfigurationPlatforms) = preSolution\n"
            "\t\tRelease|Win32 = Release|Win32\n"
            "\tEndGlobalSection\n"
            "\tGlobalSection(ProjectConfigurationPlatforms) = postSolution\n"
            # Intentional conflict: Release|Win32 maps CommonCore to Debug|Win32 here!
            "\t\t{10000000-0000-0000-0000-000000000001}.Release|Win32.ActiveCfg = Debug|Win32\n"
            "\t\t{10000000-0000-0000-0000-000000000001}.Release|Win32.Build.0 = Debug|Win32\n"
            "\tEndGlobalSection\n"
            "EndGlobal\n"
        ).encode("utf-16-le")
    )

    (root / "AnalyticsBatch.sln").write_bytes(
        (
            "Microsoft Visual Studio Solution File, Format Version 12.00\n"
            "# Visual Studio Version 17\n"
            'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "CommonCore", "CommonCore\\CommonCore.vcproj", "{10000000-0000-0000-0000-000000000001}"\nEndProject\n'
            'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "ModernReport", "ModernReport\\ModernReport.vcxproj", "{10000000-0000-0000-0000-000000000008}"\nEndProject\n'
        ).encode("cp1252")
    )

    if include_corrupt_artifact:
        (root / "BrokenTruncated.dll").write_bytes(b"MZ\x00\x00broken")


if __name__ == "__main__":
    fixture_dir = ROOT_DIR / "tests" / "fixtures" / "synthetic_legacy_ecosystem"
    populate_synthetic_ecosystem(fixture_dir, include_corrupt_artifact=False)
    print(f"Materialized synthetic ecosystem at: {fixture_dir}")
