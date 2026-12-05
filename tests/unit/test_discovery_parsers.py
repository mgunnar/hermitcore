"""Comprehensive pytest unit tests covering discovery/* (xml_safe, path_resolver, scanner, parsers, orchestrator)."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from hermitcore.config import AuditConfig
from hermitcore.discovery.build_script_parser import (
    create_non_cpp_project_stub,
    parse_cmake_file,
    parse_makefile_basic,
)
from hermitcore.discovery.orchestrator import _parse_project_by_path, run_discovery_stage
from hermitcore.discovery.path_resolver import (
    MacroContext,
    apply_path_aliases,
    expand_macros_safely,
    resolve_filesystem_reference,
    split_linker_dependencies,
    split_vs_list,
)
from hermitcore.discovery.scanner import _classify_file, _matches_any_glob, scan_workspace
from hermitcore.discovery.solution_parser import _classify_project_entry, parse_solution_file
from hermitcore.discovery.vcproj_parser import (
    _infer_file_role,
    _parse_bool_attr,
    _parse_vsprops_file,
    _resolve_link_dep,
    _summarize_uniform_or_varies,
    parse_vcproj_file,
)
from hermitcore.discovery.vcxproj_parser import _extract_cond_pair, parse_vcxproj_file
from hermitcore.discovery.xml_safe import UnsafeOrMalformedXmlError, _strip_ns, parse_xml_safely
from hermitcore.models.audit import AuditMetadata, AuditResult, CoverageStats
from hermitcore.rules import load_catalog


# ---------------------------------------------------------------------------
# discovery/xml_safe.py
# ---------------------------------------------------------------------------
class TestXmlSafe:
    def test_strip_ns_and_tree_navigation(self) -> None:
        assert _strip_ns("{http://example.com/ns}Project") == "Project"
        assert _strip_ns("ms:ItemGroup") == "ItemGroup"
        assert _strip_ns("Tool") == "Tool"

        xml = (
            '<?xml version="1.0"?>\n'
            '<Root xmlns="http://schemas.microsoft.com/developer/msbuild/2003">\n'
            "  <Group><Item>Alpha</Item><Item>Beta</Item></Group>\n"
            "</Root>\n"
        )
        root = parse_xml_safely(xml, "test.xml")
        assert root.tag == "Root"
        assert root.line == 2
        grp = root.find_first("group")
        assert grp is not None
        assert root.find_first("nonexistent") is None
        items = grp.find_children("item")
        assert [i.text for i in items] == ["Alpha", "Beta"]
        assert len(root.iter_descendants("Item")) == 2
        assert len(root.iter_descendants()) == 3

    def test_xml_errors_and_entity_blocking(self) -> None:
        with pytest.raises(UnsafeOrMalformedXmlError, match="Empty XML"):
            parse_xml_safely("   ", "empty.xml")
        with pytest.raises(UnsafeOrMalformedXmlError, match="syntax error"):
            parse_xml_safely("<Root><Bad></Root>", "bad.xml")
        with pytest.raises(UnsafeOrMalformedXmlError, match="entity declarations are forbidden"):
            parse_xml_safely('<!DOCTYPE d [<!ENTITY x "1">]><Root/>', "xxe.xml")


# ---------------------------------------------------------------------------
# discovery/path_resolver.py
# ---------------------------------------------------------------------------
class TestPathResolver:
    def test_macro_expansion_aliases_and_sensitive_env_protection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "root"
        sdk = tmp_path / "ext_sdk"
        unauth = tmp_path / "outside"
        root.mkdir()
        sdk.mkdir()
        unauth.mkdir()
        (root / "inc").mkdir()
        (sdk / "lib").mkdir()

        monkeypatch.setenv("SAFE_BUILD_DIR", "inc")
        monkeypatch.setenv("MY_API_SECRET_TOKEN", "should_never_leak")

        ctx = MacroContext(
            primary_root=root,
            authorized_roots=[root, sdk],
            path_aliases={"X:\\Mapped": str(sdk)},
            solution_path=root / "Main.sln",
            project_path=root / "app" / "App.vcproj",
            configuration="Debug",
            platform="Win32",
            out_dir=str(root / "bin"),
            int_dir=str(root / "obj"),
            target_name="App",
            target_ext=".exe",
            user_macros={"CUSTOM_DIR": "$(SolutionDir)inc"},
        )
        lookup = ctx.build_lookup()
        assert lookup["targetfilename"] == "App.exe"
        assert lookup["targetpath"].endswith("App.exe")

        assert apply_path_aliases("X:\\Mapped\\lib", ctx.path_aliases).endswith("lib")
        assert apply_path_aliases("D:\\Other", ctx.path_aliases) == "D:\\Other"
        assert apply_path_aliases("", ctx.path_aliases) == ""

        # Nested macro + safe %ENV% expansion
        expanded, unres, env_used = expand_macros_safely("$(CUSTOM_DIR)\\%SAFE_BUILD_DIR%", ctx)
        assert not unres
        assert env_used is True
        assert expanded.endswith("inc\\inc") or expanded.endswith("inc/inc")

        # Sensitive environment variable MUST stay unresolved and NOT leak its value
        exp_sec, unres_sec, _ = expand_macros_safely("$(MY_API_SECRET_TOKEN)\\%MY_API_SECRET_TOKEN%", ctx)
        assert "should_never_leak" not in exp_sec
        assert "$(MY_API_SECRET_TOKEN)" in unres_sec
        assert "%MY_API_SECRET_TOKEN%" in unres_sec

        # Filesystem resolution statuses
        assert resolve_filesystem_reference("", root, ctx).status == "unresolved"
        assert resolve_filesystem_reference("$(MISSING_VAR)\\a", root, ctx).status == "unresolved_macro"
        assert resolve_filesystem_reference("inc", root, ctx).status == "resolved"
        assert resolve_filesystem_reference("X:\\Mapped\\lib", root, ctx).status == "external_authorized"
        assert resolve_filesystem_reference(str(unauth), root, ctx).status == "external_unauthorized"
        assert resolve_filesystem_reference("does_not_exist", root, ctx).status == "missing_on_disk"

    def test_list_splitters(self) -> None:
        assert split_vs_list('"..\\dir with spaces";inc1,$(NoInherit);%(AdditionalIncludeDirectories)') == [
            "..\\dir with spaces",
            "inc1",
        ]
        assert split_vs_list("") == []
        assert split_linker_dependencies('a.lib "path with space\\b.lib";c.lib %(AdditionalDependencies)') == [
            "a.lib",
            "path with space\\b.lib",
            "c.lib",
        ]
        assert split_linker_dependencies("") == []


# ---------------------------------------------------------------------------
# discovery/scanner.py
# ---------------------------------------------------------------------------
class TestScanner:
    def test_classify_glob_and_scan_limits(self, tmp_path: Path) -> None:
        cfg = AuditConfig()
        ext_map = {k: set(v) for k, v in cfg.analyzed_extensions.items()}
        assert _classify_file(Path("CMakeLists.txt"), ext_map) == "cmake"
        assert _classify_file(Path("CMakePresets.json"), ext_map) == "cmake"
        assert _classify_file(Path("Makefile"), ext_map) == "makefile"
        assert _classify_file(Path("foo.cpp"), ext_map) == "cpp_source"
        assert _classify_file(Path("foo.xyz"), ext_map) == "other"

        assert _matches_any_glob("cmake-build-debug", "cmake-build-debug", ["cmake-build-*"]) == "cmake-build-*"
        assert _matches_any_glob("ok.cpp", "src/ok.cpp", ["*.user"]) is None

        # Create workspace exercising excluded dirs, excluded globs, depth limit, unsupported, too-large
        ws = tmp_path / "ws"
        (ws / "cmake-build-rel").mkdir(parents=True)
        (ws / "cmake-build-rel" / "skip.cpp").write_text("int a;", encoding="utf-8")
        (ws / "third_party").mkdir()
        (ws / "third_party" / "keep.lib").write_bytes(b"abc")
        (ws / "app.user").write_text("user", encoding="utf-8")
        (ws / "notes.xyz").write_text("other", encoding="utf-8")
        (ws / "deep" / "d2" / "d3").mkdir(parents=True)
        (ws / "deep" / "d2" / "d3" / "leaf.cpp").write_text("int x;", encoding="utf-8")
        (ws / "big.cpp").write_text("x" * 2048, encoding="utf-8")

        cov = CoverageStats()
        cfg_lim = AuditConfig(max_directory_depth=1, max_file_size_mb=0.001)
        out = scan_workspace(ws, [ws], cfg_lim, cov, logging.getLogger("test"))
        assert cov.excluded_directories_count >= 1
        assert cov.excluded_files_count >= 1
        assert cov.files_unsupported >= 1
        assert cov.files_skipped_too_large >= 1
        assert cov.partial_audit is True  # depth exceeded
        assert any(f.relative_path == "third_party/keep.lib" for f in out.files)

        # Max files limit
        cov2 = CoverageStats()
        scan_workspace(ws, [ws], AuditConfig(max_files=1), cov2, logging.getLogger("test"))
        assert cov2.partial_audit is True
        assert any("Max discovered file limit" in m for m in cov2.limitations_triggered)


# ---------------------------------------------------------------------------
# discovery/solution_parser.py, vcproj_parser.py, vcxproj_parser.py, build_script_parser.py
# ---------------------------------------------------------------------------
class TestParsers:
    def test_solution_parser_variants_and_errors(self, tmp_path: Path) -> None:
        assert _classify_project_entry("{2150E333-8FDC-42A3-9474-1A3956D46DE8}", "Folder") == "solution_folder"
        assert _classify_project_entry("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}", "a.vcproj") == "cpp_project"
        assert _classify_project_entry("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}", "a.csproj") == "csharp_project"
        assert _classify_project_entry("{00000000-0000-0000-0000-000000000000}", "a.vdproj") == "other_project"

        # Missing file -> failed
        s_missing = parse_solution_file(tmp_path / "nope.sln")
        assert s_missing.parse_status == "failed"

        # Non-solution text -> failed
        not_sln = tmp_path / "junk.sln"
        not_sln.write_text("hello world\n", encoding="utf-8")
        assert parse_solution_file(not_sln).parse_status == "failed"

        # Malformed Project( line + unclosed Project block -> partial
        partial_sln = tmp_path / "partial.sln"
        partial_sln.write_text(
            "Microsoft Visual Studio Solution File, Format Version 9.00\n"
            "Project(broken line\n"
            'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "Unclosed", "u.vcproj", "{11111111-1111-1111-1111-111111111111}"\n',
            encoding="utf-8",
        )
        sp = parse_solution_file(partial_sln)
        assert sp.parse_status == "partial"
        assert len(sp.parse_warnings) >= 2

    def test_vcproj_helpers_and_edge_cases(self, tmp_path: Path) -> None:
        assert _infer_file_role("a.cpp") == "source"
        assert _infer_file_role("a.hpp") == "header"
        assert _infer_file_role("a.rc") == "resource"
        assert _infer_file_role("a.def") == "def"
        assert _infer_file_role("a.manifest") == "manifest"
        assert _infer_file_role("a.idl") == "idl"
        assert _infer_file_role("readme.md") == "other"

        assert _summarize_uniform_or_varies([]) == "unknown"
        assert _summarize_uniform_or_varies(["Unicode", "Unicode"]) == "Unicode"
        assert _summarize_uniform_or_varies(["Unicode", "MBCS"]).startswith("varies")

        assert _parse_bool_attr(None) is None
        assert _parse_bool_attr("true") is True
        assert _parse_bool_attr("false") is False

        # .vsprops + VS2008/VS2003 version + ProjectReference + FileConfiguration ExcludedFromBuild + VCNMakeTool
        vsprops = tmp_path / "base.vsprops"
        vsprops.write_text(
            """<?xml version="1.0"?>
<VisualStudioPropertySheet>
  <UserMacro Name="UMAC" Value="subinc"/>
  <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="$(UMAC)" PreprocessorDefinitions="FROM_SHEET"/>
  <Tool Name="VCLinkerTool" AdditionalLibraryDirectories="libs" AdditionalDependencies="sheet.lib"/>
</VisualStudioPropertySheet>
""",
            encoding="utf-8",
        )
        um, inc, lib, pp, dep = _parse_vsprops_file(vsprops, None, "cp1252")
        assert um["UMAC"] == "subinc" and "FROM_SHEET" in pp and "sheet.lib" in dep

        (tmp_path / "libs").mkdir()
        (tmp_path / "libs" / "sheet.lib").write_bytes(b"lib")
        (tmp_path / "stdafx.cpp").write_text("// pch", encoding="utf-8")

        vc = tmp_path / "App9.vcproj"
        vc.write_text(
            """<?xml version="1.0"?>
<VisualStudioProject ProjectType="Visual C++" Version="9.00" Name="App9" ProjectGUID="{AAAA1111-1111-1111-1111-111111111111}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations>
    <Configuration Name="Debug|Win32" ConfigurationType="0" InheritedPropertySheets="base.vsprops" OutputDirectory="out" IntermediateDirectory="int">
      <Tool Name="VCCLCompilerTool" RuntimeLibrary="1" TreatWChar_tAsBuiltInType="true" ForceConformanceInForLoopScope="true" RuntimeTypeInfo="true"/>
      <Tool Name="VCLinkerTool" OutputFile="$(OutDir)\\App9.exe" ImportLibrary="$(OutDir)\\App9.lib" DelayLoadDLLs="delayed.dll" TargetMachine="1"/>
      <Tool Name="VCNMakeTool" Output="nmake_out.exe"/>
    </Configuration>
  </Configurations>
  <References>
    <ProjectReference ReferencedProjectIdentifier="{BBBB2222-2222-2222-2222-222222222222}" RelativePathToProject="other.vcproj"/>
  </References>
  <Files>
    <Filter Name="Src">
      <File RelativePath=".\\stdafx.cpp">
        <FileConfiguration Name="Debug|Win32" ExcludedFromBuild="true">
          <Tool Name="VCCLCompilerTool" UsePrecompiledHeader="1"/>
        </FileConfiguration>
      </File>
      <File RelativePath=".\\app.def"/>
    </Filter>
  </Files>
</VisualStudioProject>
""",
            encoding="utf-8",
        )
        proj = parse_vcproj_file(vc, tmp_path, [tmp_path], {})
        assert proj.toolset == "vc90 (VS2008)"
        assert "FROM_SHEET" in proj.preprocessor_definitions
        assert len(proj.project_references) == 1
        assert proj.source_files[0].excluded_configs == ["Debug|Win32"]
        assert proj.source_files[0].pch_override["Debug|Win32"] == "Create"
        assert proj.configurations["Debug|Win32"].delay_load_dlls == ["delayed.dll"]

        # Link dep helper direct test
        ctx = MacroContext(primary_root=tmp_path, authorized_roots=[tmp_path])
        assert _resolve_link_dep("sheet.lib", [tmp_path / "libs"], ctx).status == "resolved"
        assert _resolve_link_dep("kernel32.lib", [tmp_path], ctx).status == "literal_name"

        # Wrong root tag & missing file
        wrong_vc = tmp_path / "wrong.vcproj"
        wrong_vc.write_text("<NotAProject/>", encoding="utf-8")
        assert parse_vcproj_file(wrong_vc, tmp_path, [tmp_path], {}).parse_status == "failed"
        assert parse_vcproj_file(tmp_path / "missing.vcproj", tmp_path, [tmp_path], {}).parse_status == "failed"

    def test_vcxproj_cmake_makefile_and_non_cpp_parsers(self, tmp_path: Path) -> None:
        assert _extract_cond_pair("") is None
        assert _extract_cond_pair("'$(Configuration)|$(Platform)'=='Debug|x64'") == "Debug|x64"
        assert _extract_cond_pair("'$(Something)'=='1'") == "__conditional__"

        (tmp_path / "custom.props").write_text("<Project/>", encoding="utf-8")
        (tmp_path / "main.cpp").write_text("int main() {}", encoding="utf-8")
        (tmp_path / "hdr.h").write_text("#pragma once", encoding="utf-8")
        (tmp_path / "res.rc").write_text("", encoding="utf-8")

        vx = tmp_path / "Mod.vcxproj"
        vx.write_text(
            """<?xml version="1.0"?>
<Project ToolsVersion="17.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup>
    <ProjectConfiguration Include="Debug|x64"><Configuration>Debug</Configuration><Platform>x64</Platform></ProjectConfiguration>
  </ItemGroup>
  <Import Project="$(VCTargetsPath)\\Microsoft.Cpp.Default.props"/>
  <Import Project="custom.props"/>
  <PropertyGroup>
    <ProjectGuid>{CCCC3333-3333-3333-3333-333333333333}</ProjectGuid>
    <ProjectName>ModVx</ProjectName>
    <Keyword>Win32Proj</Keyword>
    <RootNamespace>ModNs</RootNamespace>
    <ConfigurationType>DynamicLibrary</ConfigurationType>
    <PlatformToolset>v143</PlatformToolset>
    <CharacterSet>Unicode</CharacterSet>
    <UseOfMfc>Dynamic</UseOfMfc>
    <UseOfAtl>Static</UseOfAtl>
    <OutDir>bin\\</OutDir>
    <IntDir>obj\\</IntDir>
    <TargetName>ModVx</TargetName>
    <TargetExt>.dll</TargetExt>
  </PropertyGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Debug|x64'">
    <ClCompile>
      <AdditionalIncludeDirectories>inc</AdditionalIncludeDirectories>
      <PreprocessorDefinitions>FOO=1</PreprocessorDefinitions>
      <RuntimeLibrary>MultiThreadedDebugDLL</RuntimeLibrary>
      <PrecompiledHeader>Use</PrecompiledHeader>
      <PrecompiledHeaderFile>pch.h</PrecompiledHeaderFile>
      <LanguageStandard>stdcpp20</LanguageStandard>
      <AdditionalOptions>/W4</AdditionalOptions>
    </ClCompile>
    <Link>
      <AdditionalLibraryDirectories>lib</AdditionalLibraryDirectories>
      <AdditionalDependencies>bar.lib</AdditionalDependencies>
      <TargetMachine>MachineX64</TargetMachine>
      <DelayLoadDLLs>dly.dll</DelayLoadDLLs>
      <OutputFile>bin\\ModVx.dll</OutputFile>
    </Link>
  </ItemDefinitionGroup>
  <ItemGroup>
    <ClCompile Include="main.cpp"><ExcludedFromBuild Condition="'$(Configuration)|$(Platform)'=='Debug|x64'">true</ExcludedFromBuild></ClCompile>
    <ClInclude Include="hdr.h"/>
    <ResourceCompile Include="res.rc"/>
    <ProjectReference Include="dep.vcxproj"><Project>{DDDD4444-4444-4444-4444-444444444444}</Project></ProjectReference>
  </ItemGroup>
</Project>
""",
            encoding="utf-8",
        )
        p_vx = parse_vcxproj_file(vx, tmp_path, [tmp_path], {})
        assert p_vx.name == "ModVx"
        assert p_vx.toolset == "v143"
        assert p_vx.configurations["Debug|x64"].target_machine == "x64"
        assert p_vx.source_files[0].excluded_configs == ["Debug|x64"]
        assert len(p_vx.project_references) == 1

        # Error paths for vcxproj
        bad_vx = tmp_path / "bad.vcxproj"
        bad_vx.write_text("<WrongRoot/>", encoding="utf-8")
        assert parse_vcxproj_file(bad_vx, tmp_path, [tmp_path], {}).parse_status == "failed"
        assert parse_vcxproj_file(tmp_path / "missing.vcxproj", tmp_path, [tmp_path], {}).parse_status == "failed"

        # CMakeLists.txt
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "CMakeLists.txt").write_text("project(Sub)\n", encoding="utf-8")
        cm = tmp_path / "CMakeLists.txt"
        cm.write_text(
            "project(MyApp)\n"
            "add_executable(MyApp main.cpp)\n"
            "add_subdirectory(sub)\n"
            "include_directories(PRIVATE inc)\n"
            "target_link_libraries(MyApp PUBLIC foo)\n"
            "find_package(Boost REQUIRED)\n",
            encoding="utf-8",
        )
        p_cm = parse_cmake_file(cm, tmp_path, [tmp_path], {})
        assert p_cm.name == "MyApp"
        assert p_cm.project_type == "Application"
        assert "foo" in p_cm.link_dependencies
        assert "cmake_package:Boost" in p_cm.link_dependencies
        assert parse_cmake_file(tmp_path / "missing_cm", tmp_path, [tmp_path], {}).parse_status == "failed"

        # Makefile
        mk = tmp_path / "Makefile"
        mk.write_text("CFLAGS=-I./inc\nLIBS=-lm custom.lib\n", encoding="utf-8")
        p_mk = parse_makefile_basic(mk)
        assert "./inc" in p_mk.include_directories
        assert "custom.lib" in p_mk.link_dependencies
        assert parse_makefile_basic(tmp_path / "missing_mk").parse_status == "failed"

        # Non-C++ stub + _parse_project_by_path
        cs = tmp_path / "Tool.csproj"
        cs.write_text("<Project/>", encoding="utf-8")
        stub = create_non_cpp_project_stub(cs)
        assert stub.project_type == "NonCpp" and stub.parse_status == "unsupported"
        assert _parse_project_by_path(cs, tmp_path, [tmp_path], AuditConfig(), None, 1024 * 1024).parse_status == "unsupported"

    def test_discovery_orchestrator_standalone_cmake_makefile(self, tmp_path: Path) -> None:
        (tmp_path / "Makefile").write_text("LIBS=extra.lib\n", encoding="utf-8")
        (tmp_path / "CMakeLists.txt").write_text("project(DemoCm)\nadd_library(DemoCm SHARED a.cpp)\n", encoding="utf-8")
        cfg = AuditConfig()
        cat = load_catalog(cfg)
        res = AuditResult(
            metadata=AuditMetadata("id", "t", "0.1", "t0", "t1", 0.0, str(tmp_path), str(tmp_path / "out")),
            coverage=CoverageStats(),
        )
        run_discovery_stage(tmp_path, [tmp_path], cfg, cat, res, logging.getLogger("test"))
        fmts = {p.project_format for p in res.projects}
        assert {"cmake", "makefile"}.issubset(fmts)
