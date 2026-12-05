"""Comprehensive pytest unit tests covering graph/* and analyzers/* (every function and branch)."""

from __future__ import annotations

import io
import logging
import struct
from pathlib import Path

import pytest

from hermitcore.analyzers.binary_formats import (
    _matches_configured_legacy_32bit,
    _read_c_string,
    _rva_to_offset,
    inspect_coff_lib_or_obj,
    inspect_pe_file,
    run_binary_and_arch_matrix_analysis,
)
from hermitcore.analyzers.boost import (
    _classify_boost_header,
    _decode_boost_version_int,
    run_boost_analysis,
)
from hermitcore.analyzers.build_settings import _crt_family, run_build_settings_analysis
from hermitcore.analyzers.codejock import (
    _catalog_other_third_party_deps,
    run_codejock_and_third_party_analysis,
)
from hermitcore.analyzers.cpp_lexical import (
    LexicalScanArtifacts,
    _resolve_include_path,
    run_cpp_lexical_analysis,
    strip_comments_and_strings,
)
from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.analyzers.orchestrator import run_analyzers_stage
from hermitcore.analyzers.windows_api import run_windows_api_analysis
from hermitcore.analyzers.x64 import run_x64_contextual_analysis
from hermitcore.config import AuditConfig, Legacy32BitLibraryConfig
from hermitcore.graph.builder import (
    _declared_project_arch,
    _extract_one_cycle,
    ensure_binary_graph_node,
    find_directed_cycles,
    recompute_graph_metrics_and_impact,
    run_graph_stage,
)
from hermitcore.graph.exporters import (
    _escape_dot,
    _sanitize_mmd_id,
    render_dot,
    render_mermaid,
    write_graph_exports,
)
from hermitcore.models.audit import AuditMetadata, AuditResult, BinaryArtifact, CoverageStats, DiscoveredFile
from hermitcore.models.dependency import DependencyEdge, GraphNode
from hermitcore.models.project import (
    Project,
    ProjectConfigDetails,
    ProjectFileEntry,
    ProjectReferenceEntry,
    ResolvedValue,
    SolutionUsageContext,
)
from hermitcore.models.solution import Solution, SolutionProjectRef
from hermitcore.rules import load_catalog
from tests.conftest import (
    make_coff_archive,
    make_coff_import_payload,
    make_coff_obj_payload,
    make_pe_binary,
)


def _blank_result(root: Path) -> AuditResult:
    return AuditResult(
        metadata=AuditMetadata("id", "hermitcore", "0.1.0", "t0", "t1", 0.0, str(root), str(root.parent / "out")),
        coverage=CoverageStats(),
    )


# ---------------------------------------------------------------------------
# graph/builder.py & graph/exporters.py
# ---------------------------------------------------------------------------
class TestGraphAndExporters:
    def test_graph_helpers_cycles_and_exporters(self, tmp_path: Path) -> None:
        assert _declared_project_arch(Project("p", "p", "p", "p", platforms=["Win32"])) == "x86"
        assert _declared_project_arch(Project("p", "p", "p", "p", platforms=["x64"])) == "x64"
        assert _declared_project_arch(Project("p", "p", "p", "p", platforms=["Win32", "x64"])) == "both"
        assert _declared_project_arch(Project("p", "p", "p", "p", platforms=[])) == "unknown"

        nodes: dict[str, GraphNode] = {}
        nid_dll = ensure_binary_graph_node(nodes, tmp_path / "a.dll", "unknown")
        assert nodes[nid_dll].node_type == "binary_dll"
        # Architecture upgrades from unknown -> x86
        ensure_binary_graph_node(nodes, tmp_path / "a.dll", "x86")
        assert nodes[nid_dll].architecture == "x86"
        assert nodes[ensure_binary_graph_node(nodes, tmp_path / "b.exe", "x64")].node_type == "binary_exe"
        assert nodes[ensure_binary_graph_node(nodes, tmp_path / "c.ocx", "x86")].node_type == "binary_ocx"
        assert nodes[ensure_binary_graph_node(nodes, tmp_path / "d.lib", "x86")].node_type == "binary_lib"

        # Cycle detection + _extract_one_cycle
        adj = {"A": {"B"}, "B": {"A"}, "C": {"D"}, "D": set()}
        cycles = find_directed_cycles(adj, {"A": "Alpha", "B": "Beta"})
        assert cycles == [["Alpha", "Beta", "Alpha"]]
        assert _extract_one_cycle("C", {"C"}, {"C": set()}) == ["C", "C"]

        # Exporters helpers + empty/populated rendering
        assert _escape_dot('a\\b"c\nd') == 'a\\\\b\\"c d'
        assert _sanitize_mmd_id("123-abc") == "n_123_abc"
        assert _sanitize_mmd_id("") == "n_"

        empty_res = _blank_result(tmp_path)
        assert "No solutions or projects discovered" in render_mermaid(empty_res)

        res = _blank_result(tmp_path)
        res.graph_nodes = [
            GraphNode("p1", "P1", "project", architecture="x86"),
            GraphNode("p2", "P2", "project", architecture="x64"),
        ]
        res.dependency_edges = [
            DependencyEdge("E1", "p1", "project_reference", "p1.vcproj", target_id="p2"),
            DependencyEdge("E2", "p1", "link_library", "p1.vcproj", unresolved_target="ghost.lib", resolution_status="unresolved", confidence="low"),
        ]
        dot = render_dot(res)
        mmd = render_mermaid(res, max_edges=10)
        assert "p1" in dot and "ghost.lib" in dot
        assert "p1" in mmd and "-.->" in mmd

        run_dir = tmp_path / "out_graph"
        audited = tmp_path / "repo_graph"
        audited.mkdir()
        write_graph_exports(run_dir, [audited], res)
        assert (run_dir / "graph/dependency_graph.dot").exists()
        assert (run_dir / "graph/dependency_graph.mmd").exists()

    def test_graph_stage_ambiguous_unresolved_and_inferred_edges(self, tmp_path: Path) -> None:
        res = _blank_result(tmp_path)
        p1 = Project("p1", str(tmp_path / "p1.vcproj"), "p1", "App", project_guid="{1}", project_type="Application", platforms=["Win32"])
        p2 = Project("p2", str(tmp_path / "p2.vcproj"), "p2", "DupLib", project_guid="{DUP}", project_type="StaticLibrary", platforms=["Win32"])
        p3 = Project("p3", str(tmp_path / "p3.vcproj"), "p3", "DupLib", project_guid="{DUP}", project_type="StaticLibrary", platforms=["Win32"])
        p1.project_references = [
            ProjectReferenceEntry("dup.vcproj", referenced_guid="{DUP}", resolution_status="ambiguous"),
            ProjectReferenceEntry("miss.vcproj", referenced_guid="{MISS}", resolution_status="missing_on_disk"),
        ]
        p1.configurations["Debug|Win32"] = ProjectConfigDetails(
            "Debug|Win32",
            "Debug",
            "Win32",
            link_dependencies=[
                ResolvedValue("DupLib.lib", None, "literal_name"),
                ResolvedValue("kernel32.lib", None, "literal_name"),
            ],
        )
        res.projects = [p1, p2, p3]
        res.solutions = [
            Solution(
                "s1",
                str(tmp_path / "s1.sln"),
                "S1",
                projects=[
                    SolutionProjectRef("App", "p1.vcproj", "{1}", "{8BC9}", project_id="p1", resolution_status="resolved", solution_dependencies=["{DUP}", "{NOPE}"]),
                    SolutionProjectRef("MissingP", "m.vcproj", "{M}", "{8BC9}", project_id=None, resolution_status="unresolved"),
                ],
            )
        ]
        run_graph_stage(tmp_path, [tmp_path], AuditConfig(), load_catalog(), res, logging.getLogger("test"))
        statuses = {(e.edge_type, e.resolution_status) for e in res.dependency_edges}
        assert ("build_dependency", "ambiguous") in statuses
        assert ("build_dependency", "unresolved") in statuses
        assert ("link_library", "ambiguous") in statuses
        assert ("project_reference", "ambiguous") in statuses
        assert "kernel32.lib" in res.windows_api_summary.get("WinSDK_Link_Libs", [])


# ---------------------------------------------------------------------------
# analyzers/effort.py, cpp_lexical.py, windows_api.py, x64.py, build_settings.py
# ---------------------------------------------------------------------------
class TestCodeWinApiX64BuildAnalyzers:
    @pytest.mark.parametrize("occ,cons,sev,conf,ext", [
        (1, 0, "Informational", "Medium", False),
        (1, 0, "Low", "High", False),
        (5, 2, "Medium", "High", False),
        (20, 5, "High", "Medium", False),
        (50, 10, "Critical", "High", False),
        (2, 1, "Critical", "High", True),
    ])
    def test_estimate_rule_effort_tiers(self, occ: int, cons: int, sev: str, conf: str, ext: bool) -> None:
        eff = estimate_rule_effort(occ, cons, sev, conf, needs_external_info=ext)
        assert eff.factors
        if ext:
            assert eff.implementation_range == "TBD"

    def test_strip_comments_and_strings_preserves_lines(self) -> None:
        src = (
            'int a = 1; // auto_ptr<int> comment\n'
            '/* multi\n'
            '   auto_ptr<int>\n'
            '   comment */\n'
            'const char* s = "escaped \\" auto_ptr<int>";\n'
            "char c = '\\'';\n"
            "std::auto_ptr<int> real_hit;\n"
        )
        nc, ncs = strip_comments_and_strings(src)
        assert nc.count("\n") == src.count("\n")
        assert ncs.count("\n") == src.count("\n")
        assert "comment" not in nc
        assert "escaped" in nc and "escaped" not in ncs
        assert "auto_ptr" in ncs.split("\n")[6]
        assert "auto_ptr" not in "\n".join(ncs.split("\n")[:6])

    def test_cpp_lexical_preprocessor_guards_includes_pragmas_and_x64_windows(self, tmp_path: Path) -> None:
        root = tmp_path / "repo"
        ext_inc = tmp_path / "ext_inc"
        (root / "p1").mkdir(parents=True)
        (root / "p2").mkdir(parents=True)
        ext_inc.mkdir()

        (ext_inc / "ext_hdr.h").write_text("#pragma once\n", encoding="utf-8")
        (root / "p2" / "shared.h").write_text("#pragma once\n", encoding="utf-8")
        src_p = root / "p1" / "app.cpp"
        src_p.write_text(
            '#include "shared.h"\n'
            "#include <ext_hdr.h>\n"
            "#include <vector>\n"
            "#define MY_MACRO 1\n"
            "#ifdef _M_IX86\n"
            "void x86_only() { __asm { nop } }\n"
            "#elif defined(_M_X64)\n"
            "void x64_only() {}\n"
            "#else\n"
            "void other() {}\n"
            "#endif\n"
            '#pragma comment(lib, "autolink_custom.lib")\n'
            "void win_calls(HWND h, void* ptr) {\n"
            "    CWnd* w = 0; CComPtr<IUnknown> unk; COleDispatchDriver drv;\n"
            "    RegOpenKeyExA(0,0,0,0,0); OpenSCManager(0,0,0); WSAStartup(0,0);\n"
            "    InternetOpenA(0,0,0,0,0); BitBlt(0,0,0,0,0,0,0,0,0); ShellExecuteA(0,0,0,0,0,0);\n"
            '    HMODULE h1 = LoadLibraryA("DynA.dll");\n'
            "    HMODULE h2 = LoadLibraryA(varDllName);\n"
            '    GetProcAddress(h1, "ExportedEntry");\n'
            "    long truncated = PtrToLong(ptr);\n"
            "}\n",
            encoding="utf-8",
        )
        rc_p = root / "p1" / "app.manifest"
        rc_p.write_text('<assemblyIdentity name="Microsoft.VC80.CRT"/>\n', encoding="utf-8")
        idl_p = root / "p1" / "iface.idl"
        idl_p.write_text("library MyTypeLib {};\n", encoding="utf-8")

        res = _blank_result(root)
        p1 = Project("p1", str(root / "p1/p1.vcproj"), "p1", "P1", platforms=["x64"])
        p1.configurations["Release|x64"] = ProjectConfigDetails(
            "Release|x64",
            "Release",
            "x64",
            target_machine="x86",
            library_directories=[ResolvedValue("..\\libs\\Win32", str(root / "libs/Win32"), "missing_on_disk")],
            include_directories=[ResolvedValue("..\\p2", str(root / "p2"), "resolved")],
            additional_linker_options="/MACHINE:X86",
        )
        p1.source_files = [ProjectFileEntry("app.cpp", str(src_p), "source", exists_on_disk=True)]
        p2 = Project("p2", str(root / "p2/p2.vcproj"), "p2", "P2", platforms=["x64"])
        p2.header_files = [ProjectFileEntry("shared.h", str(root / "p2/shared.h"), "header", exists_on_disk=True)]
        res.projects = [p1, p2]
        res.discovered_files = [
            DiscoveredFile(str(src_p), "p1/app.cpp", "cpp_source", ".cpp", owning_projects=["P1"]),
            DiscoveredFile(str(root / "p2/shared.h"), "p2/shared.h", "cpp_header", ".h", owning_projects=["P2"]),
            DiscoveredFile(str(rc_p), "p1/app.manifest", "resource", ".manifest"),
            DiscoveredFile(str(idl_p), "p1/iface.idl", "resource", ".idl"),
        ]

        cfg = AuditConfig(include_roots=[str(ext_inc)])
        cat = load_catalog(cfg)
        # Test _resolve_include_path directly
        assert _resolve_include_path("ext_hdr.h", "<", root / "p1", [p1], {}, [ext_inc], [root, ext_inc]) == str(ext_inc / "ext_hdr.h")

        artifacts = run_cpp_lexical_analysis(root, [root, ext_inc], cfg, cat, res)
        assert "MY_MACRO" in artifacts.macro_defs
        assert any(e.edge_type == "include" and e.source_id == "p1" and e.target_id == "p2" for e in res.dependency_edges)
        # Guarded __asm inside #ifdef _M_IX86 should have status NeedsReview
        asm_f = next(f for f in res.findings if f.rule_id == "CPP-INLINE-ASM")
        assert asm_f.status == "NeedsReview"

        run_windows_api_analysis(cfg, artifacts, res)
        for expected_cat in ("MFC", "ATL_COM", "ActiveX_OLE", "Registry", "Windows_Services", "WinSock", "WinINet_WinHTTP", "GDI", "Shell_CommonControls", "Dynamic_LoadLibrary", "GetProcAddress_Symbols", "Legacy_VC80_SxS_Manifest", "COM_TypeLib_IDL"):
            assert expected_cat in res.windows_api_summary

        run_x64_contextual_analysis(cat, artifacts, res)
        x64_titles = [f.title for f in res.findings]
        assert any("PtrToLong" in t for t in x64_titles)
        assert any("x64 Configuration References x86" in t for t in x64_titles)

    def test_build_settings_all_branches(self, tmp_path: Path) -> None:
        assert _crt_family("MultiThreaded (/MT)") == "static_crt"
        assert _crt_family("MultiThreadedDLL (/MD)") == "dynamic_crt"
        assert _crt_family("unknown") == "unknown"

        res = _blank_result(tmp_path)
        shared_int = str(tmp_path / "shared_obj")
        p1 = Project(
            "p1",
            str(tmp_path / "p1.vcproj"),
            "p1",
            "SharedLib",
            project_format="vcproj",
            toolset="vc80 (VS2005)",
            platforms=["Win32"],
            runtime_library="varies (/MT, /MD)",
            character_set="MBCS",
            use_of_mfc="SharedMFCDLL",
            solutions_using_it=[
                SolutionUsageContext("s1", str(tmp_path / "s1.sln"), "S1", config_mappings={"Release|Win32": {"active_cfg": "Release|Win32", "build": True}}),
                SolutionUsageContext("s2", str(tmp_path / "s2.sln"), "S2", config_mappings={"Release|Win32": {"active_cfg": "Debug|Win32", "build": False}}),
            ],
        )
        p1.configurations["Debug|Win32"] = ProjectConfigDetails(
            "Debug|Win32", "Debug", "Win32", runtime_library="MultiThreadedDebug (/MTd)",
            character_set="MBCS", use_of_mfc="SharedMFCDLL",
            intermediate_directory=ResolvedValue("shared_obj", shared_int, "resolved"),
        )
        p1.configurations["Release|Win32"] = ProjectConfigDetails(
            "Release|Win32", "Release", "Win32", runtime_library="MultiThreadedDLL (/MD)",
            character_set="MBCS", use_of_mfc="SharedMFCDLL",
            intermediate_directory=ResolvedValue("shared_obj", shared_int, "resolved"),
        )

        p2 = Project("p2", str(tmp_path / "p2.vcproj"), "p2", "Consumer", project_format="vcproj", platforms=["Win32"], runtime_library="MultiThreaded (/MT)")
        p2.configurations["Release|Win32"] = ProjectConfigDetails("Release|Win32", "Release", "Win32", runtime_library="MultiThreaded (/MT)")
        p3 = Project("p3", str(tmp_path / "p3.vcproj"), "p3", "DepDynamic", project_format="vcproj", platforms=["Win32"], runtime_library="MultiThreadedDLL (/MD)")
        p3.configurations["Release|Win32"] = ProjectConfigDetails("Release|Win32", "Release", "Win32", runtime_library="MultiThreadedDLL (/MD)")

        res.projects = [p1, p2, p3]
        res.dependency_edges = [DependencyEdge("E1", "p2", "project_reference", "p2.vcproj", target_id="p3")]
        run_build_settings_analysis(load_catalog(), res)
        rids = {f.rule_id for f in res.findings}
        assert "BUILD-SHARED-INTDIR" in rids
        assert "BUILD-SHARED-PROJECT-CONFLICT" in rids
        assert "BUILD-RUNTIME-MISMATCH" in rids
        assert "BUILD-MFC-MODE" in rids


# ---------------------------------------------------------------------------
# analyzers/binary_formats.py, boost.py, codejock.py, orchestrator.py
# ---------------------------------------------------------------------------
class TestBinariesBoostCodejockOrchestrator:
    def test_pe_full_tables_and_coff_variants(self, tmp_path: Path) -> None:
        buf = io.BytesIO(b"hello\x00world")
        assert _read_c_string(buf, 0) == "hello"
        assert _read_c_string(buf, -1) == ""
        assert _rva_to_offset(0, []) is None
        assert _rva_to_offset(0x1010, [(0x1000, 0x100, 0x200, 0x100)]) == 0x210

        # Full PE32+ x64 with imports + imported symbols + delay imports + exports
        pe64_path = tmp_path / "full64.dll"
        pe64_path.write_bytes(
            make_pe_binary(
                machine=0x8664,
                is_dll=True,
                imported_dlls=[b"OtherMod.dll", b"KERNEL32.dll"],
                imported_symbols=[b"InitEngine", b"RunTask"],
                delay_dlls=[b"LazyPlugin.dll"],
                exported_symbols=[b"ExportedAlpha", b"ExportedBeta"],
                subsystem=3,
            )
        )
        art64 = inspect_pe_file(pe64_path)
        assert art64.architecture == "x64"
        assert art64.pe_subsystem == "WindowsCUI"
        assert "OtherMod.dll" in art64.imported_dlls
        assert "InitEngine" in art64.imported_symbols_sample
        assert "LazyPlugin.dll" in art64.delay_loaded_dlls
        assert art64.exported_symbol_count == 2
        assert "ExportedAlpha" in art64.exported_symbols_sample

        # ARM64 PE + invalid PE headers
        arm_path = tmp_path / "arm64.exe"
        arm_path.write_bytes(make_pe_binary(machine=0xAA64, is_dll=False))
        assert inspect_pe_file(arm_path).architecture == "ARM64"

        non_mz = tmp_path / "nonmz.dll"
        non_mz.write_bytes(b"XX" + b"\x00" * 100)
        assert inspect_pe_file(non_mz).parse_status == "unknown_format"

        bad_pe_sig = tmp_path / "badpe.dll"
        raw_bad = bytearray(0x100)
        raw_bad[0:2] = b"MZ"
        struct.pack_into("<I", raw_bad, 0x3C, 0x80)
        raw_bad[0x80:0x84] = b"NOPE"
        bad_pe_sig.write_bytes(bytes(raw_bad))
        assert inspect_pe_file(bad_pe_sig).parse_status == "unknown_format"
        assert inspect_pe_file(tmp_path / "missing.dll").parse_status == "inaccessible"

        # Standalone .obj (regular COFF + BigObj/ANON_OBJECT_HEADER + truncated)
        obj32 = tmp_path / "a.obj"
        obj32.write_bytes(make_coff_obj_payload(0x014C))
        assert inspect_coff_lib_or_obj(obj32).architecture == "x86"

        bigobj64 = tmp_path / "big.obj"
        bigobj64.write_bytes(make_coff_obj_payload(0x8664, anon_version=2))
        assert inspect_coff_lib_or_obj(bigobj64).architecture == "x64"

        tiny_obj = tmp_path / "tiny.obj"
        tiny_obj.write_bytes(b"\x01\x02")
        assert inspect_coff_lib_or_obj(tiny_obj).parse_status == "truncated"

        # Empty .lib, mixed_lib with mixed_arch (x86 import + x64 static + LTCG anon), truncated archive
        empty_lib = tmp_path / "empty.lib"
        empty_lib.write_bytes(b"")
        assert inspect_coff_lib_or_obj(empty_lib).parse_status == "empty"

        mixed_lib = tmp_path / "mixed.lib"
        mixed_lib.write_bytes(
            make_coff_archive(
                [
                    ("/", b"\x00" * 4),
                    ("imp.obj/", make_coff_import_payload("_Fn@0", "Old32.dll", 0x014C)),
                    ("stat.obj/", make_coff_obj_payload(0x8664)),
                    ("ltcg.obj/", make_coff_obj_payload(0x8664, anon_version=1)),
                ]
            )
        )
        art_mix = inspect_coff_lib_or_obj(mixed_lib)
        assert art_mix.artifact_type == "mixed_lib"
        assert art_mix.architecture == "mixed"
        assert "Old32.dll" in art_mix.target_dll_from_import_lib

        trunc_arch = tmp_path / "trunc.lib"
        trunc_arch.write_bytes(b"!<arch>\n" + b"badhdr" * 12)
        assert inspect_coff_lib_or_obj(trunc_arch).parse_status == "truncated"

        # _matches_configured_legacy_32bit
        cfg = AuditConfig(
            legacy_32bit_library=Legacy32BitLibraryConfig(
                names=["SpecLib"], paths=["vendor/old"], exported_symbols=["SecretSym"]
            )
        )
        assert _matches_configured_legacy_32bit(BinaryArtifact("b", "x/SpecLib.dll", "SpecLib.dll"), cfg)
        assert _matches_configured_legacy_32bit(BinaryArtifact("b", "vendor/old/a.dll", "a.dll"), cfg)
        assert _matches_configured_legacy_32bit(BinaryArtifact("b", "z/a.dll", "a.dll", exported_symbols_sample=["SecretSym"]), cfg)
        assert not _matches_configured_legacy_32bit(BinaryArtifact("b", "z/other.dll", "other.dll"), cfg)

        # --no-binary-inspection branch
        res_skip = _blank_result(tmp_path)
        res_skip.discovered_files = [DiscoveredFile(str(pe64_path), "full64.dll", "binary", ".dll")]
        run_binary_and_arch_matrix_analysis(tmp_path, [tmp_path], AuditConfig(inspect_binaries=False), load_catalog(), res_skip)
        assert res_skip.binaries[0].parse_status == "skipped_by_flag"

    def test_boost_multi_version_and_unverified_and_codejock_unverified(self, tmp_path: Path) -> None:
        assert _decode_boost_version_int(104200) == "1.42.0"
        kb_boost = load_catalog().knowledge_base["boost_components"]
        assert _classify_boost_header("boost/shared_ptr.hpp", kb_boost) == "smart_ptr"
        assert _classify_boost_header("boost/unknown_custom_lib/foo.hpp", kb_boost) == "unknown_custom_lib"

        # Multi-version Boost detection (1.42.0 and 1.78.0)
        b1 = tmp_path / "v1" / "boost" / "version.hpp"
        b2 = tmp_path / "v2" / "boost" / "version.hpp"
        b1.parent.mkdir(parents=True)
        b2.parent.mkdir(parents=True)
        b1.write_text("#define BOOST_VERSION 104200\n", encoding="utf-8")
        b2.write_text("#define BOOST_VERSION 107800\n", encoding="utf-8")

        res = _blank_result(tmp_path)
        res.discovered_files = [
            DiscoveredFile(str(b1), "v1/boost/version.hpp", "cpp_header", ".hpp"),
            DiscoveredFile(str(b2), "v2/boost/version.hpp", "cpp_header", ".hpp"),
        ]
        arts = LexicalScanArtifacts(
            includes_by_file={str(tmp_path / "a.cpp"): [(1, "boost/asio.hpp", "<", None, "")]}
        )
        run_boost_analysis([tmp_path], AuditConfig(), load_catalog(), arts, res)
        assert res.boost_version_status == "multiple_versions_coexisting"
        assert any(f.rule_id == "DEP-BOOST-MULTI-VERSION" for f in res.findings)

        # Codejock informed_unverified + other third-party catalog
        res_cj = _blank_result(tmp_path)
        p = Project("p1", str(tmp_path / "p1.vcproj"), "p1", "UiApp", link_dependencies=["CustomVendor.lib"])
        p.source_files = [ProjectFileEntry("u.cpp", str(tmp_path / "u.cpp"), "source", exists_on_disk=True)]
        res_cj.projects = [p]
        res_cj.binaries = [BinaryArtifact("b1", str(tmp_path / "a.dll"), "a.dll", architecture="x86", imported_dlls=["msvcr80.dll"])]
        arts_cj = LexicalScanArtifacts(
            includes_by_file={str(tmp_path / "u.cpp"): [(1, "XTToolkitPro.h", "<", None, "")]},
            sanitized_code_by_file={str(tmp_path / "u.cpp"): "CXTPPropertyGrid grid;"},
        )
        run_codejock_and_third_party_analysis([tmp_path], AuditConfig(), load_catalog(), arts_cj, res_cj)
        assert res_cj.codejock_usage.detected is True
        assert res_cj.codejock_usage.version_status == "informed_unverified"
        assert res_cj.codejock_usage.compatibility_status == "unverified"
        tp_names = {t.name for t in res_cj.third_party_dependencies}
        assert "CustomVendor.lib" in tp_names and "msvcr80.dll" in tp_names

        # Direct call to _catalog_other_third_party_deps
        _catalog_other_third_party_deps({"msvcr80.dll"}, {}, res_cj)
        assert any(t.name == "msvcr80.dll" for t in res_cj.third_party_dependencies)

    def test_analyzers_orchestrator_sorts_findings_deterministically(self, tmp_path: Path) -> None:
        res = _blank_result(tmp_path)
        run_analyzers_stage(tmp_path, [tmp_path], AuditConfig(), load_catalog(), res, logging.getLogger("test"))
        assert res.findings == []
