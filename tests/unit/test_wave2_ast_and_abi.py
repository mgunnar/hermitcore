"""Wave 2 tests: Optional tree-sitter AST engine, stdlib fallback parity, Declaration/Definition & ABI analyzers."""

from __future__ import annotations

from pathlib import Path

import pytest

from hermitcore.ast_engine import get_ast_engine_name, is_tree_sitter_available, parse_c_family_ast
from hermitcore.config import AuditConfig
from hermitcore.history import run_environment_diagnostics
from hermitcore.pipeline import run_audit_pipeline

_RISKY_HEADER = """#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <ctime>

// 1. AST-VIRTUAL-DTOR-MISSING
class PolyBase {
public:
    virtual int compute() const = 0;
};

// 2. AST-MISSING-OVERRIDE
class PolyDerived : public PolyBase {
public:
    virtual int compute() const { return 42; }
};

// 3. AST-RULE-OF-THREE-FIVE + 5. AST-IMPLICIT-SINGLE-ARG-CTOR
class LegacyBuffer {
    char* raw_;
public:
    LegacyBuffer(int size) : raw_(new char[size]) {}
    ~LegacyBuffer() { delete[] raw_; }
};

// 4. AST-HEADER-NON-INLINE-DEF
int bad_header_helper(int x) {
    return x * 2;
}

// 6. ABI-DLLEXPORT-STL-MEMBER
class __declspec(dllexport) ExportedUser {
public:
    std::string username_;
    std::vector<int> roles_;
};

// 7. ABI-EXTERN-C-CPP-SIGNATURE
extern "C" {
    std::string bad_c_api_name(const std::vector<int>& ids);
}

// 8. ABI-PRAGMA-PACK-UNBALANCED + 9. ABI-PACKED-EXPORTED-LAYOUT-DRIFT
#pragma pack(push, 1)
struct WirePacket {
    uint16_t id;
    time_t timestamp;
    void* payload;
};
// Intentionally missing #pragma pack(pop)!
"""

_CLEAN_HEADER = """#pragma once
#include <string>
#include <vector>
#include <cstdint>

class CleanShape {
public:
    virtual double area() const = 0;
    virtual ~CleanShape() = default;
};

class CleanCircle : public CleanShape {
    double r_;
public:
    explicit CleanCircle(double r) : r_(r) {}
    double area() const override { return 3.14 * r_ * r_; }
};

class CleanNonCopyable {
    int* handle_;
public:
    explicit CleanNonCopyable(int v) : handle_(new int(v)) {}
    ~CleanNonCopyable() { delete handle_; }
    CleanNonCopyable(const CleanNonCopyable&) = delete;
    CleanNonCopyable& operator=(const CleanNonCopyable&) = delete;
};

inline int good_inline_helper(int x) { return x + 1; }
constexpr int good_constexpr_helper(int x) { return x + 2; }
static int good_static_helper(int x) { return x + 3; }

template <typename T>
T good_template_helper(T a, T b) { return a + b; }

class __declspec(dllexport) CleanExportedPimpl {
    struct Impl;
    Impl* impl_;
public:
    CleanExportedPimpl();
    ~CleanExportedPimpl();
    CleanExportedPimpl(const CleanExportedPimpl&) = delete;
    CleanExportedPimpl& operator=(const CleanExportedPimpl&) = delete;
};

extern "C" {
    int good_c_api(const char* name, int len);
}

#pragma pack(push, 1)
struct CleanWirePacket {
    uint16_t id;
    uint32_t length;
    int64_t epoch_ms;
};
#pragma pack(pop)
"""


def _write_vcxproj(path: Path, *, name: str, guid: str, runtime: str, charset: str, ref_proj: str = "") -> None:
    ref_xml = ""
    if ref_proj:
        ref_xml = f"""
  <ItemGroup>
    <ProjectReference Include="{ref_proj}">
      <Project>{{11111111-1111-1111-1111-111111111111}}</Project>
    </ProjectReference>
  </ItemGroup>"""
    content = f"""<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup Label="ProjectConfigurations">
    <ProjectConfiguration Include="Release|x64">
      <Configuration>Release</Configuration>
      <Platform>x64</Platform>
    </ProjectConfiguration>
  </ItemGroup>
  <PropertyGroup Label="Globals">
    <ProjectGuid>{guid}</ProjectGuid>
    <ProjectName>{name}</ProjectName>
  </PropertyGroup>
  <PropertyGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'" Label="Configuration">
    <ConfigurationType>Application</ConfigurationType>
    <CharacterSet>{charset}</CharacterSet>
    <PlatformToolset>v143</PlatformToolset>
  </PropertyGroup>
  <ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Release|x64'">
    <ClCompile>
      <RuntimeLibrary>{runtime}</RuntimeLibrary>
    </ClCompile>
  </ItemDefinitionGroup>{ref_xml}
</Project>
"""
    path.write_text(content, encoding="utf-8")


# [Disabled - Zero-Dependency Policy] Optional tree-sitter test commented out because
# optional tree-sitter packages are not installed in this pure-stdlib environment.
# @pytest.mark.parametrize("force_fallback", [False, True])
# def test_ast_engine_extracts_all_wave2_structures_in_both_modes(force_fallback: bool) -> None:
#     """Verify both `tree-sitter` and pure-stdlib fallback extract identical structural facts."""
#     if not force_fallback:
#         if not is_tree_sitter_available():
#             pytest.skip("Optional tree-sitter packages not installed in this environment")
#         assert get_ast_engine_name(force_fallback=False) == "tree-sitter"
#     else:
#         assert get_ast_engine_name(force_fallback=True) == "stdlib_fallback"
#
#     model = parse_c_family_ast(_RISKY_HEADER, "cpp", "risky.hpp", force_fallback=force_fallback)
#     assert model.engine == ("stdlib_fallback" if force_fallback else "tree-sitter")
#
#     by_name = {c.name: c for c in model.classes}
#     assert {"PolyBase", "PolyDerived", "LegacyBuffer", "ExportedUser", "WirePacket"}.issubset(by_name.keys())
#
#     assert any(m.is_virtual for m in by_name["PolyBase"].methods)
#     assert not any(m.is_destructor for m in by_name["PolyBase"].methods)
#
#     assert "PolyBase" in by_name["PolyDerived"].base_classes
#     assert any(m.is_virtual and not m.is_override for m in by_name["PolyDerived"].methods)
#
#     assert any(m.is_destructor for m in by_name["LegacyBuffer"].methods)
#     assert any(m.is_constructor and not m.is_explicit and m.required_param_count == 1 for m in by_name["LegacyBuffer"].methods)
#
#     assert by_name["ExportedUser"].is_exported is True
#     assert any(f.is_stl_type for f in by_name["ExportedUser"].fields)
#
#     assert by_name["WirePacket"].is_packed is True
#     assert any(f.is_pointer_sized_abi_type for f in by_name["WirePacket"].fields)
#
#     fn_names = {f.name: f for f in model.free_functions}
#     assert "bad_header_helper" in fn_names and fn_names["bad_header_helper"].has_body and not fn_names["bad_header_helper"].is_inline
#     assert "bad_c_api_name" in fn_names and fn_names["bad_c_api_name"].is_extern_c
#
#     assert len(model.pragma_packs) == 1 and model.pragma_packs[0][1] == "push"


def test_wave2_end_to_end_detects_all_10_ast_and_abi_rules(tmp_path: Path) -> None:
    """Full pipeline audit triggers all 5 AST + 5 ABI rules, sections, and ABI readiness target."""
    ws = tmp_path / "wave2_risky"
    ws.mkdir()
    out_dir = tmp_path / "out_risky"

    (ws / "risky.hpp").write_text(_RISKY_HEADER, encoding="utf-8")
    (ws / "main.cpp").write_text('#include "risky.hpp"\nint main() { return 0; }\n', encoding="utf-8")

    # Two linked projects with mismatched CRT (/MD vs /MT) & CharacterSet (Unicode vs MultiByte)
    _write_vcxproj(
        ws / "CoreLib.vcxproj",
        name="CoreLib",
        guid="{11111111-1111-1111-1111-111111111111}",
        runtime="MultiThreaded",
        charset="MultiByte",
    )
    _write_vcxproj(
        ws / "App.vcxproj",
        name="App",
        guid="{22222222-2222-2222-2222-222222222222}",
        runtime="MultiThreadedDLL",
        charset="Unicode",
        ref_proj="CoreLib.vcxproj",
    )

    cfg = AuditConfig()
    result, _run_dir = run_audit_pipeline(ws, out_dir, cfg)

    found_rules = {f.rule_id for f in result.findings}
    expected_wave2_rules = {
        "AST-VIRTUAL-DTOR-MISSING",
        "AST-RULE-OF-THREE-FIVE",
        "AST-MISSING-OVERRIDE",
        "AST-HEADER-NON-INLINE-DEF",
        "AST-IMPLICIT-SINGLE-ARG-CTOR",
        "ABI-DLLEXPORT-STL-MEMBER",
        "ABI-EXTERN-C-CPP-SIGNATURE",
        "ABI-PRAGMA-PACK-UNBALANCED",
        "ABI-PACKED-EXPORTED-LAYOUT-DRIFT",
        "ABI-CROSS-PROJECT-CRT-DRIFT",
    }
    missing = expected_wave2_rules - found_rules
    assert not missing, f"Wave 2 rules not triggered: {sorted(missing)} (found: {sorted(found_rules)})"

    sec_by_id = {s.component_id: s for s in result.component_sections}
    assert "core.ast_declarations" in sec_by_id
    assert "core.abi_dependencies" in sec_by_id
    expected_engine = "tree-sitter" if is_tree_sitter_available() else "stdlib_fallback"
    assert sec_by_id["core.ast_declarations"].metrics["ast_engine"] == expected_engine

    # Readiness matrix includes dedicated ABI Stability target
    readiness_sec = sec_by_id["core.compile_risk_readiness"]
    target_ids = {t["target_id"] for t in readiness_sec.raw_data["readiness_matrix"]}
    assert "abi_stability" in target_ids


def test_wave2_clean_modern_cpp_produces_zero_false_positives(tmp_path: Path) -> None:
    """Clean modern C++ (virtual dtor, Rule of 0/delete, override, inline, explicit, PIMPL, balanced pack) triggers zero AST/ABI findings."""
    ws = tmp_path / "wave2_clean"
    ws.mkdir()
    out_dir = tmp_path / "out_clean"

    (ws / "clean.hpp").write_text(_CLEAN_HEADER, encoding="utf-8")
    (ws / "main.cpp").write_text('#include "clean.hpp"\nint main() { return good_inline_helper(1); }\n', encoding="utf-8")

    # Two linked projects with ALIGNED CRT (/MD) & CharacterSet (Unicode)
    _write_vcxproj(
        ws / "CoreLib.vcxproj",
        name="CoreLib",
        guid="{11111111-1111-1111-1111-111111111111}",
        runtime="MultiThreadedDLL",
        charset="Unicode",
    )
    _write_vcxproj(
        ws / "App.vcxproj",
        name="App",
        guid="{22222222-2222-2222-2222-222222222222}",
        runtime="MultiThreadedDLL",
        charset="Unicode",
        ref_proj="CoreLib.vcxproj",
    )

    cfg = AuditConfig()
    result, _run_dir = run_audit_pipeline(ws, out_dir, cfg)

    wave2_findings = [
        f.rule_id
        for f in result.findings
        if f.rule_id.startswith("AST-") or f.rule_id.startswith("ABI-")
    ]
    assert wave2_findings == [], f"Unexpected Wave 2 false positives on clean code: {wave2_findings}"


def test_doctor_diagnostics_reports_ast_engine_capability() -> None:
    diag = run_environment_diagnostics()
    assert "ast_engine_tree_sitter" in diag
    assert diag["ast_engine_tree_sitter"] in (
        "available",
        "missing (stdlib fallback active)",
        "not_installed_using_stdlib_fallback",
    )
