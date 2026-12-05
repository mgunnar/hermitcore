"""Unit and integration tests for distinct C and C++ language modules and `.h` header classification."""

from __future__ import annotations

from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.languages.common.header_classifier import classify_c_family_file
from hermitcore.models.project import Project, ProjectConfigDetails, ProjectFileEntry
from hermitcore.pipeline import run_audit_pipeline


def test_header_classifier_distinguishes_c_cpp_shared_and_ambiguous(tmp_path: Path) -> None:
    # 1. Explicit .c and .cpp
    c_file = tmp_path / "mod.c"
    cpp_file = tmp_path / "mod.cpp"
    assert classify_c_family_file(c_file, "int x;", "int x;", []).language == "c"
    assert classify_c_family_file(cpp_file, "int x;", "int x;", []).language == "cpp"

    # 2. .c forced to C++ via /TP
    tp_proj = Project(
        id="p_tp",
        path=str(tmp_path / "tp.vcproj"),
        canonical_path=str(tmp_path / "tp.vcproj").lower(),
        name="TP",
        configurations={"Release|Win32": ProjectConfigDetails("Release|Win32", "Release", "Win32", additional_compiler_options="/TP")},
    )
    assert classify_c_family_file(c_file, "int x;", "int x;", [tp_proj]).language == "cpp"

    # 3. .h with C++ syntax -> cpp
    h_cpp = tmp_path / "widget.h"
    assert classify_c_family_file(h_cpp, "namespace ui { class Button {}; }", "namespace ui { class Button {}; }", []).language == "cpp"

    # 4. .h with extern "C" / __cplusplus -> c_and_cpp
    h_dual = tmp_path / "api.h"
    dual_code = '#ifdef __cplusplus\nextern "C" {\n#endif\nint api_init(void);\n#ifdef __cplusplus\n}\n#endif\n'
    assert classify_c_family_file(h_dual, dual_code, dual_code, []).language == "c_and_cpp"

    # 5. .h owned by C-only project -> c
    c_proj = Project(
        id="p_c",
        path=str(tmp_path / "clib.vcproj"),
        canonical_path=str(tmp_path / "clib.vcproj").lower(),
        name="CLib",
        source_files=[ProjectFileEntry(raw_path="core.c")],
    )
    h_c = tmp_path / "core.h"
    assert classify_c_family_file(h_c, "int compute(int a);", "int compute(int a);", [c_proj]).language == "c"

    # 6. Standalone .h with no markers and no owning project -> ambiguous_c_or_cpp with uncertainty
    h_amb = tmp_path / "standalone.h"
    cls = classify_c_family_file(h_amb, "int helper(int a);", "int helper(int a);", [])
    assert cls.language == "ambiguous_c_or_cpp"
    assert cls.uncertainty != ""


def test_c_and_cpp_modules_do_not_cross_apply_language_rules(tmp_path: Path) -> None:
    root = tmp_path / "mixed_repo"
    out = tmp_path / "out"
    (root / "c_lib").mkdir(parents=True)
    (root / "cpp_app").mkdir(parents=True)

    # Pure C project using valid C `register` keyword, removed C11 `gets()`, and `strcpy()`
    (root / "c_lib" / "c_api.h").write_text(
        "int c_copy(char* dst, const char* src);\n",
        encoding="utf-8",
    )
    (root / "c_lib" / "c_api.c").write_text(
        '#include "c_api.h"\n'
        "int c_copy(char* dst, const char* src) {\n"
        "    register int i = 0;\n"
        "    char buf[64];\n"
        "    gets(buf);\n"
        "    strcpy(dst, src);\n"
        "    return i;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "c_lib" / "CLib.vcproj").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="CLib" ProjectGUID="{11110000-0000-0000-0000-000000000001}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations><Configuration Name="Release|Win32" ConfigurationType="4" CharacterSet="1"><Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/></Configuration></Configurations>
  <Files><File RelativePath=".\\c_api.c"/><File RelativePath=".\\c_api.h"/></Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )

    # Pure C++ project using std::auto_ptr and removed `register`
    (root / "cpp_app" / "main.cpp").write_text(
        "#include <memory>\n"
        "int main() {\n"
        "    register int counter = 0;\n"
        "    std::auto_ptr<int> p(new int(counter));\n"
        "    return *p;\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "cpp_app" / "CppApp.vcproj").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="CppApp" ProjectGUID="{22220000-0000-0000-0000-000000000002}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations><Configuration Name="Release|Win32" ConfigurationType="1" CharacterSet="1"><Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/></Configuration></Configurations>
  <Files><File RelativePath=".\\main.cpp"/></Files>
</VisualStudioProject>
""",
        encoding="utf-8",
    )

    # Unowned ambiguous .h header
    (root / "orphan.h").write_text("int mystery_fn(int x);\n", encoding="utf-8")

    result, _ = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)

    # Verify C files got C rules and NOT C++ rules
    c_findings = [f for f in result.findings if "CLib" in f.affected_projects]
    c_rule_ids = {f.rule_id for f in c_findings}
    assert "C-REMOVED-GETS" in c_rule_ids
    assert "C-UNBOUNDED-STRING-IO" in c_rule_ids
    assert "CPP-REGISTER-KEYWORD" not in c_rule_ids
    assert "CPP-AUTO-PTR" not in c_rule_ids

    # Verify C++ files got C++ rules and NOT C-only rules
    cpp_findings = [f for f in result.findings if "CppApp" in f.affected_projects]
    cpp_rule_ids = {f.rule_id for f in cpp_findings}
    assert "CPP-AUTO-PTR" in cpp_rule_ids
    assert "CPP-REGISTER-KEYWORD" in cpp_rule_ids
    assert "C-UNBOUNDED-STRING-IO" not in cpp_rule_ids

    # Verify orphan.h recorded ambiguity
    orphan_df = next(df for df in result.discovered_files if df.relative_path == "orphan.h")
    assert orphan_df.detected_language == "ambiguous_c_or_cpp"
    assert orphan_df.language_uncertainty != ""

    # Verify both language sections exist with explicit limitations
    sec_ids = {s.component_id: s for s in result.component_sections}
    assert "language.c" in sec_ids and sec_ids["language.c"].detected is True
    assert "language.cpp" in sec_ids and sec_ids["language.cpp"].detected is True
    assert sec_ids["language.c"].limitations
    assert sec_ids["language.cpp"].limitations
