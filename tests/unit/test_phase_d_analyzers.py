"""Phase D unit tests: C++98 rules, comment/string stripping false-positive prevention, includes, WinAPI, x64, build settings."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parents[2] / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

from hermitcore.config import AuditConfig, RuleOverride
from hermitcore.pipeline import run_audit_pipeline


class TestPhaseDAnalyzers(unittest.TestCase):
    def test_cpp98_x64_rules_exact_lines_and_comment_string_immunity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            out = base / "out"
            (root / "inc").mkdir(parents=True)
            (root / "src").mkdir(parents=True)

            (root / "inc" / "helper.h").write_text("#pragma once\nint helper_val();\n", encoding="utf-8")

            cpp_code = "\n".join(
                [
                    '#include "helper.h"',                                    # line 1 (resolved)
                    '#include "nonexistent_local.h"',                         # line 2 (unresolved)
                    "// std::auto_ptr<int> commented_out_should_not_fire;",   # line 3 (comment!)
                    'const char* s = "std::auto_ptr<int> in_string_no_fire";',# line 4 (string!)
                    "void legacy_fn(HWND hWnd, void* pData) throw(int) {",    # line 5 (CPP-DYNAMIC-EXCEPT-SPEC)
                    "    std::auto_ptr<int> ptr(new int(42));",               # line 6 (CPP-AUTO-PTR)
                    "    register int fastCounter = 0;",                      # line 7 (CPP-REGISTER-KEYWORD)
                    "    DWORD trunc = reinterpret_cast<DWORD>(pData);",      # line 8 (X64-PTR-TO-32BIT-CAST)
                    "    LONG old = SetWindowLong(hWnd, GWL_USERDATA, 0);",   # line 9 (X64-WINDOW-LONG)
                    '    HMODULE hMod = LoadLibraryA("LegacyPlugin32.dll");', # line 10 (runtime_load)
                    "    __asm { nop }",                                      # line 11 (CPP-INLINE-ASM)
                    "}",                                                      # line 12
                ]
            ) + "\n"
            src_file = root / "src" / "legacy.cpp"
            src_file.write_text(cpp_code, encoding="utf-8")

            vcproj = root / "src" / "LegacyApp.vcproj"
            vcproj.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="LegacyApp" ProjectGUID="{12345678-1234-1234-1234-1234567890AB}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations>
    <Configuration Name="Debug|Win32" ConfigurationType="1" UseOfMFC="2" CharacterSet="2">
      <Tool Name="VCCLCompilerTool"
            AdditionalIncludeDirectories="..\\inc;C:\\HardcodedMachinePath\\inc"
            PreprocessorDefinitions="WIN32;_DEBUG;_USE_32BIT_TIME_T"
            RuntimeLibrary="2"
            Detect64BitPortabilityProblems="true"/>
      <Tool Name="VCLinkerTool" TargetMachine="1"/>
    </Configuration>
  </Configurations>
  <Files>
    <File RelativePath=".\\legacy.cpp"/>
  </Files>
</VisualStudioProject>
""",
                encoding="utf-8",
            )

            result, _ = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
            by_rule = {f.rule_id: f for f in result.findings}

            # Verify C++98 & x64 rules fired on exact lines and ignored comments/strings!
            self.assertIn("CPP-AUTO-PTR", by_rule)
            auto_ev = by_rule["CPP-AUTO-PTR"].evidence
            self.assertEqual(len(auto_ev), 1)
            self.assertEqual(auto_ev[0].line_start, 6)

            self.assertIn("CPP-DYNAMIC-EXCEPT-SPEC", by_rule)
            self.assertEqual(by_rule["CPP-DYNAMIC-EXCEPT-SPEC"].evidence[0].line_start, 5)

            self.assertIn("CPP-REGISTER-KEYWORD", by_rule)
            self.assertEqual(by_rule["CPP-REGISTER-KEYWORD"].evidence[0].line_start, 7)

            self.assertIn("X64-PTR-TO-32BIT-CAST", by_rule)
            self.assertEqual(by_rule["X64-PTR-TO-32BIT-CAST"].evidence[0].line_start, 8)

            self.assertIn("X64-WINDOW-LONG", by_rule)
            self.assertEqual(by_rule["X64-WINDOW-LONG"].evidence[0].line_start, 9)

            self.assertIn("CPP-INLINE-ASM", by_rule)
            self.assertEqual(by_rule["CPP-INLINE-ASM"].severity, "Critical")
            self.assertEqual(by_rule["CPP-INLINE-ASM"].evidence[0].line_start, 11)

            # Verify build settings rules fired (Debug config using Release /MD = RuntimeLibrary 2, hardcoded path, _USE_32BIT_TIME_T, MBCS, Win32-only)
            self.assertIn("BUILD-RUNTIME-MISMATCH", by_rule)
            self.assertIn("BUILD-ABSOLUTE-PATH", by_rule)
            self.assertIn("BUILD-CHARSET-INCONSISTENCY", by_rule)
            self.assertIn("BUILD-WIN32-ONLY", by_rule)
            self.assertIn("X64-TIME-T-32BIT", by_rule)

            # Verify include counts and LoadLibrary runtime_load edge
            self.assertEqual(result.coverage.includes_resolved, 1)
            self.assertEqual(result.coverage.includes_unresolved, 1)
            rt_edges = [e for e in result.dependency_edges if e.edge_type == "runtime_load"]
            self.assertEqual(len(rt_edges), 1)
            self.assertEqual(rt_edges[0].unresolved_target, "LegacyPlugin32.dll")

            # Verify disabling a rule via config without code edits works
            cfg2 = AuditConfig()
            cfg2.rule_overrides["CPP-AUTO-PTR"] = RuleOverride(
                enabled=False, justification="Temporarily suppressed for test"
            )
            res2, _ = run_audit_pipeline(root=root, output_parent=out, config=cfg2, quiet=True)
            self.assertNotIn("CPP-AUTO-PTR", {f.rule_id for f in res2.findings})


if __name__ == "__main__":
    unittest.main()
