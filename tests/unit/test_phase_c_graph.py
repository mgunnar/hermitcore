"""Phase C unit tests: cross-solution dependencies, cycle detection, consumer blast radius, DOT/Mermaid."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parents[2] / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

from hermitcore.config import AuditConfig
from hermitcore.graph.builder import find_directed_cycles
from hermitcore.pipeline import run_audit_pipeline


def _make_vcproj(name: str, guid: str, cfg_type: str, deps: str = "") -> str:
    return f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="{name}" ProjectGUID="{guid}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations>
    <Configuration Name="Release|Win32" ConfigurationType="{cfg_type}" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/>
      <Tool Name="VCLinkerTool" AdditionalDependencies="{deps}"/>
    </Configuration>
  </Configurations>
  <Files></Files>
</VisualStudioProject>
"""


class TestPhaseCGraph(unittest.TestCase):
    def test_direct_transitive_colocated_consumers_and_exporters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            out = base / "out"
            for d in ("base_lib", "mid_dll", "top_exe", "unrelated_tool"):
                (root / d).mkdir(parents=True)

            g_base = "{AAAA0000-0000-0000-0000-000000000001}"
            g_mid = "{BBBB0000-0000-0000-0000-000000000002}"
            g_top = "{CCCC0000-0000-0000-0000-000000000003}"
            g_unrel = "{DDDD0000-0000-0000-0000-000000000004}"

            (root / "base_lib" / "BaseLib.vcproj").write_text(
                _make_vcproj("BaseLib", g_base, "4"), encoding="utf-8"
            )
            (root / "mid_dll" / "MidDll.vcproj").write_text(
                _make_vcproj("MidDll", g_mid, "2", deps="BaseLib.lib user32.lib"), encoding="utf-8"
            )
            (root / "top_exe" / "TopExe.vcproj").write_text(
                _make_vcproj("TopExe", g_top, "1", deps="MidDll.lib MissingVendor.lib"), encoding="utf-8"
            )
            (root / "unrelated_tool" / "UnrelatedTool.vcproj").write_text(
                _make_vcproj("UnrelatedTool", g_unrel, "1"), encoding="utf-8"
            )

            # Solution 1 has BaseLib, MidDll, UnrelatedTool
            (root / "Backend.sln").write_text(
                "Microsoft Visual Studio Solution File, Format Version 9.00\n"
                f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "BaseLib", "base_lib\\BaseLib.vcproj", "{g_base}"\nEndProject\n'
                f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "MidDll", "mid_dll\\MidDll.vcproj", "{g_mid}"\n'
                "\tProjectSection(ProjectDependencies) = postProject\n"
                f"\t\t{g_base} = {g_base}\n"
                "\tEndProjectSection\n"
                "EndProject\n"
                f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "UnrelatedTool", "unrelated_tool\\UnrelatedTool.vcproj", "{g_unrel}"\nEndProject\n',
                encoding="utf-8",
            )

            # Solution 2 has MidDll and TopExe (cross-solution transitive impact on BaseLib!)
            (root / "DesktopClient.sln").write_text(
                "Microsoft Visual Studio Solution File, Format Version 9.00\n"
                f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "MidDll", "mid_dll\\MidDll.vcproj", "{g_mid}"\nEndProject\n'
                f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "TopExe", "top_exe\\TopExe.vcproj", "{g_top}"\n'
                "\tProjectSection(ProjectDependencies) = postProject\n"
                f"\t\t{g_mid} = {g_mid}\n"
                "\tEndProjectSection\n"
                "EndProject\n",
                encoding="utf-8",
            )

            result, run_dir = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
            base_proj = next(p for p in result.projects if p.name == "BaseLib")
            imp = result.impact_by_node[base_proj.id]

            self.assertEqual(imp.direct_consumers, ["MidDll"])
            self.assertEqual(imp.transitive_consumers, ["TopExe"])
            self.assertEqual(imp.colocated_in_solutions, ["UnrelatedTool"])
            # Both Backend and DesktopClient are affected when BaseLib changes!
            self.assertEqual(imp.solutions_affected, ["Backend", "DesktopClient"])

            # user32.lib should NOT be in unresolved_references, while MissingVendor.lib MUST be
            unres_libs = [u.raw_reference for u in result.unresolved_references if u.reference_type == "link_library"]
            self.assertIn("MissingVendor.lib", unres_libs)
            self.assertNotIn("user32.lib", unres_libs)

            dot_text = (run_dir / "graph" / "dependency_graph.dot").read_text(encoding="utf-8")
            mmd_text = (run_dir / "graph" / "dependency_graph.mmd").read_text(encoding="utf-8")
            self.assertIn("digraph LegacyCppDependencyGraph", dot_text)
            self.assertIn("flowchart LR", mmd_text)

    def test_cycle_detection(self) -> None:
        adj = {
            "A": {"B"},
            "B": {"C"},
            "C": {"A"},
            "D": {"A"},
        }
        cycles = find_directed_cycles(adj)
        self.assertEqual(len(cycles), 1)
        self.assertEqual(cycles[0], ["A", "B", "C", "A"])


if __name__ == "__main__":
    unittest.main()
