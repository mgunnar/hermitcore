"""Phase B unit tests: recursive discovery, encodings, shared projects, duplicate GUIDs/names, XML safety."""

from __future__ import annotations

import codecs
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parents[2] / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline


VCPROJ_TEMPLATE = """<?xml version="1.0" encoding="{encoding}"?>
<VisualStudioProject
    ProjectType="Visual C++"
    Version="8.00"
    Name="{name}"
    ProjectGUID="{guid}"
    Keyword="Win32Proj">
    <Platforms>
        <Platform Name="Win32"/>
    </Platforms>
    <Configurations>
        <Configuration
            Name="Debug|Win32"
            OutputDirectory="$(SolutionDir)$(ConfigurationName)"
            IntermediateDirectory="$(ConfigurationName)"
            ConfigurationType="{cfg_type}"
            UseOfMFC="2"
            CharacterSet="2">
            <Tool
                Name="VCCLCompilerTool"
                AdditionalIncludeDirectories="..\\common;$(UNKNOWN_SDK_DIR)\\include"
                PreprocessorDefinitions="WIN32;_DEBUG;_WINDOWS"
                RuntimeLibrary="3"
                UsePrecompiledHeader="2"
                Detect64BitPortabilityProblems="true"/>
            <Tool
                Name="VCLinkerTool"
                AdditionalDependencies="CoreLib.lib kernel32.lib"
                AdditionalLibraryDirectories="..\\libs"
                TargetMachine="1"/>
        </Configuration>
    </Configurations>
    <Files>
        <Filter Name="Source Files">
            <File RelativePath=".\\main.cpp"/>
        </Filter>
    </Files>
</VisualStudioProject>
"""


class TestPhaseBDiscovery(unittest.TestCase):
    def test_shared_project_deduplication_dup_guid_and_encodings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "workspace"
            out = base / "audit_out"
            (root / "common").mkdir(parents=True)
            (root / "app1").mkdir(parents=True)
            (root / "app2_dup_guid").mkdir(parents=True)
            (root / "other_dir" / "app1_same_name").mkdir(parents=True)
            (root / "Debug").mkdir(parents=True)
            (root / "Debug" / "ignored.cpp").write_text("// should be excluded", encoding="utf-8")

            # Shared CoreLib project (UTF-8 with BOM)
            shared_vcproj = root / "common" / "CoreLib.vcproj"
            shared_bytes = codecs.BOM_UTF8 + VCPROJ_TEMPLATE.format(
                encoding="utf-8",
                name="CoreLib",
                guid="{11111111-1111-1111-1111-111111111111}",
                cfg_type="4",
            ).encode("utf-8")
            shared_vcproj.write_bytes(shared_bytes)
            (root / "common" / "main.cpp").write_text("int core() { return 1; }\n", encoding="utf-8")

            # App1 in Windows-1252 with accented comment/path metadata
            app1_vcproj = root / "app1" / "AppAlpha.vcproj"
            app1_vcproj.write_bytes(
                VCPROJ_TEMPLATE.format(
                    encoding="Windows-1252",
                    name="AppAlpha",
                    guid="{22222222-2222-2222-2222-222222222222}",
                    cfg_type="1",
                ).encode("cp1252")
            )
            (root / "app1" / "main.cpp").write_bytes(
                "// Comentário em Português (Windows-1252)\nint main() { return 0; }\n".encode("cp1252")
            )

            # Distinct project with DUPLICATE GUID {2222...}
            dup_guid_vcproj = root / "app2_dup_guid" / "CopiedApp.vcproj"
            dup_guid_vcproj.write_text(
                VCPROJ_TEMPLATE.format(
                    encoding="utf-8",
                    name="CopiedApp",
                    guid="{22222222-2222-2222-2222-222222222222}",
                    cfg_type="1",
                ),
                encoding="utf-8",
            )
            (root / "app2_dup_guid" / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

            # Distinct project with SAME NAME 'AppAlpha' in different folder (different GUID)
            same_name_vcproj = root / "other_dir" / "app1_same_name" / "AppAlpha.vcproj"
            same_name_vcproj.write_text(
                VCPROJ_TEMPLATE.format(
                    encoding="utf-8",
                    name="AppAlpha",
                    guid="{33333333-3333-3333-3333-333333333333}",
                    cfg_type="1",
                ),
                encoding="utf-8",
            )
            (root / "other_dir" / "app1_same_name" / "main.cpp").write_text("int main() {}\n", encoding="utf-8")

            # Corrupted .vcproj should NOT abort audit (partial_audit = True)
            corrupt_vcproj = root / "corrupt.vcproj"
            corrupt_vcproj.write_text("<VisualStudioProject><unclosed>", encoding="utf-8")

            # Two solutions both referencing CoreLib.vcproj
            sln1 = root / "SuiteOne.sln"
            sln1.write_text(
                "Microsoft Visual Studio Solution File, Format Version 9.00\n"
                "# Visual Studio 2005\n"
                'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "CoreLib", "common\\CoreLib.vcproj", "{11111111-1111-1111-1111-111111111111}"\n'
                "EndProject\n"
                'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "AppAlpha", "app1\\AppAlpha.vcproj", "{22222222-2222-2222-2222-222222222222}"\n'
                "\tProjectSection(ProjectDependencies) = postProject\n"
                "\t\t{11111111-1111-1111-1111-111111111111} = {11111111-1111-1111-1111-111111111111}\n"
                "\tEndProjectSection\n"
                "EndProject\n",
                encoding="utf-8",
            )

            sln2 = root / "SuiteTwo.sln"
            sln2.write_bytes(
                codecs.BOM_UTF16_LE
                + (
                    "Microsoft Visual Studio Solution File, Format Version 9.00\n"
                    "# Visual Studio 2005\n"
                    'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "CoreLib", "common\\CoreLib.vcproj", "{11111111-1111-1111-1111-111111111111}"\n'
                    "EndProject\n"
                    'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "MissingExt", "missing\\DoesNotExist.vcproj", "{99999999-9999-9999-9999-999999999999}"\n'
                    "EndProject\n"
                ).encode("utf-16-le")
            )

            result, _run_dir = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)

            # 2 solutions parsed
            self.assertEqual(len(result.solutions), 2)
            # CoreLib appears ONCE in global projects despite being in 2 solutions!
            core_matches = [p for p in result.projects if p.name == "CoreLib"]
            self.assertEqual(len(core_matches), 1)
            self.assertEqual(len(core_matches[0].solutions_using_it), 2)
            self.assertIn("$(UNKNOWN_SDK_DIR)", core_matches[0].unresolved_macros)

            # Both AppAlpha projects kept distinct (never merged by name!)
            alpha_matches = [p for p in result.projects if p.name == "AppAlpha"]
            self.assertEqual(len(alpha_matches), 2)

            # Duplicate GUID and Duplicate Name findings generated
            rule_ids = {f.rule_id for f in result.findings}
            self.assertIn("PROJ-DUP-GUID", rule_ids)
            self.assertIn("PROJ-DUP-NAME", rule_ids)

            # Partial audit flagged due to corrupt.vcproj, without crashing
            self.assertTrue(result.coverage.partial_audit)
            self.assertGreaterEqual(result.coverage.excluded_directories_count, 1)

    def test_xml_entity_expansion_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "ws"
            out = base / "out"
            root.mkdir()
            malicious_xml = (
                '<?xml version="1.0"?>\n'
                '<!DOCTYPE lolz [ <!ENTITY lol "lol"> ]>\n'
                '<VisualStudioProject Name="Bad" Version="8.00"></VisualStudioProject>\n'
            )
            (root / "bad.vcproj").write_text(malicious_xml, encoding="utf-8")
            result, _ = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
            self.assertEqual(len(result.projects), 1)
            self.assertEqual(result.projects[0].parse_status, "failed")
            self.assertTrue(any("forbidden" in w for w in result.projects[0].warnings))


if __name__ == "__main__":
    unittest.main()
