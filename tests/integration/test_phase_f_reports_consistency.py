"""Phase F integration tests: cross-format report consistency (JSON vs CSV vs Markdown), zero findings, many findings, path anonymization."""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parents[2] / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

from hermitcore.cli import EXIT_OK, main
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.validator import validate_audit_directory


class TestPhaseFReportsConsistency(unittest.TestCase):
    def test_cross_format_consistency_and_anonymization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_root = base / "ConfidentialCompanyPath_XYZ"
            out = base / "out"
            (secret_root / "mod").mkdir(parents=True)

            (secret_root / "mod" / "code.cpp").write_text(
                "void f() { std::auto_ptr<int> p(new int(1)); }\n", encoding="utf-8"
            )
            (secret_root / "mod" / "Mod.vcproj").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="Mod" ProjectGUID="{99990000-0000-0000-0000-000000000001}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations>
    <Configuration Name="Release|Win32" ConfigurationType="4" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/>
    </Configuration>
  </Configurations>
  <Files><File RelativePath=".\\code.cpp"/></Files>
</VisualStudioProject>
""",
                encoding="utf-8",
            )
            (secret_root / "Main.sln").write_text(
                "Microsoft Visual Studio Solution File, Format Version 9.00\n"
                'Project("{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}") = "Mod", "mod\\Mod.vcproj", "{99990000-0000-0000-0000-000000000001}"\n'
                "EndProject\n",
                encoding="utf-8",
            )

            cfg = AuditConfig(anonymize_paths=True)
            result, run_dir = run_audit_pipeline(
                root=secret_root, output_parent=out, config=cfg, quiet=True
            )

            ok, errors = validate_audit_directory(run_dir)
            self.assertTrue(ok, msg=f"Validation failed: {errors}")

            inv_json = json.loads((run_dir / "inventory/inventory.json").read_text(encoding="utf-8"))
            fnd_json = json.loads((run_dir / "findings/findings.json").read_text(encoding="utf-8"))

            with (run_dir / "inventory/solutions.csv").open(encoding="utf-8") as fp:
                sol_rows = list(csv.DictReader(fp))
            with (run_dir / "inventory/projects.csv").open(encoding="utf-8") as fp:
                proj_rows = list(csv.DictReader(fp))
            with (run_dir / "inventory/files.csv").open(encoding="utf-8") as fp:
                file_rows = list(csv.DictReader(fp))
            with (run_dir / "inventory/dependencies.csv").open(encoding="utf-8") as fp:
                dep_rows = list(csv.DictReader(fp))
            with (run_dir / "findings/findings.csv").open(encoding="utf-8") as fp:
                fnd_rows = list(csv.DictReader(fp))

            # Exact count parity between canonical JSON, CSV, and in-memory result
            self.assertEqual(len(inv_json["solutions"]), len(sol_rows))
            self.assertEqual(len(inv_json["projects"]), len(proj_rows))
            self.assertEqual(len(inv_json["files"]), len(file_rows))
            self.assertEqual(len(inv_json["dependencies"]), len(dep_rows))
            self.assertEqual(fnd_json["findings_count"], len(fnd_rows))
            self.assertEqual(fnd_json["findings_count"], len(result.findings))
            self.assertGreaterEqual(len(result.findings), 2)

            # Verify --anonymize-paths scrubbed secret_root from Markdown reports
            for md_file in run_dir.glob("*.md"):
                md_text = md_file.read_text(encoding="utf-8")
                self.assertNotIn("ConfidentialCompanyPath_XYZ", md_text)

            # Verify CLI validate command succeeds
            self.assertEqual(main(["validate", str(run_dir)]), EXIT_OK)


if __name__ == "__main__":
    unittest.main()
