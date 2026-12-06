"""Comprehensive pytest end-to-end integration tests for full hermitcore workflows."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hermitcore.cli import EXIT_OK, main
from hermitcore.validator import REQUIRED_AUDIT_FILES, validate_audit_directory
from tests.conftest import make_coff_archive, make_coff_import_payload, make_pe_binary


class TestEndToEndPytestWorkflows:
    def test_full_synthetic_ecosystem_cli_scan_and_validate(
        self, synthetic_workspace: Path, tmp_path: Path
    ) -> None:
        out_dir = tmp_path / "audit_results"
        cfg_file = tmp_path / "audit.toml"
        cfg_file.write_text(
            """
informed_boost_version = "1.42.0"
informed_codejock_version = "11.1.3"
hash_binaries = true
anonymize_paths = false

[legacy_32bit_library]
names = ["Dongle32Only"]
dlls = ["Dongle32Only.dll"]
libs = ["Dongle32Only.lib"]
""",
            encoding="utf-8",
        )

        rc = main(
            [
                "scan",
                str(synthetic_workspace),
                "--output",
                str(out_dir),
                "--config",
                str(cfg_file),
                "--quiet",
            ]
        )
        assert rc == EXIT_OK

        run_dirs = list((out_dir / synthetic_workspace.name).glob("analysis-*"))
        assert len(run_dirs) == 1
        run_dir = run_dirs[0]

        # Every single required artifact exists and passes validator
        for rel in REQUIRED_AUDIT_FILES:
            assert (run_dir / rel).is_file(), f"Missing artifact: {rel}"
        ok, errs = validate_audit_directory(run_dir)
        assert ok, f"Validation failed: {errs}"
        assert main(["validate", str(run_dir)]) == EXIT_OK

        inv = json.loads((run_dir / "inventory/inventory.json").read_text(encoding="utf-8"))
        fnd = json.loads((run_dir / "findings/findings.json").read_text(encoding="utf-8"))

        # Deduplicated shared projects
        assert len(inv["solutions"]) == 3
        common_matches = [p for p in inv["projects"] if p["name"] == "CommonCore"]
        assert len(common_matches) == 1
        assert len(common_matches[0]["solutions_using_it"]) == 3

        # Circular #include detected
        assert len(inv["include_cycles"]) >= 1

        # Boost 1.42.0 verified locally
        assert inv["boost"]["version_status"] == "verified_locally"
        assert "1.42.0" in inv["boost"]["detected_versions"]
        boost_comps = {c["component"] for c in inv["boost"]["components"]}
        assert {"smart_ptr", "filesystem", "signals"}.issubset(boost_comps)

        # Codejock 11.1.3 verified locally & compatibility remains unverified
        assert inv["codejock"]["detected"] is True
        assert inv["codejock"]["version_status"] == "verified_locally"
        assert inv["codejock"]["detected_version"] == "11.1.3"
        assert inv["codejock"]["compatibility_status"] == "unverified"
        assert {"CommandBars", "Ribbon", "ReportControl"}.issubset(set(inv["codejock"]["modules_used"]))

        # Architecture matrix verifies Track C blocker vs Track B portable x64
        matrix = {(r["project_name"], r["configuration_name"]): r for r in inv["arch_compatibility_matrix"]}
        assert matrix[("DeviceGateway", "Release|x64")]["static_result"] == "blocked_by_x86_dependency"
        assert matrix[("ModernReport", "Release|x64")]["static_result"] == "compatible_by_architecture"

        # Transitive impact of Dongle32Only.lib reaches OperatorGui through DeviceGateway
        dongle_bin = next(b for b in inv["binaries"] if b["name"] == "Dongle32Only.lib")
        assert dongle_bin["is_candidate_legacy_x86"] is True
        assert dongle_bin["sha256"] != ""
        dongle_imp = inv["impact_by_node"][dongle_bin["id"]]
        assert "DeviceGateway" in dongle_imp["direct_consumers"]
        assert "OperatorGui" in dongle_imp["transitive_consumers"]

        # Key findings present across all categories
        rule_ids = {f["rule_id"] for f in fnd["findings"]}
        expected_rules = {
            "PROJ-DUP-GUID",
            "PROJ-DUP-NAME",
            "BUILD-SHARED-PROJECT-CONFLICT",
            "BUILD-RUNTIME-MISMATCH",
            "CPP-AUTO-PTR",
            "CPP-HASH-MAP",
            "CPP-INLINE-ASM",
            "X64-WINDOW-LONG",
            "BIN-X86-IN-X64",
            "DEP-BOOST-SIGNALS",
            "DEP-BOOST-FILESYSTEM",
            "DEP-CODEJOCK-TOOLKITPRO",
        }
        assert expected_rules.issubset(rule_ids)

    def test_external_include_root_and_path_aliases_workflow(self, tmp_path: Path) -> None:
        """Test auditing a project whose third-party headers/libs reside in an external --include-root mapped via path_aliases."""
        repo = tmp_path / "app_repo"
        ext_sdk = tmp_path / "external_vendor_sdk"
        out_dir = tmp_path / "out_reports"
        (repo / "src").mkdir(parents=True)
        (ext_sdk / "include").mkdir(parents=True)
        (ext_sdk / "lib").mkdir(parents=True)

        (ext_sdk / "include" / "vendor_api.h").write_text("#pragma once\nint vendor_call();\n", encoding="utf-8")
        (ext_sdk / "lib" / "VendorApi32.lib").write_bytes(
            make_coff_archive([("imp.obj/", make_coff_import_payload("_vendor_call", "VendorApi32.dll", 0x014C))])
        )
        (ext_sdk / "lib" / "VendorApi32.dll").write_bytes(make_pe_binary(0x014C, is_dll=True))

        (repo / "src" / "main.cpp").write_text(
            '#include <vendor_api.h>\nint main() { return vendor_call(); }\n', encoding="utf-8"
        )
        (repo / "src" / "Client.vcproj").write_text(
            """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="Client" ProjectGUID="{55550000-0000-0000-0000-000000000001}">
  <Platforms><Platform Name="x64"/></Platforms>
  <Configurations>
    <Configuration Name="Release|x64" ConfigurationType="1" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" AdditionalIncludeDirectories="V:\\VendorSdk\\include" RuntimeLibrary="2"/>
      <Tool Name="VCLinkerTool" AdditionalLibraryDirectories="V:\\VendorSdk\\lib" AdditionalDependencies="VendorApi32.lib"/>
    </Configuration>
  </Configurations>
  <Files><File RelativePath=".\\main.cpp"/></Files>
</VisualStudioProject>
""",
            encoding="utf-8",
        )

        cfg = tmp_path / "alias_cfg.toml"
        esc_sdk = str(ext_sdk).replace("\\", "\\\\")
        cfg.write_text(
            f'[path_aliases]\n"V:\\\\VendorSdk" = "{esc_sdk}"\n',
            encoding="utf-8",
        )

        rc = main(
            [
                "scan",
                str(repo),
                "--output",
                str(out_dir),
                "--config",
                str(cfg),
                "--include-root",
                str(ext_sdk),
                "--quiet",
            ]
        )
        assert rc == EXIT_OK
        run_dir = next(out_dir.glob("*/analysis-*"))
        cov = json.loads((run_dir / "metadata/coverage.json").read_text(encoding="utf-8"))
        fnd = json.loads((run_dir / "findings/findings.json").read_text(encoding="utf-8"))
        # External include resolved cleanly and external x86 lib detected inside x64 config!
        assert cov["includes_resolved"] == 1
        assert cov["includes_unresolved"] == 0
        assert any(f["rule_id"] == "BIN-X86-IN-X64" for f in fnd["findings"])

    def test_module_entrypoint_python_m_execution(self) -> None:
        """Verify `python -m hermitcore --version` works cleanly as a standalone CLI module."""
        src_path = Path(__file__).resolve().parents[2] / "src"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(src_path)
        proc = subprocess.run(
            [sys.executable, "-m", "hermitcore", "--version"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        from hermitcore import __version__

        assert proc.returncode == 0
        assert f"hermitcore {__version__}" in proc.stdout
