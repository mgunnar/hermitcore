"""Phase G safety, offline guarantee, symlink containment, 40-solution scale, and repeatability tests."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parents[2]
ROOT_SRC = ROOT_DIR / "src"
for _p in (str(ROOT_DIR), str(ROOT_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from hermitcore.cli import EXIT_OK, EXIT_PARTIAL_AUDIT, main
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.validator import validate_audit_directory
from tests.fixtures.fixture_builder import populate_synthetic_ecosystem


def snapshot_tree(root: Path) -> dict[str, tuple[int, int, str]]:
    """Capture `(size, mtime_ns, sha256)` for every file and `<DIR>` marker for every subdirectory."""
    snap: dict[str, tuple[int, int, str]] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        rel_dir = dp.relative_to(root).as_posix()
        snap[f"DIR::{rel_dir}"] = (0, 0, "dir")
        dirnames.sort()
        for fn in sorted(filenames):
            fp = dp / fn
            rel = fp.relative_to(root).as_posix()
            st = fp.lstat()
            digest = hashlib.sha256(fp.read_bytes()).hexdigest()
            snap[f"FILE::{rel}"] = (st.st_size, st.st_mtime_ns, digest)
    return snap


class TestPhaseGSafetyOfflineAndStability(unittest.TestCase):
    def test_strict_read_only_cryptographic_snapshot(self) -> None:
        """08 §2: Cryptographically verify ZERO bytes/metadata/files change in the audited root."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "legacy_tree"
            out = base / "external_audit"
            populate_synthetic_ecosystem(root, include_corrupt_artifact=True)

            before = snapshot_tree(root)
            rc = main(
                [
                    "scan",
                    str(root),
                    "--output",
                    str(out),
                    "--hash-binaries",
                    "--quiet",
                ]
            )
            self.assertEqual(rc, EXIT_PARTIAL_AUDIT)  # partial due to BrokenTruncated.dll
            after = snapshot_tree(root)
            self.assertEqual(
                before,
                after,
                msg="READ-ONLY VIOLATION: Audited workspace changed during scan!",
            )

    def test_no_forbidden_network_or_process_execution_imports_in_src(self) -> None:
        """08 §2, §3, §7: Static AST proof that `hermitcore` never imports network/subprocess or calls eval/exec."""
        forbidden_modules = {
            "subprocess",
            "socket",
            "urllib",
            "http",
            "ftplib",
            "smtplib",
            "telnetlib",
            "xmlrpc",
            "requests",
            "httpx",
            "aiohttp",
            "webbrowser",
        }
        forbidden_calls = {"eval", "exec", "compile"}

        pkg_root = ROOT_SRC / "hermitcore"
        py_files = list(pkg_root.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 15)

        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top_mod = alias.name.split(".")[0]
                        self.assertNotIn(
                            top_mod,
                            forbidden_modules,
                            msg=f"Forbidden import '{alias.name}' in {py_file}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top_mod = node.module.split(".")[0]
                    self.assertNotIn(
                        top_mod,
                        forbidden_modules,
                        msg=f"Forbidden from-import '{node.module}' in {py_file}",
                    )
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in forbidden_calls:
                        self.assertFalse(
                            True,
                            msg=f"Forbidden builtin call '{node.func.id}()' in {py_file}",
                        )
                    if (
                        isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "os"
                        and node.func.attr in ("system", "popen")
                    ):
                        self.assertFalse(
                            True,
                            msg=f"Forbidden os.{node.func.attr}() call in {py_file}",
                        )

    def test_runtime_offline_with_blocked_sockets(self) -> None:
        """08 §3: Execute complete end-to-end audit with socket creation hard-blocked."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "offline_ws"
            out = base / "offline_out"
            populate_synthetic_ecosystem(root, include_corrupt_artifact=False)

            def _blocked_socket(*_args: object, **_kwargs: object) -> None:
                raise RuntimeError("Offline test policy: socket creation is forbidden!")

            with mock.patch.object(socket, "socket", side_effect=_blocked_socket), mock.patch.object(
                socket, "getaddrinfo", side_effect=_blocked_socket
            ):
                rc = main(["scan", str(root), "--output", str(out), "--quiet"])
                self.assertEqual(rc, EXIT_OK)
                runs = list(out.glob("*/analysis-*"))
                self.assertEqual(len(runs), 1)
                ok, errors = validate_audit_directory(runs[0])
                self.assertTrue(ok, msg=f"Offline audit output invalid: {errors}")

    def test_junction_or_symlink_outside_root_is_contained(self) -> None:
        """08 §2: Verify Windows junctions / symlinks cannot silently escape the authorized root."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "inside_root"
            outside_secret = base / "outside_secret"
            out = base / "out"
            root.mkdir()
            outside_secret.mkdir()
            (outside_secret / "SecretExternal.vcproj").write_text(
                '<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="SecretExternal"></VisualStudioProject>',
                encoding="utf-8",
            )

            link_path = root / "linked_escape"
            created_link = False
            if os.name == "nt":
                # `mklink /J` works on Windows without requiring administrator privileges!
                proc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(outside_secret)],
                    capture_output=True,
                    text=True,
                )
                created_link = proc.returncode == 0
            else:
                try:
                    os.symlink(outside_secret, link_path, target_is_directory=True)
                    created_link = True
                except OSError:
                    created_link = False

            if created_link:
                # 1. Default follow_symlinks=False skips link
                res1, _ = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
                self.assertEqual(len(res1.projects), 0)
                self.assertGreaterEqual(res1.coverage.skipped_symlinks_count, 1)

                # 2. Even with follow_symlinks=True, escaping outside authorized_roots is blocked!
                res2, _ = run_audit_pipeline(
                    root=root,
                    output_parent=out,
                    config=AuditConfig(follow_symlinks=True),
                    quiet=True,
                )
                self.assertEqual(len(res2.projects), 0)
                self.assertGreaterEqual(res2.coverage.skipped_symlinks_count, 1)

                # Clean up junction safely before TemporaryDirectory cleanup
                if os.name == "nt":
                    os.rmdir(link_path)

    def test_scale_40_solutions_unicode_huge_file_and_repeatability(self) -> None:
        """08 §4: Validate 40 solutions, shared projects, Unicode paths, oversized file skip, and repeatability."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "large_40_sln_repo"
            out = base / "out"
            (root / "shared_core").mkdir(parents=True)

            shared_guid = "{77777777-0000-0000-0000-000000000001}"
            (root / "shared_core" / "Módulo_Cálculo_ÇÃÕ.cpp").write_text(
                "int CalculoCompartilhado() { std::auto_ptr<int> p(new int(3)); return *p; }\n",
                encoding="utf-8",
            )
            (root / "shared_core" / "SharedCore.vcproj").write_text(
                f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="SharedCore" ProjectGUID="{shared_guid}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations><Configuration Name="Release|Win32" ConfigurationType="4" CharacterSet="1"><Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/></Configuration></Configurations>
  <Files><File RelativePath=".\\Módulo_Cálculo_ÇÃÕ.cpp"/></Files>
</VisualStudioProject>
""",
                encoding="utf-8",
            )

            # Create an oversized .cpp file (> 0.05 MB when max_file_size_mb=0.05)
            (root / "huge_generated.cpp").write_text("int x = 1;\n" * 8000, encoding="utf-8")

            # Generate 40 .sln files and 40 app projects all sharing SharedCore
            for idx in range(1, 41):
                app_dir = root / f"app_{idx:02d}"
                app_dir.mkdir()
                aguid = f"{{88888888-0000-0000-0000-{idx:012d}}}"
                (app_dir / f"App{idx:02d}.cpp").write_text(
                    f"int run_app_{idx}() {{ return {idx}; }}\n", encoding="utf-8"
                )
                (app_dir / f"App{idx:02d}.vcproj").write_text(
                    f"""<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="App{idx:02d}" ProjectGUID="{aguid}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations><Configuration Name="Release|Win32" ConfigurationType="1" CharacterSet="1"><Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/><Tool Name="VCLinkerTool" AdditionalDependencies="SharedCore.lib"/></Configuration></Configurations>
  <Files><File RelativePath=".\\App{idx:02d}.cpp"/></Files>
</VisualStudioProject>
""",
                    encoding="utf-8",
                )
                (root / f"Solution_{idx:02d}.sln").write_text(
                    "Microsoft Visual Studio Solution File, Format Version 9.00\n"
                    f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "SharedCore", "shared_core\\SharedCore.vcproj", "{shared_guid}"\nEndProject\n'
                    f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "App{idx:02d}", "app_{idx:02d}\\App{idx:02d}.vcproj", "{aguid}"\n'
                    "\tProjectSection(ProjectDependencies) = postProject\n"
                    f"\t\t{shared_guid} = {shared_guid}\n"
                    "\tEndProjectSection\n"
                    "EndProject\n",
                    encoding="utf-8",
                )

            cfg = AuditConfig(max_file_size_mb=0.05)
            res_run1, dir1 = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)
            res_run2, dir2 = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

            self.assertEqual(len(res_run1.solutions), 40)
            # 40 unique App projects + 1 deduplicated SharedCore = 41 unique projects!
            self.assertEqual(len(res_run1.projects), 41)
            shared_p = next(p for p in res_run1.projects if p.name == "SharedCore")
            self.assertEqual(len(shared_p.solutions_using_it), 40)
            self.assertEqual(res_run1.coverage.files_skipped_too_large, 1)

            # Semantic repeatability check between Run 1 and Run 2
            inv1 = json.loads((dir1 / "inventory/inventory.json").read_text(encoding="utf-8"))
            inv2 = json.loads((dir2 / "inventory/inventory.json").read_text(encoding="utf-8"))
            inv1.pop("audit_id", None)
            inv2.pop("audit_id", None)
            self.assertEqual(inv1, inv2)

            fnd1 = json.loads((dir1 / "findings/findings.json").read_text(encoding="utf-8"))
            fnd2 = json.loads((dir2 / "findings/findings.json").read_text(encoding="utf-8"))
            fnd1.pop("audit_id", None)
            fnd2.pop("audit_id", None)
            self.assertEqual(fnd1, fnd2)


if __name__ == "__main__":
    unittest.main()
