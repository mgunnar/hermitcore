"""Phase E unit tests: synthetic PE32 (x86), PE32+ (x64), COFF static .lib, COFF short-import .lib, truncated binaries, Boost 1.42, and Codejock 11.1.3."""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parents[2] / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

from hermitcore.analyzers.binary_formats import inspect_coff_lib_or_obj, inspect_pe_file
from hermitcore.config import AuditConfig
from hermitcore.pipeline import run_audit_pipeline


def build_minimal_pe_bytes(machine: int, is_dll: bool = True, imported_dll: bytes = b"LegacyCore32.dll") -> bytes:
    """Construct a valid minimal synthetic PE32 / PE32+ binary with an import table in pure Python."""
    is_64 = machine == 0x8664
    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    characteristics = 0x0002 | (0x2000 if is_dll else 0) | (0x0020 if is_64 else 0x0100)
    opt_size = 240 if is_64 else 224
    pe_sig_and_coff = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        machine,
        1,              # NumberOfSections
        0x5F000000,     # TimeDateStamp
        0,
        0,
        opt_size,
        characteristics,
    )

    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if is_64 else 0x10B)
    struct.pack_into("<H", opt, 68, 2)  # WindowsGUI
    num_rva_off = 108 if is_64 else 92
    dd_off = 112 if is_64 else 96
    struct.pack_into("<I", opt, num_rva_off, 16)
    # Place .rdata section at RVA 0x1000, raw offset 0x200, size 0x200
    # Import Directory at RVA 0x1000 (2 descriptors = 40 bytes), DLL name at RVA 0x1040
    struct.pack_into("<II", opt, dd_off + 1 * 8, 0x1000, 40)

    sec_hdr = bytearray(40)
    sec_hdr[0:6] = b".rdata"
    struct.pack_into("<IIII", sec_hdr, 8, 0x200, 0x1000, 0x200, 0x200)

    headers = dos + pe_sig_and_coff + opt + sec_hdr
    padding = bytearray(0x200 - len(headers))

    sec_data = bytearray(0x200)
    # Import descriptor #0: Name RVA = 0x1040
    struct.pack_into("<IIIII", sec_data, 0, 0, 0, 0, 0x1040, 0)
    sec_data[0x40 : 0x40 + len(imported_dll) + 1] = imported_dll + b"\x00"

    return bytes(headers + padding + sec_data)


def build_minimal_coff_archive(import_dll: str | None, machine: int = 0x014C) -> bytes:
    """Build a valid COFF `!<arch>\\n` .lib containing either an IMPORT_OBJECT_HEADER or a static COFF .obj."""
    if import_dll:
        sym = b"_LegacyFunc@4"
        dll = import_dll.encode("ascii")
        payload = struct.pack("<HHHHIII", 0x0000, 0xFFFF, 0, machine, 0, len(sym) + len(dll) + 2, 0)
        payload += sym + b"\x00" + dll + b"\x00"
    else:
        # Regular COFF IMAGE_FILE_HEADER (20 bytes)
        payload = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0, 0)

    hdr = f"{'member.obj/':<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
    body = b"!<arch>\n" + hdr + payload
    if len(body) % 2 == 1:
        body += b"\n"
    return body


class TestPhaseEBinariesAndDeps(unittest.TestCase):
    def test_pe_and_coff_lib_inspection_and_corrupted_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dll32 = base / "Vendor32.dll"
            exe64 = base / "Server64.exe"
            implib32 = base / "Vendor32.lib"
            statlib64 = base / "MathStatic64.lib"
            truncated = base / "Broken.dll"
            unknown_lib = base / "BorlandOmf.lib"

            dll32.write_bytes(build_minimal_pe_bytes(0x014C, is_dll=True, imported_dll=b"msvcr80.dll"))
            exe64.write_bytes(build_minimal_pe_bytes(0x8664, is_dll=False, imported_dll=b"KERNEL32.dll"))
            implib32.write_bytes(build_minimal_coff_archive("Vendor32.dll", machine=0x014C))
            statlib64.write_bytes(build_minimal_coff_archive(None, machine=0x8664))
            truncated.write_bytes(b"MZ\x90\x00truncated")
            unknown_lib.write_bytes(b"\xF0\x0D\x00\x00OMF_LIB_DATA")

            a_dll32 = inspect_pe_file(dll32)
            self.assertEqual(a_dll32.architecture, "x86")
            self.assertIn("msvcr80.dll", a_dll32.imported_dlls)

            a_exe64 = inspect_pe_file(exe64)
            self.assertEqual(a_exe64.architecture, "x64")

            a_imp = inspect_coff_lib_or_obj(implib32)
            self.assertEqual(a_imp.artifact_type, "import_lib")
            self.assertEqual(a_imp.architecture, "x86")
            self.assertIn("Vendor32.dll", a_imp.target_dll_from_import_lib)

            a_stat = inspect_coff_lib_or_obj(statlib64)
            self.assertEqual(a_stat.artifact_type, "static_lib")
            self.assertEqual(a_stat.architecture, "x64")

            a_trunc = inspect_pe_file(truncated)
            self.assertEqual(a_trunc.architecture, "unknown")
            self.assertEqual(a_trunc.parse_status, "truncated")

            a_omf = inspect_coff_lib_or_obj(unknown_lib)
            self.assertEqual(a_omf.architecture, "unknown")
            self.assertEqual(a_omf.artifact_type, "unknown_lib")

    def test_boost_codejock_and_x64_blocker_correlation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "ecosystem"
            out = base / "audit_out"
            (root / "third_party" / "libs").mkdir(parents=True)
            (root / "gui_app").mkdir(parents=True)

            # Put 32-bit black-box import lib + DLL in third_party/libs
            (root / "third_party" / "libs" / "Proprietary32.lib").write_bytes(
                build_minimal_coff_archive("Proprietary32.dll", machine=0x014C)
            )
            (root / "third_party" / "libs" / "Proprietary32.dll").write_bytes(
                build_minimal_pe_bytes(0x014C, is_dll=True, imported_dll=b"msvcr80.dll")
            )

            # C++ file using Boost 1.42 signals + filesystem and Codejock 11.1.3 CommandBars
            (root / "gui_app" / "MainFrm.cpp").write_text(
                '#include <boost/shared_ptr.hpp>\n'
                '#include <boost/signals.hpp>\n'
                '#include <boost/filesystem.hpp>\n'
                '#include <XTToolkitPro.h>\n'
                '#pragma comment(lib, "ToolkitPro1113vc80U.lib")\n'
                "void InitUi() {\n"
                "    CXTPCommandBars* pBars = 0;\n"
                "    CXTPRibbonBar* pRibbon = 0;\n"
                "}\n",
                encoding="utf-8",
            )

            # Project declares BOTH Win32 and x64, but x64 links Proprietary32.lib (proven x86 blocker!)
            (root / "gui_app" / "GuiClient.vcproj").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="GuiClient" ProjectGUID="{ABCDEF01-1111-2222-3333-444455556666}">
  <Platforms>
    <Platform Name="Win32"/>
    <Platform Name="x64"/>
  </Platforms>
  <Configurations>
    <Configuration Name="Release|Win32" ConfigurationType="1" UseOfMFC="2" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/>
      <Tool Name="VCLinkerTool"
            AdditionalLibraryDirectories="..\\third_party\\libs"
            AdditionalDependencies="Proprietary32.lib libboost_filesystem-vc80-mt-1_42.lib"/>
    </Configuration>
    <Configuration Name="Release|x64" ConfigurationType="1" UseOfMFC="2" CharacterSet="1">
      <Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/>
      <Tool Name="VCLinkerTool"
            AdditionalLibraryDirectories="..\\third_party\\libs"
            AdditionalDependencies="Proprietary32.lib"/>
    </Configuration>
  </Configurations>
  <Files>
    <File RelativePath=".\\MainFrm.cpp"/>
  </Files>
</VisualStudioProject>
""",
                encoding="utf-8",
            )

            cfg = AuditConfig(hash_binaries=True)
            result, _ = run_audit_pipeline(root=root, output_parent=out, config=cfg, quiet=True)

            # Boost checks
            boost_comps = {c.component for c in result.boost_components}
            self.assertIn("smart_ptr", boost_comps)
            self.assertIn("signals", boost_comps)
            self.assertIn("filesystem", boost_comps)
            self.assertEqual(result.boost_version_status, "inferred_from_lib_names")
            self.assertIn("1.42", result.boost_detected_versions)

            # Codejock checks (must NOT declare incompatible; must be 'unverified'!)
            self.assertTrue(result.codejock_usage.detected)
            self.assertEqual(result.codejock_usage.compatibility_status, "unverified")
            self.assertEqual(result.codejock_usage.detected_version, "11.1.3")
            self.assertIn("CommandBars", result.codejock_usage.modules_used)
            self.assertIn("Ribbon", result.codejock_usage.modules_used)

            # Architecture compatibility matrix checks
            matrix_by_cfg = {r.configuration_name: r for r in result.arch_compatibility_matrix}
            self.assertEqual(matrix_by_cfg["Release|x64"].static_result, "blocked_by_x86_dependency")

            rule_ids = {f.rule_id for f in result.findings}
            self.assertIn("BIN-X86-IN-X64", rule_ids)
            self.assertIn("DEP-BOOST-SIGNALS", rule_ids)
            self.assertIn("DEP-BOOST-FILESYSTEM", rule_ids)
            self.assertIn("DEP-BOOST-TOOLSET-LIB", rule_ids)
            self.assertIn("DEP-CODEJOCK-TOOLKITPRO", rule_ids)


if __name__ == "__main__":
    unittest.main()
