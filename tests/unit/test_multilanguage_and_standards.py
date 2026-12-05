"""Tests for language-agnostic MigrationProfile, multi-standard C++ upgrades, and Ada (upgrade + Ada->C++)."""

from __future__ import annotations

from pathlib import Path

from hermitcore.cli import EXIT_OK, main
from hermitcore.config import AuditConfig, MigrationProfile, load_config
from hermitcore.languages.ada.lexer import strip_ada_comments_and_strings
from hermitcore.languages.common.standards import compute_upgrade_hops, normalize_standard
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.reporting.pdf_report import is_pdf_backend_available, render_document_to_pdf_bytes
from hermitcore.reporting.presentation import build_presentation_from_result


def test_standard_normalization_and_upgrade_hops() -> None:
    assert normalize_standard("cpp", "/std:c++20").canonical == "c++20"
    assert normalize_standard("cpp", "stdcpp17").canonical == "c++17"
    assert normalize_standard("ada", "-gnat2012").canonical == "ada2012"
    assert normalize_standard("ada", "ada83").canonical == "ada83"
    assert normalize_standard("c", "gnu11").canonical == "c11"

    cpp_hops = [h.canonical for h in compute_upgrade_hops("cpp", "c++11", "c++20")]
    assert cpp_hops == ["c++11", "c++14", "c++17", "c++20"]

    ada_hops = [h.canonical for h in compute_upgrade_hops("ada", "ada83", "ada2022")]
    assert ada_hops == ["ada83", "ada95", "ada2005", "ada2012", "ada2022"]


def test_cpp_multi_standard_filtering_c17_vs_c20_vs_c23(tmp_path: Path) -> None:
    ws = tmp_path / "cpp_multi_std"
    ws.mkdir()
    (ws / "sample.cpp").write_text(
        """
#include <memory>
#include <type_traits>
#include <codecvt>
#include <locale>

struct Foo {
    int x = 0;
    void run() {
        std::auto_ptr<int> p(new int(1));
        int concept = 42;
        const char* utf8 = u8"hello";
        auto fn = [=]() { return this->x + concept; };
        using R = std::result_of<int(*)(int)>::type;
        std::aligned_storage<16, 8>::type buf;
        std::wstring_convert<std::codecvt_utf8<wchar_t>> conv;
        std::declare_reachable(&buf);
        (void)p; (void)utf8; (void)fn; (void)conv;
    }
};
""",
        encoding="utf-8",
    )

    # 1) Upgrade target = C++17: C++17 breakers trigger; C++20/23-only rules do NOT trigger
    cfg17 = AuditConfig(
        migration=MigrationProfile(
            mode="upgrade",
            source_language="cpp",
            target_language="same",
            source_standard="c++98",
            target_standard="c++17",
        )
    )
    res17, _ = run_audit_pipeline(ws, tmp_path / "out17", cfg17, quiet=True)
    rids17 = {f.rule_id for f in res17.findings}
    assert "CPP-AUTO-PTR" in rids17
    assert "CPP20-RESULT-OF" not in rids17
    assert "CPP20-U8-STRING-LITERAL" not in rids17
    assert "CPP23-ALIGNED-STORAGE" not in rids17
    assert "CPP23-GARBAGE-COLLECTION-ABI" not in rids17

    # 2) Upgrade C++17 -> C++20: C++20 breakers trigger; C++23-only rules do NOT trigger
    cfg20 = AuditConfig(
        migration=MigrationProfile(
            mode="upgrade",
            source_language="cpp",
            target_language="same",
            source_standard="c++17",
            target_standard="c++20",
        )
    )
    res20, _ = run_audit_pipeline(ws, tmp_path / "out20", cfg20, quiet=True)
    rids20 = {f.rule_id for f in res20.findings}
    assert "CPP20-RESULT-OF" in rids20
    assert "CPP20-U8-STRING-LITERAL" in rids20
    assert "CPP20-IMPLICIT-THIS-CAPTURE" in rids20
    assert "CPP20-NEW-KEYWORDS" in rids20
    assert "CPP23-ALIGNED-STORAGE" not in rids20
    assert "CPP23-GARBAGE-COLLECTION-ABI" not in rids20

    # 3) Upgrade C++20 -> C++23: C++23 rules trigger, and CPP20-NEW-KEYWORDS is skipped (source is already C++20)
    cfg23 = AuditConfig(
        migration=MigrationProfile(
            mode="upgrade",
            source_language="cpp",
            target_language="same",
            source_standard="c++20",
            target_standard="c++23",
        )
    )
    res23, _ = run_audit_pipeline(ws, tmp_path / "out23", cfg23, quiet=True)
    rids23 = {f.rule_id for f in res23.findings}
    assert "CPP23-CODECVT-WSTRING-CONVERT" in rids23
    assert "CPP23-ALIGNED-STORAGE" in rids23
    assert "CPP23-GARBAGE-COLLECTION-ABI" in rids23
    assert "CPP20-NEW-KEYWORDS" not in rids23

    cpp_sec = next(s for s in res23.component_sections if s.component_id == "language.cpp")
    assert cpp_sec.detected is True
    assert cpp_sec.metrics["target_standard"] == "c++23"
    assert any("Matriz de Upgrade Incremental" in t["title"] for t in cpp_sec.tables)


def test_ada_lexer_strips_comments_and_strings_preserving_lines() -> None:
    src = (
        "-- pragma Interface(C, Fake);\n"
        'Msg : constant String := "Ascii.LF ""quoted""";\n'
        "Ch : Character := 'a';\n"
        "X : Integer := Y'Size;\n"
    )
    code, raw = strip_ada_comments_and_strings(src)
    assert code.count("\n") == src.count("\n")
    assert "pragma" not in code
    assert "Ascii" not in code
    assert "Ascii" in raw
    assert "Y'Size" in code


def test_ada_to_newer_ada_upgrade_with_gnat_gpr_graph(tmp_path: Path) -> None:
    ws = tmp_path / "ada_upgrade_ws"
    core_dir = ws / "core_lib"
    app_dir = ws / "app"
    core_dir.mkdir(parents=True)
    app_dir.mkdir(parents=True)

    (core_dir / "core_lib.gpr").write_text(
        """
library project Core_Lib is
   for Library_Name use "corelib";
   for Source_Dirs use (".");
   package Compiler is
      for Default_Switches ("Ada") use ("-gnat83");
   end Compiler;
end Core_Lib;
""",
        encoding="utf-8",
    )
    (core_dir / "core_math.ads").write_text(
        """
-- pragma Interface(C, Ignored_In_Comment);
package Core_Math is
   protected : Integer := 0;
   procedure interface;
   LF_Char : constant Character := Ascii.LF;
   pragma Volatile (protected);
end Core_Math;
""",
        encoding="utf-8",
    )
    (core_dir / "core_math.adb").write_text(
        """
with Ada.Unchecked_Conversion;
package body Core_Math is
   pragma Interface (C, External_Fn);
   function To_Int is new Ada.Unchecked_Conversion (Float, Integer);
   procedure interface is
   begin
      null;
   end interface;
end Core_Math;
""",
        encoding="utf-8",
    )

    (app_dir / "main_app.gpr").write_text(
        """
with "../core_lib/core_lib.gpr";
project Main_App is
   for Source_Dirs use (".");
   for Main use ("main.adb");
end Main_App;
""",
        encoding="utf-8",
    )
    (app_dir / "main.adb").write_text(
        """
with Core_Math;
procedure Main is
   Note : constant String := "Ascii.CR inside string literal";
begin
   Core_Math.interface;
end Main;
""",
        encoding="utf-8",
    )

    cfg = AuditConfig(
        migration=MigrationProfile(
            mode="upgrade",
            source_language="ada",
            target_language="same",
            source_standard="ada83",
            target_standard="ada2022",
        )
    )
    res, _ = run_audit_pipeline(ws, tmp_path / "out_ada_up", cfg, quiet=True)

    # GNAT .gpr projects discovered and linked in global graph
    pnames = {p.name for p in res.projects}
    assert {"Core_Lib", "Main_App"} <= pnames
    core_proj = next(p for p in res.projects if p.name == "Core_Lib")
    assert res.impact_by_node[core_proj.id].direct_consumers

    rids = {f.rule_id for f in res.findings}
    assert "ADA-RESERVED-WORD-COLLISION" in rids
    assert "ADA-OBSOLESCENT-FEATURES" in rids
    assert "ADA-UNCHECKED-LOWLEVEL" in rids
    assert "ADA-LEGACY-PRAGMA-ASPECT" in rids
    # Cross-language Ada->C++ rules must NOT fire in Ada->Ada upgrade mode
    assert not any(r.startswith("ADA-CPP-") for r in rids)

    # C and C++ modules must quietly report detected=False
    cpp_sec = next(s for s in res.component_sections if s.component_id == "language.cpp")
    c_sec = next(s for s in res.component_sections if s.component_id == "language.c")
    ada_sec = next(s for s in res.component_sections if s.component_id == "language.ada")
    assert cpp_sec.detected is False
    assert c_sec.detected is False
    assert ada_sec.detected is True
    assert any("Trilha de Upgrade Incremental Ada" in t["title"] for t in ada_sec.tables)


def test_ada_to_cpp_cross_language_migration_cli_and_pdf(tmp_path: Path) -> None:
    ws = tmp_path / "ada_to_cpp_ws"
    (ws / "utils").mkdir(parents=True)
    (ws / "domain").mkdir(parents=True)
    (ws / "rt_ctrl").mkdir(parents=True)

    # Tier 1 leaf project
    (ws / "utils" / "utils.gpr").write_text(
        'project Utils is\n   for Source_Dirs use (".");\nend Utils;\n',
        encoding="utf-8",
    )
    (ws / "utils" / "str_helpers.ads").write_text(
        "package Str_Helpers is\n   function Double (X : Integer) return Integer;\nend Str_Helpers;\n",
        encoding="utf-8",
    )

    # Tier 2 domain project (constrained range, fixed-point, variant record, generic)
    (ws / "domain" / "domain.gpr").write_text(
        'project Domain is\n   for Source_Dirs use (".");\nend Domain;\n',
        encoding="utf-8",
    )
    (ws / "domain" / "telemetry.ads").write_text(
        """
generic
   type Element_T is private;
package Telemetry is
   type Percentage is range 0 .. 100;
   type Voltage is delta 0.01 range 0.0 .. 24.0;
   type Msg_Kind is (Heartbeat, Data);
   type Packet (Kind : Msg_Kind := Heartbeat) is record
      Seq : Integer;
      case Kind is
         when Heartbeat => Alive : Boolean;
         when Data => Payload : Voltage;
      end case;
   end record;
end Telemetry;
""",
        encoding="utf-8",
    )

    # Tier 3 real-time project (tasking, rendezvous, protected object, bit representation clause)
    (ws / "rt_ctrl" / "rt_ctrl.gpr").write_text(
        'with "../domain/domain.gpr";\nproject RT_Ctrl is\n   for Source_Dirs use (".");\n   for Main use ("controller.adb");\nend RT_Ctrl;\n',
        encoding="utf-8",
    )
    (ws / "rt_ctrl" / "controller.adb").write_text(
        """
with Telemetry;
procedure Controller is
   type HW_Reg is record
      Enable : Boolean;
      Mode   : Integer;
   end record;
   for HW_Reg use record
      Enable at 0 range 0 .. 0;
      Mode   at 0 range 1 .. 7;
   end record;

   protected type Shared_State is
      entry Wait_Ready;
   private
      Ready : Boolean := False;
   end Shared_State;

   task type Sensor_Loop is
      entry Start;
   end Sensor_Loop;

   task body Sensor_Loop is
   begin
      accept Start;
   end Sensor_Loop;
begin
   null;
end Controller;
""",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_ada_cpp"
    rc = main(
        [
            "scan",
            str(ws),
            "--output",
            str(out_dir),
            "--source-language",
            "ada",
            "--target-language",
            "cpp",
            "--source-standard",
            "ada2012",
            "--target-standard",
            "c++20",
            "--enable-language",
            "ada",
            "--quiet",
        ]
    )
    assert rc == EXIT_OK

    # Run via pipeline API to inspect structured AuditResult & PDF presentation
    cfg = AuditConfig(
        enabled_languages=["ada"],
        migration=MigrationProfile(
            mode="cross_language",
            source_language="ada",
            target_language="cpp",
            source_standard="ada2012",
            target_standard="c++20",
        ),
    )
    res, _ = run_audit_pipeline(ws, tmp_path / "out_ada_cpp_api", cfg, quiet=True)
    rids = {f.rule_id for f in res.findings}
    assert "ADA-CPP-TASKING-RENDEZVOUS" in rids
    assert "ADA-CPP-REPRESENTATION-CLAUSE" in rids
    assert "ADA-CPP-CONSTRAINED-FIXED-TYPES" in rids
    assert "ADA-CPP-VARIANT-RECORD" in rids
    assert "ADA-CPP-GENERICS-SEPARATE" in rids

    ada_sec = next(s for s in res.component_sections if s.component_id == "language.ada")
    assert ada_sec.detected is True
    assert ada_sec.metrics["target_language"] == "cpp"
    assert len(ada_sec.tables) >= 2
    wave_table = ada_sec.tables[0]
    wave_by_proj = {row[0]: (row[1], row[2]) for row in wave_table["rows"]}
    assert "Tier 1" in wave_by_proj["Utils"][0] and "Wave 1" in wave_by_proj["Utils"][1]
    assert "Tier 2" in wave_by_proj["Domain"][0] and "Wave 3" in wave_by_proj["Domain"][1]
    assert "Tier 3" in wave_by_proj["RT_Ctrl"][0] and "Wave 4" in wave_by_proj["RT_Ctrl"][1]

    # Presentation & PDF render cleanly without any language-specific code in pdf_report.py
    doc = build_presentation_from_result(res, view="full")
    assert any(row[0] == "Perfil de Migração" and "ada" in row[1] and "cpp" in row[1] for row in doc.metadata_rows)
    if is_pdf_backend_available():
        pdf_bytes = render_document_to_pdf_bytes(doc)
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 4000


def test_migration_profile_toml_roundtrip(tmp_path: Path) -> None:
    cfg_path = tmp_path / "mig.toml"
    cfg_path.write_text(
        """
enabled_languages = ["ada", "cpp"]

[migration]
mode = "cross_language"
source_language = "ada"
target_language = "cpp"
source_standard = "ada95"
target_standard = "c++20"
target_toolchain = "msvc-v143"

[languages.cpp]
target_standard = "c++20"
""",
        encoding="utf-8",
    )
    loaded = load_config(cfg_path)
    assert loaded.enabled_languages == ["ada", "cpp"]
    assert loaded.migration.mode == "cross_language"
    assert loaded.migration.source_language == "ada"
    assert loaded.migration.target_language == "cpp"
    assert loaded.migration.source_standard == "ada95"
    assert loaded.migration.target_standard == "c++20"
    assert loaded.language_config["cpp"]["target_standard"] == "c++20"

    toml_str = loaded.to_toml_string()
    assert "[migration]" in toml_str
    assert 'target_language = "cpp"' in toml_str
    assert '[languages."cpp"]' in toml_str
