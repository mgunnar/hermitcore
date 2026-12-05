"""Comprehensive pytest unit tests covering util/*, logging_config, config, rules, and models/*."""

from __future__ import annotations

import codecs
import json
import logging
import os
from pathlib import Path

import pytest

from hermitcore.config import AuditConfig, ConfigError, Legacy32BitLibraryConfig, RuleOverride, load_config
from hermitcore.logging_config import configure_logging
from hermitcore.models import (
    ArchitectureCompatibilityRow,
    AuditMetadata,
    AuditResult,
    BinaryArtifact,
    BoostComponentUsage,
    CodejockUsage,
    CoverageStats,
    DependencyEdge,
    DiscoveredFile,
    EffortEstimate,
    EvidenceItem,
    ExcludedEntry,
    Finding,
    GraphNode,
    ImpactSummary,
    Project,
    ProjectConfigDetails,
    ProjectFileEntry,
    ProjectReferenceEntry,
    ResolvedValue,
    RoadmapTask,
    Solution,
    SolutionProjectRef,
    SolutionUsageContext,
    ThirdPartyDependency,
    UnresolvedQuestion,
    UnresolvedReference,
)
from hermitcore.rules import load_catalog
from hermitcore.util.encoding import decode_bytes_safely, read_text_safely
from hermitcore.util.environment import detect_local_toolchains_passively
from hermitcore.util.hashing import sha256_file, sha256_text
from hermitcore.util.safe_paths import (
    UnsafePathError,
    anonymize_path_str,
    atomic_write_text,
    canonical_key,
    is_link_or_junction,
    is_subpath_or_equal,
    is_within_authorized_roots,
    safe_report_path,
    stable_id_from_path,
    validate_output_outside_roots,
)


# ---------------------------------------------------------------------------
# util/safe_paths.py
# ---------------------------------------------------------------------------
class TestSafePaths:
    def test_canonical_key_and_stable_id(self, tmp_path: Path) -> None:
        p1 = tmp_path / "Dir" / "Proj.vcproj"
        p2 = tmp_path / "Dir" / "." / "Proj.vcproj"
        assert canonical_key(p1) == canonical_key(p2)
        if os.name == "nt":
            assert canonical_key(tmp_path / "dir" / "proj.vcproj") == canonical_key(p1)

        sid1 = stable_id_from_path("proj", p1)
        sid2 = stable_id_from_path("proj", p2)
        assert sid1 == sid2
        assert sid1.startswith("proj_Proj_")
        # Empty stem fallback
        assert stable_id_from_path("x", Path("/")).startswith("x_")

    def test_containment_and_output_boundary_validation(self, tmp_path: Path) -> None:
        root = tmp_path / "audited"
        inc = tmp_path / "sdk"
        out = tmp_path / "reports"
        root.mkdir()
        inc.mkdir()

        assert is_subpath_or_equal(root, root)
        assert is_subpath_or_equal(root / "sub" / "a.cpp", root)
        assert not is_subpath_or_equal(out, root)

        assert is_within_authorized_roots(inc / "a.h", [root, inc])
        assert not is_within_authorized_roots(out / "x.h", [root, inc])

        # Valid external output
        validate_output_outside_roots(out, [root, inc])

        # Invalid: output inside root, equal to root, or parent containing root
        with pytest.raises(UnsafePathError):
            validate_output_outside_roots(root / "out", [root])
        with pytest.raises(UnsafePathError):
            validate_output_outside_roots(root, [root])
        with pytest.raises(UnsafePathError):
            validate_output_outside_roots(tmp_path, [root])

    def test_safe_report_path_and_atomic_write(self, tmp_path: Path) -> None:
        audited = tmp_path / "repo"
        run_dir = tmp_path / "out" / "audit_1"
        audited.mkdir()
        run_dir.mkdir(parents=True)

        target = safe_report_path(run_dir, "metadata/info.json")
        assert target == (run_dir / "metadata" / "info.json").resolve(strict=False)

        with pytest.raises(UnsafePathError):
            safe_report_path(run_dir, "../../escape.txt")

        written = atomic_write_text(run_dir, "sub/report.md", "hello\n", [audited])
        assert written.read_text(encoding="utf-8") == "hello\n"
        # No leftover .tmp files
        assert list((run_dir / "sub").glob("*.tmp")) == []

        with pytest.raises(UnsafePathError):
            atomic_write_text(audited / "nested", "bad.txt", "nope", [audited])

    def test_is_link_or_junction_regular_and_missing(self, tmp_path: Path) -> None:
        f = tmp_path / "normal.txt"
        f.write_text("x", encoding="utf-8")
        assert not is_link_or_junction(f)
        assert not is_link_or_junction(tmp_path / "does_not_exist")

    def test_anonymize_path_str(self, tmp_path: Path) -> None:
        root = tmp_path / "SecretRoot"
        root.mkdir()
        inner = root / "src" / "main.cpp"
        ext = tmp_path / "OutsideSdk" / "vendor.h"

        assert anonymize_path_str(None, root, True) == ""
        assert anonymize_path_str(str(inner), root, False) == str(inner)
        assert anonymize_path_str(str(inner), root, True) == "<AUDIT_ROOT>/src/main.cpp"
        assert anonymize_path_str(str(root), root, True) == "<AUDIT_ROOT>"
        anon_ext = anonymize_path_str(str(ext), root, True)
        assert anon_ext.startswith("<EXTERNAL_") and anon_ext.endswith("/vendor.h")
        assert "OutsideSdk" not in anon_ext


# ---------------------------------------------------------------------------
# util/encoding.py, util/hashing.py, util/environment.py, logging_config.py
# ---------------------------------------------------------------------------
class TestEncodingHashingEnvironmentLogging:
    @pytest.mark.parametrize(
        "raw,expected_enc,expected_bom,expected_text",
        [
            (b"", "utf-8", False, ""),
            (codecs.BOM_UTF8 + "olá".encode("utf-8"), "utf-8-sig", True, "olá"),
            (codecs.BOM_UTF16_LE + "abc".encode("utf-16-le"), "utf-16-le-bom", True, "abc"),
            (codecs.BOM_UTF16_BE + "abc".encode("utf-16-be"), "utf-16-be-bom", True, "abc"),
            (codecs.BOM_UTF32_LE + "xy".encode("utf-32-le"), "utf-32-le-bom", True, "xy"),
            (codecs.BOM_UTF32_BE + "xy".encode("utf-32-be"), "utf-32-be-bom", True, "xy"),
            ("hello world".encode("utf-16-le"), "utf-16-le", False, "hello world"),
            ("hello world".encode("utf-16-be"), "utf-16-be", False, "hello world"),
            ("utf8 café".encode("utf-8"), "utf-8", False, "utf8 café"),
            ("ação".encode("cp1252"), "cp1252", False, "ação"),
        ],
    )
    def test_decode_bytes_safely_variants(
        self, raw: bytes, expected_enc: str, expected_bom: bool, expected_text: str
    ) -> None:
        dec = decode_bytes_safely(raw)
        assert dec.encoding_used == expected_enc
        assert dec.had_bom is expected_bom
        assert dec.text == expected_text
        assert not dec.used_replacement

    def test_decode_bytes_safely_invalid_bom_and_replacement(self) -> None:
        # Invalid UTF-8 after BOM triggers replacement
        dec_bom = decode_bytes_safely(codecs.BOM_UTF8 + b"\xff\xfe")
        assert dec_bom.encoding_used == "utf-8-sig"
        assert dec_bom.used_replacement

        # Byte 0x81 is undefined in cp1252 -> triggers replacement fallback
        dec_rep = decode_bytes_safely(b"\x81\x8d\x8f", fallback_encoding="cp1252")
        assert dec_rep.encoding_used == "cp1252"
        assert dec_rep.used_replacement

    def test_read_text_safely_line_endings_and_max_bytes(self, tmp_path: Path) -> None:
        f = tmp_path / "sample.txt"
        f.write_bytes(b"line1\r\nline2\rline3\n")
        dec = read_text_safely(f, max_bytes=1024)
        assert dec.text == "line1\nline2\nline3\n"
        with pytest.raises(ValueError, match="exceeds configured max text size"):
            read_text_safely(f, max_bytes=5)

    def test_hashing(self, tmp_path: Path) -> None:
        f = tmp_path / "data.bin"
        f.write_bytes(b"hermitcore")
        assert sha256_file(f, chunk_size=4) == sha256_text("hermitcore")

    def test_detect_local_toolchains_passively(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        # Mock non-Windows branch
        monkeypatch.setattr(os, "name", "posix")
        res_posix = detect_local_toolchains_passively()
        assert res_posix == {"host_os": "posix"}

        # Mock Windows branch with synthetic VS directories
        monkeypatch.setattr(os, "name", "nt")
        vs80_tools = tmp_path / "vs80_tools"
        vs80_tools.mkdir()
        pf86 = tmp_path / "pf86"
        (pf86 / "Microsoft Visual Studio 8").mkdir(parents=True)
        pf = tmp_path / "pf"
        (pf / "Microsoft Visual Studio" / "2022" / "Community").mkdir(parents=True)
        monkeypatch.setenv("VS80COMNTOOLS", str(vs80_tools))
        monkeypatch.setenv("ProgramFiles(x86)", str(pf86))
        monkeypatch.setenv("ProgramFiles", str(pf))
        res_nt = detect_local_toolchains_passively()
        assert res_nt["host_os"] == "windows"
        assert "vs2005_env" in res_nt
        assert "vs2005_install" in res_nt
        assert "Community" in res_nt["vs2022_install"]

    def test_configure_logging_modes_and_handler_cleanup(self, tmp_path: Path) -> None:
        log1 = tmp_path / "logs" / "a.log"
        logger = configure_logging(verbose=True, log_file=log1)
        logger.debug("debug msg")
        assert log1.exists()

        # Reconfiguring closes previous FileHandler cleanly
        logger2 = configure_logging(quiet=True)
        assert len(logger2.handlers) == 1
        assert logger2.handlers[0].level == logging.ERROR

        logger3 = configure_logging(verbose=False, quiet=False)
        assert logger3.handlers[0].level == logging.INFO


# ---------------------------------------------------------------------------
# config.py & rules/__init__.py
# ---------------------------------------------------------------------------
class TestConfigAndRules:
    def test_load_config_toml_and_json_and_serialization(self, tmp_path: Path) -> None:
        toml_file = tmp_path / "cfg.toml"
        toml_file.write_text(
            """
informed_boost_version = "1.42.0"
informed_codejock_version = "11.1.3"
excluded_dirs = [".git", "Debug"]
excluded_globs = ["*.user"]
include_roots = []
fallback_encoding = "cp1252"
follow_symlinks = false
hash_binaries = true
inspect_binaries = false
anonymize_paths = true
min_summary_severity = "Medium"

[limits]
max_file_size_mb = 8.5
max_files = 5000
max_directory_depth = 12
max_include_depth = 10
parse_timeout_seconds = 15.0

[path_aliases]
"X:\\\\Sdk" = "C:\\\\LocalSdk"

[legacy_32bit_library]
names = ["OldLib32"]
dlls = ["OldLib32.dll"]
libs = ["OldLib32.lib"]
paths = ["third_party/old"]
headers = ["old32.h"]
exported_symbols = ["OldInit"]

[analyzed_extensions]
cpp_source = [".cpp", ".c"]

[rules."CPP-AUTO-PTR"]
enabled = false
justification = "Reviewed"
severity_override = "Medium"

[rules]
"CPP-TR1" = false
""",
            encoding="utf-8",
        )
        cfg = load_config(toml_file)
        assert cfg.max_file_size_mb == 8.5
        assert cfg.max_files == 5000
        assert cfg.max_directory_depth == 12
        assert cfg.max_include_depth == 10
        assert cfg.parse_timeout_seconds == 15.0
        assert cfg.hash_binaries is True
        assert cfg.inspect_binaries is False
        assert cfg.anonymize_paths is True
        assert cfg.path_aliases == {"X:\\Sdk": "C:\\LocalSdk"}
        assert cfg.legacy_32bit_library.names == ["OldLib32"]
        assert cfg.rule_overrides["CPP-AUTO-PTR"].enabled is False
        assert cfg.rule_overrides["CPP-AUTO-PTR"].severity_override == "Medium"
        assert cfg.rule_overrides["CPP-TR1"].enabled is False

        # Verify to_toml_string & config_hash & to_dict
        toml_str = cfg.to_toml_string()
        assert "[path_aliases]" in toml_str
        assert "CPP-AUTO-PTR" in toml_str
        assert len(cfg.config_hash()) == 16
        assert cfg.to_dict()["min_summary_severity"] == "Medium"

        # Verify catalog respects rule overrides
        cat = load_catalog(cfg)
        assert not cat.is_enabled("CPP-AUTO-PTR")
        assert cat.get_rule("CPP-AUTO-PTR").effective_severity == "Medium"
        assert cat.is_enabled("CPP-INLINE-ASM")

        # Verify JSON config loading
        json_file = tmp_path / "cfg.json"
        json_file.write_text(
            json.dumps({"max_file_size_mb": 4.0, "max_files": 100, "min_summary_severity": "High"}),
            encoding="utf-8",
        )
        jcfg = load_config(json_file)
        assert jcfg.max_file_size_mb == 4.0
        assert jcfg.min_summary_severity == "High"

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"max_file_size_mb": 0},
            {"max_files": -1},
            {"max_directory_depth": 0},
            {"max_include_depth": 0},
            {"parse_timeout_seconds": -5},
            {"min_summary_severity": "Bogus"},
            {"rule_overrides": {"R1": RuleOverride(severity_override="Bogus")}},
        ],
    )
    def test_config_validate_errors(self, kwargs: dict) -> None:
        cfg = AuditConfig(**kwargs)
        with pytest.raises(ConfigError):
            cfg.validate()

    def test_load_config_error_paths(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="not found"):
            load_config(tmp_path / "missing.toml")

        bad_ext = tmp_path / "cfg.yaml"
        bad_ext.write_text("a: 1", encoding="utf-8")
        with pytest.raises(ConfigError, match="Unsupported config file extension"):
            load_config(bad_ext)

        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ConfigError, match="Failed to parse"):
            load_config(bad_json)

        list_json = tmp_path / "list.json"
        list_json.write_text("[1, 2, 3]", encoding="utf-8")
        with pytest.raises(ConfigError, match="must be an object"):
            load_config(list_json)


# ---------------------------------------------------------------------------
# models/*
# ---------------------------------------------------------------------------
class TestModelsContracts:
    def test_all_models_serialize_and_enforce_invariants(self) -> None:
        ev_long = EvidenceItem(path="a.cpp", line_start=1, snippet="x" * 300)
        assert len(ev_long.snippet) == 240 and ev_long.snippet.endswith("...")
        assert ev_long.to_dict()["path"] == "a.cpp"

        eff = EffortEstimate(investigation_range="1h", confidence="High", factors=["f1"])
        assert eff.to_dict()["confidence"] == "High"

        with pytest.raises(ValueError):
            Finding("F1", "R1", "t", "d", "c", "InvalidSev", "High", "Confirmed")
        with pytest.raises(ValueError):
            Finding("F1", "R1", "t", "d", "c", "High", "InvalidConf", "Confirmed")
        with pytest.raises(ValueError):
            Finding("F1", "R1", "t", "d", "c", "High", "High", "InvalidStatus")

        with pytest.raises(ValueError):
            DependencyEdge("E1", "S", "include", "a.cpp", resolution_status="bad", target_id="T")
        with pytest.raises(ValueError):
            DependencyEdge("E1", "S", "include", "a.cpp", confidence="bad", target_id="T")
        with pytest.raises(ValueError):
            DependencyEdge("E1", "S", "include", "a.cpp")

        # Exercise to_dict() on every remaining model class
        objs = [
            SolutionProjectRef("A", "A.vcproj", "{G}", "{T}"),
            Solution("s1", "a.sln", "a"),
            ResolvedValue("raw", "res", "resolved"),
            ProjectConfigDetails("Debug|Win32", "Debug", "Win32"),
            ProjectFileEntry("a.cpp"),
            ProjectReferenceEntry("b.vcproj"),
            SolutionUsageContext("s1", "a.sln", "a"),
            Project("p1", "p.vcproj", "p.vcproj", "p"),
            GraphNode("n1", "N1", "project"),
            DependencyEdge("e1", "n1", "include", "a.cpp", target_id="n2"),
            ImpactSummary("n1"),
            DiscoveredFile("a.cpp", "a.cpp", "cpp_source", ".cpp"),
            ExcludedEntry("Debug", "excluded"),
            UnresolvedReference("p1", "p.vcproj", "link_library", "foo.lib"),
            BinaryArtifact("b1", "a.dll", "a.dll"),
            BoostComponentUsage("smart_ptr"),
            CodejockUsage(detected=True),
            ThirdPartyDependency("foo.lib", "link_library"),
            ArchitectureCompatibilityRow("p1", "P1", "Debug|Win32", "x86"),
            RoadmapTask("T1", 0, "P0", "Title", "Obj"),
            UnresolvedQuestion("Q1", "cat", "Q?", "Why"),
            CoverageStats(),
            AuditMetadata("id", "tool", "0.1", "t0", "t1", 0.1, "/r", "/o"),
            AuditResult(
                metadata=AuditMetadata("id", "tool", "0.1", "t0", "t1", 0.1, "/r", "/o"),
                coverage=CoverageStats(),
            ),
        ]
        for obj in objs:
            d = obj.to_dict()
            assert isinstance(d, dict)
            json.dumps(d)
