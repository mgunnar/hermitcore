"""TDD suite for HexagonalStaticAuditStage Application use case."""

from __future__ import annotations

from pathlib import Path

from hermitcore.adapters.cache.sqlite_cache import SqliteIncrementalCache
from hermitcore.application.hexagonal_audit_stage import (
    HexagonalAuditStageConfig,
    HexagonalStaticAuditStage,
)
from tests.fixtures.workspace_harness import SyntheticWorkspaceBuilder


class TestHexagonalStaticAuditStage:
    """Verify end-to-end workspace scanning, filtering, caching, safety, and SARIF output."""

    def test_scans_workspace_ignores_build_artifacts_and_emits_findings_and_sarif(
        self,
        tmp_path: Path,
    ) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path)
            .add_utf8_file(
                "include/legacy.h",
                '#include "win32\\compat.h"\nstruct LegacyData { int value; };\n',
            )
            .add_encoded_file(
                "src/engine.cpp",
                (
                    "// Comentário legado em Português (CP1252)\r\n"
                    "#include <memory>\r\n"
                    "#include <cstdio>\r\n"
                    "void run(const char* raw) {\r\n"
                    "    std::auto_ptr<int> ptr(new int(1));\r\n"
                    "    char buf[32];\r\n"
                    "    strcpy(buf, raw);\r\n"
                    "    printf(raw);\r\n"
                    "}\r\n"
                ),
                encoding="cp1252",
            )
            # Generated build directory files must be skipped automatically.
            .add_utf8_file(
                "build/generated_moc.cpp",
                "void moc() { char b[8]; strcpy(b, \"ignored\"); }\n",
            )
            .add_utf8_file(
                "Release/intermediate.cpp",
                "void rel() { std::auto_ptr<int> ignored; }\n",
            )
            .build()
        )

        stage = HexagonalStaticAuditStage()
        config = HexagonalAuditStageConfig(enable_ast_parsing=False, max_workers=2)
        outcome = stage.run_on_workspace(workspace, config=config)

        assert outcome.evaluated_units == 2
        assert len(outcome.findings) == 5
        assert [f.rule_id for f in outcome.findings] == [
            "INC-BACKSLASH-PATH",
            "INC-MISSING-GUARD",
            "CPP98-AUTO-PTR",
            "CWE-120",
            "CWE-134",
        ]
        assert outcome.sarif_payload["version"] == "2.1.0"
        assert len(outcome.sarif_payload["runs"][0]["results"]) == 5

    def test_persistent_sqlite_cache_accelerates_repeat_workspace_audits(
        self,
        tmp_path: Path,
    ) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path / "repo")
            .add_utf8_file("include/clean.hpp", "#pragma once\nstruct Ok { int x; };\n")
            .add_utf8_file("src/legacy.cpp", "void f(const char* s) { char b[8]; strcpy(b, s); }\n")
            .build()
        )
        cache_dir = tmp_path / "cache_store"
        cache_dir.mkdir()
        sqlite_cache = SqliteIncrementalCache(
            cache_dir / "audit_cache.sqlite",
            authorized_roots=[workspace],
        )

        stage = HexagonalStaticAuditStage(cache=sqlite_cache)
        config = HexagonalAuditStageConfig(enable_ast_parsing=False, max_workers=2)

        first = stage.run_on_workspace(workspace, config=config)
        assert first.evaluated_units == 2
        assert first.cache_misses == 2
        assert first.cache_hits == 0

        second = stage.run_on_workspace(workspace, config=config)
        assert second.evaluated_units == 2
        assert second.cache_misses == 0
        assert second.cache_hits == 2
        assert second.findings == first.findings

    def test_blocks_path_traversal_and_isolates_missing_files_without_crashing(
        self,
        tmp_path: Path,
    ) -> None:
        workspace = (
            SyntheticWorkspaceBuilder(tmp_path / "repo")
            .add_utf8_file("src/valid.cpp", "int main() { return 0; }\n")
            .build()
        )
        outside_secret = tmp_path / "outside_secret.cpp"
        outside_secret.write_text("void leak() { char b[4]; strcpy(b, \"x\"); }\n", encoding="utf-8")

        stage = HexagonalStaticAuditStage()
        config = HexagonalAuditStageConfig(enable_ast_parsing=False, max_workers=1)

        outcome = stage.run_on_workspace(
            workspace,
            config=config,
            candidate_relative_paths=[
                "../outside_secret.cpp",
                "src/non_existent_file.cpp",
                "src/valid.cpp",
            ],
        )

        assert outcome.evaluated_units == 1
        assert outcome.findings == ()
        assert len(outcome.diagnostics) == 2
        stages = {diag.stage for diag in outcome.diagnostics}
        assert stages == {"discovery", "io"}
