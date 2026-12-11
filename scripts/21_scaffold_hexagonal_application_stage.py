"""Scaffold the Application-layer HexagonalStaticAuditStage use case and its TDD test suite.

Creates:
- src/hermitcore/application/hexagonal_audit_stage.py
- tests/unit/test_tdd_hexagonal_audit_stage.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

HEXAGONAL_STAGE_CODE = r'''"""Application-layer use case orchestrating decoupled Hexagonal static analysis.

Coordinates read-only file ingestion, source normalization, parallel rule execution with
content-addressed incremental caching, domain Finding translation, and SARIF 2.1.0 output.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from hermitcore.analyzers.rules import (
    DeprecatedAutoPtrRule,
    MissingHeaderIncludeGuardRule,
    NonLiteralFormatStringRule,
    UnboundedCStringCopyRule,
    WindowsBackslashIncludeRule,
)
from hermitcore.core.finding_draft_adapter import convert_drafts_to_findings
from hermitcore.core.pipeline_contracts import (
    IncrementalCachePort,
    NormalizedSourceUnit,
    ParseDiagnostic,
    RuleEvaluationContext,
    UnitRuleEvaluatorPort,
)
from hermitcore.core.unit_rule_engine import DeterministicUnitRuleEngine
from hermitcore.discovery.source_normalizer import (
    LegacySourceUnitNormalizer,
    detect_source_language,
)
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import Finding
from hermitcore.reporting.sarif_report import build_sarif_payload

DEFAULT_IGNORED_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "build",
        "dist",
        "out",
        "Debug",
        "Release",
        "x64",
        "x86",
    }
)

DEFAULT_HEXAGONAL_RULES: tuple[UnitRuleEvaluatorPort, ...] = (
    WindowsBackslashIncludeRule(),
    MissingHeaderIncludeGuardRule(),
    UnboundedCStringCopyRule(),
    NonLiteralFormatStringRule(),
    DeprecatedAutoPtrRule(),
)


@dataclass(frozen=True, slots=True)
class HexagonalAuditStageConfig:
    """Immutable configuration governing the Hexagonal static analysis stage."""

    target_standard: str = "c++17"
    migration_profile: str = "vs2005_to_modern"
    enabled_rule_ids: frozenset[str] = field(default_factory=frozenset)
    compiler_defines: dict[str, str] = field(default_factory=dict)
    max_workers: int = 4
    enable_ast_parsing: bool = True
    rule_catalog_version: str = "1.0.0"
    tool_version: str = "0.2.0"
    ignored_directories: frozenset[str] = DEFAULT_IGNORED_DIRECTORIES


@dataclass(frozen=True, slots=True)
class HexagonalAuditStageOutcome:
    """Deterministic aggregate output produced by HexagonalStaticAuditStage."""

    findings: tuple[Finding, ...]
    diagnostics: tuple[ParseDiagnostic, ...]
    evaluated_units: int
    cache_hits: int
    cache_misses: int
    sarif_payload: dict[str, Any]


@dataclass(frozen=True, slots=True)
class HexagonalStaticAuditStage:
    """Stateless Application service executing the decoupled 5-stage analysis pipeline."""

    rules: tuple[UnitRuleEvaluatorPort, ...] = DEFAULT_HEXAGONAL_RULES
    cache: IncrementalCachePort | None = None

    def run_on_workspace(
        self,
        workspace_root: Path,
        config: HexagonalAuditStageConfig | None = None,
        candidate_relative_paths: Sequence[str] | None = None,
    ) -> HexagonalAuditStageOutcome:
        """Analyze supported source files under `workspace_root` in strictly read-only mode."""
        effective_config = config or HexagonalAuditStageConfig()
        resolved_root = workspace_root.resolve()

        rel_paths = (
            self._filter_explicit_paths(candidate_relative_paths, effective_config.ignored_directories)
            if candidate_relative_paths is not None
            else self._discover_supported_files(resolved_root, effective_config.ignored_directories)
        )

        normalizer = LegacySourceUnitNormalizer(enable_ast_parsing=effective_config.enable_ast_parsing)
        units: list[NormalizedSourceUnit] = []
        io_diagnostics: list[ParseDiagnostic] = []

        for rel_path in rel_paths:
            unit, read_diag = self._ingest_single_file(resolved_root, rel_path, normalizer)
            if read_diag is not None:
                io_diagnostics.append(read_diag)
            elif unit is not None:
                units.append(unit)

        active_rules = self._select_active_rules(effective_config.enabled_rule_ids)
        rule_context = RuleEvaluationContext(
            target_standard=effective_config.target_standard,
            migration_profile=effective_config.migration_profile,
            enabled_rule_ids=frozenset(rule.rule_id for rule in active_rules),
            compiler_defines=dict(effective_config.compiler_defines),
        )

        engine = DeterministicUnitRuleEngine(
            rules=active_rules,
            rule_catalog_version=effective_config.rule_catalog_version,
            cache=self.cache,
            max_workers=effective_config.max_workers,
        )
        engine_report = engine.evaluate_units(units, rule_context)

        domain_findings = tuple(convert_drafts_to_findings(engine_report.findings))
        all_diagnostics = tuple(
            sorted(
                (*io_diagnostics, *engine_report.diagnostics),
                key=lambda diag: (diag.relative_path, diag.line, diag.stage, diag.message),
            )
        )

        sarif_doc = build_sarif_payload(
            cast(AuditResult, SimpleNamespace(findings=list(domain_findings))),
            tool_version=effective_config.tool_version,
        )

        return HexagonalAuditStageOutcome(
            findings=domain_findings,
            diagnostics=all_diagnostics,
            evaluated_units=engine_report.evaluated_units,
            cache_hits=engine_report.cache_hits,
            cache_misses=engine_report.cache_misses,
            sarif_payload=sarif_doc,
        )

    def _select_active_rules(
        self,
        enabled_rule_ids: frozenset[str],
    ) -> tuple[UnitRuleEvaluatorPort, ...]:
        if not enabled_rule_ids:
            return self.rules
        return tuple(rule for rule in self.rules if rule.rule_id in enabled_rule_ids)

    def _is_ignored_relative_path(self, rel_posix: str, ignored_dirs: frozenset[str]) -> bool:
        parts = Path(rel_posix).parts[:-1]
        return any(part in ignored_dirs for part in parts)

    def _filter_explicit_paths(
        self,
        candidate_paths: Sequence[str],
        ignored_dirs: frozenset[str],
    ) -> list[str]:
        accepted: list[str] = []
        for raw_rel in sorted(set(candidate_paths)):
            rel_posix = raw_rel.replace("\\", "/")
            if self._is_ignored_relative_path(rel_posix, ignored_dirs):
                continue
            if detect_source_language(rel_posix) != "unknown":
                accepted.append(rel_posix)
        return accepted

    def _discover_supported_files(
        self,
        resolved_root: Path,
        ignored_dirs: frozenset[str],
    ) -> list[str]:
        if not resolved_root.exists() or not resolved_root.is_dir():
            return []

        discovered: list[str] = []
        for path in resolved_root.rglob("*"):
            if not path.is_file():
                continue
            rel_posix = path.relative_to(resolved_root).as_posix()
            if self._is_ignored_relative_path(rel_posix, ignored_dirs):
                continue
            if detect_source_language(rel_posix) != "unknown":
                discovered.append(rel_posix)

        return sorted(discovered)

    def _ingest_single_file(
        self,
        resolved_root: Path,
        rel_posix: str,
        normalizer: LegacySourceUnitNormalizer,
    ) -> tuple[NormalizedSourceUnit | None, ParseDiagnostic | None]:
        candidate_path = (resolved_root / rel_posix).resolve()
        try:
            candidate_path.relative_to(resolved_root)
        except ValueError:
            return (
                None,
                ParseDiagnostic(
                    relative_path=rel_posix,
                    stage="discovery",
                    message="Blocked path traversal outside audited workspace root.",
                    line=1,
                    recoverable=False,
                ),
            )

        try:
            raw_bytes = candidate_path.read_bytes()
        except OSError as exc:
            return (
                None,
                ParseDiagnostic(
                    relative_path=rel_posix,
                    stage="io",
                    message=f"Unreadable source file skipped safely: {exc}",
                    line=1,
                    recoverable=True,
                ),
            )

        return (normalizer.normalize(rel_posix, raw_bytes), None)
'''

STAGE_TDD_TEST_CODE = r'''"""TDD suite for HexagonalStaticAuditStage Application use case."""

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
'''


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (
            PROJECT_ROOT / "src" / "hermitcore" / "application" / "hexagonal_audit_stage.py",
            HEXAGONAL_STAGE_CODE,
        ),
        (
            PROJECT_ROOT / "tests" / "unit" / "test_tdd_hexagonal_audit_stage.py",
            STAGE_TDD_TEST_CODE,
        ),
    ]
    for path, content in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote -> {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()