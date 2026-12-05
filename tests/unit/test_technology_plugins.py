"""Tests for Boost and Codejock technology plugins, isolation, overrides, and extensibility."""

from __future__ import annotations

import ast
import logging
from pathlib import Path

from hermitcore.config import AuditConfig, RuleOverride
from hermitcore.core import AnalysisContext, AuditConsolidator, ComponentRegistry, TechnologyPlugin
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import AuditMetadata, AuditResult, ComponentSection, CoverageStats
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project, ProjectFileEntry
from hermitcore.plugins import BoostPlugin, CodejockPlugin
from hermitcore.rules import RuleDefinition, load_catalog


def _make_context(tmp_path: Path, config: AuditConfig) -> tuple[AnalysisContext, AuditConsolidator]:
    res = AuditResult(
        metadata=AuditMetadata("audit_plug", "hermitcore", "0.1.0", "t0", "t1", 0.1, str(tmp_path), str(tmp_path / "out")),
        coverage=CoverageStats(),
    )
    cat = load_catalog(config)
    ctx = AnalysisContext(
        root=tmp_path,
        authorized_roots=[tmp_path],
        config=config,
        catalog=cat,
        result=res,
        logger=logging.getLogger("test"),
    )
    cons = AuditConsolidator(result=res, catalog=cat, config=config)
    return ctx, cons


def test_plugins_implement_contract_and_are_mutually_isolated() -> None:
    boost = BoostPlugin()
    codejock = CodejockPlugin()
    assert isinstance(boost, TechnologyPlugin)
    assert isinstance(codejock, TechnologyPlugin)

    # AST proof: Boost plugin does not import Codejock and Codejock plugin does not import Boost
    root_plugins = Path(__file__).resolve().parents[2] / "src" / "hermitcore" / "plugins"
    boost_src = (root_plugins / "boost" / "plugin.py").read_text(encoding="utf-8")
    cj_src = (root_plugins / "codejock" / "plugin.py").read_text(encoding="utf-8")

    for src, forbidden in ((boost_src, "codejock"), (cj_src, "boost")):
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert forbidden not in node.module.lower()
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    assert forbidden not in alias.name.lower()


def test_plugin_rules_honor_user_overrides_and_origin_provenance(tmp_path: Path) -> None:
    src_file = tmp_path / "app.cpp"
    src_file.write_text("#include <boost/signals.hpp>\n#include <XTToolkitPro.h>\nCXTPCommandBars* b;\n", encoding="utf-8")

    cfg = AuditConfig(
        rule_overrides={
            "DEP-BOOST-SIGNALS": RuleOverride(enabled=False, justification="Accepted temporarily"),
            "DEP-CODEJOCK-TOOLKITPRO": RuleOverride(enabled=True, severity_override="Critical", justification="Main UI blocker"),
        }
    )
    ctx, cons = _make_context(tmp_path, cfg)
    proj = Project(
        id="proj_UiApp_001",
        path=str(tmp_path / "UiApp.vcproj"),
        canonical_path=str(tmp_path / "UiApp.vcproj").lower(),
        name="UiApp",
        source_files=[ProjectFileEntry(raw_path="app.cpp", resolved_path=str(src_file), exists_on_disk=True)],
    )
    ctx.result.projects = [proj]
    ctx.rebuild_indexes()
    ctx.shared_artifacts["c_family_lexical"] = LexicalScanArtifacts(
        includes_by_file={
            str(src_file): [
                (1, "boost/signals.hpp", "<", None, ""),
                (2, "XTToolkitPro.h", "<", None, ""),
            ]
        },
        sanitized_code_by_file={str(src_file): "CXTPCommandBars* b;"},
    )

    BoostPlugin().analyze(ctx, cons)
    CodejockPlugin().analyze(ctx, cons)

    rule_ids = {f.rule_id for f in ctx.result.findings}
    assert "DEP-BOOST-SIGNALS" not in rule_ids  # disabled by user override!
    assert "DEP-CODEJOCK-TOOLKITPRO" in rule_ids

    cj_f = next(f for f in ctx.result.findings if f.rule_id == "DEP-CODEJOCK-TOOLKITPRO")
    assert cj_f.severity == "Critical"  # escalated by user override!
    assert cj_f.origin_component == "plugin.codejock"
    assert cj_f.origin_dimension == "technology_plugin"
    assert cj_f.affected_project_ids == ["proj_UiApp_001"]
    assert ctx.result.codejock_usage.compatibility_status == "unverified"

    sections = {s.component_id: s for s in ctx.result.component_sections}
    assert sections["plugin.boost"].detected is True
    assert sections["plugin.codejock"].detected is True


def test_adding_custom_plugin_requires_zero_core_changes(tmp_path: Path) -> None:
    class _CustomQtSamplePlugin:
        component_id = "qt_sample"
        display_name = "Custom Test Plugin"
        supported_languages = ("cpp",)

        def get_rules(self) -> list[RuleDefinition]:
            return [
                RuleDefinition(
                    rule_id="DEP-QT-SAMPLE",
                    title="Sample Qt Include Detected",
                    description="Test plugin rule",
                    category="third_party_qt",
                    default_severity="Medium",
                    default_confidence="High",
                    applicable_extensions=(".cpp",),
                    detection_method="plugin",
                    pattern=None,
                    message="Qt header detected",
                    investigation_guidance="Check Qt version.",
                    false_positives="None",
                    validation_status="validated",
                )
            ]

        def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
            consolidator.register_rules(self.get_rules())
            artifacts: LexicalScanArtifacts = context.shared_artifacts.get("c_family_lexical", LexicalScanArtifacts())
            hits = [
                EvidenceItem(path=fp, line_start=ln, snippet=f"#include <{inc}>")
                for fp, incs in artifacts.includes_by_file.items()
                for ln, inc, _, _, _ in incs
                if inc.startswith("Q")
            ]
            if hits:
                consolidator.add_finding(
                    Finding(
                        finding_id="F-QT",
                        rule_id="DEP-QT-SAMPLE",
                        title="Sample Qt Include Detected",
                        description="Detected QWidget include",
                        category="third_party_qt",
                        severity="Medium",
                        confidence="High",
                        status="Confirmed",
                        evidence=hits,
                        origin_component="plugin.qt_sample",
                        origin_dimension="technology_plugin",
                    )
                )
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.qt_sample",
                    dimension="technology_plugin",
                    display_name=self.display_name,
                    detected=bool(hits),
                    summary=f"Detected {len(hits)} Qt header(s).",
                )
            )

    cfg = AuditConfig()
    ctx, cons = _make_context(tmp_path, cfg)
    ctx.shared_artifacts["c_family_lexical"] = LexicalScanArtifacts(
        includes_by_file={str(tmp_path / "win.cpp"): [(1, "QWidget", "<", None, "")]}
    )

    reg = ComponentRegistry()
    reg.register_technology_plugin(BoostPlugin())
    reg.register_technology_plugin(CodejockPlugin())
    reg.register_technology_plugin(_CustomQtSamplePlugin())

    for plug in reg.active_technology_plugins(cfg):
        plug.analyze(ctx, cons)

    assert any(f.rule_id == "DEP-QT-SAMPLE" for f in ctx.result.findings)
    assert any(s.component_id == "plugin.qt_sample" and s.detected for s in ctx.result.component_sections)
