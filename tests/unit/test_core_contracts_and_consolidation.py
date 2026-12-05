"""Tests for Core contracts, ComponentRegistry, AuditConsolidator, and stable project-ID identity."""

from __future__ import annotations

import logging
from pathlib import Path

from hermitcore.config import AuditConfig, RuleOverride
from hermitcore.core import (
    AnalysisContext,
    AuditConsolidator,
    ComponentRegistry,
)
from hermitcore.models.audit import AuditMetadata, AuditResult, ComponentSection, CoverageStats
from hermitcore.models.dependency import DependencyEdge
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project, ProjectFileEntry, SolutionUsageContext
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.rules import RuleDefinition, load_catalog


def _make_empty_result(tmp_path: Path) -> AuditResult:
    return AuditResult(
        metadata=AuditMetadata(
            audit_id="audit_test",
            tool_name="hermitcore",
            tool_version="0.1.0",
            started_at_local="2026-01-01T00:00:00",
            completed_at_local="2026-01-01T00:00:01",
            duration_seconds=1.0,
            root_path=str(tmp_path),
            output_dir=str(tmp_path / "out"),
        ),
        coverage=CoverageStats(),
    )


class _DummyPlugin:
    component_id = "dummy_tech"
    display_name = "Dummy Tech Plugin"
    supported_languages = ("cpp",)

    def get_rules(self) -> list[RuleDefinition]:
        return [
            RuleDefinition(
                rule_id="PLUG-DUMMY-01",
                title="Dummy Finding",
                description="Synthetic plugin rule",
                category="third_party_dummy",
                default_severity="Medium",
                default_confidence="High",
                applicable_extensions=(".cpp",),
                detection_method="structural",
                pattern=None,
                message="Dummy detected",
                investigation_guidance="Review dummy usage.",
                false_positives="None",
                validation_status="validated",
            )
        ]

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="technology_plugin",
                display_name=self.display_name,
                summary="Dummy plugin analyzed context",
            )
        )


def test_consolidator_deduplicates_findings_edges_and_applies_overrides(tmp_path: Path) -> None:
    cfg = AuditConfig(
        rule_overrides={
            "PLUG-DUMMY-01": RuleOverride(enabled=True, severity_override="Critical", justification="Escalated"),
            "DISABLED-RULE": RuleOverride(enabled=False, justification="Suppressed by user"),
        }
    )
    catalog = load_catalog(cfg)
    result = _make_empty_result(tmp_path)
    consolidator = AuditConsolidator(result=result, catalog=catalog, config=cfg)
    plugin = _DummyPlugin()
    consolidator.register_rules(plugin.get_rules())

    # Disabled rule is dropped
    dropped = consolidator.add_finding(
        Finding(
            finding_id="F-SKIP",
            rule_id="DISABLED-RULE",
            title="Should drop",
            description="Ignored",
            category="test",
            severity="High",
            confidence="High",
            status="Confirmed",
            evidence=[EvidenceItem(path="a.cpp", line_start=1, snippet="x")],
        )
    )
    assert dropped is None
    assert len(result.findings) == 0

    # Two components report the same (rule_id, project_id) -> merged into ONE finding with combined evidence & origins
    f1 = Finding(
        finding_id="F-1",
        rule_id="PLUG-DUMMY-01",
        title="Dummy Finding",
        description="First evidence",
        category="third_party_dummy",
        severity="Medium",
        confidence="Medium",
        status="Suspected",
        evidence=[EvidenceItem(path="a.cpp", line_start=10, snippet="include dummy")],
        affected_projects=["App"],
        affected_project_ids=["proj_App_111"],
        affected_solutions=["SolA"],
        origin_component="language.cpp",
        origin_dimension="language",
    )
    f2 = Finding(
        finding_id="F-2",
        rule_id="PLUG-DUMMY-01",
        title="Dummy Finding",
        description="Second evidence",
        category="third_party_dummy",
        severity="Medium",
        confidence="High",
        status="Confirmed",
        evidence=[
            EvidenceItem(path="a.cpp", line_start=10, snippet="include dummy"),  # duplicate evidence
            EvidenceItem(path="App.vcproj", line_start=25, snippet="dummy.lib"),
        ],
        affected_projects=["App"],
        affected_project_ids=["proj_App_111"],
        affected_solutions=["SolB"],
        origin_component="plugin.dummy_tech",
        origin_dimension="technology_plugin",
    )
    consolidator.add_finding(f1)
    merged = consolidator.add_finding(f2)
    assert merged is not None
    assert len(result.findings) == 1
    assert merged.severity == "Critical"  # user override applied!
    assert merged.confidence == "High"  # upgraded to strongest
    assert merged.status == "Confirmed"
    assert len(merged.evidence) == 2  # duplicate evidence dropped
    assert merged.affected_solutions == ["SolA", "SolB"]
    assert "language.cpp" in merged.origin_component and "plugin.dummy_tech" in merged.origin_component

    # Edge deduplication
    consolidator.add_edge(
        DependencyEdge(
            edge_id="E-1",
            source_id="proj_A",
            target_id="proj_B",
            edge_type="include",
            evidence_path="a.cpp",
            confidence="medium",
            origin_component="language.cpp",
            origin_dimension="language",
        )
    )
    consolidator.add_edge(
        DependencyEdge(
            edge_id="E-2",
            source_id="proj_A",
            target_id="proj_B",
            edge_type="include",
            evidence_path="a2.cpp",
            confidence="high",
            origin_component="plugin.dummy_tech",
            origin_dimension="technology_plugin",
        )
    )
    assert len(result.dependency_edges) == 1
    assert result.dependency_edges[0].confidence == "high"
    assert "plugin.dummy_tech" in result.dependency_edges[0].origin_component

    consolidator.finalize()
    assert result.findings[0].finding_id == "F-0001"
    assert result.dependency_edges[0].edge_id == "E-00001"


def test_registry_plugin_filtering_and_context_homonymous_projects(tmp_path: Path) -> None:
    reg = ComponentRegistry()
    reg.register_technology_plugin(_DummyPlugin())
    assert len(reg.active_technology_plugins(AuditConfig())) == 1
    assert len(reg.active_technology_plugins(AuditConfig(disabled_plugins=["dummy_tech"]))) == 0
    assert len(reg.active_technology_plugins(AuditConfig(enabled_plugins=["other"]))) == 0
    assert len(reg.active_technology_plugins(AuditConfig(enabled_plugins=["dummy_tech"]))) == 1

    # Context keeps two distinct projects with identical Name separate by project.id
    f_a = tmp_path / "dir_a" / "main.cpp"
    f_b = tmp_path / "dir_b" / "main.cpp"
    p_a = Project(
        id="proj_Common_aaa",
        path=str(tmp_path / "dir_a" / "Common.vcproj"),
        canonical_path=str(tmp_path / "dir_a" / "Common.vcproj").lower(),
        name="Common",
        source_files=[ProjectFileEntry(raw_path="main.cpp", resolved_path=str(f_a), exists_on_disk=True)],
        solutions_using_it=[SolutionUsageContext("s1", "S1.sln", "SolOne")],
    )
    p_b = Project(
        id="proj_Common_bbb",
        path=str(tmp_path / "dir_b" / "Common.vcproj"),
        canonical_path=str(tmp_path / "dir_b" / "Common.vcproj").lower(),
        name="Common",
        source_files=[ProjectFileEntry(raw_path="main.cpp", resolved_path=str(f_b), exists_on_disk=True)],
        solutions_using_it=[SolutionUsageContext("s2", "S2.sln", "SolTwo")],
    )
    res = _make_empty_result(tmp_path)
    res.projects = [p_a, p_b]
    ctx = AnalysisContext(
        root=tmp_path,
        authorized_roots=[tmp_path],
        config=AuditConfig(),
        catalog=load_catalog(),
        result=res,
        logger=logging.getLogger("test"),
    )
    ctx.rebuild_indexes()
    assert [p.id for p in ctx.projects_for_file(f_a)] == ["proj_Common_aaa"]
    assert [p.id for p in ctx.projects_for_file(f_b)] == ["proj_Common_bbb"]
    assert ctx.solutions_for_projects(ctx.projects_for_file(f_a)) == ["SolOne"]
    assert ctx.solutions_for_projects(ctx.projects_for_file(f_b)) == ["SolTwo"]


def test_homonymous_projects_do_not_collide_in_pipeline(tmp_path: Path) -> None:
    """Two distinct projects named 'CoreLib' in different folders must preserve separate findings & solutions."""
    root = tmp_path / "repo"
    out = tmp_path / "out"
    (root / "sub_a").mkdir(parents=True)
    (root / "sub_b").mkdir(parents=True)

    (root / "sub_a" / "a.cpp").write_text("void fa() { std::auto_ptr<int> p(new int(1)); }\n", encoding="utf-8")
    (root / "sub_b" / "b.cpp").write_text("void fb() { std::auto_ptr<int> q(new int(2)); }\n", encoding="utf-8")

    vcproj_tpl = """<?xml version="1.0" encoding="utf-8"?>
<VisualStudioProject ProjectType="Visual C++" Version="8.00" Name="CoreLib" ProjectGUID="{guid}">
  <Platforms><Platform Name="Win32"/></Platforms>
  <Configurations><Configuration Name="Release|Win32" ConfigurationType="4" CharacterSet="1"><Tool Name="VCCLCompilerTool" RuntimeLibrary="2"/></Configuration></Configurations>
  <Files><File RelativePath=".\\{src}"/></Files>
</VisualStudioProject>
"""
    g1 = "{11111111-1111-1111-1111-111111111111}"
    g2 = "{22222222-2222-2222-2222-222222222222}"
    (root / "sub_a" / "CoreLib.vcproj").write_text(vcproj_tpl.format(guid=g1, src="a.cpp"), encoding="utf-8")
    (root / "sub_b" / "CoreLib.vcproj").write_text(vcproj_tpl.format(guid=g2, src="b.cpp"), encoding="utf-8")

    (root / "SolA.sln").write_text(
        "Microsoft Visual Studio Solution File, Format Version 9.00\n"
        f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "CoreLib", "sub_a\\CoreLib.vcproj", "{g1}"\nEndProject\n',
        encoding="utf-8",
    )
    (root / "SolB.sln").write_text(
        "Microsoft Visual Studio Solution File, Format Version 9.00\n"
        f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "CoreLib", "sub_b\\CoreLib.vcproj", "{g2}"\nEndProject\n',
        encoding="utf-8",
    )

    result, _ = run_audit_pipeline(root=root, output_parent=out, config=AuditConfig(), quiet=True)
    auto_ptr_findings = [f for f in result.findings if f.rule_id == "CPP-AUTO-PTR"]
    assert len(auto_ptr_findings) == 2
    sol_sets = {tuple(f.affected_solutions) for f in auto_ptr_findings}
    assert sol_sets == {("SolA",), ("SolB",)}
    pid_sets = {tuple(f.affected_project_ids) for f in auto_ptr_findings}
    assert len(pid_sets) == 2
