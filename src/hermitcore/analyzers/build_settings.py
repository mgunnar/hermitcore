"""Project and cross-solution build configuration consistency analyzer."""

from __future__ import annotations

import re

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project
from hermitcore.rules import LoadedCatalog
from hermitcore.util.safe_paths import canonical_key

_DRIVE_OR_UNC_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\)")


def _crt_family(rt: str) -> str:
    if "/MT" in rt:
        return "static_crt"
    if "/MD" in rt:
        return "dynamic_crt"
    return "unknown"


def run_build_settings_analysis(
    catalog: LoadedCatalog,
    result: AuditResult,
    consolidator: AuditConsolidator | None = None,
) -> None:
    """Audit per-project and cross-solution build settings (Win32-only, toolsets, CRT, MFC, paths, IntDir)."""
    proj_by_id: dict[str, Project] = {p.id: p for p in result.projects}
    proj_id_by_name: dict[str, list[str]] = {}
    for p in result.projects:
        proj_id_by_name.setdefault(p.name, []).append(p.id)
    int_dir_owners: dict[str, list[tuple[Project, str]]] = {}

    def _emit_finding(finding: Finding, pids: list[str] | None = None) -> None:
        finding.origin_component = "build.visual_studio"
        finding.origin_dimension = "build_system"
        if pids:
            finding.affected_project_ids = sorted(set(pids))
        if not finding.affected_project_ids and finding.affected_projects:
            resolved_ids = [
                pid for pname in finding.affected_projects for pid in proj_id_by_name.get(pname, [])
            ]
            if resolved_ids:
                finding.affected_project_ids = sorted(set(resolved_ids))
        if consolidator is not None:
            consolidator.add_finding(finding)
        else:
            result.findings.append(finding)

    for proj in result.projects:
        if proj.parse_status in ("failed", "unsupported"):
            continue
        if proj.project_format not in ("vcproj", "vcxproj"):
            continue

        sols = sorted({u.solution_name for u in proj.solutions_using_it})
        imp = result.impact_by_node.get(proj.id)
        consumers_cnt = (
            len(imp.direct_consumers) + len(imp.transitive_consumers) if imp else 0
        )

        # 1. BUILD-WIN32-ONLY
        plats_l = {p.lower() for p in proj.platforms}
        if catalog.is_enabled("BUILD-WIN32-ONLY") and ("win32" in plats_l or "x86" in plats_l) and not (
            plats_l & {"x64", "amd64"}
        ):
            rule = catalog.get_rule("BUILD-WIN32-ONLY")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"{rule.title}: {proj.name}",
                    description=f"Project '{proj.name}' only declares platforms {proj.platforms} without x64.",
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence=rule.default_confidence,
                    status="Confirmed",
                    evidence=[
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"Platforms={proj.platforms}",
                            property_name="Platforms",
                        )
                    ],
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    affected_configurations=list(proj.declared_configurations),
                    impact="Requires adding x64 project/solution configurations in Phase 5.",
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                    effort_estimate=estimate_rule_effort(1, consumers_cnt, rule.effective_severity, "High"),
                )
            )

        # 2. BUILD-LEGACY-TOOLSET
        if catalog.is_enabled("BUILD-LEGACY-TOOLSET") and (
            proj.project_format == "vcproj" or ("v143" not in proj.toolset.lower() and proj.toolset != "unknown")
        ):
            rule = catalog.get_rule("BUILD-LEGACY-TOOLSET")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"{rule.title}: {proj.name} ({proj.toolset})",
                    description=f"Project '{proj.name}' uses format '{proj.project_format}' with toolset '{proj.toolset}'.",
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence=rule.default_confidence,
                    status="Confirmed",
                    evidence=[
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"Format={proj.project_format}, Version={proj.format_version}, Toolset={proj.toolset}",
                            property_name="Version/PlatformToolset",
                        )
                    ],
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    impact="Must be upgraded to MSBuild .vcxproj and toolset v143 in VS2022.",
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                    effort_estimate=estimate_rule_effort(1, consumers_cnt, rule.effective_severity, "High"),
                )
            )

        # 3. Per-configuration checks: Runtime, Charset, MFC, Absolute/Unresolved paths, Deprecated switches, IntDir
        crt_families_in_proj: set[str] = set()
        charsets_in_proj: set[str] = set()
        mfc_modes_in_proj: set[str] = set()
        abs_path_evs: list[EvidenceItem] = []
        unres_path_evs: list[EvidenceItem] = []
        dep_switch_evs: list[EvidenceItem] = []

        for cfg_name, cd in proj.configurations.items():
            cfg_line = int(cd.raw_properties.get("_line", "1"))
            fam = _crt_family(cd.runtime_library)
            if fam != "unknown":
                crt_families_in_proj.add(fam)

            # Debug/Release CRT mismatch inside a single configuration
            is_debug_cfg = "debug" in cd.configuration.lower()
            is_debug_crt = "Debug" in cd.runtime_library
            if catalog.is_enabled("BUILD-RUNTIME-MISMATCH") and cd.runtime_library != "unknown":
                if is_debug_cfg != is_debug_crt and ("release" in cd.configuration.lower() or is_debug_cfg):
                    rule = catalog.get_rule("BUILD-RUNTIME-MISMATCH")
                    assert rule is not None
                    _emit_finding(
                        Finding(
                            finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                            rule_id=rule.rule_id,
                            title=f"Debug/Release CRT Mismatch in {proj.name} [{cfg_name}]",
                            description=f"Configuration '{cfg_name}' uses RuntimeLibrary '{cd.runtime_library}'.",
                            category=rule.category,
                            severity=rule.effective_severity,
                            confidence="High",
                            status="Confirmed",
                            evidence=[
                                EvidenceItem(
                                    path=proj.path,
                                    line_start=cfg_line,
                                    snippet=f"Configuration={cfg_name}, RuntimeLibrary={cd.runtime_library}",
                                    property_name="RuntimeLibrary",
                                    context=cfg_name,
                                )
                            ],
                            affected_projects=[proj.name],
                            affected_solutions=sols,
                            affected_configurations=[cfg_name],
                            impact="Mixing Debug and Release CRTs causes heap corruption and linker errors (LNK2038).",
                            recommendation=rule.investigation_guidance,
                            false_positive_notes=rule.false_positives,
                        )
                    )

            if cd.character_set not in ("", "unknown"):
                charsets_in_proj.add(cd.character_set)
            if cd.use_of_mfc not in ("", "unknown", "StandardWindows", "false"):
                mfc_modes_in_proj.add(cd.use_of_mfc)

            for prop_label, rv_list in (
                ("AdditionalIncludeDirectories", cd.include_directories),
                ("AdditionalLibraryDirectories", cd.library_directories),
            ):
                for rv in rv_list:
                    # Check raw string before macro expansion so $(ProjectDir) isn't flagged as hardcoded absolute
                    if _DRIVE_OR_UNC_RE.match(rv.raw.strip()):
                        abs_path_evs.append(
                            EvidenceItem(
                                path=proj.path,
                                line_start=cfg_line,
                                snippet=rv.raw,
                                property_name=prop_label,
                                context=cfg_name,
                            )
                        )
                    if rv.status in ("unresolved_macro", "missing_on_disk", "external_unauthorized"):
                        unres_path_evs.append(
                            EvidenceItem(
                                path=proj.path,
                                line_start=cfg_line,
                                snippet=f"{rv.raw} ({rv.status})",
                                property_name=prop_label,
                                context=cfg_name,
                            )
                        )

            if cd.detect_64bit_portability_problems or "/gm" in cd.additional_compiler_options.lower():
                dep_switch_evs.append(
                    EvidenceItem(
                        path=proj.path,
                        line_start=cfg_line,
                        snippet=(
                            f"Detect64BitPortabilityProblems={cd.detect_64bit_portability_problems} "
                            f"AdditionalOptions={cd.additional_compiler_options}"
                        ).strip(),
                        property_name="VCCLCompilerTool",
                        context=cfg_name,
                    )
                )

            if cd.intermediate_directory and cd.intermediate_directory.resolved and not cd.intermediate_directory.unresolved_macros:
                int_key = canonical_key(cd.intermediate_directory.resolved)
                int_dir_owners.setdefault(int_key, []).append((proj, cfg_name))

            # _USE_32BIT_TIME_T in PreprocessorDefinitions
            if catalog.is_enabled("X64-TIME-T-32BIT") and "_USE_32BIT_TIME_T" in cd.preprocessor_definitions:
                t_rule = catalog.get_rule("X64-TIME-T-32BIT")
                assert t_rule is not None
                _emit_finding(
                    Finding(
                        finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                        rule_id=t_rule.rule_id,
                        title=f"{t_rule.title} in {proj.name} [{cfg_name}]",
                        description=t_rule.message,
                        category=t_rule.category,
                        severity=t_rule.effective_severity,
                        confidence="High",
                        status="Confirmed",
                        evidence=[
                            EvidenceItem(
                                path=proj.path,
                                line_start=cfg_line,
                                snippet="PreprocessorDefinitions includes _USE_32BIT_TIME_T",
                                property_name="PreprocessorDefinitions",
                                context=cfg_name,
                            )
                        ],
                        affected_projects=[proj.name],
                        affected_solutions=sols,
                        affected_configurations=[cfg_name],
                        impact=t_rule.description,
                        recommendation=t_rule.investigation_guidance,
                        false_positive_notes=t_rule.false_positives,
                    )
                )

        if catalog.is_enabled("BUILD-RUNTIME-MISMATCH") and len(crt_families_in_proj) > 1:
            rule = catalog.get_rule("BUILD-RUNTIME-MISMATCH")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"Static (/MT) vs Dynamic (/MD) CRT Variance in {proj.name}",
                    description=f"Project '{proj.name}' mixes static and dynamic CRT across configurations: {proj.runtime_library}.",
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence="High",
                    status="Confirmed",
                    evidence=[
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"RuntimeLibrary={proj.runtime_library}",
                            property_name="RuntimeLibrary",
                        )
                    ],
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    impact="Consumers must match exact CRT linkage per configuration.",
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                )
            )

        if catalog.is_enabled("BUILD-CHARSET-INCONSISTENCY") and (
            "MBCS" in charsets_in_proj or len(charsets_in_proj) > 1
        ):
            rule = catalog.get_rule("BUILD-CHARSET-INCONSISTENCY")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"{rule.title}: {proj.name} ({proj.character_set})",
                    description=f"Project '{proj.name}' uses CharacterSet '{proj.character_set}'.",
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence="High",
                    status="Confirmed",
                    evidence=[
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"CharacterSet={proj.character_set}",
                            property_name="CharacterSet",
                        )
                    ],
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    impact="MBCS MFC projects require the optional VS2022 MFC MBCS workload component.",
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                )
            )

        if catalog.is_enabled("BUILD-MFC-MODE") and mfc_modes_in_proj:
            rule = catalog.get_rule("BUILD-MFC-MODE")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"{rule.title}: {proj.name} ({proj.use_of_mfc})",
                    description=f"Project '{proj.name}' depends on MFC ({proj.use_of_mfc}).",
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence="High",
                    status="Confirmed",
                    evidence=[
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"UseOfMFC={proj.use_of_mfc}",
                            property_name="UseOfMFC",
                        )
                    ],
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    impact=rule.description,
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                )
            )

        if catalog.is_enabled("BUILD-ABSOLUTE-PATH") and abs_path_evs:
            rule = catalog.get_rule("BUILD-ABSOLUTE-PATH")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"{rule.title}: {proj.name}",
                    description=f"Project '{proj.name}' contains {len(abs_path_evs)} hardcoded absolute directory path(s).",
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence="High",
                    status="Confirmed",
                    evidence=abs_path_evs,
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    impact="Breaks portability across developer and CI build machines.",
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                )
            )

        if catalog.is_enabled("BUILD-UNRESOLVED-PATH") and unres_path_evs:
            rule = catalog.get_rule("BUILD-UNRESOLVED-PATH")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"{rule.title}: {proj.name}",
                    description=f"Project '{proj.name}' has {len(unres_path_evs)} unresolved or missing include/library directory reference(s).",
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence="Medium",
                    status="NeedsReview",
                    evidence=unres_path_evs,
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    impact="Headers or libraries in unresolved directories cannot be verified statically.",
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                )
            )

        if catalog.is_enabled("BUILD-DEPRECATED-SWITCH") and dep_switch_evs:
            rule = catalog.get_rule("BUILD-DEPRECATED-SWITCH")
            assert rule is not None
            _emit_finding(
                Finding(
                    finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                    rule_id=rule.rule_id,
                    title=f"{rule.title}: {proj.name}",
                    description=rule.message,
                    category=rule.category,
                    severity=rule.effective_severity,
                    confidence="High",
                    status="Confirmed",
                    evidence=dep_switch_evs,
                    affected_projects=[proj.name],
                    affected_solutions=sols,
                    impact="Deprecated compiler flags trigger warnings or are ignored in VS2022.",
                    recommendation=rule.investigation_guidance,
                    false_positive_notes=rule.false_positives,
                )
            )

        # 4. Shared project configuration conflicts across multiple .sln files
        if catalog.is_enabled("BUILD-SHARED-PROJECT-CONFLICT") and len(proj.solutions_using_it) > 1:
            by_sol_cfg: dict[str, set[tuple[str, bool]]] = {}
            for u in proj.solutions_using_it:
                for scfg, mapping in u.config_mappings.items():
                    by_sol_cfg.setdefault(scfg, set()).add(
                        (str(mapping.get("active_cfg", "")), bool(mapping.get("build", False)))
                    )
            conflicts = {k: v for k, v in by_sol_cfg.items() if len(v) > 1}
            if conflicts:
                rule = catalog.get_rule("BUILD-SHARED-PROJECT-CONFLICT")
                assert rule is not None
                _emit_finding(
                    Finding(
                        finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                        rule_id=rule.rule_id,
                        title=f"{rule.title}: {proj.name}",
                        description=(
                            f"Shared project '{proj.name}' has conflicting configuration mappings across solutions "
                            f"for {sorted(conflicts.keys())}."
                        ),
                        category=rule.category,
                        severity=rule.effective_severity,
                        confidence="High",
                        status="Confirmed",
                        evidence=[
                            EvidenceItem(
                                path=u.solution_path,
                                line_start=1,
                                snippet=f"{u.solution_name}: {u.config_mappings}",
                                property_name="ProjectConfigurationPlatforms",
                            )
                            for u in proj.solutions_using_it
                        ],
                        affected_projects=[proj.name],
                        affected_solutions=sols,
                        impact="Modifying or migrating this shared project in one solution can break builds in other solutions.",
                        recommendation=rule.investigation_guidance,
                        false_positive_notes=rule.false_positives,
                    )
                )

    # 5. Cross-project CRT mismatch across direct project dependencies
    if catalog.is_enabled("BUILD-RUNTIME-MISMATCH"):
        rule = catalog.get_rule("BUILD-RUNTIME-MISMATCH")
        assert rule is not None
        seen_crt_pairs: set[tuple[str, str]] = set()
        for edge in result.dependency_edges:
            if edge.edge_type not in ("project_reference", "build_dependency", "link_library"):
                continue
            if not edge.target_id or (edge.source_id, edge.target_id) in seen_crt_pairs:
                continue
            src_p = proj_by_id.get(edge.source_id)
            tgt_p = proj_by_id.get(edge.target_id)
            if not src_p or not tgt_p:
                continue
            seen_crt_pairs.add((edge.source_id, edge.target_id))
            src_fams = {_crt_family(c.runtime_library) for c in src_p.configurations.values()} - {"unknown"}
            tgt_fams = {_crt_family(c.runtime_library) for c in tgt_p.configurations.values()} - {"unknown"}
            if len(src_fams) == 1 and len(tgt_fams) == 1 and src_fams != tgt_fams:
                _emit_finding(
                    Finding(
                        finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                        rule_id=rule.rule_id,
                        title=f"Cross-Project CRT Mismatch: {src_p.name} ({src_p.runtime_library}) -> {tgt_p.name} ({tgt_p.runtime_library})",
                        description=(
                            f"Consumer '{src_p.name}' uses {src_p.runtime_library} while dependency "
                            f"'{tgt_p.name}' uses {tgt_p.runtime_library}."
                        ),
                        category=rule.category,
                        severity="High",
                        confidence="High",
                        status="Confirmed",
                        evidence=[
                            EvidenceItem(path=src_p.path, line_start=1, snippet=f"RuntimeLibrary={src_p.runtime_library}"),
                            EvidenceItem(path=tgt_p.path, line_start=1, snippet=f"RuntimeLibrary={tgt_p.runtime_library}"),
                        ],
                        affected_projects=[src_p.name, tgt_p.name],
                        affected_solutions=sorted(
                            {u.solution_name for p in (src_p, tgt_p) for u in p.solutions_using_it}
                        ),
                        impact="LNK2005/LNK2038 linker conflicts or cross-CRT heap corruption.",
                        recommendation=rule.investigation_guidance,
                        false_positive_notes=rule.false_positives,
                    )
                )

    # 6. Shared IntermediateDirectory collisions across projects/configs
    if catalog.is_enabled("BUILD-SHARED-INTDIR"):
        rule = catalog.get_rule("BUILD-SHARED-INTDIR")
        assert rule is not None
        for int_key, owners in sorted(int_dir_owners.items()):
            if len(owners) > 1:
                owner_projs = sorted({p.name for p, _ in owners})
                _emit_finding(
                    Finding(
                        finding_id=f"F-BLD-{len(result.findings) + 1:04d}",
                        rule_id=rule.rule_id,
                        title=f"{rule.title}: {len(owners)} configurations share IntermediateDirectory",
                        description=(
                            f"IntermediateDirectory '{int_key}' is shared by: "
                            + ", ".join(f"{p.name}[{c}]" for p, c in owners[:8])
                        ),
                        category=rule.category,
                        severity=rule.effective_severity,
                        confidence="Medium",
                        status="Suspected",
                        evidence=[
                            EvidenceItem(
                                path=p.path,
                                line_start=1,
                                snippet=f"{p.name} [{c}] -> IntermediateDirectory",
                                property_name="IntermediateDirectory",
                            )
                            for p, c in owners[:6]
                        ],
                        affected_projects=owner_projs,
                        impact=rule.message,
                        recommendation=rule.investigation_guidance,
                        false_positive_notes=rule.false_positives,
                    )
                )
