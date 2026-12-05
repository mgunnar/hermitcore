"""Isolated Boost technology plugin: component discovery, version verification, and migration guidance."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import BoostComponentUsage, ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition
from hermitcore.util.encoding import read_text_safely

_BOOST_VERSION_NUM_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+BOOST_VERSION[ \t]+(\d+)", re.MULTILINE)
_BOOST_LIB_NAME_RE = re.compile(
    r"^(?:lib)?boost_([a-z0-9_]+?)(?:-(vc\d+|mgw\d+|gcc\d+))?(?:-mt)?(?:-[sgyd]+)?(?:-(\d+_\d+(?:_\d+)?))?\.lib$",
    re.IGNORECASE,
)

BOOST_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="DEP-BOOST-SIGNALS",
        title="Boost.Signals (v1) Removed in Modern Boost Releases",
        description="Original Boost.Signals was removed in Boost 1.69 and must migrate to Boost.Signals2.",
        category="third_party_boost",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cpp", ".h", ".hpp"),
        detection_method="plugin",
        pattern=None,
        message="Boost.Signals v1 usage detected.",
        investigation_guidance="Migrate from Boost.Signals v1 to header-only Boost.Signals2.",
        false_positives="Conditional legacy branches no longer compiled.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="DEP-BOOST-FILESYSTEM",
        title="Boost.Filesystem v2 Breaking API Changes",
        description="Boost 1.42 defaulted to Filesystem v2 (removed in Boost 1.50+); requires API adaptation.",
        category="third_party_boost",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cpp", ".h", ".hpp"),
        detection_method="plugin",
        pattern=None,
        message="Boost.Filesystem usage detected.",
        investigation_guidance="Audit v2 APIs (leaf/branch_path/complete/native_file_string) before upgrading Boost or adopting std::filesystem.",
        false_positives="Code already using Boost.Filesystem v3 APIs.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="DEP-BOOST-ASIO",
        title="Boost.Asio Legacy API Compatibility Risk",
        description="Boost.Asio underwent major API changes between Boost 1.42 and modern releases (io_service -> io_context).",
        category="third_party_boost",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".cpp", ".h", ".hpp"),
        detection_method="plugin",
        pattern=None,
        message="Boost.Asio usage detected.",
        investigation_guidance="Plan API adaptation when upgrading Boost and verify _WIN32_WINNT definitions.",
        false_positives="Conditional legacy branches no longer compiled.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="DEP-BOOST-SERIALIZATION",
        title="Boost.Serialization Archive Compatibility Risk",
        description="Persisted Boost.Serialization binary/text/XML archives require backward-compatibility validation across Boost and x64 upgrades.",
        category="third_party_boost",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".cpp", ".h", ".hpp"),
        detection_method="plugin",
        pattern=None,
        message="Boost.Serialization usage detected.",
        investigation_guidance="Test reading existing persisted archives across target Boost version and 32/64-bit builds.",
        false_positives="Transient in-memory serialization only.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="DEP-BOOST-TOOLSET-LIB",
        title="Explicit Boost Binary Library Coupled to Legacy Compiler Toolset Tag",
        description="Project explicitly references Boost .lib filename coupled to a legacy MSVC toolset tag (e.g. vc80).",
        category="third_party_boost",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".vcproj", ".vcxproj", ".cpp", ".h"),
        detection_method="plugin",
        pattern=None,
        message="Explicit Boost .lib reference coupled to legacy compiler toolset tag.",
        investigation_guidance="Rebuild required Boost compiled libraries for the target toolset (Win32 and x64) and remove hardcoded legacy vc80 lib filenames.",
        false_positives="None when migrating compiler toolset.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="DEP-BOOST-MULTI-VERSION",
        title="Multiple Boost Versions Coexisting in Audited Roots",
        description="Distinct boost/version.hpp headers declare different BOOST_VERSION values in the audited roots.",
        category="third_party_boost",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".hpp",),
        detection_method="plugin",
        pattern=None,
        message="Multiple Boost versions detected across audited roots.",
        investigation_guidance="Standardize all projects onto a single verified Boost distribution per migration phase.",
        false_positives="Unused archived Boost folder not referenced in any include path.",
        validation_status="validated",
    ),
)


def load_boost_knowledge() -> dict[str, dict[str, Any]]:
    """Load offline Boost component knowledge embedded with this plugin."""
    pkg = resources.files("hermitcore.plugins.boost")
    raw = json.loads((pkg / "knowledge.json").read_text(encoding="utf-8"))
    comps = raw.get("boost_components", {})
    return comps if isinstance(comps, dict) else {}


def _decode_boost_version_int(ver_int: int) -> str:
    major = ver_int // 100000
    minor = (ver_int // 100) % 1000
    patch = ver_int % 100
    return f"{major}.{minor}.{patch}"


def _classify_boost_header(inc_norm: str, kb_boost: dict[str, dict[str, Any]]) -> str:
    for comp_name, meta in kb_boost.items():
        prefixes = meta.get("header_prefixes", [])
        if isinstance(prefixes, list):
            for pref in prefixes:
                if inc_norm == str(pref) or inc_norm.startswith(str(pref)):
                    return comp_name
    rest = inc_norm[len("boost/") :]
    first = rest.split("/", 1)[0]
    return Path(first).stem or "core"


class BoostPlugin:
    """Technology plugin encapsulating all Boost detection, version checks, and recommendations."""

    component_id = "boost"
    display_name = "Boost C++ Libraries"
    supported_languages = ("cpp",)

    def get_rules(self) -> list[RuleDefinition]:
        return list(BOOST_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        result = context.result
        config = context.config
        artifacts: LexicalScanArtifacts = context.shared_artifacts.get(
            "c_family_lexical", LexicalScanArtifacts()
        )
        kb_boost = load_boost_knowledge()
        plugin_cfg = context.plugin_settings("boost")
        informed_version = str(plugin_cfg.get("informed_version", config.informed_boost_version))

        context.rebuild_indexes()
        max_bytes = int(config.max_file_size_mb * 1024 * 1024)

        # 1. Inspect boost/version.hpp files in audited roots
        detected_versions: set[str] = set()
        version_evidences: list[EvidenceItem] = []
        for df in result.discovered_files:
            norm_rel = df.path.replace("\\", "/").lower()
            if norm_rel.endswith("boost/version.hpp"):
                try:
                    dec = read_text_safely(
                        Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding
                    )
                    m = _BOOST_VERSION_NUM_RE.search(dec.text)
                    if m:
                        v_str = _decode_boost_version_int(int(m.group(1)))
                        detected_versions.add(v_str)
                        line_no = dec.text.count("\n", 0, m.start()) + 1
                        version_evidences.append(
                            EvidenceItem(path=df.path, line_start=line_no, snippet=m.group(0).strip())
                        )
                except Exception:
                    pass

        # 2. Scan #include <boost/...> across analyzed files (keyed by project.id)
        comp_headers: dict[str, set[str]] = {}
        comp_files: dict[str, set[str]] = {}
        comp_proj_ids: dict[str, set[str]] = {}
        comp_evidences: dict[str, list[EvidenceItem]] = {}

        for fpath, inc_list in artifacts.includes_by_file.items():
            owning = context.projects_for_file(fpath)
            for line_no, raw_inc, _delim, _resolved, guard in inc_list:
                inc_norm = raw_inc.replace("\\", "/").strip()
                if not inc_norm.lower().startswith("boost/"):
                    continue
                comp = _classify_boost_header(inc_norm.lower(), kb_boost)
                comp_headers.setdefault(comp, set()).add(inc_norm)
                comp_files.setdefault(comp, set()).add(fpath)
                for op in owning:
                    comp_proj_ids.setdefault(comp, set()).add(op.id)
                evs = comp_evidences.setdefault(comp, [])
                if len(evs) < 40:
                    evs.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=line_no,
                            line_end=line_no,
                            snippet=f"#include <{inc_norm}>",
                            context=guard,
                        )
                    )

        # 3. Scan linked Boost libraries (AdditionalDependencies + #pragma comment(lib))
        comp_libs: dict[str, set[str]] = {}
        legacy_toolset_ev: list[EvidenceItem] = []
        legacy_toolset_pids: set[str] = set()
        lib_versions_seen: set[str] = set()

        for proj in result.projects:
            for dep in proj.link_dependencies:
                dep_name = Path(dep.replace("\\", "/")).name
                m = _BOOST_LIB_NAME_RE.match(dep_name)
                if not m:
                    continue
                raw_comp, toolset_tag, ver_tag = m.groups()
                comp_key = "serialization" if "serialization" in raw_comp.lower() else raw_comp.lower()
                comp_libs.setdefault(comp_key, set()).add(dep_name)
                comp_proj_ids.setdefault(comp_key, set()).add(proj.id)
                if ver_tag:
                    lib_versions_seen.add(ver_tag.replace("_", "."))
                if toolset_tag and toolset_tag.lower() != "vc143":
                    legacy_toolset_pids.add(proj.id)
                    legacy_toolset_ev.append(
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"Project '{proj.name}' links Boost library '{dep_name}' (toolset={toolset_tag})",
                            property_name="AdditionalDependencies/#pragma",
                        )
                    )

        any_boost_used = bool(comp_headers or comp_libs)
        if not any_boost_used and not detected_versions:
            result.boost_version_status = "not_detected"
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.boost",
                    dimension="technology_plugin",
                    display_name=self.display_name,
                    summary="Nenhum uso de Boost foi detectado nos arquivos e dependências analisados.",
                    detected=False,
                    metrics={"components_detected": 0},
                )
            )
            return

        if len(detected_versions) > 1:
            result.boost_version_status = "multiple_versions_coexisting"
            result.boost_detected_versions = sorted(detected_versions)
        elif len(detected_versions) == 1:
            result.boost_version_status = "verified_locally"
            result.boost_detected_versions = sorted(detected_versions)
        elif lib_versions_seen:
            result.boost_version_status = "inferred_from_lib_names"
            result.boost_detected_versions = sorted(lib_versions_seen)
        else:
            result.boost_version_status = "informed_unverified"
            result.boost_detected_versions = []

        result.boost_components = []
        all_comps = sorted(set(comp_headers.keys()) | set(comp_libs.keys()))
        for comp in all_comps:
            kb_entry = kb_boost.get(comp, {})
            direct_pids = sorted(comp_proj_ids.get(comp, set()))
            direct_projs = [context.project_by_id[pid] for pid in direct_pids if pid in context.project_by_id]
            direct_names = sorted({p.name for p in direct_projs})
            trans_p: set[str] = set()
            for p_obj in direct_projs:
                imp = result.impact_by_node.get(p_obj.id)
                if imp:
                    trans_p.update(imp.direct_consumers)
                    trans_p.update(imp.transitive_consumers)
            trans_only = sorted(trans_p - set(direct_names))

            usage = BoostComponentUsage(
                component=comp,
                headers_detected=sorted(comp_headers.get(comp, set())),
                linkage_model=str(kb_entry.get("linkage", "unknown_check_headers")),
                linked_libraries=sorted(comp_libs.get(comp, set())),
                direct_projects=direct_names,
                transitive_projects=trans_only,
                files_using=sorted(comp_files.get(comp, set())),
                std_equivalent_candidate=str(kb_entry.get("std_equivalent", "Evaluate case by case")),
                recommended_strategy=str(
                    kb_entry.get("default_strategy", "2_update_boost_after_local_validation")
                ),
                migration_risks=(
                    "Boost 1.42 config headers predate VS2022 (_MSC_VER >= 1930); "
                    "compiled libs require target toolset rebuild."
                ),
                legacy_api_notes=str(
                    kb_entry.get(
                        "legacy_1_42_notes",
                        "Component not in detailed heuristic overrides; verify headers against target Boost release.",
                    )
                ),
                confidence="High",
            )
            result.boost_components.append(usage)

            if comp in ("signals", "filesystem", "asio", "serialization"):
                rule_id = f"DEP-BOOST-{comp.upper()}"
                sev = "High" if comp in ("signals", "filesystem") else "Medium"
                sols = context.solutions_for_projects(direct_projs)
                evs = comp_evidences.get(comp) or [
                    EvidenceItem(path=direct_projs[0].path, line_start=1, snippet=f"Links boost::{comp}")
                    for _ in range(1 if direct_projs else 0)
                ]
                consolidator.add_finding(
                    Finding(
                        finding_id="F-BST-TMP",
                        rule_id=rule_id,
                        title=f"Boost Component With Known 1.42 -> Modern Breaking Changes: boost::{comp}",
                        description=(
                            f"Component 'boost::{comp}' is used in {len(usage.files_using)} file(s) across "
                            f"{len(direct_names)} direct project(s) ({len(trans_only)} downstream consumer(s)). "
                            f"{usage.legacy_api_notes}"
                        ),
                        category="third_party_boost",
                        severity=sev,
                        confidence="High",
                        status="Confirmed",
                        evidence=evs,
                        affected_projects=direct_names,
                        affected_project_ids=direct_pids,
                        affected_solutions=sols,
                        impact=usage.legacy_api_notes,
                        recommendation=f"Strategy '{usage.recommended_strategy}': {usage.legacy_api_notes}",
                        false_positive_notes="Conditional legacy branches no longer compiled.",
                        effort_estimate=estimate_rule_effort(
                            max(1, len(usage.files_using)), len(trans_only), sev, "High"
                        ),
                        origin_component="plugin.boost",
                        origin_dimension="technology_plugin",
                        evidence_nature="observed_fact",
                        limitations="Static include/linker inspection; runtime ABI and template instantiation require build validation.",
                    )
                )

        if legacy_toolset_ev:
            lt_projs = [context.project_by_id[pid] for pid in sorted(legacy_toolset_pids) if pid in context.project_by_id]
            consolidator.add_finding(
                Finding(
                    finding_id="F-BST-TMP",
                    rule_id="DEP-BOOST-TOOLSET-LIB",
                    title="Explicit Boost Binary Library Coupled to Legacy Compiler Toolset Tag (e.g. vc80)",
                    description=(
                        "Projects explicitly reference Boost .lib filenames encoding a legacy MSVC toolset "
                        f"(e.g. vc80) or version tag ({len(legacy_toolset_ev)} reference(s))."
                    ),
                    category="third_party_boost",
                    severity="High",
                    confidence="High",
                    status="Confirmed",
                    evidence=legacy_toolset_ev,
                    affected_projects=sorted({p.name for p in lt_projs}),
                    affected_project_ids=sorted(legacy_toolset_pids),
                    affected_solutions=context.solutions_for_projects(lt_projs),
                    impact="Linker fails under VS2022 (toolset v143) unless Boost is updated/rebuilt for v143 and hardcoded vc80 lib names are updated.",
                    recommendation="Rebuild or update required Boost compiled libraries with MSVC v143 (Win32 and x64) and rely on consistent Boost lib directories/autolink.",
                    false_positive_notes="None when migrating to VS2022 v143.",
                    effort_estimate=estimate_rule_effort(len(legacy_toolset_ev), len(lt_projs), "High", "High"),
                    origin_component="plugin.boost",
                    origin_dimension="technology_plugin",
                    evidence_nature="observed_fact",
                )
            )

        if len(detected_versions) > 1:
            consolidator.add_finding(
                Finding(
                    finding_id="F-BST-TMP",
                    rule_id="DEP-BOOST-MULTI-VERSION",
                    title=f"Multiple Boost Versions Coexisting in Audited Roots: {', '.join(sorted(detected_versions))}",
                    description="Different boost/version.hpp headers declare distinct BOOST_VERSION values.",
                    category="third_party_boost",
                    severity="High",
                    confidence="High",
                    status="Confirmed",
                    evidence=version_evidences,
                    impact="Mixing headers and libraries from multiple Boost releases causes ODR violations and ABI crashes.",
                    recommendation="Standardize all projects onto a single verified Boost distribution per migration phase.",
                    false_positive_notes="Unused archived Boost folder that is not in any include path.",
                    origin_component="plugin.boost",
                    origin_dimension="technology_plugin",
                    evidence_nature="observed_fact",
                )
            )

        comp_rows = [
            [
                f"boost::{bc.component}",
                bc.linkage_model,
                str(len(bc.direct_projects)),
                str(len(bc.transitive_projects)),
                bc.recommended_strategy,
            ]
            for bc in result.boost_components
        ]
        undetermined: list[str] = []
        if result.boost_version_status == "informed_unverified":
            undetermined.append(
                f"Versão do Boost ({informed_version} informada) não verificada em disco (boost/version.hpp fora das raízes autorizadas)."
            )

        consolidator.add_section(
            ComponentSection(
                component_id="plugin.boost",
                dimension="technology_plugin",
                display_name=self.display_name,
                summary=(
                    f"Detectados {len(result.boost_components)} componente(s) Boost; "
                    f"status de versão: `{result.boost_version_status}` "
                    f"({', '.join(result.boost_detected_versions) or f'informada {informed_version}'})."
                ),
                detected=True,
                metrics={
                    "components_detected": len(result.boost_components),
                    "version_status": result.boost_version_status,
                    "detected_versions": result.boost_detected_versions,
                    "informed_version": informed_version,
                },
                tables=[
                    {
                        "title": "Componentes Boost Detectados",
                        "headers": ["Componente", "Ligação", "Proj. Diretos", "Proj. Transitivos", "Estratégia"],
                        "rows": comp_rows,
                    }
                ],
                observed_facts=[
                    f"Componentes compilados com impacto direto de rebuild: {', '.join(bc.component for bc in result.boost_components if 'compiled' in bc.linkage_model) or 'nenhum'}.",
                    f"Bibliotecas Boost vinculadas explicitamente: {sum(len(bc.linked_libraries) for bc in result.boost_components)}.",
                ],
                recommendations=[
                    "Avaliar cada componente Boost individualmente (evitar substituição monolítica sem validação de ABI/semântica).",
                    "Recompilar bibliotecas compiladas para o toolset alvo (Win32 e x64) e migrar Boost.Signals v1 / Filesystem v2.",
                ],
                limitations=[
                    "Detecção baseada em diretivas `#include <boost/...>`, nomes de `.lib` e `boost/version.hpp` acessíveis nas raízes autorizadas.",
                ],
                undetermined_items=undetermined,
            )
        )
