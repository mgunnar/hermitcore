"""Isolated Codejock Xtreme ToolkitPro technology plugin."""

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
from hermitcore.models.audit import CodejockUsage, ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition
from hermitcore.util.encoding import read_text_safely

_CXTP_SYMBOL_RE = re.compile(r"\b(?:CXTP[A-Za-z0-9_]+|XTP[A-Z][A-Za-z0-9_]+)\b")
_XTP_HEADER_RE = re.compile(
    r"(?:xttoolkitpro|xtptoolkitpro|^xtp[a-z0-9_]*\.h$|commandbars/|dockingpane/|reportcontrol/|propertygrid/|skinframework/|ribbon/)",
    re.IGNORECASE,
)
TOOLKITPRO_LIB_RE = re.compile(
    r"^(?:toolkitpro|xtptoolkitpro)([0-9]{3,4})?(vc\d+)?[a-z]*\.(?:lib|dll)$",
    re.IGNORECASE,
)
_XTP_VER_MAJOR_RE = re.compile(r"#\s*define\s+_XTPLIB_VERSION_MAJOR\s+(\d+)")
_XTP_VER_MINOR_RE = re.compile(r"#\s*define\s+_XTPLIB_VERSION_MINOR\s+(\d+)")
_XTP_VER_REV_RE = re.compile(r"#\s*define\s+_XTPLIB_VERSION_REVISION\s+(\d+)")

CODEJOCK_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="DEP-CODEJOCK-TOOLKITPRO",
        title="Codejock Xtreme ToolkitPro Usage Requires Target Toolset/MFC/x64 Verification",
        description="Codejock Xtreme ToolkitPro UI components detected; compatibility with target MSVC toolset and x64 requires licensed source/package verification.",
        category="third_party_codejock",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cpp", ".h", ".rc", ".rc2", ".vcproj", ".vcxproj"),
        detection_method="plugin",
        pattern=None,
        message="Codejock Xtreme ToolkitPro usage detected; compatibility remains unverified until local package/source is inspected.",
        investigation_guidance="Locate internal Codejock installation/source package; verify v143 Win32/x64 build support matching MFC linkage and CharacterSet.",
        false_positives="Internal classes prefixed CXTP unrelated to Codejock.",
        validation_status="validated",
    ),
)


def load_codejock_knowledge() -> dict[str, dict[str, Any]]:
    """Load offline Codejock module catalog embedded with this plugin."""
    pkg = resources.files("hermitcore.plugins.codejock")
    raw = json.loads((pkg / "knowledge.json").read_text(encoding="utf-8"))
    mods = raw.get("codejock_modules", {})
    return mods if isinstance(mods, dict) else {}


class CodejockPlugin:
    """Technology plugin encapsulating all Codejock Xtreme ToolkitPro detection and analysis."""

    component_id = "codejock"
    display_name = "Codejock Xtreme ToolkitPro"
    supported_languages = ("cpp",)

    def get_rules(self) -> list[RuleDefinition]:
        return list(CODEJOCK_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        result = context.result
        config = context.config
        artifacts: LexicalScanArtifacts = context.shared_artifacts.get(
            "c_family_lexical", LexicalScanArtifacts()
        )
        kb_cj = load_codejock_knowledge()
        plugin_cfg = context.plugin_settings("codejock")
        informed_version = str(plugin_cfg.get("informed_version", config.informed_codejock_version))

        context.rebuild_indexes()
        cj = CodejockUsage(informed_version=informed_version)
        cj_headers: set[str] = set()
        cj_symbols: set[str] = set()
        cj_libs: set[str] = set()
        cj_files: set[str] = set()
        cj_proj_ids: set[str] = set()
        cj_modules: set[str] = set()
        cj_rc_files: set[str] = set()
        cj_evidences: list[EvidenceItem] = []

        max_bytes = int(config.max_file_size_mb * 1024 * 1024)

        # 1. Check local XTPVersion.h if accessible
        for df in result.discovered_files:
            if Path(df.path).name.lower() == "xtpversion.h":
                try:
                    dec = read_text_safely(
                        Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding
                    )
                    m1 = _XTP_VER_MAJOR_RE.search(dec.text)
                    m2 = _XTP_VER_MINOR_RE.search(dec.text)
                    m3 = _XTP_VER_REV_RE.search(dec.text)
                    if m1 and m2:
                        rev = m3.group(1) if m3 else "0"
                        cj.detected_version = f"{m1.group(1)}.{m2.group(1)}.{rev}"
                        cj.version_status = "verified_locally"
                except Exception:
                    pass

        # 2. Scan #includes for Codejock headers
        for fpath, inc_list in artifacts.includes_by_file.items():
            owning = context.projects_for_file(fpath)
            for line_no, raw_inc, _delim, _res, guard in inc_list:
                inc_norm = raw_inc.replace("\\", "/").strip()
                fname = Path(inc_norm).name
                if _XTP_HEADER_RE.search(inc_norm) or _XTP_HEADER_RE.search(fname):
                    cj_headers.add(inc_norm)
                    cj_files.add(fpath)
                    for op in owning:
                        cj_proj_ids.add(op.id)
                    if len(cj_evidences) < 40:
                        cj_evidences.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=line_no,
                                line_end=line_no,
                                snippet=f"#include <{inc_norm}>",
                                context=guard,
                            )
                        )
                    for mod_name, mod_meta in kb_cj.items():
                        pats = mod_meta.get("patterns", [])
                        if isinstance(pats, list) and any(
                            str(pt).lower() in inc_norm.lower() for pt in pats
                        ):
                            cj_modules.add(mod_name)

        # 3. Scan stripped C++ code for CXTP* / XTP* symbols
        for fpath, code_only in artifacts.sanitized_code_by_file.items():
            owning = context.projects_for_file(fpath)
            for m in _CXTP_SYMBOL_RE.finditer(code_only):
                sym = m.group(0)
                cj_symbols.add(sym)
                cj_files.add(fpath)
                for op in owning:
                    cj_proj_ids.add(op.id)
                if len(cj_evidences) < 40:
                    line_no = code_only.count("\n", 0, m.start()) + 1
                    cj_evidences.append(
                        EvidenceItem(path=fpath, line_start=line_no, line_end=line_no, snippet=sym)
                    )
                for mod_name, mod_meta in kb_cj.items():
                    pats = mod_meta.get("patterns", [])
                    if isinstance(pats, list) and any(str(pt) in sym for pt in pats):
                        cj_modules.add(mod_name)

        # 4. Scan linker dependencies & binaries for ToolkitPro*
        inferred_cj_ver_from_lib = ""
        bins_by_name = {b.name.lower(): b for b in result.binaries}
        for proj in result.projects:
            for dep in proj.link_dependencies:
                dname = Path(dep.replace("\\", "/")).name
                m = TOOLKITPRO_LIB_RE.match(dname)
                if m:
                    cj_libs.add(dname)
                    cj_proj_ids.add(proj.id)
                    ver_digits, _vc_tag = m.groups()
                    if ver_digits and not inferred_cj_ver_from_lib and len(ver_digits) == 4:
                        inferred_cj_ver_from_lib = f"{ver_digits[:2]}.{ver_digits[2]}.{ver_digits[3]}"
                    if dname.lower() in bins_by_name:
                        cj.library_architectures[dname] = bins_by_name[dname.lower()].architecture
                    if len(cj_evidences) < 40:
                        cj_evidences.append(
                            EvidenceItem(
                                path=proj.path,
                                line_start=1,
                                snippet=f"Links Codejock library '{dname}'",
                                property_name="AdditionalDependencies/#pragma",
                            )
                        )

        for b in result.binaries:
            if TOOLKITPRO_LIB_RE.match(b.name):
                cj_libs.add(b.name)
                cj.library_architectures[b.name] = b.architecture

        # 5. Scan .rc/.rc2 files for XTToolkitPro.rc / XTP*.rc
        for df in result.discovered_files:
            if df.extension in (".rc", ".rc2") and df.status != "skipped_too_large":
                try:
                    dec = read_text_safely(
                        Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding
                    )
                    if "xttoolkitpro" in dec.text.lower() or "xtp" in dec.text.lower():
                        if re.search(r"xtp\w*\.rc|xttoolkitpro\.rc", dec.text, re.IGNORECASE):
                            cj_rc_files.add(df.path)
                            for op in context.projects_for_file(df.path):
                                cj_proj_ids.add(op.id)
                except Exception:
                    pass

        if cj_headers or cj_symbols or cj_libs or cj_rc_files:
            cj.detected = True
            if cj.version_status != "verified_locally":
                if inferred_cj_ver_from_lib:
                    cj.detected_version = inferred_cj_ver_from_lib
                    cj.version_status = "inferred_from_lib_name"
                else:
                    cj.version_status = "informed_unverified"
            cj.modules_used = sorted(cj_modules)
            cj.headers_detected = sorted(cj_headers)
            cj.symbols_detected = sorted(cj_symbols)[:100]
            cj.linked_libraries = sorted(cj_libs)

            direct_pids = sorted(cj_proj_ids)
            direct_projs = [context.project_by_id[pid] for pid in direct_pids if pid in context.project_by_id]
            cj.direct_projects = sorted({p.name for p in direct_projs})
            cj.files_using = sorted(cj_files)
            cj.resource_files_referencing = sorted(cj_rc_files)

            trans_p: set[str] = set()
            mfc_modes: set[str] = set()
            for p_obj in direct_projs:
                if p_obj.use_of_mfc and p_obj.use_of_mfc != "unknown":
                    mfc_modes.add(p_obj.use_of_mfc)
                imp = result.impact_by_node.get(p_obj.id)
                if imp:
                    trans_p.update(imp.direct_consumers)
                    trans_p.update(imp.transitive_consumers)
            cj.transitive_projects = sorted(trans_p - set(cj.direct_projects))
            cj.solutions_affected = context.solutions_for_projects(direct_projs)
            cj.mfc_modes_in_consumers = sorted(mfc_modes)
            # Invariant: NEVER conclude incompatibility by age alone; keep 'unverified'
            cj.compatibility_status = "unverified"

            consolidator.add_finding(
                Finding(
                    finding_id="F-CJ-TMP",
                    rule_id="DEP-CODEJOCK-TOOLKITPRO",
                    title=(
                        f"Codejock Xtreme ToolkitPro Usage Requires VS2022/MFC/x64 Package Verification "
                        f"(Version: {cj.detected_version or cj.informed_version}, Status: {cj.version_status})"
                    ),
                    description=(
                        f"Codejock Xtreme ToolkitPro detected across {len(cj.direct_projects)} direct project(s) "
                        f"(modules: {', '.join(cj.modules_used) or 'Core'}; libs: {', '.join(cj.linked_libraries) or 'implicit autolink'}). "
                        "Compatibility with VS2022 (v143) and x64 is marked 'unverified' pending local package/source inspection."
                    ),
                    category="third_party_codejock",
                    severity="High",
                    confidence="High",
                    status="NeedsReview",
                    evidence=cj_evidences[:30],
                    affected_projects=cj.direct_projects,
                    affected_project_ids=direct_pids,
                    affected_solutions=cj.solutions_affected,
                    impact="GUI projects linking vc80 ToolkitPro binaries cannot link under VS2022 v143 without rebuilding Codejock from licensed source or upgrading to a v143-compatible ToolkitPro package.",
                    recommendation=(
                        "Locate internal Codejock installation/source package; verify whether source build for v143 "
                        "(Win32 & x64, matching Static/Shared MFC and Unicode/MBCS) or a licensed upgrade is available."
                    ),
                    false_positive_notes="Internal classes prefixed CXTP unrelated to Codejock (low likelihood when combined with XTP headers/libs).",
                    effort_estimate=estimate_rule_effort(
                        len(cj.files_using), len(cj.transitive_projects), "High", "High", needs_external_info=True
                    ),
                    origin_component="plugin.codejock",
                    origin_dimension="technology_plugin",
                    evidence_nature="observed_fact",
                    limitations=(
                        "Compatibilidade com VS2022/x64 não pode ser determinada estaticamente sem acesso ao código-fonte "
                        "licenciado ou pacote binário oficial do Codejock."
                    ),
                )
            )

        result.codejock_usage = cj

        consolidator.add_section(
            ComponentSection(
                component_id="plugin.codejock",
                dimension="technology_plugin",
                display_name=self.display_name,
                summary=(
                    f"Codejock Xtreme ToolkitPro detectado em {len(cj.direct_projects)} projeto(s) direto(s); "
                    f"módulos: {', '.join(cj.modules_used) or 'Core'}; compatibilidade: `{cj.compatibility_status}`."
                    if cj.detected
                    else "Nenhum uso de Codejock Xtreme ToolkitPro foi detectado."
                ),
                detected=cj.detected,
                metrics={
                    "detected": cj.detected,
                    "version_status": cj.version_status,
                    "detected_version": cj.detected_version,
                    "informed_version": cj.informed_version,
                    "modules_count": len(cj.modules_used),
                    "direct_projects": len(cj.direct_projects),
                    "transitive_projects": len(cj.transitive_projects),
                    "compatibility_status": cj.compatibility_status,
                },
                tables=(
                    [
                        {
                            "title": "Resumo da Pegada Codejock",
                            "headers": ["Indicador", "Valor"],
                            "rows": [
                                ["Versão detectada / informada", f"{cj.detected_version or 'n/a'} / {cj.informed_version} ({cj.version_status})"],
                                ["Módulos utilizados", ", ".join(cj.modules_used) or "Core"],
                                ["Bibliotecas vinculadas", ", ".join(cj.linked_libraries) or "autolink implícito"],
                                ["Modos MFC nos consumidores", ", ".join(cj.mfc_modes_in_consumers) or "desconhecido"],
                                ["Compatibilidade VS2022/x64", cj.compatibility_status],
                            ],
                        }
                    ]
                    if cj.detected
                    else []
                ),
                observed_facts=(
                    [
                        f"Projetos consumidores diretos: {', '.join(cj.direct_projects)}.",
                        f"Arquivos `.rc`/`.rc2` referenciando recursos Codejock: {len(cj.resource_files_referencing)}.",
                    ]
                    if cj.detected
                    else []
                ),
                recommendations=(
                    [
                        "Confirmar disponibilidade de código-fonte licenciado ou atualização oficial para o toolset alvo (Win32 e x64).",
                        "Garantir alinhamento entre modo MFC (Static vs Shared DLL) e CharacterSet (Unicode vs MBCS).",
                    ]
                    if cj.detected
                    else []
                ),
                limitations=[
                    "Ausência de código-fonte do Codejock na árvore auditada impede comprovação estática de compatibilidade com o compilador alvo.",
                ],
                undetermined_items=(
                    [
                        "Disponibilidade de licença, código-fonte compilável ou binários oficiais do Codejock para o toolset alvo e x64."
                    ]
                    if cj.detected
                    else []
                ),
            )
        )
