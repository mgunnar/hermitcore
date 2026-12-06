"""Wave 2: Dependency & ABI Compatibility Analyzer (AST boundaries + cross-project build graph).

Detects binary interface (ABI) and cross-module compatibility risks offline:
- ABI-DLLEXPORT-STL-MEMBER: STL container/string members inside dllexport/API classes (C4251)
- ABI-EXTERN-C-CPP-SIGNATURE: extern "C" functions exposing std:: types or C++ references (C4190)
- ABI-PRAGMA-PACK-UNBALANCED: unbalanced #pragma pack(push/N) leaking alignment across headers (C4103)
- ABI-PACKED-EXPORTED-LAYOUT-DRIFT: packed or exported structs containing x86/x64 size-varying fields
- ABI-CROSS-PROJECT-CRT-DRIFT: linked workspace projects with mismatched CRT (/MT vs /MD) or CharacterSet
"""

from __future__ import annotations

from dataclasses import dataclass, field

from hermitcore.analyzers.ast_declarations import build_workspace_ast_models
from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.safe_paths import canonical_key

WAVE2_ABI_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("core.abi_dependencies")


@dataclass
class AbiDependenciesSummary:
    """Aggregated Wave 2 Dependency & ABI metrics."""

    exported_classes_count: int = 0
    packed_structs_count: int = 0
    extern_c_functions_count: int = 0
    dllexport_stl_count: int = 0
    extern_c_cpp_sig_count: int = 0
    pragma_pack_unbalanced_count: int = 0
    packed_layout_drift_count: int = 0
    cross_project_crt_drift_count: int = 0
    counts_by_rule: dict[str, int] = field(default_factory=dict)


def _normalize_crt_family(rt: str) -> str:
    low = (rt or "").strip().lower()
    if not low or low in ("unknown", "mixed", "notset"):
        return ""
    if "dll" in low or "/md" in low or low in ("md", "mdd"):
        return "MD (DLL)"
    if "multithreaded" in low or "/mt" in low or low in ("mt", "mtd"):
        return "MT (Static)"
    return ""


def _normalize_charset(cs: str) -> str:
    low = (cs or "").strip().lower()
    if not low or low in ("unknown", "notset", "mixed"):
        return ""
    if "unicode" in low:
        return "Unicode"
    if "multi" in low or "mbcs" in low:
        return "MultiByte"
    return ""


def _config_bucket(cfg_name: str) -> str:
    low = (cfg_name or "").lower()
    if "debug" in low:
        return "debug"
    if "release" in low:
        return "release"
    return low.split("|", 1)[0].strip() or "default"


def _project_abi_buckets(proj: Project) -> dict[str, tuple[str, str]]:
    """Map configuration bucket ('debug'/'release') -> (crt_family, charset) for a project."""
    buckets: dict[str, tuple[str, str]] = {}
    for cfg_name, cd in proj.configurations.items():
        b = _config_bucket(cfg_name)
        crt = _normalize_crt_family(cd.runtime_library)
        cs = _normalize_charset(cd.character_set)
        prev_crt, prev_cs = buckets.get(b, ("", ""))
        buckets[b] = (crt or prev_crt, cs or prev_cs)
    if not buckets:
        crt = _normalize_crt_family(proj.runtime_library)
        cs = _normalize_charset(proj.character_set)
        if crt or cs:
            buckets["default"] = (crt, cs)
    return buckets


def _is_pimpl_pointer_field(type_text: str, is_pointer: bool) -> bool:
    if not is_pointer:
        return False
    low = type_text.lower()
    return any(tok in low for tok in ("impl", "pimpl", "private", "detail"))


def run_abi_and_dependencies_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_artifacts: LexicalScanArtifacts,
    *,
    force_fallback: bool = False,
) -> AbiDependenciesSummary:
    """Run Wave 2 ABI boundary and cross-project dependency compatibility checks."""
    consolidator.register_rules(WAVE2_ABI_RULES)
    rules_by_id = {r.rule_id: r for r in WAVE2_ABI_RULES}

    models = build_workspace_ast_models(context, c_artifacts, force_fallback=force_fallback)
    summary = AbiDependenciesSummary()

    evs_dllexport_stl: list[EvidenceItem] = []
    evs_extern_c_cpp: list[EvidenceItem] = []
    evs_pack_unbal: list[EvidenceItem] = []
    evs_layout_drift: list[EvidenceItem] = []
    evs_cross_proj_abi: list[EvidenceItem] = []

    # 1. Source/Header ABI surface checks over cached AST models
    for fpath, model in models.items():
        # 1a. Unbalanced #pragma pack
        if model.pragma_packs:
            depth = 0
            active_set = False
            last_unbal_line = model.pragma_packs[0][0]
            last_action = ""
            for ln, action, arg in model.pragma_packs:
                if action == "push":
                    depth += 1
                    last_unbal_line = ln
                    last_action = f"#pragma pack({arg})"
                elif action == "pop":
                    depth = max(0, depth - 1)
                elif action == "set":
                    active_set = True
                    last_unbal_line = ln
                    last_action = f"#pragma pack({arg})"
                elif action == "reset":
                    active_set = False
            if depth > 0 or active_set:
                summary.pragma_pack_unbalanced_count += 1
                if len(evs_pack_unbal) < 40:
                    detail = f"depth={depth} sem pop" if depth > 0 else "pack(N) sem pack()"
                    evs_pack_unbal.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=last_unbal_line,
                            snippet=f"{last_action} ({detail})",
                            context=f"engine={model.engine}",
                        )
                    )

        # 1b. Exported classes & packed structs
        for cls in model.classes:
            if cls.is_exported:
                summary.exported_classes_count += 1
            if cls.is_packed:
                summary.packed_structs_count += 1

            # ABI-DLLEXPORT-STL-MEMBER
            if cls.is_exported:
                for fld in cls.fields:
                    if not fld.is_static and fld.is_stl_type:
                        summary.dllexport_stl_count += 1
                        if len(evs_dllexport_stl) < 40:
                            evs_dllexport_stl.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=fld.line,
                                    snippet=f"{cls.export_spec} {cls.kind} {cls.name} :: {fld.type_text} {fld.name}",
                                    context=f"engine={model.engine}",
                                )
                            )

            # ABI-PACKED-EXPORTED-LAYOUT-DRIFT
            if cls.is_packed or (cls.is_exported and cls.kind == "struct"):
                risky_fields: list[str] = []
                first_line = cls.line
                for fld in cls.fields:
                    if fld.is_static or not fld.is_pointer_sized_abi_type:
                        continue
                    if not cls.is_packed and _is_pimpl_pointer_field(fld.type_text, fld.is_pointer):
                        continue
                    if not risky_fields:
                        first_line = fld.line
                    risky_fields.append(f"{fld.type_text} {fld.name}")
                if risky_fields:
                    summary.packed_layout_drift_count += 1
                    if len(evs_layout_drift) < 40:
                        reason = f"#pragma pack({cls.pack_alignment})" if cls.is_packed else f"exported ({cls.export_spec})"
                        evs_layout_drift.append(
                            EvidenceItem(
                                path=fpath,
                                line_start=first_line,
                                snippet=f"{cls.kind} {cls.name} [{reason}]: {', '.join(risky_fields[:3])}",
                                context=f"engine={model.engine}",
                            )
                        )

        # 1c. extern "C" signatures exposing C++ types
        for fn in model.free_functions:
            if not fn.is_extern_c:
                continue
            summary.extern_c_functions_count += 1
            sig_combo = f"{fn.return_type} {fn.params_text}"
            has_stl = "std::" in sig_combo
            has_ref = "&" in sig_combo
            if has_stl or has_ref:
                summary.extern_c_cpp_sig_count += 1
                if len(evs_extern_c_cpp) < 40:
                    evs_extern_c_cpp.append(
                        EvidenceItem(
                            path=fpath,
                            line_start=fn.line,
                            snippet=f'extern "C" {fn.return_type} {fn.name}{fn.params_text}'.strip()[:140],
                            context=f"engine={model.engine}",
                        )
                    )

    # 2. Cross-project ABI drift across dependency edges (CRT /MT vs /MD, CharacterSet Unicode vs MultiByte)
    proj_by_id: dict[str, Project] = {p.id: p for p in context.result.projects}
    abi_by_proj: dict[str, dict[str, tuple[str, str]]] = {
        pid: _project_abi_buckets(p) for pid, p in proj_by_id.items()
    }
    checked_pairs: set[tuple[str, str]] = set()
    for edge in context.result.dependency_edges:
        if edge.edge_type not in ("project_reference", "build_dependency", "link_library", "include"):
            continue
        if not edge.target_id or edge.source_id == edge.target_id:
            continue
        src_p = proj_by_id.get(edge.source_id)
        tgt_p = proj_by_id.get(edge.target_id)
        if src_p is None or tgt_p is None:
            continue
        pair = (src_p.id, tgt_p.id)
        if pair in checked_pairs:
            continue
        checked_pairs.add(pair)

        src_b = abi_by_proj.get(src_p.id, {})
        tgt_b = abi_by_proj.get(tgt_p.id, {})
        common_buckets = sorted(set(src_b.keys()) & set(tgt_b.keys()))
        if not common_buckets and src_b and tgt_b:
            # Fallback to comparing first known bucket of each project
            common_buckets = ["__fallback__"]

        for b in common_buckets:
            if b == "__fallback__":
                s_crt, s_cs = next(iter(src_b.values()))
                t_crt, t_cs = next(iter(tgt_b.values()))
                b_label = "geral"
            else:
                s_crt, s_cs = src_b[b]
                t_crt, t_cs = tgt_b[b]
                b_label = b

            drifts: list[str] = []
            if s_crt and t_crt and s_crt != t_crt:
                drifts.append(f"CRT: {src_p.name}={s_crt} vs {tgt_p.name}={t_crt}")
            if s_cs and t_cs and s_cs != t_cs:
                drifts.append(f"CharacterSet: {src_p.name}={s_cs} vs {tgt_p.name}={t_cs}")

            if drifts:
                summary.cross_project_crt_drift_count += 1
                if len(evs_cross_proj_abi) < 40:
                    evs_cross_proj_abi.append(
                        EvidenceItem(
                            path=src_p.path,
                            line_start=1,
                            snippet=f"[{b_label}] {src_p.name} -> {tgt_p.name}: {'; '.join(drifts)}",
                            context=f"edge_type={edge.edge_type}",
                        )
                    )
                break  # Cap 1 drift sample per project pair

    summary.counts_by_rule = {
        "ABI-DLLEXPORT-STL-MEMBER": summary.dllexport_stl_count,
        "ABI-EXTERN-C-CPP-SIGNATURE": summary.extern_c_cpp_sig_count,
        "ABI-PRAGMA-PACK-UNBALANCED": summary.pragma_pack_unbalanced_count,
        "ABI-PACKED-EXPORTED-LAYOUT-DRIFT": summary.packed_layout_drift_count,
        "ABI-CROSS-PROJECT-CRT-DRIFT": summary.cross_project_crt_drift_count,
    }

    def _emit(rule_id: str, total_count: int, evs: list[EvidenceItem]) -> None:
        if not evs or not consolidator.is_rule_enabled(rule_id):
            return
        rdef = rules_by_id.get(rule_id)
        if rdef is None:
            return
        distinct_files = len({canonical_key(e.path) for e in evs})
        projs: set[str] = set()
        pids: set[str] = set()
        for e in evs[:40]:
            for op in context.projects_for_file(e.path):
                projs.add(op.name)
                pids.add(op.id)
            for p in context.result.projects:
                if canonical_key(p.path) == canonical_key(e.path):
                    projs.add(p.name)
                    pids.add(p.id)
        consolidator.add_finding(
            Finding(
                finding_id=f"F-{rule_id}",
                rule_id=rule_id,
                title=f"{rdef.title} ({total_count} ocorrência(s))",
                description=f"{rdef.description} Detectadas {total_count} ocorrência(s) na análise ABI/dependências.",
                category=rdef.category,
                severity=rdef.default_severity,
                confidence=rdef.default_confidence,
                status="Confirmed",
                evidence=evs[:40],
                affected_projects=sorted(projs),
                affected_project_ids=sorted(pids),
                impact=rdef.message,
                recommendation=rdef.investigation_guidance,
                effort_estimate=estimate_rule_effort(
                    total_count,
                    len(projs),
                    rdef.default_severity,
                    rdef.default_confidence,
                    rule_id=rule_id,
                    distinct_files=distinct_files,
                    effort_profile=rdef.effort_profile,
                ),
                origin_component="core.abi_dependencies",
                origin_dimension="core",
            )
        )

    _emit("ABI-DLLEXPORT-STL-MEMBER", summary.dllexport_stl_count, evs_dllexport_stl)
    _emit("ABI-EXTERN-C-CPP-SIGNATURE", summary.extern_c_cpp_sig_count, evs_extern_c_cpp)
    _emit("ABI-PRAGMA-PACK-UNBALANCED", summary.pragma_pack_unbalanced_count, evs_pack_unbal)
    _emit("ABI-PACKED-EXPORTED-LAYOUT-DRIFT", summary.packed_layout_drift_count, evs_layout_drift)
    _emit("ABI-CROSS-PROJECT-CRT-DRIFT", summary.cross_project_crt_drift_count, evs_cross_proj_abi)

    if models or context.result.projects:
        total_signals = sum(summary.counts_by_rule.values())
        consolidator.add_section(
            ComponentSection(
                component_id="core.abi_dependencies",
                dimension="core",
                display_name="Dependências & Compatibilidade ABI",
                summary=(
                    f"Superfície ABI: {summary.exported_classes_count} classe(s) exportada(s), "
                    f"{summary.packed_structs_count} struct(s) empacotada(s), "
                    f"{summary.extern_c_functions_count} função(ões) extern \"C\". "
                    f"Riscos ABI detectados: {total_signals}."
                ),
                detected=True,
                metrics={
                    "exported_classes_count": summary.exported_classes_count,
                    "packed_structs_count": summary.packed_structs_count,
                    "extern_c_functions_count": summary.extern_c_functions_count,
                    "dllexport_stl_count": summary.dllexport_stl_count,
                    "extern_c_cpp_sig_count": summary.extern_c_cpp_sig_count,
                    "pragma_pack_unbalanced_count": summary.pragma_pack_unbalanced_count,
                    "packed_layout_drift_count": summary.packed_layout_drift_count,
                    "cross_project_crt_drift_count": summary.cross_project_crt_drift_count,
                },
                tables=[
                    {
                        "title": "Diagnóstico de Fronteiras ABI & Dependências",
                        "headers": ["Regra ABI", "Indicador", "Ocorrências"],
                        "rows": [
                            ["ABI-DLLEXPORT-STL-MEMBER", "Membros STL em classe/struct exportada (C4251)", str(summary.dllexport_stl_count)],
                            ["ABI-EXTERN-C-CPP-SIGNATURE", "extern \"C\" com STL ou referência C++ (C4190)", str(summary.extern_c_cpp_sig_count)],
                            ["ABI-PRAGMA-PACK-UNBALANCED", "#pragma pack desbalanceado (vazamento de alinhamento)", str(summary.pragma_pack_unbalanced_count)],
                            ["ABI-PACKED-EXPORTED-LAYOUT-DRIFT", "Struct empacotada/exportada com tipos dependentes de x86/x64", str(summary.packed_layout_drift_count)],
                            ["ABI-CROSS-PROJECT-CRT-DRIFT", "Projetos ligados com CRT ou CharacterSet incompatíveis", str(summary.cross_project_crt_drift_count)],
                        ],
                    }
                ],
                observed_facts=[
                    f"Superfície binária observada: {summary.exported_classes_count} classe(s)/struct(s) exportada(s), {summary.packed_structs_count} sob `#pragma pack`, {summary.extern_c_functions_count} declaração(ões) `extern \"C\"`.",
                    f"Pares de projetos conectados verificados quanto a drift de CRT/CharacterSet: {len(checked_pairs)}.",
                ],
                recommendations=[
                    "Isolar membros STL atrás de PIMPL ou fronteiras C puras em DLLs consumidas por múltiplos toolsets.",
                    "Padronizar `/MD` (Release) e `/MDd` (Debug) + `Unicode` via `.props` compartilhado em toda a árvore de dependências.",
                ],
                limitations=[
                    "Exportação via arquivos `.def` ou macros customizadas não padronizadas (sem sufixo `_API`/`_EXPORT`/`_DLL`) pode não ser reconhecida como classe exportada.",
                ],
            )
        )

    context.shared_artifacts["abi_dependencies_summary"] = summary
    return summary
