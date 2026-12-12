"""Qt 3-tier removal readiness scoring, wave planning, and finding/section emission (Phases 6-7)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.knowledge import load_knowledge
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import anonymize_path_str, canonical_key

from hermitcore.plugins.qt.constants import (
    QT_DISPLAY_NAME,
    QT_STRATEGY_LABELS,
    _QT_ARTIFACT_EXTS,
    _QT_HEADER_EXTS,
)
from hermitcore.plugins.qt.parsers import (
    _is_domain_layer_path,
    _is_ui_layer_path,
)
from hermitcore.plugins.qt.state import QtAuditSession


# [wave10-script71-readiness-helpers]
def _emit_legacy_sigslot_finding(
    session: QtAuditSession,
    consolidator: AuditConsolidator,
    sk: Any,
    p_name: str,
    p_names: list[str],
    p_ids: list[str],
    sols: list[str],
    consumers: int,
) -> None:
    evs = session.proj_sigslot_evs.get(sk)
    if session.strategy in ("remove_framework", "decouple_core", "upgrade") and evs:
        consolidator.add_finding(
            Finding(
                finding_id="F-QT-TMP",
                rule_id="QT-LEGACY-STRING-CONNECT",
                title=f"Legacy String-Based SIGNAL()/SLOT() Connections in {p_name}",
                description=f"Found {len(evs)} string-based SIGNAL()/SLOT() macro call(s).",
                category="third_party_qt",
                severity="Medium",
                confidence="High",
                status="Confirmed",
                evidence=evs[:30],
                affected_projects=p_names,
                affected_project_ids=p_ids,
                affected_solutions=sols,
                impact="Errors in signal/slot signatures are only detected at runtime, increasing risk during refactoring or Qt upgrades.",
                recommendation="Convert to function-pointer connect() or standard C++ callbacks/lambdas.",
                false_positive_notes="Dynamic QML connections.",
                effort_estimate=estimate_rule_effort(len(evs), consumers, "Medium", "High"),
                origin_component="plugin.qt",
                origin_dimension="technology_plugin",
                evidence_nature="observed_fact",
            )
        )


def _emit_breaking_api_finding(
    session: QtAuditSession,
    consolidator: AuditConsolidator,
    sk: Any,
    p_name: str,
    p_names: list[str],
    p_ids: list[str],
    sols: list[str],
    consumers: int,
    unit_layer: str,
) -> None:
    evs = session.proj_breaking_evs.get(sk)
    applies = session.strategy == "upgrade" or (session.strategy == "decouple_core" and unit_layer == "ui")
    if applies and evs:
        apis = sorted(session.proj_breaking_names.get(sk, set()))
        max_sev = "Critical" if any(session.breaking_apis[a].get("severity") == "Critical" for a in apis) else "High"
        repls = "; ".join(f"{a} -> {session.breaking_apis[a].get('replacement')}" for a in apis)
        consolidator.add_finding(
            Finding(
                finding_id="F-QT-TMP",
                rule_id="QT-UPGRADE-BREAKING-API",
                title=f"Qt Major-Version Breaking/Removed APIs in {p_name}: {', '.join(apis[:5])}",
                description=f"Detected {len(evs)} reference(s) to APIs removed or deprecated in Qt 6: {repls}.",
                category="third_party_qt",
                severity=max_sev,
                confidence="High",
                status="Confirmed",
                evidence=evs[:30],
                affected_projects=p_names,
                affected_project_ids=p_ids,
                affected_solutions=sols,
                impact="Blocks upgrading cleanly to Qt 6 without Qt5Compat shims or API rewrites.",
                recommendation=f"Replace legacy APIs: {repls}.",
                false_positive_notes="Inactive #if QT_VERSION < ... compatibility branches.",
                effort_estimate=estimate_rule_effort(len(evs), consumers, max_sev, "High"),
                origin_component="plugin.qt",
                origin_dimension="technology_plugin",
                evidence_nature="observed_fact",
            )
        )

def compute_qt_removal_readiness(session: QtAuditSession, consolidator: AuditConsolidator) -> None:
        # 6. Compute per-project / per-logical-unit 3-Tier removal readiness & topological attack wave
        session.tier_rows: list[tuple[int, int, list[str]]] = []
        session.qt_units: list[dict[str, Any]] = []
        session.tier_counts = {1: 0, 2: 0, 3: 0}
        session.quick_wins_count = 0
        session.impl_only_count = 0
        session.header_public_count = 0
        session.core_units_count = 0

        session.all_scopes = sorted(
            set(session.proj_modules.keys())
            | set(session.proj_std_evs.keys())
            | set(session.proj_moc_evs.keys())
            | set(session.proj_ui_evs.keys())
        )
        for sk in session.all_scopes:
            proj = session.context.get_project(sk)
            projs_list = [proj] if proj else []
            s_files = sorted(session.scope_files.get(sk, set()))
            anchor_file, anchor_line = session.scope_anchor.get(sk, (s_files[0] if s_files else "", 1))
            anchor_rel = session.rel_display(anchor_file) if anchor_file else ""
            anchor_safe = session.safe_path(anchor_file) if anchor_file else ""

            if proj is not None:
                p_name = proj.name
                unit_display = proj.name
            elif sk.startswith("__unit__:"):
                exts = sorted({Path(fp).suffix.lower() for fp in s_files if Path(fp).suffix})
                if anchor_rel:
                    rel_p = Path(anchor_rel)
                    stem_rel = (rel_p.parent / rel_p.stem).as_posix() if str(rel_p.parent) not in ("", ".") else rel_p.stem
                else:
                    stem_rel = sk.split("::")[-1]
                p_name = Path(stem_rel).name
                unit_display = f"{stem_rel} ({', '.join(exts)})" if exts else stem_rel
            else:
                raw_unowned = sk.replace("__unowned__:", "")
                p_name = Path(raw_unowned).name
                unit_display = session.rel_display(raw_unowned)

            p_ids = [proj.id] if proj else []
            p_names = [proj.name] if proj else []
            sols = session.context.solutions_for_projects(projs_list)
            proj_consumers = session.context.downstream_consumer_count(projs_list)
            inc_consumer_scopes = session.include_fan_in_by_scope.get(sk, set())
            inc_consumers = len(inc_consumer_scopes)
            consumers = max(proj_consumers, inc_consumers)

            # Resolve human-readable consumer names (anonymization-safe)
            consumer_names_set: set[str] = set()
            if proj is not None:
                imp = session.result.impact_by_node.get(proj.id)
                if imp:
                    consumer_names_set.update(imp.direct_consumers)
            for c_sk in inc_consumer_scopes:
                lbl = session.includer_label_by_scope.get(c_sk)
                if lbl:
                    consumer_names_set.add(lbl)
            consumer_units_list = sorted(consumer_names_set)[:15]

            mods = sorted(session.proj_modules.get(sk, set()))
            has_tier3 = bool(session.proj_ui_evs.get(sk)) or any(
                int(session.qt_modules.get(m, {}).get("removal_tier", 3)) == 3 for m in mods
            )
            has_moc = bool(session.proj_moc_evs.get(sk))
            tier = 3 if has_tier3 else (2 if has_moc else 1)
            session.tier_counts[tier] += 1

            # Determine architectural layer (domain vs ui vs general)
            rel_files_all = [session.rel_display(fp) for fp in s_files]
            if any(_is_ui_layer_path(rf) for rf in rel_files_all) and not any(_is_domain_layer_path(rf) for rf in rel_files_all):
                unit_layer = "ui"
            elif any(_is_domain_layer_path(rf) for rf in rel_files_all):
                unit_layer = "domain"
            else:
                unit_layer = "general"
            if unit_layer != "ui":
                session.core_units_count += 1

            # Public Header (.h) vs Internal Implementation (.cpp) Qt exposure surface
            has_header_qt = sk in session.proj_header_has_qt
            has_impl_qt = sk in session.proj_impl_has_qt
            has_only_artifacts = bool(s_files) and all(Path(fp).suffix.lower() in _QT_ARTIFACT_EXTS for fp in s_files)
            if has_only_artifacts:
                qt_surface = "ui_artifact"
                qt_surface_label = "Artefato UI/QRC/QML"
            elif not has_header_qt and has_impl_qt:
                qt_surface = "impl_only"
                qt_surface_label = "Só .cpp (Seguro Trocar Hoje)"
                session.impl_only_count += 1
            elif has_header_qt and consumers == 0:
                qt_surface = "header_leaf"
                qt_surface_label = "Header .h Folha (Fan-In 0)"
            elif has_header_qt and consumers > 0:
                qt_surface = "header_public"
                qt_surface_label = f"API Pública .h ({consumers} cons.)"
                session.header_public_count += 1
            else:
                qt_surface = "ui_artifact" if tier == 3 else "impl_only"
                qt_surface_label = "Artefato UI/Subsistemas" if tier == 3 else "Só .cpp (Seguro Trocar Hoje)"

            is_quick_win = bool(tier == 1 and (qt_surface == "impl_only" or consumers == 0))
            if is_quick_win:
                session.quick_wins_count += 1

            tier_label = (
                "Tier 1 — Substituível por std::"
                if tier == 1
                else "Tier 2 — Desacoplar MOC/Signals"
                if tier == 2
                else "Tier 3 — UI/Subsistemas (sem std::)"
            )
            wave = (
                "Onda 1 (Quick Win · Só .cpp -> std::)"
                if tier == 1 and qt_surface == "impl_only"
                else "Onda 1 (Folha -> std::)"
                if tier == 1 and consumers == 0
                else "Onda 2 (API .h -> std:: + limpar headers)"
                if tier == 1
                else "Onda 3 (Desacoplar Q_OBJECT/Signals)"
                if tier == 2
                else "Onda 4 (Isolar UI/Subsistemas)"
            )
            moc_cnt = len(session.proj_moc_evs.get(sk, []))
            ui_cnt = len(session.proj_ui_evs.get(sk, []))
            ev_loop_cnt = session.proj_event_loop_count.get(sk, 0)
            dom_leak_cnt = session.proj_domain_leak_count.get(sk, 0)
            legacy_sig_cnt = len(session.proj_sigslot_evs.get(sk, []))
            modern_sig_cnt = session.proj_modern_connect_count.get(sk, 0)
            hdr_std_groups = sorted(session.proj_header_std_groups.get(sk, set()))
            impl_std_groups = sorted(session.proj_impl_std_groups.get(sk, set()) - set(hdr_std_groups))
            hdr_includes = session.proj_header_qt_includes.get(sk, [])[:10]

            # Build per-file jump entries for every file in the paired unit
            file_entries: list[dict[str, Any]] = []
            for fp in s_files[:12]:
                ext_f = Path(fp).suffix.lower()
                role_f = (
                    "header"
                    if ext_f in _QT_HEADER_EXTS
                    else ("ui" if ext_f in _QT_ARTIFACT_EXTS else "impl")
                )
                file_entries.append(
                    {
                        "path": session.safe_path(fp),
                        "rel_path": session.rel_display(fp),
                        "name": Path(fp).name,
                        "role": role_f,
                        "line": session.scope_file_first_line.get((sk, fp), 1),
                    }
                )

            # Build concrete unit-specific Qt removal checklist
            removal_steps: list[str] = []
            if dom_leak_cnt > 0:
                removal_steps.append(
                    f"PRIORIDADE (Fronteira Domínio→UI): remover {dom_leak_cnt} referência(s) de QtWidgets/QtGui deste módulo de domínio extraindo interface/callback de UI."
                )
            if qt_surface == "impl_only" and (impl_std_groups or session.proj_std_groups.get(sk)):
                g_list = impl_std_groups or sorted(session.proj_std_groups.get(sk, set()))
                eqs = ", ".join(
                    f"{g} → {str(session.std_map.get(g, {}).get('std_equivalent', 'std::')).split('/')[0].strip()}"
                    for g in g_list[:4]
                )
                removal_steps.append(
                    f"Quick Win (.cpp interno, 0 quebra externa): substituir {eqs} diretamente na implementação."
                )
            elif hdr_std_groups or hdr_includes:
                inc_preview = ", ".join(f"<{hi['include']}>" for hi in hdr_includes[:4])
                if consumers > 0:
                    removal_steps.append(
                        f"Limpar API pública (.h) [impacta {consumers} consumidor(es)]: remover {inc_preview or ', '.join(hdr_std_groups[:4])} do header trocando assinaturas para std:: ou isolando via PIMPL."
                    )
                else:
                    removal_steps.append(
                        f"Header folha (Fan-In 0): remover {inc_preview or ', '.join(hdr_std_groups[:4])} do header e migrar assinaturas para std:: sem impacto externo."
                    )
                if impl_std_groups:
                    removal_steps.append(
                        f"Na implementação (.cpp): substituir {', '.join(impl_std_groups[:4])} por equivalentes C++ std::."
                    )
            if moc_cnt > 0:
                removal_steps.append(
                    f"Desacoplar MOC ({moc_cnt} declarações Q_OBJECT/signals/slots): trocar signals/slots por callbacks std::function ou interface Observer em C++ puro."
                )
            if legacy_sig_cnt > 0:
                removal_steps.append(
                    f"Eliminar {legacy_sig_cnt} conexão(ões) legada(s) SIGNAL()/SLOT() por string antes de desacoplar QObject."
                )
            if ev_loop_cnt > 0:
                removal_steps.append(
                    f"Remover dependência de Event Loop/Threading ({ev_loop_cnt} ocorr.): substituir QThread/QTimer/QueuedConnection por std::thread/std::jthread + fila concorrente."
                )
            qrc_refs_cnt = len(session.proj_qrc_evs.get(sk, []))
            own_refs_cnt = len(session.proj_ownership_evs.get(sk, []))
            ui_cwidgets_here = sorted(set(session.proj_ui_custom_widgets.get(sk, [])))
            ui_conns_here = session.proj_ui_connections.get(sk, 0)
            if qrc_refs_cnt > 0:
                removal_steps.append(
                    f"ARMADILHA .qrc (:/...): {qrc_refs_cnt} referência(s) a recursos embutidos — NÃO trocar QFile por std::ifstream antes de extrair assets do .qrc para disco ou array embutido."
                )
            if own_refs_cnt > 0:
                removal_steps.append(
                    f"ARMADILHA DE MEMÓRIA (QObject ownership / deleteLater / QPointer: {own_refs_cnt} ocorr.): ao remover herança de QObject, introduzir std::unique_ptr/std::weak_ptr para evitar vazamento de memória."
                )
            if ui_cwidgets_here or ui_conns_here > 0:
                removal_steps.append(
                    f"Formulário .ui XML: {len(ui_cwidgets_here)} widget(s) customizado(s) ({', '.join(ui_cwidgets_here[:4]) or 'nenhum'}) e {ui_conns_here} conexão(ões) <connections> oculta(s) no XML."
                )
            if tier == 3 and ui_cnt > 0:
                t3_only = [m for m in mods if int(session.qt_modules.get(m, {}).get("removal_tier", 3)) == 3]
                removal_steps.append(
                    f"Onda 4 (Tier 3 · {', '.join(t3_only) or 'UI/Artefatos'}): manter lógica de negócio fora desta unidade atrás de interface C++ pura e migrar o toolkit/subsistema por último."
                )
            if not removal_steps:
                removal_steps.append(
                    f"Substituir utilitários QtCore ({', '.join(sorted(session.proj_std_groups.get(sk, set()))[:4]) or 'QtCore'}) por C++ Standard Library."
                )

            acop_parts = [f"MOC={moc_cnt}", f"UI={ui_cnt}"]
            if ev_loop_cnt > 0:
                acop_parts.append(f"Loop={ev_loop_cnt}")
            if dom_leak_cnt > 0:
                acop_parts.append(f"LeakUI={dom_leak_cnt}")
            if qrc_refs_cnt > 0:
                acop_parts.append(f"QRC={qrc_refs_cnt}")
            if own_refs_cnt > 0:
                acop_parts.append(f"Own={own_refs_cnt}")

            session.tier_rows.append(
                (
                    tier,
                    consumers,
                    [
                        unit_display,
                        tier_label,
                        wave,
                        str(consumers),
                        ", ".join(mods[:5]) or "QtCore",
                        ", ".join(acop_parts),
                    ],
                )
            )
            session.qt_units.append(
                {
                    "unit_name": unit_display,
                    "short_name": p_name,
                    "path": anchor_safe,
                    "rel_path": anchor_rel,
                    "line": anchor_line,
                    "files": rel_files_all[:12],
                    "file_entries": file_entries,
                    "files_count": len(s_files),
                    "tier": tier,
                    "tier_label": tier_label,
                    "wave": wave,
                    "unit_layer": unit_layer,
                    "qt_surface": qt_surface,
                    "qt_surface_label": qt_surface_label,
                    "is_quick_win": is_quick_win,
                    "consumers": consumers,
                    "consumer_units": consumer_units_list,
                    "modules": mods or ["QtCore"],
                    "moc_count": moc_cnt,
                    "ui_count": ui_cnt,
                    "event_loop_count": ev_loop_cnt,
                    "domain_ui_leak_count": dom_leak_cnt,
                    "qrc_refs_count": qrc_refs_cnt,
                    "qobject_ownership_count": own_refs_cnt,
                    "ui_custom_widgets": ui_cwidgets_here[:8],
                    "ui_xml_connections_count": ui_conns_here,
                    "legacy_connect_count": legacy_sig_cnt,
                    "modern_connect_count": modern_sig_cnt,
                    "std_groups": sorted(session.proj_std_groups.get(sk, set())),
                    "header_std_groups": hdr_std_groups,
                    "impl_std_groups": impl_std_groups,
                    "header_qt_includes": hdr_includes,
                    "breaking_apis": sorted(session.proj_breaking_names.get(sk, set())),
                    "removal_steps": removal_steps,
                }
            )

            # Emit strategy-aware findings
            emit_removal = session.strategy == "remove_framework" or (
                session.strategy == "decouple_core" and unit_layer != "ui"
            )
            if emit_removal:
                if session.proj_std_evs.get(sk):
                    groups = sorted(session.proj_std_groups.get(sk, set()))
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-STD-REPLACEABLE",
                            title=f"Qt APIs Replaceable by C++ Standard Library in {p_name} ({qt_surface_label})",
                            description=(
                                f"Found {len(session.proj_std_evs[sk])} usage(s) across {len(groups)} std::-replaceable group(s): "
                                f"{', '.join(groups)}. Surface: {qt_surface_label}. Suggested wave: {wave}."
                            ),
                            category="third_party_qt",
                            severity="Medium" if tier == 1 else "Low",
                            confidence="High",
                            status="Confirmed",
                            evidence=session.proj_std_evs[sk][:40],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact=f"Removing Qt Core utilities reduces framework coupling (surface: {qt_surface_label}, downstream consumers: {consumers}).",
                            recommendation=(
                                f"Attack in {wave}: replace {', '.join(groups)} with C++ Standard Library equivalents "
                                "(see Qt -> std:: replacement table) while verifying UTF-8/UTF-16 and copy-on-write semantics."
                            ),
                            false_positive_notes="Thin UI adapter code where QString/QList avoids conversions at the widget boundary.",
                            effort_estimate=estimate_rule_effort(
                                len(session.proj_std_evs[sk]), consumers, "Medium", "High"
                            ),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                            limitations="Lexical detection does not verify Qt CoW sharing or implicit UTF-16 conversions across all call sites.",
                        )
                    )

                if session.proj_header_leak_evs.get(sk):
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-HEADER-LEAKAGE",
                            title=f"Qt Header/Type Leakage in Headers of {p_name} (Consumers: {consumers})",
                            description=(
                                f"{len(session.proj_header_leak_evs[sk])} Qt #include directive(s) appear in header files, "
                                "propagating Qt dependency to downstream consumers."
                            ),
                            category="third_party_qt",
                            severity="High" if consumers > 0 else "Medium",
                            confidence="High",
                            status="Confirmed",
                            evidence=session.proj_header_leak_evs[sk][:30],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Downstream modules cannot drop Qt while upstream public headers expose Qt types.",
                            recommendation="Replace Qt types in public headers with standard C++ types or isolate behind PIMPL/interfaces.",
                            false_positive_notes="Private internal GUI headers not included by external modules.",
                            effort_estimate=estimate_rule_effort(
                                len(session.proj_header_leak_evs[sk]), consumers, "High" if consumers > 0 else "Medium", "High"
                            ),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

                if session.proj_moc_evs.get(sk):
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-MOC-COUPLING",
                            title=f"Qt Meta-Object System (MOC / Signals & Slots) Coupling in {p_name}",
                            description=(
                                f"Detected {len(session.proj_moc_evs[sk])} MOC macro/signal/slot declaration(s) requiring Qt moc preprocessing."
                            ),
                            category="third_party_qt",
                            severity="High",
                            confidence="High",
                            status="Confirmed",
                            evidence=session.proj_moc_evs[sk][:30],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Blocks removing QtCore and requires moc build integration until replaced by standard C++ callbacks/observers.",
                            recommendation="Replace QObject signals/slots in non-UI classes with std::function callbacks or an explicit observer interface.",
                            false_positive_notes="None when compiled with moc.",
                            effort_estimate=estimate_rule_effort(len(session.proj_moc_evs[sk]), consumers, "High", "High"),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

                if session.proj_ui_evs.get(sk):
                    t3_mods = [m for m in mods if int(session.qt_modules.get(m, {}).get("removal_tier", 3)) == 3]
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-UI-NO-STD-EQUIVALENT",
                            title=f"Qt UI / Non-Standard Subsystems in {p_name}: {', '.join(t3_mods) or 'UI/Resources'}",
                            description=(
                                f"Detected {len(session.proj_ui_evs[sk])} reference(s) to Qt UI, resources (.ui/.qrc/.qml), "
                                "or subsystems without C++ Standard Library equivalents."
                            ),
                            category="third_party_qt",
                            severity="High",
                            confidence="High",
                            status="Confirmed",
                            evidence=session.proj_ui_evs[sk][:30],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Cannot migrate directly to std::; requires isolating domain logic behind Qt-free interfaces and choosing a replacement UI/IO library.",
                            recommendation="Extract non-UI business logic out of Qt widgets/QML first; keep UI migration as the final wave.",
                            false_positive_notes="Auxiliary tools or prototypes excluded from framework removal.",
                            effort_estimate=estimate_rule_effort(
                                len(session.proj_ui_evs[sk]), consumers, "High", "High", needs_external_info=True
                            ),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

                if session.proj_qrc_evs.get(sk):
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-QRC-EMBEDDED-RESOURCE-TRAP",
                            title=f"Qt Embedded .qrc Resource URI (:/...) Trap in {p_name}",
                            description=(
                                f"Detected {len(session.proj_qrc_evs[sk])} reference(s) to Qt embedded .qrc resources (':/' or 'qrc:/'). "
                                "Replacing QFile with std::ifstream without extracting .qrc assets compiles cleanly but fails at runtime."
                            ),
                            category="third_party_qt",
                            severity="High",
                            confidence="High",
                            status="Confirmed",
                            evidence=session.proj_qrc_evs[sk][:25],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Silent runtime file-not-found failure if QFile(':/...') is replaced directly with std::ifstream.",
                            recommendation="Extract assets bundled in .qrc to explicit filesystem paths or embedded C++ byte arrays before removing Qt IO.",
                            false_positive_notes="Non-Qt string literals containing ':/'.",
                            effort_estimate=estimate_rule_effort(len(session.proj_qrc_evs[sk]), consumers, "High", "High"),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

                if session.proj_ownership_evs.get(sk):
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-QOBJECT-OWNERSHIP-TRAP",
                            title=f"QObject Parent-Child Ownership / deleteLater() / QPointer Trap in {p_name}",
                            description=(
                                f"Detected {len(session.proj_ownership_evs[sk])} QObject lifetime ownership pattern(s) "
                                "(parented new T(..., this), deleteLater(), QPointer<T>, or setParent())."
                            ),
                            category="third_party_qt",
                            severity="High" if unit_layer != "ui" else "Medium",
                            confidence="Medium",
                            status="Confirmed",
                            evidence=session.proj_ownership_evs[sk][:25],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Removing QObject inheritance without replacing parent-child ownership with RAII (std::unique_ptr/std::weak_ptr) introduces memory leaks or dangling pointers.",
                            recommendation="Introduce std::unique_ptr for owned children, std::weak_ptr for QPointer<T>, and explicit deferred teardown for deleteLater() before dropping QObject.",
                            false_positive_notes="Qt widget trees kept in Wave 4 UI layers.",
                            effort_estimate=estimate_rule_effort(len(session.proj_ownership_evs[sk]), consumers, "High", "Medium"),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

            _emit_legacy_sigslot_finding(session, consolidator, sk, p_name, p_names, p_ids, sols, consumers)

            _emit_breaking_api_finding(session, consolidator, sk, p_name, p_names, p_ids, sols, consumers, unit_layer)


def emit_qt_findings_and_section(session: QtAuditSession, consolidator: AuditConsolidator) -> None:
        # 7. Build structured ComponentSection (rendered automatically in JSON, Markdown summary, and PDFs)
        session.tier_rows.sort(key=lambda item: (item[0], -item[1], item[2][0].lower()))
        removal_table_rows = [row for _, _, row in session.tier_rows]
        session.qt_units.sort(
            key=lambda u: (
                int(u["tier"]),
                0 if u.get("is_quick_win") else 1,
                0 if u.get("qt_surface") == "impl_only" else 1,
                int(u["consumers"]) if int(u["tier"]) == 1 else -int(u["consumers"]),
                -int(u["domain_ui_leak_count"]),
                -int(u["event_loop_count"]),
                str(u["unit_name"]).lower(),
            )
        )

        breaking_deep_list = [
            {
                "api": api,
                "count": cnt,
                "severity": str(session.breaking_apis.get(api, {}).get("severity", "High")),
                "replacement": str(session.breaking_apis.get(api, {}).get("replacement", "")),
                "samples": session.breaking_api_samples.get(api, [])[:8],
            }
            for api, cnt in sorted(session.breaking_api_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        qt_deep_metrics: dict[str, Any] = {
            "event_loop_threading": {
                "count": session.event_loop_total,
                "files_count": len(session.event_loop_files),
                "symbols": dict(sorted(session.event_loop_symbols.items(), key=lambda kv: (-kv[1], kv[0]))),
                "samples": session.event_loop_samples[:30],
            },
            "signals_slots": {
                "moc_macro_count": sum(len(v) for v in session.proj_moc_evs.values()),
                "legacy_connect_count": session.legacy_connect_total,
                "modern_connect_count": session.modern_connect_total,
                "legacy_samples": session.legacy_connect_samples[:25],
                "moc_samples": session.moc_samples[:25],
            },
            "domain_ui_leaks": {
                "count": session.domain_leak_total,
                "files_count": len(session.domain_leak_files),
                "samples": session.domain_leak_samples[:30],
            },
            "subsystems_resources": {
                "ui_files": len(session.qt_artifact_files.get(".ui", [])),
                "qrc_files": len(session.qt_artifact_files.get(".qrc", [])),
                "qml_files": len(session.qt_artifact_files.get(".qml", [])),
                "pro_pri_files": len(session.qt_artifact_files.get(".pro", [])) + len(session.qt_artifact_files.get(".pri", [])),
                "i18n_count": session.i18n_total,
                "settings_count": session.settings_total,
                "network_count": session.network_total,
                "sql_count": session.sql_total,
                "samples": session.subsystem_samples[:25],
            },
            "removal_precision": {
                "file_contamination_counts": dict(sorted(session.file_contamination_counts.items())),
                "hybrid_ui_logic_count": session.file_contamination_counts.get("hybrid_ui_logic_mix", 0),
                "hybrid_ui_logic_files": session.hybrid_ui_logic_files[:30],
                "contextless_lambda_connect_count": session.contextless_lambda_connect_total,
                "contextless_lambda_connect_samples": session.contextless_lambda_connect_samples[:30],
            },
            "breaking_apis": {
                "count": sum(session.breaking_api_counts.values()),
                "guarded_count": session.guarded_breaking_count,
                "apis": breaking_deep_list[:25],
            },
            "removal_surface": {
                "quick_wins_count": session.quick_wins_count,
                "impl_only_count": session.impl_only_count,
                "header_public_count": session.header_public_count,
                "core_units_count": session.core_units_count,
            },
            "semantic_traps": {
                "qrc_resources": {
                    "qrc_files_parsed": session.qrc_files_parsed,
                    "qrc_entries_count": session.qrc_entries_total,
                    "qrc_entries_sample": session.qrc_entries_sample[:20],
                    "cpp_uri_count": session.cpp_qrc_uri_total,
                    "cpp_uri_files_count": len(session.cpp_qrc_uri_files),
                    "samples": session.cpp_qrc_uri_samples[:25],
                },
                "ui_forms": {
                    "ui_files_parsed": session.ui_files_parsed,
                    "custom_widgets_count": len(session.ui_custom_widgets_all),
                    "custom_widgets": session.ui_custom_widgets_all[:25],
                    "hidden_connections_count": session.ui_hidden_connections_total,
                    "samples": session.ui_form_samples[:25],
                },
                "qobject_ownership": {
                    "count": session.ownership_total,
                    "delete_later_count": session.ownership_delete_later,
                    "qpointer_count": session.ownership_qpointer,
                    "parented_new_count": session.ownership_parented_new,
                    "set_parent_count": session.ownership_set_parent,
                    "files_count": len(session.ownership_files),
                    "samples": session.ownership_samples[:25],
                },
            },
            "build_system": {
                "cmake_qt_files_count": len(session.cmake_qt_files),
                "cmake_directives": dict(sorted(session.cmake_auto_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
                "pro_pri_count": len(session.qt_artifact_files.get(".pro", [])) + len(session.qt_artifact_files.get(".pri", [])),
                "samples": session.cmake_samples[:20],
            },
        }

        std_table_rows: list[list[str]] = []
        for grp, projs_set in sorted(session.std_group_projs.items()):
            meta = session.std_map[grp]
            syms = ", ".join(sorted(session.std_group_symbols_seen.get(grp, set()))[:6])
            std_table_rows.append(
                [
                    f"{grp} ({syms})",
                    str(meta.get("std_equivalent", "")),
                    str(meta.get("min_cpp_std", "")),
                    str(len(projs_set)),
                    str(meta.get("caveats", "")),
                ]
            )

        mod_table_rows: list[list[str]] = []
        for mod_name in sorted(session.mod_proj_ids.keys()):
            direct_pids = session.mod_proj_ids[mod_name]
            direct_projs = [session.context.project_by_id[pid] for pid in direct_pids if pid in session.context.project_by_id]
            direct_names = {p.name for p in direct_projs}
            trans_names: set[str] = set()
            for p_obj in direct_projs:
                imp = session.result.impact_by_node.get(p_obj.id)
                if imp:
                    trans_names.update(imp.direct_consumers)
                    trans_names.update(imp.transitive_consumers)
            trans_only = trans_names - direct_names
            meta = session.qt_modules.get(mod_name, {})
            mod_table_rows.append(
                [
                    mod_name,
                    str(meta.get("category", "other")),
                    f"Tier {meta.get('removal_tier', 3)}",
                    str(len(direct_pids)),
                    str(len(trans_only)),
                    str(len(session.mod_files.get(mod_name, set()))),
                ]
            )

        ver_display = (
            ", ".join(sorted(session.detected_versions))
            if session.detected_versions
            else (", ".join(f"Qt {v}.x" for v in sorted(session.major_versions_seen)) if session.major_versions_seen else "não determinada em disco")
        )
        artifacts_summary = ", ".join(
            f"{ext}={len(paths)}" for ext, paths in sorted(session.qt_artifact_files.items()) if paths
        )

        tables: list[dict[str, Any]] = []
        if removal_table_rows:
            tables.append(
                {
                    "title": "Plano de Remoção Gradual do Qt por Unidade Lógica (Camada e Onda Topológica)",
                    "headers": ["Unidade / Projeto", "Camada de Remoção", "Onda Sugerida", "Consumidores", "Módulos Qt", "Acoplamentos"],
                    "rows": removal_table_rows,
                }
            )
        if std_table_rows:
            tables.append(
                {
                    "title": "Mapeamento Concreto Qt -> C++ Standard Library (std::)",
                    "headers": ["Grupo / Tipos Qt", "Equivalente C++ std::", "Padrão", "Unidades", "Cuidados Semânticos"],
                    "rows": std_table_rows,
                }
            )
        if mod_table_rows:
            tables.append(
                {
                    "title": "Módulos Qt Detectados e Alcance no Grafo",
                    "headers": ["Módulo", "Categoria", "Camada", "Unid. Diretas", "Proj. Transitivos", "Arquivos"],
                    "rows": mod_table_rows,
                }
            )

        undetermined: list[str] = []
        if session.version_source == "not_detected":
            undetermined.append(
                "Versão exata do Qt não verificada localmente (qglobal.h e bibliotecas Qt não estão nas raízes autorizadas)."
            )
        if session.tier_counts[3] > 0:
            undetermined.append(
                f"{session.tier_counts[3]} unidade(s)/projeto(s) em Tier 3 (UI/QML/Network/SQL) requerem decisão arquitetural sobre biblioteca substituta ou isolamento de fronteira."
            )

        if (
            session.any_qt_detected
            or bool(session.tier_rows)
            or bool(session.qt_libs_seen)
            or bool(session.detected_versions)
        ):
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.qt",
                    dimension="technology_plugin",
                    display_name=QT_DISPLAY_NAME,
                    summary=(
                        f"Qt detectado (versão: {ver_display}, origem: `{session.version_source}`, estratégia: `{session.strategy}`); "
                        f"{len(session.mod_proj_ids)} módulo(s), {len(session.all_scopes)} unidade(s) lógica(s) "
                        f"(Quick Wins={session.quick_wins_count}, Só .cpp={session.impl_only_count}, API .h={session.header_public_count}; "
                        f"Tier 1 std::={session.tier_counts[1]}, Tier 2 MOC={session.tier_counts[2]}, Tier 3 UI/Subsistemas={session.tier_counts[3]}; "
                        f"Event Loop={session.event_loop_total}, Vazamentos Domínio->UI={session.domain_leak_total})."
                    ),
                    detected=True,
                    metrics={
                        "strategy": session.strategy,
                        "strategy_label": QT_STRATEGY_LABELS.get(session.strategy, session.strategy),
                        "version_source": session.version_source,
                        "detected_versions": sorted(session.detected_versions),
                        "major_versions": sorted(session.major_versions_seen),
                        "modules_detected": len(session.mod_proj_ids),
                        "logical_units_count": len(session.qt_units),
                        "quick_wins_count": session.quick_wins_count,
                        "impl_only_count": session.impl_only_count,
                        "header_public_count": session.header_public_count,
                        "core_units_count": session.core_units_count,
                        "guarded_breaking_count": session.guarded_breaking_count,
                        "qrc_trap_count": session.cpp_qrc_uri_total,
                        "ownership_trap_count": session.ownership_total,
                        "ui_custom_widgets_count": len(session.ui_custom_widgets_all),
                        "ui_xml_connections_count": session.ui_hidden_connections_total,
                        "projects_tier1_std": session.tier_counts[1],
                        "projects_tier2_moc": session.tier_counts[2],
                        "projects_tier3_ui": session.tier_counts[3],
                        "qt_libraries": sorted(session.qt_libs_seen),
                        "event_loop_count": session.event_loop_total,
                        "event_loop_files_count": len(session.event_loop_files),
                        "modern_connect_count": session.modern_connect_total,
                        "legacy_connect_count": session.legacy_connect_total,
                        "domain_ui_leak_count": session.domain_leak_total,
                        "domain_ui_leak_files_count": len(session.domain_leak_files),
                        "i18n_count": session.i18n_total,
                        "settings_count": session.settings_total,
                        "network_count": session.network_total,
                        "sql_count": session.sql_total,
                        "artifact_counts": {ext: len(paths) for ext, paths in sorted(session.qt_artifact_files.items())},
                        "qt_units": session.qt_units,
                        "qt_deep": qt_deep_metrics,
                    },
                    tables=tables,
                    observed_facts=[
                        f"Versão Qt observada/inferida: {ver_display} (fonte: {session.version_source}).",
                        f"Artefatos específicos Qt descobertos: {artifacts_summary or 'nenhum (.pro/.pri/.ui/.qrc/.qml)'}.",
                        f"Superfície de remoção Qt: {session.quick_wins_count} Quick Win(s) prontos para migrar hoje (Tier 1 · Só .cpp ou Fan-In 0), {session.impl_only_count} unidade(s) somente em .cpp, {session.header_public_count} API(s) pública(s) .h com consumidores.",
                        f"Distribuição por unidade lógica (.h/.cpp/.ui pareados): Tier 1 (std:: direto)={session.tier_counts[1]}, Tier 2 (MOC/Signals)={session.tier_counts[2]}, Tier 3 (UI/Subsistemas)={session.tier_counts[3]}.",
                        f"Acoplamentos profundos: Event Loop/Threading={session.event_loop_total} ocorr. ({len(session.event_loop_files)} arquivo(s)); connect moderno={session.modern_connect_total} vs SIGNAL/SLOT legado={session.legacy_connect_total}; vazamentos Domínio->UI={session.domain_leak_total} ocorr. ({len(session.domain_leak_files)} arquivo(s)); APIs legadas já protegidas por #if QT_VERSION={session.guarded_breaking_count}.",
                    ],
                    inferences=[
                        "Unidades em Tier 1 restritas ao .cpp ou com zero consumidores (Quick Wins / Onda 1) permitem iniciar a remoção do Qt imediatamente sem impacto em módulos consumidores.",
                    ]
                    if session.tier_counts[1] > 0
                    else [],
                    recommendations=[
                        "Onda 1 (Quick Wins): começar pelas unidades Tier 1 marcadas como 'Só .cpp' ou 'Fan-In 0' — substituir QString/containers/filesystem/smart pointers por C++17/20 `std::` sem quebrar nenhuma assinatura pública.",
                        "Onda 2 (API Pública .h): limpar headers `.h` com Fan-In > 0 (trocar tipos Qt na assinatura por `std::` ou isolar atrás de PIMPL) para destravar a remoção nos consumidores.",
                        "Onda 3 (MOC & Event Loop): desacoplar `QObject`/`Q_OBJECT`/`signals`/`slots` e `QThread`/`QTimer` usando callbacks `std::function`, Observer puro e `std::thread`/`std::jthread`.",
                        "Onda 4 (UI/Subsistemas Tier 3): eliminar vazamentos Domínio→UI e manter QtWidgets/QML/Network/SQL isolados atrás de interfaces C++ puras até a substituição final da camada visual.",
                    ]
                    if session.strategy in ("remove_framework", "decouple_core")
                    else [
                        "Validar cada módulo Qt detectado e substituir APIs removidas ou legadas (`SIGNAL`/`SLOT` string-based, `QRegExp`, `QTextCodec`, `QtWebKit`) antes de avançar a versão principal.",
                    ],
                    limitations=[
                        "Análise estática/lexical não avalia semântica de copy-on-write (CoW) em runtime nem bindings dinâmicos QML; blocos já protegidos por `#if QT_VERSION` são contabilizados separadamente.",
                    ],
                    undetermined_items=undetermined,
                )
            )
