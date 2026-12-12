"""Modular Qt source, build-system, binary, and include-fan-in scanners (Phases 1-5)."""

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
    _QT_ARTIFACT_EXTS,
    _QT_CMAKE_AUTO_RE,
    _QT_CMAKE_FIND_RE,
    _QT_DELETE_LATER_RE,
    _QT_EVENT_LOOP_RE,
    _QT_FOREACH_RE,
    _QT_HEADER_EXTS,
    _QT_I18N_RE,
    _QT_MOC_RE,
    _QT_MODERN_CONNECT_RE,
    _QT_NETWORK_RE,
    _QT_PARENTED_NEW_RE,
    _QT_PRO_MODULES_RE,
    _QT_QPOINTER_RE,
    _QT_QRC_URI_RE,
    _QT_SETPARENT_RE,
    _QT_SETTINGS_RE,
    _QT_SIGNAL_SLOT_MACRO_RE,
    _QT_SQL_RE,
    _QT_UI_TYPE_RE,
    _QT_VERSION_HEX_RE,
    _QT_VERSION_STR_RE,
)
from hermitcore.plugins.qt.parsers import (
    _classify_qt_header,
    _decode_qt_hex_version,
    _is_domain_layer_path,
    _is_qt_version_guarded,
    _match_qt_lib,
    _parse_qrc_xml,
    _parse_ui_xml,
)
from hermitcore.plugins.qt.removal_analyzer import (
    QtLineIndex,
    analyze_qt_file_removal_profile,
)
from hermitcore.plugins.qt.state import QtAuditSession


def scan_qt_artifacts_and_versions(session: QtAuditSession) -> None:
        # 1. Inspect qglobal.h / qtversion.h and Qt artifact files (.pro/.pri/.ui/.qrc/.qml) + CMakeLists.txt
        for df in session.result.discovered_files:
            fname_l = Path(df.path).name.lower()
            ext_l = df.extension.lower()

            if fname_l in ("qglobal.h", "qtversion.h") and df.status != "skipped_too_large":
                try:
                    dec = read_text_safely(Path(df.path), max_bytes=session.max_bytes, fallback_encoding=session.config.fallback_encoding)
                    m_str = _QT_VERSION_STR_RE.search(dec.text)
                    m_hex = _QT_VERSION_HEX_RE.search(dec.text)
                    if m_str:
                        v = m_str.group(1)
                        session.detected_versions.add(v)
                        session.major_versions_seen.add(v.split(".", 1)[0])
                        session.version_source = "verified_locally"
                        ln = dec.text.count("\n", 0, m_str.start()) + 1
                        session.version_evidences.append(EvidenceItem(path=df.path, line_start=ln, snippet=m_str.group(0).strip()))
                    elif m_hex:
                        v = _decode_qt_hex_version(m_hex.group(1))
                        session.detected_versions.add(v)
                        session.major_versions_seen.add(v.split(".", 1)[0])
                        session.version_source = "verified_locally"
                        ln = dec.text.count("\n", 0, m_hex.start()) + 1
                        session.version_evidences.append(EvidenceItem(path=df.path, line_start=ln, snippet=m_hex.group(0).strip()))
                except Exception:
                    pass

            if ext_l in _QT_ARTIFACT_EXTS:
                session.qt_artifact_files[ext_l].append(df.path)
                if df.status == "unsupported":
                    df.status = "analyzed"
                    session.result.coverage.files_unsupported = max(0, session.result.coverage.files_unsupported - 1)
                    session.result.coverage.files_analyzed += 1

                scopes = session.scope_keys_for_file(df.path)
                if ext_l in (".ui", ".qrc", ".qml"):
                    mod_key = "QtQuick_Qml" if ext_l == ".qml" else "QtWidgets"
                    for sk in scopes:
                        session.record_scope_file(sk, df.path, 1)
                        session.proj_modules.setdefault(sk, set()).add(mod_key)
                        session.mod_proj_ids.setdefault(mod_key, set()).add(sk)
                        session.mod_files.setdefault(mod_key, set()).add(df.path)
                        evs = session.proj_ui_evs.setdefault(sk, [])
                        if len(evs) < 50:
                            evs.append(
                                EvidenceItem(
                                    path=df.path,
                                    line_start=1,
                                    snippet=f"Qt artifact ({ext_l}): {Path(df.path).name}",
                                )
                            )
                    if ext_l == ".qrc" and df.status != "skipped_too_large":
                        try:
                            dec = read_text_safely(Path(df.path), max_bytes=session.max_bytes, fallback_encoding=session.config.fallback_encoding)
                            uris = _parse_qrc_xml(dec.text)
                            session.qrc_files_parsed += 1
                            session.qrc_entries_total += len(uris)
                            for u_item in uris:
                                if len(session.qrc_entries_sample) < 25:
                                    session.qrc_entries_sample.append(u_item)
                        except Exception:
                            pass
                    elif ext_l == ".ui" and df.status != "skipped_too_large":
                        try:
                            dec = read_text_safely(Path(df.path), max_bytes=session.max_bytes, fallback_encoding=session.config.fallback_encoding)
                            cwidgets, hconns = _parse_ui_xml(dec.text)
                            session.ui_files_parsed += 1
                            session.ui_hidden_connections_total += hconns
                            rel_ui = session.rel_display(df.path)
                            safe_ui = session.safe_path(df.path)
                            for cw in cwidgets:
                                if len(session.ui_custom_widgets_all) < 30:
                                    session.ui_custom_widgets_all.append(
                                        {
                                            "class": cw["class"],
                                            "header": cw["header"],
                                            "path": safe_ui,
                                            "rel_path": rel_ui,
                                        }
                                    )
                            if (cwidgets or hconns > 0) and len(session.ui_form_samples) < 25:
                                session.ui_form_samples.append(
                                    {
                                        "path": safe_ui,
                                        "rel_path": rel_ui,
                                        "line": 1,
                                        "symbol": f"custom={len(cwidgets)}, conn={hconns}",
                                        "snippet": f"{Path(df.path).name} (custom widgets: {len(cwidgets)}, XML connections: {hconns})",
                                    }
                                )
                            for sk in scopes:
                                if cwidgets:
                                    session.proj_ui_custom_widgets.setdefault(sk, []).extend(cw["class"] for cw in cwidgets)
                                if hconns > 0:
                                    session.proj_ui_connections[sk] = session.proj_ui_connections.get(sk, 0) + hconns
                        except Exception:
                            pass
                elif ext_l in (".pro", ".pri") and df.status != "skipped_too_large":
                    try:
                        dec = read_text_safely(Path(df.path), max_bytes=session.max_bytes, fallback_encoding=session.config.fallback_encoding)
                        for m_qt in _QT_PRO_MODULES_RE.finditer(dec.text):
                            tokens = m_qt.group(1).split()
                            for tok in tokens:
                                tok_l = tok.lower().strip()
                                for mod_name, meta in session.qt_modules.items():
                                    if tok_l in {str(t).lower() for t in meta.get("qmake_tokens", [])}:
                                        for sk in scopes:
                                            session.proj_modules.setdefault(sk, set()).add(mod_name)
                                            session.mod_proj_ids.setdefault(mod_name, set()).add(sk)
                                            session.mod_files.setdefault(mod_name, set()).add(df.path)
                    except Exception:
                        pass

            if fname_l == "cmakelists.txt" and df.status != "skipped_too_large":
                try:
                    dec = read_text_safely(Path(df.path), max_bytes=session.max_bytes, fallback_encoding=session.config.fallback_encoding)
                    scopes = session.scope_keys_for_file(df.path)
                    for m_cm in _QT_CMAKE_FIND_RE.finditer(dec.text):
                        qt_pkg, args_txt = m_cm.groups()
                        qt_pkg_u = qt_pkg.upper()
                        if qt_pkg_u in ("QT4", "QT5", "QT6"):
                            maj = qt_pkg_u[-1]
                            session.major_versions_seen.add(maj)
                            if session.version_source == "not_detected":
                                session.version_source = "inferred_from_build_files"
                            ln = dec.text.count("\n", 0, m_cm.start()) + 1
                            session.version_evidences.append(
                                EvidenceItem(path=df.path, line_start=ln, snippet=m_cm.group(0).strip()[:180])
                            )
                        for mod_name, meta in session.qt_modules.items():
                            for comp in meta.get("cmake_components", []):
                                if re.search(rf"\b{re.escape(str(comp))}\b", args_txt):
                                    for sk in scopes:
                                        session.proj_modules.setdefault(sk, set()).add(mod_name)
                                        session.mod_proj_ids.setdefault(mod_name, set()).add(sk)
                                        session.mod_files.setdefault(mod_name, set()).add(df.path)
                    for m_auto in _QT_CMAKE_AUTO_RE.finditer(dec.text):
                        tok_auto = m_auto.group(1)
                        session.cmake_qt_files.add(df.path)
                        session.cmake_auto_counts[tok_auto] = session.cmake_auto_counts.get(tok_auto, 0) + 1
                        if len(session.cmake_samples) < 25:
                            ln_a = dec.text.count("\n", 0, m_auto.start()) + 1
                            session.cmake_samples.append(
                                {
                                    "path": session.safe_path(df.path),
                                    "rel_path": session.rel_display(df.path),
                                    "line": ln_a,
                                    "symbol": tok_auto,
                                    "snippet": tok_auto,
                                }
                            )
                except Exception:
                    pass


def scan_qt_includes(session: QtAuditSession) -> None:
        # 2. Scan #include directives for Qt headers + header leakage + domain->UI leaks
        for fpath, inc_list in session.artifacts.includes_by_file.items():
            scopes = session.scope_keys_for_file(fpath)
            is_header = Path(fpath).suffix.lower() in _QT_HEADER_EXTS
            rel_f = session.rel_display(fpath)
            is_domain_layer = _is_domain_layer_path(rel_f)
            for line_no, raw_inc, _delim, _res, guard in inc_list:
                inc_norm = raw_inc.replace("\\", "/").strip()
                mod_name = _classify_qt_header(inc_norm, session.qt_modules)
                if mod_name is None:
                    continue
                session.mod_files.setdefault(mod_name, set()).add(fpath)
                tier = int(session.qt_modules.get(mod_name, {}).get("removal_tier", 3))
                is_ui_mod = mod_name in ("QtWidgets", "QtGui", "QtQuick_Qml", "QtWebEngine", "QtSvg", "QtOpenGL")
                if is_domain_layer and is_ui_mod:
                    session.domain_leak_total += 1
                    session.domain_leak_files.add(fpath)
                    if len(session.domain_leak_samples) < 40:
                        session.domain_leak_samples.append(
                            {
                                "path": session.safe_path(fpath),
                                "rel_path": rel_f,
                                "line": line_no,
                                "symbol": f"{mod_name} (#include <{inc_norm}>)",
                                "snippet": f"#include <{inc_norm}>",
                            }
                        )
                for sk in scopes:
                    session.record_scope_file(sk, fpath, line_no)
                    session.proj_modules.setdefault(sk, set()).add(mod_name)
                    session.mod_proj_ids.setdefault(mod_name, set()).add(sk)
                    if is_header:
                        session.proj_header_has_qt.add(sk)
                        h_incs = session.proj_header_qt_includes.setdefault(sk, [])
                        if len(h_incs) < 12:
                            h_incs.append(
                                {
                                    "path": session.safe_path(fpath),
                                    "rel_path": rel_f,
                                    "line": line_no,
                                    "include": inc_norm,
                                    "module": mod_name,
                                }
                            )
                    else:
                        session.proj_impl_has_qt.add(sk)
                    if is_domain_layer and is_ui_mod:
                        session.proj_domain_leak_count[sk] = session.proj_domain_leak_count.get(sk, 0) + 1
                    if is_header:
                        evs = session.proj_header_leak_evs.setdefault(sk, [])
                        if len(evs) < 50:
                            evs.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=line_no,
                                    line_end=line_no,
                                    snippet=f"#include <{inc_norm}>",
                                    context=guard,
                                )
                            )
                    if tier == 3:
                        evs = session.proj_ui_evs.setdefault(sk, [])
                        if len(evs) < 50:
                            evs.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=line_no,
                                    line_end=line_no,
                                    snippet=f"#include <{inc_norm}> ({mod_name})",
                                    context=guard,
                                )
                            )


def scan_qt_cpp_symbols(session: QtAuditSession) -> None:
        # Precompile std-replaceable symbol patterns and breaking-API patterns
        std_regexes: list[tuple[str, re.Pattern[str]]] = [
            (
                group_name,
                re.compile(r"\b(?:" + "|".join(re.escape(s) for s in meta.get("symbols", [])) + r")\b"),
            )
            for group_name, meta in session.std_map.items()
            if meta.get("symbols")
        ]
        breaking_regex = (
            re.compile(r"\b(?:" + "|".join(re.escape(api) for api in session.breaking_apis.keys()) + r")\b")
            if session.breaking_apis
            else None
        )

        # 3. Scan comment/string-stripped C++ code for Qt symbols, MOC macros, SIGNAL/SLOT,
        #    event loop/threading, subsystems, domain->UI leaks, and breaking APIs
        for fpath, code_only in session.artifacts.sanitized_code_by_file.items():
            line_index = QtLineIndex.from_text(code_only)
            raw_lines = session.artifacts.raw_lines_by_file.get(fpath, [])
            line_guards = session.artifacts.line_guards_by_file.get(fpath, {})
            scopes = session.scope_keys_for_file(fpath)
            rel_f = session.rel_display(fpath)
            safe_f = session.safe_path(fpath)
            is_header_src = Path(fpath).suffix.lower() in _QT_HEADER_EXTS
            is_domain_layer = _is_domain_layer_path(rel_f)

            # 3a. Std-replaceable Qt types
            for group_name, pat in std_regexes:
                for m in pat.finditer(code_only):
                    sym = m.group(0)
                    ln = line_index.line_at(m.start())
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else sym
                    session.std_group_symbols_seen.setdefault(group_name, set()).add(sym)
                    session.mod_files.setdefault("QtCore", set()).add(fpath)
                    for sk in scopes:
                        session.record_scope_file(sk, fpath, ln)
                        session.proj_modules.setdefault(sk, set()).add("QtCore")
                        session.mod_proj_ids.setdefault("QtCore", set()).add(sk)
                        session.std_group_projs.setdefault(group_name, set()).add(sk)
                        session.proj_std_groups.setdefault(sk, set()).add(group_name)
                        if is_header_src:
                            session.proj_header_has_qt.add(sk)
                            session.proj_header_std_groups.setdefault(sk, set()).add(group_name)
                        else:
                            session.proj_impl_has_qt.add(sk)
                            session.proj_impl_std_groups.setdefault(sk, set()).add(group_name)
                        evs = session.proj_std_evs.setdefault(sk, [])
                        if len(evs) < 60:
                            evs.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=ln,
                                    line_end=ln,
                                    snippet=snip,
                                    context=line_guards.get(ln, ""),
                                )
                            )

            # 3b. MOC macros (Q_OBJECT, Q_GADGET, signals:, slots:)
            for m in _QT_MOC_RE.finditer(code_only):
                ln = line_index.line_at(m.start())
                snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0).strip()
                session.mod_files.setdefault("QtCore", set()).add(fpath)
                if len(session.moc_samples) < 35:
                    session.moc_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": m.group(0).strip(), "snippet": snip[:160]}
                    )
                for sk in scopes:
                    session.record_scope_file(sk, fpath, ln)
                    if is_header_src:
                        session.proj_header_has_qt.add(sk)
                    else:
                        session.proj_impl_has_qt.add(sk)
                    session.proj_modules.setdefault(sk, set()).add("QtCore")
                    session.mod_proj_ids.setdefault("QtCore", set()).add(sk)
                    evs = session.proj_moc_evs.setdefault(sk, [])
                    if len(evs) < 50:
                        evs.append(EvidenceItem(path=fpath, line_start=ln, line_end=ln, snippet=snip))

            # 3c. Legacy string-based SIGNAL() / SLOT() & modern pointer-to-member connect()
            for m in _QT_SIGNAL_SLOT_MACRO_RE.finditer(code_only):
                ln = line_index.line_at(m.start())
                snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0)
                session.legacy_connect_total += 1
                if len(session.legacy_connect_samples) < 35:
                    session.legacy_connect_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": "SIGNAL/SLOT", "snippet": snip[:160]}
                    )
                for sk in scopes:
                    session.record_scope_file(sk, fpath, ln)
                    evs = session.proj_sigslot_evs.setdefault(sk, [])
                    if len(evs) < 40:
                        evs.append(EvidenceItem(path=fpath, line_start=ln, line_end=ln, snippet=snip))

            for m in _QT_MODERN_CONNECT_RE.finditer(code_only):
                session.modern_connect_total += 1
                for sk in scopes:
                    session.proj_modern_connect_count[sk] = session.proj_modern_connect_count.get(sk, 0) + 1

            # 3d. Event loop & Qt threading coupling
            for m in _QT_EVENT_LOOP_RE.finditer(code_only):
                sym = m.group(0)
                ln = line_index.line_at(m.start())
                snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else sym
                session.event_loop_total += 1
                session.event_loop_files.add(fpath)
                session.event_loop_symbols[sym] = session.event_loop_symbols.get(sym, 0) + 1
                if len(session.event_loop_samples) < 40:
                    session.event_loop_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": sym, "snippet": snip[:160]}
                    )
                for sk in scopes:
                    session.record_scope_file(sk, fpath, ln)
                    session.proj_event_loop_count[sk] = session.proj_event_loop_count.get(sk, 0) + 1

            # 3e. Domain -> UI boundary leaks via UI widget types inside domain/core/base files
            if is_domain_layer:
                file_had_leak = fpath in session.domain_leak_files
                for m in _QT_UI_TYPE_RE.finditer(code_only):
                    sym = m.group(0)
                    ln = line_index.line_at(m.start())
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else sym
                    session.domain_leak_total += 1
                    session.domain_leak_files.add(fpath)
                    if not file_had_leak and len(session.domain_leak_samples) < 40:
                        session.domain_leak_samples.append(
                            {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": sym, "snippet": snip[:160]}
                        )
                        file_had_leak = True
                    for sk in scopes:
                        session.record_scope_file(sk, fpath, ln)
                        session.proj_domain_leak_count[sk] = session.proj_domain_leak_count.get(sk, 0) + 1

            # 3f. Subsystems: i18n, QSettings, QtNetwork, QtSql (only if file already touches Qt or matches strong Qt type)
            for m in _QT_SETTINGS_RE.finditer(code_only):
                session.settings_total += 1
                if len(session.subsystem_samples) < 35:
                    ln = line_index.line_at(m.start())
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else "QSettings"
                    session.subsystem_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": "QSettings (Persistência)", "snippet": snip[:160]}
                    )
            for m in _QT_NETWORK_RE.finditer(code_only):
                session.network_total += 1
                if len(session.subsystem_samples) < 35:
                    ln = line_index.line_at(m.start())
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0)
                    session.subsystem_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": f"{m.group(0)} (QtNetwork)", "snippet": snip[:160]}
                    )
            for m in _QT_SQL_RE.finditer(code_only):
                session.sql_total += 1
                if len(session.subsystem_samples) < 35:
                    ln = line_index.line_at(m.start())
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0)
                    session.subsystem_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": f"{m.group(0)} (QtSql)", "snippet": snip[:160]}
                    )
            if any(sk in session.proj_modules for sk in scopes):
                i18n_hits = list(_QT_I18N_RE.finditer(code_only))
                if i18n_hits:
                    session.i18n_total += len(i18n_hits)

                # Wave 2a: Q_FOREACH / foreach macro (record under QT-STD-REPLACEABLE for automated .diff patches)
                for m_fe in _QT_FOREACH_RE.finditer(code_only):
                    ln_fe = code_only.count("\n", 0, m_fe.start()) + 1
                    snip_fe = raw_lines[ln_fe - 1].strip() if ln_fe <= len(raw_lines) else m_fe.group(0)
                    for sk in scopes:
                        session.record_scope_file(sk, fpath, ln_fe)
                        evs = session.proj_std_evs.setdefault(sk, [])
                        if len(evs) < 60:
                            evs.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=ln_fe,
                                    line_end=ln_fe,
                                    snippet=snip_fe,
                                    context=line_guards.get(ln_fe, ""),
                                )
                            )

                # Wave 2b: .qrc embedded resource URIs (":/..." or "qrc:/...") in raw source lines
                for ln_idx, raw_ln in enumerate(raw_lines, start=1):
                    stripped_ln = raw_ln.lstrip()
                    if stripped_ln.startswith(("//", "/*", "*")):
                        continue
                    for m_qrc in _QT_QRC_URI_RE.finditer(raw_ln):
                        uri_lit = m_qrc.group(0)
                        # Skip common URL schemes accidentally containing ':/' if preceded by word chars like http://
                        if m_qrc.start() > 0 and raw_ln[m_qrc.start() - 1].isalnum():
                            continue
                        session.cpp_qrc_uri_total += 1
                        session.cpp_qrc_uri_files.add(fpath)
                        if len(session.cpp_qrc_uri_samples) < 30:
                            session.cpp_qrc_uri_samples.append(
                                {
                                    "path": safe_f,
                                    "rel_path": rel_f,
                                    "line": ln_idx,
                                    "symbol": uri_lit[:48],
                                    "snippet": raw_ln.strip()[:160],
                                }
                            )
                        for sk in scopes:
                            session.record_scope_file(sk, fpath, ln_idx)
                            evs_q = session.proj_qrc_evs.setdefault(sk, [])
                            if len(evs_q) < 30:
                                evs_q.append(
                                    EvidenceItem(
                                        path=fpath,
                                        line_start=ln_idx,
                                        line_end=ln_idx,
                                        snippet=raw_ln.strip()[:180],
                                        context=line_guards.get(ln_idx, ""),
                                    )
                                )

                # Wave 2c: QObject parent-child lifetime ownership / deleteLater() / QPointer<T> / setParent()
                for kind_lbl, pat_own in (
                    ("deleteLater()", _QT_DELETE_LATER_RE),
                    ("QPointer<T>", _QT_QPOINTER_RE),
                    ("setParent()", _QT_SETPARENT_RE),
                    ("new T(..., this)", _QT_PARENTED_NEW_RE),
                ):
                    for m_own in pat_own.finditer(code_only):
                        ln_o = code_only.count("\n", 0, m_own.start()) + 1
                        snip_o = raw_lines[ln_o - 1].strip() if ln_o <= len(raw_lines) else m_own.group(0)
                        session.ownership_total += 1
                        session.ownership_files.add(fpath)
                        if kind_lbl == "deleteLater()":
                            session.ownership_delete_later += 1
                        elif kind_lbl == "QPointer<T>":
                            session.ownership_qpointer += 1
                        elif kind_lbl == "setParent()":
                            session.ownership_set_parent += 1
                        else:
                            session.ownership_parented_new += 1
                        if len(session.ownership_samples) < 35:
                            session.ownership_samples.append(
                                {
                                    "path": safe_f,
                                    "rel_path": rel_f,
                                    "line": ln_o,
                                    "symbol": kind_lbl,
                                    "snippet": snip_o[:160],
                                }
                            )
                        for sk in scopes:
                            session.record_scope_file(sk, fpath, ln_o)
                            evs_o = session.proj_ownership_evs.setdefault(sk, [])
                            if len(evs_o) < 30:
                                evs_o.append(
                                    EvidenceItem(
                                        path=fpath,
                                        line_start=ln_o,
                                        line_end=ln_o,
                                        snippet=snip_o[:180],
                                        context=line_guards.get(ln_o, ""),
                                    )
                                )

            # 3g. Qt 4/5 -> Qt 6 breaking/removed APIs (skip lines already isolated by #if QT_VERSION guards)
            if breaking_regex is not None:
                for m in breaking_regex.finditer(code_only):
                    api = m.group(0)
                    ln = line_index.line_at(m.start())
                    ln_guard = line_guards.get(ln, "")
                    if _is_qt_version_guarded(ln_guard):
                        session.guarded_breaking_count += 1
                        continue
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else api
                    session.breaking_api_counts[api] = session.breaking_api_counts.get(api, 0) + 1
                    b_samps = session.breaking_api_samples.setdefault(api, [])
                    if len(b_samps) < 10:
                        b_samps.append(
                            {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": api, "snippet": snip[:160]}
                        )
                    for sk in scopes:
                        session.record_scope_file(sk, fpath, ln)
                        session.proj_breaking_names.setdefault(sk, set()).add(api)
                        evs = session.proj_breaking_evs.setdefault(sk, [])
                        if len(evs) < 40:
                            evs.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=ln,
                                    line_end=ln,
                                    snippet=snip,
                                    context=ln_guard,
                                )
                            )

            # 3h. Per-file Qt contamination profile & contextless lambda connect traps
            qt_incs_for_file = tuple(
                inc[1]
                for inc in session.artifacts.includes_by_file.get(fpath, [])
                if len(inc) >= 2 and isinstance(inc[1], str) and inc[1].startswith("Q")
            )
            profile = analyze_qt_file_removal_profile(
                file_path=fpath,
                sanitized_code=code_only,
                raw_lines=raw_lines,
                qt_includes=qt_incs_for_file,
                project_has_qt=any(sk in session.proj_modules for sk in scopes),
            )
            cls_key = profile.classification
            session.file_contamination_counts[cls_key] = (
                session.file_contamination_counts.get(cls_key, 0) + 1
            )
            if profile.is_hybrid_ui_logic and len(session.hybrid_ui_logic_files) < 50:
                session.hybrid_ui_logic_files.append(
                    {
                        "path": safe_f,
                        "rel_path": rel_f,
                        "classification": cls_key,
                        "traps_count": len(profile.traps),
                    }
                )
            for trap in profile.traps:
                if trap.trap_kind == "contextless_lambda_connect":
                    session.contextless_lambda_connect_total += 1
                    if len(session.contextless_lambda_connect_samples) < 30:
                        session.contextless_lambda_connect_samples.append(
                            {
                                "path": safe_f,
                                "rel_path": rel_f,
                                "line": trap.line,
                                "symbol": trap.symbol,
                                "snippet": trap.snippet[:160],
                            }
                        )


def scan_qt_binaries_and_fanin(session: QtAuditSession, consolidator: AuditConsolidator) -> None:
        # 4. Scan project link dependencies and binaries for Qt libraries & Debug/Release mismatch
        session.qt_libs_seen: set[str] = set()
        for proj in session.result.projects:
            for cfg_name, cd in proj.configurations.items():
                is_debug_cfg = "debug" in cd.configuration.lower()
                is_release_cfg = "release" in cd.configuration.lower()
                mismatch_evs: list[EvidenceItem] = []
                for dep_rv in cd.link_dependencies:
                    dname = Path(dep_rv.raw.replace("\\", "/")).name
                    matched = _match_qt_lib(dname, session.qt_modules)
                    if matched is None:
                        continue
                    mod_name, major, is_dbg_lib = matched
                    session.qt_libs_seen.add(dname)
                    session.proj_modules.setdefault(proj.id, set()).add(mod_name)
                    session.mod_proj_ids.setdefault(mod_name, set()).add(proj.id)
                    if major:
                        session.major_versions_seen.add(major)
                        if session.version_source == "not_detected":
                            session.version_source = "inferred_from_lib_names"
                        session.version_evidences.append(
                            EvidenceItem(
                                path=proj.path,
                                line_start=int(cd.raw_properties.get("_line", "1")),
                                snippet=f"{proj.name} [{cfg_name}] links {dname}",
                                property_name="AdditionalDependencies",
                            )
                        )
                    if (is_debug_cfg and not is_dbg_lib) or (is_release_cfg and is_dbg_lib):
                        mismatch_evs.append(
                            EvidenceItem(
                                path=proj.path,
                                line_start=int(cd.raw_properties.get("_line", "1")),
                                snippet=f"Configuration '{cfg_name}' links Qt library '{dname}'",
                                property_name="AdditionalDependencies",
                                context=cfg_name,
                            )
                        )
                if mismatch_evs:
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-DEBUG-RELEASE-LIB-MISMATCH",
                            title=f"Qt Debug/Release Library Mismatch in {proj.name} [{cfg_name}]",
                            description=f"Configuration '{cfg_name}' links mismatched Qt Debug/Release library suffix.",
                            category="third_party_qt",
                            severity="High",
                            confidence="High",
                            status="Confirmed",
                            evidence=mismatch_evs,
                            affected_projects=[proj.name],
                            affected_project_ids=[proj.id],
                            affected_solutions=session.context.solutions_for_projects([proj]),
                            affected_configurations=[cfg_name],
                            impact="Linking Qt Debug and Release libraries across mismatched CRT builds causes heap corruption and crashes.",
                            recommendation="Use Qt *d.lib exclusively in Debug configurations and non-d .lib in Release configurations.",
                            false_positive_notes="Non-standard configuration name.",
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

        session.any_qt_detected = bool(
            session.proj_modules
            or session.detected_versions
            or session.major_versions_seen
            or session.qt_libs_seen
            or any(session.qt_artifact_files.values())
        )
        if not session.any_qt_detected:
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.qt",
                    dimension="technology_plugin",
                    display_name=QT_DISPLAY_NAME,
                    summary="Nenhum uso do framework Qt (4, 5 ou 6) foi detectado nos arquivos e dependências analisados.",
                    detected=False,
                    metrics={"detected": False, "strategy": session.strategy},
                )
            )
            return

        # 5. Multi-version Qt check
        if len(session.major_versions_seen) > 1:
            consolidator.add_finding(
                Finding(
                    finding_id="F-QT-TMP",
                    rule_id="DEP-QT-MULTI-VERSION",
                    title=f"Multiple Qt Major Versions Coexisting: {', '.join(f'Qt {v}' for v in sorted(session.major_versions_seen))}",
                    description="Distinct Qt major versions were referenced across headers, build files, or linked libraries.",
                    category="third_party_qt",
                    severity="High",
                    confidence="High",
                    status="Confirmed",
                    evidence=session.version_evidences[:25],
                    impact="Mixing Qt major versions in one application causes ABI crashes and ODR conflicts.",
                    recommendation="Standardize Qt version per binary or prioritize removing legacy Qt version dependencies first.",
                    false_positive_notes="Archived or inactive folders under the audited root.",
                    origin_component="plugin.qt",
                    origin_dimension="technology_plugin",
                    evidence_nature="observed_fact",
                )
            )

        # 5b. Compute real incoming #include fan-in per scope (critical for CMake / unowned logical units)
        file_canon_to_scopes: dict[str, set[str]] = {}
        rel_suffix_to_scopes: dict[str, set[str]] = {}
        basename_to_scopes: dict[str, set[str]] = {}

        for sk, fset in session.scope_files.items():
            for fp in fset:
                file_canon_to_scopes.setdefault(canonical_key(fp), set()).add(sk)
                rel_l = session.rel_display(fp).replace("\\", "/").lower()
                parts = [seg for seg in rel_l.split("/") if seg]
                for idx in range(len(parts)):
                    suffix = "/".join(parts[idx:])
                    rel_suffix_to_scopes.setdefault(suffix, set()).add(sk)
                if parts:
                    basename_to_scopes.setdefault(parts[-1], set()).add(sk)

        session.include_fan_in_by_scope: dict[str, set[str]] = {}
        session.includer_label_by_scope: dict[str, str] = {}
        for includer_path, inc_list in session.artifacts.includes_by_file.items():
            includer_scopes = set(session.scope_keys_for_file(includer_path))
            inc_rel = session.rel_display(includer_path)
            for inc_sk in includer_scopes:
                if inc_sk not in session.includer_label_by_scope:
                    inc_proj = session.context.get_project(inc_sk)
                    if inc_proj is not None:
                        session.includer_label_by_scope[inc_sk] = inc_proj.name
                    elif inc_sk.startswith("__unit__:"):
                        rp = Path(inc_rel)
                        session.includer_label_by_scope[inc_sk] = (
                            (rp.parent / rp.stem).as_posix() if str(rp.parent) not in ("", ".") else rp.stem
                        )
                    else:
                        session.includer_label_by_scope[inc_sk] = inc_rel
            for _ln, raw_inc, _delim, resolved_path, _guard in inc_list:
                target_scopes: set[str] | None = None
                if resolved_path:
                    target_scopes = file_canon_to_scopes.get(canonical_key(resolved_path))
                if not target_scopes:
                    inc_norm = raw_inc.replace("\\", "/").strip().lstrip("./").lower()
                    if inc_norm:
                        target_scopes = rel_suffix_to_scopes.get(inc_norm)
                        if not target_scopes:
                            bname = inc_norm.rsplit("/", 1)[-1]
                            cand = basename_to_scopes.get(bname)
                            if cand and len(cand) == 1:
                                target_scopes = cand
                if target_scopes:
                    for ts in target_scopes:
                        external = includer_scopes - {ts}
                        if external:
                            session.include_fan_in_by_scope.setdefault(ts, set()).update(external)
