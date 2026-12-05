"""Version-agnostic Qt (4/5/6) technology plugin supporting gradual framework removal, upgrade, and audit."""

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
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition
from hermitcore.util.encoding import read_text_safely

VALID_QT_STRATEGIES = ("remove_framework", "upgrade", "audit_only")

_QT_VERSION_STR_RE = re.compile(r'#\s*define\s+QT_VERSION_STR\s+"([0-9]+\.[0-9]+(?:\.[0-9]+)?)"')
_QT_VERSION_HEX_RE = re.compile(r"#\s*define\s+QT_VERSION\s+0x([0-9A-Fa-f]{6})")
_QT_LIB_RE = re.compile(
    r"^(?:lib)?qt([456])?([a-z0-9_]+?)(4|5|6)?(d)?\.(?:lib|dll|so|dylib|a)$",
    re.IGNORECASE,
)
_QT_CMAKE_FIND_RE = re.compile(
    r"find_package\s*\(\s*(Qt[456]|QT)\b([^)]*)\)",
    re.IGNORECASE | re.DOTALL,
)
_QT_PRO_MODULES_RE = re.compile(r"^[ \t]*QT[ \t]*(?:\+|-)?=[ \t]*(.+)$", re.MULTILINE)
_QT_MOC_RE = re.compile(
    r"\b(?:Q_OBJECT|Q_GADGET|Q_PROPERTY|Q_INVOKABLE|Q_SIGNALS|Q_SLOTS)\b"
    r"|^[ \t]*(?:public|protected|private)?[ \t]*(?:signals|slots)[ \t]*:",
    re.MULTILINE,
)
_QT_SIGNAL_SLOT_MACRO_RE = re.compile(r"\b(?:SIGNAL|SLOT)\s*\([^)]*\)")
_QT_INCLUDE_RE = re.compile(
    r"^(?:qt[a-z0-9_]*/q[a-z0-9_.]*|q[a-z][a-z0-9_]*(?:\.h)?)$",
    re.IGNORECASE,
)
_QT_HEADER_EXTS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"})
_QT_ARTIFACT_EXTS = frozenset({".pro", ".pri", ".ui", ".qrc", ".qml"})

QT_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="QT-STD-REPLACEABLE",
        title="Qt Core Utility/Container/Concurrency APIs Replaceable by C++ Standard Library",
        description=(
            "Project uses Qt utility types (QString, QVector/QList/QMap/QHash, QFile/QDir, "
            "QThread/QMutex, QSharedPointer, QRegularExpression, QDateTime, QVariant) that have "
            "direct C++11/17/20 Standard Library equivalents."
        ),
        category="third_party_qt",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".cpp", ".cc", ".cxx", ".h", ".hpp", ".hxx"),
        detection_method="plugin",
        pattern=None,
        message="Qt APIs replaceable by C++ Standard Library detected.",
        investigation_guidance=(
            "Migrate leaf projects (Tier 1) first using the Qt -> std:: replacement map, verifying "
            "UTF-8/UTF-16 string boundaries and copy-on-write vs move semantics."
        ),
        false_positives="Code inside a Qt-only UI adapter layer where QString avoids repeated conversions.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="QT-HEADER-LEAKAGE",
        title="Qt Types or Headers Exposed in Project Header Files (Coupling Leakage)",
        description=(
            "Header files (.h/.hpp) directly include Qt headers or expose Qt types, propagating "
            "Qt build and ABI dependencies to every downstream consumer project."
        ),
        category="third_party_qt",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".h", ".hh", ".hpp", ".hxx"),
        detection_method="plugin",
        pattern=None,
        message="Qt dependency leaks through header file(s) into downstream consumers.",
        investigation_guidance=(
            "Replace Qt types in public headers with standard C++ types (std::string, std::vector, "
            "std::filesystem::path) or hide Qt behind PIMPL/interfaces before removing Qt from consumers."
        ),
        false_positives="Private internal UI headers (.h) never included outside the GUI module.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="QT-MOC-COUPLING",
        title="Qt Meta-Object System (Q_OBJECT / Signals & Slots) Coupling",
        description=(
            "Project relies on Qt Meta-Object Compiler (moc) macros (Q_OBJECT, Q_GADGET, Q_PROPERTY, "
            "signals/slots), which cannot be replaced directly by the C++ Standard Library."
        ),
        category="third_party_qt",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cpp", ".cc", ".cxx", ".h", ".hpp", ".hxx"),
        detection_method="plugin",
        pattern=None,
        message="Qt Meta-Object System (MOC) coupling detected.",
        investigation_guidance=(
            "Decouple non-UI classes from QObject by replacing signals/slots with callbacks "
            "(std::function), a lightweight observer/signal library, or explicit interfaces, then remove moc build steps."
        ),
        false_positives="None when Q_OBJECT/Q_GADGET is actively compiled with moc.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="QT-UI-NO-STD-EQUIVALENT",
        title="Qt UI / QML / Resources / Network / SQL Without C++ Standard Library Equivalent",
        description=(
            "Project depends on Qt subsystems without C++ Standard Library equivalents "
            "(QtWidgets, QtGui, QtQuick/QML, .ui, .qrc, QtNetwork, QtSql, QtXml, QtWebEngine/WebKit)."
        ),
        category="third_party_qt",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cpp", ".h", ".hpp", ".ui", ".qrc", ".qml", ".pro"),
        detection_method="plugin",
        pattern=None,
        message="Non-standard-replaceable Qt UI/subsystem dependency detected.",
        investigation_guidance=(
            "Separate domain logic from UI/IO behind pure C++ interfaces first; then evaluate targeted "
            "replacements per subsystem (e.g., native/ImGui/wxWidgets for UI, Asio/libcurl for HTTP, SQLite/ODBC for SQL)."
        ),
        false_positives="Test or prototype UI projects that are out of removal scope.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="QT-LEGACY-STRING-CONNECT",
        title="String-Based Qt SIGNAL() / SLOT() Macro Connection",
        description=(
            "Legacy SIGNAL(...)/SLOT(...) macro syntax resolves method signatures dynamically at runtime "
            "instead of compile time, hindering safe refactoring and static verification."
        ),
        category="third_party_qt",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".cpp", ".cc", ".cxx", ".h", ".hpp"),
        detection_method="plugin",
        pattern=None,
        message="Legacy string-based SIGNAL()/SLOT() connection detected.",
        investigation_guidance=(
            "Convert to compile-time checked function-pointer connect() or lambdas/std::function callbacks "
            "before decoupling or upgrading Qt."
        ),
        false_positives="Dynamic QML/meta-object connections where signature is only known at runtime.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="QT-UPGRADE-BREAKING-API",
        title="Qt API or Module Removed/Deprecated Across Major Versions (Qt 4/5 -> Qt 6)",
        description=(
            "Code uses Qt APIs or modules removed or moved to Qt5Compat in Qt 6 "
            "(e.g., QRegExp, QTextCodec, QDesktopWidget, QLinkedList, QStringRef, QMatrix, QtWebKit, QtScript)."
        ),
        category="third_party_qt",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cpp", ".cc", ".cxx", ".h", ".hpp"),
        detection_method="plugin",
        pattern=None,
        message="Qt major-version breaking/deprecated API detected.",
        investigation_guidance="Migrate each legacy API to its Qt 6 or C++ Standard Library replacement before upgrading.",
        false_positives="Inactive #if QT_VERSION < QT_VERSION_CHECK(...) compatibility branches.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="DEP-QT-MULTI-VERSION",
        title="Multiple Qt Major Versions Coexisting in Audited Workspace",
        description="Distinct Qt major versions (e.g. Qt 4, Qt 5, Qt 6) were detected across headers, build files, or linked libraries.",
        category="third_party_qt",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".h", ".vcproj", ".vcxproj", ".pro", ".txt"),
        detection_method="plugin",
        pattern=None,
        message="Multiple Qt major versions detected in the same workspace.",
        investigation_guidance="Audit which projects depend on each Qt major version and avoid linking incompatible Qt ABIs in one binary.",
        false_positives="Archived third_party Qt folders not referenced by active builds.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="QT-DEBUG-RELEASE-LIB-MISMATCH",
        title="Qt Debug/Release Library Linkage Mismatch",
        description="Build configuration links a Qt Debug library (*d.lib) in Release or a Release library in Debug.",
        category="third_party_qt",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".vcproj", ".vcxproj"),
        detection_method="plugin",
        pattern=None,
        message="Qt library Debug/Release suffix mismatches build configuration.",
        investigation_guidance="Align Qt *d.lib libraries strictly with Debug configurations and non-d libraries with Release to avoid heap/CRT crashes.",
        false_positives="Custom configuration names that do not indicate Debug/Release semantics.",
        validation_status="validated",
    ),
)


def load_qt_knowledge() -> dict[str, Any]:
    """Load offline Qt module, std:: migration, and breaking-API knowledge bundled with this plugin."""
    pkg = resources.files("hermitcore.plugins.qt")
    raw = json.loads((pkg / "knowledge.json").read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


def _decode_qt_hex_version(hex_str: str) -> str:
    val = int(hex_str, 16)
    major = (val >> 16) & 0xFF
    minor = (val >> 8) & 0xFF
    patch = val & 0xFF
    return f"{major}.{minor}.{patch}"


def _classify_qt_header(inc_norm: str, qt_modules: dict[str, dict[str, Any]]) -> str | None:
    inc_l = inc_norm.lower()
    base_l = Path(inc_l).name
    stem_l = Path(inc_l).stem
    for mod_name, meta in qt_modules.items():
        for pref in meta.get("header_prefixes", []):
            p_l = str(pref).lower()
            if inc_l.startswith(p_l) or base_l.startswith(p_l) or stem_l == p_l:
                return mod_name
    # Catch-all for explicit Qt module path prefixes like <QtSomething/...>
    if inc_l.startswith("qt") and "/" in inc_l:
        return inc_norm.split("/", 1)[0]
    return None


def _match_qt_lib(dep_name: str, qt_modules: dict[str, dict[str, Any]]) -> tuple[str, str | None, bool] | None:
    """Return `(module_name, major_version_or_none, is_debug_lib)` if `dep_name` is a Qt library."""
    m = _QT_LIB_RE.match(dep_name)
    if not m:
        return None
    ver_prefix, core_part, ver_suffix, dbg_flag = m.groups()
    major = ver_prefix or ver_suffix
    # Avoid false positives on unrelated libs starting with 'qt' unless major version or known Qt stem matches
    stem_no_ext = Path(dep_name).stem.lower()
    stem_no_dbg = stem_no_ext[:-1] if dbg_flag and stem_no_ext.endswith("d") else stem_no_ext
    for mod_name, meta in qt_modules.items():
        stems = {str(s).lower() for s in meta.get("lib_stems", [])}
        if stem_no_dbg in stems or stem_no_ext in stems:
            return mod_name, major, bool(dbg_flag)
    if major and core_part.lower() in {
        "core", "gui", "widgets", "network", "sql", "xml", "quick", "qml",
        "concurrent", "test", "opengl", "multimedia", "svg", "printsupport",
        "webkit", "webengine", "webenginewidgets", "core5compat", "script",
    }:
        return f"Qt{core_part.capitalize()}", major, bool(dbg_flag)
    return None


class QtPlugin:
    """Version-agnostic Qt (4/5/6) technology plugin with configurable strategy (`remove_framework`, `upgrade`, `audit_only`)."""

    component_id = "qt"
    display_name = "Qt Framework"
    supported_languages = ("cpp",)

    def get_rules(self) -> list[RuleDefinition]:
        return list(QT_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        result = context.result
        config = context.config
        kb = load_qt_knowledge()
        qt_modules: dict[str, dict[str, Any]] = kb.get("qt_modules", {})
        std_map: dict[str, dict[str, Any]] = kb.get("std_migration_map", {})
        breaking_apis: dict[str, dict[str, Any]] = kb.get("upgrade_breaking_apis", {})

        plugin_cfg = context.plugin_settings("qt")
        strategy = str(plugin_cfg.get("strategy", "remove_framework")).strip().lower()
        if strategy not in VALID_QT_STRATEGIES:
            strategy = "remove_framework"

        artifacts: LexicalScanArtifacts = context.shared_artifacts.get(
            "c_family_lexical", LexicalScanArtifacts()
        )
        context.rebuild_indexes()
        max_bytes = int(config.max_file_size_mb * 1024 * 1024)

        # Trackers keyed canonically by project.id (never colliding on duplicate names)
        detected_versions: set[str] = set()
        major_versions_seen: set[str] = set()
        version_evidences: list[EvidenceItem] = []
        version_source = "not_detected"

        mod_files: dict[str, set[str]] = {}
        mod_proj_ids: dict[str, set[str]] = {}
        proj_modules: dict[str, set[str]] = {}

        # Std-replaceable hits per project and per std group
        std_group_projs: dict[str, set[str]] = {}
        std_group_symbols_seen: dict[str, set[str]] = {}
        proj_std_evs: dict[str, list[EvidenceItem]] = {}
        proj_std_groups: dict[str, set[str]] = {}

        # Header leakage, MOC, UI/no-std, legacy SIGNAL/SLOT, and upgrade breaking APIs per project
        proj_header_leak_evs: dict[str, list[EvidenceItem]] = {}
        proj_moc_evs: dict[str, list[EvidenceItem]] = {}
        proj_ui_evs: dict[str, list[EvidenceItem]] = {}
        proj_sigslot_evs: dict[str, list[EvidenceItem]] = {}
        proj_breaking_evs: dict[str, list[EvidenceItem]] = {}
        proj_breaking_names: dict[str, set[str]] = {}

        qt_artifact_files: dict[str, list[str]] = {ext: [] for ext in sorted(_QT_ARTIFACT_EXTS)}

        def _scope_keys_for_file(fpath: str) -> list[str]:
            owning = context.projects_for_file(fpath)
            if owning:
                return [p.id for p in owning]
            return [f"__unowned__:{fpath}"]

        # 1. Inspect qglobal.h / qtversion.h and Qt artifact files (.pro/.pri/.ui/.qrc/.qml) + CMakeLists.txt
        for df in result.discovered_files:
            fname_l = Path(df.path).name.lower()
            ext_l = df.extension.lower()

            if fname_l in ("qglobal.h", "qtversion.h") and df.status != "skipped_too_large":
                try:
                    dec = read_text_safely(Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding)
                    m_str = _QT_VERSION_STR_RE.search(dec.text)
                    m_hex = _QT_VERSION_HEX_RE.search(dec.text)
                    if m_str:
                        v = m_str.group(1)
                        detected_versions.add(v)
                        major_versions_seen.add(v.split(".", 1)[0])
                        version_source = "verified_locally"
                        ln = dec.text.count("\n", 0, m_str.start()) + 1
                        version_evidences.append(EvidenceItem(path=df.path, line_start=ln, snippet=m_str.group(0).strip()))
                    elif m_hex:
                        v = _decode_qt_hex_version(m_hex.group(1))
                        detected_versions.add(v)
                        major_versions_seen.add(v.split(".", 1)[0])
                        version_source = "verified_locally"
                        ln = dec.text.count("\n", 0, m_hex.start()) + 1
                        version_evidences.append(EvidenceItem(path=df.path, line_start=ln, snippet=m_hex.group(0).strip()))
                except Exception:
                    pass

            if ext_l in _QT_ARTIFACT_EXTS:
                qt_artifact_files[ext_l].append(df.path)
                if df.status == "unsupported":
                    df.status = "analyzed"
                    result.coverage.files_unsupported = max(0, result.coverage.files_unsupported - 1)
                    result.coverage.files_analyzed += 1

                scopes = _scope_keys_for_file(df.path)
                if ext_l in (".ui", ".qrc", ".qml"):
                    mod_key = "QtQuick_Qml" if ext_l == ".qml" else "QtWidgets"
                    for sk in scopes:
                        proj_modules.setdefault(sk, set()).add(mod_key)
                        mod_proj_ids.setdefault(mod_key, set()).add(sk)
                        mod_files.setdefault(mod_key, set()).add(df.path)
                        evs = proj_ui_evs.setdefault(sk, [])
                        if len(evs) < 50:
                            evs.append(
                                EvidenceItem(
                                    path=df.path,
                                    line_start=1,
                                    snippet=f"Qt artifact ({ext_l}): {Path(df.path).name}",
                                )
                            )
                elif ext_l in (".pro", ".pri") and df.status != "skipped_too_large":
                    try:
                        dec = read_text_safely(Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding)
                        for m_qt in _QT_PRO_MODULES_RE.finditer(dec.text):
                            tokens = m_qt.group(1).split()
                            for tok in tokens:
                                tok_l = tok.lower().strip()
                                for mod_name, meta in qt_modules.items():
                                    if tok_l in {str(t).lower() for t in meta.get("qmake_tokens", [])}:
                                        for sk in scopes:
                                            proj_modules.setdefault(sk, set()).add(mod_name)
                                            mod_proj_ids.setdefault(mod_name, set()).add(sk)
                                            mod_files.setdefault(mod_name, set()).add(df.path)
                    except Exception:
                        pass

            if fname_l == "cmakelists.txt" and df.status != "skipped_too_large":
                try:
                    dec = read_text_safely(Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding)
                    scopes = _scope_keys_for_file(df.path)
                    for m_cm in _QT_CMAKE_FIND_RE.finditer(dec.text):
                        qt_pkg, args_txt = m_cm.groups()
                        qt_pkg_u = qt_pkg.upper()
                        if qt_pkg_u in ("QT4", "QT5", "QT6"):
                            maj = qt_pkg_u[-1]
                            major_versions_seen.add(maj)
                            if version_source == "not_detected":
                                version_source = "inferred_from_build_files"
                            ln = dec.text.count("\n", 0, m_cm.start()) + 1
                            version_evidences.append(
                                EvidenceItem(path=df.path, line_start=ln, snippet=m_cm.group(0).strip()[:180])
                            )
                        for mod_name, meta in qt_modules.items():
                            for comp in meta.get("cmake_components", []):
                                if re.search(rf"\b{re.escape(str(comp))}\b", args_txt):
                                    for sk in scopes:
                                        proj_modules.setdefault(sk, set()).add(mod_name)
                                        mod_proj_ids.setdefault(mod_name, set()).add(sk)
                                        mod_files.setdefault(mod_name, set()).add(df.path)
                except Exception:
                    pass

        # 2. Scan #include directives for Qt headers + header leakage
        for fpath, inc_list in artifacts.includes_by_file.items():
            scopes = _scope_keys_for_file(fpath)
            is_header = Path(fpath).suffix.lower() in _QT_HEADER_EXTS
            for line_no, raw_inc, _delim, _res, guard in inc_list:
                inc_norm = raw_inc.replace("\\", "/").strip()
                mod_name = _classify_qt_header(inc_norm, qt_modules)
                if mod_name is None:
                    continue
                mod_files.setdefault(mod_name, set()).add(fpath)
                tier = int(qt_modules.get(mod_name, {}).get("removal_tier", 3))
                for sk in scopes:
                    proj_modules.setdefault(sk, set()).add(mod_name)
                    mod_proj_ids.setdefault(mod_name, set()).add(sk)
                    if is_header:
                        evs = proj_header_leak_evs.setdefault(sk, [])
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
                        evs = proj_ui_evs.setdefault(sk, [])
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

        # Precompile std-replaceable symbol patterns and breaking-API patterns
        std_regexes: list[tuple[str, re.Pattern[str]]] = [
            (
                group_name,
                re.compile(r"\b(?:" + "|".join(re.escape(s) for s in meta.get("symbols", [])) + r")\b"),
            )
            for group_name, meta in std_map.items()
            if meta.get("symbols")
        ]
        breaking_regex = (
            re.compile(r"\b(?:" + "|".join(re.escape(api) for api in breaking_apis.keys()) + r")\b")
            if breaking_apis
            else None
        )

        # 3. Scan comment/string-stripped C++ code for Qt symbols, MOC macros, SIGNAL/SLOT, and breaking APIs
        for fpath, code_only in artifacts.sanitized_code_by_file.items():
            raw_lines = artifacts.raw_lines_by_file.get(fpath, [])
            line_guards = artifacts.line_guards_by_file.get(fpath, {})
            scopes = _scope_keys_for_file(fpath)

            # 3a. Std-replaceable Qt types
            for group_name, pat in std_regexes:
                for m in pat.finditer(code_only):
                    sym = m.group(0)
                    ln = code_only.count("\n", 0, m.start()) + 1
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else sym
                    std_group_symbols_seen.setdefault(group_name, set()).add(sym)
                    mod_files.setdefault("QtCore", set()).add(fpath)
                    for sk in scopes:
                        proj_modules.setdefault(sk, set()).add("QtCore")
                        mod_proj_ids.setdefault("QtCore", set()).add(sk)
                        std_group_projs.setdefault(group_name, set()).add(sk)
                        proj_std_groups.setdefault(sk, set()).add(group_name)
                        evs = proj_std_evs.setdefault(sk, [])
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
                ln = code_only.count("\n", 0, m.start()) + 1
                snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0).strip()
                mod_files.setdefault("QtCore", set()).add(fpath)
                for sk in scopes:
                    proj_modules.setdefault(sk, set()).add("QtCore")
                    mod_proj_ids.setdefault("QtCore", set()).add(sk)
                    evs = proj_moc_evs.setdefault(sk, [])
                    if len(evs) < 50:
                        evs.append(EvidenceItem(path=fpath, line_start=ln, line_end=ln, snippet=snip))

            # 3c. Legacy string-based SIGNAL() / SLOT()
            for m in _QT_SIGNAL_SLOT_MACRO_RE.finditer(code_only):
                ln = code_only.count("\n", 0, m.start()) + 1
                snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0)
                for sk in scopes:
                    evs = proj_sigslot_evs.setdefault(sk, [])
                    if len(evs) < 40:
                        evs.append(EvidenceItem(path=fpath, line_start=ln, line_end=ln, snippet=snip))

            # 3d. Qt 4/5 -> Qt 6 breaking/removed APIs
            if breaking_regex is not None:
                for m in breaking_regex.finditer(code_only):
                    api = m.group(0)
                    ln = code_only.count("\n", 0, m.start()) + 1
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else api
                    for sk in scopes:
                        proj_breaking_names.setdefault(sk, set()).add(api)
                        evs = proj_breaking_evs.setdefault(sk, [])
                        if len(evs) < 40:
                            evs.append(
                                EvidenceItem(
                                    path=fpath,
                                    line_start=ln,
                                    line_end=ln,
                                    snippet=snip,
                                    context=line_guards.get(ln, ""),
                                )
                            )

        # 4. Scan project link dependencies and binaries for Qt libraries & Debug/Release mismatch
        qt_libs_seen: set[str] = set()
        for proj in result.projects:
            for cfg_name, cd in proj.configurations.items():
                is_debug_cfg = "debug" in cd.configuration.lower()
                is_release_cfg = "release" in cd.configuration.lower()
                mismatch_evs: list[EvidenceItem] = []
                for dep_rv in cd.link_dependencies:
                    dname = Path(dep_rv.raw.replace("\\", "/")).name
                    matched = _match_qt_lib(dname, qt_modules)
                    if matched is None:
                        continue
                    mod_name, major, is_dbg_lib = matched
                    qt_libs_seen.add(dname)
                    proj_modules.setdefault(proj.id, set()).add(mod_name)
                    mod_proj_ids.setdefault(mod_name, set()).add(proj.id)
                    if major:
                        major_versions_seen.add(major)
                        if version_source == "not_detected":
                            version_source = "inferred_from_lib_names"
                        version_evidences.append(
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
                            affected_solutions=context.solutions_for_projects([proj]),
                            affected_configurations=[cfg_name],
                            impact="Linking Qt Debug and Release libraries across mismatched CRT builds causes heap corruption and crashes.",
                            recommendation="Use Qt *d.lib exclusively in Debug configurations and non-d .lib in Release configurations.",
                            false_positive_notes="Non-standard configuration name.",
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

        any_qt_detected = bool(
            proj_modules
            or detected_versions
            or major_versions_seen
            or qt_libs_seen
            or any(qt_artifact_files.values())
        )
        if not any_qt_detected:
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.qt",
                    dimension="technology_plugin",
                    display_name=self.display_name,
                    summary="Nenhum uso do framework Qt (4, 5 ou 6) foi detectado nos arquivos e dependências analisados.",
                    detected=False,
                    metrics={"detected": False, "strategy": strategy},
                )
            )
            return

        # 5. Multi-version Qt check
        if len(major_versions_seen) > 1:
            consolidator.add_finding(
                Finding(
                    finding_id="F-QT-TMP",
                    rule_id="DEP-QT-MULTI-VERSION",
                    title=f"Multiple Qt Major Versions Coexisting: {', '.join(f'Qt {v}' for v in sorted(major_versions_seen))}",
                    description="Distinct Qt major versions were referenced across headers, build files, or linked libraries.",
                    category="third_party_qt",
                    severity="High",
                    confidence="High",
                    status="Confirmed",
                    evidence=version_evidences[:25],
                    impact="Mixing Qt major versions in one application causes ABI crashes and ODR conflicts.",
                    recommendation="Standardize Qt version per binary or prioritize removing legacy Qt version dependencies first.",
                    false_positive_notes="Archived or inactive folders under the audited root.",
                    origin_component="plugin.qt",
                    origin_dimension="technology_plugin",
                    evidence_nature="observed_fact",
                )
            )

        # 6. Compute per-project 3-Tier removal readiness & topological attack wave
        tier_rows: list[tuple[int, int, list[str]]] = []
        tier_counts = {1: 0, 2: 0, 3: 0}

        all_scopes = sorted(
            set(proj_modules.keys())
            | set(proj_std_evs.keys())
            | set(proj_moc_evs.keys())
            | set(proj_ui_evs.keys())
        )
        for sk in all_scopes:
            proj = context.get_project(sk)
            projs_list = [proj] if proj else []
            p_name = proj.name if proj else Path(sk.replace("__unowned__:", "")).name
            p_ids = [proj.id] if proj else []
            p_names = [proj.name] if proj else []
            sols = context.solutions_for_projects(projs_list)
            consumers = context.downstream_consumer_count(projs_list)

            mods = sorted(proj_modules.get(sk, set()))
            has_tier3 = bool(proj_ui_evs.get(sk)) or any(
                int(qt_modules.get(m, {}).get("removal_tier", 3)) == 3 for m in mods
            )
            has_moc = bool(proj_moc_evs.get(sk))
            tier = 3 if has_tier3 else (2 if has_moc else 1)
            tier_counts[tier] += 1

            tier_label = (
                "Tier 1 — Substituível por std::"
                if tier == 1
                else "Tier 2 — Desacoplar MOC/Signals"
                if tier == 2
                else "Tier 3 — UI/Subsistemas (sem std::)"
            )
            wave = (
                "Onda 1 (Folha -> std::)"
                if tier == 1 and consumers == 0
                else "Onda 2 (Base -> std:: + limpar headers)"
                if tier == 1
                else "Onda 3 (Desacoplar Q_OBJECT/Signals)"
                if tier == 2
                else "Onda 4 (Isolar UI/Subsistemas)"
            )
            tier_rows.append(
                (
                    tier,
                    consumers,
                    [
                        p_name,
                        tier_label,
                        wave,
                        str(consumers),
                        ", ".join(mods[:5]) or "QtCore",
                        f"MOC={len(proj_moc_evs.get(sk, []))}, UI={len(proj_ui_evs.get(sk, []))}",
                    ],
                )
            )

            # Emit strategy-aware findings
            if strategy == "remove_framework":
                if proj_std_evs.get(sk):
                    groups = sorted(proj_std_groups.get(sk, set()))
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-STD-REPLACEABLE",
                            title=f"Qt APIs Replaceable by C++ Standard Library in {p_name} ({tier_label})",
                            description=(
                                f"Found {len(proj_std_evs[sk])} usage(s) across {len(groups)} std::-replaceable group(s): "
                                f"{', '.join(groups)}. Suggested wave: {wave}."
                            ),
                            category="third_party_qt",
                            severity="Medium" if tier == 1 else "Low",
                            confidence="High",
                            status="Confirmed",
                            evidence=proj_std_evs[sk][:40],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact=f"Removing Qt Core utilities reduces framework coupling (downstream consumers: {consumers}).",
                            recommendation=(
                                f"Attack in {wave}: replace {', '.join(groups)} with C++ Standard Library equivalents "
                                "(see Qt -> std:: replacement table) while verifying UTF-8/UTF-16 and copy-on-write semantics."
                            ),
                            false_positive_notes="Thin UI adapter code where QString/QList avoids conversions at the widget boundary.",
                            effort_estimate=estimate_rule_effort(
                                len(proj_std_evs[sk]), consumers, "Medium", "High"
                            ),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                            limitations="Lexical detection does not verify Qt CoW sharing or implicit UTF-16 conversions across all call sites.",
                        )
                    )

                if proj_header_leak_evs.get(sk):
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-HEADER-LEAKAGE",
                            title=f"Qt Header/Type Leakage in Headers of {p_name} (Consumers: {consumers})",
                            description=(
                                f"{len(proj_header_leak_evs[sk])} Qt #include directive(s) appear in header files, "
                                "propagating Qt dependency to downstream consumers."
                            ),
                            category="third_party_qt",
                            severity="High" if consumers > 0 else "Medium",
                            confidence="High",
                            status="Confirmed",
                            evidence=proj_header_leak_evs[sk][:30],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Downstream modules cannot drop Qt while upstream public headers expose Qt types.",
                            recommendation="Replace Qt types in public headers with standard C++ types or isolate behind PIMPL/interfaces.",
                            false_positive_notes="Private internal GUI headers not included by external modules.",
                            effort_estimate=estimate_rule_effort(
                                len(proj_header_leak_evs[sk]), consumers, "High" if consumers > 0 else "Medium", "High"
                            ),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

                if proj_moc_evs.get(sk):
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-MOC-COUPLING",
                            title=f"Qt Meta-Object System (MOC / Signals & Slots) Coupling in {p_name}",
                            description=(
                                f"Detected {len(proj_moc_evs[sk])} MOC macro/signal/slot declaration(s) requiring Qt moc preprocessing."
                            ),
                            category="third_party_qt",
                            severity="High",
                            confidence="High",
                            status="Confirmed",
                            evidence=proj_moc_evs[sk][:30],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Blocks removing QtCore and requires moc build integration until replaced by standard C++ callbacks/observers.",
                            recommendation="Replace QObject signals/slots in non-UI classes with std::function callbacks or an explicit observer interface.",
                            false_positive_notes="None when compiled with moc.",
                            effort_estimate=estimate_rule_effort(len(proj_moc_evs[sk]), consumers, "High", "High"),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

                if proj_ui_evs.get(sk):
                    t3_mods = [m for m in mods if int(qt_modules.get(m, {}).get("removal_tier", 3)) == 3]
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-UI-NO-STD-EQUIVALENT",
                            title=f"Qt UI / Non-Standard Subsystems in {p_name}: {', '.join(t3_mods) or 'UI/Resources'}",
                            description=(
                                f"Detected {len(proj_ui_evs[sk])} reference(s) to Qt UI, resources (.ui/.qrc/.qml), "
                                "or subsystems without C++ Standard Library equivalents."
                            ),
                            category="third_party_qt",
                            severity="High",
                            confidence="High",
                            status="Confirmed",
                            evidence=proj_ui_evs[sk][:30],
                            affected_projects=p_names,
                            affected_project_ids=p_ids,
                            affected_solutions=sols,
                            impact="Cannot migrate directly to std::; requires isolating domain logic behind Qt-free interfaces and choosing a replacement UI/IO library.",
                            recommendation="Extract non-UI business logic out of Qt widgets/QML first; keep UI migration as the final wave.",
                            false_positive_notes="Auxiliary tools or prototypes excluded from framework removal.",
                            effort_estimate=estimate_rule_effort(
                                len(proj_ui_evs[sk]), consumers, "High", "High", needs_external_info=True
                            ),
                            origin_component="plugin.qt",
                            origin_dimension="technology_plugin",
                            evidence_nature="observed_fact",
                        )
                    )

            if strategy in ("remove_framework", "upgrade") and proj_sigslot_evs.get(sk):
                consolidator.add_finding(
                    Finding(
                        finding_id="F-QT-TMP",
                        rule_id="QT-LEGACY-STRING-CONNECT",
                        title=f"Legacy String-Based SIGNAL()/SLOT() Connections in {p_name}",
                        description=f"Found {len(proj_sigslot_evs[sk])} string-based SIGNAL()/SLOT() macro call(s).",
                        category="third_party_qt",
                        severity="Medium",
                        confidence="High",
                        status="Confirmed",
                        evidence=proj_sigslot_evs[sk][:30],
                        affected_projects=p_names,
                        affected_project_ids=p_ids,
                        affected_solutions=sols,
                        impact="Errors in signal/slot signatures are only detected at runtime, increasing risk during refactoring or Qt upgrades.",
                        recommendation="Convert to function-pointer connect() or standard C++ callbacks/lambdas.",
                        false_positive_notes="Dynamic QML connections.",
                        effort_estimate=estimate_rule_effort(len(proj_sigslot_evs[sk]), consumers, "Medium", "High"),
                        origin_component="plugin.qt",
                        origin_dimension="technology_plugin",
                        evidence_nature="observed_fact",
                    )
                )

            if strategy == "upgrade" and proj_breaking_evs.get(sk):
                apis = sorted(proj_breaking_names.get(sk, set()))
                max_sev = "Critical" if any(breaking_apis[a].get("severity") == "Critical" for a in apis) else "High"
                repls = "; ".join(f"{a} -> {breaking_apis[a].get('replacement')}" for a in apis)
                consolidator.add_finding(
                    Finding(
                        finding_id="F-QT-TMP",
                        rule_id="QT-UPGRADE-BREAKING-API",
                        title=f"Qt Major-Version Breaking/Removed APIs in {p_name}: {', '.join(apis[:5])}",
                        description=f"Detected {len(proj_breaking_evs[sk])} reference(s) to APIs removed or deprecated in Qt 6: {repls}.",
                        category="third_party_qt",
                        severity=max_sev,
                        confidence="High",
                        status="Confirmed",
                        evidence=proj_breaking_evs[sk][:30],
                        affected_projects=p_names,
                        affected_project_ids=p_ids,
                        affected_solutions=sols,
                        impact="Blocks upgrading cleanly to Qt 6 without Qt5Compat shims or API rewrites.",
                        recommendation=f"Replace legacy APIs: {repls}.",
                        false_positive_notes="Inactive #if QT_VERSION < ... compatibility branches.",
                        effort_estimate=estimate_rule_effort(len(proj_breaking_evs[sk]), consumers, max_sev, "High"),
                        origin_component="plugin.qt",
                        origin_dimension="technology_plugin",
                        evidence_nature="observed_fact",
                    )
                )

        # 7. Build structured ComponentSection (rendered automatically in JSON, Markdown summary, and PDFs)
        tier_rows.sort(key=lambda item: (item[0], item[1], item[2][0].lower()))
        removal_table_rows = [row for _, _, row in tier_rows]

        std_table_rows: list[list[str]] = []
        for grp, projs_set in sorted(std_group_projs.items()):
            meta = std_map[grp]
            syms = ", ".join(sorted(std_group_symbols_seen.get(grp, set()))[:6])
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
        for mod_name in sorted(mod_proj_ids.keys()):
            direct_pids = mod_proj_ids[mod_name]
            direct_projs = [context.project_by_id[pid] for pid in direct_pids if pid in context.project_by_id]
            direct_names = {p.name for p in direct_projs}
            trans_names: set[str] = set()
            for p_obj in direct_projs:
                imp = result.impact_by_node.get(p_obj.id)
                if imp:
                    trans_names.update(imp.direct_consumers)
                    trans_names.update(imp.transitive_consumers)
            trans_only = trans_names - direct_names
            meta = qt_modules.get(mod_name, {})
            mod_table_rows.append(
                [
                    mod_name,
                    str(meta.get("category", "other")),
                    f"Tier {meta.get('removal_tier', 3)}",
                    str(len(direct_pids)),
                    str(len(trans_only)),
                    str(len(mod_files.get(mod_name, set()))),
                ]
            )

        ver_display = (
            ", ".join(sorted(detected_versions))
            if detected_versions
            else (", ".join(f"Qt {v}.x" for v in sorted(major_versions_seen)) if major_versions_seen else "não determinada em disco")
        )
        artifacts_summary = ", ".join(
            f"{ext}={len(paths)}" for ext, paths in sorted(qt_artifact_files.items()) if paths
        )

        tables: list[dict[str, Any]] = []
        if removal_table_rows:
            tables.append(
                {
                    "title": "Plano de Remoção Gradual do Qt por Projeto (Camada e Onda Topológica)",
                    "headers": ["Projeto", "Camada de Remoção", "Onda Sugerida", "Consumidores", "Módulos Qt", "Acoplamentos"],
                    "rows": removal_table_rows,
                }
            )
        if std_table_rows:
            tables.append(
                {
                    "title": "Mapeamento Concreto Qt -> C++ Standard Library (std::)",
                    "headers": ["Grupo / Tipos Qt", "Equivalente C++ std::", "Padrão", "Projetos", "Cuidados Semânticos"],
                    "rows": std_table_rows,
                }
            )
        if mod_table_rows:
            tables.append(
                {
                    "title": "Módulos Qt Detectados e Alcance no Grafo",
                    "headers": ["Módulo", "Categoria", "Camada", "Proj. Diretos", "Proj. Transitivos", "Arquivos"],
                    "rows": mod_table_rows,
                }
            )

        undetermined: list[str] = []
        if version_source == "not_detected":
            undetermined.append(
                "Versão exata do Qt não verificada localmente (qglobal.h e bibliotecas Qt não estão nas raízes autorizadas)."
            )
        if tier_counts[3] > 0:
            undetermined.append(
                f"{tier_counts[3]} projeto(s) em Tier 3 (UI/QML/Network/SQL) requerem decisão arquitetural sobre biblioteca substituta ou isolamento de fronteira."
            )

        consolidator.add_section(
            ComponentSection(
                component_id="plugin.qt",
                dimension="technology_plugin",
                display_name=self.display_name,
                summary=(
                    f"Qt detectado (versão: {ver_display}, origem: `{version_source}`, estratégia: `{strategy}`); "
                    f"{len(mod_proj_ids)} módulo(s), {len(all_scopes)} projeto(s)/escopo(s) "
                    f"(Tier 1 std::={tier_counts[1]}, Tier 2 MOC={tier_counts[2]}, Tier 3 UI/Subsistemas={tier_counts[3]})."
                ),
                detected=True,
                metrics={
                    "strategy": strategy,
                    "version_source": version_source,
                    "detected_versions": sorted(detected_versions),
                    "major_versions": sorted(major_versions_seen),
                    "modules_detected": len(mod_proj_ids),
                    "projects_tier1_std": tier_counts[1],
                    "projects_tier2_moc": tier_counts[2],
                    "projects_tier3_ui": tier_counts[3],
                    "qt_libraries": sorted(qt_libs_seen),
                },
                tables=tables,
                observed_facts=[
                    f"Versão Qt observada/inferida: {ver_display} (fonte: {version_source}).",
                    f"Artefatos específicos Qt descobertos: {artifacts_summary or 'nenhum (.pro/.pri/.ui/.qrc/.qml)'}.",
                    f"Distribuição de prontidão para remoção: Tier 1 (std:: direto)={tier_counts[1]}, Tier 2 (MOC/Signals)={tier_counts[2]}, Tier 3 (UI/Subsistemas)={tier_counts[3]}.",
                ],
                inferences=[
                    "Projetos em Tier 1 com zero consumidores (Onda 1) oferecem o menor risco para iniciar a remoção gradual de Qt para C++ Standard Library.",
                ]
                if tier_counts[1] > 0
                else [],
                recommendations=[
                    "Onda 1–2: substituir utilitários QtCore (QString, containers, filesystem, threads, smart pointers) por equivalentes C++17/20 `std::` começando pelos projetos folha e limpando vazamentos em headers públicos.",
                    "Onda 3: desacoplar classes de domínio de `QObject`/`Q_OBJECT`/`signals`/`slots` usando callbacks `std::function` ou interfaces puras.",
                    "Onda 4: manter camadas Tier 3 (QtWidgets/QtQuick/Network/SQL) isoladas atrás de interfaces puras em C++ padrão até decisão pela biblioteca definitiva.",
                ]
                if strategy == "remove_framework"
                else [
                    "Validar cada módulo Qt detectado e substituir APIs removidas ou legadas (`SIGNAL`/`SLOT` string-based, `QRegExp`, `QTextCodec`, `QtWebKit`) antes de avançar a versão principal.",
                ],
                limitations=[
                    "Análise estática/lexical não avalia macros condicionais complexas (`QT_VERSION_CHECK`), semântica de copy-on-write (CoW) em runtime nem bindings dinâmicos QML.",
                ],
                undetermined_items=undetermined,
            )
        )
