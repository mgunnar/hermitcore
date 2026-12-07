"""Version-agnostic Qt (4/5/6) technology plugin supporting gradual framework removal, upgrade, and audit."""

from __future__ import annotations

import re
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

VALID_QT_STRATEGIES = ("remove_framework", "decouple_core", "upgrade", "audit_only")

QT_STRATEGY_LABELS: dict[str, str] = {
    "remove_framework": "Remover Qt Gradualmente (Padrão)",
    "decouple_core": "Desacoplar Core (C++ Puro) + Manter Qt na UI",
    "upgrade": "Upgrade de Versão Qt (Qt 4/5 → Qt 6)",
    "audit_only": "Apenas Inventário / Auditoria",
}

_QT_VERSION_GUARD_RE = re.compile(
    r"\b(?:QT_VERSION|QT_VERSION_CHECK|QT_MAJOR_VERSION|QT_DEPRECATED_SINCE|QT_DISABLE_DEPRECATED_BEFORE)\b",
    re.IGNORECASE,
)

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
_QT_MODERN_CONNECT_RE = re.compile(
    r"\bconnect\s*\([^;\n]{0,240}&[A-Za-z_][A-Za-z0-9_:]*::[A-Za-z_][A-Za-z0-9_]*"
)
_QT_EVENT_LOOP_RE = re.compile(
    r"\b(?:QThread|QTimer|QEventLoop|QThreadPool|QRunnable|QFutureWatcher|QtConcurrent|"
    r"moveToThread|processEvents|QueuedConnection|BlockingQueuedConnection|invokeMethod)\b"
)
_QT_UI_TYPE_RE = re.compile(
    r"\b(?:QWidget|QDialog|QMainWindow|QApplication|QGuiApplication|QMessageBox|QFileDialog|"
    r"QPixmap|QImage|QIcon|QPainter|QMenu|QAction|QTreeView|QTableView|QListView|QLayout|QStyle)\b"
)
_QT_I18N_RE = re.compile(r"\b(?:QTranslator|QT_TR_NOOP|QT_TRANSLATE_NOOP|tr)\s*\(")
_QT_SETTINGS_RE = re.compile(r"\bQSettings\b")
_QT_NETWORK_RE = re.compile(
    r"\b(?:QNetworkAccessManager|QNetworkReply|QNetworkRequest|QTcpSocket|QTcpServer|QUdpSocket|QSslSocket|QWebSocket)\b"
)
_QT_SQL_RE = re.compile(r"\b(?:QSqlDatabase|QSqlQuery|QSqlTableModel)\b")
_QT_INCLUDE_RE = re.compile(
    r"^(?:qt[a-z0-9_]*/q[a-z0-9_.]*|q[a-z][a-z0-9_]*(?:\.h)?)$",
    re.IGNORECASE,
)
_QT_HEADER_EXTS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"})
_QT_UNIT_PAIR_EXTS = frozenset({
    ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp",
    ".c", ".cc", ".cpp", ".cxx", ".ui", ".qml",
})
_QT_ARTIFACT_EXTS = frozenset({".pro", ".pri", ".ui", ".qrc", ".qml"})
_DOMAIN_PATH_SEGMENTS = frozenset({
    "base", "core", "domain", "model", "models", "engine", "net", "network",
    "service", "services", "backend", "bittorrent", "rss", "search", "webui",
    "tracker", "storage", "logic", "common", "utils", "app",
})
_UI_PATH_SEGMENTS = frozenset({
    "gui", "ui", "widgets", "widget", "views", "view", "dialogs", "dialog",
    "qml", "desktop", "window", "windows", "tray", "forms", "frontend",
})


def _is_domain_layer_path(rel_path: str) -> bool:
    """Return True when a relative path clearly sits in a non-UI domain/core layer."""
    parts = {seg.lower() for seg in Path(rel_path.replace("\\", "/")).parts[:-1]}
    if parts & _UI_PATH_SEGMENTS:
        return False
    return bool(parts & _DOMAIN_PATH_SEGMENTS)


def _is_ui_layer_path(rel_path: str) -> bool:
    """Return True when a relative path clearly sits in a UI/presentation layer."""
    parts = {seg.lower() for seg in Path(rel_path.replace("\\", "/")).parts[:-1]}
    if parts & _UI_PATH_SEGMENTS:
        return True
    ext_l = Path(rel_path).suffix.lower()
    return ext_l in (".ui", ".qml")


def _is_qt_version_guarded(guard: str) -> bool:
    """Return True when a preprocessor guard already isolates Qt version compatibility."""
    return bool(guard and _QT_VERSION_GUARD_RE.search(guard))


def _logical_unit_key_for_unowned(fpath: str) -> str:
    """Group unowned `.h/.hpp/.cpp/.ui/.qml` files sharing `(parent_dir, stem)` into one logical unit."""
    p = Path(fpath)
    ext_l = p.suffix.lower()
    if ext_l in _QT_UNIT_PAIR_EXTS:
        parent_norm = p.parent.as_posix().lower()
        return f"__unit__:{parent_norm}::{p.stem.lower()}"
    return f"__unowned__:{fpath}"

QT_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("plugin.qt")


def load_qt_knowledge() -> dict[str, Any]:
    """Load centralized offline Qt module, std:: migration, and breaking-API knowledge."""
    return load_knowledge("qt")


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

        # Header leakage, MOC, UI/no-std, legacy SIGNAL/SLOT, and upgrade breaking APIs per project/unit
        proj_header_leak_evs: dict[str, list[EvidenceItem]] = {}
        proj_moc_evs: dict[str, list[EvidenceItem]] = {}
        proj_ui_evs: dict[str, list[EvidenceItem]] = {}
        proj_sigslot_evs: dict[str, list[EvidenceItem]] = {}
        proj_breaking_evs: dict[str, list[EvidenceItem]] = {}
        proj_breaking_names: dict[str, set[str]] = {}

        # Deep Qt coupling diagnostics trackers
        scope_files: dict[str, set[str]] = {}
        scope_anchor: dict[str, tuple[str, int]] = {}
        scope_file_first_line: dict[tuple[str, str], int] = {}
        proj_header_has_qt: set[str] = set()
        proj_impl_has_qt: set[str] = set()
        proj_header_std_groups: dict[str, set[str]] = {}
        proj_impl_std_groups: dict[str, set[str]] = {}
        proj_header_qt_includes: dict[str, list[dict[str, Any]]] = {}
        proj_event_loop_count: dict[str, int] = {}
        proj_modern_connect_count: dict[str, int] = {}
        proj_domain_leak_count: dict[str, int] = {}
        guarded_breaking_count = 0

        event_loop_total = 0
        event_loop_files: set[str] = set()
        event_loop_symbols: dict[str, int] = {}
        event_loop_samples: list[dict[str, Any]] = []

        modern_connect_total = 0
        legacy_connect_total = 0
        legacy_connect_samples: list[dict[str, Any]] = []
        moc_samples: list[dict[str, Any]] = []

        domain_leak_total = 0
        domain_leak_files: set[str] = set()
        domain_leak_samples: list[dict[str, Any]] = []

        i18n_total = 0
        settings_total = 0
        network_total = 0
        sql_total = 0
        subsystem_samples: list[dict[str, Any]] = []
        breaking_api_counts: dict[str, int] = {}
        breaking_api_samples: dict[str, list[dict[str, Any]]] = {}

        qt_artifact_files: dict[str, list[str]] = {ext: [] for ext in sorted(_QT_ARTIFACT_EXTS)}

        root_path = Path(context.root).resolve(strict=False)

        def _rel_display(fpath: str) -> str:
            try:
                return Path(fpath).resolve(strict=False).relative_to(root_path).as_posix()
            except ValueError:
                if config.anonymize_paths:
                    return anonymize_path_str(fpath, root_path, True)
                return fpath.replace("\\", "/")

        def _safe_path(fpath: str) -> str:
            if config.anonymize_paths:
                return anonymize_path_str(fpath, root_path, True)
            return fpath

        def _scope_keys_for_file(fpath: str) -> list[str]:
            owning = context.projects_for_file(fpath)
            if owning:
                return [p.id for p in owning]
            return [_logical_unit_key_for_unowned(fpath)]

        def _record_scope_file(sk: str, fpath: str, line_no: int = 1) -> None:
            scope_files.setdefault(sk, set()).add(fpath)
            eff_ln = max(1, int(line_no or 1))
            f_key = (sk, fpath)
            if f_key not in scope_file_first_line or (scope_file_first_line[f_key] <= 1 and eff_ln > 1):
                scope_file_first_line[f_key] = eff_ln
            if sk not in scope_anchor:
                scope_anchor[sk] = (fpath, eff_ln)
            else:
                cur_f, cur_l = scope_anchor[sk]
                # Prefer header or cpp over .ui/.qrc when picking anchor line, or earlier non-1 line
                cur_ext = Path(cur_f).suffix.lower()
                new_ext = Path(fpath).suffix.lower()
                if cur_ext in (".ui", ".qrc") and new_ext not in (".ui", ".qrc"):
                    scope_anchor[sk] = (fpath, eff_ln)
                elif cur_l <= 1 and line_no > 1 and new_ext in _QT_UNIT_PAIR_EXTS:
                    scope_anchor[sk] = (fpath, int(line_no))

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
                        _record_scope_file(sk, df.path, 1)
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

        # 2. Scan #include directives for Qt headers + header leakage + domain->UI leaks
        for fpath, inc_list in artifacts.includes_by_file.items():
            scopes = _scope_keys_for_file(fpath)
            is_header = Path(fpath).suffix.lower() in _QT_HEADER_EXTS
            rel_f = _rel_display(fpath)
            is_domain_layer = _is_domain_layer_path(rel_f)
            for line_no, raw_inc, _delim, _res, guard in inc_list:
                inc_norm = raw_inc.replace("\\", "/").strip()
                mod_name = _classify_qt_header(inc_norm, qt_modules)
                if mod_name is None:
                    continue
                mod_files.setdefault(mod_name, set()).add(fpath)
                tier = int(qt_modules.get(mod_name, {}).get("removal_tier", 3))
                is_ui_mod = mod_name in ("QtWidgets", "QtGui", "QtQuick_Qml", "QtWebEngine", "QtSvg", "QtOpenGL")
                if is_domain_layer and is_ui_mod:
                    domain_leak_total += 1
                    domain_leak_files.add(fpath)
                    if len(domain_leak_samples) < 40:
                        domain_leak_samples.append(
                            {
                                "path": _safe_path(fpath),
                                "rel_path": rel_f,
                                "line": line_no,
                                "symbol": f"{mod_name} (#include <{inc_norm}>)",
                                "snippet": f"#include <{inc_norm}>",
                            }
                        )
                for sk in scopes:
                    _record_scope_file(sk, fpath, line_no)
                    proj_modules.setdefault(sk, set()).add(mod_name)
                    mod_proj_ids.setdefault(mod_name, set()).add(sk)
                    if is_header:
                        proj_header_has_qt.add(sk)
                        h_incs = proj_header_qt_includes.setdefault(sk, [])
                        if len(h_incs) < 12:
                            h_incs.append(
                                {
                                    "path": _safe_path(fpath),
                                    "rel_path": rel_f,
                                    "line": line_no,
                                    "include": inc_norm,
                                    "module": mod_name,
                                }
                            )
                    else:
                        proj_impl_has_qt.add(sk)
                    if is_domain_layer and is_ui_mod:
                        proj_domain_leak_count[sk] = proj_domain_leak_count.get(sk, 0) + 1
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

        # 3. Scan comment/string-stripped C++ code for Qt symbols, MOC macros, SIGNAL/SLOT,
        #    event loop/threading, subsystems, domain->UI leaks, and breaking APIs
        for fpath, code_only in artifacts.sanitized_code_by_file.items():
            raw_lines = artifacts.raw_lines_by_file.get(fpath, [])
            line_guards = artifacts.line_guards_by_file.get(fpath, {})
            scopes = _scope_keys_for_file(fpath)
            rel_f = _rel_display(fpath)
            safe_f = _safe_path(fpath)
            is_header_src = Path(fpath).suffix.lower() in _QT_HEADER_EXTS
            is_domain_layer = _is_domain_layer_path(rel_f)

            # 3a. Std-replaceable Qt types
            for group_name, pat in std_regexes:
                for m in pat.finditer(code_only):
                    sym = m.group(0)
                    ln = code_only.count("\n", 0, m.start()) + 1
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else sym
                    std_group_symbols_seen.setdefault(group_name, set()).add(sym)
                    mod_files.setdefault("QtCore", set()).add(fpath)
                    for sk in scopes:
                        _record_scope_file(sk, fpath, ln)
                        proj_modules.setdefault(sk, set()).add("QtCore")
                        mod_proj_ids.setdefault("QtCore", set()).add(sk)
                        std_group_projs.setdefault(group_name, set()).add(sk)
                        proj_std_groups.setdefault(sk, set()).add(group_name)
                        if is_header_src:
                            proj_header_has_qt.add(sk)
                            proj_header_std_groups.setdefault(sk, set()).add(group_name)
                        else:
                            proj_impl_has_qt.add(sk)
                            proj_impl_std_groups.setdefault(sk, set()).add(group_name)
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
                if len(moc_samples) < 35:
                    moc_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": m.group(0).strip(), "snippet": snip[:160]}
                    )
                for sk in scopes:
                    _record_scope_file(sk, fpath, ln)
                    if is_header_src:
                        proj_header_has_qt.add(sk)
                    else:
                        proj_impl_has_qt.add(sk)
                    proj_modules.setdefault(sk, set()).add("QtCore")
                    mod_proj_ids.setdefault("QtCore", set()).add(sk)
                    evs = proj_moc_evs.setdefault(sk, [])
                    if len(evs) < 50:
                        evs.append(EvidenceItem(path=fpath, line_start=ln, line_end=ln, snippet=snip))

            # 3c. Legacy string-based SIGNAL() / SLOT() & modern pointer-to-member connect()
            for m in _QT_SIGNAL_SLOT_MACRO_RE.finditer(code_only):
                ln = code_only.count("\n", 0, m.start()) + 1
                snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0)
                legacy_connect_total += 1
                if len(legacy_connect_samples) < 35:
                    legacy_connect_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": "SIGNAL/SLOT", "snippet": snip[:160]}
                    )
                for sk in scopes:
                    _record_scope_file(sk, fpath, ln)
                    evs = proj_sigslot_evs.setdefault(sk, [])
                    if len(evs) < 40:
                        evs.append(EvidenceItem(path=fpath, line_start=ln, line_end=ln, snippet=snip))

            for m in _QT_MODERN_CONNECT_RE.finditer(code_only):
                modern_connect_total += 1
                for sk in scopes:
                    proj_modern_connect_count[sk] = proj_modern_connect_count.get(sk, 0) + 1

            # 3d. Event loop & Qt threading coupling
            for m in _QT_EVENT_LOOP_RE.finditer(code_only):
                sym = m.group(0)
                ln = code_only.count("\n", 0, m.start()) + 1
                snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else sym
                event_loop_total += 1
                event_loop_files.add(fpath)
                event_loop_symbols[sym] = event_loop_symbols.get(sym, 0) + 1
                if len(event_loop_samples) < 40:
                    event_loop_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": sym, "snippet": snip[:160]}
                    )
                for sk in scopes:
                    _record_scope_file(sk, fpath, ln)
                    proj_event_loop_count[sk] = proj_event_loop_count.get(sk, 0) + 1

            # 3e. Domain -> UI boundary leaks via UI widget types inside domain/core/base files
            if is_domain_layer:
                file_had_leak = fpath in domain_leak_files
                for m in _QT_UI_TYPE_RE.finditer(code_only):
                    sym = m.group(0)
                    ln = code_only.count("\n", 0, m.start()) + 1
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else sym
                    domain_leak_total += 1
                    domain_leak_files.add(fpath)
                    if not file_had_leak and len(domain_leak_samples) < 40:
                        domain_leak_samples.append(
                            {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": sym, "snippet": snip[:160]}
                        )
                        file_had_leak = True
                    for sk in scopes:
                        _record_scope_file(sk, fpath, ln)
                        proj_domain_leak_count[sk] = proj_domain_leak_count.get(sk, 0) + 1

            # 3f. Subsystems: i18n, QSettings, QtNetwork, QtSql (only if file already touches Qt or matches strong Qt type)
            for m in _QT_SETTINGS_RE.finditer(code_only):
                settings_total += 1
                if len(subsystem_samples) < 35:
                    ln = code_only.count("\n", 0, m.start()) + 1
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else "QSettings"
                    subsystem_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": "QSettings (Persistência)", "snippet": snip[:160]}
                    )
            for m in _QT_NETWORK_RE.finditer(code_only):
                network_total += 1
                if len(subsystem_samples) < 35:
                    ln = code_only.count("\n", 0, m.start()) + 1
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0)
                    subsystem_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": f"{m.group(0)} (QtNetwork)", "snippet": snip[:160]}
                    )
            for m in _QT_SQL_RE.finditer(code_only):
                sql_total += 1
                if len(subsystem_samples) < 35:
                    ln = code_only.count("\n", 0, m.start()) + 1
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else m.group(0)
                    subsystem_samples.append(
                        {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": f"{m.group(0)} (QtSql)", "snippet": snip[:160]}
                    )
            if any(sk in proj_modules for sk in scopes):
                i18n_hits = list(_QT_I18N_RE.finditer(code_only))
                if i18n_hits:
                    i18n_total += len(i18n_hits)

            # 3g. Qt 4/5 -> Qt 6 breaking/removed APIs (skip lines already isolated by #if QT_VERSION guards)
            if breaking_regex is not None:
                for m in breaking_regex.finditer(code_only):
                    api = m.group(0)
                    ln = code_only.count("\n", 0, m.start()) + 1
                    ln_guard = line_guards.get(ln, "")
                    if _is_qt_version_guarded(ln_guard):
                        guarded_breaking_count += 1
                        continue
                    snip = raw_lines[ln - 1].strip() if ln <= len(raw_lines) else api
                    breaking_api_counts[api] = breaking_api_counts.get(api, 0) + 1
                    b_samps = breaking_api_samples.setdefault(api, [])
                    if len(b_samps) < 10:
                        b_samps.append(
                            {"path": safe_f, "rel_path": rel_f, "line": ln, "symbol": api, "snippet": snip[:160]}
                        )
                    for sk in scopes:
                        _record_scope_file(sk, fpath, ln)
                        proj_breaking_names.setdefault(sk, set()).add(api)
                        evs = proj_breaking_evs.setdefault(sk, [])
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

        # 5b. Compute real incoming #include fan-in per scope (critical for CMake / unowned logical units)
        file_canon_to_scopes: dict[str, set[str]] = {}
        rel_suffix_to_scopes: dict[str, set[str]] = {}
        basename_to_scopes: dict[str, set[str]] = {}

        for sk, fset in scope_files.items():
            for fp in fset:
                file_canon_to_scopes.setdefault(canonical_key(fp), set()).add(sk)
                rel_l = _rel_display(fp).replace("\\", "/").lower()
                parts = [seg for seg in rel_l.split("/") if seg]
                for idx in range(len(parts)):
                    suffix = "/".join(parts[idx:])
                    rel_suffix_to_scopes.setdefault(suffix, set()).add(sk)
                if parts:
                    basename_to_scopes.setdefault(parts[-1], set()).add(sk)

        include_fan_in_by_scope: dict[str, set[str]] = {}
        includer_label_by_scope: dict[str, str] = {}
        for includer_path, inc_list in artifacts.includes_by_file.items():
            includer_scopes = set(_scope_keys_for_file(includer_path))
            inc_rel = _rel_display(includer_path)
            for inc_sk in includer_scopes:
                if inc_sk not in includer_label_by_scope:
                    inc_proj = context.get_project(inc_sk)
                    if inc_proj is not None:
                        includer_label_by_scope[inc_sk] = inc_proj.name
                    elif inc_sk.startswith("__unit__:"):
                        rp = Path(inc_rel)
                        includer_label_by_scope[inc_sk] = (
                            (rp.parent / rp.stem).as_posix() if str(rp.parent) not in ("", ".") else rp.stem
                        )
                    else:
                        includer_label_by_scope[inc_sk] = inc_rel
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
                            include_fan_in_by_scope.setdefault(ts, set()).update(external)

        # 6. Compute per-project / per-logical-unit 3-Tier removal readiness & topological attack wave
        tier_rows: list[tuple[int, int, list[str]]] = []
        qt_units: list[dict[str, Any]] = []
        tier_counts = {1: 0, 2: 0, 3: 0}
        quick_wins_count = 0
        impl_only_count = 0
        header_public_count = 0
        core_units_count = 0

        all_scopes = sorted(
            set(proj_modules.keys())
            | set(proj_std_evs.keys())
            | set(proj_moc_evs.keys())
            | set(proj_ui_evs.keys())
        )
        for sk in all_scopes:
            proj = context.get_project(sk)
            projs_list = [proj] if proj else []
            s_files = sorted(scope_files.get(sk, set()))
            anchor_file, anchor_line = scope_anchor.get(sk, (s_files[0] if s_files else "", 1))
            anchor_rel = _rel_display(anchor_file) if anchor_file else ""
            anchor_safe = _safe_path(anchor_file) if anchor_file else ""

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
                unit_display = _rel_display(raw_unowned)

            p_ids = [proj.id] if proj else []
            p_names = [proj.name] if proj else []
            sols = context.solutions_for_projects(projs_list)
            proj_consumers = context.downstream_consumer_count(projs_list)
            inc_consumer_scopes = include_fan_in_by_scope.get(sk, set())
            inc_consumers = len(inc_consumer_scopes)
            consumers = max(proj_consumers, inc_consumers)

            # Resolve human-readable consumer names (anonymization-safe)
            consumer_names_set: set[str] = set()
            if proj is not None:
                imp = result.impact_by_node.get(proj.id)
                if imp:
                    consumer_names_set.update(imp.direct_consumers)
            for c_sk in inc_consumer_scopes:
                lbl = includer_label_by_scope.get(c_sk)
                if lbl:
                    consumer_names_set.add(lbl)
            consumer_units_list = sorted(consumer_names_set)[:15]

            mods = sorted(proj_modules.get(sk, set()))
            has_tier3 = bool(proj_ui_evs.get(sk)) or any(
                int(qt_modules.get(m, {}).get("removal_tier", 3)) == 3 for m in mods
            )
            has_moc = bool(proj_moc_evs.get(sk))
            tier = 3 if has_tier3 else (2 if has_moc else 1)
            tier_counts[tier] += 1

            # Determine architectural layer (domain vs ui vs general)
            rel_files_all = [_rel_display(fp) for fp in s_files]
            if any(_is_ui_layer_path(rf) for rf in rel_files_all) and not any(_is_domain_layer_path(rf) for rf in rel_files_all):
                unit_layer = "ui"
            elif any(_is_domain_layer_path(rf) for rf in rel_files_all):
                unit_layer = "domain"
            else:
                unit_layer = "general"
            if unit_layer != "ui":
                core_units_count += 1

            # Public Header (.h) vs Internal Implementation (.cpp) Qt exposure surface
            has_header_qt = sk in proj_header_has_qt
            has_impl_qt = sk in proj_impl_has_qt
            has_only_artifacts = bool(s_files) and all(Path(fp).suffix.lower() in _QT_ARTIFACT_EXTS for fp in s_files)
            if has_only_artifacts:
                qt_surface = "ui_artifact"
                qt_surface_label = "Artefato UI/QRC/QML"
            elif not has_header_qt and has_impl_qt:
                qt_surface = "impl_only"
                qt_surface_label = "Só .cpp (Seguro Trocar Hoje)"
                impl_only_count += 1
            elif has_header_qt and consumers == 0:
                qt_surface = "header_leaf"
                qt_surface_label = "Header .h Folha (Fan-In 0)"
            elif has_header_qt and consumers > 0:
                qt_surface = "header_public"
                qt_surface_label = f"API Pública .h ({consumers} cons.)"
                header_public_count += 1
            else:
                qt_surface = "ui_artifact" if tier == 3 else "impl_only"
                qt_surface_label = "Artefato UI/Subsistemas" if tier == 3 else "Só .cpp (Seguro Trocar Hoje)"

            is_quick_win = bool(tier == 1 and (qt_surface == "impl_only" or consumers == 0))
            if is_quick_win:
                quick_wins_count += 1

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
            moc_cnt = len(proj_moc_evs.get(sk, []))
            ui_cnt = len(proj_ui_evs.get(sk, []))
            ev_loop_cnt = proj_event_loop_count.get(sk, 0)
            dom_leak_cnt = proj_domain_leak_count.get(sk, 0)
            legacy_sig_cnt = len(proj_sigslot_evs.get(sk, []))
            modern_sig_cnt = proj_modern_connect_count.get(sk, 0)
            hdr_std_groups = sorted(proj_header_std_groups.get(sk, set()))
            impl_std_groups = sorted(proj_impl_std_groups.get(sk, set()) - set(hdr_std_groups))
            hdr_includes = proj_header_qt_includes.get(sk, [])[:10]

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
                        "path": _safe_path(fp),
                        "rel_path": _rel_display(fp),
                        "name": Path(fp).name,
                        "role": role_f,
                        "line": scope_file_first_line.get((sk, fp), 1),
                    }
                )

            # Build concrete unit-specific Qt removal checklist
            removal_steps: list[str] = []
            if dom_leak_cnt > 0:
                removal_steps.append(
                    f"PRIORIDADE (Fronteira Domínio→UI): remover {dom_leak_cnt} referência(s) de QtWidgets/QtGui deste módulo de domínio extraindo interface/callback de UI."
                )
            if qt_surface == "impl_only" and (impl_std_groups or proj_std_groups.get(sk)):
                g_list = impl_std_groups or sorted(proj_std_groups.get(sk, set()))
                eqs = ", ".join(
                    f"{g} → {str(std_map.get(g, {}).get('std_equivalent', 'std::')).split('/')[0].strip()}"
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
            if tier == 3 and ui_cnt > 0:
                t3_only = [m for m in mods if int(qt_modules.get(m, {}).get("removal_tier", 3)) == 3]
                removal_steps.append(
                    f"Onda 4 (Tier 3 · {', '.join(t3_only) or 'UI/Artefatos'}): manter lógica de negócio fora desta unidade atrás de interface C++ pura e migrar o toolkit/subsistema por último."
                )
            if not removal_steps:
                removal_steps.append(
                    f"Substituir utilitários QtCore ({', '.join(sorted(proj_std_groups.get(sk, set()))[:4]) or 'QtCore'}) por C++ Standard Library."
                )

            acop_parts = [f"MOC={moc_cnt}", f"UI={ui_cnt}"]
            if ev_loop_cnt > 0:
                acop_parts.append(f"Loop={ev_loop_cnt}")
            if dom_leak_cnt > 0:
                acop_parts.append(f"LeakUI={dom_leak_cnt}")

            tier_rows.append(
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
            qt_units.append(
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
                    "legacy_connect_count": legacy_sig_cnt,
                    "modern_connect_count": modern_sig_cnt,
                    "std_groups": sorted(proj_std_groups.get(sk, set())),
                    "header_std_groups": hdr_std_groups,
                    "impl_std_groups": impl_std_groups,
                    "header_qt_includes": hdr_includes,
                    "breaking_apis": sorted(proj_breaking_names.get(sk, set())),
                    "removal_steps": removal_steps,
                }
            )

            # Emit strategy-aware findings
            emit_removal = strategy == "remove_framework" or (
                strategy == "decouple_core" and unit_layer != "ui"
            )
            if emit_removal:
                if proj_std_evs.get(sk):
                    groups = sorted(proj_std_groups.get(sk, set()))
                    consolidator.add_finding(
                        Finding(
                            finding_id="F-QT-TMP",
                            rule_id="QT-STD-REPLACEABLE",
                            title=f"Qt APIs Replaceable by C++ Standard Library in {p_name} ({qt_surface_label})",
                            description=(
                                f"Found {len(proj_std_evs[sk])} usage(s) across {len(groups)} std::-replaceable group(s): "
                                f"{', '.join(groups)}. Surface: {qt_surface_label}. Suggested wave: {wave}."
                            ),
                            category="third_party_qt",
                            severity="Medium" if tier == 1 else "Low",
                            confidence="High",
                            status="Confirmed",
                            evidence=proj_std_evs[sk][:40],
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

            if strategy in ("remove_framework", "decouple_core", "upgrade") and proj_sigslot_evs.get(sk):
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

            if (strategy == "upgrade" or (strategy == "decouple_core" and unit_layer == "ui")) and proj_breaking_evs.get(sk):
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
        tier_rows.sort(key=lambda item: (item[0], -item[1], item[2][0].lower()))
        removal_table_rows = [row for _, _, row in tier_rows]
        qt_units.sort(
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
                "severity": str(breaking_apis.get(api, {}).get("severity", "High")),
                "replacement": str(breaking_apis.get(api, {}).get("replacement", "")),
                "samples": breaking_api_samples.get(api, [])[:8],
            }
            for api, cnt in sorted(breaking_api_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        qt_deep_metrics: dict[str, Any] = {
            "event_loop_threading": {
                "count": event_loop_total,
                "files_count": len(event_loop_files),
                "symbols": dict(sorted(event_loop_symbols.items(), key=lambda kv: (-kv[1], kv[0]))),
                "samples": event_loop_samples[:30],
            },
            "signals_slots": {
                "moc_macro_count": sum(len(v) for v in proj_moc_evs.values()),
                "legacy_connect_count": legacy_connect_total,
                "modern_connect_count": modern_connect_total,
                "legacy_samples": legacy_connect_samples[:25],
                "moc_samples": moc_samples[:25],
            },
            "domain_ui_leaks": {
                "count": domain_leak_total,
                "files_count": len(domain_leak_files),
                "samples": domain_leak_samples[:30],
            },
            "subsystems_resources": {
                "ui_files": len(qt_artifact_files.get(".ui", [])),
                "qrc_files": len(qt_artifact_files.get(".qrc", [])),
                "qml_files": len(qt_artifact_files.get(".qml", [])),
                "pro_pri_files": len(qt_artifact_files.get(".pro", [])) + len(qt_artifact_files.get(".pri", [])),
                "i18n_count": i18n_total,
                "settings_count": settings_total,
                "network_count": network_total,
                "sql_count": sql_total,
                "samples": subsystem_samples[:25],
            },
            "breaking_apis": {
                "count": sum(breaking_api_counts.values()),
                "guarded_count": guarded_breaking_count,
                "apis": breaking_deep_list[:25],
            },
            "removal_surface": {
                "quick_wins_count": quick_wins_count,
                "impl_only_count": impl_only_count,
                "header_public_count": header_public_count,
                "core_units_count": core_units_count,
            },
        }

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
        if version_source == "not_detected":
            undetermined.append(
                "Versão exata do Qt não verificada localmente (qglobal.h e bibliotecas Qt não estão nas raízes autorizadas)."
            )
        if tier_counts[3] > 0:
            undetermined.append(
                f"{tier_counts[3]} unidade(s)/projeto(s) em Tier 3 (UI/QML/Network/SQL) requerem decisão arquitetural sobre biblioteca substituta ou isolamento de fronteira."
            )

        consolidator.add_section(
            ComponentSection(
                component_id="plugin.qt",
                dimension="technology_plugin",
                display_name=self.display_name,
                summary=(
                    f"Qt detectado (versão: {ver_display}, origem: `{version_source}`, estratégia: `{strategy}`); "
                    f"{len(mod_proj_ids)} módulo(s), {len(all_scopes)} unidade(s) lógica(s) "
                    f"(Quick Wins={quick_wins_count}, Só .cpp={impl_only_count}, API .h={header_public_count}; "
                    f"Tier 1 std::={tier_counts[1]}, Tier 2 MOC={tier_counts[2]}, Tier 3 UI/Subsistemas={tier_counts[3]}; "
                    f"Event Loop={event_loop_total}, Vazamentos Domínio->UI={domain_leak_total})."
                ),
                detected=True,
                metrics={
                    "strategy": strategy,
                    "strategy_label": QT_STRATEGY_LABELS.get(strategy, strategy),
                    "version_source": version_source,
                    "detected_versions": sorted(detected_versions),
                    "major_versions": sorted(major_versions_seen),
                    "modules_detected": len(mod_proj_ids),
                    "logical_units_count": len(qt_units),
                    "quick_wins_count": quick_wins_count,
                    "impl_only_count": impl_only_count,
                    "header_public_count": header_public_count,
                    "core_units_count": core_units_count,
                    "guarded_breaking_count": guarded_breaking_count,
                    "projects_tier1_std": tier_counts[1],
                    "projects_tier2_moc": tier_counts[2],
                    "projects_tier3_ui": tier_counts[3],
                    "qt_libraries": sorted(qt_libs_seen),
                    "event_loop_count": event_loop_total,
                    "event_loop_files_count": len(event_loop_files),
                    "modern_connect_count": modern_connect_total,
                    "legacy_connect_count": legacy_connect_total,
                    "domain_ui_leak_count": domain_leak_total,
                    "domain_ui_leak_files_count": len(domain_leak_files),
                    "i18n_count": i18n_total,
                    "settings_count": settings_total,
                    "network_count": network_total,
                    "sql_count": sql_total,
                    "artifact_counts": {ext: len(paths) for ext, paths in sorted(qt_artifact_files.items())},
                    "qt_units": qt_units,
                    "qt_deep": qt_deep_metrics,
                },
                tables=tables,
                observed_facts=[
                    f"Versão Qt observada/inferida: {ver_display} (fonte: {version_source}).",
                    f"Artefatos específicos Qt descobertos: {artifacts_summary or 'nenhum (.pro/.pri/.ui/.qrc/.qml)'}.",
                    f"Superfície de remoção Qt: {quick_wins_count} Quick Win(s) prontos para migrar hoje (Tier 1 · Só .cpp ou Fan-In 0), {impl_only_count} unidade(s) somente em .cpp, {header_public_count} API(s) pública(s) .h com consumidores.",
                    f"Distribuição por unidade lógica (.h/.cpp/.ui pareados): Tier 1 (std:: direto)={tier_counts[1]}, Tier 2 (MOC/Signals)={tier_counts[2]}, Tier 3 (UI/Subsistemas)={tier_counts[3]}.",
                    f"Acoplamentos profundos: Event Loop/Threading={event_loop_total} ocorr. ({len(event_loop_files)} arquivo(s)); connect moderno={modern_connect_total} vs SIGNAL/SLOT legado={legacy_connect_total}; vazamentos Domínio->UI={domain_leak_total} ocorr. ({len(domain_leak_files)} arquivo(s)); APIs legadas já protegidas por #if QT_VERSION={guarded_breaking_count}.",
                ],
                inferences=[
                    "Unidades em Tier 1 restritas ao .cpp ou com zero consumidores (Quick Wins / Onda 1) permitem iniciar a remoção do Qt imediatamente sem impacto em módulos consumidores.",
                ]
                if tier_counts[1] > 0
                else [],
                recommendations=[
                    "Onda 1 (Quick Wins): começar pelas unidades Tier 1 marcadas como 'Só .cpp' ou 'Fan-In 0' — substituir QString/containers/filesystem/smart pointers por C++17/20 `std::` sem quebrar nenhuma assinatura pública.",
                    "Onda 2 (API Pública .h): limpar headers `.h` com Fan-In > 0 (trocar tipos Qt na assinatura por `std::` ou isolar atrás de PIMPL) para destravar a remoção nos consumidores.",
                    "Onda 3 (MOC & Event Loop): desacoplar `QObject`/`Q_OBJECT`/`signals`/`slots` e `QThread`/`QTimer` usando callbacks `std::function`, Observer puro e `std::thread`/`std::jthread`.",
                    "Onda 4 (UI/Subsistemas Tier 3): eliminar vazamentos Domínio→UI e manter QtWidgets/QML/Network/SQL isolados atrás de interfaces C++ puras até a substituição final da camada visual.",
                ]
                if strategy in ("remove_framework", "decouple_core")
                else [
                    "Validar cada módulo Qt detectado e substituir APIs removidas ou legadas (`SIGNAL`/`SLOT` string-based, `QRegExp`, `QTextCodec`, `QtWebKit`) antes de avançar a versão principal.",
                ],
                limitations=[
                    "Análise estática/lexical não avalia semântica de copy-on-write (CoW) em runtime nem bindings dinâmicos QML; blocos já protegidos por `#if QT_VERSION` são contabilizados separadamente.",
                ],
                undetermined_items=undetermined,
            )
        )
