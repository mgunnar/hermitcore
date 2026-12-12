"""Typed audit session state and path/scope tracking helpers for the Qt plugin."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.config import AuditConfig
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import EvidenceItem
from hermitcore.plugins.qt.constants import (
    VALID_QT_STRATEGIES,
    _QT_ARTIFACT_EXTS,
    _QT_UNIT_PAIR_EXTS,
)
from hermitcore.plugins.qt.parsers import (
    _logical_unit_key_for_unowned,
    load_qt_knowledge,
)
from hermitcore.util.safe_paths import anonymize_path_str, canonical_key


@dataclass
class QtAuditSession:
    """Mutable per-audit session holding Qt metrics, evidences, and scope mappings."""

    context: AnalysisContext
    result: Any
    config: Any
    kb: Any
    qt_modules: dict[str, dict[str, Any]]
    std_map: dict[str, dict[str, Any]]
    breaking_apis: dict[str, dict[str, Any]]
    plugin_cfg: Any
    strategy: Any
    artifacts: LexicalScanArtifacts
    max_bytes: Any
    detected_versions: set[str]
    major_versions_seen: set[str]
    version_evidences: list[EvidenceItem]
    version_source: Any
    mod_files: dict[str, set[str]]
    mod_proj_ids: dict[str, set[str]]
    proj_modules: dict[str, set[str]]
    std_group_projs: dict[str, set[str]]
    std_group_symbols_seen: dict[str, set[str]]
    proj_std_evs: dict[str, list[EvidenceItem]]
    proj_std_groups: dict[str, set[str]]
    proj_header_leak_evs: dict[str, list[EvidenceItem]]
    proj_moc_evs: dict[str, list[EvidenceItem]]
    proj_ui_evs: dict[str, list[EvidenceItem]]
    proj_sigslot_evs: dict[str, list[EvidenceItem]]
    proj_breaking_evs: dict[str, list[EvidenceItem]]
    proj_breaking_names: dict[str, set[str]]
    scope_files: dict[str, set[str]]
    scope_anchor: dict[str, tuple[str, int]]
    scope_file_first_line: dict[tuple[str, str], int]
    proj_header_has_qt: set[str]
    proj_impl_has_qt: set[str]
    proj_header_std_groups: dict[str, set[str]]
    proj_impl_std_groups: dict[str, set[str]]
    proj_header_qt_includes: dict[str, list[dict[str, Any]]]
    proj_event_loop_count: dict[str, int]
    proj_modern_connect_count: dict[str, int]
    proj_domain_leak_count: dict[str, int]
    proj_qrc_evs: dict[str, list[EvidenceItem]]
    proj_ownership_evs: dict[str, list[EvidenceItem]]
    proj_ui_custom_widgets: dict[str, list[str]]
    proj_ui_connections: dict[str, int]
    guarded_breaking_count: Any
    qrc_files_parsed: Any
    qrc_entries_total: Any
    qrc_entries_sample: list[str]
    cpp_qrc_uri_total: Any
    cpp_qrc_uri_files: set[str]
    cpp_qrc_uri_samples: list[dict[str, Any]]
    ui_files_parsed: Any
    ui_custom_widgets_all: list[dict[str, Any]]
    ui_hidden_connections_total: Any
    ui_form_samples: list[dict[str, Any]]
    ownership_total: Any
    ownership_delete_later: Any
    ownership_qpointer: Any
    ownership_parented_new: Any
    ownership_set_parent: Any
    ownership_files: set[str]
    ownership_samples: list[dict[str, Any]]
    cmake_qt_files: set[str]
    cmake_auto_counts: dict[str, int]
    cmake_samples: list[dict[str, Any]]
    event_loop_total: Any
    event_loop_files: set[str]
    event_loop_symbols: dict[str, int]
    event_loop_samples: list[dict[str, Any]]
    modern_connect_total: Any
    legacy_connect_total: Any
    legacy_connect_samples: list[dict[str, Any]]
    moc_samples: list[dict[str, Any]]
    domain_leak_total: Any
    domain_leak_files: set[str]
    domain_leak_samples: list[dict[str, Any]]
    i18n_total: Any
    settings_total: Any
    network_total: Any
    sql_total: Any
    subsystem_samples: list[dict[str, Any]]
    breaking_api_counts: dict[str, int]
    breaking_api_samples: dict[str, list[dict[str, Any]]]
    qt_artifact_files: dict[str, list[str]]
    root_path: Any
    qt_libs_seen: set[str] = field(default_factory=set)
    any_qt_detected: bool = False
    include_fan_in_by_scope: dict[str, int] = field(default_factory=dict)
    includer_label_by_scope: dict[str, str] = field(default_factory=dict)
    tier_rows: list[dict[str, Any]] = field(default_factory=list)
    qt_units: list[dict[str, Any]] = field(default_factory=list)
    tier_counts: dict[str, int] = field(default_factory=dict)
    file_contamination_counts: dict[str, int] = field(default_factory=dict)
    hybrid_ui_logic_files: list[dict[str, Any]] = field(default_factory=list)
    contextless_lambda_connect_total: int = 0
    contextless_lambda_connect_samples: list[dict[str, Any]] = field(default_factory=list)
    quick_wins_count: int = 0
    impl_only_count: int = 0
    header_public_count: int = 0
    core_units_count: int = 0

    all_scopes: Any = None

    @classmethod
    def from_context(cls, context: AnalysisContext) -> QtAuditSession:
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
        proj_qrc_evs: dict[str, list[EvidenceItem]] = {}
        proj_ownership_evs: dict[str, list[EvidenceItem]] = {}
        proj_ui_custom_widgets: dict[str, list[str]] = {}
        proj_ui_connections: dict[str, int] = {}
        guarded_breaking_count = 0

        # Wave 2: Semantic Removal Traps & Build System trackers
        qrc_files_parsed = 0
        qrc_entries_total = 0
        qrc_entries_sample: list[str] = []
        cpp_qrc_uri_total = 0
        cpp_qrc_uri_files: set[str] = set()
        cpp_qrc_uri_samples: list[dict[str, Any]] = []

        ui_files_parsed = 0
        ui_custom_widgets_all: list[dict[str, Any]] = []
        ui_hidden_connections_total = 0
        ui_form_samples: list[dict[str, Any]] = []

        ownership_total = 0
        ownership_delete_later = 0
        ownership_qpointer = 0
        ownership_parented_new = 0
        ownership_set_parent = 0
        ownership_files: set[str] = set()
        ownership_samples: list[dict[str, Any]] = []

        cmake_qt_files: set[str] = set()
        cmake_auto_counts: dict[str, int] = {}
        cmake_samples: list[dict[str, Any]] = []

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
        return cls(
            context=context,
            result=result,
            config=config,
            kb=kb,
            qt_modules=qt_modules,
            std_map=std_map,
            breaking_apis=breaking_apis,
            plugin_cfg=plugin_cfg,
            strategy=strategy,
            artifacts=artifacts,
            max_bytes=max_bytes,
            detected_versions=detected_versions,
            major_versions_seen=major_versions_seen,
            version_evidences=version_evidences,
            version_source=version_source,
            mod_files=mod_files,
            mod_proj_ids=mod_proj_ids,
            proj_modules=proj_modules,
            std_group_projs=std_group_projs,
            std_group_symbols_seen=std_group_symbols_seen,
            proj_std_evs=proj_std_evs,
            proj_std_groups=proj_std_groups,
            proj_header_leak_evs=proj_header_leak_evs,
            proj_moc_evs=proj_moc_evs,
            proj_ui_evs=proj_ui_evs,
            proj_sigslot_evs=proj_sigslot_evs,
            proj_breaking_evs=proj_breaking_evs,
            proj_breaking_names=proj_breaking_names,
            scope_files=scope_files,
            scope_anchor=scope_anchor,
            scope_file_first_line=scope_file_first_line,
            proj_header_has_qt=proj_header_has_qt,
            proj_impl_has_qt=proj_impl_has_qt,
            proj_header_std_groups=proj_header_std_groups,
            proj_impl_std_groups=proj_impl_std_groups,
            proj_header_qt_includes=proj_header_qt_includes,
            proj_event_loop_count=proj_event_loop_count,
            proj_modern_connect_count=proj_modern_connect_count,
            proj_domain_leak_count=proj_domain_leak_count,
            proj_qrc_evs=proj_qrc_evs,
            proj_ownership_evs=proj_ownership_evs,
            proj_ui_custom_widgets=proj_ui_custom_widgets,
            proj_ui_connections=proj_ui_connections,
            guarded_breaking_count=guarded_breaking_count,
            qrc_files_parsed=qrc_files_parsed,
            qrc_entries_total=qrc_entries_total,
            qrc_entries_sample=qrc_entries_sample,
            cpp_qrc_uri_total=cpp_qrc_uri_total,
            cpp_qrc_uri_files=cpp_qrc_uri_files,
            cpp_qrc_uri_samples=cpp_qrc_uri_samples,
            ui_files_parsed=ui_files_parsed,
            ui_custom_widgets_all=ui_custom_widgets_all,
            ui_hidden_connections_total=ui_hidden_connections_total,
            ui_form_samples=ui_form_samples,
            ownership_total=ownership_total,
            ownership_delete_later=ownership_delete_later,
            ownership_qpointer=ownership_qpointer,
            ownership_parented_new=ownership_parented_new,
            ownership_set_parent=ownership_set_parent,
            ownership_files=ownership_files,
            ownership_samples=ownership_samples,
            cmake_qt_files=cmake_qt_files,
            cmake_auto_counts=cmake_auto_counts,
            cmake_samples=cmake_samples,
            event_loop_total=event_loop_total,
            event_loop_files=event_loop_files,
            event_loop_symbols=event_loop_symbols,
            event_loop_samples=event_loop_samples,
            modern_connect_total=modern_connect_total,
            legacy_connect_total=legacy_connect_total,
            legacy_connect_samples=legacy_connect_samples,
            moc_samples=moc_samples,
            domain_leak_total=domain_leak_total,
            domain_leak_files=domain_leak_files,
            domain_leak_samples=domain_leak_samples,
            i18n_total=i18n_total,
            settings_total=settings_total,
            network_total=network_total,
            sql_total=sql_total,
            subsystem_samples=subsystem_samples,
            breaking_api_counts=breaking_api_counts,
            breaking_api_samples=breaking_api_samples,
            qt_artifact_files=qt_artifact_files,
            root_path=root_path,
        )

    def rel_display(self, fpath: str) -> str:
        try:
            return Path(fpath).resolve(strict=False).relative_to(self.root_path).as_posix()
        except ValueError:
            if self.config.anonymize_paths:
                return anonymize_path_str(fpath, self.root_path, True)
            return fpath.replace("\\", "/")
    
    def safe_path(self, fpath: str) -> str:
        if self.config.anonymize_paths:
            return anonymize_path_str(fpath, self.root_path, True)
        return fpath
    
    def scope_keys_for_file(self, fpath: str) -> list[str]:
        owning = self.context.projects_for_file(fpath)
        if owning:
            return [p.id for p in owning]
        return [_logical_unit_key_for_unowned(fpath)]
    
    def record_scope_file(self, sk: str, fpath: str, line_no: int = 1) -> None:
        self.scope_files.setdefault(sk, set()).add(fpath)
        eff_ln = max(1, int(line_no or 1))
        f_key = (sk, fpath)
        if f_key not in self.scope_file_first_line or (self.scope_file_first_line[f_key] <= 1 and eff_ln > 1):
            self.scope_file_first_line[f_key] = eff_ln
        if sk not in self.scope_anchor:
            self.scope_anchor[sk] = (fpath, eff_ln)
        else:
            cur_f, cur_l = self.scope_anchor[sk]
            # Prefer header or cpp over .ui/.qrc when picking anchor line, or earlier non-1 line
            cur_ext = Path(cur_f).suffix.lower()
            new_ext = Path(fpath).suffix.lower()
            if cur_ext in (".ui", ".qrc") and new_ext not in (".ui", ".qrc"):
                self.scope_anchor[sk] = (fpath, eff_ln)
            elif cur_l <= 1 and line_no > 1 and new_ext in _QT_UNIT_PAIR_EXTS:
                self.scope_anchor[sk] = (fpath, int(line_no))
