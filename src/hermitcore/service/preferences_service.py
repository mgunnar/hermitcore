"""Segregated service for workspace preferences, app settings, and environment diagnostics."""

from __future__ import annotations

from pathlib import Path

from hermitcore.history import (
    export_preferences_json,
    import_preferences_json,
    load_preferences,
    preferences_path,
    run_environment_diagnostics,
    save_preferences,
)
from hermitcore.reporting.pdf_capabilities import is_pdf_backend_available
from hermitcore.service._shared import build_config_from_request
from hermitcore.service.contracts import EnvironmentInfoDTO, ScanRequest, WorkspacePreferencesDTO
from hermitcore.session_log import get_active_session
from hermitcore.themes import normalize_theme_mode

class WorkspacePreferencesService:
    """Service managing environment diagnostics, workspace preferences, and JSON/TOML settings."""

    def get_environment_info(self) -> EnvironmentInfoDTO:
        return EnvironmentInfoDTO(
            diagnostics=run_environment_diagnostics(),
            pdf_available=is_pdf_backend_available(),
        )

    def preview_effective_config_toml(self, request: ScanRequest) -> str:
        cfg = build_config_from_request(request)
        return cfg.to_toml_string()

    def get_workspace_preferences(self) -> WorkspacePreferencesDTO:
        try:
            prefs = load_preferences()
        except OSError:
            return WorkspacePreferencesDTO(preferences_file=str(preferences_path()))
        return WorkspacePreferencesDTO(
            last_root_path=prefs.last_root_path or (prefs.recent_roots[0] if prefs.recent_roots else ""),
            last_output_dir=prefs.last_output_dir or prefs.default_output or (prefs.recent_outputs[0] if prefs.recent_outputs else ""),
            last_history_dir=prefs.last_history_dir or prefs.last_output_dir or prefs.default_output or "",
            last_config_file=prefs.last_config_file or prefs.default_config or "",
            recent_roots=list(prefs.recent_roots),
            recent_outputs=list(prefs.recent_outputs),
            source_language=str(prefs.source_language or "auto"),
            target_language=str(prefs.target_language or "same"),
            source_standard=str(prefs.source_standard or "auto"),
            target_standard=str(prefs.target_standard or "c++23"),
            migration_mode=str(prefs.migration_mode or "upgrade"),
            enabled_languages=list(prefs.enabled_languages),
            enabled_plugins=list(prefs.enabled_plugins),
            theme_mode=normalize_theme_mode(prefs.theme_mode),
            code_font_size=int(prefs.code_font_size or 12),
            source_max_mb=float(prefs.source_max_mb or 16.0),
            source_context_lines=int(prefs.source_context_lines or 10),
            generate_pdf=bool(prefs.generate_pdf),
            pdf_mode=str(prefs.pdf_mode or "all"),
            pdf_view=str(prefs.pdf_view or "full"),
            anonymize_paths=bool(prefs.anonymize_paths),
            hash_binaries=bool(prefs.hash_binaries),
            default_qt_strategy=str(prefs.default_qt_strategy or "remove_framework"),
            default_misra_profile=str(prefs.default_misra_profile or "all"),
            kb_auto_update_enabled=bool(prefs.kb_auto_update_enabled),
            rule_overrides=dict(prefs.rule_overrides),
            custom_rules=list(prefs.custom_rules),
            preferences_file=str(preferences_path()),
        )

    def save_workspace_preferences(self, root_path: str, output_dir: str) -> None:
        try:
            prefs = load_preferences()
            if root_path.strip():
                prefs.remember_root(root_path.strip())
            if output_dir.strip():
                prefs.remember_output(output_dir.strip())
            save_preferences(prefs)
        except OSError:
            pass

    def save_app_settings(self, settings: WorkspacePreferencesDTO) -> WorkspacePreferencesDTO:
        try:
            prefs = load_preferences()
            if settings.last_root_path.strip():
                prefs.remember_root(settings.last_root_path.strip())
            else:
                prefs.last_root_path = ""
            if settings.last_output_dir.strip():
                prefs.remember_output(settings.last_output_dir.strip())
            else:
                prefs.last_output_dir = ""
                prefs.default_output = ""
            prefs.last_history_dir = settings.last_history_dir.strip() or prefs.last_output_dir
            prefs.last_config_file = settings.last_config_file.strip()
            prefs.default_config = prefs.last_config_file
            prefs.source_language = settings.source_language or "auto"
            prefs.target_language = settings.target_language or "same"
            prefs.source_standard = settings.source_standard or "auto"
            prefs.target_standard = settings.target_standard or "c++23"
            prefs.migration_mode = settings.migration_mode or "upgrade"
            if settings.enabled_languages:
                prefs.enabled_languages = list(settings.enabled_languages)
            if settings.enabled_plugins:
                prefs.enabled_plugins = list(settings.enabled_plugins)
            prefs.theme_mode = normalize_theme_mode(settings.theme_mode)
            prefs.code_font_size = max(10, min(18, int(settings.code_font_size or 12)))
            prefs.source_max_mb = max(1.0, min(64.0, float(settings.source_max_mb or 16.0)))
            prefs.source_context_lines = max(3, min(40, int(settings.source_context_lines or 10)))
            prefs.generate_pdf = bool(settings.generate_pdf)
            prefs.pdf_mode = settings.pdf_mode if settings.pdf_mode in ("all", "dossier", "individual") else "all"
            prefs.pdf_view = settings.pdf_view if settings.pdf_view in ("full", "executive", "technical") else "full"
            prefs.anonymize_paths = bool(settings.anonymize_paths)
            prefs.hash_binaries = bool(settings.hash_binaries)
            prefs.default_qt_strategy = settings.default_qt_strategy or "remove_framework"
            prefs.default_misra_profile = settings.default_misra_profile or "all"
            prefs.kb_auto_update_enabled = bool(settings.kb_auto_update_enabled)
            if settings.rule_overrides is not None:
                prefs.rule_overrides = dict(settings.rule_overrides)
            if settings.custom_rules is not None:
                prefs.custom_rules = list(settings.custom_rules)
            save_preferences(prefs)
            get_active_session().log_activity(
                "settings.save",
                details={
                    "theme_mode": prefs.theme_mode,
                    "target_standard": prefs.target_standard,
                    "generate_pdf": bool(prefs.generate_pdf),
                    "rule_overrides_count": len(prefs.rule_overrides or {}),
                    "custom_rules_count": len(prefs.custom_rules or []),
                },
            )
        except OSError as exc:
            get_active_session().log_error("settings.save_error", exc)
        return self.get_workspace_preferences()

    def export_settings_json(self, target_path: str) -> str:
        sess = get_active_session()
        try:
            prefs = load_preferences()
            saved = export_preferences_json(prefs, Path(target_path))
        except Exception as exc:
            sess.log_error("settings.export_error", exc)
            raise
        sess.log_activity("settings.export", details={"file": saved.name})
        return str(saved)

    def import_settings_json(self, source_path: str) -> WorkspacePreferencesDTO:
        sess = get_active_session()
        try:
            import_preferences_json(Path(source_path))
        except Exception as exc:
            sess.log_error("settings.import_error", exc)
            raise
        sess.log_activity("settings.import", details={"file": Path(source_path).name})
        return self.get_workspace_preferences()
