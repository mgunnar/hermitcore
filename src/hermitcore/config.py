"""Configuration loading (TOML/JSON), defaults, and validation."""

from __future__ import annotations

import json
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.models.finding import VALID_SEVERITIES
from hermitcore.util.hashing import sha256_text

DEFAULT_EXCLUDED_DIRS: tuple[str, ...] = (
    ".git",
    ".svn",
    ".hg",
    ".vs",
    "Debug",
    "Release",
    "x64",
    "Win32",
    "ipch",
    "obj",
    "out",
    "build",
    "node_modules",
    "__pycache__",
    "packages",
    "tmp",
    "temp",
)

DEFAULT_EXCLUDED_GLOBS: tuple[str, ...] = (
    "cmake-build-*",
    "*.suo",
    "*.ncb",
    "*.aps",
    "*.user",
)


class ConfigError(ValueError):
    """Raised when audit configuration is invalid."""


@dataclass
class RuleOverride:
    """User override for enabling/disabling/renaming/re-prioritizing a rule with justification."""

    enabled: bool = True
    justification: str = ""
    severity_override: str | None = None
    display_name: str = ""
    why_problem: str = ""
    recommendation: str = ""


@dataclass
class Legacy32BitLibraryConfig:
    """Optional user hints identifying the known 32-bit no-source library."""

    names: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    dlls: list[str] = field(default_factory=list)
    libs: list[str] = field(default_factory=list)
    headers: list[str] = field(default_factory=list)
    exported_symbols: list[str] = field(default_factory=list)


VALID_MIGRATION_MODES: tuple[str, ...] = ("upgrade", "cross_language", "audit_only")


@dataclass
class MigrationProfile:
    """Declarative, language-agnostic migration goal (same-language upgrade or cross-language)."""

    mode: str = "upgrade"  # upgrade | cross_language | audit_only
    source_language: str = "auto"  # auto | cpp | c | ada | ...
    target_language: str = "same"  # same | cpp | c | ada | ...
    source_standard: str = "auto"  # auto | c++98 | c++11 | c++14 | c++17 | c++20 | ada83 | ada95 | ...
    target_standard: str = "c++23"  # target standard (for same-language or target language)
    target_toolchain: str = ""

    def effective_target_language(self, source_lang: str) -> str:
        tgt = self.target_language.strip().lower()
        if not tgt or tgt in ("same", "auto"):
            return source_lang.strip().lower()
        return tgt

    def is_cross_language_for(self, source_lang: str) -> bool:
        src = source_lang.strip().lower()
        tgt = self.effective_target_language(src)
        return tgt != src or self.mode.strip().lower() == "cross_language"

    def effective_mode_for(self, source_lang: str) -> str:
        m = self.mode.strip().lower()
        if m == "audit_only":
            return "audit_only"
        if self.is_cross_language_for(source_lang):
            return "cross_language"
        return "upgrade"

    def describe(self) -> str:
        src_lang = self.source_language or "auto"
        tgt_lang = self.target_language or "same"
        src_std = self.source_standard or "auto"
        tgt_std = self.target_standard or "auto"
        if tgt_lang not in ("same", "auto") and tgt_lang.lower() != src_lang.lower():
            base = f"{src_lang} ({src_std}) -> {tgt_lang} ({tgt_std}) [{self.mode}]"
        else:
            base = f"{src_lang}: {src_std} -> {tgt_std} [{self.mode}]"
        if self.target_toolchain:
            base = f"{base} | toolchain={self.target_toolchain}"
        return base

    def to_dict(self) -> dict[str, str]:
        return {
            "mode": self.mode,
            "source_language": self.source_language,
            "target_language": self.target_language,
            "source_standard": self.source_standard,
            "target_standard": self.target_standard,
            "target_toolchain": self.target_toolchain,
        }


@dataclass
class AuditConfig:
    """Validated, immutable-by-convention audit configuration."""

    excluded_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDED_DIRS))
    excluded_globs: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDED_GLOBS))
    include_roots: list[str] = field(default_factory=list)
    path_aliases: dict[str, str] = field(default_factory=dict)
    legacy_32bit_library: Legacy32BitLibraryConfig = field(
        default_factory=Legacy32BitLibraryConfig
    )
    migration: MigrationProfile = field(default_factory=MigrationProfile)
    informed_boost_version: str = "1.42.0"
    informed_codejock_version: str = "11.1.3"
    max_file_size_mb: float = 16.0
    max_files: int = 200_000
    max_directory_depth: int = 64
    max_include_depth: int = 32
    parse_timeout_seconds: float = 30.0
    fallback_encoding: str = "cp1252"
    follow_symlinks: bool = False
    hash_binaries: bool = False
    inspect_binaries: bool = True
    anonymize_paths: bool = False
    baseline_path: str = ""
    vuln_db_dir: str = ""
    generate_pdf: bool = False
    pdf_mode: str = "all"
    pdf_view: str = "full"
    report_language: str = "pt-BR"
    min_summary_severity: str = "Low"
    enabled_languages: list[str] = field(default_factory=list)
    disabled_languages: list[str] = field(default_factory=list)
    language_config: dict[str, dict[str, Any]] = field(default_factory=dict)
    enabled_plugins: list[str] = field(default_factory=list)
    disabled_plugins: list[str] = field(default_factory=list)
    plugin_config: dict[str, dict[str, Any]] = field(default_factory=dict)
    analyzed_extensions: dict[str, list[str]] = field(
        default_factory=lambda: {
            "solution": [".sln"],
            "vcproj": [".vcproj"],
            "vcxproj": [".vcxproj"],
            "other_vs_project": [".csproj", ".vbproj", ".vdproj", ".dsp", ".dsw"],
            "msbuild_aux": [".props", ".targets", ".rules", ".vsprops"],
            "makefile": [".mak", ".mk"],
            "gpr_project": [".gpr"],
            "c_source": [".c"],
            "cpp_source": [".cc", ".cpp", ".cxx"],
            "cpp_header": [".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".ixx"],
            "ada_spec": [".ads"],
            "ada_body": [".adb", ".ada"],
            "resource": [".rc", ".rc2", ".def", ".manifest", ".idl", ".odl", ".mc", ".natvis"],
            "script_doc": [".bat", ".cmd", ".ps1", ".txt", ".md"],
            "binary": [".exe", ".dll", ".lib", ".obj", ".ocx", ".tlb", ".pdb", ".ilk", ".exp"],
        }
    )
    rule_overrides: dict[str, RuleOverride] = field(default_factory=dict)
    custom_rules: list[dict[str, Any]] = field(default_factory=list)

    def validate(self) -> None:
        from hermitcore.i18n import normalize_locale

        self.report_language = normalize_locale(self.report_language)
        if self.max_file_size_mb <= 0:
            raise ConfigError("max_file_size_mb must be positive.")
        if self.max_files <= 0:
            raise ConfigError("max_files must be positive.")
        if self.max_directory_depth <= 0:
            raise ConfigError("max_directory_depth must be positive.")
        if self.max_include_depth <= 0:
            raise ConfigError("max_include_depth must be positive.")
        if self.parse_timeout_seconds <= 0:
            raise ConfigError("parse_timeout_seconds must be positive.")
        if self.min_summary_severity not in VALID_SEVERITIES:
            raise ConfigError(
                f"Invalid min_summary_severity '{self.min_summary_severity}'. "
                f"Expected one of {VALID_SEVERITIES}."
            )
        if self.pdf_mode not in ("all", "individual", "dossier"):
            raise ConfigError(
                f"Invalid pdf_mode '{self.pdf_mode}'. Expected 'all', 'individual', or 'dossier'."
            )
        if self.pdf_view not in ("full", "executive", "technical"):
            raise ConfigError(
                f"Invalid pdf_view '{self.pdf_view}'. Expected 'full', 'executive', or 'technical'."
            )
        if self.migration.mode not in VALID_MIGRATION_MODES:
            raise ConfigError(
                f"Invalid migration.mode '{self.migration.mode}'. "
                f"Expected one of {VALID_MIGRATION_MODES}."
            )
        for rule_id, override in self.rule_overrides.items():
            if override.severity_override and override.severity_override not in VALID_SEVERITIES:
                raise ConfigError(
                    f"Invalid severity_override '{override.severity_override}' for rule '{rule_id}'."
                )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def analysis_parameters_snapshot(
        self,
        *,
        active_languages: list[str] | None = None,
        active_plugins: list[str] | None = None,
        ruleset_version: str = "",
    ) -> dict[str, Any]:
        """Normalized snapshot of parameters that affect static findings (for apples-to-apples history comparison)."""
        eff_langs = (
            sorted({x.strip().lower() for x in active_languages if x.strip()})
            if active_languages is not None
            else sorted({x.strip().lower() for x in self.enabled_languages if x.strip()})
        )
        eff_plugs = (
            sorted({x.strip().lower() for x in active_plugins if x.strip()})
            if active_plugins is not None
            else sorted({x.strip().lower() for x in self.enabled_plugins if x.strip()})
        )
        norm_overrides = {
            rid: {
                "enabled": bool(ov.enabled),
                "severity_override": ov.severity_override or "",
            }
            for rid, ov in sorted(self.rule_overrides.items())
        }
        norm_custom = sorted(
            (
                {
                    "rule_id": str(cr.get("rule_id", "")),
                    "pattern": str(cr.get("pattern", "")),
                    "severity": str(cr.get("severity", "Medium")),
                    "category": str(cr.get("category", "")),
                    "detection_method": str(cr.get("detection_method", "regex_code")),
                    "applicable_extensions": sorted(
                        str(e).strip().lower() for e in (cr.get("applicable_extensions") or [])
                    ),
                }
                for cr in self.custom_rules
                if isinstance(cr, dict) and cr.get("enabled", True)
            ),
            key=lambda x: x["rule_id"],
        )
        norm_plug_cfg = {
            k.strip().lower(): dict(sorted(v.items()))
            for k, v in sorted(self.plugin_config.items())
            if isinstance(v, dict)
        }
        norm_lang_cfg = {
            k.strip().lower(): dict(sorted(v.items()))
            for k, v in sorted(self.language_config.items())
            if isinstance(v, dict)
        }
        return {
            "migration": self.migration.to_dict(),
            "active_languages": eff_langs,
            "disabled_languages": sorted({x.strip().lower() for x in self.disabled_languages if x.strip()}),
            "active_plugins": eff_plugs,
            "disabled_plugins": sorted({x.strip().lower() for x in self.disabled_plugins if x.strip()}),
            "plugin_config": norm_plug_cfg,
            "language_config": norm_lang_cfg,
            "inspect_binaries": bool(self.inspect_binaries),
            "excluded_dirs": sorted({x.strip() for x in self.excluded_dirs if x.strip()}),
            "excluded_globs": sorted({x.strip() for x in self.excluded_globs if x.strip()}),
            "include_roots_count": len(self.include_roots),
            "rule_overrides": norm_overrides,
            "custom_rules": norm_custom,
            "ruleset_version": ruleset_version,
        }

    def analysis_profile_hash(
        self,
        *,
        active_languages: list[str] | None = None,
        active_plugins: list[str] | None = None,
        ruleset_version: str = "",
    ) -> str:
        """Deterministic hash over finding-affecting parameters only (ignores PDF/anonymize formatting flags)."""
        snap = self.analysis_parameters_snapshot(
            active_languages=active_languages,
            active_plugins=active_plugins,
            ruleset_version=ruleset_version,
        )
        serialized = json.dumps(snap, sort_keys=True, ensure_ascii=True)
        return sha256_text(serialized)[:16]

    def describe_analysis_profile(
        self,
        *,
        active_languages: list[str] | None = None,
        active_plugins: list[str] | None = None,
    ) -> str:
        """Short, human-readable label summarizing the active analysis profile."""
        parts = [self.migration.describe()]
        if active_plugins is not None:
            plug_tags: list[str] = []
            for p in sorted(active_plugins):
                short_p = p.split(".")[-1]
                if short_p == "misra_iso":
                    prof = str(self.plugin_config.get("misra_iso", {}).get("profile", "all"))
                    plug_tags.append(f"misra_iso({prof})")
                elif short_p == "qt":
                    strat = str(self.plugin_config.get("qt", {}).get("strategy", "remove_framework"))
                    plug_tags.append(f"qt({strat})")
                else:
                    plug_tags.append(short_p)
            parts.append("plugins: " + (", ".join(plug_tags) if plug_tags else "nenhum"))
        if self.rule_overrides:
            parts.append(f"overrides: {len(self.rule_overrides)}")
        active_custom = sum(1 for c in self.custom_rules if isinstance(c, dict) and c.get("enabled", True))
        if active_custom:
            parts.append(f"custom_rules: {active_custom}")
        return " | ".join(parts)

    def config_hash(self) -> str:
        serialized = json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=True)
        return sha256_text(serialized)[:16]

    def to_toml_string(self) -> str:
        """Render human-readable TOML representation for `show-config`."""
        lines = [
            "# hermitcore effective configuration",
            f"informed_boost_version = {json.dumps(self.informed_boost_version)}",
            f"informed_codejock_version = {json.dumps(self.informed_codejock_version)}",
            f"max_file_size_mb = {self.max_file_size_mb}",
            f"max_files = {self.max_files}",
            f"max_directory_depth = {self.max_directory_depth}",
            f"max_include_depth = {self.max_include_depth}",
            f"parse_timeout_seconds = {self.parse_timeout_seconds}",
            f"fallback_encoding = {json.dumps(self.fallback_encoding)}",
            f"follow_symlinks = {'true' if self.follow_symlinks else 'false'}",
            f"hash_binaries = {'true' if self.hash_binaries else 'false'}",
            f"inspect_binaries = {'true' if self.inspect_binaries else 'false'}",
            f"anonymize_paths = {'true' if self.anonymize_paths else 'false'}",
            f"generate_pdf = {'true' if self.generate_pdf else 'false'}",
            f"pdf_mode = {json.dumps(self.pdf_mode)}",
            f"pdf_view = {json.dumps(self.pdf_view)}",
            f"min_summary_severity = {json.dumps(self.min_summary_severity)}",
            f"enabled_languages = {json.dumps(self.enabled_languages)}",
            f"disabled_languages = {json.dumps(self.disabled_languages)}",
            f"enabled_plugins = {json.dumps(self.enabled_plugins)}",
            f"disabled_plugins = {json.dumps(self.disabled_plugins)}",
            f"excluded_dirs = {json.dumps(self.excluded_dirs)}",
            f"excluded_globs = {json.dumps(self.excluded_globs)}",
            f"include_roots = {json.dumps(self.include_roots)}",
            "",
            "[migration]",
            f"mode = {json.dumps(self.migration.mode)}",
            f"source_language = {json.dumps(self.migration.source_language)}",
            f"target_language = {json.dumps(self.migration.target_language)}",
            f"source_standard = {json.dumps(self.migration.source_standard)}",
            f"target_standard = {json.dumps(self.migration.target_standard)}",
            f"target_toolchain = {json.dumps(self.migration.target_toolchain)}",
            "",
            "[path_aliases]",
        ]
        for k, v in sorted(self.path_aliases.items()):
            lines.append(f"{json.dumps(k)} = {json.dumps(v)}")
        lines.extend(
            [
                "",
                "[legacy_32bit_library]",
                f"names = {json.dumps(self.legacy_32bit_library.names)}",
                f"paths = {json.dumps(self.legacy_32bit_library.paths)}",
                f"dlls = {json.dumps(self.legacy_32bit_library.dlls)}",
                f"libs = {json.dumps(self.legacy_32bit_library.libs)}",
                f"headers = {json.dumps(self.legacy_32bit_library.headers)}",
                f"exported_symbols = {json.dumps(self.legacy_32bit_library.exported_symbols)}",
            ]
        )
        if self.language_config:
            lines.append("")
            for lid, lcfg in sorted(self.language_config.items()):
                lines.append(f"[languages.{json.dumps(lid)}]")
                for lk, lv in sorted(lcfg.items()):
                    lines.append(f"{lk} = {json.dumps(lv)}")
        if self.plugin_config:
            lines.append("")
            for pid, pcfg in sorted(self.plugin_config.items()):
                lines.append(f"[plugins.{json.dumps(pid)}]")
                for pk, pv in sorted(pcfg.items()):
                    lines.append(f"{pk} = {json.dumps(pv)}")
        if self.rule_overrides:
            lines.append("")
            for rule_id, ov in sorted(self.rule_overrides.items()):
                lines.append(f"[rules.{json.dumps(rule_id)}]")
                lines.append(f"enabled = {'true' if ov.enabled else 'false'}")
                lines.append(f"justification = {json.dumps(ov.justification)}")
                if ov.severity_override:
                    lines.append(f"severity_override = {json.dumps(ov.severity_override)}")
        return "\n".join(lines) + "\n"


def load_config(config_path: Path | None = None) -> AuditConfig:
    """Load configuration from an optional TOML or JSON file merged onto safe defaults."""
    cfg = AuditConfig()
    if config_path is None:
        cfg.validate()
        return cfg

    if not config_path.exists() or not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}")

    try:
        raw_bytes = config_path.read_bytes()
        suffix = config_path.suffix.lower()
        if suffix == ".json":
            data = json.loads(raw_bytes.decode("utf-8-sig"))
        elif suffix in (".toml", ""):
            data = tomllib.loads(raw_bytes.decode("utf-8-sig"))
        else:
            raise ConfigError(
                f"Unsupported config file extension '{suffix}' (expected .toml or .json)."
            )
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"Failed to parse config file '{config_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("Top-level configuration must be an object/table.")

    if "excluded_dirs" in data:
        cfg.excluded_dirs = [str(x) for x in data["excluded_dirs"]]
    if "vuln_db_dir" in data:
        cfg.vuln_db_dir = str(data["vuln_db_dir"] or "").strip()
    if "excluded_globs" in data:
        cfg.excluded_globs = [str(x) for x in data["excluded_globs"]]
    if "include_roots" in data:
        cfg.include_roots = [str(x) for x in data["include_roots"]]
    if "enabled_languages" in data:
        cfg.enabled_languages = [str(x) for x in data["enabled_languages"]]
    if "disabled_languages" in data:
        cfg.disabled_languages = [str(x) for x in data["disabled_languages"]]
    if "languages" in data and isinstance(data["languages"], dict):
        for lid, lcfg in data["languages"].items():
            if isinstance(lcfg, dict):
                cfg.language_config[str(lid)] = dict(lcfg)
    if "language_config" in data and isinstance(data["language_config"], dict):
        for lid, lcfg in data["language_config"].items():
            if isinstance(lcfg, dict):
                cfg.language_config[str(lid)] = dict(lcfg)
    if "migration" in data and isinstance(data["migration"], dict):
        mig = data["migration"]
        cfg.migration = MigrationProfile(
            mode=str(mig.get("mode", cfg.migration.mode)).strip().lower(),
            source_language=str(mig.get("source_language", cfg.migration.source_language)).strip().lower(),
            target_language=str(mig.get("target_language", cfg.migration.target_language)).strip().lower(),
            source_standard=str(mig.get("source_standard", cfg.migration.source_standard)).strip().lower(),
            target_standard=str(mig.get("target_standard", cfg.migration.target_standard)).strip().lower(),
            target_toolchain=str(mig.get("target_toolchain", cfg.migration.target_toolchain)).strip(),
        )
    if "enabled_plugins" in data:
        cfg.enabled_plugins = [str(x) for x in data["enabled_plugins"]]
    if "disabled_plugins" in data:
        cfg.disabled_plugins = [str(x) for x in data["disabled_plugins"]]
    if "plugins" in data and isinstance(data["plugins"], dict):
        for pid, pcfg in data["plugins"].items():
            if isinstance(pcfg, dict):
                cfg.plugin_config[str(pid)] = dict(pcfg)
    if "plugin_config" in data and isinstance(data["plugin_config"], dict):
        for pid, pcfg in data["plugin_config"].items():
            if isinstance(pcfg, dict):
                cfg.plugin_config[str(pid)] = dict(pcfg)
    if "path_aliases" in data and isinstance(data["path_aliases"], dict):
        cfg.path_aliases = {str(k): str(v) for k, v in data["path_aliases"].items()}

    if "legacy_32bit_library" in data and isinstance(data["legacy_32bit_library"], dict):
        lib_data = data["legacy_32bit_library"]
        cfg.legacy_32bit_library = Legacy32BitLibraryConfig(
            names=[str(x) for x in lib_data.get("names", [])],
            paths=[str(x) for x in lib_data.get("paths", [])],
            dlls=[str(x) for x in lib_data.get("dlls", [])],
            libs=[str(x) for x in lib_data.get("libs", [])],
            headers=[str(x) for x in lib_data.get("headers", [])],
            exported_symbols=[str(x) for x in lib_data.get("exported_symbols", [])],
        )

    for scalar_key in (
        "informed_boost_version",
        "informed_codejock_version",
        "fallback_encoding",
        "min_summary_severity",
        "pdf_mode",
        "pdf_view",
    ):
        if scalar_key in data:
            setattr(cfg, scalar_key, str(data[scalar_key]))

    for float_key in ("max_file_size_mb", "parse_timeout_seconds"):
        if float_key in data:
            setattr(cfg, float_key, float(data[float_key]))

    for int_key in ("max_files", "max_directory_depth", "max_include_depth"):
        if int_key in data:
            setattr(cfg, int_key, int(data[int_key]))

    for bool_key in (
        "follow_symlinks",
        "hash_binaries",
        "inspect_binaries",
        "anonymize_paths",
        "generate_pdf",
    ):
        if bool_key in data:
            setattr(cfg, bool_key, bool(data[bool_key]))

    limits = data.get("limits")
    if isinstance(limits, dict):
        if "max_file_size_mb" in limits:
            cfg.max_file_size_mb = float(limits["max_file_size_mb"])
        if "max_files" in limits:
            cfg.max_files = int(limits["max_files"])
        if "max_directory_depth" in limits:
            cfg.max_directory_depth = int(limits["max_directory_depth"])
        if "max_include_depth" in limits:
            cfg.max_include_depth = int(limits["max_include_depth"])
        if "parse_timeout_seconds" in limits:
            cfg.parse_timeout_seconds = float(limits["parse_timeout_seconds"])

    if "analyzed_extensions" in data and isinstance(data["analyzed_extensions"], dict):
        for cat, exts in data["analyzed_extensions"].items():
            cfg.analyzed_extensions[str(cat)] = [str(e).lower() for e in exts]

    rules_table = data.get("rules", {})
    if isinstance(rules_table, dict):
        for rule_id, r_val in rules_table.items():
            if isinstance(r_val, bool):
                cfg.rule_overrides[str(rule_id)] = RuleOverride(enabled=r_val)
            elif isinstance(r_val, dict):
                cfg.rule_overrides[str(rule_id)] = RuleOverride(
                    enabled=bool(r_val.get("enabled", True)),
                    justification=str(r_val.get("justification", "")),
                    severity_override=(
                        str(r_val["severity_override"])
                        if r_val.get("severity_override")
                        else None
                    ),
                )

    cfg.validate()
    return cfg
