"""Wave 12 (Script 73): Decompose config.py:load_config into focused parsing/merging helpers.

Idempotent refactoring script validated with ast.parse, compile(), and symtable.
"""

from __future__ import annotations

import ast
import symtable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "src" / "hermitcore" / "config.py"

DECOMPOSED_LOADER_BLOCK = '''_STR_LIST_KEYS: tuple[str, ...] = (
    "excluded_dirs",
    "excluded_globs",
    "include_roots",
    "enabled_languages",
    "disabled_languages",
    "enabled_plugins",
    "disabled_plugins",
)

_SCALAR_STR_KEYS: tuple[str, ...] = (
    "informed_boost_version",
    "informed_codejock_version",
    "fallback_encoding",
    "min_summary_severity",
    "pdf_mode",
    "pdf_view",
)

_FLOAT_KEYS: tuple[str, ...] = ("max_file_size_mb", "parse_timeout_seconds")
_INT_KEYS: tuple[str, ...] = ("max_files", "max_directory_depth", "max_include_depth")
_BOOL_KEYS: tuple[str, ...] = (
    "follow_symlinks",
    "hash_binaries",
    "inspect_binaries",
    "anonymize_paths",
    "generate_pdf",
)


def _read_raw_config(config_path: Path) -> dict[str, Any]:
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
    return data


def _merge_nested_dict_tables(
    target: dict[str, dict[str, Any]],
    data: dict[str, Any],
    *table_keys: str,
) -> None:
    for table_key in table_keys:
        table = data.get(table_key)
        if not isinstance(table, dict):
            continue
        for item_id, item_cfg in table.items():
            if isinstance(item_cfg, dict):
                target[str(item_id)] = dict(item_cfg)


def _apply_typed_fields(cfg: AuditConfig, data: dict[str, Any]) -> None:
    for list_key in _STR_LIST_KEYS:
        if list_key in data:
            setattr(cfg, list_key, [str(x) for x in data[list_key]])

    if "vuln_db_dir" in data:
        cfg.vuln_db_dir = str(data["vuln_db_dir"] or "").strip()

    for scalar_key in _SCALAR_STR_KEYS:
        if scalar_key in data:
            setattr(cfg, scalar_key, str(data[scalar_key]))

    for float_key in _FLOAT_KEYS:
        if float_key in data:
            setattr(cfg, float_key, float(data[float_key]))

    for int_key in _INT_KEYS:
        if int_key in data:
            setattr(cfg, int_key, int(data[int_key]))

    for bool_key in _BOOL_KEYS:
        if bool_key in data:
            setattr(cfg, bool_key, bool(data[bool_key]))

    limits = data.get("limits")
    if isinstance(limits, dict):
        for float_key in _FLOAT_KEYS:
            if float_key in limits:
                setattr(cfg, float_key, float(limits[float_key]))
        for int_key in _INT_KEYS:
            if int_key in limits:
                setattr(cfg, int_key, int(limits[int_key]))


def _apply_nested_mappings(cfg: AuditConfig, data: dict[str, Any]) -> None:
    _merge_nested_dict_tables(cfg.language_config, data, "languages", "language_config")
    _merge_nested_dict_tables(cfg.plugin_config, data, "plugins", "plugin_config")

    aliases = data.get("path_aliases")
    if isinstance(aliases, dict):
        cfg.path_aliases = {str(k): str(v) for k, v in aliases.items()}

    extensions = data.get("analyzed_extensions")
    if isinstance(extensions, dict):
        for cat, exts in extensions.items():
            cfg.analyzed_extensions[str(cat)] = [str(e).lower() for e in exts]


def _apply_migration_profile(cfg: AuditConfig, data: dict[str, Any]) -> None:
    mig = data.get("migration")
    if not isinstance(mig, dict):
        return
    cfg.migration = MigrationProfile(
        mode=str(mig.get("mode", cfg.migration.mode)).strip().lower(),
        source_language=str(mig.get("source_language", cfg.migration.source_language)).strip().lower(),
        target_language=str(mig.get("target_language", cfg.migration.target_language)).strip().lower(),
        source_standard=str(mig.get("source_standard", cfg.migration.source_standard)).strip().lower(),
        target_standard=str(mig.get("target_standard", cfg.migration.target_standard)).strip().lower(),
        target_toolchain=str(mig.get("target_toolchain", cfg.migration.target_toolchain)).strip(),
    )


def _apply_legacy_library_config(cfg: AuditConfig, data: dict[str, Any]) -> None:
    lib_data = data.get("legacy_32bit_library")
    if not isinstance(lib_data, dict):
        return
    cfg.legacy_32bit_library = Legacy32BitLibraryConfig(
        names=[str(x) for x in lib_data.get("names", [])],
        paths=[str(x) for x in lib_data.get("paths", [])],
        dlls=[str(x) for x in lib_data.get("dlls", [])],
        libs=[str(x) for x in lib_data.get("libs", [])],
        headers=[str(x) for x in lib_data.get("headers", [])],
        exported_symbols=[str(x) for x in lib_data.get("exported_symbols", [])],
    )


def _apply_rule_overrides(cfg: AuditConfig, data: dict[str, Any]) -> None:
    rules_table = data.get("rules", {})
    if not isinstance(rules_table, dict):
        return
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


def load_config(config_path: Path | None = None) -> AuditConfig:
    """Load configuration from an optional TOML or JSON file merged onto safe defaults."""
    cfg = AuditConfig()
    if config_path is None:
        cfg.validate()
        return cfg

    data = _read_raw_config(config_path)
    _apply_typed_fields(cfg, data)
    _apply_nested_mappings(cfg, data)
    _apply_migration_profile(cfg, data)
    _apply_legacy_library_config(cfg, data)
    _apply_rule_overrides(cfg, data)

    cfg.validate()
    return cfg
'''


def validate_python_file(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    ast.parse(source, filename=str(path))
    compile(source, str(path), "exec")
    symtable.symtable(source, str(path), "exec")


def decompose_config_loader() -> bool:
    text = CONFIG_PATH.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(CONFIG_PATH))

    top_funcs = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    if "_read_raw_config" in top_funcs and "load_config" in top_funcs:
        return False

    load_node = top_funcs.get("load_config")
    if load_node is None or load_node.end_lineno is None:
        raise RuntimeError("Could not locate top-level `load_config` in config.py")

    lines = text.splitlines(keepends=True)
    start_idx = load_node.lineno - 1
    end_idx = load_node.end_lineno

    updated = "".join(lines[:start_idx]) + DECOMPOSED_LOADER_BLOCK + "".join(lines[end_idx:])
    CONFIG_PATH.write_text(updated, encoding="utf-8")
    return True


def main() -> None:
    changed = decompose_config_loader()
    validate_python_file(CONFIG_PATH)

    if changed:
        print(f"Decomposed and validated: {CONFIG_PATH.relative_to(ROOT).as_posix()}")
    else:
        print("No changes needed (already idempotent). config.py validated.")


if __name__ == "__main__":
    main()