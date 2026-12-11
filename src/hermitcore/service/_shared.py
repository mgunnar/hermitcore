"""Shared service helpers for JSON loading and ScanRequest-to-AuditConfig translation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hermitcore.config import AuditConfig, RuleOverride, load_config
from hermitcore.history import load_preferences
from hermitcore.service.contracts import ScanRequest


def _read_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def build_config_from_request(request: ScanRequest) -> AuditConfig:
    cfg_path = Path(request.config_path).resolve(strict=False) if request.config_path.strip() else None
    cfg = load_config(cfg_path)

    if request.include_roots:
        for ir in request.include_roots:
            cleaned = ir.strip()
            if cleaned and cleaned not in cfg.include_roots:
                cfg.include_roots.append(cleaned)

    for pat in request.excludes:
        p = pat.strip()
        if not p:
            continue
        if any(ch in p for ch in ("*", "?", "/", "\\")):
            if p not in cfg.excluded_globs:
                cfg.excluded_globs.append(p)
        elif p not in cfg.excluded_dirs:
            cfg.excluded_dirs.append(p)

    cfg.migration.mode = (request.migration_mode or "upgrade").strip().lower()
    cfg.migration.source_language = (request.source_language or "auto").strip().lower()
    cfg.migration.target_language = (request.target_language or "same").strip().lower()
    cfg.migration.source_standard = (request.source_standard or "auto").strip().lower()
    cfg.migration.target_standard = (request.target_standard or "c++23").strip().lower()
    cfg.migration.target_toolchain = (request.target_toolchain or "").strip()

    if request.enabled_languages:
        cfg.enabled_languages = list(request.enabled_languages)
    if request.disabled_languages:
        cfg.disabled_languages = list(request.disabled_languages)
    if request.enabled_plugins:
        cfg.enabled_plugins = list(request.enabled_plugins)
    if request.disabled_plugins:
        cfg.disabled_plugins = list(request.disabled_plugins)

    if request.qt_strategy:
        cfg.plugin_config.setdefault("qt", {})["strategy"] = request.qt_strategy.strip().lower()
    if request.misra_profile:
        cfg.plugin_config.setdefault("misra_iso", {})["profile"] = request.misra_profile.strip().lower()

    cfg.generate_pdf = bool(request.generate_pdf)
    cfg.pdf_mode = request.pdf_mode or "all"
    cfg.pdf_view = request.pdf_view or "full"
    cfg.hash_binaries = bool(request.hash_binaries)
    cfg.inspect_binaries = bool(request.inspect_binaries)
    cfg.anonymize_paths = bool(request.anonymize_paths)

    # Apply persisted & request-level rule overrides and safe custom rules
    merged_ov: dict[str, dict[str, Any]] = {}
    merged_cr: list[dict[str, Any]] = []
    try:
        prefs = load_preferences()
        merged_ov.update(prefs.rule_overrides or {})
        merged_cr.extend(prefs.custom_rules or [])
    except OSError:
        pass
    if request.rule_overrides:
        merged_ov.update(request.rule_overrides)
    if request.custom_rules:
        merged_cr = list(request.custom_rules)

    for rid, ov in merged_ov.items():
        if not isinstance(ov, dict):
            continue
        sev_ov = str(ov.get("severity_override") or "").strip() or None
        cfg.rule_overrides[rid] = RuleOverride(
            enabled=bool(ov.get("enabled", True)),
            justification=str(ov.get("justification") or ""),
            severity_override=sev_ov,
            display_name=str(ov.get("display_name") or ""),
            why_problem=str(ov.get("why_problem") or ""),
            recommendation=str(ov.get("recommendation") or ""),
        )
    if merged_cr:
        cfg.custom_rules = list(merged_cr)

    cfg.validate()
    return cfg

