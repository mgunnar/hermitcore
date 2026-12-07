"""Lightweight, 100% offline JSON-backed internationalization (i18n) engine for HermitCore.

Supports `pt-BR` (default) and `en-US`, and automatically discovers any additional
`<locale>.json` catalog dropped into `src/hermitcore/i18n/`.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

DEFAULT_LOCALE = "pt-BR"

_I18N_DIR = Path(__file__).resolve().parent
_LOCK = threading.Lock()
_ACTIVE_LOCALE = DEFAULT_LOCALE
_CATALOGS_CACHE: dict[str, dict[str, str]] | None = None
_META_CACHE: dict[str, dict[str, str]] | None = None

_ALIASES: dict[str, str] = {
    "pt": "pt-BR",
    "pt-br": "pt-BR",
    "pt_br": "pt-BR",
    "portuguese": "pt-BR",
    "portugues": "pt-BR",
    "en": "en-US",
    "en-us": "en-US",
    "en_us": "en-US",
    "en-gb": "en-US",
    "english": "en-US",
    "ingles": "en-US",
}


def _load_catalogs() -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    global _CATALOGS_CACHE, _META_CACHE
    if _CATALOGS_CACHE is not None and _META_CACHE is not None:
        return _CATALOGS_CACHE, _META_CACHE

    catalogs: dict[str, dict[str, str]] = {}
    metas: dict[str, dict[str, str]] = {}
    for jf in sorted(_I18N_DIR.glob("*.json")):
        try:
            raw = json.loads(jf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        meta_raw = raw.get("_meta")
        meta = meta_raw if isinstance(meta_raw, dict) else {}
        loc_id = str(meta.get("id") or jf.stem.replace("_", "-")).strip()
        if not loc_id:
            continue
        strings = {
            str(k): str(v)
            for k, v in raw.items()
            if k != "_meta" and isinstance(k, str) and isinstance(v, str)
        }
        catalogs[loc_id] = strings
        metas[loc_id] = {
            "id": loc_id,
            "name": str(meta.get("name") or loc_id),
            "native_name": str(meta.get("native_name") or meta.get("name") or loc_id),
            "html_lang": str(meta.get("html_lang") or loc_id),
        }

    _CATALOGS_CACHE = catalogs
    _META_CACHE = metas
    return catalogs, metas


def list_locales() -> list[dict[str, str]]:
    """Return metadata entries for all available JSON locales (pt-BR first)."""
    _, metas = _load_catalogs()
    items = list(metas.values())
    items.sort(key=lambda m: (0 if m["id"] == DEFAULT_LOCALE else 1, m["id"]))
    return [dict(m) for m in items]


def normalize_locale(raw: str | None) -> str:
    """Normalize a locale string to a supported catalog ID, falling back safely to `pt-BR`."""
    catalogs, _ = _load_catalogs()
    cleaned = (raw or "").strip()
    if not cleaned:
        return DEFAULT_LOCALE
    low = cleaned.lower().replace("_", "-")
    if low in _ALIASES and _ALIASES[low] in catalogs:
        return _ALIASES[low]
    for cid in catalogs:
        if cid.lower() == low:
            return cid
    prefix = low.split("-", 1)[0]
    if prefix in _ALIASES and _ALIASES[prefix] in catalogs:
        return _ALIASES[prefix]
    for cid in catalogs:
        if cid.lower().startswith(prefix + "-"):
            return cid
    return DEFAULT_LOCALE


def set_locale(locale: str | None) -> str:
    """Set the active process locale and return its normalized ID."""
    global _ACTIVE_LOCALE
    norm = normalize_locale(locale)
    with _LOCK:
        _ACTIVE_LOCALE = norm
    return norm


def get_locale() -> str:
    """Return the active process locale ID."""
    with _LOCK:
        return _ACTIVE_LOCALE


def get_locale_bundle(locale: str | None = None) -> dict[str, str]:
    """Return a full merged translation dictionary (`default` overlaid with `locale`)."""
    catalogs, _ = _load_catalogs()
    norm = normalize_locale(locale) if locale is not None else get_locale()
    merged = dict(catalogs.get(DEFAULT_LOCALE, {}))
    if norm != DEFAULT_LOCALE:
        merged.update(catalogs.get(norm, {}))
    return merged


def t(
    key: str,
    *,
    locale: str | None = None,
    default: str | None = None,
    **kwargs: Any,
) -> str:
    """Translate `key` using `locale` (or active locale), with safe fallback and formatting."""
    catalogs, _ = _load_catalogs()
    norm = normalize_locale(locale) if locale is not None else get_locale()
    template = catalogs.get(norm, {}).get(key)
    if template is None:
        template = catalogs.get(DEFAULT_LOCALE, {}).get(key)
    if template is None:
        template = default if default is not None else key
    if not kwargs:
        return template
    try:
        return template.format(**kwargs)
    except (KeyError, ValueError, IndexError):
        return template
