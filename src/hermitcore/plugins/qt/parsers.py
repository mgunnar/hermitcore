"""Pure XML, version-decoding, layer-classification, and Qt library/header matching helpers."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from hermitcore.knowledge import load_knowledge
from hermitcore.plugins.qt.constants import (
    _DOMAIN_PATH_SEGMENTS,
    _QT_LIB_RE,
    _QT_UNIT_PAIR_EXTS,
    _QT_VERSION_GUARD_RE,
    _UI_PATH_SEGMENTS,
)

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


def _parse_qrc_xml(text: str) -> list[str]:
    """Parse Qt `.qrc` XML safely (stdlib) and return embedded `:/...` resource paths."""
    resources: list[str] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return resources
    for qres in root.iter("qresource"):
        prefix = str(qres.attrib.get("prefix") or "/").strip()
        if not prefix.startswith("/"):
            prefix = "/" + prefix
        prefix = prefix.rstrip("/")
        for fnode in qres.findall("file"):
            alias = str(fnode.attrib.get("alias") or "").strip()
            body = (fnode.text or "").strip()
            rel = alias or body
            if not rel:
                continue
            rel_clean = rel.lstrip("/")
            uri = f":{prefix}/{rel_clean}" if prefix else f":/{rel_clean}"
            resources.append(uri)
    return resources


def _parse_ui_xml(text: str) -> tuple[list[dict[str, str]], int]:
    """Parse Qt Designer `.ui` XML safely (stdlib) returning `(custom_widgets, connections_count)`."""
    custom_widgets: list[dict[str, str]] = []
    connections_count = 0
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return custom_widgets, 0
    for cw in root.iter("customwidget"):
        cls_el = cw.find("class")
        hdr_el = cw.find("header")
        cls_name = (cls_el.text or "").strip() if cls_el is not None else ""
        hdr_name = (hdr_el.text or "").strip() if hdr_el is not None else ""
        if cls_name:
            custom_widgets.append({"class": cls_name, "header": hdr_name})
    for conns in root.iter("connections"):
        connections_count += len(conns.findall("connection"))
    return custom_widgets, connections_count


def _logical_unit_key_for_unowned(fpath: str) -> str:
    """Group unowned `.h/.hpp/.cpp/.ui/.qml` files sharing `(parent_dir, stem)` into one logical unit."""
    p = Path(fpath)
    ext_l = p.suffix.lower()
    if ext_l in _QT_UNIT_PAIR_EXTS:
        parent_norm = p.parent.as_posix().lower()
        return f"__unit__:{parent_norm}::{p.stem.lower()}"
    return f"__unowned__:{fpath}"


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
