"""Centralized offline Knowledge Base loader (100% stdlib, explicit static manifest, cached)."""

from __future__ import annotations

import copy
import json
from functools import lru_cache
from importlib import resources
from typing import Any

from hermitcore.knowledge.references import REFERENCE_MANIFEST_FILES

KNOWLEDGE_BASE_VERSION = "2.0.0"

# Explicit static manifest (preserves D-02 determinism and PyInstaller compatibility)
KNOWLEDGE_MANIFEST: dict[str, str] = {
    "cpp_standards": "cpp_standards.json",
    "c_standards": "c_standards.json",
    "ada_standards": "ada_standards.json",
    "windows_runtimes": "windows_runtimes.json",
    "boost": "boost.json",
    "codejock": "codejock.json",
    "qt": "qt.json",
    "misra_iso": "misra_iso.json",
}

ALL_KNOWLEDGE_MANIFEST_FILES: tuple[str, ...] = tuple(KNOWLEDGE_MANIFEST.values()) + REFERENCE_MANIFEST_FILES


def list_knowledge_domains() -> tuple[str, ...]:
    """Return all registered knowledge base domain keys in deterministic order."""
    return tuple(KNOWLEDGE_MANIFEST.keys())


@lru_cache(maxsize=None)
def _load_knowledge_cached(domain: str) -> dict[str, Any]:
    filename = KNOWLEDGE_MANIFEST.get(domain)
    if filename is None:
        raise KeyError(f"Unknown knowledge base domain '{domain}'. Available: {sorted(KNOWLEDGE_MANIFEST)}")
    pkg = resources.files("hermitcore.knowledge")
    raw = json.loads((pkg / filename).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Knowledge file '{filename}' must contain a JSON object at top level.")
    return raw


def load_knowledge(domain: str) -> dict[str, Any]:
    """Return a defensive copy of one domain's offline knowledge base dictionary."""
    return copy.deepcopy(_load_knowledge_cached(domain))


def load_combined_knowledge_base() -> dict[str, Any]:
    """Return backward-compatible combined knowledge dictionary backed by the single-source domain JSONs."""
    boost_kb = _load_knowledge_cached("boost")
    codejock_kb = _load_knowledge_cached("codejock")
    win_kb = _load_knowledge_cached("windows_runtimes")
    return {
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "boost_components": copy.deepcopy(boost_kb.get("boost_components", {})),
        "codejock_modules": copy.deepcopy(codejock_kb.get("codejock_modules", {})),
        "msvc_legacy_runtimes": list(win_kb.get("msvc_legacy_runtimes", [])),
        "domains": {dom: copy.deepcopy(_load_knowledge_cached(dom)) for dom in KNOWLEDGE_MANIFEST},
    }
