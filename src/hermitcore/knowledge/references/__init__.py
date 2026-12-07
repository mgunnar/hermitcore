"""Phase 1 Offline Reference Intelligence catalog (ISO C/C++, C++ Core Guidelines, SEI CERT, MITRE CWE).

Strictly offline, read-only, 100% stdlib, and SHA-256 verified against `manifest.json`.
Ontologically separates:
- `standard_guideline`: ISO C/C++, C++ Core Guidelines, SEI CERT C/C++
- `weakness_taxonomy`: MITRE CWE (structural weakness categories, NOT published CVEs)
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

REFERENCE_MANIFEST_FILES: tuple[str, ...] = (
    "references/manifest.json",
    "references/standards_iso_cg.json",
    "references/sei_cert.json",
    "references/mitre_cwe.json",
)

_DATA_FILES: tuple[str, ...] = (
    "standards_iso_cg.json",
    "sei_cert.json",
    "mitre_cwe.json",
)


@dataclass(frozen=True)
class ReferenceSourceMeta:
    """Provenance metadata for an external reference standard or taxonomy."""

    source_id: str
    display_name: str
    organization: str
    version: str
    published_at: str
    layer: str  # standard_guideline | weakness_taxonomy
    license_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ReferenceEntry:
    """Single traceable normative standard, coding guideline, or CWE weakness entry."""

    ref_id: str
    source_id: str
    layer: str  # standard_guideline | weakness_taxonomy
    code: str
    title: str
    summary: str
    edition: str
    published_date: str
    official_locator: str = ""
    source_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_json_sha256(data: Any) -> str:
    payload = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@lru_cache(maxsize=1)
def load_reference_manifest() -> dict[str, Any]:
    pkg = resources.files("hermitcore.knowledge.references")
    raw = json.loads((pkg / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Reference Intelligence manifest.json must be a JSON object.")
    return raw


@lru_cache(maxsize=1)
def _load_sources_map() -> dict[str, ReferenceSourceMeta]:
    manifest = load_reference_manifest()
    out: dict[str, ReferenceSourceMeta] = {}
    for sid, meta in (manifest.get("sources") or {}).items():
        if not isinstance(meta, dict):
            continue
        out[sid] = ReferenceSourceMeta(
            source_id=sid,
            display_name=str(meta.get("display_name", sid)),
            organization=str(meta.get("organization", "")),
            version=str(meta.get("version", "")),
            published_at=str(meta.get("published_at", "")),
            layer=str(meta.get("layer", "standard_guideline")),
            license_note=str(meta.get("license_note", "")),
        )
    return out


@lru_cache(maxsize=1)
def _load_references_index() -> dict[str, ReferenceEntry]:
    pkg = resources.files("hermitcore.knowledge.references")
    sources = _load_sources_map()
    index: dict[str, ReferenceEntry] = {}
    for fname in _DATA_FILES:
        data = json.loads((pkg / fname).read_text(encoding="utf-8"))
        for raw in data.get("entries", []) or []:
            if not isinstance(raw, dict):
                continue
            ref_id = str(raw.get("ref_id", "")).strip()
            if not ref_id:
                continue
            sid = str(raw.get("source_id", "")).strip()
            src_meta = sources.get(sid)
            index[ref_id] = ReferenceEntry(
                ref_id=ref_id,
                source_id=sid,
                layer=str(raw.get("layer", src_meta.layer if src_meta else "standard_guideline")),
                code=str(raw.get("code", ref_id)),
                title=str(raw.get("title", "")),
                summary=str(raw.get("summary", "")),
                edition=str(raw.get("edition", src_meta.version if src_meta else "")),
                published_date=str(raw.get("published_date", src_meta.published_at if src_meta else "")),
                official_locator=str(raw.get("official_locator", "")),
                source_name=src_meta.display_name if src_meta else sid,
            )
    return index


def verify_reference_catalog_integrity() -> tuple[bool, list[str]]:
    """Verify canonical SHA-256 checksums and record counts of all embedded reference files against `manifest.json`."""
    errors: list[str] = []
    try:
        manifest = load_reference_manifest()
    except Exception as exc:
        return (False, [f"Falha ao carregar manifest.json: {exc}"])

    files_spec = manifest.get("files") or {}
    pkg = resources.files("hermitcore.knowledge.references")
    for fname in _DATA_FILES:
        spec = files_spec.get(fname)
        if not isinstance(spec, dict):
            errors.append(f"Arquivo '{fname}' ausente no manifest.json.")
            continue
        try:
            data = json.loads((pkg / fname).read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Erro ao ler '{fname}': {exc}")
            continue
        actual_sha = _canonical_json_sha256(data)
        expected_sha = str(spec.get("canonical_sha256", "")).strip().lower()
        if actual_sha != expected_sha:
            errors.append(f"SHA-256 divergente em '{fname}': esperado={expected_sha[:12]}..., atual={actual_sha[:12]}...")
        actual_cnt = len(data.get("entries", []) or [])
        expected_cnt = int(spec.get("record_count", -1))
        if actual_cnt != expected_cnt:
            errors.append(f"Contagem divergente em '{fname}': esperado={expected_cnt}, atual={actual_cnt}")
    return (len(errors) == 0, errors)


def list_reference_sources() -> tuple[ReferenceSourceMeta, ...]:
    return tuple(_load_sources_map().values())


def list_all_references() -> tuple[ReferenceEntry, ...]:
    return tuple(_load_references_index().values())


def get_reference(ref_id: str) -> ReferenceEntry | None:
    return _load_references_index().get((ref_id or "").strip())


def get_reference_catalog_status() -> dict[str, Any]:
    """Return compact diagnostic status for `hermitcore doctor`, Settings UI, and report metadata."""
    manifest = load_reference_manifest()
    ok, errs = verify_reference_catalog_integrity()
    refs = list_all_references()
    std_cnt = sum(1 for r in refs if r.layer == "standard_guideline")
    cwe_cnt = sum(1 for r in refs if r.layer == "weakness_taxonomy")
    return {
        "catalog_version": str(manifest.get("catalog_version", "1.0.0")),
        "updated_at": str(manifest.get("updated_at", "")),
        "integrity_ok": ok,
        "integrity_errors": errs,
        "sources_count": len(list_reference_sources()),
        "references_total": len(refs),
        "standards_guidelines_count": std_cnt,
        "weakness_taxonomy_count": cwe_cnt,
        "cve_policy": str(manifest.get("cve_policy", "")),
    }


# Deterministic rule-prefix & token mappings for zero-duplication resolution across all 141 built-in rules
_EXACT_RULE_REFS: dict[str, tuple[str, ...]] = {
    "AST-VIRTUAL-DTOR-MISSING": ("CPP-CG:C.35", "CERT-CPP:OOP52-CPP", "CWE-401", "CWE-758"),
    "AST-RULE-OF-THREE-FIVE": ("CPP-CG:C.21", "CPP-CG:R.1", "CWE-415", "CWE-401"),
    "AST-MISSING-OVERRIDE": ("CPP-CG:C.128", "ISO-CPP11"),
    "AST-HEADER-NON-INLINE-DEF": ("ISO-CPP-ODR", "CPP-CG:SF.2", "CWE-758"),
    "AST-IMPLICIT-SINGLE-ARG-CTOR": ("CPP-CG:C.46",),
    "ABI-DLLEXPORT-STL-MEMBER": ("CWE-758",),
    "ABI-EXTERN-C-CPP-SIGNATURE": ("ISO-CPP-LINKAGE", "CWE-758"),
    "ABI-PRAGMA-PACK-UNBALANCED": ("CWE-758",),
    "ABI-PACKED-EXPORTED-LAYOUT-DRIFT": ("CWE-681", "CWE-758"),
    "ABI-CROSS-PROJECT-CRT-DRIFT": ("CWE-758",),
    "QUAL-HIGH-CYCLOMATIC-COMPLEXITY": ("CPP-CG:F.3", "CWE-1121"),
    "QUAL-DEEP-NESTING-DEPTH": ("CPP-CG:F.3", "CWE-1121"),
    "QUAL-OVERSIZED-FUNCTION": ("CPP-CG:F.3",),
    "QUAL-GOD-CLASS-SURFACE": ("CPP-CG:C.1",),
    "SEC-CWE120-UNBOUNDED-COPY": ("CWE-120", "CWE-119", "CERT-C:STR31-C", "CERT-CPP:STR50-CPP"),
    "SEC-CWE134-FORMAT-STRING": ("CWE-134", "CERT-C:FIO30-C"),
    "SEC-CWE78-COMMAND-INJECTION": ("CWE-78", "CERT-C:ENV33-C"),
    "SEC-CWE416-USE-AFTER-FREE-PATTERN": ("CWE-416", "CWE-415", "CERT-C:MEM30-C", "CERT-CPP:MEM50-CPP"),
    "SEC-CWE190-ALLOC-INTEGER-OVERFLOW": ("CWE-190", "CERT-C:INT30-C", "CERT-C:MEM35-C"),
    "SEC-CWE327-WEAK-CRYPTO-OR-PRNG": ("CWE-327", "CWE-338", "CERT-C:MSC30-C"),
    "CPP-AUTO-PTR": ("ISO-CPP17", "CPP-CG:R.1"),
    "CPP-REGISTER-KEYWORD": ("ISO-CPP17",),
    "CPP-DYNAMIC-EXCEPT-SPEC": ("ISO-CPP17",),
    "CPP-RANDOM-SHUFFLE": ("ISO-CPP17",),
    "CPP-FUNC-ADAPTERS": ("ISO-CPP17",),
    "CPP-USING-NAMESPACE-HEADER": ("CPP-CG:SF.7",),
    "CPP-DESTRUCTOR-THROW": ("ISO-CPP11", "CERT-CPP:ERR55-CPP"),
    "CPP-MEMSET-NONTRIVIAL": ("CERT-CPP:OOP57-CPP", "CWE-758"),
    "CPP-MODERNIZATION-NULL": ("ISO-CPP11", "CPP-CG:R.1", "CPP-CG:ES.49"),
    "CPP-THROW-RAW-POINTER": ("CWE-401", "CPP-CG:R.1"),
    "CPP-CATCH-BY-VALUE": ("ISO-CPP11",),
    "CPP-EMPTY-CATCH-ALL": ("CWE-758",),
    "CPP-DELETE-THIS": ("CPP-CG:R.1", "CWE-416", "CERT-CPP:MEM50-CPP"),
    "CPP-VOID-PTR-DELETE": ("CWE-758", "CERT-CPP:OOP52-CPP"),
    "CPP20-STD-REL-OPS": ("ISO-CPP20",),
    "CPP-THREAD-DETACH": ("CPP-CG:CP.20", "CWE-416"),
    "C-UNCHECKED-REALLOC-OVERWRITE": ("CWE-401", "CERT-C:MEM35-C"),
    "C-MEMSET-SWAPPED-ARGS": ("CWE-665", "CWE-758"),
    "C-UNSAFE-GETENV-USAGE": ("CWE-362", "ISO-C11"),
    "MISRA-CPP-21.6-C-ALLOC-IN-CPP": ("CPP-CG:R.1", "CERT-CPP:MEM50-CPP"),
    "ISO-CERT-INSECURE-MEMSET-ZEROIZE": ("CWE-758", "ISO-C23"),
    "ISO-CERT-HARDCODED-CREDENTIAL": ("CWE-20",),
    "C-REMOVED-GETS": ("ISO-C11", "CERT-C:STR31-C", "CWE-242", "CWE-120"),
    "C-UNSAFE-STRCPY-SPRINTF": ("CERT-C:STR31-C", "CWE-120", "CWE-676"),
    "C-SCANF-UNBOUNDED": ("CERT-C:STR31-C", "CWE-120"),
    "C-FORMAT-STRING-NONLITERAL": ("CERT-C:FIO30-C", "CWE-134"),
    "C-UNSAFE-TEMP-FILE": ("CERT-C:FIO21-C", "CWE-377"),
    "C-ALLOCA-STACK-OVERFLOW": ("CWE-121", "CWE-676"),
    "C11-VLA-STACK-RISK": ("ISO-C11", "CWE-121"),
    "INC-MISSING-GUARD": ("CPP-CG:SF.8",),
    "INC-SELF-CONTAINMENT-RISK": ("CPP-CG:SF.8",),
    "PP-MACRO-POLLUTION": ("CERT-C:PRE00-C",),
    "X64-PTR-TO-32BIT-CAST": ("CERT-C:INT36-C", "CPP-CG:ES.49", "CWE-681", "CWE-704"),
    "X64-INT-TO-PTR-CAST": ("CERT-C:INT36-C", "CWE-681", "CWE-704"),
}

_CWE_TOKEN_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
_CERT_TOKEN_RE = re.compile(r"\b([A-Z]{3}\d{2}-(?:CPP|C))\b")
_CPP_CG_TOKEN_RE = re.compile(r"\b(C\.\d+|F\.\d+|SF\.\d+|ES\.\d+|R\.\d+|CP\.\d+|I\.\d+|SL\.str\.\d+|T\.\d+)\b")

_CPP_CG_ALIASES: dict[str, str] = {
    "R.11": "CPP-CG:R.1",
    "ES.47": "CPP-CG:ES.49",
    "C.2": "CPP-CG:C.1",
    "SF.11": "CPP-CG:SF.8",
    "CP.44": "CPP-CG:CP.20",
    "I.11": "CPP-CG:I.2",
    "SL.str.2": "CPP-CG:SL.str.1",
    "F.20": "CPP-CG:F.16",
    "T.10": "CPP-CG:T.1",
}


def resolve_references_for_rule(
    rule_id: str,
    standard_ref: str = "",
    explicit_refs: tuple[str, ...] = (),
) -> list[ReferenceEntry]:
    """Resolve ordered, deduplicated structured `ReferenceEntry` objects for any rule ID offline."""
    idx = _load_references_index()
    candidate_ids: list[str] = []

    def _add(rid: str) -> None:
        if rid in idx and rid not in candidate_ids:
            candidate_ids.append(rid)

    # 1. Explicit rule JSON references (highest priority)
    for er in explicit_refs:
        _add(er.strip())

    # 2. Exact built-in rule table
    r_up = (rule_id or "").strip().upper()
    for mapped in _EXACT_RULE_REFS.get(r_up, ()):
        _add(mapped)

    # 3. Prefix-based ISO standard inference
    if r_up.startswith("CPP11-"):
        _add("ISO-CPP11")
    elif r_up.startswith("CPP14-"):
        _add("ISO-CPP14")
    elif r_up.startswith("CPP17-"):
        _add("ISO-CPP17")
    elif r_up.startswith("CPP20-"):
        _add("ISO-CPP20")
    elif r_up.startswith("CPP23-"):
        _add("ISO-CPP23")
    elif r_up.startswith("C23-"):
        _add("ISO-C23")
    elif r_up.startswith("C11-"):
        _add("ISO-C11")
    elif r_up.startswith("X64-"):
        _add("CWE-681")
        _add("CERT-C:INT36-C")

    # 4. Token extraction from `standard_ref` text (CWE-NNN, CERT codes, ISO editions)
    if standard_ref:
        for m in _CWE_TOKEN_RE.finditer(standard_ref):
            _add(f"CWE-{m.group(1)}")
        for m in _CERT_TOKEN_RE.finditer(standard_ref):
            tok = m.group(1)
            pref = "CERT-CPP" if tok.endswith("-CPP") else "CERT-C"
            _add(f"{pref}:{tok}")
        if "core guidelines" in standard_ref.lower() or "cpp-cg" in standard_ref.lower():
            for m in _CPP_CG_TOKEN_RE.finditer(standard_ref):
                tok = m.group(1)
                _add(_CPP_CG_ALIASES.get(tok, f"CPP-CG:{tok}"))
        if "14882:2011" in standard_ref or "C++11" in standard_ref:
            _add("ISO-CPP11")
        if "14882:2014" in standard_ref or "C++14" in standard_ref:
            _add("ISO-CPP14")
        if "14882:2017" in standard_ref or "C++17" in standard_ref:
            _add("ISO-CPP17")
        if "14882:2020" in standard_ref or "C++20" in standard_ref:
            _add("ISO-CPP20")
        if "14882:2024" in standard_ref or "C++23" in standard_ref:
            _add("ISO-CPP23")
        if "9899:2011" in standard_ref or "C11" in standard_ref:
            _add("ISO-C11")
        if "9899:2024" in standard_ref or "C23" in standard_ref:
            _add("ISO-C23")

    return [idx[cid] for cid in candidate_ids]
