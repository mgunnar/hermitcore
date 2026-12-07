"""100% Offline, read-only Knowledge Snapshot registry & Audit Reference Snapshot builder.

Uses strictly Python stdlib (`hashlib`, `json`, `os`, `pathlib`, `dataclasses`) — ZERO network
or subprocess imports (`D-01`). Resolves active immutable local snapshots under
`<HERMITCORE_HOME>/knowledge_snapshots/` (falling back safely to built-in SHA-256 catalogs)
and produces the frozen `reference_snapshot` recorded in every audit for full reproducibility.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from hermitcore.knowledge.references import get_reference_catalog_status, list_reference_sources
from hermitcore.knowledge.vuln_intel import inspect_vuln_db_status

KB_SNAPSHOTS_ENV_VAR = "HERMITCORE_KB_SNAPSHOTS_DIR"
ACTIVE_REGISTRY_FILENAME = "active_registry.json"
SNAPSHOT_MANIFEST_FILENAME = "manifest.json"


def resolve_kb_snapshots_dir(explicit_dir: str | Path | None = None) -> Path:
    """Resolve the local immutable snapshots root directory (never mutates disk here)."""
    if explicit_dir:
        return Path(explicit_dir).resolve(strict=False)
    env_dir = os.environ.get(KB_SNAPSHOTS_ENV_VAR, "").strip()
    if env_dir:
        return Path(env_dir).resolve(strict=False)
    home_override = os.environ.get("HERMITCORE_HOME", "").strip()
    if home_override:
        return (Path(home_override) / "knowledge_snapshots").resolve(strict=False)
    return (Path.home() / ".hermitcore" / "knowledge_snapshots").resolve(strict=False)


def canonical_json_sha256(data: Any) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_active_registry(snapshots_dir: str | Path | None = None) -> dict[str, Any]:
    """Read `active_registry.json` if present (read-only)."""
    base = resolve_kb_snapshots_dir(snapshots_dir)
    reg_path = base / ACTIVE_REGISTRY_FILENAME
    if not reg_path.is_file():
        return {"schema_version": "1.0", "active": {}, "last_check": {}}
    try:
        data = json.loads(reg_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"schema_version": "1.0", "active": {}, "last_check": {}}
    except Exception:
        return {"schema_version": "1.0", "active": {}, "last_check": {}}


def verify_snapshot_dir(snapshot_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify one immutable snapshot directory against its `manifest.json` SHA-256 digests."""
    mpath = snapshot_dir / SNAPSHOT_MANIFEST_FILENAME
    if not mpath.is_file():
        return (False, [f"Manifesto ausente em {snapshot_dir}"], {})
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:
        return (False, [f"Manifesto JSON inválido em {snapshot_dir}: {exc}"], {})
    if not isinstance(manifest, dict):
        return (False, ["Manifesto não é um objeto JSON."], {})

    errors: list[str] = []
    files = manifest.get("files") or {}
    if not isinstance(files, dict) or not files:
        errors.append("Manifesto não declara nenhum arquivo verificado.")
    else:
        for rel_name, meta in files.items():
            fpath = snapshot_dir / rel_name
            if not fpath.is_file():
                errors.append(f"Arquivo declarado ausente: {rel_name}")
                continue
            if not isinstance(meta, dict):
                errors.append(f"Metadados inválidos para {rel_name}")
                continue
            exp_canon = str(meta.get("canonical_sha256") or "").strip().lower()
            exp_raw = str(meta.get("sha256") or "").strip().lower()
            if exp_canon:
                try:
                    actual = canonical_json_sha256(json.loads(fpath.read_text(encoding="utf-8"))).lower()
                except Exception as exc:
                    errors.append(f"JSON inválido em {rel_name}: {exc}")
                    continue
                if actual != exp_canon:
                    errors.append(f"SHA-256 canônico inválido em {rel_name}")
            elif exp_raw:
                actual = file_sha256(fpath).lower()
                if actual != exp_raw:
                    errors.append(f"SHA-256 inválido em {rel_name}")
            else:
                errors.append(f"Checksum SHA-256 ausente para {rel_name}")
    return (len(errors) == 0, errors, manifest)


def list_local_snapshots(
    source_id: str | None = None,
    *,
    snapshots_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """List immutable snapshots stored locally for one source or all sources (read-only)."""
    base = resolve_kb_snapshots_dir(snapshots_dir)
    reg = read_active_registry(base)
    active_map = reg.get("active") if isinstance(reg.get("active"), dict) else {}

    src_dirs: list[Path] = []
    if source_id:
        p = base / source_id
        if p.is_dir():
            src_dirs.append(p)
    elif base.is_dir():
        src_dirs = sorted(
            [p for p in base.iterdir() if p.is_dir() and p.name != "staging"],
            key=lambda p: p.name.lower(),
        )

    out: list[dict[str, Any]] = []
    for sdir in src_dirs:
        sid = sdir.name
        active_id = str(active_map.get(sid) or "")
        for snap_dir in sorted([p for p in sdir.iterdir() if p.is_dir()], key=lambda p: p.name, reverse=True):
            ok, errs, manifest = verify_snapshot_dir(snap_dir)
            out.append(
                {
                    "source_id": sid,
                    "snapshot_id": snap_dir.name,
                    "path": str(snap_dir),
                    "active": snap_dir.name == active_id,
                    "integrity_ok": ok,
                    "errors": errs,
                    "version": str(manifest.get("version") or ""),
                    "schema_version": str(manifest.get("schema_version") or ""),
                    "commit_sha": str(manifest.get("commit_sha") or ""),
                    "published_at": str(manifest.get("published_at") or ""),
                    "installed_at": str(manifest.get("installed_at") or ""),
                    "record_count": int(manifest.get("record_count", 0) or 0),
                    "summary": str(manifest.get("summary") or ""),
                    "manifest": manifest,
                }
            )
    return out


def _builtin_reference_defaults() -> dict[str, dict[str, Any]]:
    """Build deterministic baseline metadata from the embedded Phase 1 SHA-256 catalog."""
    cat_st = get_reference_catalog_status()
    sources = {s.source_id: s for s in list_reference_sources()}
    ref_dir = Path(__file__).resolve().parent / "references"
    raw_manifest = json.loads((ref_dir / "manifest.json").read_text(encoding="utf-8"))
    files_meta = raw_manifest.get("files") or {}

    cwe_src = sources.get("mitre_cwe")
    iso_src = sources.get("iso_cpp")
    cg_src = sources.get("cpp_core_guidelines")
    cert_src = sources.get("sei_cert")

    return {
        "mitre_cwe": {
            "display_name": "MITRE CWE",
            "version": cwe_src.version if cwe_src else "4.16",
            "schema": "7.0",
            "published_at": cwe_src.published_at if cwe_src else "2024-11-19",
            "entries_count": int((files_meta.get("mitre_cwe.json") or {}).get("record_count", 0)),
            "sha256": str((files_meta.get("mitre_cwe.json") or {}).get("canonical_sha256", "")),
            "origin": "builtin",
            "snapshot_id": f"builtin-v{cat_st.get('catalog_version', '1.1.0')}",
            "integrity_ok": bool(cat_st.get("integrity_ok", False)),
        },
        "iso_cpp": {
            "display_name": "ISO C++",
            "standard": "ISO/IEC 14882:2024",
            "version": "2024",
            "status": "published",
            "published_at": iso_src.published_at if iso_src else "2024-10-19",
            "wg21_draft_commit": "",
            "wg21_draft_label": "não vinculado (apenas metadados normativos)",
            "normative_text_imported": False,
            "sha256": str((files_meta.get("standards_iso_cg.json") or {}).get("canonical_sha256", "")),
            "origin": "builtin",
            "snapshot_id": f"builtin-v{cat_st.get('catalog_version', '1.1.0')}",
            "integrity_ok": bool(cat_st.get("integrity_ok", False)),
        },
        "cpp_core_guidelines": {
            "display_name": "C++ Core Guidelines",
            "version": cg_src.version if cg_src else "2025.01",
            "commit_sha": "builtin-curated-subset",
            "published_at": cg_src.published_at if cg_src else "2025-01-01",
            "entries_count": int((files_meta.get("standards_iso_cg.json") or {}).get("record_count", 0)),
            "sha256": str((files_meta.get("standards_iso_cg.json") or {}).get("canonical_sha256", "")),
            "origin": "builtin",
            "snapshot_id": f"builtin-v{cat_st.get('catalog_version', '1.1.0')}",
            "integrity_ok": bool(cat_st.get("integrity_ok", False)),
        },
        "sei_cert": {
            "display_name": "SEI CERT C/C++",
            "version": cert_src.version if cert_src else "2024",
            "published_at": cert_src.published_at if cert_src else "2024-01-01",
            "entries_count": int((files_meta.get("sei_cert.json") or {}).get("record_count", 0)),
            "sha256": str((files_meta.get("sei_cert.json") or {}).get("canonical_sha256", "")),
            "origin": "builtin",
            "snapshot_id": f"builtin-v{cat_st.get('catalog_version', '1.1.0')}",
            "integrity_ok": bool(cat_st.get("integrity_ok", False)),
        },
    }


def _apply_active_snapshot_overlay(
    defaults: dict[str, dict[str, Any]],
    *,
    snapshots_dir: str | Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Overlay verified active local snapshots onto built-in baselines (rejects tampered snapshots safely)."""
    base = resolve_kb_snapshots_dir(snapshots_dir)
    reg = read_active_registry(base)
    active_map = reg.get("active") if isinstance(reg.get("active"), dict) else {}

    resolved = {k: dict(v) for k, v in defaults.items()}
    for sid, snap_id in active_map.items():
        if not snap_id or sid not in resolved:
            continue
        snap_dir = base / sid / str(snap_id)
        if not snap_dir.is_dir():
            continue
        ok, _errs, manifest = verify_snapshot_dir(snap_dir)
        if not ok:
            # Never trust a corrupted snapshot; fall back to built-in and flag integrity note
            resolved[sid]["snapshot_warning"] = f"Snapshot ativo '{snap_id}' rejeitado por falha de integridade SHA-256 (fallback para embutido)."
            continue

        files_meta = manifest.get("files") or {}
        first_sha = ""
        for _fn, fmeta in files_meta.items():
            if isinstance(fmeta, dict):
                first_sha = str(fmeta.get("canonical_sha256") or fmeta.get("sha256") or "")
                if first_sha:
                    break

        entry = resolved[sid]
        entry["origin"] = "snapshot"
        entry["snapshot_id"] = str(snap_id)
        entry["integrity_ok"] = True
        if manifest.get("version"):
            entry["version"] = str(manifest["version"])
        if manifest.get("schema_version"):
            entry["schema"] = str(manifest["schema_version"])
        if manifest.get("published_at"):
            entry["published_at"] = str(manifest["published_at"])
        if manifest.get("record_count") is not None:
            entry["entries_count"] = int(manifest.get("record_count", 0) or 0)
        if first_sha:
            entry["sha256"] = first_sha
        if sid == "cpp_core_guidelines" and manifest.get("commit_sha"):
            entry["commit_sha"] = str(manifest["commit_sha"])
        if sid == "iso_cpp":
            if manifest.get("standard"):
                entry["standard"] = str(manifest["standard"])
            if manifest.get("edition_status"):
                entry["status"] = str(manifest["edition_status"])
            if manifest.get("wg21_draft_commit"):
                entry["wg21_draft_commit"] = str(manifest["wg21_draft_commit"])
                entry["wg21_draft_label"] = "WG21 Draft (rascunho não-normativo — não é publicação ISO)"
            entry["normative_text_imported"] = bool(manifest.get("normative_text_imported", False))
    return resolved


def build_audit_reference_snapshot(
    *,
    vuln_db_dir: str | Path | None = None,
    kb_snapshots_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build the immutable `reference_snapshot` dictionary persisted in every audit's metadata."""
    resolved = _apply_active_snapshot_overlay(_builtin_reference_defaults(), snapshots_dir=kb_snapshots_dir)

    # Include offline vulnerability DB (OSV + CISA KEV + CVSS) provenance
    vdb = inspect_vuln_db_status(vuln_db_dir)
    vdb_sha = ""
    if vdb.available and vdb.integrity_ok and vdb.bundle_dir:
        mpath = Path(vdb.bundle_dir) / "manifest.json"
        if mpath.is_file():
            try:
                vdb_sha = str(json.loads(mpath.read_text(encoding="utf-8")).get("sqlite_sha256") or "")
            except Exception:
                vdb_sha = ""

    resolved["vuln_intel"] = {
        "display_name": "OSV + CISA KEV + FIRST CVSS",
        "available": vdb.available,
        "integrity_ok": vdb.integrity_ok,
        "bundle_version": vdb.bundle_version,
        "fetched_at": vdb.fetched_at,
        "vulnerabilities_count": vdb.vulnerabilities_count,
        "kev_enriched_count": vdb.kev_enriched_count,
        "sha256": vdb_sha,
        "origin": "snapshot" if (vdb.available and vdb.integrity_ok) else "not_configured",
    }
    return resolved


def format_reference_snapshot_lines(snapshot: dict[str, Any]) -> list[str]:
    """Format `reference_snapshot` into concise human-readable reproducibility lines."""
    if not isinstance(snapshot, dict) or not snapshot:
        return []
    lines: list[str] = []
    cwe = snapshot.get("mitre_cwe") or {}
    if cwe:
        lines.append(
            f"- **MITRE CWE:** `v{cwe.get('version', '?')}` · Schema `{cwe.get('schema', '?')}` "
            f"({cwe.get('entries_count', 0)} itens · `{cwe.get('origin', 'builtin')}` · SHA-256 `{str(cwe.get('sha256', ''))[:12]}`)"
        )
    cg = snapshot.get("cpp_core_guidelines") or {}
    if cg:
        csha = str(cg.get("commit_sha") or "builtin")
        lines.append(
            f"- **C++ Core Guidelines:** `v{cg.get('version', '?')}` · Commit `{csha}` "
            f"(`{cg.get('origin', 'builtin')}` · SHA-256 `{str(cg.get('sha256', ''))[:12]}`)"
        )
    iso = snapshot.get("iso_cpp") or {}
    if iso:
        draft_part = (
            f" · WG21 Draft `{str(iso.get('wg21_draft_commit'))[:12]}` (rascunho não-normativo)"
            if iso.get("wg21_draft_commit")
            else ""
        )
        lines.append(
            f"- **ISO C++:** `{iso.get('standard', 'ISO/IEC 14882:2024')}` (`{iso.get('status', 'published')}`{draft_part} · "
            f"texto normativo importado: `{'sim' if iso.get('normative_text_imported') else 'não'}`)"
        )
    cert = snapshot.get("sei_cert") or {}
    if cert:
        lines.append(
            f"- **SEI CERT C/C++:** `v{cert.get('version', '?')}` ({cert.get('entries_count', 0)} itens · `{cert.get('origin', 'builtin')}`)"
        )
    vuln = snapshot.get("vuln_intel") or {}
    if vuln:
        if vuln.get("available") and vuln.get("integrity_ok"):
            lines.append(
                f"- **OSV + CISA KEV + CVSS:** `v{vuln.get('bundle_version', '?')}` · Snapshot `{vuln.get('fetched_at', 'n/d')}` "
                f"({vuln.get('vulnerabilities_count', 0)} vulns / {vuln.get('kev_enriched_count', 0)} KEV · SHA-256 `{str(vuln.get('sha256', ''))[:12]}`)"
            )
        else:
            lines.append("- **OSV + CISA KEV + CVSS:** `não provisionado` (consulta CVE offline inativa nesta execução)")
    return lines
