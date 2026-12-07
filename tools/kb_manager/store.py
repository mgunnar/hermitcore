"""Immutable local snapshot store with staging, canonical SHA-256 manifests, atomic activation & rollback."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hermitcore.knowledge.snapshots import (
    ACTIVE_REGISTRY_FILENAME,
    SNAPSHOT_MANIFEST_FILENAME,
    canonical_json_sha256,
    file_sha256,
    list_local_snapshots,
    read_active_registry,
    resolve_kb_snapshots_dir,
    verify_snapshot_dir,
)

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_segment(raw: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", (raw or "").strip()).strip("._-")
    return cleaned[:64] or "snap"


class ImmutableSnapshotStore:
    """Manages `<base>/<source_id>/<snapshot_id>/` without ever deleting previous snapshots."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = resolve_kb_snapshots_dir(base_dir)

    def ensure_root(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def create_staging_dir(self, source_id: str) -> Path:
        self.ensure_root()
        tx = f"{_safe_segment(source_id)}_{uuid.uuid4().hex[:10]}"
        sdir = self.base_dir / "staging" / tx
        sdir.mkdir(parents=True, exist_ok=True)
        return sdir

    def cleanup_staging_dir(self, staging_dir: Path) -> None:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

    def commit_validated_snapshot(
        self,
        source_id: str,
        normalized_dir: Path,
        manifest_meta: dict[str, Any],
    ) -> tuple[str, Path, str]:
        """Step 6: Store validated payload in a new immutable directory with SHA-256 manifest.

        Never overwrites or deletes any previous snapshot for `source_id`.
        Returns `(snapshot_id, snapshot_dir, primary_sha256)`.
        """
        self.ensure_root()
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        ver_tag = _safe_segment(str(manifest_meta.get("version") or manifest_meta.get("commit_sha", "")[:12] or "update"))
        snapshot_id = f"{ts}_{ver_tag}_{uuid.uuid4().hex[:6]}"
        target_dir = self.base_dir / _safe_segment(source_id) / snapshot_id
        target_dir.mkdir(parents=True, exist_ok=False)

        files_manifest: dict[str, dict[str, Any]] = {}
        primary_sha = ""
        for item in sorted(normalized_dir.rglob("*")):
            if not item.is_file() or item.name == SNAPSHOT_MANIFEST_FILENAME:
                continue
            rel = item.relative_to(normalized_dir).as_posix()
            dst = target_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, dst)
            if dst.suffix.lower() == ".json":
                parsed = json.loads(dst.read_text(encoding="utf-8"))
                csha = canonical_json_sha256(parsed)
                files_manifest[rel] = {
                    "canonical_sha256": csha,
                    "size_bytes": dst.stat().st_size,
                }
                if not primary_sha:
                    primary_sha = csha
            else:
                rsha = file_sha256(dst)
                files_manifest[rel] = {
                    "sha256": rsha,
                    "size_bytes": dst.stat().st_size,
                }
                if not primary_sha:
                    primary_sha = rsha

        if not files_manifest:
            shutil.rmtree(target_dir, ignore_errors=True)
            raise ValueError(f"Snapshot normalizado vazio para '{source_id}' — commit abortado.")

        full_manifest = dict(manifest_meta)
        full_manifest.update(
            {
                "source_id": source_id,
                "snapshot_id": snapshot_id,
                "installed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "integrity_algorithm": "canonical_json_sha256",
                "files": files_manifest,
            }
        )
        mpath = target_dir / SNAPSHOT_MANIFEST_FILENAME
        mpath.write_text(json.dumps(full_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        # Re-verify immediately from disk before returning
        ok, errs, _ = verify_snapshot_dir(target_dir)
        if not ok:
            shutil.rmtree(target_dir, ignore_errors=True)
            raise ValueError(f"Falha na pós-verificação SHA-256 do snapshot: {'; '.join(errs)}")
        return (snapshot_id, target_dir, primary_sha)

    def _write_registry_atomic(self, reg: dict[str, Any]) -> None:
        self.ensure_root()
        reg_path = self.base_dir / ACTIVE_REGISTRY_FILENAME
        fd, tmp_name = tempfile.mkstemp(prefix="reg_", suffix=".tmp", dir=str(self.base_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(reg, indent=2, ensure_ascii=False) + "\n")
            os.replace(tmp_name, reg_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def activate_snapshot(self, source_id: str, snapshot_id: str) -> str:
        """Step 7: Atomically activate `snapshot_id` ONLY after verifying its SHA-256 manifest."""
        snap_dir = self.base_dir / _safe_segment(source_id) / snapshot_id
        ok, errs, _ = verify_snapshot_dir(snap_dir)
        if not ok:
            raise ValueError(f"Ativação bloqueada — snapshot '{snapshot_id}' inválido: {'; '.join(errs)}")

        reg = read_active_registry(self.base_dir)
        active = dict(reg.get("active") or {})
        history = dict(reg.get("activation_history") or {})
        prev_id = str(active.get(source_id) or "")
        active[source_id] = snapshot_id
        src_hist = list(history.get(source_id) or [])
        src_hist.append(
            {
                "snapshot_id": snapshot_id,
                "previous_snapshot_id": prev_id,
                "activated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )
        history[source_id] = src_hist[-50:]
        reg["schema_version"] = "1.0"
        reg["active"] = active
        reg["activation_history"] = history
        self._write_registry_atomic(reg)
        return prev_id

    def record_last_check(self, source_id: str, payload: dict[str, Any]) -> None:
        reg = read_active_registry(self.base_dir)
        checks = dict(reg.get("last_check") or {})
        checks[source_id] = payload
        reg["last_check"] = checks
        self._write_registry_atomic(reg)

    def rollback(self, source_id: str, target_snapshot_id: str | None = None) -> tuple[str, str]:
        """Roll back `source_id` to `target_snapshot_id` or to the previous valid local snapshot (or builtin)."""
        reg = read_active_registry(self.base_dir)
        active = dict(reg.get("active") or {})
        current_id = str(active.get(source_id) or "")
        snaps = [s for s in list_local_snapshots(source_id, snapshots_dir=self.base_dir) if s["integrity_ok"]]

        if target_snapshot_id:
            if target_snapshot_id == "builtin":
                active.pop(source_id, None)
                reg["active"] = active
                self._write_registry_atomic(reg)
                return ("builtin", current_id)
            if not any(s["snapshot_id"] == target_snapshot_id for s in snaps):
                raise ValueError(f"Snapshot '{target_snapshot_id}' não encontrado ou com integridade inválida.")
            prev = self.activate_snapshot(source_id, target_snapshot_id)
            return (target_snapshot_id, prev)

        # Find most recent valid snapshot that isn't the current one
        candidates = [s["snapshot_id"] for s in snaps if s["snapshot_id"] != current_id]
        if candidates:
            target = candidates[0]
            prev = self.activate_snapshot(source_id, target)
            return (target, prev)

        # If only one snapshot was active, revert cleanly to built-in baseline
        if current_id:
            active.pop(source_id, None)
            reg["active"] = active
            self._write_registry_atomic(reg)
            return ("builtin", current_id)

        raise ValueError(f"Não há snapshot anterior disponível para rollback em '{source_id}'.")
