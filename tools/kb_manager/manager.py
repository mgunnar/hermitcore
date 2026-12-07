"""Unified 7-step transactional Knowledge Base Update Manager orchestrator."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hermitcore.knowledge.snapshots import (
    build_audit_reference_snapshot,
    list_local_snapshots,
    read_active_registry,
)
from tools.kb_manager.adapters import (
    CppCoreGuidelinesAdapter,
    FetcherFn,
    IsoCppAdapter,
    MitreCweAdapter,
    OsvKevAdapter,
    SeiCertAdapter,
)
from tools.kb_manager.models import (
    KnowledgeSourceAdapter,
    RemoteSourceInfo,
    SourceStatusReport,
    UpdatePreview,
    UpdateTransactionResult,
)
from tools.kb_manager.store import ImmutableSnapshotStore


def _default_vuln_db_target() -> Path:
    env_dir = os.environ.get("HERMITCORE_VULN_DB_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    home = os.environ.get("HERMITCORE_HOME", "").strip()
    if home:
        return Path(home) / "vuln_intel"
    return Path.home() / ".hermitcore" / "vuln_intel"


class KnowledgeBaseUpdateManager:
    """Common transactional manager for all HermitCore knowledge sources."""

    def __init__(
        self,
        *,
        snapshots_dir: str | Path | None = None,
        vuln_db_dir: str | Path | None = None,
        fetcher: FetcherFn | None = None,
        adapters: list[KnowledgeSourceAdapter] | None = None,
    ) -> None:
        self.store = ImmutableSnapshotStore(snapshots_dir)
        self.vuln_db_dir = Path(vuln_db_dir) if vuln_db_dir else _default_vuln_db_target()
        if adapters is not None:
            self._adapters = {a.source_id: a for a in adapters}
        else:
            default_list: list[KnowledgeSourceAdapter] = [
                MitreCweAdapter(fetcher=fetcher),
                IsoCppAdapter(fetcher=fetcher),
                CppCoreGuidelinesAdapter(fetcher=fetcher),
                SeiCertAdapter(),
                OsvKevAdapter(fetcher=fetcher, vuln_db_dir=self.vuln_db_dir),
            ]
            self._adapters = {a.source_id: a for a in default_list}

    @property
    def source_ids(self) -> list[str]:
        return list(self._adapters.keys())

    def get_adapter(self, source_id: str) -> KnowledgeSourceAdapter:
        if source_id not in self._adapters:
            raise KeyError(f"Fonte de conhecimento desconhecida: '{source_id}'. Disponíveis: {', '.join(self._adapters)}")
        return self._adapters[source_id]

    def _current_local_map(self) -> dict[str, dict[str, Any]]:
        return build_audit_reference_snapshot(
            vuln_db_dir=self.vuln_db_dir,
            kb_snapshots_dir=self.store.base_dir,
        )

    def _build_status_card(
        self,
        adapter: KnowledgeSourceAdapter,
        local_entry: dict[str, Any],
        cached_check: dict[str, Any] | None,
    ) -> SourceStatusReport:
        sid = adapter.source_id
        snaps = list_local_snapshots(sid, snapshots_dir=self.store.base_dir)
        loc_ver = str(local_entry.get("version") or local_entry.get("bundle_version") or "")
        loc_schema = str(local_entry.get("schema") or "")
        loc_sha = str(local_entry.get("commit_sha") or "")
        loc_origin = str(local_entry.get("origin") or "builtin")
        loc_snap_id = str(local_entry.get("snapshot_id") or "")
        loc_digest = str(local_entry.get("sha256") or "")
        loc_cnt = int(local_entry.get("entries_count") or local_entry.get("vulnerabilities_count") or 0)
        loc_ok = bool(local_entry.get("integrity_ok", True))

        if sid == "iso_cpp":
            detail = f"Norma local registrada: {local_entry.get('standard', 'ISO/IEC 14882:2024')}"
            if local_entry.get("wg21_draft_commit"):
                detail += f" · WG21 Draft {str(local_entry['wg21_draft_commit'])[:10]} (rascunho)"
        elif sid == "cpp_core_guidelines":
            detail = (
                f"Commit local: {loc_sha[:12]} (verificação por SHA e conteúdo)"
                if loc_sha and loc_sha != "builtin-curated-subset"
                else "Subconjunto curado embutido (verifique para vincular commit SHA oficial)"
            )
        elif sid == "mitre_cwe":
            detail = f"Versão local: {loc_ver} · Schema {loc_schema or '7.0'} ({loc_cnt} itens)"
        elif sid == "vuln_intel":
            detail = (
                f"Snapshot {local_entry.get('fetched_at', 'n/d')} · {loc_cnt} vulns ({local_entry.get('kev_enriched_count', 0)} KEV)"
                if local_entry.get("available") and loc_ok
                else "Base offline ainda não provisionada"
            )
        else:
            detail = f"Versão local: {loc_ver} ({loc_cnt} itens)"

        rep = SourceStatusReport(
            source_id=sid,
            display_name=adapter.display_name,
            transport=adapter.transport,
            local_version=loc_ver,
            local_schema=loc_schema,
            local_commit_sha=loc_sha,
            local_origin=loc_origin,
            local_snapshot_id=loc_snap_id,
            local_sha256=loc_digest,
            local_entries_count=loc_cnt,
            local_integrity_ok=loc_ok,
            detail_line=detail,
            action_label=adapter.default_action_label,
            snapshots_count=len(snaps),
            license_notice=adapter.license_notice,
        )

        if cached_check and isinstance(cached_check, dict):
            rep.last_checked_at = str(cached_check.get("checked_at") or "")
            rep.remote_version = str(cached_check.get("remote_version") or "")
            rep.remote_schema = str(cached_check.get("remote_schema") or "")
            rep.remote_commit_sha = str(cached_check.get("remote_commit_sha") or "")
            rep.remote_summary = str(cached_check.get("remote_summary") or "")
            rep.status_code = str(cached_check.get("status_code") or "not_checked")
            rep.status_label = str(cached_check.get("status_label") or "Offline (não verificado)")
            rep.error = str(cached_check.get("error") or "")
        return rep

    def list_sources_status(self) -> list[SourceStatusReport]:
        """Read-only status list of all registered knowledge sources (ZERO network calls)."""
        local_map = self._current_local_map()
        reg = read_active_registry(self.store.base_dir)
        last_checks = reg.get("last_check") if isinstance(reg.get("last_check"), dict) else {}
        return [
            self._build_status_card(adapter, local_map.get(sid, {}), last_checks.get(sid))
            for sid, adapter in self._adapters.items()
        ]

    def _compare_remote_vs_local(
        self,
        source_id: str,
        local_entry: dict[str, Any],
        remote: RemoteSourceInfo,
    ) -> tuple[str, str, list[str]]:
        """Step 2: Compare remote identifier/version/SHA against local state."""
        changes: list[str] = []
        loc_ver = str(local_entry.get("version") or local_entry.get("bundle_version") or "")
        loc_schema = str(local_entry.get("schema") or "")
        loc_sha = str(local_entry.get("commit_sha") or "")

        if source_id == "iso_cpp":
            if remote.edition_status == "draft_in_development":
                changes.append(f"Status remoto: {remote.summary}")
                if remote.remote_commit_sha and remote.remote_commit_sha != str(local_entry.get("wg21_draft_commit") or ""):
                    changes.append(
                        f"WG21 Draft (rascunho não-normativo): commit `{remote.remote_commit_sha[:12]}` "
                        f"(publicado em {remote.remote_published_at or 'n/d'})"
                    )
                return ("draft_in_development", "Nova edição em desenvolvimento", changes)
            return ("up_to_date", "Atualizada", [])

        if source_id == "cpp_core_guidelines":
            if remote.remote_commit_sha and remote.remote_commit_sha != loc_sha:
                changes.append(f"Commit SHA: `{loc_sha[:12] or 'builtin'}` -> `{remote.remote_commit_sha[:12]}`")
                if remote.summary:
                    changes.append(remote.summary)
                return ("update_available", "Atualização disponível", changes)
            return ("up_to_date", "Atualizada", [])

        if source_id == "vuln_intel":
            if not local_entry.get("available"):
                changes.append(f"Base local ausente -> provisionar {remote.summary}")
                return ("update_available", "Atualização disponível", changes)
            if remote.remote_published_at and remote.remote_published_at != str(local_entry.get("fetched_at") or ""):
                changes.append(f"Snapshot: `{local_entry.get('fetched_at') or 'n/d'}` -> `{remote.remote_published_at}`")
                changes.append(remote.summary)
                return ("update_available", "Atualização disponível", changes)
            return ("up_to_date", "Atualizada", [])

        # Default version/schema comparator (MITRE CWE, SEI CERT, future sources)
        if remote.remote_version and remote.remote_version != loc_ver:
            changes.append(f"Versão: `{loc_ver or 'n/d'}` -> `{remote.remote_version}`")
        if remote.remote_schema and remote.remote_schema != loc_schema:
            changes.append(f"Schema: `{loc_schema or 'n/d'}` -> `{remote.remote_schema}`")
        if changes:
            if remote.summary:
                changes.append(remote.summary)
            return ("update_available", "Atualização disponível", changes)
        return ("up_to_date", "Atualizada", [])

    def check_source(self, source_id: str) -> tuple[SourceStatusReport, UpdatePreview]:
        """Steps 1, 2 & 3: Query remote source, compare against local, and produce preview before installing."""
        adapter = self.get_adapter(source_id)
        local_map = self._current_local_map()
        local_entry = local_map.get(source_id, {})
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        try:
            remote = adapter.check_remote(local_entry)
            st_code, st_label, changes = self._compare_remote_vs_local(source_id, local_entry, remote)
            check_record = {
                "checked_at": now_str,
                "status_code": st_code,
                "status_label": st_label,
                "remote_version": remote.remote_version,
                "remote_schema": remote.remote_schema,
                "remote_commit_sha": remote.remote_commit_sha,
                "remote_summary": remote.summary,
                "etag": remote.etag,
                "error": "",
            }
            self.store.record_last_check(source_id, check_record)
            card = self._build_status_card(adapter, local_entry, check_record)
            preview = UpdatePreview(
                source_id=source_id,
                display_name=adapter.display_name,
                has_changes=bool(changes),
                local_version=card.local_version,
                remote_version=remote.remote_version,
                local_schema=card.local_schema,
                remote_schema=remote.remote_schema,
                local_commit_sha=card.local_commit_sha,
                remote_commit_sha=remote.remote_commit_sha,
                changes=changes or ["Nenhuma alteração detectada em relação à base local."],
                license_notice=remote.license_notice or adapter.license_notice,
                is_draft_non_normative=remote.is_draft_non_normative,
                remote_info=remote,
            )
            return (card, preview)
        except Exception as exc:
            err_record = {
                "checked_at": now_str,
                "status_code": "error",
                "status_label": "Falha ao verificar",
                "error": str(exc)[:240],
            }
            self.store.record_last_check(source_id, err_record)
            card = self._build_status_card(adapter, local_entry, err_record)
            preview = UpdatePreview(
                source_id=source_id,
                display_name=adapter.display_name,
                has_changes=False,
                local_version=card.local_version,
                changes=[f"Erro ao consultar fonte remota: {exc}"],
                license_notice=adapter.license_notice,
            )
            return (card, preview)

    def check_all(self) -> list[SourceStatusReport]:
        """Run Steps 1-2 across every registered source."""
        results: list[SourceStatusReport] = []
        for sid in self.source_ids:
            card, _ = self.check_source(sid)
            results.append(card)
        return results

    def apply_update(
        self,
        source_id: str,
        *,
        remote_info: RemoteSourceInfo | None = None,
    ) -> UpdateTransactionResult:
        """Execute full 7-step transactional update: Check -> Stage -> Validate -> Commit Immutable -> Activate."""
        adapter = self.get_adapter(source_id)
        steps: list[str] = []
        staging_dir = self.store.create_staging_dir(source_id)
        try:
            # Steps 1-3 if caller didn't pass already-previewed remote_info
            if remote_info is None:
                local_entry = self._current_local_map().get(source_id, {})
                remote_info = adapter.check_remote(local_entry)
                steps.append("1-3. Metadados remotos consultados e comparados")
            else:
                steps.append("1-3. Preview pré-aprovado pelo usuário")

            # Step 4: Download official artifact(s) into staging
            raw_path = adapter.fetch_to_staging(staging_dir, remote_info)
            steps.append(f"4. Download em staging concluído ({raw_path.name})")

            # Step 5: Validate structure, schema, license policy & normalize
            norm_dir = staging_dir / "normalized"
            manifest_meta = adapter.validate_and_normalize(raw_path, norm_dir, remote_info=remote_info)
            steps.append("5. Estrutura, schema e política de licença validados")

            # Step 6: Store immutable snapshot WITHOUT deleting previous version
            snap_id, _snap_dir, primary_sha = self.store.commit_validated_snapshot(source_id, norm_dir, manifest_meta)
            steps.append(f"6. Snapshot imutável gravado ({snap_id}) preservando versão anterior")

            # Step 7: Atomic activation ONLY after validation & commit succeeded
            prev_id = self.store.activate_snapshot(source_id, snap_id)
            steps.append(f"7. Snapshot ativado atomicamente (anterior: {prev_id or 'builtin'})")

            return UpdateTransactionResult(
                source_id=source_id,
                success=True,
                action="update",
                snapshot_id=snap_id,
                previous_snapshot_id=prev_id,
                version=str(manifest_meta.get("version") or ""),
                schema_version=str(manifest_meta.get("schema_version") or ""),
                commit_sha=str(manifest_meta.get("commit_sha") or ""),
                record_count=int(manifest_meta.get("record_count", 0) or 0),
                sha256=primary_sha,
                steps_completed=steps,
                notes=[str(manifest_meta.get("summary") or "")],
            )
        except Exception as exc:
            return UpdateTransactionResult(
                source_id=source_id,
                success=False,
                action="update",
                steps_completed=steps,
                errors=[str(exc)],
            )
        finally:
            self.store.cleanup_staging_dir(staging_dir)

    def import_offline_package(self, source_id: str, package_path: str | Path) -> UpdateTransactionResult:
        """Air-gapped offline update passing the exact same Steps 5-7 validation, SHA-256 & atomic activation."""
        adapter = self.get_adapter(source_id)
        pkg = Path(package_path).resolve(strict=False)
        steps: list[str] = []
        if not pkg.exists():
            return UpdateTransactionResult(
                source_id=source_id,
                success=False,
                action="import_offline",
                errors=[f"Pacote offline não encontrado: {pkg}"],
            )
        staging_dir = self.store.create_staging_dir(source_id)
        try:
            norm_dir = staging_dir / "normalized"
            manifest_meta = adapter.validate_and_normalize(pkg, norm_dir, remote_info=None)
            steps.append("5. Pacote offline validado (estrutura, schema e licença)")
            snap_id, _snap_dir, primary_sha = self.store.commit_validated_snapshot(source_id, norm_dir, manifest_meta)
            steps.append(f"6. Snapshot imutável gravado ({snap_id}) sem apagar anterior")
            prev_id = self.store.activate_snapshot(source_id, snap_id)
            steps.append(f"7. Snapshot ativado atomicamente (anterior: {prev_id or 'builtin'})")
            return UpdateTransactionResult(
                source_id=source_id,
                success=True,
                action="import_offline",
                snapshot_id=snap_id,
                previous_snapshot_id=prev_id,
                version=str(manifest_meta.get("version") or ""),
                schema_version=str(manifest_meta.get("schema_version") or ""),
                commit_sha=str(manifest_meta.get("commit_sha") or ""),
                record_count=int(manifest_meta.get("record_count", 0) or 0),
                sha256=primary_sha,
                steps_completed=steps,
                notes=[str(manifest_meta.get("summary") or "")],
            )
        except Exception as exc:
            return UpdateTransactionResult(
                source_id=source_id,
                success=False,
                action="import_offline",
                steps_completed=steps,
                errors=[str(exc)],
            )
        finally:
            self.store.cleanup_staging_dir(staging_dir)

    def rollback_source(self, source_id: str, target_snapshot_id: str | None = None) -> UpdateTransactionResult:
        """1-click rollback to a previous immutable snapshot (or built-in baseline)."""
        self.get_adapter(source_id)
        try:
            new_active, prev_id = self.store.rollback(source_id, target_snapshot_id=target_snapshot_id)
            return UpdateTransactionResult(
                source_id=source_id,
                success=True,
                action="rollback",
                snapshot_id=new_active,
                previous_snapshot_id=prev_id,
                steps_completed=[f"Rollback concluído: '{prev_id or 'builtin'}' -> '{new_active}'"],
            )
        except Exception as exc:
            return UpdateTransactionResult(
                source_id=source_id,
                success=False,
                action="rollback",
                errors=[str(exc)],
            )
