"""Optional GUI bridge to the external Knowledge Base Update Manager (`tools/kb_manager/`).

Strictly outside `src/hermitcore/` — preserves 100% of Core AST invariants (D-01: zero network in Core)
and strict Backend<->Frontend boundary (never imports internal `hermitcore.*` modules).
"""

from __future__ import annotations

from typing import Any


def _get_manager(snapshots_dir: str | None = None):
    from tools.kb_manager.manager import KnowledgeBaseUpdateManager

    return KnowledgeBaseUpdateManager(snapshots_dir=snapshots_dir)


def list_knowledge_sources_offline(snapshots_dir: str | None = None) -> list[dict[str, Any]]:
    """Return local offline status cards for every registered knowledge source (ZERO network calls)."""
    mgr = _get_manager(snapshots_dir)
    return [c.to_dict() for c in mgr.list_sources_status()]


def check_knowledge_source(source_id: str, snapshots_dir: str | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run Steps 1-3 (remote check, compare local, preview diff) on explicit user action."""
    mgr = _get_manager(snapshots_dir)
    card, preview = mgr.check_source(source_id)
    return (card.to_dict(), preview.to_dict())


def check_all_knowledge_sources(snapshots_dir: str | None = None) -> list[dict[str, Any]]:
    """Run Steps 1-2 across all registered knowledge sources on explicit user action."""
    mgr = _get_manager(snapshots_dir)
    return [c.to_dict() for c in mgr.check_all()]


def apply_knowledge_update(
    source_id: str,
    remote_info_dict: dict[str, Any] | None = None,
    *,
    snapshots_dir: str | None = None,
) -> dict[str, Any]:
    """Run Steps 4-7 (download staged, validate schema/SHA-256, commit immutable, activate atomically)."""
    from tools.kb_manager.models import RemoteSourceInfo

    mgr = _get_manager(snapshots_dir)
    rinfo = None
    if isinstance(remote_info_dict, dict) and remote_info_dict.get("source_id"):
        rinfo = RemoteSourceInfo(**remote_info_dict)
    res = mgr.apply_update(source_id, remote_info=rinfo)
    return res.to_dict()


def import_offline_knowledge_package(
    source_id: str,
    package_path: str,
    *,
    snapshots_dir: str | None = None,
) -> dict[str, Any]:
    """Air-gapped offline package import passing Steps 5-7 validation & SHA-256 activation."""
    mgr = _get_manager(snapshots_dir)
    res = mgr.import_offline_package(source_id, package_path)
    return res.to_dict()


def rollback_knowledge_source(
    source_id: str,
    target_snapshot_id: str | None = None,
    *,
    snapshots_dir: str | None = None,
) -> dict[str, Any]:
    """1-click rollback to a previous immutable snapshot (or 'builtin' baseline)."""
    mgr = _get_manager(snapshots_dir)
    res = mgr.rollback_source(source_id, target_snapshot_id=target_snapshot_id)
    return res.to_dict()
