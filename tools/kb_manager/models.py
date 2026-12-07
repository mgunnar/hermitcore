"""Data contracts and adapter protocol for the external Knowledge Base Update Manager."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass
class RemoteSourceInfo:
    """Metadata fetched from a remote official feed/API/RSS without modifying local state."""

    source_id: str
    remote_version: str = ""
    remote_schema: str = ""
    remote_commit_sha: str = ""
    remote_published_at: str = ""
    edition_status: str = ""  # published | draft_in_development | dis | ...
    summary: str = ""
    download_locator: str = ""
    etag: str = ""
    is_draft_non_normative: bool = False
    license_notice: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SourceStatusReport:
    """Combined local + remote status card for one knowledge source."""

    source_id: str
    display_name: str
    transport: str  # official_download | rss_atom | git_or_github_api | rest_api
    local_version: str = ""
    local_schema: str = ""
    local_commit_sha: str = ""
    local_origin: str = "builtin"  # builtin | snapshot | not_configured
    local_snapshot_id: str = ""
    local_sha256: str = ""
    local_entries_count: int = 0
    local_integrity_ok: bool = True
    status_code: str = "not_checked"  # up_to_date | update_available | draft_in_development | not_checked | error
    status_label: str = "Offline (não verificado)"
    detail_line: str = ""
    action_label: str = "Verificar atualizações"
    remote_version: str = ""
    remote_schema: str = ""
    remote_commit_sha: str = ""
    remote_summary: str = ""
    last_checked_at: str = ""
    snapshots_count: int = 0
    license_notice: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UpdatePreview:
    """Step 3 preview shown to the user BEFORE downloading/activating an update."""

    source_id: str
    display_name: str
    has_changes: bool
    local_version: str = ""
    remote_version: str = ""
    local_schema: str = ""
    remote_schema: str = ""
    local_commit_sha: str = ""
    remote_commit_sha: str = ""
    changes: list[str] = field(default_factory=list)
    license_notice: str = ""
    is_draft_non_normative: bool = False
    remote_info: RemoteSourceInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.remote_info is not None:
            d["remote_info"] = self.remote_info.to_dict()
        return d


@dataclass
class UpdateTransactionResult:
    """Outcome of executing the 7-step transactional update, offline import, or rollback."""

    source_id: str
    success: bool
    action: str  # update | import_offline | rollback
    snapshot_id: str = ""
    previous_snapshot_id: str = ""
    version: str = ""
    schema_version: str = ""
    commit_sha: str = ""
    record_count: int = 0
    sha256: str = ""
    steps_completed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class KnowledgeSourceAdapter(Protocol):
    """Unified adapter contract so any source (CWE, ISO, Core Guidelines, CERT, OSV/KEV, NVD) plugs in cleanly."""

    source_id: str
    display_name: str
    transport: str
    default_action_label: str
    license_notice: str

    def check_remote(self, local_state: dict[str, Any]) -> RemoteSourceInfo:
        """Step 1: Query remote version, schema, RSS feed, or commit SHA."""

    def fetch_to_staging(self, staging_dir: Path, remote_info: RemoteSourceInfo) -> Path:
        """Step 4: Download official artifact(s) into `staging_dir` (never touching active snapshot)."""

    def validate_and_normalize(
        self,
        raw_input_path: Path,
        normalized_out_dir: Path,
        remote_info: RemoteSourceInfo | None = None,
    ) -> dict[str, Any]:
        """Step 5: Validate structure, schema, and license policy; write normalized payload & return manifest metadata."""
