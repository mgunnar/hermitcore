"""Deterministic content-addressed cache keys for incremental static analysis."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from typing import Any

from hermitcore.core.pipeline_contracts import RuleFindingDraft, SourceLocation


def compute_unit_cache_key(
    content_sha256: str,
    rule_catalog_version: str,
    config_fingerprint: str,
) -> str:
    """Compute a deterministic SHA-256 key combining file content, rules, and config."""
    payload = f"{content_sha256}:{rule_catalog_version}:{config_fingerprint}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def serialize_finding_drafts(findings: tuple[RuleFindingDraft, ...]) -> str:
    """Serialize finding drafts to canonical JSON for cache storage."""
    serializable: list[dict[str, Any]] = [asdict(item) for item in findings]
    return json.dumps(serializable, sort_keys=True, separators=(",", ":"))


def deserialize_finding_drafts(raw_json: str) -> tuple[RuleFindingDraft, ...]:
    """Reconstruct immutable RuleFindingDraft instances from cached JSON."""
    records: list[dict[str, Any]] = json.loads(raw_json)
    restored: list[RuleFindingDraft] = []
    for rec in records:
        loc_data = rec["location"]
        location = SourceLocation(
            relative_path=loc_data["relative_path"],
            line=int(loc_data["line"]),
            column=int(loc_data.get("column", 1)),
            end_line=loc_data.get("end_line"),
            end_column=loc_data.get("end_column"),
            symbol_name=loc_data.get("symbol_name", ""),
        )
        restored.append(
            RuleFindingDraft(
                rule_id=rec["rule_id"],
                title=rec["title"],
                severity=rec["severity"],
                confidence=rec.get("confidence", "high"),
                location=location,
                message=rec["message"],
                snippet=rec.get("snippet", ""),
                fingerprint=rec.get("fingerprint", ""),
                cwe_ids=tuple(rec.get("cwe_ids", ())),
                tags=tuple(rec.get("tags", ())),
            )
        )
    return tuple(restored)
