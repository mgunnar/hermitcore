"""External Knowledge Base Update Manager (`tools/kb_manager/`).

Strictly external to `src/hermitcore/` to preserve 100% of Core AST invariants (D-01: zero network
or subprocess calls in `src/hermitcore/`). Implements a unified 7-step transactional update workflow
with pluggable adapters (REST API, RSS/Atom, GitHub Commit SHA, Official ZIP/XML Download, and
Air-Gapped Offline Package Import) and immutable local snapshots with 1-click rollback.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = str((Path(__file__).resolve().parents[2] / "src"))
if _SRC_DIR not in sys.path and Path(_SRC_DIR).is_dir():
    sys.path.insert(0, _SRC_DIR)

from tools.kb_manager.manager import KnowledgeBaseUpdateManager
from tools.kb_manager.models import (
    RemoteSourceInfo,
    SourceStatusReport,
    UpdatePreview,
    UpdateTransactionResult,
)

__all__ = [
    "KnowledgeBaseUpdateManager",
    "RemoteSourceInfo",
    "SourceStatusReport",
    "UpdatePreview",
    "UpdateTransactionResult",
]
