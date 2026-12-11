"""Fluent test workspace builder for fast, expressive unit and edge-case tests.

Replaces repetitive `.mkdir()` and `.write_text()` boilerplate across unit tests
while supporting legacy encodings (CP1252, Latin-1, UTF-8 with BOM), mixed line endings,
binary payloads, and permission/corrupt-file edge cases.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(slots=True)
class SyntheticWorkspaceBuilder:
    """Fluent builder for constructing isolated C/C++/Ada/Qt test workspaces."""

    root_dir: Path
    created_files: dict[str, Path] = field(default_factory=dict)

    def add_utf8_file(self, relative_path: str, content: str) -> SyntheticWorkspaceBuilder:
        """Write a UTF-8 text file relative to the workspace root."""
        target = self.root_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.created_files[relative_path] = target
        return self

    def add_encoded_file(
        self,
        relative_path: str,
        content: str,
        encoding: str = "cp1252",
        include_utf8_bom: bool = False,
    ) -> SyntheticWorkspaceBuilder:
        """Write a legacy-encoded file (e.g., Windows-1252 or UTF-8 BOM) for charset edge tests."""
        target = self.root_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = content.encode(encoding, errors="strict")
        if include_utf8_bom:
            raw_bytes = b"\xef\xbb\xbf" + raw_bytes
        target.write_bytes(raw_bytes)
        self.created_files[relative_path] = target
        return self

    def add_binary_file(self, relative_path: str, payload: bytes) -> SyntheticWorkspaceBuilder:
        """Write raw bytes (e.g., truncated PE/COFF header or binary disguised as .cpp)."""
        target = self.root_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        self.created_files[relative_path] = target
        return self

    def add_empty_file(self, relative_path: str) -> SyntheticWorkspaceBuilder:
        """Write a zero-byte file to test empty-input boundary behavior."""
        return self.add_binary_file(relative_path, b"")

    def build(self) -> Path:
        """Return the root path of the constructed workspace."""
        return self.root_dir
