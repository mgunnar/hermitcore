"""Recursive read-only workspace scanner with exclusion accounting and symlink protection."""

from __future__ import annotations

import fnmatch
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.models.audit import CoverageStats, DiscoveredFile, ExcludedEntry
from hermitcore.util.safe_paths import (
    canonical_key,
    is_link_or_junction,
    is_within_authorized_roots,
)


@dataclass
class ScanOutput:
    """Raw discovery lists produced by scanning the root directory."""

    files: list[DiscoveredFile] = field(default_factory=list)
    excluded: list[ExcludedEntry] = field(default_factory=list)
    by_category: dict[str, list[DiscoveredFile]] = field(default_factory=dict)


def _classify_file(path: Path, ext_map: dict[str, set[str]]) -> str:
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if name_lower in ("cmakelists.txt", "cmakepresets.json") or suffix_lower == ".cmake":
        return "cmake"
    if name_lower in ("makefile", "gnumakefile"):
        return "makefile"

    for category, extensions in ext_map.items():
        if suffix_lower in extensions:
            return category
    return "other"


def _matches_any_glob(name: str, rel_posix: str, globs: list[str]) -> str | None:
    name_l = name.lower()
    rel_l = rel_posix.lower()
    for pat in globs:
        pat_l = pat.lower().replace("\\", "/")
        if fnmatch.fnmatchcase(name_l, pat_l) or fnmatch.fnmatchcase(rel_l, pat_l):
            return pat
    return None


def scan_workspace(
    root: Path,
    authorized_roots: list[Path],
    config: AuditConfig,
    coverage: CoverageStats,
    logger: logging.Logger,
) -> ScanOutput:
    """Recursively scan `root` in read-only mode respecting exclusions, depth, and symlink rules."""
    output = ScanOutput()
    ext_map: dict[str, set[str]] = {
        cat: {e.lower() for e in exts} for cat, exts in config.analyzed_extensions.items()
    }
    excluded_dir_set = {d.lower() for d in config.excluded_dirs}
    visited_dirs: set[str] = {canonical_key(root.resolve(strict=False))}
    max_text_bytes = int(config.max_file_size_mb * 1024 * 1024)

    # Iterative stack: (dir_path, depth)
    stack: list[tuple[Path, int]] = [(root, 0)]

    while stack:
        current_dir, depth = stack.pop()
        if depth > config.max_directory_depth:
            msg = f"Max directory depth ({config.max_directory_depth}) exceeded at {current_dir}"
            logger.warning(msg)
            coverage.limitations_triggered.append(msg)
            coverage.partial_audit = True
            continue

        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name.lower())
        except OSError as exc:
            logger.warning("Inaccessible directory '%s': %s", current_dir, exc)
            coverage.files_inaccessible += 1
            coverage.partial_audit = True
            output.excluded.append(
                ExcludedEntry(path=str(current_dir), reason=f"Inaccessible: {exc}", entry_type="directory")
            )
            continue

        subdirs_to_visit: list[tuple[Path, int]] = []
        for entry in entries:
            entry_path = Path(entry.path)
            try:
                rel_posix = entry_path.relative_to(root).as_posix()
            except ValueError:
                rel_posix = entry_path.name

            # 1. Symlink / Windows Junction guard
            if is_link_or_junction(entry_path):
                if not config.follow_symlinks:
                    coverage.skipped_symlinks_count += 1
                    output.excluded.append(
                        ExcludedEntry(
                            path=str(entry_path),
                            reason="Symlink or junction skipped (follow_symlinks=false)",
                            entry_type="symlink",
                        )
                    )
                    continue
                resolved_target = entry_path.resolve(strict=False)
                if not is_within_authorized_roots(resolved_target, authorized_roots):
                    coverage.skipped_symlinks_count += 1
                    output.excluded.append(
                        ExcludedEntry(
                            path=str(entry_path),
                            reason=f"Symlink target escapes authorized roots: {resolved_target}",
                            entry_type="symlink",
                        )
                    )
                    continue

            try:
                is_dir = entry.is_dir(follow_symlinks=config.follow_symlinks)
            except OSError as exc:
                coverage.files_inaccessible += 1
                coverage.partial_audit = True
                output.excluded.append(
                    ExcludedEntry(path=str(entry_path), reason=f"Stat failed: {exc}", entry_type="file")
                )
                continue

            if is_dir:
                if entry.name.lower() in excluded_dir_set:
                    coverage.excluded_directories_count += 1
                    output.excluded.append(
                        ExcludedEntry(
                            path=str(entry_path),
                            reason=f"Matched excluded directory name '{entry.name}'",
                            entry_type="directory",
                        )
                    )
                    continue
                matched_glob = _matches_any_glob(entry.name, rel_posix, config.excluded_globs)
                if matched_glob:
                    coverage.excluded_directories_count += 1
                    output.excluded.append(
                        ExcludedEntry(
                            path=str(entry_path),
                            reason=f"Matched excluded glob '{matched_glob}'",
                            entry_type="directory",
                        )
                    )
                    continue

                canon = canonical_key(entry_path.resolve(strict=False))
                if canon in visited_dirs:
                    output.excluded.append(
                        ExcludedEntry(
                            path=str(entry_path),
                            reason="Directory loop prevented",
                            entry_type="directory",
                        )
                    )
                    continue
                visited_dirs.add(canon)
                subdirs_to_visit.append((entry_path, depth + 1))
                continue

            # Regular file handling
            matched_file_glob = _matches_any_glob(entry.name, rel_posix, config.excluded_globs)
            if matched_file_glob:
                coverage.excluded_files_count += 1
                output.excluded.append(
                    ExcludedEntry(
                        path=str(entry_path),
                        reason=f"Matched excluded glob '{matched_file_glob}'",
                        entry_type="file",
                    )
                )
                continue

            if coverage.total_files_discovered >= config.max_files:
                msg = f"Max discovered file limit ({config.max_files}) reached; stopping deep scan."
                logger.warning(msg)
                coverage.limitations_triggered.append(msg)
                coverage.partial_audit = True
                return output

            try:
                stat_res = entry.stat(follow_symlinks=config.follow_symlinks)
                size_bytes = stat_res.st_size
            except OSError as exc:
                coverage.files_inaccessible += 1
                coverage.partial_audit = True
                output.files.append(
                    DiscoveredFile(
                        path=str(entry_path),
                        relative_path=rel_posix,
                        category="unknown",
                        extension=entry_path.suffix.lower(),
                        size_bytes=0,
                        status="inaccessible",
                        notes=str(exc),
                    )
                )
                continue

            coverage.total_files_discovered += 1
            category = _classify_file(entry_path, ext_map)

            if category == "other":
                status = "unsupported"
                coverage.files_unsupported += 1
            elif category != "binary" and size_bytes > max_text_bytes:
                status = "skipped_too_large"
                coverage.files_skipped_too_large += 1
            else:
                status = "discovered_only"

            df = DiscoveredFile(
                path=str(entry_path),
                relative_path=rel_posix,
                category=category,
                extension=entry_path.suffix.lower(),
                size_bytes=size_bytes,
                status=status,
            )
            output.files.append(df)
            output.by_category.setdefault(category, []).append(df)

        for item in reversed(subdirs_to_visit):
            stack.append(item)

    return output
