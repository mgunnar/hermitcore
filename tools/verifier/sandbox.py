"""Isolated disposable sandbox creation and cryptographic SHA-256 read-only proof over <ROOT>."""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

from hermitcore.util.safe_paths import UnsafePathError, is_subpath_or_equal, validate_output_outside_roots

DEFAULT_SANDBOX_IGNORE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".vs",
        ".vscode",
        ".idea",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        "dist",
        "build",
        "out",
    }
)


def snapshot_tree_hashes(root: Path, *, max_file_bytes: int = 32 * 1024 * 1024) -> dict[str, str]:
    """Compute SHA-256 digest of every regular file in `<ROOT>` (excluding VCS dirs) to prove zero mutation."""
    root_res = root.resolve(strict=False)
    manifest: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_SANDBOX_IGNORE_DIRS)
        base = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(root_res).as_posix()
            try:
                size = fpath.stat().st_size
                if size > max_file_bytes:
                    manifest[rel] = f"size:{size}"
                    continue
                h = hashlib.sha256()
                with fpath.open("rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        h.update(chunk)
                manifest[rel] = h.hexdigest()
            except OSError as exc:
                manifest[rel] = f"err:{exc}"
    return manifest


def verify_root_untouched(before: dict[str, str], after: dict[str, str]) -> tuple[bool, str]:
    """Compare pre/post SHA-256 manifests of `<ROOT>` and confirm zero files were created, modified, or deleted."""
    if before == after:
        return (True, f"Integridade SHA-256 confirmada: {len(before)} arquivo(s) em <ROOT> 100% inalterados.")
    added = sorted(set(after.keys()) - set(before.keys()))
    removed = sorted(set(before.keys()) - set(after.keys()))
    changed = sorted(k for k in (set(before.keys()) & set(after.keys())) if before[k] != after[k])
    parts: list[str] = []
    if added:
        parts.append(f"criados={len(added)} ({', '.join(added[:3])})")
    if removed:
        parts.append(f"removidos={len(removed)} ({', '.join(removed[:3])})")
    if changed:
        parts.append(f"alterados={len(changed)} ({', '.join(changed[:3])})")
    return (False, "VIOLAÇÃO DE INTEGRIDADE em <ROOT>: " + "; ".join(parts))


def create_isolated_sandbox_copy(
    root: Path,
    sandbox_dir: Path,
    *,
    ignore_dirs: frozenset[str] = DEFAULT_SANDBOX_IGNORE_DIRS,
) -> Path:
    """Create a disposable workspace copy strictly outside `<ROOT>` without following symlinks."""
    root_res = root.resolve(strict=False)
    if not root_res.is_dir():
        raise UnsafePathError(f"Audited root does not exist or is not a directory: {root}")

    sandbox_res = sandbox_dir.resolve(strict=False)
    validate_output_outside_roots(sandbox_res, [root_res])
    if is_subpath_or_equal(root_res, sandbox_res):
        raise UnsafePathError(f"Sandbox directory cannot contain audited root: {sandbox_res}")

    workspace_copy = sandbox_res / "workspace"
    validate_output_outside_roots(workspace_copy, [root_res])
    workspace_copy.mkdir(parents=True, exist_ok=True)

    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in ignore_dirs]
        rel_dir = Path(dirpath).relative_to(root_res)
        dst_dir = workspace_copy / rel_dir
        dst_dir.mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            src_file = Path(dirpath) / fname
            if src_file.is_symlink() or not src_file.is_file():
                continue
            dst_file = dst_dir / fname
            shutil.copy2(src_file, dst_file)

    return workspace_copy
