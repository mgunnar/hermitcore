"""Safe path normalization, containment checks, symlink/junction guards, and atomic output writes."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path


class UnsafePathError(ValueError):
    """Raised when an output path violates read-only safety boundaries."""


def canonical_key(path: Path | str) -> str:
    """Return a canonical normalized path string suitable for identity comparison.

    On Windows (`os.name == 'nt'`), `os.path.normcase` lowercases and normalizes
    separators so that `C:\\Proj\\A.vcproj` and `c:/proj/a.vcproj` map to the
    same logical identity without following symlinks blindly if disabled.
    """
    abs_path = os.path.abspath(os.fspath(path))
    norm_path = os.path.normpath(abs_path)
    return os.path.normcase(norm_path)


def stable_id_from_path(prefix: str, path: Path | str) -> str:
    """Create a deterministic, human-readable + hash ID from a canonical path."""
    p = Path(path)
    stem = "".join(ch if ch.isalnum() or ch in ("_", "-") else "_" for ch in p.stem)[:32]
    digest = hashlib.sha1(canonical_key(p).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}_{stem}_{digest}" if stem else f"{prefix}_{digest}"


def is_link_or_junction(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows directory junction/reparse point."""
    try:
        if path.is_symlink():
            return True
        is_junction_fn = getattr(path, "is_junction", None)
        if callable(is_junction_fn) and is_junction_fn():
            return True
        st = os.lstat(path)
        reparse_attr = getattr(st, "st_file_attributes", 0)
        # FILE_ATTRIBUTE_REPARSE_POINT = 0x400 on Windows
        if os.name == "nt" and (reparse_attr & 0x400):
            return True
    except OSError:
        return False
    return False


def is_subpath_or_equal(candidate: Path, parent: Path) -> bool:
    """Check whether `candidate` is inside or equal to `parent` using resolved canonical keys."""
    cand_norm = canonical_key(candidate.resolve(strict=False))
    parent_norm = canonical_key(parent.resolve(strict=False))
    if cand_norm == parent_norm:
        return True
    parent_prefix = parent_norm.rstrip("\\/") + os.sep
    return cand_norm.startswith(parent_prefix)


def is_within_authorized_roots(candidate: Path, authorized_roots: list[Path]) -> bool:
    """Return True if `candidate` resolves inside any of the authorized roots."""
    return any(is_subpath_or_equal(candidate, root) for root in authorized_roots)


def validate_output_outside_roots(output_dir: Path, audited_roots: list[Path]) -> None:
    """Ensure `output_dir` is strictly outside all audited roots and does not contain them.

    Raises `UnsafePathError` if writing to `output_dir` could touch the audited tree
    or if an audited root lies inside `output_dir`.
    """
    out_resolved = output_dir.resolve(strict=False)
    for root in audited_roots:
        root_resolved = root.resolve(strict=False)
        if is_subpath_or_equal(out_resolved, root_resolved):
            raise UnsafePathError(
                f"Refusing to write inside audited root: output '{out_resolved}' "
                f"is inside or equal to '{root_resolved}'."
            )
        if is_subpath_or_equal(root_resolved, out_resolved):
            raise UnsafePathError(
                f"Refusing output directory '{out_resolved}' because it contains "
                f"audited root '{root_resolved}'."
            )


def safe_report_path(audit_run_dir: Path, relative_target: str) -> Path:
    """Resolve `relative_target` under `audit_run_dir`, blocking any path traversal."""
    base = audit_run_dir.resolve(strict=False)
    target = (base / relative_target).resolve(strict=False)
    if not is_subpath_or_equal(target, base):
        raise UnsafePathError(
            f"Path traversal blocked for report output: '{relative_target}'"
        )
    return target


def atomic_write_text(
    audit_run_dir: Path,
    relative_target: str,
    content: str,
    audited_roots: list[Path],
    encoding: str = "utf-8",
) -> Path:
    """Atomically write text to a file inside `audit_run_dir`, never inside `audited_roots`."""
    validate_output_outside_roots(audit_run_dir, audited_roots)
    target = safe_report_path(audit_run_dir, relative_target)
    target.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=os.fspath(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    return target


def atomic_write_bytes(
    audit_run_dir: Path,
    relative_target: str,
    data: bytes,
    audited_roots: list[Path],
) -> Path:
    """Atomically write binary content (e.g. PDF) inside `audit_run_dir`, never inside `audited_roots`."""
    validate_output_outside_roots(audit_run_dir, audited_roots)
    target = safe_report_path(audit_run_dir, relative_target)
    target.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=os.fspath(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_path, target)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    return target


def anonymize_path_str(path_str: str | None, root: Path, enabled: bool) -> str:
    """Optionally anonymize machine-specific root prefixes for shareable reports."""
    if not path_str:
        return ""
    if not enabled:
        return path_str
    root_resolved = os.fspath(root.resolve(strict=False))
    if os.name == "nt":
        idx = path_str.lower().find(root_resolved.lower())
        if idx != -1:
            rel = path_str[idx + len(root_resolved) :].lstrip("\\/")
            return f"<AUDIT_ROOT>/{rel.replace(os.sep, '/')}" if rel else "<AUDIT_ROOT>"
    else:
        if path_str.startswith(root_resolved):
            rel = path_str[len(root_resolved) :].lstrip("/")
            return f"<AUDIT_ROOT>/{rel}" if rel else "<AUDIT_ROOT>"
    digest = hashlib.sha1(canonical_key(path_str).encode("utf-8")).hexdigest()[:8]
    name = Path(path_str).name
    return f"<EXTERNAL_{digest}>/{name}" if name else f"<EXTERNAL_{digest}>"
