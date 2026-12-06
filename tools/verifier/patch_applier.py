"""Pure-Python unified `.diff` patch applier operating strictly inside a sandbox copy (no `git` binary required)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from hermitcore.util.safe_paths import is_subpath_or_equal
from tools.verifier.models import PatchApplyReport, PatchFileResult

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class _DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[str] = field(default_factory=list)


@dataclass
class _FilePatch:
    old_path: str
    new_path: str
    hunks: list[_DiffHunk] = field(default_factory=list)


def _normalize_diff_target(raw_path: str) -> str:
    cleaned = raw_path.strip().split("\t", 1)[0].strip()
    for prefix in ("a/", "b/", "./"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    # Support patches generated with `--anonymize-paths` (`<ROOT>/rel/file.cpp`)
    if cleaned.startswith("<ROOT>/"):
        cleaned = cleaned[len("<ROOT>/") :]
    return cleaned.replace("\\", "/").lstrip("/")


def _parse_unified_diff(diff_text: str) -> list[_FilePatch]:
    patches: list[_FilePatch] = []
    cur_file: _FilePatch | None = None
    cur_hunk: _DiffHunk | None = None

    for raw_line in diff_text.splitlines(keepends=True):
        if raw_line.startswith("--- "):
            cur_hunk = None
            cur_file = _FilePatch(old_path=_normalize_diff_target(raw_line[4:]), new_path="")
            patches.append(cur_file)
            continue
        if raw_line.startswith("+++ ") and cur_file is not None:
            cur_file.new_path = _normalize_diff_target(raw_line[4:])
            continue
        m_hunk = _HUNK_HEADER_RE.match(raw_line)
        if m_hunk and cur_file is not None:
            cur_hunk = _DiffHunk(
                old_start=int(m_hunk.group(1)),
                old_count=int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1,
                new_start=int(m_hunk.group(3)),
                new_count=int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1,
            )
            cur_file.hunks.append(cur_hunk)
            continue
        if cur_hunk is not None and raw_line[:1] in (" ", "+", "-", "\\"):
            if raw_line.startswith("\\"):
                continue
            cur_hunk.lines.append(raw_line)

    return [p for p in patches if p.hunks]


def _strip_eol(line: str) -> str:
    return line.rstrip("\r\n")


def _detect_eol(lines: list[str]) -> str:
    for ln in lines:
        if ln.endswith("\r\n"):
            return "\r\n"
        if ln.endswith("\n"):
            return "\n"
    return "\n"


def _apply_hunks_to_lines(orig_lines: list[str], hunks: list[_DiffHunk]) -> tuple[list[str], int, int, list[str]]:
    """Apply unified diff hunks in order with exact matching (+ small ±3 line fuzzy fallback)."""
    lines = list(orig_lines)
    eol = _detect_eol(lines)
    applied = 0
    failed = 0
    errors: list[str] = []
    line_shift = 0

    for h_idx, hunk in enumerate(hunks, start=1):
        expected_old = [_strip_eol(ln[1:]) for ln in hunk.lines if ln.startswith((" ", "-"))]
        replacement_new = [(_strip_eol(ln[1:]) + eol) for ln in hunk.lines if ln.startswith((" ", "+"))]

        base_idx = max(0, (hunk.old_start - 1) + line_shift)
        matched_idx: int | None = None

        # Try exact index first, then small fuzzy window ±3 lines
        candidate_offsets = [0, -1, 1, -2, 2, -3, 3]
        for off in candidate_offsets:
            idx = base_idx + off
            if idx < 0 or idx + len(expected_old) > len(lines):
                continue
            slice_stripped = [_strip_eol(lines[idx + j]) for j in range(len(expected_old))]
            if slice_stripped == expected_old:
                matched_idx = idx
                break

        if matched_idx is None:
            failed += 1
            errors.append(f"Hunk #{h_idx} (linha {hunk.old_start}) não casou com o contexto atual.")
            continue

        lines[matched_idx : matched_idx + len(expected_old)] = replacement_new
        line_shift += len(replacement_new) - len(expected_old)
        applied += 1

    return lines, applied, failed, errors


def apply_unified_diff_to_directory(
    patch_file: Path,
    sandbox_workspace: Path,
    *,
    dry_run: bool = False,
) -> PatchApplyReport:
    """Safely apply a unified `.diff` strictly inside `sandbox_workspace` (rejects any path escape)."""
    report = PatchApplyReport(patch_path=str(patch_file), dry_run=dry_run)
    if not patch_file.is_file():
        report.errors.append(f"Arquivo de patch não encontrado: {patch_file}")
        return report

    ws_res = sandbox_workspace.resolve(strict=False)
    diff_text = patch_file.read_text(encoding="utf-8", errors="replace")
    file_patches = _parse_unified_diff(diff_text)
    report.files_total = len(file_patches)

    for fp in file_patches:
        rel_target = fp.new_path or fp.old_path
        report.hunks_total += len(fp.hunks)

        if not rel_target or ".." in Path(rel_target).parts or rel_target.startswith("/"):
            fr = PatchFileResult(
                target_rel_path=rel_target or "<empty>",
                status="failed",
                hunks_total=len(fp.hunks),
                hunks_failed=len(fp.hunks),
                errors=[f"Caminho inseguro rejeitado fora da sandbox: '{rel_target}'"],
            )
            report.hunks_failed += len(fp.hunks)
            report.file_results.append(fr)
            continue

        target_path = (ws_res / rel_target).resolve(strict=False)
        if not is_subpath_or_equal(target_path, ws_res):
            fr = PatchFileResult(
                target_rel_path=rel_target,
                status="failed",
                hunks_total=len(fp.hunks),
                hunks_failed=len(fp.hunks),
                errors=[f"Bloqueado path traversal fora da sandbox: '{rel_target}'"],
            )
            report.hunks_failed += len(fp.hunks)
            report.file_results.append(fr)
            continue

        if not target_path.is_file():
            fr = PatchFileResult(
                target_rel_path=rel_target,
                status="failed",
                hunks_total=len(fp.hunks),
                hunks_failed=len(fp.hunks),
                errors=[f"Arquivo alvo não encontrado na cópia sandbox: '{rel_target}'"],
            )
            report.hunks_failed += len(fp.hunks)
            report.file_results.append(fr)
            continue

        orig_text = target_path.read_text(encoding="utf-8", errors="replace")
        orig_lines = orig_text.splitlines(keepends=True)
        new_lines, h_app, h_fail, errs = _apply_hunks_to_lines(orig_lines, fp.hunks)

        report.hunks_applied += h_app
        report.hunks_failed += h_fail

        if h_app > 0 and not dry_run:
            target_path.write_text("".join(new_lines), encoding="utf-8")

        status = "applied" if (h_fail == 0 and h_app > 0) else ("partial" if h_app > 0 else "failed")
        if h_app > 0:
            report.files_applied += 1
        report.file_results.append(
            PatchFileResult(
                target_rel_path=rel_target,
                status=status,
                hunks_total=len(fp.hunks),
                hunks_applied=h_app,
                hunks_failed=h_fail,
                errors=errs,
            )
        )

    return report
