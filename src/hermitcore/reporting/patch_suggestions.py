"""Wave 3: Read-only unified `.diff` patch suggestions writer (writes ONLY inside `<run_dir>/patches/`).

Strictly read-only over audited roots: reads source lines in memory, computes conservative mechanical
remediation diffs via stdlib `difflib.unified_diff`, and saves reviewable patches inside the external output directory.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.models.audit import AuditResult
from hermitcore.util.encoding import read_text_safely
from hermitcore.util.safe_paths import anonymize_path_str, canonical_key, validate_output_outside_roots

SUPPORTED_PATCH_RULES: frozenset[str] = frozenset(
    {
        "INC-BACKSLASH-SEPARATOR",
        "CPP-AUTO-PTR",
        "CPP-REGISTER-KEYWORD",
        "COMP-STRICT-CONFORMANCE-RISK",
        "AST-HEADER-NON-INLINE-DEF",
        "AST-IMPLICIT-SINGLE-ARG-CTOR",
        "ABI-PRAGMA-PACK-UNBALANCED",
        "QT-STD-REPLACEABLE",
        "QT-UPGRADE-BREAKING-API",
        "QT-LEGACY-STRING-CONNECT",
    }
)

_QT_FOREACH_LINE_RE = re.compile(
    r"^([ \t]*)(?:Q_FOREACH|foreach)[ \t]*\([ \t]*([^,;()]+?)[ \t]*,[ \t]*([A-Za-z_][A-Za-z0-9_.\->:()]*)[ \t]*\)(.*)$"
)
_QT_SELF_CONNECT_RE = re.compile(
    r"\b((?:QObject::)?connect)[ \t]*\([ \t]*this[ \t]*,[ \t]*SIGNAL[ \t]*\([ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(\)[ \t]*\)[ \t]*,"
    r"[ \t]*this[ \t]*,[ \t]*SLOT[ \t]*\([ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(\)[ \t]*\)"
)
_ENCLOSING_METHOD_CLASS_RE = re.compile(
    r"^[ \t]*(?:[\w:*&<>]+[ \t]+)+([A-Za-z_][A-Za-z0-9_]*)::[~A-Za-z_][A-Za-z0-9_]*[ \t]*\("
)
_ENCLOSING_CLASS_DECL_RE = re.compile(r"^[ \t]*(?:class|struct)[ \t]+(?:[A-Z0-9_]+_EXPORT[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)\b")


@dataclass
class PatchSuggestionSummary:
    """Summary of generated read-only patch suggestions."""

    files_patched: int = 0
    hunks_applied: int = 0
    diff_path: str = ""
    rules_covered: list[str] = field(default_factory=list)


def _display_rel_path(fpath: str, root: Path, *, anonymize: bool) -> str:
    if anonymize:
        return anonymize_path_str(fpath, root, True).replace("\\", "/")
    try:
        return Path(fpath).resolve(strict=False).relative_to(root.resolve(strict=False)).as_posix()
    except ValueError:
        return Path(fpath).name


def _find_enclosing_class_name(orig_lines: list[str] | None, line_idx: int) -> str:
    """Deterministically find enclosing C++ class name from preceding method definition or class declaration."""
    if not orig_lines or line_idx <= 0:
        return ""
    start = max(0, line_idx - 100)
    for k in range(line_idx - 1, start - 1, -1):
        txt = orig_lines[k]
        m_meth = _ENCLOSING_METHOD_CLASS_RE.match(txt)
        if m_meth:
            return m_meth.group(1)
        m_cls = _ENCLOSING_CLASS_DECL_RE.match(txt)
        if m_cls and ";" not in txt:
            return m_cls.group(1)
    return ""


def _apply_qt_foreach_fix(line: str) -> str:
    m = _QT_FOREACH_LINE_RE.match(line)
    if not m:
        return line
    indent, decl, container, tail = m.groups()
    return f"{indent}for ({decl.strip()} : std::as_const({container.strip()})){tail}"


def _apply_line_fix(
    rule_id: str,
    line: str,
    *,
    orig_lines: list[str] | None = None,
    line_idx: int = 0,
) -> str:
    """Apply one conservative single-line mechanical transformation; return unchanged line if uncertain."""
    if rule_id == "INC-BACKSLASH-SEPARATOR":
        m = re.match(r'^([ \t]*#[ \t]*include[ \t]*[<"])([^>"]+)([>"].*)$', line)
        if m and "\\" in m.group(2):
            return f"{m.group(1)}{m.group(2).replace(chr(92), '/')}{m.group(3)}"
        return line

    if rule_id == "CPP-AUTO-PTR":
        if "std::auto_ptr<" in line:
            return line.replace("std::auto_ptr<", "std::unique_ptr<")
        return line

    if rule_id == "CPP-REGISTER-KEYWORD":
        return re.sub(r"\bregister[ \t]+", "", line)

    if rule_id == "COMP-STRICT-CONFORMANCE-RISK":
        return re.sub(r"^([ \t]*)void([ \t]+(?:_t|w)?main[ \t]*\()", r"\1int\2", line)

    if rule_id == "AST-HEADER-NON-INLINE-DEF":
        if re.search(r"\b(?:inline|static|constexpr|consteval)\b", line):
            return line
        m_ws = re.match(r"^([ \t]*)(.+)$", line)
        if m_ws:
            return f"{m_ws.group(1)}inline {m_ws.group(2)}"
        return line

    if rule_id == "AST-IMPLICIT-SINGLE-ARG-CTOR":
        if re.search(r"\bexplicit\b", line):
            return line
        m_ws = re.match(r"^([ \t]*)(.+)$", line)
        if m_ws:
            return f"{m_ws.group(1)}explicit {m_ws.group(2)}"
        return line

    if rule_id == "QT-STD-REPLACEABLE":
        out = _apply_qt_foreach_fix(line)
        if out != line:
            return out
        # Safe 1:1 QtCore -> C++ Standard Library single-line replacements
        out = re.sub(r"^([ \t]*#[ \t]*include[ \t]*)[<\"]QScopedPointer[>\"]", r"\1<memory>", out)
        out = re.sub(r"^([ \t]*#[ \t]*include[ \t]*)[<\"]QLinkedList[>\"]", r"\1<list>", out)
        out = re.sub(r"^([ \t]*#[ \t]*include[ \t]*)[<\"]QPair[>\"]", r"\1<utility>", out)
        out = re.sub(r"\bQScopedPointer[ \t]*<", "std::unique_ptr<", out)
        out = re.sub(r"\bQLinkedList[ \t]*<", "std::list<", out)
        out = re.sub(r"\bQPair[ \t]*<", "std::pair<", out)
        out = re.sub(r"\bqMakePair[ \t]*\(", "std::make_pair(", out)
        return out

    if rule_id == "QT-UPGRADE-BREAKING-API":
        out = _apply_qt_foreach_fix(line)
        if out != line:
            return out
        out = re.sub(r"\bQLinkedList[ \t]*<", "std::list<", out)
        out = re.sub(r"\bQStringRef\b", "QStringView", out)
        out = out.replace("QString::SkipEmptyParts", "Qt::SkipEmptyParts")
        return out

    if rule_id == "QT-LEGACY-STRING-CONNECT":
        m_conn = _QT_SELF_CONNECT_RE.search(line)
        if m_conn:
            cls_name = _find_enclosing_class_name(orig_lines, line_idx)
            if cls_name:
                fn_call, sig_name, slot_name = m_conn.groups()
                repl = f"{fn_call}(this, &{cls_name}::{sig_name}, this, &{cls_name}::{slot_name}"
                return line[: m_conn.start()] + repl + line[m_conn.end() :]
        return line

    return line


def write_suggested_patches(
    run_dir: Path,
    audited_roots: list[Path],
    config: AuditConfig,
    result: AuditResult,
) -> PatchSuggestionSummary:
    """Generate `<run_dir>/patches/suggested_fixes.diff` + `README.md` without ever modifying `<ROOT>`."""
    summary = PatchSuggestionSummary()
    root = Path(result.metadata.root_path).resolve(strict=False) if result.metadata.root_path else audited_roots[0]
    anon = bool(config.anonymize_paths)
    max_bytes = int(config.max_file_size_mb * 1024 * 1024)

    # Group eligible (rule_id, line_start) edits by canonical file path
    edits_by_file: dict[str, tuple[str, list[tuple[str, int]]]] = {}
    for f in result.findings:
        if f.rule_id not in SUPPORTED_PATCH_RULES:
            continue
        for ev in f.evidence:
            if not ev.path:
                continue
            p = Path(ev.path)
            if not p.is_file():
                continue
            ck = canonical_key(ev.path)
            if ck not in edits_by_file:
                edits_by_file[ck] = (ev.path, [])
            edits_by_file[ck][1].append((f.rule_id, int(ev.line_start or 0)))

    if not edits_by_file:
        return summary

    diff_chunks: list[str] = []
    covered_rules: set[str] = set()
    file_entries: list[tuple[str, list[str]]] = []

    for _ck, (fpath, edits) in sorted(edits_by_file.items(), key=lambda kv: kv[1][0].lower()):
        try:
            decoded = read_text_safely(Path(fpath), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding)
        except Exception:
            continue

        orig_lines = decoded.text.splitlines(keepends=True)
        if not orig_lines:
            continue
        new_lines = list(orig_lines)
        applied_here: set[str] = set()
        needs_pack_pop = False

        for rule_id, line_no in sorted(set(edits), key=lambda x: (x[1], x[0])):
            if rule_id == "ABI-PRAGMA-PACK-UNBALANCED":
                needs_pack_pop = True
                continue
            idx = line_no - 1
            if 0 <= idx < len(new_lines):
                raw_ln = new_lines[idx]
                eol = "\r\n" if raw_ln.endswith("\r\n") else ("\n" if raw_ln.endswith("\n") else "")
                body = raw_ln[: len(raw_ln) - len(eol)] if eol else raw_ln
                patched = _apply_line_fix(rule_id, body, orig_lines=orig_lines, line_idx=idx)
                if patched != body:
                    new_lines[idx] = patched + eol
                    applied_here.add(rule_id)

        if needs_pack_pop:
            last_eol = "\r\n" if (new_lines and new_lines[-1].endswith("\r\n")) else "\n"
            if new_lines and not new_lines[-1].endswith(("\n", "\r\n")):
                new_lines[-1] = new_lines[-1] + last_eol
            new_lines.append(f"#pragma pack(pop){last_eol}")
            applied_here.add("ABI-PRAGMA-PACK-UNBALANCED")

        if new_lines == orig_lines:
            continue

        rel_disp = _display_rel_path(fpath, root, anonymize=anon)
        unified = list(
            difflib.unified_diff(
                orig_lines,
                new_lines,
                fromfile=f"a/{rel_disp}",
                tofile=f"b/{rel_disp}",
                n=2,
            )
        )
        if unified:
            diff_chunks.append("".join(unified))
            summary.files_patched += 1
            summary.hunks_applied += sum(1 for ln in unified if ln.startswith("@@ "))
            covered_rules.update(applied_here)
            file_entries.append((rel_disp, sorted(applied_here)))

    if not diff_chunks:
        return summary

    patches_dir = run_dir / "patches"
    validate_output_outside_roots(patches_dir, audited_roots)
    patches_dir.mkdir(parents=True, exist_ok=True)

    diff_file = patches_dir / "suggested_fixes.diff"
    validate_output_outside_roots(diff_file, audited_roots)
    diff_file.write_text("\n".join(diff_chunks), encoding="utf-8")

    readme_lines = [
        "# Sugestões de Patch (`.diff`) — Somente Leitura",
        "",
        "> **Aviso:** Nenhum arquivo do projeto auditado foi modificado pelo HermitCore. "
        "Este arquivo `.diff` foi gerado exclusivamente na pasta de saída para revisão humana "
        "e aplicação opcional via `git apply --check patches/suggested_fixes.diff` em uma cópia/branch segura.",
        "",
        f"- **Arquivos com sugestões:** {summary.files_patched}",
        f"- **Blocos (`hunks`) gerados:** {summary.hunks_applied}",
        f"- **Regras cobertas:** {', '.join(sorted(covered_rules))}",
        "",
        "## Arquivos Cobertos",
        "",
        "| Arquivo | Regras Sugeridas |",
        "|---|---|",
    ]
    for rel_disp, rids in file_entries:
        readme_lines.append(f"| `{rel_disp}` | {', '.join(rids)} |")

    readme_file = patches_dir / "README.md"
    validate_output_outside_roots(readme_file, audited_roots)
    readme_file.write_text("\n".join(readme_lines) + "\n", encoding="utf-8")

    summary.diff_path = str(diff_file)
    summary.rules_covered = sorted(covered_rules)
    return summary
