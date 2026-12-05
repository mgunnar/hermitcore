"""Linear Ada lexical sanitizer (strips -- comments and string literals preserving line numbers)."""

from __future__ import annotations

import re

_ADA_WITH_RE = re.compile(
    r"^[ \t]*(?:limited\s+|private\s+)*with\s+([A-Za-z0-9_.,\s]+?)\s*;",
    re.IGNORECASE | re.MULTILINE,
)
_ADA_UNIT_RE = re.compile(
    r"^[ \t]*(?:private\s+)?(?:package(?:\s+body)?|procedure|function)\s+([A-Za-z_][A-Za-z0-9_.]*)",
    re.IGNORECASE | re.MULTILINE,
)


def strip_ada_comments_and_strings(text: str) -> tuple[str, str]:
    """Strip Ada `--` comments and `"..."` string literals while preserving exact newline positions.

    Returns `(no_comments_or_strings, no_comments)`.
    """
    n = len(text)
    out_code: list[str] = []
    out_raw: list[str] = []
    i = 0
    in_string = False

    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\n":
                in_string = False
                out_code.append("\n")
                out_raw.append("\n")
                i += 1
            elif ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    # Escaped quote inside Ada string literal
                    out_code.append("  ")
                    out_raw.append('""')
                    i += 2
                else:
                    in_string = False
                    out_code.append(" ")
                    out_raw.append('"')
                    i += 1
            else:
                out_code.append(" ")
                out_raw.append(ch)
                i += 1
            continue

        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            # Single-line Ada comment until newline
            while i < n and text[i] != "\n":
                out_code.append(" ")
                out_raw.append(" ")
                i += 1
            continue

        if ch == '"':
            in_string = True
            out_code.append(" ")
            out_raw.append('"')
            i += 1
            continue

        # Character literal like 'a' (careful: Ada also uses ' for attributes like X'Size!)
        if ch == "'" and i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
            # Only treat as char literal if previous non-space char is not an identifier/closing paren
            prev = out_code[-1] if out_code else " "
            if not (prev.isalnum() or prev in ("_", ")")):
                out_code.append("   ")
                out_raw.append(text[i : i + 3])
                i += 3
                continue

        out_code.append(ch)
        out_raw.append(ch)
        i += 1

    return "".join(out_code), "".join(out_raw)


def extract_ada_with_clauses(sanitized_code: str) -> list[str]:
    """Extract referenced Ada package names from `with Pkg_A, Pkg_B;` clauses."""
    deps: list[str] = []
    seen: set[str] = set()
    for m in _ADA_WITH_RE.finditer(sanitized_code):
        for raw_pkg in m.group(1).split(","):
            pkg = raw_pkg.strip()
            if pkg and pkg.lower() not in seen:
                seen.add(pkg.lower())
                deps.append(pkg)
    return deps


def extract_ada_unit_name(sanitized_code: str, fallback: str) -> str:
    """Extract primary Ada compilation unit name (package/procedure/function)."""
    m = _ADA_UNIT_RE.search(sanitized_code)
    return m.group(1) if m else fallback
