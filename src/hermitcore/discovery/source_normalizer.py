"""Read-only source normalizer converting raw file bytes into NormalizedSourceUnit artifacts.

Handles legacy Windows encodings (CP1252, UTF-8 BOM, UTF-16), detects binary payloads
without crashing, strips comments/string literals while preserving line numbers and
#include path delimiters, and attaches optional AST models with isolated diagnostics.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from hermitcore.core.pipeline_contracts import NormalizedSourceUnit, ParseDiagnostic

if TYPE_CHECKING:
    from hermitcore.ast_engine.models import AstFileModel

_C_FAMILY_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl"}
)
_ADA_EXTENSIONS: frozenset[str] = frozenset({".adb", ".ads", ".ada"})
_INCLUDE_DIRECTIVE_RE = re.compile(r"#\s*include\b")


def detect_source_language(relative_path: str) -> str:
    """Infer normalized language identifier from a file extension."""
    suffix = Path(relative_path).suffix.lower()
    if suffix == ".c":
        return "c"
    if suffix in _C_FAMILY_EXTENSIONS:
        return "cpp"
    if suffix in _ADA_EXTENSIONS:
        return "ada"
    return "unknown"


def decode_legacy_source_bytes(raw_bytes: bytes) -> tuple[str, str, bool]:
    """Decode raw bytes safely without raising UnicodeDecodeError.

    Returns:
        Tuple of `(decoded_text, detected_encoding, is_binary)`.
    """
    if not raw_bytes:
        return ("", "empty", False)

    if raw_bytes.startswith(b"\xff\xfe") or raw_bytes.startswith(b"\xfe\xff"):
        return (raw_bytes.decode("utf-16", errors="replace"), "utf-16", False)

    if b"\x00" in raw_bytes:
        return ("", "binary", True)

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return (raw_bytes.decode("utf-8-sig", errors="strict"), "utf-8-sig", False)

    try:
        return (raw_bytes.decode("utf-8", errors="strict"), "utf-8", False)
    except UnicodeDecodeError:
        return (raw_bytes.decode("cp1252", errors="replace"), "cp1252", False)


def strip_c_family_comments_preserving_lines(source_text: str) -> str:
    """Strip C/C++ comments and string literals while keeping newlines and #include paths intact."""
    output: list[str] = []
    length = len(source_text)
    index = 0
    at_line_start = True

    while index < length:
        current = source_text[index]
        nxt = source_text[index + 1] if index + 1 < length else ""

        if current in (" ", "\t"):
            output.append(current)
            index += 1
            continue

        if current == "\n":
            output.append("\n")
            at_line_start = True
            index += 1
            continue

        if current == "/" and nxt == "/":
            output.extend((" ", " "))
            at_line_start = False
            index += 2
            while index < length and source_text[index] != "\n":
                output.append(" ")
                index += 1
            continue

        if current == "/" and nxt == "*":
            output.extend((" ", " "))
            index += 2
            while index < length:
                if source_text[index] == "*" and index + 1 < length and source_text[index + 1] == "/":
                    output.extend((" ", " "))
                    index += 2
                    break
                if source_text[index] == "\n":
                    output.append("\n")
                    at_line_start = True
                else:
                    output.append(" ")
                index += 1
            continue

        if at_line_start and current == "#":
            inc_match = _INCLUDE_DIRECTIVE_RE.match(source_text, index)
            if inc_match is not None:
                output.append(inc_match.group(0))
                index = inc_match.end()
                while index < length and source_text[index] in (" ", "\t"):
                    output.append(source_text[index])
                    index += 1
                if index < length and source_text[index] in ('"', "<"):
                    close_char = '"' if source_text[index] == '"' else ">"
                    output.append(source_text[index])
                    index += 1
                    while index < length and source_text[index] not in (close_char, "\n"):
                        output.append(source_text[index])
                        index += 1
                    if index < length and source_text[index] == close_char:
                        output.append(close_char)
                        index += 1
                at_line_start = False
                continue

        if current in {'"', "'"}:
            quote_char = current
            output.append(quote_char)
            at_line_start = False
            index += 1
            while index < length:
                ch = source_text[index]
                if ch == "\\" and index + 1 < length:
                    nxt_ch = source_text[index + 1]
                    if nxt_ch == "\n":
                        output.append("\n")
                        at_line_start = True
                    else:
                        output.append(" ")
                    index += 2
                    continue
                if ch == quote_char:
                    output.append(quote_char)
                    index += 1
                    break
                if ch == "\n":
                    output.append("\n")
                    at_line_start = True
                else:
                    output.append(" ")
                index += 1
            continue

        output.append(current)
        at_line_start = False
        index += 1

    return "".join(output)


def strip_ada_comments_preserving_lines(source_text: str) -> str:
    """Replace Ada `--` comments and string literal bodies with spaces while keeping newlines."""
    output: list[str] = []
    length = len(source_text)
    index = 0

    while index < length:
        current = source_text[index]
        nxt = source_text[index + 1] if index + 1 < length else ""

        if current == "-" and nxt == "-":
            output.extend((" ", " "))
            index += 2
            while index < length and source_text[index] != "\n":
                output.append(" ")
                index += 1
        elif current == '"':
            output.append('"')
            index += 1
            while index < length:
                ch = source_text[index]
                if ch == '"' and index + 1 < length and source_text[index + 1] == '"':
                    output.extend((" ", " "))
                    index += 2
                    continue
                if ch == '"':
                    output.append('"')
                    index += 1
                    break
                output.append("\n" if ch == "\n" else " ")
                index += 1
        else:
            output.append(current)
            index += 1

    return "".join(output)


@dataclass(frozen=True, slots=True)
class LegacySourceUnitNormalizer:
    """Stateless adapter turning raw source bytes into a NormalizedSourceUnit."""

    enable_ast_parsing: bool = True

    def normalize(self, relative_path: str, raw_bytes: bytes) -> NormalizedSourceUnit:
        """Normalize raw file bytes without mutating disk or propagating parser crashes."""
        normalized_rel = relative_path.replace("\\", "/")
        content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        language = detect_source_language(normalized_rel)
        decoded_text, encoding_name, is_binary = decode_legacy_source_bytes(raw_bytes)

        if is_binary:
            diagnostic = ParseDiagnostic(
                relative_path=normalized_rel,
                stage="decode",
                message="Binary payload detected; skipped lexical and AST analysis.",
                line=1,
                recoverable=False,
            )
            return NormalizedSourceUnit(
                relative_path=normalized_rel,
                language=language,
                content_sha256=content_sha256,
                detected_encoding=encoding_name,
                raw_line_count=0,
                comment_stripped_text="",
                ast_model=None,
                diagnostics=(diagnostic,),
            )

        canonical_text = decoded_text.replace("\r\n", "\n").replace("\r", "\n")
        line_count = len(canonical_text.splitlines()) if canonical_text else 0

        if language in {"c", "cpp"}:
            stripped_text = strip_c_family_comments_preserving_lines(canonical_text)
        elif language == "ada":
            stripped_text = strip_ada_comments_preserving_lines(canonical_text)
        else:
            stripped_text = canonical_text

        ast_model, ast_diagnostics = self._parse_ast_safely(normalized_rel, language, canonical_text)

        return NormalizedSourceUnit(
            relative_path=normalized_rel,
            language=language,
            content_sha256=content_sha256,
            detected_encoding=encoding_name,
            raw_line_count=line_count,
            comment_stripped_text=stripped_text,
            ast_model=ast_model,
            diagnostics=ast_diagnostics,
        )

    def _parse_ast_safely(
        self,
        relative_path: str,
        language: str,
        canonical_text: str,
    ) -> tuple[AstFileModel | None, tuple[ParseDiagnostic, ...]]:
        if not self.enable_ast_parsing or language not in {"c", "cpp"} or not canonical_text.strip():
            return (None, ())
        try:
            from hermitcore.ast_engine import parse_c_family_ast

            model = parse_c_family_ast(canonical_text, file_path=relative_path)
            return (model, ())
        except Exception as exc:  # noqa: BLE001
            diagnostic = ParseDiagnostic(
                relative_path=relative_path,
                stage="ast",
                message=f"Recoverable AST fallback diagnostic: {exc}",
                line=1,
                recoverable=True,
            )
            return (None, (diagnostic,))
