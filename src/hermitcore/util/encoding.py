"""Encoding detection and safe bounded text reading for Windows/legacy C++ files."""

from __future__ import annotations

import codecs
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DecodedText:
    """Result of reading and decoding a text file without modifying it."""

    text: str
    encoding_used: str
    used_replacement: bool
    had_bom: bool
    size_bytes: int


def decode_bytes_safely(raw: bytes, fallback_encoding: str = "cp1252") -> DecodedText:
    """Decode `raw` bytes detecting BOM, UTF-8, UTF-16 heuristics, and Windows-1252 fallback."""
    size = len(raw)
    if size == 0:
        return DecodedText("", "utf-8", False, False, 0)

    # 1. Explicit BOM checks (order matters: UTF-32 before UTF-16!)
    if raw.startswith(codecs.BOM_UTF32_LE):
        text = raw[len(codecs.BOM_UTF32_LE) :].decode("utf-32-le", errors="replace")
        return DecodedText(text, "utf-32-le-bom", "\ufffd" in text, True, size)
    if raw.startswith(codecs.BOM_UTF32_BE):
        text = raw[len(codecs.BOM_UTF32_BE) :].decode("utf-32-be", errors="replace")
        return DecodedText(text, "utf-32-be-bom", "\ufffd" in text, True, size)
    if raw.startswith(codecs.BOM_UTF8):
        try:
            text = raw[len(codecs.BOM_UTF8) :].decode("utf-8", errors="strict")
            return DecodedText(text, "utf-8-sig", False, True, size)
        except UnicodeDecodeError:
            text = raw[len(codecs.BOM_UTF8) :].decode("utf-8", errors="replace")
            return DecodedText(text, "utf-8-sig", True, True, size)
    if raw.startswith(codecs.BOM_UTF16_LE):
        try:
            text = raw[len(codecs.BOM_UTF16_LE) :].decode("utf-16-le", errors="strict")
            return DecodedText(text, "utf-16-le-bom", False, True, size)
        except UnicodeDecodeError:
            text = raw[len(codecs.BOM_UTF16_LE) :].decode("utf-16-le", errors="replace")
            return DecodedText(text, "utf-16-le-bom", True, True, size)
    if raw.startswith(codecs.BOM_UTF16_BE):
        try:
            text = raw[len(codecs.BOM_UTF16_BE) :].decode("utf-16-be", errors="strict")
            return DecodedText(text, "utf-16-be-bom", False, True, size)
        except UnicodeDecodeError:
            text = raw[len(codecs.BOM_UTF16_BE) :].decode("utf-16-be", errors="replace")
            return DecodedText(text, "utf-16-be-bom", True, True, size)

    # 2. Heuristic check for BOM-less UTF-16 (common in legacy Windows .rc files)
    sample = raw[:512]
    if b"\x00" in sample and len(raw) % 2 == 0:
        even_nulls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        odd_nulls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        half = max(1, len(sample) // 2)
        if odd_nulls / half > 0.35 and even_nulls / half < 0.05:
            try:
                return DecodedText(raw.decode("utf-16-le"), "utf-16-le", False, False, size)
            except UnicodeDecodeError:
                pass
        if even_nulls / half > 0.35 and odd_nulls / half < 0.05:
            try:
                return DecodedText(raw.decode("utf-16-be"), "utf-16-be", False, False, size)
            except UnicodeDecodeError:
                pass

    # 3. Strict UTF-8
    try:
        return DecodedText(raw.decode("utf-8", errors="strict"), "utf-8", False, False, size)
    except UnicodeDecodeError:
        pass

    # 4. Configured fallback (typically Windows-1252 / cp1252)
    try:
        return DecodedText(
            raw.decode(fallback_encoding, errors="strict"),
            fallback_encoding,
            False,
            False,
            size,
        )
    except UnicodeDecodeError:
        text = raw.decode(fallback_encoding, errors="replace")
        return DecodedText(text, fallback_encoding, True, False, size)


def read_text_safely(
    path: Path,
    max_bytes: int | None = None,
    fallback_encoding: str = "cp1252",
) -> DecodedText:
    """Read a text file in read-only binary mode, respecting `max_bytes`."""
    with path.open("rb") as handle:
        if max_bytes is not None:
            raw = handle.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError(
                    f"File exceeds configured max text size ({max_bytes} bytes): {path}"
                )
        else:
            raw = handle.read()
    decoded = decode_bytes_safely(raw, fallback_encoding=fallback_encoding)
    # Normalize CRLF / CR line endings in memory without modifying the source file
    normalized = decoded.text.replace("\r\n", "\n").replace("\r", "\n")
    return DecodedText(
        text=normalized,
        encoding_used=decoded.encoding_used,
        used_replacement=decoded.used_replacement,
        had_bom=decoded.had_bom,
        size_bytes=decoded.size_bytes,
    )
