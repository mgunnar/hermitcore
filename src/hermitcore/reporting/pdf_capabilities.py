"""Passive capability probe for the optional offline PDF backend (`fpdf2`)."""

from __future__ import annotations


def is_pdf_backend_available() -> bool:
    """Return True when dedicated `fpdf2` package is importable offline."""
    try:
        import fpdf  # noqa: F401
    except ImportError:
        return False
    return True
