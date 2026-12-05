"""Shared lexical, preprocessor, include-resolution, and header-classification utilities for C and C++."""

from hermitcore.languages.common.header_classifier import (
    HeaderClassification,
    classify_c_family_file,
)
from hermitcore.languages.common.lexer import (
    KNOWN_SYSTEM_HEADERS,
    LexicalScanArtifacts,
    scan_c_family_workspace,
    strip_comments_and_strings,
)

__all__ = [
    "HeaderClassification",
    "KNOWN_SYSTEM_HEADERS",
    "LexicalScanArtifacts",
    "classify_c_family_file",
    "scan_c_family_workspace",
    "strip_comments_and_strings",
]
