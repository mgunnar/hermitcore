"""Pluggable offline C/C++ AST engine: uses optional `tree-sitter` when installed, else pure-stdlib fallback."""

from __future__ import annotations

from hermitcore.ast_engine.fallback_backend import parse_with_stdlib_fallback
from hermitcore.ast_engine.models import (
    AstClassDecl,
    AstFieldDecl,
    AstFileModel,
    AstFunctionDecl,
    AstFunctionMetrics,
    AstMethodDecl,
)
from hermitcore.ast_engine.ts_backend import is_tree_sitter_available, parse_with_tree_sitter

__all__ = [
    "AstClassDecl",
    "AstFieldDecl",
    "AstFileModel",
    "AstFunctionDecl",
    "AstFunctionMetrics",
    "AstMethodDecl",
    "get_ast_engine_name",
    "is_tree_sitter_available",
    "parse_c_family_ast",
]


def get_ast_engine_name(*, force_fallback: bool = False) -> str:
    """Return active AST engine identifier ('tree-sitter' or 'stdlib_fallback')."""
    if not force_fallback and is_tree_sitter_available():
        return "tree-sitter"
    return "stdlib_fallback"


def parse_c_family_ast(
    source_text: str,
    language: str,
    file_path: str,
    *,
    force_fallback: bool = False,
) -> AstFileModel:
    """Parse one C or C++ file into a normalized `AstFileModel` offline and read-only."""
    if not force_fallback and is_tree_sitter_available():
        return parse_with_tree_sitter(source_text, language, file_path)
    return parse_with_stdlib_fallback(source_text, language, file_path)
