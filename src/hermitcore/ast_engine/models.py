"""Normalized, backend-agnostic C/C++ AST declaration models (shared by tree-sitter and stdlib fallback)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AstMethodDecl:
    """Method, constructor, destructor, or assignment operator declared inside a class/struct."""

    name: str
    line: int
    signature_text: str = ""
    return_type: str = ""
    is_virtual: bool = False
    is_pure_virtual: bool = False
    is_override: bool = False
    is_final: bool = False
    is_destructor: bool = False
    is_constructor: bool = False
    is_explicit: bool = False
    is_copy_ctor: bool = False
    is_copy_assign: bool = False
    is_move_ctor: bool = False
    is_move_assign: bool = False
    is_deleted: bool = False
    is_defaulted: bool = False
    is_static: bool = False
    has_body: bool = False
    param_count: int = 0
    required_param_count: int = 0


@dataclass
class AstFieldDecl:
    """Member variable declared inside a class or struct."""

    name: str
    type_text: str
    line: int
    is_static: bool = False
    is_pointer: bool = False
    is_stl_type: bool = False
    is_pointer_sized_abi_type: bool = False


@dataclass
class AstClassDecl:
    """Class or struct declaration with bases, methods, fields, and export/packing metadata."""

    name: str
    kind: str  # class | struct
    line: int
    end_line: int
    is_exported: bool = False
    export_spec: str = ""
    is_packed: bool = False
    pack_alignment: str = ""
    base_classes: list[str] = field(default_factory=list)
    methods: list[AstMethodDecl] = field(default_factory=list)
    fields: list[AstFieldDecl] = field(default_factory=list)
    is_template: bool = False


@dataclass
class AstFunctionDecl:
    """Free function declaration or definition (including extern "C" and exported functions)."""

    name: str
    line: int
    return_type: str = ""
    params_text: str = ""
    is_inline: bool = False
    is_static: bool = False
    is_constexpr: bool = False
    is_template: bool = False
    has_body: bool = False
    is_extern_c: bool = False
    is_exported: bool = False


@dataclass
class AstFunctionMetrics:
    """Complexity, size, and body summary for a single C/C++ function or method definition."""

    name: str
    line_start: int
    line_end: int
    line_count: int = 1
    cyclomatic_complexity: int = 1
    max_nesting_depth: int = 0
    body_text: str = ""


@dataclass
class AstFileModel:
    """Complete normalized AST summary for one C or C++ source/header file."""

    file_path: str
    language: str  # c | cpp
    engine: str  # tree-sitter | stdlib_fallback
    parse_errors: int = 0
    classes: list[AstClassDecl] = field(default_factory=list)
    free_functions: list[AstFunctionDecl] = field(default_factory=list)
    function_metrics: list[AstFunctionMetrics] = field(default_factory=list)
    pragma_packs: list[tuple[int, str, str]] = field(default_factory=list)  # (line, action, arg)
