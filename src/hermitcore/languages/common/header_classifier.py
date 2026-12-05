"""Contextual language classifier for C, C++, and ambiguous `.h` header files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from hermitcore.models.project import Project

_CPP_ONLY_SYNTAX_RE = re.compile(
    r"\b(?:namespace|template|typename|constexpr|nullptr|decltype|noexcept|static_cast|reinterpret_cast|dynamic_cast|const_cast|std\s*::)\b"
    r"|\bclass\s+[A-Za-z_]\w*\s*(?::|\{|;)"
    r"|\b(?:public|private|protected)\s*:",
)
_EXTERN_C_GUARD_RE = re.compile(r'extern\s+"C"|__cplusplus')
_CPP_SOURCE_EXTS = frozenset({".cc", ".cpp", ".cxx"})
_CPP_HEADER_EXTS = frozenset({".hh", ".hpp", ".hxx", ".ipp", ".ixx"})


@dataclass(frozen=True)
class HeaderClassification:
    """Result of determining whether a C-family file is C, C++, shared C/C++, or ambiguous."""

    language: str  # "c" | "cpp" | "c_and_cpp" | "ambiguous_c_or_cpp"
    confidence: str  # "High" | "Medium" | "Low"
    reason: str
    uncertainty: str = ""


def _project_compile_as_hint(projects: list[Project]) -> str | None:
    """Inspect MSVC /TC (compile as C) or /TP (compile as C++) flags across owning projects."""
    saw_c = False
    saw_cpp = False
    for proj in projects:
        for cd in proj.configurations.values():
            opts = f" {cd.additional_compiler_options} "
            if re.search(r"(?:^|\s)[/-]TC(?:\s|$)", opts):
                saw_c = True
            if re.search(r"(?:^|\s)[/-]TP(?:\s|$)", opts):
                saw_cpp = True
    if saw_c and not saw_cpp:
        return "c"
    if saw_cpp and not saw_c:
        return "cpp"
    return None


def classify_c_family_file(
    file_path: Path,
    sanitized_code: str,
    raw_no_comments: str,
    owning_projects: list[Project],
) -> HeaderClassification:
    """Classify a C/C++ source or header file without blindly assuming `.h` means C++."""
    ext = file_path.suffix.lower()
    compile_hint = _project_compile_as_hint(owning_projects)

    # 1. Explicit translation unit extensions
    if ext == ".c":
        if compile_hint == "cpp":
            return HeaderClassification(
                language="cpp",
                confidence="Medium",
                reason="Extension .c compiled with explicit /TP (C++) project option.",
            )
        return HeaderClassification(
            language="c",
            confidence="High",
            reason="Explicit C source extension (.c).",
        )

    if ext in _CPP_SOURCE_EXTS:
        if compile_hint == "c":
            return HeaderClassification(
                language="c",
                confidence="Medium",
                reason=f"Extension {ext} compiled with explicit /TC (C) project option.",
            )
        return HeaderClassification(
            language="cpp",
            confidence="High",
            reason=f"Explicit C++ source extension ({ext}).",
        )

    if ext in _CPP_HEADER_EXTS:
        return HeaderClassification(
            language="cpp",
            confidence="High",
            reason=f"Explicit C++ header extension ({ext}).",
        )

    # 2. Ambiguous header extensions (`.h`, `.inl`)
    has_extern_c = bool(_EXTERN_C_GUARD_RE.search(raw_no_comments))
    has_cpp_syntax = bool(_CPP_ONLY_SYNTAX_RE.search(sanitized_code))

    # Inspect owning project source composition
    proj_has_c = False
    proj_has_cpp = False
    for proj in owning_projects:
        for sf in proj.source_files:
            sext = Path(sf.raw_path.replace("\\", "/")).suffix.lower()
            if sext == ".c":
                proj_has_c = True
            elif sext in _CPP_SOURCE_EXTS:
                proj_has_cpp = True

    # Also check sibling .c / .cpp files with matching stem in same directory
    sibling_c = file_path.with_suffix(".c").exists()
    sibling_cpp = any(file_path.with_suffix(cext).exists() for cext in _CPP_SOURCE_EXTS)

    if has_extern_c and (proj_has_c or sibling_c or not has_cpp_syntax):
        return HeaderClassification(
            language="c_and_cpp",
            confidence="High",
            reason="Header declares extern \"C\" / __cplusplus compatibility guard for C and C++.",
        )

    if has_cpp_syntax:
        return HeaderClassification(
            language="cpp",
            confidence="High",
            reason="Header contains C++-only syntax (class/namespace/template/std::).",
        )

    if compile_hint == "c" or (proj_has_c and not proj_has_cpp) or (sibling_c and not sibling_cpp and not proj_has_cpp):
        return HeaderClassification(
            language="c",
            confidence="Medium",
            reason="Header associated with C-only project/sibling (.c) without C++-only syntax.",
        )

    if compile_hint == "cpp" or (proj_has_cpp and not proj_has_c) or (sibling_cpp and not sibling_c and not proj_has_c):
        return HeaderClassification(
            language="cpp",
            confidence="Medium",
            reason="Header associated with C++-only project/sibling (.cpp).",
        )

    if proj_has_c and proj_has_cpp:
        return HeaderClassification(
            language="c_and_cpp",
            confidence="Medium",
            reason="Header owned by mixed C/C++ project(s); may be included by both compilers.",
            uncertainty="Header lacks explicit __cplusplus guard in a mixed C/C++ project.",
        )

    return HeaderClassification(
        language="ambiguous_c_or_cpp",
        confidence="Low",
        reason="Extension .h alone does not determine C vs C++ without project context or syntax markers.",
        uncertainty="Unable to determine whether this .h header is compiled as C, C++, or both.",
    )
