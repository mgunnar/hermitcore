"""100% stdlib fallback structural parser for C/C++ when optional `tree-sitter` extra is not installed.

Performance rule: never use `^\\s*` with `re.MULTILINE`; always use `^[ \\t]*`.
"""

from __future__ import annotations

import re

from hermitcore.ast_engine.models import (
    AstClassDecl,
    AstFieldDecl,
    AstFileModel,
    AstFunctionDecl,
    AstFunctionMetrics,
    AstMethodDecl,
)
from hermitcore.ast_engine.ts_backend import (
    _EXPORT_MACRO_RE,
    _PTR_SIZED_ABI_RE,
    _STL_TYPE_RE,
    _active_pack_at_line,
    _classify_method,
    _extract_pragma_packs,
)

_CLASS_HEAD_RE = re.compile(
    r"^[ \t]*(?:template[ \t]*<[^>\n]*>[ \t]*)?"
    r"(class|struct)[ \t]+"
    r"(?:(__declspec\s*\(\s*dllexport\s*\)|[A-Z][A-Z0-9_]*(?:_API|_EXPORT|_DLL|_DECL))[ \t]+)?"
    r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*"
    r"(?:final[ \t]*)?"
    r"(?::[ \t]*([^{\n;]+))?"
    r"\{",
    re.MULTILINE,
)

_EXTERN_C_SINGLE_RE = re.compile(
    r'^[ \t]*extern[ \t]+"C"[ \t]+([^\n{;]+)[;{]',
    re.MULTILINE,
)

_EXTERN_C_BLOCK_RE = re.compile(
    r'^[ \t]*extern[ \t]+"C"[ \t]*\{',
    re.MULTILINE,
)

_FREE_FN_HEADER_RE = re.compile(
    r"^[ \t]*((?:(?:static|inline|__inline|__forceinline|constexpr|consteval|extern|__declspec\s*\([^)]*\)|const|unsigned|signed|struct)[ \t]+)*"
    r"[A-Za-z_][A-Za-z0-9_:<>*& \t]*?[ \t]+)([A-Za-z_][A-Za-z0-9_]*)[ \t]*(\([^;\n{}]*\))[ \t]*\{",
    re.MULTILINE,
)


_FALLBACK_DECISION_RE = re.compile(
    r"\b(?:if|for|while|case|catch)\b|&&|\|\||\?"
)


def _compute_body_metrics_fallback(name: str, body_text: str, line_start: int, line_end: int) -> AstFunctionMetrics:
    """Compute McCabe cyclomatic complexity and brace-nesting depth for fallback mode."""
    decisions = len(_FALLBACK_DECISION_RE.findall(body_text))
    depth = 0
    max_depth = 0
    # Skip outermost `{` and `}` of the function body
    inner = body_text[1:-1] if body_text.startswith("{") and body_text.endswith("}") else body_text
    for ch in inner:
        if ch == "{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif ch == "}":
            depth = max(0, depth - 1)
    return AstFunctionMetrics(
        name=name,
        line_start=line_start,
        line_end=line_end,
        line_count=max(1, line_end - line_start + 1),
        cyclomatic_complexity=1 + decisions,
        max_nesting_depth=max_depth,
        body_text=body_text[:16000],
    )


def _find_matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    n = len(text)
    for i in range(open_idx, n):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return n - 1


def parse_with_stdlib_fallback(source_text: str, language: str, file_path: str) -> AstFileModel:
    """Best-effort pure-stdlib structural extraction matching `AstFileModel` when tree-sitter is absent."""
    lang = "c" if language == "c" else "cpp"
    packs = _extract_pragma_packs(source_text)
    model = AstFileModel(
        file_path=file_path,
        language=lang,
        engine="stdlib_fallback",
        pragma_packs=packs,
    )

    class_spans: list[tuple[int, int]] = []
    for m in _CLASS_HEAD_RE.finditer(source_text):
        kind = m.group(1)
        export_spec = (m.group(2) or "").strip()
        name = m.group(3)
        bases_raw = (m.group(4) or "").strip()
        open_idx = m.end() - 1
        close_idx = _find_matching_brace(source_text, open_idx)
        class_spans.append((m.start(), close_idx))

        line = source_text.count("\n", 0, m.start()) + 1
        end_line = source_text.count("\n", 0, close_idx) + 1
        is_template = "template" in m.group(0)

        bases: list[str] = []
        if bases_raw:
            for part in bases_raw.split(","):
                b_tok = re.sub(r"\b(?:public|protected|private|virtual)\b", "", part).strip()
                b_tok = b_tok.split("<", 1)[0].strip()
                if b_tok:
                    bases.append(b_tok)

        pack_align = _active_pack_at_line(packs, line)
        cls = AstClassDecl(
            name=name,
            kind=kind,
            line=line,
            end_line=end_line,
            is_exported=bool(export_spec),
            export_spec=export_spec,
            is_packed=bool(pack_align),
            pack_alignment=pack_align,
            base_classes=bases,
            is_template=is_template,
        )

        body = source_text[open_idx + 1 : close_idx]
        body_start_line = source_text.count("\n", 0, open_idx + 1) + 1
        brace_lvl = 0
        for rel_idx, raw_line in enumerate(body.splitlines()):
            ln = body_start_line + rel_idx
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("public:", "protected:", "private:", "#")):
                brace_lvl += raw_line.count("{") - raw_line.count("}")
                continue
            if brace_lvl == 0:
                if "(" in stripped and not re.search(r"\(\s*\*\s*[A-Za-z_]", stripped):
                    meth = _classify_method(name, stripped, ln, has_body=("{" in stripped))
                    if meth is not None:
                        cls.methods.append(meth)
                elif stripped.endswith(";"):
                    is_static = bool(re.search(r"\bstatic\b", stripped))
                    clean_decl = re.sub(r"=[^;]+", "", stripped).rstrip(";").strip()
                    m_var = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?$", clean_decl)
                    if m_var:
                        fname = m_var.group(1)
                        ftype = clean_decl[: m_var.start()].strip()
                        if ftype and not ftype.startswith(("typedef", "using", "friend")):
                            cls.fields.append(
                                AstFieldDecl(
                                    name=fname,
                                    type_text=ftype[:120],
                                    line=ln,
                                    is_static=is_static,
                                    is_pointer=("*" in ftype),
                                    is_stl_type=bool(_STL_TYPE_RE.search(ftype)),
                                    is_pointer_sized_abi_type=bool(_PTR_SIZED_ABI_RE.search(ftype)),
                                )
                            )
            brace_lvl = max(0, brace_lvl + raw_line.count("{") - raw_line.count("}"))

        model.classes.append(cls)

    def _inside_class(pos: int) -> bool:
        return any(s <= pos <= e for s, e in class_spans)

    # extern "C" { ... } blocks
    extern_c_spans: list[tuple[int, int]] = []
    for m in _EXTERN_C_BLOCK_RE.finditer(source_text):
        open_idx = m.end() - 1
        close_idx = _find_matching_brace(source_text, open_idx)
        extern_c_spans.append((m.start(), close_idx))
        block_body = source_text[open_idx + 1 : close_idx]
        block_start_line = source_text.count("\n", 0, open_idx + 1) + 1
        brace_lvl = 0
        for rel_idx, raw_line in enumerate(block_body.splitlines()):
            ln = block_start_line + rel_idx
            stripped = raw_line.strip()
            if brace_lvl == 0 and "(" in stripped and not stripped.startswith("#"):
                m_fn = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))", stripped)
                if m_fn and m_fn.group(1) not in ("if", "for", "while", "switch", "return"):
                    before = stripped[: m_fn.start()].strip()
                    model.free_functions.append(
                        AstFunctionDecl(
                            name=m_fn.group(1),
                            line=ln,
                            return_type=before,
                            params_text=m_fn.group(2),
                            has_body=("{" in stripped),
                            is_extern_c=True,
                            is_exported=bool(_EXPORT_MACRO_RE.search(before)),
                        )
                    )
            brace_lvl = max(0, brace_lvl + raw_line.count("{") - raw_line.count("}"))

    def _inside_extern_c_block(pos: int) -> bool:
        return any(s <= pos <= e for s, e in extern_c_spans)

    # Single-line extern "C" declarations
    for m in _EXTERN_C_SINGLE_RE.finditer(source_text):
        decl = m.group(1).strip()
        m_fn = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))", decl)
        if not m_fn:
            continue
        before = decl[: m_fn.start()].strip()
        model.free_functions.append(
            AstFunctionDecl(
                name=m_fn.group(1),
                line=source_text.count("\n", 0, m.start()) + 1,
                return_type=before,
                params_text=m_fn.group(2),
                has_body=m.group(0).rstrip().endswith("{"),
                is_extern_c=True,
                is_exported=bool(_EXPORT_MACRO_RE.search(before)),
            )
        )

    # Top-level free function & out-of-line method definitions
    for m in _FREE_FN_HEADER_RE.finditer(source_text):
        if _inside_class(m.start()) or _inside_extern_c_block(m.start()):
            continue
        ret = m.group(1).strip()
        name = m.group(2)
        params = m.group(3)
        if name in ("if", "for", "while", "switch", "catch", "namespace", "class", "struct", "enum", "else"):
            continue
        open_idx = m.end() - 1
        close_idx = _find_matching_brace(source_text, open_idx)
        line_start = source_text.count("\n", 0, m.start()) + 1
        line_end = source_text.count("\n", 0, close_idx) + 1
        body_text = source_text[open_idx : close_idx + 1]
        is_out_of_line = bool(re.search(r"::[ \t]*$", ret))
        qual_name = f"{ret.split()[-1]}{name}" if is_out_of_line else name
        model.function_metrics.append(
            _compute_body_metrics_fallback(qual_name, body_text, line_start, line_end)
        )
        if is_out_of_line:
            continue
        # Detect `template<...>` on the same or immediately preceding line
        pre_ctx = source_text[max(0, m.start() - 160) : m.start()]
        prev_lines = [ln.strip() for ln in pre_ctx.splitlines() if ln.strip()]
        is_tmpl = ("template" in ret) or (bool(prev_lines) and prev_lines[-1].startswith("template"))
        model.free_functions.append(
            AstFunctionDecl(
                name=name,
                line=line_start,
                return_type=ret,
                params_text=params,
                is_inline=bool(re.search(r"\b(?:inline|__inline|__forceinline)\b", ret)),
                is_static=bool(re.search(r"\bstatic\b", ret)),
                is_constexpr=bool(re.search(r"\b(?:constexpr|consteval)\b", ret)),
                is_template=is_tmpl,
                has_body=True,
                is_extern_c=False,
                is_exported=bool(_EXPORT_MACRO_RE.search(ret)),
            )
        )

    return model
