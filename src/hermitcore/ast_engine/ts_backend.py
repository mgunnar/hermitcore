"""Optional offline `tree-sitter` AST backend for C and C++ (gracefully skipped if extra not installed)."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from hermitcore.ast_engine.models import (
    AstClassDecl,
    AstFieldDecl,
    AstFileModel,
    AstFunctionDecl,
    AstFunctionMetrics,
    AstMethodDecl,
)

_STL_TYPE_RE = re.compile(
    r"\bstd\s*::\s*(?:w?string|u8string|u16string|u32string|string_view|vector|map|unordered_map|"
    r"set|unordered_set|list|deque|queue|stack|shared_ptr|unique_ptr|weak_ptr|function|"
    r"optional|variant|any|mutex|thread|regex|filesystem|stringstream|ostream|istream)\b"
)
_PTR_SIZED_ABI_RE = re.compile(
    r"\*|\b(?:size_t|ptrdiff_t|intptr_t|uintptr_t|ssize_t|time_t|HANDLE|HWND|HMODULE|HINSTANCE|"
    r"LPVOID|LPCVOID|PVOID|WPARAM|LPARAM|LRESULT|DWORD_PTR|LONG_PTR|ULONG_PTR|INT_PTR|UINT_PTR)\b"
)
_EXPORT_MACRO_RE = re.compile(
    r"__declspec\s*\(\s*dllexport\s*\)|\b[A-Z][A-Z0-9_]*(?:_API|_EXPORT|_DLL|_DECL)\b|visibility\s*\(\s*\"default\"\s*\)"
)
_PRAGMA_PACK_RE = re.compile(
    r"^[ \t]*#[ \t]*pragma[ \t]+pack[ \t]*\(([^)]*)\)",
    re.MULTILINE,
)


def is_tree_sitter_available() -> bool:
    """Return True if optional `tree_sitter`, `tree_sitter_c`, and `tree_sitter_cpp` are importable."""
    try:
        import tree_sitter  # noqa: F401
        import tree_sitter_c  # noqa: F401
        import tree_sitter_cpp  # noqa: F401
        return True
    except Exception:
        return False


@lru_cache(maxsize=2)
def _get_parser(language: str) -> Any:
    import tree_sitter as ts
    import tree_sitter_c as tsc
    import tree_sitter_cpp as tscpp

    lang_ptr = tsc.language() if language == "c" else tscpp.language()
    return ts.Parser(ts.Language(lang_ptr))


def _node_text(src: bytes, node: Any) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_pragma_packs(text: str) -> list[tuple[int, str, str]]:
    out: list[tuple[int, str, str]] = []
    for m in _PRAGMA_PACK_RE.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        arg = " ".join(m.group(1).strip().split())
        low = arg.lower()
        if low.startswith("push"):
            out.append((ln, "push", arg))
        elif low.startswith("pop"):
            out.append((ln, "pop", arg))
        elif low == "":
            out.append((ln, "reset", ""))
        else:
            out.append((ln, "set", arg))
    return out


def _active_pack_at_line(packs: list[tuple[int, str, str]], line: int) -> str:
    stack: list[str] = []
    cur = ""
    for ln, action, arg in packs:
        if ln > line:
            break
        if action == "push":
            stack.append(cur)
            parts = [p.strip() for p in arg.split(",")]
            if len(parts) >= 2 and parts[-1].isdigit():
                cur = parts[-1]
        elif action == "pop":
            cur = stack.pop() if stack else ""
        elif action == "reset":
            cur = ""
        elif action == "set":
            cur = arg
    return cur


def _count_params(params_text: str) -> tuple[int, int]:
    inner = params_text.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1].strip()
    if not inner or inner == "void":
        return 0, 0
    # Split top-level commas (respecting <...> and (...))
    params: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in inner:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            params.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        params.append("".join(buf).strip())
    total = len([p for p in params if p and p != "..."])
    required = len([p for p in params if p and p != "..." and "=" not in p])
    return total, required


def _classify_method(class_name: str, full_text: str, line: int, *, has_body: bool) -> AstMethodDecl | None:
    # Strip body for signature analysis
    sig = full_text.split("{", 1)[0].strip() if has_body else full_text.rstrip(";").strip()
    sig_clean = " ".join(sig.split())
    if not sig_clean:
        return None

    m_paren = re.search(r"([~]?[A-Za-z_][A-Za-z0-9_]*|operator\s*[^\s(]+)\s*(\([^)]*\))", sig_clean)
    if not m_paren:
        return None
    name = re.sub(r"\s+", "", m_paren.group(1))
    params = m_paren.group(2)
    before = sig_clean[: m_paren.start()].strip()
    after = sig_clean[m_paren.end() :].strip()

    is_virtual = bool(re.search(r"\bvirtual\b", before))
    is_static = bool(re.search(r"\bstatic\b", before))
    is_explicit = bool(re.search(r"\bexplicit\b", before))
    is_override = bool(re.search(r"\boverride\b", after))
    is_final = bool(re.search(r"\bfinal\b", after))
    is_pure_virtual = bool(re.search(r"=\s*0\b", after))
    is_deleted = bool(re.search(r"=\s*delete\b", after))
    is_defaulted = bool(re.search(r"=\s*default\b", after))

    is_dtor = name == f"~{class_name}"
    is_ctor = (name == class_name) and not is_dtor
    p_total, p_req = _count_params(params)

    is_copy_ctor = False
    is_move_ctor = False
    is_copy_assign = False
    is_move_assign = False

    cls_rx = re.escape(class_name)
    if is_ctor and p_total >= 1 and p_req <= 1:
        if re.search(rf"\b{cls_rx}\s*&&", params):
            is_move_ctor = True
        elif re.search(rf"\b{cls_rx}\s*&", params):
            is_copy_ctor = True
    elif name == "operator=":
        if re.search(rf"\b{cls_rx}\s*&&", params):
            is_move_assign = True
        elif re.search(rf"\b{cls_rx}\b", params):
            is_copy_assign = True

    return AstMethodDecl(
        name=name,
        line=line,
        signature_text=sig_clean[:180],
        return_type=before,
        is_virtual=is_virtual,
        is_pure_virtual=is_pure_virtual,
        is_override=is_override,
        is_final=is_final,
        is_destructor=is_dtor,
        is_constructor=is_ctor,
        is_explicit=is_explicit,
        is_copy_ctor=is_copy_ctor,
        is_copy_assign=is_copy_assign,
        is_move_ctor=is_move_ctor,
        is_move_assign=is_move_assign,
        is_deleted=is_deleted,
        is_defaulted=is_defaulted,
        is_static=is_static,
        has_body=has_body,
        param_count=p_total,
        required_param_count=p_req,
    )


def _extract_class(
    src: bytes,
    node: Any,
    packs: list[tuple[int, str, str]],
    *,
    is_template: bool = False,
) -> AstClassDecl | None:
    # Must have a body (`field_declaration_list`), skip forward declarations `class Foo;`
    body_node = None
    name = ""
    base_classes: list[str] = []
    export_spec = ""

    for child in node.children:
        ctype = child.type
        if ctype == "field_declaration_list":
            body_node = child
        elif ctype == "type_identifier" and not name:
            name = _node_text(src, child).strip()
        elif ctype == "ms_declspec_modifier":
            txt = _node_text(src, child)
            if "dllexport" in txt.lower():
                export_spec = txt.strip()
        elif ctype == "base_class_clause":
            raw_base = _node_text(src, child)
            # Strip leading ':', access specifiers, virtual
            cleaned = re.sub(r"^\s*:\s*", "", raw_base)
            for part in cleaned.split(","):
                b_tok = re.sub(r"\b(?:public|protected|private|virtual)\b", "", part).strip()
                b_tok = b_tok.split("<", 1)[0].strip()
                if b_tok:
                    base_classes.append(b_tok)

    if body_node is None or not name:
        return None

    full_head = _node_text(src, node).split("{", 1)[0]
    if not export_spec:
        m_exp = _EXPORT_MACRO_RE.search(full_head)
        if m_exp:
            export_spec = m_exp.group(0)

    kind = "struct" if node.type == "struct_specifier" else "class"
    line = node.start_point[0] + 1
    end_line = node.end_point[0] + 1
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
        base_classes=base_classes,
        is_template=is_template,
    )

    for member in body_node.children:
        mtype = member.type
        if mtype == "function_definition":
            meth = _classify_method(name, _node_text(src, member), member.start_point[0] + 1, has_body=True)
            if meth is not None:
                cls.methods.append(meth)
        elif mtype == "template_declaration":
            # Skip template member functions for special-member rules, keep visibility clean
            continue
        elif mtype in ("field_declaration", "declaration"):
            mtxt = _node_text(src, member).strip()
            # Distinguish method declaration vs member variable
            if "(" in mtxt and not re.search(r"\(\s*\*\s*[A-Za-z_]", mtxt):
                meth = _classify_method(name, mtxt, member.start_point[0] + 1, has_body=False)
                if meth is not None:
                    cls.methods.append(meth)
            else:
                # Field variable declaration
                is_static = bool(re.search(r"\bstatic\b", mtxt))
                clean_decl = re.sub(r"=[^;]+", "", mtxt).rstrip(";").strip()
                m_var = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?$", clean_decl)
                if m_var:
                    fname = m_var.group(1)
                    ftype = clean_decl[: m_var.start()].strip()
                    if ftype:
                        cls.fields.append(
                            AstFieldDecl(
                                name=fname,
                                type_text=ftype[:120],
                                line=member.start_point[0] + 1,
                                is_static=is_static,
                                is_pointer=("*" in ftype),
                                is_stl_type=bool(_STL_TYPE_RE.search(ftype)),
                                is_pointer_sized_abi_type=bool(_PTR_SIZED_ABI_RE.search(ftype)),
                            )
                        )
    return cls


def _extract_free_function(
    src: bytes,
    node: Any,
    *,
    has_body: bool,
    is_extern_c: bool = False,
    is_template: bool = False,
) -> AstFunctionDecl | None:
    txt = _node_text(src, node)
    sig = txt.split("{", 1)[0].strip() if has_body else txt.rstrip(";").strip()
    sig_clean = " ".join(sig.split())
    if not sig_clean:
        return None
    # Skip out-of-line class method definitions (`Foo::bar(...)`), but keep free functions returning `std::...`
    if re.search(r"::[ \t]*~?[A-Za-z_][A-Za-z0-9_]*[ \t]*\(", sig_clean):
        return None
    m_fn = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(\([^)]*\))", sig_clean)
    if not m_fn:
        return None
    name = m_fn.group(1)
    if name in ("if", "for", "while", "switch", "return", "catch", "sizeof", "alignof"):
        return None
    before = sig_clean[: m_fn.start()].strip()
    params = m_fn.group(2)
    return AstFunctionDecl(
        name=name,
        line=node.start_point[0] + 1,
        return_type=before,
        params_text=params,
        is_inline=bool(re.search(r"\b(?:inline|__inline|__forceinline)\b", before)),
        is_static=bool(re.search(r"\bstatic\b", before)),
        is_constexpr=bool(re.search(r"\b(?:constexpr|consteval)\b", before)),
        is_template=is_template,
        has_body=has_body,
        is_extern_c=is_extern_c,
        is_exported=bool(_EXPORT_MACRO_RE.search(before)),
    )


_TS_DECISION_NODE_TYPES = frozenset(
    {
        "if_statement",
        "for_statement",
        "for_range_loop",
        "while_statement",
        "do_statement",
        "catch_clause",
        "conditional_expression",
    }
)
_TS_NESTING_NODE_TYPES = frozenset(
    {
        "if_statement",
        "for_statement",
        "for_range_loop",
        "while_statement",
        "do_statement",
        "switch_statement",
        "try_statement",
    }
)


def _extract_ts_function_metrics(src: bytes, fn_node: Any, *, owner_class: str = "") -> AstFunctionMetrics | None:
    """Compute McCabe cyclomatic complexity, max control nesting depth, and line span for a tree-sitter function_definition."""
    body_node = None
    for ch in fn_node.children:
        if ch.type == "compound_statement":
            body_node = ch
            break
    if body_node is None:
        return None

    full_txt = _node_text(src, fn_node)
    sig = " ".join(full_txt.split("{", 1)[0].split())
    m_name = re.search(r"([A-Za-z_][A-Za-z0-9_:~]*|operator\s*[^\s(]+)\s*\(", sig)
    if not m_name:
        return None
    raw_name = re.sub(r"\s+", "", m_name.group(1))
    qual_name = f"{owner_class}::{raw_name}" if (owner_class and "::" not in raw_name) else raw_name

    decisions = 0
    max_depth = 0

    def _walk_body(n: Any, depth: int) -> None:
        nonlocal decisions, max_depth
        nt = n.type
        next_depth = depth
        if nt in _TS_DECISION_NODE_TYPES:
            decisions += 1
        elif nt == "case_statement":
            head = _node_text(src, n).lstrip()
            if head.startswith("case"):
                decisions += 1
        elif nt == "binary_expression":
            for ch in n.children:
                if ch.type in ("&&", "||"):
                    decisions += 1
                    break

        if nt in _TS_NESTING_NODE_TYPES:
            # Don't add extra nesting level for `else if` chains
            is_else_if = nt == "if_statement" and n.parent is not None and n.parent.type == "else_clause"
            if not is_else_if:
                next_depth = depth + 1
                if next_depth > max_depth:
                    max_depth = next_depth

        for ch in n.children:
            _walk_body(ch, next_depth)

    _walk_body(body_node, 0)

    line_start = fn_node.start_point[0] + 1
    line_end = fn_node.end_point[0] + 1
    body_txt = _node_text(src, body_node)
    return AstFunctionMetrics(
        name=qual_name,
        line_start=line_start,
        line_end=line_end,
        line_count=max(1, line_end - line_start + 1),
        cyclomatic_complexity=1 + decisions,
        max_nesting_depth=max_depth,
        body_text=body_txt[:16000],
    )


def parse_with_tree_sitter(source_text: str, language: str, file_path: str) -> AstFileModel:
    """Parse C or C++ source/header using offline `tree-sitter` and return normalized `AstFileModel`."""
    lang = "c" if language == "c" else "cpp"
    parser = _get_parser(lang)
    src = source_text.encode("utf-8", errors="replace")
    tree = parser.parse(src)
    packs = _extract_pragma_packs(source_text)

    model = AstFileModel(
        file_path=file_path,
        language=lang,
        engine="tree-sitter",
        pragma_packs=packs,
    )

    def _walk(node: Any, *, in_extern_c: bool = False, in_template: bool = False, depth: int = 0) -> None:
        if depth > 48:
            return
        ntype = node.type
        if ntype in ("ERROR", "MISSING"):
            model.parse_errors += 1

        if ntype == "linkage_specification":
            head = _node_text(src, node).split("{", 1)[0]
            is_c_link = '"C"' in head or '"c"' in head
            for ch in node.children:
                _walk(ch, in_extern_c=in_extern_c or is_c_link, in_template=in_template, depth=depth + 1)
            return

        if ntype == "template_declaration":
            for ch in node.children:
                _walk(ch, in_extern_c=in_extern_c, in_template=True, depth=depth + 1)
            return

        if ntype in ("class_specifier", "struct_specifier"):
            cls = _extract_class(src, node, packs, is_template=in_template)
            if cls is not None:
                model.classes.append(cls)
                # Also collect complexity metrics for inline class methods with bodies
                for ch in node.children:
                    if ch.type == "field_declaration_list":
                        for member in ch.children:
                            if member.type == "function_definition":
                                fm = _extract_ts_function_metrics(src, member, owner_class=cls.name)
                                if fm is not None:
                                    model.function_metrics.append(fm)
            return

        if ntype == "function_definition":
            fn = _extract_free_function(src, node, has_body=True, is_extern_c=in_extern_c, is_template=in_template)
            if fn is not None:
                model.free_functions.append(fn)
            fm = _extract_ts_function_metrics(src, node)
            if fm is not None:
                model.function_metrics.append(fm)
            return

        if ntype == "declaration" and in_extern_c:
            txt = _node_text(src, node)
            if "(" in txt:
                fn = _extract_free_function(src, node, has_body=False, is_extern_c=True, is_template=in_template)
                if fn is not None:
                    model.free_functions.append(fn)
            return

        for ch in node.children:
            _walk(ch, in_extern_c=in_extern_c, in_template=in_template, depth=depth + 1)

    _walk(tree.root_node)
    return model
