"""Dedicated C++ language static analysis module (multi-standard C++98..C++23 upgrade & modernization)."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import scan_c_family_workspace
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.languages.common.standards import (
    compute_upgrade_hops,
    get_standard_order,
    normalize_standard,
)
from hermitcore.models.audit import ComponentSection
from hermitcore.rules import RuleDefinition

CPP_ANALYTICAL_LIMITATION = (
    "Lexical and structural C++ analysis only: does not run full preprocessing, template instantiation, "
    "overload resolution, or semantic AST/data-flow analysis."
)

CPP_LANGUAGE_CATEGORIES = frozenset({"cpp_compatibility", "modernization_candidate"})

CPP_EVOLUTION_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="CPP17-TRIGRAPHS",
        title="Removed C++17 Trigraph Sequence",
        description="Trigraph sequences (??=, ??/, ??', ??(, ??), ??!, ??<, ??>, ??-) were removed in C++17.",
        category="cpp_compatibility",
        default_severity="Medium",
        default_confidence="Medium",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_raw",
        pattern=r"\?\?[=/'()!<>-]",
        message="Trigraph sequence detected (removed in C++17).",
        investigation_guidance="Replace trigraphs with standard characters or escape '?' inside string literals ('\\?\\?').",
        false_positives="Literal strings intentionally containing '??!' or '??-' (which change meaning when trigraphs are removed).",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP17-UNCAUGHT-EXCEPTION",
        title="Deprecated/Removed std::uncaught_exception() (C++17 -> C++20)",
        description="std::uncaught_exception() was deprecated in C++17 and removed in C++20 in favor of std::uncaught_exceptions().",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?uncaught_exception\s*\(",
        message="std::uncaught_exception() is deprecated in C++17 and removed in C++20.",
        investigation_guidance="Replace with std::uncaught_exceptions() > 0 (or compare entry/exit counts in RAII scope guards).",
        false_positives="Custom member function named uncaught_exception.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-RESULT-OF",
        title="Removed std::result_of / result_of_t (C++20)",
        description="std::result_of and std::result_of_t were deprecated in C++17 and removed in C++20.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?result_of(?:_t)?\s*<",
        message="std::result_of / result_of_t is removed in C++20.",
        investigation_guidance="Migrate std::result_of<F(Args...)>::type to std::invoke_result<F, Args...>::type (or std::invoke_result_t<F, Args...> in C++17+).",
        false_positives="Custom non-std trait template named result_of.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-REMOVED-MEMORY-TRAITS",
        title="Removed C++20 Memory/Type-Trait Utilities (raw_storage_iterator / temporary_buffer / is_literal_type)",
        description="std::raw_storage_iterator, std::get_temporary_buffer, std::return_temporary_buffer, and std::is_literal_type were removed in C++20.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?(?:raw_storage_iterator|get_temporary_buffer|return_temporary_buffer|is_literal_type(?:_v)?)\b",
        message="C++17-deprecated memory/trait utility removed in C++20 detected.",
        investigation_guidance="Replace raw_storage_iterator with std::uninitialized_copy/construct_at, temporary buffers with std::vector/unique_ptr, and is_literal_type with constexpr concepts/constraints.",
        false_positives="User-defined symbols with identical names outside namespace std.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-U8-STRING-LITERAL",
        title="Breaking C++20 u8\"...\" Literal Type Change (const char[] -> const char8_t[])",
        description="In C++20, UTF-8 string/char literals (u8\"...\" / u8'x') changed type from char to char8_t, breaking implicit conversion to const char* and std::string.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_raw",
        pattern=r'(?<![\w])u8(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')',
        message="u8 string/char literal changes type to char8_t in C++20, breaking const char* / std::string assignments.",
        investigation_guidance="Audit u8 literal call sites: either adopt char8_t/std::u8string, use explicit conversion helpers, or evaluate transitional /Zc:char8_t- (-fno-char8_t).",
        false_positives="Code already updated to consume const char8_t* / std::u8string.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-IMPLICIT-THIS-CAPTURE",
        title="Deprecated C++20 Implicit Capture of 'this' via [=] Lambda",
        description="Implicitly capturing 'this' via [=] in a lambda is deprecated in C++20 (warning C5233 / -Wdeprecated-this-capture).",
        category="cpp_compatibility",
        default_severity="Medium",
        default_confidence="Medium",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\[\s*=\s*\]\s*(?:\([^)]*\))?\s*(?:mutable\s*)?(?:->\s*[^{]+)?\{[^{}]{0,400}\bthis\b",
        message="Lambda with [=] capture references 'this' implicitly (deprecated in C++20).",
        investigation_guidance="Change [=] to [=, this] (or [=, *this] when value copy of enclosing object is desired).",
        false_positives="Nested lambda or comment-stripped span matching an unrelated 'this' in a long block.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-NEW-KEYWORDS",
        title="Identifier Colliding with C++20 Reserved Keywords (concept/requires/co_await/char8_t/consteval/constinit)",
        description="Identifiers named concept, requires, co_await, co_return, co_yield, consteval, constinit, or char8_t become hard syntax errors in C++20.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="Medium",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:int|bool|void|double|float|char|long|short|auto|struct|class|enum|typedef|using)\s+(?:concept|requires|co_await|co_return|co_yield|consteval|constinit|char8_t)\b",
        message="Declaration uses an identifier that became a reserved keyword in C++20.",
        investigation_guidance="Rename the colliding variable, type, or function identifier before enabling C++20.",
        false_positives="C++20 template/concept code if source_standard is already C++20+.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP23-CODECVT-WSTRING-CONVERT",
        title="Deprecated/Removed <codecvt> and std::wstring_convert (C++17 -> C++23/26)",
        description="<codecvt>, std::codecvt_utf8/16, std::wstring_convert, and std::wbuffer_convert were deprecated in C++17 and removed in C++26 (hard warnings/errors in modern C++23 toolchains).",
        category="cpp_compatibility",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?(?:codecvt_utf8(?:_utf16)?|codecvt_utf16|wstring_convert|wbuffer_convert)\b",
        message="Deprecated <codecvt> / std::wstring_convert usage detected.",
        investigation_guidance="Replace with explicit UTF-8/UTF-16 conversion helpers (e.g. Win32 MultiByteToWideChar/WideCharToMultiByte, ICU, or vetted pure C++ UTF codec).",
        false_positives="Temporary compatibility macro _SILENCE_CXX17_CODECVT_HEADER_DEPRECATION_WARNING.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP23-ALIGNED-STORAGE",
        title="Deprecated std::aligned_storage / std::aligned_union (C++23)",
        description="std::aligned_storage and std::aligned_union were deprecated in C++23 due to subtle UB/aliasing pitfalls.",
        category="cpp_compatibility",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?(?:aligned_storage(?:_t)?|aligned_union(?:_t)?)\s*<",
        message="std::aligned_storage / std::aligned_union is deprecated in C++23.",
        investigation_guidance="Replace with `alignas(T) std::byte storage[sizeof(T)];` (or `alignas(Ts...) std::byte storage[std::max({sizeof(Ts)...})];`).",
        false_positives="Custom template named aligned_storage outside std.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP23-GARBAGE-COLLECTION-ABI",
        title="Removed C++23 Garbage Collection Support ABI",
        description="std::declare_reachable, undeclare_reachable, declare_no_pointers, undeclare_no_pointers, and get_pointer_safety were removed in C++23.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?(?:un)?declare_(?:reachable|no_pointers)\s*\(|\b(?:std\s*::\s*)?get_pointer_safety\s*\(",
        message="C++11 garbage collection ABI removed in C++23 detected.",
        investigation_guidance="Remove calls to the removed C++11 GC support functions (they were no-ops on mainstream compilers).",
        false_positives="Custom user-defined functions with identical names.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP-USING-NAMESPACE-HEADER",
        title="Global 'using namespace' Directive Inside Header File (ISO C++ Core Guidelines SF.7)",
        description="A `using namespace` directive at global scope in a header pollutes every including translation unit, frequently causing ambiguous symbol collisions (e.g. `std::byte`, `std::span`, `std::size`) when upgrading to C++17/C++20/C++23.",
        category="cpp_compatibility",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"^[ \t]*using\s+namespace\s+[A-Za-z_][A-Za-z0-9_:]*\s*;",
        message="Global `using namespace` directive inside header file risks C++17/20/23 name collisions (e.g. std::byte).",
        investigation_guidance="Remove `using namespace` from header files and qualify types explicitly (`std::string`, `std::vector`) per ISO C++ Core Guidelines SF.7.",
        false_positives="Scoped `using namespace` inside an inline function body (indented).",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP-THROW-IN-DESTRUCTOR",
        title="Potentially Throwing Destructor (Implicitly noexcept Since ISO C++11)",
        description="Since C++11, destructors are implicitly `noexcept(true)`. Executing `throw` inside a destructor invokes `std::terminate()` immediately, breaking legacy C++98 code that relied on throwing destructors.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="Medium",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"~\s*[A-Za-z_]\w*\s*\(\s*\)\s*\{[^{}]{0,400}\bthrow\b",
        message="Destructor body contains a `throw` expression (triggers `std::terminate()` in C++11+).",
        investigation_guidance="Move fallible teardown into an explicit `close()`/`flush()` method and log/swallow errors inside the destructor.",
        false_positives="Throw caught internally by a local try/catch block inside the destructor.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP11-STRING-LITERAL-TO-CHAR-PTR",
        title="Deprecated/Invalid String Literal Conversion to Non-Const char* (C++11 / /permissive-)",
        description="Implicit conversion from string literal (`const char[N]`) to non-const `char*` was removed in C++11 and fails under `/permissive-` and GCC/Clang.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_raw",
        pattern=r'^[ \t]*(?:static[ \t]+)?char[ \t]*\*[ \t]*[A-Za-z_]\w*[ \t]*=[ \t]*"',
        message="String literal assigned to non-const `char*` (ill-formed since C++11 and under MSVC `/permissive-`).",
        investigation_guidance="Change declaration to `const char*` or `std::string_view` (C++17+).",
        false_positives="Rare macro definitions that expand before `char*`.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP14-DEPRECATED-C-HEADERS",
        title="Removed C++20 Compatibility Headers (<ccomplex>, <cstdalign>, <cstdbool>, <ctgmath>, <ciso646>)",
        description="These compatibility C headers were deprecated in C++17 and removed in C++20.",
        category="cpp_compatibility",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_raw",
        pattern=r"^[ \t]*#[ \t]*include[ \t]*<(?:ccomplex|cstdalign|cstdbool|ctgmath|ciso646)>",
        message="Header deprecated in C++17 and removed in C++20 detected.",
        investigation_guidance="Remove `<cstdbool>`/`<ciso646>`/`<cstdalign>` (native in C++) and replace `<ccomplex>`/`<ctgmath>` with `<complex>`/`<cmath>`.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP17-BOOL-INCREMENT",
        title="Removed Increment Operator (++) on bool Variable (C++17)",
        description="Applying `++` to a `bool` operand was deprecated in C++98 and removed in C++17 (hard compile error).",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\bbool[ \t]+([A-Za-z_]\w*)(?:[ \t]*=[^;\n]+)?;\s*(?:\+\+[ \t]*\1|\1[ \t]*\+\+)",
        message="Increment (`++`) on a `bool` variable is ill-formed in C++17 and later.",
        investigation_guidance="Replace `b++` / `++b` with explicit `b = true;`.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP17-STD-ITERATOR-BASE",
        title="Deprecated Inheritance from std::iterator<...> (C++17)",
        description="Inheriting from `std::iterator` was deprecated in C++17 and triggers warnings/errors in modern STL headers.",
        category="cpp_compatibility",
        default_severity="Low",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r":\s*(?:public\s+)?std\s*::\s*iterator\s*<",
        message="Class inherits from deprecated `std::iterator<...>` base template (C++17).",
        investigation_guidance="Remove base class and declare the 5 member typedefs (`iterator_category`, `value_type`, `difference_type`, `pointer`, `reference`) directly.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-ALLOCATOR-REMOVED",
        title="Removed std::allocator<T> Legacy Members (C++20)",
        description="Legacy `std::allocator<T>` members (`construct`, `destroy`, `address`, `max_size`, `rebind`, `pointer`, `reference`) were removed in C++20.",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\bstd\s*::\s*allocator\s*<[^>\n]{1,80}>\s*::\s*(?:pointer|const_pointer|reference|const_reference|rebind|address|construct|destroy|max_size)\b",
        message="Removed C++20 `std::allocator<T>` member accessed directly.",
        investigation_guidance="Migrate to `std::allocator_traits<Alloc>::...` (e.g. `rebind_alloc`, `construct`, `destroy`, `max_size`).",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-VOLATILE-DEPRECATED",
        title="Deprecated Compound/Increment Operation on volatile Object (C++20)",
        description="Compound assignment (`+=`, `|=`, etc.) and `++`/`--` on `volatile` variables were deprecated in C++20 (P1152R4).",
        category="cpp_compatibility",
        default_severity="Medium",
        default_confidence="Medium",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\bvolatile\s+(?:unsigned\s+|signed\s+)?(?:int|long|short|char|bool|size_t|uint\d+_t|int\d+_t)\s+([A-Za-z_]\w*)[^;\n]*;[\s\S]{0,120}?(?:\+\+[ \t]*\1|\1[ \t]*\+\+|--[ \t]*\1|\1[ \t]*--|\b\1[ \t]*(?:\+=|-=|\|=|&=|\^=))",
        message="Deprecated C++20 compound/increment operation on a `volatile` scalar.",
        investigation_guidance="Use `std::atomic<T>` for thread synchronization, or explicit `v = v + 1;` for hardware MMIO registers.",
        false_positives="Shadowed local identifier with the same name within 120 characters.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-IS-POD-REMOVED",
        title="Deprecated std::is_pod / std::is_pod_v Type Trait (C++20)",
        description="`std::is_pod` and `std::is_pod_v` were deprecated in C++20 in favor of `std::is_trivial` and `std::is_standard_layout`.",
        category="cpp_compatibility",
        default_severity="Low",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\bstd\s*::\s*is_pod(?:_v)?\s*<",
        message="`std::is_pod` / `std::is_pod_v` is deprecated in C++20.",
        investigation_guidance="Replace with `std::is_trivial_v<T> && std::is_standard_layout_v<T>` (or only the specific trait actually required).",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP20-U8PATH-DEPRECATED",
        title="Deprecated std::filesystem::u8path (C++20)",
        description="`std::filesystem::u8path` was deprecated in C++20 in favor of constructing `std::filesystem::path` from `std::u8string_view`.",
        category="cpp_compatibility",
        default_severity="Low",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?(?:filesystem|fs)\s*::\s*u8path\s*\(",
        message="`std::filesystem::u8path` is deprecated in C++20.",
        investigation_guidance="Replace with `std::filesystem::path(std::u8string_view(...))` or an explicit UTF-8 path helper.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="CPP-MEMSET-ON-OBJECT",
        title="Raw memset/memcpy/ZeroMemory on C++ Object 'this' (CERT OOP57-CPP)",
        description="Calling `memset(this, ...)` or `ZeroMemory(this, ...)` corrupts vtable pointers and non-trivial C++ members (Undefined Behavior).",
        category="cpp_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"),
        detection_method="regex_code",
        pattern=r"\b(?:std\s*::\s*)?(?:memset|memcpy|memmove|ZeroMemory|SecureZeroMemory)\s*\(\s*this\b",
        message="Raw memory overwrite (`memset`/`ZeroMemory`) applied directly to C++ object `this`.",
        investigation_guidance="Replace with member initializer list or in-class default member initializers (`int count_ = 0;`).",
        false_positives="Strictly trivially-copyable C-style POD structs verified with `static_assert(std::is_trivially_copyable_v<T>)`.",
        validation_status="validated",
    ),
)


def load_cpp_knowledge() -> dict[str, Any]:
    """Load offline C++ multi-standard compatibility knowledge bundled with this language module."""
    pkg = resources.files("hermitcore.languages.cpp")
    raw = json.loads((pkg / "knowledge.json").read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


class CppLanguageModule:
    """Language module dedicated strictly to C++ translation units and C++ / shared headers.

    Supports configurable multi-standard upgrade paths (C++98 -> C++11/14/17/20/23) via
    `config.migration` (`source_standard` / `target_standard` / `mode`) and `[languages.cpp]`.
    """

    component_id = "language.cpp"
    language_id = "cpp"
    display_name = "Linguagem C++"

    def get_rules(self) -> list[RuleDefinition]:
        return list(CPP_EVOLUTION_RULES)

    def _effective_standards(self, context: AnalysisContext) -> tuple[str, str, int, int, str]:
        mig = context.migration_profile
        lang_cfg = context.language_settings("cpp")
        raw_src = str(lang_cfg.get("source_standard") or mig.source_standard or "auto")
        raw_tgt = str(lang_cfg.get("target_standard") or mig.target_standard or "c++23")

        src_spec = normalize_standard("cpp", raw_src)
        tgt_spec = normalize_standard("cpp", raw_tgt)
        # If target_standard refers to another language (e.g. ada2022), default C++ checks to c++23
        if tgt_spec is None:
            tgt_spec = normalize_standard("cpp", "c++23")
        assert tgt_spec is not None

        src_canon = src_spec.canonical if src_spec else "auto"
        src_order = src_spec.order if src_spec else 1998
        mode = mig.effective_mode_for("cpp")
        return src_canon, tgt_spec.canonical, src_order, tgt_spec.order, mode

    def _select_cpp_rules(
        self,
        context: AnalysisContext,
        kb: dict[str, Any],
        src_order: int,
        tgt_order: int,
    ) -> list[RuleDefinition]:
        rule_meta: dict[str, dict[str, Any]] = kb.get("rule_standard_metadata", {})
        all_rules: dict[str, RuleDefinition] = {}
        for r in context.catalog.rules.values():
            if r.category in CPP_LANGUAGE_CATEGORIES and r.detection_method in ("regex_code", "regex_raw"):
                all_rules[r.rule_id] = r
        for r in CPP_EVOLUTION_RULES:
            all_rules[r.rule_id] = r

        selected: list[RuleDefinition] = []
        for r in all_rules.values():
            meta = rule_meta.get(r.rule_id)
            if meta:
                breaking_in = str(meta.get("breaking_in", ""))
                break_ord = get_standard_order("cpp", breaking_in, default_order=0)
                if break_ord and tgt_order < break_ord:
                    # Target standard does not reach the breaking version for this rule
                    continue
                if r.rule_id == "CPP20-NEW-KEYWORDS" and src_order >= 2020:
                    # Source is already C++20+; keywords are valid syntax, not collisions
                    continue
            selected.append(r)
        return selected

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        artifacts = scan_c_family_workspace(context, consolidator)
        kb = load_cpp_knowledge()

        cpp_files = [
            df
            for df in artifacts.scanned_files
            if df.detected_language in ("cpp", "c_and_cpp", "ambiguous_c_or_cpp")
        ]
        cpp_sources = [df for df in cpp_files if df.category == "cpp_source"]
        cpp_headers = [df for df in cpp_files if df.category == "cpp_header" and df.detected_language == "cpp"]
        shared_headers = [df for df in cpp_files if df.detected_language == "c_and_cpp"]
        ambiguous_headers = [df for df in cpp_files if df.detected_language == "ambiguous_c_or_cpp"]

        src_canon, tgt_canon, src_order, tgt_order, mode = self._effective_standards(context)
        hops = compute_upgrade_hops("cpp", None if src_canon == "auto" else src_canon, tgt_canon)

        if not cpp_files:
            consolidator.add_section(
                ComponentSection(
                    component_id=self.component_id,
                    dimension="language",
                    display_name=self.display_name,
                    summary="Nenhum arquivo-fonte ou header C++ foi detectado neste workspace.",
                    detected=False,
                    metrics={
                        "cpp_source_files": 0,
                        "cpp_headers": 0,
                        "shared_c_cpp_headers": 0,
                        "ambiguous_headers": 0,
                        "target_standard": tgt_canon,
                    },
                    limitations=[CPP_ANALYTICAL_LIMITATION],
                )
            )
            return

        cpp_rules = self._select_cpp_rules(context, kb, src_order, tgt_order)
        findings_count = evaluate_lexical_rules(
            files=cpp_files,
            rules=cpp_rules,
            artifacts=artifacts,
            context=context,
            consolidator=consolidator,
            origin_component=self.component_id,
            origin_dimension="language",
            limitations_note=CPP_ANALYTICAL_LIMITATION,
        )
        new_findings = consolidator.findings_for_component(self.component_id)

        # Build incremental upgrade hop table
        rule_meta: dict[str, dict[str, Any]] = kb.get("rule_standard_metadata", {})
        switches: dict[str, dict[str, str]] = kb.get("compiler_switches", {})
        hop_counts: dict[str, int] = {}
        hop_rules: dict[str, set[str]] = {}
        proj_findings_count: dict[str, int] = {}
        proj_top_sev: dict[str, str] = {}
        sev_rank = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}

        for f in new_findings:
            b_std = str(rule_meta.get(f.rule_id, {}).get("breaking_in", "")) or "general"
            hop_counts[b_std] = hop_counts.get(b_std, 0) + 1
            hop_rules.setdefault(b_std, set()).add(f.rule_id)
            for pid in f.affected_project_ids:
                proj_findings_count[pid] = proj_findings_count.get(pid, 0) + 1
                prev = proj_top_sev.get(pid, "Informational")
                if sev_rank.get(f.severity, 0) > sev_rank.get(prev, 0):
                    proj_top_sev[pid] = f.severity

        hop_rows: list[list[str]] = []
        for h in hops:
            if h.order <= 2003:
                continue
            sw = switches.get(h.canonical, {})
            sw_txt = f"{sw.get('msvc', '-')} | {sw.get('gcc_clang', '-')}" if sw else "-"
            cnt = hop_counts.get(h.canonical, 0)
            rlist = ", ".join(sorted(hop_rules.get(h.canonical, set()))[:5]) or "Nenhum bloqueador lexical detectado"
            hop_rows.append([h.display, str(cnt), rlist, sw_txt])

        # Per-project standard readiness table
        proj_rows: list[list[str]] = []
        for p in sorted(context.result.projects, key=lambda x: x.name.lower()):
            if not any(
                fe.resolved_path and fe.resolved_path in artifacts.sanitized_code_by_file
                for fe in (*p.source_files, *p.header_files)
            ):
                continue
            decl = sorted({cd.language_standard for cd in p.configurations.values() if cd.language_standard})
            decl_str = ", ".join(decl) if decl else (src_canon if src_canon != "auto" else "não declarado")
            fcnt = proj_findings_count.get(p.id, 0)
            top_s = proj_top_sev.get(p.id, "OK") if fcnt else "OK"
            # Determine next recommended hop from declared standard
            p_src_spec = normalize_standard("cpp", decl[0]) if decl else normalize_standard("cpp", src_canon)
            p_hops = compute_upgrade_hops("cpp", p_src_spec.canonical if p_src_spec else None, tgt_canon)
            next_hop = p_hops[1].display if len(p_hops) > 1 else p_hops[0].display if p_hops else tgt_canon.upper()
            proj_rows.append([p.name, decl_str, tgt_canon.upper(), str(fcnt), top_s, next_hop])

        tables: list[dict[str, Any]] = []
        if hop_rows:
            tables.append(
                {
                    "title": f"Matriz de Upgrade Incremental C++ ({src_canon} -> {tgt_canon})",
                    "headers": ["Etapa Alvo", "Findings Bloqueantes", "Regras Acionadas", "Flags de Compilador (MSVC | GCC/Clang)"],
                    "rows": hop_rows,
                }
            )
        if proj_rows:
            tables.append(
                {
                    "title": "Prontidão por Projeto para Evolução do Padrão C++",
                    "headers": ["Projeto", "Padrão Declarado", "Alvo", "Findings C++", "Severidade Máx.", "Próximo Salto Recomendado"],
                    "rows": proj_rows[:40],
                }
            )

        # Collect language standards declared across projects
        declared_stds = sorted(
            {
                cd.language_standard
                for p in context.result.projects
                for cd in p.configurations.values()
                if cd.language_standard
            }
        )
        hop_arrow = " -> ".join(h.display for h in hops) if hops else f"{src_canon} -> {tgt_canon}"

        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="language",
                display_name=self.display_name,
                summary=(
                    f"Analisados {len(cpp_sources)} arquivo(s)-fonte C++, {len(cpp_headers)} header(s) C++, "
                    f"{len(shared_headers)} header(s) compartilhados C/C++ e {len(ambiguous_headers)} header(s) `.h` "
                    f"ambíguos (trilha alvo: `{src_canon}` -> `{tgt_canon}`, modo `{mode}`); "
                    f"{findings_count} finding(s) de compatibilidade/modernização C++."
                ),
                detected=True,
                metrics={
                    "cpp_source_files": len(cpp_sources),
                    "cpp_headers": len(cpp_headers),
                    "shared_c_cpp_headers": len(shared_headers),
                    "ambiguous_headers": len(ambiguous_headers),
                    "include_cycles": len(context.result.include_cycles),
                    "findings_emitted": findings_count,
                    "source_standard": src_canon,
                    "target_standard": tgt_canon,
                    "rules_evaluated": len(cpp_rules),
                },
                tables=tables,
                observed_facts=[
                    f"Perfil de evolução C++ avaliado: {hop_arrow} ({len(cpp_rules)} regras compatíveis com o alvo `{tgt_canon}`).",
                    f"Padrões C++ declarados nas configurações de projeto: {', '.join(declared_stds) or 'não especificado (padrão legado)'}.",
                    f"Diretivas `#include` resolvidas: {context.result.coverage.includes_resolved} | não resolvidas: {context.result.coverage.includes_unresolved}.",
                    f"Ciclos de `#include` detectados: {len(context.result.include_cycles)}.",
                ],
                inferences=(
                    [
                        f"{len(ambiguous_headers)} header(s) `.h` sem contexto conclusivo foram avaliados conservadoramente como candidatos C++ com incerteza registrada."
                    ]
                    if ambiguous_headers
                    else []
                ),
                recommendations=[
                    f"Executar a evolução do padrão em saltos incrementais ({hop_arrow}), zerando os findings bloqueantes de cada etapa antes de avançar a flag do compilador.",
                    "Para saltos rumo a C++17: eliminar `std::auto_ptr`, adaptadores funcionais (`bind1st`/`unary_function`), `random_shuffle`, `register`, `throw(...)` e trigraphs.",
                    "Para saltos rumo a C++20/C++23: migrar `std::result_of` -> `std::invoke_result`, revisar literais `u8\"...\"` (`char8_t`), explicitar `[=, this]` e substituir `<codecvt>` / `std::aligned_storage`.",
                ],
                limitations=[
                    CPP_ANALYTICAL_LIMITATION,
                    "A seleção de regras por padrão alvo filtra construções conhecidas por versão ISO, mas comportamentos dependentes de templates/ADL/ABI da STL exigem compilação real no compilador alvo.",
                ],
                undetermined_items=[
                    f"{df.relative_path}: {df.language_uncertainty}" for df in ambiguous_headers[:20]
                ],
                raw_data={
                    "source_standard": src_canon,
                    "target_standard": tgt_canon,
                    "upgrade_hops": [h.canonical for h in hops],
                    "hop_blocking_counts": hop_counts,
                },
            )
        )
