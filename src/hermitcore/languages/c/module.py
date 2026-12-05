"""Dedicated C language static analysis module (ISO C89/C99/C11/C17/C23 — distinct from C++)."""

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

C_ANALYTICAL_LIMITATION = (
    "Lexical and structural C analysis only: does not execute a full C preprocessor, "
    "macro expansion, or semantic AST/type-checker."
)

C_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="C-REMOVED-GETS",
        title="Removed C Standard Function gets() in C Code (ISO C11)",
        description="gets() was removed in ISO/IEC 9899:2011 (C11) due to unbounded buffer overflow vulnerability.",
        category="c_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"(?<![.\w>])gets\s*\(",
        message="gets() was removed in ISO C11 and modern CRT headers.",
        investigation_guidance="Replace gets() with fgets() or gets_s() with explicit buffer length.",
        false_positives="Custom function pointer field named gets accessed via macro.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-UNBOUNDED-STRING-IO",
        title="Unbounded Legacy C String/Format Function (strcpy/strcat/sprintf)",
        description="Unbounded C string copy/concat/format calls carry buffer-overflow (CERT STR31-C) and C4996 deprecation risks in modern C toolchains.",
        category="c_modernization",
        default_severity="Low",
        default_confidence="Medium",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"(?<![.\w>])(?:strcpy|strcat|sprintf|vsprintf)\s*\(",
        message="Unbounded legacy C string function detected; candidate for bounded ISO C alternatives (snprintf/strncpy/strcpy_s).",
        investigation_guidance="Review buffer bounds and prefer ISO C99 snprintf or safe bounded copy helpers incrementally.",
        false_positives="Call sites where buffer capacity is statically proven before calling strcpy/sprintf.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-SCANF-UNBOUNDED",
        title="Unbounded %s Format Specifier in scanf/sscanf/fscanf (CERT STR31-C)",
        description="Using `%s` without a maximum field width in scanf-family functions permits unbounded stack/heap buffer writes.",
        category="c_modernization",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_raw",
        pattern=r"\b(?:s|f|v|vs|vf)?scanf\s*\([^;\n]*\"[^\"\n]*%s",
        message="scanf-family call uses unbounded `%s` format specifier.",
        investigation_guidance="Specify explicit width limit (e.g. `%63s` for a 64-byte buffer) or switch to fgets() + explicit parsing.",
        false_positives="Comments or custom wrapper functions with non-standard format strings.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-UNSAFE-TEMP-FILE",
        title="Insecure Legacy Temp File Function tmpnam() / mktemp() (CERT FIO21-C)",
        description="tmpnam() and mktemp() create predictable temporary file names vulnerable to TOCTOU race conditions.",
        category="c_modernization",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"(?<![.\w>])(?:tmpnam|tempnam|mktemp|_mktemp)\s*\(",
        message="Insecure temporary file name generator detected (TOCTOU race risk).",
        investigation_guidance="Replace with tmpfile()/tmpfile_s() (ISO C11 Annex K) or OS atomic temp-file creation APIs.",
        false_positives="User-defined helper with identical name.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-ALLOCA-STACK-OVERFLOW",
        title="Non-Standard Stack Allocation alloca() / _alloca() (CERT MEM05-C)",
        description="alloca()/_alloca() is non-ISO and allocates unbounded stack memory without failure reporting, risking stack overflow.",
        category="c_compatibility",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"(?<![.\w>])_?alloca\s*\(",
        message="Non-ISO stack allocation alloca()/_alloca() detected.",
        investigation_guidance="Replace with bounded fixed-size buffer or checked heap allocation (with explicit cleanup).",
        false_positives="Small constant-size internal scratch allocations with strict upper bound.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-NONSTANDARD-POSIX",
        title="Deprecated Non-Underscore POSIX CRT Function in C Code",
        description="Legacy POSIX aliases (stricmp, strnicmp, strdup, itoa, ltoa) trigger C4996 or portability issues in ISO C.",
        category="c_compatibility",
        default_severity="Low",
        default_confidence="Medium",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"(?<![.\w>:])(?:stricmp|strnicmp|strdup|itoa|ltoa)\s*\(",
        message="Deprecated non-ISO POSIX/CRT function detected in C code.",
        investigation_guidance="Prefer ISO C equivalents or MSVC-conforming _stricmp/_strdup wrappers behind a portability header.",
        false_positives="Local static helper with identical name.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-MSVC-VERSION-LOCK",
        title="Hardcoded Legacy _MSC_VER Check in C Code",
        description="Preprocessor directive compares _MSC_VER against legacy compiler versions (e.g. VS2005 = 1400).",
        category="c_compatibility",
        default_severity="Medium",
        default_confidence="Medium",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_raw",
        pattern=r"\b_MSC_VER\s*(?:==|<=|<|>=|>|!=)\s*1[2-8]\d\d\b",
        message="Conditional compilation in C checks a legacy _MSC_VER range.",
        investigation_guidance="Verify that modern compiler versions select valid fallback branches instead of #error.",
        false_positives="Cross-compiler headers that properly support newer _MSC_VER in #else.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C23-NEW-KEYWORDS",
        title="Identifier Colliding with ISO C23 Reserved Keywords (bool/nullptr/constexpr/typeof)",
        description="ISO C23 elevates bool, true, false, nullptr, constexpr, static_assert, thread_local, and typeof to primary keywords.",
        category="c_compatibility",
        default_severity="High",
        default_confidence="Medium",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"\b(?:int|char|long|short|double|float|void|struct|enum|typedef)\s+(?:nullptr|constexpr|static_assert|thread_local|typeof)\b",
        message="Declaration uses an identifier colliding with an ISO C23 keyword.",
        investigation_guidance="Rename the colliding identifier before enabling `-std=c23` / `/std:clatest`.",
        false_positives="Code already written in C23.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C23-KR-FUNCTION-DEF",
        title="Removed K&R Style Function Definition (ISO C23)",
        description="Old-style K&R function definitions (parameters typed after the parenthesis list) were removed in ISO/IEC 9899:2024 (C23).",
        category="c_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"^[ \t]*(?:static[ \t]+)?(?:int|void|char|long|short|double|float|unsigned|size_t)[ \t]+\*?[A-Za-z_]\w*[ \t]*\([ \t]*[A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*)*[ \t]*\)[ \t]*\n[ \t]*(?:int|char|long|short|double|float|unsigned|signed|struct|const|register)[ \t]+[^;\n]+;",
        message="K&R function definition detected (removed in ISO C23).",
        investigation_guidance="Convert to standard ANSI/ISO C prototype syntax with typed parameter lists.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C23-REALLOC-ZERO-UB",
        title="Undefined Behavior realloc(ptr, 0) in ISO C23",
        description="Calling `realloc(ptr, 0)` became explicit Undefined Behavior in ISO/IEC 9899:2024 (C23 §7.24.3.7).",
        category="c_compatibility",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"(?<![.\w>])realloc\s*\([^,\n;]+,\s*0\s*\)",
        message="`realloc(ptr, 0)` is Undefined Behavior in ISO C23.",
        investigation_guidance="Replace `realloc(ptr, 0)` with explicit `free(ptr); ptr = NULL;`.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C23-TRIGRAPHS",
        title="Removed ISO C23 Trigraph Sequence",
        description="Trigraph sequences (??=, ??/, ??', ??(, ??), ??!, ??<, ??>, ??-) were removed in ISO C23.",
        category="c_compatibility",
        default_severity="Medium",
        default_confidence="Medium",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_raw",
        pattern=r"\?\?[=/'()!<>-]",
        message="Trigraph sequence detected (removed in ISO C23).",
        investigation_guidance="Replace trigraphs with normal characters or escape `?` inside string literals.",
        false_positives="String literals intentionally containing `??!`.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C11-VLA-STACK-RISK",
        title="Variable Length Array (VLA) Portability & Stack Overflow Risk (ISO C11 Optional / CERT ARR32-C)",
        description="VLAs are optional since ISO C11 (unsupported by MSVC), invalid in ISO C++, and risk silent stack overflow.",
        category="c_modernization",
        default_severity="Medium",
        default_confidence="Medium",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"^[ \t]+(?:int|char|long|short|double|float|unsigned|signed|uint\d+_t|int\d+_t|size_t)[ \t]+[A-Za-z_]\w*[ \t]*\[[ \t]*(?![0-9]+|sizeof\b|[A-Z_][A-Z0-9_]*[ \t]*\])[a-z_][A-Za-z0-9_]*[ \t]*\][ \t]*;",
        message="Suspected Variable Length Array (VLA) with runtime length variable.",
        investigation_guidance="Replace with a fixed-size upper-bound array (validated against max size) or checked heap allocation (`calloc`/`malloc` + `free`).",
        false_positives="Lowercase enum constant or `constexpr` variable used as array dimension.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-LEGACY-BSD-STRINGS",
        title="Removed Legacy BSD String/Memory Functions (bzero/bcopy/bcmp/rindex)",
        description="`bzero`, `bcopy`, `bcmp`, and `rindex` were removed in POSIX.1-2008 and are non-ISO C.",
        category="c_compatibility",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_code",
        pattern=r"(?<![.\w>:])(?:bzero|bcopy|bcmp|rindex)\s*\(",
        message="Removed non-ISO BSD string/memory function detected.",
        investigation_guidance="Replace with ISO C `<string.h>` equivalents: `memset`, `memmove`, `memcmp`, `strrchr`.",
        false_positives="Custom static helper with identical name.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="C-FORMAT-STRING-NONLITERAL",
        title="Non-Literal Format String in printf/fprintf/sprintf (CERT FIO30-C)",
        description="Passing a non-literal variable directly as the format string permits Format String vulnerabilities (CWE-134).",
        category="c_modernization",
        default_severity="High",
        default_confidence="Medium",
        applicable_extensions=(".c", ".h"),
        detection_method="regex_raw",
        pattern=r"(?<![.\w>:])(?:printf|wprintf)\s*\(\s*[A-Za-z_]\w*\s*\)|(?<![.\w>:])(?:fprintf|sprintf)\s*\([^,\n;]+,\s*[A-Za-z_]\w*\s*\)",
        message="Format function invoked with a variable instead of a string literal format.",
        investigation_guidance="Use `printf(\"%s\", msg)` or `fputs(msg, fp)` so user-controlled `%` tokens cannot be interpreted as format specifiers.",
        false_positives="Variable pointing to a compile-time constant format table.",
        validation_status="validated",
    ),
)


def load_c_knowledge() -> dict[str, Any]:
    """Load offline ISO C standard knowledge bundled with this language module."""
    pkg = resources.files("hermitcore.languages.c")
    raw = json.loads((pkg / "knowledge.json").read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


class CLanguageModule:
    """Language module dedicated strictly to C translation units and C headers (ISO C89..C23)."""

    component_id = "language.c"
    language_id = "c"
    display_name = "Linguagem C (ISO C)"

    def get_rules(self) -> list[RuleDefinition]:
        return list(C_RULES)

    def _effective_standards(self, context: AnalysisContext) -> tuple[str, str, int]:
        mig = context.migration_profile
        lcfg = context.language_settings("c")
        raw_src = str(lcfg.get("source_standard") or mig.source_standard or "auto")
        raw_tgt = str(lcfg.get("target_standard") or mig.target_standard or "c17")
        src_spec = normalize_standard("c", raw_src)
        tgt_spec = normalize_standard("c", raw_tgt) or normalize_standard("c", "c17")
        assert tgt_spec is not None
        return (src_spec.canonical if src_spec else "auto", tgt_spec.canonical, tgt_spec.order)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        artifacts = scan_c_family_workspace(context, consolidator)
        kb = load_c_knowledge()
        src_std, tgt_std, tgt_order = self._effective_standards(context)

        c_files = [
            df for df in artifacts.scanned_files if df.detected_language in ("c", "c_and_cpp")
        ]
        c_only_sources = [df for df in c_files if df.extension == ".c"]
        c_only_headers = [df for df in c_files if df.extension != ".c" and df.detected_language == "c"]
        shared_headers = [df for df in c_files if df.detected_language == "c_and_cpp"]
        ambiguous_headers = [
            df for df in artifacts.scanned_files if df.detected_language == "ambiguous_c_or_cpp"
        ]

        if not c_files:
            consolidator.add_section(
                ComponentSection(
                    component_id=self.component_id,
                    dimension="language",
                    display_name=self.display_name,
                    summary="Nenhum arquivo-fonte ou header exclusivamente C foi detectado neste workspace.",
                    detected=False,
                    metrics={
                        "c_source_files": 0,
                        "c_headers": 0,
                        "shared_c_cpp_headers": 0,
                        "ambiguous_headers": len(ambiguous_headers),
                    },
                    limitations=[C_ANALYTICAL_LIMITATION],
                    undetermined_items=[
                        f"{df.relative_path}: {df.language_uncertainty}" for df in ambiguous_headers[:20]
                    ],
                )
            )
            return

        # Filter standard-gated rules cleanly (e.g., C23 keywords only when targeting C23)
        rule_meta: dict[str, dict[str, Any]] = kb.get("iso_rule_references", {})
        active_rules: list[RuleDefinition] = []
        for r in C_RULES:
            b_in = str(rule_meta.get(r.rule_id, {}).get("breaking_in", ""))
            b_ord = get_standard_order("c", b_in, default_order=0)
            if r.rule_id == "C23-NEW-KEYWORDS" and b_ord and tgt_order < b_ord:
                continue
            active_rules.append(r)

        findings_count = evaluate_lexical_rules(
            files=c_files,
            rules=active_rules,
            artifacts=artifacts,
            context=context,
            consolidator=consolidator,
            origin_component=self.component_id,
            origin_dimension="language",
            limitations_note=C_ANALYTICAL_LIMITATION,
        )

        c_findings = consolidator.findings_for_component(self.component_id)
        hops = compute_upgrade_hops("c", None if src_std == "auto" else src_std, tgt_std)
        switches: dict[str, dict[str, str]] = kb.get("compiler_switches", {})
        hop_rows: list[list[str]] = []
        for h in hops:
            if h.order <= 1989:
                continue
            sw = switches.get(h.canonical, {})
            sw_txt = f"{sw.get('msvc', '-')} | {sw.get('gcc_clang', '-')}" if sw else "-"
            matching_ids = sorted(
                {
                    f.rule_id
                    for f in c_findings
                    if str(rule_meta.get(f.rule_id, {}).get("breaking_in", "")) == h.canonical
                }
            )
            hop_rows.append(
                [h.display, str(len(matching_ids)), ", ".join(matching_ids) or "Sem bloqueadores detectados", sw_txt]
            )

        tables: list[dict[str, Any]] = []
        if hop_rows:
            tables.append(
                {
                    "title": f"Matriz ISO C ({src_std} -> {tgt_std})",
                    "headers": ["Padrão ISO C", "Regras Acionadas", "IDs", "Flags (MSVC | GCC/Clang)"],
                    "rows": hop_rows,
                }
            )

        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="language",
                display_name=self.display_name,
                summary=(
                    f"Analisados {len(c_only_sources)} arquivo(s) `.c`, {len(c_only_headers)} header(s) C "
                    f"e {len(shared_headers)} header(s) compartilhados C/C++ (trilha ISO C: `{src_std}` -> `{tgt_std}`); "
                    f"{findings_count} finding(s) de linguagem C."
                ),
                detected=True,
                metrics={
                    "c_source_files": len(c_only_sources),
                    "c_headers": len(c_only_headers),
                    "shared_c_cpp_headers": len(shared_headers),
                    "ambiguous_headers": len(ambiguous_headers),
                    "findings_emitted": findings_count,
                    "target_standard": tgt_std,
                },
                tables=tables,
                observed_facts=[
                    f"Arquivos `.c` analisados estritamente com regras ISO C ({len(active_rules)} regras ativas): {len(c_only_sources)}.",
                    f"Headers C dedicados: {len(c_only_headers)} | Headers compartilhados C/C++: {len(shared_headers)}.",
                ],
                recommendations=[
                    "Manter fronteiras `extern \"C\"` explícitas em headers compartilhados entre unidades `.c` e `.cpp`.",
                    "Eliminar `gets()`, `%s` sem limite em `scanf` e `tmpnam()`/`alloca()`, migrando gradualmente para ISO C11/C17.",
                ],
                limitations=[C_ANALYTICAL_LIMITATION],
                undetermined_items=[
                    f"{df.relative_path}: {df.language_uncertainty}" for df in ambiguous_headers[:20]
                ],
            )
        )
