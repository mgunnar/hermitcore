"""Modular MISRA C:2012, MISRA C++:2023, and ISO/IEC TS 17961 (CERT C/C++) static compliance plugin.

Configurable via `[plugins.misra_iso]` (`profile = "all" | "misra_c_2012" | "misra_cpp_2023" | "iso_cert"`),
and cleanly toggleable via `--enable-plugin` / `--disable-plugin misra_iso`.
"""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

from hermitcore.analyzers.effort import format_hours_range, sum_findings_hours
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.models.audit import ComponentSection
from hermitcore.rules import RuleDefinition

VALID_MISRA_PROFILES = ("all", "misra_c_2012", "misra_cpp_2023", "iso_cert")

MISRA_LIMITATION = (
    "Lexical static compliance screening for MISRA C:2012 / MISRA C++:2023 / ISO CERT C/C++: "
    "does not perform full semantic AST/control-flow/data-flow proof and does not replace a certified MISRA checker."
)

_C_AND_CPP_EXTS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp")
_CPP_ONLY_EXTS = (".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp")

MISRA_ISO_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="MISRA-C-21.3-DYNAMIC-MEMORY",
        title="Dynamic Heap Allocation via malloc/calloc/realloc/free (MISRA C:2012 Rule 21.3 / C++:2023 21.6.1)",
        description="Dynamic C heap functions (`malloc`, `calloc`, `realloc`, `free`) introduce non-deterministic fragmentation, leak, and double-free risks.",
        category="compliance_misra_iso",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"(?<![.\w>:])(?:malloc|calloc|realloc|free)\s*\(",
        message="MISRA C:2012 Rule 21.3 / Dir 4.12: C dynamic memory allocation/deallocation call detected.",
        investigation_guidance="In C++, replace with RAII containers (`std::vector`, `std::unique_ptr`). In safety-critical C, evaluate static pools or document a formal MISRA deviation.",
        false_positives="Custom allocator/pool wrapper with identical method name.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="MISRA-C-15.1-GOTO",
        title="Unstructured Control Flow via goto Statement (MISRA C:2012 Rule 15.1)",
        description="The `goto` statement hinders static flow verification and structured reasoning (MISRA C:2012 Rule 15.1 / MISRA C++:2008 Rule 6-6-1).",
        category="compliance_misra_iso",
        default_severity="Low",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"\bgoto\s+[A-Za-z_]\w*\s*;",
        message="MISRA C:2012 Rule 15.1: `goto` statement detected.",
        investigation_guidance="In C++, replace cleanup `goto` patterns with RAII/scope guards. In C, refactor into structured helper functions or document single-exit cleanup deviation.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="MISRA-C-21.4-SETJMP",
        title="Non-Local Jump via setjmp / longjmp (MISRA C:2012 Rule 21.4 / CERT ERR52-CPP)",
        description="`setjmp`/`longjmp` bypasses stack unwinding and destructors (Undefined Behavior in C++) and violates MISRA C:2012 Rule 21.4.",
        category="compliance_misra_iso",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"\b(?:setjmp|longjmp|_setjmp|sigsetjmp|siglongjmp)\s*\(",
        message="MISRA C:2012 Rule 21.4 / CERT ERR52-CPP: `setjmp`/`longjmp` detected.",
        investigation_guidance="Replace with structured error return codes (`std::expected` / status enum) or C++ exceptions with RAII.",
        false_positives="None.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="MISRA-C-21.5-SIGNAL",
        title="Signal Handling Facility signal() / raise() (MISRA C:2012 Rule 21.5 / CERT SIG30-C)",
        description="Standard `<signal.h>` handlers carry strict async-signal-safety constraints and implementation-defined behavior.",
        category="compliance_misra_iso",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"(?<![.\w>:])(?:signal|raise)\s*\(",
        message="MISRA C:2012 Rule 21.5 / CERT SIG30-C: `<signal.h>` facility detected.",
        investigation_guidance="Restrict signal handlers to setting `volatile sig_atomic_t` flags or replace with explicit OS event/IPC mechanisms.",
        false_positives="Qt/Boost signal wrapper functions named `signal()` or `raise()` (e.g. `QWidget::raise()`).",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="MISRA-C-21.8-SYSTEM-ABORT-EXIT",
        title="Process Execution or Abrupt Termination: system() / abort() / exit() / getenv() (MISRA C:2012 Rule 21.8 & 21.21)",
        description="`system()` invokes an OS command shell (command injection & non-determinism); `abort()`/`exit()` bypass clean teardown.",
        category="compliance_misra_iso",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"(?<![.\w>:])(?:system|abort|exit|_Exit|quick_exit|getenv)\s*\(",
        message="MISRA C:2012 Rule 21.8 / 21.21 / CERT ENV33-C: shell execution or abrupt process termination call detected.",
        investigation_guidance="Eliminate `system()` (use vetted OS APIs without shell interpolation); propagate errors cleanly to `main()` instead of calling `exit()`/`abort()` inside libraries.",
        false_positives="Member functions or test harness assertions calling `exit()`.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="MISRA-C-17.1-STDARG-VARARGS",
        title="Unchecked Variadic Arguments via <stdarg.h> (MISRA C:2012 Rule 17.1)",
        description="`va_list`/`va_start`/`va_arg` bypasses compile-time type and arity checking.",
        category="compliance_misra_iso",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"\b(?:va_list|va_start|va_arg|va_end|va_copy)\b",
        message="MISRA C:2012 Rule 17.1: `<stdarg.h>` unchecked variadic argument usage detected.",
        investigation_guidance="In C++, replace with type-safe variadic templates or C++20 `std::format`. In C, encapsulate formatting behind audited fixed-signature logging APIs.",
        false_positives="Dedicated printf-like logging facade with compiler `__attribute__((format))` / SAL `_Printf_format_string_`.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="MISRA-CPP-8.2-REINTERPRET-CONST-CAST",
        title="Unsafe Type Punning or Const Removal: reinterpret_cast / const_cast (MISRA C++:2023 Rule 8.2.3 & 8.2.5)",
        description="`reinterpret_cast` risks strict-aliasing Undefined Behavior and ABI fragility; `const_cast` can cause UB if mutating genuinely `const` objects.",
        category="compliance_misra_iso",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_CPP_ONLY_EXTS,
        detection_method="regex_code",
        pattern=r"\b(?:reinterpret_cast|const_cast)\s*<",
        message="MISRA C++:2023 Rule 8.2.3/8.2.5: `reinterpret_cast` or `const_cast` detected.",
        investigation_guidance="Replace `reinterpret_cast` value punning with C++20 `std::bit_cast` or `std::memcpy`; eliminate `const_cast` by fixing const-correctness or `mutable` synchronization members.",
        false_positives="Interop wrappers interfacing with legacy C/Win32 `LPARAM`/`void*` APIs.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="MISRA-CPP-12.3-UNION-USAGE",
        title="Untagged Union Declaration (MISRA C:2012 Rule 19.2 / MISRA C++:2023 Rule 12.3.1)",
        description="Untagged `union` types permit reading an inactive member (Undefined Behavior / type confusion).",
        category="compliance_misra_iso",
        default_severity="Low",
        default_confidence="Medium",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"\bunion\s*(?:[A-Za-z_]\w*\s*)?\{",
        message="MISRA C:2012 Rule 19.2 / MISRA C++:2023 Rule 12.3.1: untagged `union` declaration detected.",
        investigation_guidance="In C++17+, replace with type-safe `std::variant<...>`. In C, pair with an explicit discriminant enum tag and accessor functions.",
        false_positives="Hardware register overlays documented with formal MISRA deviation.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ISO-CERT-NON-REENTRANT-C",
        title="Non-Reentrant Legacy C Runtime Function (CERT CON33-C / MSC30-C)",
        description="`strtok`, `localtime`, `gmtime`, `asctime`, `ctime`, and `rand` rely on hidden global mutable state and are unsafe in multithreaded code.",
        category="compliance_misra_iso",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"(?<![.\w>:])(?:strtok|localtime|gmtime|asctime|ctime|rand|srand)\s*\(",
        message="ISO/IEC CERT CON33-C / MSC30-C: non-reentrant C library function detected.",
        investigation_guidance="Replace with thread-safe equivalents (`strtok_s`/`strtok_r`, `localtime_s`/`localtime_r`, `gmtime_s`/`gmtime_r`) and C++11 `<random>` engines (`std::mt19937`).",
        false_positives="Single-threaded CLI utilities or custom methods named identically.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ISO-CERT-UNCHECKED-CONVERSION",
        title="Unchecked String-to-Number Conversion atoi/atol/atof (CERT ERR34-C / MISRA C:2012 Rule 21.7)",
        description="`atoi`, `atol`, `atoll`, and `atof` cannot report parse errors and invoke Undefined Behavior when input overflows the target type.",
        category="compliance_misra_iso",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_C_AND_CPP_EXTS,
        detection_method="regex_code",
        pattern=r"(?<![.\w>:])(?:atoi|atol|atoll|atof|_atoi64)\s*\(",
        message="CERT ERR34-C / MISRA C:2012 Rule 21.7: unchecked `atoi`/`atol`/`atof` conversion detected.",
        investigation_guidance="Replace with `strtol`/`strtod` checking `errno` + `endptr`, or in C++17+ with `std::from_chars` / checked `std::stoi`.",
        false_positives="None.",
        validation_status="validated",
    ),
)


def load_misra_iso_knowledge() -> dict[str, Any]:
    """Load offline MISRA C:2012 / MISRA C++:2023 / ISO CERT metadata bundled with this plugin."""
    pkg = resources.files("hermitcore.plugins.misra_iso")
    raw = json.loads((pkg / "knowledge.json").read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


class MisraIsoPlugin:
    """Modular compliance plugin for MISRA C:2012, MISRA C++:2023, and ISO/IEC CERT C/C++."""

    component_id = "misra_iso"
    display_name = "MISRA C/C++ & ISO CERT"
    supported_languages = ("c", "cpp")

    def get_rules(self) -> list[RuleDefinition]:
        return list(MISRA_ISO_RULES)

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        kb = load_misra_iso_knowledge()
        rules_meta: dict[str, dict[str, Any]] = kb.get("rules_metadata", {})

        plugin_cfg = context.plugin_settings("misra_iso")
        profile = str(plugin_cfg.get("profile", "all")).strip().lower()
        if profile not in VALID_MISRA_PROFILES:
            profile = "all"

        artifacts: LexicalScanArtifacts = context.shared_artifacts.get(
            "c_family_lexical", LexicalScanArtifacts()
        )
        c_family_files = list(artifacts.scanned_files)
        if not c_family_files:
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.misra_iso",
                    dimension="technology_plugin",
                    display_name=self.display_name,
                    summary="Nenhum arquivo C/C++ disponível para verificação MISRA/ISO CERT neste workspace.",
                    detected=False,
                    metrics={"profile": profile, "findings_emitted": 0},
                    limitations=[MISRA_LIMITATION],
                )
            )
            return

        # Select rules matching active profile
        c_rules: list[RuleDefinition] = []
        cpp_rules: list[RuleDefinition] = []
        for rule in MISRA_ISO_RULES:
            meta = rules_meta.get(rule.rule_id, {})
            profs = meta.get("profiles", ["all"])
            if profile != "all" and profile not in profs:
                continue
            langs = meta.get("languages", ["c", "cpp"])
            if "c" in langs:
                c_rules.append(rule)
            if "cpp" in langs:
                cpp_rules.append(rule)

        c_files = [df for df in c_family_files if df.detected_language == "c"]
        cpp_files = [
            df for df in c_family_files if df.detected_language in ("cpp", "c_and_cpp", "ambiguous_c_or_cpp")
        ]

        emitted = 0
        if c_files and c_rules:
            emitted += evaluate_lexical_rules(
                files=c_files,
                rules=c_rules,
                artifacts=artifacts,
                context=context,
                consolidator=consolidator,
                origin_component="plugin.misra_iso",
                origin_dimension="technology_plugin",
                limitations_note=MISRA_LIMITATION,
            )
        if cpp_files and cpp_rules:
            emitted += evaluate_lexical_rules(
                files=cpp_files,
                rules=cpp_rules,
                artifacts=artifacts,
                context=context,
                consolidator=consolidator,
                origin_component="plugin.misra_iso",
                origin_dimension="technology_plugin",
                limitations_note=MISRA_LIMITATION,
            )

        own_findings = consolidator.findings_for_component("plugin.misra_iso")
        if not own_findings:
            consolidator.add_section(
                ComponentSection(
                    component_id="plugin.misra_iso",
                    dimension="technology_plugin",
                    display_name=self.display_name,
                    summary=(
                        f"Verificação MISRA/ISO CERT (perfil `{profile}`) concluída em "
                        f"{len(c_family_files)} arquivo(s) C/C++ sem desvios lexicais detectados."
                    ),
                    detected=False,
                    metrics={"profile": profile, "files_checked": len(c_family_files), "findings_emitted": 0},
                    limitations=[MISRA_LIMITATION],
                )
            )
            return

        # Group compliance matrix by rule_id
        by_rule: dict[str, list[Any]] = {}
        for f in own_findings:
            by_rule.setdefault(f.rule_id, []).append(f)

        matrix_rows: list[list[str]] = []
        for rid, flist in sorted(by_rule.items()):
            meta = rules_meta.get(rid, {})
            occ = sum(len(f.evidence) for f in flist)
            projs = sorted({p for f in flist for p in f.affected_projects})
            lo, hi = sum_findings_hours(flist)
            matrix_rows.append(
                [
                    rid,
                    str(meta.get("official_ref", meta.get("standard", "MISRA/ISO"))),
                    str(meta.get("obligation", "Required")),
                    str(occ),
                    ", ".join(projs[:4]) or "global",
                    format_hours_range(lo, hi),
                ]
            )

        tot_lo, tot_hi = sum_findings_hours(own_findings)
        consolidator.add_section(
            ComponentSection(
                component_id="plugin.misra_iso",
                dimension="technology_plugin",
                display_name=self.display_name,
                summary=(
                    f"Perfil `{profile}` avaliado em {len(c_family_files)} arquivo(s) C/C++: "
                    f"{len(own_findings)} finding(s) em {len(by_rule)} regra(s) MISRA/ISO CERT "
                    f"(estimativa total de remediação: {format_hours_range(tot_lo, tot_hi)})."
                ),
                detected=True,
                metrics={
                    "profile": profile,
                    "files_checked": len(c_family_files),
                    "rules_triggered": len(by_rule),
                    "findings_emitted": len(own_findings),
                    "estimated_hours_min": tot_lo,
                    "estimated_hours_max": tot_hi,
                },
                tables=[
                    {
                        "title": f"Matriz de Conformidade MISRA C/C++ & ISO CERT (Perfil: {profile})",
                        "headers": ["Regra", "Referência Oficial", "Categoria", "Ocorrências", "Projetos", "Horas Est."],
                        "rows": matrix_rows,
                    }
                ],
                observed_facts=[
                    f"Arquivos C/C++ inspecionados sob perfil `{profile}`: {len(c_family_files)}.",
                    f"Estimativa agregada indicativa de remediação MISRA/ISO: {format_hours_range(tot_lo, tot_hi)}.",
                ],
                recommendations=[
                    "Priorizar regras `Required` com impacto direto de segurança (`setjmp`/`longjmp`, `system()`/`abort()`, `atoi()` sem validação e funções não-reentrantes).",
                    "Registrar desvios formalmente justificados (MISRA deviation records) apenas para código de baixo nível/FFI inevitável.",
                    "Para desativar esta camada em projetos não-críticos, utilize `--disable-plugin misra_iso` ou o seletor na GUI.",
                ],
                limitations=[MISRA_LIMITATION],
            )
        )
