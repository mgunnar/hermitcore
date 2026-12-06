"""Wave 1: Compiler Compatibility Analyzer (Layer 1 — Build Flags & Lexical Dialect Compatibility).

Audits cross-compiler compatibility across MSVC (legacy/modern), GCC, and Clang without executing any compiler.
Performance rule: never use `^\\s*` with `re.MULTILINE` on sanitized code; always use `^[ \\t]*`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.analyzers.translation_unit import BuildConfigArtifacts
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import ComponentSection
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition, get_rules_for_owner
from hermitcore.util.safe_paths import canonical_key

WAVE1_COMPILER_COMPAT_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("core.compiler_compat")

_MSVC_DIRECTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("__forceinline", re.compile(r"\b__forceinline\b")),
    ("__interface", re.compile(r"\b__interface\b")),
    ("SEH __try/__except", re.compile(r"\b(?:__try|__except|__finally)\b")),
    ("#pragma warning", re.compile(r"^[ \t]*#[ \t]*pragma[ \t]+warning\b", re.MULTILINE)),
    ("#pragma hdrstop", re.compile(r"^[ \t]*#[ \t]*pragma[ \t]+hdrstop\b", re.MULTILINE)),
)

_GCC_EXTENSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("__attribute__", re.compile(r"\b__attribute__\s*\(\(")),
    ("__typeof__", re.compile(r"\b__typeof__\s*\(")),
    ("__builtin_expect", re.compile(r"\b__builtin_expect\s*\(")),
    ("#include_next", re.compile(r"^[ \t]*#[ \t]*include_next\b", re.MULTILINE)),
    ("GNU case range", re.compile(r"\bcase\s+[^:\n]+\.\.\.\s*[^:\n]+:")),
)

_STRICT_CONFORMANCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("void main(...)", re.compile(r"^[ \t]*void[ \t]+(?:_t|w)?main[ \t]*\(", re.MULTILINE)),
    ("#import COM", re.compile(r"^[ \t]*#[ \t]*import[ \t]+[\"<]", re.MULTILINE)),
    ("MSVC sealed class", re.compile(r"\b(?:class|struct)\s+[A-Za-z_][A-Za-z0-9_]*\s+sealed\b")),
)

_LEGACY_FLAG_EXPLANATIONS: dict[str, str] = {
    "/gx": "Removida no MSVC moderno; substituir por `/EHsc`.",
    "/gm": "Minimal Rebuild (`/Gm`) depreciada e incompatível com `/MP`; remover.",
    "/yd": "Removida no MSVC moderno; usar `/Zi` ou `/Z7`.",
    "/wp64": "Removida em versões recentes do MSVC; usar builds reais x64 e `/W4`.",
    "/zc:forscope-": "Desativa conformidade ISO do escopo de `for`; remover para C++ moderno.",
    "/zc:wchar_t-": "Quebra compatibilidade ABI com bibliotecas modernas (STL/Qt/Windows SDK).",
    "-fpermissive": "Mascara erros de conformidade C++ que falham em compiladores/versões mais recentes.",
    "-std=c++0x": "Alias pré-C++11 obsoleto; migrar para `-std=c++17` ou `-std=c++20`.",
    "-std=c++1y": "Alias pré-C++14 obsoleto; migrar para `-std=c++17` ou `-std=c++20`.",
    "-std=c++1z": "Alias pré-C++17 obsoleto; usar `-std=c++17` ou superior.",
    "-std=gnu++98": "Dialeto GNU C++98 legado; planejar upgrade para `c++17`/`c++20`.",
}


@dataclass
class CompilerCompatSummary:
    """Aggregated cross-compiler compatibility signals."""

    compilers_detected: list[str] = field(default_factory=list)
    msvc_specific_count: int = 0
    gcc_specific_count: int = 0
    legacy_flags_count: int = 0
    strict_conformance_count: int = 0


def _is_guarded_for_compiler(guard_str: str, tokens: tuple[str, ...]) -> bool:
    if not guard_str:
        return False
    return any(tok in guard_str for tok in tokens)


def run_compiler_compatibility_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    c_artifacts: LexicalScanArtifacts,
    build_artifacts: BuildConfigArtifacts,
) -> CompilerCompatSummary:
    """Audit compiler-specific extensions, obsolete flags, and strict conformance risks."""
    consolidator.register_rules(WAVE1_COMPILER_COMPAT_RULES)
    summary = CompilerCompatSummary(
        compilers_detected=sorted(build_artifacts.compiler_families),
    )

    msvc_evs: list[EvidenceItem] = []
    gcc_evs: list[EvidenceItem] = []
    strict_evs: list[EvidenceItem] = []
    legacy_flag_evs: list[EvidenceItem] = []

    # 1. Lexical dialect checks over scanned C/C++ files
    for df in c_artifacts.scanned_files:
        code_text = c_artifacts.sanitized_code_by_file.get(df.path, "")
        nc_text = c_artifacts.raw_no_comments_by_file.get(df.path, "")
        line_guards = c_artifacts.line_guards_by_file.get(df.path, {})

        for label, rx in _MSVC_DIRECTIVE_PATTERNS:
            src_txt = nc_text if label.startswith("#") else code_text
            for m in rx.finditer(src_txt):
                ln = src_txt.count("\n", 0, m.start()) + 1
                if _is_guarded_for_compiler(line_guards.get(ln, ""), ("_MSC_VER", "_WIN32", "WIN32")):
                    continue
                summary.msvc_specific_count += 1
                if len(msvc_evs) < 40:
                    msvc_evs.append(
                        EvidenceItem(
                            path=df.path,
                            line_start=ln,
                            snippet=f"{label}: {m.group(0).strip()[:100]}",
                            context=line_guards.get(ln, "unguarded_msvc"),
                        )
                    )
                break  # Cap 1 sample per pattern per file

        for label, rx in _GCC_EXTENSION_PATTERNS:
            src_txt = nc_text if label.startswith("#") else code_text
            for m in rx.finditer(src_txt):
                ln = src_txt.count("\n", 0, m.start()) + 1
                if _is_guarded_for_compiler(line_guards.get(ln, ""), ("__GNUC__", "__clang__")):
                    continue
                summary.gcc_specific_count += 1
                if len(gcc_evs) < 40:
                    gcc_evs.append(
                        EvidenceItem(
                            path=df.path,
                            line_start=ln,
                            snippet=f"{label}: {m.group(0).strip()[:100]}",
                            context=line_guards.get(ln, "unguarded_gcc"),
                        )
                    )
                break

        for label, rx in _STRICT_CONFORMANCE_PATTERNS:
            src_txt = nc_text if label.startswith("#") else code_text
            for m in rx.finditer(src_txt):
                ln = src_txt.count("\n", 0, m.start()) + 1
                summary.strict_conformance_count += 1
                if len(strict_evs) < 40:
                    strict_evs.append(
                        EvidenceItem(
                            path=df.path,
                            line_start=ln,
                            snippet=f"{label}: {m.group(0).strip()[:100]}",
                            context=line_guards.get(ln, "strict_conformance"),
                        )
                    )
                break

    # 2. Legacy / removed / permissive flags across compile_commands.json + project configurations
    seen_flag_keys: set[tuple[str, str]] = set()
    for tu in build_artifacts.translation_units.values():
        for fl in tu.flags:
            low = fl.strip().lower()
            reason = _LEGACY_FLAG_EXPLANATIONS.get(low)
            if reason:
                key = (canonical_key(tu.file_path), low)
                if key not in seen_flag_keys:
                    seen_flag_keys.add(key)
                    summary.legacy_flags_count += 1
                    if len(legacy_flag_evs) < 40:
                        legacy_flag_evs.append(
                            EvidenceItem(
                                path=tu.file_path,
                                line_start=1,
                                snippet=f"Flag `{fl}` — {reason}",
                                context=tu.source_origin,
                            )
                        )

    # Also check project-level legacy flags when no TU covered them
    for proj in context.result.projects:
        for cfg_name, cd in proj.configurations.items():
            if cd.treat_wchar_t_as_builtin is False:
                key = (canonical_key(proj.path), "/zc:wchar_t-")
                if key not in seen_flag_keys:
                    seen_flag_keys.add(key)
                    summary.legacy_flags_count += 1
                    legacy_flag_evs.append(
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"[{cfg_name}] TreatWChar_tAsBuiltInType=false (/Zc:wchar_t-)",
                            property_name="TreatWChar_tAsBuiltInType",
                        )
                    )
            if cd.force_conformance_for_loop is False:
                key = (canonical_key(proj.path), "/zc:forscope-")
                if key not in seen_flag_keys:
                    seen_flag_keys.add(key)
                    summary.legacy_flags_count += 1
                    legacy_flag_evs.append(
                        EvidenceItem(
                            path=proj.path,
                            line_start=1,
                            snippet=f"[{cfg_name}] ForceConformanceInForLoopScope=false (/Zc:forScope-)",
                            property_name="ForceConformanceInForLoopScope",
                        )
                    )

    # 3. Emit consolidated findings
    def _emit(
        rule_id: str,
        evs: list[EvidenceItem],
        *,
        title: str,
        description: str,
        severity: str,
        impact: str,
        recommendation: str,
        profile: str,
    ) -> None:
        if not evs or not consolidator.is_rule_enabled(rule_id):
            return
        distinct_files = len({canonical_key(e.path) for e in evs})
        projs: set[str] = set()
        pids: set[str] = set()
        for e in evs[:40]:
            for op in context.projects_for_file(e.path):
                projs.add(op.name)
                pids.add(op.id)
        consolidator.add_finding(
            Finding(
                finding_id=f"F-{rule_id}",
                rule_id=rule_id,
                title=title,
                description=description,
                category="compiler_compatibility",
                severity=severity,
                confidence="High",
                status="Confirmed",
                evidence=evs[:40],
                affected_projects=sorted(projs),
                affected_project_ids=sorted(pids),
                impact=impact,
                recommendation=recommendation,
                effort_estimate=estimate_rule_effort(
                    len(evs),
                    len(projs),
                    severity,
                    "High",
                    rule_id=rule_id,
                    distinct_files=distinct_files,
                    effort_profile=profile,
                ),
                origin_component="core.compiler_compat",
                origin_dimension="core",
            )
        )

    _emit(
        "COMP-MSVC-SPECIFIC-DIRECTIVES",
        msvc_evs,
        title=f"Extensões proprietárias do MSVC sem guarda portátil ({summary.msvc_specific_count} ocorrência(s))",
        description=f"Detectadas {summary.msvc_specific_count} ocorrência(s) de extensões específicas do MSVC sem guarda `#ifdef _MSC_VER`.",
        severity="Medium",
        impact="Impede compilação direta com GCC ou Clang sem camada de compatibilidade.",
        recommendation="Encapsular extensões MSVC em macros condicionais ou migrar para equivalentes ISO C++.",
        profile="localized",
    )
    _emit(
        "COMP-GCC-SPECIFIC-EXTENSIONS",
        gcc_evs,
        title=f"Extensões proprietárias GNU/GCC sem guarda portátil ({summary.gcc_specific_count} ocorrência(s))",
        description=f"Detectadas {summary.gcc_specific_count} ocorrência(s) de extensões GNU/GCC sem guarda `#ifdef __GNUC__`.",
        severity="Medium",
        impact="Gera erro de sintaxe ao compilar com MSVC (`cl.exe`).",
        recommendation="Substituir por atributos padrão C++ (`[[nodiscard]]`, `[[likely]]`) ou proteger com `#ifdef __GNUC__`.",
        profile="localized",
    )
    _emit(
        "COMP-LEGACY-BUILD-FLAGS",
        legacy_flag_evs,
        title=f"Flags de compilação legadas ou permissivas ({summary.legacy_flags_count} ocorrência(s))",
        description=f"Detectadas {summary.legacy_flags_count} flag(s) obsoletas, removidas ou permissivas nos arquivos de build / compile_commands.json.",
        severity="High",
        impact="Compiladores modernos rejeitam switches removidos ou falham ao ativar conformidade estrita (`/permissive-`).",
        recommendation="Remover switches obsoletos (`/Gm`, `/Wp64`, `-fpermissive`) e migrar para flags de padrão moderno (`/EHsc`, `/permissive-`, `-std=c++17`/`20`).",
        profile="mechanical",
    )
    _emit(
        "COMP-STRICT-CONFORMANCE-RISK",
        strict_evs,
        title=f"Construções incompatíveis com modo estrito de conformidade ({summary.strict_conformance_count} ocorrência(s))",
        description=f"Detectadas {summary.strict_conformance_count} ocorrência(s) de construções rejeitadas sob `/permissive-` ou GCC/Clang estritos.",
        severity="High",
        impact="Quebra de compilação direta ao atualizar para C++20/MSVC moderno ou portar para GCC/Clang.",
        recommendation="Corrigir `void main` para `int main`, trocar `sealed` por `final` e revisar diretivas `#import`.",
        profile="localized",
    )

    if c_artifacts.scanned_files or summary.legacy_flags_count:
        consolidator.add_section(
            ComponentSection(
                component_id="core.compiler_compat",
                dimension="core",
                display_name="Compatibilidade de Compiladores",
                summary=(
                    f"Compiladores detectados: {', '.join(summary.compilers_detected) or 'inferido'} | "
                    f"MSVC-only: {summary.msvc_specific_count}, GCC-only: {summary.gcc_specific_count}, "
                    f"Flags legadas: {summary.legacy_flags_count}, Conformidade estrita: {summary.strict_conformance_count}."
                ),
                detected=True,
                metrics={
                    "msvc_specific_count": summary.msvc_specific_count,
                    "gcc_specific_count": summary.gcc_specific_count,
                    "legacy_flags_count": summary.legacy_flags_count,
                    "strict_conformance_count": summary.strict_conformance_count,
                },
                tables=[
                    {
                        "title": "Matriz de Portabilidade entre Compiladores (Camada 1)",
                        "headers": ["Indicador", "Ocorrências", "Alvo Impactado"],
                        "rows": [
                            ["Extensões MSVC sem guarda", str(summary.msvc_specific_count), "GCC / Clang"],
                            ["Extensões GNU/GCC sem guarda", str(summary.gcc_specific_count), "MSVC (cl.exe)"],
                            ["Flags de build legadas / permissivas", str(summary.legacy_flags_count), "MSVC Moderno / GCC / Clang"],
                            ["Riscos de conformidade estrita (/permissive-)", str(summary.strict_conformance_count), "C++20+ / Cross-Compiler"],
                        ],
                    }
                ],
                observed_facts=[
                    f"Famílias de compilador observadas no build: {', '.join(summary.compilers_detected) or 'não explícito'}.",
                    f"Total de sinais de incompatibilidade de compilador: {summary.msvc_specific_count + summary.gcc_specific_count + summary.legacy_flags_count + summary.strict_conformance_count}.",
                ],
                recommendations=[
                    "Habilite `/permissive-` no MSVC (ou remova `-fpermissive` no GCC) gradualmente por projeto folha no grafo.",
                    "Concentre extensões específicas de compilador em um único header de portabilidade (`platform_compat.h`).",
                ],
                limitations=[
                    "Camada 1 usa análise lexical e flags de build; verificação de two-phase name lookup completo em templates depende da engine AST (Onda 2)."
                ],
            )
        )

    context.shared_artifacts["compiler_compat_summary"] = summary
    return summary
