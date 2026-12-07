"""Dedicated C++ language static analysis module (multi-standard C++98..C++23 upgrade & modernization)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.knowledge import load_knowledge
from hermitcore.languages.common.lexer import scan_c_family_workspace
from hermitcore.languages.common.rule_runner import evaluate_lexical_rules
from hermitcore.languages.common.standards import (
    compute_upgrade_hops,
    get_standard_order,
    normalize_standard,
)
from hermitcore.models.audit import ComponentSection
from hermitcore.rules import RuleDefinition, get_rules_for_owner

CPP_ANALYTICAL_LIMITATION = (
    "Lexical and structural C++ analysis only: does not run full preprocessing, template instantiation, "
    "overload resolution, or semantic AST/data-flow analysis."
)

CPP_LANGUAGE_CATEGORIES = frozenset({"cpp_compatibility", "modernization_candidate"})

CPP_EVOLUTION_RULES: tuple[RuleDefinition, ...] = get_rules_for_owner("language.cpp")

# Unambiguous ISO C++ feature floor signals (ordered newest -> oldest; strictly linear regexes, no `^\s*`)
_CPP_STD_FLOOR_SIGNALS: tuple[tuple[str, str, tuple[tuple[str, re.Pattern[str]], ...]], ...] = (
    (
        "c++23",
        "ISO C++23",
        (
            ("<expected>/<print>/<mdspan>/<flat_map>/<stacktrace>", re.compile(r"#[ \t]*include[ \t]*<(?:expected|print|mdspan|flat_map|flat_set|stacktrace|stdfloat)>")),
            ("std::expected / std::print / std::unreachable", re.compile(r"\bstd::(?:expected\s*<|print\s*\(|println\s*\(|unreachable\s*\(|to_underlying\s*\()")),
        ),
    ),
    (
        "c++20",
        "ISO C++20",
        (
            ("<concepts>/<ranges>/<span>/<format>/<coroutine>", re.compile(r"#[ \t]*include[ \t]*<(?:concepts|ranges|span|format|coroutine|bit|barrier|latch|semaphore|stop_token|source_location|numbers|syncstream)>")),
            ("std::span / std::format / std::jthread / std::ranges", re.compile(r"\bstd::(?:span\s*<|format\s*\(|jthread\b|ranges::|source_location\b|bit_cast\s*<|views::)")),
            ("consteval / constinit / co_await / co_yield", re.compile(r"\b(?:consteval|constinit|co_await|co_yield|co_return)\b")),
            ("concept / requires / <=>", re.compile(r"(?:^[ \t]*concept\s+[A-Za-z_]\w*\s*=|<=>)", re.MULTILINE)),
        ),
    ),
    (
        "c++17",
        "ISO C++17",
        (
            ("<string_view>/<optional>/<variant>/<filesystem>/<charconv>", re.compile(r"#[ \t]*include[ \t]*<(?:string_view|optional|variant|any|filesystem|charconv|execution)>")),
            ("std::string_view / std::optional / std::variant / std::filesystem", re.compile(r"\bstd::(?:string_view\b|optional\s*<|variant\s*<|any\b|filesystem::|from_chars\s*\(|to_chars\s*\()")),
            ("if constexpr", re.compile(r"\bif\s+constexpr\s*\(")),
            ("[[nodiscard]] / [[maybe_unused]] / [[fallthrough]]", re.compile(r"\[\[\s*(?:nodiscard|maybe_unused|fallthrough)\b")),
        ),
    ),
    (
        "c++14",
        "ISO C++14",
        (
            ("std::make_unique / std::exchange", re.compile(r"\bstd::(?:make_unique\s*<|exchange\s*\(|shared_timed_mutex\b)")),
            ("<shared_mutex>", re.compile(r"#[ \t]*include[ \t]*<shared_mutex>")),
        ),
    ),
    (
        "c++11",
        "ISO C++11",
        (
            ("nullptr / constexpr / noexcept / override / static_assert", re.compile(r"\b(?:nullptr|constexpr|noexcept|override|static_assert)\b")),
            ("std::unique_ptr / std::shared_ptr / std::move", re.compile(r"\bstd::(?:unique_ptr\s*<|shared_ptr\s*<|move\s*\(|unordered_map\s*<|array\s*<|tuple\s*<|thread\b|mutex\b|atomic\s*<)")),
            ("<thread>/<mutex>/<atomic>/<chrono>/<unordered_map>", re.compile(r"#[ \t]*include[ \t]*<(?:thread|mutex|atomic|chrono|regex|tuple|unordered_map|unordered_set|array|type_traits|random|future|condition_variable|initializer_list)>")),
        ),
    ),
)


def _infer_min_cpp_standard_from_code(
    cpp_files: list[Any],
    artifacts: Any,
) -> tuple[str, str, list[str]]:
    """Infer the minimum ISO C++ standard floor required by unambiguous syntax/headers in source files."""
    if not cpp_files:
        return ("", "", [])
    evidence_by_std: dict[str, list[str]] = {}
    for df in cpp_files:
        code = artifacts.sanitized_code_by_file.get(df.path, "")
        raw = artifacts.raw_no_comments_by_file.get(df.path, "")
        if not code and not raw:
            continue
        for std_key, _disp, checks in _CPP_STD_FLOOR_SIGNALS:
            bucket = evidence_by_std.setdefault(std_key, [])
            if len(bucket) >= 3:
                continue
            for label, rx in checks:
                if label in bucket:
                    continue
                target_txt = raw if label.startswith("<") else code
                if rx.search(target_txt):
                    bucket.append(label)
                    if len(bucket) >= 3:
                        break
    for std_key, disp, _checks in _CPP_STD_FLOOR_SIGNALS:
        if evidence_by_std.get(std_key):
            return (std_key, disp, evidence_by_std[std_key])
    return ("c++98", "ISO C++98/03", ["nenhum recurso exclusivo de C++11+ observado"])


def load_cpp_knowledge() -> dict[str, Any]:
    """Load centralized offline C++ multi-standard compatibility knowledge."""
    return load_knowledge("cpp_standards")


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
            all_rules.setdefault(r.rule_id, r)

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

        # Collect language standards declared across projects + infer source-code minimum floor
        inferred_std_canon, inferred_std_disp, inferred_std_signals = _infer_min_cpp_standard_from_code(
            cpp_files, artifacts
        )
        declared_stds = sorted(
            {
                cd.language_standard
                for p in context.result.projects
                for cd in p.configurations.values()
                if cd.language_standard
            }
        )
        hop_arrow = " -> ".join(h.display for h in hops) if hops else f"{src_canon} -> {tgt_canon}"

        # Build concrete recommendations strictly derived from findings actually detected in THIS codebase
        concrete_recs: list[str] = []
        if new_findings:
            ranked = sorted(
                new_findings,
                key=lambda f: (-sev_rank.get(f.severity, 0), -len(f.evidence), f.rule_id),
            )
            for f in ranked[:5]:
                sample_file = ""
                if f.evidence and f.evidence[0].path:
                    sample_file = f" (ex.: `{Path(f.evidence[0].path).name}:{f.evidence[0].line_start or 1}`)"
                concrete_recs.append(
                    f"[{f.severity}] **{f.rule_id}** ({len(f.evidence)} ocorr.{sample_file}): {f.recommendation}"
                )
            if context.result.include_cycles:
                concrete_recs.append(
                    f"Quebrar {len(context.result.include_cycles)} ciclo(s) de `#include` detectado(s) usando forward declarations."
                )
        else:
            concrete_recs.append(
                f"Nenhum bloqueador lexical C++ foi detectado para a trilha `{src_canon}` -> `{tgt_canon}`; "
                "avançar diretamente para validação em compilação real no toolchain alvo."
            )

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
                    "inferred_min_standard": inferred_std_canon,
                    "inferred_min_standard_display": inferred_std_disp,
                    "inferred_standard_signals": inferred_std_signals,
                    "rules_evaluated": len(cpp_rules),
                },
                tables=tables,
                observed_facts=[
                    f"Perfil de evolução C++ avaliado: {hop_arrow} ({len(cpp_rules)} regras compatíveis com o alvo `{tgt_canon}`).",
                    f"Padrões C++ declarados nas configurações de projeto: {', '.join(declared_stds) or 'não especificado nos arquivos de build'}.",
                    f"Diretivas `#include` resolvidas: {context.result.coverage.includes_resolved} | não resolvidas: {context.result.coverage.includes_unresolved}.",
                    f"Ciclos de `#include` detectados: {len(context.result.include_cycles)}.",
                ],
                inferences=[
                    *(
                        [
                            f"Piso mínimo de padrão C++ inferido do código-fonte: {inferred_std_disp} "
                            f"(evidências: {', '.join(inferred_std_signals)}; inferência estática — o compilador pode usar um padrão superior)."
                        ]
                        if inferred_std_disp
                        else []
                    ),
                    *(
                        [
                            f"{len(ambiguous_headers)} header(s) `.h` sem contexto conclusivo foram avaliados conservadoramente como candidatos C++ com incerteza registrada."
                        ]
                        if ambiguous_headers
                        else []
                    ),
                ],
                recommendations=concrete_recs,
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
