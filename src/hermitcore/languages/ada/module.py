"""Dedicated Ada language static analysis module (Ada->Ada standard upgrade & Ada->C++ cross-language migration)."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.ada.lexer import (
    extract_ada_unit_name,
    extract_ada_with_clauses,
    strip_ada_comments_and_strings,
)
from hermitcore.languages.common.standards import (
    compute_upgrade_hops,
    get_standard_order,
    normalize_standard,
)
from hermitcore.models.audit import ComponentSection, DiscoveredFile
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.rules import RuleDefinition
from hermitcore.util.encoding import read_text_safely

ADA_ANALYTICAL_LIMITATION = (
    "Lexical and structural Ada analysis only: does not invoke GNAT/ASIS/Libadalang, "
    "does not perform semantic type resolution, overload checking, or full elaboration analysis."
)

_ADA_EXTS = (".ads", ".adb", ".ada")

ADA_RULES: tuple[RuleDefinition, ...] = (
    # --- Same-language Ada upgrade rules (Ada 83/95/2005/2012 -> newer Ada) ---
    RuleDefinition(
        rule_id="ADA-RESERVED-WORD-COLLISION",
        title="Identifier Colliding with Reserved Word Introduced in Target Ada Standard",
        description="Identifier name matches a reserved word added in Ada 95, Ada 2005, or Ada 2012 (e.g. protected, tagged, interface, overriding, some).",
        category="ada_upgrade",
        default_severity="High",
        default_confidence="Medium",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=None,
        message="Identifier collides with a reserved word introduced in the target Ada standard.",
        investigation_guidance="Rename the conflicting identifier before switching GNAT compiler flag to the target Ada standard.",
        false_positives="Code already written in the newer Ada standard where the keyword is used legitimately.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ADA-OBSOLESCENT-FEATURES",
        title="Obsolescent Ada Annex J Feature (pragma Interface / Ascii / Legacy Clause)",
        description="Code uses Annex J obsolescent Ada features such as `pragma Interface` or package `Ascii` (replaced by `Ada.Characters.Latin_1` and `pragma Import`/aspect `Import`).",
        category="ada_upgrade",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"\bpragma\s+Interface\b|\bAscii\s*\.",
        message="Obsolescent Ada Annex J construct detected.",
        investigation_guidance="Replace `Ascii.*` with `Ada.Characters.Latin_1.*` and `pragma Interface` with `pragma Import` or Ada 2012+ `with Import => True, Convention => ...`.",
        false_positives="User-defined package explicitly named Ascii.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ADA-UNCHECKED-LOWLEVEL",
        title="Unchecked Low-Level Ada Construct (Unchecked_Conversion / Unchecked_Deallocation / Address)",
        description="Code uses `Unchecked_Conversion`, `Unchecked_Deallocation`, `'Unchecked_Access`, or `System.Address_To_Access_Conversions`, bypassing Ada type/memory safety.",
        category="ada_upgrade",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"\b(?:Ada\.)?Unchecked_(?:Conversion|Deallocation)\b|'Unchecked_Access\b|\bAddress_To_Access_Conversions\b",
        message="Unchecked low-level Ada type/memory conversion detected.",
        investigation_guidance="Audit alignment, size, lifetime, and aliasing assumptions during Ada upgrade or when mapping to C++ (`std::bit_cast` / `std::unique_ptr`).",
        false_positives="Vetted hardware driver or FFI marshaling layers.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ADA-LEGACY-PRAGMA-ASPECT",
        title="Legacy Ada Pragma Candidate for Ada 2012/2022 Aspect Syntax",
        description="Legacy representation/concurrency pragmas (`pragma Priority`, `pragma Volatile`, `pragma Atomic`, `pragma Pack`, `pragma Inline`) can be modernized to Ada 2012/2022 aspect clauses (`with ... => ...`).",
        category="ada_upgrade",
        default_severity="Low",
        default_confidence="High",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"\bpragma\s+(?:Priority|Interrupt_Priority|Volatile|Atomic|Pack|Inline|Import|Export)\s*\(",
        message="Legacy Ada pragma detected (candidate for Ada 2012/2022 aspect syntax).",
        investigation_guidance="Optionally migrate to aspect specification syntax (`with Volatile, Atomic`) when targeting Ada 2012/2022.",
        false_positives="Pragmas intentionally retained for dual Ada 95 / Ada 2012 compilation.",
        validation_status="validated",
    ),
    # --- Cross-language Ada -> C++ migration rules ---
    RuleDefinition(
        rule_id="ADA-CPP-TASKING-RENDEZVOUS",
        title="Ada Tasking / Rendezvous / Protected Object Without Direct C++ Equivalent",
        description="Unit uses Ada built-in concurrency (`task`, `entry`, `accept`, `select`, `protected`, `requeue`), which has no 1:1 equivalent in the C++ Standard Library.",
        category="ada_to_cpp",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"\b(?:task\s+(?:type|body)|protected\s+(?:type|body)|accept\s+[A-Za-z_]\w*|requeue\s+[A-Za-z_]\w*)\b|^[ \t]*(?:task|protected|entry|select)\b",
        message="Ada tasking/rendezvous/protected concurrency construct detected (Tier 3 for Ada -> C++).",
        investigation_guidance="Design an explicit C++ concurrency architecture (`std::jthread`, `std::mutex`, `std::condition_variable`, or message queue/actor pattern) preserving scheduling and entry guard semantics.",
        false_positives="Identifier named `entry` or `select` in rare non-tasking contexts.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ADA-CPP-REPRESENTATION-CLAUSE",
        title="Ada Bit-Level Representation Clause or Hardware Address Overlay",
        description="Unit defines exact memory/bit layout (`for T use record ... at ... range ...` or `for X'Address use`), which cannot be blindly translated to C++ structs due to padding/endianness/UB.",
        category="ada_to_cpp",
        default_severity="High",
        default_confidence="High",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"\bfor\s+[A-Za-z_][A-Za-z0-9_.]*\s+use\s+record\b|\bfor\s+[A-Za-z_][A-Za-z0-9_.]*'Address\s+use\b|\bwith\s+Address\s*=>",
        message="Ada hardware/bit-level representation clause detected (Tier 3 for Ada -> C++).",
        investigation_guidance="Translate to explicit byte/bit serialization/deserialization helpers with endianness handling and `std::bit_cast`, never raw `#pragma pack` pointer casts.",
        false_positives="None for explicit `for ... use record` / `'Address` clauses.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ADA-CPP-CONSTRAINED-FIXED-TYPES",
        title="Ada Constrained Range, Modular, or Fixed-Point Types (Runtime Bounds Semantics)",
        description="Unit defines constrained scalar ranges (`range A .. B`), modular wrap-around types (`mod N`), or fixed-point types (`delta D`), which carry implicit semantics absent in built-in C++ scalars.",
        category="ada_to_cpp",
        default_severity="Medium",
        default_confidence="High",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"\b(?:sub)?type\s+[A-Za-z_]\w*\s+is\s+(?:new\s+[A-Za-z_][A-Za-z0-9_.]*\s+)?(?:range\s+[^;]+\.\.|mod\s+[^;]+|delta\s+[^;]+)",
        message="Ada constrained range, modular, or fixed-point type definition detected (Tier 2 for Ada -> C++).",
        investigation_guidance="Introduce strong-type C++ wrappers enforcing explicit bounds checks (throwing/handling out-of-range) or vetted fixed-point classes instead of raw `int`/`double`.",
        false_positives="Simple loop ranges are not matched; only explicit `type`/`subtype` declarations.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ADA-CPP-VARIANT-RECORD",
        title="Ada Discriminated Variant Record (Candidate for C++17 std::variant)",
        description="Unit declares a discriminated record with `case <discriminant> is when ...` variant parts.",
        category="ada_to_cpp",
        default_severity="Medium",
        default_confidence="Medium",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"\brecord\b[\s\S]{0,600}?\bcase\s+[A-Za-z_]\w*\s+is\s+when\b",
        message="Ada discriminated variant record detected (Tier 2 for Ada -> C++).",
        investigation_guidance="Map to C++17 `std::variant<...>` with `std::visit` and verify whether discriminants are mutable at runtime.",
        false_positives="Records with very large bodies or nested blocks outside variant definitions.",
        validation_status="validated",
    ),
    RuleDefinition(
        rule_id="ADA-CPP-GENERICS-SEPARATE",
        title="Ada Generic Unit or Separate Subunit Structure",
        description="Unit uses `generic` parameterization or `separate (...)` subunits, requiring translation to C++ templates/concepts and namespace/module boundaries.",
        category="ada_to_cpp",
        default_severity="Low",
        default_confidence="High",
        applicable_extensions=_ADA_EXTS,
        detection_method="lexical_ada",
        pattern=r"^[ \t]*generic\b|^[ \t]*separate[ \t]*\([^)]+\)",
        message="Ada generic unit or `separate` subunit detected (Tier 1/2 for Ada -> C++).",
        investigation_guidance="Translate Ada generics to C++20 templates constrained with `concept`/`requires`, and consolidate `separate` subunits into cohesive `.hpp`/`.cpp` translation units.",
        false_positives="None.",
        validation_status="validated",
    ),
)


def load_ada_knowledge() -> dict[str, Any]:
    """Load offline Ada standard timeline and Ada->C++ construct mapping knowledge."""
    pkg = resources.files("hermitcore.languages.ada")
    raw = json.loads((pkg / "knowledge.json").read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


class AdaLanguageModule:
    """Language module dedicated to Ada (`.ads`, `.adb`, `.ada`).

    Supports:
    - `Ada -> Ada newer` (`mode = "upgrade"`, e.g. `ada83`/`ada95` -> `ada2012`/`ada2022`)
    - `Ada -> C++` (`target_language = "cpp"`, `mode = "cross_language"`)
    - `audit_only` inventory mode
    """

    component_id = "language.ada"
    language_id = "ada"
    display_name = "Linguagem Ada"

    def get_rules(self) -> list[RuleDefinition]:
        return list(ADA_RULES)

    def _effective_profile(self, context: AnalysisContext) -> tuple[str, str, str, str]:
        mig = context.migration_profile
        lcfg = context.language_settings("ada")
        mode = str(lcfg.get("mode") or mig.effective_mode_for("ada")).strip().lower()
        target_lang = str(lcfg.get("target_language") or mig.effective_target_language("ada")).strip().lower()
        raw_src = str(lcfg.get("source_standard") or mig.source_standard or "auto")
        raw_tgt = str(lcfg.get("target_standard") or mig.target_standard or "ada2022")

        src_spec = normalize_standard("ada", raw_src)
        src_std = src_spec.canonical if src_spec else "auto"

        if target_lang == "ada":
            tgt_spec = normalize_standard("ada", raw_tgt) or normalize_standard("ada", "ada2022")
            tgt_std = tgt_spec.canonical if tgt_spec else "ada2022"
        else:
            tgt_spec = normalize_standard(target_lang, raw_tgt)
            tgt_std = tgt_spec.canonical if tgt_spec else raw_tgt
        return mode, target_lang, src_std, tgt_std

    def analyze(self, context: AnalysisContext, consolidator: AuditConsolidator) -> None:
        consolidator.register_rules(self.get_rules())
        result = context.result
        config = context.config
        kb = load_ada_knowledge()

        ada_files: list[DiscoveredFile] = [
            df
            for df in result.discovered_files
            if df.extension.lower() in _ADA_EXTS and df.status != "skipped_too_large"
        ]

        mode, target_lang, src_std, tgt_std = self._effective_profile(context)

        if not ada_files:
            consolidator.add_section(
                ComponentSection(
                    component_id=self.component_id,
                    dimension="language",
                    display_name=self.display_name,
                    summary="Nenhum arquivo-fonte Ada (`.ads`/`.adb`/`.ada`) foi detectado neste workspace.",
                    detected=False,
                    metrics={"ada_spec_files": 0, "ada_body_files": 0},
                    limitations=[ADA_ANALYTICAL_LIMITATION],
                )
            )
            return

        max_bytes = int(config.max_file_size_mb * 1024 * 1024)
        spec_files = [df for df in ada_files if df.extension.lower() == ".ads"]
        body_files = [df for df in ada_files if df.extension.lower() != ".ads"]

        # Read and sanitize all Ada files (read-only)
        code_by_file: dict[str, str] = {}
        raw_lines_by_file: dict[str, list[str]] = {}
        unit_name_by_file: dict[str, str] = {}
        with_deps_by_file: dict[str, list[str]] = {}
        unit_fan_in: dict[str, int] = {}

        for df in ada_files:
            try:
                dec = read_text_safely(Path(df.path), max_bytes=max_bytes, fallback_encoding=config.fallback_encoding)
            except Exception as exc:
                df.status = "parse_failed"
                df.notes = str(exc)
                result.coverage.files_parse_failed += 1
                result.coverage.partial_audit = True
                continue
            df.detected_language = "ada"
            df.encoding_used = dec.encoding_used
            df.encoding_replaced = dec.used_replacement
            df.status = "analyzed"
            result.coverage.files_analyzed += 1

            sanitized, _ = strip_ada_comments_and_strings(dec.text)
            code_by_file[df.path] = sanitized
            raw_lines_by_file[df.path] = dec.text.splitlines()
            uname = extract_ada_unit_name(sanitized, Path(df.path).stem)
            unit_name_by_file[df.path] = uname
            deps = extract_ada_with_clauses(sanitized)
            with_deps_by_file[df.path] = deps
            for dep in deps:
                unit_fan_in[dep.lower()] = unit_fan_in.get(dep.lower(), 0) + 1

        # Determine active rules based on migration direction
        is_ada_to_cpp = target_lang == "cpp" or mode == "cross_language"
        active_regex_rules: list[tuple[RuleDefinition, re.Pattern[str]]] = []
        for r in ADA_RULES:
            if not r.pattern:
                continue
            if r.category == "ada_to_cpp" and not is_ada_to_cpp:
                continue
            if r.category == "ada_upgrade" and is_ada_to_cpp and r.rule_id == "ADA-LEGACY-PRAGMA-ASPECT":
                continue
            if consolidator.is_rule_enabled(r.rule_id):
                active_regex_rules.append((r, re.compile(r.pattern, re.IGNORECASE | re.MULTILINE)))

        # Reserved-word collision regex for Ada->Ada standard upgrade
        reserved_regex: re.Pattern[str] | None = None
        new_reserved_words: list[str] = []
        if not is_ada_to_cpp and consolidator.is_rule_enabled("ADA-RESERVED-WORD-COLLISION"):
            src_ord = get_standard_order("ada", src_std, default_order=1983)
            tgt_ord = get_standard_order("ada", tgt_std, default_order=2022)
            rw_map: dict[str, list[str]] = kb.get("reserved_words_by_standard", {})
            for std_name, words in rw_map.items():
                w_ord = get_standard_order("ada", std_name, default_order=0)
                if src_ord < w_ord <= tgt_ord:
                    new_reserved_words.extend(words)
            if new_reserved_words:
                # Match identifier-like usage (e.g. `protected : Integer`, `procedure interface`, `:= tagged`)
                joined = "|".join(re.escape(w) for w in sorted(set(new_reserved_words)))
                reserved_regex = re.compile(
                    rf"\b(?:{joined})\s*:\s*[A-Za-z_]|:\s*=\s*(?:{joined})\b|\b(?:procedure|function|package)\s+(?:{joined})\b",
                    re.IGNORECASE,
                )

        # Evaluate rules per scope (project.id or unit file)
        rule_by_id = {r.rule_id: r for r in ADA_RULES}
        hits_by_key: dict[tuple[str, str], list[EvidenceItem]] = {}
        pids_by_key: dict[tuple[str, str], set[str]] = {}
        # Track per-scope tier signals for Ada->C++ wave planning
        scope_tier_signals: dict[str, set[str]] = {}
        scope_display_name: dict[str, str] = {}
        scope_projects: dict[str, list[Any]] = {}
        scope_units: dict[str, set[str]] = {}

        for df in ada_files:
            code = code_by_file.get(df.path)
            if code is None:
                continue
            lines = raw_lines_by_file.get(df.path, [])
            owning = context.projects_for_file(df.path)
            if owning:
                scope_key = owning[0].id
                scope_display_name[scope_key] = owning[0].name
                scope_projects[scope_key] = owning
            else:
                scope_key = f"__unit__:{df.path}"
                scope_display_name[scope_key] = unit_name_by_file.get(df.path, Path(df.path).name)
                scope_projects[scope_key] = []
            scope_units.setdefault(scope_key, set()).add(unit_name_by_file.get(df.path, Path(df.path).stem))
            scope_tier_signals.setdefault(scope_key, set())

            for rule, pat in active_regex_rules:
                for m in pat.finditer(code):
                    ln = code.count("\n", 0, m.start()) + 1
                    snip = lines[ln - 1].strip() if ln <= len(lines) else ""
                    key = (rule.rule_id, scope_key)
                    evs = hits_by_key.setdefault(key, [])
                    if len(evs) < 50:
                        evs.append(EvidenceItem(path=df.path, line_start=ln, line_end=ln, snippet=snip))
                    for op in owning:
                        pids_by_key.setdefault(key, set()).add(op.id)
                    scope_tier_signals[scope_key].add(rule.rule_id)

            if reserved_regex is not None:
                for m in reserved_regex.finditer(code):
                    ln = code.count("\n", 0, m.start()) + 1
                    snip = lines[ln - 1].strip() if ln <= len(lines) else ""
                    key = ("ADA-RESERVED-WORD-COLLISION", scope_key)
                    evs = hits_by_key.setdefault(key, [])
                    if len(evs) < 50:
                        evs.append(EvidenceItem(path=df.path, line_start=ln, line_end=ln, snippet=snip))
                    for op in owning:
                        pids_by_key.setdefault(key, set()).add(op.id)

        emitted = 0
        for (rule_id, scope_key), evs in sorted(hits_by_key.items()):
            rule = rule_by_id[rule_id]
            affected_pids = sorted(pids_by_key.get((rule_id, scope_key), set()))
            affected_projs = [context.project_by_id[pid] for pid in affected_pids if pid in context.project_by_id]
            affected_pnames = sorted({p.name for p in affected_projs})
            consumer_cnt = context.downstream_consumer_count(affected_projs)
            eff_sev = (
                "Informational"
                if mode == "audit_only" and rule.default_severity in ("Low", "Medium")
                else consolidator.effective_severity(rule_id, rule.default_severity)
            )
            finding = Finding(
                finding_id="F-TMP",
                rule_id=rule_id,
                title=rule.title,
                description=f"{rule.message} ({len(evs)} occurrence(s) recorded).",
                category=rule.category,
                severity=eff_sev,
                confidence=rule.default_confidence,
                status="Confirmed" if rule.default_confidence == "High" else "Suspected",
                evidence=evs,
                affected_projects=affected_pnames,
                affected_project_ids=affected_pids,
                affected_solutions=context.solutions_for_projects(affected_projs),
                impact=rule.description,
                recommendation=rule.investigation_guidance,
                false_positive_notes=rule.false_positives,
                effort_estimate=estimate_rule_effort(
                    occurrences=len(evs),
                    consumer_count=consumer_cnt,
                    severity=eff_sev,
                    confidence=rule.default_confidence,
                ),
                origin_component=self.component_id,
                origin_dimension="language",
                evidence_nature="observed_fact" if rule.default_confidence == "High" else "inference",
                limitations=ADA_ANALYTICAL_LIMITATION,
            )
            if consolidator.add_finding(finding) is not None:
                emitted += 1

        # Build structured tables adapted to the configured migration direction
        tables: list[dict[str, Any]] = []
        observed_facts = [
            f"Unidades Ada analisadas: {len(spec_files)} spec(s) `.ads` e {len(body_files)} body/source(s) `.adb`/`.ada`.",
            f"Direção configurada: `ada` ({src_std}) -> `{target_lang}` ({tgt_std}) [modo `{mode}`].",
        ]
        recommendations: list[str] = []

        if is_ada_to_cpp:
            # Wave & Tier readiness table per project/unit
            wave_rows: list[list[str]] = []
            for skey, signals in sorted(scope_tier_signals.items(), key=lambda x: scope_display_name.get(x[0], "").lower()):
                projs = scope_projects.get(skey, [])
                consumers = context.downstream_consumer_count(projs)
                if not projs:
                    consumers = sum(unit_fan_in.get(u.lower(), 0) for u in scope_units.get(skey, set()))
                has_tier3 = bool(signals & {"ADA-CPP-TASKING-RENDEZVOUS", "ADA-CPP-REPRESENTATION-CLAUSE"})
                has_tier2 = bool(signals & {"ADA-CPP-CONSTRAINED-FIXED-TYPES", "ADA-CPP-VARIANT-RECORD", "ADA-UNCHECKED-LOWLEVEL"})
                if has_tier3:
                    tier = "Tier 3 (Tasking / Hardware Layout)"
                    wave = "Wave 4 (Redesenho Concorrente/ABI)"
                elif has_tier2:
                    tier = "Tier 2 (Semântica Forte / Tipos)"
                    wave = "Wave 3 (Wrappers Strong-Type / Variant)"
                elif consumers == 0:
                    tier = "Tier 1 (Lógica Sequencial Pura)"
                    wave = "Wave 1 (Folha — Quick Win)"
                else:
                    tier = "Tier 1 (Base Compartilhada)"
                    wave = "Wave 2 (Fronteira C/C++ + Interfaces)"
                wave_rows.append(
                    [
                        scope_display_name.get(skey, skey),
                        tier,
                        wave,
                        str(consumers),
                        ", ".join(sorted(signals)) or "Nenhum bloqueador de alto risco",
                    ]
                )
            wave_rows.sort(key=lambda r: (r[2], r[0].lower()))
            if wave_rows:
                tables.append(
                    {
                        "title": f"Plano Gradual Ada -> {target_lang.upper()} ({tgt_std}) por Tier e Onda",
                        "headers": ["Projeto / Unidade", "Classificação (Tier)", "Onda Recomendada", "Consumidores", "Sinais Detectados"],
                        "rows": wave_rows[:40],
                    }
                )

            # Construct mapping table (Ada -> C++)
            ada_cpp_map: dict[str, dict[str, Any]] = kb.get("ada_to_cpp_mapping", {})
            map_rows: list[list[str]] = []
            for entry in ada_cpp_map.values():
                map_rows.append(
                    [
                        f"Tier {entry.get('tier', 1)}",
                        str(entry.get("ada_construct", "")),
                        str(entry.get("cpp_equivalent", "")),
                        str(entry.get("min_cpp_std", "")),
                        str(entry.get("semantic_risks", "")),
                    ]
                )
            if map_rows:
                tables.append(
                    {
                        "title": "Mapa de Equivalência Ada -> C++ Moderno e Riscos Semânticos",
                        "headers": ["Tier", "Construção Ada", "Equivalente C++ Recomendado", "C++ Mín.", "Riscos Semânticos"],
                        "rows": map_rows,
                    }
                )
            recommendations.extend(
                [
                    "Iniciar a migração Ada -> C++ pelas unidades folha Tier 1 (Wave 1), mantendo interoperabilidade via `pragma Export(C, ...)` / `extern \"C\"` durante a convivência.",
                    "Para tipos com faixa (`range`), `mod` e ponto fixo (`delta`), introduzir strong-types C++ com verificação explícita antes de portar algoritmos críticos.",
                    "Isolar unidades Tier 3 (`task`/`protected`/representation clauses) para redesenho concorrente e serialização explícita na Wave 4.",
                ]
            )
        else:
            # Same-language Ada upgrade table
            hops = compute_upgrade_hops("ada", None if src_std == "auto" else src_std, tgt_std)
            switches: dict[str, str] = kb.get("compiler_switches", {})
            rw_map = kb.get("reserved_words_by_standard", {})
            hop_rows: list[list[str]] = []
            for h in hops:
                rws = ", ".join(rw_map.get(h.canonical, [])) or "-"
                hop_rows.append([h.display, switches.get(h.canonical, "-"), rws])
            if hop_rows:
                tables.append(
                    {
                        "title": f"Trilha de Upgrade Incremental Ada ({src_std} -> {tgt_std})",
                        "headers": ["Padrão Ada", "Flag GNAT", "Novas Palavras Reservadas Introduzidas"],
                        "rows": hop_rows,
                    }
                )
            hop_arrow = " -> ".join(h.display for h in hops) if hops else f"{src_std} -> {tgt_std}"
            observed_facts.append(f"Trilha de padrões Ada avaliada: {hop_arrow}.")
            recommendations.extend(
                [
                    f"Avançar o compilador GNAT em saltos incrementais ({hop_arrow}), eliminando colisões de palavras reservadas e recursos obsolescentes do Anexo J.",
                    "Revisar todos os pontos de `Unchecked_Conversion` / `Unchecked_Deallocation` e migrar pragmas legados para sintaxe de aspectos (Ada 2012/2022) quando aplicável.",
                ]
            )

        consolidator.add_section(
            ComponentSection(
                component_id=self.component_id,
                dimension="language",
                display_name=self.display_name,
                summary=(
                    f"Analisados {len(spec_files)} arquivo(s) `.ads` e {len(body_files)} arquivo(s) `.adb`/`.ada` "
                    f"(direção: `ada` [{src_std}] -> `{target_lang}` [{tgt_std}], modo `{mode}`); "
                    f"{emitted} finding(s) emitido(s)."
                ),
                detected=True,
                metrics={
                    "ada_spec_files": len(spec_files),
                    "ada_body_files": len(body_files),
                    "findings_emitted": emitted,
                    "source_standard": src_std,
                    "target_language": target_lang,
                    "target_standard": tgt_std,
                    "migration_mode": mode,
                },
                tables=tables,
                observed_facts=observed_facts,
                recommendations=recommendations,
                limitations=[ADA_ANALYTICAL_LIMITATION],
                raw_data={
                    "mode": mode,
                    "source_standard": src_std,
                    "target_language": target_lang,
                    "target_standard": tgt_std,
                },
            )
        )
