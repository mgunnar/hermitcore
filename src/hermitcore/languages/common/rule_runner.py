"""Shared lexical regex rule evaluator (Stage 4 of the HermitCore rule pipeline).

Input -> Output Flow
--------------------
1. Filter & compile rules: keeps only rules enabled in `AuditConsolidator` with `detection_method`
   in `("regex_code", "regex_raw")` and a valid, non-empty regex `pattern` (cached via `lru_cache`).
2. Index by extension: buckets compiled rules by lowercase file extension (plus universal rules
   with empty `applicable_extensions`) to avoid redundant regex scans on unrelated file types.
3. Select sanitized haystack per file (from `LexicalScanArtifacts`):
   - `regex_code` -> `sanitized_code_by_file` (comments and string literals stripped; line count preserved).
   - `regex_raw`  -> `raw_no_comments_by_file` (comments stripped; string literals preserved).
4. Match & capture evidence: maps byte offsets to 1-based line numbers in O(log N) via `bisect_left`,
   grabs original raw source snippet, attaches active preprocessor guards (`line_guards_by_file`),
   and caps evidences at `MAX_EVIDENCE_PER_SCOPE` (100) per `(rule_id, scope_key)`.
5. Scope & downgrade heuristics: groups hits by `(rule_id, owning_project_scope)` and downgrades
   status to `NeedsReview` when all occurrences are guarded by `_M_IX86` or come from ambiguous `.h` files.
6. Submit to `AuditConsolidator.add_finding()` for deduplication and override enforcement.
   When `RuleTraceFilter` is active, emits structured trace events explaining hits, misses, and skips.
"""

from __future__ import annotations

from bisect import bisect_left
from functools import lru_cache
import logging
import re
from typing import Iterable

from hermitcore.analyzers.effort import estimate_rule_effort
from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.languages.common.lexer import LexicalScanArtifacts
from hermitcore.models.audit import DiscoveredFile
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.models.project import Project
from hermitcore.rules import RuleDefinition
from hermitcore.util.debug_trace import emit_trace_event, get_active_rule_trace

MAX_EVIDENCE_PER_SCOPE = 100
_LEXICAL_METHODS: frozenset[str] = frozenset({"regex_code", "regex_raw"})
_RULE_LOGGER = logging.getLogger("hermitcore.rules.lexical")

CompiledRule = tuple[RuleDefinition, re.Pattern[str]]


@lru_cache(maxsize=1024)
def _compile_rule_pattern(pattern: str) -> re.Pattern[str]:
    """Compile and cache a multiline regex pattern deterministically."""
    return re.compile(pattern, re.MULTILINE)


def _newline_offsets(text: str) -> list[int]:
    """Return sorted 0-based indices of all newline characters in `text`."""
    offsets: list[int] = []
    pos = text.find("\n")
    while pos != -1:
        offsets.append(pos)
        pos = text.find("\n", pos + 1)
    return offsets


def _line_number_at(newline_offsets: list[int], char_index: int) -> int:
    """Convert a 0-based string offset into a 1-based line number in O(log N)."""
    return bisect_left(newline_offsets, char_index) + 1


def _index_compiled_rules(
    rules: Iterable[RuleDefinition],
    consolidator: AuditConsolidator,
    context: AnalysisContext,
) -> tuple[dict[str, list[CompiledRule]], list[CompiledRule], dict[str, RuleDefinition]]:
    """Filter, compile, and bucket enabled lexical rules by applicable file extension."""
    rules_by_ext: dict[str, list[CompiledRule]] = {}
    universal_rules: list[CompiledRule] = []
    rule_by_id: dict[str, RuleDefinition] = {}

    for rule in rules:
        if not consolidator.is_rule_enabled(rule.rule_id):
            emit_trace_event(
                _RULE_LOGGER,
                "rule.skipped",
                rule_id=rule.rule_id,
                details={"reason": "disabled"},
                global_rule_event=True,
            )
            continue
        if rule.detection_method not in _LEXICAL_METHODS:
            emit_trace_event(
                _RULE_LOGGER,
                "rule.skipped",
                rule_id=rule.rule_id,
                details={"reason": "non_lexical_method", "detection_method": rule.detection_method},
                global_rule_event=True,
            )
            continue
        if not rule.pattern:
            emit_trace_event(
                _RULE_LOGGER,
                "rule.skipped",
                rule_id=rule.rule_id,
                details={"reason": "no_pattern"},
                global_rule_event=True,
            )
            continue
        try:
            regex = _compile_rule_pattern(rule.pattern)
        except re.error as exc:
            context.logger.warning(
                "Skipping lexical rule '%s' due to invalid regex pattern: %s",
                rule.rule_id,
                exc,
            )
            emit_trace_event(
                _RULE_LOGGER,
                "rule.skipped",
                rule_id=rule.rule_id,
                details={"reason": "invalid_regex", "error": str(exc)},
                global_rule_event=True,
            )
            continue

        entry: CompiledRule = (rule, regex)
        rule_by_id[rule.rule_id] = rule
        if not rule.applicable_extensions:
            universal_rules.append(entry)
        else:
            for ext in dict.fromkeys(e.strip().lower() for e in rule.applicable_extensions if e.strip()):
                rules_by_ext.setdefault(ext, []).append(entry)

    return rules_by_ext, universal_rules, rule_by_id


def _resolve_file_scope(
    df: DiscoveredFile,
    context: AnalysisContext,
    proj_by_name_fallback: dict[str, list[Project]],
) -> tuple[list[Project], str]:
    owning_projs = list(context.projects_for_file(df.path))
    if not owning_projs and df.owning_projects:
        for name in df.owning_projects:
            cands = proj_by_name_fallback.get(name, [])
            if len(cands) == 1:
                owning_projs.append(cands[0])

    if len(owning_projs) == 1:
        scope_key = owning_projs[0].id
    elif owning_projs:
        scope_key = ",".join(sorted(p.id for p in owning_projs))
    else:
        scope_key = f"__unowned__:{df.path}"
    return owning_projs, scope_key


def _build_consolidated_finding(
    *,
    rule: RuleDefinition,
    evidences: list[EvidenceItem],
    affected_pids: list[str],
    ambig: bool,
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    origin_component: str,
    origin_dimension: str,
    limitations_note: str,
) -> Finding:
    affected_projs = [context.project_by_id[pid] for pid in affected_pids if pid in context.project_by_id]
    affected_p_names = sorted({p.name for p in affected_projs})
    affected_sols = context.solutions_for_projects(affected_projs)
    consumer_cnt = context.downstream_consumer_count(affected_projs)

    all_guarded_x86 = bool(evidences) and all("_M_IX86" in (e.context or "") for e in evidences)

    if rule.category == "modernization_candidate":
        status = "NeedsReview"
        ev_nature = "recommendation"
    elif all_guarded_x86 or ambig:
        status = "NeedsReview"
        ev_nature = "inference"
        emit_trace_event(
            _RULE_LOGGER,
            "rule.downgraded",
            rule_id=rule.rule_id,
            file_path=evidences[0].path if evidences else "",
            details={
                "status": status,
                "all_guarded_x86": all_guarded_x86,
                "ambiguous_header": ambig,
            },
        )
    elif rule.default_confidence == "High":
        status = "Confirmed"
        ev_nature = "observed_fact"
    else:
        status = "Suspected"
        ev_nature = "inference"

    lim = limitations_note
    if ambig:
        lim = (
            f"{limitations_note} Hit includes ambiguous .h header(s) "
            "whose C/C++ language could not be determined statically."
        )

    distinct_file_count = len({ev.path for ev in evidences if ev.path}) or 1
    eff_sev = consolidator.effective_severity(rule.rule_id, rule.effective_severity)
    return Finding(
        finding_id="F-TMP",
        rule_id=rule.rule_id,
        title=rule.title,
        description=f"{rule.message} ({len(evidences)} occurrence(s) recorded).",
        category=rule.category,
        severity=eff_sev,
        confidence="Medium" if (ambig and rule.default_confidence == "High") else rule.default_confidence,
        status=status,
        evidence=evidences,
        affected_projects=affected_p_names,
        affected_project_ids=affected_pids,
        affected_solutions=affected_sols,
        impact=rule.description,
        recommendation=rule.investigation_guidance,
        false_positive_notes=rule.false_positives,
        effort_estimate=estimate_rule_effort(
            occurrences=len(evidences),
            consumer_count=consumer_cnt,
            severity=eff_sev,
            confidence=rule.default_confidence,
            rule_id=rule.rule_id,
            category=rule.category,
            distinct_files=distinct_file_count,
            effort_profile=getattr(rule, "effort_profile", ""),
        ),
        origin_component=origin_component,
        origin_dimension=origin_dimension,
        evidence_nature=ev_nature,
        limitations=lim,
    )


def _trace_extension_skips(
    rule_by_id: dict[str, RuleDefinition],
    ext_l: str,
    file_path: str,
) -> None:
    for rule in rule_by_id.values():
        if rule.applicable_extensions and ext_l not in rule.applicable_extensions:
            emit_trace_event(
                _RULE_LOGGER,
                "rule.skipped",
                rule_id=rule.rule_id,
                file_path=file_path,
                details={
                    "reason": "extension_mismatch",
                    "file_extension": ext_l,
                    "applicable_extensions": list(rule.applicable_extensions),
                },
            )


def evaluate_lexical_rules(
    *,
    files: Iterable[DiscoveredFile],
    rules: Iterable[RuleDefinition],
    artifacts: LexicalScanArtifacts,
    context: AnalysisContext,
    consolidator: AuditConsolidator,
    origin_component: str,
    origin_dimension: str,
    limitations_note: str,
) -> int:
    """Evaluate compiled regex rules over selected files and submit consolidated findings."""
    rules_by_ext, universal_rules, rule_by_id = _index_compiled_rules(rules, consolidator, context)
    if not rule_by_id:
        return 0

    trace_active = get_active_rule_trace().enabled

    rule_hits: dict[tuple[str, str], list[EvidenceItem]] = {}
    rule_project_ids: dict[tuple[str, str], set[str]] = {}
    rule_ambiguous_headers: dict[tuple[str, str], bool] = {}

    proj_by_name_fallback: dict[str, list[Project]] = {}
    for p in context.result.projects:
        proj_by_name_fallback.setdefault(p.name, []).append(p)

    for df in files:
        no_comments_or_strings = artifacts.sanitized_code_by_file.get(df.path)
        no_comments = artifacts.raw_no_comments_by_file.get(df.path)
        if no_comments_or_strings is None or no_comments is None:
            if trace_active:
                emit_trace_event(
                    _RULE_LOGGER,
                    "file.skipped",
                    file_path=df.path,
                    details={"reason": "missing_lexical_artifact", "origin": origin_component},
                )
            continue

        ext_l = df.extension.lower()
        if trace_active:
            _trace_extension_skips(rule_by_id, ext_l, df.path)

        ext_rules = rules_by_ext.get(ext_l)
        if not ext_rules and not universal_rules:
            continue

        applicable = (ext_rules or []) + universal_rules if (ext_rules and universal_rules) else (ext_rules or universal_rules)
        raw_lines = artifacts.raw_lines_by_file.get(df.path, [])
        line_guards = artifacts.line_guards_by_file.get(df.path, {})
        owning_projs, scope_key = _resolve_file_scope(df, context, proj_by_name_fallback)
        is_ambiguous = df.detected_language == "ambiguous_c_or_cpp"

        nl_cache: dict[str, list[int]] = {}

        for rule, regex in applicable:
            method = rule.detection_method
            haystack = no_comments_or_strings if method == "regex_code" else no_comments
            if not haystack:
                if trace_active:
                    emit_trace_event(
                        _RULE_LOGGER,
                        "rule.no_match",
                        rule_id=rule.rule_id,
                        file_path=df.path,
                        details={"detection_method": method, "reason": "empty_haystack"},
                    )
                continue

            nl_offsets: list[int] | None = nl_cache.get(method)
            file_match_count = 0
            for match in regex.finditer(haystack):
                file_match_count += 1
                if nl_offsets is None:
                    nl_offsets = _newline_offsets(haystack)
                    nl_cache[method] = nl_offsets

                line_start = _line_number_at(nl_offsets, match.start())
                line_end = _line_number_at(nl_offsets, match.end())
                raw_snippet = raw_lines[line_start - 1].strip() if line_start <= len(raw_lines) else ""
                guard_ctx = line_guards.get(line_start, "")
                key = (rule.rule_id, scope_key)
                ev_list = rule_hits.setdefault(key, [])
                capped = len(ev_list) >= MAX_EVIDENCE_PER_SCOPE
                if not capped:
                    ev_list.append(
                        EvidenceItem(
                            path=df.path,
                            line_start=line_start,
                            line_end=line_end,
                            snippet=raw_snippet,
                            context=guard_ctx,
                        )
                    )
                if trace_active:
                    emit_trace_event(
                        _RULE_LOGGER,
                        "rule.match",
                        rule_id=rule.rule_id,
                        file_path=df.path,
                        details={
                            "line_start": line_start,
                            "line_end": line_end,
                            "detection_method": method,
                            "guard": guard_ctx,
                            "capped": capped,
                        },
                    )
                pids = rule_project_ids.setdefault(key, set())
                for op in owning_projs:
                    pids.add(op.id)
                if is_ambiguous:
                    rule_ambiguous_headers[key] = True

            if trace_active and file_match_count == 0:
                emit_trace_event(
                    _RULE_LOGGER,
                    "rule.no_match",
                    rule_id=rule.rule_id,
                    file_path=df.path,
                    details={"detection_method": method},
                )

    emitted = 0
    for (rule_id, scope_key), evidences in sorted(rule_hits.items()):
        finding = _build_consolidated_finding(
            rule=rule_by_id[rule_id],
            evidences=evidences,
            affected_pids=sorted(rule_project_ids.get((rule_id, scope_key), set())),
            ambig=rule_ambiguous_headers.get((rule_id, scope_key), False),
            context=context,
            consolidator=consolidator,
            origin_component=origin_component,
            origin_dimension=origin_dimension,
            limitations_note=limitations_note,
        )
        if consolidator.add_finding(finding) is not None:
            emitted += 1
    return emitted
