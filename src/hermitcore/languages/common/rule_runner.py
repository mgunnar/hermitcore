"""Shared lexical regex rule evaluator used by language modules and platform lexical checks."""

from __future__ import annotations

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
    compiled: list[tuple[RuleDefinition, re.Pattern[str]]] = []
    for r in rules:
        if not consolidator.is_rule_enabled(r.rule_id) or not r.pattern:
            continue
        if r.detection_method in ("regex_code", "regex_raw"):
            compiled.append((r, re.compile(r.pattern, re.MULTILINE)))

    if not compiled:
        return 0

    rule_by_id: dict[str, RuleDefinition] = {r.rule_id: r for r, _ in compiled}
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
            continue
        raw_lines = artifacts.raw_lines_by_file.get(df.path, [])
        line_guards = artifacts.line_guards_by_file.get(df.path, {})
        ext_l = df.extension.lower()

        owning_projs = context.projects_for_file(df.path)
        if not owning_projs and df.owning_projects:
            for n in df.owning_projects:
                cands = proj_by_name_fallback.get(n, [])
                if len(cands) == 1:
                    owning_projs.append(cands[0])

        scope_key = (
            owning_projs[0].id
            if len(owning_projs) == 1
            else (",".join(sorted(p.id for p in owning_projs)) if owning_projs else f"__unowned__:{df.path}")
        )
        is_ambiguous = df.detected_language == "ambiguous_c_or_cpp"

        for rule, regex in compiled:
            if rule.applicable_extensions and ext_l not in rule.applicable_extensions:
                continue
            haystack = no_comments_or_strings if rule.detection_method == "regex_code" else no_comments
            for match in regex.finditer(haystack):
                line_start = haystack.count("\n", 0, match.start()) + 1
                line_end = haystack.count("\n", 0, match.end()) + 1
                raw_snippet = raw_lines[line_start - 1].strip() if line_start <= len(raw_lines) else ""
                guard_ctx = line_guards.get(line_start, "")
                key = (rule.rule_id, scope_key)
                ev_list = rule_hits.setdefault(key, [])
                if len(ev_list) < 100:
                    ev_list.append(
                        EvidenceItem(
                            path=df.path,
                            line_start=line_start,
                            line_end=line_end,
                            snippet=raw_snippet,
                            context=guard_ctx,
                        )
                    )
                pids = rule_project_ids.setdefault(key, set())
                for op in owning_projs:
                    pids.add(op.id)
                if is_ambiguous:
                    rule_ambiguous_headers[key] = True

    emitted = 0
    for (rule_id, scope_key), evidences in sorted(rule_hits.items()):
        rule = rule_by_id[rule_id]
        affected_pids = sorted(rule_project_ids.get((rule_id, scope_key), set()))
        affected_projs = [context.project_by_id[pid] for pid in affected_pids if pid in context.project_by_id]
        affected_p_names = sorted({p.name for p in affected_projs})
        affected_sols = context.solutions_for_projects(affected_projs)
        consumer_cnt = context.downstream_consumer_count(affected_projs)

        all_guarded_x86 = bool(evidences) and all("_M_IX86" in (e.context or "") for e in evidences)
        ambig = rule_ambiguous_headers.get((rule_id, scope_key), False)

        if rule.category == "modernization_candidate":
            status = "NeedsReview"
            ev_nature = "recommendation"
        elif all_guarded_x86 or ambig:
            status = "NeedsReview"
            ev_nature = "inference"
        elif rule.default_confidence == "High":
            status = "Confirmed"
            ev_nature = "observed_fact"
        else:
            status = "Suspected"
            ev_nature = "inference"

        lim = limitations_note
        if ambig:
            lim = f"{limitations_note} Hit includes ambiguous .h header(s) whose C/C++ language could not be determined statically."

        distinct_file_count = len({ev.path for ev in evidences if ev.path}) or 1
        eff_sev = consolidator.effective_severity(rule.rule_id, rule.effective_severity)
        finding = Finding(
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
        if consolidator.add_finding(finding) is not None:
            emitted += 1
    return emitted
