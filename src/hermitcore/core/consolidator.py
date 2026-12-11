"""Global audit consolidator: deduplicates findings and edges while preserving provenance and evidence."""

from __future__ import annotations

from typing import Iterable

from hermitcore.config import AuditConfig
from hermitcore.models.audit import AuditResult, ComponentSection, UnresolvedReference
from hermitcore.models.dependency import DependencyEdge
from hermitcore.models.finding import EvidenceItem, Finding
import logging

from hermitcore.rules import LoadedCatalog, RuleDefinition
from hermitcore.util.debug_trace import emit_trace_event

_CONSOLIDATOR_LOGGER = logging.getLogger("hermitcore.consolidator")

_SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
_CONF_RANK = {"High": 0, "Medium": 1, "Low": 2}
_STATUS_RANK = {"Confirmed": 0, "Suspected": 1, "NeedsReview": 2, "Unknown": 3}


class AuditConsolidator:
    """Central consolidation point for findings, dependency edges, and component sections.

    Responsibilities:
    - Enforces user `[rules."<ID>"]` enable/disable and severity overrides across ALL
      dimensions (Core, language modules, technology plugins, build integrations, platforms).
    - Deduplicates findings referencing the same `(rule_id, project_scope, config_scope)`,
      merging evidence items and recording multiple contributing origins.
    - Deduplicates dependency edges while retaining traceable evidence and highest confidence.
    - Stores `ComponentSection`s in deterministic order for agnostic reporting/PDF generation.
    """

    def __init__(
        self,
        result: AuditResult,
        catalog: LoadedCatalog,
        config: AuditConfig | None = None,
    ) -> None:
        self.result = result
        self.catalog = catalog
        self.config = config
        self._extra_rules: dict[str, RuleDefinition] = {}
        self._findings_by_key: dict[tuple[str, tuple[str, ...], tuple[str, ...]], Finding] = {}
        self._edges_by_key: dict[tuple[str, str, str, str], DependencyEdge] = {}
        self._unresolved_keys: set[tuple[str, str, str, str, int | None]] = set()
        self._sections_by_id: dict[str, ComponentSection] = {}

        # Index any pre-existing items already on `result`
        for existing_f in result.findings:
            self._findings_by_key[self._finding_dedup_key(existing_f)] = existing_f
        for existing_e in result.dependency_edges:
            self._edges_by_key[self._edge_dedup_key(existing_e)] = existing_e
        for existing_u in result.unresolved_references:
            self._unresolved_keys.add(self._unresolved_key(existing_u))
        for existing_s in result.component_sections:
            self._sections_by_id[existing_s.component_id] = existing_s

    def register_rules(self, rules: Iterable[RuleDefinition]) -> None:
        """Register component-owned rules into the effective catalog applying user overrides."""
        overrides = self.config.rule_overrides if self.config else {}
        for rule in rules:
            ov = overrides.get(rule.rule_id)
            effective_rule = rule
            if ov is not None:
                effective_rule = RuleDefinition(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    description=rule.description,
                    category=rule.category,
                    default_severity=ov.severity_override or rule.default_severity,
                    default_confidence=rule.default_confidence,
                    applicable_extensions=rule.applicable_extensions,
                    detection_method=rule.detection_method,
                    pattern=rule.pattern,
                    message=rule.message,
                    investigation_guidance=rule.investigation_guidance,
                    false_positives=rule.false_positives,
                    validation_status=rule.validation_status,
                    enabled=ov.enabled,
                    override_justification=ov.justification,
                )
            self._extra_rules[effective_rule.rule_id] = effective_rule
            if effective_rule.rule_id not in self.catalog.rules:
                self.catalog.rules[effective_rule.rule_id] = effective_rule

    def is_rule_enabled(self, rule_id: str) -> bool:
        """Check whether `rule_id` is enabled after applying user overrides."""
        if self.config and rule_id in self.config.rule_overrides:
            return self.config.rule_overrides[rule_id].enabled
        rule = self._extra_rules.get(rule_id) or self.catalog.get_rule(rule_id)
        if rule is not None:
            return rule.enabled
        return True

    def findings_for_component(self, origin_component: str) -> list[Finding]:
        """Return findings currently consolidated from `origin_component`."""
        return [
            f
            for f in self._findings_by_key.values()
            if f.origin_component == origin_component
        ]

    def effective_severity(self, rule_id: str, fallback: str) -> str:
        if self.config and rule_id in self.config.rule_overrides:
            ov = self.config.rule_overrides[rule_id]
            if ov.severity_override:
                return ov.severity_override
        rule = self._extra_rules.get(rule_id) or self.catalog.get_rule(rule_id)
        if rule is not None:
            return rule.effective_severity
        return fallback

    @staticmethod
    def _finding_dedup_key(f: Finding) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
        if f.affected_project_ids:
            proj_scope = tuple(sorted(set(f.affected_project_ids)))
        elif f.affected_projects:
            proj_scope = tuple(sorted(set(f.affected_projects)))
        else:
            # Unowned / file-scoped finding: key by first evidence path or title so distinct files don't collide
            proj_scope = (f.evidence[0].path,) if f.evidence else (f.title,)
        cfg_scope = tuple(sorted(set(f.affected_configurations)))
        return (f.rule_id, proj_scope, cfg_scope)

    @staticmethod
    def _edge_dedup_key(e: DependencyEdge) -> tuple[str, str, str, str]:
        tgt = e.target_id or f"unresolved::{(e.unresolved_target or '').lower()}"
        return (e.source_id, tgt, e.edge_type, e.context)

    @staticmethod
    def _unresolved_key(u: UnresolvedReference) -> tuple[str, str, str, str, int | None]:
        return (u.source_id, u.source_path, u.reference_type, u.raw_reference, u.line_number)

    def add_finding(
        self,
        finding: Finding,
        dedup_key: tuple[str, tuple[str, ...], tuple[str, ...]] | None = None,
    ) -> Finding | None:
        """Add or merge a finding into `self.result.findings`, respecting rule overrides."""
        first_path = finding.evidence[0].path if finding.evidence else ""
        if not self.is_rule_enabled(finding.rule_id):
            emit_trace_event(
                _CONSOLIDATOR_LOGGER,
                "consolidator.suppressed_disabled",
                rule_id=finding.rule_id,
                file_path=first_path,
                details={"origin": finding.origin_component},
                global_rule_event=True,
            )
            return None

        orig_severity = finding.severity
        finding.severity = self.effective_severity(finding.rule_id, finding.severity)
        if finding.severity != orig_severity:
            emit_trace_event(
                _CONSOLIDATOR_LOGGER,
                "consolidator.severity_overridden",
                rule_id=finding.rule_id,
                file_path=first_path,
                details={"from": orig_severity, "to": finding.severity},
            )
        if self.config and finding.rule_id in self.config.rule_overrides:
            custom_name = (self.config.rule_overrides[finding.rule_id].display_name or "").strip()
            if custom_name:
                finding.title = custom_name

        key = dedup_key or self._finding_dedup_key(finding)
        existing = self._findings_by_key.get(key)
        if existing is None:
            self._findings_by_key[key] = finding
            self.result.findings.append(finding)
            emit_trace_event(
                _CONSOLIDATOR_LOGGER,
                "consolidator.accepted",
                rule_id=finding.rule_id,
                file_path=first_path,
                details={
                    "severity": finding.severity,
                    "evidence_count": len(finding.evidence),
                    "origin": finding.origin_component,
                },
            )
            return finding

        emit_trace_event(
            _CONSOLIDATOR_LOGGER,
            "consolidator.merged_duplicate",
            rule_id=finding.rule_id,
            file_path=first_path,
            details={
                "incoming_evidence": len(finding.evidence),
                "existing_evidence": len(existing.evidence),
                "origin": finding.origin_component,
            },
        )

        # Merge evidence without duplicates (capped at 100 items)
        seen_ev = {
            (ev.path, ev.line_start, ev.snippet, ev.property_name) for ev in existing.evidence
        }
        for ev in finding.evidence:
            sig = (ev.path, ev.line_start, ev.snippet, ev.property_name)
            if sig not in seen_ev and len(existing.evidence) < 100:
                existing.evidence.append(ev)
                seen_ev.add(sig)

        # Merge scope collections deterministically
        existing.affected_projects = sorted(set(existing.affected_projects) | set(finding.affected_projects))
        existing.affected_project_ids = sorted(
            set(existing.affected_project_ids) | set(finding.affected_project_ids)
        )
        existing.affected_solutions = sorted(set(existing.affected_solutions) | set(finding.affected_solutions))
        existing.affected_configurations = sorted(
            set(existing.affected_configurations) | set(finding.affected_configurations)
        )
        existing.related_dependencies = sorted(
            set(existing.related_dependencies) | set(finding.related_dependencies)
        )

        # Keep strongest severity, confidence, and status
        if _SEV_RANK.get(finding.severity, 9) < _SEV_RANK.get(existing.severity, 9):
            existing.severity = finding.severity
        if _CONF_RANK.get(finding.confidence, 9) < _CONF_RANK.get(existing.confidence, 9):
            existing.confidence = finding.confidence
        if _STATUS_RANK.get(finding.status, 9) < _STATUS_RANK.get(existing.status, 9):
            existing.status = finding.status

        # Preserve contributing origins cleanly when multiple components confirm the same finding
        if finding.origin_component and finding.origin_component not in existing.origin_component.split(","):
            existing.origin_component = f"{existing.origin_component},{finding.origin_component}"
        return existing

    def add_edge(self, edge: DependencyEdge) -> DependencyEdge:
        """Add a dependency edge if an identical `(source, target, type, context)` edge does not exist."""
        key = self._edge_dedup_key(edge)
        existing = self._edges_by_key.get(key)
        if existing is not None:
            # Upgrade confidence if new evidence is stronger
            conf_ord = {"high": 0, "medium": 1, "low": 2}
            if conf_ord.get(edge.confidence, 9) < conf_ord.get(existing.confidence, 9):
                existing.confidence = edge.confidence
            if edge.origin_component and edge.origin_component not in existing.origin_component.split(","):
                existing.origin_component = f"{existing.origin_component},{edge.origin_component}"
            return existing

        edge.edge_id = f"E-{len(self.result.dependency_edges) + 1:05d}"
        self._edges_by_key[key] = edge
        self.result.dependency_edges.append(edge)
        return edge

    def add_unresolved_reference(self, ref: UnresolvedReference) -> None:
        key = self._unresolved_key(ref)
        if key not in self._unresolved_keys:
            self._unresolved_keys.add(key)
            self.result.unresolved_references.append(ref)

    def add_section(self, section: ComponentSection) -> None:
        """Attach or replace a component's structured presentation section."""
        if section.component_id in self._sections_by_id:
            for idx, sec in enumerate(self.result.component_sections):
                if sec.component_id == section.component_id:
                    self.result.component_sections[idx] = section
                    break
        else:
            self.result.component_sections.append(section)
        self._sections_by_id[section.component_id] = section

    def finalize(self) -> None:
        """Deterministically sort findings and assign stable sequential IDs."""
        self.result.findings.sort(
            key=lambda f: (
                _SEV_RANK.get(f.severity, 9),
                f.rule_id,
                tuple(f.affected_project_ids or f.affected_projects),
                f.title,
                f.finding_id,
            )
        )
        for idx, f in enumerate(self.result.findings, start=1):
            f.finding_id = f"F-{idx:04d}"

        for idx, e in enumerate(self.result.dependency_edges, start=1):
            e.edge_id = f"E-{idx:05d}"
