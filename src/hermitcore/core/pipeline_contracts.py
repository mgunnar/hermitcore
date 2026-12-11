"""Hexagonal ports and immutable pipeline artifacts for deterministic static analysis.

Separates source normalization/parsing from rule evaluation, baseline filtering,
incremental caching, and multi-format report exporting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

if TYPE_CHECKING:
    from hermitcore.ast_engine.models import AstFileModel
    from hermitcore.models.audit import AuditResult

SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
ConfidenceLevel = Literal["high", "medium", "low"]


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """Exact deterministic location of a finding or diagnostic inside an audited workspace."""

    relative_path: str
    line: int
    column: int = 1
    end_line: int | None = None
    end_column: int | None = None
    symbol_name: str = ""

    def sort_key(self) -> tuple[str, int, int, str]:
        """Return a canonical tuple for deterministic ordering across parallel runs."""
        return (self.relative_path, self.line, self.column, self.symbol_name)


@dataclass(frozen=True, slots=True)
class ParseDiagnostic:
    """Non-fatal diagnostic emitted when a legacy or incomplete file cannot be fully parsed."""

    relative_path: str
    stage: str
    message: str
    line: int = 1
    recoverable: bool = True


@dataclass(frozen=True, slots=True)
class NormalizedSourceUnit:
    """Immutable, parser-normalized representation of a single source file.

    Produced once per file during the Parsing/Normalization stage and shared across
    all rule evaluators to avoid redundant disk reads, decoding, or regex stripping.
    """

    relative_path: str
    language: str
    content_sha256: str
    detected_encoding: str
    raw_line_count: int
    comment_stripped_text: str
    ast_model: AstFileModel | None = None
    diagnostics: tuple[ParseDiagnostic, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def has_parse_errors(self) -> bool:
        """Return True if non-recoverable parsing issues occurred on this unit."""
        return any(not diag.recoverable for diag in self.diagnostics)


@dataclass(frozen=True, slots=True)
class RuleFindingDraft:
    """Pure, deterministic finding emitted by an isolated rule evaluator."""

    rule_id: str
    title: str
    severity: SeverityLevel
    confidence: ConfidenceLevel
    location: SourceLocation
    message: str
    snippet: str = ""
    fingerprint: str = ""
    cwe_ids: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def deterministic_order_key(self) -> tuple[str, int, int, str, str]:
        """Canonical sort key ensuring identical output regardless of worker scheduling."""
        return (
            self.location.relative_path,
            self.location.line,
            self.location.column,
            self.rule_id,
            self.fingerprint,
        )


def sort_findings_deterministically(findings: list[RuleFindingDraft]) -> list[RuleFindingDraft]:
    """Return a deterministically sorted copy of rule findings."""
    return sorted(findings, key=lambda item: item.deterministic_order_key())


@dataclass(frozen=True, slots=True)
class RuleEvaluationContext:
    """Read-only configuration snapshot passed to rule evaluators."""

    target_standard: str
    migration_profile: str
    enabled_rule_ids: frozenset[str]
    compiler_defines: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class SourceUnitNormalizerPort(Protocol):
    """Port for converting raw workspace files into NormalizedSourceUnit instances."""

    def normalize(self, relative_path: str, raw_bytes: bytes) -> NormalizedSourceUnit:
        """Decode, strip comments/strings, and parse AST/IR without mutating disk."""
        ...


@runtime_checkable
class UnitRuleEvaluatorPort(Protocol):
    """Port for an isolated, stateless static analysis rule or visitor."""

    @property
    def rule_id(self) -> str:
        """Unique stable identifier for the rule (e.g., 'CPP98-FOR-SCOPE')."""
        ...

    @property
    def supported_languages(self) -> frozenset[str]:
        """Languages handled by this rule (e.g., frozenset({'c', 'cpp'}))."""
        ...

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Evaluate a normalized unit and return deterministic finding drafts."""
        ...


@runtime_checkable
class IncrementalCachePort(Protocol):
    """Port for content-addressed incremental caching of per-unit findings."""

    def lookup(self, cache_key: str) -> tuple[RuleFindingDraft, ...] | None:
        """Return cached findings for a unit key, or None on cache miss."""
        ...

    def store(self, cache_key: str, findings: tuple[RuleFindingDraft, ...]) -> None:
        """Persist findings under a deterministic content+rules+config key."""
        ...


@runtime_checkable
class ReportExporterPort(Protocol):
    """Port for serializing a completed AuditResult into an external format (JSON, SARIF, HTML, PDF)."""

    @property
    def format_id(self) -> str:
        """Format identifier (e.g., 'sarif', 'json', 'html', 'pdf', 'markdown')."""
        ...

    def render(self, audit_result: AuditResult) -> str | bytes:
        """Render the audit result deterministically in memory."""
        ...
