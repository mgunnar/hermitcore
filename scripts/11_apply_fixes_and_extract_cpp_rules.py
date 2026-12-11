"""Apply normalizer/SARIF fixes and extract atomic C/C++98 security and modernization rules with TDD tests.

Updates:
- src/hermitcore/discovery/source_normalizer.py
- src/hermitcore/reporting/sarif_report.py
- tests/unit/test_tdd_pipeline_contracts_and_sarif.py

Creates:
- src/hermitcore/analyzers/rules/cpp_security_modernization_rules.py
- src/hermitcore/analyzers/rules/__init__.py
- tests/unit/test_tdd_cpp_security_and_modernization_rules.py
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

SOURCE_NORMALIZER_CODE = r'''"""Read-only source normalizer converting raw file bytes into NormalizedSourceUnit artifacts.

Handles legacy Windows encodings (CP1252, UTF-8 BOM, UTF-16), detects binary payloads
without crashing, strips comments/string literals while preserving line numbers and
#include path delimiters, and attaches optional AST models with isolated diagnostics.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from hermitcore.core.pipeline_contracts import NormalizedSourceUnit, ParseDiagnostic

if TYPE_CHECKING:
    from hermitcore.ast_engine.models import AstFileModel

_C_FAMILY_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl"}
)
_ADA_EXTENSIONS: frozenset[str] = frozenset({".adb", ".ads", ".ada"})
_INCLUDE_DIRECTIVE_RE = re.compile(r"#\s*include\b")


def detect_source_language(relative_path: str) -> str:
    """Infer normalized language identifier from a file extension."""
    suffix = Path(relative_path).suffix.lower()
    if suffix == ".c":
        return "c"
    if suffix in _C_FAMILY_EXTENSIONS:
        return "cpp"
    if suffix in _ADA_EXTENSIONS:
        return "ada"
    return "unknown"


def decode_legacy_source_bytes(raw_bytes: bytes) -> tuple[str, str, bool]:
    """Decode raw bytes safely without raising UnicodeDecodeError.

    Returns:
        Tuple of `(decoded_text, detected_encoding, is_binary)`.
    """
    if not raw_bytes:
        return ("", "empty", False)

    if raw_bytes.startswith(b"\xff\xfe") or raw_bytes.startswith(b"\xfe\xff"):
        return (raw_bytes.decode("utf-16", errors="replace"), "utf-16", False)

    if b"\x00" in raw_bytes:
        return ("", "binary", True)

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return (raw_bytes.decode("utf-8-sig", errors="strict"), "utf-8-sig", False)

    try:
        return (raw_bytes.decode("utf-8", errors="strict"), "utf-8", False)
    except UnicodeDecodeError:
        return (raw_bytes.decode("cp1252", errors="replace"), "cp1252", False)


def strip_c_family_comments_preserving_lines(source_text: str) -> str:
    """Strip C/C++ comments and string literals while keeping newlines and #include paths intact."""
    output: list[str] = []
    length = len(source_text)
    index = 0
    at_line_start = True

    while index < length:
        current = source_text[index]
        nxt = source_text[index + 1] if index + 1 < length else ""

        if current in (" ", "\t"):
            output.append(current)
            index += 1
            continue

        if current == "\n":
            output.append("\n")
            at_line_start = True
            index += 1
            continue

        if current == "/" and nxt == "/":
            output.extend((" ", " "))
            at_line_start = False
            index += 2
            while index < length and source_text[index] != "\n":
                output.append(" ")
                index += 1
            continue

        if current == "/" and nxt == "*":
            output.extend((" ", " "))
            index += 2
            while index < length:
                if source_text[index] == "*" and index + 1 < length and source_text[index + 1] == "/":
                    output.extend((" ", " "))
                    index += 2
                    break
                if source_text[index] == "\n":
                    output.append("\n")
                    at_line_start = True
                else:
                    output.append(" ")
                index += 1
            continue

        if at_line_start and current == "#":
            inc_match = _INCLUDE_DIRECTIVE_RE.match(source_text, index)
            if inc_match is not None:
                output.append(inc_match.group(0))
                index = inc_match.end()
                while index < length and source_text[index] in (" ", "\t"):
                    output.append(source_text[index])
                    index += 1
                if index < length and source_text[index] in ('"', "<"):
                    close_char = '"' if source_text[index] == '"' else ">"
                    output.append(source_text[index])
                    index += 1
                    while index < length and source_text[index] not in (close_char, "\n"):
                        output.append(source_text[index])
                        index += 1
                    if index < length and source_text[index] == close_char:
                        output.append(close_char)
                        index += 1
                at_line_start = False
                continue

        if current in {'"', "'"}:
            quote_char = current
            output.append(quote_char)
            at_line_start = False
            index += 1
            while index < length:
                ch = source_text[index]
                if ch == "\\" and index + 1 < length:
                    nxt_ch = source_text[index + 1]
                    if nxt_ch == "\n":
                        output.append("\n")
                        at_line_start = True
                    else:
                        output.append(" ")
                    index += 2
                    continue
                if ch == quote_char:
                    output.append(quote_char)
                    index += 1
                    break
                if ch == "\n":
                    output.append("\n")
                    at_line_start = True
                else:
                    output.append(" ")
                index += 1
            continue

        output.append(current)
        at_line_start = False
        index += 1

    return "".join(output)


def strip_ada_comments_preserving_lines(source_text: str) -> str:
    """Replace Ada `--` comments and string literal bodies with spaces while keeping newlines."""
    output: list[str] = []
    length = len(source_text)
    index = 0

    while index < length:
        current = source_text[index]
        nxt = source_text[index + 1] if index + 1 < length else ""

        if current == "-" and nxt == "-":
            output.extend((" ", " "))
            index += 2
            while index < length and source_text[index] != "\n":
                output.append(" ")
                index += 1
        elif current == '"':
            output.append('"')
            index += 1
            while index < length:
                ch = source_text[index]
                if ch == '"' and index + 1 < length and source_text[index + 1] == '"':
                    output.extend((" ", " "))
                    index += 2
                    continue
                if ch == '"':
                    output.append('"')
                    index += 1
                    break
                output.append("\n" if ch == "\n" else " ")
                index += 1
        else:
            output.append(current)
            index += 1

    return "".join(output)


@dataclass(frozen=True, slots=True)
class LegacySourceUnitNormalizer:
    """Stateless adapter turning raw source bytes into a NormalizedSourceUnit."""

    enable_ast_parsing: bool = True

    def normalize(self, relative_path: str, raw_bytes: bytes) -> NormalizedSourceUnit:
        """Normalize raw file bytes without mutating disk or propagating parser crashes."""
        normalized_rel = relative_path.replace("\\", "/")
        content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        language = detect_source_language(normalized_rel)
        decoded_text, encoding_name, is_binary = decode_legacy_source_bytes(raw_bytes)

        if is_binary:
            diagnostic = ParseDiagnostic(
                relative_path=normalized_rel,
                stage="decode",
                message="Binary payload detected; skipped lexical and AST analysis.",
                line=1,
                recoverable=False,
            )
            return NormalizedSourceUnit(
                relative_path=normalized_rel,
                language=language,
                content_sha256=content_sha256,
                detected_encoding=encoding_name,
                raw_line_count=0,
                comment_stripped_text="",
                ast_model=None,
                diagnostics=(diagnostic,),
            )

        canonical_text = decoded_text.replace("\r\n", "\n").replace("\r", "\n")
        line_count = len(canonical_text.splitlines()) if canonical_text else 0

        if language in {"c", "cpp"}:
            stripped_text = strip_c_family_comments_preserving_lines(canonical_text)
        elif language == "ada":
            stripped_text = strip_ada_comments_preserving_lines(canonical_text)
        else:
            stripped_text = canonical_text

        ast_model, ast_diagnostics = self._parse_ast_safely(normalized_rel, language, canonical_text)

        return NormalizedSourceUnit(
            relative_path=normalized_rel,
            language=language,
            content_sha256=content_sha256,
            detected_encoding=encoding_name,
            raw_line_count=line_count,
            comment_stripped_text=stripped_text,
            ast_model=ast_model,
            diagnostics=ast_diagnostics,
        )

    def _parse_ast_safely(
        self,
        relative_path: str,
        language: str,
        canonical_text: str,
    ) -> tuple[AstFileModel | None, tuple[ParseDiagnostic, ...]]:
        if not self.enable_ast_parsing or language not in {"c", "cpp"} or not canonical_text.strip():
            return (None, ())
        try:
            from hermitcore.ast_engine import parse_c_family_ast

            model = parse_c_family_ast(canonical_text, file_path=relative_path)
            return (model, ())
        except Exception as exc:  # noqa: BLE001
            diagnostic = ParseDiagnostic(
                relative_path=relative_path,
                stage="ast",
                message=f"Recoverable AST fallback diagnostic: {exc}",
                line=1,
                recoverable=True,
            )
            return (None, (diagnostic,))
'''

SARIF_EXPORTER_CODE = r'''"""SARIF 2.1.0 report renderer and writer for CI/CD and IDE interoperability.

Produces deterministic Static Analysis Results Interchange Format (SARIF v2.1.0)
documents from Hermitcore AuditResult models using only the Python standard library.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.util.safe_paths import atomic_write_text, validate_output_outside_roots

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _map_severity_to_sarif_level(severity: str) -> str:
    return _SEVERITY_TO_SARIF_LEVEL.get(severity.strip().lower(), "warning")


def _extract_evidence_path(evidence: EvidenceItem) -> str:
    for attr_name in ("file_path", "path", "file", "relative_path", "target"):
        value = getattr(evidence, attr_name, None)
        if isinstance(value, str) and value:
            return value
    return ""


def _extract_evidence_snippet(evidence: EvidenceItem) -> str:
    for attr_name in ("snippet", "code", "excerpt", "text"):
        value = getattr(evidence, attr_name, None)
        if isinstance(value, str) and value:
            return value
    return ""


def _build_sarif_result_entry(finding: Finding) -> dict[str, Any]:
    locations: list[dict[str, Any]] = []
    for ev in finding.evidence:
        rel_uri = _extract_evidence_path(ev).replace("\\", "/")
        region: dict[str, Any] = {"startLine": max(1, int(ev.line))}
        snippet_text = _extract_evidence_snippet(ev)
        if snippet_text:
            region["snippet"] = {"text": snippet_text}
        locations.append(
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": rel_uri},
                    "region": region,
                }
            }
        )

    entry: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": _map_severity_to_sarif_level(finding.severity),
        "message": {"text": finding.summary or finding.title},
        "locations": locations,
        "properties": {
            "category": finding.category,
            "severity": finding.severity,
            "origin": finding.origin,
        },
    }
    if finding.fingerprint:
        entry["partialFingerprints"] = {"primaryLocationLineHash": finding.fingerprint}
    return entry


def build_sarif_payload(audit_result: AuditResult, tool_version: str = "0.2.0") -> dict[str, Any]:
    """Convert an AuditResult into a deterministic SARIF 2.1.0 dictionary."""
    sorted_findings = sorted(
        audit_result.findings,
        key=lambda f: (
            _extract_evidence_path(f.evidence[0]) if f.evidence else "",
            f.evidence[0].line if f.evidence else 0,
            f.rule_id,
            f.fingerprint,
        ),
    )

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in sorted_findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "defaultConfiguration": {
                    "level": _map_severity_to_sarif_level(finding.severity)
                },
            }
        results.append(_build_sarif_result_entry(finding))

    ordered_rules = [rules_by_id[rule_id] for rule_id in sorted(rules_by_id)]

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Hermitcore",
                        "version": tool_version,
                        "informationUri": "https://github.com/hermitcore/hermitcore",
                        "rules": ordered_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif_json(audit_result: AuditResult, tool_version: str = "0.2.0") -> str:
    """Serialize an AuditResult to a deterministic, formatted SARIF 2.1.0 JSON string."""
    payload = build_sarif_payload(audit_result, tool_version=tool_version)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def write_sarif_report(
    audit_result: AuditResult,
    output_dir: Path,
    authorized_roots: list[Path],
    tool_version: str = "0.2.0",
) -> Path:
    """Safely write `hermitcore_report.sarif` outside audited source roots."""
    validate_output_outside_roots(output_dir, authorized_roots)
    target_path = output_dir / "hermitcore_report.sarif"
    atomic_write_text(target_path, render_sarif_json(audit_result, tool_version=tool_version))
    return target_path
'''

SARIF_TDD_TEST_CODE = r'''"""TDD test suite for deterministic pipeline contracts, incremental cache, and SARIF 2.1.0 export."""

from __future__ import annotations

import dataclasses
import json
import random
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from hermitcore.core.incremental_cache import (
    compute_unit_cache_key,
    deserialize_finding_drafts,
    serialize_finding_drafts,
)
from hermitcore.core.pipeline_contracts import (
    NormalizedSourceUnit,
    ParseDiagnostic,
    RuleFindingDraft,
    SourceLocation,
    sort_findings_deterministically,
)
from hermitcore.models.audit import AuditResult
from hermitcore.models.finding import EvidenceItem, Finding
from hermitcore.reporting.sarif_report import build_sarif_payload, write_sarif_report
from hermitcore.util.safe_paths import UnsafePathError


def _sample_draft(path: str, line: int, column: int, rule_id: str, fingerprint: str) -> RuleFindingDraft:
    return RuleFindingDraft(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        severity="high",
        confidence="high",
        location=SourceLocation(relative_path=path, line=line, column=column, symbol_name="legacy_fn"),
        message="Legacy construct detected",
        snippet="char buf[16]; strcpy(buf, input);",
        fingerprint=fingerprint,
        cwe_ids=("CWE-120",),
        tags=("security", "cpp98"),
    )


def _make_evidence_item(path: str, line: int, snippet: str) -> EvidenceItem:
    kwargs: dict[str, Any] = {}
    for field_info in dataclasses.fields(EvidenceItem):
        name = field_info.name
        if name in ("file_path", "path", "file", "relative_path", "target"):
            kwargs[name] = path
        elif name in ("line", "line_number", "start_line"):
            kwargs[name] = line
        elif name in ("snippet", "code", "excerpt", "text"):
            kwargs[name] = snippet
        elif (
            field_info.default is dataclasses.MISSING
            and field_info.default_factory is dataclasses.MISSING
        ):
            kwargs[name] = 0 if field_info.type in (int, "int") else ""
    return EvidenceItem(**kwargs)


class TestDeterministicPipelineContracts:
    """Verify deterministic ordering and non-fatal parse diagnostic semantics."""

    def test_sort_findings_is_invariant_under_parallel_worker_shuffling(self) -> None:
        canonical = [
            _sample_draft("src/a.cpp", 10, 5, "CWE-120", "fp1"),
            _sample_draft("src/a.cpp", 10, 12, "CWE-120", "fp2"),
            _sample_draft("src/a.cpp", 25, 1, "CPP98-AUTO-PTR", "fp3"),
            _sample_draft("src/b.cpp", 3, 1, "ADA-PRAGMA", "fp4"),
        ]
        shuffled = list(canonical)
        random.Random(42).shuffle(shuffled)

        assert sort_findings_deterministically(shuffled) == canonical

    def test_normalized_unit_distinguishes_recoverable_and_fatal_parse_diagnostics(self) -> None:
        recoverable_unit = NormalizedSourceUnit(
            relative_path="src/legacy_macro.cpp",
            language="cpp",
            content_sha256="abc123",
            detected_encoding="cp1252",
            raw_line_count=40,
            comment_stripped_text="int x = 0;",
            diagnostics=(
                ParseDiagnostic(
                    relative_path="src/legacy_macro.cpp",
                    stage="ast",
                    message="Unexpanded vendor macro skipped",
                    line=14,
                    recoverable=True,
                ),
            ),
        )
        fatal_unit = NormalizedSourceUnit(
            relative_path="src/corrupt.cpp",
            language="cpp",
            content_sha256="def456",
            detected_encoding="binary",
            raw_line_count=0,
            comment_stripped_text="",
            diagnostics=(
                ParseDiagnostic(
                    relative_path="src/corrupt.cpp",
                    stage="decode",
                    message="Null bytes detected in source file",
                    line=1,
                    recoverable=False,
                ),
            ),
        )

        assert recoverable_unit.has_parse_errors is False
        assert fatal_unit.has_parse_errors is True


class TestIncrementalCacheDeterminism:
    """Verify content-addressed cache key sensitivity and lossless JSON round-tripping."""

    def test_cache_key_changes_when_content_rules_or_config_change(self) -> None:
        base_key = compute_unit_cache_key("hash_v1", "rules_1.0", "cfg_cpp17")

        assert compute_unit_cache_key("hash_v1", "rules_1.0", "cfg_cpp17") == base_key
        assert compute_unit_cache_key("hash_v2", "rules_1.0", "cfg_cpp17") != base_key
        assert compute_unit_cache_key("hash_v1", "rules_1.1", "cfg_cpp17") != base_key
        assert compute_unit_cache_key("hash_v1", "rules_1.0", "cfg_cpp20") != base_key

    def test_finding_drafts_roundtrip_through_canonical_json_without_loss(self) -> None:
        drafts = (
            _sample_draft("src/legacy.cpp", 42, 9, "CWE-120", "fp_abc"),
            _sample_draft("include/api.h", 7, 1, "ABI-PACK", "fp_def"),
        )
        serialized = serialize_finding_drafts(drafts)
        restored = deserialize_finding_drafts(serialized)

        assert restored == drafts


class TestSarifExporter:
    """Verify SARIF 2.1.0 schema structure, Windows URI normalization, and read-only boundary."""

    def _build_mock_audit_result(self) -> AuditResult:
        findings = [
            Finding(
                id="F-002",
                rule_id="CPP98-FOR-SCOPE",
                title="Legacy MSVC for-loop variable scope leak",
                category="compiler_compat",
                severity="medium",
                summary="Loop variable used outside for-statement header.",
                evidence=[
                    _make_evidence_item(
                        path=r"src\legacy\engine.cpp",
                        line=88,
                        snippet="for (int i = 0; i < 10; ++i) {} return i;",
                    )
                ],
                fingerprint="fp_for_scope",
            ),
            Finding(
                id="F-001",
                rule_id="CWE-120",
                title="Unbounded strcpy buffer copy",
                category="security",
                severity="critical",
                summary="strcpy writes without destination bounds checking.",
                evidence=[
                    _make_evidence_item(
                        path=r"src\core\buffer.cpp",
                        line=19,
                        snippet="strcpy(dst, src);",
                    )
                ],
                fingerprint="fp_strcpy",
            ),
        ]
        return cast(AuditResult, SimpleNamespace(findings=findings))

    def test_sarif_payload_normalizes_windows_paths_maps_severities_and_sorts_deterministically(self) -> None:
        mock_result = self._build_mock_audit_result()
        payload = build_sarif_payload(mock_result, tool_version="0.2.0")

        assert payload["version"] == "2.1.0"
        run = payload["runs"][0]
        assert run["tool"]["driver"]["name"] == "Hermitcore"

        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        assert rule_ids == ["CWE-120", "CPP98-FOR-SCOPE"]

        results = run["results"]
        assert [r["ruleId"] for r in results] == ["CWE-120", "CPP98-FOR-SCOPE"]
        assert results[0]["level"] == "error"
        assert results[1]["level"] == "warning"

        uri_0 = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri_0 == "src/core/buffer.cpp"
        assert "\\" not in uri_0

    def test_write_sarif_report_blocks_writing_inside_audited_workspace(self, tmp_path: Path) -> None:
        audited_root = tmp_path / "legacy_repo"
        audited_root.mkdir()
        unsafe_output = audited_root / "reports"
        mock_result = self._build_mock_audit_result()

        with pytest.raises(UnsafePathError):
            write_sarif_report(mock_result, unsafe_output, authorized_roots=[audited_root])

        safe_output = tmp_path / "audit_out"
        written_path = write_sarif_report(mock_result, safe_output, authorized_roots=[audited_root])
        parsed = json.loads(written_path.read_text(encoding="utf-8"))
        assert parsed["version"] == "2.1.0"
'''

CPP_SECURITY_MODERNIZATION_RULES_CODE = r'''"""Atomic C/C++98 security and modernization rule evaluators decoupled from filesystem I/O."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from hermitcore.core.pipeline_contracts import (
    NormalizedSourceUnit,
    RuleEvaluationContext,
    RuleFindingDraft,
    SourceLocation,
)

_UNBOUNDED_CSTRING_CALL_RE = re.compile(
    r"(?<![.\w>])\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\("
)
_FORMAT_CALL_RE = re.compile(
    r"(?<![.\w>])\b(printf|fprintf|sprintf|snprintf)\s*\("
)
_AUTO_PTR_RE = re.compile(r"\b(?:std\s*::\s*)?auto_ptr\s*<")

_FORMAT_ARG_INDEX_BY_FUNCTION: dict[str, int] = {
    "printf": 0,
    "fprintf": 1,
    "sprintf": 1,
    "snprintf": 2,
}


def _compute_fingerprint(rule_id: str, relative_path: str, line: int, symbol: str) -> str:
    payload = f"{rule_id}:{relative_path}:{line}:{symbol}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _extract_balanced_arguments(source_text: str, open_paren_index: int) -> list[str] | None:
    """Split top-level call arguments starting at `open_paren_index` ('(')."""
    if open_paren_index >= len(source_text) or source_text[open_paren_index] != "(":
        return None

    args: list[str] = []
    current: list[str] = []
    depth = 1
    idx = open_paren_index + 1

    while idx < len(source_text) and depth > 0:
        ch = source_text[idx]
        if ch == "(":
            depth += 1
            current.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(current).strip())
                return args
            current.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(current).strip())
            current.clear()
        else:
            current.append(ch)
        idx += 1

    return None


@dataclass(frozen=True, slots=True)
class UnboundedCStringCopyRule:
    """Detect unbounded C buffer copy/formatting calls (CWE-120)."""

    rule_id: str = "CWE-120"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Flag calls to `strcpy`, `strcat`, `sprintf`, `vsprintf`, and `gets`."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()

        findings: list[RuleFindingDraft] = []
        lines = unit.comment_stripped_text.splitlines()

        for match in _UNBOUNDED_CSTRING_CALL_RE.finditer(unit.comment_stripped_text):
            func_name = match.group(1)
            line_no = unit.comment_stripped_text.count("\n", 0, match.start()) + 1
            line_text = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
            col_no = line_text.find(func_name) + 1 if func_name in line_text else 1

            findings.append(
                RuleFindingDraft(
                    rule_id=self.rule_id,
                    title=f"Unbounded C buffer operation '{func_name}'",
                    severity="high",
                    confidence="high",
                    location=SourceLocation(
                        relative_path=unit.relative_path,
                        line=line_no,
                        column=col_no,
                        symbol_name=func_name,
                    ),
                    message=(
                        f"Call to '{func_name}' writes without destination buffer bounds validation; "
                        "replace with bounded equivalents (e.g., snprintf or std::string)."
                    ),
                    snippet=line_text.strip(),
                    fingerprint=_compute_fingerprint(self.rule_id, unit.relative_path, line_no, func_name),
                    cwe_ids=("CWE-120",),
                    tags=("security", "memory-safety", "cwe-120"),
                )
            )

        return tuple(findings)


@dataclass(frozen=True, slots=True)
class NonLiteralFormatStringRule:
    """Detect externally controlled or non-literal format strings in printf-family calls (CWE-134)."""

    rule_id: str = "CWE-134"
    supported_languages: frozenset[str] = frozenset({"c", "cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Inspect printf-family invocations and flag non-literal format arguments."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()

        findings: list[RuleFindingDraft] = []
        lines = unit.comment_stripped_text.splitlines()

        for match in _FORMAT_CALL_RE.finditer(unit.comment_stripped_text):
            func_name = match.group(1)
            fmt_idx = _FORMAT_ARG_INDEX_BY_FUNCTION[func_name]
            args = _extract_balanced_arguments(unit.comment_stripped_text, match.end() - 1)
            if args is None or len(args) <= fmt_idx:
                continue

            format_expr = args[fmt_idx].lstrip()
            # Stripped string literals retain their opening and closing double quotes.
            if format_expr.startswith('"'):
                continue

            line_no = unit.comment_stripped_text.count("\n", 0, match.start()) + 1
            line_text = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
            col_no = line_text.find(func_name) + 1 if func_name in line_text else 1

            findings.append(
                RuleFindingDraft(
                    rule_id=self.rule_id,
                    title=f"Non-literal format string passed to '{func_name}'",
                    severity="high",
                    confidence="high",
                    location=SourceLocation(
                        relative_path=unit.relative_path,
                        line=line_no,
                        column=col_no,
                        symbol_name=func_name,
                    ),
                    message=(
                        f"Format argument '{format_expr}' in '{func_name}' is not a string literal, "
                        "exposing the binary to format-string memory read/write attacks."
                    ),
                    snippet=line_text.strip(),
                    fingerprint=_compute_fingerprint(self.rule_id, unit.relative_path, line_no, func_name),
                    cwe_ids=("CWE-134",),
                    tags=("security", "format-string", "cwe-134"),
                )
            )

        return tuple(findings)


@dataclass(frozen=True, slots=True)
class DeprecatedAutoPtrRule:
    """Detect C++98 `std::auto_ptr` smart pointers removed in C++17."""

    rule_id: str = "CPP98-AUTO-PTR"
    supported_languages: frozenset[str] = frozenset({"cpp"})

    def evaluate(
        self,
        unit: NormalizedSourceUnit,
        context: RuleEvaluationContext,
    ) -> tuple[RuleFindingDraft, ...]:
        """Flag `std::auto_ptr` and unqualified `auto_ptr` template instantiations."""
        if unit.has_parse_errors or unit.language not in self.supported_languages:
            return ()
        if context.enabled_rule_ids and self.rule_id not in context.enabled_rule_ids:
            return ()

        findings: list[RuleFindingDraft] = []
        lines = unit.comment_stripped_text.splitlines()

        for match in _AUTO_PTR_RE.finditer(unit.comment_stripped_text):
            line_no = unit.comment_stripped_text.count("\n", 0, match.start()) + 1
            line_text = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
            col_no = line_text.find("auto_ptr") + 1 if "auto_ptr" in line_text else 1

            findings.append(
                RuleFindingDraft(
                    rule_id=self.rule_id,
                    title="Deprecated C++98 std::auto_ptr usage (removed in C++17)",
                    severity="medium",
                    confidence="high",
                    location=SourceLocation(
                        relative_path=unit.relative_path,
                        line=line_no,
                        column=col_no,
                        symbol_name="auto_ptr",
                    ),
                    message=(
                        "'std::auto_ptr' has broken copy-transfer semantics and was removed in C++17; "
                        "migrate to 'std::unique_ptr' with explicit 'std::move'."
                    ),
                    snippet=line_text.strip(),
                    fingerprint=_compute_fingerprint(self.rule_id, unit.relative_path, line_no, "auto_ptr"),
                    tags=("cpp98", "cpp17-blocker", "smart-pointers"),
                )
            )

        return tuple(findings)
'''

RULES_INIT_CODE = r'''"""Atomic, decoupled static analysis rule evaluators implementing UnitRuleEvaluatorPort."""

from __future__ import annotations

from hermitcore.analyzers.rules.cpp_security_modernization_rules import (
    DeprecatedAutoPtrRule,
    NonLiteralFormatStringRule,
    UnboundedCStringCopyRule,
)
from hermitcore.analyzers.rules.include_hygiene_rules import (
    MissingHeaderIncludeGuardRule,
    WindowsBackslashIncludeRule,
)

__all__ = [
    "DeprecatedAutoPtrRule",
    "MissingHeaderIncludeGuardRule",
    "NonLiteralFormatStringRule",
    "UnboundedCStringCopyRule",
    "WindowsBackslashIncludeRule",
]
'''

TDD_CPP_RULES_TEST_CODE = r'''"""Fixture-driven TDD suite for atomic C/C++98 security and modernization rules."""

from __future__ import annotations

import pytest

from hermitcore.analyzers.rules import (
    DeprecatedAutoPtrRule,
    NonLiteralFormatStringRule,
    UnboundedCStringCopyRule,
)
from hermitcore.core.pipeline_contracts import RuleEvaluationContext, UnitRuleEvaluatorPort
from hermitcore.discovery.source_normalizer import LegacySourceUnitNormalizer


def _context() -> RuleEvaluationContext:
    return RuleEvaluationContext(
        target_standard="c++17",
        migration_profile="vs2005_to_modern",
        enabled_rule_ids=frozenset({"CWE-120", "CWE-134", "CPP98-AUTO-PTR"}),
    )


class TestCppRuleContracts:
    """Verify all extracted C/C++ rules implement UnitRuleEvaluatorPort."""

    def test_rules_conform_to_port_protocol(self) -> None:
        assert isinstance(UnboundedCStringCopyRule(), UnitRuleEvaluatorPort)
        assert isinstance(NonLiteralFormatStringRule(), UnitRuleEvaluatorPort)
        assert isinstance(DeprecatedAutoPtrRule(), UnitRuleEvaluatorPort)


class TestUnboundedCStringCopyRule:
    """TDD scenarios for CWE-120 unbounded C string/buffer functions."""

    @pytest.mark.parametrize(
        ("func_name", "call_snippet"),
        [
            ("strcpy", "void f(const char* s) { char b[16]; strcpy(b, s); }\n"),
            ("strcat", "void f(const char* s) { char b[16] = {0}; strcat(b, s); }\n"),
            ("sprintf", 'void f(const char* s) { char b[16]; sprintf(b, "%s", s); }\n'),
            ("gets", "void f() { char b[16]; gets(b); }\n"),
        ],
    )
    def test_detects_unbounded_copy_calls(self, func_name: str, call_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/legacy_io.c", call_snippet.encode("utf-8")
        )
        findings = UnboundedCStringCopyRule().evaluate(unit, _context())

        assert len(findings) == 1
        assert findings[0].rule_id == "CWE-120"
        assert findings[0].location.symbol_name == func_name
        assert "CWE-120" in findings[0].cwe_ids

    @pytest.mark.parametrize(
        "safe_snippet",
        [
            'void f(const char* s) { char b[16]; snprintf(b, sizeof(b), "%s", s); }\n',
            "// strcpy(b, s); inside single-line comment\n",
            '/* sprintf(b, "%s", s); inside block comment */\n',
            'const char* doc = "gets(b) inside string literal";\n',
            "void f(MyBuffer& obj, const char* s) { obj.strcpy(s); }\n",
        ],
    )
    def test_ignores_bounded_calls_comments_strings_and_member_methods(self, safe_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/safe_io.cpp", safe_snippet.encode("utf-8")
        )
        assert UnboundedCStringCopyRule().evaluate(unit, _context()) == ()


class TestNonLiteralFormatStringRule:
    """TDD scenarios for CWE-134 format string vulnerabilities."""

    @pytest.mark.parametrize(
        ("func_name", "vulnerable_snippet"),
        [
            ("printf", "void log_msg(const char* msg) { printf(msg); }\n"),
            ("fprintf", "void log_err(const char* msg) { fprintf(stderr, msg); }\n"),
            ("snprintf", "void fmt(char* out, const char* user_fmt) { snprintf(out, 64, user_fmt); }\n"),
        ],
    )
    def test_detects_non_literal_format_arguments(self, func_name: str, vulnerable_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/logger.cpp", vulnerable_snippet.encode("utf-8")
        )
        findings = NonLiteralFormatStringRule().evaluate(unit, _context())

        assert len(findings) == 1
        assert findings[0].rule_id == "CWE-134"
        assert findings[0].location.symbol_name == func_name

    @pytest.mark.parametrize(
        "safe_snippet",
        [
            'void log_msg(const char* msg) { printf("%s\\n", msg); }\n',
            'void log_err(int code) { fprintf(stderr, "Error code: %d\\n", code); }\n',
            'void fmt(char* out, int v) { snprintf(out, 64, "val=%d", v); }\n',
            "// printf(user_controlled);\n",
        ],
    )
    def test_ignores_literal_format_strings_and_comments(self, safe_snippet: str) -> None:
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/safe_logger.cpp", safe_snippet.encode("utf-8")
        )
        assert NonLiteralFormatStringRule().evaluate(unit, _context()) == ()


class TestDeprecatedAutoPtrRule:
    """TDD scenarios for CPP98-AUTO-PTR removal in C++17."""

    def test_detects_std_auto_ptr_and_unqualified_auto_ptr(self) -> None:
        legacy_cpp = (
            "#include <memory>\n"
            "void factory() {\n"
            "    std::auto_ptr<int> first(new int(1));\n"
            "    auto_ptr<int> second(first);\n"
            "}\n"
        ).encode("utf-8")
        unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("src/factory.cpp", legacy_cpp)

        findings = DeprecatedAutoPtrRule().evaluate(unit, _context())

        assert len(findings) == 2
        assert [f.location.line for f in findings] == [3, 4]
        assert all(f.rule_id == "CPP98-AUTO-PTR" for f in findings)

    def test_ignores_unique_ptr_comments_and_c_files(self) -> None:
        modern_cpp = (
            "#include <memory>\n"
            "// std::auto_ptr<int> legacy_comment;\n"
            "void factory() { auto ptr = std::make_unique<int>(42); }\n"
        ).encode("utf-8")
        cpp_unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize("src/modern.cpp", modern_cpp)
        assert DeprecatedAutoPtrRule().evaluate(cpp_unit, _context()) == ()

        c_unit = LegacySourceUnitNormalizer(enable_ast_parsing=False).normalize(
            "src/plain.c", b"int auto_ptr = 0;\n"
        )
        assert DeprecatedAutoPtrRule().evaluate(c_unit, _context()) == ()
'''


def main() -> None:
    targets: list[tuple[Path, str]] = [
        (PROJECT_ROOT / "src" / "hermitcore" / "discovery" / "source_normalizer.py", SOURCE_NORMALIZER_CODE),
        (PROJECT_ROOT / "src" / "hermitcore" / "reporting" / "sarif_report.py", SARIF_EXPORTER_CODE),
        (PROJECT_ROOT / "tests" / "unit" / "test_tdd_pipeline_contracts_and_sarif.py", SARIF_TDD_TEST_CODE),
        (
            PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "rules" / "cpp_security_modernization_rules.py",
            CPP_SECURITY_MODERNIZATION_RULES_CODE,
        ),
        (PROJECT_ROOT / "src" / "hermitcore" / "analyzers" / "rules" / "__init__.py", RULES_INIT_CODE),
        (
            PROJECT_ROOT / "tests" / "unit" / "test_tdd_cpp_security_and_modernization_rules.py",
            TDD_CPP_RULES_TEST_CODE,
        ),
    ]
    for path, content in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote -> {path.relative_to(PROJECT_ROOT)}")


if __name__ == "__main__":
    main()