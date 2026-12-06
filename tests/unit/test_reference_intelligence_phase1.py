"""Phase 1 Offline Reference Intelligence tests: SHA-256 manifest integrity, ontological separation, rule linking, and offline HTML safety."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hermitcore.config import AuditConfig
from hermitcore.history import run_environment_diagnostics
from hermitcore.knowledge.references import (
    get_reference,
    get_reference_catalog_status,
    list_all_references,
    list_reference_sources,
    resolve_references_for_rule,
    verify_reference_catalog_integrity,
)
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.rules import get_rule_references
from hermitcore.service import AuditBackendService


def test_reference_catalog_sha256_integrity_and_provenance_metadata() -> None:
    """Embedded Phase 1 reference JSONs must pass canonical SHA-256 verification and carry complete provenance."""
    ok, errs = verify_reference_catalog_integrity()
    assert ok is True, f"Reference catalog SHA-256 integrity failed: {errs}"
    assert errs == []

    sources = {s.source_id: s for s in list_reference_sources()}
    assert set(sources.keys()) == {"iso_cpp", "iso_c", "cpp_core_guidelines", "sei_cert", "mitre_cwe"}
    for sid, src in sources.items():
        assert src.display_name and src.organization and src.version and src.published_at
        assert src.layer in ("standard_guideline", "weakness_taxonomy")
        if sid == "mitre_cwe":
            assert src.layer == "weakness_taxonomy"
        else:
            assert src.layer == "standard_guideline"

    refs = list_all_references()
    assert len(refs) >= 50
    # Strict ontological separation: Phase 1 never fabricates published CVEs
    assert all(not r.ref_id.upper().startswith("CVE-") for r in refs)
    # Offline safety: locators never embed raw http:// or https:// protocols
    assert all("http://" not in r.official_locator and "https://" not in r.official_locator for r in refs)

    status = get_reference_catalog_status()
    assert status["integrity_ok"] is True
    assert status["standards_guidelines_count"] >= 30
    assert status["weakness_taxonomy_count"] >= 15

    diag = run_environment_diagnostics()
    assert "reference_intel_catalog" in diag
    assert "SHA-256 OK" in diag["reference_intel_catalog"]


def test_rule_reference_resolution_maps_security_ast_quality_and_iso_rules() -> None:
    """Key rules across Security CWE, AST, Quality, x64, and ISO C/C++ resolve to traceable catalog references."""
    checks = {
        "SEC-CWE78-COMMAND-INJECTION": {"CWE-78", "CERT-C:ENV33-C"},
        "SEC-CWE120-UNBOUNDED-COPY": {"CWE-120", "CERT-C:STR31-C"},
        "SEC-CWE416-USE-AFTER-FREE-PATTERN": {"CWE-416", "CWE-415", "CERT-C:MEM30-C"},
        "AST-VIRTUAL-DTOR-MISSING": {"CPP-CG:C.35", "CERT-CPP:OOP52-CPP"},
        "AST-RULE-OF-THREE-FIVE": {"CPP-CG:C.21"},
        "AST-HEADER-NON-INLINE-DEF": {"ISO-CPP-ODR", "CPP-CG:SF.2"},
        "QUAL-HIGH-CYCLOMATIC-COMPLEXITY": {"CPP-CG:F.3", "CWE-1121"},
        "X64-PTR-TO-32BIT-CAST": {"CERT-C:INT36-C", "CWE-681"},
        "CPP-AUTO-PTR": {"ISO-CPP17", "CPP-CG:R.1"},
        "C-REMOVED-GETS": {"ISO-C11", "CWE-242"},
    }
    for rule_id, expected_ids in checks.items():
        resolved = get_rule_references(rule_id)
        found_ids = {r["ref_id"] for r in resolved}
        assert expected_ids.issubset(found_ids), f"{rule_id}: expected {expected_ids}, got {found_ids}"
        for rid in found_ids:
            assert get_reference(rid) is not None

    # Token fallback also works for arbitrary standard_ref strings
    ad_hoc = resolve_references_for_rule("CUSTOM-DEMO", standard_ref="CWE-134 | SEI CERT C FIO30-C")
    assert {r.ref_id for r in ad_hoc} == {"CWE-134", "CERT-C:FIO30-C"}


def test_reference_intelligence_end_to_end_in_service_and_offline_html(tmp_path: Path) -> None:
    """Findings in Service DTOs and HTML embed structured references while keeping HTML 100% free of http(s) links."""
    ws = tmp_path / "ref_intel_ws"
    ws.mkdir()
    (ws / "sample.cpp").write_text(
        "#include <cstdio>\n"
        "#include <cstdlib>\n"
        "class Base { public: virtual void run() = 0; };\n"
        "void f(const char* cmd) { system(cmd); printf(cmd); }\n",
        encoding="utf-8",
    )

    _res, run_dir = run_audit_pipeline(ws, tmp_path / "out_ref", AuditConfig(), quiet=True)

    svc = AuditBackendService()
    detail = svc.load_audit_detail(str(run_dir))
    by_rid = {f.rule_id: f for f in detail.findings}
    assert "SEC-CWE78-COMMAND-INJECTION" in by_rid
    cwe78_refs = {r["ref_id"] for r in by_rid["SEC-CWE78-COMMAND-INJECTION"].references}
    assert "CWE-78" in cwe78_refs and "CERT-C:ENV33-C" in cwe78_refs

    html = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "http://" not in html and "https://" not in html
    assert "function refPillsHtml(" in html
    m_json = re.search(r'<script id="audit-data" type="application/json">(.*?)</script>', html, re.DOTALL)
    assert m_json is not None
    payload = json.loads(m_json.group(1))
    assert payload["meta"]["reference_catalog"]["integrity_ok"] is True
