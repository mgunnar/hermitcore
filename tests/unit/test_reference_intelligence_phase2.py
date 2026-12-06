"""Tests for Reference Intelligence Phase 2: external `tools/ref_sync`, offline SHA-256 SQLite reader,
FIRST CVSS v3.1 calculation, CISA KEV enrichment, and strict component+version Evidence Gate."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from hermitcore.analyzers.component_versions import extract_component_versions_from_workspace
from hermitcore.config import AuditConfig
from hermitcore.knowledge.vuln_intel import (
    compare_versions,
    inspect_vuln_db_status,
    match_component_vulnerabilities,
)
from hermitcore.pipeline import run_audit_pipeline
from tools.ref_sync.builder import (
    build_vuln_intel_bundle,
    compute_cvss31_base_score,
    verify_vuln_intel_bundle,
)


def _write_sample_osv_and_kev(tmp_path: Path) -> tuple[Path, Path]:
    osv_data = [
        {
            "id": "OSV-2022-ZLIB-1",
            "aliases": ["CVE-2022-37434"],
            "summary": "Heap-based buffer over-read or overflow in zlib inflate via large gzip header extra field.",
            "published": "2022-08-05T00:00:00Z",
            "modified": "2024-01-10T00:00:00Z",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
            ],
            "database_specific": {"cwe_ids": ["CWE-787", "CWE-120"]},
            "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2022-37434"}],
            "affected": [
                {
                    "package": {"ecosystem": "OSS-Fuzz", "name": "zlib"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "1.2.0"}, {"fixed": "1.2.13"}],
                        }
                    ],
                }
            ],
        },
        {
            "id": "OSV-2022-OSSL-1",
            "aliases": ["CVE-2022-0778"],
            "summary": "Infinite loop in BN_mod_sqrt() parsing certificates in OpenSSL.",
            "published": "2022-03-15T00:00:00Z",
            "modified": "2023-05-01T00:00:00Z",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}
            ],
            "database_specific": {"cwe_ids": ["CWE-835"]},
            "affected": [
                {
                    "package": {"ecosystem": "OSS-Fuzz", "name": "openssl"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "1.1.1"}, {"fixed": "1.1.1n"}],
                        }
                    ],
                }
            ],
        },
        {
            "id": "OSV-2020-BOOST-1",
            "aliases": ["CVE-2020-99999"],
            "summary": "Synthetic Boost vulnerability used to verify Evidence Gate on minimum constraints.",
            "published": "2020-01-01T00:00:00Z",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
            ],
            "affected": [
                {
                    "package": {"ecosystem": "OSS-Fuzz", "name": "boost"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "1.70.0"}, {"fixed": "1.80.0"}],
                        }
                    ],
                }
            ],
        },
    ]
    kev_data = {
        "catalogVersion": "2026.12.06",
        "vulnerabilities": [
            {
                "cveID": "CVE-2022-37434",
                "dateAdded": "2022-09-15",
                "dueDate": "2022-10-06",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }
    osv_path = tmp_path / "osv_sample.json"
    kev_path = tmp_path / "kev_sample.json"
    osv_path.write_text(json.dumps(osv_data), encoding="utf-8")
    kev_path.write_text(json.dumps(kev_data), encoding="utf-8")
    return osv_path, kev_path


def test_ref_sync_build_cvss31_kev_and_sha256_tamper_detection(tmp_path: Path) -> None:
    score, sev = compute_cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8
    assert sev == "Critical"

    assert compare_versions("1.1.1k", "1.1.1n") == -1
    assert compare_versions("1.2.13", "1.2.13") == 0
    assert compare_versions("1.2.11", "1.2.13") == -1

    osv_file, kev_file = _write_sample_osv_and_kev(tmp_path)
    bundle_dir = tmp_path / "vuln_bundle"
    res = build_vuln_intel_bundle(
        bundle_dir,
        osv_files=[osv_file],
        kev_file=kev_file,
        fetched_at="2026-12-06",
    )
    assert res.vulnerabilities_count == 3
    assert res.kev_enriched_count == 1
    assert res.affected_ranges_count == 3

    ok, errs, manifest = verify_vuln_intel_bundle(bundle_dir)
    assert ok is True, errs
    assert manifest["fetched_at"] == "2026-12-06"

    st = inspect_vuln_db_status(bundle_dir)
    assert st.available is True
    assert st.integrity_ok is True
    assert st.vulnerabilities_count == 3
    assert st.kev_enriched_count == 1

    # Tamper with SQLite file -> Core reader MUST reject it
    db_file = bundle_dir / "vuln_intel.sqlite"
    with db_file.open("ab") as fh:
        fh.write(b"TAMPER")
    bad_st = inspect_vuln_db_status(bundle_dir)
    assert bad_st.available is True
    assert bad_st.integrity_ok is False
    assert any("SHA-256" in e for e in bad_st.errors)


def test_strict_evidence_gate_extracts_exact_versions_and_blocks_unconfirmed_cves(tmp_path: Path) -> None:
    osv_file, kev_file = _write_sample_osv_and_kev(tmp_path)
    bundle_dir = tmp_path / "vuln_bundle"
    build_vuln_intel_bundle(bundle_dir, osv_files=[osv_file], kev_file=kev_file, fetched_at="2026-12-06")

    ws = tmp_path / "cpp_app"
    (ws / "third_party" / "zlib").mkdir(parents=True)
    (ws / "third_party" / "openssl").mkdir(parents=True)
    (ws / "third_party" / "zlib" / "zlib.h").write_text(
        '#define ZLIB_VERSION "1.2.11"\n',
        encoding="utf-8",
    )
    (ws / "third_party" / "openssl" / "opensslv.h").write_text(
        '#define OPENSSL_VERSION_TEXT "OpenSSL 1.1.1k  25 Mar 2021"\n',
        encoding="utf-8",
    )
    # Boost only has a minimum CMake constraint (NOT exact), libcurl has no version -> BOTH must be blocked by Evidence Gate!
    (ws / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "find_package(Boost 1.74 REQUIRED)\n"
        "find_package(CURL REQUIRED)\n",
        encoding="utf-8",
    )

    discovered = list(ws.rglob("*"))
    comps = extract_component_versions_from_workspace(ws, discovered_paths=discovered, anonymize_paths=False)
    by_norm = {c.component_norm: c for c in comps}

    assert by_norm["zlib"].evidence_status == "confirmed"
    assert by_norm["zlib"].version == "1.2.11"
    assert by_norm["openssl"].evidence_status == "confirmed"
    assert by_norm["openssl"].version == "1.1.1k"
    assert by_norm["boost"].evidence_status == "minimum_constraint_only"
    assert by_norm["curl"].evidence_status == "unconfirmed"

    st, matches, skipped = match_component_vulnerabilities(comps, vuln_db_dir=bundle_dir)
    assert st.integrity_ok is True
    matched_cves = {m.cve_id for m in matches}
    assert "CVE-2022-37434" in matched_cves  # zlib 1.2.11 (< 1.2.13) + CISA KEV
    assert "CVE-2022-0778" in matched_cves  # OpenSSL 1.1.1k (< 1.1.1n)
    assert "CVE-2020-99999" not in matched_cves  # Boost blocked by Evidence Gate!

    # KEV vulnerability must be prioritized first
    assert matches[0].cve_id == "CVE-2022-37434"
    assert matches[0].in_cisa_kev is True
    assert matches[0].cvss_score == 9.8
    assert matches[0].ontology == "published_vulnerability"
    assert not matches[0].official_locator.startswith(("http://", "https://"))
    assert {s.component_norm for s in skipped} >= {"boost", "curl"}


def test_phase2_pipeline_end_to_end_and_offline_html_node_check(tmp_path: Path) -> None:
    osv_file, kev_file = _write_sample_osv_and_kev(tmp_path)
    bundle_dir = tmp_path / "vuln_bundle"
    build_vuln_intel_bundle(bundle_dir, osv_files=[osv_file], kev_file=kev_file, fetched_at="2026-12-06")

    ws = tmp_path / "demo_repo"
    out = tmp_path / "audit_out"
    (ws / "deps").mkdir(parents=True)
    (ws / "deps" / "zlib.h").write_text('#define ZLIB_VERSION "1.2.11"\n', encoding="utf-8")
    (ws / "main.cpp").write_text('#include <stdio.h>\nint main(){ char b[8]; gets(b); return 0; }\n', encoding="utf-8")

    cfg = AuditConfig(vuln_db_dir=str(bundle_dir), generate_pdf=False)
    res, run_dir = run_audit_pipeline(ws, out, cfg, quiet=True)

    vsec = next((s for s in res.component_sections if s.component_id == "core.vuln_intel"), None)
    assert vsec is not None
    assert vsec.metrics["matched_count"] == 1
    assert vsec.metrics["kev_count"] == 1
    md_files = list(run_dir.rglob("*.md"))
    assert any("CVE-2022-37434" in p.read_text(encoding="utf-8", errors="replace") for p in md_files)

    html_path = run_dir / "html" / "audit_report.html"
    html_text = html_path.read_text(encoding="utf-8")
    assert "CVE-2022-37434" in html_text
    assert "CISA KEV" in html_text
    assert "http://" not in html_text
    assert "https://" not in html_text

    # Verify generated JS passes real Node syntax check if node is installed
    m_start = html_text.rfind("<script>")
    m_end = html_text.rfind("</script>")
    assert m_start != -1 and m_end > m_start
    js_file = tmp_path / "check_phase2.js"
    js_file.write_text(html_text[m_start + 8 : m_end], encoding="utf-8")
    proc = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True, check=False)
    if proc.returncode != 127:
        assert proc.returncode == 0, f"Node JS check failed:\n{proc.stderr}"

    # Verify CLI runner `tools.ref_sync verify` works cleanly
    cli_proc = subprocess.run(
        [sys.executable, "-m", "tools.ref_sync", "verify", str(bundle_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 0, cli_proc.stderr
    assert "SHA-256 verificado" in cli_proc.stdout
