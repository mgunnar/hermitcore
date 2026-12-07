"""Tests for the Knowledge Base Update Manager (7-step transactional engine, adapters, immutable snapshots,
rollback, air-gapped offline import, ISO draft policy, and frozen audit `reference_snapshot`)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from unittest import mock

from hermitcore.config import AuditConfig
from hermitcore.knowledge.snapshots import (
    build_audit_reference_snapshot,
    list_local_snapshots,
    verify_snapshot_dir,
)
from hermitcore.pipeline import run_audit_pipeline
from hermitcore.service import AuditBackendService
from tools.kb_manager.manager import KnowledgeBaseUpdateManager


def _make_fake_cwe_zip(version: str = "5.0", schema: str = "8.0") -> bytes:
    xml_body = f"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog Name="CWE" Version="{version}" Date="2026-06-01"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xsi:schemaLocation="http://cwe.mitre.org/cwe-7 http://cwe.mitre.org/data/xsd/cwe_schema_v{schema}.xsd">
  <Weaknesses>
    <Weakness ID="120" Name="Buffer Copy without Checking Size of Input">
      <Description>The program copies an input buffer without checking its size.</Description>
    </Weakness>
    <Weakness ID="787" Name="Out-of-bounds Write">
      <Description>The product writes data past the end of the intended buffer.</Description>
    </Weakness>
  </Weaknesses>
</Weakness_Catalog>
""".encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"cwec_v{version}.xml", xml_body)
    return buf.getvalue()


def _make_fake_fetcher(cwe_ver: str = "5.0", cwe_schema: str = "8.0", cg_sha: str = "69d2341abcdef0123456789abcdef0123456789a"):
    cwe_zip = _make_fake_cwe_zip(cwe_ver, cwe_schema)
    iso_rss = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Standard C++</title>
  <item><title>DIS 14882 C++26 Working Draft status update</title><pubDate>Mon, 01 Dec 2026 10:00:00 GMT</pubDate></item>
</channel></rss>"""
    wg21_json = json.dumps({"sha": "aa11bb22cc33dd44ee55ff6677889900aabbccdd", "commit": {"committer": {"date": "2026-12-01T12:00:00Z"}}}).encode("utf-8")
    cg_commit = json.dumps({"sha": cg_sha, "commit": {"message": "Update C.21 and R.1 guidance", "committer": {"date": "2026-11-20T09:00:00Z"}}}).encode("utf-8")
    cg_md = b"# C++ Core Guidelines\n### C.21: If you define or =delete any copy, move, or destructor function, define or =delete them all\n### R.1: Manage resources automatically using resource handles and RAII\n"
    kev_json = json.dumps({"catalogVersion": "2026.12.06", "dateReleased": "2026-12-06T00:00:00Z", "vulnerabilities": [{"cveID": "CVE-2022-37434"}]}).encode("utf-8")

    def _fetch(url: str, headers: dict[str, str] | None = None) -> tuple[bytes, dict[str, str]]:
        del headers
        if "cwec_latest.xml.zip" in url:
            return (cwe_zip, {"etag": '"cwe-5-0"'})
        if "isocpp.org/blog/rss" in url:
            return (iso_rss, {})
        if "cplusplus/draft" in url:
            return (wg21_json, {})
        if "CppCoreGuidelines/commits" in url:
            return (cg_commit, {"etag": '"cg-etag"'})
        if "CppCoreGuidelines.md" in url:
            return (cg_md, {})
        if "known_exploited_vulnerabilities" in url:
            return (kev_json, {})
        raise ValueError(f"Unexpected URL in mock fetcher: {url}")

    return _fetch


def test_kb_manager_7_step_update_immutable_snapshots_and_rollback(tmp_path: Path) -> None:
    snap_root = tmp_path / "kb_snaps"
    mgr = KnowledgeBaseUpdateManager(snapshots_dir=snap_root, fetcher=_make_fake_fetcher())

    # 0. Offline status works with zero network calls
    cards = mgr.list_sources_status()
    assert len(cards) == 5
    assert {c.source_id for c in cards} == {"mitre_cwe", "iso_cpp", "cpp_core_guidelines", "sei_cert", "vuln_intel"}

    # 1-3. Check remote & preview diff BEFORE installing (MITRE CWE 4.16 -> 5.0 / Schema 8.0)
    card_cwe, prev_cwe = mgr.check_source("mitre_cwe")
    assert card_cwe.status_code == "update_available"
    assert prev_cwe.has_changes is True
    assert prev_cwe.remote_version == "5.0"
    assert prev_cwe.remote_schema == "8.0"

    # 4-7. Apply 7-step update for MITRE CWE
    tx1 = mgr.apply_update("mitre_cwe", remote_info=prev_cwe.remote_info)
    assert tx1.success is True, tx1.errors
    assert tx1.version == "5.0"
    assert tx1.schema_version == "8.0"
    assert tx1.record_count == 2
    assert len(tx1.steps_completed) == 5

    # Second update (5.1) MUST NOT delete snapshot 5.0!
    mgr2 = KnowledgeBaseUpdateManager(snapshots_dir=snap_root, fetcher=_make_fake_fetcher(cwe_ver="5.1", cwe_schema="8.1"))
    tx2 = mgr2.apply_update("mitre_cwe")
    assert tx2.success is True, tx2.errors
    assert tx2.previous_snapshot_id == tx1.snapshot_id

    snaps = list_local_snapshots("mitre_cwe", snapshots_dir=snap_root)
    assert len(snaps) == 2
    assert all(s["integrity_ok"] for s in snaps)

    # Active audit reference snapshot reflects 5.1
    rs = build_audit_reference_snapshot(kb_snapshots_dir=snap_root)
    assert rs["mitre_cwe"]["version"] == "5.1"
    assert rs["mitre_cwe"]["schema"] == "8.1"
    assert rs["mitre_cwe"]["origin"] == "snapshot"

    # 1-click Rollback restores 5.0 without deleting 5.1
    rb = mgr2.rollback_source("mitre_cwe")
    assert rb.success is True
    assert rb.snapshot_id == tx1.snapshot_id
    rs_after_rb = build_audit_reference_snapshot(kb_snapshots_dir=snap_root)
    assert rs_after_rb["mitre_cwe"]["version"] == "5.0"
    assert len(list_local_snapshots("mitre_cwe", snapshots_dir=snap_root)) == 2


def test_iso_metadata_draft_policy_core_guidelines_sha_and_offline_import(tmp_path: Path) -> None:
    snap_root = tmp_path / "kb_snaps"
    full_sha = "69d2341abcdef0123456789abcdef0123456789a"
    mgr = KnowledgeBaseUpdateManager(snapshots_dir=snap_root, fetcher=_make_fake_fetcher(cg_sha=full_sha))

    # ISO C++ detects DIS 14882 in development and NEVER imports ISO normative text
    iso_card, iso_prev = mgr.check_source("iso_cpp")
    assert iso_card.status_code == "draft_in_development"
    assert iso_prev.is_draft_non_normative is True
    tx_iso = mgr.apply_update("iso_cpp", remote_info=iso_prev.remote_info)
    assert tx_iso.success is True

    # C++ Core Guidelines captures full 40-char commit SHA
    cg_card, cg_prev = mgr.check_source("cpp_core_guidelines")
    assert cg_card.status_code == "update_available"
    tx_cg = mgr.apply_update("cpp_core_guidelines", remote_info=cg_prev.remote_info)
    assert tx_cg.success is True
    assert tx_cg.commit_sha == full_sha
    assert tx_cg.record_count == 2

    # Incompatible CWE schema (>9.x) MUST fail validation and NEVER activate!
    bad_zip = tmp_path / "bad_cwe.zip"
    bad_zip.write_bytes(_make_fake_cwe_zip(version="99.0", schema="12.0"))
    bad_tx = mgr.import_offline_package("mitre_cwe", bad_zip)
    assert bad_tx.success is False
    assert any("incompatível" in e.lower() for e in bad_tx.errors)

    # Valid offline air-gapped CWE ZIP import succeeds cleanly
    good_zip = tmp_path / "offline_cwe_5_0.zip"
    good_zip.write_bytes(_make_fake_cwe_zip(version="5.0", schema="8.0"))
    good_tx = mgr.import_offline_package("mitre_cwe", good_zip)
    assert good_tx.success is True

    # Verify frozen `reference_snapshot` inside a full HermitCore audit (MD + HTML + DTO)
    ws = tmp_path / "cpp_ws"
    out = tmp_path / "audit_out"
    ws.mkdir()
    (ws / "main.cpp").write_text("#include <memory>\nvoid f(){ std::auto_ptr<int> p(new int(1)); }\n", encoding="utf-8")

    with mock.patch.dict(os.environ, {"HERMITCORE_KB_SNAPSHOTS_DIR": str(snap_root)}):
        res, run_dir = run_audit_pipeline(ws, out, AuditConfig(generate_pdf=False), quiet=True)

    rs = res.metadata.reference_snapshot
    assert rs["mitre_cwe"]["version"] == "5.0"
    assert rs["mitre_cwe"]["schema"] == "8.0"
    assert rs["cpp_core_guidelines"]["commit_sha"] == full_sha
    assert rs["iso_cpp"]["standard"] == "ISO/IEC 14882:2024"
    assert rs["iso_cpp"]["normative_text_imported"] is False
    assert rs["iso_cpp"]["wg21_draft_commit"] == "aa11bb22cc33dd44ee55ff6677889900aabbccdd"

    # Markdown, HTML (node --check + zero http://), and Service DTO all preserve reference_snapshot
    md_text = (run_dir / "00_executive_summary.md").read_text(encoding="utf-8")
    assert "Reference Snapshot" in md_text
    assert full_sha in md_text
    assert "v5.0" in md_text

    html_text = (run_dir / "html" / "audit_report.html").read_text(encoding="utf-8")
    assert "Reference Snapshot" in html_text
    assert full_sha in html_text
    assert "http://" not in html_text and "https://" not in html_text

    m_start = html_text.rfind("<script>")
    m_end = html_text.rfind("</script>")
    js_file = tmp_path / "check_kb_snap.js"
    js_file.write_text(html_text[m_start + 8 : m_end], encoding="utf-8")
    proc = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True, check=False)
    if proc.returncode != 127:
        assert proc.returncode == 0, proc.stderr

    svc = AuditBackendService()
    detail = svc.load_audit_detail(str(run_dir))
    assert detail.reference_snapshot["cpp_core_guidelines"]["commit_sha"] == full_sha

    # Verify CLI runner `tools.kb_manager status --json` works cleanly offline
    cli_proc = subprocess.run(
        [sys.executable, "-m", "tools.kb_manager", "--snapshots-dir", str(snap_root), "status", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 0, cli_proc.stderr
    parsed_status = json.loads(cli_proc.stdout)
    assert len(parsed_status) == 5


def test_gui_kb_manager_bridge_offline_import_and_rollback(tmp_path: Path) -> None:
    """Verify GUI bridge works cleanly offline and preserves Backend<->Frontend AST boundary."""
    from frontend.flet_app.kb_manager_bridge import (
        import_offline_knowledge_package,
        list_knowledge_sources_offline,
        rollback_knowledge_source,
    )

    snap_root = str(tmp_path / "gui_kb_snaps")
    cards = list_knowledge_sources_offline(snapshots_dir=snap_root)
    assert len(cards) == 5
    assert any(c["source_id"] == "mitre_cwe" for c in cards)

    cwe_zip = tmp_path / "cwe_5_2.zip"
    cwe_zip.write_bytes(_make_fake_cwe_zip(version="5.2", schema="8.0"))
    imp = import_offline_knowledge_package("mitre_cwe", str(cwe_zip), snapshots_dir=snap_root)
    assert imp["success"] is True
    assert imp["version"] == "5.2"

    cards_after = {c["source_id"]: c for c in list_knowledge_sources_offline(snapshots_dir=snap_root)}
    assert cards_after["mitre_cwe"]["local_version"] == "5.2"
    assert cards_after["mitre_cwe"]["snapshots_count"] == 1

    rb = rollback_knowledge_source("mitre_cwe", snapshots_dir=snap_root)
    assert rb["success"] is True
    assert rb["snapshot_id"] == "builtin"

