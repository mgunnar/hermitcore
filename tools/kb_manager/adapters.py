"""Pluggable Knowledge Source Adapters: MITRE CWE, ISO C++ (+WG21 Draft), C++ Core Guidelines, SEI CERT, OSV/KEV.

Strictly external to `src/hermitcore/`: all optional network fetches use Python stdlib `urllib.request`
with explicit timeouts and ONLY execute when explicitly invoked by the user via `tools.kb_manager`.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Callable

from tools.kb_manager.models import RemoteSourceInfo
from tools.ref_sync.builder import CPP_CORE_OSV_PRESET, build_vuln_intel_bundle, strip_url_scheme

HTTP_TIMEOUT_SECONDS = 25.0
USER_AGENT = "HermitCore-KBManager/1.0"

MITRE_CWE_LATEST_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
ISO_CPP_RSS_URL = "https://isocpp.org/blog/rss"
WG21_DRAFT_COMMITS_API_URL = "https://api.github.com/repos/cplusplus/draft/commits/main"
CPP_CG_COMMITS_API_URL = "https://api.github.com/repos/isocpp/CppCoreGuidelines/commits/master"
CPP_CG_RAW_MD_URL = "https://raw.githubusercontent.com/isocpp/CppCoreGuidelines/{sha}/CppCoreGuidelines.md"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

FetcherFn = Callable[[str, dict[str, str] | None], tuple[bytes, dict[str, str]]]


def default_http_fetch(url: str, headers: dict[str, str] | None = None) -> tuple[bytes, dict[str, str]]:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:  # nosec B310 (external manager only)
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return (data, resp_hdrs)


class MitreCweAdapter:
    """Official MITRE CWE ZIP/XML adapter (stdlib `zipfile` + `xml.etree.ElementTree`)."""

    source_id = "mitre_cwe"
    display_name = "MITRE CWE"
    transport = "official_download"
    default_action_label = "Atualizar CWE"
    license_notice = "MITRE CWE Terms of Use — taxonomia de fraquezas (não substitui CVEs publicadas)."

    def __init__(self, fetcher: FetcherFn | None = None) -> None:
        self._fetch = fetcher or default_http_fetch

    def _parse_cwe_xml_bytes(self, xml_bytes: bytes) -> tuple[str, str, str, list[dict[str, Any]]]:
        root = ET.fromstring(xml_bytes)
        ver = str(root.attrib.get("Version") or "").strip()
        pub_date = str(root.attrib.get("Date") or "").strip()
        schema_ver = ""
        for k, v in root.attrib.items():
            if k.lower().endswith("schemalocation"):
                m = re.search(r"cwe_schema_v([0-9]+(?:\.[0-9]+)*)", v, re.IGNORECASE)
                if m:
                    schema_ver = m.group(1)
        if not schema_ver:
            schema_ver = str(root.attrib.get("Schema") or "7.0")

        entries: list[dict[str, Any]] = []
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag != "Weakness":
                continue
            cid = str(elem.attrib.get("ID") or "").strip()
            name = str(elem.attrib.get("Name") or "").strip()
            if not cid or not name:
                continue
            desc = ""
            for ch in elem:
                if ch.tag.split("}")[-1] == "Description" and ch.text:
                    desc = " ".join(ch.text.split())[:320]
                    break
            entries.append(
                {
                    "ref_id": f"CWE-{cid}",
                    "source_id": "mitre_cwe",
                    "layer": "weakness_taxonomy",
                    "code": f"CWE-{cid}",
                    "title": name,
                    "summary": desc or name,
                    "edition": f"MITRE CWE {ver or '?'}",
                    "published_date": pub_date or "",
                    "official_locator": f"cwe.mitre.org/data/definitions/{cid}.html",
                }
            )
        return (ver, schema_ver, pub_date, entries)

    def _extract_xml_from_path(self, path: Path) -> bytes:
        if path.suffix.lower() == ".zip":
            with zipfile.ZipFile(path, "r") as zf:
                xml_names = [n for n in zf.namelist() if n.lower().endswith(".xml")]
                if not xml_names:
                    raise ValueError("Arquivo ZIP CWE não contém nenhum arquivo .xml.")
                return zf.read(xml_names[0])
        return path.read_bytes()

    def check_remote(self, local_state: dict[str, Any]) -> RemoteSourceInfo:
        del local_state
        raw_zip, hdrs = self._fetch(MITRE_CWE_LATEST_ZIP_URL, None)
        import io

        with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
            xml_names = [n for n in zf.namelist() if n.lower().endswith(".xml")]
            if not xml_names:
                raise ValueError("Feed remoto MITRE CWE ZIP sem arquivo XML interno.")
            xml_bytes = zf.read(xml_names[0])
        ver, schema, pub_date, entries = self._parse_cwe_xml_bytes(xml_bytes)
        return RemoteSourceInfo(
            source_id=self.source_id,
            remote_version=ver,
            remote_schema=schema,
            remote_published_at=pub_date,
            summary=f"MITRE CWE {ver} (Schema {schema}, {len(entries)} fraquezas catalogadas).",
            download_locator=strip_url_scheme(MITRE_CWE_LATEST_ZIP_URL),
            etag=hdrs.get("etag", ""),
            license_notice=self.license_notice,
            extra={"entries_count": len(entries)},
        )

    def fetch_to_staging(self, staging_dir: Path, remote_info: RemoteSourceInfo) -> Path:
        del remote_info
        raw_zip, _ = self._fetch(MITRE_CWE_LATEST_ZIP_URL, None)
        out = staging_dir / "cwec_latest.xml.zip"
        out.write_bytes(raw_zip)
        return out

    def validate_and_normalize(
        self,
        raw_input_path: Path,
        normalized_out_dir: Path,
        remote_info: RemoteSourceInfo | None = None,
    ) -> dict[str, Any]:
        del remote_info
        if raw_input_path.suffix.lower() == ".json":
            data = json.loads(raw_input_path.read_text(encoding="utf-8"))
            entries = data.get("entries") if isinstance(data, dict) else None
            if not isinstance(entries, list) or not entries:
                raise ValueError("JSON CWE inválido: campo 'entries' ausente ou vazio.")
            ver = str(data.get("version") or "custom")
            schema = str(data.get("schema_version") or "7.0")
            pub_date = str(data.get("published_at") or "")
        else:
            xml_bytes = self._extract_xml_from_path(raw_input_path)
            ver, schema, pub_date, entries = self._parse_cwe_xml_bytes(xml_bytes)
            if not ver or not entries:
                raise ValueError("XML CWE inválido: atributo Version ou lista de Weakness ausente.")

        # Schema compatibility guard (major <= 9 supported)
        major_m = re.match(r"^(\d+)", schema or "7.0")
        if major_m and int(major_m.group(1)) > 9:
            raise ValueError(f"Schema CWE {schema} incompatível com o normalizador atual (suporta até v9.x).")

        norm_payload = {
            "source_id": self.source_id,
            "version": ver,
            "schema_version": schema,
            "published_at": pub_date,
            "entries": entries,
        }
        normalized_out_dir.mkdir(parents=True, exist_ok=True)
        (normalized_out_dir / "mitre_cwe.json").write_text(
            json.dumps(norm_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return {
            "version": ver,
            "schema_version": schema,
            "published_at": pub_date,
            "record_count": len(entries),
            "summary": f"MITRE CWE {ver} · Schema {schema} ({len(entries)} fraquezas)",
            "license_notice": self.license_notice,
        }


class IsoCppAdapter:
    """ISO/IEC 14882 metadata & RSS tracker + optional WG21 public draft tracker (NEVER imports ISO normative text)."""

    source_id = "iso_cpp"
    display_name = "ISO C++"
    transport = "rss_atom"
    default_action_label = "Verificar status"
    license_notice = (
        "A atualização automática sincroniza APENAS metadados, status de edição (IS/DIS/CD) e rascunhos públicos "
        "WG21 (identificados como rascunho não-normativo). Texto normativo ISO exige cópia legitimamente licenciada."
    )

    def __init__(self, fetcher: FetcherFn | None = None) -> None:
        self._fetch = fetcher or default_http_fetch

    def _parse_rss(self, xml_bytes: bytes) -> list[dict[str, str]]:
        root = ET.fromstring(xml_bytes)
        items: list[dict[str, str]] = []
        for elem in root.iter():
            tag = elem.tag.split("}")[-1].lower()
            if tag in ("item", "entry"):
                title = ""
                pub = ""
                for ch in elem:
                    ctag = ch.tag.split("}")[-1].lower()
                    if ctag == "title" and ch.text:
                        title = " ".join(ch.text.split())
                    elif ctag in ("pubdate", "updated", "published") and ch.text:
                        pub = ch.text.strip()
                if title:
                    items.append({"title": title, "date": pub})
        return items[:15]

    def check_remote(self, local_state: dict[str, Any]) -> RemoteSourceInfo:
        del local_state
        rss_bytes, _ = self._fetch(ISO_CPP_RSS_URL, None)
        feed_items = self._parse_rss(rss_bytes)

        # Optional WG21 public draft commit SHA (explicitly marked as non-normative draft!)
        draft_sha = ""
        draft_date = ""
        try:
            draft_raw, _ = self._fetch(WG21_DRAFT_COMMITS_API_URL, {"Accept": "application/vnd.github+json"})
            draft_json = json.loads(draft_raw.decode("utf-8"))
            draft_sha = str(draft_json.get("sha") or "")
            draft_date = str(((draft_json.get("commit") or {}).get("committer") or {}).get("date") or "")[:10]
        except Exception:
            pass

        # Detect DIS/CD/C++26 lifecycle headlines
        edition_status = "published"
        status_headline = "ISO/IEC 14882:2024 publicada"
        for it in feed_items:
            t_low = it["title"].lower()
            if any(k in t_low for k in ("dis 14882", "c++26", "working draft", "committee draft")):
                edition_status = "draft_in_development"
                status_headline = it["title"][:120]
                break
        if draft_sha and edition_status == "published":
            edition_status = "draft_in_development"
            status_headline = "Nova edição em desenvolvimento (WG21 Working Draft)"

        return RemoteSourceInfo(
            source_id=self.source_id,
            remote_version="2026-draft" if edition_status == "draft_in_development" else "2024",
            remote_commit_sha=draft_sha,
            remote_published_at=draft_date or (feed_items[0]["date"][:16] if feed_items else ""),
            edition_status=edition_status,
            summary=status_headline,
            download_locator=strip_url_scheme(ISO_CPP_RSS_URL),
            is_draft_non_normative=True,
            license_notice=self.license_notice,
            extra={"rss_items": feed_items[:8], "standard": "ISO/IEC 14882:2024"},
        )

    def fetch_to_staging(self, staging_dir: Path, remote_info: RemoteSourceInfo) -> Path:
        payload = {
            "standard": str(remote_info.extra.get("standard") or "ISO/IEC 14882:2024"),
            "version": remote_info.remote_version or "2024",
            "edition_status": remote_info.edition_status or "published",
            "published_at": remote_info.remote_published_at,
            "wg21_draft_commit": remote_info.remote_commit_sha,
            "wg21_draft_notice": "Rascunho público WG21 (draft não-normativo — não constitui publicação ISO).",
            "normative_text_imported": False,
            "rss_notifications": remote_info.extra.get("rss_items") or [],
        }
        out = staging_dir / "iso_cpp_metadata.json"
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return out

    def validate_and_normalize(
        self,
        raw_input_path: Path,
        normalized_out_dir: Path,
        remote_info: RemoteSourceInfo | None = None,
    ) -> dict[str, Any]:
        del remote_info
        data = json.loads(raw_input_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data.get("standard"):
            raise ValueError("Metadados ISO C++ inválidos: campo 'standard' obrigatório.")
        # Enforce license guardrail: automated snapshots NEVER mark normative text as imported
        data["normative_text_imported"] = bool(data.get("normative_text_imported", False))
        normalized_out_dir.mkdir(parents=True, exist_ok=True)
        (normalized_out_dir / "iso_cpp_metadata.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return {
            "version": str(data.get("version") or "2024"),
            "standard": str(data.get("standard") or "ISO/IEC 14882:2024"),
            "edition_status": str(data.get("edition_status") or "published"),
            "wg21_draft_commit": str(data.get("wg21_draft_commit") or ""),
            "normative_text_imported": bool(data.get("normative_text_imported", False)),
            "published_at": str(data.get("published_at") or ""),
            "record_count": len(data.get("rss_notifications") or []),
            "summary": f"{data.get('standard')} · status={data.get('edition_status')} (metadados/WG21 draft)",
            "license_notice": self.license_notice,
        }


class CppCoreGuidelinesAdapter:
    """C++ Core Guidelines GitHub commit-SHA & content-hash adapter (`isocpp/CppCoreGuidelines`)."""

    source_id = "cpp_core_guidelines"
    display_name = "C++ Core Guidelines"
    transport = "git_or_github_api"
    default_action_label = "Verificar atualizações"
    license_notice = "MIT License (isocpp/CppCoreGuidelines) — rastreamento por commit SHA completo e hash de conteúdo."

    def __init__(self, fetcher: FetcherFn | None = None) -> None:
        self._fetch = fetcher or default_http_fetch

    def _extract_rules_from_markdown(self, md_text: str, commit_sha: str, pub_date: str) -> list[dict[str, Any]]:
        pat = re.compile(r"^[ \t]*###[ \t]+([A-Z]{1,4}\.\d+)[ \t]*:[ \t]*(.+)$", re.MULTILINE)
        entries: list[dict[str, Any]] = []
        seen: set[str] = set()
        for m in pat.finditer(md_text):
            code = m.group(1).strip()
            title = m.group(2).strip()[:180]
            if code in seen:
                continue
            seen.add(code)
            entries.append(
                {
                    "ref_id": f"CPP-CG:{code}",
                    "source_id": self.source_id,
                    "layer": "standard_guideline",
                    "code": code,
                    "title": title,
                    "summary": title,
                    "edition": f"C++ Core Guidelines ({commit_sha[:10]})",
                    "published_date": pub_date,
                    "official_locator": f"isocpp.github.io/CppCoreGuidelines/CppCoreGuidelines#{code.lower().replace('.', '')}",
                }
            )
        return entries

    def check_remote(self, local_state: dict[str, Any]) -> RemoteSourceInfo:
        headers = {"Accept": "application/vnd.github+json"}
        if local_state.get("etag"):
            headers["If-None-Match"] = str(local_state["etag"])
        raw, resp_hdrs = self._fetch(CPP_CG_COMMITS_API_URL, headers)
        data = json.loads(raw.decode("utf-8"))
        sha = str(data.get("sha") or "").strip()
        commit_info = data.get("commit") or {}
        pub_date = str((commit_info.get("committer") or {}).get("date") or "")[:10]
        msg = str(commit_info.get("message") or "").splitlines()[0][:120] if commit_info.get("message") else ""
        return RemoteSourceInfo(
            source_id=self.source_id,
            remote_version=pub_date or sha[:10],
            remote_commit_sha=sha,
            remote_published_at=pub_date,
            summary=f"Commit {sha[:10]} ({pub_date}): {msg}",
            download_locator=strip_url_scheme(CPP_CG_COMMITS_API_URL),
            etag=resp_hdrs.get("etag", ""),
            license_notice=self.license_notice,
        )

    def fetch_to_staging(self, staging_dir: Path, remote_info: RemoteSourceInfo) -> Path:
        sha = remote_info.remote_commit_sha or "master"
        url = CPP_CG_RAW_MD_URL.format(sha=sha)
        raw_md, _ = self._fetch(url, None)
        out = staging_dir / "CppCoreGuidelines.md"
        out.write_bytes(raw_md)
        return out

    def validate_and_normalize(
        self,
        raw_input_path: Path,
        normalized_out_dir: Path,
        remote_info: RemoteSourceInfo | None = None,
    ) -> dict[str, Any]:
        commit_sha = remote_info.remote_commit_sha if remote_info else ""
        pub_date = remote_info.remote_published_at if remote_info else ""
        if raw_input_path.suffix.lower() == ".json":
            data = json.loads(raw_input_path.read_text(encoding="utf-8"))
            entries = data.get("entries") if isinstance(data, dict) else None
            if not isinstance(entries, list) or not entries:
                raise ValueError("JSON C++ Core Guidelines inválido: 'entries' ausente ou vazio.")
            commit_sha = str(data.get("commit_sha") or commit_sha or "offline-import")
            pub_date = str(data.get("published_at") or pub_date)
            content_hash = hashlib.sha256(raw_input_path.read_bytes()).hexdigest()
        else:
            md_text = raw_input_path.read_text(encoding="utf-8", errors="replace")
            content_hash = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
            commit_sha = commit_sha or f"sha256:{content_hash[:16]}"
            entries = self._extract_rules_from_markdown(md_text, commit_sha, pub_date)
            if not entries:
                raise ValueError("Arquivo CppCoreGuidelines.md inválido: nenhuma regra (### X.N:) extraída.")

        payload = {
            "source_id": self.source_id,
            "commit_sha": commit_sha,
            "content_sha256": content_hash,
            "published_at": pub_date,
            "entries": entries,
        }
        normalized_out_dir.mkdir(parents=True, exist_ok=True)
        (normalized_out_dir / "cpp_core_guidelines.json").write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return {
            "version": pub_date or commit_sha[:10],
            "commit_sha": commit_sha,
            "content_sha256": content_hash,
            "published_at": pub_date,
            "record_count": len(entries),
            "summary": f"C++ Core Guidelines commit {commit_sha[:10]} ({len(entries)} diretrizes)",
            "license_notice": self.license_notice,
        }


class SeiCertAdapter:
    """SEI CERT C/C++ curated snapshot adapter (offline package & metadata versioning)."""

    source_id = "sei_cert"
    display_name = "SEI CERT C/C++"
    transport = "official_download"
    default_action_label = "Verificar / Importar"
    license_notice = "Carnegie Mellon SEI CERT C/C++ — atualização controlada por pacote curado/offline (sem scraping frágil)."

    def check_remote(self, local_state: dict[str, Any]) -> RemoteSourceInfo:
        cur_ver = str(local_state.get("version") or "2024")
        return RemoteSourceInfo(
            source_id=self.source_id,
            remote_version=cur_ver,
            remote_published_at=str(local_state.get("published_at") or "2024-01-01"),
            summary="SEI CERT não publica feed JSON único; utilize o catálogo curado ou Importar pacote offline.",
            license_notice=self.license_notice,
        )

    def fetch_to_staging(self, staging_dir: Path, remote_info: RemoteSourceInfo) -> Path:
        del staging_dir, remote_info
        raise ValueError("SEI CERT usa atualização controlada via 'Importar pacote offline (.json)'.")

    def validate_and_normalize(
        self,
        raw_input_path: Path,
        normalized_out_dir: Path,
        remote_info: RemoteSourceInfo | None = None,
    ) -> dict[str, Any]:
        del remote_info
        data = json.loads(raw_input_path.read_text(encoding="utf-8"))
        entries = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, list) or not entries:
            raise ValueError("JSON SEI CERT inválido: campo 'entries' obrigatório e não vazio.")
        ver = str(data.get("version") or "2024")
        pub_date = str(data.get("published_at") or "")
        normalized_out_dir.mkdir(parents=True, exist_ok=True)
        (normalized_out_dir / "sei_cert.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return {
            "version": ver,
            "published_at": pub_date,
            "record_count": len(entries),
            "summary": f"SEI CERT C/C++ {ver} ({len(entries)} regras)",
            "license_notice": self.license_notice,
        }


class OsvKevAdapter:
    """Unified adapter wrapping Phase 2 `tools/ref_sync/` (OSV cpp-core preset + CISA KEV + CVSS)."""

    source_id = "vuln_intel"
    display_name = "OSV + CISA KEV (CVEs)"
    transport = "rest_api"
    default_action_label = "Sincronizar OSV/KEV"
    license_notice = "OSV (CC-BY-4.0) + CISA KEV (Public Domain) + FIRST CVSS — aplicado apenas sob Evidence Gate."

    def __init__(self, fetcher: FetcherFn | None = None, vuln_db_dir: Path | None = None) -> None:
        self._fetch = fetcher or default_http_fetch
        self._vuln_db_dir = vuln_db_dir

    def check_remote(self, local_state: dict[str, Any]) -> RemoteSourceInfo:
        del local_state
        raw, hdrs = self._fetch(CISA_KEV_URL, None)
        kev_data = json.loads(raw.decode("utf-8"))
        cat_ver = str(kev_data.get("catalogVersion") or "").strip()
        rel_date = str(kev_data.get("dateReleased") or "")[:10]
        cnt = len(kev_data.get("vulnerabilities") or [])
        return RemoteSourceInfo(
            source_id=self.source_id,
            remote_version=cat_ver or rel_date or "latest",
            remote_published_at=rel_date,
            summary=f"CISA KEV {cat_ver} ({cnt} CVEs ativamente exploradas) + preset OSV cpp-core ({len(CPP_CORE_OSV_PRESET)} libs).",
            download_locator=strip_url_scheme(CISA_KEV_URL),
            etag=hdrs.get("etag", ""),
            license_notice=self.license_notice,
            extra={"kev_count": cnt},
        )

    def fetch_to_staging(self, staging_dir: Path, remote_info: RemoteSourceInfo) -> Path:
        del remote_info
        out_dir = staging_dir / "vuln_bundle"
        build_vuln_intel_bundle(
            out_dir,
            fetch_kev=True,
            fetch_osv_packages=list(CPP_CORE_OSV_PRESET),
        )
        return out_dir

    def validate_and_normalize(
        self,
        raw_input_path: Path,
        normalized_out_dir: Path,
        remote_info: RemoteSourceInfo | None = None,
    ) -> dict[str, Any]:
        del remote_info
        src_dir = raw_input_path if raw_input_path.is_dir() else raw_input_path.parent
        db_src = src_dir / "vuln_intel.sqlite"
        mf_src = src_dir / "manifest.json"
        if not db_src.is_file() or not mf_src.is_file():
            raise ValueError("Pacote vuln_intel inválido: 'vuln_intel.sqlite' e 'manifest.json' são obrigatórios.")
        mf = json.loads(mf_src.read_text(encoding="utf-8"))
        import shutil

        normalized_out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(db_src, normalized_out_dir / "vuln_intel.sqlite")
        shutil.copy2(mf_src, normalized_out_dir / "vuln_manifest.json")
        # Also mirror into default `~/.hermitcore/vuln_intel` when explicitly configured
        if self._vuln_db_dir is not None:
            self._vuln_db_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(db_src, self._vuln_db_dir / "vuln_intel.sqlite")
            shutil.copy2(mf_src, self._vuln_db_dir / "manifest.json")

        cnts = mf.get("counts") or {}
        return {
            "version": str(mf.get("bundle_version") or "1.0.0"),
            "published_at": str(mf.get("fetched_at") or ""),
            "record_count": int(cnts.get("vulnerabilities", 0) or 0),
            "summary": f"OSV/KEV snapshot {mf.get('fetched_at', '?')} ({cnts.get('vulnerabilities', 0)} vulns, {cnts.get('kev_enriched_vulnerabilities', 0)} KEV)",
            "license_notice": self.license_notice,
        }
