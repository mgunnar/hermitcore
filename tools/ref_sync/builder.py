"""Offline Vulnerability Intelligence SQLite builder & SHA-256 verifier (OSV + CISA KEV + FIRST CVSS).

Strictly outside `src/hermitcore/`: optional network fetches (`--fetch-kev` / `--fetch-osv`) happen
ONLY when explicitly requested via `tools.ref_sync`, while local JSON ingestion works 100% offline.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tools.ref_sync.schema import (
    VULN_DB_FILENAME,
    VULN_INTEL_SCHEMA_VERSION,
    VULN_MANIFEST_FILENAME,
    init_vuln_db,
)

CISA_KEV_OFFICIAL_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERY_OFFICIAL_URL = "https://api.osv.dev/v1/query"

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)

# Curated C/C++ OSV ecosystem packages preset (`--preset cpp-core`)
CPP_CORE_OSV_PRESET: tuple[tuple[str, str], ...] = (
    ("OSS-Fuzz", "zlib"),
    ("OSS-Fuzz", "openssl"),
    ("OSS-Fuzz", "libressl"),
    ("OSS-Fuzz", "mbedtls"),
    ("OSS-Fuzz", "wolfssl"),
    ("OSS-Fuzz", "curl"),
    ("OSS-Fuzz", "sqlite3"),
    ("OSS-Fuzz", "libpng"),
    ("OSS-Fuzz", "libxml2"),
    ("OSS-Fuzz", "expat"),
    ("OSS-Fuzz", "libtiff"),
    ("OSS-Fuzz", "libjpeg-turbo"),
    ("OSS-Fuzz", "libwebp"),
    ("OSS-Fuzz", "zstd"),
    ("OSS-Fuzz", "lz4"),
    ("OSS-Fuzz", "xz"),
    ("OSS-Fuzz", "bzip2"),
    ("OSS-Fuzz", "pcre2"),
    ("OSS-Fuzz", "protobuf"),
    ("OSS-Fuzz", "grpc"),
    ("OSS-Fuzz", "ffmpeg"),
    ("OSS-Fuzz", "icu"),
    ("OSS-Fuzz", "c-ares"),
    ("OSS-Fuzz", "nghttp2"),
    ("OSS-Fuzz", "libtorrent"),
    ("OSS-Fuzz", "boost"),
    ("OSS-Fuzz", "qt"),
    ("OSS-Fuzz", "fmt"),
    ("OSS-Fuzz", "opencv"),
    ("OSS-Fuzz", "rapidjson"),
    ("OSS-Fuzz", "libevent"),
    ("OSS-Fuzz", "re2"),
)

# Canonical component aliases so e.g. `libcurl`/`curl`, `libpng`/`png`, `libtorrent-rasterbar`/`libtorrent`, etc. match cleanly
_COMPONENT_ALIASES: dict[str, str] = {
    "libz": "zlib",
    "zlib": "zlib",
    "openssl": "openssl",
    "libssl": "openssl",
    "libcrypto": "openssl",
    "libressl": "libressl",
    "boringssl": "boringssl",
    "mbedtls": "mbedtls",
    "wolfssl": "wolfssl",
    "libcurl": "curl",
    "curl": "curl",
    "sqlite3": "sqlite",
    "sqlite": "sqlite",
    "libsqlite3": "sqlite",
    "libpng": "libpng",
    "png": "libpng",
    "libxml2": "libxml2",
    "xml2": "libxml2",
    "expat": "expat",
    "libexpat": "expat",
    "boost": "boost",
    "qt": "qt",
    "qt5": "qt",
    "qt6": "qt",
    "qtbase": "qt",
    "libtorrent": "libtorrent",
    "libtorrent-rasterbar": "libtorrent",
    "libtorrentrasterbar": "libtorrent",
    "libtiff": "libtiff",
    "tiff": "libtiff",
    "libjpeg-turbo": "libjpeg-turbo",
    "libjpeg": "libjpeg-turbo",
    "libwebp": "libwebp",
    "webp": "libwebp",
    "bzip2": "bzip2",
    "bz2": "bzip2",
    "lz4": "lz4",
    "liblz4": "lz4",
    "xz": "xz",
    "liblzma": "xz",
    "zstd": "zstd",
    "libzstd": "zstd",
    "protobuf": "protobuf",
    "libprotobuf": "protobuf",
    "grpc": "grpc",
    "ffmpeg": "ffmpeg",
    "libavcodec": "ffmpeg",
    "libavformat": "ffmpeg",
    "libavutil": "ffmpeg",
    "pcre": "pcre",
    "pcre2": "pcre2",
    "icu": "icu",
    "icu4c": "icu",
    "c-ares": "c-ares",
    "cares": "c-ares",
    "nghttp2": "nghttp2",
    "libnghttp2": "nghttp2",
    "nlohmann_json": "nlohmann_json",
    "nlohmann-json": "nlohmann_json",
    "rapidjson": "rapidjson",
    "fmt": "fmt",
    "fmtlib": "fmt",
    "spdlog": "spdlog",
    "opencv": "opencv",
    "opencv2": "opencv",
    "sdl": "sdl2",
    "sdl2": "sdl2",
    "sdl3": "sdl3",
    "wxwidgets": "wxwidgets",
    "poco": "poco",
    "eigen": "eigen",
    "eigen3": "eigen",
    "codejock": "codejock",
    "toolkitpro": "codejock",
    "googletest": "googletest",
    "gtest": "googletest",
    "catch2": "catch2",
    "yaml-cpp": "yaml-cpp",
    "abseil": "abseil",
    "absl": "abseil",
    "re2": "re2",
    "rocksdb": "rocksdb",
    "leveldb": "leveldb",
    "libevent": "libevent",
    "libuv": "libuv",
    "asio": "asio",
}


def normalize_component_name(name: str) -> str:
    raw = re.sub(r"[^a-z0-9._+-]+", "", (name or "").strip().lower())
    if not raw:
        return ""
    if raw in _COMPONENT_ALIASES:
        return _COMPONENT_ALIASES[raw]
    if raw.startswith("boost-") or raw.startswith("boost_"):
        return "boost"
    if raw.startswith("qt5") or raw.startswith("qt6"):
        return "qt"
    return raw


def strip_url_scheme(url_or_locator: str) -> str:
    """Keep official locator scheme-free so offline HTML/reports never emit `http://` or `https://`."""
    s = (url_or_locator or "").strip()
    for prefix in ("https://", "http://"):
        if s.lower().startswith(prefix):
            return s[len(prefix) :]
    return s


def compute_cvss31_base_score(vector: str) -> tuple[float | None, str]:
    """Pure-Python FIRST CVSS v3.1 Base Score calculator from a `CVSS:3.1/...` or `CVSS:3.0/...` vector.

    Returns `(base_score, qualitative_severity)` or `(None, '')` if the vector is invalid or incomplete.
    """
    vec = (vector or "").strip()
    if not (vec.startswith("CVSS:3.1/") or vec.startswith("CVSS:3.0/")):
        return (None, "")
    parts: dict[str, str] = {}
    for token in vec.split("/")[1:]:
        if ":" in token:
            k, v = token.split(":", 1)
            parts[k.upper()] = v.upper()

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}
    scope = parts.get("S")
    if scope not in ("U", "C"):
        return (None, "")
    pr_map = {"N": 0.85, "L": 0.62 if scope == "U" else 0.68, "H": 0.27 if scope == "U" else 0.50}

    try:
        av = av_map[parts["AV"]]
        ac = ac_map[parts["AC"]]
        pr = pr_map[parts["PR"]]
        ui = ui_map[parts["UI"]]
        c = cia_map[parts["C"]]
        i = cia_map[parts["I"]]
        a = cia_map[parts["A"]]
    except KeyError:
        return (None, "")

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0.0:
        score = 0.0
    else:
        raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
        # FIRST CVSS v3.1 Roundup function (1 decimal place, ceiling on 1e-5 integer grid)
        int_input = round(raw * 100000)
        if (int_input % 10000) == 0:
            score = int_input / 100000.0
        else:
            score = (math.floor(int_input / 10000) + 1) / 10.0

    score = round(min(10.0, max(0.0, score)), 1)
    return (score, severity_from_cvss_score(score))


def severity_from_cvss_score(score: float | None) -> str:
    if score is None:
        return ""
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Informational"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract_osv_records(raw_data: Any) -> list[dict[str, Any]]:
    if isinstance(raw_data, list):
        return [x for x in raw_data if isinstance(x, dict)]
    if isinstance(raw_data, dict):
        if "vulns" in raw_data and isinstance(raw_data["vulns"], list):
            return [x for x in raw_data["vulns"] if isinstance(x, dict)]
        if "id" in raw_data:
            return [raw_data]
    return []


def _parse_kev_catalog(raw_data: Any) -> dict[str, dict[str, str]]:
    """Parse CISA KEV JSON (`vulnerabilities` list) into `{CVE-ID: {date_added, due_date, ransomware_use}}`."""
    kev_map: dict[str, dict[str, str]] = {}
    items = raw_data.get("vulnerabilities", []) if isinstance(raw_data, dict) else (raw_data if isinstance(raw_data, list) else [])
    for item in items:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or item.get("cve_id") or "").strip().upper()
        if not cve:
            continue
        kev_map[cve] = {
            "date_added": str(item.get("dateAdded") or item.get("date_added") or "").strip(),
            "due_date": str(item.get("dueDate") or item.get("due_date") or "").strip(),
            "ransomware_use": str(item.get("knownRansomwareCampaignUse") or item.get("ransomware_use") or "").strip(),
        }
    return kev_map


def _fetch_json_url(url: str, *, post_body: dict[str, Any] | None = None, timeout: float = 20.0) -> Any:
    headers = {"User-Agent": "HermitCore-RefSync/1.0"}
    data_bytes = None
    if post_body is not None:
        data_bytes = json.dumps(post_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data_bytes, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 (external sync tool only)
        return json.loads(resp.read().decode("utf-8"))


@dataclass
class VulnBundleBuildResult:
    output_dir: str
    sqlite_path: str
    manifest_path: str
    sqlite_sha256: str
    sqlite_size_bytes: int
    vulnerabilities_count: int
    affected_ranges_count: int
    kev_enriched_count: int
    fetched_at: str
    sources_used: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_vuln_intel_bundle(
    output_dir: Path,
    *,
    osv_files: list[Path] | None = None,
    osv_dirs: list[Path] | None = None,
    kev_file: Path | None = None,
    fetch_kev: bool = False,
    fetch_osv_packages: list[tuple[str, str]] | None = None,
    bundle_version: str = "1.0.0",
    fetched_at: str | None = None,
) -> VulnBundleBuildResult:
    """Build an offline, SHA-256-verified `vuln_intel.sqlite` + `manifest.json` bundle."""
    out = Path(output_dir).resolve(strict=False)
    out.mkdir(parents=True, exist_ok=True)
    db_path = out / VULN_DB_FILENAME
    manifest_path = out / VULN_MANIFEST_FILENAME
    if db_path.exists():
        db_path.unlink()

    ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    eff_fetched_at = (fetched_at or ts_now[:10]).strip()

    sources_used: list[str] = []
    kev_map: dict[str, dict[str, str]] = {}
    if kev_file is not None and Path(kev_file).is_file():
        kev_raw = json.loads(Path(kev_file).read_text(encoding="utf-8"))
        kev_map.update(_parse_kev_catalog(kev_raw))
        sources_used.append("CISA KEV (local JSON)")
    if fetch_kev:
        kev_raw = _fetch_json_url(CISA_KEV_OFFICIAL_URL)
        kev_map.update(_parse_kev_catalog(kev_raw))
        sources_used.append("CISA KEV (official live feed)")

    osv_records: list[dict[str, Any]] = []
    for fpath in osv_files or []:
        p = Path(fpath)
        if p.is_file():
            osv_records.extend(_extract_osv_records(json.loads(p.read_text(encoding="utf-8"))))
            if "OSV (local JSON)" not in sources_used:
                sources_used.append("OSV (local JSON)")
    for dpath in osv_dirs or []:
        dp = Path(dpath)
        if dp.is_dir():
            for jf in sorted(dp.rglob("*.json")):
                osv_records.extend(_extract_osv_records(json.loads(jf.read_text(encoding="utf-8"))))
            if "OSV (local JSON)" not in sources_used:
                sources_used.append("OSV (local JSON)")
    for eco, pkg in fetch_osv_packages or []:
        payload: dict[str, Any] = {"package": {"name": pkg}}
        if eco:
            payload["package"]["ecosystem"] = eco
        resp = _fetch_json_url(OSV_QUERY_OFFICIAL_URL, post_body=payload)
        osv_records.extend(_extract_osv_records(resp))
        if "OSV (official API)" not in sources_used:
            sources_used.append("OSV (official API)")

    conn = sqlite3.connect(str(db_path))
    try:
        init_vuln_db(conn)
        vuln_inserted = 0
        range_inserted = 0
        kev_matched = 0

        for rec in osv_records:
            vuln_id = str(rec.get("id") or "").strip()
            if not vuln_id:
                continue

            aliases = [str(a).strip() for a in (rec.get("aliases") or []) if str(a).strip()]
            cve_id = ""
            if _CVE_RE.fullmatch(vuln_id):
                cve_id = vuln_id.upper()
            else:
                for al in aliases:
                    if _CVE_RE.fullmatch(al):
                        cve_id = al.upper()
                        break

            summary = str(rec.get("summary") or rec.get("details") or "").strip()[:500]
            published = str(rec.get("published") or "").strip()
            modified = str(rec.get("modified") or "").strip()

            # CVSS extraction (OSV severity list or database_specific)
            cvss_version = ""
            cvss_vector = ""
            cvss_score: float | None = None
            severity_label = ""
            for sev_entry in rec.get("severity") or []:
                if not isinstance(sev_entry, dict):
                    continue
                stype = str(sev_entry.get("type") or "").upper()
                sval = str(sev_entry.get("score") or "").strip()
                if "CVSS_V3" in stype or sval.startswith("CVSS:3."):
                    cvss_vector = sval
                    cvss_version = "3.1" if sval.startswith("CVSS:3.1") else "3.0"
                    cvss_score, severity_label = compute_cvss31_base_score(sval)
                    break
                if "CVSS_V4" in stype or sval.startswith("CVSS:4."):
                    cvss_vector = sval
                    cvss_version = "4.0"

            db_spec = rec.get("database_specific") if isinstance(rec.get("database_specific"), dict) else {}
            if cvss_score is None and isinstance(db_spec.get("cvss_score"), (int, float)):
                cvss_score = round(float(db_spec["cvss_score"]), 1)
                severity_label = severity_label or severity_from_cvss_score(cvss_score)
            if not severity_label and db_spec.get("severity"):
                raw_s = str(db_spec.get("severity")).strip().lower()
                severity_label = {
                    "critical": "Critical",
                    "high": "High",
                    "moderate": "Medium",
                    "medium": "Medium",
                    "low": "Low",
                }.get(raw_s, "")

            cwe_ids: list[str] = []
            for raw_cwe in db_spec.get("cwe_ids") or []:
                m = _CWE_RE.search(str(raw_cwe))
                if m and m.group(0).upper() not in cwe_ids:
                    cwe_ids.append(m.group(0).upper())

            kev_info = kev_map.get(cve_id) if cve_id else None
            in_kev = 1 if kev_info else 0
            if in_kev:
                kev_matched += 1

            locator = f"osv.dev/vulnerability/{vuln_id}"
            for ref in rec.get("references") or []:
                if isinstance(ref, dict) and ref.get("url"):
                    locator = strip_url_scheme(str(ref["url"]))
                    break

            conn.execute(
                """
                INSERT OR REPLACE INTO vulnerabilities (
                    vuln_id, cve_id, source, summary, published, modified,
                    cvss_version, cvss_score, cvss_vector, severity,
                    in_cisa_kev, kev_date_added, kev_due_date, kev_ransomware_use,
                    cwe_ids_json, official_locator
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vuln_id,
                    cve_id,
                    "OSV",
                    summary,
                    published,
                    modified,
                    cvss_version,
                    cvss_score,
                    cvss_vector,
                    severity_label or "Medium",
                    in_kev,
                    kev_info["date_added"] if kev_info else "",
                    kev_info["due_date"] if kev_info else "",
                    kev_info["ransomware_use"] if kev_info else "",
                    json.dumps(cwe_ids, ensure_ascii=False),
                    locator,
                ),
            )
            vuln_inserted += 1

            for aff in rec.get("affected") or []:
                if not isinstance(aff, dict):
                    continue
                pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
                comp_name = str(pkg.get("name") or "").strip()
                eco = str(pkg.get("ecosystem") or "").strip()
                comp_norm = normalize_component_name(comp_name)
                if not comp_norm:
                    continue

                exact_vers = [str(v).strip() for v in (aff.get("versions") or []) if str(v).strip()]
                ranges = aff.get("ranges") or []
                emitted_range = False
                for rng in ranges:
                    if not isinstance(rng, dict):
                        continue
                    events = rng.get("events") or []
                    intro = ""
                    fixed = ""
                    last_aff = ""
                    for ev in events:
                        if not isinstance(ev, dict):
                            continue
                        if "introduced" in ev:
                            if intro and (fixed or last_aff):
                                conn.execute(
                                    """
                                    INSERT INTO affected_ranges (
                                        vuln_id, ecosystem, component, component_norm,
                                        introduced, fixed, last_affected, exact_versions_json
                                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                    """,
                                    (vuln_id, eco, comp_name, comp_norm, intro, fixed, last_aff, json.dumps(exact_vers)),
                                )
                                range_inserted += 1
                                emitted_range = True
                                fixed = ""
                                last_aff = ""
                            intro = str(ev["introduced"] or "").strip()
                        elif "fixed" in ev:
                            fixed = str(ev["fixed"] or "").strip()
                        elif "last_affected" in ev:
                            last_aff = str(ev["last_affected"] or "").strip()
                    if intro or fixed or last_aff:
                        conn.execute(
                            """
                            INSERT INTO affected_ranges (
                                vuln_id, ecosystem, component, component_norm,
                                introduced, fixed, last_affected, exact_versions_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (vuln_id, eco, comp_name, comp_norm, intro, fixed, last_aff, json.dumps(exact_vers)),
                        )
                        range_inserted += 1
                        emitted_range = True

                if not emitted_range and exact_vers:
                    conn.execute(
                        """
                        INSERT INTO affected_ranges (
                            vuln_id, ecosystem, component, component_norm,
                            introduced, fixed, last_affected, exact_versions_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (vuln_id, eco, comp_name, comp_norm, "", "", "", json.dumps(exact_vers)),
                    )
                    range_inserted += 1

        meta_rows = {
            "schema_version": VULN_INTEL_SCHEMA_VERSION,
            "bundle_version": bundle_version,
            "built_at": ts_now,
            "fetched_at": eff_fetched_at,
            "sources_json": json.dumps(sources_used, ensure_ascii=False),
            "vuln_count": str(vuln_inserted),
            "range_count": str(range_inserted),
            "kev_catalog_count": str(len(kev_map)),
            "kev_enriched_count": str(kev_matched),
        }
        for k, v in meta_rows.items():
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (k, v))
        conn.commit()
    finally:
        conn.close()

    db_sha = _sha256_file(db_path)
    db_size = db_path.stat().st_size

    manifest = {
        "schema_version": VULN_INTEL_SCHEMA_VERSION,
        "bundle_version": bundle_version,
        "built_at": ts_now,
        "fetched_at": eff_fetched_at,
        "ontology": "published_vulnerability",
        "sources": [
            {
                "id": "osv",
                "name": "Open Source Vulnerabilities (OSV)",
                "organization": "Google / OpenSSF",
                "license": "CC-BY-4.0",
                "official_locator": "osv.dev",
            },
            {
                "id": "cisa_kev",
                "name": "CISA Known Exploited Vulnerabilities (KEV) Catalog",
                "organization": "Cybersecurity and Infrastructure Security Agency (CISA)",
                "license": "Public Domain (US Government)",
                "official_locator": "www.cisa.gov/known-exploited-vulnerabilities-catalog",
            },
            {
                "id": "first_cvss",
                "name": "FIRST Common Vulnerability Scoring System (CVSS v3.1/v4.0)",
                "organization": "FIRST.org, Inc.",
                "license": "FIRST CVSS Specification",
                "official_locator": "www.first.org/cvss",
            },
        ],
        "sources_used": sources_used,
        "sqlite_file": VULN_DB_FILENAME,
        "sqlite_sha256": db_sha,
        "sqlite_size_bytes": db_size,
        "counts": {
            "vulnerabilities": vuln_inserted,
            "affected_ranges": range_inserted,
            "kev_catalog_entries": len(kev_map),
            "kev_enriched_vulnerabilities": kev_matched,
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return VulnBundleBuildResult(
        output_dir=str(out),
        sqlite_path=str(db_path),
        manifest_path=str(manifest_path),
        sqlite_sha256=db_sha,
        sqlite_size_bytes=db_size,
        vulnerabilities_count=vuln_inserted,
        affected_ranges_count=range_inserted,
        kev_enriched_count=kev_matched,
        fetched_at=eff_fetched_at,
        sources_used=sources_used,
    )


def verify_vuln_intel_bundle(bundle_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Verify `manifest.json` and SHA-256 digest of `vuln_intel.sqlite`."""
    bdir = Path(bundle_dir)
    manifest_path = bdir / VULN_MANIFEST_FILENAME
    db_path = bdir / VULN_DB_FILENAME
    errors: list[str] = []
    if not manifest_path.is_file():
        return (False, [f"Manifesto ausente: {manifest_path}"], {})
    if not db_path.is_file():
        return (False, [f"Banco SQLite ausente: {db_path}"], {})
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return (False, [f"Manifesto JSON inválido: {exc}"], {})
    expected_sha = str(manifest.get("sqlite_sha256") or "").strip().lower()
    actual_sha = _sha256_file(db_path).lower()
    if not expected_sha or expected_sha != actual_sha:
        errors.append(
            f"Falha de integridade SHA-256 em {VULN_DB_FILENAME}: esperado {expected_sha[:16]}..., obtido {actual_sha[:16]}..."
        )
    return (len(errors) == 0, errors, manifest)
