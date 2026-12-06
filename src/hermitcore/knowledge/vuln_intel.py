"""100% Offline, read-only SQLite Vulnerability Intelligence reader (`src/hermitcore/knowledge/vuln_intel.py`).

Uses strictly Python stdlib (`sqlite3`, `hashlib`, `json`, `re`, `os`, `pathlib`) — ZERO network
or subprocess calls. Enforces:
  1. SHA-256 verification of `vuln_intel.sqlite` against `manifest.json` before opening read-only.
  2. Strict Evidence Gate: NEVER asserts a published CVE unless a component has `evidence_status == "confirmed"`
     with a concrete parseable version observed in a header, lockfile, or exact build declaration.
  3. Strict ontological separation (`published_vulnerability`) from `standard_guideline` and `weakness_taxonomy`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

VULN_DB_ENV_VAR = "HERMITCORE_VULN_DB_DIR"
VULN_DB_FILENAME = "vuln_intel.sqlite"
VULN_MANIFEST_FILENAME = "manifest.json"

_VERSION_TOKEN_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(?:([a-z])|[-_.]?(alpha|beta|rc|pre|post|p)(\d*))?", re.IGNORECASE)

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

_BACKPORT_CAVEAT = (
    "Correspondência baseada na versão declarada no código/manifesto; confirmar se há backport "
    "ou patch de segurança aplicado pelo vendor/distribuição."
)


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


def parse_version_key(version_str: str) -> tuple[tuple[int, ...], int, int] | None:
    """Parse SemVer / dotted numeric / OpenSSL letter-patch versions into a comparable key.

    Examples:
      `1.1.1k` -> `((1, 1, 1), 11, 0)`  (letter `a`=1 .. `z`=26)
      `1.2.11` -> `((1, 2, 11), 0, 0)`
      `3.0.7-rc1` -> `((3, 0, 7), -1, 1)`
    """
    s = (version_str or "").strip()
    if not s:
        return None
    if s == "0":
        return ((0,), 0, 0)
    m = _VERSION_TOKEN_RE.match(s)
    if not m:
        return None
    nums = tuple(int(p) for p in m.group(1).split("."))
    letter = (m.group(2) or "").lower()
    pre_tag = (m.group(3) or "").lower()
    pre_num = int(m.group(4)) if m.group(4) else 0
    if letter:
        return (nums, ord(letter) - ord("a") + 1, 0)
    if pre_tag:
        rank = {"alpha": -3, "beta": -2, "pre": -2, "rc": -1, "post": 1, "p": 1}.get(pre_tag, 0)
        return (nums, rank, pre_num)
    return (nums, 0, 0)


def compare_versions(v1: str, v2: str) -> int | None:
    """Compare two version strings: returns `-1`, `0`, `+1`, or `None` if either is unparseable."""
    k1 = parse_version_key(v1)
    k2 = parse_version_key(v2)
    if k1 is None or k2 is None:
        return None
    n1, l1, p1 = k1
    n2, l2, p2 = k2
    max_len = max(len(n1), len(n2))
    pad1 = n1 + (0,) * (max_len - len(n1))
    pad2 = n2 + (0,) * (max_len - len(n2))
    t1 = (pad1, l1, p1)
    t2 = (pad2, l2, p2)
    if t1 < t2:
        return -1
    if t1 > t2:
        return 1
    return 0


def version_in_affected_range(
    detected_version: str,
    *,
    introduced: str = "",
    fixed: str = "",
    last_affected: str = "",
    exact_versions: list[str] | None = None,
) -> bool:
    """Return True strictly when `detected_version` is demonstrably inside the affected range."""
    det = (detected_version or "").strip()
    if not det:
        return False
    if exact_versions:
        for ev in exact_versions:
            if det.lower() == ev.strip().lower():
                return True
            cmp_eq = compare_versions(det, ev)
            if cmp_eq == 0:
                return True

    if not introduced and not fixed and not last_affected:
        return False

    if introduced and introduced != "0":
        cmp_intro = compare_versions(det, introduced)
        if cmp_intro is None or cmp_intro < 0:
            return False

    if fixed:
        cmp_fix = compare_versions(det, fixed)
        if cmp_fix is None or cmp_fix >= 0:
            return False
        return True

    if last_affected:
        cmp_last = compare_versions(det, last_affected)
        if cmp_last is None or cmp_last > 0:
            return False
        return True

    # Open-ended introduced with no fixed/last_affected (only valid if introduced explicitly set & parseable)
    return bool(introduced) and parse_version_key(det) is not None


@dataclass
class DetectedComponentVersion:
    """Observed third-party component with explicit version evidence status."""

    component: str
    component_norm: str
    version: str = ""
    evidence_status: str = "unconfirmed"  # confirmed | minimum_constraint_only | unconfirmed
    source_kind: str = ""  # version_header | vcpkg_manifest | conan_manifest | cmake_exact | cmake_min | third_party_signal
    file_path: str = ""
    line: int = 0
    evidence_snippet: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PublishedVulnerabilityMatch:
    """Published vulnerability matched under strict component+version evidence gate."""

    ontology: str = "published_vulnerability"
    vuln_id: str = ""
    cve_id: str = ""
    source: str = "OSV"
    component: str = ""
    detected_version: str = ""
    evidence_file: str = ""
    evidence_line: int = 0
    evidence_snippet: str = ""
    summary: str = ""
    cvss_version: str = ""
    cvss_score: float | None = None
    cvss_vector: str = ""
    severity: str = "Medium"
    in_cisa_kev: bool = False
    kev_date_added: str = ""
    kev_due_date: str = ""
    kev_ransomware_use: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    affected_range_label: str = ""
    fixed_version: str = ""
    official_locator: str = ""
    db_fetched_at: str = ""
    caveat: str = _BACKPORT_CAVEAT

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VulnDbStatus:
    """Integrity and provenance status of the local offline `vuln_intel.sqlite` bundle."""

    available: bool = False
    integrity_ok: bool = False
    bundle_dir: str = ""
    bundle_version: str = ""
    fetched_at: str = ""
    built_at: str = ""
    vulnerabilities_count: int = 0
    kev_enriched_count: int = 0
    sources_used: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def resolve_vuln_db_dir(explicit_dir: str | Path | None = None) -> Path | None:
    """Locate the offline `vuln_intel` directory without creating anything or touching the network."""
    candidates: list[Path] = []
    if explicit_dir:
        candidates.append(Path(explicit_dir))
    env_dir = os.environ.get(VULN_DB_ENV_VAR, "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    home_override = os.environ.get("HERMITCORE_HOME", "").strip()
    if home_override:
        candidates.append(Path(home_override) / "vuln_intel")
    candidates.append(Path.home() / ".hermitcore" / "vuln_intel")

    for cand in candidates:
        if (cand / VULN_MANIFEST_FILENAME).is_file() and (cand / VULN_DB_FILENAME).is_file():
            return cand
    return Path(explicit_dir) if explicit_dir else None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_vuln_db_status(explicit_dir: str | Path | None = None) -> VulnDbStatus:
    """Validate `manifest.json` and SHA-256 checksum of `vuln_intel.sqlite` (read-only)."""
    bdir = resolve_vuln_db_dir(explicit_dir)
    if bdir is None:
        return VulnDbStatus(
            available=False,
            integrity_ok=False,
            errors=["Banco offline vuln_intel.sqlite não configurado (gere via `py -3.11 -m tools.ref_sync build`)."],
        )

    manifest_path = bdir / VULN_MANIFEST_FILENAME
    db_path = bdir / VULN_DB_FILENAME
    if not manifest_path.is_file() or not db_path.is_file():
        return VulnDbStatus(
            available=False,
            integrity_ok=False,
            bundle_dir=str(bdir),
            errors=[f"Pacote vuln_intel incompleto em {bdir} (manifest.json ou vuln_intel.sqlite ausente)."],
        )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return VulnDbStatus(
            available=True,
            integrity_ok=False,
            bundle_dir=str(bdir),
            errors=[f"Falha ao ler manifest.json: {exc}"],
        )

    expected_sha = str(manifest.get("sqlite_sha256") or "").strip().lower()
    actual_sha = _sha256_file(db_path).lower()
    if not expected_sha or expected_sha != actual_sha:
        return VulnDbStatus(
            available=True,
            integrity_ok=False,
            bundle_dir=str(bdir),
            bundle_version=str(manifest.get("bundle_version") or ""),
            fetched_at=str(manifest.get("fetched_at") or ""),
            errors=[
                f"SHA-256 inválido para {VULN_DB_FILENAME} (esperado {expected_sha[:12]}..., obtido {actual_sha[:12]}...) — consulta bloqueada por integridade."
            ],
        )

    counts = manifest.get("counts") if isinstance(manifest.get("counts"), dict) else {}
    return VulnDbStatus(
        available=True,
        integrity_ok=True,
        bundle_dir=str(bdir),
        bundle_version=str(manifest.get("bundle_version") or "1.0.0"),
        fetched_at=str(manifest.get("fetched_at") or ""),
        built_at=str(manifest.get("built_at") or ""),
        vulnerabilities_count=int(counts.get("vulnerabilities", 0) or 0),
        kev_enriched_count=int(counts.get("kev_enriched_vulnerabilities", 0) or 0),
        sources_used=[str(s) for s in (manifest.get("sources_used") or [])],
    )


def _format_range_label(introduced: str, fixed: str, last_affected: str, exact_versions: list[str]) -> str:
    parts: list[str] = []
    if introduced and introduced != "0":
        parts.append(f">= {introduced}")
    if fixed:
        parts.append(f"< {fixed}")
    elif last_affected:
        parts.append(f"<= {last_affected}")
    if parts:
        return ", ".join(parts)
    if exact_versions:
        return "versões: " + ", ".join(exact_versions[:5])
    return "faixa registrada no OSV"


def _strip_scheme(locator: str) -> str:
    s = (locator or "").strip()
    for pfx in ("https://", "http://"):
        if s.lower().startswith(pfx):
            return s[len(pfx) :]
    return s


def match_component_vulnerabilities(
    components: list[DetectedComponentVersion],
    *,
    vuln_db_dir: str | Path | None = None,
) -> tuple[VulnDbStatus, list[PublishedVulnerabilityMatch], list[DetectedComponentVersion]]:
    """Query offline `vuln_intel.sqlite` ONLY for components passing the strict Evidence Gate.

    Returns `(db_status, matched_vulnerabilities, skipped_unconfirmed_components)`.
    """
    status = inspect_vuln_db_status(vuln_db_dir)
    confirmed = [c for c in components if c.evidence_status == "confirmed" and c.version and parse_version_key(c.version)]
    skipped = [c for c in components if c not in confirmed]

    if not status.available or not status.integrity_ok or not confirmed:
        return (status, [], skipped)

    db_path = Path(status.bundle_dir) / VULN_DB_FILENAME
    uri = f"file:{db_path.as_posix()}?mode=ro"
    matches: list[PublishedVulnerabilityMatch] = []
    seen_keys: set[tuple[str, str, str]] = set()

    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        for comp in confirmed:
            rows = cur.execute(
                """
                SELECT
                    v.vuln_id, v.cve_id, v.source, v.summary,
                    v.cvss_version, v.cvss_score, v.cvss_vector, v.severity,
                    v.in_cisa_kev, v.kev_date_added, v.kev_due_date, v.kev_ransomware_use,
                    v.cwe_ids_json, v.official_locator,
                    r.introduced, r.fixed, r.last_affected, r.exact_versions_json
                FROM affected_ranges r
                JOIN vulnerabilities v ON v.vuln_id = r.vuln_id
                WHERE r.component_norm = ?
                """,
                (comp.component_norm,),
            ).fetchall()

            for row in rows:
                try:
                    exact_vers = json.loads(row["exact_versions_json"] or "[]")
                except Exception:
                    exact_vers = []
                if not version_in_affected_range(
                    comp.version,
                    introduced=str(row["introduced"] or ""),
                    fixed=str(row["fixed"] or ""),
                    last_affected=str(row["last_affected"] or ""),
                    exact_versions=exact_vers if isinstance(exact_vers, list) else [],
                ):
                    continue

                dedup_key = (str(row["vuln_id"]), comp.component_norm, comp.version)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                try:
                    cwe_ids = [str(x) for x in json.loads(row["cwe_ids_json"] or "[]")]
                except Exception:
                    cwe_ids = []

                matches.append(
                    PublishedVulnerabilityMatch(
                        vuln_id=str(row["vuln_id"]),
                        cve_id=str(row["cve_id"] or ""),
                        source=str(row["source"] or "OSV"),
                        component=comp.component,
                        detected_version=comp.version,
                        evidence_file=comp.file_path,
                        evidence_line=comp.line,
                        evidence_snippet=comp.evidence_snippet,
                        summary=str(row["summary"] or ""),
                        cvss_version=str(row["cvss_version"] or ""),
                        cvss_score=float(row["cvss_score"]) if row["cvss_score"] is not None else None,
                        cvss_vector=str(row["cvss_vector"] or ""),
                        severity=str(row["severity"] or "Medium"),
                        in_cisa_kev=bool(row["in_cisa_kev"]),
                        kev_date_added=str(row["kev_date_added"] or ""),
                        kev_due_date=str(row["kev_due_date"] or ""),
                        kev_ransomware_use=str(row["kev_ransomware_use"] or ""),
                        cwe_ids=cwe_ids,
                        affected_range_label=_format_range_label(
                            str(row["introduced"] or ""),
                            str(row["fixed"] or ""),
                            str(row["last_affected"] or ""),
                            exact_vers if isinstance(exact_vers, list) else [],
                        ),
                        fixed_version=str(row["fixed"] or ""),
                        official_locator=_strip_scheme(str(row["official_locator"] or "")),
                        db_fetched_at=status.fetched_at,
                    )
                )
    finally:
        conn.close()

    # Sort: CISA KEV first, then highest CVSS score, then vuln_id
    matches.sort(
        key=lambda m: (
            0 if m.in_cisa_kev else 1,
            -(m.cvss_score if m.cvss_score is not None else -1.0),
            m.cve_id or m.vuln_id,
        )
    )
    return (status, matches, skipped)
