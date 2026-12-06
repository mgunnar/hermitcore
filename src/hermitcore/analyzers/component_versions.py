"""Strict Component Version Extractor & Offline Vulnerability Intelligence Analyzer (Phase 2).

Strictly read-only and 100% offline. Extracts observed third-party library versions with exact
file/line evidence and separates:
  - `confirmed`: exact version from header macro, `vcpkg.json` override/exact version, `conanfile.txt`/`conanfile.py`
    pinned version, or CMake `find_package(... <ver> EXACT)`.
  - `minimum_constraint_only`: CMake `find_package(Pkg 1.74 REQUIRED)` (minimum version requirement — NOT exact deployed version).
  - `unconfirmed`: dependency detected without version evidence (e.g. `find_package(OpenSSL)` or unversioned third-party folder).

NEVER declares a CVE applicable without `evidence_status == "confirmed"` (strict Evidence Gate).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from hermitcore.core.consolidator import AuditConsolidator
from hermitcore.core.contracts import AnalysisContext
from hermitcore.knowledge.vuln_intel import (
    DetectedComponentVersion,
    match_component_vulnerabilities,
    normalize_component_name,
)
from hermitcore.models.audit import ComponentSection
from hermitcore.util.safe_paths import anonymize_path_str


def _read_text_safely(path: Path, max_bytes: int = 2 * 1024 * 1024) -> str:
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return ""
        raw = path.read_bytes()
    except OSError:
        return ""
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")

# Version header extractors: (component_display, component_norm, filename_matches, regex_patterns)
_HEADER_EXTRACTORS: tuple[tuple[str, str, tuple[str, ...], tuple[re.Pattern[str], ...]], ...] = (
    (
        "zlib",
        "zlib",
        ("zlib.h",),
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+ZLIB_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+[^"\s]*)"', re.MULTILINE),),
    ),
    (
        "OpenSSL",
        "openssl",
        ("opensslv.h",),
        (
            re.compile(r'^[ \t]*#[ \t]*define[ \t]+OPENSSL_VERSION_STR[ \t]+"([0-9]+(?:\.[0-9]+)+[a-z]?)"', re.MULTILINE),
            re.compile(r'^[ \t]*#[ \t]*define[ \t]+OPENSSL_VERSION_TEXT[ \t]+"OpenSSL[ \t]+([0-9]+(?:\.[0-9]+)+[a-z]?)', re.MULTILINE),
        ),
    ),
    (
        "Boost",
        "boost",
        ("version.hpp",),
        (
            re.compile(r'^[ \t]*#[ \t]*define[ \t]+BOOST_LIB_VERSION[ \t]+"(\d+_\d+(?:_\d+)?)"', re.MULTILINE),
            re.compile(r'^[ \t]*#[ \t]*define[ \t]+BOOST_VERSION[ \t]+(\d{6})\b', re.MULTILINE),
        ),
    ),
    (
        "SQLite",
        "sqlite",
        ("sqlite3.h",),
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+SQLITE_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "libcurl",
        "curl",
        ("curlver.h",),
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBCURL_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "libpng",
        "libpng",
        ("png.h",),
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+PNG_LIBPNG_VER_STRING[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "libxml2",
        "libxml2",
        ("xmlversion.h",),
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+LIBXML_DOTTED_VERSION[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
    (
        "Qt",
        "qt",
        ("qglobal.h", "qconfig.h"),
        (re.compile(r'^[ \t]*#[ \t]*define[ \t]+QT_VERSION_STR[ \t]+"([0-9]+(?:\.[0-9]+)+)"', re.MULTILINE),),
    ),
)

_CMAKE_FIND_PKG_RE = re.compile(
    r"^[ \t]*find_package[ \t]*\([ \t]*([A-Za-z0-9_+-]+)(?:[ \t]+([0-9]+(?:\.[0-9]+)+))?([^\)]*)\)",
    re.MULTILINE | re.IGNORECASE,
)
_CONAN_REQ_RE = re.compile(r"^[ \t]*([A-Za-z0-9_+-]+)/([0-9]+(?:\.[0-9]+)+[a-z]?)(?:@|\s|$)", re.MULTILINE)
_CONAN_PY_REQ_RE = re.compile(r"""["']([A-Za-z0-9_+-]+)/([0-9]+(?:\.[0-9]+)+[a-z]?)(?:@[^"']*)?["']""")


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _decode_boost_version(raw: str) -> str:
    if "_" in raw:
        parts = raw.split("_")
        return ".".join(parts + ["0"] if len(parts) == 2 else parts)
    if raw.isdigit() and len(raw) == 6:
        val = int(raw)
        return f"{val // 100000}.{(val // 100) % 1000}.{val % 100}"
    return raw


def _display_path(path: Path, root: Path, anonymize: bool) -> str:
    if anonymize:
        return anonymize_path_str(str(path), root, True)
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def extract_component_versions_from_workspace(
    root: Path,
    *,
    discovered_paths: list[Path],
    anonymize_paths: bool = False,
) -> list[DetectedComponentVersion]:
    """Read-only extraction of observed component versions and unconfirmed component signals."""
    # Keyed by `(component_norm, evidence_status, version)` with priority `confirmed > minimum_constraint_only > unconfirmed`
    found_by_comp: dict[str, DetectedComponentVersion] = {}
    priority = {"confirmed": 3, "minimum_constraint_only": 2, "unconfirmed": 1}

    def _record(entry: DetectedComponentVersion) -> None:
        if not entry.component_norm:
            return
        prev = found_by_comp.get(entry.component_norm)
        if prev is None or priority.get(entry.evidence_status, 0) > priority.get(prev.evidence_status, 0):
            found_by_comp[entry.component_norm] = entry

    # Collect candidate files from discovered list + root-level manifests
    cand_paths: list[Path] = list(discovered_paths)
    for manifest_name in ("vcpkg.json", "conanfile.txt", "conanfile.py", "CMakeLists.txt"):
        p = root / manifest_name
        if p.is_file() and p not in cand_paths:
            cand_paths.append(p)

    seen_files: set[Path] = set()
    for fpath in cand_paths:
        if fpath in seen_files or not fpath.is_file():
            continue
        seen_files.add(fpath)
        fname = fpath.name
        fname_low = fname.lower()
        disp = _display_path(fpath, root, anonymize_paths)

        # 1. vcpkg.json (exact overrides & version-string)
        if fname_low == "vcpkg.json":
            txt = _read_text_safely(fpath)
            if not txt:
                continue
            try:
                vdata = json.loads(txt)
            except Exception:
                continue
            if isinstance(vdata, dict):
                for ov in vdata.get("overrides") or []:
                    if not isinstance(ov, dict):
                        continue
                    cname = str(ov.get("name") or "").strip()
                    cver = str(ov.get("version") or ov.get("version-string") or ov.get("version-semver") or "").strip()
                    cnorm = normalize_component_name(cname)
                    if cnorm and cver:
                        _record(
                            DetectedComponentVersion(
                                component=cname,
                                component_norm=cnorm,
                                version=cver,
                                evidence_status="confirmed",
                                source_kind="vcpkg_manifest",
                                file_path=disp,
                                line=1,
                                evidence_snippet=f'vcpkg.json override: "{cname}": "{cver}"',
                                reason="Versão exata fixada em `vcpkg.json` (`overrides`).",
                            )
                        )
                for dep in vdata.get("dependencies") or []:
                    if isinstance(dep, str) and dep.strip():
                        cname = dep.strip()
                        _record(
                            DetectedComponentVersion(
                                component=cname,
                                component_norm=normalize_component_name(cname),
                                version="",
                                evidence_status="unconfirmed",
                                source_kind="vcpkg_manifest",
                                file_path=disp,
                                line=1,
                                evidence_snippet=f'vcpkg.json dependency: "{cname}" (sem versão fixada)',
                                reason="Dependência listada em `vcpkg.json` sem override de versão exata.",
                            )
                        )
                    elif isinstance(dep, dict):
                        cname = str(dep.get("name") or "").strip()
                        min_ver = str(dep.get("version>=") or "").strip()
                        if cname:
                            _record(
                                DetectedComponentVersion(
                                    component=cname,
                                    component_norm=normalize_component_name(cname),
                                    version=min_ver,
                                    evidence_status="minimum_constraint_only" if min_ver else "unconfirmed",
                                    source_kind="vcpkg_manifest",
                                    file_path=disp,
                                    line=1,
                                    evidence_snippet=f'vcpkg.json dependency: "{cname}"' + (f' version>="{min_ver}"' if min_ver else ""),
                                    reason=(
                                        "Apenas piso mínimo `version>=` em `vcpkg.json` (versão efetiva depende do baseline/lock)."
                                        if min_ver
                                        else "Dependência sem versão fixada em `vcpkg.json`."
                                    ),
                                )
                            )
            continue

        # 2. conanfile.txt / conanfile.py (pinned package/version)
        if fname_low in ("conanfile.txt", "conanfile.py"):
            txt = _read_text_safely(fpath)
            if not txt:
                continue
            pat = _CONAN_REQ_RE if fname_low == "conanfile.txt" else _CONAN_PY_REQ_RE
            for m in pat.finditer(txt):
                cname, cver = m.group(1), m.group(2)
                cnorm = normalize_component_name(cname)
                if cnorm:
                    _record(
                        DetectedComponentVersion(
                            component=cname,
                            component_norm=cnorm,
                            version=cver,
                            evidence_status="confirmed",
                            source_kind="conan_manifest",
                            file_path=disp,
                            line=_line_number_at(txt, m.start()),
                            evidence_snippet=m.group(0).strip(),
                            reason=f"Versão fixada em `{fname}`.",
                        )
                    )
            continue

        # 3. CMakeLists.txt / *.cmake (`find_package`)
        if fname_low == "cmakelists.txt" or fname_low.endswith(".cmake"):
            txt = _read_text_safely(fpath)
            if not txt:
                continue
            for m in _CMAKE_FIND_PKG_RE.finditer(txt):
                cname = (m.group(1) or "").strip()
                cver = (m.group(2) or "").strip()
                rest = (m.group(3) or "").upper()
                cnorm = normalize_component_name(cname)
                if not cnorm or cnorm in ("threads", "pkgconfig", "doxygen", "git", "python", "python3"):
                    continue
                is_exact = bool(cver and re.search(r"\bEXACT\b", rest))
                if is_exact:
                    status = "confirmed"
                    skind = "cmake_exact"
                    reason = "Versão exata declarada via `find_package(... EXACT)`."
                elif cver:
                    status = "minimum_constraint_only"
                    skind = "cmake_min"
                    reason = "CMake `find_package` declara apenas versão mínima (não confirma a versão efetivamente linkada)."
                else:
                    status = "unconfirmed"
                    skind = "cmake_find_package"
                    reason = "CMake `find_package` sem versão declarada — Evidence Gate bloqueia atribuição de CVE."
                _record(
                    DetectedComponentVersion(
                        component=cname,
                        component_norm=cnorm,
                        version=cver,
                        evidence_status=status,
                        source_kind=skind,
                        file_path=disp,
                        line=_line_number_at(txt, m.start()),
                        evidence_snippet=m.group(0).strip()[:160],
                        reason=reason,
                    )
                )
            continue

        # 4. Version headers (zlib.h, opensslv.h, boost/version.hpp, sqlite3.h, curlver.h, png.h, xmlversion.h, qglobal.h)
        for comp_disp, comp_norm, fnames, pats in _HEADER_EXTRACTORS:
            if fname_low not in fnames:
                continue
            # Avoid false matches on generic `version.hpp` unless path indicates boost
            if fname_low == "version.hpp" and "boost" not in fpath.as_posix().lower():
                continue
            txt = _read_text_safely(fpath)
            if not txt:
                continue
            for pat in pats:
                m = pat.search(txt)
                if m:
                    raw_ver = m.group(1).strip()
                    ver = _decode_boost_version(raw_ver) if comp_norm == "boost" else raw_ver
                    _record(
                        DetectedComponentVersion(
                            component=comp_disp,
                            component_norm=comp_norm,
                            version=ver,
                            evidence_status="confirmed",
                            source_kind="version_header",
                            file_path=disp,
                            line=_line_number_at(txt, m.start()),
                            evidence_snippet=m.group(0).strip()[:160],
                            reason=f"Macro oficial de versão observada diretamente no header `{fname}`.",
                        )
                    )
                    break

    return sorted(found_by_comp.values(), key=lambda c: (0 if c.evidence_status == "confirmed" else 1, c.component.lower()))


def run_component_version_and_vuln_intel_analysis(
    context: AnalysisContext,
    consolidator: AuditConsolidator,
) -> None:
    """Run strict component version extraction + offline SHA-256 SQLite vulnerability matching."""
    discovered_paths: list[Path] = []
    for df in context.result.discovered_files:
        rel = getattr(df, "relative_path", "") or ""
        if rel:
            p = context.root / rel
            if p.is_file():
                discovered_paths.append(p)
                continue
        raw_p = getattr(df, "path", "") or ""
        if raw_p and not raw_p.startswith("<ROOT>"):
            p = Path(raw_p)
            if p.is_file():
                discovered_paths.append(p)

    detected = extract_component_versions_from_workspace(
        context.root,
        discovered_paths=discovered_paths,
        anonymize_paths=context.config.anonymize_paths,
    )

    # Also register any third-party deps discovered by other analyzers whose version was not confirmed
    known_norms = {c.component_norm for c in detected}
    for tp in context.result.third_party_dependencies or []:
        cname = str(getattr(tp, "name", "") or "").strip()
        cnorm = normalize_component_name(cname)
        if cnorm and cnorm not in known_norms:
            known_norms.add(cnorm)
            detected.append(
                DetectedComponentVersion(
                    component=cname,
                    component_norm=cnorm,
                    version="",
                    evidence_status="unconfirmed",
                    source_kind="third_party_signal",
                    file_path="",
                    line=0,
                    evidence_snippet=f"Dependência detectada ({getattr(tp, 'category', 'third_party')}) sem versão observada",
                    reason="Dependência detectada no projeto sem versão confirmada — Evidence Gate impede declarar CVE.",
                )
            )

    vuln_db_dir = getattr(context.config, "vuln_db_dir", "") or None
    db_status, matches, skipped = match_component_vulnerabilities(detected, vuln_db_dir=vuln_db_dir)

    confirmed = [c for c in detected if c.evidence_status == "confirmed"]
    kev_matches = [m for m in matches if m.in_cisa_kev]

    facts: list[str] = []
    if confirmed:
        facts.append(
            f"Componentes com versão exata confirmada ({len(confirmed)}): "
            + ", ".join(f"{c.component} {c.version} ({c.source_kind})" for c in confirmed[:12])
            + "."
        )
    else:
        facts.append("Nenhum componente de terceiros teve versão exata confirmada por header/manifesto fixado.")

    if skipped:
        facts.append(
            f"Evidence Gate — {len(skipped)} componente(s) sem versão exata confirmada "
            "(nenhuma CVE declarada para evitar falsos positivos): "
            + ", ".join(f"{c.component} [{c.evidence_status}]" for c in skipped[:12])
            + "."
        )

    if db_status.available and db_status.integrity_ok:
        facts.append(
            f"Base offline `vuln_intel.sqlite` v{db_status.bundle_version} verificada (SHA-256 OK, "
            f"snapshot {db_status.fetched_at or 'n/d'}, {db_status.vulnerabilities_count} registros OSV / "
            f"{db_status.kev_enriched_count} CISA KEV)."
        )
        facts.append(
            f"Vulnerabilidades publicadas correspondentes (ontologia `published_vulnerability`): "
            f"{len(matches)} correspondência(s) ({len(kev_matches)} em CISA KEV)."
        )
    elif db_status.available and not db_status.integrity_ok:
        facts.append("Base offline `vuln_intel.sqlite` rejeitada por falha de integridade SHA-256 — consulta bloqueada.")
    else:
        facts.append(
            "Base offline `vuln_intel.sqlite` não configurada neste ambiente "
            "(gere offline/sob demanda via `py -3.11 -m tools.ref_sync build -o ~/.hermitcore/vuln_intel`)."
        )

    recs: list[str] = []
    if kev_matches:
        recs.append(
            "Priorizar imediatamente a atualização dos componentes listados no catálogo **CISA KEV** "
            "(vulnerabilidades com exploração ativa conhecida) após confirmar ausência de backport de vendor."
        )
    if matches:
        recs.append(
            "Validar se cada versão reportada recebe patches/backports do vendor ou distro antes de concluir "
            "exposição em produção; atualizar para a versão `fixed` indicada."
        )
    if skipped and not confirmed:
        recs.append(
            "Para habilitar auditoria offline de CVEs com segurança, fixar versões explícitas em `vcpkg.json` "
            "(`overrides`), `conanfile.txt` ou preservar os headers oficiais de versão das bibliotecas de terceiros."
        )

    undetermined: list[str] = []
    for sk in skipped[:15]:
        undetermined.append(f"`{sk.component}` ({sk.evidence_status}): {sk.reason}")
    if not db_status.available:
        undetermined.append("Correspondência com OSV/CISA KEV não avaliada porque `vuln_intel.sqlite` ainda não foi provisionado.")
    elif not db_status.integrity_ok:
        undetermined.extend(db_status.errors)

    tables: list[dict[str, Any]] = []
    if matches:
        tables.append(
            {
                "title": "Vulnerabilidades Publicadas Correspondentes (OSV / CISA KEV / CVSS)",
                "headers": ["CVE / OSV", "Componente", "Versão", "CVSS", "CISA KEV", "Corrigido em"],
                "rows": [
                    [
                        m.cve_id or m.vuln_id,
                        m.component,
                        m.detected_version,
                        f"{m.cvss_score} ({m.severity})" if m.cvss_score is not None else m.severity,
                        f"SIM ({m.kev_date_added})" if m.in_cisa_kev else "Não",
                        m.fixed_version or m.affected_range_label,
                    ]
                    for m in matches[:40]
                ],
            }
        )

    should_detect = bool(detected or db_status.available)
    section = ComponentSection(
        component_id="core.vuln_intel",
        dimension="core",
        display_name="Inteligência de Vulnerabilidades Publicadas (OSV / CISA KEV / CVSS)",
        detected=should_detect,
        summary=(
            f"{len(confirmed)} componente(s) com versão confirmada, {len(skipped)} sob Evidence Gate (não avaliados para CVE), "
            f"{len(matches)} vulnerabilidade(s) publicada(s) ({len(kev_matches)} CISA KEV)."
        ),
        metrics={
            "ontology": "published_vulnerability",
            "db_status": db_status.to_dict(),
            "confirmed_components": [c.to_dict() for c in confirmed],
            "unconfirmed_components": [c.to_dict() for c in skipped],
            "matched_vulnerabilities": [m.to_dict() for m in matches],
            "confirmed_count": len(confirmed),
            "unconfirmed_count": len(skipped),
            "matched_count": len(matches),
            "kev_count": len(kev_matches),
        },
        tables=tables,
        observed_facts=facts,
        recommendations=recs,
        undetermined_items=undetermined,
    )
    consolidator.add_section(section)
    context.shared_artifacts["vuln_intel_summary"] = section.metrics
