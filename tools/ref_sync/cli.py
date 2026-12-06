"""CLI entrypoint for `py -3.11 -m tools.ref_sync` (external offline vulnerability DB builder)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tools.ref_sync.builder import CPP_CORE_OSV_PRESET, build_vuln_intel_bundle, verify_vuln_intel_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hermitcore-ref-sync",
        description=(
            "Sincronizador/Construtor externo de Reference Intelligence (Fase 2 — fora de src/hermitcore/): "
            "gera e valida o pacote offline `vuln_intel.sqlite` + `manifest.json` (SHA-256) a partir de OSV, CISA KEV e CVSS."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    # build
    bp = sub.add_parser("build", help="Constrói `vuln_intel.sqlite` + `manifest.json` com SHA-256.")
    bp.add_argument("-o", "--output", type=Path, required=True, help="Diretório de saída do pacote offline (ex.: ~/.hermitcore/vuln_intel).")
    bp.add_argument("--osv-file", dest="osv_files", type=Path, action="append", default=[], help="Arquivo JSON OSV local (repetível).")
    bp.add_argument("--osv-dir", dest="osv_dirs", type=Path, action="append", default=[], help="Diretório com arquivos JSON OSV locais (repetível).")
    bp.add_argument("--kev-file", type=Path, default=None, help="Arquivo JSON CISA KEV local.")
    bp.add_argument("--fetch-kev", action="store_true", default=False, help="Baixa feed oficial CISA KEV (requer rede; apenas em tools.ref_sync).")
    bp.add_argument(
        "--fetch-osv",
        dest="fetch_osv",
        action="append",
        default=[],
        help="Consulta OSV API para pacote `ecossistema:pacote` ou `pacote` (ex.: OSS-Fuzz:openssl, repetível).",
    )
    bp.add_argument(
        "--preset",
        choices=("cpp-core",),
        default=None,
        help="Adiciona lista curada de 32 pacotes C/C++ (zlib, openssl, libtorrent, qt, boost, curl, sqlite3, etc.) ao --fetch-osv.",
    )
    bp.add_argument("--bundle-version", default="1.0.0", help="Versão SemVer do pacote gerado.")
    bp.add_argument("--fetched-at", default=None, help="Data ISO YYYY-MM-DD de referência do snapshot.")
    bp.add_argument("--json", dest="as_json", action="store_true", default=False)

    # verify
    vp = sub.add_parser("verify", help="Verifica SHA-256 e metadados de um diretório `vuln_intel`.")
    vp.add_argument("bundle_dir", type=Path, help="Diretório contendo `manifest.json` e `vuln_intel.sqlite`.")
    vp.add_argument("--json", dest="as_json", action="store_true", default=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "build":
        osv_pkgs: list[tuple[str, str]] = []
        if args.preset == "cpp-core":
            osv_pkgs.extend(CPP_CORE_OSV_PRESET)
        for raw in args.fetch_osv or []:
            if ":" in raw:
                eco, pkg = raw.split(":", 1)
                osv_pkgs.append((eco.strip(), pkg.strip()))
            else:
                osv_pkgs.append(("", raw.strip()))

        res = build_vuln_intel_bundle(
            args.output,
            osv_files=args.osv_files,
            osv_dirs=args.osv_dirs,
            kev_file=args.kev_file,
            fetch_kev=bool(args.fetch_kev),
            fetch_osv_packages=osv_pkgs,
            bundle_version=args.bundle_version,
            fetched_at=args.fetched_at,
        )
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"Bundle criado em: {res.output_dir}")
            print(f"SQLite SHA-256:   {res.sqlite_sha256}")
            print(f"Vulnerabilidades: {res.vulnerabilities_count} (CISA KEV: {res.kev_enriched_count}, faixas: {res.affected_ranges_count})")
            print(f"Snapshot:         {res.fetched_at}")
        return 0

    if args.command == "verify":
        ok, errors, manifest = verify_vuln_intel_bundle(args.bundle_dir)
        payload = {"ok": ok, "errors": errors, "manifest": manifest}
        if args.as_json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        elif ok:
            cnt = manifest.get("counts", {})
            print(
                f"OK — v{manifest.get('bundle_version', '?')} ({manifest.get('fetched_at', '?')}) · "
                f"{cnt.get('vulnerabilities', 0)} vulns ({cnt.get('kev_enriched_vulnerabilities', 0)} KEV) · SHA-256 verificado"
            )
        else:
            for e in errors:
                print(f"ERRO: {e}", file=sys.stderr)
        return 0 if ok else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
