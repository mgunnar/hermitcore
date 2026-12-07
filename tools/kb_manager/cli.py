"""CLI entrypoint for `py -3.11 -m tools.kb_manager` (Knowledge Base Update Manager)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from hermitcore.knowledge.snapshots import list_local_snapshots
from tools.kb_manager.manager import KnowledgeBaseUpdateManager


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hermitcore-kb-manager",
        description=(
            "Knowledge Base Update Manager (externo ao Core HermitCore): "
            "verifica, pré-visualiza, valida (schema + SHA-256), versiona em snapshots imutáveis e reverte "
            "fontes de conhecimento (MITRE CWE, ISO C++, C++ Core Guidelines, SEI CERT, OSV/CISA KEV)."
        ),
    )
    parser.add_argument("--snapshots-dir", type=Path, default=None, help="Diretório opcional dos snapshots imutáveis.")
    sub = parser.add_subparsers(dest="command")

    p_st = sub.add_parser("status", help="Lista status local offline das fontes (zero chamadas de rede).")
    p_st.add_argument("--json", dest="as_json", action="store_true", default=False)

    p_chk = sub.add_parser("check", help="Consulta versão/SHA/RSS remoto e mostra preview do que mudou.")
    p_chk.add_argument("source_id", nargs="?", default="all", help="ID da fonte ou 'all'.")
    p_chk.add_argument("--json", dest="as_json", action="store_true", default=False)

    p_upd = sub.add_parser("update", help="Executa o fluxo transacional de 7 etapas para atualizar uma fonte.")
    p_upd.add_argument("source_id", help="ID da fonte (ex.: mitre_cwe, iso_cpp, cpp_core_guidelines, vuln_intel).")
    p_upd.add_argument("--json", dest="as_json", action="store_true", default=False)

    p_imp = sub.add_parser("import-offline", help="Importa pacote local offline passando pelas etapas 5-7 (air-gapped).")
    p_imp.add_argument("source_id", help="ID da fonte.")
    p_imp.add_argument("package_path", type=Path, help="Arquivo .zip/.xml/.md/.json ou pasta de pacote offline.")
    p_imp.add_argument("--json", dest="as_json", action="store_true", default=False)

    p_rb = sub.add_parser("rollback", help="Reverte uma fonte para o snapshot anterior ou 'builtin'.")
    p_rb.add_argument("source_id", help="ID da fonte.")
    p_rb.add_argument("--to", dest="target_id", default=None, help="ID exato do snapshot ou 'builtin'.")
    p_rb.add_argument("--json", dest="as_json", action="store_true", default=False)

    p_ls = sub.add_parser("snapshots", help="Lista snapshots imutáveis armazenados localmente.")
    p_ls.add_argument("source_id", nargs="?", default=None)
    p_ls.add_argument("--json", dest="as_json", action="store_true", default=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    mgr = KnowledgeBaseUpdateManager(snapshots_dir=args.snapshots_dir)

    if args.command == "status":
        cards = mgr.list_sources_status()
        if args.as_json:
            print(json.dumps([c.to_dict() for c in cards], indent=2, ensure_ascii=False))
        else:
            for c in cards:
                print(f"[{c.source_id}] {c.display_name} — {c.status_label} | {c.detail_line}")
        return 0

    if args.command == "check":
        if args.source_id == "all":
            cards = mgr.check_all()
            if args.as_json:
                print(json.dumps([c.to_dict() for c in cards], indent=2, ensure_ascii=False))
            else:
                for c in cards:
                    print(f"[{c.source_id}] {c.status_label} | local={c.local_version} | remoto={c.remote_version or c.remote_commit_sha[:10]}")
            return 0
        card, preview = mgr.check_source(args.source_id)
        if args.as_json:
            print(json.dumps({"status": card.to_dict(), "preview": preview.to_dict()}, indent=2, ensure_ascii=False))
        else:
            print(f"{card.display_name}: {card.status_label}")
            for ch in preview.changes:
                print(f"  - {ch}")
        return 0 if card.status_code != "error" else 1

    if args.command == "update":
        res = mgr.apply_update(args.source_id)
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"Update {args.source_id}: {'OK' if res.success else 'ERRO'} (snapshot={res.snapshot_id})")
            for s in res.steps_completed:
                print(f"  ✓ {s}")
            for e in res.errors:
                print(f"  ✗ {e}", file=sys.stderr)
        return 0 if res.success else 1

    if args.command == "import-offline":
        res = mgr.import_offline_package(args.source_id, args.package_path)
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"Import offline {args.source_id}: {'OK' if res.success else 'ERRO'} (snapshot={res.snapshot_id})")
            for e in res.errors:
                print(f"  ✗ {e}", file=sys.stderr)
        return 0 if res.success else 1

    if args.command == "rollback":
        res = mgr.rollback_source(args.source_id, target_snapshot_id=args.target_id)
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"Rollback {args.source_id}: {'OK' if res.success else 'ERRO'} -> {res.snapshot_id}")
            for e in res.errors:
                print(f"  ✗ {e}", file=sys.stderr)
        return 0 if res.success else 1

    if args.command == "snapshots":
        snaps = list_local_snapshots(args.source_id, snapshots_dir=mgr.store.base_dir)
        if args.as_json:
            print(json.dumps(snaps, indent=2, ensure_ascii=False))
        else:
            for s in snaps:
                mark = "*" if s["active"] else " "
                print(f"{mark} [{s['source_id']}] {s['snapshot_id']} | v={s['version']} | ok={s['integrity_ok']}")
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
