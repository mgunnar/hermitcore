"""CLI entrypoint for Wave 4 Companion Sandbox Verifier (`py -3.11 -m tools.verifier ...`)."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

from hermitcore.util.safe_paths import UnsafePathError
from tools.verifier.compiler_runner import detect_available_compilers
from tools.verifier.models import VerificationConfig
from tools.verifier.runner import verify_recommendations_in_sandbox


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hermitcore-verifier",
        description=(
            "Companion Sandbox Verifier (Onda 4 — externo ao Core HermitCore): "
            "testa patches `.diff`, compiladores e sanitizers (ASan/UBSan) em uma cópia isolada fora de <ROOT>."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    # detect-compilers
    det_p = sub.add_parser("detect-compilers", help="Lista compiladores e ferramentas C/C++ disponíveis no PATH.")
    det_p.add_argument("--json", dest="as_json", action="store_true", default=False)

    # verify
    ver_p = sub.add_parser(
        "verify",
        help="Executa verificação A/B em cópia sandbox descartável fora de <ROOT>.",
    )
    ver_p.add_argument("root", type=Path, help="Diretório raiz do projeto original (nunca modificado).")
    ver_p.add_argument("-o", "--output", type=Path, required=True, help="Diretório externo para relatórios de verificação.")
    ver_p.add_argument("--patch", type=Path, default=None, help="Arquivo unified `.diff` (ex.: patches/suggested_fixes.diff).")
    ver_p.add_argument("--sandbox-parent", type=Path, default=None, help="Diretório externo opcional para a cópia sandbox.")
    ver_p.add_argument(
        "--compiler",
        default="auto",
        help="Compilador alvo: auto (padrão), g++, clang++, cl, gcc, clang ou none.",
    )
    ver_p.add_argument(
        "--mode",
        choices=("syntax_only", "compile_and_link", "sanitizers", "none"),
        default="syntax_only",
        help="Modo de compilação/instrumentação (use `sanitizers` para ASan/UBSan).",
    )
    ver_p.add_argument("--std", default="c++20", help="Padrão alvo (ex.: c++17, c++20, c++23).")
    ver_p.add_argument("--extra-flag", dest="extra_flags", action="append", default=[], help="Flag extra de compilação (repetível).")
    ver_p.add_argument(
        "--test-cmd",
        default="",
        help="Comando opcional executado dentro da sandbox antes e depois do patch (ex.: 'ctest --output-on-failure').",
    )
    ver_p.add_argument("--no-static-reaudit", action="store_true", default=False, help="Desativa re-auditoria estática HermitCore A/B.")
    ver_p.add_argument("--clang-tidy", action="store_true", default=False, help="Executa `clang-tidy` na cópia sandbox (se disponível no PATH).")
    ver_p.add_argument(
        "--clang-tidy-checks",
        default="bugprone-*,modernize-*,clang-analyzer-*,cert-*",
        help="Filtro `-checks=` passado ao `clang-tidy` (padrão: bugprone-*,modernize-*,clang-analyzer-*,cert-*).",
    )
    ver_p.add_argument("--timeout", type=float, default=45.0, help="Timeout por comando em segundos (padrão: 45).")
    ver_p.add_argument("--keep-sandbox", action="store_true", default=False, help="Mantém a cópia sandbox ao final para inspeção.")
    ver_p.add_argument("--anonymize-paths", action="store_true", default=False, help="Anonimiza o caminho raiz no relatório.")
    ver_p.add_argument("--json", dest="as_json", action="store_true", default=False, help="Imprime relatório final em JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "detect-compilers":
        found = detect_available_compilers()
        if args.as_json:
            print(json.dumps(found, indent=2, ensure_ascii=False))
        elif found:
            for k, v in sorted(found.items()):
                print(f"{k}: {v}")
        else:
            print("Nenhum compilador C/C++ (clang++, g++, cl, gcc, clang) encontrado no PATH.")
        return 0

    if args.command == "verify":
        test_cmd = shlex.split(args.test_cmd, posix=(sys.platform != "win32")) if args.test_cmd.strip() else []
        cfg = VerificationConfig(
            root_dir=str(args.root),
            output_dir=str(args.output),
            patch_file=str(args.patch) if args.patch else "",
            sandbox_parent=str(args.sandbox_parent) if args.sandbox_parent else "",
            compiler=args.compiler,
            mode=args.mode,
            target_standard=args.std,
            extra_compiler_flags=list(args.extra_flags or []),
            test_command=test_cmd,
            run_static_reaudit=not bool(args.no_static_reaudit),
            run_clang_tidy=bool(args.clang_tidy),
            clang_tidy_checks=str(args.clang_tidy_checks or "bugprone-*,modernize-*,clang-analyzer-*,cert-*"),
            timeout_seconds=float(args.timeout),
            keep_sandbox=bool(args.keep_sandbox),
            anonymize_paths=bool(args.anonymize_paths),
        )
        try:
            report, run_dir = verify_recommendations_in_sandbox(cfg)
        except UnsafePathError as exc:
            print(f"Safety error: {exc}", file=sys.stderr)
            return 2

        if args.as_json:
            print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"Status: {report.overall_status} — {report.headline}")
            print(f"Root integrity: {report.root_integrity_details}")
            print(f"Report directory: {run_dir}")
        return 0 if report.overall_status in ("VERIFIED", "IMPROVED", "INCONCLUSIVE") else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
